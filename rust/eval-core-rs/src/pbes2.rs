//! Pure-Rust RFC 8018 PBES2 (PBKDF2 + AES-256-CBC) encoder and decoder
//! for PKCS#8 EncryptedPrivateKeyInfo PEM files, interoperating with Python `cryptography`
//! (`BestAvailableEncryption`) and OpenSSL.

use aes::Aes256;
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::Hmac;
use pbkdf2::pbkdf2;
use sha2::{Sha256, Sha512};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const OID_HMAC_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

const DEFAULT_ITERATIONS: u32 = 100_000;
const MAX_PBKDF2_ITERS: u32 = 2_000_000;
const MAX_SALT_BYTES: usize = 256;

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_uint(mut n: u32) -> Vec<u8> {
    let mut buf = Vec::new();
    if n == 0 {
        buf.push(0);
    } else {
        while n > 0 {
            buf.push((n & 0xff) as u8);
            n >>= 8;
        }
        buf.reverse();
        if buf[0] & 0x80 != 0 {
            buf.insert(0, 0);
        }
    }
    der_tlv(0x02, &buf)
}

fn read_tlv(data: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if data.len() < 2 {
        return Err("truncated ASN.1 DER".to_string());
    }
    let tag = data[0];
    let first_len = data[1] as usize;
    let (len, hdr) = if first_len < 0x80 {
        (first_len, 2usize)
    } else {
        let count = first_len & 0x7f;
        if count == 0 || count > 4 || data.len() < 2 + count {
            return Err("invalid ASN.1 DER length".to_string());
        }
        let mut l = 0usize;
        for &b in &data[2..2 + count] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + count)
    };
    let end = hdr
        .checked_add(len)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| "truncated ASN.1 DER body".to_string())?;
    Ok((tag, &data[hdr..end], &data[end..]))
}

fn read_uint_u32(body: &[u8]) -> Result<u32, String> {
    if body.is_empty() || body.len() > 5 || (body[0] & 0x80 != 0) {
        return Err("invalid PBKDF2 iteration count".to_string());
    }
    let mut n = 0u64;
    for &b in body {
        n = (n << 8) | (b as u64);
    }
    u32::try_from(n).map_err(|_| "PBKDF2 iteration count out of range".to_string())
}

/// Extract a 32-byte Ed25519 seed from an unencrypted PKCS#8 v1 or v2 PrivateKeyInfo DER.
pub fn parse_ed25519_pkcs8_der(der: &[u8]) -> Result<[u8; 32], String> {
    let (tag, body, rest) = read_tlv(der)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("not a PKCS#8 sequence".to_string());
    }
    let (vtag, _ver, after_ver) = read_tlv(body)?;
    if vtag != 0x02 {
        return Err("missing PKCS#8 version".to_string());
    }
    let (atag, alg_body, after_alg) = read_tlv(after_ver)?;
    if atag != 0x30 {
        return Err("missing PKCS#8 algorithm identifier".to_string());
    }
    let (otag, oid, _) = read_tlv(alg_body)?;
    if otag != 0x06 || oid != OID_ED25519 {
        return Err("not an Ed25519 private key".to_string());
    }
    let (ktag, outer_key, _) = read_tlv(after_alg)?;
    if ktag != 0x04 {
        return Err("missing PKCS#8 private key bytes".to_string());
    }
    let (itag, raw_seed, irest) = read_tlv(outer_key)?;
    if itag != 0x04 || !irest.is_empty() || raw_seed.len() != 32 {
        return Err("invalid Ed25519 private key seed".to_string());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(raw_seed);
    Ok(seed)
}

/// Encrypt a PKCS#8 PrivateKeyInfo DER using PBES2 + PBKDF2-HMAC-SHA256 + AES-256-CBC.
pub fn encrypt_pkcs8_pbes2(plain_der: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    getrandom::getrandom(&mut salt).map_err(|e| format!("random salt failed: {e}"))?;
    getrandom::getrandom(&mut iv).map_err(|e| format!("random iv failed: {e}"))?;

    let mut key = [0u8; 32];
    pbkdf2::<Hmac<Sha256>>(passphrase, &salt, DEFAULT_ITERATIONS, &mut key)
        .map_err(|e| format!("PBKDF2 failed: {e}"))?;

    let ct = Aes256CbcEnc::new(&key.into(), &iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plain_der);
    zeroize::Zeroize::zeroize(&mut key);

    let mut prf_body = der_tlv(0x06, OID_HMAC_SHA256);
    prf_body.extend_from_slice(&der_tlv(0x05, &[]));
    let prf = der_tlv(0x30, &prf_body);

    let mut kdf_params_body = der_tlv(0x04, &salt);
    kdf_params_body.extend_from_slice(&der_uint(DEFAULT_ITERATIONS));
    kdf_params_body.extend_from_slice(&prf);
    let kdf_params = der_tlv(0x30, &kdf_params_body);

    let mut kdf_body = der_tlv(0x06, OID_PBKDF2);
    kdf_body.extend_from_slice(&kdf_params);
    let kdf = der_tlv(0x30, &kdf_body);

    let mut enc_body = der_tlv(0x06, OID_AES256_CBC);
    enc_body.extend_from_slice(&der_tlv(0x04, &iv));
    let enc = der_tlv(0x30, &enc_body);

    let mut pbes2_params_body = kdf;
    pbes2_params_body.extend_from_slice(&enc);
    let pbes2_params = der_tlv(0x30, &pbes2_params_body);

    let mut alg_body = der_tlv(0x06, OID_PBES2);
    alg_body.extend_from_slice(&pbes2_params);
    let alg = der_tlv(0x30, &alg_body);

    let mut epki_body = alg;
    epki_body.extend_from_slice(&der_tlv(0x04, &ct));
    Ok(der_tlv(0x30, &epki_body))
}

/// Decrypt an RFC 8018 PBES2 (PBKDF2-HMAC-SHA256/SHA512 + AES-256-CBC) EncryptedPrivateKeyInfo DER.
pub fn decrypt_pkcs8_pbes2(enc_der: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, String> {
    let (tag, body, rest) = read_tlv(enc_der)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("wrong passphrase, or not a private key".to_string());
    }
    let (atag, alg_body, after_alg) = read_tlv(body)?;
    if atag != 0x30 {
        return Err("wrong passphrase, or not a private key".to_string());
    }
    let (ctag, ct, crest) = read_tlv(after_alg)?;
    if ctag != 0x04 || !crest.is_empty() {
        return Err("wrong passphrase, or not a private key".to_string());
    }
    let (otag, oid, after_oid) = read_tlv(alg_body)?;
    if otag != 0x06 || oid != OID_PBES2 {
        return Err("unsupported private key encryption scheme (expected PBES2)".to_string());
    }
    let (ptag, pbes2_params, _) = read_tlv(after_oid)?;
    if ptag != 0x30 {
        return Err("invalid PBES2 parameters".to_string());
    }
    let (ktag, kdf_body, after_kdf) = read_tlv(pbes2_params)?;
    let (etag, enc_body, _) = read_tlv(after_kdf)?;
    if ktag != 0x30 || etag != 0x30 {
        return Err("invalid PBES2 algorithm identifiers".to_string());
    }
    let (kotag, koid, after_koid) = read_tlv(kdf_body)?;
    if kotag != 0x06 || koid != OID_PBKDF2 {
        return Err("unsupported PBES2 key derivation (expected PBKDF2)".to_string());
    }
    let (kptag, kp_body, after_kp) = read_tlv(after_koid)?;
    if kptag != 0x30 || !after_kp.is_empty() {
        return Err("invalid PBKDF2 parameters".to_string());
    }
    let (stag, salt, after_salt) = read_tlv(kp_body)?;
    if stag != 0x04 || salt.is_empty() || salt.len() > MAX_SALT_BYTES {
        return Err("invalid PBKDF2 salt".to_string());
    }
    let (itag, iter_bytes, after_iter) = read_tlv(after_salt)?;
    if itag != 0x02 {
        return Err("invalid PBKDF2 iteration count".to_string());
    }
    let iterations = read_uint_u32(iter_bytes)?;
    if iterations == 0 || iterations > MAX_PBKDF2_ITERS {
        return Err("PBKDF2 iteration count outside safe range".to_string());
    }
    // Optional keyLength integer before PRF
    let mut cursor = after_iter;
    if !cursor.is_empty() && cursor[0] == 0x02 {
        let (_, _, next) = read_tlv(cursor)?;
        cursor = next;
    }
    // Default PRF in RFC 8018 is hmacWithSHA1; cryptography emits hmacWithSHA256.
    let prf_oid = if cursor.is_empty() {
        return Err(
            "unsupported PBKDF2 PRF (expected hmacWithSHA256 or hmacWithSHA512)".to_string(),
        );
    } else {
        let (prftag, prf_body, after_prf) = read_tlv(cursor)?;
        if prftag != 0x30 || !after_prf.is_empty() {
            return Err("invalid PBKDF2 PRF".to_string());
        }
        let (poidtag, poid, _) = read_tlv(prf_body)?;
        if poidtag != 0x06 {
            return Err("invalid PBKDF2 PRF OID".to_string());
        }
        poid
    };

    let (eotag, eoid, after_eoid) = read_tlv(enc_body)?;
    if eotag != 0x06 || eoid != OID_AES256_CBC {
        return Err("unsupported PBES2 cipher (expected aes-256-cbc)".to_string());
    }
    let (ivtag, iv_bytes, after_iv) = read_tlv(after_eoid)?;
    if ivtag != 0x04 || iv_bytes.len() != 16 || !after_iv.is_empty() {
        return Err("invalid AES-256-CBC IV".to_string());
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(iv_bytes);

    let mut key = [0u8; 32];
    if prf_oid == OID_HMAC_SHA256 {
        pbkdf2::<Hmac<Sha256>>(passphrase, salt, iterations, &mut key)
            .map_err(|e| format!("PBKDF2 failed: {e}"))?;
    } else if prf_oid == OID_HMAC_SHA512 {
        pbkdf2::<Hmac<Sha512>>(passphrase, salt, iterations, &mut key)
            .map_err(|e| format!("PBKDF2 failed: {e}"))?;
    } else {
        return Err(
            "unsupported PBKDF2 PRF (expected hmacWithSHA256 or hmacWithSHA512)".to_string(),
        );
    }

    let dec_res = Aes256CbcDec::new(&key.into(), &iv.into()).decrypt_padded_vec_mut::<Pkcs7>(ct);
    zeroize::Zeroize::zeroize(&mut key);
    dec_res.map_err(|_| "wrong passphrase, or not a private key".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbes2_round_trip_and_wrong_passphrase() {
        let sample = b"test-pkcs8-ed25519-payload-0123456789";
        let enc = encrypt_pkcs8_pbes2(sample, b"correct horse").unwrap();
        let dec = decrypt_pkcs8_pbes2(&enc, b"correct horse").unwrap();
        assert_eq!(dec, sample);
        assert!(decrypt_pkcs8_pbes2(&enc, b"wrong horse").is_err());
    }

    #[test]
    fn pbes2_rejects_excessive_iterations() {
        // Craft minimal DER with PBES2/PBKDF2 iterationCount = 20_000_000 (> MAX_PBKDF2_ITERS).
        let salt = der_tlv(0x04, &[1u8; 16]);
        let iters = der_uint(20_000_000);
        let prf = der_tlv(
            0x30,
            &[der_tlv(0x06, OID_HMAC_SHA256).as_slice(), &[0x05, 0x00]].concat(),
        );
        let kdf_params = der_tlv(0x30, &[salt, iters, prf].concat());
        let kdf = der_tlv(0x30, &[der_tlv(0x06, OID_PBKDF2), kdf_params].concat());
        let enc_scheme = der_tlv(
            0x30,
            &[der_tlv(0x06, OID_AES256_CBC), der_tlv(0x04, &[2u8; 16])].concat(),
        );
        let pbes2_params = der_tlv(0x30, &[kdf, enc_scheme].concat());
        let alg_id = der_tlv(0x30, &[der_tlv(0x06, OID_PBES2), pbes2_params].concat());
        let outer = der_tlv(0x30, &[alg_id, der_tlv(0x04, &[3u8; 16])].concat());
        let err = decrypt_pkcs8_pbes2(&outer, b"pw").unwrap_err();
        assert!(err.contains("iteration"), "unexpected error: {err}");
    }
}
