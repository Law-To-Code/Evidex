//! Pure-Rust SQLite database reader mirroring `src/evidex/discover/sqlite.py`.
//!
//! Reads the SQLite 3 file format directly (schema table and table B-trees), opening the file
//! read-only. Unsupported or damaged files return `Error::Fallback` so the Python reader can
//! answer with its exact error text.

use std::fs;
use std::path::Path;

use crate::detect::PatternDetector;
use crate::ids::slug;
use crate::model::{Collected, Column, Error, Result};
use crate::walk::display_path;

#[derive(Clone, Debug)]
enum DbValue {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

fn varint(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value: u64 = 0;
    for i in 0..8 {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        if i == 8 {
            return Some((value << 8) | u64::from(b));
        }
        value = (value << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            return Some(value);
        }
    }
    let b = *bytes.get(*pos)?;
    *pos += 1;
    Some((value << 8) | u64::from(b))
}

fn read_u16(bytes: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*bytes.get(pos)?, *bytes.get(pos + 1)?]))
}

fn read_u32(bytes: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *bytes.get(pos)?,
        *bytes.get(pos + 1)?,
        *bytes.get(pos + 2)?,
        *bytes.get(pos + 3)?,
    ]))
}

fn read_signed_be(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let negative = bytes[0] & 0x80 != 0;
    let mut value: i64 = if negative { -1 } else { 0 };
    for &b in bytes {
        value = (value << 8) | i64::from(b);
    }
    value
}

struct Db {
    data: Vec<u8>,
    page_size: usize,
    usable: usize,
    encoding: u32,
}

impl Db {
    fn load(path: &Path) -> Option<Self> {
        let data = fs::read(path).ok()?;
        if data.len() < 100 || &data[..16] != b"SQLite format 3\0" {
            return None;
        }
        let raw_page = u16::from_be_bytes([data[16], data[17]]) as usize;
        let page_size = if raw_page == 1 { 65536 } else { raw_page };
        if page_size < 512 || !page_size.is_power_of_two() {
            return None;
        }
        let reserved = data[20] as usize;
        let usable = page_size.checked_sub(reserved)?;
        let encoding = u32::from_be_bytes([data[56], data[57], data[58], data[59]]);
        let encoding = if matches!(encoding, 1 | 2 | 3) {
            encoding
        } else {
            1
        };
        Some(Db {
            data,
            page_size,
            usable,
            encoding,
        })
    }

    fn page(&self, page_no: u32) -> Option<&[u8]> {
        if page_no == 0 {
            return None;
        }
        let start = (page_no as usize - 1).checked_mul(self.page_size)?;
        let end = start.checked_add(self.page_size)?;
        self.data.get(start..end)
    }

    fn assemble_payload(&self, page: &[u8], cell: usize, payload_size: usize) -> Option<Vec<u8>> {
        let max_local = self.usable.checked_sub(35)?;
        let min_local = ((self.usable.saturating_sub(12)) * 32 / 255).saturating_sub(23);
        let (local, has_overflow) = if payload_size <= max_local {
            (payload_size, false)
        } else {
            let k = min_local + ((payload_size - min_local) % (self.usable - 4));
            let local = if k > max_local { min_local } else { k };
            (local, true)
        };
        let mut out = Vec::with_capacity(payload_size);
        let local_slice = page.get(cell..cell.checked_add(local)?)?;
        out.extend_from_slice(local_slice);
        if has_overflow {
            let mut next = read_u32(page, cell + local)?;
            while next != 0 && out.len() < payload_size {
                let page_bytes = self.page(next)?;
                next = read_u32(page_bytes, 0)?;
                let take = (payload_size - out.len()).min(self.usable - 4);
                out.extend_from_slice(page_bytes.get(4..4 + take)?);
            }
        }
        Some(out)
    }

    fn parse_record(&self, payload: &[u8]) -> Option<Vec<DbValue>> {
        let mut pos = 0usize;
        let header_len = varint(payload, &mut pos)? as usize;
        if header_len > payload.len() || header_len < pos {
            return None;
        }
        let mut serials = Vec::new();
        while pos < header_len {
            let serial = varint(payload, &mut pos)?;
            serials.push(serial);
        }
        let mut data_pos = header_len;
        let mut out = Vec::with_capacity(serials.len());
        for serial in serials {
            let value = match serial {
                0 => DbValue::Null,
                1..=6 => {
                    let len = match serial {
                        1 => 1,
                        2 => 2,
                        3 => 3,
                        4 => 4,
                        5 => 6,
                        _ => 8,
                    };
                    let bytes = payload.get(data_pos..data_pos + len)?;
                    data_pos += len;
                    DbValue::Int(read_signed_be(bytes))
                }
                7 => {
                    let bytes = payload.get(data_pos..data_pos + 8)?;
                    data_pos += 8;
                    DbValue::Float(f64::from_be_bytes(bytes.try_into().ok()?))
                }
                8 => DbValue::Int(0),
                9 => DbValue::Int(1),
                10 | 11 => DbValue::Null,
                n => {
                    if n % 2 == 0 {
                        let len = ((n - 12) / 2) as usize;
                        let bytes = payload.get(data_pos..data_pos + len)?.to_vec();
                        data_pos += len;
                        DbValue::Blob(bytes)
                    } else {
                        let len = ((n - 13) / 2) as usize;
                        let bytes = payload.get(data_pos..data_pos + len)?;
                        data_pos += len;
                        let text = match self.encoding {
                            2 => String::from_utf16_lossy(
                                &bytes
                                    .chunks_exact(2)
                                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                                    .collect::<Vec<_>>(),
                            ),
                            3 => String::from_utf16_lossy(
                                &bytes
                                    .chunks_exact(2)
                                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                                    .collect::<Vec<_>>(),
                            ),
                            _ => String::from_utf8_lossy(bytes).into_owned(),
                        };
                        DbValue::Text(text)
                    }
                }
            };
            out.push(value);
        }
        Some(out)
    }

    fn walk_table(&self, page_no: u32, rows: &mut Vec<Vec<DbValue>>, depth: usize) -> Option<()> {
        if depth > 64 {
            return None;
        }
        let page = self.page(page_no)?;
        let header_off = if page_no == 1 { 100 } else { 0 };
        let kind = *page.get(header_off)?;
        let cell_count = read_u16(page, header_off + 3)? as usize;
        match kind {
            0x0d => {
                let ptr_start = header_off + 8;
                for idx in 0..cell_count {
                    let cell_off = read_u16(page, ptr_start + 2 * idx)? as usize;
                    let mut pos = cell_off;
                    let payload_size = varint(page, &mut pos)? as usize;
                    let _rowid = varint(page, &mut pos)?;
                    let payload = self.assemble_payload(page, pos, payload_size)?;
                    rows.push(self.parse_record(&payload)?);
                }
            }
            0x05 => {
                let ptr_start = header_off + 12;
                for idx in 0..cell_count {
                    let cell_off = read_u16(page, ptr_start + 2 * idx)? as usize;
                    let left = read_u32(page, cell_off)?;
                    self.walk_table(left, rows, depth + 1)?;
                }
                let rightmost = read_u32(page, header_off + 8)?;
                self.walk_table(rightmost, rows, depth + 1)?;
            }
            _ => return None,
        }
        Some(())
    }

    fn schema_rows(&self) -> Option<Vec<Vec<DbValue>>> {
        let mut rows = Vec::new();
        self.walk_table(1, &mut rows, 0)?;
        Some(rows)
    }
}

fn text_of(v: &DbValue) -> Option<String> {
    match v {
        DbValue::Text(s) => Some(s.clone()),
        _ => None,
    }
}

fn int_of(v: &DbValue) -> Option<i64> {
    match v {
        DbValue::Int(n) => Some(*n),
        _ => None,
    }
}

fn textish(ctype: &str) -> bool {
    let t = ctype.to_lowercase();
    if t.is_empty() {
        return true;
    }
    ["char", "text", "clob", "string", "json"]
        .iter()
        .any(|w| t.contains(w))
}

fn value_str(v: &DbValue) -> Option<String> {
    match v {
        DbValue::Null => None,
        DbValue::Int(n) => Some(n.to_string()),
        DbValue::Float(f) => Some(yaml_rs::py::py_float(*f)),
        DbValue::Text(s) => Some(s.clone()),
        DbValue::Blob(bytes) => Some(bytes_repr(bytes)),
    }
}

fn bytes_repr(bytes: &[u8]) -> String {
    let quote = if bytes.contains(&b'\'') && !bytes.contains(&b'"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from("b");
    out.push(quote);
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b if b == quote as u8 => {
                out.push('\\');
                out.push(b as char);
            }
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push(quote);
    out
}

pub fn read_sqlite(
    path: &str,
    store_id: Option<&str>,
    sample: i64,
    detector: Option<&PatternDetector>,
) -> Result<Collected> {
    let p = yaml_rs::py::py_path(Path::new(path));
    if !p.is_file() {
        return Err(Error::Fallback);
    }
    let display = display_path(&p);
    let db = Db::load(&p).ok_or(Error::Fallback)?;
    let schema = db.schema_rows().ok_or(Error::Fallback)?;
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("unnamed");
    let store = store_id
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| slug(stem));
    let mut found = Collected::new(store.clone(), "sqlite", display.clone(), "schema", "sqlite");

    let mut tables: Vec<(String, i64, String)> = Vec::new();
    for row in &schema {
        if row.len() < 5 {
            continue;
        }
        let ty = text_of(&row[0]).unwrap_or_default();
        let name = text_of(&row[1]).unwrap_or_default();
        let root = int_of(&row[3]).unwrap_or(0);
        let sql = text_of(&row[4]).unwrap_or_default();
        if ty == "table" && !name.to_lowercase().starts_with("sqlite_") {
            tables.push((name, root, sql));
        }
    }
    tables.sort_by(|a, b| a.0.cmp(&b.0));

    for (table, root, sql) in tables {
        let lower_sql = sql.trim_start().to_lowercase();
        if lower_sql.starts_with("create virtual") {
            found.unreadable.push(table);
            continue;
        }
        let ddl = sql_ddl_rs::read_ddl_str(&sql, "table.sql", None);
        let cols: Vec<(String, String)> = ddl
            .columns
            .iter()
            .map(|c| (c.name.clone(), c.col_type.to_lowercase()))
            .collect();
        if cols.is_empty() {
            found.unreadable.push(table);
            continue;
        }
        for (name, ctype) in &cols {
            found.columns.push(Column::new(
                table.clone(),
                name.clone(),
                ctype.clone(),
                format!("{display}:{table}.{name}"),
                "schema",
                "sqlite",
                store.clone(),
            ));
        }
        if sample > 0
            && let Some(det) = detector
        {
            for (idx, (name, ctype)) in cols.iter().enumerate() {
                if !textish(ctype) {
                    continue;
                }
                let mut rows = Vec::new();
                if db.walk_table(root as u32, &mut rows, 0).is_none() {
                    // A table it cannot read is reported as unreadable, like PRAGMA table_info failing.
                    found.unreadable.push(table.clone());
                    break;
                }
                let mut values: Vec<String> = Vec::new();
                for row in &rows {
                    if let Some(v) = row.get(idx)
                        && !matches!(v, DbValue::Null)
                        && let Some(text) = value_str(v)
                        && !yaml_rs::py::py_strip(&text).is_empty()
                    {
                        values.push(text);
                        if values.len() >= sample as usize {
                            break;
                        }
                    }
                }
                if !values.is_empty() {
                    found
                        .sampled
                        .insert((table.clone(), name.clone()), values.len() as u64);
                    let hits = det.analyze(&values);
                    if !hits.is_empty() {
                        found
                            .entity_hits
                            .insert((table.clone(), name.clone()), hits);
                    }
                }
            }
        }
    }
    Ok(found)
}
