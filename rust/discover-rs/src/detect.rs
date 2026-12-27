//! Port of `src/evidex/discover/detect.py` (PatternDetector).

use std::collections::BTreeMap;

use unicode_general_category::{GeneralCategory, get_general_category};
use yaml_rs::py::decimal_digit_value;

fn is_decimal(ch: char) -> bool {
    get_general_category(ch) == GeneralCategory::DecimalNumber
}

fn digit_value(ch: char) -> Option<u32> {
    decimal_digit_value(ch)
}

fn is_word(ch: char) -> bool {
    ch == '_' || ch.is_alphanumeric()
}

fn is_email_local(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '%' | '+' | '-')
}

fn is_email_domain(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-')
}

/// Python `re.search` for `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`.
fn email_search(s: &[char]) -> bool {
    let n = s.len();
    let mut start = 0;
    while start < n {
        if !is_email_local(s[start]) {
            start += 1;
            continue;
        }
        let mut local_end = start;
        while local_end < n && is_email_local(s[local_end]) {
            local_end += 1;
        }
        if local_end < n && s[local_end] == '@' && local_end > start {
            let domain_start = local_end + 1;
            let mut domain_end = domain_start;
            while domain_end < n && is_email_domain(s[domain_end]) {
                domain_end += 1;
            }
            // Greedy domain class then literal dot and >=2 ASCII letters.
            let mut dot = None;
            for p in domain_start..domain_end {
                if s[p] == '.' {
                    dot = Some(p);
                }
            }
            if dot.is_some() {
                while let Some(d) = dot {
                    let after = d + 1;
                    let mut letters = 0;
                    let mut q = after;
                    while q < n && s[q].is_ascii_alphabetic() && letters < 2 {
                        letters += 1;
                        q += 1;
                    }
                    if letters >= 2 {
                        return true;
                    }
                    if d <= domain_start {
                        break;
                    }
                    dot = (domain_start..d).rev().find(|&x| s[x] == '.');
                }
            }
        }
        start = local_end.max(start + 1);
    }
    false
}

/// All non-overlapping matches of `(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)`.
fn card_matches(s: &[char]) -> Vec<(usize, usize)> {
    fn extend(s: &[char], pos: usize, count: usize) -> Option<usize> {
        if count < 18 && pos < s.len() && is_decimal(s[pos]) {
            let after_digit = pos + 1;
            // Greedy optional separator first.
            if after_digit < s.len() && matches!(s[after_digit], ' ' | '-') {
                if let Some(end) = extend(s, after_digit + 1, count + 1) {
                    return Some(end);
                }
            }
            if let Some(end) = extend(s, after_digit, count + 1) {
                return Some(end);
            }
        }
        if (12..=18).contains(&count)
            && pos < s.len()
            && is_decimal(s[pos])
            && (pos + 1 == s.len() || !is_decimal(s[pos + 1]))
        {
            return Some(pos + 1);
        }
        None
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if is_decimal(s[i])
            && (i == 0 || !is_decimal(s[i - 1]))
            && let Some(end) = extend(s, i, 0)
        {
            out.push((i, end));
            i = end;
            continue;
        }
        i += 1;
    }
    out
}

fn is_iban_char(ch: char) -> bool {
    ch.is_ascii_uppercase() || ch.is_ascii_digit()
}

fn iban_extend(s: &[char], pos: usize, count: usize) -> Option<usize> {
    if count < 30 && pos < s.len() {
        if s[pos] == ' '
            && pos + 1 < s.len()
            && is_iban_char(s[pos + 1])
            && let Some(end) = iban_extend(s, pos + 2, count + 1)
        {
            return Some(end);
        }
        if is_iban_char(s[pos])
            && let Some(end) = iban_extend(s, pos + 1, count + 1)
        {
            return Some(end);
        }
    }
    if (11..=30).contains(&count) && (pos == s.len() || !is_word(s[pos])) {
        return Some(pos);
    }
    None
}

/// All non-overlapping matches of `\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b`.
fn iban_matches(s: &[char]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let boundary_before = i == 0 || !is_word(s[i - 1]);
        if boundary_before
            && i + 4 <= s.len()
            && s[i].is_ascii_uppercase()
            && s[i + 1].is_ascii_uppercase()
            && is_decimal(s[i + 2])
            && is_decimal(s[i + 3])
            && let Some(end) = iban_extend(s, i + 4, 0)
        {
            out.push((i, end));
            i = end;
            continue;
        }
        i += 1;
    }
    out
}

fn ipv4_matches(s: &[char]) -> Vec<(usize, usize)> {
    fn digits_max(s: &[char], pos: usize, max: usize) -> usize {
        let mut k = 0;
        while pos + k < s.len() && k < max && is_decimal(s[pos + k]) {
            k += 1;
        }
        k
    }
    fn match_from(s: &[char], start: usize) -> Option<usize> {
        if start > 0 && is_word(s[start - 1]) {
            return None;
        }
        // Three groups of 1..3 digits followed by '.', then final 1..3 digits.
        fn group(s: &[char], pos: usize, group_idx: usize, start: usize) -> Option<usize> {
            if group_idx < 3 {
                let max = digits_max(s, pos, 3);
                // Greedy 3 down to 1.
                for len in (1..=max).rev() {
                    let after = pos + len;
                    if after < s.len() && s[after] == '.' {
                        if let Some(end) = group(s, after + 1, group_idx + 1, start) {
                            return Some(end);
                        }
                    }
                }
                None
            } else {
                let max = digits_max(s, pos, 3);
                for len in (1..=max).rev() {
                    let after = pos + len;
                    if after == s.len() || !is_word(s[after]) {
                        return Some(after);
                    }
                }
                None
            }
        }
        let _ = start;
        group(s, start, 0, start)
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if is_decimal(s[i])
            && let Some(end) = match_from(s, i)
        {
            out.push((i, end));
            i = end;
            continue;
        }
        i += 1;
    }
    out
}

fn is_phone_mid(ch: char) -> bool {
    is_decimal(ch) || matches!(ch, ' ' | '(' | ')' | '.' | '-')
}

/// All non-overlapping matches of `(?<![\w])\+?\d[\d ().-]{6,18}\d(?![\w])`.
fn phone_matches(s: &[char]) -> Vec<(usize, usize)> {
    let n = s.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        let boundary_before = i == 0 || !is_word(s[i - 1]);
        if boundary_before && (s[i] == '+' || is_decimal(s[i])) {
            let mut pos = i;
            let mut matched = false;
            // \+? greedy: try '+' if present, then fallback to no plus.
            let starts: Vec<usize> = if s[i] == '+' { vec![i + 1, i] } else { vec![i] };
            'outer: for start_digit in starts {
                if start_digit >= n || !is_decimal(s[start_digit]) {
                    continue;
                }
                let mid_start = start_digit + 1;
                let mut run = 0usize;
                while mid_start + run < n && run < 18 && is_phone_mid(s[mid_start + run]) {
                    run += 1;
                }
                // `[...]{6,18}` greedy: try lengths from min(run,18) down to 6.
                for len in (6..=run).rev() {
                    let p = mid_start + len;
                    if p < n && is_decimal(s[p]) && (p + 1 == n || !is_word(s[p + 1])) {
                        pos = p + 1;
                        matched = true;
                        break 'outer;
                    }
                }
            }
            if matched {
                out.push((i, pos));
                i = pos;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn luhn(digits: &[u32]) -> bool {
    let mut total = 0i64;
    let mut alt = false;
    for d in digits.iter().rev() {
        let mut d = *d as i64;
        if alt {
            d = if d > 4 { d * 2 - 9 } else { d * 2 };
        }
        total += d;
        alt = !alt;
    }
    total % 10 == 0
}

fn iban_char_value(ch: char) -> Option<u32> {
    if ch.is_ascii_digit() {
        return ch.to_digit(10);
    }
    if ch.is_ascii_uppercase() {
        return Some(ch as u32 - 'A' as u32 + 10);
    }
    digit_value(ch)
}

fn iban_ok(text: &str) -> bool {
    let s: Vec<char> = text.chars().filter(|c| *c != ' ').collect();
    if !(15..=34).contains(&s.len()) {
        return false;
    }
    let moved: Vec<char> = s[4..].iter().chain(s[..4].iter()).copied().collect();
    let mut rem: u64 = 0;
    let mut any = false;
    for ch in moved {
        let Some(v) = iban_char_value(ch) else {
            return false;
        };
        any = true;
        if v >= 10 {
            rem = (rem * 100 + u64::from(v / 10) * 10 + u64::from(v % 10)) % 97;
        } else {
            rem = (rem * 10 + u64::from(v)) % 97;
        }
    }
    any && rem == 1
}

fn phone_ok(text: &str) -> bool {
    let digits: Vec<u32> = text.chars().filter_map(digit_value).collect();
    if !(8..=15).contains(&digits.len()) {
        return false;
    }
    if text.starts_with('+') {
        return true;
    }
    let s: Vec<char> = text.chars().collect();
    // re.search(r"\d{4}-\d{1,2}-\d{1,2}|\d{1,2}[./-]\d{1,2}[./-]\d{2,4}|\d\.\d", text)
    fn count_digits(s: &[char], pos: usize, max: usize) -> usize {
        let mut k = 0;
        while pos + k < s.len() && k < max && is_decimal(s[pos + k]) {
            k += 1;
        }
        k
    }
    let n = s.len();
    for i in 0..n {
        // Pattern 1: 4 digits, '-', 1-2 digits, '-', 1-2 digits
        if is_decimal(s[i]) {
            let d1 = count_digits(&s, i, 4);
            for l1 in (1..=d1).rev() {
                if l1 == 4 {
                    let p = i + l1;
                    if p < n && s[p] == '-' {
                        let d2 = count_digits(&s, p + 1, 2);
                        for l2 in (1..=d2).rev() {
                            let q = p + 1 + l2;
                            if q < n && s[q] == '-' {
                                let d3 = count_digits(&s, q + 1, 2);
                                if d3 >= 1 {
                                    return false;
                                }
                            }
                        }
                    }
                }
            }
            // Pattern 2: 1-2 digits, [./-], 1-2 digits, [./-], 2-4 digits
            let d_a = count_digits(&s, i, 2);
            for la in (1..=d_a).rev() {
                let p = i + la;
                if p < n && matches!(s[p], '.' | '/' | '-') {
                    let d_b = count_digits(&s, p + 1, 2);
                    for lb in (1..=d_b).rev() {
                        let q = p + 1 + lb;
                        if q < n && matches!(s[q], '.' | '/' | '-') {
                            let d_c = count_digits(&s, q + 1, 4);
                            if d_c >= 2 {
                                return false;
                            }
                        }
                    }
                }
            }
            // Pattern 3: digit '.' digit
            if i + 2 < n && s[i + 1] == '.' && is_decimal(s[i + 2]) {
                return false;
            }
        }
    }
    text.chars().any(|c| matches!(c, ' ' | '(' | ')' | '-'))
}

fn valid_ipv4(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    for part in parts {
        if part.is_empty() || part.chars().count() > 3 {
            return false;
        }
        if part.chars().any(|c| !c.is_ascii_digit()) {
            return false;
        }
        if part.len() > 1 && part.starts_with('0') {
            return false;
        }
        let value: u32 = match part.parse() {
            Ok(v) => v,
            Err(_) => return false,
        };
        if value > 255 {
            return false;
        }
    }
    true
}

#[derive(Clone, Debug, Default)]
pub struct PatternDetector;

impl PatternDetector {
    pub fn new() -> Self {
        Self
    }

    pub fn name(&self) -> &'static str {
        "patterns"
    }

    pub fn analyze(&self, values: &[String]) -> BTreeMap<String, u64> {
        let mut hits: BTreeMap<String, u64> = BTreeMap::new();
        for value in values {
            let chars: Vec<char> = value.chars().collect();
            let mut found: Vec<&'static str> = Vec::new();
            if email_search(&chars) {
                found.push("EMAIL_ADDRESS");
            }
            for (start, end) in card_matches(&chars) {
                let digits: Vec<u32> = chars[start..end]
                    .iter()
                    .filter_map(|c| digit_value(*c))
                    .collect();
                if (13..=19).contains(&digits.len()) && luhn(&digits) {
                    if !found.contains(&"CREDIT_CARD") {
                        found.push("CREDIT_CARD");
                    }
                }
            }
            for (start, end) in iban_matches(&chars) {
                let text: String = chars[start..end].iter().collect();
                if iban_ok(&text) && !found.contains(&"IBAN_CODE") {
                    found.push("IBAN_CODE");
                }
            }
            for (start, end) in ipv4_matches(&chars) {
                let text: String = chars[start..end].iter().collect();
                if valid_ipv4(&text) && !found.contains(&"IP_ADDRESS") {
                    found.push("IP_ADDRESS");
                }
            }
            if !found.contains(&"CREDIT_CARD") && !found.contains(&"IP_ADDRESS") {
                for (start, end) in phone_matches(&chars) {
                    let text: String = chars[start..end].iter().collect();
                    if phone_ok(&text) {
                        found.push("PHONE_NUMBER");
                        break;
                    }
                }
            }
            for entity in found {
                *hits.entry(entity.to_string()).or_insert(0) += 1;
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hits(values: &[&str]) -> BTreeMap<String, u64> {
        PatternDetector::new().analyze(&values.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn detects_patterns_like_python() {
        let h = hits(&[
            "an@example.com",
            "card 4111 1111 1111 1111",
            "2024-03-01 10:22:33",
            "+49 30 1234 5678",
            "IBAN DE89 3704 0044 0532 0130 00",
            "nothing here",
            "2024-03-02",
            "2024-03-03 08:00:00",
        ]);
        assert_eq!(h.get("EMAIL_ADDRESS"), Some(&1));
        assert_eq!(h.get("CREDIT_CARD"), Some(&1));
        assert_eq!(h.get("IBAN_CODE"), Some(&1));
        assert_eq!(h.get("PHONE_NUMBER"), Some(&1));
        assert_eq!(h.get("IP_ADDRESS"), None);
    }

    #[test]
    fn rejects_dates_as_phones_and_checks_ipv4() {
        assert_eq!(hits(&["2024-03-01 10:22:33"]).get("PHONE_NUMBER"), None);
        assert_eq!(hits(&["192.168.1.1"]).get("IP_ADDRESS"), Some(&1));
        assert_eq!(hits(&["999.1.1.1"]).get("IP_ADDRESS"), None);
    }
}
