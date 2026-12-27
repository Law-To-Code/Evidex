//! Port of `src/evidex/discover/_ids.py`.

use unicode_general_category::{GeneralCategory, get_general_category};

fn is_py_word(ch: char) -> bool {
    ch == '_'
        || ch.is_alphanumeric()
        || matches!(
            get_general_category(ch),
            GeneralCategory::LetterNumber | GeneralCategory::OtherNumber
        )
}

/// Python `str.strip()` whitespace.
pub fn py_strip(text: &str) -> &str {
    yaml_rs::py::py_strip(text)
}

fn py_lower(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        for lower in ch.to_lowercase() {
            out.push(lower);
        }
    }
    out
}

/// Turn a name into an inventory id: lower case, [a-z0-9_.-], starting with a letter or digit.
pub fn slug(text: &str) -> String {
    let lower = py_lower(py_strip(text));
    let mut out = String::new();
    let mut in_run = false;
    for ch in lower.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '.' | '-') {
            out.push(ch);
            in_run = false;
        } else if !in_run {
            out.push('_');
            in_run = true;
        }
    }
    let trimmed = out.trim_matches(['_', '.', '-']);
    if trimmed.is_empty() {
        "unnamed".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Split snake_case, kebab-case, dotted and camelCase names into lower-case tokens.
pub fn tokens(name: &str) -> Vec<String> {
    // re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    let chars: Vec<char> = name.chars().collect();
    let mut first = String::with_capacity(name.len() + 4);
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        first.push(ch);
        if i + 1 < chars.len()
            && (ch.is_ascii_lowercase() || ch.is_ascii_digit())
            && chars[i + 1].is_ascii_uppercase()
        {
            first.push('_');
        }
        i += 1;
    }
    // re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", parts)
    let pchars: Vec<char> = first.chars().collect();
    let mut parts = String::with_capacity(first.len() + 4);
    let mut j = 0;
    while j < pchars.len() {
        if pchars[j].is_ascii_uppercase() {
            let start = j;
            while j < pchars.len() && pchars[j].is_ascii_uppercase() {
                j += 1;
            }
            if j < pchars.len() && pchars[j].is_ascii_lowercase() && j - start >= 2 {
                parts.push_str(&pchars[start..j - 1].iter().collect::<String>());
                parts.push('_');
                parts.push(pchars[j - 1]);
                // continue from current j (already lowercase char not consumed)
            } else {
                parts.extend(&pchars[start..j]);
            }
            continue;
        }
        parts.push(pchars[j]);
        j += 1;
    }
    let lower = py_lower(&parts);
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in lower.chars() {
        if ch.is_ascii_alphanumeric() {
            cur.push(ch);
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub fn py_is_word_char(ch: char) -> bool {
    is_py_word(ch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_and_tokens_match_python() {
        assert_eq!(slug("  HR-Schema! "), "hr-schema");
        assert_eq!(slug("..."), "unnamed");
        assert_eq!(slug("models_models"), "models_models");
        assert_eq!(tokens("dateOfBirth"), vec!["date", "of", "birth"]);
        assert_eq!(tokens("lastName"), vec!["last", "name"]);
        assert_eq!(tokens("firstName"), vec!["first", "name"]);
        assert_eq!(tokens("ip_address"), vec!["ip", "address"]);
        assert_eq!(tokens("CVFile"), vec!["cv", "file"]);
        assert_eq!(tokens("page_count"), vec!["page", "count"]);
    }
}
