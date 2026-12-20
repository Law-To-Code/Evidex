//! The Rust port of `src/evidex/discover/_ids.py`.
//!
//! `slug` and `tokens` split inventory ids and column names the way the Python
//! `re.sub`/`re.split` pipeline does, including Python's whitespace and lower-casing rules.

#![forbid(unsafe_code)]

/// Python's `str.strip()` whitespace: Unicode whitespace plus the four C0 separators.
fn py_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

/// `[a-z0-9_.-]` in the slug regex.
fn is_slug_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-')
}

/// Port of `slug` (`src/evidex/discover/_ids.py:6`).
pub fn slug(text: String) -> Result<String, String> {
    let stripped = text.trim_matches(py_space);
    let lowered = stripped.to_lowercase();
    let mut out = String::with_capacity(lowered.len());
    let mut in_bad = false;
    for c in lowered.chars() {
        if is_slug_char(c) {
            in_bad = false;
            out.push(c);
        } else if !in_bad {
            in_bad = true;
            out.push('_');
        }
    }
    let out = out.trim_matches(|c| matches!(c, '_' | '.' | '-'));
    Ok(if out.is_empty() {
        "unnamed".to_string()
    } else {
        out.to_string()
    })
}

/// Port of `tokens` (`src/evidex/discover/_ids.py:12`).
pub fn tokens(name: String) -> Result<Vec<String>, String> {
    let chars: Vec<char> = name.chars().collect();
    // re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    let mut split1 = String::with_capacity(name.len() + 8);
    for (index, &c) in chars.iter().enumerate() {
        if index > 0 {
            let previous = chars[index - 1];
            if (previous.is_ascii_lowercase() || previous.is_ascii_digit())
                && c.is_ascii_uppercase()
            {
                split1.push('_');
            }
        }
        split1.push(c);
    }
    // re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", parts)
    let chars: Vec<char> = split1.chars().collect();
    let mut parts = String::with_capacity(split1.len() + 8);
    for (index, &c) in chars.iter().enumerate() {
        if index > 0
            && c.is_ascii_uppercase()
            && chars[index - 1].is_ascii_uppercase()
            && chars
                .get(index + 1)
                .is_some_and(|next| next.is_ascii_lowercase())
        {
            parts.push('_');
        }
        parts.push(c);
    }
    let lowered = parts.to_lowercase();
    Ok(lowered
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_string)
        .collect())
}
