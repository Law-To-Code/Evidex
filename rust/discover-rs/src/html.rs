//! Small HTMLParser-compatible tokenizer for forms and site page checks.

pub trait Handler {
    fn handle_starttag(&mut self, tag: &str, attrs: &[(String, Option<String>)], line: u32);
    fn handle_startendtag(&mut self, tag: &str, attrs: &[(String, Option<String>)], line: u32) {
        self.handle_starttag(tag, attrs, line);
        self.handle_endtag(tag, line);
    }
    fn handle_endtag(&mut self, tag: &str, line: u32);
    fn handle_data(&mut self, data: &str, line: u32);
}

fn decode_entity(name: &str) -> Option<&'static str> {
    Some(match name {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        "nbsp" => "\u{a0}",
        "copy" => "\u{a9}",
        "reg" => "\u{ae}",
        "trade" => "\u{2122}",
        "hellip" => "\u{2026}",
        "mdash" => "\u{2014}",
        "ndash" => "\u{2013}",
        "laquo" => "\u{ab}",
        "raquo" => "\u{bb}",
        "lsquo" => "\u{2018}",
        "rsquo" => "\u{2019}",
        "ldquo" => "\u{201c}",
        "rdquo" => "\u{201d}",
        "euro" => "\u{20ac}",
        "pound" => "\u{a3}",
        "yen" => "\u{a5}",
        "cent" => "\u{a2}",
        "sect" => "\u{a7}",
        "deg" => "\u{b0}",
        "plusmn" => "\u{b1}",
        "times" => "\u{d7}",
        "divide" => "\u{f7}",
        "middot" => "\u{b7}",
        "bull" => "\u{2022}",
        "larr" => "\u{2190}",
        "rarr" => "\u{2192}",
        "uarr" => "\u{2191}",
        "darr" => "\u{2193}",
        "eacute" => "\u{e9}",
        "egrave" => "\u{e8}",
        "agrave" => "\u{e0}",
        "ccedil" => "\u{e7}",
        "uuml" => "\u{fc}",
        "ouml" => "\u{f6}",
        "auml" => "\u{e4}",
        "szlig" => "\u{df}",
        "ntilde" => "\u{f1}",
        _ => return None,
    })
}

pub fn unescape_html(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '&' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        // numeric
        if i + 1 < chars.len() && chars[i + 1] == '#' {
            let mut j = i + 2;
            let hex = j < chars.len() && matches!(chars[j], 'x' | 'X');
            if hex {
                j += 1;
            }
            let start = j;
            while j < chars.len()
                && (if hex {
                    chars[j].is_ascii_hexdigit()
                } else {
                    chars[j].is_ascii_digit()
                })
            {
                j += 1;
            }
            if j > start {
                let digits: String = chars[start..j].iter().collect();
                let value = u32::from_str_radix(&digits, if hex { 16 } else { 10 }).ok();
                if j < chars.len() && chars[j] == ';' {
                    j += 1;
                }
                let ch = value.and_then(char::from_u32).unwrap_or('\u{fffd}');
                out.push(ch);
                i = j;
                continue;
            }
        }
        // named
        let mut j = i + 1;
        while j < chars.len() && chars[j].is_ascii_alphanumeric() {
            j += 1;
        }
        if j > i + 1 {
            let name: String = chars[i + 1..j].iter().collect();
            let has_semi = j < chars.len() && chars[j] == ';';
            if has_semi {
                if let Some(rep) = decode_entity(&name) {
                    out.push_str(rep);
                    i = j + 1;
                    continue;
                }
            } else if matches!(
                name.as_str(),
                "amp" | "lt" | "gt" | "quot" | "nbsp" | "copy" | "reg"
            ) {
                if let Some(rep) = decode_entity(&name) {
                    out.push_str(rep);
                    i = j;
                    continue;
                }
            }
        }
        out.push('&');
        i += 1;
    }
    out
}

fn is_html_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{c}')
}

fn read_tag_name(chars: &[char], mut i: usize) -> (String, usize) {
    let start = i;
    while i < chars.len() && !is_html_ws(chars[i]) && !matches!(chars[i], '>' | '/') {
        i += 1;
    }
    let name: String = chars[start..i].iter().collect::<String>().to_lowercase();
    (name, i)
}

fn count_newlines(chars: &[char], from: usize, to: usize) -> u32 {
    chars[from..to].iter().filter(|c| **c == '\n').count() as u32
}

/// Feed a complete HTML text to a handler, mirroring Python HTMLParser events.
pub fn parse_html(text: &str, handler: &mut impl Handler) {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    let mut line: u32 = 1;
    while i < n {
        if chars[i] != '<' {
            let start = i;
            while i < n && chars[i] != '<' {
                i += 1;
            }
            let chunk: String = chars[start..i].iter().collect();
            let data = unescape_html(&chunk);
            handler.handle_data(&data, line);
            line += count_newlines(&chars, start, i);
            continue;
        }
        // '<'
        if i + 1 < n && chars[i + 1] == '!' {
            if i + 3 < n && chars[i + 2] == '-' && chars[i + 3] == '-' {
                let start = i;
                let mut j = i + 4;
                let mut end = n;
                while j + 2 < n {
                    if chars[j] == '-' && chars[j + 1] == '-' && chars[j + 2] == '>' {
                        end = j + 3;
                        break;
                    }
                    j += 1;
                }
                line += count_newlines(&chars, start, end);
                i = end;
                continue;
            }
            let start = i;
            let mut j = i + 2;
            while j < n && chars[j] != '>' {
                j += 1;
            }
            if j < n {
                j += 1;
            }
            line += count_newlines(&chars, start, j);
            i = j;
            continue;
        }
        if i + 1 < n && chars[i + 1] == '?' {
            let start = i;
            let mut j = i + 2;
            while j < n && chars[j] != '>' {
                j += 1;
            }
            if j < n {
                j += 1;
            }
            line += count_newlines(&chars, start, j);
            i = j;
            continue;
        }
        if i + 2 < n && chars[i + 1] == '/' && chars[i + 2].is_ascii_alphabetic() {
            let start_line = line;
            let start = i;
            let mut j = i + 2;
            let (tag, after) = read_tag_name(&chars, j);
            j = after;
            while j < n && chars[j] != '>' {
                j += 1;
            }
            if j < n {
                j += 1;
            }
            line += count_newlines(&chars, start, j);
            i = j;
            handler.handle_endtag(&tag, start_line);
            continue;
        }
        if i + 1 < n && chars[i + 1].is_ascii_alphabetic() {
            let start_line = line;
            let start = i;
            let mut j = i + 1;
            let (tag, after) = read_tag_name(&chars, j);
            j = after;
            let mut attrs: Vec<(String, Option<String>)> = Vec::new();
            let mut self_closing = false;
            loop {
                while j < n && is_html_ws(chars[j]) {
                    j += 1;
                }
                if j >= n {
                    break;
                }
                if chars[j] == '>' {
                    j += 1;
                    break;
                }
                if chars[j] == '/' {
                    if j + 1 < n && chars[j + 1] == '>' {
                        self_closing = true;
                        j += 2;
                        break;
                    }
                    j += 1;
                    continue;
                }
                // attr name
                let name_start = j;
                while j < n && !is_html_ws(chars[j]) && !matches!(chars[j], '=' | '>' | '/') {
                    j += 1;
                }
                if j == name_start {
                    j += 1;
                    continue;
                }
                let name: String = chars[name_start..j]
                    .iter()
                    .collect::<String>()
                    .to_lowercase();
                while j < n && is_html_ws(chars[j]) {
                    j += 1;
                }
                let mut value: Option<String> = None;
                if j < n && chars[j] == '=' {
                    j += 1;
                    while j < n && is_html_ws(chars[j]) {
                        j += 1;
                    }
                    if j < n && matches!(chars[j], '"' | '\'') {
                        let quote = chars[j];
                        j += 1;
                        let vs = j;
                        while j < n && chars[j] != quote {
                            j += 1;
                        }
                        let raw: String = chars[vs..j].iter().collect();
                        value = Some(unescape_html(&raw));
                        if j < n {
                            j += 1;
                        }
                    } else {
                        let vs = j;
                        while j < n && !is_html_ws(chars[j]) && chars[j] != '>' {
                            j += 1;
                        }
                        let raw: String = chars[vs..j].iter().collect();
                        value = Some(unescape_html(&raw));
                    }
                }
                attrs.push((name, value));
            }
            line += count_newlines(&chars, start, j);
            i = j;
            if self_closing {
                handler.handle_startendtag(&tag, &attrs, start_line);
            } else {
                handler.handle_starttag(&tag, &attrs, start_line);
            }
            if !self_closing && matches!(tag.as_str(), "script" | "style") {
                // raw text until matching closing tag (case-insensitive)
                let close = format!("</{tag}");
                let close_chars: Vec<char> = close.chars().collect();
                let mut k = i;
                let mut found = None;
                while k + close_chars.len() <= n {
                    let matches = chars[k..k + close_chars.len()]
                        .iter()
                        .zip(close_chars.iter())
                        .all(|(a, b)| a.to_ascii_lowercase() == *b);
                    if matches {
                        let next = k + close_chars.len();
                        if next == n || matches!(chars[next], '>' | ' ' | '\t' | '\n' | '\r' | '/')
                        {
                            found = Some(k);
                            break;
                        }
                    }
                    k += 1;
                }
                let end = found.unwrap_or(n);
                if end > i {
                    let raw: String = chars[i..end].iter().collect();
                    handler.handle_data(&raw, line);
                    line += count_newlines(&chars, i, end);
                    i = end;
                }
            }
            continue;
        }
        // literal '<'
        handler.handle_data("<", line);
        i += 1;
    }
}
