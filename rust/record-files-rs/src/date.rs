//! Python-compatible ISO date handling and local/UTC time helpers.

use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    pub year: i32,
    pub month: u32,
    pub day: u32,
}

fn is_leap(year: i32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

pub fn valid_ymd(year: i32, month: u32, day: u32) -> bool {
    (1..=9999).contains(&year)
        && (1..=12).contains(&month)
        && day >= 1
        && day <= days_in_month(year, month)
}

pub fn ymd_to_ord(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year - 1);
    let days_before_year = 365 * y + y / 4 - y / 100 + y / 400;
    const BEFORE: [i32; 13] = [0, 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let mut before = i64::from(BEFORE[month as usize]);
    if month > 2 && is_leap(year) {
        before += 1;
    }
    days_before_year + before + i64::from(day)
}

pub fn ord_to_ymd(ord: i64) -> (i32, u32, u32) {
    let mut lo = 1i64;
    let mut hi = 10001i64;
    while lo + 1 < hi {
        let mid = (lo + hi) / 2;
        if ord >= ymd_to_ord(mid as i32, 1, 1) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let year = lo as i32;
    let mut remaining = ord - ymd_to_ord(year, 1, 1);
    let mut month = 1u32;
    while month < 12 {
        let length = i64::from(days_in_month(year, month));
        if remaining < length {
            break;
        }
        remaining -= length;
        month += 1;
    }
    (year, month, (remaining + 1) as u32)
}

impl Date {
    pub fn from_ymd(year: i32, month: u32, day: u32) -> Option<Self> {
        valid_ymd(year, month, day).then_some(Self { year, month, day })
    }

    pub fn ordinal(self) -> i64 {
        ymd_to_ord(self.year, self.month, self.day)
    }

    pub fn from_ordinal(ord: i64) -> Option<Self> {
        if !(1..=ymd_to_ord(9999, 12, 31)).contains(&ord) {
            return None;
        }
        let (year, month, day) = ord_to_ymd(ord);
        valid_ymd(year, month, day).then_some(Self { year, month, day })
    }

    pub fn add_days(self, days: i64) -> Option<Self> {
        Self::from_ordinal(self.ordinal().checked_add(days)?)
    }

    pub fn days_since(self, other: Self) -> i64 {
        self.ordinal() - other.ordinal()
    }

    pub fn isoformat(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl std::fmt::Display for Date {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.isoformat())
    }
}

fn parse_digits(bytes: &[u8], pos: usize, count: usize) -> Option<(i32, usize)> {
    let mut value = 0i32;
    for offset in 0..count {
        let digit = *bytes.get(pos + offset)?;
        if !digit.is_ascii_digit() {
            return None;
        }
        value = value * 10 + i32::from(digit - b'0');
    }
    Some((value, pos + count))
}

fn weekday(year: i32, month: u32, day: u32) -> i32 {
    ((ymd_to_ord(year, month, day) + 6) % 7) as i32
}

fn iso_to_ymd(iso_year: i32, iso_week: i32, iso_day: i32) -> Option<(i32, u32, u32)> {
    if !(1..=9999).contains(&iso_year) {
        return None;
    }
    if !(1..=53).contains(&iso_week) {
        return None;
    }
    if iso_week == 53 {
        let first_weekday = weekday(iso_year, 1, 1);
        if !(first_weekday == 3 || (first_weekday == 2 && is_leap(iso_year))) {
            return None;
        }
    }
    if !(1..=7).contains(&iso_day) {
        return None;
    }
    let first_day = ymd_to_ord(iso_year, 1, 1);
    let first_weekday = (first_day + 6) % 7;
    let mut week1_monday = first_day - first_weekday;
    if first_weekday > 3 {
        week1_monday += 7;
    }
    let offset = i64::from(iso_week - 1) * 7 + i64::from(iso_day - 1);
    let (y, m, d) = ord_to_ymd(week1_monday + offset);
    if !(1..=9999).contains(&y) {
        return None;
    }
    Some((y, m, d))
}

fn parse_date_part(bytes: &[u8], len: usize) -> Option<(i32, u32, u32)> {
    let (year, mut pos) = parse_digits(bytes, 0, 4)?;
    let uses_separator = bytes.get(pos).copied() == Some(b'-');
    if uses_separator {
        pos += 1;
    }
    if bytes.get(pos).copied() == Some(b'W') {
        pos += 1;
        let (week, next) = parse_digits(bytes, pos, 2)?;
        pos = next;
        let iso_day = if pos < len {
            if uses_separator {
                if bytes.get(pos).copied() != Some(b'-') {
                    return None;
                }
                pos += 1;
            }
            let (day, _) = parse_digits(bytes, pos, 1)?;
            day
        } else {
            1
        };
        return iso_to_ymd(year, week, iso_day);
    }
    let (month, next) = parse_digits(bytes, pos, 2)?;
    pos = next;
    if uses_separator {
        if bytes.get(pos).copied() != Some(b'-') {
            return None;
        }
        pos += 1;
    }
    let (day, _) = parse_digits(bytes, pos, 2)?;
    if !valid_ymd(year, month as u32, day as u32) {
        return None;
    }
    Some((year, month as u32, day as u32))
}

pub fn parse_date_iso(text: &str) -> Option<Date> {
    let bytes = text.as_bytes();
    if !matches!(bytes.len(), 7 | 8 | 10) {
        return None;
    }
    let (year, month, day) = parse_date_part(bytes, bytes.len())?;
    Date::from_ymd(year, month, day)
}

/// Today's date in the local timezone, like Python's datetime.date.today().
pub fn today() -> Date {
    match time::OffsetDateTime::now_local() {
        Ok(dt) => {
            let month = u8::from(dt.month()) as u32;
            Date::from_ymd(dt.year(), month, u32::from(dt.day())).unwrap_or(Date {
                year: 1970,
                month: 1,
                day: 1,
            })
        }
        Err(_) => {
            let dt = time::OffsetDateTime::now_utc();
            let month = u8::from(dt.month()) as u32;
            Date::from_ymd(dt.year(), month, u32::from(dt.day())).unwrap_or(Date {
                year: 1970,
                month: 1,
                day: 1,
            })
        }
    }
}

/// Current UTC time as YYYY-MM-DDTHH:MM:SSZ (seconds precision).
pub fn now_utc_stamp() -> String {
    let dt = time::OffsetDateTime::now_utc();
    let month = u8::from(dt.month());
    let day = dt.day();
    let hour = dt.hour();
    let minute = dt.minute();
    let second = dt.second();
    let mut out = String::new();
    let _ = write!(
        out,
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        month,
        day,
        hour,
        minute,
        second
    );
    out
}

#[derive(Clone, Copy, Debug)]
pub struct Moment {
    pub date: Date,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub microsecond: u32,
    pub offset_seconds: i32,
}

fn parse_time_component(body: &str) -> Option<(u32, u32, u32, u32)> {
    let (clock, frac) = match body.split_once('.') {
        Some((c, f)) => (c, Some(f)),
        None => (body, None),
    };
    let parts: Vec<&str> = clock.split(':').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return None;
    }
    let parse2 = |s: &str| -> Option<u32> {
        if s.is_empty() || s.len() > 2 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    let hour = parse2(parts[0])?;
    let minute = parse2(parts[1])?;
    let second = if parts.len() == 3 {
        parse2(parts[2])?
    } else {
        0
    };
    let microsecond = match frac {
        None => 0,
        Some(f) => {
            if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let mut digits: String = f.chars().take(6).collect();
            while digits.len() < 6 {
                digits.push('0');
            }
            digits.parse().ok()?
        }
    };
    if hour > 23 || minute > 59 || second > 59 || microsecond > 999_999 {
        return None;
    }
    Some((hour, minute, second, microsecond))
}

/// Parse the common Python datetime.fromisoformat forms, requiring or reporting a zone.
pub fn parse_moment(text: &str) -> Option<(Moment, Option<i32>)> {
    let mut tz_pos = None;
    for (i, c) in text.char_indices().skip(10) {
        if matches!(c, 'Z' | 'z' | '+' | '-') {
            tz_pos = Some(i);
            break;
        }
    }
    let (main, tz_text) = match tz_pos {
        Some(pos) => (&text[..pos], Some(&text[pos..])),
        None => (text, None),
    };
    if main.len() < 16 || main.as_bytes()[10] != b'T' && main.as_bytes()[10] != b' ' {
        return None;
    }
    let date = parse_date_iso(&main[..10])?;
    let (hour, minute, second, microsecond) = parse_time_component(&main[11..])?;
    let offset = match tz_text {
        None => None,
        Some(tz) if tz.eq_ignore_ascii_case("Z") => Some(0),
        Some(tz) => {
            let sign = if tz.starts_with('-') { -1i32 } else { 1i32 };
            let rest = &tz[1..];
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.is_empty() || parts.len() > 3 || parts[0].is_empty() {
                return None;
            }
            let h: i32 = parts[0].parse().ok()?;
            let m: i32 = if parts.len() > 1 {
                parts[1].parse().ok()?
            } else {
                0
            };
            let s: i32 = if parts.len() > 2 {
                parts[2].split('.').next().unwrap_or("").parse().ok()?
            } else {
                0
            };
            if h > 23 || m > 59 || s > 59 {
                return None;
            }
            Some(sign * (h * 3600 + m * 60 + s))
        }
    };
    Some((
        Moment {
            date,
            hour,
            minute,
            second,
            microsecond,
            offset_seconds: offset.unwrap_or(0),
        },
        offset,
    ))
}

impl PartialEq for Moment {
    fn eq(&self, other: &Self) -> bool {
        self.instant_micros() == other.instant_micros()
    }
}
impl Eq for Moment {}
impl PartialOrd for Moment {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Moment {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.instant_micros().cmp(&other.instant_micros())
    }
}

impl Moment {
    pub fn isoformat(self) -> String {
        let mut out = format!(
            "{}T{:02}:{:02}:{:02}",
            self.date.isoformat(),
            self.hour,
            self.minute,
            self.second
        );
        use std::fmt::Write as _;
        if self.microsecond != 0 {
            let _ = write!(out, ".{:06}", self.microsecond);
        }
        let abs = self.offset_seconds.abs();
        let sign = if self.offset_seconds < 0 { '-' } else { '+' };
        let _ = write!(out, "{sign}{:02}:{:02}", abs / 3600, (abs % 3600) / 60);
        if abs % 60 != 0 {
            let _ = write!(out, ":{:02}", abs % 60);
        }
        out
    }

    pub fn instant_micros(self) -> i64 {
        let days = i128::from(self.date.ordinal() - 1);
        let local = days * 86_400_000_000i128
            + i128::from(self.hour) * 3_600_000_000
            + i128::from(self.minute) * 60_000_000
            + i128::from(self.second) * 1_000_000
            + i128::from(self.microsecond);
        (local - i128::from(self.offset_seconds) * 1_000_000) as i64
    }

    pub fn add_seconds(self, seconds: f64) -> Option<Moment> {
        let micros = (seconds * 1_000_000.0).round_ties_even() as i64;
        let local = self.instant_micros() + micros + i64::from(self.offset_seconds) * 1_000_000;
        let days = local.div_euclid(86_400_000_000);
        let rem = local.rem_euclid(86_400_000_000);
        let date = Date::from_ordinal(days + 1)?;
        Some(Moment {
            date,
            hour: (rem / 3_600_000_000) as u32,
            minute: ((rem % 3_600_000_000) / 60_000_000) as u32,
            second: ((rem % 60_000_000) / 1_000_000) as u32,
            microsecond: (rem % 1_000_000) as u32,
            offset_seconds: self.offset_seconds,
        })
    }
}

pub fn round2(value: f64) -> f64 {
    (value * 100.0).round_ties_even() / 100.0
}

pub fn now_utc_moment() -> Moment {
    let dt = time::OffsetDateTime::now_utc();
    Moment {
        date: Date::from_ymd(dt.year(), u8::from(dt.month()) as u32, u32::from(dt.day()))
            .unwrap_or(Date {
                year: 1970,
                month: 1,
                day: 1,
            }),
        hour: dt.hour() as u32,
        minute: dt.minute() as u32,
        second: dt.second() as u32,
        microsecond: 0,
        offset_seconds: 0,
    }
}
