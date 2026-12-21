//! Strict RFC 3339 UTC timestamp parsing, formatting, and inclusive time-window filtering
//! for `--since-utc` / `--until-utc` forensic queries.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`), zero OS I/O, and zero external datetime crates.

use hwbox_proto::{BootHistoryEntry, DiagnosticFault, DiagnosticScope};

/// Maximum Unix epoch second representable as a canonical 4-digit year RFC 3339 UTC timestamp
/// (`9999-12-31T23:59:59Z`).
pub const MAX_RFC3339_EPOCH_S: i64 = 253_402_300_799;

const SECS_PER_DAY: i64 = 86_400;

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Convert a validated proleptic Gregorian civil date `(year, month 1..=12, day 1..=31)` to
/// signed days since `1970-01-01` using Howard Hinnant's civil-date algorithm.
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let max_day = days_in_month(year, month)?;
    if day == 0 || day > max_day {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.checked_mul(146_097)?
        .checked_add(doe as i64)?
        .checked_sub(719_468)
}

/// Convert Unix epoch seconds to UTC `(year, month, day, hour, minute, second)`.
fn civil_from_epoch(epoch_s: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = epoch_s.div_euclid(SECS_PER_DAY);
    let secs_of_day = epoch_s.rem_euclid(SECS_PER_DAY) as u32;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = y + i64::from(month <= 2);

    (year, month, day, hour, minute, second)
}

fn parse_fixed_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

/// Parse a strict RFC 3339 timestamp into whole Unix UTC epoch seconds.
///
/// Accepted grammar:
/// `YYYY-MM-DD(T|t)HH:MM:SS[.frac](Z|z|+HH:MM|-HH:MM)`
///
/// Rules and validation:
/// - Lowercase `t` and `z` are accepted per RFC 3339 Section 5.6.
/// - Calendar dates are strictly validated (leap years, 400/100/4 rules, exact days per month).
/// - Time fields validate `00..=23`, `00..=59`, and `00..=60`; leap second `60` is accepted per
///   RFC 3339 and deterministically clamped to `59` for second-granularity Unix epoch alignment.
/// - Fractional seconds (`.` followed by one or more ASCII digits) are validated and truncated to
///   whole seconds.
/// - Explicit timezone designator (`Z`, `z`, `+HH:MM`, or `-HH:MM` with `00..=23` and `00..=59`)
///   is mandatory; naive timestamps, timezone abbreviations (e.g. `CST`, `UTC`), compact offsets
///   without colon, surrounding whitespace, trailing junk, and empty strings are rejected.
/// - Computed UTC epoch must be within `0..=MAX_RFC3339_EPOCH_S` (`1970-01-01T00:00:00Z` through
///   `9999-12-31T23:59:59Z`); pre-1970 timestamps and range overflows are rejected.
pub fn parse_rfc3339_utc(s: &str) -> Result<i64, String> {
    if s.is_empty() {
        return Err("empty RFC3339 timestamp".to_string());
    }
    if !s.is_ascii() {
        return Err("RFC3339 timestamp must contain only ASCII characters".to_string());
    }
    if s.as_bytes().first().is_some_and(u8::is_ascii_whitespace)
        || s.as_bytes().last().is_some_and(u8::is_ascii_whitespace)
    {
        return Err(
            "RFC3339 timestamp must not contain leading or trailing whitespace".to_string(),
        );
    }

    let b = s.as_bytes();
    // Minimum valid RFC3339 timestamp: "YYYY-MM-DDTHH:MM:SSZ" (20 bytes).
    if b.len() < 20 {
        return Err(format!(
            "invalid RFC3339 timestamp '{s}': expected YYYY-MM-DDTHH:MM:SS(Z|+/-HH:MM)"
        ));
    }

    if b[4] != b'-' || b[7] != b'-' {
        return Err(format!(
            "invalid RFC3339 date separator in '{s}': expected YYYY-MM-DD"
        ));
    }
    if !matches!(b[10], b'T' | b't') {
        return Err(format!(
            "invalid RFC3339 date/time separator in '{s}': expected 'T' or 't'"
        ));
    }
    if b[13] != b':' || b[16] != b':' {
        return Err(format!(
            "invalid RFC3339 time separator in '{s}': expected HH:MM:SS"
        ));
    }

    let year = i64::from(
        parse_fixed_digits(&b[0..4])
            .ok_or_else(|| format!("invalid year in RFC3339 timestamp '{s}'"))?,
    );
    let month = parse_fixed_digits(&b[5..7])
        .ok_or_else(|| format!("invalid month in RFC3339 timestamp '{s}'"))?;
    let day = parse_fixed_digits(&b[8..10])
        .ok_or_else(|| format!("invalid day in RFC3339 timestamp '{s}'"))?;
    let hour = parse_fixed_digits(&b[11..13])
        .ok_or_else(|| format!("invalid hour in RFC3339 timestamp '{s}'"))?;
    let minute = parse_fixed_digits(&b[14..16])
        .ok_or_else(|| format!("invalid minute in RFC3339 timestamp '{s}'"))?;
    let second = parse_fixed_digits(&b[17..19])
        .ok_or_else(|| format!("invalid second in RFC3339 timestamp '{s}'"))?;

    if !(1..=12).contains(&month) {
        return Err(format!("month {month:02} out of range 01..=12 in '{s}'"));
    }
    let max_day = days_in_month(year, month).unwrap_or(0);
    if day == 0 || day > max_day {
        return Err(format!(
            "calendar date {year:04}-{month:02}-{day:02} does not exist in '{s}'"
        ));
    }
    if hour > 23 {
        return Err(format!("hour {hour:02} out of range 00..=23 in '{s}'"));
    }
    if minute > 59 {
        return Err(format!("minute {minute:02} out of range 00..=59 in '{s}'"));
    }
    if second > 60 {
        return Err(format!("second {second:02} out of range 00..=60 in '{s}'"));
    }

    let mut pos = 19usize;
    if pos < b.len() && b[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == frac_start {
            return Err(format!(
                "invalid fractional seconds in RFC3339 timestamp '{s}': expected at least one digit after '.'"
            ));
        }
    }

    if pos >= b.len() {
        return Err(format!(
            "missing timezone offset in RFC3339 timestamp '{s}': naive timestamps are not allowed"
        ));
    }

    let tz_offset_s: i64 = match b[pos] {
        b'Z' | b'z' => {
            if pos + 1 != b.len() {
                return Err(format!(
                    "unexpected trailing characters '{}' in RFC3339 timestamp '{s}'",
                    &s[pos + 1..]
                ));
            }
            0
        }
        b'+' | b'-' => {
            let sign = if b[pos] == b'+' { 1i64 } else { -1i64 };
            let tz = &b[pos + 1..];
            if tz.len() != 5 || tz[2] != b':' {
                return Err(format!(
                    "invalid timezone offset '{}' in RFC3339 timestamp '{s}': expected +/-HH:MM with no trailing characters",
                    &s[pos..]
                ));
            }
            let tz_h = parse_fixed_digits(&tz[0..2])
                .ok_or_else(|| format!("invalid timezone hour in RFC3339 timestamp '{s}'"))?;
            let tz_m = parse_fixed_digits(&tz[3..5])
                .ok_or_else(|| format!("invalid timezone minute in RFC3339 timestamp '{s}'"))?;
            if tz_h > 23 {
                return Err(format!(
                    "timezone offset hour {tz_h:02} out of range 00..=23 in '{s}'"
                ));
            }
            if tz_m > 59 {
                return Err(format!(
                    "timezone offset minute {tz_m:02} out of range 00..=59 in '{s}'"
                ));
            }
            sign * (i64::from(tz_h) * 3_600 + i64::from(tz_m) * 60)
        }
        _ => {
            return Err(format!(
                "invalid timezone designator '{}' in RFC3339 timestamp '{s}': expected 'Z', 'z', '+HH:MM', or '-HH:MM'",
                &s[pos..]
            ));
        }
    };

    let days = days_from_civil(year, month, day)
        .ok_or_else(|| format!("invalid calendar date in RFC3339 timestamp '{s}'"))?;
    let clamped_sec = second.min(59);
    let local_s = days
        .checked_mul(SECS_PER_DAY)
        .and_then(|d| {
            d.checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(clamped_sec))
        })
        .ok_or_else(|| format!("timestamp arithmetic overflow in '{s}'"))?;
    let epoch_s = local_s
        .checked_sub(tz_offset_s)
        .ok_or_else(|| format!("timestamp timezone adjustment overflow in '{s}'"))?;

    if epoch_s < 0 {
        return Err(format!(
            "timestamp '{s}' precedes Unix epoch (1970-01-01T00:00:00Z)"
        ));
    }
    if epoch_s > MAX_RFC3339_EPOCH_S {
        return Err(format!(
            "timestamp '{s}' exceeds maximum RFC3339 UTC bound (9999-12-31T23:59:59Z)"
        ));
    }

    Ok(epoch_s)
}

/// Format Unix epoch seconds as canonical RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_rfc3339_utc(epoch_s: i64) -> String {
    let (year, month, day, hour, minute, second) = civil_from_epoch(epoch_s);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Format Unix epoch seconds for `journalctl --since` / `--until` (`YYYY-MM-DD HH:MM:SS UTC`),
/// compatible with EL7 `systemd 219` as well as modern `systemd` versions.
pub fn format_journalctl_utc(epoch_s: i64) -> String {
    let (year, month, day, hour, minute, second) = civil_from_epoch(epoch_s);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// Parse an optional trailing UTC/numeric timezone suffix for lenient log timestamp parsing.
///
/// Accepts:
/// - Empty suffix -> `Some(0)` (caller-assumed UTC for bare log timestamps such as IPMI SEL or
///   legacy `rasdaemon` rows)
/// - `Z` / `z` / `UTC` / `GMT` (case-insensitive) -> `Some(0)`
/// - `+HH:MM`, `-HH:MM`, `+HHMM`, `-HHMM` (validated `00..=23`, `00..=59`) -> signed offset seconds
///
/// Rejects ambiguous timezone abbreviations (e.g. `CST`) and any trailing junk.
fn parse_lenient_tz_suffix(raw_tz: &str) -> Option<i64> {
    let tz = raw_tz.trim();
    if tz.is_empty()
        || tz.eq_ignore_ascii_case("Z")
        || tz.eq_ignore_ascii_case("UTC")
        || tz.eq_ignore_ascii_case("GMT")
    {
        return Some(0);
    }

    let b = tz.as_bytes();
    let sign = match *b.first()? {
        b'+' => 1i64,
        b'-' => -1i64,
        _ => return None,
    };
    let rest = &b[1..];
    let (tz_h, tz_m) = if rest.len() == 5 && rest[2] == b':' {
        (
            parse_fixed_digits(&rest[0..2])?,
            parse_fixed_digits(&rest[3..5])?,
        )
    } else if rest.len() == 4 {
        (
            parse_fixed_digits(&rest[0..2])?,
            parse_fixed_digits(&rest[2..4])?,
        )
    } else {
        return None;
    };
    if tz_h > 23 || tz_m > 59 {
        return None;
    }
    Some(sign * (i64::from(tz_h) * 3_600 + i64::from(tz_m) * 60))
}

fn assemble_utc_epoch(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    tz_offset_s: i64,
) -> Option<i64> {
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    let clamped_sec = second.min(59);
    let local_s = days
        .checked_mul(SECS_PER_DAY)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(clamped_sec))?;
    let epoch_s = local_s.checked_sub(tz_offset_s)?;
    if !(0..=MAX_RFC3339_EPOCH_S).contains(&epoch_s) {
        return None;
    }
    Some(epoch_s)
}

/// Parse `HH:MM:SS[.frac][ ][tz]` returning `(hour, minute, second, tz_offset_s)`.
fn parse_hms_and_tz(s: &str) -> Option<(u32, u32, u32, i64)> {
    let b = s.as_bytes();
    if b.len() < 8 || b[2] != b':' || b[5] != b':' {
        return None;
    }
    let hour = parse_fixed_digits(&b[0..2])?;
    let minute = parse_fixed_digits(&b[3..5])?;
    let second = parse_fixed_digits(&b[6..8])?;

    let mut pos = 8usize;
    if pos < b.len() && b[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == frac_start {
            return None;
        }
    }

    let tz_offset_s = parse_lenient_tz_suffix(&s[pos..])?;
    Some((hour, minute, second, tz_offset_s))
}

/// Parse timestamp strings emitted across `hwbox` diagnostic records into Unix UTC epoch seconds.
///
/// Supported formats:
/// - Strict RFC 3339 (`YYYY-MM-DDTHH:MM:SS[.frac](Z|z|+HH:MM|-HH:MM)`)
/// - ISO-8601 / `rasdaemon` / `journalctl` (`YYYY-MM-DD[T|t| ]HH:MM:SS[.frac][ ][Z|UTC|GMT|±HHMM|±HH:MM]`)
/// - IPMI SEL UTC (`MM/DD/YYYY HH:MM:SS[.frac][ ][Z|UTC|GMT|±HHMM|±HH:MM]` or `YYYY/MM/DD ...`)
///
/// Returns `None` for unparseable strings, invalid calendar dates, ambiguous timezone
/// abbreviations (such as `CST`), yearless RFC 3164 strings, monotonic `dmesg` offsets, or
/// pre-1970 values.
pub fn parse_timestamp_utc(ts: &str) -> Option<i64> {
    let s = ts.trim();
    if s.is_empty() || !s.is_ascii() {
        return None;
    }

    // 1. Strict RFC 3339 fast path.
    if let Ok(epoch_s) = parse_rfc3339_utc(s) {
        return Some(epoch_s);
    }

    let b = s.as_bytes();

    // 2. ISO-8601 / rasdaemon / journalctl: `YYYY-MM-DD[T|t| ]HH:MM:SS...`
    if b.len() >= 19 && b[4] == b'-' && b[7] == b'-' && matches!(b[10], b'T' | b't' | b' ') {
        let year = i64::from(parse_fixed_digits(&b[0..4])?);
        let month = parse_fixed_digits(&b[5..7])?;
        let day = parse_fixed_digits(&b[8..10])?;
        let time_part = if b[10] == b' ' {
            s[11..].trim_start()
        } else {
            &s[11..]
        };
        let (hour, minute, second, tz_offset_s) = parse_hms_and_tz(time_part)?;
        return assemble_utc_epoch(year, month, day, hour, minute, second, tz_offset_s);
    }

    // 3. IPMI SEL UTC: `MM/DD/YYYY HH:MM:SS...` (also tolerates `YYYY/MM/DD HH:MM:SS...`).
    if let Some((date_part, rest)) = s.split_once(' ') {
        let time_part = rest.trim_start();
        if let Some((a, bc)) = date_part.split_once('/') {
            let (b_part, c) = bc.split_once('/')?;
            let (year, month, day) = if a.len() == 4
                && (1..=2).contains(&b_part.len())
                && (1..=2).contains(&c.len())
            {
                (
                    i64::from(parse_fixed_digits(a.as_bytes())?),
                    parse_fixed_digits(b_part.as_bytes())?,
                    parse_fixed_digits(c.as_bytes())?,
                )
            } else if c.len() == 4 && (1..=2).contains(&a.len()) && (1..=2).contains(&b_part.len())
            {
                (
                    i64::from(parse_fixed_digits(c.as_bytes())?),
                    parse_fixed_digits(a.as_bytes())?,
                    parse_fixed_digits(b_part.as_bytes())?,
                )
            } else {
                return None;
            };
            let (hour, minute, second, tz_offset_s) = parse_hms_and_tz(time_part)?;
            return assemble_utc_epoch(year, month, day, hour, minute, second, tz_offset_s);
        }
    }

    None
}

/// Inclusive UTC time window `[since_utc_s, until_utc_s]` for forensic boot and fault filtering.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TimeWindow {
    pub since_utc_s: Option<i64>,
    pub until_utc_s: Option<i64>,
}

impl TimeWindow {
    /// Construct a validated [`TimeWindow`] from optional strict RFC 3339 `--since-utc` and
    /// `--until-utc` strings.
    ///
    /// Enforces `since_utc_s <= until_utc_s` when both bounds are supplied (`since == until` is
    /// permitted and represents a single-second inclusive point window).
    pub fn from_rfc3339(since: Option<&str>, until: Option<&str>) -> Result<Self, String> {
        let since_utc_s = match since {
            Some(raw) => Some(
                parse_rfc3339_utc(raw).map_err(|e| format!("invalid --since-utc value: {e}"))?,
            ),
            None => None,
        };
        let until_utc_s = match until {
            Some(raw) => Some(
                parse_rfc3339_utc(raw).map_err(|e| format!("invalid --until-utc value: {e}"))?,
            ),
            None => None,
        };

        if let (Some(s), Some(u)) = (since_utc_s, until_utc_s) {
            if s > u {
                return Err(format!(
                    "invalid time window: --since-utc ({}) must be <= --until-utc ({})",
                    format_rfc3339_utc(s),
                    format_rfc3339_utc(u),
                ));
            }
        }

        Ok(Self {
            since_utc_s,
            until_utc_s,
        })
    }

    /// Returns `true` when at least one bound (`since_utc_s` or `until_utc_s`) is set.
    pub fn is_active(&self) -> bool {
        self.since_utc_s.is_some() || self.until_utc_s.is_some()
    }

    /// Canonical RFC 3339 UTC representation of `since_utc_s`, if set.
    pub fn since_rfc3339(&self) -> Option<String> {
        self.since_utc_s.map(format_rfc3339_utc)
    }

    /// Canonical RFC 3339 UTC representation of `until_utc_s`, if set.
    pub fn until_rfc3339(&self) -> Option<String> {
        self.until_utc_s.map(format_rfc3339_utc)
    }

    /// Resolve the effective lower bound (Unix UTC seconds) given `now_utc_s` and `--since-days`.
    ///
    /// Precedence rules:
    /// 1. Explicit `--since-utc` (`self.since_utc_s == Some(s)`) always overrides `--since-days`.
    /// 2. When neither `--since-utc` nor `--until-utc` is set, returns
    ///    `Some(now_utc_s.saturating_sub(i64::from(since_days) * 86_400))`.
    /// 3. When only `--until-utc` is set without `--since-utc`, returns `None` so an implicit
    ///    default `--since-days` never silently clips historical queries before `until_utc`.
    ///    Callers that explicitly want `--since-days` applied as a fallback lower bound can use
    ///    [`Self::with_fallback_since_days`].
    pub fn effective_since_s(&self, now_utc_s: i64, since_days: u32) -> Option<i64> {
        if let Some(since) = self.since_utc_s {
            Some(since)
        } else if self.until_utc_s.is_some() {
            None
        } else {
            Some(now_utc_s.saturating_sub(i64::from(since_days).saturating_mul(SECS_PER_DAY)))
        }
    }

    /// Return a copy of this window with `since_utc_s` populated from
    /// `now_utc_s.saturating_sub(i64::from(since_days) * 86_400)` whenever `since_utc_s` is
    /// `None` (explicit `since_utc_s` always takes precedence; `until_utc_s` is preserved).
    pub fn with_fallback_since_days(&self, now_utc_s: i64, since_days: u32) -> Self {
        let since_utc_s = self.since_utc_s.or_else(|| {
            Some(now_utc_s.saturating_sub(i64::from(since_days).saturating_mul(SECS_PER_DAY)))
        });
        Self {
            since_utc_s,
            until_utc_s: self.until_utc_s,
        }
    }

    /// Returns `true` if `epoch_s` falls within the inclusive window `[since_utc_s, until_utc_s]`.
    pub fn contains_epoch(&self, epoch_s: i64) -> bool {
        if let Some(since) = self.since_utc_s {
            if epoch_s < since {
                return false;
            }
        }
        if let Some(until) = self.until_utc_s {
            if epoch_s > until {
                return false;
            }
        }
        true
    }

    /// Parse `ts` (RFC 3339, ISO-8601, `rasdaemon`, or IPMI SEL `MM/DD/YYYY HH:MM:SS` UTC) and
    /// check whether it falls within this window. Returns `None` if `ts` is unparseable.
    pub fn contains_timestamp_str(&self, ts: &str) -> Option<bool> {
        let epoch_s = parse_timestamp_utc(ts)?;
        Some(self.contains_epoch(epoch_s))
    }

    /// Returns `true` if the time span `[start_s, end_s]` overlaps this inclusive window.
    ///
    /// Designed for skipping historical boots completely outside the window:
    /// - `(Some(s), Some(e))`: closed interval `[min(s, e), max(s, e)]`.
    /// - `(Some(s), None)`: open-ended interval `[s, +inf)` (e.g. a still-running current boot).
    /// - `(None, Some(e))`: open-start interval `(-inf, e]`.
    /// - `(None, None)`: unknown span `(-inf, +inf)` (conservatively retained unless the window
    ///   itself is empty, i.e. `since > until`).
    pub fn overlaps_span(&self, start_s: Option<i64>, end_s: Option<i64>) -> bool {
        if let (Some(w_since), Some(w_until)) = (self.since_utc_s, self.until_utc_s) {
            if w_since > w_until {
                return false;
            }
        }
        if !self.is_active() {
            return true;
        }

        let (span_start, span_end) = match (start_s, end_s) {
            (Some(s), Some(e)) if s > e => (Some(e), Some(s)),
            other => other,
        };

        if let (Some(w_since), Some(hi)) = (self.since_utc_s, span_end) {
            if hi < w_since {
                return false;
            }
        }
        if let (Some(w_until), Some(lo)) = (self.until_utc_s, span_start) {
            if lo > w_until {
                return false;
            }
        }
        true
    }

    /// Filter a boot history list to boots whose `[start_utc, end_utc]` span overlaps this window.
    ///
    /// Returns `boots` unchanged when `!self.is_active()`.
    pub fn filter_boot_history(&self, boots: Vec<BootHistoryEntry>) -> Vec<BootHistoryEntry> {
        if !self.is_active() {
            return boots;
        }
        boots
            .into_iter()
            .filter(|boot| {
                let start_s = boot.start_utc.as_deref().and_then(parse_timestamp_utc);
                let end_s = boot.end_utc.as_deref().and_then(parse_timestamp_utc);
                self.overlaps_span(start_s, end_s)
            })
            .collect()
    }

    /// Returns `true` if a raw collector signal with optional `timestamp` and `scope` should be
    /// accepted into the timeline under this time window.
    ///
    /// Rules when `self.is_active()`:
    /// - Empty window (`since > until`): always returns `false`.
    /// - Timestamped signals (`Some(ts)` with non-empty text): kept iff `ts` parses as UTC and
    ///   falls within `[since_utc_s, until_utc_s]`. Unparseable non-empty timestamps are rejected.
    /// - Untimed signals (`None` or blank): kept for live point-in-time `CurrentBoot` counters
    ///   (e.g. `edac_sysfs`, `pcie_aer_sysfs`, `thermal_sysfs`, `amd_gpu`, `kernel_taint`) and
    ///   `FirmwarePersistent` static counters (e.g. NVMe/SATA SMART, NVIDIA ECC, AMD VRAM bad
    ///   pages, pre-init BMC SEL), and dropped for untimed historical (`PreviousBoot` /
    ///   `PreInstallHistory`) records.
    pub fn allows_raw_signal(&self, timestamp: Option<&str>, scope: DiagnosticScope) -> bool {
        if !self.is_active() {
            return true;
        }
        if matches!(
            (self.since_utc_s, self.until_utc_s),
            (Some(s), Some(u)) if s > u
        ) {
            return false;
        }
        match timestamp.map(str::trim).filter(|s| !s.is_empty()) {
            Some(ts) => parse_timestamp_utc(ts).is_some_and(|epoch| self.contains_epoch(epoch)),
            None => matches!(
                scope,
                DiagnosticScope::CurrentBoot | DiagnosticScope::FirmwarePersistent
            ),
        }
    }

    /// Filter a unified diagnostic fault timeline against this time window.
    ///
    /// Rules when `self.is_active()`:
    /// - Timestamped faults: kept if at least one of `first_seen_at` / `last_seen_at` parses and
    ///   the resulting span overlaps `[since_utc_s, until_utc_s]` (single parsed bound is tested
    ///   as a point timestamp `[t, t]`).
    /// - Untimed `DiagnosticScope::CurrentBoot` live point-in-time counters (`edac_sysfs`,
    ///   `pcie_aer_sysfs`, `thermal_sysfs`, `amd_gpu`, `kernel_taint`) and
    ///   `DiagnosticScope::FirmwarePersistent` static counters (NVMe/SATA SMART wear counters,
    ///   GPU persistent retired pages) with `first_seen_at.is_none() && last_seen_at.is_none()`:
    ///   kept because they have no wall-clock timestamp and are required for `--since-baseline`
    ///   counter delta evaluation.
    /// - All other faults (including timestamped BMC SEL, journald, syslog, rasdaemon, mcelog, or
    ///   GPU Xid faults outside the window, and untimed historical `PreviousBoot` /
    ///   `PreInstallHistory` entries): dropped.
    ///
    /// Returns `faults` unchanged when `!self.is_active()`.
    pub fn filter_fault_timeline(&self, faults: Vec<DiagnosticFault>) -> Vec<DiagnosticFault> {
        if !self.is_active() {
            return faults;
        }
        let window_empty = matches!(
            (self.since_utc_s, self.until_utc_s),
            (Some(s), Some(u)) if s > u
        );
        if window_empty {
            return Vec::new();
        }

        faults
            .into_iter()
            .filter(|fault| {
                let first_s = fault.first_seen_at.as_deref().and_then(parse_timestamp_utc);
                let last_s = fault.last_seen_at.as_deref().and_then(parse_timestamp_utc);
                match (first_s, last_s) {
                    (Some(first), Some(last)) => self.overlaps_span(Some(first), Some(last)),
                    (Some(ts), None) | (None, Some(ts)) => self.contains_epoch(ts),
                    (None, None) => {
                        matches!(
                            fault.scope,
                            DiagnosticScope::CurrentBoot | DiagnosticScope::FirmwarePersistent
                        ) && fault.first_seen_at.is_none()
                            && fault.last_seen_at.is_none()
                    }
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_proto::{DiagnosticCategory, DiagnosticSeverity};

    fn make_boot(
        boot_offset: i32,
        start_utc: Option<&str>,
        end_utc: Option<&str>,
    ) -> BootHistoryEntry {
        BootHistoryEntry {
            boot_offset,
            boot_id: Some(format!("boot-{boot_offset}")),
            start_utc: start_utc.map(str::to_string),
            end_utc: end_utc.map(str::to_string),
            clean_shutdown: Some(true),
            source: "journald".to_string(),
        }
    }

    fn make_fault(
        id: &str,
        scope: DiagnosticScope,
        source: &str,
        first_seen_at: Option<&str>,
        last_seen_at: Option<&str>,
    ) -> DiagnosticFault {
        DiagnosticFault {
            id: id.to_string(),
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Critical,
            scope,
            boot_id: None,
            boot_offset: None,
            source: source.to_string(),
            corroborating_sources: Vec::new(),
            first_seen_at: first_seen_at.map(str::to_string),
            last_seen_at: last_seen_at.map(str::to_string),
            count: 1,
            summary: format!("fault {id}"),
            raw_excerpt: format!("excerpt {id}"),
            probable_cause: "cause".to_string(),
            suggested_action: "action".to_string(),
        }
    }

    #[test]
    fn parse_and_format_rfc3339_utc_offsets_and_rollovers() {
        assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_journalctl_utc(0), "1970-01-01 00:00:00 UTC");

        // Lowercase t/z per RFC 3339
        let lower = parse_rfc3339_utc("2026-12-15t08:09:10z").unwrap();
        let upper = parse_rfc3339_utc("2026-12-15T08:09:10Z").unwrap();
        assert_eq!(lower, upper);
        assert_eq!(format_rfc3339_utc(lower), "2026-12-15T08:09:10Z");
        assert_eq!(format_journalctl_utc(lower), "2026-12-15 08:09:10 UTC");

        // Positive offset +09:00 same-day conversion
        let jst_eoy = parse_rfc3339_utc("2026-12-31T23:59:59+09:00").unwrap();
        assert_eq!(format_rfc3339_utc(jst_eoy), "2026-12-31T14:59:59Z");
        assert_eq!(format_journalctl_utc(jst_eoy), "2026-12-31 14:59:59 UTC");

        // Positive offset +09:00 crossing year rollover backward into 2025
        let jst_new_year = parse_rfc3339_utc("2026-01-01T00:30:00+09:00").unwrap();
        assert_eq!(format_rfc3339_utc(jst_new_year), "2025-12-31T15:30:00Z");

        // Negative offset -05:00 crossing midnight/year forward into 2027
        let est_eoy = parse_rfc3339_utc("2026-12-31T20:15:30-05:00").unwrap();
        assert_eq!(format_rfc3339_utc(est_eoy), "2027-01-01T01:15:30Z");

        // Negative zero offset -00:00 and +00:00
        let z_minus = parse_rfc3339_utc("2026-06-15T12:34:56-00:00").unwrap();
        let z_plus = parse_rfc3339_utc("2026-06-15T12:34:56+00:00").unwrap();
        let z_canon = parse_rfc3339_utc("2026-06-15T12:34:56Z").unwrap();
        assert_eq!(z_minus, z_canon);
        assert_eq!(z_plus, z_canon);

        // Leap year 2024-02-29 and century leap year 2000-02-29
        let leap_2024 = parse_rfc3339_utc("2024-02-29T00:00:00Z").unwrap();
        assert_eq!(leap_2024, 1_709_164_800);
        assert_eq!(format_rfc3339_utc(leap_2024), "2024-02-29T00:00:00Z");
        assert_eq!(format_journalctl_utc(leap_2024), "2024-02-29 00:00:00 UTC");
        assert_eq!(
            format_rfc3339_utc(leap_2024 + 86_400),
            "2024-03-01T00:00:00Z"
        );

        let leap_2000 = parse_rfc3339_utc("2000-02-29T23:59:59Z").unwrap();
        assert_eq!(format_rfc3339_utc(leap_2000), "2000-02-29T23:59:59Z");
        assert_eq!(format_rfc3339_utc(leap_2000 + 1), "2000-03-01T00:00:00Z");

        // Fractional seconds (truncated to whole second)
        let frac1 = parse_rfc3339_utc("2026-12-15T08:09:10.5Z").unwrap();
        let frac9 = parse_rfc3339_utc("2026-12-15T08:09:10.123456789Z").unwrap();
        let frac_tz = parse_rfc3339_utc("2026-12-15T17:09:10.999999+09:00").unwrap();
        assert_eq!(frac1, upper);
        assert_eq!(frac9, upper);
        assert_eq!(frac_tz, upper);

        // Leap second 60 clamped deterministically to 59
        let leap_sec = parse_rfc3339_utc("2026-12-31T23:59:60Z").unwrap();
        let sec_59 = parse_rfc3339_utc("2026-12-31T23:59:59Z").unwrap();
        assert_eq!(leap_sec, sec_59);

        // Upper boundary 9999-12-31T23:59:59Z
        let max_ts = parse_rfc3339_utc("9999-12-31T23:59:59Z").unwrap();
        assert_eq!(max_ts, MAX_RFC3339_EPOCH_S);
        assert_eq!(format_rfc3339_utc(max_ts), "9999-12-31T23:59:59Z");
    }

    #[test]
    fn parse_rfc3339_utc_rejects_malformed_naive_invalid_dates_and_overflow() {
        let invalid_cases = [
            "",
            "   ",
            "2026-12-15",
            "2026-12-15T12:00Z",
            "2026-12-15T12:00:00",           // naive (no timezone)
            "2026-12-15 12:00:00Z",          // space separator instead of T/t
            "2026-12-15T12:00:00 CST",       // ambiguous timezone abbreviation
            "2026-12-15T12:00:00CST",        // ambiguous timezone abbreviation
            "2026-12-15T12:00:00 UTC",       // non-RFC3339 timezone label
            "2026-12-15T12:00:00+0900",      // missing colon in offset
            "2026-12-15T12:00:00+09",        // truncated offset
            "2026-12-15T12:00:00Z trailing", // trailing junk
            "2026-12-15T12:00:00Z!",         // trailing punctuation
            "2026-12-15T12:00:00+09:00x",    // trailing junk after offset
            " 2026-12-15T12:00:00Z",         // leading whitespace
            "2026-12-15T12:00:00Z ",         // trailing whitespace
            "2026-12-15T12:00:00.Z",         // missing fractional digits
            "2026-12-15T12:00:00,123Z",      // comma fraction
            "2025-02-29T00:00:00Z",          // non-leap year Feb 29
            "2100-02-29T00:00:00Z",          // century non-leap year Feb 29
            "2026-04-31T00:00:00Z",          // April 31
            "2026-00-10T00:00:00Z",          // month 00
            "2026-13-01T00:00:00Z",          // month 13
            "2026-01-00T00:00:00Z",          // day 00
            "2026-12-15T24:00:00Z",          // hour 24
            "2026-12-15T12:60:00Z",          // minute 60
            "2026-12-15T12:00:61Z",          // second 61
            "2026-12-15T12:00:00+24:00",     // tz hour 24
            "2026-12-15T12:00:00-24:00",     // tz hour -24
            "2026-12-15T12:00:00+00:60",     // tz minute 60
            "1969-12-31T23:59:59Z",          // pre-1970
            "1970-01-01T00:30:00+09:00",     // pre-1970 after TZ conversion
            "9999-12-31T23:59:59-01:00",     // overflows year 9999 UTC bound
        ];
        for bad in invalid_cases {
            assert!(
                parse_rfc3339_utc(bad).is_err(),
                "expected parse_rfc3339_utc to reject {bad:?}"
            );
        }
    }

    #[test]
    fn time_window_validation_boundaries_and_precedence() {
        // since > until rejected
        let err =
            TimeWindow::from_rfc3339(Some("2026-12-15T10:00:01Z"), Some("2026-12-15T10:00:00Z"))
                .unwrap_err();
        assert!(err.contains("must be <="), "unexpected error: {err}");

        // since == until accepted and matches exact second only
        let point = TimeWindow::from_rfc3339(
            Some("2026-12-15T19:00:00+09:00"),
            Some("2026-12-15T10:00:00Z"),
        )
        .expect("equal point window");
        assert!(point.is_active());
        assert_eq!(
            point.since_rfc3339().as_deref(),
            Some("2026-12-15T10:00:00Z")
        );
        assert_eq!(
            point.until_rfc3339().as_deref(),
            Some("2026-12-15T10:00:00Z")
        );
        let t = point.since_utc_s.unwrap();
        assert!(!point.contains_epoch(t - 1));
        assert!(point.contains_epoch(t));
        assert!(!point.contains_epoch(t + 1));

        // Precedence of effective_since_s and with_fallback_since_days
        let now = parse_rfc3339_utc("2026-12-21T00:00:00Z").unwrap();
        let expected_30d = now - 30 * 86_400;

        let inactive = TimeWindow::default();
        assert!(!inactive.is_active());
        assert_eq!(inactive.effective_since_s(now, 30), Some(expected_30d));
        let fb_inactive = inactive.with_fallback_since_days(now, 30);
        assert_eq!(fb_inactive.since_utc_s, Some(expected_30d));
        assert_eq!(fb_inactive.until_utc_s, None);

        let only_since = TimeWindow::from_rfc3339(Some("2026-12-01T00:00:00Z"), None).unwrap();
        let dec01 = parse_rfc3339_utc("2026-12-01T00:00:00Z").unwrap();
        assert_eq!(only_since.effective_since_s(now, 30), Some(dec01));
        assert_eq!(
            only_since.with_fallback_since_days(now, 30).since_utc_s,
            Some(dec01)
        );

        let only_until = TimeWindow::from_rfc3339(None, Some("2026-11-01T00:00:00Z")).unwrap();
        assert_eq!(
            only_until.effective_since_s(now, 30),
            None,
            "only --until-utc must not impose implicit --since-days cutoff"
        );
        let fb_until = only_until.with_fallback_since_days(now, 30);
        assert_eq!(fb_until.since_utc_s, Some(expected_30d));
        assert_eq!(fb_until.until_utc_s, only_until.until_utc_s);
    }

    #[test]
    fn contains_timestamp_str_parses_rfc3339_iso_rasdaemon_and_ipmi_sel() {
        let win =
            TimeWindow::from_rfc3339(Some("2026-12-14T14:00:00Z"), Some("2026-12-14T23:00:00Z"))
                .unwrap();

        // RFC 3339 inside and outside
        assert_eq!(
            win.contains_timestamp_str("2026-12-14T14:00:00Z"),
            Some(true)
        );
        assert_eq!(
            win.contains_timestamp_str("2026-12-14T23:00:00Z"),
            Some(true)
        );
        assert_eq!(
            win.contains_timestamp_str("2026-12-14T13:59:59Z"),
            Some(false)
        );
        assert_eq!(
            win.contains_timestamp_str("2026-12-14T23:00:01Z"),
            Some(false)
        );

        // rasdaemon SQLite format: `YYYY-MM-DD HH:MM:SS +0900`
        // 2026-12-14 23:15:01 +0900 == 2026-12-14T14:15:01Z (inside)
        assert_eq!(
            win.contains_timestamp_str("2026-12-14 23:15:01 +0900"),
            Some(true)
        );
        // 2026-12-14 22:59:59 +0900 == 2026-12-14T13:59:59Z (outside)
        assert_eq!(
            win.contains_timestamp_str("2026-12-14 22:59:59 +0900"),
            Some(false)
        );

        // journalctl UTC format
        assert_eq!(
            win.contains_timestamp_str("2026-12-14 15:00:00 UTC"),
            Some(true)
        );

        // IPMI SEL `MM/DD/YYYY HH:MM:SS` UTC
        assert_eq!(
            win.contains_timestamp_str("12/14/2026 22:11:03"),
            Some(true)
        );
        assert_eq!(
            win.contains_timestamp_str("12/14/2026 10:00:00"),
            Some(false)
        );
        assert_eq!(
            win.contains_timestamp_str("12/14/2026 22:11:03 UTC"),
            Some(true)
        );

        // Unparseable / ambiguous timestamps return None
        assert_eq!(win.contains_timestamp_str("2026-12-14 15:00:00 CST"), None);
        assert_eq!(win.contains_timestamp_str("Dec 14 22:11:03"), None);
        assert_eq!(win.contains_timestamp_str("[12345.678901]"), None);
        assert_eq!(win.contains_timestamp_str("Pre-Init"), None);
        assert_eq!(win.contains_timestamp_str(""), None);
    }

    #[test]
    fn boot_history_overlap_filtering_keeps_overlapping_and_drops_disjoint_boots() {
        let win =
            TimeWindow::from_rfc3339(Some("2026-12-10T00:00:00Z"), Some("2026-12-15T00:00:00Z"))
                .unwrap();

        let boots = vec![
            // Completely before window -> dropped
            make_boot(
                -4,
                Some("2026-12-01T00:00:00Z"),
                Some("2026-12-09T23:59:59Z"),
            ),
            // Touches exact lower boundary -> kept
            make_boot(
                -3,
                Some("2026-12-08T00:00:00Z"),
                Some("2026-12-10T00:00:00Z"),
            ),
            // Straddles window start -> kept
            make_boot(
                -2,
                Some("2026-12-09T12:00:00Z"),
                Some("2026-12-11T06:00:00Z"),
            ),
            // Completely inside window -> kept
            make_boot(
                -1,
                Some("2026-12-12T00:00:00Z"),
                Some("2026-12-13T00:00:00Z"),
            ),
            // Running boot started inside window (end_utc = None) -> kept
            make_boot(0, Some("2026-12-14T12:00:00Z"), None),
            // Running boot started after window (end_utc = None) -> dropped
            make_boot(1, Some("2026-12-15T00:00:01Z"), None),
            // Completely after window -> dropped
            make_boot(
                2,
                Some("2026-12-16T00:00:00Z"),
                Some("2026-12-17T00:00:00Z"),
            ),
            // Unknown start, ended before window -> dropped
            make_boot(-5, None, Some("2026-12-05T00:00:00Z")),
            // Unknown start, ended inside window -> kept
            make_boot(-6, None, Some("2026-12-11T00:00:00Z")),
            // Both bounds missing -> conservatively kept
            make_boot(-7, None, None),
        ];

        let kept: Vec<i32> = win
            .filter_boot_history(boots)
            .into_iter()
            .map(|b| b.boot_offset)
            .collect();
        assert_eq!(kept, vec![-3, -2, -1, 0, -6, -7]);
    }

    #[test]
    fn fault_timeline_filtering_distinguishes_timestamped_and_untimed_firmware_persistent() {
        let win =
            TimeWindow::from_rfc3339(Some("2026-12-10T00:00:00Z"), Some("2026-12-15T00:00:00Z"))
                .unwrap();

        let faults = vec![
            // Timestamped journald fault inside window -> kept
            make_fault(
                "journal_in",
                DiagnosticScope::PreviousBoot,
                "journald_prev_boot",
                Some("2026-12-12T04:00:00Z"),
                Some("2026-12-12T04:05:00Z"),
            ),
            // Timestamped journald fault before window -> dropped
            make_fault(
                "journal_old",
                DiagnosticScope::PreInstallHistory,
                "journald_prev_boot",
                Some("2026-12-01T00:00:00Z"),
                Some("2026-12-09T23:59:59Z"),
            ),
            // Timestamped rasdaemon span overlapping window boundary -> kept
            make_fault(
                "ras_overlap",
                DiagnosticScope::PreInstallHistory,
                "rasdaemon_db",
                Some("2026-12-09 23:00:00 +0000"),
                Some("2026-12-10 09:05:00 +0900"), // 2026-12-10T00:05:00Z
            ),
            // Timestamped BMC SEL (FirmwarePersistent) OUTSIDE window -> dropped!
            make_fault(
                "sel_old",
                DiagnosticScope::FirmwarePersistent,
                "bmc_sel",
                Some("12/01/2026 08:00:00"),
                Some("12/01/2026 08:05:00"),
            ),
            // Timestamped BMC SEL (FirmwarePersistent) INSIDE window -> kept
            make_fault(
                "sel_in",
                DiagnosticScope::FirmwarePersistent,
                "bmc_sel",
                Some("12/14/2026 22:11:03"),
                None,
            ),
            // Timestamped GPU Xid AFTER window -> dropped
            make_fault(
                "xid_future",
                DiagnosticScope::CurrentBoot,
                "dmesg_xid",
                Some("2026-12-16T00:00:00Z"),
                Some("2026-12-16T00:01:00Z"),
            ),
            // Untimed FirmwarePersistent static counter (NVMe SMART media errors) -> kept!
            make_fault(
                "nvme_static",
                DiagnosticScope::FirmwarePersistent,
                "nvme_smart",
                None,
                None,
            ),
            // Untimed CurrentBoot live point-in-time counter (EDAC sysfs) -> kept for W1+W6 delta!
            make_fault(
                "edac_untimed",
                DiagnosticScope::CurrentBoot,
                "edac_sysfs",
                None,
                None,
            ),
            // Untimed PreInstallHistory without timestamps -> dropped when window active
            make_fault(
                "old_untimed",
                DiagnosticScope::PreInstallHistory,
                "mcelog",
                None,
                None,
            ),
            // Only last_seen_at parses and is inside window -> kept
            make_fault(
                "last_only_in",
                DiagnosticScope::PreInstallHistory,
                "syslog_rotated",
                Some("Dec 12 01:00:00"),
                Some("2026-12-12T01:00:00Z"),
            ),
            // Unparseable timestamp on FirmwarePersistent -> dropped (not untimed)
            make_fault(
                "sel_bad_ts",
                DiagnosticScope::FirmwarePersistent,
                "bmc_sel",
                Some("not-a-timestamp"),
                None,
            ),
        ];

        let kept: Vec<String> = win
            .filter_fault_timeline(faults.clone())
            .into_iter()
            .map(|f| f.id)
            .collect();
        assert_eq!(
            kept,
            vec![
                "journal_in",
                "ras_overlap",
                "sel_in",
                "nvme_static",
                "edac_untimed",
                "last_only_in",
            ]
        );

        // Inactive window passes every fault through untouched.
        let passthrough = TimeWindow::default().filter_fault_timeline(faults.clone());
        assert_eq!(passthrough.len(), faults.len());
    }

    #[test]
    fn calendar_roundtrip_across_century_and_leap_boundaries() {
        // Every day from 1970-01-01 through 2105-01-01 (~49,308 days)
        for day in 0..=49_308i64 {
            let epoch = day * SECS_PER_DAY + 43_210; // 12:00:10 UTC
            let formatted = format_rfc3339_utc(epoch);
            let parsed = parse_rfc3339_utc(&formatted)
                .unwrap_or_else(|e| panic!("roundtrip failed for {formatted}: {e}"));
            assert_eq!(parsed, epoch, "mismatch for {formatted}");
        }
    }
}
