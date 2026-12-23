//! Pure safe Rust RFC 8536 TZif (v1, v2, v3) and POSIX TZ footer parser.
//!
//! Zero external crates and zero OS/filesystem I/O (`#![forbid(unsafe_code)]` via crate root).
//! Supports converting civil local timestamps (such as bare RFC 3164 syslog timestamps) into
//! accurate UTC Unix epoch seconds across historical transitions, POSIX recurrence rules,
//! positive/negative offsets, DST spring-forward gaps, and DST fall-back folds.

const TZIF_MAGIC: &[u8; 4] = b"TZif";
const TZIF_HEADER_LEN: usize = 44;

/// Hard upper bounds to prevent OOM or excessive CPU on malformed/hostile TZif payloads.
pub const MAX_TZIF_BYTES: usize = 1024 * 1024;
const MAX_TIMECNT: usize = 65_536;
const MAX_TYPECNT: usize = 4_096;
const MAX_LEAPCNT: usize = 4_096;
const MAX_CHARCNT: usize = 65_536;
const MAX_FOOTER_LEN: usize = 256;

/// RFC 8536 Section 3.2 `utoff` bounds (`[-24:59:59, +25:59:59]`).
const MIN_UTOFF_S: i32 = -89_999;
const MAX_UTOFF_S: i32 = 93_599;
const SECS_PER_DAY: i64 = 86_400;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Transition {
    utc_s: i64,
    type_idx: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LocalTimeType {
    utoff: i32,
    isdst: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PosixRuleDate {
    /// `Jn`: 1-based Julian day (`1..=365`), Feb 29 never counted.
    JulianNoLeap(u16),
    /// `n`: 0-based Julian day (`0..=365`), Feb 29 counted in leap years.
    JulianWithLeap(u16),
    /// `Mm.w.d`: month (`1..=12`), week (`1..=5`, `5` = last), weekday (`0..=6`, `0` = Sun).
    MonthWeekDay { month: u8, week: u8, weekday: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PosixTransitionRule {
    date: PosixRuleDate,
    time_s: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PosixDstSpec {
    dst_utoff: i32,
    start: PosixTransitionRule,
    end: PosixTransitionRule,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PosixTz {
    std_utoff: i32,
    dst: Option<PosixDstSpec>,
}

/// Parsed RFC 8536 TZif timezone definition (v1, v2, or v3 with optional POSIX TZ footer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TzifData {
    transitions: Vec<Transition>,
    ttinfos: Vec<LocalTimeType>,
    pre_first_utoff: i32,
    posix_tz: Option<PosixTz>,
}

impl TzifData {
    /// Parse an RFC 8536 TZif v1 (`0x00`), v2 (`b'2'`), or v3 (`b'3'`) byte slice.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_TZIF_BYTES {
            return Err(format!(
                "TZif payload size {} exceeds maximum {} bytes",
                bytes.len(),
                MAX_TZIF_BYTES
            ));
        }
        let header1 = parse_header(bytes, 0)?;
        let v1_end = skip_data_block(bytes, TZIF_HEADER_LEN, &header1, 4)?;

        match header1.version {
            0x00 => {
                if v1_end != bytes.len() {
                    return Err("TZif v1 contains unexpected trailing bytes".to_string());
                }
                let block = parse_data_block(bytes, TZIF_HEADER_LEN, &header1, 4)?;
                let pre_first_utoff = compute_pre_first_utoff(&block.transitions, &block.ttinfos);
                Ok(Self {
                    transitions: block.transitions,
                    ttinfos: block.ttinfos,
                    pre_first_utoff,
                    posix_tz: None,
                })
            }
            b'2' | b'3' => {
                let header2 = parse_header(bytes, v1_end)?;
                if header2.version != b'2' && header2.version != b'3' {
                    return Err(format!(
                        "TZif v2/v3 second header has invalid version byte 0x{:02x}",
                        header2.version
                    ));
                }
                let data_start = v1_end
                    .checked_add(TZIF_HEADER_LEN)
                    .ok_or_else(|| "TZif offset overflow".to_string())?;
                let block = parse_data_block(bytes, data_start, &header2, 8)?;
                let posix_tz = parse_optional_footer(&bytes[block.end..])?;
                let pre_first_utoff = compute_pre_first_utoff(&block.transitions, &block.ttinfos);
                Ok(Self {
                    transitions: block.transitions,
                    ttinfos: block.ttinfos,
                    pre_first_utoff,
                    posix_tz,
                })
            }
            other => Err(format!("unsupported TZif version byte 0x{other:02x}")),
        }
    }

    /// Return the UTC offset in seconds (`local = utc + offset`) active at Unix epoch `utc_s`.
    pub fn utc_offset_at(&self, utc_s: i64) -> i32 {
        if self.transitions.is_empty() {
            if let Some(posix) = &self.posix_tz {
                return posix.utoff_at(utc_s);
            }
            return self.pre_first_utoff;
        }

        let idx = self.transitions.partition_point(|tr| tr.utc_s <= utc_s);
        if idx == 0 {
            return self.pre_first_utoff;
        }
        let last_tr = &self.transitions[idx - 1];
        if idx == self.transitions.len() {
            if let Some(posix) = &self.posix_tz {
                if utc_s > last_tr.utc_s {
                    return posix.utoff_at(utc_s);
                }
            }
        }
        self.ttinfos[usize::from(last_tr.type_idx)].utoff
    }

    /// Convert a local civil date/time into UTC Unix epoch seconds.
    ///
    /// - Validates real calendar dates (including leap years) and `0..=23` / `0..=59` / `0..=60`
    ///   (clamping leap second `60` to `59`).
    /// - On DST fall-back folds (two valid UTC epochs for the same local time), deterministically
    ///   returns the earlier valid UTC epoch (pre-transition offset).
    /// - On DST spring-forward gaps (no exact UTC epoch maps to the local time), deterministically
    ///   shifts forward using the pre-transition offset (matching POSIX `mktime` semantics).
    pub fn local_to_utc_epoch(
        &self,
        year: i64,
        month: u32,
        day: u32,
        hour: i64,
        min: i64,
        sec: i64,
    ) -> Option<i64> {
        if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=60).contains(&sec) {
            return None;
        }
        let days = days_from_civil(year, month, day)?;
        let secs_of_day = hour * 3_600 + min * 60 + sec.min(59);
        let naive_local_s = days.checked_mul(SECS_PER_DAY)?.checked_add(secs_of_day)?;

        let mut candidates: Vec<i32> = Vec::with_capacity(8);
        let mut push_unique = |off: i32| {
            if !candidates.contains(&off) {
                candidates.push(off);
            }
        };

        // Sample offsets around the target local timestamp (covers +/-26h max TZ offset plus margin).
        let window_pad = 48 * 3_600;
        let win_start = naive_local_s.saturating_sub(window_pad);
        let win_end = naive_local_s.saturating_add(window_pad);
        push_unique(self.utc_offset_at(win_start));
        push_unique(self.utc_offset_at(naive_local_s));
        push_unique(self.utc_offset_at(win_end));

        let lo = self.transitions.partition_point(|tr| tr.utc_s < win_start);
        for tr in &self.transitions[lo..] {
            if tr.utc_s > win_end {
                break;
            }
            push_unique(self.ttinfos[usize::from(tr.type_idx)].utoff);
        }
        if let Some(posix) = &self.posix_tz {
            push_unique(posix.std_utoff);
            if let Some(dst) = &posix.dst {
                push_unique(dst.dst_utoff);
            }
        }

        let mut exact_matches: Vec<i64> = Vec::with_capacity(2);
        for &off in &candidates {
            if let Some(cand_utc) = naive_local_s.checked_sub(i64::from(off)) {
                if self.utc_offset_at(cand_utc) == off && !exact_matches.contains(&cand_utc) {
                    exact_matches.push(cand_utc);
                }
            }
        }

        if !exact_matches.is_empty() {
            exact_matches.sort_unstable();
            // On a DST fold, prefer the earlier valid UTC epoch.
            return Some(exact_matches[0]);
        }

        // DST spring-forward gap: shift forward using the pre-transition offset so the resulting
        // UTC timestamp lands past the transition (`utc_offset_at(cand_utc) > off`).
        let mut gap_forward: Option<i64> = None;
        let mut latest_fallback: Option<i64> = None;
        for &off in &candidates {
            if let Some(cand_utc) = naive_local_s.checked_sub(i64::from(off)) {
                latest_fallback = Some(match latest_fallback {
                    Some(prev) => prev.max(cand_utc),
                    None => cand_utc,
                });
                if self.utc_offset_at(cand_utc) > off {
                    gap_forward = Some(match gap_forward {
                        Some(prev) => prev.min(cand_utc),
                        None => cand_utc,
                    });
                }
            }
        }

        gap_forward
            .or(latest_fallback)
            .or_else(|| naive_local_s.checked_sub(i64::from(self.utc_offset_at(naive_local_s))))
    }
}

struct TzifHeader {
    version: u8,
    isutcnt: usize,
    isstdcnt: usize,
    leapcnt: usize,
    timecnt: usize,
    typecnt: usize,
    charcnt: usize,
}

struct ParsedDataBlock {
    transitions: Vec<Transition>,
    ttinfos: Vec<LocalTimeType>,
    end: usize,
}

fn read_be_u32(bytes: &[u8], off: usize) -> Result<u32, String> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| "TZif offset overflow".to_string())?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| "TZif unexpectedly truncated".to_string())?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_be_i32(bytes: &[u8], off: usize) -> Result<i32, String> {
    Ok(read_be_u32(bytes, off)? as i32)
}

fn read_be_i64(bytes: &[u8], off: usize) -> Result<i64, String> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| "TZif offset overflow".to_string())?;
    let slice = bytes
        .get(off..end)
        .ok_or_else(|| "TZif unexpectedly truncated".to_string())?;
    Ok(i64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn parse_header(bytes: &[u8], offset: usize) -> Result<TzifHeader, String> {
    let end = offset
        .checked_add(TZIF_HEADER_LEN)
        .ok_or_else(|| "TZif header offset overflow".to_string())?;
    let hdr = bytes
        .get(offset..end)
        .ok_or_else(|| "TZif header truncated".to_string())?;
    if &hdr[0..4] != TZIF_MAGIC {
        return Err("TZif magic mismatch".to_string());
    }
    let version = hdr[4];
    if version != 0x00 && version != b'2' && version != b'3' {
        return Err(format!("unsupported TZif version byte 0x{version:02x}"));
    }

    let isutcnt = read_be_u32(hdr, 20)? as usize;
    let isstdcnt = read_be_u32(hdr, 24)? as usize;
    let leapcnt = read_be_u32(hdr, 28)? as usize;
    let timecnt = read_be_u32(hdr, 32)? as usize;
    let typecnt = read_be_u32(hdr, 36)? as usize;
    let charcnt = read_be_u32(hdr, 40)? as usize;

    if typecnt == 0 || typecnt > MAX_TYPECNT {
        return Err(format!("invalid TZif typecnt: {typecnt}"));
    }
    if charcnt == 0 || charcnt > MAX_CHARCNT {
        return Err(format!("invalid TZif charcnt: {charcnt}"));
    }
    if timecnt > MAX_TIMECNT {
        return Err(format!("TZif timecnt {timecnt} exceeds cap {MAX_TIMECNT}"));
    }
    if leapcnt > MAX_LEAPCNT {
        return Err(format!("TZif leapcnt {leapcnt} exceeds cap {MAX_LEAPCNT}"));
    }
    if isutcnt != 0 && isutcnt != typecnt {
        return Err(format!(
            "TZif isutcnt ({isutcnt}) must be 0 or equal typecnt ({typecnt})"
        ));
    }
    if isstdcnt != 0 && isstdcnt != typecnt {
        return Err(format!(
            "TZif isstdcnt ({isstdcnt}) must be 0 or equal typecnt ({typecnt})"
        ));
    }

    Ok(TzifHeader {
        version,
        isutcnt,
        isstdcnt,
        leapcnt,
        timecnt,
        typecnt,
        charcnt,
    })
}

fn data_block_len(hdr: &TzifHeader, time_size: usize) -> Result<usize, String> {
    let trans_times = hdr
        .timecnt
        .checked_mul(time_size)
        .ok_or_else(|| "TZif transition times size overflow".to_string())?;
    let ttinfos = hdr
        .typecnt
        .checked_mul(6)
        .ok_or_else(|| "TZif ttinfo size overflow".to_string())?;
    let leap_entry_size = time_size
        .checked_add(4)
        .ok_or_else(|| "TZif leap entry size overflow".to_string())?;
    let leaps = hdr
        .leapcnt
        .checked_mul(leap_entry_size)
        .ok_or_else(|| "TZif leap table size overflow".to_string())?;

    trans_times
        .checked_add(hdr.timecnt)
        .and_then(|v| v.checked_add(ttinfos))
        .and_then(|v| v.checked_add(hdr.charcnt))
        .and_then(|v| v.checked_add(leaps))
        .and_then(|v| v.checked_add(hdr.isstdcnt))
        .and_then(|v| v.checked_add(hdr.isutcnt))
        .ok_or_else(|| "TZif data block size overflow".to_string())
}

fn skip_data_block(
    bytes: &[u8],
    start: usize,
    hdr: &TzifHeader,
    time_size: usize,
) -> Result<usize, String> {
    let len = data_block_len(hdr, time_size)?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| "TZif data block offset overflow".to_string())?;
    if end > bytes.len() {
        return Err("TZif data block truncated".to_string());
    }
    Ok(end)
}

fn parse_data_block(
    bytes: &[u8],
    start: usize,
    hdr: &TzifHeader,
    time_size: usize,
) -> Result<ParsedDataBlock, String> {
    let end = skip_data_block(bytes, start, hdr, time_size)?;
    let times_off = start;
    let types_off = times_off + hdr.timecnt * time_size;
    let ttinfo_off = types_off + hdr.timecnt;

    let mut transitions = Vec::with_capacity(hdr.timecnt);
    let mut prev_utc: Option<i64> = None;
    for i in 0..hdr.timecnt {
        let utc_s = if time_size == 4 {
            i64::from(read_be_i32(bytes, times_off + i * 4)?)
        } else {
            read_be_i64(bytes, times_off + i * 8)?
        };
        if let Some(prev) = prev_utc {
            if utc_s <= prev {
                return Err("TZif transition times are not strictly ascending".to_string());
            }
        }
        prev_utc = Some(utc_s);

        let type_idx = usize::from(bytes[types_off + i]);
        if type_idx >= hdr.typecnt {
            return Err(format!(
                "TZif transition type index {type_idx} >= typecnt {}",
                hdr.typecnt
            ));
        }
        transitions.push(Transition {
            utc_s,
            type_idx: type_idx as u16,
        });
    }

    let mut ttinfos = Vec::with_capacity(hdr.typecnt);
    for i in 0..hdr.typecnt {
        let off = ttinfo_off + i * 6;
        let utoff = read_be_i32(bytes, off)?;
        if !(MIN_UTOFF_S..=MAX_UTOFF_S).contains(&utoff) {
            return Err(format!("TZif ttinfo utoff {utoff} out of RFC 8536 range"));
        }
        let isdst_raw = bytes[off + 4];
        if isdst_raw > 1 {
            return Err(format!("TZif ttinfo isdst byte {isdst_raw} must be 0 or 1"));
        }
        let desigidx = usize::from(bytes[off + 5]);
        if desigidx >= hdr.charcnt {
            return Err(format!(
                "TZif ttinfo desigidx {desigidx} >= charcnt {}",
                hdr.charcnt
            ));
        }
        ttinfos.push(LocalTimeType {
            utoff,
            isdst: isdst_raw == 1,
        });
    }

    Ok(ParsedDataBlock {
        transitions,
        ttinfos,
        end,
    })
}

fn compute_pre_first_utoff(_transitions: &[Transition], ttinfos: &[LocalTimeType]) -> i32 {
    // Per RFC 8536 §3.2, timestamps preceding the first transition use ttinfo[0].
    ttinfos[0].utoff
}

fn parse_optional_footer(trailing: &[u8]) -> Result<Option<PosixTz>, String> {
    if trailing.is_empty() {
        return Ok(None);
    }
    if trailing.len() < 2 || trailing[0] != b'\n' || trailing[trailing.len() - 1] != b'\n' {
        return Err("TZif v2/v3 footer must be enclosed in leading and trailing LF".to_string());
    }
    let inner = &trailing[1..trailing.len() - 1];
    if inner.is_empty() {
        return Ok(None);
    }
    if inner.len() > MAX_FOOTER_LEN {
        return Err(format!(
            "TZif POSIX footer length {} exceeds maximum {MAX_FOOTER_LEN}",
            inner.len()
        ));
    }
    if !inner.iter().all(|b| b.is_ascii_graphic()) {
        return Err("TZif POSIX footer contains invalid non-printable byte".to_string());
    }
    let s = std::str::from_utf8(inner).map_err(|_| "TZif POSIX footer not ASCII".to_string())?;
    parse_posix_tz(s).map(Some)
}

impl PosixTz {
    fn utoff_at(&self, utc_s: i64) -> i32 {
        let Some(dst) = &self.dst else {
            return self.std_utoff;
        };
        let (year, _, _) = civil_date_from_days(utc_s.div_euclid(SECS_PER_DAY));
        let mut events: Vec<(i64, i32)> = Vec::with_capacity(6);
        for y in [year.saturating_sub(1), year, year.saturating_add(1)] {
            if let Some(start_utc) = rule_to_utc_epoch(y, &dst.start, self.std_utoff) {
                events.push((start_utc, dst.dst_utoff));
            }
            if let Some(end_utc) = rule_to_utc_epoch(y, &dst.end, dst.dst_utoff) {
                events.push((end_utc, self.std_utoff));
            }
        }
        events.sort_by_key(|&(ts, _)| ts);

        let mut active = self.std_utoff;
        for (ts, off) in events {
            if ts <= utc_s {
                active = off;
            } else {
                break;
            }
        }
        active
    }
}

fn rule_to_utc_epoch(year: i64, rule: &PosixTransitionRule, active_utoff: i32) -> Option<i64> {
    let day = rule_date_to_days(year, rule.date)?;
    day.checked_mul(SECS_PER_DAY)?
        .checked_add(rule.time_s)?
        .checked_sub(i64::from(active_utoff))
}

fn rule_date_to_days(year: i64, date: PosixRuleDate) -> Option<i64> {
    match date {
        PosixRuleDate::JulianNoLeap(n) => {
            let jan1 = days_from_civil(year, 1, 1)?;
            let offset = if is_leap_year(year) && n >= 60 {
                i64::from(n)
            } else {
                i64::from(n).checked_sub(1)?
            };
            jan1.checked_add(offset)
        }
        PosixRuleDate::JulianWithLeap(n) => {
            let jan1 = days_from_civil(year, 1, 1)?;
            jan1.checked_add(i64::from(n))
        }
        PosixRuleDate::MonthWeekDay {
            month,
            week,
            weekday,
        } => {
            let m = u32::from(month);
            let max_dom = days_in_month(year, m)?;
            let first_days = days_from_civil(year, m, 1)?;
            // 1970-01-01 (day 0) was Thursday (4 where 0=Sun..=6=Sat).
            let first_dow = first_days.checked_add(4)?.rem_euclid(7) as u32;
            let delta = (u32::from(weekday) + 7 - first_dow) % 7;
            let mut dom = 1 + delta + (u32::from(week) - 1) * 7;
            if week == 5 && dom > max_dom {
                dom -= 7;
            }
            days_from_civil(year, m, dom)
        }
    }
}

fn parse_posix_tz(s: &str) -> Result<PosixTz, String> {
    let mut rest = parse_posix_designator(s)?;
    let (std_posix_off, consumed) = parse_posix_hms(rest, 24, true)?;
    rest = &rest[consumed..];
    // POSIX offsets are added to local time to obtain UTC, so TZif utoff is negated.
    let std_utoff = i32::try_from(-std_posix_off)
        .ok()
        .filter(|v| (MIN_UTOFF_S..=MAX_UTOFF_S).contains(v))
        .ok_or_else(|| "POSIX std offset out of range".to_string())?;

    if rest.is_empty() {
        return Ok(PosixTz {
            std_utoff,
            dst: None,
        });
    }

    rest = parse_posix_designator(rest)?;
    let dst_utoff = if rest.starts_with(',') {
        std_utoff
            .checked_add(3_600)
            .filter(|v| (MIN_UTOFF_S..=MAX_UTOFF_S).contains(v))
            .ok_or_else(|| "POSIX default dst offset out of range".to_string())?
    } else {
        let (dst_posix_off, dst_consumed) = parse_posix_hms(rest, 24, true)?;
        rest = &rest[dst_consumed..];
        i32::try_from(-dst_posix_off)
            .ok()
            .filter(|v| (MIN_UTOFF_S..=MAX_UTOFF_S).contains(v))
            .ok_or_else(|| "POSIX dst offset out of range".to_string())?
    };

    rest = rest
        .strip_prefix(',')
        .ok_or_else(|| "POSIX DST specification missing start rule".to_string())?;
    let (start, start_rest) = parse_posix_rule(rest)?;
    rest = start_rest
        .strip_prefix(',')
        .ok_or_else(|| "POSIX DST specification missing end rule".to_string())?;
    let (end, tail) = parse_posix_rule(rest)?;
    if !tail.is_empty() {
        return Err(format!("POSIX TZ footer has trailing data: '{tail}'"));
    }

    Ok(PosixTz {
        std_utoff,
        dst: Some(PosixDstSpec {
            dst_utoff,
            start,
            end,
        }),
    })
}

fn parse_posix_designator(s: &str) -> Result<&str, String> {
    if let Some(after_lt) = s.strip_prefix('<') {
        let close = after_lt
            .find('>')
            .ok_or_else(|| "unterminated quoted POSIX TZ designator".to_string())?;
        let name = &after_lt[..close];
        if name.is_empty()
            || name.len() > 32
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-')
        {
            return Err("invalid quoted POSIX TZ designator".to_string());
        }
        return Ok(&after_lt[close + 1..]);
    }
    let len = s.bytes().take_while(u8::is_ascii_alphabetic).count();
    if len < 3 {
        return Err("POSIX TZ designator must have at least 3 ASCII letters".to_string());
    }
    Ok(&s[len..])
}

fn parse_posix_hms(s: &str, max_hours: i64, allow_sign: bool) -> Result<(i64, usize), String> {
    let bytes = s.as_bytes();
    let mut pos = 0usize;
    let mut sign = 1i64;
    if allow_sign {
        if let Some(&b) = bytes.get(pos) {
            if b == b'+' {
                pos += 1;
            } else if b == b'-' {
                sign = -1;
                pos += 1;
            }
        }
    }

    let (hh, h_len) = parse_digits_limited(&s[pos..], 3)
        .ok_or_else(|| "POSIX TZ offset/time missing hour digits".to_string())?;
    pos += h_len;
    if hh > max_hours {
        return Err(format!("POSIX TZ hour {hh} exceeds maximum {max_hours}"));
    }

    let mut mm = 0i64;
    let mut ss = 0i64;
    if bytes.get(pos) == Some(&b':') {
        pos += 1;
        let (parsed_m, m_len) = parse_digits_exact(&s[pos..], 2)
            .ok_or_else(|| "POSIX TZ minute must be two digits".to_string())?;
        if parsed_m > 59 {
            return Err(format!("POSIX TZ minute {parsed_m} out of range"));
        }
        mm = parsed_m;
        pos += m_len;
        if bytes.get(pos) == Some(&b':') {
            pos += 1;
            let (parsed_s, s_len) = parse_digits_exact(&s[pos..], 2)
                .ok_or_else(|| "POSIX TZ second must be two digits".to_string())?;
            if parsed_s > 59 {
                return Err(format!("POSIX TZ second {parsed_s} out of range"));
            }
            ss = parsed_s;
            pos += s_len;
        }
    }

    Ok((sign * (hh * 3_600 + mm * 60 + ss), pos))
}

fn parse_posix_rule(s: &str) -> Result<(PosixTransitionRule, &str), String> {
    let (date, mut rest) = if let Some(after_m) = s.strip_prefix('M') {
        let (month, m_len) = parse_digits_limited(after_m, 2)
            .ok_or_else(|| "POSIX M rule missing month".to_string())?;
        if !(1..=12).contains(&month) {
            return Err(format!("POSIX M rule month {month} out of range"));
        }
        let r1 = after_m[m_len..]
            .strip_prefix('.')
            .ok_or_else(|| "POSIX M rule missing week separator".to_string())?;
        let (week, w_len) =
            parse_digits_limited(r1, 1).ok_or_else(|| "POSIX M rule missing week".to_string())?;
        if !(1..=5).contains(&week) {
            return Err(format!("POSIX M rule week {week} out of range"));
        }
        let r2 = r1[w_len..]
            .strip_prefix('.')
            .ok_or_else(|| "POSIX M rule missing weekday separator".to_string())?;
        let (weekday, d_len) = parse_digits_limited(r2, 1)
            .ok_or_else(|| "POSIX M rule missing weekday".to_string())?;
        if weekday > 6 {
            return Err(format!("POSIX M rule weekday {weekday} out of range"));
        }
        (
            PosixRuleDate::MonthWeekDay {
                month: month as u8,
                week: week as u8,
                weekday: weekday as u8,
            },
            &r2[d_len..],
        )
    } else if let Some(after_j) = s.strip_prefix('J') {
        let (n, n_len) = parse_digits_limited(after_j, 3)
            .ok_or_else(|| "POSIX J rule missing day".to_string())?;
        if !(1..=365).contains(&n) {
            return Err(format!("POSIX J rule day {n} out of range"));
        }
        (PosixRuleDate::JulianNoLeap(n as u16), &after_j[n_len..])
    } else {
        let (n, n_len) = parse_digits_limited(s, 3)
            .ok_or_else(|| "POSIX Julian rule missing day".to_string())?;
        if !(0..=365).contains(&n) {
            return Err(format!("POSIX Julian rule day {n} out of range"));
        }
        (PosixRuleDate::JulianWithLeap(n as u16), &s[n_len..])
    };

    let time_s = if let Some(after_slash) = rest.strip_prefix('/') {
        let (t, consumed) = parse_posix_hms(after_slash, 167, true)?;
        rest = &after_slash[consumed..];
        t
    } else {
        2 * 3_600
    };

    Ok((PosixTransitionRule { date, time_s }, rest))
}

fn parse_digits_limited(s: &str, max_len: usize) -> Option<(i64, usize)> {
    let n = s.bytes().take_while(u8::is_ascii_digit).count();
    if n == 0 || n > max_len {
        return None;
    }
    let val = s[..n].parse::<i64>().ok()?;
    Some((val, n))
}

fn parse_digits_exact(s: &str, len: usize) -> Option<(i64, usize)> {
    if s.len() < len || !s.as_bytes()[..len].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let val = s[..len].parse::<i64>().ok()?;
    Some((val, len))
}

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

fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let max_day = days_in_month(year, month)?;
    if !(1..=max_day).contains(&day) {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.checked_mul(146_097)?
        .checked_add((doe as i64) - 719_468)
}

fn civil_date_from_days(days: i64) -> (i64, u32, u32) {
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
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_block(
        out: &mut Vec<u8>,
        version: u8,
        transitions: &[(i64, u8)],
        ttinfos: &[(i32, u8, u8)],
        abbrevs: &[u8],
        time_size: usize,
    ) {
        out.extend_from_slice(TZIF_MAGIC);
        out.push(version);
        out.extend_from_slice(&[0u8; 15]);
        out.extend_from_slice(&0u32.to_be_bytes()); // isutcnt
        out.extend_from_slice(&0u32.to_be_bytes()); // isstdcnt
        out.extend_from_slice(&0u32.to_be_bytes()); // leapcnt
        out.extend_from_slice(&(transitions.len() as u32).to_be_bytes());
        out.extend_from_slice(&(ttinfos.len() as u32).to_be_bytes());
        out.extend_from_slice(&(abbrevs.len() as u32).to_be_bytes());

        for &(ts, _) in transitions {
            if time_size == 4 {
                out.extend_from_slice(&(ts as i32).to_be_bytes());
            } else {
                out.extend_from_slice(&ts.to_be_bytes());
            }
        }
        for &(_, idx) in transitions {
            out.push(idx);
        }
        for &(utoff, isdst, desigidx) in ttinfos {
            out.extend_from_slice(&utoff.to_be_bytes());
            out.push(isdst);
            out.push(desigidx);
        }
        out.extend_from_slice(abbrevs);
    }

    fn build_tzif(
        version: u8,
        v1_transitions: &[(i64, u8)],
        v2_transitions: &[(i64, u8)],
        ttinfos: &[(i32, u8, u8)],
        abbrevs: &[u8],
        footer: Option<&str>,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        write_block(&mut out, version, v1_transitions, ttinfos, abbrevs, 4);
        if version != 0x00 {
            write_block(&mut out, version, v2_transitions, ttinfos, abbrevs, 8);
            if let Some(f) = footer {
                out.push(b'\n');
                out.extend_from_slice(f.as_bytes());
                out.push(b'\n');
            }
        }
        out
    }

    #[test]
    fn parses_v1_utc_cst_and_jst_and_converts_boundaries() {
        let utc_bytes = build_tzif(0x00, &[], &[], &[(0, 0, 0)], b"UTC\0", None);
        let utc = TzifData::parse(&utc_bytes).expect("parse v1 UTC");
        assert_eq!(
            utc.local_to_utc_epoch(2026, 12, 22, 9, 40, 51),
            Some(1_797_932_451)
        );

        let cst_bytes = build_tzif(0x00, &[], &[], &[(8 * 3_600, 0, 0)], b"CST\0", None);
        let cst = TzifData::parse(&cst_bytes).expect("parse v1 CST");
        assert_eq!(
            cst.local_to_utc_epoch(2026, 12, 22, 17, 40, 51),
            Some(1_797_932_451)
        );
        // Cross-midnight backwards in UTC: 2026-12-22 01:00:00 CST -> 2026-12-21 17:00:00Z
        assert_eq!(
            cst.local_to_utc_epoch(2026, 12, 22, 1, 0, 0),
            Some(1_797_872_400)
        );

        let jst_bytes = build_tzif(0x00, &[], &[], &[(9 * 3_600, 0, 0)], b"JST\0", None);
        let jst = TzifData::parse(&jst_bytes).expect("parse v1 JST");
        // Cross-year: 2027-01-01 02:00:00 JST -> 2026-12-31 17:00:00Z
        assert_eq!(
            jst.local_to_utc_epoch(2027, 1, 1, 2, 0, 0),
            Some(1_798_736_400)
        );
    }

    #[test]
    fn parses_v2_and_v3_with_posix_footers_including_dst_gap_and_fold() {
        // v2 CST-8 with no explicit transitions
        let cst_v2 = build_tzif(
            b'2',
            &[],
            &[],
            &[(8 * 3_600, 0, 0)],
            b"CST\0",
            Some("CST-8"),
        );
        let cst = TzifData::parse(&cst_v2).expect("parse v2 CST-8");
        assert_eq!(
            cst.local_to_utc_epoch(2026, 12, 22, 17, 40, 51),
            Some(1_797_932_451)
        );

        // v3 EST5EDT,M3.2.0,M11.1.0 with an old explicit transition well before 2026
        let old_tr = 1_704_067_200i64; // 2024-01-01T00:00:00Z (EST)
        let est_v3 = build_tzif(
            b'3',
            &[(old_tr, 0)],
            &[(old_tr, 0)],
            &[(-5 * 3_600, 0, 0), (-4 * 3_600, 1, 4)],
            b"EST\0EDT\0",
            Some("EST5EDT,M3.2.0,M11.1.0"),
        );
        let est = TzifData::parse(&est_v3).expect("parse v3 EST5EDT");

        // Winter EST (UTC-5) and cross-year forward into UTC 2027
        // 2026-12-31 23:30:00 EST -> 2027-01-01 04:30:00Z
        let new_year_utc = est
            .local_to_utc_epoch(2026, 12, 31, 23, 30, 0)
            .expect("EST cross-year");
        assert_eq!(new_year_utc, 1_798_777_800);

        // Summer EDT (UTC-4)
        let summer = est
            .local_to_utc_epoch(2026, 7, 15, 12, 0, 0)
            .expect("EDT summer");
        assert_eq!(est.utc_offset_at(summer), -4 * 3_600);
        assert_eq!(summer, 1_784_131_200);

        // 2026 spring forward: 2026-03-08 02:00 EST -> 03:00 EDT (transition at 07:00:00Z)
        let tr_spring = 1_772_953_200i64;
        assert_eq!(
            est.local_to_utc_epoch(2026, 3, 8, 1, 59, 59),
            Some(tr_spring - 1)
        );
        assert_eq!(est.local_to_utc_epoch(2026, 3, 8, 3, 0, 0), Some(tr_spring));
        // Non-existent 02:30:00 gap shifts forward deterministically (+30m past 03:00 EDT -> 07:30Z)
        assert_eq!(
            est.local_to_utc_epoch(2026, 3, 8, 2, 30, 0),
            Some(tr_spring + 1_800)
        );

        // 2026 fall back: 2026-11-01 02:00 EDT -> 01:00 EST (transition at 06:00:00Z)
        let tr_fall = 1_793_512_800i64;
        assert_eq!(
            est.local_to_utc_epoch(2026, 11, 1, 0, 59, 59),
            Some(tr_fall - 3_601)
        );
        // Ambiguous fold 01:30:00 prefers earlier valid offset (EDT = 05:30:00Z)
        assert_eq!(
            est.local_to_utc_epoch(2026, 11, 1, 1, 30, 0),
            Some(tr_fall - 1_800)
        );
        assert_eq!(
            est.local_to_utc_epoch(2026, 11, 1, 2, 0, 0),
            Some(tr_fall + 3_600)
        );
    }

    #[test]
    fn supports_southern_hemisphere_quoted_designators_and_half_hour_offsets() {
        let au_bytes = build_tzif(
            b'3',
            &[],
            &[],
            &[(10 * 3_600, 0, 0), (11 * 3_600, 1, 5)],
            b"AEST\0AEDT\0",
            Some("AEST-10AEDT,M10.1.0,M4.1.0/3"),
        );
        let au = TzifData::parse(&au_bytes).expect("parse AU");
        // Jan 15 is DST (+11), Jun 15 is STD (+10)
        let jan = au.local_to_utc_epoch(2026, 1, 15, 12, 0, 0).unwrap();
        assert_eq!(au.utc_offset_at(jan), 11 * 3_600);
        let jun = au.local_to_utc_epoch(2026, 6, 15, 12, 0, 0).unwrap();
        assert_eq!(au.utc_offset_at(jun), 10 * 3_600);

        let sg_bytes = build_tzif(
            b'2',
            &[],
            &[],
            &[(8 * 3_600, 0, 0)],
            b"+08\0",
            Some("<+08>-8"),
        );
        let sg = TzifData::parse(&sg_bytes).expect("parse quoted +08");
        assert_eq!(
            sg.local_to_utc_epoch(2026, 12, 22, 17, 40, 51),
            Some(1_797_932_451)
        );

        let ist_bytes = build_tzif(
            b'2',
            &[],
            &[],
            &[(5 * 3_600 + 1_800, 0, 0)],
            b"IST\0",
            Some("IST-5:30"),
        );
        let ist = TzifData::parse(&ist_bytes).expect("parse IST-5:30");
        assert_eq!(
            ist.local_to_utc_epoch(2026, 12, 22, 15, 10, 51),
            Some(1_797_932_451)
        );
    }

    #[test]
    fn validates_calendar_dates_and_rejects_malformed_tzif_inputs() {
        let utc_bytes = build_tzif(0x00, &[], &[], &[(0, 0, 0)], b"UTC\0", None);
        let utc = TzifData::parse(&utc_bytes).unwrap();
        assert!(utc.local_to_utc_epoch(2024, 2, 29, 0, 0, 0).is_some());
        assert_eq!(utc.local_to_utc_epoch(2026, 2, 29, 0, 0, 0), None);
        assert_eq!(utc.local_to_utc_epoch(2026, 4, 31, 0, 0, 0), None);
        assert_eq!(utc.local_to_utc_epoch(2026, 1, 1, 24, 0, 0), None);

        // Bad magic
        let mut bad_magic = utc_bytes.clone();
        bad_magic[0] = b'X';
        assert!(TzifData::parse(&bad_magic).is_err());

        // Unsupported version
        let mut bad_ver = utc_bytes.clone();
        bad_ver[4] = b'9';
        assert!(TzifData::parse(&bad_ver).is_err());

        // Truncated
        assert!(TzifData::parse(&utc_bytes[..10]).is_err());

        // Unreasonably huge timecnt in header
        let mut huge = [0u8; TZIF_HEADER_LEN];
        huge[0..4].copy_from_slice(TZIF_MAGIC);
        huge[4] = 0x00;
        huge[32..36].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
        huge[36..40].copy_from_slice(&1u32.to_be_bytes());
        huge[40..44].copy_from_slice(&1u32.to_be_bytes());
        assert!(TzifData::parse(&huge).is_err());

        // Unsorted transitions
        let unsorted = build_tzif(
            b'2',
            &[(200, 0), (100, 0)],
            &[(200, 0), (100, 0)],
            &[(0, 0, 0)],
            b"UTC\0",
            Some("UTC0"),
        );
        assert!(TzifData::parse(&unsorted).is_err());

        // Out-of-bounds type index
        let bad_idx = build_tzif(0x00, &[(100, 2)], &[], &[(0, 0, 0)], b"UTC\0", None);
        assert!(TzifData::parse(&bad_idx).is_err());

        // Malformed POSIX footer
        let bad_footer = build_tzif(
            b'2',
            &[],
            &[],
            &[(0, 0, 0)],
            b"UTC\0",
            Some("EST5EDT,invalid"),
        );
        assert!(TzifData::parse(&bad_footer).is_err());
    }
}
