//! Linux x86_64 384-byte binary `wtmp` parser and `last -x` text fallback (Agent A).

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::fault::{FaultEvent, Severity, Subsystem};
use serde::{Deserialize, Serialize};

/// Size of a single Linux x86_64 `struct utmp` record in bytes.
pub const UTMP_RECORD_SIZE: usize = 384;

/// Linux `ut_type` value for runlevel / shutdown transitions (`RUN_LVL`).
pub const UT_RUN_LVL: i16 = 1;

/// Linux `ut_type` value for system boot (`BOOT_TIME`).
pub const UT_BOOT_TIME: i16 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WtmpRecord {
    pub ut_type: i16,
    pub ut_pid: i32,
    pub ut_line: String,
    pub ut_user: String,
    pub ut_host: String,
    pub tv_sec: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WtmpSummary {
    pub records: Vec<WtmpRecord>,
    pub last_shutdown_s: Option<i64>,
    pub last_boot_s: Option<i64>,
    pub graceful_shutdown_before_boot: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LifecycleKind {
    Boot,
    Shutdown,
}

fn read_c_string(slice: &[u8]) -> String {
    let raw = match slice.iter().position(|&b| b == 0) {
        Some(idx) => &slice[..idx],
        None => slice,
    };
    sanitize_control_chars(&String::from_utf8_lossy(raw))
}

fn classify_record(rec: &WtmpRecord) -> Option<LifecycleKind> {
    if rec.ut_type == UT_BOOT_TIME || rec.ut_user == "reboot" {
        return Some(LifecycleKind::Boot);
    }
    if rec.ut_type == UT_RUN_LVL {
        if rec.ut_user == "shutdown" {
            return Some(LifecycleKind::Shutdown);
        }
        // sysvinit/systemd runlevel transitions to 0 (halt/poweroff) or 6 (reboot).
        if rec.ut_user == "runlevel" {
            let new_lvl = (rec.ut_pid & 0xFF) as u8;
            if new_lvl == b'0' || new_lvl == b'6' {
                return Some(LifecycleKind::Shutdown);
            }
        }
    }
    None
}

/// Build `WtmpSummary` from records ordered chronologically (oldest -> newest).
fn summarize_chronological(records: Vec<WtmpRecord>) -> WtmpSummary {
    let mut last_shutdown_s: Option<i64> = None;
    let mut last_boot_s: Option<i64> = None;
    let mut lifecycle: Vec<LifecycleKind> = Vec::new();

    for rec in &records {
        if let Some(kind) = classify_record(rec) {
            lifecycle.push(kind);
            let ts = i64::from(rec.tv_sec);
            match kind {
                LifecycleKind::Shutdown => {
                    if ts > 0 {
                        last_shutdown_s = Some(ts);
                    }
                }
                LifecycleKind::Boot => {
                    if ts > 0 {
                        last_boot_s = Some(ts);
                    }
                }
            }
        }
    }

    let graceful_shutdown_before_boot = match lifecycle.last().copied() {
        Some(LifecycleKind::Shutdown) => true,
        Some(LifecycleKind::Boot) => {
            lifecycle.len() >= 2 && lifecycle[lifecycle.len() - 2] == LifecycleKind::Shutdown
        }
        None => false,
    };

    WtmpSummary {
        records,
        last_shutdown_s,
        last_boot_s,
        graceful_shutdown_before_boot,
    }
}

/// Parse Linux x86_64 384-byte binary `/var/log/wtmp` contents.
/// Trailing partial records (< 384 bytes) are ignored cleanly without panicking.
pub fn parse_wtmp_binary(bytes: &[u8]) -> WtmpSummary {
    let mut records = Vec::with_capacity(bytes.len() / UTMP_RECORD_SIZE);

    for chunk in bytes.chunks_exact(UTMP_RECORD_SIZE) {
        let ut_type = i16::from_le_bytes([chunk[0], chunk[1]]);
        let ut_pid = i32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        let ut_line = read_c_string(&chunk[8..40]);
        let ut_user = read_c_string(&chunk[44..76]);
        let ut_host = read_c_string(&chunk[76..332]);
        let tv_sec = i32::from_le_bytes([chunk[340], chunk[341], chunk[342], chunk[343]]);

        records.push(WtmpRecord {
            ut_type,
            ut_pid,
            ut_line,
            ut_user,
            ut_host,
            tv_sec,
        });
    }

    summarize_chronological(records)
}

/// Convert civil date/time (UTC) to Unix epoch seconds using Howard Hinnant's algorithm.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_iso8601_ts(token: &str) -> Option<i32> {
    // Expected: YYYY-MM-DDTHH:MM:SS[Z|+HH:MM|-HH:MM|+HHMM|-HHMM]
    let b = token.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year: i64 = token.get(0..4)?.parse().ok()?;
    let month: u32 = token.get(5..7)?.parse().ok()?;
    let day: u32 = token.get(8..10)?.parse().ok()?;
    let hour: i64 = token.get(11..13)?.parse().ok()?;
    let min: i64 = token.get(14..16)?.parse().ok()?;
    let sec: i64 = token.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }

    let mut tz_offset_s: i64 = 0;
    let rest = token.get(19..).unwrap_or("");
    if !rest.is_empty() && !rest.starts_with('Z') && !rest.starts_with('z') {
        let sign = match rest.as_bytes().first() {
            Some(b'+') => 1i64,
            Some(b'-') => -1i64,
            _ => 0,
        };
        if sign != 0 {
            let tz = rest.get(1..).unwrap_or("");
            let (hh_str, mm_str) = if tz.len() >= 5 && tz.as_bytes().get(2) == Some(&b':') {
                (tz.get(0..2)?, tz.get(3..5)?)
            } else if tz.len() >= 4 {
                (tz.get(0..2)?, tz.get(2..4)?)
            } else {
                return None;
            };
            let tz_h: i64 = hh_str.parse().ok()?;
            let tz_m: i64 = mm_str.parse().ok()?;
            tz_offset_s = sign * (tz_h * 3600 + tz_m * 60);
        }
    }

    let days = days_from_civil(year, month, day);
    let epoch = days * 86_400 + hour * 3600 + min * 60 + sec - tz_offset_s;
    i32::try_from(epoch).ok()
}

fn parse_month_abbr(s: &str) -> Option<u32> {
    match s {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

/// Try to parse full ctime timestamp from tokens: `Mon Dec 2 15:59:10 2026`.
fn parse_full_ctime_from_tokens(tokens: &[&str]) -> Option<i32> {
    for w in tokens.windows(5) {
        let Some(month) = parse_month_abbr(w[1]) else {
            continue;
        };
        let Ok(day) = w[2].parse::<u32>() else {
            continue;
        };
        let hms: Vec<&str> = w[3].split(':').collect();
        if hms.len() != 3 {
            continue;
        }
        let Ok(hour) = hms[0].parse::<i64>() else {
            continue;
        };
        let Ok(min) = hms[1].parse::<i64>() else {
            continue;
        };
        let Ok(sec) = hms[2].parse::<i64>() else {
            continue;
        };
        let Ok(year) = w[4].parse::<i64>() else {
            continue;
        };
        if (1970..=2100).contains(&year)
            && (1..=31).contains(&day)
            && (0..=23).contains(&hour)
            && (0..=59).contains(&min)
            && (0..=60).contains(&sec)
        {
            let epoch = days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec;
            if let Ok(ts) = i32::try_from(epoch) {
                return Some(ts);
            }
        }
    }
    None
}

fn extract_ts_from_last_x_line(tokens: &[&str]) -> i32 {
    for &tok in tokens {
        if let Some(ts) = parse_iso8601_ts(tok) {
            return ts;
        }
    }
    parse_full_ctime_from_tokens(tokens).unwrap_or(0)
}

/// Parse text output of `last -x` (supporting default, `-F`, and `--time-format iso` outputs).
pub fn parse_last_x_text(text: &str) -> WtmpSummary {
    let mut parsed: Vec<WtmpRecord> = Vec::new();

    for raw_line in text.lines() {
        let line = sanitize_control_chars(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("wtmp begins") {
            continue;
        }

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let Some(&first) = tokens.first() else {
            continue;
        };

        let tv_sec = extract_ts_from_last_x_line(&tokens);
        match first {
            "reboot" => {
                let host = tokens.get(3).copied().unwrap_or("").to_string();
                parsed.push(WtmpRecord {
                    ut_type: UT_BOOT_TIME,
                    ut_pid: 0,
                    ut_line: "system boot".to_string(),
                    ut_user: "reboot".to_string(),
                    ut_host: host,
                    tv_sec,
                });
            }
            "shutdown" => {
                let host = tokens.get(3).copied().unwrap_or("").to_string();
                parsed.push(WtmpRecord {
                    ut_type: UT_RUN_LVL,
                    ut_pid: 0,
                    ut_line: "system down".to_string(),
                    ut_user: "shutdown".to_string(),
                    ut_host: host,
                    tv_sec,
                });
            }
            "runlevel" => {
                // e.g. `runlevel (to lvl 0) 6.8.0 ...` or `runlevel (to lvl 5) ...`
                let mut ut_pid = 0i32;
                if let Some(pos) = trimmed.find("to lvl ") {
                    if let Some(ch) = trimmed.get(pos + 7..).and_then(|s| s.chars().next()) {
                        if ch.is_ascii_alphanumeric() {
                            ut_pid = i32::from(ch as u8);
                        }
                    }
                }
                parsed.push(WtmpRecord {
                    ut_type: UT_RUN_LVL,
                    ut_pid,
                    ut_line: "~".to_string(),
                    ut_user: "runlevel".to_string(),
                    ut_host: String::new(),
                    tv_sec,
                });
            }
            _ => {}
        }
    }

    // Standard `last -x` prints newest entries first; reverse to chronological unless timestamps
    // clearly demonstrate the input is already ascending.
    let non_zero_ts: Vec<i32> = parsed.iter().map(|r| r.tv_sec).filter(|&t| t > 0).collect();
    let already_ascending = non_zero_ts.len() >= 2 && non_zero_ts.first() < non_zero_ts.last();
    if !already_ascending {
        parsed.reverse();
    }

    summarize_chronological(parsed)
}

pub fn wtmp_to_fault_events(summary: &WtmpSummary) -> Vec<FaultEvent> {
    if !summary.graceful_shutdown_before_boot {
        return Vec::new();
    }

    let mut ev = FaultEvent::new(
        "wtmp-graceful-shutdown",
        Subsystem::OsShutdown,
        Severity::Info,
        "OS_GRACEFUL_SHUTDOWN",
        "Graceful OS shutdown recorded in wtmp prior to boot",
    );
    ev.aligned_ts_s = summary.last_shutdown_s;
    ev.timestamp_ns = summary
        .last_shutdown_s
        .and_then(|s| s.checked_mul(1_000_000_000));
    ev.details = serde_json::json!({
        "last_shutdown_s": summary.last_shutdown_s,
        "last_boot_s": summary.last_boot_s,
        "graceful_shutdown_before_boot": summary.graceful_shutdown_before_boot,
        "record_count": summary.records.len(),
    });
    vec![ev]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_utmp_chunk(
        ut_type: i16,
        ut_pid: i32,
        ut_line: &str,
        ut_user: &str,
        ut_host: &str,
        tv_sec: i32,
    ) -> [u8; UTMP_RECORD_SIZE] {
        let mut buf = [0u8; UTMP_RECORD_SIZE];
        buf[0..2].copy_from_slice(&ut_type.to_le_bytes());
        buf[4..8].copy_from_slice(&ut_pid.to_le_bytes());
        let line_b = ut_line.as_bytes();
        buf[8..8 + line_b.len().min(32)].copy_from_slice(&line_b[..line_b.len().min(32)]);
        let user_b = ut_user.as_bytes();
        buf[44..44 + user_b.len().min(32)].copy_from_slice(&user_b[..user_b.len().min(32)]);
        let host_b = ut_host.as_bytes();
        buf[76..76 + host_b.len().min(256)].copy_from_slice(&host_b[..host_b.len().min(256)]);
        buf[340..344].copy_from_slice(&tv_sec.to_le_bytes());
        buf
    }

    #[test]
    fn binary_wtmp_graceful_reboot_and_trailing_bytes() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&make_utmp_chunk(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "6.8.0-sim",
            1_700_000_000,
        ));
        raw.extend_from_slice(&make_utmp_chunk(
            UT_RUN_LVL,
            ((b'N' as i32) << 8) | (b'5' as i32),
            "~",
            "runlevel",
            "6.8.0-sim",
            1_700_000_005,
        ));
        raw.extend_from_slice(&make_utmp_chunk(
            UT_RUN_LVL,
            0,
            "~",
            "shutdown",
            "6.8.0-sim",
            1_700_001_000,
        ));
        raw.extend_from_slice(&make_utmp_chunk(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "6.8.0-sim",
            1_700_001_060,
        ));
        // Append 123 truncated trailing bytes (must be cleanly ignored).
        raw.extend_from_slice(&[0xAA; 123]);

        let summary = parse_wtmp_binary(&raw);
        assert_eq!(summary.records.len(), 4);
        assert_eq!(summary.last_shutdown_s, Some(1_700_001_000));
        assert_eq!(summary.last_boot_s, Some(1_700_001_060));
        assert!(summary.graceful_shutdown_before_boot);

        let evs = wtmp_to_fault_events(&summary);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].code, "OS_GRACEFUL_SHUTDOWN");
        assert_eq!(evs[0].subsystem, Subsystem::OsShutdown);
        assert_eq!(evs[0].severity, Severity::Info);
        assert_eq!(evs[0].aligned_ts_s, Some(1_700_001_000));
    }

    #[test]
    fn binary_wtmp_unclean_crash_after_historical_shutdown_is_not_graceful() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&make_utmp_chunk(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "6.8.0-sim",
            1_700_000_000,
        ));
        raw.extend_from_slice(&make_utmp_chunk(
            UT_RUN_LVL,
            0,
            "~",
            "shutdown",
            "6.8.0-sim",
            1_700_001_000,
        ));
        raw.extend_from_slice(&make_utmp_chunk(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "6.8.0-sim",
            1_700_001_060,
        ));
        // Crash happens here; next boot has no preceding shutdown!
        raw.extend_from_slice(&make_utmp_chunk(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "6.8.0-sim",
            1_700_005_000,
        ));

        let summary = parse_wtmp_binary(&raw);
        assert_eq!(summary.last_shutdown_s, Some(1_700_001_000));
        assert_eq!(summary.last_boot_s, Some(1_700_005_000));
        assert!(!summary.graceful_shutdown_before_boot);
        assert!(wtmp_to_fault_events(&summary).is_empty());
    }

    #[test]
    fn last_x_text_iso_and_short_formats() {
        let iso_text = "\
reboot   system boot  6.8.0-sim 2026-12-02T16:00:00+09:00   still running\n\
shutdown system down  6.8.0-sim 2026-12-02T15:59:00+09:00 - 2026-12-02T16:00:00+09:00 (00:01)\n\
reboot   system boot  6.8.0-sim 2026-12-02T10:00:00+09:00 - 2026-12-02T15:59:00+09:00 (05:59)\n\
\n\
wtmp begins Tue Dec 01 00:00:00 2026\n";

        let s = parse_last_x_text(iso_text);
        assert_eq!(s.records.len(), 3);
        assert!(s.graceful_shutdown_before_boot);
        assert!(s.last_shutdown_s.is_some());
        assert!(s.last_boot_s.is_some());
        assert_eq!(s.last_boot_s.unwrap() - s.last_shutdown_s.unwrap(), 60);

        let crash_short = "\
reboot   system boot  6.8.0-sim Mon Dec  2 16:05   still running\n\
reboot   system boot  6.8.0-sim Mon Dec  2 12:00   crash\n\
shutdown system down  6.8.0-sim Mon Dec  2 11:58 - 12:00  (00:02)\n";

        let s2 = parse_last_x_text(crash_short);
        assert!(!s2.graceful_shutdown_before_boot);
        assert!(wtmp_to_fault_events(&s2).is_empty());
    }

    #[test]
    fn runlevel_0_and_6_and_full_ctime_last_x_parsing() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&make_utmp_chunk(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "6.8.0-sim",
            1_700_000_000,
        ));
        raw.extend_from_slice(&make_utmp_chunk(
            UT_RUN_LVL,
            ((b'5' as i32) << 8) | (b'6' as i32),
            "~",
            "runlevel",
            "6.8.0-sim",
            1_700_000_500,
        ));
        raw.extend_from_slice(&make_utmp_chunk(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "6.8.0-sim",
            1_700_000_560,
        ));

        let s = parse_wtmp_binary(&raw);
        assert!(s.graceful_shutdown_before_boot);
        assert_eq!(s.last_shutdown_s, Some(1_700_000_500));

        // Partial < 384B input returns clean empty summary.
        let empty = parse_wtmp_binary(&[0u8; 100]);
        assert!(empty.records.is_empty());
        assert!(!empty.graceful_shutdown_before_boot);

        // Full ctime `last -x -F` output
        let full_ctime = "\
reboot   system boot  6.8.0-sim Wed Dec  2 16:00:00 2026   still running\n\
shutdown system down  6.8.0-sim Wed Dec  2 15:58:30 2026 - Wed Dec  2 16:00:00 2026 (00:01)\n";
        let sf = parse_last_x_text(full_ctime);
        assert!(sf.graceful_shutdown_before_boot);
        assert_eq!(sf.last_boot_s.unwrap() - sf.last_shutdown_s.unwrap(), 90);
    }

    #[test]
    fn iso8601_non_ascii_utf8_timezone_never_panics() {
        let cases = [
            "reboot   system boot  6.8.0-sim 2026-12-02T16:00:00+日本語\n",
            "reboot   system boot  6.8.0-sim 2026-12-02T16:00:00+09:日本\n",
            "reboot   system boot  6.8.0-sim 2026-12-02T16:00:00+aé:12\n",
            "shutdown system down  6.8.0-sim 2026-12-02T15:59:00-éééé\n",
        ];
        for text in cases {
            let s = parse_last_x_text(text);
            assert_eq!(s.records.len(), 1);
            assert_eq!(s.records[0].tv_sec, 0);
        }
    }
}
