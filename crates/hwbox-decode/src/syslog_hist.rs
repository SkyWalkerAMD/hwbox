//! Multi-boot `journalctl --list-boots` parser and gzip-bomb-safe streaming rotated log scanner.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`) with zero OS/filesystem I/O. Supports plain text
//! and multi-member `.gz` rotated logs via `flate2::read::MultiGzDecoder` under strict
//! decompression byte, line, and match ceilings.

use std::io::{Cursor, Read};

use flate2::read::MultiGzDecoder;
use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::report::format_utc_iso8601;
use serde::{Deserialize, Serialize};

use crate::rasdaemon::{
    days_from_civil, parse_iso_or_ras_datetime_to_utc, parse_tz_offset_seconds,
};

/// Maximum bytes retained per single log line to prevent OOM on newline-free adversarial streams.
const MAX_SINGLE_LINE_BYTES: usize = 16_384;

/// Default maximum decompressed bytes scanned per stream (16 MiB).
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
/// Default maximum lines scanned per stream.
pub const DEFAULT_MAX_LINES: usize = 200_000;
/// Default maximum fault matches retained per stream.
pub const DEFAULT_MAX_MATCHES: usize = 500;

/// Parsed boot lifecycle entry from `journalctl --list-boots`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalBootRecord {
    pub boot_offset: i32,
    pub boot_id: String,
    pub start_utc: Option<String>,
    pub end_utc: Option<String>,
}

/// Hard resource limits for [`scan_log_stream`], defending against gzip bombs and giant logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogScanLimits {
    pub max_decompressed_bytes: usize,
    pub max_lines: usize,
    pub max_matches: usize,
}

impl Default for LogScanLimits {
    fn default() -> Self {
        Self {
            max_decompressed_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
            max_lines: DEFAULT_MAX_LINES,
            max_matches: DEFAULT_MAX_MATCHES,
        }
    }
}

/// Fault classification kinds detected across historical journald and rotated syslog streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoricalLogKind {
    MceHardwareError,
    EdacCe,
    EdacUe,
    PcieAer,
    PcieLinkDown,
    StorageIoResetOrMedia,
    KernelPanicOrBug,
    SoftLockupOrHungTask,
    RcuStall,
    OomKiller,
    ThermalThrottle,
    PowerLimit,
    NvidiaXid,
    NvidiaFallenOffBus,
    AmdgpuRas,
    WatchdogReset,
}

/// Single fault line matched by [`scan_log_stream`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalLogMatch {
    pub kind: HistoricalLogKind,
    pub timestamp: Option<String>,
    pub boot_offset: Option<i32>,
    pub line: String,
    pub dedup_key: String,
}

/// Bounded scan summary returned by [`scan_log_stream`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogScanResult {
    pub matches: Vec<HistoricalLogMatch>,
    pub lines_scanned: usize,
    pub bytes_decompressed: usize,
    pub hit_limit: bool,
}

/// Parse `journalctl --list-boots --no-pager` output from both EL7 (`systemd 219`) and modern
/// `systemd` versions (including optional `IDX BOOT ID ...` header rows, UTF-8 em-dash `—` or
/// ASCII `--` separators, and timezone suffixes).
pub fn parse_journalctl_list_boots(text: &str) -> Vec<JournalBootRecord> {
    let mut records = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        // First two whitespace tokens must be `<boot_offset: i32>` and `<boot_id: hex/uuid>`.
        let mut split = line.splitn(3, char::is_whitespace);
        let Some(off_tok) = split.next() else {
            continue;
        };
        let Ok(boot_offset) = off_tok.trim().parse::<i32>() else {
            // Skips modern systemd header lines such as "IDX BOOT ID FIRST ENTRY LAST ENTRY".
            continue;
        };

        let Some(rest_after_off) = split.next().map(|s| {
            // splitn(3, is_whitespace) stops on the first space when multiple spaces separate columns,
            // so re-slice cleanly from after `off_tok`.
            let _ = s;
            line[off_tok.len()..].trim_start()
        }) else {
            continue;
        };

        let id_end = rest_after_off
            .find(char::is_whitespace)
            .unwrap_or(rest_after_off.len());
        let boot_id_raw = &rest_after_off[..id_end];
        if !is_valid_boot_id(boot_id_raw) {
            continue;
        }
        let boot_id = boot_id_raw.to_ascii_lowercase();
        let ts_span = rest_after_off[id_end..].trim();

        let (start_utc, end_utc) = parse_journal_boot_time_range(ts_span);

        records.push(JournalBootRecord {
            boot_offset,
            boot_id,
            start_utc,
            end_utc,
        });
    }

    records
}

fn is_valid_boot_id(tok: &str) -> bool {
    let hex_len = tok.bytes().filter(u8::is_ascii_hexdigit).count();
    let only_hex_or_dash = tok.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    only_hex_or_dash && hex_len == 32 && (tok.len() == 32 || tok.len() == 36)
}

fn parse_journal_boot_time_range(span: &str) -> (Option<String>, Option<String>) {
    if span.is_empty() {
        return (None, None);
    }

    // Modern & EL7 systemd separates FIRST ENTRY and LAST ENTRY with U+2014 em-dash (`—`),
    // or ASCII `--` under `LC_ALL=C`, or 2+ spaces in tabular output, or a single space
    // before the second weekday/date token.
    let (left, right) = if let Some((l, r)) = span.split_once('\u{2014}') {
        (l.trim(), Some(r.trim()))
    } else if let Some((l, r)) = span.split_once("--") {
        (l.trim(), Some(r.trim()))
    } else if let Some(idx) = span.find("  ") {
        let l = span[..idx].trim();
        let r = span[idx..].trim();
        (l, (!r.is_empty()).then_some(r))
    } else if let Some(split_idx) = find_second_timestamp_start(span) {
        (span[..split_idx].trim(), Some(span[split_idx..].trim()))
    } else {
        (span.trim(), None)
    };

    let start_utc = normalize_journal_entry_timestamp(left);
    let end_utc = right.and_then(normalize_journal_entry_timestamp);
    (start_utc, end_utc)
}

fn find_second_timestamp_start(span: &str) -> Option<usize> {
    const DAYS: [&str; 7] = ["Mon ", "Tue ", "Wed ", "Thu ", "Fri ", "Sat ", "Sun "];
    // Search after the first 19 bytes (at least one YYYY-MM-DD HH:MM:SS), advancing to a valid
    // UTF-8 char boundary so non-ASCII timestamps can never panic.
    let mut start_search = span.len().min(19);
    while start_search < span.len() && !span.is_char_boundary(start_search) {
        start_search += 1;
    }
    for (rel_idx, _) in span[start_search..].char_indices() {
        let idx = start_search + rel_idx;
        if idx == 0 || !span.as_bytes()[idx - 1].is_ascii_whitespace() {
            continue;
        }
        let tail = &span[idx..];
        if DAYS.iter().any(|d| tail.starts_with(d)) {
            return Some(idx);
        }
        // Bare ISO date `YYYY-MM-DD `
        let tb = tail.as_bytes();
        if tb.len() >= 11
            && tb[0..4].iter().all(u8::is_ascii_digit)
            && tb[4] == b'-'
            && tb[5..7].iter().all(u8::is_ascii_digit)
            && tb[7] == b'-'
            && tb[8..10].iter().all(u8::is_ascii_digit)
            && (tb[10] == b' ' || tb[10] == b'T')
        {
            return Some(idx);
        }
    }
    None
}

/// Normalize a single `journalctl --list-boots` timestamp column such as
/// `"Mon 2026-12-14 23:15:01 JST"`, `"Tue 2026-12-15 02:30:00 UTC"`,
/// `"2026-12-15 02:30:00 +0900"`, or `"2026-12-15T02:30:00Z"`.
fn normalize_journal_entry_timestamp(raw: &str) -> Option<String> {
    let trimmed = sanitize_control_chars(raw.trim());
    if trimmed.is_empty() {
        return None;
    }

    // Strip optional leading 3-letter weekday prefix ("Mon ", "Tue ", ...).
    let without_dow = strip_leading_weekday(&trimmed);

    // Direct ISO-8601 / numeric offset fast path.
    if let Some(epoch_s) = parse_iso_or_ras_datetime_to_utc(without_dow) {
        return Some(format_utc_iso8601(epoch_s));
    }

    // Handle `YYYY-MM-DD HH:MM:SS <TZ_ABBREV>` (e.g. `UTC`, `GMT`, `JST`, `EST`, `PST`, ...).
    let bytes = without_dow.as_bytes();
    if bytes.len() >= 19
        && bytes[..19].is_ascii()
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && (bytes[10] == b' ' || bytes[10] == b'T')
        && bytes[13] == b':'
        && bytes[16] == b':'
    {
        let year: i64 = without_dow[0..4].parse().ok()?;
        let month: u32 = without_dow[5..7].parse().ok()?;
        let day: u32 = without_dow[8..10].parse().ok()?;
        let hour: i64 = without_dow[11..13].parse().ok()?;
        let min: i64 = without_dow[14..16].parse().ok()?;
        let sec: i64 = without_dow[17..19].parse().ok()?;
        if (1..=12).contains(&month)
            && (1..=31).contains(&day)
            && (0..=23).contains(&hour)
            && (0..=59).contains(&min)
            && (0..=60).contains(&sec)
        {
            let mut rest = &without_dow[19..];
            if let Some(after_dot) = rest.strip_prefix('.') {
                let n = after_dot.bytes().take_while(u8::is_ascii_digit).count();
                rest = &after_dot[n..];
            }
            let tz = rest.trim();
            if let Some(offset_s) =
                parse_tz_offset_seconds(tz).or_else(|| known_unambiguous_tz_offset(tz))
            {
                let days = days_from_civil(year, month, day);
                if let Some(utc_s) = days
                    .checked_mul(86_400)
                    .and_then(|d| d.checked_add(hour * 3_600 + min * 60 + sec.min(59)))
                    .and_then(|s| s.checked_sub(offset_s))
                {
                    return Some(format_utc_iso8601(utc_s));
                }
            }
            if tz.is_empty() {
                return Some(format!(
                    "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
                    year,
                    month,
                    day,
                    hour,
                    min,
                    sec.min(59)
                ));
            }
            return Some(format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02} {}",
                year,
                month,
                day,
                hour,
                min,
                sec.min(59),
                tz
            ));
        }
    }

    Some(trimmed)
}

fn strip_leading_weekday(s: &str) -> &str {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    for d in DAYS {
        if let Some(rest) = s.strip_prefix(d) {
            if rest.starts_with(char::is_whitespace) {
                return rest.trim_start();
            }
        }
    }
    s
}

/// Convert widely-used unambiguous timezone abbreviations to signed UTC offsets in seconds.
/// Ambiguous abbreviations (e.g. `CST`) return `None` so callers never fabricate an offset.
fn known_unambiguous_tz_offset(tz: &str) -> Option<i64> {
    match tz {
        "UTC" | "GMT" | "Z" => Some(0),
        "JST" | "KST" => Some(9 * 3_600),
        "HKT" | "SGT" | "AWST" => Some(8 * 3_600),
        "CET" => Some(3_600),
        "CEST" => Some(2 * 3_600),
        "EST" => Some(-5 * 3_600),
        "EDT" => Some(-4 * 3_600),
        "CDT" => Some(-5 * 3_600),
        "MST" => Some(-7 * 3_600),
        "MDT" => Some(-6 * 3_600),
        "PST" => Some(-8 * 3_600),
        "PDT" => Some(-7 * 3_600),
        "AEST" => Some(10 * 3_600),
        "AEDT" => Some(11 * 3_600),
        _ => None,
    }
}

/// Stream-scan a plain or gzip-compressed (including multi-member `.gz`) log payload for
/// hardware, thermal, power, storage, GPU, OOM, watchdog, and kernel stability faults.
///
/// Strictly enforces [`LogScanLimits`] without loading the full decompressed stream into memory:
/// a multi-gigabyte gzip bomb stops cleanly at `limits.max_decompressed_bytes` with
/// `hit_limit = true`.
pub fn scan_log_stream(
    bytes: &[u8],
    is_gzip: bool,
    boot_offset: Option<i32>,
    limits: &LogScanLimits,
) -> Result<LogScanResult, String> {
    if is_gzip {
        let decoder = MultiGzDecoder::new(Cursor::new(bytes));
        scan_reader_bounded(decoder, boot_offset, limits)
    } else {
        scan_reader_bounded(Cursor::new(bytes), boot_offset, limits)
    }
}

fn scan_reader_bounded<R: Read>(
    reader: R,
    boot_offset: Option<i32>,
    limits: &LogScanLimits,
) -> Result<LogScanResult, String> {
    let take_cap = (limits.max_decompressed_bytes as u64).saturating_add(1);
    let mut limited = reader.take(take_cap);

    let mut chunk = [0u8; 8_192];
    let mut line_buf: Vec<u8> = Vec::with_capacity(512);
    let mut line_overflowed = false;

    let mut matches: Vec<HistoricalLogMatch> = Vec::new();
    let mut lines_scanned: usize = 0;
    let mut bytes_decompressed: usize = 0;
    let mut hit_limit = false;

    loop {
        let n = limited
            .read(&mut chunk)
            .map_err(|e| format!("failed reading log stream: {e}"))?;
        if n == 0 {
            break;
        }

        let prev_total = bytes_decompressed;
        let new_total = prev_total.saturating_add(n);
        let usable_n = if new_total > limits.max_decompressed_bytes {
            hit_limit = true;
            limits.max_decompressed_bytes.saturating_sub(prev_total)
        } else {
            n
        };
        bytes_decompressed = prev_total.saturating_add(usable_n);

        let mut stop_now = false;
        for &b in &chunk[..usable_n] {
            if b == b'\n' {
                if !process_raw_line(
                    &line_buf,
                    boot_offset,
                    limits,
                    &mut lines_scanned,
                    &mut matches,
                    &mut hit_limit,
                ) {
                    line_buf.clear();
                    stop_now = true;
                    break;
                }
                line_buf.clear();
                line_overflowed = false;
            } else if !line_overflowed {
                if line_buf.len() < MAX_SINGLE_LINE_BYTES {
                    line_buf.push(b);
                } else {
                    line_overflowed = true;
                }
            }
        }

        if stop_now || hit_limit {
            break;
        }
    }

    // Flush trailing unterminated line if we still have line/match headroom.
    if !line_buf.is_empty() && lines_scanned < limits.max_lines {
        let _ = process_raw_line(
            &line_buf,
            boot_offset,
            limits,
            &mut lines_scanned,
            &mut matches,
            &mut hit_limit,
        );
    }

    Ok(LogScanResult {
        matches,
        lines_scanned,
        bytes_decompressed,
        hit_limit,
    })
}

/// Returns `false` when line or match limits have been reached and scanning should stop.
fn process_raw_line(
    raw: &[u8],
    boot_offset: Option<i32>,
    limits: &LogScanLimits,
    lines_scanned: &mut usize,
    matches: &mut Vec<HistoricalLogMatch>,
    hit_limit: &mut bool,
) -> bool {
    if *lines_scanned >= limits.max_lines {
        *hit_limit = true;
        return false;
    }
    *lines_scanned += 1;

    let trimmed_bytes = raw.strip_suffix(b"\r").unwrap_or(raw);
    if trimmed_bytes.is_empty() {
        return true;
    }

    let lossy = String::from_utf8_lossy(trimmed_bytes);
    let clean_line = sanitize_control_chars(lossy.trim());
    if clean_line.is_empty() {
        return true;
    }

    let (timestamp, body) = parse_line_timestamp(&clean_line);
    if let Some((kind, dedup_key)) = classify_historical_log_line(body) {
        if matches.len() >= limits.max_matches {
            *hit_limit = true;
            return false;
        }
        matches.push(HistoricalLogMatch {
            kind,
            timestamp,
            boot_offset,
            line: clean_line,
            dedup_key,
        });
    }

    true
}

/// Extract a leading timestamp (RFC5424, `journalctl -o short-unix`, RFC3164, or `dmesg [secs]`)
/// and return `(normalized_timestamp, remaining_line_body)`.
fn parse_line_timestamp(line: &str) -> (Option<String>, &str) {
    // 1. RFC5424 / ISO-8601 prefix: `2026-12-14T14:15:01Z ...` or `2026-12-14T23:15:01.123+09:00 ...`
    if let Some(first_ws) = line.find(char::is_whitespace) {
        let tok = &line[..first_ws];
        if tok.len() >= 20 && tok.as_bytes()[4] == b'-' && tok.as_bytes()[7] == b'-' {
            if let Some(epoch_s) = parse_iso_or_ras_datetime_to_utc(tok) {
                return (
                    Some(format_utc_iso8601(epoch_s)),
                    line[first_ws..].trim_start(),
                );
            }
        }
        // 2. `journalctl -o short-unix`: `1765721701.123456 host kernel: ...`
        if let Some(epoch_s) = parse_short_unix_token(tok) {
            return (
                Some(format_utc_iso8601(epoch_s)),
                line[first_ws..].trim_start(),
            );
        }
    }

    // 3. RFC3164 prefix: `Dec 14 23:15:01 ...` or `Dec  4 03:05:09 ...`
    if let Some((ts, rest)) = parse_rfc3164_prefix(line) {
        return (Some(ts), rest);
    }

    // 4. `dmesg` monotonic bracket prefix: `[12345.678901] ...` or `[   12.345] ...`
    if let Some((ts, rest)) = parse_dmesg_bracket_prefix(line) {
        return (Some(ts), rest);
    }

    (None, line)
}

fn parse_short_unix_token(tok: &str) -> Option<i64> {
    let (sec_part, frac_part) = match tok.split_once('.') {
        Some((s, f)) => (s, Some(f)),
        None => (tok, None),
    };
    if !(9..=12).contains(&sec_part.len()) || !sec_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(f) = frac_part {
        if f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let secs = sec_part.parse::<i64>().ok()?;
    // Guard against arbitrary numeric prefixes (require epoch >= 2001-09-09T01:46:40Z).
    (secs >= 1_000_000_000).then_some(secs)
}

fn parse_rfc3164_prefix(line: &str) -> Option<(String, &str)> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    if line.len() < 16 || !line.as_bytes()[..16].is_ascii() {
        return None;
    }
    let mon = &line[0..3];
    if !MONTHS.contains(&mon) || line.as_bytes()[3] != b' ' {
        return None;
    }
    // RFC3164 day occupies columns 4..6 (either " 4" or "14"), followed by space and HH:MM:SS.
    let day_str = line[4..6].trim();
    let day: u32 = day_str.parse().ok()?;
    if !(1..=31).contains(&day) || line.as_bytes()[6] != b' ' {
        return None;
    }
    let time_part = &line[7..15];
    let tb = time_part.as_bytes();
    if tb[2] != b':' || tb[5] != b':' {
        return None;
    }
    let hh: u32 = time_part[0..2].parse().ok()?;
    let mm: u32 = time_part[3..5].parse().ok()?;
    let ss: u32 = time_part[6..8].parse().ok()?;
    if hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    if line.len() > 15 && !line.as_bytes()[15].is_ascii_whitespace() {
        return None;
    }

    let ts = format!("{mon} {day:02} {time_part}");
    Some((ts, line[15..].trim_start()))
}

fn parse_dmesg_bracket_prefix(line: &str) -> Option<(String, &str)> {
    let rest = line.strip_prefix('[')?;
    let close = rest.find(']')?;
    let inside = rest[..close].trim();
    if inside.is_empty() || inside.len() > 32 {
        return None;
    }
    // Check numeric monotonic timestamp like `12345.678901`.
    if let Some((sec, frac)) = inside.split_once('.') {
        if !sec.is_empty()
            && !frac.is_empty()
            && sec.bytes().all(|b| b.is_ascii_digit())
            && frac.bytes().all(|b| b.is_ascii_digit())
        {
            return Some((format!("[{inside}]"), rest[close + 1..].trim_start()));
        }
    }
    None
}

/// Classify a log message body against all 15 historical fault patterns in deterministic priority
/// order (most specific signatures first to avoid collisions such as `mce: ... temperature above
/// threshold` or `NVRM: Xid ... fallen off the bus`).
fn classify_historical_log_line(body: &str) -> Option<(HistoricalLogKind, String)> {
    let lower = body.to_ascii_lowercase();

    // 1. NVIDIA GPU fallen off the bus (precedes generic NVRM Xid so Xid 79 maps accurately).
    if lower.contains("fallen off the bus") {
        let bdf = extract_first_pci_bdf(body).unwrap_or_else(|| "unknown".to_string());
        return Some((
            HistoricalLogKind::NvidiaFallenOffBus,
            format!("nvidia:fallen_off_bus:{bdf}"),
        ));
    }

    // 2. NVIDIA Xid error.
    if lower.contains("nvrm: xid") {
        let xid = extract_xid_code(body)
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let bdf = extract_first_pci_bdf(body).unwrap_or_else(|| "unknown".to_string());
        return Some((
            HistoricalLogKind::NvidiaXid,
            format!("nvidia:xid:{xid}:{bdf}"),
        ));
    }

    // 2b. AMD amdgpu RAS / GPU reset / ring timeout error.
    if lower.contains("amdgpu") {
        if let Some(amd_fault) = crate::amd_gpu::correlate_amdgpu_ras_log_line(body) {
            let bdf = amd_fault.pci_bdf.unwrap_or_else(|| "unknown".to_string());
            let block = amd_fault.ras_block.unwrap_or_else(|| "general".to_string());
            return Some((
                HistoricalLogKind::AmdgpuRas,
                format!("amdgpu:{block}:{bdf}"),
            ));
        }
    }

    // 3. Thermal throttling (must precede MCE because Linux prints `mce: CPU0: Package temperature above threshold`).
    if lower.contains("package temperature above threshold")
        || lower.contains("core temperature above threshold")
        || lower.contains("cpu clock throttled")
        || lower.contains("thermal throttle")
        || lower.contains("thermal throttling")
    {
        let scope = if lower.contains("core temperature") {
            "core_throttle"
        } else {
            "pkg_throttle"
        };
        return Some((
            HistoricalLogKind::ThermalThrottle,
            format!("thermal:{scope}"),
        ));
    }

    // 4. Power limit / PROCHOT (must also precede MCE because Linux logs `mce: CPU0: Package power limit notification`).
    if lower.contains("prochot")
        || lower.contains("package power limit")
        || lower.contains("core power limit")
        || lower.contains("power limit")
    {
        let tag = if lower.contains("prochot") {
            "prochot"
        } else {
            "limit"
        };
        return Some((HistoricalLogKind::PowerLimit, format!("power:{tag}")));
    }

    // 5. Watchdog reset / lockup detector.
    let is_itco = lower.contains("itco_wdt");
    let is_sp5100 = lower.contains("sp5100_tco");
    let is_wdt_driver_fault = (is_itco || is_sp5100) && is_watchdog_driver_fault(&lower);
    if lower.contains("watchdog: bug: soft lockup")
        || lower.contains("watchdog detected hard lockup")
        || lower.contains("watchdog did not stop")
        || lower.contains("watchdog reset")
        || lower.contains("watchdog timeout")
        || is_wdt_driver_fault
    {
        let sub = if lower.contains("hard lockup") {
            "hard_lockup"
        } else if lower.contains("soft lockup") {
            "soft_lockup"
        } else if is_itco {
            "itco_wdt"
        } else {
            "reset"
        };
        return Some((HistoricalLogKind::WatchdogReset, format!("watchdog:{sub}")));
    }

    // 6. RCU stall.
    if lower.contains("rcu_sched self-detected stall")
        || lower.contains("rcu_preempt self-detected stall")
        || lower.contains("rcu_sched detected stalls")
        || lower.contains("rcu_preempt detected stalls")
        || lower.contains("detected stalls on cpus/tasks")
        || lower.contains("rcu stall")
    {
        return Some((HistoricalLogKind::RcuStall, "kernel:rcu_stall".to_string()));
    }

    // 7. Soft lockup / hung task.
    if lower.contains("soft lockup")
        || lower.contains("hard lockup")
        || lower.contains("blocked for more than")
        || lower.contains("hung_task")
        || lower.contains("hung task")
    {
        let sub = if lower.contains("blocked for more than") || lower.contains("hung") {
            "hung_task"
        } else {
            "soft_lockup"
        };
        return Some((
            HistoricalLogKind::SoftLockupOrHungTask,
            format!("kernel:{sub}"),
        ));
    }

    // 8. OOM-killer.
    if lower.contains("out of memory: killed process")
        || lower.contains("out of memory: kill process")
        || lower.contains("oom-kill:")
        || lower.contains("invoked oom-killer")
    {
        return Some((HistoricalLogKind::OomKiller, "oom:killer".to_string()));
    }

    // 9. Kernel panic / BUG / Oops.
    if lower.contains("kernel panic")
        || lower.contains("kernel bug at")
        || lower.contains("bug: unable to handle")
        || lower.contains("bug: kernel null pointer")
        || lower.contains("bug: bad page")
        || lower.contains("bug: scheduling while atomic")
        || lower.contains("general protection fault:")
        || lower.contains("internal error: oops")
        || lower.contains("oops: 000")
    {
        let sub = if lower.contains("kernel panic") {
            "panic"
        } else if lower.contains("oops") || lower.contains("general protection fault") {
            "oops"
        } else {
            "bug"
        };
        return Some((HistoricalLogKind::KernelPanicOrBug, format!("kernel:{sub}")));
    }

    // 10. HWPoison / EDAC UE & CE.
    if lower.contains("hwpoison")
        || lower.contains("memory_failure:")
        || lower.contains("memory failure:")
        || lower.contains("uncorrected hardware memory error")
    {
        return Some((HistoricalLogKind::EdacUe, "edac:ue:hwpoison".to_string()));
    }
    if lower.contains("edac ") || lower.starts_with("edac:") {
        let is_ue = has_word(&lower, "ue")
            || lower.contains("uncorrected")
            || lower.contains("uncorrectable");
        let is_ce = !is_ue && (has_word(&lower, "ce") || lower.contains("corrected"));
        if is_ue || is_ce {
            let mc = extract_mc_tag(&lower).unwrap_or_else(|| "mc_unknown".to_string());
            return if is_ue {
                Some((HistoricalLogKind::EdacUe, format!("edac:ue:{mc}")))
            } else {
                Some((HistoricalLogKind::EdacCe, format!("edac:ce:{mc}")))
            };
        }
    }

    // 11. MCE / Hardware Error.
    if lower.contains("[hardware error]")
        || (lower.contains("hardware error")
            && !lower.contains("no hardware error")
            && !lower.contains("0 hardware error"))
        || lower.contains("machine check events logged")
        || lower.contains("machine check exception")
        || lower.contains("machine check:")
        || (lower.contains("mce:")
            && (lower.contains("bank ")
                || lower.contains("uncorrected")
                || lower.contains("corrected")
                || lower.contains("fatal")
                || lower.contains("status")))
    {
        let bank = extract_u64_after_word(&lower, "bank");
        let addr = extract_hex_after_word(&lower, "addr");
        let dedup = match (bank, addr) {
            (Some(b), Some(a)) => format!("mce:bank{b}:addr{a}"),
            (Some(b), None) => format!("mce:bank{b}"),
            (None, Some(a)) => format!("mce:addr{a}"),
            (None, None) => "mce:hardware_error".to_string(),
        };
        return Some((HistoricalLogKind::MceHardwareError, dedup));
    }

    // 12. PCIe Link Down / DPC / Surprise Down (precedes generic PCIe AER).
    if lower.contains("dpc: containment")
        || lower.contains("downstream port containment")
        || lower.contains("surprise down")
        || ((lower.contains("pciehp") || lower.contains("pcie") || lower.contains("pci "))
            && (lower.contains("link down") || lower.contains("data link layer link active")))
    {
        let bdf = extract_first_pci_bdf(body).unwrap_or_else(|| "unknown".to_string());
        return Some((
            HistoricalLogKind::PcieLinkDown,
            format!("pcie:link_down:{bdf}"),
        ));
    }

    // 13. PCIe AER.
    if lower.contains("pcie bus error:")
        || (lower.contains("aer:")
            && (lower.contains("corrected")
                || lower.contains("uncorrected")
                || lower.contains("uncorrectable")
                || lower.contains("fatal")
                || lower.contains("error")
                || lower.contains("multiple")))
    {
        let bdf = extract_first_pci_bdf(body).unwrap_or_else(|| "unknown".to_string());
        let sev = if lower.contains("fatal")
            && !lower.contains("non-fatal")
            && !lower.contains("nonfatal")
        {
            "fatal"
        } else if lower.contains("uncorrected") || lower.contains("uncorrectable") {
            "uncorrected"
        } else {
            "corrected"
        };
        return Some((HistoricalLogKind::PcieAer, format!("pcie_aer:{sev}:{bdf}")));
    }

    // 14. Storage (NVMe / SCSI / ATA / block) I/O reset or media error.
    if is_storage_io_or_media_error(&lower) {
        let dev = extract_storage_dev_tag(&lower).unwrap_or_else(|| "unknown".to_string());
        return Some((
            HistoricalLogKind::StorageIoResetOrMedia,
            format!("storage:io:{dev}"),
        ));
    }

    None
}

fn is_watchdog_driver_fault(lower: &str) -> bool {
    const BENIGN_BANNERS: [&str; 7] = [
        "timer driver",
        "initialized",
        "found",
        "mmio",
        "registered",
        "loaded",
        "version",
    ];
    const FAULT_TERMS: [&str; 9] = [
        "did not stop",
        "reset",
        "timeout",
        "expired",
        "failed",
        "error",
        "hang",
        "cardreset",
        "unexpected close",
    ];

    if FAULT_TERMS.iter().any(|t| lower.contains(t)) {
        return true;
    }
    if BENIGN_BANNERS.iter().any(|t| lower.contains(t)) {
        return false;
    }
    false
}

fn is_storage_io_or_media_error(lower: &str) -> bool {
    if lower.contains("blk_update_request: i/o error")
        || lower.contains("i/o error, dev ")
        || lower.contains("buffer i/o error on dev")
        || lower.contains("rejecting i/o to offline device")
        || lower.contains("critical medium error")
        || lower.contains("sense key: medium error")
        || lower.contains("sense key : medium error")
        || lower.contains("sense key: hardware error")
        || lower.contains("sense key : hardware error")
        || lower.contains("media and data integrity")
        || lower.contains("ext4-fs error")
    {
        return true;
    }

    if lower.contains("nvme")
        && (lower.contains("resetting controller")
            || lower.contains("controller is down")
            || lower.contains("i/o ") && lower.contains("timeout")
            || lower.contains("aborting command")
            || lower.contains("critical warning")
            || lower.contains("medium error")
            || lower.contains("i/o error"))
    {
        return true;
    }

    if lower.contains("ata")
        && (lower.contains("hard resetting link")
            || lower.contains("softreset failed")
            || lower.contains("failed command:")
            || lower.contains("uncorrectable error")
            || lower.contains("drdy err")
            || lower.contains("media error"))
    {
        return true;
    }

    if lower.contains("scsi") || lower.contains("sd ") {
        if lower.contains("host reset")
            || lower.contains("aborting command")
            || lower.contains("medium error")
        {
            return true;
        }
        if lower.contains("device reset")
            && !lower.contains("power-on or device reset occurred")
            && (lower.contains("eh_")
                || lower.contains("abort")
                || lower.contains("failed")
                || lower.contains("i/o error")
                || lower.contains("medium error")
                || lower.contains("timeout")
                || lower.contains("offline"))
        {
            return true;
        }
    }

    false
}

fn has_word(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_idx = idx + nlen;
        let after_ok = after_idx >= bytes.len() || !bytes[after_idx].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn extract_first_pci_bdf(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let len = bytes.len();
    // Full BDF `DDDD:BB:DD.F` (12 chars) or NVIDIA `DDDD:BB:DD` (10 chars).
    for i in 0..len {
        if i + 12 <= len
            && bytes[i + 4] == b':'
            && bytes[i + 7] == b':'
            && bytes[i + 10] == b'.'
            && bytes[i..i + 4].iter().all(u8::is_ascii_hexdigit)
            && bytes[i + 5..i + 7].iter().all(u8::is_ascii_hexdigit)
            && bytes[i + 8..i + 10].iter().all(u8::is_ascii_hexdigit)
            && bytes[i + 11].is_ascii_hexdigit()
        {
            return Some(s[i..i + 12].to_ascii_lowercase());
        }
    }
    // NVIDIA Xid format `(PCI:0000:81:00)` (10 chars without `.0`).
    for i in 0..len {
        if i + 10 <= len
            && bytes[i + 4] == b':'
            && bytes[i + 7] == b':'
            && bytes[i..i + 4].iter().all(u8::is_ascii_hexdigit)
            && bytes[i + 5..i + 7].iter().all(u8::is_ascii_hexdigit)
            && bytes[i + 8..i + 10].iter().all(u8::is_ascii_hexdigit)
        {
            return Some(format!("{}.0", s[i..i + 10].to_ascii_lowercase()));
        }
    }
    None
}

fn extract_xid_code(s: &str) -> Option<u32> {
    let lower = s.to_ascii_lowercase();
    let pos = lower.find("nvrm: xid")?;
    let after = &s[pos + "nvrm: xid".len()..];
    let after_paren = after.find(')').map(|i| &after[i + 1..]).unwrap_or(after);
    let after_colon = after_paren
        .strip_prefix(':')
        .unwrap_or(after_paren)
        .trim_start();
    let digits: String = after_colon
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u32>().ok()
}

fn extract_mc_tag(lower: &str) -> Option<String> {
    let idx = lower.find("mc")?;
    let rest = &lower[idx + 2..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        Some(format!("mc{digits}"))
    }
}

fn extract_u64_after_word(lower: &str, keyword: &str) -> Option<u64> {
    let idx = lower.find(keyword)?;
    let rest = lower[idx + keyword.len()..]
        .trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ':' || c == '=');
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

fn extract_hex_after_word(lower: &str, keyword: &str) -> Option<String> {
    let idx = lower.find(keyword)?;
    let rest = lower[idx + keyword.len()..]
        .trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ':' || c == '=');
    let stripped = rest.strip_prefix("0x").unwrap_or(rest);
    let hex: String = stripped
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    if hex.is_empty() {
        None
    } else {
        Some(format!("0x{hex}"))
    }
}

fn extract_storage_dev_tag(lower: &str) -> Option<String> {
    for prefix in ["nvme", "ata", "sd"] {
        let mut pos = 0;
        while let Some(rel) = lower[pos..].find(prefix) {
            let idx = pos + rel;
            let before_ok = idx == 0 || !lower.as_bytes()[idx - 1].is_ascii_alphanumeric();
            if before_ok {
                let tok: String = lower[idx..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric())
                    .collect();
                if tok.len() > prefix.len()
                    && (prefix != "sd" || tok.as_bytes()[2].is_ascii_lowercase())
                {
                    return Some(tok);
                }
            }
            pos = idx + 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::write::GzEncoder;
    use flate2::Compression;

    use super::*;

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).expect("write gzip payload");
        enc.finish().expect("finish gzip")
    }

    #[test]
    fn parses_el7_and_modern_journalctl_list_boots() {
        let el7_out = "\
-2 4f1a2b3c4d5e6f708192a3b4c5d6e7f8 Mon 2026-12-10 09:00:00 JST\u{2014}Mon 2026-12-10 18:30:12 JST
-1 9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d Tue 2026-12-14 01:05:11 UTC--Tue 2026-12-14 22:11:44 UTC
 0 11111111222233334444555566667777 Tue 2026-12-15 02:30:00 +0900\u{2014}Tue 2026-12-15 04:30:00 +0900
";
        let el7 = parse_journalctl_list_boots(el7_out);
        assert_eq!(el7.len(), 3);
        assert_eq!(el7[0].boot_offset, -2);
        assert_eq!(el7[0].boot_id, "4f1a2b3c4d5e6f708192a3b4c5d6e7f8");
        assert_eq!(el7[0].start_utc.as_deref(), Some("2026-12-10T00:00:00Z"));
        assert_eq!(el7[0].end_utc.as_deref(), Some("2026-12-10T09:30:12Z"));

        assert_eq!(el7[1].boot_offset, -1);
        assert_eq!(el7[1].start_utc.as_deref(), Some("2026-12-14T01:05:11Z"));
        assert_eq!(el7[1].end_utc.as_deref(), Some("2026-12-14T22:11:44Z"));

        assert_eq!(el7[2].boot_offset, 0);
        assert_eq!(el7[2].start_utc.as_deref(), Some("2026-12-14T17:30:00Z"));
        assert_eq!(el7[2].end_utc.as_deref(), Some("2026-12-14T19:30:00Z"));

        // Modern systemd 254+ with column header line and dashed UUID.
        let modern_out = "\
IDX BOOT ID                          FIRST ENTRY                 LAST ENTRY
 -1 aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee Mon 2026-12-14 12:00:00 UTC Mon 2026-12-14 13:00:00 UTC
  0 11111111-2222-3333-4444-555555555555 Tue 2026-12-15 00:00:00 UTC  Tue 2026-12-15 04:00:00 UTC
";
        let modern = parse_journalctl_list_boots(modern_out);
        assert_eq!(modern.len(), 2);
        assert_eq!(modern[0].boot_offset, -1);
        assert_eq!(modern[0].start_utc.as_deref(), Some("2026-12-14T12:00:00Z"));
        assert_eq!(modern[0].end_utc.as_deref(), Some("2026-12-14T13:00:00Z"));
        assert_eq!(modern[1].boot_offset, 0);
        assert_eq!(modern[1].start_utc.as_deref(), Some("2026-12-15T00:00:00Z"));
        assert_eq!(modern[1].end_utc.as_deref(), Some("2026-12-15T04:00:00Z"));
    }

    #[test]
    fn detects_all_fifteen_fault_patterns_and_all_timestamp_formats() {
        let log = "\
Dec 14 23:15:01 node-a kernel: mce: [Hardware Error]: CPU 0: Machine Check: 0 Bank 4: b200000000000090 ADDR 12345000
2026-12-14T14:16:00Z node-a kernel: EDAC MC0: 1 CE memory read error on CPU_SrcID#0_MC#0_Chan#0_DIMM#0
2026-12-14T23:17:00+09:00 node-a kernel: EDAC MC1: 1 UE memory scrub error on DIMM_B1
1765721880.123456 node-a kernel: pcieport 0000:00:01.0: AER: Uncorrected (Fatal) error received: 0000:81:00.0
[12345.678] pciehp 0000:80:01.0:pcie004: Slot(1): Link Down
Dec 14 23:19:00 node-a kernel: blk_update_request: I/O error, dev nvme0n1, sector 204800
Dec 14 23:20:00 node-a kernel: Kernel panic - not syncing: Fatal exception in interrupt
Dec 14 23:21:00 node-a kernel: INFO: task kworker/0:1:42 blocked for more than 120 seconds.
Dec 14 23:22:00 node-a kernel: rcu: INFO: rcu_sched self-detected stall on CPU 4
Dec 14 23:23:00 node-a kernel: Out of memory: Killed process 4242 (worker) total-vm:65536000kB
Dec 14 23:24:00 node-a kernel: mce: CPU0: Package temperature above threshold, cpu clock throttled
Dec 14 23:25:00 node-a kernel: mce: CPU0: Package power limit notification (PROCHOT asserted)
Dec 14 23:26:00 node-a kernel: NVRM: Xid (PCI:0000:81:00): 48, pid=1001, An uncorrectable double bit error (DBE)
Dec 14 23:27:00 node-a kernel: NVRM: Xid (PCI:0000:81:00): 79, GPU has fallen off the bus.
Dec 14 23:28:00 node-a kernel: watchdog: BUG: soft lockup - CPU#3 stuck for 22s!
Dec 14 23:29:00 node-a kernel: iTCO_wdt: Watchdog did not stop!
Dec 14 23:30:00 node-a kernel: Watchdog detected hard LOCKUP on cpu 2
";

        let res = scan_log_stream(log.as_bytes(), false, Some(-1), &LogScanLimits::default())
            .expect("scan plain log");
        assert!(!res.hit_limit);
        assert_eq!(res.lines_scanned, 17);
        assert_eq!(res.matches.len(), 17);

        // Verify timestamp formats across the first 5 lines.
        assert_eq!(res.matches[0].timestamp.as_deref(), Some("Dec 14 23:15:01"));
        assert_eq!(
            res.matches[1].timestamp.as_deref(),
            Some("2026-12-14T14:16:00Z")
        );
        assert_eq!(
            res.matches[2].timestamp.as_deref(),
            Some("2026-12-14T14:17:00Z")
        );
        assert_eq!(
            res.matches[3].timestamp.as_deref(),
            Some("2025-12-14T14:18:00Z")
        );
        assert_eq!(res.matches[4].timestamp.as_deref(), Some("[12345.678]"));

        let kinds: Vec<HistoricalLogKind> = res.matches.iter().map(|m| m.kind).collect();
        assert_eq!(
            kinds,
            vec![
                HistoricalLogKind::MceHardwareError,
                HistoricalLogKind::EdacCe,
                HistoricalLogKind::EdacUe,
                HistoricalLogKind::PcieAer,
                HistoricalLogKind::PcieLinkDown,
                HistoricalLogKind::StorageIoResetOrMedia,
                HistoricalLogKind::KernelPanicOrBug,
                HistoricalLogKind::SoftLockupOrHungTask,
                HistoricalLogKind::RcuStall,
                HistoricalLogKind::OomKiller,
                HistoricalLogKind::ThermalThrottle,
                HistoricalLogKind::PowerLimit,
                HistoricalLogKind::NvidiaXid,
                HistoricalLogKind::NvidiaFallenOffBus,
                HistoricalLogKind::WatchdogReset,
                HistoricalLogKind::WatchdogReset,
                HistoricalLogKind::WatchdogReset,
            ]
        );
        assert_eq!(res.matches[0].dedup_key, "mce:bank4:addr0x12345000");
        assert_eq!(res.matches[12].dedup_key, "nvidia:xid:48:0000:81:00.0");
        assert_eq!(
            res.matches[13].dedup_key,
            "nvidia:fallen_off_bus:0000:81:00.0"
        );
        assert_eq!(res.matches[0].boot_offset, Some(-1));
    }

    #[test]
    fn scans_single_and_multi_member_gzip_rotated_logs() {
        let part1 = b"2026-12-14T10:00:00Z host kernel: Out of memory: Killed process 99 (app)\n";
        let part2 = b"2026-12-14T10:05:00Z host kernel: nvme nvme0: Resetting controller\n";

        let gz1 = gzip_bytes(part1);
        let res1 = scan_log_stream(&gz1, true, None, &LogScanLimits::default())
            .expect("scan single-member gz");
        assert_eq!(res1.matches.len(), 1);
        assert_eq!(res1.matches[0].kind, HistoricalLogKind::OomKiller);

        // Concatenate two independent gzip members (RFC 1952 multi-member archive).
        let mut multi_gz = gz1;
        multi_gz.extend_from_slice(&gzip_bytes(part2));

        let res_multi = scan_log_stream(&multi_gz, true, Some(-2), &LogScanLimits::default())
            .expect("scan multi-member gz");
        assert_eq!(res_multi.matches.len(), 2);
        assert_eq!(res_multi.matches[0].kind, HistoricalLogKind::OomKiller);
        assert_eq!(
            res_multi.matches[1].kind,
            HistoricalLogKind::StorageIoResetOrMedia
        );
        assert_eq!(res_multi.bytes_decompressed, part1.len() + part2.len());
        assert!(!res_multi.hit_limit);
    }

    #[test]
    fn neutralizes_synthetic_gzip_bomb_with_strict_byte_cap() {
        // Compress 4 MiB of zeros (compresses to ~4 KiB!) and enforce a 64 KiB cap.
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        let zeros = vec![b'0'; 64 * 1024];
        for _ in 0..64 {
            enc.write_all(&zeros).expect("write bomb chunk");
        }
        let bomb = enc.finish().expect("finish bomb");
        assert!(
            bomb.len() < 32 * 1024,
            "synthetic bomb should compress tightly"
        );

        let limits = LogScanLimits {
            max_decompressed_bytes: 64 * 1024,
            max_lines: 10_000,
            max_matches: 100,
        };
        let res = scan_log_stream(&bomb, true, None, &limits).expect("bounded bomb scan");
        assert!(res.hit_limit, "gzip bomb MUST trigger hit_limit");
        assert_eq!(res.bytes_decompressed, 64 * 1024);
        assert!(res.matches.is_empty());
    }

    #[test]
    fn ignores_benign_boot_and_daemon_syslog_noise() {
        let benign = "\
Dec 14 08:00:01 node-a kernel: EDAC MC: Ver: 3.0.0
Dec 14 08:00:02 node-a kernel: mce: CPU supports 22 MCE banks
Dec 14 08:00:03 node-a kernel: nvme nvme0: pci function 0000:01:00.0
Dec 14 08:00:04 node-a kernel: ata1: SATA link up 6.0 Gbps (SStatus 133 SControl 300)
Dec 14 08:00:05 node-a kernel: pcieport 0000:00:01.0: AER: enabled with IRQ 25
Dec 14 08:00:06 node-a systemd[1]: Started System Logging Service.
";
        let res = scan_log_stream(benign.as_bytes(), false, Some(0), &LogScanLimits::default())
            .expect("scan benign");
        assert_eq!(res.lines_scanned, 6);
        assert!(
            res.matches.is_empty(),
            "unexpected false positives: {:?}",
            res.matches
        );
    }

    #[test]
    fn enforces_max_lines_and_max_matches_and_errors_on_corrupt_gzip() {
        let mut big_plain = String::new();
        for i in 0..50 {
            big_plain.push_str(&format!(
                "2026-12-14T10:00:00Z host kernel: Out of memory: Killed process {i} (proc)\n"
            ));
        }

        let match_capped = scan_log_stream(
            big_plain.as_bytes(),
            false,
            None,
            &LogScanLimits {
                max_decompressed_bytes: 1024 * 1024,
                max_lines: 1000,
                max_matches: 5,
            },
        )
        .expect("scan match-capped");
        assert!(match_capped.hit_limit);
        assert_eq!(match_capped.matches.len(), 5);

        let line_capped = scan_log_stream(
            big_plain.as_bytes(),
            false,
            None,
            &LogScanLimits {
                max_decompressed_bytes: 1024 * 1024,
                max_lines: 10,
                max_matches: 100,
            },
        )
        .expect("scan line-capped");
        assert!(line_capped.hit_limit);
        assert_eq!(line_capped.lines_scanned, 10);

        let err = scan_log_stream(b"not-a-gzip-stream", true, None, &LogScanLimits::default());
        assert!(err.is_err());
    }

    #[test]
    fn non_ascii_and_invalid_utf8_bytes_never_panic_in_syslog_and_journal_parsers() {
        // Invalid UTF-8 bytes become U+FFFD (3-byte char) after lossy decoding and must not panic
        // on fixed-offset RFC3164 / ISO-8601 slicing.
        let invalid_bytes = b"a\xff\xff\xff\xff\xff\xff\xff\n2026-12-14T12:34:\xe3\x81\x82Z host kernel: mce: Bank 4\n";
        let res = scan_log_stream(invalid_bytes, false, None, &LogScanLimits::default())
            .expect("scan invalid/non-ascii stream");
        assert_eq!(res.lines_scanned, 2);

        // Non-ASCII multi-byte characters crossing byte 19 in `journalctl --list-boots` must not panic.
        let non_ascii_boots = "-1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \u{6708}\u{6708}\u{6708}\u{6708}\u{6708}\u{6708}\u{6708} 2026-12-14 01:00:00 UTC\n\
                                0 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb 2026-12-14 12:34:\u{3042} UTC\n";
        let boots = parse_journalctl_list_boots(non_ascii_boots);
        assert_eq!(boots.len(), 2);
        assert_eq!(boots[0].boot_offset, -1);
        assert_eq!(boots[1].boot_offset, 0);
    }

    #[test]
    fn gates_watchdog_driver_banners_and_scsi_unit_attention_while_keeping_real_faults() {
        let benign = "\
Dec 22 17:40:51 node-a kernel: sp5100_tco: SP5100/SB800 TCO WatchDog Timer Driver
Dec 22 17:40:52 node-a kernel: sp5100_tco: initialized. heartbeat=60 sec (nowayout=0)
Dec 22 17:40:53 node-a kernel: sp5100_tco: Using 0xfeb00000 for watchdog MMIO address
Dec 22 17:40:54 node-a kernel: iTCO_wdt: Intel TCO WatchDog Timer Driver v1.11
Dec 22 17:40:55 node-a kernel: iTCO_wdt: Found a ICH10 TCO device (Version=2, TCOBASE=0x0860)
Dec 22 17:40:56 node-a kernel: iTCO_wdt iTCO_wdt: initialized. heartbeat=30 sec (nowayout=0)
Dec 22 17:40:57 node-a kernel: sd 13:0:0:0: Power-on or device reset occurred
Dec 22 17:40:58 node-a kernel: sd 13:0:0:0: [sdb] tag#0 Add. Sense: Power-on or device reset occurred
Dec 22 17:40:59 node-a kernel: scsi 0:0:0:0: device reset
";
        let benign_res = scan_log_stream(benign.as_bytes(), false, None, &LogScanLimits::default())
            .expect("scan benign watchdog and scsi lines");
        assert!(
            benign_res.matches.is_empty(),
            "unexpected false positives: {:?}",
            benign_res.matches
        );

        let faults = "\
Dec 22 17:41:00 node-a kernel: sp5100_tco: watchdog timeout
Dec 22 17:41:01 node-a kernel: sp5100_tco: Unexpected close, not stopping watchdog!
Dec 22 17:41:02 node-a kernel: iTCO_wdt: Watchdog did not stop!
Dec 22 17:41:03 node-a kernel: iTCO_wdt: cardreset
Dec 22 17:41:04 node-a kernel: sp5100_tco: version 0.05 watchdog failed to stop
Dec 22 17:41:05 node-a kernel: iTCO_wdt: Found a watchdog error, failed to reset
Dec 22 17:41:06 node-a kernel: sp5100_tco: failed to initialize MMIO, watchdog error
Dec 22 17:41:07 node-a kernel: iTCO_wdt: cardreset failed (version 2)
Dec 22 17:41:08 node-a kernel: sp5100_tco: watchdog hardware not found, unexpected close
Dec 22 17:41:09 node-a kernel: sd 13:0:0:0: [sdb] scsi_eh_1: device reset failed
Dec 22 17:41:10 node-a kernel: scsi host1: aborting command
Dec 22 17:41:11 node-a kernel: sd 13:0:0:0: [sdb] Sense Key: Medium Error
Dec 22 17:41:12 node-a kernel: nvme0n1: Sense Key : Medium Error
Dec 22 17:41:13 node-a kernel: blk_update_request: I/O error, dev sdb, sector 4096
";
        let fault_res = scan_log_stream(faults.as_bytes(), false, None, &LogScanLimits::default())
            .expect("scan real watchdog and scsi faults");
        let kinds: Vec<HistoricalLogKind> = fault_res.matches.iter().map(|m| m.kind).collect();
        assert_eq!(
            kinds,
            vec![
                HistoricalLogKind::WatchdogReset,
                HistoricalLogKind::WatchdogReset,
                HistoricalLogKind::WatchdogReset,
                HistoricalLogKind::WatchdogReset,
                HistoricalLogKind::WatchdogReset,
                HistoricalLogKind::WatchdogReset,
                HistoricalLogKind::WatchdogReset,
                HistoricalLogKind::WatchdogReset,
                HistoricalLogKind::WatchdogReset,
                HistoricalLogKind::StorageIoResetOrMedia,
                HistoricalLogKind::StorageIoResetOrMedia,
                HistoricalLogKind::StorageIoResetOrMedia,
                HistoricalLogKind::StorageIoResetOrMedia,
                HistoricalLogKind::StorageIoResetOrMedia,
            ]
        );
        assert_eq!(fault_res.matches[0].dedup_key, "watchdog:reset");
        assert_eq!(fault_res.matches[2].dedup_key, "watchdog:itco_wdt");
    }
}
