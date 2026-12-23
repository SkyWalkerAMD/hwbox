//! Unified v0.7.0 fault attribution, deterministic fingerprint deduplication,
//! UTF-8-safe excerpt truncation, and forensic timeline synthesis engine.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`), zero OS I/O, and independent of
//! collector-specific decoder modules so every collector can feed [`RawForensicSignal`]
//! or legacy [`FaultEvent`] records into [`ForensicTimelineBuilder`].

use std::cmp::Ordering;
use std::collections::BTreeMap;

use hwbox_proto::diagnostics::{
    DiagnosticCategory, DiagnosticFault, DiagnosticScope, DiagnosticSeverity,
};
use hwbox_proto::fault::{
    CorrelationKey, FaultEvent, Subsystem, CODE_KERNEL_SOFTWARE_FAULT, CODE_OS_OOM_KILLER,
    CODE_OS_SYSRQ_RESET,
};
use hwbox_proto::hash::sha256_hex;
use hwbox_proto::report::format_utc_iso8601;
use serde::{Deserialize, Serialize};

use crate::time_window::TimeWindow;

/// Default upper bound on retained [`DiagnosticFault`] entries in a synthesized timeline.
pub const DEFAULT_MAX_TIMELINE_EVENTS: usize = 200;

/// Default UTF-8 byte cap for [`DiagnosticFault::raw_excerpt`].
pub const DEFAULT_MAX_EXCERPT_BYTES: usize = 240;

/// Default UTF-8 byte cap for [`DiagnosticFault::summary`].
pub const DEFAULT_MAX_SUMMARY_BYTES: usize = 240;

/// Collector-agnostic forensic signal fed into [`ForensicTimelineBuilder`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawForensicSignal {
    pub category: DiagnosticCategory,
    pub severity: DiagnosticSeverity,
    pub scope: DiagnosticScope,
    #[serde(default)]
    pub boot_id: Option<String>,
    #[serde(default)]
    pub boot_offset: Option<i32>,
    pub source: String,
    #[serde(default)]
    pub timestamp: Option<String>,
    pub count: u64,
    pub dedup_domain: String,
    pub summary: String,
    pub raw_excerpt: String,
    #[serde(default)]
    pub probable_cause: Option<String>,
    #[serde(default)]
    pub suggested_action: Option<String>,
}

/// Sanitize control characters and truncate a string at a valid UTF-8 character boundary.
///
/// - Replaces `\r`, `\n`, and `\t` (including consecutive runs like `\r\n`) with a single ASCII space.
/// - Strips all other ASCII/Unicode control characters (`char::is_control`).
/// - Trims leading and trailing whitespace.
/// - Guarantees valid UTF-8 truncation with total byte length `<= max_bytes`, appending `"..."`
///   when truncated and `max_bytes >= 3`.
pub fn sanitize_and_truncate_utf8(input: &str, max_bytes: usize) -> String {
    let mut clean = String::with_capacity(input.len().min(max_bytes.saturating_add(32)));
    let mut pending_space = false;

    for ch in input.chars() {
        if matches!(ch, '\r' | '\n' | '\t' | ' ') {
            if !clean.is_empty() {
                pending_space = true;
            }
        } else if ch.is_control() {
            // Strip NUL, ANSI ESC, DEL, C1 controls, etc.
        } else {
            if pending_space {
                clean.push(' ');
                pending_space = false;
            }
            clean.push(ch);
        }
    }

    if clean.len() <= max_bytes {
        return clean;
    }
    if max_bytes == 0 {
        return String::new();
    }
    if max_bytes < 3 {
        let mut end = max_bytes;
        while end > 0 && !clean.is_char_boundary(end) {
            end -= 1;
        }
        return clean[..end].to_string();
    }

    let prefix_budget = max_bytes - 3;
    let mut end = prefix_budget;
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = clean[..end].trim_end();
    let mut out = String::with_capacity(prefix.len() + 3);
    out.push_str(prefix);
    out.push_str("...");
    out
}

/// Canonical parsed UTC timestamp `(epoch_seconds, subsec_nanos)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ParsedUtc {
    epoch_s: i64,
    subsec_ns: u32,
}

fn parse_ascii_digits_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

/// Convert civil date `(year, month 1..=12, day 1..=31)` to days since `1970-01-01`.
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day > max_day {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + (doe as i64) - 719_468)
}

/// Parse ISO-8601 / RFC-3339 timestamps (`YYYY-MM-DD[T| ]HH:MM[:SS[.frac]][Z|+HH:MM|-HH:MM|+HHMM|-HHMM]`)
/// into UTC `(epoch_s, subsec_ns)`.
///
/// Bare RFC-3164 prefixes (e.g. `"Dec 22 17:40:51"`) do not match this grammar and return `None`.
/// Naive ISO-8601 strings without an explicit timezone suffix remain defaulted to UTC (`0`) for
/// backward compatibility with existing collectors that emit UTC without a trailing `Z`.
fn parse_iso8601_utc(raw: &str) -> Option<(ParsedUtc, bool)> {
    let s = raw.trim();
    let b = s.as_bytes();
    // Minimum: "YYYY-MM-DDTHH:MM" (16 bytes)
    if b.len() < 16 {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' {
        return None;
    }
    let year = i64::from(parse_ascii_digits_u32(&b[0..4])?);
    let month = parse_ascii_digits_u32(&b[5..7])?;
    let day = parse_ascii_digits_u32(&b[8..10])?;
    let hour = parse_ascii_digits_u32(&b[11..13])?;
    let minute = parse_ascii_digits_u32(&b[14..16])?;
    if hour > 23 || minute > 59 {
        return None;
    }

    let mut pos = 16usize;
    let mut second = 0u32;
    let mut subsec_ns = 0u32;

    if pos < b.len() && b[pos] == b':' {
        if pos + 3 > b.len() {
            return None;
        }
        second = parse_ascii_digits_u32(&b[pos + 1..pos + 3])?;
        if second > 60 {
            return None;
        }
        pos += 3;

        if pos < b.len() && (b[pos] == b'.' || b[pos] == b',') {
            pos += 1;
            let frac_start = pos;
            while pos < b.len() && b[pos].is_ascii_digit() {
                pos += 1;
            }
            if pos == frac_start {
                return None;
            }
            let frac = &b[frac_start..pos];
            let mut scale = 100_000_000u32;
            for &d in frac.iter().take(9) {
                subsec_ns += u32::from(d - b'0') * scale;
                scale /= 10;
            }
        }
    }

    // Optional whitespace before timezone suffix (e.g. rasdaemon SQLite `"2026-12-14 10:15:32 +0000"`).
    let had_tz_space = pos < b.len() && b[pos] == b' ';
    while pos < b.len() && b[pos] == b' ' {
        pos += 1;
    }

    let mut tz_offset_s = 0i64;
    let mut is_canonical_z = false;
    if pos < b.len() {
        match b[pos] {
            b'Z' | b'z' => {
                if pos + 1 != b.len() {
                    return None;
                }
                is_canonical_z = b[10] == b'T' && b[pos] == b'Z' && !had_tz_space;
            }
            b'+' | b'-' => {
                let sign = if b[pos] == b'+' { 1i64 } else { -1i64 };
                let tz = &b[pos + 1..];
                let (tz_h, tz_m) = if tz.len() == 5 && tz[2] == b':' {
                    (
                        parse_ascii_digits_u32(&tz[0..2])?,
                        parse_ascii_digits_u32(&tz[3..5])?,
                    )
                } else if tz.len() == 4 {
                    (
                        parse_ascii_digits_u32(&tz[0..2])?,
                        parse_ascii_digits_u32(&tz[2..4])?,
                    )
                } else if tz.len() == 2 {
                    (parse_ascii_digits_u32(&tz[0..2])?, 0)
                } else {
                    return None;
                };
                if tz_h > 23 || tz_m > 59 {
                    return None;
                }
                tz_offset_s = sign * (i64::from(tz_h) * 3600 + i64::from(tz_m) * 60);
            }
            _ => return None,
        }
    }

    let days = days_from_civil(year, month, day)?;
    let clamped_sec = second.min(59);
    let local_s = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(clamped_sec))?;
    let epoch_s = local_s.checked_sub(tz_offset_s)?;
    Some((ParsedUtc { epoch_s, subsec_ns }, is_canonical_z))
}

/// Extract a canonical UTC 1-minute time bucket (`"YYYY-MM-DDTHH:MM"`) from an ISO-8601 timestamp.
///
/// Normalizes timezone offsets (e.g. `+09:00` or `+0000`) to UTC so cross-source events logged in
/// different local/UTC representations collapse into the exact same minute bucket.
pub fn timestamp_to_minute_bucket(ts: &str) -> Option<String> {
    let (parsed, _) = parse_iso8601_utc(ts)?;
    let iso = format_utc_iso8601(parsed.epoch_s);
    iso.get(..16).map(str::to_string)
}

fn normalize_timestamp(ts: Option<&str>) -> (Option<String>, Option<ParsedUtc>) {
    let Some(raw) = ts else {
        return (None, None);
    };
    let clean = sanitize_and_truncate_utf8(raw, 64);
    if clean.is_empty() {
        return (None, None);
    }
    if let Some((parsed, is_canonical_z)) = parse_iso8601_utc(&clean) {
        if is_canonical_z {
            (Some(clean), Some(parsed))
        } else {
            (Some(format_utc_iso8601(parsed.epoch_s)), Some(parsed))
        }
    } else {
        (Some(clean), None)
    }
}

fn compare_optional_timestamps(
    a_parsed: Option<ParsedUtc>,
    a_str: Option<&str>,
    b_parsed: Option<ParsedUtc>,
    b_str: Option<&str>,
) -> Option<Ordering> {
    match (a_parsed, b_parsed) {
        (Some(pa), Some(pb)) => Some(pa.cmp(&pb)),
        _ => match (a_str, b_str) {
            (Some(sa), Some(sb)) => Some(sa.cmp(sb)),
            _ => None,
        },
    }
}

/// Returns `true` when `source` represents a firmware/hardware-persistent store whose records
/// outlive OS reboots and reinstalls.
pub fn is_firmware_persistent_source(source: &str) -> bool {
    matches!(
        source.trim().to_ascii_lowercase().as_str(),
        "bmc_sel"
            | "ipmi_sel"
            | "ipmitool_sel"
            | "bmc_ipmi"
            | "nvme_smart"
            | "sata_smart"
            | "smartctl"
            | "nvidia_gpu"
            | "gpu_nvml"
            | "acpi_bert"
            | "cper_bert"
    )
}

/// Authority rank for selecting the primary `source` when multiple collectors report the same fault.
///
/// Higher numeric value means higher authority:
/// `acpi_bert` > `bmc_sel` > `rasdaemon_db` > `pstore` > `kdump` >
/// `nvme_smart`/`sata_smart`/`nvidia_gpu` > `edac_sysfs`/`pcie_aer_sysfs`/`thermal_sysfs` >
/// `journald_prev_boot` > `syslog_rotated` > `mcelog` > `wtmp_reboot`.
pub fn source_authority_rank(source: &str) -> u16 {
    match source.trim().to_ascii_lowercase().as_str() {
        "acpi_bert" | "cper_bert" | "acpi_cper" | "cper" => 110,
        "bmc_sel" | "ipmi_sel" | "ipmitool_sel" | "bmc_ipmi" => 100,
        "rasdaemon_db" | "rasdaemon" => 90,
        "pstore" | "systemd_pstore" => 80,
        "kdump" | "vmcore_dmesg" => 70,
        "nvme_smart" | "sata_smart" | "smartctl" | "nvidia_gpu" | "gpu_nvml" | "nvme_ioctl" => 60,
        "edac_sysfs" | "pcie_aer_sysfs" | "thermal_sysfs" | "edac" | "pcie_aer"
        | "thermal_throttle" | "watchdog" | "chipset_reset" | "kernel_taint" => 50,
        "journald_prev_boot"
        | "journald_current_boot"
        | "journald_current"
        | "journald"
        | "kmsg"
        | "dmesg_xid"
        | "dmesg" => 40,
        "syslog_rotated" | "syslog" => 30,
        "mcelog" => 20,
        "wtmp_reboot" | "wtmp" | "last_x" => 10,
        _ => 5,
    }
}

fn scope_priority(scope: DiagnosticScope) -> u8 {
    match scope {
        DiagnosticScope::CurrentBoot => 4,
        DiagnosticScope::PreviousBoot => 3,
        DiagnosticScope::FirmwarePersistent => 2,
        DiagnosticScope::PreInstallHistory => 1,
    }
}

/// Classify a fault's temporal/persistence [`DiagnosticScope`].
///
/// - Firmware-persistent sources (`bmc_sel`, `nvme_smart`, `sata_smart`, `nvidia_gpu`
///   aggregate/retired counters, `acpi_bert`) -> [`DiagnosticScope::FirmwarePersistent`].
/// - `boot_offset == Some(0)` -> [`DiagnosticScope::CurrentBoot`].
/// - `boot_offset == Some(-1)` -> [`DiagnosticScope::PreviousBoot`], unless both `event_ts` and
///   `install_boundary_ts` are known and `event_ts < install_boundary_ts`, in which case
///   [`DiagnosticScope::PreInstallHistory`].
/// - `boot_offset <= Some(-2)` or `boot_offset == None` (rotated logs, older `rasdaemon`/`kdump`)
///   -> [`DiagnosticScope::PreInstallHistory`].
pub fn classify_scope(
    boot_offset: Option<i32>,
    is_firmware_persistent: bool,
    event_ts: Option<&str>,
    install_boundary_ts: Option<&str>,
) -> DiagnosticScope {
    if is_firmware_persistent {
        return DiagnosticScope::FirmwarePersistent;
    }
    match boot_offset {
        Some(0) => DiagnosticScope::CurrentBoot,
        Some(-1) => {
            let (ev_str, ev_parsed) = normalize_timestamp(event_ts);
            let (bound_str, bound_parsed) = normalize_timestamp(install_boundary_ts);
            if compare_optional_timestamps(
                ev_parsed,
                ev_str.as_deref(),
                bound_parsed,
                bound_str.as_deref(),
            ) == Some(Ordering::Less)
            {
                DiagnosticScope::PreInstallHistory
            } else {
                DiagnosticScope::PreviousBoot
            }
        }
        Some(off) if off > 0 => DiagnosticScope::CurrentBoot,
        Some(_) | None => DiagnosticScope::PreInstallHistory,
    }
}

/// Compute a deterministic 16-hex-character fault fingerprint ID (`flt_<16hex>`).
///
/// `source` is intentionally excluded so identical hardware/kernel faults reported across
/// multiple collectors (e.g. `journald_prev_boot`, `syslog_rotated`, and `rasdaemon_db`) within
/// the same 1-minute UTC bucket (or same boot when untimed) hash to the exact same `id` and
/// deduplicate cleanly.
pub fn compute_fault_fingerprint(
    category: DiagnosticCategory,
    dedup_domain: &str,
    boot_id: Option<&str>,
    boot_offset: Option<i32>,
    time_bucket: Option<&str>,
) -> String {
    let norm_domain = sanitize_and_truncate_utf8(dedup_domain, 256).to_ascii_lowercase();
    let norm_bucket = time_bucket.and_then(|raw| {
        let trimmed = sanitize_and_truncate_utf8(raw, 64);
        if trimmed.is_empty() {
            return None;
        }
        if let Some(bucket) = timestamp_to_minute_bucket(&trimmed) {
            Some(bucket)
        } else {
            Some(trimmed.to_ascii_uppercase())
        }
    });
    let norm_boot_id = boot_id.and_then(|raw| {
        let trimmed = sanitize_and_truncate_utf8(raw, 128).to_ascii_lowercase();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    });

    let anchor = if let Some(tb) = norm_bucket {
        format!("tb:{tb}")
    } else if let Some(bid) = norm_boot_id {
        format!("boot:{bid}")
    } else if let Some(off) = boot_offset {
        format!("off:{off}")
    } else {
        "persistent".to_string()
    };

    let payload = format!("v1\x1f{}\x1f{norm_domain}\x1f{anchor}", category.as_str());
    let digest = sha256_hex(payload.as_bytes());
    format!("flt_{}", &digest[..16])
}

/// Map a legacy [`FaultEvent`] (`event-v1`) onto one of the 6 v0.7.0 [`DiagnosticCategory`] values.
pub fn map_fault_event_category(ev: &FaultEvent) -> DiagnosticCategory {
    let code_upper = ev.code.to_ascii_uppercase();
    let summary_lower = ev.summary.to_ascii_lowercase();

    match ev.subsystem {
        Subsystem::CpuMca => {
            if code_upper.contains("THERMAL") || code_upper.contains("PROCHOT") {
                DiagnosticCategory::ThermalThrottle
            } else if code_upper.contains("POWER") || code_upper.contains("VRM") {
                DiagnosticCategory::PowerLimit
            } else {
                DiagnosticCategory::HardwareError
            }
        }
        Subsystem::MemoryEdac | Subsystem::AcpiCper => DiagnosticCategory::HardwareError,
        Subsystem::PcieAer => {
            if code_upper.contains("TIMEOUT")
                || (summary_lower.contains("ring") && summary_lower.contains("timeout"))
                || summary_lower.contains("completion timeout")
            {
                DiagnosticCategory::TimeoutOrComm
            } else {
                DiagnosticCategory::HardwareError
            }
        }
        Subsystem::StorageNvme | Subsystem::StorageBlock => {
            if code_upper.contains("TIMEOUT")
                || summary_lower.contains("i/o timeout")
                || summary_lower.contains("timed out")
                || summary_lower.contains("command timeout")
            {
                DiagnosticCategory::TimeoutOrComm
            } else {
                DiagnosticCategory::HardwareError
            }
        }
        Subsystem::BmcIpmi => {
            if code_upper.contains("THERM")
                || code_upper.contains("TEMP")
                || code_upper.contains("PROCHOT")
                || code_upper.contains("OVERHEAT")
                || code_upper.contains("FAN")
            {
                DiagnosticCategory::ThermalThrottle
            } else if code_upper.contains("PSU")
                || code_upper.contains("POWER")
                || code_upper.contains("VRM")
                || code_upper.contains("VR_")
                || code_upper.contains("VOLT")
                || code_upper.contains("AC_LOST")
                || code_upper.contains("BROWNOUT")
                || code_upper.contains("OVERCURRENT")
            {
                DiagnosticCategory::PowerLimit
            } else if code_upper.contains("WATCHDOG") || code_upper.contains("TIMEOUT") {
                DiagnosticCategory::TimeoutOrComm
            } else if code_upper.contains("CHASSIS_CONTROL")
                || code_upper.contains("REMOTE_RESET")
                || code_upper.contains("SOFT_RESET")
            {
                DiagnosticCategory::StabilityFault
            } else {
                DiagnosticCategory::HardwareError
            }
        }
        Subsystem::KernelCrash => {
            if code_upper == CODE_OS_OOM_KILLER
                || code_upper.contains("OOM")
                || code_upper.contains("ENOSPC")
                || code_upper.contains("DISK_FULL")
                || summary_lower.contains("out of memory")
                || summary_lower.contains("oom-killer")
                || summary_lower.contains("oom killer")
            {
                DiagnosticCategory::ResourceExhaustion
            } else {
                DiagnosticCategory::StabilityFault
            }
        }
        Subsystem::Watchdog => DiagnosticCategory::TimeoutOrComm,
        Subsystem::ChipsetReset => {
            if code_upper.contains("THERM") || code_upper.contains("PROCHOT") {
                DiagnosticCategory::ThermalThrottle
            } else if code_upper.contains("POWER")
                || code_upper.contains("PSU")
                || code_upper.contains("BROWNOUT")
                || code_upper.contains("SURGE")
                || code_upper.contains("AC_LOSS")
                || code_upper.contains("PWR_FLR")
                || code_upper.contains("VRM")
            {
                DiagnosticCategory::PowerLimit
            } else if code_upper.contains("WATCHDOG")
                || code_upper.contains("TCO")
                || code_upper.contains("WDT")
                || code_upper.contains("TIMEOUT")
            {
                DiagnosticCategory::TimeoutOrComm
            } else if code_upper.contains("SYNC_FLOOD")
                || code_upper.contains("CATERR")
                || code_upper.contains("MCE")
            {
                DiagnosticCategory::HardwareError
            } else {
                DiagnosticCategory::StabilityFault
            }
        }
        Subsystem::ThermalPower => {
            let is_thermal = code_upper.contains("THERM")
                || code_upper.contains("TEMP")
                || code_upper.contains("PROCHOT")
                || summary_lower.contains("temperature")
                || summary_lower.contains("thermal")
                || summary_lower.contains("prochot");
            let is_power = code_upper.contains("POWER")
                || code_upper.contains("PSU")
                || code_upper.contains("VRM")
                || code_upper.contains("PL1")
                || code_upper.contains("PL2")
                || code_upper.contains("PPT")
                || code_upper.contains("EDC")
                || code_upper.contains("TDC")
                || code_upper.contains("VOLT")
                || code_upper.contains("CURRENT")
                || code_upper.contains("BROWNOUT")
                || summary_lower.contains("power limit")
                || summary_lower.contains("vrm");
            if is_power && !is_thermal {
                DiagnosticCategory::PowerLimit
            } else {
                DiagnosticCategory::ThermalThrottle
            }
        }
        Subsystem::OsShutdown => {
            if code_upper.contains("OOM") {
                DiagnosticCategory::ResourceExhaustion
            } else {
                DiagnosticCategory::StabilityFault
            }
        }
    }
}

/// Deterministic attribution rule engine returning `(probable_cause, suggested_action)` for any
/// fault category/domain/summary/source combination. Always returns non-empty strings.
pub fn attribute_fault(
    category: DiagnosticCategory,
    dedup_domain: &str,
    summary: &str,
    source: &str,
) -> (String, String) {
    let dom = dedup_domain.to_ascii_lowercase();
    let sum = summary.to_ascii_lowercase();
    let src = source.to_ascii_lowercase();

    // 1. Thermal throttle / PROCHOT / overheat
    if category == DiagnosticCategory::ThermalThrottle
        || dom.contains("thermal")
        || dom.contains("prochot")
        || dom.contains("thermtrip")
        || dom.contains("overheat")
        || sum.contains("thermal throttle")
        || sum.contains("prochot")
    {
        return (
            "Processor, VRM, DIMM, GPU, or chassis temperature exceeded its thermal threshold, triggering frequency throttling or thermal protection.".to_string(),
            "Inspect heatsink seating, thermal interface material, fan curve, chassis airflow, and intake ambient temperature under sustained load.".to_string(),
        );
    }

    // 2. Power limit / PSU / VRM / brownout
    if category == DiagnosticCategory::PowerLimit
        || dom.contains("psu")
        || dom.contains("power_limit")
        || dom.contains("vrm")
        || dom.contains("brownout")
        || dom.contains("ac_loss")
        || dom.contains("ac_lost")
        || dom.contains("overcurrent")
    {
        return (
            "Power delivery cap, PSU redundancy/input loss, or VRM protection event constrained platform power or caused a power drop.".to_string(),
            "Inspect PSU redundancy, AC input feed, power cabling, VRM cooling, and BIOS power limits (PL1/PL2/PPT) against workload draw.".to_string(),
        );
    }

    // 3. Resource exhaustion (OOM / disk full / fd limit)
    if category == DiagnosticCategory::ResourceExhaustion
        || dom.contains("oom")
        || sum.contains("oom-killer")
        || sum.contains("oom killer")
        || sum.contains("out of memory")
    {
        if dom.contains("oom") || sum.contains("oom") || sum.contains("out of memory") {
            return (
                "Host physical memory and swap were exhausted, forcing the kernel OOM killer to terminate a process.".to_string(),
                "Review memory usage and cgroup limits for the terminated workload, inspect /proc/meminfo headroom, and adjust workload sizing or system RAM.".to_string(),
            );
        }
        return (
            "Critical host resource exhaustion (memory, filesystem space, inodes, or file descriptors) degraded normal operation.".to_string(),
            "Inspect available memory and disk free space, identify top resource consumers, and reclaim stale files or expand capacity.".to_string(),
        );
    }

    // 4. GPU Xid / VRAM ECC / retired pages / remapped rows
    if dom.contains("nvidia")
        || dom.contains("xid")
        || dom.contains("amdgpu")
        || dom.contains("gpu")
        || src.contains("nvidia")
        || src.contains("xid")
        || sum.contains("nvrm: xid")
    {
        if dom.contains("xid:79")
            || sum.contains("fallen off the bus")
            || sum.contains("xid (") && sum.contains("79")
        {
            return (
                "GPU dropped off the PCIe bus (Xid 79), typically caused by insufficient auxiliary power delivery, thermal shutdown, PCIe riser/slot instability, or a GPU hardware fault.".to_string(),
                "Verify GPU auxiliary power cabling and PSU capacity, inspect PCIe slot/riser seating and GPU temperatures, and correlate with PCIe AER logs for the GPU BDF.".to_string(),
            );
        }
        if dom.contains("ecc")
            || dom.contains("remapped")
            || dom.contains("retired")
            || dom.contains("xid:48")
            || dom.contains("xid:94")
            || dom.contains("xid:95")
            || sum.contains("ecc")
            || sum.contains("remapped")
            || sum.contains("retired")
        {
            return (
                "GPU VRAM ECC error, page retirement, or row remapping indicates degraded GPU memory or persistent VRAM faults.".to_string(),
                "Inspect GPU persistent ECC, retired-page, and row-remapping counters; drain and reset the GPU if row remapping is pending, or replace the GPU if remapping failed or uncorrectable errors persist.".to_string(),
            );
        }
        return (
            "GPU hardware or driver exception (NVRM Xid or GPU RAS event) triggered by GPU instability, thermal/power excursions, PCIe link faults, or driver defects.".to_string(),
            "Cross-reference the Xid/RAS code against the GPU PCIe BDF, verify GPU driver and firmware versions, and inspect GPU thermal, power, and PCIe link health.".to_string(),
        );
    }

    // 5. EDAC / ECC memory / HWPoison / BMC SEL ECC
    if dom.contains("edac")
        || dom.contains("ecc")
        || dom.contains("hwpoison")
        || dom.contains("memory_failure")
        || dom.contains("mem_ue")
        || dom.contains("mem_ce")
        || dom.contains("mc_event")
    {
        let is_ue = dom.contains("ue")
            || dom.contains("hwpoison")
            || dom.contains("memory_failure")
            || dom.contains("uncorrect")
            || sum.contains("uncorrect");
        if is_ue {
            return (
                "Uncorrectable DRAM ECC error indicating a failing DIMM, slot contact defect, or unstable memory frequency/timing/voltage.".to_string(),
                "Identify the affected DIMM locator via SMBIOS/EDAC/BMC SEL records, reseat or replace the DIMM, and validate memory stability at stock settings.".to_string(),
            );
        }
        return (
            "Corrected DRAM ECC errors detected; elevated or rising rates frequently precede uncorrectable failures or indicate marginal memory stability.".to_string(),
            "Monitor per-DIMM corrected error growth across boots, check DIMM thermals and seating, and schedule proactive DIMM replacement if errors accelerate.".to_string(),
        );
    }

    // 6. CPU MCE / MCA / CATERR
    if dom.contains("mce")
        || dom.contains("mca")
        || dom.contains("caterr")
        || dom.contains("ierr")
        || dom.contains("mcerr")
        || src == "mcelog"
        || sum.contains("machine check")
    {
        let is_corrected =
            (dom.contains(":ce") || dom.contains("corrected") || sum.contains("corrected"))
                && !dom.contains("uncorrect")
                && !sum.contains("uncorrect")
                && !dom.contains("fatal")
                && !sum.contains("fatal");
        if is_corrected {
            return (
                "Corrected CPU cache, interconnect, or memory-controller machine check event suggesting marginal silicon or voltage/frequency headroom.".to_string(),
                "Monitor corrected MCE rates across boots; if recurring, verify CPU/IMC voltages, cooling headroom, and microcode/BIOS updates.".to_string(),
            );
        }
        return (
            "Uncorrectable CPU, cache, interconnect, or memory-controller machine check error (hardware defect, unstable overclock/undervolt, or failing DIMM/channel).".to_string(),
            "Inspect decoded MCA bank and address, correlate with DIMM or PCIe topology, revert any overclock/undervolt settings, and verify BIOS/microcode updates.".to_string(),
        );
    }

    // 7. PCIe AER / DPC / Link Down
    if dom.contains("pcie")
        || dom.contains("aer")
        || dom.contains("dpc")
        || dom.contains("pci_serr")
        || dom.contains("link_down")
    {
        return (
            "PCIe bus error, link degradation, or downstream port containment caused by an endpoint fault, riser/slot signal integrity issue, or unstable BCLK/PCIe settings.".to_string(),
            "Locate the PCIe endpoint by BDF, inspect slot/riser seating and negotiated link width/speed, update endpoint firmware/driver, and verify PCIe power management settings.".to_string(),
        );
    }

    // 8. NVMe storage
    if dom.contains("nvme") || src.contains("nvme") {
        if category == DiagnosticCategory::TimeoutOrComm || dom.contains("timeout") {
            return (
                "NVMe command timeout or controller reset caused by drive firmware hang, PCIe link instability, or excessive controller latency.".to_string(),
                "Inspect NVMe SMART health, controller error logs, and PCIe AER counters for the drive BDF; update NVMe firmware and verify drive cooling.".to_string(),
            );
        }
        return (
            "Persistent NVMe storage health warning or media error recorded in drive SMART telemetry or kernel I/O logs.".to_string(),
            "Back up data from the affected NVMe device promptly, inspect SMART critical warning, media errors, and available spare counters, and plan drive replacement.".to_string(),
        );
    }

    // 9. SATA / SAS SMART & block storage
    if dom.contains("sata")
        || dom.contains("smart")
        || dom.contains("scsi")
        || dom.contains("ata:")
        || dom.contains("disk")
        || dom.contains("ext4")
        || dom.contains("xfs")
        || dom.contains("storage_block")
        || src.contains("sata")
        || src.contains("smartctl")
    {
        if category == DiagnosticCategory::TimeoutOrComm || dom.contains("timeout") {
            return (
                "Storage link reset or block command timeout indicating a degraded drive, loose SATA/SAS cable/backplane, or HBA communication fault.".to_string(),
                "Inspect drive SMART health, check SATA/SAS cabling and backplane seating, and review HBA and kernel block error logs.".to_string(),
            );
        }
        return (
            "Persistent block storage media defect, reallocated/pending sectors, or filesystem metadata I/O error.".to_string(),
            "Back up affected volumes, inspect SMART reallocated, pending, and uncorrectable sector counters, verify cabling, and replace failing media.".to_string(),
        );
    }

    // 10. ACPI BERT / CPER
    if dom.contains("bert") || dom.contains("cper") || src.contains("bert") {
        return (
            "Platform firmware recorded a persistent ACPI Boot Error Record Table (BERT) / CPER fatal hardware error across a prior unexpected reset.".to_string(),
            "Inspect decoded BERT/CPER hardware error sections and correlate with BMC SEL and MCA logs to isolate the failing FRU.".to_string(),
        );
    }

    // 11. BMC SEL generic
    if dom.contains("bmc_sel") || dom.contains("ipmi_sel") || src.contains("bmc_sel") {
        return (
            "Out-of-band BMC System Event Log recorded a persistent platform hardware, sensor, or power event.".to_string(),
            "Review full BMC SEL records around the event timestamp, verify chassis sensor/PSU/fan status, and check BMC/BIOS firmware revisions.".to_string(),
        );
    }

    // 12. Watchdog / Timeout / Comm
    if category == DiagnosticCategory::TimeoutOrComm
        || dom.contains("watchdog")
        || dom.contains("wdt")
        || dom.contains("tco")
        || src == "watchdog"
    {
        if dom.contains("watchdog")
            || dom.contains("wdt")
            || dom.contains("tco")
            || src == "watchdog"
            || sum.contains("watchdog")
        {
            return (
                "Hardware or kernel watchdog timer expired because the operating system became unresponsive or failed to service the watchdog within its timeout window.".to_string(),
                "Correlate previous-boot kernel logs, pstore/kdump traces, and BMC SEL entries for lockups, I/O stalls, or CPU hangs preceding the reset.".to_string(),
            );
        }
        return (
            "Device, bus, or subsystem communication timeout prevented timely completion of an operation.".to_string(),
            "Inspect bus/link error counters, driver logs, and target device responsiveness; verify timeout budgets and firmware/driver revisions.".to_string(),
        );
    }

    // 13. Kernel crash / pstore / kdump / lockup / taint / unclean reboot
    if dom.contains("pstore")
        || dom.contains("kdump")
        || dom.contains("panic")
        || dom.contains("oops")
        || src == "pstore"
        || src == "kdump"
    {
        return (
            "Linux kernel experienced a fatal panic, oops, or unrecoverable exception captured in pstore, kdump, or persistent kernel logs.".to_string(),
            "Examine the call trace, RIP symbol, and kernel taint flags in pstore/vmcore-dmesg; isolate out-of-tree drivers and correlate with MCA/hardware telemetry.".to_string(),
        );
    }
    if dom.contains("lockup") || dom.contains("rcu") || dom.contains("hung") {
        return (
            "Kernel CPU lockup, RCU grace-period stall, or prolonged blocked task triggered by driver deadlock, storage/network I/O stall, or CPU instability.".to_string(),
            "Inspect the offending task and stack trace in kernel logs, verify underlying I/O device health, and check for kernel or driver updates.".to_string(),
        );
    }
    if dom.contains("taint") || src == "kernel_taint" {
        return (
            "Kernel taint flags indicate non-standard runtime state such as out-of-tree/unsigned modules, a prior machine check, kernel oops/BUG, or hardware workaround.".to_string(),
            "Review decoded kernel taint flags to distinguish expected third-party drivers from prior hardware MCE or kernel crash conditions.".to_string(),
        );
    }
    if dom.contains("unclean")
        || dom.contains("reboot")
        || src == "wtmp_reboot"
        || src == "wtmp"
        || src == "last_x"
    {
        return (
            "System rebooted without a recorded graceful shutdown sequence, indicating sudden power loss, hardware reset, watchdog trip, or kernel crash.".to_string(),
            "Correlate the reboot window with BMC SEL, ACPI BERT, pstore/kdump, and previous-boot journald logs to identify the root cause.".to_string(),
        );
    }

    // 14. Category-level fallbacks (guaranteed non-empty for all 6 DiagnosticCategory variants).
    match category {
        DiagnosticCategory::HardwareError => (
            "Hardware error reported by platform firmware, kernel subsystem, or device telemetry.".to_string(),
            "Inspect correlated hardware error logs (MCA, EDAC, PCIe AER, SMART, BMC SEL) and verify physical seating, thermals, and firmware levels.".to_string(),
        ),
        DiagnosticCategory::ThermalThrottle => (
            "Thermal threshold exceeded, causing frequency throttling or protective thermal action.".to_string(),
            "Inspect cooling solution, fan speeds, airflow, and ambient temperature.".to_string(),
        ),
        DiagnosticCategory::PowerLimit => (
            "Power delivery constraint or power-domain anomaly affected platform operation.".to_string(),
            "Verify PSU health, power cabling, VRM thermals, and platform power limits.".to_string(),
        ),
        DiagnosticCategory::ResourceExhaustion => (
            "Host memory, storage, or kernel resource exhaustion degraded system stability.".to_string(),
            "Inspect memory/disk headroom and adjust workload resource limits or host capacity.".to_string(),
        ),
        DiagnosticCategory::StabilityFault => (
            "Operating system instability, kernel fault, or unexpected reset event detected.".to_string(),
            "Correlate kernel logs, crash dumps, and hardware telemetry across affected boots to isolate software versus hardware causes.".to_string(),
        ),
        DiagnosticCategory::TimeoutOrComm => (
            "Subsystem watchdog or communication timeout occurred during operation.".to_string(),
            "Check device responsiveness, bus health, and driver/firmware logs around the timeout timestamp.".to_string(),
        ),
    }
}

#[derive(Debug, Clone)]
struct FaultAccumulator {
    id: String,
    category: DiagnosticCategory,
    severity: DiagnosticSeverity,
    scope: DiagnosticScope,
    boot_id: Option<String>,
    boot_offset: Option<i32>,
    primary_source: String,
    primary_rank: u16,
    per_source_counts: BTreeMap<String, u64>,
    first_seen_at: Option<String>,
    first_seen_parsed: Option<ParsedUtc>,
    last_seen_at: Option<String>,
    last_seen_parsed: Option<ParsedUtc>,
    dedup_domain: String,
    summary: String,
    summary_rank: u16,
    raw_excerpt: String,
    excerpt_rank: u16,
    probable_cause: Option<String>,
    cause_rank: u16,
    suggested_action: Option<String>,
    action_rank: u16,
}

impl FaultAccumulator {
    fn total_count(&self) -> u64 {
        self.per_source_counts
            .values()
            .copied()
            .max()
            .unwrap_or(1)
            .max(1)
    }

    fn corroborating_sources(&self) -> Vec<String> {
        self.per_source_counts
            .keys()
            .filter(|k| k.as_str() != self.primary_source.as_str())
            .cloned()
            .collect()
    }
}

fn should_replace_text(
    existing: &str,
    existing_rank: u16,
    incoming: &str,
    incoming_rank: u16,
) -> bool {
    if incoming.is_empty() {
        return false;
    }
    if existing.is_empty() {
        return true;
    }
    match incoming.len().cmp(&existing.len()) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => match incoming_rank.cmp(&existing_rank) {
            Ordering::Greater => true,
            Ordering::Less => false,
            Ordering::Equal => incoming < existing,
        },
    }
}

/// Unified builder that deduplicates, corroborates, attributes, sorts, and bounds forensic
/// signals from all collectors into a deterministic `Vec<DiagnosticFault>`.
#[derive(Debug, Clone)]
pub struct ForensicTimelineBuilder {
    max_events: usize,
    max_excerpt_bytes: usize,
    time_window: Option<TimeWindow>,
    entries: BTreeMap<String, FaultAccumulator>,
}

impl Default for ForensicTimelineBuilder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_TIMELINE_EVENTS, DEFAULT_MAX_EXCERPT_BYTES)
    }
}

impl ForensicTimelineBuilder {
    /// Create a new builder enforcing `max_events` total entries and `max_excerpt_bytes` UTF-8
    /// byte length on each [`DiagnosticFault::raw_excerpt`].
    pub fn new(max_events: usize, max_excerpt_bytes: usize) -> Self {
        Self {
            max_events,
            max_excerpt_bytes,
            time_window: None,
            entries: BTreeMap::new(),
        }
    }

    /// Attach an active UTC [`TimeWindow`] that filters incoming raw signals *before* 1-minute
    /// bucket deduplication, count accumulation, excerpt merging, or timeline event capping.
    pub fn with_time_window(mut self, window: TimeWindow) -> Self {
        self.time_window = window.is_active().then_some(window);
        self
    }

    /// Number of unique deduplicated fault entries currently accumulated.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no fault signals have been pushed yet.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Push one [`RawForensicSignal`], merging with any existing entry sharing the same
    /// cross-source deterministic fingerprint `id`.
    pub fn push(&mut self, signal: RawForensicSignal) {
        let (norm_ts, parsed_ts) = normalize_timestamp(signal.timestamp.as_deref());

        if let Some(window) = self.time_window {
            if window.is_active() {
                let allowed = match parsed_ts {
                    Some(parsed) => window.contains_epoch(parsed.epoch_s),
                    None => window.allows_raw_signal(
                        norm_ts.as_deref().or(signal.timestamp.as_deref()),
                        signal.scope,
                    ),
                };
                if !allowed {
                    return;
                }
            }
        }

        let source = {
            let s = sanitize_and_truncate_utf8(&signal.source, 64);
            if s.is_empty() {
                "unknown".to_string()
            } else {
                s
            }
        };
        let rank = source_authority_rank(&source);
        let count = signal.count.max(1);

        let time_bucket = parsed_ts
            .and_then(|p| format_utc_iso8601(p.epoch_s).get(..16).map(str::to_string))
            .or_else(|| norm_ts.as_deref().and_then(timestamp_to_minute_bucket));

        let (clean_boot_id, clean_boot_offset) =
            if signal.scope == DiagnosticScope::FirmwarePersistent {
                (None, None)
            } else {
                let bid = signal.boot_id.as_deref().and_then(|b| {
                    let s = sanitize_and_truncate_utf8(b, 128);
                    if s.is_empty() {
                        None
                    } else {
                        Some(s)
                    }
                });
                (bid, signal.boot_offset)
            };

        let dedup_domain = {
            let d = sanitize_and_truncate_utf8(&signal.dedup_domain, 256);
            if d.is_empty() {
                format!("{}:generic", signal.category.as_str())
            } else {
                d
            }
        };

        let id = compute_fault_fingerprint(
            signal.category,
            &dedup_domain,
            clean_boot_id.as_deref(),
            clean_boot_offset,
            time_bucket.as_deref(),
        );

        let summary = sanitize_and_truncate_utf8(&signal.summary, DEFAULT_MAX_SUMMARY_BYTES);
        let raw_excerpt = sanitize_and_truncate_utf8(&signal.raw_excerpt, self.max_excerpt_bytes);
        let probable_cause = signal.probable_cause.as_deref().and_then(|c| {
            let s = sanitize_and_truncate_utf8(c, 512);
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        });
        let suggested_action = signal.suggested_action.as_deref().and_then(|a| {
            let s = sanitize_and_truncate_utf8(a, 512);
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        });

        if let Some(acc) = self.entries.get_mut(&id) {
            // Track per-source counts:
            // - Same source repeated => increments that source's count.
            // - Cross-source corroboration => total count = max across sources (never inflated Nx!).
            let entry = acc.per_source_counts.entry(source.clone()).or_insert(0);
            *entry = entry.saturating_add(count);

            // Upgrade severity to max.
            if signal.severity > acc.severity {
                acc.severity = signal.severity;
            }

            // Promote higher-authority primary source (order-independent tie-break by source asc).
            if rank > acc.primary_rank || (rank == acc.primary_rank && source < acc.primary_source)
            {
                acc.primary_source = source;
                acc.primary_rank = rank;
            }

            // Merge scope & boot attribution: more specific boot scope wins; firmware-persistent
            // retains null boot_id/boot_offset unless corroborated by a boot-attributed source.
            let incoming_scope_prio = scope_priority(signal.scope);
            let existing_scope_prio = scope_priority(acc.scope);
            if incoming_scope_prio > existing_scope_prio {
                acc.scope = signal.scope;
                if signal.scope == DiagnosticScope::FirmwarePersistent {
                    acc.boot_id = None;
                    acc.boot_offset = None;
                } else {
                    if clean_boot_id.is_some() {
                        acc.boot_id = clean_boot_id;
                    }
                    if clean_boot_offset.is_some() {
                        acc.boot_offset = clean_boot_offset;
                    }
                }
            } else if acc.scope != DiagnosticScope::FirmwarePersistent {
                if acc.boot_id.is_none() && clean_boot_id.is_some() {
                    acc.boot_id = clean_boot_id;
                }
                if acc.boot_offset.is_none() && clean_boot_offset.is_some() {
                    acc.boot_offset = clean_boot_offset;
                }
            }

            // Widen [first_seen_at, last_seen_at].
            if let Some(ts_str) = norm_ts {
                match (&acc.first_seen_at, acc.first_seen_parsed) {
                    (None, _) => {
                        acc.first_seen_at = Some(ts_str.clone());
                        acc.first_seen_parsed = parsed_ts;
                    }
                    (Some(cur), cur_p) => {
                        if compare_optional_timestamps(parsed_ts, Some(&ts_str), cur_p, Some(cur))
                            == Some(Ordering::Less)
                        {
                            acc.first_seen_at = Some(ts_str.clone());
                            acc.first_seen_parsed = parsed_ts;
                        }
                    }
                }
                match (&acc.last_seen_at, acc.last_seen_parsed) {
                    (None, _) => {
                        acc.last_seen_at = Some(ts_str);
                        acc.last_seen_parsed = parsed_ts;
                    }
                    (Some(cur), cur_p) => {
                        if compare_optional_timestamps(parsed_ts, Some(&ts_str), cur_p, Some(cur))
                            == Some(Ordering::Greater)
                        {
                            acc.last_seen_at = Some(ts_str);
                            acc.last_seen_parsed = parsed_ts;
                        }
                    }
                }
            }

            // Keep richest summary, raw_excerpt, probable_cause, and suggested_action.
            if should_replace_text(&acc.summary, acc.summary_rank, &summary, rank) {
                acc.summary = summary;
                acc.summary_rank = rank;
            }
            if should_replace_text(&acc.raw_excerpt, acc.excerpt_rank, &raw_excerpt, rank) {
                acc.raw_excerpt = raw_excerpt;
                acc.excerpt_rank = rank;
            }
            if let Some(cause) = probable_cause {
                let existing_cause = acc.probable_cause.as_deref().unwrap_or("");
                if should_replace_text(existing_cause, acc.cause_rank, &cause, rank) {
                    acc.probable_cause = Some(cause);
                    acc.cause_rank = rank;
                }
            }
            if let Some(action) = suggested_action {
                let existing_action = acc.suggested_action.as_deref().unwrap_or("");
                if should_replace_text(existing_action, acc.action_rank, &action, rank) {
                    acc.suggested_action = Some(action);
                    acc.action_rank = rank;
                }
            }
        } else {
            let mut per_source_counts = BTreeMap::new();
            per_source_counts.insert(source.clone(), count);
            self.entries.insert(
                id.clone(),
                FaultAccumulator {
                    id,
                    category: signal.category,
                    severity: signal.severity,
                    scope: signal.scope,
                    boot_id: clean_boot_id,
                    boot_offset: clean_boot_offset,
                    primary_source: source,
                    primary_rank: rank,
                    per_source_counts,
                    first_seen_at: norm_ts.clone(),
                    first_seen_parsed: parsed_ts,
                    last_seen_at: norm_ts,
                    last_seen_parsed: parsed_ts,
                    dedup_domain,
                    summary,
                    summary_rank: rank,
                    raw_excerpt,
                    excerpt_rank: rank,
                    probable_cause,
                    cause_rank: rank,
                    suggested_action,
                    action_rank: rank,
                },
            );
        }
    }

    /// Adapt and push a legacy [`FaultEvent`] (`event-v1`), mapping its [`Subsystem`] onto one
    /// of the 6 v0.7.0 [`DiagnosticCategory`] values and deriving a canonical `dedup_domain`.
    pub fn push_legacy_fault_event(
        &mut self,
        ev: &FaultEvent,
        boot_id: Option<&str>,
        boot_offset: Option<i32>,
        scope: DiagnosticScope,
    ) {
        let category = map_fault_event_category(ev);
        // Keep deasserted BMC IPMI recovery transitions at Info (except PSU presence lost Warning,
        // per `ipmi.rs` 0x08/0x00) so they are never promoted to Critical active faults.
        let severity = if is_legacy_bmc_deassert(ev)
            && !(ev.code.eq_ignore_ascii_case("IPMI_SEL_PSU_PRESENCE")
                && ev.severity == hwbox_proto::fault::Severity::Warning)
        {
            DiagnosticSeverity::Info
        } else {
            DiagnosticSeverity::from(ev.severity)
        };
        let source = extract_legacy_source(ev);
        let dedup_domain = derive_legacy_dedup_domain(ev);
        let timestamp = ev
            .aligned_ts_s
            .map(format_utc_iso8601)
            .or_else(|| {
                ev.details
                    .get("timestamp")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            })
            .or_else(|| {
                ev.details
                    .get("timestamp_utc")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            });

        let resolved_boot_id = if scope == DiagnosticScope::FirmwarePersistent {
            None
        } else {
            boot_id.map(str::to_string).or_else(|| {
                ev.correlation_keys.iter().find_map(|k| match k {
                    CorrelationKey::BootId(b) => Some(b.clone()),
                    _ => None,
                })
            })
        };
        let resolved_boot_offset = if scope == DiagnosticScope::FirmwarePersistent {
            None
        } else {
            boot_offset
        };

        let count = ev
            .details
            .get("count")
            .and_then(|v| v.as_u64())
            .unwrap_or(1)
            .max(1);

        let raw_excerpt = ev
            .details
            .get("raw_excerpt")
            .or_else(|| ev.details.get("raw_line"))
            .or_else(|| ev.details.get("message"))
            .and_then(|v| v.as_str())
            .unwrap_or(&ev.summary)
            .to_string();

        self.push(RawForensicSignal {
            category,
            severity,
            scope,
            boot_id: resolved_boot_id,
            boot_offset: resolved_boot_offset,
            source,
            timestamp,
            count,
            dedup_domain,
            summary: ev.summary.clone(),
            raw_excerpt,
            probable_cause: None,
            suggested_action: None,
        });
    }

    /// Finalize attribution, enforce `max_events` (retaining highest-severity/most-recent entries),
    /// and sort deterministically: newest `last_seen_at` first, undated entries after dated entries
    /// ordered by severity desc, scope priority desc, then `id` asc.
    pub fn build(self) -> Vec<DiagnosticFault> {
        if self.max_events == 0 || self.entries.is_empty() {
            return Vec::new();
        }

        let mut accs: Vec<FaultAccumulator> = self.entries.into_values().collect();

        // Enforce `max_events` cap keeping highest-severity / most-recent faults first.
        if accs.len() > self.max_events {
            accs.sort_by(|a, b| {
                b.severity
                    .cmp(&a.severity)
                    .then_with(|| compare_last_seen_desc(a, b))
                    .then_with(|| scope_priority(b.scope).cmp(&scope_priority(a.scope)))
                    .then_with(|| b.total_count().cmp(&a.total_count()))
                    .then_with(|| a.id.cmp(&b.id))
            });
            accs.truncate(self.max_events);
        }

        // Canonical deterministic timeline ordering:
        // newest `last_seen_at` first; `None` timestamps after dated events by severity desc,
        // scope priority desc, then `id` asc.
        accs.sort_by(|a, b| {
            compare_last_seen_desc(a, b)
                .then_with(|| b.severity.cmp(&a.severity))
                .then_with(|| scope_priority(b.scope).cmp(&scope_priority(a.scope)))
                .then_with(|| a.id.cmp(&b.id))
        });

        accs.into_iter()
            .map(|acc| {
                let count = acc.total_count();
                let corroborating_sources = acc.corroborating_sources();
                let (default_cause, default_action) = attribute_fault(
                    acc.category,
                    &acc.dedup_domain,
                    &acc.summary,
                    &acc.primary_source,
                );
                let probable_cause = acc.probable_cause.unwrap_or(default_cause);
                let suggested_action = acc.suggested_action.unwrap_or(default_action);
                let (boot_id, boot_offset) = if acc.scope == DiagnosticScope::FirmwarePersistent {
                    (None, None)
                } else {
                    (acc.boot_id, acc.boot_offset)
                };

                DiagnosticFault {
                    id: acc.id,
                    category: acc.category,
                    severity: acc.severity,
                    scope: acc.scope,
                    boot_id,
                    boot_offset,
                    source: acc.primary_source,
                    corroborating_sources,
                    first_seen_at: acc.first_seen_at,
                    last_seen_at: acc.last_seen_at,
                    count,
                    summary: acc.summary,
                    raw_excerpt: acc.raw_excerpt,
                    probable_cause,
                    suggested_action,
                }
            })
            .collect()
    }
}

fn compare_last_seen_desc(a: &FaultAccumulator, b: &FaultAccumulator) -> Ordering {
    match (&a.last_seen_at, &b.last_seen_at) {
        (Some(sa), Some(sb)) => {
            compare_optional_timestamps(b.last_seen_parsed, Some(sb), a.last_seen_parsed, Some(sa))
                .unwrap_or_else(|| sb.cmp(sa))
        }
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

fn extract_legacy_source(ev: &FaultEvent) -> String {
    if let Some(src) = ev
        .details
        .get("source")
        .and_then(|v| v.as_str())
        .map(|s| sanitize_and_truncate_utf8(s, 64))
        .filter(|s| !s.is_empty())
    {
        return src;
    }
    match ev.subsystem {
        Subsystem::CpuMca => "mcelog".to_string(),
        Subsystem::MemoryEdac => "edac_sysfs".to_string(),
        Subsystem::PcieAer => "pcie_aer_sysfs".to_string(),
        Subsystem::StorageNvme => "nvme_smart".to_string(),
        Subsystem::StorageBlock => "storage_block".to_string(),
        Subsystem::BmcIpmi => "bmc_sel".to_string(),
        Subsystem::AcpiCper => "acpi_bert".to_string(),
        Subsystem::KernelCrash => "kdump".to_string(),
        Subsystem::Watchdog => "watchdog".to_string(),
        Subsystem::ChipsetReset => "chipset_reset".to_string(),
        Subsystem::ThermalPower => "thermal_sysfs".to_string(),
        Subsystem::OsShutdown => "wtmp_reboot".to_string(),
    }
}

fn is_legacy_bmc_deassert(ev: &FaultEvent) -> bool {
    ev.subsystem == Subsystem::BmcIpmi
        && ev
            .details
            .get("is_deassert")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
}

fn derive_legacy_dedup_domain(ev: &FaultEvent) -> String {
    let code_lower = sanitize_and_truncate_utf8(&ev.code, 96).to_ascii_lowercase();

    // Special canonical domains that match cross-source collectors.
    if ev.code.eq_ignore_ascii_case(CODE_OS_OOM_KILLER) || code_lower.contains("oom") {
        return "oom:killer".to_string();
    }
    if ev.code.eq_ignore_ascii_case(CODE_OS_SYSRQ_RESET) {
        return "os:sysrq_reset".to_string();
    }
    if ev.code.eq_ignore_ascii_case(CODE_KERNEL_SOFTWARE_FAULT) {
        if let Some(kind) = ev.details.get("kind").and_then(|v| v.as_str()) {
            return format!("kernel_sw:{}", kind.to_ascii_lowercase());
        }
        return "kernel_sw:fault".to_string();
    }

    if ev.code.eq_ignore_ascii_case("KMSG_GPU_XID") {
        let xid = ev
            .details
            .get("xid")
            .and_then(|v| v.as_u64())
            .map(|x| x.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let bdf = extract_bdf_hint(ev).unwrap_or_else(|| "any".to_string());
        return format!("nvidia:xid:{xid}:{bdf}");
    }

    match ev.subsystem {
        Subsystem::CpuMca => {
            let bank = ev.details.get("bank").and_then(|v| v.as_u64());
            let addr = ev
                .details
                .get("addr")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase());
            match (bank, addr) {
                (Some(b), Some(a)) if !a.is_empty() => format!("mce:bank{b}:addr{a}"),
                (Some(b), _) => format!("mce:bank{b}"),
                _ => format!("mce:{code_lower}"),
            }
        }
        Subsystem::MemoryEdac => {
            let kind = if code_lower.contains("ue") || code_lower.contains("hwpoison") {
                "ue"
            } else if code_lower.contains("ce") {
                "ce"
            } else {
                code_lower.as_str()
            };
            let target = extract_dimm_hint(ev).unwrap_or_else(|| "mc0".to_string());
            format!("edac:{kind}:{target}")
        }
        Subsystem::PcieAer => {
            if let Some(bdf) = extract_bdf_hint(ev) {
                format!("pcie_aer:{code_lower}:{bdf}")
            } else {
                format!("pcie_aer:{code_lower}")
            }
        }
        Subsystem::StorageNvme => {
            let target = ev
                .details
                .get("device")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .or_else(|| extract_bdf_hint(ev));
            match target {
                Some(t) if !t.is_empty() => format!("nvme:{code_lower}:{t}"),
                _ => format!("nvme:{code_lower}"),
            }
        }
        Subsystem::BmcIpmi => {
            // Isolate sensor number and assert/deassert state so a longer "(deasserted)" recovery
            // line in the same minute can never merge into an asserted Critical fault and steal text.
            let assert_tag = if is_legacy_bmc_deassert(ev) {
                "deassert"
            } else {
                "assert"
            };
            match ev.details.get("sensor_num").and_then(|v| v.as_u64()) {
                Some(sensor_num) => format!("bmc_sel:{code_lower}:s{sensor_num:02x}:{assert_tag}"),
                None => format!("bmc_sel:{code_lower}:{assert_tag}"),
            }
        }
        Subsystem::AcpiCper => format!("acpi_bert:{code_lower}"),
        Subsystem::ThermalPower => format!("thermal:{code_lower}"),
        _ => format!("{}:{code_lower}", ev.subsystem.as_str()),
    }
}

fn extract_bdf_hint(ev: &FaultEvent) -> Option<String> {
    if let Some(bdf) = ev.details.get("bdf").and_then(|v| v.as_str()) {
        let norm = sanitize_and_truncate_utf8(bdf, 32).to_ascii_lowercase();
        if !norm.is_empty() {
            return Some(norm);
        }
    }
    ev.correlation_keys.iter().find_map(|k| match k {
        CorrelationKey::PcieBdf(b) => {
            let norm = sanitize_and_truncate_utf8(b, 32).to_ascii_lowercase();
            if norm.is_empty() {
                None
            } else {
                Some(norm)
            }
        }
        _ => None,
    })
}

fn extract_dimm_hint(ev: &FaultEvent) -> Option<String> {
    if let Some(loc) = ev
        .details
        .get("dimm_locator")
        .or_else(|| ev.details.get("mc"))
        .and_then(|v| v.as_str())
    {
        let norm = sanitize_and_truncate_utf8(loc, 64).to_ascii_lowercase();
        if !norm.is_empty() {
            return Some(norm);
        }
    }
    ev.correlation_keys.iter().find_map(|k| match k {
        CorrelationKey::DimmLocator(d) => {
            let norm = sanitize_and_truncate_utf8(d, 64).to_ascii_lowercase();
            if norm.is_empty() {
                None
            } else {
                Some(norm)
            }
        }
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_proto::fault::Severity;
    use serde_json::json;

    #[test]
    fn sanitize_and_truncate_utf8_strips_controls_and_preserves_multibyte_boundaries() {
        // Control chars stripped; \r\n and \t collapsed to single space.
        let cleaned =
            sanitize_and_truncate_utf8("  line1\r\nline2\t\tline3\x00\x07\x1b[31m\x7fend  ", 240);
        assert_eq!(cleaned, "line1 line2 line3[31mend");

        // Multi-byte CJK truncation never panics and stays <= max_bytes with "...".
        let cjk = "内存不可纠正错误告警测试消息";
        for cap in 0..=cjk.len() + 4 {
            let out = sanitize_and_truncate_utf8(cjk, cap);
            assert!(
                out.len() <= cap,
                "cap={cap}: len {} exceeded cap ({out:?})",
                out.len()
            );
            assert!(std::str::from_utf8(out.as_bytes()).is_ok());
        }
        let cjk_10 = sanitize_and_truncate_utf8(cjk, 10);
        assert_eq!(cjk_10, "内存...");
        assert_eq!(cjk_10.len(), 9);

        // Multi-byte emoji (4 bytes each) boundary safety.
        let emoji = "🔥🚀💥⚡";
        for cap in 0..=emoji.len() + 4 {
            let out = sanitize_and_truncate_utf8(emoji, cap);
            assert!(out.len() <= cap, "emoji cap={cap}: len {}", out.len());
        }
        assert_eq!(sanitize_and_truncate_utf8(emoji, 10), "🔥...");
        assert_eq!(sanitize_and_truncate_utf8(emoji, 6), "...");
        assert_eq!(sanitize_and_truncate_utf8(emoji, 2), "");
        assert_eq!(sanitize_and_truncate_utf8(emoji, 0), "");

        // Non-truncated string does not gain "...".
        assert_eq!(sanitize_and_truncate_utf8("short ok", 8), "short ok");
        assert_eq!(sanitize_and_truncate_utf8("short ok!", 8), "short...");
    }

    #[test]
    fn fingerprint_is_deterministic_and_deduplicates_across_three_sources() {
        let fp1 = compute_fault_fingerprint(
            DiagnosticCategory::HardwareError,
            "mce:bank4:addr0x1234",
            Some("11111111-2222-3333-4444-555555555555"),
            Some(-1),
            Some("2026-12-14T10:15:10Z"),
        );
        let fp2 = compute_fault_fingerprint(
            DiagnosticCategory::HardwareError,
            "MCE:Bank4:Addr0x1234",
            None,
            None,
            Some("2026-12-14 19:15:44 +0900"),
        );
        assert_eq!(fp1, fp2);
        assert!(fp1.starts_with("flt_"));
        assert_eq!(fp1.len(), 20);
        assert!(fp1[4..].bytes().all(|b| b.is_ascii_hexdigit()));

        // Different minute bucket yields a distinct fingerprint.
        let fp_other_min = compute_fault_fingerprint(
            DiagnosticCategory::HardwareError,
            "mce:bank4:addr0x1234",
            None,
            None,
            Some("2026-12-14T10:16:00Z"),
        );
        assert_ne!(fp1, fp_other_min);

        // Same MCE reported by journald_prev_boot, syslog_rotated, and rasdaemon_db ->
        // 1 deduplicated event, primary source = rasdaemon_db (highest authority),
        // corroborating_sources = ["journald_prev_boot", "syslog_rotated"], count NOT inflated 3x!
        let mut builder = ForensicTimelineBuilder::new(200, 240);
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Warning,
            scope: DiagnosticScope::PreviousBoot,
            boot_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
            boot_offset: Some(-1),
            source: "journald_prev_boot".to_string(),
            timestamp: Some("2026-12-14T10:15:10Z".to_string()),
            count: 1,
            dedup_domain: "mce:bank4:addr0x1234".to_string(),
            summary: "MCE on bank 4".to_string(),
            raw_excerpt: "mce: [Hardware Error]: Machine check events logged bank 4 addr 0x1234"
                .to_string(),
            probable_cause: None,
            suggested_action: None,
        });
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Critical,
            scope: DiagnosticScope::PreInstallHistory,
            boot_id: None,
            boot_offset: None,
            source: "syslog_rotated".to_string(),
            timestamp: Some("2026-12-14T10:15:12Z".to_string()),
            count: 1,
            dedup_domain: "mce:bank4:addr0x1234".to_string(),
            summary: "Uncorrectable MCE on CPU 4 bank 4 addr 0x1234".to_string(),
            raw_excerpt: "Dec 14 10:15:12 node kernel: mce: Bank 4 addr 0x1234".to_string(),
            probable_cause: None,
            suggested_action: None,
        });
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Critical,
            scope: DiagnosticScope::PreInstallHistory,
            boot_id: None,
            boot_offset: None,
            source: "rasdaemon_db".to_string(),
            timestamp: Some("2026-12-14 19:15:11 +0900".to_string()),
            count: 1,
            dedup_domain: "mce:bank4:addr0x1234".to_string(),
            summary: "rasdaemon MCE bank 4".to_string(),
            raw_excerpt: "mce_record bank=4 addr=0x1234".to_string(),
            probable_cause: None,
            suggested_action: None,
        });

        let timeline = builder.build();
        assert_eq!(timeline.len(), 1);
        let ev = &timeline[0];
        assert_eq!(ev.id, fp1);
        assert_eq!(ev.source, "rasdaemon_db");
        assert_eq!(
            ev.corroborating_sources,
            vec![
                "journald_prev_boot".to_string(),
                "syslog_rotated".to_string()
            ]
        );
        assert_eq!(ev.count, 1, "cross-source dedup must not inflate count 3x");
        assert_eq!(ev.severity, DiagnosticSeverity::Critical);
        assert_eq!(ev.scope, DiagnosticScope::PreviousBoot);
        assert_eq!(
            ev.boot_id.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(ev.boot_offset, Some(-1));
        assert_eq!(ev.first_seen_at.as_deref(), Some("2026-12-14T10:15:10Z"));
        assert_eq!(ev.last_seen_at.as_deref(), Some("2026-12-14T10:15:12Z"));
        assert!(!ev.probable_cause.is_empty());
        assert!(!ev.suggested_action.is_empty());
    }

    #[test]
    fn same_source_repeated_events_increment_count_and_widen_timestamps() {
        let mut builder = ForensicTimelineBuilder::default();
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Warning,
            scope: DiagnosticScope::CurrentBoot,
            boot_id: Some("boot-cur".to_string()),
            boot_offset: Some(0),
            source: "edac_sysfs".to_string(),
            timestamp: Some("2026-12-15T01:20:45Z".to_string()),
            count: 2,
            dedup_domain: "edac:ce:mc0".to_string(),
            summary: "EDAC CE on mc0".to_string(),
            raw_excerpt: "mc0 ce_count=2".to_string(),
            probable_cause: None,
            suggested_action: None,
        });
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Warning,
            scope: DiagnosticScope::CurrentBoot,
            boot_id: Some("boot-cur".to_string()),
            boot_offset: Some(0),
            source: "edac_sysfs".to_string(),
            timestamp: Some("2026-12-15T01:20:05Z".to_string()),
            count: 3,
            dedup_domain: "edac:ce:mc0".to_string(),
            summary: "EDAC CE on mc0 DIMM_A1 (total growing)".to_string(),
            raw_excerpt: "mc0/dimm0 ce_count incremented by 3 on DIMM_A1".to_string(),
            probable_cause: None,
            suggested_action: None,
        });
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Critical,
            scope: DiagnosticScope::CurrentBoot,
            boot_id: Some("boot-cur".to_string()),
            boot_offset: Some(0),
            source: "edac_sysfs".to_string(),
            timestamp: Some("2026-12-15T01:20:58Z".to_string()),
            count: 1,
            dedup_domain: "edac:ce:mc0".to_string(),
            summary: "short".to_string(),
            raw_excerpt: "short".to_string(),
            probable_cause: None,
            suggested_action: None,
        });

        let out = builder.build();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].count, 6);
        assert!(out[0].corroborating_sources.is_empty());
        assert_eq!(out[0].severity, DiagnosticSeverity::Critical);
        assert_eq!(
            out[0].first_seen_at.as_deref(),
            Some("2026-12-15T01:20:05Z")
        );
        assert_eq!(out[0].last_seen_at.as_deref(), Some("2026-12-15T01:20:58Z"));
        assert_eq!(out[0].summary, "EDAC CE on mc0 DIMM_A1 (total growing)");
        assert_eq!(
            out[0].raw_excerpt,
            "mc0/dimm0 ce_count incremented by 3 on DIMM_A1"
        );
    }

    #[test]
    fn classify_scope_covers_all_four_scopes_and_install_boundary() {
        // Firmware-persistent always wins regardless of boot_offset.
        assert_eq!(
            classify_scope(Some(0), true, Some("2026-12-15T00:00:00Z"), None),
            DiagnosticScope::FirmwarePersistent
        );
        assert_eq!(
            classify_scope(None, true, None, None),
            DiagnosticScope::FirmwarePersistent
        );
        assert!(is_firmware_persistent_source("bmc_sel"));
        assert!(is_firmware_persistent_source("nvme_smart"));
        assert!(is_firmware_persistent_source("sata_smart"));
        assert!(is_firmware_persistent_source("nvidia_gpu"));
        assert!(is_firmware_persistent_source("acpi_bert"));
        assert!(!is_firmware_persistent_source("journald_prev_boot"));

        // Current boot.
        assert_eq!(
            classify_scope(Some(0), false, Some("2026-12-15T02:00:00Z"), None),
            DiagnosticScope::CurrentBoot
        );

        // Previous boot without install boundary, or after install boundary.
        assert_eq!(
            classify_scope(Some(-1), false, Some("2026-12-14T12:00:00Z"), None),
            DiagnosticScope::PreviousBoot
        );
        assert_eq!(
            classify_scope(
                Some(-1),
                false,
                Some("2026-12-14T12:00:00Z"),
                Some("2026-12-14T08:00:00Z")
            ),
            DiagnosticScope::PreviousBoot
        );

        // Previous boot earlier than install boundary -> PreInstallHistory.
        assert_eq!(
            classify_scope(
                Some(-1),
                false,
                Some("2026-12-13T23:59:59Z"),
                Some("2026-12-14T08:00:00Z")
            ),
            DiagnosticScope::PreInstallHistory
        );

        // Older boots (<= -2) and untimed/rotated sources (None) -> PreInstallHistory.
        assert_eq!(
            classify_scope(Some(-2), false, Some("2026-12-14T12:00:00Z"), None),
            DiagnosticScope::PreInstallHistory
        );
        assert_eq!(
            classify_scope(None, false, Some("2026-12-14T12:00:00Z"), None),
            DiagnosticScope::PreInstallHistory
        );
    }

    #[test]
    fn legacy_fault_events_map_all_six_categories_and_four_scopes_cleanly() {
        let mut builder = ForensicTimelineBuilder::default();

        // 1. HardwareError + FirmwarePersistent (boot_offset must stay None!)
        let mut nvme_ev = FaultEvent::new(
            "nvme-1",
            Subsystem::StorageNvme,
            Severity::Error,
            "NVME_MEDIA_ERRORS",
            "NVMe media_errors=4 on nvme0n1",
        );
        nvme_ev.details = json!({"source": "nvme_smart", "device": "nvme0n1"});
        builder.push_legacy_fault_event(
            &nvme_ev,
            Some("ignored-boot"),
            Some(0),
            DiagnosticScope::FirmwarePersistent,
        );

        // 2. ThermalThrottle + CurrentBoot
        let mut therm_ev = FaultEvent::new(
            "therm-1",
            Subsystem::ThermalPower,
            Severity::Warning,
            "KMSG_THERMAL_THROTTLE",
            "CPU0: Package temperature above threshold, cpu clock throttled",
        );
        therm_ev.aligned_ts_s = Some(1_797_300_100);
        therm_ev.details = json!({"source": "thermal_sysfs"});
        builder.push_legacy_fault_event(
            &therm_ev,
            Some("boot-0"),
            Some(0),
            DiagnosticScope::CurrentBoot,
        );

        // 3. PowerLimit + PreviousBoot
        let mut pwr_ev = FaultEvent::new(
            "psu-1",
            Subsystem::BmcIpmi,
            Severity::Fatal,
            "IPMI_SEL_OEM_PSU_FAIL",
            "PSU2 input power lost",
        );
        pwr_ev.aligned_ts_s = Some(1_797_290_000);
        builder.push_legacy_fault_event(
            &pwr_ev,
            Some("boot-prev"),
            Some(-1),
            DiagnosticScope::PreviousBoot,
        );

        // 4. ResourceExhaustion + PreInstallHistory
        let mut oom_ev = FaultEvent::new(
            "oom-1",
            Subsystem::KernelCrash,
            Severity::Warning,
            CODE_OS_OOM_KILLER,
            "Out of memory: Killed process 4242 (worker)",
        );
        oom_ev.aligned_ts_s = Some(1_797_200_000);
        oom_ev.details = json!({"source": "syslog_rotated"});
        builder.push_legacy_fault_event(&oom_ev, None, None, DiagnosticScope::PreInstallHistory);

        // 5. StabilityFault + PreviousBoot
        let mut panic_ev = FaultEvent::new(
            "panic-1",
            Subsystem::KernelCrash,
            Severity::Fatal,
            "KERNEL_PANIC",
            "Kernel panic - not syncing: Fatal exception",
        );
        panic_ev.aligned_ts_s = Some(1_797_295_000);
        panic_ev.details = json!({"source": "pstore"});
        builder.push_legacy_fault_event(
            &panic_ev,
            Some("boot-prev"),
            Some(-1),
            DiagnosticScope::PreviousBoot,
        );

        // 6. TimeoutOrComm + PreviousBoot
        let mut wdt_ev = FaultEvent::new(
            "wdt-1",
            Subsystem::Watchdog,
            Severity::Error,
            "WATCHDOG_TIMEOUT",
            "Watchdog timer expired before reset",
        );
        wdt_ev.aligned_ts_s = Some(1_797_296_000);
        builder.push_legacy_fault_event(
            &wdt_ev,
            Some("boot-prev"),
            Some(-1),
            DiagnosticScope::PreviousBoot,
        );

        let faults = builder.build();
        assert_eq!(faults.len(), 6);

        // All 6 categories represented and non-empty probable_cause / suggested_action.
        let cats: Vec<DiagnosticCategory> = faults.iter().map(|f| f.category).collect();
        for expected in [
            DiagnosticCategory::HardwareError,
            DiagnosticCategory::ThermalThrottle,
            DiagnosticCategory::PowerLimit,
            DiagnosticCategory::ResourceExhaustion,
            DiagnosticCategory::StabilityFault,
            DiagnosticCategory::TimeoutOrComm,
        ] {
            assert!(cats.contains(&expected), "missing category {expected:?}");
        }

        // All 4 scopes represented.
        let scopes: Vec<DiagnosticScope> = faults.iter().map(|f| f.scope).collect();
        for expected in [
            DiagnosticScope::CurrentBoot,
            DiagnosticScope::PreviousBoot,
            DiagnosticScope::PreInstallHistory,
            DiagnosticScope::FirmwarePersistent,
        ] {
            assert!(scopes.contains(&expected), "missing scope {expected:?}");
        }

        // FirmwarePersistent must have None boot_id & boot_offset, and sorts after dated events.
        let last = faults.last().expect("undated firmware persistent last");
        assert_eq!(last.scope, DiagnosticScope::FirmwarePersistent);
        assert_eq!(last.boot_id, None);
        assert_eq!(last.boot_offset, None);
        assert_eq!(last.last_seen_at, None);

        // Dated events must be strictly newest-first.
        assert_eq!(faults[0].category, DiagnosticCategory::ThermalThrottle);
        assert_eq!(faults[1].category, DiagnosticCategory::TimeoutOrComm);
        assert_eq!(faults[2].category, DiagnosticCategory::StabilityFault);
        assert_eq!(faults[3].category, DiagnosticCategory::PowerLimit);
        assert_eq!(faults[4].category, DiagnosticCategory::ResourceExhaustion);

        for f in &faults {
            assert!(f.id.starts_with("flt_"));
            assert!(!f.probable_cause.is_empty());
            assert!(!f.suggested_action.is_empty());
            assert!(f.count >= 1);
        }
    }

    #[test]
    fn attribution_covers_all_fault_domains_and_max_events_retains_critical_and_recent() {
        let domains = [
            (
                DiagnosticCategory::HardwareError,
                "mce:bank4:addr0x1000",
                "mcelog",
            ),
            (
                DiagnosticCategory::HardwareError,
                "edac:ue:dimm_a1",
                "edac_sysfs",
            ),
            (
                DiagnosticCategory::HardwareError,
                "edac:ce:mc0",
                "edac_sysfs",
            ),
            (
                DiagnosticCategory::HardwareError,
                "pcie_aer:fatal:0000:81:00.0",
                "pcie_aer_sysfs",
            ),
            (
                DiagnosticCategory::HardwareError,
                "nvme:media_errors:nvme0n1",
                "nvme_smart",
            ),
            (
                DiagnosticCategory::HardwareError,
                "sata:reallocated:sda",
                "sata_smart",
            ),
            (
                DiagnosticCategory::HardwareError,
                "nvidia:xid:79:0000:81:00.0",
                "dmesg_xid",
            ),
            (
                DiagnosticCategory::HardwareError,
                "nvidia:ecc_remapped_failed:0",
                "nvidia_gpu",
            ),
            (
                DiagnosticCategory::HardwareError,
                "acpi_bert:cper_fatal",
                "acpi_bert",
            ),
            (
                DiagnosticCategory::HardwareError,
                "bmc_sel:chassis_intrusion",
                "bmc_sel",
            ),
            (
                DiagnosticCategory::ThermalThrottle,
                "thermal:pkg_throttle",
                "thermal_sysfs",
            ),
            (
                DiagnosticCategory::PowerLimit,
                "power:psu_redundancy_lost",
                "bmc_sel",
            ),
            (
                DiagnosticCategory::ResourceExhaustion,
                "oom:killer",
                "syslog_rotated",
            ),
            (
                DiagnosticCategory::StabilityFault,
                "pstore:kernel_panic",
                "pstore",
            ),
            (
                DiagnosticCategory::StabilityFault,
                "kdump:vmcore_dmesg",
                "kdump",
            ),
            (
                DiagnosticCategory::StabilityFault,
                "kernel:soft_lockup",
                "journald_prev_boot",
            ),
            (
                DiagnosticCategory::StabilityFault,
                "kernel_taint:flags",
                "kernel_taint",
            ),
            (
                DiagnosticCategory::StabilityFault,
                "wtmp:unclean_reboot",
                "wtmp_reboot",
            ),
            (
                DiagnosticCategory::TimeoutOrComm,
                "watchdog:tco_expired",
                "watchdog",
            ),
            (
                DiagnosticCategory::TimeoutOrComm,
                "nvme:io_timeout:nvme1n1",
                "journald_prev_boot",
            ),
        ];
        for (cat, dom, src) in domains {
            let (cause, action) = attribute_fault(cat, dom, dom, src);
            assert!(!cause.is_empty(), "empty cause for {dom}");
            assert!(!action.is_empty(), "empty action for {dom}");
        }

        // max_events bounding: retains Critical faults ahead of newer Info faults,
        // then outputs retained entries sorted newest-first (undated after dated).
        let mut builder = ForensicTimelineBuilder::new(3, 120);
        // 3 recent Info events
        for i in 1..=3 {
            builder.push(RawForensicSignal {
                category: DiagnosticCategory::StabilityFault,
                severity: DiagnosticSeverity::Info,
                scope: DiagnosticScope::CurrentBoot,
                boot_id: Some("boot-0".to_string()),
                boot_offset: Some(0),
                source: "wtmp_reboot".to_string(),
                timestamp: Some(format!("2026-12-15T04:0{i}:00Z")),
                count: 1,
                dedup_domain: format!("wtmp:info_{i}"),
                summary: format!("Info event {i}"),
                raw_excerpt: format!("info excerpt {i}"),
                probable_cause: None,
                suggested_action: None,
            });
        }
        // 1 older Critical dated event
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Critical,
            scope: DiagnosticScope::PreviousBoot,
            boot_id: Some("boot-prev".to_string()),
            boot_offset: Some(-1),
            source: "rasdaemon_db".to_string(),
            timestamp: Some("2026-12-14T10:00:00Z".to_string()),
            count: 1,
            dedup_domain: "mce:bank5:fatal".to_string(),
            summary: "Older critical MCE".to_string(),
            raw_excerpt: "mce bank 5 fatal".to_string(),
            probable_cause: None,
            suggested_action: None,
        });
        // 1 undated Critical firmware-persistent event
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Critical,
            scope: DiagnosticScope::FirmwarePersistent,
            boot_id: None,
            boot_offset: None,
            source: "acpi_bert".to_string(),
            timestamp: None,
            count: 1,
            dedup_domain: "acpi_bert:fatal_cper".to_string(),
            summary: "Undated BERT fatal CPER".to_string(),
            raw_excerpt: "acpi bert cper record".to_string(),
            probable_cause: None,
            suggested_action: None,
        });

        let bounded = builder.build();
        assert_eq!(bounded.len(), 3);
        // Kept: 2 Critical events (dated + undated) + newest Info event (04:03:00Z).
        // Final timeline order: newest dated (Info 04:03) -> older dated (Critical 12-14) -> undated (Critical BERT).
        assert_eq!(bounded[0].summary, "Info event 3");
        assert_eq!(bounded[1].summary, "Older critical MCE");
        assert_eq!(bounded[2].summary, "Undated BERT fatal CPER");
        assert_eq!(bounded[2].boot_id, None);
        assert_eq!(bounded[2].boot_offset, None);
    }

    #[test]
    fn source_authority_ranking_is_order_independent() {
        let make_signals = || {
            vec![
                RawForensicSignal {
                    category: DiagnosticCategory::HardwareError,
                    severity: DiagnosticSeverity::Critical,
                    scope: DiagnosticScope::PreInstallHistory,
                    boot_id: None,
                    boot_offset: None,
                    source: "syslog_rotated".to_string(),
                    timestamp: Some("2026-12-14T09:00:10Z".to_string()),
                    count: 1,
                    dedup_domain: "edac:ue:dimm_b2".to_string(),
                    summary: "syslog UE".to_string(),
                    raw_excerpt: "syslog edac ue dimm_b2".to_string(),
                    probable_cause: None,
                    suggested_action: None,
                },
                RawForensicSignal {
                    category: DiagnosticCategory::HardwareError,
                    severity: DiagnosticSeverity::Critical,
                    scope: DiagnosticScope::FirmwarePersistent,
                    boot_id: None,
                    boot_offset: None,
                    source: "bmc_sel".to_string(),
                    timestamp: Some("2026-12-14T09:00:12Z".to_string()),
                    count: 2,
                    dedup_domain: "edac:ue:dimm_b2".to_string(),
                    summary: "BMC SEL uncorrectable ECC DIMM_B2".to_string(),
                    raw_excerpt: "SEL #042 Memory Uncorrectable ECC DIMM_B2".to_string(),
                    probable_cause: None,
                    suggested_action: None,
                },
                RawForensicSignal {
                    category: DiagnosticCategory::HardwareError,
                    severity: DiagnosticSeverity::Critical,
                    scope: DiagnosticScope::FirmwarePersistent,
                    boot_id: None,
                    boot_offset: None,
                    source: "acpi_bert".to_string(),
                    timestamp: Some("2026-12-14T09:00:11Z".to_string()),
                    count: 1,
                    dedup_domain: "edac:ue:dimm_b2".to_string(),
                    summary: "ACPI BERT CPER memory UE".to_string(),
                    raw_excerpt: "BERT CPER memory section UE DIMM_B2".to_string(),
                    probable_cause: None,
                    suggested_action: None,
                },
            ]
        };

        let mut fwd = ForensicTimelineBuilder::default();
        for s in make_signals() {
            fwd.push(s);
        }
        let mut rev = ForensicTimelineBuilder::default();
        for s in make_signals().into_iter().rev() {
            rev.push(s);
        }

        let out_fwd = fwd.build();
        let out_rev = rev.build();
        assert_eq!(out_fwd, out_rev);
        assert_eq!(out_fwd.len(), 1);
        assert_eq!(out_fwd[0].source, "acpi_bert");
        assert_eq!(
            out_fwd[0].corroborating_sources,
            vec!["bmc_sel".to_string(), "syslog_rotated".to_string()]
        );
        assert_eq!(out_fwd[0].count, 2);
        assert_eq!(out_fwd[0].scope, DiagnosticScope::FirmwarePersistent);
        assert_eq!(out_fwd[0].boot_id, None);
        assert_eq!(out_fwd[0].boot_offset, None);
    }

    #[test]
    fn interleaved_multi_source_counts_custom_overrides_and_all_twelve_subsystems() {
        // Interleaved multi-source: journald sees 2 occurrences, rasdaemon reports count=5,
        // syslog sees 1 -> total count = max(2, 5, 1) = 5 (never 2+5+1=8).
        let mut builder = ForensicTimelineBuilder::new(50, 120);
        let mk = |src: &str, ts: &str, count: u64, cause: Option<&str>, action: Option<&str>| {
            RawForensicSignal {
                category: DiagnosticCategory::HardwareError,
                severity: DiagnosticSeverity::Warning,
                scope: DiagnosticScope::PreviousBoot,
                boot_id: Some("boot-mix".to_string()),
                boot_offset: Some(-1),
                source: src.to_string(),
                timestamp: Some(ts.to_string()),
                count,
                dedup_domain: "pcie_aer:nonfatal:0000:3b:00.0".to_string(),
                summary: "PCIe AER nonfatal on 0000:3b:00.0".to_string(),
                raw_excerpt: "pcieport 0000:3b:00.0: AER: Uncorrected (Non-Fatal)".to_string(),
                probable_cause: cause.map(str::to_string),
                suggested_action: action.map(str::to_string),
            }
        };

        builder.push(mk(
            "journald_prev_boot",
            "2026-12-14T11:00:05Z",
            1,
            None,
            None,
        ));
        builder.push(mk(
            "rasdaemon_db",
            "2026-12-14T11:00:06Z",
            5,
            Some("Custom cause\nline2"),
            Some("Custom action\tcheck slot"),
        ));
        builder.push(mk(
            "journald_prev_boot",
            "2026-12-14T11:00:25Z",
            1,
            None,
            None,
        ));
        builder.push(mk("syslog_rotated", "2026-12-14T11:00:10Z", 0, None, None));

        let out = builder.build();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].source, "rasdaemon_db");
        assert_eq!(out[0].count, 5);
        assert_eq!(
            out[0].first_seen_at.as_deref(),
            Some("2026-12-14T11:00:05Z")
        );
        assert_eq!(out[0].last_seen_at.as_deref(), Some("2026-12-14T11:00:25Z"));
        assert_eq!(out[0].probable_cause, "Custom cause line2");
        assert_eq!(out[0].suggested_action, "Custom action check slot");

        // All 12 hwbox_proto::Subsystem variants map cleanly through push_legacy_fault_event.
        let mut all_sub = ForensicTimelineBuilder::default();
        let all_cases = [
            (
                Subsystem::CpuMca,
                "KMSG_MCE_FATAL",
                DiagnosticCategory::HardwareError,
            ),
            (
                Subsystem::MemoryEdac,
                "EDAC_MEM_UE",
                DiagnosticCategory::HardwareError,
            ),
            (
                Subsystem::PcieAer,
                "PCIE_AER_FATAL",
                DiagnosticCategory::HardwareError,
            ),
            (
                Subsystem::StorageNvme,
                "NVME_MEDIA_ERRORS",
                DiagnosticCategory::HardwareError,
            ),
            (
                Subsystem::StorageBlock,
                "KMSG_FS_ERROR",
                DiagnosticCategory::HardwareError,
            ),
            (
                Subsystem::BmcIpmi,
                "IPMI_SEL_OEM_MEM_UE",
                DiagnosticCategory::HardwareError,
            ),
            (
                Subsystem::AcpiCper,
                "CPER_MEM_UE",
                DiagnosticCategory::HardwareError,
            ),
            (
                Subsystem::KernelCrash,
                "KERNEL_PANIC",
                DiagnosticCategory::StabilityFault,
            ),
            (
                Subsystem::Watchdog,
                "WATCHDOG_TIMEOUT",
                DiagnosticCategory::TimeoutOrComm,
            ),
            (
                Subsystem::ChipsetReset,
                "CHIPSET_POWER_LOSS",
                DiagnosticCategory::PowerLimit,
            ),
            (
                Subsystem::ThermalPower,
                "KMSG_THERMAL_THROTTLE",
                DiagnosticCategory::ThermalThrottle,
            ),
            (
                Subsystem::OsShutdown,
                "WTMP_UNCLEAN_REBOOT",
                DiagnosticCategory::StabilityFault,
            ),
        ];
        for (idx, (sub, code, expected_cat)) in all_cases.iter().enumerate() {
            let mut ev = FaultEvent::new(
                format!("ev-{idx}"),
                *sub,
                Severity::Error,
                *code,
                format!("Synthetic fault for {}", sub.as_str()),
            );
            ev.aligned_ts_s = Some(1_797_300_000 + (idx as i64) * 120);
            assert_eq!(map_fault_event_category(&ev), *expected_cat);
            all_sub.push_legacy_fault_event(
                &ev,
                Some("boot-all12"),
                Some(0),
                DiagnosticScope::CurrentBoot,
            );
        }
        let built = all_sub.build();
        assert_eq!(built.len(), 12);
        for item in &built {
            assert!(item.id.starts_with("flt_"));
            assert_eq!(item.id.len(), 20);
            assert!(!item.source.is_empty());
            assert!(!item.probable_cause.is_empty());
            assert!(!item.suggested_action.is_empty());
            assert!(item.count >= 1);
        }

        // Zero-cap builder safely returns empty vec, and FirmwarePersistent serializes null boot fields.
        let mut zero_cap = ForensicTimelineBuilder::new(0, 64);
        zero_cap.push(mk("bmc_sel", "2026-12-14T11:00:05Z", 0, None, None));
        assert_eq!(zero_cap.len(), 1);
        assert!(!zero_cap.is_empty());
        assert!(zero_cap.build().is_empty());

        let mut fw_builder = ForensicTimelineBuilder::default();
        fw_builder.push(RawForensicSignal {
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Critical,
            scope: DiagnosticScope::FirmwarePersistent,
            boot_id: Some("should-be-cleared".to_string()),
            boot_offset: Some(0),
            source: "   ".to_string(),
            timestamp: None,
            count: 0,
            dedup_domain: "nvme:critical_warning:nvme0".to_string(),
            summary: "NVMe critical warning".to_string(),
            raw_excerpt: "critical_warning=0x04".to_string(),
            probable_cause: None,
            suggested_action: None,
        });
        let fw = fw_builder.build();
        assert_eq!(fw.len(), 1);
        assert_eq!(fw[0].source, "unknown");
        assert_eq!(fw[0].count, 1);
        assert_eq!(fw[0].boot_id, None);
        assert_eq!(fw[0].boot_offset, None);
        let val = serde_json::to_value(&fw[0]).expect("serialize DiagnosticFault");
        assert!(val["boot_id"].is_null());
        assert!(val["boot_offset"].is_null());
    }

    #[test]
    fn with_time_window_filters_before_same_minute_bucket_merge() {
        let win =
            TimeWindow::from_rfc3339(Some("2026-12-21T01:00:20Z"), Some("2026-12-21T01:00:40Z"))
                .expect("valid window");
        let mut builder = ForensicTimelineBuilder::default().with_time_window(win);

        // Two out-of-window events straddling [01:00:20Z, 01:00:40Z] within the same minute 01:00
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Critical,
            scope: DiagnosticScope::CurrentBoot,
            boot_id: Some("boot-0".to_string()),
            boot_offset: Some(0),
            source: "journald_current_boot".to_string(),
            timestamp: Some("2026-12-21T01:00:10Z".to_string()),
            count: 1,
            dedup_domain: "nvidia:xid:79:0000:81:00.0".to_string(),
            summary: "NVIDIA Xid 79".to_string(),
            raw_excerpt: "before-window".to_string(),
            probable_cause: None,
            suggested_action: None,
        });
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Critical,
            scope: DiagnosticScope::CurrentBoot,
            boot_id: Some("boot-0".to_string()),
            boot_offset: Some(0),
            source: "journald_current_boot".to_string(),
            timestamp: Some("2026-12-21T01:00:50Z".to_string()),
            count: 1,
            dedup_domain: "nvidia:xid:79:0000:81:00.0".to_string(),
            summary: "NVIDIA Xid 79".to_string(),
            raw_excerpt: "after-window".to_string(),
            probable_cause: None,
            suggested_action: None,
        });
        // One boundary-inclusive OOM + one out-of-window OOM in the same minute
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::ResourceExhaustion,
            severity: DiagnosticSeverity::Critical,
            scope: DiagnosticScope::CurrentBoot,
            boot_id: Some("boot-0".to_string()),
            boot_offset: Some(0),
            source: "journald_current_boot".to_string(),
            timestamp: Some("2026-12-21T01:00:40Z".to_string()),
            count: 1,
            dedup_domain: "os:oom_killer".to_string(),
            summary: "OOM inside window".to_string(),
            raw_excerpt: "inside-excerpt".to_string(),
            probable_cause: None,
            suggested_action: None,
        });
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::ResourceExhaustion,
            severity: DiagnosticSeverity::Critical,
            scope: DiagnosticScope::CurrentBoot,
            boot_id: Some("boot-0".to_string()),
            boot_offset: Some(0),
            source: "journald_current_boot".to_string(),
            timestamp: Some("2026-12-21T01:00:41Z".to_string()),
            count: 1,
            dedup_domain: "os:oom_killer".to_string(),
            summary: "OOM outside window longer summary that must not win".to_string(),
            raw_excerpt: "outside-excerpt-that-is-longer-and-must-not-overwrite".to_string(),
            probable_cause: None,
            suggested_action: None,
        });
        // Untimed live CurrentBoot counter MUST survive active window
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Critical,
            scope: DiagnosticScope::CurrentBoot,
            boot_id: Some("boot-0".to_string()),
            boot_offset: Some(0),
            source: "edac_sysfs".to_string(),
            timestamp: None,
            count: 2,
            dedup_domain: "edac:ue:mc0".to_string(),
            summary: "EDAC UE=2".to_string(),
            raw_excerpt: "ue_count=2".to_string(),
            probable_cause: None,
            suggested_action: None,
        });

        let timeline = builder.build();
        assert_eq!(
            timeline.len(),
            2,
            "expected only in-window OOM + untimed CurrentBoot EDAC: {timeline:?}"
        );
        let oom = timeline
            .iter()
            .find(|f| f.category == DiagnosticCategory::ResourceExhaustion)
            .expect("OOM present");
        assert_eq!(oom.count, 1);
        assert_eq!(oom.first_seen_at.as_deref(), Some("2026-12-21T01:00:40Z"));
        assert_eq!(oom.last_seen_at.as_deref(), Some("2026-12-21T01:00:40Z"));
        assert_eq!(oom.raw_excerpt, "inside-excerpt");
        assert!(timeline.iter().any(|f| f.source == "edac_sysfs"));
    }

    #[test]
    fn legacy_bmc_sel_deassert_never_merges_with_asserted_and_stays_info() {
        let mut builder = ForensicTimelineBuilder::default();

        // Asserted threshold fault (Error -> Critical) on sensor 0x05.
        let mut asserted = FaultEvent::new(
            "ipmi-sel-0010",
            Subsystem::BmcIpmi,
            Severity::Error,
            "IPMI_SEL_TEMP_UC",
            "Temperature sensor 0x05 Upper Critical going high",
        );
        asserted.aligned_ts_s = Some(1_797_961_205);
        asserted.details = json!({"sensor_num": 0x05, "is_deassert": false});
        builder.push_legacy_fault_event(&asserted, None, None, DiagnosticScope::FirmwarePersistent);

        // Same-minute longer deasserted recovery (Info) on same sensor 0x05 MUST stay separate Info
        // and MUST NOT overwrite the asserted Critical summary.
        let mut deasserted = FaultEvent::new(
            "ipmi-sel-0011",
            Subsystem::BmcIpmi,
            Severity::Info,
            "IPMI_SEL_TEMP_UC",
            "Temperature sensor 0x05 Upper Critical going high (deasserted)",
        );
        deasserted.aligned_ts_s = Some(1_797_961_215);
        deasserted.details = json!({"sensor_num": 0x05, "is_deassert": true});
        builder.push_legacy_fault_event(
            &deasserted,
            None,
            None,
            DiagnosticScope::FirmwarePersistent,
        );

        // Different sensor (0x06) asserted in same minute MUST also stay distinct.
        let mut other_sensor = FaultEvent::new(
            "ipmi-sel-0012",
            Subsystem::BmcIpmi,
            Severity::Error,
            "IPMI_SEL_TEMP_UC",
            "Temperature sensor 0x06 Upper Critical going high",
        );
        other_sensor.aligned_ts_s = Some(1_797_961_220);
        other_sensor.details = json!({"sensor_num": 0x06, "is_deassert": false});
        builder.push_legacy_fault_event(
            &other_sensor,
            None,
            None,
            DiagnosticScope::FirmwarePersistent,
        );

        // Standalone deasserted event mistakenly tagged Error still downgrades to Info.
        let mut standalone_deassert = FaultEvent::new(
            "ipmi-sel-0013",
            Subsystem::BmcIpmi,
            Severity::Error,
            "IPMI_SEL_TEMP_UC",
            "Temperature sensor 0x07 Upper Critical going high (deasserted)",
        );
        standalone_deassert.aligned_ts_s = Some(1_797_961_290);
        standalone_deassert.details = json!({"sensor_num": 0x07, "is_deassert": true});
        builder.push_legacy_fault_event(
            &standalone_deassert,
            None,
            None,
            DiagnosticScope::FirmwarePersistent,
        );

        // Exception per ipmi.rs (0x08/0x00): PSU presence lost (deasserted) Warning stays Warning.
        let mut psu_lost = FaultEvent::new(
            "ipmi-sel-0014",
            Subsystem::BmcIpmi,
            Severity::Warning,
            "IPMI_SEL_PSU_PRESENCE",
            "Power Supply Presence lost (deasserted)",
        );
        psu_lost.aligned_ts_s = Some(1_797_961_350);
        psu_lost.details = json!({"sensor_num": 0x20, "is_deassert": true});
        builder.push_legacy_fault_event(&psu_lost, None, None, DiagnosticScope::FirmwarePersistent);

        let faults = builder.build();
        assert_eq!(faults.len(), 5, "expected 5 isolated records: {faults:?}");

        let f_s05_assert = faults
            .iter()
            .find(|f| f.summary == "Temperature sensor 0x05 Upper Critical going high")
            .expect("asserted s05 record kept with original text");
        assert_eq!(f_s05_assert.severity, DiagnosticSeverity::Critical);
        assert!(!f_s05_assert.summary.contains("(deasserted)"));

        let f_s05_deassert = faults
            .iter()
            .find(|f| f.summary == "Temperature sensor 0x05 Upper Critical going high (deasserted)")
            .expect("deasserted s05 record isolated");
        assert_eq!(f_s05_deassert.severity, DiagnosticSeverity::Info);

        let f_s06 = faults
            .iter()
            .find(|f| f.summary == "Temperature sensor 0x06 Upper Critical going high")
            .expect("sensor 0x06 kept separate");
        assert_eq!(f_s06.severity, DiagnosticSeverity::Critical);

        let f_s07 = faults
            .iter()
            .find(|f| f.summary == "Temperature sensor 0x07 Upper Critical going high (deasserted)")
            .expect("standalone deasserted s07");
        assert_eq!(f_s07.severity, DiagnosticSeverity::Info);

        let f_psu = faults
            .iter()
            .find(|f| f.summary == "Power Supply Presence lost (deasserted)")
            .expect("PSU presence lost kept");
        assert_eq!(f_psu.severity, DiagnosticSeverity::Warning);
    }
}
