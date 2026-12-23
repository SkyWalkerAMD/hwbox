//! Read-only `ipmitool sel elist` and `ipmitool sel list` text fallback parser.

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::DiagnosticSeverity;
use serde::{Deserialize, Serialize};

/// High-signal hardware or firmware fault class parsed from `ipmitool sel elist` text output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpmiSelFaultKind {
    MemoryEccUncorrectable,
    MemoryEccCorrectable,
    CpuIerrOrMcerr,
    CpuThermalOrProchot,
    PowerSupplyFailureOrRedundancy,
    FanOrTemperatureThreshold,
    Watchdog2Reset,
    BiosPostError,
    PcieError,
    OtherCritical,
}

impl IpmiSelFaultKind {
    /// Canonical `snake_case` identifier used in deduplication keys and downstream reports.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MemoryEccUncorrectable => "memory_ecc_uncorrectable",
            Self::MemoryEccCorrectable => "memory_ecc_correctable",
            Self::CpuIerrOrMcerr => "cpu_ierr_or_mcerr",
            Self::CpuThermalOrProchot => "cpu_thermal_or_prochot",
            Self::PowerSupplyFailureOrRedundancy => "power_supply_failure_or_redundancy",
            Self::FanOrTemperatureThreshold => "fan_or_temperature_threshold",
            Self::Watchdog2Reset => "watchdog2_reset",
            Self::BiosPostError => "bios_post_error",
            Self::PcieError => "pcie_error",
            Self::OtherCritical => "other_critical",
        }
    }
}

/// Structured fault record extracted from one line of `ipmitool sel elist` / `ipmitool sel list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpmiSelTextEntry {
    pub record_id: String,
    pub timestamp: Option<String>,
    pub sensor: String,
    pub description: String,
    pub assertion: bool,
    pub fault_kind: IpmiSelFaultKind,
    pub severity: DiagnosticSeverity,
    pub dedup_key: String,
}

/// Parse read-only `ipmitool sel elist` (and `ipmitool sel list`) stdout into high-signal fault
/// entries, skipping benign informational and deasserted rows.
///
/// Supports both pipe-delimited dated lines:
/// `id | MM/DD/YYYY | HH:MM:SS | Sensor | Description | Asserted`
/// and pre-initialization lines:
/// `id | Pre-Init | 0000001234 | Sensor | Description | Asserted`
pub fn parse_ipmitool_sel_elist(text: &str) -> Vec<IpmiSelTextEntry> {
    let mut entries = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || !line.contains('|') {
            continue;
        }

        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        if cols.len() < 5 {
            continue;
        }

        let record_id = sanitize_control_chars(cols[0]);
        if !is_valid_record_id(&record_id) {
            continue;
        }

        let timestamp = parse_sel_timestamp(cols[1], cols[2]);
        let sensor = sanitize_control_chars(cols[3]);
        if sensor.is_empty() {
            continue;
        }

        let (description_raw, assertion) = extract_description_and_assertion(&cols);
        let description = sanitize_control_chars(&description_raw);
        if description.is_empty() {
            continue;
        }

        // Skip deasserted recovery/clear transitions to avoid false-positive fault alerts.
        if !assertion {
            continue;
        }

        let Some((fault_kind, severity)) = classify_sel_fault(&sensor, &description) else {
            continue;
        };

        let sensor_slug = normalize_dedup_slug(&sensor);
        let dimm_locator = if matches!(
            fault_kind,
            IpmiSelFaultKind::MemoryEccUncorrectable | IpmiSelFaultKind::MemoryEccCorrectable
        ) {
            extract_dimm_locator_slug(&description)
        } else {
            None
        };
        let dedup_key = match (sensor_slug.is_empty(), dimm_locator) {
            (false, Some(dimm)) => {
                format!("bmc_sel:{}:{sensor_slug}:{dimm}", fault_kind.as_str())
            }
            (false, None) => format!("bmc_sel:{}:{sensor_slug}", fault_kind.as_str()),
            (true, Some(dimm)) => format!("bmc_sel:{}:{dimm}", fault_kind.as_str()),
            (true, None) => format!("bmc_sel:{}", fault_kind.as_str()),
        };

        entries.push(IpmiSelTextEntry {
            record_id,
            timestamp,
            sensor,
            description,
            assertion,
            fault_kind,
            severity,
            dedup_key,
        });
    }

    entries
}

fn is_valid_record_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 12 {
        return false;
    }
    let hex = id
        .strip_prefix("0x")
        .or_else(|| id.strip_prefix("0X"))
        .unwrap_or(id);
    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn extract_description_and_assertion(cols: &[&str]) -> (String, bool) {
    if cols.len() >= 6 {
        let last = cols[cols.len() - 1];
        if last.eq_ignore_ascii_case("asserted") {
            return (cols[4..cols.len() - 1].join(" | "), true);
        }
        if last.eq_ignore_ascii_case("deasserted") {
            return (cols[4..cols.len() - 1].join(" | "), false);
        }
        if cols[5].eq_ignore_ascii_case("asserted") {
            return (cols[4].to_string(), true);
        }
        if cols[5].eq_ignore_ascii_case("deasserted") {
            return (cols[4].to_string(), false);
        }
        return (cols[4..].join(" | "), true);
    }

    // 5-column `ipmitool sel list` output where Assertion column may be omitted.
    // Trim trailing whitespace and ')' so variants like "(deasserted)" or "(Deasserted) " are
    // classified as deasserted recovery transitions rather than active faults.
    let desc = cols[4];
    let lower = desc.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches(|c: char| c.is_whitespace() || c == ')' || c == ']');
    let assertion = match trimmed.strip_suffix("deasserted") {
        Some(prefix) => matches!(prefix.chars().next_back(), Some(c) if c.is_alphanumeric()),
        None => true,
    };
    (desc.to_string(), assertion)
}

/// Normalize `ipmitool` date + time columns to ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
///
/// Returns `None` for `Pre-Init`, invalid dates, or unparseable timestamps.
fn parse_sel_timestamp(date_col: &str, time_col: &str) -> Option<String> {
    let date_trim = date_col.trim();
    let time_trim = time_col.trim();
    if date_trim.is_empty()
        || time_trim.is_empty()
        || date_trim.eq_ignore_ascii_case("pre-init")
        || date_trim.to_ascii_lowercase().starts_with("pre-init")
        || date_trim.eq_ignore_ascii_case("n/a")
    {
        return None;
    }

    let (year, month, day) = parse_date_ymd(date_trim)?;
    let (hour, minute, second) = parse_time_hms(time_trim)?;

    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

fn parse_date_ymd(s: &str) -> Option<(u32, u32, u32)> {
    // Primary `ipmitool` format: MM/DD/YYYY (also tolerate YYYY/MM/DD).
    if let Some((a, rest)) = s.split_once('/') {
        let (b, c) = rest.split_once('/')?;
        let (year, month, day) = if a.len() == 4 {
            (
                a.parse::<u32>().ok()?,
                b.parse::<u32>().ok()?,
                c.parse::<u32>().ok()?,
            )
        } else if c.len() == 4 {
            (
                c.parse::<u32>().ok()?,
                a.parse::<u32>().ok()?,
                b.parse::<u32>().ok()?,
            )
        } else {
            return None;
        };
        return validate_ymd(year, month, day);
    }

    // ISO date variant: YYYY-MM-DD
    if let Some((a, rest)) = s.split_once('-') {
        let (b, c) = rest.split_once('-')?;
        if a.len() == 4 {
            let year = a.parse::<u32>().ok()?;
            let month = b.parse::<u32>().ok()?;
            let day = c.parse::<u32>().ok()?;
            return validate_ymd(year, month, day);
        }
    }

    None
}

fn validate_ymd(year: u32, month: u32, day: u32) -> Option<(u32, u32, u32)> {
    if !(1970..=2999).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if day <= max_day {
        Some((year, month, day))
    } else {
        None
    }
}

fn parse_time_hms(s: &str) -> Option<(u32, u32, u32)> {
    // Strip optional trailing timezone token such as "UTC" or "EST".
    let core = s.split_ascii_whitespace().next()?;
    let mut parts = core.split(':');
    let hour = parts.next()?.parse::<u32>().ok()?;
    let minute = parts.next()?.parse::<u32>().ok()?;
    let second_raw = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let second = second_raw
        .split('.')
        .next()
        .unwrap_or(second_raw)
        .parse::<u32>()
        .ok()?;
    if hour <= 23 && minute <= 59 && second <= 60 {
        Some((hour, minute, second.min(59)))
    } else {
        None
    }
}

fn classify_sel_fault(sensor: &str, desc: &str) -> Option<(IpmiSelFaultKind, DiagnosticSeverity)> {
    let s = sensor.to_ascii_lowercase();
    let d = desc.to_ascii_lowercase();

    if is_benign_sel_event(&s, &d) {
        return None;
    }

    // 1. Memory ECC / Parity (check uncorrectable BEFORE correctable due to substring overlap)
    let is_mem_sensor = s.contains("memory") || s.contains("dimm") || s.contains("ecc");
    if d.contains("uncorrectable ecc")
        || d.contains("uncorrected ecc")
        || d.contains("multi-bit ecc")
        || d.contains("multibit ecc")
        || d.contains("uncorrectable memory")
        || d.contains("memory parity")
        || (is_mem_sensor
            && (d.contains("uncorrectable")
                || d.contains("uncorrected")
                || d.contains("parity")
                || d.contains("scrub fail")))
    {
        return Some((
            IpmiSelFaultKind::MemoryEccUncorrectable,
            DiagnosticSeverity::Critical,
        ));
    }

    if d.contains("correctable ecc")
        || d.contains("corrected ecc")
        || d.contains("single-bit ecc")
        || d.contains("ecc logging limit")
        || (is_mem_sensor
            && (d.contains("correctable")
                || d.contains("corrected")
                || d.contains("logging limit")))
    {
        return Some((
            IpmiSelFaultKind::MemoryEccCorrectable,
            DiagnosticSeverity::Warning,
        ));
    }

    // 2. CPU IERR / MCERR / CATERR / Machine Check
    let is_cpu_sensor = s.contains("processor") || s.contains("cpu") || has_word_token(&s, "proc");
    if has_word_token(&d, "ierr")
        || has_word_token(&d, "mcerr")
        || has_word_token(&d, "caterr")
        || d.contains("machine check")
        || d.contains("catastrophic error")
        || (is_cpu_sensor
            && (d.contains("internal error")
                || d.contains("bus error")
                || d.contains("configuration error")
                || d.contains("fault")))
    {
        return Some((
            IpmiSelFaultKind::CpuIerrOrMcerr,
            DiagnosticSeverity::Critical,
        ));
    }

    // 3. CPU Thermal Trip / PROCHOT / Throttling
    if d.contains("thermal trip")
        || d.contains("thermtrip")
        || d.contains("prochot")
        || d.contains("memhot")
        || d.contains("vrhot")
        || (is_cpu_sensor
            && (d.contains("throttl") || d.contains("overtemp") || d.contains("over temperature")))
    {
        let sev = if d.contains("thermal trip")
            || d.contains("thermtrip")
            || d.contains("overtemp")
            || d.contains("over temperature")
            || d.contains("critical")
            || d.contains("non-recoverable")
        {
            DiagnosticSeverity::Critical
        } else {
            DiagnosticSeverity::Warning
        };
        return Some((IpmiSelFaultKind::CpuThermalOrProchot, sev));
    }

    // 4. Watchdog2 Reset / Timer Expiration
    let is_wdt = s.contains("watchdog") || d.contains("watchdog") || has_word_token(&s, "asr");
    if is_wdt
        && (d.contains("timer expired")
            || d.contains("hard reset")
            || d.contains("power down")
            || d.contains("power cycle")
            || d.contains("timeout")
            || d.contains("interrupt")
            || d.contains("reset"))
    {
        let sev = if d.contains("interrupt")
            && !d.contains("reset")
            && !d.contains("expired")
            && !d.contains("power")
        {
            DiagnosticSeverity::Warning
        } else {
            DiagnosticSeverity::Critical
        };
        return Some((IpmiSelFaultKind::Watchdog2Reset, sev));
    }

    // 5. Power Supply Failure / AC Lost / Redundancy Lost / Power Unit Failure
    let is_psu_sensor = s.contains("power supply")
        || s.contains("power unit")
        || s.contains("psu")
        || s.contains("power_red")
        || s.contains("ps_redundancy")
        || s.contains("pwr")
        || has_word_token(&s, "ps1")
        || has_word_token(&s, "ps2")
        || has_word_token(&s, "ps3")
        || has_word_token(&s, "ps4")
        || s.starts_with("ps ")
        || s.starts_with("ps_")
        || s.contains("vrm");
    if is_psu_sensor
        || d.contains("power supply")
        || d.contains("ac lost")
        || d.contains("input lost")
        || d.contains("redundancy lost")
        || d.contains("redundancy degraded")
    {
        let is_psu_critical = d.contains("ac lost")
            || d.contains("input lost")
            || d.contains("input out-of-range")
            || d.contains("out-of-range")
            || d.contains("failure detected")
            || d.contains("power supply failure")
            || d.contains("power unit failure")
            || d.contains("soft power control failure")
            || d.contains("insufficient resources")
            || d.contains("vrm fault")
            || d.contains("vrm fail")
            || d.contains("non-recoverable")
            || (d.contains("critical") && !d.contains("non-critical"))
            || (is_psu_sensor && (d.contains("failure") || d.contains("fault")));
        let is_psu_warning = d.contains("redundancy lost")
            || d.contains("redundancy degraded")
            || d.contains("non-redundant")
            || d.contains("predictive failure")
            || d.contains("non-critical")
            || d.contains("configuration error");

        if is_psu_critical {
            return Some((
                IpmiSelFaultKind::PowerSupplyFailureOrRedundancy,
                DiagnosticSeverity::Critical,
            ));
        }
        if is_psu_warning {
            return Some((
                IpmiSelFaultKind::PowerSupplyFailureOrRedundancy,
                DiagnosticSeverity::Warning,
            ));
        }
    }

    // 6. BIOS POST / System Firmware Error
    let is_fw_error_sensor = s.contains("firmware error")
        || s.contains("bios error")
        || s.contains("post error")
        || (s.contains("system firmware") && s.contains("error"));
    let is_fw_sensor = s.contains("firmware") || s.contains("bios") || has_word_token(&s, "post");
    if is_fw_error_sensor
        || d.contains("post error")
        || d.contains("firmware error")
        || d.contains("bios corruption")
        || d.contains("unrecoverable post")
        || d.contains("no usable memory")
        || (is_fw_sensor
            && (d.contains("error")
                || d.contains("fail")
                || d.contains("corrupt")
                || d.contains("hang")
                || d.contains("unrecoverable")))
    {
        let sev = if d.contains("warning") && !d.contains("unrecoverable") && !d.contains("fatal") {
            DiagnosticSeverity::Warning
        } else {
            DiagnosticSeverity::Critical
        };
        return Some((IpmiSelFaultKind::BiosPostError, sev));
    }

    // 7. PCIe / Bus Error
    let is_pcie_sensor = s.contains("pcie")
        || s.contains("pci")
        || s.contains("critical interrupt")
        || s.contains("iio")
        || s.contains("ioh");
    if d.contains("bus fatal")
        || d.contains("pci perr")
        || d.contains("pci serr")
        || d.contains("pcie fatal")
        || d.contains("pcie uncorrectable")
        || d.contains("bus uncorrectable")
        || d.contains("io channel check")
        || (is_pcie_sensor
            && (d.contains("fatal")
                || d.contains("uncorrectable")
                || d.contains("correctable")
                || d.contains("link down")
                || d.contains("perr")
                || d.contains("serr")))
    {
        let sev = if d.contains("correctable") && !d.contains("uncorrectable") {
            DiagnosticSeverity::Warning
        } else {
            DiagnosticSeverity::Critical
        };
        return Some((IpmiSelFaultKind::PcieError, sev));
    }

    // 8. Fan or Temperature Threshold Crossing / Fan Failure
    let is_fan_or_temp_sensor = s.contains("fan")
        || s.contains("temp")
        || s.contains("thermal")
        || s.contains("inlet")
        || s.contains("exhaust")
        || s.contains("ambient")
        || s.contains("cooling")
        || s.contains("tach");
    let has_critical_threshold = d.contains("upper non-recoverable")
        || d.contains("lower non-recoverable")
        || d.contains("upper critical")
        || d.contains("lower critical");
    let has_non_critical_threshold =
        d.contains("upper non-critical") || d.contains("lower non-critical");

    if is_fan_or_temp_sensor
        || d.contains("overtemp")
        || d.contains("over temperature")
        || d.contains("fan fail")
    {
        if has_critical_threshold
            || d.contains("overtemp")
            || d.contains("over temperature")
            || d.contains("failure")
            || d.contains("failed")
            || d.contains("non-recoverable")
        {
            return Some((
                IpmiSelFaultKind::FanOrTemperatureThreshold,
                DiagnosticSeverity::Critical,
            ));
        }
        if has_non_critical_threshold
            || d.contains("redundancy lost")
            || d.contains("redundancy degraded")
            || d.contains("warning")
        {
            return Some((
                IpmiSelFaultKind::FanOrTemperatureThreshold,
                DiagnosticSeverity::Warning,
            ));
        }
    }

    // 9. Other critical hardware/system faults (NMI, OS critical stop, non-PSU voltage critical, etc.)
    if has_critical_threshold
        || d.contains("nmi")
        || d.contains("os critical stop")
        || d.contains("kernel panic")
        || d.contains("hardware failure")
        || d.contains("unrecoverable")
        || d.contains("non-recoverable")
        || (d.contains("fatal") && !d.contains("non-fatal"))
        || d.contains("drive fault")
    {
        return Some((
            IpmiSelFaultKind::OtherCritical,
            DiagnosticSeverity::Critical,
        ));
    }

    if has_non_critical_threshold || d.contains("predictive failure") {
        return Some((IpmiSelFaultKind::OtherCritical, DiagnosticSeverity::Warning));
    }

    None
}

fn is_benign_sel_event(sensor_lower: &str, desc_lower: &str) -> bool {
    if desc_lower.contains("transition to ok")
        || desc_lower.contains("presence detected")
        || desc_lower.contains("device present")
        || desc_lower.contains("fully redundant")
        || desc_lower.contains("oem system boot")
        || desc_lower.contains("system boot initiated")
        || desc_lower.contains("boot completed")
        || desc_lower.contains("s0/g0")
        || desc_lower.contains("soft-off")
        || desc_lower.contains("soft off")
        || desc_lower.contains("power button pressed")
        || desc_lower.contains("log area reset")
        || desc_lower.contains("sel cleared")
        || desc_lower.contains("timestamp clock synch")
        || desc_lower.contains("drive present")
    {
        return true;
    }

    if sensor_lower.contains("system acpi power state")
        || sensor_lower.contains("os boot")
        || sensor_lower.contains("button")
        || sensor_lower.contains("event logging disabled")
    {
        return true;
    }

    // Benign System Firmware Progress entries (only keep if explicitly describing an error/failure).
    if sensor_lower.contains("firmware progress")
        && !desc_lower.contains("error")
        && !desc_lower.contains("fail")
        && !desc_lower.contains("unrecoverable")
        && !desc_lower.contains("corrupt")
    {
        return true;
    }

    false
}

fn has_word_token(haystack: &str, word: &str) -> bool {
    haystack
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok == word)
}

fn extract_dimm_locator_slug(desc: &str) -> Option<String> {
    for raw_tok in desc.split(|c: char| {
        c.is_ascii_whitespace() || matches!(c, '(' | ')' | '@' | ',' | ';' | '[' | ']' | '|')
    }) {
        let tok = raw_tok.trim();
        let lower = tok.to_ascii_lowercase();
        if lower.starts_with("dimm") && lower.len() > 4 {
            let slug = normalize_dedup_slug(tok);
            if !slug.is_empty() {
                return Some(slug);
            }
        }
    }
    None
}

fn normalize_dedup_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_comprehensive_ipmitool_sel_elist_and_skips_benign_and_deasserted() {
        let sample = "\
   1 | 12/14/2026 | 22:11:03 | Memory #0x51 | Uncorrectable ECC (@DIMM_A1) | Asserted
   2 | 12/14/2026 | 22:11:05 | Memory #0x51 | Correctable ECC (@DIMM_A2) | Asserted
   3 | 12/14/2026 | 22:12:00 | Memory #0x51 | Uncorrectable ECC (@DIMM_A1) | Deasserted
   4 | 12/14/2026 | 22:15:10 | Processor CPU1_Status | IERR | Asserted
   5 | 12/14/2026 | 22:15:11 | Processor CPU2_Temp | Thermal Trip | Asserted
   6 | 12/14/2026 | 22:15:12 | Processor CPU1_Status | PROCHOT | Asserted
   7 | 12/14/2026 | 22:16:00 | Power Supply PS1 Status | Power Supply AC lost | Asserted
   8 | 12/14/2026 | 22:16:01 | Power Supply PS1 Status | Power Supply AC lost | Deasserted
   9 | 12/14/2026 | 22:16:02 | Power Supply PS_Redundancy | Redundancy Lost | Asserted
   a | 12/14/2026 | 22:16:03 | Power Supply PS1 Status | Presence detected | Asserted
   b | 12/14/2026 | 22:17:00 | Fan FAN3 | Lower Critical going low | Asserted
   c | 12/14/2026 | 22:17:05 | Temperature Inlet_Temp | Upper Non-recoverable going high | Asserted
   d | 12/14/2026 | 22:18:00 | Watchdog2 #0xca | Hard reset | Asserted
   e | 12/14/2026 | 22:18:05 | Watchdog2 #0xca | Timer expired | Asserted
   f | 12/14/2026 | 22:19:00 | System Firmware Error #0x0f | Unrecoverable POST error | Asserted
  10 | 12/14/2026 | 22:19:30 | Critical Interrupt #0x13 | Bus Fatal Error | Asserted
  11 | 12/14/2026 | 22:20:00 | System Event #0x83 | OEM System boot event | Asserted
  12 | 12/14/2026 | 22:20:10 | System ACPI Power State | S0/G0: working | Asserted
  13 | 12/14/2026 | 22:20:20 | System Firmware Progress #0x0f | Starting operating system | Asserted
  14 | 12/14/2026 | 22:20:30 | Event Logging Disabled #0x10 | Log area reset/cleared | Asserted
";
        let parsed = parse_ipmitool_sel_elist(sample);
        assert_eq!(parsed.len(), 13);

        assert_eq!(parsed[0].record_id, "1");
        assert_eq!(parsed[0].timestamp.as_deref(), Some("2026-12-14T22:11:03Z"));
        assert_eq!(
            parsed[0].fault_kind,
            IpmiSelFaultKind::MemoryEccUncorrectable
        );
        assert_eq!(parsed[0].severity, DiagnosticSeverity::Critical);
        assert_eq!(
            parsed[0].dedup_key,
            "bmc_sel:memory_ecc_uncorrectable:memory_0x51:dimm_a1"
        );

        assert_eq!(parsed[1].record_id, "2");
        assert_eq!(parsed[1].fault_kind, IpmiSelFaultKind::MemoryEccCorrectable);
        assert_eq!(parsed[1].severity, DiagnosticSeverity::Warning);
        assert_eq!(
            parsed[1].dedup_key,
            "bmc_sel:memory_ecc_correctable:memory_0x51:dimm_a2"
        );

        assert_eq!(parsed[2].record_id, "4");
        assert_eq!(parsed[2].fault_kind, IpmiSelFaultKind::CpuIerrOrMcerr);
        assert_eq!(parsed[2].severity, DiagnosticSeverity::Critical);

        assert_eq!(parsed[3].record_id, "5");
        assert_eq!(parsed[3].fault_kind, IpmiSelFaultKind::CpuThermalOrProchot);
        assert_eq!(parsed[3].severity, DiagnosticSeverity::Critical);

        assert_eq!(parsed[4].record_id, "6");
        assert_eq!(parsed[4].fault_kind, IpmiSelFaultKind::CpuThermalOrProchot);
        assert_eq!(parsed[4].severity, DiagnosticSeverity::Warning);

        assert_eq!(parsed[5].record_id, "7");
        assert_eq!(
            parsed[5].fault_kind,
            IpmiSelFaultKind::PowerSupplyFailureOrRedundancy
        );
        assert_eq!(parsed[5].severity, DiagnosticSeverity::Critical);

        assert_eq!(parsed[6].record_id, "9");
        assert_eq!(
            parsed[6].fault_kind,
            IpmiSelFaultKind::PowerSupplyFailureOrRedundancy
        );
        assert_eq!(parsed[6].severity, DiagnosticSeverity::Warning);

        assert_eq!(parsed[7].record_id, "b");
        assert_eq!(
            parsed[7].fault_kind,
            IpmiSelFaultKind::FanOrTemperatureThreshold
        );
        assert_eq!(parsed[7].severity, DiagnosticSeverity::Critical);

        assert_eq!(parsed[8].record_id, "c");
        assert_eq!(
            parsed[8].fault_kind,
            IpmiSelFaultKind::FanOrTemperatureThreshold
        );
        assert_eq!(parsed[8].severity, DiagnosticSeverity::Critical);

        assert_eq!(parsed[9].record_id, "d");
        assert_eq!(parsed[9].fault_kind, IpmiSelFaultKind::Watchdog2Reset);
        assert_eq!(parsed[9].severity, DiagnosticSeverity::Critical);

        assert_eq!(parsed[10].record_id, "e");
        assert_eq!(parsed[10].fault_kind, IpmiSelFaultKind::Watchdog2Reset);
        assert_eq!(parsed[10].severity, DiagnosticSeverity::Critical);

        assert_eq!(parsed[11].record_id, "f");
        assert_eq!(parsed[11].fault_kind, IpmiSelFaultKind::BiosPostError);
        assert_eq!(parsed[11].severity, DiagnosticSeverity::Critical);

        assert_eq!(parsed[12].record_id, "10");
        assert_eq!(parsed[12].fault_kind, IpmiSelFaultKind::PcieError);
        assert_eq!(parsed[12].severity, DiagnosticSeverity::Critical);
    }

    #[test]
    fn parses_pcie_and_pre_init_entries() {
        let sample = "\
  1 |  Pre-Init  |0000001234| System Firmware Error #0x0f | Memory initialization | Asserted
  2 |  Pre-Init  |0000001240| Critical Interrupt PCIe_Err | PCI PERR | Asserted
  3 | 2026-12-15 | 04:05:06 UTC | Processor #0x01 | MCERR | Asserted
";
        let parsed = parse_ipmitool_sel_elist(sample);
        assert_eq!(parsed.len(), 3);

        assert_eq!(parsed[0].record_id, "1");
        assert_eq!(parsed[0].timestamp, None);
        assert_eq!(parsed[0].fault_kind, IpmiSelFaultKind::BiosPostError);
        assert_eq!(parsed[0].severity, DiagnosticSeverity::Critical);

        assert_eq!(parsed[1].record_id, "2");
        assert_eq!(parsed[1].timestamp, None);
        assert_eq!(parsed[1].fault_kind, IpmiSelFaultKind::PcieError);
        assert_eq!(parsed[1].severity, DiagnosticSeverity::Critical);

        assert_eq!(parsed[2].record_id, "3");
        assert_eq!(parsed[2].timestamp.as_deref(), Some("2026-12-15T04:05:06Z"));
        assert_eq!(parsed[2].fault_kind, IpmiSelFaultKind::CpuIerrOrMcerr);
    }

    #[test]
    fn supports_five_column_sel_list_and_ignores_noise_lines() {
        let sample = "\
SEL has no entries
Unable to establish IPMI v2 / RMCP+ session
  1a | 01/05/2026 | 08:30:00 | Critical Interrupt #0x13 | Front Panel NMI / Diagnostic Interrupt
  1b | 01/05/2026 | 08:31:00 | Temperature CPU1_Temp | Upper Non-critical going high | Asserted
  1c | 01/05/2026 | 08:32:00 | Memory #0x0c | Correctable ECC | Deasserted
";
        let parsed = parse_ipmitool_sel_elist(sample);
        assert_eq!(parsed.len(), 2);

        assert_eq!(parsed[0].record_id, "1a");
        assert_eq!(parsed[0].timestamp.as_deref(), Some("2026-01-05T08:30:00Z"));
        assert_eq!(parsed[0].fault_kind, IpmiSelFaultKind::OtherCritical);
        assert_eq!(parsed[0].severity, DiagnosticSeverity::Critical);

        assert_eq!(parsed[1].record_id, "1b");
        assert_eq!(
            parsed[1].fault_kind,
            IpmiSelFaultKind::FanOrTemperatureThreshold
        );
        assert_eq!(parsed[1].severity, DiagnosticSeverity::Warning);
    }

    #[test]
    fn parses_pcie_bus_fatal_correctly_when_present_in_elist() {
        let sample =
            " 10 | 12/14/2026 | 22:19:30 | Critical Interrupt #0x13 | Bus Fatal Error | Asserted\n";
        let parsed = parse_ipmitool_sel_elist(sample);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].fault_kind, IpmiSelFaultKind::PcieError);
        assert_eq!(parsed[0].severity, DiagnosticSeverity::Critical);
    }

    #[test]
    fn sanitizes_control_chars_and_handles_empty_input() {
        assert!(parse_ipmitool_sel_elist("").is_empty());
        let dirty = " 1 | 12/15/2026 | 01:02:03 | Memory\x07 #0x0c | Uncorrectable\x1b[31m ECC | Asserted\n";
        let parsed = parse_ipmitool_sel_elist(dirty);
        assert_eq!(parsed.len(), 1);
        assert!(!parsed[0].sensor.contains('\x07'));
        assert!(!parsed[0].description.contains('\x1b'));
    }

    #[test]
    fn five_column_fallback_filters_parenthesized_and_mixed_case_deasserted() {
        let sample = "\
  1 | 12/22/2026 | 17:40:51 | Temperature CPU1_Temp | Upper Critical going high (deasserted)
  2 | 12/22/2026 | 17:40:52 | Temperature CPU1_Temp | Upper Critical going high (Deasserted)  
  3 | 12/22/2026 | 17:40:53 | Power Supply PS1 | Power Supply AC lost Deasserted
  4 | 12/22/2026 | 17:40:54 | Temperature CPU3_Temp | Upper Critical going high [deasserted]
  5 | 12/22/2026 | 17:40:55 | Temperature CPU3_Temp | Upper Critical going high [Deasserted]  
  6 | 12/22/2026 | 17:40:56 | Temperature CPU1_Temp | Upper Critical going high (Asserted)
  7 | 12/22/2026 | 17:40:57 | Temperature CPU1_Temp | Upper Critical going high
";
        let parsed = parse_ipmitool_sel_elist(sample);
        assert_eq!(
            parsed.len(),
            2,
            "expected only asserted entries: {parsed:?}"
        );
        assert_eq!(parsed[0].record_id, "6");
        assert!(parsed[0].assertion);
        assert_eq!(parsed[1].record_id, "7");
        assert!(parsed[1].assertion);
    }
}
