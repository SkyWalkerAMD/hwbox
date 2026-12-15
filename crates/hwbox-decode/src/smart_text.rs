//! Persistent NVMe (`nvme smart-log`, `smartctl -a /dev/nvmeX`) and SATA/SAS (`smartctl`)
//! storage SMART text and optional JSON parser.
//!
//! Designed for full EL7 (`smartmontools 6.2/6.5`, which lacks `-j` JSON output) compatibility
//! while also supporting optional JSON input when provided.

use hwbox_proto::api::sanitize_control_chars;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Persistent NVMe SMART / Health counters that survive host OS reinstalls.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvmeSmartSummary {
    pub device: String,
    pub critical_warning: u8,
    pub temperature_c: Option<i32>,
    pub available_spare_pct: Option<u8>,
    pub percentage_used: Option<u8>,
    pub media_errors: u64,
    pub num_err_log_entries: u64,
    pub unsafe_shutdowns: u64,
    pub warning_temp_time_min: u64,
    pub critical_temp_time_min: u64,
    pub thermal_mgmt_t1_count: u64,
    pub thermal_mgmt_t2_count: u64,
}

/// Persistent SATA/SAS SMART health counters and failed self-test records.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SataSmartSummary {
    pub device: String,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub health_passed: Option<bool>,
    pub reallocated_sectors: u64,
    pub pending_sectors: u64,
    pub offline_uncorrectable: u64,
    pub udma_crc_errors: u64,
    pub temperature_c: Option<i32>,
    pub failed_self_tests: Vec<String>,
    pub sas_grown_defects: u64,
    pub sas_uncorrected_read: u64,
    pub sas_uncorrected_write: u64,
}

/// Parse `nvme smart-log /dev/nvmeXnY`, `smartctl -a /dev/nvmeX` NVMe health sections,
/// or optional JSON output from `nvme smart-log -o json` / `smartctl -j`.
///
/// Returns `None` if no recognized NVMe SMART fields are present.
pub fn parse_nvme_smart_log_text(device: &str, text: &str) -> Option<NvmeSmartSummary> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed.starts_with('{') {
        if let Some(parsed) = parse_nvme_smart_json(device, trimmed) {
            return Some(parsed);
        }
    }

    let mut summary = NvmeSmartSummary {
        device: sanitize_control_chars(device.trim()),
        ..NvmeSmartSummary::default()
    };
    let mut matched_fields = 0usize;

    for raw_line in trimmed.lines() {
        let line = raw_line.trim();
        let Some((key_raw, val_raw)) = line.split_once(':') else {
            continue;
        };
        let key = normalize_label(key_raw);
        let val = val_raw.trim();
        if val.is_empty() {
            continue;
        }

        match key.as_str() {
            "critical warning" => {
                if let Some(v) = parse_u64_flexible(val) {
                    summary.critical_warning = v.min(u64::from(u8::MAX)) as u8;
                    matched_fields += 1;
                }
            }
            "temperature" => {
                if let Some(c) = parse_nvme_temperature_c(val) {
                    summary.temperature_c = Some(c);
                    matched_fields += 1;
                }
            }
            "available spare" | "avail spare" => {
                if let Some(v) = parse_u64_flexible(val) {
                    summary.available_spare_pct = Some(v.min(100) as u8);
                    matched_fields += 1;
                }
            }
            "percentage used" | "percent used" => {
                if let Some(v) = parse_u64_flexible(val) {
                    summary.percentage_used = Some(v.min(u64::from(u8::MAX)) as u8);
                    matched_fields += 1;
                }
            }
            "media errors" | "media and data integrity errors" => {
                if let Some(v) = parse_u64_flexible(val) {
                    summary.media_errors = v;
                    matched_fields += 1;
                }
            }
            "num err log entries" | "error information log entries" => {
                if let Some(v) = parse_u64_flexible(val) {
                    summary.num_err_log_entries = v;
                    matched_fields += 1;
                }
            }
            "unsafe shutdowns" => {
                if let Some(v) = parse_u64_flexible(val) {
                    summary.unsafe_shutdowns = v;
                    matched_fields += 1;
                }
            }
            "warning temperature time"
            | "warning comp temperature time"
            | "warning comp temp time"
            | "warning composite temperature time" => {
                if let Some(v) = parse_u64_flexible(val) {
                    summary.warning_temp_time_min = v;
                    matched_fields += 1;
                }
            }
            "critical temperature time"
            | "critical comp temperature time"
            | "critical comp temp time"
            | "critical composite temperature time" => {
                if let Some(v) = parse_u64_flexible(val) {
                    summary.critical_temp_time_min = v;
                    matched_fields += 1;
                }
            }
            "thermal management t1 trans count"
            | "thermal management t1 transition count"
            | "thermal temp 1 transition count"
            | "thermal management temp 1 transition count" => {
                if let Some(v) = parse_u64_flexible(val) {
                    summary.thermal_mgmt_t1_count = v;
                    matched_fields += 1;
                }
            }
            "thermal management t2 trans count"
            | "thermal management t2 transition count"
            | "thermal temp 2 transition count"
            | "thermal management temp 2 transition count" => {
                if let Some(v) = parse_u64_flexible(val) {
                    summary.thermal_mgmt_t2_count = v;
                    matched_fields += 1;
                }
            }
            _ => {}
        }
    }

    if matched_fields > 0 {
        Some(summary)
    } else {
        None
    }
}

fn parse_nvme_smart_json(device: &str, text: &str) -> Option<NvmeSmartSummary> {
    let root: Value = serde_json::from_str(text).ok()?;
    let (obj, temp_is_kelvin_default) =
        if let Some(smartctl_nvme) = root.get("nvme_smart_health_information_log") {
            (smartctl_nvme, false)
        } else if root.get("critical_warning").is_some()
            || root.get("media_errors").is_some()
            || root.get("avail_spare").is_some()
        {
            (&root, true)
        } else {
            return None;
        };

    let mut summary = NvmeSmartSummary {
        device: sanitize_control_chars(device.trim()),
        ..NvmeSmartSummary::default()
    };
    let mut matched = 0usize;

    if let Some(v) = json_u64(obj, &["critical_warning"]) {
        summary.critical_warning = v.min(u64::from(u8::MAX)) as u8;
        matched += 1;
    }
    if let Some(t) = obj.get("temperature").and_then(Value::as_i64) {
        let c = if temp_is_kelvin_default && t > 200 {
            (t - 273) as i32
        } else {
            t as i32
        };
        summary.temperature_c = Some(c);
        matched += 1;
    }
    if let Some(v) = json_u64(obj, &["available_spare", "avail_spare"]) {
        summary.available_spare_pct = Some(v.min(100) as u8);
        matched += 1;
    }
    if let Some(v) = json_u64(obj, &["percentage_used", "percent_used"]) {
        summary.percentage_used = Some(v.min(u64::from(u8::MAX)) as u8);
        matched += 1;
    }
    if let Some(v) = json_u64(obj, &["media_errors"]) {
        summary.media_errors = v;
        matched += 1;
    }
    if let Some(v) = json_u64(obj, &["num_err_log_entries"]) {
        summary.num_err_log_entries = v;
        matched += 1;
    }
    if let Some(v) = json_u64(obj, &["unsafe_shutdowns"]) {
        summary.unsafe_shutdowns = v;
        matched += 1;
    }
    if let Some(v) = json_u64(obj, &["warning_temp_time"]) {
        summary.warning_temp_time_min = v;
        matched += 1;
    }
    if let Some(v) = json_u64(obj, &["critical_comp_time", "critical_temp_time"]) {
        summary.critical_temp_time_min = v;
        matched += 1;
    }
    if let Some(v) = json_u64(
        obj,
        &[
            "thm_temp1_trans_count",
            "thermal_management_t1_transition_count",
        ],
    ) {
        summary.thermal_mgmt_t1_count = v;
        matched += 1;
    }
    if let Some(v) = json_u64(
        obj,
        &[
            "thm_temp2_trans_count",
            "thermal_management_t2_transition_count",
        ],
    ) {
        summary.thermal_mgmt_t2_count = v;
        matched += 1;
    }

    if matched > 0 {
        Some(summary)
    } else {
        None
    }
}

/// Parse `smartctl` standard text output (SATA SMART attributes, SAS error counter logs,
/// grown defect list, and self-test log failures) or optional `smartctl -j` JSON output.
///
/// Returns `None` if no recognized SATA/SAS SMART metadata or counters are present.
pub fn parse_smartctl_text(device: &str, text: &str) -> Option<SataSmartSummary> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed.starts_with('{') {
        if let Some(parsed) = parse_smartctl_json(device, trimmed) {
            return Some(parsed);
        }
    }

    let mut summary = SataSmartSummary {
        device: sanitize_control_chars(device.trim()),
        ..SataSmartSummary::default()
    };
    let mut matched = 0usize;
    let mut sas_vendor: Option<String> = None;
    let mut sas_product: Option<String> = None;
    let mut in_sas_error_log = false;
    let mut temp_from_194 = false;

    for raw_line in trimmed.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();

        // Detect SAS Error counter log section boundary
        if lower.starts_with("error counter log:") {
            in_sas_error_log = true;
            continue;
        }
        if in_sas_error_log
            && (lower.starts_with("non-medium error")
                || lower.starts_with("smart ")
                || lower.starts_with("==="))
        {
            in_sas_error_log = false;
        }

        // SAS Error counter log rows (`read:` / `write:`)
        if in_sas_error_log {
            if let Some(rest) = strip_prefix_ignore_ascii_case(line, "read:") {
                if let Some(uncorr) = parse_sas_uncorrected_column(rest) {
                    summary.sas_uncorrected_read = uncorr;
                    matched += 1;
                    continue;
                }
            }
            if let Some(rest) = strip_prefix_ignore_ascii_case(line, "write:") {
                if let Some(uncorr) = parse_sas_uncorrected_column(rest) {
                    summary.sas_uncorrected_write = uncorr;
                    matched += 1;
                    continue;
                }
            }
        }

        // SMART Self-test log failure entries (`# 1 ...`)
        if line.starts_with('#') {
            if let Some(failure_desc) = parse_failed_selftest_line(line) {
                summary.failed_self_tests.push(failure_desc);
                matched += 1;
            }
            continue;
        }

        // SATA SMART attribute rows (`  5 Reallocated_Sector_Ct 0x0033 100 100 010 ... RAW`)
        if let Some((attr_id, raw_val)) = parse_sata_attribute_row(line) {
            match attr_id {
                5 => {
                    summary.reallocated_sectors = raw_val;
                    matched += 1;
                }
                197 => {
                    summary.pending_sectors = raw_val;
                    matched += 1;
                }
                198 => {
                    summary.offline_uncorrectable = raw_val;
                    matched += 1;
                }
                199 => {
                    summary.udma_crc_errors = raw_val;
                    matched += 1;
                }
                194 => {
                    if let Some(c) = clamp_sane_temp_c(raw_val) {
                        summary.temperature_c = Some(c);
                        temp_from_194 = true;
                        matched += 1;
                    }
                }
                190 => {
                    if !temp_from_194 {
                        if let Some(c) = clamp_sane_temp_c(raw_val) {
                            summary.temperature_c = Some(c);
                            matched += 1;
                        }
                    }
                }
                _ => {
                    // Other valid SMART table rows still confirm this is genuine smartctl output.
                    matched += 1;
                }
            }
            continue;
        }

        // Key: Value metadata / health / SAS counter lines
        let Some((key_raw, val_raw)) = line.split_once(':') else {
            continue;
        };
        let key = normalize_label(key_raw);
        let val = val_raw.trim();
        if val.is_empty() {
            continue;
        }

        match key.as_str() {
            "device model" | "model number" => {
                summary.model = Some(sanitize_control_chars(val));
                matched += 1;
            }
            "vendor" => {
                sas_vendor = Some(sanitize_control_chars(val));
            }
            "product" => {
                sas_product = Some(sanitize_control_chars(val));
                matched += 1;
            }
            "serial number" => {
                summary.serial = Some(sanitize_control_chars(val));
                matched += 1;
            }
            "smart overall health self assessment test result" => {
                let v_lower = val.to_ascii_lowercase();
                if v_lower.starts_with("passed") || v_lower == "ok" {
                    summary.health_passed = Some(true);
                    matched += 1;
                } else if v_lower.starts_with("failed") {
                    summary.health_passed = Some(false);
                    matched += 1;
                }
            }
            "smart health status" => {
                let v_lower = val.to_ascii_lowercase();
                if v_lower == "ok" || v_lower == "passed" {
                    summary.health_passed = Some(true);
                } else {
                    summary.health_passed = Some(false);
                }
                matched += 1;
            }
            "elements in grown defect list" => {
                if let Some(v) = parse_u64_flexible(val) {
                    summary.sas_grown_defects = v;
                    matched += 1;
                }
            }
            "current drive temperature" | "temperature"
                if summary.temperature_c.is_none() || key == "current drive temperature" =>
            {
                if let Some(c) = parse_nvme_temperature_c(val) {
                    if (-40..=150).contains(&c) {
                        summary.temperature_c = Some(c);
                        matched += 1;
                    }
                }
            }
            _ => {}
        }
    }

    if summary.model.is_none() {
        summary.model = match (sas_vendor, sas_product) {
            (Some(v), Some(p)) if !v.is_empty() && !p.is_empty() => Some(format!("{v} {p}")),
            (_, Some(p)) if !p.is_empty() => Some(p),
            _ => None,
        };
    }

    if matched > 0 {
        Some(summary)
    } else {
        None
    }
}

fn parse_smartctl_json(device: &str, text: &str) -> Option<SataSmartSummary> {
    let root: Value = serde_json::from_str(text).ok()?;
    let mut summary = SataSmartSummary {
        device: sanitize_control_chars(device.trim()),
        ..SataSmartSummary::default()
    };
    let mut matched = 0usize;

    if let Some(m) = root
        .get("model_name")
        .or_else(|| root.get("scsi_model_name"))
        .and_then(Value::as_str)
    {
        summary.model = Some(sanitize_control_chars(m.trim()));
        matched += 1;
    }
    if let Some(s) = root.get("serial_number").and_then(Value::as_str) {
        summary.serial = Some(sanitize_control_chars(s.trim()));
        matched += 1;
    }
    if let Some(passed) = root
        .get("smart_status")
        .and_then(|s| s.get("passed"))
        .and_then(Value::as_bool)
    {
        summary.health_passed = Some(passed);
        matched += 1;
    }
    if let Some(t) = root
        .get("temperature")
        .and_then(|t| t.get("current"))
        .and_then(Value::as_i64)
    {
        if (-40..=150).contains(&t) {
            summary.temperature_c = Some(t as i32);
            matched += 1;
        }
    }

    if let Some(table) = root
        .get("ata_smart_attributes")
        .and_then(|a| a.get("table"))
        .and_then(Value::as_array)
    {
        for entry in table {
            let Some(id) = entry.get("id").and_then(Value::as_u64) else {
                continue;
            };
            let raw_val = entry
                .get("raw")
                .and_then(|r| {
                    r.get("string")
                        .and_then(Value::as_str)
                        .and_then(parse_u64_flexible)
                        .or_else(|| r.get("value").and_then(Value::as_u64))
                })
                .unwrap_or(0);
            match id {
                5 => {
                    summary.reallocated_sectors = raw_val;
                    matched += 1;
                }
                197 => {
                    summary.pending_sectors = raw_val;
                    matched += 1;
                }
                198 => {
                    summary.offline_uncorrectable = raw_val;
                    matched += 1;
                }
                199 => {
                    summary.udma_crc_errors = raw_val;
                    matched += 1;
                }
                194 | 190 => {
                    if summary.temperature_c.is_none() {
                        let candidate = if raw_val > 200 {
                            raw_val & 0xFF
                        } else {
                            raw_val
                        };
                        if let Some(c) = clamp_sane_temp_c(candidate) {
                            summary.temperature_c = Some(c);
                            matched += 1;
                        }
                    }
                }
                _ => {
                    matched += 1;
                }
            }
        }
    }

    if let Some(tests) = root
        .get("ata_smart_self_test_log")
        .and_then(|l| l.get("standard"))
        .and_then(|s| s.get("table"))
        .and_then(Value::as_array)
    {
        for t in tests {
            let status_obj = t.get("status");
            let passed = status_obj
                .and_then(|s| s.get("passed"))
                .and_then(Value::as_bool);
            let status_str = status_obj
                .and_then(|s| s.get("string"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let status_lower = status_str.to_ascii_lowercase();
            let is_failure = passed == Some(false)
                && !status_lower.contains("aborted")
                && !status_lower.contains("interrupted")
                || status_lower.contains("failure")
                || status_lower.contains("fatal");
            if is_failure {
                let test_type = t
                    .get("type")
                    .and_then(|x| x.get("string"))
                    .and_then(Value::as_str)
                    .unwrap_or("self-test");
                let lifetime = t
                    .get("lifetime_hours")
                    .and_then(Value::as_u64)
                    .map(|h| format!(" @{h}h"))
                    .unwrap_or_default();
                summary
                    .failed_self_tests
                    .push(sanitize_control_chars(&format!(
                        "{test_type}: {status_str}{lifetime}"
                    )));
                matched += 1;
            }
        }
    }

    if let Some(defects) = root.get("scsi_grown_defect_list").and_then(Value::as_u64) {
        summary.sas_grown_defects = defects;
        matched += 1;
    }
    if let Some(err_log) = root.get("scsi_error_counter_log") {
        if let Some(r) = err_log
            .get("read")
            .and_then(|x| x.get("total_uncorrected_errors"))
            .and_then(Value::as_u64)
        {
            summary.sas_uncorrected_read = r;
            matched += 1;
        }
        if let Some(w) = err_log
            .get("write")
            .and_then(|x| x.get("total_uncorrected_errors"))
            .and_then(Value::as_u64)
        {
            summary.sas_uncorrected_write = w;
            matched += 1;
        }
    }

    if matched > 0 {
        Some(summary)
    } else {
        None
    }
}

fn parse_sata_attribute_row(line: &str) -> Option<(u16, u64)> {
    let tokens: Vec<&str> = line.split_ascii_whitespace().collect();
    if tokens.len() < 10 {
        return None;
    }
    let id = tokens[0].parse::<u16>().ok()?;
    let flag = tokens[2];
    if !(flag.starts_with("0x") || flag.starts_with("0X")) {
        return None;
    }
    // Raw value starts at index 9; handle formats like "12", "38 (Min/Max 20/45)", "5/0", "1,234".
    let raw_token = tokens[9].split('/').next().unwrap_or(tokens[9]);
    let raw_val = parse_u64_flexible(raw_token)?;
    Some((id, raw_val))
}

fn parse_sas_uncorrected_column(rest: &str) -> Option<u64> {
    let cols: Vec<&str> = rest.split_ascii_whitespace().collect();
    // Standard SAS error counter row has 7 numeric columns:
    // fast, delayed, rereads, total_corrected, invocations, gb_processed, total_uncorrected
    if cols.len() < 7 {
        return None;
    }
    parse_u64_flexible(cols[cols.len() - 1])
}

fn parse_failed_selftest_line(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    if lower.contains("completed without error")
        || lower.contains("aborted by host")
        || lower.contains("interrupted")
        || lower.contains("in progress")
    {
        return None;
    }
    let is_failure = lower.contains("read failure")
        || lower.contains("electrical failure")
        || lower.contains("servo/seek failure")
        || lower.contains("handling damage")
        || lower.contains("fatal or unknown error")
        || lower.contains("failed in segment")
        || lower.contains("self-test failed")
        || (lower.contains("completed:") && lower.contains("failure"));
    if !is_failure {
        return None;
    }

    let collapsed = line
        .split_ascii_whitespace()
        .collect::<Vec<&str>>()
        .join(" ");
    Some(sanitize_control_chars(&collapsed))
}

fn normalize_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    out.trim_end().to_string()
}

fn parse_u64_flexible(raw: &str) -> Option<u64> {
    let first = raw.split_ascii_whitespace().next()?;
    let trimmed = first
        .trim_end_matches('%')
        .trim_end_matches(',')
        .trim_end_matches('.');
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex, 16).ok();
    }
    let cleaned: String = trimmed.chars().filter(|&c| c != ',' && c != '_').collect();
    if cleaned.is_empty() || !cleaned.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    cleaned.parse::<u64>().ok()
}

fn parse_nvme_temperature_c(raw: &str) -> Option<i32> {
    let mut parts = raw.split_ascii_whitespace();
    let num_tok = parts.next()?;
    let num_clean = num_tok
        .trim_end_matches("°C")
        .trim_end_matches('C')
        .trim_end_matches('c')
        .trim_end_matches('K')
        .trim_end_matches('k')
        .replace(',', "");
    let val = num_clean.parse::<i32>().ok()?;
    let unit = parts.next().unwrap_or_default().to_ascii_lowercase();
    let is_kelvin = unit == "k"
        || unit.starts_with("kelvin")
        || ((num_tok.ends_with('K') || num_tok.ends_with('k')) && !unit.starts_with('c'));
    let implicit_kelvin =
        val > 200 && !unit.starts_with('c') && !raw.contains("Celsius") && !raw.contains(" C");
    if is_kelvin || implicit_kelvin {
        Some(val - 273)
    } else {
        Some(val)
    }
}

fn clamp_sane_temp_c(raw: u64) -> Option<i32> {
    if raw <= 150 {
        Some(raw as i32)
    } else {
        None
    }
}

fn json_u64(obj: &Value, keys: &[&str]) -> Option<u64> {
    for &key in keys {
        if let Some(v) = obj.get(key).and_then(Value::as_u64) {
            return Some(v);
        }
    }
    None
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nvme_cli_smart_log_with_hex_and_commas() {
        let sample = "\
Smart Log for NVME device:nvme0n1 namespace-id:ffffffff
critical_warning                        : 0x04
temperature                             : 42 C (315 Kelvin)
available_spare                         : 95%
available_spare_threshold               : 10%
percentage_used                         : 7%
data_units_read                         : 12,345,678
unsafe_shutdowns                        : 1,024
media_errors                            : 1,234
num_err_log_entries                     : 2,500
Warning Temperature Time                : 15
Critical Composite Temperature Time     : 3
Thermal Management T1 Trans Count       : 8
Thermal Management T2 Trans Count       : 2
";
        let parsed = parse_nvme_smart_log_text("/dev/nvme0n1", sample).expect("parse nvme");
        assert_eq!(parsed.device, "/dev/nvme0n1");
        assert_eq!(parsed.critical_warning, 0x04);
        assert_eq!(parsed.temperature_c, Some(42));
        assert_eq!(parsed.available_spare_pct, Some(95));
        assert_eq!(parsed.percentage_used, Some(7));
        assert_eq!(parsed.unsafe_shutdowns, 1_024);
        assert_eq!(parsed.media_errors, 1_234);
        assert_eq!(parsed.num_err_log_entries, 2_500);
        assert_eq!(parsed.warning_temp_time_min, 15);
        assert_eq!(parsed.critical_temp_time_min, 3);
        assert_eq!(parsed.thermal_mgmt_t1_count, 8);
        assert_eq!(parsed.thermal_mgmt_t2_count, 2);
    }

    #[test]
    fn parses_smartctl_nvme_text_and_kelvin_variant() {
        let sample = "\
SMART/Health Information (NVMe Log 0x02)
Critical Warning:                   0x09
Temperature:                        318 Kelvin
Available Spare:                    88%
Percentage Used:                    12%
Unsafe Shutdowns:                   9
Media and Data Integrity Errors:    42
Error Information Log Entries:      64
Warning  Comp. Temperature Time:    5
Critical Comp. Temperature Time:    1
Thermal Temp. 1 Transition Count:   4
Thermal Temp. 2 Transition Count:   1
";
        let parsed = parse_nvme_smart_log_text("/dev/nvme1", sample).expect("parse smartctl nvme");
        assert_eq!(parsed.critical_warning, 0x09);
        assert_eq!(parsed.temperature_c, Some(45));
        assert_eq!(parsed.available_spare_pct, Some(88));
        assert_eq!(parsed.percentage_used, Some(12));
        assert_eq!(parsed.unsafe_shutdowns, 9);
        assert_eq!(parsed.media_errors, 42);
        assert_eq!(parsed.num_err_log_entries, 64);
        assert_eq!(parsed.warning_temp_time_min, 5);
        assert_eq!(parsed.critical_temp_time_min, 1);
        assert_eq!(parsed.thermal_mgmt_t1_count, 4);
        assert_eq!(parsed.thermal_mgmt_t2_count, 1);
    }

    #[test]
    fn parses_sata_smartctl_el7_text_and_failed_selftests() {
        let sample = "\
smartctl 6.5 2016-05-07 r4318 [x86_64-linux-3.10.0-1160.el7.x86_64] (local build)
=== START OF INFORMATION SECTION ===
Device Model:     Enterprise SATA SSD 960GB
Serial Number:    SN-TEST-0001
=== START OF READ SMART DATA SECTION ===
SMART overall-health self-assessment test result: FAILED!
ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE
  5 Reallocated_Sector_Ct   0x0033   090   090   010    Pre-fail  Always       -       18
190 Airflow_Temperature_Cel 0x0022   060   050   045    Old_age   Always       -       40 (Min/Max 22/50)
194 Temperature_Celsius     0x0022   038   045   000    Old_age   Always       -       38 (0 19 0 0 0)
197 Current_Pending_Sector  0x0012   099   099   000    Old_age   Always       -       4
198 Offline_Uncorrectable   0x0010   099   099   000    Old_age   Offline      -       2
199 UDMA_CRC_Error_Count    0x003e   200   200   000    Old_age   Always       -       7
SMART Self-test log structure revision number 1
Num  Test_Description    Status                  Remaining  LifeTime(hours)  LBA_of_first_error
# 1  Extended offline    Completed: read failure       90%      12345         98765432
# 2  Short offline       Completed: electrical failure 80%      12300         -
# 3  Short offline       Completed without error       00%      12000         -
# 4  Short offline       Completed: servo/seek failure 70%      11900         554433
# 5  Short offline       Aborted by host               50%      11800         -
";
        let parsed = parse_smartctl_text("/dev/sda", sample).expect("parse sata");
        assert_eq!(parsed.device, "/dev/sda");
        assert_eq!(parsed.model.as_deref(), Some("Enterprise SATA SSD 960GB"));
        assert_eq!(parsed.serial.as_deref(), Some("SN-TEST-0001"));
        assert_eq!(parsed.health_passed, Some(false));
        assert_eq!(parsed.reallocated_sectors, 18);
        assert_eq!(parsed.pending_sectors, 4);
        assert_eq!(parsed.offline_uncorrectable, 2);
        assert_eq!(parsed.udma_crc_errors, 7);
        assert_eq!(parsed.temperature_c, Some(38));
        assert_eq!(parsed.failed_self_tests.len(), 3);
        assert!(parsed.failed_self_tests[0].contains("read failure"));
        assert!(parsed.failed_self_tests[1].contains("electrical failure"));
        assert!(parsed.failed_self_tests[2].contains("servo/seek failure"));
    }

    #[test]
    fn parses_sas_smartctl_error_log_and_grown_defects() {
        let sample = "\
=== START OF INFORMATION SECTION ===
Vendor:               TESTCORP
Product:              SAS12TB-ENT
Serial number:        SAS-998877
=== START OF READ SMART DATA SECTION ===
SMART Health Status: OK

Current Drive Temperature:     36 C
Drive Trip Temperature:        60 C

Elements in grown defect list: 11

Error counter log:
           Errors Corrected by           Total   Correction     Gigabytes    Total
               ECC          rereads/    errors   algorithm      processed    uncorrected
           fast | delayed   rewrites  corrected  invocations   [10^9 bytes]  errors
read:     12345        2         0     12347          2        5432.100           5
write:        0        1         0         1          1        1234.500           3
verify:       0        0         0         0          0           0.000           0

SMART Self-test log
Num  Test              Status                 segment  LifeTime  LBA_first_err [SK ASC ASQ]
# 1  Background long   Failed in segment -->       4   12345         98765432 [0x3 0x11 0x0]
# 2  Background short  Completed                   -   12000                - [-   -    -]
";
        let parsed = parse_smartctl_text("/dev/sdb", sample).expect("parse sas");
        assert_eq!(parsed.model.as_deref(), Some("TESTCORP SAS12TB-ENT"));
        assert_eq!(parsed.serial.as_deref(), Some("SAS-998877"));
        assert_eq!(parsed.health_passed, Some(true));
        assert_eq!(parsed.temperature_c, Some(36));
        assert_eq!(parsed.sas_grown_defects, 11);
        assert_eq!(parsed.sas_uncorrected_read, 5);
        assert_eq!(parsed.sas_uncorrected_write, 3);
        assert_eq!(parsed.failed_self_tests.len(), 1);
        assert!(parsed.failed_self_tests[0].contains("Failed in segment"));
    }

    #[test]
    fn parses_optional_smartctl_json_fast_path() {
        let sata_json = r#"{
            "model_name": "JSON SATA Drive",
            "serial_number": "JSN123",
            "smart_status": { "passed": true },
            "temperature": { "current": 34 },
            "ata_smart_attributes": {
                "table": [
                    { "id": 5, "raw": { "value": 3, "string": "3" } },
                    { "id": 197, "raw": { "value": 1, "string": "1" } },
                    { "id": 198, "raw": { "value": 0, "string": "0" } },
                    { "id": 199, "raw": { "value": 9, "string": "9" } }
                ]
            },
            "ata_smart_self_test_log": {
                "standard": {
                    "table": [
                        {
                            "type": { "string": "Extended offline" },
                            "status": { "passed": false, "string": "Completed: read failure" },
                            "lifetime_hours": 4000
                        }
                    ]
                }
            }
        }"#;
        let sata = parse_smartctl_text("/dev/sdc", sata_json).expect("parse sata json");
        assert_eq!(sata.model.as_deref(), Some("JSON SATA Drive"));
        assert_eq!(sata.health_passed, Some(true));
        assert_eq!(sata.temperature_c, Some(34));
        assert_eq!(sata.reallocated_sectors, 3);
        assert_eq!(sata.pending_sectors, 1);
        assert_eq!(sata.udma_crc_errors, 9);
        assert_eq!(sata.failed_self_tests.len(), 1);

        let nvme_json = r#"{
            "critical_warning": 2,
            "temperature": 320,
            "avail_spare": 99,
            "percent_used": 4,
            "media_errors": 6,
            "num_err_log_entries": 10,
            "unsafe_shutdowns": 2,
            "warning_temp_time": 7,
            "critical_comp_time": 1,
            "thm_temp1_trans_count": 3,
            "thm_temp2_trans_count": 0
        }"#;
        let nvme = parse_nvme_smart_log_text("/dev/nvme0n1", nvme_json).expect("parse nvme json");
        assert_eq!(nvme.critical_warning, 2);
        assert_eq!(nvme.temperature_c, Some(47));
        assert_eq!(nvme.media_errors, 6);
        assert_eq!(nvme.thermal_mgmt_t1_count, 3);
    }

    #[test]
    fn returns_none_on_empty_or_unrecognized_error_output() {
        assert!(parse_nvme_smart_log_text("/dev/nvme0n1", "").is_none());
        assert!(parse_nvme_smart_log_text("/dev/nvme0n1", "Permission denied").is_none());
        assert!(parse_smartctl_text("/dev/sda", "").is_none());
        assert!(parse_smartctl_text("/dev/sda", "Unable to detect device type").is_none());
    }

    #[test]
    fn non_ascii_lines_in_sas_error_log_never_panic() {
        let sample = "Error counter log:\na\u{3042}\u{3044}\u{3046}\n";
        assert!(parse_smartctl_text("/dev/sda", sample).is_none());
        assert_eq!(
            strip_prefix_ignore_ascii_case("a\u{3042}\u{3044}\u{3046}", "read:"),
            None
        );
    }
}
