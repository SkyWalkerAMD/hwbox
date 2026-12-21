//! Pure-data AMD `amdgpu` sysfs/RAS parser, PCIe link downgrade detector, and kernel log
//! correlator (`#![forbid(unsafe_code)]`, zero OS/filesystem I/O).

use std::collections::BTreeMap;

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::DiagnosticSeverity;
use serde::{Deserialize, Serialize};

/// Pure-data sysfs snapshot for a single AMD discrete GPU, decoupling `hwbox-decode` from
/// `hwbox-os`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmdGpuSysfsInput {
    pub pci_bdf: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drm_card: Option<String>,
    pub vendor_id: u16,
    pub device_id: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_name: Option<String>,
    #[serde(default)]
    pub ras_err_files: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ras_features: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_vram_bad_pages: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_reset_count: Option<String>,
    #[serde(default)]
    pub hwmon_temps_mc: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwmon_power_uw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwmon_power_cap_uw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throttle_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_link_speed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_link_width: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_link_speed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_link_width: Option<String>,
}

/// Decoded per-IP-block RAS uncorrectable/correctable error counts from `amdgpu` sysfs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmdRasBlockCount {
    pub block: String,
    pub ue: u64,
    pub ce: u64,
}

/// Decoded point-in-time health summary for one AMD discrete GPU.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AmdGpuHealthSummary {
    pub pci_bdf: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drm_card: Option<String>,
    pub vendor_id: u16,
    pub device_id: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_name: Option<String>,
    #[serde(default)]
    pub ras_blocks: Vec<AmdRasBlockCount>,
    pub umc_ue: u64,
    pub umc_ce: u64,
    pub total_ue: u64,
    pub total_ce: u64,
    pub vram_bad_pages: u64,
    pub gpu_reset_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temp_edge_c: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temp_junction_c: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temp_mem_c: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power_watts: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power_cap_watts: Option<f64>,
    pub throttled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub throttle_reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcie_current_speed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcie_current_width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcie_max_speed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcie_max_width: Option<u32>,
    pub pcie_link_degraded: bool,
}

/// Fault classification kind detected from a Linux `amdgpu` kernel log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AmdGpuLogFaultKind {
    RasUncorrectable,
    RasCorrectable,
    GpuReset,
    RingTimeout,
    ThermalThrottle,
}

/// Decoded Linux `amdgpu` kernel log correlation entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmdGpuLogFault {
    pub kind: AmdGpuLogFaultKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci_bdf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ras_block: Option<String>,
    pub severity: DiagnosticSeverity,
    pub summary: String,
    pub probable_cause: String,
    pub suggested_action: String,
}

/// Parse Linux `amdgpu` RAS error count sysfs text (e.g. `ue: 2\nce: 5\n`) case-insensitively,
/// returning `(ue_count, ce_count)`.
pub fn parse_ras_err_count(raw: &str) -> (u64, u64) {
    let mut ue = 0u64;
    let mut ce = 0u64;

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let (key, val_str) = if let Some((k, v)) = lower.split_once(':') {
            (k.trim(), v.trim())
        } else if let Some((k, v)) = lower.split_once('=') {
            (k.trim(), v.trim())
        } else {
            let mut ws = lower.split_whitespace();
            match (ws.next(), ws.next()) {
                (Some(k), Some(v)) => (k, v),
                _ => continue,
            }
        };

        let Some(val_tok) = val_str.split_whitespace().next() else {
            continue;
        };
        let Ok(val) = val_tok.parse::<u64>() else {
            continue;
        };

        match key {
            "ue" | "uncorrectable" | "uncorrected" => ue = ue.saturating_add(val),
            "ce" | "correctable" | "corrected" => ce = ce.saturating_add(val),
            _ => {}
        }
    }

    (ue, ce)
}

/// Count non-empty retired/bad VRAM page lines in `ras/gpu_vram_bad_pages`.
pub fn parse_vram_bad_pages_count(raw: &str) -> u64 {
    raw.lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !line.starts_with('#')
                && !line.eq_ignore_ascii_case("none")
                && !line.eq_ignore_ascii_case("n/a")
        })
        .count() as u64
}

/// Parse a Linux sysfs PCIe link speed string (e.g. `"16.0 GT/s PCIe"` -> `Some(160)`,
/// `"2.5 GT/s"` -> `Some(25)`, `"32.0 GT/s"` -> `Some(320)`) into tenths of GT/s.
pub fn parse_pcie_speed_gts(raw: &str) -> Option<u32> {
    let token = raw.split_whitespace().next()?;
    let token = token.trim_end_matches(|c: char| !c.is_ascii_digit());
    if token.is_empty() {
        return None;
    }

    let tenths = if let Some((whole_s, frac_s)) = token.split_once('.') {
        if whole_s.is_empty()
            || !whole_s.bytes().all(|b| b.is_ascii_digit())
            || frac_s.is_empty()
            || !frac_s.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let whole = whole_s.parse::<u32>().ok()?;
        let first_frac = u32::from(frac_s.as_bytes()[0] - b'0');
        whole.checked_mul(10)?.checked_add(first_frac)?
    } else {
        if !token.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        token.parse::<u32>().ok()?.checked_mul(10)?
    };

    (tenths > 0).then_some(tenths)
}

/// Parse a Linux sysfs PCIe link width string (e.g. `"16"` -> `Some(16)`, `"x8"` -> `Some(8)`).
/// Rejects `0`, `255` (PCIe unknown sentinel), and non-numeric values.
pub fn parse_pcie_width(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('x')
        .or_else(|| trimmed.strip_prefix('X'))
        .unwrap_or(trimmed);
    let width = stripped.parse::<u32>().ok()?;
    if width == 0 || width == 255 {
        None
    } else {
        Some(width)
    }
}

/// Decode a pure-data [`AmdGpuSysfsInput`] snapshot into an [`AmdGpuHealthSummary`].
pub fn parse_amd_gpu_sysfs(raw: &AmdGpuSysfsInput) -> AmdGpuHealthSummary {
    let pci_bdf = normalize_amd_pci_bdf(&sanitize_control_chars(&raw.pci_bdf));
    let drm_card = sanitize_optional_trimmed(raw.drm_card.as_deref());
    let driver_name = sanitize_optional_trimmed(raw.driver_name.as_deref());

    let mut merged_blocks: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for (raw_name, raw_text) in &raw.ras_err_files {
        let block = normalize_ras_block_name(raw_name);
        if block.is_empty() {
            continue;
        }
        let (ue, ce) = parse_ras_err_count(raw_text);
        let entry = merged_blocks.entry(block).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(ue);
        entry.1 = entry.1.saturating_add(ce);
    }

    let mut ras_blocks = Vec::with_capacity(merged_blocks.len());
    let mut umc_ue = 0u64;
    let mut umc_ce = 0u64;
    let mut total_ue = 0u64;
    let mut total_ce = 0u64;

    for (block, (ue, ce)) in merged_blocks {
        if block == "umc" {
            umc_ue = umc_ue.saturating_add(ue);
            umc_ce = umc_ce.saturating_add(ce);
        }
        total_ue = total_ue.saturating_add(ue);
        total_ce = total_ce.saturating_add(ce);
        ras_blocks.push(AmdRasBlockCount { block, ue, ce });
    }

    let vram_bad_pages = raw
        .gpu_vram_bad_pages
        .as_deref()
        .map(parse_vram_bad_pages_count)
        .unwrap_or(0);

    let gpu_reset_count = raw
        .gpu_reset_count
        .as_deref()
        .and_then(parse_u64_dec_or_hex)
        .unwrap_or(0);

    let (temp_edge_c, temp_junction_c, temp_mem_c) = parse_hwmon_temps_c(&raw.hwmon_temps_mc);
    let power_watts = raw
        .hwmon_power_uw
        .as_deref()
        .and_then(parse_microwatts_to_w);
    let power_cap_watts = raw
        .hwmon_power_cap_uw
        .as_deref()
        .and_then(parse_microwatts_to_w);

    let (throttled, throttle_reasons) = raw
        .throttle_status
        .as_deref()
        .map(parse_throttle_status)
        .unwrap_or_else(|| (false, Vec::new()));

    let pcie_current_speed = sanitize_optional_trimmed(raw.current_link_speed.as_deref());
    let pcie_max_speed = sanitize_optional_trimmed(raw.max_link_speed.as_deref());
    let pcie_current_width = raw.current_link_width.as_deref().and_then(parse_pcie_width);
    let pcie_max_width = raw.max_link_width.as_deref().and_then(parse_pcie_width);

    let speed_degraded = match (
        pcie_current_speed.as_deref().and_then(parse_pcie_speed_gts),
        pcie_max_speed.as_deref().and_then(parse_pcie_speed_gts),
    ) {
        (Some(cur), Some(max)) => cur < max,
        _ => false,
    };
    let width_degraded = match (pcie_current_width, pcie_max_width) {
        (Some(cur), Some(max)) => cur < max,
        _ => false,
    };
    let pcie_link_degraded = speed_degraded || width_degraded;

    AmdGpuHealthSummary {
        pci_bdf,
        drm_card,
        vendor_id: raw.vendor_id,
        device_id: raw.device_id,
        driver_name,
        ras_blocks,
        umc_ue,
        umc_ce,
        total_ue,
        total_ce,
        vram_bad_pages,
        gpu_reset_count,
        temp_edge_c,
        temp_junction_c,
        temp_mem_c,
        power_watts,
        power_cap_watts,
        throttled,
        throttle_reasons,
        pcie_current_speed,
        pcie_current_width,
        pcie_max_speed,
        pcie_max_width,
        pcie_link_degraded,
    }
}

/// Correlate a single Linux kernel log line (`dmesg` / `journald` / rotated syslog) for `amdgpu`
/// RAS uncorrectable/correctable errors, `GPU reset`, `ring .* timeout`, and `thermal throttle`
/// signatures.
pub fn correlate_amdgpu_ras_log_line(line: &str) -> Option<AmdGpuLogFault> {
    let clean = sanitize_control_chars(line.trim());
    if clean.is_empty() {
        return None;
    }
    let lower = clean.to_ascii_lowercase();
    if !lower.contains("amdgpu") {
        return None;
    }

    let pci_bdf = extract_pci_bdf_from_line(&clean);
    let bdf_suffix = pci_bdf
        .as_deref()
        .map(|b| format!(" on PCI {b}"))
        .unwrap_or_default();
    let ras_block = extract_ras_block_from_line(&lower);

    // 1. RAS / UMC uncorrectable hardware errors (must precede correctable because
    //    "uncorrectable" contains "correctable").
    let is_ras_ue = has_nonzero_phrase(&lower, "uncorrectable")
        || has_nonzero_phrase(&lower, "uncorrected")
        || ((lower.contains("ras") || lower.contains("umc"))
            && has_nonzero_word(&lower, "ue")
            && (lower.contains("error") || lower.contains("count") || lower.contains("block")));
    if is_ras_ue {
        let block_label = ras_block
            .as_deref()
            .map(str::to_ascii_uppercase)
            .unwrap_or_else(|| "RAS".to_string());
        return Some(AmdGpuLogFault {
            kind: AmdGpuLogFaultKind::RasUncorrectable,
            pci_bdf,
            ras_block,
            severity: DiagnosticSeverity::Critical,
            summary: format!("AMD GPU {block_label} uncorrectable RAS error{bdf_suffix}"),
            probable_cause: "Uncorrectable GPU memory (HBM/VRAM) or IP-block hardware ECC/RAS fault detected by amdgpu."
                .to_string(),
            suggested_action: "Inspect amdgpu ras/*_err_count and ras/gpu_vram_bad_pages, reset GPU or drain node, and replace card if UMC UE persists."
                .to_string(),
        });
    }

    // 2. Ring timeout (`ring <name> timeout`).
    if is_ring_timeout(&lower) {
        return Some(AmdGpuLogFault {
            kind: AmdGpuLogFaultKind::RingTimeout,
            pci_bdf,
            ras_block: None,
            severity: DiagnosticSeverity::Critical,
            summary: format!("AMD GPU command ring timeout{bdf_suffix}"),
            probable_cause: "GPU compute/graphics/SDMA ring failed to complete submitted work within scheduler timeout due to hardware hang, shader/firmware stall, or preceding RAS/PCIe fault."
                .to_string(),
            suggested_action: "Correlate preceding amdgpu RAS/PCIe AER/thermal events and inspect GPU reset recovery status."
                .to_string(),
        });
    }

    // 3. GPU reset.
    if lower.contains("gpu reset")
        || lower.contains("gpu_reset")
        || lower.contains("mode1 reset")
        || lower.contains("asic reset")
    {
        return Some(AmdGpuLogFault {
            kind: AmdGpuLogFaultKind::GpuReset,
            pci_bdf,
            ras_block: None,
            severity: DiagnosticSeverity::Critical,
            summary: format!("AMD GPU hardware reset triggered{bdf_suffix}"),
            probable_cause: "amdgpu initiated a GPU hardware reset following a ring hang, uncorrectable RAS fault, or PCIe link error."
                .to_string(),
            suggested_action: "Inspect gpu_reset_count, RAS UE counters, PCIe AER logs, and power/thermal telemetry to identify the root trigger."
                .to_string(),
        });
    }

    // 4. Thermal throttle / over-temperature.
    if lower.contains("thermal throttl")
        || lower.contains("thermal shutdown")
        || lower.contains("over temperature")
        || lower.contains("overtemp")
    {
        let severity = if lower.contains("shutdown") {
            DiagnosticSeverity::Critical
        } else {
            DiagnosticSeverity::Warning
        };
        return Some(AmdGpuLogFault {
            kind: AmdGpuLogFaultKind::ThermalThrottle,
            pci_bdf,
            ras_block: None,
            severity,
            summary: format!("AMD GPU thermal throttling detected{bdf_suffix}"),
            probable_cause: "GPU edge, junction/hotspot, or HBM temperature exceeded thermal limit under load."
                .to_string(),
            suggested_action: "Inspect GPU edge/junction/memory hwmon temperatures, chassis fan airflow, thermal paste/heatsink contact, and power cap."
                .to_string(),
        });
    }

    // 5. RAS / UMC correctable hardware errors.
    let is_ras_ce = (has_nonzero_phrase(&lower, "correctable")
        || has_nonzero_phrase(&lower, "corrected"))
        && (lower.contains("error")
            || lower.contains("ras")
            || lower.contains("umc")
            || lower.contains("block"));
    if is_ras_ce {
        let block_label = ras_block
            .as_deref()
            .map(str::to_ascii_uppercase)
            .unwrap_or_else(|| "RAS".to_string());
        return Some(AmdGpuLogFault {
            kind: AmdGpuLogFaultKind::RasCorrectable,
            pci_bdf,
            ras_block,
            severity: DiagnosticSeverity::Warning,
            summary: format!("AMD GPU {block_label} correctable RAS error{bdf_suffix}"),
            probable_cause: "Correctable GPU memory (HBM/VRAM) or IP-block ECC/RAS error indicating early memory degradation or thermal stress."
                .to_string(),
            suggested_action: "Monitor ras/umc_err_count CE growth rate, ras/gpu_vram_bad_pages, and HBM temperature; schedule preventive diagnostics if rate accelerates."
                .to_string(),
        });
    }

    None
}

fn sanitize_optional_trimmed(raw: Option<&str>) -> Option<String> {
    let val = sanitize_control_chars(raw?.trim());
    if val.is_empty() {
        None
    } else {
        Some(val)
    }
}

fn normalize_ras_block_name(raw: &str) -> String {
    let clean = sanitize_control_chars(raw.trim()).to_ascii_lowercase();
    let without_dir = clean.rsplit('/').next().unwrap_or(&clean);
    let without_suffix = without_dir
        .strip_suffix("_err_count")
        .unwrap_or(without_dir)
        .trim();
    without_suffix.to_string()
}

fn normalize_amd_pci_bdf(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .strip_prefix("PCI:")
        .or_else(|| raw.trim().strip_prefix("pci:"))
        .unwrap_or(raw.trim());
    let lower = trimmed.to_ascii_lowercase();

    let parts: Vec<&str> = if lower.contains(':') {
        lower.split(':').collect()
    } else if lower.matches('_').count() == 2 {
        lower.split('_').collect()
    } else {
        return lower;
    };

    if parts.len() == 3 {
        let domain = if parts[0].len() == 8 && parts[0].starts_with("0000") {
            &parts[0][4..]
        } else {
            parts[0]
        };
        let bus = parts[1];
        let dev_fn = if parts[2].contains('.') {
            parts[2].to_string()
        } else {
            format!("{}.0", parts[2])
        };
        return format!("{domain}:{bus}:{dev_fn}");
    }

    lower
}

fn parse_u64_dec_or_hex(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

fn parse_millidegrees_to_c(raw: &str) -> Option<i32> {
    let mc = raw.trim().parse::<i64>().ok()?;
    let rounded = if mc >= 0 {
        (mc.saturating_add(500)) / 1_000
    } else {
        (mc.saturating_sub(500)) / 1_000
    };
    i32::try_from(rounded).ok()
}

fn parse_hwmon_temps_c(
    temps_mc: &BTreeMap<String, String>,
) -> (Option<i32>, Option<i32>, Option<i32>) {
    let mut edge_named = None;
    let mut junction_named = None;
    let mut mem_named = None;
    let mut edge_pos = None;
    let mut junction_pos = None;
    let mut mem_pos = None;

    for (raw_key, raw_val) in temps_mc {
        let Some(c) = parse_millidegrees_to_c(raw_val) else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        match key.as_str() {
            "edge" => edge_named = Some(c),
            "junction" | "hotspot" => junction_named = Some(c),
            "mem" | "memory" | "vram" | "hbm" => mem_named = Some(c),
            "temp1" | "temp1_input" => edge_pos = Some(c),
            "temp2" | "temp2_input" => junction_pos = Some(c),
            "temp3" | "temp3_input" => mem_pos = Some(c),
            _ => {}
        }
    }

    (
        edge_named.or(edge_pos),
        junction_named.or(junction_pos),
        mem_named.or(mem_pos),
    )
}

fn parse_microwatts_to_w(raw: &str) -> Option<f64> {
    let uw = raw.trim().parse::<u64>().ok()?;
    Some((uw as f64) / 1_000_000.0)
}

fn parse_throttle_status(raw: &str) -> (bool, Vec<String>) {
    let trimmed = sanitize_control_chars(raw.trim());
    if trimmed.is_empty() {
        return (false, Vec::new());
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(lower.as_str(), "0" | "0x0" | "none" | "ok" | "false" | "no") {
        return (false, Vec::new());
    }

    // Numeric SMU / independent throttler status bitmask (hex or decimal).
    if let Some(mask) = parse_u64_dec_or_hex(&lower) {
        if mask == 0 {
            return (false, Vec::new());
        }
        let mut reasons = Vec::new();
        // Bits 0..=7: PPT0..PPT3 / SPL / FPPT / SPPT power throttlers.
        if (mask & 0x0000_0000_0000_00FF) != 0 {
            reasons.push("power_ppt".to_string());
        }
        // Bits 16..=23: TDC / EDC / APCC current throttlers.
        if (mask & 0x0000_0000_00FF_0000) != 0 {
            reasons.push("current_tdc_edc".to_string());
        }
        // Bits 32..=45: GPU/Core/Mem/Edge/Hotspot/SoC/VR/Liquid thermal throttlers.
        if (mask & 0x0000_3FFF_0000_0000) != 0 {
            reasons.push("thermal".to_string());
        }
        // Bits 48..=49: PROCHOT CPU/GFX.
        if (mask & 0x0003_0000_0000_0000) != 0 {
            reasons.push("prochot".to_string());
        }
        if reasons.is_empty() {
            reasons.push(format!("throttle_mask_0x{mask:x}"));
        }
        return (true, reasons);
    }

    // Textual throttle indicators (e.g. "thermal", "power,thermal", "prochot").
    let mut reasons = Vec::new();
    if lower.contains("thermal")
        || lower.contains("overtemp")
        || lower.contains("hotspot")
        || lower.contains("temp")
    {
        reasons.push("thermal".to_string());
    }
    if lower.contains("power") || lower.contains("ppt") || lower.contains("tdp") {
        reasons.push("power_ppt".to_string());
    }
    if lower.contains("prochot") {
        reasons.push("prochot".to_string());
    }
    if lower.contains("current")
        || lower.contains("tdc")
        || lower.contains("edc")
        || lower.contains("vrhot")
    {
        reasons.push("current_tdc_edc".to_string());
    }
    if reasons.is_empty() && lower.contains("throttl") {
        reasons.push("throttled".to_string());
    }

    (!reasons.is_empty(), reasons)
}

fn is_ring_timeout(lower: &str) -> bool {
    let mut search = lower;
    while let Some(ring_pos) = search.find("ring ") {
        let after_ring = &search[ring_pos + 5..];
        if after_ring.contains("timeout") || after_ring.contains("timed out") {
            return true;
        }
        search = after_ring;
    }
    false
}

fn has_nonzero_phrase(lower: &str, phrase: &str) -> bool {
    let mut offset = 0usize;
    while let Some(rel) = lower[offset..].find(phrase) {
        let pos = offset + rel;
        // Require a non-alphanumeric left word boundary so e.g. "correctable" never matches
        // inside "uncorrectable".
        let left_boundary_ok = pos == 0 || !lower.as_bytes()[pos - 1].is_ascii_alphanumeric();
        if left_boundary_ok {
            let prefix = lower[..pos].trim_end();
            let prev_word = prefix
                .rsplit(|c: char| !c.is_ascii_alphanumeric())
                .next()
                .unwrap_or("");
            if prev_word != "0" && prev_word != "no" {
                return true;
            }
        }
        offset = pos + phrase.len();
    }
    false
}

fn has_nonzero_word(lower: &str, word: &str) -> bool {
    let mut prev: Option<&str> = None;
    for tok in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if tok.is_empty() {
            continue;
        }
        if tok == word && !matches!(prev, Some("0" | "no")) {
            return true;
        }
        prev = Some(tok);
    }
    false
}

fn extract_ras_block_from_line(lower: &str) -> Option<String> {
    const KNOWN_BLOCKS: &[&str] = &[
        "umc",
        "gfx",
        "sdma",
        "pcie_bif",
        "mmhub",
        "xgmi_wafl",
        "hdp",
        "mca",
        "vcn",
        "jpeg",
        "mpio",
    ];
    for tok in lower.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if KNOWN_BLOCKS.contains(&tok) {
            return Some(tok.to_string());
        }
    }
    None
}

fn looks_like_pci_bdf(s: &str) -> bool {
    let clean = s
        .trim()
        .strip_prefix("PCI:")
        .or_else(|| s.trim().strip_prefix("pci:"))
        .unwrap_or(s.trim());
    let parts: Vec<&str> = if clean.contains(':') {
        clean.split(':').collect()
    } else if clean.matches('_').count() == 2 {
        clean.split('_').collect()
    } else {
        return false;
    };
    if parts.len() != 3 {
        return false;
    }
    let dom_ok = (parts[0].len() == 4 || parts[0].len() == 8)
        && parts[0].bytes().all(|b| b.is_ascii_hexdigit());
    let bus_ok = parts[1].len() == 2 && parts[1].bytes().all(|b| b.is_ascii_hexdigit());
    let dev_ok = if let Some((dev, func)) = parts[2].split_once('.') {
        dev.len() == 2
            && dev.bytes().all(|b| b.is_ascii_hexdigit())
            && func.len() == 1
            && func.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        parts[2].len() == 2 && parts[2].bytes().all(|b| b.is_ascii_hexdigit())
    };
    dom_ok && bus_ok && dev_ok
}

fn extract_pci_bdf_from_line(line: &str) -> Option<String> {
    for raw_tok in line.split(|c: char| {
        c.is_ascii_whitespace() || matches!(c, '(' | ')' | ',' | ';' | '[' | ']' | '<' | '>')
    }) {
        let tok = raw_tok.trim_end_matches(':');
        if tok.is_empty() {
            continue;
        }
        if looks_like_pci_bdf(tok) {
            return Some(normalize_amd_pci_bdf(tok));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ras_err_count_vram_bad_pages_and_pcie_link_metrics() {
        assert_eq!(parse_ras_err_count("ue: 2\nce: 11\n"), (2, 11));
        assert_eq!(parse_ras_err_count("UE: 4\nCE: 0\nDE: 1\n"), (4, 0));
        assert_eq!(parse_ras_err_count("ue = 3\nce = 7"), (3, 7));
        assert_eq!(parse_ras_err_count(""), (0, 0));

        assert_eq!(
            parse_vram_bad_pages_count(
                "0x00001234 : 0x00001000 : R\n0x00005678 : 0x00001000 : P\n\n"
            ),
            2
        );
        assert_eq!(parse_vram_bad_pages_count("  \n\n"), 0);
        assert_eq!(parse_vram_bad_pages_count("none\n"), 0);

        assert_eq!(parse_pcie_speed_gts("16.0 GT/s PCIe"), Some(160));
        assert_eq!(parse_pcie_speed_gts("2.5 GT/s"), Some(25));
        assert_eq!(parse_pcie_speed_gts("32.0 GT/s PCIe"), Some(320));
        assert_eq!(parse_pcie_speed_gts("8 GT/s"), Some(80));
        assert_eq!(parse_pcie_speed_gts("Unknown"), None);
        assert_eq!(parse_pcie_speed_gts("0.0 GT/s"), None);

        assert_eq!(parse_pcie_width("16"), Some(16));
        assert_eq!(parse_pcie_width("x8\n"), Some(8));
        assert_eq!(parse_pcie_width("0"), None);
        assert_eq!(parse_pcie_width("255"), None);
        assert_eq!(parse_pcie_width("unknown"), None);
    }

    #[test]
    fn parses_amd_gpu_sysfs_ras_hwmon_throttle_and_pcie_downgrade() {
        let mut ras_err_files = BTreeMap::new();
        ras_err_files.insert("umc_err_count".to_string(), "ue: 2\nce: 11\n".to_string());
        ras_err_files.insert(
            "ras/gfx_err_count".to_string(),
            "ue: 1\nce: 3\n".to_string(),
        );
        ras_err_files.insert("sdma".to_string(), "ue: 0\nce: 0\n".to_string());

        let mut hwmon_temps_mc = BTreeMap::new();
        hwmon_temps_mc.insert("edge".to_string(), "54000".to_string());
        hwmon_temps_mc.insert("junction".to_string(), "91500".to_string());
        hwmon_temps_mc.insert("mem".to_string(), "82000".to_string());

        let input = AmdGpuSysfsInput {
            pci_bdf: "0000_03_00.0".to_string(),
            drm_card: Some("card0".to_string()),
            vendor_id: 0x1002,
            device_id: 0x74a1,
            driver_name: Some("amdgpu".to_string()),
            ras_err_files,
            ras_features: Some("feature mask: 0x1fff".to_string()),
            gpu_vram_bad_pages: Some(
                "0x00001000 : 0x00001000 : R\n0x00002000 : 0x00001000 : P\n".to_string(),
            ),
            gpu_reset_count: Some("3".to_string()),
            hwmon_temps_mc,
            hwmon_power_uw: Some("285500000".to_string()),
            hwmon_power_cap_uw: Some("300000000".to_string()),
            throttle_status: Some("0x0000000100000001".to_string()),
            current_link_speed: Some("2.5 GT/s PCIe".to_string()),
            current_link_width: Some("8".to_string()),
            max_link_speed: Some("16.0 GT/s PCIe".to_string()),
            max_link_width: Some("16".to_string()),
        };

        let summary = parse_amd_gpu_sysfs(&input);
        assert_eq!(summary.pci_bdf, "0000:03:00.0");
        assert_eq!(summary.drm_card.as_deref(), Some("card0"));
        assert_eq!(summary.device_id, 0x74a1);
        assert_eq!(summary.umc_ue, 2);
        assert_eq!(summary.umc_ce, 11);
        assert_eq!(summary.total_ue, 3);
        assert_eq!(summary.total_ce, 14);
        assert_eq!(summary.ras_blocks.len(), 3);
        assert_eq!(summary.vram_bad_pages, 2);
        assert_eq!(summary.gpu_reset_count, 3);
        assert_eq!(summary.temp_edge_c, Some(54));
        assert_eq!(summary.temp_junction_c, Some(92));
        assert_eq!(summary.temp_mem_c, Some(82));
        assert_eq!(summary.power_watts, Some(285.5));
        assert_eq!(summary.power_cap_watts, Some(300.0));
        assert!(summary.throttled);
        assert!(summary.throttle_reasons.contains(&"power_ppt".to_string()));
        assert!(summary.throttle_reasons.contains(&"thermal".to_string()));
        assert_eq!(summary.pcie_current_speed.as_deref(), Some("2.5 GT/s PCIe"));
        assert_eq!(summary.pcie_current_width, Some(8));
        assert_eq!(summary.pcie_max_speed.as_deref(), Some("16.0 GT/s PCIe"));
        assert_eq!(summary.pcie_max_width, Some(16));
        assert!(summary.pcie_link_degraded);

        // Healthy full-link non-throttled GPU
        let healthy = parse_amd_gpu_sysfs(&AmdGpuSysfsInput {
            pci_bdf: "0000:c1:00.0".to_string(),
            vendor_id: 0x1002,
            device_id: 0x740c,
            throttle_status: Some("0x0".to_string()),
            current_link_speed: Some("16.0 GT/s PCIe".to_string()),
            current_link_width: Some("16".to_string()),
            max_link_speed: Some("16.0 GT/s PCIe".to_string()),
            max_link_width: Some("16".to_string()),
            ..Default::default()
        });
        assert!(!healthy.throttled);
        assert!(healthy.throttle_reasons.is_empty());
        assert!(!healthy.pcie_link_degraded);

        // Positional temp*_input fallback, textual throttle, and width-only / speed-only downgrade
        let mut pos_temps = BTreeMap::new();
        pos_temps.insert("temp1_input".to_string(), "47000".to_string());
        pos_temps.insert("temp2_input".to_string(), "63000".to_string());
        pos_temps.insert("temp3_input".to_string(), "59000".to_string());
        let width_only = parse_amd_gpu_sysfs(&AmdGpuSysfsInput {
            pci_bdf: "0000:41:00.0".to_string(),
            vendor_id: 0x1002,
            device_id: 0x744c,
            hwmon_temps_mc: pos_temps,
            throttle_status: Some("thermal, power".to_string()),
            current_link_speed: Some("16.0 GT/s PCIe".to_string()),
            current_link_width: Some("8".to_string()),
            max_link_speed: Some("16.0 GT/s PCIe".to_string()),
            max_link_width: Some("16".to_string()),
            ..Default::default()
        });
        assert_eq!(width_only.temp_edge_c, Some(47));
        assert_eq!(width_only.temp_junction_c, Some(63));
        assert_eq!(width_only.temp_mem_c, Some(59));
        assert!(width_only.throttled);
        assert!(width_only.throttle_reasons.contains(&"thermal".to_string()));
        assert!(width_only
            .throttle_reasons
            .contains(&"power_ppt".to_string()));
        assert!(width_only.pcie_link_degraded);

        let speed_only = parse_amd_gpu_sysfs(&AmdGpuSysfsInput {
            pci_bdf: "0000:42:00.0".to_string(),
            vendor_id: 0x1002,
            device_id: 0x744c,
            current_link_speed: Some("2.5 GT/s PCIe".to_string()),
            current_link_width: Some("16".to_string()),
            max_link_speed: Some("16.0 GT/s PCIe".to_string()),
            max_link_width: Some("16".to_string()),
            ..Default::default()
        });
        assert!(speed_only.pcie_link_degraded);

        // JSON roundtrip check
        let encoded = serde_json::to_string(&summary).expect("serialize AmdGpuHealthSummary");
        let decoded: AmdGpuHealthSummary =
            serde_json::from_str(&encoded).expect("deserialize AmdGpuHealthSummary");
        assert_eq!(decoded, summary);
    }

    #[test]
    fn correlates_amdgpu_ras_reset_ring_timeout_and_thermal_throttle_logs() {
        let ue = correlate_amdgpu_ras_log_line(
            "kernel: amdgpu 0000:03:00.0: amdgpu: 2 uncorrectable hardware errors detected in UMC block",
        )
        .expect("UMC UE");
        assert_eq!(ue.kind, AmdGpuLogFaultKind::RasUncorrectable);
        assert_eq!(ue.pci_bdf.as_deref(), Some("0000:03:00.0"));
        assert_eq!(ue.ras_block.as_deref(), Some("umc"));
        assert_eq!(ue.severity, DiagnosticSeverity::Critical);

        let ce = correlate_amdgpu_ras_log_line(
            "amdgpu 0000:03:00.0: amdgpu: 0 uncorrectable, 5 correctable hardware errors detected in UMC block",
        )
        .expect("UMC CE");
        assert_eq!(ce.kind, AmdGpuLogFaultKind::RasCorrectable);
        assert_eq!(ce.pci_bdf.as_deref(), Some("0000:03:00.0"));
        assert_eq!(ce.ras_block.as_deref(), Some("umc"));
        assert_eq!(ce.severity, DiagnosticSeverity::Warning);

        let ring = correlate_amdgpu_ras_log_line(
            "[drm:amdgpu_job_timedout [amdgpu]] *ERROR* ring gfx_0.0.0 timeout, signaled seq=10, emitted seq=12",
        )
        .expect("ring timeout");
        assert_eq!(ring.kind, AmdGpuLogFaultKind::RingTimeout);
        assert_eq!(ring.severity, DiagnosticSeverity::Critical);

        let reset = correlate_amdgpu_ras_log_line("amdgpu 0000:c1:00.0: amdgpu: GPU reset begin!")
            .expect("gpu reset");
        assert_eq!(reset.kind, AmdGpuLogFaultKind::GpuReset);
        assert_eq!(reset.pci_bdf.as_deref(), Some("0000:c1:00.0"));
        assert_eq!(reset.severity, DiagnosticSeverity::Critical);

        let therm = correlate_amdgpu_ras_log_line(
            "amdgpu 0000:03:00.0: amdgpu: thermal throttling active (junction 104C)",
        )
        .expect("thermal throttle");
        assert_eq!(therm.kind, AmdGpuLogFaultKind::ThermalThrottle);
        assert_eq!(therm.pci_bdf.as_deref(), Some("0000:03:00.0"));
        assert_eq!(therm.severity, DiagnosticSeverity::Warning);

        // Non-fault amdgpu lines & non-amdgpu lines return None
        assert!(correlate_amdgpu_ras_log_line(
            "amdgpu 0000:03:00.0: amdgpu: 0 uncorrectable, 0 correctable hardware errors"
        )
        .is_none());
        assert!(
            correlate_amdgpu_ras_log_line("amdgpu 0000:03:00.0: amdgpu: VRAM: 196608M").is_none()
        );
        assert!(correlate_amdgpu_ras_log_line(
            "NVRM: Xid (PCI:0000:81:00): 48, An uncorrectable double bit error"
        )
        .is_none());
        assert!(correlate_amdgpu_ras_log_line("").is_none());
    }
}
