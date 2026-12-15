//! NVIDIA GPU persistent ECC / retired-pages / remapped-rows CSV parser and `NVRM: Xid`
//! kernel log correlator.

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::DiagnosticSeverity;
use serde::{Deserialize, Serialize};

/// Persistent and volatile health counters queried read-only from `nvidia-smi`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvidiaGpuHealth {
    pub index: u32,
    pub pci_bus_id: String,
    pub name: String,
    pub temperature_c: Option<i32>,
    pub ecc_volatile_uncorrected: u64,
    pub ecc_aggregate_uncorrected: u64,
    pub retired_pages_dbe: u64,
    pub retired_pages_sbe: u64,
    pub remapped_rows_uncorrectable: u64,
    pub remapped_rows_pending: bool,
    pub remapped_rows_failure: bool,
}

/// Decoded NVIDIA kernel `NVRM: Xid` (or GPU fallen-off-bus) log correlation entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuXidCorrelation {
    pub pci_bdf: Option<String>,
    pub xid_code: Option<u32>,
    pub fallen_off_bus: bool,
    pub severity: DiagnosticSeverity,
    pub summary: String,
    pub probable_cause: String,
    pub suggested_action: String,
}

/// Normalize a PCI Bus-Device-Function string from `nvidia-smi` (`00000000:81:00.0`) or Linux
/// kernel `NVRM` (`PCI:0000:81:00` / `0000:81:00.0`) into canonical lowercase `dddd:bb:dd.f`.
pub fn normalize_pci_bdf(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .strip_prefix("PCI:")
        .or_else(|| raw.trim().strip_prefix("pci:"))
        .unwrap_or(raw.trim());
    let lower = trimmed.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split(':').collect();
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

/// Parse CSV output from:
/// `nvidia-smi --query-gpu=index,pci.bus_id,name,temperature.gpu,ecc.errors.uncorrected.volatile.total,ecc.errors.uncorrected.aggregate.total,retired_pages.dbe,retired_pages.sbe --format=csv,noheader,nounits`
///
/// Gracefully tolerates `[N/A]`, `[Not Supported]`, `N/A`, and optional header rows.
pub fn parse_nvidia_smi_csv(text: &str) -> Vec<NvidiaGpuHealth> {
    let mut out = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let cols = split_csv_row(line);
        if cols.len() < 8 {
            continue;
        }

        let Ok(index) = cols[0].trim().parse::<u32>() else {
            continue;
        };
        let pci_bus_id = normalize_pci_bdf(&sanitize_control_chars(cols[1].trim()));
        let name = sanitize_control_chars(cols[2].trim());
        let temperature_c = parse_optional_i32(cols[3].trim());
        let ecc_volatile_uncorrected = parse_optional_u64(cols[4].trim()).unwrap_or(0);
        let ecc_aggregate_uncorrected = parse_optional_u64(cols[5].trim()).unwrap_or(0);
        let retired_pages_dbe = parse_optional_u64(cols[6].trim()).unwrap_or(0);
        let retired_pages_sbe = parse_optional_u64(cols[7].trim()).unwrap_or(0);

        // Optional extended columns if remapped-rows were queried in the same CSV.
        let remapped_rows_uncorrectable = cols
            .get(8)
            .and_then(|s| parse_optional_u64(s.trim()))
            .unwrap_or(0);
        let remapped_rows_pending = cols.get(9).is_some_and(|s| parse_nvidia_bool(s.trim()));
        let remapped_rows_failure = cols.get(10).is_some_and(|s| parse_nvidia_bool(s.trim()));

        out.push(NvidiaGpuHealth {
            index,
            pci_bus_id,
            name,
            temperature_c,
            ecc_volatile_uncorrected,
            ecc_aggregate_uncorrected,
            retired_pages_dbe,
            retired_pages_sbe,
            remapped_rows_uncorrectable,
            remapped_rows_pending,
            remapped_rows_failure,
        });
    }

    out
}

/// Parse CSV output from:
/// `nvidia-smi --query-remapped-rows=pci.bus_id,remapped_rows.uncorrectable,remapped_rows.pending,remapped_rows.failure --format=csv,noheader,nounits`
/// (or equivalent `--query-gpu=` query with those 4 columns).
///
/// Returns `(normalized_pci_bus_id, uncorrectable_count, pending, failure)` tuples.
pub fn parse_nvidia_smi_remapped_csv(text: &str) -> Vec<(String, u64, bool, bool)> {
    let mut out = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let cols = split_csv_row(line);
        if cols.len() < 4 {
            continue;
        }

        let bus_raw = cols[0].trim();
        if !looks_like_pci_bdf(bus_raw) {
            continue;
        }

        let pci_bus_id = normalize_pci_bdf(&sanitize_control_chars(bus_raw));
        let uncorrectable = parse_optional_u64(cols[1].trim()).unwrap_or(0);
        let pending = parse_nvidia_bool(cols[2].trim());
        let failure = parse_nvidia_bool(cols[3].trim());

        out.push((pci_bus_id, uncorrectable, pending, failure));
    }

    out
}

/// Merge parsed remapped-row telemetry into matching [`NvidiaGpuHealth`] entries by normalized
/// PCI Bus-Device-Function ID.
pub fn merge_remapped_rows(gpus: &mut [NvidiaGpuHealth], remapped: &[(String, u64, bool, bool)]) {
    for (bus_id, uncorr, pending, failure) in remapped {
        let norm_bus = normalize_pci_bdf(bus_id);
        if let Some(gpu) = gpus
            .iter_mut()
            .find(|g| normalize_pci_bdf(&g.pci_bus_id) == norm_bus)
        {
            gpu.remapped_rows_uncorrectable = *uncorr;
            gpu.remapped_rows_pending = *pending;
            gpu.remapped_rows_failure = *failure;
        }
    }
}

/// Decode a Linux kernel log line (`dmesg` / `journald` / rotated syslog) containing an NVIDIA
/// `NVRM: Xid` error or `GPU has fallen off the bus` signature and extract PCI BDF for
/// correlation against [`NvidiaGpuHealth`].
pub fn correlate_nvidia_xid_line(line: &str) -> Option<GpuXidCorrelation> {
    let clean = sanitize_control_chars(line.trim());
    if clean.is_empty() {
        return None;
    }
    let lower = clean.to_ascii_lowercase();

    let is_xid = lower.contains("nvrm: xid") || lower.contains("nvrm: sxid");
    let mentions_fallen = lower.contains("fallen off the bus");
    let is_nvrm_fallen = mentions_fallen && (lower.contains("nvrm") || lower.contains("gpu "));

    if !is_xid && !is_nvrm_fallen {
        return None;
    }

    let pci_bdf = extract_pci_bdf_from_line(&clean);
    let xid_code = if is_xid {
        extract_xid_code(&clean)
    } else {
        None
    };

    let fallen_off_bus = mentions_fallen || xid_code == Some(79);
    let bdf_suffix = pci_bdf
        .as_deref()
        .map(|b| format!(" on PCI {b}"))
        .unwrap_or_default();

    let (severity, summary, probable_cause, suggested_action) = match xid_code {
        Some(48) => (
            DiagnosticSeverity::Critical,
            format!("NVIDIA Xid 48 (Double-Bit ECC Error){bdf_suffix}"),
            "Uncorrectable double-bit GPU memory (HBM/GDDR) ECC error detected in framebuffer."
                .to_string(),
            "Inspect nvidia-smi aggregate ECC, retired pages, and remapped rows; reset GPU or replace card if DBE recurs."
                .to_string(),
        ),
        Some(63) => (
            DiagnosticSeverity::Warning,
            format!("NVIDIA Xid 63 (ECC Page Retirement / Row Remapping){bdf_suffix}"),
            "GPU firmware recorded a memory page retirement or row-remapping entry after memory errors."
                .to_string(),
            "Schedule a GPU reset or host reboot to activate pending row remapping and monitor ECC error trend."
                .to_string(),
        ),
        Some(64) => (
            DiagnosticSeverity::Critical,
            format!("NVIDIA Xid 64 (ECC Page Retirement / Row Remapper Failure){bdf_suffix}"),
            "GPU InfoROM failed to record a page retirement or exhausted hardware row-remapping spare capacity."
                .to_string(),
            "Check remapped_rows.failure in nvidia-smi; drain workloads and replace the GPU."
                .to_string(),
        ),
        Some(74) => (
            DiagnosticSeverity::Critical,
            format!("NVIDIA Xid 74 (NVLink Error){bdf_suffix}"),
            "High-speed NVLink interconnect error caused by bridge/backplane signal integrity or peer GPU reset."
                .to_string(),
            "Inspect NVLink bridge/HGX baseboard seating, check peer GPU Xids, and run GPU interconnect diagnostics."
                .to_string(),
        ),
        Some(79) => (
            DiagnosticSeverity::Critical,
            format!("NVIDIA Xid 79 (GPU Has Fallen Off The Bus){bdf_suffix}"),
            "GPU stopped responding on PCIe due to power delivery drop, thermal shutdown, PCIe link/riser instability, or GPU hardware fault."
                .to_string(),
            "Inspect PCIe AER logs, BMC power/thermal SEL entries, auxiliary power cabling, and PCIe riser/slot seating."
                .to_string(),
        ),
        Some(92) => (
            DiagnosticSeverity::Warning,
            format!("NVIDIA Xid 92 (High Single-Bit ECC Error Rate){bdf_suffix}"),
            "Elevated single-bit GPU memory ECC error rate indicating early memory degradation or thermal stress."
                .to_string(),
            "Monitor GPU memory temperature, retired pages, and row remapping; schedule preventive hardware check."
                .to_string(),
        ),
        Some(94) => (
            DiagnosticSeverity::Critical,
            format!("NVIDIA Xid 94 (Contained ECC Error){bdf_suffix}"),
            "Uncorrectable GPU memory ECC error contained to the affected compute context."
                .to_string(),
            "Check aggregate ECC and remapped rows in nvidia-smi; reset GPU and verify memory health."
                .to_string(),
        ),
        Some(95) => (
            DiagnosticSeverity::Critical,
            format!("NVIDIA Xid 95 (Uncontained ECC Error){bdf_suffix}"),
            "Uncorrectable GPU memory ECC error escaped context containment, requiring a full GPU reset."
                .to_string(),
            "Reset the GPU or reboot the node, inspect remapped_rows.failure, and replace GPU if persistent."
                .to_string(),
        ),
        Some(31) => (
            DiagnosticSeverity::Warning,
            format!("NVIDIA Xid 31 (GPU Memory Page Fault){bdf_suffix}"),
            "Invalid GPU virtual/physical memory access caused by application bug, driver defect, or memory corruption."
                .to_string(),
            "Check whether the fault reproduces across workloads; correlate with ECC/PCIe errors to rule out hardware."
                .to_string(),
        ),
        Some(32) => (
            DiagnosticSeverity::Warning,
            format!("NVIDIA Xid 32 (Invalid Push Buffer Stream){bdf_suffix}"),
            "Corrupted command stream submitted to the GPU, potentially from PCIe/DMA corruption or driver issue."
                .to_string(),
            "Inspect PCIe AER counters and system memory ECC; update GPU driver if hardware counters are clean."
                .to_string(),
        ),
        Some(43) => (
            DiagnosticSeverity::Warning,
            format!("NVIDIA Xid 43 (GPU Stopped Processing){bdf_suffix}"),
            "User GPU channel stopped processing due to shader fault, driver timeout, or preceding hardware error."
                .to_string(),
            "Review preceding Xid errors and application logs to determine whether a hardware error triggered channel teardown."
                .to_string(),
        ),
        Some(45) => (
            DiagnosticSeverity::Warning,
            format!("NVIDIA Xid 45 (Preemptive Cleanup Due to Previous Errors){bdf_suffix}"),
            "Driver terminated GPU contexts following an earlier GPU or system fault."
                .to_string(),
            "Inspect the immediately preceding Xid or PCIe/ECC fault in the timeline for the root cause."
                .to_string(),
        ),
        Some(62) => (
            DiagnosticSeverity::Critical,
            format!("NVIDIA Xid 62 (Internal Micro-Controller Halt){bdf_suffix}"),
            "Internal GPU microcontroller halted due to firmware exception, power droop, or hardware fault."
                .to_string(),
            "Check BMC power/thermal sensors and PCIe AER logs; reboot host and update GPU driver/VBIOS if needed."
                .to_string(),
        ),
        Some(119) => (
            DiagnosticSeverity::Critical,
            format!("NVIDIA Xid 119 (GSP RPC Timeout){bdf_suffix}"),
            "GPU System Processor (GSP) firmware RPC timed out due to firmware hang, PCIe stall, or hardware fault."
                .to_string(),
            "Collect PCIe AER and thermal telemetry, reset GPU or reboot host, and verify GSP firmware/driver version."
                .to_string(),
        ),
        Some(120) => (
            DiagnosticSeverity::Critical,
            format!("NVIDIA Xid 120 (GSP Firmware Error){bdf_suffix}"),
            "GPU System Processor (GSP) reported an internal firmware or hardware fault."
                .to_string(),
            "Inspect correlated ECC/PCIe events, reset GPU or reboot node, and update driver if no hardware error is present."
                .to_string(),
        ),
        Some(code) => {
            let sev = if fallen_off_bus
                || lower.contains("uncontained")
                || lower.contains("double bit")
                || lower.contains("fatal")
            {
                DiagnosticSeverity::Critical
            } else {
                DiagnosticSeverity::Warning
            };
            (
                sev,
                format!("NVIDIA Xid {code}{bdf_suffix}"),
                "NVIDIA kernel driver reported a GPU hardware, interconnect, or execution exception."
                    .to_string(),
                "Correlate Xid code with nvidia-smi ECC/remapped-row counters, PCIe AER, and thermal telemetry."
                    .to_string(),
            )
        }
        None => (
            DiagnosticSeverity::Critical,
            format!("NVIDIA GPU Fallen Off The Bus{bdf_suffix}"),
            "GPU became unreachable over PCIe due to power delivery drop, thermal shutdown, PCIe link failure, or hardware fault."
                .to_string(),
            "Inspect PCIe AER logs, BMC power/thermal SEL entries, auxiliary power cabling, and PCIe slot/riser seating."
                .to_string(),
        ),
    };

    Some(GpuXidCorrelation {
        pci_bdf,
        xid_code,
        fallen_off_bus,
        severity,
        summary,
        probable_cause,
        suggested_action,
    })
}

fn split_csv_row(line: &str) -> Vec<String> {
    let mut cols = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    current.push('"');
                    let _ = chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                cols.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    cols.push(current);
    cols
}

fn is_na_token(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    lower.is_empty()
        || lower == "n/a"
        || lower == "[n/a]"
        || lower == "[not supported]"
        || lower == "not supported"
        || lower == "none"
        || lower == "-"
}

fn parse_optional_u64(s: &str) -> Option<u64> {
    if is_na_token(s) {
        return None;
    }
    let cleaned: String = s.trim().chars().filter(|&c| c != ',').collect();
    cleaned.parse::<u64>().ok()
}

fn parse_optional_i32(s: &str) -> Option<i32> {
    if is_na_token(s) {
        return None;
    }
    s.trim().parse::<i32>().ok()
}

fn parse_nvidia_bool(s: &str) -> bool {
    if is_na_token(s) {
        return false;
    }
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "1" | "yes" | "true" | "enabled"
    )
}

fn looks_like_pci_bdf(s: &str) -> bool {
    let clean = s
        .trim()
        .strip_prefix("PCI:")
        .or_else(|| s.trim().strip_prefix("pci:"))
        .unwrap_or(s.trim());
    let parts: Vec<&str> = clean.split(':').collect();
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
            return Some(normalize_pci_bdf(tok));
        }
    }
    None
}

fn extract_xid_code(line: &str) -> Option<u32> {
    let lower = line.to_ascii_lowercase();
    let xid_pos = lower.find("xid")?;
    let after = &line[xid_pos + 3..];
    let trimmed_after = after.trim_start();
    let tail = if trimmed_after.starts_with('(') {
        if let Some(close_paren) = trimmed_after.find(')') {
            let after_paren = &trimmed_after[close_paren + 1..];
            after_paren
                .split_once(':')
                .map(|(_, r)| r)
                .unwrap_or(after_paren)
        } else {
            trimmed_after
        }
    } else if let Some((_, r)) = trimmed_after.split_once(':') {
        r
    } else {
        trimmed_after
    };

    let digits = tail
        .trim_start()
        .split(|c: char| !c.is_ascii_digit())
        .find(|s| !s.is_empty())?;
    digits.parse::<u32>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nvidia_smi_csv_with_na_and_merges_remapped_rows() {
        let health_csv = "\
index, pci.bus_id, name, temperature.gpu, ecc.errors.uncorrected.volatile.total, ecc.errors.uncorrected.aggregate.total, retired_pages.dbe, retired_pages.sbe
0, 00000000:3B:00.0, NVIDIA H100 80GB HBM3, 52, 0, 4, [N/A], [N/A]
1, 00000000:81:00.0, NVIDIA A100-SXM4-80GB, 67, 2, 12, 3, 19
2, 00000000:C1:00.0, NVIDIA RTX 4080, [Not Supported], [Not Supported], [Not Supported], [Not Supported], [Not Supported]
";
        let mut gpus = parse_nvidia_smi_csv(health_csv);
        assert_eq!(gpus.len(), 3);

        assert_eq!(gpus[0].index, 0);
        assert_eq!(gpus[0].pci_bus_id, "0000:3b:00.0");
        assert_eq!(gpus[0].name, "NVIDIA H100 80GB HBM3");
        assert_eq!(gpus[0].temperature_c, Some(52));
        assert_eq!(gpus[0].ecc_volatile_uncorrected, 0);
        assert_eq!(gpus[0].ecc_aggregate_uncorrected, 4);
        assert_eq!(gpus[0].retired_pages_dbe, 0);
        assert_eq!(gpus[0].retired_pages_sbe, 0);

        assert_eq!(gpus[1].index, 1);
        assert_eq!(gpus[1].pci_bus_id, "0000:81:00.0");
        assert_eq!(gpus[1].temperature_c, Some(67));
        assert_eq!(gpus[1].ecc_volatile_uncorrected, 2);
        assert_eq!(gpus[1].ecc_aggregate_uncorrected, 12);
        assert_eq!(gpus[1].retired_pages_dbe, 3);
        assert_eq!(gpus[1].retired_pages_sbe, 19);

        assert_eq!(gpus[2].index, 2);
        assert_eq!(gpus[2].pci_bus_id, "0000:c1:00.0");
        assert_eq!(gpus[2].temperature_c, None);
        assert_eq!(gpus[2].ecc_aggregate_uncorrected, 0);

        let remapped_csv = "\
pci.bus_id, remapped_rows.uncorrectable, remapped_rows.pending, remapped_rows.failure
00000000:3B:00.0, 2, Yes, No
00000000:81:00.0, 8, 0, 1
00000000:C1:00.0, [Not Supported], [Not Supported], [Not Supported]
";
        let remapped = parse_nvidia_smi_remapped_csv(remapped_csv);
        assert_eq!(remapped.len(), 3);
        assert_eq!(remapped[0], ("0000:3b:00.0".to_string(), 2, true, false));
        assert_eq!(remapped[1], ("0000:81:00.0".to_string(), 8, false, true));
        assert_eq!(remapped[2], ("0000:c1:00.0".to_string(), 0, false, false));

        merge_remapped_rows(&mut gpus, &remapped);
        assert_eq!(gpus[0].remapped_rows_uncorrectable, 2);
        assert!(gpus[0].remapped_rows_pending);
        assert!(!gpus[0].remapped_rows_failure);
        assert_eq!(gpus[1].remapped_rows_uncorrectable, 8);
        assert!(!gpus[1].remapped_rows_pending);
        assert!(gpus[1].remapped_rows_failure);
    }

    #[test]
    fn correlates_high_signal_nvidia_xids_and_bdf() {
        let xid48 = "kernel: NVRM: Xid (PCI:0000:3b:00): 48, pid=2201, name=compute, An uncorrectable double bit error (DBE) has been detected";
        let c48 = correlate_nvidia_xid_line(xid48).expect("xid 48");
        assert_eq!(c48.pci_bdf.as_deref(), Some("0000:3b:00.0"));
        assert_eq!(c48.xid_code, Some(48));
        assert!(!c48.fallen_off_bus);
        assert_eq!(c48.severity, DiagnosticSeverity::Critical);
        assert!(c48.summary.contains("Xid 48"));

        let xid63 = "NVRM: Xid (PCI:0000:81:00): 63, pid=0, name=, ECC page retirement or row remapping recording event";
        let c63 = correlate_nvidia_xid_line(xid63).expect("xid 63");
        assert_eq!(c63.pci_bdf.as_deref(), Some("0000:81:00.0"));
        assert_eq!(c63.xid_code, Some(63));
        assert_eq!(c63.severity, DiagnosticSeverity::Warning);

        let xid64 = "NVRM: Xid (PCI:0000:81:00): 64, pid=0, name=, ECC page retirement or row remapper recording failure";
        let c64 = correlate_nvidia_xid_line(xid64).expect("xid 64");
        assert_eq!(c64.xid_code, Some(64));
        assert_eq!(c64.severity, DiagnosticSeverity::Critical);

        let xid79 = "NVRM: Xid (PCI:0000:81:00): 79, pid='<unknown>', name=<unknown>, GPU has fallen off the bus.";
        let c79 = correlate_nvidia_xid_line(xid79).expect("xid 79");
        assert_eq!(c79.pci_bdf.as_deref(), Some("0000:81:00.0"));
        assert_eq!(c79.xid_code, Some(79));
        assert!(c79.fallen_off_bus);
        assert_eq!(c79.severity, DiagnosticSeverity::Critical);

        let xid74 = "NVRM: Xid (PCI:0000:4b:00): 74, pid=0, name=, NVLink Error";
        let c74 = correlate_nvidia_xid_line(xid74).expect("xid 74");
        assert_eq!(c74.xid_code, Some(74));
        assert_eq!(c74.severity, DiagnosticSeverity::Critical);

        let xid95 = "NVRM: Xid (PCI:0000:4b:00): 95, pid=99, name=worker, Uncontained ECC error";
        let c95 = correlate_nvidia_xid_line(xid95).expect("xid 95");
        assert_eq!(c95.xid_code, Some(95));
        assert_eq!(c95.severity, DiagnosticSeverity::Critical);

        let xid119 = "NVRM: Xid (PCI:0000:1a:00): 119, pid=0, name=, GSP RPC timeout";
        let c119 = correlate_nvidia_xid_line(xid119).expect("xid 119");
        assert_eq!(c119.xid_code, Some(119));
        assert_eq!(c119.severity, DiagnosticSeverity::Critical);

        let fallen_no_xid = "NVRM: GPU 0000:81:00.0: GPU has fallen off the bus.";
        let cf = correlate_nvidia_xid_line(fallen_no_xid).expect("fallen off bus");
        assert_eq!(cf.pci_bdf.as_deref(), Some("0000:81:00.0"));
        assert_eq!(cf.xid_code, None);
        assert!(cf.fallen_off_bus);
        assert_eq!(cf.severity, DiagnosticSeverity::Critical);

        // Xid without (PCI:...) prefix followed by parenthesized text "(DBE)" in description
        let xid48_no_pci =
            "NVRM: Xid: 48, An uncorrectable double bit error (DBE) has been detected";
        let c48_np = correlate_nvidia_xid_line(xid48_no_pci).expect("xid 48 without pci");
        assert_eq!(c48_np.pci_bdf, None);
        assert_eq!(c48_np.xid_code, Some(48));
        assert_eq!(c48_np.severity, DiagnosticSeverity::Critical);
    }

    #[test]
    fn ignores_non_fault_nvrm_and_unrelated_kernel_lines() {
        assert!(correlate_nvidia_xid_line(
            "NVRM: loading NVIDIA UNIX x86_64 Kernel Module  550.90.07"
        )
        .is_none());
        assert!(correlate_nvidia_xid_line("eth0: Link is Up - 10Gbps/Full").is_none());
        assert!(correlate_nvidia_xid_line("").is_none());
    }
}
