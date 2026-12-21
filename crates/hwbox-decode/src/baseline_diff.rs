//! Incremental baseline delta engine (`api diagnostics --since-baseline <file>`).
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`) with zero OS I/O. Parses either a full
//! `hwbox api diagnostics --api 1` [`hwbox_proto::api::ApiEnvelope`] or a standalone
//! (or partial/minimal) [`DiagnosticsSummaryV1`] JSON document, extracts deterministic
//! per-domain hardware/kernel counters, detects host reboots and counter resets/wraparounds
//! without underflow, separates window-new anomalies from preexisting historical carry-over
//! faults, and flags newly degraded collectors.

use std::collections::{BTreeMap, BTreeSet};

use hwbox_proto::baseline_delta::{
    BaselineDeltaV1, CollectorDeltaEntryV1, CounterDeltaStatus, CounterDeltaV1, DeltaFaultEntryV1,
    FaultDeltaKind,
};
use hwbox_proto::diagnostics::{
    CollectorHealth, CollectorHealthStatus, DiagnosticCategory, DiagnosticFault, DiagnosticScope,
    DiagnosticSeverity, DiagnosticsSummaryV1,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Normalized baseline snapshot extracted from an `ApiEnvelope` or standalone diagnostics JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineSnapshotInput {
    #[serde(default)]
    pub generated_at: Option<String>,
    #[serde(default)]
    pub boot_id: Option<String>,
    #[serde(default)]
    pub uptime_s: Option<u64>,
    #[serde(default)]
    pub collectors: BTreeMap<String, CollectorHealth>,
    #[serde(default)]
    pub fault_timeline: Vec<DiagnosticFault>,
    #[serde(default)]
    pub raw_counters: BTreeMap<String, u64>,
}

impl BaselineSnapshotInput {
    /// Construct a [`BaselineSnapshotInput`] directly from an in-memory [`DiagnosticsSummaryV1`].
    pub fn from_summary(summary: &DiagnosticsSummaryV1) -> Self {
        let boot_id = current_boot_id_from_summary(summary);
        let generated_at = normalize_opt_str(Some(summary.generated_at.as_str()));
        Self {
            generated_at,
            boot_id,
            uptime_s: summary.host_resources.uptime_s,
            collectors: summary.collectors.clone(),
            fault_timeline: summary.fault_timeline.clone(),
            raw_counters: BTreeMap::new(),
        }
    }
}

impl From<&DiagnosticsSummaryV1> for BaselineSnapshotInput {
    fn from(summary: &DiagnosticsSummaryV1) -> Self {
        Self::from_summary(summary)
    }
}

#[derive(Deserialize)]
struct TolerantCollectorHealth {
    status: CollectorHealthStatus,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    duration_ms: u64,
    #[serde(default)]
    records_found: u64,
    #[serde(default)]
    collector_status: Option<String>,
}

fn default_fault_scope() -> DiagnosticScope {
    DiagnosticScope::CurrentBoot
}

fn default_fault_count() -> u64 {
    1
}

#[derive(Deserialize)]
struct TolerantDiagnosticFault {
    id: String,
    category: DiagnosticCategory,
    severity: DiagnosticSeverity,
    #[serde(default = "default_fault_scope")]
    scope: DiagnosticScope,
    #[serde(default)]
    boot_id: Option<String>,
    #[serde(default)]
    boot_offset: Option<i32>,
    #[serde(default)]
    source: String,
    #[serde(default)]
    corroborating_sources: Vec<String>,
    #[serde(default)]
    first_seen_at: Option<String>,
    #[serde(default)]
    last_seen_at: Option<String>,
    #[serde(default = "default_fault_count")]
    count: u64,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    raw_excerpt: String,
    #[serde(default)]
    probable_cause: String,
    #[serde(default)]
    suggested_action: String,
}

/// Parse a baseline diagnostics JSON document tolerantly.
///
/// Accepts:
/// 1. `hwbox api diagnostics --api 1` `ApiEnvelope` JSON
///    (`{"api":1,"action":"diagnostics","ok":true,"data":{...}}`), rejecting `ok: false`,
///    wrong `action`, or non-object `data` with a descriptive error.
/// 2. Standalone `DiagnosticsSummaryV1` JSON (`{"schema_version":"diagnostics-v1",...}`).
/// 3. Partial/minimal baseline JSON fixtures missing optional fields such as `boot_history`,
///    `host_resources.uptime_s`, or `collectors`.
pub fn parse_baseline_json(raw: &[u8]) -> Result<BaselineSnapshotInput, String> {
    let stripped = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw);
    if stripped.iter().all(|b| b.is_ascii_whitespace()) {
        return Err("baseline JSON input is empty".to_string());
    }

    let root: Value =
        serde_json::from_slice(stripped).map_err(|e| format!("invalid baseline JSON: {e}"))?;
    let root_obj = root
        .as_object()
        .ok_or_else(|| "baseline JSON root must be a JSON object".to_string())?;

    let payload_obj = unwrap_envelope_or_standalone(root_obj)?;
    extract_snapshot_from_payload(payload_obj)
}

fn unwrap_envelope_or_standalone(
    root_obj: &Map<String, Value>,
) -> Result<&Map<String, Value>, String> {
    let is_envelope = root_obj.contains_key("ok")
        || root_obj.contains_key("api")
        || root_obj.contains_key("action");

    if !is_envelope {
        return Ok(root_obj);
    }

    if let Some(api_val) = root_obj.get("api") {
        let Some(ver) = api_val.as_u64() else {
            return Err("baseline API envelope field 'api' must be a positive integer".to_string());
        };
        if ver == 0 {
            return Err("baseline API envelope field 'api' must be >= 1".to_string());
        }
    }

    let ok_val = root_obj
        .get("ok")
        .ok_or_else(|| "baseline API envelope missing required boolean field 'ok'".to_string())?;
    let ok = ok_val
        .as_bool()
        .ok_or_else(|| "baseline API envelope field 'ok' must be a boolean".to_string())?;
    if !ok {
        let detail = root_obj
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(|m| format!(": {m}"))
            .unwrap_or_default();
        return Err(format!(
            "baseline API envelope rejected because ok=false{detail}"
        ));
    }

    let action_val = root_obj
        .get("action")
        .ok_or_else(|| "baseline API envelope missing required field 'action'".to_string())?;
    let action = action_val
        .as_str()
        .ok_or_else(|| "baseline API envelope field 'action' must be a string".to_string())?;
    if action != "diagnostics" {
        return Err(format!(
            "baseline API envelope has unsupported action '{action}' (expected 'diagnostics')"
        ));
    }

    let data_val = root_obj
        .get("data")
        .ok_or_else(|| "baseline API envelope missing required 'data' payload".to_string())?;
    data_val
        .as_object()
        .ok_or_else(|| "baseline API envelope 'data' payload must be a JSON object".to_string())
}

fn extract_snapshot_from_payload(
    obj: &Map<String, Value>,
) -> Result<BaselineSnapshotInput, String> {
    if let Some(sv_val) = obj.get("schema_version") {
        if !sv_val.is_null() {
            let sv = sv_val
                .as_str()
                .ok_or_else(|| "baseline field 'schema_version' must be a string".to_string())?;
            if !sv.starts_with("diagnostics-") {
                return Err(format!(
                    "unsupported baseline schema_version '{sv}' (expected 'diagnostics-v1')"
                ));
            }
        }
    }

    let generated_at = parse_optional_string(obj.get("generated_at"), "generated_at")?;

    let host_resources = match obj.get("host_resources") {
        None | Some(Value::Null) => None,
        Some(Value::Object(hr)) => Some(hr),
        Some(_) => {
            return Err("baseline field 'host_resources' must be a JSON object".to_string());
        }
    };

    let boot_id_hr = match host_resources {
        Some(hr) => parse_optional_string(hr.get("boot_id"), "host_resources.boot_id")?,
        None => None,
    };
    let boot_id_top = parse_optional_string(obj.get("boot_id"), "boot_id")?;
    let boot_id_hist = extract_current_boot_id_from_history_value(obj.get("boot_history"))?;
    let boot_id = boot_id_hr.or(boot_id_top).or(boot_id_hist);

    let uptime_hr = match host_resources {
        Some(hr) => parse_optional_u64(hr.get("uptime_s"), "host_resources.uptime_s")?,
        None => None,
    };
    let uptime_top = parse_optional_u64(obj.get("uptime_s"), "uptime_s")?;
    let uptime_s = uptime_hr.or(uptime_top);

    let mut collectors = BTreeMap::new();
    match obj.get("collectors") {
        None | Some(Value::Null) => {}
        Some(Value::Object(map)) => {
            for (name, val) in map {
                let parsed: TolerantCollectorHealth = serde_json::from_value(val.clone())
                    .map_err(|e| format!("invalid baseline collector entry '{name}': {e}"))?;
                collectors.insert(
                    name.clone(),
                    CollectorHealth {
                        status: parsed.status,
                        detail: parsed.detail,
                        duration_ms: parsed.duration_ms,
                        records_found: parsed.records_found,
                        collector_status: parsed.collector_status,
                    },
                );
            }
        }
        Some(_) => return Err("baseline field 'collectors' must be a JSON object".to_string()),
    }

    let mut fault_timeline = Vec::new();
    match obj.get("fault_timeline") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for (idx, item) in items.iter().enumerate() {
                let parsed: TolerantDiagnosticFault = serde_json::from_value(item.clone())
                    .map_err(|e| format!("invalid baseline fault_timeline[{idx}]: {e}"))?;
                if parsed.id.trim().is_empty() {
                    return Err(format!("baseline fault_timeline[{idx}] has an empty 'id'"));
                }
                fault_timeline.push(DiagnosticFault {
                    id: parsed.id,
                    category: parsed.category,
                    severity: parsed.severity,
                    scope: parsed.scope,
                    boot_id: normalize_opt_str(parsed.boot_id.as_deref()),
                    boot_offset: parsed.boot_offset,
                    source: parsed.source,
                    corroborating_sources: parsed.corroborating_sources,
                    first_seen_at: parsed.first_seen_at,
                    last_seen_at: parsed.last_seen_at,
                    count: parsed.count,
                    summary: parsed.summary,
                    raw_excerpt: parsed.raw_excerpt,
                    probable_cause: parsed.probable_cause,
                    suggested_action: parsed.suggested_action,
                });
            }
        }
        Some(_) => return Err("baseline field 'fault_timeline' must be a JSON array".to_string()),
    }

    let mut raw_counters = BTreeMap::new();
    let counters_val = obj.get("raw_counters").or_else(|| obj.get("counters"));
    match counters_val {
        None | Some(Value::Null) => {}
        Some(Value::Object(map)) => {
            for (metric, val) in map {
                let Some(n) = val.as_u64() else {
                    return Err(format!(
                        "baseline counter '{metric}' must be an unsigned integer"
                    ));
                };
                raw_counters.insert(metric.clone(), n);
            }
        }
        Some(_) => {
            return Err("baseline field 'raw_counters' must be a JSON object".to_string());
        }
    }

    Ok(BaselineSnapshotInput {
        generated_at,
        boot_id,
        uptime_s,
        collectors,
        fault_timeline,
        raw_counters,
    })
}

fn parse_optional_string(val: Option<&Value>, field: &str) -> Result<Option<String>, String> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(normalize_opt_str(Some(s.as_str()))),
        Some(_) => Err(format!("baseline field '{field}' must be a string")),
    }
}

fn parse_optional_u64(val: Option<&Value>, field: &str) -> Result<Option<u64>, String> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("baseline field '{field}' must be an unsigned integer")),
    }
}

fn extract_current_boot_id_from_history_value(
    val: Option<&Value>,
) -> Result<Option<String>, String> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            for item in items {
                let Some(entry) = item.as_object() else {
                    continue;
                };
                if entry.get("boot_offset").and_then(Value::as_i64) == Some(0) {
                    if let Some(bid) = entry
                        .get("boot_id")
                        .and_then(Value::as_str)
                        .and_then(|s| normalize_opt_str(Some(s)))
                    {
                        return Ok(Some(bid));
                    }
                }
            }
            Ok(None)
        }
        Some(_) => Err("baseline field 'boot_history' must be a JSON array".to_string()),
    }
}

fn normalize_opt_str(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn current_boot_id_from_summary(summary: &DiagnosticsSummaryV1) -> Option<String> {
    normalize_opt_str(summary.host_resources.boot_id.as_deref()).or_else(|| {
        summary
            .boot_history
            .iter()
            .find(|b| b.boot_offset == 0)
            .and_then(|b| normalize_opt_str(b.boot_id.as_deref()))
    })
}

/// Extract normalized, deterministic per-domain hardware and kernel fault counters from a
/// diagnostic fault timeline.
///
/// Covers all canonical domains:
/// - `mce` (mcelog, rasdaemon MCE, syslog MCE, kernel taint `M`, BMC CATERR/IERR)
/// - `edac_ce` / `edac_ue`
/// - `pcie_aer_correctable` / `pcie_aer_nonfatal` / `pcie_aer_fatal` / `pcie_link_down`
/// - `nvidia_ecc` / `nvidia_xid` / `nvidia_remapped_rows`
/// - `amd_gpu_ras_ce` / `amd_gpu_ras_ue` / `amd_gpu_reset`
/// - `disk_reallocated` / `disk_media_errors` / `disk_smart_faults`
/// - `thermal_throttle` / `power_limit_throttle`
/// - `stability_faults` / `oom_kills`
pub fn extract_hardware_counters(faults: &[DiagnosticFault]) -> BTreeMap<String, u64> {
    let mut counters: BTreeMap<String, u64> = BTreeMap::new();

    for fault in faults {
        if fault.count == 0 {
            continue;
        }
        if let Some(metric) = classify_fault_metric(fault) {
            let entry = counters.entry(metric.to_string()).or_insert(0);
            *entry = entry.saturating_add(fault.count);
        }
    }

    counters
}

fn classify_fault_metric(fault: &DiagnosticFault) -> Option<&'static str> {
    let src = fault.source.trim().to_ascii_lowercase();
    let sum = fault.summary.to_ascii_lowercase();
    let exc = fault.raw_excerpt.to_ascii_lowercase();

    // 1. OOM killer / memory exhaustion
    if (fault.category == DiagnosticCategory::ResourceExhaustion
        && (sum.contains("oom") || sum.contains("out of memory") || exc.contains("oom")))
        || sum.contains("oom-killer")
        || sum.contains("oom killer")
        || sum.contains("oom-kill")
        || sum.contains("out of memory: kill")
        || exc.contains("invoked oom-killer")
        || exc.contains("oom-kill:")
    {
        return Some("oom_kills");
    }

    // 2. Thermal throttling (precedes MCE because Linux logs `mce: CPU0: Package temperature above threshold`)
    if fault.category == DiagnosticCategory::ThermalThrottle {
        return Some("thermal_throttle");
    }

    // 3. Power limit / PROCHOT / PSU power events (also precedes MCE)
    if fault.category == DiagnosticCategory::PowerLimit {
        return Some("power_limit_throttle");
    }

    // 4. AMD GPU RAS / Reset / PCIe Link / Persistent VRAM Bad Pages
    //    (precedes host EDAC/ECC so GPU UMC ECC never collides with host DRAM EDAC)
    let is_amd_gpu = src.contains("amd_gpu")
        || src.contains("amdgpu")
        || src.contains("rocm")
        || sum.contains("amdgpu")
        || sum.contains("amd gpu")
        || exc.contains("amdgpu");
    if is_amd_gpu {
        if sum.contains("pcie link")
            || sum.contains("link downgraded")
            || sum.contains("link down")
            || sum.contains("link_down")
            || exc.contains("cur_speed=")
        {
            return Some("pcie_link_down");
        }
        if sum.contains("vram_bad_pages")
            || sum.contains("bad page")
            || sum.contains("bad_pages")
            || exc.contains("gpu_vram_bad_pages")
        {
            return Some("amd_gpu_vram_bad_pages");
        }
        let is_explicit_ras = sum.contains("ras")
            || sum.contains("umc")
            || sum.contains("ecc")
            || exc.contains("umc_err_count")
            || exc.contains("_err_count");
        let is_reset = sum.contains("gpu reset")
            || sum.contains("gpu_reset")
            || sum.contains("reset_count")
            || sum.contains("reset count")
            || (sum.contains("ring ") && sum.contains("timeout"))
            || (!is_explicit_ras
                && (sum.contains("reset")
                    || exc.contains("gpu_reset_count")
                    || exc.contains("gpu reset")));
        if is_reset && !is_explicit_ras {
            return Some("amd_gpu_reset");
        }
        if is_explicit_ras || fault.category == DiagnosticCategory::HardwareError {
            return Some(classify_amd_gpu_ras_severity(&sum, &exc, fault.severity));
        }
        if sum.contains("reset") || exc.contains("reset") {
            return Some("amd_gpu_reset");
        }
    }

    // 5. NVIDIA GPU Xid / Remapped Rows / ECC (precedes host EDAC/ECC)
    let is_nvidia = src.contains("nvidia")
        || src.contains("nvml")
        || src == "dmesg_xid"
        || sum.contains("nvidia")
        || sum.contains("nvrm:")
        || exc.contains("nvrm:");
    if is_nvidia {
        if src == "dmesg_xid"
            || sum.contains("xid")
            || sum.contains("fallen off the bus")
            || exc.contains("nvrm: xid")
            || exc.contains("nvrm: sxid")
            || exc.contains("fallen off the bus")
        {
            return Some("nvidia_xid");
        }
        if sum.contains("row remapping")
            || sum.contains("remapped row")
            || sum.contains("remapped_row")
            || exc.contains("remapped_uncorr")
            || exc.contains("remapped_rows")
        {
            return Some("nvidia_remapped_rows");
        }
        if sum.contains("ecc")
            || sum.contains("retired")
            || exc.contains("ecc_")
            || exc.contains("retired_pages")
        {
            return Some("nvidia_ecc");
        }
    }

    // 6. PCIe Link Down / DPC / Surprise Down (precedes generic PCIe AER)
    let mentions_pcie = src.contains("pcie")
        || sum.contains("pcie")
        || sum.contains("pci ")
        || exc.contains("pcie")
        || exc.contains("pciehp");
    if sum.contains("pcie link down")
        || sum.contains("link down")
        || sum.contains("link_down")
        || sum.contains("dpc containment")
        || sum.contains("downstream port containment")
        || sum.contains("surprise down")
        || exc.contains("dpc: containment")
        || exc.contains("surprise down")
        || (mentions_pcie && exc.contains("link down"))
    {
        return Some("pcie_link_down");
    }

    // 7. PCIe AER (fatal / nonfatal / correctable)
    let is_pcie_aer = src.contains("pcie_aer")
        || src == "pcie"
        || sum.contains("pcie aer")
        || sum.contains("pcie bus error")
        || sum.contains("pcie error")
        || exc.contains("aer_dev_")
        || exc.contains("table=aer_event")
        || exc.contains("pcie bus error")
        || ((src == "bmc_sel" || src.contains("ipmi"))
            && (sum.contains("pcie")
                || sum.contains("pci error")
                || sum.contains("pci serr")
                || sum.contains("pci perr")
                || sum.contains("bus fatal")
                || sum.contains("bus correctable")
                || exc.contains("bus fatal")
                || exc.contains("bus correctable")));
    if is_pcie_aer {
        return Some(classify_pcie_aer_metric(&sum, &exc, fault.severity));
    }

    // 8. Explicit CPU MCE / MCA / kernel taint M / BMC CATERR & IERR (precedes host EDAC)
    let is_kernel_taint_mce = src == "kernel_taint"
        && (fault.category == DiagnosticCategory::HardwareError
            || sum.contains("machine_check")
            || sum.contains("machine check")
            || exc.contains("machine_check"));
    if src == "mcelog"
        || is_kernel_taint_mce
        || exc.contains("table=mce_record")
        || sum.starts_with("mce ")
        || sum.contains("machine check")
        || sum.contains("machine_check")
        || sum.contains("caterr")
        || sum.contains("ierr")
        || sum.contains("mcerr")
        || exc.contains("caterr")
        || exc.contains("ierr")
        || exc.contains("mcerr")
        || has_word(&sum, "mce")
        || has_word(&sum, "mca")
    {
        return Some("mce");
    }

    // 9. Host memory EDAC / DRAM ECC / HWPoison
    let is_edac = src.contains("edac")
        || sum.contains("edac")
        || sum.contains("hwpoison")
        || sum.contains("memory_failure")
        || exc.contains("table=mc_event")
        || exc.contains("table=memory_failure_event")
        || sum.contains("memory ecc")
        || sum.contains("ecc error")
        || sum.contains("uncorrectable ecc")
        || sum.contains("correctable ecc")
        || sum.contains("uncorrected ecc")
        || sum.contains("corrected ecc")
        || sum.contains("memory parity")
        || sum.contains("dimm");
    if is_edac {
        return Some(classify_edac_metric(&sum, &exc, fault.severity));
    }

    // 10. Generic MCE / Hardware Error lines from kernel/syslog/ACPI BERT
    if sum.contains("hardware error")
        && (exc.contains("[hardware error]")
            || has_word(&exc, "mce")
            || has_word(&exc, "mca")
            || matches!(
                src.as_str(),
                "journald_current_boot"
                    | "journald_prev_boot"
                    | "syslog_rotated"
                    | "kmsg"
                    | "dmesg"
                    | "acpi_bert"
            ))
    {
        return Some("mce");
    }

    // 11. Storage / Disk SMART, Reallocated Sectors, and Media/I/O Errors
    //     (Leave NVMe `unsafe_shutdowns` under StabilityFault so it maps to `stability_faults`.)
    if !(fault.category == DiagnosticCategory::StabilityFault
        && (sum.contains("unsafe_shutdown") || sum.contains("unsafe shutdown")))
    {
        let is_disk = src.contains("sata_smart")
            || src.contains("nvme_smart")
            || src.contains("smartctl")
            || src.contains("storage_smart")
            || src.contains("storage_block")
            || exc.contains("table=disk_errors")
            || sum.contains("smart")
            || sum.contains("reallocated")
            || sum.contains("media_errors")
            || sum.contains("media error")
            || sum.contains("medium error")
            || sum.contains("block device i/o")
            || sum.contains("storage i/o")
            || sum.contains("storage device")
            || sum.contains("nvme")
            || sum.contains("sas device");
        if is_disk {
            return Some(classify_disk_metric(&src, &sum, &exc));
        }
    }

    // 12. Stability faults (kernel panic, oops, pstore, kdump, lockups, RCU stalls, unclean reboot)
    if fault.category == DiagnosticCategory::StabilityFault {
        return Some("stability_faults");
    }

    // 13. Text-only fallback for thermal / power when caller used another category
    if sum.contains("thermal throttle") || sum.contains("thermal throttling") {
        return Some("thermal_throttle");
    }
    if sum.contains("power limit") || sum.contains("power_limit") {
        return Some("power_limit_throttle");
    }

    None
}

fn classify_amd_gpu_ras_severity(
    sum: &str,
    exc: &str,
    severity: DiagnosticSeverity,
) -> &'static str {
    if is_uncorrectable_text(sum)
        || sum.contains("bad page")
        || sum.contains("bad_pages")
        || sum.contains("fatal")
    {
        return "amd_gpu_ras_ue";
    }
    if is_correctable_text(sum) {
        return "amd_gpu_ras_ce";
    }
    if let Some(ue) = extract_labeled_u64(exc, "ue") {
        if ue > 0 {
            return "amd_gpu_ras_ue";
        }
    }
    if let Some(ce) = extract_labeled_u64(exc, "ce") {
        if ce > 0 {
            return "amd_gpu_ras_ce";
        }
    }
    if is_uncorrectable_text(exc) || exc.contains("bad_pages") {
        return "amd_gpu_ras_ue";
    }
    if is_correctable_text(exc) {
        return "amd_gpu_ras_ce";
    }
    if severity == DiagnosticSeverity::Critical {
        "amd_gpu_ras_ue"
    } else {
        "amd_gpu_ras_ce"
    }
}

fn classify_pcie_aer_metric(sum: &str, exc: &str, severity: DiagnosticSeverity) -> &'static str {
    // Check explicit sysfs counter filenames first for 100% accuracy.
    if exc.contains("aer_dev_nonfatal") {
        return "pcie_aer_nonfatal";
    }
    if exc.contains("aer_dev_fatal") {
        return "pcie_aer_fatal";
    }
    if exc.contains("aer_dev_correctable") {
        return "pcie_aer_correctable";
    }

    // Summary inspection: check non-fatal before fatal, and uncorrected before corrected.
    if let Some(metric) = classify_aer_text(sum) {
        return metric;
    }
    if let Some(metric) = classify_aer_text(exc) {
        return metric;
    }

    if severity == DiagnosticSeverity::Critical {
        "pcie_aer_nonfatal"
    } else {
        "pcie_aer_correctable"
    }
}

fn classify_aer_text(text: &str) -> Option<&'static str> {
    if text.contains("non-fatal") || text.contains("nonfatal") {
        return Some("pcie_aer_nonfatal");
    }
    if text.contains("fatal") {
        return Some("pcie_aer_fatal");
    }
    if text.contains("uncorrected") || text.contains("uncorrectable") {
        return Some("pcie_aer_nonfatal");
    }
    if text.contains("corrected") || text.contains("correctable") {
        return Some("pcie_aer_correctable");
    }
    None
}

fn classify_edac_metric(sum: &str, exc: &str, severity: DiagnosticSeverity) -> &'static str {
    if is_uncorrectable_text(sum)
        || sum.contains("hwpoison")
        || sum.contains("memory_failure")
        || sum.contains("memory parity")
        || sum.contains("scrub fail")
    {
        return "edac_ue";
    }
    if is_correctable_text(sum) {
        return "edac_ce";
    }
    if let Some(ue) =
        extract_labeled_u64(exc, "ue_count").or_else(|| extract_labeled_u64(exc, "ue"))
    {
        if ue > 0 {
            return "edac_ue";
        }
    }
    if let Some(ce) =
        extract_labeled_u64(exc, "ce_count").or_else(|| extract_labeled_u64(exc, "ce"))
    {
        if ce > 0 {
            return "edac_ce";
        }
    }
    if is_uncorrectable_text(exc)
        || exc.contains("hwpoison")
        || exc.contains("memory_failure")
        || exc.contains("memory parity")
    {
        return "edac_ue";
    }
    if is_correctable_text(exc) {
        return "edac_ce";
    }
    if severity == DiagnosticSeverity::Critical {
        "edac_ue"
    } else {
        "edac_ce"
    }
}

fn classify_disk_metric(src: &str, sum: &str, exc: &str) -> &'static str {
    // Check `summary` first so fields like `reallocated=0` or `media_errors=0` inside
    // `SMART overall health FAILED` / `critical_warning` raw_excerpts never misclassify.
    if sum.contains("reallocated") {
        return "disk_reallocated";
    }
    if sum.contains("media_errors")
        || sum.contains("media error")
        || sum.contains("medium error")
        || sum.contains("pending=")
        || sum.contains("pending sector")
        || sum.contains("offline_uncorrectable")
        || sum.contains("uncorrectable sector")
        || sum.contains("grown_defects")
        || sum.contains("uncorr_rd")
        || sum.contains("uncorr_wr")
        || sum.contains("block device i/o error")
        || sum.contains("storage i/o or media error")
    {
        return "disk_media_errors";
    }
    if sum.contains("smart")
        || sum.contains("endurance")
        || sum.contains("critical_warning")
        || sum.contains("self-test")
        || sum.contains("udma_crc")
        || src.contains("smart")
    {
        return "disk_smart_faults";
    }
    if exc.contains("reallocated_sector_ct") {
        return "disk_reallocated";
    }
    if exc.contains("table=disk_errors")
        || exc.contains("media error")
        || exc.contains("medium error")
        || exc.contains("blk_update_request")
        || exc.contains("i/o error")
    {
        return "disk_media_errors";
    }
    "disk_smart_faults"
}

fn is_uncorrectable_text(text: &str) -> bool {
    text.contains("uncorrectable")
        || text.contains("uncorrected")
        || text.contains("multi-bit")
        || text.contains("multibit")
        || has_word(text, "ue")
        || text.contains("ue_count=")
}

fn is_correctable_text(text: &str) -> bool {
    !is_uncorrectable_text(text)
        && (text.contains("correctable")
            || text.contains("corrected")
            || text.contains("single-bit")
            || text.contains("singlebit")
            || has_word(text, "ce")
            || text.contains("ce_count="))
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

fn extract_labeled_u64(haystack: &str, key: &str) -> Option<u64> {
    let bytes = haystack.as_bytes();
    let klen = key.len();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(key) {
        let idx = start + rel;
        let before_ok =
            idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        let after_key = idx + klen;
        if before_ok && after_key < bytes.len() {
            let mut pos = after_key;
            while pos < bytes.len() && bytes[pos] == b' ' {
                pos += 1;
            }
            if pos < bytes.len() && (bytes[pos] == b'=' || bytes[pos] == b':') {
                pos += 1;
                while pos < bytes.len() && bytes[pos] == b' ' {
                    pos += 1;
                }
                let digit_start = pos;
                while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                    pos += 1;
                }
                if pos > digit_start {
                    if let Ok(val) = haystack[digit_start..pos].parse::<u64>() {
                        return Some(val);
                    }
                }
            }
        }
        start = idx + 1;
    }
    None
}

/// Returns `true` for hardware counters whose kernel/sysfs values reset to zero across a host reboot.
fn is_boot_volatile_metric(metric: &str) -> bool {
    metric == "mce"
        || metric.starts_with("edac_")
        || metric.starts_with("pcie_aer_")
        || metric == "thermal_throttle"
        || metric == "power_limit_throttle"
        || metric == "amd_gpu_ras_ce"
        || metric == "amd_gpu_ras_ue"
        || metric == "amd_gpu_reset"
}

/// Compute a deterministic incremental delta comparing `current` against an earlier `baseline`.
pub fn compute_baseline_delta(
    baseline: &BaselineSnapshotInput,
    current: &DiagnosticsSummaryV1,
) -> BaselineDeltaV1 {
    let baseline_boot_id = normalize_opt_str(baseline.boot_id.as_deref());
    let current_boot_id = current_boot_id_from_summary(current);
    let mut notes: Vec<String> = Vec::new();

    // 1. Reboot detection: boot_id mismatch, or uptime decrease when boot_id is unavailable.
    let reboot_detected = match (&baseline_boot_id, &current_boot_id) {
        (Some(base_bid), Some(cur_bid)) => {
            let changed = !base_bid.eq_ignore_ascii_case(cur_bid);
            if changed {
                notes.push(format!(
                    "reboot detected: boot_id changed from '{base_bid}' to '{cur_bid}'"
                ));
            }
            changed
        }
        _ => match (baseline.uptime_s, current.host_resources.uptime_s) {
            (Some(base_up), Some(cur_up)) if cur_up < base_up => {
                notes.push(format!(
                    "reboot detected: uptime_s decreased from {base_up} to {cur_up}"
                ));
                true
            }
            _ => false,
        },
    };

    // 2. Hardware counter deltas (union of nonzero baseline and current metrics, sorted by metric).
    let mut base_counters = extract_hardware_counters(&baseline.fault_timeline);
    for (metric, &val) in &baseline.raw_counters {
        if val > 0 {
            base_counters
                .entry(metric.clone())
                .and_modify(|existing| *existing = (*existing).max(val))
                .or_insert(val);
        }
    }
    let cur_counters = extract_hardware_counters(&current.fault_timeline);

    let mut all_metrics: BTreeSet<String> = BTreeSet::new();
    for (m, &v) in &base_counters {
        if v > 0 {
            all_metrics.insert(m.clone());
        }
    }
    for (m, &v) in &cur_counters {
        if v > 0 {
            all_metrics.insert(m.clone());
        }
    }

    let mut counter_deltas: Vec<CounterDeltaV1> = Vec::with_capacity(all_metrics.len());
    for metric in all_metrics {
        let base = base_counters.get(&metric).copied().unwrap_or(0);
        let cur = cur_counters.get(&metric).copied().unwrap_or(0);
        if base == 0 && cur == 0 {
            continue;
        }

        let volatile_post_reboot = reboot_detected && is_boot_volatile_metric(&metric) && base > 0;

        let (delta, status) = if cur < base {
            notes.push(format!(
                "counter '{metric}' reset or wrapped ({base} -> {cur}); treating {cur} as post-reset delta"
            ));
            (cur, CounterDeltaStatus::ResetOrWrapped)
        } else if volatile_post_reboot {
            notes.push(format!(
                "boot-volatile counter '{metric}' reset across reboot (baseline={base}, current={cur}); treating {cur} as post-reboot delta"
            ));
            (cur, CounterDeltaStatus::ResetOrWrapped)
        } else if cur > base {
            (cur - base, CounterDeltaStatus::Increased)
        } else {
            (0, CounterDeltaStatus::Unchanged)
        };

        counter_deltas.push(CounterDeltaV1 {
            metric,
            baseline: base,
            current: cur,
            delta,
            status,
        });
    }

    // 3. Fault-level delta classification (2-pass match: exact ID, then fallback across reboots).
    let mut matched_baseline_idx_for_cur: Vec<Option<usize>> =
        vec![None; current.fault_timeline.len()];
    let mut baseline_consumed: Vec<bool> = vec![false; baseline.fault_timeline.len()];

    // Pass 1: exact `id` match.
    let mut base_by_id: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (idx, bf) in baseline.fault_timeline.iter().enumerate() {
        base_by_id.entry(bf.id.as_str()).or_default().push(idx);
    }
    for (cur_idx, cf) in current.fault_timeline.iter().enumerate() {
        if let Some(candidates) = base_by_id.get(cf.id.as_str()) {
            if let Some(&b_idx) = candidates.iter().find(|&&i| !baseline_consumed[i]) {
                matched_baseline_idx_for_cur[cur_idx] = Some(b_idx);
                baseline_consumed[b_idx] = true;
            }
        }
    }

    // Pass 2: fallback `(category, source, summary)` match when a reboot occurred across snapshots.
    if reboot_detected {
        let mut base_by_fallback: BTreeMap<(DiagnosticCategory, String, String), Vec<usize>> =
            BTreeMap::new();
        for (idx, bf) in baseline.fault_timeline.iter().enumerate() {
            if !baseline_consumed[idx] {
                let key = fault_fallback_key(bf);
                base_by_fallback.entry(key).or_default().push(idx);
            }
        }
        for (cur_idx, cf) in current.fault_timeline.iter().enumerate() {
            if matched_baseline_idx_for_cur[cur_idx].is_some() {
                continue;
            }
            let key = fault_fallback_key(cf);
            if let Some(candidates) = base_by_fallback.get(&key) {
                if let Some(&b_idx) = candidates.iter().find(|&&i| !baseline_consumed[i]) {
                    matched_baseline_idx_for_cur[cur_idx] = Some(b_idx);
                    baseline_consumed[b_idx] = true;
                }
            }
        }
    }

    let mut new_faults: Vec<DeltaFaultEntryV1> = Vec::new();
    let mut preexisting_faults: Vec<DeltaFaultEntryV1> = Vec::new();

    for (cur_idx, cf) in current.fault_timeline.iter().enumerate() {
        match matched_baseline_idx_for_cur[cur_idx] {
            None => {
                new_faults.push(DeltaFaultEntryV1 {
                    id: cf.id.clone(),
                    category: cf.category,
                    severity: cf.severity,
                    scope: cf.scope,
                    source: cf.source.clone(),
                    kind: FaultDeltaKind::NewFault,
                    baseline_count: 0,
                    current_count: cf.count,
                    delta_count: cf.count,
                    summary: cf.summary.clone(),
                });
            }
            Some(b_idx) => {
                let bf = &baseline.fault_timeline[b_idx];
                let post_reboot_current_boot =
                    reboot_detected && cf.scope == DiagnosticScope::CurrentBoot;
                if cf.severity > bf.severity {
                    let delta_count = if post_reboot_current_boot {
                        cf.count
                    } else {
                        cf.count.saturating_sub(bf.count)
                    };
                    new_faults.push(DeltaFaultEntryV1 {
                        id: cf.id.clone(),
                        category: cf.category,
                        severity: cf.severity,
                        scope: cf.scope,
                        source: cf.source.clone(),
                        kind: FaultDeltaKind::SeverityEscalated,
                        baseline_count: bf.count,
                        current_count: cf.count,
                        delta_count,
                        summary: cf.summary.clone(),
                    });
                } else if post_reboot_current_boot {
                    notes.push(format!(
                        "current-boot fault '{}' recurred after reboot (baseline={}, current={}); treating {} as post-reboot delta",
                        cf.id, bf.count, cf.count, cf.count
                    ));
                    new_faults.push(DeltaFaultEntryV1 {
                        id: cf.id.clone(),
                        category: cf.category,
                        severity: cf.severity,
                        scope: cf.scope,
                        source: cf.source.clone(),
                        kind: FaultDeltaKind::ResetOrWrapped,
                        baseline_count: bf.count,
                        current_count: cf.count,
                        delta_count: cf.count,
                        summary: cf.summary.clone(),
                    });
                } else if cf.count > bf.count {
                    new_faults.push(DeltaFaultEntryV1 {
                        id: cf.id.clone(),
                        category: cf.category,
                        severity: cf.severity,
                        scope: cf.scope,
                        source: cf.source.clone(),
                        kind: FaultDeltaKind::CountIncreased,
                        baseline_count: bf.count,
                        current_count: cf.count,
                        delta_count: cf.count - bf.count,
                        summary: cf.summary.clone(),
                    });
                } else if cf.count < bf.count {
                    notes.push(format!(
                        "fault '{}' count reset or wrapped ({} -> {}); treating {} as post-reset delta",
                        cf.id, bf.count, cf.count, cf.count
                    ));
                    new_faults.push(DeltaFaultEntryV1 {
                        id: cf.id.clone(),
                        category: cf.category,
                        severity: cf.severity,
                        scope: cf.scope,
                        source: cf.source.clone(),
                        kind: FaultDeltaKind::ResetOrWrapped,
                        baseline_count: bf.count,
                        current_count: cf.count,
                        delta_count: cf.count,
                        summary: cf.summary.clone(),
                    });
                } else {
                    preexisting_faults.push(DeltaFaultEntryV1 {
                        id: cf.id.clone(),
                        category: cf.category,
                        severity: cf.severity,
                        scope: cf.scope,
                        source: cf.source.clone(),
                        kind: FaultDeltaKind::Preexisting,
                        baseline_count: bf.count,
                        current_count: cf.count,
                        delta_count: 0,
                        summary: cf.summary.clone(),
                    });
                }
            }
        }
    }

    sort_delta_faults(&mut new_faults);
    sort_delta_faults(&mut preexisting_faults);

    let resolved_fault_ids: Vec<String> = baseline
        .fault_timeline
        .iter()
        .enumerate()
        .filter(|(idx, _)| !baseline_consumed[*idx])
        .map(|(_, bf)| bf.id.clone())
        .collect::<BTreeSet<String>>()
        .into_iter()
        .collect();

    // 4. Collector regressions (newly degraded collectors vs baseline).
    let mut collector_regressions: Vec<CollectorDeltaEntryV1> = Vec::new();
    for (name, cur_health) in &current.collectors {
        if !cur_health.status.is_degraded() {
            continue;
        }
        let baseline_status = baseline.collectors.get(name).map(|h| h.status);
        let was_degraded = matches!(baseline_status, Some(s) if s.is_degraded());
        if !was_degraded {
            collector_regressions.push(CollectorDeltaEntryV1 {
                collector: name.clone(),
                baseline_status,
                current_status: cur_health.status,
                detail: cur_health.detail.clone(),
            });
        }
    }

    let mut new_critical_count = 0u64;
    let mut new_warning_count = 0u64;
    let mut new_info_count = 0u64;
    for f in &new_faults {
        match f.severity {
            DiagnosticSeverity::Critical => new_critical_count += 1,
            DiagnosticSeverity::Warning => new_warning_count += 1,
            DiagnosticSeverity::Info => new_info_count += 1,
        }
    }

    let preexisting_fault_count = preexisting_faults.len() as u64;
    let has_new_anomalies = !new_faults.is_empty()
        || counter_deltas.iter().any(|c| c.delta > 0)
        || !collector_regressions.is_empty();

    BaselineDeltaV1 {
        baseline_generated_at: normalize_opt_str(baseline.generated_at.as_deref()),
        baseline_boot_id,
        current_boot_id,
        reboot_detected,
        has_new_anomalies,
        new_critical_count,
        new_warning_count,
        new_info_count,
        preexisting_fault_count,
        counter_deltas,
        new_faults,
        preexisting_faults,
        resolved_fault_ids,
        collector_regressions,
        notes,
    }
}

fn fault_fallback_key(fault: &DiagnosticFault) -> (DiagnosticCategory, String, String) {
    (
        fault.category,
        fault.source.trim().to_ascii_lowercase(),
        fault.summary.trim().to_string(),
    )
}

fn sort_delta_faults(entries: &mut [DeltaFaultEntryV1]) {
    entries.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.summary.cmp(&b.summary))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_proto::api::{ApiEnvelope, ApiErrorCode, ApiMode};
    use hwbox_proto::diagnostics::{
        BootHistoryEntry, HostResourcesV1, DEFAULT_COLLECTOR_TIMEOUT_MS, DEFAULT_SINCE_BOOTS,
        DEFAULT_SINCE_DAYS, DEFAULT_TOTAL_TIMEOUT_MS, DIAGNOSTICS_SCHEMA_VERSION,
    };
    use serde_json::json;

    #[allow(clippy::too_many_arguments)]
    fn make_fault(
        id: &str,
        category: DiagnosticCategory,
        severity: DiagnosticSeverity,
        scope: DiagnosticScope,
        source: &str,
        count: u64,
        summary: &str,
        raw_excerpt: &str,
    ) -> DiagnosticFault {
        DiagnosticFault {
            id: id.to_string(),
            category,
            severity,
            scope,
            boot_id: None,
            boot_offset: None,
            source: source.to_string(),
            corroborating_sources: Vec::new(),
            first_seen_at: None,
            last_seen_at: None,
            count,
            summary: summary.to_string(),
            raw_excerpt: raw_excerpt.to_string(),
            probable_cause: "synthetic test cause".to_string(),
            suggested_action: "synthetic test action".to_string(),
        }
    }

    fn make_summary(
        generated_at: &str,
        boot_id: Option<&str>,
        uptime_s: Option<u64>,
        collectors: BTreeMap<String, CollectorHealth>,
        fault_timeline: Vec<DiagnosticFault>,
    ) -> DiagnosticsSummaryV1 {
        let partial_degraded = collectors.values().any(|c| c.status.is_degraded());
        DiagnosticsSummaryV1 {
            schema_version: DIAGNOSTICS_SCHEMA_VERSION.to_string(),
            hwbox_version: hwbox_proto::PRODUCT_VERSION.to_string(),
            generated_at: generated_at.to_string(),
            history_included: true,
            since_boots: DEFAULT_SINCE_BOOTS,
            since_days: DEFAULT_SINCE_DAYS,
            collector_timeout_ms: DEFAULT_COLLECTOR_TIMEOUT_MS,
            total_timeout_ms: DEFAULT_TOTAL_TIMEOUT_MS,
            total_duration_ms: 42,
            partial_degraded,
            host_resources: HostResourcesV1 {
                total_mem_mib: 65_536,
                avail_mem_mib: 50_000,
                mem_source: "proc_meminfo_mem_available".to_string(),
                disk_path: "/".to_string(),
                total_disk_mib: 256_000,
                avail_disk_mib: 180_000,
                state_disk_path: None,
                state_avail_disk_mib: None,
                uptime_s,
                boot_id: boot_id.map(str::to_string),
                kernel_tainted: Some(0),
                kernel_taint_flags: Vec::new(),
            },
            collectors,
            boot_history: boot_id
                .map(|b| {
                    vec![BootHistoryEntry {
                        boot_offset: 0,
                        boot_id: Some(b.to_string()),
                        start_utc: Some("2026-12-20T00:00:00Z".to_string()),
                        end_utc: None,
                        clean_shutdown: None,
                        source: "proc_boot_id".to_string(),
                    }]
                })
                .unwrap_or_default(),
            fault_timeline,
            since_utc: None,
            until_utc: None,
            requested_collectors: Vec::new(),
            skipped_collectors: Vec::new(),
            correlation_id: None,
            context: None,
            baseline_delta: None,
        }
    }

    fn counter_entry<'a>(delta: &'a BaselineDeltaV1, metric: &str) -> &'a CounterDeltaV1 {
        delta
            .counter_deltas
            .iter()
            .find(|c| c.metric == metric)
            .unwrap_or_else(|| panic!("expected counter_delta for metric '{metric}'"))
    }

    #[test]
    fn clean_window_identical_baseline_and_current_has_no_new_anomalies() {
        let mut collectors = BTreeMap::new();
        collectors.insert(
            "edac_sysfs".to_string(),
            CollectorHealth::ok("2 mc scanned", 4, 1),
        );
        collectors.insert(
            "bmc_sel".to_string(),
            CollectorHealth::with_metrics(
                CollectorHealthStatus::PermissionDenied,
                "EACCES opening /dev/ipmi0",
                3,
                0,
            ),
        );

        let existing_fault = make_fault(
            "flt_0000000000000101",
            DiagnosticCategory::HardwareError,
            DiagnosticSeverity::Warning,
            DiagnosticScope::CurrentBoot,
            "edac_sysfs",
            4,
            "EDAC corrected ECC errors on mc0 (CE=4)",
            "edac/mc0 ce_count=4 [DIMM_A1=4]",
        );

        let base_summary = make_summary(
            "2026-12-20T01:00:00Z",
            Some("11111111-2222-3333-4444-555555555555"),
            Some(3600),
            collectors.clone(),
            vec![existing_fault.clone()],
        );
        let cur_summary = make_summary(
            "2026-12-20T02:00:00Z",
            Some("11111111-2222-3333-4444-555555555555"),
            Some(7200),
            collectors,
            vec![existing_fault],
        );

        let baseline = BaselineSnapshotInput::from_summary(&base_summary);
        let delta = compute_baseline_delta(&baseline, &cur_summary);

        assert!(!delta.reboot_detected);
        assert!(!delta.has_new_anomalies);
        assert_eq!(delta.new_critical_count, 0);
        assert_eq!(delta.new_warning_count, 0);
        assert_eq!(delta.new_info_count, 0);
        assert_eq!(delta.preexisting_fault_count, 1);
        assert!(delta.new_faults.is_empty());
        assert_eq!(delta.preexisting_faults.len(), 1);
        assert_eq!(
            delta.preexisting_faults[0].kind,
            FaultDeltaKind::Preexisting
        );
        assert_eq!(delta.preexisting_faults[0].delta_count, 0);
        assert!(delta.resolved_fault_ids.is_empty());
        assert!(
            delta.collector_regressions.is_empty(),
            "already-degraded collector must not be reported as a new regression"
        );
        let edac = counter_entry(&delta, "edac_ce");
        assert_eq!(edac.baseline, 4);
        assert_eq!(edac.current, 4);
        assert_eq!(edac.delta, 0);
        assert_eq!(edac.status, CounterDeltaStatus::Unchanged);
        assert!(delta.notes.is_empty());
    }

    #[test]
    fn extracts_and_diffs_all_hardware_domains_accurately() {
        let base_faults = vec![
            make_fault(
                "flt_pre_edac_ce",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "edac_sysfs",
                3,
                "EDAC corrected ECC errors on mc0 (CE=3)",
                "edac/mc0 ce_count=3 [DIMM_A1=3]",
            ),
            make_fault(
                "flt_pre_disk_re",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::FirmwarePersistent,
                "sata_smart",
                2,
                "Storage device sda SMART reallocated_sectors=2",
                "dev=sda Reallocated_Sector_Ct=2",
            ),
            make_fault(
                "flt_pre_unchanged",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::FirmwarePersistent,
                "nvme_smart",
                1,
                "NVMe nvme0n1 SMART critical_warning=0x04",
                "nvme=nvme0n1 critical_warning=0x04 avail_spare=Some(10)% pct_used=Some(90)% media_errors=0",
            ),
            make_fault(
                "flt_resolved_old",
                DiagnosticCategory::StabilityFault,
                DiagnosticSeverity::Warning,
                DiagnosticScope::PreviousBoot,
                "wtmp_reboot",
                1,
                "Unclean shutdown / unexpected reboot detected on boot offset -1",
                "boot_offset=-1 clean_shutdown=false",
            ),
        ];

        let cur_faults = vec![
            // Preexisting EDAC CE increased from 3 -> 8 (+5)
            make_fault(
                "flt_pre_edac_ce",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "edac_sysfs",
                8,
                "EDAC corrected ECC errors on mc0 (CE=8)",
                "edac/mc0 ce_count=8 [DIMM_A1=8]",
            ),
            // Preexisting disk reallocated increased 2 -> 12 and escalated Warning -> Critical
            make_fault(
                "flt_pre_disk_re",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::FirmwarePersistent,
                "sata_smart",
                12,
                "Storage device sda SMART reallocated_sectors=12",
                "dev=sda Reallocated_Sector_Ct=12",
            ),
            // Unchanged SMART critical_warning (stays preexisting, classified as disk_smart_faults, NOT disk_media_errors)
            make_fault(
                "flt_pre_unchanged",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::FirmwarePersistent,
                "nvme_smart",
                1,
                "NVMe nvme0n1 SMART critical_warning=0x04",
                "nvme=nvme0n1 critical_warning=0x04 avail_spare=Some(10)% pct_used=Some(90)% media_errors=0",
            ),
            // New MCE (mcelog + kernel taint M + BMC CATERR)
            make_fault(
                "flt_new_mce_1",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::PreInstallHistory,
                "mcelog",
                2,
                "mcelog Intel UE MCA (memory)",
                "MCE 0 BANK 4 status=0xfe00000000010090",
            ),
            make_fault(
                "flt_new_mce_taint",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::CurrentBoot,
                "kernel_taint",
                1,
                "Kernel tainted with hardware/crash flag(s): M:machine_check",
                "/proc/sys/kernel/tainted=16 flags=[M:machine_check]",
            ),
            make_fault(
                "flt_new_mce_bmc",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::FirmwarePersistent,
                "bmc_sel",
                1,
                "BMC SEL [Processor]: CATERR / IERR asserted",
                "SEL #0010 | Processor | IERR",
            ),
            // New EDAC UE
            make_fault(
                "flt_new_edac_ue",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::CurrentBoot,
                "edac_sysfs",
                2,
                "EDAC uncorrectable ECC errors on mc1 (UE=2)",
                "edac/mc1 ue_count=2 [DIMM_B1=2]",
            ),
            // New PCIe AER correctable, nonfatal, fatal, link down
            make_fault(
                "flt_new_aer_cor",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "pcie_aer_sysfs",
                7,
                "PCIe AER corrected errors on 0000:3b:00.0 (total=7)",
                "0000:3b:00.0/aer_dev_correctable: RxErr=7",
            ),
            make_fault(
                "flt_new_aer_nf",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::CurrentBoot,
                "pcie_aer_sysfs",
                3,
                "PCIe AER uncorrected non-fatal errors on 0000:3b:00.0 (total=3)",
                "0000:3b:00.0/aer_dev_nonfatal: CompTime=3",
            ),
            make_fault(
                "flt_new_aer_fat",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::CurrentBoot,
                "pcie_aer_sysfs",
                1,
                "PCIe AER fatal errors on 0000:81:00.0 (total=1)",
                "0000:81:00.0/aer_dev_fatal: SurpriseDown=1",
            ),
            make_fault(
                "flt_new_link_down",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::CurrentBoot,
                "journald_current_boot",
                1,
                "PCIe link down / DPC containment: pcieport 0000:80:01.0: DPC: containment event",
                "pcieport 0000:80:01.0: DPC: containment event",
            ),
            // New NVIDIA ECC, Xid, Remapped Rows
            make_fault(
                "flt_new_nv_ecc",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::FirmwarePersistent,
                "nvidia_gpu",
                4,
                "NVIDIA GPU 0 (0000:81:00.0) uncorrected ECC errors (volatile=2, aggregate=4)",
                "gpu=0 bdf=0000:81:00.0 ecc_volatile_uncorr=2 ecc_aggregate_uncorr=4",
            ),
            make_fault(
                "flt_new_nv_xid",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::CurrentBoot,
                "journald_current_boot",
                2,
                "NVIDIA Xid 48 (Double-Bit ECC Error) on PCI 0000:81:00.0",
                "NVRM: Xid (PCI:0000:81:00): 48, pid=1234",
            ),
            make_fault(
                "flt_new_nv_remap",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::FirmwarePersistent,
                "nvidia_gpu",
                3,
                "NVIDIA GPU 0 (0000:81:00.0) row remapping (uncorr=3, pending=false, failure=false)",
                "gpu=0 bdf=0000:81:00.0 remapped_uncorr=3 pending=false failure=false",
            ),
            // New AMD GPU RAS CE, UE, Reset
            make_fault(
                "flt_new_amd_ce",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "amd_gpu",
                11,
                "AMD GPU 0000:03:00.0 RAS UMC correctable errors (CE=11)",
                "amdgpu 0000:03:00.0 ras/umc_err_count ue=0 ce=11",
            ),
            make_fault(
                "flt_new_amd_ue",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::CurrentBoot,
                "amd_gpu",
                2,
                "AMD GPU 0000:03:00.0 RAS UMC uncorrectable errors (UE=2)",
                "amdgpu 0000:03:00.0 ras/umc_err_count ue=2 ce=0",
            ),
            make_fault(
                "flt_new_amd_rst",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::CurrentBoot,
                "amd_gpu",
                3,
                "AMD GPU 0000:03:00.0 GPU reset count=3",
                "amdgpu 0000:03:00.0 gpu_reset_count=3",
            ),
            // New Disk media errors
            make_fault(
                "flt_new_nvme_med",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::FirmwarePersistent,
                "nvme_smart",
                5,
                "NVMe nvme0n1 persistent SMART media_errors=5",
                "nvme=nvme0n1 media_errors=5 num_err_log_entries=10",
            ),
            // New Thermal throttle & Power limit throttle
            make_fault(
                "flt_new_therm",
                DiagnosticCategory::ThermalThrottle,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "thermal_sysfs",
                9,
                "CPU thermal throttle counters non-zero (total=9)",
                "cpu0/package_throttle_count=9",
            ),
            make_fault(
                "flt_new_pwr",
                DiagnosticCategory::PowerLimit,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "thermal_sysfs",
                6,
                "CPU power limit throttle counters non-zero (total=6)",
                "cpu0/package_power_limit_count=6",
            ),
            // New OOM kill & Stability fault
            make_fault(
                "flt_new_oom",
                DiagnosticCategory::ResourceExhaustion,
                DiagnosticSeverity::Critical,
                DiagnosticScope::CurrentBoot,
                "journald_current_boot",
                2,
                "Kernel OOM-killer invoked: Out of memory: Killed process 4242",
                "Out of memory: Killed process 4242 (worker)",
            ),
            make_fault(
                "flt_new_stab",
                DiagnosticCategory::StabilityFault,
                DiagnosticSeverity::Critical,
                DiagnosticScope::PreviousBoot,
                "pstore",
                1,
                "Kernel panic captured in pstore",
                "Kernel panic - not syncing: Fatal exception",
            ),
        ];

        let base_summary = make_summary(
            "2026-12-20T01:00:00Z",
            Some("boot-same"),
            Some(1000),
            BTreeMap::new(),
            base_faults,
        );
        let cur_summary = make_summary(
            "2026-12-20T02:00:00Z",
            Some("boot-same"),
            Some(4600),
            BTreeMap::new(),
            cur_faults,
        );

        let delta = compute_baseline_delta(
            &BaselineSnapshotInput::from_summary(&base_summary),
            &cur_summary,
        );

        assert!(!delta.reboot_detected);
        assert!(delta.has_new_anomalies);
        assert_eq!(delta.preexisting_fault_count, 1);
        assert_eq!(delta.preexisting_faults[0].id, "flt_pre_unchanged");
        assert_eq!(delta.resolved_fault_ids, vec!["flt_resolved_old"]);

        // Check deterministic alphabetical sorting of counter_deltas by metric name.
        let metrics: Vec<&str> = delta
            .counter_deltas
            .iter()
            .map(|c| c.metric.as_str())
            .collect();
        let mut sorted_metrics = metrics.clone();
        sorted_metrics.sort_unstable();
        assert_eq!(metrics, sorted_metrics);

        // Verify all 20 domains.
        assert_eq!(counter_entry(&delta, "mce").delta, 4);
        assert_eq!(counter_entry(&delta, "edac_ce").baseline, 3);
        assert_eq!(counter_entry(&delta, "edac_ce").current, 8);
        assert_eq!(counter_entry(&delta, "edac_ce").delta, 5);
        assert_eq!(
            counter_entry(&delta, "edac_ce").status,
            CounterDeltaStatus::Increased
        );
        assert_eq!(counter_entry(&delta, "edac_ue").delta, 2);
        assert_eq!(counter_entry(&delta, "pcie_aer_correctable").delta, 7);
        assert_eq!(counter_entry(&delta, "pcie_aer_nonfatal").delta, 3);
        assert_eq!(counter_entry(&delta, "pcie_aer_fatal").delta, 1);
        assert_eq!(counter_entry(&delta, "pcie_link_down").delta, 1);
        assert_eq!(counter_entry(&delta, "nvidia_ecc").delta, 4);
        assert_eq!(counter_entry(&delta, "nvidia_xid").delta, 2);
        assert_eq!(counter_entry(&delta, "nvidia_remapped_rows").delta, 3);
        assert_eq!(counter_entry(&delta, "amd_gpu_ras_ce").delta, 11);
        assert_eq!(counter_entry(&delta, "amd_gpu_ras_ue").delta, 2);
        assert_eq!(counter_entry(&delta, "amd_gpu_reset").delta, 3);
        assert_eq!(counter_entry(&delta, "disk_reallocated").baseline, 2);
        assert_eq!(counter_entry(&delta, "disk_reallocated").current, 12);
        assert_eq!(counter_entry(&delta, "disk_reallocated").delta, 10);
        assert_eq!(counter_entry(&delta, "disk_media_errors").delta, 5);
        assert_eq!(counter_entry(&delta, "disk_smart_faults").baseline, 1);
        assert_eq!(counter_entry(&delta, "disk_smart_faults").current, 1);
        assert_eq!(counter_entry(&delta, "disk_smart_faults").delta, 0);
        assert_eq!(
            counter_entry(&delta, "disk_smart_faults").status,
            CounterDeltaStatus::Unchanged
        );
        assert_eq!(counter_entry(&delta, "thermal_throttle").delta, 9);
        assert_eq!(counter_entry(&delta, "power_limit_throttle").delta, 6);
        assert_eq!(counter_entry(&delta, "oom_kills").delta, 2);
        // stability_faults was 1 (resolved) -> 1 (new pstore panic): counter unchanged, but new_faults catches it!
        assert_eq!(counter_entry(&delta, "stability_faults").baseline, 1);
        assert_eq!(counter_entry(&delta, "stability_faults").current, 1);
        assert_eq!(counter_entry(&delta, "stability_faults").delta, 0);

        // Verify fault-level kinds for increased & escalated preexisting faults.
        let ce_entry = delta
            .new_faults
            .iter()
            .find(|f| f.id == "flt_pre_edac_ce")
            .expect("edac_ce in new_faults");
        assert_eq!(ce_entry.kind, FaultDeltaKind::CountIncreased);
        assert_eq!(ce_entry.delta_count, 5);

        let disk_entry = delta
            .new_faults
            .iter()
            .find(|f| f.id == "flt_pre_disk_re")
            .expect("disk_reallocated in new_faults");
        assert_eq!(disk_entry.kind, FaultDeltaKind::SeverityEscalated);
        assert_eq!(disk_entry.baseline_count, 2);
        assert_eq!(disk_entry.current_count, 12);
        assert_eq!(disk_entry.delta_count, 10);
    }

    #[test]
    fn reboot_and_counter_reset_or_wraparound_never_underflows() {
        // Baseline on boot-A: EDAC CE=10, thermal_throttle=5, disk_reallocated=4
        let base_faults = vec![
            make_fault(
                "flt_boot_a_edac",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "edac_sysfs",
                10,
                "EDAC corrected ECC errors on mc0",
                "edac/mc0 ce_count=10",
            ),
            make_fault(
                "flt_boot_a_therm",
                DiagnosticCategory::ThermalThrottle,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "thermal_sysfs",
                5,
                "CPU thermal throttle counters non-zero",
                "cpu0/package_throttle_count=5",
            ),
            make_fault(
                "flt_disk_persist",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::FirmwarePersistent,
                "sata_smart",
                4,
                "Storage device sda SMART reallocated_sectors=4",
                "dev=sda Reallocated_Sector_Ct=4",
            ),
        ];

        // Current on boot-B (boot_id changed!):
        // - EDAC CE reset to 2 (different fingerprint ID due to new boot_id, same category/source/summary)
        // - thermal_throttle recurred with identical count=5 after reboot (boot-volatile => ResetOrWrapped, delta=5!)
        // - disk_reallocated unchanged at 4 (firmware-persistent => Unchanged, delta=0!)
        let cur_faults = vec![
            make_fault(
                "flt_boot_b_edac",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "edac_sysfs",
                2,
                "EDAC corrected ECC errors on mc0",
                "edac/mc0 ce_count=2",
            ),
            make_fault(
                "flt_boot_b_therm",
                DiagnosticCategory::ThermalThrottle,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "thermal_sysfs",
                5,
                "CPU thermal throttle counters non-zero",
                "cpu0/package_throttle_count=5",
            ),
            make_fault(
                "flt_disk_persist",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::FirmwarePersistent,
                "sata_smart",
                4,
                "Storage device sda SMART reallocated_sectors=4",
                "dev=sda Reallocated_Sector_Ct=4",
            ),
        ];

        let base_summary = make_summary(
            "2026-12-20T01:00:00Z",
            Some("aaaaaaaa-1111-2222-3333-444444444444"),
            Some(86_400),
            BTreeMap::new(),
            base_faults,
        );
        let cur_summary = make_summary(
            "2026-12-20T02:00:00Z",
            Some("bbbbbbbb-1111-2222-3333-444444444444"),
            Some(120),
            BTreeMap::new(),
            cur_faults,
        );

        let delta = compute_baseline_delta(
            &BaselineSnapshotInput::from_summary(&base_summary),
            &cur_summary,
        );

        assert!(delta.reboot_detected);
        assert!(delta.has_new_anomalies);
        assert!(
            delta.resolved_fault_ids.is_empty(),
            "fallback key across reboot should match recurring faults without marking them resolved"
        );

        let edac = counter_entry(&delta, "edac_ce");
        assert_eq!(edac.baseline, 10);
        assert_eq!(edac.current, 2);
        assert_eq!(edac.delta, 2);
        assert_eq!(edac.status, CounterDeltaStatus::ResetOrWrapped);

        let therm = counter_entry(&delta, "thermal_throttle");
        assert_eq!(therm.baseline, 5);
        assert_eq!(therm.current, 5);
        assert_eq!(therm.delta, 5);
        assert_eq!(therm.status, CounterDeltaStatus::ResetOrWrapped);

        let disk = counter_entry(&delta, "disk_reallocated");
        assert_eq!(disk.baseline, 4);
        assert_eq!(disk.current, 4);
        assert_eq!(disk.delta, 0);
        assert_eq!(disk.status, CounterDeltaStatus::Unchanged);

        let edac_fault = delta
            .new_faults
            .iter()
            .find(|f| f.id == "flt_boot_b_edac")
            .expect("reset edac fault in new_faults");
        assert_eq!(edac_fault.kind, FaultDeltaKind::ResetOrWrapped);
        assert_eq!(edac_fault.baseline_count, 10);
        assert_eq!(edac_fault.current_count, 2);
        assert_eq!(edac_fault.delta_count, 2);

        assert!(delta.notes.iter().any(|n| n.contains("reboot detected")));
        assert!(delta.notes.iter().any(|n| n.contains("edac_ce")));
    }

    #[test]
    fn detects_reboot_via_uptime_drop_when_boot_id_missing() {
        let baseline = BaselineSnapshotInput {
            generated_at: Some("2026-12-20T01:00:00Z".to_string()),
            boot_id: None,
            uptime_s: Some(5000),
            collectors: BTreeMap::new(),
            fault_timeline: Vec::new(),
            raw_counters: BTreeMap::from([("edac_ce".to_string(), 10)]),
        };
        let current = make_summary(
            "2026-12-20T02:00:00Z",
            None,
            Some(300),
            BTreeMap::new(),
            Vec::new(),
        );

        let delta = compute_baseline_delta(&baseline, &current);
        assert!(delta.reboot_detected);
        // After reboot, 0 new EDAC errors => delta = 0, ResetOrWrapped, and NO new anomalies!
        let edac = counter_entry(&delta, "edac_ce");
        assert_eq!(edac.baseline, 10);
        assert_eq!(edac.current, 0);
        assert_eq!(edac.delta, 0);
        assert_eq!(edac.status, CounterDeltaStatus::ResetOrWrapped);
        assert!(!delta.has_new_anomalies);
    }

    #[test]
    fn parse_baseline_json_handles_envelope_standalone_minimal_and_rejects_bad_inputs() {
        // 1. ApiEnvelope wrapper (ok: true, action: diagnostics)
        let summary = make_summary(
            "2026-12-20T01:00:00Z",
            Some("11111111-2222-3333-4444-555555555555"),
            Some(1234),
            BTreeMap::from([(
                "edac_sysfs".to_string(),
                CollectorHealth::ok("scanned", 5, 0),
            )]),
            vec![make_fault(
                "flt_env_1",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "edac_sysfs",
                2,
                "EDAC corrected ECC errors on mc0 (CE=2)",
                "edac/mc0 ce_count=2",
            )],
        );
        let env = ApiEnvelope::ok(
            "diagnostics",
            Some("req-1".to_string()),
            ApiMode::Ro,
            serde_json::to_value(&summary).expect("summary to value"),
        );
        let parsed_env = parse_baseline_json(env.to_single_line_json().as_bytes())
            .expect("parse ApiEnvelope diagnostics");
        assert_eq!(
            parsed_env.generated_at.as_deref(),
            Some("2026-12-20T01:00:00Z")
        );
        assert_eq!(
            parsed_env.boot_id.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(parsed_env.uptime_s, Some(1234));
        assert_eq!(parsed_env.collectors.len(), 1);
        assert_eq!(parsed_env.fault_timeline.len(), 1);

        // 2. Standalone DiagnosticsSummaryV1 JSON
        let standalone_raw = serde_json::to_vec(&summary).expect("serialize standalone");
        let parsed_standalone =
            parse_baseline_json(&standalone_raw).expect("parse standalone DiagnosticsSummaryV1");
        assert_eq!(parsed_standalone, parsed_env);

        // 3. Minimal/partial baseline JSON missing boot_history, host_resources.uptime_s, collectors, and optional fault text fields
        let minimal_json = json!({
            "schema_version": "diagnostics-v1",
            "host_resources": {
                "boot_id": "minimal-boot-id"
            },
            "fault_timeline": [
                {
                    "id": "flt_min_1",
                    "category": "thermal_throttle",
                    "severity": "warning",
                    "source": "thermal_sysfs",
                    "summary": "CPU thermal throttle counters non-zero (total=3)",
                    "count": 3
                }
            ]
        });
        let parsed_min = parse_baseline_json(&serde_json::to_vec(&minimal_json).unwrap())
            .expect("parse minimal fixture");
        assert_eq!(parsed_min.generated_at, None);
        assert_eq!(parsed_min.boot_id.as_deref(), Some("minimal-boot-id"));
        assert_eq!(parsed_min.uptime_s, None);
        assert!(parsed_min.collectors.is_empty());
        assert_eq!(parsed_min.fault_timeline.len(), 1);
        assert_eq!(parsed_min.fault_timeline[0].count, 3);
        assert_eq!(parsed_min.fault_timeline[0].raw_excerpt, "");

        // 4. Reject ok: false envelope
        let err_env = ApiEnvelope::err(
            "diagnostics",
            None,
            ApiMode::Ro,
            ApiErrorCode::Internal,
            Some("boom".to_string()),
            "collector exploded",
            json!({}),
        );
        let err = parse_baseline_json(err_env.to_single_line_json().as_bytes())
            .expect_err("must reject ok=false envelope");
        assert!(err.contains("ok=false"), "unexpected error: {err}");
        assert!(
            err.contains("collector exploded"),
            "error should surface envelope message: {err}"
        );

        // 5. Reject wrong action envelope
        let wrong_action_env = ApiEnvelope::ok(
            "status",
            None,
            ApiMode::Ro,
            json!({"schema_version": "diagnostics-v1"}),
        );
        let err = parse_baseline_json(wrong_action_env.to_single_line_json().as_bytes())
            .expect_err("must reject non-diagnostics action");
        assert!(err.contains("status"), "unexpected error: {err}");

        // 6. Reject corrupt / empty / non-object JSON
        assert!(parse_baseline_json(b"").is_err());
        assert!(parse_baseline_json(b"{not valid json").is_err());
        assert!(parse_baseline_json(b"[1, 2, 3]").is_err());
        assert!(parse_baseline_json(br#"{"schema_version":"bundle-index-v1"}"#).is_err());
    }

    #[test]
    fn detects_collector_regressions_from_ok_or_absent_to_degraded() {
        let mut base_collectors = BTreeMap::new();
        base_collectors.insert(
            "bmc_sel".to_string(),
            CollectorHealth::ok("IPMI SEL ok", 12, 0),
        );
        base_collectors.insert(
            "edac_sysfs".to_string(),
            CollectorHealth::with_metrics(CollectorHealthStatus::NotSupported, "no edac", 1, 0),
        );
        base_collectors.insert(
            "nvidia_gpu".to_string(),
            CollectorHealth::with_metrics(
                CollectorHealthStatus::PermissionDenied,
                "existing perm denied",
                2,
                0,
            ),
        );

        let mut cur_collectors = BTreeMap::new();
        cur_collectors.insert(
            "bmc_sel".to_string(),
            CollectorHealth::with_metrics(
                CollectorHealthStatus::Timeout,
                "ipmitool timed out after 5000ms",
                5000,
                0,
            ),
        );
        cur_collectors.insert(
            "edac_sysfs".to_string(),
            CollectorHealth::with_metrics(CollectorHealthStatus::Error, "sysfs read failed", 4, 0),
        );
        cur_collectors.insert(
            "nvidia_gpu".to_string(),
            CollectorHealth::with_metrics(
                CollectorHealthStatus::PermissionDenied,
                "still perm denied",
                2,
                0,
            ),
        );
        cur_collectors.insert(
            "amd_gpu".to_string(),
            CollectorHealth::with_metrics(
                CollectorHealthStatus::Timeout,
                "amdgpu collector timed out",
                5000,
                0,
            ),
        );

        let baseline = BaselineSnapshotInput {
            generated_at: Some("2026-12-20T01:00:00Z".to_string()),
            boot_id: Some("boot-1".to_string()),
            uptime_s: Some(1000),
            collectors: base_collectors,
            fault_timeline: Vec::new(),
            raw_counters: BTreeMap::new(),
        };
        let current = make_summary(
            "2026-12-20T02:00:00Z",
            Some("boot-1"),
            Some(2000),
            cur_collectors,
            Vec::new(),
        );

        let delta = compute_baseline_delta(&baseline, &current);
        assert!(delta.has_new_anomalies);
        assert_eq!(delta.collector_regressions.len(), 3);

        // Deterministic BTreeMap order: amd_gpu, bmc_sel, edac_sysfs
        assert_eq!(delta.collector_regressions[0].collector, "amd_gpu");
        assert_eq!(delta.collector_regressions[0].baseline_status, None);
        assert_eq!(
            delta.collector_regressions[0].current_status,
            CollectorHealthStatus::Timeout
        );

        assert_eq!(delta.collector_regressions[1].collector, "bmc_sel");
        assert_eq!(
            delta.collector_regressions[1].baseline_status,
            Some(CollectorHealthStatus::Ok)
        );
        assert_eq!(
            delta.collector_regressions[1].current_status,
            CollectorHealthStatus::Timeout
        );

        assert_eq!(delta.collector_regressions[2].collector, "edac_sysfs");
        assert_eq!(
            delta.collector_regressions[2].baseline_status,
            Some(CollectorHealthStatus::NotSupported)
        );
        assert_eq!(
            delta.collector_regressions[2].current_status,
            CollectorHealthStatus::Error
        );
    }

    #[test]
    fn mce_and_non_mce_disambiguation_and_same_boot_counter_wrap_and_severity_escalation() {
        let faults = vec![
            // Rasdaemon MCE -> mce
            make_fault(
                "flt_ras_mce",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::PreInstallHistory,
                "rasdaemon_db",
                2,
                "MCE bank4 cpu=0: Uncorrected cache error",
                "table=mce_record rowid=7 bank=4 status=0xfe00000000010090",
            ),
            // Syslog MCE -> mce
            make_fault(
                "flt_sys_mce",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::CurrentBoot,
                "syslog_rotated",
                1,
                "Machine Check / Hardware Error logged: mce: [Hardware Error]: CPU 0: Machine Check",
                "mce: [Hardware Error]: CPU 0: Machine Check: 0 Bank 4",
            ),
            // Non-MCE kernel taint D:die -> stability_faults (NOT mce)
            make_fault(
                "flt_taint_die",
                DiagnosticCategory::StabilityFault,
                DiagnosticSeverity::Critical,
                DiagnosticScope::CurrentBoot,
                "kernel_taint",
                1,
                "Kernel tainted with hardware/crash flag(s): D:die",
                "/proc/sys/kernel/tainted=128 flags=[D:die]",
            ),
            // Linux mce: thermal line categorized as ThermalThrottle -> thermal_throttle (NOT mce)
            make_fault(
                "flt_mce_therm",
                DiagnosticCategory::ThermalThrottle,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "journald_current_boot",
                3,
                "CPU thermal throttling logged: mce: CPU0: Package temperature above threshold",
                "mce: CPU0: Package temperature above threshold, cpu clock throttled",
            ),
            // Linux mce: power limit line categorized as PowerLimit -> power_limit_throttle (NOT mce)
            make_fault(
                "flt_mce_pwr",
                DiagnosticCategory::PowerLimit,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "journald_current_boot",
                2,
                "CPU power limit / PROCHOT logged: mce: CPU0: Package power limit notification",
                "mce: CPU0: Package power limit notification",
            ),
        ];

        let counters = extract_hardware_counters(&faults);
        assert_eq!(counters.get("mce").copied(), Some(3));
        assert_eq!(counters.get("stability_faults").copied(), Some(1));
        assert_eq!(counters.get("thermal_throttle").copied(), Some(3));
        assert_eq!(counters.get("power_limit_throttle").copied(), Some(2));

        // Same-boot counter wraparound (baseline=10 -> current=2) AND severity escalation with equal count
        let base_faults = vec![
            make_fault(
                "flt_wrap",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "pcie_aer_sysfs",
                10,
                "PCIe AER corrected errors on 0000:3b:00.0 (total=10)",
                "0000:3b:00.0/aer_dev_correctable: RxErr=10",
            ),
            make_fault(
                "flt_sev_only",
                DiagnosticCategory::StabilityFault,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "pstore",
                2,
                "Kernel warning escalated to critical",
                "oops trace",
            ),
        ];
        let cur_faults = vec![
            make_fault(
                "flt_wrap",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "pcie_aer_sysfs",
                2,
                "PCIe AER corrected errors on 0000:3b:00.0 (total=2)",
                "0000:3b:00.0/aer_dev_correctable: RxErr=2",
            ),
            make_fault(
                "flt_sev_only",
                DiagnosticCategory::StabilityFault,
                DiagnosticSeverity::Critical,
                DiagnosticScope::CurrentBoot,
                "pstore",
                2,
                "Kernel warning escalated to critical",
                "oops trace",
            ),
        ];
        let base_summary = make_summary(
            "2026-12-20T01:00:00Z",
            Some("same-boot-id"),
            Some(1000),
            BTreeMap::new(),
            base_faults,
        );
        let cur_summary = make_summary(
            "2026-12-20T02:00:00Z",
            Some("same-boot-id"),
            Some(2000),
            BTreeMap::new(),
            cur_faults,
        );
        let delta = compute_baseline_delta(
            &BaselineSnapshotInput::from_summary(&base_summary),
            &cur_summary,
        );

        assert!(!delta.reboot_detected);
        assert!(delta.has_new_anomalies);
        assert_eq!(delta.new_critical_count, 1);
        assert_eq!(delta.new_warning_count, 1);
        assert_eq!(delta.preexisting_fault_count, 0);

        let aer = counter_entry(&delta, "pcie_aer_correctable");
        assert_eq!(aer.baseline, 10);
        assert_eq!(aer.current, 2);
        assert_eq!(aer.delta, 2);
        assert_eq!(aer.status, CounterDeltaStatus::ResetOrWrapped);

        let sev_entry = delta
            .new_faults
            .iter()
            .find(|f| f.id == "flt_sev_only")
            .expect("severity-escalated fault in new_faults");
        assert_eq!(sev_entry.kind, FaultDeltaKind::SeverityEscalated);
        assert_eq!(sev_entry.delta_count, 0);

        let wrap_entry = delta
            .new_faults
            .iter()
            .find(|f| f.id == "flt_wrap")
            .expect("wrapped fault in new_faults");
        assert_eq!(wrap_entry.kind, FaultDeltaKind::ResetOrWrapped);
        assert_eq!(wrap_entry.delta_count, 2);
    }

    #[test]
    fn amd_gpu_pcie_downgrade_bmc_bus_fatal_vram_bad_pages_and_post_reboot_recurrence() {
        // 1. AMD GPU PCIe downgrade maps to pcie_link_down (NEVER amd_gpu_ras_ce);
        //    AMD GPU VRAM bad pages maps to persistent amd_gpu_vram_bad_pages (distinct from volatile UE);
        //    BMC SEL Bus Fatal Error maps to pcie_aer_fatal.
        let sample_faults = vec![
            make_fault(
                "flt_amd_pcie",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::CurrentBoot,
                "amd_gpu",
                1,
                "AMD GPU (0000:03:00.0) PCIe link downgraded (current=8.0 GT/s/x8, max=16.0 GT/s/x16)",
                "bdf=0000:03:00.0 cur_speed=Some(\"8.0 GT/s\") cur_width=Some(8) max_speed=Some(\"16.0 GT/s\") max_width=Some(16)",
            ),
            make_fault(
                "flt_amd_badpages",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::FirmwarePersistent,
                "amd_gpu",
                4,
                "AMD GPU (0000:03:00.0) persistent VRAM bad pages=4",
                "bdf=0000:03:00.0 gpu_vram_bad_pages=4",
            ),
            make_fault(
                "flt_bmc_bus_fatal",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::FirmwarePersistent,
                "bmc_sel",
                1,
                "BMC SEL [Critical Interrupt #0x13]: Bus Fatal Error",
                "SEL #0004 | Critical Interrupt #0x13 | Bus Fatal Error | Asserted",
            ),
        ];
        let counters = extract_hardware_counters(&sample_faults);
        assert_eq!(counters.get("pcie_link_down").copied(), Some(1));
        assert_eq!(counters.get("amd_gpu_ras_ce").copied(), None);
        assert_eq!(counters.get("amd_gpu_ras_ue").copied(), None);
        assert_eq!(counters.get("amd_gpu_vram_bad_pages").copied(), Some(4));
        assert_eq!(counters.get("pcie_aer_fatal").copied(), Some(1));

        // 2. Post-reboot recurring CurrentBoot AMD GPU UE (2 -> reboot -> 2) MUST be flagged as
        //    has_new_anomalies=true, ResetOrWrapped (delta=2) in both counter_deltas and new_faults,
        //    while persistent amd_gpu_vram_bad_pages (4 -> reboot -> 4) stays Preexisting (delta=0).
        let base_faults = vec![
            make_fault(
                "flt_boot1_amd_ue",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::CurrentBoot,
                "amd_gpu",
                2,
                "AMD GPU (0000:03:00.0) RAS uncorrectable errors (UE=2)",
                "bdf=0000:03:00.0 ras_ue=2 ras_ce=0",
            ),
            make_fault(
                "flt_persist_badpages",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::FirmwarePersistent,
                "amd_gpu",
                4,
                "AMD GPU (0000:03:00.0) persistent VRAM bad pages=4",
                "bdf=0000:03:00.0 gpu_vram_bad_pages=4",
            ),
        ];
        let cur_faults = vec![
            make_fault(
                "flt_boot2_amd_ue",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Critical,
                DiagnosticScope::CurrentBoot,
                "amd_gpu",
                2,
                "AMD GPU (0000:03:00.0) RAS uncorrectable errors (UE=2)",
                "bdf=0000:03:00.0 ras_ue=2 ras_ce=0",
            ),
            make_fault(
                "flt_persist_badpages",
                DiagnosticCategory::HardwareError,
                DiagnosticSeverity::Warning,
                DiagnosticScope::FirmwarePersistent,
                "amd_gpu",
                4,
                "AMD GPU (0000:03:00.0) persistent VRAM bad pages=4",
                "bdf=0000:03:00.0 gpu_vram_bad_pages=4",
            ),
        ];
        let base_summary = make_summary(
            "2026-12-21T01:00:00Z",
            Some("11111111-aaaa-bbbb-cccc-000000000001"),
            Some(5000),
            BTreeMap::new(),
            base_faults,
        );
        let cur_summary = make_summary(
            "2026-12-21T02:00:00Z",
            Some("22222222-aaaa-bbbb-cccc-000000000002"),
            Some(120),
            BTreeMap::new(),
            cur_faults,
        );
        let delta = compute_baseline_delta(
            &BaselineSnapshotInput::from_summary(&base_summary),
            &cur_summary,
        );
        assert!(delta.reboot_detected);
        assert!(delta.has_new_anomalies);
        let amd_ue = counter_entry(&delta, "amd_gpu_ras_ue");
        assert_eq!(amd_ue.baseline, 2);
        assert_eq!(amd_ue.current, 2);
        assert_eq!(amd_ue.delta, 2);
        assert_eq!(amd_ue.status, CounterDeltaStatus::ResetOrWrapped);

        let bad_pages = counter_entry(&delta, "amd_gpu_vram_bad_pages");
        assert_eq!(bad_pages.baseline, 4);
        assert_eq!(bad_pages.current, 4);
        assert_eq!(bad_pages.delta, 0);
        assert_eq!(bad_pages.status, CounterDeltaStatus::Unchanged);

        assert_eq!(delta.new_faults.len(), 1);
        assert_eq!(delta.new_faults[0].id, "flt_boot2_amd_ue");
        assert_eq!(delta.new_faults[0].kind, FaultDeltaKind::ResetOrWrapped);
        assert_eq!(delta.new_faults[0].delta_count, 2);
        assert_eq!(delta.preexisting_faults.len(), 1);
        assert_eq!(delta.preexisting_faults[0].id, "flt_persist_badpages");
    }
}
