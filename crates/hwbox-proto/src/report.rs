//! Incident and reboot root-cause report schema (`report-v1`).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::fault::{CorrelationKey, FaultEvent, Severity, Subsystem};

pub const REPORT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentKind {
    BootCollect,
    RuntimeFault,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSummary {
    pub hostname: String,
    pub kernel: String,
    pub arch: String,
    pub lockdown: String,
    pub secure_boot: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum VerdictPriority {
    P0,
    P1,
    P2,
    P3,
    P4,
}

impl VerdictPriority {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::P0 => "P0",
            Self::P1 => "P1",
            Self::P2 => "P2",
            Self::P3 => "P3",
            Self::P4 => "P4",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RebootCategory {
    GracefulShutdown,
    RemoteBmcReset,
    PowerLoss,
    PsuFailure,
    ThermalTrip,
    VrmProtection,
    HwMceFatal,
    MemoryEccUe,
    PcieFatal,
    SyncFlood,
    KernelPanic,
    WatchdogTimeout,
    SilentHardReset,
    RuntimeHardwareFault,
    Unknown,
}

impl RebootCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::GracefulShutdown => "graceful_shutdown",
            Self::RemoteBmcReset => "remote_bmc_reset",
            Self::PowerLoss => "power_loss",
            Self::PsuFailure => "psu_failure",
            Self::ThermalTrip => "thermal_trip",
            Self::VrmProtection => "vrm_protection",
            Self::HwMceFatal => "hw_mce_fatal",
            Self::MemoryEccUe => "memory_ecc_ue",
            Self::PcieFatal => "pcie_fatal",
            Self::SyncFlood => "sync_flood",
            Self::KernelPanic => "kernel_panic",
            Self::WatchdogTimeout => "watchdog_timeout",
            Self::SilentHardReset => "silent_hard_reset",
            Self::RuntimeHardwareFault => "runtime_hardware_fault",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Convert Unix epoch seconds to UTC ISO-8601 `YYYY-MM-DDTHH:MM:SSZ` (zero external deps).
pub fn format_utc_iso8601(unix_s: i64) -> String {
    let days = unix_s.div_euclid(86_400);
    let secs_of_day = unix_s.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub priority: VerdictPriority,
    pub category: RebootCategory,
    pub confidence: Confidence,
    pub summary: String,
    pub primary_evidence_ids: Vec<String>,
    pub secondary_evidence_ids: Vec<String>,
    pub conflicts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovered_via: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BmcClockInfo {
    pub bmc_present: bool,
    pub bmc_clock_valid: bool,
    pub delta_s: Option<i64>,
    pub host_sample_s: Option<i64>,
    pub bmc_sample_s: Option<i64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub dual_clock_detected: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BlackboxTailSummary {
    pub boot_id_hash: u64,
    pub matched_frames: usize,
    pub window_sec: u64,
    pub window_frames: usize,
    pub tail_wall_utc: Option<String>,
    pub tail_mono_ns: Option<u64>,
    pub provider_kind: Option<String>,
    pub provider_state: Option<String>,
    pub pkg_power_w: Option<f64>,
    pub psu_input_w: Option<f64>,
    pub cpu_temp_c: Option<f64>,
    pub dimm_temp_c: Option<f64>,
    pub vrm_temp_c: Option<f64>,
    pub core_freq_mhz: Option<u32>,
    pub min_vcore_mv: Option<u32>,
    pub delta_pkg_power_w: Option<f64>,
    pub delta_cpu_busy_pct: Option<f64>,
    pub throttle_flags: u32,
    pub throttle_reported: bool,
    #[serde(default)]
    pub missing_metrics: Vec<String>,
    #[serde(default)]
    pub precursor_soft_errors_5m: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootContinuity {
    pub prev_boot_start_s: Option<i64>,
    pub prev_boot_start_utc: Option<String>,
    pub prev_boot_end_s: Option<i64>,
    pub prev_boot_end_utc: Option<String>,
    pub prev_boot_end_source: Option<String>,
    pub prev_boot_uptime_s: Option<i64>,
    pub curr_boot_start_s: Option<i64>,
    pub curr_boot_start_utc: Option<String>,
    pub downtime_s: Option<i64>,
    pub consecutive_unclean_boots: u32,
    pub recent_boots_examined: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawSnapshotEntry {
    pub filename: String,
    pub status: CollectorState,
    pub bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SilentResetSummary {
    pub window_frames_10s: usize,
    pub peak_pkg_power_w: Option<f64>,
    pub peak_psu_input_w: Option<f64>,
    pub peak_cpu_temp_c: Option<f64>,
    pub peak_dimm_temp_c: Option<f64>,
    pub peak_vrm_temp_c: Option<f64>,
    pub peak_core_mhz: Option<u32>,
    pub min_vcore_mv: Option<u32>,
    pub throttle_flags_seen: u32,
    pub delta_pkg_power_w: Option<f64>,
    pub delta_cpu_busy_pct: Option<f64>,
    pub precursor_soft_errors_5m: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelationGroup {
    pub key: CorrelationKey,
    pub subsystems: Vec<Subsystem>,
    pub event_ids: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEntry {
    pub aligned_ts_s: Option<i64>,
    pub source: String,
    pub subsystem: Subsystem,
    pub severity: Severity,
    pub event_id: String,
    pub summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorState {
    Ok,
    Skipped,
    Degraded,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorStatus {
    pub name: String,
    pub status: CollectorState,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentReport {
    pub schema_version: u32,
    pub incident_id: String,
    pub kind: IncidentKind,
    pub created_at_s: i64,
    pub boot_id: String,
    pub prev_boot_id: Option<String>,
    pub host: HostSummary,
    pub verdict: Verdict,
    pub bmc_clock: BmcClockInfo,
    pub silent_reset_summary: Option<SilentResetSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blackbox_tail_summary: Option<BlackboxTailSummary>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub same_boot_force: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_continuity: Option<BootContinuity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_snapshots: Vec<RawSnapshotEntry>,
    pub baseline_snapshot: Option<Value>,
    pub correlations: Vec<CorrelationGroup>,
    pub timeline: Vec<TimelineEntry>,
    pub events: Vec<FaultEvent>,
    pub collectors_status: Vec<CollectorStatus>,
}
