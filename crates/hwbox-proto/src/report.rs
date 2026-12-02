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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub priority: VerdictPriority,
    pub category: RebootCategory,
    pub confidence: Confidence,
    pub summary: String,
    pub primary_evidence_ids: Vec<String>,
    pub secondary_evidence_ids: Vec<String>,
    pub conflicts: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BmcClockInfo {
    pub bmc_present: bool,
    pub bmc_clock_valid: bool,
    pub delta_s: Option<i64>,
    pub host_sample_s: Option<i64>,
    pub bmc_sample_s: Option<i64>,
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
    pub baseline_snapshot: Option<Value>,
    pub correlations: Vec<CorrelationGroup>,
    pub timeline: Vec<TimelineEntry>,
    pub events: Vec<FaultEvent>,
    pub collectors_status: Vec<CollectorStatus>,
}
