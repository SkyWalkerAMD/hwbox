//! Incident and reboot root-cause report schema (`report-v1`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::context::BatchContextV1;
use crate::diagnostics::{BootHistoryEntry, CollectorHealth, DiagnosticFault, HostResourcesV1};
use crate::fault::{CorrelationKey, FaultEvent, Severity, Subsystem};
use crate::truncation::TruncationReportV1;

pub const REPORT_SCHEMA_VERSION: u32 = 1;
pub const BUNDLE_INDEX_SCHEMA_VERSION: u32 = 1;
pub const LIVE_SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const GRAB_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const CHECK_REPORT_SCHEMA_VERSION: u32 = 1;

/// Type alias for host identity metadata shared by `IncidentReport` and `LiveSnapshotV1`.
pub type HostIdentity = HostSummary;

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
    KernelSoftwareFault,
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
            Self::KernelSoftwareFault => "kernel_software_fault",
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

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadWaveform {
    SteadyHighLoad,
    TransientLoadDrop,
    ThermalSaturation,
    LowLoad,
    Normal,
}

impl LoadWaveform {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SteadyHighLoad => "steady_high_load",
            Self::TransientLoadDrop => "transient_load_drop",
            Self::ThermalSaturation => "thermal_saturation",
            Self::LowLoad => "low_load",
            Self::Normal => "normal",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoftwareFaultKind {
    SoftLockup,
    HardLockup,
    RcuStall,
    HungTask,
    KernelOopsBug,
    OomKiller,
    SysrqReset,
}

impl SoftwareFaultKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SoftLockup => "soft_lockup",
            Self::HardLockup => "hard_lockup",
            Self::RcuStall => "rcu_stall",
            Self::HungTask => "hung_task",
            Self::KernelOopsBug => "kernel_oops_bug",
            Self::OomKiller => "oom_killer",
            Self::SysrqReset => "sysrq_reset",
        }
    }

    pub fn is_fatal_software_fault(self) -> bool {
        matches!(
            self,
            Self::SoftLockup
                | Self::HardLockup
                | Self::RcuStall
                | Self::HungTask
                | Self::KernelOopsBug
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareFaultRecord {
    pub kind: SoftwareFaultKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub culprit_module: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rip_symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_comm: Option<String>,
    pub source: String,
    pub raw_excerpt: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub suspected_hw_corruption: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hw_corruption_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cr2_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsp_hex: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McaDomain {
    CoreCacheInterconnect,
    MemoryChannel,
    PcieIoPeripheral,
    PowerThermal,
    Unknown,
}

impl McaDomain {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CoreCacheInterconnect => "core_cache_interconnect",
            Self::MemoryChannel => "memory_channel",
            Self::PcieIoPeripheral => "pcie_io_peripheral",
            Self::PowerThermal => "power_thermal",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McaFaultRecord {
    pub vendor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bank: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcacod: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mscod: Option<u16>,
    pub uncorrected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_id: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apic_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dimm_slot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcie_bdf: Option<String>,
    pub domain: McaDomain,
    pub source: String,
    pub raw_excerpt: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OcPostureStatus {
    Overclocked,
    UndervoltedOrCo,
    PowerUnlocked,
    Stock,
    Unknown,
}

impl OcPostureStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Overclocked => "overclocked",
            Self::UndervoltedOrCo => "undervolted_or_co",
            Self::PowerUnlocked => "power_unlocked",
            Self::Stock => "stock",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProviderOcMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oc_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcore_offset_mv: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub co_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bclk_mhz: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fclk_mhz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppt_limit_w: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_wall_s: Option<i64>,
}

impl ProviderOcMetadata {
    /// Returns `true` when at least one of the 6 OC metadata telemetry fields is present.
    pub fn has_oc_fields(&self) -> bool {
        self.oc_active.is_some()
            || self.vcore_offset_mv.is_some()
            || self.co_profile.is_some()
            || self.bclk_mhz.is_some()
            || self.fclk_mhz.is_some()
            || self.ppt_limit_w.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OcPosture {
    pub status: OcPostureStatus,
    #[serde(default)]
    pub signals: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_tdp_w: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pl1_w: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pl2_w: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_observed_pkg_w: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_rated_mts: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_configured_mts: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_freq_mhz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_observed_freq_mhz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_meta: Option<ProviderOcMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power_baseline_observed: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    Clean,
    Errors,
    FirmwareFirst,
    Redundant,
    Degraded,
    Unavailable,
    Unknown,
}

impl HealthState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Errors => "errors",
            Self::FirmwareFirst => "firmware_first",
            Self::Redundant => "redundant",
            Self::Degraded => "degraded",
            Self::Unavailable => "unavailable",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareHealthSummary {
    pub ecc: HealthState,
    pub nvme: HealthState,
    pub pcie_aer: HealthState,
    pub psu: HealthState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thermal_margin_c: Option<f32>,
    pub summary_line: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryPattern {
    pub examined_incidents: u32,
    pub same_category_count: u32,
    pub high_load_crash_count: u32,
    pub low_load_crash_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_hardware_target: Option<String>,
    pub random_core_or_mixed_oc_pattern: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recurring_software_module: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributionClass {
    SoftwareKernel,
    HardwareOcSuspected,
    HardwareStockDefect,
    ExternalOps,
    Indeterminate,
}

impl AttributionClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SoftwareKernel => "software_kernel",
            Self::HardwareOcSuspected => "hardware_oc_suspected",
            Self::HardwareStockDefect => "hardware_stock_defect",
            Self::ExternalOps => "external_ops",
            Self::Indeterminate => "indeterminate",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributionScores {
    pub software_kernel: i32,
    pub hardware_oc_suspected: i32,
    pub hardware_stock_defect: i32,
    pub external_ops: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributionEvidence {
    pub target: String,
    pub delta: i32,
    pub code: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributionAssessment {
    pub primary: AttributionClass,
    pub confidence: Confidence,
    pub scores: AttributionScores,
    #[serde(default)]
    pub evidence: Vec<AttributionEvidence>,
    pub summary: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelCmdlineFlags {
    #[serde(default)]
    pub idle_poll: bool,
    #[serde(default)]
    pub mce_ignore_ce: bool,
    #[serde(default)]
    pub nmi_watchdog_disabled: bool,
    #[serde(default)]
    pub nosoftlockup: bool,
    #[serde(default)]
    pub noht: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
}

impl KernelCmdlineFlags {
    /// Returns `true` when any diagnostic-affecting kernel boot parameter was detected.
    pub fn has_diagnostic_flags(&self) -> bool {
        self.idle_poll
            || self.mce_ignore_ce
            || self.nmi_watchdog_disabled
            || self.nosoftlockup
            || self.noht
            || !self.flags.is_empty()
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slope_window_s: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_waveform: Option<LoadWaveform>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<AttributionAssessment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub software_faults: Vec<SoftwareFaultRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mca_faults: Vec<McaFaultRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oc_posture: Option<OcPosture>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_health: Option<HardwareHealthSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_pattern: Option<HistoryPattern>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_cmdline_flags: Option<KernelCmdlineFlags>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stale_kdump_ignored: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userspace_crashes: Option<UserspaceCrashSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_resources: Option<HostResourcesV1>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub collectors: BTreeMap<String, CollectorHealth>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boot_history: Vec<BootHistoryEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fault_timeline: Vec<DiagnosticFault>,
}

/// Summary of userspace crash signals (`segfault` / `SIGILL` / `SIGBUS`) scanned from kernel logs
/// to detect hardware instability / SDC crash storms while avoiding single-binary software bug
/// false positives.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserspaceCrashSummary {
    pub total_crashes: u32,
    pub sigsegv_count: u32,
    pub sigill_count: u32,
    pub sigbus_count: u32,
    pub pointer_anomaly_count: u32,
    #[serde(default)]
    pub distinct_binaries: Vec<String>,
    #[serde(default)]
    pub suspected_hw_storm: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storm_reason: Option<String>,
    #[serde(default)]
    pub samples: Vec<String>,
}

/// Single incident manifest entry inside a multi-incident `hwbox bundle --last <N>` archive.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleIndexEntry {
    pub incident_id: String,
    pub boot_id: String,
    pub generated_at_utc: String,
    pub priority: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oc_posture: Option<String>,
    pub summary: String,
    pub relative_dir: String,
}

/// Structured manifest (`index.json`) written at the root of `hwbox bundle --last <N>` archives.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleIndexV1 {
    pub schema_version: u32,
    pub hwbox_version: String,
    pub generated_at_utc: String,
    pub mode: String,
    pub host_hostname: String,
    pub redacted: bool,
    pub full_ring_included: bool,
    pub incident_count: u32,
    #[serde(default)]
    pub incidents: Vec<BundleIndexEntry>,
}

/// Structured live-host diagnostic snapshot (`live_report.json`) written by `hwbox bundle --live`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveSnapshotV1 {
    pub schema_version: u32,
    pub hwbox_version: String,
    pub captured_at_utc: String,
    pub host: HostIdentity,
    pub boot_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_cmdline_flags: Option<KernelCmdlineFlags>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oc_posture: Option<OcPosture>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_health: Option<HardwareHealthSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub software_faults: Vec<SoftwareFaultRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mca_faults: Vec<McaFaultRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userspace_crashes: Option<UserspaceCrashSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blackbox_tail: Option<BlackboxTailSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub summary_lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_resources: Option<HostResourcesV1>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub collectors: BTreeMap<String, CollectorHealth>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boot_history: Vec<BootHistoryEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fault_timeline: Vec<DiagnosticFault>,
}

/// Unified single-layer support archive manifest (`manifest.json`) written by `hwbox grab`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrabManifestV1 {
    pub schema_version: u32,
    pub hwbox_version: String,
    pub captured_at_utc: String,
    pub mode: String,
    pub host_hostname: String,
    pub boot_id: String,
    pub redacted: bool,
    pub no_collect: bool,
    pub full_ring_included: bool,
    pub live_included: bool,
    pub boot_history_included: bool,
    pub requested_last: u32,
    pub incident_count: u32,
    #[serde(default)]
    pub incidents: Vec<BundleIndexEntry>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neutral_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncation_report: Option<TruncationReportV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requested_collectors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_collectors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<BatchContextV1>,
}

/// Machine-readable single-line JSON output emitted by `hwbox grab --json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrabResultV1 {
    pub ok: bool,
    pub hwbox_version: String,
    pub output_path: String,
    pub archive_root: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub redacted: bool,
    pub incident_count: u32,
    pub full_ring_included: bool,
    pub live_included: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_attribution: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_provider: Option<String>,
    pub doctor_warn_count: u32,
    pub doctor_fail_count: u32,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neutral_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncation_report: Option<TruncationReportV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requested_collectors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_collectors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_included: Option<bool>,
}

/// Serializable readiness check summary shared by `CheckReportV1` (`hwbox check --json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheckSummary {
    pub name: String,
    pub status: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Machine-readable single-line JSON health dashboard emitted by `hwbox check --json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckReportV1 {
    pub schema_version: u32,
    pub hwbox_version: String,
    pub checked_at_utc: String,
    pub host: HostIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_s: Option<u64>,
    pub strict_ok: bool,
    #[serde(default)]
    pub strict_reasons: Vec<String>,
    pub ring_exists: bool,
    pub ring_valid_frames: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_frame_age_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blackbox_tail: Option<BlackboxTailSummary>,
    #[serde(default)]
    pub idle_poll_applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_incident: Option<BundleIndexEntry>,
    pub doctor_ok_count: u32,
    pub doctor_info_count: u32,
    pub doctor_warn_count: u32,
    pub doctor_fail_count: u32,
    #[serde(default)]
    pub doctor_checks: Vec<DoctorCheckSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_resources: Option<HostResourcesV1>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub collectors: BTreeMap<String, CollectorHealth>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boot_history: Vec<BootHistoryEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fault_timeline: Vec<DiagnosticFault>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v050_types_roundtrip_and_backward_compat_defaults() {
        let ucs = UserspaceCrashSummary {
            total_crashes: 3,
            sigsegv_count: 2,
            sigill_count: 1,
            sigbus_count: 0,
            pointer_anomaly_count: 1,
            distinct_binaries: vec!["worker_bin_a".to_string(), "worker_bin_b".to_string()],
            suspected_hw_storm: true,
            storm_reason: Some("multi_binary_crash_storm".to_string()),
            samples: vec!["worker_bin_a[10]: segfault ...".to_string()],
        };
        let ucs_json = serde_json::to_string(&ucs).expect("serialize UserspaceCrashSummary");
        let ucs_back: UserspaceCrashSummary =
            serde_json::from_str(&ucs_json).expect("deserialize UserspaceCrashSummary");
        assert_eq!(ucs_back, ucs);

        let idx = BundleIndexV1 {
            schema_version: BUNDLE_INDEX_SCHEMA_VERSION,
            hwbox_version: crate::PRODUCT_VERSION.to_string(),
            generated_at_utc: "2026-12-06T09:00:00Z".to_string(),
            mode: "multi_incident".to_string(),
            host_hostname: "REDACTED-HOST".to_string(),
            redacted: true,
            full_ring_included: true,
            incident_count: 1,
            incidents: vec![BundleIndexEntry {
                incident_id: "20261206T080000Z-0000-11223344".to_string(),
                boot_id: "11223344".to_string(),
                generated_at_utc: "2026-12-06T08:00:00Z".to_string(),
                priority: "P4".to_string(),
                category: "silent_hard_reset".to_string(),
                attribution: Some("hardware_oc_suspected".to_string()),
                oc_posture: Some("overclocked".to_string()),
                summary: "P4 silent_hard_reset".to_string(),
                relative_dir: "incidents/20261206T080000Z-0000-11223344".to_string(),
            }],
        };
        let idx_json = serde_json::to_string(&idx).expect("serialize BundleIndexV1");
        let idx_back: BundleIndexV1 =
            serde_json::from_str(&idx_json).expect("deserialize BundleIndexV1");
        assert_eq!(idx_back, idx);

        let live = LiveSnapshotV1 {
            schema_version: LIVE_SNAPSHOT_SCHEMA_VERSION,
            hwbox_version: crate::PRODUCT_VERSION.to_string(),
            captured_at_utc: "2026-12-06T09:00:00Z".to_string(),
            host: HostIdentity {
                hostname: "node-sim-amd".to_string(),
                kernel: "6.8.0-sim".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            boot_id: "11223344-5566-7788-99aa-bbccddeeff00".to_string(),
            uptime_s: Some(3600),
            kernel_cmdline_flags: None,
            oc_posture: None,
            hardware_health: None,
            software_faults: Vec::new(),
            mca_faults: Vec::new(),
            userspace_crashes: Some(ucs),
            blackbox_tail: None,
            warnings: vec!["suspected_hw_storm".to_string()],
            summary_lines: vec!["live snapshot ok".to_string()],
            host_resources: None,
            collectors: BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        };
        let live_json = serde_json::to_string(&live).expect("serialize LiveSnapshotV1");
        let live_back: LiveSnapshotV1 =
            serde_json::from_str(&live_json).expect("deserialize LiveSnapshotV1");
        assert_eq!(live_back, live);
    }

    #[test]
    fn v060_grab_and_check_types_roundtrip() {
        let entry = BundleIndexEntry {
            incident_id: "20261206T080000Z-0000-11223344".to_string(),
            boot_id: "11223344".to_string(),
            generated_at_utc: "2026-12-06T08:00:00Z".to_string(),
            priority: "P4".to_string(),
            category: "silent_hard_reset".to_string(),
            attribution: Some("hardware_oc_suspected".to_string()),
            oc_posture: Some("overclocked".to_string()),
            summary: "P4 silent_hard_reset".to_string(),
            relative_dir: "incidents/20261206T080000Z-0000-11223344".to_string(),
        };

        let manifest = GrabManifestV1 {
            schema_version: GRAB_MANIFEST_SCHEMA_VERSION,
            hwbox_version: crate::PRODUCT_VERSION.to_string(),
            captured_at_utc: "2026-12-06T12:00:00Z".to_string(),
            mode: "unified_grab".to_string(),
            host_hostname: "REDACTED-HOST".to_string(),
            boot_id: "11223344-5566-7788-99aa-bbccddeeff00".to_string(),
            redacted: true,
            no_collect: false,
            full_ring_included: true,
            live_included: true,
            boot_history_included: true,
            requested_last: 3,
            incident_count: 1,
            incidents: vec![entry.clone()],
            warnings: vec!["no_warnings_sample".to_string()],
            ..GrabManifestV1::default()
        };
        let manifest_json = serde_json::to_string(&manifest).expect("serialize GrabManifestV1");
        let manifest_back: GrabManifestV1 =
            serde_json::from_str(&manifest_json).expect("deserialize GrabManifestV1");
        assert_eq!(manifest_back, manifest);

        let grab_res = GrabResultV1 {
            ok: true,
            hwbox_version: crate::PRODUCT_VERSION.to_string(),
            output_path: "/tmp/hwbox-grab-20261206T120000Z.tar.gz".to_string(),
            archive_root: "hwbox-grab-20261206T120000Z".to_string(),
            size_bytes: 12345,
            sha256: "a".repeat(64),
            redacted: true,
            incident_count: 1,
            full_ring_included: true,
            live_included: true,
            latest_verdict: Some("P4 silent_hard_reset".to_string()),
            latest_attribution: Some("hardware_oc_suspected".to_string()),
            active_provider: Some("native".to_string()),
            doctor_warn_count: 1,
            doctor_fail_count: 0,
            warnings: Vec::new(),
            ..GrabResultV1::default()
        };
        let grab_res_json = serde_json::to_string(&grab_res).expect("serialize GrabResultV1");
        let grab_res_back: GrabResultV1 =
            serde_json::from_str(&grab_res_json).expect("deserialize GrabResultV1");
        assert_eq!(grab_res_back, grab_res);

        let check = CheckReportV1 {
            schema_version: CHECK_REPORT_SCHEMA_VERSION,
            hwbox_version: crate::PRODUCT_VERSION.to_string(),
            checked_at_utc: "2026-12-06T12:00:00Z".to_string(),
            host: HostIdentity {
                hostname: "node-sim-amd".to_string(),
                kernel: "6.8.0-sim".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            uptime_s: Some(7200),
            strict_ok: true,
            strict_reasons: Vec::new(),
            ring_exists: true,
            ring_valid_frames: 120,
            last_frame_age_s: Some(1),
            active_provider: Some("native".to_string()),
            provider_state: Some("ok".to_string()),
            blackbox_tail: None,
            idle_poll_applied: true,
            latest_incident: Some(entry),
            doctor_ok_count: 9,
            doctor_info_count: 3,
            doctor_warn_count: 1,
            doctor_fail_count: 0,
            doctor_checks: vec![DoctorCheckSummary {
                name: "blackbox_ring".to_string(),
                status: "ok".to_string(),
                detail: "ring file present".to_string(),
                hint: None,
            }],
            host_resources: None,
            collectors: BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        };
        let check_json = serde_json::to_string(&check).expect("serialize CheckReportV1");
        let check_back: CheckReportV1 =
            serde_json::from_str(&check_json).expect("deserialize CheckReportV1");
        assert_eq!(check_back, check);
    }
}
