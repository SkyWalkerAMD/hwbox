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
}
