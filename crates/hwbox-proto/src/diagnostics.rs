//! Unified v0.7.0 pre-install historical fault forensics, host resources, and collector health schema (`diagnostics-v1`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::baseline_delta::BaselineDeltaV1;
use crate::collector_filter::CollectorFilter;
use crate::context::BatchContextV1;
use crate::fault::Severity;

/// Canonical schema identifier for standalone [`DiagnosticsSummaryV1`] documents.
pub const DIAGNOSTICS_SCHEMA_VERSION: &str = "diagnostics-v1";

/// Default maximum historical boots scanned when `--history` / `--include-pre-install` is active.
pub const DEFAULT_SINCE_BOOTS: u32 = 5;
/// Hard upper bound for `--since-boots`.
pub const MAX_SINCE_BOOTS: u32 = 50;

/// Default maximum lookback window (days) when `--history` / `--include-pre-install` is active.
pub const DEFAULT_SINCE_DAYS: u32 = 30;
/// Hard upper bound for `--since-days`.
pub const MAX_SINCE_DAYS: u32 = 365;

/// Default per-collector wall-clock timeout budget (milliseconds).
pub const DEFAULT_COLLECTOR_TIMEOUT_MS: u64 = 5_000;
/// Minimum permitted per-collector timeout budget (milliseconds).
pub const MIN_COLLECTOR_TIMEOUT_MS: u64 = 500;
/// Maximum permitted per-collector timeout budget (milliseconds).
pub const MAX_COLLECTOR_TIMEOUT_MS: u64 = 60_000;

/// Default total wall-clock timeout budget across all forensic collectors (milliseconds).
pub const DEFAULT_TOTAL_TIMEOUT_MS: u64 = 20_000;
/// Minimum permitted total timeout budget (milliseconds).
pub const MIN_TOTAL_TIMEOUT_MS: u64 = 1_000;
/// Maximum permitted total timeout budget (milliseconds).
pub const MAX_TOTAL_TIMEOUT_MS: u64 = 300_000;

/// Structured 6-state health status for an individual diagnostic collector (`collectors.<name>.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorHealthStatus {
    Ok,
    Disabled,
    NotSupported,
    PermissionDenied,
    Timeout,
    Error,
}

impl CollectorHealthStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Disabled => "disabled",
            Self::NotSupported => "not_supported",
            Self::PermissionDenied => "permission_denied",
            Self::Timeout => "timeout",
            Self::Error => "error",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "ok" => Some(Self::Ok),
            "disabled" => Some(Self::Disabled),
            "not_supported" => Some(Self::NotSupported),
            "permission_denied" => Some(Self::PermissionDenied),
            "timeout" => Some(Self::Timeout),
            "error" => Some(Self::Error),
            _ => None,
        }
    }

    /// Returns `true` when the collector encountered a runtime failure, permission block, or timeout.
    pub fn is_degraded(&self) -> bool {
        matches!(self, Self::PermissionDenied | Self::Timeout | Self::Error)
    }
}

/// Execution health and observability metrics for one named collector (`collectors.<name>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorHealth {
    pub status: CollectorHealthStatus,
    pub detail: String,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub records_found: u64,
    /// Optional granular isolation status (e.g. `"timeout_isolated"` when a timed-out subprocess
    /// process group was isolated/terminated without hanging `hwbox`). Omitted when unset for
    /// 100% v0.7.0 JSON parity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collector_status: Option<String>,
}

impl CollectorHealth {
    pub fn new(status: CollectorHealthStatus, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: detail.into(),
            duration_ms: 0,
            records_found: 0,
            collector_status: None,
        }
    }

    pub fn with_metrics(
        status: CollectorHealthStatus,
        detail: impl Into<String>,
        duration_ms: u64,
        records_found: u64,
    ) -> Self {
        Self {
            status,
            detail: detail.into(),
            duration_ms,
            records_found,
            collector_status: None,
        }
    }

    pub fn ok(detail: impl Into<String>, duration_ms: u64, records_found: u64) -> Self {
        Self::with_metrics(
            CollectorHealthStatus::Ok,
            detail,
            duration_ms,
            records_found,
        )
    }

    pub fn with_collector_status(mut self, collector_status: impl Into<String>) -> Self {
        self.collector_status = Some(collector_status.into());
        self
    }
}

/// Accurate point-in-time host memory, disk, uptime, boot ID, and kernel taint snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostResourcesV1 {
    pub total_mem_mib: u64,
    pub avail_mem_mib: u64,
    pub mem_source: String,
    pub disk_path: String,
    pub total_disk_mib: u64,
    pub avail_disk_mib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_disk_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_avail_disk_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_tainted: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kernel_taint_flags: Vec<String>,
}

/// Single entry in the multi-boot lifecycle timeline (`journald`, `wtmp`, `last -x`, or `proc_boot_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootHistoryEntry {
    pub boot_offset: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean_shutdown: Option<bool>,
    pub source: String,
}

/// Consumer-aligned 6-category fault taxonomy for unified diagnostic timelines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticCategory {
    HardwareError,
    ThermalThrottle,
    PowerLimit,
    ResourceExhaustion,
    StabilityFault,
    TimeoutOrComm,
}

impl DiagnosticCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HardwareError => "hardware_error",
            Self::ThermalThrottle => "thermal_throttle",
            Self::PowerLimit => "power_limit",
            Self::ResourceExhaustion => "resource_exhaustion",
            Self::StabilityFault => "stability_fault",
            Self::TimeoutOrComm => "timeout_or_comm",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "hardware_error" => Some(Self::HardwareError),
            "thermal_throttle" => Some(Self::ThermalThrottle),
            "power_limit" => Some(Self::PowerLimit),
            "resource_exhaustion" => Some(Self::ResourceExhaustion),
            "stability_fault" => Some(Self::StabilityFault),
            "timeout_or_comm" => Some(Self::TimeoutOrComm),
            _ => None,
        }
    }
}

/// Normalized severity level for unified diagnostic timeline faults (ordered `Info < Warning < Critical`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Critical,
}

impl DiagnosticSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

impl From<Severity> for DiagnosticSeverity {
    fn from(sev: Severity) -> Self {
        match sev {
            Severity::Info => Self::Info,
            Severity::Warning => Self::Warning,
            Severity::Error | Severity::Fatal => Self::Critical,
        }
    }
}

/// Temporal/persistence scope classifying where a fault was observed relative to the current boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticScope {
    CurrentBoot,
    PreviousBoot,
    PreInstallHistory,
    FirmwarePersistent,
}

impl DiagnosticScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CurrentBoot => "current_boot",
            Self::PreviousBoot => "previous_boot",
            Self::PreInstallHistory => "pre_install_history",
            Self::FirmwarePersistent => "firmware_persistent",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "current_boot" => Some(Self::CurrentBoot),
            "previous_boot" => Some(Self::PreviousBoot),
            "pre_install_history" => Some(Self::PreInstallHistory),
            "firmware_persistent" => Some(Self::FirmwarePersistent),
            _ => None,
        }
    }
}

/// Deduplicated, attributed fault entry in the v0.7.0 unified forensic timeline.
///
/// `boot_id` and `boot_offset` intentionally serialize as explicit JSON `null` when `None`
/// (e.g. for `firmware_persistent` entries) so downstream consumers can always access them directly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticFault {
    pub id: String,
    pub category: DiagnosticCategory,
    pub severity: DiagnosticSeverity,
    pub scope: DiagnosticScope,
    #[serde(default)]
    pub boot_id: Option<String>,
    #[serde(default)]
    pub boot_offset: Option<i32>,
    pub source: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub corroborating_sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<String>,
    pub count: u64,
    pub summary: String,
    pub raw_excerpt: String,
    pub probable_cause: String,
    pub suggested_action: String,
}

/// Shared execution parameters controlling historical lookback, UTC time windows, targeted
/// collector allowlists, batch context, and per-collector/total timeouts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsOptions {
    pub history_included: bool,
    pub since_boots: u32,
    pub since_days: u32,
    pub collector_timeout_ms: u64,
    pub total_timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_utc_s: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_utc_s: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collector_filter: Option<CollectorFilter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<BatchContextV1>,
}

impl Default for DiagnosticsOptions {
    fn default() -> Self {
        Self {
            history_included: false,
            since_boots: DEFAULT_SINCE_BOOTS,
            since_days: DEFAULT_SINCE_DAYS,
            collector_timeout_ms: DEFAULT_COLLECTOR_TIMEOUT_MS,
            total_timeout_ms: DEFAULT_TOTAL_TIMEOUT_MS,
            since_utc_s: None,
            until_utc_s: None,
            collector_filter: None,
            context: None,
        }
    }
}

/// Standalone read-only diagnostic summary (`diagnostics-v1`), emitted by `hwbox api diagnostics`
/// and shared across v0.7.0+ forensic workflows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsSummaryV1 {
    pub schema_version: String,
    pub hwbox_version: String,
    pub generated_at: String,
    pub history_included: bool,
    pub since_boots: u32,
    pub since_days: u32,
    pub collector_timeout_ms: u64,
    pub total_timeout_ms: u64,
    pub total_duration_ms: u64,
    pub partial_degraded: bool,
    pub host_resources: HostResourcesV1,
    #[serde(default)]
    pub collectors: BTreeMap<String, CollectorHealth>,
    #[serde(default)]
    pub boot_history: Vec<BootHistoryEntry>,
    #[serde(default)]
    pub fault_timeline: Vec<DiagnosticFault>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requested_collectors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_collectors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<BatchContextV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_delta: Option<BaselineDeltaV1>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{
        CheckReportV1, HostIdentity, IncidentReport, LiveSnapshotV1, CHECK_REPORT_SCHEMA_VERSION,
        LIVE_SNAPSHOT_SCHEMA_VERSION,
    };
    use serde_json::{json, Value};

    #[test]
    fn collector_health_status_enum_roundtrips_all_variants() {
        let cases = [
            (CollectorHealthStatus::Ok, "ok", false),
            (CollectorHealthStatus::Disabled, "disabled", false),
            (CollectorHealthStatus::NotSupported, "not_supported", false),
            (
                CollectorHealthStatus::PermissionDenied,
                "permission_denied",
                true,
            ),
            (CollectorHealthStatus::Timeout, "timeout", true),
            (CollectorHealthStatus::Error, "error", true),
        ];
        for (variant, expected, degraded) in cases {
            assert_eq!(variant.as_str(), expected);
            assert_eq!(CollectorHealthStatus::from_name(expected), Some(variant));
            assert_eq!(variant.is_degraded(), degraded);
            let encoded = serde_json::to_string(&variant).expect("serialize status");
            assert_eq!(encoded, format!("\"{expected}\""));
            let decoded: CollectorHealthStatus =
                serde_json::from_str(&encoded).expect("deserialize status");
            assert_eq!(decoded, variant);
        }
        assert_eq!(CollectorHealthStatus::from_name("unknown"), None);
    }

    #[test]
    fn diagnostic_category_severity_scope_roundtrip_all_variants() {
        let categories = [
            (DiagnosticCategory::HardwareError, "hardware_error"),
            (DiagnosticCategory::ThermalThrottle, "thermal_throttle"),
            (DiagnosticCategory::PowerLimit, "power_limit"),
            (
                DiagnosticCategory::ResourceExhaustion,
                "resource_exhaustion",
            ),
            (DiagnosticCategory::StabilityFault, "stability_fault"),
            (DiagnosticCategory::TimeoutOrComm, "timeout_or_comm"),
        ];
        for (cat, name) in categories {
            assert_eq!(cat.as_str(), name);
            assert_eq!(DiagnosticCategory::from_name(name), Some(cat));
            let s = serde_json::to_string(&cat).expect("serialize category");
            assert_eq!(s, format!("\"{name}\""));
            let back: DiagnosticCategory = serde_json::from_str(&s).expect("deserialize category");
            assert_eq!(back, cat);
        }

        let severities = [
            (DiagnosticSeverity::Info, "info"),
            (DiagnosticSeverity::Warning, "warning"),
            (DiagnosticSeverity::Critical, "critical"),
        ];
        for (sev, name) in severities {
            assert_eq!(sev.as_str(), name);
            assert_eq!(DiagnosticSeverity::from_name(name), Some(sev));
            let s = serde_json::to_string(&sev).expect("serialize severity");
            assert_eq!(s, format!("\"{name}\""));
            let back: DiagnosticSeverity = serde_json::from_str(&s).expect("deserialize severity");
            assert_eq!(back, sev);
        }
        assert!(DiagnosticSeverity::Info < DiagnosticSeverity::Warning);
        assert!(DiagnosticSeverity::Warning < DiagnosticSeverity::Critical);
        assert_eq!(
            DiagnosticSeverity::from(Severity::Fatal),
            DiagnosticSeverity::Critical
        );
        assert_eq!(
            DiagnosticSeverity::from(Severity::Error),
            DiagnosticSeverity::Critical
        );
        assert_eq!(
            DiagnosticSeverity::from(Severity::Warning),
            DiagnosticSeverity::Warning
        );
        assert_eq!(
            DiagnosticSeverity::from(Severity::Info),
            DiagnosticSeverity::Info
        );

        let scopes = [
            (DiagnosticScope::CurrentBoot, "current_boot"),
            (DiagnosticScope::PreviousBoot, "previous_boot"),
            (DiagnosticScope::PreInstallHistory, "pre_install_history"),
            (DiagnosticScope::FirmwarePersistent, "firmware_persistent"),
        ];
        for (scope, name) in scopes {
            assert_eq!(scope.as_str(), name);
            assert_eq!(DiagnosticScope::from_name(name), Some(scope));
            let s = serde_json::to_string(&scope).expect("serialize scope");
            assert_eq!(s, format!("\"{name}\""));
            let back: DiagnosticScope = serde_json::from_str(&s).expect("deserialize scope");
            assert_eq!(back, scope);
        }
    }

    #[test]
    fn diagnostic_fault_serializes_none_boot_fields_as_explicit_null() {
        let fault = DiagnosticFault {
            id: "a1b2c3d4e5f60708".to_string(),
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Critical,
            scope: DiagnosticScope::FirmwarePersistent,
            boot_id: None,
            boot_offset: None,
            source: "bmc_sel".to_string(),
            corroborating_sources: vec!["rasdaemon".to_string()],
            first_seen_at: Some("2026-12-10T01:02:03Z".to_string()),
            last_seen_at: Some("2026-12-14T22:11:00Z".to_string()),
            count: 3,
            summary: "Uncorrectable ECC error on DIMM_A1".to_string(),
            raw_excerpt: "SEL #0012 Memory Uncorrectable ECC DIMM_A1".to_string(),
            probable_cause: "Faulty DIMM or unstable memory timing/voltage".to_string(),
            suggested_action: "Inspect DIMM_A1 seating and run memory stress verification"
                .to_string(),
        };

        let val = serde_json::to_value(&fault).expect("serialize DiagnosticFault");
        assert!(val.get("boot_id").is_some(), "boot_id key must be present");
        assert!(val["boot_id"].is_null(), "boot_id must serialize as null");
        assert!(
            val.get("boot_offset").is_some(),
            "boot_offset key must be present"
        );
        assert!(
            val["boot_offset"].is_null(),
            "boot_offset must serialize as null"
        );

        let back: DiagnosticFault =
            serde_json::from_value(val).expect("deserialize DiagnosticFault");
        assert_eq!(back, fault);

        // Also accepts omitted boot_id / boot_offset for external producer compatibility.
        let omitted_json = json!({
            "id": "0011223344556677",
            "category": "thermal_throttle",
            "severity": "warning",
            "scope": "current_boot",
            "source": "thermal_throttle",
            "count": 2,
            "summary": "CPU package thermal throttle",
            "raw_excerpt": "cpu0/package_throttle_count=2",
            "probable_cause": "Cooling headroom saturated under sustained load",
            "suggested_action": "Inspect heatsink mounting, fan curve, and ambient airflow"
        });
        let parsed: DiagnosticFault =
            serde_json::from_value(omitted_json).expect("deserialize omitted boot fields");
        assert_eq!(parsed.boot_id, None);
        assert_eq!(parsed.boot_offset, None);
        assert!(parsed.corroborating_sources.is_empty());
    }

    #[test]
    fn diagnostics_summary_v1_roundtrips_completely() {
        let mut collectors = BTreeMap::new();
        collectors.insert(
            "bmc_sel".to_string(),
            CollectorHealth::with_metrics(
                CollectorHealthStatus::PermissionDenied,
                "EACCES opening /dev/ipmi0",
                12,
                0,
            ),
        );
        collectors.insert(
            "edac".to_string(),
            CollectorHealth::ok("2 memory controllers scanned", 4, 0),
        );

        let summary = DiagnosticsSummaryV1 {
            schema_version: DIAGNOSTICS_SCHEMA_VERSION.to_string(),
            hwbox_version: crate::PRODUCT_VERSION.to_string(),
            generated_at: "2026-12-15T04:30:00Z".to_string(),
            history_included: true,
            since_boots: DEFAULT_SINCE_BOOTS,
            since_days: DEFAULT_SINCE_DAYS,
            collector_timeout_ms: DEFAULT_COLLECTOR_TIMEOUT_MS,
            total_timeout_ms: DEFAULT_TOTAL_TIMEOUT_MS,
            total_duration_ms: 145,
            partial_degraded: true,
            host_resources: HostResourcesV1 {
                total_mem_mib: 131_072,
                avail_mem_mib: 118_400,
                mem_source: "proc_meminfo_mem_available".to_string(),
                disk_path: "/".to_string(),
                total_disk_mib: 512_000,
                avail_disk_mib: 310_200,
                state_disk_path: Some("/var/lib/hwbox".to_string()),
                state_avail_disk_mib: Some(310_200),
                uptime_s: Some(7_200),
                boot_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
                kernel_tainted: Some(0),
                kernel_taint_flags: Vec::new(),
            },
            collectors,
            boot_history: vec![BootHistoryEntry {
                boot_offset: 0,
                boot_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
                start_utc: Some("2026-12-15T02:30:00Z".to_string()),
                end_utc: None,
                clean_shutdown: None,
                source: "journald".to_string(),
            }],
            fault_timeline: vec![DiagnosticFault {
                id: "deadbeefcafebabe".to_string(),
                category: DiagnosticCategory::StabilityFault,
                severity: DiagnosticSeverity::Critical,
                scope: DiagnosticScope::PreviousBoot,
                boot_id: Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string()),
                boot_offset: Some(-1),
                source: "pstore".to_string(),
                corroborating_sources: Vec::new(),
                first_seen_at: Some("2026-12-15T02:28:11Z".to_string()),
                last_seen_at: Some("2026-12-15T02:28:11Z".to_string()),
                count: 1,
                summary: "Kernel panic captured in pstore".to_string(),
                raw_excerpt: "Kernel panic - not syncing: Fatal machine check".to_string(),
                probable_cause: "Uncorrectable hardware error or kernel fault".to_string(),
                suggested_action: "Correlate MCA bank and pstore stack trace".to_string(),
            }],
            since_utc: None,
            until_utc: None,
            requested_collectors: Vec::new(),
            skipped_collectors: Vec::new(),
            correlation_id: None,
            context: None,
            baseline_delta: None,
        };

        let raw = serde_json::to_string(&summary).expect("serialize DiagnosticsSummaryV1");
        let parsed: DiagnosticsSummaryV1 =
            serde_json::from_str(&raw).expect("deserialize DiagnosticsSummaryV1");
        assert_eq!(parsed, summary);
    }

    #[test]
    fn v060_json_deserializes_cleanly_into_v070_report_types_and_omits_empty_v070_fields() {
        // Legacy v0.6.0 CheckReportV1 JSON (none of the 4 v0.7.0 fields present)
        let v060_check_json = json!({
            "schema_version": CHECK_REPORT_SCHEMA_VERSION,
            "hwbox_version": "0.6.0",
            "checked_at_utc": "2026-12-06T12:00:00Z",
            "host": {
                "hostname": "node-sim-amd",
                "kernel": "6.8.0-sim",
                "arch": "x86_64",
                "lockdown": "none",
                "secure_boot": false
            },
            "uptime_s": 3600,
            "strict_ok": true,
            "strict_reasons": [],
            "ring_exists": true,
            "ring_valid_frames": 10,
            "last_frame_age_s": 1,
            "active_provider": "native",
            "provider_state": "ok",
            "idle_poll_applied": false,
            "doctor_ok_count": 8,
            "doctor_info_count": 2,
            "doctor_warn_count": 0,
            "doctor_fail_count": 0,
            "doctor_checks": []
        });
        let check: CheckReportV1 =
            serde_json::from_value(v060_check_json).expect("deserialize v0.6.0 CheckReportV1");
        assert!(check.host_resources.is_none());
        assert!(check.collectors.is_empty());
        assert!(check.boot_history.is_empty());
        assert!(check.fault_timeline.is_empty());
        let reser_check: Value = serde_json::to_value(&check).expect("reserialize CheckReportV1");
        assert!(reser_check.get("host_resources").is_none());
        assert!(reser_check.get("collectors").is_none());
        assert!(reser_check.get("boot_history").is_none());
        assert!(reser_check.get("fault_timeline").is_none());

        // Legacy v0.6.0 LiveSnapshotV1 JSON
        let v060_live_json = json!({
            "schema_version": LIVE_SNAPSHOT_SCHEMA_VERSION,
            "hwbox_version": "0.6.0",
            "captured_at_utc": "2026-12-06T12:00:00Z",
            "host": {
                "hostname": "node-sim-amd",
                "kernel": "6.8.0-sim",
                "arch": "x86_64",
                "lockdown": "none",
                "secure_boot": false
            },
            "boot_id": "11111111-2222-3333-4444-555555555555",
            "uptime_s": 120
        });
        let live: LiveSnapshotV1 =
            serde_json::from_value(v060_live_json).expect("deserialize v0.6.0 LiveSnapshotV1");
        assert!(live.host_resources.is_none());
        assert!(live.collectors.is_empty());
        assert!(live.boot_history.is_empty());
        assert!(live.fault_timeline.is_empty());
        let reser_live: Value = serde_json::to_value(&live).expect("reserialize LiveSnapshotV1");
        assert!(reser_live.get("host_resources").is_none());
        assert!(reser_live.get("collectors").is_none());

        // Legacy v0.6.0 IncidentReport JSON
        let v060_incident_json = json!({
            "schema_version": 1,
            "incident_id": "20261206T120000Z-0000-11111111",
            "kind": "boot_collect",
            "created_at_s": 1796558400,
            "boot_id": "11111111-2222-3333-4444-555555555555",
            "prev_boot_id": null,
            "host": HostIdentity {
                hostname: "node-sim-amd".to_string(),
                kernel: "6.8.0-sim".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            "verdict": {
                "priority": "P4",
                "category": "unknown",
                "confidence": "low",
                "summary": "No evidence",
                "primary_evidence_ids": [],
                "secondary_evidence_ids": [],
                "conflicts": []
            },
            "bmc_clock": {
                "bmc_present": false,
                "bmc_clock_valid": false,
                "delta_s": null,
                "host_sample_s": null,
                "bmc_sample_s": null
            },
            "silent_reset_summary": null,
            "baseline_snapshot": null,
            "correlations": [],
            "timeline": [],
            "events": [],
            "collectors_status": []
        });
        let incident: IncidentReport =
            serde_json::from_value(v060_incident_json).expect("deserialize v0.6.0 IncidentReport");
        assert!(incident.host_resources.is_none());
        assert!(incident.collectors.is_empty());
        assert!(incident.boot_history.is_empty());
        assert!(incident.fault_timeline.is_empty());
        let reser_inc: Value = serde_json::to_value(&incident).expect("reserialize IncidentReport");
        assert!(reser_inc.get("host_resources").is_none());
        assert!(reser_inc.get("collectors").is_none());
        assert!(reser_inc.get("boot_history").is_none());
        assert!(reser_inc.get("fault_timeline").is_none());
    }
}
