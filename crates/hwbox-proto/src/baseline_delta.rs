//! Incremental baseline delta schema (`baseline-delta-v1`) for `hwbox api diagnostics --since-baseline`.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`), deterministic ordering, zero external dependencies
//! beyond `serde`.

use serde::{Deserialize, Serialize};

use crate::diagnostics::{
    CollectorHealthStatus, DiagnosticCategory, DiagnosticScope, DiagnosticSeverity,
};

/// Change classification for a tracked hardware or kernel fault counter between baseline and current.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CounterDeltaStatus {
    Unchanged,
    Increased,
    ResetOrWrapped,
}

impl CounterDeltaStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Increased => "increased",
            Self::ResetOrWrapped => "reset_or_wrapped",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "unchanged" => Some(Self::Unchanged),
            "increased" => Some(Self::Increased),
            "reset_or_wrapped" => Some(Self::ResetOrWrapped),
            _ => None,
        }
    }
}

/// Deterministic baseline-vs-current counter delta entry for a single tracked metric.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterDeltaV1 {
    pub metric: String,
    pub baseline: u64,
    pub current: u64,
    pub delta: u64,
    pub status: CounterDeltaStatus,
}

/// Classification describing how a current diagnostic fault compares against the baseline snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultDeltaKind {
    NewFault,
    CountIncreased,
    SeverityEscalated,
    ResetOrWrapped,
    Preexisting,
}

impl FaultDeltaKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NewFault => "new_fault",
            Self::CountIncreased => "count_increased",
            Self::SeverityEscalated => "severity_escalated",
            Self::ResetOrWrapped => "reset_or_wrapped",
            Self::Preexisting => "preexisting",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "new_fault" => Some(Self::NewFault),
            "count_increased" => Some(Self::CountIncreased),
            "severity_escalated" => Some(Self::SeverityEscalated),
            "reset_or_wrapped" => Some(Self::ResetOrWrapped),
            "preexisting" => Some(Self::Preexisting),
            _ => None,
        }
    }

    /// Returns `true` when this fault represents window-new anomaly activity since baseline.
    pub fn is_window_new(&self) -> bool {
        !matches!(self, Self::Preexisting)
    }
}

/// Fault-level delta entry separating window-new anomalies from preexisting historical carry-overs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaFaultEntryV1 {
    pub id: String,
    pub category: DiagnosticCategory,
    pub severity: DiagnosticSeverity,
    pub scope: DiagnosticScope,
    pub source: String,
    pub kind: FaultDeltaKind,
    pub baseline_count: u64,
    pub current_count: u64,
    pub delta_count: u64,
    pub summary: String,
}

/// Collector health regression entry emitted when a collector newly degrades relative to baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorDeltaEntryV1 {
    pub collector: String,
    #[serde(default)]
    pub baseline_status: Option<CollectorHealthStatus>,
    pub current_status: CollectorHealthStatus,
    pub detail: String,
}

/// Structured incremental delta comparing a current [`crate::diagnostics::DiagnosticsSummaryV1`]
/// snapshot against an earlier baseline snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineDeltaV1 {
    #[serde(default)]
    pub baseline_generated_at: Option<String>,
    #[serde(default)]
    pub baseline_boot_id: Option<String>,
    #[serde(default)]
    pub current_boot_id: Option<String>,
    pub reboot_detected: bool,
    pub has_new_anomalies: bool,
    pub new_critical_count: u64,
    pub new_warning_count: u64,
    pub new_info_count: u64,
    pub preexisting_fault_count: u64,
    #[serde(default)]
    pub counter_deltas: Vec<CounterDeltaV1>,
    #[serde(default)]
    pub new_faults: Vec<DeltaFaultEntryV1>,
    #[serde(default)]
    pub preexisting_faults: Vec<DeltaFaultEntryV1>,
    #[serde(default)]
    pub resolved_fault_ids: Vec<String>,
    #[serde(default)]
    pub collector_regressions: Vec<CollectorDeltaEntryV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn counter_delta_status_roundtrips_all_variants() {
        let cases = [
            (CounterDeltaStatus::Unchanged, "unchanged"),
            (CounterDeltaStatus::Increased, "increased"),
            (CounterDeltaStatus::ResetOrWrapped, "reset_or_wrapped"),
        ];
        for (variant, expected) in cases {
            assert_eq!(variant.as_str(), expected);
            assert_eq!(CounterDeltaStatus::from_name(expected), Some(variant));
            let encoded = serde_json::to_string(&variant).expect("serialize status");
            assert_eq!(encoded, format!("\"{expected}\""));
            let decoded: CounterDeltaStatus =
                serde_json::from_str(&encoded).expect("deserialize status");
            assert_eq!(decoded, variant);
        }
        assert_eq!(CounterDeltaStatus::from_name("other"), None);
    }

    #[test]
    fn fault_delta_kind_roundtrips_all_variants() {
        let cases = [
            (FaultDeltaKind::NewFault, "new_fault", true),
            (FaultDeltaKind::CountIncreased, "count_increased", true),
            (
                FaultDeltaKind::SeverityEscalated,
                "severity_escalated",
                true,
            ),
            (FaultDeltaKind::ResetOrWrapped, "reset_or_wrapped", true),
            (FaultDeltaKind::Preexisting, "preexisting", false),
        ];
        for (variant, expected, is_new) in cases {
            assert_eq!(variant.as_str(), expected);
            assert_eq!(variant.is_window_new(), is_new);
            assert_eq!(FaultDeltaKind::from_name(expected), Some(variant));
            let encoded = serde_json::to_string(&variant).expect("serialize kind");
            assert_eq!(encoded, format!("\"{expected}\""));
            let decoded: FaultDeltaKind = serde_json::from_str(&encoded).expect("deserialize kind");
            assert_eq!(decoded, variant);
        }
        assert_eq!(FaultDeltaKind::from_name("unknown"), None);
    }

    #[test]
    fn baseline_delta_v1_roundtrips_and_omits_empty_notes() {
        let delta = BaselineDeltaV1 {
            baseline_generated_at: Some("2026-12-20T01:00:00Z".to_string()),
            baseline_boot_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
            current_boot_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
            reboot_detected: false,
            has_new_anomalies: true,
            new_critical_count: 1,
            new_warning_count: 0,
            new_info_count: 0,
            preexisting_fault_count: 1,
            counter_deltas: vec![CounterDeltaV1 {
                metric: "edac_ue".to_string(),
                baseline: 0,
                current: 2,
                delta: 2,
                status: CounterDeltaStatus::Increased,
            }],
            new_faults: vec![DeltaFaultEntryV1 {
                id: "flt_0000000000000001".to_string(),
                category: DiagnosticCategory::HardwareError,
                severity: DiagnosticSeverity::Critical,
                scope: DiagnosticScope::CurrentBoot,
                source: "edac_sysfs".to_string(),
                kind: FaultDeltaKind::NewFault,
                baseline_count: 0,
                current_count: 2,
                delta_count: 2,
                summary: "EDAC uncorrectable ECC errors on mc0 (UE=2)".to_string(),
            }],
            preexisting_faults: vec![DeltaFaultEntryV1 {
                id: "flt_0000000000000002".to_string(),
                category: DiagnosticCategory::ThermalThrottle,
                severity: DiagnosticSeverity::Warning,
                scope: DiagnosticScope::CurrentBoot,
                source: "thermal_sysfs".to_string(),
                kind: FaultDeltaKind::Preexisting,
                baseline_count: 1,
                current_count: 1,
                delta_count: 0,
                summary: "CPU thermal throttle counters non-zero (total=1)".to_string(),
            }],
            resolved_fault_ids: vec!["flt_0000000000000003".to_string()],
            collector_regressions: vec![CollectorDeltaEntryV1 {
                collector: "bmc_sel".to_string(),
                baseline_status: Some(CollectorHealthStatus::Ok),
                current_status: CollectorHealthStatus::Timeout,
                detail: "timed out querying BMC SEL".to_string(),
            }],
            notes: Vec::new(),
        };

        let val: Value = serde_json::to_value(&delta).expect("serialize BaselineDeltaV1");
        assert!(val.get("notes").is_none(), "empty notes must be omitted");

        let decoded: BaselineDeltaV1 =
            serde_json::from_value(val).expect("deserialize BaselineDeltaV1");
        assert_eq!(decoded, delta);
    }

    #[test]
    fn baseline_delta_v1_preserves_notes_and_none_baseline_status() {
        let delta = BaselineDeltaV1 {
            baseline_generated_at: None,
            baseline_boot_id: Some("boot-a".to_string()),
            current_boot_id: Some("boot-b".to_string()),
            reboot_detected: true,
            has_new_anomalies: true,
            new_critical_count: 0,
            new_warning_count: 0,
            new_info_count: 0,
            preexisting_fault_count: 0,
            counter_deltas: vec![CounterDeltaV1 {
                metric: "edac_ce".to_string(),
                baseline: 10,
                current: 2,
                delta: 2,
                status: CounterDeltaStatus::ResetOrWrapped,
            }],
            new_faults: Vec::new(),
            preexisting_faults: Vec::new(),
            resolved_fault_ids: Vec::new(),
            collector_regressions: vec![CollectorDeltaEntryV1 {
                collector: "amd_gpu".to_string(),
                baseline_status: None,
                current_status: CollectorHealthStatus::Error,
                detail: "sysfs read error".to_string(),
            }],
            notes: vec!["reboot detected across baseline window".to_string()],
        };

        let val: Value = serde_json::to_value(&delta).expect("serialize BaselineDeltaV1");
        assert_eq!(
            val["notes"],
            serde_json::json!(["reboot detected across baseline window"])
        );
        assert!(val["collector_regressions"][0]["baseline_status"].is_null());

        let decoded: BaselineDeltaV1 =
            serde_json::from_value(val).expect("deserialize BaselineDeltaV1");
        assert_eq!(decoded, delta);
    }
}
