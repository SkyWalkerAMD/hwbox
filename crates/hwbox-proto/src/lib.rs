#![forbid(unsafe_code)]

pub mod api;
pub mod diagnostics;
pub mod fault;
pub mod hash;
pub mod ingest;
pub mod report;
pub mod udp;

pub const PRODUCT_NAME: &str = "hwbox";
pub const PRODUCT_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use diagnostics::{
    BootHistoryEntry, CollectorHealth, CollectorHealthStatus, DiagnosticCategory, DiagnosticFault,
    DiagnosticScope, DiagnosticSeverity, DiagnosticsOptions, DiagnosticsSummaryV1, HostResourcesV1,
    DEFAULT_COLLECTOR_TIMEOUT_MS, DEFAULT_SINCE_BOOTS, DEFAULT_SINCE_DAYS,
    DEFAULT_TOTAL_TIMEOUT_MS, DIAGNOSTICS_SCHEMA_VERSION, MAX_COLLECTOR_TIMEOUT_MS,
    MAX_SINCE_BOOTS, MAX_SINCE_DAYS, MAX_TOTAL_TIMEOUT_MS, MIN_COLLECTOR_TIMEOUT_MS,
    MIN_TOTAL_TIMEOUT_MS,
};
pub use report::{
    BundleIndexEntry, BundleIndexV1, CheckReportV1, DoctorCheckSummary, GrabManifestV1,
    GrabResultV1, HostIdentity, LiveSnapshotV1, UserspaceCrashSummary, BUNDLE_INDEX_SCHEMA_VERSION,
    CHECK_REPORT_SCHEMA_VERSION, GRAB_MANIFEST_SCHEMA_VERSION, LIVE_SNAPSHOT_SCHEMA_VERSION,
};
