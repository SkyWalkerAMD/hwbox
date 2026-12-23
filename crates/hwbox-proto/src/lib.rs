#![forbid(unsafe_code)]

pub mod api;
pub mod baseline_delta;
pub mod collector_filter;
pub mod context;
pub mod diagnostics;
pub mod fault;
pub mod hash;
pub mod ingest;
pub mod neutral;
pub mod redact_net;
pub mod report;
pub mod truncation;
pub mod udp;

pub const PRODUCT_NAME: &str = "hwbox";
pub const PRODUCT_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use baseline_delta::{
    BaselineDeltaV1, CollectorDeltaEntryV1, CounterDeltaStatus, CounterDeltaV1, DeltaFaultEntryV1,
    FaultDeltaKind,
};
pub use collector_filter::{
    format_valid_collectors_hint, is_canonical_collector, lookup_collector_group,
    skipped_collector_health, CollectorFilter, BUILTIN_COLLECTOR_GROUPS, CANONICAL_COLLECTORS,
    LEGACY_V070_COLLECTORS, MAX_COLLECTOR_SPEC_BYTES,
};
pub use context::{
    is_sensitive_context_key, is_serial_or_host_context_key, redact_batch_context,
    validate_and_sanitize_context_value, validate_correlation_id, BatchContextV1,
    MAX_CONTEXT_JSON_BYTES, MAX_CONTEXT_JSON_DEPTH, MAX_CONTEXT_JSON_NODES, MAX_CONTEXT_STRING_LEN,
    MAX_CORRELATION_ID_LEN,
};
pub use diagnostics::{
    BootHistoryEntry, CollectorHealth, CollectorHealthStatus, DiagnosticCategory, DiagnosticFault,
    DiagnosticScope, DiagnosticSeverity, DiagnosticsOptions, DiagnosticsSummaryV1, HostResourcesV1,
    DEFAULT_COLLECTOR_TIMEOUT_MS, DEFAULT_SINCE_BOOTS, DEFAULT_SINCE_DAYS,
    DEFAULT_TOTAL_TIMEOUT_MS, DIAGNOSTICS_SCHEMA_VERSION, MAX_COLLECTOR_TIMEOUT_MS,
    MAX_SINCE_BOOTS, MAX_SINCE_DAYS, MAX_TOTAL_TIMEOUT_MS, MIN_COLLECTOR_TIMEOUT_MS,
    MIN_TOTAL_TIMEOUT_MS,
};
pub use neutral::{
    is_safe_archive_member_path, neutral_config_header, neutral_default_filename,
    neutral_redaction_notice_header, neutral_summary_title, scrub_brand_tokens_for_neutral_mode,
    scrub_json_for_neutral_mode, validate_neutral_root, MAX_NEUTRAL_ROOT_LEN,
};
pub use redact_net::{
    is_protected_net_key, redact_network_json, redact_network_text, REDACTED_IP, REDACTED_MAC,
};
pub use report::{
    BundleIndexEntry, BundleIndexV1, CheckReportV1, DoctorCheckSummary, GrabManifestV1,
    GrabResultV1, HostIdentity, LiveSnapshotV1, UserspaceCrashSummary, BUNDLE_INDEX_SCHEMA_VERSION,
    CHECK_REPORT_SCHEMA_VERSION, GRAB_MANIFEST_SCHEMA_VERSION, LIVE_SNAPSHOT_SCHEMA_VERSION,
};
pub use truncation::{
    parse_byte_size, parse_max_archive_bytes, TruncatedEntryV1, TruncationAction,
    TruncationReportV1, MAX_ARCHIVE_BUDGET_BYTES, MIN_ARCHIVE_BUDGET_BYTES,
};
