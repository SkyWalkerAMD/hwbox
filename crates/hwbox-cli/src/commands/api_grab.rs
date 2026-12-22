//! Structured `hwbox api grab --api 1` response builders, collector issue extraction,
//! and error-to-`ApiEnvelope` mapping (`hwbox-api-v1`, `mode = "rw"`, 0 stderr).

use std::collections::BTreeMap;

use hwbox_proto::api::{ApiEnvelope, ApiErrorCode, ApiMode};
use hwbox_proto::{CollectorHealth, CollectorHealthStatus, GrabResultV1, PRODUCT_VERSION};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Action identifier emitted in `hwbox-api-v1` envelopes for `api grab`.
#[allow(dead_code)]
pub const API_ACTION_GRAB: &str = "grab";

/// Explicit isolation marker recorded when a timed-out collector was isolated via process-group
/// termination / non-blocking D-state detach.
#[allow(dead_code)]
pub const COLLECTOR_STATUS_TIMEOUT_ISOLATED: &str = "timeout_isolated";

/// Single degraded or missing collector summary entry in `api grab --api 1` `data`.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorIssueV1 {
    pub collector: String,
    pub status: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collector_status: Option<String>,
}

/// Split collector health map into `(degraded_collectors, missing_collectors)`, both sorted
/// lexicographically by collector name:
/// - `degraded_collectors`: `permission_denied`, `timeout`, `error` (sets
///   `collector_status = Some("timeout_isolated")` when `detail` mentions `timeout_isolated`).
/// - `missing_collectors`: `not_supported`, `disabled`.
#[allow(dead_code)]
pub fn extract_collector_issues(
    collectors: &BTreeMap<String, CollectorHealth>,
) -> (Vec<CollectorIssueV1>, Vec<CollectorIssueV1>) {
    let mut degraded = Vec::new();
    let mut missing = Vec::new();

    for (name, health) in collectors {
        match health.status {
            CollectorHealthStatus::PermissionDenied
            | CollectorHealthStatus::Timeout
            | CollectorHealthStatus::Error => {
                let collector_status = health.collector_status.clone().or_else(|| {
                    if health
                        .detail
                        .to_ascii_lowercase()
                        .contains(COLLECTOR_STATUS_TIMEOUT_ISOLATED)
                    {
                        Some(COLLECTOR_STATUS_TIMEOUT_ISOLATED.to_string())
                    } else {
                        None
                    }
                });
                degraded.push(CollectorIssueV1 {
                    collector: name.clone(),
                    status: health.status.as_str().to_string(),
                    detail: health.detail.clone(),
                    collector_status,
                });
            }
            CollectorHealthStatus::NotSupported | CollectorHealthStatus::Disabled => {
                missing.push(CollectorIssueV1 {
                    collector: name.clone(),
                    status: health.status.as_str().to_string(),
                    detail: health.detail.clone(),
                    collector_status: None,
                });
            }
            CollectorHealthStatus::Ok => {}
        }
    }

    (degraded, missing)
}

/// Input payload assembled by the `api grab` execution path to construct a `hwbox-api-v1`
/// success envelope.
#[allow(dead_code)]
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ApiGrabBuildInput {
    pub output_path: String,
    pub archive_root: String,
    pub neutral_root: Option<String>,
    pub archive_format: Option<String>,
    pub size_bytes: u64,
    pub sha256: String,
    pub redacted: bool,
    pub incident_count: u32,
    pub full_ring_included: bool,
    pub live_included: bool,
    pub duration_ms: u64,
    pub latest_verdict: Option<String>,
    pub latest_attribution: Option<String>,
    pub active_provider: Option<String>,
    pub doctor_warn_count: u32,
    pub doctor_fail_count: u32,
    pub warnings: Vec<String>,
    pub degraded_collectors: Vec<CollectorIssueV1>,
    pub missing_collectors: Vec<CollectorIssueV1>,
    pub requested_collectors: Vec<String>,
    pub skipped_collectors: Vec<String>,
    pub truncation_report_json: Option<Value>,
    pub correlation_id: Option<String>,
    pub context_included: bool,
}

#[allow(dead_code)]
impl ApiGrabBuildInput {
    /// Seed an `ApiGrabBuildInput` from an existing `GrabResultV1` and total capture duration.
    pub fn from_grab_result(result: &GrabResultV1, duration_ms: u64) -> Self {
        Self {
            output_path: result.output_path.clone(),
            archive_root: result.archive_root.clone(),
            neutral_root: result.neutral_root.clone(),
            archive_format: result.archive_format.clone(),
            size_bytes: result.size_bytes,
            sha256: result.sha256.clone(),
            redacted: result.redacted,
            incident_count: result.incident_count,
            full_ring_included: result.full_ring_included,
            live_included: result.live_included,
            duration_ms,
            latest_verdict: result.latest_verdict.clone(),
            latest_attribution: result.latest_attribution.clone(),
            active_provider: result.active_provider.clone(),
            doctor_warn_count: result.doctor_warn_count,
            doctor_fail_count: result.doctor_fail_count,
            warnings: result.warnings.clone(),
            degraded_collectors: Vec::new(),
            missing_collectors: Vec::new(),
            requested_collectors: result.requested_collectors.clone(),
            skipped_collectors: result.skipped_collectors.clone(),
            truncation_report_json: result
                .truncation_report
                .as_ref()
                .and_then(|r| serde_json::to_value(r).ok()),
            correlation_id: result.correlation_id.clone(),
            context_included: result.context_included.unwrap_or(false),
        }
    }
}

/// Machine-readable `data` payload emitted by `hwbox api grab --api 1`.
///
/// Superset of `GrabResultV1` adding `duration_ms`, collector issue summaries, optional
/// collector filter lists, `truncation_report`, `neutral_root`, `archive_format`,
/// `correlation_id`, and `context_included`.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiGrabSummaryData {
    pub ok: bool,
    pub hwbox_version: String,
    pub output_path: String,
    pub archive_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neutral_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_format: Option<String>,
    pub size_bytes: u64,
    pub sha256: String,
    pub redacted: bool,
    pub incident_count: u32,
    pub full_ring_included: bool,
    pub live_included: bool,
    pub duration_ms: u64,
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
    #[serde(default)]
    pub degraded_collectors: Vec<CollectorIssueV1>,
    #[serde(default)]
    pub missing_collectors: Vec<CollectorIssueV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requested_collectors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_collectors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncation_report: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub context_included: bool,
}

/// Build a strict 0-stderr single-line `hwbox-api-v1` success envelope for `api grab`
/// (`action = "grab"`, `mode = ApiMode::Rw`).
#[allow(dead_code)]
pub fn build_api_grab_ok_envelope(
    request_id: Option<String>,
    mut input: ApiGrabBuildInput,
) -> ApiEnvelope {
    input
        .degraded_collectors
        .sort_by(|a, b| a.collector.cmp(&b.collector));
    input
        .missing_collectors
        .sort_by(|a, b| a.collector.cmp(&b.collector));

    let data = ApiGrabSummaryData {
        ok: true,
        hwbox_version: PRODUCT_VERSION.to_string(),
        output_path: input.output_path,
        archive_root: input.archive_root,
        neutral_root: input.neutral_root,
        archive_format: input.archive_format,
        size_bytes: input.size_bytes,
        sha256: input.sha256,
        redacted: input.redacted,
        incident_count: input.incident_count,
        full_ring_included: input.full_ring_included,
        live_included: input.live_included,
        duration_ms: input.duration_ms,
        latest_verdict: input.latest_verdict,
        latest_attribution: input.latest_attribution,
        active_provider: input.active_provider,
        doctor_warn_count: input.doctor_warn_count,
        doctor_fail_count: input.doctor_fail_count,
        warnings: input.warnings,
        degraded_collectors: input.degraded_collectors,
        missing_collectors: input.missing_collectors,
        requested_collectors: input.requested_collectors,
        skipped_collectors: input.skipped_collectors,
        truncation_report: input.truncation_report_json,
        correlation_id: input.correlation_id,
        context_included: input.context_included,
    };

    match serde_json::to_value(&data) {
        Ok(val) => ApiEnvelope::ok(API_ACTION_GRAB, request_id, ApiMode::Rw, val),
        Err(e) => ApiEnvelope::err(
            API_ACTION_GRAB,
            request_id,
            ApiMode::Rw,
            ApiErrorCode::Internal,
            Some("serialize_failed".to_string()),
            format!("failed to serialize api grab response: {e}"),
            json!({ "category": "internal" }),
        ),
    }
}

/// Map a `grab` error message to a structured 0-stderr `hwbox-api-v1` error envelope
/// (`action = "grab"`, `mode = ApiMode::Rw`).
#[allow(dead_code)]
pub fn map_grab_error_to_api_envelope(request_id: Option<String>, err_msg: &str) -> ApiEnvelope {
    let (code, reason, category) = classify_grab_error(err_msg);
    ApiEnvelope::err(
        API_ACTION_GRAB,
        request_id,
        ApiMode::Rw,
        code,
        Some(reason.to_string()),
        err_msg,
        json!({
            "category": category,
            "reason": reason,
        }),
    )
}

fn classify_grab_error(err_msg: &str) -> (ApiErrorCode, &'static str, &'static str) {
    let lower = err_msg.to_ascii_lowercase();

    // 1. OS / filesystem permission failures.
    if lower.contains("permission denied")
        || lower.contains("access is denied")
        || lower.contains("operation not permitted")
        || lower.contains("eacces")
        || lower.contains("eperm")
        || lower.contains("os error 13")
        || lower.contains("os error 5")
    {
        return (
            ApiErrorCode::PermissionDenied,
            "permission_denied",
            "permission",
        );
    }

    // 2. Symlink and unsafe output path guards.
    if lower.contains("symlink") {
        return (ApiErrorCode::Usage, "symlink_rejected", "usage");
    }
    if lower.contains("is a directory") || lower.contains("not a directory") {
        return (ApiErrorCode::Usage, "invalid_output_path", "usage");
    }

    // 3. Neutral root and archive member path safety validation.
    if lower.contains("neutral-root")
        || lower.contains("neutral_root")
        || lower.contains("neutral root")
        || lower.contains("archive member path")
        || lower.contains("reserved windows device name")
        || lower.contains("reserved device name")
    {
        return (ApiErrorCode::Usage, "invalid_neutral_root", "usage");
    }

    // 4. Archive byte budget failures.
    if lower.contains("archive_budget_too_small")
        || lower.contains("budget too small")
        || lower.contains("cannot fit within")
        || lower.contains("exceeds max archive")
        || (lower.contains("max-archive-bytes") && lower.contains("small"))
        || (lower.contains("max_archive_bytes") && lower.contains("small"))
        || (lower.contains("archive budget") && lower.contains("small"))
    {
        return (ApiErrorCode::Usage, "archive_budget_too_small", "usage");
    }
    if lower.contains("max-archive-bytes")
        || lower.contains("max_archive_bytes")
        || lower.contains("archive budget")
    {
        return (ApiErrorCode::Usage, "invalid_archive_budget", "usage");
    }

    // 4b. Archive format validation failures.
    if lower.contains("invalid_archive_format")
        || lower.contains("invalid --format")
        || lower.contains("--format requires")
    {
        return (ApiErrorCode::Usage, "invalid_archive_format", "usage");
    }

    // 5. Missing file / path / incident errors (checked before generic flag checks so missing
    //    `--config` or `--context-json` files map to NotFound).
    if lower.contains("not found")
        || lower.contains("no such file")
        || lower.contains("cannot find the path")
        || lower.contains("cannot find the file")
        || lower.contains("does not exist")
        || lower.contains("enoent")
        || lower.contains("os error 2")
        || lower.contains("os error 3")
    {
        return (ApiErrorCode::NotFound, "not_found", "not_found");
    }

    // 6. CLI usage / flag / parameter validation errors.
    if lower.contains("unknown option")
        || lower.contains("unexpected positional")
        || lower.contains("unexpected argument")
        || lower.contains("mutually exclusive")
        || lower.contains("unknown collector")
        || lower.contains("invalid collector")
        || lower.contains("invalid --")
        || lower.contains("invalid flag")
        || lower.contains("invalid argument")
        || lower.contains("invalid value")
        || lower.contains("requires <")
        || lower.contains("requires a ")
        || lower.contains("must be between")
        || lower.contains("must not be empty")
        || lower.contains("correlation-id")
        || lower.contains("correlation_id")
        || lower.contains("context-json")
        || lower.contains("context_json")
        || lower.contains("context json")
        || lower.contains("since-utc")
        || lower.contains("until-utc")
        || lower.contains("since_utc")
        || lower.contains("until_utc")
        || lower.contains("since-boots")
        || lower.contains("since-days")
        || lower.contains("collector-timeout")
        || lower.contains("total-timeout")
        || lower.contains("--last")
        || lower.contains("--redact")
        || lower.contains("--raw-id")
        || lower.contains("--output")
    {
        return (ApiErrorCode::Usage, "invalid_usage", "usage");
    }

    // 7. Fallback to internal error.
    (ApiErrorCode::Internal, "grab_failed", "internal")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_collector_issues_splits_sorts_and_tags_timeout_isolated() {
        let mut collectors = BTreeMap::new();
        collectors.insert(
            "nvme_smart".to_string(),
            CollectorHealth::ok("2 namespaces clean", 10, 0),
        );
        collectors.insert(
            "ipmi_sel".to_string(),
            CollectorHealth::with_metrics(
                CollectorHealthStatus::PermissionDenied,
                "EACCES opening /dev/ipmi0",
                5,
                0,
            ),
        );
        collectors.insert(
            "nvidia_gpu".to_string(),
            CollectorHealth::with_metrics(
                CollectorHealthStatus::Timeout,
                "nvidia-smi timed out (timeout_isolated, pgid=4321, reaped=false)",
                5000,
                0,
            ),
        );
        collectors.insert(
            "amd_gpu".to_string(),
            CollectorHealth::with_metrics(
                CollectorHealthStatus::NotSupported,
                "no discrete AMD GPUs found",
                1,
                0,
            ),
        );
        collectors.insert(
            "smart_disk".to_string(),
            CollectorHealth::with_metrics(
                CollectorHealthStatus::Disabled,
                "skipped by --collectors allowlist",
                0,
                0,
            ),
        );
        collectors.insert(
            "edac".to_string(),
            CollectorHealth::with_metrics(
                CollectorHealthStatus::Error,
                "corrupted sysfs counter",
                2,
                0,
            ),
        );
        collectors.insert(
            "bmc_sdr".to_string(),
            CollectorHealth::with_metrics(
                CollectorHealthStatus::Timeout,
                "plain timeout without isolation tag",
                3000,
                0,
            ),
        );

        let (degraded, missing) = extract_collector_issues(&collectors);

        let degraded_names: Vec<&str> = degraded.iter().map(|i| i.collector.as_str()).collect();
        assert_eq!(
            degraded_names,
            vec!["bmc_sdr", "edac", "ipmi_sel", "nvidia_gpu"]
        );
        assert_eq!(degraded[0].status, "timeout");
        assert_eq!(degraded[0].collector_status, None);
        assert_eq!(degraded[1].status, "error");
        assert_eq!(degraded[1].collector_status, None);
        assert_eq!(degraded[2].status, "permission_denied");
        assert_eq!(degraded[2].collector_status, None);
        assert_eq!(degraded[3].status, "timeout");
        assert_eq!(
            degraded[3].collector_status.as_deref(),
            Some("timeout_isolated")
        );

        let missing_names: Vec<&str> = missing.iter().map(|i| i.collector.as_str()).collect();
        assert_eq!(missing_names, vec!["amd_gpu", "smart_disk"]);
        assert_eq!(missing[0].status, "not_supported");
        assert_eq!(missing[0].collector_status, None);
        assert_eq!(missing[1].status, "disabled");
        assert_eq!(missing[1].collector_status, None);

        // Verify skip_serializing_if on collector_status.
        let v_plain = serde_json::to_value(&degraded[0]).expect("serialize plain issue");
        assert!(v_plain.get("collector_status").is_none());
        let v_iso = serde_json::to_value(&degraded[3]).expect("serialize isolated issue");
        assert_eq!(v_iso["collector_status"], "timeout_isolated");
    }

    #[test]
    fn build_api_grab_ok_envelope_emits_single_line_sanitized_rw_envelope() {
        let input = ApiGrabBuildInput {
            output_path: "/tmp/diag-01.tar.gz".to_string(),
            archive_root: "diag-01".to_string(),
            neutral_root: Some("diag-01".to_string()),
            archive_format: Some("tar.gz".to_string()),
            size_bytes: 98_765,
            sha256: "b".repeat(64),
            redacted: true,
            incident_count: 2,
            full_ring_included: false,
            live_included: true,
            duration_ms: 412,
            latest_verdict: Some("P1 memory_ecc_ue".to_string()),
            latest_attribution: Some("hardware_stock_defect".to_string()),
            active_provider: Some("native".to_string()),
            doctor_warn_count: 1,
            doctor_fail_count: 0,
            warnings: vec!["line1\nline2\x00warn".to_string()],
            degraded_collectors: vec![
                CollectorIssueV1 {
                    collector: "z_col".to_string(),
                    status: "error".to_string(),
                    detail: "err\x07bell".to_string(),
                    collector_status: None,
                },
                CollectorIssueV1 {
                    collector: "a_col".to_string(),
                    status: "timeout".to_string(),
                    detail: "timeout_isolated\x1f".to_string(),
                    collector_status: Some("timeout_isolated".to_string()),
                },
            ],
            missing_collectors: vec![CollectorIssueV1 {
                collector: "amd_gpu".to_string(),
                status: "not_supported".to_string(),
                detail: "none".to_string(),
                collector_status: None,
            }],
            requested_collectors: vec!["edac".to_string(), "pcie_aer".to_string()],
            skipped_collectors: vec!["smart_disk".to_string()],
            truncation_report_json: Some(json!({
                "truncated": true,
                "max_archive_bytes": 1048576,
                "dropped_entries": ["diag-01/raw/blackbox_full.ring"]
            })),
            correlation_id: Some("corr-20261221-001".to_string()),
            context_included: true,
        };

        let env = build_api_grab_ok_envelope(Some("req-grab-1".to_string()), input);
        assert!(env.ok);
        assert_eq!(env.api, 1);
        assert_eq!(env.action, "grab");
        assert_eq!(env.mode, ApiMode::Rw);
        assert_eq!(env.request_id.as_deref(), Some("req-grab-1"));
        assert!(env.error.is_none());

        let line = env.to_single_line_json();
        assert!(!line.contains('\n'));
        assert!(!line.contains('\r'));

        let parsed: Value = serde_json::from_str(&line).expect("valid single-line JSON");
        assert_eq!(parsed["mode"], "rw");
        assert_eq!(parsed["action"], "grab");
        assert_eq!(parsed["ok"], true);
        let d = &parsed["data"];
        assert_eq!(d["ok"], true);
        assert_eq!(d["hwbox_version"], PRODUCT_VERSION);
        assert_eq!(d["output_path"], "/tmp/diag-01.tar.gz");
        assert_eq!(d["archive_root"], "diag-01");
        assert_eq!(d["neutral_root"], "diag-01");
        assert_eq!(d["archive_format"], "tar.gz");
        assert_eq!(d["size_bytes"], 98_765);
        assert_eq!(d["sha256"], "b".repeat(64));
        assert_eq!(d["redacted"], true);
        assert_eq!(d["incident_count"], 2);
        assert_eq!(d["full_ring_included"], false);
        assert_eq!(d["live_included"], true);
        assert_eq!(d["duration_ms"], 412);
        assert_eq!(d["latest_verdict"], "P1 memory_ecc_ue");
        assert_eq!(d["latest_attribution"], "hardware_stock_defect");
        assert_eq!(d["active_provider"], "native");
        assert_eq!(d["doctor_warn_count"], 1);
        assert_eq!(d["doctor_fail_count"], 0);
        assert_eq!(d["warnings"][0], "line1\u{FFFD}line2\u{FFFD}warn");
        // Verify sorted order and C0 sanitization inside degraded_collectors.
        assert_eq!(d["degraded_collectors"][0]["collector"], "a_col");
        assert_eq!(
            d["degraded_collectors"][0]["collector_status"],
            "timeout_isolated"
        );
        assert_eq!(
            d["degraded_collectors"][0]["detail"],
            "timeout_isolated\u{FFFD}"
        );
        assert_eq!(d["degraded_collectors"][1]["collector"], "z_col");
        assert_eq!(d["degraded_collectors"][1]["detail"], "err\u{FFFD}bell");
        assert_eq!(d["missing_collectors"][0]["collector"], "amd_gpu");
        assert_eq!(d["requested_collectors"], json!(["edac", "pcie_aer"]));
        assert_eq!(d["skipped_collectors"], json!(["smart_disk"]));
        assert_eq!(d["truncation_report"]["truncated"], true);
        assert_eq!(d["correlation_id"], "corr-20261221-001");
        assert_eq!(d["context_included"], true);
    }

    #[test]
    fn build_api_grab_ok_envelope_omits_optional_fields_when_unfiltered() {
        let base = GrabResultV1 {
            ok: true,
            hwbox_version: PRODUCT_VERSION.to_string(),
            output_path: "/tmp/hwbox-grab-20261221T000000Z.tar.gz".to_string(),
            archive_root: "hwbox-grab-20261221T000000Z".to_string(),
            size_bytes: 4096,
            sha256: "c".repeat(64),
            redacted: true,
            incident_count: 0,
            full_ring_included: true,
            live_included: true,
            latest_verdict: None,
            latest_attribution: None,
            active_provider: None,
            doctor_warn_count: 0,
            doctor_fail_count: 0,
            warnings: Vec::new(),
            ..GrabResultV1::default()
        };
        let input = ApiGrabBuildInput::from_grab_result(&base, 25);
        let env = build_api_grab_ok_envelope(None, input);
        let d = env.data.as_ref().unwrap().as_object().unwrap();

        assert!(d.contains_key("degraded_collectors"));
        assert!(d.contains_key("missing_collectors"));
        assert_eq!(d["degraded_collectors"], json!([]));
        assert_eq!(d["missing_collectors"], json!([]));
        assert_eq!(d["context_included"], false);
        assert_eq!(d["duration_ms"], 25);

        assert!(!d.contains_key("neutral_root"));
        assert!(!d.contains_key("archive_format"));
        assert!(!d.contains_key("truncation_report"));
        assert!(!d.contains_key("requested_collectors"));
        assert!(!d.contains_key("skipped_collectors"));
        assert!(!d.contains_key("correlation_id"));
        assert!(!d.contains_key("latest_verdict"));
    }

    #[test]
    fn build_api_grab_ok_envelope_serializes_zip_archive_format() {
        let base = GrabResultV1 {
            ok: true,
            hwbox_version: PRODUCT_VERSION.to_string(),
            output_path: "/tmp/diag-02.zip".to_string(),
            archive_root: "diag-02".to_string(),
            archive_format: Some("zip".to_string()),
            size_bytes: 2048,
            sha256: "d".repeat(64),
            redacted: true,
            ..GrabResultV1::default()
        };
        let input = ApiGrabBuildInput::from_grab_result(&base, 12);
        let env = build_api_grab_ok_envelope(Some("req-zip".to_string()), input);
        let d = env.data.as_ref().expect("data payload");
        assert_eq!(d["archive_format"], "zip");
        assert_eq!(d["output_path"], "/tmp/diag-02.zip");
    }

    #[test]
    fn map_grab_error_to_api_envelope_classifies_all_error_codes_and_sanitizes() {
        let cases = [
            (
                "failed to write grab archive /root/out.tar.gz: Permission denied (os error 13)",
                ApiErrorCode::PermissionDenied,
                "permission_denied",
            ),
            (
                "Access is denied. (os error 5)",
                ApiErrorCode::PermissionDenied,
                "permission_denied",
            ),
            (
                "refusing to overwrite symlink output path: /tmp/link.tar.gz",
                ApiErrorCode::Usage,
                "symlink_rejected",
            ),
            (
                "output path is a directory: /tmp/existing_dir",
                ApiErrorCode::Usage,
                "invalid_output_path",
            ),
            (
                "invalid --neutral-root: must not contain '..' traversal segments",
                ApiErrorCode::Usage,
                "invalid_neutral_root",
            ),
            (
                "archive budget too small: core files require 8192 bytes, max is 1024",
                ApiErrorCode::Usage,
                "archive_budget_too_small",
            ),
            (
                "archive_budget_too_small: --max-archive-bytes (4096) is below minimum core payload (8192 bytes)",
                ApiErrorCode::Usage,
                "archive_budget_too_small",
            ),
            (
                "invalid --max-archive-bytes value 'notanumber'",
                ApiErrorCode::Usage,
                "invalid_archive_budget",
            ),
            (
                "invalid_archive_format: invalid --format '7z': expected one of tar.gz|tgz|zip",
                ApiErrorCode::Usage,
                "invalid_archive_format",
            ),
            (
                "invalid --format 'tar': expected one of tar.gz|tgz|zip",
                ApiErrorCode::Usage,
                "invalid_archive_format",
            ),
            (
                "--format requires <tar.gz|tgz|zip>",
                ApiErrorCode::Usage,
                "invalid_archive_format",
            ),
            (
                "failed to read --context-json /tmp/missing.json: No such file or directory (os error 2)",
                ApiErrorCode::NotFound,
                "not_found",
            ),
            (
                "failed to read --context-json /tmp/--format/missing.json: No such file or directory (os error 2)",
                ApiErrorCode::NotFound,
                "not_found",
            ),
            (
                "incident not found: 20261221T000000Z-0000-11111111",
                ApiErrorCode::NotFound,
                "not_found",
            ),
            (
                "unknown option '--bogus' for grab",
                ApiErrorCode::Usage,
                "invalid_usage",
            ),
            (
                "--redact and --raw-id are mutually exclusive",
                ApiErrorCode::Usage,
                "invalid_usage",
            ),
            (
                "unknown collector 'bogus_col' in --collectors",
                ApiErrorCode::Usage,
                "invalid_usage",
            ),
            (
                "gzip compression stream failed\nwith\x00control",
                ApiErrorCode::Internal,
                "grab_failed",
            ),
        ];

        for (msg, expected_code, expected_reason) in cases {
            let env = map_grab_error_to_api_envelope(Some("req-err".to_string()), msg);
            assert!(!env.ok);
            assert_eq!(env.action, "grab");
            assert_eq!(env.mode, ApiMode::Rw);
            assert_eq!(env.request_id.as_deref(), Some("req-err"));
            assert!(env.data.is_none());
            let err = env.error.as_ref().expect("error payload");
            assert_eq!(err.code, expected_code, "for message: {msg}");
            assert_eq!(
                err.reason.as_deref(),
                Some(expected_reason),
                "for message: {msg}"
            );
            assert_eq!(err.changed, "no");
            assert!(err.details.is_object());
            let line = env.to_single_line_json();
            assert!(!line.contains('\n'));
            assert!(!line.contains('\r'));
        }
    }
}
