//! `hwbox api` 0-stderr machine interface subcommand (`hwbox-api-v1`).
//!
//! Strict contract:
//! - ZERO stderr output on every code path (success, usage error, unsupported version,
//!   not found, internal error).
//! - Single-line JSON envelope on stdout via `ApiEnvelope::to_single_line_json()`.
//! - Control characters (`0x00..=0x1F`, `0x7F`) are sanitized to U+FFFD.

use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hwbox_decode::baseline_diff::{
    compute_baseline_delta, parse_baseline_json, BaselineSnapshotInput,
};
use hwbox_os::pstore_kdump::read_regular_file_bounded;
use hwbox_os::sysfs::RealSysfs;
use hwbox_os::{Clock, SystemClock};
use hwbox_proto::api::{
    is_valid_request_id, parse_api_version, ApiEnvelope, ApiErrorCode, ApiMode,
    SUPPORTED_API_VERSION,
};
use hwbox_proto::diagnostics::{
    DiagnosticsOptions, MAX_COLLECTOR_TIMEOUT_MS, MAX_TOTAL_TIMEOUT_MS, MIN_COLLECTOR_TIMEOUT_MS,
    MIN_TOTAL_TIMEOUT_MS,
};
use hwbox_proto::ingest::{provider_kind_name, provider_state_name, FRAME_TYPE_TELEMETRY};
use hwbox_proto::neutral::{scrub_brand_tokens_for_neutral_mode, validate_neutral_root};
use hwbox_proto::truncation::parse_max_archive_bytes;
use serde_json::json;

use crate::archive_writer::ArchiveFormat;
use crate::blackbox::ring::RingBuffer;
use crate::commands::api_grab::{
    build_api_grab_ok_envelope, extract_collector_issues, map_grab_error_to_api_envelope,
    ApiGrabBuildInput,
};
use crate::commands::grab::{execute_grab_with, parse_grab_last_n, GrabOptions};
use crate::config::HwboxConfig;
use crate::context_ingest::load_context_from_arg;
use crate::diagnosis_export::ReportLang;
use crate::forensics::{
    parse_collectors_arg, parse_since_boots, parse_since_days, parse_since_utc, parse_timeout_ms,
    parse_until_utc, run_diagnostics, validate_time_window_bounds,
};
use crate::store::{validate_incident_id, IncidentStore};

const MAX_BASELINE_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Run `hwbox api ...` writing ONLY a single-line JSON envelope to stdout (0 stderr).
///
/// Ignores `ErrorKind::BrokenPipe` (`EPIPE`) so piped consumers closing early never
/// trigger a Rust panic on stderr.
pub fn run_api(args: &[String]) -> i32 {
    let (envelope, code) = execute_api(args);
    let line = envelope.to_single_line_json();
    let mut stdout = io::stdout().lock();
    if let Err(e) = writeln!(stdout, "{line}") {
        if e.kind() != ErrorKind::BrokenPipe {
            return 1;
        }
    }
    code
}

fn non_empty_action(action: &str) -> &str {
    if action.is_empty() {
        "unknown"
    } else {
        action
    }
}

fn map_store_error_code(err: &str, default_reason: &'static str) -> (ApiErrorCode, &'static str) {
    let lower = err.to_ascii_lowercase();
    if lower.contains("permission denied") || lower.contains("access is denied") {
        (ApiErrorCode::PermissionDenied, "permission_denied")
    } else {
        (ApiErrorCode::Internal, default_reason)
    }
}

/// Pure testable dispatcher returning `(ApiEnvelope, exit_code)` with zero I/O side effects on stderr.
pub fn execute_api(args: &[String]) -> (ApiEnvelope, i32) {
    let api_pos = args.iter().skip(1).position(|a| a == "api").map(|p| p + 1);
    let Some(api_idx) = api_pos else {
        return (
            ApiEnvelope::err(
                "api",
                None,
                ApiMode::Ro,
                ApiErrorCode::Usage,
                Some("missing_api_subcommand".to_string()),
                "missing 'api' subcommand",
                json!({}),
            ),
            1,
        );
    };

    // Pre-scan all args after argv[0] for `--request-id` so valid request IDs are
    // preserved even on leading bogus flags or early usage errors.
    let (valid_request_id, request_id_invalid) = prescan_request_id(&args[1..]);

    let tail = &args[api_idx + 1..];
    let candidate_action = detect_candidate_action(tail).unwrap_or_else(|| "api".to_string());
    let early_mode = if candidate_action == "grab" {
        ApiMode::Rw
    } else {
        ApiMode::Ro
    };

    // Reject any unexpected leading arguments before `api` (e.g. `hwbox --bogus api status --api 1`).
    if api_idx > 1 {
        let leading: Vec<String> = args[1..api_idx].to_vec();
        let req_id = if request_id_invalid {
            None
        } else {
            valid_request_id
        };
        return (
            ApiEnvelope::err(
                candidate_action,
                req_id,
                early_mode,
                ApiErrorCode::Usage,
                Some("unexpected_leading_args".to_string()),
                "unexpected arguments before 'api' subcommand",
                json!({ "leading_args": leading }),
            ),
            1,
        );
    }

    if request_id_invalid {
        return (
            ApiEnvelope::err(
                candidate_action,
                None,
                early_mode,
                ApiErrorCode::Usage,
                Some("invalid_request_id".to_string()),
                "invalid --request-id (must match ^[A-Za-z0-9._-]{1,64}$)",
                json!({}),
            ),
            1,
        );
    }

    let parsed = match parse_api_tail(tail) {
        Ok(p) => p,
        Err((reason, msg, details)) => {
            let err_code = if reason == "context_not_found" {
                ApiErrorCode::NotFound
            } else {
                ApiErrorCode::Usage
            };
            return (
                ApiEnvelope::err(
                    candidate_action,
                    valid_request_id,
                    early_mode,
                    err_code,
                    Some(reason.to_string()),
                    msg,
                    details,
                ),
                1,
            );
        }
    };

    let Some(action) = parsed.action else {
        return (
            ApiEnvelope::err(
                "api",
                valid_request_id,
                ApiMode::Ro,
                ApiErrorCode::Usage,
                Some("missing_action".to_string()),
                "missing api action (expected: version, status, latest, list, report, diagnostics, grab)",
                json!({ "actions": ["version", "status", "latest", "list", "report", "diagnostics", "grab"] }),
            ),
            1,
        );
    };

    if !matches!(
        action.as_str(),
        "version" | "status" | "latest" | "list" | "report" | "diagnostics" | "grab"
    ) {
        let reported_action = non_empty_action(&action);
        return (
            ApiEnvelope::err(
                reported_action,
                valid_request_id,
                ApiMode::Ro,
                ApiErrorCode::Usage,
                Some("unknown_action".to_string()),
                format!("unknown api action '{action}'"),
                json!({ "actions": ["version", "status", "latest", "list", "report", "diagnostics", "grab"] }),
            ),
            1,
        );
    }

    let action_mode = if action == "grab" {
        ApiMode::Rw
    } else {
        ApiMode::Ro
    };

    let Some(api_raw) = parsed.api_version else {
        return (
            ApiEnvelope::err(
                &action,
                valid_request_id,
                action_mode,
                ApiErrorCode::Usage,
                Some("missing_api_version".to_string()),
                "missing required --api <version> option",
                json!({}),
            ),
            1,
        );
    };

    let api_ver = match parse_api_version(&api_raw) {
        Ok(v) => v,
        Err(msg) => {
            return (
                ApiEnvelope::err(
                    &action,
                    valid_request_id,
                    action_mode,
                    ApiErrorCode::Usage,
                    Some("invalid_api_version".to_string()),
                    msg,
                    json!({ "api": api_raw }),
                ),
                1,
            );
        }
    };

    // `version` action accepts ANY valid positive integer API version and advertises supported versions.
    if action == "version" {
        return (
            ApiEnvelope::ok(
                "version",
                valid_request_id,
                ApiMode::Ro,
                json!({ "api_versions": [SUPPORTED_API_VERSION] }),
            ),
            0,
        );
    }

    if api_ver != SUPPORTED_API_VERSION {
        return (
            ApiEnvelope::err(
                &action,
                valid_request_id,
                action_mode,
                ApiErrorCode::UnsupportedApiVersion,
                Some("unsupported_api_version".to_string()),
                format!("unsupported api version {api_ver}; supported: [{SUPPORTED_API_VERSION}]"),
                json!({
                    "requested": api_ver,
                    "supported": [SUPPORTED_API_VERSION],
                }),
            ),
            1,
        );
    }

    let mut cfg = match parsed.config_path {
        Some(ref path) => match HwboxConfig::load(Some(path.as_path())) {
            Ok(c) => c,
            Err(e) => {
                let (code, reason) = map_store_error_code(&e, "config_load_failed");
                return (
                    ApiEnvelope::err(
                        &action,
                        valid_request_id,
                        action_mode,
                        code,
                        Some(reason.to_string()),
                        format!("failed to load config: {e}"),
                        json!({}),
                    ),
                    1,
                );
            }
        },
        None => HwboxConfig::load(None).unwrap_or_default(),
    };

    let state_dir = parsed.state_dir.unwrap_or_else(|| cfg.state_dir.clone());
    cfg.state_dir = state_dir.clone();
    let store = IncidentStore::new(state_dir.clone(), cfg.retention_max_incidents);

    match action.as_str() {
        "status" => handle_status(&store, valid_request_id),
        "latest" => handle_latest(&store, valid_request_id),
        "list" => handle_list(&store, parsed.limit, valid_request_id),
        "report" => handle_report(&store, parsed.incident_id, valid_request_id),
        "diagnostics" => {
            let sysfs = RealSysfs::from_env();
            handle_diagnostics(
                &sysfs,
                &state_dir,
                &parsed.diagnostics,
                parsed.since_baseline.as_deref(),
                valid_request_id,
            )
        }
        "grab" => {
            let sysfs = RealSysfs::from_env();
            let grab_opts = GrabOptions {
                out_path: parsed.out_path,
                last_n: parsed.last_n,
                no_full_ring: parsed.no_full_ring,
                no_collect: parsed.no_collect,
                redact: parsed.redact,
                redact_net: parsed.redact_net,
                lang: parsed.lang,
                yes: true,
                format: parsed.format,
                fast: false,
                full: false,
                no_history: !parsed.diagnostics.history_included,
                quiet: true,
                json: true,
                diagnostics: parsed.diagnostics.clone(),
                max_archive_bytes: parsed.max_archive_bytes,
                neutral_root: parsed.neutral_root,
                context: parsed.diagnostics.context,
            };
            handle_grab(
                &cfg,
                &sysfs,
                Arc::new(SystemClock),
                &grab_opts,
                valid_request_id,
            )
        }
        _ => unreachable!(),
    }
}

fn handle_status(store: &IncidentStore, request_id: Option<String>) -> (ApiEnvelope, i32) {
    handle_status_with_clock(store, &SystemClock, request_id)
}

/// Strictly read-only `status` handler using an injectable `Clock` for deterministic tests.
///
/// Never creates, opens for write, or touches `blackbox.ring` or `ingest.sock`.
pub(crate) fn handle_status_with_clock(
    store: &IncidentStore,
    clock: &dyn Clock,
    request_id: Option<String>,
) -> (ApiEnvelope, i32) {
    let incidents = match store.list_incidents() {
        Ok(list) => list,
        Err(e) => {
            let (code, reason) = map_store_error_code(&e, "store_list_failed");
            return (
                ApiEnvelope::err(
                    "status",
                    request_id,
                    ApiMode::Ro,
                    code,
                    Some(reason.to_string()),
                    e,
                    json!({}),
                ),
                1,
            );
        }
    };
    let latest_incident_id = incidents.first().cloned();
    let latest_attribution: Option<String> = latest_incident_id.as_deref().and_then(|id| {
        store
            .try_load_incident(id)
            .ok()
            .flatten()
            .and_then(|report| report.attribution.map(|a| a.primary.as_str().to_string()))
    });
    let ring_path = store.state_dir().join("blackbox.ring");
    let ring_exists = std::fs::symlink_metadata(&ring_path)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        .unwrap_or(false);

    let frames = if ring_exists {
        RingBuffer::read_valid_frames(&ring_path).unwrap_or_default()
    } else {
        Vec::new()
    };
    let ring_valid_frames = frames.len() as u64;
    let tail = frames.last();
    let last_seq: Option<u64> = tail.map(|f| f.seq);
    let last_frame_age_s: Option<i64> = tail.and_then(|f| {
        (f.wall_ns > 0).then(|| {
            clock
                .now_realtime_s()
                .saturating_sub(f.wall_ns.div_euclid(1_000_000_000))
                .max(0)
        })
    });
    let latest_telemetry = frames
        .iter()
        .rev()
        .find(|f| f.frame_type == FRAME_TYPE_TELEMETRY && f.provider_kind != 0);
    let provider_frame = latest_telemetry.or(tail);
    let active_provider_kind: Option<&str> =
        provider_frame.map(|f| provider_kind_name(f.provider_kind));
    let provider_state: Option<&str> =
        provider_frame.map(|f| provider_state_name(f.provider_state));

    let mut data = json!({
        "state_dir": store.state_dir().to_string_lossy().to_string(),
        "incident_count": incidents.len(),
        "latest_incident_id": latest_incident_id,
        "ring_exists": ring_exists,
        "ring_valid_frames": ring_valid_frames,
        "last_seq": last_seq,
        "last_frame_age_s": last_frame_age_s,
        "active_provider_kind": active_provider_kind,
        "provider_state": provider_state,
    });
    if let Some(attr) = latest_attribution {
        if let Some(obj) = data.as_object_mut() {
            obj.insert(
                "latest_attribution".to_string(),
                serde_json::Value::String(attr),
            );
        }
    }

    (ApiEnvelope::ok("status", request_id, ApiMode::Ro, data), 0)
}

fn handle_latest(store: &IncidentStore, request_id: Option<String>) -> (ApiEnvelope, i32) {
    match store.try_load_incident("latest") {
        Ok(Some(report)) => match serde_json::to_value(&report) {
            Ok(val) => (ApiEnvelope::ok("latest", request_id, ApiMode::Ro, val), 0),
            Err(e) => (
                ApiEnvelope::err(
                    "latest",
                    request_id,
                    ApiMode::Ro,
                    ApiErrorCode::Internal,
                    Some("serialize_failed".to_string()),
                    format!("failed to serialize incident report: {e}"),
                    json!({}),
                ),
                1,
            ),
        },
        Ok(None) => (
            ApiEnvelope::err(
                "latest",
                request_id,
                ApiMode::Ro,
                ApiErrorCode::NotFound,
                Some("no_incidents".to_string()),
                "no incidents found in state directory",
                json!({}),
            ),
            1,
        ),
        Err(e) => {
            let (code, reason) = map_store_error_code(&e, "load_failed");
            (
                ApiEnvelope::err(
                    "latest",
                    request_id,
                    ApiMode::Ro,
                    code,
                    Some(reason.to_string()),
                    e,
                    json!({}),
                ),
                1,
            )
        }
    }
}

fn handle_list(
    store: &IncidentStore,
    limit: Option<usize>,
    request_id: Option<String>,
) -> (ApiEnvelope, i32) {
    let mut incidents = match store.list_incidents() {
        Ok(list) => list,
        Err(e) => {
            let (code, reason) = map_store_error_code(&e, "store_list_failed");
            return (
                ApiEnvelope::err(
                    "list",
                    request_id,
                    ApiMode::Ro,
                    code,
                    Some(reason.to_string()),
                    e,
                    json!({}),
                ),
                1,
            );
        }
    };
    if let Some(n) = limit {
        incidents.truncate(n);
    }
    (
        ApiEnvelope::ok(
            "list",
            request_id,
            ApiMode::Ro,
            json!({ "incidents": incidents }),
        ),
        0,
    )
}

fn handle_report(
    store: &IncidentStore,
    incident_id: Option<String>,
    request_id: Option<String>,
) -> (ApiEnvelope, i32) {
    let Some(id) = incident_id else {
        return (
            ApiEnvelope::err(
                "report",
                request_id,
                ApiMode::Ro,
                ApiErrorCode::Usage,
                Some("missing_incident_id".to_string()),
                "report action requires --incident <ID>",
                json!({}),
            ),
            1,
        );
    };

    if id != "latest" {
        if let Err(msg) = validate_incident_id(&id) {
            return (
                ApiEnvelope::err(
                    "report",
                    request_id,
                    ApiMode::Ro,
                    ApiErrorCode::Usage,
                    Some("invalid_incident_id".to_string()),
                    msg,
                    json!({ "incident": id }),
                ),
                1,
            );
        }
    }

    match store.try_load_incident(&id) {
        Ok(Some(report)) => match serde_json::to_value(&report) {
            Ok(val) => (ApiEnvelope::ok("report", request_id, ApiMode::Ro, val), 0),
            Err(e) => (
                ApiEnvelope::err(
                    "report",
                    request_id,
                    ApiMode::Ro,
                    ApiErrorCode::Internal,
                    Some("serialize_failed".to_string()),
                    format!("failed to serialize incident report: {e}"),
                    json!({}),
                ),
                1,
            ),
        },
        Ok(None) => (
            ApiEnvelope::err(
                "report",
                request_id,
                ApiMode::Ro,
                ApiErrorCode::NotFound,
                Some("incident_not_found".to_string()),
                format!("incident not found: {id}"),
                json!({ "incident": id }),
            ),
            1,
        ),
        Err(e) => {
            let (code, reason) = map_store_error_code(&e, "load_failed");
            (
                ApiEnvelope::err(
                    "report",
                    request_id,
                    ApiMode::Ro,
                    code,
                    Some(reason.to_string()),
                    e,
                    json!({ "incident": id }),
                ),
                1,
            )
        }
    }
}

fn load_baseline_file_safe(
    path: &Path,
) -> Result<BaselineSnapshotInput, (ApiErrorCode, &'static str, String)> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err((
                ApiErrorCode::NotFound,
                "baseline_not_found",
                format!("baseline file not found: {}", path.display()),
            ));
        }
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            return Err((
                ApiErrorCode::PermissionDenied,
                "baseline_permission_denied",
                format!(
                    "permission denied reading baseline file: {}",
                    path.display()
                ),
            ));
        }
        Err(e) => {
            return Err((
                ApiErrorCode::Usage,
                "invalid_baseline",
                format!("cannot inspect baseline file {}: {e}", path.display()),
            ));
        }
    };
    if meta.file_type().is_symlink() {
        return Err((
            ApiErrorCode::Usage,
            "symlink_rejected",
            format!("refusing symlink for --since-baseline: {}", path.display()),
        ));
    }
    if !meta.file_type().is_file() {
        return Err((
            ApiErrorCode::Usage,
            "invalid_baseline",
            format!(
                "--since-baseline must be a regular file: {}",
                path.display()
            ),
        ));
    }
    if meta.len() > MAX_BASELINE_FILE_BYTES as u64 {
        return Err((
            ApiErrorCode::Usage,
            "baseline_too_large",
            format!(
                "--since-baseline exceeds maximum size ({MAX_BASELINE_FILE_BYTES} bytes): {}",
                path.display()
            ),
        ));
    }
    let raw = read_regular_file_bounded(path, MAX_BASELINE_FILE_BYTES).ok_or_else(|| {
        (
            ApiErrorCode::Usage,
            "invalid_baseline",
            format!("failed reading baseline file safely: {}", path.display()),
        )
    })?;
    parse_baseline_json(&raw).map_err(|msg| (ApiErrorCode::Usage, "invalid_baseline", msg))
}

fn handle_diagnostics(
    sysfs: &RealSysfs,
    state_dir: &Path,
    diag_opts: &DiagnosticsOptions,
    since_baseline: Option<&Path>,
    request_id: Option<String>,
) -> (ApiEnvelope, i32) {
    let baseline = match since_baseline {
        Some(path) => match load_baseline_file_safe(path) {
            Ok(b) => Some(b),
            Err((code, reason, msg)) => {
                return (
                    ApiEnvelope::err(
                        "diagnostics",
                        request_id,
                        ApiMode::Ro,
                        code,
                        Some(reason.to_string()),
                        msg,
                        json!({ "since_baseline": path.to_string_lossy() }),
                    ),
                    1,
                );
            }
        },
        None => None,
    };

    let sysfs_root = sysfs.is_custom_root().then(|| sysfs.root());
    let mut summary = run_diagnostics(sysfs, sysfs_root, Some(state_dir), diag_opts);
    if let Some(ref base) = baseline {
        summary.baseline_delta = Some(compute_baseline_delta(base, &summary));
    }
    serialize_diagnostics_envelope(summary, request_id)
}

pub(crate) fn handle_grab(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: Arc<dyn Clock>,
    opts: &GrabOptions,
    request_id: Option<String>,
) -> (ApiEnvelope, i32) {
    match execute_grab_with(cfg, sysfs, clock, opts) {
        Ok(outcome) => {
            let (mut degraded_collectors, mut missing_collectors) =
                extract_collector_issues(&outcome.collectors);
            if opts.neutral_root.is_some() {
                for issue in degraded_collectors
                    .iter_mut()
                    .chain(missing_collectors.iter_mut())
                {
                    issue.detail = scrub_brand_tokens_for_neutral_mode(&issue.detail);
                }
            }
            let mut input =
                ApiGrabBuildInput::from_grab_result(&outcome.result, outcome.duration_ms);
            input.degraded_collectors = degraded_collectors;
            input.missing_collectors = missing_collectors;
            (build_api_grab_ok_envelope(request_id, input), 0)
        }
        Err(err) => (map_grab_error_to_api_envelope(request_id, &err), 1),
    }
}

/// Strictly read-only `diagnostics` handler returning `DiagnosticsSummaryV1` inside `ApiEnvelope`.
///
/// Always exits `0` even when `partial_degraded == true` (e.g. collector timeouts, EACCES, missing
/// tools), and never writes to stderr or mutates `state_dir`.
#[cfg(test)]
pub(crate) fn handle_diagnostics_with(
    sysfs: &RealSysfs,
    state_dir: &Path,
    clock: &dyn Clock,
    diag_opts: &DiagnosticsOptions,
    request_id: Option<String>,
) -> (ApiEnvelope, i32) {
    let sysfs_root = sysfs.is_custom_root().then(|| sysfs.root());
    let summary = crate::forensics::run_diagnostics_with_clock(
        sysfs,
        sysfs_root,
        Some(state_dir),
        clock,
        diag_opts,
    );
    serialize_diagnostics_envelope(summary, request_id)
}

fn serialize_diagnostics_envelope(
    summary: hwbox_proto::diagnostics::DiagnosticsSummaryV1,
    request_id: Option<String>,
) -> (ApiEnvelope, i32) {
    match serde_json::to_value(&summary) {
        Ok(val) => (
            ApiEnvelope::ok("diagnostics", request_id, ApiMode::Ro, val),
            0,
        ),
        Err(e) => (
            ApiEnvelope::err(
                "diagnostics",
                request_id,
                ApiMode::Ro,
                ApiErrorCode::Internal,
                Some("serialize_failed".to_string()),
                format!("failed to serialize diagnostics summary: {e}"),
                json!({}),
            ),
            1,
        ),
    }
}

struct ParsedApiArgs {
    action: Option<String>,
    api_version: Option<String>,
    incident_id: Option<String>,
    limit: Option<usize>,
    state_dir: Option<PathBuf>,
    config_path: Option<PathBuf>,
    diagnostics: DiagnosticsOptions,
    since_baseline: Option<PathBuf>,
    out_path: Option<PathBuf>,
    last_n: Option<usize>,
    no_full_ring: bool,
    no_collect: bool,
    redact: Option<bool>,
    redact_net: bool,
    lang: Option<ReportLang>,
    max_archive_bytes: Option<u64>,
    neutral_root: Option<String>,
    format: Option<ArchiveFormat>,
}

fn prescan_request_id(args: &[String]) -> (Option<String>, bool) {
    let mut found: Option<String> = None;
    let mut invalid = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(val) = a.strip_prefix("--request-id=") {
            if is_valid_request_id(val) {
                found = Some(val.to_string());
            } else {
                invalid = true;
                found = None;
            }
        } else if a == "--request-id" {
            i += 1;
            match args.get(i) {
                Some(val) if is_valid_request_id(val) => {
                    found = Some(val.clone());
                }
                _ => {
                    invalid = true;
                    found = None;
                }
            }
        }
        i += 1;
    }
    if invalid {
        (None, true)
    } else {
        (found, false)
    }
}

fn detect_candidate_action(tail: &[String]) -> Option<String> {
    let mut i = 0;
    while i < tail.len() {
        let a = tail[i].as_str();
        if matches!(
            a,
            "--api"
                | "--request-id"
                | "--incident"
                | "--limit"
                | "--state-dir"
                | "--config"
                | "--since-boots"
                | "--since-days"
                | "--since-utc"
                | "--until-utc"
                | "--collectors"
                | "--context-json"
                | "--correlation-id"
                | "--since-baseline"
                | "--max-archive-bytes"
                | "--neutral-root"
                | "--format"
                | "--lang"
                | "-o"
                | "--output"
                | "--last"
                | "--collector-timeout"
                | "--total-timeout"
        ) {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(non_empty_action(a).to_string());
    }
    None
}

fn parse_api_tail(
    tail: &[String],
) -> Result<ParsedApiArgs, (&'static str, String, serde_json::Value)> {
    let mut out = ParsedApiArgs {
        action: None,
        api_version: None,
        incident_id: None,
        limit: None,
        state_dir: None,
        config_path: None,
        diagnostics: DiagnosticsOptions::default(),
        since_baseline: None,
        out_path: None,
        last_n: None,
        no_full_ring: false,
        no_collect: false,
        redact: None,
        redact_net: false,
        lang: None,
        max_archive_bytes: None,
        neutral_root: None,
        format: None,
    };
    let mut redact_flag = false;
    let mut raw_id_flag = false;
    let mut context_json_arg: Option<String> = None;
    let mut correlation_id_arg: Option<String> = None;

    let mut i = 0;
    while i < tail.len() {
        let arg = tail[i].as_str();
        if let Some(val) = arg.strip_prefix("--api=") {
            out.api_version = Some(val.to_string());
        } else if arg == "--api" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--api requires a version value".to_string(),
                    json!({ "flag": "--api" }),
                )
            })?;
            out.api_version = Some(val.clone());
        } else if let Some(_val) = arg.strip_prefix("--request-id=") {
            // Already validated by prescan_request_id
        } else if arg == "--request-id" {
            i += 1;
            if tail.get(i).is_none() {
                return Err((
                    "missing_flag_value",
                    "--request-id requires a value".to_string(),
                    json!({ "flag": "--request-id" }),
                ));
            }
        } else if let Some(val) = arg.strip_prefix("--incident=") {
            out.incident_id = Some(val.to_string());
        } else if arg == "--incident" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--incident requires an incident ID".to_string(),
                    json!({ "flag": "--incident" }),
                )
            })?;
            out.incident_id = Some(val.clone());
        } else if let Some(val) = arg.strip_prefix("--limit=") {
            let n = val.parse::<usize>().map_err(|_| {
                (
                    "invalid_limit",
                    format!("invalid --limit value '{val}'"),
                    json!({ "limit": val }),
                )
            })?;
            out.limit = Some(n);
        } else if arg == "--limit" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--limit requires an integer".to_string(),
                    json!({ "flag": "--limit" }),
                )
            })?;
            let n = val.parse::<usize>().map_err(|_| {
                (
                    "invalid_limit",
                    format!("invalid --limit value '{val}'"),
                    json!({ "limit": val }),
                )
            })?;
            out.limit = Some(n);
        } else if let Some(val) = arg.strip_prefix("--state-dir=") {
            out.state_dir = Some(PathBuf::from(val));
        } else if arg == "--state-dir" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--state-dir requires a directory path".to_string(),
                    json!({ "flag": "--state-dir" }),
                )
            })?;
            out.state_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--config=") {
            out.config_path = Some(PathBuf::from(val));
        } else if arg == "--config" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--config requires a file path".to_string(),
                    json!({ "flag": "--config" }),
                )
            })?;
            out.config_path = Some(PathBuf::from(val));
        } else if arg == "--history" || arg == "--include-pre-install" {
            out.diagnostics.history_included = true;
        } else if let Some(val) = arg.strip_prefix("--since-boots=") {
            out.diagnostics.since_boots = parse_since_boots(val)
                .map_err(|msg| ("invalid_since_boots", msg, json!({ "since_boots": val })))?;
        } else if arg == "--since-boots" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--since-boots requires <1..50>".to_string(),
                    json!({ "flag": "--since-boots" }),
                )
            })?;
            out.diagnostics.since_boots = parse_since_boots(val)
                .map_err(|msg| ("invalid_since_boots", msg, json!({ "since_boots": val })))?;
        } else if let Some(val) = arg.strip_prefix("--since-days=") {
            out.diagnostics.since_days = parse_since_days(val)
                .map_err(|msg| ("invalid_since_days", msg, json!({ "since_days": val })))?;
        } else if arg == "--since-days" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--since-days requires <1..365>".to_string(),
                    json!({ "flag": "--since-days" }),
                )
            })?;
            out.diagnostics.since_days = parse_since_days(val)
                .map_err(|msg| ("invalid_since_days", msg, json!({ "since_days": val })))?;
        } else if let Some(val) = arg.strip_prefix("--collector-timeout=") {
            out.diagnostics.collector_timeout_ms = parse_timeout_ms(
                val,
                MIN_COLLECTOR_TIMEOUT_MS,
                MAX_COLLECTOR_TIMEOUT_MS,
                "--collector-timeout",
            )
            .map_err(|msg| {
                (
                    "invalid_collector_timeout",
                    msg,
                    json!({ "collector_timeout": val }),
                )
            })?;
        } else if arg == "--collector-timeout" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--collector-timeout requires <sec|Ns|Nms>".to_string(),
                    json!({ "flag": "--collector-timeout" }),
                )
            })?;
            out.diagnostics.collector_timeout_ms = parse_timeout_ms(
                val,
                MIN_COLLECTOR_TIMEOUT_MS,
                MAX_COLLECTOR_TIMEOUT_MS,
                "--collector-timeout",
            )
            .map_err(|msg| {
                (
                    "invalid_collector_timeout",
                    msg,
                    json!({ "collector_timeout": val }),
                )
            })?;
        } else if let Some(val) = arg.strip_prefix("--total-timeout=") {
            out.diagnostics.total_timeout_ms = parse_timeout_ms(
                val,
                MIN_TOTAL_TIMEOUT_MS,
                MAX_TOTAL_TIMEOUT_MS,
                "--total-timeout",
            )
            .map_err(|msg| {
                (
                    "invalid_total_timeout",
                    msg,
                    json!({ "total_timeout": val }),
                )
            })?;
        } else if arg == "--total-timeout" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--total-timeout requires <sec|Ns|Nms>".to_string(),
                    json!({ "flag": "--total-timeout" }),
                )
            })?;
            out.diagnostics.total_timeout_ms = parse_timeout_ms(
                val,
                MIN_TOTAL_TIMEOUT_MS,
                MAX_TOTAL_TIMEOUT_MS,
                "--total-timeout",
            )
            .map_err(|msg| {
                (
                    "invalid_total_timeout",
                    msg,
                    json!({ "total_timeout": val }),
                )
            })?;
        } else if let Some(val) = arg.strip_prefix("--since-utc=") {
            out.diagnostics.since_utc_s = Some(
                parse_since_utc(val)
                    .map_err(|msg| ("invalid_since_utc", msg, json!({ "since_utc": val })))?,
            );
        } else if arg == "--since-utc" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--since-utc requires an RFC3339 UTC timestamp".to_string(),
                    json!({ "flag": "--since-utc" }),
                )
            })?;
            out.diagnostics.since_utc_s = Some(
                parse_since_utc(val)
                    .map_err(|msg| ("invalid_since_utc", msg, json!({ "since_utc": val })))?,
            );
        } else if let Some(val) = arg.strip_prefix("--until-utc=") {
            out.diagnostics.until_utc_s = Some(
                parse_until_utc(val)
                    .map_err(|msg| ("invalid_until_utc", msg, json!({ "until_utc": val })))?,
            );
        } else if arg == "--until-utc" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--until-utc requires an RFC3339 UTC timestamp".to_string(),
                    json!({ "flag": "--until-utc" }),
                )
            })?;
            out.diagnostics.until_utc_s = Some(
                parse_until_utc(val)
                    .map_err(|msg| ("invalid_until_utc", msg, json!({ "until_utc": val })))?,
            );
        } else if let Some(val) = arg.strip_prefix("--collectors=") {
            out.diagnostics.collector_filter = Some(
                parse_collectors_arg(val)
                    .map_err(|msg| ("invalid_collectors", msg, json!({ "collectors": val })))?,
            );
        } else if arg == "--collectors" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--collectors requires a comma-separated list".to_string(),
                    json!({ "flag": "--collectors" }),
                )
            })?;
            out.diagnostics.collector_filter = Some(
                parse_collectors_arg(val)
                    .map_err(|msg| ("invalid_collectors", msg, json!({ "collectors": val })))?,
            );
        } else if let Some(val) = arg.strip_prefix("--context-json=") {
            context_json_arg = Some(val.to_string());
        } else if arg == "--context-json" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--context-json requires a file path or inline JSON".to_string(),
                    json!({ "flag": "--context-json" }),
                )
            })?;
            context_json_arg = Some(val.clone());
        } else if let Some(val) = arg.strip_prefix("--correlation-id=") {
            correlation_id_arg = Some(val.to_string());
        } else if arg == "--correlation-id" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--correlation-id requires an identifier".to_string(),
                    json!({ "flag": "--correlation-id" }),
                )
            })?;
            correlation_id_arg = Some(val.clone());
        } else if let Some(val) = arg.strip_prefix("--since-baseline=") {
            if val.trim().is_empty() {
                return Err((
                    "invalid_baseline",
                    "--since-baseline requires a non-empty file path".to_string(),
                    json!({ "flag": "--since-baseline" }),
                ));
            }
            out.since_baseline = Some(PathBuf::from(val));
        } else if arg == "--since-baseline" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--since-baseline requires a baseline JSON file path".to_string(),
                    json!({ "flag": "--since-baseline" }),
                )
            })?;
            if val.trim().is_empty() {
                return Err((
                    "invalid_baseline",
                    "--since-baseline requires a non-empty file path".to_string(),
                    json!({ "flag": "--since-baseline" }),
                ));
            }
            out.since_baseline = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--max-archive-bytes=") {
            out.max_archive_bytes = Some(parse_max_archive_bytes(val).map_err(|msg| {
                (
                    "invalid_max_archive_bytes",
                    msg,
                    json!({ "max_archive_bytes": val }),
                )
            })?);
        } else if arg == "--max-archive-bytes" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--max-archive-bytes requires a byte size".to_string(),
                    json!({ "flag": "--max-archive-bytes" }),
                )
            })?;
            out.max_archive_bytes = Some(parse_max_archive_bytes(val).map_err(|msg| {
                (
                    "invalid_max_archive_bytes",
                    msg,
                    json!({ "max_archive_bytes": val }),
                )
            })?);
        } else if let Some(val) = arg.strip_prefix("--neutral-root=") {
            out.neutral_root =
                Some(validate_neutral_root(val).map_err(|msg| {
                    ("invalid_neutral_root", msg, json!({ "neutral_root": val }))
                })?);
        } else if arg == "--neutral-root" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--neutral-root requires a safe single-segment name".to_string(),
                    json!({ "flag": "--neutral-root" }),
                )
            })?;
            out.neutral_root =
                Some(validate_neutral_root(val).map_err(|msg| {
                    ("invalid_neutral_root", msg, json!({ "neutral_root": val }))
                })?);
        } else if let Some(val) = arg.strip_prefix("--format=") {
            out.format = Some(
                ArchiveFormat::parse(val)
                    .map_err(|msg| ("invalid_archive_format", msg, json!({ "format": val })))?,
            );
        } else if arg == "--format" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--format requires one of tar.gz|tgz|zip".to_string(),
                    json!({ "flag": "--format" }),
                )
            })?;
            out.format = Some(
                ArchiveFormat::parse(val)
                    .map_err(|msg| ("invalid_archive_format", msg, json!({ "format": val })))?,
            );
        } else if let Some(val) = arg.strip_prefix("--lang=") {
            out.lang = Some(
                ReportLang::parse(val)
                    .map_err(|msg| ("invalid_lang", msg, json!({ "lang": val })))?,
            );
        } else if arg == "--lang" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "invalid --lang: invalid_lang: --lang requires <zh|en>".to_string(),
                    json!({ "flag": "--lang" }),
                )
            })?;
            out.lang = Some(
                ReportLang::parse(val)
                    .map_err(|msg| ("invalid_lang", msg, json!({ "lang": val })))?,
            );
        } else if let Some(val) = arg.strip_prefix("--output=") {
            if val.trim().is_empty() {
                return Err((
                    "invalid_output",
                    "--output requires a non-empty <PATH>".to_string(),
                    json!({ "flag": "--output" }),
                ));
            }
            out.out_path = Some(PathBuf::from(val));
        } else if arg == "-o" || arg == "--output" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    format!("{arg} requires <PATH>"),
                    json!({ "flag": arg }),
                )
            })?;
            if val.trim().is_empty() {
                return Err((
                    "invalid_output",
                    format!("{arg} requires a non-empty <PATH>"),
                    json!({ "flag": arg }),
                ));
            }
            out.out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--last=") {
            out.last_n = Some(
                parse_grab_last_n(val)
                    .map_err(|msg| ("invalid_last", msg, json!({ "last": val })))?,
            );
        } else if arg == "--last" {
            i += 1;
            let val = tail.get(i).ok_or_else(|| {
                (
                    "missing_flag_value",
                    "--last requires <0..10>".to_string(),
                    json!({ "flag": "--last" }),
                )
            })?;
            out.last_n = Some(
                parse_grab_last_n(val)
                    .map_err(|msg| ("invalid_last", msg, json!({ "last": val })))?,
            );
        } else if arg == "--no-full-ring" {
            out.no_full_ring = true;
        } else if arg == "--no-collect" {
            out.no_collect = true;
        } else if arg == "--redact" {
            redact_flag = true;
        } else if arg == "--redact-net" {
            out.redact_net = true;
        } else if arg == "--raw-id" {
            raw_id_flag = true;
        } else if arg.starts_with('-') {
            return Err((
                "unknown_option",
                format!("unknown option '{arg}'"),
                json!({ "option": arg }),
            ));
        } else if out.action.is_none() {
            out.action = Some(arg.to_string());
        } else {
            return Err((
                "unexpected_argument",
                format!("unexpected positional argument '{arg}'"),
                json!({ "argument": arg }),
            ));
        }
        i += 1;
    }

    if redact_flag && raw_id_flag {
        return Err((
            "conflicting_flags",
            "--redact and --raw-id are mutually exclusive".to_string(),
            json!({}),
        ));
    }
    if redact_flag {
        out.redact = Some(true);
    } else if raw_id_flag {
        out.redact = Some(false);
    }

    validate_time_window_bounds(out.diagnostics.since_utc_s, out.diagnostics.until_utc_s)
        .map_err(|msg| ("invalid_time_window", msg, json!({})))?;

    out.diagnostics.context =
        load_context_from_arg(context_json_arg.as_deref(), correlation_id_arg.as_deref()).map_err(
            |msg| {
                let reason = if msg.starts_with("failed to open --context-json file ") {
                    "context_not_found"
                } else {
                    "invalid_context"
                };
                (reason, msg, json!({}))
            },
        )?;

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_proto::report::{
        BmcClockInfo, Confidence, HostSummary, IncidentKind, IncidentReport, RebootCategory,
        Verdict, VerdictPriority, REPORT_SCHEMA_VERSION,
    };
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static API_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = API_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hwbox-api-test-{}-{}-{n}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp api dir");
        dir
    }

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn api_version_accepts_any_positive_integer() {
        let (env, code) = execute_api(&argv(&[
            "hwbox",
            "api",
            "version",
            "--api",
            "99",
            "--request-id",
            "req-01",
        ]));
        assert_eq!(code, 0);
        assert!(env.ok);
        assert_eq!(env.action, "version");
        assert_eq!(env.request_id.as_deref(), Some("req-01"));
        assert_eq!(env.data, Some(json!({ "api_versions": [1] })));
        assert!(!env.to_single_line_json().contains('\n'));
    }

    #[test]
    fn bogus_leading_option_before_api_returns_usage_and_preserves_request_id() {
        let (env, code) = execute_api(&argv(&[
            "hwbox",
            "--bogus",
            "api",
            "status",
            "--api",
            "1",
            "--request-id",
            "req_keep.1",
        ]));
        assert_eq!(code, 1);
        assert!(!env.ok);
        assert_eq!(env.request_id.as_deref(), Some("req_keep.1"));
        let err = env.error.as_ref().expect("error object");
        assert_eq!(err.code, ApiErrorCode::Usage);
        assert_eq!(err.reason.as_deref(), Some("unexpected_leading_args"));
        assert!(!env.to_single_line_json().contains('\n'));
    }

    #[test]
    fn invalid_request_id_yields_null_request_id_and_usage_error() {
        let (env, code) = execute_api(&argv(&[
            "hwbox",
            "api",
            "status",
            "--api",
            "1",
            "--request-id",
            "bad\nid with space",
        ]));
        assert_eq!(code, 1);
        assert!(!env.ok);
        assert_eq!(env.request_id, None);
        assert_eq!(env.error.as_ref().unwrap().code, ApiErrorCode::Usage);
        assert!(!env.to_single_line_json().contains('\n'));
    }

    #[test]
    fn unsupported_api_version_rejected_for_non_version_actions() {
        let (env, code) = execute_api(&argv(&["hwbox", "api", "status", "--api", "2"]));
        assert_eq!(code, 1);
        assert!(!env.ok);
        assert_eq!(
            env.error.as_ref().unwrap().code,
            ApiErrorCode::UnsupportedApiVersion
        );

        let (env0, code0) = execute_api(&argv(&["hwbox", "api", "status", "--api", "01"]));
        assert_eq!(code0, 1);
        assert_eq!(env0.error.as_ref().unwrap().code, ApiErrorCode::Usage);
    }

    #[test]
    fn status_list_latest_report_and_control_char_sanitization() {
        let dir = temp_dir("crud");
        let dir_s = dir.to_string_lossy().to_string();

        // Empty store: status ok, latest -> not_found
        let (st, st_code) = execute_api(&argv(&[
            "hwbox",
            "api",
            "status",
            "--api",
            "1",
            "--state-dir",
            &dir_s,
        ]));
        assert_eq!(st_code, 0);
        assert!(st.ok);
        assert_eq!(st.data.as_ref().unwrap()["incident_count"], 0);
        assert_eq!(st.data.as_ref().unwrap()["latest_incident_id"], json!(null));

        let (lt, lt_code) = execute_api(&argv(&[
            "hwbox",
            "api",
            "latest",
            "--api",
            "1",
            "--state-dir",
            &dir_s,
        ]));
        assert_eq!(lt_code, 1);
        assert_eq!(lt.error.as_ref().unwrap().code, ApiErrorCode::NotFound);

        // Save an incident containing control characters to verify envelope sanitization
        let store = IncidentStore::new(dir.clone(), 50);
        let inc_id = store.allocate_incident_id(1_700_000_000, "abcd1234");
        let report = IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id: inc_id.clone(),
            kind: IncidentKind::BootCollect,
            created_at_s: 1_700_000_000,
            boot_id: "abcd1234".to_string(),
            prev_boot_id: None,
            host: HostSummary {
                hostname: "node-sim-01\x07\n".to_string(),
                kernel: "6.6.0".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: None,
            },
            verdict: Verdict {
                priority: VerdictPriority::P4,
                category: RebootCategory::SilentHardReset,
                confidence: Confidence::Low,
                summary: "test\x00summary".to_string(),
                primary_evidence_ids: Vec::new(),
                secondary_evidence_ids: Vec::new(),
                conflicts: Vec::new(),
                recovered_via: None,
            },
            bmc_clock: BmcClockInfo::default(),
            silent_reset_summary: None,
            blackbox_tail_summary: None,
            same_boot_force: false,
            boot_continuity: None,
            raw_snapshots: Vec::new(),
            baseline_snapshot: None,
            correlations: Vec::new(),
            timeline: Vec::new(),
            events: Vec::new(),
            collectors_status: Vec::new(),
            attribution: None,
            software_faults: Vec::new(),
            mca_faults: Vec::new(),
            oc_posture: None,
            hardware_health: None,
            history_pattern: None,
            kernel_cmdline_flags: None,
            stale_kdump_ignored: Vec::new(),
            userspace_crashes: None,
            host_resources: None,
            collectors: std::collections::BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        };
        store.save_incident(&report, &[]).expect("save report");

        let (rep_env, rep_code) = execute_api(&argv(&[
            "hwbox",
            "api",
            "report",
            "--api",
            "1",
            "--incident",
            &inc_id,
            "--state-dir",
            &dir_s,
        ]));
        assert_eq!(rep_code, 0);
        assert!(rep_env.ok);
        let line = rep_env.to_single_line_json();
        assert!(!line.contains('\n'));
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid JSON");
        assert_eq!(
            parsed["data"]["host"]["hostname"],
            "node-sim-01\u{FFFD}\u{FFFD}"
        );
        assert_eq!(parsed["data"]["verdict"]["summary"], "test\u{FFFD}summary");

        // Missing --incident -> usage
        let (miss, miss_code) = execute_api(&argv(&[
            "hwbox",
            "api",
            "report",
            "--api",
            "1",
            "--state-dir",
            &dir_s,
        ]));
        assert_eq!(miss_code, 1);
        assert_eq!(miss.error.as_ref().unwrap().code, ApiErrorCode::Usage);

        // List with limit=1
        let (lst, lst_code) = execute_api(&argv(&[
            "hwbox",
            "api",
            "list",
            "--api",
            "1",
            "--limit",
            "1",
            "--state-dir",
            &dir_s,
        ]));
        assert_eq!(lst_code, 0);
        assert_eq!(lst.data.as_ref().unwrap()["incidents"], json!([inc_id]));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_action_sets_unknown_preserving_min_length_and_maps_permission_denied() {
        let (env, code) = execute_api(&argv(&["hwbox", "api", "", "--api", "1"]));
        assert_eq!(code, 1);
        assert!(!env.ok);
        assert_eq!(env.action, "unknown");
        assert!(!env.action.is_empty());
        assert_eq!(env.error.as_ref().unwrap().code, ApiErrorCode::Usage);

        let (env2, code2) = execute_api(&argv(&["hwbox", "--bogus", "api", "", "--api", "1"]));
        assert_eq!(code2, 1);
        assert_eq!(env2.action, "unknown");
        assert_eq!(env2.error.as_ref().unwrap().code, ApiErrorCode::Usage);

        assert_eq!(
            map_store_error_code("permission denied: /var/lib/hwbox", "store_list_failed"),
            (ApiErrorCode::PermissionDenied, "permission_denied")
        );
        assert_eq!(
            map_store_error_code("Access is denied. (os error 5)", "load_failed"),
            (ApiErrorCode::PermissionDenied, "permission_denied")
        );
        assert_eq!(
            map_store_error_code("invalid JSON in report.json", "load_failed"),
            (ApiErrorCode::Internal, "load_failed")
        );
    }

    #[test]
    fn status_tail_frame_observability_readonly_and_edge_cases() {
        use hwbox_os::MockClock;
        use hwbox_proto::ingest::{
            IngestFrameV1, FRAME_SIZE, PROVIDER_NATIVE, PROVIDER_STATE_FALLBACK, PROVIDER_STATE_OK,
            PROVIDER_TURBOSTAT,
        };

        // (a) Missing ring: strictly read-only (does not create blackbox.ring), all 4 Option fields null
        let dir_missing = temp_dir("status-missing");
        let store_missing = IncidentStore::new(dir_missing.clone(), 50);
        let clock = MockClock::from_secs(1_700_000_100, 100);
        let (env, code) = handle_status_with_clock(&store_missing, &clock, Some("req-a".into()));
        assert_eq!(code, 0);
        assert!(env.ok);
        assert_eq!(env.product_version, hwbox_proto::PRODUCT_VERSION);
        assert!(!dir_missing.join("blackbox.ring").exists());
        let d = env.data.as_ref().unwrap();
        assert_eq!(d["ring_exists"], false);
        assert_eq!(d["ring_valid_frames"], 0);
        assert_eq!(d["last_seq"], json!(null));
        assert_eq!(d["last_frame_age_s"], json!(null));
        assert_eq!(d["active_provider_kind"], json!(null));
        assert_eq!(d["provider_state"], json!(null));
        let _ = fs::remove_dir_all(&dir_missing);

        // (b) Empty 0B ring file
        let dir_empty = temp_dir("status-empty");
        fs::write(dir_empty.join("blackbox.ring"), b"").expect("write 0B ring");
        let store_empty = IncidentStore::new(dir_empty.clone(), 50);
        let (env_b, code_b) = handle_status_with_clock(&store_empty, &clock, None);
        assert_eq!(code_b, 0);
        let db = env_b.data.as_ref().unwrap();
        assert_eq!(db["ring_exists"], true);
        assert_eq!(db["ring_valid_frames"], 0);
        assert_eq!(db["last_seq"], json!(null));
        assert_eq!(db["last_frame_age_s"], json!(null));
        assert_eq!(db["active_provider_kind"], json!(null));
        assert_eq!(db["provider_state"], json!(null));
        let _ = fs::remove_dir_all(&dir_empty);

        // (c) Multi-frame ring with a torn/corrupted slot + turbostat/ok + exact last_frame_age_s
        let dir_multi = temp_dir("status-multi");
        let ring_path = dir_multi.join("blackbox.ring");
        {
            let mut ring = RingBuffer::open_or_create(&ring_path, 6 * FRAME_SIZE).expect("ring");
            let mut f1 = IngestFrameV1::new_telemetry(
                1,
                "boot-1",
                1_000_000_000,
                1_700_000_080i64 * 1_000_000_000,
            );
            f1.provider_kind = PROVIDER_NATIVE;
            f1.provider_state = PROVIDER_STATE_FALLBACK;
            ring.write_frame(&f1).expect("w1");

            let mut f2 = IngestFrameV1::new_telemetry(
                2,
                "boot-1",
                2_000_000_000,
                1_700_000_090i64 * 1_000_000_000,
            );
            f2.provider_kind = PROVIDER_TURBOSTAT;
            f2.provider_state = PROVIDER_STATE_OK;
            ring.write_frame(&f2).expect("w2");

            let mut f3 = IngestFrameV1::new_telemetry(
                3,
                "boot-1",
                3_000_000_000,
                1_700_000_095i64 * 1_000_000_000,
            );
            f3.provider_kind = PROVIDER_TURBOSTAT;
            f3.provider_state = PROVIDER_STATE_OK;
            ring.write_frame(&f3).expect("w3");
        }
        // Corrupt slot 2 (seq=2 -> slot 2 % 6 = 2) to simulate a torn write
        let mut raw = fs::read(&ring_path).expect("read ring");
        raw[2 * FRAME_SIZE + 10] ^= 0xFF;
        fs::write(&ring_path, &raw).expect("corrupt slot 2");

        let store_multi = IncidentStore::new(dir_multi.clone(), 50);
        let (env_c, code_c) = handle_status_with_clock(&store_multi, &clock, Some("req-c".into()));
        assert_eq!(code_c, 0);
        let dc = env_c.data.as_ref().unwrap();
        assert_eq!(dc["ring_exists"], true);
        assert_eq!(dc["ring_valid_frames"], 2);
        assert_eq!(dc["last_seq"], 3);
        assert_eq!(dc["last_frame_age_s"], 5);
        assert_eq!(dc["active_provider_kind"], "turbostat");
        assert_eq!(dc["provider_state"], "ok");
        assert!(!env_c.to_single_line_json().contains('\n'));
        let _ = fs::remove_dir_all(&dir_multi);

        // (d) wall_ns <= 0 -> last_frame_age_s: null while other fields populated
        let dir_nowall = temp_dir("status-nowall");
        let ring_nowall = dir_nowall.join("blackbox.ring");
        {
            let mut ring = RingBuffer::open_or_create(&ring_nowall, 2 * FRAME_SIZE).expect("ring");
            let mut f = IngestFrameV1::new_telemetry(7, "boot-2", 5_000_000_000, 0);
            f.provider_kind = PROVIDER_NATIVE;
            f.provider_state = PROVIDER_STATE_FALLBACK;
            ring.write_frame(&f).expect("write");
        }
        let store_nowall = IncidentStore::new(dir_nowall.clone(), 50);
        let (env_d, code_d) = handle_status_with_clock(&store_nowall, &clock, None);
        assert_eq!(code_d, 0);
        let dd = env_d.data.as_ref().unwrap();
        assert_eq!(dd["ring_valid_frames"], 1);
        assert_eq!(dd["last_seq"], 7);
        assert_eq!(dd["last_frame_age_s"], json!(null));
        // (e) native/fallback
        assert_eq!(dd["active_provider_kind"], "native");
        assert_eq!(dd["provider_state"], "fallback");
        let _ = fs::remove_dir_all(&dir_nowall);
    }

    #[test]
    fn status_includes_latest_attribution_when_present_and_omits_when_absent() {
        use hwbox_os::MockClock;
        use hwbox_proto::report::{AttributionAssessment, AttributionClass, AttributionScores};

        let dir = temp_dir("status-attr");
        let store = IncidentStore::new(dir.clone(), 50);
        let clock = MockClock::from_secs(1_796_472_000, 100);

        // 1. Empty state dir -> latest_attribution key MUST be omitted
        let (env_empty, code_empty) = handle_status_with_clock(&store, &clock, None);
        assert_eq!(code_empty, 0);
        let d_empty = env_empty.data.as_ref().unwrap().as_object().unwrap();
        assert!(!d_empty.contains_key("latest_attribution"));

        // 2. Legacy v0.3.x report with attribution: None -> latest_attribution key MUST be omitted
        let id_old = store.allocate_incident_id(1_796_471_000, "1111aaaa");
        let report_old = IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id: id_old,
            kind: IncidentKind::BootCollect,
            created_at_s: 1_796_471_000,
            boot_id: "1111aaaa".to_string(),
            prev_boot_id: None,
            host: HostSummary {
                hostname: "node-sim-01".to_string(),
                kernel: "6.8.0-sim".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: None,
            },
            verdict: Verdict {
                priority: VerdictPriority::P4,
                category: RebootCategory::SilentHardReset,
                confidence: Confidence::Low,
                summary: "legacy report without attribution".to_string(),
                primary_evidence_ids: Vec::new(),
                secondary_evidence_ids: Vec::new(),
                conflicts: Vec::new(),
                recovered_via: None,
            },
            bmc_clock: BmcClockInfo::default(),
            silent_reset_summary: None,
            blackbox_tail_summary: None,
            same_boot_force: false,
            boot_continuity: None,
            raw_snapshots: Vec::new(),
            baseline_snapshot: None,
            correlations: Vec::new(),
            timeline: Vec::new(),
            events: Vec::new(),
            collectors_status: Vec::new(),
            attribution: None,
            software_faults: Vec::new(),
            mca_faults: Vec::new(),
            oc_posture: None,
            hardware_health: None,
            history_pattern: None,
            kernel_cmdline_flags: None,
            stale_kdump_ignored: Vec::new(),
            userspace_crashes: None,
            host_resources: None,
            collectors: std::collections::BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        };
        store.save_incident(&report_old, &[]).expect("save old");

        let (env_old, code_old) = handle_status_with_clock(&store, &clock, None);
        assert_eq!(code_old, 0);
        let d_old = env_old.data.as_ref().unwrap().as_object().unwrap();
        assert!(
            !d_old.contains_key("latest_attribution"),
            "v0.3.x incident without attribution must omit latest_attribution key"
        );

        // 3. Newer v0.4.0 report with attribution: Some(...) -> latest_attribution present
        let id_new = store.allocate_incident_id(1_796_472_000, "2222bbbb");
        let mut report_new = report_old;
        report_new.incident_id = id_new;
        report_new.created_at_s = 1_796_472_000;
        report_new.boot_id = "2222bbbb".to_string();
        report_new.attribution = Some(AttributionAssessment {
            primary: AttributionClass::SoftwareKernel,
            confidence: Confidence::High,
            scores: AttributionScores {
                software_kernel: 70,
                hardware_oc_suspected: 0,
                hardware_stock_defect: 0,
                external_ops: 0,
            },
            evidence: Vec::new(),
            summary: "Kernel soft lockup without hardware faults".to_string(),
        });
        store.save_incident(&report_new, &[]).expect("save new");

        let (env_new, code_new) = handle_status_with_clock(&store, &clock, Some("req-v040".into()));
        assert_eq!(code_new, 0);
        assert!(env_new.ok);
        let line = env_new.to_single_line_json();
        assert!(!line.contains('\n'));
        let d_new = env_new.data.as_ref().unwrap();
        assert_eq!(d_new["latest_attribution"], "software_kernel");
        assert!(!dir.join("blackbox.ring").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_skips_trailing_marker_frames_for_provider_and_falls_back_on_marker_only_ring() {
        use hwbox_os::MockClock;
        use hwbox_proto::ingest::{
            IngestFrameV1, FRAME_SIZE, MARKER_SERVICE_STOP, MARKER_SHUTDOWN_SIGNAL,
            MARKER_WATCH_START, PROVIDER_EXEC_JSON, PROVIDER_NATIVE, PROVIDER_STATE_FALLBACK,
            PROVIDER_STATE_OK, PROVIDER_TURBOSTAT, PROVIDER_UNKNOWN,
        };

        let clock = MockClock::from_secs(1_700_000_100, 100);

        // (a) Telemetry frames followed by unknown-provider telemetry and marker frames:
        // last_seq & last_frame_age_s must track tail marker, while active_provider_kind
        // and provider_state must resolve from latest telemetry with provider_kind != 0.
        let dir_mixed = temp_dir("status-marker-skip");
        let ring_mixed = dir_mixed.join("blackbox.ring");
        {
            let mut ring = RingBuffer::open_or_create(&ring_mixed, 8 * FRAME_SIZE).expect("ring");
            let mut f1 = IngestFrameV1::new_telemetry(
                1,
                "boot-el7",
                1_000_000_000,
                1_700_000_080i64 * 1_000_000_000,
            );
            f1.provider_kind = PROVIDER_EXEC_JSON;
            f1.provider_state = PROVIDER_STATE_OK;
            ring.write_frame(&f1).expect("w1");

            let mut f2 = IngestFrameV1::new_telemetry(
                2,
                "boot-el7",
                2_000_000_000,
                1_700_000_090i64 * 1_000_000_000,
            );
            f2.provider_kind = PROVIDER_TURBOSTAT;
            f2.provider_state = PROVIDER_STATE_FALLBACK;
            ring.write_frame(&f2).expect("w2");

            let mut f3 = IngestFrameV1::new_telemetry(
                3,
                "boot-el7",
                3_000_000_000,
                1_700_000_095i64 * 1_000_000_000,
            );
            f3.provider_kind = PROVIDER_UNKNOWN;
            f3.provider_state = PROVIDER_STATE_OK;
            ring.write_frame(&f3).expect("w3");

            let m1 = IngestFrameV1::new_marker(
                4,
                "boot-el7",
                4_000_000_000,
                1_700_000_098i64 * 1_000_000_000,
                MARKER_SERVICE_STOP,
                "service-stop",
            );
            ring.write_frame(&m1).expect("m1");

            let m2 = IngestFrameV1::new_marker(
                5,
                "boot-el7",
                5_000_000_000,
                1_700_000_099i64 * 1_000_000_000,
                MARKER_SHUTDOWN_SIGNAL,
                "shutdown",
            );
            ring.write_frame(&m2).expect("m2");
        }
        let store_mixed = IncidentStore::new(dir_mixed.clone(), 50);
        let (env_m, code_m) = handle_status_with_clock(&store_mixed, &clock, Some("req-m".into()));
        assert_eq!(code_m, 0);
        assert!(env_m.ok);
        assert!(!env_m.to_single_line_json().contains('\n'));
        let dm = env_m.data.as_ref().unwrap();
        assert_eq!(dm["ring_valid_frames"], 5);
        assert_eq!(dm["last_seq"], 5);
        assert_eq!(dm["last_frame_age_s"], 1);
        assert_eq!(dm["active_provider_kind"], "turbostat");
        assert_eq!(dm["provider_state"], "fallback");
        let _ = fs::remove_dir_all(&dir_mixed);

        // (b) Marker-only ring (zero telemetry frames) -> falls back to tail ("unknown" / "ok")
        let dir_marker_only = temp_dir("status-marker-only");
        let ring_marker_only = dir_marker_only.join("blackbox.ring");
        {
            let mut ring =
                RingBuffer::open_or_create(&ring_marker_only, 4 * FRAME_SIZE).expect("ring");
            let m1 = IngestFrameV1::new_marker(
                1,
                "boot-el7",
                1_000_000_000,
                1_700_000_092i64 * 1_000_000_000,
                MARKER_WATCH_START,
                "watch-start",
            );
            ring.write_frame(&m1).expect("m1");
            let m2 = IngestFrameV1::new_marker(
                2,
                "boot-el7",
                2_000_000_000,
                1_700_000_096i64 * 1_000_000_000,
                MARKER_SERVICE_STOP,
                "service-stop",
            );
            ring.write_frame(&m2).expect("m2");
        }
        let store_marker_only = IncidentStore::new(dir_marker_only.clone(), 50);
        let (env_mo, code_mo) = handle_status_with_clock(&store_marker_only, &clock, None);
        assert_eq!(code_mo, 0);
        assert!(env_mo.ok);
        let dmo = env_mo.data.as_ref().unwrap();
        assert_eq!(dmo["ring_valid_frames"], 2);
        assert_eq!(dmo["last_seq"], 2);
        assert_eq!(dmo["last_frame_age_s"], 4);
        assert_eq!(dmo["active_provider_kind"], "unknown");
        assert_eq!(dmo["provider_state"], "ok");
        let _ = fs::remove_dir_all(&dir_marker_only);

        // (c) Single telemetry frame followed by marker -> keeps native/ok
        let dir_single = temp_dir("status-native-marker");
        let ring_single = dir_single.join("blackbox.ring");
        {
            let mut ring = RingBuffer::open_or_create(&ring_single, 4 * FRAME_SIZE).expect("ring");
            let mut f1 = IngestFrameV1::new_telemetry(
                10,
                "boot-el7",
                1_000_000_000,
                1_700_000_090i64 * 1_000_000_000,
            );
            f1.provider_kind = PROVIDER_NATIVE;
            f1.provider_state = PROVIDER_STATE_OK;
            ring.write_frame(&f1).expect("f1");
            let m1 = IngestFrameV1::new_marker(
                11,
                "boot-el7",
                2_000_000_000,
                1_700_000_097i64 * 1_000_000_000,
                MARKER_SERVICE_STOP,
                "stop",
            );
            ring.write_frame(&m1).expect("m1");
        }
        let store_single = IncidentStore::new(dir_single.clone(), 50);
        let (env_s, code_s) = handle_status_with_clock(&store_single, &clock, None);
        assert_eq!(code_s, 0);
        let ds = env_s.data.as_ref().unwrap();
        assert_eq!(ds["last_seq"], 11);
        assert_eq!(ds["last_frame_age_s"], 3);
        assert_eq!(ds["active_provider_kind"], "native");
        assert_eq!(ds["provider_state"], "ok");
        let _ = fs::remove_dir_all(&dir_single);
    }

    #[test]
    fn api_status_rejects_oversized_and_symlink_ring_without_oom() {
        let dir = temp_dir("status-ring-guard");
        let ring_path = dir.join("blackbox.ring");
        let clock = hwbox_os::MockClock::from_secs(1_700_000_100, 100);
        let store = IncidentStore::new(dir.clone(), 50);

        // Oversized ring (> 64 MiB) -> ring_exists=true, 0 frames (bounded, never OOMs)
        let big = fs::File::create(&ring_path).expect("create big ring");
        big.set_len((crate::blackbox::ring::MAX_RING_READ_BYTES as u64) + 512)
            .expect("set_len");
        drop(big);
        let (env_big, code_big) = handle_status_with_clock(&store, &clock, None);
        assert_eq!(code_big, 0);
        assert!(env_big.ok);
        assert_eq!(env_big.data.as_ref().unwrap()["ring_valid_frames"], 0);

        #[cfg(unix)]
        {
            fs::remove_file(&ring_path).unwrap();
            let target = dir.join("target.ring");
            fs::write(&target, b"dummy").unwrap();
            std::os::unix::fs::symlink(&target, &ring_path).unwrap();
            let (env_sym, code_sym) = handle_status_with_clock(&store, &clock, None);
            assert_eq!(code_sym, 0);
            assert_eq!(env_sym.data.as_ref().unwrap()["ring_exists"], false);
            assert_eq!(env_sym.data.as_ref().unwrap()["ring_valid_frames"], 0);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn api_diagnostics_parses_v070_flags_and_exits_zero_even_when_partially_degraded() {
        let dir = temp_dir("diag-action");
        let sysroot = dir.join("sysroot");
        let state_dir = dir.join("state");
        fs::create_dir_all(sysroot.join("proc")).unwrap();
        fs::create_dir_all(sysroot.join("hwbox_fixture/cmd")).unwrap();
        fs::write(
            sysroot.join("proc/meminfo"),
            "MemTotal: 67108864 kB\nMemAvailable: 52428800 kB\n",
        )
        .unwrap();
        fs::write(
            sysroot.join("hwbox_fixture/statvfs.json"),
            r#"{"root":{"path":"/","total_mib":256000,"avail_mib":128000}}"#,
        )
        .unwrap();
        fs::write(
            sysroot.join("hwbox_fixture/cmd/ipmitool_sel_elist.json"),
            r#"{"status":"timeout"}"#,
        )
        .unwrap();

        let sysfs = RealSysfs::with_root(&sysroot);
        let clock = hwbox_os::MockClock::from_secs(1_797_307_200, 0);
        let opts = DiagnosticsOptions {
            history_included: true,
            since_boots: 7,
            since_days: 14,
            collector_timeout_ms: 3_000,
            total_timeout_ms: 15_000,
            ..DiagnosticsOptions::default()
        };
        let (env, code) = handle_diagnostics_with(
            &sysfs,
            &state_dir,
            &clock,
            &opts,
            Some("req-diag-1".to_string()),
        );
        assert_eq!(code, 0);
        assert!(env.ok);
        assert_eq!(env.action, "diagnostics");
        assert_eq!(env.request_id.as_deref(), Some("req-diag-1"));
        assert!(!state_dir.exists(), "api diagnostics must stay read-only");
        let line = env.to_single_line_json();
        assert!(!line.contains('\n'));
        let data = env.data.as_ref().unwrap();
        assert_eq!(data["schema_version"], "diagnostics-v1");
        assert_eq!(data["partial_degraded"], true);
        assert_eq!(data["host_resources"]["avail_mem_mib"], 51_200);
        assert_eq!(data["host_resources"]["avail_disk_mib"], 128_000);
        assert_eq!(data["collectors"]["bmc_sel"]["status"], "timeout");

        // CLI flag parser validation via parse_api_tail
        let parsed = parse_api_tail(&argv(&[
            "diagnostics",
            "--api",
            "1",
            "--include-pre-install",
            "--since-boots",
            "12",
            "--since-days=45",
            "--collector-timeout",
            "4",
            "--total-timeout=25s",
        ]))
        .expect("parse diagnostics flags");
        assert_eq!(parsed.action.as_deref(), Some("diagnostics"));
        assert!(parsed.diagnostics.history_included);
        assert_eq!(parsed.diagnostics.since_boots, 12);
        assert_eq!(parsed.diagnostics.since_days, 45);
        assert_eq!(parsed.diagnostics.collector_timeout_ms, 4_000);
        assert_eq!(parsed.diagnostics.total_timeout_ms, 25_000);

        // Reject invalid timeout / bounds with Usage error
        let (bad_env, bad_code) = execute_api(&argv(&[
            "hwbox",
            "api",
            "diagnostics",
            "--api",
            "1",
            "--collector-timeout",
            "0",
        ]));
        assert_eq!(bad_code, 1);
        assert!(!bad_env.ok);
        assert_eq!(bad_env.error.as_ref().unwrap().code, ApiErrorCode::Usage);

        let _ = fs::remove_dir_all(&dir);
    }
}
