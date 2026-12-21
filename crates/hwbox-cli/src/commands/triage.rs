//! `hwbox triage` subcommand: one-click post-crash 6-block diagnostic view with log spam folding.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hwbox_os::sysfs::RealSysfs;
use hwbox_os::{read_regular_file_bounded, Clock, SystemClock};
use hwbox_proto::diagnostics::{
    BootHistoryEntry, CollectorHealth, DiagnosticFault, DiagnosticsOptions, HostResourcesV1,
    MAX_COLLECTOR_TIMEOUT_MS, MAX_TOTAL_TIMEOUT_MS, MIN_COLLECTOR_TIMEOUT_MS, MIN_TOTAL_TIMEOUT_MS,
};
use hwbox_proto::hash::boot_id_hash;
use hwbox_proto::ingest::IngestFrameV1;
use hwbox_proto::report::{
    AttributionAssessment, BlackboxTailSummary, BmcClockInfo, BootContinuity, CollectorState,
    Confidence, HardwareHealthSummary, HistoryPattern, IncidentKind, IncidentReport,
    KernelCmdlineFlags, McaFaultRecord, OcPosture, SilentResetSummary, SoftwareFaultRecord,
    UserspaceCrashSummary, Verdict,
};
use serde::{Deserialize, Serialize};

use crate::commands::analyze::{
    decode_valid_frames_from_bytes, format_duration_human, format_kernel_cmdline_flags,
    format_software_fault_line, format_userspace_crashes_line, render_blackbox_tail_summary,
    render_boot_continuity, render_frame_table, DEFAULT_DUMP_FRAMES, MAX_DUMP_FRAMES,
};
use crate::commands::bundle::{create_bundle_with_options, print_bundle_summary, BundleOptions};
use crate::commands::collect::{read_boot_id, run_collect_with_diagnostics, CollectOutcome};
use crate::commands::doctor::{run_doctor, DoctorCheck, DoctorReport};
use crate::config::HwboxConfig;
use crate::forensics::{
    parse_collectors_arg, parse_since_boots, parse_since_days, parse_since_utc, parse_timeout_ms,
    parse_until_utc, run_diagnostics_with_clock, validate_time_window_bounds,
};
use crate::store::IncidentStore;

const DEFAULT_FOLDED_LOG_ENTRIES: usize = 15;
const HIGH_FREQ_SPAM_THRESHOLD: usize = 5;
const MAX_NORMALIZED_PATTERN_BYTES: usize = 200;
const MAX_TRIAGE_LOG_BYTES: usize = 64 * 1024;
const MAX_TRIAGE_RING_BYTES: usize = 16 * 1024 * 1024;

/// Inputs needed to build or render a 6-block triage report (also reused by `bundle` `SUMMARY.txt`).
pub struct TriageContext<'a> {
    pub report: &'a IncidentReport,
    pub inc_dir: Option<&'a Path>,
    pub state_dir: &'a Path,
    pub doctor_report: &'a DoctorReport,
    pub show_frames: Option<usize>,
}

/// Structured hardware reset & BMC summary for `hwbox triage --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageHardwareResetBmc {
    pub chipset_status: Option<String>,
    pub chipset_detail: Option<String>,
    pub chipset_flags: Vec<String>,
    pub ipmi_status: Option<String>,
    pub ipmi_detail: Option<String>,
    pub bmc_clock: BmcClockInfo,
    pub ipmi_event_count: usize,
    pub ipmi_highlights: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oob_bmc_hint: Option<String>,
}

/// Machine-readable JSON output for `hwbox triage --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageReport {
    pub incident_id: String,
    pub kind: IncidentKind,
    pub same_boot_force: bool,
    pub hostname: String,
    pub boot_id: String,
    pub prev_boot_id: Option<String>,
    pub verdict: Verdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<AttributionAssessment>,
    pub boot_continuity: Option<BootContinuity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_pattern: Option<HistoryPattern>,
    pub hardware_reset_bmc: TriageHardwareResetBmc,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oc_posture: Option<OcPosture>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_health: Option<HardwareHealthSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub software_faults: Vec<SoftwareFaultRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mca_faults: Vec<McaFaultRecord>,
    pub blackbox_tail_summary: Option<BlackboxTailSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silent_reset_summary: Option<SilentResetSummary>,
    pub prev_boot_last_words: Vec<String>,
    pub doctor_warnings: Vec<DoctorCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_table: Option<String>,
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

#[derive(Debug, Clone, Default)]
struct ParsedTriageArgs {
    refresh: bool,
    incident_id: Option<String>,
    frames: Option<usize>,
    json_output: bool,
    bundle: Option<Option<PathBuf>>,
    config_path: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    diagnostics: DiagnosticsOptions,
}

fn parse_triage_args(args: &[String]) -> Result<Option<ParsedTriageArgs>, String> {
    let mut parsed = ParsedTriageArgs::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            println!(
                "Usage: hwbox triage [--refresh|--force] [--incident <ID>] [--frames [N]]\n\
                 \x20                   [--json] [--bundle [PATH]] [--history|--include-pre-install]\n\
                 \x20                   [--since-boots <1..50>] [--since-days <1..365>]\n\
                 \x20                   [--collector-timeout <sec|Ns|Nms>] [--total-timeout <sec|Ns|Nms>]\n\
                 \x20                   [--config PATH] [--state-dir DIR]"
            );
            return Ok(None);
        }
        if arg == "--refresh" || arg == "--force" {
            parsed.refresh = true;
        } else if arg == "--json" {
            parsed.json_output = true;
        } else if arg == "--history" || arg == "--include-pre-install" {
            parsed.diagnostics.history_included = true;
        } else if let Some(val) = arg.strip_prefix("--since-boots=") {
            parsed.diagnostics.since_boots = parse_since_boots(val)?;
        } else if arg == "--since-boots" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--since-boots requires <1..50>".to_string())?;
            parsed.diagnostics.since_boots = parse_since_boots(val)?;
        } else if let Some(val) = arg.strip_prefix("--since-days=") {
            parsed.diagnostics.since_days = parse_since_days(val)?;
        } else if arg == "--since-days" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--since-days requires <1..365>".to_string())?;
            parsed.diagnostics.since_days = parse_since_days(val)?;
        } else if let Some(val) = arg.strip_prefix("--since-utc=") {
            parsed.diagnostics.since_utc_s = Some(parse_since_utc(val)?);
        } else if arg == "--since-utc" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--since-utc requires an RFC3339 UTC timestamp".to_string())?;
            parsed.diagnostics.since_utc_s = Some(parse_since_utc(val)?);
        } else if let Some(val) = arg.strip_prefix("--until-utc=") {
            parsed.diagnostics.until_utc_s = Some(parse_until_utc(val)?);
        } else if arg == "--until-utc" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--until-utc requires an RFC3339 UTC timestamp".to_string())?;
            parsed.diagnostics.until_utc_s = Some(parse_until_utc(val)?);
        } else if let Some(val) = arg.strip_prefix("--collectors=") {
            parsed.diagnostics.collector_filter = Some(parse_collectors_arg(val)?);
        } else if arg == "--collectors" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--collectors requires a comma-separated list".to_string())?;
            parsed.diagnostics.collector_filter = Some(parse_collectors_arg(val)?);
        } else if let Some(val) = arg.strip_prefix("--collector-timeout=") {
            parsed.diagnostics.collector_timeout_ms = parse_timeout_ms(
                val,
                MIN_COLLECTOR_TIMEOUT_MS,
                MAX_COLLECTOR_TIMEOUT_MS,
                "--collector-timeout",
            )?;
        } else if arg == "--collector-timeout" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--collector-timeout requires <sec|Ns|Nms>".to_string())?;
            parsed.diagnostics.collector_timeout_ms = parse_timeout_ms(
                val,
                MIN_COLLECTOR_TIMEOUT_MS,
                MAX_COLLECTOR_TIMEOUT_MS,
                "--collector-timeout",
            )?;
        } else if let Some(val) = arg.strip_prefix("--total-timeout=") {
            parsed.diagnostics.total_timeout_ms = parse_timeout_ms(
                val,
                MIN_TOTAL_TIMEOUT_MS,
                MAX_TOTAL_TIMEOUT_MS,
                "--total-timeout",
            )?;
        } else if arg == "--total-timeout" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--total-timeout requires <sec|Ns|Nms>".to_string())?;
            parsed.diagnostics.total_timeout_ms = parse_timeout_ms(
                val,
                MIN_TOTAL_TIMEOUT_MS,
                MAX_TOTAL_TIMEOUT_MS,
                "--total-timeout",
            )?;
        } else if let Some(val) = arg.strip_prefix("--incident=") {
            if val.trim().is_empty() {
                return Err("--incident requires a non-empty <ID>".to_string());
            }
            parsed.incident_id = Some(val.to_string());
        } else if arg == "--incident" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--incident requires <ID>".to_string())?;
            if val.trim().is_empty() || val.starts_with('-') {
                return Err("--incident requires <ID>".to_string());
            }
            parsed.incident_id = Some(val.clone());
        } else if let Some(val) = arg.strip_prefix("--frames=") {
            parsed.frames = Some(parse_frames_count(val)?);
        } else if arg == "--frames" {
            // Optional integer: NEVER consume a following flag like `--json` or `--bundle`.
            if let Some(next) = args.get(i + 1) {
                if !next.starts_with('-') {
                    parsed.frames = Some(parse_frames_count(next)?);
                    i += 1;
                } else {
                    parsed.frames = Some(DEFAULT_DUMP_FRAMES);
                }
            } else {
                parsed.frames = Some(DEFAULT_DUMP_FRAMES);
            }
        } else if let Some(val) = arg.strip_prefix("--bundle=") {
            if val.trim().is_empty() {
                parsed.bundle = Some(None);
            } else {
                parsed.bundle = Some(Some(PathBuf::from(val)));
            }
        } else if arg == "--bundle" {
            // Optional path: NEVER consume a following flag like `--json` or `--frames`.
            if let Some(next) = args.get(i + 1) {
                if !next.starts_with('-') {
                    parsed.bundle = Some(Some(PathBuf::from(next)));
                    i += 1;
                } else {
                    parsed.bundle = Some(None);
                }
            } else {
                parsed.bundle = Some(None);
            }
        } else if let Some(val) = arg.strip_prefix("--config=") {
            parsed.config_path = Some(PathBuf::from(val));
        } else if arg == "--config" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--config requires <PATH>".to_string())?;
            parsed.config_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--state-dir=") {
            parsed.state_dir = Some(PathBuf::from(val));
        } else if arg == "--state-dir" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--state-dir requires <DIR>".to_string())?;
            parsed.state_dir = Some(PathBuf::from(val));
        } else {
            return Err(format!("unknown argument '{arg}' for triage"));
        }
        i += 1;
    }

    if parsed.refresh && parsed.incident_id.is_some() {
        return Err("--refresh/--force cannot be combined with --incident <ID>".to_string());
    }
    validate_time_window_bounds(
        parsed.diagnostics.since_utc_s,
        parsed.diagnostics.until_utc_s,
    )?;

    Ok(Some(parsed))
}

fn parse_frames_count(raw: &str) -> Result<usize, String> {
    let n = raw
        .trim()
        .parse::<usize>()
        .map_err(|_| format!("invalid --frames value '{raw}'"))?;
    if n == 0 || n > MAX_DUMP_FRAMES {
        return Err(format!(
            "--frames must be between 1 and {MAX_DUMP_FRAMES} (got {n})"
        ));
    }
    Ok(n)
}

pub fn run(args: &[String]) -> i32 {
    let parsed = match parse_triage_args(args) {
        Ok(Some(p)) => p,
        Ok(None) => return 0,
        Err(msg) => {
            eprintln!("error: {msg}");
            return 1;
        }
    };

    let mut cfg = match HwboxConfig::load(parsed.config_path.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to load config: {e}");
            return 1;
        }
    };
    if let Some(ref dir) = parsed.state_dir {
        cfg.state_dir = dir.clone();
    }

    let sysfs = RealSysfs::from_env();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    run_triage_with(&cfg, &sysfs, clock, &parsed)
}

fn run_triage_with(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: Arc<dyn Clock>,
    parsed: &ParsedTriageArgs,
) -> i32 {
    let (mut report, inc_dir) = match resolve_triage_incident_with_diagnostics(
        cfg,
        sysfs,
        clock.clone(),
        parsed.refresh,
        parsed.incident_id.as_deref(),
        &parsed.diagnostics,
    ) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("error: triage failed: {e}");
            return 1;
        }
    };

    // Ensure host_resources/collectors are populated (and full history when --history is requested)
    // even when displaying a previously stored incident.
    if report.host_resources.is_none()
        || report.collectors.is_empty()
        || (parsed.diagnostics.history_included
            && report.fault_timeline.is_empty()
            && report.boot_history.is_empty())
    {
        let sysfs_root = sysfs.is_custom_root().then(|| sysfs.root());
        let diag = run_diagnostics_with_clock(
            sysfs,
            sysfs_root,
            Some(&cfg.state_dir),
            clock.as_ref(),
            &parsed.diagnostics,
        );
        report.host_resources = Some(diag.host_resources);
        report.collectors = diag.collectors;
        if parsed.diagnostics.history_included {
            report.boot_history = diag.boot_history;
            report.fault_timeline = diag.fault_timeline;
        }
    }

    // Zero-subprocess readiness check for Block 6.
    let doctor_report = run_doctor(cfg, sysfs);
    let ctx = TriageContext {
        report: &report,
        inc_dir: Some(inc_dir.as_path()),
        state_dir: &cfg.state_dir,
        doctor_report: &doctor_report,
        show_frames: parsed.frames,
    };

    if parsed.json_output {
        let view = build_triage_report(&ctx);
        match serde_json::to_string_pretty(&view) {
            Ok(js) => println!("{js}"),
            Err(e) => {
                eprintln!("error: failed to serialize triage report: {e}");
                return 1;
            }
        }
    } else {
        print!("{}", render_triage_report(&ctx));
    }

    if let Some(ref maybe_bundle_path) = parsed.bundle {
        let bundle_opts = BundleOptions {
            incident_id: report.incident_id.clone(),
            out_path: maybe_bundle_path.clone(),
            redact: true,
            auto_collect: false,
            ..BundleOptions::default()
        };
        match create_bundle_with_options(cfg, sysfs, clock, &bundle_opts) {
            Ok(res) => {
                if parsed.json_output {
                    eprintln!(
                        "bundle created: {} (size={} bytes, sha256={})",
                        res.out_path.display(),
                        res.size_bytes,
                        res.sha256_hex
                    );
                } else {
                    println!();
                    print_bundle_summary(&res);
                }
            }
            Err(e) => {
                eprintln!("error: failed to create bundle: {e}");
                return 1;
            }
        }
    }

    0
}

/// Resolve the incident to display: read-only if already collected and not refreshing,
/// otherwise auto-collect once cleanly.
#[allow(dead_code)]
pub(crate) fn resolve_triage_incident(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: Arc<dyn Clock>,
    refresh: bool,
    incident_id: Option<&str>,
) -> Result<(IncidentReport, PathBuf), String> {
    resolve_triage_incident_with_diagnostics(
        cfg,
        sysfs,
        clock,
        refresh,
        incident_id,
        &DiagnosticsOptions::default(),
    )
}

pub(crate) fn resolve_triage_incident_with_diagnostics(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: Arc<dyn Clock>,
    refresh: bool,
    incident_id: Option<&str>,
    diag_opts: &DiagnosticsOptions,
) -> Result<(IncidentReport, PathBuf), String> {
    let store = IncidentStore::new(cfg.state_dir.clone(), cfg.retention_max_incidents);

    if let Some(id) = incident_id {
        let dir = store.incident_dir(id)?;
        let report = store.load_incident(id)?;
        return Ok((report, dir));
    }

    if !refresh {
        let curr_boot_id = read_boot_id(sysfs, clock.as_ref());
        if store.read_last_boot_id().as_deref() == Some(curr_boot_id.as_str()) {
            if let Some(report) = store.try_load_incident("latest")? {
                let dir = store.incident_dir(&report.incident_id)?;
                return Ok((report, dir));
            }
        }
    }

    match run_collect_with_diagnostics(cfg, sysfs, clock, refresh, false, diag_opts)? {
        CollectOutcome::Saved { report, path } => {
            let dir = if path.file_name().and_then(|n| n.to_str()) == Some("report.json") {
                path.parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| store.incidents_dir().join(&report.incident_id))
            } else {
                path
            };
            Ok((*report, dir))
        }
        CollectOutcome::SkippedAlreadyCollected { .. } => {
            let dir = store.incident_dir("latest")?;
            let report = store.load_incident("latest")?;
            Ok((report, dir))
        }
    }
}

/// Build structured 6-block triage view (for `--json` or programmatic inspection).
pub fn build_triage_report(ctx: &TriageContext<'_>) -> TriageReport {
    let hardware_reset_bmc = build_hardware_reset_bmc(ctx);
    let prev_boot_last_words = load_prev_boot_last_words(ctx.inc_dir, DEFAULT_FOLDED_LOG_ENTRIES);
    let doctor_warnings = filter_doctor_warnings(ctx.doctor_report);
    let frame_table = ctx.show_frames.and_then(|limit| {
        let frames = load_triage_frames(ctx, limit);
        (!frames.is_empty()).then(|| render_frame_table(&frames))
    });

    TriageReport {
        incident_id: ctx.report.incident_id.clone(),
        kind: ctx.report.kind,
        same_boot_force: ctx.report.same_boot_force,
        hostname: ctx.report.host.hostname.clone(),
        boot_id: ctx.report.boot_id.clone(),
        prev_boot_id: ctx.report.prev_boot_id.clone(),
        verdict: ctx.report.verdict.clone(),
        attribution: ctx.report.attribution.clone(),
        boot_continuity: ctx.report.boot_continuity.clone(),
        history_pattern: ctx.report.history_pattern.clone(),
        hardware_reset_bmc,
        oc_posture: ctx.report.oc_posture.clone(),
        hardware_health: ctx.report.hardware_health.clone(),
        software_faults: ctx.report.software_faults.clone(),
        mca_faults: ctx.report.mca_faults.clone(),
        blackbox_tail_summary: ctx.report.blackbox_tail_summary.clone(),
        silent_reset_summary: ctx.report.silent_reset_summary.clone(),
        prev_boot_last_words,
        doctor_warnings,
        frame_table,
        kernel_cmdline_flags: ctx.report.kernel_cmdline_flags.clone(),
        stale_kdump_ignored: ctx.report.stale_kdump_ignored.clone(),
        userspace_crashes: ctx.report.userspace_crashes.clone(),
        host_resources: ctx.report.host_resources.clone(),
        collectors: ctx.report.collectors.clone(),
        boot_history: ctx.report.boot_history.clone(),
        fault_timeline: ctx.report.fault_timeline.clone(),
    }
}

/// Render the 6 high-density triage blocks into human-readable text (reused by `bundle` `SUMMARY.txt`).
pub fn render_triage_report(ctx: &TriageContext<'_>) -> String {
    let view = build_triage_report(ctx);
    let mut out = String::new();

    let kind_str = match view.kind {
        IncidentKind::BootCollect => "boot_collect",
        IncidentKind::RuntimeFault => "runtime_fault",
    };
    let conf_str = match view.verdict.confidence {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    };

    // Block 1: Verdict & Conflicts
    out.push_str("=== [1/6] VERDICT & CONFLICTS ===\n");
    out.push_str(&format!("Incident:    {}\n", view.incident_id));
    if view.same_boot_force {
        out.push_str(&format!(
            "Kind:        {kind_str} (same-boot forced snapshot)\n"
        ));
    } else {
        out.push_str(&format!("Kind:        {kind_str}\n"));
    }
    out.push_str(&format!("Host:        {}\n", view.hostname));
    out.push_str(&format!("Boot ID:     {}\n", view.boot_id));
    if let Some(ref prev) = view.prev_boot_id {
        out.push_str(&format!("Prev Boot:   {prev}\n"));
    }
    out.push_str(&format!(
        "Verdict:     {} {} (confidence={conf_str})\n",
        view.verdict.priority.as_str(),
        view.verdict.category.as_str()
    ));
    out.push_str(&format!("Summary:     {}\n", view.verdict.summary));
    if let Some(ref rv) = view.verdict.recovered_via {
        out.push_str(&format!("Recovered:   {rv}\n"));
    }
    if !view.verdict.primary_evidence_ids.is_empty() {
        out.push_str(&format!(
            "Primary:     {}\n",
            view.verdict.primary_evidence_ids.join(", ")
        ));
    }
    if view.verdict.conflicts.is_empty() {
        out.push_str("Conflicts:   none\n");
    } else {
        out.push_str("Conflicts:\n");
        for c in &view.verdict.conflicts {
            out.push_str(&format!("  [CONFLICT] {c}\n"));
        }
    }
    if !view.stale_kdump_ignored.is_empty() {
        out.push_str(&format!(
            "Stale Kdump:     ignored {} stale /var/crash entry(ies): {}\n",
            view.stale_kdump_ignored.len(),
            view.stale_kdump_ignored.join(", ")
        ));
    }
    if let Some(ref attr) = view.attribution {
        out.push_str(&format!(
            "Attribution: {} (confidence={}, scores: sw={} oc={} stock={} ops={})\n",
            attr.primary.as_str(),
            attr.confidence.as_str(),
            attr.scores.software_kernel,
            attr.scores.hardware_oc_suspected,
            attr.scores.hardware_stock_defect,
            attr.scores.external_ops,
        ));
        out.push_str(&format!("Attr Reason: {}\n", attr.summary));
        if !attr.evidence.is_empty() {
            out.push_str("Attr Evidence:\n");
            for ev in attr.evidence.iter().take(5) {
                out.push_str(&format!(
                    "  [{:+}] {} ({}): {}\n",
                    ev.delta, ev.code, ev.target, ev.reason
                ));
            }
        }
    }

    // Block 2: Boot Continuity
    out.push_str("\n=== [2/6] BOOT CONTINUITY ===\n");
    if let Some(ref bc) = view.boot_continuity {
        if let Some(up_s) = bc.prev_boot_uptime_s {
            out.push_str(&format!(
                "Prev Runtime:    {} ({up_s}s)\n",
                format_duration_human(up_s)
            ));
        }
        if let Some(ref end) = bc.prev_boot_end_utc {
            let src = bc.prev_boot_end_source.as_deref().unwrap_or("unknown");
            out.push_str(&format!("Prev End UTC:    {end} (source={src})\n"));
        }
        if let Some(ref curr) = bc.curr_boot_start_utc {
            out.push_str(&format!("Curr Boot UTC:   {curr}\n"));
        }
        if let Some(down_s) = bc.downtime_s {
            out.push_str(&format!(
                "Downtime:        {} ({down_s}s)\n",
                format_duration_human(down_s)
            ));
        }
        out.push_str(&format!(
            "Unclean Streak:  {} consecutive unclean boot(s) (recent_examined={})\n",
            bc.consecutive_unclean_boots, bc.recent_boots_examined
        ));
        let _ = render_boot_continuity;
    } else {
        out.push_str("unavailable (no wtmp or blackbox continuity data)\n");
    }
    if let Some(ref hp) = view.history_pattern {
        if hp.examined_incidents > 0 {
            out.push_str(&format!("History Pattern: {}\n", hp.summary));
        }
    }

    // Block 3: Hardware Reset & BMC
    let hw = &view.hardware_reset_bmc;
    out.push_str("\n=== [3/6] HARDWARE RESET & BMC ===\n");
    let cs_st = hw.chipset_status.as_deref().unwrap_or("unavailable");
    let cs_det = hw.chipset_detail.as_deref().unwrap_or("none");
    out.push_str(&format!("Chipset Reset:   [{cs_st}] {cs_det}\n"));
    if !hw.chipset_flags.is_empty() {
        out.push_str(&format!(
            "Reset Faults:    {}\n",
            hw.chipset_flags.join(", ")
        ));
    }
    let ipmi_st = hw.ipmi_status.as_deref().unwrap_or("unavailable");
    let ipmi_det = hw.ipmi_detail.as_deref().unwrap_or("none");
    out.push_str(&format!("BMC / IPMI:      [{ipmi_st}] {ipmi_det}\n"));
    if hw.bmc_clock.bmc_present {
        let clock_note = if hw.bmc_clock.dual_clock_detected {
            " [DUAL-CLOCK DETECTED: SEL timestamps span unsynchronized RTC + synced epoch]"
        } else if !hw.bmc_clock.bmc_clock_valid {
            " [BMC clock skew/unaligned]"
        } else {
            ""
        };
        out.push_str(&format!(
            "BMC Clock:       valid={} delta_s={:?}{clock_note}\n",
            hw.bmc_clock.bmc_clock_valid, hw.bmc_clock.delta_s
        ));
    }
    if hw.ipmi_event_count > 0 {
        out.push_str(&format!(
            "IPMI Events:     {} record(s)\n",
            hw.ipmi_event_count
        ));
        for hl in &hw.ipmi_highlights {
            out.push_str(&format!("  - {hl}\n"));
        }
    }
    if let Some(ref hint) = hw.oob_bmc_hint {
        out.push_str(&format!("OOB BMC Hint:    {hint}\n"));
    }
    if let Some(ref oc) = view.oc_posture {
        let signals_str = if oc.signals.is_empty() {
            "none".to_string()
        } else {
            oc.signals.join(", ")
        };
        out.push_str(&format!(
            "OC Posture:      {} (signals={signals_str})\n",
            oc.status.as_str()
        ));
    }
    if let Some(ref hh) = view.hardware_health {
        out.push_str(&format!("Hardware Health: {}\n", hh.summary_line));
    }
    if let Some(ref cmd) = view.kernel_cmdline_flags {
        if cmd.has_diagnostic_flags() {
            out.push_str(&format!(
                "Kernel Cmdline:  {}\n",
                format_kernel_cmdline_flags(cmd)
            ));
        }
    }
    if !view.mca_faults.is_empty() {
        out.push_str(&format!(
            "MCA Faults:      {} record(s)\n",
            view.mca_faults.len()
        ));
        for mca in view.mca_faults.iter().take(5) {
            let mut meta = Vec::new();
            meta.push(mca.vendor.clone());
            if let Some(bank) = mca.bank {
                meta.push(format!("bank={bank}"));
            }
            if let Some(ref st) = mca.status_hex {
                meta.push(format!("status={st}"));
            }
            if let Some(cpu) = mca.cpu_id {
                meta.push(format!("cpu={cpu}"));
            }
            if let Some(ref dimm) = mca.dimm_slot {
                meta.push(format!("dimm={dimm}"));
            }
            if let Some(ref bdf) = mca.pcie_bdf {
                meta.push(format!("bdf={bdf}"));
            }
            let sev = if mca.uncorrected { "UE" } else { "CE" };
            out.push_str(&format!(
                "  - [{}|{}] {} ({})\n",
                mca.domain.as_str(),
                sev,
                meta.join(" "),
                mca.source
            ));
        }
    }
    if !view.software_faults.is_empty() {
        out.push_str(&format!(
            "Software Faults: {} record(s)\n",
            view.software_faults.len()
        ));
        for sw in view.software_faults.iter().take(5) {
            out.push_str(&format_software_fault_line(sw));
        }
    }
    if let Some(ref u) = view.userspace_crashes {
        if u.total_crashes > 0 {
            out.push_str(&format_userspace_crashes_line(u));
        }
    }

    // Block 4: Pre-Death Blackbox (Last 10s)
    out.push_str("\n=== [4/6] PRE-DEATH BLACKBOX (LAST 10s) ===\n");
    if let Some(ref bts) = view.blackbox_tail_summary {
        let mut buf = String::new();
        render_blackbox_tail_summary(&mut buf, bts);
        // Strip duplicate section header emitted by helper to keep triage compact.
        for line in buf
            .lines()
            .skip_while(|l| l.trim().is_empty() || l.starts_with("==="))
        {
            out.push_str(line);
            out.push('\n');
        }
    } else if let Some(ref srs) = view.silent_reset_summary {
        out.push_str(&format!("10s Frames:      {}\n", srs.window_frames_10s));
        if let Some(w) = srs.peak_pkg_power_w {
            out.push_str(&format!("Peak Pkg Power:  {w:.2} W\n"));
        }
        if let Some(t) = srs.peak_cpu_temp_c {
            out.push_str(&format!("Peak CPU Temp:   {t:.2} C\n"));
        }
        if let Some(mv) = srs.min_vcore_mv {
            out.push_str(&format!("Min Vcore:       {mv} mV\n"));
        }
    } else {
        out.push_str("unavailable (no blackbox frames recorded for target boot)\n");
    }
    if let Some(ref table) = view.frame_table {
        out.push_str("\nTail Frames:\n");
        out.push_str(table);
    }

    // Block 5: Prev Boot Last Words
    out.push_str("\n=== [5/6] PREV BOOT LAST WORDS ===\n");
    if view.prev_boot_last_words.is_empty() {
        out.push_str("unavailable (no prev_boot_journal_tail.log snapshot)\n");
    } else {
        for line in &view.prev_boot_last_words {
            out.push_str("  ");
            out.push_str(line);
            out.push('\n');
        }
    }

    // Block 6: Doctor Warnings
    out.push_str("\n=== [6/6] DOCTOR WARNINGS ===\n");
    if view.doctor_warnings.is_empty() {
        out.push_str("none\n");
    } else {
        for w in &view.doctor_warnings {
            out.push_str(&format!(
                "  [{}] {}: {}\n",
                w.status.to_ascii_uppercase(),
                w.name,
                w.detail
            ));
            if let Some(ref hint) = w.hint {
                out.push_str(&format!("         hint: {hint}\n"));
            }
        }
    }

    out
}

fn build_hardware_reset_bmc(ctx: &TriageContext<'_>) -> TriageHardwareResetBmc {
    let chipset_cs = ctx
        .report
        .collectors_status
        .iter()
        .find(|c| c.name == "chipset_reset");
    let ipmi_cs = ctx
        .report
        .collectors_status
        .iter()
        .find(|c| c.name == "ipmi");

    let mut chipset_flags = Vec::new();
    let mut ipmi_event_count = 0usize;
    let mut ipmi_highlights = Vec::new();

    for ev in &ctx.report.events {
        let code = ev.code.to_ascii_uppercase();
        if code.starts_with("CHIPSET_") {
            let label = match code.as_str() {
                "CHIPSET_THERMAL_TRIP" => "THERMTRIP",
                "CHIPSET_AMD_SYNC_FLOOD" => "SYNC_FLOOD",
                "CHIPSET_AMD_TRIPLE_FAULT" => "TRIPLE_FAULT",
                "CHIPSET_WATCHDOG_RESET" => "WDT",
                "CHIPSET_PWR_FLR" => "PWR_FLR",
                "CHIPSET_PWR_GOOD_FAIL" => "PWR_GOOD_FAIL",
                _ => code.as_str(),
            };
            if !chipset_flags.iter().any(|f: &String| f == label) {
                chipset_flags.push(label.to_string());
            }
        }
        if code.starts_with("IPMI_") {
            ipmi_event_count += 1;
            if ipmi_highlights.len() < 5 {
                ipmi_highlights.push(format!("[{}] {}", ev.code, ev.summary));
            }
        }
    }

    // Detect OOB BMC diagnostic hint when /dev/ipmi0 is absent AND curr_boot_kernel_head.log
    // shows an `ipmi_si` host-interface initialization failure.
    let ipmi_unavailable = ipmi_cs
        .map(|c| c.status != CollectorState::Ok)
        .unwrap_or(true)
        || ctx
            .doctor_report
            .checks
            .iter()
            .find(|c| c.name == "ipmi")
            .is_some_and(|c| c.status != "ok");
    let oob_bmc_hint = if ipmi_unavailable {
        detect_ipmi_si_failure_hint(ctx.inc_dir)
    } else {
        None
    };

    TriageHardwareResetBmc {
        chipset_status: chipset_cs.map(|c| format!("{:?}", c.status).to_ascii_lowercase()),
        chipset_detail: chipset_cs.and_then(|c| c.detail.clone()),
        chipset_flags,
        ipmi_status: ipmi_cs.map(|c| format!("{:?}", c.status).to_ascii_lowercase()),
        ipmi_detail: ipmi_cs.and_then(|c| c.detail.clone()),
        bmc_clock: ctx.report.bmc_clock.clone(),
        ipmi_event_count,
        ipmi_highlights,
        oob_bmc_hint,
    }
}

fn is_real_dir_no_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
        .unwrap_or(false)
}

fn verified_incident_raw_dir(inc_dir: Option<&Path>) -> Option<PathBuf> {
    let dir = inc_dir?;
    if !is_real_dir_no_symlink(dir) {
        return None;
    }
    let raw_dir = dir.join("raw");
    is_real_dir_no_symlink(&raw_dir).then_some(raw_dir)
}

fn detect_ipmi_si_failure_hint(inc_dir: Option<&Path>) -> Option<String> {
    let raw_dir = verified_incident_raw_dir(inc_dir)?;
    let log_path = raw_dir.join("curr_boot_kernel_head.log");
    let raw = read_regular_file_bounded(&log_path, MAX_TRIAGE_LOG_BYTES)?;
    let text = String::from_utf8_lossy(&raw);
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("ipmi_si")
            && (lower.contains("could not setup i/o space")
                || lower.contains("unable to find")
                || lower.contains("failed")
                || lower.contains("error"))
        {
            return Some(
                "Host /dev/ipmi0 unavailable and kernel logged ipmi_si init failure; inspect SEL out-of-band via BMC Web UI, Redfish, or `ipmitool -I lanplus`"
                    .to_string(),
            );
        }
    }
    None
}

fn load_triage_frames(ctx: &TriageContext<'_>, limit: usize) -> Vec<IngestFrameV1> {
    let capped = limit.clamp(1, MAX_DUMP_FRAMES);
    if let Some(raw_dir) = verified_incident_raw_dir(ctx.inc_dir) {
        let snap_ring = raw_dir.join("blackbox_prev_tail.ring");
        if let Some(bytes) = read_regular_file_bounded(&snap_ring, MAX_TRIAGE_RING_BYTES) {
            let mut frames = decode_valid_frames_from_bytes(&bytes);
            if !frames.is_empty() {
                frames.sort_by_key(|f| (f.seq, f.mono_ns));
                let skip = frames.len().saturating_sub(capped);
                return frames[skip..].to_vec();
            }
        }
    }

    let main_ring = ctx.state_dir.join("blackbox.ring");
    let Some(bytes) = read_regular_file_bounded(&main_ring, MAX_TRIAGE_RING_BYTES) else {
        return Vec::new();
    };
    let all_frames = decode_valid_frames_from_bytes(&bytes);
    if all_frames.is_empty() {
        return Vec::new();
    }
    let target_hash = ctx
        .report
        .blackbox_tail_summary
        .as_ref()
        .map(|s| s.boot_id_hash)
        .or_else(|| {
            ctx.report
                .prev_boot_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(boot_id_hash)
        })
        .unwrap_or_else(|| boot_id_hash(&ctx.report.boot_id));

    let mut matched: Vec<IngestFrameV1> = all_frames
        .iter()
        .filter(|f| f.boot_id_hash == target_hash)
        .cloned()
        .collect();
    if matched.is_empty() {
        matched = all_frames;
    }
    matched.sort_by_key(|f| (f.seq, f.mono_ns));
    let skip = matched.len().saturating_sub(capped);
    matched[skip..].to_vec()
}

fn load_prev_boot_last_words(inc_dir: Option<&Path>, max_entries: usize) -> Vec<String> {
    let Some(raw_dir) = verified_incident_raw_dir(inc_dir) else {
        return Vec::new();
    };
    let path = raw_dir.join("prev_boot_journal_tail.log");
    let Some(raw) = read_regular_file_bounded(&path, MAX_TRIAGE_LOG_BYTES) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&raw);
    fold_repeated_log_lines(&text, max_entries)
}

fn filter_doctor_warnings(doc: &DoctorReport) -> Vec<DoctorCheck> {
    doc.checks
        .iter()
        .filter(|c| {
            matches!(
                c.status.to_ascii_lowercase().as_str(),
                "warn" | "err" | "error"
            )
        })
        .cloned()
        .collect()
}

/// Pure-Rust spam folder for journal/kernel tail logs.
///
/// Normalizes leading timestamps, UUIDs, `0x...` hex literals, IPv4 addresses, bracketed PIDs,
/// and numeric tokens, then collapses consecutive duplicates AND interleaved high-frequency
/// noise (`>= 5` total occurrences) into `[xN repeated: <normalized pattern>]` while keeping
/// trailing unique errors and workloads intact. Returns at most `max_entries` trailing entries.
pub fn fold_repeated_log_lines(text: &str, max_entries: usize) -> Vec<String> {
    if max_entries == 0 {
        return Vec::new();
    }

    let entries: Vec<(&str, String)> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| (l, normalize_log_pattern(l)))
        .collect();

    if entries.is_empty() {
        return Vec::new();
    }

    // Track total count and last index of each normalized pattern.
    let mut total_counts: HashMap<&str, usize> = HashMap::new();
    let mut last_index: HashMap<&str, usize> = HashMap::new();
    for (idx, (_, pat)) in entries.iter().enumerate() {
        *total_counts.entry(pat.as_str()).or_insert(0) += 1;
        last_index.insert(pat.as_str(), idx);
    }

    let mut folded: Vec<String> = Vec::new();
    let mut idx = 0usize;
    while idx < entries.len() {
        let (raw, ref pat) = entries[idx];
        let total = total_counts.get(pat.as_str()).copied().unwrap_or(1);

        // Interleaved high-frequency spam: collapse all occurrences to a single summary at last_index.
        if total >= HIGH_FREQ_SPAM_THRESHOLD {
            if last_index.get(pat.as_str()).copied() == Some(idx) {
                folded.push(format!("[x{total} repeated: {pat}]"));
            }
            idx += 1;
            continue;
        }

        // Consecutive duplicate collapse (even when total < HIGH_FREQ_SPAM_THRESHOLD).
        let mut run_len = 1usize;
        while idx + run_len < entries.len() && entries[idx + run_len].1 == *pat {
            run_len += 1;
        }
        if run_len > 1 {
            folded.push(format!("[x{run_len} repeated: {pat}]"));
        } else {
            folded.push(raw.to_string());
        }
        idx += run_len;
    }

    let skip = folded.len().saturating_sub(max_entries);
    folded.split_off(skip)
}

fn normalize_log_pattern(line: &str) -> String {
    let body = strip_leading_log_timestamp(line);
    let mut out = String::with_capacity(body.len());

    // Preserve separators while normalizing individual tokens.
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        // Bracketed PID/number like `[12345]`
        if bytes[i] == b'[' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 && j < bytes.len() && bytes[j] == b']' {
                out.push_str("[<PID>]");
                i = j + 1;
                continue;
            }
        }

        let b = bytes[i];
        if b.is_ascii_alphanumeric() || b == b'_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'.' | b'_'))
            {
                i += 1;
            }
            let tok = &body[start..i];
            if is_uuid_token(tok) {
                out.push_str("<UUID>");
            } else if is_hex_literal(tok) {
                out.push_str("<HEX>");
            } else if is_ipv4_token(tok) {
                out.push_str("<IP>");
            } else if is_numeric_token(tok) {
                out.push_str("<NUM>");
            } else if let Some(unit) = split_numeric_with_unit(tok) {
                out.push_str("<NUM>");
                out.push_str(unit);
            } else {
                out.push_str(tok);
            }
        } else {
            // Advance by full UTF-8 character safely (never splits multi-byte chars!).
            let ch = body[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    truncate_utf8_safe(out.trim(), MAX_NORMALIZED_PATTERN_BYTES)
}

fn strip_leading_log_timestamp(line: &str) -> &str {
    let trimmed = line.trim_start();
    // 1. Kernel dmesg bracket timestamp `[  123.456789] `
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((inside, after)) = rest.split_once(']') {
            let t = inside.trim();
            if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                return after.trim_start();
            }
        }
    }
    // 2. journalctl short-unix `1700000123.456789 ...`
    if let Some((first, rest)) = trimmed.split_once(' ') {
        if first.len() >= 9
            && first.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && first.as_bytes()[0].is_ascii_digit()
        {
            return rest.trim_start();
        }
        // 3. ISO-8601 `2026-12-03T12:34:56Z ...` or `2026-12-03T12:34:56+09:00 ...`
        if first.len() >= 19
            && first.as_bytes().get(4) == Some(&b'-')
            && first.as_bytes().get(7) == Some(&b'-')
            && matches!(first.as_bytes().get(10), Some(b'T' | b't'))
        {
            return rest.trim_start();
        }
    }
    // 4. Syslog `Dec  3 12:34:56 ...`
    let mut parts = trimmed.split_whitespace();
    if let (Some(mon), Some(day), Some(hms)) = (parts.next(), parts.next(), parts.next()) {
        let is_month = matches!(
            mon,
            "Jan"
                | "Feb"
                | "Mar"
                | "Apr"
                | "May"
                | "Jun"
                | "Jul"
                | "Aug"
                | "Sep"
                | "Oct"
                | "Nov"
                | "Dec"
        );
        let is_day = !day.is_empty() && day.len() <= 2 && day.bytes().all(|b| b.is_ascii_digit());
        let is_hms = hms.len() >= 8
            && hms.as_bytes().get(2) == Some(&b':')
            && hms.as_bytes().get(5) == Some(&b':');
        if is_month && is_day && is_hms {
            if let Some(pos) = trimmed.find(hms) {
                return trimmed[pos + hms.len()..].trim_start();
            }
        }
    }
    trimmed
}

fn is_uuid_token(tok: &str) -> bool {
    let b = tok.as_bytes();
    if b.len() != 36 {
        return false;
    }
    b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(idx, &ch)| matches!(idx, 8 | 13 | 18 | 23) || ch.is_ascii_hexdigit())
}

fn is_hex_literal(tok: &str) -> bool {
    let hex = tok
        .strip_prefix("0x")
        .or_else(|| tok.strip_prefix("0X"))
        .unwrap_or("");
    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_ipv4_token(tok: &str) -> bool {
    let mut count = 0usize;
    for part in tok.split('.') {
        if part.is_empty() || part.len() > 3 || part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn is_numeric_token(tok: &str) -> bool {
    if tok.is_empty() {
        return false;
    }
    let mut dots = 0usize;
    let mut digits = 0usize;
    for b in tok.bytes() {
        if b.is_ascii_digit() {
            digits += 1;
        } else if b == b'.' {
            dots += 1;
        } else {
            return false;
        }
    }
    digits > 0 && dots <= 1
}

/// Split tokens like `12ms`, `3.5s`, `85C`, `512KB` into a numeric prefix and short ASCII unit suffix.
fn split_numeric_with_unit(tok: &str) -> Option<&str> {
    let bytes = tok.as_bytes();
    let mut i = 0usize;
    let mut dots = 0usize;
    let mut digits = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            digits += 1;
            i += 1;
        } else if bytes[i] == b'.' && dots == 0 {
            dots += 1;
            i += 1;
        } else {
            break;
        }
    }
    if digits == 0 || i == bytes.len() {
        return None;
    }
    let unit = &tok[i..];
    if unit.len() <= 4 && unit.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(unit)
    } else {
        None
    }
}

/// UTF-8 char-boundary safe truncation to at most `max_bytes` bytes (never panics).
pub(crate) fn truncate_utf8_safe(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        if idx + ch.len_utf8() > max_bytes {
            break;
        }
        end = idx + ch.len_utf8();
    }
    s[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_os::MockClock;
    use hwbox_proto::fault::{FaultEvent, Severity, Subsystem};
    use hwbox_proto::ingest::{FRAME_SIZE, PROVIDER_NATIVE, PROVIDER_STATE_OK};
    use hwbox_proto::report::{
        CollectorStatus, HostSummary, RebootCategory, VerdictPriority, REPORT_SCHEMA_VERSION,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    static TRIAGE_TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TRIAGE_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-triage-test-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn fold_repeated_log_lines_collapses_consecutive_and_interleaved_spam_preserving_errors() {
        let mut log = String::new();
        // 25 consecutive spam lines with varying timestamps, PIDs, UUIDs, hex, and IPs
        for i in 0..25 {
            log.push_str(&format!(
                "1700000{:03}.123 node-sim-01 cron[{}]: session 11111111-2222-3333-4444-5555555555{:02x} from 192.0.2.{} ptr=0x{:04x}\n",
                i,
                1000 + i,
                i,
                (i % 250) + 1,
                0x1000 + i
            ));
        }
        // Interleaved periodic spam A/B x6 each
        for i in 0..6 {
            log.push_str(&format!(
                "2026-12-03T08:00:{i:02}Z node-sim-01 healthd[{i}]: poll ok latency={i}ms\n"
            ));
            log.push_str(&format!(
                "Dec  3 08:00:{i:02} node-sim-01 metricd[{i}]: flushed batch={i}\n"
            ));
        }
        // Trailing unique real errors & UTF-8 text (must survive intact!)
        log.push_str("1700000900.000 node-sim-01 kernel: mce: [Hardware Error]: Machine check events logged\n");
        log.push_str("1700000901.000 node-sim-01 workload[999]: 压力测试触发峰值负载\n");

        let folded = fold_repeated_log_lines(&log, 15);
        assert!(
            folded.len() <= 6,
            "spam should collapse tightly; got {} entries: {folded:?}",
            folded.len()
        );
        assert!(folded.iter().any(|l| l.starts_with("[x25 repeated:")));
        assert!(folded
            .iter()
            .any(|l| l.starts_with("[x6 repeated:") && l.contains("healthd")));
        assert!(folded
            .iter()
            .any(|l| l.starts_with("[x6 repeated:") && l.contains("metricd")));
        assert!(folded
            .iter()
            .any(|l| l.contains("Machine check events logged")));
        assert!(folded.iter().any(|l| l.contains("压力测试触发峰值负载")));

        // Verify UTF-8 safe truncation on multi-byte string never panics
        let multibyte = "测试数据".repeat(40);
        let trunc = truncate_utf8_safe(&multibyte, 17);
        assert!(trunc.len() <= 17);
    }

    #[test]
    fn triage_cli_optional_value_parsing_does_not_eat_subsequent_flags() {
        let p = parse_triage_args(&[
            "--frames".to_string(),
            "--bundle".to_string(),
            "--json".to_string(),
        ])
        .expect("parse ok")
        .expect("some args");
        assert_eq!(p.frames, Some(DEFAULT_DUMP_FRAMES));
        assert_eq!(p.bundle, Some(None));
        assert!(p.json_output);

        let p2 = parse_triage_args(&[
            "--frames".to_string(),
            "25".to_string(),
            "--bundle".to_string(),
            "out.tar.gz".to_string(),
        ])
        .expect("parse ok")
        .expect("some args");
        assert_eq!(p2.frames, Some(25));
        assert_eq!(p2.bundle, Some(Some(PathBuf::from("out.tar.gz"))));

        // Conflicting --refresh + --incident rejected
        assert!(parse_triage_args(&[
            "--refresh".to_string(),
            "--incident".to_string(),
            "inc-1".to_string(),
        ])
        .is_err());
    }

    #[test]
    fn triage_renders_all_6_blocks_oob_bmc_hint_frame_table_and_zero_write_when_collected() {
        let base = temp_dir("render-6-blocks");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        fs::create_dir_all(sysroot.join("proc/sys/kernel/random")).expect("mkdir");
        fs::write(
            sysroot.join("proc/sys/kernel/random/boot_id"),
            "aaaa1111-2222-3333-4444-555555555555\n",
        )
        .expect("boot_id");
        fs::write(sysroot.join("proc/sys/kernel/hostname"), "node-sim-amd\n").expect("host");

        let store = IncidentStore::new(state_dir.clone(), 50);
        let inc_id = store.allocate_incident_id(1_796_284_800, "aaaa1111");
        let report = IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id: inc_id.clone(),
            kind: IncidentKind::BootCollect,
            created_at_s: 1_796_284_800,
            boot_id: "aaaa1111-2222-3333-4444-555555555555".to_string(),
            prev_boot_id: Some("99990000-2222-3333-4444-555555555555".to_string()),
            host: HostSummary {
                hostname: "node-sim-amd".to_string(),
                kernel: "6.8.0-sim".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            verdict: Verdict {
                priority: VerdictPriority::P2,
                category: RebootCategory::SyncFlood,
                confidence: Confidence::High,
                summary: "AMD FCH S5_RESET_STATUS reported sync_flood".to_string(),
                primary_evidence_ids: vec!["cs-1".to_string()],
                secondary_evidence_ids: Vec::new(),
                conflicts: Vec::new(),
                recovered_via: Some("remote_bmc_reset".to_string()),
            },
            bmc_clock: BmcClockInfo {
                bmc_present: true,
                bmc_clock_valid: false,
                delta_s: None,
                host_sample_s: Some(1_796_284_800),
                bmc_sample_s: Some(1_796_284_800),
                dual_clock_detected: true,
            },
            silent_reset_summary: None,
            blackbox_tail_summary: Some(BlackboxTailSummary {
                boot_id_hash: boot_id_hash("99990000-2222-3333-4444-555555555555"),
                matched_frames: 5,
                window_sec: 10,
                window_frames: 3,
                pkg_power_w: Some(315.0),
                cpu_temp_c: Some(88.5),
                min_vcore_mv: Some(1120),
                throttle_flags: 0,
                throttle_reported: true,
                missing_metrics: vec!["psu_input_w".to_string()],
                ..BlackboxTailSummary::default()
            }),
            same_boot_force: false,
            boot_continuity: Some(BootContinuity {
                prev_boot_start_s: Some(1_796_200_000),
                prev_boot_start_utc: Some("2026-12-02T00:26:40Z".to_string()),
                prev_boot_end_s: Some(1_796_254_800),
                prev_boot_end_utc: Some("2026-12-02T15:40:00Z".to_string()),
                prev_boot_end_source: Some("blackbox_tail".to_string()),
                prev_boot_uptime_s: Some(54_800),
                curr_boot_start_s: Some(1_796_284_800),
                curr_boot_start_utc: Some("2026-12-03T00:00:00Z".to_string()),
                downtime_s: Some(30_000),
                consecutive_unclean_boots: 2,
                recent_boots_examined: 3,
            }),
            raw_snapshots: Vec::new(),
            baseline_snapshot: None,
            correlations: Vec::new(),
            timeline: Vec::new(),
            events: vec![FaultEvent::new(
                "cs-1",
                Subsystem::ChipsetReset,
                Severity::Fatal,
                "CHIPSET_AMD_SYNC_FLOOD",
                "AMD FCH sync_flood bit 27 set",
            )],
            collectors_status: vec![
                CollectorStatus {
                    name: "chipset_reset".to_string(),
                    status: CollectorState::Ok,
                    detail: Some(
                        "platform=amd_fch source=boot0_kmsg status_reg=0x08000000".to_string(),
                    ),
                },
                CollectorStatus {
                    name: "ipmi".to_string(),
                    status: CollectorState::Unavailable,
                    detail: Some("/dev/ipmi0 not found".to_string()),
                },
            ],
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

        // Build raw blackbox_prev_tail.ring + curr_boot_kernel_head.log (ipmi_si error) + prev_boot_journal_tail.log
        let mut frame = IngestFrameV1::new_telemetry(
            42,
            "99990000-2222-3333-4444-555555555555",
            10_000_000_000,
            1_796_254_800_000_000_000,
        );
        frame.provider_kind = PROVIDER_NATIVE;
        frame.provider_state = PROVIDER_STATE_OK;
        frame.set_pkg_power_mw(Some(315_000));
        let ring_bytes = frame.encode().to_vec();
        assert_eq!(ring_bytes.len(), FRAME_SIZE);

        let curr_kmsg =
            b"[    1.234567] ipmi_si dmi-ipmi-si.0: Could not setup I/O space\n".to_vec();
        let prev_journal = b"1796254790.000 node-sim-amd cron[10]: ping\n1796254791.000 node-sim-amd cron[11]: ping\n1796254799.000 node-sim-amd kernel: fatal hardware event\n".to_vec();

        store
            .save_incident(
                &report,
                &[
                    ("blackbox_prev_tail.ring".to_string(), ring_bytes),
                    ("curr_boot_kernel_head.log".to_string(), curr_kmsg),
                    ("prev_boot_journal_tail.log".to_string(), prev_journal),
                ],
            )
            .expect("save incident");
        store
            .write_last_boot_id("aaaa1111-2222-3333-4444-555555555555")
            .expect("write boot id");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_284_900, 100));

        // Zero-arg resolve when already collected MUST NOT create a new incident!
        let (loaded, inc_dir) =
            resolve_triage_incident(&cfg, &sysfs, clock, false, None).expect("resolve");
        assert_eq!(loaded.incident_id, inc_id);
        assert_eq!(store.list_incidents().unwrap().len(), 1);

        let doc = run_doctor(&cfg, &sysfs);
        let text = render_triage_report(&TriageContext {
            report: &loaded,
            inc_dir: Some(&inc_dir),
            state_dir: &state_dir,
            doctor_report: &doc,
            show_frames: Some(5),
        });

        for expected in [
            "[1/6] VERDICT & CONFLICTS",
            "Recovered:   remote_bmc_reset",
            "[2/6] BOOT CONTINUITY",
            "8h 20m",
            "[3/6] HARDWARE RESET & BMC",
            "SYNC_FLOOD",
            "DUAL-CLOCK DETECTED",
            "ipmi_si init failure",
            "[4/6] PRE-DEATH BLACKBOX",
            "315.00 W",
            "Tail Frames:",
            "Seq | Wall(UTC)",
            "[5/6] PREV BOOT LAST WORDS",
            "[x2 repeated:",
            "fatal hardware event",
            "[6/6] DOCTOR WARNINGS",
        ] {
            assert!(
                text.contains(expected),
                "triage output missing '{expected}':\n{text}"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn triage_fresh_boot_auto_collect_resolves_incident_dir_and_loads_raw_snapshots() {
        let base = temp_dir("fresh-auto-collect");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        fs::create_dir_all(sysroot.join("proc/sys/kernel/random")).expect("mkdir proc");
        fs::create_dir_all(sysroot.join("var/log")).expect("mkdir var/log");
        fs::create_dir_all(sysroot.join("hwbox_fixture")).expect("mkdir fixture");

        fs::write(
            sysroot.join("proc/sys/kernel/random/boot_id"),
            "ffff1111-2222-3333-4444-555555555555\n",
        )
        .expect("write boot_id");
        fs::write(sysroot.join("proc/sys/kernel/hostname"), "node-sim-amd\n").expect("write host");

        let mut spam = String::new();
        for i in 0..12 {
            spam.push_str(&format!(
                "17003810{:02}.000 node-sim-amd dhclient[812]: DHCPREQUEST for 192.0.2.10 on eth0\n",
                i
            ));
        }
        spam.push_str("1700381999.000 node-sim-amd kernel: final distinct pre-reset line\n");
        fs::write(sysroot.join("var/log/journal_prev.log"), spam).expect("write journal_prev");
        fs::write(
            sysroot.join("hwbox_fixture/kmsg_boot0.log"),
            "[    1.100000] ipmi_si dmi-ipmi-si.0: Could not setup I/O space\n",
        )
        .expect("write kmsg_boot0");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_285_000, 100));

        // Fresh empty state_dir -> auto-collects and MUST return <state_dir>/incidents/<incident_id>
        let (report, inc_dir) =
            resolve_triage_incident(&cfg, &sysfs, clock, false, None).expect("auto-collect");
        assert_eq!(
            inc_dir,
            state_dir.join("incidents").join(&report.incident_id),
            "inc_dir must be the exact incident directory, not its parent"
        );
        assert!(inc_dir.join("raw/prev_boot_journal_tail.log").is_file());
        assert!(inc_dir.join("raw/curr_boot_kernel_head.log").is_file());

        let doc = run_doctor(&cfg, &sysfs);
        let text = render_triage_report(&TriageContext {
            report: &report,
            inc_dir: Some(&inc_dir),
            state_dir: &state_dir,
            doctor_report: &doc,
            show_frames: None,
        });
        assert!(
            text.contains("[x12 repeated:") && text.contains("final distinct pre-reset line"),
            "fresh-boot triage must fold raw/prev_boot_journal_tail.log:\n{text}"
        );
        assert!(
            text.contains("ipmi_si init failure"),
            "fresh-boot triage must read raw/curr_boot_kernel_head.log for OOB BMC hint:\n{text}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn triage_renders_v040_attribution_oc_posture_health_history_faults_and_json_fields() {
        use hwbox_proto::report::{
            AttributionClass, AttributionEvidence, AttributionScores, HealthState, LoadWaveform,
            McaDomain, OcPostureStatus, SoftwareFaultKind,
        };

        let base = temp_dir("v040-triage");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        fs::create_dir_all(&sysroot).expect("mkdir sysroot");
        fs::create_dir_all(&state_dir).expect("mkdir state");

        let report = IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id: "20261205T120000Z-0000-77778888".to_string(),
            kind: IncidentKind::BootCollect,
            created_at_s: 1_796_472_000,
            boot_id: "77778888".to_string(),
            prev_boot_id: Some("66665555".to_string()),
            host: HostSummary {
                hostname: "node-sim-amd".to_string(),
                kernel: "6.8.0-sim".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            verdict: Verdict {
                priority: VerdictPriority::P2,
                category: RebootCategory::HwMceFatal,
                confidence: Confidence::High,
                summary: "Uncorrected core MCA during steady high load".to_string(),
                primary_evidence_ids: vec!["mca-1".to_string()],
                secondary_evidence_ids: Vec::new(),
                conflicts: Vec::new(),
                recovered_via: None,
            },
            bmc_clock: BmcClockInfo::default(),
            silent_reset_summary: None,
            blackbox_tail_summary: Some(BlackboxTailSummary {
                boot_id_hash: boot_id_hash("66665555"),
                matched_frames: 8,
                window_sec: 10,
                window_frames: 5,
                pkg_power_w: Some(425.0),
                delta_pkg_power_w: Some(12.5),
                delta_cpu_busy_pct: Some(1.0),
                slope_window_s: Some(8),
                load_waveform: Some(LoadWaveform::SteadyHighLoad),
                throttle_flags: 0,
                throttle_reported: true,
                ..BlackboxTailSummary::default()
            }),
            same_boot_force: false,
            boot_continuity: None,
            raw_snapshots: Vec::new(),
            baseline_snapshot: None,
            correlations: Vec::new(),
            timeline: Vec::new(),
            events: Vec::new(),
            collectors_status: Vec::new(),
            attribution: Some(AttributionAssessment {
                primary: AttributionClass::HardwareOcSuspected,
                confidence: Confidence::High,
                scores: AttributionScores {
                    software_kernel: 0,
                    hardware_oc_suspected: 95,
                    hardware_stock_defect: 0,
                    external_ops: 0,
                },
                evidence: vec![
                    AttributionEvidence {
                        target: "hardware_oc_suspected".to_string(),
                        delta: 35,
                        code: "oc_posture_active".to_string(),
                        reason: "CO active".to_string(),
                    },
                    AttributionEvidence {
                        target: "hardware_oc_suspected".to_string(),
                        delta: 25,
                        code: "oc_load_waveform".to_string(),
                        reason: "Steady high load".to_string(),
                    },
                    AttributionEvidence {
                        target: "hardware_oc_suspected".to_string(),
                        delta: 25,
                        code: "oc_domain_signature".to_string(),
                        reason: "Core/cache MCA".to_string(),
                    },
                    AttributionEvidence {
                        target: "hardware_stock_defect".to_string(),
                        delta: -25,
                        code: "stock_contradicted_by_oc_core".to_string(),
                        reason: "Clean peripherals under OC".to_string(),
                    },
                    AttributionEvidence {
                        target: "hardware_oc_suspected".to_string(),
                        delta: 15,
                        code: "oc_clean_peripherals".to_string(),
                        reason: "Peripherals clean".to_string(),
                    },
                    AttributionEvidence {
                        target: "hardware_oc_suspected".to_string(),
                        delta: 5,
                        code: "sixth_evidence_omitted".to_string(),
                        reason: "Trimmed from top 5".to_string(),
                    },
                ],
                summary: "Core/cache MCA under OC posture with clean peripherals".to_string(),
            }),
            software_faults: vec![SoftwareFaultRecord {
                kind: SoftwareFaultKind::SoftLockup,
                culprit_module: Some("net_drv".to_string()),
                rip_symbol: Some("net_poll+0x10/0x40".to_string()),
                cpu_id: Some(7),
                task_comm: Some("kworker/7:1".to_string()),
                source: "prev_boot_journal".to_string(),
                raw_excerpt: "BUG: soft lockup - CPU#7 stuck".to_string(),
                suspected_hw_corruption: false,
                hw_corruption_reason: None,
                cr2_hex: None,
                rsp_hex: None,
            }],
            mca_faults: vec![McaFaultRecord {
                vendor: "amd".to_string(),
                bank: Some(1),
                status_hex: Some("0xbe00000000800400".to_string()),
                mcacod: Some(0x0400),
                mscod: Some(0x0080),
                uncorrected: true,
                cpu_id: Some(12),
                socket_id: Some(0),
                apic_id: Some(24),
                dimm_slot: None,
                pcie_bdf: None,
                domain: McaDomain::CoreCacheInterconnect,
                source: "mcelog".to_string(),
                raw_excerpt: "mce: [Hardware Error]: CPU 12: Machine Check".to_string(),
            }],
            oc_posture: Some(OcPosture {
                status: OcPostureStatus::Overclocked,
                signals: vec![
                    "provider_oc_active=true".to_string(),
                    "pkg_w_above_tdp".to_string(),
                ],
                spec_tdp_w: Some(350.0),
                pl1_w: None,
                pl2_w: None,
                peak_observed_pkg_w: Some(425.0),
                mem_rated_mts: None,
                mem_configured_mts: None,
                base_freq_mhz: None,
                peak_observed_freq_mhz: None,
                provider_meta: None,
                power_baseline_observed: Some(true),
            }),
            hardware_health: Some(HardwareHealthSummary {
                ecc: HealthState::Clean,
                nvme: HealthState::Clean,
                pcie_aer: HealthState::Clean,
                psu: HealthState::Redundant,
                thermal_margin_c: Some(18.5),
                summary_line:
                    "ECC=clean | NVMe=clean | PCIe=clean | PSU=redundant | ThermalMargin=+18.5C"
                        .to_string(),
            }),
            history_pattern: Some(HistoryPattern {
                examined_incidents: 4,
                same_category_count: 3,
                high_load_crash_count: 3,
                low_load_crash_count: 0,
                pinned_hardware_target: None,
                random_core_or_mixed_oc_pattern: true,
                recurring_software_module: None,
                summary: "4 prior boots: 3 high-load core MCA across mixed CPUs".to_string(),
            }),
            kernel_cmdline_flags: None,
            stale_kdump_ignored: Vec::new(),
            userspace_crashes: None,
            host_resources: None,
            collectors: std::collections::BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        };

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let doc = run_doctor(&cfg, &sysfs);
        let ctx = TriageContext {
            report: &report,
            inc_dir: None,
            state_dir: &state_dir,
            doctor_report: &doc,
            show_frames: None,
        };

        let view = build_triage_report(&ctx);
        let json_val = serde_json::to_value(&view).expect("serialize triage json");
        assert_eq!(json_val["attribution"]["primary"], "hardware_oc_suspected");
        assert_eq!(json_val["oc_posture"]["status"], "overclocked");
        assert_eq!(json_val["hardware_health"]["ecc"], "clean");
        assert_eq!(json_val["history_pattern"]["examined_incidents"], 4);
        assert_eq!(json_val["mca_faults"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            json_val["software_faults"].as_array().map(Vec::len),
            Some(1)
        );

        let text = render_triage_report(&ctx);
        for expected in [
            "Attribution: hardware_oc_suspected (confidence=high, scores: sw=0 oc=95 stock=0 ops=0)",
            "Attr Reason: Core/cache MCA under OC posture with clean peripherals",
            "[+35] oc_posture_active",
            "[-25] stock_contradicted_by_oc_core",
            "History Pattern: 4 prior boots: 3 high-load core MCA across mixed CPUs",
            "OC Posture:      overclocked (signals=provider_oc_active=true, pkg_w_above_tdp)",
            "Hardware Health: ECC=clean | NVMe=clean | PCIe=clean | PSU=redundant | ThermalMargin=+18.5C",
            "MCA Faults:      1 record(s)",
            "[core_cache_interconnect|UE] amd bank=1 status=0xbe00000000800400 cpu=12 (mcelog)",
            "Software Faults: 1 record(s)",
            "[soft_lockup] module=net_drv rip=net_poll+0x10/0x40 cpu=7 task=kworker/7:1 (prev_boot_journal)",
            "8s dPkg Power:   +12.50 W",
            "8s dCPU Busy:    +1.00 %",
            "Load Waveform:   steady_high_load",
        ] {
            assert!(text.contains(expected), "missing '{expected}' in:\n{text}");
        }
        assert!(!text.contains("sixth_evidence_omitted"));

        // History Pattern must NOT appear when examined_incidents == 0
        let mut zero_hist = report;
        zero_hist.history_pattern = Some(HistoryPattern {
            examined_incidents: 0,
            summary: "no prior incidents".to_string(),
            ..HistoryPattern::default()
        });
        let text_zero = render_triage_report(&TriageContext {
            report: &zero_hist,
            inc_dir: None,
            state_dir: &state_dir,
            doctor_report: &doc,
            show_frames: None,
        });
        assert!(
            !text_zero.contains("History Pattern:"),
            "examined_incidents == 0 must suppress History Pattern line:\n{text_zero}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn triage_renders_v041_stale_kdump_cmdline_core_kernel_and_sdc_and_json_fields() {
        use hwbox_proto::report::SoftwareFaultKind;

        let base = temp_dir("v041-triage");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        fs::create_dir_all(&sysroot).expect("mkdir sysroot");
        fs::create_dir_all(&state_dir).expect("mkdir state");

        let report = IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id: "20261206T080000Z-0000-cc33dd44".to_string(),
            kind: IncidentKind::BootCollect,
            created_at_s: 1_796_544_000,
            boot_id: "cc33dd44".to_string(),
            prev_boot_id: Some("aa11bb22".to_string()),
            host: HostSummary {
                hostname: "node-sim-el7".to_string(),
                kernel: "3.10.0-sim.el7.x86_64".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            verdict: Verdict {
                priority: VerdictPriority::P3,
                category: RebootCategory::KernelSoftwareFault,
                confidence: Confidence::Medium,
                summary: "Core kernel Oops with suspected SDC".to_string(),
                primary_evidence_ids: vec!["sw-1".to_string()],
                secondary_evidence_ids: Vec::new(),
                conflicts: vec![
                    "stale kdump entry ignored (predates prev boot start): 192.0.2.10-2026-11-30"
                        .to_string(),
                ],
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
            software_faults: vec![
                SoftwareFaultRecord {
                    kind: SoftwareFaultKind::KernelOopsBug,
                    culprit_module: None,
                    rip_symbol: Some("__tlb_remove_page+0xa/0xa0".to_string()),
                    cpu_id: Some(11),
                    task_comm: Some("worker".to_string()),
                    source: "kdump".to_string(),
                    raw_excerpt: "BUG: unable to handle kernel paging request at 000000005166fd48"
                        .to_string(),
                    suspected_hw_corruption: true,
                    hw_corruption_reason: Some("upper_32bit_zeroed_stack_ptr".to_string()),
                    cr2_hex: Some("0x000000005166fd48".to_string()),
                    rsp_hex: Some("0xffff88515166fd38".to_string()),
                },
                SoftwareFaultRecord {
                    kind: SoftwareFaultKind::KernelOopsBug,
                    culprit_module: None,
                    rip_symbol: None,
                    cpu_id: None,
                    task_comm: None,
                    source: "pstore".to_string(),
                    raw_excerpt: "Oops without reason".to_string(),
                    suspected_hw_corruption: true,
                    hw_corruption_reason: None,
                    cr2_hex: None,
                    rsp_hex: None,
                },
                SoftwareFaultRecord {
                    kind: SoftwareFaultKind::SoftLockup,
                    culprit_module: Some("net_accel_drv".to_string()),
                    rip_symbol: Some("nic_sim_poll+0x12/0x30".to_string()),
                    cpu_id: Some(3),
                    task_comm: Some("ksoftirqd/3".to_string()),
                    source: "prev_boot_journal".to_string(),
                    raw_excerpt: "BUG: soft lockup".to_string(),
                    suspected_hw_corruption: false,
                    hw_corruption_reason: None,
                    cr2_hex: None,
                    rsp_hex: None,
                },
            ],
            mca_faults: Vec::new(),
            oc_posture: None,
            hardware_health: None,
            history_pattern: None,
            kernel_cmdline_flags: Some(KernelCmdlineFlags {
                idle_poll: true,
                mce_ignore_ce: true,
                nmi_watchdog_disabled: false,
                nosoftlockup: true,
                noht: true,
                flags: vec![
                    "idle=poll".to_string(),
                    "mce=ignore_ce".to_string(),
                    "nosoftlockup".to_string(),
                    "noht".to_string(),
                ],
            }),
            stale_kdump_ignored: vec![
                "192.0.2.10-2026-11-30".to_string(),
                "192.0.2.10-2026-12-01".to_string(),
            ],
            userspace_crashes: None,
            host_resources: None,
            collectors: std::collections::BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        };

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let doc = run_doctor(&cfg, &sysfs);
        let ctx = TriageContext {
            report: &report,
            inc_dir: None,
            state_dir: &state_dir,
            doctor_report: &doc,
            show_frames: None,
        };

        let view = build_triage_report(&ctx);
        let json_val = serde_json::to_value(&view).expect("serialize v041 triage json");
        assert_eq!(json_val["kernel_cmdline_flags"]["idle_poll"], true);
        assert_eq!(json_val["kernel_cmdline_flags"]["mce_ignore_ce"], true);
        assert_eq!(json_val["kernel_cmdline_flags"]["nosoftlockup"], true);
        assert_eq!(json_val["kernel_cmdline_flags"]["noht"], true);
        assert_eq!(
            json_val["stale_kdump_ignored"],
            serde_json::json!(["192.0.2.10-2026-11-30", "192.0.2.10-2026-12-01"])
        );

        let text = render_triage_report(&ctx);
        for expected in [
            "Stale Kdump:     ignored 2 stale /var/crash entry(ies): 192.0.2.10-2026-11-30, 192.0.2.10-2026-12-01",
            "[CONFLICT] stale kdump entry ignored",
            "Kernel Cmdline:  idle=poll mce=ignore_ce nosoftlockup noht",
            "Software Faults: 3 record(s)",
            "[kernel_oops_bug] module=core_kernel rip=__tlb_remove_page+0xa/0xa0 cpu=11 task=worker (kdump) [SUSPECTED_HW_SDC: upper_32bit_zeroed_stack_ptr]",
            "[kernel_oops_bug] module=core_kernel (pstore) [SUSPECTED_HW_SDC: pointer_corruption]",
            "[soft_lockup] module=net_accel_drv rip=nic_sim_poll+0x12/0x30 cpu=3 task=ksoftirqd/3 (prev_boot_journal)",
        ] {
            assert!(text.contains(expected), "missing '{expected}' in:\n{text}");
        }

        // When kernel_cmdline_flags is None and stale_kdump_ignored is empty, both JSON keys
        // and text lines must be omitted cleanly for backward compatibility.
        let mut plain = report;
        plain.kernel_cmdline_flags = None;
        plain.stale_kdump_ignored.clear();
        let ctx_plain = TriageContext {
            report: &plain,
            inc_dir: None,
            state_dir: &state_dir,
            doctor_report: &doc,
            show_frames: None,
        };
        let plain_json =
            serde_json::to_value(build_triage_report(&ctx_plain)).expect("serialize plain");
        assert!(plain_json.get("kernel_cmdline_flags").is_none());
        assert!(plain_json.get("stale_kdump_ignored").is_none());
        let plain_text = render_triage_report(&ctx_plain);
        assert!(!plain_text.contains("Stale Kdump:"));
        assert!(!plain_text.contains("Kernel Cmdline:"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn triage_renders_v050_userspace_crashes_in_block3_and_json() {
        let base = temp_dir("v050-userspace-crashes");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        fs::create_dir_all(&sysroot).expect("mkdir sysroot");
        fs::create_dir_all(&state_dir).expect("mkdir state");

        let mut report = IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id: "20261206T091500Z-0000-11223344".to_string(),
            kind: IncidentKind::BootCollect,
            created_at_s: 1_796_548_500,
            boot_id: "11223344".to_string(),
            prev_boot_id: Some("00998877".to_string()),
            host: HostSummary {
                hostname: "node-sim-amd".to_string(),
                kernel: "6.8.0-sim".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            verdict: Verdict {
                priority: VerdictPriority::P4,
                category: RebootCategory::SilentHardReset,
                confidence: Confidence::Low,
                summary: "Silent reset with userspace SDC crash storm".to_string(),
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
            userspace_crashes: Some(UserspaceCrashSummary {
                total_crashes: 5,
                sigsegv_count: 3,
                sigill_count: 1,
                sigbus_count: 1,
                pointer_anomaly_count: 2,
                distinct_binaries: vec!["calc_a".to_string(), "calc_b".to_string()],
                suspected_hw_storm: true,
                storm_reason: Some("multi_binary_sigill_storm".to_string()),
                samples: vec!["calc_a[100]: trap invalid opcode".to_string()],
            }),
            host_resources: None,
            collectors: std::collections::BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        };

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let doc = run_doctor(&cfg, &sysfs);

        let ctx = TriageContext {
            report: &report,
            inc_dir: None,
            state_dir: &state_dir,
            doctor_report: &doc,
            show_frames: None,
        };
        let view = build_triage_report(&ctx);
        let json_val = serde_json::to_value(&view).expect("serialize triage");
        assert_eq!(json_val["userspace_crashes"]["total_crashes"], 5);
        assert_eq!(json_val["userspace_crashes"]["suspected_hw_storm"], true);
        assert_eq!(
            json_val["userspace_crashes"]["storm_reason"],
            "multi_binary_sigill_storm"
        );

        let text = render_triage_report(&ctx);
        let block3_pos = text
            .find("=== [3/6] HARDWARE RESET & BMC ===")
            .expect("block3");
        let block4_pos = text.find("=== [4/6] PRE-DEATH BLACKBOX").expect("block4");
        let block3 = &text[block3_pos..block4_pos];
        assert!(
            block3.contains(
                "Userspace Crashes: total=5 (segfault=3, sigill=1, sigbus=1, ptr_anomaly=2, bins=[calc_a, calc_b]) [SUSPECTED_HW_SDC: multi_binary_sigill_storm]"
            ),
            "expected userspace crashes line in block 3:\n{block3}"
        );

        // Non-storm case omits [SUSPECTED_HW_SDC: ...]
        report.userspace_crashes = Some(UserspaceCrashSummary {
            total_crashes: 1,
            sigsegv_count: 1,
            sigill_count: 0,
            sigbus_count: 0,
            pointer_anomaly_count: 0,
            distinct_binaries: vec!["single_app".to_string()],
            suspected_hw_storm: false,
            storm_reason: None,
            samples: Vec::new(),
        });
        let text_non_storm = render_triage_report(&TriageContext {
            report: &report,
            inc_dir: None,
            state_dir: &state_dir,
            doctor_report: &doc,
            show_frames: None,
        });
        assert!(text_non_storm.contains(
            "Userspace Crashes: total=1 (segfault=1, sigill=0, sigbus=0, ptr_anomaly=0, bins=[single_app])"
        ));
        assert!(!text_non_storm.contains("[SUSPECTED_HW_SDC:"));

        // None case omits both JSON field and text line
        report.userspace_crashes = None;
        let ctx_none = TriageContext {
            report: &report,
            inc_dir: None,
            state_dir: &state_dir,
            doctor_report: &doc,
            show_frames: None,
        };
        let j_none = serde_json::to_value(build_triage_report(&ctx_none)).expect("json none");
        assert!(j_none.get("userspace_crashes").is_none());
        assert!(!render_triage_report(&ctx_none).contains("Userspace Crashes:"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn triage_helpers_reject_oversized_and_symlink_raw_artifacts() {
        let base = temp_dir("triage-symlink-guard");
        let inc_dir = base.join("inc-1");
        let raw_dir = inc_dir.join("raw");
        fs::create_dir_all(&raw_dir).expect("mkdir raw");

        // Oversized prev_boot_journal_tail.log (> 64 KiB) is safely skipped
        let big_log = vec![b'X'; MAX_TRIAGE_LOG_BYTES + 1024];
        fs::write(raw_dir.join("prev_boot_journal_tail.log"), &big_log).expect("write big log");
        assert!(load_prev_boot_last_words(Some(&inc_dir), 15).is_empty());

        #[cfg(unix)]
        {
            let secret = base.join("remote-udp.psk");
            fs::write(&secret, b"CANARY_PSK_TRIAGE_DO_NOT_READ\n").expect("write psk");

            // Symlinked prev_boot_journal_tail.log -> secret MUST NOT be read
            fs::remove_file(raw_dir.join("prev_boot_journal_tail.log")).unwrap();
            std::os::unix::fs::symlink(&secret, raw_dir.join("prev_boot_journal_tail.log"))
                .unwrap();
            let words = load_prev_boot_last_words(Some(&inc_dir), 15);
            assert!(
                words.is_empty(),
                "symlinked prev_boot_journal_tail.log must be ignored: {words:?}"
            );

            // Symlinked curr_boot_kernel_head.log -> secret MUST NOT be read
            let ipmi_target = base.join("ipmi_fake.log");
            fs::write(
                &ipmi_target,
                b"[ 1.0] ipmi_si dmi-ipmi-si.0: Could not setup I/O space\n",
            )
            .unwrap();
            std::os::unix::fs::symlink(&ipmi_target, raw_dir.join("curr_boot_kernel_head.log"))
                .unwrap();
            assert!(detect_ipmi_si_failure_hint(Some(&inc_dir)).is_none());

            // Symlinked raw/ directory -> dir containing logs MUST NOT be read
            let target_raw = base.join("target_raw");
            fs::create_dir_all(&target_raw).unwrap();
            fs::write(
                target_raw.join("prev_boot_journal_tail.log"),
                b"CANARY_VIA_SYMLINK_RAW_DIR\n",
            )
            .unwrap();
            fs::remove_dir_all(&raw_dir).unwrap();
            std::os::unix::fs::symlink(&target_raw, &raw_dir).unwrap();
            assert!(load_prev_boot_last_words(Some(&inc_dir), 15).is_empty());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn triage_parses_history_and_timeout_flags() {
        let parsed = parse_triage_args(&[
            "--json".to_string(),
            "--include-pre-install".to_string(),
            "--since-boots".to_string(),
            "9".to_string(),
            "--since-days".to_string(),
            "60".to_string(),
            "--collector-timeout=6s".to_string(),
            "--total-timeout".to_string(),
            "30".to_string(),
        ])
        .expect("parse triage flags")
        .expect("not help");
        assert!(parsed.json_output);
        assert!(parsed.diagnostics.history_included);
        assert_eq!(parsed.diagnostics.since_boots, 9);
        assert_eq!(parsed.diagnostics.since_days, 60);
        assert_eq!(parsed.diagnostics.collector_timeout_ms, 6_000);
        assert_eq!(parsed.diagnostics.total_timeout_ms, 30_000);
    }
}
