//! `hwbox check` subcommand: one-command read-only health dashboard and strict automation gate.
//!
//! Strict contracts:
//! - Strictly read-only: NEVER creates or modifies `state_dir`, `incidents/`, `last_boot_id`,
//!   `kdump_ownership.json`, or `blackbox.ring`.
//! - Zero-subprocess by default (`--test-providers` defaults to `false`).
//! - Zero-PSK-read guarantee: always uses `run_doctor_no_secret_read_with_options` (inspects
//!   `remote_udp.psk_file` via `symlink_metadata` only; zero `open()`/`read()` calls).
//! - Single-line JSON on `stdout` under `--json` with 0 bytes on `stderr` on success.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

use hwbox_decode::classifier::compute_blackbox_tail_summary_with_idle_poll;
use hwbox_os::pstore_kdump::probe_kernel_cmdline;
use hwbox_os::sysfs::RealSysfs;
use hwbox_os::{read_regular_file_bounded, Clock, SysfsAccess, SystemClock};
use hwbox_proto::diagnostics::{
    DiagnosticsOptions, MAX_COLLECTOR_TIMEOUT_MS, MAX_TOTAL_TIMEOUT_MS, MIN_COLLECTOR_TIMEOUT_MS,
    MIN_TOTAL_TIMEOUT_MS,
};
use hwbox_proto::ingest::{
    provider_kind_name, provider_state_name, IngestFrameV1, FRAME_TYPE_TELEMETRY,
};
use hwbox_proto::report::{
    BundleIndexEntry, CheckReportV1, DoctorCheckSummary, IncidentReport,
    CHECK_REPORT_SCHEMA_VERSION,
};
use hwbox_proto::PRODUCT_VERSION;

use crate::commands::analyze::{
    decode_valid_frames_from_bytes, format_duration_human, render_blackbox_tail_summary,
    render_frame_table,
};
use crate::commands::collect::read_host_summary;
use crate::commands::doctor::{
    format_metrics_compact, format_oc_meta_compact, run_doctor_no_secret_read_with_options,
    DoctorReport,
};
use crate::config::HwboxConfig;
use crate::context_ingest::load_context_from_arg;
use crate::forensics::{
    parse_collectors_arg, parse_since_boots, parse_since_days, parse_since_utc, parse_timeout_ms,
    parse_until_utc, run_diagnostics_with_clock, validate_time_window_bounds,
};
use crate::store::{format_utc_iso8601, IncidentStore};

/// Default number of trailing blackbox frames shown in human dashboard mode.
pub const DEFAULT_CHECK_FRAMES: usize = 5;
/// Maximum permitted `--frames` / `-n` value for `hwbox check`.
pub const MAX_CHECK_FRAMES: usize = 20;

const MAX_CHECK_RING_BYTES: usize = 16 * 1024 * 1024;
const STRICT_RING_STALE_THRESHOLD_S: u64 = 30;

/// Execution options for `hwbox check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOptions {
    pub frames: usize,
    pub test_providers: bool,
    pub verbose: bool,
    pub strict: bool,
    pub json: bool,
    pub diagnostics: DiagnosticsOptions,
}

impl Default for CheckOptions {
    fn default() -> Self {
        Self {
            frames: DEFAULT_CHECK_FRAMES,
            test_providers: false,
            verbose: false,
            strict: false,
            json: false,
            diagnostics: DiagnosticsOptions::default(),
        }
    }
}

/// Complete read-only execution outcome returned by [`execute_check_with`].
#[derive(Debug, Clone)]
pub struct CheckExecution {
    pub report: CheckReportV1,
    pub doctor_report: DoctorReport,
    pub tail_frames: Vec<IngestFrameV1>,
    pub latest_incident_sdc: Option<String>,
    pub ring_note: Option<String>,
    pub exit_code: i32,
}

#[derive(Debug, Clone)]
struct ParsedCheckArgs {
    opts: CheckOptions,
    config_path: Option<PathBuf>,
    state_dir: Option<PathBuf>,
}

fn parse_frames_arg(raw: &str) -> Result<usize, String> {
    let n = raw.trim().parse::<usize>().map_err(|_| {
        format!("invalid --frames value '{raw}' (expected integer 0..={MAX_CHECK_FRAMES})")
    })?;
    if n > MAX_CHECK_FRAMES {
        return Err(format!(
            "--frames must be between 0 and {MAX_CHECK_FRAMES} (got {n})"
        ));
    }
    Ok(n)
}

fn parse_non_empty_path(flag: &str, raw: &str) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err(format!("{flag} requires a non-empty path"));
    }
    Ok(PathBuf::from(raw))
}

const CHECK_USAGE: &str = "Usage: hwbox check [-n|--frames <0..20>] [--test-providers] [-v|--verbose]\n\
                           \x20                  [--strict] [--json] [--history|--include-pre-install]\n\
                           \x20                  [--since-boots <1..50>] [--since-days <1..365>]\n\
                           \x20                  [--collector-timeout <sec|Ns|Nms>] [--total-timeout <sec|Ns|Nms>]\n\
                           \x20                  [--config PATH] [--state-dir DIR]\n";

#[cfg(test)]
fn parse_check_args(args: &[String]) -> Result<Option<ParsedCheckArgs>, String> {
    let mut stdout = io::stdout().lock();
    parse_check_args_with_stdout(args, &mut stdout)
}

fn parse_check_args_with_stdout<W: Write>(
    args: &[String],
    stdout: &mut W,
) -> Result<Option<ParsedCheckArgs>, String> {
    let mut opts = CheckOptions::default();
    let mut config_path: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut context_json_arg: Option<String> = None;
    let mut correlation_id_arg: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            if let Err(e) = write!(stdout, "{CHECK_USAGE}") {
                if e.kind() != ErrorKind::BrokenPipe {
                    return Err(format!("failed to write help output: {e}"));
                }
            }
            return Ok(None);
        }
        if arg == "--test-providers" {
            opts.test_providers = true;
        } else if arg == "-v" || arg == "--verbose" {
            opts.verbose = true;
        } else if arg == "--strict" {
            opts.strict = true;
        } else if arg == "--json" {
            opts.json = true;
        } else if arg == "--history" || arg == "--include-pre-install" {
            opts.diagnostics.history_included = true;
        } else if let Some(val) = arg.strip_prefix("--since-boots=") {
            opts.diagnostics.since_boots = parse_since_boots(val)?;
        } else if arg == "--since-boots" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--since-boots requires <1..50>".to_string())?;
            opts.diagnostics.since_boots = parse_since_boots(val)?;
        } else if let Some(val) = arg.strip_prefix("--since-days=") {
            opts.diagnostics.since_days = parse_since_days(val)?;
        } else if arg == "--since-days" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--since-days requires <1..365>".to_string())?;
            opts.diagnostics.since_days = parse_since_days(val)?;
        } else if let Some(val) = arg.strip_prefix("--since-utc=") {
            opts.diagnostics.since_utc_s = Some(parse_since_utc(val)?);
        } else if arg == "--since-utc" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--since-utc requires an RFC3339 UTC timestamp".to_string())?;
            opts.diagnostics.since_utc_s = Some(parse_since_utc(val)?);
        } else if let Some(val) = arg.strip_prefix("--until-utc=") {
            opts.diagnostics.until_utc_s = Some(parse_until_utc(val)?);
        } else if arg == "--until-utc" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--until-utc requires an RFC3339 UTC timestamp".to_string())?;
            opts.diagnostics.until_utc_s = Some(parse_until_utc(val)?);
        } else if let Some(val) = arg.strip_prefix("--collectors=") {
            opts.diagnostics.collector_filter = Some(parse_collectors_arg(val)?);
        } else if arg == "--collectors" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--collectors requires a comma-separated list".to_string())?;
            opts.diagnostics.collector_filter = Some(parse_collectors_arg(val)?);
        } else if let Some(val) = arg.strip_prefix("--context-json=") {
            context_json_arg = Some(val.to_string());
        } else if arg == "--context-json" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--context-json requires a file path or inline JSON".to_string())?;
            context_json_arg = Some(val.clone());
        } else if let Some(val) = arg.strip_prefix("--correlation-id=") {
            correlation_id_arg = Some(val.to_string());
        } else if arg == "--correlation-id" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--correlation-id requires an identifier".to_string())?;
            correlation_id_arg = Some(val.clone());
        } else if let Some(val) = arg.strip_prefix("--collector-timeout=") {
            opts.diagnostics.collector_timeout_ms = parse_timeout_ms(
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
            opts.diagnostics.collector_timeout_ms = parse_timeout_ms(
                val,
                MIN_COLLECTOR_TIMEOUT_MS,
                MAX_COLLECTOR_TIMEOUT_MS,
                "--collector-timeout",
            )?;
        } else if let Some(val) = arg.strip_prefix("--total-timeout=") {
            opts.diagnostics.total_timeout_ms = parse_timeout_ms(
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
            opts.diagnostics.total_timeout_ms = parse_timeout_ms(
                val,
                MIN_TOTAL_TIMEOUT_MS,
                MAX_TOTAL_TIMEOUT_MS,
                "--total-timeout",
            )?;
        } else if let Some(val) = arg
            .strip_prefix("--frames=")
            .or_else(|| arg.strip_prefix("-n="))
        {
            opts.frames = parse_frames_arg(val)?;
        } else if arg == "-n" || arg == "--frames" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| format!("{arg} requires <0..{MAX_CHECK_FRAMES}>"))?;
            opts.frames = parse_frames_arg(val)?;
        } else if let Some(val) = arg.strip_prefix("--config=") {
            config_path = Some(parse_non_empty_path("--config", val)?);
        } else if arg == "--config" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--config requires <PATH>".to_string())?;
            config_path = Some(parse_non_empty_path("--config", val)?);
        } else if let Some(val) = arg.strip_prefix("--state-dir=") {
            state_dir = Some(parse_non_empty_path("--state-dir", val)?);
        } else if arg == "--state-dir" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--state-dir requires <DIR>".to_string())?;
            state_dir = Some(parse_non_empty_path("--state-dir", val)?);
        } else {
            return Err(format!("unknown argument '{arg}' for check"));
        }
        i += 1;
    }

    validate_time_window_bounds(opts.diagnostics.since_utc_s, opts.diagnostics.until_utc_s)?;
    opts.diagnostics.context =
        load_context_from_arg(context_json_arg.as_deref(), correlation_id_arg.as_deref())?;

    Ok(Some(ParsedCheckArgs {
        opts,
        config_path,
        state_dir,
    }))
}

pub fn run(args: &[String]) -> i32 {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_with_io(args, &mut stdout, &mut stderr)
}

/// Public writer-injected entry point matching `wizard.rs` and `grab::run_with_io`.
pub fn run_with_io<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> i32 {
    let parsed = match parse_check_args_with_stdout(args, stdout) {
        Ok(Some(p)) => p,
        Ok(None) => return 0,
        Err(msg) => {
            let _ = writeln!(stderr, "error: {msg}");
            return 1;
        }
    };

    let mut cfg = match HwboxConfig::load(parsed.config_path.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(stderr, "error: failed to load config: {e}");
            return 1;
        }
    };
    if let Some(dir) = parsed.state_dir {
        cfg.state_dir = dir;
    }

    let sysfs = RealSysfs::from_env();
    let exec = execute_check_with(&cfg, &sysfs, &SystemClock, &parsed.opts);

    if parsed.opts.json {
        match serde_json::to_string(&exec.report) {
            Ok(line) => {
                if let Err(e) = writeln!(stdout, "{line}") {
                    if e.kind() != ErrorKind::BrokenPipe {
                        let _ = writeln!(stderr, "error: failed to write check JSON: {e}");
                        return 1;
                    }
                }
            }
            Err(e) => {
                let _ = writeln!(stderr, "error: failed to serialize check report: {e}");
                return 1;
            }
        }
    } else {
        let rendered = render_check_human(&exec, &parsed.opts);
        if let Err(e) = write!(stdout, "{rendered}") {
            if e.kind() != ErrorKind::BrokenPipe {
                let _ = writeln!(stderr, "error: failed to write check dashboard: {e}");
                return 1;
            }
        }
    }

    exec.exit_code
}

/// Strictly read-only, testable core of `hwbox check`.
///
/// - Never creates or mutates any file under `cfg.state_dir`.
/// - Never opens or reads `remote_udp.psk_file` contents.
/// - Spawns 0 subprocesses unless `opts.test_providers == true`.
pub fn execute_check_with(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: &dyn Clock,
    opts: &CheckOptions,
) -> CheckExecution {
    let now_s = clock.now_realtime_s();
    let checked_at_utc = format_utc_iso8601(now_s);

    let host = read_host_summary(sysfs);
    let uptime_s = sysfs
        .read_to_string("proc/uptime")
        .ok()
        .and_then(|s| parse_proc_uptime_secs(&s));

    let cmdline = probe_kernel_cmdline(sysfs);
    let idle_poll_applied = cmdline.idle_poll;

    // Strictly zero-PSK-read readiness probe (0 subprocesses when test_providers == false).
    let doctor_report =
        run_doctor_no_secret_read_with_options(cfg, sysfs, opts.test_providers, clock);

    let mut doctor_ok_count: u32 = 0;
    let mut doctor_info_count: u32 = 0;
    let mut doctor_warn_count: u32 = 0;
    let mut doctor_fail_count: u32 = 0;
    let mut systemd_units_problem = false;
    let mut doctor_checks = Vec::with_capacity(doctor_report.checks.len());

    for c in &doctor_report.checks {
        let status_lower = c.status.to_ascii_lowercase();
        match status_lower.as_str() {
            "ok" => doctor_ok_count = doctor_ok_count.saturating_add(1),
            "info" => doctor_info_count = doctor_info_count.saturating_add(1),
            "warn" => doctor_warn_count = doctor_warn_count.saturating_add(1),
            "fail" | "err" | "error" => doctor_fail_count = doctor_fail_count.saturating_add(1),
            _ => {}
        }
        if c.name == "systemd_units"
            && matches!(status_lower.as_str(), "warn" | "fail" | "err" | "error")
        {
            systemd_units_problem = true;
        }
        doctor_checks.push(DoctorCheckSummary {
            name: c.name.clone(),
            status: c.status.clone(),
            detail: c.detail.clone(),
            hint: c.hint.clone(),
        });
    }

    // Strictly read-only, O_NOFOLLOW, bounded <= 16 MiB ring read.
    let ring_path = cfg.state_dir.join("blackbox.ring");
    let (ring_exists, all_frames, ring_note) = read_ring_bounded(&ring_path, MAX_CHECK_RING_BYTES);

    let ring_valid_frames = u32::try_from(all_frames.len()).unwrap_or(u32::MAX);
    let last_frame_age_s: Option<u64> = all_frames.iter().rev().find(|f| f.wall_ns > 0).map(|f| {
        let frame_s = f.wall_ns.div_euclid(1_000_000_000);
        now_s.saturating_sub(frame_s).max(0) as u64
    });

    // Skip trailing marker frames (provider_kind == 0), falling back to tail — identical to api.rs.
    let tail = all_frames.last();
    let latest_telemetry = all_frames
        .iter()
        .rev()
        .find(|f| f.frame_type == FRAME_TYPE_TELEMETRY && f.provider_kind != 0);
    let provider_frame = latest_telemetry.or(tail);
    let active_provider = provider_frame.map(|f| provider_kind_name(f.provider_kind).to_string());
    let provider_state = provider_frame.map(|f| provider_state_name(f.provider_state).to_string());

    // Select newest boot group (matching analyze.rs) and compute 10s tail summary.
    let newest_boot_frames = group_frames_by_boot_newest_first(all_frames)
        .into_iter()
        .next()
        .map(|(_, frames)| frames)
        .unwrap_or_default();
    let boot_refs: Vec<&IngestFrameV1> = newest_boot_frames.iter().collect();
    let blackbox_tail =
        compute_blackbox_tail_summary_with_idle_poll(&[], &boot_refs, 10, idle_poll_applied);

    let frame_limit = opts.frames.min(MAX_CHECK_FRAMES);
    let tail_frames = if frame_limit == 0 || newest_boot_frames.is_empty() {
        Vec::new()
    } else {
        let skip = newest_boot_frames.len().saturating_sub(frame_limit);
        newest_boot_frames[skip..].to_vec()
    };

    // Load latest incident strictly read-only.
    let store = IncidentStore::new(cfg.state_dir.clone(), cfg.retention_max_incidents);
    let (latest_incident, latest_incident_sdc) = match store.try_load_incident("latest") {
        Ok(Some(r)) => {
            let sdc = incident_sdc_label(&r).to_string();
            let entry = incident_to_index_entry(&r);
            (Some(entry), Some(sdc))
        }
        Ok(None) | Err(_) => (None, None),
    };

    let strict_reasons = evaluate_strict_reasons(
        doctor_fail_count,
        systemd_units_problem,
        ring_exists,
        ring_valid_frames,
        last_frame_age_s,
    );
    let strict_ok = strict_reasons.is_empty();
    let exit_code = if opts.strict && !strict_ok { 2 } else { 0 };

    let sysfs_root = sysfs.is_custom_root().then(|| sysfs.root());
    let diag = run_diagnostics_with_clock(
        sysfs,
        sysfs_root,
        Some(&cfg.state_dir),
        clock,
        &opts.diagnostics,
    );

    let report = CheckReportV1 {
        schema_version: CHECK_REPORT_SCHEMA_VERSION,
        hwbox_version: PRODUCT_VERSION.to_string(),
        checked_at_utc,
        host,
        uptime_s,
        strict_ok,
        strict_reasons,
        ring_exists,
        ring_valid_frames,
        last_frame_age_s,
        active_provider,
        provider_state,
        blackbox_tail,
        idle_poll_applied,
        latest_incident,
        doctor_ok_count,
        doctor_info_count,
        doctor_warn_count,
        doctor_fail_count,
        doctor_checks,
        host_resources: Some(diag.host_resources),
        collectors: diag.collectors,
        boot_history: diag.boot_history,
        fault_timeline: diag.fault_timeline,
    };

    CheckExecution {
        report,
        doctor_report,
        tail_frames,
        latest_incident_sdc,
        ring_note,
        exit_code,
    }
}

fn read_ring_bounded(
    ring_path: &Path,
    max_bytes: usize,
) -> (bool, Vec<IngestFrameV1>, Option<String>) {
    match fs::symlink_metadata(ring_path) {
        Ok(meta) if meta.file_type().is_symlink() => (
            false,
            Vec::new(),
            Some(format!(
                "refused symlink blackbox ring at {}",
                ring_path.display()
            )),
        ),
        Ok(meta) if !meta.file_type().is_file() => (
            false,
            Vec::new(),
            Some(format!(
                "non-regular blackbox ring at {}",
                ring_path.display()
            )),
        ),
        Ok(meta) if meta.len() > max_bytes as u64 => (
            false,
            Vec::new(),
            Some(format!(
                "blackbox ring exceeds 16 MiB safety cap ({} bytes)",
                meta.len()
            )),
        ),
        Ok(_) => match read_regular_file_bounded(ring_path, max_bytes) {
            Some(bytes) => (true, decode_valid_frames_from_bytes(&bytes), None),
            None => (
                false,
                Vec::new(),
                Some(format!(
                    "failed to safely read blackbox ring at {}",
                    ring_path.display()
                )),
            ),
        },
        Err(e) if e.kind() == ErrorKind::NotFound => (false, Vec::new(), None),
        Err(e) => (
            false,
            Vec::new(),
            Some(format!(
                "failed to inspect blackbox ring at {}: {e}",
                ring_path.display()
            )),
        ),
    }
}

fn evaluate_strict_reasons(
    doctor_fail_count: u32,
    systemd_units_problem: bool,
    ring_exists: bool,
    ring_valid_frames: u32,
    last_frame_age_s: Option<u64>,
) -> Vec<String> {
    let mut reasons = Vec::new();
    if doctor_fail_count > 0 {
        reasons.push(format!(
            "doctor_fail_present: {doctor_fail_count} failing check(s)"
        ));
    }
    if systemd_units_problem {
        reasons.push("systemd_units_not_enabled".to_string());
    }
    if !ring_exists {
        reasons.push("blackbox_ring_missing".to_string());
    } else if ring_valid_frames == 0 {
        reasons.push("blackbox_ring_empty".to_string());
    } else if let Some(age) = last_frame_age_s {
        if age > STRICT_RING_STALE_THRESHOLD_S {
            reasons.push(format!(
                "blackbox_ring_stale: last_frame_age_s={age} > {STRICT_RING_STALE_THRESHOLD_S}"
            ));
        }
    } else {
        reasons.push("blackbox_ring_no_wall_timestamp".to_string());
    }
    reasons
}

/// Render the 4-block human one-screen health dashboard for `hwbox check`.
pub fn render_check_human(exec: &CheckExecution, opts: &CheckOptions) -> String {
    let report = &exec.report;
    let mut out = String::new();

    // Block 1: === HWBOX CHECK (v<version>) ===
    out.push_str(&format!(
        "=== HWBOX CHECK (v{}) ===\n",
        report.hwbox_version
    ));
    let sb = match report.host.secure_boot {
        Some(true) => "enabled",
        Some(false) => "disabled",
        None => "unknown",
    };
    out.push_str(&format!(
        "Host:          {} (arch={}, lockdown={}, secure_boot={sb})\n",
        report.host.hostname, report.host.arch, report.host.lockdown
    ));
    out.push_str(&format!("Kernel:        {}\n", report.host.kernel));
    let uptime_str = match report.uptime_s {
        Some(s) => format!(
            "{} ({s}s)",
            format_duration_human(s.min(i64::MAX as u64) as i64)
        ),
        None => "unknown".to_string(),
    };
    out.push_str(&format!("Uptime:        {uptime_str}\n"));

    let age_str = report
        .last_frame_age_s
        .map(|s| format_duration_human(s.min(i64::MAX as u64) as i64))
        .unwrap_or_else(|| "n/a".to_string());
    let provider_str = match (
        report.active_provider.as_deref(),
        report.provider_state.as_deref(),
    ) {
        (Some(p), Some(st)) => format!("{p} (state={st})"),
        (Some(p), None) => format!("{p} (state=unknown)"),
        (None, _) => "none".to_string(),
    };
    out.push_str(&format!(
        "Watch Ring:    exists={}, frames={}, age={}, provider={provider_str}\n",
        report.ring_exists, report.ring_valid_frames, age_str
    ));
    if let Some(ref note) = exec.ring_note {
        out.push_str(&format!("Watch Note:    {note}\n"));
    }

    let systemd_str = report
        .doctor_checks
        .iter()
        .find(|c| c.name == "systemd_units")
        .map(|c| format!("[{}] {}", c.status.to_ascii_uppercase(), c.detail))
        .unwrap_or_else(|| "unknown".to_string());
    out.push_str(&format!("Systemd Units: {systemd_str}\n"));

    if opts.strict {
        if report.strict_ok {
            out.push_str("Strict Gate:   PASS\n");
        } else {
            out.push_str(&format!(
                "Strict Gate:   FAIL ({})\n",
                report.strict_reasons.join("; ")
            ));
        }
    }

    // Block 2: === LIVE TELEMETRY & TAIL ===
    out.push_str("\n=== LIVE TELEMETRY & TAIL ===\n");
    if let Some(ref bts) = report.blackbox_tail {
        let mut raw_tail = String::new();
        render_blackbox_tail_summary(&mut raw_tail, bts);
        for line in raw_tail.lines() {
            if line.is_empty() || line.starts_with("=== PRE-DEATH / BLACKBOX TAIL SUMMARY") {
                continue;
            }
            if report.idle_poll_applied && line.starts_with("Load Waveform:") {
                out.push_str(line);
                out.push_str(" (host /proc/cmdline idle=poll applied)\n");
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
    } else if let Some(ref note) = exec.ring_note {
        out.push_str(&format!("unavailable ({note})\n"));
    } else if !report.ring_exists {
        out.push_str(
            "blackbox.ring not present (start hwbox-watch.service or run `hwbox watch --once`)\n",
        );
    } else if report.ring_valid_frames == 0 {
        out.push_str("blackbox.ring present with 0 valid frames\n");
    } else {
        out.push_str("no telemetry frames in latest boot window\n");
    }

    if opts.frames > 0 && !exec.tail_frames.is_empty() {
        out.push_str(&format!(
            "\nLatest Frames ({} shown):\n",
            exec.tail_frames.len()
        ));
        out.push_str(&render_frame_table(&exec.tail_frames));
    }

    // Block 3: === LATEST INCIDENT ===
    out.push_str("\n=== LATEST INCIDENT ===\n");
    if let Some(ref inc) = report.latest_incident {
        let attr = inc.attribution.as_deref().unwrap_or("-");
        let oc = inc.oc_posture.as_deref().unwrap_or("-");
        let sdc = exec.latest_incident_sdc.as_deref().unwrap_or("none");
        out.push_str(&format!(
            "{} | {} {} | attr={attr} | oc={oc} | sdc={sdc} | {}\n",
            inc.incident_id, inc.priority, inc.category, inc.summary
        ));
    } else {
        out.push_str("none recorded\n");
    }

    // Block 4: === READINESS & PROVIDERS ===
    out.push_str("\n=== READINESS & PROVIDERS ===\n");
    out.push_str(&format!(
        "Summary: OK={} INFO={} WARN={} FAIL={}\n",
        report.doctor_ok_count,
        report.doctor_info_count,
        report.doctor_warn_count,
        report.doctor_fail_count
    ));

    let displayed_checks: Vec<&DoctorCheckSummary> = if opts.verbose {
        report.doctor_checks.iter().collect()
    } else {
        report
            .doctor_checks
            .iter()
            .filter(|c| {
                matches!(
                    c.status.to_ascii_lowercase().as_str(),
                    "warn" | "fail" | "err" | "error"
                )
            })
            .collect()
    };

    if displayed_checks.is_empty() && !opts.verbose {
        out.push_str("  no warnings or failures (use --verbose to inspect all checks)\n");
    } else {
        for c in displayed_checks {
            out.push_str(&format!(
                "  [{:<4}] {:<16} {}\n",
                c.status.to_ascii_uppercase(),
                c.name,
                c.detail
            ));
            if let Some(ref hint) = c.hint {
                out.push_str(&format!("         hint: {hint}\n"));
            }
        }
    }

    out.push_str("\nTELEMETRY PROVIDER CHAIN:\n");
    for p in &exec.doctor_report.providers {
        let state = if p.active {
            "ACTIVE"
        } else if p.available {
            "READY "
        } else {
            "UNAVAIL"
        };
        out.push_str(&format!(
            "  [{state}] kind={} {:<20} {}\n",
            p.kind, p.name, p.detail
        ));
    }

    if let Some(ref tests) = exec.doctor_report.provider_tests {
        out.push_str("\nDROP-IN PROVIDER TESTS (providers.d):\n");
        if tests.is_empty() {
            out.push_str("  no *.toml drop-in files discovered\n");
        } else {
            for t in tests {
                let prio = t
                    .priority
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".to_string());
                let sec = if t.security_ok { "PASS" } else { "FAIL" };
                let elapsed = t
                    .elapsed_ms
                    .map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "-".to_string());
                out.push_str(&format!(
                    "  [{:<8}] {} (prio={}, enabled={}, file={})\n",
                    t.status, t.name, prio, t.enabled, t.filename
                ));
                out.push_str(&format!("             path:     {}\n", t.path));
                out.push_str(&format!(
                    "             security: [{sec}] {}\n",
                    t.security_detail
                ));
                out.push_str(&format!(
                    "             probe:    {} (elapsed={}, fields={})\n",
                    t.detail, elapsed, t.fields_populated
                ));
                if let Some(ref metrics) = t.metrics_summary {
                    let compact = format_metrics_compact(metrics);
                    if !compact.is_empty() {
                        out.push_str(&format!("             metrics:  {compact}\n"));
                    }
                }
                if let Some(ref oc) = t.oc_meta {
                    let compact = format_oc_meta_compact(oc);
                    if !compact.is_empty() {
                        out.push_str(&format!("             oc_meta:  {compact}\n"));
                    }
                }
                if let Some(ref baseline) = t.baseline_status {
                    out.push_str(&format!("             baseline: {baseline}\n"));
                }
                if let Some(ref warn) = t.latency_warning {
                    out.push_str(&format!("             latency:  {warn}\n"));
                }
                if let Some(ref note) = t.cadence_note {
                    out.push_str(&format!("             cadence:  {note}\n"));
                }
            }
        }
    }

    out
}

fn parse_proc_uptime_secs(raw: &str) -> Option<u64> {
    let first = raw.split_ascii_whitespace().next()?;
    let secs = first.parse::<f64>().ok()?;
    if secs.is_finite() && secs >= 0.0 {
        Some(secs.floor() as u64)
    } else {
        None
    }
}

fn group_frames_by_boot_newest_first(
    all_frames: Vec<IngestFrameV1>,
) -> Vec<(u64, Vec<IngestFrameV1>)> {
    let mut by_boot: BTreeMap<u64, Vec<IngestFrameV1>> = BTreeMap::new();
    for frame in all_frames {
        by_boot.entry(frame.boot_id_hash).or_default().push(frame);
    }

    let mut groups: Vec<(u64, Vec<IngestFrameV1>)> = by_boot
        .into_iter()
        .map(|(h, mut frames)| {
            frames.sort_by_key(|f| (f.seq, f.mono_ns));
            (h, frames)
        })
        .collect();

    groups.sort_by(|a, b| {
        let key_a =
            a.1.iter()
                .map(|f| (f.seq, f.mono_ns))
                .max()
                .unwrap_or((0, 0));
        let key_b =
            b.1.iter()
                .map(|f| (f.seq, f.mono_ns))
                .max()
                .unwrap_or((0, 0));
        key_b.cmp(&key_a).then_with(|| a.0.cmp(&b.0))
    });
    groups
}

fn sanitize_single_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn incident_sdc_label(report: &IncidentReport) -> &'static str {
    let kernel_sdc = report
        .software_faults
        .iter()
        .any(|sw| sw.suspected_hw_corruption);
    let user_sdc = report
        .userspace_crashes
        .as_ref()
        .is_some_and(|u| u.suspected_hw_storm);
    match (kernel_sdc, user_sdc) {
        (true, true) => "yes(kernel+userspace)",
        (true, false) => "yes(kernel)",
        (false, true) => "yes(userspace)",
        (false, false) => "none",
    }
}

fn incident_to_index_entry(r: &IncidentReport) -> BundleIndexEntry {
    BundleIndexEntry {
        incident_id: r.incident_id.clone(),
        boot_id: r.boot_id.clone(),
        generated_at_utc: format_utc_iso8601(r.created_at_s),
        priority: r.verdict.priority.as_str().to_string(),
        category: r.verdict.category.as_str().to_string(),
        attribution: r
            .attribution
            .as_ref()
            .map(|a| a.primary.as_str().to_string()),
        oc_posture: r.oc_posture.as_ref().map(|o| o.status.as_str().to_string()),
        summary: sanitize_single_line(&r.verdict.summary),
        relative_dir: format!("incidents/{}", r.incident_id),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    use hwbox_os::MockClock;
    use hwbox_proto::ingest::{
        FRAME_SIZE, MARKER_SERVICE_STOP, PRESENCE_CPU_BUSY, PRESENCE_CPU_TEMP, PRESENCE_PKG_POWER,
        PRESENCE_THROTTLE, PROVIDER_EXEC_JSON, PROVIDER_NATIVE, PROVIDER_STATE_OK,
    };
    use hwbox_proto::report::{
        AttributionAssessment, AttributionClass, AttributionScores, BmcClockInfo, Confidence,
        HostSummary, IncidentKind, LoadWaveform, OcPosture, OcPostureStatus, RebootCategory,
        SoftwareFaultKind, SoftwareFaultRecord, Verdict, VerdictPriority, REPORT_SCHEMA_VERSION,
    };

    use crate::blackbox::ring::RingBuffer;
    use crate::config::RemoteUdpConfig;

    static CHECK_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = CHECK_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hwbox-check-test-{}-{tag}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn toml_quote(s: &str) -> String {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    }

    fn toml_cmd_array(args: &[String]) -> String {
        let items: Vec<String> = args.iter().map(|s| toml_quote(s)).collect();
        format!("[{}]", items.join(", "))
    }

    fn print_file_command(file: &Path) -> Vec<String> {
        #[cfg(windows)]
        {
            let sys_root =
                std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            let cmd_exe = PathBuf::from(sys_root).join("System32").join("cmd.exe");
            vec![
                cmd_exe.to_string_lossy().into_owned(),
                "/C".to_string(),
                "type".to_string(),
                file.to_string_lossy().into_owned(),
            ]
        }
        #[cfg(not(windows))]
        {
            let cat = fs::canonicalize("/bin/cat")
                .or_else(|_| fs::canonicalize("/usr/bin/cat"))
                .expect("locate cat binary");
            vec![
                cat.to_string_lossy().into_owned(),
                file.to_string_lossy().into_owned(),
            ]
        }
    }

    fn touch_sentinel_command(sentinel: &Path) -> Vec<String> {
        #[cfg(windows)]
        {
            let sys_root =
                std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            let cmd_exe = PathBuf::from(sys_root).join("System32").join("cmd.exe");
            vec![
                cmd_exe.to_string_lossy().into_owned(),
                "/C".to_string(),
                format!("echo ran > \"{}\"", sentinel.display()),
            ]
        }
        #[cfg(not(windows))]
        {
            let sh = fs::canonicalize("/bin/sh")
                .or_else(|_| fs::canonicalize("/usr/bin/sh"))
                .expect("locate sh binary");
            vec![
                sh.to_string_lossy().into_owned(),
                "-c".to_string(),
                format!("touch '{}'", sentinel.display()),
            ]
        }
    }

    fn setup_basic_sysroot(sysroot: &Path, hostname: &str, kernel: &str, uptime: &str) {
        fs::create_dir_all(sysroot.join("proc/sys/kernel")).expect("mkdir proc/sys/kernel");
        fs::write(
            sysroot.join("proc/sys/kernel/hostname"),
            format!("{hostname}\n"),
        )
        .expect("write hostname");
        fs::write(
            sysroot.join("proc/sys/kernel/osrelease"),
            format!("{kernel}\n"),
        )
        .expect("write osrelease");
        fs::write(sysroot.join("proc/uptime"), format!("{uptime} 0.00\n")).expect("write uptime");
    }

    fn make_telemetry_frame(
        seq: u64,
        boot_id: &str,
        mono_s: u64,
        wall_s: i64,
        provider_kind: u8,
        pkg_mw: Option<u32>,
        busy_bp: Option<u16>,
    ) -> IngestFrameV1 {
        let mut f = IngestFrameV1::new_telemetry(
            seq,
            boot_id,
            mono_s * 1_000_000_000,
            wall_s * 1_000_000_000,
        );
        f.provider_kind = provider_kind;
        f.provider_state = PROVIDER_STATE_OK;
        f.cpu_temp_max_mc = 68_500;
        f.presence_mask |= PRESENCE_CPU_TEMP | PRESENCE_THROTTLE;
        f.throttle_flags = 0;
        if let Some(mw) = pkg_mw {
            f.pkg_power_mw = mw;
            f.presence_mask |= PRESENCE_PKG_POWER;
        }
        if let Some(bp) = busy_bp {
            f.cpu_busy_bp = bp;
            f.presence_mask |= PRESENCE_CPU_BUSY;
        }
        f
    }

    fn write_ring_frames(ring_path: &Path, frames: &[IngestFrameV1]) {
        if let Some(parent) = ring_path.parent() {
            fs::create_dir_all(parent).expect("mkdir ring parent");
        }
        let slots = frames.len().max(4);
        let mut ring =
            RingBuffer::open_or_create(ring_path, slots * FRAME_SIZE).expect("open ring");
        for f in frames {
            ring.write_frame(f).expect("write frame");
        }
    }

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn check_default_spawns_zero_subprocesses_and_is_strictly_readonly() {
        let base = temp_dir("zero-subproc-ro");
        let sysroot = base.join("sysroot");
        let providers_dir = base.join("providers.d");
        let state_dir = base.join("state-nonexistent");
        setup_basic_sysroot(&sysroot, "node-sim-amd", "6.8.0-sim", "3665.25");
        fs::create_dir_all(&providers_dir).expect("mkdir providers.d");

        let sentinel = base.join("sentinel-must-not-run.marker");
        let cmd = toml_cmd_array(&touch_sentinel_command(&sentinel));
        fs::write(
            providers_dir.join("10-hw-probe.toml"),
            format!(
                "name = \"hw-probe\"\n\
                 priority = 10\n\
                 enabled = true\n\
                 require_root_owned = false\n\
                 command = {cmd}\n\
                 baseline_command = {cmd}\n"
            ),
        )
        .expect("write dropin");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            run_dir: base.join("run"),
            providers_dirs: vec![providers_dir],
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock = MockClock::from_secs(1_796_544_000, 100);
        let opts = CheckOptions::default();

        let exec = execute_check_with(&cfg, &sysfs, &clock, &opts);

        assert!(
            !sentinel.exists(),
            "default `hwbox check` MUST NOT execute enabled drop-in commands"
        );
        assert!(
            !state_dir.exists(),
            "`hwbox check` MUST NOT create nonexistent state_dir or write any state files"
        );
        assert!(exec.doctor_report.provider_tests.is_none());
        assert_eq!(exec.exit_code, 0);
        assert_eq!(exec.report.schema_version, CHECK_REPORT_SCHEMA_VERSION);
        assert_eq!(exec.report.hwbox_version, PRODUCT_VERSION);
        assert_eq!(exec.report.host.hostname, "node-sim-amd");
        assert_eq!(exec.report.host.kernel, "6.8.0-sim");
        assert_eq!(exec.report.uptime_s, Some(3665));
        assert!(!exec.report.ring_exists);
        assert_eq!(exec.report.ring_valid_frames, 0);
        assert!(exec.report.latest_incident.is_none());
        assert!(!exec.report.strict_ok);
        assert!(exec
            .report
            .strict_reasons
            .iter()
            .any(|r| r == "blackbox_ring_missing"));

        let rendered = render_check_human(&exec, &opts);
        assert!(rendered.contains("=== HWBOX CHECK (v"));
        assert!(rendered.contains("=== LIVE TELEMETRY & TAIL ==="));
        assert!(rendered.contains("=== LATEST INCIDENT ==="));
        assert!(rendered.contains("none recorded"));
        assert!(rendered.contains("=== READINESS & PROVIDERS ==="));
        assert!(rendered.contains("TELEMETRY PROVIDER CHAIN:"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn check_never_opens_or_reads_psk_file_and_never_leaks_secret() {
        let base = temp_dir("zero-psk");
        let sysroot = base.join("sysroot");
        setup_basic_sysroot(&sysroot, "node-sim-amd", "6.8.0-sim", "1200.0");

        // 1. Short 5-byte 0o600 PSK file: load_psk_file() would REJECT (< 16 bytes),
        //    whereas metadata-only inspection succeeds with status == "ok" and zero open()/read().
        let short_psk = base.join("short-meta-only.psk");
        fs::write(&short_psk, b"SHORT").expect("write short psk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&short_psk, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }

        let cfg_short = HwboxConfig {
            state_dir: base.join("state"),
            run_dir: base.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            remote_udp: RemoteUdpConfig {
                enabled: true,
                targets: vec!["192.0.2.10:51400".to_string()],
                psk_file: Some(short_psk),
                hostname_override: None,
                send_every_n_frames: 1,
            },
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock = MockClock::from_secs(1_796_544_000, 100);
        let exec_short = execute_check_with(&cfg_short, &sysfs, &clock, &CheckOptions::default());

        let udp_check = exec_short
            .report
            .doctor_checks
            .iter()
            .find(|c| c.name == "remote_udp")
            .expect("remote_udp check");
        assert_eq!(
            udp_check.status, "ok",
            "metadata-only PSK check must NOT read file contents (short file proves no load_psk_file): {}",
            udp_check.detail
        );
        assert!(udp_check.detail.contains("contents not read during check"));

        // 2. Full canary 0o600 PSK file: secret must NEVER appear in JSON or human output.
        let canary = "CANARY_CHECK_ZERO_PSK_SECRET_99887766";
        let canary_psk = base.join("canary.psk");
        fs::write(&canary_psk, format!("{canary}\n")).expect("write canary psk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&canary_psk, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }
        let cfg_canary = HwboxConfig {
            remote_udp: RemoteUdpConfig {
                enabled: true,
                targets: vec!["192.0.2.10:51400".to_string()],
                psk_file: Some(canary_psk),
                hostname_override: None,
                send_every_n_frames: 1,
            },
            ..cfg_short
        };
        let opts_verbose = CheckOptions {
            verbose: true,
            ..CheckOptions::default()
        };
        let exec_canary = execute_check_with(&cfg_canary, &sysfs, &clock, &opts_verbose);
        let json_str = serde_json::to_string(&exec_canary.report).expect("serialize");
        let human_str = render_check_human(&exec_canary, &opts_verbose);
        assert!(!json_str.contains(canary));
        assert!(!human_str.contains(canary));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn check_auto_applies_idle_poll_from_fixture_cmdline_and_renders_annotation() {
        let base = temp_dir("idle-poll");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        setup_basic_sysroot(&sysroot, "node-sim-el7", "3.10.0-sim.el7", "7200.0");
        fs::write(
            sysroot.join("proc/cmdline"),
            "BOOT_IMAGE=/vmlinuz-sim root=/dev/sda1 idle=poll quiet\n",
        )
        .expect("write cmdline");

        let base_s = 1_796_544_000i64;
        // High Busy% (99.5%) with NO pkg_power_w: without idle=poll -> SteadyHighLoad;
        // with idle=poll auto-applied from fixture /proc/cmdline -> Normal!
        let frames = vec![
            make_telemetry_frame(
                1,
                "boot-el7",
                10,
                base_s - 4,
                PROVIDER_NATIVE,
                None,
                Some(9950),
            ),
            make_telemetry_frame(
                2,
                "boot-el7",
                12,
                base_s - 2,
                PROVIDER_NATIVE,
                None,
                Some(9960),
            ),
            make_telemetry_frame(3, "boot-el7", 14, base_s, PROVIDER_NATIVE, None, Some(9970)),
        ];
        write_ring_frames(&state_dir.join("blackbox.ring"), &frames);

        let cfg = HwboxConfig {
            state_dir,
            run_dir: base.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock = MockClock::from_secs(base_s + 2, 100);
        let opts = CheckOptions::default();

        let exec = execute_check_with(&cfg, &sysfs, &clock, &opts);
        assert!(exec.report.idle_poll_applied);
        let tail = exec
            .report
            .blackbox_tail
            .as_ref()
            .expect("blackbox_tail present");
        assert_eq!(tail.load_waveform, Some(LoadWaveform::Normal));

        let rendered = render_check_human(&exec, &opts);
        assert!(
            rendered.contains("Load Waveform:   normal (host /proc/cmdline idle=poll applied)"),
            "missing idle=poll waveform annotation:\n{rendered}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn check_frames_zero_hides_table_and_cli_rejects_out_of_range() {
        // CLI validation
        assert!(parse_check_args(&argv(&["--frames", "0"])).is_ok());
        assert!(parse_check_args(&argv(&["-n", "20"])).is_ok());
        assert!(parse_check_args(&argv(&["--frames=12"])).is_ok());
        assert!(parse_check_args(&argv(&["--frames", "21"])).is_err());
        assert!(parse_check_args(&argv(&["--frames=21"])).is_err());
        assert!(parse_check_args(&argv(&["-n", "abc"])).is_err());
        assert!(parse_check_args(&argv(&["--frames"])).is_err());
        assert!(parse_check_args(&argv(&["--state-dir", ""])).is_err());
        assert!(parse_check_args(&argv(&["--state-dir", "   "])).is_err());
        assert!(parse_check_args(&argv(&["--state-dir="])).is_err());
        assert!(parse_check_args(&argv(&["--config", ""])).is_err());
        assert!(parse_check_args(&argv(&["--config", "  \t "])).is_err());
        assert!(parse_check_args(&argv(&["--config="])).is_err());
        assert_eq!(run(&argv(&["--state-dir", ""])), 1);
        assert_eq!(run(&argv(&["--config", "   "])), 1);
        assert_eq!(run(&argv(&["--frames", "21"])), 1);
        assert_eq!(run(&argv(&["--help"])), 0);

        let base = temp_dir("frames-toggle");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        setup_basic_sysroot(&sysroot, "node-sim-amd", "6.8.0-sim", "500.0");

        let base_s = 1_796_544_000i64;
        let frames: Vec<IngestFrameV1> = (1..=8)
            .map(|seq| {
                make_telemetry_frame(
                    seq,
                    "boot-frames",
                    seq * 2,
                    base_s + (seq as i64) * 2,
                    PROVIDER_NATIVE,
                    Some(220_000),
                    Some(4500),
                )
            })
            .collect();
        write_ring_frames(&state_dir.join("blackbox.ring"), &frames);

        let cfg = HwboxConfig {
            state_dir,
            run_dir: base.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock = MockClock::from_secs(base_s + 20, 100);

        // --frames 0 hides frame table
        let opts_zero = CheckOptions {
            frames: 0,
            ..CheckOptions::default()
        };
        let exec_zero = execute_check_with(&cfg, &sysfs, &clock, &opts_zero);
        assert!(exec_zero.tail_frames.is_empty());
        let human_zero = render_check_human(&exec_zero, &opts_zero);
        assert!(!human_zero.contains("Seq | Wall(UTC)"));
        assert!(!human_zero.contains("Latest Frames"));

        // default --frames 5 shows last 5 frames
        let opts_def = CheckOptions::default();
        let exec_def = execute_check_with(&cfg, &sysfs, &clock, &opts_def);
        assert_eq!(exec_def.tail_frames.len(), 5);
        assert_eq!(exec_def.tail_frames.first().unwrap().seq, 4);
        assert_eq!(exec_def.tail_frames.last().unwrap().seq, 8);
        let human_def = render_check_human(&exec_def, &opts_def);
        assert!(human_def.contains("Latest Frames (5 shown):"));
        assert!(human_def.contains("Seq | Wall(UTC)"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn check_verbose_expands_ok_and_info_checks_while_default_hides_them() {
        let base = temp_dir("verbose-mode");
        let sysroot = base.join("sysroot");
        setup_basic_sysroot(&sysroot, "node-sim-amd", "6.8.0-sim", "900.0");

        let cfg = HwboxConfig {
            state_dir: base.join("state"),
            run_dir: base.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock = MockClock::from_secs(1_796_544_000, 100);

        let opts_concise = CheckOptions::default();
        let exec_concise = execute_check_with(&cfg, &sysfs, &clock, &opts_concise);
        let human_concise = render_check_human(&exec_concise, &opts_concise);

        assert!(exec_concise.report.doctor_ok_count > 0);
        assert!(exec_concise.report.doctor_info_count > 0);
        let readiness_concise = human_concise
            .split("=== READINESS & PROVIDERS ===")
            .nth(1)
            .expect("readiness section");
        assert!(readiness_concise.contains("Summary: OK="));
        assert!(
            !readiness_concise.contains("  [OK  ]"),
            "concise mode must hide [OK] items:\n{readiness_concise}"
        );
        assert!(
            !readiness_concise.contains("  [INFO]"),
            "concise mode must hide [INFO] items:\n{readiness_concise}"
        );

        let opts_verbose = CheckOptions {
            verbose: true,
            ..CheckOptions::default()
        };
        let exec_verbose = execute_check_with(&cfg, &sysfs, &clock, &opts_verbose);
        let human_verbose = render_check_human(&exec_verbose, &opts_verbose);
        let readiness_verbose = human_verbose
            .split("=== READINESS & PROVIDERS ===")
            .nth(1)
            .expect("readiness section");
        assert!(
            readiness_verbose.contains("  [OK  ]"),
            "verbose mode must expand [OK] items:\n{readiness_verbose}"
        );
        assert!(
            readiness_verbose.contains("  [INFO]"),
            "verbose mode must expand [INFO] items:\n{readiness_verbose}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn check_strict_exit_codes_for_healthy_missing_stale_no_wall_and_systemd_warn() {
        let base = temp_dir("strict-gate");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        setup_basic_sysroot(&sysroot, "node-sim-amd", "6.8.0-sim", "3600.0");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            run_dir: base.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let strict_opts = CheckOptions {
            strict: true,
            ..CheckOptions::default()
        };
        let normal_opts = CheckOptions::default();

        // 1. Missing ring -> strict exit 2, normal exit 0
        let clock_now = MockClock::from_secs(1_796_544_100, 100);
        let e_missing = execute_check_with(&cfg, &sysfs, &clock_now, &strict_opts);
        assert!(!e_missing.report.strict_ok);
        assert_eq!(e_missing.exit_code, 2);
        assert!(e_missing
            .report
            .strict_reasons
            .contains(&"blackbox_ring_missing".to_string()));
        let e_missing_non_strict = execute_check_with(&cfg, &sysfs, &clock_now, &normal_opts);
        assert_eq!(e_missing_non_strict.exit_code, 0);

        // 2. Empty ring file -> strict exit 2 (`blackbox_ring_empty`)
        fs::create_dir_all(&state_dir).expect("mkdir state");
        fs::write(state_dir.join("blackbox.ring"), vec![0u8; 4 * FRAME_SIZE])
            .expect("write empty ring");
        let e_empty = execute_check_with(&cfg, &sysfs, &clock_now, &strict_opts);
        assert!(!e_empty.report.strict_ok);
        assert_eq!(e_empty.exit_code, 2);
        assert!(e_empty.report.ring_exists);
        assert_eq!(e_empty.report.ring_valid_frames, 0);
        assert!(e_empty
            .report
            .strict_reasons
            .contains(&"blackbox_ring_empty".to_string()));

        // 3. Valid frame with wall_ns == 0 -> strict exit 2 (`blackbox_ring_no_wall_timestamp`)
        let no_wall = make_telemetry_frame(
            1,
            "boot-strict",
            10,
            0,
            PROVIDER_NATIVE,
            Some(180_000),
            Some(3000),
        );
        write_ring_frames(&state_dir.join("blackbox.ring"), &[no_wall]);
        let e_nowall = execute_check_with(&cfg, &sysfs, &clock_now, &strict_opts);
        assert!(!e_nowall.report.strict_ok);
        assert_eq!(e_nowall.exit_code, 2);
        assert!(e_nowall.report.last_frame_age_s.is_none());
        assert!(e_nowall
            .report
            .strict_reasons
            .contains(&"blackbox_ring_no_wall_timestamp".to_string()));

        // 4. Fresh frame at exact boundary age == 30s -> healthy strict exit 0!
        let f_fresh = make_telemetry_frame(
            2,
            "boot-strict",
            20,
            1_796_544_070,
            PROVIDER_EXEC_JSON,
            Some(250_000),
            Some(5000),
        );
        // Trailing marker frame verifies marker skipping for active_provider/provider_state
        let m_stop = IngestFrameV1::new_marker(
            3,
            "boot-strict",
            21_000_000_000,
            1_796_544_070i64 * 1_000_000_000,
            MARKER_SERVICE_STOP,
            "stop",
        );
        write_ring_frames(&state_dir.join("blackbox.ring"), &[f_fresh, m_stop]);
        let e_ok = execute_check_with(&cfg, &sysfs, &clock_now, &strict_opts);
        assert!(
            e_ok.report.strict_ok,
            "expected healthy at age=30s, got {:?}",
            e_ok.report.strict_reasons
        );
        assert_eq!(e_ok.exit_code, 0);
        assert_eq!(e_ok.report.last_frame_age_s, Some(30));
        assert_eq!(e_ok.report.active_provider.as_deref(), Some("exec_json"));
        assert_eq!(e_ok.report.provider_state.as_deref(), Some("ok"));

        // 5. Stale frame age == 31s -> strict exit 2 (`blackbox_ring_stale`)
        let clock_stale = MockClock::from_secs(1_796_544_101, 100);
        let e_stale = execute_check_with(&cfg, &sysfs, &clock_stale, &strict_opts);
        assert!(!e_stale.report.strict_ok);
        assert_eq!(e_stale.exit_code, 2);
        assert_eq!(e_stale.report.last_frame_age_s, Some(31));
        assert!(e_stale
            .report
            .strict_reasons
            .contains(&"blackbox_ring_stale: last_frame_age_s=31 > 30".to_string()));

        // 6. Installed systemd unit NOT enabled -> strict exit 2 (`systemd_units_not_enabled`)
        let unit_dir = sysroot.join("usr/lib/systemd/system");
        fs::create_dir_all(&unit_dir).expect("mkdir unit_dir");
        fs::write(unit_dir.join("hwbox-watch.service"), "[Unit]\n").expect("write unit");
        let e_systemd = execute_check_with(&cfg, &sysfs, &clock_now, &strict_opts);
        assert!(!e_systemd.report.strict_ok);
        assert_eq!(e_systemd.exit_code, 2);
        assert!(e_systemd
            .report
            .strict_reasons
            .contains(&"systemd_units_not_enabled".to_string()));

        // 7. Direct doctor_fail_count > 0 branch verification
        let fail_reasons = evaluate_strict_reasons(2, false, true, 5, Some(3));
        assert_eq!(
            fail_reasons,
            vec!["doctor_fail_present: 2 failing check(s)".to_string()]
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn check_test_providers_runs_enabled_dropin_and_renders_results() {
        let base = temp_dir("test-providers");
        let sysroot = base.join("sysroot");
        let providers_dir = base.join("providers.d");
        setup_basic_sysroot(&sysroot, "node-sim-amd", "6.8.0-sim", "420.0");
        fs::create_dir_all(&providers_dir).expect("mkdir providers.d");

        let payload = base.join("probe_out.json");
        fs::write(
            &payload,
            r#"{"ok":true,"pkg_w":295.0,"cpu_c":74.5,"oc":{"active":true,"vcore_offset_mv":-25}}"#,
        )
        .expect("write payload");
        let cmd = toml_cmd_array(&print_file_command(&payload));
        fs::write(
            providers_dir.join("10-hw-probe.toml"),
            format!(
                "name = \"hw-probe\"\n\
                 priority = 10\n\
                 enabled = true\n\
                 require_root_owned = false\n\
                 ok_pointer = \"/ok\"\n\
                 command = {cmd}\n\
                 [map]\n\
                 pkg_power_w = \"/pkg_w\"\n\
                 cpu_temp_max_c = \"/cpu_c\"\n\
                 oc_active = \"/oc/active\"\n\
                 vcore_offset_mv = \"/oc/vcore_offset_mv\"\n"
            ),
        )
        .expect("write dropin");

        // Verify --test-providers STILL never opens/reads remote_udp.psk_file
        let short_psk = base.join("short-test-providers.psk");
        fs::write(&short_psk, b"TINY").expect("write short psk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&short_psk, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }

        let cfg = HwboxConfig {
            state_dir: base.join("state"),
            run_dir: base.join("run"),
            providers_dirs: vec![providers_dir],
            enable_turbostat: false,
            enable_sensors: false,
            remote_udp: RemoteUdpConfig {
                enabled: true,
                targets: vec!["192.0.2.10:51400".to_string()],
                psk_file: Some(short_psk),
                hostname_override: None,
                send_every_n_frames: 1,
            },
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock = MockClock::from_secs(1_796_544_000, 100);
        let opts = CheckOptions {
            test_providers: true,
            ..CheckOptions::default()
        };

        let exec = execute_check_with(&cfg, &sysfs, &clock, &opts);
        let tests = exec
            .doctor_report
            .provider_tests
            .as_ref()
            .expect("provider_tests populated");
        assert_eq!(tests.len(), 1);
        assert_eq!(tests[0].name, "hw-probe");
        assert_eq!(tests[0].status, "OK");
        let udp_chk = exec
            .report
            .doctor_checks
            .iter()
            .find(|c| c.name == "remote_udp")
            .expect("remote_udp check");
        assert_eq!(udp_chk.status, "ok");
        assert!(udp_chk.detail.contains("contents not read during check"));

        let rendered = render_check_human(&exec, &opts);
        assert!(rendered.contains("DROP-IN PROVIDER TESTS (providers.d):"));
        assert!(rendered.contains("hw-probe"));
        assert!(rendered.contains("pkg=295.0W"));
        assert!(rendered.contains("oc_active=true"));
        assert!(rendered.contains("vcore_offset=-25mV"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn check_selects_newest_boot_group_and_rejects_oversized_ring() {
        let base = temp_dir("multiboot-and-cap");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        setup_basic_sysroot(&sysroot, "node-sim-amd", "6.8.0-sim", "600.0");

        let now_s = 1_796_544_000i64;
        // Boot A (older): seq 1..=2, high 450W; Boot B (newer): seq 3..=4, 210W.
        let frames = vec![
            make_telemetry_frame(
                1,
                "boot-old",
                10,
                now_s - 500,
                PROVIDER_NATIVE,
                Some(450_000),
                Some(8000),
            ),
            make_telemetry_frame(
                2,
                "boot-old",
                12,
                now_s - 498,
                PROVIDER_NATIVE,
                Some(450_000),
                Some(8000),
            ),
            make_telemetry_frame(
                3,
                "boot-new",
                10,
                now_s - 6,
                PROVIDER_EXEC_JSON,
                Some(210_000),
                Some(3000),
            ),
            make_telemetry_frame(
                4,
                "boot-new",
                12,
                now_s - 4,
                PROVIDER_EXEC_JSON,
                Some(210_000),
                Some(3200),
            ),
        ];
        let ring_path = state_dir.join("blackbox.ring");
        write_ring_frames(&ring_path, &frames);

        let cfg = HwboxConfig {
            state_dir,
            run_dir: base.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock = MockClock::from_secs(now_s, 100);
        let exec = execute_check_with(&cfg, &sysfs, &clock, &CheckOptions::default());

        assert_eq!(exec.report.ring_valid_frames, 4);
        assert_eq!(exec.tail_frames.len(), 2);
        assert_eq!(exec.tail_frames[0].seq, 3);
        assert_eq!(exec.tail_frames[1].seq, 4);
        let tail = exec.report.blackbox_tail.as_ref().expect("blackbox_tail");
        assert_eq!(tail.pkg_power_w, Some(210.0));
        assert_eq!(exec.report.active_provider.as_deref(), Some("exec_json"));
        assert_eq!(exec.report.last_frame_age_s, Some(4));

        // Oversized ring rejection via bounded reader
        let (exists, decoded, note) = read_ring_bounded(&ring_path, FRAME_SIZE);
        assert!(!exists);
        assert!(decoded.is_empty());
        assert!(note
            .as_deref()
            .unwrap_or("")
            .contains("exceeds 16 MiB safety cap"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn check_json_single_line_roundtrip_and_latest_incident_summary() {
        let base = temp_dir("json-and-incident");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        setup_basic_sysroot(&sysroot, "node-sim-amd", "6.8.0-sim", "1800.0");

        let now_s = 1_796_544_000i64;
        let frames = vec![
            make_telemetry_frame(
                1,
                "11223344",
                10,
                now_s - 4,
                PROVIDER_NATIVE,
                Some(260_000),
                Some(6200),
            ),
            make_telemetry_frame(
                2,
                "11223344",
                12,
                now_s - 2,
                PROVIDER_NATIVE,
                Some(275_000),
                Some(6500),
            ),
        ];
        write_ring_frames(&state_dir.join("blackbox.ring"), &frames);

        // Save one incident to verify latest_incident mapping + SDC rendering
        let store = IncidentStore::new(state_dir.clone(), 10);
        let inc_id = store.allocate_incident_id(now_s - 60, "11223344");
        let inc = IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id: inc_id.clone(),
            kind: IncidentKind::BootCollect,
            created_at_s: now_s - 60,
            boot_id: "11223344".to_string(),
            prev_boot_id: Some("00112233".to_string()),
            host: HostSummary {
                hostname: "node-sim-amd".to_string(),
                kernel: "6.8.0-sim".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            verdict: Verdict {
                priority: VerdictPriority::P3,
                category: RebootCategory::KernelSoftwareFault,
                confidence: Confidence::Medium,
                summary: "Core kernel Oops with pointer corruption".to_string(),
                primary_evidence_ids: vec!["ev-1".to_string()],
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
            attribution: Some(AttributionAssessment {
                primary: AttributionClass::HardwareOcSuspected,
                confidence: Confidence::Medium,
                summary: "OC instability suspected".to_string(),
                scores: AttributionScores {
                    software_kernel: 20,
                    hardware_oc_suspected: 65,
                    hardware_stock_defect: 10,
                    external_ops: 0,
                },
                evidence: Vec::new(),
            }),
            software_faults: vec![SoftwareFaultRecord {
                kind: SoftwareFaultKind::KernelOopsBug,
                culprit_module: None,
                rip_symbol: Some("folio_batch_move_lru+0x12/0x90".to_string()),
                cpu_id: Some(4),
                task_comm: Some("worker".to_string()),
                source: "kdump".to_string(),
                raw_excerpt: "BUG: general protection fault".to_string(),
                suspected_hw_corruption: true,
                hw_corruption_reason: Some("non_canonical_single_bit_flip".to_string()),
                cr2_hex: None,
                rsp_hex: None,
            }],
            mca_faults: Vec::new(),
            oc_posture: Some(OcPosture {
                status: OcPostureStatus::Overclocked,
                signals: vec!["provider_oc_active".to_string()],
                spec_tdp_w: None,
                pl1_w: None,
                pl2_w: None,
                peak_observed_pkg_w: Some(275.0),
                mem_rated_mts: None,
                mem_configured_mts: None,
                base_freq_mhz: None,
                peak_observed_freq_mhz: None,
                provider_meta: None,
                power_baseline_observed: None,
            }),
            hardware_health: None,
            history_pattern: None,
            kernel_cmdline_flags: None,
            stale_kdump_ignored: Vec::new(),
            userspace_crashes: None,
            host_resources: None,
            collectors: BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        };
        store.save_incident(&inc, &[]).expect("save incident");

        let cfg = HwboxConfig {
            state_dir,
            run_dir: base.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock = MockClock::from_secs(now_s, 100);
        let opts = CheckOptions {
            json: true,
            strict: true,
            ..CheckOptions::default()
        };

        let exec = execute_check_with(&cfg, &sysfs, &clock, &opts);
        assert!(exec.report.strict_ok);
        assert_eq!(exec.exit_code, 0);

        let single_line = serde_json::to_string(&exec.report).expect("serialize CheckReportV1");
        assert!(
            !single_line.contains('\n'),
            "JSON output must be single-line"
        );
        let parsed: CheckReportV1 =
            serde_json::from_str(&single_line).expect("deserialize CheckReportV1");
        assert_eq!(parsed, exec.report);
        assert_eq!(parsed.schema_version, CHECK_REPORT_SCHEMA_VERSION);
        assert_eq!(parsed.hwbox_version, PRODUCT_VERSION);
        assert_eq!(parsed.last_frame_age_s, Some(2));
        let latest = parsed.latest_incident.as_ref().expect("latest_incident");
        assert_eq!(latest.incident_id, inc_id);
        assert_eq!(latest.priority, "P3");
        assert_eq!(latest.category, "kernel_software_fault");
        assert_eq!(latest.attribution.as_deref(), Some("hardware_oc_suspected"));
        assert_eq!(latest.oc_posture.as_deref(), Some("overclocked"));
        assert_eq!(latest.relative_dir, format!("incidents/{inc_id}"));

        let human = render_check_human(&exec, &opts);
        assert!(human.contains(&format!(
            "{inc_id} | P3 kernel_software_fault | attr=hardware_oc_suspected | oc=overclocked | sdc=yes(kernel) | Core kernel Oops with pointer corruption"
        )));

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn check_refuses_symlink_blackbox_ring() {
        let base = temp_dir("symlink-ring");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        setup_basic_sysroot(&sysroot, "node-sim-amd", "6.8.0-sim", "100.0");
        fs::create_dir_all(&state_dir).expect("mkdir state");

        let real_ring = base.join("real.ring");
        let f = make_telemetry_frame(
            1,
            "boot-sym",
            10,
            1_796_544_000,
            PROVIDER_NATIVE,
            Some(150_000),
            Some(2500),
        );
        write_ring_frames(&real_ring, &[f]);
        std::os::unix::fs::symlink(&real_ring, state_dir.join("blackbox.ring"))
            .expect("symlink ring");

        let cfg = HwboxConfig {
            state_dir,
            run_dir: base.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock = MockClock::from_secs(1_796_544_005, 100);
        let opts = CheckOptions {
            strict: true,
            ..CheckOptions::default()
        };

        let exec = execute_check_with(&cfg, &sysfs, &clock, &opts);
        assert!(!exec.report.ring_exists);
        assert_eq!(exec.report.ring_valid_frames, 0);
        assert!(!exec.report.strict_ok);
        assert_eq!(exec.exit_code, 2);
        let ring_chk = exec
            .report
            .doctor_checks
            .iter()
            .find(|c| c.name == "blackbox_ring")
            .expect("blackbox_ring doctor check");
        assert_eq!(ring_chk.status, "warn");
        assert!(ring_chk.detail.contains("symlink"));
        assert!(exec
            .ring_note
            .as_deref()
            .unwrap_or("")
            .contains("refused symlink"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn check_parses_history_flags_and_attaches_diagnostics_with_zero_exit_on_degraded() {
        let parsed = parse_check_args(&[
            "--json".to_string(),
            "--history".to_string(),
            "--since-boots".to_string(),
            "8".to_string(),
            "--since-days=21".to_string(),
            "--collector-timeout".to_string(),
            "3".to_string(),
            "--total-timeout=15000ms".to_string(),
        ])
        .expect("parse args")
        .expect("not help");
        assert!(parsed.opts.json);
        assert!(parsed.opts.diagnostics.history_included);
        assert_eq!(parsed.opts.diagnostics.since_boots, 8);
        assert_eq!(parsed.opts.diagnostics.since_days, 21);
        assert_eq!(parsed.opts.diagnostics.collector_timeout_ms, 3_000);
        assert_eq!(parsed.opts.diagnostics.total_timeout_ms, 15_000);

        let base = temp_dir("v070-history");
        let sysroot = base.join("sysroot");
        fs::create_dir_all(sysroot.join("proc")).unwrap();
        fs::create_dir_all(sysroot.join("hwbox_fixture/cmd")).unwrap();
        fs::write(
            sysroot.join("proc/meminfo"),
            "MemTotal: 33554432 kB\nMemAvailable: 25165824 kB\n",
        )
        .unwrap();
        fs::write(
            sysroot.join("hwbox_fixture/statvfs.json"),
            r#"{"root":{"path":"/","total_mib":200000,"avail_mib":150000}}"#,
        )
        .unwrap();
        fs::write(
            sysroot.join("hwbox_fixture/cmd/journalctl_list_boots.json"),
            r#"{"status":"permission_denied","detail":"EACCES journald"}"#,
        )
        .unwrap();

        let cfg = HwboxConfig {
            state_dir: base.join("state"),
            run_dir: base.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock = MockClock::from_secs(1_797_307_200, 0);
        let opts = CheckOptions {
            json: true,
            diagnostics: DiagnosticsOptions {
                history_included: true,
                ..DiagnosticsOptions::default()
            },
            ..CheckOptions::default()
        };
        let exec = execute_check_with(&cfg, &sysfs, &clock, &opts);
        assert_eq!(
            exec.exit_code, 0,
            "degraded collector must not fail check exit code"
        );
        let hr = exec.report.host_resources.as_ref().expect("host_resources");
        assert_eq!(hr.avail_mem_mib, 24_576);
        assert_eq!(hr.avail_disk_mib, 150_000);
        assert_eq!(exec.report.collectors.len(), 18);
        assert_eq!(
            exec.report.collectors["journald_history"].status,
            hwbox_proto::diagnostics::CollectorHealthStatus::PermissionDenied
        );
        assert!(
            !cfg.state_dir.exists(),
            "check must remain strictly read-only"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
