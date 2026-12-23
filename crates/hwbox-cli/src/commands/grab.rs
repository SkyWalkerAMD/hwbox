//! `hwbox grab` subcommand: one-command unified flat single-layer support capture
//! (live snapshot + recent incidents + full blackbox ring + pure-Rust wtmp boot history
//! + compact terminal diagnostic card) with safe-by-default redaction and zero-PSK guarantee.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;

use hwbox_decode::wtmp::{parse_wtmp_binary, WtmpRecord, UT_BOOT_TIME, UT_RUN_LVL};
use hwbox_os::fs_atomic::write_file_atomic_mode;
use hwbox_os::pstore_kdump::read_wtmp_bytes;
use hwbox_os::sysfs::RealSysfs;
use hwbox_os::{Clock, SysfsAccess, SystemClock};
use hwbox_proto::collector_filter::CollectorFilter;
use hwbox_proto::context::{redact_batch_context, BatchContextV1};
use hwbox_proto::diagnostics::{
    CollectorHealth, DiagnosticsOptions, MAX_COLLECTOR_TIMEOUT_MS, MAX_TOTAL_TIMEOUT_MS,
    MIN_COLLECTOR_TIMEOUT_MS, MIN_TOTAL_TIMEOUT_MS,
};
use hwbox_proto::hash::sha256_hex;
use hwbox_proto::neutral::{
    is_safe_archive_member_path, neutral_config_header, neutral_default_filename_ext,
    neutral_redaction_notice_header, neutral_summary_title, scrub_brand_tokens_for_neutral_mode,
    scrub_json_for_neutral_mode, validate_neutral_root,
};
use hwbox_proto::redact_net::{redact_network_json, redact_network_text};
use hwbox_proto::report::{
    BundleIndexEntry, GrabManifestV1, GrabResultV1, HistoryPattern, IncidentReport, LiveSnapshotV1,
    GRAB_MANIFEST_SCHEMA_VERSION,
};
use hwbox_proto::truncation::{parse_max_archive_bytes, TruncationReportV1};
use hwbox_proto::PRODUCT_VERSION;
use serde_json::Value;

use crate::archive_budget::{enforce_archive_budget, BudgetError};
use crate::archive_writer::{build_deterministic_archive, ArchiveFormat};
use crate::commands::analyze::{
    decode_valid_frames_from_bytes, format_duration_human, format_kernel_cmdline_flags,
    format_software_fault_line, format_userspace_crashes_line,
};
use crate::commands::bundle::{
    append_common_support_entries_with_net, append_full_ring_entries_with_net,
    append_incident_entries_with_options, capture_live_bundle_data_filtered,
    collect_doctor_warnings, extra_hostnames_for_redaction, format_blackbox_tail_block,
    harvest_incident_binary_serials, incident_sdc_label, load_full_ring_if_requested,
    load_incident_bundle_input, redact_json_recursive, redact_text_lines,
    reject_symlink_dir_and_ancestors, reject_symlink_output_and_parent, render_live_summary,
    sanitize_single_line, LiveCaptureBundleData, LoadedIncidentBundleInput, RedactionContext,
    MAX_LAST_N,
};
use crate::commands::collect::{read_boot_id, run_collect_with_diagnostics, CollectOutcome};
use crate::commands::doctor::DoctorCheck;
use crate::commands::wizard;
use crate::config::HwboxConfig;
use crate::context_ingest::{
    load_context_from_arg, render_context_json_bytes, render_context_summary_lines,
};
use crate::diagnosis_export::{
    extract_telemetry_rows, render_diagnosis_md, render_telemetry_tail_csv, ReportLang,
};
use crate::forensics::{
    parse_collectors_arg, parse_since_boots, parse_since_days, parse_since_utc, parse_timeout_ms,
    parse_until_utc, run_diagnostics_with_clock, validate_time_window_bounds,
};
use crate::report_html::render_report_html;
use crate::store::{format_utc_iso8601, format_utc_timestamp, IncidentStore};

const MAX_WTMP_BOOT_HISTORY_RECORDS: usize = 15;
const MAX_GRAB_HOST_COMPONENT_LEN: usize = 48;
const MAX_CARD_INCIDENTS: usize = 5;
const MAX_CARD_DOCTOR_WARNINGS: usize = 5;

/// Execution options for `execute_grab_with`.
#[derive(Debug, Clone, Default)]
pub struct GrabOptions {
    pub out_path: Option<PathBuf>,
    /// Explicit `--last <0..=10>`; when `None`, falls back to `cfg.bundle.default_last`.
    pub last_n: Option<usize>,
    /// Override `cfg.bundle.default_full_ring` to `false`.
    pub no_full_ring: bool,
    /// Strict read-only mode: never triggers `collect` or mutates `state_dir`.
    pub no_collect: bool,
    /// Explicit `--redact` (`Some(true)`) or `--raw-id` / `--raw` (`Some(false)`); when `None`,
    /// prompts interactively on TTY (unless `--yes`/`--json`/`--quiet`), else falls back to
    /// `cfg.bundle.default_redact`.
    pub redact: Option<bool>,
    /// Opt-in MAC/IPv4/IPv6 redaction (`--redact-net`; OR'd with `cfg.bundle.default_redact_net`).
    pub redact_net: bool,
    /// Optional human-readable report language (`--lang <zh|en>`); when `None`, falls back to
    /// `cfg.bundle.default_lang`.
    pub lang: Option<ReportLang>,
    /// Skip interactive redact prompt (`-y`, `--yes`).
    pub yes: bool,
    /// Explicit archive format (`--format <tar.gz|tgz|zip>`). When `None`, inferred from
    /// `-o` extension, else `cfg.bundle.default_format`.
    pub format: Option<ArchiveFormat>,
    /// Fast triage capture (`--fast`): selects the built-in `fast` collector group.
    pub fast: bool,
    /// Explicit full 18-collector capture (`--full`) with `history_included = true` and
    /// `full_ring = true` (unless overridden by `--no-full-ring` / `--no-history`).
    pub full: bool,
    /// Explicit opt-out of 4A default history (`--no-history`).
    pub no_history: bool,
    pub quiet: bool,
    pub json: bool,
    pub diagnostics: DiagnosticsOptions,
    /// Optional compressed archive byte ceiling (`--max-archive-bytes`).
    /// When `None`, falls back to `cfg.bundle.default_max_archive_bytes` (default 16 MiB).
    pub max_archive_bytes: Option<u64>,
    /// Optional validated single-segment neutral root directory (`--neutral-root <name>`).
    pub neutral_root: Option<String>,
    /// Optional sanitized stress-batch context (`--context-json` / `--correlation-id`).
    pub context: Option<BatchContextV1>,
}

/// Complete structured result returned by `execute_grab_with`.
#[derive(Debug, Clone)]
pub struct GrabOutcome {
    pub result: GrabResultV1,
    #[allow(dead_code)]
    pub manifest: GrabManifestV1,
    pub terminal_card: String,
    pub collectors: BTreeMap<String, CollectorHealth>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
struct ParsedGrabArgs {
    opts: GrabOptions,
    config_path: Option<PathBuf>,
    state_dir: Option<PathBuf>,
}

const GRAB_USAGE: &str =
    "Usage: hwbox grab (aliases: pack, log) [-o|--out <out.tar.gz|out.zip>] [--format <tar.gz|tgz|zip>]\n\
                          \x20                 [--fast | --full] [--last <0..10>] [--no-full-ring] [--no-collect]\n\
                          \x20                 [--redact | --raw-id | --raw] [--redact-net] [--lang <zh|en>] [-y | --yes]\n\
                          \x20                 [--history | --include-pre-install | --no-history]\n\
                          \x20                 [--since-boots <1..50>] [--since-days <1..365>]\n\
                          \x20                 [--since-utc <RFC3339>] [--until-utc <RFC3339>]\n\
                          \x20                 [--collectors <LIST>] [--max-archive-bytes <SIZE>]\n\
                          \x20                 [--neutral-root <NAME>] [--context-json <PATH|JSON>]\n\
                          \x20                 [--correlation-id <ID>]\n\
                          \x20                 [--collector-timeout <sec|Ns|Nms>] [--total-timeout <sec|Ns|Nms>]\n\
                          \x20                 [-q | --quiet] [--json] [--config PATH] [--state-dir DIR]\n";

pub(crate) fn parse_grab_last_n(raw: &str) -> Result<usize, String> {
    let n = raw
        .trim()
        .parse::<usize>()
        .map_err(|_| format!("invalid --last value '{raw}' (expected integer 0..={MAX_LAST_N})"))?;
    if n > MAX_LAST_N {
        return Err(format!(
            "--last must be between 0 and {MAX_LAST_N} (got {n})"
        ));
    }
    Ok(n)
}

fn parse_grab_args(args: &[String]) -> Result<Option<ParsedGrabArgs>, String> {
    let mut out_path: Option<PathBuf> = None;
    let mut last_n: Option<usize> = None;
    let mut no_full_ring = false;
    let mut no_collect = false;
    let mut redact_flag = false;
    let mut raw_id_flag = false;
    let mut raw_id_explicit = false;
    let mut raw_alias_used = false;
    let mut redact_net = false;
    let mut lang: Option<ReportLang> = None;
    let mut yes = false;
    let mut format: Option<ArchiveFormat> = None;
    let mut fast = false;
    let mut full = false;
    let mut history_flag = false;
    let mut no_history = false;
    let mut explicit_collectors = false;
    let mut quiet = false;
    let mut json = false;
    let mut config_path: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut diagnostics = DiagnosticsOptions::default();
    let mut max_archive_bytes: Option<u64> = None;
    let mut neutral_root: Option<String> = None;
    let mut context_json_arg: Option<String> = None;
    let mut correlation_id_arg: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            return Ok(None);
        }
        if arg == "--no-full-ring" {
            no_full_ring = true;
        } else if arg == "--no-collect" {
            no_collect = true;
        } else if arg == "--redact" {
            redact_flag = true;
        } else if arg == "--redact-net" {
            redact_net = true;
        } else if let Some(val) = arg.strip_prefix("--lang=") {
            lang = Some(ReportLang::parse(val)?);
        } else if arg == "--lang" {
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                "invalid --lang: invalid_lang: --lang requires <zh|en>".to_string()
            })?;
            lang = Some(ReportLang::parse(val)?);
        } else if arg == "--raw-id" {
            raw_id_flag = true;
            raw_id_explicit = true;
        } else if arg == "--raw" {
            raw_id_flag = true;
            raw_alias_used = true;
        } else if arg == "-y" || arg == "--yes" {
            yes = true;
        } else if arg == "--fast" {
            fast = true;
        } else if arg == "--full" {
            full = true;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = Some(ArchiveFormat::parse(val)?);
        } else if arg == "--format" {
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                "invalid --format: invalid_archive_format: --format requires <tar.gz|tgz|zip>"
                    .to_string()
            })?;
            format = Some(ArchiveFormat::parse(val)?);
        } else if arg == "-q" || arg == "--quiet" {
            quiet = true;
        } else if arg == "--json" {
            json = true;
        } else if arg == "--history" || arg == "--include-pre-install" {
            history_flag = true;
        } else if arg == "--no-history" {
            no_history = true;
        } else if let Some(val) = arg.strip_prefix("--since-boots=") {
            diagnostics.since_boots = parse_since_boots(val)?;
        } else if arg == "--since-boots" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--since-boots requires <1..50>".to_string())?;
            diagnostics.since_boots = parse_since_boots(val)?;
        } else if let Some(val) = arg.strip_prefix("--since-days=") {
            diagnostics.since_days = parse_since_days(val)?;
        } else if arg == "--since-days" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--since-days requires <1..365>".to_string())?;
            diagnostics.since_days = parse_since_days(val)?;
        } else if let Some(val) = arg.strip_prefix("--since-utc=") {
            diagnostics.since_utc_s = Some(parse_since_utc(val)?);
        } else if arg == "--since-utc" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--since-utc requires an RFC3339 UTC timestamp".to_string())?;
            diagnostics.since_utc_s = Some(parse_since_utc(val)?);
        } else if let Some(val) = arg.strip_prefix("--until-utc=") {
            diagnostics.until_utc_s = Some(parse_until_utc(val)?);
        } else if arg == "--until-utc" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--until-utc requires an RFC3339 UTC timestamp".to_string())?;
            diagnostics.until_utc_s = Some(parse_until_utc(val)?);
        } else if let Some(val) = arg.strip_prefix("--collectors=") {
            diagnostics.collector_filter = Some(parse_collectors_arg(val)?);
            explicit_collectors = true;
        } else if arg == "--collectors" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--collectors requires a comma-separated list".to_string())?;
            diagnostics.collector_filter = Some(parse_collectors_arg(val)?);
            explicit_collectors = true;
        } else if let Some(val) = arg.strip_prefix("--max-archive-bytes=") {
            max_archive_bytes = Some(parse_max_archive_bytes(val)?);
        } else if arg == "--max-archive-bytes" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--max-archive-bytes requires a byte size (e.g. 10M)".to_string())?;
            max_archive_bytes = Some(parse_max_archive_bytes(val)?);
        } else if let Some(val) = arg.strip_prefix("--neutral-root=") {
            neutral_root = Some(validate_neutral_root(val)?);
        } else if arg == "--neutral-root" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--neutral-root requires a safe single-segment name".to_string())?;
            neutral_root = Some(validate_neutral_root(val)?);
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
            diagnostics.collector_timeout_ms = parse_timeout_ms(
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
            diagnostics.collector_timeout_ms = parse_timeout_ms(
                val,
                MIN_COLLECTOR_TIMEOUT_MS,
                MAX_COLLECTOR_TIMEOUT_MS,
                "--collector-timeout",
            )?;
        } else if let Some(val) = arg.strip_prefix("--total-timeout=") {
            diagnostics.total_timeout_ms = parse_timeout_ms(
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
            diagnostics.total_timeout_ms = parse_timeout_ms(
                val,
                MIN_TOTAL_TIMEOUT_MS,
                MAX_TOTAL_TIMEOUT_MS,
                "--total-timeout",
            )?;
        } else if let Some(val) = arg.strip_prefix("--output=") {
            if val.trim().is_empty() {
                return Err("--output requires a non-empty <PATH>".to_string());
            }
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            if val.trim().is_empty() {
                return Err("--out requires a non-empty <PATH>".to_string());
            }
            out_path = Some(PathBuf::from(val));
        } else if arg == "-o" || arg == "--out" || arg == "--output" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| format!("{arg} requires <PATH>"))?;
            if val.trim().is_empty() {
                return Err(format!("{arg} requires a non-empty <PATH>"));
            }
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--last=") {
            last_n = Some(parse_grab_last_n(val)?);
        } else if arg == "--last" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| format!("--last requires <0..{MAX_LAST_N}>"))?;
            last_n = Some(parse_grab_last_n(val)?);
        } else if let Some(val) = arg.strip_prefix("--config=") {
            if val.trim().is_empty() {
                return Err("--config requires a non-empty <PATH>".to_string());
            }
            config_path = Some(PathBuf::from(val));
        } else if arg == "--config" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--config requires <PATH>".to_string())?;
            if val.trim().is_empty() {
                return Err("--config requires a non-empty <PATH>".to_string());
            }
            config_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--state-dir=") {
            if val.trim().is_empty() {
                return Err("--state-dir requires a non-empty <DIR>".to_string());
            }
            state_dir = Some(PathBuf::from(val));
        } else if arg == "--state-dir" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--state-dir requires <DIR>".to_string())?;
            if val.trim().is_empty() {
                return Err("--state-dir requires a non-empty <DIR>".to_string());
            }
            state_dir = Some(PathBuf::from(val));
        } else if arg.starts_with('-') {
            return Err(format!("unknown option '{arg}' for grab"));
        } else {
            return Err(format!("unexpected positional argument '{arg}' for grab"));
        }
        i += 1;
    }

    if redact_flag && raw_id_flag {
        if raw_alias_used && !raw_id_explicit {
            return Err("--redact and --raw are mutually exclusive".to_string());
        }
        return Err("--redact and --raw-id are mutually exclusive".to_string());
    }
    if fast && full {
        return Err("--fast and --full are mutually exclusive".to_string());
    }
    if fast && explicit_collectors {
        return Err("--fast and --collectors are mutually exclusive".to_string());
    }
    if full && explicit_collectors {
        return Err("--full and --collectors are mutually exclusive".to_string());
    }
    if history_flag && no_history {
        return Err("--history and --no-history are mutually exclusive".to_string());
    }

    // 4A default: history is enabled unless `--no-history` is explicitly supplied.
    diagnostics.history_included = !no_history;
    if fast {
        // Reuses `BUILTIN_COLLECTOR_GROUPS` entry `("fast", FAST_GROUP_COLLECTORS)`.
        diagnostics.collector_filter = Some(CollectorFilter::parse("fast")?);
    }

    validate_time_window_bounds(diagnostics.since_utc_s, diagnostics.until_utc_s)?;
    let context =
        load_context_from_arg(context_json_arg.as_deref(), correlation_id_arg.as_deref())?;
    diagnostics.context = context.clone();

    let redact = if redact_flag {
        Some(true)
    } else if raw_id_flag {
        Some(false)
    } else {
        None
    };

    Ok(Some(ParsedGrabArgs {
        opts: GrabOptions {
            out_path,
            last_n,
            no_full_ring,
            no_collect,
            redact,
            redact_net,
            lang,
            yes,
            format,
            fast,
            full,
            no_history,
            quiet,
            json,
            diagnostics,
            max_archive_bytes,
            neutral_root,
            context,
        },
        config_path,
        state_dir,
    }))
}

/// CLI entry point for `hwbox grab`.
pub fn run(args: &[String]) -> i32 {
    let sysfs = RealSysfs::from_env();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let mut stdin = io::stdin().lock();
    run_with_deps(
        args,
        &sysfs,
        clock,
        &mut stdout,
        &mut stderr,
        Some(&mut stdin),
        None,
    )
}

/// Public writer-injected entry point for `wizard.rs` and tests; never reads stdin unexpectedly.
pub fn run_with_io<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> i32 {
    let sysfs = RealSysfs::from_env();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    run_with_deps(args, &sysfs, clock, stdout, stderr, None, None)
}

/// Writer- and reader-injected entry point allowing deterministic prompt testing.
#[allow(dead_code)]
pub fn run_with_io_and_input<R: BufRead, W1: Write, W2: Write>(
    args: &[String],
    reader: &mut R,
    stdout: &mut W1,
    stderr: &mut W2,
) -> i32 {
    let sysfs = RealSysfs::from_env();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    run_with_deps(args, &sysfs, clock, stdout, stderr, Some(reader), None)
}

fn write_stdout_ignoring_epipe(stdout: &mut dyn Write, text: &str) -> i32 {
    if let Err(e) = write!(stdout, "{text}") {
        if e.kind() != ErrorKind::BrokenPipe {
            return 1;
        }
    }
    0
}

fn run_with_deps(
    args: &[String],
    sysfs: &RealSysfs,
    clock: Arc<dyn Clock>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    prompt_reader: Option<&mut dyn BufRead>,
    interactive_override: Option<bool>,
) -> i32 {
    let mut parsed = match parse_grab_args(args) {
        Ok(Some(p)) => p,
        Ok(None) => return write_stdout_ignoring_epipe(stdout, GRAB_USAGE),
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

    if let Some(reader) = prompt_reader {
        let should_prompt = parsed.opts.redact.is_none()
            && !parsed.opts.yes
            && !parsed.opts.json
            && !parsed.opts.quiet
            && interactive_override.unwrap_or_else(wizard::is_interactive);
        if should_prompt {
            match wizard::prompt_redact_choice(reader, stderr, cfg.bundle.default_redact) {
                Ok(Some(choice)) => {
                    parsed.opts.redact = Some(choice);
                }
                Ok(None) => {
                    let _ = writeln!(stderr, "aborted: no archive written");
                    return 0;
                }
                Err(msg) => {
                    if msg.to_ascii_lowercase().contains("interrupted") {
                        let _ = writeln!(stderr, "aborted: interrupted (no archive written)");
                        return 130;
                    }
                    let _ = writeln!(stderr, "error: {msg}");
                    return 1;
                }
            }
        }
    }

    let cfg_default_format =
        ArchiveFormat::parse(&cfg.bundle.default_format).unwrap_or(ArchiveFormat::TarGz);
    let (resolved_format, format_conflict) = ArchiveFormat::resolve(
        parsed.opts.format,
        parsed.opts.out_path.as_deref(),
        cfg_default_format,
    );

    match execute_grab_with(&cfg, sysfs, clock, &parsed.opts) {
        Ok(outcome) => {
            if format_conflict && !parsed.opts.json && !parsed.opts.quiet {
                if let Some(ref out_p) = parsed.opts.out_path {
                    let _ = writeln!(
                        stderr,
                        "warning: --format {} overrides output extension on {}",
                        resolved_format.as_str(),
                        out_p.display()
                    );
                }
            }
            if parsed.opts.json {
                let line = match format_grab_result_json(&outcome.result) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = writeln!(stderr, "error: {e}");
                        return 1;
                    }
                };
                write_stdout_ignoring_epipe(stdout, &format!("{line}\n"))
            } else if parsed.opts.quiet {
                let quiet_out = format_quiet_output(&outcome.result);
                write_stdout_ignoring_epipe(stdout, &quiet_out)
            } else {
                write_stdout_ignoring_epipe(stdout, &outcome.terminal_card)
            }
        }
        Err(e) => {
            let _ = writeln!(stderr, "error: {e}");
            1
        }
    }
}

pub(crate) fn format_grab_result_json(result: &GrabResultV1) -> Result<String, String> {
    serde_json::to_string(result).map_err(|e| format!("failed to serialize GrabResultV1 JSON: {e}"))
}

fn format_quiet_output(result: &GrabResultV1) -> String {
    format!(
        "bundle created: {}\n  size:    {} bytes\n  sha256:  {}\n",
        result.output_path, result.size_bytes, result.sha256
    )
}

fn sanitize_grab_hostname(raw: &str) -> String {
    let mut cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }
    let trimmed = cleaned.trim_matches('.');
    let capped: String = trimmed.chars().take(MAX_GRAB_HOST_COMPONENT_LEN).collect();
    let final_str = capped.trim_matches('.');
    if final_str.is_empty() || !final_str.chars().any(|c| c.is_ascii_alphanumeric()) {
        "host".to_string()
    } else {
        final_str.to_string()
    }
}

fn default_grab_filename(hostname: &str, ts_compact: &str, redact: bool, ext: &str) -> String {
    if redact {
        format!("hwbox-grab-{ts_compact}.{ext}")
    } else {
        let safe_host = sanitize_grab_hostname(hostname);
        format!("hwbox-grab-{safe_host}-{ts_compact}.{ext}")
    }
}

fn resolve_default_output_dir(configured: &str) -> PathBuf {
    let trimmed = configured.trim();
    #[cfg(not(unix))]
    {
        if trimmed == "/tmp" {
            return std::env::temp_dir();
        }
    }
    PathBuf::from(trimmed)
}

fn push_unique_warning(warnings: &mut Vec<String>, msg: String) {
    if !warnings.iter().any(|existing| existing == &msg) {
        warnings.push(msg);
    }
}

fn has_prior_state_or_crash_evidence(
    cfg: &HwboxConfig,
    store: &IncidentStore,
    sysfs: &RealSysfs,
    last_boot_id: Option<&str>,
) -> bool {
    if last_boot_id.is_some() {
        return true;
    }
    let ring_path = cfg.state_dir.join("blackbox.ring");
    let has_ring = fs::symlink_metadata(&ring_path)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        .unwrap_or(false);
    if has_ring {
        return true;
    }
    if !store.list_incidents().unwrap_or_default().is_empty() {
        return true;
    }
    if sysfs
        .list_dir("sys/fs/pstore")
        .map(|v| !v.is_empty())
        .unwrap_or(false)
    {
        return true;
    }
    if sysfs
        .list_dir("var/crash")
        .map(|v| !v.is_empty())
        .unwrap_or(false)
    {
        return true;
    }
    sysfs.exists("sys/firmware/acpi/tables/BERT")
}

fn describe_wtmp_record_type(rec: &WtmpRecord) -> String {
    if rec.ut_type == UT_BOOT_TIME || rec.ut_user == "reboot" {
        "boot".to_string()
    } else if rec.ut_type == UT_RUN_LVL {
        if rec.ut_user == "shutdown" {
            "shutdown".to_string()
        } else {
            "runlevel".to_string()
        }
    } else {
        format!("type({})", rec.ut_type)
    }
}

fn is_wtmp_lifecycle_record(rec: &WtmpRecord) -> bool {
    rec.ut_type == UT_BOOT_TIME
        || rec.ut_type == UT_RUN_LVL
        || rec.ut_user == "reboot"
        || rec.ut_user == "shutdown"
}

fn build_boot_history_text(
    sysfs: &RealSysfs,
    redact: bool,
    redact_ctx: &RedactionContext,
) -> Option<String> {
    let raw_bytes = read_wtmp_bytes(sysfs).ok()?;
    let summary = parse_wtmp_binary(&raw_bytes);
    // Filter strictly to lifecycle records (boot/shutdown/runlevel) and NEVER fall back to
    // USER_PROCESS login entries, so post-logrotate wtmp cannot leak SSH usernames.
    let lifecycle: Vec<&WtmpRecord> = summary
        .records
        .iter()
        .filter(|r| is_wtmp_lifecycle_record(r))
        .collect();
    if lifecycle.is_empty() {
        return None;
    }
    let start = lifecycle
        .len()
        .saturating_sub(MAX_WTMP_BOOT_HISTORY_RECORDS);
    let recent = &lifecycle[start..];

    let mut out = String::new();
    out.push_str(&format!(
        "=== BOOT HISTORY (/var/log/wtmp, latest {} record(s)) ===\n",
        recent.len()
    ));
    out.push_str(&format!(
        "Graceful Shutdown Before Boot: {}\n",
        summary.graceful_shutdown_before_boot
    ));
    out.push_str("Timestamp (UTC)      | Type     | User         | Line         | Host\n");
    out.push_str(
        "---------------------+----------+--------------+--------------+----------------\n",
    );
    for rec in recent {
        let ts = if rec.tv_sec > 0 {
            format_utc_iso8601(i64::from(rec.tv_sec))
        } else {
            "unknown".to_string()
        };
        let kind = describe_wtmp_record_type(rec);
        let user = if rec.ut_user.trim().is_empty() {
            "-"
        } else if redact && !matches!(rec.ut_user.as_str(), "reboot" | "shutdown" | "runlevel") {
            "REDACTED-USER"
        } else {
            rec.ut_user.as_str()
        };
        let line = if rec.ut_line.trim().is_empty() {
            "-"
        } else {
            rec.ut_line.as_str()
        };
        let host = if rec.ut_host.trim().is_empty() {
            "-"
        } else if redact {
            "REDACTED-HOST"
        } else {
            rec.ut_host.as_str()
        };
        out.push_str(&format!(
            "{ts:<20} | {kind:<8} | {user:<12} | {line:<12} | {host}\n"
        ));
    }

    if redact {
        Some(redact_text_lines(&out, redact_ctx))
    } else {
        Some(out)
    }
}

#[allow(clippy::too_many_arguments)]
fn render_grab_summary(
    archive_root: &str,
    live: &LiveCaptureBundleData,
    manifest: &GrabManifestV1,
    table_rows: &[String],
    sdc_incident_count: usize,
    newest_history_pattern: Option<&HistoryPattern>,
    doc_warnings: &[&DoctorCheck],
    redact: bool,
) -> String {
    let mut out = String::new();
    let display_host = if redact {
        "REDACTED-HOST"
    } else {
        live.snapshot.host.hostname.as_str()
    };

    // Section 1: Host & Capture
    out.push_str("=== [1/5] HOST & CAPTURE ===\n");
    out.push_str(&format!("Archive Root:    {archive_root}\n"));
    out.push_str(&format!(
        "Captured:        {}\n",
        live.snapshot.captured_at_utc
    ));
    out.push_str(&format!("Version:         {PRODUCT_VERSION}\n"));
    out.push_str(&format!(
        "Host:            {display_host} (kernel={}, arch={}, lockdown={}, secure_boot={})\n",
        live.snapshot.host.kernel,
        live.snapshot.host.arch,
        live.snapshot.host.lockdown,
        match live.snapshot.host.secure_boot {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "unknown",
        }
    ));
    out.push_str(&format!("Boot ID:         {}\n", live.snapshot.boot_id));
    match live.snapshot.uptime_s {
        Some(up) => out.push_str(&format!(
            "Uptime:          {} ({up}s)\n",
            format_duration_human(up as i64)
        )),
        None => out.push_str("Uptime:          unavailable\n"),
    }
    out.push_str(&format!(
        "Capture Options: redacted={}, no_collect={}, requested_last={}, full_ring={}, boot_history={}\n",
        manifest.redacted,
        manifest.no_collect,
        manifest.requested_last,
        manifest.full_ring_included,
        manifest.boot_history_included
    ));
    if let Some(ref prov) = live.active_provider {
        let st = live.provider_state.as_deref().unwrap_or("unknown");
        out.push_str(&format!("Active Provider: {prov} (state={st})\n"));
    } else {
        out.push_str("Active Provider: unavailable\n");
    }
    if let Some(ref cmd) = live.snapshot.kernel_cmdline_flags {
        if cmd.has_diagnostic_flags() {
            out.push_str(&format!(
                "Kernel Cmdline:  {}\n",
                format_kernel_cmdline_flags(cmd)
            ));
        }
    }

    // Section 2: Recent Incidents
    out.push_str("\n=== [2/5] RECENT INCIDENTS ===\n");
    if table_rows.is_empty() {
        out.push_str("none recorded\n");
    } else {
        out.push_str(
            "Seq | Incident ID | Boot ID | Verdict | Attribution | OC Posture | SDC | Summary\n",
        );
        out.push_str(
            "----+-------------+---------+---------+-------------+------------+-----+--------\n",
        );
        for row in table_rows {
            out.push_str(row);
        }
        out.push_str(&format!(
            "Bundled Incidents: {} (requested <= {}, suspected_hw_sdc={sdc_incident_count})\n",
            manifest.incident_count, manifest.requested_last
        ));
        if let Some(hp) = newest_history_pattern {
            if hp.examined_incidents > 0 {
                out.push_str(&format!("History Pattern:   {}\n", hp.summary));
            }
        }
    }

    // Section 3: Live Snapshot & SDC
    out.push_str("\n=== [3/5] LIVE SNAPSHOT & SDC ===\n");
    match live.live_kmsg_tail.as_deref().map(str::len) {
        Some(n) => out.push_str(&format!("Live Kmsg Tail:  captured ({n} bytes)\n")),
        None => out.push_str("Live Kmsg Tail:  unavailable\n"),
    }
    match live.mcelog_tail.as_deref().map(str::len) {
        Some(n) => out.push_str(&format!("Mcelog Tail:     captured ({n} bytes)\n")),
        None => out.push_str("Mcelog Tail:     unavailable\n"),
    }
    if let Some(ref oc) = live.snapshot.oc_posture {
        let signals_str = if oc.signals.is_empty() {
            "none".to_string()
        } else {
            oc.signals.join(", ")
        };
        out.push_str(&format!(
            "OC Posture:      {} (signals={signals_str})\n",
            oc.status.as_str()
        ));
    } else {
        out.push_str("OC Posture:      unavailable\n");
    }
    if let Some(ref hh) = live.snapshot.hardware_health {
        out.push_str(&format!("Hardware Health: {}\n", hh.summary_line));
    } else {
        out.push_str("Hardware Health: unavailable\n");
    }
    if live.snapshot.software_faults.is_empty() {
        out.push_str("Software Faults: none\n");
    } else {
        out.push_str(&format!(
            "Software Faults: {} record(s)\n",
            live.snapshot.software_faults.len()
        ));
        for sw in live.snapshot.software_faults.iter().take(5) {
            out.push_str(&format_software_fault_line(sw));
        }
    }
    if live.snapshot.mca_faults.is_empty() {
        out.push_str("MCA Faults:      none\n");
    } else {
        out.push_str(&format!(
            "MCA Faults:      {} record(s)\n",
            live.snapshot.mca_faults.len()
        ));
        for mca in live.snapshot.mca_faults.iter().take(5) {
            let sev = if mca.uncorrected { "UE" } else { "CE" };
            out.push_str(&format!(
                "  - [{}|{}] {} ({})\n",
                mca.domain.as_str(),
                sev,
                mca.vendor,
                mca.source
            ));
        }
    }
    if let Some(ref u) = live.snapshot.userspace_crashes {
        if u.total_crashes > 0 {
            out.push_str(&format_userspace_crashes_line(u));
        } else {
            out.push_str("Userspace Crashes: none\n");
        }
    } else {
        out.push_str("Userspace Crashes: none\n");
    }

    // Section 4: Live Blackbox Tail
    out.push_str("\n=== [4/5] LIVE BLACKBOX TAIL ===\n");
    if let Some(ref bts) = live.snapshot.blackbox_tail {
        out.push_str(&format_blackbox_tail_block(bts, live.idle_poll_applied));
        if live.live_tail_ring_frames > 0 {
            out.push_str(&format!(
                "Live Tail Ring:  {} frame(s) captured in live/raw/blackbox_live_tail.ring\n",
                live.live_tail_ring_frames
            ));
        }
    } else {
        out.push_str("unavailable (no current-boot frames in blackbox.ring)\n");
    }

    // Section 5: Doctor Warnings & Notes
    out.push_str("\n=== [5/5] DOCTOR WARNINGS & NOTES ===\n");
    if doc_warnings.is_empty() {
        out.push_str("Doctor Warnings: none\n");
    } else {
        out.push_str(&format!("Doctor Warnings: {}\n", doc_warnings.len()));
        for w in doc_warnings {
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
    if manifest.warnings.is_empty() {
        out.push_str("Capture Notes:   none\n");
    } else {
        out.push_str(&format!(
            "Capture Notes:   {}\n",
            manifest.warnings.join(", ")
        ));
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn render_terminal_card(
    live: &LiveCaptureBundleData,
    manifest: &GrabManifestV1,
    result: &GrabResultV1,
    doc_warnings: &[&DoctorCheck],
    archive_format: ArchiveFormat,
    redact: bool,
    redact_net: bool,
    is_neutral: bool,
    redact_ctx: &RedactionContext,
) -> String {
    let mut body = String::new();
    let display_host = if redact {
        "REDACTED-HOST"
    } else {
        live.snapshot.host.hostname.as_str()
    };
    let uptime_str = live
        .snapshot
        .uptime_s
        .map(|u| format_duration_human(u as i64))
        .unwrap_or_else(|| "unknown".to_string());

    if is_neutral {
        body.push_str(&format!("=== DIAGNOSTIC BUNDLE (v{PRODUCT_VERSION}) ===\n"));
    } else {
        body.push_str(&format!("=== HWBOX GRAB (v{PRODUCT_VERSION}) ===\n"));
    }
    body.push_str(&format!(
        "Host:             {display_host} (kernel={}, uptime={uptime_str})\n",
        live.snapshot.host.kernel
    ));
    body.push_str(&format!(
        "Captured:         {} (redact={}, no_collect={})\n",
        manifest.captured_at_utc, manifest.redacted, manifest.no_collect
    ));

    if manifest.incidents.is_empty() {
        body.push_str(&format!(
            "Recent Incidents: none recorded (requested <= {})\n",
            manifest.requested_last
        ));
    } else {
        body.push_str(&format!(
            "Recent Incidents: {} bundled (requested <= {})\n",
            manifest.incident_count, manifest.requested_last
        ));
        for (idx, inc) in manifest
            .incidents
            .iter()
            .take(MAX_CARD_INCIDENTS)
            .enumerate()
        {
            let attr = inc.attribution.as_deref().unwrap_or("-");
            let oc = inc.oc_posture.as_deref().unwrap_or("-");
            body.push_str(&format!(
                "  #{} {} | {} {} | attr={attr} | oc={oc}\n",
                idx + 1,
                inc.incident_id,
                inc.priority,
                inc.category
            ));
        }
        if manifest.incidents.len() > MAX_CARD_INCIDENTS {
            body.push_str(&format!(
                "  ... (+{} more in GRAB_SUMMARY.txt)\n",
                manifest.incidents.len() - MAX_CARD_INCIDENTS
            ));
        }
    }

    body.push_str("Live Telemetry:\n");
    let prov_str = match (&live.active_provider, &live.provider_state) {
        (Some(p), Some(s)) => format!("{p} (state={s})"),
        (Some(p), None) => p.clone(),
        _ => "unavailable".to_string(),
    };
    let ring_str = if manifest.full_ring_included {
        "included"
    } else {
        "absent/skipped"
    };
    let boot_hist_str = if manifest.boot_history_included {
        "included"
    } else {
        "unavailable"
    };
    body.push_str(&format!(
        "  Provider:       {prov_str} | Full Ring: {ring_str} | Boot History: {boot_hist_str}\n"
    ));
    let oc_str = live
        .snapshot
        .oc_posture
        .as_ref()
        .map(|o| o.status.as_str())
        .unwrap_or("unavailable");
    let hh_str = live
        .snapshot
        .hardware_health
        .as_ref()
        .map(|h| h.summary_line.as_str())
        .unwrap_or("unavailable");
    body.push_str(&format!(
        "  Posture/Health: OC={oc_str} | Health={hh_str}\n"
    ));
    if let Some(ref bts) = live.snapshot.blackbox_tail {
        let mut metrics = vec![format!("{} frame(s)", bts.matched_frames)];
        if let Some(t) = bts.cpu_temp_c {
            metrics.push(format!("Peak CPU {t:.1}C"));
        }
        if let Some(w) = bts.pkg_power_w {
            metrics.push(format!("Peak Pkg {w:.1}W"));
        }
        if let Some(wf) = bts.load_waveform {
            let note = if live.idle_poll_applied {
                " (host /proc/cmdline idle=poll applied)"
            } else {
                ""
            };
            metrics.push(format!("Waveform={}{note}", wf.as_str()));
        }
        body.push_str(&format!("  Live Tail:      {}\n", metrics.join(", ")));
    } else {
        body.push_str("  Live Tail:      unavailable (no current-boot frames)\n");
    }
    let sw_cnt = live.snapshot.software_faults.len();
    let mca_cnt = live.snapshot.mca_faults.len();
    let crash_cnt = live
        .snapshot
        .userspace_crashes
        .as_ref()
        .map_or(0, |u| u.total_crashes);
    let fault_state = if sw_cnt == 0 && mca_cnt == 0 && crash_cnt == 0 {
        "clean (no new hardware errors)"
    } else {
        "errors detected"
    };
    body.push_str(&format!(
        "  Live Faults:    {fault_state} (software={sw_cnt} mca={mca_cnt} userspace_crashes={crash_cnt})\n"
    ));

    let notes_str = if manifest.warnings.is_empty() {
        "none".to_string()
    } else {
        manifest.warnings.join(", ")
    };
    body.push_str(&format!(
        "Warnings:         doctor(warn={} fail={}), notes={notes_str}\n",
        result.doctor_warn_count, result.doctor_fail_count
    ));
    for w in doc_warnings.iter().take(MAX_CARD_DOCTOR_WARNINGS) {
        body.push_str(&format!(
            "  - [{}] {}: {}\n",
            w.status.to_ascii_uppercase(),
            w.name,
            sanitize_single_line(&w.detail)
        ));
    }
    if doc_warnings.len() > MAX_CARD_DOCTOR_WARNINGS {
        body.push_str(&format!(
            "  ... (+{} more doctor warnings in GRAB_SUMMARY.txt)\n",
            doc_warnings.len() - MAX_CARD_DOCTOR_WARNINGS
        ));
    }

    let mut out = if redact {
        redact_text_lines(&body, redact_ctx)
    } else {
        body
    };
    if redact_net {
        out = redact_network_text(&out);
    }
    if is_neutral {
        out = scrub_brand_tokens_for_neutral_mode(&out);
    }

    // Append Archive block after redaction so caller-specified output paths stay verbatim.
    out.push_str("Archive:\n");
    if result.output_path.starts_with("/tmp/") {
        out.push_str(&format!(
            "  Path:           {} (in /tmp; copy out before reboot)\n",
            result.output_path
        ));
    } else {
        out.push_str(&format!("  Path:           {}\n", result.output_path));
    }
    let trunc_status = match result.truncation_report.as_ref() {
        Some(tr) if tr.truncated => {
            format!(
                "truncated (dropped={}, trimmed={})",
                tr.dropped_count, tr.truncated_count
            )
        }
        _ => "complete".to_string(),
    };
    out.push_str(&format!(
        "  Size:           {} bytes | Format: {} | Status: {trunc_status}\n",
        result.size_bytes,
        archive_format.as_str()
    ));
    out.push_str(&format!("  SHA-256:        {}\n", result.sha256));
    out.push_str(&format!(
        "  Inspect:        {}\n",
        archive_format.inspect_cmd(
            &result.output_path,
            &result.archive_root,
            "GRAB_SUMMARY.txt"
        )
    ));

    out
}

/// Core testable implementation of `hwbox grab` executing against explicit `cfg`, `sysfs`,
/// and `clock` without touching real host files when `sysfs` is rooted at a test fixture.
pub fn execute_grab_with(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: Arc<dyn Clock>,
    opts: &GrabOptions,
) -> Result<GrabOutcome, String> {
    let grab_started = Instant::now();
    cfg.bundle.validate()?;
    if opts.fast && opts.full {
        return Err("--fast and --full are mutually exclusive".to_string());
    }
    let mut effective_diagnostics = opts.diagnostics.clone();
    if opts.fast {
        let fast_filter = CollectorFilter::parse("fast")?;
        match effective_diagnostics.collector_filter {
            Some(ref existing) if existing != &fast_filter => {
                return Err("--fast and --collectors are mutually exclusive".to_string());
            }
            None => {
                effective_diagnostics.collector_filter = Some(fast_filter);
            }
            Some(_) => {}
        }
    }
    if opts.full && effective_diagnostics.collector_filter.is_some() {
        return Err("--full and --collectors are mutually exclusive".to_string());
    }
    // 4A default: history is enabled unless `--no-history` is explicitly set.
    effective_diagnostics.history_included = !opts.no_history;
    validate_time_window_bounds(
        effective_diagnostics.since_utc_s,
        effective_diagnostics.until_utc_s,
    )?;

    let cfg_default_format =
        ArchiveFormat::parse(&cfg.bundle.default_format).unwrap_or(ArchiveFormat::TarGz);
    let (archive_format, _format_conflict) =
        ArchiveFormat::resolve(opts.format, opts.out_path.as_deref(), cfg_default_format);

    let validated_neutral_root = match opts.neutral_root {
        Some(ref raw) => Some(validate_neutral_root(raw)?),
        None => None,
    };
    let is_neutral = validated_neutral_root.is_some();

    let requested_last = opts.last_n.unwrap_or(cfg.bundle.default_last);
    if requested_last > MAX_LAST_N {
        return Err(format!(
            "--last must be between 0 and {MAX_LAST_N} (got {requested_last})"
        ));
    }
    let redact = opts.redact.unwrap_or(cfg.bundle.default_redact);
    let redact_net = opts.redact_net || cfg.bundle.default_redact_net;
    let effective_lang = opts
        .lang
        .unwrap_or_else(|| ReportLang::parse(&cfg.bundle.default_lang).unwrap_or_default());
    let full_ring_requested = !opts.no_full_ring && (opts.full || cfg.bundle.default_full_ring);

    // Early guard for explicit -o OR resolved default_output_dir before any state mutation.
    if let Some(ref explicit_out) = opts.out_path {
        reject_symlink_output_and_parent(explicit_out)?;
    } else {
        let default_dir = resolve_default_output_dir(&cfg.bundle.default_output_dir);
        reject_symlink_dir_and_ancestors(&default_dir)?;
    }

    let store = IncidentStore::new(cfg.state_dir.clone(), cfg.retention_max_incidents);
    let mut warnings: Vec<String> = Vec::new();

    // Smart auto-collect: skip on brand-new blank nodes with no prior state or crash artifacts;
    // run once if prior state or crash evidence exists and current boot has not been collected.
    if !opts.no_collect && requested_last > 0 {
        let curr_boot = read_boot_id(sysfs, clock.as_ref());
        let last_boot = store.read_last_boot_id();
        if has_prior_state_or_crash_evidence(cfg, &store, sysfs, last_boot.as_deref())
            && last_boot.as_deref() != Some(curr_boot.as_str())
        {
            match run_collect_with_diagnostics(
                cfg,
                sysfs,
                clock.clone(),
                false,
                false,
                &effective_diagnostics,
            ) {
                Ok(
                    CollectOutcome::Saved { .. } | CollectOutcome::SkippedAlreadyCollected { .. },
                ) => {}
                Err(e) => push_unique_warning(
                    &mut warnings,
                    format!("auto_collect_skipped: {}", sanitize_single_line(&e)),
                ),
            }
        }
    }

    // Load full blackbox ring if requested (strict O_NOFOLLOW + 16 MiB cap; absent -> smooth warning).
    let full_ring = load_full_ring_if_requested(&cfg.state_dir, full_ring_requested)?;
    if full_ring_requested && full_ring.is_none() {
        push_unique_warning(&mut warnings, "blackbox_ring_absent".to_string());
    }

    let now_s = clock.now_realtime_s();
    let ts_compact = format_utc_timestamp(now_s);
    let archive_root = validated_neutral_root
        .clone()
        .unwrap_or_else(|| format!("hwbox-grab-{ts_compact}"));

    // Strictly read-only live capture (zero psk_file open/read).
    let mut live = capture_live_bundle_data_filtered(
        cfg,
        sysfs,
        clock.as_ref(),
        now_s,
        full_ring.as_ref(),
        effective_diagnostics.collector_filter.as_ref(),
    );
    let sysfs_root = sysfs.is_custom_root().then(|| sysfs.root());
    let mut diag = run_diagnostics_with_clock(
        sysfs,
        sysfs_root,
        Some(&cfg.state_dir),
        clock.as_ref(),
        &effective_diagnostics,
    );
    let outcome_collectors = diag.collectors.clone();
    let requested_collectors = diag.requested_collectors.clone();
    let skipped_collectors = diag.skipped_collectors.clone();
    // Normalize per-collector wall-clock duration_ms inside deterministic archives so identical
    // clock/fixture inputs always yield byte-for-byte identical archive SHA-256 digests.
    for health in diag.collectors.values_mut() {
        health.duration_ms = 0;
    }
    live.snapshot.host_resources = Some(diag.host_resources);
    live.snapshot.collectors = diag.collectors;
    if effective_diagnostics.history_included {
        live.snapshot.boot_history = diag.boot_history;
        live.snapshot.fault_timeline = diag.fault_timeline;
    }

    // Load up to `requested_last` valid incidents newest-first; tolerate missing/empty incidents/.
    let mut loaded: Vec<LoadedIncidentBundleInput> = Vec::new();
    if requested_last > 0 {
        let all_ids = store.list_incidents()?;
        for id in all_ids {
            if loaded.len() >= requested_last {
                break;
            }
            let Ok(inc_dir) = store.incident_dir(&id) else {
                push_unique_warning(&mut warnings, format!("skipped_corrupt_incident:{id}"));
                continue;
            };
            match load_incident_bundle_input(&inc_dir) {
                Ok(item) => loaded.push(item),
                Err(_) => {
                    push_unique_warning(&mut warnings, format!("skipped_corrupt_incident:{id}"));
                }
            }
        }
        if loaded.is_empty() {
            push_unique_warning(&mut warnings, "no_historical_incidents".to_string());
        }
    }

    // Unified RedactionContext spanning live capture + all bundled incidents + overrides + binaries.
    let mut live_val = serde_json::to_value(&live.snapshot)
        .map_err(|e| format!("failed to serialize live_report.json: {e}"))?;
    let live_events_val = serde_json::to_value(&live.live_events).unwrap_or(Value::Null);

    let mut all_hostnames: Vec<String> = Vec::with_capacity(loaded.len() + 3);
    all_hostnames.push(live.snapshot.host.hostname.clone());
    for item in &loaded {
        all_hostnames.push(item.report_typed.host.hostname.clone());
    }
    all_hostnames.extend(extra_hostnames_for_redaction(cfg, sysfs));

    let mut extra_serials: Vec<String> = Vec::new();
    if redact {
        extra_serials.extend(live.extra_serials.iter().cloned());
        for item in &loaded {
            harvest_incident_binary_serials(&item.raw_paths, &mut extra_serials);
        }
    }

    let mut json_refs: Vec<&Value> = Vec::with_capacity(loaded.len() + 2);
    json_refs.push(&live_val);
    json_refs.push(&live_events_val);
    for item in &loaded {
        json_refs.push(&item.report_val);
    }
    let redact_ctx = RedactionContext::from_multiple(&json_refs, &all_hostnames, &extra_serials);

    // Pre-compute incident index rows & latest verdict metadata before consuming `loaded`.
    let incident_count = loaded.len();
    let latest_verdict = loaded.first().map(|item| {
        format!(
            "{} {}",
            item.report_typed.verdict.priority.as_str(),
            item.report_typed.verdict.category.as_str()
        )
    });
    let latest_attribution = loaded.first().and_then(|item| {
        item.report_typed
            .attribution
            .as_ref()
            .map(|a| a.primary.as_str().to_string())
    });
    let newest_history_pattern = loaded
        .first()
        .and_then(|item| item.report_typed.history_pattern.clone());

    let mut index_entries: Vec<BundleIndexEntry> = Vec::with_capacity(incident_count);
    let mut table_rows: Vec<String> = Vec::with_capacity(incident_count);
    let mut sdc_incident_count: usize = 0;

    for (idx, item) in loaded.iter().enumerate() {
        let r = &item.report_typed;
        let attr_str = r.attribution.as_ref().map(|a| a.primary.as_str());
        let oc_str = r.oc_posture.as_ref().map(|o| o.status.as_str());
        let sdc_label = incident_sdc_label(r);
        if sdc_label != "none" {
            sdc_incident_count += 1;
        }
        let clean_summary = sanitize_single_line(&r.verdict.summary);
        table_rows.push(format!(
            "{:>3} | {} | {} | {} {} | {} | {} | {} | {}\n",
            idx + 1,
            r.incident_id,
            r.boot_id,
            r.verdict.priority.as_str(),
            r.verdict.category.as_str(),
            attr_str.unwrap_or("-"),
            oc_str.unwrap_or("-"),
            sdc_label,
            clean_summary,
        ));
        index_entries.push(BundleIndexEntry {
            incident_id: r.incident_id.clone(),
            boot_id: r.boot_id.clone(),
            generated_at_utc: format_utc_iso8601(r.created_at_s),
            priority: r.verdict.priority.as_str().to_string(),
            category: r.verdict.category.as_str().to_string(),
            attribution: attr_str.map(str::to_string),
            oc_posture: oc_str.map(str::to_string),
            summary: clean_summary,
            relative_dir: format!("incidents/{}", r.incident_id),
        });
    }

    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    let grab_notice_header = if is_neutral {
        neutral_redaction_notice_header()
    } else if !redact && redact_net {
        "hwbox grab --redact-net omitted raw artifacts that could not be safely decompressed/redacted:\n"
    } else {
        "hwbox grab --redact omitted raw artifacts that embed plaintext hardware serial numbers or could not be safely decompressed/redacted:\n"
    };

    // 1. Historical incidents under `<root>/incidents/<id>/`
    let mut incidents_for_export: Vec<IncidentReport> = Vec::with_capacity(loaded.len());
    let mut all_omitted_paths: Vec<String> = Vec::new();
    for item in loaded {
        let inc_id = item.incident_id.clone();
        let mut export_inc_val = item.report_val.clone();
        if redact {
            redact_json_recursive(&mut export_inc_val, &redact_ctx);
            if let Some(host_obj) = export_inc_val
                .get_mut("host")
                .and_then(Value::as_object_mut)
            {
                host_obj.insert(
                    "hostname".to_string(),
                    Value::String("REDACTED-HOST".to_string()),
                );
            }
        }
        if redact_net {
            redact_network_json(&mut export_inc_val);
        }
        if is_neutral {
            export_inc_val = scrub_json_for_neutral_mode(export_inc_val);
        }
        let export_inc: IncidentReport = serde_json::from_value(export_inc_val)
            .map_err(|e| format!("failed to round-trip incident {inc_id} for export: {e}"))?;
        incidents_for_export.push(export_inc);

        let inc_prefix = format!("{archive_root}/incidents/{inc_id}");
        let inc_outcome = append_incident_entries_with_options(
            &inc_prefix,
            item,
            &live.doc_report,
            store.state_dir(),
            redact,
            redact_net,
            &redact_ctx,
            Some(grab_notice_header),
            &mut entries,
        )?;
        for rel in inc_outcome.omitted_redaction_paths {
            all_omitted_paths.push(format!("incidents/{inc_id}/{rel}"));
        }
        for rel in inc_outcome.skipped_nested_archives {
            push_unique_warning(
                &mut warnings,
                format!("skipped_nested_archive:incidents/{inc_id}/{rel}"),
            );
        }
    }

    if (redact || redact_net) && !all_omitted_paths.is_empty() {
        all_omitted_paths.sort();
        let mut notice = format!("{}\n", grab_notice_header.trim_end_matches('\n'));
        let mut has_corrupt_pstore = false;
        let mut has_other_omitted = false;
        for p in &all_omitted_paths {
            let mut clean_p = if redact {
                redact_ctx.scrub_text(p)
            } else {
                p.clone()
            };
            if redact_net {
                clean_p = redact_network_text(&clean_p);
            }
            notice.push_str("- ");
            notice.push_str(&clean_p);
            notice.push('\n');
            let lower = p.to_ascii_lowercase();
            if lower.ends_with(".z") || lower.ends_with(".enc.z") {
                has_corrupt_pstore = true;
            } else {
                has_other_omitted = true;
            }
        }
        entries.push((
            format!("{archive_root}/REDACTION_NOTICE.txt"),
            notice.into_bytes(),
        ));
        if has_corrupt_pstore {
            push_unique_warning(
                &mut warnings,
                "redaction_omitted_corrupt_pstore".to_string(),
            );
        }
        if has_other_omitted {
            push_unique_warning(&mut warnings, "redaction_omitted_artifacts".to_string());
        }
    }

    // 1b. Optional sanitized stress-batch context (`<root>/context.json`, Tier 0 protected).
    let mut final_context = opts
        .context
        .clone()
        .or_else(|| effective_diagnostics.context.clone());
    if let Some(ref mut ctx) = final_context {
        if redact {
            redact_batch_context(ctx, |s| redact_ctx.scrub_text(s));
        }
        if redact_net {
            if let Ok(mut val) = serde_json::to_value(&*ctx) {
                redact_network_json(&mut val);
                if let Ok(rebuilt) = serde_json::from_value::<BatchContextV1>(val) {
                    *ctx = rebuilt;
                }
            }
        }
        if is_neutral {
            if let Ok(val) = serde_json::to_value(&*ctx) {
                let scrubbed = scrub_json_for_neutral_mode(val);
                if let Ok(rebuilt) = serde_json::from_value::<BatchContextV1>(scrubbed) {
                    *ctx = rebuilt;
                }
            }
        }
        let ctx_bytes = render_context_json_bytes(ctx)?;
        entries.push((format!("{archive_root}/context.json"), ctx_bytes));
    }

    // 2. Live snapshot under `<root>/live/`
    if redact {
        redact_json_recursive(&mut live_val, &redact_ctx);
        if let Some(host_obj) = live_val.get_mut("host").and_then(Value::as_object_mut) {
            host_obj.insert(
                "hostname".to_string(),
                Value::String("REDACTED-HOST".to_string()),
            );
        }
    }
    if redact_net {
        redact_network_json(&mut live_val);
    }
    if is_neutral {
        live_val = scrub_json_for_neutral_mode(live_val);
    }
    let live_for_export: LiveSnapshotV1 = serde_json::from_value(live_val.clone())
        .map_err(|e| format!("failed to round-trip live_report.json for export: {e}"))?;
    let mut live_report_bytes = serde_json::to_vec_pretty(&live_val)
        .map_err(|e| format!("failed to format live_report.json: {e}"))?;
    live_report_bytes.push(b'\n');
    entries.push((
        format!("{archive_root}/live/live_report.json"),
        live_report_bytes,
    ));

    let doc_warnings = collect_doctor_warnings(&live.doc_report);
    let live_summary_raw = render_live_summary(
        &format!("{archive_root}/live"),
        &live.snapshot,
        live.live_kmsg_tail.as_deref().map(str::len),
        live.mcelog_tail.as_deref().map(str::len),
        live.live_tail_ring_frames,
        &doc_warnings,
        live.live_ring_warning.as_deref(),
        live.idle_poll_applied,
        redact,
    );
    let mut live_summary = if redact {
        redact_text_lines(&live_summary_raw, &redact_ctx)
    } else {
        live_summary_raw
    };
    if redact_net {
        live_summary = redact_network_text(&live_summary);
    }
    entries.push((
        format!("{archive_root}/live/LIVE_SUMMARY.txt"),
        live_summary.into_bytes(),
    ));

    if let Some(ref kmsg_txt) = live.live_kmsg_tail {
        let mut text = if redact {
            redact_text_lines(kmsg_txt, &redact_ctx)
        } else {
            kmsg_txt.clone()
        };
        if redact_net {
            text = redact_network_text(&text);
        }
        entries.push((
            format!("{archive_root}/live/raw/live_kernel_tail.log"),
            text.into_bytes(),
        ));
    }
    if let Some(ref mce_txt) = live.mcelog_tail {
        let mut text = if redact {
            redact_text_lines(mce_txt, &redact_ctx)
        } else {
            mce_txt.clone()
        };
        if redact_net {
            text = redact_network_text(&text);
        }
        entries.push((
            format!("{archive_root}/live/raw/mcelog_tail.log"),
            text.into_bytes(),
        ));
    }
    if !live.live_tail_ring_bytes.is_empty() {
        entries.push((
            format!("{archive_root}/live/raw/blackbox_live_tail.ring"),
            live.live_tail_ring_bytes.clone(),
        ));
    }

    // 3. Full blackbox ring under `<root>/raw/`
    let full_ring_included = append_full_ring_entries_with_net(
        &archive_root,
        full_ring,
        redact,
        redact_net,
        &redact_ctx,
        &mut entries,
    );

    // 4. Boot history under `<root>/raw/boot_history.txt` (pure-Rust wtmp reader, 0 subprocesses)
    let boot_history_included =
        if let Some(mut boot_hist) = build_boot_history_text(sysfs, redact, &redact_ctx) {
            if redact_net {
                boot_hist = redact_network_text(&boot_hist);
            }
            entries.push((
                format!("{archive_root}/raw/boot_history.txt"),
                boot_hist.into_bytes(),
            ));
            true
        } else {
            push_unique_warning(&mut warnings, "boot_history_unavailable".to_string());
            false
        };

    if let Some(ref rw) = live.live_ring_warning {
        let mut clean_rw = if redact {
            redact_ctx.scrub_text(rw)
        } else {
            rw.clone()
        };
        if redact_net {
            clean_rw = redact_network_text(&clean_rw);
        }
        push_unique_warning(&mut warnings, clean_rw);
    }

    if redact {
        for w in &mut warnings {
            *w = redact_ctx.scrub_text(w);
        }
    }
    if redact_net {
        for w in &mut warnings {
            *w = redact_network_text(w);
        }
    }

    // 5. Common root support entries (doctor.json, api_status.json, config_redacted.toml,
    //    providers_redacted/*.toml) — ZERO psk_file reads!
    append_common_support_entries_with_net(
        &archive_root,
        cfg,
        &store,
        &live.doc_report,
        now_s,
        redact,
        redact_net,
        &redact_ctx,
        &mut entries,
    )?;

    if is_neutral {
        for w in &mut warnings {
            *w = scrub_brand_tokens_for_neutral_mode(w);
        }
    }

    // 6. `<root>/manifest.json` (`GrabManifestV1`) and intuitive trio (`DIAGNOSIS.md`,
    //    `telemetry_tail.csv`, `REPORT.html`) built from already-redacted source data.
    let correlation_id = final_context
        .as_ref()
        .and_then(|c| c.correlation_id.clone());
    let context_included = final_context.as_ref().map(|c| !c.is_empty());
    let base_manifest = GrabManifestV1 {
        schema_version: GRAB_MANIFEST_SCHEMA_VERSION,
        hwbox_version: PRODUCT_VERSION.to_string(),
        captured_at_utc: live.snapshot.captured_at_utc.clone(),
        mode: "unified_grab".to_string(),
        host_hostname: if redact {
            "REDACTED-HOST".to_string()
        } else {
            live.snapshot.host.hostname.clone()
        },
        boot_id: live.snapshot.boot_id.clone(),
        redacted: redact,
        no_collect: opts.no_collect,
        full_ring_included,
        live_included: true,
        boot_history_included,
        requested_last: requested_last as u32,
        incident_count: incident_count as u32,
        incidents: index_entries,
        warnings: warnings.clone(),
        neutral_root: validated_neutral_root.clone(),
        archive_format: Some(archive_format.as_str().to_string()),
        truncation_report: None,
        requested_collectors: requested_collectors.clone(),
        skipped_collectors: skipped_collectors.clone(),
        correlation_id: correlation_id.clone(),
        context: final_context.clone(),
    };

    let build_manifest_and_summary = |trunc_report: Option<TruncationReportV1>,
                                      has_full_ring: bool|
     -> Result<(GrabManifestV1, Vec<u8>, Vec<u8>), String> {
        let mut m = base_manifest.clone();
        m.full_ring_included = has_full_ring;
        m.truncation_report = trunc_report;
        let mut manifest_val = serde_json::to_value(&m)
            .map_err(|e| format!("failed to serialize manifest.json: {e}"))?;
        if redact {
            redact_json_recursive(&mut manifest_val, &redact_ctx);
            if let Some(obj) = manifest_val.as_object_mut() {
                obj.insert(
                    "host_hostname".to_string(),
                    Value::String("REDACTED-HOST".to_string()),
                );
            }
        }
        if redact_net {
            redact_network_json(&mut manifest_val);
        }
        if is_neutral {
            manifest_val = scrub_json_for_neutral_mode(manifest_val);
        }
        let manifest_typed: GrabManifestV1 = serde_json::from_value(manifest_val.clone())
            .map_err(|e| format!("failed to round-trip manifest.json: {e}"))?;
        let mut manifest_bytes = serde_json::to_vec_pretty(&manifest_val)
            .map_err(|e| format!("failed to format manifest.json: {e}"))?;
        manifest_bytes.push(b'\n');

        let mut grab_summary_raw = render_grab_summary(
            &archive_root,
            &live,
            &manifest_typed,
            &table_rows,
            sdc_incident_count,
            newest_history_pattern.as_ref(),
            &doc_warnings,
            redact,
        );
        if let Some(ref ctx) = final_context {
            let ctx_lines = render_context_summary_lines(ctx);
            if !ctx_lines.is_empty() {
                grab_summary_raw.push_str("\n=== BATCH CONTEXT ===\n");
                for line in ctx_lines {
                    grab_summary_raw.push_str(&line);
                    grab_summary_raw.push('\n');
                }
            }
        }
        if let Some(ref tr) = manifest_typed.truncation_report {
            if tr.truncated {
                grab_summary_raw.push_str(&format!(
                        "\n=== ARCHIVE BUDGET ===\nbudget_bytes={} final_archive_bytes={} dropped={} truncated={}\n",
                        tr.budget_bytes, tr.final_archive_bytes, tr.dropped_count, tr.truncated_count
                    ));
            }
        }
        let mut grab_summary = if redact {
            redact_text_lines(&grab_summary_raw, &redact_ctx)
        } else {
            grab_summary_raw
        };
        if redact_net {
            grab_summary = redact_network_text(&grab_summary);
        }
        if is_neutral {
            grab_summary = format!(
                "{}\n{}",
                neutral_summary_title(),
                scrub_brand_tokens_for_neutral_mode(&grab_summary)
            );
        }
        Ok((manifest_typed, manifest_bytes, grab_summary.into_bytes()))
    };

    let (initial_manifest, initial_manifest_bytes, initial_summary_bytes) =
        build_manifest_and_summary(None, full_ring_included)?;
    let initial_summary_text = String::from_utf8_lossy(&initial_summary_bytes).into_owned();
    let telemetry_frames = decode_valid_frames_from_bytes(&live.live_tail_ring_bytes);
    let telemetry_rows = extract_telemetry_rows(&telemetry_frames);
    let diagnosis_md = render_diagnosis_md(
        &initial_manifest,
        &live_for_export,
        &incidents_for_export,
        effective_lang,
        is_neutral,
    );
    let telemetry_csv_bytes = render_telemetry_tail_csv(&telemetry_rows, None);
    let report_html = render_report_html(
        &initial_manifest,
        &live_for_export,
        &incidents_for_export,
        &initial_summary_text,
        &telemetry_rows,
        effective_lang,
        is_neutral,
        240,
    );
    entries.push((
        format!("{archive_root}/DIAGNOSIS.md"),
        diagnosis_md.into_bytes(),
    ));
    entries.push((
        format!("{archive_root}/telemetry_tail.csv"),
        telemetry_csv_bytes,
    ));
    entries.push((
        format!("{archive_root}/REPORT.html"),
        report_html.into_bytes(),
    ));

    if is_neutral {
        neutralize_archive_entries(&archive_root, &mut entries);
    }

    let manifest_archive_path = format!("{archive_root}/manifest.json");
    let summary_archive_path = format!("{archive_root}/GRAB_SUMMARY.txt");
    let full_ring_archive_path = format!("{archive_root}/raw/blackbox_full.ring");
    entries.push((manifest_archive_path.clone(), initial_manifest_bytes));
    entries.push((summary_archive_path.clone(), initial_summary_bytes));

    // Validate every archive member path before packing (anti-traversal defense-in-depth).
    for (full_path, _) in &entries {
        let rel = full_path
            .strip_prefix(&format!("{archive_root}/"))
            .ok_or_else(|| format!("archive entry outside root '{archive_root}': {full_path}"))?;
        is_safe_archive_member_path(&archive_root, rel)?;
    }

    // Build deterministic single-layer archive (`.tar.gz` or `.zip`) enforcing either explicit
    // `--max-archive-bytes` or `cfg.bundle.default_max_archive_bytes` (default 16 MiB).
    let explicit_max_archive_bytes = opts.max_archive_bytes.is_some();
    let effective_max_archive_bytes = opts
        .max_archive_bytes
        .unwrap_or(cfg.bundle.default_max_archive_bytes);
    // Keep default runs that already fit under the configured ceiling free of `truncation_report`
    // so v0.7.0/v0.8.0 compat JSON output omits optional budget metadata when no truncation occurs.
    let fast_pack = if !explicit_max_archive_bytes {
        let candidate = build_deterministic_archive(entries.clone(), archive_format)?;
        if (candidate.len() as u64) <= effective_max_archive_bytes {
            Some(candidate)
        } else {
            None
        }
    } else {
        None
    };

    let (archive_bytes, manifest, truncation_report) = if let Some(bytes) = fast_pack {
        (bytes, initial_manifest, None)
    } else {
        let mut last_manifest = initial_manifest;
        let enforced = enforce_archive_budget(
                entries,
                &archive_root,
                effective_max_archive_bytes,
                is_neutral,
                |staged, report| {
                    let has_full_ring = staged.iter().any(|(p, _)| p == &full_ring_archive_path);
                    let (m_typed, m_bytes, s_bytes) =
                        build_manifest_and_summary(Some(report.clone()), has_full_ring)?;
                    last_manifest = m_typed;
                    let summary_compacted = report
                        .entries
                        .iter()
                        .any(|e| e.path == "GRAB_SUMMARY.txt");
                    let mut pack_entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(staged.len() + 2);
                    let mut has_manifest = false;
                    let mut has_summary = false;
                    for (path, payload) in staged {
                        if path == &manifest_archive_path {
                            pack_entries.push((path.clone(), m_bytes.clone()));
                            has_manifest = true;
                        } else if path == &summary_archive_path {
                            // Keep budget-compacted summary ONLY when Tier 0 compaction explicitly
                            // targeted `GRAB_SUMMARY.txt`; otherwise emit fresh `s_bytes` with the
                            // up-to-date `=== ARCHIVE BUDGET ===` section.
                            let chosen = if summary_compacted && payload.len() < s_bytes.len() {
                                payload.clone()
                            } else {
                                s_bytes.clone()
                            };
                            pack_entries.push((path.clone(), chosen));
                            has_summary = true;
                        } else {
                            pack_entries.push((path.clone(), payload.clone()));
                        }
                    }
                    if !has_manifest {
                        pack_entries.push((manifest_archive_path.clone(), m_bytes));
                    }
                    if !has_summary {
                        pack_entries.push((summary_archive_path.clone(), s_bytes));
                    }
                    build_deterministic_archive(pack_entries, archive_format)
                },
            )
            .map_err(|err| match err {
                BudgetError::FloorExceeded {
                    budget_bytes,
                    minimum_core_bytes,
                } => format!(
                    "archive_budget_too_small: --max-archive-bytes ({budget_bytes}) is below minimum core payload ({minimum_core_bytes} bytes)"
                ),
                BudgetError::PackFailed(msg) => msg,
            })?;
        last_manifest.full_ring_included = enforced
            .entries
            .iter()
            .any(|(p, _)| p == &full_ring_archive_path);
        let exposed_report = if explicit_max_archive_bytes || enforced.report.truncated {
            Some(enforced.report)
        } else {
            None
        };
        last_manifest.truncation_report = exposed_report.clone();
        (enforced.archive_bytes, last_manifest, exposed_report)
    };
    let digest = sha256_hex(&archive_bytes);
    let size_bytes = archive_bytes.len() as u64;

    let out_path = if let Some(ref explicit) = opts.out_path {
        explicit.clone()
    } else {
        let out_dir = resolve_default_output_dir(&cfg.bundle.default_output_dir);
        let default_name = if let Some(ref nr) = validated_neutral_root {
            neutral_default_filename_ext(nr, archive_format.extension())
        } else {
            default_grab_filename(
                &live.snapshot.host.hostname,
                &ts_compact,
                redact,
                archive_format.extension(),
            )
        };
        out_dir.join(default_name)
    };
    reject_symlink_output_and_parent(&out_path)?;
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create output directory {}: {e}",
                    parent.display()
                )
            })?;
        }
    }
    write_file_atomic_mode(&out_path, &archive_bytes, (!redact).then_some(0o600))
        .map_err(|e| format!("failed to write grab archive {}: {e}", out_path.display()))?;

    let mut doctor_warn_count: u32 = 0;
    let mut doctor_fail_count: u32 = 0;
    for c in &live.doc_report.checks {
        match c.status.to_ascii_lowercase().as_str() {
            "warn" => doctor_warn_count = doctor_warn_count.saturating_add(1),
            "fail" | "err" | "error" => doctor_fail_count = doctor_fail_count.saturating_add(1),
            _ => {}
        }
    }
    let duration_ms = u64::try_from(grab_started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let result = GrabResultV1 {
        ok: true,
        hwbox_version: PRODUCT_VERSION.to_string(),
        output_path: out_path.to_string_lossy().to_string(),
        archive_root,
        size_bytes,
        sha256: digest,
        redacted: redact,
        incident_count: manifest.incident_count,
        full_ring_included: manifest.full_ring_included,
        live_included: true,
        latest_verdict,
        latest_attribution,
        active_provider: live.active_provider.clone(),
        doctor_warn_count,
        doctor_fail_count,
        warnings: manifest.warnings.clone(),
        neutral_root: validated_neutral_root,
        archive_format: Some(archive_format.as_str().to_string()),
        duration_ms: None,
        truncation_report,
        requested_collectors,
        skipped_collectors,
        correlation_id,
        context_included: context_included.filter(|&v| v),
    };

    let terminal_card = render_terminal_card(
        &live,
        &manifest,
        &result,
        &doc_warnings,
        archive_format,
        redact,
        redact_net,
        is_neutral,
        &redact_ctx,
    );

    Ok(GrabOutcome {
        result,
        manifest,
        terminal_card,
        collectors: outcome_collectors,
        duration_ms,
    })
}

const MAX_ZLIB_NEUTRALIZE_BYTES: usize = 4 * 1024 * 1024;

fn neutralize_archive_entries(archive_root: &str, entries: &mut Vec<(String, Vec<u8>)>) {
    let prefix = format!("{archive_root}/");
    entries.retain_mut(|(path, payload)| {
        let rel = path.strip_prefix(&prefix).unwrap_or(path.as_str());
        let lower = rel.to_ascii_lowercase();
        if lower.ends_with(".ring") || lower.ends_with(".bin") || rel == "REPORT.html" {
            return true;
        }
        if lower.ends_with(".enc.z") || lower.ends_with(".z") {
            let mut decoder =
                ZlibDecoder::new(payload.as_slice()).take((MAX_ZLIB_NEUTRALIZE_BYTES as u64) + 1);
            let mut decompressed = Vec::new();
            if decoder.read_to_end(&mut decompressed).is_ok()
                && decompressed.len() <= MAX_ZLIB_NEUTRALIZE_BYTES
            {
                let text = String::from_utf8_lossy(&decompressed);
                let scrubbed = scrub_brand_tokens_for_neutral_mode(&text);
                let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
                if enc.write_all(scrubbed.as_bytes()).is_ok() {
                    if let Ok(recompressed) = enc.finish() {
                        *payload = recompressed;
                        return true;
                    }
                }
            }
            // Fail-closed: never emit corrupt or oversized compressed artifacts unscrubbed in neutral mode.
            return false;
        }
        if rel == "config_redacted.toml" {
            let text = String::from_utf8_lossy(payload);
            let mut replaced = text.replacen(
                "# Sanitized hwbox effective configuration (PSK/secret contents are NEVER bundled)",
                neutral_config_header().trim_end_matches('\n'),
                1,
            );
            replaced = scrub_brand_tokens_for_neutral_mode(&replaced);
            *payload = replaced.into_bytes();
            return true;
        }
        if lower.ends_with(".json") {
            if let Ok(val) = serde_json::from_slice::<Value>(payload) {
                let scrubbed = scrub_json_for_neutral_mode(val);
                if let Ok(mut out) = serde_json::to_vec_pretty(&scrubbed) {
                    out.push(b'\n');
                    *payload = out;
                }
            }
            return true;
        }
        let is_pstore_text = lower.contains("/raw/pstore/") || lower.starts_with("raw/pstore/");
        if lower.ends_with(".txt")
            || lower.ends_with(".log")
            || lower.ends_with(".toml")
            || lower.ends_with(".md")
            || lower.ends_with(".csv")
            || is_pstore_text
        {
            let text = String::from_utf8_lossy(payload);
            *payload = scrub_brand_tokens_for_neutral_mode(&text).into_bytes();
            return true;
        }
        // Defense-in-depth: scrub any remaining extensionless UTF-8 text file (zero NUL bytes).
        if !payload.contains(&0) {
            if let Ok(text) = std::str::from_utf8(payload) {
                *payload = scrub_brand_tokens_for_neutral_mode(text).into_bytes();
            }
        }
        true
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    use flate2::read::GzDecoder;
    use hwbox_decode::wtmp::UTMP_RECORD_SIZE;
    use hwbox_os::MockClock;
    use hwbox_proto::fault::{FaultEvent, Severity, Subsystem};
    use hwbox_proto::ingest::{IngestFrameV1, FRAME_SIZE, PROVIDER_NATIVE, PROVIDER_STATE_OK};
    use hwbox_proto::report::{
        BmcClockInfo, Confidence, HostSummary, IncidentKind, IncidentReport, LiveSnapshotV1,
        OcPostureStatus, RebootCategory, Verdict, VerdictPriority, LIVE_SNAPSHOT_SCHEMA_VERSION,
        REPORT_SCHEMA_VERSION,
    };
    use serde_json::json;

    use crate::blackbox::ring::RingBuffer;
    use crate::config::{BundleConfig, RemoteUdpConfig};

    static GRAB_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = GRAB_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-grab-test-{}-{}-{n}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp grab dir");
        dir
    }

    fn make_utmp_chunk(
        ut_type: i16,
        ut_pid: i32,
        ut_line: &str,
        ut_user: &str,
        ut_host: &str,
        tv_sec: i32,
    ) -> [u8; UTMP_RECORD_SIZE] {
        let mut buf = [0u8; UTMP_RECORD_SIZE];
        buf[0..2].copy_from_slice(&ut_type.to_le_bytes());
        buf[4..8].copy_from_slice(&ut_pid.to_le_bytes());
        let line_b = ut_line.as_bytes();
        buf[8..8 + line_b.len().min(32)].copy_from_slice(&line_b[..line_b.len().min(32)]);
        let user_b = ut_user.as_bytes();
        buf[44..44 + user_b.len().min(32)].copy_from_slice(&user_b[..user_b.len().min(32)]);
        let host_b = ut_host.as_bytes();
        buf[76..76 + host_b.len().min(256)].copy_from_slice(&host_b[..host_b.len().min(256)]);
        buf[340..344].copy_from_slice(&tv_sec.to_le_bytes());
        buf
    }

    fn make_incident(
        inc_id: &str,
        created_at_s: i64,
        boot_id: &str,
        hostname: &str,
        summary: &str,
        serial: &str,
    ) -> IncidentReport {
        let mut ev = FaultEvent::new(
            "ev-1",
            Subsystem::MemoryEdac,
            Severity::Fatal,
            "EDAC_MEM_UE",
            format!("Uncorrectable error on {hostname} serial {serial}"),
        );
        ev.details = json!({
            "serial": serial,
            "hostname": hostname
        });
        IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id: inc_id.to_string(),
            kind: IncidentKind::BootCollect,
            created_at_s,
            boot_id: boot_id.to_string(),
            prev_boot_id: None,
            host: HostSummary {
                hostname: hostname.to_string(),
                kernel: "6.8.0-sim".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            bmc_clock: BmcClockInfo::default(),
            verdict: Verdict {
                priority: VerdictPriority::P1,
                category: RebootCategory::MemoryEccUe,
                confidence: Confidence::High,
                summary: summary.to_string(),
                primary_evidence_ids: vec!["ev-1".to_string()],
                secondary_evidence_ids: Vec::new(),
                conflicts: Vec::new(),
                recovered_via: None,
            },
            events: vec![ev],
            correlations: Vec::new(),
            timeline: Vec::new(),
            collectors_status: Vec::new(),
            silent_reset_summary: None,
            blackbox_tail_summary: None,
            boot_continuity: None,
            raw_snapshots: Vec::new(),
            baseline_snapshot: None,
            same_boot_force: false,
            oc_posture: None,
            attribution: None,
            history_pattern: None,
            software_faults: Vec::new(),
            mca_faults: Vec::new(),
            hardware_health: None,
            kernel_cmdline_flags: None,
            stale_kdump_ignored: Vec::new(),
            userspace_crashes: None,
            host_resources: None,
            collectors: std::collections::BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        }
    }

    fn setup_basic_sysroot(sysroot: &Path, boot_id: &str, hostname: &str) {
        fs::create_dir_all(sysroot.join("proc/sys/kernel/random")).expect("mkdir proc");
        fs::create_dir_all(sysroot.join("hwbox_fixture")).expect("mkdir hwbox_fixture");
        fs::write(
            sysroot.join("proc/sys/kernel/random/boot_id"),
            format!("{boot_id}\n"),
        )
        .expect("boot_id");
        fs::write(
            sysroot.join("proc/sys/kernel/hostname"),
            format!("{hostname}\n"),
        )
        .expect("hostname");
        fs::write(sysroot.join("proc/sys/kernel/osrelease"), "6.8.0-sim\n").expect("osrelease");
        fs::write(sysroot.join("proc/uptime"), "7200.50 14400.00\n").expect("uptime");
        // Deterministic statvfs fixture eliminates host /tmp free-space jitter in repeat checks.
        fs::write(
            sysroot.join("hwbox_fixture/statvfs.json"),
            r#"{"root":{"path":"/","total_mib":256000,"avail_mib":128000}}"#,
        )
        .expect("statvfs fixture");
    }

    fn read_tar_entries(path: &Path) -> Vec<(String, Vec<u8>)> {
        let raw_gz = fs::read(path).expect("read tar.gz");
        let mut archive = tar::Archive::new(GzDecoder::new(raw_gz.as_slice()));
        let mut out = Vec::new();
        for entry in archive.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let p = entry.path().expect("path").to_string_lossy().to_string();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).expect("read entry");
            out.push((p, data));
        }
        out
    }

    #[test]
    fn parse_grab_args_validates_flags_ranges_and_exclusivity() {
        let args =
            |items: &[&str]| -> Vec<String> { items.iter().map(|s| (*s).to_string()).collect() };

        assert!(parse_grab_args(&args(&["--help"])).unwrap().is_none());
        assert!(parse_grab_args(&args(&["-h"])).unwrap().is_none());

        let parsed = parse_grab_args(&args(&[
            "-o",
            "/tmp/out.tar.gz",
            "--last",
            "0",
            "--no-full-ring",
            "--no-collect",
            "--raw-id",
            "-q",
            "--json",
            "--state-dir",
            "/tmp/s",
            "--config=/tmp/c.toml",
        ]))
        .expect("valid args")
        .expect("some parsed");
        assert_eq!(parsed.opts.out_path, Some(PathBuf::from("/tmp/out.tar.gz")));
        assert_eq!(parsed.opts.last_n, Some(0));
        assert!(parsed.opts.no_full_ring);
        assert!(parsed.opts.no_collect);
        assert_eq!(parsed.opts.redact, Some(false));
        assert!(parsed.opts.quiet);
        assert!(parsed.opts.json);
        assert!(parsed.opts.diagnostics.history_included);
        assert!(!parsed.opts.no_history);
        assert!(!parsed.opts.yes);
        assert!(!parsed.opts.fast);
        assert!(!parsed.opts.full);
        assert_eq!(parsed.opts.format, None);
        assert_eq!(parsed.state_dir, Some(PathBuf::from("/tmp/s")));
        assert_eq!(parsed.config_path, Some(PathBuf::from("/tmp/c.toml")));

        assert!(parse_grab_args(&args(&["--last=10"])).is_ok());
        assert!(parse_grab_args(&args(&["--last=11"])).is_err());
        assert!(parse_grab_args(&args(&["--last", "abc"])).is_err());
        assert!(parse_grab_args(&args(&["--redact", "--raw-id"])).is_err());
        assert!(parse_grab_args(&args(&["--bogus"])).is_err());
        assert!(parse_grab_args(&args(&["extra-positional"])).is_err());
    }

    #[test]
    fn sanitize_grab_hostname_strips_traversal_and_caps_at_48_chars() {
        assert_eq!(sanitize_grab_hostname("node-sim-amd"), "node-sim-amd");
        assert_eq!(sanitize_grab_hostname(".."), "host");
        assert_eq!(sanitize_grab_hostname("   "), "host");
        assert_eq!(sanitize_grab_hostname(".node..sim."), "node_sim");
        let long = format!("{}.example", "a".repeat(60));
        let sanitized = sanitize_grab_hostname(&long);
        assert_eq!(sanitized.len(), 48);
        assert!(!sanitized.contains(".."));
        let traversal = sanitize_grab_hostname("../../../etc/passwd");
        assert!(!traversal.contains(".."));
        assert!(!traversal.contains('/'));
        assert!(!traversal.contains('\\'));
    }

    #[test]
    fn grab_fresh_blank_node_succeeds_with_zero_incidents_and_no_auto_collect() {
        let dir = temp_dir("fresh-blank");
        let sysroot = dir.join("sysroot");
        let state_dir = dir.join("state");
        let out_dir = dir.join("out");
        setup_basic_sysroot(
            &sysroot,
            "11112222-3333-4444-5555-666677778888",
            "node-sim-amd.corp.example",
        );
        fs::create_dir_all(&state_dir).expect("mkdir state");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            bundle: BundleConfig {
                default_last: 3,
                default_full_ring: true,
                default_redact: true,
                default_output_dir: out_dir.to_string_lossy().to_string(),
                ..BundleConfig::default()
            },
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_558_400, 0));

        let outcome = execute_grab_with(&cfg, &sysfs, clock, &GrabOptions::default())
            .expect("fresh blank grab succeeds");

        // Fresh node MUST NOT trigger auto-collect!
        assert!(!state_dir.join("incidents").exists());
        assert!(!state_dir.join("last_boot_id").exists());
        assert!(!state_dir.join("kdump_ownership.json").exists());

        assert!(outcome.result.ok);
        assert_eq!(outcome.result.incident_count, 0);
        assert!(!outcome.result.full_ring_included);
        assert!(outcome.result.live_included);
        assert!(outcome.result.redacted);
        assert!(outcome.result.latest_verdict.is_none());
        assert!(outcome.result.latest_attribution.is_none());
        assert!(outcome.result.active_provider.is_none());

        // Redacted default filename must contain ZERO hostname.
        let out_path = PathBuf::from(&outcome.result.output_path);
        let fname = out_path.file_name().unwrap().to_string_lossy().to_string();
        assert!(
            fname.starts_with("hwbox-grab-2026") && fname.ends_with(".tar.gz"),
            "unexpected redacted default filename: {fname}"
        );
        assert!(!fname.contains("node-sim-amd"));

        // Expected smooth tolerance warnings present.
        assert!(outcome
            .manifest
            .warnings
            .contains(&"no_historical_incidents".to_string()));
        assert!(outcome
            .manifest
            .warnings
            .contains(&"blackbox_ring_absent".to_string()));
        assert!(outcome
            .manifest
            .warnings
            .contains(&"boot_history_unavailable".to_string()));
        assert!(!outcome.manifest.boot_history_included);
        assert_eq!(
            outcome.manifest.schema_version,
            GRAB_MANIFEST_SCHEMA_VERSION
        );
        assert_eq!(outcome.manifest.mode, "unified_grab");
        assert_eq!(outcome.manifest.host_hostname, "REDACTED-HOST");

        let entries = read_tar_entries(&out_path);
        assert!(
            entries.iter().all(|(p, _)| !p.ends_with(".tar.gz")),
            "must be flat single-layer archive with zero nested .tar.gz"
        );
        let root = &outcome.result.archive_root;
        let summary_bytes = entries
            .iter()
            .find(|(p, _)| p == &format!("{root}/GRAB_SUMMARY.txt"))
            .map(|(_, d)| d.clone())
            .expect("GRAB_SUMMARY.txt present");
        let summary_txt = String::from_utf8_lossy(&summary_bytes);
        for heading in [
            "=== [1/5] HOST & CAPTURE ===",
            "=== [2/5] RECENT INCIDENTS ===",
            "none recorded",
            "=== [3/5] LIVE SNAPSHOT & SDC ===",
            "=== [4/5] LIVE BLACKBOX TAIL ===",
            "=== [5/5] DOCTOR WARNINGS & NOTES ===",
        ] {
            assert!(
                summary_txt.contains(heading),
                "GRAB_SUMMARY.txt missing '{heading}':\n{summary_txt}"
            );
        }
        assert!(!summary_txt.contains("node-sim-amd"));

        // Terminal card checks
        assert!(outcome
            .terminal_card
            .contains(&format!("=== HWBOX GRAB (v{PRODUCT_VERSION}) ===")));
        assert!(outcome.terminal_card.contains("Recent Incidents:"));
        assert!(outcome.terminal_card.contains("Live Telemetry:"));
        assert!(outcome.terminal_card.contains("Warnings:"));
        assert!(outcome.terminal_card.contains("Archive:"));
        assert!(outcome.terminal_card.contains(&outcome.result.sha256));
        assert!(!outcome.terminal_card.contains("node-sim-amd"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn grab_unified_single_layer_with_incidents_ring_wtmp_idle_poll_and_zero_psk_read() {
        let dir = temp_dir("unified-full");
        let sysroot = dir.join("sysroot");
        let state_dir = dir.join("state");
        let providers_dir = dir.join("providers.d");
        let cur_boot = "abcdef12-3456-7890-abcd-ef1234567890";
        setup_basic_sysroot(&sysroot, cur_boot, "node-sim-amd.corp.example");
        fs::create_dir_all(sysroot.join("var/log")).expect("mkdir var/log");
        fs::create_dir_all(sysroot.join("hwbox_fixture")).expect("mkdir fixture");
        fs::create_dir_all(&state_dir).expect("mkdir state");
        fs::create_dir_all(&providers_dir).expect("mkdir providers");

        fs::write(
            sysroot.join("proc/cmdline"),
            "BOOT_IMAGE=/vmlinuz root=/dev/sda1 idle=poll mce=ignore_ce\n",
        )
        .expect("cmdline");
        fs::write(
            sysroot.join("hwbox_fixture/live_kmsg.log"),
            "[  100.1] node-sim-amd worker_a[11]: segfault at 7f0000001234 ip 00007f0000000100 sp 00007fff12345678 error 4 in worker_a[400000+10000]\n",
        )
        .expect("live_kmsg");
        fs::write(
            sysroot.join("var/log/mcelog"),
            "node-sim-amd mcelog: Hardware event SN-GRAB-9988\n",
        )
        .expect("mcelog");

        // Binary wtmp fixture with boot + shutdown + boot records
        let mut wtmp_raw = Vec::new();
        wtmp_raw.extend_from_slice(&make_utmp_chunk(
            UT_BOOT_TIME,
            0,
            "system boot",
            "reboot",
            "node-sim-amd.corp.example",
            1_796_500_000,
        ));
        wtmp_raw.extend_from_slice(&make_utmp_chunk(
            UT_RUN_LVL,
            0,
            "system down",
            "shutdown",
            "6.8.0-sim",
            1_796_550_000,
        ));
        wtmp_raw.extend_from_slice(&make_utmp_chunk(
            UT_BOOT_TIME,
            0,
            "system boot",
            "reboot",
            "6.8.0-sim",
            1_796_551_000,
        ));
        fs::write(sysroot.join("var/log/wtmp"), &wtmp_raw).expect("wtmp");

        // Blackbox ring with current-boot telemetry frames (99.5% busy without pkg_power -> idle=poll guard!)
        let ring_path = state_dir.join("blackbox.ring");
        {
            let mut ring = RingBuffer::open_or_create(&ring_path, FRAME_SIZE * 16).expect("ring");
            for (seq, wall_s) in [
                (1u64, 1_796_558_390i64),
                (2, 1_796_558_392),
                (3, 1_796_558_394),
            ] {
                let mut f = IngestFrameV1::new_telemetry(
                    seq,
                    cur_boot,
                    seq * 2_000_000_000,
                    wall_s * 1_000_000_000,
                );
                f.provider_kind = PROVIDER_NATIVE;
                f.provider_state = PROVIDER_STATE_OK;
                f.set_cpu_busy_bp(Some(9950));
                f.set_cpu_temp_max_mc(Some(62_000));
                ring.write_frame(&f).expect("write frame");
            }
        }

        // Seed 2 historical incidents + mark cur_boot collected so auto-collect does not add a 3rd.
        let store = IncidentStore::new(state_dir.clone(), 10);
        store.write_last_boot_id(cur_boot).expect("last_boot_id");
        let id1 = store.allocate_incident_id(1_796_550_000, "11112222");
        let inc1 = make_incident(
            &id1,
            1_796_550_000,
            "11112222",
            "node-sim-amd.corp.example",
            "P1 memory_ecc_ue on node-sim-amd",
            "SN-GRAB-9988",
        );
        store
            .save_incident(
                &inc1,
                &[
                    (
                        "pstore/dmesg-corrupt.enc.z".to_string(),
                        b"NOT_ZLIB_CORRUPT_CANARY".to_vec(),
                    ),
                    ("smbios_dmi.bin".to_string(), vec![0u8; 64]),
                ],
            )
            .expect("save inc1");
        let id2 = store.allocate_incident_id(1_796_555_000, "33334444");
        let inc2 = make_incident(
            &id2,
            1_796_555_000,
            "33334444",
            "node-sim-amd.corp.example",
            "P1 memory_ecc_ue second incident",
            "SN-GRAB-9988",
        );
        store.save_incident(&inc2, &[]).expect("save inc2");

        // PSK file with 0o600 Unix permissions (strict CI rule) + secret canary
        let psk_secret = "CANARY_GRAB_ZERO_READ_PSK_SECRET_001122334455";
        let psk_path = dir.join("remote-udp.psk");
        fs::write(&psk_path, format!("{psk_secret}\n")).expect("write psk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&psk_path, fs::Permissions::from_mode(0o600))
                .expect("chmod 600 psk");
        }
        fs::write(
            providers_dir.join("10-sim.toml"),
            "name = \"hw-probe\"\npriority = 10\nenabled = true\ncommand = [\"/usr/bin/hw-probe\"]\napi_key = \"GRAB_PROVIDER_SECRET_CANARY\"\n",
        )
        .expect("write provider");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: vec![providers_dir],
            remote_udp: RemoteUdpConfig {
                enabled: true,
                targets: vec!["192.0.2.10:51400".to_string()],
                psk_file: Some(psk_path),
                hostname_override: Some("node-sim-amd".to_string()),
                send_every_n_frames: 1,
            },
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_558_400, 0));

        let out_file = dir.join("unified.tar.gz");
        let outcome = execute_grab_with(
            &cfg,
            &sysfs,
            clock.clone(),
            &GrabOptions {
                out_path: Some(out_file.clone()),
                ..GrabOptions::default()
            },
        )
        .expect("unified grab");

        assert_eq!(outcome.result.incident_count, 2);
        assert!(outcome.result.full_ring_included);
        assert!(outcome.result.live_included);
        assert!(outcome.manifest.boot_history_included);
        assert_eq!(
            outcome.result.latest_verdict.as_deref(),
            Some("P1 memory_ecc_ue")
        );
        assert_eq!(outcome.result.active_provider.as_deref(), Some("native"));
        assert!(
            outcome
                .terminal_card
                .contains("(host /proc/cmdline idle=poll applied)"),
            "terminal card missing idle=poll note:\n{}",
            outcome.terminal_card
        );
        let card_lines = outcome.terminal_card.lines().count();
        assert!(
            (15..=30).contains(&card_lines),
            "terminal card should stay compact (~20-28 lines), got {card_lines} lines:\n{}",
            outcome.terminal_card
        );
        assert!(outcome
            .manifest
            .warnings
            .contains(&"redaction_omitted_corrupt_pstore".to_string()));
        assert!(outcome
            .manifest
            .warnings
            .contains(&"redaction_omitted_artifacts".to_string()));

        // Determinism check: identical clock produces byte-for-byte identical archive & sha256.
        let out_file2 = dir.join("unified-2.tar.gz");
        let outcome2 = execute_grab_with(
            &cfg,
            &sysfs,
            clock,
            &GrabOptions {
                out_path: Some(out_file2.clone()),
                ..GrabOptions::default()
            },
        )
        .expect("deterministic repeat");
        assert_eq!(outcome.result.sha256, outcome2.result.sha256);
        assert_eq!(fs::read(&out_file).unwrap(), fs::read(&out_file2).unwrap());

        let root = &outcome.result.archive_root;
        let entries = read_tar_entries(&out_file);
        let paths: Vec<&str> = entries.iter().map(|(p, _)| p.as_str()).collect();

        // Single-layer verification (zero nested .tar.gz)
        assert!(paths.iter().all(|p| !p.ends_with(".tar.gz")));
        assert!(paths.iter().all(|p| !p.ends_with("smbios_dmi.bin")));
        assert!(paths.iter().all(|p| !p.ends_with("dmesg-corrupt.enc.z")));

        for required in [
            format!("{root}/GRAB_SUMMARY.txt"),
            format!("{root}/manifest.json"),
            format!("{root}/REDACTION_NOTICE.txt"),
            format!("{root}/doctor.json"),
            format!("{root}/api_status.json"),
            format!("{root}/config_redacted.toml"),
            format!("{root}/providers_redacted/10-sim.toml"),
            format!("{root}/live/LIVE_SUMMARY.txt"),
            format!("{root}/live/live_report.json"),
            format!("{root}/live/raw/live_kernel_tail.log"),
            format!("{root}/live/raw/mcelog_tail.log"),
            format!("{root}/live/raw/blackbox_live_tail.ring"),
            format!("{root}/incidents/{id2}/SUMMARY.txt"),
            format!("{root}/incidents/{id2}/report.json"),
            format!("{root}/incidents/{id1}/SUMMARY.txt"),
            format!("{root}/incidents/{id1}/report.json"),
            format!("{root}/incidents/{id1}/REDACTION_NOTICE.txt"),
            format!("{root}/raw/blackbox_full.ring"),
            format!("{root}/raw/blackbox_boots.txt"),
            format!("{root}/raw/boot_history.txt"),
        ] {
            assert!(
                paths.contains(&required.as_str()),
                "missing expected entry '{required}'; paths={paths:?}"
            );
        }

        for (p, data) in &entries {
            let text = String::from_utf8_lossy(data);
            assert!(!text.contains(psk_secret), "PSK leaked into {p}");
            assert!(
                !text.contains("GRAB_PROVIDER_SECRET_CANARY"),
                "provider secret leaked into {p}"
            );
            if !p.ends_with(".ring") {
                for leak in ["node-sim-amd.corp.example", "node-sim-amd", "SN-GRAB-9988"] {
                    assert!(!text.contains(leak), "'{leak}' leaked into {p}:\n{text}");
                }
            }
            if p == &format!("{root}/GRAB_SUMMARY.txt") {
                assert!(
                    text.contains("(host /proc/cmdline idle=poll applied)"),
                    "GRAB_SUMMARY.txt missing idle=poll waveform note:\n{text}"
                );
            } else if p == &format!("{root}/live/LIVE_SUMMARY.txt") {
                assert!(
                    text.contains("(host /proc/cmdline idle=poll applied)"),
                    "LIVE_SUMMARY.txt missing idle=poll waveform note:\n{text}"
                );
            } else if p == &format!("{root}/live/live_report.json") {
                let snap: LiveSnapshotV1 = serde_json::from_slice(data).expect("parse live snap");
                assert_eq!(snap.schema_version, LIVE_SNAPSHOT_SCHEMA_VERSION);
                assert_eq!(snap.host.hostname, "REDACTED-HOST");
                assert_eq!(
                    snap.oc_posture.as_ref().map(|o| o.status),
                    Some(OcPostureStatus::Unknown)
                );
            } else if p == &format!("{root}/raw/boot_history.txt") {
                assert!(text.contains("REDACTED-HOST"));
                assert!(text.contains("Graceful Shutdown Before Boot: true"));
            } else if p == &format!("{root}/doctor.json") {
                assert!(text.contains("contents not read during bundle"));
                assert!(!text.contains("PSK loaded"));
            } else if p == &format!("{root}/config_redacted.toml") {
                assert!(text.contains("NEVER read or bundled"));
            } else if p == &format!("{root}/manifest.json") {
                let m: GrabManifestV1 = serde_json::from_slice(data).expect("parse manifest");
                assert_eq!(m.incident_count, 2);
                assert_eq!(m.incidents[0].incident_id, id2);
                assert_eq!(m.incidents[1].incident_id, id1);
                assert_eq!(m.incidents[0].relative_dir, format!("incidents/{id2}"));
            }
        }

        // Single-line JSON output check (zero newlines)
        let json_line = format_grab_result_json(&outcome.result).expect("format json");
        assert!(!json_line.contains('\n'));
        assert!(!json_line.contains('\r'));
        let back: GrabResultV1 = serde_json::from_str(&json_line).expect("parse GrabResultV1");
        assert_eq!(back, outcome.result);

        // Also verify --raw-id preserves hostname while STILL enforcing zero-PSK & 0o600 mode.
        let out_raw = dir.join("unified-raw-id.tar.gz");
        let raw_outcome = execute_grab_with(
            &cfg,
            &sysfs,
            Arc::new(MockClock::from_secs(1_796_558_400, 0)),
            &GrabOptions {
                out_path: Some(out_raw.clone()),
                redact: Some(false),
                ..GrabOptions::default()
            },
        )
        .expect("unified raw-id grab");
        assert!(!raw_outcome.result.redacted);
        assert_eq!(
            raw_outcome.manifest.host_hostname,
            "node-sim-amd.corp.example"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&out_raw).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "--raw-id grab archive must be 0600");
        }
        let raw_entries = read_tar_entries(&out_raw);
        let mut saw_raw_boot_host = false;
        for (p, data) in &raw_entries {
            let text = String::from_utf8_lossy(data);
            assert!(!text.contains(psk_secret), "PSK leaked in --raw-id: {p}");
            assert!(
                !text.contains("GRAB_PROVIDER_SECRET_CANARY"),
                "provider secret leaked in --raw-id: {p}"
            );
            if p.ends_with("/raw/boot_history.txt") && text.contains("node-sim-amd.corp.example") {
                saw_raw_boot_host = true;
            }
        }
        assert!(
            saw_raw_boot_host,
            "expected unredacted ut_host in --raw-id boot_history.txt"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn grab_last_zero_no_collect_and_bundle_config_defaults_behave_accurately() {
        let dir = temp_dir("last-zero-nocollect");
        let sysroot = dir.join("sysroot");
        let state_dir = dir.join("state");
        let custom_out = dir.join("custom-out");
        setup_basic_sysroot(
            &sysroot,
            "99990000-1111-2222-3333-444455556666",
            "node-sim-el7",
        );
        // Put pstore crash artifact so auto-collect WOULD trigger unless --no-collect or --last 0!
        fs::create_dir_all(sysroot.join("sys/fs/pstore")).expect("mkdir pstore");
        fs::write(
            sysroot.join("sys/fs/pstore/dmesg-efi-1"),
            b"Kernel panic - not syncing: Fatal exception\n",
        )
        .expect("pstore");
        fs::create_dir_all(&state_dir).expect("mkdir state");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            bundle: BundleConfig {
                default_last: 2,
                default_full_ring: false,
                default_redact: false,
                default_output_dir: custom_out.to_string_lossy().to_string(),
                ..BundleConfig::default()
            },
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_558_500, 0));

        // 1. --no-collect must NEVER create incidents/, last_boot_id, or kdump_ownership.json
        //    even when crash evidence exists in pstore!
        let ro_outcome = execute_grab_with(
            &cfg,
            &sysfs,
            clock.clone(),
            &GrabOptions {
                no_collect: true,
                ..GrabOptions::default()
            },
        )
        .expect("no-collect grab");
        assert!(!state_dir.join("incidents").exists());
        assert!(!state_dir.join("last_boot_id").exists());
        assert!(!state_dir.join("kdump_ownership.json").exists());
        assert!(ro_outcome.manifest.no_collect);
        assert!(!ro_outcome.result.redacted);
        assert!(!ro_outcome.result.full_ring_included);
        assert!(!ro_outcome
            .manifest
            .warnings
            .contains(&"blackbox_ring_absent".to_string()));
        // Raw-id default filename includes sanitized hostname and resides in default_output_dir.
        let ro_path = PathBuf::from(&ro_outcome.result.output_path);
        assert_eq!(ro_path.parent().unwrap(), custom_out.as_path());
        assert!(ro_path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("hwbox-grab-node-sim-el7-"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&ro_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "--raw-id grab archive must have mode 0600");
        }

        // 2. --last 0 skips incidents without warning "no_historical_incidents" and without collect
        let zero_out = dir.join("last-zero.tar.gz");
        let zero_outcome = execute_grab_with(
            &cfg,
            &sysfs,
            clock.clone(),
            &GrabOptions {
                out_path: Some(zero_out),
                last_n: Some(0),
                redact: Some(true),
                ..GrabOptions::default()
            },
        )
        .expect("--last 0 grab");
        assert_eq!(zero_outcome.result.incident_count, 0);
        assert_eq!(zero_outcome.manifest.requested_last, 0);
        assert!(!zero_outcome
            .manifest
            .warnings
            .contains(&"no_historical_incidents".to_string()));
        assert!(!state_dir.join("incidents").exists());

        // 3. Smart auto-collect triggers when pstore crash evidence exists and !no_collect && last > 0
        let auto_out = dir.join("auto-collect.tar.gz");
        let auto_outcome = execute_grab_with(
            &cfg,
            &sysfs,
            clock,
            &GrabOptions {
                out_path: Some(auto_out),
                ..GrabOptions::default()
            },
        )
        .expect("smart auto-collect grab");
        assert_eq!(auto_outcome.result.incident_count, 1);
        assert!(state_dir.join("last_boot_id").is_file());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn grab_rejects_symlink_output_symlink_parent_and_oversized_ring() {
        let dir = temp_dir("security-guards");
        let sysroot = dir.join("sysroot");
        let state_dir = dir.join("state");
        setup_basic_sysroot(
            &sysroot,
            "aaaa1111-2222-3333-4444-555566667777",
            "node-sim-amd",
        );
        fs::create_dir_all(&state_dir).expect("mkdir state");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_558_600, 0));

        // Directory as -o must fail
        let dir_err = execute_grab_with(
            &cfg,
            &sysfs,
            clock.clone(),
            &GrabOptions {
                out_path: Some(dir.clone()),
                no_collect: true,
                ..GrabOptions::default()
            },
        )
        .expect_err("directory -o must fail");
        assert!(dir_err.contains("directory"), "unexpected err: {dir_err}");

        #[cfg(unix)]
        {
            // Symlink at -o target must be rejected
            let victim = dir.join("victim.txt");
            fs::write(&victim, b"untouched").unwrap();
            let sym_out = dir.join("link.tar.gz");
            std::os::unix::fs::symlink(&victim, &sym_out).unwrap();
            let sym_err = execute_grab_with(
                &cfg,
                &sysfs,
                clock.clone(),
                &GrabOptions {
                    out_path: Some(sym_out),
                    no_collect: true,
                    ..GrabOptions::default()
                },
            )
            .expect_err("symlink -o must be rejected");
            assert!(sym_err.contains("symlink"), "unexpected err: {sym_err}");
            assert_eq!(fs::read(&victim).unwrap(), b"untouched");

            // Symlink parent directory must be rejected
            let real_dir = dir.join("real-out");
            fs::create_dir_all(&real_dir).unwrap();
            let sym_parent = dir.join("sym-parent");
            std::os::unix::fs::symlink(&real_dir, &sym_parent).unwrap();
            let parent_err = execute_grab_with(
                &cfg,
                &sysfs,
                clock.clone(),
                &GrabOptions {
                    out_path: Some(sym_parent.join("grab.tar.gz")),
                    no_collect: true,
                    ..GrabOptions::default()
                },
            )
            .expect_err("symlink parent must be rejected");
            assert!(
                parent_err.contains("symlink"),
                "unexpected err: {parent_err}"
            );

            // Symlink blackbox.ring when full_ring is requested must be rejected
            let other_ring = dir.join("other.ring");
            fs::write(&other_ring, b"fake").unwrap();
            let sym_ring = state_dir.join("blackbox.ring");
            std::os::unix::fs::symlink(&other_ring, &sym_ring).unwrap();
            let ring_sym_err = execute_grab_with(
                &cfg,
                &sysfs,
                clock.clone(),
                &GrabOptions {
                    out_path: Some(dir.join("ring-sym.tar.gz")),
                    no_collect: true,
                    ..GrabOptions::default()
                },
            )
            .expect_err("symlink ring must be rejected");
            assert!(
                ring_sym_err.contains("symlink"),
                "unexpected err: {ring_sym_err}"
            );
            fs::remove_file(&sym_ring).unwrap();
        }

        // Oversized (> 16 MiB) blackbox.ring must be rejected when full_ring is requested
        let big_ring = state_dir.join("blackbox.ring");
        let f = fs::File::create(&big_ring).expect("create big ring");
        f.set_len(16 * 1024 * 1024 + 4096).expect("set_len");
        drop(f);
        let big_err = execute_grab_with(
            &cfg,
            &sysfs,
            clock,
            &GrabOptions {
                out_path: Some(dir.join("oversized-ring.tar.gz")),
                no_collect: true,
                ..GrabOptions::default()
            },
        )
        .expect_err("oversized ring must be rejected");
        assert!(big_err.contains("16 MiB"), "unexpected err: {big_err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn grab_cli_json_and_quiet_emit_expected_stdout_and_zero_stderr_on_success() {
        let dir = temp_dir("cli-json");
        let sysroot = dir.join("sysroot");
        let state_dir = dir.join("state");
        setup_basic_sysroot(
            &sysroot,
            "bbbb1111-2222-3333-4444-555566667777",
            "node-sim-amd",
        );
        fs::create_dir_all(&state_dir).expect("mkdir state");

        let cfg_path = dir.join("hwbox.toml");
        fs::write(
            &cfg_path,
            format!(
                "state_dir = \"{}\"\nenable_turbostat = false\nenable_sensors = false\n",
                state_dir.to_string_lossy().replace('\\', "\\\\")
            ),
        )
        .expect("write cfg");

        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_558_700, 0));

        // 1. --json: exit 0, 0-byte stderr, exact single-line GrabResultV1 on stdout
        let out_json = dir.join("cli-json.tar.gz");
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let rc = run_with_deps(
            &[
                "--no-collect".to_string(),
                "--json".to_string(),
                "--config".to_string(),
                cfg_path.to_string_lossy().to_string(),
                "-o".to_string(),
                out_json.to_string_lossy().to_string(),
            ],
            &sysfs,
            clock.clone(),
            &mut stdout_buf,
            &mut stderr_buf,
            None,
            None,
        );
        assert_eq!(rc, 0, "stderr={}", String::from_utf8_lossy(&stderr_buf));
        assert!(
            stderr_buf.is_empty(),
            "expected 0-byte stderr on --json success, got: {}",
            String::from_utf8_lossy(&stderr_buf)
        );
        let stdout_str = String::from_utf8(stdout_buf).expect("valid utf-8 stdout");
        let lines: Vec<&str> = stdout_str.lines().collect();
        assert_eq!(
            lines.len(),
            1,
            "expected single-line JSON stdout, got: {stdout_str:?}"
        );
        let res: GrabResultV1 = serde_json::from_str(lines[0]).expect("parse GrabResultV1");
        assert!(res.ok);
        assert_eq!(res.hwbox_version, PRODUCT_VERSION);
        assert_eq!(res.archive_format.as_deref(), Some("tar.gz"));
        assert!(res.truncation_report.is_none());
        assert!(out_json.is_file());

        // 2. --quiet: concise bundle created / size / sha256 only, 0-byte stderr
        let out_quiet = dir.join("cli-quiet.tar.gz");
        let mut q_out = Vec::new();
        let mut q_err = Vec::new();
        let q_rc = run_with_deps(
            &[
                "--no-collect".to_string(),
                "--quiet".to_string(),
                "--config".to_string(),
                cfg_path.to_string_lossy().to_string(),
                "-o".to_string(),
                out_quiet.to_string_lossy().to_string(),
            ],
            &sysfs,
            clock.clone(),
            &mut q_out,
            &mut q_err,
            None,
            None,
        );
        assert_eq!(q_rc, 0);
        assert!(q_err.is_empty());
        let q_txt = String::from_utf8(q_out).expect("quiet utf-8");
        assert!(q_txt.contains("bundle created:"));
        assert!(q_txt.contains("size:"));
        assert!(q_txt.contains("sha256:"));
        assert!(!q_txt.contains("=== HWBOX GRAB"));

        // 3. --help: exit 0, usage on stdout, 0-byte stderr
        let mut h_out = Vec::new();
        let mut h_err = Vec::new();
        assert_eq!(
            run_with_deps(
                &["--help".to_string()],
                &sysfs,
                clock.clone(),
                &mut h_out,
                &mut h_err,
                None,
                None,
            ),
            0
        );
        assert!(h_err.is_empty());
        assert!(String::from_utf8_lossy(&h_out).contains("Usage: hwbox grab"));

        // 4. Conflicting flags: exit 1, error on stderr, empty stdout
        let mut e_out = Vec::new();
        let mut e_err = Vec::new();
        assert_eq!(
            run_with_deps(
                &["--redact".to_string(), "--raw-id".to_string()],
                &sysfs,
                clock,
                &mut e_out,
                &mut e_err,
                None,
                None,
            ),
            1
        );
        assert!(e_out.is_empty());
        assert!(String::from_utf8_lossy(&e_err).contains("mutually exclusive"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn grab_hardening_blocks_nested_symlink_ancestors_login_only_wtmp_nested_tarballs_and_corrupt_incidents(
    ) {
        let dir = temp_dir("redteam-p1-p2");
        let sysroot = dir.join("sysroot");
        let state_dir = dir.join("state");
        setup_basic_sysroot(
            &sysroot,
            "cccc1111-2222-3333-4444-555566667777",
            "localhost",
        );
        fs::create_dir_all(sysroot.join("var/log")).expect("mkdir var/log");
        fs::create_dir_all(sysroot.join("sys/fs/pstore")).expect("mkdir pstore");
        fs::create_dir_all(&state_dir).expect("mkdir state");

        // 1. Post-logrotate login-only wtmp (ut_type=7 USER_PROCESS, 0 lifecycle records):
        //    MUST NOT fall back to login records or leak SSH usernames under --redact!
        let mut login_only_wtmp = Vec::new();
        login_only_wtmp.extend_from_slice(&make_utmp_chunk(
            7,
            4242,
            "pts/0",
            "ssh_ops_canary",
            "192.0.2.55",
            1_796_558_000,
        ));
        fs::write(sysroot.join("var/log/wtmp"), &login_only_wtmp).expect("write login-only wtmp");

        // 2. Seed one valid incident (with a pre-existing nested .tar.gz and login-only wtmp_recent.json)
        //    plus one corrupt incident directory whose report.json is malformed.
        let store = IncidentStore::new(state_dir.clone(), 10);
        store
            .write_last_boot_id("cccc1111-2222-3333-4444-555566667777")
            .expect("last_boot_id");
        let valid_id = store.allocate_incident_id(1_796_550_000, "11112222");
        let valid_inc = make_incident(
            &valid_id,
            1_796_550_000,
            "11112222",
            "localhost",
            "P1 memory_ecc_ue on localhost",
            "SN-SIM-4455",
        );
        let wtmp_recent_json = serde_json::to_vec_pretty(&json!([
            {
                "ut_type": 7,
                "ut_pid": 4242,
                "ut_line": "pts/0",
                "ut_user": "ssh_json_canary",
                "ut_host": "198.51.100.77",
                "tv_sec": 1796558000
            },
            {
                "ut_type": 2,
                "ut_pid": 0,
                "ut_line": "~",
                "ut_user": "reboot",
                "ut_host": "6.8.0-sim",
                "tv_sec": 1796550000
            }
        ]))
        .unwrap();
        store
            .save_incident(
                &valid_inc,
                &[
                    (
                        "nested_old.tar.gz".to_string(),
                        b"FAKE_TARBALL_BYTES".to_vec(),
                    ),
                    ("sub/legacy.tgz".to_string(), b"FAKE_TGZ_BYTES".to_vec()),
                    ("wtmp_recent.json".to_string(), wtmp_recent_json),
                ],
            )
            .expect("save valid incident");

        let corrupt_id = "20261206T235959Z-0000-deadbeef";
        let corrupt_dir = state_dir.join("incidents").join(corrupt_id);
        fs::create_dir_all(&corrupt_dir).expect("mkdir corrupt incident");
        fs::write(corrupt_dir.join("report.json"), b"{not-valid-json").expect("write corrupt");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_558_800, 0));

        let out_file = dir.join("hardened.tar.gz");
        let outcome = execute_grab_with(
            &cfg,
            &sysfs,
            clock.clone(),
            &GrabOptions {
                out_path: Some(out_file.clone()),
                no_collect: true,
                redact: Some(true),
                ..GrabOptions::default()
            },
        )
        .expect("hardened grab succeeds");

        // P1-4: login-only wtmp yields boot_history_included=false + warning, ZERO SSH usernames
        assert!(!outcome.manifest.boot_history_included);
        assert!(outcome
            .manifest
            .warnings
            .contains(&"boot_history_unavailable".to_string()));
        // P2-4b: corrupt incident reported in warnings instead of silently dropped
        assert!(outcome
            .manifest
            .warnings
            .contains(&format!("skipped_corrupt_incident:{corrupt_id}")));
        // P2-3: pre-existing nested .tar.gz / .tgz skipped and reported in warnings
        assert!(outcome
            .manifest
            .warnings
            .iter()
            .any(|w| w.contains("skipped_nested_archive") && w.contains("nested_old.tar.gz")));
        assert!(outcome
            .manifest
            .warnings
            .iter()
            .any(|w| w.contains("skipped_nested_archive") && w.contains("legacy.tgz")));

        let root = &outcome.result.archive_root;
        let entries = read_tar_entries(&out_file);
        for (p, data) in &entries {
            assert!(
                !p.ends_with(".tar.gz") && !p.ends_with(".tgz"),
                "flat single-layer violated by nested archive entry: {p}"
            );
            assert!(
                !p.ends_with("/raw/boot_history.txt"),
                "login-only wtmp must not generate boot_history.txt"
            );
            let text = String::from_utf8_lossy(data);
            assert!(
                !text.contains("ssh_ops_canary"),
                "SSH username leaked into {p}"
            );
            assert!(
                !text.contains("ssh_json_canary"),
                "wtmp_recent.json SSH username leaked into {p}"
            );
            assert!(
                !text.contains("198.51.100.77"),
                "wtmp_recent.json SSH host IP leaked into {p}"
            );
            // P2-4c: hostname == "localhost" still redacted consistently in live/LIVE_SUMMARY.txt
            if p == &format!("{root}/live/LIVE_SUMMARY.txt")
                || p == &format!("{root}/GRAB_SUMMARY.txt")
            {
                assert!(
                    text.contains("Host:            REDACTED-HOST"),
                    "expected Host: REDACTED-HOST in {p}:\n{text}"
                );
            }
            if p.ends_with("/raw/wtmp_recent.json") {
                assert!(text.contains("REDACTED-USER"));
                assert!(text.contains("REDACTED-HOST"));
                assert!(text.contains("\"reboot\""));
            }
        }

        // P1-3 (Unix): nested symlink ancestors & early default_output_dir symlink guard BEFORE auto-collect
        #[cfg(unix)]
        {
            let real_target = dir.join("real-target");
            fs::create_dir_all(real_target.join("existing_sub")).unwrap();
            let sym_dir = dir.join("sym-dir");
            std::os::unix::fs::symlink(&real_target, &sym_dir).unwrap();

            // Attack 1: -o <dir>/sym-dir/existing_sub/out.tar.gz
            let err1 = execute_grab_with(
                &cfg,
                &sysfs,
                clock.clone(),
                &GrabOptions {
                    out_path: Some(sym_dir.join("existing_sub").join("out.tar.gz")),
                    no_collect: true,
                    ..GrabOptions::default()
                },
            )
            .expect_err("nested existing subdir under symlink ancestor must fail");
            assert!(err1.contains("symlink"), "unexpected err1: {err1}");

            // Attack 2: -o <dir>/sym-dir/existing_sub/new_sub/out.tar.gz
            let err2 = execute_grab_with(
                &cfg,
                &sysfs,
                clock.clone(),
                &GrabOptions {
                    out_path: Some(
                        sym_dir
                            .join("existing_sub")
                            .join("new_sub")
                            .join("out.tar.gz"),
                    ),
                    no_collect: true,
                    ..GrabOptions::default()
                },
            )
            .expect_err("non-existent nested subdir under symlink ancestor must fail");
            assert!(err2.contains("symlink"), "unexpected err2: {err2}");

            // Attack 3: omitted -o with symlink default_output_dir must fail BEFORE auto-collect!
            let fresh_state = dir.join("fresh-state-symlink-guard");
            fs::create_dir_all(&fresh_state).unwrap();
            fs::write(
                sysroot.join("sys/fs/pstore/dmesg-efi-1"),
                b"Kernel panic - not syncing: test\n",
            )
            .unwrap();
            let sym_cfg = HwboxConfig {
                state_dir: fresh_state.clone(),
                providers_dirs: Vec::new(),
                bundle: BundleConfig {
                    default_output_dir: sym_dir.join("existing_sub").to_string_lossy().to_string(),
                    ..BundleConfig::default()
                },
                enable_turbostat: false,
                enable_sensors: false,
                ..HwboxConfig::default()
            };
            let err3 = execute_grab_with(&sym_cfg, &sysfs, clock, &GrabOptions::default())
                .expect_err("symlink default_output_dir must fail");
            assert!(err3.contains("symlink"), "unexpected err3: {err3}");
            assert!(
                !fresh_state.join("incidents").exists(),
                "symlink default_output_dir must fail BEFORE auto-collect mutates state_dir"
            );
            assert!(!fresh_state.join("last_boot_id").exists());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn grab_parses_history_and_timeout_flags() {
        let parsed = parse_grab_args(&[
            "--no-collect".to_string(),
            "--history".to_string(),
            "--since-boots=6".to_string(),
            "--since-days".to_string(),
            "15".to_string(),
            "--collector-timeout".to_string(),
            "7".to_string(),
            "--total-timeout=40s".to_string(),
        ])
        .expect("parse grab flags")
        .expect("not help");
        assert!(parsed.opts.no_collect);
        assert!(parsed.opts.diagnostics.history_included);
        assert_eq!(parsed.opts.diagnostics.since_boots, 6);
        assert_eq!(parsed.opts.diagnostics.since_days, 15);
        assert_eq!(parsed.opts.diagnostics.collector_timeout_ms, 7_000);
        assert_eq!(parsed.opts.diagnostics.total_timeout_ms, 40_000);
    }

    #[test]
    fn parse_grab_args_v090_flags_aliases_defaults_and_exclusivity() {
        let args =
            |items: &[&str]| -> Vec<String> { items.iter().map(|s| (*s).to_string()).collect() };

        // 4A default: history enabled unless --no-history is given.
        let bare = parse_grab_args(&args(&[])).unwrap().unwrap();
        assert!(bare.opts.diagnostics.history_included);
        assert!(!bare.opts.no_history);
        assert!(!bare.opts.yes);
        assert!(!bare.opts.fast);
        assert!(!bare.opts.full);
        assert_eq!(bare.opts.format, None);
        assert_eq!(bare.opts.redact, None);

        // --no-history opts out of 4A default history.
        let no_hist = parse_grab_args(&args(&["--no-history"])).unwrap().unwrap();
        assert!(!no_hist.opts.diagnostics.history_included);
        assert!(no_hist.opts.no_history);

        // --raw alias, -y/--yes, --out=, --format, --fast.
        let fast = parse_grab_args(&args(&[
            "--fast",
            "--raw",
            "-y",
            "--format=zip",
            "--out=/tmp/fast-out.zip",
        ]))
        .unwrap()
        .unwrap();
        assert!(fast.opts.fast);
        assert!(!fast.opts.full);
        assert_eq!(fast.opts.redact, Some(false));
        assert!(fast.opts.yes);
        assert_eq!(fast.opts.format, Some(ArchiveFormat::Zip));
        assert_eq!(fast.opts.out_path, Some(PathBuf::from("/tmp/fast-out.zip")));
        assert!(fast
            .opts
            .diagnostics
            .collector_filter
            .as_ref()
            .expect("fast filter")
            .is_filtered());
        assert_eq!(
            fast.opts.diagnostics.collector_filter.as_ref().unwrap(),
            &CollectorFilter::parse("fast").unwrap()
        );

        // --full, --yes, --format tgz, --out.
        let full = parse_grab_args(&args(&[
            "--full",
            "--yes",
            "--format",
            "tgz",
            "--out",
            "/tmp/full-out.tgz",
        ]))
        .unwrap()
        .unwrap();
        assert!(full.opts.full);
        assert!(!full.opts.fast);
        assert!(full.opts.yes);
        assert_eq!(full.opts.format, Some(ArchiveFormat::TarGz));
        assert!(full.opts.diagnostics.history_included);

        // Invalid --format values contain both tokens expected by api_grab and tests.
        for bad in [
            args(&["--format", "tar"]),
            args(&["--format=7z"]),
            args(&["--format"]),
        ] {
            let err = parse_grab_args(&bad).expect_err("invalid --format must fail");
            assert!(
                err.contains("invalid --format") && err.contains("invalid_archive_format"),
                "unexpected error for {bad:?}: {err}"
            );
        }

        // Mutual exclusivity checks in all flag orders.
        for conflict in [
            args(&["--redact", "--raw"]),
            args(&["--fast", "--full"]),
            args(&["--full", "--fast"]),
            args(&["--fast", "--collectors", "gpu"]),
            args(&["--collectors=gpu", "--fast"]),
            args(&["--history", "--no-history"]),
            args(&["--no-history", "--include-pre-install"]),
        ] {
            let err = parse_grab_args(&conflict).expect_err("conflict must fail");
            assert!(
                err.contains("mutually exclusive"),
                "expected 'mutually exclusive' for {conflict:?}, got: {err}"
            );
        }

        // Usage mentions new flags and aliases.
        assert!(GRAB_USAGE.contains("pack, log"));
        assert!(GRAB_USAGE.contains("--format"));
        assert!(GRAB_USAGE.contains("--fast"));
        assert!(GRAB_USAGE.contains("--full"));
        assert!(GRAB_USAGE.contains("--no-history"));
        assert!(GRAB_USAGE.contains("--raw"));
        assert!(GRAB_USAGE.contains("--yes"));
    }

    #[test]
    fn grab_zip_mode_default_budget_conflict_warning_and_prompt_flows() {
        let dir = temp_dir("v090-zip-prompt");
        let sysroot = dir.join("sysroot");
        let state_dir = dir.join("state");
        let out_dir = dir.join("out");
        setup_basic_sysroot(
            &sysroot,
            "dddd1111-2222-3333-4444-555566667777",
            "node-sim-zip",
        );
        fs::create_dir_all(&state_dir).expect("mkdir state");
        fs::create_dir_all(&out_dir).expect("mkdir out");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            bundle: BundleConfig {
                default_output_dir: out_dir.to_string_lossy().to_string(),
                ..BundleConfig::default()
            },
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let cfg_path = dir.join("hwbox.toml");
        fs::write(
            &cfg_path,
            format!(
                "state_dir = \"{}\"\nenable_turbostat = false\nenable_sensors = false\n[bundle]\ndefault_output_dir = \"{}\"\n",
                state_dir.to_string_lossy().replace('\\', "\\\\"),
                out_dir.to_string_lossy().replace('\\', "\\\\"),
            ),
        )
        .expect("write cfg");
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_559_000, 0));

        // 1. Default filename with --format zip, --neutral-root, and determinism.
        let z1 = execute_grab_with(
            &cfg,
            &sysfs,
            clock.clone(),
            &GrabOptions {
                no_collect: true,
                format: Some(ArchiveFormat::Zip),
                redact: Some(true),
                ..GrabOptions::default()
            },
        )
        .expect("zip redacted grab");
        assert_eq!(z1.result.archive_format.as_deref(), Some("zip"));
        assert_eq!(z1.manifest.archive_format.as_deref(), Some("zip"));
        assert!(z1.result.truncation_report.is_none());
        let z1_path = PathBuf::from(&z1.result.output_path);
        assert!(z1_path.extension().and_then(|s| s.to_str()) == Some("zip"));
        assert!(!z1_path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .contains("node-sim-zip"));
        let z1_bytes = fs::read(&z1_path).expect("read zip");
        assert_eq!(z1_bytes.len() as u64, z1.result.size_bytes);
        let z1_entries =
            crate::archive_writer::verify_and_extract_zip(&z1_bytes).expect("verify extracted zip");
        assert!(z1_entries
            .iter()
            .any(|(p, _)| p.ends_with("/GRAB_SUMMARY.txt")));
        assert!(z1_entries
            .iter()
            .any(|(p, _)| p.ends_with("/manifest.json")));
        assert!(z1.terminal_card.contains("Format: zip"));
        assert!(z1.terminal_card.contains("unzip -l"));
        let z1_lines = z1.terminal_card.lines().count();
        assert!((15..=30).contains(&z1_lines), "card lines={z1_lines}");

        // Neutral root zip filename.
        let zn = execute_grab_with(
            &cfg,
            &sysfs,
            clock.clone(),
            &GrabOptions {
                no_collect: true,
                format: Some(ArchiveFormat::Zip),
                neutral_root: Some("diag-zip-01".to_string()),
                ..GrabOptions::default()
            },
        )
        .expect("neutral zip grab");
        assert_eq!(
            PathBuf::from(&zn.result.output_path)
                .file_name()
                .unwrap()
                .to_string_lossy(),
            "diag-zip-01.zip"
        );

        // --raw-id zip applies 0o600 on Unix.
        let zraw_path = dir.join("raw-mode.zip");
        let _zraw = execute_grab_with(
            &cfg,
            &sysfs,
            clock.clone(),
            &GrabOptions {
                no_collect: true,
                out_path: Some(zraw_path.clone()),
                redact: Some(false),
                ..GrabOptions::default()
            },
        )
        .expect("raw zip grab");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&zraw_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "--raw zip archive must have mode 0600");
        }

        // 2. Explicit tiny --max-archive-bytes fails before writing file (zero residue).
        let tiny_path = dir.join("tiny-never-created.zip");
        let tiny_err = execute_grab_with(
            &cfg,
            &sysfs,
            clock.clone(),
            &GrabOptions {
                no_collect: true,
                out_path: Some(tiny_path.clone()),
                max_archive_bytes: Some(128),
                ..GrabOptions::default()
            },
        )
        .expect_err("tiny budget must fail");
        assert!(tiny_err.contains("archive_budget_too_small"));
        assert!(!tiny_path.exists());

        // 3. Explicit --format disagreeing with -o extension warns on stderr in normal mode only.
        let conflict_out = dir.join("actually-zip.tar.gz");
        let mut c_stdout = Vec::new();
        let mut c_stderr = Vec::new();
        let c_rc = run_with_deps(
            &[
                "--no-collect".to_string(),
                "--yes".to_string(),
                "--format".to_string(),
                "zip".to_string(),
                "--config".to_string(),
                cfg_path.to_string_lossy().to_string(),
                "-o".to_string(),
                conflict_out.to_string_lossy().to_string(),
            ],
            &sysfs,
            clock.clone(),
            &mut c_stdout,
            &mut c_stderr,
            None,
            Some(true),
        );
        assert_eq!(c_rc, 0);
        assert!(String::from_utf8_lossy(&c_stderr).contains("overrides output extension"));
        assert!(
            crate::archive_writer::verify_and_extract_zip(&fs::read(&conflict_out).unwrap())
                .is_ok()
        );

        // Same conflict under --json emits zero stderr.
        let conflict_json_out = dir.join("actually-zip-json.tar.gz");
        let mut cj_stdout = Vec::new();
        let mut cj_stderr = Vec::new();
        let cj_rc = run_with_deps(
            &[
                "--no-collect".to_string(),
                "--json".to_string(),
                "--format".to_string(),
                "zip".to_string(),
                "--config".to_string(),
                cfg_path.to_string_lossy().to_string(),
                "-o".to_string(),
                conflict_json_out.to_string_lossy().to_string(),
            ],
            &sysfs,
            clock.clone(),
            &mut cj_stdout,
            &mut cj_stderr,
            None,
            Some(true),
        );
        assert_eq!(cj_rc, 0);
        assert!(cj_stderr.is_empty());

        // 4. Interactive redact prompt: EOF aborts with exit 0 and zero files written.
        let eof_out = dir.join("eof-never-written.zip");
        let mut eof_cursor = io::Cursor::new(b"" as &[u8]);
        let mut eof_stdout = Vec::new();
        let mut eof_stderr = Vec::new();
        let eof_rc = run_with_deps(
            &[
                "--no-collect".to_string(),
                "--config".to_string(),
                cfg_path.to_string_lossy().to_string(),
                "-o".to_string(),
                eof_out.to_string_lossy().to_string(),
            ],
            &sysfs,
            clock.clone(),
            &mut eof_stdout,
            &mut eof_stderr,
            Some(&mut eof_cursor),
            Some(true),
        );
        assert_eq!(eof_rc, 0);
        assert!(!eof_out.exists());

        // Interactive redact prompt: "n" writes unredacted archive.
        let raw_prompt_out = dir.join("prompt-raw.zip");
        let mut n_cursor = io::Cursor::new(b"n\n" as &[u8]);
        let mut n_stdout = Vec::new();
        let mut n_stderr = Vec::new();
        let n_rc = run_with_deps(
            &[
                "--no-collect".to_string(),
                "--config".to_string(),
                cfg_path.to_string_lossy().to_string(),
                "-o".to_string(),
                raw_prompt_out.to_string_lossy().to_string(),
            ],
            &sysfs,
            clock,
            &mut n_stdout,
            &mut n_stderr,
            Some(&mut n_cursor),
            Some(true),
        );
        assert_eq!(n_rc, 0);
        assert!(raw_prompt_out.is_file());
        let raw_entries =
            crate::archive_writer::verify_and_extract_zip(&fs::read(&raw_prompt_out).unwrap())
                .unwrap();
        let manifest_raw = raw_entries
            .iter()
            .find(|(p, _)| p.ends_with("/manifest.json"))
            .map(|(_, d)| serde_json::from_slice::<GrabManifestV1>(d).unwrap())
            .unwrap();
        assert!(!manifest_raw.redacted);

        // 5. Neutral-mode terminal card contains zero `hwbox` brand tokens (case-insensitive)
        //    and stays within 15..=30 lines.
        let neutral_out = dir.join("diag-neutral-card.zip");
        let n_card = execute_grab_with(
            &cfg,
            &sysfs,
            Arc::new(MockClock::from_secs(1_796_559_000, 0)),
            &GrabOptions {
                no_collect: true,
                format: Some(ArchiveFormat::Zip),
                neutral_root: Some("diag-neutral-01".to_string()),
                out_path: Some(neutral_out),
                redact: Some(true),
                ..GrabOptions::default()
            },
        )
        .expect("neutral zip grab");
        let n_lines = n_card.terminal_card.lines().count();
        assert!((15..=30).contains(&n_lines), "neutral card lines={n_lines}");
        assert!(
            n_card.terminal_card.contains("=== DIAGNOSTIC BUNDLE (v"),
            "neutral card missing neutral banner:\n{}",
            n_card.terminal_card
        );
        let n_body = n_card
            .terminal_card
            .split("\nArchive:\n")
            .next()
            .unwrap_or(&n_card.terminal_card);
        assert!(
            !n_body.to_ascii_lowercase().contains("hwbox"),
            "neutral card body leaked hwbox brand:\n{n_body}"
        );

        // 6. --full and --collectors are mutually exclusive in both CLI parser and core execution.
        let full_col_err = parse_grab_args(&[
            "--full".to_string(),
            "--collectors".to_string(),
            "edac".to_string(),
        ])
        .expect_err("--full + --collectors must fail parse");
        assert!(full_col_err.contains("mutually exclusive"));

        let full_col_exec_err = execute_grab_with(
            &cfg,
            &sysfs,
            Arc::new(MockClock::from_secs(1_796_559_000, 0)),
            &GrabOptions {
                no_collect: true,
                full: true,
                diagnostics: hwbox_proto::diagnostics::DiagnosticsOptions {
                    collector_filter: Some(CollectorFilter::parse("edac").unwrap()),
                    ..hwbox_proto::diagnostics::DiagnosticsOptions::default()
                },
                ..GrabOptions::default()
            },
        )
        .expect_err("--full + collector_filter must fail execute_grab_with");
        assert!(full_col_exec_err.contains("mutually exclusive"));

        let _ = fs::remove_dir_all(&dir);
    }
}
