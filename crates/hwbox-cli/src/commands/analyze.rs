//! `hwbox analyze` subcommand: incident verdict/timeline viewer and offline `--ring` forensics.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use hwbox_decode::classifier::{
    classify_incident_with_journal_tail_and_cmdline, compute_adaptive_slope_window_s,
    compute_blackbox_tail_summary_with_idle_poll, slice_tail_window, ClassificationInput,
};
use hwbox_os::pstore_kdump::probe_kernel_cmdline;
use hwbox_os::sysfs::RealSysfs;
use hwbox_os::SysfsAccess;
use hwbox_proto::ingest::{
    provider_kind_name, provider_state_name, IngestFrameV1, FRAME_SIZE, FRAME_TYPE_FAULT_PULSE,
    FRAME_TYPE_MARKER, FRAME_TYPE_TELEMETRY, MARKER_CUSTOM, MARKER_PREPARE_FOR_SHUTDOWN,
    MARKER_PROVIDER_SWITCH, MARKER_RUNTIME_FAULT, MARKER_SERVICE_STOP, MARKER_SHUTDOWN_SIGNAL,
    MARKER_WATCH_START, THROTTLE_FAN_FAULT, THROTTLE_POWER_LIMIT, THROTTLE_PROCHOT,
    THROTTLE_PSU_REDUNDANCY_LOST, THROTTLE_THERMAL, THROTTLE_VRM_ALERT,
};
use hwbox_proto::report::{
    BlackboxTailSummary, BootContinuity, Confidence, IncidentKind, IncidentReport,
    KernelCmdlineFlags, SilentResetSummary, SoftwareFaultRecord, UserspaceCrashSummary, Verdict,
};
use serde::{Deserialize, Serialize};

use crate::blackbox::ring::RingBuffer;
use crate::config::HwboxConfig;
use crate::store::{format_utc_iso8601, IncidentStore};

const WINDOW_10S_NS: u64 = 10 * 1_000_000_000;
pub const DEFAULT_TAIL_SEC: u64 = 10;
pub const MIN_TAIL_SEC: u64 = 1;
pub const MAX_TAIL_SEC: u64 = 300;
pub const DEFAULT_DUMP_FRAMES: usize = 15;
pub const MAX_DUMP_FRAMES: usize = 120;

/// Boot selection mode for `hwbox analyze --ring <PATH>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingBootSelection {
    Latest,
    PrevBoot,
    BootHash(u64),
}

/// Options controlling offline ring analysis.
#[derive(Debug, Clone)]
pub struct RingAnalyzeOptions {
    pub selection: RingBootSelection,
    pub tail_sec: u64,
    pub dump_frames: Option<usize>,
    pub idle_poll: bool,
    pub host_cmdline_idle_poll_applied: bool,
}

impl Default for RingAnalyzeOptions {
    fn default() -> Self {
        Self {
            selection: RingBootSelection::Latest,
            tail_sec: DEFAULT_TAIL_SEC,
            dump_frames: None,
            idle_poll: false,
            host_cmdline_idle_poll_applied: false,
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Summary metadata for a single distinct `boot_id_hash` found in a ring file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RingBootInfo {
    pub boot_id_hash: u64,
    pub boot_id_hash_hex: String,
    pub valid_frames: usize,
    pub start_seq: u64,
    pub end_seq: u64,
    pub start_wall_ns: Option<i64>,
    pub start_wall_utc: Option<String>,
    pub end_wall_ns: Option<i64>,
    pub end_wall_utc: Option<String>,
    pub duration_s: Option<u64>,
    pub tail_frame_type: String,
}

/// Output of `hwbox analyze --ring <PATH> --list-boots`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RingBootsListReport {
    pub ring_path: String,
    pub total_valid_frames: usize,
    pub boots: Vec<RingBootInfo>,
}

/// Structured single-frame dump entry included when `--dump-frames [N]` is active.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DumpedFrameEntry {
    pub seq: u64,
    pub boot_id_hash: u64,
    pub mono_ns: u64,
    pub wall_ns: i64,
    pub wall_utc: Option<String>,
    pub frame_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker_detail: Option<String>,
    pub pkg_power_w: Option<f64>,
    pub psu_input_w: Option<f64>,
    pub cpu_temp_c: Option<f64>,
    pub dimm_temp_c: Option<f64>,
    pub vrm_temp_c: Option<f64>,
    pub core_mhz: Option<u32>,
    pub vcore_mv: Option<u32>,
    pub cpu_busy_pct: Option<f64>,
    pub throttle_flags: Option<u32>,
}

impl DumpedFrameEntry {
    fn from_frame(f: &IngestFrameV1) -> Self {
        let wall_utc =
            (f.wall_ns > 0).then(|| format_utc_iso8601(f.wall_ns.div_euclid(1_000_000_000)));
        let (marker_code, marker_detail) =
            if f.frame_type == FRAME_TYPE_MARKER || f.frame_type == FRAME_TYPE_FAULT_PULSE {
                let det = f.marker_detail_str();
                (Some(f.marker_code), (!det.is_empty()).then_some(det))
            } else {
                (None, None)
            };
        Self {
            seq: f.seq,
            boot_id_hash: f.boot_id_hash,
            mono_ns: f.mono_ns,
            wall_ns: f.wall_ns,
            wall_utc,
            frame_type: describe_frame_type(f),
            marker_code,
            marker_detail,
            pkg_power_w: f.pkg_power_mw_opt().map(|mw| f64::from(mw) / 1000.0),
            psu_input_w: f.psu_input_mw_opt().map(|mw| f64::from(mw) / 1000.0),
            cpu_temp_c: f.cpu_temp_max_mc_opt().map(|mc| f64::from(mc) / 1000.0),
            dimm_temp_c: f.dimm_temp_max_mc_opt().map(|mc| f64::from(mc) / 1000.0),
            vrm_temp_c: f.vrm_temp_max_mc_opt().map(|mc| f64::from(mc) / 1000.0),
            core_mhz: f.core_mhz_max_opt().or_else(|| f.core_mhz_avg_opt()),
            vcore_mv: f.vcore_mv_opt(),
            cpu_busy_pct: f.cpu_busy_bp_opt().map(|bp| f64::from(bp) / 100.0),
            throttle_flags: f.throttle_flags_opt(),
        }
    }
}

/// Offline forensic analysis output produced by `hwbox analyze --ring <PATH>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RingAnalysisReport {
    pub ring_path: String,
    pub total_valid_frames: usize,
    pub boot_frames: usize,
    pub boot_id_hash: Option<u64>,
    pub tail_seq: Option<u64>,
    pub tail_mono_ns: Option<u64>,
    pub tail_wall_ns: Option<i64>,
    pub tail_wall_iso8601: Option<String>,
    pub tail_provider_kind: Option<String>,
    pub tail_provider_state: Option<String>,
    pub verdict: Verdict,
    pub silent_reset_summary: Option<SilentResetSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blackbox_tail_summary: Option<BlackboxTailSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dumped_frames: Option<Vec<DumpedFrameEntry>>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub idle_poll_applied: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub host_cmdline_idle_poll_applied: bool,
}

#[derive(Debug, Clone)]
struct ParsedAnalyzeArgs {
    target: String,
    target_set: bool,
    ring_path: Option<PathBuf>,
    list_boots: bool,
    prev_boot: bool,
    boot_hash: Option<u64>,
    tail_sec: u64,
    tail_sec_set: bool,
    dump_frames: Option<usize>,
    idle_poll: bool,
    no_host_cmdline: bool,
    json_output: bool,
    state_dir: Option<PathBuf>,
    config_path: Option<PathBuf>,
}

fn parse_analyze_args(args: &[String]) -> Result<Option<ParsedAnalyzeArgs>, String> {
    let mut parsed = ParsedAnalyzeArgs {
        target: "latest".to_string(),
        target_set: false,
        ring_path: None,
        list_boots: false,
        prev_boot: false,
        boot_hash: None,
        tail_sec: DEFAULT_TAIL_SEC,
        tail_sec_set: false,
        dump_frames: None,
        idle_poll: false,
        no_host_cmdline: false,
        json_output: false,
        state_dir: None,
        config_path: None,
    };

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            println!(
                "Usage: hwbox analyze [latest|<incident_id>] [--state-dir DIR] [--config PATH] [--json]\n\
                 \x20      hwbox analyze --ring <PATH> [--list-boots | --prev-boot | --boot-hash <HEX>]\n\
                 \x20                    [--tail-sec <1..300>] [--dump-frames [N]]\n\
                 \x20                    [--idle-poll | --no-host-cmdline] [--json]"
            );
            return Ok(None);
        }
        if arg == "--json" {
            parsed.json_output = true;
        } else if arg == "--list-boots" {
            parsed.list_boots = true;
        } else if arg == "--prev-boot" {
            parsed.prev_boot = true;
        } else if arg == "--idle-poll" {
            parsed.idle_poll = true;
        } else if arg == "--no-host-cmdline" {
            parsed.no_host_cmdline = true;
        } else if let Some(val) = arg.strip_prefix("--boot-hash=") {
            parsed.boot_hash = Some(parse_boot_hash_hex(val)?);
        } else if arg == "--boot-hash" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--boot-hash requires <HEX>".to_string())?;
            parsed.boot_hash = Some(parse_boot_hash_hex(val)?);
        } else if let Some(val) = arg.strip_prefix("--tail-sec=") {
            parsed.tail_sec = parse_tail_sec(val)?;
            parsed.tail_sec_set = true;
        } else if arg == "--tail-sec" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--tail-sec requires <N>".to_string())?;
            parsed.tail_sec = parse_tail_sec(val)?;
            parsed.tail_sec_set = true;
        } else if let Some(val) = arg.strip_prefix("--dump-frames=") {
            parsed.dump_frames = Some(parse_dump_frames_count(val)?);
        } else if arg == "--dump-frames" {
            // Optional count: NEVER consume a subsequent flag such as `--json`.
            if let Some(next) = args.get(i + 1) {
                if !next.starts_with('-') {
                    parsed.dump_frames = Some(parse_dump_frames_count(next)?);
                    i += 1;
                } else {
                    parsed.dump_frames = Some(DEFAULT_DUMP_FRAMES);
                }
            } else {
                parsed.dump_frames = Some(DEFAULT_DUMP_FRAMES);
            }
        } else if let Some(val) = arg.strip_prefix("--ring=") {
            parsed.ring_path = Some(PathBuf::from(val));
        } else if arg == "--ring" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--ring requires <PATH>".to_string())?;
            parsed.ring_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--state-dir=") {
            parsed.state_dir = Some(PathBuf::from(val));
        } else if arg == "--state-dir" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--state-dir requires <DIR>".to_string())?;
            parsed.state_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--config=") {
            parsed.config_path = Some(PathBuf::from(val));
        } else if arg == "--config" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--config requires <PATH>".to_string())?;
            parsed.config_path = Some(PathBuf::from(val));
        } else if arg.starts_with('-') {
            return Err(format!("unknown option '{arg}' for analyze"));
        } else if !parsed.target_set {
            parsed.target = arg.to_string();
            parsed.target_set = true;
        } else {
            return Err(format!("unexpected positional argument '{arg}'"));
        }
        i += 1;
    }

    if parsed.ring_path.is_none()
        && (parsed.list_boots
            || parsed.prev_boot
            || parsed.boot_hash.is_some()
            || parsed.tail_sec_set
            || parsed.dump_frames.is_some()
            || parsed.idle_poll
            || parsed.no_host_cmdline)
    {
        return Err(
            "--list-boots, --prev-boot, --boot-hash, --tail-sec, --dump-frames, --idle-poll, and --no-host-cmdline require --ring <PATH>"
                .to_string(),
        );
    }

    if parsed.prev_boot && parsed.boot_hash.is_some() {
        return Err("--prev-boot cannot be combined with --boot-hash".to_string());
    }
    if parsed.list_boots && (parsed.prev_boot || parsed.boot_hash.is_some()) {
        return Err("--list-boots cannot be combined with --prev-boot or --boot-hash".to_string());
    }
    if parsed.idle_poll && parsed.no_host_cmdline {
        return Err("--idle-poll cannot be combined with --no-host-cmdline".to_string());
    }

    Ok(Some(parsed))
}

fn parse_boot_hash_hex(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() {
        return Err("invalid --boot-hash value: empty hex string".to_string());
    }
    u64::from_str_radix(hex, 16).map_err(|_| format!("invalid --boot-hash hex value '{raw}'"))
}

fn parse_tail_sec(raw: &str) -> Result<u64, String> {
    let n = raw
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid --tail-sec value '{raw}'"))?;
    if !(MIN_TAIL_SEC..=MAX_TAIL_SEC).contains(&n) {
        return Err(format!(
            "--tail-sec must be between {MIN_TAIL_SEC} and {MAX_TAIL_SEC} (got {n})"
        ));
    }
    Ok(n)
}

fn parse_dump_frames_count(raw: &str) -> Result<usize, String> {
    let n = raw
        .trim()
        .parse::<usize>()
        .map_err(|_| format!("invalid --dump-frames value '{raw}'"))?;
    if n == 0 || n > MAX_DUMP_FRAMES {
        return Err(format!(
            "--dump-frames must be between 1 and {MAX_DUMP_FRAMES} (got {n})"
        ));
    }
    Ok(n)
}

pub fn run(args: &[String]) -> i32 {
    let parsed = match parse_analyze_args(args) {
        Ok(Some(p)) => p,
        Ok(None) => return 0,
        Err(msg) => {
            eprintln!("error: {msg}");
            return 1;
        }
    };

    if let Some(ref ring) = parsed.ring_path {
        if parsed.target_set {
            eprintln!("error: --ring cannot be combined with a positional incident ID");
            return 1;
        }
        if parsed.list_boots {
            if let Some(ref cfg_path) = parsed.config_path {
                if let Err(e) = HwboxConfig::load(Some(cfg_path.as_path())) {
                    eprintln!("error: failed to load config {}: {e}", cfg_path.display());
                    return 1;
                }
            }
            let list_report = match list_ring_boots(ring) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: {e}");
                    return 1;
                }
            };
            if parsed.json_output {
                match serde_json::to_string_pretty(&list_report) {
                    Ok(js) => println!("{js}"),
                    Err(e) => {
                        eprintln!("error: failed to serialize ring boot list: {e}");
                        return 1;
                    }
                }
            } else {
                print!("{}", render_ring_boots_list(&list_report));
            }
            return 0;
        }

        let selection = if parsed.prev_boot {
            RingBootSelection::PrevBoot
        } else if let Some(hash) = parsed.boot_hash {
            RingBootSelection::BootHash(hash)
        } else {
            RingBootSelection::Latest
        };
        let (idle_poll, host_cmdline_idle_poll_applied) = match resolve_ring_idle_poll(
            ring,
            parsed.idle_poll,
            parsed.no_host_cmdline,
            parsed.config_path.as_deref(),
            parsed.state_dir.as_deref(),
            &RealSysfs::from_env(),
        ) {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        };
        let opts = RingAnalyzeOptions {
            selection,
            tail_sec: parsed.tail_sec,
            dump_frames: parsed.dump_frames,
            idle_poll,
            host_cmdline_idle_poll_applied,
        };
        let (report, dumped_raw_frames) = match analyze_ring_file_with_frames(ring, &opts) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        };
        if parsed.json_output {
            match serde_json::to_string_pretty(&report) {
                Ok(js) => println!("{js}"),
                Err(e) => {
                    eprintln!("error: failed to serialize ring analysis report: {e}");
                    return 1;
                }
            }
        } else {
            print!("{}", render_ring_report(&report));
            if !dumped_raw_frames.is_empty() {
                println!("\n=== TAIL FRAMES ({} shown) ===", dumped_raw_frames.len());
                print!("{}", render_frame_table(&dumped_raw_frames));
            }
        }
        return 0;
    }

    let cfg = match HwboxConfig::load(parsed.config_path.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to load config: {e}");
            return 1;
        }
    };
    let effective_state = parsed.state_dir.unwrap_or(cfg.state_dir);
    let store = IncidentStore::new(effective_state, cfg.retention_max_incidents);

    let report = match store.load_incident(&parsed.target) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    if parsed.json_output {
        match serde_json::to_string_pretty(&report) {
            Ok(js) => println!("{js}"),
            Err(e) => {
                eprintln!("error: failed to serialize incident report: {e}");
                return 1;
            }
        }
    } else {
        print!("{}", render_report(&report));
    }
    0
}

/// Decode valid `IngestFrameV1` slots (`seq > 0`) from an in-memory ring byte slice, sorted by `seq`.
pub(crate) fn decode_valid_frames_from_bytes(bytes: &[u8]) -> Vec<IngestFrameV1> {
    let mut frames = Vec::new();
    for chunk in bytes.chunks_exact(FRAME_SIZE) {
        if let Ok(frame) = IngestFrameV1::decode(chunk) {
            if frame.seq > 0 {
                frames.push(frame);
            }
        }
    }
    frames.sort_by_key(|f| f.seq);
    frames
}

/// Build a `RingBootsListReport` directly from an already-read ring byte buffer (zero TOCTOU).
pub(crate) fn list_ring_boots_from_bytes(path: &Path, bytes: &[u8]) -> RingBootsListReport {
    let all_frames = decode_valid_frames_from_bytes(bytes);
    let total_valid_frames = all_frames.len();
    let groups = group_frames_by_boot_newest_first(all_frames);
    let boots = groups
        .into_iter()
        .map(|(hash, frames)| build_ring_boot_info(hash, &frames))
        .collect();

    RingBootsListReport {
        ring_path: path.to_string_lossy().to_string(),
        total_valid_frames,
        boots,
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => normalize_lexical(a) == normalize_lexical(b),
    }
}

fn resolve_ring_idle_poll(
    ring: &Path,
    explicit_idle_poll: bool,
    no_host_cmdline: bool,
    config_path: Option<&Path>,
    state_dir: Option<&Path>,
    sysfs: &dyn SysfsAccess,
) -> Result<(bool, bool), String> {
    if explicit_idle_poll && no_host_cmdline {
        return Err("--idle-poll cannot be combined with --no-host-cmdline".to_string());
    }
    let cfg = match config_path {
        Some(path) => HwboxConfig::load(Some(path))
            .map_err(|e| format!("failed to load config {}: {e}", path.display()))?,
        None => HwboxConfig::load(None).unwrap_or_default(),
    };
    if explicit_idle_poll {
        return Ok((true, false));
    }
    if no_host_cmdline {
        return Ok((false, false));
    }
    let effective_state = state_dir.map(Path::to_path_buf).unwrap_or(cfg.state_dir);
    let default_ring = effective_state.join("blackbox.ring");
    if paths_refer_to_same_file(ring, &default_ring) && probe_kernel_cmdline(sysfs).idle_poll {
        Ok((true, true))
    } else {
        Ok((false, false))
    }
}

/// Read-only scan listing all distinct `boot_id_hash` groups in a ring file, sorted newest-first.
pub fn list_ring_boots(path: &Path) -> Result<RingBootsListReport, String> {
    let all_frames = RingBuffer::read_valid_frames(path)?;
    let total_valid_frames = all_frames.len();
    let groups = group_frames_by_boot_newest_first(all_frames);
    let boots = groups
        .into_iter()
        .map(|(hash, frames)| build_ring_boot_info(hash, &frames))
        .collect();

    Ok(RingBootsListReport {
        ring_path: path.to_string_lossy().to_string(),
        total_valid_frames,
        boots,
    })
}

/// Strictly read-only offline forensic analysis of a `blackbox.ring` file (newest boot, 10s tail).
#[allow(dead_code)]
pub fn analyze_ring_file(path: &Path) -> Result<RingAnalysisReport, String> {
    analyze_ring_file_with_options(path, &RingAnalyzeOptions::default())
}

/// Strictly read-only offline forensic analysis of a `blackbox.ring` file with explicit options.
#[allow(dead_code)]
pub fn analyze_ring_file_with_options(
    path: &Path,
    opts: &RingAnalyzeOptions,
) -> Result<RingAnalysisReport, String> {
    analyze_ring_file_with_frames(path, opts).map(|(r, _)| r)
}

fn analyze_ring_file_with_frames(
    path: &Path,
    opts: &RingAnalyzeOptions,
) -> Result<(RingAnalysisReport, Vec<IngestFrameV1>), String> {
    if !(MIN_TAIL_SEC..=MAX_TAIL_SEC).contains(&opts.tail_sec) {
        return Err(format!(
            "tail_sec must be between {MIN_TAIL_SEC} and {MAX_TAIL_SEC} (got {})",
            opts.tail_sec
        ));
    }
    let all_frames = RingBuffer::read_valid_frames(path)?;
    let total_valid_frames = all_frames.len();
    let groups = group_frames_by_boot_newest_first(all_frames);

    let (anchor_hash, boot_frames): (Option<u64>, Vec<IngestFrameV1>) = match opts.selection {
        RingBootSelection::Latest => match groups.into_iter().next() {
            Some((h, frames)) => (Some(h), frames),
            None => (None, Vec::new()),
        },
        RingBootSelection::PrevBoot => {
            if groups.len() < 2 {
                return Err(format!(
                    "ring {} contains only {} boot(s); --prev-boot requires at least 2 boots",
                    path.display(),
                    groups.len()
                ));
            }
            let (h, frames) = groups.into_iter().nth(1).expect("len >= 2 checked");
            (Some(h), frames)
        }
        RingBootSelection::BootHash(target_hash) => {
            match groups.into_iter().find(|(h, _)| *h == target_hash) {
                Some((h, frames)) => (Some(h), frames),
                None => {
                    return Err(format!(
                        "boot hash 0x{target_hash:016x} not found in ring {}",
                        path.display()
                    ));
                }
            }
        }
    };

    let class_out = classify_incident_with_journal_tail_and_cmdline(
        &ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &boot_frames,
            prev_boot_id: None,
            current_boot_id: "",
            boot_changed: false,
        },
        None,
        opts.idle_poll,
    );

    let boot_refs: Vec<&IngestFrameV1> = boot_frames.iter().collect();
    let blackbox_tail_summary = compute_blackbox_tail_summary_with_idle_poll(
        &[],
        &boot_refs,
        opts.tail_sec,
        opts.idle_poll,
    );

    // Preserve legacy silent_reset_summary for backward compatibility (P1/P4 + P0 fallback).
    let silent_reset_summary = class_out
        .silent_reset_summary
        .or_else(|| compute_ring_telemetry_summary(&boot_frames));

    let dumped_raw_frames: Vec<IngestFrameV1> = match opts.dump_frames {
        Some(limit) => {
            let capped = limit.min(MAX_DUMP_FRAMES);
            let skip = boot_frames.len().saturating_sub(capped);
            boot_frames[skip..].to_vec()
        }
        None => Vec::new(),
    };
    let dumped_frames = opts.dump_frames.map(|_| {
        dumped_raw_frames
            .iter()
            .map(DumpedFrameEntry::from_frame)
            .collect()
    });

    let tail = boot_frames.last();
    let latest_telemetry = boot_frames
        .iter()
        .rev()
        .find(|f| f.frame_type == FRAME_TYPE_TELEMETRY && f.provider_kind != 0);
    let provider_frame = latest_telemetry.or(tail);
    let tail_wall_ns = tail.map(|f| f.wall_ns);
    let tail_wall_iso8601 = tail.and_then(|f| {
        (f.wall_ns > 0).then(|| format_utc_iso8601(f.wall_ns.div_euclid(1_000_000_000)))
    });

    let report = RingAnalysisReport {
        ring_path: path.to_string_lossy().to_string(),
        total_valid_frames,
        boot_frames: boot_frames.len(),
        boot_id_hash: anchor_hash,
        tail_seq: tail.map(|f| f.seq),
        tail_mono_ns: tail.map(|f| f.mono_ns),
        tail_wall_ns,
        tail_wall_iso8601,
        tail_provider_kind: provider_frame.map(|f| provider_kind_name(f.provider_kind).to_string()),
        tail_provider_state: provider_frame
            .map(|f| provider_state_name(f.provider_state).to_string()),
        verdict: class_out.verdict,
        silent_reset_summary,
        tail_sec: Some(opts.tail_sec),
        blackbox_tail_summary,
        dumped_frames,
        idle_poll_applied: opts.idle_poll,
        host_cmdline_idle_poll_applied: opts.idle_poll && opts.host_cmdline_idle_poll_applied,
    };
    Ok((report, dumped_raw_frames))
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

    // Sort newest-first by max (seq, mono_ns) in each boot group.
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

fn build_ring_boot_info(boot_id_hash: u64, frames: &[IngestFrameV1]) -> RingBootInfo {
    let first = frames.first();
    let last = frames.last();

    let start_seq = first.map(|f| f.seq).unwrap_or(0);
    let end_seq = last.map(|f| f.seq).unwrap_or(0);

    let start_wall_ns = frames.iter().find(|f| f.wall_ns > 0).map(|f| f.wall_ns);
    let end_wall_ns = frames
        .iter()
        .rev()
        .find(|f| f.wall_ns > 0)
        .map(|f| f.wall_ns);
    let start_wall_utc = start_wall_ns.map(|ns| format_utc_iso8601(ns.div_euclid(1_000_000_000)));
    let end_wall_utc = end_wall_ns.map(|ns| format_utc_iso8601(ns.div_euclid(1_000_000_000)));

    let duration_s = match (start_wall_ns, end_wall_ns) {
        (Some(sw), Some(ew)) if ew >= sw => Some(((ew - sw) / 1_000_000_000) as u64),
        _ => match (first, last) {
            (Some(f0), Some(f1)) if f1.mono_ns >= f0.mono_ns => {
                Some((f1.mono_ns - f0.mono_ns) / 1_000_000_000)
            }
            _ => None,
        },
    };

    let tail_frame_type = last
        .map(describe_frame_type)
        .unwrap_or_else(|| "unknown".to_string());

    RingBootInfo {
        boot_id_hash,
        boot_id_hash_hex: format!("0x{boot_id_hash:016x}"),
        valid_frames: frames.len(),
        start_seq,
        end_seq,
        start_wall_ns,
        start_wall_utc,
        end_wall_ns,
        end_wall_utc,
        duration_s,
        tail_frame_type,
    }
}

fn marker_code_name(code: u16) -> &'static str {
    match code {
        MARKER_WATCH_START => "watch_start",
        MARKER_SHUTDOWN_SIGNAL => "shutdown_signal",
        MARKER_PREPARE_FOR_SHUTDOWN => "prepare_for_shutdown",
        MARKER_RUNTIME_FAULT => "runtime_fault",
        MARKER_PROVIDER_SWITCH => "provider_switch",
        MARKER_CUSTOM => "custom",
        MARKER_SERVICE_STOP => "service_stop",
        _ => "unknown",
    }
}

fn describe_frame_type(frame: &IngestFrameV1) -> String {
    match frame.frame_type {
        FRAME_TYPE_TELEMETRY => "telemetry".to_string(),
        FRAME_TYPE_FAULT_PULSE => {
            let det = frame.marker_detail_str();
            if det.is_empty() {
                "fault_pulse".to_string()
            } else {
                format!("fault_pulse({det})")
            }
        }
        FRAME_TYPE_MARKER => format!("marker({})", marker_code_name(frame.marker_code)),
        other => format!("type({other})"),
    }
}

/// Format a non-negative duration in seconds into concise human-readable text (e.g. `45s`, `8h 20m`).
pub fn format_duration_human(secs: i64) -> String {
    if secs <= 0 {
        return "0s".to_string();
    }
    let total = secs as u64;
    let days = total / 86_400;
    let hours = (total % 86_400) / 3600;
    let mins = (total % 3600) / 60;
    let rem_s = total % 60;

    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        if mins > 0 {
            format!("{hours}h {mins}m")
        } else {
            format!("{hours}h")
        }
    } else if mins > 0 {
        if rem_s > 0 {
            format!("{mins}m {rem_s}s")
        } else {
            format!("{mins}m")
        }
    } else {
        format!("{rem_s}s")
    }
}

/// Render human-readable output for `hwbox analyze --ring <PATH> --list-boots`.
pub fn render_ring_boots_list(report: &RingBootsListReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("Ring Path:   {}\n", report.ring_path));
    out.push_str(&format!(
        "Total:       {} valid frames across {} boot(s)\n",
        report.total_valid_frames,
        report.boots.len()
    ));
    if report.boots.is_empty() {
        out.push_str("  (no valid frames found)\n");
        return out;
    }
    out.push_str("\nIdx | Boot Hash          | Frames | Start(UTC)           | End(UTC)             | Duration | Tail Type\n");
    out.push_str("----+--------------------+--------+----------------------+----------------------+----------+-------------------------\n");
    for (idx, b) in report.boots.iter().enumerate() {
        let start = b.start_wall_utc.as_deref().unwrap_or("-");
        let end = b.end_wall_utc.as_deref().unwrap_or("-");
        let dur = b
            .duration_s
            .map(|s| format_duration_human(s as i64))
            .unwrap_or_else(|| "-".to_string());
        out.push_str(&format!(
            "{idx:>3} | {:<18} | {:>6} | {:<20} | {:<20} | {:>8} | {}\n",
            b.boot_id_hash_hex, b.valid_frames, start, end, dur, b.tail_frame_type
        ));
    }
    out
}

/// Render a compact fixed-column frame table, printing `-` for any absent metric (never `0`).
pub fn render_frame_table(frames: &[IngestFrameV1]) -> String {
    let mut out = String::new();
    out.push_str(
        "Seq | Wall(UTC) | PkgW | PsuW | TempC | DimmC | MHz | Vcore(mV) | Busy% | Flags | Type\n",
    );
    out.push_str(
        "----+----------------------+-------+-------+-------+-------+------+-----------+-------+-------+-----------------\n",
    );
    for f in frames {
        let wall = if f.wall_ns > 0 {
            format_utc_iso8601(f.wall_ns.div_euclid(1_000_000_000))
        } else {
            "-".to_string()
        };
        let pkg = f
            .pkg_power_mw_opt()
            .map(|mw| format!("{:.1}", f64::from(mw) / 1000.0))
            .unwrap_or_else(|| "-".to_string());
        let psu = f
            .psu_input_mw_opt()
            .map(|mw| format!("{:.1}", f64::from(mw) / 1000.0))
            .unwrap_or_else(|| "-".to_string());
        let temp = f
            .cpu_temp_max_mc_opt()
            .map(|mc| format!("{:.1}", f64::from(mc) / 1000.0))
            .unwrap_or_else(|| "-".to_string());
        let dimm = f
            .dimm_temp_max_mc_opt()
            .map(|mc| format!("{:.1}", f64::from(mc) / 1000.0))
            .unwrap_or_else(|| "-".to_string());
        let mhz = f
            .core_mhz_max_opt()
            .or_else(|| f.core_mhz_avg_opt())
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".to_string());
        let vcore = f
            .vcore_mv_opt()
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".to_string());
        let busy = f
            .cpu_busy_bp_opt()
            .map(|bp| format!("{:.1}", f64::from(bp) / 100.0))
            .unwrap_or_else(|| "-".to_string());
        let flags = match f.throttle_flags_opt() {
            None => "-".to_string(),
            Some(0) => "none".to_string(),
            Some(bits) => format_throttle_flags(bits),
        };
        let ftype = describe_frame_type(f);
        out.push_str(&format!(
            "{:>3} | {:<20} | {:>5} | {:>5} | {:>5} | {:>5} | {:>4} | {:>9} | {:>5} | {:<5} | {}\n",
            f.seq, wall, pkg, psu, temp, dimm, mhz, vcore, busy, flags, ftype
        ));
    }
    out
}

/// Render universal `BlackboxTailSummary` for any priority P0-P4 (shared with `triage.rs`).
pub fn render_blackbox_tail_summary(out: &mut String, summary: &BlackboxTailSummary) {
    render_blackbox_tail_summary_with_waveform_note(out, summary, None);
}

fn render_blackbox_tail_summary_with_waveform_note(
    out: &mut String,
    summary: &BlackboxTailSummary,
    waveform_note: Option<&str>,
) {
    out.push_str(&format!(
        "\n=== PRE-DEATH / BLACKBOX TAIL SUMMARY (last {}s) ===\n",
        summary.window_sec
    ));
    out.push_str(&format!(
        "Frames:          {} in {}s window (matched={}, boot_hash=0x{:016x})\n",
        summary.window_frames, summary.window_sec, summary.matched_frames, summary.boot_id_hash
    ));
    if let Some(ref utc) = summary.tail_wall_utc {
        out.push_str(&format!("Tail Wall UTC:   {utc}\n"));
    }
    if let Some(ref kind) = summary.provider_kind {
        let st = summary.provider_state.as_deref().unwrap_or("unknown");
        out.push_str(&format!("Provider:        {kind} (state={st})\n"));
    }
    if let Some(w) = summary.pkg_power_w {
        out.push_str(&format!("Peak Pkg Power:  {w:.2} W\n"));
    }
    if let Some(w) = summary.psu_input_w {
        out.push_str(&format!("Peak PSU Input:  {w:.2} W\n"));
    }
    if let Some(t) = summary.cpu_temp_c {
        out.push_str(&format!("Peak CPU Temp:   {t:.2} C\n"));
    }
    if let Some(t) = summary.dimm_temp_c {
        out.push_str(&format!("Peak DIMM Temp:  {t:.2} C\n"));
    }
    if let Some(t) = summary.vrm_temp_c {
        out.push_str(&format!("Peak VRM Temp:   {t:.2} C\n"));
    }
    if let Some(mhz) = summary.core_freq_mhz {
        out.push_str(&format!("Peak Core Freq:  {mhz} MHz\n"));
    }
    if let Some(mv) = summary.min_vcore_mv {
        out.push_str(&format!("Min Vcore:       {mv} mV\n"));
    }
    let sw = summary.slope_window_s.unwrap_or(3);
    if let Some(dw) = summary.delta_pkg_power_w {
        let label = format!("{sw}s dPkg Power:");
        out.push_str(&format!("{label:<17}{dw:+.2} W\n"));
    }
    if let Some(db) = summary.delta_cpu_busy_pct {
        let label = format!("{sw}s dCPU Busy:");
        out.push_str(&format!("{label:<17}{db:+.2} %\n"));
    }
    if let Some(wf) = summary.load_waveform {
        let note = waveform_note.unwrap_or("");
        out.push_str(&format!("Load Waveform:   {}{note}\n", wf.as_str()));
    }
    if !summary.throttle_reported {
        out.push_str("Throttle Flags:  0x00000000 (not reported by provider)\n");
    } else if summary.throttle_flags == 0 {
        out.push_str("Throttle Flags:  0x00000000 (none)\n");
    } else {
        out.push_str(&format!(
            "Throttle Flags:  0x{:08x} ({})\n",
            summary.throttle_flags,
            format_throttle_flags(summary.throttle_flags)
        ));
    }
    if !summary.missing_metrics.is_empty() {
        out.push_str(&format!(
            "Missing Metrics: {}\n",
            summary.missing_metrics.join(", ")
        ));
    }
    if !summary.precursor_soft_errors_5m.is_empty() {
        out.push_str("Precursors (5m):\n");
        for item in &summary.precursor_soft_errors_5m {
            out.push_str(&format!("  - {item}\n"));
        }
    }
}

/// Render `BootContinuity` timeline summary (shared with `triage.rs`).
pub fn render_boot_continuity(out: &mut String, bc: &BootContinuity) {
    out.push_str("\n=== BOOT CONTINUITY ===\n");
    if let Some(ref start) = bc.prev_boot_start_utc {
        out.push_str(&format!("Prev Boot Start: {start}\n"));
    }
    if let Some(ref end) = bc.prev_boot_end_utc {
        let src = bc.prev_boot_end_source.as_deref().unwrap_or("unknown");
        out.push_str(&format!("Prev Boot End:   {end} (source={src})\n"));
    }
    if let Some(up_s) = bc.prev_boot_uptime_s {
        out.push_str(&format!(
            "Prev Runtime:    {} ({up_s}s)\n",
            format_duration_human(up_s)
        ));
    }
    if let Some(ref curr) = bc.curr_boot_start_utc {
        out.push_str(&format!("Curr Boot Start: {curr}\n"));
    }
    if let Some(down_s) = bc.downtime_s {
        out.push_str(&format!(
            "Downtime:        {} ({down_s}s)\n",
            format_duration_human(down_s)
        ));
    }
    out.push_str(&format!(
        "Unclean Streak:  {} consecutive unclean boot(s) (examined={})\n",
        bc.consecutive_unclean_boots, bc.recent_boots_examined
    ));
}

fn compute_ring_telemetry_summary(boot_frames: &[IngestFrameV1]) -> Option<SilentResetSummary> {
    let telemetry_frames: Vec<&IngestFrameV1> = boot_frames
        .iter()
        .filter(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
        .collect();
    if telemetry_frames.is_empty() {
        return None;
    }

    let mut summary = SilentResetSummary::default();
    let frames_10s = slice_tail_window(&telemetry_frames, WINDOW_10S_NS);
    summary.window_frames_10s = frames_10s.len();

    for f in &frames_10s {
        if let Some(mw) = f.pkg_power_mw_opt() {
            let w = f64::from(mw) / 1000.0;
            summary.peak_pkg_power_w = Some(summary.peak_pkg_power_w.map_or(w, |cur| cur.max(w)));
        }
        if let Some(mw) = f.psu_input_mw_opt() {
            let w = f64::from(mw) / 1000.0;
            summary.peak_psu_input_w = Some(summary.peak_psu_input_w.map_or(w, |cur| cur.max(w)));
        }
        if let Some(mc) = f.cpu_temp_max_mc_opt() {
            let c = f64::from(mc) / 1000.0;
            summary.peak_cpu_temp_c = Some(summary.peak_cpu_temp_c.map_or(c, |cur| cur.max(c)));
        }
        if let Some(mc) = f.dimm_temp_max_mc_opt() {
            let c = f64::from(mc) / 1000.0;
            summary.peak_dimm_temp_c = Some(summary.peak_dimm_temp_c.map_or(c, |cur| cur.max(c)));
        }
        if let Some(mc) = f.vrm_temp_max_mc_opt() {
            let c = f64::from(mc) / 1000.0;
            summary.peak_vrm_temp_c = Some(summary.peak_vrm_temp_c.map_or(c, |cur| cur.max(c)));
        }
        if let Some(mhz) = f.core_mhz_max_opt().or_else(|| f.core_mhz_avg_opt()) {
            summary.peak_core_mhz = Some(summary.peak_core_mhz.map_or(mhz, |cur| cur.max(mhz)));
        }
        if let Some(mv) = f.vcore_mv_opt() {
            summary.min_vcore_mv = Some(summary.min_vcore_mv.map_or(mv, |cur| cur.min(mv)));
        }
        if let Some(tf) = f.throttle_flags_opt() {
            summary.throttle_flags_seen |= tf;
        }
    }

    let slope_window_s = compute_adaptive_slope_window_s(&telemetry_frames);
    let slope_window_ns = u64::from(slope_window_s) * 1_000_000_000;
    let frames_slope = slice_tail_window(&telemetry_frames, slope_window_ns);
    let pkg_samples: Vec<u32> = frames_slope
        .iter()
        .filter_map(|f| f.pkg_power_mw_opt())
        .collect();
    if pkg_samples.len() >= 2 {
        if let (Some(&first_mw), Some(&last_mw)) = (pkg_samples.first(), pkg_samples.last()) {
            summary.delta_pkg_power_w = Some((f64::from(last_mw) - f64::from(first_mw)) / 1000.0);
        }
    }

    let busy_samples: Vec<u16> = frames_slope
        .iter()
        .filter_map(|f| f.cpu_busy_bp_opt())
        .collect();
    if busy_samples.len() >= 2 {
        if let (Some(&first_bp), Some(&last_bp)) = (busy_samples.first(), busy_samples.last()) {
            summary.delta_cpu_busy_pct = Some((f64::from(last_bp) - f64::from(first_bp)) / 100.0);
        }
    }

    Some(summary)
}

/// Render human-readable output for `hwbox analyze --ring <PATH>`.
pub fn render_ring_report(report: &RingAnalysisReport) -> String {
    let mut out = String::new();
    let conf_str = match report.verdict.confidence {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    };

    out.push_str(&format!("Ring Path:   {}\n", report.ring_path));
    out.push_str(&format!(
        "Frames:      {} valid ({} in selected boot)\n",
        report.total_valid_frames, report.boot_frames
    ));
    if let Some(hash) = report.boot_id_hash {
        out.push_str(&format!("Boot Hash:   0x{hash:016x}\n"));
    }
    if let Some(seq) = report.tail_seq {
        out.push_str(&format!("Tail Seq:    {seq}\n"));
    }
    if let Some(mono) = report.tail_mono_ns {
        out.push_str(&format!("Tail Mono:   {mono} ns\n"));
    }
    if let Some(ref iso) = report.tail_wall_iso8601 {
        out.push_str(&format!("Tail Wall:   {iso} ({:?})\n", report.tail_wall_ns));
    }
    if let Some(ref kind) = report.tail_provider_kind {
        let state = report.tail_provider_state.as_deref().unwrap_or("unknown");
        out.push_str(&format!("Provider:    {kind} (state={state})\n"));
    }

    out.push_str("\n=== VERDICT ===\n");
    out.push_str(&format!(
        "Priority:    {}\n",
        report.verdict.priority.as_str()
    ));
    out.push_str(&format!(
        "Category:    {}\n",
        report.verdict.category.as_str()
    ));
    out.push_str(&format!("Confidence:  {conf_str}\n"));
    out.push_str(&format!("Summary:     {}\n", report.verdict.summary));
    if let Some(ref rv) = report.verdict.recovered_via {
        out.push_str(&format!("Recovered:   {rv}\n"));
    }

    if !report.verdict.primary_evidence_ids.is_empty() {
        out.push_str(&format!(
            "Primary:     {}\n",
            report.verdict.primary_evidence_ids.join(", ")
        ));
    }
    if !report.verdict.conflicts.is_empty() {
        out.push_str("Conflicts:\n");
        for conflict in &report.verdict.conflicts {
            out.push_str(&format!("  [CONFLICT] {conflict}\n"));
        }
    }

    if let Some(ref bts) = report.blackbox_tail_summary {
        let waveform_note = report
            .host_cmdline_idle_poll_applied
            .then_some(" (host /proc/cmdline idle=poll applied)");
        render_blackbox_tail_summary_with_waveform_note(&mut out, bts, waveform_note);
    } else if let Some(ref srs) = report.silent_reset_summary {
        render_silent_reset_summary(&mut out, srs);
    }

    out
}

fn render_silent_reset_summary(out: &mut String, srs: &SilentResetSummary) {
    out.push_str("\n=== SILENT RESET / PRE-DEATH BLACKBOX SUMMARY ===\n");
    out.push_str(&format!("10s Frames:      {}\n", srs.window_frames_10s));
    if let Some(w) = srs.peak_pkg_power_w {
        out.push_str(&format!("Peak Pkg Power:  {w:.2} W\n"));
    }
    if let Some(w) = srs.peak_psu_input_w {
        out.push_str(&format!("Peak PSU Input:  {w:.2} W\n"));
    }
    if let Some(t) = srs.peak_cpu_temp_c {
        out.push_str(&format!("Peak CPU Temp:   {t:.2} C\n"));
    }
    if let Some(t) = srs.peak_dimm_temp_c {
        out.push_str(&format!("Peak DIMM Temp:  {t:.2} C\n"));
    }
    if let Some(t) = srs.peak_vrm_temp_c {
        out.push_str(&format!("Peak VRM Temp:   {t:.2} C\n"));
    }
    if let Some(mhz) = srs.peak_core_mhz {
        out.push_str(&format!("Peak Core Freq:  {mhz} MHz\n"));
    }
    if let Some(mv) = srs.min_vcore_mv {
        out.push_str(&format!("Min Vcore:       {mv} mV\n"));
    }
    if let Some(dw) = srs.delta_pkg_power_w {
        out.push_str(&format!("dPkg Power:      {dw:+.2} W (adaptive slope)\n"));
    }
    if let Some(db) = srs.delta_cpu_busy_pct {
        out.push_str(&format!("dCPU Busy:       {db:+.2} % (adaptive slope)\n"));
    }
    out.push_str(&format!(
        "Throttle Flags:  0x{:08x} ({})\n",
        srs.throttle_flags_seen,
        format_throttle_flags(srs.throttle_flags_seen)
    ));
    if !srs.precursor_soft_errors_5m.is_empty() {
        out.push_str("Precursors (5m):\n");
        for item in &srs.precursor_soft_errors_5m {
            out.push_str(&format!("  - {item}\n"));
        }
    }
}

pub fn render_report(report: &IncidentReport) -> String {
    let mut out = String::new();
    let kind_str = match report.kind {
        IncidentKind::BootCollect => "boot_collect",
        IncidentKind::RuntimeFault => "runtime_fault",
    };
    let conf_str = match report.verdict.confidence {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    };

    out.push_str(&format!("Incident:    {}\n", report.incident_id));
    if report.same_boot_force {
        out.push_str(&format!(
            "Kind:        {kind_str} (same-boot forced snapshot)\n"
        ));
    } else {
        out.push_str(&format!("Kind:        {kind_str}\n"));
    }
    out.push_str(&format!(
        "Created:     {} ({})\n",
        format_utc_iso8601(report.created_at_s),
        report.created_at_s
    ));
    out.push_str(&format!("Boot ID:     {}\n", report.boot_id));
    if let Some(ref prev) = report.prev_boot_id {
        out.push_str(&format!("Prev Boot:   {prev}\n"));
    }
    out.push_str(&format!(
        "Host:        {} (kernel={}, arch={}, lockdown={}, secure_boot={})\n",
        report.host.hostname,
        report.host.kernel,
        report.host.arch,
        report.host.lockdown,
        match report.host.secure_boot {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "unknown",
        }
    ));

    out.push_str("\n=== VERDICT ===\n");
    out.push_str(&format!(
        "Priority:    {}\n",
        report.verdict.priority.as_str()
    ));
    out.push_str(&format!(
        "Category:    {}\n",
        report.verdict.category.as_str()
    ));
    out.push_str(&format!("Confidence:  {conf_str}\n"));
    out.push_str(&format!("Summary:     {}\n", report.verdict.summary));
    if let Some(ref rv) = report.verdict.recovered_via {
        out.push_str(&format!("Recovered:   {rv}\n"));
    }

    if !report.verdict.primary_evidence_ids.is_empty() {
        out.push_str(&format!(
            "Primary:     {}\n",
            report.verdict.primary_evidence_ids.join(", ")
        ));
    }
    if !report.verdict.secondary_evidence_ids.is_empty() {
        out.push_str(&format!(
            "Secondary:   {}\n",
            report.verdict.secondary_evidence_ids.join(", ")
        ));
    }
    if !report.verdict.conflicts.is_empty() {
        out.push_str("Conflicts:\n");
        for conflict in &report.verdict.conflicts {
            out.push_str(&format!("  [CONFLICT] {conflict}\n"));
        }
    }
    if !report.stale_kdump_ignored.is_empty() {
        out.push_str(&format!(
            "Stale Kdump:     ignored {} stale /var/crash entry(ies): {}\n",
            report.stale_kdump_ignored.len(),
            report.stale_kdump_ignored.join(", ")
        ));
    }
    if let Some(ref attr) = report.attribution {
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
    if let Some(ref oc) = report.oc_posture {
        let signals_str = if oc.signals.is_empty() {
            "none".to_string()
        } else {
            oc.signals.join(", ")
        };
        out.push_str(&format!(
            "OC Posture:  {} (signals={signals_str})\n",
            oc.status.as_str()
        ));
    }
    if let Some(ref hh) = report.hardware_health {
        out.push_str(&format!("Hardware Health: {}\n", hh.summary_line));
    }
    if let Some(ref cmd) = report.kernel_cmdline_flags {
        if cmd.has_diagnostic_flags() {
            out.push_str(&format!(
                "Kernel Cmdline:  {}\n",
                format_kernel_cmdline_flags(cmd)
            ));
        }
    }
    if !report.software_faults.is_empty() {
        out.push_str(&format!(
            "Software Faults: {} record(s)\n",
            report.software_faults.len()
        ));
        for sw in report.software_faults.iter().take(5) {
            out.push_str(&format_software_fault_line(sw));
        }
    }
    if let Some(ref u) = report.userspace_crashes {
        if u.total_crashes > 0 {
            out.push_str(&format_userspace_crashes_line(u));
        }
    }
    if let Some(ref hp) = report.history_pattern {
        if hp.examined_incidents > 0 {
            out.push_str(&format!("History Pattern: {}\n", hp.summary));
        }
    }

    if let Some(ref bc) = report.boot_continuity {
        render_boot_continuity(&mut out, bc);
    }

    if report.bmc_clock.bmc_present {
        out.push_str("\n=== BMC CLOCK ===\n");
        out.push_str(&format!(
            "Valid:       {} (delta_s={:?}, host_s={:?}, bmc_s={:?}, dual_clock={})\n",
            report.bmc_clock.bmc_clock_valid,
            report.bmc_clock.delta_s,
            report.bmc_clock.host_sample_s,
            report.bmc_clock.bmc_sample_s,
            report.bmc_clock.dual_clock_detected
        ));
    }

    if let Some(ref bts) = report.blackbox_tail_summary {
        render_blackbox_tail_summary(&mut out, bts);
    } else if let Some(ref srs) = report.silent_reset_summary {
        render_silent_reset_summary(&mut out, srs);
    }

    if !report.correlations.is_empty() {
        out.push_str("\n=== CORRELATIONS ===\n");
        for grp in &report.correlations {
            let subs: Vec<&str> = grp.subsystems.iter().map(|s| s.as_str()).collect();
            out.push_str(&format!(
                "  - {:?} [{}] ({}): {}\n",
                grp.key,
                subs.join("+"),
                grp.event_ids.join(", "),
                grp.summary
            ));
        }
    }

    if !report.timeline.is_empty() {
        out.push_str("\n=== TIMELINE ===\n");
        for entry in &report.timeline {
            let ts = match entry.aligned_ts_s {
                Some(s) => format_utc_iso8601(s),
                None => "unaligned           ".to_string(),
            };
            out.push_str(&format!(
                "  {ts} [{:<7}] {:<14} ({}) {}\n",
                entry.severity.as_str().to_ascii_uppercase(),
                entry.subsystem.as_str(),
                entry.event_id,
                entry.summary
            ));
        }
    }

    if !report.collectors_status.is_empty() {
        out.push_str("\n=== COLLECTORS ===\n");
        for cs in &report.collectors_status {
            let detail = cs.detail.as_deref().unwrap_or("");
            if detail.is_empty() {
                out.push_str(&format!("  - {:<16} {:?}\n", cs.name, cs.status));
            } else {
                out.push_str(&format!("  - {:<16} {:?} ({detail})\n", cs.name, cs.status));
            }
        }
    }

    out
}

/// Format active diagnostic kernel boot flags as a space-separated string (shared with `triage.rs`).
pub(crate) fn format_kernel_cmdline_flags(cmd: &KernelCmdlineFlags) -> String {
    if !cmd.flags.is_empty() {
        return cmd.flags.join(" ");
    }
    let mut parts = Vec::new();
    if cmd.idle_poll {
        parts.push("idle=poll");
    }
    if cmd.mce_ignore_ce {
        parts.push("mce=ignore_ce");
    }
    if cmd.nmi_watchdog_disabled {
        parts.push("nmi_watchdog=0");
    }
    if cmd.nosoftlockup {
        parts.push("nosoftlockup");
    }
    if cmd.noht {
        parts.push("noht");
    }
    parts.join(" ")
}

/// Format a single `SoftwareFaultRecord` bullet line with explicit `module=core_kernel`
/// fallback and `[SUSPECTED_HW_SDC: <reason>]` annotation (shared with `triage.rs`).
pub(crate) fn format_software_fault_line(sw: &SoftwareFaultRecord) -> String {
    let mut meta = Vec::new();
    let module_name = sw
        .culprit_module
        .as_deref()
        .filter(|m| !m.trim().is_empty())
        .unwrap_or("core_kernel");
    meta.push(format!("module={module_name}"));
    if let Some(ref rip) = sw.rip_symbol {
        meta.push(format!("rip={rip}"));
    }
    if let Some(cpu) = sw.cpu_id {
        meta.push(format!("cpu={cpu}"));
    }
    if let Some(ref comm) = sw.task_comm {
        meta.push(format!("task={comm}"));
    }
    let sdc_suffix = if sw.suspected_hw_corruption {
        let reason = sw
            .hw_corruption_reason
            .as_deref()
            .filter(|r| !r.trim().is_empty())
            .unwrap_or("pointer_corruption");
        format!(" [SUSPECTED_HW_SDC: {reason}]")
    } else {
        String::new()
    };
    format!(
        "  - [{}] {} ({}){sdc_suffix}\n",
        sw.kind.as_str(),
        meta.join(" "),
        sw.source
    )
}

/// Format compact `Userspace Crashes:` line with optional `[SUSPECTED_HW_SDC: <reason>]` tag
/// (shared with `triage.rs` and `bundle.rs`).
pub(crate) fn format_userspace_crashes_line(u: &UserspaceCrashSummary) -> String {
    let bins = u.distinct_binaries.join(", ");
    let sdc_suffix = if u.suspected_hw_storm {
        let reason = u
            .storm_reason
            .as_deref()
            .filter(|r| !r.trim().is_empty())
            .unwrap_or("userspace_crash_storm");
        format!(" [SUSPECTED_HW_SDC: {reason}]")
    } else {
        String::new()
    };
    format!(
        "Userspace Crashes: total={} (segfault={}, sigill={}, sigbus={}, ptr_anomaly={}, bins=[{bins}]){sdc_suffix}\n",
        u.total_crashes,
        u.sigsegv_count,
        u.sigill_count,
        u.sigbus_count,
        u.pointer_anomaly_count,
    )
}

pub(crate) fn format_throttle_flags(flags: u32) -> String {
    if flags == 0 {
        return "none".to_string();
    }
    let mut parts = Vec::new();
    if (flags & THROTTLE_PROCHOT) != 0 {
        parts.push("PROCHOT");
    }
    if (flags & THROTTLE_THERMAL) != 0 {
        parts.push("THERMAL");
    }
    if (flags & THROTTLE_POWER_LIMIT) != 0 {
        parts.push("POWER_LIMIT");
    }
    if (flags & THROTTLE_PSU_REDUNDANCY_LOST) != 0 {
        parts.push("PSU_REDUNDANCY_LOST");
    }
    if (flags & THROTTLE_VRM_ALERT) != 0 {
        parts.push("VRM_ALERT");
    }
    if (flags & THROTTLE_FAN_FAULT) != 0 {
        parts.push("FAN_FAULT");
    }
    if parts.is_empty() {
        "unknown".to_string()
    } else {
        parts.join("|")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use hwbox_proto::hash::boot_id_hash;
    use hwbox_proto::ingest::{
        FRAME_SIZE, MARKER_SHUTDOWN_SIGNAL, PROVIDER_EXEC_JSON, PROVIDER_NATIVE, PROVIDER_STATE_OK,
    };
    use hwbox_proto::report::{
        BmcClockInfo, HostSummary, RebootCategory, VerdictPriority, REPORT_SCHEMA_VERSION,
    };
    use hwbox_proto::udp::hmac_sha256;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-analyze-test-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    struct TelSample {
        seq: u64,
        mono_s: u64,
        wall_s: i64,
        pkg_mw: u32,
        cpu_mc: i32,
        core_mhz: u32,
        vcore_mv: u32,
        busy_bp: u16,
        throttle_flags: u32,
    }

    fn make_tel_frame(boot_id: &str, s: TelSample) -> IngestFrameV1 {
        let mut f = IngestFrameV1::new_telemetry(
            s.seq,
            boot_id,
            s.mono_s * 1_000_000_000,
            s.wall_s * 1_000_000_000,
        );
        f.provider_kind = PROVIDER_EXEC_JSON;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_pkg_power_mw(Some(s.pkg_mw));
        f.set_cpu_temp_max_mc(Some(s.cpu_mc));
        f.set_tjmax_mc(Some(100_000));
        f.set_core_mhz_max(Some(s.core_mhz));
        f.set_vcore_mv(Some(s.vcore_mv));
        f.set_cpu_busy_bp(Some(s.busy_bp));
        f.set_throttle_flags(Some(s.throttle_flags));
        f
    }

    #[test]
    fn analyze_ring_p4_computes_exact_10s_peaks_3s_slopes_and_leaves_ring_immutable() {
        let dir = temp_dir("p4-ring");
        let ring_path = dir.join("blackbox.ring");
        let mut ring = RingBuffer::open_or_create(&ring_path, FRAME_SIZE * 64).expect("create");

        // Older boot frames that must be ignored once newer boot exists
        let old_boot = "00000000-0000-0000-0000-000000000001";
        ring.write_frame(&make_tel_frame(
            old_boot,
            TelSample {
                seq: 1,
                mono_s: 10,
                wall_s: 1_700_000_010,
                pkg_mw: 999_000,
                cpu_mc: 99_000,
                core_mhz: 5_500,
                vcore_mv: 500,
                busy_bp: 9900,
                throttle_flags: THROTTLE_PROCHOT,
            },
        ))
        .expect("write old boot");

        // Latest boot frames (seq 2..=6, mono 100..=104)
        let new_boot = "11111111-2222-3333-4444-555555555555";
        let samples = [
            // (seq, mono_s, pkg_mw, cpu_mc, core_mhz, vcore_mv, busy_bp, throttle)
            (2, 90, 120_000, 55_000, 3200, 1250, 2000, 0), // outside 10s window of tail=104
            (3, 100, 200_000, 70_000, 4100, 1210, 4000, 0), // inside 10s, outside 3s (104-3=101)
            (4, 101, 250_000, 76_000, 4500, 1180, 5000, 0), // first in 3s window
            (
                5,
                102,
                340_000,
                82_500,
                4800,
                1140,
                7500,
                THROTTLE_POWER_LIMIT,
            ),
            (6, 104, 310_000, 80_000, 4600, 1165, 9250, THROTTLE_THERMAL), // last in 3s window
        ];
        for (seq, mono_s, pkg_mw, cpu_mc, core_mhz, vcore_mv, busy_bp, throttle_flags) in samples {
            ring.write_frame(&make_tel_frame(
                new_boot,
                TelSample {
                    seq,
                    mono_s,
                    wall_s: 1_700_000_000 + mono_s as i64,
                    pkg_mw,
                    cpu_mc,
                    core_mhz,
                    vcore_mv,
                    busy_bp,
                    throttle_flags,
                },
            ))
            .expect("write new boot");
        }
        drop(ring);

        let before_bytes = fs::read(&ring_path).expect("read before");
        let before_digest = hmac_sha256(b"ring-immutability-check", &before_bytes);

        let report = analyze_ring_file(&ring_path).expect("analyze ring");
        assert_eq!(report.total_valid_frames, 6);
        assert_eq!(report.boot_frames, 5);
        assert_eq!(report.boot_id_hash, Some(boot_id_hash(new_boot)));
        assert_eq!(report.tail_seq, Some(6));
        assert_eq!(report.tail_mono_ns, Some(104 * 1_000_000_000));
        assert_eq!(report.tail_provider_kind.as_deref(), Some("exec_json"));
        assert_eq!(report.tail_provider_state.as_deref(), Some("ok"));
        assert_eq!(report.verdict.priority, VerdictPriority::P4);
        assert_eq!(report.verdict.category, RebootCategory::SilentHardReset);

        let srs = report
            .silent_reset_summary
            .as_ref()
            .expect("silent_reset_summary present");
        assert_eq!(srs.window_frames_10s, 4); // seqs 3, 4, 5, 6
        assert_eq!(srs.peak_pkg_power_w, Some(340.0));
        assert_eq!(srs.peak_cpu_temp_c, Some(82.5));
        assert_eq!(srs.peak_core_mhz, Some(4800));
        assert_eq!(srs.min_vcore_mv, Some(1140));
        assert_eq!(srs.delta_pkg_power_w, Some(60.0)); // 310W - 250W across 3s window (seq 4..=6)
        assert_eq!(srs.delta_cpu_busy_pct, Some(42.5)); // 92.5% - 50.0%
        assert_eq!(
            srs.throttle_flags_seen,
            THROTTLE_POWER_LIMIT | THROTTLE_THERMAL
        );

        // Exercise CLI entry points (human + JSON + multi-boot options) and prove byte-for-byte immutability
        let path_str = ring_path.to_string_lossy().to_string();
        assert_eq!(run(&["--ring".to_string(), path_str.clone()]), 0);
        assert_eq!(
            run(&["--ring".to_string(), path_str.clone(), "--json".to_string()]),
            0
        );
        assert_eq!(
            run(&[
                "--ring".to_string(),
                path_str.clone(),
                "--list-boots".to_string(),
                "--json".to_string()
            ]),
            0
        );
        assert_eq!(
            run(&[
                "--ring".to_string(),
                path_str.clone(),
                "--prev-boot".to_string(),
                "--tail-sec".to_string(),
                "30".to_string(),
                "--dump-frames".to_string(),
                "--json".to_string(),
            ]),
            0
        );
        let rendered = render_ring_report(&report);
        assert!(rendered.contains("P4"));
        assert!(rendered.contains("340.00 W"));
        assert!(rendered.contains("1140 mV"));

        let json_val = serde_json::to_value(&report).expect("serialize ring analysis");
        assert_eq!(json_val["verdict"]["priority"], "P4");
        assert_eq!(json_val["silent_reset_summary"]["min_vcore_mv"], 1140);

        let after_bytes = fs::read(&ring_path).expect("read after");
        let after_digest = hmac_sha256(b"ring-immutability-check", &after_bytes);
        assert_eq!(before_digest, after_digest);
        assert_eq!(before_bytes, after_bytes);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn analyze_ring_multi_boot_list_prev_boot_hash_tail_sec_and_dump_frames() {
        let dir = temp_dir("multi-boot");
        let ring_path = dir.join("blackbox.ring");
        let mut ring = RingBuffer::open_or_create(&ring_path, FRAME_SIZE * 64).expect("create");

        let boot1 = "aaaa0000-0000-0000-0000-000000000001";
        let boot2 = "bbbb0000-0000-0000-0000-000000000002";
        ring.write_frame(&make_tel_frame(
            boot1,
            TelSample {
                seq: 1,
                mono_s: 10,
                wall_s: 1_700_000_010,
                pkg_mw: 210_000,
                cpu_mc: 65_000,
                core_mhz: 3900,
                vcore_mv: 1200,
                busy_bp: 4500,
                throttle_flags: 0,
            },
        ))
        .expect("b1 f1");
        ring.write_frame(&make_tel_frame(
            boot1,
            TelSample {
                seq: 2,
                mono_s: 25,
                wall_s: 1_700_000_025,
                pkg_mw: 360_000,
                cpu_mc: 84_000,
                core_mhz: 4700,
                vcore_mv: 1150,
                busy_bp: 9000,
                throttle_flags: 0,
            },
        ))
        .expect("b1 f2");

        // Newer boot2 with a frame missing PSU/DIMM/throttle metrics (must render `-`)
        let mut partial =
            IngestFrameV1::new_telemetry(3, boot2, 5_000_000_000, 1_700_001_000_000_000_000);
        partial.provider_kind = PROVIDER_NATIVE;
        partial.provider_state = PROVIDER_STATE_OK;
        partial.set_pkg_power_mw(Some(145_000));
        ring.write_frame(&partial).expect("b2 f3");
        drop(ring);

        // --list-boots returns newest-first: [boot2, boot1]
        let list = list_ring_boots(&ring_path).expect("list boots");
        assert_eq!(list.total_valid_frames, 3);
        assert_eq!(list.boots.len(), 2);
        assert_eq!(list.boots[0].boot_id_hash, boot_id_hash(boot2));
        assert_eq!(list.boots[1].boot_id_hash, boot_id_hash(boot1));
        assert_eq!(list.boots[1].duration_s, Some(15));
        let rendered_list = render_ring_boots_list(&list);
        assert!(rendered_list.contains(&format!("0x{:016x}", boot_id_hash(boot1))));

        // --prev-boot selects boot1
        let prev_rep = analyze_ring_file_with_options(
            &ring_path,
            &RingAnalyzeOptions {
                selection: RingBootSelection::PrevBoot,
                tail_sec: 30,
                dump_frames: Some(5),
                ..RingAnalyzeOptions::default()
            },
        )
        .expect("prev boot");
        assert_eq!(prev_rep.boot_id_hash, Some(boot_id_hash(boot1)));
        assert_eq!(prev_rep.boot_frames, 2);
        assert_eq!(prev_rep.tail_sec, Some(30));
        assert_eq!(prev_rep.dumped_frames.as_ref().map(Vec::len), Some(2));

        // --boot-hash selects boot1 by explicit hex (with and without 0x)
        let hash_hex = format!("0x{:016x}", boot_id_hash(boot1));
        assert_eq!(parse_boot_hash_hex(&hash_hex).unwrap(), boot_id_hash(boot1));
        let no_prefix = format!("{:016x}", boot_id_hash(boot1));
        assert_eq!(
            parse_boot_hash_hex(&no_prefix).unwrap(),
            boot_id_hash(boot1)
        );

        // Optional-value `--dump-frames --json` MUST NOT eat `--json`
        let parsed = parse_analyze_args(&[
            "--ring".to_string(),
            ring_path.to_string_lossy().to_string(),
            "--dump-frames".to_string(),
            "--json".to_string(),
        ])
        .expect("parse args")
        .expect("some args");
        assert_eq!(parsed.dump_frames, Some(DEFAULT_DUMP_FRAMES));
        assert!(parsed.json_output);

        // Range guards for --tail-sec and --dump-frames
        assert!(parse_tail_sec("0").is_err());
        assert!(parse_tail_sec("301").is_err());
        assert!(parse_dump_frames_count("0").is_err());
        assert!(parse_dump_frames_count("121").is_err());

        // Frame table renders `-` for missing metrics, never `0`
        let table = render_frame_table(&[partial]);
        assert!(table.contains("145.0"));
        assert!(table.contains("|     - |"));
        assert!(!table.contains("|   0.0 |"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn analyze_ring_classifies_p1_thermal_and_p0_graceful_shutdown() {
        let dir = temp_dir("p1-p0-ring");
        let boot_id = "22222222-3333-4444-5555-666666666666";

        // 1. P1 thermal trip via PROCHOT in last 10s
        let p1_path = dir.join("p1.ring");
        {
            let mut ring = RingBuffer::open_or_create(&p1_path, FRAME_SIZE * 16).expect("p1");
            ring.write_frame(&make_tel_frame(
                boot_id,
                TelSample {
                    seq: 1,
                    mono_s: 50,
                    wall_s: 1_700_000_050,
                    pkg_mw: 380_000,
                    cpu_mc: 99_000,
                    core_mhz: 4200,
                    vcore_mv: 1190,
                    busy_bp: 9800,
                    throttle_flags: THROTTLE_PROCHOT,
                },
            ))
            .expect("write p1");
        }
        let p1_report = analyze_ring_file(&p1_path).expect("analyze p1");
        assert_eq!(p1_report.verdict.priority, VerdictPriority::P1);
        assert_eq!(p1_report.verdict.category, RebootCategory::ThermalTrip);
        let p1_srs = p1_report.silent_reset_summary.expect("p1 summary");
        assert_eq!(
            p1_srs.throttle_flags_seen & THROTTLE_PROCHOT,
            THROTTLE_PROCHOT
        );
        assert_eq!(p1_srs.peak_cpu_temp_c, Some(99.0));

        // 2. P0 graceful shutdown via MARKER_SHUTDOWN_SIGNAL at tail
        let p0_path = dir.join("p0.ring");
        {
            let mut ring = RingBuffer::open_or_create(&p0_path, FRAME_SIZE * 16).expect("p0");
            let mut tel = make_tel_frame(
                boot_id,
                TelSample {
                    seq: 1,
                    mono_s: 60,
                    wall_s: 1_700_000_060,
                    pkg_mw: 150_000,
                    cpu_mc: 60_000,
                    core_mhz: 3500,
                    vcore_mv: 1220,
                    busy_bp: 3000,
                    throttle_flags: 0,
                },
            );
            tel.provider_kind = PROVIDER_NATIVE;
            ring.write_frame(&tel).expect("write tel");
            let marker = IngestFrameV1::new_marker(
                2,
                boot_id,
                61_000_000_000,
                1_700_000_061_000_000_000,
                MARKER_SHUTDOWN_SIGNAL,
                "host-shutdown",
            );
            ring.write_frame(&marker).expect("write marker");
        }
        let p0_report = analyze_ring_file(&p0_path).expect("analyze p0");
        assert_eq!(p0_report.verdict.priority, VerdictPriority::P0);
        assert_eq!(p0_report.verdict.category, RebootCategory::GracefulShutdown);
        assert_eq!(p0_report.tail_seq, Some(2));
        assert_eq!(p0_report.tail_provider_kind.as_deref(), Some("native"));
        assert_eq!(p0_report.tail_provider_state.as_deref(), Some("ok"));
        let p0_srs = p0_report
            .silent_reset_summary
            .expect("p0 ring still exposes telemetry summary");
        assert_eq!(p0_srs.peak_pkg_power_w, Some(150.0));
        assert_eq!(p0_srs.min_vcore_mv, Some(1220));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn render_report_shows_recovered_via_same_boot_force_continuity_and_throttle_semantics() {
        let report = IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id: "20261203T080000Z-0000-11112222".to_string(),
            kind: IncidentKind::BootCollect,
            created_at_s: 1_796_284_800,
            boot_id: "11112222".to_string(),
            prev_boot_id: Some("00009999".to_string()),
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
                summary: "CPU CATERR followed by remote BMC power cycle".to_string(),
                primary_evidence_ids: vec!["sel-1".to_string()],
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
                boot_id_hash: 0x1234,
                matched_frames: 10,
                window_sec: 10,
                window_frames: 5,
                tail_wall_utc: Some("2026-12-03T00:00:00Z".to_string()),
                tail_mono_ns: Some(10_000_000_000),
                provider_kind: Some("native".to_string()),
                provider_state: Some("ok".to_string()),
                pkg_power_w: Some(280.0),
                throttle_flags: 0,
                throttle_reported: false,
                missing_metrics: vec!["psu_input_w".to_string(), "vcore_mv".to_string()],
                ..BlackboxTailSummary::default()
            }),
            same_boot_force: true,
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
                recent_boots_examined: 4,
            }),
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

        let text = render_report(&report);
        assert!(text.contains("(same-boot forced snapshot)"));
        assert!(text.contains("Recovered:   remote_bmc_reset"));
        assert!(text.contains("8h 20m"));
        assert!(text.contains("not reported by provider"));
        assert!(text.contains("Missing Metrics: psu_input_w, vcore_mv"));
        assert!(text.contains("dual_clock=true"));
    }

    #[test]
    fn render_report_and_tail_summary_render_v040_attribution_waveform_and_adaptive_slope() {
        use hwbox_proto::report::{
            AttributionAssessment, AttributionClass, AttributionEvidence, AttributionScores,
            HardwareHealthSummary, HealthState, HistoryPattern, LoadWaveform, OcPosture,
            OcPostureStatus,
        };

        let report = IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id: "20261205T120000Z-0000-22223333".to_string(),
            kind: IncidentKind::BootCollect,
            created_at_s: 1_796_472_000,
            boot_id: "22223333".to_string(),
            prev_boot_id: Some("11110000".to_string()),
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
                summary: "Silent hard reset during steady high load".to_string(),
                primary_evidence_ids: Vec::new(),
                secondary_evidence_ids: Vec::new(),
                conflicts: Vec::new(),
                recovered_via: None,
            },
            bmc_clock: BmcClockInfo::default(),
            silent_reset_summary: None,
            blackbox_tail_summary: Some(BlackboxTailSummary {
                boot_id_hash: 0xabcd,
                matched_frames: 6,
                window_sec: 10,
                window_frames: 4,
                pkg_power_w: Some(410.0),
                delta_pkg_power_w: Some(-120.5),
                delta_cpu_busy_pct: Some(-48.0),
                slope_window_s: Some(10),
                load_waveform: Some(LoadWaveform::TransientLoadDrop),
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
                    hardware_oc_suspected: 85,
                    hardware_stock_defect: 0,
                    external_ops: 0,
                },
                evidence: vec![
                    AttributionEvidence {
                        target: "hardware_oc_suspected".to_string(),
                        delta: 35,
                        code: "oc_posture_active".to_string(),
                        reason: "Undervolt/CO active (-30 mV)".to_string(),
                    },
                    AttributionEvidence {
                        target: "hardware_oc_suspected".to_string(),
                        delta: 25,
                        code: "oc_load_waveform".to_string(),
                        reason: "Transient load drop prior to reset".to_string(),
                    },
                    AttributionEvidence {
                        target: "hardware_oc_suspected".to_string(),
                        delta: 25,
                        code: "oc_domain_signature".to_string(),
                        reason: "Silent hard reset without THERMTRIP".to_string(),
                    },
                    AttributionEvidence {
                        target: "hardware_stock_defect".to_string(),
                        delta: -25,
                        code: "stock_contradicted_by_oc_core".to_string(),
                        reason: "Clean peripherals under OC posture".to_string(),
                    },
                    AttributionEvidence {
                        target: "hardware_oc_suspected".to_string(),
                        delta: 15,
                        code: "oc_clean_peripherals".to_string(),
                        reason: "ECC/NVMe/PCIe/PSU clean".to_string(),
                    },
                    AttributionEvidence {
                        target: "hardware_oc_suspected".to_string(),
                        delta: 5,
                        code: "extra_sixth_item_trimmed".to_string(),
                        reason: "Should be truncated beyond Top 5".to_string(),
                    },
                ],
                summary: "Likely OC/undervolt transient instability".to_string(),
            }),
            software_faults: Vec::new(),
            mca_faults: Vec::new(),
            oc_posture: Some(OcPosture {
                status: OcPostureStatus::UndervoltedOrCo,
                signals: vec!["provider_vcore_offset=-30mV".to_string()],
                spec_tdp_w: Some(350.0),
                pl1_w: None,
                pl2_w: None,
                peak_observed_pkg_w: Some(410.0),
                mem_rated_mts: None,
                mem_configured_mts: None,
                base_freq_mhz: None,
                peak_observed_freq_mhz: None,
                provider_meta: None,
                power_baseline_observed: None,
            }),
            hardware_health: Some(HardwareHealthSummary {
                ecc: HealthState::Clean,
                nvme: HealthState::Clean,
                pcie_aer: HealthState::FirmwareFirst,
                psu: HealthState::Redundant,
                thermal_margin_c: Some(24.0),
                summary_line:
                    "ECC=clean | NVMe=clean | PCIe=firmware_first | PSU=redundant | ThermalMargin=+24.0C"
                        .to_string(),
            }),
            history_pattern: Some(HistoryPattern {
                examined_incidents: 3,
                same_category_count: 2,
                high_load_crash_count: 2,
                low_load_crash_count: 0,
                pinned_hardware_target: None,
                random_core_or_mixed_oc_pattern: true,
                recurring_software_module: None,
                summary: "3 prior incidents: 2 high-load silent resets across mixed cores".to_string(),
            }),
            kernel_cmdline_flags: None,
            stale_kdump_ignored: Vec::new(),
            userspace_crashes: None,
            host_resources: None,
            collectors: std::collections::BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        };

        let text = render_report(&report);
        for expected in [
            "Attribution: hardware_oc_suspected (confidence=high, scores: sw=0 oc=85 stock=0 ops=0)",
            "Attr Reason: Likely OC/undervolt transient instability",
            "[+35] oc_posture_active",
            "[-25] stock_contradicted_by_oc_core",
            "OC Posture:  undervolted_or_co (signals=provider_vcore_offset=-30mV)",
            "Hardware Health: ECC=clean | NVMe=clean | PCIe=firmware_first | PSU=redundant | ThermalMargin=+24.0C",
            "History Pattern: 3 prior incidents: 2 high-load silent resets across mixed cores",
            "10s dPkg Power:  -120.50 W",
            "10s dCPU Busy:   -48.00 %",
            "Load Waveform:   transient_load_drop",
        ] {
            assert!(text.contains(expected), "missing '{expected}' in:\n{text}");
        }
        assert!(
            !text.contains("extra_sixth_item_trimmed"),
            "Attr Evidence must display at most Top 5 items:\n{text}"
        );
    }

    #[test]
    fn analyze_ring_skips_trailing_markers_for_provider_and_falls_back_when_marker_only() {
        use hwbox_proto::ingest::{
            MARKER_SERVICE_STOP, MARKER_WATCH_START, PROVIDER_STATE_FALLBACK, PROVIDER_TURBOSTAT,
            PROVIDER_UNKNOWN,
        };

        let dir = temp_dir("marker-provider-skip");
        let boot_id = "aaaa1111-bbbb-2222-cccc-333344445555";

        // (a) Telemetry followed by unknown-provider telemetry and marker frames:
        // tail_seq/mono/wall come from tail marker, provider comes from latest real telemetry.
        let mixed_path = dir.join("mixed.ring");
        {
            let mut ring = RingBuffer::open_or_create(&mixed_path, FRAME_SIZE * 16).expect("ring");
            let mut f1 = make_tel_frame(
                boot_id,
                TelSample {
                    seq: 10,
                    mono_s: 100,
                    wall_s: 1_796_500_100,
                    pkg_mw: 220_000,
                    cpu_mc: 70_000,
                    core_mhz: 4100,
                    vcore_mv: 1200,
                    busy_bp: 5500,
                    throttle_flags: 0,
                },
            );
            f1.provider_kind = PROVIDER_TURBOSTAT;
            f1.provider_state = PROVIDER_STATE_FALLBACK;
            ring.write_frame(&f1).expect("f1");

            let mut f2 = make_tel_frame(
                boot_id,
                TelSample {
                    seq: 11,
                    mono_s: 101,
                    wall_s: 1_796_500_101,
                    pkg_mw: 225_000,
                    cpu_mc: 71_000,
                    core_mhz: 4100,
                    vcore_mv: 1200,
                    busy_bp: 5600,
                    throttle_flags: 0,
                },
            );
            f2.provider_kind = PROVIDER_UNKNOWN;
            f2.provider_state = PROVIDER_STATE_OK;
            ring.write_frame(&f2).expect("f2");

            let m1 = IngestFrameV1::new_marker(
                12,
                boot_id,
                102_000_000_000,
                1_796_500_102_000_000_000,
                MARKER_SERVICE_STOP,
                "service-stop",
            );
            ring.write_frame(&m1).expect("m1");
        }
        let mixed_rep = analyze_ring_file(&mixed_path).expect("analyze mixed");
        assert_eq!(mixed_rep.tail_seq, Some(12));
        assert_eq!(mixed_rep.tail_mono_ns, Some(102_000_000_000));
        assert_eq!(mixed_rep.tail_wall_ns, Some(1_796_500_102_000_000_000));
        assert!(mixed_rep.tail_wall_iso8601.is_some());
        assert_eq!(mixed_rep.tail_provider_kind.as_deref(), Some("turbostat"));
        assert_eq!(mixed_rep.tail_provider_state.as_deref(), Some("fallback"));

        // (b) Marker-only ring -> falls back to tail ("unknown" / "ok")
        let marker_only_path = dir.join("marker_only.ring");
        {
            let mut ring =
                RingBuffer::open_or_create(&marker_only_path, FRAME_SIZE * 8).expect("ring");
            let m = IngestFrameV1::new_marker(
                1,
                boot_id,
                5_000_000_000,
                1_796_500_200_000_000_000,
                MARKER_WATCH_START,
                "watch-start",
            );
            ring.write_frame(&m).expect("m");
        }
        let mo_rep = analyze_ring_file(&marker_only_path).expect("analyze marker-only");
        assert_eq!(mo_rep.tail_seq, Some(1));
        assert_eq!(mo_rep.tail_provider_kind.as_deref(), Some("unknown"));
        assert_eq!(mo_rep.tail_provider_state.as_deref(), Some("ok"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn render_report_renders_v041_stale_kdump_cmdline_core_kernel_and_sdc() {
        use hwbox_proto::report::SoftwareFaultKind;

        let report = IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id: "20261206T080000Z-0000-aa11bb22".to_string(),
            kind: IncidentKind::BootCollect,
            created_at_s: 1_796_544_000,
            boot_id: "aa11bb22".to_string(),
            prev_boot_id: Some("99887766".to_string()),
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
                summary: "Core kernel Oops with suspected hardware pointer corruption".to_string(),
                primary_evidence_ids: vec!["sw-1".to_string()],
                secondary_evidence_ids: Vec::new(),
                conflicts: vec![
                    "stale kdump entry ignored (already owned by earlier boot): 192.0.2.10-2026-12-01"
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
                    cpu_id: Some(4),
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
                    rip_symbol: Some("schedule+0x28/0x70".to_string()),
                    cpu_id: Some(2),
                    task_comm: None,
                    source: "pstore".to_string(),
                    raw_excerpt: "general protection fault".to_string(),
                    suspected_hw_corruption: true,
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
                nmi_watchdog_disabled: true,
                nosoftlockup: false,
                noht: false,
                flags: vec![
                    "idle=poll".to_string(),
                    "mce=ignore_ce".to_string(),
                    "nmi_watchdog=0".to_string(),
                ],
            }),
            stale_kdump_ignored: vec!["192.0.2.10-2026-12-01".to_string()],
            userspace_crashes: None,
            host_resources: None,
            collectors: std::collections::BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        };

        let text = render_report(&report);
        for expected in [
            "Stale Kdump:     ignored 1 stale /var/crash entry(ies): 192.0.2.10-2026-12-01",
            "Kernel Cmdline:  idle=poll mce=ignore_ce nmi_watchdog=0",
            "Software Faults: 2 record(s)",
            "[kernel_oops_bug] module=core_kernel rip=__tlb_remove_page+0xa/0xa0 cpu=4 task=worker (kdump) [SUSPECTED_HW_SDC: upper_32bit_zeroed_stack_ptr]",
            "[kernel_oops_bug] module=core_kernel rip=schedule+0x28/0x70 cpu=2 (pstore) [SUSPECTED_HW_SDC: pointer_corruption]",
        ] {
            assert!(text.contains(expected), "missing '{expected}' in:\n{text}");
        }
    }

    #[test]
    fn analyze_ring_idle_poll_and_no_host_cmdline_parsing_and_auto_detection() {
        let dir = temp_dir("idle-poll-detect");
        let sysroot = dir.join("sysroot");
        let state_dir = dir.join("state");
        fs::create_dir_all(sysroot.join("proc")).expect("mkdir proc");
        fs::create_dir_all(&state_dir).expect("mkdir state");
        fs::write(
            sysroot.join("proc/cmdline"),
            "BOOT_IMAGE=/vmlinuz root=/dev/sda1 idle=poll\n",
        )
        .expect("write cmdline");

        let host_ring = state_dir.join("blackbox.ring");
        let offline_ring = dir.join("offline_copy.ring");
        fs::write(&host_ring, b"").expect("touch host ring");
        fs::write(&offline_ring, b"").expect("touch offline ring");

        // Both --idle-poll and --no-host-cmdline require --ring <PATH>, and are mutually exclusive
        assert!(parse_analyze_args(&["--idle-poll".to_string()]).is_err());
        assert!(parse_analyze_args(&["--no-host-cmdline".to_string()]).is_err());
        assert!(parse_analyze_args(&[
            "--ring".to_string(),
            host_ring.to_string_lossy().to_string(),
            "--idle-poll".to_string(),
            "--no-host-cmdline".to_string(),
        ])
        .is_err());

        let parsed_explicit = parse_analyze_args(&[
            "--ring".to_string(),
            offline_ring.to_string_lossy().to_string(),
            "--idle-poll".to_string(),
        ])
        .expect("parse ok")
        .expect("some");
        assert!(parsed_explicit.idle_poll);
        assert!(!parsed_explicit.no_host_cmdline);

        let parsed_no_host = parse_analyze_args(&[
            "--ring".to_string(),
            host_ring.to_string_lossy().to_string(),
            "--no-host-cmdline".to_string(),
        ])
        .expect("parse ok")
        .expect("some");
        assert!(!parsed_no_host.idle_poll);
        assert!(parsed_no_host.no_host_cmdline);

        let sysfs_idle = RealSysfs::with_root(&sysroot);

        // 1. Default host ring + host /proc/cmdline idle=poll -> auto-applies (true, true)
        assert_eq!(
            resolve_ring_idle_poll(
                &host_ring,
                false,
                false,
                None,
                Some(&state_dir),
                &sysfs_idle
            )
            .expect("resolve 1"),
            (true, true)
        );
        // 2. Default host ring + --no-host-cmdline -> suppressed (false, false)
        assert_eq!(
            resolve_ring_idle_poll(&host_ring, false, true, None, Some(&state_dir), &sysfs_idle)
                .expect("resolve 2"),
            (false, false)
        );
        // 3. Explicit --idle-poll on offline ring -> (true, false)
        assert_eq!(
            resolve_ring_idle_poll(
                &offline_ring,
                true,
                false,
                None,
                Some(&state_dir),
                &sysfs_idle
            )
            .expect("resolve 3"),
            (true, false)
        );
        // 4. Offline ring copy WITHOUT --idle-poll -> NEVER inherits host idle=poll (false, false)
        assert_eq!(
            resolve_ring_idle_poll(
                &offline_ring,
                false,
                false,
                None,
                Some(&state_dir),
                &sysfs_idle
            )
            .expect("resolve 4"),
            (false, false)
        );
        // 5. Default host ring when host /proc/cmdline lacks idle=poll -> (false, false)
        fs::write(sysroot.join("proc/cmdline"), "BOOT_IMAGE=/vmlinuz ro\n").expect("rewrite");
        assert_eq!(
            resolve_ring_idle_poll(
                &host_ring,
                false,
                false,
                None,
                Some(&state_dir),
                &sysfs_idle
            )
            .expect("resolve 5"),
            (false, false)
        );
        // 6. Explicit invalid --config with --ring must propagate load error instead of fallback
        let bad_cfg = dir.join("missing-or-invalid.toml");
        assert!(resolve_ring_idle_poll(
            &host_ring,
            false,
            false,
            Some(&bad_cfg),
            Some(&state_dir),
            &sysfs_idle
        )
        .is_err());
        fs::write(&bad_cfg, "not valid = [ toml\n").expect("write bad toml");
        assert!(resolve_ring_idle_poll(
            &host_ring,
            false,
            false,
            Some(&bad_cfg),
            Some(&state_dir),
            &sysfs_idle
        )
        .is_err());
        assert_eq!(
            run(&[
                "--ring".to_string(),
                host_ring.to_string_lossy().to_string(),
                "--config".to_string(),
                bad_cfg.to_string_lossy().to_string(),
            ]),
            1
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn analyze_ring_idle_poll_degrades_waveform_and_annotates_host_cmdline() {
        use hwbox_proto::report::LoadWaveform;

        let dir = temp_dir("idle-poll-waveform");
        let ring_path = dir.join("blackbox.ring");
        let boot_id = "dddd1111-2222-3333-4444-555555555555";
        {
            let mut ring = RingBuffer::open_or_create(&ring_path, FRAME_SIZE * 16).expect("ring");
            for (seq, mono_s) in [(1u64, 100u64), (2, 102), (3, 104)] {
                let mut f = IngestFrameV1::new_telemetry(
                    seq,
                    boot_id,
                    mono_s * 1_000_000_000,
                    (1_796_550_000 + mono_s as i64) * 1_000_000_000,
                );
                f.provider_kind = PROVIDER_NATIVE;
                f.provider_state = PROVIDER_STATE_OK;
                // No pkg_power_mw, CPU busy pinned near 100% (classic idle=poll artifact)
                f.set_cpu_busy_bp(Some(9950));
                f.set_cpu_temp_max_mc(Some(52_000));
                ring.write_frame(&f).expect("write frame");
            }
        }

        // Default (idle_poll=false): SteadyHighLoad, JSON omits both idle_poll flags
        let rep_default =
            analyze_ring_file_with_options(&ring_path, &RingAnalyzeOptions::default())
                .expect("analyze default");
        assert_eq!(
            rep_default
                .blackbox_tail_summary
                .as_ref()
                .and_then(|b| b.load_waveform),
            Some(LoadWaveform::SteadyHighLoad)
        );
        assert!(!rep_default.idle_poll_applied);
        assert!(!rep_default.host_cmdline_idle_poll_applied);
        let j_default = serde_json::to_value(&rep_default).expect("json default");
        assert!(j_default.get("idle_poll_applied").is_none());
        assert!(j_default.get("host_cmdline_idle_poll_applied").is_none());
        assert!(!render_ring_report(&rep_default).contains("host /proc/cmdline idle=poll applied"));

        // Explicit --idle-poll: degrades to Normal, idle_poll_applied=true, no host cmdline annotation
        let rep_explicit = analyze_ring_file_with_options(
            &ring_path,
            &RingAnalyzeOptions {
                idle_poll: true,
                host_cmdline_idle_poll_applied: false,
                ..RingAnalyzeOptions::default()
            },
        )
        .expect("analyze explicit");
        assert_eq!(
            rep_explicit
                .blackbox_tail_summary
                .as_ref()
                .and_then(|b| b.load_waveform),
            Some(LoadWaveform::Normal)
        );
        assert!(rep_explicit.idle_poll_applied);
        assert!(!rep_explicit.host_cmdline_idle_poll_applied);
        let j_explicit = serde_json::to_value(&rep_explicit).expect("json explicit");
        assert_eq!(j_explicit["idle_poll_applied"], true);
        assert!(j_explicit.get("host_cmdline_idle_poll_applied").is_none());
        let txt_explicit = render_ring_report(&rep_explicit);
        assert!(txt_explicit.contains("Load Waveform:   normal\n"));
        assert!(!txt_explicit.contains("host /proc/cmdline idle=poll applied"));

        // Auto-detected host /proc/cmdline idle=poll: degrades to Normal + annotates Load Waveform line
        let rep_host = analyze_ring_file_with_options(
            &ring_path,
            &RingAnalyzeOptions {
                idle_poll: true,
                host_cmdline_idle_poll_applied: true,
                ..RingAnalyzeOptions::default()
            },
        )
        .expect("analyze host auto");
        assert_eq!(
            rep_host
                .blackbox_tail_summary
                .as_ref()
                .and_then(|b| b.load_waveform),
            Some(LoadWaveform::Normal)
        );
        assert!(rep_host.idle_poll_applied);
        assert!(rep_host.host_cmdline_idle_poll_applied);
        let j_host = serde_json::to_value(&rep_host).expect("json host");
        assert_eq!(j_host["idle_poll_applied"], true);
        assert_eq!(j_host["host_cmdline_idle_poll_applied"], true);
        let txt_host = render_ring_report(&rep_host);
        assert!(
            txt_host.contains("Load Waveform:   normal (host /proc/cmdline idle=poll applied)"),
            "expected host idle=poll annotation in:\n{txt_host}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn render_report_renders_v050_userspace_crashes_with_and_without_sdc_tag() {
        let mut report = IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id: "20261206T090000Z-0000-ee55ff66".to_string(),
            kind: IncidentKind::BootCollect,
            created_at_s: 1_796_547_600,
            boot_id: "ee55ff66".to_string(),
            prev_boot_id: Some("aa11bb22".to_string()),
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
                summary: "Silent hard reset preceded by userspace crash storm".to_string(),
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
                total_crashes: 4,
                sigsegv_count: 2,
                sigill_count: 1,
                sigbus_count: 1,
                pointer_anomaly_count: 2,
                distinct_binaries: vec!["worker_a".to_string(), "worker_b".to_string()],
                suspected_hw_storm: true,
                storm_reason: Some("multi_binary_crash_storm".to_string()),
                samples: vec!["worker_a[10]: segfault".to_string()],
            }),
            host_resources: None,
            collectors: std::collections::BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        };

        let storm_txt = render_report(&report);
        assert!(
            storm_txt.contains(
                "Userspace Crashes: total=4 (segfault=2, sigill=1, sigbus=1, ptr_anomaly=2, bins=[worker_a, worker_b]) [SUSPECTED_HW_SDC: multi_binary_crash_storm]"
            ),
            "missing storm userspace crash line:\n{storm_txt}"
        );

        report.userspace_crashes = Some(UserspaceCrashSummary {
            total_crashes: 2,
            sigsegv_count: 2,
            sigill_count: 0,
            sigbus_count: 0,
            pointer_anomaly_count: 0,
            distinct_binaries: vec!["app_sim".to_string()],
            suspected_hw_storm: false,
            storm_reason: None,
            samples: Vec::new(),
        });
        let single_txt = render_report(&report);
        assert!(
            single_txt.contains(
                "Userspace Crashes: total=2 (segfault=2, sigill=0, sigbus=0, ptr_anomaly=0, bins=[app_sim])"
            ),
            "missing non-storm userspace crash line:\n{single_txt}"
        );
        assert!(!single_txt.contains("[SUSPECTED_HW_SDC:"));
    }
}
