//! `hwbox bundle` subcommand: self-contained deterministic `.tar.gz` support archive
//! with safe-by-default redaction, minimalist zero-arg defaults, and strict zero-PSK guarantee.

use std::collections::BTreeSet;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::{Compression, GzBuilder};
use hwbox_decode::classifier::{
    build_hardware_health, compute_blackbox_tail_summary_with_idle_poll, HardwareHealthInput,
};
use hwbox_decode::mca::{dedup_mca_faults, parse_mca_from_text};
use hwbox_decode::oc_posture::{evaluate_oc_posture, OcPostureInput};
use hwbox_decode::smbios::{parse_smbios_dmi, summarize_dimm_speeds, SmbiosTable};
use hwbox_decode::software_fault::{parse_software_faults, parse_userspace_crashes};
use hwbox_os::fs_atomic::write_file_atomic_mode;
use hwbox_os::pstore_kdump::{
    probe_host_power_freq_baseline, probe_kernel_cmdline, read_mcelog_tail,
};
use hwbox_os::sysfs::{count_sysfs_pcie_aer_devices, has_acpi_hest, RealSysfs};
use hwbox_os::{
    read_live_kmsg_tail, read_regular_file_bounded, Clock, MockClock, SysfsAccess, SystemClock,
};
use hwbox_proto::collector_filter::CollectorFilter;
use hwbox_proto::fault::FaultEvent;
use hwbox_proto::hash::{boot_id_hash, sha256_hex};
use hwbox_proto::ingest::{
    provider_kind_name, provider_state_name, IngestFrameV1, FRAME_TYPE_TELEMETRY,
};
use hwbox_proto::redact_net::{redact_network_json, redact_network_text};
use hwbox_proto::report::{
    BlackboxTailSummary, BundleIndexEntry, BundleIndexV1, IncidentReport, LiveSnapshotV1,
    BUNDLE_INDEX_SCHEMA_VERSION, LIVE_SNAPSHOT_SCHEMA_VERSION,
};
use hwbox_proto::PRODUCT_VERSION;
use serde_json::Value;

use crate::commands::analyze::{
    decode_valid_frames_from_bytes, format_duration_human, format_kernel_cmdline_flags,
    format_software_fault_line, format_userspace_crashes_line, list_ring_boots_from_bytes,
    render_blackbox_tail_summary, render_ring_boots_list,
};
use crate::commands::api::handle_status_with_clock;
use crate::commands::collect::{
    collect_edac, collect_nvme_and_block, collect_pcie_aer, detect_psu_redundancy_reported,
    read_boot_id, read_host_summary, run_collect_with, slice_blackbox_tail_ring_bytes,
    CollectOutcome,
};
use crate::commands::doctor::{run_doctor_no_secret_read, DoctorCheck, DoctorReport};
use crate::commands::triage::{render_triage_report, TriageContext};
use crate::config::{discover_all_dropin_providers, HwboxConfig};
use crate::oc_baseline::lookup_boot_oc_metadata;
use crate::store::{format_utc_iso8601, format_utc_timestamp, IncidentStore};

const MAX_ZLIB_REDACT_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROVIDER_TOML_BUNDLE_BYTES: u64 = 64 * 1024;
const MAX_BUNDLE_REPORT_BYTES: usize = 4 * 1024 * 1024;
const MAX_BUNDLE_RAW_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_FULL_RING_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
const MAX_LIVE_KMSG_TAIL_BYTES: usize = 256 * 1024;
const MIN_LAST_N: usize = 1;
pub(crate) const MAX_LAST_N: usize = 10;
const SENTINEL_HOST: &str = "\u{E000}";
const SENTINEL_SERIAL: &str = "\u{E001}";

/// Options for `create_bundle_with_options`.
#[derive(Debug, Clone)]
pub struct BundleOptions {
    pub incident_id: String,
    pub out_path: Option<PathBuf>,
    pub redact: bool,
    pub redact_net: bool,
    pub auto_collect: bool,
    pub last_n: Option<usize>,
    pub full_ring: bool,
    pub live: bool,
}

impl Default for BundleOptions {
    fn default() -> Self {
        Self {
            incident_id: "latest".to_string(),
            out_path: None,
            redact: true,
            redact_net: false,
            auto_collect: true,
            last_n: None,
            full_ring: false,
            live: false,
        }
    }
}

/// Output summary returned after writing a support bundle.
#[derive(Debug, Clone)]
pub struct BundleResult {
    pub incident_id: String,
    pub out_path: PathBuf,
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub redact: bool,
    pub archive_root: String,
    pub summary_entry: String,
    pub mode: String,
    pub full_ring_included: bool,
    pub incident_count: usize,
}

/// Collected sensitive strings (hostnames and hardware serial numbers) to scrub under `--redact`.
#[derive(Debug, Clone, Default)]
pub(crate) struct RedactionContext {
    hostnames: Vec<String>,
    serials: Vec<String>,
}

impl RedactionContext {
    fn from_report_and_extra(
        report: &Value,
        original_hostname: &str,
        extra_serials: &[String],
    ) -> Self {
        Self::from_multiple(&[report], &[original_hostname.to_string()], extra_serials)
    }

    pub(crate) fn from_multiple(
        values: &[&Value],
        original_hostnames: &[String],
        extra_serials: &[String],
    ) -> Self {
        let mut host_set: BTreeSet<String> = BTreeSet::new();
        for raw_host in original_hostnames {
            let trimmed_host = raw_host.trim();
            if is_redactable_hostname(trimmed_host) {
                host_set.insert(trimmed_host.to_string());
                if let Some((short, _rest)) = trimmed_host.split_once('.') {
                    if short.len() >= 2 && is_redactable_hostname(short) {
                        host_set.insert(short.to_string());
                    }
                }
            }
        }

        let mut serial_set: BTreeSet<String> = BTreeSet::new();
        for val in values {
            collect_serials_from_json(val, &mut serial_set);
        }
        for s in extra_serials {
            let trimmed = s.trim();
            if is_redactable_serial(trimmed) {
                serial_set.insert(trimmed.to_string());
            }
        }

        // Sort longest-first so FQDNs / longer serials match before shorter prefixes.
        let mut hostnames: Vec<String> = host_set.into_iter().collect();
        hostnames.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

        let mut serials: Vec<String> = serial_set.into_iter().collect();
        serials.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

        Self { hostnames, serials }
    }

    /// Scrub all collected serials and full/short hostnames using non-colliding sentinels.
    pub(crate) fn scrub_text(&self, input: &str) -> String {
        let mut s = input.to_string();
        let mut touched = false;
        for host in &self.hostnames {
            if s.contains(host.as_str()) {
                s = s.replace(host.as_str(), SENTINEL_HOST);
                touched = true;
            }
        }
        for serial in &self.serials {
            if s.contains(serial.as_str()) {
                s = s.replace(serial.as_str(), SENTINEL_SERIAL);
                touched = true;
            }
        }
        if touched {
            s = s.replace(SENTINEL_HOST, "REDACTED-HOST");
            s = s.replace(SENTINEL_SERIAL, "REDACTED");
        }
        s
    }
}

#[derive(Debug, Clone)]
struct ParsedBundleArgs {
    target: String,
    target_set: bool,
    out_path: Option<PathBuf>,
    redact: bool,
    redact_net: bool,
    no_collect: bool,
    last_n: Option<usize>,
    full_ring: bool,
    live: bool,
    state_dir: Option<PathBuf>,
    config_path: Option<PathBuf>,
}

fn parse_last_n(raw: &str) -> Result<usize, String> {
    let n = raw.trim().parse::<usize>().map_err(|_| {
        format!("invalid --last value '{raw}' (expected integer {MIN_LAST_N}..={MAX_LAST_N})")
    })?;
    if !(MIN_LAST_N..=MAX_LAST_N).contains(&n) {
        return Err(format!(
            "--last must be between {MIN_LAST_N} and {MAX_LAST_N} (got {n})"
        ));
    }
    Ok(n)
}

fn parse_bundle_args(args: &[String]) -> Result<Option<ParsedBundleArgs>, String> {
    let mut target = "latest".to_string();
    let mut target_set = false;
    let mut out_path: Option<PathBuf> = None;
    let mut redact_flag = false;
    let mut raw_id_flag = false;
    let mut redact_net = false;
    let mut no_collect = false;
    let mut last_n: Option<usize> = None;
    let mut full_ring = false;
    let mut live = false;
    let mut state_dir: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            println!(
                "Usage: hwbox bundle [latest|<incident_id> | --incident <ID> | --last <1..10> | --live]\n\
                 \x20                   [--full-ring] [-o <out.tar.gz>] [--redact | --raw-id] [--redact-net]\n\
                 \x20                   [--no-collect] [--state-dir DIR] [--config PATH]"
            );
            return Ok(None);
        }
        if arg == "--redact" {
            redact_flag = true;
        } else if arg == "--raw-id" {
            raw_id_flag = true;
        } else if arg == "--redact-net" {
            redact_net = true;
        } else if arg == "--no-collect" {
            no_collect = true;
        } else if arg == "--full-ring" {
            full_ring = true;
        } else if arg == "--live" {
            live = true;
        } else if let Some(val) = arg.strip_prefix("--incident=") {
            if val.trim().is_empty() {
                return Err("--incident requires a non-empty <ID>".to_string());
            }
            if target_set {
                return Err("incident target specified more than once".to_string());
            }
            target = val.to_string();
            target_set = true;
        } else if arg == "--incident" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--incident requires <ID>".to_string())?;
            if val.trim().is_empty() || val.starts_with('-') {
                return Err("--incident requires <ID>".to_string());
            }
            if target_set {
                return Err("incident target specified more than once".to_string());
            }
            target = val.clone();
            target_set = true;
        } else if let Some(val) = arg.strip_prefix("--last=") {
            last_n = Some(parse_last_n(val)?);
        } else if arg == "--last" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| format!("--last requires <{MIN_LAST_N}..{MAX_LAST_N}>"))?;
            last_n = Some(parse_last_n(val)?);
        } else if let Some(val) = arg.strip_prefix("--output=") {
            out_path = Some(PathBuf::from(val));
        } else if arg == "-o" || arg == "--output" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| format!("{arg} requires <out.tar.gz>"))?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--state-dir=") {
            state_dir = Some(PathBuf::from(val));
        } else if arg == "--state-dir" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--state-dir requires <DIR>".to_string())?;
            state_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--config=") {
            config_path = Some(PathBuf::from(val));
        } else if arg == "--config" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--config requires <PATH>".to_string())?;
            config_path = Some(PathBuf::from(val));
        } else if arg.starts_with('-') {
            return Err(format!("unknown option '{arg}' for bundle"));
        } else if !target_set {
            target = arg.to_string();
            target_set = true;
        } else {
            return Err(format!("unexpected positional argument '{arg}'"));
        }
        i += 1;
    }

    if redact_flag && raw_id_flag {
        return Err("--redact and --raw-id are mutually exclusive".to_string());
    }
    if live && last_n.is_some() {
        return Err("--live cannot be combined with --last".to_string());
    }
    if live && target_set {
        return Err(
            "--live cannot be combined with --incident or positional incident target".to_string(),
        );
    }
    if last_n.is_some() && target_set {
        return Err(
            "--last cannot be combined with --incident or positional incident target".to_string(),
        );
    }

    Ok(Some(ParsedBundleArgs {
        target,
        target_set,
        out_path,
        redact: !raw_id_flag,
        redact_net,
        no_collect,
        last_n,
        full_ring,
        live,
        state_dir,
        config_path,
    }))
}

pub fn run(args: &[String]) -> i32 {
    let parsed = match parse_bundle_args(args) {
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
    if let Some(dir) = parsed.state_dir {
        cfg.state_dir = dir;
    }

    let opts = BundleOptions {
        incident_id: parsed.target,
        out_path: parsed.out_path,
        redact: parsed.redact,
        redact_net: parsed.redact_net,
        auto_collect: !parsed.no_collect && !parsed.target_set && !parsed.live,
        last_n: parsed.last_n,
        full_ring: parsed.full_ring,
        live: parsed.live,
    };

    let sysfs = RealSysfs::from_env();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);

    match create_bundle_with_options(&cfg, &sysfs, clock, &opts) {
        Ok(res) => {
            print_bundle_summary(&res);
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

/// Print concise archive metadata and a copy-paste inspection command.
pub fn print_bundle_summary(res: &BundleResult) {
    let display_path = res.out_path.display();
    let ring_tag = if res.full_ring_included {
        ", full_ring=true"
    } else {
        ""
    };
    match res.mode.as_str() {
        "multi_incident" => {
            println!(
                "bundle created: {display_path} (mode=multi_incident, incidents={}, redact={}{ring_tag})",
                res.incident_count, res.redact
            );
        }
        "live" => {
            println!(
                "bundle created: {display_path} (mode=live, root={}, redact={}{ring_tag})",
                res.archive_root, res.redact
            );
        }
        _ => {
            println!(
                "bundle created: {display_path} (incident={}, redact={}{ring_tag})",
                res.incident_id, res.redact
            );
        }
    }
    println!("  size:    {} bytes", res.size_bytes);
    println!("  sha256:  {}", res.sha256_hex);
    println!(
        "  inspect: tar -tzf '{display_path}' && tar -xOzf '{display_path}' '{}/{}'",
        res.archive_root, res.summary_entry
    );
}

/// Backward-compatible deterministic `.tar.gz` bundle builder for an already-collected incident.
#[allow(dead_code)]
pub fn create_bundle(
    store: &IncidentStore,
    id_or_latest: &str,
    out_path: &Path,
    redact: bool,
) -> Result<String, String> {
    let cfg = HwboxConfig {
        state_dir: store.state_dir().to_path_buf(),
        providers_dirs: Vec::new(),
        enable_turbostat: false,
        enable_sensors: false,
        ..HwboxConfig::default()
    };
    let sysfs = RealSysfs::from_env();
    let opts = BundleOptions {
        incident_id: id_or_latest.to_string(),
        out_path: Some(out_path.to_path_buf()),
        redact,
        auto_collect: false,
        ..BundleOptions::default()
    };
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let res = create_bundle_with_options(&cfg, &sysfs, clock, &opts)?;
    Ok(res.incident_id)
}

pub(crate) struct FullRingArtifacts {
    pub(crate) raw_bytes: Vec<u8>,
    pub(crate) boots_txt: String,
}

pub(crate) fn load_full_ring_if_requested(
    state_dir: &Path,
    requested: bool,
) -> Result<Option<FullRingArtifacts>, String> {
    if !requested {
        return Ok(None);
    }
    let ring_path = state_dir.join("blackbox.ring");
    let meta = match fs::symlink_metadata(&ring_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "failed to inspect blackbox ring {}: {e}",
                ring_path.display()
            ))
        }
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to bundle symlink blackbox ring: {}",
            ring_path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "blackbox ring is not a regular file: {}",
            ring_path.display()
        ));
    }
    if meta.len() > MAX_FULL_RING_BUNDLE_BYTES as u64 {
        return Err(format!(
            "blackbox ring {} exceeds 16 MiB bundle limit ({} bytes)",
            ring_path.display(),
            meta.len()
        ));
    }
    let raw_bytes =
        read_regular_file_bounded(&ring_path, MAX_FULL_RING_BUNDLE_BYTES).ok_or_else(|| {
            format!(
                "failed to safely read blackbox ring {} (bounded <= 16 MiB)",
                ring_path.display()
            )
        })?;
    let boots_report = list_ring_boots_from_bytes(&ring_path, &raw_bytes);
    let boots_txt = render_ring_boots_list(&boots_report);
    Ok(Some(FullRingArtifacts {
        raw_bytes,
        boots_txt,
    }))
}

#[allow(dead_code)]
pub(crate) fn append_full_ring_entries(
    archive_root: &str,
    full_ring: Option<FullRingArtifacts>,
    redact: bool,
    redact_ctx: &RedactionContext,
    entries: &mut Vec<(String, Vec<u8>)>,
) -> bool {
    append_full_ring_entries_with_net(archive_root, full_ring, redact, false, redact_ctx, entries)
}

pub(crate) fn append_full_ring_entries_with_net(
    archive_root: &str,
    full_ring: Option<FullRingArtifacts>,
    redact: bool,
    redact_net: bool,
    redact_ctx: &RedactionContext,
    entries: &mut Vec<(String, Vec<u8>)>,
) -> bool {
    let Some(fr) = full_ring else {
        return false;
    };
    let mut boots_text = if redact {
        redact_text_lines(&fr.boots_txt, redact_ctx)
    } else {
        fr.boots_txt
    };
    if redact_net {
        boots_text = redact_network_text(&boots_text);
    }
    let ring_entry = format!("{archive_root}/raw/blackbox_full.ring");
    let boots_entry = format!("{archive_root}/raw/blackbox_boots.txt");
    entries.retain(|(p, _)| p != &ring_entry && p != &boots_entry);
    entries.push((ring_entry, fr.raw_bytes));
    entries.push((boots_entry, boots_text.into_bytes()));
    true
}

pub(crate) struct LoadedIncidentBundleInput {
    pub(crate) incident_id: String,
    pub(crate) inc_dir: PathBuf,
    pub(crate) report_typed: IncidentReport,
    pub(crate) report_val: Value,
    pub(crate) report_text: String,
    pub(crate) raw_paths: Vec<(String, PathBuf)>,
}

pub(crate) fn load_incident_bundle_input(
    inc_dir: &Path,
) -> Result<LoadedIncidentBundleInput, String> {
    let inc_meta = fs::symlink_metadata(inc_dir)
        .map_err(|e| format!("failed to stat incident dir {}: {e}", inc_dir.display()))?;
    if inc_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to follow symlink incident dir: {}",
            inc_dir.display()
        ));
    }
    if !inc_meta.file_type().is_dir() {
        return Err(format!(
            "incident path is not a directory: {}",
            inc_dir.display()
        ));
    }

    let incident_id = inc_dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "invalid incident directory name".to_string())?
        .to_string();

    let report_path = inc_dir.join("report.json");
    let rep_meta = fs::symlink_metadata(&report_path)
        .map_err(|e| format!("failed to stat {}: {e}", report_path.display()))?;
    if rep_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to follow symlink report: {}",
            report_path.display()
        ));
    }
    if !rep_meta.file_type().is_file() {
        return Err(format!(
            "report {} is not a regular file",
            report_path.display()
        ));
    }
    if rep_meta.len() > MAX_BUNDLE_REPORT_BYTES as u64 {
        return Err(format!(
            "report {} exceeds 4 MiB bundle limit ({} bytes)",
            report_path.display(),
            rep_meta.len()
        ));
    }
    let report_bytes = read_regular_file_bounded(&report_path, MAX_BUNDLE_REPORT_BYTES)
        .ok_or_else(|| {
            format!(
                "failed to safely read {} (bounded <= 4 MiB, O_NOFOLLOW)",
                report_path.display()
            )
        })?;
    let report_text = String::from_utf8(report_bytes)
        .map_err(|e| format!("report {} is not valid UTF-8: {e}", report_path.display()))?;
    let report_typed: IncidentReport = serde_json::from_str(&report_text)
        .map_err(|e| format!("failed to parse {}: {e}", report_path.display()))?;
    let report_val: Value = serde_json::from_str(&report_text)
        .map_err(|e| format!("failed to parse {}: {e}", report_path.display()))?;

    let raw_dir = inc_dir.join("raw");
    let mut raw_paths = Vec::new();
    match fs::symlink_metadata(&raw_dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("failed to stat raw dir {}: {e}", raw_dir.display()));
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "refusing to follow symlink raw dir: {}",
                raw_dir.display()
            ));
        }
        Ok(meta) if meta.file_type().is_dir() => {
            collect_files_sorted(&raw_dir, &raw_dir, &mut raw_paths)?;
        }
        Ok(_) => {
            return Err(format!(
                "incident raw path is not a directory: {}",
                raw_dir.display()
            ));
        }
    }

    Ok(LoadedIncidentBundleInput {
        incident_id,
        inc_dir: inc_dir.to_path_buf(),
        report_typed,
        report_val,
        report_text,
        raw_paths,
    })
}

pub(crate) fn harvest_incident_binary_serials(
    raw_paths: &[(String, PathBuf)],
    out: &mut Vec<String>,
) {
    for (rel_slash, full_path) in raw_paths {
        if is_binary_serial_artifact(rel_slash) {
            if let Some(bytes) = read_regular_file_bounded(full_path, MAX_BUNDLE_RAW_FILE_BYTES) {
                harvest_serials_from_raw_binary(rel_slash, &bytes, out);
            }
        }
    }
}

pub(crate) struct AppendIncidentOutcome {
    pub(crate) omitted_redaction_paths: Vec<String>,
    pub(crate) skipped_nested_archives: Vec<String>,
}

pub(crate) fn is_nested_tarball_artifact(rel_slash: &str) -> bool {
    let lower = rel_slash.to_ascii_lowercase();
    lower.ends_with(".tar.gz") || lower.ends_with(".tgz") || lower.ends_with(".zip")
}

const DEFAULT_BUNDLE_REDACTION_NOTICE_HEADER: &str = "hwbox bundle --redact omitted raw artifacts that embed plaintext hardware serial numbers or could not be safely decompressed/redacted:\n";
const DEFAULT_BUNDLE_REDACT_NET_NOTICE_HEADER: &str =
    "hwbox bundle --redact-net omitted raw artifacts that could not be safely decompressed/redacted:\n";

fn format_redaction_notice(
    notice_header: Option<&str>,
    omitted_paths: &[String],
    redact: bool,
    redact_net: bool,
    redact_ctx: &RedactionContext,
) -> String {
    let default_hdr = if redact {
        DEFAULT_BUNDLE_REDACTION_NOTICE_HEADER
    } else {
        DEFAULT_BUNDLE_REDACT_NET_NOTICE_HEADER
    };
    let hdr = notice_header.unwrap_or(default_hdr);
    let mut notice = String::from(hdr);
    if !notice.ends_with('\n') {
        notice.push('\n');
    }
    for p in omitted_paths {
        let mut clean = if redact {
            redact_ctx.scrub_text(p)
        } else {
            p.clone()
        };
        if redact_net {
            clean = redact_network_text(&clean);
        }
        notice.push_str("- ");
        notice.push_str(&clean);
        notice.push('\n');
    }
    notice
}

#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) fn append_incident_entries(
    prefix: &str,
    inc: LoadedIncidentBundleInput,
    doc_report: &DoctorReport,
    state_dir: &Path,
    redact: bool,
    redact_ctx: &RedactionContext,
    entries: &mut Vec<(String, Vec<u8>)>,
) -> Result<AppendIncidentOutcome, String> {
    append_incident_entries_with_notice_header(
        prefix, inc, doc_report, state_dir, redact, redact_ctx, None, entries,
    )
}

#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) fn append_incident_entries_with_notice_header(
    prefix: &str,
    inc: LoadedIncidentBundleInput,
    doc_report: &DoctorReport,
    state_dir: &Path,
    redact: bool,
    redact_ctx: &RedactionContext,
    notice_header: Option<&str>,
    entries: &mut Vec<(String, Vec<u8>)>,
) -> Result<AppendIncidentOutcome, String> {
    append_incident_entries_with_options(
        prefix,
        inc,
        doc_report,
        state_dir,
        redact,
        false,
        redact_ctx,
        notice_header,
        entries,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn append_incident_entries_with_options(
    prefix: &str,
    mut inc: LoadedIncidentBundleInput,
    doc_report: &DoctorReport,
    state_dir: &Path,
    redact: bool,
    redact_net: bool,
    redact_ctx: &RedactionContext,
    notice_header: Option<&str>,
    entries: &mut Vec<(String, Vec<u8>)>,
) -> Result<AppendIncidentOutcome, String> {
    let report_bytes = if redact || redact_net {
        if redact {
            redact_report_json_with_ctx(&mut inc.report_val, redact_ctx);
        }
        if redact_net {
            redact_network_json(&mut inc.report_val);
        }
        let mut bytes = serde_json::to_vec_pretty(&inc.report_val)
            .map_err(|e| format!("failed to serialize redacted report: {e}"))?;
        bytes.push(b'\n');
        bytes
    } else {
        inc.report_text.into_bytes()
    };
    entries.push((format!("{prefix}/report.json"), report_bytes));

    let summary_raw = render_triage_report(&TriageContext {
        report: &inc.report_typed,
        inc_dir: Some(&inc.inc_dir),
        state_dir,
        doctor_report: doc_report,
        show_frames: Some(15),
    });
    let mut summary_text = if redact {
        redact_text_lines(&summary_raw, redact_ctx)
    } else {
        summary_raw
    };
    if redact_net {
        summary_text = redact_network_text(&summary_text);
    }
    entries.push((format!("{prefix}/SUMMARY.txt"), summary_text.into_bytes()));

    let mut omitted_redaction_paths: Vec<String> = Vec::new();
    let mut skipped_nested_archives: Vec<String> = Vec::new();
    for (rel_slash, full_path) in inc.raw_paths {
        if is_nested_tarball_artifact(&rel_slash) {
            skipped_nested_archives.push(format!("raw/{rel_slash}"));
            continue;
        }
        if redact && is_binary_serial_artifact(&rel_slash) {
            omitted_redaction_paths.push(format!("raw/{rel_slash}"));
            continue;
        }
        let meta = fs::symlink_metadata(&full_path)
            .map_err(|e| format!("failed to stat raw file {}: {e}", full_path.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        if meta.len() > MAX_BUNDLE_RAW_FILE_BYTES as u64 {
            return Err(format!(
                "raw file {} exceeds 16 MiB bundle limit ({} bytes)",
                full_path.display(),
                meta.len()
            ));
        }
        let mut data = read_regular_file_bounded(&full_path, MAX_BUNDLE_RAW_FILE_BYTES)
            .ok_or_else(|| {
                format!(
                    "failed to safely read raw file {} (bounded <= 16 MiB, O_NOFOLLOW)",
                    full_path.display()
                )
            })?;
        if redact || redact_net {
            match redact_raw_artifact_with_net(&rel_slash, &data, redact, redact_net, redact_ctx) {
                Some(redacted) => data = redacted,
                None => {
                    omitted_redaction_paths.push(format!("raw/{rel_slash}"));
                    continue;
                }
            }
        }
        entries.push((format!("{prefix}/raw/{rel_slash}"), data));
    }

    if (redact || redact_net) && !omitted_redaction_paths.is_empty() {
        omitted_redaction_paths.sort();
        let notice = format_redaction_notice(
            notice_header,
            &omitted_redaction_paths,
            redact,
            redact_net,
            redact_ctx,
        );
        entries.push((
            format!("{prefix}/REDACTION_NOTICE.txt"),
            notice.into_bytes(),
        ));
    }
    skipped_nested_archives.sort();

    Ok(AppendIncidentOutcome {
        omitted_redaction_paths,
        skipped_nested_archives,
    })
}

#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) fn append_common_support_entries(
    archive_root: &str,
    cfg: &HwboxConfig,
    store: &IncidentStore,
    doc_report: &DoctorReport,
    status_ts_s: i64,
    redact: bool,
    redact_ctx: &RedactionContext,
    entries: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), String> {
    append_common_support_entries_with_net(
        archive_root,
        cfg,
        store,
        doc_report,
        status_ts_s,
        redact,
        false,
        redact_ctx,
        entries,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn append_common_support_entries_with_net(
    archive_root: &str,
    cfg: &HwboxConfig,
    store: &IncidentStore,
    doc_report: &DoctorReport,
    status_ts_s: i64,
    redact: bool,
    redact_net: bool,
    redact_ctx: &RedactionContext,
    entries: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), String> {
    // doctor.json (strictly zero-subprocess AND zero-secret-read: never opens psk_file)
    let mut doc_val = serde_json::to_value(doc_report)
        .map_err(|e| format!("failed to serialize doctor report: {e}"))?;
    if redact {
        redact_json_recursive(&mut doc_val, redact_ctx);
    }
    if redact_net {
        redact_network_json(&mut doc_val);
    }
    let mut doc_bytes = serde_json::to_vec_pretty(&doc_val)
        .map_err(|e| format!("failed to format doctor.json: {e}"))?;
    doc_bytes.push(b'\n');
    entries.push((format!("{archive_root}/doctor.json"), doc_bytes));

    // api_status.json (deterministic clock anchored to caller-supplied timestamp)
    let status_clock = MockClock::from_secs(status_ts_s, 0);
    let (api_env, _rc) = handle_status_with_clock(store, &status_clock, None);
    let mut api_val = serde_json::to_value(&api_env)
        .map_err(|e| format!("failed to serialize api_status.json: {e}"))?;
    if redact {
        redact_json_recursive(&mut api_val, redact_ctx);
    }
    if redact_net {
        redact_network_json(&mut api_val);
    }
    let mut api_bytes = serde_json::to_vec_pretty(&api_val)
        .map_err(|e| format!("failed to format api_status.json: {e}"))?;
    api_bytes.push(b'\n');
    entries.push((format!("{archive_root}/api_status.json"), api_bytes));

    // config_redacted.toml (ABSOLUTE ZERO-PSK RULE: NEVER reads or embeds psk_file contents!)
    let config_toml = render_sanitized_config_toml(cfg, redact, redact_net, redact_ctx);
    entries.push((
        format!("{archive_root}/config_redacted.toml"),
        config_toml.into_bytes(),
    ));

    // providers_redacted/*.toml (NEVER reads psk_file; scrubs secrets always & host/serial/net under flags)
    for (fname, content) in collect_sanitized_provider_tomls(cfg, redact, redact_net, redact_ctx) {
        entries.push((
            format!("{archive_root}/providers_redacted/{fname}"),
            content.into_bytes(),
        ));
    }

    Ok(())
}

pub(crate) fn build_deterministic_tar_gz(
    mut entries: Vec<(String, Vec<u8>)>,
) -> Result<Vec<u8>, String> {
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let gz_encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(3)
        .write(Vec::new(), Compression::default());
    let mut tar_builder = tar::Builder::new(gz_encoder);
    tar_builder.follow_symlinks(false);

    for (archive_path, payload) in entries {
        if archive_path.is_empty()
            || archive_path.starts_with('/')
            || archive_path.contains('\\')
            || archive_path.bytes().any(|b| b <= 0x1F || b == 0x7F)
            || archive_path
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(format!(
                "refusing unsafe tar archive member path: {archive_path:?}"
            ));
        }

        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(payload.len() as u64);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_cksum();

        tar_builder
            .append_data(&mut header, &archive_path, payload.as_slice())
            .map_err(|e| format!("failed to archive {archive_path}: {e}"))?;
    }

    let gz_encoder = tar_builder
        .into_inner()
        .map_err(|e| format!("failed to finalize tar stream: {e}"))?;
    gz_encoder
        .finish()
        .map_err(|e| format!("failed to finalize gzip stream: {e}"))
}

pub(crate) fn collect_doctor_warnings(doc_report: &DoctorReport) -> Vec<&DoctorCheck> {
    doc_report
        .checks
        .iter()
        .filter(|c| {
            matches!(
                c.status.to_ascii_lowercase().as_str(),
                "warn" | "fail" | "err" | "error"
            )
        })
        .collect()
}

pub(crate) fn incident_sdc_label(report: &IncidentReport) -> &'static str {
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

pub(crate) fn sanitize_single_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn sanitize_boot8(boot_id: &str) -> String {
    let clean: String = boot_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if clean.is_empty() {
        "noboot".to_string()
    } else {
        clean
    }
}

pub(crate) fn parse_proc_uptime_secs(raw: &str) -> Option<u64> {
    let first = raw.split_ascii_whitespace().next()?;
    let secs = first.parse::<f64>().ok()?;
    if secs.is_finite() && secs >= 0.0 {
        Some(secs.floor() as u64)
    } else {
        None
    }
}

/// Build a self-contained deterministic `.tar.gz` support archive in single-incident,
/// multi-incident (`--last <N>`), or strictly read-only `--live` mode — with ZERO PSK leakage
/// under ALL flags.
pub fn create_bundle_with_options(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: Arc<dyn Clock>,
    opts: &BundleOptions,
) -> Result<BundleResult, String> {
    if opts.live && opts.last_n.is_some() {
        return Err("--live cannot be combined with --last".to_string());
    }
    if let Some(n) = opts.last_n {
        if !(MIN_LAST_N..=MAX_LAST_N).contains(&n) {
            return Err(format!(
                "--last must be between {MIN_LAST_N} and {MAX_LAST_N} (got {n})"
            ));
        }
    }

    if opts.live {
        return create_live_bundle(cfg, sysfs, clock, opts);
    }
    if let Some(last_n) = opts.last_n {
        return create_multi_incident_bundle(cfg, sysfs, clock, opts, last_n);
    }
    create_single_incident_bundle(cfg, sysfs, clock, opts)
}

pub(crate) fn extra_hostnames_for_redaction(cfg: &HwboxConfig, sysfs: &RealSysfs) -> Vec<String> {
    let mut hosts = Vec::new();
    let live_host = read_host_summary(sysfs);
    if !live_host.hostname.trim().is_empty() {
        hosts.push(live_host.hostname);
    }
    if let Some(ref ov) = cfg.remote_udp.hostname_override {
        if !ov.trim().is_empty() {
            hosts.push(ov.clone());
        }
    }
    hosts
}

fn create_single_incident_bundle(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: Arc<dyn Clock>,
    opts: &BundleOptions,
) -> Result<BundleResult, String> {
    let store = IncidentStore::new(cfg.state_dir.clone(), cfg.retention_max_incidents);

    // Minimalist default: auto-collect once if current boot has not been collected yet.
    if opts.auto_collect && opts.incident_id == "latest" {
        let curr_boot = read_boot_id(sysfs, clock.as_ref());
        let already = store.read_last_boot_id().as_deref() == Some(curr_boot.as_str())
            && store.try_load_incident("latest")?.is_some();
        if !already {
            match run_collect_with(cfg, sysfs, clock.clone(), false)? {
                CollectOutcome::Saved { .. } | CollectOutcome::SkippedAlreadyCollected { .. } => {}
            }
        }
    }

    let full_ring = load_full_ring_if_requested(&cfg.state_dir, opts.full_ring)?;

    let inc_dir = store.incident_dir(&opts.incident_id)?;
    let inc = load_incident_bundle_input(&inc_dir)?;
    let incident_id = inc.incident_id.clone();
    let original_hostname = inc.report_typed.host.hostname.clone();
    let created_at_s = inc.report_typed.created_at_s;

    // Before redacting, harvest any hardware serials from raw DMI / NVMe Identify binaries
    // so text summaries, configs, and logs cannot leak them even if absent from event details.
    let mut extra_serials = Vec::new();
    if opts.redact {
        harvest_incident_binary_serials(&inc.raw_paths, &mut extra_serials);
    }

    let mut all_hostnames = vec![original_hostname.clone()];
    all_hostnames.extend(extra_hostnames_for_redaction(cfg, sysfs));
    let redact_ctx =
        RedactionContext::from_multiple(&[&inc.report_val], &all_hostnames, &extra_serials);

    let doc_report = run_doctor_no_secret_read(cfg, sysfs);
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();

    let _ = append_incident_entries_with_options(
        &incident_id,
        inc,
        &doc_report,
        store.state_dir(),
        opts.redact,
        opts.redact_net,
        &redact_ctx,
        None,
        &mut entries,
    )?;
    append_common_support_entries_with_net(
        &incident_id,
        cfg,
        &store,
        &doc_report,
        created_at_s,
        opts.redact,
        opts.redact_net,
        &redact_ctx,
        &mut entries,
    )?;
    let full_ring_included = append_full_ring_entries_with_net(
        &incident_id,
        full_ring,
        opts.redact,
        opts.redact_net,
        &redact_ctx,
        &mut entries,
    );

    let archive_bytes = build_deterministic_tar_gz(entries)?;
    let digest = sha256_hex(&archive_bytes);
    let size_bytes = archive_bytes.len() as u64;
    let default_name = default_bundle_filename(&original_hostname, &incident_id, opts.redact);
    let final_path = write_bundle_archive_named(
        &archive_bytes,
        opts.out_path.as_deref(),
        &default_name,
        opts.redact,
    )?;

    Ok(BundleResult {
        incident_id: incident_id.clone(),
        out_path: final_path,
        size_bytes,
        sha256_hex: digest,
        redact: opts.redact,
        archive_root: incident_id,
        summary_entry: "SUMMARY.txt".to_string(),
        mode: "single".to_string(),
        full_ring_included,
        incident_count: 1,
    })
}

fn create_multi_incident_bundle(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: Arc<dyn Clock>,
    opts: &BundleOptions,
    last_n: usize,
) -> Result<BundleResult, String> {
    let store = IncidentStore::new(cfg.state_dir.clone(), cfg.retention_max_incidents);

    if opts.auto_collect {
        let curr_boot = read_boot_id(sysfs, clock.as_ref());
        let already = store.read_last_boot_id().as_deref() == Some(curr_boot.as_str())
            && store.try_load_incident("latest")?.is_some();
        if !already {
            match run_collect_with(cfg, sysfs, clock.clone(), false)? {
                CollectOutcome::Saved { .. } | CollectOutcome::SkippedAlreadyCollected { .. } => {}
            }
        }
    }

    let full_ring = load_full_ring_if_requested(&cfg.state_dir, opts.full_ring)?;

    let all_ids = store.list_incidents()?;
    let mut loaded: Vec<LoadedIncidentBundleInput> = Vec::new();
    for id in all_ids {
        if loaded.len() >= last_n {
            break;
        }
        let Ok(inc_dir) = store.incident_dir(&id) else {
            continue;
        };
        if let Ok(item) = load_incident_bundle_input(&inc_dir) {
            loaded.push(item);
        }
    }
    if loaded.is_empty() {
        return Err(format!(
            "no valid incidents found in {}",
            store.incidents_dir().display()
        ));
    }

    let count = loaded.len();
    let newest_ts_s = loaded[0].report_typed.created_at_s;
    let newest_host = loaded[0].report_typed.host.clone();
    let newest_history_pattern = loaded[0].report_typed.history_pattern.clone();
    let ts_compact = format_utc_timestamp(newest_ts_s);
    let generated_at_utc = format_utc_iso8601(newest_ts_s);
    let archive_root = format!("hwbox-bundle-last{count}-{ts_compact}");

    // Build unified RedactionContext across ALL selected incidents (all hostnames + live host +
    // hostname_override + JSON & binary serials).
    let mut all_hostnames: Vec<String> = loaded
        .iter()
        .map(|i| i.report_typed.host.hostname.clone())
        .collect();
    all_hostnames.extend(extra_hostnames_for_redaction(cfg, sysfs));

    let mut extra_serials = Vec::new();
    if opts.redact {
        for item in &loaded {
            harvest_incident_binary_serials(&item.raw_paths, &mut extra_serials);
        }
    }
    let json_refs: Vec<&Value> = loaded.iter().map(|i| &i.report_val).collect();
    let redact_ctx = RedactionContext::from_multiple(&json_refs, &all_hostnames, &extra_serials);

    let doc_report = run_doctor_no_secret_read(cfg, sysfs);
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();

    // Build index entries + INDEX.txt before consuming `loaded`
    let mut index_entries: Vec<BundleIndexEntry> = Vec::with_capacity(count);
    let mut sdc_incident_count = 0usize;
    let mut table_rows: Vec<String> = Vec::with_capacity(count);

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

    let full_ring_included = append_full_ring_entries_with_net(
        &archive_root,
        full_ring,
        opts.redact,
        opts.redact_net,
        &redact_ctx,
        &mut entries,
    );

    // 1. index.json (`BundleIndexV1`)
    let bundle_index = BundleIndexV1 {
        schema_version: BUNDLE_INDEX_SCHEMA_VERSION,
        hwbox_version: PRODUCT_VERSION.to_string(),
        generated_at_utc: generated_at_utc.clone(),
        mode: "multi_incident".to_string(),
        host_hostname: if opts.redact {
            "REDACTED-HOST".to_string()
        } else {
            newest_host.hostname.clone()
        },
        redacted: opts.redact,
        full_ring_included,
        incident_count: count as u32,
        incidents: index_entries,
    };
    let mut index_val = serde_json::to_value(&bundle_index)
        .map_err(|e| format!("failed to serialize index.json: {e}"))?;
    if opts.redact {
        redact_json_recursive(&mut index_val, &redact_ctx);
        if let Some(obj) = index_val.as_object_mut() {
            obj.insert(
                "host_hostname".to_string(),
                Value::String("REDACTED-HOST".to_string()),
            );
        }
    }
    if opts.redact_net {
        redact_network_json(&mut index_val);
    }
    let mut index_json_bytes = serde_json::to_vec_pretty(&index_val)
        .map_err(|e| format!("failed to format index.json: {e}"))?;
    index_json_bytes.push(b'\n');
    entries.push((format!("{archive_root}/index.json"), index_json_bytes));

    // 2. INDEX.txt
    let mut index_txt = String::new();
    let display_host = if opts.redact {
        "REDACTED-HOST"
    } else {
        newest_host.hostname.as_str()
    };
    index_txt.push_str("=== HWBOX MULTI-INCIDENT SUPPORT BUNDLE INDEX ===\n");
    index_txt.push_str(&format!("Bundle Root:  {archive_root}\n"));
    index_txt.push_str(&format!("Generated:    {generated_at_utc}\n"));
    index_txt.push_str(&format!("Version:      {PRODUCT_VERSION}\n"));
    index_txt.push_str(&format!("Incidents:    {count} (requested <= {last_n})\n"));
    index_txt.push_str(&format!("Redacted:     {}\n", opts.redact));
    index_txt.push_str(&format!("Full Ring:    {full_ring_included}\n"));
    index_txt.push_str(&format!(
        "Host:         {display_host} (kernel={}, arch={}, lockdown={}, secure_boot={})\n",
        newest_host.kernel,
        newest_host.arch,
        newest_host.lockdown,
        match newest_host.secure_boot {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "unknown",
        }
    ));

    index_txt.push_str("\n=== CROSS-INCIDENT TIMELINE ===\n");
    index_txt.push_str(
        "Seq | Incident ID | Boot ID | Verdict | Attribution | OC Posture | SDC | Summary\n",
    );
    index_txt.push_str(
        "----+-------------+---------+---------+-------------+------------+-----+--------\n",
    );
    for row in table_rows {
        index_txt.push_str(&row);
    }

    index_txt.push_str("\n=== HISTORY PATTERN SUMMARY ===\n");
    index_txt.push_str(&format!(
        "Bundled Incidents: {count} (suspected_hw_sdc={sdc_incident_count})\n"
    ));
    if let Some(ref hp) = newest_history_pattern {
        if hp.examined_incidents > 0 {
            index_txt.push_str(&format!("History Pattern:   {}\n", hp.summary));
        } else {
            index_txt.push_str("History Pattern:   no prior historical incidents recorded\n");
        }
    } else {
        index_txt.push_str("History Pattern:   unavailable\n");
    }

    index_txt.push_str("\n=== DOCTOR WARNINGS ===\n");
    let warnings = collect_doctor_warnings(&doc_report);
    if warnings.is_empty() {
        index_txt.push_str("none\n");
    } else {
        for w in warnings {
            index_txt.push_str(&format!(
                "  [{}] {}: {}\n",
                w.status.to_ascii_uppercase(),
                w.name,
                w.detail
            ));
            if let Some(ref hint) = w.hint {
                index_txt.push_str(&format!("         hint: {hint}\n"));
            }
        }
    }
    let mut index_txt_final = if opts.redact {
        redact_text_lines(&index_txt, &redact_ctx)
    } else {
        index_txt
    };
    if opts.redact_net {
        index_txt_final = redact_network_text(&index_txt_final);
    }
    entries.push((
        format!("{archive_root}/INDEX.txt"),
        index_txt_final.into_bytes(),
    ));

    // 3. Common support files at root
    append_common_support_entries_with_net(
        &archive_root,
        cfg,
        &store,
        &doc_report,
        newest_ts_s,
        opts.redact,
        opts.redact_net,
        &redact_ctx,
        &mut entries,
    )?;

    // 4. Individual incidents under <root>/incidents/<id>/
    for item in loaded {
        let inc_prefix = format!("{archive_root}/incidents/{}", item.incident_id);
        let _ = append_incident_entries_with_options(
            &inc_prefix,
            item,
            &doc_report,
            store.state_dir(),
            opts.redact,
            opts.redact_net,
            &redact_ctx,
            None,
            &mut entries,
        )?;
    }

    let archive_bytes = build_deterministic_tar_gz(entries)?;
    let digest = sha256_hex(&archive_bytes);
    let size_bytes = archive_bytes.len() as u64;
    let safe_host = if opts.redact {
        "redacted-host".to_string()
    } else {
        sanitize_filename_component(&newest_host.hostname)
    };
    let default_name = format!("hwbox-bundle-{safe_host}-last{count}-{ts_compact}.tar.gz");
    let final_path = write_bundle_archive_named(
        &archive_bytes,
        opts.out_path.as_deref(),
        &default_name,
        opts.redact,
    )?;

    Ok(BundleResult {
        incident_id: archive_root.clone(),
        out_path: final_path,
        size_bytes,
        sha256_hex: digest,
        redact: opts.redact,
        archive_root,
        summary_entry: "INDEX.txt".to_string(),
        mode: "multi_incident".to_string(),
        full_ring_included,
        incident_count: count,
    })
}

/// Reusable strictly read-only live capture artifacts shared by `hwbox bundle --live`
/// and `hwbox grab`.
pub(crate) struct LiveCaptureBundleData {
    pub(crate) snapshot: LiveSnapshotV1,
    pub(crate) live_kmsg_tail: Option<String>,
    pub(crate) mcelog_tail: Option<String>,
    pub(crate) live_tail_ring_bytes: Vec<u8>,
    pub(crate) live_tail_ring_frames: usize,
    pub(crate) live_ring_warning: Option<String>,
    pub(crate) live_events: Vec<FaultEvent>,
    pub(crate) extra_serials: Vec<String>,
    pub(crate) doc_report: DoctorReport,
    pub(crate) active_provider: Option<String>,
    pub(crate) provider_state: Option<String>,
    pub(crate) idle_poll_applied: bool,
}

/// Capture a strictly read-only live-host snapshot without ever modifying `state_dir`,
/// spawning subprocesses, or reading `remote_udp.psk_file`.
pub(crate) fn capture_live_bundle_data(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: &dyn Clock,
    captured_at_s: i64,
    full_ring: Option<&FullRingArtifacts>,
) -> LiveCaptureBundleData {
    capture_live_bundle_data_filtered(cfg, sysfs, clock, captured_at_s, full_ring, None)
}

/// Capture a strictly read-only live-host snapshot honoring an optional [`CollectorFilter`] so
/// slow live hardware probes (e.g. NVMe admin ioctls) are skipped when excluded by `--collectors`.
pub(crate) fn capture_live_bundle_data_filtered(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: &dyn Clock,
    captured_at_s: i64,
    full_ring: Option<&FullRingArtifacts>,
    collector_filter: Option<&CollectorFilter>,
) -> LiveCaptureBundleData {
    let captured_at_utc = format_utc_iso8601(captured_at_s);
    let boot_id = read_boot_id(sysfs, clock);

    let host = read_host_summary(sysfs);
    let cmdline_flags = probe_kernel_cmdline(sysfs);
    let idle_poll_applied = cmdline_flags.idle_poll;
    let uptime_s = sysfs
        .read_to_string("proc/uptime")
        .ok()
        .and_then(|s| parse_proc_uptime_secs(&s));

    // Read-only SMBIOS DMI probe (DIMM speeds + serial harvesting for redaction)
    let smbios_table: SmbiosTable = sysfs
        .read_bytes("sys/firmware/dmi/tables/DMI")
        .ok()
        .and_then(|b| parse_smbios_dmi(&b).ok())
        .unwrap_or_default();

    let host_baseline = probe_host_power_freq_baseline(sysfs);
    let cur_boot_hash = boot_id_hash(&boot_id);
    let provider_meta = lookup_boot_oc_metadata(&cfg.state_dir, cur_boot_hash);

    // Bounded live kernel log tail (<= 256 KiB) & mcelog tail (<= 64 KiB)
    let live_kmsg_tail = read_live_kmsg_tail(sysfs, MAX_LIVE_KMSG_TAIL_BYTES)
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mcelog_tail = read_mcelog_tail(sysfs).filter(|s| !s.trim().is_empty());

    let software_faults = live_kmsg_tail
        .as_deref()
        .map(|txt| parse_software_faults("live_kmsg", txt))
        .unwrap_or_default();
    let userspace_crashes = live_kmsg_tail.as_deref().and_then(parse_userspace_crashes);

    let vendor_hint = host_baseline.cpu_vendor.as_deref();
    let mut raw_mca = Vec::new();
    if let Some(ref txt) = live_kmsg_tail {
        raw_mca.extend(parse_mca_from_text("live_kmsg", txt, vendor_hint));
    }
    if let Some(ref txt) = mcelog_tail {
        raw_mca.extend(parse_mca_from_text("mcelog", txt, vendor_hint));
    }
    let mca_faults = dedup_mca_faults(raw_mca);

    // Read-only blackbox ring inspection filtered to current boot (strictly bounded <= 16 MiB,
    // zero symlink follow, zero unbounded fallback).
    let mut live_ring_warning: Option<String> = None;
    let all_ring_frames: Vec<IngestFrameV1> = if let Some(fr) = full_ring {
        decode_valid_frames_from_bytes(&fr.raw_bytes)
    } else {
        let ring_path = cfg.state_dir.join("blackbox.ring");
        match fs::symlink_metadata(&ring_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                live_ring_warning = Some(format!(
                    "[WARN] blackbox_ring: refused to read symlink ring {}",
                    ring_path.display()
                ));
                Vec::new()
            }
            Ok(meta) if !meta.file_type().is_file() => {
                live_ring_warning = Some(format!(
                    "[WARN] blackbox_ring: skipped non-regular ring {}",
                    ring_path.display()
                ));
                Vec::new()
            }
            Ok(meta) if meta.len() > MAX_FULL_RING_BUNDLE_BYTES as u64 => {
                live_ring_warning = Some(format!(
                    "[WARN] blackbox_ring: skipped ring exceeding 16 MiB cap ({} bytes)",
                    meta.len()
                ));
                Vec::new()
            }
            Ok(_) => read_regular_file_bounded(&ring_path, MAX_FULL_RING_BUNDLE_BYTES)
                .map(|bytes| decode_valid_frames_from_bytes(&bytes))
                .unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    };
    let cur_boot_frames: Vec<IngestFrameV1> = all_ring_frames
        .iter()
        .filter(|f| f.boot_id_hash == cur_boot_hash)
        .cloned()
        .collect();

    // Resolve active provider & state skipping trailing marker frames (provider_kind == 0).
    let provider_frame = cur_boot_frames
        .iter()
        .rev()
        .find(|f| f.frame_type == FRAME_TYPE_TELEMETRY && f.provider_kind != 0)
        .or_else(|| {
            all_ring_frames
                .iter()
                .rev()
                .find(|f| f.frame_type == FRAME_TYPE_TELEMETRY && f.provider_kind != 0)
        })
        .or_else(|| cur_boot_frames.last())
        .or_else(|| all_ring_frames.last());
    let active_provider = provider_frame.map(|f| provider_kind_name(f.provider_kind).to_string());
    let provider_state = provider_frame.map(|f| provider_state_name(f.provider_state).to_string());

    let (live_tail_ring_bytes, live_tail_ring_frames) =
        slice_blackbox_tail_ring_bytes(&cur_boot_frames);
    let cur_refs: Vec<&IngestFrameV1> = cur_boot_frames.iter().collect();
    let blackbox_tail =
        compute_blackbox_tail_summary_with_idle_poll(&[], &cur_refs, 10, idle_poll_applied);

    // Evaluate OC posture (read-only)
    let (mem_rated_mts, mem_configured_mts) = summarize_dimm_speeds(&smbios_table.dimms);
    let base_freq_mhz = host_baseline.base_freq_mhz.or_else(|| {
        smbios_table
            .processors
            .iter()
            .filter_map(|p| p.current_speed_mhz)
            .max()
    });
    let peak_observed_pkg_w = blackbox_tail
        .as_ref()
        .and_then(|b| b.pkg_power_w)
        .map(|w| w as f32);
    let peak_observed_freq_mhz = blackbox_tail.as_ref().and_then(|b| b.core_freq_mhz);
    let oc_posture = Some(evaluate_oc_posture(&OcPostureInput {
        spec_tdp_w: host_baseline.spec_tdp_w,
        pl1_w: host_baseline.pl1_w,
        pl2_w: host_baseline.pl2_w,
        peak_observed_pkg_w,
        mem_rated_mts,
        mem_configured_mts,
        base_freq_mhz,
        peak_observed_freq_mhz,
        provider_meta,
    }));

    // Read-only hardware health inspection (HEST/AER/EDAC/NVMe), honoring `--collectors`.
    let mut live_events = Vec::new();
    let mut live_collectors = Vec::new();
    let mut nvme_raw_tmp = Vec::new();
    if collector_filter.is_none_or(|f| f.allows("edac_sysfs")) {
        collect_edac(
            sysfs,
            &smbios_table.dimms,
            &mut live_events,
            &mut live_collectors,
        );
    }
    if collector_filter.is_none_or(|f| f.allows("pcie_aer_sysfs")) {
        collect_pcie_aer(sysfs, &mut live_events, &mut live_collectors);
    }
    if collector_filter.is_none_or(|f| f.allows("storage_smart")) {
        collect_nvme_and_block(
            sysfs,
            &mut live_events,
            &mut nvme_raw_tmp,
            &mut live_collectors,
        );
    }

    let has_acpi_hest_flag = has_acpi_hest(sysfs);
    let pcie_aer_sysfs_devices = Some(count_sysfs_pcie_aer_devices(sysfs));
    let psu_redundancy_ok_reported = detect_psu_redundancy_reported(&cur_boot_frames, false);
    let hardware_health = Some(build_hardware_health(&HardwareHealthInput {
        events: &live_events,
        mca_faults: &mca_faults,
        collectors_status: &live_collectors,
        blackbox_frames: &cur_boot_frames,
        blackbox_tail: blackbox_tail.as_ref(),
        has_acpi_hest: has_acpi_hest_flag,
        psu_redundancy_ok_reported,
        pcie_aer_sysfs_devices,
    }));

    let doc_report = run_doctor_no_secret_read(cfg, sysfs);
    let doc_warnings = collect_doctor_warnings(&doc_report);
    let mut warnings: Vec<String> = doc_warnings
        .iter()
        .map(|w| {
            format!(
                "[{}] {}: {}",
                w.status.to_ascii_uppercase(),
                w.name,
                w.detail
            )
        })
        .collect();
    if let Some(ref rw) = live_ring_warning {
        warnings.push(rw.clone());
    }

    let mut summary_lines = Vec::new();
    summary_lines.push(format!(
        "host={} kernel={} uptime_s={}",
        host.hostname,
        host.kernel,
        uptime_s
            .map(|u| u.to_string())
            .unwrap_or_else(|| "unknown".to_string())
    ));
    if let Some(ref oc) = oc_posture {
        summary_lines.push(format!("oc_posture={}", oc.status.as_str()));
    }
    if let Some(ref hh) = hardware_health {
        summary_lines.push(format!("hardware_health={}", hh.summary_line));
    }
    summary_lines.push(format!(
        "live_faults: software={} mca={} userspace_crashes={} doctor_warnings={}",
        software_faults.len(),
        mca_faults.len(),
        userspace_crashes.as_ref().map_or(0, |u| u.total_crashes),
        warnings.len()
    ));

    let snapshot = LiveSnapshotV1 {
        schema_version: LIVE_SNAPSHOT_SCHEMA_VERSION,
        hwbox_version: PRODUCT_VERSION.to_string(),
        captured_at_utc,
        host,
        boot_id,
        uptime_s,
        kernel_cmdline_flags: cmdline_flags
            .has_diagnostic_flags()
            .then_some(cmdline_flags),
        oc_posture,
        hardware_health,
        software_faults,
        mca_faults,
        userspace_crashes,
        blackbox_tail,
        warnings,
        summary_lines,
        host_resources: None,
        collectors: std::collections::BTreeMap::new(),
        boot_history: Vec::new(),
        fault_timeline: Vec::new(),
    };

    // Harvest serials from SMBIOS DIMMs and NVMe identify fixtures for `--redact` callers.
    let mut extra_serials = Vec::new();
    for dimm in &smbios_table.dimms {
        let trimmed = dimm.serial.trim();
        if is_redactable_serial(trimmed) {
            extra_serials.push(trimmed.to_string());
        }
    }
    for (rel_slash, bytes) in &nvme_raw_tmp {
        if is_binary_serial_artifact(rel_slash) {
            harvest_serials_from_raw_binary(rel_slash, bytes, &mut extra_serials);
        }
    }

    LiveCaptureBundleData {
        snapshot,
        live_kmsg_tail,
        mcelog_tail,
        live_tail_ring_bytes,
        live_tail_ring_frames,
        live_ring_warning,
        live_events,
        extra_serials,
        doc_report,
        active_provider,
        provider_state,
        idle_poll_applied,
    }
}

fn create_live_bundle(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: Arc<dyn Clock>,
    opts: &BundleOptions,
) -> Result<BundleResult, String> {
    // STRICTLY READ-ONLY: NEVER touch incidents/, kdump_ownership.json, last_boot_id, or psk_file!
    let full_ring = load_full_ring_if_requested(&cfg.state_dir, opts.full_ring)?;

    let now_s = clock.now_realtime_s();
    let ts_compact = format_utc_timestamp(now_s);
    let live = capture_live_bundle_data(cfg, sysfs, clock.as_ref(), now_s, full_ring.as_ref());
    let boot8 = sanitize_boot8(&live.snapshot.boot_id);
    let archive_root = format!("hwbox-live-{ts_compact}-{boot8}");
    let original_hostname = live.snapshot.host.hostname.clone();

    let mut live_val = serde_json::to_value(&live.snapshot)
        .map_err(|e| format!("failed to serialize live_report.json: {e}"))?;

    let extra_serials: &[String] = if opts.redact {
        &live.extra_serials
    } else {
        &[]
    };
    let live_events_val = serde_json::to_value(&live.live_events).unwrap_or(Value::Null);
    let mut live_hostnames = vec![original_hostname.clone()];
    if let Some(ref ov) = cfg.remote_udp.hostname_override {
        if !ov.trim().is_empty() {
            live_hostnames.push(ov.clone());
        }
    }
    let redact_ctx = RedactionContext::from_multiple(
        &[&live_val, &live_events_val],
        &live_hostnames,
        extra_serials,
    );

    if opts.redact {
        redact_json_recursive(&mut live_val, &redact_ctx);
        if let Some(host_obj) = live_val.get_mut("host").and_then(Value::as_object_mut) {
            host_obj.insert(
                "hostname".to_string(),
                Value::String("REDACTED-HOST".to_string()),
            );
        }
    }
    if opts.redact_net {
        redact_network_json(&mut live_val);
    }
    let mut live_report_bytes = serde_json::to_vec_pretty(&live_val)
        .map_err(|e| format!("failed to format live_report.json: {e}"))?;
    live_report_bytes.push(b'\n');

    let doc_warnings = collect_doctor_warnings(&live.doc_report);
    let live_summary_raw = render_live_summary(
        &archive_root,
        &live.snapshot,
        live.live_kmsg_tail.as_deref().map(str::len),
        live.mcelog_tail.as_deref().map(str::len),
        live.live_tail_ring_frames,
        &doc_warnings,
        live.live_ring_warning.as_deref(),
        live.idle_poll_applied,
        opts.redact,
    );
    let mut live_summary = if opts.redact {
        redact_text_lines(&live_summary_raw, &redact_ctx)
    } else {
        live_summary_raw
    };
    if opts.redact_net {
        live_summary = redact_network_text(&live_summary);
    }

    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    entries.push((
        format!("{archive_root}/LIVE_SUMMARY.txt"),
        live_summary.into_bytes(),
    ));
    entries.push((
        format!("{archive_root}/live_report.json"),
        live_report_bytes,
    ));

    if let Some(ref kmsg_txt) = live.live_kmsg_tail {
        let mut text = if opts.redact {
            redact_text_lines(kmsg_txt, &redact_ctx)
        } else {
            kmsg_txt.clone()
        };
        if opts.redact_net {
            text = redact_network_text(&text);
        }
        entries.push((
            format!("{archive_root}/raw/live_kernel_tail.log"),
            text.into_bytes(),
        ));
    }
    if let Some(ref mce_txt) = live.mcelog_tail {
        let mut text = if opts.redact {
            redact_text_lines(mce_txt, &redact_ctx)
        } else {
            mce_txt.clone()
        };
        if opts.redact_net {
            text = redact_network_text(&text);
        }
        entries.push((
            format!("{archive_root}/raw/mcelog_tail.log"),
            text.into_bytes(),
        ));
    }
    if !live.live_tail_ring_bytes.is_empty() {
        entries.push((
            format!("{archive_root}/raw/blackbox_live_tail.ring"),
            live.live_tail_ring_bytes,
        ));
    }

    let store = IncidentStore::new(cfg.state_dir.clone(), cfg.retention_max_incidents);
    append_common_support_entries_with_net(
        &archive_root,
        cfg,
        &store,
        &live.doc_report,
        now_s,
        opts.redact,
        opts.redact_net,
        &redact_ctx,
        &mut entries,
    )?;
    let full_ring_included = append_full_ring_entries_with_net(
        &archive_root,
        full_ring,
        opts.redact,
        opts.redact_net,
        &redact_ctx,
        &mut entries,
    );

    let archive_bytes = build_deterministic_tar_gz(entries)?;
    let digest = sha256_hex(&archive_bytes);
    let size_bytes = archive_bytes.len() as u64;
    let safe_host = if opts.redact {
        "redacted-host".to_string()
    } else {
        sanitize_filename_component(&original_hostname)
    };
    let default_name = format!("hwbox-live-{safe_host}-{ts_compact}-{boot8}.tar.gz");
    let final_path = write_bundle_archive_named(
        &archive_bytes,
        opts.out_path.as_deref(),
        &default_name,
        opts.redact,
    )?;

    Ok(BundleResult {
        incident_id: archive_root.clone(),
        out_path: final_path,
        size_bytes,
        sha256_hex: digest,
        redact: opts.redact,
        archive_root,
        summary_entry: "LIVE_SUMMARY.txt".to_string(),
        mode: "live".to_string(),
        full_ring_included,
        incident_count: 0,
    })
}

pub(crate) fn format_blackbox_tail_block(
    bts: &BlackboxTailSummary,
    idle_poll_applied: bool,
) -> String {
    let mut buf = String::new();
    render_blackbox_tail_summary(&mut buf, bts);
    let mut out = String::new();
    for line in buf
        .lines()
        .skip_while(|l| l.trim().is_empty() || l.starts_with("==="))
    {
        if idle_poll_applied && line.starts_with("Load Waveform:") {
            out.push_str(line);
            out.push_str(" (host /proc/cmdline idle=poll applied)\n");
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_live_summary(
    archive_root: &str,
    snapshot: &LiveSnapshotV1,
    live_kmsg_bytes: Option<usize>,
    mcelog_bytes: Option<usize>,
    live_tail_ring_frames: usize,
    doc_warnings: &[&DoctorCheck],
    live_ring_warning: Option<&str>,
    idle_poll_applied: bool,
    redact: bool,
) -> String {
    let mut out = String::new();
    let display_host = if redact {
        "REDACTED-HOST"
    } else {
        snapshot.host.hostname.as_str()
    };

    // Block 1: Host & Uptime
    out.push_str("=== [1/6] HOST & UPTIME ===\n");
    out.push_str(&format!("Snapshot:        {archive_root}\n"));
    out.push_str(&format!("Captured:        {}\n", snapshot.captured_at_utc));
    out.push_str(&format!("Version:         {}\n", snapshot.hwbox_version));
    out.push_str(&format!(
        "Host:            {display_host} (kernel={}, arch={}, lockdown={}, secure_boot={})\n",
        snapshot.host.kernel,
        snapshot.host.arch,
        snapshot.host.lockdown,
        match snapshot.host.secure_boot {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "unknown",
        }
    ));
    out.push_str(&format!("Boot ID:         {}\n", snapshot.boot_id));
    match snapshot.uptime_s {
        Some(up) => out.push_str(&format!(
            "Uptime:          {} ({up}s)\n",
            format_duration_human(up as i64)
        )),
        None => out.push_str("Uptime:          unavailable\n"),
    }

    // Block 2: Live Kernel & Userspace SDC
    out.push_str("\n=== [2/6] LIVE KERNEL & USERSPACE SDC ===\n");
    match live_kmsg_bytes {
        Some(n) => out.push_str(&format!("Live Kmsg Tail:  captured ({n} bytes)\n")),
        None => out.push_str("Live Kmsg Tail:  unavailable\n"),
    }
    match mcelog_bytes {
        Some(n) => out.push_str(&format!("Mcelog Tail:     captured ({n} bytes)\n")),
        None => out.push_str("Mcelog Tail:     unavailable\n"),
    }
    if snapshot.software_faults.is_empty() {
        out.push_str("Software Faults: none\n");
    } else {
        out.push_str(&format!(
            "Software Faults: {} record(s)\n",
            snapshot.software_faults.len()
        ));
        for sw in snapshot.software_faults.iter().take(5) {
            out.push_str(&format_software_fault_line(sw));
        }
    }
    if snapshot.mca_faults.is_empty() {
        out.push_str("MCA Faults:      none\n");
    } else {
        out.push_str(&format!(
            "MCA Faults:      {} record(s)\n",
            snapshot.mca_faults.len()
        ));
        for mca in snapshot.mca_faults.iter().take(5) {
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
    if let Some(ref u) = snapshot.userspace_crashes {
        if u.total_crashes > 0 {
            out.push_str(&format_userspace_crashes_line(u));
        } else {
            out.push_str("Userspace Crashes: none\n");
        }
    } else {
        out.push_str("Userspace Crashes: none\n");
    }

    // Block 3: Hardware Health & OC Posture
    out.push_str("\n=== [3/6] HARDWARE HEALTH & OC POSTURE ===\n");
    if let Some(ref oc) = snapshot.oc_posture {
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
    if let Some(ref hh) = snapshot.hardware_health {
        out.push_str(&format!("Hardware Health: {}\n", hh.summary_line));
    } else {
        out.push_str("Hardware Health: unavailable\n");
    }

    // Block 4: Live Blackbox Tail
    out.push_str("\n=== [4/6] LIVE BLACKBOX TAIL ===\n");
    if let Some(ref bts) = snapshot.blackbox_tail {
        out.push_str(&format_blackbox_tail_block(bts, idle_poll_applied));
        if live_tail_ring_frames > 0 {
            out.push_str(&format!(
                "Live Tail Ring:  {live_tail_ring_frames} frame(s) captured in raw/blackbox_live_tail.ring\n"
            ));
        }
    } else {
        out.push_str("unavailable (no current-boot frames in blackbox.ring)\n");
    }

    // Block 5: Doctor Warnings
    out.push_str("\n=== [5/6] DOCTOR WARNINGS ===\n");
    if doc_warnings.is_empty() && live_ring_warning.is_none() {
        out.push_str("none\n");
    } else {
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
        if let Some(rw) = live_ring_warning {
            out.push_str(&format!("  {rw}\n"));
        }
    }

    // Block 6: Cmdline Flags
    out.push_str("\n=== [6/6] CMDLINE FLAGS ===\n");
    if let Some(ref cmd) = snapshot.kernel_cmdline_flags {
        if cmd.has_diagnostic_flags() {
            out.push_str(&format!(
                "Kernel Cmdline:  {}\n",
                format_kernel_cmdline_flags(cmd)
            ));
        } else {
            out.push_str("none\n");
        }
    } else {
        out.push_str("none\n");
    }

    out
}

fn default_bundle_filename(hostname: &str, incident_id: &str, redact: bool) -> String {
    let safe_host = if redact {
        "redacted-host".to_string()
    } else {
        sanitize_filename_component(hostname)
    };
    let safe_inc = sanitize_filename_component(incident_id);
    format!("hwbox-bundle-{safe_host}-{safe_inc}.tar.gz")
}

pub(crate) fn reject_existing_symlink_output(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to overwrite symlink output path: {}",
                path.display()
            ));
        }
        if meta.file_type().is_dir() {
            return Err(format!("output path is a directory: {}", path.display()));
        }
    }
    Ok(())
}

pub(crate) fn reject_symlink_dir_and_ancestors(dir: &Path) -> Result<(), String> {
    for anc in dir.ancestors() {
        if anc.as_os_str().is_empty() || anc.parent().is_none() {
            continue;
        }
        match fs::symlink_metadata(anc) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to write archive through symlink directory component: {}",
                        anc.display()
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!(
                        "output parent path component is not a directory: {}",
                        anc.display()
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => continue,
        }
    }
    Ok(())
}

pub(crate) fn reject_symlink_output_and_parent(out_path: &Path) -> Result<(), String> {
    reject_existing_symlink_output(out_path)?;
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            reject_symlink_dir_and_ancestors(parent)?;
        }
    }
    Ok(())
}

fn write_bundle_archive_named(
    archive_bytes: &[u8],
    explicit_out: Option<&Path>,
    default_filename: &str,
    redact: bool,
) -> Result<PathBuf, String> {
    let explicit_mode = (!redact).then_some(0o600);
    if let Some(out_path) = explicit_out {
        reject_symlink_output_and_parent(out_path)?;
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
        write_file_atomic_mode(out_path, archive_bytes, explicit_mode)
            .map_err(|e| format!("failed to write bundle {}: {e}", out_path.display()))?;
        return Ok(out_path.to_path_buf());
    }

    if let Ok(cwd) = std::env::current_dir() {
        let candidate = cwd.join(default_filename);
        if reject_existing_symlink_output(&candidate).is_ok()
            && write_file_atomic_mode(&candidate, archive_bytes, explicit_mode).is_ok()
        {
            return Ok(candidate);
        }
    }

    let fallback = default_fallback_temp_dir().join(default_filename);
    reject_existing_symlink_output(&fallback)?;
    write_file_atomic_mode(&fallback, archive_bytes, Some(0o600)).map_err(|e| {
        format!(
            "failed to write bundle to fallback {}: {e}",
            fallback.display()
        )
    })?;
    Ok(fallback)
}

fn default_fallback_temp_dir() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/tmp")
    }
    #[cfg(not(unix))]
    {
        std::env::temp_dir()
    }
}

pub(crate) fn sanitize_filename_component(raw: &str) -> String {
    let cleaned: String = raw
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
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() {
        "host".to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

/// Produce sanitized `config_redacted.toml`.
///
/// ABSOLUTE ZERO-PSK RULE: NEVER opens or reads `cfg.remote_udp.psk_file` under ANY flag
/// (including `--raw-id`); emits ONLY `symlink_metadata` status (path, existence, file type, mode).
fn render_sanitized_config_toml(
    cfg: &HwboxConfig,
    redact: bool,
    redact_net: bool,
    ctx: &RedactionContext,
) -> String {
    let mut sanitized = cfg.clone();
    // Always clear psk_file before serialization so its metadata is emitted explicitly below.
    let psk_path = sanitized.remote_udp.psk_file.take();
    if redact && sanitized.remote_udp.hostname_override.is_some() {
        sanitized.remote_udp.hostname_override = Some("REDACTED-HOST".to_string());
    }

    let mut body = toml::to_string_pretty(&sanitized)
        .unwrap_or_else(|e| format!("# failed to serialize config: {e}\n"));

    // Scrub any secret-looking lines defensively (always, even under --raw-id).
    body = scrub_secret_toml_lines(&body);

    if redact {
        body = redact_text_lines(&body, ctx);
    }
    if redact_net {
        body = redact_network_text(&body);
    }

    let mut out = String::from(
        "# Sanitized hwbox effective configuration (PSK/secret contents are NEVER bundled)\n",
    );
    out.push_str(&body);
    if !out.ends_with('\n') {
        out.push('\n');
    }

    if let Some(ref p) = psk_path {
        let meta_desc = describe_psk_metadata_without_reading(p);
        let mut path_disp = if redact {
            ctx.scrub_text(&p.to_string_lossy())
        } else {
            p.to_string_lossy().to_string()
        };
        if redact_net {
            path_disp = redact_network_text(&path_disp);
        }
        out.push_str(&format!(
            "# remote_udp.psk_file = \"{}\" ({meta_desc}; contents NEVER read or bundled)\n",
            path_disp.replace('\\', "\\\\").replace('"', "\\\"")
        ));
    } else {
        out.push_str("# remote_udp.psk_file = <not configured>\n");
    }

    out
}

/// Inspect ONLY `fs::symlink_metadata` on a PSK path — NEVER opens or reads a single byte of the file.
fn describe_psk_metadata_without_reading(path: &Path) -> String {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let ftype = if meta.file_type().is_symlink() {
                "symlink"
            } else if meta.file_type().is_file() {
                "file"
            } else if meta.file_type().is_dir() {
                "dir"
            } else {
                "other"
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o7777;
                format!("exists=true type={ftype} mode={mode:04o}")
            }
            #[cfg(not(unix))]
            {
                format!("exists=true type={ftype} mode=n/a")
            }
        }
        Err(_) => "exists=false".to_string(),
    }
}

fn collect_sanitized_provider_tomls(
    cfg: &HwboxConfig,
    redact: bool,
    redact_net: bool,
    ctx: &RedactionContext,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let discovered = discover_all_dropin_providers(&cfg.providers_dirs);
    for item in discovered {
        let Ok(meta) = fs::symlink_metadata(&item.path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        if meta.len() > MAX_PROVIDER_TOML_BUNDLE_BYTES {
            continue;
        }
        let Some(raw_bytes) =
            read_regular_file_bounded(&item.path, MAX_PROVIDER_TOML_BUNDLE_BYTES as usize)
        else {
            continue;
        };
        let raw = String::from_utf8_lossy(&raw_bytes);
        let mut clean = scrub_secret_toml_lines(&raw);
        if redact {
            clean = redact_text_lines(&clean, ctx);
        }
        if redact_net {
            clean = redact_network_text(&clean);
        }
        if !clean.ends_with('\n') {
            clean.push('\n');
        }
        out.push((item.filename, clean));
    }
    out
}

fn contains_unescaped_triple_double_quote(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
            return true;
        }
        i += 1;
    }
    false
}

fn scrub_secret_toml_lines(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut active_multiline: Option<&'static str> = None;

    for chunk in text.split_inclusive('\n') {
        let (line, nl) = match chunk.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (chunk, ""),
        };
        let line_no_cr = line.strip_suffix('\r').unwrap_or(line);

        if let Some(delim) = active_multiline {
            let closes = if delim == "\"\"\"" {
                contains_unescaped_triple_double_quote(line_no_cr)
            } else {
                line_no_cr.contains("'''")
            };
            if closes {
                active_multiline = None;
            }
            continue;
        }

        let trimmed = line_no_cr.trim_start();
        if !trimmed.starts_with('#') {
            if let Some((lhs, rhs)) = line_no_cr.split_once('=') {
                let key = lhs.trim().to_ascii_lowercase();
                let is_secret_key = key != "psk_file"
                    && (key.contains("password")
                        || key.contains("passwd")
                        || key.contains("secret")
                        || key.contains("token")
                        || key.contains("api_key")
                        || key == "psk"
                        || key.ends_with("_psk"));
                if is_secret_key {
                    out.push_str(lhs.trim_end());
                    out.push_str(" = \"REDACTED\"");
                    out.push_str(nl);
                    let rhs_trimmed = rhs.trim_start();
                    if let Some(after) = rhs_trimmed.strip_prefix("\"\"\"") {
                        if !contains_unescaped_triple_double_quote(after) {
                            active_multiline = Some("\"\"\"");
                        }
                    } else if let Some(after) = rhs_trimmed.strip_prefix("'''") {
                        if !after.contains("'''") {
                            active_multiline = Some("'''");
                        }
                    }
                    continue;
                }
            }
        }
        out.push_str(line);
        out.push_str(nl);
    }
    out
}

/// Redact sensitive hostnames and serial numbers recursively across an incident JSON report.
#[allow(dead_code)]
pub fn redact_report_json(root: &mut Value, original_hostname: &str) {
    let ctx = RedactionContext::from_report_and_extra(root, original_hostname, &[]);
    redact_report_json_with_ctx(root, &ctx);
}

fn redact_report_json_with_ctx(root: &mut Value, ctx: &RedactionContext) {
    redact_json_recursive(root, ctx);
    if let Some(host_obj) = root.get_mut("host").and_then(Value::as_object_mut) {
        host_obj.insert(
            "hostname".to_string(),
            Value::String("REDACTED-HOST".to_string()),
        );
    }
}

fn is_serial_key(key_lower: &str) -> bool {
    key_lower == "serial"
        || key_lower == "serial_number"
        || key_lower.ends_with("_serial")
        || key_lower.ends_with("_serial_number")
}

fn collect_serials_from_json(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if is_serial_key(&lower) {
                    if let Some(s) = v.as_str() {
                        let trimmed = s.trim();
                        if is_redactable_serial(trimmed) {
                            out.insert(trimmed.to_string());
                        }
                    }
                }
                collect_serials_from_json(v, out);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_serials_from_json(item, out);
            }
        }
        _ => {}
    }
}

fn is_protected_schema_key(key_lower: &str) -> bool {
    matches!(
        key_lower,
        "schema_version"
            | "mode"
            | "hwbox_version"
            | "priority"
            | "category"
            | "status"
            | "kind"
            | "relative_dir"
            | "id"
            | "incident_id"
            | "boot_id"
            | "prev_boot_id"
            | "sha256"
            | "generated_at"
            | "generated_at_utc"
            | "captured_at_utc"
            | "checked_at_utc"
            | "first_seen_at"
            | "last_seen_at"
            | "start_utc"
            | "end_utc"
            | "tail_wall_utc"
            | "prev_boot_start_utc"
            | "prev_boot_end_utc"
            | "curr_boot_start_utc"
            | "pcie_bdf"
            | "arch"
            | "lockdown"
            | "provider_kind"
            | "provider_state"
            | "load_waveform"
            | "domain"
            | "primary"
            | "confidence"
            | "ecc"
            | "nvme"
            | "pcie_aer"
            | "psu"
            | "subsystem"
            | "severity"
            | "scope"
            | "correlation_id"
            | "collector_status"
            | "neutral_root"
            | "action"
            | "metric"
            | "archive_format"
    )
}

pub(crate) fn redact_json_recursive(value: &mut Value, ctx: &RedactionContext) {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let lower = k.to_ascii_lowercase();
                if (is_serial_key(&lower) && !v.is_null()) || lower == "hostname" {
                    *v = Value::String("REDACTED".to_string());
                } else if is_protected_schema_key(&lower) && v.is_string() {
                    // Preserve structural schema const/enum/metadata strings intact.
                } else {
                    redact_json_recursive(v, ctx);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_recursive(item, ctx);
            }
        }
        Value::String(s) => {
            let scrubbed = ctx.scrub_text(s);
            if scrubbed != *s {
                *s = scrubbed;
            }
        }
        _ => {}
    }
}

fn is_redactable_hostname(hostname: &str) -> bool {
    hostname.len() >= 2
        && !hostname.eq_ignore_ascii_case("unknown")
        && !hostname.eq_ignore_ascii_case("localhost")
        && hostname != "REDACTED-HOST"
        && hostname != "REDACTED"
}

fn is_redactable_serial(serial: &str) -> bool {
    serial.len() >= 2
        && !serial.eq_ignore_ascii_case("unknown")
        && !serial.eq_ignore_ascii_case("none")
        && !serial.eq_ignore_ascii_case("n/a")
        && !serial.eq_ignore_ascii_case("not specified")
        && serial != "REDACTED"
        && serial != "REDACTED-HOST"
}

fn is_binary_serial_artifact(rel_slash: &str) -> bool {
    let lower = rel_slash.to_ascii_lowercase();
    lower == "smbios_dmi.bin" || (lower.starts_with("nvme/") && lower.ends_with("/identify.bin"))
}

fn harvest_serials_from_raw_binary(rel_slash: &str, bytes: &[u8], out: &mut Vec<String>) {
    let lower = rel_slash.to_ascii_lowercase();
    if lower == "smbios_dmi.bin" {
        if let Ok(table) = parse_smbios_dmi(bytes) {
            for dimm in table.dimms {
                let trimmed = dimm.serial.trim();
                if is_redactable_serial(trimmed) {
                    out.push(trimmed.to_string());
                }
            }
        }
    } else if lower.starts_with("nvme/") && lower.ends_with("/identify.bin") && bytes.len() >= 24 {
        // NVMe Identify Controller Serial Number (SN) resides at bytes 4..24 (20-byte ASCII).
        let raw_sn = String::from_utf8_lossy(&bytes[4..24]);
        let trimmed = raw_sn.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\0');
        if is_redactable_serial(trimmed) && trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            out.push(trimmed.to_string());
        }
    }
}

fn redact_wtmp_recent_json(
    data: &[u8],
    redact_net: bool,
    ctx: &RedactionContext,
) -> Option<Vec<u8>> {
    let mut val: Value = serde_json::from_slice(data).ok()?;
    if let Some(arr) = val.as_array_mut() {
        for item in arr.iter_mut() {
            let Some(obj) = item.as_object_mut() else {
                continue;
            };
            let ut_type = obj.get("ut_type").and_then(Value::as_i64).unwrap_or(0);
            let ut_user = obj
                .get("ut_user")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let is_lifecycle =
                ut_type == 1 || ut_type == 2 || ut_user == "reboot" || ut_user == "shutdown";
            if !is_lifecycle {
                if let Some(u) = obj.get_mut("ut_user") {
                    if u.as_str().is_some_and(|s| !s.trim().is_empty()) {
                        *u = Value::String("REDACTED-USER".to_string());
                    }
                }
                if let Some(h) = obj.get_mut("ut_host") {
                    if h.as_str().is_some_and(|s| !s.trim().is_empty()) {
                        *h = Value::String("REDACTED-HOST".to_string());
                    }
                }
            }
        }
    }
    redact_json_recursive(&mut val, ctx);
    if redact_net {
        redact_network_json(&mut val);
    }
    let mut bytes = serde_json::to_vec_pretty(&val).ok()?;
    bytes.push(b'\n');
    Some(bytes)
}

#[cfg(test)]
fn redact_raw_artifact(rel_path: &str, data: &[u8], ctx: &RedactionContext) -> Option<Vec<u8>> {
    redact_raw_artifact_with_net(rel_path, data, true, false, ctx)
}

pub(crate) fn redact_raw_artifact_with_net(
    rel_path: &str,
    data: &[u8],
    redact: bool,
    redact_net: bool,
    ctx: &RedactionContext,
) -> Option<Vec<u8>> {
    let lower = rel_path.to_ascii_lowercase();
    if lower == "wtmp_recent.json" || lower.ends_with("/wtmp_recent.json") {
        if redact {
            if let Some(redacted) = redact_wtmp_recent_json(data, redact_net, ctx) {
                return Some(redacted);
            }
        } else if redact_net {
            if let Ok(mut val) = serde_json::from_slice::<Value>(data) {
                redact_network_json(&mut val);
                let mut bytes = serde_json::to_vec_pretty(&val).ok()?;
                bytes.push(b'\n');
                return Some(bytes);
            }
        }
    }
    let is_pstore_text = lower.contains("pstore/")
        && !lower.ends_with(".z")
        && !lower.ends_with(".enc.z")
        && !lower.ends_with(".bin")
        && !data.contains(&0);
    let is_json = lower.ends_with(".json");
    let is_plain_text = lower.ends_with(".log")
        || lower.ends_with(".txt")
        || is_json
        || lower.ends_with(".toml")
        || lower.ends_with(".md")
        || lower.ends_with(".csv")
        || lower.ends_with(".html")
        || is_pstore_text;

    if is_json && redact_net {
        if let Ok(mut val) = serde_json::from_slice::<Value>(data) {
            if redact {
                redact_json_recursive(&mut val, ctx);
            }
            redact_network_json(&mut val);
            let mut bytes = serde_json::to_vec_pretty(&val).ok()?;
            bytes.push(b'\n');
            return Some(bytes);
        }
    }

    if is_plain_text {
        let text = String::from_utf8_lossy(data);
        let mut out = if redact {
            redact_text_lines(&text, ctx)
        } else {
            text.into_owned()
        };
        if redact_net {
            out = redact_network_text(&out);
        }
        return Some(out.into_bytes());
    }

    if lower.ends_with(".enc.z") || lower.ends_with(".z") {
        let mut decoder = ZlibDecoder::new(data).take((MAX_ZLIB_REDACT_BYTES as u64) + 1);
        let mut decompressed = Vec::new();
        if decoder.read_to_end(&mut decompressed).is_ok()
            && decompressed.len() <= MAX_ZLIB_REDACT_BYTES
        {
            let text = String::from_utf8_lossy(&decompressed);
            let mut redacted = if redact {
                redact_text_lines(&text, ctx)
            } else {
                text.into_owned()
            };
            if redact_net {
                redacted = redact_network_text(&redacted);
            }
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            if enc.write_all(redacted.as_bytes()).is_ok() {
                if let Ok(recompressed) = enc.finish() {
                    return Some(recompressed);
                }
            }
        }
        // Fail-closed: never emit corrupt or oversized compressed artifacts unredacted.
        return None;
    }

    Some(data.to_vec())
}

pub(crate) fn redact_text_lines(text: &str, ctx: &RedactionContext) -> String {
    let mut out = String::with_capacity(text.len());
    for chunk in text.split_inclusive('\n') {
        let (line, newline) = match chunk.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (chunk, ""),
        };
        let mut clean = ctx.scrub_text(line);
        let trimmed_lower = clean.trim_start().to_ascii_lowercase();
        if trimmed_lower.starts_with("hostname:") || trimmed_lower.starts_with("hostname=") {
            clean = "hostname: REDACTED-HOST".to_string();
        }
        out.push_str(&clean);
        out.push_str(newline);
    }
    out
}

fn collect_files_sorted(
    root: &Path,
    current: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let entries = fs::read_dir(current)
        .map_err(|e| format!("failed to read raw dir {}: {e}", current.display()))?;
    let mut paths: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_files_sorted(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("failed to relativize {}: {e}", path.display()))?;
            let rel_slash = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel_slash, path));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blackbox::ring::RingBuffer;
    use crate::config::RemoteUdpConfig;
    use flate2::read::GzDecoder;
    use hwbox_proto::fault::{CorrelationKey, FaultEvent, Severity, Subsystem};
    use hwbox_proto::report::{
        BmcClockInfo, Confidence, CorrelationGroup, HostSummary, IncidentKind, IncidentReport,
        RebootCategory, TimelineEntry, Verdict, VerdictPriority, REPORT_SCHEMA_VERSION,
    };
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};

    static BUNDLE_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = BUNDLE_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-bundle-test-{}-{}-{n}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp bundle dir");
        dir
    }

    fn zlib_compress(input: &[u8]) -> Vec<u8> {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(input).expect("zlib write");
        enc.finish().expect("zlib finish")
    }

    #[test]
    fn bundle_redacts_fqdn_short_host_serials_non_utf8_pstore_and_omits_binary_serials() {
        let dir = temp_dir("redact-full");
        let store = IncidentStore::new(dir.join("state"), 10);
        let inc_id = store.allocate_incident_id(1_700_000_000, "11112222");

        let mut ev = FaultEvent::new(
            "ev-1",
            Subsystem::MemoryEdac,
            Severity::Fatal,
            "EDAC_MEM_UE",
            "Uncorrectable error on node-sim-01.corp.example (node-sim-01) DIMM_A1 SN-SIM-0001",
        );
        ev.details = json!({
            "serial": "SN-SIM-0001",
            "nested": {
                "serial_number": "SN-SIM-0002",
                "hostname": "node-sim-01.corp.example"
            }
        });

        let report = IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id: inc_id.clone(),
            kind: IncidentKind::BootCollect,
            created_at_s: 1_700_000_000,
            boot_id: "11112222".to_string(),
            prev_boot_id: None,
            host: HostSummary {
                hostname: "node-sim-01.corp.example".to_string(),
                kernel: "6.6.0-sim".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            verdict: Verdict {
                priority: VerdictPriority::P2,
                category: RebootCategory::MemoryEccUe,
                confidence: Confidence::High,
                summary: "DIMM UE on node-sim-01 (SN-SIM-0001)".to_string(),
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
            correlations: vec![CorrelationGroup {
                key: CorrelationKey::SmbiosHandle(0x0011),
                subsystems: vec![Subsystem::AcpiCper, Subsystem::MemoryEdac],
                event_ids: vec!["ev-1".to_string()],
                summary: "SMBIOS handle 0x0011 (DIMM_A1, SN-SIM-0001) on node-sim-01".to_string(),
            }],
            timeline: vec![TimelineEntry {
                aligned_ts_s: Some(1_700_000_000),
                source: "edac".to_string(),
                subsystem: Subsystem::MemoryEdac,
                severity: Severity::Fatal,
                event_id: "ev-1".to_string(),
                summary: "UE on node-sim-01 SN-SIM-0001 NVME-SN-9999".to_string(),
            }],
            events: vec![ev],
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

        // Include raw text with invalid UTF-8 byte (0xFF), compressed .enc.z, and binary serial artifacts
        let mut non_utf8_pstore =
            b"hostname: node-sim-01\nKernel panic on node-sim-01.corp.example SN-SIM-0001 "
                .to_vec();
        non_utf8_pstore.push(0xFF);
        non_utf8_pstore.extend_from_slice(b" tail node-sim-01 SN-SIM-0002\n");

        let mut nvme_identify = vec![0u8; 512];
        nvme_identify[4..16].copy_from_slice(b"NVME-SN-9999");

        store
            .save_incident(
                &report,
                &[
                    ("pstore/dmesg-efi-1".to_string(), non_utf8_pstore),
                    (
                        "pstore/dmesg-efi-2.enc.z".to_string(),
                        zlib_compress(b"Oops on node-sim-01 serial SN-SIM-0001\xff end\n"),
                    ),
                    (
                        "smbios_dmi.bin".to_string(),
                        b"RAW_DMI_WITH_SN-SIM-0001".to_vec(),
                    ),
                    ("nvme/nvme0/identify.bin".to_string(), nvme_identify),
                ],
            )
            .expect("save incident");

        let out1 = dir.join("out1.tar.gz");
        let out2 = dir.join("out2.tar.gz");
        create_bundle(&store, "latest", &out1, true).expect("bundle 1");
        create_bundle(&store, "latest", &out2, true).expect("bundle 2");

        let b1 = fs::read(&out1).expect("read out1");
        let b2 = fs::read(&out2).expect("read out2");
        assert_eq!(
            b1, b2,
            "deterministic tar.gz bundles must match byte-for-byte"
        );

        let mut archive = tar::Archive::new(GzDecoder::new(b1.as_slice()));
        let mut saw_report = false;
        let mut saw_summary = false;
        let mut saw_doctor = false;
        let mut saw_api_status = false;
        let mut saw_config = false;
        let mut saw_pstore_plain = false;
        let mut saw_pstore_zlib = false;
        let mut saw_notice = false;

        for entry in archive.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let path = entry.path().expect("path").to_string_lossy().to_string();
            assert!(
                !path.ends_with("smbios_dmi.bin") && !path.ends_with("identify.bin"),
                "binary serial artifact should have been omitted: {path}"
            );
            let mut raw = Vec::new();
            entry.read_to_end(&mut raw).expect("read bytes");

            if path.ends_with("/report.json") {
                saw_report = true;
                let content = String::from_utf8(raw).expect("utf8 report");
                for secret in [
                    "node-sim-01.corp.example",
                    "node-sim-01",
                    "SN-SIM-0001",
                    "SN-SIM-0002",
                    "NVME-SN-9999",
                ] {
                    assert!(
                        !content.contains(secret),
                        "{secret} leaked in report.json: {content}"
                    );
                }
                let v: Value = serde_json::from_str(&content).expect("parse redacted json");
                assert_eq!(v["host"]["hostname"], "REDACTED-HOST");
                assert_eq!(v["events"][0]["details"]["serial"], "REDACTED");
                assert_eq!(
                    v["events"][0]["details"]["nested"]["serial_number"],
                    "REDACTED"
                );
                assert_eq!(v["events"][0]["details"]["nested"]["hostname"], "REDACTED");
                assert!(v["correlations"][0]["summary"]
                    .as_str()
                    .unwrap()
                    .contains("REDACTED"));
            } else if path.ends_with("/SUMMARY.txt") {
                saw_summary = true;
                let content = String::from_utf8(raw).expect("utf8 summary");
                assert!(!content.contains("node-sim-01"));
                assert!(!content.contains("SN-SIM-0001"));
                assert!(content.contains("[1/6] VERDICT & CONFLICTS"));
            } else if path.ends_with("/doctor.json") {
                saw_doctor = true;
                let content = String::from_utf8(raw).expect("utf8 doctor");
                assert!(!content.contains("node-sim-01"));
                assert!(!content.contains("SN-SIM-0001"));
            } else if path.ends_with("/api_status.json") {
                saw_api_status = true;
                let content = String::from_utf8(raw).expect("utf8 api_status");
                assert!(!content.contains("node-sim-01"));
                let v: Value = serde_json::from_str(&content).expect("parse api_status");
                assert_eq!(v["ok"], true);
            } else if path.ends_with("/config_redacted.toml") {
                saw_config = true;
                let content = String::from_utf8(raw).expect("utf8 config");
                assert!(!content.contains("node-sim-01"));
            } else if path.ends_with("pstore/dmesg-efi-1") {
                saw_pstore_plain = true;
                let content = String::from_utf8(raw).expect("lossy-redacted utf8");
                assert!(!content.contains("node-sim-01"));
                assert!(!content.contains("SN-SIM-0001"));
                assert!(!content.contains("SN-SIM-0002"));
                assert!(content.contains("REDACTED-HOST"));
                assert!(content.contains("REDACTED"));
            } else if path.ends_with("pstore/dmesg-efi-2.enc.z") {
                saw_pstore_zlib = true;
                let mut dec = ZlibDecoder::new(raw.as_slice());
                let mut plain = String::new();
                dec.read_to_string(&mut plain).expect("decompress");
                assert!(!plain.contains("node-sim-01"));
                assert!(!plain.contains("SN-SIM-0001"));
                assert!(plain.contains("REDACTED-HOST"));
                assert!(plain.contains("REDACTED"));
            } else if path.ends_with("/REDACTION_NOTICE.txt") {
                saw_notice = true;
                let notice = String::from_utf8(raw).expect("utf8 notice");
                assert!(notice.contains("raw/smbios_dmi.bin"));
                assert!(notice.contains("raw/nvme/nvme0/identify.bin"));
            }
        }
        assert!(
            saw_report
                && saw_summary
                && saw_doctor
                && saw_api_status
                && saw_config
                && saw_pstore_plain
                && saw_pstore_zlib
                && saw_notice
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_never_leaks_psk_under_any_flag_including_raw_id_and_includes_providers() {
        let dir = temp_dir("zero-psk");
        let sysroot = dir.join("sysroot");
        let state_dir = dir.join("state");
        let providers_dir = dir.join("providers.d");
        fs::create_dir_all(sysroot.join("proc/sys/kernel/random")).expect("mkdir");
        fs::create_dir_all(&providers_dir).expect("mkdir providers");
        fs::write(
            sysroot.join("proc/sys/kernel/random/boot_id"),
            "33334444-5555-6666-7777-888888888888\n",
        )
        .expect("boot_id");
        fs::write(sysroot.join("proc/sys/kernel/hostname"), "node-sim-w790\n").expect("host");

        let psk_secret = "SUPER_SECRET_PSK_CANARY_DO_NOT_BUNDLE_9876543210";
        let psk_path = dir.join("remote-udp.psk");
        fs::write(&psk_path, format!("{psk_secret}\n")).expect("write psk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&psk_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }

        fs::write(
            providers_dir.join("10-sim.toml"),
            "name = \"sim-mon\"\npriority = 10\nenabled = true\ncommand = [\"/usr/bin/sim-mon\"]\n# host node-sim-w790\napi_key = \"TOP_SECRET_TOKEN_CANARY\"\n",
        )
        .expect("write provider toml");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: vec![providers_dir],
            enable_turbostat: false,
            enable_sensors: false,
            remote_udp: RemoteUdpConfig {
                enabled: true,
                targets: vec!["192.0.2.10:51400".to_string()],
                psk_file: Some(psk_path.clone()),
                hostname_override: Some("node-sim-w790".to_string()),
                send_every_n_frames: 1,
            },
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_284_800, 100));

        // Test BOTH --redact (default) AND --raw-id (redact=false): PSK MUST NEVER LEAK IN EITHER!
        for redact in [true, false] {
            let out_path = dir.join(format!("bundle-redact-{redact}.tar.gz"));
            let res = create_bundle_with_options(
                &cfg,
                &sysfs,
                clock.clone(),
                &BundleOptions {
                    incident_id: "latest".to_string(),
                    out_path: Some(out_path.clone()),
                    redact,
                    auto_collect: true,
                    ..BundleOptions::default()
                },
            )
            .expect("create bundle");
            assert_eq!(res.sha256_hex.len(), 64);
            assert!(res.size_bytes > 0);

            let raw_gz = fs::read(&out_path).expect("read archive");
            assert_eq!(sha256_hex(&raw_gz), res.sha256_hex);

            let mut archive = tar::Archive::new(GzDecoder::new(raw_gz.as_slice()));
            let mut saw_provider = false;
            let mut saw_config = false;
            let mut saw_summary = false;
            let mut saw_doctor = false;

            for entry in archive.entries().expect("entries") {
                let mut entry = entry.expect("entry");
                let path = entry.path().expect("path").to_string_lossy().to_string();
                let mut data = Vec::new();
                entry.read_to_end(&mut data).expect("read entry");
                let text = String::from_utf8_lossy(&data);

                assert!(
                    !text.contains(psk_secret),
                    "CRITICAL: PSK leaked into {path} (redact={redact})!"
                );
                assert!(
                    !text.contains("TOP_SECRET_TOKEN_CANARY"),
                    "secret token leaked into {path} (redact={redact})!"
                );

                if path.ends_with("/config_redacted.toml") {
                    saw_config = true;
                    assert!(text.contains("exists=true"));
                    assert!(text.contains("NEVER read or bundled"));
                } else if path.ends_with("/doctor.json") {
                    saw_doctor = true;
                    assert!(
                        text.contains("contents not read during bundle"),
                        "bundle doctor.json must use metadata-only PSK inspection: {text}"
                    );
                    assert!(
                        !text.contains("PSK loaded"),
                        "bundle doctor.json must never read PSK or report trimmed byte length: {text}"
                    );
                } else if path.ends_with("/providers_redacted/10-sim.toml") {
                    saw_provider = true;
                    if redact {
                        assert!(!text.contains("node-sim-w790"));
                    }
                } else if path.ends_with("/SUMMARY.txt") {
                    saw_summary = true;
                    if redact {
                        assert!(!text.contains("node-sim-w790"));
                    } else {
                        assert!(text.contains("node-sim-w790"));
                    }
                }
            }
            assert!(saw_config && saw_doctor && saw_provider && saw_summary);
        }

        // Verify default filename redacts hostname under --redact and preserves it under --raw-id
        assert_eq!(
            default_bundle_filename("node-sim-w790", "inc-01", true),
            "hwbox-bundle-redacted-host-inc-01.tar.gz"
        );
        assert_eq!(
            default_bundle_filename("node-sim-w790", "inc-01", false),
            "hwbox-bundle-node-sim-w790-inc-01.tar.gz"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_renders_v040_summary_and_redacts_host_and_serial_across_all_new_fields() {
        use hwbox_proto::report::{
            AttributionAssessment, AttributionClass, AttributionEvidence, AttributionScores,
            BlackboxTailSummary, HardwareHealthSummary, HealthState, HistoryPattern, LoadWaveform,
            McaDomain, McaFaultRecord, OcPosture, OcPostureStatus, ProviderOcMetadata,
            SoftwareFaultKind, SoftwareFaultRecord,
        };

        let dir = temp_dir("v040-redact");
        let sysroot = dir.join("sysroot");
        let state_dir = dir.join("state");
        fs::create_dir_all(&sysroot).expect("mkdir sysroot");
        let store = IncidentStore::new(state_dir.clone(), 10);
        let inc_id = store.allocate_incident_id(1_796_472_000, "44445555");

        let mut ev = FaultEvent::new(
            "ev-1",
            Subsystem::MemoryEdac,
            Severity::Fatal,
            "EDAC_MEM_UE",
            "UE on node-sim-09.corp.example SN-SIM-4455",
        );
        ev.details = json!({ "serial": "SN-SIM-4455" });

        let report = IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id: inc_id.clone(),
            kind: IncidentKind::BootCollect,
            created_at_s: 1_796_472_000,
            boot_id: "44445555".to_string(),
            prev_boot_id: Some("33332222".to_string()),
            host: HostSummary {
                hostname: "node-sim-09.corp.example".to_string(),
                kernel: "6.8.0-sim".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            verdict: Verdict {
                priority: VerdictPriority::P2,
                category: RebootCategory::MemoryEccUe,
                confidence: Confidence::High,
                summary: "DIMM UE on node-sim-09 (SN-SIM-4455)".to_string(),
                primary_evidence_ids: vec!["ev-1".to_string()],
                secondary_evidence_ids: Vec::new(),
                conflicts: Vec::new(),
                recovered_via: None,
            },
            bmc_clock: BmcClockInfo::default(),
            silent_reset_summary: None,
            blackbox_tail_summary: Some(BlackboxTailSummary {
                boot_id_hash: 0x4455,
                matched_frames: 4,
                window_sec: 10,
                window_frames: 4,
                pkg_power_w: Some(210.0),
                delta_pkg_power_w: Some(-4.0),
                delta_cpu_busy_pct: Some(-2.0),
                slope_window_s: Some(6),
                load_waveform: Some(LoadWaveform::LowLoad),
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
            events: vec![ev],
            collectors_status: Vec::new(),
            attribution: Some(AttributionAssessment {
                primary: AttributionClass::HardwareStockDefect,
                confidence: Confidence::High,
                scores: AttributionScores {
                    software_kernel: 0,
                    hardware_oc_suspected: 0,
                    hardware_stock_defect: 105,
                    external_ops: 0,
                },
                evidence: vec![AttributionEvidence {
                    target: "hardware_stock_defect".to_string(),
                    delta: 55,
                    code: "stock_peripheral_or_thermal_defect".to_string(),
                    reason: "DIMM UE on node-sim-09 SN-SIM-4455".to_string(),
                }],
                summary: "Stock DIMM fault on node-sim-09.corp.example SN-SIM-4455".to_string(),
            }),
            software_faults: vec![SoftwareFaultRecord {
                kind: SoftwareFaultKind::OomKiller,
                culprit_module: None,
                rip_symbol: None,
                cpu_id: Some(1),
                task_comm: Some("worker".to_string()),
                source: "prev_boot_journal".to_string(),
                raw_excerpt: "node-sim-09 kernel: Out of memory SN-SIM-4455".to_string(),
                suspected_hw_corruption: false,
                hw_corruption_reason: None,
                cr2_hex: None,
                rsp_hex: None,
            }],
            mca_faults: vec![McaFaultRecord {
                vendor: "intel".to_string(),
                bank: Some(13),
                status_hex: Some("0xfe00000000010090".to_string()),
                mcacod: Some(0x0090),
                mscod: Some(0x0001),
                uncorrected: true,
                cpu_id: Some(2),
                socket_id: Some(0),
                apic_id: None,
                dimm_slot: Some("DIMM_A1".to_string()),
                pcie_bdf: None,
                domain: McaDomain::MemoryChannel,
                source: "mcelog".to_string(),
                raw_excerpt: "node-sim-09 mcelog DIMM_A1 SN-SIM-4455".to_string(),
            }],
            oc_posture: Some(OcPosture {
                status: OcPostureStatus::Stock,
                signals: vec!["within_stock_envelope".to_string()],
                spec_tdp_w: Some(350.0),
                pl1_w: Some(350.0),
                pl2_w: Some(385.0),
                peak_observed_pkg_w: Some(210.0),
                mem_rated_mts: Some(4800),
                mem_configured_mts: Some(4800),
                base_freq_mhz: Some(2400),
                peak_observed_freq_mhz: Some(3400),
                provider_meta: Some(ProviderOcMetadata {
                    oc_active: Some(false),
                    co_profile: Some("node-sim-09-stock-SN-SIM-4455".to_string()),
                    provider_name: Some("sim-mon".to_string()),
                    observed_wall_s: Some(1_796_472_000),
                    ..ProviderOcMetadata::default()
                }),
                power_baseline_observed: Some(true),
            }),
            hardware_health: Some(HardwareHealthSummary {
                ecc: HealthState::Errors,
                nvme: HealthState::Clean,
                pcie_aer: HealthState::Clean,
                psu: HealthState::Redundant,
                thermal_margin_c: Some(30.0),
                summary_line: "ECC=errors (node-sim-09 SN-SIM-4455) | NVMe=clean".to_string(),
            }),
            history_pattern: Some(HistoryPattern {
                examined_incidents: 2,
                same_category_count: 2,
                high_load_crash_count: 0,
                low_load_crash_count: 2,
                pinned_hardware_target: Some("dimm:DIMM_A1".to_string()),
                random_core_or_mixed_oc_pattern: false,
                recurring_software_module: None,
                summary: "2 prior low-load DIMM_A1 faults on node-sim-09 SN-SIM-4455".to_string(),
            }),
            kernel_cmdline_flags: None,
            stale_kdump_ignored: Vec::new(),
            userspace_crashes: None,
            host_resources: None,
            collectors: std::collections::BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        };
        store.save_incident(&report, &[]).expect("save v040 report");

        let psk_secret = "CANARY_PSK_ZERO_READ_V040_99999999";
        let psk_path = dir.join("remote.psk");
        fs::write(&psk_path, format!("{psk_secret}\n")).expect("write psk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&psk_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }

        let cfg = HwboxConfig {
            state_dir,
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            remote_udp: RemoteUdpConfig {
                enabled: true,
                targets: vec!["192.0.2.10:51400".to_string()],
                psk_file: Some(psk_path),
                hostname_override: None,
                send_every_n_frames: 1,
            },
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_472_000, 100));
        let out_path = dir.join("v040-bundle.tar.gz");
        create_bundle_with_options(
            &cfg,
            &sysfs,
            clock,
            &BundleOptions {
                incident_id: inc_id,
                out_path: Some(out_path.clone()),
                redact: true,
                auto_collect: false,
                ..BundleOptions::default()
            },
        )
        .expect("create v040 bundle");

        let raw_gz = fs::read(&out_path).expect("read archive");
        let mut archive = tar::Archive::new(GzDecoder::new(raw_gz.as_slice()));
        let mut saw_summary = false;
        let mut saw_report = false;
        let mut saw_api = false;

        for entry in archive.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let path = entry.path().expect("path").to_string_lossy().to_string();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).expect("read bytes");
            let text = String::from_utf8_lossy(&data);

            assert!(!text.contains(psk_secret), "PSK leaked into {path}");
            for leak in ["node-sim-09.corp.example", "node-sim-09", "SN-SIM-4455"] {
                assert!(
                    !text.contains(leak),
                    "sensitive value '{leak}' leaked into {path}:\n{text}"
                );
            }

            if path.ends_with("/SUMMARY.txt") {
                saw_summary = true;
                for expected in [
                    "Attribution: hardware_stock_defect (confidence=high",
                    "[+55] stock_peripheral_or_thermal_defect",
                    "History Pattern:",
                    "OC Posture:      stock",
                    "Hardware Health:",
                    "MCA Faults:      1 record(s)",
                    "Software Faults: 1 record(s)",
                    "6s dPkg Power:",
                    "Load Waveform:   low_load",
                ] {
                    assert!(
                        text.contains(expected),
                        "SUMMARY.txt missing '{expected}':\n{text}"
                    );
                }
            } else if path.ends_with("/report.json") {
                saw_report = true;
                let v: Value = serde_json::from_str(&text).expect("parse report.json");
                assert_eq!(v["attribution"]["primary"], "hardware_stock_defect");
                assert!(v["oc_posture"]["provider_meta"]["co_profile"]
                    .as_str()
                    .unwrap()
                    .contains("REDACTED-HOST"));
            } else if path.ends_with("/api_status.json") {
                saw_api = true;
                let v: Value = serde_json::from_str(&text).expect("parse api_status.json");
                assert_eq!(v["data"]["latest_attribution"], "hardware_stock_defect");
            }
        }
        assert!(saw_summary && saw_report && saw_api);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_renders_and_redacts_v041_fields_with_zero_psk_read() {
        use crate::blackbox::ring::RingBuffer;
        use hwbox_proto::ingest::{
            IngestFrameV1, FRAME_SIZE, MARKER_SERVICE_STOP, PROVIDER_NATIVE, PROVIDER_STATE_OK,
        };
        use hwbox_proto::report::{KernelCmdlineFlags, SoftwareFaultKind, SoftwareFaultRecord};

        let dir = temp_dir("v041-redact");
        let sysroot = dir.join("sysroot");
        let state_dir = dir.join("state");
        fs::create_dir_all(sysroot.join("proc")).expect("mkdir proc");
        fs::write(
            sysroot.join("proc/cmdline"),
            "BOOT_IMAGE=/vmlinuz-sim root=/dev/sda1 idle=poll mce=ignore_ce nmi_watchdog=0\n",
        )
        .expect("write cmdline");

        let store = IncidentStore::new(state_dir.clone(), 10);
        let inc_id = store.allocate_incident_id(1_796_544_000, "ee55ff66");

        // Write a ring with telemetry + trailing marker to verify api_status.json skips marker
        let ring_path = state_dir.join("blackbox.ring");
        {
            let mut ring = RingBuffer::open_or_create(&ring_path, 4 * FRAME_SIZE).expect("ring");
            let mut tel = IngestFrameV1::new_telemetry(
                1,
                "ee55ff66",
                1_000_000_000,
                1_796_543_990i64 * 1_000_000_000,
            );
            tel.provider_kind = PROVIDER_NATIVE;
            tel.provider_state = PROVIDER_STATE_OK;
            ring.write_frame(&tel).expect("write tel");
            let marker = IngestFrameV1::new_marker(
                2,
                "ee55ff66",
                2_000_000_000,
                1_796_543_995i64 * 1_000_000_000,
                MARKER_SERVICE_STOP,
                "stop",
            );
            ring.write_frame(&marker).expect("write marker");
        }

        let mut ev = FaultEvent::new(
            "ev-1",
            Subsystem::KernelCrash,
            Severity::Fatal,
            "KERNEL_SOFTWARE_FAULT",
            "Oops on node-sim-el7.corp.example SN-EL7-9001",
        );
        ev.details = json!({ "serial": "SN-EL7-9001" });

        let report = IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id: inc_id.clone(),
            kind: IncidentKind::BootCollect,
            created_at_s: 1_796_544_000,
            boot_id: "ee55ff66".to_string(),
            prev_boot_id: Some("cc33dd44".to_string()),
            host: HostSummary {
                hostname: "node-sim-el7.corp.example".to_string(),
                kernel: "3.10.0-sim.el7.x86_64".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            verdict: Verdict {
                priority: VerdictPriority::P3,
                category: RebootCategory::KernelSoftwareFault,
                confidence: Confidence::Medium,
                summary: "Core kernel Oops on node-sim-el7 (SN-EL7-9001)".to_string(),
                primary_evidence_ids: vec!["ev-1".to_string()],
                secondary_evidence_ids: Vec::new(),
                conflicts: vec![
                    "stale kdump entry ignored (already owned by earlier boot): node-sim-el7-2026-12-01-SN-EL7-9001"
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
            events: vec![ev],
            collectors_status: Vec::new(),
            attribution: None,
            software_faults: vec![SoftwareFaultRecord {
                kind: SoftwareFaultKind::KernelOopsBug,
                culprit_module: None,
                rip_symbol: Some("__tlb_remove_page+0xa/0xa0".to_string()),
                cpu_id: Some(8),
                task_comm: Some("worker".to_string()),
                source: "kdump".to_string(),
                raw_excerpt:
                    "node-sim-el7.corp.example kernel: BUG at 000000005166fd48 SN-EL7-9001"
                        .to_string(),
                suspected_hw_corruption: true,
                hw_corruption_reason: Some(
                    "upper_32bit_zeroed_stack_ptr_node-sim-el7_SN-EL7-9001".to_string(),
                ),
                cr2_hex: Some("0x000000005166fd48".to_string()),
                rsp_hex: Some("0xffff88515166fd38".to_string()),
            }],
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
                    "node-sim-el7-custom=SN-EL7-9001".to_string(),
                ],
            }),
            stale_kdump_ignored: vec![
                "node-sim-el7-2026-12-01-SN-EL7-9001".to_string(),
                "192.0.2.10-2026-11-29".to_string(),
            ],
            userspace_crashes: None,
            host_resources: None,
            collectors: std::collections::BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        };
        store.save_incident(&report, &[]).expect("save v041 report");

        let psk_secret = "CANARY_PSK_ZERO_READ_V041_ABCDEF1234";
        let psk_path = dir.join("remote-v041.psk");
        fs::write(&psk_path, format!("{psk_secret}\n")).expect("write psk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&psk_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }

        let cfg = HwboxConfig {
            state_dir,
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            remote_udp: RemoteUdpConfig {
                enabled: true,
                targets: vec!["192.0.2.10:51400".to_string()],
                psk_file: Some(psk_path),
                hostname_override: None,
                send_every_n_frames: 1,
            },
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_544_000, 100));
        let out_path = dir.join("v041-bundle.tar.gz");
        create_bundle_with_options(
            &cfg,
            &sysfs,
            clock,
            &BundleOptions {
                incident_id: inc_id,
                out_path: Some(out_path.clone()),
                redact: true,
                auto_collect: false,
                ..BundleOptions::default()
            },
        )
        .expect("create v041 bundle");

        let raw_gz = fs::read(&out_path).expect("read archive");
        let mut archive = tar::Archive::new(GzDecoder::new(raw_gz.as_slice()));
        let mut saw_summary = false;
        let mut saw_report = false;
        let mut saw_doctor = false;
        let mut saw_api = false;

        for entry in archive.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let path = entry.path().expect("path").to_string_lossy().to_string();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).expect("read bytes");
            let text = String::from_utf8_lossy(&data);

            assert!(!text.contains(psk_secret), "PSK leaked into {path}");
            for leak in ["node-sim-el7.corp.example", "node-sim-el7", "SN-EL7-9001"] {
                assert!(
                    !text.contains(leak),
                    "sensitive value '{leak}' leaked into {path}:\n{text}"
                );
            }

            if path.ends_with("/SUMMARY.txt") {
                saw_summary = true;
                for expected in [
                    "Stale Kdump:     ignored 2 stale /var/crash entry(ies):",
                    "REDACTED-HOST-2026-12-01-REDACTED",
                    "Kernel Cmdline:  idle=poll mce=ignore_ce nmi_watchdog=0",
                    "Software Faults: 1 record(s)",
                    "[kernel_oops_bug] module=core_kernel rip=__tlb_remove_page+0xa/0xa0 cpu=8 task=worker (kdump) [SUSPECTED_HW_SDC: upper_32bit_zeroed_stack_ptr_REDACTED-HOST_REDACTED]",
                ] {
                    assert!(
                        text.contains(expected),
                        "SUMMARY.txt missing '{expected}':\n{text}"
                    );
                }
            } else if path.ends_with("/report.json") {
                saw_report = true;
                let v: Value = serde_json::from_str(&text).expect("parse report.json");
                assert_eq!(
                    v["stale_kdump_ignored"][0],
                    "REDACTED-HOST-2026-12-01-REDACTED"
                );
                assert_eq!(v["stale_kdump_ignored"][1], "192.0.2.10-2026-11-29");
                assert_eq!(
                    v["kernel_cmdline_flags"]["flags"][3],
                    "REDACTED-HOST-custom=REDACTED"
                );
                assert_eq!(v["software_faults"][0]["suspected_hw_corruption"], true);
                assert_eq!(
                    v["software_faults"][0]["hw_corruption_reason"],
                    "upper_32bit_zeroed_stack_ptr_REDACTED-HOST_REDACTED"
                );
                assert_eq!(v["software_faults"][0]["cr2_hex"], "0x000000005166fd48");
                assert_eq!(v["software_faults"][0]["rsp_hex"], "0xffff88515166fd38");
            } else if path.ends_with("/doctor.json") {
                saw_doctor = true;
                assert!(
                    text.contains("contents not read during bundle"),
                    "doctor.json must not read PSK contents: {text}"
                );
                assert!(!text.contains("PSK loaded"));
                let v: Value = serde_json::from_str(&text).expect("parse doctor.json");
                let cmd_check = v["checks"]
                    .as_array()
                    .expect("checks array")
                    .iter()
                    .find(|c| c["name"] == "kernel_cmdline")
                    .expect("kernel_cmdline check in doctor.json");
                assert_eq!(cmd_check["status"], "info");
            } else if path.ends_with("/api_status.json") {
                saw_api = true;
                let v: Value = serde_json::from_str(&text).expect("parse api_status.json");
                assert_eq!(v["data"]["last_seq"], 2);
                assert_eq!(v["data"]["active_provider_kind"], "native");
                assert_eq!(v["data"]["provider_state"], "ok");
            }
        }
        assert!(saw_summary && saw_report && saw_doctor && saw_api);

        let _ = fs::remove_dir_all(&dir);
    }

    fn build_smbios_dmi_with_dimm_serial(serial: &str, rated_mts: u16, cfg_mts: u16) -> Vec<u8> {
        let mut out = vec![0u8; 34];
        out[0] = 17; // Type 17 Memory Device
        out[1] = 34; // Formatted length
        out[2..4].copy_from_slice(&0x0011u16.to_le_bytes());
        out[12..14].copy_from_slice(&0x7FFFu16.to_le_bytes());
        out[16] = 1; // device_locator
        out[17] = 2; // bank_locator
        out[21..23].copy_from_slice(&rated_mts.to_le_bytes());
        out[23] = 3; // manufacturer
        out[24] = 4; // serial
        out[26] = 5; // part_number
        out[28..32].copy_from_slice(&65_536u32.to_le_bytes());
        out[32..34].copy_from_slice(&cfg_mts.to_le_bytes());
        for s in ["DIMM_A1", "BANK_0", "SimMem", serial, "SIM-DDR5-64G"] {
            out.extend_from_slice(s.as_bytes());
            out.push(0);
        }
        out.push(0);
        out.extend_from_slice(&[127, 4, 0xFE, 0x00, 0x00, 0x00]);
        out
    }

    fn make_simple_incident(
        inc_id: &str,
        created_at_s: i64,
        boot_id: &str,
        hostname: &str,
        summary: &str,
    ) -> IncidentReport {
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
            verdict: Verdict {
                priority: VerdictPriority::P4,
                category: RebootCategory::SilentHardReset,
                confidence: Confidence::Low,
                summary: summary.to_string(),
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
        }
    }

    #[test]
    fn bundle_cli_arg_validation_covers_incident_last_full_ring_and_live() {
        let s = |arr: &[&str]| arr.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();

        // Valid forms
        let p_inc = parse_bundle_args(&s(&["--incident", "inc-001", "--full-ring"]))
            .expect("ok")
            .expect("some");
        assert_eq!(p_inc.target, "inc-001");
        assert!(p_inc.target_set);
        assert!(p_inc.full_ring);

        let p_inc_eq = parse_bundle_args(&s(&["--incident=inc-002"]))
            .expect("ok")
            .expect("some");
        assert_eq!(p_inc_eq.target, "inc-002");
        assert!(p_inc_eq.target_set);

        let p_last = parse_bundle_args(&s(&["--last", "5", "--full-ring", "--no-collect"]))
            .expect("ok")
            .expect("some");
        assert_eq!(p_last.last_n, Some(5));
        assert!(p_last.full_ring);
        assert!(p_last.no_collect);

        let p_last_eq = parse_bundle_args(&s(&["--last=10"]))
            .expect("ok")
            .expect("some");
        assert_eq!(p_last_eq.last_n, Some(10));

        let p_live = parse_bundle_args(&s(&["--live", "--full-ring", "--raw-id"]))
            .expect("ok")
            .expect("some");
        assert!(p_live.live);
        assert!(p_live.full_ring);
        assert!(!p_live.redact);

        // Invalid --last bounds
        assert!(parse_bundle_args(&s(&["--last", "0"])).is_err());
        assert!(parse_bundle_args(&s(&["--last", "11"])).is_err());
        assert!(parse_bundle_args(&s(&["--last=0"])).is_err());
        assert!(parse_bundle_args(&s(&["--last=abc"])).is_err());

        // Mutual exclusions
        assert!(parse_bundle_args(&s(&["--live", "--last", "2"])).is_err());
        assert!(parse_bundle_args(&s(&["--live", "--incident", "inc-1"])).is_err());
        assert!(parse_bundle_args(&s(&["--live", "latest"])).is_err());
        assert!(parse_bundle_args(&s(&["--last", "3", "--incident", "inc-1"])).is_err());
        assert!(parse_bundle_args(&s(&["--last", "3", "latest"])).is_err());
        assert!(parse_bundle_args(&s(&["--redact", "--raw-id"])).is_err());
    }

    #[test]
    fn bundle_full_ring_includes_ring_and_boots_and_enforces_size_and_symlink_guards() {
        use hwbox_proto::ingest::{FRAME_SIZE, PROVIDER_NATIVE, PROVIDER_STATE_OK};

        let dir = temp_dir("full-ring");
        let sysroot = dir.join("sysroot");
        let state_dir = dir.join("node-sim-ring-state");
        fs::create_dir_all(&sysroot).expect("mkdir sysroot");
        fs::create_dir_all(&state_dir).expect("mkdir state");

        let store = IncidentStore::new(state_dir.clone(), 10);
        let inc_id = store.allocate_incident_id(1_796_550_000, "1111aaaa");
        let rep = make_simple_incident(
            &inc_id,
            1_796_550_000,
            "1111aaaa",
            "node-sim-ring.corp.example",
            "Test ring bundle",
        );
        store.save_incident(&rep, &[]).expect("save inc");

        // Write multi-boot blackbox.ring
        let ring_path = state_dir.join("blackbox.ring");
        {
            let mut ring = RingBuffer::open_or_create(&ring_path, FRAME_SIZE * 8).expect("ring");
            for (seq, boot, ts) in [
                (1u64, "0000bbbb", 1_796_549_000i64),
                (2u64, "1111aaaa", 1_796_549_990i64),
            ] {
                let mut f = IngestFrameV1::new_telemetry(
                    seq,
                    boot,
                    seq * 1_000_000_000,
                    ts * 1_000_000_000,
                );
                f.provider_kind = PROVIDER_NATIVE;
                f.provider_state = PROVIDER_STATE_OK;
                ring.write_frame(&f).expect("write frame");
            }
        }
        let expected_ring_bytes = fs::read(&ring_path).expect("read ring");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_550_000, 10));
        let out_path = dir.join("single-full-ring.tar.gz");
        let res = create_bundle_with_options(
            &cfg,
            &sysfs,
            clock.clone(),
            &BundleOptions {
                incident_id: inc_id.clone(),
                out_path: Some(out_path.clone()),
                redact: true,
                auto_collect: false,
                full_ring: true,
                ..BundleOptions::default()
            },
        )
        .expect("single + full_ring");
        assert!(res.full_ring_included);

        let raw_gz = fs::read(&out_path).expect("read gz");
        let mut archive = tar::Archive::new(GzDecoder::new(raw_gz.as_slice()));
        let mut saw_full = false;
        let mut saw_boots = false;
        for entry in archive.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let path = entry.path().expect("path").to_string_lossy().to_string();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).expect("read");
            if path == format!("{inc_id}/raw/blackbox_full.ring") {
                saw_full = true;
                assert_eq!(data, expected_ring_bytes);
            } else if path == format!("{inc_id}/raw/blackbox_boots.txt") {
                saw_boots = true;
                let txt = String::from_utf8(data).expect("utf8 boots");
                assert!(txt.contains("2 valid frames across 2 boot(s)"));
                assert!(
                    !txt.contains("node-sim-ring"),
                    "blackbox_boots.txt must redact hostname in ring path:\n{txt}"
                );
            }
        }
        assert!(saw_full && saw_boots);

        // Oversized ring (> 16 MiB) must return Err
        let big_file = fs::File::create(&ring_path).expect("create big ring");
        big_file
            .set_len((MAX_FULL_RING_BUNDLE_BYTES as u64) + 256)
            .expect("set_len > 16MiB");
        drop(big_file);
        let big_err = create_bundle_with_options(
            &cfg,
            &sysfs,
            clock.clone(),
            &BundleOptions {
                incident_id: inc_id.clone(),
                out_path: Some(dir.join("big-fail.tar.gz")),
                redact: true,
                auto_collect: false,
                full_ring: true,
                ..BundleOptions::default()
            },
        )
        .expect_err("oversized ring must fail");
        assert!(big_err.contains("16 MiB"), "unexpected err: {big_err}");

        // Symlink ring must return Err on Unix
        #[cfg(unix)]
        {
            let target_ring = dir.join("target.ring");
            fs::write(&target_ring, &expected_ring_bytes).expect("write target");
            fs::remove_file(&ring_path).expect("rm big ring");
            std::os::unix::fs::symlink(&target_ring, &ring_path).expect("symlink ring");
            let sym_err = create_bundle_with_options(
                &cfg,
                &sysfs,
                clock,
                &BundleOptions {
                    incident_id: inc_id,
                    out_path: Some(dir.join("sym-fail.tar.gz")),
                    redact: true,
                    auto_collect: false,
                    full_ring: true,
                    ..BundleOptions::default()
                },
            )
            .expect_err("symlink ring must fail");
            assert!(sym_err.contains("symlink"), "unexpected err: {sym_err}");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_last_n_creates_deterministic_multi_incident_archive_with_unified_redaction_and_zero_psk(
    ) {
        use hwbox_proto::ingest::{FRAME_SIZE, PROVIDER_NATIVE, PROVIDER_STATE_OK};
        use hwbox_proto::report::{
            HistoryPattern, OcPosture, OcPostureStatus, SoftwareFaultKind, SoftwareFaultRecord,
            UserspaceCrashSummary,
        };

        let dir = temp_dir("multi-last-n");
        let sysroot = dir.join("sysroot");
        let state_dir = dir.join("state");
        let providers_dir = dir.join("providers.d");
        fs::create_dir_all(sysroot.join("proc/sys/kernel/random")).expect("mkdir proc");
        fs::create_dir_all(&providers_dir).expect("mkdir providers");
        fs::write(
            sysroot.join("proc/sys/kernel/hostname"),
            "node-sim-multi.corp.example\n",
        )
        .expect("write host");
        fs::write(
            sysroot.join("proc/sys/kernel/random/boot_id"),
            "33333333-0000-0000-0000-000000000003\n",
        )
        .expect("write boot_id");

        let psk_secret = "CANARY_MULTI_BUNDLE_PSK_ZERO_READ_77665544";
        let psk_path = dir.join("multi.psk");
        fs::write(&psk_path, format!("{psk_secret}\n")).expect("write psk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&psk_path, fs::Permissions::from_mode(0o600))
                .expect("chmod 600 multi.psk");
        }
        fs::write(
            providers_dir.join("10-sim.toml"),
            "name = \"sim-mon\"\npriority = 10\nenabled = true\ncommand = [\"/usr/bin/sim-mon\"]\nsecret_token = \"PROVIDER_CANARY_TOKEN\"\n",
        )
        .expect("write provider");

        let store = IncidentStore::new(state_dir.clone(), 10);

        // Incident 1 (oldest, should be excluded by --last 2)
        let id1 = store.allocate_incident_id(1_796_540_000, "11111111");
        let r1 = make_simple_incident(
            &id1,
            1_796_540_000,
            "11111111",
            "node-sim-old.corp.example",
            "Oldest incident excluded",
        );
        store.save_incident(&r1, &[]).expect("save r1");

        // Incident 2 (middle, included in --last 2, carries DMI binary with serial SN-CROSS-8899)
        let id2 = store.allocate_incident_id(1_796_545_000, "22222222");
        let mut r2 = make_simple_incident(
            &id2,
            1_796_545_000,
            "22222222",
            "node-sim-multi.corp.example",
            "Kernel SDC on node-sim-multi with SN-CROSS-8899",
        );
        r2.software_faults.push(SoftwareFaultRecord {
            kind: SoftwareFaultKind::KernelOopsBug,
            culprit_module: None,
            rip_symbol: Some("schedule+0x10/0x40".to_string()),
            cpu_id: Some(3),
            task_comm: Some("worker".to_string()),
            source: "kdump".to_string(),
            raw_excerpt: "general protection fault".to_string(),
            suspected_hw_corruption: true,
            hw_corruption_reason: Some("core_kernel_gpf_non_canonical".to_string()),
            cr2_hex: None,
            rsp_hex: None,
        });
        let dmi_bytes = build_smbios_dmi_with_dimm_serial("SN-CROSS-8899", 4800, 5600);
        store
            .save_incident(&r2, &[("smbios_dmi.bin".to_string(), dmi_bytes)])
            .expect("save r2");

        // Incident 3 (newest, included in --last 2, references SN-CROSS-8899 in summary without own DMI!)
        let id3 = store.allocate_incident_id(1_796_550_000, "33333333");
        let mut r3 = make_simple_incident(
            &id3,
            1_796_550_000,
            "33333333",
            "node-sim-multi.corp.example",
            "Userspace crash storm on node-sim-multi referencing SN-CROSS-8899",
        );
        r3.userspace_crashes = Some(UserspaceCrashSummary {
            total_crashes: 4,
            sigsegv_count: 2,
            sigill_count: 2,
            sigbus_count: 0,
            pointer_anomaly_count: 1,
            distinct_binaries: vec!["bin_a".to_string(), "bin_b".to_string()],
            suspected_hw_storm: true,
            storm_reason: Some("multi_binary_crash_storm".to_string()),
            samples: vec!["node-sim-multi bin_a[10]: segfault SN-CROSS-8899".to_string()],
        });
        r3.oc_posture = Some(OcPosture {
            status: OcPostureStatus::Overclocked,
            signals: vec!["mem_overclocked".to_string()],
            spec_tdp_w: None,
            pl1_w: None,
            pl2_w: None,
            peak_observed_pkg_w: None,
            mem_rated_mts: Some(4800),
            mem_configured_mts: Some(5600),
            base_freq_mhz: None,
            peak_observed_freq_mhz: None,
            provider_meta: None,
            power_baseline_observed: None,
        });
        r3.history_pattern = Some(HistoryPattern {
            examined_incidents: 2,
            same_category_count: 2,
            high_load_crash_count: 1,
            low_load_crash_count: 0,
            pinned_hardware_target: None,
            random_core_or_mixed_oc_pattern: true,
            recurring_software_module: None,
            summary: "2 prior silent resets on node-sim-multi SN-CROSS-8899".to_string(),
        });
        store.save_incident(&r3, &[]).expect("save r3");

        // Write blackbox.ring for --full-ring
        let ring_path = state_dir.join("blackbox.ring");
        {
            let mut ring = RingBuffer::open_or_create(&ring_path, FRAME_SIZE * 4).expect("ring");
            let mut f = IngestFrameV1::new_telemetry(
                1,
                "33333333",
                10_000_000_000,
                1_796_549_995i64 * 1_000_000_000,
            );
            f.provider_kind = PROVIDER_NATIVE;
            f.provider_state = PROVIDER_STATE_OK;
            ring.write_frame(&f).expect("write");
        }

        let cfg = HwboxConfig {
            state_dir,
            providers_dirs: vec![providers_dir],
            enable_turbostat: false,
            enable_sensors: false,
            remote_udp: RemoteUdpConfig {
                enabled: true,
                targets: vec!["192.0.2.10:51400".to_string()],
                psk_file: Some(psk_path),
                hostname_override: Some("node-sim-multi".to_string()),
                send_every_n_frames: 1,
            },
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_550_100, 0));

        let out1 = dir.join("multi1.tar.gz");
        let out2 = dir.join("multi2.tar.gz");
        let opts1 = BundleOptions {
            out_path: Some(out1.clone()),
            redact: true,
            auto_collect: false,
            last_n: Some(2),
            full_ring: true,
            ..BundleOptions::default()
        };
        let opts2 = BundleOptions {
            out_path: Some(out2.clone()),
            ..opts1.clone()
        };

        let res1 = create_bundle_with_options(&cfg, &sysfs, clock.clone(), &opts1).expect("b1");
        let res2 = create_bundle_with_options(&cfg, &sysfs, clock, &opts2).expect("b2");
        assert_eq!(
            res1.sha256_hex, res2.sha256_hex,
            "multi bundle must be deterministic"
        );
        assert_eq!(res1.mode, "multi_incident");
        assert_eq!(res1.incident_count, 2);
        assert!(res1.full_ring_included);
        let expected_root = format!("hwbox-bundle-last2-{}", format_utc_timestamp(1_796_550_000));
        assert_eq!(res1.archive_root, expected_root);

        let raw_gz = fs::read(&out1).expect("read gz");
        let mut archive = tar::Archive::new(GzDecoder::new(raw_gz.as_slice()));
        let mut paths = Vec::new();
        let mut saw_index_txt = false;
        let mut saw_index_json = false;
        let mut saw_full_ring = false;
        let mut saw_boots = false;
        let mut saw_inc2_notice = false;
        let mut saw_inc3_summary = false;
        let mut saw_doctor = false;

        for entry in archive.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let path = entry.path().expect("path").to_string_lossy().to_string();
            paths.push(path.clone());
            assert!(
                !path.contains(&id1),
                "oldest incident {id1} should not be in --last 2 archive: {path}"
            );
            assert!(
                !path.ends_with("smbios_dmi.bin"),
                "binary DMI must be omitted: {path}"
            );

            let mut data = Vec::new();
            entry.read_to_end(&mut data).expect("read entry");
            let text = String::from_utf8_lossy(&data);

            assert!(!text.contains(psk_secret), "PSK leaked into {path}");
            assert!(
                !text.contains("PROVIDER_CANARY_TOKEN"),
                "provider secret leaked into {path}"
            );
            if !path.ends_with(".ring") {
                for leak in [
                    "node-sim-multi.corp.example",
                    "node-sim-multi",
                    "SN-CROSS-8899",
                ] {
                    assert!(!text.contains(leak), "'{leak}' leaked into {path}:\n{text}");
                }
            }

            if path == format!("{expected_root}/INDEX.txt") {
                saw_index_txt = true;
                assert!(text.contains(
                    "Seq | Incident ID | Boot ID | Verdict | Attribution | OC Posture | SDC | Summary"
                ));
                assert!(text.contains(&id3));
                assert!(text.contains(&id2));
                assert!(text.contains("yes(userspace)"));
                assert!(text.contains("yes(kernel)"));
                assert!(text.contains("History Pattern:"));
                assert!(text.contains("=== DOCTOR WARNINGS ==="));
            } else if path == format!("{expected_root}/index.json") {
                saw_index_json = true;
                let idx: BundleIndexV1 = serde_json::from_str(&text).expect("parse BundleIndexV1");
                assert_eq!(idx.schema_version, BUNDLE_INDEX_SCHEMA_VERSION);
                assert_eq!(idx.hwbox_version, PRODUCT_VERSION);
                assert_eq!(idx.mode, "multi_incident");
                assert_eq!(idx.host_hostname, "REDACTED-HOST");
                assert!(idx.redacted);
                assert!(idx.full_ring_included);
                assert_eq!(idx.incident_count, 2);
                assert_eq!(idx.incidents.len(), 2);
                assert_eq!(idx.incidents[0].incident_id, id3);
                assert_eq!(idx.incidents[0].relative_dir, format!("incidents/{id3}"));
                assert_eq!(idx.incidents[1].incident_id, id2);
                assert_eq!(idx.incidents[1].relative_dir, format!("incidents/{id2}"));
            } else if path == format!("{expected_root}/raw/blackbox_full.ring") {
                saw_full_ring = true;
            } else if path == format!("{expected_root}/raw/blackbox_boots.txt") {
                saw_boots = true;
            } else if path == format!("{expected_root}/incidents/{id2}/REDACTION_NOTICE.txt") {
                saw_inc2_notice = true;
            } else if path == format!("{expected_root}/incidents/{id3}/SUMMARY.txt") {
                saw_inc3_summary = true;
                assert!(text.contains("Userspace Crashes: total=4"));
                assert!(text.contains("[SUSPECTED_HW_SDC: multi_binary_crash_storm]"));
            } else if path == format!("{expected_root}/doctor.json") {
                saw_doctor = true;
                assert!(text.contains("contents not read during bundle"));
                assert!(!text.contains("PSK loaded"));
            }
        }
        assert!(
            saw_index_txt
                && saw_index_json
                && saw_full_ring
                && saw_boots
                && saw_inc2_notice
                && saw_inc3_summary
                && saw_doctor,
            "missing expected multi-incident entries; paths={paths:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_live_is_strictly_readonly_captures_live_sdc_and_telemetry_and_redacts_zero_psk() {
        use hwbox_proto::ingest::{FRAME_SIZE, PROVIDER_NATIVE, PROVIDER_STATE_OK};
        use hwbox_proto::report::{LoadWaveform, OcPostureStatus};

        let dir = temp_dir("live-snapshot");
        let sysroot = dir.join("sysroot");
        let state_dir = dir.join("state");
        let providers_dir = dir.join("providers.d");
        fs::create_dir_all(sysroot.join("proc/sys/kernel/random")).expect("mkdir proc");
        fs::create_dir_all(sysroot.join("hwbox_fixture")).expect("mkdir fixture");
        fs::create_dir_all(sysroot.join("var/log")).expect("mkdir var/log");
        fs::create_dir_all(sysroot.join("sys/firmware/dmi/tables")).expect("mkdir dmi");
        fs::create_dir_all(&state_dir).expect("mkdir state");
        fs::create_dir_all(&providers_dir).expect("mkdir providers");

        let cur_boot = "abcdef12-3456-7890-abcd-ef1234567890";
        let old_boot = "00001111-2222-3333-4444-555555555555";
        fs::write(
            sysroot.join("proc/sys/kernel/random/boot_id"),
            format!("{cur_boot}\n"),
        )
        .expect("boot_id");
        fs::write(
            sysroot.join("proc/sys/kernel/hostname"),
            "node-sim-live.corp.example\n",
        )
        .expect("hostname");
        fs::write(sysroot.join("proc/sys/kernel/osrelease"), "6.8.0-sim\n").expect("osrelease");
        fs::write(sysroot.join("proc/uptime"), "12345.67 98765.43\n").expect("uptime");
        fs::write(
            sysroot.join("proc/cmdline"),
            "BOOT_IMAGE=/vmlinuz root=/dev/sda1 idle=poll mce=ignore_ce\n",
        )
        .expect("cmdline");

        // SMBIOS DMI with rated 4800 / configured 5600 + serial SN-LIVE-7788
        let dmi = build_smbios_dmi_with_dimm_serial("SN-LIVE-7788", 4800, 5600);
        fs::write(sysroot.join("sys/firmware/dmi/tables/DMI"), &dmi).expect("dmi");

        // Live kernel tail fixture with userspace crash storm + hostname + serial
        let live_kmsg = "\
[  100.100000] node-sim-live worker_a[101]: segfault at 7f0000001234 ip 00007f0000000100 sp 00007fff12345678 error 4 in worker_a[400000+10000] SN-LIVE-7788\n\
[  101.200000] node-sim-live worker_b[102]: trap invalid opcode ip:401234 sp:7fff12345600 error:0 in worker_b[400000+10000]\n\
[  102.300000] node-sim-live worker_c[103]: segfault at 000000005166fd48 ip 00007f0000000200 sp 00007fff5166fd38 error 4 in worker_c[400000+10000]\n";
        fs::write(sysroot.join("hwbox_fixture/live_kmsg.log"), live_kmsg).expect("live_kmsg");
        fs::write(
            sysroot.join("var/log/mcelog"),
            "node-sim-live mcelog: Hardware event SN-LIVE-7788\n",
        )
        .expect("mcelog");

        // Ring with 1 old-boot frame + 3 current-boot frames (no pkg_power + 99.5% busy -> idle=poll guard!)
        let ring_path = state_dir.join("blackbox.ring");
        {
            let mut ring = RingBuffer::open_or_create(&ring_path, FRAME_SIZE * 16).expect("ring");
            let mut old_f = IngestFrameV1::new_telemetry(
                1,
                old_boot,
                10_000_000_000,
                1_796_500_000i64 * 1_000_000_000,
            );
            old_f.provider_kind = PROVIDER_NATIVE;
            old_f.provider_state = PROVIDER_STATE_OK;
            ring.write_frame(&old_f).expect("write old");

            for (seq, wall_s) in [
                (2u64, 1_796_551_000i64),
                (3, 1_796_551_002),
                (4, 1_796_551_004),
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
                f.set_cpu_temp_max_mc(Some(58_000));
                ring.write_frame(&f).expect("write cur");
            }
        }

        let psk_secret = "CANARY_LIVE_BUNDLE_PSK_ZERO_READ_44332211";
        let psk_path = dir.join("live.psk");
        fs::write(&psk_path, format!("{psk_secret}\n")).expect("write psk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&psk_path, fs::Permissions::from_mode(0o600))
                .expect("chmod 600 live.psk");
        }
        fs::write(
            providers_dir.join("10-live.toml"),
            "name = \"sim-mon\"\npriority = 10\nenabled = true\ncommand = [\"/usr/bin/sim-mon\"]\n# host node-sim-live\npassword = \"LIVE_SECRET_CANARY\"\n",
        )
        .expect("write provider");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: vec![providers_dir],
            enable_turbostat: false,
            enable_sensors: false,
            remote_udp: RemoteUdpConfig {
                enabled: true,
                targets: vec!["192.0.2.10:51400".to_string()],
                psk_file: Some(psk_path),
                hostname_override: Some("node-sim-live".to_string()),
                send_every_n_frames: 1,
            },
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_551_010, 0));

        let out_redacted = dir.join("live-redacted.tar.gz");
        let res = create_bundle_with_options(
            &cfg,
            &sysfs,
            clock.clone(),
            &BundleOptions {
                out_path: Some(out_redacted.clone()),
                redact: true,
                auto_collect: true, // MUST still be ignored in --live mode!
                full_ring: true,
                live: true,
                ..BundleOptions::default()
            },
        )
        .expect("live bundle");

        // STRICT READ-ONLY VERIFICATION: state_dir must NOT have incidents/, last_boot_id, or kdump_ownership.json!
        assert!(
            !state_dir.join("incidents").exists(),
            "--live must NEVER touch incidents/"
        );
        assert!(
            !state_dir.join("last_boot_id").exists(),
            "--live must NEVER write last_boot_id"
        );
        assert!(
            !state_dir.join("kdump_ownership.json").exists(),
            "--live must NEVER touch kdump_ownership.json"
        );

        let expected_root = format!(
            "hwbox-live-{}-abcdef12",
            format_utc_timestamp(1_796_551_010)
        );
        assert_eq!(res.archive_root, expected_root);
        assert_eq!(res.mode, "live");
        assert!(res.full_ring_included);

        let raw_gz = fs::read(&out_redacted).expect("read gz");
        let mut archive = tar::Archive::new(GzDecoder::new(raw_gz.as_slice()));
        let mut saw_live_summary = false;
        let mut saw_live_report = false;
        let mut saw_live_kmsg = false;
        let mut saw_mcelog = false;
        let mut saw_live_tail_ring = false;
        let mut saw_full_ring = false;
        let mut saw_boots = false;
        let mut saw_doctor = false;
        let mut saw_api = false;
        let mut saw_config = false;
        let mut saw_provider = false;

        for entry in archive.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let path = entry.path().expect("path").to_string_lossy().to_string();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).expect("read");
            let text = String::from_utf8_lossy(&data);

            assert!(!text.contains(psk_secret), "PSK leaked into {path}");
            assert!(
                !text.contains("LIVE_SECRET_CANARY"),
                "provider secret leaked into {path}"
            );
            if !path.ends_with(".ring") {
                for leak in [
                    "node-sim-live.corp.example",
                    "node-sim-live",
                    "SN-LIVE-7788",
                ] {
                    assert!(!text.contains(leak), "'{leak}' leaked into {path}:\n{text}");
                }
            }

            if path == format!("{expected_root}/LIVE_SUMMARY.txt") {
                saw_live_summary = true;
                for expected in [
                    "=== [1/6] HOST & UPTIME ===",
                    "3h 25m (12345s)",
                    "=== [2/6] LIVE KERNEL & USERSPACE SDC ===",
                    "Userspace Crashes: total=3",
                    "[SUSPECTED_HW_SDC:",
                    "=== [3/6] HARDWARE HEALTH & OC POSTURE ===",
                    "OC Posture:      overclocked",
                    "=== [4/6] LIVE BLACKBOX TAIL ===",
                    "Load Waveform:   normal",
                    "=== [5/6] DOCTOR WARNINGS ===",
                    "=== [6/6] CMDLINE FLAGS ===",
                    "Kernel Cmdline:  idle=poll mce=ignore_ce",
                ] {
                    assert!(
                        text.contains(expected),
                        "LIVE_SUMMARY.txt missing '{expected}':\n{text}"
                    );
                }
            } else if path == format!("{expected_root}/live_report.json") {
                saw_live_report = true;
                let snap: LiveSnapshotV1 =
                    serde_json::from_str(&text).expect("parse LiveSnapshotV1");
                assert_eq!(snap.schema_version, LIVE_SNAPSHOT_SCHEMA_VERSION);
                assert_eq!(snap.hwbox_version, PRODUCT_VERSION);
                assert_eq!(snap.host.hostname, "REDACTED-HOST");
                assert_eq!(snap.uptime_s, Some(12345));
                assert_eq!(
                    snap.oc_posture.as_ref().map(|o| o.status),
                    Some(OcPostureStatus::Overclocked)
                );
                assert!(snap.hardware_health.is_some());
                let uc = snap.userspace_crashes.as_ref().expect("userspace_crashes");
                assert_eq!(uc.total_crashes, 3);
                assert!(uc.suspected_hw_storm);
                let bt = snap.blackbox_tail.as_ref().expect("blackbox_tail");
                assert_eq!(bt.boot_id_hash, boot_id_hash(cur_boot));
                assert_eq!(bt.matched_frames, 3);
                assert_eq!(bt.load_waveform, Some(LoadWaveform::Normal));
                assert!(snap
                    .kernel_cmdline_flags
                    .as_ref()
                    .is_some_and(|c| c.idle_poll));
            } else if path == format!("{expected_root}/raw/live_kernel_tail.log") {
                saw_live_kmsg = true;
            } else if path == format!("{expected_root}/raw/mcelog_tail.log") {
                saw_mcelog = true;
            } else if path == format!("{expected_root}/raw/blackbox_live_tail.ring") {
                saw_live_tail_ring = true;
                let frames = decode_valid_frames_from_bytes(&data);
                assert_eq!(frames.len(), 3);
                assert!(frames
                    .iter()
                    .all(|f| f.boot_id_hash == boot_id_hash(cur_boot)));
            } else if path == format!("{expected_root}/raw/blackbox_full.ring") {
                saw_full_ring = true;
            } else if path == format!("{expected_root}/raw/blackbox_boots.txt") {
                saw_boots = true;
            } else if path == format!("{expected_root}/doctor.json") {
                saw_doctor = true;
                assert!(text.contains("contents not read during bundle"));
                assert!(!text.contains("PSK loaded"));
            } else if path == format!("{expected_root}/api_status.json") {
                saw_api = true;
            } else if path == format!("{expected_root}/config_redacted.toml") {
                saw_config = true;
            } else if path == format!("{expected_root}/providers_redacted/10-live.toml") {
                saw_provider = true;
            }
        }
        assert!(
            saw_live_summary
                && saw_live_report
                && saw_live_kmsg
                && saw_mcelog
                && saw_live_tail_ring
                && saw_full_ring
                && saw_boots
                && saw_doctor
                && saw_api
                && saw_config
                && saw_provider
        );

        // Also verify --live --raw-id preserves hostname while STILL keeping zero PSK leakage
        let out_raw = dir.join("live-raw.tar.gz");
        create_bundle_with_options(
            &cfg,
            &sysfs,
            clock,
            &BundleOptions {
                out_path: Some(out_raw.clone()),
                redact: false,
                auto_collect: false,
                full_ring: false,
                live: true,
                ..BundleOptions::default()
            },
        )
        .expect("live raw-id");
        let raw_gz2 = fs::read(&out_raw).expect("read raw gz");
        let mut archive2 = tar::Archive::new(GzDecoder::new(raw_gz2.as_slice()));
        let mut saw_real_host = false;
        for entry in archive2.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let path = entry.path().expect("path").to_string_lossy().to_string();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).expect("read");
            let text = String::from_utf8_lossy(&data);
            assert!(
                !text.contains(psk_secret),
                "PSK leaked in --live --raw-id: {path}"
            );
            assert!(
                !text.contains("LIVE_SECRET_CANARY"),
                "secret leaked in --live --raw-id: {path}"
            );
            if path.ends_with("/live_report.json") && text.contains("node-sim-live.corp.example") {
                saw_real_host = true;
            }
        }
        assert!(saw_real_host);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_hardening_covers_corrupt_zlib_multiline_toml_override_host_and_oversized_live_ring() {
        let dir = temp_dir("redteam-hardening");
        let sysroot = dir.join("sysroot");
        let state_dir = dir.join("state");
        fs::create_dir_all(sysroot.join("proc/sys/kernel/random")).expect("mkdir proc");
        fs::create_dir_all(&state_dir).expect("mkdir state");
        fs::write(
            sysroot.join("proc/sys/kernel/random/boot_id"),
            "77778888-1111-2222-3333-444455556666\n",
        )
        .expect("boot_id");
        fs::write(
            sysroot.join("proc/sys/kernel/hostname"),
            "live-host-override-check.corp.example\n",
        )
        .expect("hostname");

        // 1. Multi-line TOML secrets (""" and ''') are fully scrubbed while keeping later keys
        let toml_sample = "\
name = \"sim\"
api_key = \"\"\"
LINE1_MULTILINE_SECRET_CANARY
escaped \\\"\\\"\\\" STILL_SECRET_CANARY
LINE2_MULTILINE_SECRET_CANARY
\"\"\"
token = '''
SINGLE_QUOTE_SECRET_CANARY
'''
enabled = true
";
        let scrubbed = scrub_secret_toml_lines(toml_sample);
        assert!(!scrubbed.contains("LINE1_MULTILINE_SECRET_CANARY"));
        assert!(!scrubbed.contains("STILL_SECRET_CANARY"));
        assert!(!scrubbed.contains("LINE2_MULTILINE_SECRET_CANARY"));
        assert!(!scrubbed.contains("SINGLE_QUOTE_SECRET_CANARY"));
        assert!(scrubbed.contains("api_key = \"REDACTED\""));
        assert!(scrubbed.contains("token = \"REDACTED\""));
        assert!(scrubbed.contains("enabled = true"));

        // 2. Fail-closed corrupt .enc.z and > 4 MiB .z omitted & recorded in REDACTION_NOTICE.txt
        //    PLUS hostname_override & live hostname redacted in single-incident mode
        let store = IncidentStore::new(state_dir.clone(), 10);
        let inc_id = store.allocate_incident_id(1_796_560_000, "77778888");
        let rep = make_simple_incident(
            &inc_id,
            1_796_560_000,
            "77778888",
            "stored-host.corp.example",
            "Mentions live-host-override-check and bad override-secret-host",
        );
        let oversized_plain = vec![b'A'; MAX_ZLIB_REDACT_BYTES + 4096];
        let oversized_zlib = zlib_compress(&oversized_plain);
        store
            .save_incident(
                &rep,
                &[
                    (
                        "pstore/dmesg-corrupt.enc.z".to_string(),
                        b"NOT_VALID_ZLIB_CONTAINS_stored-host_SECRET".to_vec(),
                    ),
                    ("pstore/dmesg-huge.z".to_string(), oversized_zlib),
                ],
            )
            .expect("save inc");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            remote_udp: RemoteUdpConfig {
                enabled: true,
                targets: vec!["192.0.2.10:51400".to_string()],
                psk_file: None,
                hostname_override: Some("override-secret-host".to_string()),
                send_every_n_frames: 1,
            },
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_560_100, 0));
        let out_path = dir.join("fail-closed.tar.gz");
        create_bundle_with_options(
            &cfg,
            &sysfs,
            clock.clone(),
            &BundleOptions {
                incident_id: inc_id.clone(),
                out_path: Some(out_path.clone()),
                redact: true,
                auto_collect: false,
                ..BundleOptions::default()
            },
        )
        .expect("single bundle");

        let raw_gz = fs::read(&out_path).expect("read gz");
        let mut archive = tar::Archive::new(GzDecoder::new(raw_gz.as_slice()));
        let mut saw_notice = false;
        for entry in archive.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let path = entry.path().expect("path").to_string_lossy().to_string();
            assert!(
                !path.ends_with("dmesg-corrupt.enc.z"),
                "corrupt .enc.z leaked: {path}"
            );
            assert!(
                !path.ends_with("dmesg-huge.z"),
                "oversized .z leaked: {path}"
            );
            let mut data = Vec::new();
            entry.read_to_end(&mut data).expect("read");
            let text = String::from_utf8_lossy(&data);
            for leak in [
                "stored-host.corp.example",
                "stored-host",
                "live-host-override-check",
                "override-secret-host",
            ] {
                assert!(!text.contains(leak), "'{leak}' leaked into {path}:\n{text}");
            }
            if path.ends_with("/REDACTION_NOTICE.txt") {
                saw_notice = true;
                assert!(text.contains("raw/pstore/dmesg-corrupt.enc.z"));
                assert!(text.contains("raw/pstore/dmesg-huge.z"));
            }
        }
        assert!(
            saw_notice,
            "expected REDACTION_NOTICE.txt listing omitted .z files"
        );

        // 3. Oversized ring (> 16 MiB) in --live mode skips without OOM and records warning
        let big_ring = state_dir.join("blackbox.ring");
        let f = fs::File::create(&big_ring).expect("create big ring");
        f.set_len((MAX_FULL_RING_BUNDLE_BYTES as u64) + 1024)
            .expect("set_len > 16MiB");
        drop(f);
        let live_out = dir.join("live-oversized-ring.tar.gz");
        create_bundle_with_options(
            &cfg,
            &sysfs,
            clock.clone(),
            &BundleOptions {
                out_path: Some(live_out.clone()),
                redact: true,
                auto_collect: false,
                live: true,
                full_ring: false,
                ..BundleOptions::default()
            },
        )
        .expect("live with oversized ring succeeds with warning");
        let live_gz = fs::read(&live_out).expect("read live gz");
        let mut live_arch = tar::Archive::new(GzDecoder::new(live_gz.as_slice()));
        let mut saw_ring_warn = false;
        for entry in live_arch.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let path = entry.path().expect("path").to_string_lossy().to_string();
            if path.ends_with("/live_report.json") {
                let mut data = Vec::new();
                entry.read_to_end(&mut data).expect("read");
                let snap: LiveSnapshotV1 = serde_json::from_slice(&data).expect("parse live");
                assert!(snap.blackbox_tail.is_none());
                if snap
                    .warnings
                    .iter()
                    .any(|w| w.contains("blackbox_ring") && w.contains("16 MiB"))
                {
                    saw_ring_warn = true;
                }
            }
        }
        assert!(
            saw_ring_warn,
            "expected 16 MiB ring warning in live_report.json"
        );

        // 4. Unix-only symlink guards (raw dir symlink, -o symlink target, --raw-id 0o600 mode)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            // --raw-id output must have mode 0o600
            let raw_id_out = dir.join("raw-id-mode.tar.gz");
            create_bundle_with_options(
                &cfg,
                &sysfs,
                clock.clone(),
                &BundleOptions {
                    incident_id: inc_id.clone(),
                    out_path: Some(raw_id_out.clone()),
                    redact: false,
                    auto_collect: false,
                    ..BundleOptions::default()
                },
            )
            .expect("raw-id bundle");
            let mode = fs::symlink_metadata(&raw_id_out)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "--raw-id bundle must be 0600");

            // Symlink at -o target must be rejected
            let sym_target = dir.join("victim.txt");
            fs::write(&sym_target, b"untouched").unwrap();
            let sym_out = dir.join("out-link.tar.gz");
            std::os::unix::fs::symlink(&sym_target, &sym_out).unwrap();
            let sym_err = create_bundle_with_options(
                &cfg,
                &sysfs,
                clock.clone(),
                &BundleOptions {
                    incident_id: inc_id.clone(),
                    out_path: Some(sym_out),
                    redact: true,
                    auto_collect: false,
                    ..BundleOptions::default()
                },
            )
            .expect_err("symlink -o must be rejected");
            assert!(sym_err.contains("symlink"));
            assert_eq!(fs::read(&sym_target).unwrap(), b"untouched");

            // Symlinked incidents/<id>/raw directory must be rejected
            let inc_raw = state_dir.join("incidents").join(&inc_id).join("raw");
            fs::remove_dir_all(&inc_raw).unwrap();
            let secret_dir = dir.join("etc_secret");
            fs::create_dir_all(&secret_dir).unwrap();
            fs::write(secret_dir.join("remote-udp.psk"), b"PSK_CANARY").unwrap();
            std::os::unix::fs::symlink(&secret_dir, &inc_raw).unwrap();
            let raw_sym_err = create_bundle_with_options(
                &cfg,
                &sysfs,
                clock,
                &BundleOptions {
                    incident_id: inc_id,
                    out_path: Some(dir.join("raw-dir-sym.tar.gz")),
                    redact: true,
                    auto_collect: false,
                    ..BundleOptions::default()
                },
            )
            .expect_err("symlink raw dir must be rejected");
            assert!(raw_sym_err.contains("symlink"));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn redaction_preserves_schema_consts_for_short_colliding_hostnames_and_scrubs_wtmp_recent_json()
    {
        // 1-char bare hostname must not be treated as a global substring redaction token.
        assert!(!is_redactable_hostname("a"));
        assert!(!is_redactable_hostname(""));
        assert!(!is_redactable_hostname("localhost"));
        assert!(is_redactable_hostname("P1"));
        assert!(is_redactable_hostname("ok"));

        // Short colliding hostnames ("P1", "ok", "grab") MUST NOT corrupt structural schema keys!
        let mut manifest_val = json!({
            "schema_version": 1,
            "hwbox_version": "0.6.0",
            "mode": "unified_grab",
            "host_hostname": "grab",
            "priority": "P1",
            "category": "memory_ecc_ue",
            "status": "ok",
            "relative_dir": "incidents/20261206T000000Z-0000-11223344",
            "summary": "Fault on host grab with P1 alert ok",
            "hardware_health": {
                "ecc": "ok",
                "nvme": "ok",
                "pcie_aer": "ok",
                "psu": "ok"
            },
            "details": {
                "nvme": {
                    "serial": "SN-NVME-1234",
                    "note": "host grab device"
                }
            }
        });
        let ctx = RedactionContext::from_multiple(
            &[&manifest_val],
            &["P1".to_string(), "ok".to_string(), "grab".to_string()],
            &[],
        );
        redact_json_recursive(&mut manifest_val, &ctx);

        assert_eq!(manifest_val["mode"], "unified_grab");
        assert_eq!(manifest_val["priority"], "P1");
        assert_eq!(manifest_val["category"], "memory_ecc_ue");
        assert_eq!(manifest_val["status"], "ok");
        assert_eq!(manifest_val["hardware_health"]["ecc"], "ok");
        assert_eq!(manifest_val["hardware_health"]["nvme"], "ok");
        assert_eq!(manifest_val["hardware_health"]["pcie_aer"], "ok");
        assert_eq!(manifest_val["hardware_health"]["psu"], "ok");
        // Free-form text and nested serials are still scrubbed.
        assert!(!manifest_val["summary"].as_str().unwrap().contains("grab"));
        assert_eq!(manifest_val["details"]["nvme"]["serial"], "REDACTED");
        assert!(!manifest_val["details"]["nvme"]["note"]
            .as_str()
            .unwrap()
            .contains("grab"));

        // P1-4: redact_raw_artifact scrubs non-lifecycle ut_user & ut_host in wtmp_recent.json.
        let wtmp_json = serde_json::to_vec(&json!([
            {
                "ut_type": 7,
                "ut_pid": 999,
                "ut_line": "pts/1",
                "ut_user": "alice_ssh",
                "ut_host": "192.0.2.88",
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
        let redacted_wtmp =
            redact_raw_artifact("wtmp_recent.json", &wtmp_json, &ctx).expect("redacted wtmp json");
        let parsed: Value = serde_json::from_slice(&redacted_wtmp).expect("valid json");
        assert_eq!(parsed[0]["ut_user"], "REDACTED-USER");
        assert_eq!(parsed[0]["ut_host"], "REDACTED-HOST");
        assert_eq!(parsed[1]["ut_user"], "reboot");
    }

    #[test]
    fn redact_net_raw_artifacts_and_custom_notice_header() {
        let ctx = RedactionContext::from_multiple(&[], &["node-alpha".to_string()], &[]);
        for ext in ["md", "csv", "html"] {
            let input = b"node-alpha src=192.0.2.55 fe80::1%eth0 mac=aa:bb:cc:dd:ee:ff\n";
            let out =
                redact_raw_artifact_with_net(&format!("report.{ext}"), input, true, true, &ctx)
                    .expect("redacted text artifact");
            let text = String::from_utf8(out).expect("utf8");
            assert_eq!(
                text,
                "REDACTED-HOST src=REDACTED-IP REDACTED-IP mac=REDACTED-MAC\n"
            );
        }

        // JSON raw artifact under redact_net preserves protected keys like pcie_bdf/sha256/kernel.
        let raw_json = serde_json::to_vec(&json!({
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "pcie_bdf": "0000:01:00.0",
            "first_seen_at": "2026-12-22T09:40:51Z",
            "kernel": "4.18.0-553.el8_10.x86_64",
            "note": "node-alpha peer 203.0.113.9:51400"
        }))
        .unwrap();
        let redacted_json =
            redact_raw_artifact_with_net("extra.json", &raw_json, false, true, &ctx)
                .expect("redacted json");
        let parsed: Value = serde_json::from_slice(&redacted_json).expect("valid json");
        assert_eq!(parsed["pcie_bdf"], "0000:01:00.0");
        assert_eq!(parsed["kernel"], "4.18.0-553.el8_10.x86_64");
        assert_eq!(parsed["note"], "node-alpha peer REDACTED-IP:51400");

        // Zlib-compressed raw log is scrubbed under redact_net.
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"mac=0c:42:a1:12:34:56 ip=198.51.100.8\n")
            .unwrap();
        let compressed = enc.finish().unwrap();
        let out_z =
            redact_raw_artifact_with_net("pstore/dmesg-1.enc.z", &compressed, false, true, &ctx)
                .expect("redacted zlib");
        let mut dec = ZlibDecoder::new(out_z.as_slice());
        let mut dec_text = String::new();
        dec.read_to_string(&mut dec_text).unwrap();
        assert_eq!(dec_text, "mac=REDACTED-MAC ip=REDACTED-IP\n");

        // Custom vs default redaction notice headers & path redaction.
        let omitted = vec!["raw/node-alpha-192.0.2.10-corrupt.enc.z".to_string()];
        let default_notice = format_redaction_notice(None, &omitted, true, true, &ctx);
        assert!(default_notice.starts_with("hwbox bundle --redact "));
        assert!(default_notice.contains("raw/REDACTED-HOST-REDACTED-IP-corrupt.enc.z"));
        let net_only_notice = format_redaction_notice(None, &omitted, false, true, &ctx);
        assert!(net_only_notice.starts_with("hwbox bundle --redact-net "));
        assert!(net_only_notice.contains("raw/node-alpha-REDACTED-IP-corrupt.enc.z"));
        let grab_notice = format_redaction_notice(
            Some("hwbox grab --redact omitted:"),
            &omitted,
            true,
            true,
            &ctx,
        );
        assert!(grab_notice.starts_with(
            "hwbox grab --redact omitted:\n- raw/REDACTED-HOST-REDACTED-IP-corrupt.enc.z\n"
        ));
        assert!(!grab_notice.contains("hwbox bundle --redact"));

        // Non-dmesg/console pstore text files (e.g. pmsg-ramoops-0) are scrubbed by both flags.
        let pmsg = b"pmsg from 192.0.2.99 mac bc:bf:2e:11:22:33 host node-alpha\n";
        let scrubbed_pmsg =
            redact_raw_artifact_with_net("pstore/pmsg-ramoops-0", pmsg, true, true, &ctx)
                .expect("pmsg scrubbed");
        let pmsg_txt = String::from_utf8(scrubbed_pmsg).unwrap();
        assert_eq!(
            pmsg_txt,
            "pmsg from REDACTED-IP mac REDACTED-MAC host REDACTED-HOST\n"
        );
        // Binary pstore payload containing NUL bytes is not misclassified as lossy UTF-8 text.
        assert_eq!(
            redact_raw_artifact_with_net(
                "pstore/raw-blob-0",
                b"\x00\x01\x02binary",
                true,
                true,
                &ctx
            ),
            Some(b"\x00\x01\x02binary".to_vec())
        );
    }

    #[test]
    fn parse_bundle_args_supports_redact_net() {
        let args = vec![
            "--live".to_string(),
            "--redact-net".to_string(),
            "--no-collect".to_string(),
        ];
        let parsed = parse_bundle_args(&args)
            .expect("parse ok")
            .expect("some parsed args");
        assert!(parsed.live);
        assert!(parsed.redact);
        assert!(parsed.redact_net);
        assert!(parsed.no_collect);
    }
}
