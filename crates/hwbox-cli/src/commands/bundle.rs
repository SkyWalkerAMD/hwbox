//! `hwbox bundle` subcommand: self-contained deterministic `.tar.gz` support archive
//! with safe-by-default redaction, minimalist zero-arg defaults, and strict zero-PSK guarantee.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::{Compression, GzBuilder};
use hwbox_decode::smbios::parse_smbios_dmi;
use hwbox_os::fs_atomic::write_file_atomic;
use hwbox_os::sysfs::RealSysfs;
use hwbox_os::{Clock, MockClock, SystemClock};
use hwbox_proto::hash::sha256_hex;
use hwbox_proto::report::IncidentReport;
use serde_json::Value;

use crate::commands::api::handle_status_with_clock;
use crate::commands::collect::{read_boot_id, run_collect_with, CollectOutcome};
use crate::commands::doctor::run_doctor_no_secret_read;
use crate::commands::triage::{render_triage_report, TriageContext};
use crate::config::{discover_all_dropin_providers, HwboxConfig};
use crate::store::IncidentStore;

const MAX_ZLIB_REDACT_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROVIDER_TOML_BUNDLE_BYTES: u64 = 64 * 1024;
const SENTINEL_HOST: &str = "\u{E000}";
const SENTINEL_SERIAL: &str = "\u{E001}";

/// Options for `create_bundle_with_options`.
#[derive(Debug, Clone)]
pub struct BundleOptions {
    pub incident_id: String,
    pub out_path: Option<PathBuf>,
    pub redact: bool,
    pub auto_collect: bool,
}

impl Default for BundleOptions {
    fn default() -> Self {
        Self {
            incident_id: "latest".to_string(),
            out_path: None,
            redact: true,
            auto_collect: true,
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
}

/// Collected sensitive strings (hostnames and hardware serial numbers) to scrub under `--redact`.
#[derive(Debug, Clone, Default)]
struct RedactionContext {
    hostnames: Vec<String>,
    serials: Vec<String>,
}

impl RedactionContext {
    fn from_report_and_extra(
        report: &Value,
        original_hostname: &str,
        extra_serials: &[String],
    ) -> Self {
        let mut host_set: BTreeSet<String> = BTreeSet::new();
        let trimmed_host = original_hostname.trim();
        if is_redactable_hostname(trimmed_host) {
            host_set.insert(trimmed_host.to_string());
            if let Some((short, _rest)) = trimmed_host.split_once('.') {
                if short.len() >= 2 && is_redactable_hostname(short) {
                    host_set.insert(short.to_string());
                }
            }
        }

        let mut serial_set: BTreeSet<String> = BTreeSet::new();
        collect_serials_from_json(report, &mut serial_set);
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
    fn scrub_text(&self, input: &str) -> String {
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

pub fn run(args: &[String]) -> i32 {
    let mut target = "latest".to_string();
    let mut target_set = false;
    let mut out_path: Option<PathBuf> = None;
    let mut redact_flag = false;
    let mut raw_id_flag = false;
    let mut no_collect = false;
    let mut state_dir: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            println!(
                "Usage: hwbox bundle [latest|<incident_id>] [-o <out.tar.gz>] [--redact | --raw-id]\n\
                 \x20                   [--no-collect] [--state-dir DIR] [--config PATH]"
            );
            return 0;
        }
        if arg == "--redact" {
            redact_flag = true;
        } else if arg == "--raw-id" {
            raw_id_flag = true;
        } else if arg == "--no-collect" {
            no_collect = true;
        } else if let Some(val) = arg.strip_prefix("--output=") {
            out_path = Some(PathBuf::from(val));
        } else if arg == "-o" || arg == "--output" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: {arg} requires <out.tar.gz>");
                return 1;
            };
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--state-dir=") {
            state_dir = Some(PathBuf::from(val));
        } else if arg == "--state-dir" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --state-dir requires <DIR>");
                return 1;
            };
            state_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--config=") {
            config_path = Some(PathBuf::from(val));
        } else if arg == "--config" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --config requires <PATH>");
                return 1;
            };
            config_path = Some(PathBuf::from(val));
        } else if arg.starts_with('-') {
            eprintln!("error: unknown option '{arg}' for bundle");
            return 1;
        } else if !target_set {
            target = arg.to_string();
            target_set = true;
        } else {
            eprintln!("error: unexpected positional argument '{arg}'");
            return 1;
        }
        i += 1;
    }

    if redact_flag && raw_id_flag {
        eprintln!("error: --redact and --raw-id are mutually exclusive");
        return 1;
    }

    let mut cfg = match HwboxConfig::load(config_path.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to load config: {e}");
            return 1;
        }
    };
    if let Some(dir) = state_dir {
        cfg.state_dir = dir;
    }

    let opts = BundleOptions {
        incident_id: target,
        out_path,
        redact: !raw_id_flag,
        auto_collect: !no_collect && !target_set,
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
    println!(
        "bundle created: {display_path} (incident={}, redact={})",
        res.incident_id, res.redact
    );
    println!("  size:    {} bytes", res.size_bytes);
    println!("  sha256:  {}", res.sha256_hex);
    println!(
        "  inspect: tar -tzf '{display_path}' && tar -xOzf '{display_path}' '{}/SUMMARY.txt'",
        res.incident_id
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
    };
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let res = create_bundle_with_options(&cfg, &sysfs, clock, &opts)?;
    Ok(res.incident_id)
}

/// Build a self-contained deterministic `.tar.gz` support archive containing:
/// `SUMMARY.txt`, `report.json`, `raw/*`, `doctor.json`, `api_status.json`,
/// `config_redacted.toml`, and `providers_redacted/*.toml` — with ZERO PSK leakage under ALL flags.
pub fn create_bundle_with_options(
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

    let inc_dir = store.incident_dir(&opts.incident_id)?;
    let incident_id = inc_dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "invalid incident directory name".to_string())?
        .to_string();

    let report_path = inc_dir.join("report.json");
    let report_text = fs::read_to_string(&report_path)
        .map_err(|e| format!("failed to read {}: {e}", report_path.display()))?;
    let report_typed: IncidentReport = serde_json::from_str(&report_text)
        .map_err(|e| format!("failed to parse {}: {e}", report_path.display()))?;
    let mut report_val: Value = serde_json::from_str(&report_text)
        .map_err(|e| format!("failed to parse {}: {e}", report_path.display()))?;

    let original_hostname = report_typed.host.hostname.clone();

    let raw_dir = inc_dir.join("raw");
    let mut raw_paths = Vec::new();
    if raw_dir.is_dir() {
        collect_files_sorted(&raw_dir, &raw_dir, &mut raw_paths)?;
    }

    // Before redacting, harvest any hardware serials from raw DMI / NVMe Identify binaries
    // so text summaries, configs, and logs cannot leak them even if absent from event details.
    let mut extra_serials = Vec::new();
    if opts.redact {
        for (rel_slash, full_path) in &raw_paths {
            if is_binary_serial_artifact(rel_slash) {
                if let Ok(bytes) = fs::read(full_path) {
                    harvest_serials_from_raw_binary(rel_slash, &bytes, &mut extra_serials);
                }
            }
        }
    }

    let redact_ctx =
        RedactionContext::from_report_and_extra(&report_val, &original_hostname, &extra_serials);

    // 1. report.json
    let report_bytes = if opts.redact {
        redact_report_json_with_ctx(&mut report_val, &redact_ctx);
        let mut bytes = serde_json::to_vec_pretty(&report_val)
            .map_err(|e| format!("failed to serialize redacted report: {e}"))?;
        bytes.push(b'\n');
        bytes
    } else {
        report_text.into_bytes()
    };

    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    entries.push((format!("{incident_id}/report.json"), report_bytes));

    // 2. doctor.json (strictly zero-subprocess AND zero-secret-read: never opens psk_file)
    let doc_report = run_doctor_no_secret_read(cfg, sysfs);
    let mut doc_val = serde_json::to_value(&doc_report)
        .map_err(|e| format!("failed to serialize doctor report: {e}"))?;
    if opts.redact {
        redact_json_recursive(&mut doc_val, &redact_ctx);
    }
    let mut doc_bytes = serde_json::to_vec_pretty(&doc_val)
        .map_err(|e| format!("failed to format doctor.json: {e}"))?;
    doc_bytes.push(b'\n');
    entries.push((format!("{incident_id}/doctor.json"), doc_bytes));

    // 3. api_status.json (deterministic clock anchored to report.created_at_s)
    let status_clock = MockClock::from_secs(report_typed.created_at_s, 0);
    let (api_env, _rc) = handle_status_with_clock(&store, &status_clock, None);
    let mut api_val = serde_json::to_value(&api_env)
        .map_err(|e| format!("failed to serialize api_status.json: {e}"))?;
    if opts.redact {
        redact_json_recursive(&mut api_val, &redact_ctx);
    }
    let mut api_bytes = serde_json::to_vec_pretty(&api_val)
        .map_err(|e| format!("failed to format api_status.json: {e}"))?;
    api_bytes.push(b'\n');
    entries.push((format!("{incident_id}/api_status.json"), api_bytes));

    // 4. SUMMARY.txt (rendered 6-block triage report)
    let summary_raw = render_triage_report(&TriageContext {
        report: &report_typed,
        inc_dir: Some(&inc_dir),
        state_dir: store.state_dir(),
        doctor_report: &doc_report,
        show_frames: Some(15),
    });
    let summary_text = if opts.redact {
        redact_text_lines(&summary_raw, &redact_ctx)
    } else {
        summary_raw
    };
    entries.push((
        format!("{incident_id}/SUMMARY.txt"),
        summary_text.into_bytes(),
    ));

    // 5. config_redacted.toml (ABSOLUTE ZERO-PSK RULE: NEVER reads or embeds psk_file contents!)
    let config_toml = render_sanitized_config_toml(cfg, opts.redact, &redact_ctx);
    entries.push((
        format!("{incident_id}/config_redacted.toml"),
        config_toml.into_bytes(),
    ));

    // 6. providers_redacted/*.toml (NEVER reads psk_file; scrubs secrets always & host/serial under --redact)
    for (fname, content) in collect_sanitized_provider_tomls(cfg, opts.redact, &redact_ctx) {
        entries.push((
            format!("{incident_id}/providers_redacted/{fname}"),
            content.into_bytes(),
        ));
    }

    // 7. raw/* (preserving all existing redaction & binary serial omission rules)
    let mut omitted_raw_paths: Vec<String> = Vec::new();
    for (rel_slash, full_path) in raw_paths {
        if opts.redact && is_binary_serial_artifact(&rel_slash) {
            omitted_raw_paths.push(format!("raw/{rel_slash}"));
            continue;
        }
        let mut data = fs::read(&full_path)
            .map_err(|e| format!("failed to read raw file {}: {e}", full_path.display()))?;
        if opts.redact {
            data = redact_raw_artifact(&rel_slash, &data, &redact_ctx);
        }
        entries.push((format!("{incident_id}/raw/{rel_slash}"), data));
    }

    if opts.redact && !omitted_raw_paths.is_empty() {
        omitted_raw_paths.sort();
        let mut notice = String::from(
            "hwbox bundle --redact omitted raw binary artifacts that embed plaintext hardware serial numbers:\n",
        );
        for p in &omitted_raw_paths {
            notice.push_str("- ");
            notice.push_str(p);
            notice.push('\n');
        }
        entries.push((
            format!("{incident_id}/REDACTION_NOTICE.txt"),
            notice.into_bytes(),
        ));
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let gz_encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(3)
        .write(Vec::new(), Compression::default());
    let mut tar_builder = tar::Builder::new(gz_encoder);

    for (archive_path, payload) in entries {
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
    let archive_bytes = gz_encoder
        .finish()
        .map_err(|e| format!("failed to finalize gzip stream: {e}"))?;

    let digest = sha256_hex(&archive_bytes);
    let size_bytes = archive_bytes.len() as u64;
    let final_path = write_bundle_archive(
        &archive_bytes,
        opts.out_path.as_deref(),
        &original_hostname,
        &incident_id,
        opts.redact,
    )?;

    Ok(BundleResult {
        incident_id,
        out_path: final_path,
        size_bytes,
        sha256_hex: digest,
        redact: opts.redact,
    })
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

fn write_bundle_archive(
    archive_bytes: &[u8],
    explicit_out: Option<&Path>,
    hostname: &str,
    incident_id: &str,
    redact: bool,
) -> Result<PathBuf, String> {
    if let Some(out_path) = explicit_out {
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
        write_file_atomic(out_path, archive_bytes)
            .map_err(|e| format!("failed to write bundle {}: {e}", out_path.display()))?;
        return Ok(out_path.to_path_buf());
    }

    let filename = default_bundle_filename(hostname, incident_id, redact);

    if let Ok(cwd) = std::env::current_dir() {
        let candidate = cwd.join(&filename);
        if write_file_atomic(&candidate, archive_bytes).is_ok() {
            return Ok(candidate);
        }
    }

    let fallback = default_fallback_temp_dir().join(&filename);
    write_file_atomic(&fallback, archive_bytes).map_err(|e| {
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

fn sanitize_filename_component(raw: &str) -> String {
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
fn render_sanitized_config_toml(cfg: &HwboxConfig, redact: bool, ctx: &RedactionContext) -> String {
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

    let mut out = String::from(
        "# Sanitized hwbox effective configuration (PSK/secret contents are NEVER bundled)\n",
    );
    out.push_str(&body);
    if !out.ends_with('\n') {
        out.push('\n');
    }

    if let Some(ref p) = psk_path {
        let meta_desc = describe_psk_metadata_without_reading(p);
        let path_disp = if redact {
            ctx.scrub_text(&p.to_string_lossy())
        } else {
            p.to_string_lossy().to_string()
        };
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
        let Ok(raw) = fs::read_to_string(&item.path) else {
            continue;
        };
        let mut clean = scrub_secret_toml_lines(&raw);
        if redact {
            clean = redact_text_lines(&clean, ctx);
        }
        if !clean.ends_with('\n') {
            clean.push('\n');
        }
        out.push((item.filename, clean));
    }
    out
}

fn scrub_secret_toml_lines(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for chunk in text.split_inclusive('\n') {
        let (line, nl) = match chunk.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (chunk, ""),
        };
        let trimmed = line.trim_start();
        if !trimmed.starts_with('#') {
            if let Some((lhs, _rhs)) = line.split_once('=') {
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

fn redact_json_recursive(value: &mut Value, ctx: &RedactionContext) {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let lower = k.to_ascii_lowercase();
                if (is_serial_key(&lower) && !v.is_null()) || lower == "hostname" {
                    *v = Value::String("REDACTED".to_string());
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
    !hostname.is_empty()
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

fn redact_raw_artifact(rel_path: &str, data: &[u8], ctx: &RedactionContext) -> Vec<u8> {
    let lower = rel_path.to_ascii_lowercase();
    let is_pstore_text =
        lower.contains("pstore/") && (lower.contains("dmesg-") || lower.contains("console-"));
    let is_plain_text = lower.ends_with(".log")
        || lower.ends_with(".txt")
        || lower.ends_with(".json")
        || lower.ends_with(".toml")
        || (is_pstore_text && !lower.ends_with(".z"));

    if is_plain_text {
        let text = String::from_utf8_lossy(data);
        return redact_text_lines(&text, ctx).into_bytes();
    }

    if is_pstore_text && (lower.ends_with(".enc.z") || lower.ends_with(".z")) {
        let mut decoder = ZlibDecoder::new(data).take((MAX_ZLIB_REDACT_BYTES as u64) + 1);
        let mut decompressed = Vec::new();
        if decoder.read_to_end(&mut decompressed).is_ok()
            && decompressed.len() <= MAX_ZLIB_REDACT_BYTES
        {
            let text = String::from_utf8_lossy(&decompressed);
            let redacted = redact_text_lines(&text, ctx);
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            if enc.write_all(redacted.as_bytes()).is_ok() {
                if let Ok(recompressed) = enc.finish() {
                    return recompressed;
                }
            }
        }
    }

    data.to_vec()
}

fn redact_text_lines(text: &str, ctx: &RedactionContext) -> String {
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
}
