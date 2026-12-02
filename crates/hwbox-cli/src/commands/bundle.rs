//! `hwbox bundle` subcommand: deterministic `.tar.gz` support archive with optional redaction.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::{Compression, GzBuilder};
use hwbox_decode::smbios::parse_smbios_dmi;
use hwbox_os::fs_atomic::write_file_atomic;
use serde_json::Value;

use crate::config::HwboxConfig;
use crate::store::IncidentStore;

const MAX_ZLIB_REDACT_BYTES: usize = 4 * 1024 * 1024;
const SENTINEL_HOST: &str = "\u{E000}";
const SENTINEL_SERIAL: &str = "\u{E001}";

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
    let mut redact = false;
    let mut state_dir: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            println!(
                "Usage: hwbox bundle [latest|<incident_id>] -o <out.tar.gz> [--redact] [--state-dir DIR] [--config PATH]"
            );
            return 0;
        }
        if arg == "--redact" {
            redact = true;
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

    let Some(output) = out_path else {
        eprintln!("error: bundle requires -o <out.tar.gz>");
        return 1;
    };

    let cfg = match HwboxConfig::load(config_path.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to load config: {e}");
            return 1;
        }
    };
    let effective_state = state_dir.unwrap_or(cfg.state_dir);
    let store = IncidentStore::new(effective_state, cfg.retention_max_incidents);

    match create_bundle(&store, &target, &output, redact) {
        Ok(incident_id) => {
            println!(
                "bundle created: {} (incident={}, redact={redact})",
                output.display(),
                incident_id
            );
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

/// Build a deterministic `.tar.gz` bundle containing `<incident_id>/report.json` and `raw/*`.
pub fn create_bundle(
    store: &IncidentStore,
    id_or_latest: &str,
    out_path: &Path,
    redact: bool,
) -> Result<String, String> {
    let inc_dir = store.incident_dir(id_or_latest)?;
    let incident_id = inc_dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "invalid incident directory name".to_string())?
        .to_string();

    let report_path = inc_dir.join("report.json");
    let report_text = fs::read_to_string(&report_path)
        .map_err(|e| format!("failed to read {}: {e}", report_path.display()))?;
    let mut report_val: Value = serde_json::from_str(&report_text)
        .map_err(|e| format!("failed to parse {}: {e}", report_path.display()))?;

    let original_hostname = report_val
        .pointer("/host/hostname")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_default();

    let raw_dir = inc_dir.join("raw");
    let mut raw_paths = Vec::new();
    if raw_dir.is_dir() {
        collect_files_sorted(&raw_dir, &raw_dir, &mut raw_paths)?;
    }

    // Before redacting, also harvest any hardware serials from raw DMI / NVMe Identify binaries
    // so text summaries and logs cannot leak them even if absent from event detail fields.
    let mut extra_serials = Vec::new();
    if redact {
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

    let report_bytes = if redact {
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

    let mut omitted_raw_paths: Vec<String> = Vec::new();
    for (rel_slash, full_path) in raw_paths {
        if redact && is_binary_serial_artifact(&rel_slash) {
            omitted_raw_paths.push(format!("raw/{rel_slash}"));
            continue;
        }
        let mut data = fs::read(&full_path)
            .map_err(|e| format!("failed to read raw file {}: {e}", full_path.display()))?;
        if redact {
            data = redact_raw_artifact(&rel_slash, &data, &redact_ctx);
        }
        entries.push((format!("{incident_id}/raw/{rel_slash}"), data));
    }

    if redact && !omitted_raw_paths.is_empty() {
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
    write_file_atomic(out_path, &archive_bytes)
        .map_err(|e| format!("failed to write bundle {}: {e}", out_path.display()))?;

    Ok(incident_id)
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
            },
            bmc_clock: BmcClockInfo::default(),
            silent_reset_summary: None,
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
        assert!(saw_report && saw_pstore_plain && saw_pstore_zlib && saw_notice);

        let _ = fs::remove_dir_all(&dir);
    }
}
