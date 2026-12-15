//! Immutable incident directory store with `boot_id` dedup and FIFO retention quota.

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use hwbox_os::fs_atomic::write_file_atomic;
use hwbox_os::read_regular_file_bounded;
use hwbox_proto::report::IncidentReport;

/// Hard upper bound (4 MiB) for reading any stored incident `report.json`.
pub const MAX_INCIDENT_REPORT_BYTES: usize = 4 * 1024 * 1024;

/// Persistent incident store rooted at `state_dir`.
///
/// Layout:
/// - `<state_dir>/last_boot_id`
/// - `<state_dir>/last_sel_record_id`
/// - `<state_dir>/incidents/<incident_id>/report.json`
/// - `<state_dir>/incidents/<incident_id>/raw/<rel_path>`
#[derive(Debug, Clone)]
pub struct IncidentStore {
    state_dir: PathBuf,
    max_incidents: usize,
}

impl IncidentStore {
    pub fn new(state_dir: PathBuf, max_incidents: usize) -> Self {
        Self {
            state_dir,
            max_incidents,
        }
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn incidents_dir(&self) -> PathBuf {
        self.state_dir.join("incidents")
    }

    pub fn read_last_boot_id(&self) -> Option<String> {
        let path = self.state_dir.join("last_boot_id");
        let raw = fs::read_to_string(path).ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    pub fn write_last_boot_id(&self, boot_id: &str) -> Result<(), String> {
        fs::create_dir_all(&self.state_dir).map_err(|e| {
            format!(
                "failed to create state dir {}: {e}",
                self.state_dir.display()
            )
        })?;
        let path = self.state_dir.join("last_boot_id");
        let payload = format!("{}\n", boot_id.trim());
        write_file_atomic(&path, payload.as_bytes())
            .map_err(|e| format!("failed to write last_boot_id: {e}"))
    }

    pub fn read_prev_boot_id(&self) -> Option<String> {
        let path = self.state_dir.join("prev_boot_id");
        let raw = fs::read_to_string(path).ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    pub fn write_prev_boot_id(&self, boot_id: &str) -> Result<(), String> {
        fs::create_dir_all(&self.state_dir).map_err(|e| {
            format!(
                "failed to create state dir {}: {e}",
                self.state_dir.display()
            )
        })?;
        let path = self.state_dir.join("prev_boot_id");
        let payload = format!("{}\n", boot_id.trim());
        write_file_atomic(&path, payload.as_bytes())
            .map_err(|e| format!("failed to write prev_boot_id: {e}"))
    }

    /// Resolve the most recent distinct previous `boot_id` (`!= current_boot_id`) across
    /// persisted `prev_boot_id`, `last_boot_id`, and stored incident history so same-boot
    /// `collect --force` never overwrites `prev_boot_id` with `current_boot_id`.
    pub fn resolve_prev_distinct_boot_id(&self, current_boot_id: &str) -> Option<String> {
        let cur = current_boot_id.trim();
        if let Some(prev) = self.read_prev_boot_id() {
            if prev != cur {
                return Some(prev);
            }
        }
        if let Some(last) = self.read_last_boot_id() {
            if last != cur {
                return Some(last);
            }
        }
        if let Ok(ids) = self.list_incidents() {
            for id in ids {
                if let Ok(Some(report)) = self.try_load_incident(&id) {
                    if !report.boot_id.is_empty() && report.boot_id != cur {
                        return Some(report.boot_id);
                    }
                    if let Some(prev) = report.prev_boot_id {
                        if !prev.is_empty() && prev != cur {
                            return Some(prev);
                        }
                    }
                }
            }
        }
        None
    }

    pub fn read_last_sel_record_id(&self) -> Option<u16> {
        let path = self.state_dir.join("last_sel_record_id");
        let raw = fs::read_to_string(path).ok()?;
        let trimmed = raw.trim();
        if let Some(hex) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            u16::from_str_radix(hex, 16).ok()
        } else {
            trimmed.parse::<u16>().ok()
        }
    }

    pub fn write_last_sel_record_id(&self, id: u16) -> Result<(), String> {
        fs::create_dir_all(&self.state_dir).map_err(|e| {
            format!(
                "failed to create state dir {}: {e}",
                self.state_dir.display()
            )
        })?;
        let path = self.state_dir.join("last_sel_record_id");
        let payload = format!("{id}\n");
        write_file_atomic(&path, payload.as_bytes())
            .map_err(|e| format!("failed to write last_sel_record_id: {e}"))
    }

    /// Allocate a strictly chronologically ordered, collision-free incident ID:
    /// `YYYYMMDDTHHMMSSZ-NNNN-<short_boot>`.
    ///
    /// Multiple rapid incidents within the same second receive monotonically increasing
    /// zero-padded counters (`0000`, `0001`, ..., `0054`) so lexicographical directory
    /// ordering always matches creation order.
    pub fn allocate_incident_id(&self, created_at_s: i64, boot_id: &str) -> String {
        let ts = format_utc_timestamp(created_at_s);
        let short_boot = sanitize_short_boot_id(boot_id);
        let prefix = format!("{ts}-");

        let mut next_counter: u32 = 0;
        let incidents_root = self.incidents_dir();
        if let Ok(entries) = fs::read_dir(&incidents_root) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if let Some(rest) = name.strip_prefix(&prefix) {
                        let seq_part = rest.split('-').next().unwrap_or("");
                        if let Ok(seq) = seq_part.parse::<u32>() {
                            if seq >= next_counter {
                                next_counter = seq.saturating_add(1);
                            }
                        } else if next_counter == 0 {
                            next_counter = 1;
                        }
                    }
                }
            }
        }

        loop {
            let candidate = format!("{ts}-{next_counter:04}-{short_boot}");
            if !incidents_root.join(&candidate).exists() {
                return candidate;
            }
            next_counter = next_counter.saturating_add(1);
        }
    }

    /// Persist an incident report and optional raw evidence files, then enforce FIFO quota.
    pub fn save_incident(
        &self,
        report: &IncidentReport,
        raw_files: &[(String, Vec<u8>)],
    ) -> Result<PathBuf, String> {
        validate_incident_id(&report.incident_id)?;

        // Pre-validate every raw file relative path before touching disk.
        let mut validated_raws = Vec::with_capacity(raw_files.len());
        for (rel, data) in raw_files {
            let safe_rel = validate_raw_rel_path(rel)?;
            validated_raws.push((safe_rel, data));
        }

        let incidents_root = self.incidents_dir();
        let dir = incidents_root.join(&report.incident_id);
        fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create incident dir {}: {e}", dir.display()))?;

        if !validated_raws.is_empty() {
            let raw_root = dir.join("raw");
            for (safe_rel, data) in validated_raws {
                let target = raw_root.join(&safe_rel);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        format!("failed to create raw dir {}: {e}", parent.display())
                    })?;
                }
                write_file_atomic(&target, data)
                    .map_err(|e| format!("failed to write raw file {}: {e}", target.display()))?;
            }
        }

        let mut report_bytes = serde_json::to_vec_pretty(report)
            .map_err(|e| format!("failed to serialize incident report: {e}"))?;
        report_bytes.push(b'\n');

        let report_path = dir.join("report.json");
        write_file_atomic(&report_path, &report_bytes)
            .map_err(|e| format!("failed to write {}: {e}", report_path.display()))?;

        self.enforce_fifo_quota()?;
        Ok(dir)
    }

    /// List stored incident IDs sorted newest-first.
    pub fn list_incidents(&self) -> Result<Vec<String>, String> {
        let mut ids = self.list_incidents_asc()?;
        ids.reverse();
        Ok(ids)
    }

    /// Resolve an incident directory by exact ID or `"latest"`.
    pub fn incident_dir(&self, id_or_latest: &str) -> Result<PathBuf, String> {
        match self.try_incident_dir(id_or_latest)? {
            Some(path) => Ok(path),
            None => Err(format!("incident not found: {id_or_latest}")),
        }
    }

    /// Resolve an incident directory, returning `Ok(None)` when absent.
    pub fn try_incident_dir(&self, id_or_latest: &str) -> Result<Option<PathBuf>, String> {
        if id_or_latest != "latest" {
            validate_incident_id(id_or_latest)?;
        }
        let incidents_root = self.incidents_dir();
        match fs::symlink_metadata(&incidents_root) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "refusing to follow symlink incidents dir {}",
                    incidents_root.display()
                ));
            }
            Ok(meta) if !meta.file_type().is_dir() => return Ok(None),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format_io_error(
                    &format!("failed to stat incidents dir {}", incidents_root.display()),
                    &e,
                ));
            }
            Ok(_) => {}
        }

        if id_or_latest == "latest" {
            let ids = self.list_incidents()?;
            return Ok(ids.first().map(|id| incidents_root.join(id)));
        }
        let dir = incidents_root.join(id_or_latest);
        match fs::symlink_metadata(&dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "refusing to follow symlink incident dir {}",
                    dir.display()
                ));
            }
            Ok(meta) if !meta.file_type().is_dir() => return Ok(None),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format_io_error(
                    &format!("failed to stat incident dir {}", dir.display()),
                    &e,
                ));
            }
            Ok(_) => {}
        }

        let report_path = dir.join("report.json");
        match fs::symlink_metadata(&report_path) {
            Ok(meta) if meta.file_type().is_symlink() => Err(format!(
                "refusing to follow symlink report {}",
                report_path.display()
            )),
            Ok(meta) if meta.file_type().is_file() => Ok(Some(dir)),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format_io_error(
                &format!("failed to stat {}", report_path.display()),
                &e,
            )),
        }
    }

    /// Load an `IncidentReport` by exact ID or `"latest"`.
    pub fn load_incident(&self, id_or_latest: &str) -> Result<IncidentReport, String> {
        match self.try_load_incident(id_or_latest)? {
            Some(report) => Ok(report),
            None => Err(format!("incident not found: {id_or_latest}")),
        }
    }

    /// Load an `IncidentReport`, distinguishing missing (`Ok(None)`) from corruption (`Err`).
    pub fn try_load_incident(&self, id_or_latest: &str) -> Result<Option<IncidentReport>, String> {
        let Some(dir) = self.try_incident_dir(id_or_latest)? else {
            return Ok(None);
        };
        let report_path = dir.join("report.json");
        let meta = fs::symlink_metadata(&report_path).map_err(|e| {
            format_io_error(&format!("failed to stat {}", report_path.display()), &e)
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to follow symlink report {}",
                report_path.display()
            ));
        }
        if !meta.file_type().is_file() {
            return Err(format!(
                "report {} is not a regular file",
                report_path.display()
            ));
        }
        if meta.len() > MAX_INCIDENT_REPORT_BYTES as u64 {
            return Err(format!(
                "report {} exceeds 4 MiB size limit ({} bytes)",
                report_path.display(),
                meta.len()
            ));
        }
        let raw_bytes = read_regular_file_bounded(&report_path, MAX_INCIDENT_REPORT_BYTES)
            .ok_or_else(|| {
                format!(
                    "failed to safely read {} (bounded <= 4 MiB, O_NOFOLLOW)",
                    report_path.display()
                )
            })?;
        let report: IncidentReport = serde_json::from_slice(&raw_bytes)
            .map_err(|e| format!("failed to parse {}: {e}", report_path.display()))?;
        Ok(Some(report))
    }

    fn list_incidents_asc(&self) -> Result<Vec<String>, String> {
        let incidents_root = self.incidents_dir();
        match fs::symlink_metadata(&incidents_root) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(format_io_error(
                    &format!("failed to stat incidents dir {}", incidents_root.display()),
                    &e,
                ));
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "refusing to follow symlink incidents dir {}",
                    incidents_root.display()
                ));
            }
            Ok(meta) if !meta.file_type().is_dir() => return Ok(Vec::new()),
            Ok(_) => {}
        }
        let entries = fs::read_dir(&incidents_root).map_err(|e| {
            format_io_error(
                &format!("failed to list incidents dir {}", incidents_root.display()),
                &e,
            )
        })?;
        let mut ids = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| format_io_error("failed to read incidents entry", &e))?;
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let path = entry.path();
            let report_ok = fs::symlink_metadata(path.join("report.json"))
                .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                .unwrap_or(false);
            if !report_ok {
                continue;
            }
            if let Some(name) = entry.file_name().to_str() {
                if validate_incident_id(name).is_ok() {
                    ids.push(name.to_string());
                }
            }
        }
        ids.sort();
        Ok(ids)
    }

    fn enforce_fifo_quota(&self) -> Result<(), String> {
        if self.max_incidents == 0 {
            return Ok(());
        }
        let ids_asc = self.list_incidents_asc()?;
        if ids_asc.len() <= self.max_incidents {
            return Ok(());
        }
        let excess = ids_asc.len() - self.max_incidents;
        let incidents_root = self.incidents_dir();
        for old_id in &ids_asc[..excess] {
            let old_dir = incidents_root.join(old_id);
            fs::remove_dir_all(&old_dir).map_err(|e| {
                format!(
                    "failed to prune expired incident {}: {e}",
                    old_dir.display()
                )
            })?;
        }
        Ok(())
    }
}

fn format_io_error(context: &str, err: &std::io::Error) -> String {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        format!("permission denied: {context}: {err}")
    } else {
        format!("{context}: {err}")
    }
}

/// Validate an incident directory ID against path traversal and control characters.
pub fn validate_incident_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 128 {
        return Err("incident_id must be 1..=128 ASCII characters".to_string());
    }
    if id == "." || id == ".." || id.contains("..") {
        return Err(format!(
            "invalid incident_id (path traversal rejected): {id}"
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(format!("invalid characters in incident_id: {id}"));
    }
    Ok(())
}

/// Validate a raw artifact relative path, rejecting `..`, absolute roots, backslashes, and NUL.
pub fn validate_raw_rel_path(rel: &str) -> Result<PathBuf, String> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') {
        return Err(format!("invalid raw file path: {rel}"));
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return Err(format!("raw file path must be relative: {rel}"));
    }
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("raw file path traversal rejected: {rel}"));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(format!("raw file path resolves to empty: {rel}"));
    }
    Ok(clean)
}

fn sanitize_short_boot_id(boot_id: &str) -> String {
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

/// Convert Unix epoch seconds to UTC `(year, month, day, hour, minute, second)`
/// using Howard Hinnant's civil-from-days algorithm (zero external dependencies).
pub fn unix_secs_to_utc_parts(unix_s: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = unix_s.div_euclid(86_400);
    let secs_of_day = unix_s.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = y + i64::from(month <= 2);

    (year, month, day, hour, minute, second)
}

/// Format Unix epoch seconds as compact UTC `YYYYMMDDTHHMMSSZ`.
pub fn format_utc_timestamp(unix_s: i64) -> String {
    let (year, month, day, hour, minute, second) = unix_secs_to_utc_parts(unix_s);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// Format Unix epoch seconds as ISO-8601 UTC `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_utc_iso8601(unix_s: i64) -> String {
    let (year, month, day, hour, minute, second) = unix_secs_to_utc_parts(unix_s);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_proto::report::{
        BmcClockInfo, Confidence, HostSummary, IncidentKind, RebootCategory, Verdict,
        VerdictPriority, REPORT_SCHEMA_VERSION,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_state_dir(tag: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-store-test-{}-{}-{n}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp state dir");
        dir
    }

    fn sample_report(incident_id: String, created_at_s: i64, boot_id: &str) -> IncidentReport {
        IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id,
            kind: IncidentKind::BootCollect,
            created_at_s,
            boot_id: boot_id.to_string(),
            prev_boot_id: None,
            host: HostSummary {
                hostname: "node-sim-01".to_string(),
                kernel: "6.6.0-sim".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            verdict: Verdict {
                priority: VerdictPriority::P4,
                category: RebootCategory::SilentHardReset,
                confidence: Confidence::Low,
                summary: "synthetic test incident".to_string(),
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
    fn utc_timestamp_formatting_vectors() {
        assert_eq!(format_utc_timestamp(0), "19700101T000000Z");
        assert_eq!(format_utc_timestamp(951_782_400), "20000229T000000Z");
        assert_eq!(format_utc_timestamp(1_700_000_000), "20231114T221320Z");
        assert_eq!(format_utc_timestamp(1_709_251_199), "20240229T235959Z");
        assert_eq!(format_utc_iso8601(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn fifo_quota_prunes_oldest_55_to_50_in_same_second() {
        let dir = temp_state_dir("fifo55");
        let store = IncidentStore::new(dir.clone(), 50);

        let mut allocated = Vec::new();
        for i in 0..55u32 {
            let id =
                store.allocate_incident_id(1_700_000_000, "11111111-2222-3333-4444-555555555555");
            let report = sample_report(id.clone(), 1_700_000_000, &format!("boot-{i:02}"));
            store
                .save_incident(
                    &report,
                    &[("note.txt".to_string(), format!("idx={i}").into_bytes())],
                )
                .expect("save incident");
            allocated.push(id);
        }

        // Verify all 55 IDs were unique and strictly ascending
        for pair in allocated.windows(2) {
            assert!(pair[0] < pair[1], "{} should be < {}", pair[0], pair[1]);
        }

        let listed = store.list_incidents().expect("list incidents");
        assert_eq!(listed.len(), 50, "FIFO quota must retain exactly 50");
        // Newest first: allocated[54] down to allocated[5]
        assert_eq!(listed[0], allocated[54]);
        assert_eq!(listed[49], allocated[5]);

        // Oldest 5 were deleted
        for old in &allocated[..5] {
            assert!(
                store.try_incident_dir(old).expect("check old").is_none(),
                "old incident {old} should be pruned"
            );
        }

        let latest = store.load_incident("latest").expect("load latest");
        assert_eq!(latest.incident_id, allocated[54]);
        assert_eq!(latest.boot_id, "boot-54");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_path_traversal_in_raw_files_and_incident_id() {
        let dir = temp_state_dir("traversal");
        let store = IncidentStore::new(dir.clone(), 10);

        let bad_report = sample_report("../escape".to_string(), 1_700_000_000, "boot-1");
        assert!(store.save_incident(&bad_report, &[]).is_err());

        let ok_id = store.allocate_incident_id(1_700_000_000, "aaaa1111");
        let ok_report = sample_report(ok_id.clone(), 1_700_000_000, "aaaa1111");
        let err = store.save_incident(
            &ok_report,
            &[("../../outside.txt".to_string(), b"bad".to_vec())],
        );
        assert!(err.is_err());
        assert!(store.try_incident_dir("../escape").is_err());

        // Safe nested raw path succeeds
        store
            .save_incident(
                &ok_report,
                &[("pstore/dmesg-0.txt".to_string(), b"ok".to_vec())],
            )
            .expect("safe raw path");
        assert!(dir
            .join("incidents")
            .join(&ok_id)
            .join("raw")
            .join("pstore")
            .join("dmesg-0.txt")
            .is_file());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn boot_id_and_sel_watermark_roundtrip() {
        let dir = temp_state_dir("watermarks");
        let store = IncidentStore::new(dir.clone(), 10);

        assert_eq!(store.read_last_boot_id(), None);
        store
            .write_last_boot_id("11111111-2222-3333-4444-555555555555")
            .expect("write boot id");
        assert_eq!(
            store.read_last_boot_id().as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );

        assert_eq!(store.read_last_sel_record_id(), None);
        store
            .write_last_sel_record_id(0x0123)
            .expect("write sel id");
        assert_eq!(store.read_last_sel_record_id(), Some(0x0123));

        assert_eq!(store.read_prev_boot_id(), None);
        store
            .write_prev_boot_id("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
            .expect("write prev boot id");
        assert_eq!(
            store.read_prev_boot_id().as_deref(),
            Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_prev_distinct_boot_id_preserves_distinct_boot_and_falls_back_to_incidents() {
        let dir = temp_state_dir("prev-distinct");
        let store = IncidentStore::new(dir.clone(), 10);

        // First boot with no prior history -> None (never returns current boot)
        store.write_last_boot_id("boot-a").expect("write last");
        assert_eq!(store.resolve_prev_distinct_boot_id("boot-a"), None);

        // Save an incident for boot-a, then move last_boot_id to boot-b without writing prev_boot_id
        // (simulates legacy v0.3.1 state_dir upgrade).
        let id_a = store.allocate_incident_id(1_700_000_000, "boot-a");
        let rep_a = sample_report(id_a, 1_700_000_000, "boot-a");
        store.save_incident(&rep_a, &[]).expect("save boot-a");
        store.write_last_boot_id("boot-b").expect("write boot-b");

        assert_eq!(
            store.resolve_prev_distinct_boot_id("boot-b").as_deref(),
            Some("boot-a")
        );

        // Explicit prev_boot_id wins when distinct
        store
            .write_prev_boot_id("boot-prev-explicit")
            .expect("write explicit prev");
        assert_eq!(
            store.resolve_prev_distinct_boot_id("boot-b").as_deref(),
            Some("boot-prev-explicit")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_rejects_oversized_report_and_symlinks() {
        let dir = temp_state_dir("store-hardening");
        let store = IncidentStore::new(dir.clone(), 10);

        let inc_id = store.allocate_incident_id(1_700_000_000, "aabbccdd");
        let rep = sample_report(inc_id.clone(), 1_700_000_000, "aabbccdd");
        let inc_dir = store.save_incident(&rep, &[]).expect("save inc");

        // Oversized report.json (> 4 MiB) must be rejected cleanly
        let report_path = inc_dir.join("report.json");
        let big = fs::File::create(&report_path).expect("create big report");
        big.set_len((MAX_INCIDENT_REPORT_BYTES as u64) + 128)
            .expect("set_len > 4MiB");
        drop(big);
        let err = store
            .try_load_incident(&inc_id)
            .expect_err("oversized report.json must fail");
        assert!(err.contains("4 MiB"), "unexpected err: {err}");

        #[cfg(unix)]
        {
            let outside = dir.join("outside.json");
            fs::write(&outside, serde_json::to_vec(&rep).unwrap()).unwrap();

            // 1. Symlinked report.json rejected
            fs::remove_file(&report_path).unwrap();
            std::os::unix::fs::symlink(&outside, &report_path).unwrap();
            assert!(store.try_incident_dir(&inc_id).is_err());
            assert!(store.list_incidents().unwrap().is_empty());

            // 2. Symlinked incident dir rejected
            let sym_id = "20261206T090000Z-0000-deadbeef";
            let target_dir = dir.join("target_inc");
            fs::create_dir_all(&target_dir).unwrap();
            fs::write(
                target_dir.join("report.json"),
                serde_json::to_vec(&rep).unwrap(),
            )
            .unwrap();
            std::os::unix::fs::symlink(&target_dir, store.incidents_dir().join(sym_id)).unwrap();
            assert!(store.try_incident_dir(sym_id).is_err());
            assert!(store.list_incidents().unwrap().is_empty());

            // 3. Symlinked incidents/ root rejected
            fs::remove_dir_all(store.incidents_dir()).unwrap();
            std::os::unix::fs::symlink(&target_dir, store.incidents_dir()).unwrap();
            assert!(store.list_incidents().is_err());
            assert!(store.try_incident_dir("latest").is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
