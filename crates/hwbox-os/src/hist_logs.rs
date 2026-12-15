//! Cross-boot `journalctl` probes (EL7 `systemd 219` compatible, zero `--grep`) and
//! bounded, symlink-safe rotated `/var/log/{messages,syslog,kern.log,dmesg}*` readers.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::cmd_exec::{
    fixture_cmd_override, fixture_cmd_override_sysfs, is_sandbox_root, run_command_bounded,
    CommandOutput,
};
use crate::sysfs::ENV_SYSFS_ROOT;
use crate::traits::{OsError, SysfsAccess};

/// Hard upper bound (512 KiB) on `journalctl --list-boots` stdout.
pub const MAX_JOURNAL_BOOTS_STDOUT_BYTES: usize = 512 * 1024;

/// Result of probing `journalctl --list-boots` alongside `/var/log/journal` persistence check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalBootListResult {
    pub stdout: String,
    pub persistent_journal_dir_present: bool,
    pub duration_ms: u64,
}

/// Check whether `/var/log/journal` exists and contains at least one machine-id subdirectory
/// (distinguishing persistent journald storage from volatile `/run/log/journal`).
pub fn has_persistent_journal_dir(sysfs: &dyn SysfsAccess) -> bool {
    let Ok(entries) = sysfs.list_dir("var/log/journal") else {
        return false;
    };
    for entry in entries {
        if entry.is_empty() || entry.starts_with('.') {
            continue;
        }
        if sysfs.list_dir(&format!("var/log/journal/{entry}")).is_ok() {
            return true;
        }
    }
    false
}

fn classify_journalctl_failure(label: &str, out: &CommandOutput) -> OsError {
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("permission denied")
        || lower.contains("access denied")
        || lower.contains("not seeing messages")
    {
        return OsError::PermissionDenied(format!("{label}: {stderr}"));
    }
    if lower.contains("no persistent journal")
        || lower.contains("failed to look up boot")
        || lower.contains("no entries")
        || lower.contains("not found")
        || lower.contains("boot id")
        || lower.contains("has no effect")
    {
        return OsError::NotFound(format!("{label}: {stderr}"));
    }
    OsError::Io(format!("{label} exited with {:?}: {stderr}", out.exit_code))
}

/// Probe boot history via `journalctl --list-boots --no-pager` (bounded, EL7 compatible, and
/// fixture-overridable via `hwbox_fixture/cmd/journalctl_list_boots.{json,txt}`).
pub fn probe_journal_list_boots(
    sysfs: &dyn SysfsAccess,
    timeout: Duration,
) -> Result<JournalBootListResult, OsError> {
    if timeout.is_zero() {
        return Err(OsError::Timeout("journalctl"));
    }

    let persistent_journal_dir_present = has_persistent_journal_dir(sysfs);

    let out = if let Some(res) = fixture_cmd_override_sysfs(sysfs, "journalctl_list_boots") {
        res?
    } else if let Some(res) = fixture_cmd_override(None, "journalctl_list_boots") {
        res?
    } else if sysfs.is_custom_root() || is_sandbox_root(None) {
        return Err(OsError::NotFound("journalctl_list_boots".to_string()));
    } else {
        run_command_bounded(
            "journalctl",
            &["--list-boots", "--no-pager"],
            timeout,
            MAX_JOURNAL_BOOTS_STDOUT_BYTES,
        )?
    };

    if !out.success() {
        return Err(classify_journalctl_failure("journalctl --list-boots", &out));
    }

    let mut stdout_bytes = out.stdout;
    if stdout_bytes.len() > MAX_JOURNAL_BOOTS_STDOUT_BYTES {
        stdout_bytes.truncate(MAX_JOURNAL_BOOTS_STDOUT_BYTES);
    }

    Ok(JournalBootListResult {
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        persistent_journal_dir_present,
        duration_ms: out.duration_ms,
    })
}

fn format_since_days_utc(since_days: u32) -> Option<String> {
    if since_days == 0 {
        return None;
    }
    let now_s = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let delta_s = u64::from(since_days).saturating_mul(86_400);
    let cutoff_s = now_s.saturating_sub(delta_s);
    let cutoff_i64 = i64::try_from(cutoff_s).ok()?;
    let iso = hwbox_proto::report::format_utc_iso8601(cutoff_i64);
    let trimmed = iso.strip_suffix('Z').unwrap_or(&iso);
    Some(format!("{} UTC", trimmed.replace('T', " ")))
}

/// Read warning-and-above logs for a specific journald boot offset (`0`, `-1`, `-2`, ...).
///
/// Uses EL7 `systemd 219`-safe arguments (`-b <boot_offset> --no-pager -o short-unix -p 0..4 -n <max_lines>`
/// plus optional `--since "<YYYY-MM-DD HH:MM:SS> UTC"`), strictly avoiding `--grep` (systemd 237+).
/// Supports fixture keys `journalctl_boot_<boot_offset>` (e.g. `journalctl_boot_-1`) and
/// `journalctl_b_<boot_offset>`.
pub fn probe_journal_boot_logs(
    sysfs_root: Option<&Path>,
    boot_offset: i32,
    since_days: u32,
    max_lines: usize,
    timeout: Duration,
    max_bytes: usize,
) -> Result<CommandOutput, OsError> {
    if max_lines == 0 || max_bytes == 0 {
        return Ok(CommandOutput {
            stdout: Vec::new(),
            stderr: Vec::new(),
            exit_code: Some(0),
            truncated: false,
            duration_ms: 0,
        });
    }
    if timeout.is_zero() {
        return Err(OsError::Timeout("journalctl"));
    }

    let primary_key = format!("journalctl_boot_{boot_offset}");
    let alt_key = format!("journalctl_b_{boot_offset}");

    let raw_out = if let Some(res) = fixture_cmd_override(sysfs_root, &primary_key) {
        res?
    } else if let Some(res) = fixture_cmd_override(sysfs_root, &alt_key) {
        res?
    } else if is_sandbox_root(sysfs_root) {
        return Err(OsError::NotFound(primary_key));
    } else {
        let boot_str = boot_offset.to_string();
        let lines_str = max_lines.to_string();
        let since_str = format_since_days_utc(since_days);
        let mut args: Vec<&str> = vec!["-b", &boot_str, "--no-pager", "-o", "short-unix"];
        if let Some(ref since) = since_str {
            args.push("--since");
            args.push(since.as_str());
        }
        args.extend_from_slice(&["-p", "0..4", "-n", &lines_str]);
        run_command_bounded("journalctl", &args, timeout, max_bytes)?
    };

    if !raw_out.success() {
        return Err(classify_journalctl_failure(
            &format!("journalctl -b {boot_offset}"),
            &raw_out,
        ));
    }

    let mut out = raw_out;
    if out.stdout.len() > max_bytes {
        out.stdout.truncate(max_bytes);
        out.truncated = true;
    }
    Ok(out)
}

/// Bounded read result for one rotated OS log file under `/var/log`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotatedLogFile {
    pub path: String,
    pub is_gzip: bool,
    pub file_size: u64,
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

fn is_safe_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

fn is_target_rotated_log_name(name: &str) -> bool {
    if !is_safe_filename(name) {
        return false;
    }
    name.starts_with("messages")
        || name.starts_with("syslog")
        || name.starts_with("kern.log")
        || name.starts_with("dmesg")
}

fn has_unsupported_compression_ext(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".xz")
        || lower.ends_with(".bz2")
        || lower.ends_with(".zst")
        || lower.ends_with(".lz4")
        || lower.ends_with(".zip")
        || lower.ends_with(".tar")
}

fn resolve_var_log_dir(sysfs_root: Option<&Path>) -> Option<PathBuf> {
    if let Some(root) = sysfs_root {
        return Some(root.join("var").join("log"));
    }
    if let Some(env_root) = std::env::var_os(ENV_SYSFS_ROOT).filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(env_root).join("var").join("log"));
    }
    #[cfg(unix)]
    {
        Some(PathBuf::from("/var/log"))
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Safely scan `/var/log` (or `<root>/var/log`) for `messages*`, `syslog*`, `kern.log*`, and
/// `dmesg*` (both plain text and `.gz`), strictly skipping symlinks and non-regular files.
///
/// - For plain text files larger than the per-file/remaining byte budget, seeks to read only the
///   newest trailing bytes (`SeekFrom::End`).
/// - For `.gz` files, reads from offset 0 up to the compressed byte budget so downstream decoders
///   can stream-decompress with bounded memory.
/// - Per-file `EACCES` or unsupported archive suffixes emit warning strings instead of aborting
///   the entire scan; returns `Err(OsError::PermissionDenied)` only if `/var/log` itself is
///   unreadable or every matching candidate file failed with `EACCES`.
pub fn collect_rotated_var_logs(
    sysfs_root: Option<&Path>,
    max_files: usize,
    max_bytes_per_file: usize,
    max_total_bytes: usize,
) -> Result<(Vec<RotatedLogFile>, Vec<String>), OsError> {
    if max_files == 0 || max_bytes_per_file == 0 || max_total_bytes == 0 {
        return Ok((Vec::new(), Vec::new()));
    }

    let Some(log_dir) = resolve_var_log_dir(sysfs_root) else {
        return Err(OsError::NotFound("/var/log".to_string()));
    };

    let dir_meta = fs::symlink_metadata(&log_dir).map_err(|e| match e.kind() {
        ErrorKind::NotFound => OsError::NotFound("/var/log".to_string()),
        ErrorKind::PermissionDenied => OsError::PermissionDenied("/var/log".to_string()),
        _ => OsError::Io(format!("/var/log metadata failed: {e}")),
    })?;
    if dir_meta.file_type().is_symlink() {
        return Err(OsError::SecurityViolation(
            "refused to follow symlink /var/log".to_string(),
        ));
    }
    if !dir_meta.file_type().is_dir() {
        return Err(OsError::NotFound("/var/log".to_string()));
    }

    let read_dir = fs::read_dir(&log_dir).map_err(|e| match e.kind() {
        ErrorKind::NotFound => OsError::NotFound("/var/log".to_string()),
        ErrorKind::PermissionDenied => OsError::PermissionDenied("/var/log".to_string()),
        _ => OsError::Io(format!("/var/log read_dir failed: {e}")),
    })?;

    struct Candidate {
        name: String,
        full_path: PathBuf,
        mtime: SystemTime,
    }

    let mut candidates = Vec::new();
    let mut warnings = Vec::new();

    for entry_res in read_dir {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                warnings.push(format!("skipped unreadable /var/log dir entry: {err}"));
                continue;
            }
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_target_rotated_log_name(&name) {
            continue;
        }
        if has_unsupported_compression_ext(&name) {
            warnings.push(format!(
                "skipped unsupported archive format: /var/log/{name}"
            ));
            continue;
        }

        let full_path = log_dir.join(&name);
        let meta = match fs::symlink_metadata(&full_path) {
            Ok(m) => m,
            Err(err) => {
                warnings.push(format!("skipped /var/log/{name}: {err}"));
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            warnings.push(format!("skipped symlink: /var/log/{name}"));
            continue;
        }
        if !meta.file_type().is_file() {
            warnings.push(format!("skipped non-regular file: /var/log/{name}"));
            continue;
        }

        let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
        candidates.push(Candidate {
            name,
            full_path,
            mtime,
        });
    }

    // Prioritize newest rotated logs first with deterministic filename tie-breaker.
    candidates.sort_by(|a, b| b.mtime.cmp(&a.mtime).then_with(|| a.name.cmp(&b.name)));

    let mut collected = Vec::new();
    let mut total_bytes = 0usize;
    let mut matched_regular_count = 0usize;
    let mut permission_denied_count = 0usize;

    for cand in candidates {
        if collected.len() >= max_files {
            warnings.push(format!(
                "reached max_files ({max_files}) cap during /var/log scan"
            ));
            break;
        }
        let remaining_total = max_total_bytes.saturating_sub(total_bytes);
        if remaining_total == 0 {
            warnings.push(format!(
                "reached max_total_bytes ({max_total_bytes}) cap during /var/log scan"
            ));
            break;
        }

        matched_regular_count += 1;

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        }

        let mut file = match opts.open(&cand.full_path) {
            Ok(f) => f,
            Err(err) => {
                #[cfg(unix)]
                if err.raw_os_error() == Some(libc::ELOOP) {
                    warnings.push(format!("skipped symlink (ELOOP): /var/log/{}", cand.name));
                    continue;
                }
                if err.kind() == ErrorKind::PermissionDenied {
                    permission_denied_count += 1;
                    warnings.push(format!("permission_denied: /var/log/{}", cand.name));
                } else {
                    warnings.push(format!("skipped /var/log/{}: {err}", cand.name));
                }
                continue;
            }
        };

        let opened_meta = match file.metadata() {
            Ok(m) => m,
            Err(err) => {
                warnings.push(format!(
                    "skipped /var/log/{} (fstat failed): {err}",
                    cand.name
                ));
                continue;
            }
        };
        if !opened_meta.file_type().is_file() {
            warnings.push(format!("skipped non-regular file: /var/log/{}", cand.name));
            continue;
        }

        let file_size = opened_meta.len();
        let is_gzip = cand.name.to_ascii_lowercase().ends_with(".gz");
        let budget = max_bytes_per_file.min(remaining_total);

        let mut truncated = false;
        if !is_gzip && file_size > budget as u64 {
            let seek_back = i64::try_from(budget).unwrap_or(i64::MAX);
            if let Err(err) = file.seek(SeekFrom::End(-seek_back)) {
                warnings.push(format!(
                    "skipped /var/log/{} (seek failed): {err}",
                    cand.name
                ));
                continue;
            }
            truncated = true;
        } else if is_gzip && file_size > budget as u64 {
            truncated = true;
        }

        let cap = (file_size as usize).min(budget).min(256 * 1024);
        let mut bytes = Vec::with_capacity(cap);
        if let Err(err) = file.take(budget as u64).read_to_end(&mut bytes) {
            warnings.push(format!(
                "skipped /var/log/{} (read failed): {err}",
                cand.name
            ));
            continue;
        }

        total_bytes = total_bytes.saturating_add(bytes.len());
        collected.push(RotatedLogFile {
            path: format!("/var/log/{}", cand.name),
            is_gzip,
            file_size,
            bytes,
            truncated,
        });
    }

    if collected.is_empty()
        && matched_regular_count > 0
        && permission_denied_count == matched_regular_count
    {
        return Err(OsError::PermissionDenied(
            "permission denied reading matching /var/log files".to_string(),
        ));
    }

    Ok((collected, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sysfs::RealSysfs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-hist-logs-test-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp root");
        dir
    }

    #[test]
    fn probe_journal_list_boots_detects_persistent_dir_and_reads_fixture() {
        let root = temp_root("journal-boots");
        fs::create_dir_all(root.join("hwbox_fixture/cmd")).unwrap();
        fs::write(
            root.join("hwbox_fixture/cmd/journalctl_list_boots.txt"),
            "-1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa Mon 2026-12-14 01:00:00 UTC\n\
              0 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb Mon 2026-12-14 08:00:00 UTC\n",
        )
        .unwrap();

        let sysfs = RealSysfs::with_root(&root);
        let res_volatile =
            probe_journal_list_boots(&sysfs, Duration::from_secs(2)).expect("boots volatile");
        assert!(!res_volatile.persistent_journal_dir_present);
        assert!(res_volatile.stdout.contains("aaaaaaaaaaaa"));

        // Creating /var/log/journal/<machine-id>/ marks persistent journal present.
        fs::create_dir_all(root.join("var/log/journal/0123456789abcdef0123456789abcdef")).unwrap();
        let res_persistent =
            probe_journal_list_boots(&sysfs, Duration::from_secs(2)).expect("boots persistent");
        assert!(res_persistent.persistent_journal_dir_present);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_journal_boot_logs_reads_boot_fixture_clamps_bytes_and_maps_errors() {
        let root = temp_root("journal-boot-logs");
        let cmd_dir = root.join("hwbox_fixture/cmd");
        fs::create_dir_all(&cmd_dir).unwrap();

        fs::write(
            cmd_dir.join("journalctl_boot_-1.txt"),
            "1765721701.000000 host kernel: mce: [Hardware Error]: Machine check events logged\n",
        )
        .unwrap();

        let out = probe_journal_boot_logs(Some(&root), -1, 30, 500, Duration::from_secs(2), 32)
            .expect("boot -1 fixture");
        assert_eq!(out.stdout.len(), 32);
        assert!(out.truncated);

        fs::write(
            cmd_dir.join("journalctl_boot_-2.json"),
            r#"{"exit_code":1,"stderr":"Specifying boot ID or boot offset has no effect, no persistent journal was found."}"#,
        )
        .unwrap();
        let err = probe_journal_boot_logs(Some(&root), -2, 30, 500, Duration::from_secs(2), 4096)
            .unwrap_err();
        assert!(matches!(err, OsError::NotFound(_)));

        fs::write(
            cmd_dir.join("journalctl_boot_0.json"),
            r#"{"exit_code":1,"stderr":"Hint: You are currently not seeing messages from other users and the system. Permission denied"}"#,
        )
        .unwrap();
        let perm_err =
            probe_journal_boot_logs(Some(&root), 0, 30, 500, Duration::from_secs(2), 4096)
                .unwrap_err();
        assert!(matches!(perm_err, OsError::PermissionDenied(_)));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn collect_rotated_var_logs_bounds_plain_tail_keeps_gz_head_and_skips_symlinks() {
        let root = temp_root("rotated-logs");
        let log_dir = root.join("var/log");
        fs::create_dir_all(&log_dir).unwrap();

        // Plain messages file larger than per-file budget -> must read tail
        let mut big_msg = String::new();
        for i in 0..100u32 {
            big_msg.push_str(&format!("line-{i:03} normal padding data 0123456789\n"));
        }
        big_msg.push_str("TAIL_SENTINEL_HARDWARE_ERROR\n");
        fs::write(log_dir.join("messages"), big_msg.as_bytes()).unwrap();

        // Compressed .gz log -> must keep head bytes (gzip magic 1f 8b)
        let mut fake_gz = vec![0x1f, 0x8b, 0x08, 0x00];
        fake_gz.extend_from_slice(&[0xAB; 500]);
        fs::write(log_dir.join("kern.log.1.gz"), &fake_gz).unwrap();

        // Unrelated file -> ignored
        fs::write(log_dir.join("secure"), b"unrelated auth log\n").unwrap();
        // Unsupported archive -> skipped with warning
        fs::write(log_dir.join("syslog.2.xz"), b"xz data").unwrap();

        #[cfg(unix)]
        {
            let outside = root.join("outside-secret.txt");
            fs::write(&outside, b"do not read\n").unwrap();
            std::os::unix::fs::symlink(&outside, log_dir.join("syslog.1")).unwrap();
        }

        let (files, warnings) =
            collect_rotated_var_logs(Some(&root), 10, 128, 1024).expect("collect rotated logs");

        assert!(warnings.iter().any(|w| w.contains("syslog.2.xz")));
        #[cfg(unix)]
        assert!(warnings
            .iter()
            .any(|w| w.contains("skipped symlink") && w.contains("syslog.1")));

        assert_eq!(files.len(), 2);
        let msg = files
            .iter()
            .find(|f| f.path == "/var/log/messages")
            .expect("messages entry");
        assert!(!msg.is_gzip);
        assert!(msg.truncated);
        assert_eq!(msg.bytes.len(), 128);
        assert!(
            String::from_utf8_lossy(&msg.bytes).ends_with("TAIL_SENTINEL_HARDWARE_ERROR\n"),
            "plain text rotated log must retain newest tail bytes"
        );

        let gz = files
            .iter()
            .find(|f| f.path == "/var/log/kern.log.1.gz")
            .expect("kern.log.1.gz entry");
        assert!(gz.is_gzip);
        assert!(gz.truncated);
        assert_eq!(gz.bytes.len(), 128);
        assert_eq!(&gz.bytes[..4], &[0x1f, 0x8b, 0x08, 0x00]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn collect_rotated_var_logs_enforces_max_files_and_max_total_bytes() {
        let root = temp_root("rotated-caps");
        let log_dir = root.join("var/log");
        fs::create_dir_all(&log_dir).unwrap();

        for i in 0..5u32 {
            fs::write(log_dir.join(format!("dmesg.{i}")), vec![b'x'; 200]).unwrap();
        }

        let (by_count, w_count) =
            collect_rotated_var_logs(Some(&root), 2, 1024, 10_000).expect("max_files");
        assert_eq!(by_count.len(), 2);
        assert!(w_count.iter().any(|w| w.contains("max_files")));

        let (by_bytes, w_bytes) =
            collect_rotated_var_logs(Some(&root), 10, 200, 350).expect("max_total_bytes");
        let total: usize = by_bytes.iter().map(|f| f.bytes.len()).sum();
        assert!(total <= 350);
        assert!(w_bytes.iter().any(|w| w.contains("max_total_bytes")));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn collect_rotated_var_logs_handles_missing_and_symlinked_var_log_root() {
        let root = temp_root("rotated-missing");
        assert!(matches!(
            collect_rotated_var_logs(Some(&root), 5, 1024, 4096),
            Err(OsError::NotFound(_))
        ));

        #[cfg(unix)]
        {
            fs::create_dir_all(root.join("var")).unwrap();
            let outside = root.join("outside-var-log");
            fs::create_dir_all(&outside).unwrap();
            std::os::unix::fs::symlink(&outside, root.join("var/log")).unwrap();
            assert!(matches!(
                collect_rotated_var_logs(Some(&root), 5, 1024, 4096),
                Err(OsError::SecurityViolation(_))
            ));
        }

        let _ = fs::remove_dir_all(&root);
    }
}
