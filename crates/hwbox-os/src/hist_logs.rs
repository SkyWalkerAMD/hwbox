//! Cross-boot `journalctl` probes (EL7 `systemd 219` compatible, zero `--grep`) and
//! bounded, symlink-safe rotated `/var/log/{messages,syslog,kern.log,dmesg}*` readers.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::cmd_exec::{
    fixture_cmd_override_isolated, fixture_cmd_override_sysfs_isolated, is_sandbox_root,
    run_command_isolated, CommandOutput, IsolatedExecError,
};
use crate::sysfs::ENV_SYSFS_ROOT;
use crate::traits::{OsError, SysfsAccess};

/// Hard upper bound (512 KiB) on `journalctl --list-boots` stdout.
pub const MAX_JOURNAL_BOOTS_STDOUT_BYTES: usize = 512 * 1024;

/// Default hard upper bound (2 MiB) on captured `journalctl -b <offset>` stdout bytes.
pub const DEFAULT_MAX_JOURNAL_BOOT_STDOUT_BYTES: usize = 2 * 1024 * 1024;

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
/// fixture-overridable via `hwbox_fixture/cmd/journalctl_list_boots.{json,txt}`) preserving
/// [`IsolatedExecError`] timeout-isolation metadata.
pub fn probe_journal_list_boots_isolated(
    sysfs: &dyn SysfsAccess,
    timeout: Duration,
) -> Result<JournalBootListResult, IsolatedExecError> {
    if timeout.is_zero() {
        return Err(IsolatedExecError::Os(OsError::Timeout("journalctl")));
    }

    let persistent_journal_dir_present = has_persistent_journal_dir(sysfs);

    let out = if let Some(res) = fixture_cmd_override_sysfs_isolated(sysfs, "journalctl_list_boots")
    {
        res?
    } else if let Some(res) = fixture_cmd_override_isolated(None, "journalctl_list_boots") {
        res?
    } else if sysfs.is_custom_root() || is_sandbox_root(None) {
        return Err(IsolatedExecError::Os(OsError::NotFound(
            "journalctl_list_boots".to_string(),
        )));
    } else {
        run_command_isolated(
            "journalctl",
            &["--list-boots", "--no-pager"],
            timeout,
            MAX_JOURNAL_BOOTS_STDOUT_BYTES,
        )?
    };

    if !out.success() {
        return Err(IsolatedExecError::Os(classify_journalctl_failure(
            "journalctl --list-boots",
            &out,
        )));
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

/// Probe boot history via `journalctl --list-boots --no-pager` (bounded, EL7 compatible, and
/// fixture-overridable via `hwbox_fixture/cmd/journalctl_list_boots.{json,txt}`).
pub fn probe_journal_list_boots(
    sysfs: &dyn SysfsAccess,
    timeout: Duration,
) -> Result<JournalBootListResult, OsError> {
    probe_journal_list_boots_isolated(sysfs, timeout).map_err(IsolatedExecError::into_os_error)
}

/// Format Unix epoch seconds into an EL7 `systemd 219`-compatible `journalctl` UTC timestamp
/// (`YYYY-MM-DD HH:MM:SS UTC`) using pure calendar math.
pub fn format_epoch_journalctl_utc(epoch_s: i64) -> String {
    let days = epoch_s.div_euclid(86_400);
    let secs_of_day = epoch_s.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// Format a `journalctl --since` UTC timestamp (`YYYY-MM-DD HH:MM:SS UTC`) computed by
/// subtracting `since_days` whole days from an explicit `now_utc_s` epoch timestamp.
///
/// Clamps at Unix epoch `0` (`1970-01-01 00:00:00 UTC`) when `since_days` exceeds `now_utc_s`.
pub fn format_since_days_utc_at(now_utc_s: i64, since_days: u32) -> String {
    let delta_s = i64::from(since_days).saturating_mul(86_400);
    let cutoff_s = now_utc_s.saturating_sub(delta_s).max(0);
    format_epoch_journalctl_utc(cutoff_s)
}

fn format_since_days_utc(since_days: u32) -> Option<String> {
    if since_days == 0 {
        return None;
    }
    let now_s = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let now_i64 = i64::try_from(now_s).ok()?;
    Some(format_since_days_utc_at(now_i64, since_days))
}

fn build_journal_boot_args(
    boot_offset: i32,
    since_str: Option<&str>,
    until_str: Option<&str>,
    max_lines: usize,
) -> Vec<String> {
    let mut args = vec![
        "-b".to_string(),
        boot_offset.to_string(),
        "--no-pager".to_string(),
        "-o".to_string(),
        "short-unix".to_string(),
    ];
    if let Some(since) = since_str {
        args.push("--since".to_string());
        args.push(since.to_string());
    }
    if let Some(until) = until_str {
        args.push("--until".to_string());
        args.push(until.to_string());
    }
    args.push("-p".to_string());
    args.push("0..4".to_string());
    args.push("-n".to_string());
    args.push(max_lines.to_string());
    args
}

fn probe_journal_boot_logs_with_bounds_isolated(
    sysfs_root: Option<&Path>,
    boot_offset: i32,
    since_str: Option<String>,
    until_str: Option<String>,
    max_lines: usize,
    timeout: Duration,
    max_bytes: usize,
) -> Result<CommandOutput, IsolatedExecError> {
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
        return Err(IsolatedExecError::Os(OsError::Timeout("journalctl")));
    }

    let primary_key = format!("journalctl_boot_{boot_offset}");
    let alt_key = format!("journalctl_b_{boot_offset}");

    let fixture_res = fixture_cmd_override_isolated(sysfs_root, &primary_key)
        .or_else(|| {
            if boot_offset == 0 {
                fixture_cmd_override_isolated(sysfs_root, "journalctl_boot_current")
            } else {
                None
            }
        })
        .or_else(|| fixture_cmd_override_isolated(sysfs_root, &alt_key));

    let raw_out = if let Some(res) = fixture_res {
        res?
    } else if is_sandbox_root(sysfs_root) {
        return Err(IsolatedExecError::Os(OsError::NotFound(primary_key)));
    } else {
        let owned_args = build_journal_boot_args(
            boot_offset,
            since_str.as_deref(),
            until_str.as_deref(),
            max_lines,
        );
        let args: Vec<&str> = owned_args.iter().map(String::as_str).collect();
        run_command_isolated("journalctl", &args, timeout, max_bytes)?
    };

    if !raw_out.success() {
        return Err(IsolatedExecError::Os(classify_journalctl_failure(
            &format!("journalctl -b {boot_offset}"),
            &raw_out,
        )));
    }

    let mut out = raw_out;
    if out.stdout.len() > max_bytes {
        out.stdout.truncate(max_bytes);
        out.truncated = true;
    }
    Ok(out)
}

fn probe_journal_boot_logs_with_bounds(
    sysfs_root: Option<&Path>,
    boot_offset: i32,
    since_str: Option<String>,
    until_str: Option<String>,
    max_lines: usize,
    timeout: Duration,
    max_bytes: usize,
) -> Result<CommandOutput, OsError> {
    probe_journal_boot_logs_with_bounds_isolated(
        sysfs_root,
        boot_offset,
        since_str,
        until_str,
        max_lines,
        timeout,
        max_bytes,
    )
    .map_err(IsolatedExecError::into_os_error)
}

/// Read warning-and-above logs for a specific journald boot offset constrained by explicit UTC
/// epoch bounds (`since_utc_s`, `until_utc_s`), preserving [`IsolatedExecError`] timeout-isolation
/// metadata.
pub fn probe_journal_boot_logs_windowed_isolated(
    root: Option<&Path>,
    boot_offset: i32,
    since_utc_s: Option<i64>,
    until_utc_s: Option<i64>,
    max_lines: usize,
    timeout: Duration,
) -> Result<CommandOutput, IsolatedExecError> {
    let since_str = since_utc_s.map(|s| format_epoch_journalctl_utc(s.max(0)));
    let until_str = until_utc_s.map(|u| format_epoch_journalctl_utc(u.max(0)));
    probe_journal_boot_logs_with_bounds_isolated(
        root,
        boot_offset,
        since_str,
        until_str,
        max_lines,
        timeout,
        DEFAULT_MAX_JOURNAL_BOOT_STDOUT_BYTES,
    )
}

/// Read warning-and-above logs for a specific journald boot offset (`0`, `-1`, `-2`, ...).
///
/// Uses EL7 `systemd 219`-safe arguments (`-b <boot_offset> --no-pager -o short-unix -p 0..4 -n <max_lines>`
/// plus optional `--since "<YYYY-MM-DD HH:MM:SS> UTC"`), strictly avoiding `--grep` (systemd 237+).
/// Supports fixture keys `journalctl_boot_<boot_offset>` (e.g. `journalctl_boot_-1`),
/// `journalctl_boot_current` (for offset `0`), and `journalctl_b_<boot_offset>`.
pub fn probe_journal_boot_logs(
    sysfs_root: Option<&Path>,
    boot_offset: i32,
    since_days: u32,
    max_lines: usize,
    timeout: Duration,
    max_bytes: usize,
) -> Result<CommandOutput, OsError> {
    let since_str = format_since_days_utc(since_days);
    probe_journal_boot_logs_with_bounds(
        sysfs_root,
        boot_offset,
        since_str,
        None,
        max_lines,
        timeout,
        max_bytes,
    )
}

/// Read warning-and-above logs for a specific journald boot offset constrained by explicit UTC
/// epoch bounds (`since_utc_s`, `until_utc_s`).
///
/// Passes `--since <YYYY-MM-DD HH:MM:SS UTC>` when `since_utc_s.is_some()` and
/// `--until <YYYY-MM-DD HH:MM:SS UTC>` when `until_utc_s.is_some()`, using EL7 `systemd 219`-safe
/// flags (`-b`, `--no-pager`, `-o short-unix`, `-p 0..4`, `-n`, never `--grep`) and preserving
/// fixture override compatibility (`journalctl_boot_{offset}` / `journalctl_boot_current` /
/// `journalctl_b_{offset}`).
pub fn probe_journal_boot_logs_windowed(
    root: Option<&Path>,
    boot_offset: i32,
    since_utc_s: Option<i64>,
    until_utc_s: Option<i64>,
    max_lines: usize,
    timeout: Duration,
) -> Result<CommandOutput, OsError> {
    let since_str = since_utc_s.map(|s| format_epoch_journalctl_utc(s.max(0)));
    let until_str = until_utc_s.map(|u| format_epoch_journalctl_utc(u.max(0)));
    probe_journal_boot_logs_with_bounds(
        root,
        boot_offset,
        since_str,
        until_str,
        max_lines,
        timeout,
        DEFAULT_MAX_JOURNAL_BOOT_STDOUT_BYTES,
    )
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

/// Hard upper bound (1 MiB) on `/etc/localtime` TZif file contents.
pub const MAX_LOCALTIME_TZIF_BYTES: usize = 1024 * 1024;
const MAX_LOCALTIME_SYMLINK_HOPS: usize = 8;

/// Read `<root>/etc/localtime` as raw TZif bytes (bounded to `<= 1 MiB`), resolving symlinks
/// strictly confined inside `<root>` when `sysfs_root` or `ENV_SYSFS_ROOT` is set.
///
/// Never falls back to host `/etc/localtime` or host `/usr/share/zoneinfo` when a custom root is
/// active. Absolute symlink targets (such as `/usr/share/zoneinfo/Asia/Shanghai`) are remapped
/// strictly under `<root>` in confined mode; escaping `..` traversals, drive prefixes, symlink
/// loops beyond 8 hops, missing files, non-regular targets, and oversized files return `None`.
pub fn read_localtime_tzif(sysfs_root: Option<&Path>) -> Option<Vec<u8>> {
    let (root, confined) = if let Some(r) = sysfs_root {
        (r.to_path_buf(), true)
    } else if let Some(env_root) = std::env::var_os(ENV_SYSFS_ROOT).filter(|v| !v.is_empty()) {
        (PathBuf::from(env_root), true)
    } else if cfg!(unix) {
        (PathBuf::from("/"), false)
    } else {
        return None;
    };

    let mut current: Vec<OsString> = Vec::new();
    let mut remaining: VecDeque<OsString> = VecDeque::new();
    remaining.push_back(OsString::from("etc"));
    remaining.push_back(OsString::from("localtime"));

    let mut hops = 0usize;
    while let Some(part) = remaining.pop_front() {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if confined && current.is_empty() {
                return None;
            }
            current.pop();
            continue;
        }

        current.push(part);
        let candidate = join_os_components(&root, &current);
        let meta = fs::symlink_metadata(&candidate).ok()?;

        if meta.file_type().is_symlink() {
            hops += 1;
            if hops > MAX_LOCALTIME_SYMLINK_HOPS {
                return None;
            }
            let target = fs::read_link(&candidate).ok()?;
            current.pop();

            let mut is_abs = target.is_absolute();
            #[cfg(windows)]
            {
                if target.to_string_lossy().starts_with('/') {
                    is_abs = true;
                }
            }

            let mut target_parts: Vec<OsString> = Vec::new();
            for comp in target.components() {
                match comp {
                    Component::Prefix(_) => {
                        if confined {
                            return None;
                        }
                        is_abs = true;
                    }
                    Component::RootDir => {
                        is_abs = true;
                    }
                    Component::CurDir => {}
                    Component::ParentDir => target_parts.push(OsString::from("..")),
                    Component::Normal(os) => target_parts.push(os.to_os_string()),
                }
            }

            if is_abs {
                current.clear();
            }
            for item in target_parts.into_iter().rev() {
                remaining.push_front(item);
            }
            continue;
        }

        if !remaining.is_empty() {
            if !meta.file_type().is_dir() {
                return None;
            }
            continue;
        }

        if !meta.file_type().is_file() {
            return None;
        }
        if confined {
            let canon_root = fs::canonicalize(&root).ok()?;
            let canon_file = fs::canonicalize(&candidate).ok()?;
            if !canon_file.starts_with(&canon_root) {
                return None;
            }
        }

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        }

        let file = opts.open(&candidate).ok()?;
        let opened_meta = file.metadata().ok()?;
        if !opened_meta.file_type().is_file() || opened_meta.len() > MAX_LOCALTIME_TZIF_BYTES as u64
        {
            return None;
        }

        let limit_plus_one = (MAX_LOCALTIME_TZIF_BYTES as u64).saturating_add(1);
        let mut buf = Vec::new();
        file.take(limit_plus_one).read_to_end(&mut buf).ok()?;
        if buf.is_empty() || buf.len() > MAX_LOCALTIME_TZIF_BYTES {
            return None;
        }
        return Some(buf);
    }

    None
}

fn join_os_components(root: &Path, comps: &[OsString]) -> PathBuf {
    let mut path = root.to_path_buf();
    for comp in comps {
        path.push(comp);
    }
    path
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

    #[test]
    fn format_epoch_journalctl_utc_handles_epoch_midnight_and_leap_year() {
        assert_eq!(format_epoch_journalctl_utc(0), "1970-01-01 00:00:00 UTC");
        // Leap day 2024-02-29 midnight -> 23:59:59 -> 2024-03-01 midnight
        assert_eq!(
            format_epoch_journalctl_utc(1_709_164_800),
            "2024-02-29 00:00:00 UTC"
        );
        assert_eq!(
            format_epoch_journalctl_utc(1_709_251_199),
            "2024-02-29 23:59:59 UTC"
        );
        assert_eq!(
            format_epoch_journalctl_utc(1_709_251_200),
            "2024-03-01 00:00:00 UTC"
        );
        // Year-end rollover 2026-12-31 23:59:59 -> 2027-01-01 00:00:00
        assert_eq!(
            format_epoch_journalctl_utc(1_798_761_599),
            "2026-12-31 23:59:59 UTC"
        );
        assert_eq!(
            format_epoch_journalctl_utc(1_798_761_600),
            "2027-01-01 00:00:00 UTC"
        );

        // Deterministic format_since_days_utc_at + epoch floor clamping
        assert_eq!(
            format_since_days_utc_at(1_709_251_200, 1),
            "2024-02-29 00:00:00 UTC"
        );
        assert_eq!(
            format_since_days_utc_at(1_709_251_200, 30),
            "2024-01-31 00:00:00 UTC"
        );
        assert_eq!(
            format_since_days_utc_at(1_000, 10),
            "1970-01-01 00:00:00 UTC"
        );
    }

    #[test]
    fn probe_journal_boot_logs_windowed_builds_el7_safe_args_and_reads_fixtures() {
        let args = build_journal_boot_args(
            -1,
            Some("2026-12-10 00:00:00 UTC"),
            Some("2026-12-15 23:59:59 UTC"),
            500,
        );
        assert_eq!(
            args,
            vec![
                "-b",
                "-1",
                "--no-pager",
                "-o",
                "short-unix",
                "--since",
                "2026-12-10 00:00:00 UTC",
                "--until",
                "2026-12-15 23:59:59 UTC",
                "-p",
                "0..4",
                "-n",
                "500",
            ]
        );
        assert!(!args.iter().any(|a| a.contains("--grep")));

        let args_since_only =
            build_journal_boot_args(0, Some("2026-12-10 00:00:00 UTC"), None, 100);
        assert!(args_since_only.contains(&"--since".to_string()));
        assert!(!args_since_only.contains(&"--until".to_string()));

        let args_until_only =
            build_journal_boot_args(0, None, Some("2026-12-15 00:00:00 UTC"), 100);
        assert!(!args_until_only.contains(&"--since".to_string()));
        assert!(args_until_only.contains(&"--until".to_string()));

        let root = temp_root("journal-boot-windowed");
        let cmd_dir = root.join("hwbox_fixture/cmd");
        fs::create_dir_all(&cmd_dir).unwrap();

        fs::write(
            cmd_dir.join("journalctl_boot_-1.txt"),
            "1765721701.000000 host kernel: mce: [Hardware Error]: Machine check events logged\n",
        )
        .unwrap();
        fs::write(
            cmd_dir.join("journalctl_boot_current.txt"),
            "1765800000.000000 host kernel: pcieport 0000:00:01.0: AER: Corrected error received\n",
        )
        .unwrap();

        let prev = probe_journal_boot_logs_windowed(
            Some(&root),
            -1,
            Some(1_765_700_000),
            Some(1_765_800_000),
            500,
            Duration::from_secs(2),
        )
        .expect("windowed boot -1 fixture");
        assert!(String::from_utf8_lossy(&prev.stdout).contains("Machine check events logged"));

        let cur = probe_journal_boot_logs_windowed(
            Some(&root),
            0,
            None,
            Some(1_765_810_000),
            500,
            Duration::from_secs(2),
        )
        .expect("windowed boot current fixture");
        assert!(String::from_utf8_lossy(&cur.stdout).contains("AER: Corrected error received"));

        // Missing boot fixture inside sandbox returns NotFound cleanly.
        let missing = probe_journal_boot_logs_windowed(
            Some(&root),
            -3,
            Some(1_765_700_000),
            None,
            500,
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert!(matches!(missing, OsError::NotFound(_)));

        // Zero max_lines returns empty output; zero timeout returns Timeout.
        let empty = probe_journal_boot_logs_windowed(
            Some(&root),
            -1,
            None,
            None,
            0,
            Duration::from_secs(2),
        )
        .expect("zero max_lines");
        assert!(empty.stdout.is_empty());

        let timed_out =
            probe_journal_boot_logs_windowed(Some(&root), -1, None, None, 100, Duration::ZERO)
                .unwrap_err();
        assert!(matches!(timed_out, OsError::Timeout("journalctl")));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn read_localtime_tzif_isolates_root_and_enforces_size_limit() {
        let root = temp_root("localtime-basic");
        // Missing /etc/localtime inside custom root must return None (never fall back to host).
        assert_eq!(read_localtime_tzif(Some(&root)), None);

        let etc_dir = root.join("etc");
        fs::create_dir_all(&etc_dir).unwrap();
        let payload = b"TZif2fake-zoneinfo-bytes";
        fs::write(etc_dir.join("localtime"), payload).unwrap();
        assert_eq!(
            read_localtime_tzif(Some(&root)).as_deref(),
            Some(payload.as_slice())
        );

        // Oversized (> 1 MiB) localtime file must return None.
        let huge = vec![b'T'; MAX_LOCALTIME_TZIF_BYTES + 1];
        fs::write(etc_dir.join("localtime"), &huge).unwrap();
        assert_eq!(read_localtime_tzif(Some(&root)), None);

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn read_localtime_tzif_confines_symlinks_strictly_inside_root() {
        let base = temp_root("localtime-symlink");
        let root = base.join("sysroot");
        let outside = base.join("outside-secret");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(root.join("usr/share/zoneinfo/Asia")).unwrap();
        fs::write(&outside, b"OUTSIDE_SECRET").unwrap();
        let zone_bytes = b"TZif2-shanghai-fixture";
        fs::write(root.join("usr/share/zoneinfo/Asia/Shanghai"), zone_bytes).unwrap();

        // 1. Relative symlink confined inside root resolves cleanly.
        let lt = root.join("etc/localtime");
        std::os::unix::fs::symlink("../usr/share/zoneinfo/Asia/Shanghai", &lt).unwrap();
        assert_eq!(
            read_localtime_tzif(Some(&root)).as_deref(),
            Some(zone_bytes.as_slice())
        );

        // 2. Absolute symlink remaps strictly under <root>, never reading host /usr/share/zoneinfo.
        let _ = fs::remove_file(&lt);
        std::os::unix::fs::symlink("/usr/share/zoneinfo/Asia/Shanghai", &lt).unwrap();
        assert_eq!(
            read_localtime_tzif(Some(&root)).as_deref(),
            Some(zone_bytes.as_slice())
        );

        // 3. Absolute symlink missing under <root> returns None (never falls back to host /etc/localtime).
        let _ = fs::remove_file(&lt);
        std::os::unix::fs::symlink("/etc/hosts", &lt).unwrap();
        assert_eq!(read_localtime_tzif(Some(&root)), None);

        // 4. Relative `..` symlink escaping <root> returns None.
        let _ = fs::remove_file(&lt);
        std::os::unix::fs::symlink("../../outside-secret", &lt).unwrap();
        assert_eq!(read_localtime_tzif(Some(&root)), None);

        // 5. Symlink loop exceeds hop cap and returns None.
        let _ = fs::remove_file(&lt);
        let loop_b = root.join("etc/loop_b");
        std::os::unix::fs::symlink("loop_b", &lt).unwrap();
        std::os::unix::fs::symlink("localtime", &loop_b).unwrap();
        assert_eq!(read_localtime_tzif(Some(&root)), None);

        // 6. Escaping directory symlink at <root>/etc returns None.
        let _ = fs::remove_dir_all(root.join("etc"));
        std::os::unix::fs::symlink("../outside-etc", root.join("etc")).unwrap();
        assert_eq!(read_localtime_tzif(Some(&root)), None);

        let _ = fs::remove_dir_all(&base);
    }
}
