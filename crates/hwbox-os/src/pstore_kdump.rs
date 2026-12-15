//! pstore SHA-256 salvage, kdump, journald `-b -1`, wtmp, thermal_throttle, watchdog, and
//! rasdaemon read-only probes.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "linux", test))]
use std::process::Command;
#[cfg(any(target_os = "linux", test))]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::fs_atomic::write_file_atomic;
use crate::sysfs::{RealSysfs, ENV_SYSFS_ROOT};
use crate::traits::{OsError, SysfsAccess};

/// Hard wall-clock timeout (5 seconds) for `journalctl -b -1` execution.
pub const JOURNALCTL_TIMEOUT_MS: u64 = 5_000;

/// Hard upper bound (4 MiB) on captured `journalctl` stdout bytes.
pub const MAX_JOURNALCTL_STDOUT_BYTES: usize = 4 * 1024 * 1024;

/// Hard upper bound (64 KiB) for bounded `/var/log/mcelog` tail reads.
pub const MAX_MCELOG_TAIL_BYTES: usize = 64 * 1024;

/// Hard upper bound (8 KiB) for bounded `/proc/cmdline` reads.
pub const MAX_CMDLINE_BYTES: usize = 8 * 1024;

/// Safely read a regular, non-symlink file up to `max_bytes` using `symlink_metadata` and
/// (`O_CLOEXEC | O_NOFOLLOW` on Unix). Returns `None` if missing, symlink, non-regular,
/// unreadable, or larger than `max_bytes`.
pub fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    if meta.len() > max_bytes as u64 {
        return None;
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }

    let file = opts.open(path).ok()?;
    let opened_meta = file.metadata().ok()?;
    if !opened_meta.file_type().is_file() || opened_meta.len() > max_bytes as u64 {
        return None;
    }

    let mut buf = Vec::with_capacity((opened_meta.len() as usize).min(max_bytes));
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > max_bytes {
        return None;
    }

    Some(buf)
}

/// Truncate `s` to at most `max_bytes` UTF-8 bytes on a valid character boundary (never panics).
pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Retain the trailing (newest) portion of `s` within `max_bytes` UTF-8 bytes by dropping oldest
/// leading bytes (and a partial leading line when complete newer lines exist), never panicking.
pub(crate) fn keep_str_tail_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if max_bytes == 0 || s.is_empty() {
        return String::new();
    }
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let min_start = s.len() - max_bytes;
    let mut start = min_start;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    let tail = &s[start..];
    if let Some(nl) = tail.find('\n') {
        if nl + 1 < tail.len() {
            return tail[nl + 1..].to_string();
        }
    }
    tail.to_string()
}

/// Lossily decode the trailing bytes of `raw` to UTF-8 and guarantee the resulting string is at
/// most `max_bytes` UTF-8 bytes by dropping oldest leading bytes/lines (even when invalid UTF-8
/// expands 3x to U+FFFD), preserving the newest trailing lines intact.
pub(crate) fn keep_tail_utf8_bytes(raw: &[u8], max_bytes: usize, truncated: bool) -> String {
    if max_bytes == 0 || raw.is_empty() {
        return String::new();
    }
    let (slice, dropped_prefix) = if raw.len() > max_bytes {
        (&raw[raw.len() - max_bytes..], true)
    } else {
        (raw, truncated)
    };
    let mut start = 0usize;
    while start < slice.len() && (slice[start] & 0b1100_0000) == 0b1000_0000 {
        start += 1;
    }
    let text = String::from_utf8_lossy(&slice[start..]);
    let after_partial = if dropped_prefix {
        match text.find('\n') {
            Some(pos) if pos + 1 < text.len() => &text[pos + 1..],
            _ => text.as_ref(),
        }
    } else {
        text.as_ref()
    };
    keep_str_tail_utf8_bytes(after_partial, max_bytes)
}

#[cfg(any(target_os = "linux", test))]
const MAX_JOURNALCTL_STDERR_BYTES: usize = 64 * 1024;

/// A deduplicated pstore artifact salvaged from `sys/fs/pstore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SalvagedPstoreFile {
    pub filename: String,
    pub sha256: String,
    pub bytes: Vec<u8>,
}

fn is_salvageable_pstore_name(name: &str) -> bool {
    if name.contains('/') || name.contains('\\') || name.contains("..") || name.contains('\0') {
        return false;
    }
    name.starts_with("erst-") || name.starts_with("dmesg-") || name.starts_with("console-")
}

/// Scan `sys/fs/pstore` for `erst-*`, `dmesg-*`, and `console-*` files, deduplicate by SHA-256
/// digest, and optionally write each unique artifact atomically into `dest_raw_dir`.
pub fn salvage_pstore(
    sysfs: &dyn SysfsAccess,
    dest_raw_dir: Option<&Path>,
) -> Result<Vec<SalvagedPstoreFile>, OsError> {
    let entries = match sysfs.list_dir("sys/fs/pstore") {
        Ok(list) => list,
        Err(OsError::NotFound(_)) => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };

    let mut seen_hashes = HashSet::new();
    let mut salvaged = Vec::new();

    for name in entries {
        if !is_salvageable_pstore_name(&name) {
            continue;
        }
        let rel_path = format!("sys/fs/pstore/{name}");
        let bytes = sysfs.read_bytes(&rel_path)?;
        let sha256 = hwbox_proto::hash::sha256_hex(&bytes);

        if seen_hashes.insert(sha256.clone()) {
            if let Some(dir) = dest_raw_dir {
                write_file_atomic(&dir.join(&name), &bytes)?;
            }
            salvaged.push(SalvagedPstoreFile {
                filename: name,
                sha256,
                bytes,
            });
        }
    }

    Ok(salvaged)
}

/// List entries under `var/crash` (kdump artifacts), returning an empty list if absent.
pub fn probe_kdump_dir(sysfs: &dyn SysfsAccess) -> Vec<String> {
    sysfs.list_dir("var/crash").unwrap_or_default()
}

/// Metadata for a single `/var/crash/<entry>` kdump artifact directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdumpEntryInfo {
    pub name: String,
    pub mtime_s: Option<i64>,
    pub has_vmcore_dmesg: bool,
}

fn is_safe_kdump_entry_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.contains('\0')
}

fn system_time_to_epoch_s(ts: SystemTime) -> Option<i64> {
    ts.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
}

/// Walk sorted entries under `<root>/var/crash`, rejecting traversal/symlink entries and
/// extracting `vmcore-dmesg.txt` presence and UTC epoch mtime (falling back to entry mtime).
pub fn probe_kdump_entries_with_mtime(sysfs: &RealSysfs) -> Vec<KdumpEntryInfo> {
    let crash_root = sysfs.root().join("var/crash");
    let Ok(root_meta) = fs::symlink_metadata(&crash_root) else {
        return Vec::new();
    };
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Vec::new();
    }
    let mut out = Vec::new();

    for name in probe_kdump_dir(sysfs) {
        if !is_safe_kdump_entry_name(&name) {
            continue;
        }
        let entry_path = crash_root.join(&name);
        let Ok(entry_meta) = fs::symlink_metadata(&entry_path) else {
            continue;
        };
        if entry_meta.file_type().is_symlink() {
            continue;
        }

        let entry_mtime_s = entry_meta.modified().ok().and_then(system_time_to_epoch_s);
        let dmesg_path = entry_path.join("vmcore-dmesg.txt");
        let (has_vmcore_dmesg, mtime_s) = match fs::symlink_metadata(&dmesg_path) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
                let dmesg_mtime_s = meta.modified().ok().and_then(system_time_to_epoch_s);
                (true, dmesg_mtime_s.or(entry_mtime_s))
            }
            _ => (false, entry_mtime_s),
        };

        out.push(KdumpEntryInfo {
            name,
            mtime_s,
            has_vmcore_dmesg,
        });
    }

    out
}

/// Parse diagnostic-affecting kernel boot parameters from `proc/cmdline` (bounded to 8 KiB).
///
/// Detects `idle=poll`, `mce=ignore_ce`, `nmi_watchdog=0`, `nosoftlockup`, and `noht`,
/// collecting matched raw tokens deduplicated in appearance order.
pub fn probe_kernel_cmdline(sysfs: &dyn SysfsAccess) -> hwbox_proto::report::KernelCmdlineFlags {
    let mut out = hwbox_proto::report::KernelCmdlineFlags::default();
    let Ok(bytes) = sysfs.read_bytes_bounded("proc/cmdline", MAX_CMDLINE_BYTES) else {
        return out;
    };
    let text = String::from_utf8_lossy(&bytes);
    for token in text.split_ascii_whitespace() {
        let matched = match token {
            "idle=poll" => {
                out.idle_poll = true;
                true
            }
            "mce=ignore_ce" => {
                out.mce_ignore_ce = true;
                true
            }
            "nmi_watchdog=0" => {
                out.nmi_watchdog_disabled = true;
                true
            }
            "nosoftlockup" => {
                out.nosoftlockup = true;
                true
            }
            "noht" => {
                out.noht = true;
                true
            }
            _ => false,
        };
        if matched && !out.flags.iter().any(|existing| existing == token) {
            out.flags.push(token.to_string());
        }
    }
    out
}

/// Read `sys/class/watchdog/watchdog*/bootstatus` pairs `(device_name, trimmed_bootstatus)`.
pub fn probe_watchdog_bootstatus(sysfs: &dyn SysfsAccess) -> Vec<(String, String)> {
    let Ok(entries) = sysfs.list_dir("sys/class/watchdog") else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for entry in entries {
        if !entry.starts_with("watchdog") {
            continue;
        }
        let path = format!("sys/class/watchdog/{entry}/bootstatus");
        if let Ok(val) = sysfs.read_to_string(&path) {
            out.push((entry, val.trim().to_string()));
        }
    }
    out
}

/// Read `sys/devices/system/cpu/cpu*/thermal_throttle/*_count` entries as `("cpuN/<metric>", count)`.
pub fn probe_thermal_throttle(sysfs: &dyn SysfsAccess) -> Vec<(String, u64)> {
    let Ok(cpus) = sysfs.list_dir("sys/devices/system/cpu") else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for cpu in cpus {
        let is_cpu_dir = cpu
            .strip_prefix("cpu")
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
        if !is_cpu_dir {
            continue;
        }

        let throttle_dir = format!("sys/devices/system/cpu/{cpu}/thermal_throttle");
        let Ok(files) = sysfs.list_dir(&throttle_dir) else {
            continue;
        };

        for file in files {
            if !file.ends_with("_count") {
                continue;
            }
            let metric_path = format!("{throttle_dir}/{file}");
            if let Ok(text) = sysfs.read_to_string(&metric_path) {
                if let Ok(count) = text.trim().parse::<u64>() {
                    out.push((format!("{cpu}/{file}"), count));
                }
            }
        }
    }
    out
}

/// Pure read-only check for `var/lib/rasdaemon/ras-mc_event.db` existence (no SQLite dependency).
pub fn probe_rasdaemon_status(sysfs: &dyn SysfsAccess) -> String {
    if sysfs.exists("var/lib/rasdaemon/ras-mc_event.db") {
        "present".to_string()
    } else {
        "absent".to_string()
    }
}

/// Raw read-only sysfs metadata probed for each `/sys/block/<dev>` entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawBlockDeviceInfo {
    pub name: String,
    pub ioerr_cnt_raw: Option<String>,
    pub iodone_cnt_raw: Option<String>,
    pub removable: Option<u8>,
    pub size_sectors: Option<u64>,
    pub scsi_type: Option<u32>,
    pub pcie_address: Option<String>,
}

/// Probe `/sys/block/*` read-only metadata (`removable`, `size`, `device/type`,
/// `device/ioerr_cnt`, `device/iodone_cnt`, `device/address`).
pub fn probe_block_devices(sysfs: &dyn SysfsAccess) -> Vec<RawBlockDeviceInfo> {
    let Ok(entries) = sysfs.list_dir("sys/block") else {
        return Vec::new();
    };

    let read_trimmed_nonempty = |path: String| -> Option<String> {
        sysfs
            .read_to_string(&path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let mut out = Vec::with_capacity(entries.len());
    for blk in entries {
        let removable = sysfs
            .read_to_string(&format!("sys/block/{blk}/removable"))
            .ok()
            .and_then(|s| s.trim().parse::<u8>().ok());
        let size_sectors = sysfs
            .read_to_string(&format!("sys/block/{blk}/size"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let scsi_type = sysfs
            .read_to_string(&format!("sys/block/{blk}/device/type"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        let ioerr_cnt_raw = read_trimmed_nonempty(format!("sys/block/{blk}/device/ioerr_cnt"));
        let iodone_cnt_raw = read_trimmed_nonempty(format!("sys/block/{blk}/device/iodone_cnt"));
        let pcie_address = read_trimmed_nonempty(format!("sys/block/{blk}/device/address"));

        out.push(RawBlockDeviceInfo {
            name: blk,
            ioerr_cnt_raw,
            iodone_cnt_raw,
            removable,
            size_sectors,
            scsi_type,
            pcie_address,
        });
    }
    out
}

/// Read raw `var/log/wtmp` bytes through [`SysfsAccess`].
pub fn read_wtmp_bytes(sysfs: &dyn SysfsAccess) -> Result<Vec<u8>, OsError> {
    sysfs.read_bytes("var/log/wtmp")
}

/// Pure read-only probe indicating whether the host OS is actively shutting down
/// (vs. a routine `systemctl restart` / `systemctl stop` of `hwbox-watch.service`).
///
/// Honors `HWBOX_HOST_SHUTTING_DOWN=1|0` for deterministic offline testing.
pub fn is_host_shutting_down(sysfs: &dyn SysfsAccess) -> bool {
    let override_val = std::env::var("HWBOX_HOST_SHUTTING_DOWN").ok();
    is_host_shutting_down_with_override(sysfs, override_val.as_deref())
}

fn is_host_shutting_down_with_override(
    sysfs: &dyn SysfsAccess,
    env_override: Option<&str>,
) -> bool {
    if let Some(raw) = env_override {
        let trimmed = raw.trim();
        if trimmed == "1" {
            return true;
        }
        if trimmed == "0" {
            return false;
        }
    }

    if sysfs.exists("run/systemd/shutdown/scheduled") {
        return true;
    }

    if let Ok(content) = sysfs.read_to_string("run/nologin") {
        let lower = content.to_ascii_lowercase();
        if lower.contains("shutdown")
            || lower.contains("going down")
            || lower.contains("poweroff")
            || lower.contains("reboot")
            || lower.contains("halt")
        {
            return true;
        }
    }

    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("HWBOX_SYSFS_ROOT").is_none() {
            let bin = ["/usr/bin/systemctl", "/bin/systemctl"]
                .into_iter()
                .find(|p| Path::new(p).is_file())
                .unwrap_or("systemctl");

            let mut cmd = Command::new(bin);
            cmd.env_clear()
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .env("LC_ALL", "C")
                .arg("is-system-running");

            if let Ok(output) = run_command_bounded(
                &mut cmd,
                "systemctl",
                Duration::from_millis(300),
                1024,
                1024,
            ) {
                if String::from_utf8_lossy(&output.stdout).trim() == "stopping" {
                    return true;
                }
            }
        }
    }

    false
}

#[cfg(test)]
fn read_bounded_stream<R: Read>(reader: R, max_bytes: usize) -> Vec<u8> {
    crate::cmd_exec::read_bounded_stream(reader, max_bytes).0
}

#[cfg(any(target_os = "linux", test))]
fn run_command_bounded(
    cmd: &mut Command,
    op_name: &'static str,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> Result<crate::cmd_exec::CommandOutput, OsError> {
    crate::cmd_exec::run_prepared_command_bounded(cmd, op_name, timeout, max_stdout, max_stderr)
}

#[cfg(target_os = "linux")]
fn run_journalctl_bounded(
    args: &[&str],
    timeout_ms: u64,
    max_bytes: usize,
    not_found_label: &str,
) -> Result<String, OsError> {
    if max_bytes == 0 {
        return Ok(String::new());
    }

    let bin = ["/usr/bin/journalctl", "/bin/journalctl"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .unwrap_or("journalctl");

    let mut cmd = Command::new(bin);
    cmd.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .args(args);

    let output = run_command_bounded(
        &mut cmd,
        "journalctl",
        Duration::from_millis(timeout_ms),
        max_bytes.saturating_add(4),
        MAX_JOURNALCTL_STDERR_BYTES,
    )?;

    if output.success() {
        let text = String::from_utf8_lossy(&output.stdout);
        return Ok(truncate_utf8_bytes(&text, max_bytes));
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("no persistent journal")
        || lower.contains("failed to look up boot")
        || lower.contains("not found")
        || lower.contains("no entries")
    {
        return Err(OsError::NotFound(format!("{not_found_label}: {stderr}")));
    }

    Err(OsError::Io(format!(
        "journalctl exited with {:?}: {stderr}",
        output.exit_code
    )))
}

/// Read previous-boot kernel/system logs via `journalctl -b -1 --no-pager -o short-unix -n 5000`
/// using a sanitized environment, a 5-second wall-clock timeout, and a 4 MiB stdout cap. Returns
/// [`OsError::NotFound`] if `journalctl` or previous-boot journal data is unavailable.
pub fn read_previous_journald_logs() -> Result<String, OsError> {
    #[cfg(not(target_os = "linux"))]
    {
        Err(OsError::NotFound("journalctl".to_string()))
    }

    #[cfg(target_os = "linux")]
    {
        run_journalctl_bounded(
            &["-b", "-1", "--no-pager", "-o", "short-unix", "-n", "5000"],
            JOURNALCTL_TIMEOUT_MS,
            MAX_JOURNALCTL_STDOUT_BYTES,
            "journald -b -1",
        )
    }
}

/// Read previous-boot PID 1 (`systemd[1]`) logs via
/// `journalctl -b -1 _PID=1 --no-pager -o short-unix -n 5000` (CentOS 7.9 `systemd 219`
/// compatible), filtering out user-session `systemd[<pid!=1>]` shutdown noise.
pub fn read_previous_journald_pid1_logs() -> Result<String, OsError> {
    #[cfg(not(target_os = "linux"))]
    {
        Err(OsError::NotFound("journalctl".to_string()))
    }

    #[cfg(target_os = "linux")]
    {
        run_journalctl_bounded(
            &[
                "-b",
                "-1",
                "_PID=1",
                "--no-pager",
                "-o",
                "short-unix",
                "-n",
                "5000",
            ],
            JOURNALCTL_TIMEOUT_MS,
            MAX_JOURNALCTL_STDOUT_BYTES,
            "journald -b -1 _PID=1",
        )
    }
}

/// Read previous-boot kernel logs via `journalctl -b -1 -k --no-pager -o short-unix -n 5000`.
pub fn read_previous_journald_kernel_logs() -> Result<String, OsError> {
    #[cfg(not(target_os = "linux"))]
    {
        Err(OsError::NotFound("journalctl".to_string()))
    }

    #[cfg(target_os = "linux")]
    {
        run_journalctl_bounded(
            &[
                "-b",
                "-1",
                "-k",
                "--no-pager",
                "-o",
                "short-unix",
                "-n",
                "5000",
            ],
            JOURNALCTL_TIMEOUT_MS,
            MAX_JOURNALCTL_STDOUT_BYTES,
            "journald -b -1 -k",
        )
    }
}

/// Read the single final entry of the previous boot via
/// `journalctl -b -1 --no-pager -o short-unix -n 1` to obtain the exact terminal timestamp.
pub fn read_previous_journald_last_line() -> Result<String, OsError> {
    #[cfg(not(target_os = "linux"))]
    {
        Err(OsError::NotFound("journalctl".to_string()))
    }

    #[cfg(target_os = "linux")]
    {
        run_journalctl_bounded(
            &["-b", "-1", "--no-pager", "-o", "short-unix", "-n", "1"],
            2_000,
            4096,
            "journald -b -1 -n 1",
        )
    }
}

/// Read the trailing `max_lines` entries of the previous boot (`journalctl -b -1 -n <max_lines>
/// --no-pager`) with strict timeout and UTF-8 char-boundary byte cap.
pub fn read_previous_journald_tail(
    max_lines: usize,
    max_bytes: usize,
    timeout_ms: u64,
) -> Result<String, OsError> {
    if max_lines == 0 || max_bytes == 0 {
        return Ok(String::new());
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (max_lines, max_bytes, timeout_ms);
        Err(OsError::NotFound("journalctl".to_string()))
    }

    #[cfg(target_os = "linux")]
    {
        let n_str = max_lines.to_string();
        run_journalctl_bounded(
            &["-b", "-1", "-n", &n_str, "--no-pager"],
            timeout_ms,
            max_bytes,
            "journald -b -1 tail",
        )
    }
}

/// Read previous-boot warning-or-higher kernel errors
/// (`journalctl -b -1 -k -p warning..emerg -n <max_lines> --no-pager`) with strict timeout and
/// UTF-8 char-boundary byte cap.
pub fn read_previous_journald_kernel_err(
    max_lines: usize,
    max_bytes: usize,
    timeout_ms: u64,
) -> Result<String, OsError> {
    if max_lines == 0 || max_bytes == 0 {
        return Ok(String::new());
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (max_lines, max_bytes, timeout_ms);
        Err(OsError::NotFound("journalctl".to_string()))
    }

    #[cfg(target_os = "linux")]
    {
        let n_str = max_lines.to_string();
        run_journalctl_bounded(
            &[
                "-b",
                "-1",
                "-k",
                "-p",
                "warning..emerg",
                "-n",
                &n_str,
                "--no-pager",
            ],
            timeout_ms,
            max_bytes,
            "journald -b -1 -k warning..emerg",
        )
    }
}

/// Read current-boot kernel journal entries (`journalctl -b 0 -k --no-pager -n <max_lines>`)
/// with strict timeout and UTF-8 char-boundary byte cap (used as fallback when `/dev/kmsg` head
/// lacks early boot messages).
pub fn read_current_boot_kernel_journal_head(
    max_lines: usize,
    max_bytes: usize,
    timeout_ms: u64,
) -> Result<String, OsError> {
    if max_lines == 0 || max_bytes == 0 {
        return Ok(String::new());
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (max_lines, max_bytes, timeout_ms);
        Err(OsError::NotFound("journalctl".to_string()))
    }

    #[cfg(target_os = "linux")]
    {
        let n_str = max_lines.to_string();
        run_journalctl_bounded(
            &["-b", "0", "-k", "--no-pager", "-n", &n_str],
            timeout_ms,
            max_bytes,
            "journald -b 0 -k",
        )
    }
}

/// Pure read-only walk of `sys/class/hwmon/hwmon*` (0 subprocesses, sorted, capped at `max_bytes`
/// on a UTF-8 character boundary), reading `name`, `temp*_input`, `power*_input`, `fan*_input`,
/// and optional `*_label` attributes.
pub fn probe_hwmon_snapshot(sysfs: &dyn SysfsAccess, max_bytes: usize) -> Option<String> {
    if max_bytes == 0 {
        return None;
    }

    let entries = sysfs.list_dir("sys/class/hwmon").ok()?;
    let mut out = String::new();

    for hwmon in entries {
        if !hwmon.starts_with("hwmon") {
            continue;
        }
        let dir = format!("sys/class/hwmon/{hwmon}");
        let name = sysfs
            .read_to_string(&format!("{dir}/name"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string());

        let Ok(files) = sysfs.list_dir(&dir) else {
            continue;
        };

        for file in files {
            let is_target_input = file.ends_with("_input")
                && (file.starts_with("temp")
                    || file.starts_with("power")
                    || file.starts_with("fan"));
            if !is_target_input {
                continue;
            }
            let Ok(val_raw) = sysfs.read_to_string(&format!("{dir}/{file}")) else {
                continue;
            };
            let val = val_raw.trim();
            if val.is_empty() {
                continue;
            }

            let label = file
                .strip_suffix("_input")
                .and_then(|prefix| sysfs.read_to_string(&format!("{dir}/{prefix}_label")).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            let line = match label {
                Some(lbl) => format!("{hwmon} ({name}) {file} [{lbl}] = {val}\n"),
                None => format!("{hwmon} ({name}) {file} = {val}\n"),
            };

            if out.len() + line.len() > max_bytes {
                let remaining = max_bytes.saturating_sub(out.len());
                if remaining > 0 {
                    out.push_str(&truncate_utf8_bytes(&line, remaining));
                }
                return (!out.is_empty()).then_some(out);
            }
            out.push_str(&line);
        }
    }

    (!out.is_empty()).then_some(out)
}

/// Safely read up to the last [`MAX_MCELOG_TAIL_BYTES`] (64 KiB) of `<root>/var/log/mcelog`.
///
/// Rejects symlinks and non-regular files via `symlink_metadata` (plus `O_CLOEXEC | O_NOFOLLOW`
/// on Unix) and drops the leading partial line when seeking into files larger than 64 KiB.
pub fn read_mcelog_tail(sysfs: &RealSysfs) -> Option<String> {
    let path = sysfs.root().join("var/log/mcelog");
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }

    let mut file = opts.open(&path).ok()?;
    let opened_meta = file.metadata().ok()?;
    if !opened_meta.file_type().is_file() {
        return None;
    }

    let file_len = opened_meta.len();
    if file_len == 0 {
        return None;
    }

    let truncated = file_len > MAX_MCELOG_TAIL_BYTES as u64;
    if truncated {
        file.seek(SeekFrom::End(-(MAX_MCELOG_TAIL_BYTES as i64)))
            .ok()?;
    }

    let mut buf = Vec::with_capacity((file_len as usize).min(MAX_MCELOG_TAIL_BYTES));
    file.take(MAX_MCELOG_TAIL_BYTES as u64)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.is_empty() {
        return None;
    }

    let out = keep_tail_utf8_bytes(&buf, MAX_MCELOG_TAIL_BYTES, truncated);
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Host CPU frequency, RAPL power-limit, and vendor baseline read purely from sysfs/procfs.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HostPowerFreqBaseline {
    pub base_freq_mhz: Option<u32>,
    pub max_freq_mhz: Option<u32>,
    pub spec_tdp_w: Option<f32>,
    pub pl1_w: Option<f32>,
    pub pl2_w: Option<f32>,
    pub cpu_vendor: Option<String>,
}

fn parse_cpufreq_khz_to_mhz(sysfs: &dyn SysfsAccess, rel_path: &str) -> Option<u32> {
    let raw = sysfs.read_to_string(rel_path).ok()?;
    let khz = raw.trim().parse::<u64>().ok()?;
    if khz == 0 {
        return None;
    }
    u32::try_from(khz / 1_000).ok().filter(|&mhz| mhz > 0)
}

fn parse_rapl_uw_to_watts(sysfs: &dyn SysfsAccess, filename: &str) -> Option<f32> {
    let primary = format!("sys/class/powercap/intel-rapl:0/{filename}");
    let fallback = format!("sys/class/powercap/intel-rapl_0/{filename}");
    let raw = sysfs
        .read_to_string(&primary)
        .or_else(|_| sysfs.read_to_string(&fallback))
        .ok()?;
    let uw = raw.trim().parse::<u64>().ok()?;
    if uw == 0 {
        return None;
    }
    let watts = (uw as f64) / 1_000_000.0;
    if !watts.is_finite() || watts <= 0.0 || watts > 5_000.0 {
        return None;
    }
    Some(watts as f32)
}

/// Probe CPU base/max frequency (`cpufreq`), RAPL power limits (`powercap`), and CPU vendor
/// (`proc/cpuinfo`, bounded to 16 KiB) purely through [`SysfsAccess`].
pub fn probe_host_power_freq_baseline(sysfs: &dyn SysfsAccess) -> HostPowerFreqBaseline {
    let base_freq_mhz =
        parse_cpufreq_khz_to_mhz(sysfs, "sys/devices/system/cpu/cpu0/cpufreq/base_frequency");
    let max_freq_mhz = parse_cpufreq_khz_to_mhz(
        sysfs,
        "sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq",
    );

    let pl1_w = parse_rapl_uw_to_watts(sysfs, "constraint_0_power_limit_uw");
    let pl2_w = parse_rapl_uw_to_watts(sysfs, "constraint_1_power_limit_uw");
    let spec_tdp_w = parse_rapl_uw_to_watts(sysfs, "constraint_0_max_power_uw");

    let cpu_vendor = sysfs
        .read_bytes_bounded("proc/cpuinfo", 16 * 1024)
        .ok()
        .and_then(|bytes| {
            let text = String::from_utf8_lossy(&bytes);
            if text.contains("GenuineIntel") {
                Some("intel".to_string())
            } else if text.contains("AuthenticAMD") {
                Some("amd".to_string())
            } else {
                None
            }
        });

    HostPowerFreqBaseline {
        base_freq_mhz,
        max_freq_mhz,
        spec_tdp_w,
        pl1_w,
        pl2_w,
        cpu_vendor,
    }
}

/// Maximum recursion depth below `/var/lib/systemd/pstore`.
pub const MAX_SYSTEMD_PSTORE_DEPTH: usize = 3;

/// Maximum number of archived pstore files salvaged from `/var/lib/systemd/pstore`.
pub const MAX_SYSTEMD_PSTORE_FILES: usize = 64;

/// Maximum per-file byte budget (1 MiB) for `/var/lib/systemd/pstore` salvage.
pub const MAX_SYSTEMD_PSTORE_FILE_BYTES: usize = 1024 * 1024;

/// Maximum total byte budget (8 MiB) across all `/var/lib/systemd/pstore` artifacts.
pub const MAX_SYSTEMD_PSTORE_TOTAL_BYTES: usize = 8 * 1024 * 1024;

/// Maximum byte size (32 MiB) accepted when reading an optional read-only rasdaemon `-wal` sidecar.
pub const MAX_RASDAEMON_WAL_BYTES: u64 = 32 * 1024 * 1024;

/// A read-only pstore artifact salvaged from `/var/lib/systemd/pstore` across reboots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PstoreArtifact {
    pub rel_path: String,
    pub filename: String,
    pub sha256: String,
    pub bytes: Vec<u8>,
}

fn is_salvageable_systemd_pstore_name(name: &str) -> bool {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return false;
    }
    name.starts_with("erst-")
        || name.starts_with("dmesg-")
        || name.starts_with("console-")
        || name.starts_with("mce-")
        || name == "dmesg.txt"
        || name == "console.txt"
}

fn walk_systemd_pstore(
    sysfs: &dyn SysfsAccess,
    rel_dir: &str,
    rel_prefix: &str,
    depth: usize,
    seen_hashes: &mut HashSet<String>,
    total_bytes: &mut usize,
    out: &mut Vec<PstoreArtifact>,
) {
    if depth > MAX_SYSTEMD_PSTORE_DEPTH
        || out.len() >= MAX_SYSTEMD_PSTORE_FILES
        || *total_bytes >= MAX_SYSTEMD_PSTORE_TOTAL_BYTES
    {
        return;
    }

    let Ok(entries) = sysfs.list_dir(rel_dir) else {
        return;
    };

    for entry in entries {
        if out.len() >= MAX_SYSTEMD_PSTORE_FILES || *total_bytes >= MAX_SYSTEMD_PSTORE_TOTAL_BYTES {
            break;
        }
        if !is_safe_kdump_entry_name(&entry) {
            continue;
        }

        let child_sysfs_path = format!("{rel_dir}/{entry}");
        // Strictly skip symlinks (both directory and file symlinks).
        if sysfs.read_link(&child_sysfs_path).is_ok() {
            continue;
        }

        let child_rel = if rel_prefix.is_empty() {
            entry.clone()
        } else {
            format!("{rel_prefix}/{entry}")
        };

        // If child is a subdirectory, recurse only while depth < MAX_SYSTEMD_PSTORE_DEPTH.
        if sysfs.list_dir(&child_sysfs_path).is_ok() {
            if depth < MAX_SYSTEMD_PSTORE_DEPTH {
                walk_systemd_pstore(
                    sysfs,
                    &child_sysfs_path,
                    &child_rel,
                    depth + 1,
                    seen_hashes,
                    total_bytes,
                    out,
                );
            }
            continue;
        }

        if !is_salvageable_systemd_pstore_name(&entry) {
            continue;
        }

        let remaining_total = MAX_SYSTEMD_PSTORE_TOTAL_BYTES.saturating_sub(*total_bytes);
        if remaining_total == 0 {
            break;
        }
        let per_file_cap = MAX_SYSTEMD_PSTORE_FILE_BYTES.min(remaining_total);

        let Ok(bytes) = sysfs.read_bytes_bounded(&child_sysfs_path, per_file_cap) else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }

        let sha256 = hwbox_proto::hash::sha256_hex(&bytes);
        if seen_hashes.insert(sha256.clone()) {
            *total_bytes = total_bytes.saturating_add(bytes.len());
            out.push(PstoreArtifact {
                rel_path: child_rel,
                filename: entry,
                sha256,
                bytes,
            });
        }
    }
}

/// Recursively salvage archived pstore files under `/var/lib/systemd/pstore` strictly read-only.
///
/// Enforces bounded recursion depth (`<= 3`), bounded file count (`<= 64`), bounded bytes,
/// SHA-256 deduplication, and symlink rejection.
pub fn salvage_systemd_pstore(sysfs: &dyn SysfsAccess) -> Vec<PstoreArtifact> {
    const ROOT_REL: &str = "var/lib/systemd/pstore";
    if sysfs.read_link(ROOT_REL).is_ok() {
        return Vec::new();
    }
    let mut seen_hashes = HashSet::new();
    let mut total_bytes = 0usize;
    let mut out = Vec::new();
    walk_systemd_pstore(
        sysfs,
        ROOT_REL,
        "",
        0,
        &mut seen_hashes,
        &mut total_bytes,
        &mut out,
    );
    out
}

/// Bounded head+tail excerpt of a kdump `vmcore-dmesg.txt` (or `dmesg.txt`) text file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdumpVmcoreExcerpt {
    pub crash_dir: String,
    pub mtime_utc: Option<String>,
    pub head: String,
    pub tail: String,
    pub total_bytes: u64,
    pub truncated: bool,
}

fn resolve_under_root(sysfs_root: Option<&Path>, rel: &str) -> Option<PathBuf> {
    if let Some(root) = sysfs_root {
        return Some(root.join(rel));
    }
    if let Some(env_root) = std::env::var_os(ENV_SYSFS_ROOT).filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(env_root).join(rel));
    }
    #[cfg(unix)]
    {
        Some(PathBuf::from("/").join(rel))
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn open_regular_readonly(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(false).create(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    opts.open(path)
}

/// Scan `/var/crash/*/vmcore-dmesg.txt` (and fallback `/var/crash/*/dmesg.txt`), reading ONLY the
/// first `head_bytes` and last `tail_bytes` via `Seek` so multi-hundred-MiB dmesg dumps stay fast
/// and bounded.
///
/// Strictly read-only; NEVER opens, stats, or reads binary `vmcore` dump files, and rejects
/// symlinks.
pub fn read_kdump_vmcore_dmesg_head_tail(
    sysfs_root: Option<&Path>,
    max_dirs: usize,
    head_bytes: usize,
    tail_bytes: usize,
) -> Result<Vec<KdumpVmcoreExcerpt>, OsError> {
    if max_dirs == 0 {
        return Ok(Vec::new());
    }

    let Some(crash_root) = resolve_under_root(sysfs_root, "var/crash") else {
        return Err(OsError::NotFound("/var/crash".to_string()));
    };

    let root_meta = fs::symlink_metadata(&crash_root).map_err(|e| match e.kind() {
        ErrorKind::NotFound => OsError::NotFound("/var/crash".to_string()),
        ErrorKind::PermissionDenied => OsError::PermissionDenied("/var/crash".to_string()),
        _ => OsError::Io(format!("/var/crash metadata failed: {e}")),
    })?;
    if root_meta.file_type().is_symlink() {
        return Err(OsError::SecurityViolation(
            "refused to follow symlink /var/crash".to_string(),
        ));
    }
    if !root_meta.file_type().is_dir() {
        return Err(OsError::NotFound("/var/crash".to_string()));
    }

    let read_dir = fs::read_dir(&crash_root).map_err(|e| match e.kind() {
        ErrorKind::NotFound => OsError::NotFound("/var/crash".to_string()),
        ErrorKind::PermissionDenied => OsError::PermissionDenied("/var/crash".to_string()),
        _ => OsError::Io(format!("/var/crash read_dir failed: {e}")),
    })?;

    struct CrashCandidate {
        dir_name: String,
        dmesg_path: PathBuf,
        mtime: SystemTime,
    }

    let mut candidates = Vec::new();

    for entry_res in read_dir {
        let Ok(entry) = entry_res else {
            continue;
        };
        let dir_name = entry.file_name().to_string_lossy().into_owned();
        if !is_safe_kdump_entry_name(&dir_name) {
            continue;
        }
        let dir_path = crash_root.join(&dir_name);
        let Ok(dir_meta) = fs::symlink_metadata(&dir_path) else {
            continue;
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            continue;
        }

        // Only inspect text dmesg filenames; never touch binary `vmcore`.
        let mut selected: Option<(PathBuf, SystemTime)> = None;
        for fname in ["vmcore-dmesg.txt", "dmesg.txt"] {
            let candidate_path = dir_path.join(fname);
            if let Ok(meta) = fs::symlink_metadata(&candidate_path) {
                if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                    let mtime = meta
                        .modified()
                        .ok()
                        .or_else(|| dir_meta.modified().ok())
                        .unwrap_or(UNIX_EPOCH);
                    selected = Some((candidate_path, mtime));
                    break;
                }
            }
        }

        if let Some((dmesg_path, mtime)) = selected {
            candidates.push(CrashCandidate {
                dir_name,
                dmesg_path,
                mtime,
            });
        }
    }

    // Prioritize newest crash directories first, deterministic tie-breaker by name.
    candidates.sort_by(|a, b| {
        b.mtime
            .cmp(&a.mtime)
            .then_with(|| a.dir_name.cmp(&b.dir_name))
    });
    candidates.truncate(max_dirs);

    let mut results = Vec::new();
    let mut eacces_count = 0usize;
    let total_candidates = candidates.len();

    for cand in candidates {
        let mut file = match open_regular_readonly(&cand.dmesg_path) {
            Ok(f) => f,
            Err(err) => {
                if err.kind() == ErrorKind::PermissionDenied {
                    eacces_count += 1;
                }
                continue;
            }
        };

        let Ok(opened_meta) = file.metadata() else {
            continue;
        };
        if !opened_meta.file_type().is_file() {
            continue;
        }

        let total_bytes = opened_meta.len();
        let mtime_utc = opened_meta
            .modified()
            .ok()
            .or(Some(cand.mtime))
            .and_then(system_time_to_epoch_s)
            .map(hwbox_proto::report::format_utc_iso8601);

        let head_u64 = head_bytes as u64;
        let tail_u64 = tail_bytes as u64;
        let combined_u64 = head_u64.saturating_add(tail_u64);

        let (head, tail, truncated) = if total_bytes == 0 {
            (String::new(), String::new(), false)
        } else if total_bytes <= head_u64 {
            let mut buf = Vec::with_capacity((total_bytes as usize).min(64 * 1024));
            if file.take(head_u64).read_to_end(&mut buf).is_err() {
                continue;
            }
            let text = String::from_utf8_lossy(&buf);
            (truncate_utf8_bytes(&text, head_bytes), String::new(), false)
        } else if total_bytes <= combined_u64 {
            let mut head_buf = Vec::with_capacity(head_bytes.min(64 * 1024));
            if (&file).take(head_u64).read_to_end(&mut head_buf).is_err() {
                continue;
            }
            let rem = (total_bytes - head_u64) as usize;
            let mut tail_buf = Vec::with_capacity(rem.min(64 * 1024));
            if (&file).take(rem as u64).read_to_end(&mut tail_buf).is_err() {
                continue;
            }
            let head_str = truncate_utf8_bytes(&String::from_utf8_lossy(&head_buf), head_bytes);
            let tail_str = keep_tail_utf8_bytes(&tail_buf, tail_bytes, false);
            (head_str, tail_str, false)
        } else {
            let mut head_buf = Vec::with_capacity(head_bytes.min(64 * 1024));
            if head_bytes > 0 && (&file).take(head_u64).read_to_end(&mut head_buf).is_err() {
                continue;
            }
            let head_str = truncate_utf8_bytes(&String::from_utf8_lossy(&head_buf), head_bytes);

            let tail_str = if tail_bytes > 0 {
                let seek_back = i64::try_from(tail_bytes).unwrap_or(i64::MAX);
                if file.seek(SeekFrom::End(-seek_back)).is_err() {
                    continue;
                }
                let mut tail_buf = Vec::with_capacity(tail_bytes.min(64 * 1024));
                if file.take(tail_u64).read_to_end(&mut tail_buf).is_err() {
                    continue;
                }
                keep_tail_utf8_bytes(&tail_buf, tail_bytes, true)
            } else {
                String::new()
            };

            (head_str, tail_str, true)
        };

        results.push(KdumpVmcoreExcerpt {
            crash_dir: cand.dir_name,
            mtime_utc,
            head,
            tail,
            total_bytes,
            truncated,
        });
    }

    if results.is_empty() && total_candidates > 0 && eacces_count == total_candidates {
        return Err(OsError::PermissionDenied(
            "permission denied reading /var/crash/*/vmcore-dmesg.txt".to_string(),
        ));
    }

    Ok(results)
}

/// Strictly read-only file handle over `/var/lib/rasdaemon/ras-mc_event.db` and its optional
/// `-wal` sidecar.
///
/// Opens the database with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` (Unix), never opens read-write,
/// and never creates `-wal` or `-shm` sidecars in `/var/lib/rasdaemon`.
#[derive(Debug)]
pub struct RasdaemonDbReader {
    file: File,
    db_len: u64,
    wal: Option<Vec<u8>>,
}

impl RasdaemonDbReader {
    /// Open `/var/lib/rasdaemon/ras-mc_event.db` (or `<sysfs_root>/var/lib/rasdaemon/ras-mc_event.db`)
    /// strictly read-only, enforcing `max_db_bytes` and symlink rejection.
    ///
    /// Also reads `/var/lib/rasdaemon/ras-mc_event.db-wal` into memory if it already exists as a
    /// regular non-symlink file `<= 32 MiB`.
    pub fn open(sysfs_root: Option<&Path>, max_db_bytes: u64) -> Result<Self, OsError> {
        const DB_REL: &str = "var/lib/rasdaemon/ras-mc_event.db";
        let Some(db_path) = resolve_under_root(sysfs_root, DB_REL) else {
            return Err(OsError::NotFound(format!("/{DB_REL}")));
        };

        if let Some(parent) = db_path.parent() {
            if let Ok(parent_meta) = fs::symlink_metadata(parent) {
                if parent_meta.file_type().is_symlink() {
                    return Err(OsError::SecurityViolation(
                        "refused to follow symlink /var/lib/rasdaemon".to_string(),
                    ));
                }
            }
        }

        let meta = fs::symlink_metadata(&db_path).map_err(|e| match e.kind() {
            ErrorKind::NotFound => OsError::NotFound(format!("/{DB_REL}")),
            ErrorKind::PermissionDenied => OsError::PermissionDenied(format!("/{DB_REL}")),
            _ => OsError::Io(format!("/{DB_REL} metadata failed: {e}")),
        })?;
        if meta.file_type().is_symlink() {
            return Err(OsError::SecurityViolation(format!(
                "refused to follow symlink /{DB_REL}"
            )));
        }
        if !meta.file_type().is_file() {
            return Err(OsError::SecurityViolation(format!(
                "/{DB_REL} is not a regular file"
            )));
        }
        if meta.len() > max_db_bytes {
            return Err(OsError::LimitExceeded {
                path: format!("/{DB_REL}"),
                limit: usize::try_from(max_db_bytes).unwrap_or(usize::MAX),
            });
        }

        let file = open_regular_readonly(&db_path).map_err(|e| {
            #[cfg(unix)]
            if e.raw_os_error() == Some(libc::ELOOP) {
                return OsError::SecurityViolation(format!(
                    "refused to follow symlink (ELOOP) /{DB_REL}"
                ));
            }
            match e.kind() {
                ErrorKind::NotFound => OsError::NotFound(format!("/{DB_REL}")),
                ErrorKind::PermissionDenied => OsError::PermissionDenied(format!("/{DB_REL}")),
                _ => OsError::Io(format!("open /{DB_REL} failed: {e}")),
            }
        })?;

        let opened_meta = file
            .metadata()
            .map_err(|e| OsError::Io(format!("fstat /{DB_REL} failed: {e}")))?;
        if !opened_meta.file_type().is_file() {
            return Err(OsError::SecurityViolation(format!(
                "/{DB_REL} is not a regular file"
            )));
        }
        let db_len = opened_meta.len();
        if db_len > max_db_bytes {
            return Err(OsError::LimitExceeded {
                path: format!("/{DB_REL}"),
                limit: usize::try_from(max_db_bytes).unwrap_or(usize::MAX),
            });
        }

        let wal = db_path
            .parent()
            .map(|dir| dir.join("ras-mc_event.db-wal"))
            .and_then(|wal_path| read_optional_wal_readonly(&wal_path));

        Ok(Self { file, db_len, wal })
    }

    /// Byte length of the opened main SQLite database file.
    pub fn db_len(&self) -> u64 {
        self.db_len
    }

    /// Read exact bytes from the main database file at byte `offset` without mutating file state.
    pub fn read_db_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), OsError> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| OsError::Io("rasdaemon DB read offset overflow".to_string()))?;
        if end > self.db_len {
            return Err(OsError::Io(format!(
                "rasdaemon DB read out of bounds: offset={offset} len={} db_len={}",
                buf.len(),
                self.db_len
            )));
        }
        if buf.is_empty() {
            return Ok(());
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file
                .read_exact_at(buf, offset)
                .map_err(|e| OsError::Io(format!("rasdaemon DB pread at {offset} failed: {e}")))
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let mut done = 0usize;
            while done < buf.len() {
                let n = self
                    .file
                    .seek_read(&mut buf[done..], offset + done as u64)
                    .map_err(|e| {
                        OsError::Io(format!(
                            "rasdaemon DB seek_read at {} failed: {e}",
                            offset + done as u64
                        ))
                    })?;
                if n == 0 {
                    return Err(OsError::Io(format!(
                        "unexpected EOF reading rasdaemon DB at {}",
                        offset + done as u64
                    )));
                }
                done += n;
            }
            Ok(())
        }
    }

    /// Optional read-only snapshot of `ras-mc_event.db-wal` if present and `<= 32 MiB`.
    pub fn wal_bytes(&self) -> Option<&[u8]> {
        self.wal.as_deref()
    }
}

fn read_optional_wal_readonly(wal_path: &Path) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(wal_path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    if meta.len() == 0 || meta.len() > MAX_RASDAEMON_WAL_BYTES {
        return None;
    }
    let file = open_regular_readonly(wal_path).ok()?;
    let opened_meta = file.metadata().ok()?;
    if !opened_meta.file_type().is_file()
        || opened_meta.len() == 0
        || opened_meta.len() > MAX_RASDAEMON_WAL_BYTES
    {
        return None;
    }
    let mut buf = Vec::with_capacity((opened_meta.len() as usize).min(256 * 1024));
    file.take(MAX_RASDAEMON_WAL_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.is_empty() || (buf.len() as u64) > MAX_RASDAEMON_WAL_BYTES {
        return None;
    }
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sysfs::RealSysfs;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn salvages_and_deduplicates_pstore_and_probes_system_files() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("hwbox-pstore-test-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        fs::create_dir_all(root.join("sys/fs/pstore")).unwrap();
        fs::write(root.join("sys/fs/pstore/erst-1"), b"CPER-DATA").unwrap();
        fs::write(root.join("sys/fs/pstore/erst-2"), b"CPER-DATA").unwrap();
        fs::write(root.join("sys/fs/pstore/dmesg-efi-1"), b"panic log\n").unwrap();
        fs::write(root.join("sys/fs/pstore/console-ramoops-0"), b"console\n").unwrap();
        fs::write(root.join("sys/fs/pstore/ignored-file"), b"nope").unwrap();

        fs::create_dir_all(root.join("var/crash/192.0.2.10-2026-12-02")).unwrap();
        fs::create_dir_all(root.join("sys/class/watchdog/watchdog0")).unwrap();
        fs::write(
            root.join("sys/class/watchdog/watchdog0/bootstatus"),
            b"32\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("sys/devices/system/cpu/cpu0/thermal_throttle")).unwrap();
        fs::write(
            root.join("sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count"),
            b"7\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("var/lib/rasdaemon")).unwrap();
        fs::write(root.join("var/lib/rasdaemon/ras-mc_event.db"), b"sqlite").unwrap();
        fs::create_dir_all(root.join("var/log")).unwrap();
        fs::write(root.join("var/log/wtmp"), b"\x01\x02\x03\x04").unwrap();

        let sysfs = RealSysfs::with_root(&root);
        let out_dir = root.join("salvaged_out");
        let files = salvage_pstore(&sysfs, Some(&out_dir)).unwrap();
        assert_eq!(files.len(), 3);
        assert_eq!(files[0].filename, "console-ramoops-0");
        assert_eq!(files[1].filename, "dmesg-efi-1");
        assert_eq!(files[2].filename, "erst-1");
        assert!(out_dir.join("erst-1").is_file());
        assert!(!out_dir.join("erst-2").exists());

        assert_eq!(
            probe_kdump_dir(&sysfs),
            vec!["192.0.2.10-2026-12-02".to_string()]
        );
        assert_eq!(
            probe_watchdog_bootstatus(&sysfs),
            vec![("watchdog0".to_string(), "32".to_string())]
        );
        assert_eq!(
            probe_thermal_throttle(&sysfs),
            vec![("cpu0/package_throttle_count".to_string(), 7)]
        );
        assert_eq!(probe_rasdaemon_status(&sysfs), "present");
        assert_eq!(read_wtmp_bytes(&sysfs).unwrap(), b"\x01\x02\x03\x04");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn bounded_stream_caps_output_size() {
        let input = vec![b'A'; 16 * 1024];
        let captured = read_bounded_stream(std::io::Cursor::new(input), 1024);
        assert_eq!(captured.len(), 1024);
        assert!(captured.iter().all(|&b| b == b'A'));
    }

    #[test]
    fn run_command_bounded_kills_hung_subprocess_on_timeout() {
        #[cfg(unix)]
        let mut cmd = {
            let mut c = Command::new("sleep");
            c.arg("5");
            c
        };
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("ping");
            c.args(["-n", "6", "::1"]);
            c
        };

        let start = std::time::Instant::now();
        let res = run_command_bounded(
            &mut cmd,
            "journalctl",
            Duration::from_millis(150),
            MAX_JOURNALCTL_STDOUT_BYTES,
            MAX_JOURNALCTL_STDERR_BYTES,
        );
        assert!(matches!(res, Err(OsError::Timeout("journalctl"))));
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "hung subprocess was not terminated promptly"
        );
    }

    #[test]
    fn run_command_bounded_captures_stdout_stderr_and_status() {
        #[cfg(unix)]
        let mut cmd = {
            let mut c = Command::new("sh");
            c.args(["-c", "printf 'hwbox-ok'"]);
            c
        };
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", "echo hwbox-ok"]);
            c
        };

        let out = run_command_bounded(
            &mut cmd,
            "echo",
            Duration::from_secs(5),
            MAX_JOURNALCTL_STDOUT_BYTES,
            MAX_JOURNALCTL_STDERR_BYTES,
        )
        .unwrap();
        assert!(out.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("hwbox-ok"));
        assert!(out.stderr.is_empty());
    }

    #[test]
    fn probes_block_devices_real_usb_rom_and_minimal_old_kernel() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hwbox-block-probe-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let sysfs = RealSysfs::with_root(&root);
        // Absent sys/block returns empty vec cleanly.
        assert!(probe_block_devices(&sysfs).is_empty());

        // Real fixed SSD (sda)
        fs::create_dir_all(root.join("sys/block/sda/device")).unwrap();
        fs::write(root.join("sys/block/sda/removable"), b"0\n").unwrap();
        fs::write(root.join("sys/block/sda/size"), b"1000000\n").unwrap();
        fs::write(root.join("sys/block/sda/device/type"), b"0\n").unwrap();
        fs::write(root.join("sys/block/sda/device/ioerr_cnt"), b"0x6\n").unwrap();
        fs::write(root.join("sys/block/sda/device/iodone_cnt"), b"0x100\n").unwrap();
        fs::write(root.join("sys/block/sda/device/address"), b"0000:01:00.0\n").unwrap();

        // USB virtual disk (sdb)
        fs::create_dir_all(root.join("sys/block/sdb/device")).unwrap();
        fs::write(root.join("sys/block/sdb/removable"), b"1\n").unwrap();
        fs::write(root.join("sys/block/sdb/size"), b"0\n").unwrap();
        fs::write(root.join("sys/block/sdb/device/ioerr_cnt"), b"0x3de\n").unwrap();

        // CD/DVD-ROM (sr0)
        fs::create_dir_all(root.join("sys/block/sr0/device")).unwrap();
        fs::write(root.join("sys/block/sr0/removable"), b"1\n").unwrap();
        fs::write(root.join("sys/block/sr0/device/type"), b"5\n").unwrap();

        // Minimal old-kernel entry missing optional sysfs files
        fs::create_dir_all(root.join("sys/block/loop0")).unwrap();

        let probed = probe_block_devices(&sysfs);
        assert_eq!(
            probed,
            vec![
                RawBlockDeviceInfo {
                    name: "loop0".to_string(),
                    ioerr_cnt_raw: None,
                    iodone_cnt_raw: None,
                    removable: None,
                    size_sectors: None,
                    scsi_type: None,
                    pcie_address: None,
                },
                RawBlockDeviceInfo {
                    name: "sda".to_string(),
                    ioerr_cnt_raw: Some("0x6".to_string()),
                    iodone_cnt_raw: Some("0x100".to_string()),
                    removable: Some(0),
                    size_sectors: Some(1_000_000),
                    scsi_type: Some(0),
                    pcie_address: Some("0000:01:00.0".to_string()),
                },
                RawBlockDeviceInfo {
                    name: "sdb".to_string(),
                    ioerr_cnt_raw: Some("0x3de".to_string()),
                    iodone_cnt_raw: None,
                    removable: Some(1),
                    size_sectors: Some(0),
                    scsi_type: None,
                    pcie_address: None,
                },
                RawBlockDeviceInfo {
                    name: "sr0".to_string(),
                    ioerr_cnt_raw: None,
                    iodone_cnt_raw: None,
                    removable: Some(1),
                    size_sectors: None,
                    scsi_type: Some(5),
                    pcie_address: None,
                },
            ]
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn host_shutdown_probe_honors_override_scheduled_and_nologin() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hwbox-shutdown-probe-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let sysfs = RealSysfs::with_root(&root);

        // Absent files -> false
        assert!(!is_host_shutting_down_with_override(&sysfs, None));
        // Override "1" -> true even without files
        assert!(is_host_shutting_down_with_override(&sysfs, Some("1")));
        assert!(is_host_shutting_down_with_override(&sysfs, Some(" 1 \n")));

        // run/nologin with non-shutdown boot message -> false
        fs::create_dir_all(root.join("run")).unwrap();
        fs::write(
            root.join("run/nologin"),
            b"System is booting up. Unprivileged users are not permitted to log in yet.\n",
        )
        .unwrap();
        assert!(!is_host_shutting_down_with_override(&sysfs, None));

        // run/nologin with shutdown hints -> true
        for msg in [
            "System is going down for maintenance",
            "Scheduled SHUTDOWN in progress",
            "Host PowerOff initiated",
            "Initiating system reboot now",
            "Preparing system halt",
        ] {
            fs::write(root.join("run/nologin"), msg.as_bytes()).unwrap();
            assert!(
                is_host_shutting_down_with_override(&sysfs, None),
                "expected shutdown hint to match: {msg}"
            );
        }

        // Remove nologin, create run/systemd/shutdown/scheduled -> true
        fs::remove_file(root.join("run/nologin")).unwrap();
        assert!(!is_host_shutting_down_with_override(&sysfs, None));
        fs::create_dir_all(root.join("run/systemd/shutdown")).unwrap();
        fs::write(
            root.join("run/systemd/shutdown/scheduled"),
            b"USEC=1700000000000000\nMODE=poweroff\n",
        )
        .unwrap();
        assert!(is_host_shutting_down_with_override(&sysfs, None));
        // Override "0" forces false even when scheduled file exists
        assert!(!is_host_shutting_down_with_override(&sysfs, Some("0")));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn truncate_utf8_bytes_never_panics_on_multibyte_boundaries() {
        let s = "abc中文🔥def";
        for cap in 0..=s.len() + 2 {
            let cut = truncate_utf8_bytes(s, cap);
            assert!(cut.len() <= cap);
            assert!(s.starts_with(&cut));
        }
        assert_eq!(truncate_utf8_bytes("hello", 10), "hello");
        assert_eq!(truncate_utf8_bytes("中文", 2), "");
        assert_eq!(truncate_utf8_bytes("中文", 3), "中");
        assert_eq!(truncate_utf8_bytes("中文", 5), "中");
        assert_eq!(truncate_utf8_bytes("中文", 6), "中文");
    }

    #[test]
    fn probe_hwmon_snapshot_walks_sorted_sensors_and_respects_cap() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hwbox-hwmon-probe-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let sysfs = RealSysfs::with_root(&root);
        assert!(probe_hwmon_snapshot(&sysfs, 32 * 1024).is_none());

        fs::create_dir_all(root.join("sys/class/hwmon/hwmon0")).unwrap();
        fs::write(root.join("sys/class/hwmon/hwmon0/name"), b"k10temp\n").unwrap();
        fs::write(root.join("sys/class/hwmon/hwmon0/temp1_label"), b"Tctl\n").unwrap();
        fs::write(root.join("sys/class/hwmon/hwmon0/temp1_input"), b"64500\n").unwrap();
        fs::write(
            root.join("sys/class/hwmon/hwmon0/power1_input"),
            b"285000000\n",
        )
        .unwrap();
        fs::write(root.join("sys/class/hwmon/hwmon0/ignored_attr"), b"99\n").unwrap();

        fs::create_dir_all(root.join("sys/class/hwmon/hwmon1")).unwrap();
        fs::write(root.join("sys/class/hwmon/hwmon1/name"), b"nct6775\n").unwrap();
        fs::write(root.join("sys/class/hwmon/hwmon1/fan1_label"), b"CPU_FAN\n").unwrap();
        fs::write(root.join("sys/class/hwmon/hwmon1/fan1_input"), b"1850\n").unwrap();

        let snap = probe_hwmon_snapshot(&sysfs, 32 * 1024).expect("hwmon snapshot");
        assert!(snap.contains("hwmon0 (k10temp) power1_input = 285000000"));
        assert!(snap.contains("hwmon0 (k10temp) temp1_input [Tctl] = 64500"));
        assert!(snap.contains("hwmon1 (nct6775) fan1_input [CPU_FAN] = 1850"));
        assert!(!snap.contains("ignored_attr"));

        // Verify strict byte cap
        let capped = probe_hwmon_snapshot(&sysfs, 32).expect("capped snapshot");
        assert!(capped.len() <= 32);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn read_mcelog_tail_handles_missing_small_large_and_non_regular() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hwbox-mcelog-tail-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("var/log")).unwrap();

        let sysfs = RealSysfs::with_root(&root);
        // Missing -> None
        assert!(read_mcelog_tail(&sysfs).is_none());

        // Empty -> None
        let mcelog_path = root.join("var/log/mcelog");
        fs::write(&mcelog_path, b"").unwrap();
        assert!(read_mcelog_tail(&sysfs).is_none());

        // Small file <= 64 KiB -> full content preserved
        let small = "Hardware event. This is not a software error.\nMCE 0\nCPU 2 BANK 4\n";
        fs::write(&mcelog_path, small.as_bytes()).unwrap();
        assert_eq!(read_mcelog_tail(&sysfs).as_deref(), Some(small));

        // Large file > 64 KiB -> tail <= 64 KiB, first partial line dropped, trailing lines intact
        let mut big = String::with_capacity(MAX_MCELOG_TAIL_BYTES + 8192);
        for idx in 0..2000usize {
            big.push_str(&format!(
                "line-{idx:04} MCE padding-0123456789abcdef0123456789abcdef\n"
            ));
        }
        assert!(big.len() > MAX_MCELOG_TAIL_BYTES);
        fs::write(&mcelog_path, big.as_bytes()).unwrap();
        let tail = read_mcelog_tail(&sysfs).expect("large mcelog tail");
        assert!(tail.len() <= MAX_MCELOG_TAIL_BYTES);
        assert!(tail.ends_with("line-1999 MCE padding-0123456789abcdef0123456789abcdef\n"));
        // Verify first line in tail is a complete line starting with "line-"
        let first_line = tail.lines().next().expect("first line");
        assert!(
            first_line.starts_with("line-"),
            "expected partial first line to be dropped, got: {first_line}"
        );
        assert!(!tail.contains("line-0000"));

        // Non-regular directory at var/log/mcelog -> None
        fs::remove_file(&mcelog_path).unwrap();
        fs::create_dir_all(&mcelog_path).unwrap();
        assert!(read_mcelog_tail(&sysfs).is_none());
        fs::remove_dir_all(&mcelog_path).unwrap();

        #[cfg(unix)]
        {
            let target = root.join("outside.log");
            fs::write(&target, b"MCE 0\n").unwrap();
            std::os::unix::fs::symlink(&target, &mcelog_path).unwrap();
            assert!(
                read_mcelog_tail(&sysfs).is_none(),
                "symlink var/log/mcelog must be rejected"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn read_mcelog_tail_caps_invalid_utf8_expansion_and_keeps_newest_lines() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hwbox-mcelog-utf8-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("var/log")).unwrap();

        let sysfs = RealSysfs::with_root(&root);
        let mcelog_path = root.join("var/log/mcelog");

        // 50 KiB of invalid 0xFF bytes expands to 150 KiB (> 64 KiB cap) under from_utf8_lossy!
        let mut raw = Vec::with_capacity(55 * 1024);
        for i in 0..500usize {
            raw.extend_from_slice(&[0xFF; 100]);
            raw.extend_from_slice(format!(" old-{i:04}\n").as_bytes());
        }
        raw.extend_from_slice(b"Hardware event. MCE newest-tail-marker\n");
        fs::write(&mcelog_path, &raw).unwrap();

        let tail = read_mcelog_tail(&sysfs).expect("invalid-utf8 mcelog tail");
        assert!(
            tail.len() <= MAX_MCELOG_TAIL_BYTES,
            "mcelog tail exceeded 64 KiB cap after lossy UTF-8 expansion: {} bytes",
            tail.len()
        );
        assert!(
            tail.ends_with("Hardware event. MCE newest-tail-marker\n"),
            "newest line must be preserved at tail"
        );
        assert!(
            !tail.contains("old-0000"),
            "oldest lines must be dropped from the front"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_host_power_freq_baseline_reads_cpufreq_rapl_vendor_and_filters_outliers() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hwbox-baseline-probe-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let sysfs = RealSysfs::with_root(&root);
        assert_eq!(
            probe_host_power_freq_baseline(&sysfs),
            HostPowerFreqBaseline::default()
        );

        // Intel workstation fixture using Windows-safe intel-rapl_0 fallback
        fs::create_dir_all(root.join("sys/devices/system/cpu/cpu0/cpufreq")).unwrap();
        fs::write(
            root.join("sys/devices/system/cpu/cpu0/cpufreq/base_frequency"),
            b"2600000\n",
        )
        .unwrap();
        fs::write(
            root.join("sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq"),
            b"4800000\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("sys/class/powercap/intel-rapl_0")).unwrap();
        fs::write(
            root.join("sys/class/powercap/intel-rapl_0/constraint_0_power_limit_uw"),
            b"350000000\n",
        )
        .unwrap();
        fs::write(
            root.join("sys/class/powercap/intel-rapl_0/constraint_1_power_limit_uw"),
            b"420000000\n",
        )
        .unwrap();
        fs::write(
            root.join("sys/class/powercap/intel-rapl_0/constraint_0_max_power_uw"),
            b"300000000\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("proc")).unwrap();
        fs::write(
            root.join("proc/cpuinfo"),
            b"processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Sim CPU\n",
        )
        .unwrap();

        let intel = probe_host_power_freq_baseline(&sysfs);
        assert_eq!(intel.base_freq_mhz, Some(2600));
        assert_eq!(intel.max_freq_mhz, Some(4800));
        assert_eq!(intel.pl1_w, Some(350.0));
        assert_eq!(intel.pl2_w, Some(420.0));
        assert_eq!(intel.spec_tdp_w, Some(300.0));
        assert_eq!(intel.cpu_vendor.as_deref(), Some("intel"));

        // Abnormal values (0 kHz, 0 uW, >5000 W) filtered out; AMD vendor detected
        fs::write(
            root.join("sys/devices/system/cpu/cpu0/cpufreq/base_frequency"),
            b"0\n",
        )
        .unwrap();
        fs::write(
            root.join("sys/class/powercap/intel-rapl_0/constraint_0_power_limit_uw"),
            b"9999000000\n",
        )
        .unwrap();
        fs::write(
            root.join("sys/class/powercap/intel-rapl_0/constraint_1_power_limit_uw"),
            b"0\n",
        )
        .unwrap();
        fs::write(
            root.join("proc/cpuinfo"),
            b"processor\t: 0\nvendor_id\t: AuthenticAMD\nmodel name\t: Sim EPYC\n",
        )
        .unwrap();

        let amd = probe_host_power_freq_baseline(&sysfs);
        assert_eq!(amd.base_freq_mhz, None);
        assert_eq!(amd.max_freq_mhz, Some(4800));
        assert_eq!(amd.pl1_w, None);
        assert_eq!(amd.pl2_w, None);
        assert_eq!(amd.spec_tdp_w, Some(300.0));
        assert_eq!(amd.cpu_vendor.as_deref(), Some("amd"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_kernel_cmdline_detects_flags_deduplicates_and_enforces_bound() {
        struct MockCmdlineSysfs(Option<Vec<u8>>);

        impl SysfsAccess for MockCmdlineSysfs {
            fn read_to_string(&self, _rel_path: &str) -> Result<String, OsError> {
                Err(OsError::NotFound("unused".to_string()))
            }

            fn read_bytes(&self, _rel_path: &str) -> Result<Vec<u8>, OsError> {
                Err(OsError::NotFound("unused".to_string()))
            }

            fn read_bytes_bounded(
                &self,
                rel_path: &str,
                max_bytes: usize,
            ) -> Result<Vec<u8>, OsError> {
                if rel_path != "proc/cmdline" {
                    return Err(OsError::NotFound(rel_path.to_string()));
                }
                match &self.0 {
                    Some(buf) => Ok(buf.iter().copied().take(max_bytes).collect()),
                    None => Err(OsError::NotFound(rel_path.to_string())),
                }
            }

            fn list_dir(&self, _rel_path: &str) -> Result<Vec<String>, OsError> {
                Ok(Vec::new())
            }

            fn exists(&self, _rel_path: &str) -> bool {
                false
            }

            fn read_link(&self, rel_path: &str) -> Result<String, OsError> {
                Err(OsError::NotFound(rel_path.to_string()))
            }
        }

        // Mock: absent proc/cmdline -> default empty
        let absent = probe_kernel_cmdline(&MockCmdlineSysfs(None));
        assert!(!absent.has_diagnostic_flags());
        assert!(absent.flags.is_empty());

        // Mock: standard boot args -> no diagnostic flags
        let standard = probe_kernel_cmdline(&MockCmdlineSysfs(Some(
            b"BOOT_IMAGE=/vmlinuz root=/dev/mapper/root ro crashkernel=auto quiet\n".to_vec(),
        )));
        assert!(!standard.has_diagnostic_flags());

        // Mock: all 5 diagnostic flags with duplicates -> deduplicated in appearance order
        let raw = b"BOOT_IMAGE=/vmlinuz nosoftlockup idle=poll mce=ignore_ce noht idle=poll nmi_watchdog=0 mce=ignore_ce\n";
        let flags = probe_kernel_cmdline(&MockCmdlineSysfs(Some(raw.to_vec())));
        assert!(flags.has_diagnostic_flags());
        assert!(flags.idle_poll);
        assert!(flags.mce_ignore_ce);
        assert!(flags.nmi_watchdog_disabled);
        assert!(flags.nosoftlockup);
        assert!(flags.noht);
        assert_eq!(
            flags.flags,
            vec![
                "nosoftlockup".to_string(),
                "idle=poll".to_string(),
                "mce=ignore_ce".to_string(),
                "noht".to_string(),
                "nmi_watchdog=0".to_string(),
            ]
        );

        // RealSysfs: enforces MAX_CMDLINE_BYTES cap (flags past 8 KiB are not read)
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hwbox-cmdline-probe-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("proc")).unwrap();

        let mut huge = b"idle=poll ".to_vec();
        huge.resize(MAX_CMDLINE_BYTES + 16, b'x');
        huge.extend_from_slice(b" noht\n");
        fs::write(root.join("proc/cmdline"), &huge).unwrap();

        let sysfs = RealSysfs::with_root(&root);
        let bounded = probe_kernel_cmdline(&sysfs);
        assert!(bounded.idle_poll);
        assert!(!bounded.noht);
        assert_eq!(bounded.flags, vec!["idle=poll".to_string()]);

        #[cfg(unix)]
        {
            let outside = root.join("outside-cmdline");
            fs::write(&outside, b"idle=poll mce=ignore_ce\n").unwrap();
            fs::remove_file(root.join("proc/cmdline")).unwrap();
            std::os::unix::fs::symlink(&outside, root.join("proc/cmdline")).unwrap();
            let sym = probe_kernel_cmdline(&sysfs);
            assert!(!sym.has_diagnostic_flags());
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_kdump_entries_with_mtime_extracts_mtime_and_rejects_unsafe_names() {
        assert!(!is_safe_kdump_entry_name(""));
        assert!(!is_safe_kdump_entry_name("."));
        assert!(!is_safe_kdump_entry_name(".."));
        assert!(!is_safe_kdump_entry_name("a/b"));
        assert!(!is_safe_kdump_entry_name("a\\b"));
        assert!(!is_safe_kdump_entry_name("bad\0name"));
        assert!(is_safe_kdump_entry_name("192.0.2.10-2026-12-06-01:02:03"));

        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hwbox-kdump-mtime-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let sysfs = RealSysfs::with_root(&root);
        assert!(probe_kdump_entries_with_mtime(&sysfs).is_empty());

        // Entry 1: has regular vmcore-dmesg.txt with deterministic mtime
        let e1_dir = root.join("var/crash/192.0.2.10-2026-12-01");
        fs::create_dir_all(&e1_dir).unwrap();
        let dmesg_path = e1_dir.join("vmcore-dmesg.txt");
        let file = fs::File::create(&dmesg_path).unwrap();
        let expected_ts_s = 1_700_000_500u64;
        file.set_modified(UNIX_EPOCH + Duration::from_secs(expected_ts_s))
            .unwrap();
        drop(file);

        // Entry 2: directory only (no vmcore-dmesg.txt) -> falls back to directory mtime
        let e2_dir = root.join("var/crash/192.0.2.10-2026-12-02");
        fs::create_dir_all(&e2_dir).unwrap();

        #[cfg(unix)]
        {
            let outside_dir = root.join("outside-crash");
            fs::create_dir_all(&outside_dir).unwrap();
            std::os::unix::fs::symlink(&outside_dir, root.join("var/crash/192.0.2.10-symlink"))
                .unwrap();

            let e3_dir = root.join("var/crash/192.0.2.10-2026-12-03");
            fs::create_dir_all(&e3_dir).unwrap();
            let outside_file = root.join("outside-dmesg.txt");
            fs::write(&outside_file, b"panic\n").unwrap();
            std::os::unix::fs::symlink(&outside_file, e3_dir.join("vmcore-dmesg.txt")).unwrap();
        }

        let entries = probe_kdump_entries_with_mtime(&sysfs);
        assert!(entries.len() >= 2);
        assert_eq!(entries[0].name, "192.0.2.10-2026-12-01");
        assert!(entries[0].has_vmcore_dmesg);
        assert_eq!(entries[0].mtime_s, Some(expected_ts_s as i64));

        assert_eq!(entries[1].name, "192.0.2.10-2026-12-02");
        assert!(!entries[1].has_vmcore_dmesg);
        assert!(entries[1].mtime_s.is_some());

        #[cfg(unix)]
        {
            assert!(!entries.iter().any(|e| e.name == "192.0.2.10-symlink"));
            let e3 = entries
                .iter()
                .find(|e| e.name == "192.0.2.10-2026-12-03")
                .expect("entry 3 present");
            assert!(!e3.has_vmcore_dmesg);
        }

        let _ = fs::remove_dir_all(&root);

        // Non-directory var/crash (regular file) -> returns empty cleanly
        let id2 = SEQ.fetch_add(1, Ordering::Relaxed);
        let root2 = std::env::temp_dir().join(format!(
            "hwbox-kdump-root-guard-test-{}-{id2}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root2);
        fs::create_dir_all(root2.join("var")).unwrap();
        fs::write(root2.join("var/crash"), b"not-a-dir").unwrap();
        let sysfs2 = RealSysfs::with_root(&root2);
        assert!(probe_kdump_entries_with_mtime(&sysfs2).is_empty());

        #[cfg(unix)]
        {
            fs::remove_file(root2.join("var/crash")).unwrap();
            let outside_crash = root2.join("outside-crash-root");
            fs::create_dir_all(outside_crash.join("192.0.2.10-2026-12-06")).unwrap();
            std::os::unix::fs::symlink(&outside_crash, root2.join("var/crash")).unwrap();
            assert!(
                probe_kdump_entries_with_mtime(&sysfs2).is_empty(),
                "symlink var/crash root must be rejected"
            );
        }

        let _ = fs::remove_dir_all(&root2);
    }

    #[test]
    fn salvage_systemd_pstore_recurses_deduplicates_bounds_depth_and_skips_symlinks() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hwbox-systemd-pstore-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let base = root.join("var/lib/systemd/pstore");
        fs::create_dir_all(base.join("2026-12-10-010203")).unwrap();
        fs::create_dir_all(base.join("2026-12-11-020304/nested")).unwrap();
        // Depth 4 (> MAX_SYSTEMD_PSTORE_DEPTH = 3) must NOT be traversed
        fs::create_dir_all(base.join("d1/d2/d3/d4")).unwrap();

        fs::write(
            base.join("2026-12-10-010203/dmesg-efi-1"),
            b"Kernel panic - A\n",
        )
        .unwrap();
        // Duplicate content in another subdir -> deduplicated by SHA-256
        fs::write(
            base.join("2026-12-11-020304/dmesg-efi-dup"),
            b"Kernel panic - A\n",
        )
        .unwrap();
        fs::write(
            base.join("2026-12-11-020304/nested/erst-42"),
            b"CPER-ERST-RECORD",
        )
        .unwrap();
        fs::write(base.join("2026-12-10-010203/ignored-note.txt"), b"skip me").unwrap();
        fs::write(base.join("d1/d2/d3/d4/dmesg-too-deep"), b"too deep\n").unwrap();

        #[cfg(unix)]
        {
            let outside = root.join("outside-pstore.log");
            fs::write(&outside, b"symlinked panic\n").unwrap();
            std::os::unix::fs::symlink(&outside, base.join("2026-12-10-010203/dmesg-symlink"))
                .unwrap();

            let outside_dir = root.join("outside-pstore-dir");
            fs::create_dir_all(&outside_dir).unwrap();
            fs::write(outside_dir.join("dmesg-escape"), b"escaped\n").unwrap();
            std::os::unix::fs::symlink(&outside_dir, base.join("symlink-subdir")).unwrap();
        }

        let sysfs = RealSysfs::with_root(&root);
        let artifacts = salvage_systemd_pstore(&sysfs);
        assert_eq!(artifacts.len(), 2);
        assert!(artifacts.iter().any(|a| a.filename == "dmesg-efi-1"));
        assert!(artifacts.iter().any(|a| a.filename == "erst-42"));
        assert!(!artifacts.iter().any(|a| a.filename == "dmesg-too-deep"));
        assert!(!artifacts.iter().any(|a| a.filename == "dmesg-symlink"));
        assert!(!artifacts.iter().any(|a| a.filename == "dmesg-escape"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn salvage_systemd_pstore_accepts_reassembled_dmesg_txt_and_console_txt() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hwbox-systemd-pstore-reassembled-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let rec_dir = root.join("var/lib/systemd/pstore/1234567890");
        fs::create_dir_all(&rec_dir).unwrap();

        fs::write(
            rec_dir.join("dmesg.txt"),
            b"Kernel panic - not syncing: Fatal machine check\n",
        )
        .unwrap();
        fs::write(rec_dir.join("console.txt"), b"console panic tail\n").unwrap();
        fs::write(rec_dir.join("ignored-note.txt"), b"should be skipped\n").unwrap();

        let sysfs = RealSysfs::with_root(&root);
        let artifacts = salvage_systemd_pstore(&sysfs);
        assert_eq!(artifacts.len(), 2);
        assert!(artifacts.iter().any(|a| a.filename == "dmesg.txt"));
        assert!(artifacts.iter().any(|a| a.filename == "console.txt"));
        assert!(!artifacts.iter().any(|a| a.filename == "ignored-note.txt"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn read_kdump_vmcore_dmesg_head_tail_seeks_bounded_and_never_touches_vmcore() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hwbox-kdump-head-tail-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);

        let crash1 = root.join("var/crash/192.0.2.10-2026-12-14-010203");
        fs::create_dir_all(&crash1).unwrap();

        // Build a multi-MiB vmcore-dmesg.txt with clear head and tail sentinels.
        let mut big_dmesg = Vec::with_capacity(2 * 1024 * 1024 + 256);
        big_dmesg.extend_from_slice(b"[    0.000000] HEAD_SENTINEL Linux version 6.8.0\n");
        big_dmesg.resize(2 * 1024 * 1024, b'x');
        big_dmesg
            .extend_from_slice(b"\n[12345.678901] Kernel panic - not syncing: TAIL_SENTINEL\n");
        fs::write(crash1.join("vmcore-dmesg.txt"), &big_dmesg).unwrap();

        // Place a sibling `vmcore` entry (as a directory/non-file trap: opening it as a file would
        // fail or hang on a huge sparse image, verifying our code never touches `vmcore` at all!).
        fs::create_dir_all(crash1.join("vmcore")).unwrap();

        // Second crash dir using fallback `dmesg.txt` (small, non-truncated).
        let crash2 = root.join("var/crash/192.0.2.10-2026-12-13-000000");
        fs::create_dir_all(&crash2).unwrap();
        fs::write(crash2.join("dmesg.txt"), b"small fallback dmesg\n").unwrap();

        // Third crash dir with medium file (head < len <= head + tail -> non-truncated split).
        let crash3 = root.join("var/crash/192.0.2.10-2026-12-12-000000");
        fs::create_dir_all(&crash3).unwrap();
        let mut medium = vec![b'A'; 128];
        medium.extend_from_slice(b"MIDDLE_TAIL_END\n");
        fs::write(crash3.join("vmcore-dmesg.txt"), &medium).unwrap();

        #[cfg(unix)]
        {
            let crash_sym = root.join("var/crash/192.0.2.10-2026-12-11-000000");
            fs::create_dir_all(&crash_sym).unwrap();
            let outside = root.join("outside-vmcore-dmesg.txt");
            fs::write(&outside, b"must not read symlink\n").unwrap();
            std::os::unix::fs::symlink(&outside, crash_sym.join("vmcore-dmesg.txt")).unwrap();
        }

        let excerpts =
            read_kdump_vmcore_dmesg_head_tail(Some(&root), 10, 128, 128).expect("kdump head+tail");
        assert_eq!(excerpts.len(), 3);

        let big = excerpts
            .iter()
            .find(|e| e.crash_dir == "192.0.2.10-2026-12-14-010203")
            .expect("big crash dir");
        assert!(big.truncated);
        assert_eq!(big.total_bytes, big_dmesg.len() as u64);
        assert!(big.head.starts_with("[    0.000000] HEAD_SENTINEL"));
        assert!(big.head.len() <= 128);
        assert!(big.tail.contains("TAIL_SENTINEL"));
        assert!(big.tail.len() <= 128);
        assert!(big.mtime_utc.is_some());

        let small = excerpts
            .iter()
            .find(|e| e.crash_dir == "192.0.2.10-2026-12-13-000000")
            .expect("small crash dir");
        assert!(!small.truncated);
        assert_eq!(small.head, "small fallback dmesg\n");
        assert!(small.tail.is_empty());

        let med = excerpts
            .iter()
            .find(|e| e.crash_dir == "192.0.2.10-2026-12-12-000000")
            .expect("medium crash dir");
        assert!(!med.truncated);
        assert_eq!(med.head.len(), 128);
        assert_eq!(med.tail, "MIDDLE_TAIL_END\n");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn salvage_systemd_pstore_enforces_max_64_files_cap() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hwbox-systemd-pstore-cap-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let dir = root.join("var/lib/systemd/pstore/2026-12-15");
        fs::create_dir_all(&dir).unwrap();

        for i in 0..80u32 {
            fs::write(
                dir.join(format!("dmesg-efi-{i:03}")),
                format!("panic-{i}\n"),
            )
            .unwrap();
        }

        let sysfs = RealSysfs::with_root(&root);
        let artifacts = salvage_systemd_pstore(&sysfs);
        assert_eq!(artifacts.len(), MAX_SYSTEMD_PSTORE_FILES);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rasdaemon_db_reader_opens_readonly_without_creating_wal_or_shm_and_rejects_symlinks() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hwbox-rasdb-reader-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);

        let ras_dir = root.join("var/lib/rasdaemon");
        fs::create_dir_all(&ras_dir).unwrap();
        let db_path = ras_dir.join("ras-mc_event.db");
        let payload = b"SQLite format 3\0page-one-payload-0123456789abcdef";
        fs::write(&db_path, payload).unwrap();

        // 1. Open without WAL sidecar: must succeed and NEVER create -wal or -shm files.
        let reader = RasdaemonDbReader::open(Some(&root), 1024 * 1024).expect("open rasdb");
        assert_eq!(reader.db_len(), payload.len() as u64);
        assert!(reader.wal_bytes().is_none());
        let mut header = [0u8; 16];
        reader
            .read_db_exact_at(0, &mut header)
            .expect("read header");
        assert_eq!(&header, b"SQLite format 3\0");
        let mut slice = [0u8; 8];
        reader
            .read_db_exact_at(16, &mut slice)
            .expect("read mid slice");
        assert_eq!(&slice, b"page-one");
        assert!(reader
            .read_db_exact_at(payload.len() as u64, &mut slice)
            .is_err());
        drop(reader);

        assert!(!ras_dir.join("ras-mc_event.db-wal").exists());
        assert!(!ras_dir.join("ras-mc_event.db-shm").exists());

        // 2. Oversized DB rejected with LimitExceeded.
        assert!(matches!(
            RasdaemonDbReader::open(Some(&root), 16),
            Err(OsError::LimitExceeded { .. })
        ));

        // 3. Present regular -wal sidecar is loaded read-only.
        fs::write(ras_dir.join("ras-mc_event.db-wal"), b"WAL-FRAME-DATA").unwrap();
        let reader_wal =
            RasdaemonDbReader::open(Some(&root), 1024 * 1024).expect("open rasdb with wal");
        assert_eq!(reader_wal.wal_bytes(), Some(b"WAL-FRAME-DATA".as_slice()));
        drop(reader_wal);

        // 4. Symlink rejection on Unix.
        #[cfg(unix)]
        {
            let outside = root.join("outside-ras.db");
            fs::write(&outside, payload).unwrap();
            fs::remove_file(&db_path).unwrap();
            std::os::unix::fs::symlink(&outside, &db_path).unwrap();
            assert!(matches!(
                RasdaemonDbReader::open(Some(&root), 1024 * 1024),
                Err(OsError::SecurityViolation(_))
            ));
        }

        let _ = fs::remove_dir_all(&root);
    }
}
