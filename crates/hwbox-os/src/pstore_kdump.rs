//! pstore SHA-256 salvage, kdump, journald `-b -1`, wtmp, thermal_throttle, watchdog, and
//! rasdaemon read-only probes.

use std::collections::HashSet;
#[cfg(any(target_os = "linux", test))]
use std::io::{ErrorKind, Read};
use std::path::Path;
#[cfg(any(target_os = "linux", test))]
use std::process::{Command, ExitStatus, Stdio};
#[cfg(any(target_os = "linux", test))]
use std::time::{Duration, Instant};

use crate::fs_atomic::write_file_atomic;
use crate::traits::{OsError, SysfsAccess};

/// Hard wall-clock timeout (5 seconds) for `journalctl -b -1` execution.
pub const JOURNALCTL_TIMEOUT_MS: u64 = 5_000;

/// Hard upper bound (4 MiB) on captured `journalctl` stdout bytes.
pub const MAX_JOURNALCTL_STDOUT_BYTES: usize = 4 * 1024 * 1024;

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

#[cfg(any(target_os = "linux", test))]
struct BoundedCommandOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

#[cfg(any(target_os = "linux", test))]
fn read_bounded_stream<R: Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                if remaining > 0 {
                    let take = n.min(remaining);
                    out.extend_from_slice(&chunk[..take]);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn run_command_bounded(
    cmd: &mut Command,
    op_name: &'static str,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> Result<BoundedCommandOutput, OsError> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| match e.kind() {
            ErrorKind::NotFound => OsError::NotFound(op_name.to_string()),
            ErrorKind::PermissionDenied => OsError::PermissionDenied(op_name.to_string()),
            _ => OsError::Io(format!("{op_name} execution failed: {e}")),
        })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = std::thread::spawn(move || {
        stdout_pipe
            .map(|pipe| read_bounded_stream(pipe, max_stdout))
            .unwrap_or_default()
    });
    let stderr_handle = std::thread::spawn(move || {
        stderr_pipe
            .map(|pipe| read_bounded_stream(pipe, max_stderr))
            .unwrap_or_default()
    });

    let start = Instant::now();
    let poll_interval = Duration::from_millis(25);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(OsError::Timeout(op_name));
                }
                let remaining = timeout.saturating_sub(start.elapsed());
                std::thread::sleep(poll_interval.min(remaining));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(OsError::Io(format!("{op_name} wait failed: {err}")));
            }
        }
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();

    Ok(BoundedCommandOutput {
        status,
        stdout,
        stderr,
    })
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

    if output.status.success() {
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
        "journalctl exited with {}: {stderr}",
        output.status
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

        let start = Instant::now();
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
        assert!(out.status.success());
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
}
