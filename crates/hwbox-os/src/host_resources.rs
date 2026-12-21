//! Host resource probes: `/proc/meminfo`, `libc::statvfs` (with fixture override),
//! `/proc/uptime`, `/proc/sys/kernel/random/boot_id`, `/proc/sys/kernel/tainted`, and
//! EL7-compatible `last -x -F` reboot history fallback.

use std::path::Path;
use std::time::{Duration, Instant};

use hwbox_proto::{CollectorHealth, CollectorHealthStatus, HostResourcesV1};
use serde::Deserialize;

use crate::cmd_exec::{
    os_error_to_collector_health, run_command_isolated_with_fixture, IsolatedExecError,
};
use crate::traits::{OsError, SysfsAccess};

/// Hard upper bound (512 KiB) on captured `last -x -F` stdout.
pub const MAX_LAST_X_STDOUT_BYTES: usize = 512 * 1024;

/// Combined result of probing host memory, disk space, uptime, boot ID, and kernel taint state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostResourceProbe {
    pub resources: HostResourcesV1,
    pub mem_status: CollectorHealth,
    pub disk_status: CollectorHealth,
    pub taint_status: CollectorHealth,
}

#[derive(Debug, Deserialize)]
struct StatvfsFixtureRoot {
    #[serde(default)]
    path: Option<String>,
    total_mib: u64,
    avail_mib: u64,
}

#[derive(Debug, Deserialize)]
struct StatvfsFixtureState {
    path: String,
    avail_mib: u64,
}

#[derive(Debug, Deserialize)]
struct StatvfsFixture {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    root: Option<StatvfsFixtureRoot>,
    #[serde(default)]
    state: Option<StatvfsFixtureState>,
}

/// Parse `/proc/meminfo` text into `(total_mib, avail_mib, mem_source)`.
///
/// Prefers `MemAvailable:` (`"proc_meminfo_mem_available"`, Linux 3.14+). On older pre-3.14
/// kernels lacking `MemAvailable:`, falls back to `MemFree + Buffers + Cached` clamped to
/// `MemTotal` (`"proc_meminfo_fallback"`). Returns `None` if `MemTotal` is missing/zero or
/// neither `MemAvailable` nor `MemFree` is present.
pub fn parse_proc_meminfo(content: &str) -> Option<(u64, u64, &'static str)> {
    let mut mem_total_kib: Option<u64> = None;
    let mut mem_avail_kib: Option<u64> = None;
    let mut mem_free_kib: Option<u64> = None;
    let mut buffers_kib: Option<u64> = None;
    let mut cached_kib: Option<u64> = None;

    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let Some(num_tok) = rest.split_ascii_whitespace().next() else {
            continue;
        };
        let Ok(val) = num_tok.parse::<u64>() else {
            continue;
        };
        match key {
            "MemTotal" => mem_total_kib = Some(val),
            "MemAvailable" => mem_avail_kib = Some(val),
            "MemFree" => mem_free_kib = Some(val),
            "Buffers" => buffers_kib = Some(val),
            "Cached" => cached_kib = Some(val),
            _ => {}
        }
    }

    let total_kib = mem_total_kib.filter(|&k| k > 0)?;
    let total_mib = (total_kib / 1024).max(1);

    if let Some(avail_kib) = mem_avail_kib {
        let clamped_kib = avail_kib.min(total_kib);
        let avail_mib = clamped_kib / 1024;
        return Some((total_mib, avail_mib, "proc_meminfo_mem_available"));
    }

    let free_kib = mem_free_kib?;
    let fallback_kib = free_kib
        .saturating_add(buffers_kib.unwrap_or(0))
        .saturating_add(cached_kib.unwrap_or(0))
        .min(total_kib);
    let avail_mib = fallback_kib / 1024;
    Some((total_mib, avail_mib, "proc_meminfo_fallback"))
}

fn parse_proc_uptime_s(content: &str) -> Option<u64> {
    let first = content.split_ascii_whitespace().next()?;
    let int_part = first.split('.').next()?;
    int_part.parse::<u64>().ok()
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(unix)]
fn statvfs_mib(path: &Path) -> Result<(u64, u64), OsError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        OsError::SecurityViolation(format!(
            "path contains interior NUL byte: {}",
            path.display()
        ))
    })?;

    // SAFETY: `libc::statvfs` is a C POD struct whose all-zero bit pattern is valid prior to
    // calling `statvfs(2)`.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };

    // SAFETY: `c_path.as_ptr()` is a valid NUL-terminated string and `&mut st` is a valid,
    // properly aligned writable pointer to `libc::statvfs`.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(match err.kind() {
            std::io::ErrorKind::NotFound => OsError::NotFound(path.display().to_string()),
            std::io::ErrorKind::PermissionDenied => {
                OsError::PermissionDenied(path.display().to_string())
            }
            _ => OsError::Io(format!("statvfs({}) failed: {err}", path.display())),
        });
    }

    #[allow(clippy::unnecessary_cast)]
    let block_size = if st.f_frsize > 0 {
        st.f_frsize as u128
    } else {
        st.f_bsize as u128
    };
    #[allow(clippy::unnecessary_cast)]
    let total_bytes = (st.f_blocks as u128).saturating_mul(block_size);
    #[allow(clippy::unnecessary_cast)]
    let avail_bytes = (st.f_bavail as u128).saturating_mul(block_size);

    let total_mib = u64::try_from(total_bytes / 1_048_576).unwrap_or(u64::MAX);
    let avail_mib = u64::try_from(avail_bytes / 1_048_576).unwrap_or(u64::MAX);
    Ok((total_mib, avail_mib))
}

fn probe_disk_resources(
    sysfs: &dyn SysfsAccess,
    state_dir: Option<&Path>,
    resources: &mut HostResourcesV1,
) -> CollectorHealth {
    let started = Instant::now();
    resources.disk_path = "/".to_string();

    match sysfs.read_to_string("hwbox_fixture/statvfs.json") {
        Ok(raw) => {
            let parsed: StatvfsFixture = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(err) => {
                    return CollectorHealth::with_metrics(
                        CollectorHealthStatus::Error,
                        format!("invalid hwbox_fixture/statvfs.json: {err}"),
                        elapsed_ms(started),
                        0,
                    );
                }
            };
            if let Some(status_str) = parsed.status.as_deref() {
                let norm = status_str.trim().to_ascii_lowercase();
                if !norm.is_empty() && norm != "ok" {
                    let status = CollectorHealthStatus::from_name(&norm)
                        .unwrap_or(CollectorHealthStatus::Error);
                    return CollectorHealth::with_metrics(
                        status,
                        parsed
                            .detail
                            .unwrap_or_else(|| format!("fixture statvfs status={norm}")),
                        elapsed_ms(started),
                        0,
                    );
                }
            }
            let Some(root_cfg) = parsed.root else {
                return CollectorHealth::with_metrics(
                    CollectorHealthStatus::Error,
                    "hwbox_fixture/statvfs.json missing root entry",
                    elapsed_ms(started),
                    0,
                );
            };
            if let Some(p) = root_cfg.path.filter(|s| !s.trim().is_empty()) {
                resources.disk_path = p;
            }
            resources.total_disk_mib = root_cfg.total_mib;
            resources.avail_disk_mib = root_cfg.avail_mib;
            let mut records = 1u64;
            if let Some(state_cfg) = parsed.state {
                if !state_cfg.path.trim().is_empty() {
                    resources.state_disk_path = Some(state_cfg.path);
                    resources.state_avail_disk_mib = Some(state_cfg.avail_mib);
                    records += 1;
                }
            }
            return CollectorHealth::ok(
                format!(
                    "fixture statvfs {} avail={} MiB total={} MiB",
                    resources.disk_path, resources.avail_disk_mib, resources.total_disk_mib
                ),
                elapsed_ms(started),
                records,
            );
        }
        Err(OsError::NotFound(_)) => {}
        Err(err) => {
            return os_error_to_collector_health(&err, elapsed_ms(started));
        }
    }

    #[cfg(unix)]
    {
        match statvfs_mib(Path::new("/")) {
            Ok((total_mib, avail_mib)) => {
                resources.total_disk_mib = total_mib;
                resources.avail_disk_mib = avail_mib;
                let mut records = 1u64;
                if let Some(sd) = state_dir {
                    if sd.exists() {
                        if let Ok((_state_total, state_avail)) = statvfs_mib(sd) {
                            resources.state_disk_path = Some(sd.to_string_lossy().into_owned());
                            resources.state_avail_disk_mib = Some(state_avail);
                            records += 1;
                        }
                    }
                }
                CollectorHealth::ok(
                    format!(
                        "statvfs {} avail={} MiB total={} MiB",
                        resources.disk_path, resources.avail_disk_mib, resources.total_disk_mib
                    ),
                    elapsed_ms(started),
                    records,
                )
            }
            Err(err) => os_error_to_collector_health(&err, elapsed_ms(started)),
        }
    }

    #[cfg(not(unix))]
    {
        let _ = state_dir;
        CollectorHealth::with_metrics(
            CollectorHealthStatus::NotSupported,
            "statvfs is unsupported on non-Unix hosts without fixture",
            elapsed_ms(started),
            0,
        )
    }
}

/// Probe host memory (`/proc/meminfo`), disk space (`statvfs` or `hwbox_fixture/statvfs.json`),
/// uptime (`/proc/uptime`), current boot ID (`/proc/sys/kernel/random/boot_id`), and kernel taint
/// bitmask (`/proc/sys/kernel/tainted`).
///
/// Strictly read-only; never fails fatally on partial unavailability.
pub fn probe_host_resources(
    sysfs: &dyn SysfsAccess,
    state_dir: Option<&Path>,
) -> HostResourceProbe {
    let mut resources = HostResourcesV1 {
        mem_source: "unavailable".to_string(),
        disk_path: "/".to_string(),
        ..HostResourcesV1::default()
    };

    // 1. Memory (/proc/meminfo)
    let mem_start = Instant::now();
    let mem_status = match sysfs.read_to_string("proc/meminfo") {
        Ok(content) => match parse_proc_meminfo(&content) {
            Some((total_mib, avail_mib, source)) => {
                resources.total_mem_mib = total_mib;
                resources.avail_mem_mib = avail_mib;
                resources.mem_source = source.to_string();
                CollectorHealth::ok(
                    format!("{source}: avail={avail_mib} MiB total={total_mib} MiB"),
                    elapsed_ms(mem_start),
                    1,
                )
            }
            None => CollectorHealth::with_metrics(
                CollectorHealthStatus::Error,
                "failed to parse MemTotal/MemAvailable from /proc/meminfo",
                elapsed_ms(mem_start),
                0,
            ),
        },
        Err(err) => os_error_to_collector_health(&err, elapsed_ms(mem_start)),
    };

    // 2. Disk (fixture or libc::statvfs)
    let disk_status = probe_disk_resources(sysfs, state_dir, &mut resources);

    // 3. Uptime & boot_id (best-effort metadata)
    if let Ok(raw_uptime) = sysfs.read_to_string("proc/uptime") {
        resources.uptime_s = parse_proc_uptime_s(&raw_uptime);
    }
    if let Ok(raw_boot_id) = sysfs.read_to_string("proc/sys/kernel/random/boot_id") {
        let trimmed = raw_boot_id.trim();
        if !trimmed.is_empty() {
            resources.boot_id = Some(trimmed.to_string());
        }
    }

    // 4. Kernel taint (/proc/sys/kernel/tainted)
    let taint_start = Instant::now();
    let taint_status = match sysfs.read_to_string("proc/sys/kernel/tainted") {
        Ok(raw) => match raw.trim().parse::<u64>() {
            Ok(mask) => {
                resources.kernel_tainted = Some(mask);
                CollectorHealth::ok(
                    format!("kernel_tainted={mask}"),
                    elapsed_ms(taint_start),
                    u64::from(mask.count_ones()),
                )
            }
            Err(_) => CollectorHealth::with_metrics(
                CollectorHealthStatus::Error,
                format!("invalid /proc/sys/kernel/tainted value: {:?}", raw.trim()),
                elapsed_ms(taint_start),
                0,
            ),
        },
        Err(err) => os_error_to_collector_health(&err, elapsed_ms(taint_start)),
    };

    HostResourceProbe {
        resources,
        mem_status,
        disk_status,
        taint_status,
    }
}

/// Probe recent reboot and shutdown events using EL7-compatible `last -x -F -n 40 reboot shutdown`
/// (or deterministic fixture `hwbox_fixture/cmd/last_x.{json,txt}`), preserving
/// [`IsolatedExecError`] timeout-isolation metadata.
///
/// Strictly avoids `--time-format iso` (absent on EL7 `sysvinit-tools` `last`).
pub fn probe_last_x_reboots_isolated(
    sysfs_root: Option<&Path>,
    timeout: Duration,
) -> Result<String, IsolatedExecError> {
    let output = run_command_isolated_with_fixture(
        sysfs_root,
        "last_x",
        "last",
        &["-x", "-F", "-n", "40", "reboot", "shutdown"],
        timeout,
        MAX_LAST_X_STDOUT_BYTES,
    )?;

    if output.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("permission denied") {
        return Err(IsolatedExecError::Os(OsError::PermissionDenied(format!(
            "last -x: {stderr}"
        ))));
    }
    if lower.contains("no such file") || lower.contains("not found") {
        return Err(IsolatedExecError::Os(OsError::NotFound(format!(
            "last -x: {stderr}"
        ))));
    }

    Err(IsolatedExecError::Os(OsError::Io(format!(
        "last -x exited with {:?}: {stderr}",
        output.exit_code
    ))))
}

/// Probe recent reboot and shutdown events using EL7-compatible `last -x -F -n 40 reboot shutdown`
/// (or deterministic fixture `hwbox_fixture/cmd/last_x.{json,txt}`).
///
/// Strictly avoids `--time-format iso` (absent on EL7 `sysvinit-tools` `last`).
pub fn probe_last_x_reboots(
    sysfs_root: Option<&Path>,
    timeout: Duration,
) -> Result<String, OsError> {
    probe_last_x_reboots_isolated(sysfs_root, timeout).map_err(IsolatedExecError::into_os_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sysfs::RealSysfs;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-host-res-test-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp root");
        dir
    }

    #[test]
    fn parse_proc_meminfo_handles_modern_and_pre_3_14_fallback() {
        let modern = "\
MemTotal:       134217728 kB
MemFree:         20971520 kB
MemAvailable:   121241600 kB
Buffers:          1048576 kB
Cached:          94371840 kB
SwapCached:             0 kB
";
        assert_eq!(
            parse_proc_meminfo(modern),
            Some((131_072, 118_400, "proc_meminfo_mem_available"))
        );

        // Pre-3.14 kernel without MemAvailable -> MemFree + Buffers + Cached
        let legacy = "\
MemTotal:       67108864 kB
MemFree:        10485760 kB
Buffers:         2097152 kB
Cached:         31457280 kB
";
        assert_eq!(
            parse_proc_meminfo(legacy),
            Some((65_536, 43_008, "proc_meminfo_fallback"))
        );

        // Fallback clamped to MemTotal if sum exceeds MemTotal
        let over = "\
MemTotal:       4194304 kB
MemFree:        2097152 kB
Buffers:        2097152 kB
Cached:         2097152 kB
";
        assert_eq!(
            parse_proc_meminfo(over),
            Some((4_096, 4_096, "proc_meminfo_fallback"))
        );

        // Invalid / empty inputs -> None
        assert_eq!(parse_proc_meminfo(""), None);
        assert_eq!(
            parse_proc_meminfo("MemTotal: 0 kB\nMemAvailable: 0 kB\n"),
            None
        );
        assert_eq!(parse_proc_meminfo("MemTotal: 1048576 kB\n"), None);
    }

    #[test]
    fn probe_host_resources_reads_meminfo_statvfs_fixture_uptime_boot_id_and_taint() {
        let root = temp_root("full");
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::create_dir_all(root.join("hwbox_fixture")).unwrap();

        fs::write(
            root.join("proc/meminfo"),
            "MemTotal: 268435456 kB\nMemAvailable: 209715200 kB\n",
        )
        .unwrap();
        fs::write(root.join("proc/uptime"), "86412.91 512345.00\n").unwrap();
        fs::write(
            root.join("proc/sys/kernel/random/boot_id"),
            "11111111-2222-3333-4444-555555555555\n",
        )
        .unwrap();
        fs::write(root.join("proc/sys/kernel/tainted"), "144\n").unwrap();
        fs::write(
            root.join("hwbox_fixture/statvfs.json"),
            r#"{
                "root": { "path": "/", "total_mib": 512000, "avail_mib": 321000 },
                "state": { "path": "/var/lib/hwbox", "avail_mib": 98000 }
            }"#,
        )
        .unwrap();

        let sysfs = RealSysfs::with_root(&root);
        let probe = probe_host_resources(&sysfs, Some(Path::new("/var/lib/hwbox")));

        assert_eq!(probe.mem_status.status, CollectorHealthStatus::Ok);
        assert_eq!(probe.disk_status.status, CollectorHealthStatus::Ok);
        assert_eq!(probe.taint_status.status, CollectorHealthStatus::Ok);
        assert_eq!(probe.taint_status.records_found, 2); // 144 = 128 + 16 (2 bits set)

        assert_eq!(probe.resources.total_mem_mib, 262_144);
        assert_eq!(probe.resources.avail_mem_mib, 204_800);
        assert_eq!(probe.resources.mem_source, "proc_meminfo_mem_available");
        assert_eq!(probe.resources.disk_path, "/");
        assert_eq!(probe.resources.total_disk_mib, 512_000);
        assert_eq!(probe.resources.avail_disk_mib, 321_000);
        assert_eq!(
            probe.resources.state_disk_path.as_deref(),
            Some("/var/lib/hwbox")
        );
        assert_eq!(probe.resources.state_avail_disk_mib, Some(98_000));
        assert_eq!(probe.resources.uptime_s, Some(86_412));
        assert_eq!(
            probe.resources.boot_id.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(probe.resources.kernel_tainted, Some(144));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_host_resources_handles_missing_files_cleanly_with_nonempty_required_fields() {
        let root = temp_root("missing");
        let sysfs = RealSysfs::with_root(&root);
        let probe = probe_host_resources(&sysfs, None);

        assert_eq!(probe.mem_status.status, CollectorHealthStatus::NotSupported);
        assert_eq!(
            probe.taint_status.status,
            CollectorHealthStatus::NotSupported
        );
        assert!(!probe.resources.mem_source.is_empty());
        assert!(!probe.resources.disk_path.is_empty());

        #[cfg(not(unix))]
        assert_eq!(
            probe.disk_status.status,
            CollectorHealthStatus::NotSupported
        );

        #[cfg(unix)]
        {
            assert_eq!(probe.disk_status.status, CollectorHealthStatus::Ok);
            assert!(probe.resources.total_disk_mib > 0);
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_last_x_reboots_uses_fixture_and_maps_errors() {
        let root = temp_root("last-x");
        let cmd_dir = root.join("hwbox_fixture/cmd");
        fs::create_dir_all(&cmd_dir).unwrap();

        fs::write(
            cmd_dir.join("last_x.txt"),
            "reboot   system boot  6.8.0  Mon Dec 14 10:00:00 2026   still running\n\
             shutdown system down  6.8.0  Mon Dec 14 09:58:00 2026 - Mon Dec 14 10:00:00 2026\n",
        )
        .unwrap();

        let text = probe_last_x_reboots(Some(&root), Duration::from_secs(2)).expect("last -x ok");
        assert!(text.contains("reboot   system boot"));
        assert!(text.contains("shutdown system down"));

        // Simulated permission denied via JSON fixture (overrides .txt)
        fs::write(
            cmd_dir.join("last_x.json"),
            r#"{"exit_code":1,"stderr":"last: /var/log/wtmp: Permission denied"}"#,
        )
        .unwrap();
        let err = probe_last_x_reboots(Some(&root), Duration::from_secs(2)).unwrap_err();
        assert!(matches!(err, OsError::PermissionDenied(_)));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn statvfs_fixture_supports_error_status_and_invalid_json_degrades_gracefully() {
        let root = temp_root("statvfs-err");
        fs::create_dir_all(root.join("hwbox_fixture")).unwrap();
        fs::write(
            root.join("hwbox_fixture/statvfs.json"),
            r#"{"status":"permission_denied","detail":"statvfs EACCES"}"#,
        )
        .unwrap();

        let sysfs = RealSysfs::with_root(&root);
        let probe_perm = probe_host_resources(&sysfs, None);
        assert_eq!(
            probe_perm.disk_status.status,
            CollectorHealthStatus::PermissionDenied
        );
        assert_eq!(probe_perm.disk_status.detail, "statvfs EACCES");

        fs::write(root.join("hwbox_fixture/statvfs.json"), "{bad json").unwrap();
        let probe_bad = probe_host_resources(&sysfs, None);
        assert_eq!(probe_bad.disk_status.status, CollectorHealthStatus::Error);

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn live_unix_statvfs_probes_root_and_existing_state_dir() {
        let root = temp_root("unix-statvfs");
        let state_dir = root.join("state");
        fs::create_dir_all(&state_dir).unwrap();

        let sysfs = RealSysfs::with_root(&root);
        let probe = probe_host_resources(&sysfs, Some(&state_dir));
        assert_eq!(probe.disk_status.status, CollectorHealthStatus::Ok);
        assert!(probe.resources.total_disk_mib > 0);
        assert!(probe.resources.state_disk_path.is_some());
        assert!(probe.resources.state_avail_disk_mib.is_some());

        let _ = fs::remove_dir_all(&root);
    }
}
