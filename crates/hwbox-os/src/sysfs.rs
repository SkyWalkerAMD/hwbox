//! Bounded read-only sysfs/procfs/root reader with `HWBOX_SYSFS_ROOT` override.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

use crate::traits::{OsError, SysfsAccess};

/// Hard upper bound (4 MiB) on any single file read through [`RealSysfs`].
pub const MAX_SYSFS_READ_BYTES: usize = 4 * 1024 * 1024;

/// Environment variable overriding the root prefix for hermetic sysfs/procfs testing.
pub const ENV_SYSFS_ROOT: &str = "HWBOX_SYSFS_ROOT";

/// Real filesystem-backed [`SysfsAccess`] implementation with path-traversal and size guards.
#[derive(Debug, Clone)]
pub struct RealSysfs {
    root: PathBuf,
    custom_root: bool,
}

impl Default for RealSysfs {
    fn default() -> Self {
        Self::from_env()
    }
}

impl RealSysfs {
    /// Construct a [`RealSysfs`] reading `HWBOX_SYSFS_ROOT` when set and non-empty, otherwise
    /// defaulting to `/` on Unix or `.` on non-Unix hosts.
    pub fn from_env() -> Self {
        if let Some(raw) = std::env::var_os(ENV_SYSFS_ROOT) {
            if !raw.is_empty() {
                return Self {
                    root: PathBuf::from(raw),
                    custom_root: true,
                };
            }
        }
        #[cfg(unix)]
        let default_root = PathBuf::from("/");
        #[cfg(not(unix))]
        let default_root = PathBuf::from(".");

        Self {
            root: default_root,
            custom_root: false,
        }
    }

    /// Construct a [`RealSysfs`] rooted at an explicit directory.
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let custom_root = root != Path::new("/");
        Self { root, custom_root }
    }

    /// Return the configured root path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return `true` when operating against a sandbox/fixture root rather than host `/`.
    pub fn is_custom_root(&self) -> bool {
        self.custom_root
    }

    fn resolve_path(&self, rel_path: &str) -> Result<PathBuf, OsError> {
        if rel_path.contains('\0') {
            return Err(OsError::SecurityViolation(format!(
                "path contains NUL byte: {rel_path:?}"
            )));
        }

        let trimmed = rel_path.trim_start_matches('/');
        let mut normalized = PathBuf::new();
        for comp in Path::new(trimmed).components() {
            match comp {
                Component::Normal(seg) => normalized.push(seg),
                Component::CurDir | Component::RootDir => {}
                Component::ParentDir => {
                    return Err(OsError::SecurityViolation(format!(
                        "parent directory traversal rejected: {rel_path}"
                    )));
                }
                Component::Prefix(_) => {
                    return Err(OsError::SecurityViolation(format!(
                        "path prefix rejected: {rel_path}"
                    )));
                }
            }
        }

        Ok(self.root.join(normalized))
    }
}

fn map_io_error(rel_path: &str, err: std::io::Error) -> OsError {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ELOOP) {
        return OsError::SecurityViolation(format!("refused to follow symlink leaf at {rel_path}"));
    }

    match err.kind() {
        ErrorKind::NotFound => OsError::NotFound(rel_path.to_string()),
        ErrorKind::PermissionDenied => OsError::PermissionDenied(rel_path.to_string()),
        _ => OsError::Io(format!("{rel_path}: {err}")),
    }
}

impl SysfsAccess for RealSysfs {
    fn read_to_string(&self, rel_path: &str) -> Result<String, OsError> {
        let bytes = self.read_bytes(rel_path)?;
        Ok(String::from_utf8(bytes)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }

    fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, OsError> {
        let full_path = self.resolve_path(rel_path)?;
        if let Ok(meta) = fs::symlink_metadata(&full_path) {
            if meta.file_type().is_symlink() {
                return Err(OsError::SecurityViolation(format!(
                    "refused to follow symlink leaf at {rel_path}"
                )));
            }
        }
        let mut opts = OpenOptions::new();
        opts.read(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        }

        let file = opts
            .open(&full_path)
            .map_err(|e| map_io_error(rel_path, e))?;

        let limit_plus_one = (MAX_SYSFS_READ_BYTES as u64).saturating_add(1);
        let mut buf = Vec::new();
        file.take(limit_plus_one)
            .read_to_end(&mut buf)
            .map_err(|e| map_io_error(rel_path, e))?;

        if buf.len() > MAX_SYSFS_READ_BYTES {
            return Err(OsError::LimitExceeded {
                path: rel_path.to_string(),
                limit: MAX_SYSFS_READ_BYTES,
            });
        }

        Ok(buf)
    }

    fn read_bytes_bounded(&self, rel_path: &str, max_bytes: usize) -> Result<Vec<u8>, OsError> {
        let capped = max_bytes.min(MAX_SYSFS_READ_BYTES);
        let full_path = self.resolve_path(rel_path)?;
        if let Ok(meta) = fs::symlink_metadata(&full_path) {
            if meta.file_type().is_symlink() {
                return Err(OsError::SecurityViolation(format!(
                    "refused to follow symlink leaf at {rel_path}"
                )));
            }
        }
        let mut opts = OpenOptions::new();
        opts.read(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        }

        let file = opts
            .open(&full_path)
            .map_err(|e| map_io_error(rel_path, e))?;

        let mut buf = Vec::with_capacity(capped.min(4096));
        file.take(capped as u64)
            .read_to_end(&mut buf)
            .map_err(|e| map_io_error(rel_path, e))?;

        Ok(buf)
    }

    fn list_dir(&self, rel_path: &str) -> Result<Vec<String>, OsError> {
        let full_path = self.resolve_path(rel_path)?;
        let iter = fs::read_dir(&full_path).map_err(|e| map_io_error(rel_path, e))?;
        let mut names = Vec::new();
        for entry in iter {
            let entry = entry.map_err(|e| map_io_error(rel_path, e))?;
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    fn exists(&self, rel_path: &str) -> bool {
        match self.resolve_path(rel_path) {
            Ok(full_path) => full_path.exists(),
            Err(_) => false,
        }
    }

    fn read_link(&self, rel_path: &str) -> Result<String, OsError> {
        let full_path = self.resolve_path(rel_path)?;
        let target = fs::read_link(&full_path).map_err(|e| map_io_error(rel_path, e))?;
        Ok(target.to_string_lossy().into_owned())
    }

    fn is_custom_root(&self) -> bool {
        self.custom_root
    }
}

/// Check whether the ACPI HEST table (`/sys/firmware/acpi/tables/HEST`) is exposed.
pub fn has_acpi_hest(sysfs: &dyn SysfsAccess) -> bool {
    sysfs.exists("sys/firmware/acpi/tables/HEST")
}

/// Count PCIe devices under `sys/bus/pci/devices` that expose sysfs AER counters
/// (`aer_dev_fatal` or `aer_dev_correctable`).
pub fn count_sysfs_pcie_aer_devices(sysfs: &dyn SysfsAccess) -> usize {
    sysfs
        .list_dir("sys/bus/pci/devices")
        .map(|devs| {
            devs.into_iter()
                .filter(|bdf| {
                    sysfs.exists(&format!("sys/bus/pci/devices/{bdf}/aer_dev_fatal"))
                        || sysfs.exists(&format!("sys/bus/pci/devices/{bdf}/aer_dev_correctable"))
                })
                .count()
        })
        .unwrap_or(0)
}

/// Read a PCIe device or parent bridge's `max_link_width` from `sys/bus/pci/devices/<entry>/max_link_width`.
///
/// Returns `None` when the file is absent, unreadable, invalid, `0`, or `255` (PCIe unknown sentinel).
pub fn read_pcie_parent_max_link_width(sysfs: &dyn SysfsAccess, parent_entry: &str) -> Option<u32> {
    let raw = sysfs
        .read_to_string(&format!(
            "sys/bus/pci/devices/{parent_entry}/max_link_width"
        ))
        .ok()?;
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('x')
        .or_else(|| trimmed.strip_prefix('X'))
        .unwrap_or(trimmed);
    let w = stripped.parse::<u32>().ok()?;
    if w == 0 || w == 255 {
        None
    } else {
        Some(w)
    }
}

/// Read-only metadata for a `/sys/class/watchdog/watchdog*` device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchdogDeviceInfo {
    pub name: String,
    pub identity: String,
    pub bootstatus: Option<u32>,
}

fn parse_u32_dec_or_hex(text: &str) -> Option<u32> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}

/// Probe `sys/class/watchdog/watchdog*` devices for `identity` and optional `bootstatus`
/// (supporting decimal and `0x`/`0X` hexadecimal values).
pub fn probe_watchdog_devices(sysfs: &dyn SysfsAccess) -> Vec<WatchdogDeviceInfo> {
    let Ok(entries) = sysfs.list_dir("sys/class/watchdog") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries {
        if !entry.starts_with("watchdog") {
            continue;
        }
        let identity = sysfs
            .read_to_string(&format!("sys/class/watchdog/{entry}/identity"))
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let bootstatus = sysfs
            .read_to_string(&format!("sys/class/watchdog/{entry}/bootstatus"))
            .ok()
            .and_then(|s| parse_u32_dec_or_hex(&s));
        out.push(WatchdogDeviceInfo {
            name: entry,
            identity,
            bootstatus,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-sysfs-test-{}-{tag}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn rejects_parent_traversal_and_nul() {
        let dir = temp_root("traversal");
        let sysfs = RealSysfs::with_root(&dir);
        assert!(matches!(
            sysfs.read_to_string("../etc/passwd"),
            Err(OsError::SecurityViolation(_))
        ));
        assert!(matches!(
            sysfs.read_bytes("sys/class/../../etc/shadow"),
            Err(OsError::SecurityViolation(_))
        ));
        assert!(matches!(
            sysfs.list_dir("sys/../proc"),
            Err(OsError::SecurityViolation(_))
        ));
        assert!(matches!(
            sysfs.read_bytes("sys/bad\0path"),
            Err(OsError::SecurityViolation(_))
        ));
        assert!(!sysfs.exists("../anything"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_max_read_limit_and_sorts_dirs() {
        let dir = temp_root("limits");
        fs::create_dir_all(dir.join("sys/demo")).unwrap();
        fs::write(dir.join("sys/demo/z_file"), b"z").unwrap();
        fs::write(dir.join("sys/demo/a_file"), b"hello").unwrap();
        fs::write(
            dir.join("sys/demo/exact"),
            vec![0x41u8; MAX_SYSFS_READ_BYTES],
        )
        .unwrap();
        fs::write(
            dir.join("sys/demo/oversize"),
            vec![0x42u8; MAX_SYSFS_READ_BYTES + 1],
        )
        .unwrap();

        let sysfs = RealSysfs::with_root(&dir);
        assert!(sysfs.is_custom_root());
        assert_eq!(sysfs.root(), dir.as_path());
        assert_eq!(sysfs.read_to_string("/sys/demo/a_file").unwrap(), "hello");
        assert_eq!(
            sysfs.read_bytes("sys/demo/exact").unwrap().len(),
            MAX_SYSFS_READ_BYTES
        );
        assert_eq!(
            sysfs.read_bytes("sys/demo/oversize"),
            Err(OsError::LimitExceeded {
                path: "sys/demo/oversize".to_string(),
                limit: MAX_SYSFS_READ_BYTES,
            })
        );
        assert_eq!(
            sysfs.list_dir("sys/demo").unwrap(),
            vec!["a_file", "exact", "oversize", "z_file"]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_pcie_parent_max_link_width_variants() {
        let dir = temp_root("pcie-width");
        let base = dir.join("sys/bus/pci/devices");
        for (entry, content) in [
            ("0000_00_01.0", "4"),
            ("0000_00_02.0", "x8\n"),
            ("0000_00_03.0", "X16 \n"),
            ("0000_00_04.0", "0\n"),
            ("0000_00_05.0", "255\n"),
            ("0000_00_06.0", "unknown\n"),
        ] {
            let dev_dir = base.join(entry);
            fs::create_dir_all(&dev_dir).unwrap();
            fs::write(dev_dir.join("max_link_width"), content).unwrap();
        }

        let sysfs = RealSysfs::with_root(&dir);
        assert_eq!(
            read_pcie_parent_max_link_width(&sysfs, "0000_00_01.0"),
            Some(4)
        );
        assert_eq!(
            read_pcie_parent_max_link_width(&sysfs, "0000_00_02.0"),
            Some(8)
        );
        assert_eq!(
            read_pcie_parent_max_link_width(&sysfs, "0000_00_03.0"),
            Some(16)
        );
        assert_eq!(
            read_pcie_parent_max_link_width(&sysfs, "0000_00_04.0"),
            None
        );
        assert_eq!(
            read_pcie_parent_max_link_width(&sysfs, "0000_00_05.0"),
            None
        );
        assert_eq!(
            read_pcie_parent_max_link_width(&sysfs, "0000_00_06.0"),
            None
        );
        assert_eq!(
            read_pcie_parent_max_link_width(&sysfs, "0000_00_99.0"),
            None
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_bytes_bounded_caps_pci_config_and_probes_watchdog_devices() {
        let dir = temp_root("bounded-wdt");
        let pci_dir = dir.join("sys/bus/pci/devices/0000_00_1f.0");
        fs::create_dir_all(&pci_dir).unwrap();
        let mut cfg_4k = vec![0xAAu8; 4096];
        cfg_4k[0xA4] = 0x55;
        fs::write(pci_dir.join("config"), &cfg_4k).unwrap();

        let wdt0 = dir.join("sys/class/watchdog/watchdog0");
        fs::create_dir_all(&wdt0).unwrap();
        fs::write(wdt0.join("identity"), "iTCO_wdt\n").unwrap();
        fs::write(wdt0.join("bootstatus"), "32\n").unwrap();

        let wdt1 = dir.join("sys/class/watchdog/watchdog1");
        fs::create_dir_all(&wdt1).unwrap();
        fs::write(wdt1.join("identity"), "sp5100_tco\n").unwrap();
        fs::write(wdt1.join("bootstatus"), "0x20\n").unwrap();

        let sysfs = RealSysfs::with_root(&dir);
        let bounded = sysfs
            .read_bytes_bounded("sys/bus/pci/devices/0000_00_1f.0/config", 256)
            .expect("bounded read");
        assert_eq!(bounded.len(), 256);
        assert_eq!(bounded[0xA4], 0x55);

        let wdts = probe_watchdog_devices(&sysfs);
        assert_eq!(
            wdts,
            vec![
                WatchdogDeviceInfo {
                    name: "watchdog0".to_string(),
                    identity: "iTCO_wdt".to_string(),
                    bootstatus: Some(32),
                },
                WatchdogDeviceInfo {
                    name: "watchdog1".to_string(),
                    identity: "sp5100_tco".to_string(),
                    bootstatus: Some(0x20),
                },
            ]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probes_acpi_hest_and_counts_sysfs_pcie_aer_devices() {
        let dir = temp_root("hest-aer-count");
        let sysfs = RealSysfs::with_root(&dir);

        assert!(!has_acpi_hest(&sysfs));
        assert_eq!(count_sysfs_pcie_aer_devices(&sysfs), 0);

        fs::create_dir_all(dir.join("sys/firmware/acpi/tables")).unwrap();
        fs::write(dir.join("sys/firmware/acpi/tables/HEST"), b"HEST").unwrap();
        assert!(has_acpi_hest(&sysfs));

        // Device 1: no AER files -> not counted
        fs::create_dir_all(dir.join("sys/bus/pci/devices/0000_00_01.0")).unwrap();
        fs::write(
            dir.join("sys/bus/pci/devices/0000_00_01.0/vendor"),
            b"0x8086\n",
        )
        .unwrap();

        // Device 2: aer_dev_fatal only -> counted once
        fs::create_dir_all(dir.join("sys/bus/pci/devices/0000_00_02.0")).unwrap();
        fs::write(
            dir.join("sys/bus/pci/devices/0000_00_02.0/aer_dev_fatal"),
            b"TOTAL_ERR_FATAL 0\n",
        )
        .unwrap();

        // Device 3: aer_dev_correctable only -> counted once
        fs::create_dir_all(dir.join("sys/bus/pci/devices/0000_00_03.0")).unwrap();
        fs::write(
            dir.join("sys/bus/pci/devices/0000_00_03.0/aer_dev_correctable"),
            b"TOTAL_ERR_COR 0\n",
        )
        .unwrap();

        // Device 4: both aer_dev_fatal and aer_dev_correctable -> still counted once
        fs::create_dir_all(dir.join("sys/bus/pci/devices/0000_00_04.0")).unwrap();
        fs::write(
            dir.join("sys/bus/pci/devices/0000_00_04.0/aer_dev_fatal"),
            b"TOTAL_ERR_FATAL 0\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/bus/pci/devices/0000_00_04.0/aer_dev_correctable"),
            b"TOTAL_ERR_COR 0\n",
        )
        .unwrap();

        assert_eq!(count_sysfs_pcie_aer_devices(&sysfs), 3);

        let _ = fs::remove_dir_all(&dir);
    }
}
