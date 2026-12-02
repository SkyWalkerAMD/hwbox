//! Linux `/dev/nvmeN` read-only 2-command `ioctl` transport enforcing `RAE=1`.

use crate::ipmi_ioctl::linux_iowr;
use crate::traits::{NvmeTransport, OsError};

/// `<linux/nvme_ioctl.h>` ioctl magic (`'N'`).
pub const NVME_IOC_MAGIC: u8 = b'N';

/// `<linux/nvme_ioctl.h>` `NVME_IOCTL_ADMIN_CMD` command number (`0x41`).
pub const NVME_ADMIN_CMD_NR: u8 = 0x41;

/// NVMe Admin Opcode: Get Log Page (`0x02`).
pub const NVME_ADMIN_OPCODE_GET_LOG_PAGE: u8 = 0x02;

/// NVMe Admin Opcode: Identify (`0x06`).
pub const NVME_ADMIN_OPCODE_IDENTIFY: u8 = 0x06;

/// NVMe broadcast NSID (`0xFFFF_FFFF`) used for controller-scoped log pages.
pub const NVME_NSID_ALL: u32 = 0xFFFF_FFFF;

/// Fixed Identify Controller payload size (4 KiB).
pub const NVME_IDENTIFY_CONTROLLER_BYTES: usize = 4096;

/// Maximum permitted Get Log Page transfer size (64 KiB).
pub const NVME_MAX_LOG_PAGE_BYTES: usize = 65_536;

/// NVMe Get Log Page CDW10 bit 15: Retain Asynchronous Event (`RAE=1`), mandatory to guarantee
/// read-only observation without clearing controller AEN state.
pub const NVME_LOG_PAGE_RAE_BIT: u32 = 1u32 << 15;

/// `<linux/nvme_ioctl.h>` `struct nvme_admin_cmd` (exact 72-byte ABI layout).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmeAdminCmd {
    pub opcode: u8,
    pub flags: u8,
    pub rsvd1: u16,
    pub nsid: u32,
    pub cdw2: u32,
    pub cdw3: u32,
    pub metadata: u64,
    pub addr: u64,
    pub metadata_len: u32,
    pub data_len: u32,
    pub cdw10: u32,
    pub cdw11: u32,
    pub cdw12: u32,
    pub cdw13: u32,
    pub cdw14: u32,
    pub cdw15: u32,
    pub timeout_ms: u32,
    pub result: u32,
}

const _: () = assert!(std::mem::size_of::<NvmeAdminCmd>() == 72);

/// `_IOWR('N', 0x41, struct nvme_admin_cmd)` (`0xC048_4E41`).
pub const NVME_IOCTL_ADMIN_CMD: u32 = linux_iowr(
    NVME_IOC_MAGIC,
    NVME_ADMIN_CMD_NR,
    std::mem::size_of::<NvmeAdminCmd>(),
);

const _: () = assert!(NVME_IOCTL_ADMIN_CMD == 0xC048_4E41);

/// Build NVMe `Get Log Page` CDW10 with mandatory `RAE=1` (bit 15) set.
pub fn build_get_log_page_cdw10(lid: u8, num_bytes: usize) -> u32 {
    let numdl = (num_bytes / 4).saturating_sub(1) as u32;
    u32::from(lid) | NVME_LOG_PAGE_RAE_BIT | ((numdl & 0xFFFF) << 16)
}

/// Validate `num_bytes` for NVMe Get Log Page (`> 0`, 4-byte aligned, `<= 65536`).
pub fn validate_log_page_len(num_bytes: usize) -> Result<(), OsError> {
    if num_bytes == 0 || (num_bytes % 4) != 0 || num_bytes > NVME_MAX_LOG_PAGE_BYTES {
        return Err(OsError::Protocol(format!(
            "invalid NVMe log page length {num_bytes}: must be > 0, multiple of 4, and <= {NVME_MAX_LOG_PAGE_BYTES}"
        )));
    }
    Ok(())
}

/// Normalize and strictly validate an NVMe device path so only flat `/dev/nvme*` device nodes are
/// accepted (no subdirectories, trailing slashes, traversal segments, or non-NVMe devices).
pub fn normalize_nvme_device_path(device: &str) -> Result<String, OsError> {
    if device.is_empty() || device.contains('\0') || device.contains("..") || device.contains('\\')
    {
        return Err(OsError::SecurityViolation(format!(
            "invalid NVMe device path: {device:?}"
        )));
    }

    let node = if device.starts_with('/') {
        device.strip_prefix("/dev/").ok_or_else(|| {
            OsError::SecurityViolation(format!("refusing non-NVMe device path: {device}"))
        })?
    } else {
        device
    };

    if node.contains('/') {
        return Err(OsError::SecurityViolation(format!(
            "refusing nested path under /dev/nvme*: {device}"
        )));
    }

    let suffix = node.strip_prefix("nvme").ok_or_else(|| {
        OsError::SecurityViolation(format!("refusing non-NVMe device path: {device}"))
    })?;

    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(OsError::SecurityViolation(format!(
            "invalid NVMe device node name: {device}"
        )));
    }

    Ok(format!("/dev/{node}"))
}

/// Read-only Linux NVMe Admin transport (Identify Controller + Get Log Page with `RAE=1` only).
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxNvmeDevice;

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use std::ffi::CString;
    use std::io::ErrorKind;
    use std::os::unix::io::RawFd;

    const NVME_ADMIN_TIMEOUT_MS: u32 = 5_000;

    struct OwnedFd(RawFd);

    impl OwnedFd {
        fn open_readonly(device_path: &str) -> Result<Self, OsError> {
            let c_path = CString::new(device_path)
                .map_err(|e| OsError::SecurityViolation(format!("invalid device path: {e}")))?;

            // SAFETY: `c_path.as_ptr()` is a valid NUL-terminated C string for the duration of
            // `libc::open`. Opening read-only with `O_CLOEXEC` guarantees no write permissions or
            // descriptor leaks across `exec`.
            let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                let raw = err.raw_os_error().unwrap_or(0);
                if raw == libc::ENOENT || raw == libc::ENXIO || raw == libc::ENODEV {
                    return Err(OsError::NotFound(device_path.to_string()));
                }
                return Err(match err.kind() {
                    ErrorKind::NotFound => OsError::NotFound(device_path.to_string()),
                    ErrorKind::PermissionDenied => {
                        OsError::PermissionDenied(device_path.to_string())
                    }
                    _ => OsError::Io(format!("{device_path}: {err}")),
                });
            }
            Ok(Self(fd))
        }

        fn run_admin_cmd(&self, cmd: &mut NvmeAdminCmd, buf: &mut [u8]) -> Result<(), OsError> {
            cmd.addr = buf.as_mut_ptr() as usize as u64;
            cmd.data_len = u32::try_from(buf.len())
                .map_err(|_| OsError::Protocol("NVMe buffer length exceeds u32".to_string()))?;
            cmd.timeout_ms = NVME_ADMIN_TIMEOUT_MS;

            let cmd_ptr: *mut NvmeAdminCmd = cmd;
            // SAFETY: `self.0` is a valid open NVMe device descriptor. `cmd_ptr` points to a
            // properly aligned 72-byte `#[repr(C)]` `NvmeAdminCmd`, and `cmd.addr` /
            // `cmd.data_len` describe the live mutable slice `buf` for this synchronous `ioctl`.
            let rc = unsafe { libc::ioctl(self.0, NVME_IOCTL_ADMIN_CMD as libc::Ioctl, cmd_ptr) };
            if rc < 0 {
                return Err(OsError::Io(format!(
                    "NVME_IOCTL_ADMIN_CMD (opcode=0x{:02x}) failed: {}",
                    cmd.opcode,
                    std::io::Error::last_os_error()
                )));
            }
            if rc > 0 {
                return Err(OsError::Protocol(format!(
                    "NVMe admin command 0x{:02x} returned controller status 0x{:04x}",
                    cmd.opcode, rc
                )));
            }
            Ok(())
        }
    }

    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `self.0` is exclusively owned by `OwnedFd` and closed exactly once.
                unsafe {
                    let _ = libc::close(self.0);
                }
            }
        }
    }

    pub(super) fn identify_controller_linux(device: &str) -> Result<Vec<u8>, OsError> {
        let dev_path = normalize_nvme_device_path(device)?;
        let fd = OwnedFd::open_readonly(&dev_path)?;
        let mut buf = vec![0u8; NVME_IDENTIFY_CONTROLLER_BYTES];
        let mut cmd = NvmeAdminCmd {
            opcode: NVME_ADMIN_OPCODE_IDENTIFY,
            nsid: 0,
            cdw10: 1, // CNS = 0x01 (Identify Controller)
            ..NvmeAdminCmd::default()
        };
        fd.run_admin_cmd(&mut cmd, &mut buf)?;
        Ok(buf)
    }

    pub(super) fn get_log_page_linux(
        device: &str,
        lid: u8,
        num_bytes: usize,
    ) -> Result<Vec<u8>, OsError> {
        validate_log_page_len(num_bytes)?;
        let dev_path = normalize_nvme_device_path(device)?;
        let fd = OwnedFd::open_readonly(&dev_path)?;
        let mut buf = vec![0u8; num_bytes];
        let mut cmd = NvmeAdminCmd {
            opcode: NVME_ADMIN_OPCODE_GET_LOG_PAGE,
            nsid: NVME_NSID_ALL,
            cdw10: build_get_log_page_cdw10(lid, num_bytes),
            ..NvmeAdminCmd::default()
        };
        fd.run_admin_cmd(&mut cmd, &mut buf)?;
        Ok(buf)
    }
}

impl NvmeTransport for LinuxNvmeDevice {
    fn identify_controller(&self, device: &str) -> Result<Vec<u8>, OsError> {
        #[cfg(target_os = "linux")]
        {
            linux_impl::identify_controller_linux(device)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = device;
            Err(OsError::UnsupportedPlatform("nvme_ioctl"))
        }
    }

    fn get_log_page(&self, device: &str, lid: u8, num_bytes: usize) -> Result<Vec<u8>, OsError> {
        validate_log_page_len(num_bytes)?;
        #[cfg(target_os = "linux")]
        {
            linux_impl::get_log_page_linux(device, lid, num_bytes)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (device, lid);
            Err(OsError::UnsupportedPlatform("nvme_ioctl"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cdw10_always_sets_rae_bit() {
        for lid in [0x01u8, 0x02, 0x03, 0x05, 0xFF] {
            for len in [4usize, 64, 512, 4096, 65536] {
                let cdw10 = build_get_log_page_cdw10(lid, len);
                assert_ne!(cdw10 & NVME_LOG_PAGE_RAE_BIT, 0);
                assert_eq!((cdw10 & 0xFF) as u8, lid);
                assert_eq!((cdw10 >> 16) as usize, (len / 4) - 1);
            }
        }
    }

    #[test]
    fn validates_log_page_lengths() {
        assert!(validate_log_page_len(4).is_ok());
        assert!(validate_log_page_len(512).is_ok());
        assert!(validate_log_page_len(65_536).is_ok());
        assert!(validate_log_page_len(0).is_err());
        assert!(validate_log_page_len(3).is_err());
        assert!(validate_log_page_len(514).is_err());
        assert!(validate_log_page_len(65_540).is_err());
    }

    #[test]
    fn normalize_nvme_device_path_rejects_nested_and_invalid_paths() {
        assert_eq!(
            normalize_nvme_device_path("/dev/nvme0").unwrap(),
            "/dev/nvme0"
        );
        assert_eq!(
            normalize_nvme_device_path("/dev/nvme0n1").unwrap(),
            "/dev/nvme0n1"
        );
        assert_eq!(
            normalize_nvme_device_path("nvme1c0n1").unwrap(),
            "/dev/nvme1c0n1"
        );

        for bad in [
            "",
            "/dev/nvme",
            "nvme",
            "/dev/nvme0/",
            "/dev/nvme0/sub",
            "/dev/nvme/0",
            "nvme0/sub",
            "/dev/nvme0/../sda",
            "/dev/sda",
            "/tmp/nvme0",
            "/dev/nvme0\0extra",
            "/dev/nvme0\\sub",
        ] {
            assert!(
                matches!(
                    normalize_nvme_device_path(bad),
                    Err(OsError::SecurityViolation(_))
                ),
                "expected SecurityViolation for {bad:?}"
            );
        }
    }
}
