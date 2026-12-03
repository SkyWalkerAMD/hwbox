//! Non-blocking `/dev/kmsg` reader with `EPIPE` ring-overrun recovery.

use crate::pstore_kdump::truncate_utf8_bytes;
use crate::traits::{OsError, SysfsAccess};

/// Non-blocking reader for Linux `/dev/kmsg`.
#[derive(Debug)]
pub struct KmsgReader {
    #[cfg(target_os = "linux")]
    fd: std::os::unix::io::RawFd,
    overrun_count: u64,
}

impl KmsgReader {
    /// Open `/dev/kmsg` read-only in non-blocking `O_CLOEXEC` mode on Linux.
    pub fn open() -> Result<Self, OsError> {
        #[cfg(target_os = "linux")]
        {
            use std::ffi::CString;
            use std::io::ErrorKind;

            const KMSG_PATH: &str = "/dev/kmsg";
            let c_path = CString::new(KMSG_PATH)
                .map_err(|e| OsError::Protocol(format!("invalid kmsg path: {e}")))?;

            // SAFETY: `c_path.as_ptr()` is a valid NUL-terminated C string for `libc::open`.
            let fd = unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                return Err(match err.kind() {
                    ErrorKind::NotFound => OsError::NotFound(KMSG_PATH.to_string()),
                    ErrorKind::PermissionDenied => OsError::PermissionDenied(KMSG_PATH.to_string()),
                    _ => OsError::Io(format!("{KMSG_PATH}: {err}")),
                });
            }

            Ok(Self {
                fd,
                overrun_count: 0,
            })
        }

        #[cfg(not(target_os = "linux"))]
        {
            Err(OsError::UnsupportedPlatform("kmsg_reader"))
        }
    }

    /// Seek to the current end of `/dev/kmsg` (`SEEK_END`) so only subsequent records are read.
    pub fn seek_to_end(&mut self) -> Result<(), OsError> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `self.fd` is a valid open `/dev/kmsg` file descriptor.
            let rc = unsafe { libc::lseek(self.fd, 0, libc::SEEK_END) };
            if rc < 0 {
                return Err(OsError::Io(format!(
                    "lseek(/dev/kmsg, SEEK_END) failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            Ok(())
        }

        #[cfg(not(target_os = "linux"))]
        {
            Err(OsError::UnsupportedPlatform("kmsg_reader"))
        }
    }

    /// Number of `EPIPE` ring-buffer overruns encountered and recovered from on this reader.
    pub fn overrun_count(&self) -> u64 {
        self.overrun_count
    }

    /// Drain up to `max_lines` currently buffered `/dev/kmsg` records without blocking.
    ///
    /// Automatically recovers from `EPIPE` (kernel printk ring overrun) by advancing past lost
    /// records and continuing, and returns collected lines upon `EAGAIN`/`EWOULDBLOCK`.
    pub fn read_available_lines(&mut self, max_lines: usize) -> Result<Vec<String>, OsError> {
        #[cfg(target_os = "linux")]
        {
            const KMSG_RECORD_BUF_LEN: usize = 8192;
            const MAX_CONSECUTIVE_EPIPE: usize = 64;

            if max_lines == 0 {
                return Ok(Vec::new());
            }

            let mut lines = Vec::new();
            let mut buf = [0u8; KMSG_RECORD_BUF_LEN];
            let mut consecutive_epipe = 0usize;

            while lines.len() < max_lines {
                // SAFETY: `self.fd` is a valid open `/dev/kmsg` descriptor, and `buf` is a live
                // writable buffer of `buf.len()` bytes.
                let n = unsafe {
                    libc::read(self.fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len())
                };
                if n > 0 {
                    consecutive_epipe = 0;
                    let text = String::from_utf8_lossy(&buf[..n as usize]);
                    let trimmed = text.trim_end_matches(['\r', '\n']);
                    lines.push(trimmed.to_string());
                    continue;
                }
                if n == 0 {
                    break;
                }

                let err = std::io::Error::last_os_error();
                let raw = err.raw_os_error().unwrap_or(0);
                if raw == libc::EPIPE {
                    self.overrun_count = self.overrun_count.saturating_add(1);
                    consecutive_epipe += 1;
                    if consecutive_epipe >= MAX_CONSECUTIVE_EPIPE {
                        break;
                    }
                    continue;
                }
                if raw == libc::EINTR {
                    continue;
                }
                if raw == libc::EAGAIN || raw == libc::EWOULDBLOCK {
                    break;
                }
                return Err(OsError::Io(format!("read(/dev/kmsg) failed: {err}")));
            }

            Ok(lines)
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = max_lines;
            Err(OsError::UnsupportedPlatform("kmsg_reader"))
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for KmsgReader {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is exclusively owned by `self` and closed once in `Drop`.
            unsafe {
                let _ = libc::close(self.fd);
            }
        }
    }
}

/// Pure safe-Rust reader for the current boot's early `/dev/kmsg` head (or hermetic fixture
/// `hwbox_fixture/kmsg_boot0.log` under a custom sysfs root), bounded to `max_bytes` on a valid
/// UTF-8 character boundary.
pub fn read_boot_kmsg_head(sysfs: &dyn SysfsAccess, max_bytes: usize) -> Result<String, OsError> {
    if max_bytes == 0 {
        return Ok(String::new());
    }

    const FIXTURE_PATH: &str = "hwbox_fixture/kmsg_boot0.log";
    if sysfs.exists(FIXTURE_PATH) {
        let bytes = sysfs.read_bytes_bounded(FIXTURE_PATH, max_bytes.saturating_add(4))?;
        let text = String::from_utf8_lossy(&bytes);
        return Ok(truncate_utf8_bytes(&text, max_bytes));
    }

    #[cfg(target_os = "linux")]
    {
        use std::fs::OpenOptions;
        use std::io::{ErrorKind, Read};
        use std::os::unix::fs::OpenOptionsExt;

        const KMSG_PATH: &str = "/dev/kmsg";
        const KMSG_RECORD_BUF_LEN: usize = 8192;
        const MAX_CONSECUTIVE_EPIPE: usize = 64;

        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(KMSG_PATH)
            .map_err(|e| match e.kind() {
                ErrorKind::NotFound => OsError::NotFound(KMSG_PATH.to_string()),
                ErrorKind::PermissionDenied => OsError::PermissionDenied(KMSG_PATH.to_string()),
                _ => OsError::Io(format!("{KMSG_PATH}: {e}")),
            })?;

        let mut out = String::new();
        let mut buf = [0u8; KMSG_RECORD_BUF_LEN];
        let mut consecutive_epipe = 0usize;

        while out.len() < max_bytes {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    consecutive_epipe = 0;
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let trimmed = text.trim_end_matches(['\r', '\n']);
                    let remaining = max_bytes.saturating_sub(out.len());
                    if trimmed.len() < remaining {
                        out.push_str(trimmed);
                        out.push('\n');
                    } else {
                        let partial = truncate_utf8_bytes(trimmed, remaining);
                        out.push_str(&partial);
                        break;
                    }
                }
                Err(err) => {
                    let raw = err.raw_os_error().unwrap_or(0);
                    if raw == libc::EPIPE {
                        consecutive_epipe += 1;
                        if consecutive_epipe >= MAX_CONSECUTIVE_EPIPE {
                            break;
                        }
                        continue;
                    }
                    if err.kind() == ErrorKind::Interrupted || raw == libc::EINTR {
                        continue;
                    }
                    if err.kind() == ErrorKind::WouldBlock
                        || raw == libc::EAGAIN
                        || raw == libc::EWOULDBLOCK
                    {
                        break;
                    }
                    if !out.is_empty() {
                        break;
                    }
                    return Err(OsError::Io(format!("read({KMSG_PATH}) failed: {err}")));
                }
            }
        }

        Ok(truncate_utf8_bytes(&out, max_bytes))
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err(OsError::NotFound("/dev/kmsg".to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sysfs::RealSysfs;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static KMSG_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn read_boot_kmsg_head_reads_fixture_and_truncates_utf8_safely() {
        let seq = KMSG_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("hwbox-kmsg-head-test-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("hwbox_fixture")).unwrap();
        let sample = "6,10,1200,-;x86/amd: Previous system reset reason [0x00300800]: ACPI\n6,11,1500,-;中文测试UTF8边界\n";
        fs::write(root.join("hwbox_fixture/kmsg_boot0.log"), sample).unwrap();

        let sysfs = RealSysfs::with_root(&root);
        let full = read_boot_kmsg_head(&sysfs, 4096).unwrap();
        assert!(full.contains("Previous system reset reason [0x00300800]"));

        // Cut directly inside multi-byte UTF-8 characters (every byte boundary 0..=len).
        for limit in 0..=sample.len() {
            let cut = read_boot_kmsg_head(&sysfs, limit).unwrap();
            assert!(
                cut.len() <= limit,
                "len {} exceeded limit {limit}",
                cut.len()
            );
            assert!(sample.starts_with(&cut));
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn read_boot_kmsg_head_returns_not_found_without_fixture_on_non_linux() {
        let seq = KMSG_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hwbox-kmsg-missing-test-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let sysfs = RealSysfs::with_root(&root);
        assert_eq!(
            read_boot_kmsg_head(&sysfs, 1024),
            Err(OsError::NotFound("/dev/kmsg".to_string()))
        );

        let _ = fs::remove_dir_all(&root);
    }
}
