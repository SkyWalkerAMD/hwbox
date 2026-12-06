//! Non-blocking `/dev/kmsg` reader with `EPIPE` ring-overrun recovery.

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::pstore_kdump::{keep_tail_utf8_bytes, truncate_utf8_bytes};
use crate::sysfs::RealSysfs;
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
    if sysfs.is_custom_root() {
        return Err(OsError::NotFound("/dev/kmsg".to_string()));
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

fn read_fixture_tail_bytes(path: &Path, max_bytes: usize) -> Option<(Vec<u8>, bool)> {
    let meta = fs::symlink_metadata(path).ok()?;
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

    let mut file = opts.open(path).ok()?;
    let opened_meta = file.metadata().ok()?;
    if !opened_meta.file_type().is_file() {
        return None;
    }

    let file_len = opened_meta.len();
    let max_u64 = max_bytes as u64;
    let truncated = file_len > max_u64;
    if truncated {
        let seek_back = i64::try_from(max_bytes).unwrap_or(i64::MAX);
        file.seek(SeekFrom::End(-seek_back)).ok()?;
    }

    let mut buf = Vec::with_capacity((file_len.min(max_u64)) as usize);
    file.take(max_u64).read_to_end(&mut buf).ok()?;
    Some((buf, truncated))
}

/// Pure safe-Rust reader for the trailing `max_bytes` of the current boot's kernel log
/// (`/dev/kmsg` non-blocking drain on Linux, or hermetic fixture under a custom sysfs root).
///
/// Strictly bounded in both scanned records and retained bytes, UTF-8 char-boundary safe,
/// zero `unsafe`, and zero side effects.
pub fn read_live_kmsg_tail(sysfs: &RealSysfs, max_bytes: usize) -> Result<String, OsError> {
    if max_bytes == 0 {
        return Ok(String::new());
    }

    if sysfs.is_custom_root() {
        for fixture in [
            "hwbox_fixture/live_kmsg.log",
            "var/log/live_kernel_tail.log",
            "hwbox_fixture/kmsg_boot0.log",
        ] {
            let full_path = sysfs.root().join(fixture);
            if let Some((bytes, truncated)) = read_fixture_tail_bytes(&full_path, max_bytes) {
                return Ok(keep_tail_utf8_bytes(&bytes, max_bytes, truncated));
            }
        }
        return Err(OsError::NotFound("/dev/kmsg".to_string()));
    }

    #[cfg(target_os = "linux")]
    {
        use crate::pstore_kdump::keep_str_tail_utf8_bytes;
        use std::collections::VecDeque;
        use std::io::ErrorKind;
        use std::os::unix::fs::OpenOptionsExt;

        const KMSG_PATH: &str = "/dev/kmsg";
        const KMSG_RECORD_BUF_LEN: usize = 8192;
        const MAX_CONSECUTIVE_EPIPE: usize = 64;
        const MAX_RECORDS_SCANNED: usize = 65_536;

        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(KMSG_PATH)
            .map_err(|e| match e.kind() {
                ErrorKind::NotFound => OsError::NotFound(KMSG_PATH.to_string()),
                ErrorKind::PermissionDenied => OsError::PermissionDenied(KMSG_PATH.to_string()),
                _ => OsError::Io(format!("{KMSG_PATH}: {e}")),
            })?;

        let mut ring: VecDeque<String> = VecDeque::new();
        let mut ring_bytes: usize = 0;
        let mut buf = [0u8; KMSG_RECORD_BUF_LEN];
        let mut consecutive_epipe = 0usize;
        let mut scanned = 0usize;

        while scanned < MAX_RECORDS_SCANNED {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    scanned += 1;
                    consecutive_epipe = 0;
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let trimmed = text.trim_end_matches(['\r', '\n']);
                    let mut line = String::with_capacity(trimmed.len() + 1);
                    line.push_str(trimmed);
                    line.push('\n');
                    if line.len() > max_bytes {
                        let clipped = keep_str_tail_utf8_bytes(trimmed, max_bytes);
                        ring.clear();
                        ring_bytes = clipped.len();
                        ring.push_back(clipped);
                    } else {
                        ring_bytes = ring_bytes.saturating_add(line.len());
                        ring.push_back(line);
                        while ring_bytes > max_bytes {
                            if let Some(old) = ring.pop_front() {
                                ring_bytes = ring_bytes.saturating_sub(old.len());
                            } else {
                                break;
                            }
                        }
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
                    if !ring.is_empty() {
                        break;
                    }
                    return Err(OsError::Io(format!("read({KMSG_PATH}) failed: {err}")));
                }
            }
        }

        let mut out = String::with_capacity(ring_bytes);
        for line in ring {
            out.push_str(&line);
        }
        Ok(keep_str_tail_utf8_bytes(&out, max_bytes))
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

    #[test]
    fn read_live_kmsg_tail_reads_fixture_and_caps_tail_safely() {
        let seq = KMSG_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("hwbox-kmsg-tail-test-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("hwbox_fixture")).unwrap();
        let mut sample = String::new();
        for i in 0..40 {
            sample.push_str(&format!("[{i:04}.000000] line-{i:04} 中文日志测试\n"));
        }
        fs::write(root.join("hwbox_fixture/live_kmsg.log"), &sample).unwrap();

        let sysfs = RealSysfs::with_root(&root);
        let tail = read_live_kmsg_tail(&sysfs, 128).unwrap();
        assert!(tail.len() <= 128);
        assert!(tail.contains("line-0039"));
        assert!(!tail.contains("line-0000"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn read_live_kmsg_tail_caps_invalid_utf8_handles_over_4mib_and_skips_symlink_fixture() {
        let seq = KMSG_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hwbox-kmsg-tail-hardening-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("hwbox_fixture")).unwrap();
        fs::create_dir_all(root.join("var/log")).unwrap();

        let sysfs = RealSysfs::with_root(&root);

        // 1. Invalid UTF-8 bytes must NOT expand past max_bytes and MUST preserve newest lines!
        let mut bad_utf8 = Vec::new();
        for i in 0..40usize {
            bad_utf8.extend_from_slice(&[0xFF; 20]);
            bad_utf8.extend_from_slice(format!(" old-line-{i:02}\n").as_bytes());
        }
        bad_utf8.extend_from_slice(b"6,99,500,-;newest-tail-event-preserved\n");
        fs::write(root.join("hwbox_fixture/live_kmsg.log"), &bad_utf8).unwrap();

        let capped = read_live_kmsg_tail(&sysfs, 160).unwrap();
        assert!(
            capped.len() <= 160,
            "invalid-UTF8 tail exceeded cap: {} bytes",
            capped.len()
        );
        assert!(
            capped.contains("newest-tail-event-preserved"),
            "newest line at EOF was dropped: {capped:?}"
        );
        assert!(!capped.contains("old-line-00"));

        // 2. Large fixture > 4 MiB (exceeding MAX_SYSFS_READ_BYTES) reads cleanly from EOF!
        let mut over_4mib = vec![b'A'; 4 * 1024 * 1024 + 4096];
        over_4mib.extend_from_slice(b"\n6,100,600,-;eof-over-4mib-marker\n");
        fs::write(root.join("hwbox_fixture/live_kmsg.log"), &over_4mib).unwrap();
        let big_tail = read_live_kmsg_tail(&sysfs, 512).unwrap();
        assert!(big_tail.len() <= 512);
        assert!(
            big_tail.contains("eof-over-4mib-marker"),
            "expected EOF marker from >4MiB fixture: {big_tail:?}"
        );

        // 3. Symlink fixture is skipped safely (falling back to next regular fixture)
        #[cfg(unix)]
        {
            fs::remove_file(root.join("hwbox_fixture/live_kmsg.log")).unwrap();
            let secret_target = root.join("secret.psk");
            fs::write(&secret_target, b"CANARY_SECRET_DO_NOT_READ\n").unwrap();
            std::os::unix::fs::symlink(&secret_target, root.join("hwbox_fixture/live_kmsg.log"))
                .unwrap();
            fs::write(
                root.join("var/log/live_kernel_tail.log"),
                b"6,101,700,-;fallback-regular-fixture\n",
            )
            .unwrap();
            let fallback = read_live_kmsg_tail(&sysfs, 512).unwrap();
            assert!(!fallback.contains("CANARY_SECRET_DO_NOT_READ"));
            assert!(fallback.contains("fallback-regular-fixture"));
        }

        // 4. Empty custom root never falls through to host /dev/kmsg (hermetic isolation)
        let empty_root = std::env::temp_dir().join(format!(
            "hwbox-kmsg-empty-root-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&empty_root);
        fs::create_dir_all(&empty_root).unwrap();
        let empty_sysfs = RealSysfs::with_root(&empty_root);
        assert!(matches!(
            read_live_kmsg_tail(&empty_sysfs, 512),
            Err(OsError::NotFound(_))
        ));
        assert!(matches!(
            read_boot_kmsg_head(&empty_sysfs, 512),
            Err(OsError::NotFound(_))
        ));
        let _ = fs::remove_dir_all(&empty_root);

        let _ = fs::remove_dir_all(&root);
    }
}
