//! Frozen OS abstraction traits, injectable `Clock`, and compile-time IPMI read-only command whitelist.

use std::fmt;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsError {
    Io(String),
    NotFound(String),
    PermissionDenied(String),
    UnsupportedPlatform(&'static str),
    Timeout(&'static str),
    LimitExceeded { path: String, limit: usize },
    InvalidResponse(String),
    Protocol(String),
    SecurityViolation(String),
}

impl fmt::Display for OsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(m) => write!(f, "I/O error: {m}"),
            Self::NotFound(p) => write!(f, "not found: {p}"),
            Self::PermissionDenied(p) => write!(f, "permission denied: {p}"),
            Self::UnsupportedPlatform(op) => write!(f, "unsupported platform for {op}"),
            Self::Timeout(op) => write!(f, "timeout during {op}"),
            Self::LimitExceeded { path, limit } => {
                write!(f, "read size limit ({limit} bytes) exceeded for {path}")
            }
            Self::InvalidResponse(m) => write!(f, "invalid device response: {m}"),
            Self::Protocol(m) => write!(f, "protocol error: {m}"),
            Self::SecurityViolation(m) => write!(f, "security violation: {m}"),
        }
    }
}

impl std::error::Error for OsError {}

/// Injectable clock trait eliminating flaky sleeps in all time-window logic.
pub trait Clock: Send + Sync {
    fn now_realtime_ns(&self) -> i64;
    fn now_monotonic_ns(&self) -> u64;

    fn now_realtime_s(&self) -> i64 {
        self.now_realtime_ns().div_euclid(1_000_000_000)
    }

    fn now_monotonic_ms(&self) -> u64 {
        self.now_monotonic_ns() / 1_000_000
    }
}

/// Convert a POSIX `timespec` `(tv_sec, tv_nsec)` pair into saturated monotonic nanoseconds.
/// Negative components are clamped to 0 and arithmetic never overflows.
pub fn timespec_to_mono_ns(tv_sec: i64, tv_nsec: i64) -> u64 {
    let sec = if tv_sec <= 0 { 0u64 } else { tv_sec as u64 };
    let nsec = if tv_nsec <= 0 { 0u64 } else { tv_nsec as u64 };
    sec.saturating_mul(1_000_000_000).saturating_add(nsec)
}

/// Read the Linux kernel `CLOCK_MONOTONIC` timestamp in nanoseconds, returning `None` on
/// non-Linux platforms or if `clock_gettime` fails or reports negative components.
pub fn kernel_monotonic_ns() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `libc::timespec` is a C POD struct where all-zeros is a valid initial value.
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        // SAFETY: `&mut ts` is a valid, properly aligned pointer for `clock_gettime`.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
            return None;
        }
        #[allow(clippy::unnecessary_cast)]
        Some(timespec_to_mono_ns(ts.tv_sec as i64, ts.tv_nsec as i64))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Production wall + monotonic clock backed by Linux `CLOCK_MONOTONIC` (with `Instant` fallback)
/// and standard-library wall time.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl SystemClock {
    /// Construct a new [`SystemClock`].
    pub const fn new() -> Self {
        Self
    }

    /// Inherent convenience wrapper around [`Clock::now_monotonic_ns`].
    pub fn mono_ns(&self) -> u64 {
        self.now_monotonic_ns()
    }

    fn fallback_mono_ns() -> u64 {
        static ORIGIN: OnceLock<Instant> = OnceLock::new();
        let elapsed = ORIGIN.get_or_init(Instant::now).elapsed();
        u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
    }
}

impl Clock for SystemClock {
    fn now_realtime_ns(&self) -> i64 {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_nanos()).unwrap_or(i64::MAX),
            Err(e) => {
                let d = e.duration();
                -(i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
            }
        }
    }

    fn now_monotonic_ns(&self) -> u64 {
        #[cfg(target_os = "linux")]
        {
            kernel_monotonic_ns().unwrap_or_else(Self::fallback_mono_ns)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::fallback_mono_ns()
        }
    }
}

/// Deterministic atomic mock clock for millisecond-fast tests.
#[derive(Debug)]
pub struct MockClock {
    realtime_ns: AtomicI64,
    monotonic_ns: AtomicU64,
}

impl MockClock {
    pub fn new(realtime_ns: i64, monotonic_ns: u64) -> Self {
        Self {
            realtime_ns: AtomicI64::new(realtime_ns),
            monotonic_ns: AtomicU64::new(monotonic_ns),
        }
    }

    pub fn from_secs(realtime_s: i64, monotonic_s: u64) -> Self {
        Self::new(
            realtime_s.saturating_mul(1_000_000_000),
            monotonic_s.saturating_mul(1_000_000_000),
        )
    }

    pub fn advance_ms(&self, ms: u64) {
        let ns = ms.saturating_mul(1_000_000);
        self.monotonic_ns.fetch_add(ns, Ordering::SeqCst);
        self.realtime_ns
            .fetch_add(i64::try_from(ns).unwrap_or(i64::MAX), Ordering::SeqCst);
    }

    pub fn advance_secs(&self, secs: u64) {
        self.advance_ms(secs.saturating_mul(1_000));
    }

    pub fn set_realtime_ns(&self, ns: i64) {
        self.realtime_ns.store(ns, Ordering::SeqCst);
    }

    pub fn set_monotonic_ns(&self, ns: u64) {
        self.monotonic_ns.store(ns, Ordering::SeqCst);
    }
}

impl Clock for MockClock {
    fn now_realtime_ns(&self) -> i64 {
        self.realtime_ns.load(Ordering::SeqCst)
    }

    fn now_monotonic_ns(&self) -> u64 {
        self.monotonic_ns.load(Ordering::SeqCst)
    }
}

/// Read-only filesystem/sysfs abstraction supporting `HWBOX_SYSFS_ROOT` sandboxing.
pub trait SysfsAccess: Send + Sync {
    fn read_to_string(&self, rel_path: &str) -> Result<String, OsError>;
    fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, OsError>;
    /// Read at most `max_bytes` bytes from `rel_path`, truncating cleanly without failing on
    /// larger files (used for bounded 256-byte PCI configuration space reads).
    fn read_bytes_bounded(&self, rel_path: &str, max_bytes: usize) -> Result<Vec<u8>, OsError> {
        let mut bytes = self.read_bytes(rel_path)?;
        bytes.truncate(max_bytes);
        Ok(bytes)
    }
    fn list_dir(&self, rel_path: &str) -> Result<Vec<String>, OsError>;
    fn exists(&self, rel_path: &str) -> bool;
    fn read_link(&self, rel_path: &str) -> Result<String, OsError>;
    /// Returns `true` when operating against a sandbox/fixture root (`HWBOX_SYSFS_ROOT` or
    /// `RealSysfs::with_root`) rather than host `/`, preventing fallback to real host device nodes.
    fn is_custom_root(&self) -> bool {
        false
    }
}

/// Compile-time closed whitelist of the ONLY 6 read-only IPMI commands permitted by `hwbox`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOnlyIpmiCmd {
    GetDeviceId,
    GetChassisStatus,
    GetSystemRestartCause,
    GetSelInfo,
    GetSelTime,
    GetSelEntry { record_id: u16 },
}

impl ReadOnlyIpmiCmd {
    /// Returns `(netfn, cmd, request_data)`.
    pub fn wire_spec(&self) -> (u8, u8, Vec<u8>) {
        match *self {
            Self::GetDeviceId => (0x06, 0x01, Vec::new()),
            Self::GetChassisStatus => (0x00, 0x01, Vec::new()),
            Self::GetSystemRestartCause => (0x00, 0x07, Vec::new()),
            Self::GetSelInfo => (0x0A, 0x40, Vec::new()),
            Self::GetSelTime => (0x0A, 0x48, Vec::new()),
            Self::GetSelEntry { record_id } => {
                let [lo, hi] = record_id.to_le_bytes();
                (0x0A, 0x43, vec![0x00, 0x00, lo, hi, 0x00, 0xFF])
            }
        }
    }

    /// Verify a raw `(netfn, cmd)` pair belongs strictly to the 6 read-only whitelisted commands.
    pub fn is_whitelisted_pair(netfn: u8, cmd: u8) -> bool {
        matches!(
            (netfn, cmd),
            (0x06, 0x01) | (0x00, 0x01) | (0x00, 0x07) | (0x0A, 0x40) | (0x0A, 0x48) | (0x0A, 0x43)
        )
    }
}

/// Read-only IPMI transport returning raw response bytes (byte 0 = completion code).
pub trait IpmiTransport: Send + Sync {
    fn execute(&self, cmd: ReadOnlyIpmiCmd, deadline_mono_ns: u64) -> Result<Vec<u8>, OsError>;
}

/// Read-only NVMe Admin transport (Identify Controller + Get Log Page with RAE=1 only).
pub trait NvmeTransport: Send + Sync {
    fn identify_controller(&self, device: &str) -> Result<Vec<u8>, OsError>;
    fn get_log_page(&self, device: &str, lid: u8, num_bytes: usize) -> Result<Vec<u8>, OsError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timespec_to_mono_ns_handles_normal_negative_and_saturation() {
        assert_eq!(timespec_to_mono_ns(0, 0), 0);
        assert_eq!(timespec_to_mono_ns(1, 500), 1_000_000_500);
        assert_eq!(timespec_to_mono_ns(6657, 123_456_789), 6_657_123_456_789);
        assert_eq!(timespec_to_mono_ns(-5, 999), 999);
        assert_eq!(timespec_to_mono_ns(10, -1), 10_000_000_000);
        assert_eq!(timespec_to_mono_ns(-1, -1), 0);
        assert_eq!(timespec_to_mono_ns(i64::MAX, i64::MAX), u64::MAX);
    }

    #[test]
    fn system_clock_is_monotonic_across_instances() {
        let c1 = SystemClock::new();
        let t1 = c1.mono_ns();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let c2 = SystemClock::new();
        let t2 = c2.mono_ns();
        let t3 = c2.now_monotonic_ns();
        assert!(t2 >= t1, "expected t2 ({t2}) >= t1 ({t1})");
        assert!(t3 >= t2, "expected t3 ({t3}) >= t2 ({t2})");

        #[cfg(target_os = "linux")]
        assert!(kernel_monotonic_ns().is_some());
        #[cfg(not(target_os = "linux"))]
        assert!(kernel_monotonic_ns().is_none());
    }
}
