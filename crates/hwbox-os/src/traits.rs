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

/// Production wall + monotonic clock backed by the standard library.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl SystemClock {
    fn mono_origin() -> Instant {
        static ORIGIN: OnceLock<Instant> = OnceLock::new();
        *ORIGIN.get_or_init(Instant::now)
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
        let elapsed = Self::mono_origin().elapsed();
        u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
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
    fn list_dir(&self, rel_path: &str) -> Result<Vec<String>, OsError>;
    fn exists(&self, rel_path: &str) -> bool;
    fn read_link(&self, rel_path: &str) -> Result<String, OsError>;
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
