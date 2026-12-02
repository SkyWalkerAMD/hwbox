//! Unix datagram `/run/hwbox/ingest.sock` receiver with `stale_timeout_ms` fallback.

use std::path::{Path, PathBuf};

use hwbox_os::Clock;
use hwbox_proto::ingest::{
    IngestFrameV1, PRESENCE_CORE_MHZ_AVG, PRESENCE_CORE_MHZ_MAX, PRESENCE_CPU_BUSY,
    PRESENCE_CPU_TEMP, PRESENCE_DIMM_TEMP, PRESENCE_DRAM_POWER, PRESENCE_EDAC_CE, PRESENCE_EDAC_UE,
    PRESENCE_IRQ, PRESENCE_MEM_MTS, PRESENCE_MEM_USED, PRESENCE_PCIE_AER, PRESENCE_PKG_POWER,
    PRESENCE_PPT_LIMIT, PRESENCE_PSU_INPUT, PRESENCE_THROTTLE, PRESENCE_TJMAX, PRESENCE_UNCORE_MHZ,
    PRESENCE_VCORE, PRESENCE_VRM_TEMP,
};

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
#[cfg(unix)]
use std::os::unix::net::UnixDatagram;

#[cfg(unix)]
const MAX_DRAIN_PER_POLL: usize = 64;

/// Result of polling the Level 1 ingest provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestPollResult {
    /// A valid frame was received within `stale_timeout_ms`.
    Fresh(Box<IngestFrameV1>),
    /// Ingest previously received valid frames, but none arrived within `stale_timeout_ms`.
    Stale,
    /// No frame has ever been received yet.
    Inactive,
}

/// Non-blocking Unix Datagram ingest receiver (`ingest.sock`) with deterministic
/// `Clock`-driven staleness detection and an in-memory test injection hook.
#[derive(Debug)]
pub struct IngestReceiver {
    socket_path: PathBuf,
    #[cfg(unix)]
    socket: Option<UnixDatagram>,
    readonly: bool,
    stale_timeout_ms: u64,
    last_frame: Option<IngestFrameV1>,
    last_rx_mono_ms: Option<u64>,
    received_count: u64,
    invalid_count: u64,
    ever_received: bool,
    bind_detail: String,
}

impl IngestReceiver {
    /// Create a receiver bound to `<run_dir>/ingest.sock` on Unix (best-effort,
    /// degrading cleanly to unbound if `run_dir` is not writable).
    ///
    /// Only `hwbox watch` should call this constructor; read-only callers such as
    /// `hwbox doctor` and `hwbox collect` MUST use [`Self::new_readonly`].
    pub fn new(run_dir: &Path, stale_timeout_ms: u64) -> Self {
        let socket_path = run_dir.join("ingest.sock");

        #[cfg(unix)]
        let (socket, bind_detail) = try_bind_unix_socket(run_dir, &socket_path);

        #[cfg(not(unix))]
        let bind_detail = format!(
            "unix datagram socket unsupported on this OS ({})",
            socket_path.display()
        );

        Self {
            socket_path,
            #[cfg(unix)]
            socket,
            readonly: false,
            stale_timeout_ms,
            last_frame: None,
            last_rx_mono_ms: None,
            received_count: 0,
            invalid_count: 0,
            ever_received: false,
            bind_detail,
        }
    }

    /// Create a non-binding read-only receiver that NEVER creates directories,
    /// NEVER unlinks or binds `<run_dir>/ingest.sock`, and NEVER deletes it on `Drop`.
    /// Used by `hwbox doctor` and `hwbox collect` to inspect status without disrupting
    /// a live `hwbox-watch.service`.
    pub fn new_readonly(run_dir: &Path, stale_timeout_ms: u64) -> Self {
        let socket_path = run_dir.join("ingest.sock");
        let bind_detail = inspect_readonly_socket_detail(&socket_path);

        Self {
            socket_path,
            #[cfg(unix)]
            socket: None,
            readonly: true,
            stale_timeout_ms,
            last_frame: None,
            last_rx_mono_ms: None,
            received_count: 0,
            invalid_count: 0,
            ever_received: false,
            bind_detail,
        }
    }

    /// Create an unbound in-memory receiver (useful for tests that inject frames directly).
    #[allow(dead_code)]
    pub fn new_unbound(stale_timeout_ms: u64) -> Self {
        Self {
            socket_path: PathBuf::from("/run/hwbox/ingest.sock"),
            #[cfg(unix)]
            socket: None,
            readonly: true,
            stale_timeout_ms,
            last_frame: None,
            last_rx_mono_ms: None,
            received_count: 0,
            invalid_count: 0,
            ever_received: false,
            bind_detail: "unbound (in-memory)".to_string(),
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn is_socket_bound(&self) -> bool {
        #[cfg(unix)]
        {
            self.socket.is_some()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    /// Return `true` if this receiver has a bound socket OR (in read-only inspect mode)
    /// an existing Unix socket file is observed at `socket_path`.
    pub fn is_socket_available(&self) -> bool {
        if self.is_socket_bound() {
            return true;
        }
        if self.readonly {
            return inspect_readonly_socket_exists(&self.socket_path);
        }
        false
    }

    pub fn bind_detail(&self) -> String {
        if self.readonly {
            inspect_readonly_socket_detail(&self.socket_path)
        } else {
            self.bind_detail.clone()
        }
    }

    pub fn ever_received(&self) -> bool {
        self.ever_received
    }

    #[allow(dead_code)]
    pub fn stats(&self) -> (u64, u64) {
        (self.received_count, self.invalid_count)
    }

    /// Cross-platform deterministic hook to inject a valid `IngestFrameV1` at a
    /// specific monotonic timestamp (`now_mono_ms`).
    #[allow(dead_code)]
    pub fn inject_frame_for_test(&mut self, frame: IngestFrameV1, now_mono_ms: u64) {
        self.last_frame = Some(frame);
        self.last_rx_mono_ms = Some(now_mono_ms);
        self.received_count = self.received_count.saturating_add(1);
        self.ever_received = true;
    }

    /// Drain pending packets from the non-blocking Unix datagram socket (Unix only).
    pub fn drain_socket(&mut self, clock: &dyn Clock) {
        #[cfg(unix)]
        {
            let Some(sock) = &self.socket else {
                return;
            };
            let mut buf = [0u8; 512];
            for _ in 0..MAX_DRAIN_PER_POLL {
                match sock.recv(&mut buf) {
                    Ok(n) => match IngestFrameV1::decode(&buf[..n]) {
                        Ok(frame) => {
                            self.last_frame = Some(frame);
                            self.last_rx_mono_ms = Some(clock.now_monotonic_ms());
                            self.received_count = self.received_count.saturating_add(1);
                            self.ever_received = true;
                        }
                        Err(_) => {
                            self.invalid_count = self.invalid_count.saturating_add(1);
                        }
                    },
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = clock;
        }
    }

    /// Poll for a fresh ingest frame, checking staleness against `clock.now_monotonic_ms()`.
    pub fn poll(&mut self, clock: &dyn Clock) -> IngestPollResult {
        self.drain_socket(clock);
        match (&self.last_frame, self.last_rx_mono_ms) {
            (Some(frame), Some(rx_ms)) => {
                let age_ms = clock.now_monotonic_ms().saturating_sub(rx_ms);
                if age_ms <= self.stale_timeout_ms {
                    IngestPollResult::Fresh(Box::new(frame.clone()))
                } else {
                    IngestPollResult::Stale
                }
            }
            _ => IngestPollResult::Inactive,
        }
    }

    /// Return true if ingest previously received frames and is currently stale.
    pub fn is_stale(&self, clock: &dyn Clock) -> bool {
        self.last_rx_mono_ms
            .is_some_and(|rx| clock.now_monotonic_ms().saturating_sub(rx) > self.stale_timeout_ms)
    }

    /// Return true if a fresh frame is currently cached.
    pub fn is_fresh(&self, clock: &dyn Clock) -> bool {
        self.last_rx_mono_ms
            .is_some_and(|rx| clock.now_monotonic_ms().saturating_sub(rx) <= self.stale_timeout_ms)
    }
}

#[cfg(unix)]
impl Drop for IngestReceiver {
    fn drop(&mut self) {
        if self.readonly {
            return;
        }
        if self.socket.take().is_some() {
            if let Ok(meta) = fs::symlink_metadata(&self.socket_path) {
                if meta.file_type().is_socket() {
                    let _ = fs::remove_file(&self.socket_path);
                }
            }
        }
    }
}

fn inspect_readonly_socket_exists(socket_path: &Path) -> bool {
    #[cfg(unix)]
    {
        fs::symlink_metadata(socket_path)
            .map(|m| m.file_type().is_socket())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = socket_path;
        false
    }
}

fn inspect_readonly_socket_detail(socket_path: &Path) -> String {
    #[cfg(unix)]
    {
        match fs::symlink_metadata(socket_path) {
            Ok(meta) if meta.file_type().is_socket() => {
                format!(
                    "socket present at {} (read-only inspect)",
                    socket_path.display()
                )
            }
            Ok(_) => {
                format!(
                    "non-socket path at {} (read-only inspect)",
                    socket_path.display()
                )
            }
            Err(_) => {
                format!(
                    "socket not present at {} (read-only inspect)",
                    socket_path.display()
                )
            }
        }
    }
    #[cfg(not(unix))]
    {
        format!(
            "unix datagram socket unsupported on this OS (read-only inspect: {})",
            socket_path.display()
        )
    }
}

#[cfg(unix)]
fn try_bind_unix_socket(run_dir: &Path, socket_path: &Path) -> (Option<UnixDatagram>, String) {
    if let Err(e) = fs::create_dir_all(run_dir) {
        return (None, format!("cannot create {}: {e}", run_dir.display()));
    }

    if let Ok(meta) = fs::symlink_metadata(socket_path) {
        if meta.file_type().is_socket() {
            let _ = fs::remove_file(socket_path);
        } else {
            return (
                None,
                format!(
                    "refusing to replace non-socket path {}",
                    socket_path.display()
                ),
            );
        }
    }

    match UnixDatagram::bind(socket_path) {
        Ok(sock) => {
            if let Err(e) = sock.set_nonblocking(true) {
                let _ = fs::remove_file(socket_path);
                return (
                    None,
                    format!(
                        "failed to set non-blocking on {}: {e}",
                        socket_path.display()
                    ),
                );
            }
            (
                Some(sock),
                format!("listening on {}", socket_path.display()),
            )
        }
        Err(e) => (
            None,
            format!("bind {} unavailable: {e}", socket_path.display()),
        ),
    }
}

/// Copy all present telemetry fields from `src` into `dst`, keeping `dst`'s
/// envelope metadata (`seq`, `boot_id_hash`, `mono_ns`, `wall_ns`, `frame_type`) intact
/// and leaving absent `src` metrics untouched.
pub fn apply_ingest_metrics(src: &IngestFrameV1, dst: &mut IngestFrameV1) {
    if src.has_presence(PRESENCE_PKG_POWER) {
        dst.set_pkg_power_mw(Some(src.pkg_power_mw));
    }
    if src.has_presence(PRESENCE_DRAM_POWER) {
        dst.set_dram_power_mw(Some(src.dram_power_mw));
    }
    if src.has_presence(PRESENCE_PSU_INPUT) {
        dst.set_psu_input_mw(Some(src.psu_input_mw));
    }
    if src.has_presence(PRESENCE_CPU_TEMP) {
        dst.set_cpu_temp_max_mc(Some(src.cpu_temp_max_mc));
    }
    if src.has_presence(PRESENCE_TJMAX) {
        dst.set_tjmax_mc(Some(src.tjmax_mc));
    }
    if src.has_presence(PRESENCE_DIMM_TEMP) {
        dst.set_dimm_temp_max_mc(Some(src.dimm_temp_max_mc));
    }
    if src.has_presence(PRESENCE_VRM_TEMP) {
        dst.set_vrm_temp_max_mc(Some(src.vrm_temp_max_mc));
    }
    if src.has_presence(PRESENCE_CORE_MHZ_AVG) {
        dst.set_core_mhz_avg(Some(src.core_mhz_avg));
    }
    if src.has_presence(PRESENCE_CORE_MHZ_MAX) {
        dst.set_core_mhz_max(Some(src.core_mhz_max));
    }
    if src.has_presence(PRESENCE_VCORE) {
        dst.set_vcore_mv(Some(src.vcore_mv));
    }
    if src.has_presence(PRESENCE_UNCORE_MHZ) {
        dst.set_uncore_mhz(Some(src.uncore_mhz));
    }
    if src.has_presence(PRESENCE_MEM_MTS) {
        dst.set_mem_mts(Some(src.mem_mts));
    }
    if src.has_presence(PRESENCE_CPU_BUSY) {
        dst.set_cpu_busy_bp(Some(src.cpu_busy_bp));
    }
    if src.has_presence(PRESENCE_MEM_USED) {
        dst.set_mem_used_bp(Some(src.mem_used_bp));
    }
    if src.has_presence(PRESENCE_THROTTLE) {
        dst.set_throttle_flags(Some(src.throttle_flags));
    }
    if src.has_presence(PRESENCE_EDAC_CE) {
        dst.set_edac_ce_total(Some(src.edac_ce_total));
    }
    if src.has_presence(PRESENCE_EDAC_UE) {
        dst.set_edac_ue_total(Some(src.edac_ue_total));
    }
    if src.has_presence(PRESENCE_PCIE_AER) {
        dst.set_pcie_aer_total(Some(src.pcie_aer_total));
    }
    if src.has_presence(PRESENCE_IRQ) {
        dst.set_irq_per_sec(Some(src.irq_per_sec));
    }
    if src.has_presence(PRESENCE_PPT_LIMIT) {
        dst.set_ppt_limit_mw(Some(src.ppt_limit_mw));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_os::MockClock;

    #[test]
    fn ingest_stale_timeout_driven_by_mock_clock() {
        let clock = MockClock::from_secs(1_700_000_000, 10);
        let mut rx = IngestReceiver::new_unbound(3000);

        assert_eq!(rx.poll(&clock), IngestPollResult::Inactive);
        assert!(!rx.is_stale(&clock));

        let mut f = IngestFrameV1::new_telemetry(
            1,
            "11111111-2222-3333-4444-555555555555",
            clock.now_monotonic_ns(),
            clock.now_realtime_ns(),
        );
        f.set_pkg_power_mw(Some(320_000));
        f.set_cpu_temp_max_mc(Some(79_500));

        rx.inject_frame_for_test(f.clone(), clock.now_monotonic_ms());
        assert_eq!(
            rx.poll(&clock),
            IngestPollResult::Fresh(Box::new(f.clone()))
        );

        // Advance to exact timeout boundary (3000 ms) -> still fresh
        clock.advance_ms(3000);
        assert_eq!(
            rx.poll(&clock),
            IngestPollResult::Fresh(Box::new(f.clone()))
        );
        assert!(!rx.is_stale(&clock));

        // Advance 1 ms past boundary (3001 ms) -> stale!
        clock.advance_ms(1);
        assert_eq!(rx.poll(&clock), IngestPollResult::Stale);
        assert!(rx.is_stale(&clock));

        // Fresh frame arrives -> recovers cleanly
        let mut f2 = f.clone();
        f2.seq = 2;
        f2.set_pkg_power_mw(Some(330_000));
        rx.inject_frame_for_test(f2.clone(), clock.now_monotonic_ms());
        assert_eq!(rx.poll(&clock), IngestPollResult::Fresh(Box::new(f2)));
        assert!(!rx.is_stale(&clock));
    }

    #[test]
    fn apply_ingest_metrics_preserves_envelope_and_absence() {
        let mut src = IngestFrameV1::new_telemetry(99, "src-boot", 123, 456);
        src.set_pkg_power_mw(Some(280_000));
        src.set_vcore_mv(Some(1_210));

        let mut dst = IngestFrameV1::new_telemetry(7, "dst-boot", 999, 888);
        apply_ingest_metrics(&src, &mut dst);

        assert_eq!(dst.seq, 7);
        assert_eq!(dst.mono_ns, 999);
        assert_eq!(dst.pkg_power_mw_opt(), Some(280_000));
        assert_eq!(dst.vcore_mv_opt(), Some(1_210));
        assert_eq!(dst.dram_power_mw_opt(), None);
        assert_eq!(dst.cpu_temp_max_mc_opt(), None);
    }

    #[test]
    fn readonly_receiver_never_unlinks_or_deletes_existing_socket_path_on_drop() {
        let dir = std::env::temp_dir().join(format!("hwbox-ingest-ro-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let sock_path = dir.join("ingest.sock");
        std::fs::write(&sock_path, b"live-watch-sentinel").expect("write sentinel");

        {
            let rx = IngestReceiver::new_readonly(&dir, 3000);
            assert!(!rx.is_socket_bound());
            assert_eq!(rx.socket_path(), sock_path.as_path());
            let _ = rx.bind_detail();
        }

        assert!(
            sock_path.exists(),
            "readonly Drop must never remove socket path"
        );
        assert_eq!(
            std::fs::read(&sock_path).expect("read sentinel"),
            b"live-watch-sentinel"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unix_datagram_socket_receives_encoded_frame() {
        let clock = MockClock::from_secs(1_700_000_000, 100);
        let dir = std::env::temp_dir().join(format!("hwbox-ingest-unix-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut rx = IngestReceiver::new(&dir, 3000);
        assert!(rx.is_socket_bound());

        // Inspecting via new_readonly while live receiver is bound must NOT disrupt it!
        {
            let ro = IngestReceiver::new_readonly(&dir, 3000);
            assert!(!ro.is_socket_bound());
            assert!(ro.is_socket_available());
        }

        let mut f = IngestFrameV1::new_telemetry(5, "boot-unix", 1000, 2000);
        f.set_cpu_temp_max_mc(Some(71_250));
        let sender = UnixDatagram::unbound().expect("unbound sender");
        sender
            .send_to(&f.encode(), rx.socket_path())
            .expect("send frame");

        match rx.poll(&clock) {
            IngestPollResult::Fresh(got) => {
                assert_eq!(got.seq, 5);
                assert_eq!(got.cpu_temp_max_mc_opt(), Some(71_250));
            }
            other => panic!("expected Fresh frame, got {other:?}"),
        }

        drop(rx);
        let _ = fs::remove_dir_all(&dir);
    }
}
