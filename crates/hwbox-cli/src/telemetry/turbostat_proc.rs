//! Resident `turbostat --Summary --quiet` subprocess manager.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread::{self, JoinHandle};

use hwbox_decode::turbostat::{TurbostatParser, TurbostatSample};
use hwbox_os::Clock;
use hwbox_proto::ingest::{
    IngestFrameV1, PRESENCE_CORE_MHZ_AVG, PRESENCE_CPU_BUSY, PRESENCE_CPU_TEMP,
    PRESENCE_DRAM_POWER, PRESENCE_IRQ, PRESENCE_PKG_POWER,
};

const INITIAL_BACKOFF_MS: u64 = 2_000;
const MAX_BACKOFF_MS: u64 = 60_000;

/// Apply all present fields from a `TurbostatSample` onto `frame`.
/// Absent (`None`) metrics leave their `presence_mask` bits untouched.
pub fn apply_turbostat_sample_to_frame(
    sample: &TurbostatSample,
    frame: &mut IngestFrameV1,
) -> usize {
    let mut count = 0usize;

    if let Some(mhz) = sample.bzy_mhz {
        frame.set_core_mhz_avg(Some(mhz));
        count += 1;
    }
    if let Some(pct) = sample.busy_pct {
        if pct.is_finite() && pct >= 0.0 {
            let bp = ((pct * 100.0).round() as u64).min(10_000) as u16;
            frame.set_cpu_busy_bp(Some(bp));
            count += 1;
        }
    }
    if let Some(c) = sample.pkg_tmp_c {
        let scaled = (c * 1000.0).round();
        if scaled.is_finite() && scaled >= i32::MIN as f64 && scaled <= i32::MAX as f64 {
            frame.set_cpu_temp_max_mc(Some(scaled as i32));
            count += 1;
        }
    }
    if let Some(w) = sample.pkg_watt {
        let scaled = (w * 1000.0).round();
        if scaled.is_finite() && scaled >= 0.0 && scaled <= u32::MAX as f64 {
            frame.set_pkg_power_mw(Some(scaled as u32));
            count += 1;
        }
    }
    if let Some(w) = sample.ram_watt {
        let scaled = (w * 1000.0).round();
        if scaled.is_finite() && scaled >= 0.0 && scaled <= u32::MAX as f64 {
            frame.set_dram_power_mw(Some(scaled as u32));
            count += 1;
        }
    }
    if let Some(irq) = sample.irq {
        frame.set_irq_per_sec(Some(irq));
        count += 1;
    }

    count
}

/// Non-overwriting variant used when supplementing a partially populated frame.
#[allow(dead_code)]
pub fn supplement_frame_from_turbostat(
    sample: &TurbostatSample,
    frame: &mut IngestFrameV1,
) -> usize {
    let mut count = 0usize;

    if !frame.has_presence(PRESENCE_CORE_MHZ_AVG) {
        if let Some(mhz) = sample.bzy_mhz {
            frame.set_core_mhz_avg(Some(mhz));
            count += 1;
        }
    }
    if !frame.has_presence(PRESENCE_CPU_BUSY) {
        if let Some(pct) = sample.busy_pct {
            if pct.is_finite() && pct >= 0.0 {
                let bp = ((pct * 100.0).round() as u64).min(10_000) as u16;
                frame.set_cpu_busy_bp(Some(bp));
                count += 1;
            }
        }
    }
    if !frame.has_presence(PRESENCE_CPU_TEMP) {
        if let Some(c) = sample.pkg_tmp_c {
            let scaled = (c * 1000.0).round();
            if scaled.is_finite() && scaled >= i32::MIN as f64 && scaled <= i32::MAX as f64 {
                frame.set_cpu_temp_max_mc(Some(scaled as i32));
                count += 1;
            }
        }
    }
    if !frame.has_presence(PRESENCE_PKG_POWER) {
        if let Some(w) = sample.pkg_watt {
            let scaled = (w * 1000.0).round();
            if scaled.is_finite() && scaled >= 0.0 && scaled <= u32::MAX as f64 {
                frame.set_pkg_power_mw(Some(scaled as u32));
                count += 1;
            }
        }
    }
    if !frame.has_presence(PRESENCE_DRAM_POWER) {
        if let Some(w) = sample.ram_watt {
            let scaled = (w * 1000.0).round();
            if scaled.is_finite() && scaled >= 0.0 && scaled <= u32::MAX as f64 {
                frame.set_dram_power_mw(Some(scaled as u32));
                count += 1;
            }
        }
    }
    if !frame.has_presence(PRESENCE_IRQ) {
        if let Some(irq) = sample.irq {
            frame.set_irq_per_sec(Some(irq));
            count += 1;
        }
    }

    count
}

/// Manages a resident `turbostat --Summary --quiet -i <sec>` child process with
/// restart backoff and clean shutdown on `Drop`.
pub struct TurbostatProvider {
    enabled: bool,
    interval_secs: u64,
    binary_path: Option<PathBuf>,
    child: Option<Child>,
    rx: Option<Receiver<TurbostatSample>>,
    reader_thread: Option<JoinHandle<()>>,
    last_sample: Option<TurbostatSample>,
    last_sample_mono_ms: Option<u64>,
    stale_timeout_ms: u64,
    next_restart_mono_ms: u64,
    restart_backoff_ms: u64,
    runtime_failed: bool,
    detail: String,
}

impl std::fmt::Debug for TurbostatProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurbostatProvider")
            .field("enabled", &self.enabled)
            .field("interval_secs", &self.interval_secs)
            .field("binary_path", &self.binary_path)
            .field("running", &self.child.is_some())
            .field("detail", &self.detail)
            .finish()
    }
}

impl TurbostatProvider {
    pub fn new(enabled: bool, watch_interval_ms: u64) -> Self {
        let interval_secs = (watch_interval_ms / 1000).max(1);
        let stale_timeout_ms = (interval_secs.saturating_mul(3000)).max(5000);
        let binary_path = if enabled {
            find_turbostat_binary()
        } else {
            None
        };
        let detail = if !enabled {
            "disabled in config".to_string()
        } else if let Some(ref p) = binary_path {
            format!("available at {}", p.display())
        } else {
            "turbostat binary not found".to_string()
        };

        Self {
            enabled,
            interval_secs,
            binary_path,
            child: None,
            rx: None,
            reader_thread: None,
            last_sample: None,
            last_sample_mono_ms: None,
            stale_timeout_ms,
            next_restart_mono_ms: 0,
            restart_backoff_ms: INITIAL_BACKOFF_MS,
            runtime_failed: false,
            detail,
        }
    }

    pub fn is_available(&self) -> bool {
        self.enabled && self.binary_path.is_some()
    }

    pub fn had_runtime_failure(&self) -> bool {
        self.runtime_failed
    }

    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// Poll for the latest fresh `TurbostatSample`, spawning or restarting the resident
    /// child with exponential backoff when configured and available.
    pub fn poll(&mut self, clock: &dyn Clock) -> Option<TurbostatSample> {
        if !self.enabled {
            return None;
        }
        let binary = self.binary_path.clone()?;
        let now_ms = clock.now_monotonic_ms();

        // Drain any parsed samples from the active reader channel.
        let mut disconnected = false;
        if let Some(rx) = &self.rx {
            loop {
                match rx.try_recv() {
                    Ok(sample) => {
                        self.last_sample = Some(sample);
                        self.last_sample_mono_ms = Some(now_ms);
                        self.restart_backoff_ms = INITIAL_BACKOFF_MS;
                        self.runtime_failed = false;
                        self.detail = format!("streaming from {}", binary.display());
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }

        // Detect child exit and schedule restart backoff cleanly.
        let child_exited = if let Some(child) = &mut self.child {
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.detail = format!("turbostat exited ({status}); backing off");
                    true
                }
                Ok(None) => disconnected,
                Err(e) => {
                    self.detail = format!("turbostat wait error: {e}");
                    true
                }
            }
        } else {
            false
        };

        if child_exited {
            self.stop();
            self.runtime_failed = true;
            self.next_restart_mono_ms = now_ms.saturating_add(self.restart_backoff_ms);
            self.restart_backoff_ms = self
                .restart_backoff_ms
                .saturating_mul(2)
                .min(MAX_BACKOFF_MS);
        }

        // Spawn resident child if not running and backoff elapsed.
        if self.child.is_none() && now_ms >= self.next_restart_mono_ms {
            self.spawn_resident(&binary, now_ms);
        }

        match (&self.last_sample, self.last_sample_mono_ms) {
            (Some(sample), Some(ts_ms))
                if now_ms.saturating_sub(ts_ms) <= self.stale_timeout_ms =>
            {
                Some(sample.clone())
            }
            _ => None,
        }
    }

    fn spawn_resident(&mut self, binary: &Path, now_ms: u64) {
        let mut cmd = Command::new(binary);
        cmd.args([
            "--Summary",
            "--quiet",
            "-i",
            &self.interval_secs.to_string(),
        ])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

        match cmd.spawn() {
            Ok(mut child) => {
                let Some(stdout) = child.stdout.take() else {
                    let _ = child.kill();
                    let _ = child.wait();
                    self.schedule_backoff(now_ms, "turbostat stdout unavailable".to_string());
                    return;
                };
                let (tx, rx) = mpsc::channel();
                let handle = thread::spawn(move || {
                    let mut parser = TurbostatParser::new();
                    let reader = BufReader::new(stdout);
                    for line in reader.lines() {
                        let Ok(text) = line else {
                            break;
                        };
                        if let Some(sample) = parser.feed_line(&text) {
                            if tx.send(sample).is_err() {
                                break;
                            }
                        }
                    }
                });
                self.child = Some(child);
                self.rx = Some(rx);
                self.reader_thread = Some(handle);
                self.detail = format!("started {}", binary.display());
            }
            Err(e) => {
                self.schedule_backoff(now_ms, format!("failed to spawn turbostat: {e}"));
            }
        }
    }

    fn schedule_backoff(&mut self, now_ms: u64, detail: String) {
        self.runtime_failed = true;
        self.detail = detail;
        self.next_restart_mono_ms = now_ms.saturating_add(self.restart_backoff_ms);
        self.restart_backoff_ms = self
            .restart_backoff_ms
            .saturating_mul(2)
            .min(MAX_BACKOFF_MS);
    }

    /// Kill and reap any active child process and join the reader thread.
    pub fn stop(&mut self) {
        self.rx = None;
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for TurbostatProvider {
    fn drop(&mut self) {
        self.stop();
    }
}

fn find_turbostat_binary() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        for candidate in [
            "/usr/sbin/turbostat",
            "/usr/bin/turbostat",
            "/sbin/turbostat",
            "/bin/turbostat",
        ] {
            let p = Path::new(candidate);
            if p.is_file() {
                return Some(p.to_path_buf());
            }
        }
        None
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_turbostat_sample_maps_present_fields_only() {
        let sample = TurbostatSample {
            bzy_mhz: Some(4650),
            busy_pct: Some(88.25),
            pkg_tmp_c: Some(76.5),
            pkg_watt: Some(265.4),
            cor_watt: Some(210.0),
            ram_watt: None,
            irq: Some(42_100),
        };

        let mut frame = IngestFrameV1::new_telemetry(1, "boot-ts", 10, 20);
        let populated = apply_turbostat_sample_to_frame(&sample, &mut frame);
        assert_eq!(populated, 5);
        assert_eq!(frame.core_mhz_avg_opt(), Some(4650));
        assert_eq!(frame.cpu_busy_bp_opt(), Some(8825));
        assert_eq!(frame.cpu_temp_max_mc_opt(), Some(76_500));
        assert_eq!(frame.pkg_power_mw_opt(), Some(265_400));
        assert_eq!(frame.dram_power_mw_opt(), None);
        assert_eq!(frame.irq_per_sec_opt(), Some(42_100));
    }

    #[test]
    fn disabled_turbostat_provider_is_unavailable() {
        let prov = TurbostatProvider::new(false, 1000);
        assert!(!prov.is_available());
    }
}
