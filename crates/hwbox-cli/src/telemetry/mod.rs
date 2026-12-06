//! 5-level telemetry auto-discovery and graceful fallback state machine.

pub mod dropin_exec;
pub mod ingest;
pub mod native_linux;
pub mod sensors_proc;
pub mod turbostat_proc;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use hwbox_os::fs_atomic::verify_trusted_executable;
use hwbox_os::{Clock, SysfsAccess};
use hwbox_proto::ingest::{
    IngestFrameV1, PRESENCE_CORE_MHZ_AVG, PRESENCE_CORE_MHZ_MAX, PRESENCE_CPU_BUSY,
    PRESENCE_CPU_TEMP, PRESENCE_DIMM_TEMP, PRESENCE_DRAM_POWER, PRESENCE_MEM_USED,
    PRESENCE_PKG_POWER, PRESENCE_PPT_LIMIT, PRESENCE_TJMAX, PRESENCE_VRM_TEMP, PROVIDER_EXEC_JSON,
    PROVIDER_INGEST, PROVIDER_NATIVE, PROVIDER_SENSORS, PROVIDER_STATE_FALLBACK, PROVIDER_STATE_OK,
    PROVIDER_TURBOSTAT, PROVIDER_UNKNOWN,
};
use hwbox_proto::report::ProviderOcMetadata;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{load_dropin_providers, DropinProviderConfig, HwboxConfig};
use crate::telemetry::dropin_exec::{
    apply_json_map_to_frame, execute_dropin_interruptible, extract_provider_oc_metadata,
    run_baseline_command_checked, DropinExecError,
};
use crate::telemetry::ingest::{apply_ingest_metrics, IngestPollResult, IngestReceiver};
use crate::telemetry::native_linux::{probe_sysfs_sensor_summary, NativeLinuxProvider};
use crate::telemetry::sensors_proc::{apply_sensors_overlay_to_frame, SensorsProvider};
use crate::telemetry::turbostat_proc::{apply_turbostat_sample_to_frame, TurbostatProvider};

const NATIVE_BACKFILL_REQUIRED_MASK: u64 = PRESENCE_CPU_TEMP
    | PRESENCE_TJMAX
    | PRESENCE_DIMM_TEMP
    | PRESENCE_VRM_TEMP
    | PRESENCE_PKG_POWER
    | PRESENCE_DRAM_POWER
    | PRESENCE_PPT_LIMIT
    | PRESENCE_CPU_BUSY
    | PRESENCE_MEM_USED;

const NATIVE_BACKFILL_FREQ_MASK: u64 = PRESENCE_CORE_MHZ_AVG | PRESENCE_CORE_MHZ_MAX;

/// Return `true` when `frame` is missing at least one metric that `NativeLinuxProvider`
/// can backfill without overwriting primary provider data.
pub(crate) fn needs_native_backfill(frame: &IngestFrameV1) -> bool {
    (frame.presence_mask & NATIVE_BACKFILL_REQUIRED_MASK) != NATIVE_BACKFILL_REQUIRED_MASK
        || (frame.presence_mask & NATIVE_BACKFILL_FREQ_MASK) == 0
}

/// Human- and machine-readable provider discovery status for `hwbox doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderStatusInfo {
    pub name: String,
    pub kind: u8,
    pub available: bool,
    pub active: bool,
    pub detail: String,
}

/// 5-level priority cascade telemetry orchestrator:
/// 1. `PROVIDER_INGEST` (`ingest.sock` Unix Datagram with `stale_timeout_ms`)
/// 2. `PROVIDER_EXEC_JSON` (trusted `providers.d/*.toml` drop-ins)
/// 3. `PROVIDER_TURBOSTAT` (resident `turbostat --Summary --quiet`)
/// 4. `PROVIDER_SENSORS` (`sensors -j` non-overwriting supplement)
/// 5. `PROVIDER_NATIVE` (pure-Rust sysfs hwmon/powercap/cpufreq/procfs)
pub struct TelemetryManager {
    clock: Arc<dyn Clock>,
    ingest: IngestReceiver,
    dropins: Vec<DropinProviderConfig>,
    dropin_last_detail: BTreeMap<String, String>,
    turbostat: TurbostatProvider,
    sensors: SensorsProvider,
    native: NativeLinuxProvider,
    backfill_from_native_linux: bool,
    last_active_kind: u8,
    last_active_dropin: Option<String>,
    sensors_supplemented_last: bool,
    last_oc_metadata: Option<ProviderOcMetadata>,
}

impl TelemetryManager {
    /// Construct a `TelemetryManager` that binds `<run_dir>/ingest.sock` (for `hwbox watch`),
    /// discovering enabled drop-ins from `cfg.providers_dirs`.
    pub fn new(cfg: &HwboxConfig, clock: Arc<dyn Clock>) -> Self {
        let dropins = load_dropin_providers(&cfg.providers_dirs);
        Self::with_dropins(cfg, dropins, clock)
    }

    /// Construct a non-binding read-only `TelemetryManager` (for `hwbox doctor` and
    /// `hwbox collect`) that NEVER unlinks, binds, or deletes `<run_dir>/ingest.sock`.
    #[allow(dead_code)]
    pub fn new_readonly(cfg: &HwboxConfig, clock: Arc<dyn Clock>) -> Self {
        let dropins = load_dropin_providers(&cfg.providers_dirs);
        Self::with_dropins_readonly(cfg, dropins, clock)
    }

    /// Construct a non-binding read-only `TelemetryManager` respecting `sysfs.is_custom_root()`:
    /// under a custom sysfs/fixture root, skips probing real host `/usr/bin/turbostat` and
    /// `/usr/bin/sensors` binaries for strict hermetic isolation.
    pub fn new_readonly_for_sysfs(
        cfg: &HwboxConfig,
        sysfs: &dyn SysfsAccess,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let dropins = load_dropin_providers(&cfg.providers_dirs);
        Self::build_inner(
            cfg,
            dropins,
            clock,
            IngestReceiver::new_readonly(&cfg.run_dir, cfg.ingest_stale_timeout_ms),
            !sysfs.is_custom_root(),
        )
    }

    /// Construct a `TelemetryManager` with an explicit list of drop-in provider configs
    /// (binding `<run_dir>/ingest.sock` on Unix).
    pub fn with_dropins(
        cfg: &HwboxConfig,
        dropins: Vec<DropinProviderConfig>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::build(
            cfg,
            dropins,
            clock,
            IngestReceiver::new(&cfg.run_dir, cfg.ingest_stale_timeout_ms),
        )
    }

    /// Construct a non-binding read-only `TelemetryManager` with an explicit list of
    /// drop-in provider configs.
    #[allow(dead_code)]
    pub fn with_dropins_readonly(
        cfg: &HwboxConfig,
        dropins: Vec<DropinProviderConfig>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::build(
            cfg,
            dropins,
            clock,
            IngestReceiver::new_readonly(&cfg.run_dir, cfg.ingest_stale_timeout_ms),
        )
    }

    fn build(
        cfg: &HwboxConfig,
        dropins: Vec<DropinProviderConfig>,
        clock: Arc<dyn Clock>,
        ingest: IngestReceiver,
    ) -> Self {
        Self::build_inner(cfg, dropins, clock, ingest, true)
    }

    fn build_inner(
        cfg: &HwboxConfig,
        dropins: Vec<DropinProviderConfig>,
        clock: Arc<dyn Clock>,
        ingest: IngestReceiver,
        allow_host_bin_probe: bool,
    ) -> Self {
        let mut enabled_dropins: Vec<DropinProviderConfig> =
            dropins.into_iter().filter(|d| d.enabled).collect();
        enabled_dropins.sort_by_key(|d| d.priority);

        Self {
            clock,
            ingest,
            dropins: enabled_dropins,
            dropin_last_detail: BTreeMap::new(),
            turbostat: TurbostatProvider::new(
                cfg.enable_turbostat && allow_host_bin_probe,
                cfg.watch_interval_ms,
            ),
            sensors: SensorsProvider::new(cfg.enable_sensors && allow_host_bin_probe),
            native: NativeLinuxProvider::new(),
            backfill_from_native_linux: cfg.telemetry.backfill_from_native_linux,
            last_active_kind: PROVIDER_UNKNOWN,
            last_active_dropin: None,
            sensors_supplemented_last: false,
            last_oc_metadata: None,
        }
    }

    /// Return the most recent validated OC metadata observed from an `exec-json` provider.
    pub fn last_provider_oc_metadata(&self) -> Option<&ProviderOcMetadata> {
        self.last_oc_metadata.as_ref()
    }

    /// Execute enabled drop-in providers' optional `baseline_command` and return the first
    /// validated `ProviderOcMetadata` extracted using each provider's `[map]`.
    #[allow(dead_code)]
    pub fn collect_baseline_oc_metadata(&self) -> Option<ProviderOcMetadata> {
        self.collect_baseline_snapshot_and_oc_meta_with_status().1
    }

    /// Deterministically inject a Level 1 ingest frame stamped with `clock.now_monotonic_ms()`.
    #[allow(dead_code)]
    pub fn inject_ingest_frame(&mut self, frame: IngestFrameV1) {
        let now_ms = self.clock.now_monotonic_ms();
        self.ingest.inject_frame_for_test(frame, now_ms);
    }

    /// Report availability, active state, and diagnostic detail for all 5 provider levels,
    /// using `sysfs` to include a pure-Rust zero-subprocess native sensor inventory.
    pub fn discover_status_with_sysfs(&self, sysfs: &dyn SysfsAccess) -> Vec<ProviderStatusInfo> {
        let sensor_summary = probe_sysfs_sensor_summary(sysfs);
        let backfill_state = if self.backfill_from_native_linux {
            "enabled"
        } else {
            "disabled"
        };
        let native_detail = format!(
            "pure-rust sysfs ({sensor_summary}; backfill_from_native_linux={backfill_state})"
        );
        self.discover_status_inner(native_detail, sysfs.is_custom_root())
    }

    /// Report availability, active state, and diagnostic detail for all 5 provider levels.
    #[allow(dead_code)]
    pub fn discover_status(&self) -> Vec<ProviderStatusInfo> {
        let backfill_state = if self.backfill_from_native_linux {
            "enabled"
        } else {
            "disabled"
        };
        let native_detail = format!(
            "pure-rust sysfs hwmon/powercap/cpufreq/procfs (backfill_from_native_linux={backfill_state})"
        );
        self.discover_status_inner(native_detail, false)
    }

    fn discover_status_inner(
        &self,
        native_detail: String,
        custom_root: bool,
    ) -> Vec<ProviderStatusInfo> {
        let mut out = Vec::new();

        // Level 1: Ingest
        let ingest_detail = if self.ingest.is_fresh(self.clock.as_ref()) {
            format!(
                "fresh frame cached ({})",
                self.ingest.socket_path().display()
            )
        } else if self.ingest.is_stale(self.clock.as_ref()) {
            format!(
                "stale (no frame within timeout; {})",
                self.ingest.socket_path().display()
            )
        } else {
            self.ingest.bind_detail()
        };
        out.push(ProviderStatusInfo {
            name: "ingest".to_string(),
            kind: PROVIDER_INGEST,
            available: self.ingest.is_socket_available() || self.ingest.ever_received(),
            active: self.last_active_kind == PROVIDER_INGEST,
            detail: ingest_detail,
        });

        // Level 2: Exec-JSON drop-ins
        if self.dropins.is_empty() {
            out.push(ProviderStatusInfo {
                name: "exec-json".to_string(),
                kind: PROVIDER_EXEC_JSON,
                available: false,
                active: false,
                detail: "no enabled drop-in providers configured".to_string(),
            });
        } else {
            for cfg in &self.dropins {
                let (trusted, trust_detail) = if cfg.command.is_empty() {
                    (false, "empty command".to_string())
                } else {
                    match verify_trusted_executable(
                        Path::new(&cfg.command[0]),
                        cfg.require_root_owned,
                    ) {
                        Ok(()) => (true, format!("trusted executable {}", cfg.command[0])),
                        Err(e) => (false, format!("security check failed: {e}")),
                    }
                };
                let detail = self
                    .dropin_last_detail
                    .get(&cfg.name)
                    .cloned()
                    .unwrap_or(trust_detail);
                out.push(ProviderStatusInfo {
                    name: format!("exec-json:{}", cfg.name),
                    kind: PROVIDER_EXEC_JSON,
                    available: trusted,
                    active: self.last_active_kind == PROVIDER_EXEC_JSON
                        && self.last_active_dropin.as_deref() == Some(cfg.name.as_str()),
                    detail,
                });
            }
        }

        // Level 3: Turbostat
        let (turbostat_avail, turbostat_active, turbostat_detail) = if custom_root {
            (
                false,
                false,
                "unavailable under custom sysfs_root".to_string(),
            )
        } else {
            (
                self.turbostat.is_available(),
                self.last_active_kind == PROVIDER_TURBOSTAT,
                self.turbostat.detail().to_string(),
            )
        };
        out.push(ProviderStatusInfo {
            name: "turbostat".to_string(),
            kind: PROVIDER_TURBOSTAT,
            available: turbostat_avail,
            active: turbostat_active,
            detail: turbostat_detail,
        });

        // Level 4: Sensors supplement
        let (sensors_avail, sensors_active, sensors_detail) = if custom_root {
            (
                false,
                false,
                "unavailable under custom sysfs_root".to_string(),
            )
        } else {
            (
                self.sensors.is_available(),
                self.last_active_kind == PROVIDER_SENSORS || self.sensors_supplemented_last,
                self.sensors.detail().to_string(),
            )
        };
        out.push(ProviderStatusInfo {
            name: "sensors".to_string(),
            kind: PROVIDER_SENSORS,
            available: sensors_avail,
            active: sensors_active,
            detail: sensors_detail,
        });

        // Level 5: Native Linux sysfs
        out.push(ProviderStatusInfo {
            name: "native-linux".to_string(),
            kind: PROVIDER_NATIVE,
            available: true,
            active: self.last_active_kind == PROVIDER_NATIVE,
            detail: native_detail,
        });

        out
    }

    /// Execute the 5-level priority cascade to populate `frame`, setting `provider_kind`
    /// and `provider_state` accurately (marking `PROVIDER_STATE_FALLBACK` whenever any
    /// higher-priority active/configured provider failed, degraded, or went stale).
    /// Returns the winning `provider_kind`.
    #[allow(dead_code)]
    pub fn sample_into_frame(&mut self, frame: &mut IngestFrameV1, sysfs: &dyn SysfsAccess) -> u8 {
        self.sample_into_frame_interruptible(frame, sysfs, None)
            .unwrap_or(PROVIDER_NATIVE)
    }

    /// Interruptible 5-level priority cascade that immediately returns `None` if `stop_flag`
    /// or a process shutdown signal triggers before/during/after any provider probe, preventing
    /// spurious fallback pollution during clean `SIGTERM` shutdown.
    pub fn sample_into_frame_interruptible(
        &mut self,
        frame: &mut IngestFrameV1,
        sysfs: &dyn SysfsAccess,
        stop_flag: Option<&AtomicBool>,
    ) -> Option<u8> {
        let is_stop = |flag: Option<&AtomicBool>| {
            flag.is_some_and(|f| f.load(Ordering::Acquire)) || hwbox_os::is_shutdown_signaled()
        };

        if is_stop(stop_flag) {
            return None;
        }

        self.sensors_supplemented_last = false;
        let mut higher_failed_or_stale = false;

        // Level 1: Unix Datagram Ingest
        match self.ingest.poll(self.clock.as_ref()) {
            IngestPollResult::Fresh(src) => {
                if is_stop(stop_flag) {
                    return None;
                }
                apply_ingest_metrics(&src, frame);
                if self.backfill_from_native_linux && needs_native_backfill(frame) {
                    if is_stop(stop_flag) {
                        return None;
                    }
                    let _ = self
                        .native
                        .backfill_missing_fields(frame, sysfs, self.clock.as_ref());
                }
                if is_stop(stop_flag) {
                    return None;
                }
                frame.provider_kind = PROVIDER_INGEST;
                frame.provider_state = PROVIDER_STATE_OK;
                self.last_active_kind = PROVIDER_INGEST;
                self.last_active_dropin = None;
                return Some(PROVIDER_INGEST);
            }
            IngestPollResult::Stale => {
                higher_failed_or_stale = true;
            }
            IngestPollResult::Inactive => {}
        }

        // Level 2: Drop-in `exec-json` providers in priority order
        for idx in 0..self.dropins.len() {
            if is_stop(stop_flag) {
                return None;
            }
            let cfg = self.dropins[idx].clone();
            match execute_dropin_interruptible(&cfg, self.clock.as_ref(), stop_flag) {
                Ok(val) => {
                    if let Some(meta) = extract_provider_oc_metadata(
                        &val,
                        &cfg.map,
                        &cfg.name,
                        self.clock.now_realtime_s(),
                    ) {
                        self.last_oc_metadata = Some(meta);
                    }
                    let populated = apply_json_map_to_frame(&val, &cfg.map, frame);
                    if populated > 0 {
                        if is_stop(stop_flag) {
                            return None;
                        }
                        self.dropin_last_detail
                            .insert(cfg.name.clone(), format!("ok ({populated} fields)"));

                        // Supplement missing thermal fields via sensors if available & needed,
                        // and missing sysfs metrics via pure-Rust native reader (never overwriting).
                        let missing_thermal = !frame.has_presence(PRESENCE_VRM_TEMP)
                            || !frame.has_presence(PRESENCE_DIMM_TEMP)
                            || !frame.has_presence(PRESENCE_CPU_TEMP);
                        if missing_thermal && self.sensors.is_available() {
                            if is_stop(stop_flag) {
                                return None;
                            }
                            if let Some(overlay) = self
                                .sensors
                                .sample_interruptible(self.clock.as_ref(), stop_flag)
                            {
                                if is_stop(stop_flag) {
                                    return None;
                                }
                                if apply_sensors_overlay_to_frame(&overlay, frame) > 0 {
                                    self.sensors_supplemented_last = true;
                                }
                            }
                            if is_stop(stop_flag) {
                                return None;
                            }
                        }
                        if self.backfill_from_native_linux && needs_native_backfill(frame) {
                            if is_stop(stop_flag) {
                                return None;
                            }
                            let _ = self.native.backfill_missing_fields(
                                frame,
                                sysfs,
                                self.clock.as_ref(),
                            );
                        }
                        if is_stop(stop_flag) {
                            return None;
                        }

                        frame.provider_kind = PROVIDER_EXEC_JSON;
                        frame.provider_state = if higher_failed_or_stale {
                            PROVIDER_STATE_FALLBACK
                        } else {
                            PROVIDER_STATE_OK
                        };
                        self.last_active_kind = PROVIDER_EXEC_JSON;
                        self.last_active_dropin = Some(cfg.name);
                        return Some(PROVIDER_EXEC_JSON);
                    } else {
                        if is_stop(stop_flag) {
                            return None;
                        }
                        self.dropin_last_detail.insert(
                            cfg.name,
                            "degraded: JSON payload populated 0 mapped fields".to_string(),
                        );
                        higher_failed_or_stale = true;
                    }
                }
                Err(DropinExecError::Interrupted) => {
                    return None;
                }
                Err(err) => {
                    if is_stop(stop_flag) {
                        return None;
                    }
                    self.dropin_last_detail
                        .insert(cfg.name, format!("degraded: {err}"));
                    higher_failed_or_stale = true;
                }
            }
        }

        if is_stop(stop_flag) {
            return None;
        }

        // Level 3: Resident `turbostat` subprocess
        if let Some(sample) = self.turbostat.poll(self.clock.as_ref()) {
            if is_stop(stop_flag) {
                return None;
            }
            let populated = apply_turbostat_sample_to_frame(&sample, frame);
            if populated > 0 {
                if self.sensors.is_available() {
                    if is_stop(stop_flag) {
                        return None;
                    }
                    if let Some(overlay) = self
                        .sensors
                        .sample_interruptible(self.clock.as_ref(), stop_flag)
                    {
                        if is_stop(stop_flag) {
                            return None;
                        }
                        if apply_sensors_overlay_to_frame(&overlay, frame) > 0 {
                            self.sensors_supplemented_last = true;
                        }
                    }
                    if is_stop(stop_flag) {
                        return None;
                    }
                }
                if self.backfill_from_native_linux && needs_native_backfill(frame) {
                    if is_stop(stop_flag) {
                        return None;
                    }
                    let _ = self
                        .native
                        .backfill_missing_fields(frame, sysfs, self.clock.as_ref());
                }
                if is_stop(stop_flag) {
                    return None;
                }

                frame.provider_kind = PROVIDER_TURBOSTAT;
                frame.provider_state = if higher_failed_or_stale {
                    PROVIDER_STATE_FALLBACK
                } else {
                    PROVIDER_STATE_OK
                };
                self.last_active_kind = PROVIDER_TURBOSTAT;
                self.last_active_dropin = None;
                return Some(PROVIDER_TURBOSTAT);
            }
        } else if self.turbostat.had_runtime_failure() {
            if is_stop(stop_flag) {
                return None;
            }
            higher_failed_or_stale = true;
        }

        if is_stop(stop_flag) {
            return None;
        }

        // Level 4 (Sensors supplement) + Level 5 (Native Linux sysfs)
        let sensors_count = if self.sensors.is_available() {
            if let Some(overlay) = self
                .sensors
                .sample_interruptible(self.clock.as_ref(), stop_flag)
            {
                if is_stop(stop_flag) {
                    return None;
                }
                let n = apply_sensors_overlay_to_frame(&overlay, frame);
                if n > 0 {
                    self.sensors_supplemented_last = true;
                }
                n
            } else {
                0
            }
        } else {
            0
        };

        if is_stop(stop_flag) {
            return None;
        }

        let native_count = self
            .native
            .sample_into_frame(frame, sysfs, self.clock.as_ref());

        if is_stop(stop_flag) {
            return None;
        }

        let winner = if native_count == 0 && sensors_count > 0 {
            PROVIDER_SENSORS
        } else {
            PROVIDER_NATIVE
        };

        frame.provider_kind = winner;
        frame.provider_state = if higher_failed_or_stale {
            PROVIDER_STATE_FALLBACK
        } else {
            PROVIDER_STATE_OK
        };
        self.last_active_kind = winner;
        self.last_active_dropin = None;
        Some(winner)
    }

    /// Run the first enabled drop-in provider's `baseline_command` (if configured and trusted)
    /// once, returning `(baseline_snapshot, optional_provider_oc_metadata, degraded_details)` so
    /// callers never invoke `baseline_command` twice on the same `collect` run.
    pub fn collect_baseline_snapshot_and_oc_meta_with_status(
        &self,
    ) -> (Option<Value>, Option<ProviderOcMetadata>, Vec<String>) {
        let mut errors = Vec::new();
        for cfg in &self.dropins {
            if cfg.baseline_command.is_some() {
                match run_baseline_command_checked(cfg, self.clock.as_ref()) {
                    Ok(Some(val)) => {
                        let oc_meta = extract_provider_oc_metadata(
                            &val,
                            &cfg.map,
                            &cfg.name,
                            self.clock.now_realtime_s(),
                        );
                        return (Some(val), oc_meta, errors);
                    }
                    Ok(None) => {}
                    Err(e) => errors.push(format!("{}: {e}", cfg.name)),
                }
            }
        }
        (None, None, errors)
    }

    /// Run the first enabled drop-in provider's `baseline_command` (if configured and trusted),
    /// returning `(baseline_snapshot, optional_degraded_details)` so callers such as `collect`
    /// can record degraded reasons (e.g. `ok_pointer == false` or security rejection) in
    /// `collectors_status`.
    #[allow(dead_code)]
    pub fn collect_baseline_snapshot_with_status(&self) -> (Option<Value>, Vec<String>) {
        let (val, _oc_meta, errors) = self.collect_baseline_snapshot_and_oc_meta_with_status();
        (val, errors)
    }

    /// Run the first enabled drop-in provider's `baseline_command` (if configured and trusted).
    #[allow(dead_code)]
    pub fn collect_baseline_snapshot(&self) -> Option<Value> {
        self.collect_baseline_snapshot_with_status().0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DropinFieldMap;
    use hwbox_os::{MockClock, OsError};
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    #[derive(Default)]
    struct TestSysfs {
        files: BTreeMap<String, String>,
    }

    impl TestSysfs {
        fn set(&mut self, path: &str, content: impl Into<String>) {
            self.files
                .insert(path.trim_start_matches('/').to_string(), content.into());
        }
    }

    impl SysfsAccess for TestSysfs {
        fn read_to_string(&self, rel_path: &str) -> Result<String, OsError> {
            let key = rel_path.trim_start_matches('/');
            self.files
                .get(key)
                .cloned()
                .ok_or_else(|| OsError::NotFound(key.to_string()))
        }

        fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, OsError> {
            self.read_to_string(rel_path).map(|s| s.into_bytes())
        }

        fn list_dir(&self, rel_path: &str) -> Result<Vec<String>, OsError> {
            let prefix = rel_path.trim_matches('/');
            let prefix_slash = if prefix.is_empty() {
                String::new()
            } else {
                format!("{prefix}/")
            };
            let mut entries = BTreeSet::new();
            for k in self.files.keys() {
                if let Some(rest) = k.strip_prefix(&prefix_slash) {
                    if let Some((first, _)) = rest.split_once('/') {
                        entries.insert(first.to_string());
                    } else if !rest.is_empty() {
                        entries.insert(rest.to_string());
                    }
                }
            }
            if entries.is_empty() {
                Err(OsError::NotFound(prefix.to_string()))
            } else {
                Ok(entries.into_iter().collect())
            }
        }

        fn exists(&self, rel_path: &str) -> bool {
            let key = rel_path.trim_start_matches('/');
            self.files.contains_key(key)
                || self.files.keys().any(|k| k.starts_with(&format!("{key}/")))
        }

        fn read_link(&self, rel_path: &str) -> Result<String, OsError> {
            Err(OsError::NotFound(rel_path.to_string()))
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-tm-test-{}-{}-{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn print_file_cmd(file: &Path) -> Vec<String> {
        #[cfg(windows)]
        {
            let sys_root =
                std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            let cmd = PathBuf::from(sys_root).join("System32").join("cmd.exe");
            vec![
                cmd.to_string_lossy().into_owned(),
                "/C".to_string(),
                "type".to_string(),
                file.to_string_lossy().into_owned(),
            ]
        }
        #[cfg(not(windows))]
        {
            let cat = fs::canonicalize("/bin/cat")
                .or_else(|_| fs::canonicalize("/usr/bin/cat"))
                .expect("locate cat");
            vec![
                cat.to_string_lossy().into_owned(),
                file.to_string_lossy().into_owned(),
            ]
        }
    }

    fn test_cfg(run_dir: PathBuf) -> HwboxConfig {
        HwboxConfig {
            run_dir,
            enable_turbostat: false,
            enable_sensors: false,
            ingest_stale_timeout_ms: 3000,
            ..Default::default()
        }
    }

    #[test]
    fn ingest_stale_timeout_triggers_fallback_to_native_linux() {
        let dir = temp_dir("ingest-fallback");
        let clock = Arc::new(MockClock::from_secs(1_700_000_000, 10));
        let cfg = test_cfg(dir.join("run"));
        let mut tm = TelemetryManager::with_dropins(&cfg, Vec::new(), clock.clone());

        let mut sysfs = TestSysfs::default();
        sysfs.set("sys/class/hwmon/hwmon0/name", "coretemp\n");
        sysfs.set("sys/class/hwmon/hwmon0/temp1_input", "72000\n");
        sysfs.set(
            "proc/meminfo",
            "MemTotal: 100000 kB\nMemAvailable: 50000 kB\n",
        );

        // Inject fresh ingest frame
        let mut injected = IngestFrameV1::new_telemetry(1, "boot-1", 10, 20);
        injected.set_pkg_power_mw(Some(310_000));
        injected.set_cpu_temp_max_mc(Some(88_000));
        tm.inject_ingest_frame(injected);

        let mut f1 = IngestFrameV1::new_telemetry(1, "boot-1", clock.now_monotonic_ns(), 0);
        let kind1 = tm.sample_into_frame(&mut f1, &sysfs);
        assert_eq!(kind1, PROVIDER_INGEST);
        assert_eq!(f1.provider_kind, PROVIDER_INGEST);
        assert_eq!(f1.provider_state, PROVIDER_STATE_OK);
        assert_eq!(f1.pkg_power_mw_opt(), Some(310_000));
        assert_eq!(f1.cpu_temp_max_mc_opt(), Some(88_000));

        // Advance past stale_timeout_ms (3000ms) -> cascades to NativeLinux with FALLBACK state!
        clock.advance_ms(3001);
        let mut f2 = IngestFrameV1::new_telemetry(2, "boot-1", clock.now_monotonic_ns(), 0);
        let kind2 = tm.sample_into_frame(&mut f2, &sysfs);
        assert_eq!(kind2, PROVIDER_NATIVE);
        assert_eq!(f2.provider_kind, PROVIDER_NATIVE);
        assert_eq!(f2.provider_state, PROVIDER_STATE_FALLBACK);
        assert_eq!(f2.cpu_temp_max_mc_opt(), Some(72_000));
        assert_eq!(f2.mem_used_bp_opt(), Some(5000));
        assert_eq!(f2.pkg_power_mw_opt(), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exec_json_security_reject_not_ok_partial_and_baseline_chain() {
        let dir = temp_dir("exec-chain");
        let clock = Arc::new(MockClock::from_secs(1_700_000_000, 50));
        let cfg = test_cfg(dir.join("run"));

        let not_ok_file = dir.join("not_ok.json");
        fs::write(&not_ok_file, r#"{"ok":false,"pkg_w":999.0}"#).unwrap();

        let partial_file = dir.join("partial.json");
        fs::write(
            &partial_file,
            r#"{"ok":true,"pkg_w":275.5,"cpu_c":81.0,"dram_w":null}"#,
        )
        .unwrap();

        let baseline_file = dir.join("baseline.json");
        fs::write(
            &baseline_file,
            r#"{"bios_profile":"high-perf","node":"node-sim-01"}"#,
        )
        .unwrap();

        // Priority 10: security-rejected relative path
        let p_sec = DropinProviderConfig {
            name: "bad-rel".into(),
            priority: 10,
            enabled: true,
            command: vec!["relative/probe".into()],
            require_root_owned: false,
            ..Default::default()
        };
        // Priority 20: ok_pointer == false (degraded)
        let p_not_ok = DropinProviderConfig {
            name: "degraded-probe".into(),
            priority: 20,
            enabled: true,
            command: print_file_cmd(&not_ok_file),
            require_root_owned: false,
            ok_pointer: Some("/ok".into()),
            map: DropinFieldMap {
                pkg_power_w: Some("/pkg_w".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        // Priority 30: valid partial JSON + baseline command
        let p_partial = DropinProviderConfig {
            name: "good-partial".into(),
            priority: 30,
            enabled: true,
            command: print_file_cmd(&partial_file),
            baseline_command: Some(print_file_cmd(&baseline_file)),
            require_root_owned: false,
            ok_pointer: Some("/ok".into()),
            map: DropinFieldMap {
                pkg_power_w: Some("/pkg_w".into()),
                cpu_temp_max_c: Some("/cpu_c".into()),
                dram_power_w: Some("/dram_w".into()),
                ..Default::default()
            },
            ..Default::default()
        };

        let mut tm = TelemetryManager::with_dropins(
            &cfg,
            vec![p_partial.clone(), p_sec, p_not_ok],
            clock.clone(),
        );

        let mut sysfs = TestSysfs::default();
        sysfs.set(
            "proc/meminfo",
            "MemTotal: 100000 kB\nMemAvailable: 60000 kB\n",
        );

        let mut frame = IngestFrameV1::new_telemetry(1, "boot-exec", clock.now_monotonic_ns(), 0);
        let kind = tm.sample_into_frame(&mut frame, &sysfs);
        assert_eq!(kind, PROVIDER_EXEC_JSON);
        // Earlier drop-ins failed -> PROVIDER_STATE_FALLBACK!
        assert_eq!(frame.provider_state, PROVIDER_STATE_FALLBACK);
        assert_eq!(frame.pkg_power_mw_opt(), Some(275_500));
        assert_eq!(frame.cpu_temp_max_mc_opt(), Some(81_000));
        assert_eq!(frame.dram_power_mw_opt(), None); // null stays absent!
        assert_eq!(frame.mem_used_bp_opt(), Some(4000)); // supplemented from sysfs

        // Baseline snapshot comes from trusted drop-in
        let baseline = tm.collect_baseline_snapshot().expect("baseline snapshot");
        assert_eq!(baseline["node"], "node-sim-01");

        // Status discovery lists all providers cleanly
        let statuses = tm.discover_status();
        assert!(statuses.iter().any(|s| s.name == "ingest"));
        assert!(statuses
            .iter()
            .any(|s| s.name == "exec-json:good-partial" && s.active && s.available));
        assert!(statuses
            .iter()
            .any(|s| s.name == "exec-json:bad-rel" && !s.available));
        assert!(statuses.iter().any(|s| s.name == "native-linux"));

        // When ONLY the valid drop-in is configured, state is PROVIDER_STATE_OK (no fallback)
        let mut tm_ok = TelemetryManager::with_dropins(&cfg, vec![p_partial], clock.clone());
        let mut frame_ok = IngestFrameV1::new_telemetry(2, "boot-ok", clock.now_monotonic_ns(), 0);
        let kind_ok = tm_ok.sample_into_frame(&mut frame_ok, &TestSysfs::default());
        assert_eq!(kind_ok, PROVIDER_EXEC_JSON);
        assert_eq!(frame_ok.provider_state, PROVIDER_STATE_OK);
        assert_eq!(frame_ok.dram_power_mw_opt(), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exec_json_all_null_falls_back_to_native() {
        let dir = temp_dir("exec-all-null");
        let clock = Arc::new(MockClock::from_secs(1_700_000_000, 10));
        let cfg = test_cfg(dir.join("run"));

        let null_file = dir.join("null.json");
        fs::write(&null_file, r#"{"ok":true,"pkg_w":null,"cpu_c":null}"#).unwrap();

        let p_null = DropinProviderConfig {
            name: "all-null".into(),
            priority: 10,
            enabled: true,
            command: print_file_cmd(&null_file),
            require_root_owned: false,
            ok_pointer: Some("/ok".into()),
            map: DropinFieldMap {
                pkg_power_w: Some("/pkg_w".into()),
                cpu_temp_max_c: Some("/cpu_c".into()),
                ..Default::default()
            },
            ..Default::default()
        };

        let mut tm = TelemetryManager::with_dropins(&cfg, vec![p_null], clock.clone());
        let mut sysfs = TestSysfs::default();
        sysfs.set("sys/class/hwmon/hwmon0/temp1_input", "64000\n");

        let mut frame = IngestFrameV1::new_telemetry(1, "boot-null", clock.now_monotonic_ns(), 0);
        let kind = tm.sample_into_frame(&mut frame, &sysfs);
        assert_eq!(kind, PROVIDER_NATIVE);
        assert_eq!(frame.provider_state, PROVIDER_STATE_FALLBACK);
        assert_eq!(frame.cpu_temp_max_mc_opt(), Some(64_000));
        assert_eq!(frame.pkg_power_mw_opt(), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn telemetry_manager_new_readonly_preserves_existing_socket_file_on_drop() {
        let dir = temp_dir("tm-readonly");
        let run_dir = dir.join("run");
        fs::create_dir_all(&run_dir).unwrap();
        let sock_file = run_dir.join("ingest.sock");
        fs::write(&sock_file, b"sentinel").unwrap();

        let clock = Arc::new(MockClock::from_secs(1_700_000_000, 10));
        let mut cfg = test_cfg(run_dir);
        cfg.providers_dirs = Vec::new();
        {
            let tm = TelemetryManager::new_readonly(&cfg, clock);
            let statuses = tm.discover_status();
            assert!(statuses.iter().any(|s| s.name == "ingest"));
        }

        assert!(
            sock_file.exists(),
            "TelemetryManager::new_readonly must never delete ingest.sock on drop"
        );
        assert_eq!(fs::read(&sock_file).unwrap(), b"sentinel");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn locked_mode_partial_wildcard_dropin_and_baseline_ok_pointer_status() {
        let dir = temp_dir("tm-v012-locked");
        let clock = Arc::new(MockClock::from_secs(1_700_000_000, 100));
        let cfg = test_cfg(dir.join("run"));

        let sample_file = dir.join("sample.json");
        fs::write(
            &sample_file,
            r#"{"ok":true,"data":{"sockets":[{"pkg_w":190.0,"vcore":null,"vid_nominal_v":1.14},{"pkg_w":210.0,"vid_nominal_v":1.18}]}}"#,
        )
        .unwrap();

        let locked_baseline_file = dir.join("baseline_locked.json");
        fs::write(&locked_baseline_file, r#"{"ok":false,"error":"locked"}"#).unwrap();

        let p = DropinProviderConfig {
            name: "example-monitor".into(),
            priority: 10,
            enabled: true,
            command: print_file_cmd(&sample_file),
            baseline_command: Some(print_file_cmd(&locked_baseline_file)),
            require_root_owned: false,
            ok_pointer: Some("/ok".into()),
            map: DropinFieldMap {
                pkg_power_w: Some("sum:/data/sockets/*/pkg_w".into()),
                vcore_v: Some(crate::config::StringOrList::List(vec![
                    "max:/data/sockets/*/vcore/*/v".into(),
                    "max:/data/sockets/*/vid_v".into(),
                    "max:/data/sockets/*/vid_nominal_v".into(),
                ])),
                uncore_mhz: Some("avg:/data/sockets/*/uncore_mhz".into()),
                ..Default::default()
            },
            ..Default::default()
        };

        let mut tm = TelemetryManager::with_dropins(&cfg, vec![p], clock.clone());
        let mut frame = IngestFrameV1::new_telemetry(1, "boot-v012", clock.now_monotonic_ns(), 0);
        let winner = tm.sample_into_frame(&mut frame, &TestSysfs::default());
        assert_eq!(winner, PROVIDER_EXEC_JSON);
        assert_eq!(frame.provider_state, PROVIDER_STATE_OK);
        assert_eq!(frame.pkg_power_mw_opt(), Some(400_000));
        assert_eq!(frame.vcore_mv_opt(), Some(1180));
        assert_eq!(frame.uncore_mhz_opt(), None);

        // baseline_command returning {"ok":false,"error":"locked"} must NOT leak into snapshot
        let (baseline, errs) = tm.collect_baseline_snapshot_with_status();
        assert!(baseline.is_none());
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("example-monitor"));
        assert!(errs[0].contains("ok_pointer"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sample_into_frame_interruptible_aborts_without_native_fallback_and_captures_oc_meta() {
        let dir = temp_dir("tm-interrupt-oc");
        let clock = Arc::new(MockClock::from_secs(1_796_400_000, 100));
        let cfg = test_cfg(dir.join("run"));

        let oc_sample = dir.join("oc_sample.json");
        fs::write(
            &oc_sample,
            r#"{"ok":true,"pkg_w":320.0,"oc":{"active":true,"vcore_offset_mv":-25,"co_profile":"all-core -20","bclk_mhz":101.5,"fclk_mhz":2100,"ppt_limit_w":400.0}}"#,
        )
        .unwrap();
        let oc_baseline = dir.join("oc_baseline.json");
        fs::write(
            &oc_baseline,
            r#"{"ok":true,"oc":{"active":true,"vcore_offset_mv":-30,"co_profile":"baseline-co","ppt_limit_w":380.0}}"#,
        )
        .unwrap();

        let p_oc = DropinProviderConfig {
            name: "sim-oc-mon".into(),
            priority: 10,
            enabled: true,
            command: print_file_cmd(&oc_sample),
            baseline_command: Some(print_file_cmd(&oc_baseline)),
            require_root_owned: false,
            ok_pointer: Some("/ok".into()),
            map: DropinFieldMap {
                pkg_power_w: Some("/pkg_w".into()),
                oc_active: Some("/oc/active".into()),
                vcore_offset_mv: Some("/oc/vcore_offset_mv".into()),
                co_profile: Some("/oc/co_profile".into()),
                bclk_mhz: Some("/oc/bclk_mhz".into()),
                fclk_mhz: Some("/oc/fclk_mhz".into()),
                ppt_limit_w: Some("/oc/ppt_limit_w".into()),
                ..Default::default()
            },
            ..Default::default()
        };

        let mut tm = TelemetryManager::with_dropins(&cfg, vec![p_oc], clock.clone());
        let baseline_oc = tm
            .collect_baseline_oc_metadata()
            .expect("baseline OC metadata");
        assert_eq!(baseline_oc.oc_active, Some(true));
        assert_eq!(baseline_oc.vcore_offset_mv, Some(-30));
        assert_eq!(baseline_oc.co_profile.as_deref(), Some("baseline-co"));
        assert_eq!(baseline_oc.ppt_limit_w, Some(380.0));
        assert_eq!(baseline_oc.provider_name.as_deref(), Some("sim-oc-mon"));
        assert!(tm.last_provider_oc_metadata().is_none());

        let mut sysfs = TestSysfs::default();
        sysfs.set("sys/class/hwmon/hwmon0/temp1_input", "70000\n");

        // Regular interruptible sample (stop=false) succeeds and populates last_oc_metadata
        let stop_false = AtomicBool::new(false);
        let mut f_ok = IngestFrameV1::new_telemetry(1, "boot-oc", clock.now_monotonic_ns(), 0);
        let res_ok = tm.sample_into_frame_interruptible(&mut f_ok, &sysfs, Some(&stop_false));
        assert_eq!(res_ok, Some(PROVIDER_EXEC_JSON));
        let last_oc = tm
            .last_provider_oc_metadata()
            .expect("cached live OC metadata");
        assert_eq!(last_oc.vcore_offset_mv, Some(-25));
        assert_eq!(last_oc.bclk_mhz, Some(101.5));
        assert_eq!(last_oc.fclk_mhz, Some(2100));

        // Interrupt during slow exec-json MUST return None and NEVER cascade to native fallback!
        let slow_cmd: Vec<String> = {
            #[cfg(windows)]
            {
                let sys_root =
                    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
                let ping = PathBuf::from(sys_root).join("System32").join("PING.EXE");
                vec![
                    ping.to_string_lossy().into_owned(),
                    "-n".to_string(),
                    "10".to_string(),
                    "127.0.0.1".to_string(),
                ]
            }
            #[cfg(not(windows))]
            {
                let sleep = fs::canonicalize("/bin/sleep")
                    .or_else(|_| fs::canonicalize("/usr/bin/sleep"))
                    .expect("locate sleep binary");
                vec![sleep.to_string_lossy().into_owned(), "10".to_string()]
            }
        };
        let p_slow = DropinProviderConfig {
            name: "sim-slow".into(),
            priority: 10,
            enabled: true,
            command: slow_cmd,
            timeout_ms: 8000,
            require_root_owned: false,
            map: DropinFieldMap {
                pkg_power_w: Some("/pkg_w".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut tm_slow = TelemetryManager::with_dropins(&cfg, vec![p_slow], clock.clone());
        let stop_mid = Arc::new(AtomicBool::new(false));
        let stop_trigger = stop_mid.clone();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            stop_trigger.store(true, Ordering::Release);
        });
        let mut f_int = IngestFrameV1::new_telemetry(2, "boot-oc", clock.now_monotonic_ns(), 0);
        let res_int =
            tm_slow.sample_into_frame_interruptible(&mut f_int, &sysfs, Some(stop_mid.as_ref()));
        let _ = handle.join();
        assert_eq!(
            res_int, None,
            "stop_flag during exec-json must return None without falling back to native"
        );
        assert_eq!(f_int.provider_kind, PROVIDER_UNKNOWN);
        assert_eq!(f_int.presence_mask, 0);

        // Also verify stop_flag triggered alongside an immediate exec-json failure (e.g. non-zero exit)
        // never cascades to native fallback!
        let fail_cmd: Vec<String> = {
            #[cfg(windows)]
            {
                let sys_root =
                    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
                let cmd = PathBuf::from(sys_root).join("System32").join("cmd.exe");
                vec![
                    cmd.to_string_lossy().into_owned(),
                    "/C".to_string(),
                    "exit".to_string(),
                    "1".to_string(),
                ]
            }
            #[cfg(not(windows))]
            {
                let sh = fs::canonicalize("/bin/sh")
                    .or_else(|_| fs::canonicalize("/usr/bin/sh"))
                    .expect("locate sh binary");
                vec![
                    sh.to_string_lossy().into_owned(),
                    "-c".to_string(),
                    "exit 1".to_string(),
                ]
            }
        };
        let p_fail = DropinProviderConfig {
            name: "sim-fail".into(),
            priority: 10,
            enabled: true,
            command: fail_cmd,
            require_root_owned: false,
            ..Default::default()
        };
        let mut tm_fail = TelemetryManager::with_dropins(&cfg, vec![p_fail], clock);
        let stop_now = AtomicBool::new(true);
        let mut f_fail = IngestFrameV1::new_telemetry(3, "boot-oc", 200, 0);
        assert_eq!(
            tm_fail.sample_into_frame_interruptible(&mut f_fail, &sysfs, Some(&stop_now)),
            None
        );
        assert_eq!(f_fail.provider_kind, PROVIDER_UNKNOWN);
        assert_eq!(f_fail.presence_mask, 0);

        // Deterministic Err(Timeout) + simultaneous stop_flag flip race: MUST return None
        // without setting PROVIDER_STATE_FALLBACK or cascading to native!
        struct FlipStopOnTimeoutClock {
            calls: AtomicU64,
            stop: Arc<AtomicBool>,
        }
        impl Clock for FlipStopOnTimeoutClock {
            fn now_realtime_ns(&self) -> i64 {
                1_796_400_000_000_000_000
            }
            fn now_monotonic_ns(&self) -> u64 {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                if n >= 1 {
                    self.stop.store(true, Ordering::Release);
                    10_000_000_000 // jump 10s -> triggers Timeout right as stop_flag flips!
                } else {
                    1_000_000_000
                }
            }
        }
        let stop_race = Arc::new(AtomicBool::new(false));
        let race_clock = Arc::new(FlipStopOnTimeoutClock {
            calls: AtomicU64::new(0),
            stop: stop_race.clone(),
        });
        let p_race = DropinProviderConfig {
            name: "sim-race".into(),
            priority: 10,
            enabled: true,
            command: {
                #[cfg(windows)]
                {
                    let sys_root =
                        std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
                    let ping = PathBuf::from(sys_root).join("System32").join("PING.EXE");
                    vec![
                        ping.to_string_lossy().into_owned(),
                        "-n".to_string(),
                        "10".to_string(),
                        "127.0.0.1".to_string(),
                    ]
                }
                #[cfg(not(windows))]
                {
                    let sleep = fs::canonicalize("/bin/sleep")
                        .or_else(|_| fs::canonicalize("/usr/bin/sleep"))
                        .expect("locate sleep binary");
                    vec![sleep.to_string_lossy().into_owned(), "10".to_string()]
                }
            },
            timeout_ms: 500,
            require_root_owned: false,
            ..Default::default()
        };
        let mut tm_race = TelemetryManager::with_dropins(&cfg, vec![p_race], race_clock);
        let mut f_race = IngestFrameV1::new_telemetry(4, "boot-oc", 300, 0);
        assert_eq!(
            tm_race.sample_into_frame_interruptible(&mut f_race, &sysfs, Some(stop_race.as_ref())),
            None
        );
        assert_eq!(f_race.provider_kind, PROVIDER_UNKNOWN);
        assert_eq!(f_race.presence_mask, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn needs_native_backfill_evaluates_required_bits_and_frequency_pair() {
        let mut frame = IngestFrameV1::new_telemetry(1, "boot-bf", 10, 20);
        assert!(needs_native_backfill(&frame));

        frame.set_cpu_temp_max_mc(Some(70_000));
        frame.set_tjmax_mc(Some(100_000));
        frame.set_dimm_temp_max_mc(Some(45_000));
        frame.set_vrm_temp_max_mc(Some(65_000));
        frame.set_pkg_power_mw(Some(250_000));
        frame.set_dram_power_mw(Some(25_000));
        frame.set_ppt_limit_mw(Some(350_000));
        frame.set_cpu_busy_bp(Some(5000));
        frame.set_mem_used_bp(Some(4000));

        // Still missing BOTH core_mhz_avg and core_mhz_max -> needs backfill
        assert!(needs_native_backfill(&frame));

        // Having core_mhz_avg alone satisfies frequency requirement
        let mut with_avg = frame.clone();
        with_avg.set_core_mhz_avg(Some(4800));
        assert!(!needs_native_backfill(&with_avg));

        // Having core_mhz_max alone also satisfies frequency requirement
        let mut with_max = frame.clone();
        with_max.set_core_mhz_max(Some(5100));
        assert!(!needs_native_backfill(&with_max));

        // Missing any single scalar bit triggers backfill
        with_avg.set_mem_used_bp(None);
        assert!(needs_native_backfill(&with_avg));
    }

    #[test]
    fn ingest_and_exec_json_backfill_toggle_preserves_primary_provider_and_freq() {
        let dir = temp_dir("tm-backfill-toggle");
        let clock = Arc::new(MockClock::from_secs(1_796_400_000, 100));

        let mut sysfs = TestSysfs::default();
        sysfs.set("sys/class/hwmon/hwmon0/name", "k10temp\n");
        sysfs.set("sys/class/hwmon/hwmon0/temp1_label", "Tctl\n");
        sysfs.set("sys/class/hwmon/hwmon0/temp1_input", "74500\n");
        sysfs.set(
            "sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
            "3200000\n",
        );
        sysfs.set(
            "sys/devices/system/cpu/cpu1/cpufreq/scaling_cur_freq",
            "3500000\n",
        );
        sysfs.set(
            "proc/meminfo",
            "MemTotal: 100000 kB\nMemAvailable: 60000 kB\n",
        );

        // 1. Level 1 PROVIDER_INGEST with backfill enabled (default)
        let cfg_on = test_cfg(dir.join("run-on"));
        assert!(cfg_on.telemetry.backfill_from_native_linux);
        let mut tm_on = TelemetryManager::with_dropins(&cfg_on, Vec::new(), clock.clone());
        let mut src = IngestFrameV1::new_telemetry(1, "boot-bf", 10, 20);
        src.set_pkg_power_mw(Some(310_000));
        src.set_core_mhz_avg(Some(4800));
        tm_on.inject_ingest_frame(src.clone());

        let mut f_on = IngestFrameV1::new_telemetry(1, "boot-bf", clock.now_monotonic_ns(), 0);
        let kind_on = tm_on.sample_into_frame(&mut f_on, &sysfs);
        assert_eq!(kind_on, PROVIDER_INGEST);
        assert_eq!(f_on.provider_kind, PROVIDER_INGEST);
        assert_eq!(f_on.provider_state, PROVIDER_STATE_OK);
        assert_eq!(f_on.pkg_power_mw_opt(), Some(310_000));
        assert_eq!(f_on.core_mhz_avg_opt(), Some(4800));
        assert_eq!(
            f_on.core_mhz_max_opt(),
            None,
            "native-linux cpufreq must NOT write core_mhz_max when primary supplied core_mhz_avg"
        );
        assert_eq!(f_on.cpu_temp_max_mc_opt(), Some(74_500));
        assert_eq!(f_on.mem_used_bp_opt(), Some(4000));

        // 2. Level 1 PROVIDER_INGEST with backfill disabled -> zero native backfill
        let mut cfg_off = test_cfg(dir.join("run-off"));
        cfg_off.telemetry.backfill_from_native_linux = false;
        let mut tm_off = TelemetryManager::with_dropins(&cfg_off, Vec::new(), clock.clone());
        tm_off.inject_ingest_frame(src);

        let mut f_off = IngestFrameV1::new_telemetry(2, "boot-bf", clock.now_monotonic_ns(), 0);
        let kind_off = tm_off.sample_into_frame(&mut f_off, &sysfs);
        assert_eq!(kind_off, PROVIDER_INGEST);
        assert_eq!(f_off.provider_kind, PROVIDER_INGEST);
        assert_eq!(f_off.provider_state, PROVIDER_STATE_OK);
        assert_eq!(f_off.pkg_power_mw_opt(), Some(310_000));
        assert_eq!(f_off.core_mhz_avg_opt(), Some(4800));
        assert_eq!(f_off.core_mhz_max_opt(), None);
        assert_eq!(f_off.cpu_temp_max_mc_opt(), None);
        assert_eq!(f_off.mem_used_bp_opt(), None);

        // 3. Level 2 PROVIDER_EXEC_JSON with backfill enabled vs disabled
        let sample_file = dir.join("exec_partial.json");
        fs::write(&sample_file, r#"{"ok":true,"pkg_w":260.0,"mhz_avg":4900}"#).unwrap();
        let dropin = DropinProviderConfig {
            name: "sim-partial".into(),
            priority: 10,
            enabled: true,
            command: print_file_cmd(&sample_file),
            require_root_owned: false,
            ok_pointer: Some("/ok".into()),
            map: DropinFieldMap {
                pkg_power_w: Some("/pkg_w".into()),
                core_mhz_avg: Some("/mhz_avg".into()),
                ..Default::default()
            },
            ..Default::default()
        };

        let mut tm_ex_on =
            TelemetryManager::with_dropins(&cfg_on, vec![dropin.clone()], clock.clone());
        let mut fe_on = IngestFrameV1::new_telemetry(3, "boot-bf", clock.now_monotonic_ns(), 0);
        assert_eq!(
            tm_ex_on.sample_into_frame(&mut fe_on, &sysfs),
            PROVIDER_EXEC_JSON
        );
        assert_eq!(fe_on.provider_kind, PROVIDER_EXEC_JSON);
        assert_eq!(fe_on.provider_state, PROVIDER_STATE_OK);
        assert_eq!(fe_on.pkg_power_mw_opt(), Some(260_000));
        assert_eq!(fe_on.core_mhz_avg_opt(), Some(4900));
        assert_eq!(fe_on.core_mhz_max_opt(), None);
        assert_eq!(fe_on.cpu_temp_max_mc_opt(), Some(74_500));
        assert_eq!(fe_on.mem_used_bp_opt(), Some(4000));

        let mut tm_ex_off = TelemetryManager::with_dropins(&cfg_off, vec![dropin], clock.clone());
        let mut fe_off = IngestFrameV1::new_telemetry(4, "boot-bf", clock.now_monotonic_ns(), 0);
        assert_eq!(
            tm_ex_off.sample_into_frame(&mut fe_off, &sysfs),
            PROVIDER_EXEC_JSON
        );
        assert_eq!(fe_off.provider_kind, PROVIDER_EXEC_JSON);
        assert_eq!(fe_off.provider_state, PROVIDER_STATE_OK);
        assert_eq!(fe_off.pkg_power_mw_opt(), Some(260_000));
        assert_eq!(fe_off.core_mhz_avg_opt(), Some(4900));
        assert_eq!(fe_off.cpu_temp_max_mc_opt(), None);
        assert_eq!(fe_off.mem_used_bp_opt(), None);

        // 4. Turbostat sample + native backfill never shadows bzy_mhz with cpufreq core_mhz_max
        let ts_sample = hwbox_decode::turbostat::TurbostatSample {
            bzy_mhz: Some(4800),
            busy_pct: Some(72.5),
            pkg_tmp_c: None,
            pkg_watt: Some(250.0),
            cor_watt: None,
            ram_watt: None,
            irq: Some(12_000),
        };
        let mut f_ts = IngestFrameV1::new_telemetry(5, "boot-bf", clock.now_monotonic_ns(), 0);
        assert!(apply_turbostat_sample_to_frame(&ts_sample, &mut f_ts) > 0);
        assert!(needs_native_backfill(&f_ts));
        let mut native = NativeLinuxProvider::new();
        let added = native.backfill_missing_fields(&mut f_ts, &sysfs, clock.as_ref());
        assert!(added >= 2);
        assert_eq!(f_ts.core_mhz_avg_opt(), Some(4800));
        assert_eq!(f_ts.core_mhz_max_opt(), None);
        assert_eq!(f_ts.cpu_temp_max_mc_opt(), Some(74_500));
        assert_eq!(f_ts.mem_used_bp_opt(), Some(4000));
        assert_eq!(f_ts.pkg_power_mw_opt(), Some(250_000));

        // 5. discover_status_with_sysfs reflects sensor inventory + backfill toggle
        let st_on = tm_on.discover_status_with_sysfs(&sysfs);
        let nat_on = st_on
            .iter()
            .find(|s| s.name == "native-linux")
            .expect("native-linux status");
        assert!(nat_on
            .detail
            .contains("hwmon_temp=k10temp, powercap=absent, cpufreq=ok"));
        assert!(nat_on.detail.contains("backfill_from_native_linux=enabled"));

        let st_off = tm_off.discover_status_with_sysfs(&sysfs);
        let nat_off = st_off
            .iter()
            .find(|s| s.name == "native-linux")
            .expect("native-linux status");
        assert!(nat_off
            .detail
            .contains("backfill_from_native_linux=disabled"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stop_flag_flip_skips_native_backfill_without_sysfs_reads_or_pollution() {
        struct CountingSysfs {
            inner: TestSysfs,
            reads: AtomicU64,
        }
        impl SysfsAccess for CountingSysfs {
            fn read_to_string(&self, rel_path: &str) -> Result<String, OsError> {
                self.reads.fetch_add(1, Ordering::SeqCst);
                self.inner.read_to_string(rel_path)
            }
            fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, OsError> {
                self.reads.fetch_add(1, Ordering::SeqCst);
                self.inner.read_bytes(rel_path)
            }
            fn list_dir(&self, rel_path: &str) -> Result<Vec<String>, OsError> {
                self.reads.fetch_add(1, Ordering::SeqCst);
                self.inner.list_dir(rel_path)
            }
            fn exists(&self, rel_path: &str) -> bool {
                self.reads.fetch_add(1, Ordering::SeqCst);
                self.inner.exists(rel_path)
            }
            fn read_link(&self, rel_path: &str) -> Result<String, OsError> {
                self.reads.fetch_add(1, Ordering::SeqCst);
                self.inner.read_link(rel_path)
            }
        }

        struct FlipStopOnSecondMonoClock {
            calls: AtomicU64,
            stop: Arc<AtomicBool>,
        }
        impl Clock for FlipStopOnSecondMonoClock {
            fn now_realtime_ns(&self) -> i64 {
                1_796_400_000_000_000_000
            }
            fn now_monotonic_ns(&self) -> u64 {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                if n >= 1 {
                    // Flips right when ingest.poll checks staleness, before backfill runs.
                    self.stop.store(true, Ordering::Release);
                }
                10_000_000_000
            }
        }

        let dir = temp_dir("tm-stop-backfill");
        let stop = Arc::new(AtomicBool::new(false));
        let clock = Arc::new(FlipStopOnSecondMonoClock {
            calls: AtomicU64::new(0),
            stop: stop.clone(),
        });
        let cfg = test_cfg(dir.join("run"));
        let mut tm = TelemetryManager::with_dropins(&cfg, Vec::new(), clock);

        let mut injected = IngestFrameV1::new_telemetry(1, "boot-stop", 10, 20);
        injected.set_pkg_power_mw(Some(220_000));
        // Consumes call #0 -> stop stays false
        tm.inject_ingest_frame(injected);

        let mut inner = TestSysfs::default();
        inner.set("sys/class/hwmon/hwmon0/name", "k10temp\n");
        inner.set("sys/class/hwmon/hwmon0/temp1_input", "75000\n");
        let counting_sysfs = CountingSysfs {
            inner,
            reads: AtomicU64::new(0),
        };

        let mut frame = IngestFrameV1::new_telemetry(1, "boot-stop", 100, 0);
        let res =
            tm.sample_into_frame_interruptible(&mut frame, &counting_sysfs, Some(stop.as_ref()));
        assert_eq!(res, None);
        assert_eq!(
            counting_sysfs.reads.load(Ordering::SeqCst),
            0,
            "SIGTERM stop_flag must skip native backfill completely"
        );
        assert_eq!(frame.provider_kind, PROVIDER_UNKNOWN);
        assert_eq!(frame.presence_mask, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stop_flag_flip_during_level5_native_sample_returns_none() {
        struct FlipStopOnSysfs {
            inner: TestSysfs,
            stop: Arc<AtomicBool>,
        }
        impl SysfsAccess for FlipStopOnSysfs {
            fn read_to_string(&self, rel_path: &str) -> Result<String, OsError> {
                self.stop.store(true, Ordering::Release);
                self.inner.read_to_string(rel_path)
            }
            fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, OsError> {
                self.stop.store(true, Ordering::Release);
                self.inner.read_bytes(rel_path)
            }
            fn list_dir(&self, rel_path: &str) -> Result<Vec<String>, OsError> {
                self.stop.store(true, Ordering::Release);
                self.inner.list_dir(rel_path)
            }
            fn exists(&self, rel_path: &str) -> bool {
                self.inner.exists(rel_path)
            }
            fn read_link(&self, rel_path: &str) -> Result<String, OsError> {
                self.inner.read_link(rel_path)
            }
        }

        let dir = temp_dir("tm-stop-level5");
        let stop = Arc::new(AtomicBool::new(false));
        let clock = Arc::new(MockClock::from_secs(1_796_400_000, 100));
        let cfg = test_cfg(dir.join("run"));
        let mut tm = TelemetryManager::with_dropins(&cfg, Vec::new(), clock);

        let mut inner = TestSysfs::default();
        inner.set("sys/class/hwmon/hwmon0/name", "k10temp\n");
        inner.set("sys/class/hwmon/hwmon0/temp1_input", "70000\n");
        let sysfs = FlipStopOnSysfs {
            inner,
            stop: stop.clone(),
        };

        let mut frame = IngestFrameV1::new_telemetry(1, "boot-stop-l5", 100, 0);
        let res = tm.sample_into_frame_interruptible(&mut frame, &sysfs, Some(stop.as_ref()));
        assert_eq!(res, None);
        assert_eq!(frame.provider_kind, PROVIDER_UNKNOWN);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn custom_sysfs_root_marks_turbostat_and_sensors_unavailable_hermetically() {
        use hwbox_os::sysfs::RealSysfs;

        let dir = temp_dir("tm-custom-root");
        let sysroot = dir.join("sysroot");
        fs::create_dir_all(&sysroot).expect("mkdir sysroot");
        let sysfs = RealSysfs::with_root(&sysroot);
        assert!(sysfs.is_custom_root());

        let mut cfg = test_cfg(dir.join("run"));
        cfg.enable_turbostat = true;
        cfg.enable_sensors = true;
        let clock = Arc::new(MockClock::from_secs(1_796_400_000, 100));

        let tm = TelemetryManager::new_readonly_for_sysfs(&cfg, &sysfs, clock);
        let status = tm.discover_status_with_sysfs(&sysfs);
        let turbo = status
            .iter()
            .find(|p| p.name == "turbostat")
            .expect("turbostat status");
        assert!(!turbo.available);
        assert!(!turbo.active);
        assert!(turbo.detail.contains("custom sysfs_root"));

        let sensors = status
            .iter()
            .find(|p| p.name == "sensors")
            .expect("sensors status");
        assert!(!sensors.available);
        assert!(!sensors.active);
        assert!(sensors.detail.contains("custom sysfs_root"));

        let _ = fs::remove_dir_all(&dir);
    }
}
