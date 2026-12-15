//! `hwbox watch` subcommand: continuous blackbox ring recorder and runtime fault detector.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use hwbox_decode::classifier::{classify_incident, ClassificationInput};
use hwbox_decode::cursor::DecodeError;
use hwbox_decode::edac::EdacMonitorState;
use hwbox_decode::ipmi::{
    calibrate_bmc_clock, decode_device_id, decode_sel_info, decode_sel_time, ipmi_to_fault_events,
    walk_sel_chain,
};
use hwbox_decode::kmsg::{classify_kernel_log_line, parse_kmsg_line};
use hwbox_decode::nvme::BlockIoErrMonitorState;
use hwbox_decode::pcie_aer::PcieAerMonitorState;
use hwbox_decode::smbios::SmbiosDimm;
use hwbox_decode::timeline::{build_correlations, build_timeline};
use hwbox_os::ipmi_ioctl::{LinuxIpmiDevice, IPMI_SESSION_DEADLINE_MS};
use hwbox_os::kmsg_reader::KmsgReader;
use hwbox_os::pstore_kdump::{is_host_shutting_down, probe_thermal_throttle};
use hwbox_os::sysfs::RealSysfs;
use hwbox_os::{Clock, IpmiTransport, ReadOnlyIpmiCmd, SysfsAccess, SystemClock};
use hwbox_proto::fault::{CorrelationKey, FaultEvent, Severity, Subsystem};
use hwbox_proto::ingest::{
    boot_id_hash, IngestFrameV1, FRAME_TYPE_FAULT_PULSE, MARKER_RUNTIME_FAULT, MARKER_SERVICE_STOP,
    MARKER_SHUTDOWN_SIGNAL, MARKER_WATCH_START,
};
use hwbox_proto::report::{
    BmcClockInfo, CollectorState, CollectorStatus, HostSummary, IncidentKind, IncidentReport,
    ProviderOcMetadata, REPORT_SCHEMA_VERSION,
};
use serde_json::json;

use crate::blackbox::ring::RingBuffer;
use crate::blackbox::udp::{RemoteUdpForwarder, UdpMirror};
use crate::commands::collect::{
    collect_block_samples, collect_edac_samples, collect_nvme_and_block, collect_pcie_samples,
    read_boot_id, read_host_summary, read_smbios_dimms,
};
use crate::config::HwboxConfig;
use crate::oc_baseline::record_boot_oc_metadata;
use crate::store::IncidentStore;
use crate::telemetry::TelemetryManager;

const SEL_POLL_INTERVAL_NS: u64 = 60 * 1_000_000_000;
const NVME_POLL_INTERVAL_NS: u64 = 300 * 1_000_000_000;
const SIGNAL_SLEEP_SLICE_MS: u64 = 50;

pub fn run(args: &[String]) -> i32 {
    let mut config_path: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut once = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            println!("Usage: hwbox watch [--config PATH] [--once] [--state-dir DIR]");
            return 0;
        }
        if arg == "--once" {
            once = true;
        } else if let Some(val) = arg.strip_prefix("--config=") {
            config_path = Some(PathBuf::from(val));
        } else if arg == "--config" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --config requires <PATH>");
                return 1;
            };
            config_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--state-dir=") {
            state_dir = Some(PathBuf::from(val));
        } else if arg == "--state-dir" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --state-dir requires <DIR>");
                return 1;
            };
            state_dir = Some(PathBuf::from(val));
        } else {
            eprintln!("error: unknown argument '{arg}' for watch");
            return 1;
        }
        i += 1;
    }

    let mut cfg = match HwboxConfig::load(config_path.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to load config: {e}");
            return 1;
        }
    };
    if let Some(dir) = state_dir {
        cfg.state_dir = dir;
    }

    let stop_flag = match hwbox_os::install_shutdown_signal_flag() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: failed to install shutdown signal handler: {e}");
            return 1;
        }
    };

    let sysfs = RealSysfs::from_env();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);

    match run_watch_with(&cfg, &sysfs, clock, stop_flag, once) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: watch failed: {e}");
            1
        }
    }
}

enum TickOutcome {
    Completed(#[cfg_attr(not(test), allow(dead_code))] Vec<FaultEvent>),
    Stopped,
}

fn oc_meta_semantically_equal(a: &ProviderOcMetadata, b: &ProviderOcMetadata) -> bool {
    a.oc_active == b.oc_active
        && a.vcore_offset_mv == b.vcore_offset_mv
        && a.co_profile == b.co_profile
        && a.bclk_mhz.map(f32::to_bits) == b.bclk_mhz.map(f32::to_bits)
        && a.fclk_mhz == b.fclk_mhz
        && a.ppt_limit_w.map(f32::to_bits) == b.ppt_limit_w.map(f32::to_bits)
        && a.provider_name == b.provider_name
}

struct WatchSession {
    state_dir: PathBuf,
    ring_path: PathBuf,
    ring: RingBuffer,
    mirror: Option<UdpMirror>,
    remote_udp: Option<RemoteUdpForwarder>,
    store: IncidentStore,
    tm: TelemetryManager,
    last_saved_oc_meta: Option<ProviderOcMetadata>,
    edac_state: EdacMonitorState,
    aer_state: PcieAerMonitorState,
    block_state: BlockIoErrMonitorState,
    prev_thermal: BTreeMap<String, u64>,
    last_sel_watermark: Option<(u16, u32)>,
    last_sel_check_ns: Option<u64>,
    last_nvme_check_ns: Option<u64>,
    boot_id: String,
    host: HostSummary,
    dimms: Vec<SmbiosDimm>,
    nvme_bdfs: HashSet<String>,
    kmsg_reader: Option<KmsgReader>,
}

impl WatchSession {
    #[cfg(test)]
    fn start(cfg: &HwboxConfig, sysfs: &RealSysfs, clock: Arc<dyn Clock>) -> Result<Self, String> {
        let tm = TelemetryManager::new(cfg, clock.clone());
        Self::start_with_manager(cfg, sysfs, clock, tm)
    }

    fn start_with_manager(
        cfg: &HwboxConfig,
        sysfs: &RealSysfs,
        clock: Arc<dyn Clock>,
        tm: TelemetryManager,
    ) -> Result<Self, String> {
        let ring_path = cfg.state_dir.join("blackbox.ring");
        let mut ring = RingBuffer::open_or_create(&ring_path, cfg.ring_size_bytes)?;
        let mirror = cfg
            .udp_mirror
            .as_deref()
            .and_then(|target| match UdpMirror::new(target) {
                Ok(m) => Some(m),
                Err(e) => {
                    eprintln!("warning: udp_mirror disabled ({target}): {e}");
                    None
                }
            });

        let store = IncidentStore::new(cfg.state_dir.clone(), cfg.retention_max_incidents);
        let boot_id = read_boot_id(sysfs, clock.as_ref());
        let host = read_host_summary(sysfs);
        let mut last_saved_oc_meta = None;
        if let Some(meta) = tm.collect_baseline_oc_metadata() {
            if meta.has_oc_fields() {
                if let Err(e) =
                    record_boot_oc_metadata(&cfg.state_dir, boot_id_hash(&boot_id), &meta)
                {
                    eprintln!("warning: failed to persist baseline provider_oc_baseline.json: {e}");
                } else {
                    last_saved_oc_meta = Some(meta);
                }
            }
        }
        let mut remote_udp = if cfg.remote_udp.enabled {
            match RemoteUdpForwarder::new(&cfg.remote_udp, &host.hostname) {
                Ok(fwd) => Some(fwd),
                Err(e) => {
                    eprintln!("warning: remote_udp disabled: {e}");
                    None
                }
            }
        } else {
            None
        };
        let dimms = read_smbios_dimms(sysfs);
        let nvme_bdfs = discover_nvme_bdfs(sysfs);

        let kmsg_reader = if !sysfs.is_custom_root() {
            KmsgReader::open().ok().map(|mut r| {
                let _ = r.seek_to_end();
                r
            })
        } else {
            None
        };

        // Emit MARKER_WATCH_START on startup.
        let start_frame = IngestFrameV1::new_marker(
            ring.next_seq(),
            &boot_id,
            clock.now_monotonic_ns(),
            clock.now_realtime_ns(),
            MARKER_WATCH_START,
            "watch_start",
        );
        emit_frame(
            &mut ring,
            mirror.as_ref(),
            remote_udp.as_mut(),
            &start_frame,
        )?;

        Ok(Self {
            state_dir: cfg.state_dir.clone(),
            ring_path,
            ring,
            mirror,
            remote_udp,
            store,
            tm,
            last_saved_oc_meta,
            edac_state: EdacMonitorState::default(),
            aer_state: PcieAerMonitorState::default(),
            block_state: BlockIoErrMonitorState::default(),
            prev_thermal: BTreeMap::new(),
            last_sel_watermark: None,
            last_sel_check_ns: None,
            last_nvme_check_ns: None,
            boot_id,
            host,
            dimms,
            nvme_bdfs,
            kmsg_reader,
        })
    }

    fn step_tick(
        &mut self,
        sysfs: &RealSysfs,
        clock: &dyn Clock,
        stop_flag: &AtomicBool,
        once: bool,
    ) -> Result<TickOutcome, String> {
        if is_stopped(stop_flag) {
            return Ok(TickOutcome::Stopped);
        }

        let mono_ns = clock.now_monotonic_ns();
        let wall_ns = clock.now_realtime_ns();
        let wall_s = clock.now_realtime_s();

        let mut frame =
            IngestFrameV1::new_telemetry(self.ring.next_seq(), &self.boot_id, mono_ns, wall_ns);
        let Some(_provider) =
            self.tm
                .sample_into_frame_interruptible(&mut frame, sysfs, Some(stop_flag))
        else {
            return Ok(TickOutcome::Stopped);
        };

        if is_stopped(stop_flag) {
            return Ok(TickOutcome::Stopped);
        }

        if let Some(meta) = self.tm.last_provider_oc_metadata() {
            if meta.has_oc_fields()
                && !self
                    .last_saved_oc_meta
                    .as_ref()
                    .is_some_and(|prev| oc_meta_semantically_equal(prev, meta))
            {
                if let Err(e) =
                    record_boot_oc_metadata(&self.state_dir, boot_id_hash(&self.boot_id), meta)
                {
                    eprintln!("warning: failed to persist provider_oc_baseline.json: {e}");
                } else {
                    self.last_saved_oc_meta = Some(meta.clone());
                }
            }
        }

        let mut tick_events: Vec<FaultEvent> = Vec::new();
        let mut nvme_trigger = false;

        // EDAC delta check
        let edac_samples = collect_edac_samples(sysfs);
        if !edac_samples.is_empty() {
            let ce_sum: u64 = edac_samples.iter().map(|s| s.ce_count).sum();
            let ue_sum: u64 = edac_samples.iter().map(|s| s.ue_count).sum();
            frame.set_edac_ce_total(Some(ce_sum));
            frame.set_edac_ue_total(Some(ue_sum));
            tick_events.extend(self.edac_state.update(mono_ns, &edac_samples, &self.dimms));
        }

        // PCIe AER & link-width runtime drop delta check
        let aer_samples = collect_pcie_samples(sysfs);
        if !aer_samples.is_empty() {
            let aer_sum: u64 = aer_samples
                .iter()
                .map(|s| {
                    s.aer
                        .correctable_total()
                        .saturating_add(s.aer.nonfatal_total())
                        .saturating_add(s.aer.fatal_total())
                })
                .sum();
            frame.set_pcie_aer_total(Some(aer_sum));
            let aer_events = self.aer_state.update(mono_ns, &aer_samples);
            for ev in &aer_events {
                if ev.correlation_keys.iter().any(|k| match k {
                    CorrelationKey::PcieBdf(bdf) => self.nvme_bdfs.contains(bdf),
                    _ => false,
                }) {
                    nvme_trigger = true;
                }
            }
            tick_events.extend(aer_events);
        }

        // Block device ioerr_cnt runtime delta check (filters removable/virtual/zero-size/ROM)
        let block_samples = collect_block_samples(sysfs);
        if !block_samples.is_empty() {
            tick_events.extend(self.block_state.update(mono_ns, &block_samples));
        }

        // Non-blocking /dev/kmsg poll (Linux)
        if let Some(ref mut reader) = self.kmsg_reader {
            if let Ok(lines) = reader.read_available_lines(128) {
                for line in lines {
                    if let Some(rec) = parse_kmsg_line(&line) {
                        if let Some(ev) =
                            classify_kernel_log_line("kmsg", rec.seq, Some(wall_s), &rec.message)
                        {
                            if ev.subsystem == Subsystem::StorageNvme {
                                nvme_trigger = true;
                            }
                            tick_events.push(ev);
                        }
                    }
                }
            }
        }

        // Thermal throttle counter delta check
        let thermal_counts = probe_thermal_throttle(sysfs);
        for (path, val) in thermal_counts {
            if let Some(&prev) = self.prev_thermal.get(&path) {
                if val > prev {
                    let delta = val - prev;
                    let mut ev = FaultEvent::new(
                        format!("thermal-throttle-{mono_ns}"),
                        Subsystem::ThermalPower,
                        Severity::Warning,
                        "CPU_THERMAL_THROTTLE_DELTA",
                        format!("CPU thermal throttle count increased by {delta} on {path}"),
                    );
                    ev.aligned_ts_s = Some(wall_s);
                    ev.details = json!({ "path": path, "delta": delta, "total": val });
                    tick_events.push(ev);
                }
            }
            self.prev_thermal.insert(path, val);
        }

        // Every 60s: check BMC SEL GetSelInfo watermark
        let due_sel = match self.last_sel_check_ns {
            None => !once,
            Some(prev) => mono_ns.saturating_sub(prev) >= SEL_POLL_INTERVAL_NS,
        };
        if due_sel && !sysfs.is_custom_root() {
            self.last_sel_check_ns = Some(mono_ns);
            poll_bmc_sel_watermark(
                clock,
                &self.store,
                &mut self.last_sel_watermark,
                &mut tick_events,
            );
        }

        // Every 5m OR immediately on NVMe kmsg / same-BDF AER trigger: poll NVMe
        let due_nvme = nvme_trigger
            || match self.last_nvme_check_ns {
                None => false,
                Some(prev) => mono_ns.saturating_sub(prev) >= NVME_POLL_INTERVAL_NS,
            };
        if due_nvme {
            self.last_nvme_check_ns = Some(mono_ns);
            let mut tmp_raw = Vec::new();
            let mut tmp_status = Vec::new();
            collect_nvme_and_block(sysfs, &mut tick_events, &mut tmp_raw, &mut tmp_status);
        } else if self.last_nvme_check_ns.is_none() {
            self.last_nvme_check_ns = Some(mono_ns);
        }

        if is_stopped(stop_flag) {
            return Ok(TickOutcome::Stopped);
        }

        // Write sampled telemetry frame to blackbox ring + optional UDP mirror / remote_udp.
        emit_frame(
            &mut self.ring,
            self.mirror.as_ref(),
            self.remote_udp.as_mut(),
            &frame,
        )?;

        // Check for immediate runtime fault pulse & immutable incident freeze.
        let trigger_code = tick_events
            .iter()
            .find(|ev| is_runtime_fault_trigger(ev))
            .map(|ev| ev.code.clone());
        if let Some(trigger_code) = trigger_code {
            let mut pulse = IngestFrameV1::new_marker(
                self.ring.next_seq(),
                &self.boot_id,
                clock.now_monotonic_ns(),
                clock.now_realtime_ns(),
                MARKER_RUNTIME_FAULT,
                &trigger_code,
            );
            pulse.frame_type = FRAME_TYPE_FAULT_PULSE;
            emit_frame(
                &mut self.ring,
                self.mirror.as_ref(),
                self.remote_udp.as_mut(),
                &pulse,
            )?;

            let recent_frames = RingBuffer::read_valid_frames(&self.ring_path).unwrap_or_default();
            let correlations = build_correlations(&tick_events, &self.dimms);
            let timeline = build_timeline(&tick_events);
            let class_out = classify_incident(&ClassificationInput {
                kind: IncidentKind::RuntimeFault,
                events: &tick_events,
                blackbox_frames: &recent_frames,
                prev_boot_id: Some(&self.boot_id),
                current_boot_id: &self.boot_id,
                boot_changed: false,
            });

            let created_at_s = clock.now_realtime_s();
            let incident_id = self.store.allocate_incident_id(created_at_s, &self.boot_id);
            let report = IncidentReport {
                schema_version: REPORT_SCHEMA_VERSION,
                incident_id,
                kind: IncidentKind::RuntimeFault,
                created_at_s,
                boot_id: self.boot_id.clone(),
                prev_boot_id: Some(self.boot_id.clone()),
                host: self.host.clone(),
                verdict: class_out.verdict,
                bmc_clock: BmcClockInfo::default(),
                silent_reset_summary: class_out.silent_reset_summary,
                blackbox_tail_summary: class_out.blackbox_tail_summary,
                same_boot_force: false,
                boot_continuity: None,
                raw_snapshots: Vec::new(),
                baseline_snapshot: None,
                correlations,
                timeline,
                events: tick_events.clone(),
                collectors_status: vec![CollectorStatus {
                    name: "watch_runtime".to_string(),
                    status: CollectorState::Ok,
                    detail: Some(format!("triggered by {trigger_code}")),
                }],
                attribution: None,
                software_faults: Vec::new(),
                mca_faults: Vec::new(),
                oc_posture: None,
                hardware_health: None,
                history_pattern: None,
                kernel_cmdline_flags: None,
                stale_kdump_ignored: Vec::new(),
                userspace_crashes: None,
                host_resources: None,
                collectors: BTreeMap::new(),
                boot_history: Vec::new(),
                fault_timeline: Vec::new(),
            };

            if let Err(e) = self.store.save_incident(&report, &[]) {
                eprintln!("warning: failed to persist runtime fault incident: {e}");
            }
        }

        Ok(TickOutcome::Completed(tick_events))
    }

    fn emit_stop_marker(
        &mut self,
        sysfs: &dyn SysfsAccess,
        clock: &dyn Clock,
    ) -> Result<(), String> {
        let (marker_code, detail) = if is_host_shutting_down(sysfs) {
            (MARKER_SHUTDOWN_SIGNAL, "host-shutdown")
        } else {
            (MARKER_SERVICE_STOP, "service-stop")
        };
        let stop_frame = IngestFrameV1::new_marker(
            self.ring.next_seq(),
            &self.boot_id,
            clock.now_monotonic_ns(),
            clock.now_realtime_ns(),
            marker_code,
            detail,
        );
        emit_frame(
            &mut self.ring,
            self.mirror.as_ref(),
            self.remote_udp.as_mut(),
            &stop_frame,
        )
    }
}

pub fn run_watch_with(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: Arc<dyn Clock>,
    stop_flag: Arc<AtomicBool>,
    once: bool,
) -> Result<(), String> {
    let tm = TelemetryManager::new(cfg, clock.clone());
    run_watch_with_manager(cfg, sysfs, clock, tm, stop_flag, once)
}

pub(crate) fn run_watch_with_manager(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: Arc<dyn Clock>,
    tm: TelemetryManager,
    stop_flag: Arc<AtomicBool>,
    once: bool,
) -> Result<(), String> {
    let mut session = WatchSession::start_with_manager(cfg, sysfs, clock.clone(), tm)?;

    loop {
        if is_stopped(&stop_flag) {
            break;
        }

        match session.step_tick(sysfs, clock.as_ref(), &stop_flag, once)? {
            TickOutcome::Completed(_) => {}
            TickOutcome::Stopped => break,
        }

        if once {
            break;
        }

        sleep_interruptible(cfg.watch_interval_ms, &stop_flag);
    }

    // Write MARKER_SHUTDOWN_SIGNAL only when the host OS is actually shutting down;
    // routine systemctl restart / stop / Ctrl+C emits MARKER_SERVICE_STOP instead.
    if is_stopped(&stop_flag) {
        session.emit_stop_marker(sysfs, clock.as_ref())?;
    }

    Ok(())
}

fn is_stopped(stop_flag: &AtomicBool) -> bool {
    stop_flag.load(Ordering::Acquire) || hwbox_os::is_shutdown_signaled()
}

fn is_runtime_fault_trigger(ev: &FaultEvent) -> bool {
    ev.severity == Severity::Fatal
        || matches!(
            ev.code.as_str(),
            "EDAC_CE_STORM"
                | "PCIE_AER_FATAL"
                | "PCIE_AER_NONFATAL"
                | "PCIE_LINK_WIDTH_RUNTIME_DROP"
                | "BLOCK_IOERR_INCREMENT"
        )
}

fn emit_frame(
    ring: &mut RingBuffer,
    mirror: Option<&UdpMirror>,
    remote_udp: Option<&mut RemoteUdpForwarder>,
    frame: &IngestFrameV1,
) -> Result<(), String> {
    ring.write_frame(frame)?;
    if let Some(m) = mirror {
        let _ = m.send_frame(frame);
    }
    if let Some(fwd) = remote_udp {
        let _ = fwd.maybe_send_frame(frame);
    }
    Ok(())
}

fn sleep_interruptible(total_ms: u64, stop_flag: &AtomicBool) {
    let mut remaining = total_ms.max(1);
    while remaining > 0 && !is_stopped(stop_flag) {
        let slice = remaining.min(SIGNAL_SLEEP_SLICE_MS);
        thread::sleep(Duration::from_millis(slice));
        remaining = remaining.saturating_sub(slice);
    }
}

fn discover_nvme_bdfs(sysfs: &dyn SysfsAccess) -> HashSet<String> {
    let mut bdfs = HashSet::new();
    if let Ok(devs) = sysfs.list_dir("sys/class/nvme") {
        for dev in devs {
            if let Ok(addr) = sysfs.read_to_string(&format!("sys/class/nvme/{dev}/address")) {
                let trimmed = addr.trim();
                if !trimmed.is_empty() {
                    bdfs.insert(trimmed.to_string());
                }
            }
        }
    }
    bdfs
}

fn poll_bmc_sel_watermark(
    clock: &dyn Clock,
    store: &IncidentStore,
    last_watermark: &mut Option<(u16, u32)>,
    events: &mut Vec<FaultEvent>,
) {
    let Ok(device) = LinuxIpmiDevice::open_default() else {
        return;
    };
    let deadline = clock
        .now_monotonic_ns()
        .saturating_add(IPMI_SESSION_DEADLINE_MS * 1_000_000);

    let Ok(sel_info_bytes) = device.execute(ReadOnlyIpmiCmd::GetSelInfo, deadline) else {
        return;
    };
    let Ok(sel_info) = decode_sel_info(&sel_info_bytes) else {
        return;
    };
    let current_wm = (sel_info.entries, sel_info.most_recent_add);
    if *last_watermark == Some(current_wm) {
        return;
    }
    let first_poll = last_watermark.is_none();
    *last_watermark = Some(current_wm);
    if first_poll {
        return;
    }

    let iana_mfg_id = device
        .execute(ReadOnlyIpmiCmd::GetDeviceId, deadline)
        .ok()
        .and_then(|b| decode_device_id(&b).ok().map(|d| d.iana_mfg_id));

    let bmc_clock = device
        .execute(ReadOnlyIpmiCmd::GetSelTime, deadline)
        .ok()
        .and_then(|b| decode_sel_time(&b).ok())
        .map(|bmc_now_s| calibrate_bmc_clock(clock.now_realtime_s(), bmc_now_s))
        .unwrap_or(BmcClockInfo {
            bmc_present: true,
            ..BmcClockInfo::default()
        });

    let prev_sel_id = store.read_last_sel_record_id();
    if let Ok(records) = walk_sel_chain(iana_mfg_id, |rec_id| {
        device
            .execute(ReadOnlyIpmiCmd::GetSelEntry { record_id: rec_id }, deadline)
            .map_err(|e| DecodeError::InvalidFormat {
                context: "watch_ipmi_sel",
                detail: e.to_string(),
            })
    }) {
        let new_records: Vec<_> = match prev_sel_id {
            Some(last_id) => records
                .into_iter()
                .filter(|r| r.record_id > last_id)
                .collect(),
            None => records,
        };
        if let Some(max_id) = new_records.iter().map(|r| r.record_id).max() {
            let _ = store.write_last_sel_record_id(max_id);
        }
        events.extend(ipmi_to_fault_events(
            None,
            None,
            &new_records,
            &bmc_clock,
            prev_sel_id,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_os::MockClock;
    use hwbox_proto::ingest::{FRAME_TYPE_MARKER, FRAME_TYPE_TELEMETRY};
    use std::fs;
    use std::sync::atomic::AtomicU64;

    static WATCH_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = WATCH_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-watch-test-{}-{}-{n}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn write_fixture(root: &std::path::Path, rel: &str, bytes: &[u8]) {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(full, bytes).expect("write fixture");
    }

    #[test]
    fn watch_once_writes_start_and_telemetry_without_shutdown_marker() {
        let base = temp_dir("once");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        fs::create_dir_all(sysroot.join("proc/sys/kernel/random")).expect("mkdir");
        fs::write(
            sysroot.join("proc/sys/kernel/random/boot_id"),
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n",
        )
        .expect("write boot_id");
        fs::write(sysroot.join("proc/sys/kernel/hostname"), "node-sim-01\n")
            .expect("write hostname");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            ring_size_bytes: 4096,
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_000_000, 10));
        let stop_flag = Arc::new(AtomicBool::new(false));

        run_watch_with(&cfg, &sysfs, clock, stop_flag, true).expect("watch --once");

        let frames = RingBuffer::read_valid_frames(&state_dir.join("blackbox.ring"))
            .expect("read ring frames");
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].frame_type, FRAME_TYPE_MARKER);
        assert_eq!(frames[0].marker_code, MARKER_WATCH_START);
        assert_eq!(frames[1].frame_type, FRAME_TYPE_TELEMETRY);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn watch_writes_service_stop_marker_on_routine_stop() {
        let base = temp_dir("service-stop");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        fs::create_dir_all(&sysroot).expect("mkdir");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            ring_size_bytes: 4096,
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_000_000, 10));
        let stop_flag = Arc::new(AtomicBool::new(true));

        run_watch_with(&cfg, &sysfs, clock, stop_flag, false).expect("watch routine stop");

        let frames = RingBuffer::read_valid_frames(&state_dir.join("blackbox.ring"))
            .expect("read ring frames");
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].marker_code, MARKER_WATCH_START);
        assert_eq!(frames[1].frame_type, FRAME_TYPE_MARKER);
        assert_eq!(frames[1].marker_code, MARKER_SERVICE_STOP);
        assert_eq!(frames[1].marker_detail_str(), "service-stop");
        assert!(!frames
            .iter()
            .any(|f| f.marker_code == MARKER_SHUTDOWN_SIGNAL));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn watch_writes_shutdown_signal_marker_when_host_shutting_down() {
        let base = temp_dir("host-shutdown");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        write_fixture(
            &sysroot,
            "run/systemd/shutdown/scheduled",
            b"USEC=1700000000000000\nMODE=poweroff\n",
        );

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            ring_size_bytes: 4096,
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_000_000, 10));
        let stop_flag = Arc::new(AtomicBool::new(true));

        run_watch_with(&cfg, &sysfs, clock, stop_flag, false).expect("watch host shutdown");

        let frames = RingBuffer::read_valid_frames(&state_dir.join("blackbox.ring"))
            .expect("read ring frames");
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].marker_code, MARKER_WATCH_START);
        assert_eq!(frames[1].frame_type, FRAME_TYPE_MARKER);
        assert_eq!(frames[1].marker_code, MARKER_SHUTDOWN_SIGNAL);
        assert_eq!(frames[1].marker_detail_str(), "host-shutdown");
        assert!(!frames.iter().any(|f| f.marker_code == MARKER_SERVICE_STOP));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn watch_block_ioerr_delta_freezes_real_disk_and_ignores_removable_virtual() {
        let base = temp_dir("block-delta");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        write_fixture(
            &sysroot,
            "proc/sys/kernel/random/boot_id",
            b"bbbbbbbb-1111-2222-3333-444444444444\n",
        );
        write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-01\n");

        // Real fixed SSD sda (static baseline ioerr_cnt=0x6)
        write_fixture(&sysroot, "sys/block/sda/removable", b"0\n");
        write_fixture(&sysroot, "sys/block/sda/size", b"1000000\n");
        write_fixture(&sysroot, "sys/block/sda/device/type", b"0\n");
        write_fixture(&sysroot, "sys/block/sda/device/ioerr_cnt", b"0x6\n");

        // Removable virtual BMC media sdb (removable=1, size=0, ioerr_cnt=0x3de)
        write_fixture(&sysroot, "sys/block/sdb/removable", b"1\n");
        write_fixture(&sysroot, "sys/block/sdb/size", b"0\n");
        write_fixture(&sysroot, "sys/block/sdb/device/type", b"0\n");
        write_fixture(&sysroot, "sys/block/sdb/device/ioerr_cnt", b"0x3de\n");

        // Optical drive sr0 (type=5)
        write_fixture(&sysroot, "sys/block/sr0/removable", b"1\n");
        write_fixture(&sysroot, "sys/block/sr0/size", b"2048\n");
        write_fixture(&sysroot, "sys/block/sr0/device/type", b"5\n");
        write_fixture(&sysroot, "sys/block/sr0/device/ioerr_cnt", b"0x10\n");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            ring_size_bytes: 4096,
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let mock_clock = Arc::new(MockClock::from_secs(1_700_000_000, 10));
        let stop_flag = AtomicBool::new(false);
        let mut session = WatchSession::start(&cfg, &sysfs, mock_clock.clone()).expect("start");

        // Tick 1 establishes baseline; static ioerr_cnt must NOT emit runtime fault or freeze incident
        let TickOutcome::Completed(ev1) = session
            .step_tick(&sysfs, mock_clock.as_ref(), &stop_flag, false)
            .expect("tick 1")
        else {
            panic!("expected tick 1 completion");
        };
        assert!(
            ev1.is_empty(),
            "baseline tick should emit no block delta: {ev1:?}"
        );
        let store = IncidentStore::new(state_dir.clone(), 50);
        assert!(store.list_incidents().unwrap().is_empty());

        // Tick 2: increment ONLY removable/virtual media sdb & sr0 -> must be ignored completely
        mock_clock.advance_secs(1);
        write_fixture(&sysroot, "sys/block/sdb/device/ioerr_cnt", b"0x3ff\n");
        write_fixture(&sysroot, "sys/block/sr0/device/ioerr_cnt", b"0x20\n");
        let TickOutcome::Completed(ev2) = session
            .step_tick(&sysfs, mock_clock.as_ref(), &stop_flag, false)
            .expect("tick 2")
        else {
            panic!("expected tick 2 completion");
        };
        assert!(
            ev2.is_empty(),
            "removable/virtual deltas must be ignored: {ev2:?}"
        );
        assert!(store.list_incidents().unwrap().is_empty());

        // Tick 3: increment real disk sda ioerr_cnt (0x6 -> 0x9, delta=+3) -> BLOCK_IOERR_INCREMENT + FAULT_PULSE + RuntimeFault freeze!
        mock_clock.advance_secs(1);
        write_fixture(&sysroot, "sys/block/sda/device/ioerr_cnt", b"0x9\n");
        let TickOutcome::Completed(ev3) = session
            .step_tick(&sysfs, mock_clock.as_ref(), &stop_flag, false)
            .expect("tick 3")
        else {
            panic!("expected tick 3 completion");
        };
        assert_eq!(ev3.len(), 1);
        assert_eq!(ev3[0].code, "BLOCK_IOERR_INCREMENT");
        assert_eq!(ev3[0].severity, Severity::Error);
        assert_eq!(ev3[0].details["device"], "sda");
        assert_eq!(ev3[0].details["delta"], 3);

        let frames = RingBuffer::read_valid_frames(&state_dir.join("blackbox.ring"))
            .expect("read ring frames");
        let pulse = frames
            .iter()
            .find(|f| f.frame_type == FRAME_TYPE_FAULT_PULSE)
            .expect("expected FAULT_PULSE on BLOCK_IOERR_INCREMENT");
        assert_eq!(pulse.marker_code, MARKER_RUNTIME_FAULT);
        assert_eq!(pulse.marker_detail_str(), "BLOCK_IOERR_INCREMENT");

        let inc = store
            .load_incident("latest")
            .expect("load frozen runtime incident");
        assert_eq!(inc.kind, IncidentKind::RuntimeFault);
        assert!(inc.events.iter().any(|e| e.code == "BLOCK_IOERR_INCREMENT"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn watch_remote_udp_forwards_signed_packets_respects_decimation_and_prioritizes_faults() {
        use crate::config::RemoteUdpConfig;
        use hwbox_proto::udp::HwboxUdpPacketV1;
        use std::net::UdpSocket;

        let base = temp_dir("remote-udp-watch");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        write_fixture(
            &sysroot,
            "proc/sys/kernel/random/boot_id",
            b"cccccccc-1111-2222-3333-444444444444\n",
        );
        write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-01\n");
        write_fixture(&sysroot, "sys/block/sda/removable", b"0\n");
        write_fixture(&sysroot, "sys/block/sda/size", b"1000000\n");
        write_fixture(&sysroot, "sys/block/sda/device/type", b"0\n");
        write_fixture(&sysroot, "sys/block/sda/device/ioerr_cnt", b"0x1\n");

        let psk = b"watch-remote-udp-secret-key-0123456789";
        let psk_path = base.join("watch.psk");
        fs::write(&psk_path, psk).expect("write psk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&psk_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }

        let rx = UdpSocket::bind("127.0.0.1:0").expect("bind loopback rx");
        rx.set_read_timeout(Some(Duration::from_millis(500)))
            .expect("set read timeout");
        let rx_addr = rx.local_addr().expect("rx addr").to_string();

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            ring_size_bytes: 8192,
            enable_turbostat: false,
            enable_sensors: false,
            remote_udp: RemoteUdpConfig {
                enabled: true,
                targets: vec![rx_addr],
                psk_file: Some(psk_path),
                hostname_override: Some("node-sim-01".to_string()),
                send_every_n_frames: 3,
            },
            ..HwboxConfig::default()
        };

        let sysfs = RealSysfs::with_root(&sysroot);
        let mock_clock = Arc::new(MockClock::from_secs(1_700_000_000, 10));
        let stop_flag = AtomicBool::new(false);
        // Start emits MARKER_WATCH_START -> sent immediately (#1)
        let mut session = WatchSession::start(&cfg, &sysfs, mock_clock.clone()).expect("start");

        // Tick 1: telemetry idx=0 -> sent (#2)
        session
            .step_tick(&sysfs, mock_clock.as_ref(), &stop_flag, false)
            .expect("tick 1");

        // Tick 2: telemetry idx=1 -> skipped, BUT sda ioerr_cnt increments -> FAULT_PULSE sent immediately (#3)
        mock_clock.advance_secs(1);
        write_fixture(&sysroot, "sys/block/sda/device/ioerr_cnt", b"0x5\n");
        session
            .step_tick(&sysfs, mock_clock.as_ref(), &stop_flag, false)
            .expect("tick 2");

        // Tick 3: telemetry idx=2 -> skipped
        mock_clock.advance_secs(1);
        session
            .step_tick(&sysfs, mock_clock.as_ref(), &stop_flag, false)
            .expect("tick 3");

        // Tick 4: telemetry idx=3 -> sent (#4)
        mock_clock.advance_secs(1);
        session
            .step_tick(&sysfs, mock_clock.as_ref(), &stop_flag, false)
            .expect("tick 4");

        // Stop marker -> sent immediately (#5)
        mock_clock.advance_secs(1);
        session
            .emit_stop_marker(&sysfs, mock_clock.as_ref())
            .expect("stop marker");

        let mut received = Vec::new();
        let mut buf = [0u8; 512];
        for _ in 0..5 {
            let (n, _) = rx.recv_from(&mut buf).expect("recv packet");
            let pkt = HwboxUdpPacketV1::decode(&buf[..n], Some(psk), true).expect("decode signed");
            assert_eq!(pkt.hostname, "node-sim-01");
            assert!(pkt.is_authenticated());
            received.push((pkt.frame.frame_type, pkt.frame.marker_code));
        }
        assert_eq!(
            received,
            vec![
                (FRAME_TYPE_MARKER, MARKER_WATCH_START),
                (FRAME_TYPE_TELEMETRY, 0),
                (FRAME_TYPE_FAULT_PULSE, MARKER_RUNTIME_FAULT),
                (FRAME_TYPE_TELEMETRY, 0),
                (FRAME_TYPE_MARKER, MARKER_SERVICE_STOP),
            ]
        );
        // No extra packets buffered
        rx.set_read_timeout(Some(Duration::from_millis(50)))
            .expect("short timeout");
        assert!(rx.recv_from(&mut buf).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn watch_remote_udp_unreachable_or_bad_psk_never_fails_watch() {
        use crate::config::RemoteUdpConfig;
        use std::net::UdpSocket;

        let base = temp_dir("remote-udp-resilience");
        let sysroot = base.join("sysroot");
        write_fixture(
            &sysroot,
            "proc/sys/kernel/random/boot_id",
            b"dddddddd-1111-2222-3333-444444444444\n",
        );
        write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-01\n");
        let sysfs = RealSysfs::with_root(&sysroot);

        // Case 1: RFC 5737 unreachable + unresolvable target never fails local ring recording
        let state1 = base.join("state1");
        let cfg1 = HwboxConfig {
            state_dir: state1.clone(),
            providers_dirs: Vec::new(),
            ring_size_bytes: 4096,
            enable_turbostat: false,
            enable_sensors: false,
            remote_udp: RemoteUdpConfig {
                enabled: true,
                targets: vec![
                    "192.0.2.10:51400".to_string(),
                    "nonexistent.invalid:99999".to_string(),
                ],
                psk_file: None,
                hostname_override: None,
                send_every_n_frames: 1,
            },
            ..HwboxConfig::default()
        };
        let clock1: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_000_000, 10));
        run_watch_with(
            &cfg1,
            &sysfs,
            clock1,
            Arc::new(AtomicBool::new(false)),
            true,
        )
        .expect("watch must succeed even with unreachable targets");
        let frames1 =
            RingBuffer::read_valid_frames(&state1.join("blackbox.ring")).expect("read ring1");
        assert_eq!(frames1.len(), 2);

        // Case 2: Invalid/missing PSK file disables forwarding (sends 0 unsigned packets) without failing watch
        let rx = UdpSocket::bind("127.0.0.1:0").expect("bind rx");
        rx.set_read_timeout(Some(Duration::from_millis(80)))
            .expect("timeout");
        let rx_addr = rx.local_addr().expect("addr").to_string();

        let state2 = base.join("state2");
        let cfg2 = HwboxConfig {
            state_dir: state2.clone(),
            providers_dirs: Vec::new(),
            ring_size_bytes: 4096,
            enable_turbostat: false,
            enable_sensors: false,
            remote_udp: RemoteUdpConfig {
                enabled: true,
                targets: vec![rx_addr],
                psk_file: Some(base.join("does-not-exist.psk")),
                hostname_override: Some("node-sim-01".to_string()),
                send_every_n_frames: 1,
            },
            ..HwboxConfig::default()
        };
        let clock2: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_000_000, 10));
        run_watch_with(
            &cfg2,
            &sysfs,
            clock2,
            Arc::new(AtomicBool::new(false)),
            true,
        )
        .expect("watch must succeed locally when PSK is invalid");
        let frames2 =
            RingBuffer::read_valid_frames(&state2.join("blackbox.ring")).expect("read ring2");
        assert_eq!(frames2.len(), 2);

        let mut buf = [0u8; 512];
        assert!(
            rx.recv_from(&mut buf).is_err(),
            "watch must never downgrade to unsigned packets when psk_file fails to load"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn watch_interrupt_during_slow_dropin_writes_no_fallback_frame_and_emits_service_stop() {
        use crate::config::{DropinFieldMap, DropinProviderConfig};
        use hwbox_proto::ingest::PROVIDER_STATE_FALLBACK;
        use std::time::Instant;

        let base = temp_dir("sigterm-no-fallback");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        let run_dir = base.join("run");
        write_fixture(
            &sysroot,
            "proc/sys/kernel/random/boot_id",
            b"eeeeeeee-1111-2222-3333-444444444444\n",
        );
        write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-01\n");

        #[cfg(windows)]
        let slow_cmd = {
            let sys_root =
                std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            let ping = PathBuf::from(sys_root).join("System32").join("PING.EXE");
            vec![
                ping.to_string_lossy().into_owned(),
                "-n".to_string(),
                "6".to_string(),
                "::1".to_string(),
            ]
        };
        #[cfg(not(windows))]
        let slow_cmd = {
            let sleep_bin = fs::canonicalize("/bin/sleep")
                .or_else(|_| fs::canonicalize("/usr/bin/sleep"))
                .expect("locate sleep");
            vec![sleep_bin.to_string_lossy().into_owned(), "5".to_string()]
        };

        let dropin = DropinProviderConfig {
            name: "slow-probe".into(),
            priority: 10,
            enabled: true,
            command: slow_cmd,
            timeout_ms: 4_000,
            require_root_owned: false,
            map: DropinFieldMap {
                pkg_power_w: Some("/pkg_w".into()),
                ..Default::default()
            },
            ..Default::default()
        };

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            run_dir,
            providers_dirs: Vec::new(),
            ring_size_bytes: 4096,
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_000_000, 10));
        let tm = TelemetryManager::with_dropins(&cfg, vec![dropin], clock.clone());
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_trigger = stop_flag.clone();

        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            stop_trigger.store(true, Ordering::Release);
        });

        let start = Instant::now();
        run_watch_with_manager(&cfg, &sysfs, clock, tm, stop_flag, false)
            .expect("interrupted watch must exit cleanly");
        stopper.join().expect("join stopper");
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "watch interrupt took too long: {:?}",
            start.elapsed()
        );

        let frames = RingBuffer::read_valid_frames(&state_dir.join("blackbox.ring"))
            .expect("read ring frames");
        assert_eq!(
            frames.len(),
            2,
            "expected only start + stop markers: {frames:?}"
        );
        assert_eq!(frames[0].frame_type, FRAME_TYPE_MARKER);
        assert_eq!(frames[0].marker_code, MARKER_WATCH_START);
        assert_eq!(frames[1].frame_type, FRAME_TYPE_MARKER);
        assert_eq!(frames[1].marker_code, MARKER_SERVICE_STOP);
        assert!(
            !frames
                .iter()
                .any(|f| f.provider_state == PROVIDER_STATE_FALLBACK),
            "interrupted watch must NEVER write a fake fallback frame"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn watch_persists_provider_oc_metadata_sidecar_for_boot() {
        use crate::config::{DropinFieldMap, DropinProviderConfig};
        use crate::oc_baseline::lookup_boot_oc_metadata;

        let base = temp_dir("oc-meta-sidecar");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        let run_dir = base.join("run");
        let boot_id = "ffffffff-1111-2222-3333-444444444444";
        write_fixture(
            &sysroot,
            "proc/sys/kernel/random/boot_id",
            format!("{boot_id}\n").as_bytes(),
        );
        write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-01\n");

        let json_path = base.join("sample.json");
        fs::write(
            &json_path,
            r#"{"ok":true,"pkg_w":310.0,"oc_active":true,"vcore_offset_mv":-30,"co_profile":"all-core -30","bclk_mhz":100.0,"fclk_mhz":2100,"ppt_limit_w":450.0}"#,
        )
        .expect("write sample json");

        #[cfg(windows)]
        let print_cmd = {
            let sys_root =
                std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            let cmd = PathBuf::from(sys_root).join("System32").join("cmd.exe");
            vec![
                cmd.to_string_lossy().into_owned(),
                "/C".to_string(),
                "type".to_string(),
                json_path.to_string_lossy().into_owned(),
            ]
        };
        #[cfg(not(windows))]
        let print_cmd = {
            let cat = fs::canonicalize("/bin/cat")
                .or_else(|_| fs::canonicalize("/usr/bin/cat"))
                .expect("locate cat");
            vec![
                cat.to_string_lossy().into_owned(),
                json_path.to_string_lossy().into_owned(),
            ]
        };

        let dropin = DropinProviderConfig {
            name: "oc-probe".into(),
            priority: 10,
            enabled: true,
            command: print_cmd,
            require_root_owned: false,
            ok_pointer: Some("/ok".into()),
            map: DropinFieldMap {
                pkg_power_w: Some("/pkg_w".into()),
                ppt_limit_w: Some("/ppt_limit_w".into()),
                oc_active: Some("/oc_active".into()),
                vcore_offset_mv: Some("/vcore_offset_mv".into()),
                co_profile: Some("/co_profile".into()),
                bclk_mhz: Some("/bclk_mhz".into()),
                fclk_mhz: Some("/fclk_mhz".into()),
                ..Default::default()
            },
            ..Default::default()
        };

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            run_dir,
            providers_dirs: Vec::new(),
            ring_size_bytes: 4096,
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_000_500, 10));
        let tm = TelemetryManager::with_dropins(&cfg, vec![dropin], clock.clone());

        run_watch_with_manager(
            &cfg,
            &sysfs,
            clock,
            tm,
            Arc::new(AtomicBool::new(false)),
            true,
        )
        .expect("watch --once with oc metadata");

        let saved = lookup_boot_oc_metadata(&state_dir, boot_id_hash(boot_id))
            .expect("expected persisted provider_oc_baseline.json entry");
        assert_eq!(saved.oc_active, Some(true));
        assert_eq!(saved.vcore_offset_mv, Some(-30));
        assert_eq!(saved.co_profile.as_deref(), Some("all-core -30"));
        assert_eq!(saved.bclk_mhz, Some(100.0));
        assert_eq!(saved.fclk_mhz, Some(2100));
        assert_eq!(saved.ppt_limit_w, Some(450.0));
        assert_eq!(saved.provider_name.as_deref(), Some("oc-probe"));

        let _ = fs::remove_dir_all(&base);
    }
}
