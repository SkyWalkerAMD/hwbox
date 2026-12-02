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
use hwbox_decode::pcie_aer::PcieAerMonitorState;
use hwbox_decode::timeline::{build_correlations, build_timeline};
use hwbox_os::ipmi_ioctl::{LinuxIpmiDevice, IPMI_SESSION_DEADLINE_MS};
use hwbox_os::kmsg_reader::KmsgReader;
use hwbox_os::pstore_kdump::probe_thermal_throttle;
use hwbox_os::sysfs::RealSysfs;
use hwbox_os::{Clock, IpmiTransport, ReadOnlyIpmiCmd, SysfsAccess, SystemClock};
use hwbox_proto::fault::{CorrelationKey, FaultEvent, Severity, Subsystem};
use hwbox_proto::ingest::{
    IngestFrameV1, FRAME_TYPE_FAULT_PULSE, MARKER_RUNTIME_FAULT, MARKER_SHUTDOWN_SIGNAL,
    MARKER_WATCH_START,
};
use hwbox_proto::report::{
    BmcClockInfo, CollectorState, CollectorStatus, IncidentKind, IncidentReport,
    REPORT_SCHEMA_VERSION,
};
use serde_json::json;

use crate::blackbox::ring::RingBuffer;
use crate::blackbox::udp::UdpMirror;
use crate::commands::collect::{
    collect_edac_samples, collect_nvme_and_block, collect_pcie_samples, read_boot_id,
    read_host_summary, read_smbios_dimms,
};
use crate::config::HwboxConfig;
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

pub fn run_watch_with(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: Arc<dyn Clock>,
    stop_flag: Arc<AtomicBool>,
    once: bool,
) -> Result<(), String> {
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
    let mut tm = TelemetryManager::new(cfg, clock.clone());
    let mut edac_state = EdacMonitorState::default();
    let mut aer_state = PcieAerMonitorState::default();
    let mut prev_thermal: BTreeMap<String, u64> = BTreeMap::new();
    let mut last_sel_watermark: Option<(u16, u32)> = None;
    let mut last_sel_check_ns: Option<u64> = None;
    let mut last_nvme_check_ns: Option<u64> = None;

    let boot_id = read_boot_id(sysfs, clock.as_ref());
    let host = read_host_summary(sysfs);
    let dimms = read_smbios_dimms(sysfs);
    let nvme_bdfs = discover_nvme_bdfs(sysfs);

    let mut kmsg_reader = if !sysfs.is_custom_root() {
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
    emit_frame(&mut ring, mirror.as_ref(), &start_frame)?;

    loop {
        if is_stopped(&stop_flag) {
            break;
        }

        let mono_ns = clock.now_monotonic_ns();
        let wall_ns = clock.now_realtime_ns();
        let wall_s = clock.now_realtime_s();

        let mut frame = IngestFrameV1::new_telemetry(ring.next_seq(), &boot_id, mono_ns, wall_ns);
        let _provider = tm.sample_into_frame(&mut frame, sysfs);

        let mut tick_events: Vec<FaultEvent> = Vec::new();
        let mut nvme_trigger = false;

        // EDAC delta check
        let edac_samples = collect_edac_samples(sysfs);
        if !edac_samples.is_empty() {
            let ce_sum: u64 = edac_samples.iter().map(|s| s.ce_count).sum();
            let ue_sum: u64 = edac_samples.iter().map(|s| s.ue_count).sum();
            frame.set_edac_ce_total(Some(ce_sum));
            frame.set_edac_ue_total(Some(ue_sum));
            tick_events.extend(edac_state.update(mono_ns, &edac_samples, &dimms));
        }

        // PCIe AER delta check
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
            let aer_events = aer_state.update(mono_ns, &aer_samples);
            for ev in &aer_events {
                if ev.correlation_keys.iter().any(|k| match k {
                    CorrelationKey::PcieBdf(bdf) => nvme_bdfs.contains(bdf),
                    _ => false,
                }) {
                    nvme_trigger = true;
                }
            }
            tick_events.extend(aer_events);
        }

        // Non-blocking /dev/kmsg poll (Linux)
        if let Some(ref mut reader) = kmsg_reader {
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
            if let Some(&prev) = prev_thermal.get(&path) {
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
            prev_thermal.insert(path, val);
        }

        // Every 60s: check BMC SEL GetSelInfo watermark
        let due_sel = match last_sel_check_ns {
            None => !once,
            Some(prev) => mono_ns.saturating_sub(prev) >= SEL_POLL_INTERVAL_NS,
        };
        if due_sel && !sysfs.is_custom_root() {
            last_sel_check_ns = Some(mono_ns);
            poll_bmc_sel_watermark(
                clock.as_ref(),
                &store,
                &mut last_sel_watermark,
                &mut tick_events,
            );
        }

        // Every 5m OR immediately on NVMe kmsg / same-BDF AER trigger: poll NVMe
        let due_nvme = nvme_trigger
            || match last_nvme_check_ns {
                None => false,
                Some(prev) => mono_ns.saturating_sub(prev) >= NVME_POLL_INTERVAL_NS,
            };
        if due_nvme {
            last_nvme_check_ns = Some(mono_ns);
            let mut tmp_raw = Vec::new();
            let mut tmp_status = Vec::new();
            collect_nvme_and_block(sysfs, &mut tick_events, &mut tmp_raw, &mut tmp_status);
        } else if last_nvme_check_ns.is_none() {
            last_nvme_check_ns = Some(mono_ns);
        }

        // Write sampled telemetry frame to blackbox ring + optional UDP mirror.
        emit_frame(&mut ring, mirror.as_ref(), &frame)?;

        // Check for immediate runtime fault pulse & immutable incident freeze.
        let trigger_code = tick_events
            .iter()
            .find(|ev| is_runtime_fault_trigger(ev))
            .map(|ev| ev.code.clone());
        if let Some(trigger_code) = trigger_code {
            let mut pulse = IngestFrameV1::new_marker(
                ring.next_seq(),
                &boot_id,
                clock.now_monotonic_ns(),
                clock.now_realtime_ns(),
                MARKER_RUNTIME_FAULT,
                &trigger_code,
            );
            pulse.frame_type = FRAME_TYPE_FAULT_PULSE;
            emit_frame(&mut ring, mirror.as_ref(), &pulse)?;

            let recent_frames = RingBuffer::read_valid_frames(&ring_path).unwrap_or_default();
            let correlations = build_correlations(&tick_events, &dimms);
            let timeline = build_timeline(&tick_events);
            let class_out = classify_incident(&ClassificationInput {
                kind: IncidentKind::RuntimeFault,
                events: &tick_events,
                blackbox_frames: &recent_frames,
                prev_boot_id: Some(&boot_id),
                current_boot_id: &boot_id,
                boot_changed: false,
            });

            let created_at_s = clock.now_realtime_s();
            let incident_id = store.allocate_incident_id(created_at_s, &boot_id);
            let report = IncidentReport {
                schema_version: REPORT_SCHEMA_VERSION,
                incident_id,
                kind: IncidentKind::RuntimeFault,
                created_at_s,
                boot_id: boot_id.clone(),
                prev_boot_id: Some(boot_id.clone()),
                host: host.clone(),
                verdict: class_out.verdict,
                bmc_clock: BmcClockInfo::default(),
                silent_reset_summary: class_out.silent_reset_summary,
                baseline_snapshot: None,
                correlations,
                timeline,
                events: tick_events,
                collectors_status: vec![CollectorStatus {
                    name: "watch_runtime".to_string(),
                    status: CollectorState::Ok,
                    detail: Some(format!("triggered by {trigger_code}")),
                }],
            };

            if let Err(e) = store.save_incident(&report, &[]) {
                eprintln!("warning: failed to persist runtime fault incident: {e}");
            }
        }

        if once {
            break;
        }

        sleep_interruptible(cfg.watch_interval_ms, &stop_flag);
    }

    // Write MARKER_SHUTDOWN_SIGNAL strictly when a shutdown signal triggered termination.
    if is_stopped(&stop_flag) {
        let stop_frame = IngestFrameV1::new_marker(
            ring.next_seq(),
            &boot_id,
            clock.now_monotonic_ns(),
            clock.now_realtime_ns(),
            MARKER_SHUTDOWN_SIGNAL,
            "shutdown_signal",
        );
        emit_frame(&mut ring, mirror.as_ref(), &stop_frame)?;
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
            "EDAC_CE_STORM" | "PCIE_AER_FATAL" | "PCIE_AER_NONFATAL"
        )
}

fn emit_frame(
    ring: &mut RingBuffer,
    mirror: Option<&UdpMirror>,
    frame: &IngestFrameV1,
) -> Result<(), String> {
    ring.write_frame(frame)?;
    if let Some(m) = mirror {
        let _ = m.send_frame(frame);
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
    fn watch_writes_shutdown_signal_marker_when_stopped() {
        let base = temp_dir("shutdown");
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

        run_watch_with(&cfg, &sysfs, clock, stop_flag, false).expect("watch shutdown");

        let frames = RingBuffer::read_valid_frames(&state_dir.join("blackbox.ring"))
            .expect("read ring frames");
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].marker_code, MARKER_WATCH_START);
        assert_eq!(frames[1].frame_type, FRAME_TYPE_MARKER);
        assert_eq!(frames[1].marker_code, MARKER_SHUTDOWN_SIGNAL);

        let _ = fs::remove_dir_all(&base);
    }
}
