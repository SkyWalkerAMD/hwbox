#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use hwbox_proto::ingest::{
    FrameError, IngestFrameV1, FRAME_SIZE, MARKER_SHUTDOWN_SIGNAL, PROVIDER_NATIVE,
    PROVIDER_STATE_OK, THROTTLE_PROCHOT, THROTTLE_VRM_ALERT,
};
use hwbox_proto::report::{CollectorState, IncidentReport, RebootCategory, VerdictPriority};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// Deterministic 64-bit xorshift PRNG (zero external dependencies, zero flakiness).
struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0xa076_1d64_78bd_642f
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xff) as u8
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = self.next_u8();
        }
    }
}

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hwbox-ring-fuzz-{}-{tag}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create temp test workspace");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn make_benign_frame(
    seq: u64,
    boot_id: &str,
    mono_ms: u64,
    pkg_mw: u32,
    cpu_mc: i32,
) -> IngestFrameV1 {
    let mono_ns = mono_ms * 1_000_000;
    let mut f = IngestFrameV1::new_telemetry(
        seq,
        boot_id,
        mono_ns,
        1_700_000_000_000_000_000 + (mono_ns as i64),
    );
    f.provider_kind = PROVIDER_NATIVE;
    f.provider_state = PROVIDER_STATE_OK;
    f.set_pkg_power_mw(Some(pkg_mw));
    f.set_cpu_temp_max_mc(Some(cpu_mc));
    f.set_tjmax_mc(Some(100_000));
    f.set_vcore_mv(Some(1_150));
    f.set_throttle_flags(Some(0));
    f
}

fn make_poison_frame(seq: u64, boot_id: &str, mono_s: u64, shutdown: bool) -> IngestFrameV1 {
    let mut f = if shutdown {
        IngestFrameV1::new_marker(
            seq,
            boot_id,
            mono_s * 1_000_000_000,
            1_700_000_000_000_000_000 + (mono_s as i64) * 1_000_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "poison-shutdown",
        )
    } else {
        IngestFrameV1::new_telemetry(
            seq,
            boot_id,
            mono_s * 1_000_000_000,
            1_700_000_000_000_000_000 + (mono_s as i64) * 1_000_000_000,
        )
    };
    f.provider_kind = PROVIDER_NATIVE;
    f.set_pkg_power_mw(Some(999_000));
    f.set_cpu_temp_max_mc(Some(105_000));
    f.set_tjmax_mc(Some(100_000));
    f.set_throttle_flags(Some(THROTTLE_PROCHOT | THROTTLE_VRM_ALERT));
    f
}

fn write_file_with_parents(root: &Path, rel: &str, bytes: &[u8]) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(full, bytes).expect("write fixture file");
}

fn setup_hermetic_sysroot_and_config(
    base: &Path,
    prev_boot: &str,
    curr_boot: &str,
) -> (PathBuf, PathBuf, PathBuf) {
    let sysroot = base.join("sysroot");
    let state_dir = base.join("state");
    let run_dir = base.join("run");
    fs::create_dir_all(&sysroot).expect("mkdir sysroot");
    fs::create_dir_all(&state_dir).expect("mkdir state");
    fs::create_dir_all(&run_dir).expect("mkdir run");

    write_file_with_parents(
        &sysroot,
        "proc/sys/kernel/random/boot_id",
        format!("{curr_boot}\n").as_bytes(),
    );
    write_file_with_parents(&sysroot, "proc/sys/kernel/hostname", b"node-fuzz-01\n");
    write_file_with_parents(&sysroot, "proc/sys/kernel/osrelease", b"6.8.0-fuzz\n");
    fs::write(state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    let cfg_path = base.join("hwbox.toml");
    let state_escaped = state_dir.to_string_lossy().replace('\\', "\\\\");
    let run_escaped = run_dir.to_string_lossy().replace('\\', "\\\\");
    let cfg_toml = format!(
        "state_dir = \"{state_escaped}\"\n\
         run_dir = \"{run_escaped}\"\n\
         providers_dirs = []\n\
         enable_turbostat = false\n\
         enable_sensors = false\n"
    );
    fs::write(&cfg_path, cfg_toml).expect("write hwbox.toml");

    (sysroot, state_dir, cfg_path)
}

fn load_latest_report(state_dir: &Path) -> IncidentReport {
    let incidents_dir = state_dir.join("incidents");
    let mut ids: Vec<String> = fs::read_dir(&incidents_dir)
        .expect("read incidents dir")
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.is_dir() && p.join("report.json").is_file() {
                e.file_name().to_str().map(str::to_string)
            } else {
                None
            }
        })
        .collect();
    ids.sort();
    let latest_id = ids.pop().expect("at least one saved incident");
    let raw = fs::read_to_string(incidents_dir.join(latest_id).join("report.json"))
        .expect("read latest report.json");
    serde_json::from_str(&raw).expect("parse IncidentReport JSON")
}

fn run_hwbox_collect(sysroot: &Path, state_dir: &Path, cfg_path: &Path) -> IncidentReport {
    let output = Command::new(env!("CARGO_BIN_EXE_hwbox"))
        .env("HWBOX_SYSFS_ROOT", sysroot)
        .arg("collect")
        .arg("--config")
        .arg(cfg_path)
        .arg("--state-dir")
        .arg(state_dir)
        .arg("--force")
        .output()
        .expect("execute hwbox collect");

    assert!(
        output.status.success(),
        "hwbox collect failed (status={:?}): stdout={} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    load_latest_report(state_dir)
}

/// Build one deterministic adversarial 256B-aligned ring buffer + optional truncated tail.
/// Returns `(ring_bytes, expected_intact_seqs, expected_peak_pkg_mw, expected_peak_cpu_mc)`.
fn build_adversarial_ring(
    rng: &mut XorShift64,
    prev_boot: &str,
    slot_count: usize,
    append_tail: bool,
) -> (Vec<u8>, Vec<u64>, Option<u32>, Option<i32>) {
    let mut ring = Vec::with_capacity(slot_count * FRAME_SIZE + FRAME_SIZE);
    let mut expected_seqs = Vec::new();
    let mut peak_pkg_mw: Option<u32> = None;
    let mut peak_cpu_mc: Option<i32> = None;
    let mut next_seq = 1u64;

    for slot in 0..slot_count {
        let mono_ms = 1_000_000u64 + (slot as u64) * 200; // Monotonic 200ms cadence: 32 slots = 6.4s <= 10s window.
        match rng.next_usize(6) {
            // Intact valid benign frame (seq > 0)
            0 | 1 => {
                let seq = next_seq;
                next_seq += 1;
                let pkg_mw = 180_000 + (rng.next_usize(120) as u32) * 1_000;
                let cpu_mc = 55_000 + (rng.next_usize(20) as i32) * 1_000;
                let frame = make_benign_frame(seq, prev_boot, mono_ms, pkg_mw, cpu_mc);
                ring.extend_from_slice(&frame.encode());
                expected_seqs.push(seq);
                peak_pkg_mw = Some(peak_pkg_mw.map_or(pkg_mw, |cur| cur.max(pkg_mw)));
                peak_cpu_mc = Some(peak_cpu_mc.map_or(cpu_mc, |cur| cur.max(cpu_mc)));
            }
            // Torn half-write: 128B of seq N + 128B of seq N+1 (with poison metrics!)
            2 => {
                let seq_a = next_seq;
                let seq_b = next_seq + 1;
                next_seq += 2;
                let fa = make_benign_frame(seq_a, prev_boot, mono_ms, 200_000, 60_000).encode();
                let fb = make_poison_frame(seq_b, prev_boot, mono_ms / 1000 + 1, false).encode();
                let mut torn = [0u8; FRAME_SIZE];
                torn[..128].copy_from_slice(&fa[..128]);
                torn[128..].copy_from_slice(&fb[128..]);
                assert!(IngestFrameV1::decode(&torn).is_err());
                ring.extend_from_slice(&torn);
            }
            // Random bit-flips on a valid poison frame
            3 => {
                let seq = next_seq;
                next_seq += 1;
                let orig =
                    make_poison_frame(seq, prev_boot, mono_ms / 1000, slot % 2 == 0).encode();
                let mut mutated = orig;
                let flips = 1 + rng.next_usize(8);
                for _ in 0..flips {
                    let pos = rng.next_usize(FRAME_SIZE);
                    mutated[pos] ^= 1u8 << rng.next_usize(8);
                }
                if mutated == orig {
                    mutated[40] ^= 0x01;
                }
                assert!(IngestFrameV1::decode(&mutated).is_err());
                ring.extend_from_slice(&mutated);
            }
            // All-zero uninitialized slot
            4 => {
                ring.extend_from_slice(&[0u8; FRAME_SIZE]);
            }
            // Valid CRC frame with seq == 0 (ring reader must filter out seq == 0)
            _ => {
                let zero_seq = make_poison_frame(0, prev_boot, mono_ms / 1000, false);
                ring.extend_from_slice(&zero_seq.encode());
            }
        }
    }

    if append_tail {
        let tail_len = 1 + rng.next_usize(FRAME_SIZE - 1);
        let partial_src = make_poison_frame(next_seq, prev_boot, 1_005, true).encode();
        ring.extend_from_slice(&partial_src[..tail_len]);
    }

    expected_seqs.sort_unstable();
    (ring, expected_seqs, peak_pkg_mw, peak_cpu_mc)
}

#[test]
fn ring_fuzz_1000_seeded_iterations_decode_recovers_only_intact_frames() {
    let mut rng = XorShift64::new(0x1337_beef_c0de_2026);
    let boot_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    let mut total_intact_recovered = 0usize;
    let mut total_slots_scanned = 0usize;

    for iter in 0..1_000usize {
        let slot_count = 4 + rng.next_usize(29); // 4..=32 slots
        let append_tail = iter % 2 == 0;
        let (ring_bytes, expected_seqs, _, _) =
            build_adversarial_ring(&mut rng, boot_id, slot_count, append_tail);

        // Scan 256B-aligned slots mirroring RingBuffer::read_valid_frames semantics.
        let mut recovered_seqs = Vec::new();
        let chunks = ring_bytes.chunks_exact(FRAME_SIZE);
        let tail = chunks.remainder();
        for chunk in chunks {
            total_slots_scanned += 1;
            if let Ok(frame) = IngestFrameV1::decode(chunk) {
                if frame.seq > 0 {
                    recovered_seqs.push(frame.seq);
                    assert_eq!(frame.throttle_flags_opt(), Some(0));
                }
            }
        }
        if !tail.is_empty() {
            assert_eq!(
                IngestFrameV1::decode(tail).unwrap_err(),
                FrameError::InvalidLength {
                    expected: FRAME_SIZE,
                    actual: tail.len(),
                }
            );
        }

        recovered_seqs.sort_unstable();
        assert_eq!(
            recovered_seqs, expected_seqs,
            "iteration {iter}: recovered frame seqs diverged from exact intact set"
        );
        total_intact_recovered += recovered_seqs.len();
    }

    assert!(total_slots_scanned > 10_000);
    assert!(total_intact_recovered > 2_000);
}

#[test]
fn hwbox_collect_real_binary_recovers_only_intact_ring_frames_across_seeded_cases() {
    let mut rng = XorShift64::new(0x7777_4242_cafe_babe);
    let ws = TempWorkspace::new("collect-seeded");
    let prev_boot = "11111111-2222-3333-4444-555555555555";
    let curr_boot = "66666666-7777-8888-9999-aaaaaaaaaaaa";
    let (sysroot, state_dir, cfg_path) =
        setup_hermetic_sysroot_and_config(ws.path(), prev_boot, curr_boot);

    for iter in 0..32usize {
        let slot_count = 6 + rng.next_usize(26);
        let append_tail = iter % 3 != 0;
        let (ring_bytes, expected_seqs, peak_pkg_mw, peak_cpu_mc) =
            build_adversarial_ring(&mut rng, prev_boot, slot_count, append_tail);

        // Reset last_boot_id so every collect invocation observes a boot transition from prev_boot -> curr_boot.
        fs::write(state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("reset last_boot_id");
        fs::write(state_dir.join("blackbox.ring"), &ring_bytes).expect("write blackbox.ring");
        let report = run_hwbox_collect(&sysroot, &state_dir, &cfg_path);

        let ring_status = report
            .collectors_status
            .iter()
            .find(|c| c.name == "blackbox_ring")
            .expect("blackbox_ring collector status present");
        assert_eq!(ring_status.status, CollectorState::Ok);
        assert_eq!(
            ring_status.detail.as_deref(),
            Some(
                format!(
                    "{} valid frames ({} matched boot)",
                    expected_seqs.len(),
                    expected_seqs.len()
                )
                .as_str()
            ),
            "iter {iter}: hwbox collect valid frame count mismatch"
        );

        // Poison frames (PROCHOT / VRM / SHUTDOWN_SIGNAL) were torn, flipped, or seq==0,
        // so verdict MUST remain P4 SilentHardReset with zero throttle flags!
        assert_eq!(
            report.verdict.priority,
            VerdictPriority::P4,
            "iter {iter}: corrupted/torn poison frame leaked into verdict: {:?}",
            report.verdict
        );
        assert_eq!(report.verdict.category, RebootCategory::SilentHardReset);

        let summary = report
            .silent_reset_summary
            .as_ref()
            .expect("P4 silent_reset_summary present");
        assert_eq!(summary.window_frames_10s, expected_seqs.len());
        assert_eq!(summary.throttle_flags_seen, 0);
        assert_eq!(
            summary.peak_pkg_power_w,
            peak_pkg_mw.map(|mw| f64::from(mw) / 1000.0)
        );
        assert_eq!(
            summary.peak_cpu_temp_c,
            peak_cpu_mc.map(|mc| f64::from(mc) / 1000.0)
        );
    }
}

#[test]
fn hwbox_collect_real_binary_handles_degenerate_and_multichunk_ring_files() {
    let ws = TempWorkspace::new("collect-edge");
    let prev_boot = "aaaa1111-2222-3333-4444-555555555555";
    let curr_boot = "bbbb1111-2222-3333-4444-555555555555";
    let (sysroot, state_dir, cfg_path) =
        setup_hermetic_sysroot_and_config(ws.path(), prev_boot, curr_boot);

    // 1. Degenerate ring sizes: 0B, 1B, 127B, 128B (exact half-write), 255B, 4KiB zeros.
    let valid_raw = make_benign_frame(1, prev_boot, 100, 200_000, 60_000).encode();
    let degenerate_cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty_0b", Vec::new()),
        ("tiny_1b", vec![0x48]),
        ("short_127b", valid_raw[..127].to_vec()),
        ("half_128b", valid_raw[..128].to_vec()),
        ("almost_255b", valid_raw[..255].to_vec()),
        ("zeros_4kib", vec![0u8; 4096]),
    ];

    for (label, bytes) in degenerate_cases {
        fs::write(state_dir.join("blackbox.ring"), &bytes).expect("write degenerate ring");
        let report = run_hwbox_collect(&sysroot, &state_dir, &cfg_path);
        let ring_status = report
            .collectors_status
            .iter()
            .find(|c| c.name == "blackbox_ring")
            .expect("blackbox_ring status");
        assert_eq!(ring_status.status, CollectorState::Ok, "case {label}");
        assert_eq!(
            ring_status.detail.as_deref(),
            Some("0 valid frames (0 matched boot)"),
            "case {label} should recover 0 valid frames"
        );
    }

    // 2. Pure random 8 KiB + 77B tail: must exit 0 with zero panics.
    let mut rng = XorShift64::new(0xdead_beef_9999_0001);
    let mut garbage = vec![0u8; 8192 + 77];
    rng.fill_bytes(&mut garbage);
    fs::write(state_dir.join("blackbox.ring"), &garbage).expect("write garbage ring");
    let rand_report = run_hwbox_collect(&sysroot, &state_dir, &cfg_path);
    assert!(rand_report
        .collectors_status
        .iter()
        .any(|c| c.name == "blackbox_ring" && c.status == CollectorState::Ok));

    // 3. Multi-chunk (> 64 KiB read buffer = 256 slots) ring with 270 slots + 129B tail.
    let (large_ring, expected_seqs, _, _) = build_adversarial_ring(&mut rng, prev_boot, 270, true);
    assert!(large_ring.len() > FRAME_SIZE * 256);
    fs::write(state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("reset last_boot_id");
    fs::write(state_dir.join("blackbox.ring"), &large_ring).expect("write multichunk ring");
    let large_report = run_hwbox_collect(&sysroot, &state_dir, &cfg_path);
    let ring_status = large_report
        .collectors_status
        .iter()
        .find(|c| c.name == "blackbox_ring")
        .expect("blackbox_ring status");
    assert_eq!(ring_status.status, CollectorState::Ok);
    assert_eq!(
        ring_status.detail.as_deref(),
        Some(
            format!(
                "{} valid frames ({} matched boot)",
                expected_seqs.len(),
                expected_seqs.len()
            )
            .as_str()
        )
    );
}
