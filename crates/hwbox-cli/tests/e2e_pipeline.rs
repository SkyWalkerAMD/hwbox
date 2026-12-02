#![forbid(unsafe_code)]
//! Full-pipeline hardwareless end-to-end integration tests invoking the real `hwbox` CLI binary.

use std::fs;
use std::io::{Read, Write};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use flate2::read::{GzDecoder, ZlibDecoder};
use flate2::write::ZlibEncoder;
use flate2::Compression;
use hwbox_decode::cper::GUID_PLATFORM_MEMORY;
use hwbox_decode::wtmp::{UTMP_RECORD_SIZE, UT_BOOT_TIME, UT_RUN_LVL};
use hwbox_os::fs_atomic::write_file_atomic;
use hwbox_proto::ingest::{
    IngestFrameV1, FRAME_MAGIC, FRAME_SIZE, FRAME_TYPE_FAULT_PULSE, FRAME_TYPE_MARKER,
    FRAME_TYPE_TELEMETRY, MARKER_RUNTIME_FAULT, MARKER_SHUTDOWN_SIGNAL, MARKER_WATCH_START,
    PRESENCE_CPU_TEMP, PRESENCE_DRAM_POWER, PRESENCE_PKG_POWER, PRESENCE_VRM_TEMP,
    PROVIDER_EXEC_JSON, PROVIDER_NATIVE, PROVIDER_STATE_FALLBACK, PROVIDER_STATE_OK,
    THROTTLE_PROCHOT, THROTTLE_PSU_REDUNDANCY_LOST, THROTTLE_THERMAL,
};
use serde_json::Value;

static E2E_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn hwbox_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hwbox")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn toml_quote(path: &Path) -> String {
    serde_json::to_string(&path.to_string_lossy().into_owned()).expect("quote path for toml")
}

struct TestEnv {
    root: PathBuf,
    sysroot: PathBuf,
    state_dir: PathBuf,
    run_dir: PathBuf,
    providers_dir: PathBuf,
    config_path: PathBuf,
}

impl TestEnv {
    fn new(tag: &str) -> Self {
        let seq = E2E_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("hwbox-e2e-{}-{tag}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sysroot = root.join("sysroot");
        let state_dir = root.join("state");
        let run_dir = root.join("run");
        let providers_dir = root.join("providers.d");
        let config_path = root.join("hwbox.toml");

        fs::create_dir_all(&sysroot).expect("create sysroot");
        fs::create_dir_all(&state_dir).expect("create state_dir");
        fs::create_dir_all(&run_dir).expect("create run_dir");
        fs::create_dir_all(&providers_dir).expect("create providers_dir");

        let env = Self {
            root,
            sysroot,
            state_dir,
            run_dir,
            providers_dir,
            config_path,
        };
        env.write_config(&[], None, 50);
        env
    }

    fn write_config(
        &self,
        providers_dirs: &[&Path],
        udp_mirror: Option<&str>,
        watch_interval_ms: u64,
    ) {
        let dirs_toml: Vec<String> = providers_dirs.iter().map(|p| toml_quote(p)).collect();
        let mut toml_text = format!(
            "state_dir = {}\n\
             run_dir = {}\n\
             providers_dirs = [{}]\n\
             retention_max_incidents = 50\n\
             ring_size_bytes = 65536\n\
             watch_interval_ms = {watch_interval_ms}\n\
             ingest_stale_timeout_ms = 3000\n\
             enable_turbostat = false\n\
             enable_sensors = false\n",
            toml_quote(&self.state_dir),
            toml_quote(&self.run_dir),
            dirs_toml.join(", "),
        );
        if let Some(target) = udp_mirror {
            let quoted = serde_json::to_string(target).expect("quote udp_mirror");
            toml_text.push_str(&format!("udp_mirror = {quoted}\n"));
        }
        fs::write(&self.config_path, toml_text).expect("write hwbox.toml");
    }

    fn write_sysfs(&self, rel: &str, bytes: &[u8]) {
        let full = self.sysroot.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create sysfs parent");
        }
        fs::write(&full, bytes).expect("write sysfs fixture");
    }

    fn write_base_host(&self, boot_id: &str, hostname: &str) {
        self.write_sysfs(
            "proc/sys/kernel/random/boot_id",
            format!("{boot_id}\n").as_bytes(),
        );
        self.write_sysfs(
            "proc/sys/kernel/hostname",
            format!("{hostname}\n").as_bytes(),
        );
        self.write_sysfs("proc/sys/kernel/osrelease", b"6.8.0-sim\n");
    }

    fn run_hwbox(&self, args: &[&str]) -> Output {
        Command::new(hwbox_bin())
            .args(args)
            .env("HWBOX_SYSFS_ROOT", &self.sysroot)
            .output()
            .expect("spawn hwbox binary")
    }

    fn run_collect_force(&self) -> Output {
        let cfg = self.config_path.to_string_lossy().into_owned();
        let state = self.state_dir.to_string_lossy().into_owned();
        let out = self.run_hwbox(&[
            "collect",
            "--force",
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(
            out.status.success(),
            "hwbox collect --force failed: status={:?}\nstdout={}\nstderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn write_ring(&self, frames: &[IngestFrameV1], total_slots: usize) {
        let slots = total_slots.max(frames.len().max(1));
        let mut buf = vec![0u8; slots * FRAME_SIZE];
        for f in frames {
            let slot = (f.seq % (slots as u64)) as usize;
            let off = slot * FRAME_SIZE;
            buf[off..off + FRAME_SIZE].copy_from_slice(&f.encode());
        }
        fs::write(self.state_dir.join("blackbox.ring"), &buf).expect("write blackbox.ring");
    }

    fn list_incident_dirs(&self) -> Vec<PathBuf> {
        let incidents_root = self.state_dir.join("incidents");
        let Ok(entries) = fs::read_dir(&incidents_root) else {
            return Vec::new();
        };
        let mut dirs: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir() && p.join("report.json").is_file())
            .collect();
        dirs.sort();
        dirs
    }

    fn load_latest_report(&self) -> (PathBuf, Value) {
        let dirs = self.list_incident_dirs();
        let latest = dirs
            .last()
            .expect("expected at least one incident directory")
            .clone();
        let raw = fs::read_to_string(latest.join("report.json")).expect("read report.json");
        let val: Value = serde_json::from_str(&raw).expect("parse report.json");
        (latest, val)
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.0.as_mut().and_then(|c| c.try_wait().ok().flatten())
    }

    fn wait_with_timeout(&mut self, timeout: Duration) -> std::process::ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.try_wait() {
                self.0 = None;
                return status;
            }
            if Instant::now() >= deadline {
                if let Some(mut c) = self.0.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
                panic!("child process timed out after {timeout:?}");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn read_ring_frames(path: &Path) -> Vec<IngestFrameV1> {
    let bytes = fs::read(path).expect("read ring file");
    let mut frames = Vec::new();
    for chunk in bytes.chunks_exact(FRAME_SIZE) {
        if let Ok(frame) = IngestFrameV1::decode(chunk) {
            if frame.seq > 0 {
                frames.push(frame);
            }
        }
    }
    frames.sort_by_key(|f| f.seq);
    frames
}

fn make_utmp_record(
    ut_type: i16,
    ut_pid: i32,
    ut_line: &str,
    ut_user: &str,
    ut_host: &str,
    tv_sec: i32,
) -> [u8; UTMP_RECORD_SIZE] {
    let mut buf = [0u8; UTMP_RECORD_SIZE];
    buf[0..2].copy_from_slice(&ut_type.to_le_bytes());
    buf[4..8].copy_from_slice(&ut_pid.to_le_bytes());
    let line_b = ut_line.as_bytes();
    buf[8..8 + line_b.len().min(32)].copy_from_slice(&line_b[..line_b.len().min(32)]);
    let user_b = ut_user.as_bytes();
    buf[44..44 + user_b.len().min(32)].copy_from_slice(&user_b[..user_b.len().min(32)]);
    let host_b = ut_host.as_bytes();
    buf[76..76 + host_b.len().min(256)].copy_from_slice(&host_b[..host_b.len().min(256)]);
    buf[340..344].copy_from_slice(&tv_sec.to_le_bytes());
    buf
}

#[allow(clippy::too_many_arguments)]
fn build_smbios_dmi_with_dimm(
    handle: u16,
    size_mb_ext: u32,
    speed_mts: u16,
    cfg_speed_mts: u16,
    device_locator: &str,
    bank_locator: &str,
    manufacturer: &str,
    serial: &str,
    part_number: &str,
) -> Vec<u8> {
    let mut out = vec![0u8; 34];
    out[0] = 17; // Type 17 Memory Device
    out[1] = 34; // Formatted length
    out[2..4].copy_from_slice(&handle.to_le_bytes());
    out[12..14].copy_from_slice(&0x7FFFu16.to_le_bytes()); // Use extended size field
    out[16] = 1; // device_locator
    out[17] = 2; // bank_locator
    out[21..23].copy_from_slice(&speed_mts.to_le_bytes());
    out[23] = 3; // manufacturer
    out[24] = 4; // serial
    out[26] = 5; // part_number
    out[28..32].copy_from_slice(&size_mb_ext.to_le_bytes());
    out[32..34].copy_from_slice(&cfg_speed_mts.to_le_bytes());

    for s in [
        device_locator,
        bank_locator,
        manufacturer,
        serial,
        part_number,
    ] {
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    }
    out.push(0);

    // Type 127 End-of-Table structure
    out.extend_from_slice(&[127, 4, 0xFE, 0x00, 0x00, 0x00]);
    out
}

fn guid_to_mixed_endian_bytes(guid: &str) -> [u8; 16] {
    let parts: Vec<&str> = guid.split('-').collect();
    assert_eq!(parts.len(), 5, "invalid GUID: {guid}");
    let d1 = u32::from_str_radix(parts[0], 16).expect("guid d1");
    let d2 = u16::from_str_radix(parts[1], 16).expect("guid d2");
    let d3 = u16::from_str_radix(parts[2], 16).expect("guid d3");
    let d4_hi = u16::from_str_radix(parts[3], 16).expect("guid d4_hi");
    let d4_lo = u64::from_str_radix(parts[4], 16).expect("guid d4_lo");

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    out[8..10].copy_from_slice(&d4_hi.to_be_bytes());
    let lo_be = d4_lo.to_be_bytes();
    out[10..16].copy_from_slice(&lo_be[2..8]);
    out
}

fn build_bert_header(region_len: u32) -> Vec<u8> {
    let mut bert = vec![0u8; 48];
    bert[0..4].copy_from_slice(b"BERT");
    bert[4..8].copy_from_slice(&48u32.to_le_bytes());
    bert[36..40].copy_from_slice(&region_len.to_le_bytes());
    bert[40..48].copy_from_slice(&0x0000_0000_7F00_0000u64.to_le_bytes());
    let sum = bert.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    bert[9] = 0u8.wrapping_sub(sum);
    bert
}

fn build_cper_platform_memory_block(module_handle: u16, fatal: bool) -> Vec<u8> {
    let mut payload = vec![0u8; 80];
    // UEFI 2.10 Table N.30 / Linux cper_sec_mem_err (80B):
    // card_handle@76..78 (bit 16), module_handle@78..80 (bit 17).
    let val_bits: u64 = (1 << 0) | (1 << 1) | (1 << 3) | (1 << 14) | (1 << 16) | (1 << 17);
    payload[0..8].copy_from_slice(&val_bits.to_le_bytes());
    payload[8..16].copy_from_slice(&0x0000_0400u64.to_le_bytes()); // error_status
    payload[16..24].copy_from_slice(&0x0000_0001_2340_0000u64.to_le_bytes()); // phys_addr
    payload[32..34].copy_from_slice(&0u16.to_le_bytes()); // node 0
    payload[72] = if fatal { 3 } else { 2 }; // Multi-bit ECC vs Single-bit ECC
    payload[76..78].copy_from_slice(&0x0001u16.to_le_bytes()); // card_handle (Type 16)
    payload[78..80].copy_from_slice(&module_handle.to_le_bytes()); // module_handle (Type 17)

    let mut entry = Vec::with_capacity(72 + payload.len());
    entry.extend_from_slice(&guid_to_mixed_endian_bytes(GUID_PLATFORM_MEMORY));
    let sev: u32 = if fatal { 1 } else { 2 };
    entry.extend_from_slice(&sev.to_le_bytes());
    entry.extend_from_slice(&0x0300u16.to_le_bytes()); // rev 3 (72B header)
    entry.push(0x02); // fru_text valid
    entry.push(0x01); // primary flag
    entry.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    entry.extend_from_slice(&[0u8; 16]); // fru_id
    let mut fru_text = [0u8; 20];
    fru_text[..7].copy_from_slice(b"DIMM_A1");
    entry.extend_from_slice(&fru_text);
    entry.extend_from_slice(&[0x00, 0x00, 0x12, 0x00, 0x02, 0x12, 0x26, 0x20]); // BCD timestamp
    entry.extend_from_slice(&payload);

    let mut block = Vec::with_capacity(20 + entry.len());
    let block_status: u32 = (if fatal { 0x01 } else { 0x02 }) | (1 << 4);
    block.extend_from_slice(&block_status.to_le_bytes());
    block.extend_from_slice(&0u32.to_le_bytes()); // raw_data_offset
    block.extend_from_slice(&0u32.to_le_bytes()); // raw_data_length
    block.extend_from_slice(&(entry.len() as u32).to_le_bytes());
    block.extend_from_slice(&sev.to_le_bytes());
    block.extend_from_slice(&entry);
    block
}

fn build_nvme_identify(elpe: u8) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    buf[262] = elpe;
    buf
}

fn build_nvme_smart(
    critical_warning: u8,
    temp_c: i32,
    avail_spare: u8,
    pct_used: u8,
    media_errors: u128,
    num_err_log_entries: u128,
) -> Vec<u8> {
    let mut buf = vec![0u8; 512];
    buf[0] = critical_warning;
    let temp_k = (temp_c + 273) as u16;
    buf[1..3].copy_from_slice(&temp_k.to_le_bytes());
    buf[3] = avail_spare;
    buf[5] = pct_used;
    buf[160..176].copy_from_slice(&media_errors.to_le_bytes());
    buf[176..192].copy_from_slice(&num_err_log_entries.to_le_bytes());
    buf
}

fn build_nvme_error_log(
    error_count: u64,
    sqid: u16,
    cmdid: u16,
    sct: u8,
    sc: u8,
    lba: u64,
    nsid: u32,
) -> Vec<u8> {
    let mut buf = vec![0u8; 64];
    buf[0..8].copy_from_slice(&error_count.to_le_bytes());
    buf[8..10].copy_from_slice(&sqid.to_le_bytes());
    buf[10..12].copy_from_slice(&cmdid.to_le_bytes());
    let status_field: u16 = (((u16::from(sct) << 8) | u16::from(sc)) << 1) | 1;
    buf[12..14].copy_from_slice(&status_field.to_le_bytes());
    buf[16..24].copy_from_slice(&lba.to_le_bytes());
    buf[24..28].copy_from_slice(&nsid.to_le_bytes());
    buf
}

fn zlib_compress(input: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(input).expect("zlib write");
    enc.finish().expect("zlib finish")
}

fn locate_real_python_exe() -> PathBuf {
    static REAL_PYTHON: OnceLock<PathBuf> = OnceLock::new();
    REAL_PYTHON
        .get_or_init(|| {
            for candidate in ["python3", "python"] {
                let Ok(out) = Command::new(candidate)
                    .args([
                        "-c",
                        "import os, sys; print(os.path.realpath(sys.executable))",
                    ])
                    .output()
                else {
                    continue;
                };
                if !out.status.success() {
                    continue;
                }
                let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if raw.is_empty() {
                    continue;
                }
                let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
                let path = PathBuf::from(stripped);
                if let Ok(meta) = fs::symlink_metadata(&path) {
                    if path.is_absolute()
                        && meta.file_type().is_file()
                        && !meta.file_type().is_symlink()
                    {
                        return path;
                    }
                }
            }
            panic!("unable to locate a canonical regular-file python executable on PATH");
        })
        .clone()
}

#[derive(Clone, Copy)]
enum SchemaRunner {
    Python(&'static str),
    Uv,
}

fn detect_schema_runner() -> SchemaRunner {
    static RUNNER: OnceLock<SchemaRunner> = OnceLock::new();
    *RUNNER.get_or_init(|| {
        for py in ["python3", "python"] {
            if let Ok(st) = Command::new(py)
                .args(["-c", "import jsonschema"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
            {
                if st.success() {
                    return SchemaRunner::Python(py);
                }
            }
        }
        if let Ok(st) = Command::new("uv")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            if st.success() {
                return SchemaRunner::Uv;
            }
        }
        panic!(
            "Draft-07 schema validation requires either python(3) with 'jsonschema' or 'uv' on PATH"
        );
    })
}

fn assert_matches_draft7_schema(schema_rel: &str, json_path: &Path) {
    let root = repo_root();
    let script = root.join("tests").join("validate_schemas.py");
    let schema = root.join(schema_rel);

    let out = match detect_schema_runner() {
        SchemaRunner::Python(py) => Command::new(py)
            .arg(&script)
            .arg("--schema")
            .arg(&schema)
            .arg(json_path)
            .output()
            .expect("invoke python validate_schemas.py"),
        SchemaRunner::Uv => Command::new("uv")
            .args(["run", "--with", "jsonschema", "python"])
            .arg(&script)
            .arg("--schema")
            .arg(&schema)
            .arg(json_path)
            .output()
            .expect("invoke uv validate_schemas.py"),
    };

    assert!(
        out.status.success(),
        "Draft-07 schema validation FAILED for {} against {schema_rel}:\nstdout={}\nstderr={}",
        json_path.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn e2e_01_p0_graceful_shutdown() {
    let env = TestEnv::new("01-p0-graceful");
    let prev_boot = "00000000-1111-2222-3333-444444444444";
    let curr_boot = "11111111-2222-3333-4444-555555555555";
    env.write_base_host(curr_boot, "node-sim-01");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    // Populate binary 384B wtmp with boot -> shutdown -> reboot
    let mut wtmp = Vec::new();
    wtmp.extend_from_slice(&make_utmp_record(
        UT_BOOT_TIME,
        0,
        "~",
        "reboot",
        "6.8.0-sim",
        1_700_000_000,
    ));
    wtmp.extend_from_slice(&make_utmp_record(
        UT_RUN_LVL,
        0,
        "~",
        "shutdown",
        "6.8.0-sim",
        1_700_001_000,
    ));
    wtmp.extend_from_slice(&make_utmp_record(
        UT_BOOT_TIME,
        0,
        "~",
        "reboot",
        "6.8.0-sim",
        1_700_001_060,
    ));
    env.write_sysfs("var/log/wtmp", &wtmp);

    // Populate blackbox.ring with telemetry + MARKER_SHUTDOWN_SIGNAL tail frame
    let mut tel =
        IngestFrameV1::new_telemetry(1, prev_boot, 100_000_000_000, 1_700_000_998_000_000_000);
    tel.set_cpu_temp_max_mc(Some(58_000));
    let shutdown_marker = IngestFrameV1::new_marker(
        2,
        prev_boot,
        102_000_000_000,
        1_700_001_000_000_000_000,
        MARKER_SHUTDOWN_SIGNAL,
        "shutdown_signal",
    );
    env.write_ring(&[tel, shutdown_marker], 16);

    env.run_collect_force();

    let (_inc_dir, report) = env.load_latest_report();
    assert_eq!(report["verdict"]["priority"], "P0");
    assert_eq!(report["verdict"]["category"], "graceful_shutdown");
    assert_eq!(report["verdict"]["confidence"], "high");

    let primary_ids: Vec<&str> = report["verdict"]["primary_evidence_ids"]
        .as_array()
        .expect("primary_evidence_ids array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(primary_ids.contains(&"wtmp-graceful-shutdown"));
    assert!(primary_ids.contains(&"blackbox:marker_shutdown_signal"));

    // Verify `hwbox analyze latest` succeeds with readable output
    let cfg = env.config_path.to_string_lossy().into_owned();
    let state = env.state_dir.to_string_lossy().into_owned();
    let analyze = env.run_hwbox(&["analyze", "latest", "--config", &cfg, "--state-dir", &state]);
    assert!(
        analyze.status.success(),
        "hwbox analyze latest failed: {}",
        String::from_utf8_lossy(&analyze.stderr)
    );
    let text = String::from_utf8_lossy(&analyze.stdout);
    assert!(
        text.contains("=== VERDICT ==="),
        "missing verdict section: {text}"
    );
    assert!(text.contains("P0"), "missing P0 in analyze output: {text}");
    assert!(
        text.contains("graceful_shutdown"),
        "missing graceful_shutdown in analyze output: {text}"
    );
    assert!(
        text.contains("node-sim-01"),
        "missing hostname in analyze output: {text}"
    );
}

#[test]
fn e2e_02_p1_power_thermal_protection() {
    let env = TestEnv::new("02-p1-power-thermal");
    let prev_boot = "22222222-0000-0000-0000-000000000001";
    let curr_boot = "22222222-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-01");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    // Hermetic IPMI fixture: AC_FAILED (0x01) | POWER_OVERLOAD (0x02) = 0x03
    env.write_sysfs(
        "hwbox_fixture/ipmi/device_id.bin",
        &[
            0x00, 0x20, 0x01, 0x02, 0x10, 0x02, 0xBF, 0x7C, 0x2A, 0x00, 0x01, 0x00,
        ],
    );
    env.write_sysfs("hwbox_fixture/ipmi/chassis_status.bin", &[0x00, 0x01, 0x03]);
    let mut sel_time = vec![0x00u8];
    sel_time.extend_from_slice(&1_700_002_000u32.to_le_bytes());
    env.write_sysfs("hwbox_fixture/ipmi/sel_time.bin", &sel_time);

    // Watchdog bootstatus 0x11 = WDIOF_OVERHEAT (0x01) | WDIOF_POWERUNDER (0x10)
    env.write_sysfs("sys/class/watchdog/watchdog0/bootstatus", b"0x11\n");

    // Blackbox ring frame with THROTTLE_PROCHOT and cpu_temp_max_mc >= tjmax - 2000
    let mut hot =
        IngestFrameV1::new_telemetry(1, prev_boot, 500_000_000_000, 1_700_001_999_000_000_000);
    hot.set_throttle_flags(Some(THROTTLE_PROCHOT));
    hot.set_cpu_temp_max_mc(Some(99_000));
    hot.set_tjmax_mc(Some(100_000));
    hot.set_pkg_power_mw(Some(410_000));
    env.write_ring(&[hot], 16);

    env.run_collect_force();

    let (_inc_dir, report) = env.load_latest_report();
    assert_eq!(report["verdict"]["priority"], "P1");
    let cat = report["verdict"]["category"]
        .as_str()
        .expect("category str");
    assert!(
        matches!(cat, "power_loss" | "psu_failure" | "thermal_trip"),
        "unexpected P1 category: {cat}"
    );
    assert_eq!(report["verdict"]["confidence"], "high");

    let codes: Vec<&str> = report["events"]
        .as_array()
        .expect("events array")
        .iter()
        .filter_map(|e| e["code"].as_str())
        .collect();
    assert!(codes.contains(&"IPMI_CHASSIS_AC_FAILED"));
    assert!(codes.contains(&"IPMI_CHASSIS_POWER_OVERLOAD"));
    assert!(codes.contains(&"WATCHDOG_OVERHEAT"));
    assert!(codes.contains(&"WATCHDOG_POWERUNDER"));
    assert!(report["silent_reset_summary"].is_object());
}

#[test]
fn e2e_03_p2_fatal_hw_and_cross_subsystem_correlation() {
    let env = TestEnv::new("03-p2-corr");
    env.write_base_host("33333333-4444-5555-6666-777777777777", "node-sim-01");

    // SMBIOS Type 17 DIMM handle 0x0011 -> DIMM_A1, SN-SIM-0001, PN-SIM-DDR5
    let dmi = build_smbios_dmi_with_dimm(
        0x0011,
        65536,
        5600,
        5600,
        "DIMM_A1",
        "NODE 0 CHANNEL 0",
        "SimMem",
        "SN-SIM-0001",
        "PN-SIM-DDR5",
    );
    env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);

    // ACPI BERT + data/BERT Platform Memory CPER (module_handle = 0x0011, Fatal)
    let cper_block = build_cper_platform_memory_block(0x0011, true);
    let bert_hdr = build_bert_header(cper_block.len() as u32);
    env.write_sysfs("sys/firmware/acpi/tables/BERT", &bert_hdr);
    env.write_sysfs("sys/firmware/acpi/tables/data/BERT", &cper_block);

    // EDAC DIMM_A1 UE to correlate with CPER module_handle 0x0011
    env.write_sysfs(
        "sys/devices/system/edac/mc/mc0/dimm0/dimm_label",
        b"DIMM_A1\n",
    );
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ce_count", b"2\n");
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"1\n");

    // PCIe Fatal AER on 0000:3b:00.0:
    // - On Unix/Linux, populate sysfs `sys/bus/pci/devices/0000:3b:00.0/*` directly.
    // - On all platforms (Windows NTFS forbids `:` in directory names), also supply
    //   `var/log/journal_prev.log` PCIe Fatal AER so `Subsystem::PcieAer` is exercised everywhere.
    #[cfg(unix)]
    {
        env.write_sysfs("sys/bus/pci/devices/0000:3b:00.0/vendor", b"0x144d\n");
        env.write_sysfs("sys/bus/pci/devices/0000:3b:00.0/device", b"0xa808\n");
        env.write_sysfs("sys/bus/pci/devices/0000:3b:00.0/class", b"0x010802\n");
        env.write_sysfs(
            "sys/bus/pci/devices/0000:3b:00.0/current_link_speed",
            b"8.0 GT/s PCIe\n",
        );
        env.write_sysfs(
            "sys/bus/pci/devices/0000:3b:00.0/max_link_speed",
            b"16.0 GT/s PCIe\n",
        );
        env.write_sysfs(
            "sys/bus/pci/devices/0000:3b:00.0/current_link_width",
            b"4\n",
        );
        env.write_sysfs("sys/bus/pci/devices/0000:3b:00.0/max_link_width", b"4\n");
        env.write_sysfs(
            "sys/bus/pci/devices/0000:3b:00.0/aer_dev_fatal",
            b"SurpriseDown 1\nTOTAL_ERR_FATAL 1\n",
        );
    }
    env.write_sysfs(
        "var/log/journal_prev.log",
        b"1700003000.000000 node-sim-01 kernel: pcieport 0000:3b:00.0: AER: Uncorrected (Fatal) error received: 0000:3b:00.0\n",
    );

    // NVMe fixture at 0000:3b:00.0 (SMART critical warning + error log)
    env.write_sysfs("hwbox_fixture/nvme/nvme0/bdf.txt", b"0000:3b:00.0\n");
    env.write_sysfs(
        "hwbox_fixture/nvme/nvme0/identify.bin",
        &build_nvme_identify(15),
    );
    env.write_sysfs(
        "hwbox_fixture/nvme/nvme0/smart.bin",
        &build_nvme_smart(0x0C, 65, 5, 90, 4, 2),
    );
    env.write_sysfs(
        "hwbox_fixture/nvme/nvme0/error_log.bin",
        &build_nvme_error_log(2, 1, 0x002A, 0x02, 0x81, 0x2000, 1),
    );

    env.run_collect_force();

    let (_inc_dir, report) = env.load_latest_report();
    assert_eq!(report["verdict"]["priority"], "P2");
    assert_eq!(report["verdict"]["confidence"], "high");

    // Verify SMBIOS metadata enriched on CPER memory event
    let events = report["events"].as_array().expect("events array");
    let cper_ev = events
        .iter()
        .find(|e| e["code"] == "CPER_MEM_UE")
        .expect("expected CPER_MEM_UE event");
    assert_eq!(cper_ev["details"]["card_handle"], 0x0001);
    assert_eq!(cper_ev["details"]["module_handle"], 0x0011);
    assert_eq!(cper_ev["details"]["smbios_dimm"]["handle"], 0x0011);
    assert_eq!(
        cper_ev["details"]["smbios_dimm"]["device_locator"],
        "DIMM_A1"
    );
    assert_eq!(cper_ev["details"]["smbios_dimm"]["serial"], "SN-SIM-0001");
    assert_eq!(
        cper_ev["details"]["smbios_dimm"]["part_number"],
        "PN-SIM-DDR5"
    );

    // Verify correlations link PCIe + NVMe on 0000:3b:00.0 AND DIMM handle 0x0011
    let correlations = report["correlations"]
        .as_array()
        .expect("correlations array");

    let pcie_corr = correlations
        .iter()
        .find(|g| g["key"]["kind"] == "pcie_bdf" && g["key"]["value"] == "0000:3b:00.0")
        .expect("expected PCIe+NVMe correlation on 0000:3b:00.0");
    let pcie_subs: Vec<&str> = pcie_corr["subsystems"]
        .as_array()
        .expect("subsystems")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        pcie_subs.contains(&"pcie_aer"),
        "missing pcie_aer in {pcie_subs:?}"
    );
    assert!(
        pcie_subs.contains(&"storage_nvme"),
        "missing storage_nvme in {pcie_subs:?}"
    );

    let dimm_corr = correlations
        .iter()
        .find(|g| g["key"]["kind"] == "smbios_handle" && g["key"]["value"] == 0x0011)
        .expect("expected DIMM correlation on smbios_handle 0x0011");
    let dimm_subs: Vec<&str> = dimm_corr["subsystems"]
        .as_array()
        .expect("dimm subsystems")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(dimm_subs.contains(&"acpi_cper"));
    assert!(dimm_subs.contains(&"memory_edac"));
    assert!(
        dimm_corr["summary"]
            .as_str()
            .unwrap_or_default()
            .contains("DIMM_A1"),
        "expected DIMM_A1 in correlation summary: {}",
        dimm_corr["summary"]
    );
}

#[test]
fn e2e_04_p3_pstore_zlib_panic_and_watchdog() {
    let env = TestEnv::new("04-p3-pstore");
    env.write_base_host("44444444-5555-6666-7777-888888888888", "node-sim-01");

    let panic_log = "\
Oops#1 Part1\n\
<1>[  310.100000] BUG: unable to handle kernel paging request at 0000000000000010\n\
<4>[  310.100010] RIP: 0010:sim_fault+0x10/0x40 [sim_drv]\n\
<4>[  310.100020] Call Trace:\n\
<4>[  310.100025]  <TASK>\n\
<4>[  310.100030]  sim_irq_handler+0x28/0x60 [sim_drv]\n\
<4>[  310.100035]  do_syscall_64+0x5c/0x90\n\
<4>[  310.100040]  </TASK>\n\
<4>[  310.100050] ---[ end trace 0000000000000000 ]---\n\
<0>[  310.100100] Kernel panic - not syncing: Fatal exception\n";

    let compressed = zlib_compress(panic_log.as_bytes());
    env.write_sysfs("sys/fs/pstore/dmesg-efi-1.enc.z", &compressed);
    env.write_sysfs("sys/class/watchdog/watchdog0/bootstatus", b"0x20\n");

    env.run_collect_force();

    let (inc_dir, report) = env.load_latest_report();
    assert_eq!(report["verdict"]["priority"], "P3");
    let cat = report["verdict"]["category"].as_str().expect("category");
    assert!(
        matches!(cat, "kernel_panic" | "watchdog_timeout"),
        "unexpected P3 category: {cat}"
    );
    assert_eq!(report["verdict"]["confidence"], "high");

    // Verify pstore file salvaged intact into raw/pstore/
    let salvaged_path = inc_dir.join("raw").join("pstore").join("dmesg-efi-1.enc.z");
    assert!(salvaged_path.is_file(), "salvaged pstore file missing");
    assert_eq!(
        fs::read(&salvaged_path).expect("read salvaged pstore"),
        compressed
    );

    // Verify panic headline, RIP, and call trace recorded in event details
    let events = report["events"].as_array().expect("events array");
    let panic_ev = events
        .iter()
        .find(|e| e["code"] == "KERNEL_PANIC")
        .expect("expected KERNEL_PANIC event");
    assert!(panic_ev["details"]["headline"]
        .as_str()
        .unwrap_or_default()
        .contains("Kernel panic - not syncing: Fatal exception"));
    assert!(panic_ev["details"]["rip"]
        .as_str()
        .unwrap_or_default()
        .contains("RIP: 0010:sim_fault+0x10"));
    let trace: Vec<&str> = panic_ev["details"]["call_trace"]
        .as_array()
        .expect("call_trace array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        trace
            .iter()
            .any(|l| l.contains("sim_irq_handler+0x28/0x60")),
        "missing expected frame in call_trace: {trace:?}"
    );
    assert!(events.iter().any(|e| e["code"] == "WATCHDOG_CARDRESET"));
}

#[test]
fn e2e_05_p4_silent_hard_reset() {
    let env = TestEnv::new("05-p4-silent");
    let prev_boot = "55555555-aaaa-bbbb-cccc-000000000001";
    let curr_boot = "55555555-aaaa-bbbb-cccc-000000000002";
    env.write_base_host(curr_boot, "node-sim-01");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    // Write 16 frames (15s span) ending abruptly with +150W and +40% busy ramp in last 3s
    // plus 5m precursor EDAC CE and PCIe AER frame counter increments.
    let mut frames = Vec::new();
    for t in 0..=15u64 {
        let seq = t + 1;
        let mono_ns = (1_000 + t) * 1_000_000_000;
        let wall_ns = (1_700_005_000i64 + t as i64) * 1_000_000_000;
        let mut f = IngestFrameV1::new_telemetry(seq, prev_boot, mono_ns, wall_ns);

        let (pkg_mw, busy_bp, edac_ce, pcie_aer) = match t {
            0..=12 => (180_000u32, 3_000u16, 2u64, 1u64),
            13 => (230_000, 4_500, 5, 3),
            14 => (280_000, 6_000, 8, 6),
            _ => (330_000, 7_000, 11, 9),
        };
        f.set_pkg_power_mw(Some(pkg_mw));
        f.set_cpu_busy_bp(Some(busy_bp));
        f.set_cpu_temp_max_mc(Some(72_000));
        f.set_tjmax_mc(Some(100_000));
        f.set_edac_ce_total(Some(edac_ce));
        f.set_pcie_aer_total(Some(pcie_aer));
        frames.push(f);
    }
    env.write_ring(&frames, 32);

    env.run_collect_force();

    let (_inc_dir, report) = env.load_latest_report();
    assert_eq!(report["verdict"]["priority"], "P4");
    assert_eq!(report["verdict"]["category"], "silent_hard_reset");
    assert_eq!(report["verdict"]["confidence"], "low");

    let srs = &report["silent_reset_summary"];
    assert!(srs.is_object(), "silent_reset_summary must be populated");
    let peak_w = srs["peak_pkg_power_w"].as_f64().expect("peak_pkg_power_w");
    let delta_w = srs["delta_pkg_power_w"]
        .as_f64()
        .expect("delta_pkg_power_w");
    let delta_busy = srs["delta_cpu_busy_pct"]
        .as_f64()
        .expect("delta_cpu_busy_pct");
    assert!((peak_w - 330.0).abs() < 0.01, "peak_w={peak_w}");
    assert!((delta_w - 150.0).abs() < 0.01, "delta_w={delta_w}");
    assert!((delta_busy - 40.0).abs() < 0.01, "delta_busy={delta_busy}");

    let precursors: Vec<&str> = srs["precursor_soft_errors_5m"]
        .as_array()
        .expect("precursor_soft_errors_5m array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        precursors
            .iter()
            .any(|s| s.contains("blackbox_edac_ce_delta")),
        "missing EDAC CE precursor delta: {precursors:?}"
    );
    assert!(
        precursors
            .iter()
            .any(|s| s.contains("blackbox_pcie_aer_delta")),
        "missing PCIe AER precursor delta: {precursors:?}"
    );
}

#[test]
fn e2e_06_watch_runtime_fault_freeze() {
    let env = TestEnv::new("06-watch-fault");
    env.write_base_host("66666666-7777-8888-9999-aaaaaaaaaaaa", "node-sim-01");
    env.write_config(&[], None, 40);

    // Seed baseline EDAC counters at 0 before starting `hwbox watch`
    env.write_sysfs(
        "sys/devices/system/edac/mc/mc0/dimm0/dimm_label",
        b"DIMM_A1\n",
    );
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ce_count", b"0\n");
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"0\n");

    let cfg = env.config_path.to_string_lossy().into_owned();
    let state = env.state_dir.to_string_lossy().into_owned();
    let mut watch = ChildGuard::new(
        Command::new(hwbox_bin())
            .args(["watch", "--config", &cfg, "--state-dir", &state])
            .env("HWBOX_SYSFS_ROOT", &env.sysroot)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn hwbox watch"),
    );

    // Wait until tick 1 establishes the EDAC baseline (MARKER_WATCH_START + telemetry frame)
    let ring_path = env.state_dir.join("blackbox.ring");
    let baseline_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if ring_path.is_file() {
            let frames = read_ring_frames(&ring_path);
            if frames.iter().any(|f| f.frame_type == FRAME_TYPE_TELEMETRY) {
                break;
            }
        }
        assert!(
            Instant::now() < baseline_deadline,
            "timed out waiting for watch tick 1 telemetry frame"
        );
        thread::sleep(Duration::from_millis(20));
    }

    // Inject runtime EDAC UE delta (+1) atomically so the next tick freezes an incident
    let ue_path = env
        .sysroot
        .join("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count");
    let mut updated = false;
    for _ in 0..20 {
        if write_file_atomic(&ue_path, b"1\n").is_ok() {
            updated = true;
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(updated, "failed to atomically update dimm_ue_count");

    // Wait for watch to freeze immutable runtime_fault incident and emit FAULT_PULSE
    let freeze_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if !env.list_incident_dirs().is_empty() {
            let frames = read_ring_frames(&ring_path);
            if frames
                .iter()
                .any(|f| f.frame_type == FRAME_TYPE_FAULT_PULSE)
            {
                break;
            }
        }
        assert!(
            Instant::now() < freeze_deadline,
            "timed out waiting for watch runtime_fault freeze"
        );
        thread::sleep(Duration::from_millis(25));
    }

    watch.kill_and_wait();

    // Verify FAULT_PULSE frame in blackbox.ring
    let frames = read_ring_frames(&ring_path);
    let pulse = frames
        .iter()
        .find(|f| f.frame_type == FRAME_TYPE_FAULT_PULSE)
        .expect("expected FRAME_TYPE_FAULT_PULSE in blackbox.ring");
    assert_eq!(pulse.marker_code, MARKER_RUNTIME_FAULT);
    assert_eq!(pulse.marker_detail_str(), "EDAC_MEM_UE");

    // Verify frozen immutable incident report
    let (_inc_dir, report) = env.load_latest_report();
    assert_eq!(report["kind"], "runtime_fault");
    assert_eq!(report["verdict"]["priority"], "P2");
    assert_eq!(report["verdict"]["category"], "runtime_hardware_fault");
    assert!(report["events"]
        .as_array()
        .expect("events")
        .iter()
        .any(|e| e["code"] == "EDAC_MEM_UE" && e["severity"] == "fatal"));
}

#[test]
fn e2e_07_dropin_exec_json_and_fallback_cascade() {
    let py = locate_real_python_exe();
    let py_toml = toml_quote(&py);

    // --- Case A: Full fields + baseline_command (require_root_owned = false) ---
    {
        let env = TestEnv::new("07a-dropin-full");
        env.write_base_host("77777777-1111-2222-3333-000000000001", "node-sim-01");

        let probe_py = env.root.join("probe_full.py");
        fs::write(
            &probe_py,
            r#"import json
print(json.dumps({
    "ok": True,
    "power": {"pkg_w": 285.5, "dram_w": 42.0, "psu_in_w": 620.0, "ppt_w": 350.0},
    "thermal": {"cpu_c": 83.5, "tjmax_c": 100.0, "dimm_c": 48.25, "vrm_c": 71.0, "prochot": True, "throttle": "thermal"},
    "clock": {"avg_mhz": 4650.0, "max_mhz": 5100.0, "vcore_v": 1.19, "uncore_mhz": 2800.0, "mem_mts": 5600},
    "util": {"cpu_busy": 87.5, "mem_used": 62.5},
    "psu": {"kind": "redundancy_lost"}
}))
"#,
        )
        .expect("write probe_full.py");

        let baseline_py = env.root.join("baseline.py");
        fs::write(
            &baseline_py,
            r#"import json
print(json.dumps({"profile": "sim-baseline", "node": "node-sim-01", "bios_ver": "1.0-sim"}))
"#,
        )
        .expect("write baseline.py");

        let provider_toml = format!(
            "name = \"sim-full\"\n\
             priority = 10\n\
             enabled = true\n\
             require_root_owned = false\n\
             timeout_ms = 5000\n\
             ok_pointer = \"/ok\"\n\
             command = [{py_toml}, {}]\n\
             baseline_command = [{py_toml}, {}]\n\
             \n\
             [map]\n\
             pkg_power_w = \"/power/pkg_w\"\n\
             dram_power_w = \"/power/dram_w\"\n\
             psu_input_w = \"/power/psu_in_w\"\n\
             ppt_limit_w = \"/power/ppt_w\"\n\
             cpu_temp_max_c = \"/thermal/cpu_c\"\n\
             tjmax_c = \"/thermal/tjmax_c\"\n\
             dimm_temp_max_c = \"/thermal/dimm_c\"\n\
             vrm_temp_max_c = \"/thermal/vrm_c\"\n\
             prochot_bool = \"/thermal/prochot\"\n\
             throttle_text = \"/thermal/throttle\"\n\
             core_mhz_avg = \"/clock/avg_mhz\"\n\
             core_mhz_max = \"/clock/max_mhz\"\n\
             vcore_v = \"/clock/vcore_v\"\n\
             uncore_mhz = \"/clock/uncore_mhz\"\n\
             mem_mts = \"/clock/mem_mts\"\n\
             cpu_busy_pct = \"/util/cpu_busy\"\n\
             mem_used_pct = \"/util/mem_used\"\n\
             psu_arrangement_kind = \"/psu/kind\"\n",
            toml_quote(&probe_py),
            toml_quote(&baseline_py),
        );
        fs::write(env.providers_dir.join("10-full.toml"), provider_toml)
            .expect("write 10-full.toml");
        env.write_config(&[env.providers_dir.as_path()], None, 50);

        // collect populates baseline_snapshot
        env.run_collect_force();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["baseline_snapshot"]["profile"], "sim-baseline");
        assert_eq!(report["baseline_snapshot"]["node"], "node-sim-01");

        // watch --once populates full metrics in blackbox.ring
        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let watch_out =
            env.run_hwbox(&["watch", "--once", "--config", &cfg, "--state-dir", &state]);
        assert!(
            watch_out.status.success(),
            "watch --once failed: {}",
            String::from_utf8_lossy(&watch_out.stderr)
        );
        let frames = read_ring_frames(&env.state_dir.join("blackbox.ring"));
        let tel = frames
            .iter()
            .find(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
            .expect("telemetry frame");
        assert_eq!(tel.provider_kind, PROVIDER_EXEC_JSON);
        assert_eq!(tel.provider_state, PROVIDER_STATE_OK);
        assert_eq!(tel.pkg_power_mw_opt(), Some(285_500));
        assert_eq!(tel.dram_power_mw_opt(), Some(42_000));
        assert_eq!(tel.psu_input_mw_opt(), Some(620_000));
        assert_eq!(tel.ppt_limit_mw_opt(), Some(350_000));
        assert_eq!(tel.cpu_temp_max_mc_opt(), Some(83_500));
        assert_eq!(tel.tjmax_mc_opt(), Some(100_000));
        assert_eq!(tel.dimm_temp_max_mc_opt(), Some(48_250));
        assert_eq!(tel.vrm_temp_max_mc_opt(), Some(71_000));
        assert_eq!(tel.core_mhz_avg_opt(), Some(4650));
        assert_eq!(tel.core_mhz_max_opt(), Some(5100));
        assert_eq!(tel.vcore_mv_opt(), Some(1190));
        assert_eq!(tel.uncore_mhz_opt(), Some(2800));
        assert_eq!(tel.mem_mts_opt(), Some(5600));
        assert_eq!(tel.cpu_busy_bp_opt(), Some(8750));
        assert_eq!(tel.mem_used_bp_opt(), Some(6250));
        assert_eq!(
            tel.throttle_flags_opt(),
            Some(THROTTLE_PROCHOT | THROTTLE_THERMAL | THROTTLE_PSU_REDUNDANCY_LOST)
        );
    }

    // --- Case B: Partial / null fields leave presence_mask bits strictly 0 ---
    {
        let env = TestEnv::new("07b-dropin-partial");
        env.write_base_host("77777777-1111-2222-3333-000000000002", "node-sim-01");

        let partial_py = env.root.join("probe_partial.py");
        fs::write(
            &partial_py,
            r#"import json
print(json.dumps({"ok": True, "pkg_w": 215.0, "dram_w": None, "cpu_c": 74.5}))
"#,
        )
        .expect("write probe_partial.py");

        let provider_toml = format!(
            "name = \"sim-partial\"\n\
             priority = 10\n\
             enabled = true\n\
             require_root_owned = false\n\
             timeout_ms = 5000\n\
             ok_pointer = \"/ok\"\n\
             command = [{py_toml}, {}]\n\
             \n\
             [map]\n\
             pkg_power_w = \"/pkg_w\"\n\
             dram_power_w = \"/dram_w\"\n\
             cpu_temp_max_c = \"/cpu_c\"\n\
             vrm_temp_max_c = \"/vrm_c\"\n",
            toml_quote(&partial_py),
        );
        fs::write(env.providers_dir.join("10-partial.toml"), provider_toml)
            .expect("write 10-partial.toml");
        env.write_config(&[env.providers_dir.as_path()], None, 50);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let out = env.run_hwbox(&["watch", "--once", "--config", &cfg, "--state-dir", &state]);
        assert!(out.status.success());

        let frames = read_ring_frames(&env.state_dir.join("blackbox.ring"));
        let tel = frames
            .iter()
            .find(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
            .expect("telemetry frame");
        assert_eq!(tel.provider_kind, PROVIDER_EXEC_JSON);
        assert_eq!(tel.provider_state, PROVIDER_STATE_OK);
        assert!(tel.has_presence(PRESENCE_PKG_POWER));
        assert!(tel.has_presence(PRESENCE_CPU_TEMP));
        assert_eq!(tel.pkg_power_mw_opt(), Some(215_000));
        assert_eq!(tel.cpu_temp_max_mc_opt(), Some(74_500));
        // Null and missing pointers MUST leave presence_mask bits 0
        assert!(!tel.has_presence(PRESENCE_DRAM_POWER));
        assert_eq!(tel.dram_power_mw_opt(), None);
        assert!(!tel.has_presence(PRESENCE_VRM_TEMP));
        assert_eq!(tel.vrm_temp_max_mc_opt(), None);
    }

    // --- Case C: require_root_owned=true + ok:false + nonzero + timeout -> native_linux fallback ---
    {
        let env = TestEnv::new("07c-dropin-fallback");
        env.write_base_host("77777777-1111-2222-3333-000000000003", "node-sim-01");

        // Virtual hwmon / powercap (Unix) / cpufreq / proc for native_linux fallback
        env.write_sysfs("sys/class/hwmon/hwmon0/name", b"coretemp\n");
        env.write_sysfs("sys/class/hwmon/hwmon0/temp1_label", b"Package id 0\n");
        env.write_sysfs("sys/class/hwmon/hwmon0/temp1_input", b"78500\n");
        env.write_sysfs("sys/class/hwmon/hwmon0/temp1_crit", b"100000\n");
        env.write_sysfs("sys/class/hwmon/hwmon1/name", b"jc42\n");
        env.write_sysfs("sys/class/hwmon/hwmon1/temp1_input", b"46000\n");
        #[cfg(unix)]
        {
            // Windows NTFS disallows `:` in directory names (`intel-rapl:0`)
            env.write_sysfs("sys/class/powercap/intel-rapl:0/name", b"package-0\n");
            env.write_sysfs("sys/class/powercap/intel-rapl:0/energy_uj", b"100000000\n");
            env.write_sysfs(
                "sys/class/powercap/intel-rapl:0/constraint_0_power_limit_uw",
                b"320000000\n",
            );
        }
        env.write_sysfs(
            "sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
            b"4200000\n",
        );
        env.write_sysfs(
            "sys/devices/system/cpu/cpu1/cpufreq/scaling_cur_freq",
            b"4600000\n",
        );
        env.write_sysfs(
            "proc/meminfo",
            b"MemTotal: 100000 kB\nMemAvailable: 25000 kB\n",
        );

        // 1. require_root_owned = true on untrusted/world-writable temp executable -> rejected!
        let untrusted_bin = env.root.join("untrusted_probe.sh");
        fs::write(
            &untrusted_bin,
            "#!/bin/sh\necho '{\"ok\":true,\"pkg_w\":888.0}'\n",
        )
        .expect("write untrusted_probe.sh");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&untrusted_bin, fs::Permissions::from_mode(0o777))
                .expect("chmod 0777 untrusted_probe.sh");
        }
        fs::write(
            env.providers_dir.join("10-root-rejected.toml"),
            format!(
                "name = \"root-rejected\"\n\
                 priority = 10\n\
                 enabled = true\n\
                 require_root_owned = true\n\
                 command = [{}]\n\
                 ok_pointer = \"/ok\"\n\
                 [map]\n\
                 pkg_power_w = \"/pkg_w\"\n",
                toml_quote(&untrusted_bin),
            ),
        )
        .expect("write 10-root-rejected.toml");

        // 2. ok: false -> NotOk
        let not_ok_py = env.root.join("not_ok.py");
        fs::write(&not_ok_py, "print('{\"ok\": false, \"pkg_w\": 999.0}')\n")
            .expect("write not_ok.py");
        fs::write(
            env.providers_dir.join("20-not-ok.toml"),
            format!(
                "name = \"not-ok\"\n\
                 priority = 20\n\
                 enabled = true\n\
                 require_root_owned = false\n\
                 timeout_ms = 5000\n\
                 ok_pointer = \"/ok\"\n\
                 command = [{py_toml}, {}]\n\
                 [map]\n\
                 pkg_power_w = \"/pkg_w\"\n",
                toml_quote(&not_ok_py),
            ),
        )
        .expect("write 20-not-ok.toml");

        // 3. Non-zero exit
        let nonzero_py = env.root.join("nonzero.py");
        fs::write(&nonzero_py, "import sys\nsys.exit(2)\n").expect("write nonzero.py");
        fs::write(
            env.providers_dir.join("30-nonzero.toml"),
            format!(
                "name = \"nonzero\"\n\
                 priority = 30\n\
                 enabled = true\n\
                 require_root_owned = false\n\
                 timeout_ms = 5000\n\
                 command = [{py_toml}, {}]\n\
                 [map]\n\
                 pkg_power_w = \"/pkg_w\"\n",
                toml_quote(&nonzero_py),
            ),
        )
        .expect("write 30-nonzero.toml");

        // 4. Timeout (200ms limit, script sleeps 5s -> killed and reaped)
        let slow_py = env.root.join("slow.py");
        fs::write(
            &slow_py,
            "import time\ntime.sleep(5)\nprint('{\"ok\": true, \"pkg_w\": 777.0}')\n",
        )
        .expect("write slow.py");
        fs::write(
            env.providers_dir.join("40-timeout.toml"),
            format!(
                "name = \"timeout\"\n\
                 priority = 40\n\
                 enabled = true\n\
                 require_root_owned = false\n\
                 timeout_ms = 200\n\
                 ok_pointer = \"/ok\"\n\
                 command = [{py_toml}, {}]\n\
                 [map]\n\
                 pkg_power_w = \"/pkg_w\"\n",
                toml_quote(&slow_py),
            ),
        )
        .expect("write 40-timeout.toml");

        env.write_config(&[env.providers_dir.as_path()], None, 50);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let out = env.run_hwbox(&["watch", "--once", "--config", &cfg, "--state-dir", &state]);
        assert!(
            out.status.success(),
            "watch --once fallback failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let frames = read_ring_frames(&env.state_dir.join("blackbox.ring"));
        let tel = frames
            .iter()
            .find(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
            .expect("telemetry frame");
        assert_eq!(tel.provider_kind, PROVIDER_NATIVE);
        assert_eq!(tel.provider_state, PROVIDER_STATE_FALLBACK);
        assert_eq!(tel.cpu_temp_max_mc_opt(), Some(78_500));
        assert_eq!(tel.tjmax_mc_opt(), Some(100_000));
        assert_eq!(tel.dimm_temp_max_mc_opt(), Some(46_000));
        #[cfg(unix)]
        assert_eq!(tel.ppt_limit_mw_opt(), Some(320_000));
        assert_eq!(tel.core_mhz_avg_opt(), Some(4400));
        assert_eq!(tel.core_mhz_max_opt(), Some(4600));
        assert_eq!(tel.mem_used_bp_opt(), Some(7500));
        // None of the rejected/failed drop-in values leaked into the frame
        assert_eq!(tel.pkg_power_mw_opt(), None);
    }
}

#[test]
fn e2e_08_udp_mirror_and_receiver_loopback() {
    let env = TestEnv::new("08-udp-loopback");
    env.write_base_host("88888888-1111-2222-3333-444444444444", "node-sim-01");
    env.write_sysfs("sys/class/hwmon/hwmon0/name", b"coretemp\n");
    env.write_sysfs("sys/class/hwmon/hwmon0/temp1_input", b"71000\n");

    // Reserve a free loopback UDP port
    let free_port = {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind free udp port");
        sock.local_addr().expect("local addr").port()
    };
    let bind_addr = format!("127.0.0.1:{free_port}");
    let recv_dir = env.root.join("recv_out");
    let recv_cfg = env.root.join("recv.toml");
    fs::write(&recv_cfg, "ring_size_bytes = 65536\n").expect("write recv.toml");

    // Spawn real `hwbox receiver` (creates `recv_dir` right after UdpSocket::bind succeeds)
    let mut receiver = ChildGuard::new(
        Command::new(hwbox_bin())
            .args([
                "receiver",
                "--bind",
                &bind_addr,
                "--out",
                &recv_dir.to_string_lossy(),
                "--max-packets",
                "2",
                "--config",
                &recv_cfg.to_string_lossy(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hwbox receiver"),
    );

    // Wait until receiver has bound the UDP port and created `recv_dir`
    let ready_deadline = Instant::now() + Duration::from_secs(5);
    while !recv_dir.is_dir() {
        assert!(
            Instant::now() < ready_deadline,
            "timed out waiting for receiver to bind {bind_addr}"
        );
        thread::sleep(Duration::from_millis(15));
    }

    // Run `hwbox watch --once` configured with `udp_mirror = "127.0.0.1:<free_port>"`
    env.write_config(&[], Some(&bind_addr), 50);
    let cfg = env.config_path.to_string_lossy().into_owned();
    let state = env.state_dir.to_string_lossy().into_owned();
    let watch_out = env.run_hwbox(&["watch", "--once", "--config", &cfg, "--state-dir", &state]);
    assert!(
        watch_out.status.success(),
        "watch --once failed: {}",
        String::from_utf8_lossy(&watch_out.stderr)
    );

    // Wait for receiver to exit after receiving 2 frames
    let status = receiver.wait_with_timeout(Duration::from_secs(5));
    assert!(status.success(), "hwbox receiver exited with {status:?}");

    let mirrored_ring = recv_dir.join("127.0.0.1").join("blackbox.ring");
    assert!(
        mirrored_ring.is_file(),
        "expected mirrored ring at {}",
        mirrored_ring.display()
    );
    let frames = read_ring_frames(&mirrored_ring);
    assert_eq!(
        frames.len(),
        2,
        "expected 2 mirrored frames, got {}",
        frames.len()
    );
    assert_eq!(frames[0].magic, FRAME_MAGIC);
    assert_eq!(frames[0].frame_type, FRAME_TYPE_MARKER);
    assert_eq!(frames[0].marker_code, MARKER_WATCH_START);
    assert_eq!(frames[1].magic, FRAME_MAGIC);
    assert_eq!(frames[1].frame_type, FRAME_TYPE_TELEMETRY);
    assert_eq!(frames[1].cpu_temp_max_mc_opt(), Some(71_000));
}

#[test]
fn e2e_09_api_contract_zero_stderr_and_draft7_schemas() {
    let env = TestEnv::new("09-api-schemas");
    // Include control chars in hostname to verify sanitization end-to-end
    env.write_base_host(
        "99999999-aaaa-bbbb-cccc-dddddddddddd",
        "node-sim-01\x07\x1b",
    );
    env.write_sysfs("sys/class/watchdog/watchdog0/bootstatus", b"0x20\n");

    env.run_collect_force();
    let (inc_dir, real_report) = env.load_latest_report();
    let inc_id = real_report["incident_id"]
        .as_str()
        .expect("incident_id")
        .to_string();

    let cfg = env.config_path.to_string_lossy().into_owned();
    let state = env.state_dir.to_string_lossy().into_owned();

    let run_api = |args: &[&str], expect_code: i32| -> (String, Value) {
        let out = env.run_hwbox(args);
        assert!(
            out.stderr.is_empty(),
            "hwbox api MUST emit 0 bytes stderr for {args:?}, got: {:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.status.code(),
            Some(expect_code),
            "unexpected exit code for {args:?}; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stdout = String::from_utf8(out.stdout).expect("UTF-8 stdout");
        assert!(stdout.ends_with('\n'), "expected trailing newline");
        let line = stdout.strip_suffix('\n').unwrap_or(&stdout);
        assert!(
            !line.contains('\n') && !line.contains('\r'),
            "API envelope must be strictly single-line: {line:?}"
        );
        assert!(
            !line.bytes().any(|b| b < 0x20 || b == 0x7F),
            "API envelope leaked raw control characters: {line:?}"
        );
        let parsed: Value = serde_json::from_str(line).expect("valid JSON envelope");
        (line.to_string(), parsed)
    };

    let (v1_line, v1) = run_api(
        &["api", "version", "--api", "1", "--request-id", "req-v1"],
        0,
    );
    assert_eq!(v1["ok"], true);
    assert_eq!(v1["request_id"], "req-v1");
    assert_eq!(v1["data"]["api_versions"], serde_json::json!([1]));

    let (_v99_line, v99) = run_api(&["api", "version", "--api", "99"], 0);
    assert_eq!(v99["ok"], true);
    assert_eq!(v99["data"]["api_versions"], serde_json::json!([1]));

    let (st1_line, st1) = run_api(
        &[
            "api",
            "status",
            "--api",
            "1",
            "--state-dir",
            &state,
            "--config",
            &cfg,
        ],
        0,
    );
    assert_eq!(st1["ok"], true);
    assert_eq!(st1["data"]["incident_count"], 1);
    assert_eq!(st1["data"]["latest_incident_id"], inc_id);

    let (st2_line, st2) = run_api(
        &[
            "api",
            "status",
            "--api",
            "2",
            "--state-dir",
            &state,
            "--config",
            &cfg,
        ],
        1,
    );
    assert_eq!(st2["ok"], false);
    assert_eq!(st2["error"]["code"], "unsupported_api_version");

    let (latest_line, latest) = run_api(
        &[
            "api",
            "latest",
            "--api",
            "1",
            "--state-dir",
            &state,
            "--config",
            &cfg,
        ],
        0,
    );
    assert_eq!(latest["ok"], true);
    assert_eq!(latest["data"]["incident_id"], inc_id);
    assert_eq!(
        latest["data"]["host"]["hostname"],
        "node-sim-01\u{FFFD}\u{FFFD}"
    );

    let (_list_line, list) = run_api(
        &[
            "api",
            "list",
            "--api",
            "1",
            "--limit",
            "5",
            "--state-dir",
            &state,
            "--config",
            &cfg,
        ],
        0,
    );
    assert_eq!(list["ok"], true);
    assert_eq!(list["data"]["incidents"], serde_json::json!([inc_id]));

    let (rep_line, rep) = run_api(
        &[
            "api",
            "report",
            "--api",
            "1",
            "--incident",
            &inc_id,
            "--state-dir",
            &state,
            "--config",
            &cfg,
        ],
        0,
    );
    assert_eq!(rep["ok"], true);
    assert_eq!(rep["data"]["incident_id"], inc_id);

    let (_bad_api_line, bad_api) =
        run_api(&["api", "status", "--api", "01", "--state-dir", &state], 1);
    assert_eq!(bad_api["ok"], false);
    assert_eq!(bad_api["error"]["code"], "usage");

    let (bad_req_line, bad_req) = run_api(
        &[
            "api",
            "status",
            "--api",
            "1",
            "--request-id",
            "bad id",
            "--state-dir",
            &state,
        ],
        1,
    );
    assert_eq!(bad_req["ok"], false);
    assert_eq!(bad_req["request_id"], Value::Null);
    assert_eq!(bad_req["error"]["code"], "usage");

    let (bogus_line, bogus) = run_api(
        &[
            "--bogus",
            "api",
            "status",
            "--api",
            "1",
            "--request-id",
            "req-ok_1",
        ],
        1,
    );
    assert_eq!(bogus["ok"], false);
    assert_eq!(bogus["request_id"], "req-ok_1");
    assert_eq!(bogus["error"]["code"], "usage");
    assert_eq!(bogus["error"]["reason"], "unexpected_leading_args");

    // Control-char injection via CLI argument must be sanitized with U+FFFD
    let (ctrl_line, ctrl) = run_api(
        &[
            "--bogus\x07\x1f",
            "api",
            "status",
            "--api",
            "1",
            "--request-id",
            "req-ctrl_1",
        ],
        1,
    );
    assert_eq!(ctrl["ok"], false);
    assert_eq!(ctrl["request_id"], "req-ctrl_1");
    assert_eq!(ctrl["error"]["code"], "usage");
    assert_eq!(
        ctrl["error"]["details"]["leading_args"][0],
        "--bogus\u{FFFD}\u{FFFD}"
    );

    // Draft-07 JSON Schema validation against REAL hwbox outputs
    let api_samples = [
        ("api_v1.json", v1_line),
        ("api_status.json", st1_line),
        ("api_v2_err.json", st2_line),
        ("api_latest.json", latest_line),
        ("api_report.json", rep_line),
        ("api_bad_req.json", bad_req_line),
        ("api_bogus.json", bogus_line),
        ("api_ctrl.json", ctrl_line),
    ];
    for (fname, content) in api_samples {
        let p = env.root.join(fname);
        fs::write(&p, content).expect("write api json");
        assert_matches_draft7_schema("schemas/hwbox-api-v1.schema.json", &p);
    }

    // Validate REAL report.json against schemas/report-v1.schema.json
    assert_matches_draft7_schema(
        "schemas/report-v1.schema.json",
        &inc_dir.join("report.json"),
    );

    // Validate REAL FaultEvent against schemas/event-v1.schema.json
    let first_event = real_report["events"]
        .as_array()
        .expect("events array")
        .first()
        .expect("expected at least one FaultEvent");
    let ev_path = env.root.join("real_event.json");
    fs::write(
        &ev_path,
        serde_json::to_vec_pretty(first_event).expect("serialize FaultEvent"),
    )
    .expect("write real_event.json");
    assert_matches_draft7_schema("schemas/event-v1.schema.json", &ev_path);
}

#[test]
fn e2e_10_fifo_55_to_50_quota_and_bundle_redact() {
    let env = TestEnv::new("10-fifo-bundle");
    env.write_base_host("aaaaaaaa-1111-2222-3333-444444444444", "node-sim-01");

    // Populate SMBIOS DIMM (SN-SIM-0001) + EDAC UE + raw pstore/journal text mentioning hostname & serial
    let dmi = build_smbios_dmi_with_dimm(
        0x0011,
        65536,
        5600,
        5600,
        "DIMM_A1",
        "NODE 0 CHANNEL 0",
        "SimMem",
        "SN-SIM-0001",
        "PN-SIM-DDR5",
    );
    env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);
    let cper_block = build_cper_platform_memory_block(0x0011, true);
    let bert_hdr = build_bert_header(cper_block.len() as u32);
    env.write_sysfs("sys/firmware/acpi/tables/BERT", &bert_hdr);
    env.write_sysfs("sys/firmware/acpi/tables/data/BERT", &cper_block);
    env.write_sysfs(
        "sys/devices/system/edac/mc/mc0/dimm0/dimm_label",
        b"DIMM_A1\n",
    );
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"1\n");
    env.write_sysfs(
        "sys/fs/pstore/dmesg-efi-1",
        b"hostname: node-sim-01\nKernel panic - not syncing: fault on node-sim-01 dimm SN-SIM-0001\n",
    );
    env.write_sysfs(
        "sys/fs/pstore/dmesg-efi-2.enc.z",
        &zlib_compress(b"hostname=node-sim-01\nOops on node-sim-01 serial SN-SIM-0001\n"),
    );

    // Run 55 consecutive `hwbox collect --force` invocations
    let mut created_ids = Vec::with_capacity(55);
    for _ in 0..55 {
        let out = env.run_collect_force();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let id = stdout
            .split_whitespace()
            .nth(3)
            .expect("parse saved incident_id from stdout")
            .to_string();
        created_ids.push(id);
    }

    for pair in created_ids.windows(2) {
        assert!(
            pair[0] < pair[1],
            "incident IDs must be strictly ascending: {} vs {}",
            pair[0],
            pair[1]
        );
    }

    // Verify FIFO quota retained exactly 50 incidents (oldest 5 pruned)
    let remaining_dirs = env.list_incident_dirs();
    assert_eq!(
        remaining_dirs.len(),
        50,
        "expected exactly 50 incident dirs after 55 collects"
    );
    let remaining_names: Vec<String> = remaining_dirs
        .iter()
        .filter_map(|p| p.file_name().and_then(|s| s.to_str()).map(str::to_string))
        .collect();
    for pruned in &created_ids[..5] {
        assert!(
            !remaining_names.contains(pruned),
            "oldest incident {pruned} should have been pruned"
        );
    }
    for kept in &created_ids[5..] {
        assert!(
            remaining_names.contains(kept),
            "retained incident {kept} should still exist"
        );
    }

    // Verify `hwbox events --limit 10` works
    let cfg = env.config_path.to_string_lossy().into_owned();
    let state = env.state_dir.to_string_lossy().into_owned();
    let ev_out = env.run_hwbox(&[
        "events",
        "--limit",
        "10",
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(
        ev_out.status.success(),
        "hwbox events --limit 10 failed: {}",
        String::from_utf8_lossy(&ev_out.stderr)
    );
    let ev_stdout = String::from_utf8_lossy(&ev_out.stdout);
    let ev_lines: Vec<&str> = ev_stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        ev_lines.len(),
        10,
        "expected 10 event lines, got {}",
        ev_lines.len()
    );

    // Run `hwbox bundle latest -o <bundle.tar.gz> --redact`
    let bundle_path = env.root.join("support-redacted.tar.gz");
    let bundle_out = env.run_hwbox(&[
        "bundle",
        "latest",
        "-o",
        &bundle_path.to_string_lossy(),
        "--redact",
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(
        bundle_out.status.success(),
        "hwbox bundle --redact failed: {}",
        String::from_utf8_lossy(&bundle_out.stderr)
    );

    // Unpack tarball and verify redaction across report.json and raw text files
    let raw_tar_gz = fs::read(&bundle_path).expect("read bundle.tar.gz");
    let mut archive = tar::Archive::new(GzDecoder::new(raw_tar_gz.as_slice()));
    let mut saw_report = false;
    let mut saw_plain_pstore = false;
    let mut saw_zlib_pstore = false;
    let mut leaks: Vec<String> = Vec::new();

    for entry in archive.entries().expect("tar entries") {
        let mut entry = entry.expect("tar entry");
        let path = entry
            .path()
            .expect("entry path")
            .to_string_lossy()
            .to_string();
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes).expect("read entry bytes");

        if path.ends_with("/report.json") {
            saw_report = true;
            let content = String::from_utf8(bytes).expect("utf8 report.json");
            if content.contains("node-sim-01") {
                leaks.push(format!("hostname leaked in {path}"));
            }
            if content.contains("SN-SIM-0001") {
                leaks.push(format!("serial SN-SIM-0001 leaked in {path}"));
            }
            let parsed: Value = serde_json::from_str(&content).expect("parse redacted report.json");
            assert_eq!(parsed["host"]["hostname"], "REDACTED-HOST");
            let edac_ev = parsed["events"]
                .as_array()
                .expect("events")
                .iter()
                .find(|e| e["code"] == "EDAC_MEM_UE")
                .expect("EDAC_MEM_UE event");
            assert_eq!(edac_ev["details"]["serial"], "REDACTED");
        } else if path.ends_with("/raw/pstore/dmesg-efi-1") {
            saw_plain_pstore = true;
            let content = String::from_utf8(bytes).expect("utf8 pstore text");
            if content.contains("node-sim-01") {
                leaks.push(format!("hostname leaked in {path}: {content}"));
            }
            if content.contains("SN-SIM-0001") {
                leaks.push(format!("serial SN-SIM-0001 leaked in {path}: {content}"));
            }
            assert!(content.contains("REDACTED-HOST"));
        } else if path.ends_with("/raw/pstore/dmesg-efi-2.enc.z") {
            saw_zlib_pstore = true;
            let mut dec = ZlibDecoder::new(bytes.as_slice());
            let mut plain = String::new();
            dec.read_to_string(&mut plain)
                .expect("decompress redacted pstore .enc.z");
            if plain.contains("node-sim-01") {
                leaks.push(format!("hostname leaked in {path}: {plain}"));
            }
            if plain.contains("SN-SIM-0001") {
                leaks.push(format!("serial SN-SIM-0001 leaked in {path}: {plain}"));
            }
            assert!(plain.contains("REDACTED-HOST"));
        }
    }

    assert!(saw_report, "bundle missing report.json");
    assert!(saw_plain_pstore, "bundle missing raw/pstore/dmesg-efi-1");
    assert!(
        saw_zlib_pstore,
        "bundle missing raw/pstore/dmesg-efi-2.enc.z"
    );
    assert!(
        leaks.is_empty(),
        "redaction leaks detected in bundle --redact:\n{}",
        leaks.join("\n")
    );
}
