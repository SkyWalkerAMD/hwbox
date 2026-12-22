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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::read::{GzDecoder, ZlibDecoder};
use flate2::write::ZlibEncoder;
use flate2::Compression;
use hwbox_decode::classifier::{classify_incident, ClassificationInput};
use hwbox_decode::cper::{
    GUID_IA32_X64_CACHE_CHECK, GUID_IA32_X64_PROC, GUID_PCIE_ERROR, GUID_PLATFORM_MEMORY,
};
use hwbox_decode::ipmi::{
    calibrate_bmc_clock, decode_sel_record, ipmi_to_fault_events_with_clock_check, ChassisStatus,
    RestartCause,
};
use hwbox_decode::timeline::build_timeline;
use hwbox_decode::wtmp::{
    compute_boot_continuity, parse_wtmp_binary, UTMP_RECORD_SIZE, UT_BOOT_TIME, UT_RUN_LVL,
};
use hwbox_os::fs_atomic::write_file_atomic;
use hwbox_proto::hash::{boot_id_hash, sha256_hex};
use hwbox_proto::ingest::{
    IngestFrameV1, FRAME_MAGIC, FRAME_SIZE, FRAME_TYPE_FAULT_PULSE, FRAME_TYPE_MARKER,
    FRAME_TYPE_TELEMETRY, MARKER_RUNTIME_FAULT, MARKER_SERVICE_STOP, MARKER_SHUTDOWN_SIGNAL,
    MARKER_WATCH_START, PRESENCE_CORE_MHZ_AVG, PRESENCE_CORE_MHZ_MAX, PRESENCE_CPU_TEMP,
    PRESENCE_DRAM_POWER, PRESENCE_MEM_MTS, PRESENCE_PKG_POWER, PRESENCE_PSU_INPUT,
    PRESENCE_THROTTLE, PRESENCE_TJMAX, PRESENCE_UNCORE_MHZ, PRESENCE_VCORE, PRESENCE_VRM_TEMP,
    PROVIDER_EXEC_JSON, PROVIDER_NATIVE, PROVIDER_STATE_FALLBACK, PROVIDER_STATE_OK,
    PROVIDER_TURBOSTAT, THROTTLE_PROCHOT, THROTTLE_PSU_REDUNDANCY_LOST, THROTTLE_THERMAL,
};
use hwbox_proto::report::{IncidentKind, IncidentReport, RebootCategory, VerdictPriority};
use hwbox_proto::udp::{
    compute_packet_hmac, HwboxUdpPacketV1, UDP_OFF_HMAC_SHA256, UDP_OFF_HOSTNAME,
    UDP_OFF_HOSTNAME_LEN,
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

    fn run_collect(&self) -> Output {
        let cfg = self.config_path.to_string_lossy().into_owned();
        let state = self.state_dir.to_string_lossy().into_owned();
        let out = self.run_hwbox(&["collect", "--config", &cfg, "--state-dir", &state]);
        assert!(
            out.status.success(),
            "hwbox collect failed: status={:?}\nstdout={}\nstderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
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

fn assert_json_stdin_matches_draft7_schema(schema_rel: &str, json_str: &str) {
    let root = repo_root();
    let script = root.join("tests").join("validate_schemas.py");
    let schema = root.join(schema_rel);

    let mut cmd = match detect_schema_runner() {
        SchemaRunner::Python(py) => {
            let mut c = Command::new(py);
            c.arg(&script).arg("--schema").arg(&schema).arg("-");
            c
        }
        SchemaRunner::Uv => {
            let mut c = Command::new("uv");
            c.args(["run", "--with", "jsonschema", "python"])
                .arg(&script)
                .arg("--schema")
                .arg(&schema)
                .arg("-");
            c
        }
    };
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn validate_schemas.py");
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(json_str.as_bytes())
            .expect("write json to validate_schemas.py stdin");
    }
    let out = child
        .wait_with_output()
        .expect("wait for validate_schemas.py");
    assert!(
        out.status.success(),
        "Draft-07 stdin schema validation FAILED against {schema_rel}:\ninput={json_str}\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[allow(clippy::too_many_arguments)]
fn write_pcie_fixture(
    env: &TestEnv,
    dir_name: &str,
    vendor: &str,
    device: &str,
    class_hex: &str,
    cur_width: u32,
    max_width: u32,
    parent_bdf: Option<&str>,
    aer_nonfatal: Option<&str>,
) {
    let base = format!("sys/bus/pci/devices/{dir_name}");
    env.write_sysfs(&format!("{base}/vendor"), format!("{vendor}\n").as_bytes());
    env.write_sysfs(&format!("{base}/device"), format!("{device}\n").as_bytes());
    env.write_sysfs(
        &format!("{base}/class"),
        format!("{class_hex}\n").as_bytes(),
    );
    env.write_sysfs(&format!("{base}/current_link_speed"), b"16.0 GT/s PCIe\n");
    env.write_sysfs(&format!("{base}/max_link_speed"), b"16.0 GT/s PCIe\n");
    env.write_sysfs(
        &format!("{base}/current_link_width"),
        format!("{cur_width}\n").as_bytes(),
    );
    env.write_sysfs(
        &format!("{base}/max_link_width"),
        format!("{max_width}\n").as_bytes(),
    );
    if let Some(parent) = parent_bdf {
        env.write_sysfs(
            &format!("{base}/parent_bdf"),
            format!("{parent}\n").as_bytes(),
        );
    }
    env.write_sysfs(&format!("{base}/aer_dev_correctable"), b"TOTAL_ERR_COR 0\n");
    env.write_sysfs(
        &format!("{base}/aer_dev_nonfatal"),
        aer_nonfatal.unwrap_or("TOTAL_ERR_NONFATAL 0\n").as_bytes(),
    );
    env.write_sysfs(&format!("{base}/aer_dev_fatal"), b"TOTAL_ERR_FATAL 0\n");
}

fn write_block_fixture(
    env: &TestEnv,
    name: &str,
    removable: u8,
    size_sectors: u64,
    scsi_type: Option<u32>,
    ioerr_hex: &str,
) {
    let base = format!("sys/block/{name}");
    env.write_sysfs(
        &format!("{base}/removable"),
        format!("{removable}\n").as_bytes(),
    );
    env.write_sysfs(
        &format!("{base}/size"),
        format!("{size_sectors}\n").as_bytes(),
    );
    if let Some(st) = scsi_type {
        env.write_sysfs(&format!("{base}/device/type"), format!("{st}\n").as_bytes());
    }
    env.write_sysfs(
        &format!("{base}/device/ioerr_cnt"),
        format!("{ioerr_hex}\n").as_bytes(),
    );
}

fn assert_no_bare_pstore_path(text: &str) {
    let needle = "sys/fs/pstore";
    let mut search_from = 0usize;
    while let Some(rel_idx) = text[search_from..].find(needle) {
        let abs_idx = search_from + rel_idx;
        let has_leading_slash = abs_idx > 0 && text.as_bytes()[abs_idx - 1] == b'/';
        assert!(
            has_leading_slash,
            "found bare 'sys/fs/pstore' without leading '/' at byte {abs_idx} in:\n{text}"
        );
        search_from = abs_idx + needle.len();
    }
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

#[test]
fn e2e_11_v011_pcie_bridge_and_block_static_noise_reduction() {
    let env = TestEnv::new("11-v011-noise");
    let prev_boot = "b1111111-0000-0000-0000-000000000001";
    let curr_boot = "b1111111-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-01");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    // 4 PCIe bridges (0x060400, zero AER) with various width values — NEVER emit width events.
    write_pcie_fixture(
        &env,
        "0000_00_01.0",
        "0x8086",
        "0x352a",
        "0x060400",
        4,
        16,
        None,
        None,
    );
    write_pcie_fixture(
        &env,
        "0000_00_02.0",
        "0x8086",
        "0x352b",
        "0x060400",
        2,
        16,
        None,
        None,
    );
    write_pcie_fixture(
        &env,
        "0000_00_03.0",
        "0x8086",
        "0x352c",
        "0x060400",
        2,
        8,
        None,
        None,
    );
    write_pcie_fixture(
        &env,
        "0000_00_04.0",
        "0x8086",
        "0x352d",
        "0x060400",
        4,
        4,
        None,
        None,
    );

    // 1 PCIe endpoint NIC (x2 / max x4, parent bridge max x8, zero AER -> Info static mismatch).
    write_pcie_fixture(
        &env,
        "0000_10_00.0",
        "0x8086",
        "0x15fb",
        "0x020000",
        2,
        4,
        Some("0000:00:03.0"),
        None,
    );

    // 1 PCIe endpoint (x4 / max x8, parent bridge max x4 -> effective max x4, ZERO event!).
    write_pcie_fixture(
        &env,
        "0000_20_00.0",
        "0x144d",
        "0xa808",
        "0x010802",
        4,
        8,
        Some("0000:00:04.0"),
        None,
    );

    // 2 real non-removable SSDs (sda, sdb) with static baseline ioerr_cnt=0x6 -> Info only.
    write_block_fixture(&env, "sda", 0, 1_000_000_000, Some(0), "0x6");
    write_block_fixture(&env, "sdb", 0, 1_000_000_000, Some(0), "0x6");
    // 1 USB virtual disk (sdc: removable=1, size=0, ioerr_cnt=0x3de [990]) -> filtered!
    write_block_fixture(&env, "sdc", 1, 0, None, "0x3de");
    // 1 virtual CD-ROM (sr0: removable=1, size=2048, scsi_type=5, ioerr_cnt=0x21 [33]) -> filtered!
    write_block_fixture(&env, "sr0", 1, 2048, Some(5), "0x21");

    // Previous-boot blackbox frames with clean telemetry -> triggers P4 silent_hard_reset.
    let mut frames = Vec::new();
    for t in 0..5u64 {
        let mut f = IngestFrameV1::new_telemetry(
            t + 1,
            prev_boot,
            (500 + t) * 1_000_000_000,
            (1_700_011_000 + t as i64) * 1_000_000_000,
        );
        f.set_pkg_power_mw(Some(190_000));
        f.set_cpu_temp_max_mc(Some(64_000));
        f.set_tjmax_mc(Some(100_000));
        frames.push(f);
    }
    env.write_ring(&frames, 16);

    env.run_collect_force();

    let (_inc_dir, report) = env.load_latest_report();
    assert_eq!(report["verdict"]["priority"], "P4");
    assert_eq!(report["verdict"]["category"], "silent_hard_reset");

    // Precursors and secondary_evidence_ids MUST be strictly empty.
    let precursors = report["silent_reset_summary"]["precursor_soft_errors_5m"]
        .as_array()
        .expect("precursor_soft_errors_5m array");
    assert!(
        precursors.is_empty(),
        "expected empty precursor_soft_errors_5m, got: {precursors:?}"
    );
    let secondary = report["verdict"]["secondary_evidence_ids"]
        .as_array()
        .expect("secondary_evidence_ids array");
    assert!(
        secondary.is_empty(),
        "expected empty secondary_evidence_ids, got: {secondary:?}"
    );

    // ZERO warning/error/fatal events across report.events; only static Info baselines allowed.
    let events = report["events"].as_array().expect("events array");
    for ev in events {
        assert_eq!(
            ev["severity"], "info",
            "unexpected non-info event in static clean boot: {ev}"
        );
    }

    // Zero bridge events, zero sdc/sr0 events, zero event for parent-clamped 0000:20:00.0.
    for forbidden_bdf in [
        "0000:00:01.0",
        "0000:00:02.0",
        "0000:00:03.0",
        "0000:00:04.0",
        "0000:20:00.0",
    ] {
        assert!(
            !events
                .iter()
                .any(|e| e["details"]["bdf"].as_str() == Some(forbidden_bdf)),
            "unexpected event for {forbidden_bdf}: {events:?}"
        );
    }
    for filtered_blk in ["sdc", "sr0"] {
        assert!(
            !events
                .iter()
                .any(|e| e["details"]["device"].as_str() == Some(filtered_blk)),
            "filtered block device {filtered_blk} leaked an event: {events:?}"
        );
    }

    // NIC static mismatch + sda/sdb static baselines present as Info.
    let nic_ev = events
        .iter()
        .find(|e| {
            e["code"] == "PCIE_LINK_WIDTH_STATIC_MISMATCH"
                && e["details"]["bdf"].as_str() == Some("0000:10:00.0")
        })
        .expect("expected Info PCIE_LINK_WIDTH_STATIC_MISMATCH for 0000:10:00.0");
    assert_eq!(nic_ev["severity"], "info");
    assert_eq!(nic_ev["details"]["static_zero_aer"], true);
    assert_eq!(nic_ev["details"]["effective_max_link_width"], 4);
    assert_eq!(nic_ev["details"]["parent_max_link_width"], 8);

    for ssd in ["sda", "sdb"] {
        let blk_ev = events
            .iter()
            .find(|e| {
                e["code"] == "BLOCK_IOERR_CNT" && e["details"]["device"].as_str() == Some(ssd)
            })
            .unwrap_or_else(|| panic!("expected Info BLOCK_IOERR_CNT for {ssd}"));
        assert_eq!(blk_ev["severity"], "info");
        assert_eq!(blk_ev["details"]["mode"], "static_baseline");
        assert_eq!(blk_ev["details"]["ioerr_cnt"], 6);
    }

    // collectors_status for nvme reports skipped_removable_or_virtual=2.
    let nvme_status = report["collectors_status"]
        .as_array()
        .expect("collectors_status array")
        .iter()
        .find(|c| c["name"] == "nvme")
        .expect("nvme collector status");
    assert!(
        nvme_status["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("skipped_removable_or_virtual=2"),
        "unexpected nvme collector detail: {nvme_status}"
    );
}

#[test]
fn e2e_12_v011_pcie_aer_and_watch_runtime_escalations() {
    // Part (a): PCIe endpoint (x2/max x4, parent_max=8) WITH non-zero aer_dev_nonfatal ->
    // emits PCIE_AER_NONFATAL (error) + PCIE_LINK_WIDTH_DEGRADED (warning, static_zero_aer=false),
    // populates correlations & secondary_evidence_ids.
    {
        let env = TestEnv::new("12a-v011-aer-esc");
        env.write_base_host("b1222222-0000-0000-0000-000000000001", "node-sim-01");
        write_pcie_fixture(
            &env,
            "0000_00_03.0",
            "0x8086",
            "0x352c",
            "0x060400",
            8,
            8,
            None,
            None,
        );
        write_pcie_fixture(
            &env,
            "0000_10_00.0",
            "0x8086",
            "0x15fb",
            "0x020000",
            2,
            4,
            Some("0000:00:03.0"),
            Some("CmpltTO 2\nTOTAL_ERR_NONFATAL 2\n"),
        );

        env.run_collect_force();
        let (_inc_dir, report) = env.load_latest_report();
        let events = report["events"].as_array().expect("events array");

        let aer_ev = events
            .iter()
            .find(|e| e["code"] == "PCIE_AER_NONFATAL")
            .expect("expected PCIE_AER_NONFATAL");
        assert_eq!(aer_ev["severity"], "error");
        let aer_id = aer_ev["event_id"].as_str().expect("aer event_id");

        let width_ev = events
            .iter()
            .find(|e| e["code"] == "PCIE_LINK_WIDTH_DEGRADED")
            .expect("expected PCIE_LINK_WIDTH_DEGRADED");
        assert_eq!(width_ev["severity"], "warning");
        assert_eq!(width_ev["details"]["static_zero_aer"], false);
        assert_eq!(width_ev["details"]["effective_max_link_width"], 4);
        let width_id = width_ev["event_id"].as_str().expect("width event_id");

        let correlations = report["correlations"]
            .as_array()
            .expect("correlations array");
        assert!(
            correlations.iter().any(|g| {
                g["key"]["kind"] == "pcie_bdf"
                    && g["key"]["value"] == "0000:10:00.0"
                    && g["event_ids"]
                        .as_array()
                        .map(|arr| {
                            arr.iter().any(|id| id == aer_id)
                                && arr.iter().any(|id| id == width_id)
                        })
                        .unwrap_or(false)
            }),
            "expected correlation on 0000:10:00.0 linking {aer_id} and {width_id}: {correlations:?}"
        );

        let secondary: Vec<&str> = report["verdict"]["secondary_evidence_ids"]
            .as_array()
            .expect("secondary_evidence_ids")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            secondary.contains(&aer_id) && secondary.contains(&width_id),
            "expected both {aer_id} and {width_id} in secondary_evidence_ids: {secondary:?}"
        );
    }

    // Part (b): Live multi-tick `hwbox watch` runtime escalations:
    // mutate endpoint current_link_width 8 -> 4 AND sda ioerr_cnt 0x6 -> 0x9 (while bumping
    // removable sdc ioerr_cnt) -> emits PCIE_LINK_WIDTH_RUNTIME_DROP (warning) +
    // BLOCK_IOERR_INCREMENT (error, delta=3), ignores sdc, writes FRAME_TYPE_FAULT_PULSE,
    // and freezes RuntimeFault incident(s).
    {
        let env = TestEnv::new("12b-v011-watch-esc");
        env.write_base_host("b1222222-0000-0000-0000-000000000002", "node-sim-01");
        env.write_config(&[], None, 120);

        write_pcie_fixture(
            &env,
            "0000_00_03.0",
            "0x8086",
            "0x352c",
            "0x060400",
            8,
            8,
            None,
            None,
        );
        write_pcie_fixture(
            &env,
            "0000_10_00.0",
            "0x8086",
            "0x15fb",
            "0x020000",
            8,
            8,
            Some("0000:00:03.0"),
            None,
        );
        write_block_fixture(&env, "sda", 0, 1_000_000_000, Some(0), "0x6");
        write_block_fixture(&env, "sdc", 1, 0, None, "0x10");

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

        // Wait for tick 1 telemetry frame so initial baselines are established.
        let ring_path = env.state_dir.join("blackbox.ring");
        let base_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if ring_path.is_file() {
                let frames = read_ring_frames(&ring_path);
                if frames.iter().any(|f| f.frame_type == FRAME_TYPE_TELEMETRY) {
                    break;
                }
            }
            assert!(
                Instant::now() < base_deadline,
                "timed out waiting for watch tick 1 baseline"
            );
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            env.list_incident_dirs().is_empty(),
            "baseline tick must not freeze any incident"
        );

        // Atomically mutate PCIe endpoint width (8 -> 4), real SSD sda ioerr_cnt (0x6 -> 0x9),
        // and removable USB sdc ioerr_cnt (0x10 -> 0x50).
        let mutations = [
            (
                env.sysroot
                    .join("sys/bus/pci/devices/0000_10_00.0/current_link_width"),
                &b"4\n"[..],
            ),
            (
                env.sysroot.join("sys/block/sda/device/ioerr_cnt"),
                &b"0x9\n"[..],
            ),
            (
                env.sysroot.join("sys/block/sdc/device/ioerr_cnt"),
                &b"0x50\n"[..],
            ),
        ];
        for (path, bytes) in mutations {
            let mut ok = false;
            for _ in 0..20 {
                if write_file_atomic(&path, bytes).is_ok() {
                    ok = true;
                    break;
                }
                thread::sleep(Duration::from_millis(15));
            }
            assert!(ok, "failed atomic mutation on {}", path.display());
        }

        // Wait until both runtime events are persisted across frozen runtime_fault incident(s)
        // and FRAME_TYPE_FAULT_PULSE is present in blackbox.ring.
        let esc_deadline = Instant::now() + Duration::from_secs(5);
        let all_reports: Vec<Value> = loop {
            let mut reports = Vec::new();
            let mut saw_width_drop = false;
            let mut saw_block_inc = false;
            for dir in env.list_incident_dirs() {
                let raw =
                    fs::read_to_string(dir.join("report.json")).expect("read frozen report.json");
                let rep: Value = serde_json::from_str(&raw).expect("parse frozen report.json");
                if let Some(evs) = rep["events"].as_array() {
                    if evs.iter().any(|e| {
                        e["code"] == "PCIE_LINK_WIDTH_RUNTIME_DROP" && e["severity"] == "warning"
                    }) {
                        saw_width_drop = true;
                    }
                    if evs.iter().any(|e| {
                        e["code"] == "BLOCK_IOERR_INCREMENT"
                            && e["severity"] == "error"
                            && e["details"]["device"] == "sda"
                            && e["details"]["delta"] == 3
                    }) {
                        saw_block_inc = true;
                    }
                }
                reports.push(rep);
            }
            let has_pulse = read_ring_frames(&ring_path)
                .iter()
                .any(|f| f.frame_type == FRAME_TYPE_FAULT_PULSE);
            if saw_width_drop && saw_block_inc && has_pulse {
                break reports;
            }
            assert!(
                Instant::now() < esc_deadline,
                "timed out waiting for watch escalations (width_drop={saw_width_drop}, block_inc={saw_block_inc}, has_pulse={has_pulse})"
            );
            thread::sleep(Duration::from_millis(30));
        };

        watch.kill_and_wait();

        assert!(!all_reports.is_empty());
        for rep in &all_reports {
            assert_eq!(rep["kind"], "runtime_fault");
            for ev in rep["events"].as_array().expect("events array") {
                assert_ne!(
                    ev["details"]["device"].as_str(),
                    Some("sdc"),
                    "removable sdc must be ignored by watch: {ev}"
                );
            }
        }

        let frames = read_ring_frames(&ring_path);
        let pulse = frames
            .iter()
            .find(|f| f.frame_type == FRAME_TYPE_FAULT_PULSE)
            .expect("expected FRAME_TYPE_FAULT_PULSE");
        assert_eq!(pulse.marker_code, MARKER_RUNTIME_FAULT);
        let detail = pulse.marker_detail_str();
        assert!(
            detail == "PCIE_LINK_WIDTH_RUNTIME_DROP" || detail == "BLOCK_IOERR_INCREMENT",
            "unexpected fault pulse detail: {detail}"
        );
    }
}

#[test]
fn e2e_13_v011_api_status_tail_observability_and_schema() {
    let env = TestEnv::new("13-v011-api-status");
    let boot_id = "b1333333-0000-0000-0000-000000000001";
    env.write_base_host(boot_id, "node-sim-01");

    let cfg = env.config_path.to_string_lossy().into_owned();
    let state = env.state_dir.to_string_lossy().into_owned();
    let ring_path = env.state_dir.join("blackbox.ring");

    let call_status = |req_id: &str| -> (String, Value) {
        let out = env.run_hwbox(&[
            "api",
            "status",
            "--api",
            "1",
            "--request-id",
            req_id,
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(
            out.stderr.is_empty(),
            "hwbox api status MUST emit 0 bytes stderr, got: {:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.code(), Some(0));
        let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
        assert!(stdout.ends_with('\n'));
        let line = stdout.strip_suffix('\n').unwrap_or(&stdout);
        assert!(
            !line.contains('\n') && !line.contains('\r'),
            "status envelope must be single-line: {line:?}"
        );
        assert_json_stdin_matches_draft7_schema("schemas/hwbox-api-v1.schema.json", line);
        let val: Value = serde_json::from_str(line).expect("parse status json");
        assert_eq!(val["ok"], true);
        assert_eq!(val["product_version"], hwbox_proto::PRODUCT_VERSION);
        assert_eq!(val["request_id"], req_id);
        (line.to_string(), val)
    };

    // State (1): No blackbox.ring -> all tail fields null/0 and ring MUST NOT be created.
    assert!(!ring_path.exists());
    let (_s1_line, s1) = call_status("req-status-1");
    assert!(
        !ring_path.exists(),
        "api status must NEVER create blackbox.ring"
    );
    assert_eq!(s1["data"]["ring_exists"], false);
    assert_eq!(s1["data"]["ring_valid_frames"], 0);
    assert_eq!(s1["data"]["last_seq"], Value::Null);
    assert_eq!(s1["data"]["last_frame_age_s"], Value::Null);
    assert_eq!(s1["data"]["active_provider_kind"], Value::Null);
    assert_eq!(s1["data"]["provider_state"], Value::Null);

    // State (2): 5 valid turbostat/ok frames + 1 torn/corrupted trailing slot.
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_secs() as i64;
    let total_slots = 16usize;
    let mut ring_buf = vec![0u8; total_slots * FRAME_SIZE];
    for seq in 1..=5u64 {
        let wall_ns = (now_s - (10 - seq as i64)).saturating_mul(1_000_000_000);
        let mut f = IngestFrameV1::new_telemetry(seq, boot_id, seq * 1_000_000_000, wall_ns);
        f.provider_kind = PROVIDER_TURBOSTAT;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_pkg_power_mw(Some(240_000));
        let off = ((seq as usize) % total_slots) * FRAME_SIZE;
        ring_buf[off..off + FRAME_SIZE].copy_from_slice(&f.encode());
    }
    // Write torn/corrupted trailing slot at slot 6 (valid prefix + garbage suffix -> CRC fails).
    let mut torn = IngestFrameV1::new_telemetry(
        6,
        boot_id,
        6_000_000_000,
        (now_s - 4).saturating_mul(1_000_000_000),
    )
    .encode();
    for b in &mut torn[128..FRAME_SIZE] {
        *b = 0xA5;
    }
    ring_buf[6 * FRAME_SIZE..7 * FRAME_SIZE].copy_from_slice(&torn);
    fs::write(&ring_path, &ring_buf).expect("write state 2 ring");

    let (_s2_line, s2) = call_status("req-status-2");
    assert_eq!(s2["data"]["ring_exists"], true);
    assert_eq!(s2["data"]["ring_valid_frames"], 5);
    assert_eq!(s2["data"]["last_seq"], 5);
    let age2 = s2["data"]["last_frame_age_s"]
        .as_i64()
        .expect("non-null integer last_frame_age_s");
    assert!(age2 >= 0, "expected last_frame_age_s >= 0, got {age2}");
    assert_eq!(s2["data"]["active_provider_kind"], "turbostat");
    assert_eq!(s2["data"]["provider_state"], "ok");

    // State (3): Replace slot 6 with a valid degraded native/fallback tail frame.
    let mut fallback_frame = IngestFrameV1::new_telemetry(
        6,
        boot_id,
        6_000_000_000,
        (now_s - 2).saturating_mul(1_000_000_000),
    );
    fallback_frame.provider_kind = PROVIDER_NATIVE;
    fallback_frame.provider_state = PROVIDER_STATE_FALLBACK;
    fallback_frame.set_cpu_temp_max_mc(Some(72_000));
    ring_buf[6 * FRAME_SIZE..7 * FRAME_SIZE].copy_from_slice(&fallback_frame.encode());
    fs::write(&ring_path, &ring_buf).expect("write state 3 ring");

    let (_s3_line, s3) = call_status("req-status-3");
    assert_eq!(s3["data"]["ring_exists"], true);
    assert_eq!(s3["data"]["ring_valid_frames"], 6);
    assert_eq!(s3["data"]["last_seq"], 6);
    let age3 = s3["data"]["last_frame_age_s"]
        .as_i64()
        .expect("non-null integer last_frame_age_s");
    assert!(age3 >= 0, "expected last_frame_age_s >= 0, got {age3}");
    assert_eq!(s3["data"]["active_provider_kind"], "native");
    assert_eq!(s3["data"]["provider_state"], "fallback");
}

#[test]
fn e2e_14_v011_doctor_leading_slash_paths() {
    // Case A: Mounted sys/fs/pstore -> "/sys/fs/pstore mounted" with zero bare "sys/fs/pstore".
    {
        let env = TestEnv::new("14a-v011-doc-pstore-ok");
        env.write_base_host("b1444444-0000-0000-0000-000000000001", "node-sim-01");
        env.write_sysfs("sys/fs/pstore/dmesg-efi-1", b"clean boot\n");

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();

        let human = env.run_hwbox(&["doctor", "--config", &cfg, "--state-dir", &state]);
        assert!(
            human.status.success(),
            "hwbox doctor failed: {}",
            String::from_utf8_lossy(&human.stderr)
        );
        let human_out = String::from_utf8_lossy(&human.stdout);
        assert!(
            human_out.contains("/sys/fs/pstore mounted"),
            "missing '/sys/fs/pstore mounted' in human output:\n{human_out}"
        );
        assert_no_bare_pstore_path(&human_out);

        let json_out_res =
            env.run_hwbox(&["doctor", "--json", "--config", &cfg, "--state-dir", &state]);
        assert!(
            json_out_res.status.success(),
            "hwbox doctor --json failed: {}",
            String::from_utf8_lossy(&json_out_res.stderr)
        );
        let json_text = String::from_utf8(json_out_res.stdout).expect("utf8 doctor json");
        assert_no_bare_pstore_path(&json_text);
        let doc: Value = serde_json::from_str(&json_text).expect("parse doctor json");
        let pstore_chk = doc["checks"]
            .as_array()
            .expect("checks array")
            .iter()
            .find(|c| c["name"] == "pstore")
            .expect("pstore check");
        assert_eq!(pstore_chk["status"], "ok");
        assert!(pstore_chk["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("/sys/fs/pstore mounted"));
    }

    // Case B: Missing sys/fs/pstore -> "/sys/fs/pstore not accessible" with zero bare "sys/fs/pstore".
    {
        let env = TestEnv::new("14b-v011-doc-pstore-missing");
        env.write_base_host("b1444444-0000-0000-0000-000000000002", "node-sim-01");

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();

        let human = env.run_hwbox(&["doctor", "--config", &cfg, "--state-dir", &state]);
        assert!(
            human.status.success(),
            "hwbox doctor failed: {}",
            String::from_utf8_lossy(&human.stderr)
        );
        let human_out = String::from_utf8_lossy(&human.stdout);
        assert!(
            human_out.contains("/sys/fs/pstore not accessible"),
            "missing '/sys/fs/pstore not accessible' in human output:\n{human_out}"
        );
        assert_no_bare_pstore_path(&human_out);

        let json_out_res =
            env.run_hwbox(&["doctor", "--json", "--config", &cfg, "--state-dir", &state]);
        assert!(
            json_out_res.status.success(),
            "hwbox doctor --json failed: {}",
            String::from_utf8_lossy(&json_out_res.stderr)
        );
        let json_text = String::from_utf8(json_out_res.stdout).expect("utf8 doctor json");
        assert_no_bare_pstore_path(&json_text);
        let doc: Value = serde_json::from_str(&json_text).expect("parse doctor json");
        let pstore_chk = doc["checks"]
            .as_array()
            .expect("checks array")
            .iter()
            .find(|c| c["name"] == "pstore")
            .expect("pstore check");
        assert_eq!(pstore_chk["status"], "warn");
        assert_eq!(pstore_chk["detail"], "/sys/fs/pstore not accessible");
    }
}

fn json_print_command(file: &Path) -> Vec<String> {
    #[cfg(windows)]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let cmd_exe = PathBuf::from(sys_root).join("System32").join("cmd.exe");
        vec![
            cmd_exe.to_string_lossy().into_owned(),
            "/C".to_string(),
            "type".to_string(),
            file.to_string_lossy().into_owned(),
        ]
    }
    #[cfg(not(windows))]
    {
        let cat = fs::canonicalize("/bin/cat")
            .or_else(|_| fs::canonicalize("/usr/bin/cat"))
            .expect("locate cat binary");
        vec![
            cat.to_string_lossy().into_owned(),
            file.to_string_lossy().into_owned(),
        ]
    }
}

fn toml_string_array(items: &[String]) -> String {
    let quoted: Vec<String> = items
        .iter()
        .map(|s| serde_json::to_string(s).expect("quote toml string"))
        .collect();
    format!("[{}]", quoted.join(", "))
}

#[test]
fn e2e_15_v012_service_restart_never_misclassified_as_p0() {
    let env = TestEnv::new("15-v012-service-restart");
    let boot_a = "b1555555-0000-0000-0000-000000000001";
    let boot_b = "b1555555-0000-0000-0000-000000000002";
    env.write_base_host(boot_b, "node-sim-01");
    fs::write(env.state_dir.join("last_boot_id"), format!("{boot_a}\n"))
        .expect("write last_boot_id");

    // Simulate a prior `systemctl restart hwbox-watch` during boot_A:
    // MARKER_SERVICE_STOP followed by MARKER_WATCH_START and 10 high-load telemetry frames,
    // then an abrupt hard reset into boot_B with no shutdown marker at the tail.
    let base_wall = 1_700_150_000_i64;
    let mut frames = Vec::new();
    frames.push(IngestFrameV1::new_marker(
        1,
        boot_a,
        10_000_000_000,
        base_wall * 1_000_000_000,
        MARKER_SERVICE_STOP,
        "service-stop",
    ));
    frames.push(IngestFrameV1::new_marker(
        2,
        boot_a,
        11_000_000_000,
        (base_wall + 1) * 1_000_000_000,
        MARKER_WATCH_START,
        "watch-start",
    ));
    for i in 0..10u64 {
        let mut f = IngestFrameV1::new_telemetry(
            3 + i,
            boot_a,
            (12 + i) * 1_000_000_000,
            (base_wall + 2 + i as i64) * 1_000_000_000,
        );
        f.set_pkg_power_mw(Some(320_000));
        f.set_cpu_temp_max_mc(Some(82_000));
        f.set_tjmax_mc(Some(100_000));
        f.set_cpu_busy_bp(Some(8_500));
        frames.push(f);
    }
    env.write_ring(&frames, 64);

    // Run `hwbox collect` without `--force` (must auto-trigger on boot_id change).
    env.run_collect();

    let (_inc_dir, report) = env.load_latest_report();
    assert_eq!(report["verdict"]["priority"], "P4");
    assert_eq!(report["verdict"]["category"], "silent_hard_reset");

    let primary_ids: Vec<&str> = report["verdict"]["primary_evidence_ids"]
        .as_array()
        .expect("primary_evidence_ids array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !primary_ids.contains(&"blackbox:marker_shutdown_signal"),
        "MARKER_SERVICE_STOP must never produce blackbox:marker_shutdown_signal evidence: {primary_ids:?}"
    );

    let conflicts: Vec<&str> = report["verdict"]["conflicts"]
        .as_array()
        .expect("conflicts array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !conflicts.contains(&"stale_shutdown_marker_superseded_by_subsequent_activity"),
        "MARKER_SERVICE_STOP must not be mislabeled as a stale shutdown marker: {conflicts:?}"
    );

    let peak_w = report["silent_reset_summary"]["peak_pkg_power_w"]
        .as_f64()
        .expect("silent_reset_summary.peak_pkg_power_w");
    assert!(
        (peak_w - 320.0).abs() < 1e-3,
        "expected peak_pkg_power_w == 320.0, got {peak_w}"
    );
}

#[test]
fn e2e_16_v012_legacy_shutdown_signal_superseded_by_subsequent_activity() {
    let env = TestEnv::new("16-v012-legacy-shutdown-superseded");
    let boot_a = "b1666666-0000-0000-0000-000000000001";
    let boot_b = "b1666666-0000-0000-0000-000000000002";
    env.write_base_host(boot_b, "node-sim-01");
    fs::write(env.state_dir.join("last_boot_id"), format!("{boot_a}\n"))
        .expect("write last_boot_id");

    // Pre-v0.1.2 ring layout: legacy MARKER_SHUTDOWN_SIGNAL written during a mid-boot service
    // restart (seq=50), superseded by MARKER_WATCH_START (seq=51) and 10 telemetry frames
    // (seq=52..=61) on the same boot before an abrupt reset.
    let base_wall = 1_700_160_000_i64;
    let mut frames = Vec::new();
    frames.push(IngestFrameV1::new_marker(
        50,
        boot_a,
        50_000_000_000,
        base_wall * 1_000_000_000,
        MARKER_SHUTDOWN_SIGNAL,
        "legacy-sigterm",
    ));
    frames.push(IngestFrameV1::new_marker(
        51,
        boot_a,
        51_000_000_000,
        (base_wall + 1) * 1_000_000_000,
        MARKER_WATCH_START,
        "watch-start",
    ));
    for i in 0..10u64 {
        let mut f = IngestFrameV1::new_telemetry(
            52 + i,
            boot_a,
            (52 + i) * 1_000_000_000,
            (base_wall + 2 + i as i64) * 1_000_000_000,
        );
        f.set_pkg_power_mw(Some(310_000));
        f.set_cpu_temp_max_mc(Some(78_000));
        f.set_tjmax_mc(Some(100_000));
        f.set_cpu_busy_bp(Some(7_200));
        frames.push(f);
    }
    env.write_ring(&frames, 128);

    env.run_collect();

    let (_inc_dir, report) = env.load_latest_report();
    assert_eq!(report["verdict"]["priority"], "P4");
    assert_eq!(report["verdict"]["category"], "silent_hard_reset");

    let conflicts: Vec<&str> = report["verdict"]["conflicts"]
        .as_array()
        .expect("conflicts array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        conflicts.contains(&"stale_shutdown_marker_superseded_by_subsequent_activity"),
        "expected superseded shutdown conflict, got {conflicts:?}"
    );

    let peak_w = report["silent_reset_summary"]["peak_pkg_power_w"]
        .as_f64()
        .expect("silent_reset_summary.peak_pkg_power_w");
    assert!(
        (peak_w - 310.0).abs() < 1e-3,
        "expected peak_pkg_power_w == 310.0, got {peak_w}"
    );
}

#[test]
fn e2e_17_v012_real_host_shutdown_signal_triggers_p0() {
    // Part A: Terminal MARKER_SHUTDOWN_SIGNAL at end of boot_A -> P0 graceful_shutdown with no conflict.
    {
        let env = TestEnv::new("17a-v012-real-host-shutdown");
        let boot_a = "b1777777-0000-0000-0000-000000000001";
        let boot_b = "b1777777-0000-0000-0000-000000000002";
        env.write_base_host(boot_b, "node-sim-01");
        fs::write(env.state_dir.join("last_boot_id"), format!("{boot_a}\n"))
            .expect("write last_boot_id");

        let base_wall = 1_700_170_000_i64;
        let mut frames = Vec::new();
        for i in 0..5u64 {
            let mut f = IngestFrameV1::new_telemetry(
                1 + i,
                boot_a,
                (10 + i) * 1_000_000_000,
                (base_wall + i as i64) * 1_000_000_000,
            );
            f.set_pkg_power_mw(Some(200_000));
            f.set_cpu_temp_max_mc(Some(62_000));
            frames.push(f);
        }
        frames.push(IngestFrameV1::new_marker(
            6,
            boot_a,
            15_000_000_000,
            (base_wall + 5) * 1_000_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "host-shutdown",
        ));
        env.write_ring(&frames, 32);

        env.run_collect();

        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P0");
        assert_eq!(report["verdict"]["category"], "graceful_shutdown");

        let primary_ids: Vec<&str> = report["verdict"]["primary_evidence_ids"]
            .as_array()
            .expect("primary_evidence_ids array")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            primary_ids.contains(&"blackbox:marker_shutdown_signal"),
            "expected blackbox:marker_shutdown_signal in primary_evidence_ids: {primary_ids:?}"
        );

        let conflicts: Vec<&str> = report["verdict"]["conflicts"]
            .as_array()
            .expect("conflicts array")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            !conflicts.contains(&"stale_shutdown_marker_superseded_by_subsequent_activity"),
            "terminal host shutdown must not trigger stale conflict: {conflicts:?}"
        );
    }

    // Part B: Real `hwbox watch --once` exits cleanly without writing MARKER_SHUTDOWN_SIGNAL
    // or MARKER_SERVICE_STOP to `blackbox.ring`.
    {
        let env = TestEnv::new("17b-v012-watch-once-no-shutdown-marker");
        env.write_base_host("b1777777-0000-0000-0000-000000000003", "node-sim-01");

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let out = env.run_hwbox(&["watch", "--once", "--config", &cfg, "--state-dir", &state]);
        assert!(
            out.status.success(),
            "hwbox watch --once failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let frames = read_ring_frames(&env.state_dir.join("blackbox.ring"));
        assert!(
            frames
                .iter()
                .any(|f| f.frame_type == FRAME_TYPE_MARKER && f.marker_code == MARKER_WATCH_START),
            "expected MARKER_WATCH_START frame in blackbox.ring"
        );
        assert!(
            frames.iter().any(|f| f.frame_type == FRAME_TYPE_TELEMETRY),
            "expected FRAME_TYPE_TELEMETRY frame in blackbox.ring"
        );
        assert!(
            !frames.iter().any(|f| {
                f.frame_type == FRAME_TYPE_MARKER
                    && (f.marker_code == MARKER_SHUTDOWN_SIGNAL
                        || f.marker_code == MARKER_SERVICE_STOP)
            }),
            "watch --once must never emit MARKER_SHUTDOWN_SIGNAL or MARKER_SERVICE_STOP"
        );
    }
}

#[test]
fn e2e_18_v012_cross_boot_id_ring_isolation() {
    let env = TestEnv::new("18-v012-cross-boot-ring-isolation");
    let boot_a = "b1888888-0000-0000-0000-000000000001";
    let boot_b = "b1888888-0000-0000-0000-000000000002";
    env.write_base_host(boot_b, "node-sim-01");
    fs::write(env.state_dir.join("last_boot_id"), format!("{boot_a}\n"))
        .expect("write last_boot_id");

    // Combined ring with 4 high-power boot_A frames (no shutdown marker) and
    // 4 boot_B frames (low-power telemetry + terminal MARKER_SHUTDOWN_SIGNAL).
    let base_wall = 1_700_180_000_i64;
    let mut frames = Vec::new();
    for i in 0..4u64 {
        let mut fa = IngestFrameV1::new_telemetry(
            1 + i,
            boot_a,
            (10 + i) * 1_000_000_000,
            (base_wall + i as i64) * 1_000_000_000,
        );
        fa.set_pkg_power_mw(Some(345_000));
        fa.set_cpu_temp_max_mc(Some(84_000));
        fa.set_tjmax_mc(Some(100_000));
        frames.push(fa);
    }
    for i in 0..3u64 {
        let mut fb = IngestFrameV1::new_telemetry(
            5 + i,
            boot_b,
            (10 + i) * 1_000_000_000,
            (base_wall + 100 + i as i64) * 1_000_000_000,
        );
        fb.set_pkg_power_mw(Some(90_000));
        fb.set_cpu_temp_max_mc(Some(45_000));
        fb.set_tjmax_mc(Some(100_000));
        frames.push(fb);
    }
    frames.push(IngestFrameV1::new_marker(
        8,
        boot_b,
        13_000_000_000,
        (base_wall + 103) * 1_000_000_000,
        MARKER_SHUTDOWN_SIGNAL,
        "host-shutdown",
    ));
    env.write_ring(&frames, 64);

    // Step 1: Post-reboot `hwbox collect` (boot_A -> boot_B) must isolate ONLY boot_A frames.
    env.run_collect();
    assert_eq!(env.list_incident_dirs().len(), 1);
    let (_inc_a, report_a) = env.load_latest_report();
    assert_eq!(report_a["verdict"]["priority"], "P4");
    assert_eq!(report_a["verdict"]["category"], "silent_hard_reset");
    let peak_a = report_a["silent_reset_summary"]["peak_pkg_power_w"]
        .as_f64()
        .expect("boot_A peak_pkg_power_w");
    assert!(
        (peak_a - 345.0).abs() < 1e-3,
        "expected boot_A peak_pkg_power_w == 345.0, got {peak_a}"
    );
    let ring_status_a = report_a["collectors_status"]
        .as_array()
        .expect("collectors_status array")
        .iter()
        .find(|c| c["name"] == "blackbox_ring")
        .expect("blackbox_ring status");
    assert_eq!(ring_status_a["status"], "ok");
    assert_eq!(
        ring_status_a["detail"], "8 valid frames (4 matched boot)",
        "unexpected boot_A blackbox_ring detail"
    );

    // Step 2: Subsequent `hwbox collect --force` on same boot_B (v0.3.3 Fix A) must continue
    // anchoring boot_A (prev_boot_id) rather than bleeding boot_B's MARKER_SHUTDOWN_SIGNAL.
    env.run_collect_force();
    assert_eq!(env.list_incident_dirs().len(), 2);
    let (_inc_b, report_b) = env.load_latest_report();
    assert_eq!(report_b["same_boot_force"], true);
    assert_eq!(report_b["prev_boot_id"], boot_a);
    assert_eq!(report_b["boot_id"], boot_b);
    assert_eq!(report_b["verdict"]["priority"], "P4");
    assert_eq!(report_b["verdict"]["category"], "silent_hard_reset");
    let primary_ids_b: Vec<&str> = report_b["verdict"]["primary_evidence_ids"]
        .as_array()
        .expect("primary_evidence_ids array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !primary_ids_b.contains(&"blackbox:marker_shutdown_signal"),
        "boot_B MARKER_SHUTDOWN_SIGNAL must NOT bleed into same-boot --force anchored to boot_A: {primary_ids_b:?}"
    );
    let peak_b = report_b["silent_reset_summary"]["peak_pkg_power_w"]
        .as_f64()
        .expect("boot_A peak_pkg_power_w on same-boot --force");
    assert!(
        (peak_b - 345.0).abs() < 1e-3,
        "expected anchored boot_A peak_pkg_power_w == 345.0 on same-boot --force, got {peak_b}"
    );
    assert_eq!(
        report_b["blackbox_tail_summary"]["boot_id_hash"],
        boot_id_hash(boot_a)
    );
    let tail_pkg_b = report_b["blackbox_tail_summary"]["pkg_power_w"]
        .as_f64()
        .expect("blackbox_tail_summary.pkg_power_w");
    assert!(
        (tail_pkg_b - 345.0).abs() < 1e-3,
        "expected anchored boot_A tail pkg_power_w == 345.0, got {tail_pkg_b}"
    );
    let ring_status_b = report_b["collectors_status"]
        .as_array()
        .expect("collectors_status array")
        .iter()
        .find(|c| c["name"] == "blackbox_ring")
        .expect("blackbox_ring status");
    assert_eq!(ring_status_b["status"], "ok");
    assert_eq!(
        ring_status_b["detail"], "8 valid frames (4 matched boot)",
        "unexpected same-boot --force anchored blackbox_ring detail"
    );
}

#[test]
fn e2e_19_v012_multisocket_dropin_wildcard_fallback_and_doctor_test_providers() {
    let multisocket_json = r#"{
  "ok": true,
  "data": {
    "sockets": [
      {
        "pkg_w": 180.5,
        "dram_w": 25.0,
        "cpu_c": 79.5,
        "tjmax_c": 100.0,
        "core_mhz_avg": 4400,
        "core_mhz_max": 4800,
        "uncore_mhz": 2400,
        "prochot": false,
        "vcore": [{"v": 1.12}, {"v": 1.24}]
      },
      {
        "pkg_w": 174.5,
        "dram_w": 27.0,
        "cpu_c": 84.25,
        "tjmax_c": 100.0,
        "core_mhz_avg": 4600,
        "core_mhz_max": 4950,
        "uncore_mhz": 2500,
        "prochot": true,
        "vcore": [{"v": 1.18}]
      }
    ],
    "psu_w": 430.0,
    "psu_arrangement": { "kind": "supplies_down" },
    "mem": { "mts": 5600 }
  }
}"#;

    // Sub-case (a): Dual-socket wildcard aggregations + nested wildcard fallback list + PSU redundancy.
    {
        let env = TestEnv::new("19a-v012-multisocket-wildcard");
        env.write_base_host("b1999999-0000-0000-0000-000000000001", "node-sim-01");
        let payload_path = env.root.join("multisocket.json");
        fs::write(&payload_path, multisocket_json).expect("write multisocket.json");
        let cmd = json_print_command(&payload_path);

        let dropin_toml = format!(
            "name = \"multisocket-sim\"\n\
             priority = 10\n\
             enabled = true\n\
             command = {}\n\
             timeout_ms = 2000\n\
             ok_pointer = \"/ok\"\n\
             require_root_owned = false\n\
             \n\
             [map]\n\
             pkg_power_w = [\"sum:/data/sockets/*/pkg_w\", \"/data/pkg_w\"]\n\
             dram_power_w = \"sum:/data/sockets/*/dram_w\"\n\
             psu_input_w = \"/data/psu_w\"\n\
             cpu_temp_max_c = \"max:/data/sockets/*/cpu_c\"\n\
             tjmax_c = \"min:/data/sockets/*/tjmax_c\"\n\
             core_mhz_avg = \"avg:/data/sockets/*/core_mhz_avg\"\n\
             core_mhz_max = \"max:/data/sockets/*/core_mhz_max\"\n\
             uncore_mhz = \"max:/data/sockets/*/uncore_mhz\"\n\
             mem_mts = \"/data/mem/mts\"\n\
             vcore_v = [\"/data/missing_vcore_v\", \"max:/data/sockets/*/vcore/*/v\"]\n\
             prochot_bool = \"any_true:/data/sockets/*/prochot\"\n\
             psu_arrangement_kind = \"/data/psu_arrangement/kind\"\n",
            toml_string_array(&cmd),
        );
        fs::write(
            env.providers_dir.join("10-multisocket-sim.toml"),
            dropin_toml,
        )
        .expect("write multisocket drop-in");
        env.write_config(&[&env.providers_dir], None, 50);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let out = env.run_hwbox(&["watch", "--once", "--config", &cfg, "--state-dir", &state]);
        assert!(
            out.status.success(),
            "watch --once (19a) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let frames = read_ring_frames(&env.state_dir.join("blackbox.ring"));
        let tel = frames
            .iter()
            .find(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
            .expect("telemetry frame in 19a");
        assert_eq!(tel.provider_kind, PROVIDER_EXEC_JSON);
        assert_eq!(tel.provider_state, PROVIDER_STATE_OK);
        assert_eq!(tel.pkg_power_mw, 355_000);
        assert_eq!(tel.dram_power_mw, 52_000);
        assert_eq!(tel.psu_input_mw, 430_000);
        assert_eq!(tel.cpu_temp_max_mc, 84_250);
        assert_eq!(tel.tjmax_mc, 100_000);
        assert_eq!(tel.core_mhz_avg, 4500);
        assert_eq!(tel.core_mhz_max, 4950);
        assert_eq!(tel.uncore_mhz, 2500);
        assert_eq!(tel.mem_mts, 5600);
        assert_eq!(tel.vcore_mv, 1240);
        assert_ne!(tel.throttle_flags & THROTTLE_PROCHOT, 0);
        assert_ne!(tel.throttle_flags & THROTTLE_PSU_REDUNDANCY_LOST, 0);
        for bit in [
            PRESENCE_PKG_POWER,
            PRESENCE_DRAM_POWER,
            PRESENCE_PSU_INPUT,
            PRESENCE_CPU_TEMP,
            PRESENCE_TJMAX,
            PRESENCE_CORE_MHZ_AVG,
            PRESENCE_CORE_MHZ_MAX,
            PRESENCE_UNCORE_MHZ,
            PRESENCE_MEM_MTS,
            PRESENCE_VCORE,
            PRESENCE_THROTTLE,
        ] {
            assert_ne!(
                tel.presence_mask & bit,
                0,
                "expected presence bit {bit:#x} to be set"
            );
        }
    }

    // Sub-case (b): Locked-mode partial JSON (omits vcore/uncore, sets dram_w: null, fallback pkg_w).
    {
        let env = TestEnv::new("19b-v012-locked-partial");
        env.write_base_host("b1999999-0000-0000-0000-000000000002", "node-sim-01");
        let payload_path = env.root.join("locked.json");
        fs::write(
            &payload_path,
            r#"{"ok": true, "data": {"fallback_pkg_w": 215.0, "dram_w": null, "cpu_c": 68.5}}"#,
        )
        .expect("write locked.json");
        let cmd = json_print_command(&payload_path);

        let dropin_toml = format!(
            "name = \"locked-sim\"\n\
             priority = 10\n\
             enabled = true\n\
             command = {}\n\
             timeout_ms = 2000\n\
             ok_pointer = \"/ok\"\n\
             require_root_owned = false\n\
             \n\
             [map]\n\
             pkg_power_w = [\"sum:/data/sockets/*/pkg_w\", \"/data/fallback_pkg_w\"]\n\
             dram_power_w = \"/data/dram_w\"\n\
             cpu_temp_max_c = \"/data/cpu_c\"\n\
             vcore_v = \"max:/data/sockets/*/vcore/*/v\"\n\
             uncore_mhz = \"max:/data/sockets/*/uncore_mhz\"\n",
            toml_string_array(&cmd),
        );
        fs::write(env.providers_dir.join("10-locked-sim.toml"), dropin_toml)
            .expect("write locked drop-in");
        env.write_config(&[&env.providers_dir], None, 50);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let out = env.run_hwbox(&["watch", "--once", "--config", &cfg, "--state-dir", &state]);
        assert!(
            out.status.success(),
            "watch --once (19b) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let frames = read_ring_frames(&env.state_dir.join("blackbox.ring"));
        let tel = frames
            .iter()
            .find(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
            .expect("telemetry frame in 19b");
        assert_eq!(tel.provider_kind, PROVIDER_EXEC_JSON);
        assert_eq!(tel.provider_state, PROVIDER_STATE_OK);
        assert_eq!(tel.pkg_power_mw, 215_000);
        assert_eq!(tel.cpu_temp_max_mc, 68_500);
        assert_ne!(tel.presence_mask & PRESENCE_PKG_POWER, 0);
        assert_ne!(tel.presence_mask & PRESENCE_CPU_TEMP, 0);
        assert_eq!(
            tel.presence_mask & PRESENCE_DRAM_POWER,
            0,
            "null dram_w must keep PRESENCE_DRAM_POWER bit 0"
        );
        assert_eq!(
            tel.presence_mask & PRESENCE_VCORE,
            0,
            "missing vcore must keep PRESENCE_VCORE bit 0"
        );
        assert_eq!(
            tel.presence_mask & PRESENCE_UNCORE_MHZ,
            0,
            "missing uncore_mhz must keep PRESENCE_UNCORE_MHZ bit 0"
        );
    }

    // Sub-case (c): Priority cascade (high-prio ok:false -> lower-prio valid drop-in) AND
    // `hwbox collect --force` with `ok:false` baseline_command -> baseline_snapshot: null + degraded status.
    {
        let env = TestEnv::new("19c-v012-cascade-and-degraded-baseline");
        env.write_base_host("b1999999-0000-0000-0000-000000000003", "node-sim-01");
        let not_ok_path = env.root.join("not_ok.json");
        let base_not_ok_path = env.root.join("baseline_not_ok.json");
        let fallback_ok_path = env.root.join("fallback_ok.json");
        fs::write(&not_ok_path, r#"{"ok": false, "error": "sensor busy"}"#)
            .expect("write not_ok.json");
        fs::write(
            &base_not_ok_path,
            r#"{"ok": false, "error": "baseline unavailable"}"#,
        )
        .expect("write baseline_not_ok.json");
        fs::write(
            &fallback_ok_path,
            r#"{"ok": true, "data": {"pkg_w": 195.0, "cpu_c": 64.0}}"#,
        )
        .expect("write fallback_ok.json");

        let primary_toml = format!(
            "name = \"primary-degraded\"\n\
             priority = 10\n\
             enabled = true\n\
             command = {}\n\
             baseline_command = {}\n\
             timeout_ms = 2000\n\
             ok_pointer = \"/ok\"\n\
             require_root_owned = false\n\
             \n\
             [map]\n\
             pkg_power_w = \"/data/pkg_w\"\n",
            toml_string_array(&json_print_command(&not_ok_path)),
            toml_string_array(&json_print_command(&base_not_ok_path)),
        );
        let secondary_toml = format!(
            "name = \"secondary-valid\"\n\
             priority = 20\n\
             enabled = true\n\
             command = {}\n\
             timeout_ms = 2000\n\
             ok_pointer = \"/ok\"\n\
             require_root_owned = false\n\
             \n\
             [map]\n\
             pkg_power_w = \"/data/pkg_w\"\n\
             cpu_temp_max_c = \"/data/cpu_c\"\n",
            toml_string_array(&json_print_command(&fallback_ok_path)),
        );
        fs::write(env.providers_dir.join("10-primary.toml"), primary_toml)
            .expect("write primary drop-in");
        fs::write(env.providers_dir.join("20-secondary.toml"), secondary_toml)
            .expect("write secondary drop-in");
        env.write_config(&[&env.providers_dir], None, 50);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let watch_out =
            env.run_hwbox(&["watch", "--once", "--config", &cfg, "--state-dir", &state]);
        assert!(
            watch_out.status.success(),
            "watch --once (19c) failed: {}",
            String::from_utf8_lossy(&watch_out.stderr)
        );

        let frames = read_ring_frames(&env.state_dir.join("blackbox.ring"));
        let tel = frames
            .iter()
            .find(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
            .expect("telemetry frame in 19c");
        assert_eq!(tel.provider_kind, PROVIDER_EXEC_JSON);
        assert_eq!(tel.provider_state, PROVIDER_STATE_FALLBACK);
        assert_eq!(tel.pkg_power_mw, 195_000);
        assert_eq!(tel.cpu_temp_max_mc, 64_000);

        env.run_collect_force();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(
            report["baseline_snapshot"],
            Value::Null,
            "ok:false baseline must leave baseline_snapshot null"
        );
        let baseline_status = report["collectors_status"]
            .as_array()
            .expect("collectors_status array")
            .iter()
            .find(|c| c["name"] == "dropin_baseline")
            .expect("dropin_baseline collector status");
        assert_eq!(baseline_status["status"], "degraded");
    }

    // Sub-case (d): `hwbox doctor` vs `hwbox doctor --test-providers` (human & JSON).
    {
        let env = TestEnv::new("19d-v012-doctor-test-providers");
        env.write_base_host("b1999999-0000-0000-0000-000000000004", "node-sim-01");

        let ok_probe_path = env.root.join("ok_probe.json");
        let ok_base_path = env.root.join("ok_baseline.json");
        let deg_probe_path = env.root.join("deg_probe.json");
        let deg_base_path = env.root.join("deg_baseline.json");

        fs::write(&ok_probe_path, multisocket_json).expect("write ok_probe.json");
        fs::write(
            &ok_base_path,
            r#"{"ok": true, "sku": "SIM-2S", "secret_baseline_token": "DO_NOT_DUMP_RAW_BASELINE"}"#,
        )
        .expect("write ok_baseline.json");
        fs::write(&deg_probe_path, r#"{"ok": false, "error": "sensor busy"}"#)
            .expect("write deg_probe.json");
        fs::write(
            &deg_base_path,
            r#"{"ok": false, "error": "baseline unavailable"}"#,
        )
        .expect("write deg_baseline.json");

        let p1_ok = format!(
            "name = \"ok-multisocket\"\n\
             priority = 10\n\
             enabled = true\n\
             command = {}\n\
             baseline_command = {}\n\
             timeout_ms = 2000\n\
             ok_pointer = \"/ok\"\n\
             require_root_owned = false\n\
             \n\
             [map]\n\
             pkg_power_w = \"sum:/data/sockets/*/pkg_w\"\n\
             cpu_temp_max_c = \"max:/data/sockets/*/cpu_c\"\n\
             vcore_v = \"max:/data/sockets/*/vcore/*/v\"\n\
             psu_arrangement_kind = \"/data/psu_arrangement/kind\"\n",
            toml_string_array(&json_print_command(&ok_probe_path)),
            toml_string_array(&json_print_command(&ok_base_path)),
        );
        let p2_deg = format!(
            "name = \"degraded-not-ok\"\n\
             priority = 20\n\
             enabled = true\n\
             command = {}\n\
             baseline_command = {}\n\
             timeout_ms = 2000\n\
             ok_pointer = \"/ok\"\n\
             require_root_owned = false\n\
             \n\
             [map]\n\
             pkg_power_w = \"/data/pkg_w\"\n",
            toml_string_array(&json_print_command(&deg_probe_path)),
            toml_string_array(&json_print_command(&deg_base_path)),
        );
        let p3_disabled = "name = \"disabled-sim\"\n\
             priority = 30\n\
             enabled = false\n\
             command = [\"/usr/local/bin/example-monitor\", \"--json\"]\n\
             timeout_ms = 2000\n\
             require_root_owned = false\n\
             \n\
             [map]\n\
             pkg_power_w = \"/data/pkg_w\"\n";
        let p4_failed = "name = \"insecure-rel\"\n\
             priority = 40\n\
             enabled = true\n\
             command = [\"relative/example-monitor\", \"--json\"]\n\
             timeout_ms = 2000\n\
             require_root_owned = false\n\
             \n\
             [map]\n\
             pkg_power_w = \"/data/pkg_w\"\n";

        fs::write(env.providers_dir.join("10-ok-multisocket.toml"), p1_ok)
            .expect("write 10-ok-multisocket.toml");
        fs::write(env.providers_dir.join("20-degraded-not-ok.toml"), p2_deg)
            .expect("write 20-degraded-not-ok.toml");
        fs::write(env.providers_dir.join("30-disabled-sim.toml"), p3_disabled)
            .expect("write 30-disabled-sim.toml");
        fs::write(env.providers_dir.join("40-insecure-rel.toml"), p4_failed)
            .expect("write 40-insecure-rel.toml");
        env.write_config(&[&env.providers_dir], None, 50);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();

        // Default `hwbox doctor --json` (WITHOUT `--test-providers`) omits `provider_tests`.
        let default_json =
            env.run_hwbox(&["doctor", "--json", "--config", &cfg, "--state-dir", &state]);
        assert!(
            default_json.status.success(),
            "hwbox doctor --json failed: {}",
            String::from_utf8_lossy(&default_json.stderr)
        );
        let default_text = String::from_utf8(default_json.stdout).expect("utf8 doctor json");
        let default_doc: Value = serde_json::from_str(&default_text).expect("parse default json");
        assert!(
            default_doc.get("provider_tests").is_none(),
            "default doctor --json must omit provider_tests without --test-providers"
        );
        assert!(
            !default_text.contains("DO_NOT_DUMP_RAW_BASELINE"),
            "default doctor must not execute or dump baseline command output"
        );

        // Human `hwbox doctor --test-providers` shows all 4 statuses and never dumps raw baseline.
        let human_tp = env.run_hwbox(&[
            "doctor",
            "--test-providers",
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(
            human_tp.status.success(),
            "hwbox doctor --test-providers failed: {}",
            String::from_utf8_lossy(&human_tp.stderr)
        );
        let human_out = String::from_utf8_lossy(&human_tp.stdout);
        assert!(human_out.contains("Drop-in Provider Tests"));
        for needle in ["[OK", "[DEGRADED", "[DISABLED", "[FAILED"] {
            assert!(
                human_out.contains(needle),
                "missing {needle} in doctor --test-providers human output:\n{human_out}"
            );
        }
        assert!(
            !human_out.contains("DO_NOT_DUMP_RAW_BASELINE"),
            "human doctor --test-providers must never dump raw baseline JSON"
        );

        // JSON `hwbox doctor --test-providers --json` verifies all 4 structured test entries.
        let json_tp = env.run_hwbox(&[
            "doctor",
            "--test-providers",
            "--json",
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(
            json_tp.status.success(),
            "hwbox doctor --test-providers --json failed: {}",
            String::from_utf8_lossy(&json_tp.stderr)
        );
        let json_tp_text = String::from_utf8(json_tp.stdout).expect("utf8 doctor tp json");
        assert!(
            !json_tp_text.contains("DO_NOT_DUMP_RAW_BASELINE"),
            "JSON doctor --test-providers must never dump raw baseline JSON"
        );
        let doc_tp: Value = serde_json::from_str(&json_tp_text).expect("parse doctor tp json");
        let tests = doc_tp["provider_tests"]
            .as_array()
            .expect("provider_tests array");
        assert_eq!(tests.len(), 4, "expected 4 provider_tests entries");

        let find_entry = |name: &str| -> &Value {
            tests
                .iter()
                .find(|t| t["name"] == name)
                .unwrap_or_else(|| panic!("missing provider_tests entry for {name}"))
        };

        let ok_e = find_entry("ok-multisocket");
        assert_eq!(ok_e["status"], "OK");
        assert_eq!(ok_e["enabled"], true);
        assert_eq!(ok_e["security_ok"], true);
        assert!(
            ok_e["fields_populated"].as_u64().unwrap_or(0) >= 4,
            "expected >=4 populated fields on ok-multisocket: {ok_e}"
        );
        assert_eq!(ok_e["baseline_status"], "ok");
        assert!(
            ok_e["metrics_summary"].is_object(),
            "expected metrics_summary object on ok-multisocket"
        );
        assert!((ok_e["metrics_summary"]["pkg_power_w"].as_f64().unwrap() - 355.0).abs() < 1e-3);
        assert!((ok_e["metrics_summary"]["cpu_temp_max_c"].as_f64().unwrap() - 84.25).abs() < 1e-3);
        assert_eq!(ok_e["metrics_summary"]["vcore_mv"], 1240);
        assert_eq!(ok_e["metrics_summary"]["psu_redundancy_lost"], true);

        let deg_e = find_entry("degraded-not-ok");
        assert_eq!(deg_e["status"], "DEGRADED");
        assert_eq!(deg_e["enabled"], true);
        assert_eq!(deg_e["security_ok"], true);
        assert_eq!(deg_e["fields_populated"], 0);
        assert_eq!(deg_e["metrics_summary"], Value::Null);
        assert!(
            deg_e["baseline_status"]
                .as_str()
                .unwrap_or_default()
                .starts_with("degraded:"),
            "expected degraded baseline_status on degraded-not-ok: {deg_e}"
        );

        let dis_e = find_entry("disabled-sim");
        assert_eq!(dis_e["status"], "DISABLED");
        assert_eq!(dis_e["enabled"], false);
        assert_eq!(dis_e["fields_populated"], 0);
        assert_eq!(dis_e["metrics_summary"], Value::Null);
        assert_eq!(dis_e["baseline_status"], Value::Null);

        let fail_e = find_entry("insecure-rel");
        assert_eq!(fail_e["status"], "FAILED");
        assert_eq!(fail_e["enabled"], true);
        assert_eq!(fail_e["security_ok"], false);
        assert_eq!(fail_e["fields_populated"], 0);
        assert_eq!(fail_e["metrics_summary"], Value::Null);
    }
}

#[test]
fn e2e_20_v013_mixed_historical_ring_anchors_by_seq_and_wall_ns() {
    let env = TestEnv::new("20-v013-mixed-ring-seq-wall");
    let prev_boot = "b2000000-0000-0000-0000-000000000001";
    let curr_boot = "b2000000-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-01");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    // Pre-restart old frames (seq 6400..=6416): high mono_ns (~6657s..6673s), wall_ns 20m earlier,
    // PROVIDER_TURBOSTAT, higher pkg_power (245W), no vcore, no cpu_busy.
    let recent_base_s = 1_700_200_000_i64;
    let old_base_s = recent_base_s - 1_200;
    let mut frames = Vec::new();
    for i in 0..=16u64 {
        let mut f = IngestFrameV1::new_telemetry(
            6400 + i,
            prev_boot,
            (6_657 + i) * 1_000_000_000,
            (old_base_s + i as i64) * 1_000_000_000,
        );
        f.provider_kind = PROVIDER_TURBOSTAT;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_pkg_power_mw(Some(245_000));
        f.set_cpu_temp_max_mc(Some(78_000));
        f.set_tjmax_mc(Some(100_000));
        frames.push(f);
    }

    // Post-restart new frames (seq 12530..=12545): low mono_ns (0s..15s), recent contiguous 1s
    // wall_ns cadence, PROVIDER_EXEC_JSON, vcore=1270mV, last-3s ramp:
    //   seq 12542 -> 200W / 50.0% busy
    //   seq 12543 -> 210W / 67.0% busy
    //   seq 12544 -> 220W / 83.0% busy
    //   seq 12545 -> 230W / 99.0% busy
    for i in 0..=15u64 {
        let seq = 12_530 + i;
        let mut f = IngestFrameV1::new_telemetry(
            seq,
            prev_boot,
            i * 1_000_000_000,
            (recent_base_s + i as i64) * 1_000_000_000,
        );
        f.provider_kind = PROVIDER_EXEC_JSON;
        f.provider_state = PROVIDER_STATE_OK;
        let (pkg_mw, busy_bp) = match seq {
            12_543 => (210_000, 6_700),
            12_544 => (220_000, 8_300),
            12_545 => (230_000, 9_900),
            _ => (200_000, 5_000),
        };
        f.set_pkg_power_mw(Some(pkg_mw));
        f.set_cpu_temp_max_mc(Some(74_000));
        f.set_tjmax_mc(Some(100_000));
        f.set_vcore_mv(Some(1_270));
        f.set_cpu_busy_bp(Some(busy_bp));
        frames.push(f);
    }

    // 100 slots keeps 6400..=6416 (slots 0..=16) and 12530..=12545 (slots 30..=45) collision-free.
    env.write_ring(&frames, 100);
    assert_eq!(
        read_ring_frames(&env.state_dir.join("blackbox.ring")).len(),
        frames.len(),
        "expected zero ring slot collisions in e2e_20"
    );

    env.run_collect();

    let (_inc_dir, report) = env.load_latest_report();
    assert_eq!(report["verdict"]["priority"], "P4");
    assert_eq!(report["verdict"]["category"], "silent_hard_reset");

    let summary = &report["silent_reset_summary"];
    assert_eq!(
        summary["window_frames_10s"], 11,
        "expected 11 inclusive 10s tail frames (12535..=12545): {summary}"
    );
    let peak_w = summary["peak_pkg_power_w"]
        .as_f64()
        .expect("peak_pkg_power_w");
    assert!(
        (peak_w - 230.0).abs() < 1e-3,
        "expected peak_pkg_power_w == 230.0 (not 245.0 from old frames), got {peak_w}"
    );
    assert_eq!(summary["min_vcore_mv"], 1270);

    let delta_pkg_w = summary["delta_pkg_power_w"]
        .as_f64()
        .expect("delta_pkg_power_w");
    assert!(
        (delta_pkg_w - 30.0).abs() < 1e-3,
        "expected post-restart 3s delta_pkg_power_w == 30.0, got {delta_pkg_w}"
    );
    let delta_busy = summary["delta_cpu_busy_pct"]
        .as_f64()
        .expect("delta_cpu_busy_pct");
    assert!(
        (delta_busy - 49.0).abs() < 1e-3,
        "expected post-restart 3s delta_cpu_busy_pct == 49.0, got {delta_busy}"
    );
}

#[test]
fn e2e_21_v013_wall_ns_zero_mono_discontinuity_truncation() {
    let env = TestEnv::new("21-v013-wall-zero-mono-discontinuity");
    let prev_boot = "b2100000-0000-0000-0000-000000000001";
    let curr_boot = "b2100000-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-01");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    // All frames have wall_ns == 0: fallback axis must anchor at seq=20 and break immediately on
    // the mono_ns reset discontinuity between seq=16 (1s) and seq=15 (6662s).
    let mut frames = Vec::new();
    for i in 0..=5u64 {
        let mut f = IngestFrameV1::new_telemetry(10 + i, prev_boot, (6_657 + i) * 1_000_000_000, 0);
        f.set_pkg_power_mw(Some(280_000));
        f.set_cpu_temp_max_mc(Some(81_000));
        f.set_tjmax_mc(Some(100_000));
        frames.push(f);
    }
    for i in 0..=4u64 {
        let mut f = IngestFrameV1::new_telemetry(16 + i, prev_boot, (1 + i) * 1_000_000_000, 0);
        f.set_pkg_power_mw(Some(210_000));
        f.set_cpu_temp_max_mc(Some(70_000));
        f.set_tjmax_mc(Some(100_000));
        f.set_vcore_mv(Some(1_190));
        frames.push(f);
    }

    env.write_ring(&frames, 64);
    assert_eq!(
        read_ring_frames(&env.state_dir.join("blackbox.ring")).len(),
        frames.len(),
        "expected zero ring slot collisions in e2e_21"
    );

    env.run_collect();

    let (_inc_dir, report) = env.load_latest_report();
    assert_eq!(report["verdict"]["priority"], "P4");
    assert_eq!(report["verdict"]["category"], "silent_hard_reset");

    let summary = &report["silent_reset_summary"];
    assert_eq!(
        summary["window_frames_10s"], 5,
        "expected only 5 post-restart frames (seq 16..=20): {summary}"
    );
    let peak_w = summary["peak_pkg_power_w"]
        .as_f64()
        .expect("peak_pkg_power_w");
    assert!(
        (peak_w - 210.0).abs() < 1e-3,
        "expected peak_pkg_power_w == 210.0 (no 280.0 leakage from pre-restart mono_ns), got {peak_w}"
    );
    assert_eq!(summary["min_vcore_mv"], 1190);
}

#[test]
fn e2e_22_v013_post_restart_prochot_tail_triggers_p1() {
    let env = TestEnv::new("22-v013-post-restart-prochot-p1");
    let prev_boot = "b2200000-0000-0000-0000-000000000001";
    let curr_boot = "b2200000-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-01");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    let recent_base_s = 1_700_220_000_i64;
    let old_base_s = recent_base_s - 1_200;
    let mut frames = Vec::new();
    // Old pre-restart healthy frames with high mono_ns (~6657s) and throttle_flags == 0.
    for i in 0..=5u64 {
        let mut f = IngestFrameV1::new_telemetry(
            100 + i,
            prev_boot,
            (6_657 + i) * 1_000_000_000,
            (old_base_s + i as i64) * 1_000_000_000,
        );
        f.set_pkg_power_mw(Some(240_000));
        f.set_cpu_temp_max_mc(Some(65_000));
        f.set_tjmax_mc(Some(100_000));
        f.set_throttle_flags(Some(0));
        frames.push(f);
    }
    // Post-restart low-mono_ns (1s..5s) frames where final seq=204 asserts THROTTLE_PROCHOT.
    for i in 0..=4u64 {
        let seq = 200 + i;
        let mut f = IngestFrameV1::new_telemetry(
            seq,
            prev_boot,
            (1 + i) * 1_000_000_000,
            (recent_base_s + i as i64) * 1_000_000_000,
        );
        f.set_pkg_power_mw(Some(260_000));
        f.set_cpu_temp_max_mc(Some(88_000));
        f.set_tjmax_mc(Some(100_000));
        f.set_throttle_flags(Some(if seq == 204 { THROTTLE_PROCHOT } else { 0 }));
        frames.push(f);
    }

    // 64 slots keeps 100..=105 (slots 36..=41) and 200..=204 (slots 8..=12) collision-free.
    env.write_ring(&frames, 64);
    assert_eq!(
        read_ring_frames(&env.state_dir.join("blackbox.ring")).len(),
        frames.len(),
        "expected zero ring slot collisions in e2e_22"
    );

    env.run_collect();

    let (_inc_dir, report) = env.load_latest_report();
    assert_eq!(report["verdict"]["priority"], "P1");
    assert_eq!(report["verdict"]["category"], "thermal_trip");

    let primary_ids: Vec<&str> = report["verdict"]["primary_evidence_ids"]
        .as_array()
        .expect("primary_evidence_ids array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        primary_ids.contains(&"blackbox:throttle_prochot"),
        "expected blackbox:throttle_prochot in P1 primary evidence: {primary_ids:?}"
    );
    assert_eq!(report["silent_reset_summary"]["window_frames_10s"], 5);
}

fn write_test_psk_file(path: &Path, key: &[u8]) {
    fs::write(path, key).expect("write test PSK file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 600 test PSK");
    }
}

#[test]
fn e2e_23_udp_watch_receiver_analyze_ring_hmac_loopback() {
    let env = TestEnv::new("23-v020-udp-hmac-analyze-ring");
    let watch_boot = "b2300000-0000-0000-0000-000000000001";
    let burst_boot = "b2300000-0000-0000-0000-000000000002";
    env.write_base_host(watch_boot, "node-sim-01");
    env.write_sysfs("sys/class/hwmon/hwmon0/name", b"coretemp\n");
    env.write_sysfs("sys/class/hwmon/hwmon0/temp1_input", b"71000\n");

    let free_port = {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp port");
        sock.local_addr().expect("local addr").port()
    };
    let bind_addr = format!("127.0.0.1:{free_port}");
    let data_dir = env.root.join("receiver_data");
    let psk_path = env.root.join("udp.psk");
    let psk = b"hwbox-sim-psk-v020-32-bytes-key!";
    write_test_psk_file(&psk_path, psk);

    // Expect 14 total authenticated packets:
    //   2 from real `hwbox watch --once` (`[remote_udp]` HMAC pipeline)
    //  +11 telemetry frames across a 10s/3s window (`seq = 10..=20`)
    //  + 1 `FRAME_TYPE_FAULT_PULSE` (`seq = 21`)
    let mut receiver = ChildGuard::new(
        Command::new(hwbox_bin())
            .args([
                "receiver",
                "--bind",
                &bind_addr,
                "--data-dir",
                &data_dir.to_string_lossy(),
                "--psk-file",
                &psk_path.to_string_lossy(),
                "--require-auth",
                "--ring-size-mib",
                "1",
                "--max-packets",
                "14",
                "--timeout-ms",
                "10000",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn authenticated hwbox receiver"),
    );

    let ready_deadline = Instant::now() + Duration::from_secs(5);
    while !data_dir.is_dir() {
        assert!(
            Instant::now() < ready_deadline,
            "timed out waiting for receiver to bind {bind_addr}"
        );
        thread::sleep(Duration::from_millis(15));
    }

    // 1. Run real `hwbox watch --once` configured with `[remote_udp]` HMAC forwarding.
    let mut watch_toml = fs::read_to_string(&env.config_path).expect("read hwbox.toml");
    watch_toml.push_str(&format!(
        "\n[remote_udp]\n\
         enabled = true\n\
         targets = [{}]\n\
         psk_file = {}\n\
         hostname_override = \"node-sim-01\"\n\
         send_every_n_frames = 1\n",
        serde_json::to_string(&bind_addr).expect("quote target"),
        toml_quote(&psk_path),
    ));
    fs::write(&env.config_path, watch_toml).expect("write [remote_udp] config");

    let cfg = env.config_path.to_string_lossy().into_owned();
    let state = env.state_dir.to_string_lossy().into_owned();
    let watch_out = env.run_hwbox(&["watch", "--once", "--config", &cfg, "--state-dir", &state]);
    assert!(
        watch_out.status.success(),
        "hwbox watch --once with [remote_udp] failed: {}",
        String::from_utf8_lossy(&watch_out.stderr)
    );

    // 2. Send 11 HMAC-signed telemetry frames (`seq=10..=20`, 1s cadence) + 1 FAULT_PULSE (`seq=21`).
    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind test sender socket");
    let base_wall_s = 1_700_230_000_i64;
    for i in 0..=10u64 {
        let seq = 10 + i;
        let mut frame = IngestFrameV1::new_telemetry(
            seq,
            burst_boot,
            (100 + i) * 1_000_000_000,
            (base_wall_s + i as i64) * 1_000_000_000,
        );
        frame.provider_kind = PROVIDER_EXEC_JSON;
        frame.provider_state = PROVIDER_STATE_OK;
        // Last 3s window is seq=17..=20 (4 frames):
        //   pkg: 220W -> 280W (+60.0W), busy: 50.0% -> 95.0% (+45.0%)
        //   peak cpu temp: 86.5C, min vcore: 1185mV
        let (pkg_mw, cpu_mc, vcore_mv, busy_bp) = match seq {
            18 => (240_000, 79_000, 1_230, 6_500),
            19 => (260_000, 83_000, 1_205, 8_000),
            20 => (280_000, 86_500, 1_185, 9_500),
            _ => (220_000, 75_000, 1_260, 5_000),
        };
        frame.set_pkg_power_mw(Some(pkg_mw));
        frame.set_cpu_temp_max_mc(Some(cpu_mc));
        frame.set_tjmax_mc(Some(100_000));
        frame.set_vcore_mv(Some(vcore_mv));
        frame.set_cpu_busy_bp(Some(busy_bp));

        let pkt = HwboxUdpPacketV1::new("node-sim-01", frame)
            .expect("build telemetry udp packet")
            .encode(Some(psk))
            .expect("sign telemetry udp packet");
        sender
            .send_to(&pkt, &bind_addr)
            .expect("send telemetry udp packet");
    }

    let mut pulse = IngestFrameV1::new_marker(
        21,
        burst_boot,
        111 * 1_000_000_000,
        (base_wall_s + 11) * 1_000_000_000,
        MARKER_RUNTIME_FAULT,
        "edac-ce-spike",
    );
    pulse.frame_type = FRAME_TYPE_FAULT_PULSE;
    let pulse_pkt = HwboxUdpPacketV1::new("node-sim-01", pulse)
        .expect("build fault pulse udp packet")
        .encode(Some(psk))
        .expect("sign fault pulse udp packet");
    sender
        .send_to(&pulse_pkt, &bind_addr)
        .expect("send fault pulse udp packet");

    let recv_status = receiver.wait_with_timeout(Duration::from_secs(10));
    assert!(
        recv_status.success(),
        "authenticated hwbox receiver exited with {recv_status:?}"
    );

    let host_dir = data_dir.join("node-sim-01");
    let ring_path = host_dir.join("blackbox.ring");
    assert!(
        ring_path.is_file(),
        "expected archived ring at {}",
        ring_path.display()
    );

    // 3. Verify `hwbox api status --api 1 --state-dir <data-dir>/node-sim-01` reads the ring cleanly.
    let api_status = env.run_hwbox(&[
        "api",
        "status",
        "--api",
        "1",
        "--state-dir",
        &host_dir.to_string_lossy(),
    ]);
    assert!(
        api_status.status.success(),
        "hwbox api status failed: {}",
        String::from_utf8_lossy(&api_status.stderr)
    );
    assert!(
        api_status.stderr.is_empty(),
        "hwbox api status must emit 0 bytes stderr, got: {}",
        String::from_utf8_lossy(&api_status.stderr)
    );
    let status_json: Value =
        serde_json::from_slice(&api_status.stdout).expect("parse api status json");
    assert_eq!(status_json["ok"], true);
    assert_eq!(status_json["data"]["ring_exists"], true);
    assert_eq!(status_json["data"]["ring_valid_frames"], 14);

    // 4. Verify `hwbox analyze --ring <ring> --json` is strictly read-only (SHA-256 unchanged)
    //    and reports exact 10s/3s telemetry statistics.
    let sha_before = sha256_hex(&fs::read(&ring_path).expect("read ring before analyze"));
    let analyze = env.run_hwbox(&["analyze", "--ring", &ring_path.to_string_lossy(), "--json"]);
    assert!(
        analyze.status.success(),
        "hwbox analyze --ring --json failed: {}",
        String::from_utf8_lossy(&analyze.stderr)
    );
    let sha_after = sha256_hex(&fs::read(&ring_path).expect("read ring after analyze"));
    assert_eq!(
        sha_before, sha_after,
        "hwbox analyze --ring MUST NOT modify blackbox.ring bytes"
    );

    let report: Value =
        serde_json::from_slice(&analyze.stdout).expect("parse analyze --ring --json");
    assert_eq!(report["total_valid_frames"], 14);
    assert_eq!(report["boot_frames"], 12);

    let summary = &report["silent_reset_summary"];
    assert_eq!(summary["window_frames_10s"], 11);
    let peak_w = summary["peak_pkg_power_w"]
        .as_f64()
        .expect("peak_pkg_power_w");
    assert!(
        (peak_w - 280.0).abs() < 1e-3,
        "expected peak_pkg_power_w == 280.0, got {peak_w}"
    );
    let peak_c = summary["peak_cpu_temp_c"]
        .as_f64()
        .expect("peak_cpu_temp_c");
    assert!(
        (peak_c - 86.5).abs() < 1e-3,
        "expected peak_cpu_temp_c == 86.5, got {peak_c}"
    );
    assert_eq!(summary["min_vcore_mv"], 1185);
    let delta_w = summary["delta_pkg_power_w"]
        .as_f64()
        .expect("delta_pkg_power_w");
    assert!(
        (delta_w - 60.0).abs() < 1e-3,
        "expected delta_pkg_power_w == 60.0, got {delta_w}"
    );
    let delta_busy = summary["delta_cpu_busy_pct"]
        .as_f64()
        .expect("delta_cpu_busy_pct");
    assert!(
        (delta_busy - 45.0).abs() < 1e-3,
        "expected delta_cpu_busy_pct == 45.0, got {delta_busy}"
    );
}

#[test]
fn e2e_24_udp_receiver_adversarial_security_and_limits() {
    let env = TestEnv::new("24-v020-udp-security-limits");
    let data_dir = env.root.join("recv_sec");

    // 1. `--require-auth` without `--psk-file` MUST fail immediately with non-zero exit code.
    let no_psk_out = env.run_hwbox(&[
        "receiver",
        "--bind",
        "127.0.0.1:0",
        "--data-dir",
        &data_dir.to_string_lossy(),
        "--require-auth",
    ]);
    assert!(
        !no_psk_out.status.success(),
        "receiver --require-auth without --psk-file must exit non-zero"
    );

    // 2. Spawn hardened receiver with `--require-auth --max-hosts 2 --rate-limit-pps 3 --max-packets 6`.
    let free_port = {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp port");
        sock.local_addr().expect("local addr").port()
    };
    let bind_addr = format!("127.0.0.1:{free_port}");
    let psk_path = env.root.join("sec.psk");
    let psk = b"hwbox-sec-psk-v020-32-bytes-key!";
    write_test_psk_file(&psk_path, psk);

    let mut receiver = ChildGuard::new(
        Command::new(hwbox_bin())
            .args([
                "receiver",
                "--bind",
                &bind_addr,
                "--data-dir",
                &data_dir.to_string_lossy(),
                "--psk-file",
                &psk_path.to_string_lossy(),
                "--require-auth",
                "--ring-size-mib",
                "1",
                "--max-hosts",
                "2",
                "--rate-limit-pps",
                "3",
                "--max-packets",
                "6",
                "--timeout-ms",
                "8000",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hardened hwbox receiver"),
    );

    let ready_deadline = Instant::now() + Duration::from_secs(5);
    while !data_dir.is_dir() {
        assert!(
            Instant::now() < ready_deadline,
            "timed out waiting for hardened receiver to bind {bind_addr}"
        );
        thread::sleep(Duration::from_millis(15));
    }

    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind adversarial sender");
    let boot_id = "b2400000-0000-0000-0000-000000000001";
    let make_frame = |seq: u64| {
        let mut f = IngestFrameV1::new_telemetry(
            seq,
            boot_id,
            seq * 1_000_000_000,
            1_700_240_000_000_000_000 + (seq as i64) * 1_000_000_000,
        );
        f.set_pkg_power_mw(Some(200_000));
        f
    };

    // (a) 1-bit flipped HMAC packet -> rejected (no host dir created).
    let mut bad_hmac = HwboxUdpPacketV1::new("bad-hmac-host", make_frame(1))
        .expect("build bad-hmac packet")
        .encode(Some(psk))
        .expect("sign bad-hmac packet");
    bad_hmac[UDP_OFF_HMAC_SHA256] ^= 0x01;
    sender
        .send_to(&bad_hmac, &bind_addr)
        .expect("send bad-hmac packet");

    // (b) Unsigned 364B HWBU packet AND legacy 256B HWBX packet under `--require-auth` -> rejected.
    let unsigned_pkt = HwboxUdpPacketV1::new("unsigned-host", make_frame(1))
        .expect("build unsigned packet")
        .encode(None)
        .expect("encode unsigned packet");
    sender
        .send_to(&unsigned_pkt, &bind_addr)
        .expect("send unsigned packet");
    let legacy_pkt = make_frame(1).encode();
    sender
        .send_to(&legacy_pkt, &bind_addr)
        .expect("send legacy HWBX packet");

    // (c) Forged `../evil` hostname packet with valid recomputed HMAC -> rejected (0 `evil` dir).
    let mut forged_evil = HwboxUdpPacketV1::new("node-sim-01", make_frame(1))
        .expect("build base for traversal packet")
        .encode(Some(psk))
        .expect("encode base for traversal packet");
    let evil_host = b"../evil";
    forged_evil[UDP_OFF_HOSTNAME_LEN..UDP_OFF_HOSTNAME_LEN + 2]
        .copy_from_slice(&(evil_host.len() as u16).to_le_bytes());
    forged_evil[UDP_OFF_HOSTNAME..UDP_OFF_HOSTNAME + 64].fill(0);
    forged_evil[UDP_OFF_HOSTNAME..UDP_OFF_HOSTNAME + evil_host.len()].copy_from_slice(evil_host);
    let evil_tag = compute_packet_hmac(psk, &forged_evil);
    forged_evil[UDP_OFF_HMAC_SHA256..UDP_OFF_HMAC_SHA256 + 32].copy_from_slice(&evil_tag);
    sender
        .send_to(&forged_evil, &bind_addr)
        .expect("send traversal packet");

    // (d) Register host #1 (`node-sim-02`, 1 packet), then send tight burst of 8 packets for
    //     host #2 (`node-sim-01`) exceeding `--rate-limit-pps 3` -> excess frames dropped.
    let host2_p1 = HwboxUdpPacketV1::new("node-sim-02", make_frame(1))
        .expect("node-sim-02 p1")
        .encode(Some(psk))
        .expect("sign node-sim-02 p1");
    sender
        .send_to(&host2_p1, &bind_addr)
        .expect("send node-sim-02 p1");

    for seq in 1..=8u64 {
        let pkt = HwboxUdpPacketV1::new("node-sim-01", make_frame(seq))
            .expect("node-sim-01 burst")
            .encode(Some(psk))
            .expect("sign node-sim-01 burst");
        sender
            .send_to(&pkt, &bind_addr)
            .expect("send node-sim-01 burst");
    }

    // (e) Send 3 valid signed packets for host #3 (`node-sim-03`) -> all rejected by `--max-hosts 2`.
    for seq in 1..=3u64 {
        let pkt = HwboxUdpPacketV1::new("node-sim-03", make_frame(seq))
            .expect("node-sim-03 pkt")
            .encode(Some(psk))
            .expect("sign node-sim-03 pkt");
        sender
            .send_to(&pkt, &bind_addr)
            .expect("send node-sim-03 pkt");
    }

    // Brief pause so receiver processes `node-sim-03` rejections, then send remaining packets
    // on `node-sim-02` to reach `--max-packets 6` cleanly without waiting for timeout.
    thread::sleep(Duration::from_millis(30));
    for seq in 2..=3u64 {
        let pkt = HwboxUdpPacketV1::new("node-sim-02", make_frame(seq))
            .expect("node-sim-02 completion")
            .encode(Some(psk))
            .expect("sign node-sim-02 completion");
        sender
            .send_to(&pkt, &bind_addr)
            .expect("send node-sim-02 completion");
    }

    let status = receiver.wait_with_timeout(Duration::from_secs(10));
    assert!(
        status.success(),
        "hardened hwbox receiver exited with {status:?}"
    );

    // Assert ZERO directories leaked for rejected hosts or path traversal.
    for forbidden in [
        data_dir.join("bad-hmac-host"),
        data_dir.join("unsigned-host"),
        data_dir.join("127.0.0.1"),
        data_dir.join("evil"),
        env.root.join("evil"),
        data_dir.join("node-sim-03"),
    ] {
        assert!(
            !forbidden.exists(),
            "forbidden directory/file unexpectedly created: {}",
            forbidden.display()
        );
    }

    // Assert exact 2 host directories exist (`node-sim-01` and `node-sim-02`).
    let mut host_dirs: Vec<String> = fs::read_dir(&data_dir)
        .expect("read receiver data_dir")
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    host_dirs.sort();
    assert_eq!(
        host_dirs,
        vec!["node-sim-01".to_string(), "node-sim-02".to_string()],
        "expected exactly 2 host directories under --max-hosts 2"
    );

    // Verify rate limiter dropped excess frames from the 8-packet burst to `node-sim-01`.
    let host1_frames = read_ring_frames(&data_dir.join("node-sim-01").join("blackbox.ring"));
    assert!(
        !host1_frames.is_empty() && host1_frames.len() <= 4,
        "expected rate limiter (--rate-limit-pps 3) to cap 8-packet burst to <=4 stored frames, got {}",
        host1_frames.len()
    );
    let host2_frames = read_ring_frames(&data_dir.join("node-sim-02").join("blackbox.ring"));
    assert!(
        !host2_frames.is_empty(),
        "expected stored frames for node-sim-02"
    );
}

#[test]
fn e2e_25_chipset_reset_intel_pch_amd_fch_and_non_whitelist_e2e() {
    // (a) Intel whitelisted C620 PMC (00:1f.2, 0x8086:0xA1A1, class 0x058000, GEN_PMCON_B bit 1 PWR_FLR=1)
    //     -> P1 + power_loss + CHIPSET_PWR_FLR.
    {
        let env = TestEnv::new("25a-v020-intel-pch-pwrflr");
        let prev_boot = "b2500000-0000-0000-0000-000000000001";
        let curr_boot = "b2500000-0000-0000-0000-000000000002";
        env.write_base_host(curr_boot, "node-sim-01");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");
        env.write_sysfs(
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );

        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.2/vendor", b"0x8086\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.2/device", b"0xa1a1\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.2/class", b"0x058000\n");
        let mut pci_cfg = vec![0u8; 256];
        pci_cfg[0xA0..0xA4].copy_from_slice(&0u32.to_le_bytes());
        pci_cfg[0xA4..0xA8].copy_from_slice(&(1u32 << 1).to_le_bytes()); // PWR_FLR = 1
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.2/config", &pci_cfg);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P1");
        assert_eq!(report["verdict"]["category"], "power_loss");
        let events = report["events"].as_array().expect("events array");
        assert!(
            events.iter().any(|e| e["code"] == "CHIPSET_PWR_FLR"),
            "expected CHIPSET_PWR_FLR event: {events:?}"
        );
    }

    // (b) AMD FCH (0x1022:0x790B, S5_RESET_STATUS=0x01000000 sync_flood via var/log/journal_prev.log)
    //     -> P2 + sync_flood + CHIPSET_AMD_SYNC_FLOOD.
    {
        let env = TestEnv::new("25b-v020-amd-fch-syncflood");
        let prev_boot = "b2500000-0000-0000-0000-000000000003";
        let curr_boot = "b2500000-0000-0000-0000-000000000004";
        env.write_base_host(curr_boot, "node-sim-01");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");
        env.write_sysfs(
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );

        env.write_sysfs("sys/bus/pci/devices/0000_00_14.0/vendor", b"0x1022\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_14.0/device", b"0x790b\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_14.0/class", b"0x0c0500\n");
        env.write_sysfs(
            "var/log/journal_prev.log",
            b"kernel: amd_fch: S5_RESET_STATUS=0x08000000\n",
        );

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P2");
        assert_eq!(report["verdict"]["category"], "sync_flood");
        let events = report["events"].as_array().expect("events array");
        assert!(
            events.iter().any(|e| e["code"] == "CHIPSET_AMD_SYNC_FLOOD"),
            "expected CHIPSET_AMD_SYNC_FLOOD event: {events:?}"
        );
    }

    // (c) AMD FCH (S5_RESET_STATUS=0x00000001 thermal_trip bit 0 via fixture)
    //     -> P1 + thermal_trip + CHIPSET_THERMAL_TRIP.
    {
        let env = TestEnv::new("25c-v020-amd-fch-thermtrip");
        let prev_boot = "b2500000-0000-0000-0000-000000000005";
        let curr_boot = "b2500000-0000-0000-0000-000000000006";
        env.write_base_host(curr_boot, "node-sim-01");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");
        env.write_sysfs(
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );

        env.write_sysfs("sys/bus/pci/devices/0000_00_14.0/vendor", b"0x1022\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_14.0/device", b"0x790b\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_14.0/class", b"0x0c0500\n");
        env.write_sysfs("hwbox_fixture/chipset/amd_s5_reset_status", b"0x00000001\n");

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P1");
        assert_eq!(report["verdict"]["category"], "thermal_trip");
        let events = report["events"].as_array().expect("events array");
        assert!(
            events.iter().any(|e| e["code"] == "CHIPSET_THERMAL_TRIP"),
            "expected CHIPSET_THERMAL_TRIP event: {events:?}"
        );
    }

    // (d) AMD FCH (S5_RESET_STATUS=0x20000000 watchdog_rst bit 29 via fixture)
    //     -> P3 + watchdog_timeout + CHIPSET_WATCHDOG_RESET.
    {
        let env = TestEnv::new("25d-v020-amd-fch-watchdog");
        let prev_boot = "b2500000-0000-0000-0000-000000000007";
        let curr_boot = "b2500000-0000-0000-0000-000000000008";
        env.write_base_host(curr_boot, "node-sim-01");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");
        env.write_sysfs(
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );

        env.write_sysfs("sys/bus/pci/devices/0000_00_14.0/vendor", b"0x1022\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_14.0/device", b"0x790b\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_14.0/class", b"0x0c0500\n");
        env.write_sysfs("hwbox_fixture/chipset/amd_s5_reset_status", b"0x20000000\n");

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P3");
        assert_eq!(report["verdict"]["category"], "watchdog_timeout");
        let events = report["events"].as_array().expect("events array");
        assert!(
            events.iter().any(|e| e["code"] == "CHIPSET_WATCHDOG_RESET"),
            "expected CHIPSET_WATCHDOG_RESET event: {events:?}"
        );
    }

    // (e) Non-whitelisted PCI device (0x8086:0x1234, class 0x020000, fake PWR_FLR=1 in config)
    //     -> safely skipped (chipset_reset Unavailable, ZERO chipset fault events!).
    {
        let env = TestEnv::new("25e-v020-non-whitelist-skipped");
        let prev_boot = "b2500000-0000-0000-0000-000000000009";
        let curr_boot = "b2500000-0000-0000-0000-00000000000a";
        env.write_base_host(curr_boot, "node-sim-01");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");
        env.write_sysfs(
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );

        env.write_sysfs("sys/bus/pci/devices/0000_00_02.0/vendor", b"0x8086\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_02.0/device", b"0x1234\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_02.0/class", b"0x020000\n");
        let mut fake_cfg = vec![0u8; 256];
        fake_cfg[0xA4..0xA8].copy_from_slice(&(1u32 << 1).to_le_bytes()); // fake PWR_FLR=1
        env.write_sysfs("sys/bus/pci/devices/0000_00_02.0/config", &fake_cfg);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let chipset_status = report["collectors_status"]
            .as_array()
            .expect("collectors_status array")
            .iter()
            .find(|c| c["name"] == "chipset_reset")
            .expect("chipset_reset status entry");
        assert_eq!(
            chipset_status["status"], "unavailable",
            "non-whitelisted PCI device must report chipset_reset as unavailable: {chipset_status}"
        );
        let events = report["events"].as_array().expect("events array");
        assert!(
            !events.iter().any(|e| {
                e["subsystem"] == "chipset_reset"
                    || e["code"]
                        .as_str()
                        .is_some_and(|c| c.starts_with("CHIPSET_"))
            }),
            "non-whitelisted PCI device must emit ZERO chipset fault events: {events:?}"
        );
    }
}

fn wrap_cper_single_section(guid: &str, severity: u32, fru_text: &str, payload: &[u8]) -> Vec<u8> {
    let mut entry = Vec::with_capacity(72 + payload.len());
    entry.extend_from_slice(&guid_to_mixed_endian_bytes(guid));
    entry.extend_from_slice(&severity.to_le_bytes());
    entry.extend_from_slice(&0x0300u16.to_le_bytes()); // rev 3 (72B header)
    entry.push(if fru_text.is_empty() { 0x00 } else { 0x02 });
    entry.push(0x01); // primary flag
    entry.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    entry.extend_from_slice(&[0u8; 16]); // fru_id
    let mut fru_buf = [0u8; 20];
    let fru_b = fru_text.as_bytes();
    let copy_len = fru_b.len().min(20);
    fru_buf[..copy_len].copy_from_slice(&fru_b[..copy_len]);
    entry.extend_from_slice(&fru_buf);
    entry.extend_from_slice(&[0x00, 0x00, 0x12, 0x00, 0x03, 0x12, 0x26, 0x20]); // BCD timestamp
    entry.extend_from_slice(payload);

    let mut block = Vec::with_capacity(20 + entry.len());
    let block_status: u32 = (if severity == 1 || severity == 0 {
        0x01
    } else {
        0x02
    }) | (1 << 4);
    block.extend_from_slice(&block_status.to_le_bytes());
    block.extend_from_slice(&0u32.to_le_bytes()); // raw_data_offset
    block.extend_from_slice(&0u32.to_le_bytes()); // raw_data_length
    block.extend_from_slice(&(entry.len() as u32).to_le_bytes());
    block.extend_from_slice(&severity.to_le_bytes());
    block.extend_from_slice(&entry);
    block
}

fn build_ipmi_device_id(iana: u32) -> Vec<u8> {
    vec![
        0x00,
        0x20,
        0x01,
        0x02,
        0x10,
        0x02,
        0xBF,
        (iana & 0xFF) as u8,
        ((iana >> 8) & 0xFF) as u8,
        ((iana >> 16) & 0xFF) as u8,
        0x01,
        0x00,
    ]
}

fn build_sel_type02(
    record_id: u16,
    timestamp: u32,
    sensor_type: u8,
    sensor_num: u8,
    event_dir_type: u8,
    ed: [u8; 3],
) -> [u8; 16] {
    let mut rec = [0u8; 16];
    rec[0..2].copy_from_slice(&record_id.to_le_bytes());
    rec[2] = 0x02;
    rec[3..7].copy_from_slice(&timestamp.to_le_bytes());
    rec[7..9].copy_from_slice(&0x0020u16.to_le_bytes()); // generator id
    rec[9] = 0x04; // EvMRev
    rec[10] = sensor_type;
    rec[11] = sensor_num;
    rec[12] = event_dir_type;
    rec[13] = ed[0];
    rec[14] = ed[1];
    rec[15] = ed[2];
    rec
}

fn build_sel_oem_timestamped(
    record_id: u16,
    record_type: u8,
    timestamp: u32,
    iana: u32,
    oem: [u8; 6],
) -> [u8; 16] {
    let mut rec = [0u8; 16];
    rec[0..2].copy_from_slice(&record_id.to_le_bytes());
    rec[2] = record_type;
    rec[3..7].copy_from_slice(&timestamp.to_le_bytes());
    rec[7] = (iana & 0xFF) as u8;
    rec[8] = ((iana >> 8) & 0xFF) as u8;
    rec[9] = ((iana >> 16) & 0xFF) as u8;
    rec[10..16].copy_from_slice(&oem);
    rec
}

#[test]
fn e2e_26_bert_memory_cper_smbios_dimm_b2_correlation() {
    let env = TestEnv::new("26-v030-bert-mem-smbios-b2");
    let prev_boot = "b2600000-0000-0000-0000-000000000001";
    let curr_boot = "b2600000-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-01");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    // SMBIOS Type 17 handle 0x001A -> DIMM_B2 / NODE 1 / SimVendor / SN-SIM-001A
    let dmi = build_smbios_dmi_with_dimm(
        0x001A,
        65_536,
        5600,
        5600,
        "DIMM_B2",
        "NODE 1",
        "SimVendor",
        "SN-SIM-001A",
        "PN-SIM-DDR5",
    );
    env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);

    // UEFI 2.10 Platform Memory Error (80B, error_type=3 MultiBitEcc, card_handle=0x0010,
    // module_handle=0x001A). Leave fru_text empty so DIMM_B2/SN-SIM-001A must come from SMBIOS.
    let mut mem_payload = vec![0u8; 80];
    let val_bits: u64 = (1 << 0) | (1 << 1) | (1 << 3) | (1 << 14) | (1 << 16) | (1 << 17);
    mem_payload[0..8].copy_from_slice(&val_bits.to_le_bytes());
    mem_payload[8..16].copy_from_slice(&0x0000_0400u64.to_le_bytes()); // error_status
    mem_payload[16..24].copy_from_slice(&0x0000_0002_4560_0000u64.to_le_bytes()); // phys_addr
    mem_payload[32..34].copy_from_slice(&1u16.to_le_bytes()); // node 1
    mem_payload[72] = 3; // MultiBitEcc
    mem_payload[76..78].copy_from_slice(&0x0010u16.to_le_bytes()); // card_handle
    mem_payload[78..80].copy_from_slice(&0x001Au16.to_le_bytes()); // module_handle

    let bert_data = wrap_cper_single_section(GUID_PLATFORM_MEMORY, 1, "", &mem_payload);
    let bert_hdr = build_bert_header(bert_data.len() as u32);
    env.write_sysfs("sys/firmware/acpi/tables/BERT", &bert_hdr);
    env.write_sysfs("sys/firmware/acpi/tables/data/BERT", &bert_data);

    // Companion EDAC CE counter on DIMM_B2 (Warning only, so BERT UE drives P2 memory_ecc_ue)
    // to verify cross-subsystem `correlations` merges acpi_cper + memory_edac on 0x001A / DIMM_B2.
    env.write_sysfs(
        "sys/devices/system/edac/mc/mc0/dimm0/dimm_label",
        b"DIMM_B2\n",
    );
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ce_count", b"2\n");
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"0\n");

    env.run_collect_force();
    let (_inc_dir, report) = env.load_latest_report();
    assert_eq!(report["verdict"]["priority"], "P2");
    assert_eq!(report["verdict"]["category"], "memory_ecc_ue");

    let events = report["events"].as_array().expect("events array");
    let cper_ev = events
        .iter()
        .find(|e| e["code"] == "CPER_MEM_UE")
        .expect("CPER_MEM_UE event");
    assert_eq!(cper_ev["details"]["dimm_locator"], "DIMM_B2");
    assert_eq!(cper_ev["details"]["serial_number"], "SN-SIM-001A");
    assert_eq!(cper_ev["details"]["card_handle"], 0x0010);
    assert_eq!(cper_ev["details"]["module_handle"], 0x001A);
    assert_eq!(cper_ev["details"]["error_type_name"], "MultiBitEcc");
    assert_eq!(
        cper_ev["details"]["smbios_dimm"]["device_locator"],
        "DIMM_B2"
    );
    assert_eq!(cper_ev["details"]["smbios_dimm"]["bank_locator"], "NODE 1");
    assert_eq!(
        cper_ev["details"]["smbios_dimm"]["manufacturer"],
        "SimVendor"
    );
    let summary = cper_ev["summary"].as_str().expect("cper summary");
    assert!(
        summary.contains("DIMM_B2") && summary.contains("SN-SIM-001A"),
        "expected DIMM_B2 and SN-SIM-001A in CPER summary: {summary}"
    );

    let corr_keys = cper_ev["correlation_keys"]
        .as_array()
        .expect("correlation_keys array");
    assert!(
        corr_keys
            .iter()
            .any(|k| k["kind"] == "smbios_handle" && k["value"] == 0x001A),
        "missing smbios_handle 0x001A key on CPER event: {corr_keys:?}"
    );
    assert!(
        corr_keys
            .iter()
            .any(|k| k["kind"] == "dimm_locator" && k["value"] == "DIMM_B2"),
        "missing dimm_locator DIMM_B2 key on CPER event: {corr_keys:?}"
    );

    let correlations = report["correlations"]
        .as_array()
        .expect("correlations array");
    let dimm_corr = correlations
        .iter()
        .find(|g| {
            (g["key"]["kind"] == "smbios_handle" && g["key"]["value"] == 0x001A)
                || (g["key"]["kind"] == "dimm_locator" && g["key"]["value"] == "DIMM_B2")
        })
        .unwrap_or_else(|| {
            panic!("expected correlation group linking 0x001A/DIMM_B2, got: {correlations:?}")
        });
    let corr_summary = dimm_corr["summary"].as_str().expect("correlation summary");
    assert!(
        corr_summary.contains("DIMM_B2") && corr_summary.contains("SN-SIM-001A"),
        "expected DIMM_B2 and SN-SIM-001A in correlation summary: {corr_summary}"
    );
}

#[test]
fn e2e_27_bert_ia32_x64_processor_and_pcie_fatal_cper() {
    // Sub-case A: IA32/X64 Processor Error (DC3EA0B0) with lapic_id=0x28, CPUID signature,
    // Cache Check (PCC=1 & UC=1), 1 valid X64 Execution Context + 1 misaligned trailing context.
    {
        let env = TestEnv::new("27a-v030-bert-ia32-x64");
        let prev_boot = "b2700000-0000-0000-0000-000000000001";
        let curr_boot = "b2700000-0000-0000-0000-000000000002";
        env.write_base_host(curr_boot, "node-sim-01");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let mut payload = vec![0u8; 64 + 64 + 32 + 20];
        // validation_bits: lapic valid (bit 0), cpu_id valid (bit 1), err_info_count=1 (bits 7:2),
        // ctx_info_count=2 (bits 13:8).
        let val_bits: u64 = (1 << 0) | (1 << 1) | (1u64 << 2) | (2u64 << 8);
        payload[0..8].copy_from_slice(&val_bits.to_le_bytes());
        payload[8..16].copy_from_slice(&0x28u64.to_le_bytes()); // lapic_id = 0x28
        payload[16..20].copy_from_slice(&0x0008_06F8u32.to_le_bytes()); // CPUID EAX signature

        // Err Info #0 @ 64..128 (Cache Check GUID A55701F5, PCC=1, UC=1)
        payload[64..80].copy_from_slice(&guid_to_mixed_endian_bytes(GUID_IA32_X64_CACHE_CHECK));
        payload[80..88].copy_from_slice(&0x01u64.to_le_bytes()); // check_info valid
        let cache_check_info: u64 = 0x1F // validation bits 0..=4
            | (1u64 << 16) // Data
            | (3u64 << 18) // DataRead
            | (2u64 << 22) // Level 2
            | (1u64 << 25) // PCC = 1
            | (1u64 << 26); // UC = 1
        payload[88..96].copy_from_slice(&cache_check_info.to_le_bytes());

        // Ctx Info #0 @ 128..160: valid X64ExecutionContext (type 0x0003), array_size = 16B
        payload[128..130].copy_from_slice(&0x0003u16.to_le_bytes());
        payload[130..132].copy_from_slice(&16u16.to_le_bytes());
        // Ctx Info #1 @ 160..180: misaligned/truncated (array_size = 12, not % 8, only 4B left)
        payload[160..162].copy_from_slice(&0x0003u16.to_le_bytes());
        payload[162..164].copy_from_slice(&12u16.to_le_bytes());

        let bert_data = wrap_cper_single_section(GUID_IA32_X64_PROC, 1, "CPU0", &payload);
        let bert_hdr = build_bert_header(bert_data.len() as u32);
        env.write_sysfs("sys/firmware/acpi/tables/BERT", &bert_hdr);
        env.write_sysfs("sys/firmware/acpi/tables/data/BERT", &bert_data);

        env.run_collect_force();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P2");
        assert_eq!(report["verdict"]["category"], "hw_mce_fatal");

        let events = report["events"].as_array().expect("events array");
        let proc_ev = events
            .iter()
            .find(|e| e["code"] == "CPER_IA32_MCA_FATAL")
            .expect("CPER_IA32_MCA_FATAL event");
        assert_eq!(proc_ev["details"]["lapic_id"], 0x28);
        assert!(
            proc_ev["details"]["cpu_signature"].is_object(),
            "expected decoded cpu_signature object: {}",
            proc_ev["details"]
        );
        assert_eq!(
            proc_ev["details"]["cpu_signature"]["raw_eax"],
            0x0008_06F8u64
        );
        assert_eq!(proc_ev["details"]["truncated"], true);
        assert_eq!(
            proc_ev["details"]["ctx_infos"]
                .as_array()
                .expect("ctx_infos array")
                .len(),
            1
        );
        assert_eq!(proc_ev["details"]["err_infos"][0]["pcc"], true);
        assert_eq!(proc_ev["details"]["err_infos"][0]["uc"], true);
        let summary = proc_ev["summary"].as_str().expect("proc summary");
        assert!(
            summary.contains("0x28"),
            "expected LAPIC ID 0x28 in summary: {summary}"
        );
    }

    // Sub-case B: PCIe Fatal CPER (D995E954, Root Port, BDF 0000:0a:00.0, 96B AER info with
    // SurpriseDown bit 5 + CompletionTimeout bit 14 marked Fatal in uncorrectable_severity).
    {
        let env = TestEnv::new("27b-v030-bert-pcie-fatal");
        let prev_boot = "b2700000-0000-0000-0000-000000000003";
        let curr_boot = "b2700000-0000-0000-0000-000000000004";
        env.write_base_host(curr_boot, "node-sim-01");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let mut payload = vec![0u8; 208];
        let val_bits: u64 = (1 << 0) | (1 << 3) | (1 << 7); // port_type + device_id + aer_info
        payload[0..8].copy_from_slice(&val_bits.to_le_bytes());
        payload[8..12].copy_from_slice(&4u32.to_le_bytes()); // RootPort
                                                             // Packed Device ID @ 24..40 -> 0000:0a:00.0
        payload[24..26].copy_from_slice(&0x8086u16.to_le_bytes()); // vendor
        payload[26..28].copy_from_slice(&0x352Au16.to_le_bytes()); // device
        payload[28..31].copy_from_slice(&[0x00, 0x04, 0x06]); // PCI bridge class
        payload[31] = 0x00; // func 0
        payload[32] = 0x00; // dev 0
        payload[33..35].copy_from_slice(&0x0000u16.to_le_bytes()); // segment 0000
        payload[35] = 0x0a; // primary bus 0x0a
                            // 96B AER info @ 112..208
        let aer_mask: u32 = (1 << 5) | (1 << 14); // SurpriseDown | CompletionTimeout
        payload[116..120].copy_from_slice(&aer_mask.to_le_bytes()); // uncorrectable_status
        payload[124..128].copy_from_slice(&aer_mask.to_le_bytes()); // uncorrectable_severity (Fatal)

        let bert_data = wrap_cper_single_section(GUID_PCIE_ERROR, 1, "PCIE_RP0", &payload);
        let bert_hdr = build_bert_header(bert_data.len() as u32);
        env.write_sysfs("sys/firmware/acpi/tables/BERT", &bert_hdr);
        env.write_sysfs("sys/firmware/acpi/tables/data/BERT", &bert_data);

        env.run_collect_force();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P2");
        assert_eq!(report["verdict"]["category"], "pcie_fatal");

        let events = report["events"].as_array().expect("events array");
        let pcie_ev = events
            .iter()
            .find(|e| e["code"] == "CPER_PCIE_FATAL")
            .expect("CPER_PCIE_FATAL event");
        assert_eq!(pcie_ev["details"]["bdf"], "0000:0a:00.0");
        assert_eq!(pcie_ev["details"]["port_type_name"], "RootPort");
        let uncor_flags: Vec<&str> = pcie_ev["details"]["aer_uncor_flags"]
            .as_array()
            .expect("aer_uncor_flags array")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            uncor_flags.contains(&"SurpriseDown") && uncor_flags.contains(&"CompletionTimeout"),
            "expected SurpriseDown & CompletionTimeout in aer_uncor_flags: {uncor_flags:?}"
        );
        let summary = pcie_ev["summary"].as_str().expect("pcie summary");
        assert!(
            summary.contains("0000:0a:00.0")
                && summary.contains("SurpriseDown")
                && summary.contains("CompletionTimeout"),
            "expected BDF and AER flag names in summary: {summary}"
        );
    }
}

#[test]
fn e2e_28_multi_vendor_oem_sel_and_unknown_safe_fallback() {
    let base_ts: u32 = 1_700_280_000;
    let mut sel_time = vec![0x00u8];
    sel_time.extend_from_slice(&base_ts.to_le_bytes());

    // (a) Supermicro (IANA 10876) Type 0x02 0x0C Memory UE with OEM ed2=0x01, ed3=0x00 -> CPU1 DIMMA2
    {
        let env = TestEnv::new("28a-v030-oem-supermicro");
        env.write_base_host("b2800000-0000-0000-0000-000000000001", "node-sim-01");
        env.write_sysfs(
            "hwbox_fixture/ipmi/device_id.bin",
            &build_ipmi_device_id(10_876),
        );
        env.write_sysfs("hwbox_fixture/ipmi/sel_time.bin", &sel_time);
        let rec = build_sel_type02(1, base_ts - 5, 0x0C, 0x11, 0x6F, [0xA1, 0x01, 0x00]);
        env.write_sysfs("hwbox_fixture/ipmi/sel_entries.bin", &rec);

        env.run_collect_force();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P2");
        assert_eq!(report["verdict"]["category"], "memory_ecc_ue");
        let events = report["events"].as_array().expect("events array");
        let ev = events
            .iter()
            .find(|e| e["code"] == "IPMI_SEL_MEM_UE")
            .expect("Supermicro IPMI_SEL_MEM_UE event");
        assert_eq!(ev["details"]["dimm_slot"], "CPU1 DIMMA2");
        assert!(
            ev["summary"]
                .as_str()
                .unwrap_or_default()
                .contains("CPU1 DIMMA2"),
            "expected CPU1 DIMMA2 in summary: {}",
            ev["summary"]
        );
    }

    // (b) Dell (IANA 674) PCIe Fatal OEM SEL -> P2 + pcie_fatal + IPMI_SEL_OEM_PCIE_FATAL
    {
        let env = TestEnv::new("28b-v030-oem-dell-pcie");
        env.write_base_host("b2800000-0000-0000-0000-000000000002", "node-sim-01");
        env.write_sysfs(
            "hwbox_fixture/ipmi/device_id.bin",
            &build_ipmi_device_id(674),
        );
        env.write_sysfs("hwbox_fixture/ipmi/sel_time.bin", &sel_time);
        let rec = build_sel_oem_timestamped(2, 0xC0, base_ts - 4, 674, [0x02, 0, 0, 0, 0, 0]);
        env.write_sysfs("hwbox_fixture/ipmi/sel_entries.bin", &rec);

        env.run_collect_force();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P2");
        assert_eq!(report["verdict"]["category"], "pcie_fatal");
        let events = report["events"].as_array().expect("events array");
        assert!(
            events
                .iter()
                .any(|e| e["code"] == "IPMI_SEL_OEM_PCIE_FATAL"),
            "expected IPMI_SEL_OEM_PCIE_FATAL event: {events:?}"
        );
    }

    // (c) HPE (IANA 47196) Thermal Shutdown OEM SEL -> P1 + thermal_trip + IPMI_SEL_OEM_THERMAL_TRIP
    {
        let env = TestEnv::new("28c-v030-oem-hpe-thermal");
        env.write_base_host("b2800000-0000-0000-0000-000000000003", "node-sim-01");
        env.write_sysfs(
            "hwbox_fixture/ipmi/device_id.bin",
            &build_ipmi_device_id(47_196),
        );
        env.write_sysfs("hwbox_fixture/ipmi/sel_time.bin", &sel_time);
        let rec = build_sel_type02(3, base_ts - 3, 0xC3, 0x05, 0x6F, [0x01, 0x00, 0x00]);
        env.write_sysfs("hwbox_fixture/ipmi/sel_entries.bin", &rec);

        env.run_collect_force();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P1");
        assert_eq!(report["verdict"]["category"], "thermal_trip");
        let events = report["events"].as_array().expect("events array");
        assert!(
            events
                .iter()
                .any(|e| e["code"] == "IPMI_SEL_OEM_THERMAL_TRIP"),
            "expected IPMI_SEL_OEM_THERMAL_TRIP event: {events:?}"
        );
    }

    // (d) HPE (IANA 11) ASR Watchdog OEM SEL -> P3 + watchdog_timeout + IPMI_SEL_OEM_WATCHDOG_ASR
    {
        let env = TestEnv::new("28d-v030-oem-hpe-asr");
        env.write_base_host("b2800000-0000-0000-0000-000000000004", "node-sim-01");
        env.write_sysfs(
            "hwbox_fixture/ipmi/device_id.bin",
            &build_ipmi_device_id(11),
        );
        env.write_sysfs("hwbox_fixture/ipmi/sel_time.bin", &sel_time);
        let rec = build_sel_oem_timestamped(4, 0xC0, base_ts - 2, 11, [0x02, 0, 0, 0, 0, 0]);
        env.write_sysfs("hwbox_fixture/ipmi/sel_entries.bin", &rec);

        env.run_collect_force();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P3");
        assert_eq!(report["verdict"]["category"], "watchdog_timeout");
        let events = report["events"].as_array().expect("events array");
        assert!(
            events
                .iter()
                .any(|e| e["code"] == "IPMI_SEL_OEM_WATCHDOG_ASR"),
            "expected IPMI_SEL_OEM_WATCHDOG_ASR event: {events:?}"
        );
    }

    // (e) Unknown IANA 99999 (0x01869F) OEM SEL -> strictly IPMI_SEL_OEM_RAW + info + P4 (no escalation)
    {
        let env = TestEnv::new("28e-v030-oem-unknown-raw");
        env.write_base_host("b2800000-0000-0000-0000-000000000005", "node-sim-01");
        env.write_sysfs(
            "hwbox_fixture/ipmi/device_id.bin",
            &build_ipmi_device_id(99_999),
        );
        env.write_sysfs("hwbox_fixture/ipmi/sel_time.bin", &sel_time);
        let rec = build_sel_oem_timestamped(
            5,
            0xC0,
            base_ts - 1,
            99_999,
            [0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
        );
        env.write_sysfs("hwbox_fixture/ipmi/sel_entries.bin", &rec);

        env.run_collect_force();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(
            report["verdict"]["priority"], "P4",
            "unknown IANA OEM SEL must NEVER escalate to P1/P2/P3"
        );
        let events = report["events"].as_array().expect("events array");
        assert_eq!(
            events.len(),
            1,
            "expected exactly 1 raw OEM SEL event: {events:?}"
        );
        assert_eq!(events[0]["code"], "IPMI_SEL_OEM_RAW");
        assert_eq!(events[0]["severity"], "info");
        assert_eq!(events[0]["details"]["iana_id"], 99_999);
        assert_eq!(events[0]["details"]["vendor"], "Unknown(iana=99999)");
    }
}

#[test]
fn e2e_29_intel_w790_espi_skip_c620_c610_and_func_guard() {
    // (a) Real Intel W790 server motherboard PCI layout (neutral hostname):
    //     - 0000:00:1f.0 (0x8086:0x7a8a, class 0x060100): eSPI Generic I/O Decode registers at
    //       0x84..0xA8 containing 0x00fc0a01, 0x000c0291, and 0x000c0ca1 (bit 18 set at 0xA4!).
    //     - 0000:00:1f.5 (0x8086:0x7aa4, class 0x0c8000): SPI Flash controller with poisoned 0xA4.
    //     Must return chipset_reset=skipped, ZERO fault events, and NO false P1 thermal_trip /
    //     GLOBAL_RST_OR_THERMTRIP.
    {
        let env = TestEnv::new("29a-v031-w790-espi-skip");
        let prev_boot = "b2900000-0000-0000-0000-000000000001";
        let curr_boot = "b2900000-0000-0000-0000-000000000002";
        env.write_base_host(curr_boot, "node-sim-w790");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");
        env.write_sysfs(
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );

        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/vendor", b"0x8086\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/device", b"0x7a8a\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/class", b"0x060100\n");
        let mut espi_cfg = vec![0u8; 256];
        espi_cfg[0x84..0x88].copy_from_slice(&0x00fc_0a01u32.to_le_bytes());
        espi_cfg[0x88..0x8C].copy_from_slice(&0x000c_0291u32.to_le_bytes());
        espi_cfg[0xA4..0xA8].copy_from_slice(&0x000c_0ca1u32.to_le_bytes());
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/config", &espi_cfg);

        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.5/vendor", b"0x8086\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.5/device", b"0x7aa4\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.5/class", b"0x0c8000\n");
        let mut spi_cfg = vec![0u8; 256];
        spi_cfg[0xA4..0xA8].copy_from_slice(&((1u32 << 18) | (1u32 << 1)).to_le_bytes());
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.5/config", &spi_cfg);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let chipset_status = report["collectors_status"]
            .as_array()
            .expect("collectors_status array")
            .iter()
            .find(|c| c["name"] == "chipset_reset")
            .expect("chipset_reset status entry");
        assert_eq!(
            chipset_status["status"], "skipped",
            "W790 eSPI + SPI 1f.5 must report chipset_reset as skipped: {chipset_status}"
        );
        let detail = chipset_status["detail"].as_str().unwrap_or_default();
        assert!(
            detail.contains("0x7a8a") && detail.contains("MMIO only"),
            "expected clear MMIO-only eSPI explanation in detail: {detail}"
        );

        let events = report["events"].as_array().expect("events array");
        assert!(
            events.is_empty(),
            "W790 eSPI must emit ZERO fault events, got: {events:?}"
        );
        assert_ne!(report["verdict"]["priority"], "P1");
        assert_ne!(report["verdict"]["category"], "thermal_trip");
        let report_str = serde_json::to_string(&report).expect("serialize report");
        assert!(
            !report_str.contains("GLOBAL_RST_OR_THERMTRIP")
                && !report_str.contains("CHIPSET_THERMAL_TRIP"),
            "W790 eSPI report must never contain false GLOBAL_RST_OR_THERMTRIP: {report_str}"
        );
    }

    // (b) W790 modern eSPI + active iTCO_wdt WDIOF_CARDRESET (0x20) -> P3 watchdog_timeout
    //     without reading 00:1f.0 PCI config or emitting false CHIPSET_THERMAL_TRIP.
    {
        let env = TestEnv::new("29b-v031-w790-espi-itco-wdt");
        let prev_boot = "b2900000-0000-0000-0000-000000000003";
        let curr_boot = "b2900000-0000-0000-0000-000000000004";
        env.write_base_host(curr_boot, "node-sim-w790");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");
        env.write_sysfs(
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );

        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/vendor", b"0x8086\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/device", b"0x7a8a\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/class", b"0x060100\n");
        let mut espi_cfg = vec![0u8; 256];
        espi_cfg[0xA4..0xA8].copy_from_slice(&0x000c_0ca1u32.to_le_bytes());
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/config", &espi_cfg);

        env.write_sysfs("sys/class/watchdog/watchdog0/identity", b"iTCO_wdt\n");
        env.write_sysfs("sys/class/watchdog/watchdog0/bootstatus", b"0x20\n");

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P3");
        assert_eq!(report["verdict"]["category"], "watchdog_timeout");
        let events = report["events"].as_array().expect("events array");
        assert!(
            !events.iter().any(|e| e["code"] == "CHIPSET_THERMAL_TRIP"),
            "W790 eSPI + iTCO_wdt must never emit false CHIPSET_THERMAL_TRIP: {events:?}"
        );
        let wdt_ev = events
            .iter()
            .find(|e| e["code"] == "CHIPSET_WATCHDOG_RESET")
            .expect("expected CHIPSET_WATCHDOG_RESET from iTCO_wdt path");
        assert!(wdt_ev["details"]["gen_pmcon_a"].is_null());
        assert!(wdt_ev["details"]["gen_pmcon_b"].is_null());
    }

    // (c) Valid Intel C620 layout: 00:1f.0 (0xA1C1 LPC with poisoned 0xA4=0x000c0ca1),
    //     00:1f.2 (0xA1A1 PMC, class 0x058000, PWR_FLR=1), 00:1f.5 (0xA1A4 SPI, class 0x0c8000)
    //     -> P1 power_loss + CHIPSET_PWR_FLR and ZERO false CHIPSET_THERMAL_TRIP.
    {
        let env = TestEnv::new("29c-v031-c620-pmc-func2");
        let prev_boot = "b2900000-0000-0000-0000-000000000005";
        let curr_boot = "b2900000-0000-0000-0000-000000000006";
        env.write_base_host(curr_boot, "node-sim-c620");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");
        env.write_sysfs(
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );

        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/vendor", b"0x8086\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/device", b"0xa1c1\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/class", b"0x060100\n");
        let mut lpc_cfg = vec![0u8; 256];
        lpc_cfg[0xA4..0xA8].copy_from_slice(&0x000c_0ca1u32.to_le_bytes());
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/config", &lpc_cfg);

        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.2/vendor", b"0x8086\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.2/device", b"0xa1a1\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.2/class", b"0x058000\n");
        let mut pmc_cfg = vec![0u8; 256];
        pmc_cfg[0xA4..0xA8].copy_from_slice(&(1u32 << 1).to_le_bytes()); // PWR_FLR
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.2/config", &pmc_cfg);

        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.5/vendor", b"0x8086\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.5/device", b"0xa1a4\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.5/class", b"0x0c8000\n");

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P1");
        assert_eq!(report["verdict"]["category"], "power_loss");
        let events = report["events"].as_array().expect("events array");
        let pwr_ev = events
            .iter()
            .find(|e| e["code"] == "CHIPSET_PWR_FLR")
            .expect("expected CHIPSET_PWR_FLR event for C620 PMC");
        assert_eq!(pwr_ev["details"]["bdf"], "0000:00:1f.2");
        assert!(pwr_ev["correlation_keys"]
            .as_array()
            .expect("correlation_keys")
            .iter()
            .any(|k| k["kind"] == "pcie_bdf" && k["value"] == "0000:00:1f.2"));
        assert!(!events.iter().any(|e| e["code"] == "CHIPSET_THERMAL_TRIP"));
    }

    // (d) Valid Legacy Intel C610 (00:1f.0, 0x8086:0x8d44, class 0x060100) with PWR_FLR=1 and
    //     GEN_PMCON_LOCK=0x0006 at 0xA6 -> P1 power_loss + CHIPSET_PWR_FLR, no false thermtrip.
    {
        let env = TestEnv::new("29d-v031-c610-legacy-func0");
        let prev_boot = "b2900000-0000-0000-0000-000000000007";
        let curr_boot = "b2900000-0000-0000-0000-000000000008";
        env.write_base_host(curr_boot, "node-sim-c610");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");
        env.write_sysfs(
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );

        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/vendor", b"0x8086\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/device", b"0x8d44\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/class", b"0x060100\n");
        let mut legacy_cfg = vec![0u8; 256];
        legacy_cfg[0xA4..0xA6].copy_from_slice(&0x0002u16.to_le_bytes()); // PWR_FLR
        legacy_cfg[0xA6..0xA8].copy_from_slice(&0x0006u16.to_le_bytes()); // GEN_PMCON_LOCK
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/config", &legacy_cfg);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P1");
        assert_eq!(report["verdict"]["category"], "power_loss");
        let events = report["events"].as_array().expect("events array");
        let pwr_ev = events
            .iter()
            .find(|e| e["code"] == "CHIPSET_PWR_FLR")
            .expect("expected CHIPSET_PWR_FLR event for Legacy C610");
        assert_eq!(pwr_ev["details"]["bdf"], "0000:00:1f.0");
        assert!(pwr_ev["correlation_keys"]
            .as_array()
            .expect("correlation_keys")
            .iter()
            .any(|k| k["kind"] == "pcie_bdf" && k["value"] == "0000:00:1f.0"));
        assert!(!events.iter().any(|e| e["code"] == "CHIPSET_THERMAL_TRIP"));
    }

    // (f) Real C741 Emmitsburg (0x1b81) & Birch Stream / Granite Rapids (0x5795) modern eSPI
    //     at 00:1f.0 -> chipset_reset=skipped and ZERO fault events.
    for (tag, did_str, did_hex) in [
        ("29f1-v031-c741-espi-skip", "0x1b81\n", "0x1b81"),
        ("29f2-v031-birchstream-espi-skip", "0x5795\n", "0x5795"),
    ] {
        let env = TestEnv::new(tag);
        let prev_boot = "b2900000-0000-0000-0000-00000000000b";
        let curr_boot = "b2900000-0000-0000-0000-00000000000c";
        env.write_base_host(curr_boot, "node-sim-srv");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");
        env.write_sysfs(
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/vendor", b"0x8086\n");
        env.write_sysfs(
            "sys/bus/pci/devices/0000_00_1f.0/device",
            did_str.as_bytes(),
        );
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/class", b"0x060100\n");
        let mut espi_cfg = vec![0u8; 256];
        espi_cfg[0xA4..0xA8].copy_from_slice(&0x000c_0ca1u32.to_le_bytes());
        env.write_sysfs("sys/bus/pci/devices/0000_00_1f.0/config", &espi_cfg);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let chipset_status = report["collectors_status"]
            .as_array()
            .expect("collectors_status array")
            .iter()
            .find(|c| c["name"] == "chipset_reset")
            .expect("chipset_reset status entry");
        assert_eq!(chipset_status["status"], "skipped");
        let detail = chipset_status["detail"].as_str().unwrap_or_default();
        assert!(
            detail.contains(did_hex) && detail.contains("MMIO only"),
            "unexpected detail for {did_hex}: {detail}"
        );
        assert!(report["events"].as_array().expect("events").is_empty());
    }

    // (e) Misplaced C620 PMC Device ID (0x8086:0xa1a1) on 00:1f.0 and 00:1f.5 -> rejected by
    //     strict func == 2 guard (chipset_reset=unavailable, ZERO fault events).
    for (tag, bdf, cls) in [
        ("29e0-v031-misplaced-pmc-f0", "0000_00_1f.0", "0x058000\n"),
        ("29e5-v031-misplaced-pmc-f5", "0000_00_1f.5", "0x0c8000\n"),
    ] {
        let env = TestEnv::new(tag);
        let prev_boot = "b2900000-0000-0000-0000-000000000009";
        let curr_boot = "b2900000-0000-0000-0000-00000000000a";
        env.write_base_host(curr_boot, "node-sim-guard");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");
        env.write_sysfs(
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );

        env.write_sysfs(&format!("sys/bus/pci/devices/{bdf}/vendor"), b"0x8086\n");
        env.write_sysfs(&format!("sys/bus/pci/devices/{bdf}/device"), b"0xa1a1\n");
        env.write_sysfs(&format!("sys/bus/pci/devices/{bdf}/class"), cls.as_bytes());
        let mut fake_cfg = vec![0u8; 256];
        fake_cfg[0xA4..0xA8].copy_from_slice(&((1u32 << 1) | (1u32 << 18)).to_le_bytes());
        env.write_sysfs(&format!("sys/bus/pci/devices/{bdf}/config"), &fake_cfg);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let chipset_status = report["collectors_status"]
            .as_array()
            .expect("collectors_status array")
            .iter()
            .find(|c| c["name"] == "chipset_reset")
            .expect("chipset_reset status entry");
        assert_eq!(
            chipset_status["status"], "unavailable",
            "misplaced PMC ID on {bdf} must be rejected: {chipset_status}"
        );
        let events = report["events"].as_array().expect("events array");
        assert!(
            events.is_empty(),
            "misplaced PMC ID on {bdf} must emit ZERO fault events: {events:?}"
        );
    }
}

fn decode_hex_16(hex: &str) -> [u8; 16] {
    assert_eq!(hex.len(), 32, "expected 32 hex chars for 16B SEL record");
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("valid hex byte");
    }
    out
}

#[test]
fn e2e_30_journal_non_pid1_rejected() {
    let env = TestEnv::new("30-v032-journal-non-pid1");
    let prev_boot = "b3000000-0000-0000-0000-000000000001";
    let curr_boot = "b3000000-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-amd");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    // User-session systemd[3444] shutdown line MUST NOT be treated as host PID 1 shutdown.
    env.write_sysfs(
        "var/log/journal_prev.log",
        b"1700300010.000000 node-sim-amd systemd[3444]: Reached target Shutdown.\n\
          1700300025.000000 node-sim-amd kernel: normal workload running\n",
    );

    // Unclean wtmp: two consecutive UT_BOOT_TIME records with NO shutdown record between them.
    let mut wtmp = Vec::with_capacity(UTMP_RECORD_SIZE * 2);
    wtmp.extend_from_slice(&make_utmp_record(
        UT_BOOT_TIME,
        0,
        "~",
        "reboot",
        "6.8.0-sim",
        1_700_299_000,
    ));
    wtmp.extend_from_slice(&make_utmp_record(
        UT_BOOT_TIME,
        0,
        "~",
        "reboot",
        "6.8.0-sim",
        1_700_300_120,
    ));
    env.write_sysfs("var/log/wtmp", &wtmp);

    // 10s of prev_boot blackbox frames (11 frames at 1s cadence).
    let base_wall = 1_700_300_020_i64;
    let mut frames = Vec::new();
    for i in 0..=10u64 {
        let mut f = IngestFrameV1::new_telemetry(
            1 + i,
            prev_boot,
            (100 + i) * 1_000_000_000,
            (base_wall + i as i64) * 1_000_000_000,
        );
        f.provider_kind = PROVIDER_EXEC_JSON;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_pkg_power_mw(Some(290_000));
        f.set_cpu_temp_max_mc(Some(77_500));
        f.set_tjmax_mc(Some(100_000));
        f.set_vcore_mv(Some(1_210));
        f.set_cpu_busy_bp(Some(8_500));
        frames.push(f);
    }
    env.write_ring(&frames, 32);

    env.run_collect();
    let (_inc_dir, report) = env.load_latest_report();
    assert_eq!(report["verdict"]["priority"], "P4");
    assert_eq!(report["verdict"]["category"], "silent_hard_reset");

    let events = report["events"].as_array().expect("events array");
    assert!(
        !events.iter().any(|e| e["code"] == "OS_JOURNAL_SHUTDOWN"),
        "non-PID1 systemd[3444] must emit 0 OS_JOURNAL_SHUTDOWN events: {events:?}"
    );

    let tail = &report["blackbox_tail_summary"];
    assert!(
        tail.is_object(),
        "expected complete blackbox_tail_summary: {report}"
    );
    assert_eq!(tail["window_frames"], 11);
    assert_eq!(tail["matched_frames"], 11);
    assert!((tail["pkg_power_w"].as_f64().unwrap() - 290.0).abs() < 1e-3);
    assert!((tail["cpu_temp_c"].as_f64().unwrap() - 77.5).abs() < 1e-3);
    assert_eq!(tail["min_vcore_mv"], 1210);
}

#[test]
fn e2e_31_journal_stale_pid1_superseded() {
    let env = TestEnv::new("31-v032-journal-stale-pid1");
    let prev_boot = "b3100000-0000-0000-0000-000000000001";
    let curr_boot = "b3100000-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-amd");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    // PID 1 shutdown line at T=1000 (1_700_001_000), while same-boot blackbox frames
    // continue 39,000 seconds later up to T=40000 (1_700_040_000).
    env.write_sysfs(
        "var/log/journal_prev.log",
        b"1700001000.000000 node-sim-amd systemd[1]: Reached target Shutdown.\n",
    );

    let mut frames = Vec::new();
    for i in 0..10u64 {
        let wall_s = 1_700_039_991_i64 + i as i64;
        let mut f = IngestFrameV1::new_telemetry(
            1 + i,
            prev_boot,
            (39_991 + i) * 1_000_000_000,
            wall_s * 1_000_000_000,
        );
        f.set_pkg_power_mw(Some(260_000));
        f.set_cpu_temp_max_mc(Some(72_000));
        frames.push(f);
    }
    env.write_ring(&frames, 32);

    env.run_collect();
    let (_inc_dir, report) = env.load_latest_report();
    assert_ne!(
        report["verdict"]["priority"], "P0",
        "stale PID 1 shutdown superseded by 39000s of blackbox frames must NOT verdict P0"
    );
    assert_eq!(report["verdict"]["priority"], "P4");
    assert_eq!(report["verdict"]["category"], "silent_hard_reset");

    let conflicts: Vec<&str> = report["verdict"]["conflicts"]
        .as_array()
        .expect("conflicts array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        conflicts.contains(&"stale_journal_shutdown_superseded_by_subsequent_activity"),
        "expected stale_journal_shutdown_superseded_by_subsequent_activity conflict, got: {conflicts:?}"
    );
}

#[test]
fn e2e_32_amd_fch_boot0_kmsg_and_fallback() {
    let setup_amd_fch = |env: &TestEnv, prev_boot: &str, curr_boot: &str| {
        env.write_base_host(curr_boot, "node-sim-amd");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");
        env.write_sysfs(
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );
        env.write_sysfs("sys/bus/pci/devices/0000_00_14.0/vendor", b"0x1022\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_14.0/device", b"0x790b\n");
        env.write_sysfs("sys/bus/pci/devices/0000_00_14.0/class", b"0x0c0500\n");
    };

    // (A) boot 0 kmsg with [0x00300800] (ACPI power state transition) -> chipset_reset Ok,
    //     Info CHIPSET_AMD_S5_RESET_INFO, NEVER overrides P4 to P0 or watchdog.
    {
        let env = TestEnv::new("32a-v032-amd-boot0-kmsg");
        setup_amd_fch(
            &env,
            "b3200000-0000-0000-0000-000000000001",
            "b3200000-0000-0000-0000-000000000002",
        );
        env.write_sysfs(
            "hwbox_fixture/kmsg_boot0.log",
            b"6,120,250000,-;x86/amd: Previous system reset reason [0x00300800]: ACPI power state transition occurred\n",
        );

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P4");
        assert_eq!(report["verdict"]["category"], "silent_hard_reset");

        let cs = report["collectors_status"]
            .as_array()
            .expect("collectors_status")
            .iter()
            .find(|c| c["name"] == "chipset_reset")
            .expect("chipset_reset status");
        assert_eq!(cs["status"], "ok");
        assert!(
            cs["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("boot0_kmsg"),
            "expected boot0_kmsg source in chipset_reset detail: {cs}"
        );

        let events = report["events"].as_array().expect("events");
        let info_ev = events
            .iter()
            .find(|e| e["code"] == "CHIPSET_AMD_S5_RESET_INFO")
            .expect("expected CHIPSET_AMD_S5_RESET_INFO");
        assert_eq!(info_ev["severity"], "info");
        assert!(
            !events.iter().any(|e| e["code"] == "CHIPSET_WATCHDOG_RESET"
                || e["code"] == "CHIPSET_GRACEFUL_SHUTDOWN"),
            "0x00300800 must not emit watchdog or graceful shutdown fault: {events:?}"
        );
    }

    // (B) /dev/kmsg absent -> fallback to boot 0 journalctl -b 0 -k fixture with [0x00300800].
    {
        let env = TestEnv::new("32b-v032-amd-boot0-journal-fallback");
        setup_amd_fch(
            &env,
            "b3200000-0000-0000-0000-000000000003",
            "b3200000-0000-0000-0000-000000000004",
        );
        env.write_sysfs(
            "hwbox_fixture/journal_boot0_kernel.log",
            b"1700320001.000000 node-sim-amd kernel: x86/amd: Previous system reset reason [0x00300800]: ACPI power state transition occurred\n",
        );

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P4");
        assert_eq!(report["verdict"]["category"], "silent_hard_reset");

        let cs = report["collectors_status"]
            .as_array()
            .expect("collectors_status")
            .iter()
            .find(|c| c["name"] == "chipset_reset")
            .expect("chipset_reset status");
        assert_eq!(cs["status"], "ok");
        assert!(
            cs["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("boot0_journalctl"),
            "expected boot0_journalctl fallback source in detail: {cs}"
        );

        let events = report["events"].as_array().expect("events");
        let info_ev = events
            .iter()
            .find(|e| e["code"] == "CHIPSET_AMD_S5_RESET_INFO")
            .expect("expected CHIPSET_AMD_S5_RESET_INFO from journal fallback");
        assert_eq!(info_ev["severity"], "info");
    }

    // (C) [0x08000000] (bit 27 SyncFlood) -> P2 sync_flood.
    {
        let env = TestEnv::new("32c-v032-amd-sync-flood");
        setup_amd_fch(
            &env,
            "b3200000-0000-0000-0000-000000000005",
            "b3200000-0000-0000-0000-000000000006",
        );
        env.write_sysfs(
            "hwbox_fixture/kmsg_boot0.log",
            b"6,121,260000,-;x86/amd: Previous system reset reason [0x08000000]: SyncFlood\n",
        );

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P2");
        assert_eq!(report["verdict"]["category"], "sync_flood");
        let events = report["events"].as_array().expect("events");
        assert!(events.iter().any(|e| e["code"] == "CHIPSET_AMD_SYNC_FLOOD"));
    }

    // (D) [0x00000001] (bit 0 BP_THERMTRIP_L) -> P1 thermal_trip.
    {
        let env = TestEnv::new("32d-v032-amd-thermal-trip");
        setup_amd_fch(
            &env,
            "b3200000-0000-0000-0000-000000000007",
            "b3200000-0000-0000-0000-000000000008",
        );
        env.write_sysfs(
            "hwbox_fixture/kmsg_boot0.log",
            b"6,122,270000,-;x86/amd: Previous system reset reason [0x00000001]: BP_THERMTRIP_L\n",
        );

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P1");
        assert_eq!(report["verdict"]["category"], "thermal_trip");
        let events = report["events"].as_array().expect("events");
        assert!(events.iter().any(|e| e["code"] == "CHIPSET_THERMAL_TRIP"));
    }
}

#[test]
fn e2e_33_bmc_reset_does_not_mask_caterr_and_dual_clock_sel() {
    let real_sel_hexes: [&str; 7] = [
        "01000233ca106b2000042bf66f000000", // 1796262451 -> 01:47:31Z
        "02000265cd106b2000042bf76f000000", // 1796263269 -> 02:01:09Z
        "03000238cf106b20000407fd6f000000", // 1796263736 -> 02:08:56Z (CATERR)
        "040002598a106b20000407fdef000000", // 1796246105 -> +17996 = 1796264101 (02:15:01Z, CATERR deasserted)
        "0500025f8a106b20000407fd6f000000", // 1796246111 -> +17996 = 1796264107 (02:15:07Z, CATERR)
        "0600026ae1106b2000042bf66f000000", // 1796268394 -> 03:26:34Z
        "0700026ae1106b2000042bf66f000000", // 1796268394 -> 03:26:34Z
    ];
    let raw_records: Vec<[u8; 16]> = real_sel_hexes.iter().map(|h| decode_hex_16(h)).collect();

    // Part A: Exact verbatim 7 real IPMI SEL raw_hex records at exact host_sample_s=1796277480,
    // bmc_sample_s=1796259484 (delta_s=17996), iana_mfg_id=2623.
    {
        const HOST_SAMPLE_S: i64 = 1_796_277_480;
        const BMC_SAMPLE_S: u32 = 1_796_259_484;
        let sel_records: Vec<_> = raw_records
            .iter()
            .map(|r| decode_sel_record(r, Some(2623)).expect("decode real SEL record"))
            .collect();
        let mut clock = calibrate_bmc_clock(HOST_SAMPLE_S, BMC_SAMPLE_S);
        assert_eq!(clock.delta_s, Some(17_996));

        let chassis = ChassisStatus {
            current_power_state: 0x01,
            last_power_event: 0x01,
            ac_failed: true,
            power_overload: false,
            power_interlock: false,
            power_fault: false,
            power_on_via_ipmi: false,
        };
        let events = ipmi_to_fault_events_with_clock_check(
            Some(&chassis),
            Some(RestartCause::ChassisControl),
            &sel_records,
            &mut clock,
            None,
        );
        assert!(
            clock.dual_clock_detected,
            "expected dual_clock_detected == true on 7 real SEL records"
        );

        let expected_aligned: [(&str, i64); 7] = [
            ("ipmi-sel-0001", 1_796_262_451),
            ("ipmi-sel-0002", 1_796_263_269),
            ("ipmi-sel-0003", 1_796_263_736),
            ("ipmi-sel-0004", 1_796_264_101),
            ("ipmi-sel-0005", 1_796_264_107),
            ("ipmi-sel-0006", 1_796_268_394),
            ("ipmi-sel-0007", 1_796_268_394),
        ];
        for (ev_id, exp_ts) in expected_aligned {
            let ev = events
                .iter()
                .find(|e| e.event_id == ev_id)
                .unwrap_or_else(|| panic!("missing {ev_id}"));
            let ts = ev.aligned_ts_s.expect("aligned_ts_s present");
            assert_eq!(ts, exp_ts, "wrong aligned_ts_s for {ev_id}");
            assert!(
                ts <= HOST_SAMPLE_S + 300,
                "future timestamp leaked on {ev_id}: {ts} > {}",
                HOST_SAMPLE_S + 300
            );
        }

        let timeline = build_timeline(&events);
        let sel_order: Vec<&str> = timeline
            .iter()
            .filter(|t| t.event_id.starts_with("ipmi-sel-"))
            .map(|t| t.event_id.as_str())
            .collect();
        assert_eq!(
            sel_order,
            vec![
                "ipmi-sel-0001",
                "ipmi-sel-0002",
                "ipmi-sel-0003",
                "ipmi-sel-0004",
                "ipmi-sel-0005",
                "ipmi-sel-0006",
                "ipmi-sel-0007",
            ]
        );

        let out = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &events,
            blackbox_frames: &[],
            prev_boot_id: Some("b3300000-0000-0000-0000-000000000001"),
            current_boot_id: "b3300000-0000-0000-0000-000000000002",
            boot_changed: true,
        });
        assert_eq!(out.verdict.priority, VerdictPriority::P2);
        assert_eq!(out.verdict.category, RebootCategory::HwMceFatal);
        assert_eq!(
            out.verdict.recovered_via.as_deref(),
            Some("remote_bmc_reset")
        );
        assert!(
            out.verdict
                .summary
                .ends_with("(recovered via remote_bmc_reset)"),
            "expected summary ending with '(recovered via remote_bmc_reset)', got: {}",
            out.verdict.summary
        );
    }

    // Part B: Real `hwbox collect` binary with the exact same 7 SEL payload shapes shifted
    // relative to live host wall clock so the full CLI binary exercises dual-clock alignment,
    // timeline ordering, and CATERR-over-BMC-reset classification deterministically at any date.
    {
        let env = TestEnv::new("33b-v032-bmc-caterr-cli");
        let prev_boot = "b3300000-0000-0000-0000-000000000003";
        let curr_boot = "b3300000-0000-0000-0000-000000000004";
        env.write_base_host(curr_boot, "node-sim-amd");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_secs() as i64;
        let shift_s = now_s - 1_796_277_480_i64;
        let bmc_now_s = (1_796_259_484_i64 + shift_s) as u32;

        env.write_sysfs(
            "hwbox_fixture/ipmi/device_id.bin",
            &build_ipmi_device_id(2623),
        );
        env.write_sysfs("hwbox_fixture/ipmi/chassis_status.bin", &[0x00, 0x01, 0x01]); // AC_FAILED
        env.write_sysfs("hwbox_fixture/ipmi/restart_cause.bin", &[0x00, 0x01]); // ChassisControl
        let mut sel_time = vec![0x00u8];
        sel_time.extend_from_slice(&bmc_now_s.to_le_bytes());
        env.write_sysfs("hwbox_fixture/ipmi/sel_time.bin", &sel_time);

        let mut shifted_entries = Vec::with_capacity(16 * 7);
        for rec in &raw_records {
            let mut copy = *rec;
            let orig_ts = u32::from_le_bytes([rec[3], rec[4], rec[5], rec[6]]) as i64;
            let new_ts = (orig_ts + shift_s) as u32;
            copy[3..7].copy_from_slice(&new_ts.to_le_bytes());
            shifted_entries.extend_from_slice(&copy);
        }
        env.write_sysfs("hwbox_fixture/ipmi/sel_entries.bin", &shifted_entries);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P2");
        assert_eq!(report["verdict"]["category"], "hw_mce_fatal");
        assert_eq!(report["verdict"]["recovered_via"], "remote_bmc_reset");
        assert!(
            report["verdict"]["summary"]
                .as_str()
                .unwrap_or_default()
                .ends_with("(recovered via remote_bmc_reset)"),
            "unexpected CLI summary: {}",
            report["verdict"]["summary"]
        );
        assert_eq!(report["bmc_clock"]["dual_clock_detected"], true);

        let host_sample_s = report["bmc_clock"]["host_sample_s"]
            .as_i64()
            .expect("bmc_clock.host_sample_s");
        let timeline = report["timeline"].as_array().expect("timeline array");
        let sel_ids: Vec<&str> = timeline
            .iter()
            .filter_map(|t| {
                let id = t["event_id"].as_str()?;
                if id.starts_with("ipmi-sel-") {
                    let ts = t["aligned_ts_s"].as_i64().expect("aligned_ts_s");
                    assert!(
                        ts <= host_sample_s + 300,
                        "CLI timeline future timestamp on {id}: {ts} > {}",
                        host_sample_s + 300
                    );
                    Some(id)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(
            sel_ids,
            vec![
                "ipmi-sel-0001",
                "ipmi-sel-0002",
                "ipmi-sel-0003",
                "ipmi-sel-0004",
                "ipmi-sel-0005",
                "ipmi-sel-0006",
                "ipmi-sel-0007",
            ]
        );
    }
}

#[test]
fn e2e_34_pure_bmc_reset_remains_p0() {
    let env = TestEnv::new("34-v032-pure-bmc-reset-p0");
    let prev_boot = "b3400000-0000-0000-0000-000000000001";
    let curr_boot = "b3400000-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-amd");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    env.write_sysfs(
        "hwbox_fixture/ipmi/device_id.bin",
        &build_ipmi_device_id(2623),
    );
    env.write_sysfs("hwbox_fixture/ipmi/restart_cause.bin", &[0x00, 0x01]); // ChassisControl only

    env.run_collect();
    let (_inc_dir, report) = env.load_latest_report();
    assert_eq!(report["verdict"]["priority"], "P0");
    assert_eq!(report["verdict"]["category"], "remote_bmc_reset");
    assert!(
        report["verdict"].get("recovered_via").is_none()
            || report["verdict"]["recovered_via"].is_null(),
        "pure BMC reset must keep recovered_via == None: {}",
        report["verdict"]
    );
}

#[test]
fn e2e_35_ring_multi_boot_history_cli() {
    let env = TestEnv::new("35-v032-ring-multi-boot-cli");
    const OLD_HASH: u64 = 0x60a7_9058_25cd_ed35;
    const NEW_HASH: u64 = 0x2f70_a2e5_da9f_8d64;

    let mut frames = Vec::new();
    let old_base_s = 1_700_350_000_i64;
    for i in 0..20u64 {
        let mut f = IngestFrameV1::new_telemetry(
            100 + i,
            "placeholder-old",
            (10 + i) * 1_000_000_000,
            (old_base_s + i as i64) * 1_000_000_000,
        );
        f.boot_id_hash = OLD_HASH;
        f.provider_kind = PROVIDER_EXEC_JSON;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_pkg_power_mw(Some(340_000));
        f.set_cpu_temp_max_mc(Some(81_000));
        f.set_vcore_mv(Some(1_180));
        f.set_cpu_busy_bp(Some(9_000));
        frames.push(f);
    }

    let new_base_s = 1_700_355_000_i64;
    for i in 0..15u64 {
        let mut f = IngestFrameV1::new_telemetry(
            200 + i,
            "placeholder-new",
            (10 + i) * 1_000_000_000,
            (new_base_s + i as i64) * 1_000_000_000,
        );
        f.boot_id_hash = NEW_HASH;
        f.provider_kind = PROVIDER_EXEC_JSON;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_pkg_power_mw(Some(180_000));
        f.set_cpu_temp_max_mc(Some(58_000));
        f.set_vcore_mv(Some(1_250));
        f.set_cpu_busy_bp(Some(4_000));
        frames.push(f);
    }

    // 64 slots keeps seq 100..=119 (slots 36..=55) and seq 200..=214 (slots 8..=22) disjoint.
    env.write_ring(&frames, 64);
    let ring_path = env.state_dir.join("blackbox.ring");
    let ring_str = ring_path.to_string_lossy().into_owned();
    assert_eq!(read_ring_frames(&ring_path).len(), 35);

    let sha_before = sha256_hex(&fs::read(&ring_path).expect("read ring before"));
    let mtime_before = fs::metadata(&ring_path)
        .expect("ring metadata before")
        .modified()
        .expect("mtime before");

    // 1. --list-boots (human + --json)
    let list_human = env.run_hwbox(&["analyze", "--ring", &ring_str, "--list-boots"]);
    assert!(
        list_human.status.success(),
        "--list-boots failed: {}",
        String::from_utf8_lossy(&list_human.stderr)
    );
    let list_human_out = String::from_utf8_lossy(&list_human.stdout);
    assert!(list_human_out.contains("0x60a7905825cded35"));
    assert!(list_human_out.contains("0x2f70a2e5da9f8d64"));

    let list_json_out = env.run_hwbox(&["analyze", "--ring", &ring_str, "--list-boots", "--json"]);
    assert!(list_json_out.status.success());
    let list_json: Value =
        serde_json::from_slice(&list_json_out.stdout).expect("parse --list-boots --json");
    assert_eq!(list_json["total_valid_frames"], 35);
    let boots = list_json["boots"].as_array().expect("boots array");
    assert_eq!(boots.len(), 2);
    assert!(boots
        .iter()
        .any(|b| b["boot_id_hash_hex"] == "0x60a7905825cded35" && b["valid_frames"] == 20));
    assert!(boots
        .iter()
        .any(|b| b["boot_id_hash_hex"] == "0x2f70a2e5da9f8d64" && b["valid_frames"] == 15));

    // 2. --prev-boot --json
    let prev_out = env.run_hwbox(&["analyze", "--ring", &ring_str, "--prev-boot", "--json"]);
    assert!(
        prev_out.status.success(),
        "--prev-boot failed: {}",
        String::from_utf8_lossy(&prev_out.stderr)
    );
    let prev_json: Value =
        serde_json::from_slice(&prev_out.stdout).expect("parse --prev-boot --json");
    assert_eq!(prev_json["boot_id_hash"], OLD_HASH);
    assert_eq!(prev_json["boot_frames"], 20);
    assert!(
        (prev_json["blackbox_tail_summary"]["pkg_power_w"]
            .as_f64()
            .unwrap()
            - 340.0)
            .abs()
            < 1e-3
    );

    // 3. --boot-hash <HEX> --tail-sec 5 --json
    let hash_out = env.run_hwbox(&[
        "analyze",
        "--ring",
        &ring_str,
        "--boot-hash",
        "0x60a7905825cded35",
        "--tail-sec",
        "5",
        "--json",
    ]);
    assert!(
        hash_out.status.success(),
        "--boot-hash --tail-sec failed: {}",
        String::from_utf8_lossy(&hash_out.stderr)
    );
    let hash_json: Value =
        serde_json::from_slice(&hash_out.stdout).expect("parse --boot-hash --json");
    assert_eq!(hash_json["boot_id_hash"], OLD_HASH);
    assert_eq!(hash_json["tail_sec"], 5);
    assert_eq!(hash_json["blackbox_tail_summary"]["window_sec"], 5);
    assert_eq!(hash_json["blackbox_tail_summary"]["window_frames"], 6);

    // 4. --dump-frames --json (must NOT swallow --json; defaults to 15 frames)
    let dump_def = env.run_hwbox(&[
        "analyze",
        "--ring",
        &ring_str,
        "--prev-boot",
        "--dump-frames",
        "--json",
    ]);
    assert!(
        dump_def.status.success(),
        "--dump-frames --json failed: {}",
        String::from_utf8_lossy(&dump_def.stderr)
    );
    let dump_def_json: Value =
        serde_json::from_slice(&dump_def.stdout).expect("parse --dump-frames --json");
    assert_eq!(
        dump_def_json["dumped_frames"]
            .as_array()
            .expect("dumped_frames array")
            .len(),
        15
    );

    // 5. --dump-frames=5 --json and human
    let dump_5_json_out = env.run_hwbox(&[
        "analyze",
        "--ring",
        &ring_str,
        "--prev-boot",
        "--dump-frames=5",
        "--json",
    ]);
    assert!(dump_5_json_out.status.success());
    let dump_5_json: Value =
        serde_json::from_slice(&dump_5_json_out.stdout).expect("parse --dump-frames=5 --json");
    assert_eq!(
        dump_5_json["dumped_frames"]
            .as_array()
            .expect("dumped_frames array")
            .len(),
        5
    );

    let dump_5_human = env.run_hwbox(&[
        "analyze",
        "--ring",
        &ring_str,
        "--prev-boot",
        "--dump-frames=5",
    ]);
    assert!(dump_5_human.status.success());
    let dump_5_text = String::from_utf8_lossy(&dump_5_human.stdout);
    assert!(
        dump_5_text.contains("Seq | Wall(UTC)"),
        "expected frame table header in human --dump-frames output:\n{dump_5_text}"
    );

    // Verify source ring SHA-256 and mtime are completely untouched.
    let sha_after = sha256_hex(&fs::read(&ring_path).expect("read ring after"));
    let mtime_after = fs::metadata(&ring_path)
        .expect("ring metadata after")
        .modified()
        .expect("mtime after");
    assert_eq!(sha_before, sha_after, "analyze --ring modified ring bytes");
    assert_eq!(
        mtime_before, mtime_after,
        "analyze --ring modified ring mtime"
    );
}

#[test]
fn e2e_36_p0_tail_summary_missing_metrics_and_same_boot_force() {
    // (A) 8-field provider (throttle=null, prochot=null) on P0 shutdown ->
    //     throttle_reported == false, analyze text shows "not reported by provider".
    {
        let env = TestEnv::new("36a-v032-8field-missing-throttle");
        let boot_a = "b3600000-0000-0000-0000-000000000001";
        let boot_b = "b3600000-0000-0000-0000-000000000002";
        env.write_base_host(boot_a, "node-sim-w790");

        let payload_path = env.root.join("p8.json");
        fs::write(
            &payload_path,
            r#"{
  "ok": true,
  "data": {
    "pkg_w": 240.0,
    "cpu_c": 71.5,
    "tjmax_c": 100.0,
    "core_mhz_avg": 4100,
    "core_mhz_max": 4500,
    "vcore_v": 1.21,
    "cpu_busy_pct": 64.0,
    "mem_used_pct": 52.0,
    "throttle": null,
    "prochot": null
  }
}"#,
        )
        .expect("write p8.json");
        let dropin = format!(
            "name = \"mock-exec-mon\"\n\
             priority = 10\n\
             enabled = true\n\
             command = {}\n\
             ok_pointer = \"/ok\"\n\
             require_root_owned = false\n\
             \n\
             [map]\n\
             pkg_power_w = \"/data/pkg_w\"\n\
             cpu_temp_max_c = \"/data/cpu_c\"\n\
             tjmax_c = \"/data/tjmax_c\"\n\
             core_mhz_avg = \"/data/core_mhz_avg\"\n\
             core_mhz_max = \"/data/core_mhz_max\"\n\
             vcore_v = \"/data/vcore_v\"\n\
             cpu_busy_pct = \"/data/cpu_busy_pct\"\n\
             mem_used_pct = \"/data/mem_used_pct\"\n\
             throttle_text = \"/data/throttle\"\n\
             prochot_bool = \"/data/prochot\"\n",
            toml_string_array(&json_print_command(&payload_path)),
        );
        fs::write(env.providers_dir.join("10-p8.toml"), dropin).expect("write 10-p8.toml");
        env.write_config(&[&env.providers_dir], None, 50);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let w_out = env.run_hwbox(&["watch", "--once", "--config", &cfg, "--state-dir", &state]);
        assert!(
            w_out.status.success(),
            "watch --once (36a) failed: {}",
            String::from_utf8_lossy(&w_out.stderr)
        );

        // Append terminal MARKER_SHUTDOWN_SIGNAL on boot_a and transition to boot_b.
        let mut ring_frames = read_ring_frames(&env.state_dir.join("blackbox.ring"));
        let last = ring_frames.last().expect("watch frame").clone();
        ring_frames.push(IngestFrameV1::new_marker(
            last.seq + 1,
            boot_a,
            last.mono_ns.saturating_add(1_000_000_000),
            last.wall_ns.saturating_add(1_000_000_000),
            MARKER_SHUTDOWN_SIGNAL,
            "host-shutdown",
        ));
        env.write_ring(&ring_frames, 32);

        fs::write(env.state_dir.join("last_boot_id"), format!("{boot_a}\n"))
            .expect("write last_boot_id");
        env.write_base_host(boot_b, "node-sim-w790");
        env.run_collect();

        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P0");
        assert_eq!(report["verdict"]["category"], "graceful_shutdown");
        assert_eq!(report["blackbox_tail_summary"]["throttle_reported"], false);

        let analyze =
            env.run_hwbox(&["analyze", "latest", "--config", &cfg, "--state-dir", &state]);
        assert!(analyze.status.success());
        let text = String::from_utf8_lossy(&analyze.stdout);
        assert!(
            text.contains("not reported by provider"),
            "expected 'not reported by provider' in analyze text:\n{text}"
        );
    }

    // (B) 14-field provider (throttle="none", psu_redundancy_lost=false, prochot=null) ->
    //     throttle_reported == true, analyze text shows "(none)" while preserving pkg/psu/dimm/vcore.
    {
        let env = TestEnv::new("36b-v032-14field-throttle-none");
        let boot_a = "b3600000-0000-0000-0000-000000000003";
        let boot_b = "b3600000-0000-0000-0000-000000000004";
        env.write_base_host(boot_a, "node-sim-w790");

        let payload_path = env.root.join("p14.json");
        fs::write(
            &payload_path,
            r#"{
  "ok": true,
  "data": {
    "pkg_w": 517.3,
    "dram_w": 48.0,
    "psu_w": 1020.0,
    "ppt_w": 550.0,
    "cpu_c": 74.5,
    "tjmax_c": 100.0,
    "dimm_c": 52.0,
    "vrm_c": 66.0,
    "core_mhz_avg": 4300,
    "core_mhz_max": 4750,
    "uncore_mhz": 2400,
    "mem_mts": 5600,
    "vcore_v": 1.1912,
    "cpu_busy_pct": 88.0,
    "mem_used_pct": 61.0,
    "throttle": "none",
    "psu_arrangement": "redundant",
    "prochot": null
  }
}"#,
        )
        .expect("write p14.json");
        let dropin = format!(
            "name = \"mock-exec-mon\"\n\
             priority = 10\n\
             enabled = true\n\
             command = {}\n\
             ok_pointer = \"/ok\"\n\
             require_root_owned = false\n\
             \n\
             [map]\n\
             pkg_power_w = \"/data/pkg_w\"\n\
             dram_power_w = \"/data/dram_w\"\n\
             psu_input_w = \"/data/psu_w\"\n\
             ppt_limit_w = \"/data/ppt_w\"\n\
             cpu_temp_max_c = \"/data/cpu_c\"\n\
             tjmax_c = \"/data/tjmax_c\"\n\
             dimm_temp_max_c = \"/data/dimm_c\"\n\
             vrm_temp_max_c = \"/data/vrm_c\"\n\
             core_mhz_avg = \"/data/core_mhz_avg\"\n\
             core_mhz_max = \"/data/core_mhz_max\"\n\
             uncore_mhz = \"/data/uncore_mhz\"\n\
             mem_mts = \"/data/mem_mts\"\n\
             vcore_v = \"/data/vcore_v\"\n\
             cpu_busy_pct = \"/data/cpu_busy_pct\"\n\
             mem_used_pct = \"/data/mem_used_pct\"\n\
             throttle_text = \"/data/throttle\"\n\
             psu_arrangement_kind = \"/data/psu_arrangement\"\n\
             prochot_bool = \"/data/prochot\"\n",
            toml_string_array(&json_print_command(&payload_path)),
        );
        fs::write(env.providers_dir.join("10-p14.toml"), dropin).expect("write 10-p14.toml");
        env.write_config(&[&env.providers_dir], None, 50);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let w_out = env.run_hwbox(&["watch", "--once", "--config", &cfg, "--state-dir", &state]);
        assert!(
            w_out.status.success(),
            "watch --once (36b) failed: {}",
            String::from_utf8_lossy(&w_out.stderr)
        );

        let mut ring_frames = read_ring_frames(&env.state_dir.join("blackbox.ring"));
        let last = ring_frames.last().expect("watch frame").clone();
        ring_frames.push(IngestFrameV1::new_marker(
            last.seq + 1,
            boot_a,
            last.mono_ns.saturating_add(1_000_000_000),
            last.wall_ns.saturating_add(1_000_000_000),
            MARKER_SHUTDOWN_SIGNAL,
            "host-shutdown",
        ));
        env.write_ring(&ring_frames, 32);

        fs::write(env.state_dir.join("last_boot_id"), format!("{boot_a}\n"))
            .expect("write last_boot_id");
        env.write_base_host(boot_b, "node-sim-w790");
        env.run_collect();

        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P0");
        let tail = &report["blackbox_tail_summary"];
        assert_eq!(tail["throttle_reported"], true);
        assert_eq!(tail["throttle_flags"], 0);
        assert!((tail["pkg_power_w"].as_f64().unwrap() - 517.3).abs() < 0.05);
        assert!((tail["psu_input_w"].as_f64().unwrap() - 1020.0).abs() < 0.1);
        assert!((tail["dimm_temp_c"].as_f64().unwrap() - 52.0).abs() < 0.1);
        assert_eq!(tail["min_vcore_mv"], 1191);

        let analyze =
            env.run_hwbox(&["analyze", "latest", "--config", &cfg, "--state-dir", &state]);
        assert!(analyze.status.success());
        let text = String::from_utf8_lossy(&analyze.stdout);
        assert!(
            text.contains("0x00000000 (none)"),
            "expected '0x00000000 (none)' in analyze text:\n{text}"
        );
    }

    // (C) same-boot `collect --force` sets `same_boot_force == true` and keeps `prev_boot_id != boot_id`.
    {
        let env = TestEnv::new("36c-v032-same-boot-force");
        let boot_a = "b3600000-0000-0000-0000-000000000005";
        let boot_b = "b3600000-0000-0000-0000-000000000006";
        env.write_base_host(boot_b, "node-sim-w790");
        fs::write(env.state_dir.join("last_boot_id"), format!("{boot_a}\n"))
            .expect("write last_boot_id");

        env.run_collect();
        let (_inc1, rep1) = env.load_latest_report();
        assert!(!rep1
            .get("same_boot_force")
            .and_then(Value::as_bool)
            .unwrap_or(false));
        assert_eq!(rep1["boot_id"], boot_b);
        assert_eq!(rep1["prev_boot_id"], boot_a);

        env.run_collect_force();
        let (_inc2, rep2) = env.load_latest_report();
        assert_eq!(rep2["same_boot_force"], true);
        assert_eq!(rep2["boot_id"], boot_b);
        assert_eq!(rep2["prev_boot_id"], boot_a);
        assert_ne!(rep2["prev_boot_id"], rep2["boot_id"]);
    }

    // (D) ACPI HEST table present & no sysfs AER -> doctor reports `pcie_aer` as `[INFO]`.
    {
        let env = TestEnv::new("36d-v032-doctor-hest-info");
        env.write_base_host("b3600000-0000-0000-0000-000000000007", "node-sim-w790");
        env.write_sysfs("sys/firmware/acpi/tables/HEST", b"HEST-SIM-TABLE\n");

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();

        let human = env.run_hwbox(&["doctor", "--config", &cfg, "--state-dir", &state]);
        assert!(human.status.success());
        let human_out = String::from_utf8_lossy(&human.stdout);
        assert!(
            human_out
                .lines()
                .any(|l| l.contains("[INFO]") && l.contains("pcie_aer")),
            "expected [INFO] pcie_aer line when HEST is present:\n{human_out}"
        );

        let json_res =
            env.run_hwbox(&["doctor", "--json", "--config", &cfg, "--state-dir", &state]);
        assert!(json_res.status.success());
        let doc: Value = serde_json::from_slice(&json_res.stdout).expect("parse doctor json");
        let pcie_chk = doc["checks"]
            .as_array()
            .expect("checks array")
            .iter()
            .find(|c| c["name"] == "pcie_aer")
            .expect("pcie_aer check");
        assert_eq!(pcie_chk["status"], "info");
    }
}

#[test]
fn e2e_37_collect_raw_snapshots_bounded_with_large_bert() {
    let env = TestEnv::new("37-v032-raw-snapshots-large-bert");
    let prev_boot = "b3700000-0000-0000-0000-000000000001";
    let curr_boot = "b3700000-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-amd");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    // 1. 2 MiB previous-boot journal (with multi-byte UTF-8 lines) + >100 KiB kernel err + >100 KiB boot0 kmsg.
    let mut big_journal = String::with_capacity(2 * 1024 * 1024 + 1024);
    for idx in 0..22_000usize {
        big_journal.push_str(&format!(
            "1700370000.000000 node-sim-amd kernel: line-{idx:05} synthetic-telemetry-note-日本語-padding-abcdefghij\n"
        ));
    }
    assert!(big_journal.len() >= 2 * 1024 * 1024);
    env.write_sysfs("var/log/journal_prev.log", big_journal.as_bytes());

    let mut big_kerr = String::with_capacity(110 * 1024);
    for idx in 0..1_200usize {
        big_kerr.push_str(&format!(
            "1700370000.000000 node-sim-amd kernel: warning-entry-{idx:04} multi-byte-テスト-payload-0123456789abcdef\n"
        ));
    }
    env.write_sysfs("var/log/journal_prev_kernel_err.log", big_kerr.as_bytes());

    let mut big_boot0 = String::with_capacity(110 * 1024);
    for idx in 0..1_200usize {
        big_boot0.push_str(&format!(
            "6,{idx},1000,-;boot0-early-log-{idx:04} multi-byte-文字-padding-0123456789abcdef0123456789\n"
        ));
    }
    env.write_sysfs("hwbox_fixture/kmsg_boot0.log", big_boot0.as_bytes());

    // 2. wtmp records + hwmon sensors.
    let mut wtmp = Vec::with_capacity(UTMP_RECORD_SIZE * 12);
    for i in 0..12i32 {
        wtmp.extend_from_slice(&make_utmp_record(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "6.8.0-sim",
            1_700_360_000 + i * 600,
        ));
    }
    env.write_sysfs("var/log/wtmp", &wtmp);
    env.write_sysfs("sys/class/hwmon/hwmon0/name", b"k10temp\n");
    env.write_sysfs("sys/class/hwmon/hwmon0/temp1_label", b"Tctl\n");
    env.write_sysfs("sys/class/hwmon/hwmon0/temp1_input", b"64500\n");

    // 3. 5,000-frame prev_boot ring at 250ms cadence (1,250s total span; 1,201 frames inside
    //    the 300s window, exercising BOTH the 300s window and the 600-frame cap).
    let mut ring_buf = vec![0u8; 5_000 * FRAME_SIZE];
    let base_wall_ns = 1_700_365_000_i64 * 1_000_000_000;
    for i in 0..5_000u64 {
        let seq = 1 + i;
        let mut f = IngestFrameV1::new_telemetry(
            seq,
            prev_boot,
            seq * 250_000_000,
            base_wall_ns + (i as i64) * 250_000_000,
        );
        f.set_pkg_power_mw(Some(250_000));
        let off = (i as usize) * FRAME_SIZE;
        ring_buf[off..off + FRAME_SIZE].copy_from_slice(&f.encode());
    }
    fs::write(env.state_dir.join("blackbox.ring"), &ring_buf).expect("write 5000-frame ring");

    // 4. 294,912 B acpi_bert_data.bin (valid 20B CPER block header + 0 entries + zero padding).
    const LARGE_BERT_LEN: usize = 294_912;
    let mut large_bert = vec![0u8; LARGE_BERT_LEN];
    // Valid empty CPER status block header (block_status=0, data_length=0) padded to 294,912B.
    large_bert[16..20].copy_from_slice(&3u32.to_le_bytes()); // severity=Info
    let bert_hdr = build_bert_header(LARGE_BERT_LEN as u32);
    env.write_sysfs("sys/firmware/acpi/tables/BERT", &bert_hdr);
    env.write_sysfs("sys/firmware/acpi/tables/data/BERT", &large_bert);

    env.run_collect();
    let (inc_dir, report) = env.load_latest_report();
    let raw_dir = inc_dir.join("raw");

    // Verify all 6 bounded raw_snapshots are Ok and sum <= 512 KiB independently of BERT.
    let snaps = report["raw_snapshots"]
        .as_array()
        .expect("raw_snapshots array");
    assert_eq!(snaps.len(), 6, "expected 6 bounded raw_snapshots entries");
    let mut bounded_sum = 0u64;
    for snap in snaps {
        assert_eq!(
            snap["status"], "ok",
            "expected bounded snapshot status == ok (must not be starved by BERT): {snap}"
        );
        bounded_sum += snap["bytes"].as_u64().expect("snapshot bytes");
    }
    assert!(
        bounded_sum <= 512 * 1024,
        "bounded raw snapshots exceeded 512 KiB quota: {bounded_sum}"
    );

    // Verify the 7th snapshot (294,912 B acpi_bert_data.bin) persisted intact.
    let bert_saved = fs::read(raw_dir.join("acpi_bert_data.bin")).expect("read acpi_bert_data.bin");
    assert_eq!(bert_saved.len(), LARGE_BERT_LEN);

    // Verify blackbox_prev_tail.ring hits exact 600-frame cap (153,600 B) and every 256B frame has valid CRC32.
    let tail_ring_bytes =
        fs::read(raw_dir.join("blackbox_prev_tail.ring")).expect("read blackbox_prev_tail.ring");
    assert_eq!(
        tail_ring_bytes.len(),
        600 * FRAME_SIZE,
        "expected exact 153,600 B (600 frames) for blackbox_prev_tail.ring, got {} B",
        tail_ring_bytes.len()
    );
    let tail_frame_count = tail_ring_bytes.len() / FRAME_SIZE;
    assert_eq!(tail_frame_count, 600);
    for (idx, chunk) in tail_ring_bytes.chunks_exact(FRAME_SIZE).enumerate() {
        let dec = IngestFrameV1::decode(chunk).unwrap_or_else(|e| {
            panic!("invalid CRC32 frame #{idx} in blackbox_prev_tail.ring: {e}")
        });
        assert_eq!(dec.seq, 4_401 + idx as u64);
    }

    // Verify log snapshots <= 64 KiB & valid UTF-8, hwmon <= 32 KiB & valid UTF-8, wtmp <= 32 KiB JSON.
    for log_name in [
        "prev_boot_journal_tail.log",
        "prev_boot_kernel_err.log",
        "curr_boot_kernel_head.log",
    ] {
        let bytes = fs::read(raw_dir.join(log_name))
            .unwrap_or_else(|e| panic!("missing raw/{log_name}: {e}"));
        assert!(
            !bytes.is_empty() && bytes.len() <= 64 * 1024,
            "raw/{log_name} size {} out of (0, 64 KiB]",
            bytes.len()
        );
        assert!(
            String::from_utf8(bytes).is_ok(),
            "raw/{log_name} is not valid UTF-8 after truncation"
        );
    }

    let hwmon_bytes =
        fs::read(raw_dir.join("hwmon_snapshot.txt")).expect("read hwmon_snapshot.txt");
    assert!(
        !hwmon_bytes.is_empty() && hwmon_bytes.len() <= 32 * 1024,
        "hwmon_snapshot.txt size {} out of (0, 32 KiB]",
        hwmon_bytes.len()
    );
    assert!(String::from_utf8(hwmon_bytes).is_ok());

    let wtmp_bytes = fs::read(raw_dir.join("wtmp_recent.json")).expect("read wtmp_recent.json");
    assert!(!wtmp_bytes.is_empty() && wtmp_bytes.len() <= 32 * 1024);
    let _: Value = serde_json::from_slice(&wtmp_bytes).expect("valid wtmp_recent.json");
}

#[test]
fn e2e_38_one_click_triage_and_bundle_security() {
    let env = TestEnv::new("38-v032-triage-and-bundle-psk");
    let prev_boot = "b3800000-0000-0000-0000-000000000001";
    let curr_boot = "b3800000-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-amd");

    // 30 lines of repeated DHCP spam + 1 distinct final line.
    let mut spam_journal = String::new();
    for i in 0..30usize {
        spam_journal.push_str(&format!(
            "170038{:04}.000000 node-sim-amd dhclient[812]: DHCPREQUEST for 192.0.2.10 on eth0 to 192.0.2.1 port 67\n",
            1000 + i
        ));
    }
    spam_journal.push_str("1700382000.000000 node-sim-amd kernel: final distinct pre-reset line\n");
    env.write_sysfs("var/log/journal_prev.log", spam_journal.as_bytes());

    // Place prev_boot blackbox frames so auto-collect captures raw/blackbox_prev_tail.ring
    // while state_dir has ZERO incidents and NO last_boot_id (fresh state_dir).
    let mut ring_frames = Vec::new();
    for i in 0..5u64 {
        let mut f = IngestFrameV1::new_telemetry(
            1 + i,
            prev_boot,
            (10 + i) * 1_000_000_000,
            (1_700_381_990 + i as i64) * 1_000_000_000,
        );
        f.set_pkg_power_mw(Some(275_000));
        ring_frames.push(f);
    }
    env.write_ring(&ring_frames, 16);

    // Enabled [remote_udp] with a 0600 PSK file containing a unique sentinel secret.
    const SENTINEL_PSK: &str = "HWBOX-SENTINEL-PSK-NEVER-LEAK-9F8E7D6C5B4A";
    let psk_path = env.root.join("remote_udp.psk");
    write_test_psk_file(&psk_path, SENTINEL_PSK.as_bytes());

    let mut cfg_text = fs::read_to_string(&env.config_path).expect("read hwbox.toml");
    cfg_text.push_str(&format!(
        "\n[remote_udp]\n\
         enabled = true\n\
         targets = [\"192.0.2.10:51400\"]\n\
         psk_file = {}\n\
         hostname_override = \"node-sim-amd\"\n\
         send_every_n_frames = 1\n",
        toml_quote(&psk_path),
    ));
    fs::write(&env.config_path, cfg_text).expect("write remote_udp hwbox.toml");

    let cfg = env.config_path.to_string_lossy().into_owned();
    let state = env.state_dir.to_string_lossy().into_owned();
    assert!(env.list_incident_dirs().is_empty());

    // 1. Single-command `hwbox triage` auto-collects and folds 30-line DHCP spam.
    let triage = env.run_hwbox(&["triage", "--config", &cfg, "--state-dir", &state]);
    assert!(
        triage.status.success(),
        "hwbox triage failed: {}",
        String::from_utf8_lossy(&triage.stderr)
    );
    assert_eq!(
        env.list_incident_dirs().len(),
        1,
        "hwbox triage must auto-collect when state_dir has no incident for current boot"
    );
    let triage_out = String::from_utf8_lossy(&triage.stdout);
    assert!(
        triage_out.contains("[x") && triage_out.contains("repeated:"),
        "expected DHCP spam folded into [xN repeated: ...] in triage output:\n{triage_out}"
    );
    assert!(
        !triage_out.contains(SENTINEL_PSK),
        "triage output leaked PSK secret"
    );

    // 2. Single-command `hwbox bundle --redact` AND `hwbox bundle --raw-id`:
    //    both must include SUMMARY.txt, doctor.json, raw/blackbox_prev_tail.ring and ZERO PSK secret.
    for (flag, name, expect_redacted) in [
        ("--redact", "bundle_redact.tar.gz", true),
        ("--raw-id", "bundle_raw.tar.gz", false),
    ] {
        let out_tar = env.root.join(name);
        let out_tar_str = out_tar.to_string_lossy().into_owned();
        let b_out = env.run_hwbox(&[
            "bundle",
            flag,
            "-o",
            &out_tar_str,
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(
            b_out.status.success(),
            "hwbox bundle {flag} failed: {}",
            String::from_utf8_lossy(&b_out.stderr)
        );

        let raw_gz = fs::read(&out_tar).expect("read bundle tar.gz");
        assert!(
            !raw_gz
                .windows(SENTINEL_PSK.len())
                .any(|w| w == SENTINEL_PSK.as_bytes()),
            "raw tar.gz bytes for {flag} leaked sentinel PSK secret"
        );

        let gz = GzDecoder::new(raw_gz.as_slice());
        let mut archive = tar::Archive::new(gz);
        let mut saw_summary = false;
        let mut saw_doctor = false;
        let mut saw_ring_tail = false;

        for entry_res in archive.entries().expect("tar entries") {
            let mut entry = entry_res.expect("tar entry");
            let path_str = entry
                .path()
                .expect("entry path")
                .to_string_lossy()
                .replace('\\', "/");
            let mut content = Vec::new();
            entry.read_to_end(&mut content).expect("read entry bytes");

            assert!(
                !path_str.contains(SENTINEL_PSK),
                "tar entry path leaked PSK secret: {path_str}"
            );
            assert!(
                !content
                    .windows(SENTINEL_PSK.len())
                    .any(|w| w == SENTINEL_PSK.as_bytes()),
                "tar entry {path_str} ({flag}) leaked sentinel PSK secret"
            );

            if path_str.ends_with("/SUMMARY.txt") {
                saw_summary = true;
                let txt = String::from_utf8_lossy(&content);
                if expect_redacted {
                    assert!(
                        !txt.contains("node-sim-amd"),
                        "SUMMARY.txt under --redact leaked hostname"
                    );
                }
            } else if path_str.ends_with("/doctor.json") {
                saw_doctor = true;
                let doc_txt = String::from_utf8_lossy(&content);
                assert!(
                    !doc_txt.contains("PSK loaded"),
                    "bundle {flag} doctor.json must use metadata-only PSK check without reading PSK contents"
                );
            } else if path_str.ends_with("/raw/blackbox_prev_tail.ring") {
                saw_ring_tail = true;
            }
        }

        assert!(saw_summary, "bundle {flag} missing SUMMARY.txt");
        assert!(saw_doctor, "bundle {flag} missing doctor.json");
        assert!(
            saw_ring_tail,
            "bundle {flag} missing raw/blackbox_prev_tail.ring"
        );
    }
}

#[test]
fn e2e_39_dropin_default_timeout_and_latency_headroom_warning() {
    let payload_14_json = r#"{
  "ok": true,
  "data": {
    "pkg_w": 517.3,
    "dram_w": 48.0,
    "psu_w": 1020.0,
    "ppt_w": 550.0,
    "cpu_c": 74.5,
    "tjmax_c": 100.0,
    "dimm_c": 52.0,
    "vrm_c": 66.0,
    "core_mhz_avg": 4300,
    "core_mhz_max": 4750,
    "uncore_mhz": 2400,
    "mem_mts": 5600,
    "vcore_v": 1.1912,
    "cpu_busy_pct": 88.0,
    "mem_used_pct": 61.0,
    "throttle": "none"
  }
}"#;
    let map_toml = "\
[map]
pkg_power_w = \"/data/pkg_w\"
dram_power_w = \"/data/dram_w\"
psu_input_w = \"/data/psu_w\"
ppt_limit_w = \"/data/ppt_w\"
cpu_temp_max_c = \"/data/cpu_c\"
tjmax_c = \"/data/tjmax_c\"
dimm_temp_max_c = \"/data/dimm_c\"
vrm_temp_max_c = \"/data/vrm_c\"
core_mhz_avg = \"/data/core_mhz_avg\"
core_mhz_max = \"/data/core_mhz_max\"
uncore_mhz = \"/data/uncore_mhz\"
mem_mts = \"/data/mem_mts\"
vcore_v = \"/data/vcore_v\"
cpu_busy_pct = \"/data/cpu_busy_pct\"
mem_used_pct = \"/data/mem_used_pct\"
throttle_text = \"/data/throttle\"
";

    // (A) Omitted timeout_ms defaults to 4000ms.
    {
        let env = TestEnv::new("39a-v032-default-timeout-4000");
        env.write_base_host("b3900000-0000-0000-0000-000000000001", "node-sim-w790");
        let payload_path = env.root.join("p14_default.json");
        fs::write(&payload_path, payload_14_json).expect("write p14_default.json");

        let dropin = format!(
            "name = \"mock-exec-mon\"\n\
             priority = 10\n\
             enabled = true\n\
             command = {}\n\
             ok_pointer = \"/ok\"\n\
             require_root_owned = false\n\
             \n\
             {map_toml}",
            toml_string_array(&json_print_command(&payload_path)),
        );
        fs::write(env.providers_dir.join("10-default.toml"), dropin)
            .expect("write 10-default.toml");
        env.write_config(&[&env.providers_dir], None, 50);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let out = env.run_hwbox(&[
            "doctor",
            "--test-providers",
            "--json",
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(out.status.success());
        let doc: Value = serde_json::from_slice(&out.stdout).expect("parse doctor json (39a)");
        let entry = &doc["provider_tests"][0];
        assert_eq!(entry["status"], "OK");
        assert_eq!(entry["timeout_ms"], 4000);
        assert!(entry.get("latency_warning").is_none() || entry["latency_warning"].is_null());
        assert!(entry.get("cadence_note").is_none() || entry["cadence_note"].is_null());
    }

    // (B) Simulated 14-field exec-json provider taking ~1550ms under timeout_ms=2500 ->
    //     doctor --test-providers (human + --json) outputs latency_warning (recommended >= 4000)
    //     and low-cadence cadence_note.
    {
        let env = TestEnv::new("39b-v032-slow-provider-warn");
        env.write_base_host("b3900000-0000-0000-0000-000000000002", "node-sim-w790");
        let payload_path = env.root.join("p14_slow.json");
        fs::write(&payload_path, payload_14_json).expect("write p14_slow.json");
        let slow_py = env.root.join("mock_slow_mon.py");
        fs::write(
            &slow_py,
            "import sys, time\ntime.sleep(1.55)\nwith open(sys.argv[1], 'r', encoding='utf-8') as f:\n    sys.stdout.write(f.read())\n",
        )
        .expect("write mock_slow_mon.py");

        let py_exe = locate_real_python_exe();
        let slow_cmd = vec![
            py_exe.to_string_lossy().into_owned(),
            slow_py.to_string_lossy().into_owned(),
            payload_path.to_string_lossy().into_owned(),
        ];
        let dropin = format!(
            "name = \"mock-exec-mon\"\n\
             priority = 10\n\
             enabled = true\n\
             command = {}\n\
             timeout_ms = 2500\n\
             ok_pointer = \"/ok\"\n\
             require_root_owned = false\n\
             \n\
             {map_toml}",
            toml_string_array(&slow_cmd),
        );
        fs::write(env.providers_dir.join("10-slow.toml"), dropin).expect("write 10-slow.toml");
        env.write_config(&[&env.providers_dir], None, 50);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();

        let json_out = env.run_hwbox(&[
            "doctor",
            "--test-providers",
            "--json",
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(
            json_out.status.success(),
            "doctor --test-providers --json (39b) failed: {}",
            String::from_utf8_lossy(&json_out.stderr)
        );
        let doc: Value = serde_json::from_slice(&json_out.stdout).expect("parse doctor json (39b)");
        let entry = &doc["provider_tests"][0];
        assert_eq!(entry["status"], "OK");
        assert_eq!(entry["timeout_ms"], 2500);
        assert!(
            entry["fields_populated"].as_u64().unwrap_or(0) >= 14,
            "expected >= 14 fields populated: {entry}"
        );
        assert!(
            entry["elapsed_ms"].as_u64().unwrap_or(0) >= 1400,
            "expected elapsed_ms >= 1400: {entry}"
        );
        assert!(
            entry["recommended_timeout_ms"].as_u64().unwrap_or(0) >= 4000,
            "expected recommended_timeout_ms >= 4000: {entry}"
        );
        let lw = entry["latency_warning"]
            .as_str()
            .expect("expected non-null latency_warning");
        assert!(
            lw.contains("tight timeout headroom") && lw.contains("recommend timeout_ms >="),
            "unexpected latency_warning: {lw}"
        );
        let cn = entry["cadence_note"]
            .as_str()
            .expect("expected non-null cadence_note");
        assert!(
            cn.contains("low sampling density"),
            "unexpected cadence_note: {cn}"
        );

        let human_out = env.run_hwbox(&[
            "doctor",
            "--test-providers",
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(human_out.status.success());
        let text = String::from_utf8_lossy(&human_out.stdout);
        assert!(
            text.contains("[WARN] tight timeout headroom") && text.contains("low sampling density"),
            "expected latency warning & cadence note in human output:\n{text}"
        );
        assert!(
            text.contains("pkg=517.3W")
                && text.contains("psu=1020.0W")
                && text.contains("dimm=52.0C")
                && text.contains("vcore=1191mV"),
            "expected 14-field metrics in human doctor output:\n{text}"
        );
    }

    // (C) timeout_ms=4000 with fast <= 200ms execution -> NO latency_warning and NO cadence_note.
    {
        let env = TestEnv::new("39c-v032-fast-provider-no-warn");
        env.write_base_host("b3900000-0000-0000-0000-000000000003", "node-sim-w790");
        let payload_path = env.root.join("p14_fast.json");
        fs::write(&payload_path, payload_14_json).expect("write p14_fast.json");

        let dropin = format!(
            "name = \"mock-exec-mon\"\n\
             priority = 10\n\
             enabled = true\n\
             command = {}\n\
             timeout_ms = 4000\n\
             ok_pointer = \"/ok\"\n\
             require_root_owned = false\n\
             \n\
             {map_toml}",
            toml_string_array(&json_print_command(&payload_path)),
        );
        fs::write(env.providers_dir.join("10-fast.toml"), dropin).expect("write 10-fast.toml");
        env.write_config(&[&env.providers_dir], None, 50);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let out = env.run_hwbox(&[
            "doctor",
            "--test-providers",
            "--json",
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(out.status.success());
        let doc: Value = serde_json::from_slice(&out.stdout).expect("parse doctor json (39c)");
        let entry = &doc["provider_tests"][0];
        assert_eq!(entry["status"], "OK");
        assert_eq!(entry["timeout_ms"], 4000);
        assert!(
            entry.get("latency_warning").is_none() || entry["latency_warning"].is_null(),
            "fast provider under 4000ms must emit NO latency_warning: {entry}"
        );
        assert!(
            entry.get("cadence_note").is_none() || entry["cadence_note"].is_null(),
            "fast provider must emit NO cadence_note: {entry}"
        );
    }
}

#[test]
fn e2e_40_same_boot_force_anchors_prev_boot_ring_and_continuity() {
    const T_PREV_START: i64 = 1_760_000_000;
    const PREV_UPTIME_S: i64 = 3_600;
    const T_CRASH: i64 = T_PREV_START + PREV_UPTIME_S;
    const DOWNTIME_S: i64 = 30_000; // 8h 20m
    const T_CURR_BOOT: i64 = T_CRASH + DOWNTIME_S;
    const T_NOW: i64 = T_CURR_BOOT + 7_200; // 2h into current boot

    let build_two_boot_wtmp = || -> Vec<u8> {
        let mut wtmp = Vec::with_capacity(UTMP_RECORD_SIZE * 2);
        wtmp.extend_from_slice(&make_utmp_record(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "6.8.0-sim",
            T_PREV_START as i32,
        ));
        wtmp.extend_from_slice(&make_utmp_record(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "6.8.0-sim",
            T_CURR_BOOT as i32,
        ));
        wtmp
    };

    let build_boot_frames =
        |boot_hash: u64, seq_start: u64, end_wall_s: i64, mono_start_s: u64, pkg_mw: u32| {
            let mut out = Vec::with_capacity(6);
            for i in 0..6u64 {
                let wall_s = end_wall_s - 5 + i as i64;
                let mut f = IngestFrameV1::new_telemetry(
                    seq_start + i,
                    "placeholder-boot-id",
                    (mono_start_s + i) * 1_000_000_000,
                    wall_s * 1_000_000_000,
                );
                f.boot_id_hash = boot_hash;
                f.set_pkg_power_mw(Some(pkg_mw));
                f.set_cpu_temp_max_mc(Some(81_000));
                f.set_tjmax_mc(Some(100_000));
                out.push(f);
            }
            out
        };

    // Sub-case A (Priority 1): known prev_boot_id + dual-boot ring + wtmp + initial collect -> collect --force
    {
        let env = TestEnv::new("40a-v033-same-boot-force-p1");
        let prev_boot = "b4000000-0000-0000-0000-000000000001";
        let curr_boot = "b4000000-0000-0000-0000-000000000002";
        let prev_hash = boot_id_hash(prev_boot);
        let curr_hash = boot_id_hash(curr_boot);
        assert_ne!(prev_hash, curr_hash);

        env.write_base_host(curr_boot, "node-sim-amd");
        env.write_sysfs("var/log/wtmp", &build_two_boot_wtmp());
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write initial last_boot_id");

        let mut frames = build_boot_frames(prev_hash, 1, T_CRASH, 3_595, 326_800);
        frames.extend(build_boot_frames(curr_hash, 7, T_NOW, 7_195, 289_700));
        env.write_ring(&frames, 64);

        env.run_collect();
        env.run_collect_force();
        assert_eq!(env.list_incident_dirs().len(), 2);

        let (inc_dir, report) = env.load_latest_report();
        assert_eq!(report["same_boot_force"], true);
        assert_eq!(report["prev_boot_id"], prev_boot);
        assert_eq!(report["boot_id"], curr_boot);
        assert_eq!(report["verdict"]["priority"], "P4");
        assert_eq!(report["verdict"]["category"], "silent_hard_reset");

        let tail = &report["blackbox_tail_summary"];
        assert_eq!(tail["boot_id_hash"], prev_hash);
        let tail_pkg = tail["pkg_power_w"]
            .as_f64()
            .expect("blackbox_tail_summary.pkg_power_w");
        assert!(
            (tail_pkg - 326.8).abs() < 1e-3,
            "expected prev_boot pkg_power_w == 326.8 (NOT 289.7), got {tail_pkg}"
        );
        let silent_peak = report["silent_reset_summary"]["peak_pkg_power_w"]
            .as_f64()
            .expect("silent_reset_summary.peak_pkg_power_w");
        assert!(
            (silent_peak - 326.8).abs() < 1e-3,
            "expected prev_boot silent peak_pkg_power_w == 326.8, got {silent_peak}"
        );

        let raw_ring = read_ring_frames(&inc_dir.join("raw/blackbox_prev_tail.ring"));
        assert_eq!(raw_ring.len(), 6, "expected 6 prev_boot frames in raw ring");
        assert!(
            raw_ring.iter().all(|f| f.boot_id_hash == prev_hash),
            "all raw/blackbox_prev_tail.ring frames must belong to prev_hash"
        );

        let bc = &report["boot_continuity"];
        let prev_end_s = bc["prev_boot_end_s"].as_i64().expect("prev_boot_end_s");
        let curr_start_s = bc["curr_boot_start_s"].as_i64().expect("curr_boot_start_s");
        let prev_end_utc = bc["prev_boot_end_utc"].as_str().expect("prev_boot_end_utc");
        let curr_start_utc = bc["curr_boot_start_utc"]
            .as_str()
            .expect("curr_boot_start_utc");
        assert_eq!(prev_end_s, T_CRASH);
        assert_eq!(curr_start_s, T_CURR_BOOT);
        assert!(prev_end_s <= curr_start_s);
        assert!(
            prev_end_utc <= curr_start_utc,
            "expected prev_boot_end_utc ({prev_end_utc}) <= curr_boot_start_utc ({curr_start_utc})"
        );
        assert_eq!(bc["downtime_s"], DOWNTIME_S);
        assert_eq!(bc["prev_boot_uptime_s"], PREV_UPTIME_S);
        assert_eq!(bc["prev_boot_end_source"], "blackbox_ring");
    }

    // Sub-case B (Priority 2): missing and unmatched prev_boot_id + dual-boot ring with exact
    // 0x60a7905825cded35 (326.8W) & current boot (289.7W) + collect --force.
    const EXACT_PREV_HASH: u64 = 0x60a7_9058_25cd_ed35;
    for (tag, unmatched_prev) in [
        ("40b1-v033-same-boot-force-p2-missing", None),
        (
            "40b2-v033-same-boot-force-p2-unmatched",
            Some("b4000000-0000-0000-0000-00000000dead"),
        ),
    ] {
        let env = TestEnv::new(tag);
        let curr_boot = "b4000000-0000-0000-0000-000000000003";
        let curr_hash = boot_id_hash(curr_boot);
        assert_ne!(curr_hash, EXACT_PREV_HASH);

        env.write_base_host(curr_boot, "node-sim-amd");
        env.write_sysfs("var/log/wtmp", &build_two_boot_wtmp());
        fs::write(env.state_dir.join("last_boot_id"), format!("{curr_boot}\n"))
            .expect("write last_boot_id");
        if let Some(stale_prev) = unmatched_prev {
            fs::write(
                env.state_dir.join("prev_boot_id"),
                format!("{stale_prev}\n"),
            )
            .expect("write unmatched prev_boot_id");
        }

        let mut frames = build_boot_frames(EXACT_PREV_HASH, 1, T_CRASH, 3_595, 326_800);
        frames.extend(build_boot_frames(curr_hash, 7, T_NOW, 7_195, 289_700));
        env.write_ring(&frames, 64);

        env.run_collect_force();
        let (inc_dir, report) = env.load_latest_report();
        assert_eq!(report["same_boot_force"], true);

        let tail = &report["blackbox_tail_summary"];
        assert_eq!(
            tail["boot_id_hash"], EXACT_PREV_HASH,
            "{tag}: expected Priority 2 anchor to exact second-newest boot 0x60a7905825cded35"
        );
        let tail_pkg = tail["pkg_power_w"]
            .as_f64()
            .expect("blackbox_tail_summary.pkg_power_w");
        assert!(
            (tail_pkg - 326.8).abs() < 1e-3,
            "{tag}: expected anchored pkg_power_w == 326.8, got {tail_pkg}"
        );
        let silent_peak = report["silent_reset_summary"]["peak_pkg_power_w"]
            .as_f64()
            .expect("silent_reset_summary.peak_pkg_power_w");
        assert!(
            (silent_peak - 326.8).abs() < 1e-3,
            "{tag}: expected anchored peak_pkg_power_w == 326.8, got {silent_peak}"
        );

        let raw_ring = read_ring_frames(&inc_dir.join("raw/blackbox_prev_tail.ring"));
        assert_eq!(raw_ring.len(), 6, "{tag}: expected 6 frames in raw ring");
        assert!(
            raw_ring.iter().all(|f| f.boot_id_hash == EXACT_PREV_HASH),
            "{tag}: raw/blackbox_prev_tail.ring must contain ONLY 0x60a7905825cded35"
        );

        let bc = &report["boot_continuity"];
        let prev_end_s = bc["prev_boot_end_s"].as_i64().expect("prev_boot_end_s");
        let curr_start_s = bc["curr_boot_start_s"].as_i64().expect("curr_boot_start_s");
        let prev_end_utc = bc["prev_boot_end_utc"].as_str().expect("prev_boot_end_utc");
        let curr_start_utc = bc["curr_boot_start_utc"]
            .as_str()
            .expect("curr_boot_start_utc");
        assert_eq!(prev_end_s, T_CRASH);
        assert_eq!(curr_start_s, T_CURR_BOOT);
        assert!(prev_end_s <= curr_start_s);
        assert!(prev_end_utc <= curr_start_utc);
        assert_eq!(bc["downtime_s"], DOWNTIME_S);
        assert_eq!(bc["prev_boot_uptime_s"], PREV_UPTIME_S);
    }

    // Sub-case C (Priority 3): degenerate ring holding ONLY current-boot frames running hours
    // past curr_boot_start_s, no prev journal / no wtmp shutdown + collect --force.
    {
        let env = TestEnv::new("40c-v033-same-boot-force-p3-degenerate");
        let curr_boot = "b4000000-0000-0000-0000-000000000005";
        let curr_hash = boot_id_hash(curr_boot);
        let wtmp_bytes = build_two_boot_wtmp();

        env.write_base_host(curr_boot, "node-sim-amd");
        env.write_sysfs("var/log/wtmp", &wtmp_bytes);
        fs::write(env.state_dir.join("last_boot_id"), format!("{curr_boot}\n"))
            .expect("write last_boot_id");

        let curr_only_frames = build_boot_frames(curr_hash, 1, T_NOW, 7_195, 289_700);
        env.write_ring(&curr_only_frames, 64);

        env.run_collect_force();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["same_boot_force"], true);

        let bc = &report["boot_continuity"];
        assert_eq!(bc["curr_boot_start_s"], T_CURR_BOOT);
        assert!(
            bc["prev_boot_end_s"].is_null(),
            "degenerate current-boot-only ring must leave prev_boot_end_s null (never > curr_boot_start_s): {bc}"
        );
        assert!(
            bc["prev_boot_end_utc"].is_null(),
            "degenerate current-boot-only ring must leave prev_boot_end_utc null: {bc}"
        );
        assert!(
            bc["downtime_s"].is_null(),
            "degenerate current-boot-only ring must leave downtime_s null: {bc}"
        );
        assert!(
            bc["prev_boot_uptime_s"].is_null(),
            "degenerate current-boot-only ring must leave prev_boot_uptime_s null: {bc}"
        );

        // Snapshot reference in blackbox_tail_summary must still be recorded cleanly.
        let tail = &report["blackbox_tail_summary"];
        assert_eq!(tail["boot_id_hash"], curr_hash);
        let tail_pkg = tail["pkg_power_w"]
            .as_f64()
            .expect("snapshot blackbox_tail_summary.pkg_power_w");
        assert!(
            (tail_pkg - 289.7).abs() < 1e-3,
            "expected snapshot reference pkg_power_w == 289.7, got {tail_pkg}"
        );

        // Directly guard wtmp::compute_boot_continuity invariant (M2) when a future tail ts > curr_boot_start_s is supplied.
        let parsed_wtmp = parse_wtmp_binary(&wtmp_bytes);
        let direct_bc = compute_boot_continuity(
            &parsed_wtmp,
            Some(T_NOW),
            Some("blackbox_ring"),
            Some(T_CURR_BOOT),
        );
        assert_eq!(direct_bc.curr_boot_start_s, Some(T_CURR_BOOT));
        assert!(
            direct_bc.prev_boot_end_s.is_none(),
            "compute_boot_continuity must reject prev_boot_tail_s ({T_NOW}) > curr_boot_start_s ({T_CURR_BOOT}): {direct_bc:?}"
        );
        assert!(direct_bc.prev_boot_end_utc.is_none());
        assert!(direct_bc.downtime_s.is_none());
    }
}

#[test]
fn e2e_41_bmc_dual_clock_delayed_recollect_stepwise_ordering() {
    let make_std_sel16 = |record_id: u16,
                          ts: u32,
                          sensor_type: u8,
                          sensor_num: u8,
                          dir_type: u8,
                          data: [u8; 3]|
     -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[0..2].copy_from_slice(&record_id.to_le_bytes());
        buf[2] = 0x02;
        buf[3..7].copy_from_slice(&ts.to_le_bytes());
        buf[7..9].copy_from_slice(&0x0020u16.to_le_bytes());
        buf[9] = 0x04;
        buf[10] = sensor_type;
        buf[11] = sensor_num;
        buf[12] = dir_type;
        buf[13..16].copy_from_slice(&data);
        buf
    };

    let real_sel_hexes: [&str; 7] = [
        "01000233ca106b2000042bf66f000000", // 1796262451 (UTC)
        "02000265cd106b2000042bf76f000000", // 1796263269 (UTC)
        "03000238cf106b20000407fd6f000000", // 1796263736 (UTC, CATERR)
        "040002598a106b20000407fdef000000", // 1796246105 (UTC-5, CATERR deasserted)
        "0500025f8a106b20000407fd6f000000", // 1796246111 (UTC-5, CATERR)
        "0600026ae1106b2000042bf66f000000", // 1796268394 (UTC)
        "0700026ae1106b2000042bf66f000000", // 1796268394 (UTC)
    ];
    let raw_records: Vec<[u8; 16]> = real_sel_hexes.iter().map(|h| decode_hex_16(h)).collect();
    let raw_ts_7: [i64; 7] = [
        1_796_262_451,
        1_796_263_269,
        1_796_263_736,
        1_796_246_105,
        1_796_246_111,
        1_796_268_394,
        1_796_268_394,
    ];
    let expected_apply_7: [bool; 7] = [false, false, false, true, true, false, false];
    let expected_ids_7: [&str; 7] = [
        "ipmi-sel-0001",
        "ipmi-sel-0002",
        "ipmi-sel-0003",
        "ipmi-sel-0004",
        "ipmi-sel-0005",
        "ipmi-sel-0006",
        "ipmi-sel-0007",
    ];

    let collection_windows: [(&str, i64, u32, i64, bool); 3] = [
        ("0h", 1_796_277_480, 1_796_259_484, 17_996, false),
        ("5p5h", 1_796_296_375, 1_796_278_383, 17_992, true),
        ("72h", 1_796_536_680, 1_796_518_688, 17_992, true),
    ];

    // Part A: Exact verbatim timestamps via hwbox_decode across +0h, +5.5h, and +72h.
    let decoded_7: Vec<_> = raw_records
        .iter()
        .map(|r| decode_sel_record(r, Some(2623)).expect("decode real SEL"))
        .collect();
    for (label, host_sample_s, bmc_sample_s, expected_delta_s, expect_zero_future_trigger) in
        collection_windows
    {
        if expect_zero_future_trigger {
            assert!(
                raw_ts_7
                    .iter()
                    .all(|&ts| ts + expected_delta_s <= host_sample_s + 300),
                "{label}: precondition failed — delayed window must have 0 future-threshold triggers"
            );
        }

        let mut clock = calibrate_bmc_clock(host_sample_s, bmc_sample_s);
        assert_eq!(clock.delta_s, Some(expected_delta_s));

        let events =
            ipmi_to_fault_events_with_clock_check(None, None, &decoded_7, &mut clock, None);
        assert!(
            clock.dual_clock_detected,
            "{label}: expected dual_clock_detected == true"
        );

        for idx in 0..7 {
            let ev_id = expected_ids_7[idx];
            let ev = events
                .iter()
                .find(|e| e.event_id == ev_id)
                .unwrap_or_else(|| panic!("{label}: missing {ev_id}"));
            let applied = ev.details["clock_delta_applied"]
                .as_bool()
                .expect("clock_delta_applied bool");
            assert_eq!(
                applied, expected_apply_7[idx],
                "{label}: wrong clock_delta_applied on {ev_id}"
            );
            let expected_ts = if expected_apply_7[idx] {
                assert_eq!(ev.details["clock_alignment_mode"], "delta_aligned");
                assert_eq!(ev.clock_delta_s, Some(expected_delta_s));
                raw_ts_7[idx] + expected_delta_s
            } else {
                assert_eq!(ev.details["clock_alignment_mode"], "raw_utc_fallback");
                assert_eq!(ev.clock_delta_s, Some(0));
                raw_ts_7[idx]
            };
            let aligned = ev.aligned_ts_s.expect("aligned_ts_s");
            assert_eq!(
                aligned, expected_ts,
                "{label}: wrong aligned_ts_s on {ev_id}"
            );
            assert!(
                aligned <= host_sample_s + 300,
                "{label}: future timestamp leaked on {ev_id}: {aligned} > {}",
                host_sample_s + 300
            );
        }

        let timeline = build_timeline(&events);
        let sel_order: Vec<&str> = timeline
            .iter()
            .filter(|t| t.event_id.starts_with("ipmi-sel-"))
            .map(|t| t.event_id.as_str())
            .collect();
        assert_eq!(
            sel_order,
            expected_ids_7.to_vec(),
            "{label}: strict chronological timeline order broken"
        );
    }

    // Part B: Real `hwbox collect` binary across +0h, +5.5h, and +72h (time-shifted to now).
    for (
        idx_win,
        (label, host_sample_s, bmc_sample_s, expected_delta_s, expect_zero_future_trigger),
    ) in collection_windows.iter().enumerate()
    {
        let env = TestEnv::new(&format!("41b-v033-dual-clock-cli-{label}"));
        let prev_boot = format!("b4100000-0000-0000-0000-00000000001{idx_win}");
        let curr_boot = format!("b4100000-0000-0000-0000-00000000002{idx_win}");
        env.write_base_host(&curr_boot, "node-sim-amd");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_secs() as i64;
        let shift_s = now_s - *host_sample_s;
        let bmc_now_s = (i64::from(*bmc_sample_s) + shift_s) as u32;

        env.write_sysfs(
            "hwbox_fixture/ipmi/device_id.bin",
            &build_ipmi_device_id(2623),
        );
        let mut sel_time = vec![0x00u8];
        sel_time.extend_from_slice(&bmc_now_s.to_le_bytes());
        env.write_sysfs("hwbox_fixture/ipmi/sel_time.bin", &sel_time);

        let mut shifted_entries = Vec::with_capacity(16 * 7);
        let mut shifted_raw_ts = [0i64; 7];
        for (i, rec) in raw_records.iter().enumerate() {
            let mut copy = *rec;
            let orig_ts = u32::from_le_bytes([rec[3], rec[4], rec[5], rec[6]]) as i64;
            let new_ts = orig_ts + shift_s;
            shifted_raw_ts[i] = new_ts;
            copy[3..7].copy_from_slice(&(new_ts as u32).to_le_bytes());
            shifted_entries.extend_from_slice(&copy);
        }
        env.write_sysfs("hwbox_fixture/ipmi/sel_entries.bin", &shifted_entries);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(
            report["bmc_clock"]["dual_clock_detected"], true,
            "cli {label}: expected dual_clock_detected == true"
        );
        let actual_host_s = report["bmc_clock"]["host_sample_s"]
            .as_i64()
            .expect("host_sample_s");
        let actual_delta_s = report["bmc_clock"]["delta_s"].as_i64().expect("delta_s");
        assert!(
            (actual_delta_s - *expected_delta_s).abs() <= 10,
            "cli {label}: unexpected delta_s {actual_delta_s} vs {expected_delta_s}"
        );
        if *expect_zero_future_trigger {
            assert!(
                shifted_raw_ts
                    .iter()
                    .all(|&ts| ts + actual_delta_s <= actual_host_s + 300),
                "cli {label}: delayed run must have 0 future-threshold triggers"
            );
        }

        let events = report["events"].as_array().expect("events array");
        for i in 0..7 {
            let ev_id = expected_ids_7[i];
            let ev = events
                .iter()
                .find(|e| e["event_id"] == ev_id)
                .unwrap_or_else(|| panic!("cli {label}: missing {ev_id}"));
            let applied = ev["details"]["clock_delta_applied"]
                .as_bool()
                .expect("clock_delta_applied");
            assert_eq!(
                applied, expected_apply_7[i],
                "cli {label}: wrong clock_delta_applied on {ev_id}"
            );
            let aligned = ev["aligned_ts_s"].as_i64().expect("aligned_ts_s");
            let expected_ts = if expected_apply_7[i] {
                assert_eq!(ev["details"]["clock_alignment_mode"], "delta_aligned");
                shifted_raw_ts[i] + actual_delta_s
            } else {
                assert_eq!(ev["details"]["clock_alignment_mode"], "raw_utc_fallback");
                shifted_raw_ts[i]
            };
            assert_eq!(
                aligned, expected_ts,
                "cli {label}: wrong aligned_ts_s on {ev_id}"
            );
            assert!(
                aligned <= actual_host_s + 300,
                "cli {label}: future timestamp leaked on {ev_id}: {aligned} > {}",
                actual_host_s + 300
            );
        }

        let timeline = report["timeline"].as_array().expect("timeline array");
        let sel_order: Vec<&str> = timeline
            .iter()
            .filter_map(|t| t["event_id"].as_str())
            .filter(|id| id.starts_with("ipmi-sel-"))
            .collect();
        assert_eq!(
            sel_order,
            expected_ids_7.to_vec(),
            "cli {label}: strict timeline ordering broken"
        );
    }

    // Part C: Negative delta_s = -28800 (UTC+8 mixed clock) at delayed +24h (0 future triggers).
    // Mixed UTC+8 -> UTC backward jump > 1800s -> guards M4_dual_clock_negative_delta_guard.
    {
        const NEG_DELTA_S: i64 = -28_800;
        const T0_UTC: i64 = 1_796_260_000;
        const HOST_DELAYED_24H: i64 = T0_UTC + 86_400;
        const BMC_DELAYED_24H: u32 = (HOST_DELAYED_24H - NEG_DELTA_S) as u32; // host + 28800

        let neg_specs: [(u16, i64, bool, i64); 6] = [
            (1, T0_UTC + 28_800, true, T0_UTC),             // UTC+8
            (2, T0_UTC + 120 + 28_800, true, T0_UTC + 120), // UTC+8
            (3, T0_UTC + 300, false, T0_UTC + 300),         // UTC (backward jump -28620s)
            (4, T0_UTC + 420, false, T0_UTC + 420),         // UTC
            (5, T0_UTC + 600 + 28_800, true, T0_UTC + 600), // UTC+8
            (6, T0_UTC + 720 + 28_800, true, T0_UTC + 720), // UTC+8
        ];

        assert!(
            neg_specs
                .iter()
                .all(|&(_, raw, _, _)| raw <= HOST_DELAYED_24H + 300
                    && raw + NEG_DELTA_S <= HOST_DELAYED_24H + 300),
            "neg-delta +24h precondition: 0 records may trigger future threshold"
        );

        let neg_raw: Vec<[u8; 16]> = neg_specs
            .iter()
            .map(|&(id, raw_ts, _, _)| {
                make_std_sel16(id, raw_ts as u32, 0x0C, 0x10, 0x6F, [0x00, 0x00, 0x00])
            })
            .collect();

        // Direct decode verification at exact delta_s = -28800.
        let neg_decoded: Vec<_> = neg_raw
            .iter()
            .map(|r| decode_sel_record(r, None).expect("decode neg-delta SEL"))
            .collect();
        let mut neg_clock = calibrate_bmc_clock(HOST_DELAYED_24H, BMC_DELAYED_24H);
        assert_eq!(neg_clock.delta_s, Some(NEG_DELTA_S));

        let neg_events =
            ipmi_to_fault_events_with_clock_check(None, None, &neg_decoded, &mut neg_clock, None);
        assert!(
            neg_clock.dual_clock_detected,
            "negative delta_s=-28800 mixed UTC+8/UTC stream must set dual_clock_detected == true"
        );

        let expected_neg_ids: Vec<String> = (1..=6).map(|i| format!("ipmi-sel-{i:04x}")).collect();
        for (idx, &(_, _, expect_apply, expected_utc)) in neg_specs.iter().enumerate() {
            let ev_id = &expected_neg_ids[idx];
            let ev = neg_events
                .iter()
                .find(|e| &e.event_id == ev_id)
                .unwrap_or_else(|| panic!("neg-delta: missing {ev_id}"));
            assert_eq!(
                ev.details["clock_delta_applied"].as_bool(),
                Some(expect_apply),
                "neg-delta: wrong clock_delta_applied on {ev_id}"
            );
            assert_eq!(
                ev.aligned_ts_s,
                Some(expected_utc),
                "neg-delta: wrong aligned_ts_s on {ev_id}"
            );
            assert!(expected_utc <= HOST_DELAYED_24H + 300);
            if expect_apply {
                assert_eq!(ev.clock_delta_s, Some(NEG_DELTA_S));
                assert_eq!(ev.details["clock_alignment_mode"], "delta_aligned");
            } else {
                assert_eq!(ev.clock_delta_s, Some(0));
                assert_eq!(ev.details["clock_alignment_mode"], "raw_utc_fallback");
            }
        }
        let neg_tl = build_timeline(&neg_events);
        let neg_order: Vec<String> = neg_tl
            .iter()
            .filter(|t| t.event_id.starts_with("ipmi-sel-"))
            .map(|t| t.event_id.clone())
            .collect();
        assert_eq!(neg_order, expected_neg_ids);

        // Full CLI binary verification for negative delta_s = -28800 at delayed +24h.
        let env = TestEnv::new("41c-v033-dual-clock-neg-delta-cli");
        let prev_boot = "b4100000-0000-0000-0000-000000000031";
        let curr_boot = "b4100000-0000-0000-0000-000000000032";
        env.write_base_host(curr_boot, "node-sim-amd");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_secs() as i64;
        let shift_s = now_s - HOST_DELAYED_24H;
        let bmc_now_s = (i64::from(BMC_DELAYED_24H) + shift_s) as u32;

        let mut sel_time = vec![0x00u8];
        sel_time.extend_from_slice(&bmc_now_s.to_le_bytes());
        env.write_sysfs("hwbox_fixture/ipmi/sel_time.bin", &sel_time);

        let mut shifted_entries = Vec::with_capacity(16 * 6);
        let mut shifted_raw_ts = [0i64; 6];
        for (i, rec) in neg_raw.iter().enumerate() {
            let mut copy = *rec;
            let orig_ts = u32::from_le_bytes([rec[3], rec[4], rec[5], rec[6]]) as i64;
            let new_ts = orig_ts + shift_s;
            shifted_raw_ts[i] = new_ts;
            copy[3..7].copy_from_slice(&(new_ts as u32).to_le_bytes());
            shifted_entries.extend_from_slice(&copy);
        }
        env.write_sysfs("hwbox_fixture/ipmi/sel_entries.bin", &shifted_entries);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["bmc_clock"]["dual_clock_detected"], true);
        let actual_host_s = report["bmc_clock"]["host_sample_s"]
            .as_i64()
            .expect("host_sample_s");
        let actual_delta_s = report["bmc_clock"]["delta_s"].as_i64().expect("delta_s");
        assert!(
            (actual_delta_s - NEG_DELTA_S).abs() <= 10,
            "cli neg-delta: expected ~{NEG_DELTA_S}, got {actual_delta_s}"
        );
        assert!(
            shifted_raw_ts
                .iter()
                .all(|&ts| ts <= actual_host_s + 300 && ts + actual_delta_s <= actual_host_s + 300),
            "cli neg-delta: delayed +24h run must have 0 future triggers"
        );

        let events = report["events"].as_array().expect("events");
        for (idx, &(_, _, expect_apply, _)) in neg_specs.iter().enumerate() {
            let ev_id = &expected_neg_ids[idx];
            let ev = events
                .iter()
                .find(|e| e["event_id"] == ev_id.as_str())
                .unwrap_or_else(|| panic!("cli neg-delta: missing {ev_id}"));
            assert_eq!(ev["details"]["clock_delta_applied"], expect_apply);
            let aligned = ev["aligned_ts_s"].as_i64().expect("aligned_ts_s");
            assert!(aligned <= actual_host_s + 300);
            if expect_apply {
                assert_eq!(ev["details"]["clock_alignment_mode"], "delta_aligned");
                assert_eq!(aligned, shifted_raw_ts[idx] + actual_delta_s);
            } else {
                assert_eq!(ev["details"]["clock_alignment_mode"], "raw_utc_fallback");
                assert_eq!(aligned, shifted_raw_ts[idx]);
            }
        }
        let tl_order: Vec<String> = report["timeline"]
            .as_array()
            .expect("timeline")
            .iter()
            .filter_map(|t| t["event_id"].as_str())
            .filter(|id| id.starts_with("ipmi-sel-"))
            .map(str::to_string)
            .collect();
        assert_eq!(tl_order, expected_neg_ids);
    }

    // Part D: Normal single-clock BMC (monotonic SELs with delta_s = +18000 well in the past).
    {
        let env = TestEnv::new("41d-v033-single-clock-bmc");
        let prev_boot = "b4100000-0000-0000-0000-000000000041";
        let curr_boot = "b4100000-0000-0000-0000-000000000042";
        env.write_base_host(curr_boot, "node-sim-amd");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        const SINGLE_DELTA_S: i64 = 18_000;
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_secs() as i64;
        let bmc_now_s = (now_s - SINGLE_DELTA_S) as u32;

        let mut sel_time = vec![0x00u8];
        sel_time.extend_from_slice(&bmc_now_s.to_le_bytes());
        env.write_sysfs("hwbox_fixture/ipmi/sel_time.bin", &sel_time);

        let mut entries = Vec::with_capacity(16 * 4);
        let mut raw_ts_list = [0i64; 4];
        let base_bmc_ts = (now_s - 86_400) - SINGLE_DELTA_S;
        for (i, slot) in raw_ts_list.iter_mut().enumerate() {
            let ts = base_bmc_ts + (i as i64) * 60;
            *slot = ts;
            let rec = make_std_sel16(
                (i + 1) as u16,
                ts as u32,
                0x0C,
                0x11,
                0x6F,
                [0x00, 0x00, 0x00],
            );
            entries.extend_from_slice(&rec);
        }
        env.write_sysfs("hwbox_fixture/ipmi/sel_entries.bin", &entries);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let dual_detected = report["bmc_clock"]
            .get("dual_clock_detected")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        assert!(
            !dual_detected,
            "normal monotonic single-clock BMC must keep dual_clock_detected == false: {}",
            report["bmc_clock"]
        );
        let conflicts: Vec<&str> = report["verdict"]["conflicts"]
            .as_array()
            .expect("conflicts")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            !conflicts.contains(&"bmc_sel_dual_clock_detected"),
            "single-clock BMC must not emit bmc_sel_dual_clock_detected conflict: {conflicts:?}"
        );

        let actual_delta_s = report["bmc_clock"]["delta_s"].as_i64().expect("delta_s");
        assert!(
            (actual_delta_s - SINGLE_DELTA_S).abs() <= 10,
            "expected delta_s ~{SINGLE_DELTA_S}, got {actual_delta_s}"
        );

        let events = report["events"].as_array().expect("events");
        for (i, &raw_ts) in raw_ts_list.iter().enumerate() {
            let ev_id = format!("ipmi-sel-{:04x}", i + 1);
            let ev = events
                .iter()
                .find(|e| e["event_id"] == ev_id.as_str())
                .unwrap_or_else(|| panic!("single-clock: missing {ev_id}"));
            assert_eq!(
                ev["details"]["clock_delta_applied"], true,
                "single-clock BMC must set clock_delta_applied == true on {ev_id}"
            );
            assert_eq!(
                ev["details"]["clock_alignment_mode"], "delta_aligned",
                "single-clock BMC must use delta_aligned on {ev_id}"
            );
            assert_eq!(ev["clock_delta_s"], actual_delta_s);
            assert_eq!(ev["aligned_ts_s"], raw_ts + actual_delta_s);
        }

        let tl_order: Vec<&str> = report["timeline"]
            .as_array()
            .expect("timeline")
            .iter()
            .filter_map(|t| t["event_id"].as_str())
            .filter(|id| id.starts_with("ipmi-sel-"))
            .collect();
        assert_eq!(
            tl_order,
            vec![
                "ipmi-sel-0001",
                "ipmi-sel-0002",
                "ipmi-sel-0003",
                "ipmi-sel-0004",
            ]
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn build_smbios_dmi_with_proc_and_dimm(
    proc_max_mhz: u16,
    proc_current_mhz: u16,
    dimm_handle: u16,
    dimm_size_mb_ext: u32,
    dimm_rated_mts: u16,
    dimm_cfg_mts: u16,
    device_locator: &str,
    serial: &str,
) -> Vec<u8> {
    // SMBIOS Type 4 Processor (26-byte formatted header + 2 strings)
    let mut out = vec![0u8; 26];
    out[0] = 4; // Type 4 Processor
    out[1] = 26;
    out[2..4].copy_from_slice(&0x0004u16.to_le_bytes());
    out[4] = 1; // socket_designation
    out[16] = 2; // version
    out[20..22].copy_from_slice(&proc_max_mhz.to_le_bytes());
    out[22..24].copy_from_slice(&proc_current_mhz.to_le_bytes());
    for s in ["CPU0", "SimCPU 64-Core"] {
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    }
    out.push(0);

    out.extend_from_slice(&build_smbios_dmi_with_dimm(
        dimm_handle,
        dimm_size_mb_ext,
        dimm_rated_mts,
        dimm_cfg_mts,
        device_locator,
        "BANK_0",
        "SimVendor",
        serial,
        "PN-SIM-DDR5",
    ));
    out
}

#[allow(clippy::too_many_arguments)]
fn write_seeded_history_incident(
    state_dir: &Path,
    incident_id: &str,
    boot_id: &str,
    prev_boot_id: Option<&str>,
    priority: &str,
    category: &str,
    waveform: Option<&str>,
    events: Value,
    mca_faults: Value,
) {
    let dir = state_dir.join("incidents").join(incident_id);
    fs::create_dir_all(&dir).expect("create seeded incident dir");
    let tail_summary = waveform.map(|wf| {
        serde_json::json!({
            "boot_id_hash": boot_id_hash(prev_boot_id.unwrap_or(boot_id)),
            "matched_frames": 10,
            "window_sec": 10,
            "window_frames": 10,
            "tail_wall_utc": "2025-01-01T01:00:00Z",
            "tail_mono_ns": 10_000_000_000u64,
            "provider_kind": "native",
            "provider_state": "ok",
            "pkg_power_w": 280.0,
            "psu_input_w": null,
            "cpu_temp_c": 70.0,
            "dimm_temp_c": null,
            "vrm_temp_c": null,
            "core_freq_mhz": 4200,
            "min_vcore_mv": 1150,
            "delta_pkg_power_w": 0.0,
            "delta_cpu_busy_pct": 0.0,
            "throttle_flags": 0,
            "throttle_reported": true,
            "missing_metrics": [],
            "precursor_soft_errors_5m": [],
            "slope_window_s": 3,
            "load_waveform": wf
        })
    });
    let rep = serde_json::json!({
        "schema_version": 1,
        "incident_id": incident_id,
        "kind": "boot_collect",
        "created_at_s": 1_735_689_600,
        "boot_id": boot_id,
        "prev_boot_id": prev_boot_id,
        "host": {
            "hostname": "node-sim-amd",
            "kernel": "6.8.0-sim",
            "arch": "x86_64",
            "lockdown": "none",
            "secure_boot": false
        },
        "verdict": {
            "priority": priority,
            "category": category,
            "confidence": "high",
            "summary": format!("{priority} {category}: seeded prior boot incident"),
            "primary_evidence_ids": [],
            "secondary_evidence_ids": [],
            "conflicts": []
        },
        "bmc_clock": {
            "bmc_present": false,
            "bmc_clock_valid": false,
            "delta_s": null,
            "host_sample_s": null,
            "bmc_sample_s": null
        },
        "silent_reset_summary": null,
        "blackbox_tail_summary": tail_summary,
        "baseline_snapshot": null,
        "correlations": [],
        "timeline": [],
        "events": events,
        "collectors_status": [],
        "mca_faults": mca_faults
    });
    let text = serde_json::to_string_pretty(&rep).expect("serialize seeded incident");
    fs::write(dir.join("report.json"), text).expect("write seeded report.json");
}

#[test]
fn e2e_42_kernel_soft_hard_lockup_beats_bmc_reset() {
    let env = TestEnv::new("42-v040-hard-lockup-beats-bmc-reset");
    let prev_boot = "b4200000-0000-0000-0000-000000000001";
    let curr_boot = "b4200000-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-01");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    // Previous-boot kernel error log with NMI hard LOCKUP + RIP [net_drv] + Modules linked in.
    let kerr_log = "\
[ 1042.100000] NMI watchdog: Watchdog detected hard LOCKUP on cpu 8
[ 1042.100010] Modules linked in: net_drv(OE) ext4
[ 1042.100020] CPU: 8 PID: 412 Comm: kworker/8:1 Tainted: G           OE
[ 1042.100030] RIP: 0010:net_drv_poll+0x24/0x80 [net_drv]
";
    env.write_sysfs("var/log/journal_prev_kernel_err.log", kerr_log.as_bytes());

    // IPMI remote BMC reset (`IPMI_RESTART_CHASSIS_CONTROL`) with zero P1/P2 hardware faults.
    env.write_sysfs(
        "hwbox_fixture/ipmi/device_id.bin",
        &build_ipmi_device_id(2623),
    );
    env.write_sysfs("hwbox_fixture/ipmi/restart_cause.bin", &[0x00, 0x01]);

    env.run_collect();
    let (inc_dir, report) = env.load_latest_report();
    assert_matches_draft7_schema(
        "schemas/report-v1.schema.json",
        &inc_dir.join("report.json"),
    );

    assert_eq!(report["verdict"]["priority"], "P3");
    assert_eq!(report["verdict"]["category"], "kernel_software_fault");
    assert_eq!(report["verdict"]["recovered_via"], "remote_bmc_reset");
    assert!(
        report["verdict"]["summary"]
            .as_str()
            .unwrap_or_default()
            .ends_with("(recovered via remote_bmc_reset)"),
        "expected recovered_via suffix in summary: {}",
        report["verdict"]["summary"]
    );

    let sw_faults = report["software_faults"]
        .as_array()
        .expect("software_faults array");
    let hard_lockup = sw_faults
        .iter()
        .find(|r| r["kind"] == "hard_lockup")
        .unwrap_or_else(|| panic!("expected hard_lockup record, got: {sw_faults:?}"));
    assert_eq!(hard_lockup["culprit_module"], "net_drv");
    assert_eq!(hard_lockup["rip_symbol"], "net_drv_poll+0x24/0x80");
    assert_eq!(hard_lockup["cpu_id"], 8);

    assert_eq!(report["attribution"]["primary"], "software_kernel");
    assert_eq!(report["attribution"]["confidence"], "high");
}

#[test]
fn e2e_43_sysrq_reset_not_hardware_fault() {
    let env = TestEnv::new("43-v040-sysrq-reset");
    let prev_boot = "b4300000-0000-0000-0000-000000000001";
    let curr_boot = "b4300000-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-01");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    // Previous-boot kernel log containing SysRq reset (and abrupt blackbox cutoff with no hardware faults).
    let journal_prev = "\
1700430000.000000 node-sim-01 kernel: sysrq: Resetting
";
    env.write_sysfs("var/log/journal_prev.log", journal_prev.as_bytes());

    let mut frame = IngestFrameV1::new_telemetry(
        1,
        prev_boot,
        50_000_000_000,
        1_700_429_999_i64 * 1_000_000_000,
    );
    frame.set_pkg_power_mw(Some(140_000));
    frame.set_cpu_temp_max_mc(Some(54_000));
    env.write_ring(&[frame], 16);

    env.run_collect();
    let (inc_dir, report) = env.load_latest_report();
    assert_matches_draft7_schema(
        "schemas/report-v1.schema.json",
        &inc_dir.join("report.json"),
    );

    assert_eq!(report["verdict"]["priority"], "P0");
    assert_eq!(report["verdict"]["category"], "graceful_shutdown");
    assert_ne!(report["verdict"]["category"], "silent_hard_reset");

    let sw_faults = report["software_faults"]
        .as_array()
        .expect("software_faults array");
    assert!(
        sw_faults.iter().any(|r| r["kind"] == "sysrq_reset"),
        "expected sysrq_reset in software_faults: {sw_faults:?}"
    );
    assert_eq!(report["attribution"]["primary"], "external_ops");
    assert_eq!(report["attribution"]["confidence"], "high");
}

#[test]
fn e2e_44_mca_core_vs_memory_channel_domain_split() {
    // Subcase A: AMD Bank 2 L2 cache MCE + Overclocked posture + steady high-load ring frames
    // + clean ECC/NVMe/PCIe/PSU -> core_cache_interconnect + hardware_oc_suspected.
    {
        let env = TestEnv::new("44a-v040-mca-core-oc");
        let prev_boot = "b4400000-0000-0000-0000-000000000001";
        let curr_boot = "b4400000-0000-0000-0000-000000000002";
        env.write_base_host(curr_boot, "node-sim-amd");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        env.write_sysfs(
            "proc/cpuinfo",
            b"processor\t: 0\nvendor_id\t: AuthenticAMD\nmodel name\t: Sim EPYC\n",
        );
        let mcelog = "\
Hardware event. This is not a software error.
MCE 0
CPU 4 BANK 2
STATUS be00000000800136
TIME 1700440000
PROCESSOR 2:0x00a10f11
SOCKET 0 APIC 8
";
        env.write_sysfs("var/log/mcelog", mcelog.as_bytes());

        // Overclocked memory posture (6000 configured > 4800 rated)
        let dmi = build_smbios_dmi_with_proc_and_dimm(
            4800,
            2600,
            0x001A,
            65536,
            4800,
            6000,
            "DIMM_A1",
            "SN-SIM-4401",
        );
        env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);

        // Clean ECC, NVMe/block, and PCIe AER peripherals
        env.write_sysfs(
            "sys/devices/system/edac/mc/mc0/dimm0/dimm_label",
            b"DIMM_A1\n",
        );
        env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ce_count", b"0\n");
        env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"0\n");
        write_block_fixture(&env, "nvme0n1", 0, 1_000_000_000, Some(0), "0x0");
        write_pcie_fixture(
            &env,
            "0000_01_00.0",
            "0x1022",
            "0x1483",
            "0x010802",
            4,
            4,
            None,
            None,
        );

        // Steady high-load pre-death ring frames with redundant PSU & healthy thermal margin
        let mut frames = Vec::new();
        let base_wall = 1_700_440_000_i64;
        for i in 0..8u64 {
            let mut f = IngestFrameV1::new_telemetry(
                1 + i,
                prev_boot,
                (100 + i) * 1_000_000_000,
                (base_wall + i as i64) * 1_000_000_000,
            );
            f.set_pkg_power_mw(Some(320_000));
            f.set_psu_input_mw(Some(540_000));
            f.set_cpu_temp_max_mc(Some(76_000));
            f.set_tjmax_mc(Some(100_000));
            f.set_cpu_busy_bp(Some(9_600));
            f.set_throttle_flags(Some(0));
            frames.push(f);
        }
        env.write_ring(&frames, 32);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let mca_faults = report["mca_faults"].as_array().expect("mca_faults array");
        assert!(
            mca_faults
                .iter()
                .any(|m| m["domain"] == "core_cache_interconnect" && m["bank"] == 2),
            "expected AMD Bank 2 core_cache_interconnect MCE: {mca_faults:?}"
        );
        assert_eq!(report["oc_posture"]["status"], "overclocked");
        assert_eq!(report["hardware_health"]["ecc"], "clean");
        assert_eq!(report["hardware_health"]["nvme"], "clean");
        assert_eq!(report["hardware_health"]["pcie_aer"], "clean");
        assert_eq!(report["hardware_health"]["psu"], "redundant");
        assert_eq!(report["attribution"]["primary"], "hardware_oc_suspected");
        assert_eq!(report["attribution"]["confidence"], "high");
    }

    // Subcase B: MemoryChannel MCACOD MCE + EDAC UE (with DIMM slot) + Stock posture ->
    // memory_channel + hardware_stock_defect.
    {
        let env = TestEnv::new("44b-v040-mca-mem-stock");
        let prev_boot = "b4400000-0000-0000-0000-000000000003";
        let curr_boot = "b4400000-0000-0000-0000-000000000004";
        env.write_base_host(curr_boot, "node-sim-w790");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        env.write_sysfs(
            "proc/cpuinfo",
            b"processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Sim Xeon\n",
        );
        let mcelog = "\
Hardware event. This is not a software error.
MCE 0
CPU 2 BANK 7
STATUS b200000000010090
TIME 1700440100
PROCESSOR 0:0x000806f8
SOCKET 0 APIC 4
Memory controller iMC0 channel 1 DIMM_B1
";
        env.write_sysfs("var/log/mcelog", mcelog.as_bytes());

        // Stock SMBIOS Type 17 (4800 == 4800) + Stock RAPL TDP/PL1 (350W == 350W) + EDAC UE on DIMM_B1
        let dmi = build_smbios_dmi_with_proc_and_dimm(
            4800,
            2400,
            0x001B,
            65536,
            4800,
            4800,
            "DIMM_B1",
            "SN-SIM-4402",
        );
        env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);
        env.write_sysfs(
            "sys/class/powercap/intel-rapl_0/constraint_0_max_power_uw",
            b"350000000\n",
        );
        env.write_sysfs(
            "sys/class/powercap/intel-rapl_0/constraint_0_power_limit_uw",
            b"350000000\n",
        );
        env.write_sysfs(
            "sys/devices/system/edac/mc/mc0/dimm0/dimm_label",
            b"DIMM_B1\n",
        );
        env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ce_count", b"0\n");
        env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"2\n");

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let mca_faults = report["mca_faults"].as_array().expect("mca_faults array");
        assert!(
            mca_faults
                .iter()
                .any(|m| m["domain"] == "memory_channel" && m["dimm_slot"] == "DIMM_B1"),
            "expected memory_channel MCE on DIMM_B1: {mca_faults:?}"
        );
        assert_eq!(report["oc_posture"]["status"], "stock");
        assert_eq!(report["verdict"]["category"], "memory_ecc_ue");
        assert_eq!(report["attribution"]["primary"], "hardware_stock_defect");
        assert_eq!(report["attribution"]["confidence"], "high");
    }

    // Subcase C (M10 mutation guard): Overclocked posture + high-load ring frames (+35 + +25 = +60 OC)
    // alongside MemoryChannel MCE + EDAC UE (+55 stock) MUST apply the -45 peripheral penalty to
    // `hardware_oc_suspected` so `hardware_stock_defect` (55) decisively beats `hardware_oc_suspected` (15).
    {
        let env = TestEnv::new("44c-v040-m10-peripheral-penalty");
        let prev_boot = "b4400000-0000-0000-0000-000000000005";
        let curr_boot = "b4400000-0000-0000-0000-000000000006";
        env.write_base_host(curr_boot, "node-sim-w790");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        env.write_sysfs(
            "proc/cpuinfo",
            b"processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Sim Xeon\n",
        );
        let mcelog = "\
Hardware event. This is not a software error.
MCE 0
CPU 2 BANK 7
STATUS b200000000010090
TIME 1700440200
PROCESSOR 0:0x000806f8
SOCKET 0 APIC 4
Memory controller iMC0 channel 1 DIMM_B1
";
        env.write_sysfs("var/log/mcelog", mcelog.as_bytes());

        // Overclocked memory posture (6000 > 4800) + high-load frames, PLUS physical EDAC UE on DIMM_B1.
        let dmi = build_smbios_dmi_with_proc_and_dimm(
            4800,
            2400,
            0x001B,
            65536,
            4800,
            6000,
            "DIMM_B1",
            "SN-SIM-4403",
        );
        env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);
        env.write_sysfs(
            "sys/devices/system/edac/mc/mc0/dimm0/dimm_label",
            b"DIMM_B1\n",
        );
        env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ce_count", b"0\n");
        env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"2\n");

        let mut frames = Vec::new();
        let base_wall = 1_700_440_200_i64;
        for i in 0..6u64 {
            let mut f = IngestFrameV1::new_telemetry(
                1 + i,
                prev_boot,
                (100 + i) * 1_000_000_000,
                (base_wall + i as i64) * 1_000_000_000,
            );
            f.set_pkg_power_mw(Some(310_000));
            f.set_cpu_temp_max_mc(Some(72_000));
            f.set_tjmax_mc(Some(100_000));
            f.set_cpu_busy_bp(Some(9_500));
            frames.push(f);
        }
        env.write_ring(&frames, 32);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["oc_posture"]["status"], "overclocked");
        assert_eq!(
            report["attribution"]["primary"], "hardware_stock_defect",
            "peripheral memory defect must beat OC hypothesis via -45 penalty: {}",
            report["attribution"]
        );
        let evidence = report["attribution"]["evidence"]
            .as_array()
            .expect("attribution.evidence array");
        assert!(
            evidence
                .iter()
                .any(|e| e["target"] == "hardware_oc_suspected" && e["delta"] == -45),
            "expected -45 peripheral penalty targeting hardware_oc_suspected in evidence: {evidence:?}"
        );
        let stock_score = report["attribution"]["scores"]["hardware_stock_defect"]
            .as_i64()
            .expect("hardware_stock_defect score");
        let oc_score = report["attribution"]["scores"]["hardware_oc_suspected"]
            .as_i64()
            .expect("hardware_oc_suspected score");
        assert!(
            stock_score > oc_score,
            "expected stock_score ({stock_score}) > oc_score ({oc_score}) after -45 penalty"
        );
    }
}

#[test]
fn e2e_45_oc_posture_stock_turbo_not_false_positive() {
    // Subcase A (Stock Turbo anti-FP): Type 4 + Type 17 rated == configured (4800 == 4800),
    // RAPL PL1/peak within TDP (NTFS-safe intel-rapl_0), base_frequency=2400 MHz while ring
    // frames observe normal turbo 4200 MHz -> MUST remain `stock`, NEVER `overclocked`.
    {
        let env = TestEnv::new("45a-v040-stock-turbo");
        let prev_boot = "b4500000-0000-0000-0000-000000000001";
        let curr_boot = "b4500000-0000-0000-0000-000000000002";
        env.write_base_host(curr_boot, "node-sim-w790");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let dmi = build_smbios_dmi_with_proc_and_dimm(
            4800,
            2400,
            0x001A,
            65536,
            4800,
            4800,
            "DIMM_A1",
            "SN-SIM-4501",
        );
        env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);
        env.write_sysfs(
            "sys/devices/system/cpu/cpu0/cpufreq/base_frequency",
            b"2400000\n",
        );
        env.write_sysfs(
            "sys/class/powercap/intel-rapl_0/constraint_0_max_power_uw",
            b"350000000\n",
        );
        env.write_sysfs(
            "sys/class/powercap/intel-rapl_0/constraint_0_power_limit_uw",
            b"350000000\n",
        );
        env.write_sysfs(
            "sys/class/powercap/intel-rapl_0/constraint_1_power_limit_uw",
            b"420000000\n",
        );

        let mut frames = Vec::new();
        let base_wall = 1_700_450_000_i64;
        for i in 0..5u64 {
            let mut f = IngestFrameV1::new_telemetry(
                1 + i,
                prev_boot,
                (100 + i) * 1_000_000_000,
                (base_wall + i as i64) * 1_000_000_000,
            );
            f.set_pkg_power_mw(Some(330_000));
            f.set_core_mhz_avg(Some(3_900));
            f.set_core_mhz_max(Some(4_200));
            f.set_cpu_temp_max_mc(Some(72_000));
            frames.push(f);
        }
        env.write_ring(&frames, 32);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["oc_posture"]["status"], "stock");
        assert_eq!(report["oc_posture"]["base_freq_mhz"], 2400);
        assert_eq!(report["oc_posture"]["peak_observed_freq_mhz"], 4200);
        assert_eq!(report["oc_posture"]["mem_rated_mts"], 4800);
        assert_eq!(report["oc_posture"]["mem_configured_mts"], 4800);
        assert!(
            report["oc_posture"]["signals"]
                .as_array()
                .expect("signals array")
                .is_empty(),
            "stock turbo must produce zero OC signals: {}",
            report["oc_posture"]
        );
    }

    // Subcase B (Memory OC): SMBIOS Type 17 configured 6000 > rated 4800 -> `overclocked`.
    {
        let env = TestEnv::new("45b-v040-mem-oc");
        let prev_boot = "b4500000-0000-0000-0000-000000000003";
        let curr_boot = "b4500000-0000-0000-0000-000000000004";
        env.write_base_host(curr_boot, "node-sim-w790");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let dmi = build_smbios_dmi_with_proc_and_dimm(
            4800,
            2400,
            0x001A,
            65536,
            4800,
            6000,
            "DIMM_A1",
            "SN-SIM-4502",
        );
        env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["oc_posture"]["status"], "overclocked");
        let signals: Vec<&str> = report["oc_posture"]["signals"]
            .as_array()
            .expect("signals")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            signals.contains(&"mem_oc"),
            "expected mem_oc signal: {signals:?}"
        );
    }

    // Subcase C (Power Unlocked & Peak Power > 1.15x TDP):
    // C1: RAPL PL1 (450W) > spec_tdp * 1.15 (402.5W) with peak (320W) within spec -> `power_unlocked`.
    {
        let env = TestEnv::new("45c1-v040-pl1-unlocked");
        let prev_boot = "b4500000-0000-0000-0000-000000000005";
        let curr_boot = "b4500000-0000-0000-0000-000000000006";
        env.write_base_host(curr_boot, "node-sim-w790");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        env.write_sysfs(
            "sys/class/powercap/intel-rapl_0/constraint_0_max_power_uw",
            b"350000000\n",
        );
        env.write_sysfs(
            "sys/class/powercap/intel-rapl_0/constraint_0_power_limit_uw",
            b"450000000\n",
        );
        let mut f = IngestFrameV1::new_telemetry(
            1,
            prev_boot,
            100_000_000_000,
            1_700_450_100_i64 * 1_000_000_000,
        );
        f.set_pkg_power_mw(Some(320_000));
        env.write_ring(&[f], 16);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["oc_posture"]["status"], "power_unlocked");
        let signals: Vec<&str> = report["oc_posture"]["signals"]
            .as_array()
            .expect("signals")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            signals.contains(&"pl1_unlocked"),
            "expected pl1_unlocked signal: {signals:?}"
        );
    }

    // C2: Peak observed package power (460W) > spec_tdp * 1.15 (402.5W) -> `overclocked`.
    {
        let env = TestEnv::new("45c2-v040-peak-above-spec");
        let prev_boot = "b4500000-0000-0000-0000-000000000007";
        let curr_boot = "b4500000-0000-0000-0000-000000000008";
        env.write_base_host(curr_boot, "node-sim-w790");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        env.write_sysfs(
            "sys/class/powercap/intel-rapl_0/constraint_0_max_power_uw",
            b"350000000\n",
        );
        env.write_sysfs(
            "sys/class/powercap/intel-rapl_0/constraint_0_power_limit_uw",
            b"500000000\n",
        );
        let mut f = IngestFrameV1::new_telemetry(
            1,
            prev_boot,
            100_000_000_000,
            1_700_450_200_i64 * 1_000_000_000,
        );
        f.set_pkg_power_mw(Some(460_000));
        env.write_ring(&[f], 16);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["oc_posture"]["status"], "overclocked");
        let signals: Vec<&str> = report["oc_posture"]["signals"]
            .as_array()
            .expect("signals")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            signals.contains(&"power_above_spec") && signals.contains(&"pl1_unlocked"),
            "expected power_above_spec & pl1_unlocked signals: {signals:?}"
        );
    }
}

#[test]
fn e2e_46_dropin_oc_metadata_sidecar_and_transient_co_fingerprint() {
    // Subcase A: Drop-in provider exposing telemetry + all 6 optional OC metadata fields
    // (Curve Optimizer / undervolt profile: oc_active=false, vcore_offset_mv=-25,
    // co_profile="all-core -20", bclk_mhz=100.0, fclk_mhz=2133, ppt_limit_w=350.0).
    // Verifies doctor --test-providers --json, watch --once sidecar persistence,
    // cross-boot load by collect, undervolted_or_co posture, transient_load_drop waveform,
    // and hardware_oc_suspected attribution.
    {
        let env = TestEnv::new("46a-v040-oc-sidecar-co-transient");
        let boot_a = "b4600000-0000-0000-0000-000000000001";
        let boot_b = "b4600000-0000-0000-0000-000000000002";
        env.write_base_host(boot_a, "node-sim-amd");

        let payload_path = env.root.join("oc_probe_co.json");
        fs::write(
            &payload_path,
            r#"{
  "ok": true,
  "data": {
    "pkg_w": 285.0,
    "cpu_c": 74.0,
    "tjmax_c": 100.0,
    "cpu_busy_pct": 95.0,
    "oc_active": false,
    "vcore_offset_mv": -25,
    "co_profile": "all-core -20",
    "bclk_mhz": 100.0,
    "fclk_mhz": 2133,
    "ppt_limit_w": 350.0
  }
}"#,
        )
        .expect("write oc_probe_co.json");

        let dropin_path = env.providers_dir.join("10-sim-oc-probe.toml");
        let dropin = format!(
            "name = \"sim-oc-probe\"\n\
             priority = 10\n\
             enabled = true\n\
             command = {}\n\
             ok_pointer = \"/ok\"\n\
             require_root_owned = false\n\
             \n\
             [map]\n\
             pkg_power_w = \"/data/pkg_w\"\n\
             cpu_temp_max_c = \"/data/cpu_c\"\n\
             tjmax_c = \"/data/tjmax_c\"\n\
             cpu_busy_pct = \"/data/cpu_busy_pct\"\n\
             oc_active = \"/data/oc_active\"\n\
             vcore_offset_mv = \"/data/vcore_offset_mv\"\n\
             co_profile = \"/data/co_profile\"\n\
             bclk_mhz = \"/data/bclk_mhz\"\n\
             fclk_mhz = \"/data/fclk_mhz\"\n\
             ppt_limit_w = \"/data/ppt_limit_w\"\n",
            toml_string_array(&json_print_command(&payload_path)),
        );
        fs::write(&dropin_path, dropin).expect("write 10-sim-oc-probe.toml");
        env.write_config(&[&env.providers_dir], None, 50);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();

        // 1. Verify `hwbox doctor --test-providers --json` reports all 6 OC metadata fields.
        let doc_out = env.run_hwbox(&[
            "doctor",
            "--test-providers",
            "--json",
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(
            doc_out.status.success(),
            "doctor --test-providers failed: {}",
            String::from_utf8_lossy(&doc_out.stderr)
        );
        let doc_json: Value = serde_json::from_slice(&doc_out.stdout).expect("parse doctor json");
        let oc_meta = &doc_json["provider_tests"][0]["oc_meta"];
        assert_eq!(oc_meta["oc_active"], false);
        assert_eq!(oc_meta["vcore_offset_mv"], -25);
        assert_eq!(oc_meta["co_profile"], "all-core -20");
        assert!((oc_meta["bclk_mhz"].as_f64().unwrap() - 100.0).abs() < 1e-3);
        assert_eq!(oc_meta["fclk_mhz"], 2133);
        assert!((oc_meta["ppt_limit_w"].as_f64().unwrap() - 350.0).abs() < 1e-3);

        // 2. Run `hwbox watch --once` on boot A to persist `provider_oc_baseline.json`.
        let watch_out =
            env.run_hwbox(&["watch", "--once", "--config", &cfg, "--state-dir", &state]);
        assert!(
            watch_out.status.success(),
            "watch --once failed: {}",
            String::from_utf8_lossy(&watch_out.stderr)
        );
        let sidecar_path = env.state_dir.join("provider_oc_baseline.json");
        assert!(
            sidecar_path.is_file(),
            "expected watch to persist {}",
            sidecar_path.display()
        );
        let sidecar_json: Value =
            serde_json::from_str(&fs::read_to_string(&sidecar_path).expect("read sidecar"))
                .expect("parse sidecar");
        let boot_a_key = format!("{:016x}", boot_id_hash(boot_a));
        assert!(
            sidecar_json["boots"].get(&boot_a_key).is_some(),
            "expected boot_a hash key {boot_a_key} in provider_oc_baseline.json: {sidecar_json}"
        );

        // 3. Append 10s pre-death ring frames for boot A showing sharp transient load drop
        //    (98%/290W -> 12%/65W), remove the drop-in so collect must load boot A's sidecar,
        //    switch boot_id to boot B, and run `hwbox collect`.
        let mut ring_frames = read_ring_frames(&env.state_dir.join("blackbox.ring"));
        let last = ring_frames.last().expect("watch frame").clone();
        for i in 1..=10u64 {
            let mut f = IngestFrameV1::new_telemetry(
                last.seq + i,
                boot_a,
                last.mono_ns.saturating_add(i * 1_000_000_000),
                last.wall_ns.saturating_add((i as i64) * 1_000_000_000),
            );
            if i <= 8 {
                f.set_cpu_busy_bp(Some(9_800));
                f.set_pkg_power_mw(Some(290_000));
                f.set_cpu_temp_max_mc(Some(76_000));
            } else {
                f.set_cpu_busy_bp(Some(1_200));
                f.set_pkg_power_mw(Some(65_000));
                f.set_cpu_temp_max_mc(Some(58_000));
            }
            f.set_tjmax_mc(Some(100_000));
            f.set_psu_input_mw(Some(450_000));
            f.set_throttle_flags(Some(0));
            ring_frames.push(f);
        }
        env.write_ring(&ring_frames, 64);

        // Remove drop-in before boot B collect to prove OC metadata is loaded from sidecar.
        fs::remove_file(&dropin_path).expect("remove drop-in before boot B collect");
        fs::write(env.state_dir.join("last_boot_id"), format!("{boot_a}\n"))
            .expect("write last_boot_id");
        env.write_base_host(boot_b, "node-sim-amd");
        env.run_collect();

        let (inc_dir, report) = env.load_latest_report();
        assert_matches_draft7_schema(
            "schemas/report-v1.schema.json",
            &inc_dir.join("report.json"),
        );

        assert_eq!(report["verdict"]["priority"], "P4");
        assert_eq!(report["verdict"]["category"], "silent_hard_reset");
        assert_eq!(report["oc_posture"]["status"], "undervolted_or_co");
        let pmeta = &report["oc_posture"]["provider_meta"];
        assert_eq!(pmeta["vcore_offset_mv"], -25);
        assert_eq!(pmeta["co_profile"], "all-core -20");
        assert_eq!(pmeta["fclk_mhz"], 2133);
        assert!((pmeta["bclk_mhz"].as_f64().unwrap() - 100.0).abs() < 1e-3);
        assert!((pmeta["ppt_limit_w"].as_f64().unwrap() - 350.0).abs() < 1e-3);
        assert_eq!(
            report["blackbox_tail_summary"]["load_waveform"],
            "transient_load_drop"
        );
        assert_eq!(report["attribution"]["primary"], "hardware_oc_suspected");
        assert_eq!(report["attribution"]["confidence"], "high");
    }

    // Subcase B: Same 6 fields with explicit `oc_active: true` elevates posture to `overclocked`
    // while retaining all 6 fields in both `doctor --test-providers --json` and `collect`.
    {
        let env = TestEnv::new("46b-v040-oc-sidecar-active-true");
        let boot_a = "b4600000-0000-0000-0000-000000000003";
        let boot_b = "b4600000-0000-0000-0000-000000000004";
        env.write_base_host(boot_a, "node-sim-amd");

        let payload_path = env.root.join("oc_probe_active.json");
        fs::write(
            &payload_path,
            r#"{
  "ok": true,
  "data": {
    "pkg_w": 290.0,
    "cpu_c": 75.0,
    "oc_active": true,
    "vcore_offset_mv": -25,
    "co_profile": "all-core -20",
    "bclk_mhz": 100.0,
    "fclk_mhz": 2133,
    "ppt_limit_w": 350.0
  }
}"#,
        )
        .expect("write oc_probe_active.json");
        let dropin = format!(
            "name = \"sim-oc-probe\"\n\
             priority = 10\n\
             enabled = true\n\
             command = {}\n\
             ok_pointer = \"/ok\"\n\
             require_root_owned = false\n\
             \n\
             [map]\n\
             pkg_power_w = \"/data/pkg_w\"\n\
             cpu_temp_max_c = \"/data/cpu_c\"\n\
             oc_active = \"/data/oc_active\"\n\
             vcore_offset_mv = \"/data/vcore_offset_mv\"\n\
             co_profile = \"/data/co_profile\"\n\
             bclk_mhz = \"/data/bclk_mhz\"\n\
             fclk_mhz = \"/data/fclk_mhz\"\n\
             ppt_limit_w = \"/data/ppt_limit_w\"\n",
            toml_string_array(&json_print_command(&payload_path)),
        );
        fs::write(env.providers_dir.join("10-sim-oc-active.toml"), dropin)
            .expect("write 10-sim-oc-active.toml");
        env.write_config(&[&env.providers_dir], None, 50);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let doc_out = env.run_hwbox(&[
            "doctor",
            "--test-providers",
            "--json",
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(doc_out.status.success());
        let doc_json: Value = serde_json::from_slice(&doc_out.stdout).expect("parse doctor json");
        assert_eq!(doc_json["provider_tests"][0]["oc_meta"]["oc_active"], true);

        let w_out = env.run_hwbox(&["watch", "--once", "--config", &cfg, "--state-dir", &state]);
        assert!(w_out.status.success());

        fs::write(env.state_dir.join("last_boot_id"), format!("{boot_a}\n"))
            .expect("write last_boot_id");
        env.write_base_host(boot_b, "node-sim-amd");
        env.run_collect();

        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["oc_posture"]["status"], "overclocked");
        assert_eq!(report["oc_posture"]["provider_meta"]["oc_active"], true);
        let signals: Vec<&str> = report["oc_posture"]["signals"]
            .as_array()
            .expect("signals")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            signals.contains(&"provider_oc_active") && signals.contains(&"provider_undervolt"),
            "expected provider_oc_active and provider_undervolt signals: {signals:?}"
        );
    }
}

#[test]
fn e2e_47_adaptive_slope_window_for_slow_probe() {
    // Case A: 2.2s slow-probe cadence with rising power/temp/busy -> slope_window_s >= 5
    // and non-null delta_pkg_power_w / delta_cpu_busy_pct across both `collect` and `analyze --ring`.
    {
        let env = TestEnv::new("47a-v040-slow-probe-2p2s");
        let prev_boot = "b4700000-0000-0000-0000-000000000001";
        let curr_boot = "b4700000-0000-0000-0000-000000000002";
        env.write_base_host(curr_boot, "node-sim-w790");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let base_wall_ns = 1_700_470_000_i64 * 1_000_000_000;
        let step_ns: u64 = 2_200_000_000;
        let mut frames = Vec::new();
        for i in 0..6u64 {
            let mut f = IngestFrameV1::new_telemetry(
                1 + i,
                prev_boot,
                100_000_000_000 + i * step_ns,
                base_wall_ns + (i as i64) * (step_ns as i64),
            );
            f.set_pkg_power_mw(Some(150_000 + (i as u32) * 30_000));
            f.set_cpu_temp_max_mc(Some(55_000 + (i as i32) * 5_000));
            f.set_tjmax_mc(Some(100_000));
            f.set_cpu_busy_bp(Some(4_000 + (i as u16) * 1_000));
            frames.push(f);
        }
        env.write_ring(&frames, 32);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let tail = &report["blackbox_tail_summary"];
        let slope_s = tail["slope_window_s"]
            .as_u64()
            .expect("collect slope_window_s");
        assert!(
            slope_s >= 5,
            "expected adaptive slope_window_s >= 5 for 2.2s cadence, got {slope_s}"
        );
        let d_pkg = tail["delta_pkg_power_w"]
            .as_f64()
            .expect("expected non-null delta_pkg_power_w for 2.2s cadence");
        let d_busy = tail["delta_cpu_busy_pct"]
            .as_f64()
            .expect("expected non-null delta_cpu_busy_pct for 2.2s cadence");
        assert!(d_pkg > 0.0, "expected positive rising dPkg Power: {d_pkg}");
        assert!(d_busy > 0.0, "expected positive rising dCPU Busy: {d_busy}");

        let ring_path = env.state_dir.join("blackbox.ring");
        let ring_str = ring_path.to_string_lossy().into_owned();
        let an_out = env.run_hwbox(&["analyze", "--ring", &ring_str, "--json"]);
        assert!(
            an_out.status.success(),
            "analyze --ring --json failed: {}",
            String::from_utf8_lossy(&an_out.stderr)
        );
        let an_json: Value = serde_json::from_slice(&an_out.stdout).expect("parse ring json");
        let an_tail = &an_json["blackbox_tail_summary"];
        assert!(an_tail["slope_window_s"].as_u64().unwrap_or(0) >= 5);
        assert!(an_tail["delta_pkg_power_w"].is_number());
        assert!(an_tail["delta_cpu_busy_pct"].is_number());
    }

    // Case B: 1.0s cadence -> slope_window_s == 3 and non-null slope fields.
    {
        let env = TestEnv::new("47b-v040-fast-probe-1p0s");
        let prev_boot = "b4700000-0000-0000-0000-000000000003";
        let curr_boot = "b4700000-0000-0000-0000-000000000004";
        env.write_base_host(curr_boot, "node-sim-w790");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let base_wall_ns = 1_700_471_000_i64 * 1_000_000_000;
        let step_ns: u64 = 1_000_000_000;
        let mut frames = Vec::new();
        for i in 0..6u64 {
            let mut f = IngestFrameV1::new_telemetry(
                1 + i,
                prev_boot,
                100_000_000_000 + i * step_ns,
                base_wall_ns + (i as i64) * (step_ns as i64),
            );
            f.set_pkg_power_mw(Some(200_000 + (i as u32) * 15_000));
            f.set_cpu_temp_max_mc(Some(60_000 + (i as i32) * 2_000));
            f.set_tjmax_mc(Some(100_000));
            f.set_cpu_busy_bp(Some(5_000 + (i as u16) * 500));
            frames.push(f);
        }
        env.write_ring(&frames, 32);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let tail = &report["blackbox_tail_summary"];
        assert_eq!(tail["slope_window_s"], 3);
        assert!(tail["delta_pkg_power_w"].as_f64().is_some());
        assert!(tail["delta_cpu_busy_pct"].as_f64().is_some());

        let ring_path = env.state_dir.join("blackbox.ring");
        let ring_str = ring_path.to_string_lossy().into_owned();
        let an_out = env.run_hwbox(&["analyze", "--ring", &ring_str, "--json"]);
        assert!(an_out.status.success());
        let an_json: Value = serde_json::from_slice(&an_out.stdout).expect("parse ring json");
        assert_eq!(an_json["blackbox_tail_summary"]["slope_window_s"], 3);
        assert!(an_json["blackbox_tail_summary"]["delta_pkg_power_w"].is_number());
        assert!(an_json["blackbox_tail_summary"]["delta_cpu_busy_pct"].is_number());
    }
}

#[test]
fn e2e_48_watch_sigterm_no_fallback_pollution() {
    // Note: Cross-platform interruptible stop-flag behavior (killing a mid-flight slow drop-in
    // without writing PROVIDER_STATE_FALLBACK) is additionally mutation-verified via unit test
    // `watch_interrupt_during_slow_dropin_writes_no_fallback_frame_and_emits_service_stop`.

    // Linux: real SIGTERM (`kill -TERM`) sent to live `hwbox watch` during slow `sleep 5` drop-in.
    #[cfg(target_os = "linux")]
    {
        let env = TestEnv::new("48a-v040-watch-sigterm-linux");
        env.write_base_host("b4800000-0000-0000-0000-000000000001", "node-sim-01");

        let sleep_bin = fs::canonicalize("/bin/sleep")
            .or_else(|_| fs::canonicalize("/usr/bin/sleep"))
            .expect("locate canonical sleep binary");
        let slow_cmd = vec![sleep_bin.to_string_lossy().into_owned(), "5".to_string()];
        let dropin = format!(
            "name = \"slow-sigterm-probe\"\n\
             priority = 10\n\
             enabled = true\n\
             command = {}\n\
             timeout_ms = 4000\n\
             require_root_owned = false\n\
             \n\
             [map]\n\
             pkg_power_w = \"/pkg_w\"\n",
            toml_string_array(&slow_cmd),
        );
        fs::write(env.providers_dir.join("10-slow-sigterm.toml"), dropin)
            .expect("write 10-slow-sigterm.toml");
        env.write_config(&[&env.providers_dir], None, 1000);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let child = Command::new(hwbox_bin())
            .args(["watch", "--config", &cfg, "--state-dir", &state])
            .env("HWBOX_SYSFS_ROOT", &env.sysroot)
            .env("HWBOX_HOST_SHUTTING_DOWN", "0")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn hwbox watch");
        let pid = child.id();
        let mut watch = ChildGuard::new(child);

        let ring_path = env.state_dir.join("blackbox.ring");
        let start_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if ring_path.is_file() {
                let frames = read_ring_frames(&ring_path);
                if frames.iter().any(|f| {
                    f.frame_type == FRAME_TYPE_MARKER && f.marker_code == MARKER_WATCH_START
                }) {
                    break;
                }
            }
            assert!(
                Instant::now() < start_deadline,
                "timed out waiting for MARKER_WATCH_START before SIGTERM"
            );
            thread::sleep(Duration::from_millis(20));
        }

        // Allow watch to enter the slow `sleep 5` drop-in, then deliver real SIGTERM.
        thread::sleep(Duration::from_millis(250));
        let kill_status = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .expect("send SIGTERM via kill");
        assert!(kill_status.success(), "kill -TERM {pid} failed");

        let exit_status = watch.wait_with_timeout(Duration::from_secs(3));
        assert!(
            exit_status.success(),
            "hwbox watch did not exit 0 on SIGTERM: {exit_status:?}"
        );

        let frames = read_ring_frames(&ring_path);
        assert!(
            frames.len() >= 2,
            "expected at least start + stop markers in blackbox.ring: {frames:?}"
        );
        let tail = frames.last().expect("tail frame");
        assert_eq!(tail.frame_type, FRAME_TYPE_MARKER);
        assert!(
            tail.marker_code == MARKER_SERVICE_STOP || tail.marker_code == MARKER_SHUTDOWN_SIGNAL,
            "expected tail MARKER_SERVICE_STOP or MARKER_SHUTDOWN_SIGNAL, got {}",
            tail.marker_code
        );
        assert!(
            !frames
                .iter()
                .any(|f| f.provider_state == PROVIDER_STATE_FALLBACK),
            "SIGTERM during slow drop-in must NEVER write a PROVIDER_STATE_FALLBACK frame: {frames:?}"
        );
    }

    // All platforms (Windows + Linux): valid exec-json drop-in under `hwbox watch --once`
    // writes clean EXEC_JSON telemetry with zero PROVIDER_STATE_FALLBACK pollution.
    {
        let env = TestEnv::new("48b-v040-watch-once-clean-exec");
        env.write_base_host("b4800000-0000-0000-0000-000000000002", "node-sim-01");

        let payload_path = env.root.join("clean_exec.json");
        fs::write(
            &payload_path,
            r#"{"ok": true, "pkg_w": 245.5, "cpu_c": 68.0, "cpu_busy_pct": 72.0}"#,
        )
        .expect("write clean_exec.json");
        let dropin = format!(
            "name = \"clean-exec-probe\"\n\
             priority = 10\n\
             enabled = true\n\
             command = {}\n\
             ok_pointer = \"/ok\"\n\
             require_root_owned = false\n\
             \n\
             [map]\n\
             pkg_power_w = \"/pkg_w\"\n\
             cpu_temp_max_c = \"/cpu_c\"\n\
             cpu_busy_pct = \"/cpu_busy_pct\"\n",
            toml_string_array(&json_print_command(&payload_path)),
        );
        fs::write(env.providers_dir.join("10-clean-exec.toml"), dropin)
            .expect("write 10-clean-exec.toml");
        env.write_config(&[&env.providers_dir], None, 50);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let out = env.run_hwbox(&["watch", "--once", "--config", &cfg, "--state-dir", &state]);
        assert!(
            out.status.success(),
            "hwbox watch --once failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let frames = read_ring_frames(&env.state_dir.join("blackbox.ring"));
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].frame_type, FRAME_TYPE_MARKER);
        assert_eq!(frames[0].marker_code, MARKER_WATCH_START);
        assert_eq!(frames[1].frame_type, FRAME_TYPE_TELEMETRY);
        assert_eq!(frames[1].provider_kind, PROVIDER_EXEC_JSON);
        assert_eq!(frames[1].provider_state, PROVIDER_STATE_OK);
        assert!(
            !frames
                .iter()
                .any(|f| f.provider_state == PROVIDER_STATE_FALLBACK),
            "clean exec-json watch --once must produce zero fallback frames: {frames:?}"
        );
    }
}

#[test]
fn e2e_49_cross_boot_history_pinned_vs_random_oc() {
    // Case A: Pinned hardware target (`dimm:DIMM_B1`) across 3 distinct prior boots + 1 duplicate
    // same-boot `--force` incident -> deduplicated (`examined_incidents == 3`),
    // `pinned_hardware_target == "dimm:DIMM_B1"`, `hardware_stock_defect`, `high`.
    {
        let env = TestEnv::new("49a-v040-history-pinned-dimm-dedup");
        let prev_boot = "b4900000-0000-0000-0000-000000000014";
        let curr_boot = "b4900000-0000-0000-0000-000000000024";
        env.write_base_host(curr_boot, "node-sim-w790");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let dimm_events = serde_json::json!([{
            "schema_version": 1,
            "event_id": "edac-ue-b1",
            "timestamp_ns": null,
            "aligned_ts_s": null,
            "clock_delta_s": null,
            "subsystem": "memory_edac",
            "severity": "fatal",
            "code": "EDAC_MEM_UE",
            "summary": "Uncorrected ECC error on DIMM_B1",
            "correlation_keys": [{"kind": "dimm_locator", "value": "DIMM_B1"}],
            "details": {"dimm_locator": "DIMM_B1"},
            "raw_hex": null
        }]);

        // Seed 3 distinct prior boots hitting DIMM_B1 under low-load hardware defect...
        for i in 1..=3u32 {
            write_seeded_history_incident(
                &env.state_dir,
                &format!("20250101T01000{i}Z-000{i}-dimm{i}"),
                &format!("b4900000-0000-0000-0000-00000000002{i}"),
                Some(&format!("b4900000-0000-0000-0000-00000000001{i}")),
                "P2",
                "memory_ecc_ue",
                Some("low_load"),
                dimm_events.clone(),
                serde_json::json!([]),
            );
        }
        // ...PLUS a 4th duplicate incident sharing boot #3's boot_id/prev_boot_id (simulating --force).
        write_seeded_history_incident(
            &env.state_dir,
            "20250101T010004Z-0004-dimm3dup",
            "b4900000-0000-0000-0000-000000000023",
            Some("b4900000-0000-0000-0000-000000000013"),
            "P2",
            "memory_ecc_ue",
            Some("low_load"),
            dimm_events,
            serde_json::json!([]),
        );

        // Current boot also hits DIMM_B1 EDAC UE under Stock posture & LowLoad.
        let dmi = build_smbios_dmi_with_proc_and_dimm(
            4800,
            2400,
            0x001B,
            65536,
            4800,
            4800,
            "DIMM_B1",
            "SN-SIM-4901",
        );
        env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);
        env.write_sysfs(
            "sys/devices/system/edac/mc/mc0/dimm0/dimm_label",
            b"DIMM_B1\n",
        );
        env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ce_count", b"0\n");
        env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"1\n");

        let mut frames = Vec::new();
        let base_wall = 1_700_490_000_i64;
        for i in 0..5u64 {
            let mut f = IngestFrameV1::new_telemetry(
                1 + i,
                prev_boot,
                (100 + i) * 1_000_000_000,
                (base_wall + i as i64) * 1_000_000_000,
            );
            f.set_pkg_power_mw(Some(85_000));
            f.set_cpu_temp_max_mc(Some(46_000));
            f.set_tjmax_mc(Some(100_000));
            f.set_cpu_busy_bp(Some(800));
            frames.push(f);
        }
        env.write_ring(&frames, 32);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let hp = &report["history_pattern"];
        assert_eq!(
            hp["examined_incidents"], 3,
            "same-boot --force duplicate must be deduplicated (expected 3, not 4): {hp}"
        );
        assert_eq!(hp["pinned_hardware_target"], "dimm:DIMM_B1");
        assert_eq!(hp["random_core_or_mixed_oc_pattern"], false);
        assert_eq!(report["attribution"]["primary"], "hardware_stock_defect");
        assert_eq!(report["attribution"]["confidence"], "high");
        let evidence = report["attribution"]["evidence"]
            .as_array()
            .expect("evidence");
        assert!(
            evidence
                .iter()
                .any(|e| e["code"] == "stock_pinned_target" && e["delta"] == 25),
            "expected stock_pinned_target (+25) in evidence: {evidence:?}"
        );
    }

    // Case B: Random core / mixed OC pattern across 3 distinct prior boots hitting 3 different cores
    // under high-load CATERR/silent reset with OC, then 4th boot hitting another core ->
    // `random_core_or_mixed_oc_pattern == true`, `hardware_oc_suspected`, `high`.
    {
        let env = TestEnv::new("49b-v040-history-random-core-oc");
        let prev_boot = "b4900000-0000-0000-0000-000000000034";
        let curr_boot = "b4900000-0000-0000-0000-000000000044";
        env.write_base_host(curr_boot, "node-sim-amd");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let prior_specs: [(u32, &str, &str, &str, u32); 3] = [
            (1, "P2", "hw_mce_fatal", "steady_high_load", 2),
            (2, "P2", "hw_mce_fatal", "steady_high_load", 11),
            (3, "P4", "silent_hard_reset", "transient_load_drop", 19),
        ];
        for (i, prio, cat, wf, core_id) in prior_specs {
            let mca = serde_json::json!([{
                "vendor": "amd",
                "bank": 2,
                "status_hex": "0xbe00000000800136",
                "mcacod": 310,
                "mscod": 128,
                "uncorrected": true,
                "cpu_id": core_id,
                "socket_id": 0,
                "apic_id": core_id * 2,
                "domain": "core_cache_interconnect",
                "source": "mcelog",
                "raw_excerpt": format!("CPU {core_id} BANK 2 STATUS be00000000800136")
            }]);
            write_seeded_history_incident(
                &env.state_dir,
                &format!("20250101T02000{i}Z-000{i}-occore{i}"),
                &format!("b4900000-0000-0000-0000-00000000004{i}"),
                Some(&format!("b4900000-0000-0000-0000-00000000003{i}")),
                prio,
                cat,
                Some(wf),
                serde_json::json!([]),
                mca,
            );
        }

        // Current 4th boot hits yet another core (CPU 27) with active OC + steady high load + clean peripherals.
        env.write_sysfs(
            "proc/cpuinfo",
            b"processor\t: 0\nvendor_id\t: AuthenticAMD\nmodel name\t: Sim EPYC\n",
        );
        let mcelog = "\
Hardware event. This is not a software error.
MCE 0
CPU 27 BANK 2
STATUS be00000000800136
TIME 1700491000
PROCESSOR 2:0x00a10f11
SOCKET 0 APIC 54
";
        env.write_sysfs("var/log/mcelog", mcelog.as_bytes());

        let dmi = build_smbios_dmi_with_proc_and_dimm(
            4800,
            2600,
            0x001A,
            65536,
            4800,
            6000,
            "DIMM_A1",
            "SN-SIM-4902",
        );
        env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);
        env.write_sysfs(
            "sys/devices/system/edac/mc/mc0/dimm0/dimm_label",
            b"DIMM_A1\n",
        );
        env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ce_count", b"0\n");
        env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"0\n");
        write_block_fixture(&env, "nvme0n1", 0, 1_000_000_000, Some(0), "0x0");
        write_pcie_fixture(
            &env,
            "0000_01_00.0",
            "0x1022",
            "0x1483",
            "0x010802",
            4,
            4,
            None,
            None,
        );

        let mut frames = Vec::new();
        let base_wall = 1_700_491_000_i64;
        for i in 0..6u64 {
            let mut f = IngestFrameV1::new_telemetry(
                1 + i,
                prev_boot,
                (100 + i) * 1_000_000_000,
                (base_wall + i as i64) * 1_000_000_000,
            );
            f.set_pkg_power_mw(Some(325_000));
            f.set_psu_input_mw(Some(530_000));
            f.set_cpu_temp_max_mc(Some(78_000));
            f.set_tjmax_mc(Some(100_000));
            f.set_cpu_busy_bp(Some(9_600));
            f.set_throttle_flags(Some(0));
            frames.push(f);
        }
        env.write_ring(&frames, 32);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let hp = &report["history_pattern"];
        assert_eq!(hp["examined_incidents"], 3);
        assert_eq!(hp["random_core_or_mixed_oc_pattern"], true);
        assert!(
            hp.get("pinned_hardware_target").is_none() || hp["pinned_hardware_target"].is_null(),
            "random multi-core OC crashes must not pin a single target: {hp}"
        );
        assert_eq!(report["attribution"]["primary"], "hardware_oc_suspected");
        assert_eq!(report["attribution"]["confidence"], "high");
        let evidence = report["attribution"]["evidence"]
            .as_array()
            .expect("evidence");
        assert!(
            evidence
                .iter()
                .any(|e| e["code"] == "oc_history_pattern" && e["delta"] == 20),
            "expected oc_history_pattern (+20) in evidence: {evidence:?}"
        );
    }
}

#[test]
fn e2e_50_attribution_indeterminate_when_insufficient_or_tied() {
    let env = TestEnv::new("50-v040-indeterminate");
    let prev_boot = "b5000000-0000-0000-0000-000000000001";
    let curr_boot = "b5000000-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-01");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    // Isolated silent_hard_reset with NO blackbox frames, NO MCE, NO software fault log, NO OC baseline.
    env.run_collect();
    let (inc_dir, report) = env.load_latest_report();
    assert_matches_draft7_schema(
        "schemas/report-v1.schema.json",
        &inc_dir.join("report.json"),
    );

    assert_eq!(report["verdict"]["priority"], "P4");
    assert_eq!(report["verdict"]["category"], "silent_hard_reset");
    assert_eq!(report["oc_posture"]["status"], "unknown");
    assert_eq!(
        report["attribution"]["primary"], "indeterminate",
        "isolated silent_hard_reset without differentiating evidence must be indeterminate: {}",
        report["attribution"]
    );
    assert_eq!(report["attribution"]["confidence"], "low");
}

#[test]
fn e2e_51_triage_bundle_api_render_and_v033_schema_compat() {
    let env = TestEnv::new("51-v040-triage-bundle-api-v033-compat");
    let prev_boot = "b5100000-0000-0000-0000-000000000001";
    let curr_boot = "b5100000-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-w790");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    // Seed 1 prior boot incident so history_pattern is populated with examined_incidents == 1.
    let prior_mca = serde_json::json!([{
        "vendor": "amd",
        "bank": 2,
        "status_hex": "0xbe00000000800136",
        "mcacod": 310,
        "mscod": 128,
        "uncorrected": true,
        "cpu_id": 3,
        "socket_id": 0,
        "apic_id": 6,
        "domain": "core_cache_interconnect",
        "source": "mcelog",
        "raw_excerpt": "CPU 3 BANK 2 STATUS be00000000800136"
    }]);
    write_seeded_history_incident(
        &env.state_dir,
        "20250101T030001Z-0001-prior1",
        "b5100000-0000-0000-0000-000000000099",
        Some("b5100000-0000-0000-0000-000000000098"),
        "P2",
        "hw_mce_fatal",
        Some("steady_high_load"),
        serde_json::json!([]),
        prior_mca,
    );

    // Populate current incident with AMD L2 MCE, OC SMBIOS (with serial SN-SIM-0051),
    // clean hardware health, and steady high-load ring frames.
    env.write_sysfs(
        "proc/cpuinfo",
        b"processor\t: 0\nvendor_id\t: AuthenticAMD\nmodel name\t: Sim EPYC\n",
    );
    let mcelog = "\
Hardware event. This is not a software error.
MCE 0
CPU 7 BANK 2
STATUS be00000000800136
TIME 1700510000
PROCESSOR 2:0x00a10f11
SOCKET 0 APIC 14
";
    env.write_sysfs("var/log/mcelog", mcelog.as_bytes());
    let dmi = build_smbios_dmi_with_proc_and_dimm(
        4800,
        2600,
        0x001A,
        65536,
        4800,
        6000,
        "DIMM_A1",
        "SN-SIM-0051",
    );
    env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);
    env.write_sysfs(
        "sys/devices/system/edac/mc/mc0/dimm0/dimm_label",
        b"DIMM_A1\n",
    );
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ce_count", b"0\n");
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"0\n");
    write_block_fixture(&env, "nvme0n1", 0, 1_000_000_000, Some(0), "0x0");
    write_pcie_fixture(
        &env,
        "0000_01_00.0",
        "0x1022",
        "0x1483",
        "0x010802",
        4,
        4,
        None,
        None,
    );

    let mut frames = Vec::new();
    let base_wall = 1_700_510_000_i64;
    for i in 0..6u64 {
        let mut f = IngestFrameV1::new_telemetry(
            1 + i,
            prev_boot,
            (100 + i) * 1_000_000_000,
            (base_wall + i as i64) * 1_000_000_000,
        );
        f.set_pkg_power_mw(Some(320_000));
        f.set_psu_input_mw(Some(520_000));
        f.set_cpu_temp_max_mc(Some(76_000));
        f.set_tjmax_mc(Some(100_000));
        f.set_cpu_busy_bp(Some(9_500));
        f.set_throttle_flags(Some(0));
        frames.push(f);
    }
    env.write_ring(&frames, 32);

    // Configure [remote_udp] with a 0600 PSK file containing a unique sentinel secret.
    const SENTINEL_PSK: &str = "HWBOX-V040-SENTINEL-PSK-NEVER-LEAK-A1B2C3D4";
    let psk_path = env.root.join("remote_udp.psk");
    write_test_psk_file(&psk_path, SENTINEL_PSK.as_bytes());
    let mut cfg_text = fs::read_to_string(&env.config_path).expect("read hwbox.toml");
    cfg_text.push_str(&format!(
        "\n[remote_udp]\n\
         enabled = true\n\
         targets = [\"192.0.2.10:51400\"]\n\
         psk_file = {}\n\
         hostname_override = \"node-sim-w790\"\n\
         send_every_n_frames = 1\n",
        toml_quote(&psk_path),
    ));
    fs::write(&env.config_path, cfg_text).expect("write remote_udp hwbox.toml");

    env.run_collect();
    let (inc_dir, report) = env.load_latest_report();
    assert_matches_draft7_schema(
        "schemas/report-v1.schema.json",
        &inc_dir.join("report.json"),
    );
    assert_eq!(report["attribution"]["primary"], "hardware_oc_suspected");

    let cfg = env.config_path.to_string_lossy().into_owned();
    let state = env.state_dir.to_string_lossy().into_owned();

    // 1. `hwbox triage` (human) & `hwbox triage --json`
    let triage_human = env.run_hwbox(&["triage", "--config", &cfg, "--state-dir", &state]);
    assert!(
        triage_human.status.success(),
        "hwbox triage failed: {}",
        String::from_utf8_lossy(&triage_human.stderr)
    );
    let human_txt = String::from_utf8_lossy(&triage_human.stdout);
    for expected in [
        "=== [1/6] VERDICT & CONFLICTS ===",
        "Attribution: hardware_oc_suspected",
        "=== [2/6] BOOT CONTINUITY ===",
        "History Pattern:",
        "=== [3/6] HARDWARE RESET & BMC ===",
        "OC Posture:      overclocked",
        "Hardware Health: ECC=clean",
        "MCA Faults:",
        "=== [4/6] PRE-DEATH BLACKBOX (LAST 10s) ===",
        "Load Waveform:   steady_high_load",
    ] {
        assert!(
            human_txt.contains(expected),
            "missing '{expected}' in hwbox triage output:\n{human_txt}"
        );
    }
    assert!(!human_txt.contains(SENTINEL_PSK));

    let triage_json = env.run_hwbox(&["triage", "--json", "--config", &cfg, "--state-dir", &state]);
    assert!(triage_json.status.success());
    let tj: Value = serde_json::from_slice(&triage_json.stdout).expect("parse triage --json");
    assert_eq!(tj["attribution"]["primary"], "hardware_oc_suspected");
    assert_eq!(tj["oc_posture"]["status"], "overclocked");
    assert_eq!(tj["hardware_health"]["ecc"], "clean");
    assert_eq!(tj["history_pattern"]["examined_incidents"], 1);
    assert_eq!(
        tj["blackbox_tail_summary"]["load_waveform"],
        "steady_high_load"
    );

    // 2. `hwbox bundle --redact` (in-memory tar.gz inspection: v0.4.0 sections + redaction + zero PSK)
    let out_tar = env.root.join("v040_bundle_redact.tar.gz");
    let out_tar_str = out_tar.to_string_lossy().into_owned();
    let bundle_out = env.run_hwbox(&[
        "bundle",
        "--redact",
        "-o",
        &out_tar_str,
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

    let raw_gz = fs::read(&out_tar).expect("read bundle tar.gz");
    assert!(
        !raw_gz
            .windows(SENTINEL_PSK.len())
            .any(|w| w == SENTINEL_PSK.as_bytes()),
        "raw bundle bytes leaked sentinel PSK"
    );
    let gz = GzDecoder::new(raw_gz.as_slice());
    let mut archive = tar::Archive::new(gz);
    let mut saw_summary = false;
    let mut saw_report = false;
    for entry_res in archive.entries().expect("tar entries") {
        let mut entry = entry_res.expect("tar entry");
        let path_str = entry
            .path()
            .expect("entry path")
            .to_string_lossy()
            .replace('\\', "/");
        let mut content = Vec::new();
        entry.read_to_end(&mut content).expect("read entry bytes");

        assert!(
            !content
                .windows(SENTINEL_PSK.len())
                .any(|w| w == SENTINEL_PSK.as_bytes()),
            "bundle entry {path_str} leaked sentinel PSK"
        );
        assert!(
            !content
                .windows(b"SN-SIM-0051".len())
                .any(|w| w == b"SN-SIM-0051"),
            "bundle entry {path_str} leaked SMBIOS serial SN-SIM-0051"
        );

        if path_str.ends_with("/SUMMARY.txt") {
            saw_summary = true;
            let summary = String::from_utf8_lossy(&content);
            assert!(summary.contains("Attribution: hardware_oc_suspected"));
            assert!(summary.contains("History Pattern:"));
            assert!(summary.contains("OC Posture:      overclocked"));
            assert!(summary.contains("Hardware Health: ECC=clean"));
            assert!(
                !summary.contains("node-sim-w790"),
                "SUMMARY.txt leaked hostname under --redact:\n{summary}"
            );
            assert!(
                !summary.contains("SN-SIM-0051"),
                "SUMMARY.txt leaked serial under --redact:\n{summary}"
            );
        } else if path_str.ends_with("/report.json") {
            saw_report = true;
            let rep_txt = String::from_utf8_lossy(&content);
            assert!(
                !rep_txt.contains("node-sim-w790"),
                "redacted report.json leaked hostname"
            );
            let rep_val: Value = serde_json::from_str(&rep_txt).expect("parse redacted report");
            assert_eq!(rep_val["host"]["hostname"], "REDACTED-HOST");
        }
    }
    assert!(saw_summary, "bundle missing SUMMARY.txt");
    assert!(saw_report, "bundle missing report.json");

    // 3. `hwbox api status --api 1` (single-line JSON, 0 bytes stderr, latest_attribution populated)
    let api_out = env.run_hwbox(&[
        "api",
        "status",
        "--api",
        "1",
        "--request-id",
        "e2e51-status",
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(
        api_out.stderr.is_empty(),
        "hwbox api status MUST emit 0 bytes stderr, got: {:?}",
        String::from_utf8_lossy(&api_out.stderr)
    );
    assert_eq!(api_out.status.code(), Some(0));
    let api_stdout = String::from_utf8(api_out.stdout).expect("utf8 api stdout");
    assert!(api_stdout.ends_with('\n'));
    let api_line = api_stdout.strip_suffix('\n').unwrap_or(&api_stdout);
    assert!(
        !api_line.contains('\n') && !api_line.contains('\r'),
        "api status output must be single-line JSON: {api_line:?}"
    );
    assert_json_stdin_matches_draft7_schema("schemas/hwbox-api-v1.schema.json", api_line);
    let api_val: Value = serde_json::from_str(api_line).expect("parse api status json");
    assert_eq!(api_val["ok"], true);
    assert_eq!(
        api_val["data"]["latest_attribution"],
        "hardware_oc_suspected"
    );

    // 4. Backward compatibility: deserialize a realistic v0.3.3 IncidentReport JSON (omitting ALL
    //    v0.4.0 fields) into `hwbox_proto::report::IncidentReport` and verify lossless serde round-trip.
    let v033_json = r#"{
  "schema_version": 1,
  "incident_id": "20261115T080000Z-0001-a1b2c3d4",
  "kind": "boot_collect",
  "created_at_s": 1763193600,
  "boot_id": "a1b2c3d4-0000-0000-0000-000000000002",
  "prev_boot_id": "a1b2c3d4-0000-0000-0000-000000000001",
  "host": {
    "hostname": "node-sim-01",
    "kernel": "6.8.0-sim",
    "arch": "x86_64",
    "lockdown": "none",
    "secure_boot": false
  },
  "verdict": {
    "priority": "P4",
    "category": "silent_hard_reset",
    "confidence": "low",
    "summary": "P4 silent_hard_reset: legacy v0.3.3 report without v0.4.0 fields",
    "primary_evidence_ids": [],
    "secondary_evidence_ids": [],
    "conflicts": []
  },
  "bmc_clock": {
    "bmc_present": true,
    "bmc_clock_valid": true,
    "delta_s": 0,
    "host_sample_s": 1763193600,
    "bmc_sample_s": 1763193600
  },
  "silent_reset_summary": {
    "window_frames_10s": 5,
    "peak_pkg_power_w": 280.0,
    "peak_psu_input_w": 460.0,
    "peak_cpu_temp_c": 74.0,
    "peak_dimm_temp_c": null,
    "peak_vrm_temp_c": null,
    "peak_core_mhz": 4400,
    "min_vcore_mv": 1180,
    "throttle_flags_seen": 0,
    "delta_pkg_power_w": 12.5,
    "delta_cpu_busy_pct": 4.0,
    "precursor_soft_errors_5m": []
  },
  "blackbox_tail_summary": {
    "boot_id_hash": 1234567890,
    "matched_frames": 5,
    "window_sec": 10,
    "window_frames": 5,
    "tail_wall_utc": "2026-11-15T07:59:50Z",
    "tail_mono_ns": 50000000000,
    "provider_kind": "native",
    "provider_state": "ok",
    "pkg_power_w": 280.0,
    "psu_input_w": 460.0,
    "cpu_temp_c": 74.0,
    "dimm_temp_c": null,
    "vrm_temp_c": null,
    "core_freq_mhz": 4400,
    "min_vcore_mv": 1180,
    "delta_pkg_power_w": 12.5,
    "delta_cpu_busy_pct": 4.0,
    "throttle_flags": 0,
    "throttle_reported": true,
    "missing_metrics": ["dimm_temp_c", "vrm_temp_c"],
    "precursor_soft_errors_5m": []
  },
  "baseline_snapshot": null,
  "correlations": [],
  "timeline": [],
  "events": [],
  "collectors_status": [
    {
      "name": "blackbox_ring",
      "status": "ok",
      "detail": "5 valid frames (5 matched boot)"
    }
  ]
}"#;

    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", v033_json);
    let parsed: IncidentReport =
        serde_json::from_str(v033_json).expect("deserialize legacy v0.3.3 IncidentReport");
    assert!(parsed.attribution.is_none());
    assert!(parsed.software_faults.is_empty());
    assert!(parsed.mca_faults.is_empty());
    assert!(parsed.oc_posture.is_none());
    assert!(parsed.hardware_health.is_none());
    assert!(parsed.history_pattern.is_none());
    let bts = parsed
        .blackbox_tail_summary
        .as_ref()
        .expect("v0.3.3 blackbox_tail_summary");
    assert!(bts.slope_window_s.is_none());
    assert!(bts.load_waveform.is_none());

    let reserialized = serde_json::to_string(&parsed).expect("reserialize v0.3.3 report");
    let roundtrip: IncidentReport =
        serde_json::from_str(&reserialized).expect("deserialize roundtrip v0.3.3 report");
    assert_eq!(roundtrip, parsed);
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", &reserialized);
}

fn write_kdump_vmcore_dmesg_with_mtime(
    env: &TestEnv,
    crash_dir_name: &str,
    content: &[u8],
    mtime_epoch_s: u64,
) {
    let rel = format!("var/crash/{crash_dir_name}/vmcore-dmesg.txt");
    env.write_sysfs(&rel, content);
    let full = env.sysroot.join(&rel);
    let file = fs::OpenOptions::new()
        .write(true)
        .open(&full)
        .expect("open vmcore-dmesg.txt for set_modified");
    file.set_modified(UNIX_EPOCH + Duration::from_secs(mtime_epoch_s))
        .expect("set_modified on vmcore-dmesg.txt");
}

#[test]
fn e2e_52_stale_kdump_does_not_hijack_subsequent_graceful_reboot() {
    let crash_entry = "127.0.0.1-2026-12-05-08_23_21";
    let kdump_oops = "\
[  412.100000] BUG: unable to handle kernel NULL pointer dereference at 0000000000000018
[  412.100010] IP: [<ffffffffc0123456>] sim_nic_poll+0x18/0x60 [nic_sim]
[  412.100020] CPU: 2 PID: 808 Comm: kworker/2:0 Tainted: G           OE
[  412.100030] RIP: 0010:[<ffffffffc0123456>]  [<ffffffffc0123456>] sim_nic_poll+0x18/0x60 [nic_sim]
[  412.100040] Call Trace:
[  412.100050]  [<ffffffff85610500>] net_rx_action+0x110/0x220
[  412.100060] Kernel panic - not syncing: Fatal exception
";

    // Subcase A (Rule A ledger ownership + same-boot --force reuse + cross-boot filtering):
    // Keep vmcore-dmesg.txt mtime within Rules B & C bounds on Boot 3 so ONLY Rule A ownership
    // filters the stale kdump on Boot 3 (clean mutation guard for M1).
    {
        let env = TestEnv::new("52a-v041-kdump-rule-a-ownership");
        let boot1 = "b5200000-0000-0000-0000-000000000001";
        let boot2 = "b5200000-0000-0000-0000-000000000002";
        let boot3 = "b5200000-0000-0000-0000-000000000003";

        let boot1_start_s = 1_700_519_000_i32;
        let crash_ts_s = 1_700_520_000_u64;
        let boot2_start_s = 1_700_520_030_i32;
        let boot2_shutdown_s = 1_700_520_300_i32;
        let boot3_start_s = 1_700_520_360_i32;

        // Boot 2 collects after Boot 1 crash.
        env.write_base_host(boot2, "node-sim-el7");
        fs::write(env.state_dir.join("last_boot_id"), format!("{boot1}\n"))
            .expect("write boot1 last_boot_id");
        write_kdump_vmcore_dmesg_with_mtime(&env, crash_entry, kdump_oops.as_bytes(), crash_ts_s);

        let mut wtmp_boot2 = Vec::new();
        wtmp_boot2.extend_from_slice(&make_utmp_record(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "3.10.0-sim.el7.x86_64",
            boot1_start_s,
        ));
        wtmp_boot2.extend_from_slice(&make_utmp_record(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "3.10.0-sim.el7.x86_64",
            boot2_start_s,
        ));
        env.write_sysfs("var/log/wtmp", &wtmp_boot2);

        let mut b1_frame = IngestFrameV1::new_telemetry(
            1,
            boot1,
            999_000_000_000,
            (crash_ts_s as i64 - 1) * 1_000_000_000,
        );
        b1_frame.set_cpu_temp_max_mc(Some(62_000));
        env.write_ring(&[b1_frame], 16);

        env.run_collect();
        let (_inc2_dir, rep2) = env.load_latest_report();
        assert_eq!(rep2["boot_id"], boot2);
        assert_eq!(rep2["verdict"]["priority"], "P3");
        let sw2 = rep2["software_faults"]
            .as_array()
            .expect("boot2 software_faults");
        assert!(
            !sw2.is_empty(),
            "Boot 2 must capture Boot 1 kdump software fault: {rep2}"
        );
        assert!(
            rep2.get("stale_kdump_ignored")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty),
            "Boot 2 must not mark fresh Boot 1 kdump stale: {rep2}"
        );

        let ledger_path = env.state_dir.join("kdump_ownership.json");
        assert!(
            ledger_path.is_file(),
            "Boot 2 must create <state_dir>/kdump_ownership.json"
        );
        let ledger: Value =
            serde_json::from_str(&fs::read_to_string(&ledger_path).expect("read ownership ledger"))
                .expect("parse kdump_ownership.json");
        let expected_key = format!("{crash_entry}:{crash_ts_s}");
        assert_eq!(
            ledger["owners"][expected_key.as_str()],
            boot2,
            "kdump_ownership.json must record Boot 2 ownership: {ledger}"
        );

        // Same-boot `collect --force` on Boot 2 MUST still include its own kdump.
        env.run_collect_force();
        let (_inc2f_dir, rep2f) = env.load_latest_report();
        assert_eq!(rep2f["boot_id"], boot2);
        assert_eq!(rep2f["same_boot_force"], true);
        assert_eq!(rep2f["verdict"]["priority"], "P3");
        assert!(
            !rep2f["software_faults"]
                .as_array()
                .expect("boot2 --force software_faults")
                .is_empty(),
            "Same-boot --force on Boot 2 must retain Boot 2 owned kdump"
        );
        assert!(
            rep2f
                .get("stale_kdump_ignored")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty),
            "Same-boot --force must not mark own kdump stale: {rep2f}"
        );

        // Simulate Boot 3 after a clean P0 graceful_shutdown of Boot 2, with old var/crash still
        // sitting on disk. Notice crash_ts_s (1700520000) is within 60s of boot2_start_s
        // (1700520030) and within 600s of boot2_shutdown_s (1700520300), so ONLY Rule A catches it.
        env.write_base_host(boot3, "node-sim-el7");
        let mut wtmp_boot3 = wtmp_boot2;
        wtmp_boot3.extend_from_slice(&make_utmp_record(
            UT_RUN_LVL,
            0,
            "~",
            "shutdown",
            "3.10.0-sim.el7.x86_64",
            boot2_shutdown_s,
        ));
        wtmp_boot3.extend_from_slice(&make_utmp_record(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "3.10.0-sim.el7.x86_64",
            boot3_start_s,
        ));
        env.write_sysfs("var/log/wtmp", &wtmp_boot3);

        let mut b2_tel = IngestFrameV1::new_telemetry(
            10,
            boot2,
            268_000_000_000,
            i64::from(boot2_shutdown_s - 2) * 1_000_000_000,
        );
        b2_tel.set_cpu_temp_max_mc(Some(54_000));
        let b2_sd = IngestFrameV1::new_marker(
            11,
            boot2,
            270_000_000_000,
            i64::from(boot2_shutdown_s) * 1_000_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "shutdown_signal",
        );
        env.write_ring(&[b2_tel, b2_sd], 16);

        env.run_collect();
        let (inc3_dir, rep3) = env.load_latest_report();
        assert_matches_draft7_schema(
            "schemas/report-v1.schema.json",
            &inc3_dir.join("report.json"),
        );
        assert_eq!(rep3["boot_id"], boot3);
        assert_eq!(rep3["verdict"]["priority"], "P0");
        assert_eq!(rep3["verdict"]["category"], "graceful_shutdown");

        let conflicts: Vec<&str> = rep3["verdict"]["conflicts"]
            .as_array()
            .expect("boot3 conflicts")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            !conflicts.iter().any(|c| c.contains("P3")),
            "Boot 3 conflicts must contain NO 'P3' leak from stale kdump: {conflicts:?}"
        );
        assert!(
            conflicts
                .iter()
                .any(|c| c.contains("stale kdump entry ignored") && c.contains(crash_entry)),
            "Boot 3 conflicts must note stale kdump ignored: {conflicts:?}"
        );

        assert!(
            rep3.get("software_faults")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty),
            "Boot 3 software_faults must be empty when kdump is stale: {}",
            rep3["software_faults"]
        );
        let ev_ids: Vec<&str> = rep3["events"]
            .as_array()
            .expect("boot3 events")
            .iter()
            .filter_map(|e| e["event_id"].as_str())
            .collect();
        for forbidden_prefix in ["kdump-", "pstore-vmcore-dmesg", "swfault-kdump_"] {
            assert!(
                !ev_ids.iter().any(|id| id.starts_with(forbidden_prefix)),
                "Boot 3 events must not include stale '{forbidden_prefix}*' event: {ev_ids:?}"
            );
        }
        assert!(
            !inc3_dir.join("raw").join("kdump").exists(),
            "Boot 3 must not archive stale kdump raw files"
        );

        let stale_list: Vec<&str> = rep3["stale_kdump_ignored"]
            .as_array()
            .expect("boot3 stale_kdump_ignored")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            stale_list.contains(&crash_entry),
            "stale_kdump_ignored must contain '{crash_entry}': {stale_list:?}"
        );
        assert_eq!(rep3["attribution"]["primary"], "external_ops");
        assert_eq!(rep3["attribution"]["confidence"], "high");
    }

    // Subcase B(i) (Rule B without kdump_ownership.json — fresh install):
    // `entry_ts_s < prev_boot_start_s - 60` while `entry_ts_s + 600 >= prev_boot_end_s`
    // -> ONLY Rule B filters it as stale (clean mutation guard for M2).
    {
        let env = TestEnv::new("52b1-v041-kdump-rule-b-predates-start");
        let prev_boot = "b5200000-0000-0000-0000-000000000011";
        let curr_boot = "b5200000-0000-0000-0000-000000000012";
        env.write_base_host(curr_boot, "node-sim-el7");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let prev_start_s = 1_700_521_000_i32;
        let prev_end_s = 1_700_521_050_i32;
        let curr_start_s = 1_700_521_110_i32;
        let stale_entry_ts = 1_700_520_800_u64; // +60 < prev_start_s, +600 >= prev_end_s

        write_kdump_vmcore_dmesg_with_mtime(
            &env,
            crash_entry,
            kdump_oops.as_bytes(),
            stale_entry_ts,
        );
        let mut wtmp = Vec::new();
        wtmp.extend_from_slice(&make_utmp_record(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "3.10.0-sim.el7.x86_64",
            prev_start_s,
        ));
        wtmp.extend_from_slice(&make_utmp_record(
            UT_RUN_LVL,
            0,
            "~",
            "shutdown",
            "3.10.0-sim.el7.x86_64",
            prev_end_s,
        ));
        wtmp.extend_from_slice(&make_utmp_record(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "3.10.0-sim.el7.x86_64",
            curr_start_s,
        ));
        env.write_sysfs("var/log/wtmp", &wtmp);

        let sd = IngestFrameV1::new_marker(
            2,
            prev_boot,
            50_000_000_000,
            i64::from(prev_end_s) * 1_000_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "shutdown_signal",
        );
        env.write_ring(&[sd], 16);

        assert!(!env.state_dir.join("kdump_ownership.json").exists());
        env.run_collect();
        let (_inc_dir, rep) = env.load_latest_report();
        assert_eq!(rep["verdict"]["priority"], "P0");
        assert_eq!(rep["verdict"]["category"], "graceful_shutdown");
        assert!(
            rep["stale_kdump_ignored"]
                .as_array()
                .expect("Rule B stale_kdump_ignored")
                .iter()
                .any(|v| v == crash_entry),
            "Rule B must filter entry predating prev_boot_start_s - 60: {rep}"
        );
        assert!(
            rep["verdict"]["conflicts"]
                .as_array()
                .expect("conflicts")
                .iter()
                .filter_map(Value::as_str)
                .any(|c| c.contains("predates prev boot start")),
            "expected Rule B note in conflicts: {}",
            rep["verdict"]["conflicts"]
        );
        assert_eq!(rep["attribution"]["primary"], "external_ops");
        assert_eq!(rep["attribution"]["confidence"], "high");
    }

    // Subcase B(ii) (Rule C without kdump_ownership.json — fresh install):
    // `entry_ts_s >= prev_boot_start_s` AND `entry_ts_s + 600 < prev_boot_end_s`
    // (system stayed alive >10m after crash dump before graceful reboot) -> ONLY Rule C filters it.
    {
        let env = TestEnv::new("52b2-v041-kdump-rule-c-predates-end");
        let prev_boot = "b5200000-0000-0000-0000-000000000021";
        let curr_boot = "b5200000-0000-0000-0000-000000000022";
        env.write_base_host(curr_boot, "node-sim-el7");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let prev_start_s = 1_700_522_000_i32;
        let prev_end_s = 1_700_524_000_i32;
        let curr_start_s = 1_700_524_060_i32;
        let stale_entry_ts = 1_700_522_100_u64; // >= prev_start_s, +600 < prev_end_s

        write_kdump_vmcore_dmesg_with_mtime(
            &env,
            crash_entry,
            kdump_oops.as_bytes(),
            stale_entry_ts,
        );
        let mut wtmp = Vec::new();
        wtmp.extend_from_slice(&make_utmp_record(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "3.10.0-sim.el7.x86_64",
            prev_start_s,
        ));
        wtmp.extend_from_slice(&make_utmp_record(
            UT_RUN_LVL,
            0,
            "~",
            "shutdown",
            "3.10.0-sim.el7.x86_64",
            prev_end_s,
        ));
        wtmp.extend_from_slice(&make_utmp_record(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "3.10.0-sim.el7.x86_64",
            curr_start_s,
        ));
        env.write_sysfs("var/log/wtmp", &wtmp);

        let sd = IngestFrameV1::new_marker(
            2,
            prev_boot,
            2_000_000_000_000,
            i64::from(prev_end_s) * 1_000_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "shutdown_signal",
        );
        env.write_ring(&[sd], 16);

        assert!(!env.state_dir.join("kdump_ownership.json").exists());
        env.run_collect();
        let (_inc_dir, rep) = env.load_latest_report();
        assert_eq!(rep["verdict"]["priority"], "P0");
        assert_eq!(rep["verdict"]["category"], "graceful_shutdown");
        assert!(
            rep["stale_kdump_ignored"]
                .as_array()
                .expect("Rule C stale_kdump_ignored")
                .iter()
                .any(|v| v == crash_entry),
            "Rule C must filter entry >10m before prev_boot_end_s: {rep}"
        );
        assert!(
            rep["verdict"]["conflicts"]
                .as_array()
                .expect("conflicts")
                .iter()
                .filter_map(Value::as_str)
                .any(|c| c.contains("predates prev boot end by >10m")),
            "expected Rule C note in conflicts: {}",
            rep["verdict"]["conflicts"]
        );
        assert_eq!(rep["attribution"]["primary"], "external_ops");
        assert_eq!(rep["attribution"]["confidence"], "high");
    }

    // Subcase B(iii) (Anti-FP: true crash followed by 10-hour power-off before reboot):
    // `prev_boot_end_s ≈ entry_ts_s` while `curr_boot_start_s = entry_ts_s + 36000`
    // -> MUST NOT be falsely filtered!
    {
        let env = TestEnv::new("52b3-v041-kdump-10h-poweroff-not-stale");
        let prev_boot = "b5200000-0000-0000-0000-000000000031";
        let curr_boot = "b5200000-0000-0000-0000-000000000032";
        env.write_base_host(curr_boot, "node-sim-el7");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let prev_start_s = 1_700_500_000_i32;
        let crash_ts_s = 1_700_510_000_u64;
        let curr_start_s = (crash_ts_s as i32) + 36_000; // 10 hours later

        write_kdump_vmcore_dmesg_with_mtime(&env, crash_entry, kdump_oops.as_bytes(), crash_ts_s);
        let mut wtmp = Vec::new();
        wtmp.extend_from_slice(&make_utmp_record(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "3.10.0-sim.el7.x86_64",
            prev_start_s,
        ));
        wtmp.extend_from_slice(&make_utmp_record(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "3.10.0-sim.el7.x86_64",
            curr_start_s,
        ));
        env.write_sysfs("var/log/wtmp", &wtmp);

        let mut prev_tail = IngestFrameV1::new_telemetry(
            1,
            prev_boot,
            9_998_000_000_000,
            (crash_ts_s as i64 - 2) * 1_000_000_000,
        );
        prev_tail.set_cpu_temp_max_mc(Some(66_000));
        env.write_ring(&[prev_tail], 16);

        assert!(!env.state_dir.join("kdump_ownership.json").exists());
        env.run_collect();
        let (_inc_dir, rep) = env.load_latest_report();
        assert_eq!(rep["boot_continuity"]["downtime_s"], 36_002);
        assert_eq!(rep["verdict"]["priority"], "P3");
        assert!(
            !rep["software_faults"]
                .as_array()
                .expect("10h-poweroff software_faults")
                .is_empty(),
            "True crash followed by 10h power-off MUST capture kdump: {rep}"
        );
        assert!(
            rep.get("stale_kdump_ignored")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty),
            "True crash followed by 10h power-off MUST NOT be marked stale: {rep}"
        );
        assert!(
            env.state_dir.join("kdump_ownership.json").is_file(),
            "Accepted kdump after 10h power-off must be recorded in kdump_ownership.json"
        );
    }
}

#[test]
fn e2e_53_el7_rip_symbol_and_call_trace_culprit_module() {
    // Subcase A: EL7 kernel 3.10 IP:/RIP: dual-bracket format + `Modules linked in: net_accel_drv(OE) nic_sim`
    // + pure core-kernel `Call Trace:` -> `rip_symbol == "__tlb_remove_page+0xa/0xa0"`,
    // `culprit_module == None` (NEVER `"net_accel_drv"`!), and `hwbox triage` prints `module=core_kernel`.
    {
        let env = TestEnv::new("53a-v041-el7-core-kernel-rip");
        let prev_boot = "b5300000-0000-0000-0000-000000000001";
        let curr_boot = "b5300000-0000-0000-0000-000000000002";
        env.write_base_host(curr_boot, "node-sim-el7");
        env.write_sysfs("proc/sys/kernel/osrelease", b"3.10.0-sim.el7.x86_64\n");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let el7_core_oops = "\
[12345.100000] BUG: unable to handle kernel NULL pointer dereference at 0000000000000010
[12345.100010] IP: [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[12345.100020] Oops: 0000 [#1] SMP
[12345.100030] Modules linked in: net_accel_drv(OE) nic_sim
[12345.100040] CPU: 4 PID: 2345 Comm: sim_worker Tainted: G           OE  3.10.0-sim.el7.x86_64 #1
[12345.100050] RIP: 0010:[<ffffffff857ef64a>]  [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[12345.100060] RSP: 0018:ffffa0431e033c60  EFLAGS: 00010202
[12345.100070] Call Trace:
[12345.100080]  [<ffffffff857ef910>] free_pgtables+0x80/0x110
[12345.100090]  [<ffffffff857f3020>] exit_mmap+0xd0/0x1a0
[12345.100100]  [<ffffffff85697110>] mmput+0x60/0xf0
[12345.100110] Code: 48 89 fb 48 8b 47 08 48 85 c0
[12345.100120] RIP  [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
";
        env.write_sysfs(
            "var/log/journal_prev_kernel_err.log",
            el7_core_oops.as_bytes(),
        );

        env.run_collect();
        let (inc_dir, report) = env.load_latest_report();
        assert_matches_draft7_schema(
            "schemas/report-v1.schema.json",
            &inc_dir.join("report.json"),
        );

        let sw_list = report["software_faults"]
            .as_array()
            .expect("software_faults array");
        assert_eq!(sw_list.len(), 1, "expected 1 software fault: {sw_list:?}");
        let sw = &sw_list[0];
        assert_eq!(sw["kind"], "kernel_oops_bug");
        assert_eq!(sw["rip_symbol"], "__tlb_remove_page+0xa/0xa0");
        assert!(
            sw.get("culprit_module").is_none() || sw["culprit_module"].is_null(),
            "Modules linked in must NEVER populate culprit_module for core-kernel Oops: {sw}"
        );

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let triage = env.run_hwbox(&["triage", "--config", &cfg, "--state-dir", &state]);
        assert!(
            triage.status.success(),
            "hwbox triage failed: {}",
            String::from_utf8_lossy(&triage.stderr)
        );
        let triage_txt = String::from_utf8_lossy(&triage.stdout);
        assert!(
            triage_txt.contains("module=core_kernel"),
            "expected 'module=core_kernel' in triage output:\n{triage_txt}"
        );
        assert!(
            triage_txt.contains("rip=__tlb_remove_page+0xa/0xa0"),
            "expected EL7 RIP symbol in triage output:\n{triage_txt}"
        );
        assert!(
            !triage_txt.contains("module=net_accel_drv"),
            "triage must never blame unrelated Modules linked in driver:\n{triage_txt}"
        );
    }

    // Subcase B: Core-kernel `RIP:` + `Modules linked in: net_accel_drv(OE) nic_sim` + `Call Trace:`
    // frame in `[nic_sim]` -> `culprit_module == Some("nic_sim")` (NOT `"net_accel_drv"`!).
    {
        let env = TestEnv::new("53b-v041-call-trace-culprit-module");
        let prev_boot = "b5300000-0000-0000-0000-000000000003";
        let curr_boot = "b5300000-0000-0000-0000-000000000004";
        env.write_base_host(curr_boot, "node-sim-el7");
        env.write_sysfs("proc/sys/kernel/osrelease", b"3.10.0-sim.el7.x86_64\n");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let el7_call_trace_oops = "\
[12345.200000] BUG: unable to handle kernel NULL pointer dereference at 0000000000000020
[12345.200010] IP: [<ffffffff85610200>] skb_release_data+0x30/0x120
[12345.200020] Oops: 0000 [#1] SMP
[12345.200030] Modules linked in: net_accel_drv(OE) nic_sim
[12345.200040] CPU: 6 PID: 2400 Comm: ksoftirqd/6 Tainted: G           OE  3.10.0-sim.el7.x86_64 #1
[12345.200050] RIP: 0010:[<ffffffff85610200>]  [<ffffffff85610200>] skb_release_data+0x30/0x120
[12345.200060] RSP: 0018:ffffa0431e033c60  EFLAGS: 00010202
[12345.200070] Call Trace:
[12345.200080]  [<ffffffff85610500>] consume_skb+0x30/0x90
[12345.200090]  [<ffffffffc0123456>] sim_driver_xmit+0x30/0x90 [nic_sim]
[12345.200100]  [<ffffffff85910000>] dev_hard_start_xmit+0x120/0x200
[12345.200110] Code: 48 8b 07 48 85 c0
";
        env.write_sysfs(
            "var/log/journal_prev_kernel_err.log",
            el7_call_trace_oops.as_bytes(),
        );

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let sw_list = report["software_faults"]
            .as_array()
            .expect("software_faults array");
        assert_eq!(sw_list.len(), 1, "expected 1 software fault: {sw_list:?}");
        let sw = &sw_list[0];
        assert_eq!(sw["rip_symbol"], "skb_release_data+0x30/0x120");
        assert_eq!(
            sw["culprit_module"], "nic_sim",
            "Call Trace must resolve culprit_module to nic_sim, never net_accel_drv: {sw}"
        );

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let triage = env.run_hwbox(&["triage", "--config", &cfg, "--state-dir", &state]);
        assert!(triage.status.success());
        let triage_txt = String::from_utf8_lossy(&triage.stdout);
        assert!(
            triage_txt.contains("module=nic_sim"),
            "expected 'module=nic_sim' in triage output:\n{triage_txt}"
        );
    }
}

#[test]
fn e2e_54_core_kernel_pointer_sdc_vs_null_deref() {
    let upper32_sdc_oops = "\
[98765.100000] BUG: unable to handle kernel paging request at 000000001e033df8
[98765.100005] IP: [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[98765.100010] Oops: 0000 [#1] SMP
[98765.100015] Modules linked in: net_accel_drv(OE) nic_sim
[98765.100020] CPU: 12 PID: 4200 Comm: sim_compute Tainted: G           OE  3.10.0-sim.el7.x86_64 #1
[98765.100025] task: ffffa060c3fc3180 ti: ffffa0431e030000 task.ti: ffffa0431e030000
[98765.100030] RIP: 0010:[<ffffffff857ef64a>]  [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[98765.100035] RSP: 0018:ffffa0431e033c60  EFLAGS: 00010202
[98765.100040] RAX: 0000000000000000 RBX: ffffa0431e033dc0 RCX: 0000000000000001
[98765.100045] RDX: 0000000000000000 RSI: ffffa0431e033dd0 RDI: 000000001e033dd0
[98765.100050] CR2: 000000001e033df8 CR3: 0000001234560000 CR4: 00000000003607e0
[98765.100055] Call Trace:
[98765.100060]  [<ffffffff857ef910>] free_pgtables+0x80/0x110
[98765.100065]  [<ffffffff857f3020>] exit_mmap+0xd0/0x1a0
[98765.100070] Code: 48 89 fb 48 8b 47 08
[98765.100075] Kernel panic - not syncing: Fatal exception
";

    // Case A1 (Upper-32 zeroing SDC standalone): must flag SDC, dedup trailing panic,
    // NEVER attribute to `software_kernel`, and render `[SUSPECTED_HW_SDC: upper_32bit_zeroed_stack_ptr]`.
    {
        let env = TestEnv::new("54a1-v041-sdc-upper32-standalone");
        let prev_boot = "b5400000-0000-0000-0000-000000000001";
        let curr_boot = "b5400000-0000-0000-0000-000000000002";
        env.write_base_host(curr_boot, "node-sim-el7");
        env.write_sysfs("proc/sys/kernel/osrelease", b"3.10.0-sim.el7.x86_64\n");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        env.write_sysfs(
            "var/log/journal_prev_kernel_err.log",
            upper32_sdc_oops.as_bytes(),
        );

        env.run_collect();
        let (inc_dir, report) = env.load_latest_report();
        assert_matches_draft7_schema(
            "schemas/report-v1.schema.json",
            &inc_dir.join("report.json"),
        );

        let sw_list = report["software_faults"]
            .as_array()
            .expect("software_faults array");
        assert_eq!(
            sw_list.len(),
            1,
            "trailing Kernel panic must be deduplicated into the SDC Oops record: {sw_list:?}"
        );
        let sw = &sw_list[0];
        assert_eq!(sw["suspected_hw_corruption"], true);
        assert_eq!(sw["hw_corruption_reason"], "upper_32bit_zeroed_stack_ptr");
        assert_eq!(sw["cr2_hex"], "0x000000001e033df8");
        assert_eq!(sw["rsp_hex"], "0xffffa0431e033c60");
        assert!(
            sw.get("culprit_module").is_none() || sw["culprit_module"].is_null(),
            "pure core-kernel SDC Oops must keep culprit_module == None: {sw}"
        );
        assert_ne!(
            report["attribution"]["primary"], "software_kernel",
            "SDC Oops must NEVER attribute to software_kernel: {}",
            report["attribution"]
        );

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let triage = env.run_hwbox(&["triage", "--config", &cfg, "--state-dir", &state]);
        assert!(triage.status.success());
        let triage_txt = String::from_utf8_lossy(&triage.stdout);
        assert!(
            triage_txt.contains("[SUSPECTED_HW_SDC: upper_32bit_zeroed_stack_ptr]"),
            "missing SDC marker in triage output:\n{triage_txt}"
        );
        assert!(
            triage_txt.contains("module=core_kernel"),
            "missing module=core_kernel in triage output:\n{triage_txt}"
        );
    }

    // Case A2 (SDC + strong OC posture converges cleanly to `hardware_oc_suspected`).
    {
        let env = TestEnv::new("54a2-v041-sdc-with-oc-converges");
        let prev_boot = "b5400000-0000-0000-0000-000000000011";
        let curr_boot = "b5400000-0000-0000-0000-000000000012";
        env.write_base_host(curr_boot, "node-sim-w790");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        env.write_sysfs(
            "var/log/journal_prev_kernel_err.log",
            upper32_sdc_oops.as_bytes(),
        );
        let dmi = build_smbios_dmi_with_proc_and_dimm(
            4800,
            2600,
            0x001A,
            65536,
            4800,
            6000,
            "DIMM_A1",
            "SN-SIM-5401",
        );
        env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);
        env.write_sysfs(
            "sys/devices/system/edac/mc/mc0/dimm0/dimm_label",
            b"DIMM_A1\n",
        );
        env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ce_count", b"0\n");
        env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"0\n");
        write_block_fixture(&env, "nvme0n1", 0, 1_000_000_000, Some(0), "0x0");
        write_pcie_fixture(
            &env,
            "0000_01_00.0",
            "0x1022",
            "0x1483",
            "0x010802",
            4,
            4,
            None,
            None,
        );

        let mut frames = Vec::new();
        let base_wall = 1_700_540_000_i64;
        for i in 0..6u64 {
            let mut f = IngestFrameV1::new_telemetry(
                1 + i,
                prev_boot,
                (100 + i) * 1_000_000_000,
                (base_wall + i as i64) * 1_000_000_000,
            );
            f.set_pkg_power_mw(Some(320_000));
            f.set_psu_input_mw(Some(510_000));
            f.set_cpu_temp_max_mc(Some(74_000));
            f.set_tjmax_mc(Some(100_000));
            f.set_cpu_busy_bp(Some(9_600));
            f.set_throttle_flags(Some(0));
            frames.push(f);
        }
        env.write_ring(&frames, 32);

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["oc_posture"]["status"], "overclocked");
        assert_eq!(
            report["attribution"]["primary"], "hardware_oc_suspected",
            "SDC + active OC posture + high load + clean peripherals must converge to hardware_oc_suspected: {}",
            report["attribution"]
        );
        assert_eq!(report["attribution"]["confidence"], "high");
    }

    // Case B (Single-bit flip SDC): CR2 differs from canonical RSP by exactly 1 bit.
    {
        let env = TestEnv::new("54b-v041-sdc-single-bit-flip");
        let prev_boot = "b5400000-0000-0000-0000-000000000021";
        let curr_boot = "b5400000-0000-0000-0000-000000000022";
        env.write_base_host(curr_boot, "node-sim-el7");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let bitflip_oops = "\
[98765.200000] BUG: unable to handle kernel paging request at ffffa0431e033c61
[98765.200010] IP: [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[98765.200020] CPU: 3 PID: 4210 Comm: sim_compute Not tainted
[98765.200030] RIP: 0010:[<ffffffff857ef64a>]  [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[98765.200040] RSP: 0018:ffffa0431e033c60  EFLAGS: 00010202
[98765.200050] CR2: ffffa0431e033c61 CR3: 0000001234560000 CR4: 00000000003607e0
[98765.200060] Call Trace:
[98765.200070]  [<ffffffff857ef910>] free_pgtables+0x80/0x110
[98765.200080] Kernel panic - not syncing: Fatal exception
";
        env.write_sysfs(
            "var/log/journal_prev_kernel_err.log",
            bitflip_oops.as_bytes(),
        );

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let sw_list = report["software_faults"]
            .as_array()
            .expect("software_faults array");
        assert_eq!(sw_list.len(), 1);
        let sw = &sw_list[0];
        assert_eq!(sw["suspected_hw_corruption"], true);
        assert_eq!(sw["hw_corruption_reason"], "single_bit_flip_kernel_ptr");
        assert_eq!(sw["cr2_hex"], "0xffffa0431e033c61");
        assert_eq!(sw["rsp_hex"], "0xffffa0431e033c60");
        assert_ne!(report["attribution"]["primary"], "software_kernel");
    }

    // Case C (Negative NULL-deref exclusion — CRITICAL for M6):
    // Both standard RSP (`ffffa0431e033c60`) and low-32-proximate RSP (`ffffa04300000060`)
    // with `CR2 = 0x28` MUST keep `suspected_hw_corruption == false` and attribute to
    // `software_kernel` with `confidence == "high"`.
    for (idx, rsp_val) in ["ffffa0431e033c60", "ffffa04300000060"].iter().enumerate() {
        let env = TestEnv::new(&format!("54c{idx}-v041-null-deref-exclusion"));
        let prev_boot = format!("b5400000-0000-0000-0000-00000000003{idx}");
        let curr_boot = format!("b5400000-0000-0000-0000-00000000004{idx}");
        env.write_base_host(&curr_boot, "node-sim-el7");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let null_deref_oops = format!(
            "\
[98765.300000] BUG: unable to handle kernel NULL pointer dereference at 0000000000000028
[98765.300010] IP: [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[98765.300020] CPU: 5 PID: 4220 Comm: sim_worker Not tainted
[98765.300030] RIP: 0010:[<ffffffff857ef64a>]  [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[98765.300040] RSP: 0018:{rsp_val}  EFLAGS: 00010202
[98765.300050] CR2: 0000000000000028 CR3: 0000001234560000 CR4: 00000000003607e0
[98765.300060] Call Trace:
[98765.300070]  [<ffffffff857ef910>] free_pgtables+0x80/0x110
[98765.300080] Kernel panic - not syncing: Fatal exception
"
        );
        env.write_sysfs(
            "var/log/journal_prev_kernel_err.log",
            null_deref_oops.as_bytes(),
        );

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let sw_list = report["software_faults"]
            .as_array()
            .expect("software_faults array");
        assert_eq!(sw_list.len(), 1);
        let sw = &sw_list[0];
        let is_sdc = sw
            .get("suspected_hw_corruption")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        assert!(
            !is_sdc,
            "NULL pointer dereference at 0x28 (rsp={rsp_val}) must NEVER trigger SDC: {sw}"
        );
        assert!(
            sw.get("hw_corruption_reason").is_none() || sw["hw_corruption_reason"].is_null(),
            "NULL dereference must have no hw_corruption_reason: {sw}"
        );
        assert_eq!(report["attribution"]["primary"], "software_kernel");
        assert_eq!(report["attribution"]["confidence"], "high");
    }
}

#[test]
fn e2e_55_cmdline_idle_poll_mce_ignore_ce_and_partial_stock_downweight() {
    let env = TestEnv::new("55-v041-cmdline-partial-stock");
    let prev_boot = "b5500000-0000-0000-0000-000000000001";
    let curr_boot = "b5500000-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-el7");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    // Kernel cmdline with all 5 diagnostic-affecting boot flags; NO RAPL/powercap.
    env.write_sysfs(
        "proc/cmdline",
        b"BOOT_IMAGE=/vmlinuz ro idle=poll mce=ignore_ce nmi_watchdog=0 nosoftlockup noht\n",
    );

    // Only SMBIOS Type 17 (4800 == 4800), zero RAPL and zero pkg_power_w telemetry.
    let dmi = build_smbios_dmi_with_dimm(
        0x0011,
        65536,
        4800,
        4800,
        "DIMM_A1",
        "NODE 0 CHANNEL 0",
        "SimMem",
        "SN-SIM-5501",
        "PN-SIM-DDR5",
    );
    env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);

    // Ring tail frames with cpu_busy_bp = 10000 (100% pinned by idle=poll) and NO pkg_power_mw.
    let mut frames = Vec::new();
    let base_wall = 1_700_550_000_i64;
    for i in 0..6u64 {
        let mut f = IngestFrameV1::new_telemetry(
            1 + i,
            prev_boot,
            (100 + i) * 1_000_000_000,
            (base_wall + i as i64) * 1_000_000_000,
        );
        f.set_cpu_temp_max_mc(Some(58_000));
        f.set_cpu_busy_bp(Some(10_000));
        frames.push(f);
    }
    env.write_ring(&frames, 32);

    let cfg = env.config_path.to_string_lossy().into_owned();
    let state = env.state_dir.to_string_lossy().into_owned();

    // 1. `hwbox doctor` reports [INFO] kernel_cmdline mentioning idle=poll & mce=ignore_ce.
    let doctor = env.run_hwbox(&["doctor", "--config", &cfg, "--state-dir", &state]);
    assert!(
        doctor.status.success(),
        "hwbox doctor failed: {}",
        String::from_utf8_lossy(&doctor.stderr)
    );
    let doctor_txt = String::from_utf8_lossy(&doctor.stdout);
    let cmdline_line = doctor_txt
        .lines()
        .find(|l| l.contains("kernel_cmdline"))
        .unwrap_or_else(|| panic!("missing kernel_cmdline line in doctor output:\n{doctor_txt}"));
    assert!(
        cmdline_line.contains("[INFO]"),
        "expected [INFO] status on kernel_cmdline line: {cmdline_line}"
    );
    assert!(
        cmdline_line.contains("idle=poll") && cmdline_line.contains("mce=ignore_ce"),
        "expected idle=poll and mce=ignore_ce in doctor kernel_cmdline line: {cmdline_line}"
    );

    // 2. `hwbox collect` records kernel_cmdline_flags, downgrades idle=poll waveform to `normal`,
    //    sets `power_baseline_observed == false` with `partial_baseline_no_power_telemetry`,
    //    and applies `-10` (NOT `-30`!) partial stock downweight to `hardware_oc_suspected`.
    env.run_collect();
    let (inc_dir, report) = env.load_latest_report();
    assert_matches_draft7_schema(
        "schemas/report-v1.schema.json",
        &inc_dir.join("report.json"),
    );

    assert_eq!(report["verdict"]["priority"], "P4");
    assert_eq!(report["verdict"]["category"], "silent_hard_reset");

    let kcmd = &report["kernel_cmdline_flags"];
    assert_eq!(kcmd["idle_poll"], true);
    assert_eq!(kcmd["mce_ignore_ce"], true);
    assert_eq!(kcmd["nmi_watchdog_disabled"], true);
    assert_eq!(kcmd["nosoftlockup"], true);
    assert_eq!(kcmd["noht"], true);

    assert_eq!(
        report["blackbox_tail_summary"]["load_waveform"], "normal",
        "idle=poll without pkg_power_w must degrade 100% Busy% to normal, NEVER steady_high_load: {}",
        report["blackbox_tail_summary"]
    );

    assert_eq!(report["oc_posture"]["status"], "stock");
    assert_eq!(report["oc_posture"]["power_baseline_observed"], false);
    let signals: Vec<&str> = report["oc_posture"]["signals"]
        .as_array()
        .expect("oc_posture.signals")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        signals.contains(&"partial_baseline_no_power_telemetry"),
        "expected partial_baseline_no_power_telemetry in signals: {signals:?}"
    );

    let evidence = report["attribution"]["evidence"]
        .as_array()
        .expect("attribution.evidence");
    assert!(
        evidence.iter().any(|e| {
            e["code"] == "oc_contradicted_by_partial_stock_posture"
                && e["target"] == "hardware_oc_suspected"
                && e["delta"] == -10
        }),
        "expected -10 oc_contradicted_by_partial_stock_posture in evidence: {evidence:?}"
    );
    assert!(
        !evidence
            .iter()
            .any(|e| e["code"] == "oc_contradicted_by_stock_posture" || e["delta"] == -30),
        "partial stock without power telemetry must NOT apply full -30 penalty: {evidence:?}"
    );
}

#[test]
fn e2e_56_hardware_health_pcie_firmware_first_matches_doctor() {
    let env = TestEnv::new("56-v041-pcie-firmware-first");
    let prev_boot = "b5600000-0000-0000-0000-000000000001";
    let curr_boot = "b5600000-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-el7");
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");

    // ACPI HEST present + PCIe endpoint with static link-width mismatch (4 < 8) and ZERO sysfs
    // `aer_dev_fatal` / `aer_dev_correctable` files (forces `static_zero_aer == true` info event).
    env.write_sysfs("sys/firmware/acpi/tables/HEST", b"HEST\x28\x00\x00\x00");
    let base = "sys/bus/pci/devices/0000_3b_00.0";
    env.write_sysfs(&format!("{base}/vendor"), b"0x144d\n");
    env.write_sysfs(&format!("{base}/device"), b"0xa808\n");
    env.write_sysfs(&format!("{base}/class"), b"0x010802\n");
    env.write_sysfs(&format!("{base}/current_link_speed"), b"16.0 GT/s PCIe\n");
    env.write_sysfs(&format!("{base}/max_link_speed"), b"16.0 GT/s PCIe\n");
    env.write_sysfs(&format!("{base}/current_link_width"), b"4\n");
    env.write_sysfs(&format!("{base}/max_link_width"), b"8\n");

    let cfg = env.config_path.to_string_lossy().into_owned();
    let state = env.state_dir.to_string_lossy().into_owned();

    // 1. `hwbox doctor` reports APEI/HEST firmware-first.
    let doctor = env.run_hwbox(&["doctor", "--config", &cfg, "--state-dir", &state]);
    assert!(
        doctor.status.success(),
        "hwbox doctor failed: {}",
        String::from_utf8_lossy(&doctor.stderr)
    );
    let doctor_txt = String::from_utf8_lossy(&doctor.stdout);
    assert!(
        doctor_txt.contains("APEI/HEST firmware-first"),
        "expected APEI/HEST firmware-first in doctor output:\n{doctor_txt}"
    );

    // 2. `hwbox collect` sets `hardware_health.pcie_aer == "firmware_first"` even with `static_zero_aer`.
    env.run_collect();
    let (inc_dir, report) = env.load_latest_report();
    assert_matches_draft7_schema(
        "schemas/report-v1.schema.json",
        &inc_dir.join("report.json"),
    );

    let events = report["events"].as_array().expect("events array");
    assert!(
        events.iter().any(|e| {
            e["code"] == "PCIE_LINK_WIDTH_STATIC_MISMATCH"
                && e["details"]["static_zero_aer"] == true
        }),
        "expected static_zero_aer PCIE_LINK_WIDTH_STATIC_MISMATCH event in fixture: {events:?}"
    );
    assert_eq!(
        report["hardware_health"]["pcie_aer"], "firmware_first",
        "PCIe health must match doctor firmware_first when HEST present and 0 sysfs AER counters: {}",
        report["hardware_health"]
    );

    // 3. `hwbox triage` displays `PCIe=firmware_first` (NEVER `PCIe=clean`).
    let triage = env.run_hwbox(&["triage", "--config", &cfg, "--state-dir", &state]);
    assert!(triage.status.success());
    let triage_txt = String::from_utf8_lossy(&triage.stdout);
    assert!(
        triage_txt.contains("PCIe=firmware_first"),
        "expected PCIe=firmware_first in triage output:\n{triage_txt}"
    );
    assert!(
        !triage_txt.contains("PCIe=clean"),
        "triage must NEVER display PCIe=clean under HEST firmware-first:\n{triage_txt}"
    );
}

#[test]
fn e2e_57_api_status_and_analyze_ring_skip_marker_frames() {
    // Subcase A: Telemetry frames (`turbostat` in boot 1, `exec_json` in boot 2) followed by
    // trailing marker frames -> `api status` and `analyze --ring` skip marker frames for provider
    // detection while preserving `last_seq` / `tail_seq` on the final marker frame.
    {
        let env = TestEnv::new("57a-v041-skip-markers");
        let boot1 = "b5700000-0000-0000-0000-000000000001";
        let boot2 = "b5700000-0000-0000-0000-000000000002";
        env.write_base_host(boot2, "node-sim-01");

        let base_wall = 1_700_570_000_i64;
        let b1_start = IngestFrameV1::new_marker(
            1,
            boot1,
            10_000_000_000,
            base_wall * 1_000_000_000,
            MARKER_WATCH_START,
            "watch_start",
        );
        let mut b1_tel1 =
            IngestFrameV1::new_telemetry(2, boot1, 11_000_000_000, (base_wall + 1) * 1_000_000_000);
        b1_tel1.provider_kind = PROVIDER_TURBOSTAT;
        b1_tel1.provider_state = PROVIDER_STATE_OK;
        b1_tel1.set_pkg_power_mw(Some(210_000));
        b1_tel1.set_cpu_temp_max_mc(Some(64_000));

        let mut b1_tel2 =
            IngestFrameV1::new_telemetry(3, boot1, 12_000_000_000, (base_wall + 2) * 1_000_000_000);
        b1_tel2.provider_kind = PROVIDER_TURBOSTAT;
        b1_tel2.provider_state = PROVIDER_STATE_OK;
        b1_tel2.set_pkg_power_mw(Some(225_000));
        b1_tel2.set_cpu_temp_max_mc(Some(66_000));

        let b1_shutdown = IngestFrameV1::new_marker(
            4,
            boot1,
            13_000_000_000,
            (base_wall + 3) * 1_000_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "shutdown_signal",
        );

        let b2_start = IngestFrameV1::new_marker(
            5,
            boot2,
            5_000_000_000,
            (base_wall + 120) * 1_000_000_000,
            MARKER_WATCH_START,
            "watch_start",
        );
        let mut b2_tel = IngestFrameV1::new_telemetry(
            6,
            boot2,
            6_000_000_000,
            (base_wall + 121) * 1_000_000_000,
        );
        b2_tel.provider_kind = PROVIDER_EXEC_JSON;
        b2_tel.provider_state = PROVIDER_STATE_OK;
        b2_tel.set_pkg_power_mw(Some(180_000));
        b2_tel.set_cpu_temp_max_mc(Some(58_000));

        let b2_stop = IngestFrameV1::new_marker(
            7,
            boot2,
            7_000_000_000,
            (base_wall + 122) * 1_000_000_000,
            MARKER_SERVICE_STOP,
            "service_stop",
        );

        env.write_ring(
            &[
                b1_start,
                b1_tel1,
                b1_tel2,
                b1_shutdown,
                b2_start,
                b2_tel,
                b2_stop,
            ],
            32,
        );

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let ring_str = env
            .state_dir
            .join("blackbox.ring")
            .to_string_lossy()
            .into_owned();

        // 1. `hwbox api status --api 1`: 0 bytes stderr, provider = exec_json / ok, last_seq = 7.
        let api_out = env.run_hwbox(&[
            "api",
            "status",
            "--api",
            "1",
            "--request-id",
            "e2e57-status",
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(
            api_out.stderr.is_empty(),
            "hwbox api status MUST emit 0 bytes stderr: {:?}",
            String::from_utf8_lossy(&api_out.stderr)
        );
        assert_eq!(api_out.status.code(), Some(0));
        let api_line = String::from_utf8(api_out.stdout)
            .expect("utf8 api stdout")
            .trim_end_matches('\n')
            .to_string();
        assert_json_stdin_matches_draft7_schema("schemas/hwbox-api-v1.schema.json", &api_line);
        let api_val: Value = serde_json::from_str(&api_line).expect("parse api status");
        assert_eq!(api_val["ok"], true);
        assert_eq!(api_val["data"]["active_provider_kind"], "exec_json");
        assert_eq!(api_val["data"]["provider_state"], "ok");
        assert_eq!(api_val["data"]["last_seq"], 7);

        // 2. `hwbox analyze --ring <ring> --prev-boot --json`: skips boot 1 trailing shutdown marker
        //    to report `turbostat`, while `tail_seq == 4` stays on the final marker!
        let prev_json_out =
            env.run_hwbox(&["analyze", "--ring", &ring_str, "--prev-boot", "--json"]);
        assert!(
            prev_json_out.status.success(),
            "analyze --ring --prev-boot --json failed: {}",
            String::from_utf8_lossy(&prev_json_out.stderr)
        );
        let prev_json: Value =
            serde_json::from_slice(&prev_json_out.stdout).expect("parse analyze --prev-boot json");
        assert_eq!(prev_json["tail_provider_kind"], "turbostat");
        assert_eq!(prev_json["tail_provider_state"], "ok");
        assert_eq!(prev_json["tail_seq"], 4);

        // 3. Human output of `hwbox analyze --ring <ring> --prev-boot`.
        let prev_human_out = env.run_hwbox(&["analyze", "--ring", &ring_str, "--prev-boot"]);
        assert!(prev_human_out.status.success());
        let prev_human = String::from_utf8_lossy(&prev_human_out.stdout);
        assert!(
            prev_human.contains("Provider:    turbostat (state=ok)"),
            "expected 'Provider:    turbostat (state=ok)' in human analyze output:\n{prev_human}"
        );
        assert!(
            prev_human.contains("Tail Seq:    4"),
            "expected 'Tail Seq:    4' in human analyze output:\n{prev_human}"
        );
    }

    // Subcase B: Marker-only ring (0 telemetry frames) -> honestly reports `"unknown"`.
    {
        let env = TestEnv::new("57b-v041-marker-only-ring");
        let boot1 = "b5700000-0000-0000-0000-000000000099";
        env.write_base_host(boot1, "node-sim-01");

        let base_wall = 1_700_571_000_i64;
        let m1 = IngestFrameV1::new_marker(
            1,
            boot1,
            10_000_000_000,
            base_wall * 1_000_000_000,
            MARKER_WATCH_START,
            "watch_start",
        );
        let m2 = IngestFrameV1::new_marker(
            2,
            boot1,
            12_000_000_000,
            (base_wall + 2) * 1_000_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "shutdown_signal",
        );
        env.write_ring(&[m1, m2], 16);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let ring_str = env
            .state_dir
            .join("blackbox.ring")
            .to_string_lossy()
            .into_owned();

        let api_out = env.run_hwbox(&[
            "api",
            "status",
            "--api",
            "1",
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(api_out.stderr.is_empty());
        assert_eq!(api_out.status.code(), Some(0));
        let api_val: Value = serde_json::from_slice(&api_out.stdout).expect("parse api status");
        assert_eq!(api_val["data"]["active_provider_kind"], "unknown");
        assert_eq!(api_val["data"]["last_seq"], 2);

        let ring_out = env.run_hwbox(&["analyze", "--ring", &ring_str, "--json"]);
        assert!(ring_out.status.success());
        let ring_val: Value = serde_json::from_slice(&ring_out.stdout).expect("parse ring json");
        assert_eq!(ring_val["tail_provider_kind"], "unknown");
        assert_eq!(ring_val["tail_seq"], 2);
    }
}

#[test]
fn e2e_58_v041_schema_and_backward_compat_v040_v033() {
    // 1. Live v0.4.1 report exercising SDC + kernel_cmdline_flags + stale_kdump_ignored
    //    + power_baseline_observed + firmware_first PCIe health -> validate against Draft-07
    //    schema AND verify lossless Rust IncidentReport serde round-trip.
    {
        let env = TestEnv::new("58-v041-live-schema-roundtrip");
        let prev_boot = "b5800000-0000-0000-0000-000000000001";
        let curr_boot = "b5800000-0000-0000-0000-000000000002";
        env.write_base_host(curr_boot, "node-sim-el7");
        env.write_sysfs("proc/sys/kernel/osrelease", b"3.10.0-sim.el7.x86_64\n");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        env.write_sysfs(
            "proc/cmdline",
            b"BOOT_IMAGE=/vmlinuz ro idle=poll mce=ignore_ce nmi_watchdog=0 nosoftlockup noht\n",
        );

        let dmi = build_smbios_dmi_with_dimm(
            0x0012,
            65536,
            4800,
            4800,
            "DIMM_A1",
            "NODE 0 CHANNEL 0",
            "SimMem",
            "SN-SIM-5801",
            "PN-SIM-DDR5",
        );
        env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);

        // ACPI HEST + PCIe without sysfs AER counters -> firmware_first.
        env.write_sysfs("sys/firmware/acpi/tables/HEST", b"HEST\x28\x00\x00\x00");
        env.write_sysfs("sys/bus/pci/devices/0000_3b_00.0/vendor", b"0x144d\n");
        env.write_sysfs("sys/bus/pci/devices/0000_3b_00.0/device", b"0xa808\n");
        env.write_sysfs("sys/bus/pci/devices/0000_3b_00.0/class", b"0x010802\n");
        env.write_sysfs(
            "sys/bus/pci/devices/0000_3b_00.0/current_link_width",
            b"4\n",
        );
        env.write_sysfs("sys/bus/pci/devices/0000_3b_00.0/max_link_width", b"8\n");

        // Stale /var/crash entry predating prev_boot_start_s - 60 -> populates stale_kdump_ignored.
        let prev_start_s = 1_700_580_000_i32;
        let curr_start_s = 1_700_580_500_i32;
        let mut wtmp = Vec::new();
        wtmp.extend_from_slice(&make_utmp_record(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "3.10.0-sim.el7.x86_64",
            prev_start_s,
        ));
        wtmp.extend_from_slice(&make_utmp_record(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "3.10.0-sim.el7.x86_64",
            curr_start_s,
        ));
        env.write_sysfs("var/log/wtmp", &wtmp);
        write_kdump_vmcore_dmesg_with_mtime(
            &env,
            "127.0.0.1-2026-12-05-08_23_21",
            b"[ 100.000000] Kernel panic - not syncing: old stale crash\n",
            1_700_579_500_u64,
        );

        // Previous-boot core-kernel upper-32 zeroed pointer SDC Oops.
        let sdc_oops = "\
[  400.100000] BUG: unable to handle kernel paging request at 000000001e033df8
[  400.100010] IP: [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[  400.100020] CPU: 8 PID: 3100 Comm: sim_compute Not tainted
[  400.100025] task: ffffa060c3fc3180 ti: ffffa0431e030000 task.ti: ffffa0431e030000
[  400.100030] RIP: 0010:[<ffffffff857ef64a>]  [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[  400.100035] RSP: 0018:ffffa0431e033c60  EFLAGS: 00010202
[  400.100040] CR2: 000000001e033df8 CR3: 0000001234560000 CR4: 00000000003607e0
[  400.100045] Call Trace:
[  400.100050]  [<ffffffff857ef910>] free_pgtables+0x80/0x110
[  400.100055] Kernel panic - not syncing: Fatal exception
";
        env.write_sysfs("var/log/journal_prev_kernel_err.log", sdc_oops.as_bytes());

        env.run_collect();
        let (inc_dir, report_val) = env.load_latest_report();
        let report_path = inc_dir.join("report.json");
        assert_matches_draft7_schema("schemas/report-v1.schema.json", &report_path);

        assert_eq!(
            report_val["software_faults"][0]["suspected_hw_corruption"],
            true
        );
        assert_eq!(
            report_val["software_faults"][0]["hw_corruption_reason"],
            "upper_32bit_zeroed_stack_ptr"
        );
        assert_eq!(report_val["kernel_cmdline_flags"]["idle_poll"], true);
        assert_eq!(report_val["kernel_cmdline_flags"]["mce_ignore_ce"], true);
        assert_eq!(
            report_val["stale_kdump_ignored"][0],
            "127.0.0.1-2026-12-05-08_23_21"
        );
        assert_eq!(report_val["oc_posture"]["power_baseline_observed"], false);
        assert_eq!(report_val["hardware_health"]["pcie_aer"], "firmware_first");

        let raw_json = fs::read_to_string(&report_path).expect("read live v0.4.1 report.json");
        let parsed_live: IncidentReport =
            serde_json::from_str(&raw_json).expect("deserialize live v0.4.1 IncidentReport");
        let reserialized_live =
            serde_json::to_string(&parsed_live).expect("reserialize live v0.4.1 report");
        let roundtrip_live: IncidentReport = serde_json::from_str(&reserialized_live)
            .expect("roundtrip deserialize live v0.4.1 report");
        assert_eq!(roundtrip_live, parsed_live);
        assert_json_stdin_matches_draft7_schema(
            "schemas/report-v1.schema.json",
            &reserialized_live,
        );
    }

    // 2. Realistic v0.4.0 JSON fixture (has v0.4.0 attribution/oc_posture/software_faults,
    //    omits ALL v0.4.1 fields) -> lossless deserialization + round-trip + schema valid.
    let v040_json = r#"{
  "schema_version": 1,
  "incident_id": "20261202T090000Z-0001-b4000000",
  "kind": "boot_collect",
  "created_at_s": 1764666000,
  "boot_id": "b4000000-0000-0000-0000-000000000002",
  "prev_boot_id": "b4000000-0000-0000-0000-000000000001",
  "host": {
    "hostname": "node-sim-01",
    "kernel": "6.8.0-sim",
    "arch": "x86_64",
    "lockdown": "none",
    "secure_boot": false
  },
  "verdict": {
    "priority": "P3",
    "category": "kernel_software_fault",
    "confidence": "medium",
    "summary": "P3 kernel_software_fault: v0.4.0 legacy report",
    "primary_evidence_ids": ["swfault-0"],
    "secondary_evidence_ids": [],
    "conflicts": []
  },
  "bmc_clock": {
    "bmc_present": false,
    "bmc_clock_valid": false,
    "delta_s": null,
    "host_sample_s": null,
    "bmc_sample_s": null
  },
  "silent_reset_summary": null,
  "blackbox_tail_summary": {
    "boot_id_hash": 987654321,
    "matched_frames": 4,
    "window_sec": 10,
    "window_frames": 4,
    "tail_wall_utc": "2026-12-02T08:59:50Z",
    "tail_mono_ns": 40000000000,
    "provider_kind": "turbostat",
    "provider_state": "ok",
    "pkg_power_w": 220.0,
    "psu_input_w": null,
    "cpu_temp_c": 66.0,
    "dimm_temp_c": null,
    "vrm_temp_c": null,
    "core_freq_mhz": 4100,
    "min_vcore_mv": 1150,
    "delta_pkg_power_w": 5.0,
    "delta_cpu_busy_pct": 1.0,
    "throttle_flags": 0,
    "throttle_reported": true,
    "missing_metrics": ["psu_input_w", "dimm_temp_c", "vrm_temp_c"],
    "precursor_soft_errors_5m": [],
    "slope_window_s": 3,
    "load_waveform": "normal"
  },
  "baseline_snapshot": null,
  "correlations": [],
  "timeline": [],
  "events": [],
  "collectors_status": [],
  "attribution": {
    "primary": "software_kernel",
    "confidence": "high",
    "scores": {
      "software_kernel": 70,
      "hardware_oc_suspected": 0,
      "hardware_stock_defect": 0,
      "external_ops": 0
    },
    "evidence": [
      {
        "target": "software_kernel",
        "delta": 70,
        "code": "sw_fatal_without_hw",
        "reason": "Fatal kernel/driver software fault observed with no P1/P2 hardware fault"
      }
    ],
    "summary": "Attributed to software_kernel (confidence=high, score=70, runner-up=0)"
  },
  "software_faults": [
    {
      "kind": "kernel_oops_bug",
      "culprit_module": "nic_sim",
      "rip_symbol": "sim_nic_poll+0x18/0x60",
      "cpu_id": 2,
      "task_comm": "kworker/2:0",
      "source": "journal_kernel_err",
      "raw_excerpt": "BUG: unable to handle kernel NULL pointer dereference at 0000000000000018"
    }
  ],
  "oc_posture": {
    "status": "stock",
    "signals": [],
    "mem_rated_mts": 4800,
    "mem_configured_mts": 4800
  },
  "hardware_health": {
    "ecc": "clean",
    "nvme": "clean",
    "pcie_aer": "firmware_first",
    "psu": "unknown",
    "summary_line": "ECC=clean | NVMe=clean | PCIe=firmware_first | PSU=unknown | ThermalMargin=n/a"
  }
}"#;

    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", v040_json);
    let parsed_v040: IncidentReport =
        serde_json::from_str(v040_json).expect("deserialize v0.4.0 IncidentReport");
    assert!(parsed_v040.kernel_cmdline_flags.is_none());
    assert!(parsed_v040.stale_kdump_ignored.is_empty());
    assert!(parsed_v040
        .oc_posture
        .as_ref()
        .expect("v0.4.0 oc_posture")
        .power_baseline_observed
        .is_none());
    assert_eq!(parsed_v040.software_faults.len(), 1);
    assert!(!parsed_v040.software_faults[0].suspected_hw_corruption);
    assert!(parsed_v040.software_faults[0]
        .hw_corruption_reason
        .is_none());
    assert!(parsed_v040.software_faults[0].cr2_hex.is_none());
    assert!(parsed_v040.software_faults[0].rsp_hex.is_none());
    let reserialized_v040 = serde_json::to_string(&parsed_v040).expect("reserialize v0.4.0");
    let roundtrip_v040: IncidentReport =
        serde_json::from_str(&reserialized_v040).expect("roundtrip v0.4.0");
    assert_eq!(roundtrip_v040, parsed_v040);
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", &reserialized_v040);

    // 3. Realistic v0.3.3 JSON fixture (omits ALL v0.4.0 and v0.4.1 fields).
    let v033_json = r#"{
  "schema_version": 1,
  "incident_id": "20261115T080000Z-0001-a1b2c3d4",
  "kind": "boot_collect",
  "created_at_s": 1763193600,
  "boot_id": "a1b2c3d4-0000-0000-0000-000000000002",
  "prev_boot_id": "a1b2c3d4-0000-0000-0000-000000000001",
  "host": {
    "hostname": "node-sim-01",
    "kernel": "6.8.0-sim",
    "arch": "x86_64",
    "lockdown": "none",
    "secure_boot": false
  },
  "verdict": {
    "priority": "P4",
    "category": "silent_hard_reset",
    "confidence": "low",
    "summary": "P4 silent_hard_reset: legacy v0.3.3 report",
    "primary_evidence_ids": [],
    "secondary_evidence_ids": [],
    "conflicts": []
  },
  "bmc_clock": {
    "bmc_present": false,
    "bmc_clock_valid": false,
    "delta_s": null,
    "host_sample_s": null,
    "bmc_sample_s": null
  },
  "silent_reset_summary": null,
  "baseline_snapshot": null,
  "correlations": [],
  "timeline": [],
  "events": [],
  "collectors_status": []
}"#;

    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", v033_json);
    let parsed_v033: IncidentReport =
        serde_json::from_str(v033_json).expect("deserialize v0.3.3 IncidentReport");
    assert!(parsed_v033.attribution.is_none());
    assert!(parsed_v033.oc_posture.is_none());
    assert!(parsed_v033.hardware_health.is_none());
    assert!(parsed_v033.kernel_cmdline_flags.is_none());
    assert!(parsed_v033.stale_kdump_ignored.is_empty());
    let reserialized_v033 = serde_json::to_string(&parsed_v033).expect("reserialize v0.3.3");
    let roundtrip_v033: IncidentReport =
        serde_json::from_str(&reserialized_v033).expect("roundtrip v0.3.3");
    assert_eq!(roundtrip_v033, parsed_v033);
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", &reserialized_v033);
}

#[test]
fn e2e_59_telemetry_native_linux_field_backfill() {
    let write_primary_dropin_and_sysfs = |env: &TestEnv, boot_id: &str| {
        env.write_base_host(boot_id, "node-sim-amd");
        env.write_sysfs("sys/class/hwmon/hwmon0/name", b"k10temp\n");
        env.write_sysfs("sys/class/hwmon/hwmon0/temp1_label", b"Tctl\n");
        env.write_sysfs("sys/class/hwmon/hwmon0/temp1_input", b"72500\n");
        env.write_sysfs(
            "sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
            b"3200000\n",
        );

        let payload_path = env.root.join("primary_partial.json");
        fs::write(
            &payload_path,
            r#"{"ok": true, "core_mhz_avg": 4800, "cpu_busy_pct": 99.0}"#,
        )
        .expect("write primary_partial.json");
        let dropin = format!(
            "name = \"hw-probe\"\n\
             priority = 10\n\
             enabled = true\n\
             command = {}\n\
             ok_pointer = \"/ok\"\n\
             require_root_owned = false\n\
             \n\
             [map]\n\
             core_mhz_avg = \"/core_mhz_avg\"\n\
             cpu_busy_pct = \"/cpu_busy_pct\"\n",
            toml_string_array(&json_print_command(&payload_path)),
        );
        fs::write(env.providers_dir.join("10-hw-probe.toml"), dropin)
            .expect("write 10-hw-probe.toml");
    };

    // Case A: Default (`backfill_from_native_linux = true`) backfills missing cpu_temp_c = 72.5C
    // from k10temp while NEVER overwriting or shadowing primary frequency 4800 MHz with 3200 MHz.
    {
        let env = TestEnv::new("59a-v050-backfill-default");
        write_primary_dropin_and_sysfs(&env, "b5900000-0000-0000-0000-000000000001");
        env.write_config(&[env.providers_dir.as_path()], None, 50);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let out = env.run_hwbox(&["watch", "--once", "--config", &cfg, "--state-dir", &state]);
        assert!(
            out.status.success(),
            "hwbox watch --once (backfill default) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let ring_path = env.state_dir.join("blackbox.ring");
        let frames = read_ring_frames(&ring_path);
        let tel = frames
            .iter()
            .find(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
            .expect("expected telemetry frame in Case A");
        assert_eq!(tel.provider_kind, PROVIDER_EXEC_JSON);
        assert_eq!(tel.provider_state, PROVIDER_STATE_OK);
        assert_eq!(
            tel.cpu_temp_max_mc_opt(),
            Some(72_500),
            "expected k10temp Tctl 72.5C backfilled when backfill_from_native_linux=true"
        );
        assert_eq!(
            tel.core_mhz_avg_opt(),
            Some(4800),
            "primary core_mhz_avg=4800 must NOT be overwritten by sysfs cpufreq 3200"
        );
        assert_eq!(
            tel.core_mhz_max_opt(),
            None,
            "sysfs cpufreq must NOT populate core_mhz_max=3200 to shadow primary core_mhz_avg=4800"
        );
        assert_eq!(tel.cpu_busy_bp_opt(), Some(9900));
        assert_eq!(tel.pkg_power_mw_opt(), None);

        // Verify downstream `hwbox analyze --ring --json` sees 72.5C and 4800 MHz (NOT 3200 MHz).
        let ring_str = ring_path.to_string_lossy().into_owned();
        let analyze = env.run_hwbox(&[
            "analyze",
            "--ring",
            &ring_str,
            "--json",
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(
            analyze.status.success(),
            "analyze --ring Case A failed: {}",
            String::from_utf8_lossy(&analyze.stderr)
        );
        let val: Value = serde_json::from_slice(&analyze.stdout).expect("parse Case A analyze");
        let temp_c = val["blackbox_tail_summary"]["cpu_temp_c"]
            .as_f64()
            .expect("expected backfilled cpu_temp_c");
        assert!((temp_c - 72.5).abs() < 0.01, "cpu_temp_c={temp_c}");
        assert_eq!(
            val["blackbox_tail_summary"]["core_freq_mhz"], 4800,
            "analyze --ring must report primary 4800 MHz, never native 3200 MHz"
        );
    }

    // Case B: `[telemetry] backfill_from_native_linux = false` disables sysfs backfill completely.
    {
        let env = TestEnv::new("59b-v050-backfill-disabled");
        write_primary_dropin_and_sysfs(&env, "b5900000-0000-0000-0000-000000000002");
        env.write_config(&[env.providers_dir.as_path()], None, 50);
        let mut cfg_text = fs::read_to_string(&env.config_path).expect("read hwbox.toml");
        cfg_text.push_str("\n[telemetry]\nbackfill_from_native_linux = false\n");
        fs::write(&env.config_path, cfg_text).expect("write hwbox.toml with backfill=false");

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let out = env.run_hwbox(&["watch", "--once", "--config", &cfg, "--state-dir", &state]);
        assert!(
            out.status.success(),
            "hwbox watch --once (backfill=false) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let ring_path = env.state_dir.join("blackbox.ring");
        let frames = read_ring_frames(&ring_path);
        let tel = frames
            .iter()
            .find(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
            .expect("expected telemetry frame in Case B");
        assert_eq!(tel.provider_kind, PROVIDER_EXEC_JSON);
        assert_eq!(tel.provider_state, PROVIDER_STATE_OK);
        assert!(
            !tel.has_presence(PRESENCE_CPU_TEMP) && tel.cpu_temp_max_mc_opt().is_none(),
            "cpu_temp_c must remain None when backfill_from_native_linux = false"
        );
        assert_eq!(tel.core_mhz_avg_opt(), Some(4800));
        assert_eq!(tel.core_mhz_max_opt(), None);
        assert_eq!(tel.cpu_busy_bp_opt(), Some(9900));
        assert_eq!(tel.pkg_power_mw_opt(), None);

        let ring_str = ring_path.to_string_lossy().into_owned();
        let analyze = env.run_hwbox(&[
            "analyze",
            "--ring",
            &ring_str,
            "--json",
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(analyze.status.success());
        let val: Value = serde_json::from_slice(&analyze.stdout).expect("parse Case B analyze");
        assert!(
            val["blackbox_tail_summary"]["cpu_temp_c"].is_null(),
            "cpu_temp_c must be null in analyze --ring when backfill=false: {}",
            val["blackbox_tail_summary"]
        );
    }

    // Case C: Continuous `hwbox watch` multi-tick + clean stop guard (no backfill/fallback pollution).
    {
        let env = TestEnv::new("59c-v050-backfill-live-watch");
        write_primary_dropin_and_sysfs(&env, "b5900000-0000-0000-0000-000000000003");
        env.write_config(&[env.providers_dir.as_path()], None, 40);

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

        let ring_path = env.state_dir.join("blackbox.ring");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if ring_path.is_file() {
                let frames = read_ring_frames(&ring_path);
                let tel_count = frames
                    .iter()
                    .filter(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
                    .count();
                if tel_count >= 2 {
                    break;
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for >= 2 telemetry frames in continuous watch"
            );
            thread::sleep(Duration::from_millis(20));
        }
        watch.kill_and_wait();

        let frames = read_ring_frames(&ring_path);
        let tel_frames: Vec<&IngestFrameV1> = frames
            .iter()
            .filter(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
            .collect();
        assert!(tel_frames.len() >= 2);
        for tel in tel_frames {
            assert_eq!(tel.provider_kind, PROVIDER_EXEC_JSON);
            assert_eq!(tel.provider_state, PROVIDER_STATE_OK);
            assert_eq!(tel.cpu_temp_max_mc_opt(), Some(72_500));
            assert_eq!(tel.core_mhz_avg_opt(), Some(4800));
            assert_eq!(tel.core_mhz_max_opt(), None);
        }
        assert!(
            !frames
                .iter()
                .any(|f| f.provider_state == PROVIDER_STATE_FALLBACK),
            "continuous watch with healthy primary + backfill must emit 0 fallback frames"
        );
    }

    #[cfg(target_os = "linux")]
    {
        let env = TestEnv::new("59d-v050-sigterm-backfill-guard-linux");
        env.write_base_host("b5900000-0000-0000-0000-000000000004", "node-sim-amd");
        env.write_sysfs("sys/class/hwmon/hwmon0/name", b"k10temp\n");
        env.write_sysfs("sys/class/hwmon/hwmon0/temp1_label", b"Tctl\n");
        env.write_sysfs("sys/class/hwmon/hwmon0/temp1_input", b"72500\n");

        let sleep_bin = fs::canonicalize("/bin/sleep")
            .or_else(|_| fs::canonicalize("/usr/bin/sleep"))
            .expect("locate sleep binary");
        let slow_cmd = vec![sleep_bin.to_string_lossy().into_owned(), "5".to_string()];
        let dropin = format!(
            "name = \"slow-hw-probe\"\n\
             priority = 10\n\
             enabled = true\n\
             command = {}\n\
             timeout_ms = 4000\n\
             require_root_owned = false\n\
             \n\
             [map]\n\
             core_mhz_avg = \"/core_mhz_avg\"\n",
            toml_string_array(&slow_cmd),
        );
        fs::write(env.providers_dir.join("10-slow.toml"), dropin).expect("write 10-slow.toml");
        env.write_config(&[env.providers_dir.as_path()], None, 1000);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let child = Command::new(hwbox_bin())
            .args(["watch", "--config", &cfg, "--state-dir", &state])
            .env("HWBOX_SYSFS_ROOT", &env.sysroot)
            .env("HWBOX_HOST_SHUTTING_DOWN", "0")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn hwbox watch for SIGTERM backfill guard");
        let pid = child.id();
        let mut watch = ChildGuard::new(child);

        let ring_path = env.state_dir.join("blackbox.ring");
        let start_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if ring_path.is_file()
                && read_ring_frames(&ring_path).iter().any(|f| {
                    f.frame_type == FRAME_TYPE_MARKER && f.marker_code == MARKER_WATCH_START
                })
            {
                break;
            }
            assert!(
                Instant::now() < start_deadline,
                "timed out waiting for MARKER_WATCH_START"
            );
            thread::sleep(Duration::from_millis(20));
        }

        thread::sleep(Duration::from_millis(250));
        let kill_st = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .expect("kill -TERM");
        assert!(kill_st.success());
        let exit_st = watch.wait_with_timeout(Duration::from_secs(3));
        assert!(exit_st.success());

        let frames = read_ring_frames(&ring_path);
        assert!(
            !frames.iter().any(|f| f.frame_type == FRAME_TYPE_TELEMETRY),
            "SIGTERM during slow drop-in must NOT emit any native-backfilled or fallback telemetry frame: {frames:?}"
        );
        let tail = frames.last().expect("tail stop marker");
        assert_eq!(tail.frame_type, FRAME_TYPE_MARKER);
        assert!(
            tail.marker_code == MARKER_SERVICE_STOP || tail.marker_code == MARKER_SHUTDOWN_SIGNAL
        );
    }
}

#[test]
fn e2e_60_bundle_last_n_and_full_ring() {
    use hwbox_proto::report::{BundleIndexV1, BUNDLE_INDEX_SCHEMA_VERSION};

    let env = TestEnv::new("60-v050-bundle-last-n-full-ring");
    let boot4 = "b6000004-0000-0000-0000-000000000004";
    env.write_base_host(boot4, "node-sim-amd");

    // Pre-populate 4 historical incidents from 4 distinct boots with distinct timestamps,
    // embedding hostname `node-sim-amd` and board serial `SIM-SER-6099` across JSON & DMI binary.
    let seeded_meta = [
        (
            "20261206T010000Z-0001-b6000001",
            "b6000001-0000-0000-0000-000000000001",
            1_796_518_800_i64,
        ),
        (
            "20261206T020000Z-0001-b6000002",
            "b6000002-0000-0000-0000-000000000002",
            1_796_522_400_i64,
        ),
        (
            "20261206T030000Z-0001-b6000003",
            "b6000003-0000-0000-0000-000000000003",
            1_796_526_000_i64,
        ),
        ("20261206T040000Z-0001-b6000004", boot4, 1_796_529_600_i64),
    ];

    for (idx, (inc_id, bid, ts_s)) in seeded_meta.iter().enumerate() {
        let dir = env.state_dir.join("incidents").join(inc_id);
        fs::create_dir_all(dir.join("raw")).expect("create seeded incident dir");
        let rep = serde_json::json!({
            "schema_version": 1,
            "incident_id": inc_id,
            "kind": "boot_collect",
            "created_at_s": ts_s,
            "boot_id": bid,
            "prev_boot_id": null,
            "host": {
                "hostname": "node-sim-amd",
                "kernel": "6.8.0-sim",
                "arch": "x86_64",
                "lockdown": "none",
                "secure_boot": false
            },
            "verdict": {
                "priority": "P4",
                "category": "silent_hard_reset",
                "confidence": "low",
                "summary": format!("P4 silent_hard_reset on node-sim-amd board SIM-SER-6099 (#{})", idx + 1),
                "primary_evidence_ids": [],
                "secondary_evidence_ids": [],
                "conflicts": []
            },
            "bmc_clock": {
                "bmc_present": false,
                "bmc_clock_valid": false,
                "delta_s": null,
                "host_sample_s": null,
                "bmc_sample_s": null
            },
            "silent_reset_summary": null,
            "baseline_snapshot": {
                "hostname": "node-sim-amd",
                "board_serial": "SIM-SER-6099"
            },
            "correlations": [],
            "timeline": [],
            "events": [],
            "collectors_status": []
        });
        fs::write(
            dir.join("report.json"),
            serde_json::to_string_pretty(&rep).expect("serialize seeded report"),
        )
        .expect("write seeded report.json");

        if idx == 2 {
            let dmi = build_smbios_dmi_with_dimm(
                0x0011,
                65536,
                4800,
                5600,
                "DIMM_A1",
                "NODE 0 CHANNEL 0",
                "SimMem",
                "SIM-SER-6099",
                "PN-SIM-DDR5",
            );
            fs::write(dir.join("raw").join("smbios_dmi.bin"), dmi).expect("write smbios_dmi.bin");
        }
    }

    // Multi-boot blackbox.ring covering boot 3 and boot 4.
    let mut ring_frames = Vec::new();
    for i in 0..3u64 {
        let mut f = IngestFrameV1::new_telemetry(
            1 + i,
            seeded_meta[2].1,
            (10 + i) * 1_000_000_000,
            (1_796_525_990 + i as i64) * 1_000_000_000,
        );
        f.provider_kind = PROVIDER_NATIVE;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_cpu_temp_max_mc(Some(68_000));
        ring_frames.push(f);
    }
    for i in 0..3u64 {
        let mut f = IngestFrameV1::new_telemetry(
            4 + i,
            boot4,
            (20 + i) * 1_000_000_000,
            (1_796_529_590 + i as i64) * 1_000_000_000,
        );
        f.provider_kind = PROVIDER_NATIVE;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_cpu_temp_max_mc(Some(71_000));
        ring_frames.push(f);
    }
    env.write_ring(&ring_frames, 32);
    let expected_ring_bytes =
        fs::read(env.state_dir.join("blackbox.ring")).expect("read original blackbox.ring");

    // Configure [remote_udp] psk_file with unique secret sentinel.
    const PSK_SENTINEL: &str = "SUPER-SECRET-PSK-E2E60-DO-NOT-LEAK";
    let psk_path = env.root.join("e2e60_remote.psk");
    write_test_psk_file(&psk_path, PSK_SENTINEL.as_bytes());
    let mut cfg_text = fs::read_to_string(&env.config_path).expect("read hwbox.toml");
    cfg_text.push_str(&format!(
        "\n[remote_udp]\n\
         enabled = true\n\
         targets = [\"192.0.2.10:51400\"]\n\
         psk_file = {}\n\
         hostname_override = \"node-sim-amd\"\n\
         send_every_n_frames = 1\n",
        toml_quote(&psk_path),
    ));
    fs::write(&env.config_path, cfg_text).expect("write hwbox.toml");

    let cfg = env.config_path.to_string_lossy().into_owned();
    let state = env.state_dir.to_string_lossy().into_owned();
    let out_tar = env.root.join("last3_full_ring.tar.gz");
    let out_tar_str = out_tar.to_string_lossy().into_owned();

    let bundle_out = env.run_hwbox(&[
        "bundle",
        "--last",
        "3",
        "--full-ring",
        "--redact",
        "--no-collect",
        "-o",
        &out_tar_str,
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(
        bundle_out.status.success(),
        "hwbox bundle --last 3 --full-ring --redact --no-collect failed: {}",
        String::from_utf8_lossy(&bundle_out.stderr)
    );

    let raw_gz = fs::read(&out_tar).expect("read bundle tar.gz");
    assert!(
        !raw_gz
            .windows(PSK_SENTINEL.len())
            .any(|w| w == PSK_SENTINEL.as_bytes()),
        "raw tar.gz leaked PSK sentinel"
    );

    let mut archive = tar::Archive::new(GzDecoder::new(raw_gz.as_slice()));
    let mut top_dir: Option<String> = None;
    let mut saw_index_txt = false;
    let mut saw_index_json = false;
    let mut saw_full_ring = false;
    let mut saw_boots_txt = false;
    let mut saw_doctor_json = false;
    let mut saw_api_status = false;
    let mut sub_summaries = std::collections::BTreeSet::new();
    let mut sub_reports = std::collections::BTreeSet::new();

    for entry_res in archive.entries().expect("tar entries") {
        let mut entry = entry_res.expect("tar entry");
        let path_str = entry
            .path()
            .expect("entry path")
            .to_string_lossy()
            .replace('\\', "/");
        let (root_seg, rel_path) = path_str
            .split_once('/')
            .unwrap_or_else(|| panic!("expected top-level dir in entry path: {path_str}"));
        assert!(
            root_seg.starts_with("hwbox-bundle-last3-"),
            "top dir must match hwbox-bundle-last3-*, got {root_seg}"
        );
        if let Some(ref prev_root) = top_dir {
            assert_eq!(prev_root, root_seg, "inconsistent archive root dir");
        } else {
            top_dir = Some(root_seg.to_string());
        }

        assert!(
            !path_str.contains(seeded_meta[0].0),
            "oldest incident {} must NOT appear in --last 3 bundle: {path_str}",
            seeded_meta[0].0
        );
        assert!(
            !path_str.ends_with("smbios_dmi.bin"),
            "raw binary smbios_dmi.bin must be omitted under --redact"
        );

        let mut content = Vec::new();
        entry.read_to_end(&mut content).expect("read entry bytes");

        assert!(
            !path_str.contains(PSK_SENTINEL)
                && !content
                    .windows(PSK_SENTINEL.len())
                    .any(|w| w == PSK_SENTINEL.as_bytes()),
            "PSK sentinel leaked into {path_str}"
        );

        if !rel_path.ends_with(".ring") {
            let txt = String::from_utf8_lossy(&content);
            for leak in ["node-sim-amd", "SIM-SER-6099"] {
                assert!(
                    !txt.contains(leak),
                    "sensitive value '{leak}' leaked into {path_str}:\n{txt}"
                );
            }
        }

        match rel_path {
            "INDEX.txt" => {
                saw_index_txt = true;
                let txt = String::from_utf8_lossy(&content);
                assert!(txt.contains(seeded_meta[3].0));
                assert!(txt.contains(seeded_meta[2].0));
                assert!(txt.contains(seeded_meta[1].0));
                assert!(!txt.contains(seeded_meta[0].0));
            }
            "index.json" => {
                saw_index_json = true;
                let idx: BundleIndexV1 =
                    serde_json::from_slice(&content).expect("parse BundleIndexV1");
                assert_eq!(idx.schema_version, BUNDLE_INDEX_SCHEMA_VERSION);
                assert_eq!(idx.mode, "multi_incident");
                assert_eq!(idx.incident_count, 3);
                assert!(idx.full_ring_included);
                assert!(idx.redacted);
                assert_eq!(idx.host_hostname, "REDACTED-HOST");
                let ids: Vec<&str> = idx
                    .incidents
                    .iter()
                    .map(|e| e.incident_id.as_str())
                    .collect();
                assert_eq!(
                    ids,
                    vec![seeded_meta[3].0, seeded_meta[2].0, seeded_meta[1].0],
                    "index.json incidents must be exact 3 newest in reverse chronological order"
                );
            }
            "raw/blackbox_full.ring" => {
                saw_full_ring = true;
                assert_eq!(
                    content, expected_ring_bytes,
                    "raw/blackbox_full.ring must match exact bytes of blackbox.ring"
                );
            }
            "raw/blackbox_boots.txt" => {
                saw_boots_txt = true;
                let txt = String::from_utf8_lossy(&content);
                assert!(
                    txt.contains("2 boot(s)"),
                    "expected 2 boots in boots.txt:\n{txt}"
                );
            }
            "doctor.json" => {
                saw_doctor_json = true;
                let txt = String::from_utf8_lossy(&content);
                assert!(
                    !txt.contains("PSK loaded"),
                    "bundle doctor.json must not open/read psk_file"
                );
            }
            "api_status.json" => {
                saw_api_status = true;
            }
            _ => {
                for id in [seeded_meta[3].0, seeded_meta[2].0, seeded_meta[1].0] {
                    if rel_path == format!("incidents/{id}/SUMMARY.txt") {
                        sub_summaries.insert(id.to_string());
                    } else if rel_path == format!("incidents/{id}/report.json") {
                        sub_reports.insert(id.to_string());
                    }
                }
            }
        }
    }

    assert!(saw_index_txt, "missing INDEX.txt");
    assert!(saw_index_json, "missing index.json");
    assert!(saw_full_ring, "missing raw/blackbox_full.ring");
    assert!(saw_boots_txt, "missing raw/blackbox_boots.txt");
    assert!(saw_doctor_json, "missing doctor.json");
    assert!(saw_api_status, "missing api_status.json");
    assert_eq!(
        sub_summaries.len(),
        3,
        "expected 3 sub-incident SUMMARY.txt"
    );
    assert_eq!(sub_reports.len(), 3, "expected 3 sub-incident report.json");

    // Invalid bounds (--last 0, --last 11) and mutually exclusive (--last 2 --live) must fail.
    for bad_args in [
        vec![
            "bundle",
            "--last",
            "0",
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ],
        vec![
            "bundle",
            "--last",
            "11",
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ],
        vec![
            "bundle",
            "--last",
            "2",
            "--live",
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ],
    ] {
        let bad = env.run_hwbox(&bad_args);
        assert!(
            !bad.status.success(),
            "expected non-zero exit for invalid bundle args {bad_args:?}"
        );
    }
}

#[test]
fn e2e_61_bundle_live_snapshot_readonly_and_redacted() {
    use hwbox_proto::report::{LiveSnapshotV1, LIVE_SNAPSHOT_SCHEMA_VERSION};

    let env = TestEnv::new("61-v050-bundle-live-readonly");
    let prev_boot = "b6100001-0000-0000-0000-000000000001";
    let curr_boot = "b6100002-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-el7");
    env.write_sysfs("proc/uptime", b"7200.50 14400.00\n");

    // Pre-existing historical incident in incidents/ AND pre-existing kdump_ownership.json
    // with pinned historical mtime so any unexpected write/touch is caught immediately.
    write_seeded_history_incident(
        &env.state_dir,
        "20261205T120000Z-0001-b6100001",
        prev_boot,
        None,
        "P4",
        "silent_hard_reset",
        None,
        serde_json::json!([]),
        serde_json::json!([]),
    );
    let kdump_own_path = env.state_dir.join("kdump_ownership.json");
    let kdump_own_bytes = br#"{"entries":{"127.0.0.1-2026-12-05-10_00_00":{"boot_id":"b6100001-0000-0000-0000-000000000001","claimed_at_s":1796464800}}}"#;
    fs::write(&kdump_own_path, kdump_own_bytes).expect("write kdump_ownership.json");
    {
        let f = fs::OpenOptions::new()
            .write(true)
            .open(&kdump_own_path)
            .expect("open kdump_ownership.json");
        f.set_modified(UNIX_EPOCH + Duration::from_secs(1_700_610_000))
            .expect("set past mtime on kdump_ownership.json");
    }

    let incidents_before: Vec<String> = fs::read_dir(env.state_dir.join("incidents"))
        .expect("read incidents before")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let kdump_bytes_before = fs::read(&kdump_own_path).expect("read kdump_ownership before");
    let kdump_mtime_before = fs::metadata(&kdump_own_path)
        .expect("stat kdump_ownership before")
        .modified()
        .expect("mtime before");
    assert!(!env.state_dir.join("last_boot_id").exists());

    // Current-boot blackbox.ring frames.
    let mut ring_frames = Vec::new();
    for i in 0..3u64 {
        let mut f = IngestFrameV1::new_telemetry(
            1 + i,
            curr_boot,
            (50 + i) * 1_000_000_000,
            (1_796_550_000 + i as i64) * 1_000_000_000,
        );
        f.provider_kind = PROVIDER_NATIVE;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_cpu_temp_max_mc(Some(69_000));
        f.set_cpu_busy_bp(Some(6500));
        ring_frames.push(f);
    }
    env.write_ring(&ring_frames, 16);

    // SMBIOS DMI containing serial SIM-SER-6188 (harvested by --live for redaction).
    let dmi = build_smbios_dmi_with_dimm(
        0x0011,
        65536,
        4800,
        5600,
        "DIMM_A1",
        "NODE 0 CHANNEL 0",
        "SimMem",
        "SIM-SER-6188",
        "PN-SIM-DDR5",
    );
    env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);

    // Live kernel tail fixture (read_live_kmsg_tail) with multi-binary segfault storm + 1 MCE.
    let live_kmsg = "\
[  200.100000] node-sim-el7 worker_bin_a[4101]: segfault at 7f0000001234 ip 00007f0000401000 sp 00007fff12345600 error 4 in worker_bin_a[400000+10000] SIM-SER-6188\n\
[  201.200000] node-sim-el7 worker_bin_b[4102]: segfault at 7f0000005678 ip 00007f0000502000 sp 00007fff12345700 error 4 in worker_bin_b[500000+10000]\n\
[  202.300000] mce: [Hardware Error]: CPU 6: Machine Check Exception: 5 Bank 4: be00000000800400\n\
[  202.300010] mce: [Hardware Error]: PROCESSOR 0:906ea TIME 1796550001 SOCKET 0 APIC c microcode 2b\n";
    env.write_sysfs("hwbox_fixture/live_kmsg.log", live_kmsg.as_bytes());

    // [remote_udp] PSK sentinel that must NEVER be read or leaked.
    const PSK_SENTINEL: &str = "SUPER-SECRET-PSK-E2E61-DO-NOT-LEAK";
    let psk_path = env.root.join("e2e61_remote.psk");
    write_test_psk_file(&psk_path, PSK_SENTINEL.as_bytes());
    let mut cfg_text = fs::read_to_string(&env.config_path).expect("read hwbox.toml");
    cfg_text.push_str(&format!(
        "\n[remote_udp]\n\
         enabled = true\n\
         targets = [\"192.0.2.10:51400\"]\n\
         psk_file = {}\n\
         hostname_override = \"node-sim-el7\"\n\
         send_every_n_frames = 1\n",
        toml_quote(&psk_path),
    ));
    fs::write(&env.config_path, cfg_text).expect("write hwbox.toml");

    let cfg = env.config_path.to_string_lossy().into_owned();
    let state = env.state_dir.to_string_lossy().into_owned();
    let out_tar = env.root.join("live_snapshot.tar.gz");
    let out_tar_str = out_tar.to_string_lossy().into_owned();

    let live_out = env.run_hwbox(&[
        "bundle",
        "--live",
        "--redact",
        "-o",
        &out_tar_str,
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(
        live_out.status.success(),
        "hwbox bundle --live --redact failed: {}",
        String::from_utf8_lossy(&live_out.stderr)
    );

    let raw_gz = fs::read(&out_tar).expect("read live tar.gz");
    assert!(
        !raw_gz
            .windows(PSK_SENTINEL.len())
            .any(|w| w == PSK_SENTINEL.as_bytes()),
        "raw live tar.gz leaked PSK sentinel"
    );

    let mut archive = tar::Archive::new(GzDecoder::new(raw_gz.as_slice()));
    let mut top_dir: Option<String> = None;
    let mut saw_live_summary = false;
    let mut saw_live_report = false;
    let mut saw_live_kmsg = false;
    let mut saw_live_ring = false;
    let mut saw_doctor = false;
    let mut saw_api_status = false;

    for entry_res in archive.entries().expect("live tar entries") {
        let mut entry = entry_res.expect("live tar entry");
        let path_str = entry
            .path()
            .expect("entry path")
            .to_string_lossy()
            .replace('\\', "/");
        let (root_seg, rel_path) = path_str
            .split_once('/')
            .unwrap_or_else(|| panic!("expected top dir in live tar entry: {path_str}"));
        assert!(
            root_seg.starts_with("hwbox-live-"),
            "top dir must match hwbox-live-*, got {root_seg}"
        );
        if let Some(ref prev) = top_dir {
            assert_eq!(prev, root_seg);
        } else {
            top_dir = Some(root_seg.to_string());
        }

        let mut content = Vec::new();
        entry.read_to_end(&mut content).expect("read entry bytes");

        assert!(
            !path_str.contains(PSK_SENTINEL)
                && !content
                    .windows(PSK_SENTINEL.len())
                    .any(|w| w == PSK_SENTINEL.as_bytes()),
            "PSK sentinel leaked into live bundle entry {path_str}"
        );

        if !rel_path.ends_with(".ring") {
            let txt = String::from_utf8_lossy(&content);
            for leak in ["node-sim-el7", "SIM-SER-6188"] {
                assert!(
                    !txt.contains(leak),
                    "sensitive value '{leak}' leaked into live bundle entry {path_str}:\n{txt}"
                );
            }
        }

        match rel_path {
            "LIVE_SUMMARY.txt" => {
                saw_live_summary = true;
                let txt = String::from_utf8_lossy(&content);
                assert!(txt.contains("Userspace Crashes:"));
                assert!(txt.contains("[SUSPECTED_HW_SDC: multi_binary_crash_storm]"));
            }
            "live_report.json" => {
                saw_live_report = true;
                let snap: LiveSnapshotV1 =
                    serde_json::from_slice(&content).expect("parse LiveSnapshotV1");
                assert_eq!(snap.schema_version, LIVE_SNAPSHOT_SCHEMA_VERSION);
                assert_eq!(snap.host.hostname, "REDACTED-HOST");
                let uc = snap
                    .userspace_crashes
                    .as_ref()
                    .expect("expected userspace_crashes in live_report.json");
                assert!(uc.suspected_hw_storm);
                assert_eq!(uc.storm_reason.as_deref(), Some("multi_binary_crash_storm"));
                assert_eq!(
                    snap.mca_faults.len(),
                    1,
                    "expected 1 parsed MCE in live snapshot"
                );
                assert!(snap.blackbox_tail.is_some());
            }
            "raw/live_kernel_tail.log" => {
                saw_live_kmsg = true;
            }
            "raw/blackbox_live_tail.ring" => {
                saw_live_ring = true;
                assert!(!content.is_empty());
            }
            "doctor.json" => {
                saw_doctor = true;
                let txt = String::from_utf8_lossy(&content);
                assert!(!txt.contains("PSK loaded"));
            }
            "api_status.json" => {
                saw_api_status = true;
            }
            _ => {}
        }
    }

    assert!(saw_live_summary, "missing LIVE_SUMMARY.txt");
    assert!(saw_live_report, "missing live_report.json");
    assert!(saw_live_kmsg, "missing raw/live_kernel_tail.log");
    assert!(saw_live_ring, "missing raw/blackbox_live_tail.ring");
    assert!(saw_doctor, "missing doctor.json");
    assert!(saw_api_status, "missing api_status.json");

    // STRICT READ-ONLY INVARIANT: incidents/, kdump_ownership.json, and last_boot_id unchanged!
    let mut incidents_after: Vec<String> = fs::read_dir(env.state_dir.join("incidents"))
        .expect("read incidents after")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let mut incidents_before_sorted = incidents_before;
    incidents_before_sorted.sort();
    incidents_after.sort();
    assert_eq!(
        incidents_after, incidents_before_sorted,
        "bundle --live must NEVER modify incidents/"
    );
    let kdump_bytes_after = fs::read(&kdump_own_path).expect("read kdump_ownership after");
    let kdump_mtime_after = fs::metadata(&kdump_own_path)
        .expect("stat kdump_ownership after")
        .modified()
        .expect("mtime after");
    assert_eq!(
        kdump_bytes_after, kdump_bytes_before,
        "bundle --live must NEVER modify kdump_ownership.json bytes"
    );
    assert_eq!(
        kdump_mtime_after, kdump_mtime_before,
        "bundle --live must NEVER touch kdump_ownership.json mtime"
    );
    assert!(
        !env.state_dir.join("last_boot_id").exists(),
        "bundle --live must NEVER create last_boot_id"
    );
}

#[test]
fn e2e_62_userspace_crash_storm_vs_single_app_null_bug() {
    // Case A: Multi-binary crash storm + OC posture + silent_hard_reset ->
    // `suspected_hw_storm == true`, `storm_reason == "multi_binary_crash_storm"`,
    // attribution evidence `oc_userspace_crash_storm` (+20), primary `hardware_oc_suspected`,
    // and `hwbox triage` renders `Userspace Crashes:` + `[SUSPECTED_HW_SDC:`.
    {
        let env = TestEnv::new("62a-v050-userspace-crash-storm");
        let prev_boot = "b6200001-0000-0000-0000-000000000001";
        let curr_boot = "b6200002-0000-0000-0000-000000000002";
        env.write_base_host(curr_boot, "node-sim-amd");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        // OC posture via SMBIOS mem_configured (5600) > mem_rated (4800).
        let dmi = build_smbios_dmi_with_dimm(
            0x0011,
            65536,
            4800,
            5600,
            "DIMM_A1",
            "NODE 0 CHANNEL 0",
            "SimMem",
            "SN-SIM-6201",
            "PN-SIM-DDR5",
        );
        env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);

        // Previous boot telemetry ring without shutdown marker -> P4 silent_hard_reset.
        let mut frames = Vec::new();
        for i in 0..4u64 {
            let mut f = IngestFrameV1::new_telemetry(
                1 + i,
                prev_boot,
                (100 + i) * 1_000_000_000,
                (1_796_620_000 + i as i64) * 1_000_000_000,
            );
            f.provider_kind = PROVIDER_NATIVE;
            f.provider_state = PROVIDER_STATE_OK;
            f.set_cpu_temp_max_mc(Some(74_000));
            f.set_pkg_power_mw(Some(290_000));
            frames.push(f);
        }
        env.write_ring(&frames, 16);

        let storm_log = "\
[  301.100000] node-sim-amd kernel: worker_bin_a[1001]: segfault at 7f0012345678 ip 00007f0000401200 sp 00007fff12345600 error 4 in worker_bin_a[400000+10000]\n\
[  302.200000] node-sim-amd kernel: worker_bin_b[1002]: segfault at 7f0098765432 ip 00007f0000501200 sp 00007fff98765400 error 4 in worker_bin_b[500000+10000]\n\
[  303.300000] node-sim-amd kernel: traps: worker_bin_a[1003] trap invalid opcode ip:401234 sp:7fff12345500 error:0 in worker_bin_a[400000+10000]\n\
[  304.400000] node-sim-amd kernel: traps: worker_bin_b[1004] trap invalid opcode ip:501234 sp:7fff98765300 error:0 in worker_bin_b[500000+10000]\n";
        env.write_sysfs("var/log/journal_prev.log", storm_log.as_bytes());

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        assert_eq!(report["verdict"]["priority"], "P4");
        assert_eq!(report["verdict"]["category"], "silent_hard_reset");

        let uc = &report["userspace_crashes"];
        assert!(
            uc.is_object(),
            "expected userspace_crashes object: {report}"
        );
        assert_eq!(uc["total_crashes"], 4);
        assert_eq!(uc["suspected_hw_storm"], true);
        assert_eq!(uc["storm_reason"], "multi_binary_crash_storm");

        assert_eq!(report["attribution"]["primary"], "hardware_oc_suspected");
        let evidence = report["attribution"]["evidence"]
            .as_array()
            .expect("attribution.evidence array");
        assert!(
            evidence.iter().any(|e| {
                e["code"] == "oc_userspace_crash_storm"
                    && e["target"] == "hardware_oc_suspected"
                    && e["delta"] == 20
            }),
            "expected oc_userspace_crash_storm (+20) in attribution.evidence: {evidence:?}"
        );

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();
        let triage = env.run_hwbox(&["triage", "--config", &cfg, "--state-dir", &state]);
        assert!(
            triage.status.success(),
            "hwbox triage failed: {}",
            String::from_utf8_lossy(&triage.stderr)
        );
        let triage_txt = String::from_utf8_lossy(&triage.stdout);
        assert!(
            triage_txt.contains("Userspace Crashes:"),
            "expected 'Userspace Crashes:' in triage stdout:\n{triage_txt}"
        );
        assert!(
            triage_txt.contains("[SUSPECTED_HW_SDC: multi_binary_crash_storm]"),
            "expected '[SUSPECTED_HW_SDC: multi_binary_crash_storm]' in triage stdout:\n{triage_txt}"
        );
    }

    // Case B: Single-app NULL pointer deref anti-FP -> `total_crashes == 5`,
    // `pointer_anomaly_count == 0`, `suspected_hw_storm == false`, zero storm attribution evidence.
    {
        let env = TestEnv::new("62b-v050-single-app-null-antifp");
        let prev_boot = "b6200003-0000-0000-0000-000000000003";
        let curr_boot = "b6200004-0000-0000-0000-000000000004";
        env.write_base_host(curr_boot, "node-sim-amd");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let mut null_log = String::new();
        for i in 0..5u32 {
            null_log.push_str(&format!(
                "[  40{i}.100000] node-sim-amd kernel: app_sim[{}]: segfault at 0000000000000018 ip 0000000000401122 sp 00007fff12345600 error 4 in app_sim[400000+10000]\n",
                2001 + i
            ));
        }
        env.write_sysfs("var/log/journal_prev.log", null_log.as_bytes());

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let uc = &report["userspace_crashes"];
        assert!(
            uc.is_object(),
            "expected userspace_crashes object: {report}"
        );
        assert_eq!(uc["total_crashes"], 5);
        assert_eq!(uc["sigsegv_count"], 5);
        assert_eq!(uc["pointer_anomaly_count"], 0);
        assert_eq!(
            uc["suspected_hw_storm"], false,
            "single-app NULL deref must NEVER be flagged as hardware storm: {uc}"
        );
        assert!(
            uc.get("storm_reason").is_none() || uc["storm_reason"].is_null(),
            "single-app NULL deref must have null storm_reason: {uc}"
        );

        let evidence = report["attribution"]["evidence"]
            .as_array()
            .expect("attribution.evidence array");
        assert!(
            !evidence.iter().any(|e| {
                e["code"] == "oc_userspace_crash_storm"
                    || e["code"] == "stock_userspace_crash_storm"
            }),
            "single-app NULL deref must NOT emit userspace crash storm evidence: {evidence:?}"
        );
    }
}

#[test]
fn e2e_63_kernel_gpf_and_invalid_opcode_sdc_excludes_ud2_bug() {
    // Case A: Core-kernel non-canonical GPF with non-canonical RAX -> SDC `non_canonical_gpf_core_kernel`.
    {
        let env = TestEnv::new("63a-v050-core-gpf-sdc");
        let prev_boot = "b6300001-0000-0000-0000-000000000001";
        let curr_boot = "b6300002-0000-0000-0000-000000000002";
        env.write_base_host(curr_boot, "node-sim-amd");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let gpf_log = "\
[12345.100000] general protection fault: 0000 [#1] SMP
[12345.100010] CPU: 4 PID: 2100 Comm: worker_bin_a Not tainted 6.8.0-sim
[12345.100020] RIP: 0010:__schedule+0x120/0x540
[12345.100030] RSP: 0018:ffffa0431e033c60 EFLAGS: 00010202
[12345.100040] RAX: 0000800012345678 RBX: ffffa0431e033d00 RCX: 0000000000000000
[12345.100050] Call Trace:
[12345.100060]  <TASK>
[12345.100070]  schedule+0x44/0xb0
[12345.100080]  do_syscall_64+0x5c/0x90
[12345.100090]  </TASK>
[12345.100100] Kernel panic - not syncing: Fatal exception
";
        env.write_sysfs("var/log/journal_prev_kernel_err.log", gpf_log.as_bytes());

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let sw_list = report["software_faults"]
            .as_array()
            .expect("software_faults array");
        assert_eq!(sw_list.len(), 1);
        assert!(sw_list[0]["culprit_module"].is_null());
        assert_eq!(sw_list[0]["suspected_hw_corruption"], true);
        assert_eq!(
            sw_list[0]["hw_corruption_reason"],
            "non_canonical_gpf_core_kernel"
        );
    }

    // Case B: Isolated core-kernel `invalid opcode: 0000` (no BUG/WARNING/cut here) ->
    // SDC `invalid_opcode_core_kernel`.
    {
        let env = TestEnv::new("63b-v050-invalid-opcode-sdc");
        let prev_boot = "b6300003-0000-0000-0000-000000000003";
        let curr_boot = "b6300004-0000-0000-0000-000000000004";
        env.write_base_host(curr_boot, "node-sim-amd");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let invop_log = "\
[12400.100000] invalid opcode: 0000 [#1] SMP NOPTI
[12400.100010] CPU: 7 PID: 3101 Comm: worker_bin_b Not tainted 6.8.0-sim
[12400.100020] RIP: 0010:finish_task_switch+0x94/0x290
[12400.100030] RSP: 0018:ffffa0431e033c60 EFLAGS: 00010246
[12400.100040] Call Trace:
[12400.100050]  <TASK>
[12400.100060]  __schedule+0x2a0/0x540
[12400.100070]  schedule+0x44/0xb0
[12400.100080]  </TASK>
[12400.100090] Kernel panic - not syncing: Fatal exception
";
        env.write_sysfs("var/log/journal_prev_kernel_err.log", invop_log.as_bytes());

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let sw_list = report["software_faults"]
            .as_array()
            .expect("software_faults array");
        assert_eq!(sw_list.len(), 1);
        assert!(sw_list[0]["culprit_module"].is_null());
        assert_eq!(sw_list[0]["suspected_hw_corruption"], true);
        assert_eq!(
            sw_list[0]["hw_corruption_reason"],
            "invalid_opcode_core_kernel"
        );
    }

    // Case C: `BUG()`/`UD2` and `cut here`/`WARNING` assertion anti-FP guards ->
    // `suspected_hw_corruption == false`, `hw_corruption_reason` null/None,
    // `attribution.primary == "software_kernel"` with `confidence == "high"`.
    let assertion_cases = [
        (
            "63c1-v050-bug-ud2-exclusion",
            "\
[12500.100000] ------------[ cut here ]------------
[12500.100010] kernel BUG at mm/page_alloc.c:1234!
[12500.100020] invalid opcode: 0000 [#1] SMP NOPTI
[12500.100030] CPU: 2 PID: 4102 Comm: app_sim Not tainted 6.8.0-sim
[12500.100040] RIP: 0010:__free_pages_ok+0x120/0x300
[12500.100050] RSP: 0018:ffffa0431e033c60 EFLAGS: 00010246
[12500.100060] Call Trace:
[12500.100070]  <TASK>
[12500.100080]  free_unref_page+0x80/0x110
[12500.100090]  </TASK>
[12500.100100] Kernel panic - not syncing: Fatal exception
",
        ),
        (
            "63c2-v050-cut-here-ud2-context-exclusion",
            "\
[12600.100000] ------------[ cut here ]------------
[12600.100010] WARNING: CPU: 2 PID: 4103 at mm/page_alloc.c:1234
[12600.100020] invalid opcode: 0000 [#1] SMP NOPTI
[12600.100030] CPU: 2 PID: 4103 Comm: app_sim Not tainted 6.8.0-sim
[12600.100040] RIP: 0010:__free_pages_ok+0x120/0x300
[12600.100050] RSP: 0018:ffffa0431e033c60 EFLAGS: 00010246
[12600.100060] Call Trace:
[12600.100070]  <TASK>
[12600.100080]  free_unref_page+0x80/0x110
[12600.100090]  </TASK>
[12600.100100] Kernel panic - not syncing: Fatal exception
",
        ),
    ];

    for (idx, (tag, log)) in assertion_cases.iter().enumerate() {
        let env = TestEnv::new(tag);
        let prev_boot = format!("b630001{idx}-0000-0000-0000-000000000001");
        let curr_boot = format!("b630001{idx}-0000-0000-0000-000000000002");
        env.write_base_host(&curr_boot, "node-sim-amd");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");
        env.write_sysfs("var/log/journal_prev_kernel_err.log", log.as_bytes());

        env.run_collect();
        let (_inc_dir, report) = env.load_latest_report();
        let sw_list = report["software_faults"]
            .as_array()
            .expect("software_faults array");
        assert_eq!(
            sw_list.len(),
            1,
            "expected 1 software_fault record for {tag}: {sw_list:?}"
        );
        let sw = &sw_list[0];
        let is_sdc = sw
            .get("suspected_hw_corruption")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        assert!(
            !is_sdc,
            "BUG()/UD2 assertion must NEVER trigger suspected_hw_corruption ({tag}): {sw}"
        );
        assert!(
            sw.get("hw_corruption_reason").is_none() || sw["hw_corruption_reason"].is_null(),
            "BUG()/UD2 assertion must have null hw_corruption_reason ({tag}): {sw}"
        );
        assert_eq!(report["attribution"]["primary"], "software_kernel");
        assert_eq!(report["attribution"]["confidence"], "high");
    }
}

#[test]
fn e2e_64_analyze_ring_idle_poll_parity_and_offline_isolation() {
    let env = TestEnv::new("64-v050-analyze-ring-idle-poll");
    let boot = "b6400001-0000-0000-0000-000000000001";
    env.write_base_host(boot, "node-sim-el7");
    env.write_sysfs("proc/cmdline", b"BOOT_IMAGE=/vmlinuz ro idle=poll\n");

    // 6 frames with cpu_busy_pct ~ 100% and NO pkg_power_w -> steady_high_load without idle=poll,
    // downgraded to normal under idle=poll.
    let mut frames = Vec::new();
    for i in 0..6u64 {
        let mut f = IngestFrameV1::new_telemetry(
            1 + i,
            boot,
            (100 + i) * 1_000_000_000,
            (1_796_640_000 + i as i64) * 1_000_000_000,
        );
        f.provider_kind = PROVIDER_NATIVE;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_cpu_temp_max_mc(Some(58_000));
        f.set_cpu_busy_bp(Some(10_000));
        frames.push(f);
    }
    env.write_ring(&frames, 32);

    let local_ring = env.state_dir.join("blackbox.ring");
    let offline_ring = env.root.join("offline_copy.ring");
    fs::copy(&local_ring, &offline_ring).expect("copy offline ring");

    let cfg = env.config_path.to_string_lossy().into_owned();
    let state = env.state_dir.to_string_lossy().into_owned();
    let local_str = local_ring.to_string_lossy().into_owned();
    let offline_str = offline_ring.to_string_lossy().into_owned();

    // Subtest 1: Offline copy WITH `--idle-poll --json` -> `normal` & `idle_poll_applied == true`.
    let s1 = env.run_hwbox(&[
        "analyze",
        "--ring",
        &offline_str,
        "--idle-poll",
        "--json",
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(
        s1.status.success(),
        "subtest 1 failed: {}",
        String::from_utf8_lossy(&s1.stderr)
    );
    let v1: Value = serde_json::from_slice(&s1.stdout).expect("parse subtest 1");
    assert_eq!(v1["blackbox_tail_summary"]["load_waveform"], "normal");
    assert_eq!(v1["idle_poll_applied"], true);
    assert!(
        !v1.get("host_cmdline_idle_poll_applied")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "explicit --idle-poll should not mark host_cmdline_idle_poll_applied: {v1}"
    );

    // Subtest 2: Offline copy WITHOUT `--idle-poll` -> host /proc/cmdline NOT misapplied!
    let s2 = env.run_hwbox(&[
        "analyze",
        "--ring",
        &offline_str,
        "--json",
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(
        s2.status.success(),
        "subtest 2 failed: {}",
        String::from_utf8_lossy(&s2.stderr)
    );
    let v2: Value = serde_json::from_slice(&s2.stdout).expect("parse subtest 2");
    assert_eq!(
        v2["blackbox_tail_summary"]["load_waveform"],
        "steady_high_load"
    );
    assert!(
        !v2.get("idle_poll_applied")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "offline ring without --idle-poll must not apply idle_poll: {v2}"
    );
    assert!(
        !v2.get("host_cmdline_idle_poll_applied")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "offline ring must not inherit host /proc/cmdline idle=poll: {v2}"
    );

    // Subtest 3: Local `<state_dir>/blackbox.ring` WITHOUT flags -> host /proc/cmdline auto-applied!
    let s3_json = env.run_hwbox(&[
        "analyze",
        "--ring",
        &local_str,
        "--json",
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(
        s3_json.status.success(),
        "subtest 3 json failed: {}",
        String::from_utf8_lossy(&s3_json.stderr)
    );
    let v3: Value = serde_json::from_slice(&s3_json.stdout).expect("parse subtest 3");
    assert_eq!(v3["blackbox_tail_summary"]["load_waveform"], "normal");
    assert_eq!(v3["idle_poll_applied"], true);
    assert_eq!(v3["host_cmdline_idle_poll_applied"], true);

    let s3_txt = env.run_hwbox(&[
        "analyze",
        "--ring",
        &local_str,
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(s3_txt.status.success());
    let txt3 = String::from_utf8_lossy(&s3_txt.stdout);
    assert!(
        txt3.contains("(host /proc/cmdline idle=poll applied)"),
        "expected '(host /proc/cmdline idle=poll applied)' in text analyze output:\n{txt3}"
    );

    // Subtest 4: Local `<state_dir>/blackbox.ring` WITH `--no-host-cmdline --json` -> `steady_high_load`.
    let s4 = env.run_hwbox(&[
        "analyze",
        "--ring",
        &local_str,
        "--no-host-cmdline",
        "--json",
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(
        s4.status.success(),
        "subtest 4 failed: {}",
        String::from_utf8_lossy(&s4.stderr)
    );
    let v4: Value = serde_json::from_slice(&s4.stdout).expect("parse subtest 4");
    assert_eq!(
        v4["blackbox_tail_summary"]["load_waveform"],
        "steady_high_load"
    );
    assert!(
        !v4.get("idle_poll_applied")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "--no-host-cmdline must suppress idle_poll_applied: {v4}"
    );
}

#[test]
fn e2e_65_el7_systemd_clean_units_and_doctor_unit_check() {
    let root = repo_root();

    // 1. Verify main EL7-clean unit files contain NONE of the systemd >= 232 directives.
    let forbidden_main_directives = [
        "MemoryMax",
        "ProtectSystem=strict",
        "StateDirectory",
        "RuntimeDirectoryPreserve",
        "ReadWritePaths",
    ];
    for unit_rel in [
        "deploy/hwbox-watch.service",
        "deploy/hwbox-collect.service",
        "deploy/hwbox-receiver.service",
    ] {
        let content = fs::read_to_string(root.join(unit_rel))
            .unwrap_or_else(|e| panic!("failed to read {unit_rel}: {e}"));
        for directive in &forbidden_main_directives {
            assert!(
                !content.contains(directive),
                "EL7-clean main unit {unit_rel} MUST NOT contain systemd>=232 directive '{directive}'"
            );
        }
    }

    // 2. Verify systemd drop-in hardening/EL7 configs and preset file.
    let hardening = fs::read_to_string(root.join("deploy/systemd/hwbox-watch.hardening.conf"))
        .expect("read hwbox-watch.hardening.conf");
    for required in [
        "MemoryMax=",
        "ProtectSystem=strict",
        "StateDirectory=",
        "RuntimeDirectoryPreserve=",
        "ReadWritePaths=",
    ] {
        assert!(
            hardening.contains(required),
            "hwbox-watch.hardening.conf missing '{required}':\n{hardening}"
        );
    }

    let el7_conf = fs::read_to_string(root.join("deploy/systemd/hwbox-watch.el7.conf"))
        .expect("read hwbox-watch.el7.conf");
    assert!(
        el7_conf.contains("MemoryLimit="),
        "hwbox-watch.el7.conf missing 'MemoryLimit=':\n{el7_conf}"
    );

    let preset = fs::read_to_string(root.join("deploy/systemd/85-hwbox.preset"))
        .expect("read 85-hwbox.preset");
    for line in [
        "enable hwbox-watch.service",
        "enable hwbox-collect.service",
        "disable hwbox-receiver.service",
    ] {
        assert!(
            preset.contains(line),
            "85-hwbox.preset missing '{line}':\n{preset}"
        );
    }

    // 3. Test `hwbox doctor --json` pure-Rust `systemd_units` state transitions + `native-linux` detail.
    let env = TestEnv::new("65-v050-doctor-systemd-units");
    env.write_base_host("b6500001-0000-0000-0000-000000000001", "node-sim-el7");
    env.write_sysfs("sys/class/hwmon/hwmon0/name", b"k10temp\n");
    env.write_sysfs("sys/class/hwmon/hwmon0/temp1_label", b"Tctl\n");
    env.write_sysfs("sys/class/hwmon/hwmon0/temp1_input", b"65000\n");
    env.write_sysfs(
        "sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
        b"3600000\n",
    );

    let cfg = env.config_path.to_string_lossy().into_owned();
    let state = env.state_dir.to_string_lossy().into_owned();

    // Stage 1: No systemd unit file installed -> status == "info", native-linux reports sensors + backfill=enabled.
    let doc1 = env.run_hwbox(&["doctor", "--json", "--config", &cfg, "--state-dir", &state]);
    assert!(
        doc1.status.success(),
        "doctor stage 1 failed: {}",
        String::from_utf8_lossy(&doc1.stderr)
    );
    let v1: Value = serde_json::from_slice(&doc1.stdout).expect("parse doctor stage 1");
    let check1 = v1["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["name"] == "systemd_units")
        .expect("missing systemd_units check");
    assert_eq!(check1["status"], "info");

    let native_prov = v1["providers"]
        .as_array()
        .expect("providers array")
        .iter()
        .find(|p| p["name"] == "native-linux")
        .expect("missing native-linux provider");
    let native_detail = native_prov["detail"].as_str().expect("native-linux detail");
    assert!(
        native_detail.contains("hwmon_temp=k10temp"),
        "expected detected k10temp sensor in native-linux detail: {native_detail}"
    );
    assert!(
        native_detail.contains("cpufreq=ok"),
        "expected cpufreq=ok in native-linux detail: {native_detail}"
    );
    assert!(
        native_detail.contains("backfill_from_native_linux=enabled"),
        "expected backfill_from_native_linux=enabled in native-linux detail: {native_detail}"
    );

    // Stage 2: Unit file installed without multi-user.target.wants -> status == "warn" + `systemctl enable`.
    env.write_sysfs(
        "usr/lib/systemd/system/hwbox-watch.service",
        b"[Unit]\nDescription=hwbox watch\n",
    );
    let doc2_json = env.run_hwbox(&["doctor", "--json", "--config", &cfg, "--state-dir", &state]);
    assert!(doc2_json.status.success());
    let v2: Value = serde_json::from_slice(&doc2_json.stdout).expect("parse doctor stage 2");
    let check2 = v2["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["name"] == "systemd_units")
        .expect("missing systemd_units check stage 2");
    assert_eq!(check2["status"], "warn");
    assert!(
        check2["hint"]
            .as_str()
            .unwrap_or_default()
            .contains("systemctl enable"),
        "expected 'systemctl enable' hint in doctor stage 2: {check2}"
    );

    let doc2_txt = env.run_hwbox(&["doctor", "--config", &cfg, "--state-dir", &state]);
    assert!(doc2_txt.status.success());
    let txt2 = String::from_utf8_lossy(&doc2_txt.stdout);
    assert!(
        txt2.contains("systemd_units") && txt2.contains("systemctl enable"),
        "expected systemd_units warning and 'systemctl enable' in human doctor output:\n{txt2}"
    );

    // Stage 3: Both watch & collect enabled in multi-user.target.wants -> status == "ok".
    env.write_sysfs(
        "etc/systemd/system/multi-user.target.wants/hwbox-watch.service",
        b"[Unit]\n",
    );
    env.write_sysfs(
        "etc/systemd/system/multi-user.target.wants/hwbox-collect.service",
        b"[Unit]\n",
    );
    let doc3 = env.run_hwbox(&["doctor", "--json", "--config", &cfg, "--state-dir", &state]);
    assert!(doc3.status.success());
    let v3: Value = serde_json::from_slice(&doc3.stdout).expect("parse doctor stage 3");
    let check3 = v3["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["name"] == "systemd_units")
        .expect("missing systemd_units check stage 3");
    assert_eq!(check3["status"], "ok");
}

#[test]
fn e2e_66_v050_schema_and_backward_compat_v041_v040_v033() {
    use hwbox_proto::report::{
        BundleIndexV1, LiveSnapshotV1, BUNDLE_INDEX_SCHEMA_VERSION, LIVE_SNAPSHOT_SCHEMA_VERSION,
    };

    // 1. Generate live v0.5.0 report (with userspace_crashes), index.json (`bundle --last 1`),
    //    and live_report.json (`bundle --live`) -> verify serde roundtrips + Draft-07 schema.
    {
        let env = TestEnv::new("66-v050-live-schema-and-bundle-types");
        let prev_boot = "b6600001-0000-0000-0000-000000000001";
        let curr_boot = "b6600002-0000-0000-0000-000000000002";
        env.write_base_host(curr_boot, "node-sim-amd");
        env.write_sysfs("proc/uptime", b"3600.00 7200.00\n");
        env.write_sysfs("proc/cmdline", b"BOOT_IMAGE=/vmlinuz ro idle=poll\n");
        fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
            .expect("write last_boot_id");

        let dmi = build_smbios_dmi_with_dimm(
            0x0011,
            65536,
            4800,
            5600,
            "DIMM_A1",
            "NODE 0 CHANNEL 0",
            "SimMem",
            "SN-SIM-6601",
            "PN-SIM-DDR5",
        );
        env.write_sysfs("sys/firmware/dmi/tables/DMI", &dmi);

        let crash_log = "\
[  500.100000] node-sim-amd kernel: worker_bin_a[5101]: segfault at 7f0011112222 ip 00007f0000401000 sp 00007fff12345600 error 4 in worker_bin_a[400000+10000]\n\
[  501.200000] node-sim-amd kernel: worker_bin_b[5102]: segfault at 7f0033334444 ip 00007f0000501000 sp 00007fff12345700 error 4 in worker_bin_b[500000+10000]\n";
        env.write_sysfs("var/log/journal_prev.log", crash_log.as_bytes());
        env.write_sysfs("hwbox_fixture/live_kmsg.log", crash_log.as_bytes());

        let mut f_cur = IngestFrameV1::new_telemetry(
            1,
            curr_boot,
            10_000_000_000,
            1_796_660_000_i64 * 1_000_000_000,
        );
        f_cur.provider_kind = PROVIDER_NATIVE;
        f_cur.provider_state = PROVIDER_STATE_OK;
        f_cur.set_cpu_temp_max_mc(Some(66_000));
        env.write_ring(&[f_cur], 16);

        env.run_collect();
        let (inc_dir, _report_val) = env.load_latest_report();
        let report_path = inc_dir.join("report.json");
        assert_matches_draft7_schema("schemas/report-v1.schema.json", &report_path);

        let raw_v050 = fs::read_to_string(&report_path).expect("read v0.5.0 report.json");
        let parsed_v050: IncidentReport =
            serde_json::from_str(&raw_v050).expect("deserialize v0.5.0 IncidentReport");
        let uc = parsed_v050
            .userspace_crashes
            .as_ref()
            .expect("live v0.5.0 report must populate userspace_crashes");
        assert!(uc.suspected_hw_storm);
        let reserialized_v050 =
            serde_json::to_string(&parsed_v050).expect("reserialize v0.5.0 report");
        let roundtrip_v050: IncidentReport =
            serde_json::from_str(&reserialized_v050).expect("roundtrip v0.5.0 report");
        assert_eq!(roundtrip_v050, parsed_v050);
        assert_json_stdin_matches_draft7_schema(
            "schemas/report-v1.schema.json",
            &reserialized_v050,
        );

        let cfg = env.config_path.to_string_lossy().into_owned();
        let state = env.state_dir.to_string_lossy().into_owned();

        // Generate `index.json` via `hwbox bundle --last 1 --no-collect` and verify BundleIndexV1 roundtrip.
        let multi_tar = env.root.join("v050_last1.tar.gz");
        let multi_tar_str = multi_tar.to_string_lossy().into_owned();
        let multi_out = env.run_hwbox(&[
            "bundle",
            "--last",
            "1",
            "--no-collect",
            "-o",
            &multi_tar_str,
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(
            multi_out.status.success(),
            "bundle --last 1 failed: {}",
            String::from_utf8_lossy(&multi_out.stderr)
        );
        let multi_bytes = fs::read(&multi_tar).expect("read multi tar");
        let mut multi_arch = tar::Archive::new(GzDecoder::new(multi_bytes.as_slice()));
        let mut index_json_text = None;
        for entry_res in multi_arch.entries().expect("multi tar entries") {
            let mut entry = entry_res.expect("multi tar entry");
            let p = entry
                .path()
                .expect("entry path")
                .to_string_lossy()
                .replace('\\', "/");
            if p.ends_with("/index.json") {
                let mut buf = String::new();
                entry.read_to_string(&mut buf).expect("read index.json");
                index_json_text = Some(buf);
            }
        }
        let idx_raw = index_json_text.expect("expected index.json in bundle --last 1");
        let idx_parsed: BundleIndexV1 =
            serde_json::from_str(&idx_raw).expect("deserialize BundleIndexV1");
        assert_eq!(idx_parsed.schema_version, BUNDLE_INDEX_SCHEMA_VERSION);
        assert_eq!(idx_parsed.incident_count, 1);
        assert_eq!(idx_parsed.incidents.len(), 1);
        let idx_reserialized =
            serde_json::to_string(&idx_parsed).expect("reserialize BundleIndexV1");
        let idx_roundtrip: BundleIndexV1 =
            serde_json::from_str(&idx_reserialized).expect("roundtrip BundleIndexV1");
        assert_eq!(idx_roundtrip, idx_parsed);

        // Generate `live_report.json` via `hwbox bundle --live` and verify LiveSnapshotV1 roundtrip.
        let live_tar = env.root.join("v050_live.tar.gz");
        let live_tar_str = live_tar.to_string_lossy().into_owned();
        let live_out = env.run_hwbox(&[
            "bundle",
            "--live",
            "-o",
            &live_tar_str,
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(
            live_out.status.success(),
            "bundle --live failed: {}",
            String::from_utf8_lossy(&live_out.stderr)
        );
        let live_bytes = fs::read(&live_tar).expect("read live tar");
        let mut live_arch = tar::Archive::new(GzDecoder::new(live_bytes.as_slice()));
        let mut live_json_text = None;
        for entry_res in live_arch.entries().expect("live tar entries") {
            let mut entry = entry_res.expect("live tar entry");
            let p = entry
                .path()
                .expect("entry path")
                .to_string_lossy()
                .replace('\\', "/");
            if p.ends_with("/live_report.json") {
                let mut buf = String::new();
                entry
                    .read_to_string(&mut buf)
                    .expect("read live_report.json");
                live_json_text = Some(buf);
            }
        }
        let live_raw = live_json_text.expect("expected live_report.json in bundle --live");
        let live_parsed: LiveSnapshotV1 =
            serde_json::from_str(&live_raw).expect("deserialize LiveSnapshotV1");
        assert_eq!(live_parsed.schema_version, LIVE_SNAPSHOT_SCHEMA_VERSION);
        assert!(live_parsed
            .userspace_crashes
            .as_ref()
            .is_some_and(|u| u.suspected_hw_storm));
        let live_reserialized =
            serde_json::to_string(&live_parsed).expect("reserialize LiveSnapshotV1");
        let live_roundtrip: LiveSnapshotV1 =
            serde_json::from_str(&live_reserialized).expect("roundtrip LiveSnapshotV1");
        assert_eq!(live_roundtrip, live_parsed);
    }

    // 2. Realistic v0.4.1 JSON fixture (has v0.4.1 SDC + cmdline + stale_kdump_ignored +
    //    power_baseline_observed, omits v0.5.0 `userspace_crashes`).
    let v041_json = r#"{
  "schema_version": 1,
  "incident_id": "20261205T090000Z-0001-b4100000",
  "kind": "boot_collect",
  "created_at_s": 1764925200,
  "boot_id": "b4100000-0000-0000-0000-000000000002",
  "prev_boot_id": "b4100000-0000-0000-0000-000000000001",
  "host": {
    "hostname": "node-sim-el7",
    "kernel": "3.10.0-sim.el7.x86_64",
    "arch": "x86_64",
    "lockdown": "none",
    "secure_boot": false
  },
  "verdict": {
    "priority": "P3",
    "category": "kernel_software_fault",
    "confidence": "medium",
    "summary": "P3 kernel_software_fault: v0.4.1 legacy report with SDC pointer corruption",
    "primary_evidence_ids": ["swfault-0"],
    "secondary_evidence_ids": [],
    "conflicts": []
  },
  "bmc_clock": {
    "bmc_present": false,
    "bmc_clock_valid": false,
    "delta_s": null,
    "host_sample_s": null,
    "bmc_sample_s": null
  },
  "silent_reset_summary": null,
  "baseline_snapshot": null,
  "correlations": [],
  "timeline": [],
  "events": [],
  "collectors_status": [],
  "software_faults": [
    {
      "kind": "kernel_oops_bug",
      "culprit_module": null,
      "rip_symbol": "__tlb_remove_page+0xa/0xa0",
      "cpu_id": 8,
      "task_comm": "worker_bin_a",
      "source": "journal_kernel_err",
      "raw_excerpt": "BUG: unable to handle kernel paging request at 000000001e033df8",
      "suspected_hw_corruption": true,
      "hw_corruption_reason": "upper_32bit_zeroed_stack_ptr",
      "cr2_hex": "0x000000001e033df8",
      "rsp_hex": "0xffffa0431e033c60"
    }
  ],
  "oc_posture": {
    "status": "stock",
    "signals": ["partial_baseline_no_power_telemetry"],
    "mem_rated_mts": 4800,
    "mem_configured_mts": 4800,
    "power_baseline_observed": false
  },
  "hardware_health": {
    "ecc": "clean",
    "nvme": "clean",
    "pcie_aer": "firmware_first",
    "psu": "unknown",
    "summary_line": "ECC=clean | NVMe=clean | PCIe=firmware_first | PSU=unknown | ThermalMargin=n/a"
  },
  "kernel_cmdline_flags": {
    "idle_poll": true,
    "mce_ignore_ce": true,
    "nmi_watchdog_disabled": false,
    "nosoftlockup": false,
    "noht": false,
    "flags": ["idle=poll", "mce=ignore_ce"]
  },
  "stale_kdump_ignored": ["127.0.0.1-2026-12-04-08_00_00"]
}"#;
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", v041_json);
    let parsed_v041: IncidentReport =
        serde_json::from_str(v041_json).expect("deserialize v0.4.1 IncidentReport");
    assert!(parsed_v041.userspace_crashes.is_none());
    assert!(parsed_v041.software_faults[0].suspected_hw_corruption);
    assert_eq!(parsed_v041.stale_kdump_ignored.len(), 1);
    let reserialized_v041 = serde_json::to_string(&parsed_v041).expect("reserialize v0.4.1");
    let roundtrip_v041: IncidentReport =
        serde_json::from_str(&reserialized_v041).expect("roundtrip v0.4.1");
    assert_eq!(roundtrip_v041, parsed_v041);
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", &reserialized_v041);

    // 3. Realistic v0.4.0 JSON fixture (omits v0.4.1 & v0.5.0 fields).
    let v040_json = r#"{
  "schema_version": 1,
  "incident_id": "20261202T090000Z-0001-b4000000",
  "kind": "boot_collect",
  "created_at_s": 1764666000,
  "boot_id": "b4000000-0000-0000-0000-000000000002",
  "prev_boot_id": "b4000000-0000-0000-0000-000000000001",
  "host": {
    "hostname": "node-sim-amd",
    "kernel": "6.8.0-sim",
    "arch": "x86_64",
    "lockdown": "none",
    "secure_boot": false
  },
  "verdict": {
    "priority": "P3",
    "category": "kernel_software_fault",
    "confidence": "medium",
    "summary": "P3 kernel_software_fault: v0.4.0 legacy report",
    "primary_evidence_ids": ["swfault-0"],
    "secondary_evidence_ids": [],
    "conflicts": []
  },
  "bmc_clock": {
    "bmc_present": false,
    "bmc_clock_valid": false,
    "delta_s": null,
    "host_sample_s": null,
    "bmc_sample_s": null
  },
  "silent_reset_summary": null,
  "baseline_snapshot": null,
  "correlations": [],
  "timeline": [],
  "events": [],
  "collectors_status": [],
  "attribution": {
    "primary": "software_kernel",
    "confidence": "high",
    "scores": {
      "software_kernel": 70,
      "hardware_oc_suspected": 0,
      "hardware_stock_defect": 0,
      "external_ops": 0
    },
    "evidence": [
      {
        "target": "software_kernel",
        "delta": 70,
        "code": "sw_fatal_without_hw",
        "reason": "Fatal kernel/driver software fault observed with no P1/P2 hardware fault"
      }
    ],
    "summary": "Attributed to software_kernel (confidence=high, score=70, runner-up=0)"
  },
  "oc_posture": {
    "status": "stock",
    "signals": [],
    "mem_rated_mts": 4800,
    "mem_configured_mts": 4800
  }
}"#;
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", v040_json);
    let parsed_v040: IncidentReport =
        serde_json::from_str(v040_json).expect("deserialize v0.4.0 IncidentReport");
    assert!(parsed_v040.userspace_crashes.is_none());
    assert!(parsed_v040.kernel_cmdline_flags.is_none());
    assert!(parsed_v040.stale_kdump_ignored.is_empty());
    let reserialized_v040 = serde_json::to_string(&parsed_v040).expect("reserialize v0.4.0");
    let roundtrip_v040: IncidentReport =
        serde_json::from_str(&reserialized_v040).expect("roundtrip v0.4.0");
    assert_eq!(roundtrip_v040, parsed_v040);
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", &reserialized_v040);

    // 4. Realistic v0.3.3 JSON fixture (omits v0.4.0, v0.4.1, and v0.5.0 fields).
    let v033_json = r#"{
  "schema_version": 1,
  "incident_id": "20261115T080000Z-0001-a1b2c3d4",
  "kind": "boot_collect",
  "created_at_s": 1763193600,
  "boot_id": "a1b2c3d4-0000-0000-0000-000000000002",
  "prev_boot_id": "a1b2c3d4-0000-0000-0000-000000000001",
  "host": {
    "hostname": "node-sim-el7",
    "kernel": "6.8.0-sim",
    "arch": "x86_64",
    "lockdown": "none",
    "secure_boot": false
  },
  "verdict": {
    "priority": "P4",
    "category": "silent_hard_reset",
    "confidence": "low",
    "summary": "P4 silent_hard_reset: legacy v0.3.3 report",
    "primary_evidence_ids": [],
    "secondary_evidence_ids": [],
    "conflicts": []
  },
  "bmc_clock": {
    "bmc_present": false,
    "bmc_clock_valid": false,
    "delta_s": null,
    "host_sample_s": null,
    "bmc_sample_s": null
  },
  "silent_reset_summary": null,
  "baseline_snapshot": null,
  "correlations": [],
  "timeline": [],
  "events": [],
  "collectors_status": []
}"#;
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", v033_json);
    let parsed_v033: IncidentReport =
        serde_json::from_str(v033_json).expect("deserialize v0.3.3 IncidentReport");
    assert!(parsed_v033.userspace_crashes.is_none());
    assert!(parsed_v033.attribution.is_none());
    assert!(parsed_v033.oc_posture.is_none());
    assert!(parsed_v033.kernel_cmdline_flags.is_none());
    let reserialized_v033 = serde_json::to_string(&parsed_v033).expect("reserialize v0.3.3");
    let roundtrip_v033: IncidentReport =
        serde_json::from_str(&reserialized_v033).expect("roundtrip v0.3.3");
    assert_eq!(roundtrip_v033, parsed_v033);
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", &reserialized_v033);
}

fn read_tar_gz_entries(path: &Path) -> Vec<(String, Vec<u8>)> {
    let raw = fs::read(path).unwrap_or_else(|e| panic!("read tar.gz {}: {e}", path.display()));
    let mut archive = tar::Archive::new(GzDecoder::new(raw.as_slice()));
    let mut out = Vec::new();
    for entry_res in archive.entries().expect("iterate tar.gz entries") {
        let mut entry = entry_res.expect("read tar.gz entry");
        let path_str = entry
            .path()
            .expect("tar entry path")
            .to_string_lossy()
            .replace('\\', "/");
        let mut content = Vec::new();
        entry.read_to_end(&mut content).expect("read tar entry");
        out.push((path_str, content));
    }
    out
}

fn list_tar_gz_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read output dir {}: {e}", dir.display()))
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".tar.gz"))
        })
        .collect();
    files.sort();
    files
}

#[allow(clippy::too_many_arguments)]
fn write_v060_seeded_incident(
    state_dir: &Path,
    incident_id: &str,
    boot_id: &str,
    created_at_s: i64,
    hostname: &str,
    summary: &str,
    serial: &str,
    with_smbios: bool,
) {
    let dir = state_dir.join("incidents").join(incident_id);
    fs::create_dir_all(dir.join("raw")).expect("create seeded incident dir");
    let rep = serde_json::json!({
        "schema_version": 1,
        "incident_id": incident_id,
        "kind": "boot_collect",
        "created_at_s": created_at_s,
        "boot_id": boot_id,
        "prev_boot_id": null,
        "host": {
            "hostname": hostname,
            "kernel": "6.8.0-sim",
            "arch": "x86_64",
            "lockdown": "none",
            "secure_boot": false
        },
        "verdict": {
            "priority": "P4",
            "category": "silent_hard_reset",
            "confidence": "low",
            "summary": summary,
            "primary_evidence_ids": [],
            "secondary_evidence_ids": [],
            "conflicts": []
        },
        "bmc_clock": {
            "bmc_present": false,
            "bmc_clock_valid": false,
            "delta_s": null,
            "host_sample_s": null,
            "bmc_sample_s": null
        },
        "silent_reset_summary": null,
        "baseline_snapshot": {
            "hostname": hostname,
            "board_serial": serial
        },
        "correlations": [],
        "timeline": [],
        "events": [],
        "collectors_status": []
    });
    fs::write(
        dir.join("report.json"),
        serde_json::to_string_pretty(&rep).expect("serialize seeded report"),
    )
    .expect("write seeded report.json");

    if with_smbios {
        let dmi = build_smbios_dmi_with_dimm(
            0x0011,
            65536,
            4800,
            5600,
            "DIMM_A1",
            "NODE 0 CHANNEL 0",
            "SimMem",
            serial,
            "PN-SIM-DDR5",
        );
        fs::write(dir.join("raw").join("smbios_dmi.bin"), dmi).expect("write smbios_dmi.bin");
    }
}

fn touch_sentinel_command(sentinel: &Path) -> Vec<String> {
    #[cfg(windows)]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let cmd_exe = PathBuf::from(sys_root).join("System32").join("cmd.exe");
        vec![
            cmd_exe.to_string_lossy().into_owned(),
            "/C".to_string(),
            "copy".to_string(),
            "/Y".to_string(),
            "NUL".to_string(),
            sentinel.to_string_lossy().into_owned(),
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
            format!("touch '{}'", sentinel.display()),
        ]
    }
}

#[test]
fn e2e_67_grab_zero_arg_unified_single_layer_and_card() {
    use hwbox_proto::report::{
        GrabManifestV1, LiveSnapshotV1, GRAB_MANIFEST_SCHEMA_VERSION, LIVE_SNAPSHOT_SCHEMA_VERSION,
    };

    let env = TestEnv::new("67-v060-grab-zero-arg-unified");
    let boot4 = "b6700004-0000-0000-0000-000000000004";
    env.write_base_host(boot4, "node-sim-amd");
    env.write_sysfs("proc/uptime", b"7200.50 14400.00\n");
    env.write_sysfs("proc/cmdline", b"BOOT_IMAGE=/vmlinuz ro idle=poll\n");

    let seeded_meta = [
        (
            "20261206T010000Z-0001-b6700001",
            "b6700001-0000-0000-0000-000000000001",
            1_796_518_800_i64,
        ),
        (
            "20261206T020000Z-0001-b6700002",
            "b6700002-0000-0000-0000-000000000002",
            1_796_522_400_i64,
        ),
        (
            "20261206T030000Z-0001-b6700003",
            "b6700003-0000-0000-0000-000000000003",
            1_796_526_000_i64,
        ),
        ("20261206T040000Z-0001-b6700004", boot4, 1_796_529_600_i64),
    ];

    for (idx, (inc_id, bid, ts_s)) in seeded_meta.iter().enumerate() {
        write_v060_seeded_incident(
            &env.state_dir,
            inc_id,
            bid,
            *ts_s,
            "node-sim-amd",
            &format!(
                "P4 silent_hard_reset on node-sim-amd board SIM-SER-6799 (#{})",
                idx + 1
            ),
            "SIM-SER-6799",
            idx == 2,
        );
    }

    // Set last_boot_id to current boot so zero-arg grab preserves the 4 preset incidents.
    fs::write(env.state_dir.join("last_boot_id"), format!("{boot4}\n"))
        .expect("write last_boot_id");

    // Multi-boot blackbox.ring covering boot3 and boot4.
    let mut ring_frames = Vec::new();
    for i in 0..3u64 {
        let mut f = IngestFrameV1::new_telemetry(
            1 + i,
            seeded_meta[2].1,
            (10 + i) * 1_000_000_000,
            (1_796_525_990 + i as i64) * 1_000_000_000,
        );
        f.provider_kind = PROVIDER_NATIVE;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_cpu_temp_max_mc(Some(68_000));
        f.set_cpu_busy_bp(Some(9_800));
        ring_frames.push(f);
    }
    for i in 0..4u64 {
        let mut f = IngestFrameV1::new_telemetry(
            4 + i,
            boot4,
            (20 + i) * 1_000_000_000,
            (1_796_529_590 + i as i64) * 1_000_000_000,
        );
        f.provider_kind = PROVIDER_NATIVE;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_cpu_temp_max_mc(Some(71_500));
        f.set_cpu_busy_bp(Some(10_000));
        ring_frames.push(f);
    }
    env.write_ring(&ring_frames, 32);
    let expected_ring_bytes =
        fs::read(env.state_dir.join("blackbox.ring")).expect("read original blackbox.ring");

    // Live kmsg fixture with multi-binary userspace crash storm.
    let live_kmsg = "\
[  200.100000] node-sim-amd kernel: worker_bin_a[6701]: segfault at 7f0000001234 ip 00007f0000401000 sp 00007fff12345600 error 4 in worker_bin_a[400000+10000] SIM-SER-6799\n\
[  201.200000] node-sim-amd kernel: worker_bin_b[6702]: segfault at 7f0000005678 ip 00007f0000502000 sp 00007fff12345700 error 4 in worker_bin_b[500000+10000]\n\
[  202.300000] node-sim-amd kernel: traps: worker_bin_a[6703] trap invalid opcode ip:401234 sp:7fff12345500 error:0 in worker_bin_a[400000+10000]\n";
    env.write_sysfs("hwbox_fixture/live_kmsg.log", live_kmsg.as_bytes());

    // Binary var/log/wtmp with graceful shutdown + boot records.
    let mut wtmp_bytes = Vec::with_capacity(UTMP_RECORD_SIZE * 2);
    wtmp_bytes.extend_from_slice(&make_utmp_record(
        UT_RUN_LVL,
        0,
        "~",
        "shutdown",
        "node-sim-amd",
        1_796_529_500,
    ));
    wtmp_bytes.extend_from_slice(&make_utmp_record(
        UT_BOOT_TIME,
        0,
        "~",
        "reboot",
        "node-sim-amd",
        1_796_529_560,
    ));
    env.write_sysfs("var/log/wtmp", &wtmp_bytes);

    // 0o600 psk_file with canary secret + [bundle] default_output_dir.
    const PSK_CANARY: &str = "SUPER-SECRET-PSK-E2E67-CANARY-DO-NOT-LEAK";
    let psk_path = env.root.join("e2e67_remote.psk");
    write_test_psk_file(&psk_path, PSK_CANARY.as_bytes());
    let temp_out_dir = env.root.join("grab_out");
    fs::create_dir_all(&temp_out_dir).expect("create grab_out dir");

    let mut cfg_text = fs::read_to_string(&env.config_path).expect("read hwbox.toml");
    cfg_text.push_str(&format!(
        "\n[bundle]\n\
         default_output_dir = {}\n\
         \n[remote_udp]\n\
         enabled = true\n\
         targets = [\"192.0.2.10:51400\"]\n\
         psk_file = {}\n\
         hostname_override = \"node-sim-amd\"\n\
         send_every_n_frames = 1\n",
        toml_quote(&temp_out_dir),
        toml_quote(&psk_path),
    ));
    fs::write(&env.config_path, cfg_text).expect("write hwbox.toml");

    let cfg = env.config_path.to_string_lossy().into_owned();
    // Zero-arg grab: NO -o, NO --last, NO --redact, NO --state-dir.
    let out = env.run_hwbox(&["grab", "--config", &cfg]);
    assert!(
        out.status.success(),
        "hwbox grab zero-arg failed: status={:?}\nstdout={}\nstderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let archives = list_tar_gz_files(&temp_out_dir);
    assert_eq!(
        archives.len(),
        1,
        "expected exactly 1 .tar.gz in {}, got {:?}",
        temp_out_dir.display(),
        archives
    );
    let tar_path = &archives[0];
    let file_name = tar_path
        .file_name()
        .and_then(|n| n.to_str())
        .expect("archive filename");
    assert!(
        file_name.starts_with("hwbox-grab-") && file_name.ends_with(".tar.gz"),
        "unexpected archive filename: {file_name}"
    );
    assert!(
        !file_name.contains("node-sim-amd"),
        "redacted grab filename must NOT contain real hostname (kills M2): {file_name}"
    );

    let raw_gz = fs::read(tar_path).expect("read archive bytes");
    let expected_sha256 = sha256_hex(&raw_gz);
    assert_eq!(expected_sha256.len(), 64);
    assert!(
        !raw_gz
            .windows(PSK_CANARY.len())
            .any(|w| w == PSK_CANARY.as_bytes()),
        "raw tar.gz leaked PSK canary bytes"
    );

    let entries = read_tar_gz_entries(tar_path);
    assert!(!entries.is_empty(), "archive must not be empty");

    let mut top_root: Option<String> = None;
    let mut saw_grab_summary = false;
    let mut saw_manifest = false;
    let mut saw_doctor = false;
    let mut saw_api_status = false;
    let mut saw_config_redacted = false;
    let mut saw_live_summary = false;
    let mut saw_live_report = false;
    let mut saw_full_ring = false;
    let mut saw_boots_txt = false;
    let mut saw_boot_history = false;
    let mut sub_summaries = std::collections::BTreeSet::new();
    let mut sub_reports = std::collections::BTreeSet::new();

    for (path_str, content) in &entries {
        // Flat single-layer: ZERO nested .tar.gz!
        assert!(
            !path_str.ends_with(".tar.gz"),
            "flat single-layer grab archive must NOT contain nested .tar.gz: {path_str}"
        );
        assert!(
            !path_str.ends_with("smbios_dmi.bin"),
            "raw binary smbios_dmi.bin must be omitted under default --redact: {path_str}"
        );
        assert!(
            !path_str.contains(seeded_meta[0].0),
            "oldest 4th incident {} must NOT be bundled when default_last=3: {path_str}",
            seeded_meta[0].0
        );

        let (root_seg, rel_path) = path_str
            .split_once('/')
            .unwrap_or_else(|| panic!("expected top-level archive dir in {path_str}"));
        assert!(
            root_seg.starts_with("hwbox-grab-") && !root_seg.contains("node-sim-amd"),
            "archive root dir must start with hwbox-grab- and omit real hostname: {root_seg}"
        );
        if let Some(ref prev) = top_root {
            assert_eq!(prev, root_seg);
        } else {
            top_root = Some(root_seg.to_string());
        }

        assert!(
            !path_str.contains(PSK_CANARY)
                && !content
                    .windows(PSK_CANARY.len())
                    .any(|w| w == PSK_CANARY.as_bytes()),
            "PSK canary leaked into archive entry {path_str}"
        );

        if !rel_path.ends_with(".ring") {
            let txt = String::from_utf8_lossy(content);
            for leak in ["node-sim-amd", "SIM-SER-6799"] {
                assert!(
                    !txt.contains(leak),
                    "sensitive token '{leak}' leaked into {path_str}:\n{txt}"
                );
            }
        }

        match rel_path {
            "GRAB_SUMMARY.txt" => {
                saw_grab_summary = true;
                let txt = String::from_utf8_lossy(content);
                for sec in [
                    "=== [1/5] HOST & CAPTURE ===",
                    "=== [2/5] RECENT INCIDENTS ===",
                    "=== [3/5] LIVE SNAPSHOT & SDC ===",
                    "=== [4/5] LIVE BLACKBOX TAIL ===",
                    "=== [5/5] DOCTOR WARNINGS & NOTES ===",
                    "REDACTED-HOST",
                ] {
                    assert!(
                        txt.contains(sec),
                        "GRAB_SUMMARY.txt missing '{sec}':\n{txt}"
                    );
                }
            }
            "manifest.json" => {
                saw_manifest = true;
                let manifest: GrabManifestV1 =
                    serde_json::from_slice(content).expect("parse GrabManifestV1 (kills M1)");
                assert_eq!(manifest.schema_version, GRAB_MANIFEST_SCHEMA_VERSION);
                assert_eq!(manifest.mode, "unified_grab");
                assert!(manifest.redacted);
                assert_eq!(manifest.host_hostname, "REDACTED-HOST");
                assert_eq!(manifest.requested_last, 3);
                assert_eq!(manifest.incident_count, 3);
                assert!(manifest.full_ring_included);
                assert!(manifest.live_included);
                assert!(manifest.boot_history_included);
                let ids: Vec<&str> = manifest
                    .incidents
                    .iter()
                    .map(|e| e.incident_id.as_str())
                    .collect();
                assert_eq!(
                    ids,
                    vec![seeded_meta[3].0, seeded_meta[2].0, seeded_meta[1].0],
                    "manifest.json incidents must be newest-first top 3 of 4"
                );
            }
            "doctor.json" => {
                saw_doctor = true;
                let txt = String::from_utf8_lossy(content);
                assert!(
                    txt.contains("contents not read during bundle"),
                    "doctor.json must use metadata-only PSK inspection:\n{txt}"
                );
                assert!(
                    !txt.contains("PSK loaded"),
                    "doctor.json must NOT read PSK contents:\n{txt}"
                );
            }
            "api_status.json" => {
                saw_api_status = true;
            }
            "config_redacted.toml" => {
                saw_config_redacted = true;
            }
            "live/LIVE_SUMMARY.txt" => {
                saw_live_summary = true;
                let txt = String::from_utf8_lossy(content);
                assert!(txt.contains("Userspace Crashes:"));
                assert!(txt.contains("[SUSPECTED_HW_SDC: multi_binary_crash_storm]"));
            }
            "live/live_report.json" => {
                saw_live_report = true;
                let snap: LiveSnapshotV1 =
                    serde_json::from_slice(content).expect("parse LiveSnapshotV1");
                assert_eq!(snap.schema_version, LIVE_SNAPSHOT_SCHEMA_VERSION);
                assert_eq!(snap.host.hostname, "REDACTED-HOST");
                assert!(snap
                    .userspace_crashes
                    .as_ref()
                    .is_some_and(|u| u.suspected_hw_storm));
            }
            "raw/blackbox_full.ring" => {
                saw_full_ring = true;
                assert_eq!(content.as_slice(), expected_ring_bytes.as_slice());
            }
            "raw/blackbox_boots.txt" => {
                saw_boots_txt = true;
                let txt = String::from_utf8_lossy(content);
                assert!(
                    txt.contains("2 boot(s)"),
                    "expected 2 boot(s) in raw/blackbox_boots.txt:\n{txt}"
                );
            }
            "raw/boot_history.txt" => {
                saw_boot_history = true;
                let txt = String::from_utf8_lossy(content);
                assert!(
                    txt.contains("REDACTED-HOST"),
                    "expected REDACTED-HOST in raw/boot_history.txt:\n{txt}"
                );
                assert!(txt.contains("Graceful Shutdown Before Boot: true"));
            }
            _ => {
                for id in [seeded_meta[3].0, seeded_meta[2].0, seeded_meta[1].0] {
                    if rel_path == format!("incidents/{id}/SUMMARY.txt") {
                        sub_summaries.insert(id.to_string());
                    } else if rel_path == format!("incidents/{id}/report.json") {
                        sub_reports.insert(id.to_string());
                    }
                }
            }
        }
    }

    assert!(saw_grab_summary, "missing GRAB_SUMMARY.txt");
    assert!(saw_manifest, "missing manifest.json");
    assert!(saw_doctor, "missing doctor.json");
    assert!(saw_api_status, "missing api_status.json");
    assert!(saw_config_redacted, "missing config_redacted.toml");
    assert!(saw_live_summary, "missing live/LIVE_SUMMARY.txt");
    assert!(saw_live_report, "missing live/live_report.json");
    assert!(saw_full_ring, "missing raw/blackbox_full.ring");
    assert!(saw_boots_txt, "missing raw/blackbox_boots.txt");
    assert!(saw_boot_history, "missing raw/boot_history.txt");
    assert_eq!(sub_summaries.len(), 3, "expected 3 incident SUMMARY.txt");
    assert_eq!(sub_reports.len(), 3, "expected 3 incident report.json");

    // Compact terminal diagnostic card verification (kills M3).
    let stdout_txt = String::from_utf8_lossy(&out.stdout);
    let tar_path_str = tar_path.to_string_lossy();
    for needle in [
        "=== HWBOX GRAB",
        "Recent Incidents:",
        "Live Telemetry:",
        "Archive:",
        tar_path_str.as_ref(),
        expected_sha256.as_str(),
    ] {
        assert!(
            stdout_txt.contains(needle),
            "terminal diagnostic card missing '{needle}':\n{stdout_txt}"
        );
    }
    assert!(
        !stdout_txt.contains(PSK_CANARY),
        "terminal card leaked PSK canary"
    );
    let card_before_archive = stdout_txt
        .split("Archive:")
        .next()
        .expect("card body before Archive:");
    assert!(
        !card_before_archive.contains("node-sim-amd"),
        "redacted terminal card body leaked real hostname:\n{card_before_archive}"
    );
}

#[test]
fn e2e_68_grab_fresh_node_zero_incidents_and_no_ring() {
    use hwbox_proto::report::{GrabManifestV1, GRAB_MANIFEST_SCHEMA_VERSION};

    let env = TestEnv::new("68-v060-grab-fresh-node");
    env.write_base_host("b6800001-0000-0000-0000-000000000001", "node-sim-01");
    env.write_sysfs("proc/uptime", b"120.00 240.00\n");

    // Confirm truly blank fresh node state.
    assert!(!env.state_dir.join("incidents").exists());
    assert!(!env.state_dir.join("blackbox.ring").exists());
    assert!(!env.state_dir.join("last_boot_id").exists());

    let temp_out_dir = env.root.join("fresh_out");
    fs::create_dir_all(&temp_out_dir).expect("create fresh_out dir");
    let mut cfg_text = fs::read_to_string(&env.config_path).expect("read hwbox.toml");
    cfg_text.push_str(&format!(
        "\n[bundle]\ndefault_output_dir = {}\n",
        toml_quote(&temp_out_dir)
    ));
    fs::write(&env.config_path, cfg_text).expect("write hwbox.toml");

    let cfg = env.config_path.to_string_lossy().into_owned();
    let out = env.run_hwbox(&["grab", "--config", &cfg]);
    assert!(
        out.status.success(),
        "hwbox grab on fresh blank node must exit 0 (kills M4): status={:?}\nstdout={}\nstderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let archives = list_tar_gz_files(&temp_out_dir);
    assert_eq!(archives.len(), 1, "expected 1 archive on fresh node");
    let entries = read_tar_gz_entries(&archives[0]);
    assert!(
        entries.iter().all(|(p, _)| !p.ends_with(".tar.gz")),
        "fresh node grab archive must not contain nested .tar.gz"
    );

    let (_, manifest_bytes) = entries
        .iter()
        .find(|(p, _)| p.ends_with("/manifest.json"))
        .expect("missing manifest.json in fresh node archive");
    let manifest: GrabManifestV1 =
        serde_json::from_slice(manifest_bytes).expect("parse GrabManifestV1");
    assert_eq!(manifest.schema_version, GRAB_MANIFEST_SCHEMA_VERSION);
    assert_eq!(manifest.mode, "unified_grab");
    assert_eq!(manifest.incident_count, 0);
    assert!(manifest.incidents.is_empty());
    assert!(!manifest.full_ring_included);
    assert!(manifest.live_included);
    assert!(
        manifest
            .warnings
            .iter()
            .any(|w| w.contains("no_historical_incidents")),
        "expected no_historical_incidents warning, got {:?}",
        manifest.warnings
    );
    assert!(
        manifest
            .warnings
            .iter()
            .any(|w| w.contains("blackbox_ring_absent")),
        "expected blackbox_ring_absent warning, got {:?}",
        manifest.warnings
    );

    let stdout_txt = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout_txt.contains("=== HWBOX GRAB")
            && stdout_txt.contains("Recent Incidents: none")
            && stdout_txt.contains("Archive:"),
        "unexpected fresh node terminal card:\n{stdout_txt}"
    );
    assert!(
        env.list_incident_dirs().is_empty(),
        "fresh node grab must not fabricate incidents"
    );
}

#[test]
fn e2e_69_grab_raw_id_permissions_and_config_defaults() {
    use hwbox_proto::report::GrabManifestV1;

    let env = TestEnv::new("69-v060-grab-raw-id-defaults");
    let boot4 = "b6900004-0000-0000-0000-000000000004";
    env.write_base_host(boot4, "node-sim-amd");
    env.write_sysfs("proc/uptime", b"1800.00 3600.00\n");

    let seeded_meta = [
        (
            "20261206T010000Z-0001-b6900001",
            "b6900001-0000-0000-0000-000000000001",
            1_796_518_800_i64,
        ),
        (
            "20261206T020000Z-0001-b6900002",
            "b6900002-0000-0000-0000-000000000002",
            1_796_522_400_i64,
        ),
        (
            "20261206T030000Z-0001-b6900003",
            "b6900003-0000-0000-0000-000000000003",
            1_796_526_000_i64,
        ),
        ("20261206T040000Z-0001-b6900004", boot4, 1_796_529_600_i64),
    ];
    for (idx, (inc_id, bid, ts_s)) in seeded_meta.iter().enumerate() {
        write_v060_seeded_incident(
            &env.state_dir,
            inc_id,
            bid,
            *ts_s,
            "node-sim-amd",
            &format!("P4 silent_hard_reset on node-sim-amd (#{})", idx + 1),
            "SIM-SER-6901",
            false,
        );
    }
    fs::write(env.state_dir.join("last_boot_id"), format!("{boot4}\n"))
        .expect("write last_boot_id");

    let mut f =
        IngestFrameV1::new_telemetry(1, boot4, 10_000_000_000, 1_796_529_590_i64 * 1_000_000_000);
    f.provider_kind = PROVIDER_NATIVE;
    f.provider_state = PROVIDER_STATE_OK;
    f.set_cpu_temp_max_mc(Some(66_000));
    env.write_ring(&[f], 16);

    let base_cfg = fs::read_to_string(&env.config_path).expect("read base hwbox.toml");
    let out_dir_defaults = env.root.join("out_defaults");
    fs::create_dir_all(&out_dir_defaults).expect("create out_defaults");
    let cfg_defaults_text = format!(
        "{base_cfg}\n[bundle]\n\
         default_last = 2\n\
         default_full_ring = false\n\
         default_redact = false\n\
         default_output_dir = {}\n",
        toml_quote(&out_dir_defaults),
    );
    fs::write(&env.config_path, &cfg_defaults_text).expect("write [bundle] config");
    let cfg = env.config_path.to_string_lossy().into_owned();

    // 1. Default invocation respects [bundle] defaults (last=2, full_ring=false, redact=false).
    let run_def = env.run_hwbox(&["grab", "--config", &cfg]);
    assert!(
        run_def.status.success(),
        "grab with [bundle] defaults failed: {}",
        String::from_utf8_lossy(&run_def.stderr)
    );
    let archives = list_tar_gz_files(&out_dir_defaults);
    assert_eq!(archives.len(), 1);
    let def_tar = &archives[0];
    let def_name = def_tar
        .file_name()
        .and_then(|n| n.to_str())
        .expect("default archive name");
    assert!(
        def_name.starts_with("hwbox-grab-") && def_name.contains("node-sim-amd"),
        "default_redact=false must preserve hostname in filename: {def_name}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(def_tar)
            .expect("stat raw archive")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "default_redact=false output archive must enforce 0o600 permissions, got {mode:o}"
        );
    }
    let def_entries = read_tar_gz_entries(def_tar);
    assert!(
        def_entries
            .iter()
            .all(|(p, _)| !p.ends_with("/raw/blackbox_full.ring")),
        "default_full_ring=false must omit raw/blackbox_full.ring"
    );
    let (_, def_manifest_bytes) = def_entries
        .iter()
        .find(|(p, _)| p.ends_with("/manifest.json"))
        .expect("manifest.json");
    let def_manifest: GrabManifestV1 =
        serde_json::from_slice(def_manifest_bytes).expect("parse default manifest");
    assert_eq!(def_manifest.incident_count, 2, "kills M5");
    assert_eq!(def_manifest.requested_last, 2);
    assert!(!def_manifest.full_ring_included);
    assert!(!def_manifest.redacted);
    assert_eq!(def_manifest.host_hostname, "node-sim-amd");
    let def_ids: Vec<&str> = def_manifest
        .incidents
        .iter()
        .map(|e| e.incident_id.as_str())
        .collect();
    assert_eq!(def_ids, vec![seeded_meta[3].0, seeded_meta[2].0]);

    // 2. Explicit --redact overrides default_redact = false.
    let out_dir_redact = env.root.join("out_redact");
    fs::create_dir_all(&out_dir_redact).expect("create out_redact");
    let cfg_redact_path = env.root.join("hwbox_redact_override.toml");
    fs::write(
        &cfg_redact_path,
        format!(
            "{base_cfg}\n[bundle]\n\
             default_last = 2\n\
             default_full_ring = false\n\
             default_redact = false\n\
             default_output_dir = {}\n",
            toml_quote(&out_dir_redact),
        ),
    )
    .expect("write cfg_redact_override");
    let cfg_redact = cfg_redact_path.to_string_lossy().into_owned();
    let run_red = env.run_hwbox(&["grab", "--redact", "--config", &cfg_redact]);
    assert!(
        run_red.status.success(),
        "grab --redact override failed: {}",
        String::from_utf8_lossy(&run_red.stderr)
    );
    let red_archives = list_tar_gz_files(&out_dir_redact);
    assert_eq!(red_archives.len(), 1);
    let red_name = red_archives[0]
        .file_name()
        .and_then(|n| n.to_str())
        .expect("redacted archive name");
    assert!(
        red_name.starts_with("hwbox-grab-") && !red_name.contains("node-sim-amd"),
        "--redact override must scrub hostname from filename: {red_name}"
    );
    let red_entries = read_tar_gz_entries(&red_archives[0]);
    let (_, red_manifest_bytes) = red_entries
        .iter()
        .find(|(p, _)| p.ends_with("/manifest.json"))
        .expect("redacted manifest.json");
    let red_manifest: GrabManifestV1 =
        serde_json::from_slice(red_manifest_bytes).expect("parse redacted manifest");
    assert!(red_manifest.redacted);
    assert_eq!(red_manifest.host_hostname, "REDACTED-HOST");

    // 3. Explicit --last 0 produces 0 incidents and 0 incidents/ entries (kills M6).
    let out_last0 = env.root.join("out_last0.tar.gz");
    let out_last0_str = out_last0.to_string_lossy().into_owned();
    let run_last0 = env.run_hwbox(&[
        "grab",
        "--last",
        "0",
        "-o",
        &out_last0_str,
        "--config",
        &cfg,
    ]);
    assert!(
        run_last0.status.success(),
        "grab --last 0 failed: {}",
        String::from_utf8_lossy(&run_last0.stderr)
    );
    let last0_entries = read_tar_gz_entries(&out_last0);
    assert!(
        last0_entries
            .iter()
            .all(|(p, _)| !p.contains("/incidents/")),
        "--last 0 must include zero incidents/ entries"
    );
    let (_, last0_manifest_bytes) = last0_entries
        .iter()
        .find(|(p, _)| p.ends_with("/manifest.json"))
        .expect("last0 manifest.json");
    let last0_manifest: GrabManifestV1 =
        serde_json::from_slice(last0_manifest_bytes).expect("parse last0 manifest");
    assert_eq!(last0_manifest.incident_count, 0);
    assert_eq!(last0_manifest.requested_last, 0);
    assert!(last0_manifest.incidents.is_empty());

    // 4. Mutually exclusive --raw-id --redact and out-of-range --last 11 must fail.
    let bad_mutex = env.run_hwbox(&["grab", "--raw-id", "--redact", "--config", &cfg]);
    assert!(
        !bad_mutex.status.success(),
        "--raw-id --redact must exit non-zero"
    );
    let bad_last11 = env.run_hwbox(&["grab", "--last", "11", "--config", &cfg]);
    assert!(!bad_last11.status.success(), "--last 11 must exit non-zero");

    // 5. Explicit --raw-id -o <path> overrides built-in default_redact=true and enforces 0o600 mode on Unix.
    let cfg_default_redact_path = env.root.join("hwbox_default_redact.toml");
    fs::write(&cfg_default_redact_path, &base_cfg).expect("write default-redact cfg");
    let cfg_default_redact = cfg_default_redact_path.to_string_lossy().into_owned();
    let explicit_raw = env.root.join("explicit_raw_id.tar.gz");
    let explicit_raw_str = explicit_raw.to_string_lossy().into_owned();
    let run_exp_raw = env.run_hwbox(&[
        "grab",
        "--raw-id",
        "-o",
        &explicit_raw_str,
        "--config",
        &cfg_default_redact,
    ]);
    assert!(
        run_exp_raw.status.success(),
        "grab --raw-id -o failed: {}",
        String::from_utf8_lossy(&run_exp_raw.stderr)
    );
    assert!(explicit_raw.is_file());
    let exp_raw_entries = read_tar_gz_entries(&explicit_raw);
    let (_, exp_raw_manifest_bytes) = exp_raw_entries
        .iter()
        .find(|(p, _)| p.ends_with("/manifest.json"))
        .expect("explicit raw manifest.json");
    let exp_raw_manifest: GrabManifestV1 =
        serde_json::from_slice(exp_raw_manifest_bytes).expect("parse explicit raw manifest");
    assert!(!exp_raw_manifest.redacted);
    assert_eq!(exp_raw_manifest.host_hostname, "node-sim-amd");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&explicit_raw)
            .expect("stat explicit raw archive")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "explicit --raw-id -o archive must enforce 0o600 permissions, got {mode:o}"
        );
    }
}

#[test]
fn e2e_70_grab_no_collect_readonly_json_quiet_and_symlink_guard() {
    use hwbox_proto::report::GrabResultV1;

    let env = TestEnv::new("70-v060-grab-readonly-json-guards");
    let prev_boot = "b7000001-0000-0000-0000-000000000001";
    let curr_boot = "b7000002-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sim-el7");
    env.write_sysfs("proc/uptime", b"600.00 1200.00\n");

    // Prior boot_id != current boot_id + crash vmcore-dmesg so auto-collect WOULD run
    // if --no-collect were ignored.
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write prior last_boot_id");
    let kdump_panic = "\
[  412.100000] BUG: unable to handle kernel NULL pointer dereference at 0000000000000018\n\
[  412.100010] Kernel panic - not syncing: Fatal exception\n";
    env.write_sysfs(
        "var/crash/192.0.2.10-2026-12-06-10_00_00/vmcore-dmesg.txt",
        kdump_panic.as_bytes(),
    );

    let kdump_own_path = env.state_dir.join("kdump_ownership.json");
    assert!(!kdump_own_path.exists());
    assert!(env.list_incident_dirs().is_empty());

    let cfg = env.config_path.to_string_lossy().into_owned();

    // 1. --no-collect --json: exit 0, strictly 0-byte stderr (kills M8), single-line GrabResultV1,
    //    and strictly read-only state_dir (kills M7).
    let out_json_path = env.root.join("grab_json.tar.gz");
    let out_json_str = out_json_path.to_string_lossy().into_owned();
    let json_run = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--json",
        "--config",
        &cfg,
        "-o",
        &out_json_str,
    ]);
    assert!(
        json_run.status.success(),
        "grab --no-collect --json failed: {}",
        String::from_utf8_lossy(&json_run.stderr)
    );
    assert!(
        json_run.stderr.is_empty(),
        "grab --json must emit strictly 0 bytes on stderr (kills M8), got: {:?}",
        String::from_utf8_lossy(&json_run.stderr)
    );
    let stdout_raw = String::from_utf8(json_run.stdout).expect("valid utf-8 json stdout");
    let stdout_trimmed = stdout_raw.trim_end_matches(&['\n', '\r'][..]);
    assert!(
        !stdout_trimmed.is_empty()
            && !stdout_trimmed.contains('\n')
            && !stdout_trimmed.contains('\r'),
        "grab --json stdout must be exact single-line JSON:\n{stdout_raw}"
    );
    let res: GrabResultV1 =
        serde_json::from_str(stdout_trimmed).expect("parse GrabResultV1 from stdout");
    assert!(res.ok);
    assert_eq!(res.output_path, out_json_str);
    let json_tar_bytes = fs::read(&out_json_path).expect("read json output archive");
    assert_eq!(res.size_bytes, json_tar_bytes.len() as u64);
    assert!(res.size_bytes > 0);
    assert_eq!(res.sha256, sha256_hex(&json_tar_bytes));
    assert_eq!(res.sha256.len(), 64);

    assert!(
        env.list_incident_dirs().is_empty(),
        "grab --no-collect must create 0 new incidents (kills M7)"
    );
    assert!(
        !kdump_own_path.exists(),
        "grab --no-collect must NOT create kdump_ownership.json (kills M7)"
    );
    assert_eq!(
        fs::read_to_string(env.state_dir.join("last_boot_id"))
            .expect("read last_boot_id")
            .trim(),
        prev_boot,
        "grab --no-collect must NOT update last_boot_id"
    );

    // 2. --no-collect --quiet: concise summary without diagnostic card.
    let out_quiet_path = env.root.join("grab_quiet.tar.gz");
    let out_quiet_str = out_quiet_path.to_string_lossy().into_owned();
    let quiet_run = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--quiet",
        "--config",
        &cfg,
        "-o",
        &out_quiet_str,
    ]);
    assert!(
        quiet_run.status.success(),
        "grab --no-collect --quiet failed: {}",
        String::from_utf8_lossy(&quiet_run.stderr)
    );
    let quiet_txt = String::from_utf8_lossy(&quiet_run.stdout);
    let quiet_sha = sha256_hex(&fs::read(&out_quiet_path).expect("read quiet archive"));
    assert!(
        quiet_txt.contains("bundle created") && quiet_txt.contains(&quiet_sha),
        "quiet output missing 'bundle created' or sha256:\n{quiet_txt}"
    );
    assert!(
        !quiet_txt.contains("=== HWBOX GRAB"),
        "quiet output must NOT print terminal diagnostic card:\n{quiet_txt}"
    );
    assert!(env.list_incident_dirs().is_empty());
    assert!(!kdump_own_path.exists());

    // 3. Symlink -o target must be rejected cleanly without overwriting target (Unix).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_target = env.root.join("protected_target.keep");
        fs::write(&real_target, b"DO-NOT-OVERWRITE-E2E70").expect("write protected target");
        let link_out = env.root.join("symlink_output.tar.gz");
        symlink(&real_target, &link_out).expect("create symlink output target");
        let link_str = link_out.to_string_lossy().into_owned();
        let sym_run = env.run_hwbox(&["grab", "--no-collect", "--config", &cfg, "-o", &link_str]);
        assert!(
            !sym_run.status.success(),
            "grab -o <symlink> must be rejected"
        );
        assert_eq!(
            fs::read_to_string(&real_target).expect("read protected target"),
            "DO-NOT-OVERWRITE-E2E70",
            "symlink target must never be overwritten"
        );
    }

    // 4. Oversized blackbox.ring (> 16 MiB sparse file) must be rejected cleanly.
    let ring_path = env.state_dir.join("blackbox.ring");
    let oversized_file = fs::File::create(&ring_path).expect("create sparse blackbox.ring");
    oversized_file
        .set_len(16 * 1024 * 1024 + 4096)
        .expect("set_len > 16 MiB");
    drop(oversized_file);

    let out_oversized = env.root.join("grab_oversized.tar.gz");
    let out_oversized_str = out_oversized.to_string_lossy().into_owned();
    let over_run = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--config",
        &cfg,
        "-o",
        &out_oversized_str,
    ]);
    assert!(
        !over_run.status.success(),
        "grab must reject oversized blackbox.ring > 16 MiB"
    );
    assert!(
        !out_oversized.exists(),
        "rejected oversized grab must not leave an output archive behind"
    );
}

#[test]
fn e2e_71_check_zero_subprocess_dashboard_and_idle_poll() {
    let env = TestEnv::new("71-v060-check-dashboard-idle-poll");
    let boot = "b7100001-0000-0000-0000-000000000001";
    env.write_base_host(boot, "node-sim-el7");
    env.write_sysfs("proc/uptime", b"3665.25 7330.50\n");
    env.write_sysfs("proc/cmdline", b"BOOT_IMAGE=/vmlinuz ro idle=poll\n");

    // Enabled drop-in provider whose command creates a sentinel file (MUST NOT execute by default).
    let sentinel = env.root.join("dropin_sentinel_must_not_exist.marker");
    let cmd_toml = toml_string_array(&touch_sentinel_command(&sentinel));
    fs::write(
        env.providers_dir.join("10-hw-probe.toml"),
        format!(
            "name = \"hw-probe\"\n\
             priority = 10\n\
             enabled = true\n\
             require_root_owned = false\n\
             command = {cmd_toml}\n\
             baseline_command = {cmd_toml}\n"
        ),
    )
    .expect("write drop-in provider");

    // 0o600 psk_file under [remote_udp].
    const PSK_CANARY: &str = "SUPER-SECRET-PSK-E2E71-NEVER-PRINT";
    let psk_path = env.root.join("e2e71_remote.psk");
    write_test_psk_file(&psk_path, PSK_CANARY.as_bytes());

    env.write_config(&[env.providers_dir.as_path()], None, 50);
    let mut cfg_text = fs::read_to_string(&env.config_path).expect("read hwbox.toml");
    cfg_text.push_str(&format!(
        "\n[remote_udp]\n\
         enabled = true\n\
         targets = [\"192.0.2.10:51400\"]\n\
         psk_file = {}\n\
         send_every_n_frames = 1\n",
        toml_quote(&psk_path),
    ));
    fs::write(&env.config_path, cfg_text).expect("write hwbox.toml");

    // Local blackbox.ring with 8 valid telemetry frames (high cpu_busy without pkg_power ->
    // idle=poll downgrades waveform to normal and prints the host /proc/cmdline note).
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs() as i64;
    let mut frames = Vec::new();
    for i in 0..8u64 {
        let mut f = IngestFrameV1::new_telemetry(
            1 + i,
            boot,
            (100 + i) * 1_000_000_000,
            (now_s - 10 + i as i64) * 1_000_000_000,
        );
        f.provider_kind = PROVIDER_NATIVE;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_cpu_temp_max_mc(Some(67_000));
        f.set_cpu_busy_bp(Some(10_000));
        frames.push(f);
    }
    env.write_ring(&frames, 32);

    // 1 stored incident.
    let inc_id = "20261206T080000Z-0001-b7100001";
    write_v060_seeded_incident(
        &env.state_dir,
        inc_id,
        boot,
        1_796_544_000,
        "node-sim-el7",
        "P4 silent_hard_reset on node-sim-el7",
        "SIM-SER-7101",
        false,
    );
    let incidents_before = env.list_incident_dirs();

    let cfg = env.config_path.to_string_lossy().into_owned();

    // 1. Default `hwbox check --config <cfg>`
    let out_def = env.run_hwbox(&["check", "--config", &cfg]);
    assert!(
        out_def.status.success(),
        "hwbox check failed: {}",
        String::from_utf8_lossy(&out_def.stderr)
    );
    assert!(
        !sentinel.exists(),
        "default hwbox check MUST spawn 0 subprocesses (kills M9): sentinel exists"
    );
    assert_eq!(
        env.list_incident_dirs(),
        incidents_before,
        "hwbox check must leave incidents/ untouched"
    );
    assert!(
        !env.state_dir.join("last_boot_id").exists(),
        "hwbox check must not create last_boot_id"
    );
    assert!(
        !env.state_dir.join("kdump_ownership.json").exists(),
        "hwbox check must not create kdump_ownership.json"
    );

    let stdout_def = String::from_utf8_lossy(&out_def.stdout);
    let stderr_def = String::from_utf8_lossy(&out_def.stderr);
    assert!(
        !stdout_def.contains(PSK_CANARY) && !stderr_def.contains(PSK_CANARY),
        "hwbox check leaked PSK secret"
    );
    assert!(
        !stdout_def.contains("DROP-IN PROVIDER TESTS"),
        "default hwbox check must NOT run or print DROP-IN PROVIDER TESTS (kills M9):\n{stdout_def}"
    );
    for needle in [
        "=== HWBOX CHECK",
        "=== LIVE TELEMETRY & TAIL ===",
        "(host /proc/cmdline idle=poll applied)",
        "Latest Frames (5 shown):",
        "Seq | Wall(UTC)",
        "=== LATEST INCIDENT ===",
        inc_id,
        "=== READINESS & PROVIDERS ===",
        "Summary: OK=",
    ] {
        assert!(
            stdout_def.contains(needle),
            "default hwbox check missing '{needle}':\n{stdout_def}"
        );
    }
    // Verify exactly 5 frame rows (seq 4..=8) shown in the default 5-row tail table.
    let frame_block = stdout_def
        .split("Seq | Wall(UTC)")
        .nth(1)
        .expect("frame table block")
        .split("=== LATEST INCIDENT ===")
        .next()
        .expect("frame table before LATEST INCIDENT");
    let data_rows: Vec<&str> = frame_block
        .lines()
        .filter(|l| l.contains("| telemetry"))
        .collect();
    assert_eq!(
        data_rows.len(),
        5,
        "expected 5-row tail frame table by default:\n{frame_block}"
    );
    // Default mode collapses [OK] and [INFO] checks under READINESS & PROVIDERS.
    let readiness_def = stdout_def
        .split("=== READINESS & PROVIDERS ===")
        .nth(1)
        .expect("readiness block");
    assert!(
        !readiness_def.contains("  [OK  ]") && !readiness_def.contains("  [INFO]"),
        "default hwbox check must collapse [OK]/[INFO] checks:\n{readiness_def}"
    );

    // 2. `hwbox check --verbose --config <cfg>`: expands [OK]/[INFO] checks.
    let out_verb = env.run_hwbox(&["check", "--verbose", "--config", &cfg]);
    assert!(
        out_verb.status.success(),
        "hwbox check --verbose failed: {}",
        String::from_utf8_lossy(&out_verb.stderr)
    );
    assert!(
        !sentinel.exists(),
        "hwbox check --verbose must still spawn 0 subprocesses"
    );
    let stdout_verb = String::from_utf8_lossy(&out_verb.stdout);
    assert!(
        !stdout_verb.contains(PSK_CANARY),
        "hwbox check --verbose leaked PSK secret"
    );
    assert!(
        !stdout_verb.contains("DROP-IN PROVIDER TESTS"),
        "hwbox check --verbose must NOT run or print DROP-IN PROVIDER TESTS (kills M9):\n{stdout_verb}"
    );
    let readiness_verb = stdout_verb
        .split("=== READINESS & PROVIDERS ===")
        .nth(1)
        .expect("verbose readiness block");
    assert!(
        readiness_verb.contains("  [OK  ]") && readiness_verb.contains("blackbox_ring"),
        "hwbox check --verbose must expand [OK] checks:\n{readiness_verb}"
    );
    assert!(
        readiness_verb.contains("contents not read"),
        "verbose remote_udp check must prove zero PSK read:\n{readiness_verb}"
    );

    // 3. `hwbox check --frames 0 --config <cfg>`: hides the frame table.
    let out_f0 = env.run_hwbox(&["check", "--frames", "0", "--config", &cfg]);
    assert!(
        out_f0.status.success(),
        "hwbox check --frames 0 failed: {}",
        String::from_utf8_lossy(&out_f0.stderr)
    );
    let stdout_f0 = String::from_utf8_lossy(&out_f0.stdout);
    assert!(
        !stdout_f0.contains("Seq | Wall(UTC)") && !stdout_f0.contains("Latest Frames"),
        "hwbox check --frames 0 must hide the frame table:\n{stdout_f0}"
    );

    // 4. `hwbox check --frames 21 --config <cfg>`: out-of-range -> non-zero exit.
    let out_f21 = env.run_hwbox(&["check", "--frames", "21", "--config", &cfg]);
    assert!(
        !out_f21.status.success(),
        "hwbox check --frames 21 must fail with non-zero exit"
    );

    // 5. Positive control: explicitly passing `--test-providers` DOES execute the drop-in
    //    and creates the sentinel file, proving the negative assertions above are non-vacuous.
    let out_tp = env.run_hwbox(&["check", "--test-providers", "--config", &cfg]);
    assert!(
        out_tp.status.success(),
        "hwbox check --test-providers positive control failed: {}",
        String::from_utf8_lossy(&out_tp.stderr)
    );
    assert!(
        sentinel.exists(),
        "sentinel command must create sentinel file when --test-providers executes it"
    );
    assert!(
        String::from_utf8_lossy(&out_tp.stdout).contains("DROP-IN PROVIDER TESTS"),
        "check --test-providers must render DROP-IN PROVIDER TESTS section"
    );
}

#[test]
fn e2e_72_check_json_strict_exit_codes_and_test_providers() {
    use hwbox_proto::report::{CheckReportV1, CHECK_REPORT_SCHEMA_VERSION};

    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs() as i64;

    // 1. Healthy active node: fresh ring frame, enabled systemd units, 0 doctor fails ->
    //    exit 0, 0-byte stderr (kills M12), valid 1-line CheckReportV1 matching Draft-07 schema.
    {
        let env = TestEnv::new("72a-v060-check-strict-healthy");
        let boot = "b7200001-0000-0000-0000-000000000001";
        env.write_base_host(boot, "node-sim-amd");
        env.write_sysfs("proc/uptime", b"4200.00 8400.00\n");
        env.write_sysfs("usr/lib/systemd/system/hwbox-watch.service", b"[Unit]\n");
        env.write_sysfs(
            "etc/systemd/system/multi-user.target.wants/hwbox-watch.service",
            b"[Unit]\n",
        );
        env.write_sysfs(
            "etc/systemd/system/multi-user.target.wants/hwbox-collect.service",
            b"[Unit]\n",
        );

        let mut f =
            IngestFrameV1::new_telemetry(1, boot, 50_000_000_000, (now_s - 2) * 1_000_000_000);
        f.provider_kind = PROVIDER_NATIVE;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_cpu_temp_max_mc(Some(64_000));
        f.set_pkg_power_mw(Some(210_000));
        env.write_ring(&[f], 16);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let out = env.run_hwbox(&["check", "--json", "--strict", "--config", &cfg]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "healthy strict check must exit 0: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "check --json --strict must emit 0 bytes on stderr (kills M12): {:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        let raw_stdout = String::from_utf8(out.stdout).expect("valid utf-8 stdout");
        let line = raw_stdout.trim_end_matches(&['\n', '\r'][..]);
        assert!(
            !line.is_empty() && !line.contains('\n') && !line.contains('\r'),
            "check --json must emit exact 1-line JSON:\n{raw_stdout}"
        );

        let rep: CheckReportV1 = serde_json::from_str(line).expect("parse CheckReportV1");
        assert_eq!(rep.schema_version, CHECK_REPORT_SCHEMA_VERSION);
        assert_eq!(rep.hwbox_version, hwbox_proto::PRODUCT_VERSION);
        assert!(!rep.checked_at_utc.is_empty());
        assert_eq!(rep.host.hostname, "node-sim-amd");
        assert!(
            rep.strict_ok,
            "expected strict_ok == true, reasons={:?}",
            rep.strict_reasons
        );
        assert!(rep.strict_reasons.is_empty());
        assert!(rep.ring_exists);
        assert!(rep.ring_valid_frames > 0);
        assert_eq!(rep.doctor_fail_count, 0);
        assert!(!rep.doctor_checks.is_empty());

        assert_json_stdin_matches_draft7_schema("schemas/check-report-v1.schema.json", line);
    }

    // 2. Stale ring (> 120s old) AND systemd_units installed-but-not-enabled ->
    //    exit 2 (kills M11), 0-byte stderr (kills M12), strict_ok == false, reasons populated.
    {
        let env = TestEnv::new("72b-v060-check-strict-stale-systemd");
        let boot = "b7200002-0000-0000-0000-000000000002";
        env.write_base_host(boot, "node-sim-el7");
        env.write_sysfs("proc/uptime", b"4200.00 8400.00\n");
        // Unit file installed WITHOUT multi-user.target.wants -> systemd_units warn.
        env.write_sysfs("usr/lib/systemd/system/hwbox-watch.service", b"[Unit]\n");

        let mut f_stale =
            IngestFrameV1::new_telemetry(1, boot, 50_000_000_000, (now_s - 300) * 1_000_000_000);
        f_stale.provider_kind = PROVIDER_NATIVE;
        f_stale.provider_state = PROVIDER_STATE_OK;
        f_stale.set_cpu_temp_max_mc(Some(66_000));
        env.write_ring(&[f_stale], 16);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let out = env.run_hwbox(&["check", "--json", "--strict", "--config", &cfg]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "stale+systemd_warn strict check must exit 2 (kills M11): stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "failing check --json --strict must still emit 0 bytes on stderr (kills M12): {:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        let raw_stdout = String::from_utf8(out.stdout).expect("valid utf-8 stdout");
        let line = raw_stdout.trim_end_matches(&['\n', '\r'][..]);
        assert!(!line.is_empty() && !line.contains('\n') && !line.contains('\r'));

        let rep: CheckReportV1 =
            serde_json::from_str(line).expect("parse strict-fail CheckReportV1");
        assert!(!rep.strict_ok);
        assert!(
            rep.strict_reasons
                .iter()
                .any(|r| r.contains("blackbox_ring_stale")),
            "expected blackbox_ring_stale in strict_reasons: {:?}",
            rep.strict_reasons
        );
        assert!(
            rep.strict_reasons
                .iter()
                .any(|r| r.contains("systemd_units")),
            "expected systemd_units reason in strict_reasons: {:?}",
            rep.strict_reasons
        );

        assert_json_stdin_matches_draft7_schema("schemas/check-report-v1.schema.json", line);
    }

    // 3. `hwbox check --test-providers --config <cfg>` runs enabled drop-in and prints live probe.
    {
        let env = TestEnv::new("72c-v060-check-test-providers");
        env.write_base_host("b7200003-0000-0000-0000-000000000003", "node-sim-amd");
        env.write_sysfs("proc/uptime", b"500.00 1000.00\n");

        let payload = env.root.join("probe_live.json");
        fs::write(
            &payload,
            r#"{"ok":true,"pkg_w":285.5,"cpu_c":72.0,"oc":{"active":true,"vcore_offset_mv":-20}}"#,
        )
        .expect("write probe payload");
        let cmd_toml = toml_string_array(&json_print_command(&payload));
        fs::write(
            env.providers_dir.join("10-hw-probe.toml"),
            format!(
                "name = \"hw-probe\"\n\
                 priority = 10\n\
                 enabled = true\n\
                 require_root_owned = false\n\
                 ok_pointer = \"/ok\"\n\
                 command = {cmd_toml}\n\
                 [map]\n\
                 pkg_power_w = \"/pkg_w\"\n\
                 cpu_temp_max_c = \"/cpu_c\"\n\
                 oc_active = \"/oc/active\"\n\
                 vcore_offset_mv = \"/oc/vcore_offset_mv\"\n"
            ),
        )
        .expect("write drop-in");

        const PSK_CANARY: &str = "SUPER-SECRET-PSK-E2E72-NEVER-READ";
        let psk_path = env.root.join("e2e72_remote.psk");
        write_test_psk_file(&psk_path, PSK_CANARY.as_bytes());
        env.write_config(&[env.providers_dir.as_path()], None, 50);
        let mut cfg_text = fs::read_to_string(&env.config_path).expect("read hwbox.toml");
        cfg_text.push_str(&format!(
            "\n[remote_udp]\n\
             enabled = true\n\
             targets = [\"192.0.2.10:51400\"]\n\
             psk_file = {}\n\
             send_every_n_frames = 1\n",
            toml_quote(&psk_path),
        ));
        fs::write(&env.config_path, cfg_text).expect("write hwbox.toml");

        let cfg = env.config_path.to_string_lossy().into_owned();
        let out = env.run_hwbox(&["check", "--test-providers", "--config", &cfg]);
        assert!(
            out.status.success(),
            "hwbox check --test-providers failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout_txt = String::from_utf8_lossy(&out.stdout);
        for needle in [
            "DROP-IN PROVIDER TESTS (providers.d):",
            "hw-probe",
            "[OK",
            "pkg=285.5W",
            "oc_active=true",
            "vcore_offset=-20mV",
        ] {
            assert!(
                stdout_txt.contains(needle),
                "check --test-providers output missing '{needle}':\n{stdout_txt}"
            );
        }
        assert!(
            !stdout_txt.contains(PSK_CANARY),
            "check --test-providers must never leak PSK secret"
        );
    }
}

#[test]
fn e2e_73_cli_help_quick_commands_and_backward_compat() {
    use hwbox_proto::report::BundleIndexV1;

    // 1. `hwbox --help-all` puts QUICK COMMANDS (Recommended) before CORE & ADVANCED COMMANDS,
    //    with both `grab` and `check` inside QUICK COMMANDS; compact `hwbox --help` stays concise.
    let compact_out = Command::new(hwbox_bin())
        .arg("--help")
        .output()
        .expect("run hwbox --help");
    assert!(
        compact_out.status.success(),
        "hwbox --help failed: {}",
        String::from_utf8_lossy(&compact_out.stderr)
    );
    let compact_txt = String::from_utf8_lossy(&compact_out.stdout);
    assert!(
        compact_txt.contains("USAGE:")
            && compact_txt.contains("COMMANDS:")
            && compact_txt.contains("grab")
            && compact_txt.contains("check")
            && compact_txt.contains("--help-all"),
        "unexpected compact hwbox --help:\n{compact_txt}"
    );
    assert!(
        compact_txt.lines().count() <= 30,
        "compact hwbox --help exceeded 30 lines ({}):\n{compact_txt}",
        compact_txt.lines().count()
    );

    let help_out = Command::new(hwbox_bin())
        .arg("--help-all")
        .output()
        .expect("run hwbox --help-all");
    assert!(
        help_out.status.success(),
        "hwbox --help-all failed: {}",
        String::from_utf8_lossy(&help_out.stderr)
    );
    let help_txt = String::from_utf8_lossy(&help_out.stdout);
    let quick_pos = help_txt
        .find("QUICK COMMANDS (Recommended)")
        .expect("missing QUICK COMMANDS (Recommended) in hwbox --help-all");
    let core_pos = help_txt
        .find("CORE & ADVANCED COMMANDS")
        .expect("missing CORE & ADVANCED COMMANDS in hwbox --help-all");
    assert!(
        quick_pos < core_pos,
        "QUICK COMMANDS (Recommended) must appear BEFORE CORE & ADVANCED COMMANDS:\n{help_txt}"
    );
    let quick_section = &help_txt[quick_pos..core_pos];
    assert!(
        quick_section.contains("grab") && quick_section.contains("check"),
        "QUICK COMMANDS section must list both grab and check:\n{quick_section}"
    );

    // 2. Verify 0-regression backward compatibility across existing subcommands on a
    //    2-incident + ring fixture state directory.
    let env = TestEnv::new("73-v060-backward-compat");
    let boot1 = "b7300001-0000-0000-0000-000000000001";
    let boot2 = "b7300002-0000-0000-0000-000000000002";
    env.write_base_host(boot2, "node-sim-amd");
    env.write_sysfs("proc/uptime", b"1500.00 3000.00\n");
    env.write_sysfs(
        "hwbox_fixture/live_kmsg.log",
        b"[  100.100000] node-sim-amd kernel: sim_live_ok\n",
    );

    let inc1 = "20261206T010000Z-0001-b7300001";
    let inc2 = "20261206T020000Z-0001-b7300002";
    write_v060_seeded_incident(
        &env.state_dir,
        inc1,
        boot1,
        1_796_518_800,
        "node-sim-amd",
        "P4 silent_hard_reset on node-sim-amd (#1)",
        "SIM-SER-7301",
        false,
    );
    write_v060_seeded_incident(
        &env.state_dir,
        inc2,
        boot2,
        1_796_522_400,
        "node-sim-amd",
        "P4 silent_hard_reset on node-sim-amd (#2)",
        "SIM-SER-7301",
        false,
    );
    fs::write(env.state_dir.join("last_boot_id"), format!("{boot2}\n"))
        .expect("write last_boot_id");

    let mut f =
        IngestFrameV1::new_telemetry(1, boot2, 20_000_000_000, 1_796_522_390_i64 * 1_000_000_000);
    f.provider_kind = PROVIDER_NATIVE;
    f.provider_state = PROVIDER_STATE_OK;
    f.set_cpu_temp_max_mc(Some(65_000));
    env.write_ring(&[f], 16);

    let cfg = env.config_path.to_string_lossy().into_owned();
    let state = env.state_dir.to_string_lossy().into_owned();

    // 2a. `hwbox bundle --live`
    let live_tar = env.root.join("compat_live.tar.gz");
    let live_tar_str = live_tar.to_string_lossy().into_owned();
    let live_out = env.run_hwbox(&[
        "bundle",
        "--live",
        "-o",
        &live_tar_str,
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(
        live_out.status.success(),
        "bundle --live regression: {}",
        String::from_utf8_lossy(&live_out.stderr)
    );
    let live_entries = read_tar_gz_entries(&live_tar);
    assert!(live_entries
        .iter()
        .any(|(p, _)| p.ends_with("/live_report.json")));

    // 2b. `hwbox bundle --last 2`
    let last2_tar = env.root.join("compat_last2.tar.gz");
    let last2_tar_str = last2_tar.to_string_lossy().into_owned();
    let last2_out = env.run_hwbox(&[
        "bundle",
        "--last",
        "2",
        "--no-collect",
        "-o",
        &last2_tar_str,
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(
        last2_out.status.success(),
        "bundle --last 2 regression: {}",
        String::from_utf8_lossy(&last2_out.stderr)
    );
    let last2_entries = read_tar_gz_entries(&last2_tar);
    let (_, idx_bytes) = last2_entries
        .iter()
        .find(|(p, _)| p.ends_with("/index.json"))
        .expect("missing index.json in bundle --last 2");
    let idx: BundleIndexV1 = serde_json::from_slice(idx_bytes).expect("parse BundleIndexV1");
    assert_eq!(idx.incident_count, 2);

    // 2c. `hwbox triage`
    let triage_out = env.run_hwbox(&["triage", "--config", &cfg, "--state-dir", &state]);
    assert!(
        triage_out.status.success(),
        "triage regression: {}",
        String::from_utf8_lossy(&triage_out.stderr)
    );
    assert!(String::from_utf8_lossy(&triage_out.stdout).contains(inc2));

    // 2d. `hwbox analyze latest`
    let analyze_out =
        env.run_hwbox(&["analyze", "latest", "--config", &cfg, "--state-dir", &state]);
    assert!(
        analyze_out.status.success(),
        "analyze latest regression: {}",
        String::from_utf8_lossy(&analyze_out.stderr)
    );
    assert!(String::from_utf8_lossy(&analyze_out.stdout).contains(inc2));

    // 2e. `hwbox doctor`
    let doctor_out = env.run_hwbox(&["doctor", "--config", &cfg, "--state-dir", &state]);
    assert!(
        doctor_out.status.success(),
        "doctor regression: {}",
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    assert!(String::from_utf8_lossy(&doctor_out.stdout).contains("TELEMETRY PROVIDER CHAIN"));

    // 2f. `hwbox api status --api 1` (exit 0 + strictly 0-byte stderr)
    let api_out = env.run_hwbox(&["api", "status", "--api", "1", "--state-dir", &state]);
    assert!(
        api_out.status.success(),
        "api status regression: {}",
        String::from_utf8_lossy(&api_out.stderr)
    );
    assert!(
        api_out.stderr.is_empty(),
        "api status must emit 0 bytes on stderr: {:?}",
        String::from_utf8_lossy(&api_out.stderr)
    );
    let api_val: Value = serde_json::from_slice(&api_out.stdout).expect("parse api status JSON");
    assert_eq!(api_val["ok"], true);
    assert_eq!(api_val["product_version"], hwbox_proto::PRODUCT_VERSION);
    assert_eq!(api_val["data"]["incident_count"], 2);
    assert_eq!(api_val["data"]["ring_exists"], true);
}

#[test]
fn e2e_74_v060_schemas_and_backward_compat_v033_to_v050() {
    use hwbox_proto::report::{
        CheckReportV1, GrabManifestV1, CHECK_REPORT_SCHEMA_VERSION, GRAB_MANIFEST_SCHEMA_VERSION,
    };

    // 1. Live `GrabManifestV1` (from `hwbox grab` manifest.json) and live `CheckReportV1`
    //    (from `hwbox check --json`) -> Rust roundtrip + Draft-07 schema validation.
    {
        let env = TestEnv::new("74-v060-live-schemas");
        let boot1 = "b7400001-0000-0000-0000-000000000001";
        let boot2 = "b7400002-0000-0000-0000-000000000002";
        env.write_base_host(boot2, "node-sim-amd");
        env.write_sysfs("proc/uptime", b"3600.00 7200.00\n");
        env.write_sysfs("proc/cmdline", b"BOOT_IMAGE=/vmlinuz ro idle=poll\n");
        env.write_sysfs(
            "hwbox_fixture/live_kmsg.log",
            b"[  100.100000] node-sim-amd kernel: worker_bin_a[7401]: segfault at 7f0011112222 ip 00007f0000401000 sp 00007fff12345600 error 4 in worker_bin_a[400000+10000]\n\
[  101.200000] node-sim-amd kernel: worker_bin_b[7402]: segfault at 7f0033334444 ip 00007f0000501000 sp 00007fff12345700 error 4 in worker_bin_b[500000+10000]\n",
        );

        let mut wtmp_bytes = Vec::with_capacity(UTMP_RECORD_SIZE * 2);
        wtmp_bytes.extend_from_slice(&make_utmp_record(
            UT_RUN_LVL,
            0,
            "~",
            "shutdown",
            "node-sim-amd",
            1_796_540_000,
        ));
        wtmp_bytes.extend_from_slice(&make_utmp_record(
            UT_BOOT_TIME,
            0,
            "~",
            "reboot",
            "node-sim-amd",
            1_796_540_060,
        ));
        env.write_sysfs("var/log/wtmp", &wtmp_bytes);

        write_v060_seeded_incident(
            &env.state_dir,
            "20261206T010000Z-0001-b7400001",
            boot1,
            1_796_518_800,
            "node-sim-amd",
            "P4 silent_hard_reset on node-sim-amd (#1)",
            "SIM-SER-7401",
            false,
        );
        write_v060_seeded_incident(
            &env.state_dir,
            "20261206T020000Z-0001-b7400002",
            boot2,
            1_796_522_400,
            "node-sim-amd",
            "P4 silent_hard_reset on node-sim-amd (#2)",
            "SIM-SER-7401",
            false,
        );
        fs::write(env.state_dir.join("last_boot_id"), format!("{boot2}\n"))
            .expect("write last_boot_id");

        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_secs() as i64;
        let mut f =
            IngestFrameV1::new_telemetry(1, boot2, 30_000_000_000, (now_s - 3) * 1_000_000_000);
        f.provider_kind = PROVIDER_NATIVE;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_cpu_temp_max_mc(Some(68_000));
        f.set_pkg_power_mw(Some(240_000));
        env.write_ring(&[f], 16);

        let cfg = env.config_path.to_string_lossy().into_owned();
        let grab_tar = env.root.join("v060_schema_grab.tar.gz");
        let grab_tar_str = grab_tar.to_string_lossy().into_owned();
        let grab_out = env.run_hwbox(&[
            "grab",
            "--no-collect",
            "-o",
            &grab_tar_str,
            "--config",
            &cfg,
        ]);
        assert!(
            grab_out.status.success(),
            "grab failed in e2e_74: {}",
            String::from_utf8_lossy(&grab_out.stderr)
        );
        let grab_entries = read_tar_gz_entries(&grab_tar);
        let (_, manifest_bytes) = grab_entries
            .iter()
            .find(|(p, _)| p.ends_with("/manifest.json"))
            .expect("missing manifest.json in grab archive");
        let manifest_raw = String::from_utf8(manifest_bytes.clone()).expect("utf-8 manifest.json");
        assert_json_stdin_matches_draft7_schema(
            "schemas/grab-manifest-v1.schema.json",
            &manifest_raw,
        );
        let parsed_manifest: GrabManifestV1 =
            serde_json::from_str(&manifest_raw).expect("deserialize GrabManifestV1");
        assert_eq!(parsed_manifest.schema_version, GRAB_MANIFEST_SCHEMA_VERSION);
        assert_eq!(parsed_manifest.hwbox_version, hwbox_proto::PRODUCT_VERSION);
        assert_eq!(parsed_manifest.mode, "unified_grab");
        assert_eq!(parsed_manifest.incident_count, 2);
        let reser_manifest =
            serde_json::to_string(&parsed_manifest).expect("reserialize GrabManifestV1");
        let rt_manifest: GrabManifestV1 =
            serde_json::from_str(&reser_manifest).expect("roundtrip GrabManifestV1");
        assert_eq!(rt_manifest, parsed_manifest);
        assert_json_stdin_matches_draft7_schema(
            "schemas/grab-manifest-v1.schema.json",
            &reser_manifest,
        );

        let check_out = env.run_hwbox(&["check", "--json", "--config", &cfg]);
        assert!(
            check_out.status.success(),
            "check --json failed in e2e_74: {}",
            String::from_utf8_lossy(&check_out.stderr)
        );
        assert!(check_out.stderr.is_empty());
        let check_raw = String::from_utf8(check_out.stdout).expect("utf-8 check stdout");
        let check_line = check_raw.trim_end_matches(&['\n', '\r'][..]);
        assert_json_stdin_matches_draft7_schema("schemas/check-report-v1.schema.json", check_line);
        let parsed_check: CheckReportV1 =
            serde_json::from_str(check_line).expect("deserialize CheckReportV1");
        assert_eq!(parsed_check.schema_version, CHECK_REPORT_SCHEMA_VERSION);
        assert_eq!(parsed_check.hwbox_version, hwbox_proto::PRODUCT_VERSION);
        assert!(parsed_check.idle_poll_applied);
        assert!(parsed_check.latest_incident.is_some());
        let reser_check = serde_json::to_string(&parsed_check).expect("reserialize CheckReportV1");
        let rt_check: CheckReportV1 =
            serde_json::from_str(&reser_check).expect("roundtrip CheckReportV1");
        assert_eq!(rt_check, parsed_check);
        assert_json_stdin_matches_draft7_schema(
            "schemas/check-report-v1.schema.json",
            &reser_check,
        );
    }

    // 2. Historical v0.3.3, v0.4.0, v0.4.1, and v0.5.0 IncidentReport JSON fixtures:
    //    verify lossless Rust deserialization + roundtrip + Draft-07 validation.
    let v033_json = r#"{
  "schema_version": 1,
  "incident_id": "20261115T080000Z-0001-a1b2c3d4",
  "kind": "boot_collect",
  "created_at_s": 1763193600,
  "boot_id": "a1b2c3d4-0000-0000-0000-000000000002",
  "prev_boot_id": "a1b2c3d4-0000-0000-0000-000000000001",
  "host": {
    "hostname": "node-sim-el7",
    "kernel": "6.8.0-sim",
    "arch": "x86_64",
    "lockdown": "none",
    "secure_boot": false
  },
  "verdict": {
    "priority": "P4",
    "category": "silent_hard_reset",
    "confidence": "low",
    "summary": "P4 silent_hard_reset: legacy v0.3.3 fixture",
    "primary_evidence_ids": [],
    "secondary_evidence_ids": [],
    "conflicts": []
  },
  "bmc_clock": {
    "bmc_present": false,
    "bmc_clock_valid": false,
    "delta_s": null,
    "host_sample_s": null,
    "bmc_sample_s": null
  },
  "silent_reset_summary": null,
  "baseline_snapshot": null,
  "correlations": [],
  "timeline": [],
  "events": [],
  "collectors_status": []
}"#;
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", v033_json);
    let parsed_v033: IncidentReport =
        serde_json::from_str(v033_json).expect("deserialize v0.3.3 IncidentReport");
    assert!(parsed_v033.attribution.is_none());
    assert!(parsed_v033.oc_posture.is_none());
    assert!(parsed_v033.kernel_cmdline_flags.is_none());
    assert!(parsed_v033.userspace_crashes.is_none());
    let reser_v033 = serde_json::to_string(&parsed_v033).expect("reserialize v0.3.3");
    assert_eq!(
        serde_json::from_str::<IncidentReport>(&reser_v033).expect("roundtrip v0.3.3"),
        parsed_v033
    );
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", &reser_v033);

    let v040_json = r#"{
  "schema_version": 1,
  "incident_id": "20261202T090000Z-0001-b4000000",
  "kind": "boot_collect",
  "created_at_s": 1764666000,
  "boot_id": "b4000000-0000-0000-0000-000000000002",
  "prev_boot_id": "b4000000-0000-0000-0000-000000000001",
  "host": {
    "hostname": "node-sim-amd",
    "kernel": "6.8.0-sim",
    "arch": "x86_64",
    "lockdown": "none",
    "secure_boot": false
  },
  "verdict": {
    "priority": "P3",
    "category": "kernel_software_fault",
    "confidence": "medium",
    "summary": "P3 kernel_software_fault: legacy v0.4.0 fixture",
    "primary_evidence_ids": ["swfault-0"],
    "secondary_evidence_ids": [],
    "conflicts": []
  },
  "bmc_clock": {
    "bmc_present": false,
    "bmc_clock_valid": false,
    "delta_s": null,
    "host_sample_s": null,
    "bmc_sample_s": null
  },
  "silent_reset_summary": null,
  "baseline_snapshot": null,
  "correlations": [],
  "timeline": [],
  "events": [],
  "collectors_status": [],
  "attribution": {
    "primary": "software_kernel",
    "confidence": "high",
    "scores": {
      "software_kernel": 70,
      "hardware_oc_suspected": 0,
      "hardware_stock_defect": 0,
      "external_ops": 0
    },
    "evidence": [
      {
        "target": "software_kernel",
        "delta": 70,
        "code": "sw_fatal_without_hw",
        "reason": "Fatal kernel/driver software fault observed with no P1/P2 hardware fault"
      }
    ],
    "summary": "Attributed to software_kernel (confidence=high, score=70, runner-up=0)"
  },
  "oc_posture": {
    "status": "stock",
    "signals": [],
    "mem_rated_mts": 4800,
    "mem_configured_mts": 4800
  }
}"#;
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", v040_json);
    let parsed_v040: IncidentReport =
        serde_json::from_str(v040_json).expect("deserialize v0.4.0 IncidentReport");
    assert!(parsed_v040.attribution.is_some());
    assert!(parsed_v040.oc_posture.is_some());
    assert!(parsed_v040.kernel_cmdline_flags.is_none());
    assert!(parsed_v040.userspace_crashes.is_none());
    let reser_v040 = serde_json::to_string(&parsed_v040).expect("reserialize v0.4.0");
    assert_eq!(
        serde_json::from_str::<IncidentReport>(&reser_v040).expect("roundtrip v0.4.0"),
        parsed_v040
    );
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", &reser_v040);

    let v041_json = r#"{
  "schema_version": 1,
  "incident_id": "20261205T090000Z-0001-b4100000",
  "kind": "boot_collect",
  "created_at_s": 1764925200,
  "boot_id": "b4100000-0000-0000-0000-000000000002",
  "prev_boot_id": "b4100000-0000-0000-0000-000000000001",
  "host": {
    "hostname": "node-sim-el7",
    "kernel": "3.10.0-sim.el7.x86_64",
    "arch": "x86_64",
    "lockdown": "none",
    "secure_boot": false
  },
  "verdict": {
    "priority": "P3",
    "category": "kernel_software_fault",
    "confidence": "medium",
    "summary": "P3 kernel_software_fault: legacy v0.4.1 fixture with SDC pointer corruption",
    "primary_evidence_ids": ["swfault-0"],
    "secondary_evidence_ids": [],
    "conflicts": []
  },
  "bmc_clock": {
    "bmc_present": false,
    "bmc_clock_valid": false,
    "delta_s": null,
    "host_sample_s": null,
    "bmc_sample_s": null
  },
  "silent_reset_summary": null,
  "baseline_snapshot": null,
  "correlations": [],
  "timeline": [],
  "events": [],
  "collectors_status": [],
  "software_faults": [
    {
      "kind": "kernel_oops_bug",
      "culprit_module": null,
      "rip_symbol": "__tlb_remove_page+0xa/0xa0",
      "cpu_id": 8,
      "task_comm": "worker_bin_a",
      "source": "journal_kernel_err",
      "raw_excerpt": "BUG: unable to handle kernel paging request at 000000001e033df8",
      "suspected_hw_corruption": true,
      "hw_corruption_reason": "upper_32bit_zeroed_stack_ptr",
      "cr2_hex": "0x000000001e033df8",
      "rsp_hex": "0xffffa0431e033c60"
    }
  ],
  "oc_posture": {
    "status": "stock",
    "signals": ["partial_baseline_no_power_telemetry"],
    "mem_rated_mts": 4800,
    "mem_configured_mts": 4800,
    "power_baseline_observed": false
  },
  "kernel_cmdline_flags": {
    "idle_poll": true,
    "mce_ignore_ce": true,
    "nmi_watchdog_disabled": false,
    "nosoftlockup": false,
    "noht": false,
    "flags": ["idle=poll", "mce=ignore_ce"]
  },
  "stale_kdump_ignored": ["192.0.2.10-2026-12-04-08_00_00"]
}"#;
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", v041_json);
    let parsed_v041: IncidentReport =
        serde_json::from_str(v041_json).expect("deserialize v0.4.1 IncidentReport");
    assert!(parsed_v041.kernel_cmdline_flags.is_some());
    assert!(parsed_v041.software_faults[0].suspected_hw_corruption);
    assert_eq!(parsed_v041.stale_kdump_ignored.len(), 1);
    assert!(parsed_v041.userspace_crashes.is_none());
    let reser_v041 = serde_json::to_string(&parsed_v041).expect("reserialize v0.4.1");
    assert_eq!(
        serde_json::from_str::<IncidentReport>(&reser_v041).expect("roundtrip v0.4.1"),
        parsed_v041
    );
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", &reser_v041);

    let v050_json = r#"{
  "schema_version": 1,
  "incident_id": "20261206T090000Z-0001-b5000000",
  "kind": "boot_collect",
  "created_at_s": 1765011600,
  "boot_id": "b5000000-0000-0000-0000-000000000002",
  "prev_boot_id": "b5000000-0000-0000-0000-000000000001",
  "host": {
    "hostname": "node-sim-amd",
    "kernel": "6.8.0-sim",
    "arch": "x86_64",
    "lockdown": "none",
    "secure_boot": false
  },
  "verdict": {
    "priority": "P4",
    "category": "silent_hard_reset",
    "confidence": "medium",
    "summary": "P4 silent_hard_reset: legacy v0.5.0 fixture with userspace crash storm",
    "primary_evidence_ids": [],
    "secondary_evidence_ids": [],
    "conflicts": []
  },
  "bmc_clock": {
    "bmc_present": false,
    "bmc_clock_valid": false,
    "delta_s": null,
    "host_sample_s": null,
    "bmc_sample_s": null
  },
  "silent_reset_summary": null,
  "baseline_snapshot": null,
  "correlations": [],
  "timeline": [],
  "events": [],
  "collectors_status": [],
  "userspace_crashes": {
    "total_crashes": 4,
    "sigsegv_count": 2,
    "sigill_count": 2,
    "sigbus_count": 0,
    "pointer_anomaly_count": 1,
    "distinct_binaries": ["worker_bin_a", "worker_bin_b"],
    "suspected_hw_storm": true,
    "storm_reason": "multi_binary_crash_storm",
    "samples": [
      "worker_bin_a[1001]: segfault at 7f0012345678 ip 00007f0000401200 sp 00007fff12345600 error 4 in worker_bin_a"
    ]
  }
}"#;
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", v050_json);
    let parsed_v050: IncidentReport =
        serde_json::from_str(v050_json).expect("deserialize v0.5.0 IncidentReport");
    let uc = parsed_v050
        .userspace_crashes
        .as_ref()
        .expect("v0.5.0 fixture must deserialize userspace_crashes");
    assert!(uc.suspected_hw_storm);
    assert_eq!(uc.storm_reason.as_deref(), Some("multi_binary_crash_storm"));
    let reser_v050 = serde_json::to_string(&parsed_v050).expect("reserialize v0.5.0");
    assert_eq!(
        serde_json::from_str::<IncidentReport>(&reser_v050).expect("roundtrip v0.5.0"),
        parsed_v050
    );
    assert_json_stdin_matches_draft7_schema("schemas/report-v1.schema.json", &reser_v050);
}
