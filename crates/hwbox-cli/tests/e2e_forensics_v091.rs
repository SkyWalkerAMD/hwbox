#![forbid(unsafe_code)]
//! End-to-end integration tests for `hwbox v0.9.1`:
//! 1. Three real-machine bug regressions:
//!    - `syslog_rotated` TZif v2 UTC calibration (`CST-8`, `JST-9`, symlink inside `sysfs_root`,
//!      and missing `/etc/localtime` leaving timestamps un-zoned with zero host fallback)
//!    - Kernel log false-positive suppression (`sp5100_tco` / `iTCO_wdt` init banners and SCSI
//!      `Power-on or device reset occurred`) while retaining real watchdog and storage I/O faults
//!    - Stale out-of-window `bmc_sel` + `(deasserted)` isolation + `P0 graceful_shutdown`
//!      preservation (contrasted with in-window asserted `Power Supply Failure detected`)
//! 2. `--redact-net` across `grab`, `pack`, `log`, `api grab --api 1`, and `bundle` (preserving
//!    kernel versions and PCI BDFs), `default_redact_net = false`, and caller-aware
//!    `REDACTION_NOTICE.txt` (zero `"hwbox bundle --redact"` leak in `grab`, brand-free under
//!    `--neutral-root`)
//! 3. Intuitive trio (`DIAGNOSIS.md`, `telemetry_tail.csv`, `REPORT.html`) in both `.tar.gz` and
//!    `.zip`: inline `<svg>`, zero external URLs, XSS & Markdown escaping, `--lang zh|en`,
//!    `--neutral-root`, missing-sensor notes, deterministic SHA-256, and tight `--max-archive-bytes`
//!    (`4K` / `8K` / `16K` / `64K`) whole-drop/downsampling guarantees + zero residue
//! 4. Backward compatibility (`api diagnostics --api 1 --history`, `api grab --api 1`,
//!    `grab --no-collect --history --redact --json`, `check --strict --json`) and Draft-07
//!    `schemas/live-report-v1.schema.json` validation on `live/live_report.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crc32fast::Hasher as Crc32Hasher;
use flate2::read::{DeflateDecoder, GzDecoder};
use hwbox_decode::wtmp::{UTMP_RECORD_SIZE, UT_BOOT_TIME, UT_RUN_LVL};
use hwbox_proto::fault::{FaultEvent, Severity, Subsystem};
use hwbox_proto::hash::sha256_hex;
use hwbox_proto::ingest::{IngestFrameV1, FRAME_SIZE, MARKER_SHUTDOWN_SIGNAL};
use hwbox_proto::report::{
    format_utc_iso8601, BmcClockInfo, Confidence, HostSummary, IncidentKind, IncidentReport,
    RebootCategory, Verdict, VerdictPriority, REPORT_SCHEMA_VERSION,
};
use serde_json::{json, Value};

static E2E_V091_SEQ: AtomicU64 = AtomicU64::new(1);

const ZIP_LFH_SIG: u32 = 0x0403_4b50;
const ZIP_CD_SIG: u32 = 0x0201_4b50;
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
const ZIP_FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
const ZIP_FLAG_UTF8: u16 = 0x0800;
const ZIP_VERSION_MADE_BY_UNIX_20: u16 = 0x0314;
const ZIP_VERSION_NEEDED_20: u16 = 0x0014;
const ZIP_DOS_TIME_ZERO: u16 = 0x0000;
const ZIP_DOS_DATE_1980_01_01: u16 = 0x0021;
const ZIP_UNIX_REGULAR_0644: u32 = 0o100_644;
const SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(20);

const TELEMETRY_CSV_HEADER: &str =
    "seq,wall_utc,pkg_power_w,psu_input_w,cpu_temp_c,dimm_temp_c,vrm_temp_c,core_freq_mhz,vcore_mv,cpu_busy_pct,throttle_flags,frame_type";

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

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

fn write_test_psk_file(path: &Path, key: &[u8]) {
    fs::write(path, key).expect("write test PSK file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 600 test PSK");
    }
}

struct V091TestEnv {
    root: PathBuf,
    sysroot: PathBuf,
    state_dir: PathBuf,
    run_dir: PathBuf,
    providers_dir: PathBuf,
    out_dir: PathBuf,
    config_path: PathBuf,
}

impl V091TestEnv {
    fn new(tag: &str) -> Self {
        let seq = E2E_V091_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("hwbox-e2e-v091-{}-{tag}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sysroot = root.join("sysroot");
        let state_dir = root.join("state");
        let run_dir = root.join("run");
        let providers_dir = root.join("providers.d");
        let out_dir = root.join("out");
        let config_path = root.join("hwbox.toml");

        fs::create_dir_all(&sysroot).expect("create sysroot");
        fs::create_dir_all(&state_dir).expect("create state_dir");
        fs::create_dir_all(&run_dir).expect("create run_dir");
        fs::create_dir_all(&providers_dir).expect("create providers_dir");
        fs::create_dir_all(&out_dir).expect("create out_dir");

        let env = Self {
            root,
            sysroot,
            state_dir,
            run_dir,
            providers_dir,
            out_dir,
            config_path,
        };
        env.write_config("");
        env
    }

    fn write_config(&self, extra_toml: &str) {
        let toml_text = format!(
            "state_dir = {}\n\
             run_dir = {}\n\
             providers_dirs = [{}]\n\
             retention_max_incidents = 50\n\
             ring_size_bytes = 65536\n\
             watch_interval_ms = 50\n\
             ingest_stale_timeout_ms = 3000\n\
             enable_turbostat = false\n\
             enable_sensors = false\n\n\
             [bundle]\n\
             default_output_dir = {}\n\
             {extra_toml}",
            toml_quote(&self.state_dir),
            toml_quote(&self.run_dir),
            toml_quote(&self.providers_dir),
            toml_quote(&self.out_dir),
        );
        fs::write(&self.config_path, toml_text).expect("write hwbox.toml");
    }

    fn write_sysfs(&self, rel: &str, bytes: &[u8]) {
        let full = self.sysroot.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create sysfs parent");
        }
        fs::write(&full, bytes).expect("write sysfs fixture");
    }

    fn remove_sysfs(&self, rel: &str) {
        let full = self.sysroot.join(rel);
        let _ = fs::remove_file(full);
    }

    fn write_base_host(&self, boot_id: &str, hostname: &str) {
        self.write_base_host_with_kernel(boot_id, hostname, "6.8.0-sim");
    }

    fn write_base_host_with_kernel(&self, boot_id: &str, hostname: &str, kernel: &str) {
        self.write_sysfs(
            "proc/sys/kernel/random/boot_id",
            format!("{boot_id}\n").as_bytes(),
        );
        self.write_sysfs(
            "proc/sys/kernel/hostname",
            format!("{hostname}\n").as_bytes(),
        );
        self.write_sysfs(
            "proc/sys/kernel/osrelease",
            format!("{kernel}\n").as_bytes(),
        );
        self.write_sysfs(
            "proc/meminfo",
            b"MemTotal:       67108864 kB\nMemAvailable:   52428800 kB\n",
        );
        self.write_sysfs(
            "hwbox_fixture/statvfs.json",
            br#"{"root":{"path":"/","total_mib":256000,"avail_mib":128000}}"#,
        );
        self.write_sysfs("proc/uptime", b"3600.00 7200.00\n");
        self.write_sysfs("proc/sys/kernel/tainted", b"0\n");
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

    fn load_latest_incident(&self) -> (PathBuf, Value) {
        let incidents_root = self.state_dir.join("incidents");
        let mut dirs: Vec<PathBuf> = fs::read_dir(&incidents_root)
            .expect("read incidents dir")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir() && p.join("report.json").is_file())
            .collect();
        dirs.sort();
        let latest = dirs
            .pop()
            .expect("expected at least one incident directory");
        let raw = fs::read_to_string(latest.join("report.json")).expect("read report.json");
        let val: Value = serde_json::from_str(&raw).expect("parse report.json");
        (latest, val)
    }

    fn run_hwbox(&self, args: &[&str]) -> Output {
        let mut child = Command::new(hwbox_bin())
            .args(args)
            .env("HWBOX_SYSFS_ROOT", &self.sysroot)
            .env("HWBOX_NON_INTERACTIVE", "1")
            .env_remove("HWBOX_FORCE_INTERACTIVE")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hwbox binary");

        let mut stdout_pipe = child.stdout.take().expect("take stdout");
        let mut stderr_pipe = child.stderr.take().expect("take stderr");

        let stdout_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout_pipe.read_to_end(&mut buf);
            buf
        });
        let stderr_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr_pipe.read_to_end(&mut buf);
            buf
        });

        let deadline = Instant::now() + SUBPROCESS_TIMEOUT;
        let status = loop {
            match child.try_wait().expect("poll child status") {
                Some(st) => break st,
                None if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let out = stdout_handle.join().unwrap_or_default();
                    let err = stderr_handle.join().unwrap_or_default();
                    panic!(
                        "hwbox {:?} timed out after {:?}\nstdout={}\nstderr={}",
                        args,
                        SUBPROCESS_TIMEOUT,
                        String::from_utf8_lossy(&out),
                        String::from_utf8_lossy(&err),
                    );
                }
                None => thread::sleep(Duration::from_millis(10)),
            }
        };

        let stdout = stdout_handle.join().expect("join stdout reader");
        let stderr = stderr_handle.join().expect("join stderr reader");
        Output {
            status,
            stdout,
            stderr,
        }
    }

    fn state_arg(&self) -> String {
        self.state_dir.to_string_lossy().into_owned()
    }

    fn config_arg(&self) -> String {
        self.config_path.to_string_lossy().into_owned()
    }
}

impl Drop for V091TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

// ---------------------------------------------------------------------------
// Time / TZif v2 / IPMI / wtmp synthetic fixture builders
// ---------------------------------------------------------------------------

fn now_epoch_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after UNIX_EPOCH")
        .as_secs() as i64
}

fn civil_from_epoch_s(epoch_s: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = epoch_s.div_euclid(86_400);
    let secs_of_day = epoch_s.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + i64::from(m <= 2);

    (year, m, d, hour, minute, second)
}

fn civil_to_epoch_s(year: i64, month: u32, day: u32, hour: i64, min: i64, sec: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    days * 86_400 + hour * 3_600 + min * 60 + sec
}

fn fmt_journal_boot_ts(epoch_s: i64) -> String {
    let days = epoch_s.div_euclid(86_400);
    let weekday = (days + 4).rem_euclid(7) as usize;
    let (y, m, d, hh, mm, ss) = civil_from_epoch_s(epoch_s);
    format!(
        "{} {y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} UTC",
        WEEKDAYS[weekday]
    )
}

fn fmt_ipmi_date_time(epoch_s: i64) -> (String, String) {
    let (y, m, d, hh, mm, ss) = civil_from_epoch_s(epoch_s);
    (
        format!("{m:02}/{d:02}/{y:04}"),
        format!("{hh:02}:{mm:02}:{ss:02}"),
    )
}

fn build_tzif_v2(utoff_secs: i32, abbr: &str, posix_tz: &str) -> Vec<u8> {
    let charcnt = (abbr.len() + 1) as u32;
    let mut out = Vec::new();
    for _ in 0..2 {
        out.extend_from_slice(b"TZif");
        out.push(b'2');
        out.extend_from_slice(&[0u8; 15]);
        out.extend_from_slice(&0u32.to_be_bytes()); // isutcnt
        out.extend_from_slice(&0u32.to_be_bytes()); // isstdcnt
        out.extend_from_slice(&0u32.to_be_bytes()); // leapcnt
        out.extend_from_slice(&0u32.to_be_bytes()); // timecnt
        out.extend_from_slice(&1u32.to_be_bytes()); // typecnt
        out.extend_from_slice(&charcnt.to_be_bytes()); // charcnt
        out.extend_from_slice(&utoff_secs.to_be_bytes());
        out.push(0); // isdst
        out.push(0); // desigidx
        out.extend_from_slice(abbr.as_bytes());
        out.push(0);
    }
    out.push(b'\n');
    out.extend_from_slice(posix_tz.as_bytes());
    out.push(b'\n');
    out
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

fn make_sel_type02_record(
    record_id: u16,
    timestamp_s: u32,
    sensor_type: u8,
    sensor_num: u8,
    event_dir_type: u8,
    event_data: [u8; 3],
) -> [u8; 16] {
    let mut rec = [0u8; 16];
    rec[0..2].copy_from_slice(&record_id.to_le_bytes());
    rec[2] = 0x02;
    rec[3..7].copy_from_slice(&timestamp_s.to_le_bytes());
    rec[7..9].copy_from_slice(&0x0020u16.to_le_bytes());
    rec[9] = 0x04;
    rec[10] = sensor_type;
    rec[11] = sensor_num;
    rec[12] = event_dir_type;
    rec[13..16].copy_from_slice(&event_data);
    rec
}

fn write_clean_ipmi_fixtures(env: &V091TestEnv, bmc_now_s: u32, sel_bytes: &[u8]) {
    let entry_count = (sel_bytes.len() / 16) as u16;
    let mut device_id = vec![0x00u8; 12];
    device_id[1] = 0x20;
    device_id[3] = 0x01;
    device_id[4] = 0x01;
    device_id[5] = 0x02;
    device_id[6] = 0xBF;
    device_id[10] = 0x01;

    let mut sel_info = vec![0x00u8; 15];
    sel_info[1] = 0x51;
    sel_info[2..4].copy_from_slice(&entry_count.to_le_bytes());
    sel_info[4..6].copy_from_slice(&0x1000u16.to_le_bytes());

    let mut sel_time = vec![0x00u8; 5];
    sel_time[1..5].copy_from_slice(&bmc_now_s.to_le_bytes());

    env.write_sysfs("hwbox_fixture/ipmi/device_id.bin", &device_id);
    env.write_sysfs("hwbox_fixture/ipmi/chassis_status.bin", &[0x00, 0x01, 0x00]);
    env.write_sysfs("hwbox_fixture/ipmi/restart_cause.bin", &[0x00, 0x03]);
    env.write_sysfs("hwbox_fixture/ipmi/sel_info.bin", &sel_info);
    env.write_sysfs("hwbox_fixture/ipmi/sel_time.bin", &sel_time);
    env.write_sysfs("hwbox_fixture/ipmi/sel_entries.bin", sel_bytes);
}

// ---------------------------------------------------------------------------
// JSON, tar.gz, pure-Rust ZIP, and Draft-07 schema helpers
// ---------------------------------------------------------------------------

fn parse_single_line_json(output: &Output, label: &str) -> Value {
    assert!(
        output.stderr.is_empty(),
        "{label}: expected 0 bytes stderr, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout.clone()).expect("stdout utf-8");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "{label}: expected single-line JSON on stdout, got {} lines:\n{stdout}",
        lines.len()
    );
    serde_json::from_str(lines[0]).unwrap_or_else(|e| {
        panic!("{label}: invalid JSON on stdout: {e}\nraw={}", lines[0]);
    })
}

fn unpack_tar_gz(path: &Path) -> BTreeMap<String, Vec<u8>> {
    let raw = fs::read(path).expect("read tar.gz");
    assert!(
        raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b,
        "{} does not have gzip magic bytes",
        path.display()
    );
    let dec = GzDecoder::new(raw.as_slice());
    let mut archive = tar::Archive::new(dec);
    let mut out = BTreeMap::new();
    for entry in archive.entries().expect("iterate tar entries") {
        let mut entry = entry.expect("tar entry");
        let name = entry
            .path()
            .expect("entry path")
            .to_string_lossy()
            .into_owned();
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).expect("read entry bytes");
        out.insert(name, buf);
    }
    out
}

fn read_u16_le(buf: &[u8], off: usize, ctx: &str) -> u16 {
    let slice = buf
        .get(off..off + 2)
        .unwrap_or_else(|| panic!("{ctx}: truncated u16 at offset {off}"));
    u16::from_le_bytes([slice[0], slice[1]])
}

fn read_u32_le(buf: &[u8], off: usize, ctx: &str) -> u32 {
    let slice = buf
        .get(off..off + 4)
        .unwrap_or_else(|| panic!("{ctx}: truncated u32 at offset {off}"));
    u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut hasher = Crc32Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

struct ParsedZip {
    entries: BTreeMap<String, Vec<u8>>,
    root_dir: String,
}

fn parse_and_verify_zip(bytes: &[u8]) -> ParsedZip {
    assert!(bytes.len() >= 22, "zip smaller than minimum 22-byte EOCD");
    let eocd_off = bytes.len() - 22;
    assert_eq!(
        read_u32_le(bytes, eocd_off, "EOCD sig"),
        ZIP_EOCD_SIG,
        "invalid ZIP EOCD magic"
    );
    let disk_no = read_u16_le(bytes, eocd_off + 4, "EOCD disk_no");
    let cd_disk = read_u16_le(bytes, eocd_off + 6, "EOCD cd_disk");
    let disk_entries = read_u16_le(bytes, eocd_off + 8, "EOCD disk_entries");
    let total_entries = read_u16_le(bytes, eocd_off + 10, "EOCD total_entries");
    let cd_size = read_u32_le(bytes, eocd_off + 12, "EOCD cd_size") as usize;
    let cd_offset = read_u32_le(bytes, eocd_off + 16, "EOCD cd_offset") as usize;
    let comment_len = read_u16_le(bytes, eocd_off + 20, "EOCD comment_len");

    assert_eq!(disk_no, 0);
    assert_eq!(cd_disk, 0);
    assert_eq!(disk_entries, total_entries);
    assert_eq!(comment_len, 0);
    assert_eq!(cd_offset + cd_size, eocd_off);

    let mut entries = BTreeMap::new();
    let mut roots = BTreeSet::new();
    let mut cd_cursor = cd_offset;
    let mut expected_lfh_cursor = 0usize;

    for idx in 0..total_entries {
        let ctx = format!("CD[{idx}]");
        assert_eq!(read_u32_le(bytes, cd_cursor, &ctx), ZIP_CD_SIG);
        let version_made_by = read_u16_le(bytes, cd_cursor + 4, &ctx);
        let version_needed = read_u16_le(bytes, cd_cursor + 6, &ctx);
        let flags = read_u16_le(bytes, cd_cursor + 8, &ctx);
        let method = read_u16_le(bytes, cd_cursor + 10, &ctx);
        let dos_time = read_u16_le(bytes, cd_cursor + 12, &ctx);
        let dos_date = read_u16_le(bytes, cd_cursor + 14, &ctx);
        let crc32 = read_u32_le(bytes, cd_cursor + 16, &ctx);
        let comp_size = read_u32_le(bytes, cd_cursor + 20, &ctx) as usize;
        let uncomp_size = read_u32_le(bytes, cd_cursor + 24, &ctx) as usize;
        let name_len = read_u16_le(bytes, cd_cursor + 28, &ctx) as usize;
        let extra_len = read_u16_le(bytes, cd_cursor + 30, &ctx) as usize;
        let entry_comment_len = read_u16_le(bytes, cd_cursor + 32, &ctx) as usize;
        let external_attrs = read_u32_le(bytes, cd_cursor + 38, &ctx);
        let lfh_offset = read_u32_le(bytes, cd_cursor + 42, &ctx) as usize;

        let name_start = cd_cursor + 46;
        let name_bytes = bytes
            .get(name_start..name_start + name_len)
            .expect("CD name bytes");
        let name = std::str::from_utf8(name_bytes)
            .expect("ZIP entry name must be valid UTF-8")
            .to_string();
        cd_cursor = name_start + name_len + extra_len + entry_comment_len;

        assert_eq!(version_made_by, ZIP_VERSION_MADE_BY_UNIX_20);
        assert_eq!(version_needed, ZIP_VERSION_NEEDED_20);
        assert_ne!(flags & ZIP_FLAG_UTF8, 0);
        assert_eq!(flags & ZIP_FLAG_DATA_DESCRIPTOR, 0);
        assert_eq!(external_attrs >> 16, ZIP_UNIX_REGULAR_0644);
        assert_eq!(dos_time, ZIP_DOS_TIME_ZERO);
        assert_eq!(dos_date, ZIP_DOS_DATE_1980_01_01);
        assert!(!name.contains('\\'));
        assert!(!name.starts_with('/'));
        assert!(!name.ends_with('/'));
        let segments: Vec<&str> = name.split('/').collect();
        assert!(segments.len() >= 2);
        assert!(segments
            .iter()
            .all(|s| !s.is_empty() && *s != "." && *s != ".."));
        roots.insert(segments[0].to_string());

        assert_eq!(lfh_offset, expected_lfh_cursor);
        let lfh_ctx = format!("LFH[{name}]");
        assert_eq!(read_u32_le(bytes, lfh_offset, &lfh_ctx), ZIP_LFH_SIG);
        let lfh_name_len = read_u16_le(bytes, lfh_offset + 26, &lfh_ctx) as usize;
        let lfh_extra_len = read_u16_le(bytes, lfh_offset + 28, &lfh_ctx) as usize;
        assert_eq!(lfh_name_len, name_len);
        let payload_start = lfh_offset + 30 + lfh_name_len + lfh_extra_len;
        let payload_end = payload_start + comp_size;
        let comp_payload = bytes
            .get(payload_start..payload_end)
            .expect("LFH compressed payload");
        expected_lfh_cursor = payload_end;

        let decompressed = match method {
            0 => {
                assert_eq!(comp_size, uncomp_size);
                comp_payload.to_vec()
            }
            8 => {
                let mut dec = DeflateDecoder::new(comp_payload);
                let mut buf = Vec::with_capacity(uncomp_size);
                dec.read_to_end(&mut buf).expect("deflate decode");
                buf
            }
            other => panic!("{name}: unsupported ZIP method {other}"),
        };
        assert_eq!(decompressed.len(), uncomp_size);
        assert_eq!(crc32_ieee(&decompressed), crc32);
        assert!(entries.insert(name, decompressed).is_none());
    }

    assert_eq!(cd_cursor, eocd_off);
    assert_eq!(expected_lfh_cursor, cd_offset);
    assert_eq!(roots.len(), 1, "expected single root dir, found {roots:?}");
    ParsedZip {
        entries,
        root_dir: roots.into_iter().next().expect("single root dir"),
    }
}

fn find_member<'a>(members: &'a BTreeMap<String, Vec<u8>>, rel: &str) -> &'a [u8] {
    let suffix = format!("/{rel}");
    members
        .iter()
        .find(|(k, _)| k.ends_with(&suffix))
        .map(|(_, v)| v.as_slice())
        .unwrap_or_else(|| {
            let keys: Vec<&String> = members.keys().collect();
            panic!("missing archive member '{rel}'; available: {keys:?}");
        })
}

fn try_find_member<'a>(members: &'a BTreeMap<String, Vec<u8>>, rel: &str) -> Option<&'a [u8]> {
    let suffix = format!("/{rel}");
    members
        .iter()
        .find(|(k, _)| k.ends_with(&suffix))
        .map(|(_, v)| v.as_slice())
}

fn archive_root_of(members: &BTreeMap<String, Vec<u8>>) -> String {
    let mut roots = BTreeSet::new();
    for key in members.keys() {
        let root = key.split('/').next().unwrap_or(key.as_str());
        roots.insert(root.to_string());
    }
    assert_eq!(roots.len(), 1, "expected single root dir: {roots:?}");
    roots.into_iter().next().expect("root dir")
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
        panic!("Draft-07 schema validation requires python(3)+jsonschema or uv on PATH");
    })
}

fn assert_json_matches_draft7_schema(schema_rel: &str, json_bytes: &[u8]) {
    let root = repo_root();
    let script = root.join("tests").join("validate_schemas.py");
    let schema = root.join(schema_rel);

    let mut cmd = match detect_schema_runner() {
        SchemaRunner::Python(py) => {
            let mut c = Command::new(py);
            c.arg("-B")
                .arg(&script)
                .arg("--schema")
                .arg(&schema)
                .arg("-");
            c
        }
        SchemaRunner::Uv => {
            let mut c = Command::new("uv");
            c.args(["run", "--with", "jsonschema", "python", "-B"])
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
            .write_all(json_bytes)
            .expect("write json stdin to validate_schemas.py");
    }
    let out = child
        .wait_with_output()
        .expect("wait for validate_schemas.py");
    assert!(
        out.status.success(),
        "Draft-07 schema validation failed for {schema_rel}:\nstdout={}\nstderr={}\npayload={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(json_bytes),
    );
}

#[allow(clippy::too_many_arguments)]
fn seed_incident(
    state_dir: &Path,
    inc_id: &str,
    boot_id: &str,
    hostname: &str,
    kernel: &str,
    summary: &str,
    events: Vec<FaultEvent>,
    with_smbios_dmi: bool,
) -> PathBuf {
    let inc_dir = state_dir.join("incidents").join(inc_id);
    let pstore_dir = inc_dir.join("raw").join("pstore");
    fs::create_dir_all(&pstore_dir).expect("create pstore dir");

    let created_at_s = now_epoch_s() - 3_600;
    let inc_report = IncidentReport {
        schema_version: REPORT_SCHEMA_VERSION,
        incident_id: inc_id.to_string(),
        kind: IncidentKind::BootCollect,
        created_at_s,
        boot_id: boot_id.to_string(),
        prev_boot_id: None,
        host: HostSummary {
            hostname: hostname.to_string(),
            kernel: kernel.to_string(),
            arch: "x86_64".to_string(),
            lockdown: "none".to_string(),
            secure_boot: Some(false),
        },
        bmc_clock: BmcClockInfo::default(),
        verdict: Verdict {
            priority: VerdictPriority::P1,
            category: RebootCategory::MemoryEccUe,
            confidence: Confidence::High,
            summary: summary.to_string(),
            primary_evidence_ids: Vec::new(),
            secondary_evidence_ids: Vec::new(),
            conflicts: Vec::new(),
            recovered_via: None,
        },
        events,
        correlations: Vec::new(),
        timeline: Vec::new(),
        collectors_status: Vec::new(),
        silent_reset_summary: None,
        blackbox_tail_summary: None,
        boot_continuity: None,
        raw_snapshots: Vec::new(),
        baseline_snapshot: None,
        same_boot_force: false,
        oc_posture: None,
        attribution: None,
        history_pattern: None,
        software_faults: Vec::new(),
        mca_faults: Vec::new(),
        hardware_health: None,
        kernel_cmdline_flags: None,
        stale_kdump_ignored: Vec::new(),
        userspace_crashes: None,
        host_resources: None,
        collectors: BTreeMap::new(),
        boot_history: Vec::new(),
        fault_timeline: Vec::new(),
    };
    fs::write(
        inc_dir.join("report.json"),
        serde_json::to_vec_pretty(&inc_report).expect("serialize incident report"),
    )
    .expect("write report.json");

    if with_smbios_dmi {
        fs::write(inc_dir.join("raw").join("smbios_dmi.bin"), vec![0x00u8; 64])
            .expect("write synthetic smbios_dmi.bin");
    }
    inc_dir
}

fn make_telemetry_frames(
    boot_id: &str,
    count: usize,
    complete_sensors: bool,
) -> Vec<IngestFrameV1> {
    let base_wall_s = now_epoch_s() - (count as i64) * 5;
    let mut frames = Vec::with_capacity(count);
    for idx in 0..count {
        let seq = (idx + 1) as u64;
        let wall_ns = (base_wall_s + (idx as i64) * 5) * 1_000_000_000;
        let mono_ns = 10_000_000_000 + (idx as u64) * 5_000_000_000;
        let mut f = IngestFrameV1::new_telemetry(seq, boot_id, mono_ns, wall_ns);
        f.set_pkg_power_mw(Some(250_500 + (idx as u32) * 1_000));
        f.set_cpu_temp_max_mc(Some(71_500 + (idx as i32) * 500));
        f.set_vrm_temp_max_mc(Some(64_500 + (idx as i32) * 200));
        f.set_core_mhz_max(Some(4_800 + (idx as u32) * 25));
        f.set_core_mhz_avg(Some(4_600 + (idx as u32) * 20));
        f.set_cpu_busy_bp(Some(8_525));
        f.set_throttle_flags(Some(if idx == count - 1 { 0x04 } else { 0x00 }));
        if complete_sensors {
            f.set_psu_input_mw(Some(320_000 + (idx as u32) * 1_500));
            f.set_dimm_temp_max_mc(Some(42_000 + (idx as i32) * 300));
            f.set_vcore_mv(Some(1_180 + (idx as u32) * 5));
        }
        frames.push(f);
    }
    frames
}

fn assert_no_brand_case_insensitive(bytes: &[u8], label: &str) {
    let text = String::from_utf8_lossy(bytes);
    assert!(
        !text.to_ascii_lowercase().contains("hwbox"),
        "{label} leaked product brand string:\n{text}"
    );
}

fn assert_html_safe_and_offline(html: &str, label: &str) {
    let lower = html.to_ascii_lowercase();
    assert!(
        lower.contains("<!doctype html") && lower.contains("</html>"),
        "{label}: REPORT.html missing document boundaries"
    );
    assert!(
        lower.contains("<svg") && lower.contains("</svg>"),
        "{label}: REPORT.html missing inline <svg> chart markup"
    );
    for forbidden in [
        "http://",
        "https://",
        "//cdn",
        "<script src=",
        "<link rel=\"stylesheet\" href=",
        "href=\"http",
        "src=\"http",
        "fetch(",
        "xmlhttprequest",
        "innerhtml",
    ] {
        assert!(
            !lower.contains(forbidden),
            "{label}: REPORT.html contains forbidden external/unsafe pattern '{forbidden}'"
        );
    }
    assert!(
        !html.contains("</script><img"),
        "{label}: unescaped </script><img XSS vector in REPORT.html"
    );
    assert!(
        !html.contains("<img src=x onerror="),
        "{label}: unescaped <img onerror= XSS vector in REPORT.html"
    );
    assert!(
        !html.contains("<!--evil-->"),
        "{label}: unescaped HTML comment injection in REPORT.html"
    );
    let open_scripts = lower.matches("<script").count();
    let close_scripts = lower.matches("</script>").count();
    assert_eq!(
        open_scripts, close_scripts,
        "{label}: unbalanced <script> tags ({open_scripts} vs {close_scripts})"
    );
}

fn has_exact_upper_token(text: &str, token: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| w == token)
}

fn detect_lamp_token(text: &str) -> Option<&'static str> {
    if has_exact_upper_token(text, "RED") {
        Some("RED")
    } else if has_exact_upper_token(text, "YELLOW") {
        Some("YELLOW")
    } else if has_exact_upper_token(text, "GREEN") {
        Some("GREEN")
    } else {
        None
    }
}

fn extract_timeline_utc_timestamps(md: &str) -> Vec<String> {
    let mut ts = Vec::new();
    for line in md.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('|') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('|').collect();
        for col in cols {
            let c = col.trim();
            if c.len() == 20
                && c.as_bytes()[4] == b'-'
                && c.as_bytes()[7] == b'-'
                && c.as_bytes()[10] == b'T'
                && c.as_bytes()[13] == b':'
                && c.as_bytes()[16] == b':'
                && c.ends_with('Z')
                && c.bytes()
                    .enumerate()
                    .all(|(i, b)| matches!(i, 4 | 7 | 10 | 13 | 16 | 19) || b.is_ascii_digit())
            {
                ts.push(c.to_string());
                break;
            }
        }
    }
    ts
}

fn assert_timestamps_chronologically_sorted(ts: &[String], label: &str) {
    assert!(
        ts.len() >= 2,
        "{label}: expected at least 2 UTC timeline timestamps, got {ts:?}"
    );
    let asc = ts.windows(2).all(|w| w[0] <= w[1]);
    let desc = ts.windows(2).all(|w| w[0] >= w[1]);
    assert!(
        asc || desc,
        "{label}: unified UTC timeline timestamps are not sorted chronologically: {ts:?}"
    );
}

// ============================================================================
// 1. Three Real-Machine Bug Regressions
// ============================================================================

#[test]
fn e2e_v091_syslog_rotated_tzif_calibration_and_missing_localtime() {
    let env = V091TestEnv::new("syslog-tzif");
    let boot = "a1000000-0000-0000-0000-000000000001";
    env.write_base_host(boot, "node-tz-sim");

    // Anchor two full days in the past so the line always stays inside --since-days 30
    // regardless of the calendar year/month when tests execute.
    let target_day = now_epoch_s() - 2 * 86_400;
    let (y, m, d, _, _, _) = civil_from_epoch_s(target_day);
    let rfc3164_ts = format!("{} {:2} 17:40:51", MONTHS[(m - 1) as usize], d);
    let fake_utc_s = civil_to_epoch_s(y, m, d, 17, 40, 51);
    let cst_utc_s = fake_utc_s - 8 * 3_600;
    let jst_utc_s = fake_utc_s - 9 * 3_600;

    let fake_utc_iso = format_utc_iso8601(fake_utc_s);
    let cst_utc_iso = format_utc_iso8601(cst_utc_s);
    let jst_utc_iso = format_utc_iso8601(jst_utc_s);

    env.write_sysfs(
        "var/log/messages.1",
        format!(
            "{rfc3164_ts} node-tz-sim kernel: mce: [Hardware Error]: CPU 0: Machine Check: 0 Bank 4: be00000000800400 ADDR 0x10203040\n"
        )
        .as_bytes(),
    );
    let state = env.state_arg();

    // Case A: CST-8 -> 17:40:51 local becomes 09:40:51Z (NOT 17:40:51Z).
    env.write_sysfs("etc/localtime", &build_tzif_v2(8 * 3_600, "CST", "CST-8"));
    let out_cst = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--since-days",
        "30",
        "--collectors",
        "syslog_rotated",
        "--state-dir",
        &state,
    ]);
    assert!(out_cst.status.success());
    let val_cst = parse_single_line_json(&out_cst, "tzif-cst");
    let faults_cst = val_cst["data"]["fault_timeline"]
        .as_array()
        .expect("fault_timeline array");
    assert_eq!(faults_cst.len(), 1, "expected 1 CST fault: {faults_cst:?}");
    let seen_cst = faults_cst[0]["first_seen_at"]
        .as_str()
        .expect("first_seen_at string");
    assert_eq!(seen_cst, cst_utc_iso, "CST-8 must calibrate to 09:40:51Z");
    assert_ne!(seen_cst, fake_utc_iso, "must not stamp fake 17:40:51Z");

    // True UTC window around CST matches; fake 17:40:51Z window excludes it.
    let cst_hit = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--since-days",
        "30",
        "--since-utc",
        &format_utc_iso8601(cst_utc_s - 60),
        "--until-utc",
        &format_utc_iso8601(cst_utc_s + 60),
        "--collectors",
        "syslog_rotated",
        "--state-dir",
        &state,
    ]);
    assert!(cst_hit.status.success());
    let cst_hit_val = parse_single_line_json(&cst_hit, "tzif-cst-window-hit");
    assert_eq!(
        cst_hit_val["data"]["fault_timeline"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let fake_miss = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--since-days",
        "30",
        "--since-utc",
        &format_utc_iso8601(fake_utc_s - 60),
        "--until-utc",
        &format_utc_iso8601(fake_utc_s + 60),
        "--collectors",
        "syslog_rotated",
        "--state-dir",
        &state,
    ]);
    assert!(fake_miss.status.success());
    let fake_miss_val = parse_single_line_json(&fake_miss, "tzif-cst-fake-window-miss");
    assert_eq!(
        fake_miss_val["data"]["fault_timeline"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Case B: JST-9 -> 17:40:51 local becomes 08:40:51Z.
    env.write_sysfs("etc/localtime", &build_tzif_v2(9 * 3_600, "JST", "JST-9"));
    let out_jst = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--since-days",
        "30",
        "--collectors",
        "syslog_rotated",
        "--state-dir",
        &state,
    ]);
    assert!(out_jst.status.success());
    let val_jst = parse_single_line_json(&out_jst, "tzif-jst");
    let faults_jst = val_jst["data"]["fault_timeline"]
        .as_array()
        .expect("fault_timeline array");
    assert_eq!(faults_jst.len(), 1, "expected 1 JST fault: {faults_jst:?}");
    let seen_jst = faults_jst[0]["first_seen_at"]
        .as_str()
        .expect("first_seen_at string");
    assert_eq!(seen_jst, jst_utc_iso, "JST-9 must calibrate to 08:40:51Z");
    assert_ne!(seen_jst, cst_utc_iso);
    assert_ne!(seen_jst, fake_utc_iso);

    // CST window excludes JST timestamp.
    let jst_miss_cst_win = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--since-days",
        "30",
        "--since-utc",
        &format_utc_iso8601(cst_utc_s - 60),
        "--until-utc",
        &format_utc_iso8601(cst_utc_s + 60),
        "--collectors",
        "syslog_rotated",
        "--state-dir",
        &state,
    ]);
    assert!(jst_miss_cst_win.status.success());
    let jst_miss_val = parse_single_line_json(&jst_miss_cst_win, "tzif-jst-miss-cst-win");
    assert_eq!(
        jst_miss_val["data"]["fault_timeline"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Case C (Unix): root-confined symlink inside custom sysfs_root resolves to Asia/Tokyo.
    #[cfg(unix)]
    {
        env.remove_sysfs("etc/localtime");
        env.write_sysfs(
            "usr/share/zoneinfo/Asia/Tokyo",
            &build_tzif_v2(9 * 3_600, "JST", "JST-9"),
        );
        std::os::unix::fs::symlink(
            "/usr/share/zoneinfo/Asia/Tokyo",
            env.sysroot.join("etc/localtime"),
        )
        .expect("create root-confined localtime symlink");
        let out_sym = env.run_hwbox(&[
            "api",
            "diagnostics",
            "--api",
            "1",
            "--history",
            "--since-days",
            "30",
            "--collectors",
            "syslog_rotated",
            "--state-dir",
            &state,
        ]);
        assert!(out_sym.status.success());
        let val_sym = parse_single_line_json(&out_sym, "tzif-symlink-jst");
        assert_eq!(
            val_sym["data"]["fault_timeline"][0]["first_seen_at"], jst_utc_iso,
            "confined symlink inside sysfs_root must resolve to JST-9"
        );
    }

    // Case D: Missing <sysfs_root>/etc/localtime must NOT stamp fake Z and must NOT fall back to host.
    env.remove_sysfs("etc/localtime");
    let out_none = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--since-days",
        "30",
        "--collectors",
        "syslog_rotated",
        "--state-dir",
        &state,
    ]);
    assert!(out_none.status.success());
    let val_none = parse_single_line_json(&out_none, "tzif-missing");
    let faults_none = val_none["data"]["fault_timeline"]
        .as_array()
        .expect("fault_timeline array");
    assert_eq!(faults_none.len(), 1);
    let seen_none = faults_none[0]["first_seen_at"]
        .as_str()
        .expect("first_seen_at string");
    assert!(
        !seen_none.ends_with('Z'),
        "missing localtime must not stamp fake UTC 'Z', got '{seen_none}'"
    );

    let unzoned_win = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--since-days",
        "30",
        "--since-utc",
        &format_utc_iso8601(fake_utc_s - 60),
        "--until-utc",
        &format_utc_iso8601(fake_utc_s + 60),
        "--collectors",
        "syslog_rotated",
        "--state-dir",
        &state,
    ]);
    assert!(unzoned_win.status.success());
    let unzoned_win_val = parse_single_line_json(&unzoned_win, "tzif-missing-window");
    assert_eq!(
        unzoned_win_val["data"]["fault_timeline"]
            .as_array()
            .unwrap()
            .len(),
        0,
        "un-zoned RFC3164 timestamp must not fake-match --since-utc/--until-utc"
    );
}

#[test]
fn e2e_v091_kernel_log_false_positives_suppressed_and_real_faults_kept() {
    let env = V091TestEnv::new("klog-fp");
    env.write_base_host("a2000000-0000-0000-0000-000000000002", "node-klog-sim");
    env.write_sysfs("etc/localtime", &build_tzif_v2(0, "UTC", "UTC0"));

    let base_s = now_epoch_s() - 2 * 86_400;
    let syslog = format!(
        "{} node-klog-sim kernel: sp5100_tco: SP5100/SB800 TCO WatchDog Timer Driver\n\
         {} node-klog-sim kernel: sp5100_tco: initialized (0xfeb00000)\n\
         {} node-klog-sim kernel: iTCO_wdt: Intel TCO WatchDog Timer Driver v1.11\n\
         {} node-klog-sim kernel: sd 13:0:0:0: Power-on or device reset occurred\n\
         {} node-klog-sim kernel: iTCO_wdt: Watchdog did not stop!\n\
         {} node-klog-sim kernel: sd 13:0:0:0: rejecting I/O to offline device\n\
         {} node-klog-sim kernel: blk_update_request: I/O error, dev sda, sector 1024\n",
        format_utc_iso8601(base_s),
        format_utc_iso8601(base_s + 60),
        format_utc_iso8601(base_s + 120),
        format_utc_iso8601(base_s + 180),
        format_utc_iso8601(base_s + 600),
        format_utc_iso8601(base_s + 900),
        format_utc_iso8601(base_s + 1_200),
    );
    env.write_sysfs("var/log/messages.1", syslog.as_bytes());

    let state = env.state_arg();
    let out = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--since-days",
        "30",
        "--collectors",
        "syslog_rotated",
        "--state-dir",
        &state,
    ]);
    assert!(out.status.success());
    let val = parse_single_line_json(&out, "klog-fp");
    let faults = val["data"]["fault_timeline"]
        .as_array()
        .expect("fault_timeline array");

    for benign in [
        "SP5100/SB800 TCO WatchDog Timer Driver",
        "sp5100_tco: initialized",
        "Intel TCO WatchDog Timer Driver",
        "Power-on or device reset occurred",
    ] {
        assert!(
            !faults.iter().any(|f| {
                let text = format!(
                    "{} {}",
                    f["summary"].as_str().unwrap_or(""),
                    f["raw_excerpt"].as_str().unwrap_or("")
                );
                text.contains(benign) && f["severity"] == "critical"
            }),
            "benign kernel banner '{benign}' must not produce critical fault: {faults:?}"
        );
    }

    assert!(
        faults.iter().any(|f| {
            let text = format!(
                "{} {}",
                f["summary"].as_str().unwrap_or(""),
                f["raw_excerpt"].as_str().unwrap_or("")
            );
            f["severity"] == "critical" && text.contains("Watchdog did not stop")
        }),
        "real iTCO_wdt fault must remain critical: {faults:?}"
    );
    assert!(
        faults.iter().any(|f| {
            let text = format!(
                "{} {}",
                f["summary"].as_str().unwrap_or(""),
                f["raw_excerpt"].as_str().unwrap_or("")
            );
            f["severity"] == "critical" && text.contains("rejecting I/O to offline device")
        }),
        "real rejecting I/O fault must remain critical: {faults:?}"
    );
    assert!(
        faults.iter().any(|f| {
            let text = format!(
                "{} {}",
                f["summary"].as_str().unwrap_or(""),
                f["raw_excerpt"].as_str().unwrap_or("")
            );
            f["severity"] == "critical" && text.contains("blk_update_request: I/O error")
        }),
        "real blk_update_request I/O error must remain critical: {faults:?}"
    );
}

#[test]
fn e2e_v091_bmc_sel_deasserted_and_boot_window_filtering() {
    let env = V091TestEnv::new("bmc-sel-window");
    let prev_boot = "a3000000-0000-0000-0000-000000000001";
    let curr_boot = "a3000000-0000-0000-0000-000000000002";
    env.write_base_host(curr_boot, "node-sel-sim");

    // Part A: diagnostics keeps (deasserted) as info and prevents dedup text hijacking.
    let diag_ts = now_epoch_s() - 3_600;
    let (sel_d, t_assert) = fmt_ipmi_date_time(diag_ts);
    let (_, t_deassert) = fmt_ipmi_date_time(diag_ts + 20);
    let (_, t_five_col) = fmt_ipmi_date_time(diag_ts + 120);
    let sel_elist = format!(
        " 1 | {sel_d} | {t_assert} | Temperature #0x01 | Upper Critical going high | Asserted\n\
          2 | {sel_d} | {t_deassert} | Temperature #0x01 | Upper Critical going high (deasserted) | Deasserted\n\
          3 | {sel_d} | {t_five_col} | Voltage #0x02 | Upper Critical going high (deasserted)\n"
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/ipmitool_sel_elist.txt",
        sel_elist.as_bytes(),
    );
    let state = env.state_arg();
    let cfg = env.config_arg();

    let diag_out = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--collectors",
        "bmc_sel",
        "--state-dir",
        &state,
    ]);
    assert!(diag_out.status.success());
    let diag_val = parse_single_line_json(&diag_out, "bmc-sel-deasserted-diag");
    let diag_faults = diag_val["data"]["fault_timeline"]
        .as_array()
        .expect("fault_timeline array");
    for f in diag_faults {
        let sum = f["summary"].as_str().unwrap_or("");
        if sum.to_ascii_lowercase().contains("deasserted") {
            assert_eq!(
                f["severity"], "info",
                "deasserted BMC SEL entry must stay info, never critical: {f}"
            );
        }
        if sum.contains("Temperature #0x01") && f["severity"] == "critical" {
            assert!(
                !sum.to_ascii_lowercase().contains("deasserted"),
                "asserted Temperature critical fault must not inherit '(deasserted)': {f}"
            );
        }
    }

    // Part B: collect with 30 stale out-of-window SEL entries + graceful wtmp shutdown -> P0.
    let now = now_epoch_s();
    let curr_boot_s = now - 600;
    let prev_boot_end_s = curr_boot_s - 60;
    let prev_boot_start_s = prev_boot_end_s - 3_600;
    let stale_base_s = prev_boot_start_s - 7_200;

    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("write last_boot_id");
    let mut wtmp = Vec::new();
    wtmp.extend_from_slice(&make_utmp_record(
        UT_BOOT_TIME,
        0,
        "~",
        "reboot",
        "6.8.0-sim",
        prev_boot_start_s as i32,
    ));
    wtmp.extend_from_slice(&make_utmp_record(
        UT_RUN_LVL,
        0,
        "~",
        "shutdown",
        "6.8.0-sim",
        prev_boot_end_s as i32,
    ));
    wtmp.extend_from_slice(&make_utmp_record(
        UT_BOOT_TIME,
        0,
        "~",
        "reboot",
        "6.8.0-sim",
        curr_boot_s as i32,
    ));
    env.write_sysfs("var/log/wtmp", &wtmp);

    let mut tel = IngestFrameV1::new_telemetry(
        1,
        prev_boot,
        100_000_000_000,
        (prev_boot_end_s - 2) * 1_000_000_000,
    );
    tel.set_cpu_temp_max_mc(Some(58_000));
    let shutdown_marker = IngestFrameV1::new_marker(
        2,
        prev_boot,
        102_000_000_000,
        prev_boot_end_s * 1_000_000_000,
        MARKER_SHUTDOWN_SIGNAL,
        "shutdown_signal",
    );
    env.write_ring(&[tel, shutdown_marker], 16);

    // 30 stale records strictly older than prev_boot_start_s - 300:
    // 4 asserted PSU failures + 13 asserted/deasserted same-minute threshold pairs (26 records).
    let mut stale_sel = Vec::with_capacity(30 * 16);
    for i in 0..4u16 {
        stale_sel.extend_from_slice(&make_sel_type02_record(
            i + 1,
            (stale_base_s + i64::from(i) * 60) as u32,
            0x08, // Power Supply
            0x20,
            0x6F, // asserted, sensor-specific
            [0x01, 0xFF, 0xFF],
        ));
    }
    for i in 0..13u16 {
        let pair_ts = (stale_base_s + 600 + i64::from(i) * 60) as u32;
        let base_id = 5 + i * 2;
        stale_sel.extend_from_slice(&make_sel_type02_record(
            base_id,
            pair_ts,
            0x01, // Temperature
            0x01,
            0x01, // threshold asserted
            [0x09, 0xFF, 0xFF],
        ));
        stale_sel.extend_from_slice(&make_sel_type02_record(
            base_id + 1,
            pair_ts + 15,
            0x01, // Temperature
            0x01,
            0x81, // threshold deasserted
            [0x09, 0xFF, 0xFF],
        ));
    }
    assert_eq!(stale_sel.len(), 30 * 16);
    write_clean_ipmi_fixtures(&env, now as u32, &stale_sel);

    let col_stale = env.run_hwbox(&[
        "collect",
        "--force",
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(
        col_stale.status.success(),
        "collect (stale SEL) failed: {}",
        String::from_utf8_lossy(&col_stale.stderr)
    );
    let (_, stale_report) = env.load_latest_incident();
    assert_eq!(
        stale_report["verdict"]["priority"], "P0",
        "stale out-of-window SEL must not override P0: {}",
        stale_report["verdict"]
    );
    assert_eq!(
        stale_report["verdict"]["category"], "graceful_shutdown",
        "stale out-of-window SEL must keep graceful_shutdown: {}",
        stale_report["verdict"]
    );
    if let Some(attr) = stale_report
        .get("attribution")
        .and_then(|a| a["primary"].as_str())
    {
        assert_ne!(
            attr, "hardware_stock_defect",
            "stale out-of-window SEL must not hijack attribution to hardware_stock_defect: {}",
            stale_report["attribution"]
        );
    }
    if let Some(psu_health) = stale_report
        .get("hardware_health")
        .and_then(|h| h["psu"].as_str())
    {
        assert_ne!(
            psu_health, "degraded",
            "stale out-of-window SEL must not mark hardware_health.psu degraded"
        );
    }

    // Part C: Contrast with an in-window asserted PSU failure -> P1 conflict / hardware fault raised.
    // Reset last_boot_id so Part C runs under the identical boot_changed=true condition as Part B.
    fs::write(env.state_dir.join("last_boot_id"), format!("{prev_boot}\n"))
        .expect("reset last_boot_id");
    let incidents_root = env.state_dir.join("incidents");
    if incidents_root.is_dir() {
        let _ = fs::remove_dir_all(&incidents_root);
    }
    let mut active_sel = stale_sel;
    active_sel.extend_from_slice(&make_sel_type02_record(
        31,
        (prev_boot_start_s + 1_800) as u32,
        0x08, // Power Supply
        0x20,
        0x6F, // asserted
        [0x01, 0xFF, 0xFF],
    ));
    write_clean_ipmi_fixtures(&env, now as u32, &active_sel);

    let col_active = env.run_hwbox(&["collect", "--config", &cfg, "--state-dir", &state]);
    assert!(
        col_active.status.success(),
        "collect (active SEL) failed: {}",
        String::from_utf8_lossy(&col_active.stderr)
    );
    let (_, active_report) = env.load_latest_incident();
    let priority = active_report["verdict"]["priority"].as_str().unwrap_or("");
    let conflicts_joined = active_report["verdict"]["conflicts"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" | ")
        })
        .unwrap_or_default();
    let attr_primary = active_report
        .get("attribution")
        .and_then(|a| a["primary"].as_str())
        .unwrap_or("");
    assert!(
        priority == "P1"
            || conflicts_joined.contains("P1")
            || matches!(
                attr_primary,
                "hardware_stock_defect" | "hardware_oc_suspected"
            ),
        "in-window asserted PSU failure must raise P1 conflict or hardware fault attribution: verdict={} attribution={}",
        active_report["verdict"],
        active_report["attribution"]
    );
}

// ============================================================================
// 2. `--redact-net`, `default_redact_net = false`, and `REDACTION_NOTICE.txt`
// ============================================================================

#[test]
fn e2e_v091_redact_net_across_commands_default_off_and_redaction_notice() {
    let env = V091TestEnv::new("redact-net");
    let boot = "b1000000-0000-0000-0000-000000000001";
    let kernel_ver = "4.18.0-553.el8_10.x86_64";
    let pci_bdf = "0000:08:00.0";
    env.write_base_host_with_kernel(boot, "node-net-sim", kernel_ver);

    let psk_canary = "CANARY_V091_PSK_ZERO_READ_314159265";
    let psk_path = env.root.join("remote-udp.psk");
    write_test_psk_file(&psk_path, format!("{psk_canary}\n").as_bytes());
    env.write_config(&format!(
        "\n[remote_udp]\nenabled = true\ntargets = [\"192.0.2.10:51400\"]\npsk_file = {}\nhostname_override = \"node-net-sim\"\nsend_every_n_frames = 1\n",
        toml_quote(&psk_path),
    ));

    let mac = "02:11:22:33:44:55";
    let ip4_a = "192.0.2.42";
    let ip4_b = "198.51.100.7";
    let ip6_a = "2001:db8::42";
    let ip6_b = "fe80::1%eth0";
    let pii_line = format!(
        "peer={ip4_a} gw={ip4_b} mac={mac} v6={ip6_a} ll={ip6_b} kernel={kernel_ver} bdf={pci_bdf}"
    );

    let mut ev = FaultEvent::new(
        "net-ev-1",
        Subsystem::PcieAer,
        Severity::Fatal,
        "PCIE_AER_FATAL",
        format!("AER fatal {pii_line}"),
    );
    ev.details = json!({ "pcie_bdf": pci_bdf, "peer_note": pii_line });

    let inc_id = "20261222T010000Z-11111111";
    let inc_dir = seed_incident(
        &env.state_dir,
        inc_id,
        boot,
        "node-net-sim",
        kernel_ver,
        &format!("incident summary {pii_line}"),
        vec![ev],
        true,
    );
    fs::write(
        inc_dir.join("raw").join("pstore").join("dmesg-efi-1"),
        format!("kernel: {pii_line}\n").as_bytes(),
    )
    .expect("write pstore log");

    env.write_sysfs("var/log/journal/keep", b"");
    let rn_now = now_epoch_s();
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_list_boots.txt",
        format!(
            "0 {boot} {} \u{2014} {}\n",
            fmt_journal_boot_ts(rn_now - 3_600),
            fmt_journal_boot_ts(rn_now)
        )
        .as_bytes(),
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_boot_0.txt",
        format!(
            "{} node-net-sim kernel: NVRM: Xid (PCI:{pci_bdf}): 79, {pii_line}\n",
            format_utc_iso8601(rn_now - 300)
        )
        .as_bytes(),
    );
    env.write_ring(&make_telemetry_frames(boot, 6, true), 16);

    let ctx_json = json!({
        "net_note": pii_line,
        "kernel_note": kernel_ver,
        "bdf_note": pci_bdf
    })
    .to_string();
    let cfg = env.config_arg();
    let state = env.state_arg();
    let pii_tokens = [mac, ip4_a, ip4_b, ip6_a, ip6_b];

    // Verify --redact-net across grab, pack, log, api grab, and bundle.
    let grab_tar = env.root.join("rn-grab.tar.gz");
    let pack_tar = env.root.join("rn-pack.tar.gz");
    let log_tar = env.root.join("rn-log.tar.gz");
    let api_tar = env.root.join("rn-api.tar.gz");
    let bundle_tar = env.root.join("rn-bundle.tar.gz");

    let cases: [(&str, &Path, Vec<&str>); 5] = [
        (
            "grab",
            &grab_tar,
            vec![
                "grab",
                "--no-collect",
                "--redact",
                "--redact-net",
                "--yes",
                "--json",
                "--context-json",
                &ctx_json,
                "-o",
                grab_tar.to_str().unwrap(),
                "--config",
                &cfg,
                "--state-dir",
                &state,
            ],
        ),
        (
            "pack",
            &pack_tar,
            vec![
                "pack",
                "--no-collect",
                "--redact",
                "--redact-net",
                "--yes",
                "--json",
                "--context-json",
                &ctx_json,
                "-o",
                pack_tar.to_str().unwrap(),
                "--config",
                &cfg,
                "--state-dir",
                &state,
            ],
        ),
        (
            "log",
            &log_tar,
            vec![
                "log",
                "--no-collect",
                "--redact",
                "--redact-net",
                "--yes",
                "--json",
                "--context-json",
                &ctx_json,
                "-o",
                log_tar.to_str().unwrap(),
                "--config",
                &cfg,
                "--state-dir",
                &state,
            ],
        ),
        (
            "api-grab",
            &api_tar,
            vec![
                "api",
                "grab",
                "--api",
                "1",
                "--no-collect",
                "--redact",
                "--redact-net",
                "--context-json",
                &ctx_json,
                "-o",
                api_tar.to_str().unwrap(),
                "--config",
                &cfg,
                "--state-dir",
                &state,
            ],
        ),
        (
            "bundle",
            &bundle_tar,
            vec![
                "bundle",
                "latest",
                "--no-collect",
                "--redact",
                "--redact-net",
                "-o",
                bundle_tar.to_str().unwrap(),
                "--config",
                &cfg,
                "--state-dir",
                &state,
            ],
        ),
    ];

    for (label, out_path, args) in cases {
        let out = env.run_hwbox(&args);
        assert!(
            out.status.success(),
            "{label} --redact-net failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if label == "api-grab" {
            let v = parse_single_line_json(&out, "api-grab-redact-net");
            assert_eq!(v["ok"], true);
            assert_eq!(v["mode"], "rw");
        }
        let members = unpack_tar_gz(out_path);
        let mut saw_redacted_mac = false;
        let mut saw_redacted_ip = false;
        let mut saw_kernel = false;
        let mut saw_bdf = false;

        for (member, data) in &members {
            let text = String::from_utf8_lossy(data);
            assert!(
                !text.contains(psk_canary),
                "{label}: PSK canary leaked in {member}"
            );
            for pii in pii_tokens {
                assert!(
                    !text.contains(pii),
                    "{label}: network PII '{pii}' leaked in {member}"
                );
            }
            if text.contains("REDACTED-MAC") {
                saw_redacted_mac = true;
            }
            if text.contains("REDACTED-IP") {
                saw_redacted_ip = true;
            }
            if text.contains(kernel_ver) {
                saw_kernel = true;
            }
            if text.contains(pci_bdf) {
                saw_bdf = true;
            }
        }
        assert!(
            saw_redacted_mac,
            "{label}: expected REDACTED-MAC placeholder"
        );
        assert!(saw_redacted_ip, "{label}: expected REDACTED-IP placeholder");
        assert!(saw_kernel, "{label}: kernel version must stay intact");
        assert!(saw_bdf, "{label}: PCI BDF must stay intact");

        if label == "grab" {
            let notice = String::from_utf8_lossy(find_member(
                &members,
                &format!("incidents/{inc_id}/REDACTION_NOTICE.txt"),
            ));
            assert!(
                notice.contains("hwbox grab --redact"),
                "grab REDACTION_NOTICE.txt must reference 'hwbox grab --redact': {notice}"
            );
            assert!(
                !notice.contains("hwbox bundle --redact"),
                "grab REDACTION_NOTICE.txt must NOT leak 'hwbox bundle --redact': {notice}"
            );
            // Verify trio entries also stayed free of network PII while keeping kernel & BDF.
            for trio in ["DIAGNOSIS.md", "telemetry_tail.csv", "REPORT.html"] {
                let bytes = find_member(&members, trio);
                let s = String::from_utf8_lossy(bytes);
                for pii in pii_tokens {
                    assert!(!s.contains(pii), "{trio} leaked network PII '{pii}'");
                }
            }
            let diag = String::from_utf8_lossy(find_member(&members, "DIAGNOSIS.md"));
            let html = String::from_utf8_lossy(find_member(&members, "REPORT.html"));
            assert!(diag.contains(kernel_ver) || html.contains(kernel_ver));
            assert!(diag.contains(pci_bdf) || html.contains(pci_bdf));
        }
    }

    // Default (without --redact-net) preserves v0.9.0 behavior (`default_redact_net = false`).
    let default_tar = env.root.join("default-no-redact-net.tar.gz");
    let def_out = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--redact",
        "--yes",
        "--json",
        "-o",
        default_tar.to_str().unwrap(),
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(def_out.status.success());
    let def_members = unpack_tar_gz(&default_tar);
    let def_pstore = String::from_utf8_lossy(find_member(
        &def_members,
        &format!("incidents/{inc_id}/raw/pstore/dmesg-efi-1"),
    ));
    assert!(
        def_pstore.contains(ip4_a) && def_pstore.contains(mac),
        "default_redact_net=false must preserve network literals without --redact-net: {def_pstore}"
    );

    // Neutral mode: zero "hwbox" brand leak in REDACTION_NOTICE.txt, DIAGNOSIS.md, REPORT.html, telemetry_tail.csv.
    let neutral_tar = env.root.join("neutral-notice.tar.gz");
    let neutral_out = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--redact",
        "--redact-net",
        "--neutral-root",
        "acme-diag",
        "--yes",
        "--json",
        "-o",
        neutral_tar.to_str().unwrap(),
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(neutral_out.status.success());
    let n_members = unpack_tar_gz(&neutral_tar);
    for rel in [
        format!("incidents/{inc_id}/REDACTION_NOTICE.txt"),
        "DIAGNOSIS.md".to_string(),
        "REPORT.html".to_string(),
        "telemetry_tail.csv".to_string(),
        "GRAB_SUMMARY.txt".to_string(),
    ] {
        assert_no_brand_case_insensitive(find_member(&n_members, &rel), &format!("neutral/{rel}"));
    }
}

// ============================================================================
// 3. Intuitive Trio (`DIAGNOSIS.md`, `telemetry_tail.csv`, `REPORT.html`)
// ============================================================================

#[test]
fn e2e_v091_intuitive_trio_targz_zip_xss_lang_neutral_and_determinism() {
    let env = V091TestEnv::new("trio");
    let boot = "c1000000-0000-0000-0000-000000000001";
    let xss_host = "node-xss-sim</script><img src=x onerror=alert(1)><!--evil-->";
    env.write_base_host(boot, xss_host);

    // Seed 12 full telemetry frames in blackbox.ring.
    env.write_ring(&make_telemetry_frames(boot, 12, true), 32);

    // Seed multiple UTC-timestamped faults so unified timeline sorting is exercised.
    let base_s = now_epoch_s() - 3_600;
    env.write_sysfs("var/log/journal/keep", b"");
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_list_boots.txt",
        format!(
            "0 {boot} {} \u{2014} {}\n",
            fmt_journal_boot_ts(base_s - 600),
            fmt_journal_boot_ts(now_epoch_s())
        )
        .as_bytes(),
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_boot_0.txt",
        format!(
            "{} node-trio-sim kernel: mce: [Hardware Error]: CPU 0: Machine Check: 0 Bank 4: be00000000800400 ADDR 0x1000\n\
             {} node-trio-sim kernel: NVRM: Xid (PCI:0000:81:00): 79, GPU has fallen off the bus | col | break |\n\
             {} node-trio-sim kernel: Out of memory: Killed process 4242 (stress-sim) total-vm:2048kB\n",
            format_utc_iso8601(base_s + 60),
            format_utc_iso8601(base_s + 300),
            format_utc_iso8601(base_s + 600),
        )
        .as_bytes(),
    );

    let inc_ev = FaultEvent::new(
        "xss-ev-1",
        Subsystem::MemoryEdac,
        Severity::Fatal,
        "EDAC_MEM_UE",
        "UE </script><img src=x onerror=alert(1)> <!--evil--> | col | break |",
    );
    seed_incident(
        &env.state_dir,
        "20261222T020000Z-22222222",
        boot,
        xss_host,
        "6.8.0-sim",
        "P1 memory_ecc_ue </script><img src=x onerror=alert(1)> | col | break |",
        vec![inc_ev],
        false,
    );

    let xss_ctx = json!({
        "note": "</script><img src=x onerror=alert(1)><!--evil-->",
        "pipe_cell": "a | b | c"
    })
    .to_string();
    let cfg = env.config_arg();
    let state = env.state_arg();

    // Run zh (.tar.gz) and en (.zip) with --raw-id so XSS hostname reaches HTML/MD unredacted.
    let zh_tar = env.root.join("trio-zh.tar.gz");
    let zh_out = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--raw-id",
        "--yes",
        "--lang",
        "zh",
        "--context-json",
        &xss_ctx,
        "--json",
        "-o",
        zh_tar.to_str().unwrap(),
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(zh_out.status.success());
    let zh_members = unpack_tar_gz(&zh_tar);

    let en_zip_path = env.root.join("trio-en.zip");
    let en_out = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--raw-id",
        "--yes",
        "--lang",
        "en",
        "--format",
        "zip",
        "--context-json",
        &xss_ctx,
        "--json",
        "-o",
        en_zip_path.to_str().unwrap(),
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(en_out.status.success());
    let en_zip = parse_and_verify_zip(&fs::read(&en_zip_path).expect("read trio-en.zip"));

    for (label, root, diag_bytes, csv_bytes, html_bytes) in [
        (
            "tar-zh",
            archive_root_of(&zh_members),
            find_member(&zh_members, "DIAGNOSIS.md"),
            find_member(&zh_members, "telemetry_tail.csv"),
            find_member(&zh_members, "REPORT.html"),
        ),
        (
            "zip-en",
            en_zip.root_dir.clone(),
            en_zip
                .entries
                .get(&format!("{}/DIAGNOSIS.md", en_zip.root_dir))
                .expect("zip top-level DIAGNOSIS.md")
                .as_slice(),
            en_zip
                .entries
                .get(&format!("{}/telemetry_tail.csv", en_zip.root_dir))
                .expect("zip top-level telemetry_tail.csv")
                .as_slice(),
            en_zip
                .entries
                .get(&format!("{}/REPORT.html", en_zip.root_dir))
                .expect("zip top-level REPORT.html")
                .as_slice(),
        ),
    ] {
        // Ensure top-level placement directly under <root>/.
        if label == "tar-zh" {
            assert!(zh_members.contains_key(&format!("{root}/DIAGNOSIS.md")));
            assert!(zh_members.contains_key(&format!("{root}/telemetry_tail.csv")));
            assert!(zh_members.contains_key(&format!("{root}/REPORT.html")));
        }

        let html = std::str::from_utf8(html_bytes).expect("REPORT.html utf-8");
        assert_html_safe_and_offline(html, label);

        let diag = std::str::from_utf8(diag_bytes).expect("DIAGNOSIS.md utf-8");
        let md_lamp = detect_lamp_token(diag).expect("DIAGNOSIS.md health lamp");
        let html_lamp = detect_lamp_token(html).expect("REPORT.html health lamp");
        assert_eq!(md_lamp, html_lamp, "{label}: MD and HTML lamp must agree");
        assert_eq!(md_lamp, "RED", "{label}: P1 incident fixture must show RED");

        // Timeline UTC sorting.
        let ts_list = extract_timeline_utc_timestamps(diag);
        assert_timestamps_chronologically_sorted(&ts_list, label);

        // Injected pipe characters must not leave raw unescaped `| col | break |` cell splitting.
        assert!(
            !diag.contains("| col | break |"),
            "{label}: Markdown table cell delimiter was not escaped in DIAGNOSIS.md:\n{diag}"
        );

        // Verify exact RFC 4180 telemetry_tail.csv header, row count, and sample values.
        let csv = std::str::from_utf8(csv_bytes).expect("telemetry_tail.csv utf-8");
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(
            lines.first().copied(),
            Some(TELEMETRY_CSV_HEADER),
            "{label}: unexpected CSV header"
        );
        assert_eq!(
            lines.len(),
            13,
            "{label}: expected 1 header + 12 telemetry rows, got {}",
            lines.len()
        );
        let row1: Vec<&str> = lines[1].split(',').collect();
        assert_eq!(row1.len(), 12, "{label}: expected 12 CSV columns");
        assert_eq!(row1[0], "1");
        assert!(!row1[1].is_empty() && row1[1].ends_with('Z'));
        assert_eq!(row1[2], "250.50");
        assert_eq!(row1[3], "320.00");
        assert_eq!(row1[4], "71.5");
        assert_eq!(row1[5], "42.0");
        assert_eq!(row1[6], "64.5");
        assert_eq!(row1[7], "4800");
        assert_eq!(row1[8], "1180");
        assert_eq!(row1[9], "85.25");
        assert_eq!(row1[11], "telemetry");

        if label == "tar-zh" {
            assert!(
                diag.contains("异常") || diag.contains("关注") || diag.contains("正常"),
                "zh DIAGNOSIS.md missing Chinese lamp label"
            );
            assert!(
                html.contains("异常") || html.contains("关注") || html.contains("正常"),
                "zh REPORT.html missing Chinese lamp label"
            );
        } else {
            assert!(
                diag.contains("CRITICAL") || diag.contains("ATTENTION") || diag.contains("HEALTHY"),
                "en DIAGNOSIS.md missing English lamp label"
            );
            assert!(
                html.contains("CRITICAL") || html.contains("ATTENTION") || html.contains("HEALTHY"),
                "en REPORT.html missing English lamp label"
            );
        }
    }

    // Missing sensors noted in DIAGNOSIS.md when PSU/DIMM/Vcore are absent.
    env.write_ring(&make_telemetry_frames(boot, 4, false), 16);
    let miss_tar = env.root.join("missing-sensors.tar.gz");
    let miss_out = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--redact",
        "--lang",
        "en",
        "--yes",
        "--json",
        "-o",
        miss_tar.to_str().unwrap(),
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(miss_out.status.success());
    let miss_members = unpack_tar_gz(&miss_tar);
    let miss_diag = String::from_utf8_lossy(find_member(&miss_members, "DIAGNOSIS.md"));
    for sensor in ["psu_input_w", "dimm_temp_c", "vcore_mv"] {
        assert!(
            miss_diag.contains(sensor),
            "DIAGNOSIS.md should note missing sensor '{sensor}':\n{miss_diag}"
        );
    }

    // Neutral mode: zero "hwbox" leak across trio.
    let neut_zip_path = env.root.join("trio-neutral.zip");
    let neut_out = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--redact",
        "--neutral-root",
        "acme-diag",
        "--format",
        "zip",
        "--yes",
        "--json",
        "-o",
        neut_zip_path.to_str().unwrap(),
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(neut_out.status.success());
    let neut_zip = parse_and_verify_zip(&fs::read(&neut_zip_path).expect("read trio-neutral.zip"));
    for rel in ["DIAGNOSIS.md", "telemetry_tail.csv", "REPORT.html"] {
        let bytes = neut_zip
            .entries
            .get(&format!("acme-diag/{rel}"))
            .unwrap_or_else(|| panic!("missing acme-diag/{rel}"));
        assert_no_brand_case_insensitive(bytes, &format!("neutral/{rel}"));
    }

    // Deterministic SHA-256 on repeat runs within the same UTC second.
    let mut matched_same_second = false;
    for attempt in 0..3u32 {
        let det_a = env.root.join(format!("det-a-{attempt}.tar.gz"));
        let det_b = env.root.join(format!("det-b-{attempt}.tar.gz"));
        let out_a = env.run_hwbox(&[
            "grab",
            "--no-collect",
            "--redact",
            "--yes",
            "--json",
            "-o",
            det_a.to_str().unwrap(),
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        let out_b = env.run_hwbox(&[
            "grab",
            "--no-collect",
            "--redact",
            "--yes",
            "--json",
            "-o",
            det_b.to_str().unwrap(),
            "--config",
            &cfg,
            "--state-dir",
            &state,
        ]);
        assert!(out_a.status.success() && out_b.status.success());
        let ma: Value =
            serde_json::from_slice(find_member(&unpack_tar_gz(&det_a), "manifest.json"))
                .expect("manifest a");
        let mb: Value =
            serde_json::from_slice(find_member(&unpack_tar_gz(&det_b), "manifest.json"))
                .expect("manifest b");
        if ma["captured_at_utc"] == mb["captured_at_utc"] {
            let bytes_a = fs::read(&det_a).expect("read det_a");
            let bytes_b = fs::read(&det_b).expect("read det_b");
            assert_eq!(
                sha256_hex(&bytes_a),
                sha256_hex(&bytes_b),
                "identical same-second grab runs must yield deterministic SHA-256"
            );
            matched_same_second = true;
            break;
        }
    }
    assert!(
        matched_same_second,
        "expected two consecutive grab runs to share captured_at_utc within 3 retries"
    );
}

#[test]
fn e2e_v091_archive_budget_tiers_4k_8k_16k_64k_and_zero_residue() {
    let env = V091TestEnv::new("budget-tiers");
    let boot = "d1000000-0000-0000-0000-000000000001";
    env.write_base_host(boot, "node-budget-sim");
    env.write_ring(&make_telemetry_frames(boot, 400, true), 512);
    seed_incident(
        &env.state_dir,
        "20261222T030000Z-33333333",
        boot,
        "node-budget-sim",
        "6.8.0-sim",
        "budget stress incident",
        Vec::new(),
        false,
    );

    let cfg = env.config_arg();
    let state = env.state_arg();
    let bud_dir = env.root.join("budgets");
    fs::create_dir_all(&bud_dir).expect("create budgets dir");

    for (fmt_label, ext, fmt_arg) in [("tar.gz", "tar.gz", "tar.gz"), ("zip", "zip", "zip")] {
        for (budget_label, budget_bytes) in [
            ("64K", 65_536u64),
            ("16K", 16_384u64),
            ("8K", 8_192u64),
            ("4K", 4_096u64),
        ] {
            let slot_dir = bud_dir.join(format!("{fmt_label}-{budget_label}"));
            fs::create_dir_all(&slot_dir).expect("create slot_dir");
            let out_path = slot_dir.join(format!("out.{ext}"));
            let out = env.run_hwbox(&[
                "grab",
                "--no-collect",
                "--redact",
                "--yes",
                "--format",
                fmt_arg,
                "--max-archive-bytes",
                budget_label,
                "--json",
                "-o",
                out_path.to_str().unwrap(),
                "--config",
                &cfg,
                "--state-dir",
                &state,
            ]);

            if out.status.success() {
                let val =
                    parse_single_line_json(&out, &format!("budget-{fmt_label}-{budget_label}"));
                let raw = fs::read(&out_path).expect("read budgeted archive");
                let reported = val["size_bytes"].as_u64().expect("size_bytes");
                assert_eq!(raw.len() as u64, reported);
                assert!(
                    reported <= budget_bytes,
                    "{fmt_label} {budget_label}: actual {reported} > budget {budget_bytes}"
                );
                let members = if fmt_arg == "zip" {
                    parse_and_verify_zip(&raw).entries
                } else {
                    unpack_tar_gz(&out_path)
                };
                // Tier 0 must always remain intact.
                assert!(try_find_member(&members, "manifest.json").is_some());
                assert!(try_find_member(&members, "live/live_report.json").is_some());
                assert!(try_find_member(&members, "GRAB_SUMMARY.txt").is_some());

                // REPORT.html must be whole or dropped cleanly — never mid-tag sliced.
                if let Some(html_bytes) = try_find_member(&members, "REPORT.html") {
                    let html = std::str::from_utf8(html_bytes).expect("REPORT.html utf-8");
                    let lower = html.to_ascii_lowercase();
                    assert!(
                        lower.contains("<!doctype html") && lower.contains("</html>"),
                        "{fmt_label} {budget_label}: REPORT.html was truncated mid-document!"
                    );
                }
                // telemetry_tail.csv must retain exact header and whole rows if present.
                if let Some(csv_bytes) = try_find_member(&members, "telemetry_tail.csv") {
                    let csv = std::str::from_utf8(csv_bytes).expect("CSV utf-8");
                    let mut lines = csv.lines();
                    assert_eq!(lines.next(), Some(TELEMETRY_CSV_HEADER));
                    for row in lines {
                        assert_eq!(
                            row.split(',').count(),
                            12,
                            "{fmt_label} {budget_label}: sliced CSV row: {row}"
                        );
                    }
                }
                if let Some(tr) = val.get("truncation_report").filter(|v| !v.is_null()) {
                    assert_eq!(
                        tr["final_archive_bytes"].as_u64(),
                        Some(reported),
                        "{fmt_label} {budget_label}: truncation_report final_archive_bytes mismatch"
                    );
                    if tr["truncated"] == true {
                        assert!(
                            tr["dropped_count"].as_u64().unwrap_or(0) > 0
                                || tr["truncated_count"].as_u64().unwrap_or(0) > 0,
                            "{fmt_label} {budget_label}: truncated=true with zero entry counts"
                        );
                    }
                }
            } else {
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(
                    stderr.contains("archive_budget_too_small"),
                    "{fmt_label} {budget_label}: unexpected failure stderr: {stderr}"
                );
                assert!(!out_path.exists());
                let residue: Vec<_> = fs::read_dir(&slot_dir).expect("read slot_dir").collect();
                assert!(
                    residue.is_empty(),
                    "{fmt_label} {budget_label}: archive_budget_too_small left residue: {residue:?}"
                );
            }
        }
    }

    // Force Tier 0 hard-floor overflow at 4K with incompressible --context-json -> guaranteed clean failure & zero residue.
    let overflow_dir = bud_dir.join("forced-4k-overflow");
    fs::create_dir_all(&overflow_dir).expect("create overflow_dir");
    let ctx_path = env.root.join("big-incompressible-context.json");
    let mut ctx_map = serde_json::Map::new();
    let mut lfsr: u64 = 0x9E37_79B9_7F4A_7C15;
    for idx in 0..16u32 {
        let mut s = String::with_capacity(1024);
        for _ in 0..128 {
            lfsr ^= lfsr << 13;
            lfsr ^= lfsr >> 7;
            lfsr ^= lfsr << 17;
            use std::fmt::Write as _;
            let _ = write!(s, "{:08x}", lfsr as u32);
        }
        ctx_map.insert(format!("blob_{idx:02}"), Value::String(s));
    }
    fs::write(
        &ctx_path,
        serde_json::to_vec(&Value::Object(ctx_map)).expect("serialize context json"),
    )
    .expect("write big context");

    let fail_zip = overflow_dir.join("fail.zip");
    let fail_out = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--redact",
        "--yes",
        "--format",
        "zip",
        "--max-archive-bytes",
        "4K",
        "--context-json",
        ctx_path.to_str().unwrap(),
        "--json",
        "-o",
        fail_zip.to_str().unwrap(),
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(!fail_out.status.success());
    let fail_stderr = String::from_utf8_lossy(&fail_out.stderr);
    assert!(
        fail_stderr.contains("archive_budget_too_small"),
        "expected archive_budget_too_small, got: {fail_stderr}"
    );
    assert!(!fail_zip.exists());
    let residue: Vec<_> = fs::read_dir(&overflow_dir)
        .expect("read overflow_dir")
        .collect();
    assert!(
        residue.is_empty(),
        "forced 4K overflow must leave zero residue: {residue:?}"
    );
}

// ============================================================================
// 4. Schema (`live-report-v1`) & 0.7.0 / 0.8.0 / 0.9.0 Compatibility
// ============================================================================

#[test]
fn e2e_v091_compat_schemas_and_live_report_v1() {
    let env = V091TestEnv::new("compat-schema");
    let boot = "e1000000-0000-0000-0000-000000000001";
    env.write_base_host(boot, "node-compat-sim");
    env.write_ring(&make_telemetry_frames(boot, 4, true), 16);
    env.write_sysfs("var/log/journal/keep", b"");
    let compat_now = now_epoch_s();
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_list_boots.txt",
        format!(
            "0 {boot} {} \u{2014} {}\n",
            fmt_journal_boot_ts(compat_now - 3_600),
            fmt_journal_boot_ts(compat_now)
        )
        .as_bytes(),
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_boot_0.txt",
        format!(
            "{} node-compat-sim kernel: peer 192.0.2.42 mac 02:11:22:33:44:55 NVRM: Xid (PCI:0000:08:00.0): 79\n",
            format_utc_iso8601(compat_now - 300)
        )
        .as_bytes(),
    );
    let state = env.state_arg();
    let cfg = env.config_arg();

    // 1. `api diagnostics --api 1 --history`
    let diag = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--state-dir",
        &state,
    ]);
    assert_eq!(diag.status.code(), Some(0));
    let diag_val = parse_single_line_json(&diag, "v091-api-diag");
    assert_eq!(diag_val["ok"], true);
    let d_obj = diag_val["data"].as_object().unwrap();
    assert_eq!(d_obj["collectors"].as_object().unwrap().len(), 18);
    for omitted in [
        "since_utc",
        "until_utc",
        "requested_collectors",
        "skipped_collectors",
        "correlation_id",
        "context",
        "baseline_delta",
    ] {
        assert!(!d_obj.contains_key(omitted), "unexpected field '{omitted}'");
    }

    // 2. `api grab --api 1 --no-collect`
    let api_tgz = env.root.join("v091-api.tar.gz");
    let g_base = env.run_hwbox(&[
        "api",
        "grab",
        "--api",
        "1",
        "--no-collect",
        "-o",
        api_tgz.to_str().unwrap(),
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert_eq!(g_base.status.code(), Some(0));
    let g_base_val = parse_single_line_json(&g_base, "v091-api-grab");
    assert_eq!(g_base_val["ok"], true);
    assert_eq!(g_base_val["mode"], "rw");

    // 3. `api grab --api 1 --redact-net --lang en --format zip`
    let api_zip = env.root.join("v091-api-rn-en.zip");
    let g_zip = env.run_hwbox(&[
        "api",
        "grab",
        "--api",
        "1",
        "--no-collect",
        "--redact-net",
        "--lang",
        "en",
        "--format",
        "zip",
        "-o",
        api_zip.to_str().unwrap(),
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert_eq!(g_zip.status.code(), Some(0));
    let g_zip_val = parse_single_line_json(&g_zip, "v091-api-grab-rn-en-zip");
    assert_eq!(g_zip_val["ok"], true);
    assert_eq!(g_zip_val["mode"], "rw");
    assert_eq!(g_zip_val["data"]["archive_format"], "zip");
    let zip_bytes = fs::read(&api_zip).expect("read v091-api-rn-en.zip");
    let parsed_zip = parse_and_verify_zip(&zip_bytes);
    let live_bytes = parsed_zip
        .entries
        .get(&format!("{}/live/live_report.json", parsed_zip.root_dir))
        .expect("live/live_report.json in zip");
    let live_val: Value = serde_json::from_slice(live_bytes).expect("parse live_report.json");
    assert_eq!(
        live_val["schema_version"].as_u64(),
        Some(1),
        "live_report.json schema_version must be integer 1"
    );
    assert_json_matches_draft7_schema("schemas/live-report-v1.schema.json", live_bytes);

    let zip_html = std::str::from_utf8(
        parsed_zip
            .entries
            .get(&format!("{}/REPORT.html", parsed_zip.root_dir))
            .expect("REPORT.html in zip"),
    )
    .expect("REPORT.html utf-8");
    assert!(!zip_html.contains("192.0.2.42"));
    assert!(!zip_html.contains("02:11:22:33:44:55"));
    assert!(
        zip_html.contains("CRITICAL")
            || zip_html.contains("ATTENTION")
            || zip_html.contains("HEALTHY")
    );
    assert!(parsed_zip
        .entries
        .contains_key(&format!("{}/DIAGNOSIS.md", parsed_zip.root_dir)));
    assert!(parsed_zip
        .entries
        .contains_key(&format!("{}/telemetry_tail.csv", parsed_zip.root_dir)));

    // 4. `grab --no-collect --history --redact --json` omits all 7 v0.8.0 optional fields.
    let compat_tar = env.root.join("v091-compat.tar.gz");
    let compat = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--history",
        "--redact",
        "--json",
        "-o",
        compat_tar.to_str().unwrap(),
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert_eq!(compat.status.code(), Some(0));
    let compat_val = parse_single_line_json(&compat, "v091-grab-compat");
    let c_obj = compat_val.as_object().unwrap();
    assert_eq!(c_obj["ok"], true);
    for omitted in [
        "neutral_root",
        "truncation_report",
        "requested_collectors",
        "skipped_collectors",
        "correlation_id",
        "context_included",
        "duration_ms",
    ] {
        assert!(
            !c_obj.contains_key(omitted),
            "v0.8.0 compat grab unexpectedly emitted '{omitted}'"
        );
    }

    // 5. `check --strict --json` emits 0 stderr and exit 0 or 2.
    let chk = env.run_hwbox(&[
        "check",
        "--strict",
        "--json",
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(
        matches!(chk.status.code(), Some(0) | Some(2)),
        "check --strict --json exit code must be 0 or 2, got {:?}",
        chk.status.code()
    );
    let chk_val = parse_single_line_json(&chk, "v091-check-strict");
    assert!(chk_val.is_object());
}
