#![forbid(unsafe_code)]
//! End-to-end integration tests for `hwbox v0.7.0` pre-install historical fault forensics,
//! host resources, 17-collector health matrix, cross-source deduplication, graceful degradation,
//! bounded safety against gzip bombs / large kdump logs, and CLI backward compatibility.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use hwbox_decode::cper::GUID_PLATFORM_MEMORY;
use hwbox_proto::hash::sha256_hex;
use hwbox_proto::report::format_utc_iso8601;
use serde_json::{json, Value};

static E2E_V070_SEQ: AtomicU64 = AtomicU64::new(1);

const CANONICAL_COLLECTORS: [&str; 18] = [
    "acpi_bert",
    "amd_gpu",
    "bmc_sel",
    "boot_history",
    "edac_sysfs",
    "host_disk",
    "host_memory",
    "journald_history",
    "kdump",
    "kernel_taint",
    "mcelog",
    "nvidia_gpu",
    "pcie_aer_sysfs",
    "pstore",
    "rasdaemon_db",
    "storage_smart",
    "syslog_rotated",
    "thermal_sysfs",
];

const VALID_CATEGORIES: [&str; 6] = [
    "hardware_error",
    "thermal_throttle",
    "power_limit",
    "resource_exhaustion",
    "stability_fault",
    "timeout_or_comm",
];

const VALID_SCOPES: [&str; 4] = [
    "current_boot",
    "previous_boot",
    "pre_install_history",
    "firmware_persistent",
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

fn pci_bdf_dirname() -> &'static str {
    #[cfg(windows)]
    {
        "0000_81_00.0"
    }
    #[cfg(not(windows))]
    {
        "0000:81:00.0"
    }
}

struct ForensicsTestEnv {
    root: PathBuf,
    sysroot: PathBuf,
    state_dir: PathBuf,
    run_dir: PathBuf,
    providers_dir: PathBuf,
    config_path: PathBuf,
}

impl ForensicsTestEnv {
    fn new(tag: &str) -> Self {
        let seq = E2E_V070_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("hwbox-e2e-v070-{}-{tag}-{seq}", std::process::id()));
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
        env.write_config();
        env
    }

    fn write_config(&self) {
        let toml_text = format!(
            "state_dir = {}\n\
             run_dir = {}\n\
             providers_dirs = [{}]\n\
             retention_max_incidents = 50\n\
             ring_size_bytes = 65536\n\
             watch_interval_ms = 50\n\
             ingest_stale_timeout_ms = 3000\n\
             enable_turbostat = false\n\
             enable_sensors = false\n",
            toml_quote(&self.state_dir),
            toml_quote(&self.run_dir),
            toml_quote(&self.providers_dir),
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

    fn mkdir_sysfs(&self, rel: &str) {
        fs::create_dir_all(self.sysroot.join(rel)).expect("create sysfs dir");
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

    fn state_arg(&self) -> String {
        self.state_dir.to_string_lossy().into_owned()
    }

    fn config_arg(&self) -> String {
        self.config_path.to_string_lossy().into_owned()
    }
}

impl Drop for ForensicsTestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

// ---------------------------------------------------------------------------
// Dynamic wall-clock date/time helpers (immune to future calendar drift)
// ---------------------------------------------------------------------------

fn now_epoch_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after UNIX_EPOCH")
        .as_secs() as i64
}

fn civil_from_epoch_s(epoch_s: i64) -> (i64, u32, u32, u32, u32, u32, usize) {
    let days = epoch_s.div_euclid(86_400);
    let secs_of_day = epoch_s.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // 1970-01-01 was Thursday (index 4 where 0=Sun..6=Sat).
    let weekday = (days + 4).rem_euclid(7) as usize;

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

    (year, m, d, hour, minute, second, weekday)
}

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn fmt_journal_boot_ts(epoch_s: i64) -> String {
    let (y, m, d, hh, mm, ss, wd) = civil_from_epoch_s(epoch_s);
    format!(
        "{} {:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        WEEKDAYS[wd], y, m, d, hh, mm, ss
    )
}

fn fmt_ras_jst_ts(epoch_s: i64) -> String {
    let jst_s = epoch_s + 9 * 3_600;
    let (y, m, d, hh, mm, ss, _) = civil_from_epoch_s(jst_s);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} +0900")
}

fn fmt_ipmi_date_time(epoch_s: i64) -> (String, String) {
    let (y, m, d, hh, mm, ss, _) = civil_from_epoch_s(epoch_s);
    (
        format!("{m:02}/{d:02}/{y:04}"),
        format!("{hh:02}:{mm:02}:{ss:02}"),
    )
}

fn fmt_last_x_ts(epoch_s: i64) -> String {
    let (y, m, d, hh, mm, ss, wd) = civil_from_epoch_s(epoch_s);
    format!(
        "{} {} {:2} {:02}:{:02}:{:02} {:04}",
        WEEKDAYS[wd],
        MONTHS[(m - 1) as usize],
        d,
        hh,
        mm,
        ss,
        y
    )
}

// ---------------------------------------------------------------------------
// Draft-07 JSON Schema validation helper
// ---------------------------------------------------------------------------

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

fn assert_json_matches_draft7_schema(schema_rel: &str, json_str: &str) {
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
            .write_all(json_str.as_bytes())
            .expect("write json stdin to validate_schemas.py");
    }
    let out = child
        .wait_with_output()
        .expect("wait for validate_schemas.py");
    assert!(
        out.status.success(),
        "Draft-07 schema validation FAILED against {schema_rel}:\nstdout={}\nstderr={}\npayload={json_str}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

// ---------------------------------------------------------------------------
// Pure-Rust gzip, ACPI BERT/CPER, and SQLite 3 + WAL fixture builders
// ---------------------------------------------------------------------------

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw).expect("gzip write");
    enc.finish().expect("gzip finish")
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
    let val_bits: u64 = (1 << 0) | (1 << 1) | (1 << 3) | (1 << 14) | (1 << 16) | (1 << 17);
    payload[0..8].copy_from_slice(&val_bits.to_le_bytes());
    payload[8..16].copy_from_slice(&0x0000_0400u64.to_le_bytes());
    payload[16..24].copy_from_slice(&0x0000_0001_2340_0000u64.to_le_bytes());
    payload[32..34].copy_from_slice(&0u16.to_le_bytes());
    payload[72] = if fatal { 3 } else { 2 };
    payload[76..78].copy_from_slice(&0x0001u16.to_le_bytes());
    payload[78..80].copy_from_slice(&module_handle.to_le_bytes());

    let mut entry = Vec::with_capacity(72 + payload.len());
    entry.extend_from_slice(&guid_to_mixed_endian_bytes(GUID_PLATFORM_MEMORY));
    let sev: u32 = if fatal { 1 } else { 2 };
    entry.extend_from_slice(&sev.to_le_bytes());
    entry.extend_from_slice(&0x0300u16.to_le_bytes());
    entry.push(0x02);
    entry.push(0x01);
    entry.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    entry.extend_from_slice(&[0u8; 16]);
    let mut fru_text = [0u8; 20];
    fru_text[..7].copy_from_slice(b"DIMM_C1");
    entry.extend_from_slice(&fru_text);
    entry.extend_from_slice(&[0x00, 0x00, 0x12, 0x00, 0x10, 0x12, 0x26, 0x20]);
    entry.extend_from_slice(&payload);

    let mut block = Vec::with_capacity(20 + entry.len());
    let block_status: u32 = (if fatal { 0x01 } else { 0x02 }) | (1 << 4);
    block.extend_from_slice(&block_status.to_le_bytes());
    block.extend_from_slice(&0u32.to_le_bytes());
    block.extend_from_slice(&0u32.to_le_bytes());
    block.extend_from_slice(&(entry.len() as u32).to_le_bytes());
    block.extend_from_slice(&sev.to_le_bytes());
    block.extend_from_slice(&entry);
    block
}

enum SqlVal {
    Null,
    Int(i64),
    Text(String),
}

fn sqlite_encode_varint(mut v: u64) -> Vec<u8> {
    if v <= 0x7f {
        return vec![v as u8];
    }
    let mut chunks = [0u8; 9];
    let mut n = 0usize;
    while v > 0 {
        chunks[n] = (v & 0x7f) as u8;
        v >>= 7;
        n += 1;
    }
    let mut out = Vec::with_capacity(n);
    for i in (0..n).rev() {
        let mut b = chunks[i];
        if i > 0 {
            b |= 0x80;
        }
        out.push(b);
    }
    out
}

fn sqlite_encode_record(vals: &[SqlVal]) -> Vec<u8> {
    let mut st = Vec::new();
    let mut body = Vec::new();
    for val in vals {
        match val {
            SqlVal::Null => st.extend_from_slice(&sqlite_encode_varint(0)),
            SqlVal::Int(0) => st.extend_from_slice(&sqlite_encode_varint(8)),
            SqlVal::Int(1) => st.extend_from_slice(&sqlite_encode_varint(9)),
            SqlVal::Int(v) if i8::try_from(*v).is_ok() => {
                st.extend_from_slice(&sqlite_encode_varint(1));
                body.push((*v as i8) as u8);
            }
            SqlVal::Int(v) if i16::try_from(*v).is_ok() => {
                st.extend_from_slice(&sqlite_encode_varint(2));
                body.extend_from_slice(&(*v as i16).to_be_bytes());
            }
            SqlVal::Int(v) if i32::try_from(*v).is_ok() => {
                st.extend_from_slice(&sqlite_encode_varint(4));
                body.extend_from_slice(&(*v as i32).to_be_bytes());
            }
            SqlVal::Int(v) => {
                st.extend_from_slice(&sqlite_encode_varint(6));
                body.extend_from_slice(&v.to_be_bytes());
            }
            SqlVal::Text(s) => {
                let b = s.as_bytes();
                st.extend_from_slice(&sqlite_encode_varint(13 + (b.len() as u64) * 2));
                body.extend_from_slice(b);
            }
        }
    }

    let mut hdr_len = sqlite_encode_varint((st.len() + 1) as u64);
    loop {
        let total = hdr_len.len() + st.len();
        let next = sqlite_encode_varint(total as u64);
        if next.len() == hdr_len.len() {
            hdr_len = next;
            break;
        }
        hdr_len = next;
    }

    let mut out = Vec::with_capacity(hdr_len.len() + st.len() + body.len());
    out.extend_from_slice(&hdr_len);
    out.extend_from_slice(&st);
    out.extend_from_slice(&body);
    out
}

struct SqliteBuilder {
    page_size: usize,
    pages: Vec<Vec<u8>>,
    schema_rows: Vec<(i64, Vec<SqlVal>)>,
}

impl SqliteBuilder {
    fn new(page_size: usize) -> Self {
        Self {
            page_size,
            pages: vec![vec![0u8; page_size]],
            schema_rows: Vec::new(),
        }
    }

    fn alloc_page(&mut self) -> u32 {
        self.pages.push(vec![0u8; self.page_size]);
        self.pages.len() as u32
    }

    fn write_leaf_page(&mut self, page_no: u32, is_page_one: bool, rows: &[(i64, Vec<SqlVal>)]) {
        let hdr_off = if is_page_one { 100 } else { 0 };
        let page = &mut self.pages[(page_no - 1) as usize];
        page[hdr_off..].fill(0);
        page[hdr_off] = 0x0d; // leaf table B-tree page
        page[hdr_off + 3..hdr_off + 5].copy_from_slice(&(rows.len() as u16).to_be_bytes());

        let ptr_start = hdr_off + 8;
        let mut content_pos = self.page_size;
        for (idx, (rowid, vals)) in rows.iter().enumerate() {
            let rec = sqlite_encode_record(vals);
            let mut cell = Vec::new();
            cell.extend_from_slice(&sqlite_encode_varint(rec.len() as u64));
            cell.extend_from_slice(&sqlite_encode_varint(*rowid as u64));
            cell.extend_from_slice(&rec);

            content_pos -= cell.len();
            assert!(
                content_pos >= ptr_start + rows.len() * 2,
                "leaf page overflowed in test fixture"
            );
            page[content_pos..content_pos + cell.len()].copy_from_slice(&cell);
            let p_off = ptr_start + idx * 2;
            page[p_off..p_off + 2].copy_from_slice(&(content_pos as u16).to_be_bytes());
        }
        page[hdr_off + 5..hdr_off + 7].copy_from_slice(&(content_pos as u16).to_be_bytes());
    }

    fn add_table(&mut self, name: &str, ddl: &str, rows: &[(i64, Vec<SqlVal>)]) -> u32 {
        let root = self.alloc_page();
        self.write_leaf_page(root, false, rows);
        let schema_rowid = (self.schema_rows.len() as i64) + 1;
        self.schema_rows.push((
            schema_rowid,
            vec![
                SqlVal::Text("table".to_string()),
                SqlVal::Text(name.to_string()),
                SqlVal::Text(name.to_string()),
                SqlVal::Int(i64::from(root)),
                SqlVal::Text(ddl.to_string()),
            ],
        ));
        root
    }

    fn page_bytes(&self, page_no: u32) -> Vec<u8> {
        self.pages[(page_no - 1) as usize].clone()
    }

    fn finish(mut self) -> Vec<u8> {
        let schema_rows = std::mem::take(&mut self.schema_rows);
        self.write_leaf_page(1, true, &schema_rows);

        let total_pages = self.pages.len() as u32;
        let p1 = &mut self.pages[0];
        p1[0..16].copy_from_slice(b"SQLite format 3\0");
        p1[16..18].copy_from_slice(&(self.page_size as u16).to_be_bytes());
        p1[18] = 2; // WAL-capable write version
        p1[19] = 2; // WAL-capable read version
        p1[20] = 0;
        p1[21] = 64;
        p1[22] = 32;
        p1[23] = 32;
        p1[28..32].copy_from_slice(&total_pages.to_be_bytes());
        p1[44..48].copy_from_slice(&4u32.to_be_bytes());
        p1[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8

        let mut db = Vec::with_capacity(self.pages.len() * self.page_size);
        for p in self.pages {
            db.extend_from_slice(&p);
        }
        db
    }
}

fn wal_checksum_le(mut acc: (u32, u32), data: &[u8]) -> (u32, u32) {
    assert_eq!(data.len() % 8, 0);
    for chunk in data.chunks_exact(8) {
        let x0 = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let x1 = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        acc.0 = acc.0.wrapping_add(x0).wrapping_add(acc.1);
        acc.1 = acc.1.wrapping_add(x1).wrapping_add(acc.0);
    }
    acc
}

fn build_wal_le(
    page_size: usize,
    salt1: u32,
    salt2: u32,
    frames: &[(u32, u32, Vec<u8>)],
) -> Vec<u8> {
    let mut wal = Vec::with_capacity(32 + frames.len() * (24 + page_size));
    let mut hdr = [0u8; 32];
    hdr[0..4].copy_from_slice(&0x377f_0682u32.to_be_bytes()); // LE checksum magic
    hdr[4..8].copy_from_slice(&3_007_000u32.to_be_bytes());
    hdr[8..12].copy_from_slice(&(page_size as u32).to_be_bytes());
    hdr[12..16].copy_from_slice(&1u32.to_be_bytes());
    hdr[16..20].copy_from_slice(&salt1.to_be_bytes());
    hdr[20..24].copy_from_slice(&salt2.to_be_bytes());
    let mut running = wal_checksum_le((0, 0), &hdr[0..24]);
    hdr[24..28].copy_from_slice(&running.0.to_be_bytes());
    hdr[28..32].copy_from_slice(&running.1.to_be_bytes());
    wal.extend_from_slice(&hdr);

    for (page_no, db_size_after_commit, payload) in frames {
        assert_eq!(payload.len(), page_size);
        let mut fhdr = [0u8; 24];
        fhdr[0..4].copy_from_slice(&page_no.to_be_bytes());
        fhdr[4..8].copy_from_slice(&db_size_after_commit.to_be_bytes());
        fhdr[8..12].copy_from_slice(&salt1.to_be_bytes());
        fhdr[12..16].copy_from_slice(&salt2.to_be_bytes());
        running = wal_checksum_le(running, &fhdr[0..8]);
        running = wal_checksum_le(running, payload);
        fhdr[16..20].copy_from_slice(&running.0.to_be_bytes());
        fhdr[20..24].copy_from_slice(&running.1.to_be_bytes());
        wal.extend_from_slice(&fhdr);
        wal.extend_from_slice(payload);
    }
    wal
}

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

fn assert_all_17_collectors_present(collectors_obj: &serde_json::Map<String, Value>) {
    let actual: BTreeSet<&str> = collectors_obj.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = CANONICAL_COLLECTORS.iter().copied().collect();
    assert_eq!(
        actual, expected,
        "collector map must contain exact 18 canonical keys (17 v0.7.0 + amd_gpu)"
    );
}

fn snapshot_file_hash(path: &Path) -> (u64, String) {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    (bytes.len() as u64, sha256_hex(&bytes))
}

// ---------------------------------------------------------------------------
// Scenario 1: Full Pre-Install Forensics Happy Path & Read-Only Preservation
// ---------------------------------------------------------------------------

#[test]
fn e2e_full_pre_install_forensics_happy_path_and_readonly_preservation() {
    let env = ForensicsTestEnv::new("happy-path");
    let now = now_epoch_s();
    let boot2_start = now - 3 * 86_400;
    let boot2_end = now - 2 * 86_400;
    let boot1_start = now - 86_400 - 3_600;
    let boot1_end = now - 7_200;
    let boot0_start = now - 7_000;
    let boot1_event_ts = now - 10_800;
    let boot2_event_ts = now - 2 * 86_400 - 1_800;
    let ras_event_ts = now - 4 * 86_400;
    let rotated_ts = now - 5 * 86_400;
    let sel_ts = now - 86_400;

    let boot0_id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let boot1_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let boot2_id = "99999999999999999999999999999999";

    env.write_base_host(boot0_id, "node-forensics-01");

    // 1. Host resources: /proc/meminfo, statvfs.json, /proc/uptime, /proc/sys/kernel/tainted (bit 4 MCE)
    env.write_sysfs(
        "proc/meminfo",
        b"MemTotal:       134217728 kB\n\
          MemFree:         20971520 kB\n\
          MemAvailable:   121241600 kB\n",
    );
    env.write_sysfs(
        "hwbox_fixture/statvfs.json",
        br#"{"root":{"path":"/","total_mib":512000,"avail_mib":310200},"state":{"path":"/var/lib/hwbox","avail_mib":250000}}"#,
    );
    env.write_sysfs("proc/uptime", b"7000.42 14000.00\n");
    env.write_sysfs("proc/sys/kernel/tainted", b"16\n"); // bit 4 = M:machine_check

    // 2. EDAC sysfs mc0 + Thermal/Power throttle sysfs + PCIe AER & NVIDIA GPU sysfs
    env.write_sysfs(
        "sys/devices/system/edac/mc/mc0/dimm0/dimm_label",
        b"DIMM_A1\n",
    );
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ce_count", b"7\n");
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"2\n");

    env.write_sysfs(
        "sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count",
        b"5\n",
    );
    env.write_sysfs(
        "sys/devices/system/cpu/cpu0/thermal_throttle/package_power_limit_count",
        b"3\n",
    );

    let bdf_dir = pci_bdf_dirname();
    env.write_sysfs(
        &format!("sys/bus/pci/devices/{bdf_dir}/vendor"),
        b"0x10de\n",
    );
    env.write_sysfs(
        &format!("sys/bus/pci/devices/{bdf_dir}/class"),
        b"0x030200\n",
    );
    env.write_sysfs(
        &format!("sys/bus/pci/devices/{bdf_dir}/aer_dev_nonfatal"),
        b"CompTime 2\nTOTAL_ERR_NONFATAL 2\n",
    );

    // 3. Multi-boot persistent journald fixtures + /var/log/journal/abc123/
    env.mkdir_sysfs("var/log/journal/abc123");
    let boots_txt = format!(
        "-2 {boot2_id} {} \u{2014} {}\n\
         -1 {boot1_id} {} \u{2014} {}\n\
          0 {boot0_id} {} \u{2014} {}\n",
        fmt_journal_boot_ts(boot2_start),
        fmt_journal_boot_ts(boot2_end),
        fmt_journal_boot_ts(boot1_start),
        fmt_journal_boot_ts(boot1_end),
        fmt_journal_boot_ts(boot0_start),
        fmt_journal_boot_ts(now),
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_list_boots.txt",
        boots_txt.as_bytes(),
    );

    let boot0_log = format!(
        "{} node-forensics-01 kernel: rcu: INFO: rcu_sched self-detected stall on CPU 4\n",
        format_utc_iso8601(now - 600)
    );
    let boot1_log = format!(
        "{} node-forensics-01 kernel: mce: [Hardware Error]: CPU 0: Machine Check: 0 Bank 4: be00000000800400 ADDR 0x10203040\n\
         {} node-forensics-01 kernel: nvme nvme0: I/O 24 QID 2 timeout, resetting controller\n",
        format_utc_iso8601(boot1_event_ts),
        format_utc_iso8601(boot1_event_ts + 30)
    );
    let boot2_log = format!(
        "{} node-forensics-01 kernel: pcieport 0000:3b:00.0: DPC: containment event, status:0x1f01\n",
        format_utc_iso8601(boot2_event_ts)
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_boot_0.txt",
        boot0_log.as_bytes(),
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_boot_-1.txt",
        boot1_log.as_bytes(),
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_boot_-2.txt",
        boot2_log.as_bytes(),
    );

    // 4. Rotated .gz log (/var/log/messages.1.gz) + plain (/var/log/kern.log.1)
    let rotated_gz_text = format!(
        "{} node-forensics-01 kernel: mce: [Hardware Error]: CPU 2: Machine Check: 0 Bank 5: ba00000011000402 ADDR 0x77889900\n\
         {} node-forensics-01 kernel: EDAC mc0: 1 UE memory read error on DIMM_B1\n\
         {} node-forensics-01 kernel: Out of memory: Killed process 8812 (worker-sim) total-vm:64000000kB\n\
         {} node-forensics-01 kernel: pcieport 0000:81:00.0: AER: Uncorrected (Non-Fatal) error received: 0000:81:00.0\n\
         {} node-forensics-01 kernel: mce: CPU0: Package temperature above threshold, cpu clock throttled\n\
         {} node-forensics-01 kernel: NVRM: Xid (PCI:0000:81:00): 79, GPU has fallen off the bus.\n",
        format_utc_iso8601(rotated_ts),
        format_utc_iso8601(rotated_ts + 120),
        format_utc_iso8601(rotated_ts + 240),
        format_utc_iso8601(rotated_ts + 360),
        format_utc_iso8601(rotated_ts + 480),
        format_utc_iso8601(rotated_ts + 600),
    );
    env.write_sysfs(
        "var/log/messages.1.gz",
        &gzip_bytes(rotated_gz_text.as_bytes()),
    );

    let kern_log_1 = format!(
        "{} node-forensics-01 kernel: watchdog: BUG: soft lockup - CPU#3 stuck for 23s!\n\
         {} node-forensics-01 kernel: mce: CPU0: Package power limit notification (total events = 11)\n",
        format_utc_iso8601(rotated_ts + 720),
        format_utc_iso8601(rotated_ts + 840),
    );
    env.write_sysfs("var/log/kern.log.1", kern_log_1.as_bytes());

    // 5. Programmatically constructed SQLite 3 rasdaemon DB (mc_event, mce_record, aer_event, disk_errors)
    let mut sq = SqliteBuilder::new(4096);
    sq.add_table(
        "mc_event",
        "CREATE TABLE mc_event (id INTEGER PRIMARY KEY, timestamp TEXT, err_count INTEGER, err_type TEXT, err_msg TEXT, label TEXT, mc INTEGER, top_layer INTEGER, middle_layer INTEGER, lower_layer INTEGER, address INTEGER)",
        &[(
            1,
            vec![
                SqlVal::Null,
                SqlVal::Text(fmt_ras_jst_ts(ras_event_ts)),
                SqlVal::Int(2),
                SqlVal::Text("Uncorrected".to_string()),
                SqlVal::Text("Memory read error".to_string()),
                SqlVal::Text("DIMM_D1".to_string()),
                SqlVal::Int(1),
                SqlVal::Int(0),
                SqlVal::Int(1),
                SqlVal::Int(0),
                SqlVal::Int(0x2233_4400),
            ],
        )],
    );
    sq.add_table(
        "mce_record",
        "CREATE TABLE mce_record (id INTEGER PRIMARY KEY, timestamp TEXT, bank INTEGER, status INTEGER, addr INTEGER, error_msg TEXT)",
        &[(
            1,
            vec![
                SqlVal::Null,
                SqlVal::Text(fmt_ras_jst_ts(ras_event_ts + 120)),
                SqlVal::Int(6),
                SqlVal::Int(0xbe00_0000_0080_0400_u64 as i64),
                SqlVal::Int(0x4455_6600),
                SqlVal::Text("Uncorrected cache MCE".to_string()),
            ],
        )],
    );
    sq.add_table(
        "aer_event",
        "CREATE TABLE aer_event (id INTEGER PRIMARY KEY, timestamp TEXT, dev_name TEXT, err_type TEXT, err_msg TEXT)",
        &[(
            1,
            vec![
                SqlVal::Null,
                SqlVal::Text(fmt_ras_jst_ts(ras_event_ts + 240)),
                SqlVal::Text("0000:5d:00.0".to_string()),
                SqlVal::Text("Uncorrected (Fatal)".to_string()),
                SqlVal::Text("Data Link Protocol Error".to_string()),
            ],
        )],
    );
    sq.add_table(
        "disk_errors",
        "CREATE TABLE disk_errors (id INTEGER PRIMARY KEY, timestamp TEXT, dev TEXT, sector INTEGER, nr_sector INTEGER, error TEXT)",
        &[(
            1,
            vec![
                SqlVal::Null,
                SqlVal::Text(fmt_ras_jst_ts(ras_event_ts + 360)),
                SqlVal::Text("nvme0n1".to_string()),
                SqlVal::Int(4096),
                SqlVal::Int(8),
                SqlVal::Text("Medium Error".to_string()),
            ],
        )],
    );
    env.write_sysfs("var/lib/rasdaemon/ras-mc_event.db", &sq.finish());

    // 6. mcelog, pstore (live + systemd archived), kdump (vmcore-dmesg.txt + dummy vmcore)
    let mcelog_txt = "\
Hardware event. This is not a software error.\n\
MCE 0\n\
CPU 4 BANK 13 TSC 1a2b3c4d5e\n\
MCA: Memory controller RD_CHANNEL0_ERR DIMM_B2\n\
STATUS b200000000010090 MCGSTATUS 4\n\
APICID 8 SOCKETID 1\n\
CPUID Vendor Intel Family 6 Model 143\n";
    env.write_sysfs("var/log/mcelog", mcelog_txt.as_bytes());

    env.write_sysfs(
        "sys/fs/pstore/dmesg-efi-1",
        b"[  420.111000] Kernel panic - not syncing: Fatal machine check in live pstore\n",
    );
    env.write_sysfs(
        "var/lib/systemd/pstore/1234/dmesg.txt",
        format!(
            "{} node-forensics-01 kernel: Kernel panic - not syncing: Archived systemd pstore panic\n",
            format_utc_iso8601(now - 6 * 86_400)
        )
        .as_bytes(),
    );

    env.write_sysfs(
        "var/crash/192.0.2.10-2026-12-10/vmcore-dmesg.txt",
        b"[  912.555000] Kernel panic - not syncing: Kdump vmcore panic record\n",
    );
    env.write_sysfs(
        "var/crash/192.0.2.10-2026-12-10/vmcore",
        b"ELF_DUMMY_VMCORE_NEVER_TOUCH_OR_MODIFY_0123456789",
    );

    // 7. ACPI BERT + valid CPER Platform Memory block
    let cper_block = build_cper_platform_memory_block(0x002C, true);
    let bert_hdr = build_bert_header(cper_block.len() as u32);
    env.write_sysfs("sys/firmware/acpi/tables/BERT", &bert_hdr);
    env.write_sysfs("sys/firmware/acpi/tables/data/BERT", &cper_block);

    // 8. BMC SEL fixture (ECC UE, CPU IERR, PSU power lost, Watchdog2, BIOS POST)
    let (sel_d, sel_t1) = fmt_ipmi_date_time(sel_ts);
    let (_, sel_t2) = fmt_ipmi_date_time(sel_ts + 60);
    let (_, sel_t3) = fmt_ipmi_date_time(sel_ts + 120);
    let (_, sel_t4) = fmt_ipmi_date_time(sel_ts + 180);
    let (_, sel_t5) = fmt_ipmi_date_time(sel_ts + 240);
    let sel_txt = format!(
        " 1 | {sel_d} | {sel_t1} | Memory #0x51 | Uncorrectable ECC DIMM_A1 | Asserted\n\
          2 | {sel_d} | {sel_t2} | Processor #0x10 | IERR | Asserted\n\
          3 | {sel_d} | {sel_t3} | Power Supply #0x20 | Power Supply AC lost | Asserted\n\
          4 | {sel_d} | {sel_t4} | Watchdog2 #0x30 | Hard reset | Asserted\n\
          5 | {sel_d} | {sel_t5} | System Firmware Error #0x40 | Unrecoverable POST error | Asserted\n"
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/ipmitool_sel_elist.txt",
        sel_txt.as_bytes(),
    );

    // 9. Storage SMART: nvme0n1 + sda (with non-zero SMART exit_code = 8!)
    env.mkdir_sysfs("sys/block/nvme0n1");
    env.mkdir_sysfs("sys/block/sda");
    env.write_sysfs(
        "hwbox_fixture/cmd/nvme_smart_log_nvme0n1.txt",
        b"Smart Log for NVME device:nvme0n1 namespace-id:ffffffff\n\
          critical_warning                    : 0x04\n\
          temperature                         : 68 C\n\
          available_spare                     : 80%\n\
          percentage_used                     : 12%\n\
          media_errors                        : 5\n\
          num_err_log_entries                 : 12\n\
          unsafe_shutdowns                    : 27\n\
          Warning Temperature Time            : 15\n\
          Critical Composite Temperature Time : 2\n\
          Thermal Management T1 Trans Count   : 4\n",
    );
    let smartctl_sda_stdout = "\
Device Model:     SIM-SATA-4TB\n\
Serial Number:    SIM-SN-0001\n\
SMART overall-health self-assessment test result: FAILED!\n\
ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE\n\
  5 Reallocated_Sector_Ct   0x0033   090   090   010    Pre-fail  Always       -       14\n\
197 Current_Pending_Sector  0x0012   099   099   000    Old_age   Always       -       3\n\
198 Offline_Uncorrectable   0x0010   099   099   000    Old_age   Offline      -       2\n\
SMART Self-test log structure revision number 1\n\
# 1  Short offline       Completed: read failure       90%      1234         1048576\n";
    let smartctl_sda_json = json!({
        "status": "ok",
        "exit_code": 8,
        "stdout": smartctl_sda_stdout,
        "stderr": ""
    });
    env.write_sysfs(
        "hwbox_fixture/cmd/smartctl_sda.json",
        smartctl_sda_json.to_string().as_bytes(),
    );

    // 10. NVIDIA GPU health + remapped rows fixtures
    env.write_sysfs(
        "hwbox_fixture/cmd/nvidia_smi_health.txt",
        b"0, 00000000:81:00.0, NVIDIA H100 80GB HBM3, 52, 2, 7, 3, 12\n",
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/nvidia_smi_remapped.txt",
        b"00000000:81:00.0, 4, 1, 1\n",
    );

    // 11. Unclean reboot history via last -x
    let last_x_txt = format!(
        "reboot   system boot  6.8.0-sim        {}   still running\n\
         reboot   system boot  6.8.0-sim        {} - {}  (23:00)\n\
         shutdown system down  6.8.0-sim        {} - {}  (00:05)\n\
         reboot   system boot  6.8.0-sim        {} - {}  (23:55)\n",
        fmt_last_x_ts(boot0_start),
        fmt_last_x_ts(boot1_start),
        fmt_last_x_ts(boot0_start),
        fmt_last_x_ts(boot2_end),
        fmt_last_x_ts(boot1_start),
        fmt_last_x_ts(boot2_start),
        fmt_last_x_ts(boot2_end),
    );
    env.write_sysfs("hwbox_fixture/cmd/last_x.txt", last_x_txt.as_bytes());

    // Snapshot protected read-only files BEFORE invoking hwbox.
    let live_pstore_path = env.sysroot.join("sys/fs/pstore/dmesg-efi-1");
    let systemd_pstore_path = env.sysroot.join("var/lib/systemd/pstore/1234/dmesg.txt");
    let vmcore_path = env.sysroot.join("var/crash/192.0.2.10-2026-12-10/vmcore");
    let rasdb_path = env.sysroot.join("var/lib/rasdaemon/ras-mc_event.db");
    let pre_live_pstore = snapshot_file_hash(&live_pstore_path);
    let pre_systemd_pstore = snapshot_file_hash(&systemd_pstore_path);
    let pre_vmcore = snapshot_file_hash(&vmcore_path);
    let pre_rasdb = snapshot_file_hash(&rasdb_path);

    let state = env.state_arg();
    let out = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--since-boots",
        "5",
        "--since-days",
        "30",
        "--collector-timeout",
        "5",
        "--total-timeout",
        "20",
        "--state-dir",
        &state,
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "api diagnostics must exit 0; stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let raw_line = String::from_utf8(out.stdout.clone()).expect("utf-8 stdout");
    let env_json = parse_single_line_json(&out, "api diagnostics happy path");

    // Draft-07 schema validation on BOTH outer ApiEnvelope and inner DiagnosticsSummaryV1
    assert_json_matches_draft7_schema("schemas/hwbox-api-v1.schema.json", raw_line.trim());
    let data = env_json.get("data").expect("data object");
    assert_json_matches_draft7_schema(
        "schemas/diagnostics-v1.schema.json",
        &serde_json::to_string(data).expect("serialize data"),
    );

    assert_eq!(env_json["ok"], Value::Bool(true));
    assert_eq!(env_json["action"], Value::String("diagnostics".to_string()));
    assert_eq!(
        data["schema_version"],
        Value::String("diagnostics-v1".to_string())
    );
    assert_eq!(data["history_included"], Value::Bool(true));
    assert_eq!(data["since_boots"], json!(5));
    assert_eq!(data["since_days"], json!(30));
    assert_eq!(data["collector_timeout_ms"], json!(5000));
    assert_eq!(data["total_timeout_ms"], json!(20000));
    assert_eq!(
        data["partial_degraded"],
        Value::Bool(false),
        "happy path must not be degraded: {}",
        data["collectors"]
    );

    // Exact 18 canonical collectors present: all 17 v0.7.0 collectors ok, amd_gpu not_supported on NVIDIA-only fixture
    let collectors = data["collectors"].as_object().expect("collectors map");
    assert_all_17_collectors_present(collectors);
    for (name, c) in collectors {
        let expected_status = if name == "amd_gpu" {
            "not_supported"
        } else {
            "ok"
        };
        assert_eq!(
            c["status"].as_str(),
            Some(expected_status),
            "expected collector '{name}' to be {expected_status} in happy path, got: {c}"
        );
    }

    // Exact host resources
    let hr = &data["host_resources"];
    assert_eq!(hr["total_mem_mib"], json!(131072));
    assert_eq!(hr["avail_mem_mib"], json!(118400));
    assert_eq!(hr["mem_source"], json!("proc_meminfo_mem_available"));
    assert_eq!(hr["total_disk_mib"], json!(512000));
    assert_eq!(hr["avail_disk_mib"], json!(310200));
    assert_eq!(hr["state_disk_path"], json!("/var/lib/hwbox"));
    assert_eq!(hr["state_avail_disk_mib"], json!(250000));
    assert_eq!(hr["uptime_s"], json!(7000));
    assert_eq!(hr["boot_id"], json!(boot0_id));
    assert_eq!(hr["kernel_tainted"], json!(16));
    assert_eq!(hr["kernel_taint_flags"], json!(["M:machine_check"]));

    // Boot history: boots 0, -1, -2 present, and boot -1 flagged as unclean shutdown via last -x
    let boots = data["boot_history"].as_array().expect("boot_history array");
    let offsets: Vec<i64> = boots
        .iter()
        .filter_map(|b| b["boot_offset"].as_i64())
        .collect();
    assert!(offsets.contains(&0), "missing boot 0 in {boots:?}");
    assert!(offsets.contains(&-1), "missing boot -1 in {boots:?}");
    assert!(offsets.contains(&-2), "missing boot -2 in {boots:?}");
    assert!(
        boots
            .iter()
            .any(|b| b["boot_offset"] == json!(-1) && b["clean_shutdown"] == Value::Bool(false)),
        "expected boot -1 clean_shutdown=false from unclean last_x.txt; boots={boots:?}"
    );

    // Fault timeline invariants
    let faults = data["fault_timeline"]
        .as_array()
        .expect("fault_timeline array");
    assert!(!faults.is_empty(), "fault_timeline must not be empty");

    let mut scopes_seen = BTreeSet::new();
    let mut categories_seen = BTreeSet::new();
    let mut sources_seen = BTreeSet::new();

    for f in faults {
        let obj = f.as_object().expect("fault object");
        let id = obj["id"].as_str().expect("id string");
        assert!(
            id.starts_with("flt_") && id.len() == 20,
            "bad fault id: {id}"
        );

        let cat = obj["category"].as_str().expect("category string");
        assert!(
            VALID_CATEGORIES.contains(&cat),
            "invalid category '{cat}' in {f}"
        );
        categories_seen.insert(cat.to_string());

        let scope = obj["scope"].as_str().expect("scope string");
        assert!(
            VALID_SCOPES.contains(&scope),
            "invalid scope '{scope}' in {f}"
        );
        scopes_seen.insert(scope.to_string());

        let source = obj["source"].as_str().expect("source string");
        assert!(!source.is_empty());
        sources_seen.insert(source.to_string());

        if scope == "firmware_persistent" {
            assert_eq!(
                obj.get("boot_id"),
                Some(&Value::Null),
                "firmware_persistent fault must emit explicit null boot_id: {f}"
            );
            assert_eq!(
                obj.get("boot_offset"),
                Some(&Value::Null),
                "firmware_persistent fault must emit explicit null boot_offset: {f}"
            );
        }

        assert!(obj["count"].as_u64().unwrap_or(0) >= 1);
        assert!(!obj["summary"].as_str().unwrap_or("").is_empty());
        assert!(!obj["raw_excerpt"].as_str().unwrap_or("").is_empty());
        assert!(!obj["probable_cause"].as_str().unwrap_or("").is_empty());
        assert!(!obj["suggested_action"].as_str().unwrap_or("").is_empty());
    }

    for req_scope in VALID_SCOPES {
        assert!(
            scopes_seen.contains(req_scope),
            "missing scope '{req_scope}' in fault_timeline (seen={scopes_seen:?})"
        );
    }
    for req_cat in VALID_CATEGORIES {
        assert!(
            categories_seen.contains(req_cat),
            "missing category '{req_cat}' in fault_timeline (seen={categories_seen:?})"
        );
    }

    // Verify key collectors contributed real faults
    for expected_source in [
        "kernel_taint",
        "edac_sysfs",
        "pcie_aer_sysfs",
        "thermal_sysfs",
        "acpi_bert",
        "bmc_sel",
        "rasdaemon_db",
        "mcelog",
        "pstore",
        "kdump",
        "nvme_smart",
        "sata_smart",
        "nvidia_gpu",
        "syslog_rotated",
        "journald_prev_boot",
        "wtmp_reboot",
    ] {
        assert!(
            sources_seen.contains(expected_source),
            "expected fault from source '{expected_source}' (seen={sources_seen:?})"
        );
    }

    // Verify BMC SEL parsed all 5 persistent fault kinds (ECC UE, IERR, PSU AC lost, Watchdog2, POST)
    let bmc_faults: Vec<&Value> = faults.iter().filter(|f| f["source"] == "bmc_sel").collect();
    assert_eq!(
        bmc_faults.len(),
        5,
        "expected all 5 BMC SEL fault entries (ECC UE, IERR, PSU, Watchdog2, POST), got: {bmc_faults:?}"
    );

    // Verify smartctl exit code 8 parsed all SATA faults (health failed + reallocated + pending/uncorr + self-test)
    let sata_faults: Vec<&Value> = faults
        .iter()
        .filter(|f| f["source"] == "sata_smart")
        .collect();
    assert!(
        sata_faults.len() >= 4,
        "expected >=4 SATA SMART faults from exit code 8 output, got: {sata_faults:?}"
    );
    assert!(sata_faults
        .iter()
        .any(|f| f["summary"].as_str().unwrap_or("").contains("FAILED")));
    assert!(sata_faults
        .iter()
        .any(|f| f["summary"].as_str().unwrap_or("").contains("self-test")));

    // Verify NVIDIA GPU remapped row failure + Xid 79 correlation
    assert!(faults.iter().any(|f| {
        f["source"] == "nvidia_gpu"
            && f["summary"].as_str().unwrap_or("").contains("remapping")
            && f["summary"].as_str().unwrap_or("").contains("failure=true")
    }));
    assert!(faults.iter().any(|f| {
        f["summary"].as_str().unwrap_or("").contains("Xid 79")
            && f["summary"].as_str().unwrap_or("").contains("0000:81:00.0")
    }));

    // Verify rasdaemon decoded events from all 4 tables (mc_event, mce_record, aer_event, disk_errors)
    let ras_faults: Vec<&Value> = faults
        .iter()
        .filter(|f| f["source"] == "rasdaemon_db")
        .collect();
    assert!(
        ras_faults.len() >= 4,
        "expected >=4 rasdaemon faults across 4 SQLite tables, got: {ras_faults:?}"
    );

    // Verify systemd-pstore archived `/var/lib/systemd/pstore/1234/dmesg.txt` was ALSO salvaged!
    let pstore_detail = collectors["pstore"]["detail"].as_str().unwrap_or("");
    assert!(
        pstore_detail.contains("1 sysfs + 1 systemd"),
        "expected pstore collector to salvage both /sys/fs/pstore/dmesg-efi-1 and /var/lib/systemd/pstore/1234/dmesg.txt, got detail: {pstore_detail}"
    );
    assert!(
        faults.iter().any(|f| {
            f["source"] == "pstore"
                && f["scope"] == "pre_install_history"
                && f["raw_excerpt"]
                    .as_str()
                    .unwrap_or("")
                    .contains("Archived systemd pstore panic")
        }),
        "expected archived /var/lib/systemd/pstore/1234/dmesg.txt fault in timeline"
    );

    // STRICT READ-ONLY PRESERVATION CHECKS
    assert_eq!(snapshot_file_hash(&live_pstore_path), pre_live_pstore);
    assert_eq!(snapshot_file_hash(&systemd_pstore_path), pre_systemd_pstore);
    assert_eq!(snapshot_file_hash(&vmcore_path), pre_vmcore);
    assert_eq!(snapshot_file_hash(&rasdb_path), pre_rasdb);

    let ras_entries: Vec<String> = fs::read_dir(env.sysroot.join("var/lib/rasdaemon"))
        .expect("list var/lib/rasdaemon")
        .map(|e| {
            e.expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(
        ras_entries,
        vec!["ras-mc_event.db".to_string()],
        "read-only rasdaemon scan must NOT create -wal or -shm sidecar files"
    );
}

// ---------------------------------------------------------------------------
// Scenario 1B: Rasdaemon SQLite WAL Sidecar Overlay & Zero -shm Creation
// ---------------------------------------------------------------------------

#[test]
fn e2e_rasdaemon_wal_sidecar_overlay_decodes_committed_and_stays_readonly() {
    let env = ForensicsTestEnv::new("rasdaemon-wal");
    let now = now_epoch_s();
    let ts_base = fmt_ras_jst_ts(now - 7_200);
    let ts_wal_committed = fmt_ras_jst_ts(now - 3_600);
    let ts_wal_uncommitted = fmt_ras_jst_ts(now - 1_800);

    env.write_base_host("11111111111111111111111111111111", "node-wal-01");
    env.write_sysfs(
        "proc/meminfo",
        b"MemTotal: 33554432 kB\nMemAvailable: 25165824 kB\n",
    );
    env.write_sysfs(
        "hwbox_fixture/statvfs.json",
        br#"{"root":{"path":"/","total_mib":100000,"avail_mib":80000}}"#,
    );

    let ddl = "CREATE TABLE mc_event (id INTEGER PRIMARY KEY, timestamp TEXT, err_count INTEGER, err_type TEXT, err_msg TEXT, label TEXT, mc INTEGER)";
    let page_size = 4096usize;

    let mut base_db = SqliteBuilder::new(page_size);
    let root_page = base_db.add_table(
        "mc_event",
        ddl,
        &[(
            1,
            vec![
                SqlVal::Null,
                SqlVal::Text(ts_base.clone()),
                SqlVal::Int(1),
                SqlVal::Text("Corrected".to_string()),
                SqlVal::Text("Main DB CE".to_string()),
                SqlVal::Text("DIMM_A1".to_string()),
                SqlVal::Int(0),
            ],
        )],
    );
    let db_bytes = base_db.finish();

    let mut comm_gen = SqliteBuilder::new(page_size);
    let _ = comm_gen.add_table(
        "mc_event",
        ddl,
        &[
            (
                1,
                vec![
                    SqlVal::Null,
                    SqlVal::Text(ts_base.clone()),
                    SqlVal::Int(1),
                    SqlVal::Text("Corrected".to_string()),
                    SqlVal::Text("Main DB CE".to_string()),
                    SqlVal::Text("DIMM_A1".to_string()),
                    SqlVal::Int(0),
                ],
            ),
            (
                2,
                vec![
                    SqlVal::Null,
                    SqlVal::Text(ts_wal_committed.clone()),
                    SqlVal::Int(1),
                    SqlVal::Text("Uncorrected".to_string()),
                    SqlVal::Text("Committed WAL UE".to_string()),
                    SqlVal::Text("DIMM_B2".to_string()),
                    SqlVal::Int(1),
                ],
            ),
        ],
    );
    let committed_page = comm_gen.page_bytes(root_page);

    let mut uncomm_gen = SqliteBuilder::new(page_size);
    let _ = uncomm_gen.add_table(
        "mc_event",
        ddl,
        &[
            (
                1,
                vec![
                    SqlVal::Null,
                    SqlVal::Text(ts_base),
                    SqlVal::Int(1),
                    SqlVal::Text("Corrected".to_string()),
                    SqlVal::Text("Main DB CE".to_string()),
                    SqlVal::Text("DIMM_A1".to_string()),
                    SqlVal::Int(0),
                ],
            ),
            (
                2,
                vec![
                    SqlVal::Null,
                    SqlVal::Text(ts_wal_committed),
                    SqlVal::Int(1),
                    SqlVal::Text("Uncorrected".to_string()),
                    SqlVal::Text("Committed WAL UE".to_string()),
                    SqlVal::Text("DIMM_B2".to_string()),
                    SqlVal::Int(1),
                ],
            ),
            (
                3,
                vec![
                    SqlVal::Null,
                    SqlVal::Text(ts_wal_uncommitted),
                    SqlVal::Int(1),
                    SqlVal::Text("Uncorrected".to_string()),
                    SqlVal::Text("Uncommitted Ghost UE".to_string()),
                    SqlVal::Text("DIMM_Z9".to_string()),
                    SqlVal::Int(2),
                ],
            ),
        ],
    );
    let uncommitted_page = uncomm_gen.page_bytes(root_page);

    let wal_bytes = build_wal_le(
        page_size,
        0x1122_3344,
        0x5566_7788,
        &[
            (root_page, 2, committed_page),
            (root_page, 0, uncommitted_page),
        ],
    );

    env.write_sysfs("var/lib/rasdaemon/ras-mc_event.db", &db_bytes);
    env.write_sysfs("var/lib/rasdaemon/ras-mc_event.db-wal", &wal_bytes);

    let db_path = env.sysroot.join("var/lib/rasdaemon/ras-mc_event.db");
    let wal_path = env.sysroot.join("var/lib/rasdaemon/ras-mc_event.db-wal");
    let pre_db = snapshot_file_hash(&db_path);
    let pre_wal = snapshot_file_hash(&wal_path);

    let state = env.state_arg();
    let out = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--state-dir",
        &state,
    ]);
    assert_eq!(out.status.code(), Some(0));
    let resp = parse_single_line_json(&out, "rasdaemon wal");
    let faults = resp["data"]["fault_timeline"]
        .as_array()
        .expect("fault_timeline");

    assert!(faults.iter().any(|f| {
        f["source"] == "rasdaemon_db"
            && f["summary"]
                .as_str()
                .unwrap_or("")
                .contains("Committed WAL UE")
    }));
    assert!(!faults.iter().any(|f| {
        f["summary"]
            .as_str()
            .unwrap_or("")
            .contains("Uncommitted Ghost UE")
    }));

    assert_eq!(snapshot_file_hash(&db_path), pre_db);
    assert_eq!(snapshot_file_hash(&wal_path), pre_wal);
    assert!(
        !env.sysroot
            .join("var/lib/rasdaemon/ras-mc_event.db-shm")
            .exists(),
        "must never create -shm sidecar"
    );
}

// ---------------------------------------------------------------------------
// Scenario 2: Cross-Source Fingerprint Deduplication & Determinism
// ---------------------------------------------------------------------------

#[test]
fn e2e_cross_source_fingerprint_deduplication_and_determinism() {
    let env = ForensicsTestEnv::new("cross-source-dedup");
    let now = now_epoch_s();
    // Anchor event to the start of a UTC minute 4 hours ago so +0s, +1s, +2s stay in the same minute bucket!
    let base_minute = ((now - 4 * 3_600) / 60) * 60;
    let boot1_start = base_minute - 3_600;
    let boot1_end = base_minute + 600;
    let boot0_start = base_minute + 900;

    env.write_base_host("22222222222222222222222222222222", "node-dedup-01");
    env.write_sysfs(
        "proc/meminfo",
        b"MemTotal: 67108864 kB\nMemAvailable: 50331648 kB\n",
    );
    env.write_sysfs(
        "hwbox_fixture/statvfs.json",
        br#"{"root":{"path":"/","total_mib":200000,"avail_mib":120000}}"#,
    );
    env.mkdir_sysfs("var/log/journal/dedup01");

    // 1. journald_prev_boot (boot -1) at base_minute + 10s (UTC)
    let boots_txt = format!(
        "-1 11111111111111111111111111111111 {} \u{2014} {}\n\
          0 22222222222222222222222222222222 {} \u{2014} {}\n",
        fmt_journal_boot_ts(boot1_start),
        fmt_journal_boot_ts(boot1_end),
        fmt_journal_boot_ts(boot0_start),
        fmt_journal_boot_ts(now),
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_list_boots.txt",
        boots_txt.as_bytes(),
    );
    env.write_sysfs("hwbox_fixture/cmd/journalctl_boot_0.txt", b"");
    let journal_line = format!(
        "{} node-dedup-01 kernel: mce: [Hardware Error]: CPU 0: Machine Check: 0 Bank 4: be00000000800400 ADDR 0x1234abcd\n",
        format_utc_iso8601(base_minute + 10)
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_boot_-1.txt",
        journal_line.as_bytes(),
    );

    // 2. Rotated gzipped /var/log/messages.1.gz at base_minute + 12s (UTC)
    let syslog_line = format!(
        "{} node-dedup-01 kernel: mce: [Hardware Error]: Bank 4 ADDR 0x1234abcd uncorrected error\n",
        format_utc_iso8601(base_minute + 12)
    );
    env.write_sysfs("var/log/messages.1.gz", &gzip_bytes(syslog_line.as_bytes()));

    // 3. rasdaemon SQLite DB at base_minute + 11s expressed in JST (+0900)
    let mut sq = SqliteBuilder::new(4096);
    sq.add_table(
        "mce_record",
        "CREATE TABLE mce_record (id INTEGER PRIMARY KEY, timestamp TEXT, bank INTEGER, status INTEGER, addr INTEGER, error_msg TEXT)",
        &[(
            1,
            vec![
                SqlVal::Null,
                SqlVal::Text(fmt_ras_jst_ts(base_minute + 11)),
                SqlVal::Int(4),
                SqlVal::Int(0xbe00_0000_0080_0400_u64 as i64),
                SqlVal::Int(0x1234_abcd),
                SqlVal::Text("Uncorrected memory controller MCE".to_string()),
            ],
        )],
    );
    env.write_sysfs("var/lib/rasdaemon/ras-mc_event.db", &sq.finish());

    let state = env.state_arg();
    let args = [
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--state-dir",
        &state,
    ];

    let out1 = env.run_hwbox(&args);
    assert_eq!(out1.status.code(), Some(0));
    let json1 = parse_single_line_json(&out1, "dedup run 1");

    let out2 = env.run_hwbox(&args);
    assert_eq!(out2.status.code(), Some(0));
    let json2 = parse_single_line_json(&out2, "dedup run 2");

    let faults1 = json1["data"]["fault_timeline"]
        .as_array()
        .expect("fault_timeline run 1");
    let faults2 = json2["data"]["fault_timeline"]
        .as_array()
        .expect("fault_timeline run 2");

    let mce_faults1: Vec<&Value> = faults1
        .iter()
        .filter(|f| {
            f["category"] == "hardware_error"
                && (f["source"] == "rasdaemon_db"
                    || f["corroborating_sources"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|s| s == "rasdaemon_db")))
        })
        .collect();
    assert_eq!(
        mce_faults1.len(),
        1,
        "exact same MCE across 3 sources MUST merge into ONE fault; got: {faults1:?}"
    );

    let mce1 = mce_faults1[0];
    assert_eq!(mce1["source"], json!("rasdaemon_db"));
    assert_eq!(
        mce1["count"],
        json!(1),
        "cross-source dedup MUST NOT inflate count to 3"
    );
    let corrob: BTreeSet<&str> = mce1["corroborating_sources"]
        .as_array()
        .expect("corroborating_sources")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        corrob.contains("journald_prev_boot"),
        "expected journald_prev_boot in corroborating_sources, got: {corrob:?}"
    );
    assert!(
        corrob.contains("syslog_rotated"),
        "expected syslog_rotated in corroborating_sources, got: {corrob:?}"
    );

    let id1 = mce1["id"].as_str().expect("id run 1");
    assert!(id1.starts_with("flt_"));
    let mce2 = faults2
        .iter()
        .find(|f| f["source"] == "rasdaemon_db")
        .expect("merged MCE in run 2");
    assert_eq!(
        mce2["id"].as_str(),
        Some(id1),
        "fingerprint id MUST be deterministic across repeated runs"
    );
}

// ---------------------------------------------------------------------------
// Scenario 3: Graceful Partial Degradation, Timeout & Permission Isolation
// ---------------------------------------------------------------------------

#[test]
fn e2e_graceful_partial_degradation_timeout_permission_and_corrupt_db() {
    let env = ForensicsTestEnv::new("partial-degraded");
    env.write_base_host("33333333333333333333333333333333", "node-degraded-01");
    env.write_sysfs(
        "proc/meminfo",
        b"MemTotal: 33554432 kB\nMemAvailable: 26214400 kB\n",
    );
    env.write_sysfs(
        "hwbox_fixture/statvfs.json",
        br#"{"root":{"path":"/","total_mib":250000,"avail_mib":140000}}"#,
    );
    env.write_sysfs("proc/uptime", b"1234.00 2468.00\n");

    // Simulated collector failures: timeout, permission_denied, not_found, corrupt SQLite DB
    env.write_sysfs(
        "hwbox_fixture/cmd/ipmitool_sel_elist.json",
        br#"{"status":"timeout"}"#,
    );
    env.mkdir_sysfs("sys/block/sda");
    env.write_sysfs(
        "hwbox_fixture/cmd/smartctl_sda.json",
        br#"{"status":"permission_denied","detail":"EACCES /dev/sda"}"#,
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_list_boots.json",
        br#"{"status":"not_found","detail":"journalctl binary absent"}"#,
    );
    env.write_sysfs(
        "var/lib/rasdaemon/ras-mc_event.db",
        b"CORRUPT_NON_SQLITE_GARBAGE_BYTES_0123456789ABCDEF",
    );

    let state = env.state_arg();
    let cfg = env.config_arg();

    // 1. `hwbox api diagnostics --api 1 --history --collector-timeout 2 --total-timeout 5`
    let api_out = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--collector-timeout",
        "2",
        "--total-timeout",
        "5",
        "--state-dir",
        &state,
    ]);
    assert_eq!(
        api_out.status.code(),
        Some(0),
        "api diagnostics MUST exit 0 under partial degradation"
    );
    let api_raw = String::from_utf8(api_out.stdout.clone()).expect("api stdout utf-8");
    assert_json_matches_draft7_schema("schemas/hwbox-api-v1.schema.json", api_raw.trim());
    let api_json = parse_single_line_json(&api_out, "api diagnostics degraded");
    let api_data = &api_json["data"];
    assert_eq!(api_json["ok"], Value::Bool(true));
    assert_eq!(api_data["partial_degraded"], Value::Bool(true));

    let api_collectors = api_data["collectors"].as_object().expect("api collectors");
    assert_all_17_collectors_present(api_collectors);
    assert_eq!(api_collectors["bmc_sel"]["status"], json!("timeout"));
    assert_eq!(
        api_collectors["storage_smart"]["status"],
        json!("permission_denied")
    );
    assert_eq!(api_collectors["rasdaemon_db"]["status"], json!("error"));
    assert_eq!(
        api_collectors["journald_history"]["status"],
        json!("not_supported")
    );
    assert_eq!(api_data["host_resources"]["avail_mem_mib"], json!(25600));
    assert_eq!(api_data["host_resources"]["avail_disk_mib"], json!(140000));

    // 2. `hwbox check --history --collector-timeout 2 --total-timeout 5 --json`
    let check_out = env.run_hwbox(&[
        "check",
        "--history",
        "--collector-timeout",
        "2",
        "--total-timeout",
        "5",
        "--json",
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert_eq!(
        check_out.status.code(),
        Some(0),
        "check --history --json MUST exit 0 under partial degradation; stderr={}",
        String::from_utf8_lossy(&check_out.stderr)
    );
    let check_raw = String::from_utf8(check_out.stdout.clone()).expect("check stdout utf-8");
    assert_json_matches_draft7_schema("schemas/check-report-v1.schema.json", check_raw.trim());
    let check_json = parse_single_line_json(&check_out, "check degraded");

    let check_collectors = check_json["collectors"]
        .as_object()
        .expect("check collectors");
    assert_all_17_collectors_present(check_collectors);
    assert_eq!(check_collectors["bmc_sel"]["status"], json!("timeout"));
    assert_eq!(
        check_collectors["storage_smart"]["status"],
        json!("permission_denied")
    );
    assert_eq!(check_collectors["rasdaemon_db"]["status"], json!("error"));
    assert_eq!(
        check_collectors["journald_history"]["status"],
        json!("not_supported")
    );
    assert_eq!(check_json["host_resources"]["avail_mem_mib"], json!(25600));
    assert_eq!(
        check_json["host_resources"]["avail_disk_mib"],
        json!(140000)
    );
}

// ---------------------------------------------------------------------------
// Scenario 4: HEST Firmware-First vs EDAC Sysfs & Pre-3.14 Meminfo Fallback
// ---------------------------------------------------------------------------

#[test]
fn e2e_hest_firmware_first_edac_and_pre314_meminfo_fallback() {
    let env = ForensicsTestEnv::new("hest-fallback");
    env.write_base_host("44444444444444444444444444444444", "node-el7-01");

    // Pre-3.14 /proc/meminfo lacking MemAvailable (only MemTotal / MemFree / Buffers / Cached)
    // (10485760 + 2097152 + 31457280) / 1024 = 43008 MiB
    env.write_sysfs(
        "proc/meminfo",
        b"MemTotal:       67108864 kB\n\
          MemFree:        10485760 kB\n\
          Buffers:         2097152 kB\n\
          Cached:         31457280 kB\n",
    );
    env.write_sysfs(
        "hwbox_fixture/statvfs.json",
        br#"{"root":{"path":"/","total_mib":120000,"avail_mib":75000}}"#,
    );
    env.write_sysfs("proc/sys/kernel/tainted", b"0\n");

    // ACPI HEST present WITHOUT /sys/devices/system/edac/mc and NO NVIDIA GPU
    env.write_sysfs("sys/firmware/acpi/tables/HEST", b"HEST_TABLE_MARKER");

    let state = env.state_arg();
    let out = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--state-dir",
        &state,
    ]);
    assert_eq!(out.status.code(), Some(0));

    let raw = String::from_utf8(out.stdout.clone()).expect("utf-8 stdout");
    assert_json_matches_draft7_schema("schemas/hwbox-api-v1.schema.json", raw.trim());
    let resp = parse_single_line_json(&out, "hest + pre-3.14 fallback");
    let data = &resp["data"];

    let collectors = data["collectors"].as_object().expect("collectors");
    assert_all_17_collectors_present(collectors);

    assert_eq!(collectors["edac_sysfs"]["status"], json!("disabled"));
    assert!(
        collectors["edac_sysfs"]["detail"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("hest"),
        "edac_sysfs detail should mention HEST: {}",
        collectors["edac_sysfs"]
    );
    assert_eq!(collectors["pcie_aer_sysfs"]["status"], json!("disabled"));
    assert!(
        collectors["pcie_aer_sysfs"]["detail"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("hest"),
        "pcie_aer_sysfs detail should mention HEST: {}",
        collectors["pcie_aer_sysfs"]
    );
    assert_eq!(collectors["nvidia_gpu"]["status"], json!("not_supported"));

    let hr = &data["host_resources"];
    assert_eq!(hr["mem_source"], json!("proc_meminfo_fallback"));
    assert_eq!(hr["total_mem_mib"], json!(65536));
    assert_eq!(hr["avail_mem_mib"], json!(43008));

    // disabled and not_supported are NOT degraded failures
    assert_eq!(
        data["partial_degraded"],
        Value::Bool(false),
        "disabled/not_supported must not flip partial_degraded: {}",
        data["collectors"]
    );
}

// ---------------------------------------------------------------------------
// Scenario 5: Gzip-Bomb & Large vmcore-dmesg.txt Bounded Resource Safety
// ---------------------------------------------------------------------------

#[test]
fn e2e_gzip_bomb_and_large_vmcore_dmesg_bounded_resource_safety() {
    let env = ForensicsTestEnv::new("bounded-safety");
    env.write_base_host("55555555555555555555555555555555", "node-bomb-01");
    env.write_sysfs(
        "proc/meminfo",
        b"MemTotal: 33554432 kB\nMemAvailable: 20971520 kB\n",
    );
    env.write_sysfs(
        "hwbox_fixture/statvfs.json",
        br#"{"root":{"path":"/","total_mib":100000,"avail_mib":60000}}"#,
    );

    // 1. Highly compressible gzip bomb expanding to >24 MiB of benign repeated lines (tiny .gz on disk)
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    let filler_block =
        "000000000000000000000000000000000000000000000000000000000000000\n".repeat(1024); // 64 KiB
    for _ in 0..384 {
        // 384 * 64 KiB = 24 MiB decompressed (> 16 MiB scanner cap!)
        enc.write_all(filler_block.as_bytes())
            .expect("write gzip bomb chunk");
    }
    let bomb_gz = enc.finish().expect("finish gzip bomb");
    assert!(
        bomb_gz.len() < 256 * 1024,
        "gzip bomb should compress cleanly (<256 KiB), got {} bytes",
        bomb_gz.len()
    );
    env.write_sysfs("var/log/syslog.1.gz", &bomb_gz);

    // 2. Large multi-MiB vmcore-dmesg.txt (~4 MiB) with critical panic stack in head/tail
    let mut big_dmesg = Vec::with_capacity(4 * 1024 * 1024 + 1024);
    big_dmesg.extend_from_slice(
        b"[    0.000000] Linux version 6.8.0-sim (head sentinel)\n\
          [    1.234567] mce: [Hardware Error]: CPU 0: Machine Check: 0 Bank 2: HEAD_MCE_SENTINEL\n",
    );
    let pad_line =
        b"[  100.000000] normal diagnostic filler line 0123456789abcdef0123456789abcdef\n";
    while big_dmesg.len() < 4 * 1024 * 1024 {
        big_dmesg.extend_from_slice(pad_line);
    }
    big_dmesg.extend_from_slice(
        b"[99999.123456] Kernel panic - not syncing: TAIL_CRITICAL_PANIC_SENTINEL\n\
          [99999.123457] Call Trace:\n\
          [99999.123458]  <TASK>\n\
          [99999.123459]  dump_stack_lvl+0x48/0x70\n",
    );
    env.write_sysfs(
        "var/crash/192.0.2.20-2026-12-12/vmcore-dmesg.txt",
        &big_dmesg,
    );

    let state = env.state_arg();
    let started = Instant::now();
    let out = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--collector-timeout",
        "5",
        "--total-timeout",
        "20",
        "--state-dir",
        &state,
    ]);
    let elapsed = started.elapsed();

    assert_eq!(
        out.status.code(),
        Some(0),
        "bounded safety run must exit 0; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        elapsed.as_secs() < 15,
        "gzip-bomb + large vmcore-dmesg run should complete rapidly, took {elapsed:?}"
    );

    let resp = parse_single_line_json(&out, "gzip bomb + large vmcore-dmesg");
    let data = &resp["data"];
    assert_eq!(data["collectors"]["syslog_rotated"]["status"], json!("ok"));
    assert_eq!(data["collectors"]["kdump"]["status"], json!("ok"));

    let faults = data["fault_timeline"].as_array().expect("fault_timeline");
    assert!(
        faults.iter().any(|f| {
            f["source"] == "kdump"
                && f["raw_excerpt"]
                    .as_str()
                    .unwrap_or("")
                    .contains("TAIL_CRITICAL_PANIC_SENTINEL")
        }),
        "expected kdump tail panic extracted from 4 MiB vmcore-dmesg.txt; faults={faults:?}"
    );
    assert!(
        faults.iter().any(|f| {
            f["source"] == "kdump"
                && f["raw_excerpt"]
                    .as_str()
                    .unwrap_or("")
                    .contains("HEAD_MCE_SENTINEL")
        }),
        "expected kdump head MCE extracted from 4 MiB vmcore-dmesg.txt; faults={faults:?}"
    );
}

// ---------------------------------------------------------------------------
// Scenario 6: Subcommand Backward Compatibility & Flag Coverage
// ---------------------------------------------------------------------------

#[test]
fn e2e_subcommand_backward_compatibility_and_flag_validation() {
    let env = ForensicsTestEnv::new("subcommands-compat");
    let now = now_epoch_s();
    let boot0_id = "66666666666666666666666666666666";
    let boot1_id = "77777777777777777777777777777777";

    env.write_base_host(boot0_id, "node-compat-01");
    env.write_sysfs(
        "proc/meminfo",
        b"MemTotal: 67108864 kB\nMemAvailable: 58720256 kB\n",
    );
    env.write_sysfs(
        "hwbox_fixture/statvfs.json",
        br#"{"root":{"path":"/","total_mib":300000,"avail_mib":180000}}"#,
    );
    env.write_sysfs("proc/uptime", b"3600.00 7200.00\n");
    env.write_sysfs("proc/sys/kernel/tainted", b"0\n");
    env.mkdir_sysfs("var/log/journal/compat01");

    let boots_txt = format!(
        "-1 {boot1_id} {} \u{2014} {}\n\
          0 {boot0_id} {} \u{2014} {}\n",
        fmt_journal_boot_ts(now - 86_400),
        fmt_journal_boot_ts(now - 7_200),
        fmt_journal_boot_ts(now - 3_600),
        fmt_journal_boot_ts(now),
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_list_boots.txt",
        boots_txt.as_bytes(),
    );
    env.write_sysfs("hwbox_fixture/cmd/journalctl_boot_0.txt", b"");
    let boot1_err = format!(
        "{} node-compat-01 kernel: Out of memory: Killed process 2020 (sim-load)\n",
        format_utc_iso8601(now - 10_000)
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_boot_-1.txt",
        boot1_err.as_bytes(),
    );
    let (sel_d, sel_t) = fmt_ipmi_date_time(now - 20_000);
    env.write_sysfs(
        "hwbox_fixture/cmd/ipmitool_sel_elist.txt",
        format!(" 1 | {sel_d} | {sel_t} | Memory #0x51 | Uncorrectable ECC DIMM_A1 | Asserted\n")
            .as_bytes(),
    );

    let cfg = env.config_arg();
    let state = env.state_arg();

    // 1. Lightweight `check --json` (zero-subprocess, has host_resources + 17 collectors)
    let chk_light = env.run_hwbox(&["check", "--json", "--config", &cfg, "--state-dir", &state]);
    assert_eq!(chk_light.status.code(), Some(0));
    let chk_light_raw = String::from_utf8(chk_light.stdout.clone()).expect("utf-8");
    assert_json_matches_draft7_schema("schemas/check-report-v1.schema.json", chk_light_raw.trim());
    let chk_light_json = parse_single_line_json(&chk_light, "check --json lightweight");
    assert_eq!(
        chk_light_json["host_resources"]["avail_mem_mib"],
        json!(57344)
    );
    assert_eq!(
        chk_light_json["host_resources"]["avail_disk_mib"],
        json!(180000)
    );
    assert_all_17_collectors_present(
        chk_light_json["collectors"]
            .as_object()
            .expect("lightweight check collectors"),
    );
    // Lightweight mode does NOT run journalctl/ipmitool history scan
    assert!(
        chk_light_json
            .get("fault_timeline")
            .and_then(Value::as_array)
            .is_none_or(|a| !a.iter().any(|f| f["source"] == "bmc_sel")),
        "lightweight check must not execute --history BMC SEL scan"
    );

    // 2. `check --include-pre-install --json` (alias for --history)
    let chk_hist = env.run_hwbox(&[
        "check",
        "--include-pre-install",
        "--since-boots",
        "3",
        "--since-days",
        "14",
        "--collector-timeout",
        "3s",
        "--total-timeout",
        "10000ms",
        "--json",
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert_eq!(chk_hist.status.code(), Some(0));
    let chk_hist_raw = String::from_utf8(chk_hist.stdout.clone()).expect("utf-8");
    assert_json_matches_draft7_schema("schemas/check-report-v1.schema.json", chk_hist_raw.trim());
    let chk_hist_json = parse_single_line_json(&chk_hist, "check --include-pre-install --json");
    assert!(
        chk_hist_json["fault_timeline"]
            .as_array()
            .expect("fault_timeline")
            .iter()
            .any(|f| f["source"] == "bmc_sel"),
        "check --include-pre-install should populate historical fault_timeline"
    );

    // 3. `collect --history`
    let col_out = env.run_hwbox(&[
        "collect",
        "--history",
        "--since-boots",
        "4",
        "--since-days",
        "15",
        "--collector-timeout",
        "4",
        "--total-timeout",
        "15",
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert_eq!(
        col_out.status.code(),
        Some(0),
        "collect --history failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&col_out.stdout),
        String::from_utf8_lossy(&col_out.stderr)
    );
    let inc_root = env.state_dir.join("incidents");
    let inc_dirs: Vec<PathBuf> = fs::read_dir(&inc_root)
        .expect("read incidents dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir() && p.join("report.json").is_file())
        .collect();
    assert_eq!(inc_dirs.len(), 1, "expected 1 collected incident");
    let report_raw = fs::read_to_string(inc_dirs[0].join("report.json")).expect("read report.json");
    assert_json_matches_draft7_schema("schemas/report-v1.schema.json", &report_raw);
    let report_json: Value = serde_json::from_str(&report_raw).expect("parse report.json");
    assert_eq!(report_json["host_resources"]["avail_mem_mib"], json!(57344));
    assert_all_17_collectors_present(
        report_json["collectors"]
            .as_object()
            .expect("collect collectors"),
    );
    assert!(!report_json["fault_timeline"]
        .as_array()
        .expect("collect fault_timeline")
        .is_empty());

    // 4. `triage --history --json`
    let triage_out = env.run_hwbox(&[
        "triage",
        "--history",
        "--json",
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert_eq!(
        triage_out.status.code(),
        Some(0),
        "triage --history --json failed: stderr={}",
        String::from_utf8_lossy(&triage_out.stderr)
    );
    let triage_json: Value =
        serde_json::from_slice(&triage_out.stdout).expect("parse triage --json stdout");
    assert_eq!(triage_json["host_resources"]["avail_mem_mib"], json!(57344));
    assert_all_17_collectors_present(
        triage_json["collectors"]
            .as_object()
            .expect("triage collectors"),
    );
    assert!(!triage_json["fault_timeline"]
        .as_array()
        .expect("triage fault_timeline")
        .is_empty());

    // 5. `grab --history --json`
    let grab_archive = env.root.join("grab-v070.tar.gz");
    let grab_archive_str = grab_archive.to_string_lossy().into_owned();
    let grab_out = env.run_hwbox(&[
        "grab",
        "--history",
        "--json",
        "-o",
        &grab_archive_str,
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert_eq!(
        grab_out.status.code(),
        Some(0),
        "grab --history --json failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&grab_out.stdout),
        String::from_utf8_lossy(&grab_out.stderr)
    );
    let grab_json: Value =
        serde_json::from_slice(&grab_out.stdout).expect("parse grab --json stdout");
    assert_eq!(grab_json["ok"], Value::Bool(true));
    assert_eq!(grab_json["live_included"], Value::Bool(true));
    assert!(grab_json["size_bytes"].as_u64().unwrap_or(0) > 0);
    assert_eq!(
        grab_json["sha256"].as_str().map(str::len),
        Some(64),
        "grab sha256 must be 64 hex chars"
    );
    assert!(grab_archive.is_file(), "grab archive must exist on disk");

    // Inspect live_report.json inside grab archive to confirm v0.7.0 forensics landed
    let archive_bytes = fs::read(&grab_archive).expect("read grab tar.gz");
    let mut tar = tar::Archive::new(GzDecoder::new(&archive_bytes[..]));
    let mut live_entries: HashMap<String, Vec<u8>> = HashMap::new();
    for entry in tar.entries().expect("tar entries") {
        let mut e = entry.expect("tar entry");
        let p = e.path().expect("tar path").to_string_lossy().into_owned();
        if p.ends_with("/live_report.json") {
            let mut buf = Vec::new();
            e.read_to_end(&mut buf).expect("read live_report.json");
            live_entries.insert(p, buf);
        }
    }
    assert_eq!(
        live_entries.len(),
        1,
        "expected live_report.json in grab archive"
    );
    let live_bytes = live_entries.values().next().expect("live_report bytes");
    let live_json: Value = serde_json::from_slice(live_bytes).expect("parse live_report.json");
    assert_eq!(live_json["host_resources"]["avail_mem_mib"], json!(57344));
    assert_all_17_collectors_present(
        live_json["collectors"]
            .as_object()
            .expect("grab live_report collectors"),
    );
    assert!(!live_json["fault_timeline"]
        .as_array()
        .expect("grab live_report fault_timeline")
        .is_empty());

    // 6. Invalid timeout & bounds arguments fail cleanly with exit 1
    for invalid_api in [
        &[
            "api",
            "diagnostics",
            "--api",
            "1",
            "--collector-timeout",
            "0",
        ][..],
        &["api", "diagnostics", "--api", "1", "--total-timeout", "0"][..],
        &["api", "diagnostics", "--api", "1", "--since-boots", "0"][..],
        &["api", "diagnostics", "--api", "1", "--since-days", "999"][..],
    ] {
        let bad = env.run_hwbox(invalid_api);
        assert_eq!(
            bad.status.code(),
            Some(1),
            "expected exit 1 for {invalid_api:?}"
        );
        let bad_json = parse_single_line_json(&bad, "invalid api diagnostics args");
        assert_eq!(bad_json["ok"], Value::Bool(false));
        assert_eq!(bad_json["error"]["code"], json!("usage"));
    }

    for invalid_cli in [
        &["check", "--collector-timeout", "0", "--json"][..],
        &["collect", "--collector-timeout", "-5"][..],
        &["triage", "--total-timeout", "100ms", "--json"][..],
        &["grab", "--collector-timeout", "0", "--json"][..],
    ] {
        let bad = env.run_hwbox(invalid_cli);
        assert_eq!(
            bad.status.code(),
            Some(1),
            "expected exit 1 for {invalid_cli:?}; stdout={}\nstderr={}",
            String::from_utf8_lossy(&bad.stdout),
            String::from_utf8_lossy(&bad.stderr)
        );
    }
}

// ---------------------------------------------------------------------------
// Scenario 7: Adversarial Non-ASCII / Invalid UTF-8 Never Panics (Exit 0, 0 Stderr)
// ---------------------------------------------------------------------------

#[test]
fn e2e_adversarial_non_ascii_and_invalid_utf8_never_panics() {
    let env = ForensicsTestEnv::new("utf8-adversarial");
    env.write_base_host("88888888888888888888888888888888", "node-utf8-01");
    env.write_sysfs(
        "proc/meminfo",
        b"MemTotal: 33554432 kB\nMemAvailable: 24576000 kB\n",
    );
    env.write_sysfs(
        "hwbox_fixture/statvfs.json",
        br#"{"root":{"path":"/","total_mib":120000,"avail_mib":90000}}"#,
    );
    env.write_sysfs("proc/uptime", b"1800.00 3600.00\n");
    env.write_sysfs("proc/sys/kernel/tainted", b"0\n");

    // 1. Invalid UTF-8 bytes + multi-byte CJK chars inside ISO-like timestamp prefixes in var/log/messages
    let mut messages_bytes = Vec::new();
    messages_bytes.extend_from_slice(b"a\xff\xff\xff\xff\xff\xff\xff\n");
    messages_bytes.extend_from_slice(
        "2026-12-14T12:34:\u{3042}Z node-utf8-01 kernel: mce: [Hardware Error]: Bank 1\n"
            .as_bytes(),
    );
    messages_bytes.extend_from_slice(
        "2026-12-14 12:34:\u{3042} node-utf8-01 kernel: Out of memory: Killed process 42 (sim)\n"
            .as_bytes(),
    );
    env.write_sysfs("var/log/messages", &messages_bytes);

    // 2. Multi-byte CJK characters crossing byte index 19 in journalctl_list_boots.txt
    env.mkdir_sysfs("var/log/journal/utf801");
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_list_boots.txt",
        "-1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \u{6708}\u{6708}\u{6708}\u{6708}\u{6708}\u{6708}\u{6708} 2026-12-14 01:00:00 UTC\n\
          0 88888888888888888888888888888888 2026-12-15 01:00:00 UTC\n"
            .as_bytes(),
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_boot_-1.txt",
        b"b\xfe\xff\x80\x81\x82\x83\x84\n",
    );
    env.write_sysfs("hwbox_fixture/cmd/journalctl_boot_0.txt", b"");

    // 3. Multi-byte CJK right inside SAS Error counter log in smartctl_sda.txt
    env.mkdir_sysfs("sys/block/sda");
    env.write_sysfs(
        "hwbox_fixture/cmd/smartctl_sda.txt",
        "Error counter log:\na\u{3042}\u{3044}\u{3046}\nread: 0 0 0 0 0 0 0\n".as_bytes(),
    );

    // 4. Rasdaemon SQLite DB with multi-byte UTF-8 in DDL and malformed non-ASCII timezone offset
    let mut sq = SqliteBuilder::new(4096);
    sq.add_table(
        "mce_record",
        "CREATE TABLE mce_record (id INTEGER PRIMARY KEY, timestamp TEXT DEFAULT '\u{6708}', bank INTEGER, status INTEGER, addr INTEGER, error_msg TEXT)",
        &[(
            1,
            vec![
                SqlVal::Null,
                SqlVal::Text("2026-12-14 12:34:56 +09:\u{3042}".to_string()),
                SqlVal::Int(2),
                SqlVal::Int(0xbe00_0000_0080_0400_u64 as i64),
                SqlVal::Int(0x1122_3344),
                SqlVal::Text("UTF-8 \u{3042}\u{3044}\u{3046} MCE".to_string()),
            ],
        )],
    );
    env.write_sysfs("var/lib/rasdaemon/ras-mc_event.db", &sq.finish());

    let state = env.state_arg();
    let cfg = env.config_arg();

    // `api diagnostics --api 1 --history`: MUST exit 0, 0 stderr, valid single-line JSON + Draft-07 schema
    let api_out = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--state-dir",
        &state,
    ]);
    assert_eq!(
        api_out.status.code(),
        Some(0),
        "adversarial UTF-8 api diagnostics must exit 0; stderr={}",
        String::from_utf8_lossy(&api_out.stderr)
    );
    let api_raw = String::from_utf8(api_out.stdout.clone()).expect("api stdout utf-8");
    assert_json_matches_draft7_schema("schemas/hwbox-api-v1.schema.json", api_raw.trim());
    let api_json = parse_single_line_json(&api_out, "adversarial utf-8 api diagnostics");
    assert_eq!(api_json["ok"], Value::Bool(true));
    let api_data = &api_json["data"];
    assert_json_matches_draft7_schema(
        "schemas/diagnostics-v1.schema.json",
        &serde_json::to_string(api_data).expect("serialize data"),
    );
    assert_all_17_collectors_present(api_data["collectors"].as_object().expect("collectors"));
    assert_eq!(api_data["host_resources"]["avail_mem_mib"], json!(24000));
    assert_eq!(api_data["host_resources"]["avail_disk_mib"], json!(90000));

    // `check --history --json`: MUST exit 0, 0 stderr, valid single-line JSON + Draft-07 schema
    let chk_out = env.run_hwbox(&[
        "check",
        "--history",
        "--json",
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert_eq!(
        chk_out.status.code(),
        Some(0),
        "adversarial UTF-8 check --history --json must exit 0; stderr={}",
        String::from_utf8_lossy(&chk_out.stderr)
    );
    let chk_raw = String::from_utf8(chk_out.stdout.clone()).expect("check stdout utf-8");
    assert_json_matches_draft7_schema("schemas/check-report-v1.schema.json", chk_raw.trim());
    let chk_json = parse_single_line_json(&chk_out, "adversarial utf-8 check");
    assert_all_17_collectors_present(chk_json["collectors"].as_object().expect("collectors"));
}
