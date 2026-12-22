#![forbid(unsafe_code)]
//! End-to-end integration tests for `hwbox v0.9.0` UX, dual-format `.zip`, and CLI polish:
//! - Interactive wizard menu (`hwbox` & `hwbox menu` under `HWBOX_FORCE_INTERACTIVE=1`)
//! - Non-TTY safety (`HWBOX_NON_INTERACTIVE=1`, piped stdin, never hangs)
//! - Interactive `y/n` redact prompt on `grab`, `pack`, `log` (incl. EOF, invalid x3, non-UTF-8)
//! - Prompt bypass on explicit `--redact`, `--raw`, `--raw-id`, `--yes`, `--json`, `--quiet`
//! - Pure-Rust ZIP central-directory/LFH/EOCD verification (CRC-32, bit 11 UTF-8, `0o100644`,
//!   single-layer root, determinism, extension inference, explicit `--format` override, budget
//!   truncation, tiny-budget zero residue, `--neutral-root` zero brand leak, symlink rejection,
//!   zero `psk_file` reads)
//! - 4A defaults (`--history` on, 16 MiB cap) vs `--fast` / `--full` / `--no-history` / `--raw`
//!   and `pack` / `log` alias parity
//! - Help tiering (`--help` compact vs `--help-all` / `help --all` full 13 commands)
//! - v0.7.0 / v0.8.0 backward compatibility & `api grab --format` 0-stderr contract.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crc32fast::Hasher as Crc32Hasher;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use flate2::write::ZlibEncoder;
use flate2::Compression;
use hwbox_proto::hash::sha256_hex;
use hwbox_proto::report::{
    BmcClockInfo, Confidence, HostSummary, IncidentKind, IncidentReport, RebootCategory, Verdict,
    VerdictPriority, REPORT_SCHEMA_VERSION,
};
use serde_json::Value;

static E2E_V090_SEQ: AtomicU64 = AtomicU64::new(1);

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

fn hwbox_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hwbox")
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

#[cfg(unix)]
fn file_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .expect("stat output file")
        .permissions()
        .mode()
        & 0o777
}

struct UxTestEnv {
    root: PathBuf,
    sysroot: PathBuf,
    state_dir: PathBuf,
    run_dir: PathBuf,
    providers_dir: PathBuf,
    out_dir: PathBuf,
    config_path: PathBuf,
}

impl UxTestEnv {
    fn new(tag: &str) -> Self {
        let seq = E2E_V090_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("hwbox-e2e-v090-{}-{tag}-{seq}", std::process::id()));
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

    fn clear_out_dir(&self) {
        if self.out_dir.is_dir() {
            let _ = fs::remove_dir_all(&self.out_dir);
        }
        fs::create_dir_all(&self.out_dir).expect("recreate out_dir");
    }

    fn out_files(&self) -> Vec<PathBuf> {
        let mut files = Vec::new();
        for entry in fs::read_dir(&self.out_dir).expect("read out_dir") {
            let entry = entry.expect("out_dir entry");
            files.push(entry.path());
        }
        files.sort();
        files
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

    fn seed_failing_smartctl(&self) {
        self.write_sysfs("sys/block/sda/size", b"1000000\n");
        self.write_sysfs(
            "hwbox_fixture/cmd/smartctl_sda.json",
            br#"{"status":"timeout"}"#,
        );
    }

    fn seed_journal_history(&self, boot_id: &str, hostname: &str) {
        self.write_sysfs("var/log/journal/keep", b"");
        self.write_sysfs(
            "hwbox_fixture/cmd/journalctl_list_boots.txt",
            format!(
                "0 {boot_id} Tue 2026-12-22 00:00:00 UTC \u{2014} Tue 2026-12-22 12:00:00 UTC\n"
            )
            .as_bytes(),
        );
        self.write_sysfs(
            "hwbox_fixture/cmd/journalctl_boot_0.txt",
            format!(
                "2026-12-22T01:05:00Z {hostname} kernel: NVRM: Xid (PCI:0000:81:00): 79, GPU has fallen off the bus.\n"
            )
            .as_bytes(),
        );
    }

    fn run_hwbox_raw(
        &self,
        args: &[&str],
        extra_env: &[(&str, &str)],
        stdin_bytes: Option<&[u8]>,
    ) -> Output {
        let mut cmd = Command::new(hwbox_bin());
        cmd.args(args)
            .env("HWBOX_SYSFS_ROOT", &self.sysroot)
            .env_remove("HWBOX_NON_INTERACTIVE")
            .env_remove("HWBOX_FORCE_INTERACTIVE")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if stdin_bytes.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        for (k, v) in extra_env {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().expect("spawn hwbox binary");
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

        if let Some(input) = stdin_bytes {
            if let Some(mut stdin_pipe) = child.stdin.take() {
                let _ = stdin_pipe.write_all(input);
                let _ = stdin_pipe.flush();
            }
        }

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
                        "hwbox {:?} timed out after {:?} (hung waiting for stdin?)\nstdout={}\nstderr={}",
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

    fn run_hwbox(&self, args: &[&str]) -> Output {
        self.run_hwbox_raw(args, &[], None)
    }

    fn state_arg(&self) -> String {
        self.state_dir.to_string_lossy().into_owned()
    }

    fn config_arg(&self) -> String {
        self.config_path.to_string_lossy().into_owned()
    }
}

impl Drop for UxTestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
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

struct ParsedZipEntry {
    data: Vec<u8>,
    flags: u16,
    method: u16,
    version_made_by: u16,
    external_attrs: u32,
    dos_time: u16,
    dos_date: u16,
    crc32: u32,
}

struct ParsedZip {
    entries: BTreeMap<String, ParsedZipEntry>,
    root_dir: String,
}

impl ParsedZip {
    fn get(&self, rel: &str) -> &[u8] {
        let full = format!("{}/{rel}", self.root_dir);
        self.entries
            .get(&full)
            .unwrap_or_else(|| {
                let keys: Vec<&String> = self.entries.keys().collect();
                panic!("missing zip entry '{full}'; available: {keys:?}");
            })
            .data
            .as_slice()
    }
}

/// Strict pure-Rust PKZIP 2.0 EOCD + Central Directory + Local File Header verifier.
/// Checks magic bytes, UTF-8 bit 11 (`0x0800`), Unix external mode `0o100644`, CRC-32,
/// exact uncompressed byte lengths, forward slashes only, contiguous layout, single-layer
/// root directory, and absence of nested `.tar.gz`/`.tgz`/`.zip` archive members.
fn parse_and_verify_zip(bytes: &[u8]) -> ParsedZip {
    assert!(bytes.len() >= 22, "zip smaller than minimum 22-byte EOCD");
    let eocd_off = bytes.len() - 22;
    assert_eq!(
        read_u32_le(bytes, eocd_off, "EOCD sig"),
        ZIP_EOCD_SIG,
        "invalid ZIP EOCD magic at end of file"
    );
    let disk_no = read_u16_le(bytes, eocd_off + 4, "EOCD disk_no");
    let cd_disk = read_u16_le(bytes, eocd_off + 6, "EOCD cd_disk");
    let disk_entries = read_u16_le(bytes, eocd_off + 8, "EOCD disk_entries");
    let total_entries = read_u16_le(bytes, eocd_off + 10, "EOCD total_entries");
    let cd_size = read_u32_le(bytes, eocd_off + 12, "EOCD cd_size") as usize;
    let cd_offset = read_u32_le(bytes, eocd_off + 16, "EOCD cd_offset") as usize;
    let comment_len = read_u16_le(bytes, eocd_off + 20, "EOCD comment_len");

    assert_eq!(disk_no, 0, "multi-disk ZIP not expected");
    assert_eq!(cd_disk, 0, "multi-disk CD not expected");
    assert_eq!(disk_entries, total_entries, "EOCD entry count mismatch");
    assert_eq!(comment_len, 0, "expected zero EOCD comment length");
    assert_eq!(
        cd_offset + cd_size,
        eocd_off,
        "Central Directory must end cleanly at EOCD offset"
    );

    let mut entries = BTreeMap::new();
    let mut roots = BTreeSet::new();
    let mut cd_cursor = cd_offset;
    let mut expected_lfh_cursor = 0usize;

    for idx in 0..total_entries {
        let ctx = format!("CD[{idx}]");
        assert_eq!(
            read_u32_le(bytes, cd_cursor, &ctx),
            ZIP_CD_SIG,
            "{ctx}: invalid Central Directory signature"
        );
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
        let disk_start = read_u16_le(bytes, cd_cursor + 34, &ctx);
        let internal_attrs = read_u16_le(bytes, cd_cursor + 36, &ctx);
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

        assert_eq!(disk_start, 0, "{name}: unexpected disk_start");
        assert_eq!(internal_attrs, 0, "{name}: unexpected internal_attrs");
        assert_eq!(
            version_made_by, ZIP_VERSION_MADE_BY_UNIX_20,
            "{name}: expected Unix PKZIP 2.0 version_made_by"
        );
        assert_eq!(
            version_needed, ZIP_VERSION_NEEDED_20,
            "{name}: expected version_needed 2.0"
        );
        assert_ne!(
            flags & ZIP_FLAG_UTF8,
            0,
            "{name}: general-purpose bit 11 (UTF-8) must be set"
        );
        assert_eq!(
            flags & ZIP_FLAG_DATA_DESCRIPTOR,
            0,
            "{name}: data descriptor bit 3 must not be set"
        );
        assert_eq!(
            external_attrs >> 16,
            ZIP_UNIX_REGULAR_0644,
            "{name}: expected Unix external mode 0o100644, got 0o{:o}",
            external_attrs >> 16
        );
        assert_eq!(
            dos_time, ZIP_DOS_TIME_ZERO,
            "{name}: non-deterministic DOS time"
        );
        assert_eq!(
            dos_date, ZIP_DOS_DATE_1980_01_01,
            "{name}: non-deterministic DOS date"
        );
        assert!(
            !name.contains('\\'),
            "{name}: backslash path forbidden in ZIP"
        );
        assert!(
            !name.starts_with('/'),
            "{name}: leading slash forbidden in ZIP"
        );
        assert!(
            !name.ends_with('/'),
            "{name}: directory entry not expected in flat file ZIP"
        );
        let segments: Vec<&str> = name.split('/').collect();
        assert!(
            segments.len() >= 2,
            "{name}: entry must sit under single root dir"
        );
        assert!(
            segments
                .iter()
                .all(|s| !s.is_empty() && *s != "." && *s != ".."),
            "{name}: invalid path segment"
        );
        let lower_name = name.to_ascii_lowercase();
        assert!(
            !lower_name.ends_with(".tar.gz")
                && !lower_name.ends_with(".tgz")
                && !lower_name.ends_with(".zip"),
            "{name}: nested archive member forbidden"
        );
        roots.insert(segments[0].to_string());

        // Verify matching Local File Header at exact contiguous offset.
        assert_eq!(
            lfh_offset, expected_lfh_cursor,
            "{name}: unexpected gap or overlap before LFH"
        );
        let lfh_ctx = format!("LFH[{name}]");
        assert_eq!(
            read_u32_le(bytes, lfh_offset, &lfh_ctx),
            ZIP_LFH_SIG,
            "{lfh_ctx}: invalid LFH signature"
        );
        assert_eq!(read_u16_le(bytes, lfh_offset + 4, &lfh_ctx), version_needed);
        assert_eq!(read_u16_le(bytes, lfh_offset + 6, &lfh_ctx), flags);
        assert_eq!(read_u16_le(bytes, lfh_offset + 8, &lfh_ctx), method);
        assert_eq!(read_u16_le(bytes, lfh_offset + 10, &lfh_ctx), dos_time);
        assert_eq!(read_u16_le(bytes, lfh_offset + 12, &lfh_ctx), dos_date);
        assert_eq!(read_u32_le(bytes, lfh_offset + 14, &lfh_ctx), crc32);
        assert_eq!(
            read_u32_le(bytes, lfh_offset + 18, &lfh_ctx) as usize,
            comp_size
        );
        assert_eq!(
            read_u32_le(bytes, lfh_offset + 22, &lfh_ctx) as usize,
            uncomp_size
        );
        let lfh_name_len = read_u16_le(bytes, lfh_offset + 26, &lfh_ctx) as usize;
        let lfh_extra_len = read_u16_le(bytes, lfh_offset + 28, &lfh_ctx) as usize;
        assert_eq!(lfh_name_len, name_len, "{lfh_ctx}: name length mismatch");
        let lfh_name_start = lfh_offset + 30;
        assert_eq!(
            &bytes[lfh_name_start..lfh_name_start + lfh_name_len],
            name_bytes,
            "{lfh_ctx}: entry name mismatch"
        );

        let payload_start = lfh_name_start + lfh_name_len + lfh_extra_len;
        let payload_end = payload_start + comp_size;
        let comp_payload = bytes
            .get(payload_start..payload_end)
            .expect("LFH compressed payload");
        expected_lfh_cursor = payload_end;

        let decompressed = match method {
            0 => {
                assert_eq!(
                    comp_size, uncomp_size,
                    "{name}: stored entry comp_size != uncomp_size"
                );
                comp_payload.to_vec()
            }
            8 => {
                let mut dec = DeflateDecoder::new(comp_payload);
                let mut buf = Vec::with_capacity(uncomp_size);
                dec.read_to_end(&mut buf)
                    .unwrap_or_else(|e| panic!("{name}: deflate decode failed: {e}"));
                buf
            }
            other => panic!("{name}: unsupported ZIP compression method {other}"),
        };
        assert_eq!(
            decompressed.len(),
            uncomp_size,
            "{name}: decompressed byte count mismatch"
        );
        assert_eq!(
            crc32_ieee(&decompressed),
            crc32,
            "{name}: IEEE CRC-32 mismatch"
        );

        let prev = entries.insert(
            name.clone(),
            ParsedZipEntry {
                data: decompressed,
                flags,
                method,
                version_made_by,
                external_attrs,
                dos_time,
                dos_date,
                crc32,
            },
        );
        assert!(prev.is_none(), "duplicate ZIP entry name: {name}");
    }

    assert_eq!(cd_cursor, eocd_off, "CD trailing bytes before EOCD");
    assert_eq!(
        expected_lfh_cursor, cd_offset,
        "unexpected padding bytes between last LFH payload and CD"
    );
    assert_eq!(
        roots.len(),
        1,
        "ZIP archive must have exactly one top-level root dir, found: {roots:?}"
    );
    // Keep struct metadata assertions readable via one quick sanity reference.
    if let Some(first) = entries.values().next() {
        assert_eq!(first.flags, ZIP_FLAG_UTF8);
        assert_eq!(first.version_made_by, ZIP_VERSION_MADE_BY_UNIX_20);
        assert_eq!(first.external_attrs >> 16, ZIP_UNIX_REGULAR_0644);
        assert_eq!(first.dos_time, ZIP_DOS_TIME_ZERO);
        assert_eq!(first.dos_date, ZIP_DOS_DATE_1980_01_01);
        assert!(first.method == 0 || first.method == 8);
        let _ = first.crc32;
    }

    ParsedZip {
        entries,
        root_dir: roots.into_iter().next().expect("single root dir"),
    }
}

fn find_member<'a>(members: &'a BTreeMap<String, Vec<u8>>, suffix: &str) -> &'a [u8] {
    let needle = format!("/{suffix}");
    members
        .iter()
        .find(|(k, _)| k.ends_with(&needle))
        .map(|(_, v)| v.as_slice())
        .unwrap_or_else(|| {
            let keys: Vec<&String> = members.keys().collect();
            panic!("missing archive member ending with '{needle}'; keys: {keys:?}");
        })
}

fn relative_member_set(members: &BTreeMap<String, Vec<u8>>) -> BTreeSet<String> {
    members
        .keys()
        .map(|k| {
            k.split_once('/')
                .map(|(_, rest)| rest.to_string())
                .unwrap_or_else(|| k.clone())
        })
        .collect()
}

fn assert_no_brand_in_json(val: &Value, path: &str) {
    match val {
        Value::String(s) => {
            assert!(
                !s.to_ascii_lowercase().contains("hwbox"),
                "neutral JSON value leaked brand at {path}: {s}"
            );
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                assert_no_brand_in_json(item, &format!("{path}[{idx}]"));
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if k != "hwbox_version" {
                    assert!(
                        !k.to_ascii_lowercase().contains("hwbox"),
                        "neutral JSON key leaked brand at {path}.{k}"
                    );
                }
                assert_no_brand_in_json(v, &format!("{path}.{k}"));
            }
        }
        _ => {}
    }
}

fn has_word_token(text: &str, token: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .any(|w| w == token)
}

fn seed_branded_incident(state_dir: &Path, inc_id: &str, boot_id: &str, hostname: &str) {
    let inc_dir = state_dir.join("incidents").join(inc_id);
    let pstore_dir = inc_dir.join("raw").join("pstore");
    fs::create_dir_all(&pstore_dir).expect("create pstore dir");
    let inc_report = IncidentReport {
        schema_version: REPORT_SCHEMA_VERSION,
        incident_id: inc_id.to_string(),
        kind: IncidentKind::BootCollect,
        created_at_s: 1_797_901_200,
        boot_id: boot_id.to_string(),
        prev_boot_id: None,
        host: HostSummary {
            hostname: hostname.to_string(),
            kernel: "6.8.0-sim".to_string(),
            arch: "x86_64".to_string(),
            lockdown: "none".to_string(),
            secure_boot: Some(false),
        },
        bmc_clock: BmcClockInfo::default(),
        verdict: Verdict {
            priority: VerdictPriority::P1,
            category: RebootCategory::MemoryEccUe,
            confidence: Confidence::High,
            summary: "hwbox-watch detected incident under /var/lib/hwbox".to_string(),
            primary_evidence_ids: Vec::new(),
            secondary_evidence_ids: Vec::new(),
            conflicts: Vec::new(),
            recovered_via: None,
        },
        events: Vec::new(),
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
        serde_json::to_vec_pretty(&inc_report).expect("serialize report.json"),
    )
    .expect("write report.json");
    fs::write(
        pstore_dir.join("dmesg-efi-1"),
        b"kernel: hwbox-watch triggered in /var/lib/hwbox and /etc/hwbox\n",
    )
    .expect("write plain pstore");
    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(b"kernel: hwbox-watch compressed log under /var/lib/hwbox/state\n")
        .expect("zlib write");
    fs::write(
        pstore_dir.join("dmesg-efi-valid.enc.z"),
        zenc.finish().expect("zlib finish"),
    )
    .expect("write zlib pstore");
}

// ============================================================================
// 1. Interactive wizard menu (`hwbox` & `hwbox menu`)
// ============================================================================

#[test]
fn e2e_v090_wizard_menu_1_full_targz_redacted_explicit_and_enter_defaults() {
    let env = UxTestEnv::new("wiz-menu-1");
    env.write_base_host("a1000000-0000-0000-0000-000000000001", "node-wiz-full");
    let cfg = env.config_arg();

    for (label, input) in [
        ("explicit-1-1-y", b"1\n1\ny\n".as_slice()),
        ("enter-defaults", b"1\n\n\n".as_slice()),
    ] {
        env.clear_out_dir();
        let out = env.run_hwbox_raw(
            &["menu", "--config", &cfg, "--no-collect"],
            &[("HWBOX_FORCE_INTERACTIVE", "1")],
            Some(input),
        );
        assert!(
            out.status.success(),
            "{label}: expected exit 0, got {:?}\nstdout={}\nstderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let files = env.out_files();
        assert_eq!(files.len(), 1, "{label}: expected 1 archive, got {files:?}");
        let name = files[0].file_name().unwrap().to_string_lossy();
        assert!(
            name.starts_with("hwbox-grab-") && name.ends_with(".tar.gz"),
            "{label}: unexpected filename {name}"
        );
        assert!(
            !name.contains("node-wiz-full"),
            "{label}: redacted filename must omit hostname: {name}"
        );
        let members = unpack_tar_gz(&files[0]);
        let manifest: Value =
            serde_json::from_slice(find_member(&members, "manifest.json")).expect("manifest json");
        assert_eq!(manifest["redacted"], true, "{label}");
        assert_eq!(manifest["archive_format"], "tar.gz", "{label}");
    }
}

#[test]
fn e2e_v090_wizard_menu_2_fast_zip_unredacted_skips_smart() {
    let env = UxTestEnv::new("wiz-menu-2");
    env.write_base_host("a2000000-0000-0000-0000-000000000002", "node-wiz-fast");
    env.seed_failing_smartctl();
    let cfg = env.config_arg();

    let out = env.run_hwbox_raw(
        &["menu", "--config", &cfg, "--no-collect"],
        &[("HWBOX_FORCE_INTERACTIVE", "1")],
        Some(b"2\n2\nn\n"),
    );
    assert!(
        out.status.success(),
        "menu 2 failed: {:?}\nstdout={}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let files = env.out_files();
    assert_eq!(files.len(), 1, "expected 1 zip archive, got {files:?}");
    let name = files[0].file_name().unwrap().to_string_lossy();
    assert!(
        name.contains("node-wiz-fast") && name.ends_with(".zip"),
        "unredacted fast zip filename must contain hostname and .zip: {name}"
    );
    #[cfg(unix)]
    assert_eq!(
        file_mode(&files[0]),
        0o600,
        "unredacted zip archive must have Unix mode 0o600"
    );

    let zip_bytes = fs::read(&files[0]).expect("read menu zip");
    let zip = parse_and_verify_zip(&zip_bytes);
    let manifest: Value = serde_json::from_slice(zip.get("manifest.json")).expect("manifest json");
    assert_eq!(manifest["redacted"], false);
    assert_eq!(manifest["archive_format"], "zip");
    let live: Value =
        serde_json::from_slice(zip.get("live/live_report.json")).expect("live_report json");
    assert_eq!(
        live["collectors"]["storage_smart"]["status"], "disabled",
        "menu 2 (--fast) must skip slow storage_smart collector"
    );
}

#[test]
fn e2e_v090_wizard_menu_3_check_and_aborts_q_invalid_eof() {
    let env = UxTestEnv::new("wiz-menu-3-aborts");
    env.write_base_host("a3000000-0000-0000-0000-000000000003", "node-wiz-chk");
    let cfg = env.config_arg();

    // Menu `3` runs `hwbox check` cleanly with exit 0 and zero archive files.
    let chk = env.run_hwbox_raw(
        &["menu", "--config", &cfg],
        &[("HWBOX_FORCE_INTERACTIVE", "1")],
        Some(b"3\n"),
    );
    assert!(
        chk.status.success(),
        "menu 3 check failed: {:?}\nstdout={}\nstderr={}",
        chk.status,
        String::from_utf8_lossy(&chk.stdout),
        String::from_utf8_lossy(&chk.stderr),
    );
    assert!(env.out_files().is_empty(), "menu 3 must create 0 archives");

    // Bare `hwbox` under HWBOX_FORCE_INTERACTIVE=1 opens wizard menu and quits cleanly on `q`.
    let bare_q = env.run_hwbox_raw(&[], &[("HWBOX_FORCE_INTERACTIVE", "1")], Some(b"q\n"));
    assert_eq!(bare_q.status.code(), Some(0));
    let bare_stdout = String::from_utf8_lossy(&bare_q.stdout);
    assert!(
        bare_stdout.contains('1') && bare_stdout.contains('2') && bare_stdout.contains('3'),
        "bare interactive hwbox must print menu options: {bare_stdout}"
    );
    assert!(env.out_files().is_empty());

    // `q`, invalid x3, and EOF on `hwbox menu` all exit 0 with zero archive files.
    for (label, input) in [
        ("quit-q", b"q\n".as_slice()),
        ("invalid-x3", b"bad\nfoo\n9\n".as_slice()),
        ("eof", b"".as_slice()),
    ] {
        let out = env.run_hwbox_raw(
            &["menu", "--config", &cfg, "--no-collect"],
            &[("HWBOX_FORCE_INTERACTIVE", "1")],
            Some(input),
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "{label}: expected clean exit 0, got {:?}\nstderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(
            env.out_files().is_empty(),
            "{label}: must create 0 archive files"
        );
    }
}

#[test]
fn e2e_v090_wizard_non_interactive_bare_and_menu_never_hang() {
    let env = UxTestEnv::new("wiz-non-interactive");
    env.write_base_host("a4000000-0000-0000-0000-000000000004", "node-nonint");

    for (label, args) in [("bare", vec![]), ("menu", vec!["menu"])] {
        let out = env.run_hwbox_raw(&args, &[("HWBOX_NON_INTERACTIVE", "1")], Some(b"1\n1\ny\n"));
        assert_eq!(
            out.status.code(),
            Some(0),
            "{label}: non-interactive must exit 0, got {:?}",
            out.status
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("USAGE:")
                && stdout.contains("COMMANDS:")
                && stdout.contains("--help-all"),
            "{label}: expected compact help on stdout, got:\n{stdout}"
        );
        assert!(
            env.out_files().is_empty(),
            "{label}: non-interactive must not create archives"
        );
    }
}

// ============================================================================
// 2. `y/n` redact prompt on `grab` / `pack` / `log`
// ============================================================================

#[test]
fn e2e_v090_redact_prompt_yes_no_variants_on_grab_pack_log() {
    let env = UxTestEnv::new("prompt-yn");
    env.write_base_host("b1000000-0000-0000-0000-000000000001", "node-prompt-sim");
    let cfg = env.config_arg();

    let cases: &[(&str, &str, &[u8], bool)] = &[
        ("grab-y", "grab", b"y\n", true),
        ("pack-Y", "pack", b"Y\n", true),
        ("log-enter", "log", b"\n", true),
        ("grab-n", "grab", b"n\n", false),
        ("pack-N", "pack", b"N\n", false),
    ];

    for (label, subcmd, input, expect_redacted) in cases {
        env.clear_out_dir();
        let out = env.run_hwbox_raw(
            &[subcmd, "--config", &cfg, "--no-collect"],
            &[("HWBOX_FORCE_INTERACTIVE", "1")],
            Some(input),
        );
        assert!(
            out.status.success(),
            "{label}: failed with {:?}\nstdout={}\nstderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let files = env.out_files();
        assert_eq!(files.len(), 1, "{label}: expected 1 file, got {files:?}");
        let name = files[0].file_name().unwrap().to_string_lossy();
        if *expect_redacted {
            assert!(
                name.starts_with("hwbox-grab-")
                    && name.ends_with(".tar.gz")
                    && !name.contains("node-prompt-sim"),
                "{label}: redacted filename must match hwbox-grab-<ts>.tar.gz without host: {name}"
            );
        } else {
            assert!(
                name.contains("node-prompt-sim") && name.ends_with(".tar.gz"),
                "{label}: unredacted filename must include sanitized host: {name}"
            );
            #[cfg(unix)]
            assert_eq!(
                file_mode(&files[0]),
                0o600,
                "{label}: unredacted archive must have Unix mode 0o600"
            );
        }
        let members = unpack_tar_gz(&files[0]);
        let manifest: Value =
            serde_json::from_slice(find_member(&members, "manifest.json")).expect("manifest json");
        assert_eq!(manifest["redacted"], *expect_redacted, "{label}");
    }
}

#[test]
fn e2e_v090_redact_prompt_invalid_eof_and_non_utf8_safe_abort() {
    let env = UxTestEnv::new("prompt-abort");
    env.write_base_host("b2000000-0000-0000-0000-000000000002", "node-prompt-bad");
    let cfg = env.config_arg();

    for (label, input) in [
        ("invalid-x3", b"maybe\n123\n?\n".as_slice()),
        ("eof", b"".as_slice()),
        (
            "non-utf8-x3",
            b"\xff\xfe\x80\x81\n\xc3\x28\n\x00\xff\n".as_slice(),
        ),
    ] {
        env.clear_out_dir();
        let out = env.run_hwbox_raw(
            &["grab", "--config", &cfg, "--no-collect"],
            &[("HWBOX_FORCE_INTERACTIVE", "1")],
            Some(input),
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("panicked"),
            "{label}: binary must never panic on bad stdin: {stderr}"
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "{label}: expected safe abort exit 0, got {:?}\nstderr={stderr}",
            out.status
        );
        assert!(
            env.out_files().is_empty(),
            "{label}: safe abort must write zero files"
        );
    }

    // Single non-UTF-8 line followed by valid `y` recovers safely without panic.
    env.clear_out_dir();
    let rec = env.run_hwbox_raw(
        &["grab", "--config", &cfg, "--no-collect"],
        &[("HWBOX_FORCE_INTERACTIVE", "1")],
        Some(b"\xff\xfe\ny\n"),
    );
    assert!(
        rec.status.success(),
        "recovery after non-UTF-8 failed: {:?}",
        rec.status
    );
    assert_eq!(env.out_files().len(), 1);
}

#[test]
fn e2e_v090_redact_prompt_bypassed_by_flags_and_non_interactive() {
    let env = UxTestEnv::new("prompt-bypass");
    env.write_base_host("b3000000-0000-0000-0000-000000000003", "node-bypass");
    let cfg = env.config_arg();

    let bypass_flags = [
        "--redact", "--raw", "--raw-id", "--yes", "--json", "--quiet",
    ];
    for flag in bypass_flags {
        env.clear_out_dir();
        let out = env.run_hwbox_raw(
            &["grab", "--config", &cfg, "--no-collect", flag],
            &[("HWBOX_FORCE_INTERACTIVE", "1")],
            Some(b""),
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "flag {flag}: expected immediate success, got {:?}\nstderr={stderr}",
            out.status
        );
        assert!(
            !stdout.contains("是否脱敏") && !stderr.contains("是否脱敏"),
            "flag {flag}: must not prompt interactively"
        );
        assert_eq!(env.out_files().len(), 1, "flag {flag}: expected 1 archive");
    }

    // HWBOX_NON_INTERACTIVE=1 suppresses prompt even if HWBOX_FORCE_INTERACTIVE=1 is also set.
    for (label, extra_env) in [
        (
            "non-interactive-only",
            &[("HWBOX_NON_INTERACTIVE", "1")][..],
        ),
        (
            "non-interactive-wins",
            &[
                ("HWBOX_NON_INTERACTIVE", "1"),
                ("HWBOX_FORCE_INTERACTIVE", "1"),
            ][..],
        ),
        ("default-piped-non-tty", &[][..]),
    ] {
        env.clear_out_dir();
        let out = env.run_hwbox_raw(
            &["grab", "--config", &cfg, "--no-collect"],
            extra_env,
            Some(b""),
        );
        assert!(
            out.status.success(),
            "{label}: must succeed immediately without blocking: {:?}",
            out.status
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains("是否脱敏") && !stderr.contains("是否脱敏"),
            "{label}: must not emit interactive prompt"
        );
        assert_eq!(env.out_files().len(), 1, "{label}: expected 1 archive");
    }
}

// ============================================================================
// 3. Dual-format `.zip` full verification
// ============================================================================

#[test]
fn e2e_v090_zip_spec_determinism_extension_inference_and_override() {
    let env = UxTestEnv::new("zip-spec");
    env.write_base_host("c1000000-0000-0000-0000-000000000001", "node-zip-spec");
    let cfg = env.config_arg();

    let out1 = env.root.join("det1.zip");
    let out2 = env.root.join("det2.zip");
    let mut verified_same_second = false;
    for _ in 0..3 {
        let r1 = env.run_hwbox(&[
            "grab",
            "--no-collect",
            "--yes",
            "--format",
            "zip",
            "-o",
            out1.to_str().unwrap(),
            "--json",
            "--config",
            &cfg,
        ]);
        let r2 = env.run_hwbox(&[
            "grab",
            "--no-collect",
            "--yes",
            "--format",
            "zip",
            "-o",
            out2.to_str().unwrap(),
            "--json",
            "--config",
            &cfg,
        ]);
        assert!(r1.status.success() && r2.status.success());
        let j1 = parse_single_line_json(&r1, "zip-det1");
        let j2 = parse_single_line_json(&r2, "zip-det2");
        let b1 = fs::read(&out1).expect("read det1.zip");
        let b2 = fs::read(&out2).expect("read det2.zip");
        assert_eq!(j1["archive_format"], "zip");
        assert_eq!(j1["size_bytes"].as_u64().unwrap(), b1.len() as u64);
        assert_eq!(j1["sha256"].as_str().unwrap(), sha256_hex(&b1));

        let z1 = parse_and_verify_zip(&b1);
        let z2 = parse_and_verify_zip(&b2);
        let m1: Value = serde_json::from_slice(z1.get("manifest.json")).expect("m1 json");
        let m2: Value = serde_json::from_slice(z2.get("manifest.json")).expect("m2 json");
        assert_eq!(m1["archive_format"], "zip");
        if m1["captured_at_utc"] == m2["captured_at_utc"] {
            assert_eq!(
                j1["sha256"], j2["sha256"],
                "identical same-second ZIP runs must have identical SHA-256"
            );
            assert_eq!(b1, b2, "identical same-second ZIP bytes must match exactly");
            verified_same_second = true;
            break;
        }
    }
    assert!(
        verified_same_second,
        "could not capture two same-second runs for ZIP determinism check"
    );

    // Extension inference without --format
    let inferred = env.root.join("inferred.zip");
    let ri = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--yes",
        "-o",
        inferred.to_str().unwrap(),
        "--json",
        "--config",
        &cfg,
    ]);
    assert!(ri.status.success());
    let ji = parse_single_line_json(&ri, "zip-inferred");
    assert_eq!(ji["archive_format"], "zip");
    let zi_bytes = fs::read(&inferred).expect("read inferred.zip");
    assert_eq!(ji["size_bytes"].as_u64().unwrap(), zi_bytes.len() as u64);
    let _ = parse_and_verify_zip(&zi_bytes);

    // Explicit --format zip overrides -o *.tar.gz
    let ov_zip = env.root.join("override.tar.gz");
    let rz = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--yes",
        "--format",
        "zip",
        "-o",
        ov_zip.to_str().unwrap(),
        "--json",
        "--config",
        &cfg,
    ]);
    assert!(rz.status.success());
    let jz = parse_single_line_json(&rz, "zip-override");
    assert_eq!(jz["archive_format"], "zip");
    let _ = parse_and_verify_zip(&fs::read(&ov_zip).expect("read override zip"));

    // Explicit --format tar.gz overrides -o *.zip
    let ov_tgz = env.root.join("override.zip");
    let rt = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--yes",
        "--format",
        "tar.gz",
        "-o",
        ov_tgz.to_str().unwrap(),
        "--json",
        "--config",
        &cfg,
    ]);
    assert!(rt.status.success());
    let jt = parse_single_line_json(&rt, "targz-override");
    assert_eq!(jt["archive_format"], "tar.gz");
    let tgz_members = unpack_tar_gz(&ov_tgz);
    let tgz_manifest: Value =
        serde_json::from_slice(find_member(&tgz_members, "manifest.json")).expect("tgz manifest");
    assert_eq!(tgz_manifest["archive_format"], "tar.gz");
}

#[test]
fn e2e_v090_zip_budget_truncation_and_tiny_budget_zero_residue() {
    let env = UxTestEnv::new("zip-budget");
    let boot = "c2000000-0000-0000-0000-000000000002";
    env.write_base_host(boot, "node-zip-budget");
    seed_branded_incident(
        &env.state_dir,
        "20261222T010000Z-22222222",
        boot,
        "node-zip-budget",
    );

    // Large pseudo-random incompressible ring ensures 16K budget triggers Tier 3 drop.
    let mut big_ring = vec![0u8; 64 * 1024];
    for (i, b) in big_ring.iter_mut().enumerate() {
        *b = ((i * 73 + 11) & 0xFF) as u8;
    }
    fs::write(env.state_dir.join("blackbox.ring"), &big_ring).expect("write big ring");
    let cfg = env.config_arg();

    let budgeted = env.root.join("budgeted.zip");
    let out = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--yes",
        "--format",
        "zip",
        "--max-archive-bytes",
        "16K",
        "-o",
        budgeted.to_str().unwrap(),
        "--json",
        "--config",
        &cfg,
    ]);
    assert!(
        out.status.success(),
        "budgeted zip failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val = parse_single_line_json(&out, "zip-budget-16k");
    let raw = fs::read(&budgeted).expect("read budgeted.zip");
    let reported = val["size_bytes"].as_u64().unwrap();
    assert_eq!(raw.len() as u64, reported);
    assert!(
        reported <= 16_384,
        "zip archive exceeded 16K budget: {reported}"
    );
    assert_eq!(val["archive_format"], "zip");
    assert_eq!(val["full_ring_included"], false);
    assert_eq!(val["truncation_report"]["truncated"], true);
    assert!(
        val["truncation_report"]["final_archive_bytes"]
            .as_u64()
            .unwrap()
            > 0
    );

    let zip = parse_and_verify_zip(&raw);
    assert!(zip
        .entries
        .contains_key(&format!("{}/manifest.json", zip.root_dir)));
    assert!(zip
        .entries
        .contains_key(&format!("{}/GRAB_SUMMARY.txt", zip.root_dir)));
    assert!(zip
        .entries
        .contains_key(&format!("{}/live/live_report.json", zip.root_dir)));
    assert!(!zip
        .entries
        .contains_key(&format!("{}/raw/blackbox_full.ring", zip.root_dir)));
    let summary = String::from_utf8_lossy(zip.get("GRAB_SUMMARY.txt"));
    assert!(
        summary.contains("=== ARCHIVE BUDGET ==="),
        "truncated zip summary missing budget section: {summary}"
    );

    // Sub-floor budget (below 4096 min) is rejected before writing any file/tmp residue.
    let tiny_dir = env.root.join("tiny_out");
    fs::create_dir_all(&tiny_dir).expect("create tiny_dir");
    let tiny_zip = tiny_dir.join("tiny.zip");
    let subfloor = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--yes",
        "--format",
        "zip",
        "--max-archive-bytes",
        "256",
        "-o",
        tiny_zip.to_str().unwrap(),
        "--json",
        "--config",
        &cfg,
    ]);
    assert!(!subfloor.status.success(), "sub-floor budget zip must fail");
    let subfloor_stderr = String::from_utf8_lossy(&subfloor.stderr);
    assert!(
        subfloor_stderr.contains("4096"),
        "expected 4 KiB minimum budget error, got: {subfloor_stderr}"
    );
    assert!(!tiny_zip.exists(), "tiny.zip must not exist");
    let subfloor_residue: Vec<_> = fs::read_dir(&tiny_dir).expect("read tiny_dir").collect();
    assert!(
        subfloor_residue.is_empty(),
        "sub-floor budget failure must leave zero temp residue: {subfloor_residue:?}"
    );

    // Valid minimum budget (4096) below Tier 0 hard floor (forced via incompressible Tier 0
    // --context-json embedded inside manifest.json) MUST fail cleanly with
    // archive_budget_too_small and leave zero files/tmp residue.
    let ctx_path = env.root.join("big-context.json");
    let mut ctx_map = serde_json::Map::new();
    let mut lfsr: u64 = 0x9E37_79B9_7F4A_7C15;
    for idx in 0..16u32 {
        let mut s = String::with_capacity(1024);
        for _ in 0..128 {
            lfsr ^= lfsr << 13;
            lfsr ^= lfsr >> 7;
            lfsr ^= lfsr << 17;
            use std::fmt::Write as _;
            let _ = write!(s, "{:08x}", (lfsr as u32));
        }
        ctx_map.insert(format!("blob_{idx:02}"), Value::String(s));
    }
    fs::write(
        &ctx_path,
        serde_json::to_vec(&Value::Object(ctx_map)).expect("serialize context json"),
    )
    .expect("write big-context.json");
    let tiny = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--yes",
        "--format",
        "zip",
        "--max-archive-bytes",
        "4096",
        "--context-json",
        ctx_path.to_str().unwrap(),
        "-o",
        tiny_zip.to_str().unwrap(),
        "--json",
        "--config",
        &cfg,
    ]);
    assert!(!tiny.status.success(), "tiny budget zip must fail");
    let tiny_stderr = String::from_utf8_lossy(&tiny.stderr);
    assert!(
        tiny_stderr.contains("archive_budget_too_small"),
        "expected archive_budget_too_small error, got: {tiny_stderr}"
    );
    assert!(!tiny_zip.exists(), "tiny.zip must not exist");
    let residue: Vec<_> = fs::read_dir(&tiny_dir).expect("read tiny_dir").collect();
    assert!(
        residue.is_empty(),
        "tiny budget failure must leave zero temp residue: {residue:?}"
    );
}

#[test]
fn e2e_v090_zip_neutral_root_zero_brand_leak() {
    let env = UxTestEnv::new("zip-neutral");
    let boot = "c3000000-0000-0000-0000-000000000003";
    env.write_base_host(boot, "node-neutral-zip");
    seed_branded_incident(
        &env.state_dir,
        "20261222T020000Z-33333333",
        boot,
        "node-neutral-zip",
    );
    let cfg = env.config_arg();

    let out_zip = env.root.join("neutral.zip");
    let out = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--yes",
        "--format",
        "zip",
        "--neutral-root",
        "acme-diag",
        "-o",
        out_zip.to_str().unwrap(),
        "--json",
        "--config",
        &cfg,
    ]);
    assert!(
        out.status.success(),
        "neutral zip grab failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let zip_bytes = fs::read(&out_zip).expect("read neutral.zip");
    let zip = parse_and_verify_zip(&zip_bytes);
    assert_eq!(zip.root_dir, "acme-diag");

    for (path, entry) in &zip.entries {
        assert!(
            path.starts_with("acme-diag/"),
            "entry outside neutral root: {path}"
        );
        assert!(
            !path.to_ascii_lowercase().contains("hwbox"),
            "neutral zip entry path leaked brand: {path}"
        );
        if path.ends_with(".json") {
            let val: Value =
                serde_json::from_slice(&entry.data).unwrap_or_else(|e| panic!("{path}: {e}"));
            assert_no_brand_in_json(&val, path);
        } else if path.ends_with(".enc.z") {
            let mut zdec = ZlibDecoder::new(entry.data.as_slice());
            let mut text = String::new();
            zdec.read_to_string(&mut text)
                .expect("decompress neutralized .enc.z");
            assert!(
                !text.to_ascii_lowercase().contains("hwbox"),
                "neutral .enc.z leaked brand in {path}: {text}"
            );
        } else if path.ends_with(".txt")
            || path.ends_with(".log")
            || path.ends_with(".toml")
            || path.contains("/pstore/")
        {
            let text = String::from_utf8_lossy(&entry.data);
            assert!(
                !text.to_ascii_lowercase().contains("hwbox"),
                "neutral text entry leaked brand in {path}: {text}"
            );
        }
    }

    let manifest: Value =
        serde_json::from_slice(zip.get("manifest.json")).expect("neutral manifest");
    assert_eq!(manifest["neutral_root"], "acme-diag");
    assert_eq!(manifest["archive_format"], "zip");
}

#[cfg(unix)]
#[test]
fn e2e_v090_zip_symlink_output_and_parent_rejected() {
    use std::os::unix::fs::symlink;

    let env = UxTestEnv::new("zip-symlink");
    env.write_base_host("c4000000-0000-0000-0000-000000000004", "node-zip-sym");
    let cfg = env.config_arg();

    let real_target = env.root.join("real-target.zip");
    fs::write(&real_target, b"preserve-me").expect("write real target");
    let sym_file = env.root.join("sym-out.zip");
    symlink(&real_target, &sym_file).expect("create symlink file");

    let out_sym = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--yes",
        "--format",
        "zip",
        "-o",
        sym_file.to_str().unwrap(),
        "--config",
        &cfg,
    ]);
    assert!(
        !out_sym.status.success(),
        "symlink output .zip must be rejected"
    );
    assert_eq!(
        fs::read(&real_target).expect("read target"),
        b"preserve-me",
        "symlink target must remain untouched"
    );

    let real_dir = env.root.join("real-dir");
    fs::create_dir_all(&real_dir).expect("create real dir");
    let sym_dir = env.root.join("sym-dir");
    symlink(&real_dir, &sym_dir).expect("create symlink dir");
    let out_sym_dir = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--yes",
        "--format",
        "zip",
        "-o",
        sym_dir.join("child.zip").to_str().unwrap(),
        "--config",
        &cfg,
    ]);
    assert!(
        !out_sym_dir.status.success(),
        "symlink parent directory for .zip must be rejected"
    );
    assert!(
        !real_dir.join("child.zip").exists(),
        "no file may be written through symlink parent dir"
    );
}

#[test]
fn e2e_v090_zip_zero_read_psk_file_canary() {
    let env = UxTestEnv::new("zip-psk-zero-read");
    env.write_base_host("c5000000-0000-0000-0000-000000000005", "node-zip-psk");

    let psk_canary = "CANARY_V090_ZIP_PSK_ZERO_READ_9988776655";
    let psk_path = env.root.join("remote-udp.psk");
    write_test_psk_file(&psk_path, format!("{psk_canary}\n").as_bytes());
    let api_canary = "CANARY_V090_PROVIDER_API_KEY_4433221100";
    fs::write(
        env.providers_dir.join("10-sim.toml"),
        format!(
            "name = \"hw-probe\"\npriority = 10\nenabled = true\ncommand = [\"/usr/bin/hw-probe\"]\napi_key = \"{api_canary}\"\n"
        ),
    )
    .expect("write provider fixture");

    env.write_config(&format!(
        "\n[remote_udp]\nenabled = true\ntargets = [\"192.0.2.10:51400\"]\npsk_file = {}\nhostname_override = \"node-zip-psk\"\nsend_every_n_frames = 1\n",
        toml_quote(&psk_path),
    ));
    let cfg = env.config_arg();

    for (label, extra_flag) in [("redacted", "--redact"), ("raw", "--raw")] {
        let out_zip = env.root.join(format!("psk-{label}.zip"));
        let out = env.run_hwbox(&[
            "grab",
            "--no-collect",
            "--yes",
            extra_flag,
            "--format",
            "zip",
            "-o",
            out_zip.to_str().unwrap(),
            "--json",
            "--config",
            &cfg,
        ]);
        assert!(
            out.status.success(),
            "{label}: psk canary zip failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        #[cfg(unix)]
        if extra_flag == "--raw" {
            assert_eq!(file_mode(&out_zip), 0o600, "raw zip must use mode 0o600");
        }
        let zip = parse_and_verify_zip(&fs::read(&out_zip).expect("read psk zip"));
        for (member, entry) in &zip.entries {
            assert!(
                !entry
                    .data
                    .windows(psk_canary.len())
                    .any(|w| w == psk_canary.as_bytes()),
                "{label}: PSK canary leaked in ZIP member {member}"
            );
            assert!(
                !entry
                    .data
                    .windows(api_canary.len())
                    .any(|w| w == api_canary.as_bytes()),
                "{label}: provider api_key canary leaked in ZIP member {member}"
            );
        }
    }
}

// ============================================================================
// 4. 4A defaults vs `--fast` / `--full` / `--no-history` / `--raw` & aliases
// ============================================================================

#[test]
fn e2e_v090_defaults_fast_full_no_history_raw_and_aliases() {
    let env = UxTestEnv::new("defaults-aliases");
    let boot = "d1000000-0000-0000-0000-000000000001";
    env.write_base_host(boot, "node-alias-sim");
    env.seed_failing_smartctl();
    env.seed_journal_history(boot, "node-alias-sim");
    let cfg = env.config_arg();

    // Default grab enables history (4A) and succeeds with 0 stderr.
    let def_tar = env.root.join("default.tar.gz");
    let def_out = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--yes",
        "--json",
        "-o",
        def_tar.to_str().unwrap(),
        "--config",
        &cfg,
    ]);
    assert!(def_out.status.success());
    let def_json = parse_single_line_json(&def_out, "default-grab");
    assert_eq!(def_json["ok"], true);
    let def_members = unpack_tar_gz(&def_tar);
    let def_live: Value =
        serde_json::from_slice(find_member(&def_members, "live/live_report.json"))
            .expect("default live_report.json");
    assert!(
        !def_live["fault_timeline"]
            .as_array()
            .expect("fault_timeline array")
            .is_empty(),
        "4A default grab must include history fault_timeline without explicit --history"
    );

    // --no-history disables history collection.
    let noh_tar = env.root.join("no-history.tar.gz");
    let noh_out = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--yes",
        "--no-history",
        "--json",
        "-o",
        noh_tar.to_str().unwrap(),
        "--config",
        &cfg,
    ]);
    assert!(noh_out.status.success());
    let noh_members = unpack_tar_gz(&noh_tar);
    let noh_live: Value =
        serde_json::from_slice(find_member(&noh_members, "live/live_report.json"))
            .expect("no-history live_report.json");
    assert!(
        noh_live
            .get("fault_timeline")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty),
        "--no-history must exclude journald fault_timeline"
    );

    // --fast skips slow storage_smart collector cleanly.
    let fast_tar = env.root.join("fast.tar.gz");
    let fast_out = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--yes",
        "--fast",
        "--json",
        "-o",
        fast_tar.to_str().unwrap(),
        "--config",
        &cfg,
    ]);
    assert!(fast_out.status.success());
    let fast_members = unpack_tar_gz(&fast_tar);
    let fast_live: Value =
        serde_json::from_slice(find_member(&fast_members, "live/live_report.json"))
            .expect("fast live_report.json");
    assert_eq!(
        fast_live["collectors"]["storage_smart"]["status"], "disabled",
        "--fast must disable storage_smart"
    );

    // Mutual exclusivity checks
    for (label, bad_args) in [
        (
            "fast-full",
            vec![
                "grab",
                "--no-collect",
                "--yes",
                "--fast",
                "--full",
                "--config",
                &cfg,
            ],
        ),
        (
            "fast-collectors",
            vec![
                "grab",
                "--no-collect",
                "--yes",
                "--fast",
                "--collectors",
                "edac",
                "--config",
                &cfg,
            ],
        ),
        (
            "history-no-history",
            vec![
                "grab",
                "--no-collect",
                "--yes",
                "--history",
                "--no-history",
                "--config",
                &cfg,
            ],
        ),
        (
            "raw-redact",
            vec![
                "grab",
                "--no-collect",
                "--yes",
                "--raw",
                "--redact",
                "--config",
                &cfg,
            ],
        ),
    ] {
        let bad = env.run_hwbox(&bad_args);
        assert!(
            !bad.status.success(),
            "{label}: mutually exclusive flags must fail non-zero"
        );
    }

    // --raw behaves identically to --raw-id (unredacted, host in default filename, Unix 0o600).
    let mut raw_modes = Vec::new();
    for flag in ["--raw", "--raw-id"] {
        env.clear_out_dir();
        let out = env.run_hwbox(&[
            "grab",
            "--no-collect",
            "--yes",
            flag,
            "--json",
            "--config",
            &cfg,
        ]);
        assert!(out.status.success(), "{flag} failed");
        let val = parse_single_line_json(&out, flag);
        assert_eq!(val["redacted"], false, "{flag}");
        let files = env.out_files();
        assert_eq!(files.len(), 1, "{flag}");
        let name = files[0].file_name().unwrap().to_string_lossy();
        assert!(name.contains("node-alias-sim"), "{flag}: {name}");
        #[cfg(unix)]
        assert_eq!(file_mode(&files[0]), 0o600, "{flag}");
        let members = unpack_tar_gz(&files[0]);
        let manifest: Value =
            serde_json::from_slice(find_member(&members, "manifest.json")).expect("raw manifest");
        raw_modes.push((
            val.as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<BTreeSet<_>>(),
            relative_member_set(&members),
            manifest["redacted"].clone(),
        ));
    }
    assert_eq!(raw_modes[0], raw_modes[1], "--raw must match --raw-id");

    // `pack` and `log` aliases produce identical JSON key schema & archive member sets to `grab`.
    let mut alias_shapes = Vec::new();
    for cmd in ["grab", "pack", "log"] {
        let target = env.root.join(format!("alias-{cmd}.tar.gz"));
        let out = env.run_hwbox(&[
            cmd,
            "--no-collect",
            "--yes",
            "--json",
            "-o",
            target.to_str().unwrap(),
            "--config",
            &cfg,
        ]);
        assert!(out.status.success(), "alias {cmd} failed");
        let val = parse_single_line_json(&out, cmd);
        let members = unpack_tar_gz(&target);
        let manifest: Value =
            serde_json::from_slice(find_member(&members, "manifest.json")).expect("alias manifest");
        alias_shapes.push((
            val.as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<BTreeSet<_>>(),
            manifest
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<BTreeSet<_>>(),
            relative_member_set(&members),
        ));
    }
    assert_eq!(alias_shapes[0], alias_shapes[1], "pack must match grab");
    assert_eq!(alias_shapes[0], alias_shapes[2], "log must match grab");
}

// ============================================================================
// 5. Help tiering (`--help` vs `--help-all` / `help --all`)
// ============================================================================

#[test]
fn e2e_v090_help_tiering_compact_vs_all() {
    let env = UxTestEnv::new("help-tiering");
    env.write_base_host("e1000000-0000-0000-0000-000000000001", "node-help");

    let compact_out = env.run_hwbox(&["--help"]);
    assert_eq!(compact_out.status.code(), Some(0));
    let compact = String::from_utf8_lossy(&compact_out.stdout);
    let line_count = compact.lines().count();
    assert!(
        line_count <= 28,
        "compact --help must stay <= 28 lines (got {line_count}):\n{compact}"
    );
    for required in [
        "USAGE:",
        "COMMANDS:",
        "grab",
        "pack",
        "log",
        "check",
        "menu",
        "--help-all",
    ] {
        assert!(
            compact.contains(required),
            "compact --help missing '{required}':\n{compact}"
        );
    }
    for omitted in ["receiver", "collect", "watch"] {
        assert!(
            !has_word_token(&compact, omitted),
            "compact --help must omit daemon/advanced command '{omitted}':\n{compact}"
        );
    }

    let all_commands = [
        "grab", "check", "menu", "triage", "bundle", "analyze", "doctor", "events", "collect",
        "watch", "api", "receiver", "version",
    ];
    for args in [vec!["--help-all"], vec!["help", "--all"]] {
        let out = env.run_hwbox(&args);
        assert_eq!(out.status.code(), Some(0), "{args:?} must exit 0");
        let text = String::from_utf8_lossy(&out.stdout);
        for cmd in all_commands {
            assert!(
                has_word_token(&text, cmd),
                "{args:?} missing command '{cmd}':\n{text}"
            );
        }
    }
}

// ============================================================================
// 6. v0.7.0 / v0.8.0 backward compatibility & `api grab` 0-stderr
// ============================================================================

#[test]
fn e2e_v090_compat_api_diagnostics_api_grab_and_check_strict_zero_stderr() {
    let env = UxTestEnv::new("compat-api");
    env.write_base_host("f1000000-0000-0000-0000-000000000001", "node-compat");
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
    let diag_val = parse_single_line_json(&diag, "api-diag-compat");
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
        assert!(!d_obj.contains_key(omitted), "unexpected field {omitted}");
    }

    // 2. `api grab --api 1 --format zip --no-collect`
    let api_zip = env.root.join("api.zip");
    let gz = env.run_hwbox(&[
        "api",
        "grab",
        "--api",
        "1",
        "--format",
        "zip",
        "--no-collect",
        "-o",
        api_zip.to_str().unwrap(),
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert_eq!(gz.status.code(), Some(0));
    let gz_val = parse_single_line_json(&gz, "api-grab-zip");
    assert_eq!(gz_val["ok"], true);
    assert_eq!(gz_val["mode"], "rw");
    assert_eq!(gz_val["data"]["archive_format"], "zip");
    let zip_bytes = fs::read(&api_zip).expect("read api.zip");
    assert_eq!(
        gz_val["data"]["size_bytes"].as_u64().unwrap(),
        zip_bytes.len() as u64
    );
    let _ = parse_and_verify_zip(&zip_bytes);

    // 3. `api grab --api 1 --format tar.gz --no-collect`
    let api_tgz = env.root.join("api.tar.gz");
    let gt = env.run_hwbox(&[
        "api",
        "grab",
        "--api",
        "1",
        "--format",
        "tar.gz",
        "--no-collect",
        "-o",
        api_tgz.to_str().unwrap(),
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert_eq!(gt.status.code(), Some(0));
    let gt_val = parse_single_line_json(&gt, "api-grab-targz");
    assert_eq!(gt_val["ok"], true);
    assert_eq!(gt_val["mode"], "rw");
    assert_eq!(gt_val["data"]["archive_format"], "tar.gz");
    let tgz_bytes = fs::read(&api_tgz).expect("read api.tar.gz");
    assert_eq!(
        gt_val["data"]["size_bytes"].as_u64().unwrap(),
        tgz_bytes.len() as u64
    );
    let _ = unpack_tar_gz(&api_tgz);

    // 4. `api grab --api 1 --format bogus` -> exit 1, 0 stderr, error.code == "usage"
    let bad = env.run_hwbox(&[
        "api",
        "grab",
        "--api",
        "1",
        "--format",
        "bogus",
        "--state-dir",
        &state,
    ]);
    assert_eq!(bad.status.code(), Some(1));
    let bad_val = parse_single_line_json(&bad, "api-grab-bogus-format");
    assert_eq!(bad_val["ok"], false);
    assert_eq!(bad_val["mode"], "rw");
    assert_eq!(bad_val["error"]["code"], "usage");

    // 5. `grab --no-collect --history --redact --json` preserves v0.8.0 omitted optional fields
    let compat_tar = env.root.join("compat-v080.tar.gz");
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
    let compat_val = parse_single_line_json(&compat, "grab-v080-compat");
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

    // 6. `check --strict --json` -> 0 bytes stderr, exit 0 or 2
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
    let chk_val = parse_single_line_json(&chk, "check-strict-json");
    assert!(chk_val.is_object());
}
