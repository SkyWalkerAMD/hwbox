#![forbid(unsafe_code)]
//! End-to-end integration tests for `hwbox v0.8.0` stress-testing forensics enhancements:
//! - W1: RFC3339 UTC exact time-window filtering (`--since-utc` / `--until-utc`)
//! - W2: Native archive byte-budget & deterministic head+tail truncation (`--max-archive-bytes`)
//! - W3: Machine-readable `api grab --api 1` (`mode = "rw"`, 0 stderr) & `--neutral-root <name>`
//! - W4: Targeted fast collector allowlists & built-in groups (`--collectors`)
//! - W5: Bounded secret-scrubbed batch context (`--context-json` / `--correlation-id`)
//! - W6: Incremental baseline delta engine (`api diagnostics --since-baseline`)
//! - W7: AMD `amdgpu` read-only sysfs/RAS + BMC display filter + subprocess timeout isolation
//! - 100% v0.7.0 backward compatibility verification (`api diagnostics --api 1 --history` and
//!   `grab --no-collect --history --redact --json`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::read::GzDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use hwbox_proto::hash::sha256_hex;
use hwbox_proto::report::{
    BmcClockInfo, Confidence, HostSummary, IncidentKind, IncidentReport, RebootCategory, Verdict,
    VerdictPriority, REPORT_SCHEMA_VERSION,
};
use serde_json::{json, Value};
use std::io::Write;

static E2E_V080_SEQ: AtomicU64 = AtomicU64::new(1);

fn hwbox_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hwbox")
}

fn toml_quote(path: &Path) -> String {
    serde_json::to_string(&path.to_string_lossy().into_owned()).expect("quote path for toml")
}

fn pci_bdf_dirname(bdf: &str) -> String {
    #[cfg(windows)]
    {
        bdf.replace(':', "_")
    }
    #[cfg(not(windows))]
    {
        bdf.to_string()
    }
}

struct V080TestEnv {
    root: PathBuf,
    sysroot: PathBuf,
    state_dir: PathBuf,
    run_dir: PathBuf,
    providers_dir: PathBuf,
    config_path: PathBuf,
}

impl V080TestEnv {
    fn new(tag: &str) -> Self {
        let seq = E2E_V080_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("hwbox-e2e-v080-{}-{tag}-{seq}", std::process::id()));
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

impl Drop for V080TestEnv {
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

#[test]
fn e2e_v080_time_window_filters_out_historical_noise_and_rejects_inverted_bounds() {
    let env = V080TestEnv::new("time-window");
    let boot0 = "11111111-2222-3333-4444-555555555555";
    env.write_base_host(boot0, "node-window-sim");
    env.write_sysfs("var/log/journal/keep", b"");
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_list_boots.txt",
        format!("0 {boot0} Mon 2026-12-21 00:00:00 UTC \u{2014} Mon 2026-12-21 12:00:00 UTC\n")
            .as_bytes(),
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_boot_0.txt",
        b"2026-12-20T23:50:00Z node-window-sim kernel: mce: [Hardware Error]: CPU 0: Machine Check: 0 Bank 4: be00000000800400\n\
          2026-12-21T01:05:00Z node-window-sim kernel: NVRM: Xid (PCI:0000:81:00): 79, GPU has fallen off the bus.\n\
          2026-12-21T02:30:00Z node-window-sim kernel: Out of memory: Killed process 999 (stress-sim) total-vm:1024kB\n",
    );

    let state = env.state_arg();
    let out = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--since-utc",
        "2026-12-21T01:00:00Z",
        "--until-utc",
        "2026-12-21T01:30:00Z",
        "--collectors",
        "journald_history,host_memory",
        "--state-dir",
        &state,
    ]);
    assert!(out.status.success(), "expected exit 0");
    let val = parse_single_line_json(&out, "time-window");
    assert_eq!(val["ok"], true);
    let data = &val["data"];
    assert_eq!(data["since_utc"], "2026-12-21T01:00:00Z");
    assert_eq!(data["until_utc"], "2026-12-21T01:30:00Z");

    let faults = data["fault_timeline"]
        .as_array()
        .expect("fault_timeline array");
    assert_eq!(
        faults.len(),
        1,
        "only in-window Xid 79 fault must remain: {faults:?}"
    );
    assert!(faults[0]["summary"].as_str().unwrap_or("").contains("79"));

    // Inverted bounds (since > until) MUST fail cleanly with 0 stderr & Usage error
    let bad = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--since-utc",
        "2026-12-21T03:00:00Z",
        "--until-utc",
        "2026-12-21T01:00:00Z",
        "--state-dir",
        &state,
    ]);
    assert_eq!(bad.status.code(), Some(1));
    let bad_val = parse_single_line_json(&bad, "inverted-window");
    assert_eq!(bad_val["ok"], false);
    assert_eq!(bad_val["error"]["code"], "usage");
}

#[test]
fn e2e_v080_collectors_filter_skips_slow_storage_and_rejects_unknown_name() {
    let env = V080TestEnv::new("collectors");
    env.write_base_host("aaaaaaaa-1111-2222-3333-444444444444", "node-col-sim");
    // Place a failing smartctl fixture that MUST NOT be invoked when storage_smart is skipped!
    env.write_sysfs("sys/block/sda/size", b"1000000\n");
    env.write_sysfs(
        "hwbox_fixture/cmd/smartctl_sda.json",
        br#"{"status":"timeout"}"#,
    );

    let state = env.state_arg();
    let out = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--collectors",
        "gpu,pcie,edac,sel,thermal",
        "--state-dir",
        &state,
    ]);
    assert!(out.status.success());
    let val = parse_single_line_json(&out, "collectors-fast");
    let data = &val["data"];
    assert_eq!(
        data["partial_degraded"], false,
        "skipped slow storage_smart must not degrade run"
    );
    assert_eq!(data["collectors"]["storage_smart"]["status"], "disabled");
    let req: Vec<&str> = data["requested_collectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let skip: Vec<&str> = data["skipped_collectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(req.contains(&"amd_gpu"));
    assert!(req.contains(&"nvidia_gpu"));
    assert!(req.contains(&"pcie_aer_sysfs"));
    assert!(req.contains(&"edac_sysfs"));
    assert!(req.contains(&"bmc_sel"));
    assert!(req.contains(&"thermal_sysfs"));
    assert!(skip.contains(&"storage_smart"));

    let bad = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--collectors",
        "gpu,nonexistent_collector",
        "--state-dir",
        &state,
    ]);
    assert_eq!(bad.status.code(), Some(1));
    let bad_val = parse_single_line_json(&bad, "collectors-unknown");
    assert_eq!(bad_val["ok"], false);
    assert_eq!(bad_val["error"]["code"], "usage");
}

#[test]
fn e2e_v080_amd_gpu_ras_and_bmc_display_filtering_plus_timeout_isolated() {
    // 1. BMC-only node (ASPEED AST2600 + Matrox G200e + ATI ES1000) -> amd_gpu not_supported, 0 errors
    let bmc_env = V080TestEnv::new("bmc-only");
    bmc_env.write_base_host("bbbbbbbb-1111-2222-3333-444444444444", "node-bmc-only");
    for (bdf, vendor, device) in [
        ("0000:05:00.0", "0x1a03\n", "0x2000\n"), // ASPEED AST
        ("0000:06:00.0", "0x102b\n", "0x0534\n"), // Matrox G200eR2
        ("0000:07:00.0", "0x1002\n", "0x515e\n"), // ATI ES1000 BMC VGA
    ] {
        let dir = pci_bdf_dirname(bdf);
        bmc_env.write_sysfs(
            &format!("sys/bus/pci/devices/{dir}/vendor"),
            vendor.as_bytes(),
        );
        bmc_env.write_sysfs(
            &format!("sys/bus/pci/devices/{dir}/device"),
            device.as_bytes(),
        );
        bmc_env.write_sysfs(&format!("sys/bus/pci/devices/{dir}/class"), b"0x030000\n");
    }
    let bmc_state = bmc_env.state_arg();
    let bmc_out = bmc_env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--collectors",
        "amd_gpu",
        "--state-dir",
        &bmc_state,
    ]);
    assert!(bmc_out.status.success());
    let bmc_val = parse_single_line_json(&bmc_out, "bmc-only");
    assert_eq!(bmc_val["data"]["partial_degraded"], false);
    assert_eq!(
        bmc_val["data"]["collectors"]["amd_gpu"]["status"],
        "not_supported"
    );
    assert!(bmc_val["data"]["collectors"]["amd_gpu"]["detail"]
        .as_str()
        .unwrap()
        .contains("filtered 3 BMC"));

    // 2. Discrete AMD GPU with RAS UMC UE/CE + reset + PCIe link downgrade + hung nvidia-smi timeout_isolated
    let gpu_env = V080TestEnv::new("amd-gpu-ras");
    gpu_env.write_base_host("cccccccc-1111-2222-3333-444444444444", "node-gpu-ras");
    let amd_dir = pci_bdf_dirname("0000:03:00.0");
    gpu_env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/vendor"),
        b"0x1002\n",
    );
    gpu_env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/device"),
        b"0x740c\n",
    );
    gpu_env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/class"),
        b"0x038000\n",
    );
    gpu_env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/ras/umc_err_count"),
        b"ue: 2\nce: 9\n",
    );
    gpu_env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/gpu_reset_count"),
        b"1\n",
    );
    gpu_env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/current_link_speed"),
        b"2.5 GT/s PCIe\n",
    );
    gpu_env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/current_link_width"),
        b"8\n",
    );
    gpu_env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/max_link_speed"),
        b"16.0 GT/s PCIe\n",
    );
    gpu_env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/max_link_width"),
        b"16\n",
    );
    gpu_env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/hwmon/hwmon0/temp1_input"),
        b"82000\n",
    );
    gpu_env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/hwmon/hwmon0/power1_average"),
        b"295000000\n",
    );

    // Also add NVIDIA PCI device with timeout_isolated fixture
    let nv_dir = pci_bdf_dirname("0000:81:00.0");
    gpu_env.write_sysfs(&format!("sys/bus/pci/devices/{nv_dir}/vendor"), b"0x10de\n");
    gpu_env.write_sysfs(
        &format!("sys/bus/pci/devices/{nv_dir}/class"),
        b"0x030200\n",
    );
    gpu_env.write_sysfs(
        "hwbox_fixture/cmd/nvidia_smi_health.json",
        br#"{"status":"timeout_isolated"}"#,
    );

    let gpu_state = gpu_env.state_arg();
    let gpu_out = gpu_env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--collectors",
        "gpu",
        "--state-dir",
        &gpu_state,
    ]);
    assert!(
        gpu_out.status.success(),
        "degraded/isolated nvidia-smi must still exit 0"
    );
    let gpu_val = parse_single_line_json(&gpu_out, "amd-gpu-and-nv-isolated");
    assert_eq!(gpu_val["data"]["partial_degraded"], true);
    assert_eq!(gpu_val["data"]["collectors"]["amd_gpu"]["status"], "ok");
    assert_eq!(
        gpu_val["data"]["collectors"]["nvidia_gpu"]["status"],
        "timeout"
    );
    assert_eq!(
        gpu_val["data"]["collectors"]["nvidia_gpu"]["collector_status"],
        "timeout_isolated"
    );
    assert!(gpu_val["data"]["collectors"]["nvidia_gpu"]["detail"]
        .as_str()
        .unwrap()
        .contains("collector_status=timeout_isolated"));

    let faults = gpu_val["data"]["fault_timeline"].as_array().unwrap();
    assert!(faults
        .iter()
        .any(|f| f["source"] == "amd_gpu" && f["severity"] == "critical"));
    assert!(faults
        .iter()
        .any(|f| f["summary"].as_str().unwrap_or("").contains("GPU reset")));
    assert!(faults.iter().any(|f| f["summary"]
        .as_str()
        .unwrap_or("")
        .contains("PCIe link downgraded")));
}

#[test]
fn e2e_v080_baseline_delta_context_and_api_grab_neutral_root_budget() {
    let env = V080TestEnv::new("delta-grab");
    let boot_id = "dddddddd-1111-2222-3333-444444444444";
    env.write_base_host(boot_id, "secret-host-01");
    env.write_sysfs(
        "sys/devices/system/edac/mc/mc0/dimm0/dimm_label",
        b"DIMM_A1\n",
    );
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ce_count", b"3\n");
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"0\n");

    let state = env.state_arg();
    let cfg = env.config_arg();

    // Step 1: Capture baseline JSON
    let base_out = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--collectors",
        "edac,thermal,host",
        "--state-dir",
        &state,
    ]);
    assert!(base_out.status.success());
    let base_path = env.root.join("baseline.json");
    fs::write(&base_path, &base_out.stdout).expect("write baseline.json");

    // Step 2: Mutate sysfs to simulate new stress faults (EDAC UE + thermal throttle)
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"2\n");
    env.write_sysfs(
        "sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count",
        b"4\n",
    );

    let delta_out = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--collectors",
        "edac,thermal,host",
        "--since-baseline",
        base_path.to_str().unwrap(),
        "--correlation-id",
        "batch-20261221-step-07",
        "--context-json",
        r#"{"batch_id":"b-77","workload":"linpack","api_key":"super-secret-value","hostname":"secret-host-01"}"#,
        "--state-dir",
        &state,
    ]);
    assert!(delta_out.status.success());
    let delta_val = parse_single_line_json(&delta_out, "delta-with-context");
    let data = &delta_val["data"];
    assert_eq!(data["correlation_id"], "batch-20261221-step-07");
    assert_eq!(data["context"]["fields"]["batch_id"], "b-77");
    assert_eq!(data["context"]["fields"]["api_key"], "REDACTED");
    let bd = &data["baseline_delta"];
    assert_eq!(bd["reboot_detected"], false);
    assert_eq!(bd["has_new_anomalies"], true);
    assert!(bd["new_critical_count"].as_u64().unwrap() >= 1);
    assert_eq!(
        bd["preexisting_fault_count"], 1,
        "unchanged EDAC CE=3 must be preexisting"
    );
    assert!(bd["counter_deltas"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["metric"] == "edac_ue" && c["delta"] == 2 && c["status"] == "increased"));

    // Step 3: Write huge live kernel log & test `api grab --api 1` with `--neutral-root`, `--max-archive-bytes`, `--context-json`
    let mut big_ring = vec![0xA5u8; 64 * 1024];
    for (idx, b) in big_ring.iter_mut().enumerate() {
        *b = ((idx * 31 + 17) & 0xFF) as u8;
    }
    fs::write(env.state_dir.join("blackbox.ring"), &big_ring).expect("write ring");
    let grab_out_path = env.root.join("neutral-out.tar.gz");
    let grab_out = env.run_hwbox(&[
        "api",
        "grab",
        "--api",
        "1",
        "--request-id",
        "grab-v080-01",
        "--no-collect",
        "--redact",
        "--neutral-root",
        "diag-bundle-01",
        "--max-archive-bytes",
        "16K",
        "--collectors",
        "edac,thermal,host",
        "--correlation-id",
        "batch-20261221-step-07",
        "--context-json",
        r#"{"batch_id":"b-77","secret_token":"never-leak","hostname":"secret-host-01"}"#,
        "-o",
        grab_out_path.to_str().unwrap(),
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(
        grab_out.status.success(),
        "api grab failed: {}",
        String::from_utf8_lossy(&grab_out.stdout)
    );
    let grab_val = parse_single_line_json(&grab_out, "api-grab");
    assert_eq!(grab_val["ok"], true);
    assert_eq!(grab_val["action"], "grab");
    assert_eq!(grab_val["mode"], "rw");
    assert_eq!(grab_val["request_id"], "grab-v080-01");
    let gd = &grab_val["data"];
    assert_eq!(gd["archive_root"], "diag-bundle-01");
    assert_eq!(gd["neutral_root"], "diag-bundle-01");
    assert_eq!(gd["context_included"], true);
    assert_eq!(gd["correlation_id"], "batch-20261221-step-07");
    let size_bytes = gd["size_bytes"].as_u64().unwrap();
    assert!(
        size_bytes <= 16_384,
        "archive exceeded 16 KiB budget: {size_bytes}"
    );
    assert_eq!(gd["truncation_report"]["truncated"], true);
    assert!(gd["duration_ms"].is_u64());
    assert!(gd["degraded_collectors"].is_array());
    assert!(gd["missing_collectors"].is_array());

    // Verify actual tar.gz SHA-256, neutral root, zero secret/brand leaks, and intact core files
    let raw_tar = fs::read(&grab_out_path).expect("read written tar.gz");
    assert_eq!(raw_tar.len() as u64, size_bytes);
    assert_eq!(sha256_hex(&raw_tar), gd["sha256"].as_str().unwrap());
    let members = unpack_tar_gz(&grab_out_path);
    for path in members.keys() {
        assert!(
            path.starts_with("diag-bundle-01/"),
            "every member must sit under neutral root: {path}"
        );
        assert!(!path.contains(".."), "no path traversal allowed: {path}");
    }
    assert!(members.contains_key("diag-bundle-01/manifest.json"));
    assert!(members.contains_key("diag-bundle-01/context.json"));
    assert!(members.contains_key("diag-bundle-01/live/live_report.json"));
    assert!(
        !members.contains_key("diag-bundle-01/raw/blackbox_full.ring"),
        "Tier 3 full ring should be dropped first under 16 KiB budget"
    );

    let ctx_text = String::from_utf8_lossy(&members["diag-bundle-01/context.json"]);
    assert!(
        !ctx_text.contains("never-leak"),
        "secret must never leak into context.json"
    );
    assert!(
        !ctx_text.contains("secret-host-01"),
        "hostname must be redacted in context.json"
    );

    let summary_text = String::from_utf8_lossy(&members["diag-bundle-01/GRAB_SUMMARY.txt"]);
    assert!(
        !summary_text.to_ascii_lowercase().contains("hwbox"),
        "neutral mode GRAB_SUMMARY.txt must not leak product branding: {summary_text}"
    );
    let manifest_val: Value =
        serde_json::from_slice(&members["diag-bundle-01/manifest.json"]).expect("manifest json");
    assert_eq!(manifest_val["neutral_root"], "diag-bundle-01");
    assert_eq!(manifest_val["truncation_report"]["truncated"], true);

    // Step 4: Verify 0.7.0 backward-compatible `grab --no-collect --history --redact --json` omits v0.8.0 optional fields
    let compat_out_path = env.root.join("compat-v070.tar.gz");
    let compat_out = env.run_hwbox(&[
        "grab",
        "--no-collect",
        "--history",
        "--redact",
        "--json",
        "-o",
        compat_out_path.to_str().unwrap(),
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(compat_out.status.success());
    let compat_val = parse_single_line_json(&compat_out, "grab-v070-compat");
    let compat_obj = compat_val.as_object().unwrap();
    assert_eq!(compat_obj["ok"], json!(true));
    assert!(!compat_obj.contains_key("neutral_root"));
    assert!(!compat_obj.contains_key("truncation_report"));
    assert!(!compat_obj.contains_key("requested_collectors"));
    assert!(!compat_obj.contains_key("skipped_collectors"));
    assert!(!compat_obj.contains_key("correlation_id"));
    assert!(!compat_obj.contains_key("context_included"));
    assert!(!compat_obj.contains_key("duration_ms"));

    // Verify all 18 collectors returned on v0.7.0 `api diagnostics --api 1 --history` without optional v0.8.0 fields
    let diag070 = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--state-dir",
        &state,
    ]);
    assert!(diag070.status.success());
    let diag070_val = parse_single_line_json(&diag070, "diag-v070-compat");
    let d070 = diag070_val["data"].as_object().unwrap();
    assert!(!d070.contains_key("since_utc"));
    assert!(!d070.contains_key("until_utc"));
    assert!(!d070.contains_key("requested_collectors"));
    assert!(!d070.contains_key("skipped_collectors"));
    assert!(!d070.contains_key("correlation_id"));
    assert!(!d070.contains_key("context"));
    assert!(!d070.contains_key("baseline_delta"));
    let keys: BTreeSet<&str> = d070["collectors"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys.len(), 18);
    assert!(keys.contains("amd_gpu"));
    assert!(keys.contains("nvidia_gpu"));
}

#[test]
fn e2e_v080_redteam_regressions_time_window_live_counters_same_minute_mcelog_and_timeout_isolation()
{
    let env = V080TestEnv::new("rt-regressions-1");
    let boot1 = "11111111-2222-3333-4444-555555555501";
    let boot2 = "11111111-2222-3333-4444-555555555502";
    env.write_base_host(boot1, "node-rt-reg");

    // 1. Live untimed CurrentBoot counters + AMD GPU (power-only throttle + PCIe downgrade + UMC UE)
    let amd_dir = pci_bdf_dirname("0000:03:00.0");
    env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/vendor"),
        b"0x1002\n",
    );
    env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/device"),
        b"0x74a1\n",
    );
    env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/class"),
        b"0x038000\n",
    );
    env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/ras/umc_err_count"),
        b"ue: 2\nce: 0\n",
    );
    env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/current_link_speed"),
        b"8.0 GT/s PCIe\n",
    );
    env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/current_link_width"),
        b"8\n",
    );
    env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/max_link_speed"),
        b"16.0 GT/s PCIe\n",
    );
    env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/max_link_width"),
        b"16\n",
    );
    // Bit 0 = PROCHOT/power_ppt (power-only throttling)
    env.write_sysfs(
        &format!("sys/bus/pci/devices/{amd_dir}/throttle_status"),
        b"0x00000001\n",
    );
    env.write_sysfs(
        "sys/devices/system/edac/mc/mc0/dimm0/dimm_label",
        b"DIMM_A1\n",
    );
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ce_count", b"1\n");
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"0\n");

    let state = env.state_arg();
    let base_out = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--collectors",
        "gpu,pcie,edac,sel,thermal",
        "--state-dir",
        &state,
    ]);
    assert!(base_out.status.success());
    let base_path = env.root.join("base.json");
    fs::write(&base_path, &base_out.stdout).expect("write base.json");

    // Mutate live sysfs: EDAC UE=2, CE=5, plus journald same-minute out-of-window events + mcelog TIME block
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ce_count", b"5\n");
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"2\n");
    env.write_sysfs(
        "sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count",
        b"4\n",
    );
    env.write_sysfs("var/log/journal/keep", b"");
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_list_boots.txt",
        format!("0 {boot1} Mon 2026-12-21 00:00:00 UTC \u{2014} Mon 2026-12-21 12:00:00 UTC\n")
            .as_bytes(),
    );
    // Two out-of-window Xid 79 lines in same minute (01:00:10Z and 01:00:50Z) around [01:00:20Z, 01:00:40Z]
    // plus one boundary OOM (01:00:20Z) and one out-of-window OOM (01:00:41Z) in same minute!
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_boot_0.txt",
        b"2026-12-21T01:00:10Z node-rt-reg kernel: NVRM: Xid (PCI:0000:81:00): 79, GPU has fallen off the bus.\n\
          2026-12-21T01:00:50Z node-rt-reg kernel: NVRM: Xid (PCI:0000:81:00): 79, GPU has fallen off the bus.\n\
          2026-12-21T01:00:20Z node-rt-reg kernel: Out of memory: Killed process 1001 (in-window-proc) total-vm:1024kB\n\
          2026-12-21T01:00:41Z node-rt-reg kernel: Out of memory: Killed process 2002 (out-of-window-proc-very-long-name) total-vm:2048kB\n",
    );
    // Standard /var/log/mcelog with TIME 1797814830 == 2026-12-21T01:00:30Z (inside [01:00:20Z, 01:00:40Z])
    // and an out-of-window block at TIME 1797814855 == 2026-12-21T01:00:55Z.
    env.write_sysfs(
        "var/log/mcelog",
        b"Hardware event. This is not a software error.\n\
          MCE 0\n\
          CPU 0 BANK 4 TSC 1000\n\
          TIME 1797814830 Mon Dec 21 01:00:30 2026\n\
          STATUS fe00000000010090 MCGSTATUS 0\n\
          \n\
          Hardware event. This is not a software error.\n\
          MCE 1\n\
          CPU 1 BANK 7 TSC 2000\n\
          TIME 1797814855 Mon Dec 21 01:00:55 2026\n\
          STATUS fe00000000010090 MCGSTATUS 0\n",
    );

    let win_out = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--since-utc",
        "2026-12-21T01:00:20Z",
        "--until-utc",
        "2026-12-21T01:00:40Z",
        "--collectors",
        "gpu,pcie,edac,sel,thermal,journald_history",
        "--since-baseline",
        base_path.to_str().unwrap(),
        "--state-dir",
        &state,
    ]);
    assert!(win_out.status.success());
    let win_val = parse_single_line_json(&win_out, "w1-w6-regressions");
    let data = &win_val["data"];
    let faults = data["fault_timeline"].as_array().unwrap();

    // P0-1: untimed CurrentBoot live counters MUST be retained under --since-utc/--until-utc!
    assert!(
        faults
            .iter()
            .any(|f| f["source"] == "edac_sysfs" && f["severity"] == "critical"),
        "live EDAC UE must survive active time window: {faults:?}"
    );
    assert!(
        faults.iter().any(|f| f["source"] == "thermal_sysfs"),
        "live thermal throttle must survive active time window: {faults:?}"
    );
    assert!(
        faults
            .iter()
            .any(|f| f["source"] == "amd_gpu" && f["category"] == "power_limit"),
        "AMD GPU power-only throttling must classify as power_limit: {faults:?}"
    );

    // P1-1: same-minute out-of-window Xid 79 (01:00:10Z & 01:00:50Z) MUST NOT leak into [01:00:20Z, 01:00:40Z]
    assert!(
        !faults
            .iter()
            .any(|f| f["summary"].as_str().unwrap_or("").contains("Xid")),
        "same-minute out-of-window Xid 79 leaked into window: {faults:?}"
    );
    // P1-1: boundary OOM (01:00:20Z) must have exact count=1 and NOT merge 01:00:41Z excerpt
    let oom = faults
        .iter()
        .find(|f| f["category"] == "resource_exhaustion")
        .expect("in-window OOM retained");
    assert_eq!(
        oom["count"], 1,
        "out-of-window same-minute OOM must not inflate count"
    );
    assert_eq!(oom["last_seen_at"], "2026-12-21T01:00:20Z");
    assert!(oom["raw_excerpt"]
        .as_str()
        .unwrap()
        .contains("in-window-proc"));

    // P1-4: standard mcelog TIME block inside window retained; outside window dropped
    let mce_faults: Vec<&Value> = faults.iter().filter(|f| f["source"] == "mcelog").collect();
    assert_eq!(
        mce_faults.len(),
        1,
        "exactly 1 in-window mcelog TIME block expected: {mce_faults:?}"
    );
    assert_eq!(mce_faults[0]["first_seen_at"], "2026-12-21T01:00:30Z");

    // P1-2: AMD GPU PCIe downgrade maps to pcie_link_down (NOT amd_gpu_ras_ce)
    let bd = &data["baseline_delta"];
    assert_eq!(bd["has_new_anomalies"], true);
    let deltas = bd["counter_deltas"].as_array().unwrap();
    assert!(deltas
        .iter()
        .any(|c| c["metric"] == "edac_ue" && c["delta"] == 2));
    assert!(deltas
        .iter()
        .any(|c| c["metric"] == "edac_ce" && c["delta"] == 4));
    assert!(deltas
        .iter()
        .any(|c| c["metric"] == "thermal_throttle" && c["delta"] == 4));
    assert!(deltas.iter().any(|c| c["metric"] == "pcie_link_down"));
    assert!(
        !deltas.iter().any(|c| c["metric"] == "amd_gpu_ras_ce"),
        "AMD GPU PCIe downgrade must NOT map to amd_gpu_ras_ce: {deltas:?}"
    );

    // P1-3: Simulate reboot (boot_id changes to boot2) with recurring AMD GPU UMC UE=2 -> MUST trigger has_new_anomalies=true!
    env.write_sysfs(
        "proc/sys/kernel/random/boot_id",
        format!("{boot2}\n").as_bytes(),
    );
    env.write_sysfs("proc/uptime", b"60.00 120.00\n");
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ce_count", b"0\n");
    env.write_sysfs("sys/devices/system/edac/mc/mc0/dimm0/dimm_ue_count", b"0\n");
    env.write_sysfs(
        "sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count",
        b"0\n",
    );
    let reboot_out = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--collectors",
        "amd_gpu,host_memory",
        "--since-baseline",
        base_path.to_str().unwrap(),
        "--state-dir",
        &state,
    ]);
    assert!(reboot_out.status.success());
    let reboot_val = parse_single_line_json(&reboot_out, "post-reboot-amd-ue");
    let rbd = &reboot_val["data"]["baseline_delta"];
    assert_eq!(rbd["reboot_detected"], true);
    assert_eq!(rbd["has_new_anomalies"], true);
    assert!(rbd["counter_deltas"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["metric"] == "amd_gpu_ras_ue"
            && c["delta"] == 2
            && c["status"] == "reset_or_wrapped"));
    assert!(rbd["new_faults"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["source"] == "amd_gpu"
            && f["kind"] == "reset_or_wrapped"
            && f["delta_count"] == 2));

    // P1-5 & P1-6: journalctl_list_boots & last_x timeout_isolated must propagate even with proc_boot_id present!
    env.write_sysfs(
        "hwbox_fixture/cmd/journalctl_list_boots.json",
        br#"{"status":"timeout_isolated","pgid":4242,"reaped":false,"duration_ms":500}"#,
    );
    env.write_sysfs(
        "hwbox_fixture/cmd/last_x.json",
        br#"{"status":"timeout_isolated","pgid":4243,"reaped":false,"duration_ms":500}"#,
    );
    let _ = fs::remove_file(
        env.sysroot
            .join("hwbox_fixture/cmd/journalctl_list_boots.txt"),
    );
    let iso_out = env.run_hwbox(&[
        "api",
        "diagnostics",
        "--api",
        "1",
        "--history",
        "--collectors",
        "journald_history,boot_history",
        "--state-dir",
        &state,
    ]);
    assert!(iso_out.status.success());
    let iso_val = parse_single_line_json(&iso_out, "journal-and-last-timeout-isolated");
    assert_eq!(iso_val["data"]["partial_degraded"], true);
    assert_eq!(
        iso_val["data"]["collectors"]["journald_history"]["status"],
        "timeout"
    );
    assert_eq!(
        iso_val["data"]["collectors"]["journald_history"]["collector_status"],
        "timeout_isolated"
    );
    assert_eq!(
        iso_val["data"]["collectors"]["boot_history"]["status"],
        "timeout"
    );
    assert_eq!(
        iso_val["data"]["collectors"]["boot_history"]["collector_status"],
        "timeout_isolated"
    );
}

#[test]
fn e2e_v080_redteam_regressions_neutral_pstore_zlib_budget_and_api_grab_error_mode() {
    let env = V080TestEnv::new("rt-regressions-2");
    env.write_base_host("eeeeeeee-1111-2222-3333-444444444444", "node-neutral-rt");

    // Seed an incident containing extensionless pstore text + zlib-compressed .enc.z with brand strings!
    let inc_id = "20261221T010000Z-11111111";
    let inc_dir = env.state_dir.join("incidents").join(inc_id);
    let pstore_dir = inc_dir.join("raw").join("pstore");
    fs::create_dir_all(&pstore_dir).expect("create pstore dir");
    let inc_report = IncidentReport {
        schema_version: REPORT_SCHEMA_VERSION,
        incident_id: inc_id.to_string(),
        kind: IncidentKind::BootCollect,
        created_at_s: 1_797_814_800,
        boot_id: "eeeeeeee-1111-2222-3333-444444444444".to_string(),
        prev_boot_id: None,
        host: HostSummary {
            hostname: "node-neutral-rt".to_string(),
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
        serde_json::to_vec_pretty(&inc_report).unwrap(),
    )
    .expect("write report.json");
    fs::write(
        pstore_dir.join("dmesg-efi-1"),
        b"kernel: hwbox-watch triggered in /var/lib/hwbox and /etc/hwbox\n",
    )
    .expect("write plain pstore");
    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(b"kernel: hwbox-watch compressed log under /var/lib/hwbox/state\n")
        .unwrap();
    let zbytes = zenc.finish().unwrap();
    fs::write(pstore_dir.join("dmesg-efi-valid.enc.z"), &zbytes).expect("write zlib pstore");

    // Add a large blackbox.ring so tight budget drops it and must flip full_ring_included=false
    let mut big_ring = vec![0u8; 64 * 1024];
    for (i, b) in big_ring.iter_mut().enumerate() {
        *b = ((i * 73 + 11) & 0xFF) as u8;
    }
    fs::write(env.state_dir.join("blackbox.ring"), &big_ring).expect("write big ring");

    let state = env.state_arg();
    let cfg = env.config_arg();
    let out_tar = env.root.join("neutral-pstore.tar.gz");
    let grab = env.run_hwbox(&[
        "api",
        "grab",
        "--api",
        "1",
        "--no-collect",
        "--redact",
        "--neutral-root",
        "diag-clean-01",
        "--max-archive-bytes",
        "16K",
        "-o",
        out_tar.to_str().unwrap(),
        "--config",
        &cfg,
        "--state-dir",
        &state,
    ]);
    assert!(
        grab.status.success(),
        "api grab failed: {}",
        String::from_utf8_lossy(&grab.stdout)
    );
    let grab_val = parse_single_line_json(&grab, "neutral-pstore-grab");
    assert_eq!(grab_val["data"]["full_ring_included"], false);
    assert!(
        grab_val["data"]["truncation_report"]["final_archive_bytes"]
            .as_u64()
            .unwrap()
            > 0
    );

    let members = unpack_tar_gz(&out_tar);
    // P1-8: Check extensionless pstore text & decompressed .enc.z have ZERO brand tokens!
    let plain_pstore = String::from_utf8_lossy(
        &members["diag-clean-01/incidents/20261221T010000Z-11111111/raw/pstore/dmesg-efi-1"],
    );
    assert!(
        !plain_pstore.to_ascii_lowercase().contains("hwbox"),
        "extensionless pstore leaked brand token: {plain_pstore}"
    );
    let z_member = &members
        ["diag-clean-01/incidents/20261221T010000Z-11111111/raw/pstore/dmesg-efi-valid.enc.z"];
    let mut zdec = flate2::read::ZlibDecoder::new(z_member.as_slice());
    let mut ztext = String::new();
    zdec.read_to_string(&mut ztext)
        .expect("decompress scrubbed .enc.z");
    assert!(
        !ztext.to_ascii_lowercase().contains("hwbox"),
        "zlib pstore .enc.z leaked brand token: {ztext}"
    );

    // P2-4 & P2-5: GRAB_SUMMARY.txt has === ARCHIVE BUDGET ===, manifest has full_ring_included=false and non-zero final_archive_bytes
    let summary = String::from_utf8_lossy(&members["diag-clean-01/GRAB_SUMMARY.txt"]);
    assert!(
        summary.contains("=== ARCHIVE BUDGET ==="),
        "GRAB_SUMMARY.txt must include === ARCHIVE BUDGET === when truncated: {summary}"
    );
    let manifest: Value =
        serde_json::from_slice(&members["diag-clean-01/manifest.json"]).expect("manifest json");
    assert_eq!(manifest["full_ring_included"], false);
    assert!(
        manifest["truncation_report"]["final_archive_bytes"]
            .as_u64()
            .unwrap()
            > 0,
        "manifest final_archive_bytes must never be 0 on non-empty archive"
    );
    let cfg_redacted = String::from_utf8_lossy(&members["diag-clean-01/config_redacted.toml"]);
    assert!(
        !cfg_redacted.contains("\n\n#"),
        "config_redacted.toml must not have double-newline header: {cfg_redacted}"
    );

    // P2-3: `api grab` parse-stage error returns mode="rw" and missing --context-json returns code="not_found"
    let bad_parse = env.run_hwbox(&[
        "api",
        "grab",
        "--api",
        "1",
        "--neutral-root",
        "../escape",
        "--state-dir",
        &state,
    ]);
    assert_eq!(bad_parse.status.code(), Some(1));
    let bad_parse_val = parse_single_line_json(&bad_parse, "api-grab-early-mode");
    assert_eq!(bad_parse_val["mode"], "rw");
    assert_eq!(bad_parse_val["error"]["code"], "usage");

    let missing_ctx = env.run_hwbox(&[
        "api",
        "grab",
        "--api",
        "1",
        "--context-json",
        env.root.join("nonexistent-ctx.json").to_str().unwrap(),
        "--state-dir",
        &state,
    ]);
    assert_eq!(missing_ctx.status.code(), Some(1));
    let missing_ctx_val = parse_single_line_json(&missing_ctx, "api-grab-missing-ctx");
    assert_eq!(missing_ctx_val["mode"], "rw");
    assert_eq!(missing_ctx_val["error"]["code"], "not_found");
}
