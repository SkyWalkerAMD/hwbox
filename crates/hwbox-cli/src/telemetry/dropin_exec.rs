//! Neutral `exec-json` Drop-in provider with RFC 6901 JSON Pointer mapping
//! and strict pre-spawn executable trust validation.

use std::fmt;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use hwbox_os::fs_atomic::verify_trusted_executable;
use hwbox_os::Clock;
use hwbox_proto::api::sanitize_json_value;
use hwbox_proto::ingest::{
    IngestFrameV1, THROTTLE_FAN_FAULT, THROTTLE_POWER_LIMIT, THROTTLE_PROCHOT,
    THROTTLE_PSU_REDUNDANCY_LOST, THROTTLE_THERMAL, THROTTLE_VRM_ALERT,
};
use serde_json::Value;

use crate::config::{DropinFieldMap, DropinProviderConfig};

const MAX_PROVIDER_STDOUT_BYTES: usize = 1024 * 1024;
const POLL_SLEEP_MS: u64 = 5;

/// Structured non-fatal outcome errors for drop-in `exec-json` execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropinExecError {
    InvalidConfig(String),
    SecurityRejected(String),
    SpawnFailed(String),
    Timeout { timeout_ms: u64 },
    NonZeroExit(Option<i32>),
    InvalidJson(String),
    NotOk,
}

impl fmt::Display for DropinExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(m) => write!(f, "invalid provider config: {m}"),
            Self::SecurityRejected(m) => write!(f, "executable rejected by security policy: {m}"),
            Self::SpawnFailed(m) => write!(f, "failed to spawn provider: {m}"),
            Self::Timeout { timeout_ms } => write!(f, "provider timed out after {timeout_ms} ms"),
            Self::NonZeroExit(code) => write!(f, "provider exited non-zero ({code:?})"),
            Self::InvalidJson(m) => write!(f, "provider stdout is not valid JSON: {m}"),
            Self::NotOk => write!(f, "provider ok_pointer evaluated to false/non-true"),
        }
    }
}

/// Validate and execute a configured drop-in `exec-json` command, returning the parsed JSON
/// payload if security validation, exit status, JSON parsing, and optional `ok_pointer` all pass.
pub fn execute_dropin(
    cfg: &DropinProviderConfig,
    clock: &dyn Clock,
) -> Result<Value, DropinExecError> {
    if cfg.command.is_empty() {
        return Err(DropinExecError::InvalidConfig(
            "command must not be empty".to_string(),
        ));
    }

    let val =
        run_trusted_json_command(&cfg.command, cfg.require_root_owned, cfg.timeout_ms, clock)?;

    if let Some(ptr) = &cfg.ok_pointer {
        if !ptr.is_empty() {
            match val.pointer(ptr) {
                Some(Value::Bool(true)) => {}
                _ => return Err(DropinExecError::NotOk),
            }
        }
    }

    Ok(val)
}

/// Validate security and execute a drop-in provider's optional `baseline_command`,
/// returning sanitized JSON on success or `None` on any failure.
pub fn run_baseline_command(cfg: &DropinProviderConfig, clock: &dyn Clock) -> Option<Value> {
    let cmd = cfg.baseline_command.as_ref()?;
    if cmd.is_empty() {
        return None;
    }
    run_trusted_json_command(cmd, cfg.require_root_owned, cfg.timeout_ms, clock)
        .ok()
        .map(sanitize_json_value)
}

/// Execute an already-validated command with a scrubbed environment and hard timeout,
/// returning its parsed JSON stdout.
pub(crate) fn run_trusted_json_command(
    cmd: &[String],
    require_root_owned: bool,
    timeout_ms: u64,
    clock: &dyn Clock,
) -> Result<Value, DropinExecError> {
    if cmd.is_empty() {
        return Err(DropinExecError::InvalidConfig(
            "command must not be empty".to_string(),
        ));
    }

    verify_trusted_executable(Path::new(&cmd[0]), require_root_owned)
        .map_err(|e| DropinExecError::SecurityRejected(e.to_string()))?;

    let stdout = run_scrubbed_command_bytes(&cmd[0], &cmd[1..], timeout_ms, clock)?;
    serde_json::from_slice::<Value>(&stdout)
        .map_err(|e| DropinExecError::InvalidJson(e.to_string()))
}

/// Spawn a command with `env_clear()`, minimal `PATH`, `LC_ALL=C`, bounded stdout
/// collection, and `Clock`-enforced timeout killing+reaping the child (zero zombies).
pub(crate) fn run_scrubbed_command_bytes(
    exe: &str,
    args: &[String],
    timeout_ms: u64,
    clock: &dyn Clock,
) -> Result<Vec<u8>, DropinExecError> {
    let mut command = Command::new(exe);
    command
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    #[cfg(not(windows))]
    {
        command.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    }

    #[cfg(windows)]
    {
        if let Some(sys_root) = std::env::var_os("SystemRoot") {
            let sys32 = Path::new(&sys_root).join("System32");
            command.env("SystemRoot", &sys_root);
            command.env("PATH", sys32);
        } else {
            command.env("PATH", r"C:\Windows\System32");
        }
        if let Some(drive) = std::env::var_os("SystemDrive") {
            command.env("SystemDrive", drive);
        }
    }

    let mut child = command
        .spawn()
        .map_err(|e| DropinExecError::SpawnFailed(format!("{exe}: {e}")))?;

    let stdout_pipe = child.stdout.take();
    let reader_handle = thread::spawn(move || -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(pipe) = stdout_pipe {
            let mut limited = pipe.take(MAX_PROVIDER_STDOUT_BYTES as u64);
            let _ = limited.read_to_end(&mut out);
        }
        out
    });

    let effective_timeout_ms = if timeout_ms == 0 { 1500 } else { timeout_ms };
    let start_ms = clock.now_monotonic_ms();

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if clock.now_monotonic_ms().saturating_sub(start_ms) >= effective_timeout_ms {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Detach reader thread rather than joining so a forked grandchild
                    // inheriting stdout cannot block timeout return indefinitely.
                    drop(reader_handle);
                    return Err(DropinExecError::Timeout {
                        timeout_ms: effective_timeout_ms,
                    });
                }
                thread::sleep(Duration::from_millis(POLL_SLEEP_MS));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(reader_handle);
                return Err(DropinExecError::SpawnFailed(format!(
                    "failed waiting on {exe}: {e}"
                )));
            }
        }
    };

    let stdout = reader_handle.join().unwrap_or_default();
    if !status.success() {
        return Err(DropinExecError::NonZeroExit(status.code()));
    }
    Ok(stdout)
}

/// Apply RFC 6901 JSON Pointer field mappings from `root` onto `frame`.
///
/// Any missing pointer or `Value::Null` leaves the corresponding `presence_mask` bit
/// unchanged (0) — NEVER fabricates zero readings. Returns the count of fields populated.
pub fn apply_json_map_to_frame(
    root: &Value,
    map: &DropinFieldMap,
    frame: &mut IngestFrameV1,
) -> usize {
    let mut populated = 0usize;

    if let Some(mw) = extract_scaled_u32(root, &map.pkg_power_w, 1000.0) {
        frame.set_pkg_power_mw(Some(mw));
        populated += 1;
    }
    if let Some(mw) = extract_scaled_u32(root, &map.dram_power_w, 1000.0) {
        frame.set_dram_power_mw(Some(mw));
        populated += 1;
    }
    if let Some(mw) = extract_scaled_u32(root, &map.psu_input_w, 1000.0) {
        frame.set_psu_input_mw(Some(mw));
        populated += 1;
    }
    if let Some(mc) = extract_scaled_i32(root, &map.cpu_temp_max_c, 1000.0) {
        frame.set_cpu_temp_max_mc(Some(mc));
        populated += 1;
    }
    if let Some(mc) = extract_scaled_i32(root, &map.tjmax_c, 1000.0) {
        frame.set_tjmax_mc(Some(mc));
        populated += 1;
    }
    if let Some(mc) = extract_scaled_i32(root, &map.dimm_temp_max_c, 1000.0) {
        frame.set_dimm_temp_max_mc(Some(mc));
        populated += 1;
    }
    if let Some(mc) = extract_scaled_i32(root, &map.vrm_temp_max_c, 1000.0) {
        frame.set_vrm_temp_max_mc(Some(mc));
        populated += 1;
    }
    if let Some(mhz) = extract_scaled_u32(root, &map.core_mhz_avg, 1.0) {
        frame.set_core_mhz_avg(Some(mhz));
        populated += 1;
    }
    if let Some(mhz) = extract_scaled_u32(root, &map.core_mhz_max, 1.0) {
        frame.set_core_mhz_max(Some(mhz));
        populated += 1;
    }
    if let Some(mv) = extract_scaled_u32(root, &map.vcore_v, 1000.0) {
        frame.set_vcore_mv(Some(mv));
        populated += 1;
    }
    if let Some(mhz) = extract_scaled_u32(root, &map.uncore_mhz, 1.0) {
        frame.set_uncore_mhz(Some(mhz));
        populated += 1;
    }
    if let Some(mts) = extract_scaled_u32(root, &map.mem_mts, 1.0) {
        frame.set_mem_mts(Some(mts));
        populated += 1;
    }
    if let Some(bp) = extract_pct_bp(root, &map.cpu_busy_pct) {
        frame.set_cpu_busy_bp(Some(bp));
        populated += 1;
    }
    if let Some(bp) = extract_pct_bp(root, &map.mem_used_pct) {
        frame.set_mem_used_bp(Some(bp));
        populated += 1;
    }
    if let Some(mw) = extract_scaled_u32(root, &map.ppt_limit_w, 1000.0) {
        frame.set_ppt_limit_mw(Some(mw));
        populated += 1;
    }

    let mut throttle_observed = false;
    let mut throttle_bits = frame.throttle_flags_opt().unwrap_or(0);

    if let Some(b) = extract_bool(root, &map.prochot_bool) {
        throttle_observed = true;
        if b {
            throttle_bits |= THROTTLE_PROCHOT;
        }
    }

    if let Some(text) = extract_str(root, &map.throttle_text) {
        throttle_observed = true;
        let lower = text.to_ascii_lowercase();
        if lower.contains("prochot") {
            throttle_bits |= THROTTLE_PROCHOT;
        }
        if lower.contains("thermal") {
            throttle_bits |= THROTTLE_THERMAL;
        }
        if lower.contains("power") {
            throttle_bits |= THROTTLE_POWER_LIMIT;
        }
        if lower.contains("vrm") {
            throttle_bits |= THROTTLE_VRM_ALERT;
        }
        if lower.contains("fan") {
            throttle_bits |= THROTTLE_FAN_FAULT;
        }
    }

    if let Some(psu_kind) = extract_str(root, &map.psu_arrangement_kind) {
        throttle_observed = true;
        let lower = psu_kind.to_ascii_lowercase();
        if lower.contains("lost") || lower.contains("degraded") || lower.contains("single_fault") {
            throttle_bits |= THROTTLE_PSU_REDUNDANCY_LOST;
        }
    }

    if throttle_observed {
        frame.set_throttle_flags(Some(throttle_bits));
        populated += 1;
    }

    populated
}

fn pointer_value<'a>(root: &'a Value, ptr: &Option<String>) -> Option<&'a Value> {
    let p = ptr.as_deref()?;
    if p.is_empty() {
        return None;
    }
    let v = root.pointer(p)?;
    if v.is_null() {
        return None;
    }
    Some(v)
}

fn extract_f64(root: &Value, ptr: &Option<String>) -> Option<f64> {
    let v = pointer_value(root, ptr)?.as_f64()?;
    v.is_finite().then_some(v)
}

fn extract_scaled_u32(root: &Value, ptr: &Option<String>, scale: f64) -> Option<u32> {
    let scaled = (extract_f64(root, ptr)? * scale).round();
    if !scaled.is_finite() || scaled < 0.0 || scaled > u32::MAX as f64 {
        return None;
    }
    Some(scaled as u32)
}

fn extract_scaled_i32(root: &Value, ptr: &Option<String>, scale: f64) -> Option<i32> {
    let scaled = (extract_f64(root, ptr)? * scale).round();
    if !scaled.is_finite() || scaled < i32::MIN as f64 || scaled > i32::MAX as f64 {
        return None;
    }
    Some(scaled as i32)
}

fn extract_pct_bp(root: &Value, ptr: &Option<String>) -> Option<u16> {
    let scaled = (extract_f64(root, ptr)? * 100.0).round();
    if !scaled.is_finite() || scaled < 0.0 {
        return None;
    }
    Some((scaled as u64).min(10_000) as u16)
}

fn extract_bool(root: &Value, ptr: &Option<String>) -> Option<bool> {
    pointer_value(root, ptr)?.as_bool()
}

fn extract_str<'a>(root: &'a Value, ptr: &Option<String>) -> Option<&'a str> {
    pointer_value(root, ptr)?.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_os::SystemClock;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_json_file(tag: &str, body: &str) -> (PathBuf, PathBuf) {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-dropin-test-{}-{}-{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("payload.json");
        fs::write(&file, body).unwrap();
        (dir, file)
    }

    fn print_file_command(file: &Path) -> Vec<String> {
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
                .expect("locate cat binary");
            vec![
                cat.to_string_lossy().into_owned(),
                file.to_string_lossy().into_owned(),
            ]
        }
    }

    fn fail_command() -> Vec<String> {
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
    }

    #[test]
    fn apply_json_map_full_partial_and_null_never_fabricates() {
        let payload = serde_json::json!({
            "ok": true,
            "power": {
                "pkg_w": 285.5,
                "dram_w": null,
                "psu_in_w": 640.25,
                "ppt_w": 350.0
            },
            "thermal": {
                "cpu_max_c": 84.25,
                "tjmax_c": 100.0,
                "dimm_max_c": 51.5,
                "vrm_max_c": null,
                "prochot": true,
                "throttle": "thermal,power,vrm,fan"
            },
            "clock": {
                "core_avg_mhz": 4850.4,
                "core_max_mhz": 5200.0,
                "uncore_mhz": 3000.0,
                "vcore_v": 1.185,
                "mem_mts": 5600
            },
            "util": {
                "cpu_busy_pct": 92.75,
                "mem_used_pct": 64.5
            },
            "psu": {
                "arrangement": "degraded_single_fault"
            }
        });

        let map = DropinFieldMap {
            pkg_power_w: Some("/power/pkg_w".into()),
            dram_power_w: Some("/power/dram_w".into()),
            psu_input_w: Some("/power/psu_in_w".into()),
            cpu_temp_max_c: Some("/thermal/cpu_max_c".into()),
            tjmax_c: Some("/thermal/tjmax_c".into()),
            dimm_temp_max_c: Some("/thermal/dimm_max_c".into()),
            vrm_temp_max_c: Some("/thermal/vrm_max_c".into()),
            core_mhz_avg: Some("/clock/core_avg_mhz".into()),
            core_mhz_max: Some("/clock/core_max_mhz".into()),
            vcore_v: Some("/clock/vcore_v".into()),
            uncore_mhz: Some("/clock/uncore_mhz".into()),
            mem_mts: Some("/clock/mem_mts".into()),
            cpu_busy_pct: Some("/util/cpu_busy_pct".into()),
            mem_used_pct: Some("/util/mem_used_pct".into()),
            throttle_text: Some("/thermal/throttle".into()),
            prochot_bool: Some("/thermal/prochot".into()),
            psu_arrangement_kind: Some("/psu/arrangement".into()),
            ppt_limit_w: Some("/power/ppt_w".into()),
        };

        let mut frame = IngestFrameV1::new_telemetry(1, "boot-1", 100, 200);
        let n = apply_json_map_to_frame(&payload, &map, &mut frame);
        assert_eq!(n, 14);

        assert_eq!(frame.pkg_power_mw_opt(), Some(285_500));
        assert_eq!(frame.dram_power_mw_opt(), None); // null -> bit stays 0!
        assert_eq!(frame.psu_input_mw_opt(), Some(640_250));
        assert_eq!(frame.ppt_limit_mw_opt(), Some(350_000));
        assert_eq!(frame.cpu_temp_max_mc_opt(), Some(84_250));
        assert_eq!(frame.tjmax_mc_opt(), Some(100_000));
        assert_eq!(frame.dimm_temp_max_mc_opt(), Some(51_500));
        assert_eq!(frame.vrm_temp_max_mc_opt(), None); // null -> bit stays 0!
        assert_eq!(frame.core_mhz_avg_opt(), Some(4850));
        assert_eq!(frame.core_mhz_max_opt(), Some(5200));
        assert_eq!(frame.uncore_mhz_opt(), Some(3000));
        assert_eq!(frame.vcore_mv_opt(), Some(1185));
        assert_eq!(frame.mem_mts_opt(), Some(5600));
        assert_eq!(frame.cpu_busy_bp_opt(), Some(9275));
        assert_eq!(frame.mem_used_bp_opt(), Some(6450));

        let expected_throttle = THROTTLE_PROCHOT
            | THROTTLE_THERMAL
            | THROTTLE_POWER_LIMIT
            | THROTTLE_VRM_ALERT
            | THROTTLE_FAN_FAULT
            | THROTTLE_PSU_REDUNDANCY_LOST;
        assert_eq!(frame.throttle_flags_opt(), Some(expected_throttle));
    }

    #[test]
    fn execute_dropin_ok_not_ok_nonzero_and_security_reject() {
        let clock = SystemClock;

        // 1. Relative path rejected before spawning
        let bad_rel = DropinProviderConfig {
            name: "rel".into(),
            enabled: true,
            command: vec!["relative/bin".into()],
            require_root_owned: false,
            ..Default::default()
        };
        assert!(matches!(
            execute_dropin(&bad_rel, &clock),
            Err(DropinExecError::SecurityRejected(_))
        ));

        // 2. Valid JSON with ok_pointer = true
        let (dir_ok, file_ok) = temp_json_file(
            "ok",
            r#"{"ok":true,"metrics":{"pkg_w":240.0,"cpu_c":77.5}}"#,
        );
        let cfg_ok = DropinProviderConfig {
            name: "sim-ok".into(),
            enabled: true,
            command: print_file_command(&file_ok),
            baseline_command: Some(print_file_command(&file_ok)),
            timeout_ms: 2000,
            require_root_owned: false,
            ok_pointer: Some("/ok".into()),
            map: DropinFieldMap {
                pkg_power_w: Some("/metrics/pkg_w".into()),
                cpu_temp_max_c: Some("/metrics/cpu_c".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let val = execute_dropin(&cfg_ok, &clock).expect("valid dropin");
        assert_eq!(val["ok"], true);
        let baseline = run_baseline_command(&cfg_ok, &clock).expect("baseline json");
        assert_eq!(baseline["metrics"]["pkg_w"], 240.0);

        // 3. ok_pointer = false -> degraded NotOk (non-fatal)
        let (dir_no, file_no) = temp_json_file("notok", r#"{"ok":false,"reason":"busy"}"#);
        let cfg_no = DropinProviderConfig {
            command: print_file_command(&file_no),
            ..cfg_ok.clone()
        };
        assert_eq!(execute_dropin(&cfg_no, &clock), Err(DropinExecError::NotOk));

        // 4. Non-zero exit -> NonZeroExit (non-fatal)
        let cfg_fail = DropinProviderConfig {
            command: fail_command(),
            ..cfg_ok.clone()
        };
        assert!(matches!(
            execute_dropin(&cfg_fail, &clock),
            Err(DropinExecError::NonZeroExit(_))
        ));

        // 5. Deterministic timeout via advancing Clock -> kills & reaps child with zero flaky sleep
        struct AdvancingClock(AtomicU64);
        impl Clock for AdvancingClock {
            fn now_realtime_ns(&self) -> i64 {
                1_700_000_000_000_000_000
            }
            fn now_monotonic_ns(&self) -> u64 {
                self.0.fetch_add(1_000_000_000, Ordering::SeqCst)
            }
        }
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
        let cfg_timeout = DropinProviderConfig {
            command: slow_cmd,
            timeout_ms: 500,
            ..cfg_ok.clone()
        };
        let adv_clock = AdvancingClock(AtomicU64::new(0));
        assert_eq!(
            execute_dropin(&cfg_timeout, &adv_clock),
            Err(DropinExecError::Timeout { timeout_ms: 500 })
        );

        let _ = fs::remove_dir_all(&dir_ok);
        let _ = fs::remove_dir_all(&dir_no);
    }
}
