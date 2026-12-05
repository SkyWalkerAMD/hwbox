//! Neutral `exec-json` Drop-in provider with RFC 6901 JSON Pointer mapping
//! and strict pre-spawn executable trust validation.

use std::fmt;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use hwbox_os::fs_atomic::verify_trusted_executable;
use hwbox_os::{truncate_utf8_bytes, Clock};
use hwbox_proto::api::{sanitize_control_chars, sanitize_json_value};
use hwbox_proto::ingest::{
    IngestFrameV1, THROTTLE_FAN_FAULT, THROTTLE_POWER_LIMIT, THROTTLE_PROCHOT,
    THROTTLE_PSU_REDUNDANCY_LOST, THROTTLE_THERMAL, THROTTLE_VRM_ALERT,
};
use hwbox_proto::report::ProviderOcMetadata;
use serde_json::Value;

use crate::config::{
    DropinFieldMap, DropinProviderConfig, StringOrList, DEFAULT_DROPIN_BASELINE_MIN_TIMEOUT_MS,
    DEFAULT_DROPIN_TIMEOUT_MS,
};

const MAX_PROVIDER_STDOUT_BYTES: usize = 1024 * 1024;
const POLL_SLEEP_MS: u64 = 5;
const MAX_CO_PROFILE_BYTES: usize = 64;

/// Hard upper bound on total nodes expanded across wildcard (`*`) segments in a single
/// JSON Pointer expression, preventing DoS/OOM on hostile or pathological payloads.
pub const MAX_WILDCARD_NODES: usize = 4096;

/// Structured non-fatal outcome errors for drop-in `exec-json` execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropinExecError {
    InvalidConfig(String),
    SecurityRejected(String),
    SpawnFailed(String),
    Timeout { timeout_ms: u64 },
    Interrupted,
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
            Self::Interrupted => write!(f, "provider interrupted by shutdown signal"),
            Self::NonZeroExit(code) => write!(f, "provider exited non-zero ({code:?})"),
            Self::InvalidJson(m) => write!(f, "provider stdout is not valid JSON: {m}"),
            Self::NotOk => write!(f, "provider ok_pointer evaluated to false/non-true"),
        }
    }
}

fn is_stop_signaled(stop_flag: Option<&AtomicBool>) -> bool {
    stop_flag.is_some_and(|f| f.load(Ordering::Acquire)) || hwbox_os::is_shutdown_signaled()
}

/// Validate and execute a configured drop-in `exec-json` command, returning the parsed JSON
/// payload if security validation, exit status, JSON parsing, and optional `ok_pointer` all pass.
pub fn execute_dropin(
    cfg: &DropinProviderConfig,
    clock: &dyn Clock,
) -> Result<Value, DropinExecError> {
    execute_dropin_interruptible(cfg, clock, None)
}

/// Interruptible variant of [`execute_dropin`] that checks `stop_flag` (and process shutdown
/// signal state) before spawning and while polling the child, cleanly killing and reaping the
/// child with [`DropinExecError::Interrupted`] if a shutdown signal arrives mid-probe.
pub fn execute_dropin_interruptible(
    cfg: &DropinProviderConfig,
    clock: &dyn Clock,
    stop_flag: Option<&AtomicBool>,
) -> Result<Value, DropinExecError> {
    if is_stop_signaled(stop_flag) {
        return Err(DropinExecError::Interrupted);
    }
    if cfg.command.is_empty() {
        return Err(DropinExecError::InvalidConfig(
            "command must not be empty".to_string(),
        ));
    }

    let val = run_trusted_json_command_interruptible(
        &cfg.command,
        cfg.require_root_owned,
        cfg.timeout_ms,
        clock,
        stop_flag,
    )?;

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

/// Validate security, execute a drop-in provider's optional `baseline_command`,
/// enforce `ok_pointer` (when configured), and return sanitized JSON or a structured error.
pub fn run_baseline_command_checked(
    cfg: &DropinProviderConfig,
    clock: &dyn Clock,
) -> Result<Option<Value>, DropinExecError> {
    let Some(cmd) = cfg.baseline_command.as_ref() else {
        return Ok(None);
    };
    if cmd.is_empty() {
        return Ok(None);
    }
    let baseline_timeout_ms = effective_baseline_timeout_ms(cfg.timeout_ms);
    let val = run_trusted_json_command(cmd, cfg.require_root_owned, baseline_timeout_ms, clock)?;
    if let Some(ptr) = &cfg.ok_pointer {
        if !ptr.is_empty() && matches!(val.pointer(ptr), Some(Value::Bool(false))) {
            return Err(DropinExecError::NotOk);
        }
    }
    Ok(Some(sanitize_json_value(val)))
}

/// Resolve the effective timeout for a `baseline_command`: at least 5000 ms (or `5000` when 0).
pub(crate) fn effective_baseline_timeout_ms(configured_timeout_ms: u64) -> u64 {
    if configured_timeout_ms == 0 {
        DEFAULT_DROPIN_BASELINE_MIN_TIMEOUT_MS
    } else {
        configured_timeout_ms.max(DEFAULT_DROPIN_BASELINE_MIN_TIMEOUT_MS)
    }
}

/// Validate security and execute a drop-in provider's optional `baseline_command`,
/// returning sanitized JSON on success or `None` on any failure.
#[allow(dead_code)]
pub fn run_baseline_command(cfg: &DropinProviderConfig, clock: &dyn Clock) -> Option<Value> {
    run_baseline_command_checked(cfg, clock).ok().flatten()
}

/// Execute an already-validated command with a scrubbed environment and hard timeout,
/// returning its parsed JSON stdout.
pub(crate) fn run_trusted_json_command(
    cmd: &[String],
    require_root_owned: bool,
    timeout_ms: u64,
    clock: &dyn Clock,
) -> Result<Value, DropinExecError> {
    run_trusted_json_command_interruptible(cmd, require_root_owned, timeout_ms, clock, None)
}

/// Interruptible variant of [`run_trusted_json_command`].
pub(crate) fn run_trusted_json_command_interruptible(
    cmd: &[String],
    require_root_owned: bool,
    timeout_ms: u64,
    clock: &dyn Clock,
    stop_flag: Option<&AtomicBool>,
) -> Result<Value, DropinExecError> {
    if is_stop_signaled(stop_flag) {
        return Err(DropinExecError::Interrupted);
    }
    if cmd.is_empty() {
        return Err(DropinExecError::InvalidConfig(
            "command must not be empty".to_string(),
        ));
    }

    verify_trusted_executable(Path::new(&cmd[0]), require_root_owned)
        .map_err(|e| DropinExecError::SecurityRejected(e.to_string()))?;

    let stdout =
        run_scrubbed_command_bytes_interruptible(&cmd[0], &cmd[1..], timeout_ms, clock, stop_flag)?;
    match serde_json::from_slice::<Value>(&stdout) {
        Ok(val) => Ok(val),
        Err(e) => {
            if is_stop_signaled(stop_flag) {
                Err(DropinExecError::Interrupted)
            } else {
                Err(DropinExecError::InvalidJson(e.to_string()))
            }
        }
    }
}

/// Spawn a command with `env_clear()`, minimal `PATH`, `LC_ALL=C`, bounded stdout
/// collection, and `Clock`-enforced timeout killing+reaping the child (zero zombies).
pub(crate) fn run_scrubbed_command_bytes(
    exe: &str,
    args: &[String],
    timeout_ms: u64,
    clock: &dyn Clock,
) -> Result<Vec<u8>, DropinExecError> {
    run_scrubbed_command_bytes_interruptible(exe, args, timeout_ms, clock, None)
}

/// Interruptible variant of [`run_scrubbed_command_bytes`] that aborts cleanly with
/// [`DropinExecError::Interrupted`] if `stop_flag` or a process shutdown signal triggers.
pub(crate) fn run_scrubbed_command_bytes_interruptible(
    exe: &str,
    args: &[String],
    timeout_ms: u64,
    clock: &dyn Clock,
    stop_flag: Option<&AtomicBool>,
) -> Result<Vec<u8>, DropinExecError> {
    if is_stop_signaled(stop_flag) {
        return Err(DropinExecError::Interrupted);
    }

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

    let effective_timeout_ms = if timeout_ms == 0 {
        DEFAULT_DROPIN_TIMEOUT_MS
    } else {
        timeout_ms
    };
    let start_ms = clock.now_monotonic_ms();

    let status = loop {
        if is_stop_signaled(stop_flag) {
            let _ = child.kill();
            let _ = child.wait();
            drop(reader_handle);
            return Err(DropinExecError::Interrupted);
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if is_stop_signaled(stop_flag) {
                    let _ = child.kill();
                    let _ = child.wait();
                    drop(reader_handle);
                    return Err(DropinExecError::Interrupted);
                }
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
                if is_stop_signaled(stop_flag) {
                    return Err(DropinExecError::Interrupted);
                }
                return Err(DropinExecError::SpawnFailed(format!(
                    "failed waiting on {exe}: {e}"
                )));
            }
        }
    };

    let stdout = reader_handle.join().unwrap_or_default();
    if !status.success() {
        if is_stop_signaled(stop_flag) {
            return Err(DropinExecError::Interrupted);
        }
        return Err(DropinExecError::NonZeroExit(status.code()));
    }
    Ok(stdout)
}

/// Apply RFC 6901 JSON Pointer, wildcard (`*`) aggregation (`sum:`, `max:`, `min:`, `avg:`,
/// `any_true:`, `any_eq:<literal>:`), and ordered fallback list (`StringOrList`) mappings
/// from `root` onto `frame`.
///
/// Any missing pointer, `Value::Null`, empty wildcard match, or node-cap overflow leaves
/// the corresponding `presence_mask` bit unchanged (0) — NEVER fabricates zero readings.
/// Returns the count of distinct `IngestFrameV1` metric groups populated.
pub fn apply_json_map_to_frame(
    root: &Value,
    map: &DropinFieldMap,
    frame: &mut IngestFrameV1,
) -> usize {
    let mut populated = 0usize;

    // Power (W -> mW)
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
    if let Some(mw) = extract_scaled_u32(root, &map.ppt_limit_w, 1000.0) {
        frame.set_ppt_limit_mw(Some(mw));
        populated += 1;
    }

    // Thermal (C -> mC)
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

    // Clocks (MHz / MT/s)
    if let Some(mhz) = extract_scaled_u32(root, &map.core_mhz_avg, 1.0) {
        frame.set_core_mhz_avg(Some(mhz));
        populated += 1;
    }
    if let Some(mhz) = extract_scaled_u32(root, &map.core_mhz_max, 1.0) {
        frame.set_core_mhz_max(Some(mhz));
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

    // Voltage: prefer `vcore_v` (V -> mV), falling back to direct `vcore_mv` (mV).
    let vcore_mv = extract_scaled_u32(root, &map.vcore_v, 1000.0)
        .or_else(|| extract_scaled_u32(root, &map.vcore_mv, 1.0));
    if let Some(mv) = vcore_mv {
        frame.set_vcore_mv(Some(mv));
        populated += 1;
    }

    // Utilization (0..100 % -> 0..10000 bp)
    if let Some(bp) = extract_pct_bp(root, &map.cpu_busy_pct) {
        frame.set_cpu_busy_bp(Some(bp));
        populated += 1;
    }
    if let Some(bp) = extract_pct_bp(root, &map.mem_used_pct) {
        frame.set_mem_used_bp(Some(bp));
        populated += 1;
    }

    // Throttle / fault flags (all 7 sources merge into PRESENCE_THROTTLE).
    let mut throttle_observed = false;
    let mut throttle_bits = frame.throttle_flags_opt().unwrap_or(0);

    if let Some(b) = extract_bool(root, &map.prochot_bool) {
        throttle_observed = true;
        if b {
            throttle_bits |= THROTTLE_PROCHOT;
        }
    }

    if let Some(b) = extract_bool(root, &map.throttle_bool) {
        throttle_observed = true;
        if b {
            throttle_bits |= THROTTLE_THERMAL;
        }
    }

    if let Some(bits) = extract_throttle_text_bits(root, &map.throttle_text) {
        throttle_observed = true;
        throttle_bits |= bits;
    }

    if let Some(b) = extract_bool(root, &map.power_limit_bool) {
        throttle_observed = true;
        if b {
            throttle_bits |= THROTTLE_POWER_LIMIT;
        }
    }

    if let Some(lost) = extract_psu_redundancy_lost(root, &map.psu_arrangement_kind) {
        throttle_observed = true;
        if lost {
            throttle_bits |= THROTTLE_PSU_REDUNDANCY_LOST;
        }
    }

    if let Some(b) = extract_bool(root, &map.vrm_alert_bool) {
        throttle_observed = true;
        if b {
            throttle_bits |= THROTTLE_VRM_ALERT;
        }
    }

    if let Some(b) = extract_bool(root, &map.fan_fault_bool) {
        throttle_observed = true;
        if b {
            throttle_bits |= THROTTLE_FAN_FAULT;
        }
    }

    if throttle_observed {
        frame.set_throttle_flags(Some(throttle_bits));
        populated += 1;
    }

    populated
}

/// Extract optional overclock/undervolt metadata (`ProviderOcMetadata`) from a drop-in JSON
/// payload with strict range/type bounds.
///
/// Any missing, malformed, or out-of-range field resolves cleanly to `None` and NEVER affects
/// standard telemetry mapping. Returns `Some(meta)` only when at least one of the 6 OC fields
/// (`oc_active`, `vcore_offset_mv`, `co_profile`, `bclk_mhz`, `fclk_mhz`, `ppt_limit_w`) is valid.
pub fn extract_provider_oc_metadata(
    root: &Value,
    map: &DropinFieldMap,
    provider_name: &str,
    observed_wall_s: i64,
) -> Option<ProviderOcMetadata> {
    let mut meta = ProviderOcMetadata {
        oc_active: extract_bool(root, &map.oc_active),
        vcore_offset_mv: extract_bounded_i32(root, &map.vcore_offset_mv, -1000, 1000),
        co_profile: extract_bounded_string(root, &map.co_profile, MAX_CO_PROFILE_BYTES),
        bclk_mhz: extract_bounded_f32(root, &map.bclk_mhz, 80.0, 150.0),
        fclk_mhz: extract_bounded_u32(root, &map.fclk_mhz, 400, 4000),
        ppt_limit_w: extract_bounded_f32(root, &map.ppt_limit_w, 10.0, 3000.0),
        provider_name: None,
        observed_wall_s: None,
    };
    if meta.has_oc_fields() {
        meta.provider_name = Some(provider_name.to_string());
        meta.observed_wall_s = Some(observed_wall_s);
        Some(meta)
    } else {
        None
    }
}

fn extract_bounded_i32(
    root: &Value,
    ptr: &Option<StringOrList>,
    min: i32,
    max: i32,
) -> Option<i32> {
    for expr in ptr.as_ref()?.iter_non_empty() {
        if let Some(v) = eval_numeric_expr(root, expr) {
            let rounded = v.round();
            if rounded.is_finite() && rounded >= f64::from(min) && rounded <= f64::from(max) {
                return Some(rounded as i32);
            }
        }
    }
    None
}

fn extract_bounded_u32(
    root: &Value,
    ptr: &Option<StringOrList>,
    min: u32,
    max: u32,
) -> Option<u32> {
    for expr in ptr.as_ref()?.iter_non_empty() {
        if let Some(v) = eval_numeric_expr(root, expr) {
            let rounded = v.round();
            if rounded.is_finite() && rounded >= f64::from(min) && rounded <= f64::from(max) {
                return Some(rounded as u32);
            }
        }
    }
    None
}

fn extract_bounded_f32(
    root: &Value,
    ptr: &Option<StringOrList>,
    min: f64,
    max: f64,
) -> Option<f32> {
    for expr in ptr.as_ref()?.iter_non_empty() {
        if let Some(v) = eval_numeric_expr(root, expr) {
            if v.is_finite() && (min..=max).contains(&v) {
                return Some(v as f32);
            }
        }
    }
    None
}

fn extract_bounded_string(
    root: &Value,
    ptr: &Option<StringOrList>,
    max_bytes: usize,
) -> Option<String> {
    for expr in ptr.as_ref()?.iter_non_empty() {
        if let Some(PointerExpr::Plain(p)) = parse_pointer_expr(expr) {
            if let Some(strings) = collect_plain_strings(root, p) {
                for s in strings {
                    let raw_trimmed = s.trim();
                    if raw_trimmed.is_empty() {
                        continue;
                    }
                    let clean = sanitize_control_chars(raw_trimmed);
                    let trimmed = clean.trim();
                    if !trimmed.is_empty() {
                        return Some(truncate_utf8_bytes(trimmed, max_bytes));
                    }
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PointerExpr<'a> {
    Plain(&'a str),
    Sum(&'a str),
    Max(&'a str),
    Min(&'a str),
    Avg(&'a str),
    AnyTrue(&'a str),
    AnyEq { literal: &'a str, pointer: &'a str },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathSegment {
    Wildcard,
    Literal(String),
}

fn parse_pointer_expr(raw: &str) -> Option<PointerExpr<'_>> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.starts_with('/') {
        return Some(PointerExpr::Plain(s));
    }
    if let Some(ptr) = s.strip_prefix("sum:") {
        return ptr.starts_with('/').then_some(PointerExpr::Sum(ptr));
    }
    if let Some(ptr) = s.strip_prefix("max:") {
        return ptr.starts_with('/').then_some(PointerExpr::Max(ptr));
    }
    if let Some(ptr) = s.strip_prefix("min:") {
        return ptr.starts_with('/').then_some(PointerExpr::Min(ptr));
    }
    if let Some(ptr) = s.strip_prefix("avg:") {
        return ptr.starts_with('/').then_some(PointerExpr::Avg(ptr));
    }
    if let Some(ptr) = s.strip_prefix("any_true:") {
        return ptr.starts_with('/').then_some(PointerExpr::AnyTrue(ptr));
    }
    if let Some(rest) = s.strip_prefix("any_eq:") {
        let sep = rest.find(":/")?;
        let literal = &rest[..sep];
        let pointer = &rest[sep + 1..];
        if literal.is_empty() || !pointer.starts_with('/') {
            return None;
        }
        return Some(PointerExpr::AnyEq { literal, pointer });
    }
    None
}

fn unescape_rfc6901(segment: &str) -> String {
    segment.replace("~1", "/").replace("~0", "~")
}

fn parse_rfc6901_array_index(segment: &str) -> Option<usize> {
    if segment == "0" {
        return Some(0);
    }
    if segment.is_empty()
        || segment.starts_with('0')
        || !segment.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    segment.parse::<usize>().ok()
}

fn parse_wildcard_segments(pointer: &str) -> Option<Vec<PathSegment>> {
    let rest = pointer.strip_prefix('/')?;
    let mut segments = Vec::new();
    for raw in rest.split('/') {
        if raw == "*" {
            segments.push(PathSegment::Wildcard);
        } else {
            segments.push(PathSegment::Literal(unescape_rfc6901(raw)));
        }
    }
    Some(segments)
}

/// Traverse `pointer` (supporting RFC 6901 unescaping and nested `*` wildcard segments)
/// while enforcing `MAX_WILDCARD_NODES` on total wildcard-expanded nodes.
///
/// Returns `Ok(matches)` on success, or `Err(())` if the pointer is malformed or
/// wildcard expansion exceeds `MAX_WILDCARD_NODES` (4096).
fn collect_pointer_matches<'a>(root: &'a Value, pointer: &str) -> Result<Vec<&'a Value>, ()> {
    let segments = parse_wildcard_segments(pointer).ok_or(())?;
    let mut current: Vec<&'a Value> = vec![root];
    let mut expanded_nodes: usize = 0;

    for seg in &segments {
        let mut next: Vec<&'a Value> = Vec::new();
        for node in current {
            match seg {
                PathSegment::Literal(key) => match node {
                    Value::Object(map) => {
                        if let Some(child) = map.get(key) {
                            next.push(child);
                        }
                    }
                    Value::Array(arr) => {
                        if let Some(idx) = parse_rfc6901_array_index(key) {
                            if let Some(child) = arr.get(idx) {
                                next.push(child);
                            }
                        }
                    }
                    _ => {}
                },
                PathSegment::Wildcard => match node {
                    Value::Array(arr) => {
                        expanded_nodes = expanded_nodes.saturating_add(arr.len());
                        if expanded_nodes > MAX_WILDCARD_NODES {
                            return Err(());
                        }
                        next.extend(arr.iter());
                    }
                    Value::Object(map) => {
                        expanded_nodes = expanded_nodes.saturating_add(map.len());
                        if expanded_nodes > MAX_WILDCARD_NODES {
                            return Err(());
                        }
                        next.extend(map.values());
                    }
                    _ => {}
                },
            }
        }
        if next.is_empty() {
            return Ok(Vec::new());
        }
        current = next;
    }

    Ok(current)
}

fn eval_numeric_expr(root: &Value, raw_expr: &str) -> Option<f64> {
    match parse_pointer_expr(raw_expr)? {
        PointerExpr::Plain(ptr) => {
            let v = root.pointer(ptr)?;
            if v.is_null() {
                return None;
            }
            let num = v.as_f64()?;
            num.is_finite().then_some(num)
        }
        PointerExpr::Sum(ptr) => {
            let matches = collect_pointer_matches(root, ptr).ok()?;
            let mut sum = 0.0f64;
            let mut count = 0usize;
            for v in matches {
                if let Some(n) = v.as_f64().filter(|x| x.is_finite()) {
                    sum += n;
                    count += 1;
                }
            }
            (count > 0 && sum.is_finite()).then_some(sum)
        }
        PointerExpr::Max(ptr) => {
            let matches = collect_pointer_matches(root, ptr).ok()?;
            let mut best: Option<f64> = None;
            for v in matches {
                if let Some(n) = v.as_f64().filter(|x| x.is_finite()) {
                    best = Some(match best {
                        Some(cur) => cur.max(n),
                        None => n,
                    });
                }
            }
            best
        }
        PointerExpr::Min(ptr) => {
            let matches = collect_pointer_matches(root, ptr).ok()?;
            let mut best: Option<f64> = None;
            for v in matches {
                if let Some(n) = v.as_f64().filter(|x| x.is_finite()) {
                    best = Some(match best {
                        Some(cur) => cur.min(n),
                        None => n,
                    });
                }
            }
            best
        }
        PointerExpr::Avg(ptr) => {
            let matches = collect_pointer_matches(root, ptr).ok()?;
            let mut sum = 0.0f64;
            let mut count = 0usize;
            for v in matches {
                if let Some(n) = v.as_f64().filter(|x| x.is_finite()) {
                    sum += n;
                    count += 1;
                }
            }
            if count == 0 {
                return None;
            }
            let avg = sum / (count as f64);
            avg.is_finite().then_some(avg)
        }
        PointerExpr::AnyTrue(_) | PointerExpr::AnyEq { .. } => None,
    }
}

fn eval_bool_expr(root: &Value, raw_expr: &str) -> Option<bool> {
    match parse_pointer_expr(raw_expr)? {
        PointerExpr::Plain(ptr) => {
            let v = root.pointer(ptr)?;
            if v.is_null() {
                return None;
            }
            v.as_bool()
        }
        PointerExpr::AnyTrue(ptr) => {
            let matches = collect_pointer_matches(root, ptr).ok()?;
            let mut count = 0usize;
            let mut any = false;
            for v in matches {
                if let Some(b) = v.as_bool() {
                    count += 1;
                    if b {
                        any = true;
                    }
                }
            }
            (count > 0).then_some(any)
        }
        PointerExpr::AnyEq { literal, pointer } => {
            let matches = collect_pointer_matches(root, pointer).ok()?;
            let mut count = 0usize;
            let mut matched = false;
            for v in matches {
                if let Some(s) = v.as_str() {
                    count += 1;
                    if s.eq_ignore_ascii_case(literal) {
                        matched = true;
                    }
                }
            }
            (count > 0).then_some(matched)
        }
        PointerExpr::Sum(_) | PointerExpr::Max(_) | PointerExpr::Min(_) | PointerExpr::Avg(_) => {
            None
        }
    }
}

fn collect_plain_strings<'a>(root: &'a Value, ptr: &str) -> Option<Vec<&'a str>> {
    let has_wildcard = ptr.strip_prefix('/')?.split('/').any(|seg| seg == "*");
    let values = if has_wildcard {
        collect_pointer_matches(root, ptr).ok()?
    } else {
        match root.pointer(ptr) {
            Some(Value::Null) | None => return None,
            Some(Value::Array(arr)) => {
                if arr.len() > MAX_WILDCARD_NODES {
                    return None;
                }
                arr.iter().collect()
            }
            Some(v) => vec![v],
        }
    };

    let strings: Vec<&str> = values.into_iter().filter_map(Value::as_str).collect();
    if strings.is_empty() {
        None
    } else {
        Some(strings)
    }
}

fn scale_f64_to_u32(val: f64, scale: f64) -> Option<u32> {
    let scaled = (val * scale).round();
    if !scaled.is_finite() || scaled < 0.0 || scaled > u32::MAX as f64 {
        return None;
    }
    Some(scaled as u32)
}

fn scale_f64_to_i32(val: f64, scale: f64) -> Option<i32> {
    let scaled = (val * scale).round();
    if !scaled.is_finite() || scaled < i32::MIN as f64 || scaled > i32::MAX as f64 {
        return None;
    }
    Some(scaled as i32)
}

fn scale_pct_to_bp(val: f64) -> Option<u16> {
    let scaled = (val * 100.0).round();
    if !scaled.is_finite() || scaled < 0.0 {
        return None;
    }
    Some((scaled as u64).min(10_000) as u16)
}

fn extract_scaled_u32(root: &Value, ptr: &Option<StringOrList>, scale: f64) -> Option<u32> {
    for expr in ptr.as_ref()?.iter_non_empty() {
        if let Some(val) = eval_numeric_expr(root, expr).and_then(|v| scale_f64_to_u32(v, scale)) {
            return Some(val);
        }
    }
    None
}

fn extract_scaled_i32(root: &Value, ptr: &Option<StringOrList>, scale: f64) -> Option<i32> {
    for expr in ptr.as_ref()?.iter_non_empty() {
        if let Some(val) = eval_numeric_expr(root, expr).and_then(|v| scale_f64_to_i32(v, scale)) {
            return Some(val);
        }
    }
    None
}

fn extract_pct_bp(root: &Value, ptr: &Option<StringOrList>) -> Option<u16> {
    for expr in ptr.as_ref()?.iter_non_empty() {
        if let Some(bp) = eval_numeric_expr(root, expr).and_then(scale_pct_to_bp) {
            return Some(bp);
        }
    }
    None
}

fn extract_bool(root: &Value, ptr: &Option<StringOrList>) -> Option<bool> {
    for expr in ptr.as_ref()?.iter_non_empty() {
        if let Some(b) = eval_bool_expr(root, expr) {
            return Some(b);
        }
    }
    None
}

fn throttle_bits_from_text(text: &str) -> u32 {
    let lower = text.to_ascii_lowercase();
    let mut bits = 0u32;
    if lower.contains("prochot") {
        bits |= THROTTLE_PROCHOT;
    }
    if lower.contains("thermal") || lower.contains("throttling") {
        bits |= THROTTLE_THERMAL;
    }
    if lower.contains("power") {
        bits |= THROTTLE_POWER_LIMIT;
    }
    if lower.contains("vrm") {
        bits |= THROTTLE_VRM_ALERT;
    }
    if lower.contains("fan") {
        bits |= THROTTLE_FAN_FAULT;
    }
    bits
}

fn extract_throttle_text_bits(root: &Value, ptr: &Option<StringOrList>) -> Option<u32> {
    for expr in ptr.as_ref()?.iter_non_empty() {
        match parse_pointer_expr(expr) {
            Some(PointerExpr::Plain(p)) => {
                if let Some(strings) = collect_plain_strings(root, p) {
                    let mut bits = 0u32;
                    for s in strings {
                        bits |= throttle_bits_from_text(s);
                    }
                    return Some(bits);
                }
            }
            Some(PointerExpr::AnyEq { .. }) | Some(PointerExpr::AnyTrue(_)) => {
                if let Some(b) = eval_bool_expr(root, expr) {
                    return Some(if b { THROTTLE_THERMAL } else { 0 });
                }
            }
            _ => {}
        }
    }
    None
}

fn is_psu_redundancy_fault_str(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("supplies_down")
        || lower.contains("redundancy_lost")
        || lower.contains("single_fault")
        || lower.contains("degraded")
        || lower.contains("fault")
        || lower.contains("lost")
}

fn extract_psu_redundancy_lost(root: &Value, ptr: &Option<StringOrList>) -> Option<bool> {
    for expr in ptr.as_ref()?.iter_non_empty() {
        match parse_pointer_expr(expr) {
            Some(PointerExpr::Plain(p)) => {
                if let Some(strings) = collect_plain_strings(root, p) {
                    let fault = strings.into_iter().any(is_psu_redundancy_fault_str);
                    return Some(fault);
                }
            }
            Some(PointerExpr::AnyEq { .. }) | Some(PointerExpr::AnyTrue(_)) => {
                if let Some(b) = eval_bool_expr(root, expr) {
                    return Some(b);
                }
            }
            _ => {}
        }
    }
    None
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
            ..Default::default()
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

    #[test]
    fn wildcard_dual_socket_intel_aggregation_and_flags() {
        let payload = serde_json::json!({
            "ok": true,
            "data": {
                "sockets": [
                    {
                        "pkg_w": 240.25,
                        "dram_w": 32.5,
                        "temp_c": 78.0,
                        "tjmax_c": 100.0,
                        "core_mhz_avg": 4200.0,
                        "core_mhz_max": 4800.0,
                        "uncore_mhz": 2600.0,
                        "busy_pct": 80.0,
                        "prochot": false,
                        "thermal_state": "normal",
                        "power_limited": false,
                        "vcore": [
                            { "v": 1.12 },
                            { "v": 1.185 }
                        ]
                    },
                    {
                        "pkg_w": 259.75,
                        "dram_w": 35.5,
                        "temp_c": 86.5,
                        "tjmax_c": 95.0,
                        "core_mhz_avg": 4400.0,
                        "core_mhz_max": 5100.0,
                        "uncore_mhz": 2800.0,
                        "busy_pct": 90.0,
                        "prochot": true,
                        "thermal_state": "THROTTLING",
                        "power_limited": true,
                        "vcore": [
                            { "v": null },
                            { "v": 1.245 }
                        ]
                    }
                ],
                "dimms": {
                    "A1": { "temp_c": 46.0, "speed_mts": 4800 },
                    "B1": { "temp_c": 52.5, "speed_mts": 5600 }
                },
                "vrm": {
                    "cpu0/phase~0": { "temp_c": 74.0, "alert": false },
                    "cpu1/phase~0": { "temp_c": 83.25, "alert": true }
                },
                "fans": [
                    { "fault": false },
                    { "fault": true }
                ],
                "psu": {
                    "input_w": [410.0, 425.5],
                    "arrangement": "supplies_down"
                },
                "mem": {
                    "used_pct": 72.5
                }
            }
        });

        // Also verify RFC 6901 ~1 and ~0 unescaping on literal keys
        assert_eq!(
            eval_numeric_expr(&payload, "/data/vrm/cpu0~1phase~00/temp_c"),
            Some(74.0)
        );
        assert_eq!(
            eval_numeric_expr(&payload, "min:/data/sockets/*/tjmax_c"),
            Some(95.0)
        );

        let map = DropinFieldMap {
            pkg_power_w: Some("sum:/data/sockets/*/pkg_w".into()),
            dram_power_w: Some("sum:/data/sockets/*/dram_w".into()),
            psu_input_w: Some("sum:/data/psu/input_w/*".into()),
            cpu_temp_max_c: Some("max:/data/sockets/*/temp_c".into()),
            tjmax_c: Some("min:/data/sockets/*/tjmax_c".into()),
            dimm_temp_max_c: Some("max:/data/dimms/*/temp_c".into()),
            vrm_temp_max_c: Some("max:/data/vrm/*/temp_c".into()),
            core_mhz_avg: Some("avg:/data/sockets/*/core_mhz_avg".into()),
            core_mhz_max: Some("max:/data/sockets/*/core_mhz_max".into()),
            uncore_mhz: Some("avg:/data/sockets/*/uncore_mhz".into()),
            mem_mts: Some("max:/data/dimms/*/speed_mts".into()),
            vcore_v: Some(StringOrList::List(vec![
                "max:/data/sockets/*/vcore/*/v".into(),
                "max:/data/sockets/*/vid_v".into(),
            ])),
            cpu_busy_pct: Some("avg:/data/sockets/*/busy_pct".into()),
            mem_used_pct: Some("/data/mem/used_pct".into()),
            prochot_bool: Some("any_true:/data/sockets/*/prochot".into()),
            throttle_bool: Some("any_eq:throttling:/data/sockets/*/thermal_state".into()),
            power_limit_bool: Some("any_true:/data/sockets/*/power_limited".into()),
            psu_arrangement_kind: Some("/data/psu/arrangement".into()),
            vrm_alert_bool: Some("any_true:/data/vrm/*/alert".into()),
            fan_fault_bool: Some("any_true:/data/fans/*/fault".into()),
            ..Default::default()
        };

        let mut frame = IngestFrameV1::new_telemetry(1, "boot-intel", 100, 200);
        let n = apply_json_map_to_frame(&payload, &map, &mut frame);
        assert_eq!(n, 15);

        assert_eq!(frame.pkg_power_mw_opt(), Some(500_000));
        assert_eq!(frame.dram_power_mw_opt(), Some(68_000));
        assert_eq!(frame.psu_input_mw_opt(), Some(835_500));
        assert_eq!(frame.cpu_temp_max_mc_opt(), Some(86_500));
        assert_eq!(frame.tjmax_mc_opt(), Some(95_000));
        assert_eq!(frame.dimm_temp_max_mc_opt(), Some(52_500));
        assert_eq!(frame.vrm_temp_max_mc_opt(), Some(83_250));
        assert_eq!(frame.core_mhz_avg_opt(), Some(4300));
        assert_eq!(frame.core_mhz_max_opt(), Some(5100));
        assert_eq!(frame.uncore_mhz_opt(), Some(2700));
        assert_eq!(frame.mem_mts_opt(), Some(5600));
        assert_eq!(frame.vcore_mv_opt(), Some(1245));
        assert_eq!(frame.cpu_busy_bp_opt(), Some(8500));
        assert_eq!(frame.mem_used_bp_opt(), Some(7250));

        let expected = THROTTLE_PROCHOT
            | THROTTLE_THERMAL
            | THROTTLE_POWER_LIMIT
            | THROTTLE_PSU_REDUNDANCY_LOST
            | THROTTLE_VRM_ALERT
            | THROTTLE_FAN_FAULT;
        assert_eq!(frame.throttle_flags_opt(), Some(expected));
    }

    #[test]
    fn wildcard_dual_socket_amd_ppt_and_vcore_mv_fallback() {
        let payload = serde_json::json!({
            "ok": true,
            "data": {
                "sockets": [
                    { "pkg_w": 290.0, "ppt_limit_w": 350.0, "vcore_mv": 1175, "state": "ok" },
                    { "pkg_w": 310.0, "ppt_limit_w": 350.0, "vcore_mv": 1220, "state": "ok" }
                ],
                "psu": { "arrangement": "redundant" }
            }
        });

        let map = DropinFieldMap {
            pkg_power_w: Some("sum:/data/sockets/*/pkg_w".into()),
            ppt_limit_w: Some("sum:/data/sockets/*/ppt_limit_w".into()),
            vcore_v: Some("max:/data/sockets/*/vcore/*/v".into()),
            vcore_mv: Some("max:/data/sockets/*/vcore_mv".into()),
            throttle_text: Some("any_eq:throttling:/data/sockets/*/state".into()),
            psu_arrangement_kind: Some("/data/psu/arrangement".into()),
            ..Default::default()
        };

        let mut frame = IngestFrameV1::new_telemetry(2, "boot-amd", 100, 200);
        let n = apply_json_map_to_frame(&payload, &map, &mut frame);
        assert_eq!(n, 4);
        assert_eq!(frame.pkg_power_mw_opt(), Some(600_000));
        assert_eq!(frame.ppt_limit_mw_opt(), Some(700_000));
        // vcore_v absent -> falls back cleanly to direct vcore_mv!
        assert_eq!(frame.vcore_mv_opt(), Some(1220));
        // Observed healthy state -> PRESENCE_THROTTLE set with flags == 0
        assert_eq!(frame.throttle_flags_opt(), Some(0));
    }

    #[test]
    fn locked_mode_partial_json_fallback_list_and_zero_fabrication() {
        let payload = serde_json::json!({
            "ok": true,
            "data": {
                "sockets": [
                    { "pkg_w": 180.0, "vcore": null, "vid_v": null, "vid_nominal_v": 1.15 },
                    { "pkg_w": 195.0, "vid_nominal_v": 1.19 }
                ],
                "psus": [
                    { "status": "ok" },
                    { "status": "redundancy_lost" }
                ]
            }
        });

        let map = DropinFieldMap {
            pkg_power_w: Some("sum:/data/sockets/*/pkg_w".into()),
            vcore_v: Some(StringOrList::List(vec![
                "max:/data/sockets/*/vcore/*/v".into(),
                "max:/data/sockets/*/vid_v".into(),
                "max:/data/sockets/*/vid_nominal_v".into(),
            ])),
            uncore_mhz: Some(StringOrList::List(vec![
                "avg:/data/sockets/*/uncore_mhz".into(),
                "/data/uncore_mhz".into(),
            ])),
            dimm_temp_max_c: Some("max:/data/dimms/*/temp_c".into()),
            psu_arrangement_kind: Some("/data/psus/*/status".into()),
            ..Default::default()
        };

        let mut frame = IngestFrameV1::new_telemetry(3, "boot-locked", 100, 200);
        let n = apply_json_map_to_frame(&payload, &map, &mut frame);
        assert_eq!(n, 3);
        assert_eq!(frame.pkg_power_mw_opt(), Some(375_000));
        // 1st and 2nd pointers missing/null -> 3rd fallback pointer succeeds!
        assert_eq!(frame.vcore_mv_opt(), Some(1190));
        assert_eq!(
            frame.throttle_flags_opt(),
            Some(THROTTLE_PSU_REDUNDANCY_LOST)
        );
        // Unmapped/missing keys strictly stay absent (presence bit 0)
        assert_eq!(frame.uncore_mhz_opt(), None);
        assert_eq!(frame.dimm_temp_max_mc_opt(), None);
        assert_eq!(frame.dram_power_mw_opt(), None);
    }

    #[test]
    fn edge_cases_oob_malformed_empty_and_wildcard_node_cap() {
        let small = serde_json::json!({
            "sockets": [{ "temp_c": 65.0 }],
            "empty": [],
            "nulls": [null, null],
            "mixed_bools": [null, false, false]
        });

        // Out-of-bounds index & malformed pointers never panic and return None
        assert_eq!(eval_numeric_expr(&small, "/sockets/99/temp_c"), None);
        assert_eq!(eval_numeric_expr(&small, "no-leading-slash"), None);
        assert_eq!(eval_numeric_expr(&small, "unknown:/sockets/0/temp_c"), None);
        assert_eq!(eval_bool_expr(&small, "any_eq::/sockets/0/temp_c"), None);
        assert_eq!(eval_bool_expr(&small, "any_eq:foo"), None);

        // Empty and all-null arrays return None across all 6 aggregation prefixes
        for expr in [
            "sum:/empty/*",
            "max:/empty/*",
            "min:/empty/*",
            "avg:/empty/*",
            "sum:/nulls/*",
            "max:/nulls/*",
            "min:/nulls/*",
            "avg:/nulls/*",
        ] {
            assert_eq!(eval_numeric_expr(&small, expr), None, "expr={expr}");
        }
        for expr in [
            "any_true:/empty/*",
            "any_eq:ok:/empty/*",
            "any_true:/nulls/*",
            "any_eq:ok:/nulls/*",
        ] {
            assert_eq!(eval_bool_expr(&small, expr), None, "expr={expr}");
        }
        assert_eq!(
            eval_bool_expr(&small, "any_true:/mixed_bools/*"),
            Some(false)
        );

        // Exact MAX_WILDCARD_NODES (4096) boundary passes cleanly
        let exact_items: Vec<Value> = (0..MAX_WILDCARD_NODES)
            .map(|_| serde_json::json!({ "v": 1.0 }))
            .collect();
        let exact_doc = serde_json::json!({ "items": exact_items });
        assert_eq!(
            eval_numeric_expr(&exact_doc, "sum:/items/*/v"),
            Some(MAX_WILDCARD_NODES as f64)
        );

        // Hostile >4096 flat array (5000 items) cleanly returns None without panic/OOM
        let huge_items: Vec<Value> = (0..5000).map(|_| serde_json::json!({ "v": 1.0 })).collect();
        let huge_doc = serde_json::json!({ "items": huge_items });
        assert_eq!(eval_numeric_expr(&huge_doc, "sum:/items/*/v"), None);

        // Hostile nested 100x100 = 10000 items cleanly returns None without panic/OOM
        let inner: Vec<Value> = (0..100).map(|_| serde_json::json!({ "v": 2.0 })).collect();
        let outer: Vec<Value> = (0..100)
            .map(|_| serde_json::json!({ "inner": inner.clone() }))
            .collect();
        let nested_doc = serde_json::json!({ "outer": outer });
        assert_eq!(
            eval_numeric_expr(&nested_doc, "max:/outer/*/inner/*/v"),
            None
        );

        // Applying hostile payload to frame leaves presence_mask == 0
        let map = DropinFieldMap {
            pkg_power_w: Some("sum:/items/*/v".into()),
            ..Default::default()
        };
        let mut frame = IngestFrameV1::new_telemetry(4, "boot-cap", 10, 20);
        assert_eq!(apply_json_map_to_frame(&huge_doc, &map, &mut frame), 0);
        assert_eq!(frame.presence_mask, 0);
    }

    #[test]
    fn baseline_command_ok_pointer_false_rejected_by_checked_helper() {
        let clock = SystemClock;
        let (dir, locked_file) =
            temp_json_file("baseline-locked", r#"{"ok":false,"error":"locked"}"#);
        let cfg = DropinProviderConfig {
            name: "locked-baseline".into(),
            enabled: true,
            command: print_file_command(&locked_file),
            baseline_command: Some(print_file_command(&locked_file)),
            timeout_ms: 2000,
            require_root_owned: false,
            ok_pointer: Some("/ok".into()),
            ..Default::default()
        };
        assert_eq!(
            run_baseline_command_checked(&cfg, &clock),
            Err(DropinExecError::NotOk)
        );
        assert_eq!(run_baseline_command(&cfg, &clock), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_dropin_and_baseline_timeouts_enforce_headroom_floors() {
        assert_eq!(DropinProviderConfig::default().timeout_ms, 4000);
        assert_eq!(effective_baseline_timeout_ms(0), 5000);
        assert_eq!(effective_baseline_timeout_ms(1500), 5000);
        assert_eq!(effective_baseline_timeout_ms(4000), 5000);
        assert_eq!(effective_baseline_timeout_ms(7500), 7500);
    }

    #[test]
    fn extract_provider_oc_metadata_parses_all_6_fields_and_enforces_strict_bounds() {
        let payload = serde_json::json!({
            "oc": {
                "active": true,
                "vcore_offset_mv": -35.4,
                "co_profile": "  all-core -25\x07\n",
                "bclk_mhz": 102.5,
                "fclk_mhz": 2133.2,
                "ppt_limit_w": 420.5
            }
        });
        let map = DropinFieldMap {
            oc_active: Some("/oc/active".into()),
            vcore_offset_mv: Some("/oc/vcore_offset_mv".into()),
            co_profile: Some("/oc/co_profile".into()),
            bclk_mhz: Some("/oc/bclk_mhz".into()),
            fclk_mhz: Some("/oc/fclk_mhz".into()),
            ppt_limit_w: Some("/oc/ppt_limit_w".into()),
            ..Default::default()
        };

        let meta = extract_provider_oc_metadata(&payload, &map, "sim-probe", 1_796_400_000)
            .expect("valid OC metadata");
        assert_eq!(meta.oc_active, Some(true));
        assert_eq!(meta.vcore_offset_mv, Some(-35));
        assert_eq!(meta.co_profile.as_deref(), Some("all-core -25\u{FFFD}"));
        assert_eq!(meta.bclk_mhz, Some(102.5));
        assert_eq!(meta.fclk_mhz, Some(2133));
        assert_eq!(meta.ppt_limit_w, Some(420.5));
        assert_eq!(meta.provider_name.as_deref(), Some("sim-probe"));
        assert_eq!(meta.observed_wall_s, Some(1_796_400_000));

        // Boundary rejections: out-of-range values resolve cleanly to None
        let bad_bounds = serde_json::json!({
            "oc": {
                "vcore_offset_mv": -1500,
                "bclk_low": 50.0,
                "bclk_high": 200.0,
                "fclk_low": 100,
                "fclk_high": 5000,
                "ppt_low": 5.0,
                "ppt_high": 5000.0,
                "co_blank": "   \t\n  "
            }
        });
        let bad_map = DropinFieldMap {
            vcore_offset_mv: Some("/oc/vcore_offset_mv".into()),
            bclk_mhz: Some(StringOrList::List(vec![
                "/oc/bclk_low".into(),
                "/oc/bclk_high".into(),
            ])),
            fclk_mhz: Some(StringOrList::List(vec![
                "/oc/fclk_low".into(),
                "/oc/fclk_high".into(),
            ])),
            ppt_limit_w: Some(StringOrList::List(vec![
                "/oc/ppt_low".into(),
                "/oc/ppt_high".into(),
            ])),
            co_profile: Some("/oc/co_blank".into()),
            ..Default::default()
        };
        assert!(
            extract_provider_oc_metadata(&bad_bounds, &bad_map, "sim-probe", 1_796_400_001)
                .is_none(),
            "all out-of-range / blank OC fields must yield None"
        );

        // Multi-byte UTF-8 co_profile > 64 bytes truncates cleanly on char boundary (zero panic)
        let long_utf8 = "超频配置-CurveOptimizer-".repeat(6);
        assert!(long_utf8.len() > 64);
        let utf8_doc = serde_json::json!({ "oc": { "co": long_utf8 } });
        let utf8_map = DropinFieldMap {
            co_profile: Some("/oc/co".into()),
            ..Default::default()
        };
        let utf8_meta = extract_provider_oc_metadata(&utf8_doc, &utf8_map, "sim-probe", 100)
            .expect("truncated UTF-8 co_profile");
        let co = utf8_meta.co_profile.as_deref().expect("co_profile present");
        assert!(co.len() <= 64);
        assert!(!co.is_empty());
        assert!(long_utf8.starts_with(co));
    }

    #[test]
    fn execute_dropin_interruptible_aborts_before_and_during_child_execution() {
        let clock = SystemClock;
        let (dir, file_ok) = temp_json_file("int-ok", r#"{"ok":true,"pkg_w":200.0}"#);
        let cfg_fast = DropinProviderConfig {
            name: "sim-fast".into(),
            enabled: true,
            command: print_file_command(&file_ok),
            timeout_ms: 2000,
            require_root_owned: false,
            ok_pointer: Some("/ok".into()),
            ..Default::default()
        };

        // 1. Pre-signaled stop_flag -> returns Interrupted immediately without spawning
        let stop_before = AtomicBool::new(true);
        let err = execute_dropin_interruptible(&cfg_fast, &clock, Some(&stop_before))
            .expect_err("pre-set stop_flag must return Interrupted");
        assert_eq!(err, DropinExecError::Interrupted);
        assert_eq!(err.to_string(), "provider interrupted by shutdown signal");

        // 2. Mid-flight stop_flag fired while slow child is running -> kills child and returns Interrupted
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
        let cfg_slow = DropinProviderConfig {
            name: "sim-slow".into(),
            enabled: true,
            command: slow_cmd,
            timeout_ms: 8000,
            require_root_owned: false,
            ..Default::default()
        };
        let stop_mid = std::sync::Arc::new(AtomicBool::new(false));
        let stop_trigger = stop_mid.clone();
        let trigger_handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(40));
            stop_trigger.store(true, Ordering::Release);
        });
        let mid_err = execute_dropin_interruptible(&cfg_slow, &clock, Some(stop_mid.as_ref()))
            .expect_err("mid-flight stop_flag must interrupt child");
        let _ = trigger_handle.join();
        assert_eq!(mid_err, DropinExecError::Interrupted);

        let _ = fs::remove_dir_all(&dir);
    }
}
