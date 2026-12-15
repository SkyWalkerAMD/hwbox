//! Bounded read-only subprocess execution, deterministic fixture overrides, and shared
//! wall-clock timeout budgeting.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use hwbox_proto::{CollectorHealth, CollectorHealthStatus};
use serde::Deserialize;

use crate::sysfs::ENV_SYSFS_ROOT;
use crate::traits::{OsError, SysfsAccess};

/// Default hard upper bound (64 KiB) on captured subprocess stderr bytes.
pub const DEFAULT_MAX_STDERR_BYTES: usize = 64 * 1024;

/// Maximum fixture file size (16 MiB) accepted from `<root>/hwbox_fixture/cmd/`.
const MAX_FIXTURE_CMD_BYTES: u64 = 16 * 1024 * 1024;

/// Shared wall-clock deadline tracker bounding both per-collector and total forensic runtime.
#[derive(Debug, Clone, Copy)]
pub struct DeadlineBudget {
    started: Instant,
    total_timeout: Duration,
    per_collector_timeout: Duration,
}

impl DeadlineBudget {
    /// Create a new budget anchored at `Instant::now()`.
    pub fn new(total_timeout: Duration, per_collector_timeout: Duration) -> Self {
        Self {
            started: Instant::now(),
            total_timeout,
            per_collector_timeout,
        }
    }

    /// Remaining wall-clock time within the total budget (`Duration::ZERO` once exhausted).
    pub fn remaining_total(&self) -> Duration {
        self.total_timeout.saturating_sub(self.started.elapsed())
    }

    /// Compute the timeout allowed for the next collector, or `None` once the total budget is
    /// exhausted.
    pub fn effective_timeout(&self) -> Option<Duration> {
        let rem = self.remaining_total();
        if rem.is_zero() {
            None
        } else {
            Some(rem.min(self.per_collector_timeout))
        }
    }

    /// Elapsed milliseconds since this budget was created.
    pub fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Returns `true` once the total budget has been exhausted.
    pub fn is_exhausted(&self) -> bool {
        self.started.elapsed() >= self.total_timeout
    }
}

/// Captured bounded output of a read-only subprocess invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: Option<i32>,
    pub truncated: bool,
    pub duration_ms: u64,
}

impl CommandOutput {
    /// Returns `true` when the subprocess exited cleanly with code `0`.
    pub fn success(&self) -> bool {
        self.exit_code == Some(0)
    }
}

#[derive(Debug, Deserialize)]
struct FixtureCmdJson {
    #[serde(default, alias = "error")]
    status: Option<String>,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    duration_ms: u64,
}

/// Map a command/fixture name to a static label suitable for `OsError::Timeout` /
/// `OsError::UnsupportedPlatform`.
pub(crate) fn static_program_label(name: &str) -> &'static str {
    let base = Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    let lower = base.to_ascii_lowercase();
    if lower.starts_with("journalctl") {
        "journalctl"
    } else if lower.starts_with("systemctl") {
        "systemctl"
    } else if lower == "last" || lower.starts_with("last_") {
        "last"
    } else if lower.starts_with("ipmitool") {
        "ipmitool"
    } else if lower.starts_with("smartctl") {
        "smartctl"
    } else if lower == "nvme" || lower.starts_with("nvme_") {
        "nvme"
    } else if lower.starts_with("nvidia-smi") || lower.starts_with("nvidia_smi") {
        "nvidia-smi"
    } else {
        "command"
    }
}

/// Sanitize a fixture key into a portable filename stem containing only `[A-Za-z0-9_-]`.
pub fn sanitize_fixture_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out.trim_matches('_').to_string()
}

fn effective_fixture_root(root: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = root {
        return Some(p.to_path_buf());
    }
    std::env::var_os(ENV_SYSFS_ROOT)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Returns `true` if `root` (or `HWBOX_SYSFS_ROOT`) points at a sandbox/fixture root rather than
/// the live host root `/`.
pub fn is_sandbox_root(root: Option<&Path>) -> bool {
    if let Some(p) = root {
        return p != Path::new("/");
    }
    std::env::var_os(ENV_SYSFS_ROOT)
        .is_some_and(|v| !v.is_empty() && Path::new(&v) != Path::new("/"))
}

fn read_regular_fixture_file(path: &Path) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    if meta.len() > MAX_FIXTURE_CMD_BYTES {
        return None;
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }

    let file = opts.open(path).ok()?;
    let opened_meta = file.metadata().ok()?;
    if !opened_meta.file_type().is_file() || opened_meta.len() > MAX_FIXTURE_CMD_BYTES {
        return None;
    }

    let mut buf = Vec::with_capacity((opened_meta.len() as usize).min(64 * 1024));
    file.take(MAX_FIXTURE_CMD_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > MAX_FIXTURE_CMD_BYTES {
        return None;
    }
    Some(buf)
}

fn parse_fixture_cmd_json(sanitized: &str, raw: &[u8]) -> Result<CommandOutput, OsError> {
    let parsed: FixtureCmdJson = serde_json::from_slice(raw).map_err(|err| {
        OsError::InvalidResponse(format!("invalid fixture json for {sanitized}: {err}"))
    })?;
    let status_norm = parsed
        .status
        .as_deref()
        .unwrap_or("ok")
        .trim()
        .to_ascii_lowercase();
    match status_norm.as_str() {
        "" | "ok" => Ok(CommandOutput {
            stdout: parsed.stdout.into_bytes(),
            stderr: parsed.stderr.into_bytes(),
            exit_code: parsed.exit_code.or(Some(0)),
            truncated: parsed.truncated,
            duration_ms: parsed.duration_ms,
        }),
        "timeout" => Err(OsError::Timeout(static_program_label(sanitized))),
        "permission_denied" | "eacces" => Err(OsError::PermissionDenied(
            parsed.detail.unwrap_or_else(|| sanitized.to_string()),
        )),
        "not_found" | "enoent" => Err(OsError::NotFound(
            parsed.detail.unwrap_or_else(|| sanitized.to_string()),
        )),
        "unsupported" | "not_supported" => Err(OsError::UnsupportedPlatform(static_program_label(
            sanitized,
        ))),
        "error" | "io" => {
            Err(OsError::Io(parsed.detail.unwrap_or_else(|| {
                format!("simulated command error for {sanitized}")
            })))
        }
        other => Err(OsError::InvalidResponse(format!(
            "unknown fixture status '{other}' for {sanitized}"
        ))),
    }
}

/// Look up a deterministic command fixture through [`SysfsAccess`] at
/// `hwbox_fixture/cmd/<sanitized_key>.{json,txt}`.
pub fn fixture_cmd_override_sysfs(
    sysfs: &dyn SysfsAccess,
    key: &str,
) -> Option<Result<CommandOutput, OsError>> {
    let sanitized = sanitize_fixture_key(key);
    if sanitized.is_empty() {
        return None;
    }

    let json_rel = format!("hwbox_fixture/cmd/{sanitized}.json");
    if let Ok(raw) = sysfs.read_bytes(&json_rel) {
        return Some(parse_fixture_cmd_json(&sanitized, &raw));
    }

    let txt_rel = format!("hwbox_fixture/cmd/{sanitized}.txt");
    if let Ok(raw) = sysfs.read_bytes(&txt_rel) {
        return Some(Ok(CommandOutput {
            stdout: raw,
            stderr: Vec::new(),
            exit_code: Some(0),
            truncated: false,
            duration_ms: 0,
        }));
    }

    None
}

/// Look up a deterministic command fixture at `<root>/hwbox_fixture/cmd/<sanitized_key>.{json,txt}`.
///
/// When `root` is `None`, falls back to `HWBOX_SYSFS_ROOT` if set and non-empty. Supports both
/// `.json` (simulating `ok`, `timeout`, `permission_denied`, `not_found`, `unsupported`, `error`,
/// custom `exit_code`, `stderr`, `truncated`, `duration_ms`) and `.txt` (raw stdout, exit code 0).
pub fn fixture_cmd_override(
    root: Option<&Path>,
    key: &str,
) -> Option<Result<CommandOutput, OsError>> {
    let base_root = effective_fixture_root(root)?;
    let sanitized = sanitize_fixture_key(key);
    if sanitized.is_empty() {
        return None;
    }

    let cmd_dir = base_root.join("hwbox_fixture").join("cmd");
    let json_path = cmd_dir.join(format!("{sanitized}.json"));
    if let Some(raw) = read_regular_fixture_file(&json_path) {
        return Some(parse_fixture_cmd_json(&sanitized, &raw));
    }

    let txt_path = cmd_dir.join(format!("{sanitized}.txt"));
    if let Some(raw) = read_regular_fixture_file(&txt_path) {
        return Some(Ok(CommandOutput {
            stdout: raw,
            stderr: Vec::new(),
            exit_code: Some(0),
            truncated: false,
            duration_ms: 0,
        }));
    }

    None
}

fn clamp_output_stdout(mut out: CommandOutput, max_stdout_bytes: usize) -> CommandOutput {
    if out.stdout.len() > max_stdout_bytes {
        out.stdout.truncate(max_stdout_bytes);
        out.truncated = true;
    }
    out
}

pub(crate) fn read_bounded_stream<R: Read>(mut reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                if remaining > 0 {
                    let take = n.min(remaining);
                    out.extend_from_slice(&chunk[..take]);
                    if n > take {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (out, truncated)
}

/// Execute an already-configured [`Command`] with strict wall-clock timeout and bounded stdout and
/// stderr pipe draining. Kills and reaps the child process on timeout.
pub(crate) fn run_prepared_command_bounded(
    cmd: &mut Command,
    op_name: &'static str,
    timeout: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<CommandOutput, OsError> {
    if timeout.is_zero() {
        return Err(OsError::Timeout(op_name));
    }

    let start = Instant::now();
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| match e.kind() {
            ErrorKind::NotFound => OsError::NotFound(op_name.to_string()),
            ErrorKind::PermissionDenied => OsError::PermissionDenied(op_name.to_string()),
            _ => OsError::Io(format!("{op_name} execution failed: {e}")),
        })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = std::thread::spawn(move || {
        stdout_pipe
            .map(|pipe| read_bounded_stream(pipe, max_stdout_bytes))
            .unwrap_or_default()
    });
    let stderr_handle = std::thread::spawn(move || {
        stderr_pipe
            .map(|pipe| read_bounded_stream(pipe, max_stderr_bytes))
            .unwrap_or_default()
    });

    let poll_interval = Duration::from_millis(25);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(OsError::Timeout(op_name));
                }
                let remaining = timeout.saturating_sub(start.elapsed());
                std::thread::sleep(poll_interval.min(remaining));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(OsError::Io(format!("{op_name} wait failed: {err}")));
            }
        }
    };

    let (stdout, stdout_truncated) = stdout_handle.join().unwrap_or_default();
    let (stderr, _stderr_truncated) = stderr_handle.join().unwrap_or_default();
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(CommandOutput {
        stdout,
        stderr,
        exit_code: status.code(),
        truncated: stdout_truncated,
        duration_ms,
    })
}

#[cfg(unix)]
fn resolve_unix_program(program: &str) -> PathBuf {
    if program.contains('/') {
        return PathBuf::from(program);
    }
    for dir in ["/usr/sbin", "/usr/bin", "/sbin", "/bin"] {
        let candidate = Path::new(dir).join(program);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(program)
}

/// Run a read-only external program with strict wall-clock timeout and bounded stdout/stderr
/// capture.
///
/// Honors `HWBOX_SYSFS_ROOT` command fixtures (`<root>/hwbox_fixture/cmd/<key>.{json,txt}`) before
/// spawning a real subprocess. On Unix, uses a sanitized `PATH` and `LC_ALL=C`.
pub fn run_command_bounded(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_stdout_bytes: usize,
) -> Result<CommandOutput, OsError> {
    if timeout.is_zero() {
        return Err(OsError::Timeout(static_program_label(program)));
    }

    if std::env::var_os(ENV_SYSFS_ROOT).is_some_and(|v| !v.is_empty()) {
        let base = Path::new(program)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(program);
        if !args.is_empty() {
            let full_key = format!("{base}_{}", args.join("_"));
            if let Some(res) = fixture_cmd_override(None, &full_key) {
                return res.map(|out| clamp_output_stdout(out, max_stdout_bytes));
            }
        }
        if let Some(res) = fixture_cmd_override(None, base) {
            return res.map(|out| clamp_output_stdout(out, max_stdout_bytes));
        }
    }

    #[cfg(unix)]
    let mut cmd = {
        let resolved = resolve_unix_program(program);
        let mut c = Command::new(resolved);
        c.env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .args(args);
        c
    };

    #[cfg(not(unix))]
    let mut cmd = {
        let mut c = Command::new(program);
        c.args(args);
        c
    };

    let op_name = static_program_label(program);
    run_prepared_command_bounded(
        &mut cmd,
        op_name,
        timeout,
        max_stdout_bytes,
        DEFAULT_MAX_STDERR_BYTES,
    )
}

/// Run a command with an explicit fixture lookup key and optional sandbox root.
///
/// If a matching fixture exists under `<root>/hwbox_fixture/cmd/<fixture_key>.{json,txt}`, returns
/// it immediately (clamped to `max_stdout_bytes`). When operating against a sandbox root without a
/// matching fixture, returns `OsError::NotFound` instead of leaking live host binaries.
pub fn run_command_with_fixture(
    sysfs_root: Option<&Path>,
    fixture_key: &str,
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_stdout_bytes: usize,
) -> Result<CommandOutput, OsError> {
    if timeout.is_zero() {
        return Err(OsError::Timeout(static_program_label(program)));
    }

    if let Some(res) = fixture_cmd_override(sysfs_root, fixture_key) {
        return res.map(|out| clamp_output_stdout(out, max_stdout_bytes));
    }

    if is_sandbox_root(sysfs_root) {
        return Err(OsError::NotFound(fixture_key.to_string()));
    }

    run_command_bounded(program, args, timeout, max_stdout_bytes)
}

/// Map an [`OsError`] into the v0.7.0 6-state [`CollectorHealth`] representation.
pub fn os_error_to_collector_health(err: &OsError, duration_ms: u64) -> CollectorHealth {
    let status = match err {
        OsError::NotFound(_) | OsError::UnsupportedPlatform(_) => {
            CollectorHealthStatus::NotSupported
        }
        OsError::PermissionDenied(_) => CollectorHealthStatus::PermissionDenied,
        OsError::Timeout(_) => CollectorHealthStatus::Timeout,
        OsError::Io(_)
        | OsError::LimitExceeded { .. }
        | OsError::InvalidResponse(_)
        | OsError::Protocol(_)
        | OsError::SecurityViolation(_) => CollectorHealthStatus::Error,
    };
    CollectorHealth::with_metrics(status, err.to_string(), duration_ms, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-cmd-exec-test-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp root");
        dir
    }

    #[test]
    fn deadline_budget_tracks_remaining_effective_and_exhaustion() {
        let budget = DeadlineBudget::new(Duration::from_millis(200), Duration::from_millis(50));
        assert!(!budget.is_exhausted());
        let eff = budget.effective_timeout().expect("effective timeout");
        assert!(eff <= Duration::from_millis(50));
        assert!(budget.remaining_total() <= Duration::from_millis(200));

        let zero = DeadlineBudget::new(Duration::ZERO, Duration::from_millis(50));
        assert!(zero.is_exhausted());
        assert_eq!(zero.remaining_total(), Duration::ZERO);
        assert_eq!(zero.effective_timeout(), None);

        let short = DeadlineBudget::new(Duration::from_millis(30), Duration::from_secs(5));
        if let Some(eff_short) = short.effective_timeout() {
            assert!(eff_short <= Duration::from_millis(30));
        }
        std::thread::sleep(Duration::from_millis(45));
        assert!(short.is_exhausted());
        assert_eq!(short.effective_timeout(), None);
        assert!(short.elapsed_ms() >= 30);
    }

    #[test]
    fn os_error_maps_to_expected_collector_health_statuses() {
        let h_nf = os_error_to_collector_health(&OsError::NotFound("ipmitool".into()), 11);
        assert_eq!(h_nf.status, CollectorHealthStatus::NotSupported);
        assert_eq!(h_nf.duration_ms, 11);
        assert_eq!(h_nf.records_found, 0);

        let h_perm =
            os_error_to_collector_health(&OsError::PermissionDenied("/dev/ipmi0".into()), 12);
        assert_eq!(h_perm.status, CollectorHealthStatus::PermissionDenied);

        let h_to = os_error_to_collector_health(&OsError::Timeout("journalctl"), 5000);
        assert_eq!(h_to.status, CollectorHealthStatus::Timeout);
        assert_eq!(h_to.duration_ms, 5000);

        let h_unsup = os_error_to_collector_health(&OsError::UnsupportedPlatform("statvfs"), 1);
        assert_eq!(h_unsup.status, CollectorHealthStatus::NotSupported);

        let h_io = os_error_to_collector_health(&OsError::Io("broken pipe".into()), 7);
        assert_eq!(h_io.status, CollectorHealthStatus::Error);

        let h_sec = os_error_to_collector_health(&OsError::SecurityViolation("symlink".into()), 3);
        assert_eq!(h_sec.status, CollectorHealthStatus::Error);
    }

    #[test]
    fn run_command_bounded_kills_hung_subprocess_and_caps_stdout() {
        #[cfg(unix)]
        let (prog, hang_args) = ("sleep", vec!["5"]);
        #[cfg(windows)]
        let (prog, hang_args) = ("ping", vec!["-n", "6", "::1"]);

        let start = Instant::now();
        let res = run_command_bounded(prog, &hang_args, Duration::from_millis(150), 4096);
        assert!(matches!(res, Err(OsError::Timeout(_))));
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "hung subprocess was not killed promptly"
        );

        #[cfg(unix)]
        let (echo_prog, echo_args) = ("sh", vec!["-c", "printf '0123456789abcdef'"]);
        #[cfg(windows)]
        let (echo_prog, echo_args) = ("cmd", vec!["/C", "echo 0123456789abcdef"]);

        let out = run_command_bounded(echo_prog, &echo_args, Duration::from_secs(5), 8)
            .expect("bounded stdout command");
        assert!(out.success());
        assert_eq!(out.stdout.len(), 8);
        assert!(out.truncated);
    }

    #[test]
    fn run_command_bounded_reports_missing_binary_as_not_found() {
        let res = run_command_bounded(
            "hwbox_nonexistent_binary_9f8e7d6c",
            &["--version"],
            Duration::from_secs(2),
            1024,
        );
        assert!(matches!(res, Err(OsError::NotFound(_))));
    }

    #[test]
    fn fixture_cmd_override_supports_json_txt_and_error_simulations() {
        let root = temp_root("fixtures");
        let cmd_dir = root.join("hwbox_fixture/cmd");
        fs::create_dir_all(&cmd_dir).unwrap();

        fs::write(cmd_dir.join("last_x.txt"), b"reboot   system boot\n").unwrap();
        let txt = fixture_cmd_override(Some(&root), "last_x")
            .expect("txt fixture")
            .expect("ok");
        assert_eq!(txt.stdout, b"reboot   system boot\n");
        assert_eq!(txt.exit_code, Some(0));
        assert!(!txt.truncated);

        fs::write(
            cmd_dir.join("smartctl_sda.json"),
            r#"{"stdout":"SMART OK","stderr":"warn","exit_code":4,"duration_ms":42}"#,
        )
        .unwrap();
        let ok_json = fixture_cmd_override(Some(&root), "smartctl_sda")
            .expect("json fixture")
            .expect("ok");
        assert_eq!(ok_json.stdout, b"SMART OK");
        assert_eq!(ok_json.stderr, b"warn");
        assert_eq!(ok_json.exit_code, Some(4));
        assert_eq!(ok_json.duration_ms, 42);

        fs::write(
            cmd_dir.join("ipmitool_timeout.json"),
            r#"{"status":"timeout"}"#,
        )
        .unwrap();
        assert!(matches!(
            fixture_cmd_override(Some(&root), "ipmitool_timeout"),
            Some(Err(OsError::Timeout("ipmitool")))
        ));

        fs::write(
            cmd_dir.join("ipmitool_perm.json"),
            r#"{"status":"permission_denied","detail":"EACCES /dev/ipmi0"}"#,
        )
        .unwrap();
        assert!(matches!(
            fixture_cmd_override(Some(&root), "ipmitool_perm"),
            Some(Err(OsError::PermissionDenied(ref m))) if m == "EACCES /dev/ipmi0"
        ));

        fs::write(
            cmd_dir.join("nvme_missing.json"),
            r#"{"status":"not_found","detail":"nvme cli missing"}"#,
        )
        .unwrap();
        assert!(matches!(
            fixture_cmd_override(Some(&root), "nvme_missing"),
            Some(Err(OsError::NotFound(_)))
        ));

        fs::write(
            cmd_dir.join("gpu_err.json"),
            r#"{"status":"error","detail":"driver failure"}"#,
        )
        .unwrap();
        assert!(matches!(
            fixture_cmd_override(Some(&root), "gpu_err"),
            Some(Err(OsError::Io(ref m))) if m == "driver failure"
        ));

        // Traversal attempt gets sanitized so it cannot escape cmd_dir
        assert!(fixture_cmd_override(Some(&root), "../outside").is_none());

        // Sandbox root without matching fixture returns NotFound instead of running host binary
        let miss = run_command_with_fixture(
            Some(&root),
            "unconfigured_cmd",
            "cmd",
            &["/C", "echo should-not-run"],
            Duration::from_secs(2),
            1024,
        );
        assert!(matches!(miss, Err(OsError::NotFound(_))));

        // Truncation clamp applies to fixture stdout via run_command_with_fixture
        let clamped = run_command_with_fixture(
            Some(&root),
            "last_x",
            "last",
            &["-x"],
            Duration::from_secs(2),
            6,
        )
        .expect("clamped fixture");
        assert_eq!(clamped.stdout, b"reboot");
        assert!(clamped.truncated);

        let _ = fs::remove_dir_all(&root);
    }
}
