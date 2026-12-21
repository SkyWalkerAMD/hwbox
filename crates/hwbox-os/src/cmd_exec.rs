//! Bounded read-only subprocess execution, deterministic fixture overrides, and shared
//! wall-clock timeout budgeting.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use hwbox_proto::{CollectorHealth, CollectorHealthStatus};
use serde::Deserialize;

use crate::sysfs::ENV_SYSFS_ROOT;
use crate::traits::{OsError, SysfsAccess};

/// Default hard upper bound (64 KiB) on captured subprocess stderr bytes.
pub const DEFAULT_MAX_STDERR_BYTES: usize = 64 * 1024;

/// Collector sub-status tag emitted when a timed-out subprocess is isolated via process-group
/// termination (or detached if stuck in uninterruptible kernel D-state).
pub const COLLECTOR_STATUS_TIMEOUT_ISOLATED: &str = "timeout_isolated";

/// Default grace period (milliseconds) after sending `SIGTERM` to a timed-out process group
/// before escalating to `SIGKILL`.
pub const DEFAULT_SIGTERM_GRACE_MS: u64 = 200;

/// Default reap polling window (milliseconds) after `SIGKILL` before detaching an unkillable
/// (`TASK_UNINTERRUPTIBLE` / D-state) child without blocking.
pub const DEFAULT_SIGKILL_REAP_MS: u64 = 250;

/// Poll interval used while waiting on a child process or reaping after signal delivery.
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Maximum wait window to drain stdout/stderr reader channels after normal child exit so an
/// orphaned grandchild holding inherited pipe FDs open cannot hang collection.
const NORMAL_EXIT_PIPE_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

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

/// Structured diagnostic report produced when a subprocess times out and undergoes process-group
/// isolation (`SIGTERM` -> `SIGKILL` -> non-blocking D-state detach).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeoutIsolationReport {
    pub op_name: &'static str,
    pub pgid: Option<u32>,
    pub sent_sigterm: bool,
    pub escalated_sigkill: bool,
    pub reaped: bool,
    pub elapsed_ms: u64,
}

impl fmt::Display for TimeoutIsolationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "timeout during {} (collector_status={}, pgid={:?}, sigterm={}, sigkill={}, reaped={}, elapsed_ms={})",
            self.op_name,
            COLLECTOR_STATUS_TIMEOUT_ISOLATED,
            self.pgid,
            self.sent_sigterm,
            self.escalated_sigkill,
            self.reaped,
            self.elapsed_ms,
        )
    }
}

/// Error type returned by hardened process-group isolated subprocess execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsolatedExecError {
    TimeoutIsolated(TimeoutIsolationReport),
    Os(OsError),
}

impl fmt::Display for IsolatedExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimeoutIsolated(report) => fmt::Display::fmt(report, f),
            Self::Os(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for IsolatedExecError {}

impl From<OsError> for IsolatedExecError {
    fn from(err: OsError) -> Self {
        Self::Os(err)
    }
}

impl IsolatedExecError {
    /// Convert into the legacy [`OsError`] representation, mapping [`Self::TimeoutIsolated`] to
    /// [`OsError::Timeout`].
    pub fn into_os_error(self) -> OsError {
        match self {
            Self::TimeoutIsolated(report) => OsError::Timeout(report.op_name),
            Self::Os(err) => err,
        }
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
    #[serde(default)]
    pgid: Option<u32>,
    #[serde(default)]
    sent_sigterm: Option<bool>,
    #[serde(default)]
    escalated_sigkill: Option<bool>,
    #[serde(default)]
    reaped: Option<bool>,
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
    } else if lower.starts_with("rocm-smi") || lower.starts_with("rocm_smi") {
        "rocm-smi"
    } else if lower.starts_with("amd-smi") || lower.starts_with("amd_smi") {
        "amd-smi"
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

fn parse_fixture_cmd_json_isolated(
    sanitized: &str,
    raw: &[u8],
) -> Result<CommandOutput, IsolatedExecError> {
    let parsed: FixtureCmdJson = serde_json::from_slice(raw).map_err(|err| {
        IsolatedExecError::Os(OsError::InvalidResponse(format!(
            "invalid fixture json for {sanitized}: {err}"
        )))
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
        "timeout_isolated" => Err(IsolatedExecError::TimeoutIsolated(TimeoutIsolationReport {
            op_name: static_program_label(sanitized),
            pgid: parsed.pgid,
            sent_sigterm: parsed.sent_sigterm.unwrap_or(true),
            escalated_sigkill: parsed.escalated_sigkill.unwrap_or(true),
            reaped: parsed.reaped.unwrap_or(false),
            elapsed_ms: parsed.duration_ms,
        })),
        "timeout" => Err(IsolatedExecError::Os(OsError::Timeout(
            static_program_label(sanitized),
        ))),
        "permission_denied" | "eacces" => Err(IsolatedExecError::Os(OsError::PermissionDenied(
            parsed.detail.unwrap_or_else(|| sanitized.to_string()),
        ))),
        "not_found" | "enoent" => Err(IsolatedExecError::Os(OsError::NotFound(
            parsed.detail.unwrap_or_else(|| sanitized.to_string()),
        ))),
        "unsupported" | "not_supported" => Err(IsolatedExecError::Os(
            OsError::UnsupportedPlatform(static_program_label(sanitized)),
        )),
        "error" | "io" => Err(IsolatedExecError::Os(OsError::Io(
            parsed
                .detail
                .unwrap_or_else(|| format!("simulated command error for {sanitized}")),
        ))),
        other => Err(IsolatedExecError::Os(OsError::InvalidResponse(format!(
            "unknown fixture status '{other}' for {sanitized}"
        )))),
    }
}

/// Look up a deterministic command fixture through [`SysfsAccess`] at
/// `hwbox_fixture/cmd/<sanitized_key>.{json,txt}` preserving [`IsolatedExecError`] semantics.
pub fn fixture_cmd_override_sysfs_isolated(
    sysfs: &dyn SysfsAccess,
    key: &str,
) -> Option<Result<CommandOutput, IsolatedExecError>> {
    let sanitized = sanitize_fixture_key(key);
    if sanitized.is_empty() {
        return None;
    }

    let json_rel = format!("hwbox_fixture/cmd/{sanitized}.json");
    if let Ok(raw) = sysfs.read_bytes(&json_rel) {
        return Some(parse_fixture_cmd_json_isolated(&sanitized, &raw));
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

/// Look up a deterministic command fixture through [`SysfsAccess`] at
/// `hwbox_fixture/cmd/<sanitized_key>.{json,txt}`.
pub fn fixture_cmd_override_sysfs(
    sysfs: &dyn SysfsAccess,
    key: &str,
) -> Option<Result<CommandOutput, OsError>> {
    fixture_cmd_override_sysfs_isolated(sysfs, key)
        .map(|res| res.map_err(IsolatedExecError::into_os_error))
}

/// Look up a deterministic command fixture at `<root>/hwbox_fixture/cmd/<sanitized_key>.{json,txt}`
/// preserving [`IsolatedExecError`] (including `timeout_isolated` status simulations).
pub fn fixture_cmd_override_isolated(
    root: Option<&Path>,
    key: &str,
) -> Option<Result<CommandOutput, IsolatedExecError>> {
    let base_root = effective_fixture_root(root)?;
    let sanitized = sanitize_fixture_key(key);
    if sanitized.is_empty() {
        return None;
    }

    let cmd_dir = base_root.join("hwbox_fixture").join("cmd");
    let json_path = cmd_dir.join(format!("{sanitized}.json"));
    if let Some(raw) = read_regular_fixture_file(&json_path) {
        return Some(parse_fixture_cmd_json_isolated(&sanitized, &raw));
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

/// Look up a deterministic command fixture at `<root>/hwbox_fixture/cmd/<sanitized_key>.{json,txt}`.
///
/// When `root` is `None`, falls back to `HWBOX_SYSFS_ROOT` if set and non-empty. Supports both
/// `.json` (simulating `ok`, `timeout`, `timeout_isolated`, `permission_denied`, `not_found`,
/// `unsupported`, `error`, custom `exit_code`, `stderr`, `truncated`, `duration_ms`) and `.txt`
/// (raw stdout, exit code 0).
pub fn fixture_cmd_override(
    root: Option<&Path>,
    key: &str,
) -> Option<Result<CommandOutput, OsError>> {
    fixture_cmd_override_isolated(root, key)
        .map(|res| res.map_err(IsolatedExecError::into_os_error))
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

fn poll_reap_child(child: &mut Child, max_wait: Duration) -> bool {
    let wait_start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {
                let elapsed = wait_start.elapsed();
                if elapsed >= max_wait {
                    return false;
                }
                let remaining = max_wait.saturating_sub(elapsed);
                std::thread::sleep(CHILD_POLL_INTERVAL.min(remaining));
            }
            Err(_) => return false,
        }
    }
}

#[cfg(unix)]
fn isolate_and_terminate_child(
    child: &mut Child,
    op_name: &'static str,
    start: Instant,
    sigterm_grace: Duration,
    sigkill_reap: Duration,
) -> TimeoutIsolationReport {
    let raw_pid = child.id();
    // Strictly require `pgid > 1` so `-pgid` is strictly `< -1`: never signal `0` (our own
    // process group) or `-1` (every process we have permission to signal).
    let valid_pgid = libc::pid_t::try_from(raw_pid).ok().filter(|&p| p > 1);
    let pgid_opt = valid_pgid.map(|_| raw_pid);

    let (sent_sigterm, escalated_sigkill, reaped) = if let Some(pgid) = valid_pgid {
        // SAFETY: `pgid` was verified strictly `> 1`, so `-pgid < -1` targets exclusively the
        // child's dedicated process group created via `CommandExt::process_group(0)`.
        let _ = unsafe { libc::kill(-pgid, libc::SIGTERM) };
        let term_reaped = poll_reap_child(child, sigterm_grace);

        if term_reaped {
            (true, false, true)
        } else {
            // SAFETY: `pgid` was verified strictly `> 1`, so `-pgid < -1` targets exclusively the
            // child's dedicated process group for forced `SIGKILL` escalation.
            let _ = unsafe { libc::kill(-pgid, libc::SIGKILL) };
            let kill_reaped = poll_reap_child(child, sigkill_reap);
            (true, true, kill_reaped)
        }
    } else {
        let _ = child.kill();
        let kill_reaped = poll_reap_child(child, sigkill_reap);
        (false, true, kill_reaped)
    };

    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    TimeoutIsolationReport {
        op_name,
        pgid: pgid_opt,
        sent_sigterm,
        escalated_sigkill,
        reaped,
        elapsed_ms,
    }
}

#[cfg(not(unix))]
fn isolate_and_terminate_child(
    child: &mut Child,
    op_name: &'static str,
    start: Instant,
    _sigterm_grace: Duration,
    sigkill_reap: Duration,
) -> TimeoutIsolationReport {
    let pid = Some(child.id()).filter(|&p| p > 0);
    let _ = child.kill();
    let reaped = poll_reap_child(child, sigkill_reap);
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    TimeoutIsolationReport {
        op_name,
        pgid: pid,
        sent_sigterm: false,
        escalated_sigkill: true,
        reaped,
        elapsed_ms,
    }
}

/// Execute an already-configured [`Command`] with dedicated process-group isolation, strict
/// wall-clock timeout, staged `SIGTERM` -> `SIGKILL` escalation, and non-blocking D-state detach.
///
/// On Unix, places the child and all descendants in a dedicated process group via
/// `CommandExt::process_group(0)` (`setpgid(0, 0)`). On timeout, sends `SIGTERM` to `-pgid`,
/// polls `try_wait()` up to `sigterm_grace`, escalates to `SIGKILL` on `-pgid`, polls up to
/// `sigkill_reap`, and if still un-reaped (e.g. Linux `TASK_UNINTERRUPTIBLE` / D-state kernel
/// driver hang) detaches immediately without calling blocking `child.wait()` or joining pipe
/// reader threads.
pub fn run_prepared_command_isolated(
    cmd: &mut Command,
    op_name: &'static str,
    timeout: Duration,
    sigterm_grace: Duration,
    sigkill_reap: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<CommandOutput, IsolatedExecError> {
    if timeout.is_zero() {
        return Err(IsolatedExecError::TimeoutIsolated(TimeoutIsolationReport {
            op_name,
            pgid: None,
            sent_sigterm: false,
            escalated_sigkill: false,
            reaped: true,
            elapsed_ms: 0,
        }));
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let start = Instant::now();
    let mut child = cmd.spawn().map_err(|e| {
        IsolatedExecError::Os(match e.kind() {
            ErrorKind::NotFound => OsError::NotFound(op_name.to_string()),
            ErrorKind::PermissionDenied => OsError::PermissionDenied(op_name.to_string()),
            _ => OsError::Io(format!("{op_name} execution failed: {e}")),
        })
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let (stdout_tx, stdout_rx) = mpsc::channel::<(Vec<u8>, bool)>();
    let (stderr_tx, stderr_rx) = mpsc::channel::<(Vec<u8>, bool)>();

    let _stdout_handle = std::thread::spawn(move || {
        let res = stdout_pipe
            .map(|pipe| read_bounded_stream(pipe, max_stdout_bytes))
            .unwrap_or_default();
        let _ = stdout_tx.send(res);
    });
    let _stderr_handle = std::thread::spawn(move || {
        let res = stderr_pipe
            .map(|pipe| read_bounded_stream(pipe, max_stderr_bytes))
            .unwrap_or_default();
        let _ = stderr_tx.send(res);
    });

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let report = isolate_and_terminate_child(
                        &mut child,
                        op_name,
                        start,
                        sigterm_grace,
                        sigkill_reap,
                    );
                    // CRITICAL D-STATE PROTECTION: never call blocking `child.wait()` and never
                    // `.join()` pipe reader threads on timeout. Dropping handles detaches cleanly
                    // so `hwbox` returns promptly even if a driver is stuck in D-state.
                    return Err(IsolatedExecError::TimeoutIsolated(report));
                }
                let remaining = timeout.saturating_sub(start.elapsed());
                std::thread::sleep(CHILD_POLL_INTERVAL.min(remaining));
            }
            Err(err) => {
                let _ = isolate_and_terminate_child(
                    &mut child,
                    op_name,
                    start,
                    Duration::ZERO,
                    sigkill_reap,
                );
                return Err(IsolatedExecError::Os(OsError::Io(format!(
                    "{op_name} wait failed: {err}"
                ))));
            }
        }
    };

    let drain_deadline = Instant::now() + NORMAL_EXIT_PIPE_DRAIN_TIMEOUT;
    let (stdout, stdout_truncated) = stdout_rx
        .recv_timeout(drain_deadline.saturating_duration_since(Instant::now()))
        .unwrap_or_default();
    let (stderr, _stderr_truncated) = stderr_rx
        .recv_timeout(drain_deadline.saturating_duration_since(Instant::now()))
        .unwrap_or_default();
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(CommandOutput {
        stdout,
        stderr,
        exit_code: status.code(),
        truncated: stdout_truncated,
        duration_ms,
    })
}

/// Execute an already-configured [`Command`] with strict wall-clock timeout and bounded stdout and
/// stderr pipe draining. Delegates to [`run_prepared_command_isolated`] for process-group isolation
/// and non-blocking D-state detach.
pub(crate) fn run_prepared_command_bounded(
    cmd: &mut Command,
    op_name: &'static str,
    timeout: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<CommandOutput, OsError> {
    run_prepared_command_isolated(
        cmd,
        op_name,
        timeout,
        Duration::from_millis(DEFAULT_SIGTERM_GRACE_MS),
        Duration::from_millis(DEFAULT_SIGKILL_REAP_MS),
        max_stdout_bytes,
        max_stderr_bytes,
    )
    .map_err(IsolatedExecError::into_os_error)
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

fn build_sanitized_command(program: &str, args: &[&str]) -> Command {
    #[cfg(unix)]
    {
        let resolved = resolve_unix_program(program);
        let mut c = Command::new(resolved);
        c.env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .args(args);
        c
    }

    #[cfg(not(unix))]
    {
        let mut c = Command::new(program);
        c.args(args);
        c
    }
}

/// Run a read-only external program with process-group isolation, strict wall-clock timeout,
/// and bounded stdout/stderr capture, returning [`IsolatedExecError`] on timeout isolation or OS
/// errors.
pub fn run_command_isolated(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_stdout_bytes: usize,
) -> Result<CommandOutput, IsolatedExecError> {
    let op_name = static_program_label(program);
    if timeout.is_zero() {
        return Err(IsolatedExecError::TimeoutIsolated(TimeoutIsolationReport {
            op_name,
            pgid: None,
            sent_sigterm: false,
            escalated_sigkill: false,
            reaped: true,
            elapsed_ms: 0,
        }));
    }

    if std::env::var_os(ENV_SYSFS_ROOT).is_some_and(|v| !v.is_empty()) {
        let base = Path::new(program)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(program);
        if !args.is_empty() {
            let full_key = format!("{base}_{}", args.join("_"));
            if let Some(res) = fixture_cmd_override_isolated(None, &full_key) {
                return res.map(|out| clamp_output_stdout(out, max_stdout_bytes));
            }
        }
        if let Some(res) = fixture_cmd_override_isolated(None, base) {
            return res.map(|out| clamp_output_stdout(out, max_stdout_bytes));
        }
    }

    let mut cmd = build_sanitized_command(program, args);
    run_prepared_command_isolated(
        &mut cmd,
        op_name,
        timeout,
        Duration::from_millis(DEFAULT_SIGTERM_GRACE_MS),
        Duration::from_millis(DEFAULT_SIGKILL_REAP_MS),
        max_stdout_bytes,
        DEFAULT_MAX_STDERR_BYTES,
    )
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
    let op_name = static_program_label(program);
    if timeout.is_zero() {
        return Err(OsError::Timeout(op_name));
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

    let mut cmd = build_sanitized_command(program, args);
    run_prepared_command_bounded(
        &mut cmd,
        op_name,
        timeout,
        max_stdout_bytes,
        DEFAULT_MAX_STDERR_BYTES,
    )
}

/// Run a command with an explicit fixture lookup key, optional sandbox root, and full
/// process-group timeout isolation reporting.
///
/// Honors `timeout_isolated` JSON fixtures and returns [`IsolatedExecError::TimeoutIsolated`]
/// instead of collapsing isolation metadata into a plain [`OsError::Timeout`].
pub fn run_command_isolated_with_fixture(
    sysfs_root: Option<&Path>,
    fixture_key: &str,
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_stdout_bytes: usize,
) -> Result<CommandOutput, IsolatedExecError> {
    if timeout.is_zero() {
        return Err(IsolatedExecError::TimeoutIsolated(TimeoutIsolationReport {
            op_name: static_program_label(program),
            pgid: None,
            sent_sigterm: false,
            escalated_sigkill: false,
            reaped: true,
            elapsed_ms: 0,
        }));
    }

    if let Some(res) = fixture_cmd_override_isolated(sysfs_root, fixture_key) {
        return res.map(|out| clamp_output_stdout(out, max_stdout_bytes));
    }

    if is_sandbox_root(sysfs_root) {
        return Err(IsolatedExecError::Os(OsError::NotFound(
            fixture_key.to_string(),
        )));
    }

    run_command_isolated(program, args, timeout, max_stdout_bytes)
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
    run_command_isolated_with_fixture(
        sysfs_root,
        fixture_key,
        program,
        args,
        timeout,
        max_stdout_bytes,
    )
    .map_err(IsolatedExecError::into_os_error)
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

/// Map an [`IsolatedExecError`] into a [`CollectorHealth`] plus an optional fine-grained
/// collector sub-status tag (`Some("timeout_isolated")` when a timed-out subprocess was isolated).
pub fn isolated_error_to_collector_health(
    err: &IsolatedExecError,
    duration_ms: u64,
) -> (CollectorHealth, Option<&'static str>) {
    match err {
        IsolatedExecError::TimeoutIsolated(report) => {
            let pgid_str = report
                .pgid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "none".to_string());
            let detail = format!(
                "collector_status={COLLECTOR_STATUS_TIMEOUT_ISOLATED}; op={}; pgid={pgid_str}; sigterm={}; sigkill={}; reaped={}; elapsed_ms={}",
                report.op_name,
                report.sent_sigterm,
                report.escalated_sigkill,
                report.reaped,
                report.elapsed_ms,
            );
            (
                CollectorHealth::with_metrics(
                    CollectorHealthStatus::Timeout,
                    detail,
                    duration_ms,
                    0,
                )
                .with_collector_status(COLLECTOR_STATUS_TIMEOUT_ISOLATED),
                Some(COLLECTOR_STATUS_TIMEOUT_ISOLATED),
            )
        }
        IsolatedExecError::Os(os_err) => (os_error_to_collector_health(os_err, duration_ms), None),
    }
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

        // timeout_isolated fixture maps cleanly to OsError::Timeout on legacy path and preserves
        // full TimeoutIsolationReport on isolated path + collector health helper.
        fs::write(
            cmd_dir.join("nvidia_smi_hang.json"),
            r#"{"status":"timeout_isolated","pgid":4242,"sent_sigterm":true,"escalated_sigkill":true,"reaped":false,"duration_ms":5450}"#,
        )
        .unwrap();
        assert!(matches!(
            fixture_cmd_override(Some(&root), "nvidia_smi_hang"),
            Some(Err(OsError::Timeout("nvidia-smi")))
        ));
        let iso_err = run_command_isolated_with_fixture(
            Some(&root),
            "nvidia_smi_hang",
            "nvidia-smi",
            &["--query-gpu=name"],
            Duration::from_secs(2),
            4096,
        )
        .expect_err("timeout_isolated fixture must error");
        match &iso_err {
            IsolatedExecError::TimeoutIsolated(rep) => {
                assert_eq!(rep.op_name, "nvidia-smi");
                assert_eq!(rep.pgid, Some(4242));
                assert!(rep.sent_sigterm);
                assert!(rep.escalated_sigkill);
                assert!(!rep.reaped);
                assert_eq!(rep.elapsed_ms, 5450);
            }
            other => panic!("expected TimeoutIsolated, got {other:?}"),
        }
        let (health, sub_status) = isolated_error_to_collector_health(&iso_err, 5450);
        assert_eq!(health.status, CollectorHealthStatus::Timeout);
        assert_eq!(health.duration_ms, 5450);
        assert!(health.detail.contains("collector_status=timeout_isolated"));
        assert!(health.detail.contains("reaped=false"));
        assert_eq!(sub_status, Some(COLLECTOR_STATUS_TIMEOUT_ISOLATED));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn run_prepared_command_isolated_terminates_hung_subprocess_within_bounded_time() {
        #[cfg(unix)]
        let mut cmd = {
            let mut c = Command::new("/bin/sh");
            // Ignore SIGTERM and spawn a background grandchild so SIGKILL escalation on `-pgid`
            // is exercised end-to-end without leaking the grandchild.
            c.args(["-c", "trap '' TERM; sleep 30 & wait"]);
            c
        };
        #[cfg(not(unix))]
        let mut cmd = {
            let mut c = Command::new("ping");
            c.args(["-n", "30", "::1"]);
            c
        };

        let start = Instant::now();
        let err = run_prepared_command_isolated(
            &mut cmd,
            "nvidia-smi",
            Duration::from_millis(180),
            Duration::from_millis(120),
            Duration::from_millis(200),
            4096,
            DEFAULT_MAX_STDERR_BYTES,
        )
        .expect_err("hung subprocess must time out and be isolated");
        let wall = start.elapsed();

        assert!(
            wall < Duration::from_secs(3),
            "isolated timeout exceeded bounded wall-clock budget: {wall:?}"
        );

        match &err {
            IsolatedExecError::TimeoutIsolated(rep) => {
                assert_eq!(rep.op_name, "nvidia-smi");
                assert!(rep.pgid.is_some());
                assert!(rep.escalated_sigkill);
                assert!(rep.reaped);
                assert!(rep.elapsed_ms >= 150);
                #[cfg(unix)]
                assert!(rep.sent_sigterm);
            }
            other => panic!("expected TimeoutIsolated, got {other:?}"),
        }

        let (health, sub_status) = isolated_error_to_collector_health(&err, 250);
        assert_eq!(health.status, CollectorHealthStatus::Timeout);
        assert!(health.detail.contains("collector_status=timeout_isolated"));
        assert_eq!(sub_status, Some(COLLECTOR_STATUS_TIMEOUT_ISOLATED));
    }

    #[test]
    fn isolated_error_to_collector_health_passes_through_non_timeout_os_errors() {
        let perm = IsolatedExecError::Os(OsError::PermissionDenied("/dev/ipmi0".into()));
        let (health, sub_status) = isolated_error_to_collector_health(&perm, 19);
        assert_eq!(health.status, CollectorHealthStatus::PermissionDenied);
        assert_eq!(health.duration_ms, 19);
        assert_eq!(sub_status, None);

        let zero_timeout = run_command_isolated_with_fixture(
            None,
            "unused",
            "ipmitool",
            &["sel", "elist"],
            Duration::ZERO,
            1024,
        )
        .expect_err("zero timeout");
        let (z_health, z_sub) = isolated_error_to_collector_health(&zero_timeout, 0);
        assert_eq!(z_health.status, CollectorHealthStatus::Timeout);
        assert!(z_health
            .detail
            .contains("collector_status=timeout_isolated"));
        assert_eq!(z_sub, Some(COLLECTOR_STATUS_TIMEOUT_ISOLATED));
    }
}
