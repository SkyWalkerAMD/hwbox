//! Strictly read-only out-of-band BMC SEL (`ipmitool`), storage SMART (`nvme`/`smartctl`),
//! and NVIDIA GPU (`nvidia-smi` + zero-subprocess sysfs/procfs presence detection) probes.
//!
//! All probes enforce wall-clock timeouts, bounded stdout capture, and deterministic
//! `HWBOX_SYSFS_ROOT` command/sysfs fixtures. Zero `unsafe` code is used in this module.

use std::path::Path;
use std::time::Duration;

use crate::cmd_exec::{
    fixture_cmd_override, fixture_cmd_override_isolated, is_sandbox_root, run_command_bounded,
    run_command_isolated, run_command_isolated_with_fixture, run_command_with_fixture,
    CommandOutput, IsolatedExecError, TimeoutIsolationReport,
};
use crate::traits::{OsError, SysfsAccess};

/// Hard upper bound (2 MiB) on captured `ipmitool sel elist` stdout.
pub const MAX_IPMITOOL_STDOUT_BYTES: usize = 2 * 1024 * 1024;

/// Hard upper bound (1 MiB) on captured `smartctl` / `nvme smart-log` / `nvidia-smi` stdout.
pub const MAX_OOB_PROBE_STDOUT_BYTES: usize = 1024 * 1024;

/// Hard upper bound on enumerated physical storage devices scanned per run.
pub const MAX_STORAGE_DEVICES: usize = 32;

/// NVIDIA PCI Vendor ID (`0x10de`).
const PCI_VENDOR_NVIDIA: u32 = 0x10de;
/// PCI Base Class `0x03` (Display controller: VGA `0x0300`, 3D controller `0x0302`, Display `0x0380`).
const PCI_BASE_CLASS_DISPLAY: u32 = 0x03;

/// Physical storage block device candidate discovered under `/sys/block`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockDeviceCandidate {
    pub dev_path: String,
    pub name: String,
    pub is_nvme: bool,
}

/// Strictly read-only `ipmitool sel elist` probe bounded to 2 MiB stdout and `timeout`.
///
/// Honors fixture key `ipmitool_sel_elist` under `<root>/hwbox_fixture/cmd/`.
/// NEVER invokes `ipmitool sel clear` or any mutating BMC subcommand.
pub fn probe_ipmitool_sel_elist(
    sysfs_root: Option<&Path>,
    timeout: Duration,
) -> Result<CommandOutput, OsError> {
    let out = run_command_with_fixture(
        sysfs_root,
        "ipmitool_sel_elist",
        "ipmitool",
        &["sel", "elist"],
        timeout,
        MAX_IPMITOOL_STDOUT_BYTES,
    )?;

    if out.success() {
        return Ok(out);
    }

    let stderr_text = String::from_utf8_lossy(&out.stderr);
    let stdout_text = String::from_utf8_lossy(&out.stdout);
    let combined_lower = format!("{stderr_text}\n{stdout_text}").to_ascii_lowercase();

    if combined_lower.contains("permission denied")
        || combined_lower.contains("operation not permitted")
        || combined_lower.contains("eacces")
    {
        return Err(OsError::PermissionDenied(format!(
            "ipmitool sel elist: {}",
            first_nonempty_line(&stderr_text).unwrap_or("permission denied")
        )));
    }

    if combined_lower.contains("could not open device")
        || combined_lower.contains("no such file")
        || combined_lower.contains("unable to open")
        || combined_lower.contains("bmc not found")
    {
        return Err(OsError::NotFound(format!(
            "ipmitool sel elist: {}",
            first_nonempty_line(&stderr_text).unwrap_or("IPMI device unavailable")
        )));
    }

    // Preserve partial pipe-delimited SEL output if ipmitool returned entries before a minor error.
    if stdout_text
        .lines()
        .any(|line| line.matches('|').count() >= 4)
    {
        return Ok(out);
    }

    let detail = first_nonempty_line(&stderr_text)
        .or_else(|| first_nonempty_line(&stdout_text))
        .unwrap_or("non-zero exit status");
    Err(OsError::Io(format!(
        "ipmitool sel elist failed (exit={:?}): {detail}",
        out.exit_code
    )))
}

/// Enumerate physical NVMe (`nvme*n*`), SATA/SAS (`sd*`), and legacy ATA (`hd*`) block devices
/// from `/sys/block`, skipping virtual devices (`loop*`, `ram*`, `dm-*`, `sr*`, `zram*`, etc.)
/// and capping output to [`MAX_STORAGE_DEVICES`] (32) sorted entries.
pub fn enumerate_storage_devices(sysfs: &dyn SysfsAccess) -> Vec<BlockDeviceCandidate> {
    let Ok(mut entries) = sysfs.list_dir("sys/block") else {
        return Vec::new();
    };
    entries.sort();

    let mut out = Vec::new();
    for name in entries {
        if out.len() >= MAX_STORAGE_DEVICES {
            break;
        }
        let Some(is_nvme) = classify_physical_block_name(&name) else {
            continue;
        };
        out.push(BlockDeviceCandidate {
            dev_path: format!("/dev/{name}"),
            name,
            is_nvme,
        });
    }
    out
}

/// Strictly read-only `nvme smart-log <dev_path>` probe with per-device fixture support.
///
/// Looks up command fixtures in order: `nvme_smart_log_<dev>`, `nvme_<dev>`, `nvme_smart_log`.
pub fn probe_nvme_smart_cli(
    sysfs_root: Option<&Path>,
    dev_path: &str,
    timeout: Duration,
) -> Result<CommandOutput, OsError> {
    let dev_name = validate_dev_path(dev_path)?;
    let keys = [
        format!("nvme_smart_log_{dev_name}"),
        format!("nvme_{dev_name}"),
        "nvme_smart_log".to_string(),
    ];

    let out = run_probe_with_fixture_keys(
        sysfs_root,
        &keys,
        "nvme",
        &["smart-log", dev_path],
        timeout,
        MAX_OOB_PROBE_STDOUT_BYTES,
    )?;

    if out.success() {
        return Ok(out);
    }

    let stderr_text = String::from_utf8_lossy(&out.stderr);
    let stdout_text = String::from_utf8_lossy(&out.stdout);
    let combined_lower = format!("{stderr_text}\n{stdout_text}").to_ascii_lowercase();

    if combined_lower.contains("permission denied")
        || combined_lower.contains("operation not permitted")
    {
        return Err(OsError::PermissionDenied(format!(
            "nvme smart-log {dev_path}: {}",
            first_nonempty_line(&stderr_text).unwrap_or("permission denied")
        )));
    }
    if combined_lower.contains("no such file") || combined_lower.contains("inappropriate ioctl") {
        return Err(OsError::NotFound(format!(
            "nvme smart-log {dev_path}: {}",
            first_nonempty_line(&stderr_text).unwrap_or("device unavailable")
        )));
    }

    let detail = first_nonempty_line(&stderr_text)
        .or_else(|| first_nonempty_line(&stdout_text))
        .unwrap_or("non-zero exit status");
    Err(OsError::Io(format!(
        "nvme smart-log {dev_path} failed (exit={:?}): {detail}",
        out.exit_code
    )))
}

/// Returns `true` when a `smartctl` exit code indicates success (`0`) or a SMART diagnostic
/// bitmask (`bits 2..=7`: SMART command error `4`, disk failing `8`, prefail threshold `16`,
/// past threshold `32`, error log entries `64`, self-test log errors `128`) with bits 0 and 1
/// clear.
pub fn is_smartctl_recoverable_exit_code(exit_code: Option<i32>) -> bool {
    match exit_code {
        Some(0) => true,
        Some(code) if (0..=255).contains(&code) => (code & 0x03) == 0 && (code & 0xFC) != 0,
        _ => false,
    }
}

/// Strictly read-only `smartctl -H -A -l selftest -l error <dev_path>` probe.
///
/// Compatible with EL7 `smartmontools 6.2/6.5` (no `-j` flag). Critically preserves and returns
/// `Ok(CommandOutput)` when `smartctl` exits with SMART status bitmasks (`4`, `8`, `16`, `32`,
/// `64`, `128`, or combinations thereof) so disks reporting SMART errors are parsed rather than
/// discarded as probe failures.
///
/// Looks up command fixtures in order: `smartctl_<dev>`, `smartctl_device_<dev>`, `smartctl`.
pub fn probe_smartctl_device(
    sysfs_root: Option<&Path>,
    dev_path: &str,
    timeout: Duration,
) -> Result<CommandOutput, OsError> {
    let dev_name = validate_dev_path(dev_path)?;
    let keys = [
        format!("smartctl_{dev_name}"),
        format!("smartctl_device_{dev_name}"),
        "smartctl".to_string(),
    ];

    let out = run_probe_with_fixture_keys(
        sysfs_root,
        &keys,
        "smartctl",
        &["-H", "-A", "-l", "selftest", "-l", "error", dev_path],
        timeout,
        MAX_OOB_PROBE_STDOUT_BYTES,
    )?;

    if is_smartctl_recoverable_exit_code(out.exit_code) {
        return Ok(out);
    }

    let stderr_text = String::from_utf8_lossy(&out.stderr);
    let stdout_text = String::from_utf8_lossy(&out.stdout);
    let combined_lower = format!("{stderr_text}\n{stdout_text}").to_ascii_lowercase();

    if combined_lower.contains("permission denied")
        || combined_lower.contains("operation not permitted")
    {
        return Err(OsError::PermissionDenied(format!(
            "smartctl {dev_path}: {}",
            first_nonempty_line(&stderr_text)
                .or_else(|| first_nonempty_line(&stdout_text))
                .unwrap_or("permission denied")
        )));
    }

    // Some storage controllers set bit 1 alongside SMART status bits while still printing valid
    // SMART tables on stdout; preserve stdout when recognized SMART sections are present.
    if out
        .exit_code
        .is_some_and(|code| (0..=255).contains(&code) && (code & 0xFC) != 0)
        && (combined_lower.contains("smart overall-health")
            || combined_lower.contains("smart health status")
            || combined_lower.contains("reallocated_sector_ct")
            || combined_lower.contains("elements in grown defect list")
            || combined_lower.contains("smart/health information"))
    {
        return Ok(out);
    }

    if combined_lower.contains("no such file")
        || combined_lower.contains("unable to detect device type")
        || combined_lower.contains("smart support is: unavailable")
        || combined_lower.contains("device lacks smart capability")
    {
        return Err(OsError::NotFound(format!(
            "smartctl {dev_path}: {}",
            first_nonempty_line(&stderr_text)
                .or_else(|| first_nonempty_line(&stdout_text))
                .unwrap_or("SMART unsupported or device missing")
        )));
    }

    let detail = first_nonempty_line(&stderr_text)
        .or_else(|| first_nonempty_line(&stdout_text))
        .unwrap_or("non-zero exit status");
    Err(OsError::Io(format!(
        "smartctl {dev_path} failed (exit={:?}): {detail}",
        out.exit_code
    )))
}

/// Fast zero-subprocess check determining whether at least one NVIDIA GPU is present on the host.
///
/// Returns `true` if `/proc/driver/nvidia/gpus` has entries OR any PCI device under
/// `/sys/bus/pci/devices/*` has vendor ID `0x10de` (NVIDIA) and PCI class `0x03xxxx`
/// (VGA / 3D / Display controller).
pub fn nvidia_gpu_present(sysfs: &dyn SysfsAccess) -> bool {
    if let Ok(gpus) = sysfs.list_dir("proc/driver/nvidia/gpus") {
        if !gpus.is_empty() {
            return true;
        }
    }

    let Ok(pci_devs) = sysfs.list_dir("sys/bus/pci/devices") else {
        return false;
    };

    for bdf in pci_devs {
        let vendor_path = format!("sys/bus/pci/devices/{bdf}/vendor");
        let Ok(vendor_raw) = sysfs.read_to_string(&vendor_path) else {
            continue;
        };
        if parse_hex_u32(&vendor_raw) != Some(PCI_VENDOR_NVIDIA) {
            continue;
        }

        let class_path = format!("sys/bus/pci/devices/{bdf}/class");
        let Ok(class_raw) = sysfs.read_to_string(&class_path) else {
            continue;
        };
        if let Some(class_val) = parse_hex_u32(&class_raw) {
            if (class_val >> 16) == PCI_BASE_CLASS_DISPLAY {
                return true;
            }
        }
    }

    false
}

/// Strictly read-only `nvidia-smi` GPU health query (index, PCI bus ID, name, temperature,
/// volatile/aggregate uncorrected ECC counts, and DBE/SBE retired pages).
///
/// Honors command fixture keys `nvidia_smi_health` (primary) and `nvidia_smi` (fallback).
pub fn probe_nvidia_smi_health(
    sysfs_root: Option<&Path>,
    timeout: Duration,
) -> Result<CommandOutput, OsError> {
    let keys = ["nvidia_smi_health".to_string(), "nvidia_smi".to_string()];
    let args = [
        "--query-gpu=index,pci.bus_id,name,temperature.gpu,ecc.errors.uncorrected.volatile.total,ecc.errors.uncorrected.aggregate.total,retired_pages.dbe,retired_pages.sbe",
        "--format=csv,noheader,nounits",
    ];

    let out = run_probe_with_fixture_keys(
        sysfs_root,
        &keys,
        "nvidia-smi",
        &args,
        timeout,
        MAX_OOB_PROBE_STDOUT_BYTES,
    )?;

    classify_nvidia_smi_result(out, "nvidia-smi health")
}

/// Strictly read-only `nvidia-smi` remapped-rows query (`pci.bus_id`, uncorrectable count,
/// pending flag, failure flag).
///
/// Honors command fixture key `nvidia_smi_remapped`. Maps unsupported older-driver field errors
/// cleanly to `OsError::UnsupportedPlatform("nvidia-smi")`.
pub fn probe_nvidia_smi_remapped(
    sysfs_root: Option<&Path>,
    timeout: Duration,
) -> Result<CommandOutput, OsError> {
    let keys = ["nvidia_smi_remapped".to_string()];
    let args = [
        "--query-gpu=pci.bus_id,remapped_rows.uncorrectable,remapped_rows.pending,remapped_rows.failure",
        "--format=csv,noheader,nounits",
    ];

    let out = run_probe_with_fixture_keys(
        sysfs_root,
        &keys,
        "nvidia-smi",
        &args,
        timeout,
        MAX_OOB_PROBE_STDOUT_BYTES,
    )?;

    classify_nvidia_smi_result(out, "nvidia-smi remapped-rows")
}

fn classify_nvidia_smi_result(out: CommandOutput, label: &str) -> Result<CommandOutput, OsError> {
    if out.success() {
        return Ok(out);
    }

    let stderr_text = String::from_utf8_lossy(&out.stderr);
    let stdout_text = String::from_utf8_lossy(&out.stdout);
    let combined_lower = format!("{stderr_text}\n{stdout_text}").to_ascii_lowercase();

    if combined_lower.contains("permission denied")
        || combined_lower.contains("insufficient permissions")
    {
        return Err(OsError::PermissionDenied(format!(
            "{label}: {}",
            first_nonempty_line(&stderr_text)
                .or_else(|| first_nonempty_line(&stdout_text))
                .unwrap_or("permission denied")
        )));
    }

    if combined_lower.contains("is not a valid field")
        || combined_lower.contains("not supported")
        || combined_lower.contains("invalid argument")
    {
        return Err(OsError::UnsupportedPlatform("nvidia-smi"));
    }

    if combined_lower.contains("no devices were found") {
        return Err(OsError::NotFound(format!("{label}: no devices were found")));
    }

    let detail = first_nonempty_line(&stderr_text)
        .or_else(|| first_nonempty_line(&stdout_text))
        .unwrap_or("non-zero exit status");
    Err(OsError::Io(format!(
        "{label} failed (exit={:?}): {detail}",
        out.exit_code
    )))
}

fn run_probe_with_fixture_keys(
    sysfs_root: Option<&Path>,
    fixture_keys: &[String],
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_stdout_bytes: usize,
) -> Result<CommandOutput, OsError> {
    if timeout.is_zero() {
        return Err(OsError::Timeout(crate::cmd_exec::static_program_label(
            program,
        )));
    }

    for key in fixture_keys {
        if let Some(res) = fixture_cmd_override(sysfs_root, key) {
            return res.map(|mut out| {
                if out.stdout.len() > max_stdout_bytes {
                    out.stdout.truncate(max_stdout_bytes);
                    out.truncated = true;
                }
                out
            });
        }
    }

    if is_sandbox_root(sysfs_root) {
        let primary = fixture_keys
            .first()
            .cloned()
            .unwrap_or_else(|| program.to_string());
        return Err(OsError::NotFound(primary));
    }

    run_command_bounded(program, args, timeout, max_stdout_bytes)
}

fn run_probe_isolated_with_fixture_keys(
    sysfs_root: Option<&Path>,
    fixture_keys: &[String],
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_stdout_bytes: usize,
) -> Result<CommandOutput, IsolatedExecError> {
    if timeout.is_zero() {
        return Err(IsolatedExecError::TimeoutIsolated(TimeoutIsolationReport {
            op_name: crate::cmd_exec::static_program_label(program),
            pgid: None,
            sent_sigterm: false,
            escalated_sigkill: false,
            reaped: true,
            elapsed_ms: 0,
        }));
    }

    for key in fixture_keys {
        if let Some(res) = fixture_cmd_override_isolated(sysfs_root, key) {
            return res.map(|mut out| {
                if out.stdout.len() > max_stdout_bytes {
                    out.stdout.truncate(max_stdout_bytes);
                    out.truncated = true;
                }
                out
            });
        }
    }

    if is_sandbox_root(sysfs_root) {
        let primary = fixture_keys
            .first()
            .cloned()
            .unwrap_or_else(|| program.to_string());
        return Err(IsolatedExecError::Os(OsError::NotFound(primary)));
    }

    run_command_isolated(program, args, timeout, max_stdout_bytes)
}

/// Strictly read-only `ipmitool sel elist` probe preserving full process-group timeout isolation
/// metadata ([`IsolatedExecError::TimeoutIsolated`]).
pub fn probe_ipmitool_sel_elist_isolated(
    sysfs_root: Option<&Path>,
    timeout: Duration,
) -> Result<CommandOutput, IsolatedExecError> {
    let out = run_command_isolated_with_fixture(
        sysfs_root,
        "ipmitool_sel_elist",
        "ipmitool",
        &["sel", "elist"],
        timeout,
        MAX_IPMITOOL_STDOUT_BYTES,
    )?;

    if out.success() {
        return Ok(out);
    }

    let stderr_text = String::from_utf8_lossy(&out.stderr);
    let stdout_text = String::from_utf8_lossy(&out.stdout);
    let combined_lower = format!("{stderr_text}\n{stdout_text}").to_ascii_lowercase();

    if combined_lower.contains("permission denied")
        || combined_lower.contains("operation not permitted")
        || combined_lower.contains("eacces")
    {
        return Err(IsolatedExecError::Os(OsError::PermissionDenied(format!(
            "ipmitool sel elist: {}",
            first_nonempty_line(&stderr_text).unwrap_or("permission denied")
        ))));
    }
    if combined_lower.contains("could not open device")
        || combined_lower.contains("no such file")
        || combined_lower.contains("unable to open")
        || combined_lower.contains("bmc not found")
    {
        return Err(IsolatedExecError::Os(OsError::NotFound(format!(
            "ipmitool sel elist: {}",
            first_nonempty_line(&stderr_text).unwrap_or("IPMI device unavailable")
        ))));
    }
    if stdout_text
        .lines()
        .any(|line| line.matches('|').count() >= 4)
    {
        return Ok(out);
    }
    let detail = first_nonempty_line(&stderr_text)
        .or_else(|| first_nonempty_line(&stdout_text))
        .unwrap_or("non-zero exit status");
    Err(IsolatedExecError::Os(OsError::Io(format!(
        "ipmitool sel elist failed (exit={:?}): {detail}",
        out.exit_code
    ))))
}

/// Strictly read-only `nvidia-smi` health query preserving full process-group timeout isolation
/// metadata ([`IsolatedExecError::TimeoutIsolated`]).
pub fn probe_nvidia_smi_health_isolated(
    sysfs_root: Option<&Path>,
    timeout: Duration,
) -> Result<CommandOutput, IsolatedExecError> {
    let keys = ["nvidia_smi_health".to_string(), "nvidia_smi".to_string()];
    let args = [
        "--query-gpu=index,pci.bus_id,name,temperature.gpu,ecc.errors.uncorrected.volatile.total,ecc.errors.uncorrected.aggregate.total,retired_pages.dbe,retired_pages.sbe",
        "--format=csv,noheader,nounits",
    ];
    let out = run_probe_isolated_with_fixture_keys(
        sysfs_root,
        &keys,
        "nvidia-smi",
        &args,
        timeout,
        MAX_OOB_PROBE_STDOUT_BYTES,
    )?;
    classify_nvidia_smi_result(out, "nvidia-smi health").map_err(IsolatedExecError::Os)
}

/// Strictly read-only `nvidia-smi` remapped-rows query preserving full process-group timeout
/// isolation metadata ([`IsolatedExecError::TimeoutIsolated`]).
pub fn probe_nvidia_smi_remapped_isolated(
    sysfs_root: Option<&Path>,
    timeout: Duration,
) -> Result<CommandOutput, IsolatedExecError> {
    let keys = ["nvidia_smi_remapped".to_string()];
    let args = [
        "--query-gpu=pci.bus_id,remapped_rows.uncorrectable,remapped_rows.pending,remapped_rows.failure",
        "--format=csv,noheader,nounits",
    ];
    let out = run_probe_isolated_with_fixture_keys(
        sysfs_root,
        &keys,
        "nvidia-smi",
        &args,
        timeout,
        MAX_OOB_PROBE_STDOUT_BYTES,
    )?;
    classify_nvidia_smi_result(out, "nvidia-smi remapped-rows").map_err(IsolatedExecError::Os)
}

/// Strictly read-only `smartctl` probe preserving full process-group timeout isolation metadata.
pub fn probe_smartctl_device_isolated(
    sysfs_root: Option<&Path>,
    dev_path: &str,
    timeout: Duration,
) -> Result<CommandOutput, IsolatedExecError> {
    let dev_name = validate_dev_path(dev_path).map_err(IsolatedExecError::Os)?;
    let keys = [
        format!("smartctl_{dev_name}"),
        format!("smartctl_device_{dev_name}"),
        "smartctl".to_string(),
    ];
    let out = run_probe_isolated_with_fixture_keys(
        sysfs_root,
        &keys,
        "smartctl",
        &["-H", "-A", "-l", "selftest", "-l", "error", dev_path],
        timeout,
        MAX_OOB_PROBE_STDOUT_BYTES,
    )?;
    if is_smartctl_recoverable_exit_code(out.exit_code) {
        return Ok(out);
    }
    let stderr_text = String::from_utf8_lossy(&out.stderr);
    let stdout_text = String::from_utf8_lossy(&out.stdout);
    let combined_lower = format!("{stderr_text}\n{stdout_text}").to_ascii_lowercase();
    if combined_lower.contains("permission denied")
        || combined_lower.contains("operation not permitted")
    {
        return Err(IsolatedExecError::Os(OsError::PermissionDenied(format!(
            "smartctl {dev_path}: {}",
            first_nonempty_line(&stderr_text)
                .or_else(|| first_nonempty_line(&stdout_text))
                .unwrap_or("permission denied")
        ))));
    }
    if out
        .exit_code
        .is_some_and(|code| (0..=255).contains(&code) && (code & 0xFC) != 0)
        && (combined_lower.contains("smart overall-health")
            || combined_lower.contains("smart health status")
            || combined_lower.contains("reallocated_sector_ct")
            || combined_lower.contains("elements in grown defect list")
            || combined_lower.contains("smart/health information"))
    {
        return Ok(out);
    }
    if combined_lower.contains("no such file")
        || combined_lower.contains("unable to detect device type")
        || combined_lower.contains("smart support is: unavailable")
        || combined_lower.contains("device lacks smart capability")
    {
        return Err(IsolatedExecError::Os(OsError::NotFound(format!(
            "smartctl {dev_path}: {}",
            first_nonempty_line(&stderr_text)
                .or_else(|| first_nonempty_line(&stdout_text))
                .unwrap_or("SMART unsupported or device missing")
        ))));
    }
    let detail = first_nonempty_line(&stderr_text)
        .or_else(|| first_nonempty_line(&stdout_text))
        .unwrap_or("non-zero exit status");
    Err(IsolatedExecError::Os(OsError::Io(format!(
        "smartctl {dev_path} failed (exit={:?}): {detail}",
        out.exit_code
    ))))
}

/// Strictly read-only `nvme smart-log` probe preserving full process-group timeout isolation
/// metadata.
pub fn probe_nvme_smart_cli_isolated(
    sysfs_root: Option<&Path>,
    dev_path: &str,
    timeout: Duration,
) -> Result<CommandOutput, IsolatedExecError> {
    let dev_name = validate_dev_path(dev_path).map_err(IsolatedExecError::Os)?;
    let keys = [
        format!("nvme_smart_log_{dev_name}"),
        format!("nvme_{dev_name}"),
        "nvme_smart_log".to_string(),
    ];
    let out = run_probe_isolated_with_fixture_keys(
        sysfs_root,
        &keys,
        "nvme",
        &["smart-log", dev_path],
        timeout,
        MAX_OOB_PROBE_STDOUT_BYTES,
    )?;
    if out.success() {
        return Ok(out);
    }
    let stderr_text = String::from_utf8_lossy(&out.stderr);
    let stdout_text = String::from_utf8_lossy(&out.stdout);
    let combined_lower = format!("{stderr_text}\n{stdout_text}").to_ascii_lowercase();
    if combined_lower.contains("permission denied")
        || combined_lower.contains("operation not permitted")
    {
        return Err(IsolatedExecError::Os(OsError::PermissionDenied(format!(
            "nvme smart-log {dev_path}: {}",
            first_nonempty_line(&stderr_text).unwrap_or("permission denied")
        ))));
    }
    if combined_lower.contains("no such file") || combined_lower.contains("inappropriate ioctl") {
        return Err(IsolatedExecError::Os(OsError::NotFound(format!(
            "nvme smart-log {dev_path}: {}",
            first_nonempty_line(&stderr_text).unwrap_or("device unavailable")
        ))));
    }
    let detail = first_nonempty_line(&stderr_text)
        .or_else(|| first_nonempty_line(&stdout_text))
        .unwrap_or("non-zero exit status");
    Err(IsolatedExecError::Os(OsError::Io(format!(
        "nvme smart-log {dev_path} failed (exit={:?}): {detail}",
        out.exit_code
    ))))
}

fn validate_dev_path(dev_path: &str) -> Result<&str, OsError> {
    let Some(name) = dev_path.strip_prefix("/dev/") else {
        return Err(OsError::SecurityViolation(format!(
            "storage device path must start with /dev/: {dev_path:?}"
        )));
    };
    if name.is_empty()
        || name.starts_with('-')
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(OsError::SecurityViolation(format!(
            "invalid storage device name in path: {dev_path:?}"
        )));
    }
    Ok(name)
}

fn classify_physical_block_name(name: &str) -> Option<bool> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
    {
        return None;
    }

    // Explicitly reject virtual/pseudo block devices.
    if name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("dm-")
        || name.starts_with("sr")
        || name.starts_with("zram")
        || name.starts_with("md")
        || name.starts_with("fd")
        || name.starts_with("nbd")
    {
        return None;
    }

    // NVMe namespaces: `nvme<ctrl>n<ns>` (excluding partitions like `nvme0n1p1`).
    if let Some(rest) = name.strip_prefix("nvme") {
        let (ctrl, ns) = rest.split_once('n')?;
        let valid_ctrl = !ctrl.is_empty() && ctrl.bytes().all(|b| b.is_ascii_digit());
        let valid_ns = !ns.is_empty() && ns.bytes().all(|b| b.is_ascii_digit());
        if valid_ctrl && valid_ns {
            return Some(true);
        }
        return None;
    }

    // SCSI/SATA/SAS (`sd[a-z]+`) and legacy IDE (`hd[a-z]+`), excluding partitions (`sda1`).
    if let Some(rest) = name.strip_prefix("sd").or_else(|| name.strip_prefix("hd")) {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_lowercase()) {
            return Some(false);
        }
    }

    None
}

fn parse_hex_u32(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() {
        return None;
    }
    u32::from_str_radix(hex, 16).ok()
}

fn first_nonempty_line(text: &str) -> Option<&str> {
    text.lines().map(str::trim).find(|line| !line.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd_exec::os_error_to_collector_health;
    use crate::sysfs::RealSysfs;
    use hwbox_proto::CollectorHealthStatus;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-oob-probes-test-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn enumerate_storage_devices_filters_virtual_and_caps_at_32() {
        let root = temp_root("enum-storage");
        let blk = root.join("sys/block");
        for name in [
            "nvme0n1",
            "nvme1n1",
            "nvme0n1p1",
            "sda",
            "sdb",
            "sda1",
            "hda",
            "loop0",
            "ram0",
            "dm-0",
            "sr0",
            "zram0",
            "md0",
            "vda",
        ] {
            fs::create_dir_all(blk.join(name)).unwrap();
        }

        let sysfs = RealSysfs::with_root(&root);
        let devs = enumerate_storage_devices(&sysfs);
        assert_eq!(
            devs,
            vec![
                BlockDeviceCandidate {
                    dev_path: "/dev/hda".to_string(),
                    name: "hda".to_string(),
                    is_nvme: false,
                },
                BlockDeviceCandidate {
                    dev_path: "/dev/nvme0n1".to_string(),
                    name: "nvme0n1".to_string(),
                    is_nvme: true,
                },
                BlockDeviceCandidate {
                    dev_path: "/dev/nvme1n1".to_string(),
                    name: "nvme1n1".to_string(),
                    is_nvme: true,
                },
                BlockDeviceCandidate {
                    dev_path: "/dev/sda".to_string(),
                    name: "sda".to_string(),
                    is_nvme: false,
                },
                BlockDeviceCandidate {
                    dev_path: "/dev/sdb".to_string(),
                    name: "sdb".to_string(),
                    is_nvme: false,
                },
            ]
        );

        // Verify MAX_STORAGE_DEVICES cap (32)
        for i in 0..40 {
            fs::create_dir_all(blk.join(format!("nvme{i}n1"))).unwrap();
        }
        let capped = enumerate_storage_devices(&sysfs);
        assert_eq!(capped.len(), MAX_STORAGE_DEVICES);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn nvidia_gpu_present_detects_proc_and_pci_display_class_only() {
        // 1. Empty sysfs -> false
        let root_empty = temp_root("nv-empty");
        let sysfs_empty = RealSysfs::with_root(&root_empty);
        assert!(!nvidia_gpu_present(&sysfs_empty));

        // 2. NVIDIA Audio function (vendor 0x10de, class 0x040300) -> false
        let pci_audio = root_empty.join("sys/bus/pci/devices/0000_81_00.1");
        fs::create_dir_all(&pci_audio).unwrap();
        fs::write(pci_audio.join("vendor"), "0x10de\n").unwrap();
        fs::write(pci_audio.join("class"), "0x040300\n").unwrap();
        assert!(!nvidia_gpu_present(&sysfs_empty));

        // 3. Non-NVIDIA VGA GPU (vendor 0x1002, class 0x030000) -> false
        let pci_other = root_empty.join("sys/bus/pci/devices/0000_01_00.0");
        fs::create_dir_all(&pci_other).unwrap();
        fs::write(pci_other.join("vendor"), "0x1002\n").unwrap();
        fs::write(pci_other.join("class"), "0x030000\n").unwrap();
        assert!(!nvidia_gpu_present(&sysfs_empty));

        // 4. NVIDIA 3D compute GPU (vendor 0x10de, class 0x030200) -> true
        let pci_gpu = root_empty.join("sys/bus/pci/devices/0000_81_00.0");
        fs::create_dir_all(&pci_gpu).unwrap();
        fs::write(pci_gpu.join("vendor"), "0x10de\n").unwrap();
        fs::write(pci_gpu.join("class"), "0x030200\n").unwrap();
        assert!(nvidia_gpu_present(&sysfs_empty));

        // 5. /proc/driver/nvidia/gpus entry alone -> true
        let root_proc = temp_root("nv-proc");
        fs::create_dir_all(root_proc.join("proc/driver/nvidia/gpus/0000_3b_00.0")).unwrap();
        let sysfs_proc = RealSysfs::with_root(&root_proc);
        assert!(nvidia_gpu_present(&sysfs_proc));

        let _ = fs::remove_dir_all(&root_empty);
        let _ = fs::remove_dir_all(&root_proc);
    }

    #[test]
    fn smartctl_probe_preserves_stdout_on_smart_error_exit_bitmasks() {
        assert!(is_smartctl_recoverable_exit_code(Some(0)));
        assert!(is_smartctl_recoverable_exit_code(Some(4)));
        assert!(is_smartctl_recoverable_exit_code(Some(8)));
        assert!(is_smartctl_recoverable_exit_code(Some(32)));
        assert!(is_smartctl_recoverable_exit_code(Some(64)));
        assert!(is_smartctl_recoverable_exit_code(Some(4 | 8 | 64 | 128)));
        assert!(!is_smartctl_recoverable_exit_code(Some(1)));
        assert!(!is_smartctl_recoverable_exit_code(Some(2)));
        assert!(!is_smartctl_recoverable_exit_code(None));

        let root = temp_root("smartctl-bitmask");
        let cmd_dir = root.join("hwbox_fixture/cmd");
        fs::create_dir_all(&cmd_dir).unwrap();

        // Exit code 72 (8 DISK FAILING | 64 error log entries) must succeed and return stdout!
        fs::write(
            cmd_dir.join("smartctl_sda.json"),
            r#"{"stdout":"SMART overall-health self-assessment test result: FAILED!\n","exit_code":72,"duration_ms":25}"#,
        )
        .unwrap();
        let out = probe_smartctl_device(Some(&root), "/dev/sda", Duration::from_secs(2))
            .expect("smartctl bitmask 72 must return stdout");
        assert_eq!(out.exit_code, Some(72));
        assert!(String::from_utf8_lossy(&out.stdout).contains("FAILED!"));

        // Exit code 2 with Permission denied maps to OsError::PermissionDenied
        fs::write(
            cmd_dir.join("smartctl_sdb.json"),
            r#"{"stdout":"Smartctl open device: /dev/sdb failed: Permission denied\n","exit_code":2}"#,
        )
        .unwrap();
        let err = probe_smartctl_device(Some(&root), "/dev/sdb", Duration::from_secs(2))
            .expect_err("permission denied must fail");
        assert!(matches!(err, OsError::PermissionDenied(_)));
        assert_eq!(
            os_error_to_collector_health(&err, 5).status,
            CollectorHealthStatus::PermissionDenied
        );

        // Path traversal / flag injection rejected
        let bad = probe_smartctl_device(Some(&root), "--all", Duration::from_secs(2));
        assert!(matches!(bad, Err(OsError::SecurityViolation(_))));
        let trav = probe_smartctl_device(Some(&root), "/dev/../etc/passwd", Duration::from_secs(2));
        assert!(matches!(trav, Err(OsError::SecurityViolation(_))));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ipmitool_nvme_and_nvidia_probes_honor_fixtures_and_error_classification() {
        let root = temp_root("oob-fixtures");
        let cmd_dir = root.join("hwbox_fixture/cmd");
        fs::create_dir_all(&cmd_dir).unwrap();

        // ipmitool sel elist fixture
        fs::write(
            cmd_dir.join("ipmitool_sel_elist.txt"),
            " 1 | 12/14/2026 | 22:11:03 | Memory #0x51 | Uncorrectable ECC | Asserted\n",
        )
        .unwrap();
        let sel = probe_ipmitool_sel_elist(Some(&root), Duration::from_secs(2))
            .expect("ipmitool fixture");
        assert!(sel.success());
        assert!(String::from_utf8_lossy(&sel.stdout).contains("Uncorrectable ECC"));

        // nvme smart-log fixture
        fs::write(
            cmd_dir.join("nvme_smart_log_nvme0n1.txt"),
            "critical_warning : 0x04\nmedia_errors : 12\n",
        )
        .unwrap();
        let nvme = probe_nvme_smart_cli(Some(&root), "/dev/nvme0n1", Duration::from_secs(2))
            .expect("nvme fixture");
        assert!(nvme.success());
        assert!(String::from_utf8_lossy(&nvme.stdout).contains("media_errors"));

        // nvidia-smi health fixture
        fs::write(
            cmd_dir.join("nvidia_smi_health.txt"),
            "0, 00000000:81:00.0, NVIDIA H100, 50, 0, 2, 0, 0\n",
        )
        .unwrap();
        let gpu = probe_nvidia_smi_health(Some(&root), Duration::from_secs(2))
            .expect("nvidia-smi health fixture");
        assert!(gpu.success());
        assert!(String::from_utf8_lossy(&gpu.stdout).contains("NVIDIA H100"));

        // nvidia-smi remapped unsupported field on older driver -> UnsupportedPlatform
        fs::write(
            cmd_dir.join("nvidia_smi_remapped.json"),
            r#"{"stdout":"Field \"remapped_rows.uncorrectable\" is not a valid field to query.\n","exit_code":2}"#,
        )
        .unwrap();
        let remapped_err = probe_nvidia_smi_remapped(Some(&root), Duration::from_secs(2))
            .expect_err("unsupported field");
        assert!(matches!(remapped_err, OsError::UnsupportedPlatform(_)));
        assert_eq!(
            os_error_to_collector_health(&remapped_err, 3).status,
            CollectorHealthStatus::NotSupported
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ipmitool_nvme_and_nvidia_probes_classify_permission_missing_and_driver_errors() {
        let root = temp_root("oob-errors");
        let cmd_dir = root.join("hwbox_fixture/cmd");
        fs::create_dir_all(&cmd_dir).unwrap();

        // ipmitool non-root permission denied via stderr
        fs::write(
            cmd_dir.join("ipmitool_sel_elist.json"),
            r#"{"stderr":"Could not open device at /dev/ipmi0: Permission denied\n","exit_code":1}"#,
        )
        .unwrap();
        let ipmi_perm = probe_ipmitool_sel_elist(Some(&root), Duration::from_secs(2))
            .expect_err("ipmitool perm");
        assert!(matches!(ipmi_perm, OsError::PermissionDenied(_)));

        // ipmitool missing BMC device -> NotFound (NotSupported)
        fs::write(
            cmd_dir.join("ipmitool_sel_elist.json"),
            r#"{"stderr":"Could not open device at /dev/ipmi0: No such file or directory\n","exit_code":1}"#,
        )
        .unwrap();
        let ipmi_nf = probe_ipmitool_sel_elist(Some(&root), Duration::from_secs(2))
            .expect_err("ipmitool not found");
        assert!(matches!(ipmi_nf, OsError::NotFound(_)));

        // nvme permission denied + path traversal guard
        fs::write(
            cmd_dir.join("nvme_smart_log_nvme0n1.json"),
            r#"{"stderr":"/dev/nvme0n1: Permission denied\n","exit_code":1}"#,
        )
        .unwrap();
        let nvme_perm = probe_nvme_smart_cli(Some(&root), "/dev/nvme0n1", Duration::from_secs(2))
            .expect_err("nvme perm");
        assert!(matches!(nvme_perm, OsError::PermissionDenied(_)));
        assert!(matches!(
            probe_nvme_smart_cli(Some(&root), "/etc/shadow", Duration::from_secs(2)),
            Err(OsError::SecurityViolation(_))
        ));

        // nvidia-smi driver communication failure -> Io (CollectorHealthStatus::Error)
        fs::write(
            cmd_dir.join("nvidia_smi_health.json"),
            r#"{"stdout":"NVIDIA-SMI has failed because it couldn't communicate with the NVIDIA driver.\n","exit_code":9}"#,
        )
        .unwrap();
        let nv_err = probe_nvidia_smi_health(Some(&root), Duration::from_secs(2))
            .expect_err("driver comm failure");
        assert!(matches!(nv_err, OsError::Io(_)));
        assert_eq!(
            os_error_to_collector_health(&nv_err, 8).status,
            CollectorHealthStatus::Error
        );

        let _ = fs::remove_dir_all(&root);
    }
}
