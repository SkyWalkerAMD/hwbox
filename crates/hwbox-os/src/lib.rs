//! Isolated OS, sysfs, and Linux `ioctl` access layer (the ONLY crate permitted to use `unsafe`).

pub mod amd_gpu;
pub mod chipset_reset;
pub mod cmd_exec;
pub mod fs_atomic;
pub mod hist_logs;
pub mod host_resources;
pub mod ipmi_ioctl;
pub mod kmsg_reader;
pub mod nvme_ioctl;
pub mod oob_probes;
pub mod pstore_kdump;
pub mod sysfs;
pub mod traits;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

pub use chipset_reset::probe_chipset_reset_with_logs_and_source;
pub use kmsg_reader::{read_boot_kmsg_head, read_live_kmsg_tail};
pub use pstore_kdump::{
    probe_host_power_freq_baseline, probe_hwmon_snapshot, probe_kdump_entries_with_mtime,
    probe_kernel_cmdline, read_current_boot_kernel_journal_head, read_mcelog_tail,
    read_previous_journald_kernel_err, read_previous_journald_kernel_logs,
    read_previous_journald_last_line, read_previous_journald_pid1_logs,
    read_previous_journald_tail, read_regular_file_bounded, truncate_utf8_bytes,
    HostPowerFreqBaseline, KdumpEntryInfo, MAX_CMDLINE_BYTES, MAX_MCELOG_TAIL_BYTES,
};
pub use sysfs::{count_sysfs_pcie_aer_devices, has_acpi_hest};
pub use traits::{
    kernel_monotonic_ns, timespec_to_mono_ns, Clock, IpmiTransport, MockClock, NvmeTransport,
    OsError, ReadOnlyIpmiCmd, SysfsAccess, SystemClock,
};

/// Process-global async-signal-safe shutdown latch flipped by `SIGINT`/`SIGTERM`.
static SHUTDOWN_SIGNALED: AtomicBool = AtomicBool::new(false);

/// Process-global shared flag returned by [`install_shutdown_signal_flag`].
static SHUTDOWN_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();

#[cfg(target_os = "linux")]
static SHUTDOWN_FLAG_PTR: std::sync::atomic::AtomicPtr<AtomicBool> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

#[cfg(target_os = "linux")]
extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SHUTDOWN_SIGNALED.store(true, Ordering::Relaxed);
    let ptr = SHUTDOWN_FLAG_PTR.load(Ordering::Acquire);
    if !ptr.is_null() {
        // SAFETY: `ptr` was initialized from `Arc::as_ptr` of an `Arc<AtomicBool>` stored
        // permanently inside the `'static` `SHUTDOWN_FLAG` `OnceLock` prior to installing this
        // signal handler. The pointed-to `AtomicBool` therefore remains live, valid, and properly
        // aligned for the entire lifetime of the process, and `AtomicBool::store` is lock-free
        // and async-signal-safe.
        unsafe {
            (*ptr).store(true, Ordering::Relaxed);
        }
    }
}

/// Returns `true` if a shutdown signal (`SIGINT`/`SIGTERM`) has been delivered or the installed
/// shutdown flag has been triggered.
pub fn is_shutdown_signaled() -> bool {
    if SHUTDOWN_SIGNALED.load(Ordering::Acquire) {
        return true;
    }
    SHUTDOWN_FLAG
        .get()
        .is_some_and(|flag| flag.load(Ordering::Acquire))
}

/// Alias for [`is_shutdown_signaled`] for callers checking whether graceful shutdown was requested.
pub fn shutdown_requested() -> bool {
    is_shutdown_signaled()
}

/// Install an async-signal-safe `SIGINT`/`SIGTERM` handler on Linux, or return an inert shared
/// shutdown flag on non-Linux hosts.
pub fn install_shutdown_signal_flag() -> Result<Arc<AtomicBool>, OsError> {
    let flag = SHUTDOWN_FLAG
        .get_or_init(|| Arc::new(AtomicBool::new(false)))
        .clone();

    if SHUTDOWN_SIGNALED.load(Ordering::Acquire) {
        flag.store(true, Ordering::Release);
    }

    #[cfg(target_os = "linux")]
    {
        SHUTDOWN_FLAG_PTR.store(Arc::as_ptr(&flag) as *mut AtomicBool, Ordering::Release);

        // SAFETY: `libc::sigaction` is a C POD structure whose all-zero representation is valid
        // prior to initializing `sa_sigaction`, `sa_mask`, and `sa_flags`.
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = handle_shutdown_signal as *const () as libc::sighandler_t;
        sa.sa_flags = 0;

        // SAFETY: `&mut sa.sa_mask` is a valid, properly aligned pointer to `libc::sigset_t`.
        if unsafe { libc::sigemptyset(&mut sa.sa_mask) } != 0 {
            return Err(OsError::Io(format!(
                "sigemptyset failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        for sig in [libc::SIGINT, libc::SIGTERM] {
            // SAFETY: `sa` is fully initialized with a valid `extern "C"` signal handler whose
            // body performs only async-signal-safe atomic operations, and `oldact` is null.
            if unsafe { libc::sigaction(sig, &sa, std::ptr::null_mut()) } != 0 {
                return Err(OsError::Io(format!(
                    "sigaction({sig}) failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }
    }

    Ok(flag)
}
