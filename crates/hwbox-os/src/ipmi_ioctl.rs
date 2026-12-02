//! Linux `/dev/ipmi0` read-only 6-command `ioctl` transport.

use crate::traits::{IpmiTransport, OsError, ReadOnlyIpmiCmd};

/// `<linux/ipmi.h>` ioctl magic byte (`'i'`).
pub const IPMI_IOC_MAGIC: u8 = b'i';

/// `<linux/ipmi.h>` `IPMI_SYSTEM_INTERFACE_ADDR_TYPE`.
pub const IPMI_SYSTEM_INTERFACE_ADDR_TYPE: i32 = 0x0c;

/// `<linux/ipmi.h>` `IPMI_BMC_CHANNEL`.
pub const IPMI_BMC_CHANNEL: i16 = 0x0f;

/// Per-command poll timeout cap (milliseconds).
pub const IPMI_CMD_TIMEOUT_MS: i32 = 2_000;

/// Overall IPMI collection session deadline cap (milliseconds).
pub const IPMI_SESSION_DEADLINE_MS: u64 = 15_000;

/// Value passed to `IPMICTL_SET_GETS_EVENTS_CMD` to ensure async SEL/event delivery is disabled.
pub const SET_GETS_EVENTS_DISABLE_VALUE: i32 = 0;

const IOC_NRBITS: u32 = 8;
const IOC_TYPEBITS: u32 = 8;
const IOC_SIZEBITS: u32 = 14;

const IOC_NRSHIFT: u32 = 0;
const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

/// Construct a Linux `<asm-generic/ioctl.h>` request code (`x86_64` ABI).
pub const fn linux_ioc(dir: u32, magic: u8, nr: u8, size: usize) -> u32 {
    (dir << IOC_DIRSHIFT)
        | ((magic as u32) << IOC_TYPESHIFT)
        | ((nr as u32) << IOC_NRSHIFT)
        | ((size as u32) << IOC_SIZESHIFT)
}

/// Construct a Linux `_IOR(magic, nr, size)` request code.
pub const fn linux_ior(magic: u8, nr: u8, size: usize) -> u32 {
    linux_ioc(IOC_READ, magic, nr, size)
}

/// Construct a Linux `_IOWR(magic, nr, size)` request code.
pub const fn linux_iowr(magic: u8, nr: u8, size: usize) -> u32 {
    linux_ioc(IOC_READ | IOC_WRITE, magic, nr, size)
}

/// Enforce the read-only IPMI open policy: `SET_GETS_EVENTS` must be `0` and `(netfn, cmd)` must
/// belong strictly to the 6-command read-only whitelist.
pub fn check_ipmi_open_policy(
    gets_events_val: i32,
    cmd: ReadOnlyIpmiCmd,
) -> Result<(u8, u8, Vec<u8>), OsError> {
    if gets_events_val != SET_GETS_EVENTS_DISABLE_VALUE {
        return Err(OsError::SecurityViolation(format!(
            "IPMI gets_events must be disabled ({SET_GETS_EVENTS_DISABLE_VALUE}), got {gets_events_val}"
        )));
    }
    let (netfn, cmd_id, data) = cmd.wire_spec();
    if !ReadOnlyIpmiCmd::is_whitelisted_pair(netfn, cmd_id) {
        return Err(OsError::SecurityViolation(format!(
            "IPMI command (netfn=0x{netfn:02x}, cmd=0x{cmd_id:02x}) is not whitelisted"
        )));
    }
    Ok((netfn, cmd_id, data))
}

#[allow(dead_code)]
pub(crate) fn compute_remaining_deadline_ms(
    deadline_mono_ns: u64,
    sys_now_ns: u64,
    raw_mono_ns: u64,
) -> u64 {
    let session_cap_ns = IPMI_SESSION_DEADLINE_MS.saturating_mul(1_000_000);
    let rem_ns = if raw_mono_ns > session_cap_ns
        && deadline_mono_ns >= raw_mono_ns.saturating_sub(session_cap_ns)
        && deadline_mono_ns.saturating_sub(sys_now_ns) > session_cap_ns.saturating_mul(2)
    {
        deadline_mono_ns.saturating_sub(raw_mono_ns)
    } else {
        deadline_mono_ns.saturating_sub(sys_now_ns)
    };
    rem_ns / 1_000_000
}

#[cfg(target_os = "linux")]
mod linux_abi {
    use super::*;
    use crate::traits::{Clock, SystemClock};
    use std::ffi::CString;
    use std::io::ErrorKind;
    use std::os::unix::io::RawFd;
    use std::sync::Mutex;

    const IPMI_DEFAULT_DEVICE: &str = "/dev/ipmi0";
    const IPMI_MAX_ADDR_SIZE: usize = 32;
    const IPMI_RESP_BUF_LEN: usize = 1024;
    const IPMI_RESPONSE_RECV_TYPE: libc::c_int = 1;

    /// `<linux/ipmi.h>` `struct ipmi_system_interface_addr`.
    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    pub struct IpmiSystemInterfaceAddr {
        pub addr_type: libc::c_int,
        pub channel: libc::c_short,
        pub lun: libc::c_uchar,
    }

    /// `<linux/ipmi.h>` `struct ipmi_msg`.
    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    pub struct IpmiMsg {
        pub netfn: libc::c_uchar,
        pub cmd: libc::c_uchar,
        pub data_len: libc::c_ushort,
        pub data: *mut libc::c_uchar,
    }

    /// `<linux/ipmi.h>` `struct ipmi_req`.
    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    pub struct IpmiReq {
        pub addr: *mut libc::c_uchar,
        pub addr_len: libc::c_uint,
        pub msgid: libc::c_long,
        pub msg: IpmiMsg,
    }

    /// `<linux/ipmi.h>` `struct ipmi_recv`.
    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    pub struct IpmiRecv {
        pub recv_type: libc::c_int,
        pub addr: *mut libc::c_uchar,
        pub addr_len: libc::c_uint,
        pub msgid: libc::c_long,
        pub msg: IpmiMsg,
    }

    /// `_IOWR('i', 11, struct ipmi_recv)`.
    pub const IPMICTL_RECEIVE_MSG_TRUNC: u32 =
        linux_iowr(IPMI_IOC_MAGIC, 11, std::mem::size_of::<IpmiRecv>());

    /// `_IOR('i', 13, struct ipmi_req)`.
    pub const IPMICTL_SEND_COMMAND: u32 =
        linux_ior(IPMI_IOC_MAGIC, 13, std::mem::size_of::<IpmiReq>());

    /// `_IOR('i', 16, int)`.
    pub const IPMICTL_SET_GETS_EVENTS_CMD: u32 =
        linux_ior(IPMI_IOC_MAGIC, 16, std::mem::size_of::<libc::c_int>());

    #[cfg(target_arch = "x86_64")]
    const _: () = {
        assert!(std::mem::size_of::<IpmiSystemInterfaceAddr>() == 8);
        assert!(std::mem::size_of::<IpmiMsg>() == 16);
        assert!(std::mem::size_of::<IpmiReq>() == 40);
        assert!(std::mem::size_of::<IpmiRecv>() == 48);
        assert!(IPMICTL_SET_GETS_EVENTS_CMD == 0x8004_6910);
        assert!(IPMICTL_SEND_COMMAND == 0x8028_690D);
        assert!(IPMICTL_RECEIVE_MSG_TRUNC == 0xC030_690B);
    };

    #[derive(Debug)]
    struct IpmiFdState {
        fd: RawFd,
        next_msgid: libc::c_long,
    }

    /// Read-only Linux `/dev/ipmi0` transport implementing [`IpmiTransport`].
    #[derive(Debug)]
    pub struct LinuxIpmiDevice {
        inner: Mutex<IpmiFdState>,
    }

    impl LinuxIpmiDevice {
        /// Open `/dev/ipmi0` with `O_RDWR | O_CLOEXEC` and disable async event reception via
        /// `IPMICTL_SET_GETS_EVENTS_CMD(0)`.
        pub fn open_default() -> Result<Self, OsError> {
            let c_path = CString::new(IPMI_DEFAULT_DEVICE)
                .map_err(|e| OsError::Protocol(format!("invalid IPMI path: {e}")))?;

            // SAFETY: `c_path.as_ptr()` is a valid NUL-terminated C string for the duration of
            // the `open` call.
            let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            if fd < 0 {
                return Err(map_open_err(
                    IPMI_DEFAULT_DEVICE,
                    std::io::Error::last_os_error(),
                ));
            }

            let mut disable_events: libc::c_int = SET_GETS_EVENTS_DISABLE_VALUE;
            let disable_ptr: *mut libc::c_int = &mut disable_events;
            // SAFETY: `fd` is a valid open `/dev/ipmi0` descriptor, `IPMICTL_SET_GETS_EVENTS_CMD`
            // expects a pointer to `libc::c_int`, and `disable_ptr` is valid and aligned.
            let rc =
                unsafe { libc::ioctl(fd, IPMICTL_SET_GETS_EVENTS_CMD as libc::Ioctl, disable_ptr) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                // SAFETY: `fd` is exclusively owned here and has not been closed yet; closing on
                // ioctl failure prevents leaking the file descriptor.
                unsafe {
                    let _ = libc::close(fd);
                }
                return Err(OsError::Io(format!(
                    "IPMICTL_SET_GETS_EVENTS_CMD(0) failed: {err}"
                )));
            }

            Ok(Self {
                inner: Mutex::new(IpmiFdState { fd, next_msgid: 1 }),
            })
        }
    }

    impl Drop for LinuxIpmiDevice {
        fn drop(&mut self) {
            let fd = match self.inner.get_mut() {
                Ok(state) => state.fd,
                Err(poisoned) => poisoned.into_inner().fd,
            };
            if fd >= 0 {
                // SAFETY: `fd` is exclusively owned by `self` and closed at most once in `Drop`.
                unsafe {
                    let _ = libc::close(fd);
                }
            }
        }
    }

    impl IpmiTransport for LinuxIpmiDevice {
        fn execute(&self, cmd: ReadOnlyIpmiCmd, deadline_mono_ns: u64) -> Result<Vec<u8>, OsError> {
            let (netfn, cmd_id, mut req_data) =
                check_ipmi_open_policy(SET_GETS_EVENTS_DISABLE_VALUE, cmd)?;

            if compute_remaining_deadline_ms(
                deadline_mono_ns,
                SystemClock.now_monotonic_ns(),
                monotonic_clock_ns(),
            ) == 0
            {
                return Err(OsError::Timeout("ipmi session deadline exceeded"));
            }

            let req_data_len = u16::try_from(req_data.len()).map_err(|_| {
                OsError::Protocol(format!("IPMI request too large: {} bytes", req_data.len()))
            })?;

            let mut state = self
                .inner
                .lock()
                .map_err(|_| OsError::Io("IPMI device lock poisoned".to_string()))?;

            let msgid = state.next_msgid;
            state.next_msgid = state.next_msgid.wrapping_add(1);
            if state.next_msgid <= 0 {
                state.next_msgid = 1;
            }

            // SAFETY: `IpmiSystemInterfaceAddr` is a `#[repr(C)]` POD kernel UAPI struct; zeroing
            // ensures all alignment padding bytes are deterministically initialized to 0 before
            // populating fields.
            let mut sys_addr: IpmiSystemInterfaceAddr = unsafe { std::mem::zeroed() };
            sys_addr.addr_type = IPMI_SYSTEM_INTERFACE_ADDR_TYPE as libc::c_int;
            sys_addr.channel = IPMI_BMC_CHANNEL as libc::c_short;
            sys_addr.lun = 0;

            let req_data_ptr = if req_data.is_empty() {
                std::ptr::null_mut()
            } else {
                req_data.as_mut_ptr()
            };

            // SAFETY: `IpmiReq` (including nested `IpmiMsg`) is a `#[repr(C)]` POD kernel UAPI
            // struct where all-zero bytes are valid and guarantee initialized padding bytes across
            // the user/kernel `ioctl` boundary.
            let mut req: IpmiReq = unsafe { std::mem::zeroed() };
            req.addr = (&mut sys_addr as *mut IpmiSystemInterfaceAddr).cast::<libc::c_uchar>();
            req.addr_len = std::mem::size_of::<IpmiSystemInterfaceAddr>() as libc::c_uint;
            req.msgid = msgid;
            req.msg.netfn = netfn;
            req.msg.cmd = cmd_id;
            req.msg.data_len = req_data_len;
            req.msg.data = req_data_ptr;

            let req_ptr: *const IpmiReq = &req;
            // SAFETY: `state.fd` is a valid open `/dev/ipmi0` descriptor. `req`, `sys_addr`, and
            // `req_data` remain live and valid for the synchronous `IPMICTL_SEND_COMMAND` ioctl.
            let send_rc =
                unsafe { libc::ioctl(state.fd, IPMICTL_SEND_COMMAND as libc::Ioctl, req_ptr) };
            if send_rc < 0 {
                return Err(OsError::Io(format!(
                    "IPMICTL_SEND_COMMAND failed: {}",
                    std::io::Error::last_os_error()
                )));
            }

            let cmd_start_raw_ns = monotonic_clock_ns();
            loop {
                let now_raw_ns = monotonic_clock_ns();
                let elapsed_cmd_ms = now_raw_ns.saturating_sub(cmd_start_raw_ns) / 1_000_000;
                let cmd_rem_ms = (IPMI_CMD_TIMEOUT_MS as u64).saturating_sub(elapsed_cmd_ms);
                let session_rem_ms = compute_remaining_deadline_ms(
                    deadline_mono_ns,
                    SystemClock.now_monotonic_ns(),
                    now_raw_ns,
                );
                let wait_ms = cmd_rem_ms.min(session_rem_ms);
                if wait_ms == 0 {
                    return Err(OsError::Timeout(
                        "ipmi command or session deadline exceeded",
                    ));
                }

                let mut pfd = libc::pollfd {
                    fd: state.fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let timeout_i32 = wait_ms.min(i32::MAX as u64) as libc::c_int;

                // SAFETY: `&mut pfd` points to a valid single-element `libc::pollfd` array (`nfds = 1`).
                let poll_rc = unsafe { libc::poll(&mut pfd, 1, timeout_i32) };
                if poll_rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(OsError::Io(format!("ipmi poll failed: {err}")));
                }
                if poll_rc == 0 {
                    return Err(OsError::Timeout("ipmi poll timeout"));
                }
                if (pfd.revents & libc::POLLIN) == 0 {
                    return Err(OsError::Io(format!(
                        "ipmi poll unexpected revents: 0x{:x}",
                        pfd.revents
                    )));
                }

                let mut recv_addr = [0u8; IPMI_MAX_ADDR_SIZE];
                let mut resp_buf = [0u8; IPMI_RESP_BUF_LEN];
                // SAFETY: `IpmiRecv` (including nested `IpmiMsg`) is a `#[repr(C)]` POD kernel
                // UAPI struct where all-zero bytes are valid and guarantee initialized padding
                // bytes before passing the struct to `ioctl`.
                let mut recv: IpmiRecv = unsafe { std::mem::zeroed() };
                recv.recv_type = 0;
                recv.addr = recv_addr.as_mut_ptr();
                recv.addr_len = recv_addr.len() as libc::c_uint;
                recv.msgid = 0;
                recv.msg.netfn = 0;
                recv.msg.cmd = 0;
                recv.msg.data_len = resp_buf.len() as libc::c_ushort;
                recv.msg.data = resp_buf.as_mut_ptr();

                let recv_ptr: *mut IpmiRecv = &mut recv;
                // SAFETY: `state.fd` is valid; `recv`, `recv_addr`, and `resp_buf` remain live for
                // the synchronous `IPMICTL_RECEIVE_MSG_TRUNC` ioctl, and `addr_len` / `data_len`
                // match the exact capacities of `recv_addr` and `resp_buf`.
                let recv_rc = unsafe {
                    libc::ioctl(state.fd, IPMICTL_RECEIVE_MSG_TRUNC as libc::Ioctl, recv_ptr)
                };
                if recv_rc < 0 {
                    let err = std::io::Error::last_os_error();
                    let raw = err.raw_os_error().unwrap_or(0);
                    if raw == libc::EINTR || raw == libc::EAGAIN || raw == libc::EWOULDBLOCK {
                        continue;
                    }
                    return Err(OsError::Io(format!(
                        "IPMICTL_RECEIVE_MSG_TRUNC failed: {err}"
                    )));
                }

                if recv.msgid != msgid || recv.recv_type != IPMI_RESPONSE_RECV_TYPE {
                    continue;
                }

                let actual_len = usize::from(recv.msg.data_len).min(resp_buf.len());
                if actual_len == 0 {
                    return Err(OsError::InvalidResponse(
                        "empty IPMI response payload (missing completion code)".to_string(),
                    ));
                }

                return Ok(resp_buf[..actual_len].to_vec());
            }
        }
    }

    fn monotonic_clock_ns() -> u64 {
        // SAFETY: `libc::timespec` is a C POD struct where all-zeros is a valid initial value.
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        // SAFETY: `&mut ts` is a valid, properly aligned pointer for `clock_gettime`.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
            return 0;
        }
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    }

    fn map_open_err(path: &str, err: std::io::Error) -> OsError {
        let raw = err.raw_os_error().unwrap_or(0);
        if raw == libc::ENOENT || raw == libc::ENXIO || raw == libc::ENODEV {
            return OsError::NotFound(path.to_string());
        }
        match err.kind() {
            ErrorKind::NotFound => OsError::NotFound(path.to_string()),
            ErrorKind::PermissionDenied => OsError::PermissionDenied(path.to_string()),
            _ => OsError::Io(format!("{path}: {err}")),
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_abi::{
    IpmiMsg, IpmiRecv, IpmiReq, IpmiSystemInterfaceAddr, LinuxIpmiDevice,
    IPMICTL_RECEIVE_MSG_TRUNC, IPMICTL_SEND_COMMAND, IPMICTL_SET_GETS_EVENTS_CMD,
};

#[cfg(not(target_os = "linux"))]
/// Stub non-Linux IPMI device transport returning [`OsError::UnsupportedPlatform`].
#[derive(Debug, Default)]
pub struct LinuxIpmiDevice;

#[cfg(not(target_os = "linux"))]
impl LinuxIpmiDevice {
    /// Opening `/dev/ipmi0` is only supported on Linux.
    pub fn open_default() -> Result<Self, OsError> {
        Err(OsError::UnsupportedPlatform("ipmi_ioctl"))
    }
}

#[cfg(not(target_os = "linux"))]
impl IpmiTransport for LinuxIpmiDevice {
    fn execute(&self, _cmd: ReadOnlyIpmiCmd, _deadline_mono_ns: u64) -> Result<Vec<u8>, OsError> {
        Err(OsError::UnsupportedPlatform("ipmi_ioctl"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_policy_requires_disabled_events_and_whitelist() {
        let ok = check_ipmi_open_policy(0, ReadOnlyIpmiCmd::GetDeviceId).unwrap();
        assert_eq!(ok.0, 0x06);
        assert_eq!(ok.1, 0x01);
        assert!(ok.2.is_empty());

        let err = check_ipmi_open_policy(1, ReadOnlyIpmiCmd::GetDeviceId).unwrap_err();
        assert!(matches!(err, OsError::SecurityViolation(_)));
    }

    #[test]
    fn deadline_helper_supports_both_system_and_raw_monotonic_scales() {
        // SystemClock-relative deadline on a host with 1h raw uptime.
        let rem_sys = compute_remaining_deadline_ms(15_010_000_000, 10_000_000, 3_600_000_000_000);
        assert_eq!(rem_sys, 15_000);

        // Absolute CLOCK_MONOTONIC deadline on a host with 1h raw uptime.
        let rem_raw =
            compute_remaining_deadline_ms(3_615_000_000_000, 10_000_000, 3_600_000_000_000);
        assert_eq!(rem_raw, 15_000);

        // Expired deadline.
        assert_eq!(
            compute_remaining_deadline_ms(5_000_000, 10_000_000, 3_600_000_000_000),
            0
        );
    }
}
