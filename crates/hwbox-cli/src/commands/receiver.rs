//! `hwbox receiver` subcommand: authenticated multi-host UDP blackbox archive receiver.

use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hwbox_os::{Clock, SystemClock};
use hwbox_proto::ingest::{IngestFrameV1, FRAME_MAGIC, FRAME_SIZE};
use hwbox_proto::udp::{sanitize_remote_hostname, HwboxUdpPacketV1, UDP_MAGIC, UDP_PACKET_SIZE};
use hwbox_proto::PRODUCT_NAME;
use serde::{Deserialize, Serialize};

use crate::blackbox::ring::RingBuffer;
use crate::blackbox::udp::sanitize_ip;
use crate::config::{load_psk_file, HwboxConfig};

pub const DEFAULT_RECEIVER_BIND: &str = "127.0.0.1:51400";
pub const DEFAULT_RECEIVER_DATA_DIR: &str = "/var/lib/hwbox/receiver";
pub const DEFAULT_RING_SIZE_MIB: usize = 4;
pub const MIN_RING_SIZE_MIB: usize = 1;
pub const MAX_RING_SIZE_MIB: usize = 64;
pub const DEFAULT_MAX_HOSTS: usize = 256;
pub const DEFAULT_RATE_LIMIT_PPS: u32 = 20;

const NS_PER_SEC: u128 = 1_000_000_000;
const INVALID_WARN_INTERVAL_NS: u64 = 10 * 1_000_000_000;
const RECV_POLL_TIMEOUT_MS: u64 = 50;

/// Runtime options for `hwbox receiver`.
#[derive(Debug, Clone)]
pub struct ReceiverOptions {
    pub bind_addr: String,
    pub data_dir: PathBuf,
    pub psk_file: Option<PathBuf>,
    pub require_auth: bool,
    pub ring_size_bytes: usize,
    pub max_hosts: usize,
    pub rate_limit_pps: u32,
    pub max_packets: Option<u64>,
    pub timeout_ms: Option<u64>,
}

impl Default for ReceiverOptions {
    fn default() -> Self {
        Self {
            bind_addr: DEFAULT_RECEIVER_BIND.to_string(),
            data_dir: PathBuf::from(DEFAULT_RECEIVER_DATA_DIR),
            psk_file: None,
            require_auth: false,
            ring_size_bytes: DEFAULT_RING_SIZE_MIB * 1024 * 1024,
            max_hosts: DEFAULT_MAX_HOSTS,
            rate_limit_pps: DEFAULT_RATE_LIMIT_PPS,
            max_packets: None,
            timeout_ms: None,
        }
    }
}

/// Counters returned when the receiver loop exits cleanly.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiverRunStats {
    pub received: u64,
    pub invalid: u64,
    pub rate_limited: u64,
    pub rejected_max_hosts: u64,
    pub out_of_order: u64,
    pub dropped_est: u64,
    pub hosts: usize,
}

#[derive(Debug, Clone)]
struct BucketState {
    tokens_ns: u128,
    last_refill_ns: u64,
}

/// Deterministic per-host token bucket rate limiter driven by an injectable [`Clock`].
///
/// Uses integer nano-tokens (`1 token = 1_000_000_000 nano-tokens`) for exact refill
/// arithmetic with zero floating-point drift. Capacity and per-second refill rate both
/// equal `rate_limit_pps`.
#[derive(Debug)]
pub struct HostRateLimiter {
    rate_limit_pps: u32,
    capacity_ns: u128,
    buckets: HashMap<String, BucketState>,
}

impl HostRateLimiter {
    /// Create a per-host token bucket limiter enforcing `rate_limit_pps` packets/second.
    pub fn new(rate_limit_pps: u32) -> Self {
        let pps = rate_limit_pps.max(1);
        Self {
            rate_limit_pps: pps,
            capacity_ns: u128::from(pps).saturating_mul(NS_PER_SEC),
            buckets: HashMap::new(),
        }
    }

    /// Consume one token for `host_key` at the current monotonic timestamp from `clock`.
    /// Returns `true` if the packet is permitted, or `false` if rate-limited.
    pub fn check_and_consume(&mut self, host_key: &str, clock: &dyn Clock) -> bool {
        let now_ns = clock.now_monotonic_ns();
        let entry = self
            .buckets
            .entry(host_key.to_string())
            .or_insert_with(|| BucketState {
                tokens_ns: self.capacity_ns,
                last_refill_ns: now_ns,
            });

        let elapsed = now_ns.saturating_sub(entry.last_refill_ns);
        if now_ns > entry.last_refill_ns {
            entry.last_refill_ns = now_ns;
        }
        let refill = u128::from(elapsed).saturating_mul(u128::from(self.rate_limit_pps));
        entry.tokens_ns = entry.tokens_ns.saturating_add(refill).min(self.capacity_ns);

        if entry.tokens_ns >= NS_PER_SEC {
            entry.tokens_ns -= NS_PER_SEC;
            true
        } else {
            false
        }
    }
}

struct HostRingState {
    ring: RingBuffer,
    last_seq: Option<u64>,
}

/// Entry point for `hwbox receiver ...`.
pub fn run(args: &[String]) -> i32 {
    let parsed = match parse_args(args) {
        Ok(Some(opts)) => opts,
        Ok(None) => return 0,
        Err(msg) => {
            eprintln!("error: {msg}");
            return 1;
        }
    };

    if parsed.require_auth && parsed.psk_file.is_none() {
        eprintln!("error: --require-auth requires --psk-file <PATH>");
        return 1;
    }
    if let Some(ref psk_path) = parsed.psk_file {
        if let Err(e) = load_psk_file(psk_path) {
            eprintln!("error: {e}");
            return 1;
        }
    }

    let socket = match UdpSocket::bind(&parsed.bind_addr) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "error: failed to bind UDP receiver on '{}': {e}",
                parsed.bind_addr
            );
            return 1;
        }
    };

    let stop_flag = match hwbox_os::install_shutdown_signal_flag() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: failed to install shutdown signal handler: {e}");
            return 1;
        }
    };

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    match run_receiver_with_socket(socket, &parsed, clock, stop_flag) {
        Ok(stats) => {
            println!(
                "receiver stopped: received={} invalid={} rate_limited={} rejected_max_hosts={} out_of_order={} dropped_est={} hosts={}",
                stats.received,
                stats.invalid,
                stats.rate_limited,
                stats.rejected_max_hosts,
                stats.out_of_order,
                stats.dropped_est,
                stats.hosts
            );
            0
        }
        Err(e) => {
            eprintln!("error: receiver failed: {e}");
            1
        }
    }
}

/// Run the receiver loop on an already-bound `UdpSocket` with an injectable `Clock`.
pub fn run_receiver_with_socket(
    socket: UdpSocket,
    opts: &ReceiverOptions,
    clock: Arc<dyn Clock>,
    stop_flag: Arc<AtomicBool>,
) -> Result<ReceiverRunStats, String> {
    if opts.require_auth && opts.psk_file.is_none() {
        return Err("--require-auth requires --psk-file <PATH>".to_string());
    }
    if opts.max_hosts == 0 {
        return Err("--max-hosts must be >= 1".to_string());
    }
    if opts.rate_limit_pps == 0 {
        return Err("--rate-limit-pps must be >= 1".to_string());
    }

    let psk = match opts.psk_file.as_deref() {
        Some(path) => Some(load_psk_file(path)?),
        None => None,
    };

    fs::create_dir_all(&opts.data_dir).map_err(|e| {
        format!(
            "failed to create receiver data dir {}: {e}",
            opts.data_dir.display()
        )
    })?;
    socket
        .set_read_timeout(Some(Duration::from_millis(RECV_POLL_TIMEOUT_MS)))
        .map_err(|e| format!("failed to set UDP receiver read timeout: {e}"))?;

    let auth_required = opts.require_auth || psk.is_some();
    let start_mono_ns = clock.now_monotonic_ns();
    let deadline_ns = opts
        .timeout_ms
        .map(|ms| start_mono_ns.saturating_add(ms.saturating_mul(1_000_000)));

    let mut stats = ReceiverRunStats::default();
    let mut hosts: HashMap<String, HostRingState> = HashMap::new();
    let mut rate_limiter = HostRateLimiter::new(opts.rate_limit_pps);
    let mut last_invalid_warn_ns: Option<u64> = None;
    let mut buf = [0u8; 1024];

    while !stop_flag.load(Ordering::Acquire) {
        if let Some(limit) = opts.max_packets {
            if stats.received >= limit {
                break;
            }
        }
        if let Some(deadline) = deadline_ns {
            if clock.now_monotonic_ns() >= deadline {
                break;
            }
        }

        match socket.recv_from(&mut buf) {
            Ok((n, peer)) => {
                let decoded: Result<(String, IngestFrameV1), String> = if n == UDP_PACKET_SIZE
                    && buf[..4] == UDP_MAGIC
                {
                    match HwboxUdpPacketV1::decode(&buf[..n], psk.as_deref(), opts.require_auth) {
                        Ok(pkt) => {
                            if pkt.frame.seq == 0 {
                                Err("packet frame seq must be > 0".to_string())
                            } else {
                                match sanitize_remote_hostname(&pkt.hostname) {
                                    Ok(safe_host) => Ok((safe_host, pkt.frame)),
                                    Err(e) => Err(format!("invalid remote hostname: {e}")),
                                }
                            }
                        }
                        Err(e) => Err(format!("invalid HWBU packet: {e}")),
                    }
                } else if n == FRAME_SIZE && buf[..4] == FRAME_MAGIC {
                    if auth_required {
                        Err(
                            "rejected legacy HWBX packet while authentication is enabled"
                                .to_string(),
                        )
                    } else {
                        match IngestFrameV1::decode(&buf[..n]) {
                            Ok(frame) if frame.seq > 0 => Ok((sanitize_ip(peer.ip()), frame)),
                            Ok(_) => Err("legacy frame seq must be > 0".to_string()),
                            Err(e) => Err(format!("invalid legacy HWBX frame: {e}")),
                        }
                    }
                } else {
                    Err(format!("unexpected UDP packet length {n}"))
                };

                let (host_key, frame) = match decoded {
                    Ok(pair) => pair,
                    Err(reason) => {
                        stats.invalid = stats.invalid.saturating_add(1);
                        let now_ns = clock.now_monotonic_ns();
                        let should_warn = match last_invalid_warn_ns {
                            None => true,
                            Some(prev) => now_ns.saturating_sub(prev) >= INVALID_WARN_INTERVAL_NS,
                        };
                        if should_warn {
                            last_invalid_warn_ns = Some(now_ns);
                            eprintln!(
                                "warning: receiver dropped invalid UDP packet from {peer}: {reason} (total invalid={})",
                                stats.invalid
                            );
                        }
                        continue;
                    }
                };

                // Enforce --max-hosts BEFORE allocating rate-limiter buckets or touching disk.
                if !hosts.contains_key(&host_key) && hosts.len() >= opts.max_hosts {
                    stats.rejected_max_hosts = stats.rejected_max_hosts.saturating_add(1);
                    continue;
                }

                // Enforce per-host token bucket rate limit before touching disk.
                if !rate_limiter.check_and_consume(&host_key, clock.as_ref()) {
                    stats.rate_limited = stats.rate_limited.saturating_add(1);
                    continue;
                }

                let state = match hosts.get_mut(&host_key) {
                    Some(s) => s,
                    None => {
                        let ring_path = opts.data_dir.join(&host_key).join("blackbox.ring");
                        let ring = RingBuffer::open_or_create(&ring_path, opts.ring_size_bytes)?;
                        hosts.insert(
                            host_key.clone(),
                            HostRingState {
                                ring,
                                last_seq: None,
                            },
                        );
                        hosts.get_mut(&host_key).expect("just inserted host")
                    }
                };

                if let Some(last) = state.last_seq {
                    if frame.seq <= last {
                        stats.out_of_order = stats.out_of_order.saturating_add(1);
                    } else {
                        if frame.seq > last + 1 {
                            stats.dropped_est =
                                stats.dropped_est.saturating_add(frame.seq - last - 1);
                        }
                        state.last_seq = Some(frame.seq);
                    }
                } else {
                    state.last_seq = Some(frame.seq);
                }

                state.ring.write_frame(&frame)?;
                stats.received = stats.received.saturating_add(1);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => {
                return Err(format!("UDP receiver socket error: {e}"));
            }
        }
    }

    stats.hosts = hosts.len();
    Ok(stats)
}

fn parse_args(args: &[String]) -> Result<Option<ReceiverOptions>, String> {
    let mut opts = ReceiverOptions::default();
    let mut ring_size_mib_explicit: Option<usize> = None;
    let mut config_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            print_receiver_usage();
            return Ok(None);
        } else if arg == "--require-auth" {
            opts.require_auth = true;
        } else if let Some(val) = arg.strip_prefix("--bind=") {
            opts.bind_addr = val.to_string();
        } else if arg == "--bind" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--bind requires <ADDR:PORT>".to_string())?;
            opts.bind_addr = val.clone();
        } else if let Some(val) = arg.strip_prefix("--data-dir=") {
            opts.data_dir = PathBuf::from(val);
        } else if arg == "--data-dir" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--data-dir requires <DIR>".to_string())?;
            opts.data_dir = PathBuf::from(val);
        } else if let Some(val) = arg.strip_prefix("--out=") {
            opts.data_dir = PathBuf::from(val);
        } else if arg == "--out" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--out requires <DIR>".to_string())?;
            opts.data_dir = PathBuf::from(val);
        } else if let Some(val) = arg.strip_prefix("--psk-file=") {
            opts.psk_file = Some(PathBuf::from(val));
        } else if arg == "--psk-file" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--psk-file requires <PATH>".to_string())?;
            opts.psk_file = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--ring-size-mib=") {
            ring_size_mib_explicit = Some(parse_ring_size_mib(val)?);
        } else if arg == "--ring-size-mib" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--ring-size-mib requires <N>".to_string())?;
            ring_size_mib_explicit = Some(parse_ring_size_mib(val)?);
        } else if let Some(val) = arg.strip_prefix("--max-hosts=") {
            opts.max_hosts = parse_positive_usize("--max-hosts", val)?;
        } else if arg == "--max-hosts" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--max-hosts requires <N>".to_string())?;
            opts.max_hosts = parse_positive_usize("--max-hosts", val)?;
        } else if let Some(val) = arg.strip_prefix("--rate-limit-pps=") {
            opts.rate_limit_pps = parse_positive_u32("--rate-limit-pps", val)?;
        } else if arg == "--rate-limit-pps" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--rate-limit-pps requires <N>".to_string())?;
            opts.rate_limit_pps = parse_positive_u32("--rate-limit-pps", val)?;
        } else if let Some(val) = arg.strip_prefix("--max-packets=") {
            opts.max_packets = Some(
                val.parse::<u64>()
                    .map_err(|_| format!("invalid --max-packets value '{val}'"))?,
            );
        } else if arg == "--max-packets" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--max-packets requires <N>".to_string())?;
            opts.max_packets = Some(
                val.parse::<u64>()
                    .map_err(|_| format!("invalid --max-packets value '{val}'"))?,
            );
        } else if let Some(val) = arg.strip_prefix("--timeout-ms=") {
            opts.timeout_ms = Some(
                val.parse::<u64>()
                    .map_err(|_| format!("invalid --timeout-ms value '{val}'"))?,
            );
        } else if arg == "--timeout-ms" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--timeout-ms requires <MS>".to_string())?;
            opts.timeout_ms = Some(
                val.parse::<u64>()
                    .map_err(|_| format!("invalid --timeout-ms value '{val}'"))?,
            );
        } else if let Some(val) = arg.strip_prefix("--config=") {
            config_path = Some(PathBuf::from(val));
        } else if arg == "--config" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--config requires <PATH>".to_string())?;
            config_path = Some(PathBuf::from(val));
        } else {
            return Err(format!("unknown argument '{arg}' for receiver"));
        }
        i += 1;
    }

    if let Some(mib) = ring_size_mib_explicit {
        opts.ring_size_bytes = mib * 1024 * 1024;
    } else if let Some(ref cfg_path) = config_path {
        let cfg = HwboxConfig::load(Some(cfg_path.as_path()))
            .map_err(|e| format!("failed to load config: {e}"))?;
        opts.ring_size_bytes = cfg.ring_size_bytes;
    } else {
        opts.ring_size_bytes = DEFAULT_RING_SIZE_MIB * 1024 * 1024;
    }

    Ok(Some(opts))
}

fn parse_ring_size_mib(val: &str) -> Result<usize, String> {
    let n = val
        .parse::<usize>()
        .map_err(|_| format!("invalid --ring-size-mib value '{val}'"))?;
    if !(MIN_RING_SIZE_MIB..=MAX_RING_SIZE_MIB).contains(&n) {
        return Err(format!(
            "--ring-size-mib must be between {MIN_RING_SIZE_MIB} and {MAX_RING_SIZE_MIB} (got {n})"
        ));
    }
    Ok(n)
}

fn parse_positive_usize(flag: &str, val: &str) -> Result<usize, String> {
    let n = val
        .parse::<usize>()
        .map_err(|_| format!("invalid {flag} value '{val}'"))?;
    if n == 0 {
        return Err(format!("{flag} must be >= 1"));
    }
    Ok(n)
}

fn parse_positive_u32(flag: &str, val: &str) -> Result<u32, String> {
    let n = val
        .parse::<u32>()
        .map_err(|_| format!("invalid {flag} value '{val}'"))?;
    if n == 0 {
        return Err(format!("{flag} must be >= 1"));
    }
    Ok(n)
}

fn print_receiver_usage() {
    println!(
        "Usage: {PRODUCT_NAME} receiver [OPTIONS]\n\
         \n\
         OPTIONS:\n\
             --bind <ADDR:PORT>      UDP listen address (default: {DEFAULT_RECEIVER_BIND})\n\
             --data-dir <DIR>        Per-host ring archive directory (default: {DEFAULT_RECEIVER_DATA_DIR}; alias: --out)\n\
             --psk-file <PATH>       Optional HMAC-SHA256 pre-shared key file (chmod 600, >= 16 bytes)\n\
             --require-auth          Require valid HMAC-SHA256 authentication on every packet (requires --psk-file)\n\
             --ring-size-mib <N>     Per-host blackbox ring size in MiB (1..=64, default: {DEFAULT_RING_SIZE_MIB})\n\
             --max-hosts <N>         Maximum distinct hosts allowed (default: {DEFAULT_MAX_HOSTS})\n\
             --rate-limit-pps <N>    Per-host token bucket limit in packets/sec (default: {DEFAULT_RATE_LIMIT_PPS})\n\
             --max-packets <N>       Stop cleanly after accepting N valid packets\n\
             --timeout-ms <MS>       Stop cleanly after MS milliseconds\n\
             --config <PATH>         Optional hwbox.toml for backward-compatible ring_size_bytes\n\
             -h, --help              Print help information"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use std::thread;

    use hwbox_os::MockClock;
    use hwbox_proto::ingest::{PROVIDER_NATIVE, PROVIDER_STATE_OK};
    use hwbox_proto::udp::{UDP_OFF_HOSTNAME, UDP_OFF_HOSTNAME_LEN};

    use crate::commands::api::handle_status_with_clock;
    use crate::store::IncidentStore;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-receiver-test-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn write_psk(dir: &std::path::Path, name: &str, bytes: &[u8]) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, bytes).expect("write psk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }
        p
    }

    fn make_frame(seq: u64, wall_s: i64) -> IngestFrameV1 {
        let mut f = IngestFrameV1::new_telemetry(
            seq,
            "11111111-2222-3333-4444-555555555555",
            seq * 1_000_000_000,
            wall_s * 1_000_000_000,
        );
        f.provider_kind = PROVIDER_NATIVE;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_pkg_power_mw(Some(320_000));
        f.set_cpu_temp_max_mc(Some(78_500));
        f
    }

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn require_auth_without_psk_file_exits_one() {
        let code = run(&argv(&["--bind", "127.0.0.1:0", "--require-auth"]));
        assert_eq!(code, 1);
    }

    #[test]
    fn ring_size_mib_out_of_range_rejected() {
        assert_eq!(run(&argv(&["--ring-size-mib", "0"])), 1);
        assert_eq!(run(&argv(&["--ring-size-mib", "65"])), 1);
        assert_eq!(run(&argv(&["--max-hosts", "0"])), 1);
        assert_eq!(run(&argv(&["--rate-limit-pps", "0"])), 1);

        let parsed = parse_args(&argv(&["--ring-size-mib", "1", "--ring-size-mib=64"]))
            .expect("valid range")
            .expect("some opts");
        assert_eq!(parsed.ring_size_bytes, 64 * 1024 * 1024);
    }

    #[test]
    fn host_rate_limiter_enforces_pps_and_refills_after_one_second() {
        let clock = MockClock::from_secs(1_700_000_000, 100);
        let mut limiter = HostRateLimiter::new(5);

        for _ in 0..5 {
            assert!(limiter.check_and_consume("node-sim-01", &clock));
        }
        assert!(
            !limiter.check_and_consume("node-sim-01", &clock),
            "6th packet in same instant must be rate-limited"
        );

        // Other host has independent bucket.
        assert!(limiter.check_and_consume("node-sim-02", &clock));

        // Partial refill: 200ms at 5 pps -> 1 token.
        clock.advance_ms(200);
        assert!(limiter.check_and_consume("node-sim-01", &clock));
        assert!(!limiter.check_and_consume("node-sim-01", &clock));

        // Full 1-second refill -> full burst of 5 again, capped at capacity.
        clock.advance_secs(2);
        for _ in 0..5 {
            assert!(limiter.check_and_consume("node-sim-01", &clock));
        }
        assert!(!limiter.check_and_consume("node-sim-01", &clock));
    }

    #[test]
    fn receiver_hmac_valid_vs_tampered_unsigned_and_legacy_rejected() {
        let base = temp_dir("hmac-auth");
        let data_dir = base.join("data");
        let psk = b"test-secret-key-0123456789abcdef";
        let psk_path = write_psk(&base, "receiver.psk", psk);

        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        let addr = sock.local_addr().expect("local addr");
        let opts = ReceiverOptions {
            bind_addr: addr.to_string(),
            data_dir: data_dir.clone(),
            psk_file: Some(psk_path),
            require_auth: true,
            ring_size_bytes: FRAME_SIZE * 16,
            max_hosts: 8,
            rate_limit_pps: 50,
            max_packets: Some(1),
            timeout_ms: Some(5000),
        };
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let stop = Arc::new(AtomicBool::new(false));
        let rx_opts = opts.clone();
        let rx_clock = Arc::clone(&clock);
        let rx_stop = Arc::clone(&stop);

        let handle =
            thread::spawn(move || run_receiver_with_socket(sock, &rx_opts, rx_clock, rx_stop));

        let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender");

        // 1. Tampered signed packet (1-bit flip in payload) -> rejected
        let valid_pkt =
            HwboxUdpPacketV1::new("node-sim-01", make_frame(1, 1_700_000_001)).expect("build pkt");
        let mut tampered = valid_pkt.encode(Some(psk)).expect("encode signed");
        tampered[UDP_PACKET_SIZE - 5] ^= 0x01;
        sender.send_to(&tampered, addr).expect("send tampered");

        // 2. Unsigned HWBU packet -> rejected under --require-auth
        let unsigned = valid_pkt.encode(None).expect("encode unsigned");
        sender.send_to(&unsigned, addr).expect("send unsigned");

        // 3. Legacy 256B HWBX packet -> rejected under --require-auth
        let legacy = make_frame(2, 1_700_000_002).encode();
        sender.send_to(&legacy, addr).expect("send legacy");

        // 4. Valid signed packet -> accepted (hits max_packets = 1 and exits cleanly)
        let good = HwboxUdpPacketV1::new("node-sim-01", make_frame(3, 1_700_000_003))
            .expect("build valid pkt")
            .encode(Some(psk))
            .expect("encode good");
        sender.send_to(&good, addr).expect("send good");

        let stats = handle.join().expect("join").expect("receiver ok");
        assert_eq!(stats.received, 1);
        assert_eq!(stats.invalid, 3);
        assert_eq!(stats.hosts, 1);

        // Verify ring readable directly by `hwbox api status --state-dir <data_dir>/<host>`!
        let host_state_dir = data_dir.join("node-sim-01");
        let store = IncidentStore::new(host_state_dir, 50);
        let status_clock = MockClock::from_secs(1_700_000_010, 500);
        let (env, rc) = handle_status_with_clock(&store, &status_clock, Some("req-rx-1".into()));
        assert_eq!(rc, 0);
        assert!(env.ok);
        let data = env.data.as_ref().expect("status data");
        assert_eq!(data["ring_exists"], true);
        assert_eq!(data["ring_valid_frames"], 1);
        assert_eq!(data["last_seq"], 3);
        assert_eq!(data["last_frame_age_s"], 7);
        assert_eq!(data["active_provider_kind"], "native");
        assert_eq!(data["provider_state"], "ok");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn receiver_rejects_path_traversal_hostname_with_zero_dir_creation() {
        let base = temp_dir("traversal");
        let data_dir = base.join("data");
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        let addr = sock.local_addr().expect("local addr");

        let opts = ReceiverOptions {
            bind_addr: addr.to_string(),
            data_dir: data_dir.clone(),
            psk_file: None,
            require_auth: false,
            ring_size_bytes: FRAME_SIZE * 8,
            max_hosts: 8,
            rate_limit_pps: 50,
            max_packets: Some(1),
            timeout_ms: Some(5000),
        };
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let stop = Arc::new(AtomicBool::new(false));
        let rx_opts = opts.clone();
        let rx_clock = Arc::clone(&clock);
        let rx_stop = Arc::clone(&stop);

        let handle =
            thread::spawn(move || run_receiver_with_socket(sock, &rx_opts, rx_clock, rx_stop));

        // Craft raw packet injecting "../evil" directly into hostname field
        let mut raw = HwboxUdpPacketV1::new("node-sim-01", make_frame(1, 1_700_000_001))
            .expect("pkt")
            .encode(None)
            .expect("encode");
        let evil = b"../evil";
        raw[UDP_OFF_HOSTNAME_LEN..UDP_OFF_HOSTNAME_LEN + 2]
            .copy_from_slice(&(evil.len() as u16).to_le_bytes());
        raw[UDP_OFF_HOSTNAME..UDP_OFF_HOSTNAME + 64].fill(0);
        raw[UDP_OFF_HOSTNAME..UDP_OFF_HOSTNAME + evil.len()].copy_from_slice(evil);

        let sender = UdpSocket::bind("127.0.0.1:0").expect("sender");
        sender.send_to(&raw, addr).expect("send evil");

        // Follow with 1 valid packet to terminate cleanly
        let ok_pkt = HwboxUdpPacketV1::new("node-sim-01", make_frame(2, 1_700_000_002))
            .expect("pkt")
            .encode(None)
            .expect("encode");
        sender.send_to(&ok_pkt, addr).expect("send ok");

        let stats = handle.join().expect("join").expect("receiver ok");
        assert_eq!(stats.invalid, 1);
        assert_eq!(stats.received, 1);
        assert!(!base.join("evil").exists());
        assert!(!data_dir.join("evil").exists());
        assert!(data_dir.join("node-sim-01").join("blackbox.ring").is_file());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn receiver_enforces_max_hosts_without_creating_excess_directories() {
        let base = temp_dir("max-hosts");
        let data_dir = base.join("data");
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        let addr = sock.local_addr().expect("local addr");

        let opts = ReceiverOptions {
            bind_addr: addr.to_string(),
            data_dir: data_dir.clone(),
            psk_file: None,
            require_auth: false,
            ring_size_bytes: FRAME_SIZE * 8,
            max_hosts: 2,
            rate_limit_pps: 50,
            max_packets: Some(3),
            timeout_ms: Some(5000),
        };
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let stop = Arc::new(AtomicBool::new(false));
        let rx_opts = opts.clone();
        let rx_clock = Arc::clone(&clock);
        let rx_stop = Arc::clone(&stop);

        let handle =
            thread::spawn(move || run_receiver_with_socket(sock, &rx_opts, rx_clock, rx_stop));

        let sender = UdpSocket::bind("127.0.0.1:0").expect("sender");
        for (host, seq) in [
            ("node-sim-01", 1),
            ("node-sim-02", 1),
            ("node-sim-03", 1), // exceeds max_hosts=2 -> rejected_max_hosts += 1
            ("node-sim-04", 1), // exceeds max_hosts=2 -> rejected_max_hosts += 1
            ("node-sim-01", 2), // existing host -> accepted (reaches max_packets=3)
        ] {
            let pkt = HwboxUdpPacketV1::new(host, make_frame(seq, 1_700_000_000 + seq as i64))
                .expect("pkt")
                .encode(None)
                .expect("encode");
            sender.send_to(&pkt, addr).expect("send");
        }

        let stats = handle.join().expect("join").expect("receiver ok");
        assert_eq!(stats.received, 3);
        assert_eq!(stats.rejected_max_hosts, 2);
        assert_eq!(stats.hosts, 2);
        assert!(data_dir.join("node-sim-01").join("blackbox.ring").is_file());
        assert!(data_dir.join("node-sim-02").join("blackbox.ring").is_file());
        assert!(!data_dir.join("node-sim-03").exists());
        assert!(!data_dir.join("node-sim-04").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
