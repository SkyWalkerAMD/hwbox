# hwbox Architecture & Safety Boundaries

This document describes the internal architecture, memory-safety boundary, read-only hardware invariants, clock calibration algorithm, blackbox storage design, and reboot-storm retention policy of `hwbox`.

---

## 1. Four-Crate Workspace Design

`hwbox` is structured as a 4-crate synchronous Rust (MSRV 1.82+) workspace with an acyclic dependency graph and zero async runtime or SQLite dependencies:

```text
                +------------------+
                |   hwbox-proto    |  #![forbid(unsafe_code)]
                |  wire / schemas  |  IngestFrameV1, FaultEvent, IncidentReport,
                |  FNV-1a / SHA256 |  ApiEnvelope, sanitization
                +--------+---------+
                         |
           +-------------+-------------+
           |                           |
           v                           v
+--------------------+      +--------------------+
|    hwbox-decode    |      |      hwbox-os      |  ONLY crate allowed minimal
| #![forbid(unsafe)] |      |  sysfs / ioctl /   |  `unsafe` with `// SAFETY:`
|  binary parsers,   |      |  atomic fs / kmsg  |  proofs (0 transmute)
|  timeline, P0-P4   |      |  pstore / lockdown |
+---------+----------+      +---------+----------+
          |                           |
          +-------------+-------------+
                        |
                        v
                +------------------+
                |    hwbox-cli     |  #![forbid(unsafe_code)]
                |  blackbox ring,  |  8 subcommands, 5-level telemetry cascade,
                |  UDP mirror, CLI |  IncidentStore FIFO quota, hwbox-api-v1
                +------------------+
```

### Crate Responsibilities

| Crate | `unsafe` Policy | Core Responsibilities |
| --- | --- | --- |
| `hwbox-proto` | `#![forbid(unsafe_code)]` | 256-byte `IngestFrameV1` encode/decode, `FaultEvent` (`event-v1`), `IncidentReport` (`report-v1`), `ApiEnvelope` (`hwbox-api-v1`), control-character sanitization (`\u{FFFD}`), pure-Rust FNV-1a 64-bit & FIPS 180-4 SHA-256. |
| `hwbox-decode` | `#![forbid(unsafe_code)]` | Pure, deterministic binary/text decoders (SMBIOS DMI, IPMI, ACPI BERT/CPER, pstore/zlib, wtmp, EDAC, PCIe AER, NVMe, watchdog, kmsg/journald, turbostat), cross-subsystem correlation (`timeline`), and P0–P4 classifier (`classifier`). |
| `hwbox-os` | Isolated minimal `unsafe` | Trait-abstracted `Clock`, `SysfsAccess`, `IpmiTransport`, `NvmeTransport`; Linux `ioctl` wrappers (`ipmi_ioctl`, `nvme_ioctl`), non-blocking `/dev/kmsg`, atomic file persistence, drop-in executable security verification, Lockdown-aware chipset reset probe, signal handling. |
| `hwbox-cli` | `#![forbid(unsafe_code)]` | Config & `providers.d/*.toml` loader, fixed-size `blackbox.ring`, non-blocking UDP mirror & `receiver`, 5-level `TelemetryManager`, FIFO `IncidentStore`, and all 8 CLI subcommands. |

---

## 2. `#![forbid(unsafe_code)]` & FFI Safety Boundary

1. **Three of four crates forbid `unsafe` at the compiler level**: `crates/hwbox-proto/src/lib.rs`, `crates/hwbox-decode/src/lib.rs`, and `crates/hwbox-cli/src/main.rs` declare `#![forbid(unsafe_code)]`. All binary decoding uses bounds-checked `ByteCursor`, `.get(...)`, and `from_le_bytes(...)` — malformed or truncated firmware tables always return structured `DecodeError` values and never panic.
2. **Zero `std::mem::transmute`**: Prohibited workspace-wide (enforced in CI by `tests/audit_cleanroom.py`).
3. **Audited `// SAFETY:` proofs in `hwbox-os`**: Every `unsafe` block inside `crates/hwbox-os/src/` is restricted to Linux `libc::open` / `libc::ioctl` / `libc::poll` / `libc::sigaction` calls and must carry a `// SAFETY:` comment within the 5 preceding lines documenting pointer validity, buffer lifetime, alignment, and ABI layout invariants.
4. **Cross-platform hermetic testability**: All Linux-specific `ioctl`, fd, and signal code is gated under `#[cfg(target_os = "linux")]` and abstracted behind traits (`SysfsAccess`, `IpmiTransport`, `NvmeTransport`, `Clock`). Unit and integration tests run deterministically with `MockClock` and `HWBOX_SYSFS_ROOT` without root privileges or real hardware.

---

## 3. Zero `/dev/mem` & `/dev/port` Boundary and Kernel Lockdown Compliance

`hwbox` enforces a strict read-only kernel-interface boundary:

- **No `/dev/mem` and no `/dev/port`**: `hwbox` never opens or maps `/dev/mem` or `/dev/port`, even when running as `root`.
  - **ACPI BERT**: Reads `/sys/firmware/acpi/tables/BERT` and `/sys/firmware/acpi/tables/data/BERT` exposed by Linux 4.10+. If `BERT` exists without `data/BERT` (older kernels), the collector marks `bert_data_unavailable_old_kernel` instead of falling back to physical memory reads.
  - **Chipset Reset Registers**: Before probing PCI config space, `probe_chipset_reset` inspects `/sys/kernel/security/lockdown`. If the active token is `[integrity]` or `[confidentiality]` (typically active under UEFI Secure Boot), probing immediately returns `SkippedLockdown` without touching any device register. When unlocked (`[none]`), only a strict read-only whitelist of PCI configuration space (`sys/bus/pci/devices/<bdf>/config`) is inspected; platforms requiring MMIO or port I/O return `SkippedRequiresKernelInterface`.
- **Non-destructive IPMI (`/dev/ipmi0`)**:
  - Immediately after `open("/dev/ipmi0", O_RDWR | O_CLOEXEC)`, `hwbox` issues `IPMICTL_SET_GETS_EVENTS_CMD` with value `0`. If that `ioctl` fails, the file descriptor is closed immediately and no commands are sent. This prevents `hwbox` from consuming asynchronous BMC events intended for `ipmievd` or other monitoring daemons.
  - Only 6 read-only NetFn/Cmd pairs are whitelisted:
    1. `GetDeviceId` (`NetFn 0x06`, `Cmd 0x01`)
    2. `GetChassisStatus` (`NetFn 0x00`, `Cmd 0x01`)
    3. `GetSystemRestartCause` (`NetFn 0x00`, `Cmd 0x07`)
    4. `GetSelInfo` (`NetFn 0x0A`, `Cmd 0x40`)
    5. `GetSelTime` (`NetFn 0x0A`, `Cmd 0x48`)
    6. `GetSelEntry` (`NetFn 0x0A`, `Cmd 0x43`)
  - Every command is bounded by `poll()` to `min(2000 ms, remaining_session_deadline)` against a hard 15-second monotonic session deadline, avoiding boot stalls when a BMC is hung or flashing.
- **Non-destructive NVMe Admin Reads**:
  - Opens controller nodes with `O_RDONLY | O_CLOEXEC`.
  - Allows only `Identify Controller` (`opcode 0x06`) and `Get Log Page` (`opcode 0x02`).
  - Every `Get Log Page` command sets `RAE=1` (`1u32 << 15` in `cdw10`) so the NVMe controller retains Asynchronous Event state for the kernel driver and management agents.
- **PCIe ASPM Idle Filter**:
  - Link width degradation (`current_link_width < max_link_width`) always emits `PCIE_LINK_WIDTH_DEGRADED`.
  - Link speed downshifts alone (`current_link_speed < max_link_speed`) NEVER emit standalone alerts when AER counters are zero, eliminating false positives from PCIe Active State Power Management (ASPM) idle transitions.

---

## 4. Host-BMC Clock Offset Calibration

BMC RTC clocks frequently drift from host NTP time or remain uninitialized (for example, returning Unix epoch `0` or pre-1987 timestamps after a coin-cell reset or AC power loss). Blindly sorting raw SEL timestamps next to host kernel logs causes misleading timelines.

`hwbox` calibrates Host-BMC time during `collect`:

1. Read the host UTC epoch timestamp (`host_sample_s`) immediately adjacent to the IPMI `GetSelTime` (`NetFn 0x0A`, `Cmd 0x48`) query (`bmc_sample_s`).
2. Validate `bmc_sample_s` against the validity threshold:
   ```text
   BMC_CLOCK_VALID_MIN_UNIX_S = 0x2000_0000  (536,870,912 -> 1987-01-05T18:48:32Z)
   ```
3. **If `bmc_sample_s < 0x2000_0000`**:
   - Set `bmc_clock.bmc_clock_valid = false` and `bmc_clock.delta_s = null`.
   - SEL entries retain their raw `timestamp_ns` (or `null` for OEM non-timestamped records) while setting `aligned_ts_s = null` and `clock_delta_s = null`, so uncalibrated records sort cleanly at the end of the timeline without corrupting host-time ordering.
4. **If `bmc_sample_s >= 0x2000_0000`**:
   - Set `bmc_clock.bmc_clock_valid = true` and compute:
     ```text
     delta_s = host_sample_s - bmc_sample_s
     ```
   - For each timestamped SEL record whose `sel_ts >= 0x2000_0000`, compute:
     ```text
     aligned_ts_s = sel_ts + delta_s
     clock_delta_s = delta_s
     ```
   - Records with pre-init timestamps (`< 0x2000_0000`) inside the same SEL keep `aligned_ts_s = null`.

---

## 5. Blackbox Ring Buffer & Off-Box UDP Mirror

### Fixed-Size Pre-Allocated Ring (`blackbox.ring`)

- Default path: `/var/lib/hwbox/blackbox.ring`
- Default size: `8,388,608` bytes (`8 MiB` = `32,768` fixed slots of `256` bytes = ~9.1 hours at 1 Hz)
- Addressing: `byte_offset = (frame.seq % total_slots) * 256`
- **Crash & Torn-Write Safety**:
  - The file is pre-allocated once on creation and never grows or shrinks during operation (zero filesystem extent-allocation overhead during sudden power loss).
  - Every 256-byte slot ends with an IEEE CRC32 covering bytes `0..252`. On reboot, `RingBuffer::read_valid_frames` scans all slots, silently skips zeroed, torn, or CRC-mismatched slots, rejects `seq == 0`, and sorts valid frames strictly ascending by `seq`.
  - On startup, `next_seq` resumes from `max_valid_seq + 1` so sequence numbers remain monotonic across restarts.

### Off-Box UDP Mirror & Receiver

When an instantaneous PSU/VRM OCP trip cuts power before the local NVMe/SSD flushes dirty page cache, the last few seconds of telemetry can only survive off-box:

- Setting `udp_mirror = "192.0.2.10:9420"` in `/etc/hwbox/hwbox.toml` transmits each 256-byte `hwbox-ingest-v1` frame over a non-blocking UDP socket alongside local ring writes. Network errors are dropped silently without stalling the watcher loop.
- On the collector host, `hwbox receiver --bind 192.0.2.10:9420 --out /var/lib/hwbox-mirror` validates magic/version/CRC32, creates per-source directories (`<out>/<sanitized_ip>/blackbox.ring`), and tracks `received`, `invalid`, `out_of_order`, and `dropped_est` statistics.

---

## 6. Reboot-Storm FIFO Retention Quota & Atomic Persistence

A misbehaving overclock, unstable memory training loop, or faulty PSU can trigger rapid reboot loops. Unbounded incident storage could exhaust `/var` and prevent the host from booting cleanly.

- **FIFO Retention Cap**: `IncidentStore` enforces `retention_max_incidents` (default: `50`) after every `save_incident` call.
- **Strict Chronological Incident IDs**: Generated in pure Rust without external date crates using `YYYYMMDDTHHMMSSZ-<short_boot_id>` (plus a deterministic monotonic suffix if multiple incidents occur within the same UTC second), ensuring lexicographic sorting matches exact chronological order.
- **Oldest-First Eviction**: Whenever stored incident count exceeds `retention_max_incidents`, the oldest incident directories are removed atomically until `count <= retention_max_incidents`.
- **Atomic File Writes**: `report.json`, `last_boot_id`, `last_sel_record_id`, and salvaged raw files are written via `write_file_atomic` (unique temporary file in the same directory -> `write_all` -> `sync_all` -> atomic `rename`), rejecting any `..` path traversal.
- **Boot Idempotency**: `hwbox collect` compares `/proc/sys/kernel/random/boot_id` against `<state_dir>/last_boot_id` and exits `0` immediately if the current boot has already been collected (unless `--force` is passed).

---

## 7. Cross-Subsystem Correlation & P0–P4 Classifier

1. **Cross-Subsystem Correlation (`timeline::build_correlations`)**:
   - Groups `FaultEvent` records sharing a `CorrelationKey` (`pcie_bdf`, `smbios_handle`, `dimm_locator`, `cpu_socket`, `boot_id`).
   - Resolves `DimmLocator <-> SmbiosHandle` using parsed SMBIOS Type 17 tables so an ACPI CPER memory error (referencing an SMBIOS handle) and a Linux EDAC error (referencing a DIMM label) merge into a single `CorrelationGroup`.
   - Decodes ACPI BERT / ERST CPER payloads strictly per UEFI 2.10 / Linux `include/linux/cper.h` packed struct offsets: Platform Memory (`A5BC1114`, 80B: `card_handle@76..78` bit 16, `module_handle@78..80` bit 17), Platform Memory 2 (`61EC04FC`, 96B: `card_handle@88..92` bit 18, `module_handle@92..96` `u32` bit 19), and PCIe Error (`D995E954`, 208B: packed `segment@33..35`, `bus@35`, `aer_uncor_status@116..120`, `aer_cor_status@128..132`).
2. **P0–P4 Priority Evaluation (`classifier::classify_incident`)**:
   - Evaluates boot incidents strictly in order `P0` -> `P1` -> `P2` -> `P3` -> `P4`.
   - Records `verdict.conflicts` whenever a non-winning priority tier also produced strong evidence (for example, a `P0` graceful shutdown coinciding with a `P2` fatal PCIe/MCE error during shutdown).
   - Computes `SilentResetSummary` (10-second peak power/temperature/frequency & min Vcore, OR of observed `throttle_flags`, 3-second power/load deltas, and 5-minute soft-error precursors) whenever blackbox frames are present, providing direct visibility into VRM droop, thermal runaway, or transient power spikes behind `P4` silent hard resets.
