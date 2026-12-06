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
                |  blackbox ring,  |  11 subcommands (incl. grab, check, triage),
                |  UDP mirror, CLI |  5-level cascade, IncidentStore FIFO, hwbox-api-v1
                +------------------+
```

### Crate Responsibilities

| Crate | `unsafe` Policy | Core Responsibilities |
| --- | --- | --- |
| `hwbox-proto` | `#![forbid(unsafe_code)]` | 256-byte `IngestFrameV1` encode/decode (frozen ABI), `FaultEvent` (`event-v1`), `IncidentReport` (`report-v1`, incl. `BlackboxTailSummary`, `BootContinuity`, `RawSnapshotEntry`, `AttributionAssessment`, `SoftwareFaultRecord` with SDC pointer-corruption fields, `UserspaceCrashSummary`, `McaFaultRecord`, `OcPosture` with `power_baseline_observed`, `HardwareHealthSummary`, `HistoryPattern`, `KernelCmdlineFlags`, `stale_kdump_ignored`), `BundleIndexV1` (`index.json`), `LiveSnapshotV1` (`live_report.json`), `GrabManifestV1` (`manifest.json`), `GrabResultV1`, `CheckReportV1` & `DoctorCheckSummary`, `ApiEnvelope` (`hwbox-api-v1`), control-character sanitization (`\u{FFFD}`), pure-Rust FNV-1a 64-bit & FIPS 180-4 SHA-256. |
| `hwbox-decode` | `#![forbid(unsafe_code)]` | Pure, deterministic binary/text decoders (SMBIOS DMI Type 4/17/38, IPMI & dual-clock SEL, ACPI BERT/CPER, pstore/zlib, wtmp & boot continuity, EDAC, PCIe AER, NVMe, watchdog, kmsg/journald, chipset reset, turbostat, kernel software faults with EL7 `IP:`/`RIP:` parsing, 2-tier `culprit_module`, core pointer/GPF/invalid-opcode SDC heuristics with `UD2` exclusion & userspace crash storm parser, 5-domain MCA, OC posture with `power_baseline_observed`), cross-subsystem correlation (`timeline`), P0–P4 classifier with adaptive slope window, `idle=poll`-guarded load waveforms & APEI/HEST `pcie_aer_sysfs_devices` alignment (`classifier`), and 4-way fault attribution engine (`attribution`). |
| `hwbox-os` | Isolated minimal `unsafe` | Trait-abstracted `Clock`, `SysfsAccess`, `IpmiTransport`, `NvmeTransport`; Linux `ioctl` wrappers (`ipmi_ioctl`, `nvme_ioctl`), non-blocking `/dev/kmsg` (safe `O_NONBLOCK \| O_CLOEXEC` boot0 head read & bounded `read_live_kmsg_tail`), bounded `<= 64 KiB` `/var/log/mcelog` tail reader, bounded `<= 8 KiB` `/proc/cmdline` probe (`probe_kernel_cmdline`), kdump `vmcore-dmesg.txt` mtime probe (`probe_kdump_entries_with_mtime`), shared APEI/HEST + PCIe AER sysfs helpers (`has_acpi_hest`, `count_sysfs_pcie_aer_devices`), and RAPL/cpufreq baseline probe (all pure Safe Rust, `0` new `unsafe`), atomic file persistence (`write_file_atomic_mode`), drop-in executable security verification, Lockdown-aware chipset reset probe, signal handling. |
| `hwbox-cli` | `#![forbid(unsafe_code)]` | Config (`[telemetry]` native backfill, `[bundle]` grab defaults) & `providers.d/*.toml` loader, fixed-size `blackbox.ring`, cross-boot `provider_oc_baseline.json` sidecar (`oc_baseline`) and `kdump_ownership.json` anti-reuse ledger (`kdump_ownership`), bounded cross-boot history scanner (`history`), non-blocking UDP mirror & `receiver`, interruptible 5-level `TelemetryManager` with non-overwriting native backfill, FIFO `IncidentStore` + bounded raw snapshots, marker-skipping provider status resolution (`api`, `analyze`, `check`), zero-subprocess/zero-PSK-read `doctor` (`systemd_units` + sysfs sensor summary + `run_doctor_no_secret_read_with_options`), and all 11 CLI subcommands (including `grab`, `check`, `triage`, full-scenario `--last`/`--live`/`--full-ring` zero-PSK `bundle`, and `analyze --ring --idle-poll`). |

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
  - **Chipset Reset Registers (Intel PCH & AMD FCH Read-Only Whitelist, v0.2.0+)**:
    - Before probing any device, `probe_chipset_reset_with_logs` checks `/sys/kernel/security/lockdown`. Under `[integrity]` or `[confidentiality]` (UEFI Secure Boot), probing immediately returns `SkippedLockdown`.
    - Non-whitelisted PCI devices **never** have their `config` file opened.
    - **Intel PCH Three-Way Architecture & PCI Function Whitelist (`0x8086`, v0.3.1+)**: Strictly validates `vendor == 0x8086`, exact PCI function number parsed from the trailing `.f` of the BDF (`parse_pci_function`), exact `device_id`, and compatible PCI class — never opening PCI config based solely on `class == 0x060100` or `class == 0x0C8000`:
      1. `IntelLegacyLpcPciConfig` (`func == 0`, class `0x0601xx`): Legacy PCH platforms where `GEN_PMCON_1/2/3` genuinely reside at `00:1f.0` `0xA0..0xA6` (C600/X79 Patsburg `0x1D40..=0x1D5F`, C610/X99 Wellsburg `0x8D40..=0x8D5F`, 6/7/8/9-series Cougar/Panther/Lynx/Wildcat Point `0x1C40..=0x1C5F`, `0x1E40..=0x1E5F`, `0x8C40..=0x8C5F`, `0x8CC0..=0x8CCF`, `0x9C40..=0x9C5F`, `0x9CC0..=0x9CCF`). Reads strictly at most `256` bytes (`read_bytes_bounded`, `O_CLOEXEC | O_NOFOLLOW`), masks off `0xA6..0xA8` (`GEN_PMCON_LOCK`), and rejects `0xFFFF`.
      2. `IntelPmcPciConfig` (`func == 2` strictly, class `0x0580xx` or `0x0C80xx`): Standalone PMC devices at `00:1f.2` exposing `GEN_PMCON_A/B` at `0xA0..0xA8` (C620 Lewisburg `0xA1A1`/`0xA221`, 100-series/C230 `0xA121`, 100/200-LP `0x9D21`, 200-series/Z370/C422 `0xA2A1`). Strictly enforces `func == 2`, guaranteeing `00:1f.0` LPC/eSPI and `00:1f.5` SPI Flash controllers (such as `0x7AA4`, `class == 0x0C8000`) are completely ignored.
      3. `IntelModernEspiMmioOnly` (`func == 0`, class `0x0601xx`): Modern 100/200/C620/300/C240/400/500/600/700/800-series, W790 (`0x7A80..=0x7A9F`, including `0x7A8A`), C260 (`0x7A00..=0x7A1F`, including `0x7A13`/`0x7A14`), 800-series Arrow Lake-S (`0x7F00..=0x7F1F`, `0xAE00..=0xAE1F`), C741 Emmitsburg / Eagle Stream (`0x1B80..=0x1B9F`, including `0x1B81`; plus `0x1BC0..=0x1BDF`), and Birch Stream / Granite Rapids / W890 (`0x5780..=0x579F`, including `0x5795`; plus `0xE400..=0xE41F`) eSPI/LPC controllers where PCI config `0xA0`/`0xA4` holds eSPI Generic I/O Decode registers rather than `GEN_PMCON_A/B`. **Never** opens `00:1f.0/config`; defers so a co-located `00:1f.2` PMC can match first, preserves the read-only `iTCO_wdt` `WDIOF_CARDRESET` watchdog path without fabricating `gen_pmcon_a`/`gen_pmcon_b`, and otherwise returns `SkippedRequiresKernelInterface` (`CollectorState::Skipped`) cleanly.
      - Readable `IntelLegacyLpcPciConfig` / `IntelPmcPciConfig` probes cross-check `iTCO_wdt` `bootstatus` and degrade cleanly to `PermissionDenied` when non-root.
    - **AMD FCH Whitelist (`0x1022`: `0x790B`, `0x790E`, `0x780B`, `0x780E`) & Linux `amd.c` `S5_RESET_STATUS` Calibration (`v0.3.2+`)**:
      - Aggregates exclusively safe read-only sources (zero raw physical memory or legacy I/O port access, `0` added `unsafe` blocks): (a) read-only `s5_reset_status` sysfs attributes if exposed by kernel/platform drivers, (b) `sp5100_tco` watchdog `bootstatus`, and (c) pure Safe Rust `read_boot_kmsg_head` (`OpenOptions` `O_NONBLOCK | O_CLOEXEC` on `/dev/kmsg`) with `journalctl -b 0 -k` (`read_current_boot_kernel_journal_head`) fallback parsing `x86/amd: Previous system reset reason [0x...]: ...`, `Previous system reset reason: 0x...`, `S5_RESET_STATUS=0x...`, `PMxC0=0x...`, and `SyncFlood` (zero regex). If none are exposed on an MMIO-only platform, returns `SkippedRequiresKernelInterface` cleanly.
      - **Calibrated `S5_RESET_STATUS` Bit Table (Linux `arch/x86/kernel/cpu/amd.c`)**:

        | Bit | Mask | Meaning | Emitted Code / Classifier Mapping |
        | --- | --- | --- | --- |
        | `0`, `9` | `0x0000_0001`, `0x0000_0200` | `BP_THERMTRIP_L` / `int_thermal_trip` | `CHIPSET_THERMAL_TRIP` -> `P1 thermal_trip` |
        | `23` | `0x0080_0000` | `triple_fault` | `CHIPSET_AMD_TRIPLE_FAULT` -> `P2 hw_mce_fatal` |
        | `27` | `0x0800_0000` | `sync_flood` | `CHIPSET_AMD_SYNC_FLOOD` -> `P2 sync_flood` |
        | `29` | `0x2000_0000` | `watchdog_rst` | `CHIPSET_WATCHDOG_RESET` -> `P3 watchdog_timeout` |
        | `24` | `0x0100_0000` | `pwr_good_fail` | `CHIPSET_PWR_GOOD_FAIL` -> `P1 power_loss` |
        | `1`, `2`, `4`, `16`, `22` | `power_btn`, `shutdown`, `user_reset`, `pin_rst`, `software_rst` | Informational / graceful reset causes | `CHIPSET_GRACEFUL_SHUTDOWN` (`Info`, supporting evidence only) |
        | `11`, `20`, `21`, etc. | e.g. `SW_CF9`, `ACPI_PWR_STATE` (`0x00300800`) | Non-fault status bits | `CODE_CHIPSET_AMD_S5_RESET_INFO` (`Severity::Info`, supporting evidence only; NEVER sets watchdog/shutdown or overrides `P4 silent_hard_reset` to `P0`) |
    - **Classifier Linkage**: `CHIPSET_THERMAL_TRIP` -> `P1 ThermalTrip`; `CHIPSET_PWR_FLR` / `CHIPSET_PWR_GOOD_FAIL` -> `P1 PowerLoss`; `CHIPSET_AMD_TRIPLE_FAULT` -> `P2 HwMceFatal`; `CHIPSET_AMD_SYNC_FLOOD` -> `P2 SyncFlood`; `CHIPSET_WATCHDOG_RESET` -> `P3 WatchdogTimeout`; `CHIPSET_GRACEFUL_SHUTDOWN` and `CODE_CHIPSET_AMD_S5_RESET_INFO` (`Severity::Info`) stay supporting evidence only and never override `P1`–`P4`.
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
- **PCIe Bridge, Parent-Slot, Static Zero-AER & ASPM Noise Reduction (v0.1.1+)**:
  - **PCIe Bridges Skipped for Width Mismatch**: Devices whose 24-bit PCI class matches PCI-to-PCI Bridge (`(class & 0xFFFF00) == 0x060400`, e.g. `0x060400`/`0x060401`) never emit `PCIE_LINK_WIDTH_*` events (upstream/root ports routinely negotiate down to an attached narrow endpoint), while their AER counters and Root Port correlation continue normally.
  - **Parent `max_link_width` Clamping**: For non-bridge endpoints, `effective_max_link_width = min(device_max_link_width, parent_max_link_width)` whenever the parent bridge's `max_link_width > 0` is readable. An x8 NIC or HBA physically installed in an x4 slot (`cur = 4, dev_max = 8, parent_max = 4`) emits zero width-mismatch events.
  - **Static Zero-AER `Info` Downgrade vs Runtime Drop / AER Escalation**:
    - During boot `collect` (`evaluate_snapshot`), if `0 < current_link_width < effective_max_link_width` and **both** the endpoint and its upstream Root Port have zero AER errors, `hwbox` emits `Severity::Info` (`PCIE_LINK_WIDTH_STATIC_MISMATCH`, `static_zero_aer = true`). This informational baseline remains visible in `report.events` for inventory inspection, but is strictly excluded from `verdict.secondary_evidence_ids` and `silent_reset_summary.precursor_soft_errors_5m`.
    - If either the endpoint or its upstream Root Port has any AER error (`> 0`), the same mismatch escalates to `Severity::Warning` (`PCIE_LINK_WIDTH_DEGRADED`, `static_zero_aer = false`).
    - During continuous `hwbox watch`, `PcieAerMonitorState` tracks per-endpoint `width_baselines`: an initial static zero-AER mismatch does not emit a warning, whereas a live runtime link width drop (`current_link_width < prev_link_width`) immediately emits `Severity::Warning` (`PCIE_LINK_WIDTH_RUNTIME_DROP`, `runtime_drop = true`) and triggers a `FRAME_TYPE_FAULT_PULSE` + `RuntimeFault` incident freeze.
  - **PCIe ASPM Idle Filter**: Link speed downshifts alone (`current_link_speed < max_link_speed`) NEVER emit standalone alerts when AER counters are zero, eliminating false positives from PCIe Active State Power Management (ASPM) idle transitions.
  - **APEI/HEST Firmware-First `pcie_aer` Alignment (`v0.3.2`–`v0.4.1`)**: Shared pure Safe Rust helpers `has_acpi_hest(sysfs)` (`/sys/firmware/acpi/tables/HEST`) and `count_sysfs_pcie_aer_devices(sysfs)` (counting `/sys/bus/pci/devices/*` entries exposing `aer_dev_fatal` or `aer_dev_correctable`) in `hwbox-os/src/sysfs.rs` ensure both `hwbox doctor` (reporting `status = "info"` instead of `"warn"`) and `hwbox collect` (`HardwareHealthInput.pcie_aer_sysfs_devices` -> `HardwareHealthSummary.pcie_aer = HealthState::FirmwareFirst`) classify Firmware-First AER ownership identically whenever HEST is present and zero PCIe AER sysfs devices exist.
- **Block Device Removable/Virtual Filtering & Static vs Runtime `ioerr_cnt` Split (v0.1.1+)**:
  - **Removable, Virtual, Zero-Size & Optical Filtering**: `probe_block_devices` inspects `/sys/block/<dev>/{removable,size,device/type,device/ioerr_cnt,device/iodone_cnt,device/address}`. Virtual/removable/optical/zero-size devices (`sr*`, `fd*`, `loop*`, `ram*`, `dm-*`, `md*`, `zram*`, `removable == 1`, `size == 0`, or SCSI peripheral `type == 5` CD/DVD-ROM — such as BMC virtual media USB/CD-ROM gadgets) are filtered out cleanly before generating events and tallied in the `nvme` collector status as `skipped_removable_or_virtual=<N>`.
  - **Static Baseline (`Info`) vs Runtime Delta (`Error`)**: On boot `collect`, a non-filtered physical disk with cumulative `ioerr_cnt > 0` emits `Severity::Info` (`BLOCK_IOERR_CNT`, `mode = "static_baseline"`), excluded from `verdict.secondary_evidence_ids` and P4 `precursor_soft_errors_5m`. During `hwbox watch`, `BlockIoErrMonitorState` records initial per-disk baselines and escalates any live real-disk increment (`Δioerr_cnt > 0`) to `Severity::Error` (`BLOCK_IOERR_INCREMENT`, `mode = "runtime_delta"`), immediately firing a `FRAME_TYPE_FAULT_PULSE` and freezing a `RuntimeFault` incident (while counter decreases reset safely without underflow via `Severity::Info` `BLOCK_IOERR_COUNTER_RESET`).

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
5. **BMC SEL Dual-Clock Alignment via O(N) 2-State Deterministic DP (`v0.3.2`–`v0.3.3`)**:
   - Some server BMCs emit mixed timestamps inside the same SEL (for example, BIOS/host-synchronized events in UTC alongside BMC RTC events in local timezone, producing a large offset such as `+18000s` or `-28800s`). When an incident is collected hours or days later (+5.5h/+24h/+72h), single-record future-threshold checks alone may no longer fire because `raw_ts + delta` has aged behind `host_sample_s + 300`.
   - **Zero-Regression Single-Clock Guard**: Dual-clock segmentation activates ONLY when `bmc_clock_valid == true`, `|delta_s| >= 1800`, AND at least one dual-clock evidence condition holds:
     - (a) Future-threshold overflow: `raw_ts + delta_s > host_sample_s + 300` while `raw_ts <= host_sample_s + 300`; OR
     - (b) `|delta_s|`-consistent backward jump: across `record_id`-ascending valid-timestamp SEL entries, an adjacent pair `(prev_raw, cur_raw)` satisfies `cur_raw < prev_raw - 1800` consistent with `delta_s` (`delta_s > 0 && cur_raw + delta_s >= prev_raw - 300`, or `delta_s < 0 && prev_raw + delta_s <= cur_raw + 300`).
     - Single-clock BMCs remain 100% untouched (`dual_clock_detected = false`, all valid-timestamp records `delta_aligned`).
   - **O(N) 2-State Deterministic DP Solver**: When `dual_clock_detected == true`, `ipmi_to_fault_events_with_clock_check` runs a deterministic 2-state DP over `record_id`-ascending valid-timestamp records (`S0`: `apply_delta = false`, `ts = raw_ts`, `clock_delta_s = 0`, `clock_alignment_mode = "raw_utc_fallback"`; `S1`: `apply_delta = true`, `ts = raw_ts + delta_s`, `clock_delta_s = delta_s`, `clock_alignment_mode = "delta_aligned"`) using exact `i128` costs:
     - **Node cost**: `1_000_000_000` if `ts > host_sample_s + 300`, else `0`.
     - **Edge cost (`i-1 -> i`)**: inversion penalty (`1_000_000_000 + (prev_ts - cur_ts)` when `cur_ts < prev_ts - 300`) + state-switch penalty (`(|delta_s| / 3).clamp(600, 3600)` when `prev_state != cur_state`) + span compactness (`(cur_ts - prev_ts).max(0)`).
   - Backtracking the minimum-cost path yields identical chronological UTC timestamps and `sel-0001..N` ordering regardless of inspection delay (+0h, +5.5h, +24h, +72h; positive or negative `delta_s`), sets `bmc_clock.dual_clock_detected = true`, and records `"bmc_sel_dual_clock_detected"` in both `collectors_status.ipmi` and `verdict.conflicts`.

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
  - **Linux Kernel `CLOCK_MONOTONIC` (`v0.1.3+`)**: `hwbox_os::SystemClock::now_monotonic_ns()` reads the Linux kernel `CLOCK_MONOTONIC` clock (`kernel_monotonic_ns()` -> saturated `timespec_to_mono_ns()`) rather than a per-process `Instant::now()` origin, so restarting `hwbox-watch.service` never resets frame `mono_ns` back to `0` (reusing the single `CLOCK_MONOTONIC` call site shared with `ipmi_ioctl.rs`, with graceful fallback to a process-global `OnceLock<Instant>` on non-Linux hosts or unexpected syscall errors).

### Off-Box Authenticated UDP Mirror (`hwbox-udp-v1`), Receiver & Offline Ring Analysis (v0.2.0+)

When an instantaneous PSU/VRM OCP trip cuts power before local NVMe/SSD storage flushes dirty page cache, the last few seconds of telemetry can only survive off-box:

- **Authenticated 364-Byte Mirroring (`[remote_udp]` in `/etc/hwbox/hwbox.toml`)**:
  - `RemoteUdpForwarder` wraps each 256-byte `IngestFrameV1` inside a fixed **364-byte `HwboxUdpPacketV1`** (`HWBU` magic, sanitized ASCII hostname, optional constant-time **HMAC-SHA256** tag over `packet[0..76] || packet[108..364]`, and inner CRC32-verified 256-byte frame; see [`schemas/udp-v1.h`](../schemas/udp-v1.h) and [`docs/PROVIDER-PROTOCOL.md`](PROVIDER-PROTOCOL.md)).
  - Up to `4` targets (`MAX_REMOTE_UDP_TARGETS = 4`) are supported via non-blocking fire-and-forget sockets; `FRAME_TYPE_MARKER` and `FRAME_TYPE_FAULT_PULSE` frames are ALWAYS forwarded immediately regardless of `send_every_n_frames`.
  - Pre-shared keys (`psk_file`) must be regular non-symlink files, `16..=4096` bytes, and `chmod 600` (`(mode & 0o077) == 0` on Unix).
- **Hardened Multi-Host Receiver (`hwbox receiver` & `deploy/hwbox-receiver.service`)**:
  - Supports `--bind` (default `127.0.0.1:51400`), `--data-dir` (default `/var/lib/hwbox/receiver`, `--out` alias), `--psk-file`, `--require-auth` (refuses startup if PSK missing/invalid and rejects all unsigned & legacy 256B packets), `--ring-size-mib` (`1..=64`, default `4`), `--max-hosts` (default `256`, drops unknown hosts before touching disk), and `--rate-limit-pps` (default `20`, per-host monotonic token bucket).
  - Writes per-host ring files to `<data-dir>/<sanitized_hostname>/blackbox.ring` (directly inspectable by `hwbox api status --state-dir <data-dir>/<host>`).
- **Offline Multi-Boot Read-Only Ring Analysis (`hwbox analyze --ring <PATH>`, `v0.3.2`–`v0.5.0`)**:
  - Reads any local or mirrored `blackbox.ring` strictly read-only (zero writes or timestamp changes to the ring file).
  - Supports `--list-boots` (scans all distinct `boot_id_hash` values newest-first with valid frame counts, UTC span, duration, and tail frame type), `--prev-boot` (selects the 2nd-newest boot), `--boot-hash <HEX>`, `--tail-sec <N>` (`1..=300`, default `10`), `--dump-frames [N]` (default `15`, max `120`, compact table printing `-` for absent sensors, never `0`), `--idle-poll`, `--no-host-cmdline`, and `--json`.
  - Runs the unified `classifier::classify_incident_with_journal_tail_and_cmdline` + `compute_blackbox_tail_summary_with_idle_poll` + `slice_tail_window` pipeline to produce `RingAnalysisReport` with `verdict`, universal `blackbox_tail_summary` (`throttle_reported`, `missing_metrics`), `silent_reset_summary`, and optional `idle_poll_applied` / `host_cmdline_idle_poll_applied` (`v0.5.0+`). When inspecting the host's default `<state_dir>/blackbox.ring` without `--no-host-cmdline`, host `/proc/cmdline` `idle=poll` is applied automatically and annotated on `Load Waveform:`; third-party offline rings stay isolated (`idle_poll = false`) unless `--idle-poll` is passed explicitly.
  - **Marker-Frame Skipping for Tail Provider Resolution (`v0.4.1+`)**: In both `hwbox analyze --ring` (`tail_provider_kind`/`tail_provider_state`) and `hwbox api status --api 1` (`active_provider_kind`/`provider_state`), sequence numbers and tail timestamps (`tail_seq`/`last_seq`, `tail_mono_ns`, `tail_wall_*`, `last_frame_age_s`) remain anchored to the newest valid frame (`frames.last()`), while provider kind and state scan backward for the newest `FRAME_TYPE_TELEMETRY` frame with `provider_kind != 0` (falling back to the tail frame only when the ring contains zero telemetry frames). This prevents trailing lifecycle markers (`MARKER_WATCH_START`, `MARKER_SERVICE_STOP`, `MARKER_SHUTDOWN_SIGNAL`) from reporting `"unknown"` as the active provider.

---

## 6. Reboot-Storm FIFO Retention, Bounded Raw Snapshots, `check`, `grab`, `triage` & Zero-PSK `bundle`

A misbehaving overclock, unstable memory training loop, or faulty PSU can trigger rapid reboot loops. Unbounded incident storage could exhaust `/var` and prevent the host from booting cleanly.

- **FIFO Retention Cap**: `IncidentStore` enforces `retention_max_incidents` (default: `50`) after every `save_incident` call.
- **Strict Chronological Incident IDs**: Generated in pure Rust without external date crates using `YYYYMMDDTHHMMSSZ-<short_boot_id>` (plus a deterministic monotonic suffix if multiple incidents occur within the same UTC second), ensuring lexicographic sorting matches exact chronological order.
- **Oldest-First Eviction**: Whenever stored incident count exceeds `retention_max_incidents`, the oldest incident directories are removed atomically until `count <= retention_max_incidents`.
- **Atomic File Writes**: `report.json`, `last_boot_id`, `prev_boot_id`, `last_sel_record_id`, `provider_oc_baseline.json`, `kdump_ownership.json`, and salvaged raw files are written via `write_file_atomic` / `write_file_atomic_mode` (unique temporary file in the same directory -> `write_all` -> optional Unix mode e.g. `0644` -> `sync_all` -> atomic `rename`), rejecting any `..` path traversal or symlink target.
- **Stale `/var/crash` Kdump Anti-Reuse (`kdump_ownership.json` & Temporal Causality Filter, `v0.4.1+`)**:
  - On hosts where operators leave historical crash directories under `/var/crash/` across later reboots, naively re-ingesting old `vmcore-dmesg.txt` files would misclassify every subsequent unrelated reset as `P3 kernel_panic` or `kernel_software_fault`.
  - `hwbox collect` computes `boot_continuity` (`prev_boot_start_s`, `prev_boot_end_s`) **before** scanning `/var/crash` via `probe_kdump_entries_with_mtime` (regular non-symlink `vmcore-dmesg.txt` mtime with entry-directory mtime fallback, rejecting traversal names and symlinks), then filters every entry through 3 rules:
    1. **Cross-Boot Ownership Ledger (`<state_dir>/kdump_ownership.json`, `<= 16 KiB`, max `32` entries LRU, mode `0644`, non-symlink atomic write)**: Keyed by `<entry_name>:<mtime_s>`. If already owned by an earlier `boot_id` (`owner != current_boot_id`), the entry is rejected as stale (`already owned by earlier boot`). Same-boot `collect --force` (`owner == current_boot_id`) remains allowed.
    2. **Pre-Boot Start Guard**: If `mtime_s + 60 < prev_boot_start_s`, rejected as stale (`predates prev boot start`).
    3. **Pre-Boot End Guard**: If `mtime_s + 600 < prev_boot_end_s`, rejected as stale (`predates prev boot end by >10m`).
  - Stale entries are excluded full-chain (zero `raw_files`, zero `kdump_texts`, zero `pstore-vmcore-dmesg*`, zero `kdump-*` / `swfault-kdump_*` / `mca_faults`), recorded in `report.stale_kdump_ignored`, annotated in `verdict.conflicts` (informational, without `"P3"` tokens), and surfaced in `hwbox triage`, `hwbox analyze`, and `SUMMARY.txt`. Valid accepted entries are recorded under `current_boot_id` in `kdump_ownership.json` after `save_incident` succeeds.
- **Boot Idempotency, `same_boot_force` & Previous-Boot Ring Anchoring (`v0.3.2`–`v0.3.3`)**:
  - `hwbox collect` compares `/proc/sys/kernel/random/boot_id` against `<state_dir>/last_boot_id` and exits `0` immediately if the current boot has already been collected (unless `--force` is passed).
  - On same-boot `--force` re-collection, `store.rs` preserves the real prior distinct `prev_boot_id` (never overwriting it with `current_boot_id`) and sets `report.same_boot_force = true`.
  - Both `collect.rs` (`select_blackbox_frames_for_collect`) and `classifier.rs` (`select_relevant_frames`) apply a deterministic **3-tier previous-boot ring anchoring priority** whenever `boot_changed == true` OR `same_boot_force == true`:
    1. **Priority 1**: Anchor frames matching a known distinct `prev_boot_id` (`boot_id_hash(prev_boot_id)`), keeping strict zero-bleed isolation when `boot_changed == true` and `prev_boot_id` has 0 frames while the ring contains only `current_boot_id`.
    2. **Priority 2**: When `prev_boot_id` is absent or unmatched in `blackbox.ring` and the ring holds `>= 2` distinct boots, anchor the second-newest (historical) boot for classifier summaries (`blackbox_tail_summary`, `silent_reset_summary`) and `raw/blackbox_prev_tail.ring`.
    3. **Priority 3**: Only when the ring genuinely holds solely `current_boot_id`, return current-boot frames as snapshot reference (`anchored_to_prev_boot = false`) and NEVER pass current-boot tail timestamps as `prev_boot_tail_s` into `compute_boot_continuity`.
  - **Monotonic `boot_continuity` Invariant (`wtmp.rs`, `v0.3.3+`)**: `compute_boot_continuity` strictly enforces `prev_boot_end_s <= curr_boot_start_s`, rejecting any candidate `prev_boot_end_s > curr_boot_start_s` (`prev_boot_end_*`, `downtime_s`, and `prev_boot_uptime_s` set to `None`) so same-boot `--force` re-collections never produce negative or inverted downtime.
- **Bounded Raw Forensic Snapshots (`<= 512 KiB` Budget, `v0.3.2+`)**:
  - Unless `--no-raw-snapshots` is passed, `hwbox collect` writes up to 6 bounded snapshots under an independent `<= 512 KiB` total budget (accounted separately from existing `smbios_dmi.bin` / `acpi_bert_*.bin` captures so large firmware tables never crowd them out) and indexes them in `report.raw_snapshots`:
    1. `blackbox_prev_tail.ring` — up to 600 frames within the last 300s (`<= 153,600` B), valid 256B CRC32 ring format directly readable by `hwbox analyze --ring`.
    2. `prev_boot_journal_tail.log` — last 120 lines (`<= 64 KiB`, UTF-8 char-boundary safe).
    3. `prev_boot_kernel_err.log` — last 100 `warning..emerg` kernel lines (`<= 64 KiB`, UTF-8 safe).
    4. `curr_boot_kernel_head.log` — first 250 lines (`<= 64 KiB`) shared with the `boot0` `/dev/kmsg` / `journalctl -b 0 -k` AMD FCH probe.
    5. `wtmp_recent.json` — last 10 `wtmp` lifecycle records (`<= 32 KiB`), paired with `report.boot_continuity` (`prev_boot_uptime_s`, `downtime_s`, `consecutive_unclean_boots`).
    6. `hwmon_snapshot.txt` — pure read-only `sys/class/hwmon/hwmon*` snapshot (`<= 32 KiB`, zero subprocesses).
- **One-Click `hwbox triage` & Full-Scenario Zero-PSK `hwbox bundle` (`v0.3.2`–`v0.5.0`)**:
  - `hwbox triage` auto-collects if the current boot is uncollected (or `--refresh`/`--force`) and otherwise reads the latest incident with zero disk writes, rendering 6 high-density diagnostic blocks (Verdict & Conflicts, Boot Continuity, Hardware Reset & BMC with OOB `ipmi_si` hint when `/dev/ipmi0` is absent + `Userspace Crashes:` storm line in `v0.5.0+`, Pre-Death Blackbox Last 10s + optional `--frames`, Prev Boot Last Words with pure-Rust log spam folding `[xN repeated: ...]`, and zero-subprocess Doctor Warnings).
  - `hwbox bundle` creates deterministic (`mtime=0`, `uid=0`, `gid=0`) self-contained archives across three modes — single-incident (`[latest|<id>]` / `--incident <ID>`), multi-incident cross-boot (`--last <1..=10>` with `INDEX.txt`, `index.json` `BundleIndexV1`, unified cross-incident `RedactionContext`, and `incidents/<id>/*`), and strictly read-only live-host diagnostics (`--live` with `LIVE_SUMMARY.txt`, `live_report.json` `LiveSnapshotV1`, `<= 256 KiB` `raw/live_kernel_tail.log`, `raw/mcelog_tail.log`, `raw/blackbox_live_tail.ring`, zero writes to `incidents/`/`kdump_ownership.json`/`last_boot_id`) — all combinable with `--full-ring` (`<= 16 MiB` symlink-safe `raw/blackbox_full.ring` + `raw/blackbox_boots.txt`). Under **ALL** flags (including `--raw-id`), `hwbox bundle` enforces an **absolute zero-PSK guarantee**: it NEVER opens, reads, or embeds `remote_udp.psk_file` contents, recording only path and existence/permission metadata in `config_redacted.toml`.
- **One-Command Read-Only Health Dashboard (`hwbox check`, `v0.6.0+`)**:
  - Combines host identity/uptime, watch ring readiness + marker-skipping active provider resolution + adaptive `BlackboxTailSummary` (with automatic host `/proc/cmdline` `idle=poll` guard and latest `0..=20` ring frame table), latest stored incident summary, and `run_doctor_no_secret_read_with_options` into a single-screen 4-block dashboard.
  - Strictly read-only (zero writes to `state_dir`), **0 subprocesses by default** (`--test-providers` opts in to live drop-in execution), and **0 `open()`/`read()` syscalls on `remote_udp.psk_file`**.
  - Supports `--strict` automation gating (exit code `0` if `strict_ok == true`, else `2` when any Doctor check fails, `systemd_units` is warn/fail, or `blackbox.ring` is missing/empty/missing-wall-timestamp/stale `> 30 s`) and `--json` single-line `CheckReportV1` output (`schemas/check-report-v1.schema.json`) with 0-byte stderr.
- **One-Command Unified Single-Layer Support Capture (`hwbox grab`, `v0.6.0+`)**:
  - Reuses shared `pub(crate)` bounded readers, live capture, incident bundler, redaction context, common support entries, and deterministic tar.gz writer from `bundle.rs` with zero duplicated logic.
  - Configurable via backward-compatible `[bundle]` defaults in `/etc/hwbox/hwbox.toml` (`default_last = 3`, `default_full_ring = true`, `default_redact = true`, `default_output_dir = "/tmp"`).
  - Applies smart auto-collect (collecting once only when prior state or crash artifacts exist and the current boot is uncollected, while brand-new nodes smoothly produce `incident_count = 0`; `--no-collect` guarantees zero writes to `state_dir`) and embeds a **flat single-layer `.tar.gz`** (`hwbox-grab-<YYYYMMDDTHHMMSSZ>/`, zero nested `.tar.gz`) containing 5-section `GRAB_SUMMARY.txt`, `manifest.json` (`GrabManifestV1`, `schemas/grab-manifest-v1.schema.json`), shared `doctor.json`/`api_status.json`/`config_redacted.toml`/`providers_redacted/*.toml`, `live/*`, `incidents/<id>/*`, optional `raw/blackbox_full.ring` + `raw/blackbox_boots.txt`, and pure Safe Rust `raw/boot_history.txt` (reading `var/log/wtmp` via `O_NOFOLLOW` `<= 4 MiB` with zero subprocesses and `--redact` `ut_host` scrubbing).
  - Enforces symlink `-o` rejection, Unix `0600` file permissions when `--raw-id` is selected, compact terminal diagnostic summary (or `--quiet` / `--json` `GrabResultV1`), and the same **absolute zero-PSK-read guarantee** as `hwbox bundle`.

---

## 7. Cross-Subsystem Correlation & P0–P4 Classifier

1. **Cross-Subsystem Correlation (`timeline::build_correlations`)**:
   - Groups `FaultEvent` records sharing a `CorrelationKey` (`pcie_bdf`, `smbios_handle`, `dimm_locator`, `cpu_socket`, `boot_id`).
   - Resolves `DimmLocator <-> SmbiosHandle` using parsed SMBIOS Type 17 tables so an ACPI CPER memory error (referencing an SMBIOS handle) and a Linux EDAC error (referencing a DIMM label) merge into a single `CorrelationGroup`.
   - **Deep UEFI 2.10 CPER Decoding (`cper.rs`, v0.3.0+)**: Decodes ACPI BERT / ERST CPER payloads strictly per UEFI 2.10 / Linux `include/linux/cper.h` packed layouts with zero `unwrap()` on untrusted input:
     - **IA32/X64 Processor Error (`DC3EA0B0`)**: All 4 Error Type GUIDs (Cache Check, TLB Check, Bus Check, MS Check) with exact Table N.5–N.8 `check_info` fields (transaction type, operation, level, `PCC`, `UC`, `PreciseIP`, `RestartableIP`, `Overflow`, Bus timeout/participation/address-space), CPUID family/model/stepping signature, target/requestor/responder/IP fields, and bounded Processor Context Info blocks.
     - **Platform Memory 1 (`A5BC1114`, 80B)** & **Platform Memory 2 (`61EC04FC`, 96B)**: All 16 UEFI `memory_error_type` names plus `card_handle` / `module_handle` SMBIOS Type 17 DIMM cross-mapping (`dimm_locator`, manufacturer, part number, `serial_number`, `smbios_dimm`).
     - **PCIe Error (`D995E954`, 208B)**: Packed `segment@33..35`, `bus@35`, and full 96-byte AER uncorrectable/correctable status register bit decoding.
   - **Multi-Vendor Server Motherboard OEM SEL Dictionary (`ipmi_sel.rs`, v0.3.0+)**:
     - Maps IANA Private Enterprise Numbers (PENs) for **Supermicro (`10876`)**, **Dell (`674`)**, **HPE (`11` / `47196`)**, **Intel (`343`)**, **Lenovo (`19046` / `20301`)**, **ASUSTeK (`2623`)**, and **OpenBMC (`49871`)**.
     - Decodes both **Path A** (Type `0x02` standard/OEM sensors, including Supermicro Memory `0x0C` DIMM slot extraction such as `CPU1 DIMMA2` attached as `CorrelationKey::DimmLocator`) and **Path B** (Type `0xC0..=0xDF` timestamped and Type `0xE0..=0xFF` non-timestamped OEM records).
     - Enforces a strict **zero-false-positive fallback**: any unknown IANA PEN or unrecognized OEM byte pattern returns `IPMI_SEL_OEM_RAW` (`Severity::Info`) and NEVER triggers P1–P3 verdicts.
     - Confirmed OEM fault codes (`IPMI_SEL_OEM_THERMAL_TRIP`, `IPMI_SEL_OEM_VRM_FAULT`, `IPMI_SEL_OEM_PSU_FAIL`, `IPMI_SEL_OEM_AC_LOST`, `IPMI_SEL_OEM_MEM_UE`, `IPMI_SEL_OEM_PCIE_FATAL`, `IPMI_SEL_OEM_CPU_IERR`, `IPMI_SEL_OEM_WATCHDOG_ASR`) and deep CPER fatal/uncorrected codes route directly into P1/P2/P3 classification, while corrected CPER and `IPMI_SEL_OEM_RAW` never trigger P0–P3.
2. **P0–P4 Priority Evaluation (`classifier::classify_incident_with_journal_tail`, `v0.3.2+`)**:
   - Evaluates boot incidents deterministically across `P0` -> `P1` -> `P2` -> `P3` -> `P4`, with two field-calibrated precedence refinements in `v0.3.2+`:
     - **P1/P2 Hardware Faults Override `P0 remote_bmc_reset`**: `P0` is split into `p0_graceful` vs `p0_bmc_reset` (`IPMI_RESTART_CHASSIS_CONTROL`, `IPMI_RESTART_PEF_RESET`, `IPMI_RESTART_PEF_POWER_CYCLE`). When confirmed `P1` or `P2` hardware faults (`CATERR`/`MCE`/`CPER`/`EDAC UE`/thermal/PSU) exist alongside `p0_bmc_reset` (e.g. an operator resetting a hung machine via BMC after a fatal `CATERR`), the `P1`/`P2` hardware fault wins, `p0_bmc_reset` moves to `secondary_evidence_ids`, `verdict.recovered_via` is set to `"remote_bmc_reset"`, and `" (recovered via remote_bmc_reset)"` is appended to `verdict.summary`.
     - **Untimestamped Latched `IPMI_CHASSIS_AC_FAILED` Disambiguation**: When a timestamped `P2` hardware fault (`CATERR`/`MCE`/`CPER`/`EDAC UE`) exists and the ONLY `P1` evidence is untimestamped latched `IPMI_CHASSIS_AC_FAILED` (with no timestamped AC-lost SEL or other `P1` fault), `P2` wins and `ipmi-chassis-ac-failed` is demoted to `secondary_evidence_ids` + `verdict.conflicts`.
   - **Journald PID 1 & Terminal Activity Window (`v0.3.2+`)**: `kmsg.rs` rejects non-PID-1 `systemd[<pid!=1>]:` and `user@<uid>.service` shutdown lines from emitting `OS_JOURNAL_SHUTDOWN`. `classify_incident_with_journal_tail` computes `last_activity_ts = max(prev_boot_blackbox_tail_wall_s, last_journal_ts_s)` and rejects any `OS_JOURNAL_SHUTDOWN` older than `last_activity_ts` by `> 60s` or followed by same-boot blackbox telemetry `> 15s`, recording `"stale_journal_shutdown_superseded_by_subsequent_activity"` in `verdict.conflicts`.
   - Records `verdict.conflicts` whenever a non-winning priority tier also produced strong evidence (for example, a `P0` graceful shutdown coinciding with a `P2` fatal PCIe/MCE error during shutdown).
   - Populates universal `blackbox_tail_summary` across **ALL** priorities (`P0`–`P4`) whenever target-boot blackbox frames exist (tracking `throttle_reported` from `PRESENCE_THROTTLE` and explicit `missing_metrics` so unreported sensors are never confused with zero throttling), alongside `SilentResetSummary` (10s peaks, 3s deltas, 5m soft-error precursors).
   - Excludes informational static baselines (`PCIE_LINK_WIDTH_STATIC_MISMATCH`, `BLOCK_IOERR_CNT` with `mode = "static_baseline"`, `CODE_CHIPSET_AMD_S5_RESET_INFO`, and counter-reset `Info` notices) from both `verdict.secondary_evidence_ids` and `precursor_soft_errors_5m` while keeping them intact in `report.events`.
3. **Three-Layer Defense Against `systemctl restart` P0 False Positives (v0.1.2+)**:
   Restarting `hwbox-watch.service` (or running `systemctl stop` / manual `Ctrl+C`) sends `SIGTERM`/`SIGINT` to the watcher process while the host stays up. Without host-shutdown disambiguation, a subsequent hard reset could be misclassified as `P0 graceful_shutdown`. `hwbox` prevents this with three independent layers:
   - **Layer 1 — `HWBOX_MARKER_SERVICE_STOP = 7` + `is_host_shutting_down()` Probe**: When `hwbox watch` receives `SIGINT`/`SIGTERM`, `pstore_kdump::is_host_shutting_down(sysfs)` checks (a) `HWBOX_HOST_SHUTTING_DOWN` override (`"1"`/`"0"` for deterministic testing), (b) `/run/systemd/shutdown/scheduled`, (c) shutdown keywords (`shutdown`, `going down`, `poweroff`, `reboot`, `halt`) in `/run/nologin`, and (d) live `systemctl is-system-running` (`== "stopping"`, 300 ms bounded timeout). Only a confirmed host shutdown writes `MARKER_SHUTDOWN_SIGNAL` (`2`, `"host-shutdown"`); routine service stops write `MARKER_SERVICE_STOP` (`7`, `"service-stop"`), which is ignored by P0 classification and never pollutes `verdict.conflicts`.
   - **Layer 2 — Strict Cross-`boot_id` Blackbox Ring Filtering & Previous-Boot Anchoring (`v0.1.2`–`v0.3.3`)**: Both `collect.rs` (`select_blackbox_frames_for_collect`) and `classifier.rs` (`select_relevant_frames`) partition `blackbox.ring` strictly by `boot_id_hash`. On `boot_changed == true` with known `prev_boot_id`, ONLY frames matching `boot_id_hash(prev_boot_id)` are evaluated — never falling back to `current_boot_id` frames even when the previous boot had zero frames. On same-boot `BootCollect` (`--force`), selection anchors the previous boot via the 3-tier priority above (distinct `prev_boot_id` match -> second-newest boot in a multi-boot ring -> current-boot snapshot only when no historical boot exists), while `RuntimeFault` strictly evaluates `boot_id_hash(current_boot_id)`.
   - **Layer 3 — Terminal Shutdown Validation & Unified Tail-Window Slicing (`classifier.rs`, `v0.1.3+`)**:
     - Selected blackbox frames are ordered strictly by `(seq, mono_ns)` so the newest `seq` frame is always the tail anchor — even on historical ring buffers written across pre-v0.1.3 service restarts where `mono_ns` dropped.
     - A single unified slicer, `slice_tail_window(frames, window_ns)`, drives all three tail checks (**P4** 10s/3s/5m `SilentResetSummary`, **P1** last-10s thermal/power protection, and **P0** 10s terminal shutdown validation):
       - **Primary Time Axis (`anchor.wall_ns > 0`)**: Walks backward from the highest-`seq` anchor, tolerating up to `2s` (`WALL_CLOCK_SKEW_TOLERANCE_NS`) of NTP backward skew without underflow, skipping `wall_ns <= 0` or wild future (`> +2s`) frames, and breaking immediately once `anchor.wall_ns - f.wall_ns > window_ns`.
       - **Fallback Time Axis (`anchor.wall_ns <= 0`)**: Walks backward from `anchor` and breaks **immediately** on any `mono_ns` reset discontinuity (`f.mono_ns > prev_mono`), preventing pre-restart high-`mono_ns` frames from leaking into the post-restart tail window.
     - For `is_shutdown_marker_superseded`, any historical or external `MARKER_SHUTDOWN_SIGNAL` (`2`) / `MARKER_PREPARE_FOR_SHUTDOWN` (`3`) frame is marked **superseded (stale)** if a subsequent same-`boot_id_hash` frame is `MARKER_WATCH_START`, advances `wall_ns` or non-decreasing `mono_ns` by `> 1s`, or (across a `mono_ns` service-restart reset where `later.mono_ns < marker.mono_ns`) accumulates `>= 2` post-reset telemetry frames or `> 1s` of post-reset monotonic progress. Superseded markers are excluded from `P0`, recorded in `verdict.conflicts` as `"stale_shutdown_marker_superseded_by_subsequent_activity"`, and allow genuine `P1`–`P4` hardware or silent-reset verdicts to surface accurately.

---

## 8. Four-Way Fault Attribution Engine, Field-Hardened SDC Heuristics & Cross-Boot Signals (v0.4.0–v0.5.0)

Beyond determining *what* rebooted a server (`P0`–`P4` `Verdict`), `v0.4.0` introduces a deterministic **4-way fault attribution engine** (`software_kernel` vs `hardware_oc_suspected` vs `hardware_stock_defect` vs `external_ops`, plus `indeterminate`) built from six orthogonal evidence modules without adding any external dependencies or `unsafe` blocks, further field-hardened in `v0.4.1` and `v0.5.0`:

1. **Kernel Software Fault Parser, EL7 `IP:`/`RIP:`, 2-Tier Module Blame, Core Pointer/GPF/Invalid-Opcode SDC & Userspace Crash Storm (`software_fault.rs`, `classifier.rs`)**:
   - Pure-Rust line-level state machine scanning previous-boot kernel error logs, `journald`, salvaged `pstore`, and causally valid `kdump` (`vmcore-dmesg.txt`) for 7 software fault kinds (`soft_lockup`, `hard_lockup`, `rcu_stall`, `hung_task`, `kernel_oops_bug`, `oom_killer`, `sysrq_reset`; deduplicated, max `16` records), with a `120`-line lookahead window (`LOOKAHEAD_LINES = 120`, stopping cleanly and deduplicating trailing `Kernel panic - not syncing: Fatal exception` tails and `BUG()`-adjacent `invalid opcode: 0000` lines inside the same Oops window).
   - **EL7 / Modern Symbol Extraction & Strict 2-Tier `culprit_module` (`v0.4.1+`)**: Parses both `RIP:` and fallback `IP:` lines (stripping optional segment selectors such as `0010:` and skipping `[<hex>]` address-bracket tokens). Resolves `culprit_module` strictly from (1) trailing `[module_name]` on the `RIP:`/`IP:` line or (2) the first valid `[module_name]` on a `Call Trace:` frame (up to 40 lines, stripping taint suffixes `(OE)`/`(T)` and rejecting addresses/timestamps) — **never** falling back to `Modules linked in:`. Pure core-kernel crashes leave `culprit_module = None` and render explicitly as `module=core_kernel`.
   - **Core Kernel Pointer, Non-Canonical GPF & Isolated Invalid-Opcode SDC Heuristics (`v0.4.1`–`v0.5.0`)**: Extracts 64-bit `CR2`, `RSP`, `task.ti`, and general-purpose registers (`RAX`..`R15`) inside the Oops window (`cr2_hex`, `rsp_hex` formatted as `0x{:016x}`). On pure core-kernel `kernel_oops_bug` records (`culprit_module == None`) while strictly excluding NULL-pointer dereferences (`cr2 < 0x0000_0000_0001_0000`), detects four silent data corruption (SDC) signatures:
     - `upper_32bit_zeroed_stack_ptr` (`v0.4.1+`): canonical high-half stack `rsp >= 0xffff_8000_0000_0000` with `(cr2 >> 32) == 0` and lower 32 bits within `0x10000` of `rsp` or `task_ti`.
     - `single_bit_flip_kernel_ptr` (`v0.4.1+`): `(cr2 ^ rsp).count_ones() == 1`, or a non-canonical address whose upper 16-bit tag differs from `0xffff` by 1 bit while lower 48 bits lie within `0x10000` of `rsp`.
     - `non_canonical_gpf_core_kernel` (`v0.5.0+`): kernel-mode `general protection fault:` (strictly excluding userspace `traps: <comm>[<pid>] general protection fault`) where `CR2` or any `RAX`..`R15` GPR holds a non-canonical address (`0x0000_7fff_ffff_ffff < v < 0xffff_8000_0000_0000`) or upper-32-bit zeroed stack pointer (works even when `CR2` is absent on x86 GPF).
     - `invalid_opcode_core_kernel` (`v0.5.0+`): isolated kernel-mode `invalid opcode: 0000` (strictly excluding userspace `trap invalid opcode`) with a **critical `±10`-line anti-FP guard** rejecting intentional `BUG()`/`WARN_ON()` `UD2` assertions whenever `"kernel bug at "`, `"bug: "`, `"warning: cpu:"`, or `"------------[ cut here ]------------"` appears within `±10` lines.
     - Matching records set `suspected_hw_corruption = true` and `hw_corruption_reason`, surface `[SUSPECTED_HW_SDC: <reason>]` in `triage`/`analyze`, and propagate into `attribution.rs` so hardware Vmin/SDC instability is never misattributed as `software_kernel (high)`.
   - **Userspace Crash Storm Parser (`parse_userspace_crashes` / `parse_userspace_crashes_multi`, `v0.5.0+`)**: Scans kernel-emitted `SIGSEGV` (`segfault at ...`), `SIGILL` (`trap invalid opcode` / `unhandled signal 4`), and `SIGBUS` (`unhandled signal 7` / `trap bus error`) lines across overlapping log sources (deduplicating identical lines across sources while preserving within-source repeats) into optional `IncidentReport.userspace_crashes` (`UserspaceCrashSummary`, up to 16 distinct binaries, up to 8 sanitized `<= 200 B` samples). Excludes NULL dereferences (`addr < 0x10000`) from `pointer_anomaly_count` and triggers `suspected_hw_storm = true` strictly when: (1) `distinct_binaries >= 2 && total_crashes >= 2` (`multi_binary_crash_storm`), (2) `sigill_count >= 2` (`repeated_invalid_opcode`), or (3) `total_crashes >= 3 && pointer_anomaly_count >= 1` (`repeated_crash_with_pointer_anomaly`). Single-binary NULL-deref crash loops never trigger a false hardware storm.
   - Fatal lockups/stalls/hung tasks classify as **`P3 kernel_software_fault`** (alongside `P3 kernel_panic`), overriding `P0 remote_bmc_reset` when an operator reset a software-locked host (`verdict.recovered_via = "remote_bmc_reset"`), while confirmed P1/P2 hardware faults still take precedence. `sysrq_reset` routes to `P0 graceful_shutdown`; `oom_killer` emits `Warning` only and never overrides hardware verdicts.
2. **5-Domain MCA Fault Classification (`mca.rs`, `pstore_kdump::read_mcelog_tail`)**:
   - Classifies MCE/MCA records extracted from kernel logs, bounded `<= 64 KiB` non-symlink `/var/log/mcelog` tails, and UEFI CPER events into 5 architectural domains: `memory_channel`, `pcie_io_peripheral`, `power_thermal`, `core_cache_interconnect`, and `unknown` (deduplicated, max `32` records).
3. **OC / Undervolt Posture, Partial Stock Baseline & Cross-Boot `provider_oc_baseline.json` Sidecar (`oc_posture.rs`, `oc_baseline.rs`, `smbios.rs`)**:
   - Combines SMBIOS Type 4 processor speeds, Type 17 rated vs configured DIMM speeds (including SMBIOS 3.2+ extended speed words at offsets `0x54`/`0x58`), RAPL `PL1`/`PL2`/`spec_tdp_w` baselines, blackbox peak power/frequency, and optional drop-in `exec-json` OC metadata (`oc_active`, `vcore_offset_mv`, `co_profile`, `bclk_mhz`, `fclk_mhz`, `ppt_limit_w`).
   - **Partial Stock Baseline (`OcPosture.power_baseline_observed`, `v0.4.1+`)**: Sets `power_baseline_observed = Some(true)` only when at least one power/OC telemetry source (`spec_tdp_w`, `pl1_w`, `peak_observed_pkg_w`, or `provider_meta`) was actually observed. When `status == stock` with `power_baseline_observed == Some(false)` (common on older EL7 kernels lacking RAPL sysfs), `signals` records `"partial_baseline_no_power_telemetry"` and attribution applies softer partial-stock weights (`-10 / +10` instead of full-stock `-30 / +25`).
   - **Frozen 256B ABI**: Cross-boot drop-in OC metadata is persisted atomically in `<state_dir>/provider_oc_baseline.json` (`<= 16 KiB`, max `4` boots keyed by 16-hex `boot_id_hash`, `0644` on Unix, rejecting symlinks) rather than changing `IngestFrameV1`.
   - **Zero Turbo/PBO False Positives**: Normal boost clocks (`peak_observed_freq_mhz > base_freq_mhz`) NEVER trigger `overclocked` on their own.
4. **Adaptive Slope Window, `/proc/cmdline` Low-Latency Guard, Load Waveforms & Clean `SIGTERM` Stop (`pstore_kdump.rs`, `classifier.rs`, `dropin_exec.rs`, `telemetry/mod.rs`, `watch.rs`)**:
   - **Adaptive Slope Window (`slope_window_s`)**: Computes `clamp(ceil(2 * median_interval_ms / 1000), 3, 10)` seconds from non-marker telemetry frames so slower `exec-json` providers (`1.5–4 s` cadence) still yield valid `delta_pkg_power_w` / `delta_cpu_busy_pct` slopes instead of `null`.
   - **Low-Latency Kernel Boot Parameter Probe (`/proc/cmdline`, `<= 8 KiB`, `v0.4.1+`)**: Pure Safe Rust `probe_kernel_cmdline` reads `/proc/cmdline` (bounded to `MAX_CMDLINE_BYTES = 8192`, non-symlink) and detects `idle=poll`, `mce=ignore_ce`, `nmi_watchdog=0`, `nosoftlockup`, and `noht` into optional `report.kernel_cmdline_flags` (omitted when none are present) and zero-subprocess `hwbox doctor` (`kernel_cmdline` check: `info` with per-flag diagnostic impact when set, `ok` otherwise).
   - **Load Waveform Fingerprinting (`load_waveform`) & `idle=poll` Guard**: Classifies the pre-crash blackbox tail deterministically in priority order: `thermal_saturation` (`cpu_temp >= tjmax - 1.0°C` or `PROCHOT`/`THERMAL` flag) -> `transient_load_drop` (`delta_cpu_busy <= -30%` or `delta_pkg_power <= -80 W`) -> `steady_high_load` (mean `cpu_busy >= 90%`, **suppressed to `normal` by `classify_load_waveform_with_idle_poll` when `idle=poll` is active and `pkg_power_w` is absent**) -> `low_load` (max `cpu_busy < 20%`) -> `normal`.
   - **Interruptible `SIGTERM` Clean Stop**: `execute_dropin_interruptible` and `sample_into_frame_interruptible` abort immediately when shutdown is signaled, preventing `hwbox watch` from falling through to a spurious `native`/`fallback` frame before writing `MARKER_SERVICE_STOP` (or `MARKER_SHUTDOWN_SIGNAL` during genuine host shutdown).
5. **Hardware Health Exclusion Checklist (`HardwareHealthSummary`) & Bounded Cross-Boot History Pattern (`history.rs`)**:
   - Summarizes peripheral health (`ecc`, `nvme`, `pcie_aer`, `psu`, `thermal_margin_c`) so clean peripherals differentiate core/OC instability from localized physical defects, with `pcie_aer` aligned to `doctor` via `has_acpi_hest` + `pcie_aer_sysfs_devices` (`HealthState::FirmwareFirst` when HEST exists and `pcie_aer_sysfs_devices == 0`).
   - `scan_history_pattern` inspects at most `10` stored incidents (`<= 256 KiB` regular non-symlink `report.json`, zero writes), deduplicating by crash boot key so same-boot `--force` re-collections never inflate counts, and identifies `pinned_hardware_target` (same DIMM/BDF/NVMe/core recurring `>= 2` times), `random_core_or_mixed_oc_pattern`, and `recurring_software_module`.
6. **Deterministic Integer Attribution Scoring (`attribution.rs`)**:
   - Evaluates additive/subtractive evidence weights across the 4 attribution classes, clamps each class score to `>= 0`, and selects `primary = top_class` only when **`top_score >= 40 && (top_score - second_score) >= 15`** (otherwise `indeterminate` with `low` confidence).
   - **v0.4.1–v0.5.0 Field-Hardened Adjustments**: When all fatal software faults carry `suspected_hw_corruption == true` (pure core-kernel SDC signature without P1/P2 hardware faults), replaces `+70 sw_fatal_without_hw` with balanced split weights (`+25 sw_oops_with_suspected_sdc`, `+25 oc_suspected_sdc_pointer_corruption`, `+20 stock_suspected_sdc_pointer_corruption`) while enabling OC/stock posture and waveform corroboration. When `userspace_crashes.suspected_hw_storm == true` and no peripheral/thermal defect exists (`v0.5.0+`), adds `+20 oc_userspace_crash_storm` and `+15 stock_userspace_crash_storm` without overriding P1/P2/P3 verdicts. When `oc_posture` is partial stock (`power_baseline_observed == Some(false)`), softens stock weights to `-10 oc_contradicted_by_partial_stock_posture` / `+10 stock_hw_fault_at_partial_stock`.
   - Confidence tiers for non-indeterminate attributions: **`high`** (`top >= 70 && margin >= 30`), **`medium`** (`top >= 50 && margin >= 20`), **`low`** (otherwise). Evidence entries are sorted by `|delta|` descending and surfaced in `report.json`, `hwbox triage`, `hwbox analyze`, `SUMMARY.txt`, and optional `latest_attribution` in `hwbox api status --api 1`.

---

## 9. Cross-Distro Packaging, EL7 Systemd 219 Clean Hardening & 8-Distro Container Smoke Matrix (v0.3.0–v0.6.0)

To guarantee that a single release builds, installs, and runs cleanly without unit parse warnings from CentOS 7.9 (systemd 219) through Rocky Linux 10 and Debian 12 through Ubuntu 26.04 without glibc or compressor incompatibilities:

- **Static `x86_64-unknown-linux-musl` ELF64 binary**: Zero runtime glibc version dependency.
- **EL7 `systemd 219` Clean Base Units + Version-Conditional Hardening Drop-ins + `85-hwbox.preset` (`v0.5.0+`)**:
  - Main units (`deploy/hwbox-{watch,collect,receiver}.service`) contain strictly universal `systemd 219–256` directives (`ProtectSystem=full`, `ProtectHome=true`, `PrivateTmp=true`, `NoNewPrivileges=true`, `CPUQuota=5%`, `RuntimeDirectory=hwbox`, `PrivateDevices=true`, `CapabilityBoundingSet=`, `RestrictAddressFamilies=AF_INET AF_INET6`) with zero `systemd > 219` directives.
  - Hardening templates under `/usr/share/hwbox/systemd/` (`*.hardening.conf` for `systemd >= 235` with `MemoryMax`, `ProtectSystem=strict`, `StateDirectory`, `ReadWritePaths`, `LockPersonality`, `AmbientCapabilities`, `RuntimeDirectoryPreserve`; `*.el7.conf` for `systemd < 235` with `MemoryLimit`) are deployed conditionally by post-install scriptlets / `install.sh` into `/etc/systemd/system/hwbox-*.service.d/10-hwbox-hardening.conf`.
  - `/usr/lib/systemd/system-preset/85-hwbox.preset` (`enable hwbox-watch.service`, `enable hwbox-collect.service`, `disable hwbox-receiver.service`) enables both core services on **fresh installs only** (upgrades never modify enabled/running state); clean uninstall removes strictly the managed `10-hwbox-hardening.conf` files and empty `.service.d` directories without ever touching user custom overrides. Zero-subprocess `hwbox doctor` verifies unit enablement via its `systemd_units` check (`info` when absent, `ok` when both enabled, `warn` with remediation hint if either is disabled).
- **RPM (`deploy/packaging/hwbox.spec`)**: Enforces `%define _binary_payload w2.xzdio` and `%define _source_payload w2.xzdio` (avoiding `rpmlib(PayloadIsZstd)` incompatibilities on CentOS 7.9 RPM 4.11), `AutoReqProv: no`, `Requires: /bin/sh`, container-safe systemd scriptlets guarded by `[ -d /run/systemd/system ]`, and bilingual documentation (`README.md` + `README.zh-CN.md`).
- **DEB (`deploy/packaging/debian/rules`, CI `dpkg-deb`)**: Enforces `-Zxz` (`dh_builddeb -- -Zxz` / `dpkg-deb -Zxz`) for compatibility across Debian 12 and Ubuntu 22.04–26.04 without zstd-only dpkg requirements, installing `/usr/share/hwbox/systemd/*.conf`, `/usr/lib/systemd/system-preset/85-hwbox.preset`, and both `README.md` and `README.zh-CN.md` into `/usr/share/doc/hwbox/`.
- **Automated 8-Distro CI Smoke Matrix (`.github/workflows/ci.yml` + `tests/distro_smoke.sh`)**: Every push, PR, and tag installs the built `.rpm` or `.deb` inside real containers for CentOS 7.9, Rocky Linux 8, Rocky Linux 9, Rocky Linux 10, Debian 12, Ubuntu 22.04, Ubuntu 24.04, and Ubuntu 26.04, verifying binary version, `/etc/hwbox/providers.d` mode `755`, all 3 systemd unit files, all 5 hardening drop-in templates + `85-hwbox.preset`, fresh-state `hwbox check --json` (exit `0`, 0-byte stderr, 1-line JSON) and `hwbox grab --no-collect --quiet` (single-layer archive containing `GRAB_SUMMARY.txt` + `manifest.json` with zero nested `.tar.gz`), offline `doctor`/`collect`/`analyze`/`triage --help`/`api status` (0 stderr, single-line JSON), idempotent upgrade, and clean uninstall (including zero leftover `10-hwbox-hardening.conf` drop-ins).
