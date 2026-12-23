# hwbox

**Read-only Linux hardware fault blackbox, pre-crash flight recorder, and unexpected-reboot root-cause analyzer.**

English | [简体中文](README.zh-CN.md)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Version: 0.9.1](https://img.shields.io/badge/Version-0.9.1-brightgreen.svg)](CHANGELOG.md)

`hwbox` is a single static Rust binary for Linux servers and workstations. It runs continuously with minimal overhead to record pre-crash power, thermal, clock, voltage, and throttle telemetry into a fixed-size local ring buffer (and optional remote authenticated UDP mirrors), automatically harvests multi-source firmware and kernel evidence on the next boot, classifies why a machine rebooted across a deterministic **P0–P4** hierarchy, provides **`hwbox api diagnostics --api 1`** for non-failing pre-install historical fault forensics (`--history`), and gives operators one-command onboarding: an interactive wizard (**`hwbox`** / **`hwbox menu`**), **`hwbox check`** (instant read-only health check), and **`hwbox grab`** (aliases **`pack`**, **`log`** — unified single-layer `.tar.gz` or `.zip` support bundle).

## 30-Second Quick Start

```bash
# Interactive wizard menu (TTY only; non-TTY prints compact help and exits 0)
sudo hwbox

# Full diagnostic bundle (18 collectors, history on by default, 16M cap, redacted)
sudo hwbox grab

# Fast Windows-friendly ZIP archive (skips 6 slow/external collectors; also: `hwbox pack` / `hwbox log`)
sudo hwbox grab --fast --format zip

# English visual/AI report (REPORT.html, DIAGNOSIS.md, telemetry_tail.csv) with network IP/MAC redaction
sudo hwbox grab --lang en --redact-net

# Instant read-only node health check (0 subprocesses by default)
sudo hwbox check
```

> Run `hwbox --help` for the compact daily reference or `hwbox --help-all` (`hwbox help --all`) for all daemon, forensic, and `api` commands.

---

## Table of Contents

1. [Overview & Design Guarantees](#1-overview--design-guarantees)
2. [Architecture & P0–P4 Verdict Hierarchy](#2-architecture--p0p4-verdict-hierarchy)
3. [Installation](#3-installation)
4. [Quick Start (3-Minute Onboarding)](#4-quick-start-3-minute-onboarding)
5. [Complete Command Manual](#5-complete-command-manual)
6. [Telemetry Provider Chain & Custom `exec-json` Drop-in Guide](#6-telemetry-provider-chain--custom-exec-json-drop-in-guide)
7. [Remote UDP Mirroring & Central Receiver (`hwbox-receiver.service`)](#7-remote-udp-mirroring--central-receiver-hwbox-receiverservice)
8. [Troubleshooting & FAQ](#8-troubleshooting--faq)
9. [Development, Testing & License](#9-development-testing--license)

---

## 1. Overview & Design Guarantees

When a Linux server suddenly resets under load, critical clues are scattered across ACPI BERT/CPER tables, `pstore`, BMC IPMI SEL, EDAC/PCIe AER counters, NVMe SMART logs, chipset reset status registers, `watchdog`, `wtmp`, and the previous boot's `journald` tail—while the last few seconds of telemetry before a PSU OCP trip or thermal shutdown are often lost forever. `hwbox` unifies all of them into one forensic timeline:

- **Pre-crash flight recorder (`hwbox watch`)**: Writes fixed-size 256-byte IEEE 802.3 CRC-32 (`0xEDB88320`) verified frames (`IngestFrameV1`) into a pre-allocated ring file (`/var/lib/hwbox/blackbox.ring`, default `8 MiB` = 32,768 frames, ~9.1 hours at 1 Hz) with zero unbounded log growth, plus optional HMAC-SHA256 authenticated remote UDP mirroring (`364 B` `HwboxUdpPacketV1`) that survives instantaneous PSU/VRM trips.
- **Early-boot forensic collector (`hwbox collect`)**: Runs once per boot (`hwbox-collect.service`), correlates firmware/kernel/BMC evidence against the previous boot's blackbox tail, and stores an immutable JSON incident report (`report.json`) plus bounded raw evidence snapshots (`<= 512 KiB` total per incident) under `/var/lib/hwbox/incidents/`.
- **Stress-test & pre-install historical fault forensics (`hwbox api diagnostics` & `hwbox api grab`, `v0.7.0–v0.8.0`)**: Single non-failing (exit code `0` even on partial collector degradation) JSON API reporting accurate host memory/disk resources (`/proc/meminfo` + `libc::statvfs`), an **18-collector** 6-state capability/health map (adding read-only AMD `amdgpu` RAS/sysfs with BMC integrated VGA filtering alongside NVIDIA GPU, EDAC, PCIe AER, ACPI BERT, BMC SEL, `journald`, rotated `.gz` syslog, pure Safe Rust SQLite 3 + WAL `rasdaemon`, `mcelog`, `pstore`, `kdump`, and NVMe/SATA/SAS SMART), plus v0.8.0 exact RFC3339 UTC windows (`--since-utc`/`--until-utc`), targeted fast collector groups (`--collectors`), incremental baseline deltas (`--since-baseline`), bounded batch context (`--context-json`/`--correlation-id`), native archive byte budgets (`--max-archive-bytes`), brand-neutral roots (`--neutral-root`), and Unix process-group D-state timeout isolation (`collector_status=timeout_isolated`) — see [docs/INTEGRATION-CONTRACT-0.8.0.md](docs/INTEGRATION-CONTRACT-0.8.0.md).
- **One-command health check & unified capture (`hwbox check` & `hwbox grab`, `v0.6.0+`)**: Verify host readiness, active watch ring telemetry, and latest incident status in one strictly read-only, zero-subprocess command (`hwbox check [--history] [--strict --json]`), or capture a flat single-layer redacted support bundle (`hwbox grab`) containing live diagnostics, recent incidents, full blackbox ring, and pure-Rust `wtmp` boot history with zero nested `.tar.gz` archives.
- **Deep post-crash workflow (`hwbox triage` & `hwbox bundle`)**: Immediately summarizes the verdict, boot continuity, hardware reset status, pre-death blackbox metrics, and previous-boot kernel/journal tail, and exports targeted single-incident, multi-incident (`--last`), or live-only (`--live`) `.tar.gz` archives.

### Permanent Safety & Operational Guarantees

| Guarantee | Specification |
| :--- | :--- |
| **Strict Read-Only Hardware Access** | Zero `/dev/mem` and zero `/dev/port` access anywhere in the codebase. Compatible with Kernel Lockdown (`[integrity]` and `[confidentiality]`) and Secure Boot. |
| **Safe IPMI & NVMe Probing** | `/dev/ipmi0` disables unsolicited event queuing (`IPMICTL_SET_GETS_EVENTS_CMD(0)`) and sends only 6 read-only commands (`2 s` per command, `15 s` total session deadline). NVMe opens `/dev/nvme*` with `O_RDONLY \| O_CLOEXEC` and sets `RAE=1` (bit 15 of CDW10) so SMART/Error Log alerts are never cleared. |
| **Memory-Safety Boundary** | `#![forbid(unsafe_code)]` enforced on `hwbox-proto`, `hwbox-decode`, `hwbox-cli`, and `examples/`. Only `hwbox-os` contains audited OS/ioctl `unsafe` wrappers (`0` `transmute`, `0` inline `asm!`). |
| **Zero Heavy Runtime Dependencies** | Single statically linked `x86_64-unknown-linux-musl` ELF64 binary (`lto = "fat"`, `panic = "abort"`). No async runtime (`tokio`/`async-std`), no `libsqlite3`/`rusqlite` C SQLite dependency (uses a pure Safe Rust read-only SQLite 3 + WAL reader), and no shared library (`glibc`) dependencies. |
| **Bounded Resource Footprint** | Base units (`hwbox-{watch,collect,receiver}.service`) use strictly universal `systemd 219–256` directives (`ProtectSystem=full`, `ProtectHome=true`, `PrivateTmp=true`, `NoNewPrivileges=true`, `CPUQuota=5%`, `RuntimeDirectory=hwbox`; receiver adds `PrivateDevices=true`, `CapabilityBoundingSet=`, `RestrictAddressFamilies=AF_INET AF_INET6`). Post-install automatically deploys version-conditional `10-hwbox-hardening.conf` drop-ins from `/usr/share/hwbox/systemd/`: full hardening (`MemoryMax=64M/128M`, `ProtectSystem=strict`, `StateDirectory`, `ReadWritePaths`, `LockPersonality=true`, `AmbientCapabilities=`) on `systemd >= 235`, and EL7-clean `MemoryLimit=64M/128M` on `systemd < 235` (zero CentOS 7.9 unit parse warnings). |
| **Cross-Distro Compatibility** | Verified in CI across **8 distributions** (`tests/distro_smoke.sh`): CentOS 7.9, Rocky Linux 8, Rocky Linux 9, Rocky Linux 10 (RPM with `w2.xzdio` payload and `AutoReqProv: no`), Debian 12, Ubuntu 22.04, Ubuntu 24.04, and Ubuntu 26.04 (DEB with `-Zxz`). |

---

## 2. Architecture & P0–P4 Verdict Hierarchy

### Dataflow Overview

```text
  Continuous Runtime (hwbox-watch.service)          Next-Boot Forensics (hwbox-collect.service)
  ----------------------------------------          -------------------------------------------
  5-Level Telemetry Provider Cascade                ACPI BERT / UEFI 2.10 CPER   pstore / ERST / kdump
   1. Unix DGRAM socket (/run/hwbox/ingest.sock)    BMC IPMI SEL (7 OEM PENs)    EDAC & PCIe AER
   2. Drop-in exec-json (/etc/hwbox/providers.d)    NVMe SMART / Error Log       Watchdog & Chipset Reset
   3. turbostat (resident)                          journald (-b -1 & -b 0 -k)   wtmp & hwmon snapshot
   4. sensors -j (non-overwriting supplement)                         |
   5. Native Linux sysfs/procfs                                       v
            |                                         +-------------------------------+
            +---> 256B blackbox.ring (CRC-32) ------> |   hwbox-decode Correlator     |
            +---> 364B Remote UDP (HMAC-SHA256)       |  Timeline + P0-P4 Classifier  |
                        |                             +-------------------------------+
                        v                                             |
            hwbox-receiver.service                                    v
            /var/lib/hwbox/receiver/<host>/           /var/lib/hwbox/incidents/<id>/
                  blackbox.ring                         report.json + raw/ (<= 512 KiB)
                                                                      |
                                              hwbox check / grab / triage / analyze / bundle / api
```

### P0–P4 Root-Cause Verdict Hierarchy

`hwbox` evaluates all timestamped and latched evidence through a strict priority ladder. Lower priority numbers represent more specific or directly observable root causes, with explicit conflict detection and recovery tracking:

| Priority | Category | Typical Triggering Evidence |
| :--- | :--- | :--- |
| **P0** | `graceful_shutdown` | Clean OS shutdown recorded in `wtmp` or PID-1 `journald` shutdown sequence (aligned with the actual end of the previous boot), or `MARKER_SHUTDOWN_SIGNAL` in the blackbox ring. |
| **P0** | `remote_bmc_reset` | IPMI chassis restart cause (`Command` / `OEM`) or BMC SEL remote power/reset event—when **no** fatal P1/P2 hardware fault caused the outage first. |
| **P1** | `power_loss` | IPMI AC power-fail / power-cycle cause, BMC power-lost SEL, AMD FCH `PWR_GOOD_FAIL`, or sudden telemetry termination without shutdown markers corroborated by power events. |
| **P1** | `psu_failure` | BMC PSU fault/AC-lost/redundancy-lost SEL or OEM PSU fault record, optionally corroborated by blackbox PSU telemetry or alert flags. |
| **P1** | `thermal_trip` | BMC/CPU `THERMTRIP`, ACPI CPER/MCE thermal event, AMD FCH `THERMAL_TRIP`, or pre-death `PROCHOT`/TjMax thermal trip telemetry. |
| **P1** | `vrm_protection` | BMC VRM over-current/over-temperature/power-good fault or pre-death VRM alert telemetry. |
| **P2** | `hw_mce_fatal` | Uncorrected Machine Check Exception (MCA/MCE), `CATERR`/`IERR` SEL, UEFI CPER IA32/X64 Processor error, or AMD FCH `TRIPLE_FAULT`. |
| **P2** | `memory_ecc_ue` | Uncorrectable ECC memory error from EDAC (`ue_count`), UEFI CPER Platform Memory 1/2 (correlated to SMBIOS Type 17 DIMM locator), or BMC ECC SEL. |
| **P2** | `pcie_fatal` | Fatal PCIe AER (`dev_fatal` / `root_fatal`), UEFI CPER PCIe Error (packed BDF + 96-byte AER decode), or BMC PCIe fatal SEL. |
| **P2** | `sync_flood` | AMD FCH `SYNC_FLOOD` (`S5_RESET_STATUS` bit 27) or Sync Flood / Fatal Link Error SEL/kernel record. |
| **P2** | `runtime_hardware_fault` | Fatal hardware fault pulse captured live by `hwbox watch` (e.g., EDAC CE storm, PCIe AER fatal/non-fatal, NVMe critical warning) without an immediate reboot. |
| **P3** | `kernel_panic` | `pstore` (`dmesg-*`/`console-*`/`*.enc.z`) panic trace, `kdump` crash artifact under `/var/crash`, or previous-boot kernel panic record. |
| **P3** | `kernel_software_fault` | Previous-boot kernel `soft_lockup`, `hard_lockup`, `rcu_stall`, `hung_task`, or `kernel_oops_bug` (with `RIP:` symbol & culprit module extraction) when no P1/P2 hardware fault occurred first. |
| **P3** | `watchdog_timeout` | `/sys/class/watchdog/*/bootstatus` `WDIOF_CARDRESET`, BMC Watchdog 2 hard-reset SEL, or AMD FCH `WATCHDOG_RST`. |
| **P4** | `silent_hard_reset` | Abrupt disappearance of telemetry / missing shutdown markers with no explicit P0–P3 firmware or kernel fault recorded (accompanied by `SilentResetSummary` and BIOS/RAS hints). |
| **P4** | `unknown` | Insufficient evidence to classify (for example, first boot with no prior state and no fault markers). |

### Fault Attribution Guide (Software vs OC Instability vs Stock Hardware Defect)

While the `P0`–`P4` `Verdict` tells you *what* triggered the reset, `hwbox v0.4.0+` adds a deterministic **4-way Fault Attribution Engine** (`report.attribution`) to answer *why*—separating OS/driver bugs from overclocking/undervolting instability, genuine stock hardware defects, and external operational events:

| Attribution Class | Meaning & Typical Signature |
| :--- | :--- |
| `software_kernel` | Fatal kernel `soft_lockup`, `hard_lockup`, `rcu_stall`, `hung_task`, `kernel_oops_bug`, or `kernel_panic` (often with a recurring `culprit_module`) with **no** confirmed P1/P2 hardware fault. |
| `hardware_oc_suspected` | Active overclock / undervolt / Curve Optimizer / unlocked-power posture (`overclocked`, `undervolted_or_co`, `power_unlocked`) combined with core/cache/interconnect MCA (`CATERR`/`IERR`/`SYNC_FLOOD`/`TRIPLE_FAULT`) or `silent_hard_reset` under `steady_high_load` or `transient_load_drop`, clean peripherals (`ECC`/`NVMe`/`PCIe`/`PSU` healthy), or multi-core / mixed high-load crash history. |
| `hardware_stock_defect` | Physical peripheral/channel/power/thermal failure (`memory_channel` / `pcie_io_peripheral` / `power_thermal` MCA, `EDAC UE`, NVMe media/critical error, PCIe AER fatal, degraded PSU, or `thermal_trip` + `thermal_saturation`), hardware fault at `stock` posture or `low_load`, or a cross-boot `pinned_hardware_target` (same DIMM, PCIe BDF, NVMe device, or single CPU core recurring `>= 2` times). |
| `external_ops` | Clean `P0 graceful_shutdown`, `SysRq` reset, clean `P0 remote_bmc_reset` (not recovering from a fault), or pure `P1 power_loss` with no hardware/software fault evidence. |
| `indeterminate` | Evidence is insufficient or closely contested between classes; always carries `low` confidence so operators never receive a fabricated guess. |

- **Deterministic Scoring & Decision Thresholds**: Each of the 4 classes accumulates integer evidence weights (`delta`) from software faults, 5-domain MCA records, OC posture, hardware health exclusion, blackbox load waveforms, and cross-boot history (clamped `>= 0`). Let `top` be the highest score and `margin = top - second`:
  - **Winner gate**: `primary` is assigned only when **`top >= 40 && margin >= 15`**; otherwise `primary = "indeterminate"` (`confidence = "low"`).
  - **Confidence tiers**: **`high`** when `top >= 70 && margin >= 30`; **`medium`** when `top >= 50 && margin >= 20`; **`low`** otherwise.
- **Adaptive Slope Window & Load Waveforms**: `BlackboxTailSummary` automatically adapts its pre-crash slope window (`slope_window_s = clamp(ceil(2 * median_interval_ms / 1000), 3, 10)` seconds) to the active provider's real sampling cadence, preventing `null` power/CPU deltas with slower `exec-json` probes. Pre-crash telemetry is fingerprinted into 5 deterministic `load_waveform` states (`thermal_saturation` > `transient_load_drop` > `steady_high_load` > `low_load` > `normal`).
- **Reading `hwbox triage` Attribution Output**:
  - **`[1/6] VERDICT & CONFLICTS`** prints `Attribution: <class> (confidence=<level>, scores: sw=.. oc=.. stock=.. ops=..)`, `Attr Reason:`, and the top 5 signed `Attr Evidence` rules (`+35 oc_posture_active`, `+25 oc_load_waveform`, `-45 oc_contradicted_by_peripheral`, etc.).
  - **`[2/6] BOOT CONTINUITY`** appends cross-boot `History Pattern:` (bounded scan of up to `10` stored incidents, deduplicated per crash boot).
  - **`[3/6] HARDWARE RESET & BMC`** appends `OC Posture:` (status + signals; normal Turbo/PBO boost alone never marks `overclocked`), `Hardware Health:` (`ECC | NVMe | PCIe | PSU | ThermalMargin`), plus `MCA Faults:`, `Software Faults:`, and `Userspace Crashes:` (`v0.5.0+`) summaries when present.
  - **`[4/6] PRE-DEATH BLACKBOX`** shows `{slope_window_s}s dPkg Power` / `dCPU Busy` and `Load Waveform:`.

### Key Forensic Precision Guarantees (v0.5.0)

- **Userspace Crash Storm Detection & Core-Kernel GPF / Invalid-Opcode SDC (`v0.5.0`)**:
  - **Userspace Crash Storm (`report.userspace_crashes`)**: Scans kernel-emitted `SIGSEGV` (`segfault at ...`), `SIGILL` (`trap invalid opcode` / `unhandled signal 4`), and `SIGBUS` (`unhandled signal 7` / `trap bus error`) lines across overlapping log sources (deduplicating identical lines across sources without suppressing within-source repetitions). Excludes NULL-pointer dereferences (`addr < 0x10000`) from `pointer_anomaly_count` and sets `suspected_hw_storm = true` strictly when: (1) `>= 2` distinct binaries crash (`multi_binary_crash_storm`), (2) `sigill_count >= 2` (`repeated_invalid_opcode`), or (3) `total_crashes >= 3 && pointer_anomaly_count >= 1` (`repeated_crash_with_pointer_anomaly`). Single-binary NULL-deref bugs never trigger a false hardware storm. Confirmed storms add `+20 oc_userspace_crash_storm` and `+15 stock_userspace_crash_storm` (when no peripheral/thermal defect is present) without overriding P1/P2/P3 verdicts.
  - **Core-Kernel GPF & Isolated Invalid-Opcode SDC**: Expands `software_fault.rs` pure core-kernel SDC (`culprit_module == None`) with `non_canonical_gpf_core_kernel` (inspects `CR2` and `RAX`..`R15` GPRs on kernel-mode `general protection fault:`, strictly excluding userspace `traps: ... general protection fault`) and `invalid_opcode_core_kernel` (isolated kernel-mode `invalid opcode: 0000` with a strict **`±10`-line `BUG()` / `WARN_ON()` / `cut here` `UD2` exclusion** so intentional kernel software assertions never false-trigger hardware SDC).
- **Core Kernel Pointer SDC Heuristic & 2-Tier Module Attribution (`v0.4.1`)**: Parses both `RIP:` and legacy EL7 `IP:` lines across a 40-line Oops window and resolves `culprit_module` strictly from the faulting IP line or `Call Trace:` (never falling back to `Modules linked in:`; pure core-kernel crashes display `module=core_kernel`). On pure core-kernel Oops (`culprit_module == None`, canonical high-half stack `RSP >= 0xffff_8000_0000_0000`) while strictly excluding NULL-pointer dereferences (`CR2 < 0x10000`), `hwbox` detects upper-32-bit zeroing (`upper_32bit_zeroed_stack_ptr`) and single-bit pointer flips (`single_bit_flip_kernel_ptr`), flags `suspected_hw_corruption = true` (`[SUSPECTED_HW_SDC: ...]`), and replaces the `+70` software-only weight with balanced split weights (`+25 sw / +25 oc / +20 stock`) so hardware Vmin/SDC instability is never misattributed as `software_kernel (high)`.
- **Stale `/var/crash` Kdump Anti-Reuse (`v0.4.1`)**: Combines a bounded cross-boot ownership ledger (`<state_dir>/kdump_ownership.json`, `<= 16 KiB`, 32 entries LRU, `0644`) with a temporal causality filter against `boot_continuity` (`prev_boot_start_s` / `prev_boot_end_s`). Historical `/var/crash` directories left on disk from earlier boots (or predating `prev_boot_start_s` by `> 60 s` / `prev_boot_end_s` by `> 10 min`) are excluded full-chain so they never poison subsequent unrelated reboots with false `P3` verdicts, while being audited in `report.stale_kdump_ignored` and `Stale Kdump:` (`collect --force` on the same boot keeps current-boot entries valid).
- **Low-Latency Kernel Boot Parameters, Partial Stock Baseline & Marker-Skipping Status (`v0.4.1`)**: Safely probes `/proc/cmdline` (`<= 8 KiB`) for `idle=poll`, `mce=ignore_ce`, `nmi_watchdog=0`, `nosoftlockup`, and `noht` (surfaced in `report.kernel_cmdline_flags`, zero-subprocess `hwbox doctor`, and `triage`). When `idle=poll` is active and real `pkg_power_w` telemetry is absent, prevents pinned `~100%` CPU utilization from triggering a false `steady_high_load` waveform; when power/RAPL telemetry is absent on older kernels such as EL7 (`OcPosture.power_baseline_observed == false`), softens stock attribution weights (`-10 / +10` instead of full-stock `-30 / +25`); aligns APEI/HEST Firmware-First `pcie_aer` detection across `doctor` and `collect`; and skips trailing lifecycle marker frames when resolving `active_provider_kind`/`provider_state` in `api status` and `analyze --ring`.
- **Fatal Hardware & Kernel Software Faults Beat Operator Recovery (`verdict.recovered_via`)**: When a host locks up due to a confirmed P1/P2 hardware fault (such as `CATERR`, fatal `MCE`, `CPER`, `EDAC UE`, thermal trip, or PSU failure) or a P3 fatal software lockup/panic (`kernel_software_fault` / `kernel_panic`) and an operator subsequently issues a BMC power-cycle/reset to bring it back online, `hwbox` assigns the verdict to the underlying root cause, records `verdict.recovered_via = "remote_bmc_reset"`, and moves the BMC reset event into `secondary_evidence_ids`. Untimestamped latched `IPMI_CHASSIS_AC_FAILED` flags are similarly demoted when timestamped P2 faults exist.
- **Clean `SIGTERM` Watch Shutdown (Zero Spurious Fallback Frames)**: Receiving `SIGTERM`/`SIGINT` while an `exec-json` probe is mid-flight interrupts the child immediately and exits the sampling loop cleanly without falling through to a fake `native`/`fallback` telemetry frame before emitting `MARKER_SERVICE_STOP` (or `MARKER_SHUTDOWN_SIGNAL` during host shutdown).
- **Zero False P0 from User-Session Shutdowns**: Only PID-1 (`systemd[1]:`) system shutdown events aligned within the end of the previous boot count as `graceful_shutdown`. Non-PID-1 `user@<uid>.service` (`systemd[<pid!=1>]:`) session stops and stale journal shutdown lines (`> 60 s` behind last boot activity or `> 15 s` before continued telemetry) are excluded.
- **AMD FCH `S5_RESET_STATUS` Decoding (Boot 0 `/dev/kmsg` with `journalctl -b 0 -k` Fallback, Zero `/dev/mem`)**: Matches Linux `arch/x86/kernel/cpu/amd.c` bit definitions exactly:

  | Bit | Mask | Kernel Symbol | `hwbox` Classification |
  | :--- | :--- | :--- | :--- |
  | Bit 0 / Bit 9 | `0x0000_0001` / `0x0000_0200` | `THERMAL_TRIP` | **P1** `thermal_trip` |
  | Bit 23 | `0x0080_0000` | `TRIPLE_FAULT` | **P2** `hw_mce_fatal` |
  | Bit 24 | `0x0100_0000` | `PWR_GOOD_FAIL` | **P1** `power_loss` |
  | Bit 27 | `0x0800_0000` | `SYNC_FLOOD` | **P2** `sync_flood` |
  | Bit 29 | `0x2000_0000` | `WATCHDOG_RST` | **P3** `watchdog_timeout` |
  | Other non-fault bits (e.g. `0x00300800` `SW_CF9`/`ACPI_PWR_STATE`) | — | Routine reset info | `Info` (`CHIPSET_AMD_S5_RESET_INFO`) only; never triggers a fault |

- **Intel PCH Three-Way Safe Classification**: Legacy LPC `00:1f.0` (C600/C610/6–9 series) and standalone PMC `00:1f.2` (C620/100/200 series) read bounded 256-byte PCI config space (`GEN_PMCON_LOCK` masked safely on C610). Modern eSPI/MMIO-only PCHs (`00:1f.0` on W790 `0x7A80..=0x7A9F`, C741 `0x1B80..=0x1B9F`, Birch Stream/W890 `0x5780..=0x579F`, 300–800 series) **never** open `00:1f.0/config` and cleanly return `Skipped`, preserving the safe read-only `iTCO_wdt` watchdog path. SPI controllers (`00:1f.5`, class `0x0c8000`) are explicitly rejected.
- **BMC Dual-Clock SEL 2-State Stepwise Ordering**: On BMCs whose RTC drifts or jumps between an unsynchronized local clock and an NTP-synced UTC epoch (`|delta_s| >= 1800`, future skew `> host + 300 s`, or `> 1800 s` backward jump consistent with `|delta|`), `hwbox` sets `bmc_clock.dual_clock_detected = true` and runs a deterministic `O(N)` 2-state dynamic program (`raw_utc_fallback` vs `delta_aligned`) over SEL record order. Re-collecting immediately or hours/days later produces identical monotonic UTC timestamps with zero future-timestamp corruption.
- **Same-Boot `collect --force` Previous-Boot Ring Anchoring**: Re-running `hwbox collect --force` on the same boot preserves the distinct `prev_boot_id` (`same_boot_force = true`), anchors `blackbox_tail_summary` and `raw/blackbox_prev_tail.ring` strictly to the previous boot (Priority 1: `prev_boot_id` hash match; Priority 2: second-newest boot in a multi-boot ring; Priority 3: current-boot snapshot only when single-boot), and enforces monotonic `boot_continuity` (`prev_boot_end_s <= curr_boot_start_s`).

For deeper internals, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/BIOS-GUIDE.md](docs/BIOS-GUIDE.md).

---

## 3. Installation

Pre-built release assets are published for `x86_64` Linux along with `SHA256SUMS`:
- RPM: `hwbox-0.9.1-1.x86_64.rpm` (CentOS 7.9, Rocky Linux 8/9/10, RHEL 7–10, AlmaLinux)
- DEB: `hwbox_0.9.1-1_amd64.deb` (Debian 12+, Ubuntu 22.04 / 24.04 / 26.04)
- Static tarball: `hwbox-0.9.1-x86_64-unknown-linux-musl.tar.gz` (any Linux `x86_64` kernel, zero glibc dependency)

Always verify checksums first:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

### Option A: RPM Package (CentOS 7.9 / Rocky Linux 8–10 / RHEL)

```bash
# Rocky Linux 8/9/10 or RHEL 8+
sudo dnf install ./hwbox-0.9.1-1.x86_64.rpm

# CentOS 7.9
sudo yum localinstall ./hwbox-0.9.1-1.x86_64.rpm
```

### Option B: DEB Package (Debian 12 / Ubuntu 22.04–26.04)

```bash
sudo apt install ./hwbox_0.9.1-1_amd64.deb
# Or with dpkg directly (zero external runtime dependencies):
sudo dpkg -i ./hwbox_0.9.1-1_amd64.deb
```

### Option C: Static musl Tarball (`install.sh` / `uninstall.sh`)

```bash
tar -xzf hwbox-0.9.1-x86_64-unknown-linux-musl.tar.gz
cd hwbox-0.9.1-x86_64-unknown-linux-musl

# Install /usr/bin/hwbox, /etc/hwbox examples, state dirs, systemd units,
# version-conditional hardening drop-ins, and 85-hwbox.preset.
# Add --enable to immediately enable hwbox-collect.service and start hwbox-watch.service
sudo ./deploy/packaging/install.sh --enable
```

`install.sh` flags:
- `--bin PATH`: path to `hwbox` binary (auto-detected from tarball root or `target/`)
- `--prefix DIR`: installation prefix (default `/usr`)
- `--enable`: apply `85-hwbox.preset` (or enable `hwbox-collect.service` & `hwbox-watch.service`) and start `hwbox-watch.service` (`hwbox-receiver.service` remains disabled by default)
- `--no-systemd`: skip installing systemd unit files and calling `systemctl`

To uninstall a tarball installation:

```bash
sudo ./deploy/packaging/uninstall.sh          # preserves /etc/hwbox, /var/lib/hwbox, and custom drop-ins
sudo ./deploy/packaging/uninstall.sh --purge  # also removes /etc/hwbox and /var/lib/hwbox
```

### Option D: Build from Source (Rust 1.82+)

```bash
# Native build
cargo build --release --locked -p hwbox-cli
sudo ./deploy/packaging/install.sh --bin target/release/hwbox --enable

# Static musl release binary (recommended for cross-distro portability)
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl -p hwbox-cli
```

### Systemd Hardening Drop-ins & Auto-Enable Preset (`v0.5.0+`)

RPM and DEB packages ship **EL7 `systemd 219`-clean** base unit files plus version-conditional hardening templates under `/usr/share/hwbox/systemd/*.conf` and `/usr/lib/systemd/system-preset/85-hwbox.preset`:

- **Automatic Version-Conditional Drop-ins**: Post-install inspects `systemctl --version` and writes `/etc/systemd/system/hwbox-{watch,collect,receiver}.service.d/10-hwbox-hardening.conf` (`*.hardening.conf` with `MemoryMax` / `ProtectSystem=strict` / `StateDirectory` / `ReadWritePaths` on `systemd >= 235`; `*.el7.conf` with `MemoryLimit` on EL7 `systemd < 235`). Clean uninstall removes **only** `10-hwbox-hardening.conf` and empty `.service.d` directories, preserving any custom user drop-ins (`override.conf`, etc.).
- **Fresh-Install-Only Auto-Enable (`85-hwbox.preset`)**: On a **fresh** RPM/DEB install on a live systemd host, `systemctl preset hwbox-watch.service hwbox-collect.service` (falling back to `systemctl enable`) enables `hwbox-watch.service` and `hwbox-collect.service` automatically while keeping `hwbox-receiver.service` disabled. **Upgrades never alter your enabled or running service state.**
- **Default Persistent `journald` Configuration (`v0.9.1+`)**: RPM, DEB, and `install.sh` (unless `--no-systemd` is passed) install `/usr/share/hwbox/systemd/60-hwbox-persistent.conf` (`Storage=persistent`, `Compress=yes`, `SystemMaxUse=500M`) and copy it to `/etc/systemd/journald.conf.d/60-hwbox-persistent.conf` **only if absent**, preserving administrator edits across upgrades. Post-install creates `/var/log/journal` (via `systemd-tmpfiles --create --prefix /var/log/journal` when available) and flushes/signals `systemd-journald` only when PID-1 systemd (`/run/systemd/system`) is active (EL7 `systemd 219` and container safe). `SIGUSR1` flushes `/run/log/journal` to `/var/log/journal` under default `Storage=auto`, while `SystemMaxUse=500M` or overriding an explicit `Storage=volatile` takes effect after `systemctl restart systemd-journald` or reboot. Uninstall removes **only** `/etc/systemd/journald.conf.d/60-hwbox-persistent.conf` (and the empty directory) and **never** deletes or modifies `/var/log/journal`.
- Start `hwbox-watch.service` right after fresh installation (or verify/customize `/etc/hwbox/hwbox.toml` first):

```bash
# Optional: create a custom configuration file
sudo cp /etc/hwbox/hwbox.toml.example /etc/hwbox/hwbox.toml

# Start continuous 1 Hz telemetry blackbox recorder immediately
sudo systemctl start hwbox-watch.service

# If installed in a non-systemd image or preset-overridden host, enable both explicitly:
sudo systemctl enable hwbox-collect.service
sudo systemctl enable --now hwbox-watch.service

# Verify service health, live blackbox ring, and host readiness in one command
sudo hwbox check
```

> **Note**: `hwbox-receiver.service` is only needed on a central collection host receiving remote UDP mirrors (see [Section 7](#7-remote-udp-mirroring--central-receiver-hwbox-receiverservice)). Leave it disabled on regular compute nodes.

---

## 4. Quick Start (3-Minute Onboarding)

For everyday operations, you only need **two commands**: **`hwbox check`** to verify deployment health, and **`hwbox grab`** to capture everything for support or post-crash analysis.

### Step 1: Post-Install One-Command Health Check (`hwbox check`)

Right after installing and starting `hwbox-watch.service`, run `hwbox check` to verify host readiness, live blackbox ring recording, active telemetry provider, latest incident summary, and any `doctor` warnings in a single read-only screen (0 subprocesses by default, 0 reads on `psk_file`):

```bash
# Human one-screen health dashboard
sudo hwbox check

# Automation / Ansible / CI readiness gate (exit 0 = healthy, exit 2 = strict failure)
sudo hwbox check --strict --json
```

- Pass `--verbose` (`-v`) to expand all `[OK]` / `[INFO]` doctor checks, `--frames 0` to hide the live frame table, or `--test-providers` to actively test drop-in `exec-json` probes.
- If any host capability is missing (for example, non-persistent `journald` or unloaded `ipmi_si`), `check` displays concrete remediation hints. See [docs/BIOS-GUIDE.md](docs/BIOS-GUIDE.md) for recommended BIOS/UEFI RAS settings.

### Step 2: One-Command Unified Support Bundle (`hwbox grab`)

Whether a server just experienced an unexpected reboot, is showing live instability without rebooting, or is a freshly deployed node needing a baseline snapshot, run **one command**:

```bash
sudo hwbox grab
```

- **Unified flat single-layer `.tar.gz` archive (ZERO nested `.tar.gz`)**: Automatically writes `/tmp/hwbox-grab-<YYYYMMDDTHHMMSSZ>.tar.gz` containing `GRAB_SUMMARY.txt`, `manifest.json` (`GrabManifestV1`), live host diagnostics (`live/`), the newest `3` stored incidents (`incidents/`), the full `blackbox.ring` + boot inventory (`raw/blackbox_full.ring`, `raw/blackbox_boots.txt`), pure-Rust `/var/log/wtmp` boot history (`raw/boot_history.txt`), and redacted configs (`doctor.json`, `api_status.json`, `config_redacted.toml`, `providers_redacted/*.toml`).
- **Smart auto-collect & 0-incident friendly**: If prior state or crash evidence exists and the current boot has not been collected yet, `grab` automatically collects once; on a brand-new blank node it succeeds cleanly with `incident_count = 0` (pass `--no-collect` for strict zero-write capture).
- **Safe by default**: Redacts hostnames and serial numbers by default (`--redact`), enforces `0600` archive permissions if `--raw-id` is requested, prints a compact terminal diagnostic card + SHA-256 digest, and **never** opens or reads `remote_udp.psk_file`. Defaults can be customized under `[bundle]` in `/etc/hwbox/hwbox.toml` (see [Section 5.2](#52-hwbox-grab--one-command-unified-support-bundle-v060)).

### Step 3: Deep-Dive Diagnostics (When You Need Granular Control)

For interactive terminal triage or targeted offline inspection, all classic commands remain available:

```bash
# Instant 6-block post-crash diagnosis on your terminal
sudo hwbox triage

# Offline multi-boot ring replay
sudo hwbox analyze --ring /var/lib/hwbox/blackbox.ring --list-boots

# Machine-readable automation API envelopes (hwbox-api-v1)
sudo hwbox api status --api 1
sudo hwbox api diagnostics --api 1 --history --since-boots 5 --since-days 30
```

---

## 5. Complete Command Manual

All subcommands accept `-h` / `--help`. Starting in `v0.9.0`, top-level `hwbox --help` renders a compact daily view (`grab` with aliases `pack`/`log`, `check`, and `menu`), `hwbox --help-all` (`hwbox help --all`) lists every advanced, daemon, and `api` command, and `hwbox --version` (`-V`) prints the package version.

### 5.1 `hwbox check` — One-Command Read-Only Health Dashboard (`v0.6.0+`)

```bash
sudo hwbox check [-n|--frames <0..20>] [--history|--include-pre-install] [--since-boots <1..50>] [--since-days <1..365>] [--collector-timeout <DUR>] [--total-timeout <DUR>] [--test-providers] [-v|--verbose] [--strict] [--json] [--config PATH] [--state-dir DIR]
```

| Option | Description |
| :--- | :--- |
| `-n`, `--frames <0..20>` | Number of newest frames from the active boot in `blackbox.ring` to display in the tail table (default `5`; `0` hides the table; values `> 20` are rejected). |
| `--history`, `--include-pre-install` | *(v0.7.0+)* Opt-in pre-install historical fault forensics (`journald`, rotated `.gz` logs, pure-Rust `rasdaemon` SQLite+WAL, `mcelog`, `pstore`, `kdump` head+tail, BERT, BMC SEL, SMART, NVIDIA GPU, boot history), populating `boot_history` and `fault_timeline`. Without `--history`, `check` still attaches zero-subprocess `host_resources` and the 18-key `collectors` capability map (`amd_gpu` added in `v0.8.0`). |
| `--since-boots <1..50>`, `--since-days <1..365>` | *(v0.7.0+)* Historical lookback window for `--history` (defaults: `5` boots, `30` days). |
| `--collector-timeout <DUR>`, `--total-timeout <DUR>` | *(v0.7.0+)* Per-collector (`500ms..=60s`, default `5` s) and total (`1s..=300s`, default `20` s) deadline budgets (bare integers are seconds; `Ns`/`Nms` suffixes supported). |
| `--test-providers` | Opt-in live execution of enabled drop-in `providers.d/*.toml` probes (default `false`: **strictly 0 subprocesses** when `--history` is also omitted). |
| `-v`, `--verbose` | Expand all `[OK]` and `[INFO]` Doctor checks (default shows summary counts plus `[WARN]` and `[FAIL]` items with hints). |
| `--strict` | Automation readiness gate: still prints the full human dashboard or JSON payload, returning exit code **`0`** when `strict_ok == true` and **`2`** when any strict gate fails. |
| `--json` | Emit a single-line compact `CheckReportV1` JSON object to `stdout` ([schemas/check-report-v1.schema.json](schemas/check-report-v1.schema.json)) with **0 bytes to `stderr`** on completion. |
| `--config <PATH>` | Override `/etc/hwbox/hwbox.toml`. |
| `--state-dir <DIR>` | Override `/var/lib/hwbox`. |

**4-Block Dashboard, Automation Exit Codes & Safety Invariants**:
- **4 Dashboard Blocks**:
  1. `=== HWBOX CHECK (v<ver>) ===`: Host, Kernel, Uptime, Watch Ring (`exists`, `valid_frames`, `last_frame_age_s`, marker-skipping `active_provider` & `provider_state`), and `systemd_units` status.
  2. `=== LIVE TELEMETRY & TAIL ===`: 10-second `BlackboxTailSummary` (automatically applying the host `/proc/cmdline` `idle=poll` guard and annotating `(host /proc/cmdline idle=poll applied)` on `Load Waveform:` when set), followed by the latest `N` frames table when `--frames > 0`.
  3. `=== LATEST INCIDENT ===`: Compact one-line summary (`id | priority category | attr | oc | sdc | summary`) or `none recorded`.
  4. `=== READINESS & PROVIDERS ===`: `Summary: OK=.. INFO=.. WARN=.. FAIL=..`, `[WARN]`/`[FAIL]` items + hints (or all checks with `--verbose`), compact telemetry provider chain, and live drop-in test results when `--test-providers` is passed.
- **`--strict` Exit Codes**:
  - **`0`**: Healthy (`strict_ok == true`, `strict_reasons == []`), or `--strict` was not passed and the check completed normally.
  - **`2`**: `--strict` failed (`strict_ok == false`). Triggers on: any failing Doctor check (`doctor_fail_count > 0`), `systemd_units` in `warn`/`fail` state (`systemd_units_not_enabled`), missing/empty/no-wall-timestamp `blackbox.ring`, or stale ring (`last_frame_age_s > 30`).
  - **`1`**: Invalid CLI option (e.g. `--frames 21`) or unrecoverable runtime error.
- **Zero-Write / Zero-Subprocess / Zero-PSK Contract**: Never writes to `state_dir`, spawns **0 subprocesses** unless `--history` or `--test-providers` is passed, and **never** opens or reads `remote_udp.psk_file` (metadata-only check).

---

### 5.2 `hwbox grab` (aliases: `pack`, `log`) — One-Command Unified Support Bundle (`v0.6.0+` / `v0.9.0+`)

```bash
sudo hwbox grab [-o PATH] [--format tar.gz|tgz|zip] [--lang zh|en] [--fast|--full] [--no-history|--history] [--last <0..10>] [--no-full-ring] [--no-collect] [--redact|--raw|--raw-id] [--redact-net] [-y|--yes] [-q|--quiet] [--json] [--config PATH] [--state-dir DIR]
```

| Option | Description |
| :--- | :--- |
| `-o`, `--output <PATH>` | Explicit destination `.tar.gz` or `.zip` path (infers format when `--format` is omitted; rejects existing symlinks and symlinked parent ancestors). When omitted, writes `<default_output_dir>/hwbox-grab-<YYYYMMDDTHHMMSSZ>.<ext>` by default (redacted, no hostname in filename), or `<default_output_dir>/hwbox-grab-<host>-<YYYYMMDDTHHMMSSZ>.<ext>` (`0600` on Unix) under `--raw`/`--raw-id` (default directory `/tmp/`). |
| `--format <tar.gz\|tgz\|zip>` | *(v0.9.0+)* Deterministic pure-Rust archive format (`tgz` normalizes to `tar.gz`; defaults to `[bundle].default_format = "tar.gz"` or inferred `-o` extension; explicit `--format` wins on mismatch). |
| `--lang <zh\|en>` | *(v0.9.1+)* Language for generated `DIAGNOSIS.md` and offline `REPORT.html` (`zh` default via `[bundle].default_lang`, or `en`; `zh-cn`/`en-us` accepted). |
| `--fast` / `--full` | *(v0.9.0+)* `--fast` selects the fast collector group (skips 6 slow/external collectors: `storage_smart`, `journald_history`, `syslog_rotated`, `rasdaemon_db`, `bmc_sel`, `nvidia_gpu`) for rapid capture; `--full` explicitly enables all 18 collectors, history, and full ring (mutually exclusive with `--fast` and `--collectors`). |
| `--no-history` / `--history` | *(v0.9.0+)* `grab` enables pre-install historical forensics by default (4A). Pass `--no-history` to opt out (`--history` and `--no-history` are mutually exclusive). |
| `--last <0..10>` | Number of newest valid stored incidents to embed (`0` skips historical incidents; max `10`; defaults to `[bundle].default_last = 3`). |
| `--no-full-ring` | Omit `raw/blackbox_full.ring` and `raw/blackbox_boots.txt` (overrides `[bundle].default_full_ring = true`). |
| `--no-collect` | Strict read-only mode: never triggers auto-collect and never modifies `incidents/`, `last_boot_id`, `prev_boot_id`, or `kdump_ownership.json`. |
| `--redact` | **Default** (via `[bundle].default_redact = true`). Scrubs hostnames (`REDACTED-HOST`), serial numbers, `ut_host` entries in `boot_history.txt`, and binary serial dumps (`REDACTION_NOTICE.txt`). Mutually exclusive with `--raw` / `--raw-id`. |
| `--raw`, `--raw-id` | Preserve hostnames and hardware serial numbers for internal debugging and enforce Unix `0600` permissions on the output archive (`.tar.gz` or `.zip`). Mutually exclusive with `--redact`. |
| `--redact-net` | *(v0.9.1+)* Additionally scrub MAC, IPv4, and IPv6 addresses across text, JSON, `.md`, `.csv`, `.html`, `.toml`, and raw logs (preserving protected schema keys such as `sha256`, `pcie_bdf`, `boot_id`, timestamps, and kernel versions). Configurable via `[bundle].default_redact_net = false`. |
| `-y`, `--yes` | *(v0.9.0+)* Skip the interactive `y/n` redaction prompt (also skipped automatically under non-TTY, `HWBOX_NON_INTERACTIVE=1`, `--json`, `--quiet`, explicit `--redact`/`--raw`/`--raw-id`, and `api grab`). |
| `-q`, `--quiet` | Suppress the compact terminal diagnostic card on stdout while still printing the concise path / size / `sha256` summary (exits non-zero with error on stderr if archive creation fails). |
| `--json` | Emit a single-line compact `GrabResultV1` JSON summary (`ok`, `output_path`, `archive_root`, `archive_format`, `size_bytes`, `sha256`, `incident_count`, `latest_verdict`, `active_provider`, `warnings`, etc.) to `stdout` with 0-byte stderr on success. |
| `--config <PATH>` | Override `/etc/hwbox/hwbox.toml`. |
| `--state-dir <DIR>` | Override `/var/lib/hwbox`. |
| `--max-archive-bytes`, `--neutral-root`, `--collectors`, `--context-json`, `--correlation-id`, `--since-utc`, `--until-utc`, `--since-boots`, `--since-days`, `--collector-timeout`, `--total-timeout` | Optional forensics, budget, neutrality, and timeout controls (see [docs/INTEGRATION-CONTRACT-0.8.0.md](docs/INTEGRATION-CONTRACT-0.8.0.md); default cap is `[bundle].default_max_archive_bytes = "16M"`). |

#### `[bundle]` Configuration Defaults (`/etc/hwbox/hwbox.toml`)

```toml
[bundle]
default_last = 3                  # 0..=10 newest stored incidents
default_full_ring = true          # include raw/blackbox_full.ring (<= 16 MiB) + blackbox_boots.txt
default_redact = true             # safe-by-default hostname/serial redaction
default_redact_net = false        # scrub MAC/IPv4/IPv6 addresses when true (v0.9.1+)
default_lang = "zh"               # "zh" or "en" for DIAGNOSIS.md & REPORT.html (v0.9.1+)
default_output_dir = "/tmp"       # auto-named archive directory (must not be empty or contain '..')
default_format = "tar.gz"         # "tar.gz", "tgz", or "zip" (normalized to "tar.gz" / "zip")
default_max_archive_bytes = "16M" # positive integer bytes or size string ("16M", "512K", "1G")
```

#### Flat Single-Layer Archive Structure (ZERO Nested `.tar.gz`)

Every `hwbox grab` archive is deterministic (`mtime=0`, `uid=0`, `gid=0`) and unpacks cleanly into a single top-level directory:

```text
hwbox-grab-<YYYYMMDDTHHMMSSZ>/
├── GRAB_SUMMARY.txt                # 5-block summary: Host, Recent Incidents, Live & SDC, Live Ring Tail, Doctor Warnings
├── DIAGNOSIS.md                    # AI/human Markdown diagnosis with health lamp, filtered evidence & UTC timeline (v0.9.1+)
├── REPORT.html                     # 100% offline single-file HTML dashboard with inline SVG charts & timeline filters (v0.9.1+)
├── telemetry_tail.csv              # RFC 4180 CSV export of up to 600 blackbox telemetry frames (v0.9.1+)
├── manifest.json                   # GrabManifestV1 (schemas/grab-manifest-v1.schema.json, mode="unified_grab")
├── doctor.json                     # Zero-subprocess, zero-PSK-read host readiness snapshot
├── api_status.json                 # Read-only blackbox ring & incident store status
├── config_redacted.toml            # Redacted hwbox.toml (PSK path/mode metadata only; 0 reads on psk_file)
├── providers_redacted/*.toml       # Sanitized drop-in provider configs
├── REDACTION_NOTICE.txt            # Included only if --redact omitted binary serials or corrupt/oversized pstore files
├── live/
│   ├── LIVE_SUMMARY.txt            # Live host diagnostic summary
│   ├── live_report.json            # LiveSnapshotV1
│   └── raw/                        # Optional live_kernel_tail.log, mcelog_tail.log, blackbox_live_tail.ring
├── incidents/
│   └── <incident_id>/              # Top N newest valid incidents (0..=10)
│       ├── SUMMARY.txt
│       ├── report.json             # IncidentReport (schemas/report-v1.schema.json)
│       └── raw/*
└── raw/
    ├── blackbox_full.ring          # Complete ring (<= 16 MiB, non-symlink) unless --no-full-ring or absent
    ├── blackbox_boots.txt          # Multi-boot inventory of blackbox_full.ring
    └── boot_history.txt            # Pure-Rust /var/log/wtmp boot/shutdown history (up to 15 records, 0 subprocesses)
```

> **Absolute Zero-Read PSK Defense**: Identical to `hwbox bundle`, `hwbox grab` **never** opens or reads `remote_udp.psk_file` under any flag combination (including `--raw-id`). Missing `incidents/`, absent `blackbox.ring`, or missing `/var/log/wtmp` are tolerated smoothly and recorded in `manifest.json` `warnings`.

---

### 5.3 `hwbox triage` — One-Click Post-Crash Diagnostic Report

```bash
sudo hwbox triage [OPTIONS]
```

| Option | Description |
| :--- | :--- |
| `--refresh`, `--force` | Force a fresh `hwbox collect --force` before rendering (preserves previous-boot blackbox anchoring on same-boot re-collect). |
| `--incident <ID>` | Inspect a specific stored incident ID instead of the latest incident (read-only; skips auto-collect). |
| `--frames [N]` | Include a per-frame telemetry table of the pre-death blackbox tail (default `15` frames, max `120`). |
| `--json` | Emit the full triage report as pretty-printed JSON. |
| `--bundle [PATH]` | Also generate a redacted support bundle in the same run (optional explicit output `.tar.gz` path). |
| `--config <PATH>` | Override `/etc/hwbox/hwbox.toml`. |
| `--state-dir <DIR>` | Override `/var/lib/hwbox`. |
| `--history`, `--include-pre-install`, `--since-boots`, `--since-days`, `--collector-timeout`, `--total-timeout` | *(v0.7.0+)* Optional pre-install historical forensics and timeout controls forwarded to triage/auto-collect (see [docs/INTEGRATION-CONTRACT-0.7.0.md](docs/INTEGRATION-CONTRACT-0.7.0.md)). |

**Behavior & Output Blocks**:
- If the current boot has not been collected yet (and neither `--incident` nor `--refresh` is passed), `triage` automatically runs one idempotent `collect` pass. On subsequent calls during the same boot, `triage` is **zero-write read-only**.
- Renders 6 structured blocks:
  1. **Verdict & Conflicts**: Priority (`P0`–`P4`), category, confidence, `recovered_via`, evidence conflicts, `Stale Kdump:` audit notes (`v0.4.1+`, when historical `/var/crash` entries are ignored), plus `v0.4.0+` **Attribution** (`primary`, confidence, 4-way scores, `Attr Reason`, and Top 5 signed `Attr Evidence`).
  2. **Boot Continuity**: Previous boot ID, current boot ID, previous-boot last-seen timestamp, current-boot start timestamp, estimated outage gap, plus cross-boot **History Pattern** when historical boots exist.
  3. **Hardware Reset & BMC**: Chipset reset status (AMD FCH `S5_RESET_STATUS` / Intel PCH / watchdog), BMC SEL summary (including dual-clock flag if detected), OOB `ipmi_si` hint when `/dev/ipmi0` is absent, `Kernel Cmdline:` diagnostic flags (`v0.4.1+`), plus **OC Posture**, **Hardware Health**, **MCA Faults**, **Software Faults** (displaying `module=core_kernel` and `[SUSPECTED_HW_SDC: <reason>]` when triggered), and **Userspace Crashes** (`v0.5.0+`, showing signal counts, distinct binaries, and `[SUSPECTED_HW_SDC: <storm_reason>]` on hardware crash storms).
  4. **Pre-Death Blackbox (Last 10s)**: Peak/average power, CPU/DIMM/VRM temperatures, clocks, voltage, utilization, adaptive `{slope_window_s}s` power/CPU deltas, **Load Waveform**, throttle flags (`(none)` vs `(not reported by provider)`), missing metrics list, plus an optional frame-by-frame table when `--frames [N]` is given.
  5. **Prev Boot Last Words**: Condensed previous-boot kernel/journal tail with repetitive spam-line folding.
  6. **Doctor Warnings**: Zero-subprocess host readiness warnings affecting forensic coverage.

---

### 5.4 `hwbox bundle` — Full-Scenario One-Click Support Archive

```bash
sudo hwbox bundle [latest|<incident_id>] [OPTIONS]
```

#### Full-Scenario Quick Reference (`v0.5.0+`)

| Scenario | Recommended Command | Archive Root & Key Contents |
| :--- | :--- | :--- |
| **Single crash (default)** | `sudo hwbox bundle --redact` | `<incident_id>/`: `SUMMARY.txt`, `report.json`, `raw/*`, `doctor.json`, `api_status.json`, redacted configs |
| **Specific historical incident** | `sudo hwbox bundle --incident <ID> --redact` | `<incident_id>/`: read-only export of a specific stored incident |
| **Multi-reboot crash series** | `sudo hwbox bundle --last 5 --redact` | `hwbox-bundle-last{N}-{YYYYMMDDTHHMMSSZ}/`: `INDEX.txt`, `index.json` (`BundleIndexV1`), unified cross-incident redaction, `incidents/<id>/{SUMMARY.txt, report.json, raw/*}` |
| **Live unstable host (no reboot)** | `sudo hwbox bundle --live --redact` | `hwbox-live-{YYYYMMDDTHHMMSSZ}-{boot8}/`: **strictly read-only** (zero writes to `incidents/` / `kdump_ownership.json` / `last_boot_id`), `LIVE_SUMMARY.txt`, `live_report.json` (`LiveSnapshotV1`), `raw/live_kernel_tail.log` (`<= 256 KiB`), `raw/mcelog_tail.log`, `raw/blackbox_live_tail.ring` |
| **Include complete multi-boot ring** | `sudo hwbox bundle --last 3 --full-ring --redact` | Adds `raw/blackbox_full.ring` (`<= 16 MiB` regular non-symlink) and `raw/blackbox_boots.txt` to any of the above modes |

#### All Options

| Option | Description |
| :--- | :--- |
| `[latest\|<incident_id>]` | Target incident (default: `latest`). Auto-collects once if current boot is uncollected unless `--no-collect` or an explicit `<incident_id>` is provided. Mutually exclusive with `--last` and `--live`. |
| `--incident <ID>` | Explicit incident ID selector (equivalent to positional `<incident_id>`; mutually exclusive with `--last` and `--live`). |
| `--last <1..=10>` | Package the newest up to `N` stored incidents (`1`–`10`) into a unified cross-boot archive with `INDEX.txt` and `index.json` (`BundleIndexV1`). Auto-collects current boot once unless `--no-collect` is set. Mutually exclusive with `--live` and explicit incident IDs. |
| `--live` | Capture a **strictly read-only** live-host diagnostic snapshot without modifying `incidents/`, `kdump_ownership.json`, or `last_boot_id`. Ideal when a machine exhibits live userspace segfault storms, MCE/EDAC warnings, or thermal throttling before rebooting. Mutually exclusive with `--last` and explicit incident IDs. |
| `--full-ring` | Embed the full `<state_dir>/blackbox.ring` (`<= 16 MiB`, regular non-symlink enforced) as `raw/blackbox_full.ring` plus a boot inventory in `raw/blackbox_boots.txt`. Combinable with single-incident, `--last <N>`, or `--live`. |
| `-o`, `--output <PATH>` | Explicit destination `.tar.gz` path. When omitted, writes an auto-named archive in cwd (falling back to `/tmp/` if cwd is not writable). |
| `--redact` | **Default (safe-by-default)**. Scrubs hostnames (`REDACTED-HOST`), serial numbers (across JSON, logs, `INDEX.txt`, `LIVE_SUMMARY.txt`, and `blackbox_boots.txt`), and binary serial dumps (`REDACTION_NOTICE.txt`). |
| `--raw-id` | Preserve hostnames and hardware serial numbers for internal fleet debugging (mutually exclusive with `--redact`). |
| `--no-collect` | Never trigger auto-collection; bundle only existing stored incidents. |
| `--config <PATH>` | Override `/etc/hwbox/hwbox.toml`. |
| `--state-dir <DIR>` | Override `/var/lib/hwbox`. |

**Archive Layouts (Deterministic `mtime=0`, `uid=0`, `gid=0`)**:
- **Single-Incident (`<incident_id>/`)**: `SUMMARY.txt`, `report.json` ([schemas/report-v1.schema.json](schemas/report-v1.schema.json)), `raw/*` (6 bounded snapshots), `doctor.json`, `api_status.json`, `config_redacted.toml`, `providers_redacted/*.toml` (plus `raw/blackbox_full.ring` & `raw/blackbox_boots.txt` when `--full-ring` is passed).
- **Multi-Incident (`hwbox-bundle-last{N}-{YYYYMMDDTHHMMSSZ}/`)**: `INDEX.txt` (cross-incident timeline table `Seq | Incident ID | Boot ID | Verdict | Attribution | OC Posture | SDC | Summary` + history pattern + doctor warnings), `index.json` (`BundleIndexV1`), shared `doctor.json` / `api_status.json` / `config_redacted.toml` / `providers_redacted/*.toml`, per-incident `incidents/<id>/{SUMMARY.txt, report.json, raw/*}`, plus optional `raw/blackbox_full.ring` & `raw/blackbox_boots.txt`.
- **Live Snapshot (`hwbox-live-{YYYYMMDDTHHMMSSZ}-{boot8}/`)**: `LIVE_SUMMARY.txt` (6 diagnostic blocks: Host & Uptime, Live Kernel & Userspace SDC, Hardware Health & OC Posture, Live Blackbox Tail, Doctor Warnings, Cmdline Flags), `live_report.json` (`LiveSnapshotV1`), `doctor.json`, `api_status.json`, `config_redacted.toml`, `providers_redacted/*.toml`, `raw/live_kernel_tail.log` (`<= 256 KiB`), `raw/mcelog_tail.log` (`<= 64 KiB`, if present), `raw/blackbox_live_tail.ring` (current-boot last ~5 min / up to 600 frames), plus optional `raw/blackbox_full.ring` & `raw/blackbox_boots.txt`.

> **Absolute Zero-Read PSK Defense**: Under **every** mode and flag combination—including `--last`, `--live`, `--full-ring`, and `--raw-id`—`hwbox bundle` **never** opens or reads `remote_udp.psk_file`. Both `config_redacted.toml` and `doctor.json` inspect the PSK file via `symlink_metadata()` only (recording file existence and permission bits such as `0600`), making accidental PSK leakage structurally impossible.

After creation, `hwbox bundle` prints the archive path, byte size, SHA-256 digest, and a ready-to-run verification command (`tar -tzf <path> && tar -xOzf <path> <root>/<SUMMARY|INDEX|LIVE_SUMMARY>.txt`).

---

### 5.5 `hwbox analyze` — Incident & Offline Ring Inspection

`hwbox analyze` operates in two strictly read-only modes: **incident analysis** and **direct `.ring` file inspection**.

#### Mode 1: Incident Report Analysis

```bash
sudo hwbox analyze [latest|<incident_id>] [--state-dir DIR] [--config PATH] [--json]
```

Prints the full verdict, confidence, conflicts, cross-source correlations, chronological timeline, primary/secondary evidence entries, `Userspace Crashes:` (`v0.5.0+`, when present), `blackbox_tail_summary`, and `SilentResetSummary` (when applicable). Pass `--json` to emit the structured JSON report.

#### Mode 2: Offline Blackbox Ring Inspection (`--ring`)

Works on local `/var/lib/hwbox/blackbox.ring`, archived `raw/blackbox_prev_tail.ring`, or remote receiver rings under `/var/lib/hwbox/receiver/<host>/blackbox.ring`. Strictly read-only (preserves byte-for-byte ring immutability):

```bash
# List all boots recorded in the ring with boot_hash, frame count, and UTC time span
sudo hwbox analyze --ring /var/lib/hwbox/blackbox.ring --list-boots

# Inspect the previous boot's last 10 seconds + dump the last 20 frames
sudo hwbox analyze --ring /var/lib/hwbox/blackbox.ring --prev-boot --tail-sec 10 --dump-frames 20

# Inspect a specific boot by its 64-bit hex boot_hash
sudo hwbox analyze --ring /var/lib/hwbox/blackbox.ring --boot-hash 0x1a2b3c4d5e6f7081 --tail-sec 30 --json
```

| Option | Description |
| :--- | :--- |
| `--ring <PATH>` | Analyze a binary 256-byte blackbox `.ring` file directly (cannot be combined with a positional incident ID). |
| `--list-boots` | Enumerate all distinct boots present in the ring file (newest-first order, boot hash, frame count, markers, start/end UTC). |
| `--prev-boot` | Select the second-newest boot in a multi-boot ring (ideal after a crash). |
| `--boot-hash <HEX>` | Select a specific boot by hex hash (with or without `0x` prefix). |
| `--tail-sec <1..300>` | Tail window length in seconds for summary statistics (default `10`). |
| `--dump-frames [N]` | Print a tabular dump of the last `N` frames in the selected boot (default `15`, max `120`). |
| `--idle-poll` | Explicitly apply the `idle=poll` load-waveform guard to an offline `.ring` file (requires `--ring`). |
| `--no-host-cmdline` | Disable automatic host `/proc/cmdline` `idle=poll` detection when analyzing the local host's default `<state_dir>/blackbox.ring` (requires `--ring`). |
| `--json` | Output structured JSON instead of formatted text. |

**Output Interpretation Notes**:
- Metrics that were not populated by the active provider (`presence_mask` bit `0`) are rendered as `-` (never fabricated as `0`).
- `Throttle Flags` explicitly distinguishes `0x00000000 (none)` (provider reported throttle telemetry and no flags were active) from `0x00000000 (not reported by provider)` (`PRESENCE_THROTTLE` bit was unset).
- `Missing Metrics` lists every metric absent from the selected tail window so operators immediately see telemetry coverage gaps.
- **Host `/proc/cmdline` `idle=poll` Auto-Guard (`v0.5.0+`)**: When `--ring` points to the local host's active `<state_dir>/blackbox.ring` and neither `--idle-poll` nor `--no-host-cmdline` is passed, `hwbox` reads local `/proc/cmdline` and automatically applies the `idle=poll` guard if active, annotating `Load Waveform:` with `(host /proc/cmdline idle=poll applied)` (and setting `idle_poll_applied` / `host_cmdline_idle_poll_applied` in JSON). Third-party offline `.ring` files are never affected by the local host's cmdline unless `--idle-poll` is passed explicitly.

---

### 5.6 `hwbox collect` — Early-Boot Forensic Collector

```bash
sudo hwbox collect [--config PATH] [--force] [--no-raw-snapshots] [--state-dir DIR]
```

| Option | Description |
| :--- | :--- |
| `--force` | Collect even if `/proc/sys/kernel/random/boot_id` matches the last collected `boot_id`. On same-boot `--force`, `hwbox` preserves the previous `prev_boot_id` and anchors `blackbox_prev_tail.ring` and `blackbox_tail_summary` to the previous boot. |
| `--no-raw-snapshots` | Skip saving the 6 bounded raw snapshot files under `incidents/<id>/raw/` (still writes `report.json`). |
| `--config <PATH>` | Override `/etc/hwbox/hwbox.toml`. |
| `--state-dir <DIR>` | Override `/var/lib/hwbox`. |
| `--history`, `--include-pre-install`, `--since-boots`, `--since-days`, `--collector-timeout`, `--total-timeout` | *(v0.7.0+)* Optional pre-install historical forensics and timeout controls embedded into `report.json` (see [docs/INTEGRATION-CONTRACT-0.7.0.md](docs/INTEGRATION-CONTRACT-0.7.0.md)). |

**What `collect` Captures**:
- Host identity (hostname, kernel release, arch, Kernel Lockdown mode, Secure Boot state), SMBIOS DMI, ACPI BERT + `data/BERT` (UEFI 2.10 CPER), `pstore` (`erst-*`, `dmesg-*`, `console-*`, `*.enc.z`), `kdump` (`/var/crash`), `wtmp`, `journald -b -1` and `-b 0 -k`, `watchdog/bootstatus`, EDAC, PCIe AER, NVMe SMART & Error Log + block `ioerr_cnt`, BMC IPMI Device ID / Chassis Status / Restart Cause / SEL (with 7 OEM PEN dictionaries and dual-clock 2-state alignment), chipset reset registers (AMD FCH / Intel PCH), previous-boot blackbox ring tail, and optional drop-in `baseline_command` snapshot.
- Saves up to 6 bounded raw snapshots (`<= 512 KiB` total budget per incident):
  1. `blackbox_prev_tail.ring` (`<= 600` frames / `300 s`)
  2. `prev_boot_journal_tail.log` (`120` lines / `64 KiB`)
  3. `prev_boot_kernel_err.log` (`100` lines / `64 KiB`)
  4. `curr_boot_kernel_head.log` (`250` lines / `64 KiB`)
  5. `wtmp_recent.json` (`10` records / `32 KiB`)
  6. `hwmon_snapshot.txt` (`32 KiB`)
- Enforces FIFO retention quota (`retention_max_incidents = 50` by default) to prevent disk exhaustion during reboot storms.

---

### 5.7 `hwbox doctor` — Readiness & Provider Verification

```bash
sudo hwbox doctor [--config PATH] [--json] [--state-dir DIR] [--test-providers]
```

| Option | Description |
| :--- | :--- |
| `--json` | Emit machine-readable `DoctorReport` JSON. |
| `--test-providers` | Actively execute configured `providers.d/*.toml` commands (and `baseline_command`), validating root-ownership trust rules, JSON pointer extraction, field counts, timeout headroom, and sampling cadence. |
| `--config <PATH>` | Override `/etc/hwbox/hwbox.toml`. |
| `--state-dir <DIR>` | Override `/var/lib/hwbox`. |

- **Zero-subprocess default**: Without `--test-providers`, `hwbox doctor` spawns **zero** external subprocesses and safely inspects `/dev/ipmi0`, ACPI `BERT`/`data/BERT`, `pstore`, `kdump`, persistent `journald`, EDAC, PCIe AER (automatically downgrading missing kernel AER sysfs counters to `info` when APEI/HEST Firmware-First handling is active, sharing the same helpers as `collect`), `watchdog`, `lockdown`, `kernel_cmdline` (`v0.4.1+`: flags low-latency / diagnostic-suppressing boot parameters `idle=poll`, `mce=ignore_ce`, `nmi_watchdog=0`, `nosoftlockup`, `noht` as `info`), `systemd_units` (`v0.5.0+`: pure sysfs/filesystem check reporting `info` if units are not installed, `ok` when both `hwbox-watch.service` and `hwbox-collect.service` are enabled in `multi-user.target.wants`, or `warn` with an exact `systemctl enable` hint if either is missing), `blackbox_ring`, `remote_udp` (standalone `hwbox doctor` checks `0600` permissions and `>= 16`-byte PSK length, whereas `hwbox bundle` uses a strictly metadata-only check with zero `open()`/`read()` syscalls on `psk_file`), and provider registration status (including live `native-linux` sysfs sensor inventory `hwmon_temp=...`, `powercap=...`, `cpufreq=...`, and `backfill_from_native_linux=enabled|disabled`).
- **Latency & cadence checks (`--test-providers`)**: Warns whenever a drop-in provider consumes `>= 55%` of `timeout_ms` or leaves `< 1500 ms` of headroom (with a recommended `timeout_ms`), and emits a cadence note when probe execution takes `>= 1400 ms`.

---

### 5.8 `hwbox events` — Cross-Incident Hardware Event Query

```bash
sudo hwbox events [--subsystem NAME] [--severity LEVEL] [--limit N] [--state-dir DIR] [--config PATH]
```

Scans stored incident reports and prints matching normalized events:
- `--subsystem NAME`: `cpu_mca`, `memory_edac`, `pcie_aer`, `storage_nvme`, `storage_block`, `bmc_ipmi`, `acpi_cper`, `kernel_crash`, `watchdog`, `chipset_reset`, `thermal_power`, `os_shutdown`.
- `--severity LEVEL`: `info`, `warning`, `error`, `fatal`.
- `--limit N`: maximum number of events to display.

Example:

```bash
sudo hwbox events --subsystem memory_edac --severity error --limit 20
```

---

### 5.9 `hwbox api` — Stable Single-Line JSON Automation API

```bash
sudo hwbox api <version|status|diagnostics|grab|latest|list|report> --api <V> [OPTIONS]
```

Designed for monitoring agents, orchestration tools, and fleet dashboards (full contract in [docs/API.md](docs/API.md), [docs/INTEGRATION-CONTRACT-0.8.0.md](docs/INTEGRATION-CONTRACT-0.8.0.md), [schemas/hwbox-api-v1.schema.json](schemas/hwbox-api-v1.schema.json), and [schemas/diagnostics-v1.schema.json](schemas/diagnostics-v1.schema.json)):
- **Strictly 0 stderr** on every code path (including invalid flags, bad arguments, missing incidents, or unsupported API versions).
- **Single-line JSON envelope** on stdout with `"ok"`, `"api"`, `"action"`, `"request_id"`, `"data"` / `"error"`.

| Action | Required / Optional Flags | Returns |
| :--- | :--- | :--- |
| `version` | `--api <V>` (accepts any positive int) | Supported API versions (`{"api_versions":[1]}`). |
| `status` | `--api 1` | `state_dir`, `incident_count`, `latest_incident_id`, `ring_exists`, `ring_valid_frames`, `last_seq`, `last_frame_age_s`, `active_provider_kind`, `provider_state` (`v0.4.1+`: skips trailing marker frames when resolving provider), plus optional `latest_attribution` (`v0.4.0+`, omitted when unset). |
| `diagnostics` *(v0.7.0+ / v0.8.0+)* | `--api 1 [--history\|--include-pre-install] [--since-boots <1..50>] [--since-days <1..365>] [--since-utc <TS>] [--until-utc <TS>] [--collectors <LIST>] [--since-baseline <FILE>] [--collector-timeout <DUR>] [--total-timeout <DUR>]` | Read-only `DiagnosticsSummaryV1` (`diagnostics-v1`): accurate `host_resources` (`/proc/meminfo` + `statvfs`), 18-collector 6-state health map, `boot_history`, optional `baseline_delta`, and deduplicated 6-category / 4-scope `fault_timeline`. Always exits **`0`** (`ok: true`) even when individual collectors degrade (`partial_degraded: true`). |
| `grab` *(v0.8.0+ / v0.9.0+ / v0.9.1+)* | `--api 1 [--format tar.gz\|tgz\|zip] [--lang zh\|en] [--redact-net] [--max-archive-bytes <SIZE>] [--neutral-root <NAME>] [--collectors <LIST>] [--context-json <PATH\|JSON>] [--correlation-id <ID>] [-o <PATH>] [--last <0..10>] [--no-full-ring] [--no-collect] [--redact\|--raw-id]` | Machine-readable support capture (`mode: "rw"`, 0 stderr) returning `ApiGrabSummaryData` (`output_path`, `archive_root`, optional `archive_format`, `size_bytes`, `sha256`, `truncation_report`, collector health summaries). |
| `latest` | `--api 1` | Summary/verdict of the most recent incident. |
| `list` | `--api 1 [--limit N]` | Chronological list (newest first) of stored incident IDs. |
| `report` | `--api 1 --incident <ID\|latest>` | Full stored `IncidentReport` JSON payload. |

Common optional flags: `--request-id <ID>`, `--state-dir <DIR>`, `--config <PATH>` (`--history`/`--since-boots`/`--since-days`/`--collector-timeout`/`--total-timeout` are also accepted on `check`, `collect`, `triage`, and `grab`).

```bash
# Recommended fast zero-subprocess baseline probe (exit 0)
sudo hwbox api diagnostics --api 1 --collector-timeout 5 --total-timeout 15

# Full pre-install historical fault forensics (exit 0 even on partial degradation)
sudo hwbox api diagnostics --api 1 --history --since-boots 5 --since-days 30 --collector-timeout 5 --total-timeout 20

sudo hwbox api status --api 1 --request-id req-001
sudo hwbox api latest --api 1
sudo hwbox api list --api 1 --limit 10
sudo hwbox api report --api 1 --incident latest
```

---

### 5.10 `hwbox watch` — Continuous Blackbox Daemon

```bash
sudo hwbox watch [--config PATH] [--once] [--state-dir DIR]
```

Normally managed by `hwbox-watch.service`. Use `--once` for a single diagnostic sample tick:
- Writes a `MARKER_WATCH_START` frame on startup, samples telemetry every `watch_interval_ms` (`1000 ms` default) through the 5-level provider cascade, writes IEEE 802.3 CRC-32 (`0xEDB88320`) protected 256-byte frames to `<state_dir>/blackbox.ring`, and optionally forwards 364-byte HMAC-SHA256 packets to `[remote_udp].targets`.
- Monitors `/dev/kmsg`, EDAC deltas, PCIe AER deltas, thermal throttling, BMC SEL watermarks (every 60 s), and NVMe health (every 5 min or immediately on NVMe/BDF fault triggers). On a fatal hardware fault, immediately writes a `FRAME_TYPE_FAULT_PULSE` (`MARKER_RUNTIME_FAULT`) frame and freezes an immutable `RuntimeFault` incident in `IncidentStore`.
- On shutdown (`SIGTERM`/`SIGINT`), distinguishes a clean service restart (`MARKER_SERVICE_STOP`) from a host reboot/shutdown (`MARKER_SHUTDOWN_SIGNAL`) and flushes the ring cleanly.

---

### 5.11 `hwbox receiver` — Authenticated Multi-Host Remote UDP Receiver

```bash
sudo hwbox receiver [OPTIONS]
```

| Option | Default | Description |
| :--- | :--- | :--- |
| `--bind <ADDR:PORT>` | `127.0.0.1:51400` | Local IP and UDP port to bind. |
| `--data-dir <DIR>`, `--out <DIR>` | `/var/lib/hwbox/receiver` | Root directory for per-host rings (`<data-dir>/<hostname>/blackbox.ring`). |
| `--psk-file <PATH>` | *(none)* | Path to pre-shared key (`chmod 600`, `>= 16` bytes) for HMAC-SHA256 verification. |
| `--require-auth` | `false` | Reject unauthenticated or legacy unsigned `HWBX` packets (recommended whenever binding non-loopback interfaces). |
| `--ring-size-mib <1..64>` | `4` | Fixed ring buffer size per remote host in MiB (`1`–`64`). |
| `--max-hosts <N>` | `256` | Maximum distinct remote hosts tracked (enforced before allocating disk or memory). |
| `--rate-limit-pps <N>` | `20` | Per-host token-bucket packet rate limit (packets per second). |
| `--max-packets <N>` | *(unlimited)* | Stop cleanly after receiving `N` valid packets (useful for tests/verification). |
| `--timeout-ms <MS>` | *(unlimited)* | Exit cleanly after `MS` milliseconds (useful for smoke tests). |
| `--config <PATH>` | *(none)* | Optional config file path (defaults to `4 MiB` ring size unless `--config <PATH>` is explicitly provided). |

---

## 6. Telemetry Provider Chain & Custom `exec-json` Drop-in Guide

`hwbox watch` automatically discovers the richest available telemetry source through a **5-level priority cascade** with automatic fallback (`ingest_stale_timeout_ms = 3000` by default):

| Priority | Provider Kind | Transport / Source | Notes |
| :---: | :--- | :--- | :--- |
| **1** | `PROVIDER_INGEST` | Unix `SOCK_DGRAM` at `/run/hwbox/ingest.sock` | Zero-copy binary `256 B` `IngestFrameV1` push from an external monitor daemon (Channel B). Falls back if no frame arrives within `ingest_stale_timeout_ms`. |
| **2** | `PROVIDER_EXEC_JSON` | `/etc/hwbox/providers.d/*.toml` & `/usr/lib/hwbox/providers.d/*.toml` | Trusted root-owned CLI probes returning JSON on stdout (Channel A). Sorted by ascending `priority` (lower value = higher priority). |
| **3** | `PROVIDER_TURBOSTAT` | Resident `turbostat --Summary --quiet` | Auto-enabled when `turbostat` is in `PATH` and `enable_turbostat = true`. |
| **4** | `PROVIDER_SENSORS` | `sensors -j` | Non-overwriting supplement filling any missing CPU/DIMM/VRM temperatures when `enable_sensors = true`. |
| **5** | `PROVIDER_NATIVE` | Pure-Rust `/sys/class/hwmon` (`k10temp`/`coretemp`), `thermal_zone*` CPU fallback, `powercap`, `cpufreq`, `/proc/stat`, `/proc/meminfo` | Always-available zero-dependency fallback and field-level backfill source (`v0.5.0+`). |

### Field-Level Native Linux Telemetry Backfill (`v0.5.0+`)

When a higher-priority provider (`PROVIDER_INGEST`, `PROVIDER_EXEC_JSON`, or `PROVIDER_TURBOSTAT`) succeeds but omits certain channels (leaving their `presence_mask` bits at `0`), `hwbox watch` automatically fills ONLY the missing fields from pure-Rust `native_linux` (`hwmon` `k10temp`/`coretemp`, `sys/class/thermal/thermal_zone*` CPU fallback, `intel-rapl`, `cpufreq`, `/proc/stat`, `/proc/meminfo`):

```toml
# /etc/hwbox/hwbox.toml (default: true; omit [telemetry] to keep enabled)
[telemetry]
backfill_from_native_linux = true
```

- **Strict non-overwrite guarantee**: Primary provider values are NEVER overwritten; if the primary provider already reports either `core_mhz_avg` or `core_mhz_max`, `native_linux` skips `cpufreq` completely so primary frequencies are never shadowed.
- **Preserved identity & clean `SIGTERM`**: `provider_kind` and `provider_state` always reflect the primary provider (never fabricated as `fallback`), and pending `SIGTERM`/`SIGINT` immediately skips backfill.
- **Opt-out & inspection**: Set `backfill_from_native_linux = false` to disable backfill after Level 1–3 succeeds; run `sudo hwbox doctor` to inspect `native-linux` sysfs sensor inventory and active backfill state.

### Ready-to-Copy Drop-In Example (`/etc/hwbox/providers.d/10-monitor.toml`)

If you already run a hardware monitoring CLI (for example `/usr/local/bin/hw-probe`) that can output a JSON snapshot, integrate it with zero code changes by placing a drop-in file at `/etc/hwbox/providers.d/10-monitor.toml` (see also [deploy/providers.d.example/90-custom-json.toml.example](deploy/providers.d.example/90-custom-json.toml.example)):

```toml
# /etc/hwbox/providers.d/10-monitor.toml
name = "hw-probe"
priority = 10
enabled = true
command = ["/usr/local/bin/hw-probe", "--json"]
baseline_command = ["/usr/local/bin/hw-probe", "--info-json"]

# Default timeout_ms is 4000 ms (baseline_command enforces a 5000 ms minimum floor).
# Increase if your multi-socket or BMC-backed probe takes > 2000 ms under full CPU load.
timeout_ms = 4000
require_root_owned = true
ok_pointer = "/ok"

[map]
# Power (Watts -> mW)
pkg_power_w = ["sum:/data/sockets/*/pkg_power_w", "/metrics/cpu/package_power_w"]
dram_power_w = ["sum:/data/sockets/*/dram_power_w", "/metrics/memory/dram_power_w"]
psu_input_w = ["sum:/data/psus/*/input_power_w", "/metrics/psu/input_power_w"]
ppt_limit_w = ["sum:/data/sockets/*/ppt_limit_w", "/metrics/cpu/ppt_limit_w"]

# Thermal (deg C -> mC)
cpu_temp_max_c = ["max:/data/sockets/*/temp_c", "/metrics/cpu/max_temp_c"]
tjmax_c = ["min:/data/sockets/*/tjmax_c", "/metrics/cpu/tjmax_c"]
dimm_temp_max_c = ["max:/data/dimms/*/temp_c", "/metrics/memory/max_temp_c"]
vrm_temp_max_c = ["max:/data/vrms/*/temp_c", "/metrics/vrm/max_temp_c"]

# Clocks (MHz / MT/s)
core_mhz_avg = ["avg:/data/sockets/*/core_mhz_avg", "/metrics/cpu/core_mhz_avg"]
core_mhz_max = ["max:/data/sockets/*/core_mhz_max", "/metrics/cpu/core_mhz_max"]
uncore_mhz = ["max:/data/sockets/*/uncore_mhz", "/metrics/cpu/uncore_mhz"]
mem_mts = ["max:/data/memory/speed_mts", "/metrics/memory/speed_mts"]

# Voltage (Volts -> mV; optional vcore_mv accepts millivolts directly if vcore_v yields None)
vcore_v = ["max:/data/sockets/*/vcore/*/v", "max:/data/sockets/*/vid_v"]
# vcore_mv = ["max:/data/sockets/*/vcore_mv", "/metrics/cpu/vcore_mv"]

# Utilization (0..100 % -> 0..10000 bp)
cpu_busy_pct = ["avg:/data/sockets/*/busy_pct", "/metrics/cpu/busy_pct"]
mem_used_pct = "/metrics/memory/used_pct"

# Throttle & Hardware Alert Flags (sets PRESENCE_THROTTLE when any source resolves)
prochot_bool = ["any_true:/data/sockets/*/prochot", "/metrics/cpu/prochot_active"]
throttle_text = "/metrics/cpu/throttle_status"
throttle_bool = ["any_eq:throttling:/data/sockets/*/thermal_state", "any_true:/data/sockets/*/throttling"]
power_limit_bool = ["any_true:/data/sockets/*/power_limited", "/metrics/cpu/power_limit_active"]
psu_arrangement_kind = ["/data/psu/arrangement_kind", "/metrics/psu/redundancy_state"]
vrm_alert_bool = ["any_true:/data/vrms/*/alert", "/metrics/vrm/alert_active"]
fan_fault_bool = ["any_true:/data/fans/*/fault", "/metrics/fans/fault_active"]

# Optional OC / Undervolt Posture Metadata (v0.4.0+; stored in provider_oc_baseline.json sidecar,
# leaving the 256-byte IngestFrameV1 wire layout 100% frozen; ppt_limit_w above is reused too)
# oc_active = ["/metrics/oc/active", "/data/oc/active"]                         # bool
# vcore_offset_mv = ["/metrics/oc/vcore_offset_mv", "/data/oc/vcore_offset_mv"] # mV (-1000..=1000, negative = undervolt)
# co_profile = ["/metrics/oc/co_profile", "/data/oc/co_profile"]                # string (<= 64 B UTF-8)
# bclk_mhz = ["/metrics/oc/bclk_mhz", "/data/oc/bclk_mhz"]                      # MHz (80.0..=150.0)
# fclk_mhz = ["/metrics/oc/fclk_mhz", "/data/oc/fclk_mhz"]                      # MHz (400..=4000)
```

### Executable Trust & Permission Rules (`require_root_owned = true`)

Because `hwbox-watch.service` runs as `root`, `require_root_owned = true` (the default) strictly verifies `command[0]` (and `baseline_command[0]`, if set) before execution:
1. Must be an **absolute path** (e.g. `/usr/local/bin/hw-probe`).
2. Must **not** be a symlink (`lstat` regular file only).
3. Must be owned by **`root:root`** (`uid == 0`).
4. Must **not** be group-writable or world-writable (`(mode & 0o022) == 0`, e.g. `chmod 0755`).

```bash
sudo chown root:root /usr/local/bin/hw-probe
sudo chmod 0755 /usr/local/bin/hw-probe
```

### `[map]` Expression Syntax & Supported Physical Quantities

Every `[map]` key accepts either a single expression string or an ordered fallback list (`["expr1", "expr2"]`). Supported expression prefixes:
- `/a/b/c` — Direct RFC 6901 JSON Pointer lookup.
- `sum:/path/*/field`, `max:/path/*/field`, `min:/path/*/field`, `avg:/path/*/field` — Aggregate over matched finite numbers (supports nested `*` wildcards, bounded at 4,096 visited nodes).
- `any_true:/path/*/flag` — True if any matched boolean is `true`.
- `any_eq:<lit>:/path/*/state` — Case-insensitive string match against `<lit>`.

Missing paths or `null` values cleanly yield `None` and leave the corresponding `presence_mask` bit cleared (`0`)—`hwbox` never fabricates `0`.

| Category | `[map]` Keys | Ring Storage Unit / Behavior |
| :--- | :--- | :--- |
| **Power** | `pkg_power_w`, `dram_power_w`, `psu_input_w`, `ppt_limit_w` | Watts -> milliwatts (`mW`) |
| **Thermal** | `cpu_temp_max_c`, `tjmax_c`, `dimm_temp_max_c`, `vrm_temp_max_c` | °C -> millidegrees (`mC`) |
| **Clocks** | `core_mhz_avg`, `core_mhz_max`, `uncore_mhz`, `mem_mts` | `MHz` / `MT/s` |
| **Voltage** | `vcore_v`, `vcore_mv` | Volts -> `mV` (or direct `mV` fallback) |
| **Utilization** | `cpu_busy_pct`, `mem_used_pct` | `0..100 %` -> `0..10000 bp` |
| **Throttle & Alerts** | `prochot_bool`, `throttle_text`, `throttle_bool`, `power_limit_bool`, `psu_arrangement_kind`, `vrm_alert_bool`, `fan_fault_bool` | Sets `throttle_flags` bitmask & `PRESENCE_THROTTLE` |
| **OC Metadata *(optional, v0.4.0+)*** | `oc_active`, `vcore_offset_mv` (`-1000..=1000` mV), `co_profile` (`<= 64 B`), `bclk_mhz` (`80.0..=150.0` MHz), `fclk_mhz` (`400..=4000` MHz), `ppt_limit_w` (`10.0..=3000.0` W) | Persisted cross-boot in `<state_dir>/provider_oc_baseline.json` (`<= 16 KiB`, max 4 boots, mode `0644`); **256B `IngestFrameV1` ABI remains 100% frozen** |

- **Cross-Boot OC Sidecar (`provider_oc_baseline.json`)**: Whenever `hwbox watch` observes any of the 6 optional OC metadata fields (from `baseline_command` on startup or live `exec-json` ticks), it atomically records them under the current `boot_id_hash` in `<state_dir>/provider_oc_baseline.json` (`<= 16 KiB`, retaining up to 4 boots, rejecting symlinks). On the next boot, `hwbox collect` reads the previous boot's entry to feed `oc_posture` and fault attribution. Out-of-range or absent fields cleanly resolve to `None` without affecting regular telemetry, and `hwbox doctor --test-providers` displays any extracted `oc_meta` for verification.

### Live Verification & Timeout Tuning

Always validate a new drop-in with `hwbox doctor --test-providers` before restarting `hwbox-watch.service`:

```bash
sudo hwbox doctor --test-providers
sudo systemctl restart hwbox-watch.service
```

Check `elapsed_ms`, `fields_populated`, and any `latency_warning` or `cadence_note`. The default `timeout_ms = 4000` provides comfortable headroom for multi-socket or BMC-backed probes; if `doctor --test-providers` prints a recommended timeout, update `timeout_ms` accordingly.

### Channel B: High-Frequency Unix Datagram Ingest (`/run/hwbox/ingest.sock`)

For sub-second or zero-subprocess telemetry pushing directly from a resident C or Rust daemon, use the binary `256 B` `hwbox-ingest-v1` Unix datagram protocol:
- Protocol specification: [docs/PROVIDER-PROTOCOL.md](docs/PROVIDER-PROTOCOL.md)
- C header: [schemas/ingest-v1.h](schemas/ingest-v1.h)
- Reference clients: [examples/ingest_client_c.c](examples/ingest_client_c.c) and [examples/ingest_client_rust.rs](examples/ingest_client_rust.rs)

---

## 7. Remote UDP Mirroring & Central Receiver (`hwbox-receiver.service`)

If a server loses power instantaneously (for example, PSU OCP trip or VRM protection), the final 1–2 seconds of local disk writes may never flush to NVMe/SATA before power cuts out. Remote UDP mirroring sends every 256-byte frame wrapped in a 364-byte HMAC-SHA256 authenticated packet (`hwbox-udp-v1`, see [schemas/udp-v1.h](schemas/udp-v1.h)) to one or more central receiver hosts in real time.

> All IP addresses below use **RFC 5737** documentation addresses (`192.0.2.10`). Replace them with your management-network receiver IP.

### Step 1: Generate and Distribute a `0600` Pre-Shared Key (PSK)

Generate a random key of at least 16 bytes (32 random bytes / 64 hex characters recommended) on the central receiver host and securely copy it to monitored nodes:

```bash
# On the central receiver host (192.0.2.10)
sudo install -d -m 0755 /etc/hwbox
sudo sh -c 'umask 077 && openssl rand -hex 32 > /etc/hwbox/remote_udp.psk'
sudo chown root:root /etc/hwbox/remote_udp.psk
sudo chmod 0600 /etc/hwbox/remote_udp.psk
```

Copy `/etc/hwbox/remote_udp.psk` to each monitored node with identical ownership (`root:root`) and permissions (`chmod 0600`).

### Step 2: Configure the Central Receiver (`hwbox-receiver.service`)

`hwbox-receiver.service` is installed **disabled** by default and binds `127.0.0.1:51400`. Create a systemd override to bind your management interface with `--psk-file` and `--require-auth`:

```bash
sudo systemctl edit hwbox-receiver.service
```

Add the following drop-in snippet:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/hwbox receiver --bind 192.0.2.10:51400 --data-dir /var/lib/hwbox/receiver --psk-file /etc/hwbox/remote_udp.psk --require-auth
```

Open UDP port `51400` from your management subnet only and start the receiver:

```bash
# Example firewalld rule (EL8/9/10)
sudo firewall-cmd --permanent --add-port=51400/udp
sudo firewall-cmd --reload

# Enable and start receiver
sudo systemctl daemon-reload
sudo systemctl enable --now hwbox-receiver.service
systemctl status hwbox-receiver.service
```

### Step 3: Enable `[remote_udp]` on Monitored Nodes

Edit `/etc/hwbox/hwbox.toml` on each monitored node (for example `node-01`):

```toml
[remote_udp]
enabled = true
targets = ["192.0.2.10:51400"]
psk_file = "/etc/hwbox/remote_udp.psk"
hostname_override = "node-01"
send_every_n_frames = 1
```

Restart `hwbox-watch.service` and confirm no warnings in `hwbox doctor`:

```bash
sudo systemctl restart hwbox-watch.service
sudo hwbox doctor
```

### Step 4: Inspect Captured Remote Rings Offline

Each sending host gets its own pre-allocated ring file under `/var/lib/hwbox/receiver/<hostname>/blackbox.ring`. Even if `node-01` never boots again, inspect its final seconds on the receiver host:

```bash
sudo hwbox analyze --ring /var/lib/hwbox/receiver/node-01/blackbox.ring --list-boots
sudo hwbox analyze --ring /var/lib/hwbox/receiver/node-01/blackbox.ring --tail-sec 15 --dump-frames 20
```

---

## 8. Troubleshooting & FAQ

### `tight timeout headroom` / `cadence_note` in `hwbox doctor --test-providers`

**Symptom**: `hwbox doctor --test-providers` prints a latency warning indicating that your drop-in command consumed `>= 55%` of `timeout_ms` (or left `< 1500 ms` of headroom), or a cadence note because execution took `>= 1400 ms`.

**Cause & Fix**:
- Under heavy CPU or BMC load, probe execution time can double. Increase `timeout_ms` in `/etc/hwbox/providers.d/<name>.toml` to at least the `recommended_timeout_ms` suggested by `doctor` (default is `4000 ms`; `6000`–`8000 ms` is typical for slow IPMI-backed scripts).
- If your probe consistently takes `> 1400 ms`, consider switching to a faster subset of flags or using Channel B (`/run/hwbox/ingest.sock`) to push pre-sampled frames asynchronously.

### `APEI/HEST firmware-first` Note on `pcie_aer` & `edac_sysfs`

**Symptom**: `hwbox doctor` reports `pcie_aer` with status `info` mentioning APEI/HEST Firmware-First handling, or `hwbox api diagnostics` reports `edac_sysfs` / `pcie_aer_sysfs` as `disabled` (`HardwareHealthSummary.ecc = firmware_first`).

**Cause & Fix**: This is **normal and expected** on enterprise server platforms where BIOS/UEFI owns PCIe AER and memory ECC reporting via ACPI HEST Firmware-First mode. In Firmware-First mode, the Linux kernel does not populate sysfs `aer_dev_*` or `edac/mc*` counters because firmware routes hardware errors into ACPI BERT/GHES CPER tables, `rasdaemon`, and BMC SEL—all of which `hwbox` decodes natively (`disabled` never marks a host `partial_degraded`). No action is required unless you intentionally prefer OS-native handling (see [docs/BIOS-GUIDE.md](docs/BIOS-GUIDE.md)).

### `bmc_sel_dual_clock_detected` in Incident Reports or Triage Output

**Symptom**: `bmc_clock.dual_clock_detected = true` appears in `report.json` or `triage` mentions dual-clock BMC SEL alignment.

**Cause & Fix**: Your BMC's internal RTC differed significantly from host UTC (`|delta_s| >= 1800 s`) across part of the SEL history (commonly when a BMC boots with an unsynchronized clock and later syncs via NTP, or vice versa). `hwbox` automatically applies 2-state deterministic dynamic programming to keep SEL records monotonically ordered without producing future timestamps. To eliminate future drift, configure NTP or host-to-BMC time synchronization in your BMC settings.

### `Throttle Flags: 0x00000000 (not reported by provider)`

**Symptom**: `hwbox analyze` or `hwbox triage` prints `Throttle Flags: 0x00000000 (not reported by provider)` instead of `(none)`.

**Cause & Fix**: The active telemetry provider did not populate any throttle/alert field (`PRESENCE_THROTTLE` bit = `0`). `hwbox` refuses to fabricate a clean "no throttling" status when it was never measured. To populate throttle flags, enable `turbostat`, map at least one throttle key (`prochot_bool`, `throttle_bool`, `throttle_text`, `power_limit_bool`, `vrm_alert_bool`, `fan_fault_bool`) in your `exec-json` drop-in, or set `PRESENCE_THROTTLE` in a Channel B ingest client.

### `/dev/ipmi0 not found` Warning and `ipmi_si` OOB Hint

**Symptom**: `hwbox doctor` warns `/dev/ipmi0 not found` or `hwbox triage` displays an IPMI/OOB hint.

**Cause & Fix**:
- On servers with an onboard BMC, ensure kernel modules `ipmi_si` and `ipmi_devintf` are loaded:
  ```bash
  sudo modprobe ipmi_si ipmi_devintf
  ls -l /dev/ipmi0
  ```
- Persist module loading across reboots via `/etc/modules-load.d/ipmi.conf`.
- On workstations or VMs without a BMC, this warning is harmless—`hwbox` continues collecting ACPI BERT, pstore, EDAC, PCIe AER, NVMe, chipset reset, watchdog, journald, wtmp, and blackbox ring data normally.

### SELinux & CentOS 7.9 (EL7) Notes

- **SELinux**: Because `hwbox` installs under standard FHS locations (`/usr/bin/hwbox`, `/etc/hwbox`, `/var/lib/hwbox`, `/run/hwbox`) and uses only read-only sysfs/procfs/device reads, default `targeted` SELinux policy on Rocky Linux 8/9/10 works out of the box. If you place a custom drop-in binary outside `/usr/local/bin` or `/usr/bin`, ensure it has an executable label (`bin_t`, e.g. `chcon -t bin_t /path/to/probe` or `semanage fcontext` + `restorecon`).
- **CentOS 7.9 (EL7)**: The release RPM is built with EL7-compatible `w2.xzdio` payload compression (`AutoReqProv: no`, zero `rpmlib(PayloadIsZstd)` / `rpmlib(LargeFiles)` requirements) and ships a statically linked musl binary requiring no modern `glibc`. In `v0.5.0+`, all three base systemd units contain strictly universal `systemd 219`-clean directives (`ProtectSystem=full`, zero `MemoryMax`/`StateDirectory` parse warnings), while post-install deploys `*.el7.conf` (`MemoryLimit=64M/128M`) into `10-hwbox-hardening.conf` and applies `85-hwbox.preset` on fresh installs. Note that kernels older than Linux `5.10` may expose `/sys/firmware/acpi/tables/BERT` without `/sys/firmware/acpi/tables/data/BERT`; `hwbox` flags this cleanly as `bert_data_unavailable_old_kernel` without ever touching `/dev/mem`. EL7 `3.10` `IP:`/`RIP:` Oops traces are parsed natively, and hosts lacking RAPL sysfs power telemetry automatically record `OcPosture.power_baseline_observed = false` (`partial_baseline_no_power_telemetry`) with reduced partial-stock attribution weights.

---

## 9. Development, Testing & License

### Local Verification & Test Suite

```bash
# Format, clippy (warnings denied), and full workspace unit + E2E integration tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked

# Clean-room, unsafe-boundary, dependency, packaging/CI, bilingual README, and LF gate
python3 tests/audit_cleanroom.py

# JSON Schema & C-header ABI structural gate
python3 tests/validate_schemas.py
```

### Documentation & Schema Reference

- [docs/INTEGRATION-CONTRACT-0.8.0.md](docs/INTEGRATION-CONTRACT-0.8.0.md) — Downstream node integration contract for `hwbox v0.8.0+` (`api diagnostics`, `api grab`, 18 collectors, budgets, neutral root, baseline deltas)
- [docs/INTEGRATION-CONTRACT-0.7.0.md](docs/INTEGRATION-CONTRACT-0.7.0.md) — Baseline `hwbox v0.7.0` downstream node integration contract (17 collectors, `--history`, timeout/degradation semantics, EL7 notes)
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Internal crate layout, ring format, pure-Rust SQLite 3 + WAL reader, correlation rules, and P0–P4 classifier design
- [docs/BIOS-GUIDE.md](docs/BIOS-GUIDE.md) — Recommended server BIOS/UEFI RAS, WHEA/APEI BERT, pstore, watchdog, BMC SEL, and optional `--history` host readiness settings
- [docs/API.md](docs/API.md) — Automation CLI API v1 specification and error codes
- [docs/PROVIDER-PROTOCOL.md](docs/PROVIDER-PROTOCOL.md) — Channel A (`exec-json`) & Channel B (`hwbox-ingest-v1` Unix datagram) protocol reference
- [schemas/diagnostics-v1.schema.json](schemas/diagnostics-v1.schema.json), [schemas/live-report-v1.schema.json](schemas/live-report-v1.schema.json), [schemas/report-v1.schema.json](schemas/report-v1.schema.json), [schemas/event-v1.schema.json](schemas/event-v1.schema.json), [schemas/hwbox-api-v1.schema.json](schemas/hwbox-api-v1.schema.json), [schemas/grab-manifest-v1.schema.json](schemas/grab-manifest-v1.schema.json), [schemas/check-report-v1.schema.json](schemas/check-report-v1.schema.json) — Draft-07 JSON Schemas
- [schemas/ingest-v1.h](schemas/ingest-v1.h), [schemas/udp-v1.h](schemas/udp-v1.h) — C ABI wire headers
- [CHANGELOG.md](CHANGELOG.md) — Full release history

### License

Licensed under the [Apache License, Version 2.0](LICENSE).
