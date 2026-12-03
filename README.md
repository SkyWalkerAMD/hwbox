# hwbox

**Read-Only Linux Hardware Fault Blackbox & Reboot Root-Cause Analyzer**
**只读型 Linux 硬件故障黑匣子与重启根因分析工具**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Version: 0.3.2](https://img.shields.io/badge/Version-0.3.2-green.svg)](CHANGELOG.md)

---

## Overview / 项目概述

`hwbox` is a vendor-neutral, clean-room, single-binary Rust tool built for production Linux servers and high-frequency / overclocked workstations. It combines:

1. **Early-boot forensic collection (`hwbox collect`)**: Automatically captures and correlates ACPI BERT/CPER, `pstore` (ERST / dmesg / zlib-compressed `.enc.z`), `kdump`, BMC IPMI SEL & chassis status, SMBIOS DMI (Type 17/38), EDAC memory counters, PCIe AER & link width, NVMe SMART / Error Log, watchdog `bootstatus`, `wtmp`, previous-boot `journald`, chipset reset registers, and the pre-crash telemetry blackbox ring.
2. **Continuous low-overhead blackbox watcher (`hwbox watch`)**: Records 256-byte CRC32-protected `hwbox-ingest-v1` telemetry frames into a fixed-size pre-allocated ring buffer (`/var/lib/hwbox/blackbox.ring`), optionally mirrors frames via non-blocking UDP to an off-box receiver, monitors `/dev/kmsg`, EDAC CE storms, PCIe AER bursts, and NVMe faults, and freezes immutable runtime incident reports when severe faults occur.
3. **Deterministic P0-P4 Root-Cause Classification**: Correlates multi-subsystem evidence across PCIe BDFs, SMBIOS handles, DIMM locators, and calibrated Host-BMC timestamps to separate graceful reboots, PSU/VRM/thermal trips, hardware MCE/ECC/PCIe fatal faults, kernel panics, and silent hard resets.

`hwbox` 是一款面向 Linux 生产服务器与高频/超频工作站的厂商中立、单文件只读硬件故障取证与重启根因分析工具（Rust 编写，支持静态 musl 单文件部署与跨发行版 RPM/DEB 包，CI 容器矩阵覆盖 CentOS 7.9、Rocky Linux 8/9/10、Debian 12、Ubuntu 22.04/24.04/26.04）。通过启动早期取证（含深度 UEFI 2.10 CPER 解析与多厂商服务器主板 OEM SEL 字典）、常驻低开销 256 字节定长黑匣子环形缓冲（含可选 HMAC-SHA256 认证异机 UDP 镜像）以及 P0–P4 根因分级分类器，帮助运维与硬件工程师在无损、不破坏固件状态的前提下快速定位异常重启与硬件故障。

---

## Read-Only & Secure Boot / Kernel Lockdown Safety Design / 只读安全与内核锁定边界

`hwbox` is engineered around strict read-only and minimal-trust guarantees:

- **`#![forbid(unsafe_code)]` across 3 of 4 workspace crates**: `hwbox-proto`, `hwbox-decode`, and `hwbox-cli` forbid `unsafe` at the crate root. Only `hwbox-os` contains minimal `unsafe` wrappers for Linux `ioctl` / signal handlers, each audited with a `// SAFETY:` proof and zero `std::mem::transmute`.
- **Zero `/dev/mem` and zero `/dev/port` access**: `hwbox` never opens or mmaps `/dev/mem` or `/dev/port`. Under UEFI Secure Boot and Linux Kernel Lockdown (`[integrity]` or `[confidentiality]`), chipset register probing automatically degrades cleanly to `skipped` without errors or kernel taint.
- **Non-destructive IPMI access**: `/dev/ipmi0` immediately disables asynchronous event draining via `IPMICTL_SET_GETS_EVENTS_CMD(0)` so other system daemons never lose BMC events. Only 6 strictly read-only NetFn/Cmd pairs are whitelisted (`GetDeviceId`, `GetChassisStatus`, `GetSystemRestartCause`, `GetSelInfo`, `GetSelTime`, `GetSelEntry`), capped by a 2-second per-command timeout and a 15-second session deadline.
- **Non-destructive NVMe reads**: NVMe controller admin commands open read-only (`O_RDONLY | O_CLOEXEC`) and enforce `RAE=1` (Retain Asynchronous Event, bit 15 of CDW10) on every `Get Log Page` call so firmware asynchronous event notifications are never cleared.
- **No async runtime, no SQLite, no C runtime dependencies**: Pure synchronous Rust (`std`), compiled statically against `x86_64-unknown-linux-musl` with `lto = "fat"` and `panic = "abort"`.

---

## 5-Level Telemetry Cascade / 五级遥测提供者级联

`hwbox watch` selects the highest-priority healthy telemetry provider automatically and falls back seamlessly without ever fabricating `0` for absent sensors (missing metrics always keep their `presence_mask` bit at `0`):

| Priority | Provider (`provider_kind`) | Transport / Source | Fallback Behavior |
| --- | --- | --- | --- |
| **1** | `ingest` (`1`) | Unix Datagram socket (`/run/hwbox/ingest.sock`) carrying 256B `hwbox-ingest-v1` frames | Falls back if no valid frame arrives within `ingest_stale_timeout_ms` (default `3000 ms`) |
| **2** | `exec_json` (`2`) | Drop-in executables configured in `/etc/hwbox/providers.d/*.toml` (`ok_pointer`, wildcard aggregation `sum:`/`max:`/`min:`/`avg:`/`any_true:`/`any_eq:`, nested `*`, ordered fallback pointer lists, 4096-node cap) | Enforces root ownership & non-writable mode (`0o022`), clean env, monotonic timeout; falls back if command fails or `ok_pointer` is `false`; verify live via `hwbox doctor --test-providers` |
| **3** | `turbostat` (`3`) | Resident `turbostat --Summary --quiet` child process | Dynamic header column binding; falls back if binary is absent or exits |
| **4** | `sensors` (`4`) | Supplemental `sensors -j` overlay | Fills only missing temperature channels (VRM/DIMM/board); never overwrites higher-priority values |
| **5** | `native_linux` (`5`) | Pure-Rust sysfs/procfs reader (`hwmon`, `intel-rapl` with wraparound handling, `cpufreq`, `/proc/stat`, `/proc/meminfo`) | Always available baseline fallback |

---

## P0–P4 Reboot & Incident Classification / P0–P4 重启根因分级

Every `boot_collect` report is evaluated deterministically from `P0` through `P4`, recording `confidence` (`high` / `medium` / `low`), `primary_evidence_ids`, `secondary_evidence_ids`, optional `recovered_via`, universal `blackbox_tail_summary` (whenever target-boot frames exist), and any cross-tier `conflicts`. Confirmed `P1`/`P2` hardware fatal faults (`CATERR`/`MCE`/`CPER`/`EDAC UE`/thermal/PSU) take precedence over `P0 remote_bmc_reset` (recording `verdict.recovered_via = "remote_bmc_reset"`), while non-PID-1 `systemd[<pid!=1>]:` user-session shutdown lines and stale journal shutdowns superseded by subsequent activity never trigger false `P0` verdicts:

| Priority | Categories (`RebootCategory`) | Representative Evidence |
| --- | --- | --- |
| **P0** | `graceful_shutdown`, `remote_bmc_reset` | `wtmp` shutdown record, `journald -b -1` PID 1 systemd shutdown chain (within terminal activity window), blackbox shutdown marker, IPMI Chassis Control restart cause (when no P1/P2 hardware fault occurred) |
| **P1** | `power_loss`, `psu_failure`, `thermal_trip`, `vrm_protection` | IPMI `AC_FAILED` (timestamped or without competing timestamped P2 fault) / `POWER_OVERLOAD` / `POWER_FAULT`, BMC SEL PSU/VRM/THERMTRIP, AMD FCH `S5_RESET_STATUS` Bit 0/9 `THERMAL_TRIP`, watchdog `OVERHEAT` / `POWERUNDER` / `POWEROVER`, last-10s blackbox `PROCHOT` / `VRM_ALERT` / `PSU_REDUNDANCY_LOST` / `cpu_temp >= tjmax - 2°C` |
| **P2** | `hw_mce_fatal`, `memory_ecc_ue`, `pcie_fatal`, `sync_flood`, `runtime_hardware_fault` | ACPI BERT/ERST CPER Fatal records, IPMI `CATERR`/`IERR`, EDAC UE, PCIe AER Fatal / DPC, AMD FCH `S5_RESET_STATUS` Bit 23 `TRIPLE_FAULT` / Bit 27 `SYNC_FLOOD`, `kmsg` Fatal MCE / `HWPoison` |
| **P3** | `kernel_panic`, `watchdog_timeout` | `pstore` / `kdump` kernel panic/oops logs, watchdog `CARDRESET`, AMD FCH `S5_RESET_STATUS` Bit 29 `WATCHDOG_RST`, IPMI SEL watchdog expiration |
| **P4** | `silent_hard_reset`, `unknown` | Boot ID changed with no P0–P3 hard evidence; emits `SilentResetSummary` and `BlackboxTailSummary` (10s peak power/temp/freq/min Vcore, 3s load & power delta, `throttle_reported`, `missing_metrics`, 5m soft-error precursors) |

---

## Quickstart / 快速开始

### Build from Source (Rust 1.82+)

```bash
# Native build & test
cargo test --workspace

# Static Linux musl release binary (verified in CI across CentOS 7.9, Rocky 8/9/10, Debian 12, Ubuntu 22.04/24.04/26.04)
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl -p hwbox-cli
```

### Cross-Distro Package Compatibility & Smoke Matrix (v0.3.0+)

Official `.rpm` (XZ payload `w2.xzdio`, `AutoReqProv: no`, container-safe scriptlets) and `.deb` (`-Zxz` compression) packages are built from the static musl binary and smoke-tested on every CI run via [`tests/distro_smoke.sh`](tests/distro_smoke.sh) across **8 Linux distributions**:

- **RPM**: CentOS 7.9, Rocky Linux 8, Rocky Linux 9, Rocky Linux 10
- **DEB**: Debian 12, Ubuntu 22.04, Ubuntu 24.04, Ubuntu 26.04

### Verify Host Readiness, One-Click Triage & Self-Contained Bundle

```bash
sudo hwbox doctor
sudo hwbox doctor --json
sudo hwbox doctor --test-providers

# One-click post-reboot diagnostics (auto-collects if needed; prints 6 diagnostic blocks)
sudo hwbox triage
sudo hwbox triage --frames 15

# One-click self-contained support bundle (auto-named tar.gz, zero-PSK guaranteed)
sudo hwbox bundle --redact
```

---

## CLI Subcommands / 命令行接口（9 个子命令）

| Subcommand | Description |
| --- | --- |
| `hwbox doctor [--config PATH] [--json] [--state-dir DIR] [--test-providers]` | Audit firmware/kernel readiness (IPMI, BERT, pstore, kdump, persistent journald, EDAC, PCIe AER with APEI/HEST Firmware-First info handling, watchdog, Lockdown, telemetry providers) with zero subprocesses by default. Pass `--test-providers` to run opt-in live trust, field-extraction, timeout-headroom, and cadence checks on `/etc/hwbox/providers.d/*.toml`. |
| `hwbox collect [--config PATH] [--force] [--no-raw-snapshots] [--state-dir DIR]` | Run early-boot forensic collection idempotently per `boot_id` (preserving real `prev_boot_id` with `same_boot_force` on `--force`), save `report.json` + up to 6 bounded raw snapshots (`<= 512 KiB` budget) + firmware captures, and enforce FIFO retention quota (default 50). |
| `hwbox watch [--config PATH] [--once] [--state-dir DIR]` | Continuously sample telemetry into `blackbox.ring` (+ optional UDP mirror), watch `/dev/kmsg` / EDAC / PCIe AER / BMC SEL / NVMe, and freeze `runtime_fault` incidents. |
| `hwbox triage [--refresh\|--force] [--incident ID] [--frames [N]] [--json] [--bundle [PATH]] [--config PATH] [--state-dir DIR]` | One-click 6-block post-reboot diagnostic view (Verdict & Conflicts, Boot Continuity, Hardware Reset & BMC + `ipmi_si` OOB hint, Pre-Death Blackbox Last 10s + optional `--frames` table, Prev Boot Last Words with pure-Rust spam folding, and zero-subprocess Doctor Warnings). Auto-collects once if current boot is uncollected; read-only otherwise. |
| `hwbox analyze [latest\|<incident_id>] [--ring <PATH> [--list-boots\|--prev-boot\|--boot-hash <HEX>] [--tail-sec <N>] [--dump-frames [N]]] [--json] [--state-dir DIR]` | Print a human-readable (or `--json`) summary of verdict, `recovered_via`, `boot_continuity`, conflicts, correlations, timeline, and universal `blackbox_tail_summary`; pass `--ring <PATH>` to inspect any local or remotely mirrored `blackbox.ring` across multiple boots strictly read-only. |
| `hwbox events [--subsystem NAME] [--severity LEVEL] [--limit N] [--state-dir DIR]` | Query and filter normalized `FaultEvent` records across stored incidents. |
| `hwbox bundle [latest\|<incident_id>] [-o <out.tar.gz>] [--redact] [--raw-id] [--no-collect] [--state-dir DIR]` | Export a deterministic self-contained `.tar.gz` forensic bundle (`SUMMARY.txt`, `report.json`, `raw/*`, `doctor.json`, `api_status.json`, `config_redacted.toml`, `providers_redacted/*.toml`) with minimalist defaults (`latest` + auto-named archive). **Absolute zero-PSK guarantee**: never reads or embeds `remote_udp.psk_file` contents under any flag (including `--raw-id`). |
| `hwbox receiver [--bind <ip:port>] [--data-dir <dir>] [--psk-file <path>] [--require-auth] [--ring-size-mib N] [--max-hosts N] [--rate-limit-pps N]` | Run the hardened off-box UDP blackbox mirror receiver supporting authenticated 364B `HwboxUdpPacketV1` (HMAC-SHA256) with per-host rate limiting, host caps, and per-host `blackbox.ring` storage. |
| `hwbox api <version\|status\|latest\|list\|report> --api <V> [--request-id ID] [--incident ID] [--limit N] [--state-dir DIR]` | Machine-readable `hwbox-api-v1` interface emitting single-line JSON on stdout with strictly 0 bytes on stderr (`api status` includes read-only blackbox ring tail-frame observability: `ring_valid_frames`, `last_seq`, `last_frame_age_s`, `active_provider_kind`, `provider_state`). |

---

## Systemd Deployment / Systemd 部署

```bash
# Install binary, example configs, and hardened systemd unit files
sudo ./deploy/packaging/install.sh --enable

# Check service status
sudo systemctl status hwbox-collect.service hwbox-watch.service
```

Optional off-box authenticated UDP blackbox receiver (using RFC 5737 documentation address `192.0.2.10`; `hwbox-receiver.service` is installed disabled by default):

```bash
# On the remote collector host (create chmod 600 PSK >= 16 bytes first):
hwbox receiver --bind 192.0.2.10:51400 --data-dir /var/lib/hwbox/receiver \
  --psk-file /etc/hwbox/remote_udp.psk --require-auth

# Analyze a mirrored host ring offline (strictly read-only, multi-boot aware):
hwbox analyze --ring /var/lib/hwbox/receiver/node-sim-01/blackbox.ring --list-boots
hwbox analyze --ring /var/lib/hwbox/receiver/node-sim-01/blackbox.ring --prev-boot --dump-frames 15

# In /etc/hwbox/hwbox.toml on monitored hosts:
[remote_udp]
enabled = true
targets = ["192.0.2.10:51400"]
psk_file = "/etc/hwbox/remote_udp.psk"
send_every_n_frames = 1
```

---

## Documentation, Schemas & Reference Clients / 文档、协议头与示例客户端

- [Architecture & Safety Boundaries (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)
- [BIOS, Firmware & Linux Kernel Preparation Guide (`docs/BIOS-GUIDE.md`)](docs/BIOS-GUIDE.md)
- [Telemetry Provider, 256B Ingest & 364B Remote UDP Protocol (`docs/PROVIDER-PROTOCOL.md`)](docs/PROVIDER-PROTOCOL.md)
- [Machine-Readable API v1 Specification (`docs/API.md`)](docs/API.md)
- [C11 Ingest Frame Header (`schemas/ingest-v1.h`)](schemas/ingest-v1.h) & [C11 Remote UDP Packet Header (`schemas/udp-v1.h`)](schemas/udp-v1.h)
- [Draft-07 JSON Schemas (`schemas/*.schema.json`)](schemas/)
- [Channel B Reference Clients (`examples/ingest_client_rust.rs`, `examples/ingest_client_c.c`)](examples/)

---

## License / 开源协议

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) for the full text.
