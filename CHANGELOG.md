# Changelog

All notable changes to `hwbox` are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

## [0.7.0] - 2026-12-15

Pre-install historical fault forensics, unified read-only diagnostics API (`hwbox api diagnostics --api 1`), accurate host resource probing (`/proc/meminfo` + `libc::statvfs`), 17-collector 6-state capability/health reporting with graceful non-failing exit `0` degradation, pure Safe Rust read-only SQLite 3 + WAL `rasdaemon` decoding (zero `libsqlite3` / `rusqlite`), gzip-bomb-safe rotated `.gz` log scanning, unified 6-category / 4-scope deterministic fault timeline deduplication, and APEI/HEST Firmware-First EDAC alignment — all with zero new external crates (`Cargo.lock` unchanged at 40 packages) and full CentOS 7.9 (EL7 / Kernel 3.10 / systemd 219 / static musl) compatibility.

### Added
- **Unified Diagnostics Protocol & Draft-07 Schemas (`hwbox-proto/src/diagnostics.rs`, `report.rs`, `schemas/diagnostics-v1.schema.json`, `schemas/{hwbox-api,check-report,report}-v1.schema.json`)**:
  - Added `hwbox_proto::diagnostics` defining `DiagnosticsSummaryV1` (`schema_version = "diagnostics-v1"`), `DiagnosticsOptions`, `HostResourcesV1`, `CollectorHealth`, `CollectorHealthStatus` (6 states: `ok`, `disabled`, `not_supported`, `permission_denied`, `timeout`, `error`, with `is_degraded()` true strictly for `permission_denied`/`timeout`/`error`), `BootHistoryEntry`, and `DiagnosticFault` (6 categories: `hardware_error`, `thermal_throttle`, `power_limit`, `resource_exhaustion`, `stability_fault`, `timeout_or_comm`; 3 severities: `info`, `warning`, `critical`; 4 scopes: `current_boot`, `previous_boot`, `pre_install_history`, `firmware_persistent`; explicit JSON `null` serialization on `boot_id`/`boot_offset` when unset).
  - Extended `CheckReportV1`, `IncidentReport`, and `LiveSnapshotV1` with strictly additive optional fields (`host_resources`, `collectors`, `boot_history`, `fault_timeline`) omitted when empty/unset, keeping all `v0.3.1`–`v0.6.0` payloads 100% backward-compatible and `schemas/ingest-v1.h` (256 B) / `schemas/udp-v1.h` (364 B) frozen.
  - Added `schemas/diagnostics-v1.schema.json`, conditional `action == "diagnostics"` validation in `schemas/hwbox-api-v1.schema.json`, and full v0.7.0 positive/negative fixture coverage in `tests/validate_schemas.py`.
- **Bounded Command Execution, Host Resource Probes & Read-Only Historical OS Collectors (`hwbox-os/src/{cmd_exec,host_resources,hist_logs,oob_probes,pstore_kdump}.rs`)**:
  - Added `cmd_exec.rs` (`DeadlineBudget`, `CommandOutput`, pipe-deadlock-safe `run_command_bounded` with child kill+reap on timeout, sanitized Unix `PATH`/`LC_ALL=C`, `os_error_to_collector_health`, and deterministic `HWBOX_SYSFS_ROOT` fixture overrides).
  - Added `host_resources.rs` probing `/proc/meminfo` (`MemAvailable` with pre-3.14 `MemFree + Buffers + Cached` `proc_meminfo_fallback`), POSIX `libc::statvfs` (2 audited `// SAFETY:` blocks; total `hwbox-os` `unsafe` count 25, 0 `transmute`, 0 `statx`) for `/` and optional `state_dir` disk capacity, `/proc/uptime`, `/proc/sys/kernel/random/boot_id`, `/proc/sys/kernel/tainted`, and EL7-compatible `last -x -F` reboot history fallback.
  - Added `hist_logs.rs` providing persistent `/var/log/journal` detection, EL7 `systemd 219`-safe multi-boot `journalctl --list-boots` / `journalctl -b <offset> -o short-unix -p 0..4` queries (zero `--grep`), and symlink-safe (`O_NOFOLLOW`) bounded scanning of `/var/log/{messages,syslog,kern.log,dmesg}*` (plain tail-seek + bounded `.gz` read).
  - Extended `pstore_kdump.rs` with recursive `/var/lib/systemd/pstore` read-only salvage (depth `<= 3`, `<= 64` files, `<= 1 MiB`/file, `<= 8 MiB` total, SHA-256 dedup), `Seek`-bounded head+tail `read_kdump_vmcore_dmesg_head_tail` (never touching giant `vmcore` binaries), and strict `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` `RasdaemonDbReader` (optional `<= 32 MiB` `-wal` read, never creating `-wal`/`-shm` sidecars).
  - Added zero-`unsafe` `oob_probes.rs` for read-only `ipmitool sel elist` fallback, block device enumeration + read-only `nvme smart-log` & `smartctl` probing (preserving SMART error exit bitmask stdout), and zero-subprocess NVIDIA GPU detection + read-only `nvidia-smi` health/remapped-rows probes.
- **Pure Safe Rust SQLite 3 + WAL Reader, Rotated `.gz` Log Scanner, Out-of-Band/GPU/SMART Decoders & Unified Fault Timeline Engine (`hwbox-decode/src/{sqlite_ro,rasdaemon,syslog_hist,taint,ipmi_text,smart_text,gpu,forensic_timeline}.rs`)**:
  - Added `#![forbid(unsafe_code)]` read-only SQLite 3 B-tree + WAL reader (`sqlite_ro.rs`: 100B header validation, 512..=65536B pages, LE/BE WAL salt + cumulative checksum atomic commit overlay, `sqlite_master` DDL column parsing, interior/leaf B-tree + overflow reassembly, reverse tail scan, cycle/depth/page caps) with zero `rusqlite` or `libsqlite3-sys`.
  - Added `rasdaemon.rs` decoding all 7 `ras-mc_event.db` tables (`mc_event`, `mce_record`, `aer_event`, `extlog_event`, `memory_failure_event`, `disk_errors`, `non_standard_event`) by column name for full EL7 subset-schema resilience.
  - Added `syslog_hist.rs` (gzip-bomb-safe streaming `flate2::read::MultiGzDecoder` capped at `16 MiB` / `200,000` lines / `500` matches per stream, 15 fault kinds, RFC3164/RFC5424/`short-unix` timestamps, EL7+modern `journalctl --list-boots` parser) and `taint.rs` (bits `0..=18` `PFSRMBUDAWCIOELKXTN` + hardware/crash taint `M`/`B`/`D`/`L`).
  - Added `ipmi_text.rs` (`ipmitool sel elist` parser across dated/`Pre-Init` 5/6-column outputs), `smart_text.rs` (`nvme smart-log`, EL7 `smartctl -a` SATA/SAS text + optional JSON), and `gpu.rs` (`nvidia-smi` ECC/retired-pages/remapped-rows CSV parser + `NVRM: Xid` PCI BDF correlator).
  - Added `forensic_timeline.rs` (`ForensicTimelineBuilder`, source-excluded deterministic SHA-256 `flt_<16hex>` fingerprinting across UTC 1-minute buckets, source authority ranking + `corroborating_sources` merging without count inflation, UTF-8-safe bounded `raw_excerpt`, and `probable_cause` / `suggested_action` attribution rules).
- **Forensic Pipeline Orchestrator, `hwbox api diagnostics` & Shared History/Timeout CLI Flags (`hwbox-cli/src/{forensics.rs,main.rs,commands/{mod,api,check,collect,triage,grab}.rs}`)**:
  - Added `forensics::run_diagnostics` orchestrating all 17 canonical collectors under `DeadlineBudget`, guaranteeing graceful degradation (`partial_degraded` reflects `permission_denied`/`timeout`/`error` only; exit code `0` and valid complete JSON even when individual collectors time out or lack permissions).
  - Added `hwbox api diagnostics --api 1` (0 stderr, single-line `hwbox-api-v1` envelope carrying `DiagnosticsSummaryV1`) and wired shared flags (`--history` / `--include-pre-install`, `--since-boots <1..50>`, `--since-days <1..365>`, `--collector-timeout <sec|Ns|Nms>`, `--total-timeout <sec|Ns|Nms>`) across `api diagnostics`, `check`, `collect`, `triage`, and `grab` while keeping zero-subprocess defaults when `--history` and `--test-providers` are omitted.
- **Downstream Integration Contract, Bilingual Docs, Packaging & Smoke Coverage (`docs/INTEGRATION-CONTRACT-0.7.0.md`, `docs/{API,ARCHITECTURE,BIOS-GUIDE}.md`, `README*.md`, `deploy/packaging/`, `tests/distro_smoke.sh`)**:
  - Published clean-room authoritative integration contract [`docs/INTEGRATION-CONTRACT-0.7.0.md`](docs/INTEGRATION-CONTRACT-0.7.0.md) covering fast vs `--history` CLI invocations, timeout budgeting, 6-state collector semantics, schema-verified 17-collector JSON example, read-only security guarantees, and EL7 compatibility; packaged it into RPM (`%doc`) and DEB (`/usr/share/doc/hwbox/`).
  - Extended `tests/distro_smoke.sh` (bumped default version to `0.7.0`) with offline `hwbox api diagnostics --api 1` 0-stderr / `diagnostics-v1` verification across all 8 CI distributions.

### Fixed
- **APEI/HEST Firmware-First EDAC Alignment (`hwbox-decode/src/classifier.rs`, `hwbox-cli/src/forensics.rs`)**:
  - Updated `build_hardware_health` so `HardwareHealthSummary.ecc` resolves to `HealthState::FirmwareFirst` (preserving `Errors > Clean > FirmwareFirst > Unavailable`) whenever `/sys/firmware/acpi/tables/HEST` is present and OS EDAC sysfs counters are absent, aligning `edac_sysfs` (`disabled`) and `report.hardware_health.ecc` with Firmware-First server platforms.

## [0.6.0] - 2026-12-06

One-command onboarding and support capture release: introduces `hwbox grab` (unified single-layer flat support archive combining live diagnostics, recent incidents, full blackbox ring, and pure-Rust `wtmp` boot history with smart auto-collect and `[bundle]` config defaults) and `hwbox check` (one-command read-only, zero-subprocess, zero-PSK-read health dashboard with `--strict` exit code `0`/`2` automation and `--json` `CheckReportV1` output), promoted to `QUICK COMMANDS (Recommended)` in CLI help and backed by two new Draft-07 schemas and expanded 8-distro smoke verification.

### Added
- **One-Command Unified Support Capture (`hwbox grab`) & `[bundle]` Config (`hwbox-proto/src/report.rs`, `hwbox-cli/src/config.rs`, `hwbox-cli/src/commands/{bundle,grab}.rs`, `deploy/hwbox.toml.example`)**:
  - Added backward-compatible `[bundle]` configuration section (`BundleConfig`: `default_last = 3` validated `0..=10`, `default_full_ring = true`, `default_redact = true`, `default_output_dir = "/tmp"` rejecting empty/NUL/`..` paths).
  - Refactored `bundle.rs` to expose shared `pub(crate)` builders/helpers (`RedactionContext`, `FullRingArtifacts`, `LiveCaptureBundleData`, `append_incident_entries`, `append_common_support_entries`, `build_deterministic_tar_gz`, etc.) reused directly by `grab.rs` with zero duplicated logic while preserving 100% of existing `hwbox bundle` modes.
  - Implemented `hwbox grab [-o PATH] [--last <0..10>] [--no-full-ring] [--no-collect] [--redact|--raw-id] [-q|--quiet] [--json] [--config PATH] [--state-dir DIR]` writing a deterministic **flat single-layer `.tar.gz`** (`hwbox-grab-<YYYYMMDDTHHMMSSZ>/`, zero nested `.tar.gz`) containing 5-section `GRAB_SUMMARY.txt`, `manifest.json` (`GrabManifestV1`, `schema_version = 1`, `mode = "unified_grab"`), `doctor.json`, `api_status.json`, `config_redacted.toml`, `providers_redacted/*.toml`, `live/*`, `incidents/<id>/*`, optional `raw/blackbox_full.ring` + `raw/blackbox_boots.txt`, and pure Safe Rust `raw/boot_history.txt` (up to 15 `/var/log/wtmp` records via `O_NOFOLLOW` `<= 4 MiB` reader, zero subprocesses, `ut_host` redacted under `--redact`).
  - Added smart auto-collect (triggers once only when prior state or crash artifacts exist and current boot is uncollected; fresh blank nodes smoothly yield `incident_count = 0`; `--no-collect` is strictly read-only), smooth missing-ring tolerance, symlink `-o` rejection, `--raw-id` Unix `0600` file permissions, compact terminal diagnostic card, `--json` (`GrabResultV1`, single-line stdout, 0-byte stderr), and the **absolute zero-PSK-read guarantee** (`0` `open()`/`read()` calls on `remote_udp.psk_file`).
- **One-Command Read-Only Health Dashboard (`hwbox check`) (`hwbox-proto/src/report.rs`, `hwbox-cli/src/commands/{doctor,check}.rs`)**:
  - Added `run_doctor_no_secret_read_with_options` in `doctor.rs` (`symlink_metadata`-only PSK inspection) and implemented `hwbox check [-n|--frames <0..20>] [--test-providers] [-v|--verbose] [--strict] [--json] [--config PATH] [--state-dir DIR]`.
  - Strictly read-only, **0 subprocesses by default** (external drop-ins execute only when `--test-providers` is passed), and **0 `psk_file` reads**. Renders a 4-block one-screen dashboard (`HWBOX CHECK`, `LIVE TELEMETRY & TAIL` with automatic host `/proc/cmdline` `idle=poll` waveform guard and latest `N` frames table, `LATEST INCIDENT`, and `READINESS & PROVIDERS` with `-v/--verbose` expansion).
  - Added `--strict` automation gating returning exit code `0` when healthy or `2` when `doctor_fail_count > 0`, `systemd_units` is warn/fail, or `blackbox.ring` is missing/empty/missing-wall-timestamp/stale (`last_frame_age_s > 30`), plus `--json` emitting single-line `CheckReportV1` JSON with 0-byte stderr.
- **Two-Tier CLI Help & Routing (`hwbox-cli/src/commands/mod.rs`)**:
  - Wired `grab` and `check` into `run_cli` (11 total subcommands; preserving `api` pre-routing and 100% compatibility with all 9 legacy subcommands) and reorganized `hwbox --help` with `QUICK COMMANDS (Recommended)` (`grab`, `check`) above `CORE & ADVANCED COMMANDS`.
- **New Draft-07 Schemas, Packaging, 8-Distro Smoke Coverage & Bilingual Docs (`schemas/`, `tests/`, `deploy/packaging/`, `docs/`, `README*.md`)**:
  - Added `schemas/grab-manifest-v1.schema.json` (`GrabManifestV1`) and `schemas/check-report-v1.schema.json` (`CheckReportV1`), expanding `tests/validate_schemas.py` to validate all 5 Draft-07 schemas with full positive/negative fixture coverage while preserving all `v0.3.1`–`v0.5.0` backward-compatibility fixtures.
  - Extended `tests/distro_smoke.sh` (across all 8 distros) with fresh-state `hwbox check --json` (exit `0`, 0-byte stderr, 1-line JSON) and `hwbox grab --no-collect --quiet` (single-layer archive with `GRAB_SUMMARY.txt` + `manifest.json`, zero nested `.tar.gz`) assertions.
  - Bumped RPM/DEB packaging to `0.6.0-1` and promoted `hwbox check` and `hwbox grab` to the front of Quick Start in `README.md` and `README.zh-CN.md` (with flat archive tree, `[bundle]` defaults, and `--strict` exit codes documented across `docs/API.md` and `docs/ARCHITECTURE.md`).

## [0.5.0] - 2026-12-06

Field usability, EL7 systemd 219 clean hardening, telemetry completeness, full-scenario one-click support bundles, and expanded SDC forensics: field-level native Linux telemetry backfill (`[telemetry] backfill_from_native_linux = true`), multi-incident `--last <N>` / read-only `--live` / `--full-ring` bundle modes, userspace crash storm detection & core-kernel GPF / invalid-opcode SDC heuristics (with `BUG()`/`UD2` exclusion), EL7 systemd 219-clean units with version-conditional hardening drop-ins & `85-hwbox.preset` fresh-install auto-enable, `analyze --ring --idle-poll` / `--no-host-cmdline`, and zero-subprocess `doctor` `systemd_units` verification.

### Added
- **Field-Level Native Linux Telemetry Backfill & Sysfs Sensor Inventory (`hwbox-cli/src/{config,telemetry/{mod,native_linux},commands/doctor}.rs`, `deploy/hwbox.toml.example`)**:
  - Added backward-compatible `[telemetry]` configuration section with `backfill_from_native_linux = true` default (existing configs without `[telemetry]` default to `true`).
  - For all higher-priority primary providers (`PROVIDER_INGEST`, `PROVIDER_EXEC_JSON`, `PROVIDER_TURBOSTAT`), when `backfill_from_native_linux` is enabled and any frame field has `presence_mask` bit `0`, calls pure Safe Rust `NativeLinuxProvider::backfill_missing_fields` to populate missing fields without ever overwriting primary values (including a strict non-overwrite frequency guard when `PRESENCE_CORE_MHZ_AVG || PRESENCE_CORE_MHZ_MAX` is already set), keeping primary `provider_kind` and `provider_state` intact and aborting immediately on `SIGTERM`/`SIGINT` stop flags.
  - Added pure Safe Rust `sys/class/thermal/thermal_zone*` CPU temperature fallback (`-50..=200 °C` range guard) in `native_linux.rs` when `hwmon` (`k10temp`/`coretemp`) does not supply CPU temperature, plus zero-subprocess `probe_sysfs_sensor_summary` (`hwmon_temp=...`, `powercap=...`, `cpufreq=...`) surfaced in `hwbox doctor` alongside `backfill_from_native_linux=enabled|disabled`.
- **Full-Scenario One-Click `hwbox bundle` Modes (`hwbox-proto/src/report.rs`, `hwbox-os/src/kmsg_reader.rs`, `hwbox-cli/src/commands/{bundle,mod}.rs`)**:
  - Added `--incident <ID>` explicit selector, `--last <N>` (`1..=10`) multi-incident cross-boot archives (`INDEX.txt`, `index.json` `BundleIndexV1`, unified cross-incident `RedactionContext`, `incidents/<id>/{SUMMARY.txt, report.json, raw/*}`), `--live` strictly read-only live-host diagnostic snapshots (`LIVE_SUMMARY.txt`, `live_report.json` `LiveSnapshotV1`, `<= 256 KiB` `raw/live_kernel_tail.log` via `read_live_kmsg_tail`, `raw/mcelog_tail.log`, current-boot `raw/blackbox_live_tail.ring`, zero writes to `incidents/`/`kdump_ownership.json`/`last_boot_id`), and combinable `--full-ring` (`<= 16 MiB` non-symlink `raw/blackbox_full.ring` + `raw/blackbox_boots.txt`).
  - Preserved full `--redact` hostname/serial scrubbing and the **absolute zero-read PSK defense** (`0` `open()`/`read()` syscalls on `remote_udp.psk_file`) across every mode.
- **Userspace Crash Storm Detection & Core-Kernel GPF / Invalid-Opcode SDC Expansion (`hwbox-proto/src/report.rs`, `hwbox-decode/src/{software_fault,attribution}.rs`, `hwbox-cli/src/commands/{collect,triage,analyze}.rs`, `schemas/report-v1.schema.json`, `tests/validate_schemas.py`)**:
  - Added pure Safe Rust `parse_userspace_crashes` and `parse_userspace_crashes_multi` (deduplicating identical lines across overlapping sources without suppressing within-source repetitions) scanning `SIGSEGV`, `SIGILL`, and `SIGBUS` kernel log records into optional `IncidentReport.userspace_crashes` (`UserspaceCrashSummary`), with strict anti-false-positive storm thresholds (`multi_binary_crash_storm`, `repeated_invalid_opcode`, `repeated_crash_with_pointer_anomaly`, excluding NULL `< 0x10000` single-binary bugs).
  - Wired `suspected_hw_storm` into `assess_attribution` (`+20 oc_userspace_crash_storm`, `+15 stock_userspace_crash_storm` when no peripheral/thermal defect exists) and surfaced `Userspace Crashes:` in `hwbox triage` and `hwbox analyze`.
  - Expanded core-kernel SDC heuristics in `software_fault.rs` with `non_canonical_gpf_core_kernel` (scanning `CR2` and `RAX`..`R15` GPRs on kernel-mode `general protection fault:`, strictly excluding userspace `traps: ... general protection fault`) and `invalid_opcode_core_kernel` (isolated core-kernel `invalid opcode: 0000` with strict `±10`-line `kernel BUG at` / `BUG:` / `WARNING: CPU:` / `cut here` `UD2` software assertion exclusion and duplicate-fault suppression).
- **EL7 `systemd 219` Clean Units, Version-Conditional Hardening Drop-ins, `85-hwbox.preset` & `doctor` `systemd_units` Check (`deploy/`, `.github/workflows/ci.yml`, `tests/distro_smoke.sh`, `hwbox-cli/src/commands/doctor.rs`)**:
  - Removed all `systemd > 219` directives from main units (`deploy/hwbox-{watch,collect,receiver}.service`), keeping universal `systemd 219–256` directives (`ProtectSystem=full`, `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectHome=true`, `CPUQuota=5%`, `RuntimeDirectory=hwbox`, `PrivateDevices=true`, `CapabilityBoundingSet=`, `RestrictAddressFamilies=AF_INET AF_INET6`).
  - Added `deploy/systemd/{hwbox-watch.hardening.conf,hwbox-watch.el7.conf,hwbox-collect.hardening.conf,hwbox-receiver.hardening.conf,hwbox-receiver.el7.conf,85-hwbox.preset}` packaged to `/usr/share/hwbox/systemd/` and `/usr/lib/systemd/system-preset/85-hwbox.preset` across RPM, DEB, CI staging, and `install.sh`/`uninstall.sh`.
  - Deployed `10-hwbox-hardening.conf` conditionally by parsed systemd major version (`>= 235` full hardening vs `< 235` EL7 `MemoryLimit=`), enabled `hwbox-watch.service` & `hwbox-collect.service` on **fresh installs only** via `systemctl preset` (never altering enabled/running state on upgrades; keeping `hwbox-receiver.service` disabled), and cleaned strictly `10-hwbox-hardening.conf` + empty `.service.d` directories on uninstall without touching user custom drop-ins.
  - Added zero-subprocess `systemd_units` readiness check to `hwbox doctor` (`info` if units absent, `ok` if both watch & collect enabled, `warn` with remediation command if either is disabled).
- **Offline Ring `--idle-poll` / `--no-host-cmdline` Waveform Guard (`hwbox-cli/src/commands/analyze.rs`)**:
  - Added `--idle-poll` and `--no-host-cmdline` options to `hwbox analyze --ring <PATH>` and optional `idle_poll_applied` / `host_cmdline_idle_poll_applied` fields on `RingAnalysisReport`. When inspecting the host's default `<state_dir>/blackbox.ring` without `--no-host-cmdline`, automatically applies host `/proc/cmdline` `idle=poll` protection and annotates `Load Waveform:` with `(host /proc/cmdline idle=poll applied)`, while leaving third-party offline rings untouched unless `--idle-poll` is passed explicitly.

## [0.4.1] - 2026-12-06

Field-hardening release delivering 7 targeted forensic precision fixes: stale `/var/crash` kdump anti-reuse (`kdump_ownership.json` + temporal causality filter), EL7/legacy `IP:`/`RIP:` Oops parsing, strict 2-tier `culprit_module` attribution without `Modules linked in:` false blame, core kernel pointer SDC heuristic, low-latency `/proc/cmdline` probe & partial-stock baseline weighting, unified APEI/HEST Firmware-First `pcie_aer` alignment, and marker-frame skipping in `api status` & `analyze --ring`.

### Fixed
- **Stale `/var/crash` Kdump Anti-Reuse (`hwbox-os/src/pstore_kdump.rs`, `hwbox-cli/src/kdump_ownership.rs`, `commands/collect.rs`)**:
  - Added pure Safe Rust `probe_kdump_entries_with_mtime` (checking regular non-symlink `vmcore-dmesg.txt` mtime with entry-directory mtime fallback) and cross-boot ownership ledger `<state_dir>/kdump_ownership.json` (`<= 16 KiB`, max 32 entries LRU, atomic non-symlink writes with Unix mode `0644`, keyed by `<entry_name>:<mtime_s>`).
  - Reordered `hwbox collect` so `boot_continuity` (`prev_boot_start_s`, `prev_boot_end_s`) runs before `/var/crash` scanning, excluding stale kdump directories full-chain (zero `raw_files`, `kdump_texts`, `pstore-vmcore-dmesg*`, `kdump-*`, `swfault-kdump_*`, or `mca_faults`) when already owned by an earlier boot (`owner != current_boot_id`; same-boot `--force` stays allowed), predating `prev_boot_start_s` by `> 60 s`, or predating `prev_boot_end_s` by `> 10 min`.
  - Recorded ignored entries in optional `report.stale_kdump_ignored`, appended informational notes to `verdict.conflicts`, and surfaced `Stale Kdump:` in `hwbox triage`, `hwbox analyze`, and `SUMMARY.txt`.
- **EL7 / Legacy Kernel `RIP:` / `IP:` Symbol Parsing & Oops+Panic Deduplication (`hwbox-decode/src/software_fault.rs`)**:
  - Expanded Oops lookahead window to `LOOKAHEAD_LINES = 120`, added support for both `RIP:` and fallback `IP:` lines (stripping optional segment selectors such as `0010:` and skipping `[<hex>]` address-bracket tokens to extract symbols like `__tlb_remove_page+0xa/0xa0`), and deduplicated trailing `Kernel panic - not syncing: Fatal exception` tails within the same Oops window.
- **2-Tier `culprit_module` Attribution Without `Modules linked in:` False Blame (`hwbox-decode/src/software_fault.rs`, `hwbox-cli/src/commands/{triage,analyze}.rs`)**:
  - Removed the `Modules linked in:` fallback that previously blamed unrelated loaded modules on pure core-kernel crashes. `culprit_module` now resolves strictly from (1) trailing `[module_name]` on the `RIP:`/`IP:` line or (2) the first valid `[module_name]` on a `Call Trace:` frame (up to 40 lines, stripping `(OE)`/`(T)` taint suffixes and rejecting addresses/timestamps), leaving pure core-kernel crashes as `None` and rendering `module=core_kernel` explicitly in `triage` and `analyze`.
- **Core Kernel Pointer SDC Heuristic (`hwbox-proto/src/report.rs`, `hwbox-decode/src/{software_fault,attribution}.rs`, `hwbox-cli/src/commands/{triage,analyze}.rs`)**:
  - Extracted 64-bit `CR2`, `RSP`, and `task.ti` registers inside the Oops window (`SoftwareFaultRecord.{cr2_hex, rsp_hex}`, normalized `0x{:016x}`).
  - On pure core-kernel `kernel_oops_bug` (`culprit_module == None`, canonical kernel stack `rsp >= 0xffff_8000_0000_0000`) while strictly excluding NULL-pointer dereferences (`cr2 < 0x10000`), detects upper-32-bit zeroed stack pointers (`upper_32bit_zeroed_stack_ptr`) and single-bit kernel pointer flips (`single_bit_flip_kernel_ptr`), sets `suspected_hw_corruption = true` + `hw_corruption_reason`, renders `[SUSPECTED_HW_SDC: <reason>]`, and replaces `+70 sw_fatal_without_hw` in `attribution.rs` with balanced split weights (`+25 sw_oops_with_suspected_sdc`, `+25 oc_suspected_sdc_pointer_corruption`, `+20 stock_suspected_sdc_pointer_corruption`) so hardware Vmin/SDC instability is never misattributed as `software_kernel (high)`.
- **Low-Latency Kernel Boot Parameters (`/proc/cmdline`) & Partial Stock Baseline (`hwbox-os/src/pstore_kdump.rs`, `hwbox-decode/src/{oc_posture,classifier,attribution}.rs`, `hwbox-cli/src/commands/{collect,doctor,triage,analyze}.rs`)**:
  - Added pure Safe Rust `/proc/cmdline` probe (`<= 8 KiB`, non-symlink) detecting `idle=poll`, `mce=ignore_ce`, `nmi_watchdog=0`, `nosoftlockup`, and `noht` into optional `report.kernel_cmdline_flags` and zero-subprocess `hwbox doctor` (`kernel_cmdline` check) plus `triage`/`analyze` (`Kernel Cmdline:`).
  - Added `classify_load_waveform_with_idle_poll` (`idle=poll` waveform guard): when `idle=poll` is set and real `pkg_power_w` readings are absent from the blackbox tail, `cpu_busy >= 90%` degrades to `LoadWaveform::Normal` instead of false `steady_high_load`.
  - Added `OcPosture.power_baseline_observed` (`Option<bool>`): when `status == stock` with `power_baseline_observed == Some(false)` (e.g., older EL7 kernels lacking RAPL sysfs), appends `"partial_baseline_no_power_telemetry"` and softens attribution weights from `-30 / +25` to `-10 oc_contradicted_by_partial_stock_posture` / `+10 stock_hw_fault_at_partial_stock`.
- **Unified APEI/HEST Firmware-First `pcie_aer` Alignment (`hwbox-os/src/sysfs.rs`, `hwbox-decode/src/classifier.rs`, `hwbox-cli/src/commands/{doctor,collect}.rs`)**:
  - Consolidated `has_acpi_hest(sysfs)` and `count_sysfs_pcie_aer_devices(sysfs)` in `hwbox-os` and wired `pcie_aer_sysfs_devices` into `HardwareHealthInput` so `HardwareHealthSummary.pcie_aer` consistently resolves to `firmware_first` alongside `hwbox doctor` whenever `/sys/firmware/acpi/tables/HEST` exists and zero PCIe AER sysfs devices are exposed.
- **Marker-Frame Skipping for Active/Tail Provider Resolution (`hwbox-cli/src/commands/{api,analyze}.rs`)**:
  - Updated `hwbox api status --api 1` (`active_provider_kind`/`provider_state`) and `hwbox analyze --ring` (`tail_provider_kind`/`tail_provider_state`) to scan backward for the newest `FRAME_TYPE_TELEMETRY` frame with `provider_kind != 0` (falling back to the tail frame only when zero telemetry frames exist) while keeping `last_seq`/`tail_seq` and timestamps anchored to `frames.last()`, eliminating `"unknown"` provider reporting after trailing lifecycle markers.

### Added
- **Backward-Compatible `report-v1` Schema, Fixtures & Bilingual Docs (`schemas/report-v1.schema.json`, `tests/validate_schemas.py`, `docs/`, `README*.md`)**:
  - Extended `schemas/report-v1.schema.json` strictly with optional/nullable `v0.4.1` fields (`SoftwareFaultRecord.{suspected_hw_corruption, hw_corruption_reason, cr2_hex, rsp_hex}`, `OcPosture.power_baseline_observed`, `KernelCmdlineFlags`, `kernel_cmdline_flags`, `stale_kdump_ignored`), preserving 100% compatibility with legacy `v0.3.x` and `v0.4.0` reports (`IngestFrameV1` 256B and `HwboxUdpPacketV1` 364B ABIs remain frozen; `hwbox-os` stays at 23 `unsafe` blocks; `Cargo.lock` stays at 40 packages).

## [0.4.0] - 2026-12-05

Four-way deterministic fault attribution engine (`software_kernel` vs `hardware_oc_suspected` vs `hardware_stock_defect` vs `external_ops` + `indeterminate`), kernel software fault parsing (`P3 kernel_software_fault`), 5-domain MCA classification, OC/undervolt posture with cross-boot `provider_oc_baseline.json` sidecar (leaving the 256-byte `IngestFrameV1` ABI 100% frozen), adaptive slope window & load waveform fingerprinting, clean `SIGTERM` watch interruption, and bounded cross-boot history pattern analysis.

### Added
- **Kernel Software Fault Parser & `P3 kernel_software_fault` (`hwbox-proto`, `hwbox-decode/src/software_fault.rs`, `classifier.rs`, `hwbox-cli/src/commands/collect.rs`)**:
  - Added pure-Rust (zero regex) line-level state machine detecting 7 software fault kinds (`soft_lockup`, `hard_lockup`, `rcu_stall`, `hung_task`, `kernel_oops_bug`, `oom_killer`, `sysrq_reset`; deduplicated, max 16 records) across previous-boot kernel error logs, `journald`, `pstore`, and `kdump` (`vmcore-dmesg.txt`) with 25-line lookahead extracting `RIP:` symbols and culprit modules (`Modules linked in:` fallback).
  - Added `RebootCategory::KernelSoftwareFault` (`P3`) and extended recovery precedence so fatal `P3` `kernel_panic` / `kernel_software_fault` beats `P0 remote_bmc_reset` when no P1/P2 hardware fault exists (recording `verdict.recovered_via = "remote_bmc_reset"`), while `sysrq_reset` maps to `P0 graceful_shutdown` and `oom_killer` emits `Warning` only.
- **5-Domain MCA Fault Classification & Bounded `/var/log/mcelog` Reader (`hwbox-decode/src/mca.rs`, `hwbox-os/src/pstore_kdump.rs`, `collect.rs`)**:
  - Classified MCE/MCA records from kernel logs, bounded `<= 64 KiB` non-symlink `/var/log/mcelog` tails (pure Safe Rust, `0` new `unsafe` in `hwbox-os`), and UEFI CPER events into 5 architectural domains (`memory_channel`, `pcie_io_peripheral`, `power_thermal`, `core_cache_interconnect`, `unknown`; deduplicated, max 32 records).
- **OC / Undervolt Posture, SMBIOS Type 4/17 Extended Speeds & Cross-Boot `provider_oc_baseline.json` Sidecar (`hwbox-decode/src/{smbios,oc_posture}.rs`, `hwbox-os`, `hwbox-cli/src/{config,oc_baseline}.rs`, `telemetry/`, `doctor.rs`)**:
  - Extended SMBIOS parsing with Type 4 processor speeds and Type 17 SMBIOS 3.2+ extended memory speeds (`0x54`/`0x58`), paired with pure Safe Rust RAPL/cpufreq baseline probing (`probe_host_power_freq_baseline`).
  - Added 6 optional `exec-json` `[map]` OC metadata keys (`oc_active`, `vcore_offset_mv` `-1000..=1000` mV, `co_profile` `<= 64 B`, `bclk_mhz` `80.0..=150.0` MHz, `fclk_mhz` `400..=4000` MHz, plus existing `ppt_limit_w` `10.0..=3000.0` W) persisted cross-boot in `<state_dir>/provider_oc_baseline.json` (`<= 16 KiB`, max 4 boots keyed by `boot_id_hash`, `0644`, atomic non-symlink writes) while keeping the **256-byte `IngestFrameV1` ABI 100% frozen**.
  - Surfaced extracted `oc_meta` in `hwbox doctor --test-providers` and ensured normal Turbo/PBO boost alone never marks `overclocked`.
- **Adaptive Slope Window, Load Waveform Fingerprinting & Hardware Health Exclusion (`hwbox-decode/src/classifier.rs`, `hwbox-proto`)**:
  - Replaced hardcoded 3-second slope slicing with adaptive `slope_window_s = clamp(ceil(2 * median_interval_ms / 1000), 3, 10)` seconds so slower `exec-json` probes (`1.5–4 s`) retain valid `delta_pkg_power_w` / `delta_cpu_busy_pct` measurements.
  - Added deterministic 5-state `LoadWaveform` classification (`thermal_saturation`, `transient_load_drop`, `steady_high_load`, `low_load`, `normal`) on `BlackboxTailSummary` and `HardwareHealthSummary` (`ecc`, `nvme`, `pcie_aer`, `psu`, `thermal_margin_c`, `summary_line`).
- **Bounded Cross-Boot History Pattern & 4-Way Fault Attribution Engine (`hwbox-cli/src/history.rs`, `hwbox-decode/src/attribution.rs`, `triage.rs`, `analyze.rs`, `bundle.rs`, `api.rs`)**:
  - Added read-only `scan_history_pattern` (bounded at `<= 10` incidents, `<= 256 KiB` regular non-symlink `report.json`, deduplicated by crash boot key so same-boot `--force` never inflates counts) detecting `pinned_hardware_target`, `random_core_or_mixed_oc_pattern`, and `recurring_software_module`.
  - Added deterministic 4-way `assess_attribution` scoring (`software_kernel`, `hardware_oc_suspected`, `hardware_stock_defect`, `external_ops`; winner gate `top >= 40 && margin >= 15`, else `indeterminate`; `High` `>= 70 / >= 30`, `Medium` `>= 50 / >= 20`, `Low` otherwise) surfaced in `report.json`, `hwbox triage`, `hwbox analyze`, `SUMMARY.txt`, and optional `latest_attribution` in `hwbox api status --api 1`.
- **Backward-Compatible Schema, Docs & Bilingual Manual Sync (`schemas/`, `tests/validate_schemas.py`, `docs/`, `README*.md`)**:
  - Extended `schemas/report-v1.schema.json` and `schemas/hwbox-api-v1.schema.json` exclusively with optional/nullable `v0.4.0` fields (preserving 100% legacy `v0.3.1`–`v0.3.3` compatibility), added comprehensive positive/negative schema fixtures, and documented the Fault Attribution Guide and OC metadata sidecar across `README.md`, `README.zh-CN.md`, `docs/PROVIDER-PROTOCOL.md`, `docs/ARCHITECTURE.md`, and `docs/API.md`.

### Fixed
- **Clean `SIGTERM` Watch Shutdown Without Fake Fallback Frames (`hwbox-cli/src/telemetry/{dropin_exec,mod}.rs`, `commands/watch.rs`)**:
  - Added `execute_dropin_interruptible` and `sample_into_frame_interruptible` so receiving `SIGTERM`/`SIGINT` mid-probe immediately aborts the child process and exits the sampling loop cleanly without falling through to a spurious `native`/`fallback` telemetry frame before emitting `MARKER_SERVICE_STOP` (or `MARKER_SHUTDOWN_SIGNAL` during genuine host shutdown).

## [0.3.3] - 2026-12-03

Same-boot `--force` previous-boot blackbox ring anchoring & monotonic boot continuity, O(N) 2-state deterministic DP for delayed dual-clock BMC SEL ordering, and production bilingual user manuals (`README.md` + `README.zh-CN.md`).

### Fixed
- **Same-Boot `collect --force` Previous-Boot Ring Anchoring & Monotonic Continuity (`hwbox-cli/src/commands/collect.rs`, `store.rs`, `hwbox-decode/src/classifier.rs`, `wtmp.rs`)**:
  - Applied a deterministic 3-tier ring frame anchoring priority across `collect.rs` (`select_blackbox_frames_for_collect`) and `classifier.rs` (`select_relevant_frames`) whenever `boot_changed == true` OR `same_boot_force == true`:
    1. **Priority 1**: Anchor frames matching a known distinct `prev_boot_id` (`boot_id_hash(prev_boot_id)`), preserving strict zero-bleed isolation when `boot_changed == true` and `prev_boot_id` has 0 frames while the ring holds only `current_boot_id`.
    2. **Priority 2**: When `prev_boot_id` is absent or unmatched in `blackbox.ring` and the ring contains `>= 2` distinct boots, anchor the second-newest (historical) boot so both classifier summaries (`blackbox_tail_summary` / `silent_reset_summary`) and `raw/blackbox_prev_tail.ring` capture the pre-crash boot rather than current-boot frames.
    3. **Priority 3**: Fall back to current-boot frames as snapshot reference only when the ring holds solely `current_boot_id`, and never pass unanchored current-boot tail timestamps as `prev_boot_tail_s` into `compute_boot_continuity`.
  - Enforced the strict monotonic invariant `prev_boot_end_s <= curr_boot_start_s` in `hwbox-decode/src/wtmp.rs` (`compute_boot_continuity`), cleanly rejecting any candidate `prev_boot_end_s > curr_boot_start_s` (`prev_boot_end_*`, `downtime_s`, and `prev_boot_uptime_s` set to `None`) so same-boot `--force` runs never emit inverted downtime.
- **O(N) 2-State Deterministic DP for Delayed Dual-Clock BMC SEL Ordering (`hwbox-decode/src/ipmi.rs`)**:
  - Upgraded dual-clock BMC SEL timestamp alignment to an O(N) 2-state deterministic dynamic programming solver (`S0`: `raw_utc_fallback`, `S1`: `delta_aligned`) over `record_id`-ascending valid-timestamp records, activating strictly when `bmc_clock_valid`, `|delta_s| >= 1800`, and either future-threshold overflow (`raw_ts + delta > host_sample_s + 300` while `raw_ts <= host_sample_s + 300`) or a `|delta|`-consistent adjacent backward jump (`cur_raw < prev_raw - 1800`) is detected.
  - Minimizes exact `i128` node future penalties (`10^9`), inversion penalties (`cur_ts < prev_ts - 300`), state-switch penalties (`(|delta| / 3).clamp(600, 3600)`), and span compactness so delayed post-crash inspections (+0h, +5.5h, +24h, +72h, positive or negative `delta_s`) produce identical chronological UTC timestamps with zero future skew and 100% single-clock BMC zero-regression (`dual_clock_detected == false`).

### Added
- **Production Bilingual User Manuals & Packaging/Guardrail Sync (`README.md`, `README.zh-CN.md`, `deploy/packaging/`, `.github/workflows/ci.yml`, `tests/audit_cleanroom.py`)**:
  - Added full 9-section 1-to-1 production user manuals in English (`README.md`) and Simplified Chinese (`README.zh-CN.md`) with top language switchers covering installation, quickstart, all 9 CLI subcommands, `exec-json` drop-in providers, authenticated UDP mirroring, and troubleshooting.
  - Bundled `README.zh-CN.md` alongside `README.md` across `deploy/packaging/hwbox.spec` (`%doc`), `deploy/packaging/debian/rules`, and `.github/workflows/ci.yml` (both static musl release tarball and XZ-compressed `.deb`).
  - Added `check_bilingual_readme` to `tests/audit_cleanroom.py` verifying presence, non-emptiness, cross-links, UTF-8/LF encoding, and clean-room compliance for both manuals.

## [0.3.2] - 2026-12-03

Field-hardened forensic accuracy (journald PID 1 & activity window, Linux `amd.c` AMD FCH `S5_RESET_STATUS` calibration, `CATERR`/P1/P2 priority over BMC reset, BMC SEL dual-clock fallback), multi-boot offline ring inspection, bounded raw snapshots, one-click `hwbox triage`, and self-contained zero-PSK `hwbox bundle`.

### Fixed
- **Journald PID 1 Filtering & Terminal Activity Window Validation (`hwbox-decode/src/kmsg.rs`, `classifier.rs`, `hwbox-os/src/pstore_kdump.rs`, `hwbox-cli/src/commands/collect.rs`)**:
  - Rejected non-PID-1 `systemd[<pid!=1>]:` and `user@<uid>.service` shutdown lines from emitting `OS_JOURNAL_SHUTDOWN`; system-level collection queries `journalctl -b -1 _PID=1 --no-pager -o short-unix -n 5000` (CentOS 7.9 `systemd 219` compatible) alongside kernel logs and tail timestamp capture.
  - Exported `extract_last_journal_timestamp_s` and `classify_incident_with_journal_tail`: rejects `OS_JOURNAL_SHUTDOWN` events older than `max(prev_boot_blackbox_tail_wall_s, last_journal_ts_s)` by `> 60s` or followed by same-boot blackbox telemetry `> 15s`, recording `"stale_journal_shutdown_superseded_by_subsequent_activity"` in `verdict.conflicts`.
- **AMD FCH `S5_RESET_STATUS` Calibration & Safe `boot0` Fallback (`hwbox-decode/src/chipset_reset.rs`, `hwbox-os/src/kmsg_reader.rs`, `chipset_reset.rs`, `collect.rs`)**:
  - Calibrated `decode_amd_fch_s5_reset_status(raw: u32)` to Linux kernel `arch/x86/kernel/cpu/amd.c`: Bit 0 (`0x0000_0001`, `BP_THERMTRIP_L`) & Bit 9 (`0x0000_0200`, `int_thermal_trip`) -> `CHIPSET_THERMAL_TRIP` (`P1 thermal_trip`); Bit 23 (`0x0080_0000`, `triple_fault`) -> `CHIPSET_AMD_TRIPLE_FAULT` (`P2 hw_mce_fatal`); Bit 27 (`0x0800_0000`, `sync_flood`) -> `CHIPSET_AMD_SYNC_FLOOD` (`P2 sync_flood`); Bit 29 (`0x2000_0000`, `watchdog_rst`) -> `CHIPSET_WATCHDOG_RESET` (`P3 watchdog_timeout`); Bit 1 `power_btn`, Bit 2 `shutdown`, Bit 4 `user_reset`, Bit 16 `pin_rst`, Bit 22 `software_rst`, Bit 24 `pwr_good_fail`.
  - Non-fault status bits (e.g. Bit 20 `SW_CF9`, Bit 21 `ACPI_PWR_STATE`, Bit 11 — such as `0x00300800`) now emit `Severity::Info` `CODE_CHIPSET_AMD_S5_RESET_INFO` (supporting evidence only; never triggers false watchdog/shutdown or overrides `P4 silent_hard_reset` to `P0`).
  - Added pure-Rust (zero regex) log extraction for `x86/amd: Previous system reset reason [0x...]: ...`, `Previous system reset reason: 0x...`, `S5_RESET_STATUS=0x...`, `PMxC0=0x...`, and `SyncFlood`, backed by pure Safe Rust `read_boot_kmsg_head` (`O_NONBLOCK | O_CLOEXEC` on `/dev/kmsg`, `0` added `unsafe` — `hwbox-os` remains at 23) with `journalctl -b 0 -k` (`read_current_boot_kernel_journal_head`) fallback.
- **P1/P2 Hardware Fault Priority Over `P0 remote_bmc_reset` & Latched `AC_FAILED` Disambiguation (`hwbox-decode/src/classifier.rs`, `hwbox-proto/src/report.rs`)**:
  - Split P0 into `p0_graceful` vs `p0_bmc_reset` (`IPMI_RESTART_CHASSIS_CONTROL`, `IPMI_RESTART_PEF_RESET`, `IPMI_RESTART_PEF_POWER_CYCLE`). When confirmed P1/P2 hardware faults (`CATERR`/`MCE`/`CPER`/`EDAC UE`/thermal/PSU) exist alongside `p0_bmc_reset`, the P1/P2 hardware fault wins, `p0_bmc_reset` moves to `secondary_evidence_ids`, `verdict.recovered_via` records `"remote_bmc_reset"`, and `verdict.summary` appends `" (recovered via remote_bmc_reset)"`.
  - When a timestamped P2 hardware fault is present and the ONLY P1 evidence is untimestamped latched `IPMI_CHASSIS_AC_FAILED` (no timestamped AC-lost SEL or other P1 fault), P2 wins and `ipmi-chassis-ac-failed` is demoted to `secondary_evidence_ids` and `verdict.conflicts`.
- **BMC SEL Dual-Clock Future-Timestamp Fallback & Ordering (`hwbox-decode/src/ipmi.rs`, `hwbox-proto/src/report.rs`, `collect.rs`)**:
  - Added `ipmi_to_fault_events_with_clock_check` with `SKEW_TOLERANCE_S = 300`: if applying `delta_s` pushes a SEL timestamp past `host_sample_s + 300` while `raw_ts_s <= host_sample_s + 300`, falls back to raw UTC (`aligned_ts_s = raw_ts_s`, `clock_delta_s = 0`, `clock_alignment_mode = "raw_utc_fallback"`, `clock_delta_applied = false`).
  - Detects mixed UTC/local dual-clock BMCs (both `delta_aligned` and `raw_utc_fallback` observed, or adjacent ascending SEL records jumping backward `> 1800s`), setting `bmc_clock.dual_clock_detected = true` and recording `"bmc_sel_dual_clock_detected"` in `collectors_status.ipmi` and `verdict.conflicts`.
- **Drop-In Provider Timeout Headroom, Doctor Diagnostics, `same_boot_force` & APEI/HEST `pcie_aer` (`hwbox-cli`)**:
  - Raised default drop-in `timeout_ms` from `1500` to `4000` (and `baseline_command` floor to `5000 ms`) across `config.rs`, `dropin_exec.rs`, and `deploy/providers.d.example/90-custom-json.toml.example`.
  - Added tight-headroom warnings (`elapsed_ms >= 55%` of `timeout_ms` or `< 1500 ms` remaining -> `recommended_timeout_ms` & `latency_warning`) and low-cadence notes (`elapsed_ms >= 1400 ms` -> `cadence_note`) to `hwbox doctor --test-providers`.
  - Downgraded `pcie_aer` (`aer_count == 0`) to `info` in zero-subprocess `hwbox doctor` when `/sys/firmware/acpi/tables/HEST` is present (APEI/HEST Firmware-First).
  - Preserved real `prev_boot_id` across same-boot `hwbox collect --force` re-collections (`store.rs`) and marked reports with optional `same_boot_force: true`.

### Added
- **Multi-Boot Offline Ring Inspection & Universal `blackbox_tail_summary` (`hwbox-proto`, `hwbox-decode/src/classifier.rs`, `hwbox-cli/src/commands/analyze.rs`)**:
  - Populated optional `report.blackbox_tail_summary` across ALL priorities (`P0`–`P4`) whenever target-boot blackbox frames exist, explicitly tracking `throttle_reported` (`PRESENCE_THROTTLE`) and `missing_metrics`.
  - Extended `hwbox analyze --ring <PATH>` with `--list-boots`, `--prev-boot`, `--boot-hash <HEX>`, `--tail-sec <N>` (`1..=300`, default `10`), and `--dump-frames [N]` (default `15`, max `120`) rendering a compact frame table (`-` for missing metrics, strictly read-only).
- **Bounded Raw Forensic Snapshots & `boot_continuity` (`hwbox-proto`, `hwbox-decode/src/wtmp.rs`, `hwbox-os`, `hwbox-cli/src/commands/collect.rs`)**:
  - Added 6 bounded raw snapshots under an independent `<= 512 KiB` total budget (accounted separately from existing `smbios_dmi.bin` / `acpi_bert_*.bin` captures; disable with `hwbox collect --no-raw-snapshots`), indexed in `report.raw_snapshots`: `blackbox_prev_tail.ring` (up to 600 frames / last 300s, `<= 153,600 B`, valid 256B CRC32 ring format), `prev_boot_journal_tail.log` (120 lines, `<= 64 KiB`), `prev_boot_kernel_err.log` (100 warning..emerg lines, `<= 64 KiB`), `curr_boot_kernel_head.log` (first 250 lines, `<= 64 KiB`), `wtmp_recent.json` (last 10 records, `<= 32 KiB`), and `hwmon_snapshot.txt` (`<= 32 KiB`, zero subprocesses).
  - Added `report.boot_continuity` (`wtmp::compute_boot_continuity`) summarizing previous-boot runtime, end timestamp/source, human-readable downtime, and `consecutive_unclean_boots`.
- **One-Click `hwbox triage` Subcommand (`hwbox-cli/src/commands/triage.rs`, `mod.rs`)**:
  - Added 9th CLI subcommand `hwbox triage [--refresh|--force] [--incident <ID>] [--frames [N]] [--json] [--bundle [PATH]] [--config PATH] [--state-dir DIR]` with zero-arg auto-collect (when current boot is uncollected) and zero-write inspection (when already collected).
  - Renders 6 high-density diagnostic blocks: Verdict & Conflicts, Boot Continuity, Hardware Reset & BMC (including `ipmi_si` OOB BMC hint when `/dev/ipmi0` is absent), Pre-Death Blackbox Last 10s (with optional `--frames` table), Prev Boot Last Words with pure-Rust log spam folding (`[xN repeated: ...]`), and zero-subprocess Doctor Warnings.
- **Upgraded Self-Contained `hwbox bundle` (`hwbox-cli/src/commands/bundle.rs`)**:
  - Added minimalist defaults (omitting `<incident_id>` defaults to `latest` with auto-collect unless `--no-collect`; omitting `-o` writes `hwbox-bundle-<host>-<incident_id>.tar.gz` to cwd or `/tmp`) plus `--raw-id` and `--no-collect`, preserving full backward compatibility with `hwbox bundle [latest|<id>] -o <out.tar.gz> [--redact]`.
  - Packages deterministic (`mtime=0`, `uid=0`, `gid=0`) self-contained archives containing `SUMMARY.txt`, `report.json`, `raw/*`, `doctor.json`, `api_status.json`, `config_redacted.toml`, and `providers_redacted/*.toml`, printing archive path, byte size, SHA-256, and a copy-paste inspection command.
  - Enforces an **absolute zero-PSK guarantee**: never reads or embeds `remote_udp.psk_file` contents under ANY flag (including `--raw-id`), emitting only path and existence/permission metadata in `config_redacted.toml`.
- **Backward-Compatible `report-v1` Schema Extension & Smoke Coverage (`schemas/report-v1.schema.json`, `tests/validate_schemas.py`, `tests/distro_smoke.sh`)**:
  - Added the 6 optional `v0.3.2` `IncidentReport` fields (`verdict.recovered_via`, `bmc_clock.dual_clock_detected`, `blackbox_tail_summary`, `same_boot_force`, `boot_continuity`, `raw_snapshots`) without altering `required` arrays, verified with legacy `v0.3.1` + populated `v0.3.2` positive/negative fixtures in `tests/validate_schemas.py` and offline `hwbox triage --help` in `tests/distro_smoke.sh`.

## [0.3.1] - 2026-12-03

Intel PCH chipset reset whitelist hardening against modern eSPI (`00:1f.0`) and SPI (`00:1f.5`) false-positive `GLOBAL_RST_OR_THERMTRIP` verdicts.

### Fixed
- **Three-Way Architecture & PCI Function Whitelist Split for Intel PCH (`hwbox-os/src/chipset_reset.rs`, `hwbox-decode/src/chipset_reset.rs`, `hwbox-cli/src/commands/collect.rs`)**:
  - Replaced the flat Intel PCH whitelist with strict 3-way classification (`IntelPchKind`) validating `vendor_id == 0x8086`, exact PCI function number parsed from the trailing `.f` of the BDF (`parse_pci_function`), exact `device_id`, and compatible PCI class (never allowing PCI config reads based solely on `class == 0x060100` or `class == 0x0C8000`):
    1. **`IntelLegacyLpcPciConfig` (`func == 0` only, class `0x0601xx`)**: Legacy Intel PCH platforms where `GEN_PMCON_1/2/3` genuinely reside at `00:1f.0` PCI config `0xA0..0xA6` (C600/X79 Patsburg, C610/X99 Wellsburg `0x8D40..=0x8D5F`, 6/7/8/9-series Cougar/Panther/Lynx/Wildcat Point). Masks off `0xA6..0xA8` (`GEN_PMCON_LOCK`) so BIOS lock bits never masquerade as `SYSPWR_FLR` or `GLOBAL_RST_OR_THERMTRIP`.
    2. **`IntelPmcPciConfig` (`func == 2` only, class `0x0580xx` or `0x0C80xx`)**: Standalone Intel PMC devices exposing `GEN_PMCON_A/B` at `00:1f.2` PCI config `0xA0..0xA8` (C620 Lewisburg `0xA1A1`/`0xA221`, 100-series/C230 `0xA121`, 100/200-LP `0x9D21`, 200-series/Z370/C422 `0xA2A1`). Strictly enforces `func == 2` so `00:1f.0` (LPC/eSPI) and `00:1f.5` (SPI Flash controllers such as `0x7AA4`, even when `class == 0x0C8000`) are completely ignored and never opened.
    3. **`IntelModernEspiMmioOnly` (`func == 0` only, class `0x0601xx`)**: Modern Intel 100/200/C620/300/C240/400/500/600/700/800-series, W790 (including `0x7A8A` and `0x7A80..=0x7A9F`), C260 (`0x7A13`/`0x7A14`), C741 Emmitsburg / Eagle Stream (`0x1B80..=0x1B9F`, including `0x1B81`), and Birch Stream / Granite Rapids / W890 (`0x5780..=0x579F`, including `0x5795`) eSPI/LPC controllers on `00:1f.0` where PCI config `0xA0`/`0xA4` holds eSPI Generic I/O Decode registers (e.g., `0x000c0ca1` for IPMI KCS ports `0xCA0–0xCAF`) rather than `GEN_PMCON_B`. Never opens `00:1f.0/config`; defers reporting so a co-located `00:1f.2` PMC can still match, preserves the read-only `iTCO_wdt` `WDIOF_CARDRESET` watchdog path without fabricating `gen_pmcon_a`/`gen_pmcon_b` (`Option<&IntelGenPmconDecoded>`), and otherwise returns `SkippedRequiresKernelInterface` (`CollectorState::Skipped`) with a clear diagnostic explanation.
  - Hardened `parse_pci_function` to validate full `[domain:]bus:dev.func` hex BDF syntax (`dev <= 0x1F`, no mixed separators), rejected `0xFFFF_FFFF` Master Abort values in `GEN_PMCON_A` (`0xA0..0xA4`), and normalized Windows fixture underscore BDFs (`0000_00_1f.2` -> `0000:00:1f.2`) in `hwbox-decode/src/chipset_reset.rs` for consistent `PcieBdf` correlation.
- **Regression Coverage (`hwbox-os`, `hwbox-decode`, `hwbox-cli`)**:
  - Added unit and end-to-end regression tests covering modern Intel W790 eSPI (`0000:00:1f.0` `0x8086:0x7a8a` with real eSPI I/O decode words + `0000:00:1f.5` `0x8086:0x7aa4` SPI), W790 + `iTCO_wdt` watchdog fallback, co-located C620 `0000:00:1f.2` (`0xA1A1`), Legacy C610 `0000:00:1f.0` (`0x8D44`), and misplaced C620 PMC ID rejection on `func == 0` and `func == 5`.

## [0.3.0] - 2026-12-03

Deep UEFI 2.10 CPER decoding, multi-vendor server motherboard OEM SEL dictionary, and 8-distro cross-Linux RPM/DEB container smoke verification.

### Added
- **UEFI 2.10 Deep CPER Decoding (`hwbox-decode/src/cper.rs`, `hwbox-cli/src/commands/collect.rs`)**:
  - **IA32/X64 Processor Error (`DC3EA0B0-A144-4797-B95B-53FA242B6E1D`)**: Decodes all 4 UEFI 2.10 Error Type GUIDs (Cache Check, TLB Check, Bus Check, MS Check) with exact Table N.5–N.8 `check_info` bitfields (transaction type, operation, level, `PCC`, `UC`, `PreciseIP`, `RestartableIP`, `Overflow`, Bus timeout/participation/address-space), CPUID family/model/stepping signature, target/requestor/responder/IP fields, and bounded Processor Context Information blocks.
  - **Platform Memory 1 & 2 (`A5BC1114`, `61EC04FC`)**: Decodes all 16 UEFI `memory_error_type` names and correlates SMBIOS Type 17 `module_handle` directly to physical DIMM locators, manufacturers, part numbers, and serial numbers during `hwbox collect`.
  - **PCIe Error (`D995E954`)**: Decodes packed BDF (`segment@33..35`, `bus@35`) and full 96-byte AER uncorrectable/correctable status register bit names.
- **Server Motherboard OEM SEL Dictionary (`hwbox-decode/src/ipmi_sel.rs`, `ipmi.rs`, `classifier.rs`)**:
  - Added IANA Private Enterprise Number (PEN) vendor dictionary covering Supermicro (`10876`), Dell (`674`), HPE (`11` / `47196`), Intel (`343`), Lenovo (`19046` / `20301`), ASUSTeK (`2623`), and OpenBMC (`49871`).
  - Implemented dual-path OEM SEL decoding for both Type `0x02` vendor sensors (including Supermicro Memory `0x0C` DIMM slot extraction such as `CPU1 DIMMA2`) and Type `0xC0..=0xDF` timestamped / `0xE0..=0xFF` non-timestamped OEM records, preserving `iana_id`, `vendor`, `record_type`, `dimm_slot`, and `raw_hex` in event details.
  - Enforced zero-false-positive fallback: any unknown vendor or unrecognized OEM payload decodes strictly to `IPMI_SEL_OEM_RAW` (`Severity::Info`) and never triggers P1–P3 verdicts; confirmed OEM fault codes (`IPMI_SEL_OEM_THERMAL_TRIP`, `IPMI_SEL_OEM_VRM_FAULT`, `IPMI_SEL_OEM_PSU_FAIL`, `IPMI_SEL_OEM_AC_LOST`, `IPMI_SEL_OEM_MEM_UE`, `IPMI_SEL_OEM_PCIE_FATAL`, `IPMI_SEL_OEM_CPU_IERR`, `IPMI_SEL_OEM_WATCHDOG_ASR`) wire cleanly into the P1/P2/P3 classifier.
- **Cross-Distro RPM/DEB Packaging & 8-Distro CI Smoke Matrix (`deploy/packaging/`, `tests/distro_smoke.sh`, `.github/workflows/ci.yml`, `tests/audit_cleanroom.py`)**:
  - Hardened `hwbox.spec` (`_binary_payload w2.xzdio`, `_source_payload w2.xzdio`, `AutoReqProv: no`, container-safe systemd scriptlets) and Debian packaging (`override_dh_builddeb: dh_builddeb -- -Zxz`, `dpkg-deb -Zxz`) for seamless installation across legacy and modern RPM/DEB toolchains.
  - Added `tests/distro_smoke.sh` (install, version/permissions/unit check, offline `doctor`/`collect`/`analyze`/`api status` 0-stderr check, idempotent upgrade, and clean uninstall) and an 8-distro CI container smoke matrix covering CentOS 7.9, Rocky Linux 8/9/10, Debian 12, and Ubuntu 22.04/24.04/26.04, gated by packaging compatibility assertions in `tests/audit_cleanroom.py`.

## [0.2.0] - 2026-12-02

Authenticated off-box UDP blackbox mirroring, offline ring analysis, expanded read-only Intel PCH / AMD FCH chipset reset whitelists, and Channel B Rust/C11 reference clients.

### Added
- **Authenticated 364-Byte Remote UDP Blackbox Mirroring (`hwbox-proto`, `hwbox-cli`, `schemas/udp-v1.h`, `deploy/`)**:
  - Defined `HwboxUdpPacketV1` (`HWBU` magic, version 1, validated ASCII hostname `1..=64`, optional constant-time pure-Rust HMAC-SHA256 over `[0..76] || [108..364]`, and inner 256-byte `IngestFrameV1`) with zero new external crates (`Cargo.lock` unchanged at 40 packages) and full C11 ABI layout parity (`schemas/udp-v1.h` + `tests/c_layout_check.c`).
  - Added `[remote_udp]` configuration in `hwbox.toml` (`enabled`, up to 4 `targets`, `chmod 600` `psk_file` >= 16 bytes, `hostname_override`, `send_every_n_frames` with immediate forwarding of markers and `FRAME_TYPE_FAULT_PULSE`) plus `hwbox doctor` `remote_udp` validation.
  - Upgraded `hwbox receiver` with `--bind`, `--data-dir` (`--out` alias), `--psk-file`, `--require-auth`, `--ring-size-mib` (`1..=64`), `--max-hosts`, and per-host monotonic token-bucket `--rate-limit-pps`, plus opt-in hardened `deploy/hwbox-receiver.service` (installed disabled by default across RPM, DEB, and `install.sh`).
  - Added read-only offline ring analyzer `hwbox analyze --ring <PATH> [--json]` (plus `--json` support for stored incidents) reusing the unified `classifier::classify_incident` + `slice_tail_window` pipeline.
- **Intel PCH & AMD FCH Read-Only Chipset Reset Whitelists & Classifier Linkage (`hwbox-os`, `hwbox-decode`, `hwbox-cli`)**:
  - Added bounded `SysfsAccess::read_bytes_bounded` (reading at most 256B of PCI config space) and `probe_watchdog_devices` (`iTCO_wdt` / `sp5100_tco`) with **0 new `unsafe` blocks** (`hwbox-os` remains at 23) and **zero raw memory or legacy I/O port access**.
  - Expanded Intel PCH whitelist across C610/C620/C741/Birch Stream/500–800/W790/W890 (`GEN_PMCON_A`/`GEN_PMCON_B` decoding + `iTCO_wdt` cross-check + `PermissionDenied` degradation) and AMD FCH whitelist (`0x790B`/`0x790E`/`0x780B`/`0x780E` aggregating read-only `s5_reset_status` sysfs, `sp5100_tco`, and kernel log `S5_RESET_STATUS`/`PMxC0`/`SyncFlood` records).
  - Wired decoded chipset events into `classifier.rs`: `CHIPSET_THERMAL_TRIP` -> `P1 ThermalTrip`, `CHIPSET_PWR_FLR`/`CHIPSET_PWR_GOOD_FAIL` -> `P1 PowerLoss`, `CHIPSET_AMD_SYNC_FLOOD` -> `P2 SyncFlood`, `CHIPSET_WATCHDOG_RESET` -> `P3 WatchdogTimeout`, and non-overriding `CHIPSET_GRACEFUL_SHUTDOWN` supporting evidence.
- **Channel B Reference Clients (`examples/`)**:
  - Added zero-dependency Rust (`examples/ingest_client_rust.rs`, `#![forbid(unsafe_code)]`, registered in `crates/hwbox-proto/Cargo.toml`) and C11 POSIX (`examples/ingest_client_c.c`, `-std=c11 -Wall -Wextra -Werror`) non-blocking `/run/hwbox/ingest.sock` clients with `--dry-run` and CI verification.

## [0.1.3] - 2026-12-02

Kernel-monotonic blackbox clock stability, restart-resilient tail-window classification, and transient-fault retry hardening for release verification.

### Fixed
- **Linux Kernel `CLOCK_MONOTONIC` in `SystemClock` (`hwbox-os`)**:
  - Switched `SystemClock::now_monotonic_ns()` on Linux to read real kernel `CLOCK_MONOTONIC` (`kernel_monotonic_ns()` + saturated cross-platform `timespec_to_mono_ns()`) so `hwbox-watch.service` restarts never reset frame `mono_ns` back to `0`.
  - Consolidated the `CLOCK_MONOTONIC` call site with `ipmi_ioctl.rs` (keeping `hwbox-os` total `unsafe` count unchanged at 23) with automatic fallback to a process-global `OnceLock<Instant>` on non-Linux hosts or unexpected syscall errors.
- **Unified `(seq, mono_ns)` Ordering & Restart-Resilient Tail-Window Slicing (`hwbox-decode`)**:
  - Changed blackbox frame ordering in `classifier.rs` from `(mono_ns, seq)` to `(seq, mono_ns)` so the newest `seq` frame is always the tail anchor even when historical pre-restart frames carry larger `mono_ns` values.
  - Introduced unified `slice_tail_window(frames, window_ns)` shared across P4 10s/3s/5m summaries, P1 last-10s thermal/power checks, and P0 10s terminal shutdown checks: uses `wall_ns` as primary time axis (with 2s NTP backward-skew tolerance and safe filtering of non-positive or wild future timestamps) and falls back to `mono_ns` with an immediate break guard at any `f.mono_ns > prev_mono` restart discontinuity.
  - Hardened `is_shutdown_marker_superseded` to detect subsequent telemetry activity across `mono_ns` service-restart resets using `wall_ns` progression (`> 1s`) or post-reset telemetry progression.
- **Transient Network Retry in `release.ps1`**:
  - Added `Invoke-GitLsRemoteWithRetry` (up to 4 attempts with `2s / 4s / 8s` backoff, overridable via `HWBOX_RELEASE_RETRY_DELAYS_SEC` for deterministic testing) for both pre-push origin/tag checks and post-push tag readback verification while preserving pure-ASCII PowerShell 5.1 compatibility.

## [0.1.2] - 2026-12-02

Three-layer `systemctl restart` P0 false-positive defense, wildcard/fallback drop-in provider engine, and `hwbox doctor --test-providers` live debugging release.

### Fixed
- **Three-Layer Defense Against `systemctl restart` P0 False Positives (`hwbox-proto`, `hwbox-os`, `hwbox-decode`, `hwbox-cli`)**:
  - Extended `hwbox-ingest-v1` `marker_code` backward-compatibly with `HWBOX_MARKER_SERVICE_STOP = 7` (`MarkerCode::ServiceStop`, 256-byte wire layout unchanged).
  - Added `pstore_kdump::is_host_shutting_down()` probing `HWBOX_HOST_SHUTTING_DOWN`, `/run/systemd/shutdown/scheduled`, `/run/nologin` shutdown keywords, and live `systemctl is-system-running == "stopping"` (300 ms bounded timeout). `hwbox watch` now emits `MARKER_SHUTDOWN_SIGNAL` (`"host-shutdown"`) only during genuine host shutdown and `MARKER_SERVICE_STOP` (`"service-stop"`) on routine service restarts or manual stops.
  - Enforced strict cross-`boot_id` blackbox ring isolation in both `collect` (`filter_blackbox_frames_for_collect`) and `classifier` (`select_relevant_frames`) so `current_boot_id` frames never bleed into `prev_boot_id` boot analysis.
  - Added terminal shutdown validation in `classifier`: `MARKER_SERVICE_STOP` never triggers P0, and historical `MARKER_SHUTDOWN_SIGNAL` / `MARKER_PREPARE_FOR_SHUTDOWN` markers followed by same-boot `MARKER_WATCH_START` or `> 1s` telemetry are flagged in `verdict.conflicts` as `"stale_shutdown_marker_superseded_by_subsequent_activity"` rather than masking P1–P4 incidents.

### Added
- **Wildcard Aggregation & Fallback Pointer Drop-in Engine (`hwbox-cli`, `deploy/`)**:
  - Upgraded `DropinFieldMap` to accept `StringOrList` (single expression or left-to-right fallback pointer list) across all 18 physical quantities (23 keys including `vcore_mv`, `throttle_bool`, `power_limit_bool`, `vrm_alert_bool`, `fan_fault_bool`).
  - Added 6 wildcard `*` aggregation prefixes (`sum:`, `max:`, `min:`, `avg:`, `any_true:`, `any_eq:<literal>:`), nested wildcard paths (e.g. `max:/data/sockets/*/vcore/*/v`), and a `MAX_WILDCARD_NODES = 4096` expansion cap preventing OOM/DoS on oversized JSON arrays.
  - Enforced `ok_pointer` checking on `baseline_command` (`run_baseline_command_checked` / `collect_baseline_snapshot_with_status`), reporting degraded `dropin_baseline` status in `collectors_status` instead of storing error envelopes in `baseline_snapshot`.
- **Live Drop-in Provider Testing (`hwbox doctor --test-providers`)**:
  - Added opt-in `--test-providers` flag to `hwbox doctor` (default off so ordinary `hwbox doctor` spawns zero subprocesses) to audit all `providers.d/*.toml` files, check executable ownership/mode trust, measure execution latency, summarize populated physical fields, and verify `baseline_command` health.
- **Packaging & Systemd Hardening Audit (`deploy/`)**:
  - Updated `deploy/providers.d.example/90-custom-json.toml.example` showcasing wildcard aggregations, fallback lists, and all 18 physical quantities.
  - Audited RPM (`hwbox.spec`), DEB (`debian/rules`, `debian/postinst`), and `install.sh` to guarantee `0755 root:root` `/etc/hwbox/providers.d` and noreplace-safe `0644` `90-custom-json.toml.example`, and documented intentional omission of `PrivateDevices=true` in both systemd service units.

## [0.1.1] - 2026-12-02

Real-hardware noise-reduction, block-device filtering, `api status` observability, and diagnostic polish release.

### Fixed
- **PCIe Bridge, Parent-Slot & Static Zero-AER Noise Reduction (`hwbox-decode`, `hwbox-os`, `hwbox-cli`)**:
  - Skipped PCI-to-PCI bridge class devices (`0x0604xx`) from emitting `PCIE_LINK_WIDTH_*` alerts while keeping their AER counters and Root Port correlation active.
  - Added parent bridge `max_link_width` resolution (`effective_max = min(device_max, parent_max)`) so endpoints installed in physically narrower slots do not trigger false warnings.
  - Downgraded static boot-time link-width mismatches with zero AER on both endpoint and upstream Root Port to `Severity::Info` (`PCIE_LINK_WIDTH_STATIC_MISMATCH`, `static_zero_aer = true`), excluded from `verdict.secondary_evidence_ids` and P4 `precursor_soft_errors_5m`.
  - Escalated live runtime link-width drops in `hwbox watch` to `Severity::Warning` (`PCIE_LINK_WIDTH_RUNTIME_DROP`) triggering immediate `FRAME_TYPE_FAULT_PULSE` and `RuntimeFault` incident freezes.
- **Block Device Removable/Virtual Filtering & Static/Runtime `ioerr_cnt` Split (`hwbox-os`, `hwbox-decode`, `hwbox-cli`)**:
  - Added `/sys/block/<dev>` metadata probing (`removable`, `size`, `device/type`, `ioerr_cnt`, `iodone_cnt`, `address`) and filtered virtual/removable/zero-size/optical devices (`sr*`, `fd*`, `loop*`, `ram*`, `dm-*`, `md*`, `zram*`, `removable == 1`, `size == 0`, SCSI `type == 5` CD/DVD-ROM), reporting `skipped_removable_or_virtual` in the `nvme` collector status.
  - Split real-disk `ioerr_cnt` reporting into static boot-time baselines (`Severity::Info` `BLOCK_IOERR_CNT`, `mode = "static_baseline"`, excluded from `secondary_evidence_ids` and P4 precursors) vs live runtime deltas (`BlockIoErrMonitorState` in `hwbox watch` escalating `Δioerr_cnt > 0` to `Severity::Error` `BLOCK_IOERR_INCREMENT` with `RuntimeFault` freeze and underflow-safe `BLOCK_IOERR_COUNTER_RESET`).
- **`hwbox doctor` Canonical Leading `/` Paths (`hwbox-cli`)**:
  - Normalized all Linux system paths printed by `hwbox doctor` (including `/sys/fs/pstore`, `/sys/firmware/acpi/tables/BERT`, `/sys/devices/system/edac/mc`, `/var/crash`, `/var/log/journal`, `/dev/ipmi0`, `/var/lib/hwbox/blackbox.ring`, `/run/hwbox/ingest.sock`) to include canonical leading `/`.

### Added
- **`hwbox api status --api 1` Tail-Frame Observability (`hwbox-cli`, `schemas/`, `tests/`)**:
  - Extended `api status` `data` with 5 read-only blackbox ring tail-frame fields (`ring_valid_frames`, `last_seq`, `last_frame_age_s`, `active_provider_kind`, `provider_state`) without ever creating or touching `blackbox.ring` or `ingest.sock`.
  - Added strict `ApiStatusData` Draft-07 schema binding in `schemas/hwbox-api-v1.schema.json` with positive and negative validation fixtures in `tests/validate_schemas.py`.

## [0.1.0] - 2026-12-02

Initial public release of `hwbox`, a read-only Linux hardware fault blackbox and reboot root-cause analyzer.

### Architecture & Workspace
- Established a 4-crate synchronous Rust workspace (`hwbox-proto`, `hwbox-decode`, `hwbox-os`, `hwbox-cli`) targeting Rust 1.82+ with `x86_64-unknown-linux-musl` static release builds (`lto = "fat"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`).
- Enforced `#![forbid(unsafe_code)]` at the crate root of `hwbox-proto`, `hwbox-decode`, and `hwbox-cli`; isolated all Linux `ioctl` and signal-handling FFI inside `hwbox-os` with mandatory `// SAFETY:` proofs and zero `std::mem::transmute`.
- Kept zero async runtime (`tokio`/`async-std`) and zero SQLite/C-library dependencies.

### Wire Protocol & Schemas (`hwbox-proto`, `schemas/`)
- Defined the canonical 256-byte little-endian `hwbox-ingest-v1` telemetry, marker, and fault-pulse frame (`IngestFrameV1` and C11 header `schemas/ingest-v1.h`) with zero implicit padding, 20-bit `presence_mask` non-fabrication semantics, 64-bit FNV-1a `boot_id_hash`, and IEEE CRC32 integrity verification.
- Defined unified `FaultEvent` (`event-v1`), `IncidentReport` (`report-v1`), and `ApiEnvelope` (`hwbox-api-v1`) schemas with pure-Rust FIPS 180-4 SHA-256 and ASCII control-character sanitization (`0x00..=0x1F`, `0x7F` -> `\u{FFFD}`).
- Published self-contained Draft-07 JSON Schemas (`schemas/event-v1.schema.json`, `schemas/report-v1.schema.json`, `schemas/hwbox-api-v1.schema.json`) and cross-language verification tests (`tests/c_layout_check.c`, `tests/validate_schemas.py`).

### Safe Hardware Decoders (`hwbox-decode`)
- Implemented bounds-checked, panic-free binary and log decoders:
  - **SMBIOS DMI** (Type 17 memory devices & Type 38 IPMI device info) with strict cursor advancement and 4096-structure loop protection.
  - **IPMI** responses (`GetDeviceId`, `GetChassisStatus`, `GetSystemRestartCause`, `GetSelInfo`, `GetSelTime`, `GetSelEntry`) with Host-BMC clock validity threshold (`0x2000_0000`) and offset alignment.
  - **ACPI BERT & CPER** status blocks strictly aligned with UEFI 2.10 / Linux `include/linux/cper.h` packed layouts (IA32/X64 Processor, Platform Memory `A5BC1114` `card_handle@76..78` & `module_handle@78..80`, Platform Memory 2 `61EC04FC` `card_handle@88..92` & `module_handle@92..96` `u32` bit 19, PCIe `D995E954` packed `seg@33..35`, `bus@35`, `aer_uncor_status@116..120`, `aer_cor_status@128..132`, Processor Generic, Firmware Error) with graceful degradation when `data/BERT` is unavailable.
  - **pstore** (`erst-*`, `dmesg-*`, `console-*`, including zlib-compressed `*.enc.z`) and **`wtmp`** binary shutdown/reboot records.
  - **EDAC** DIMM/csrow monitors with 5-minute monotonic CE storm detection and SMBIOS handle/locator cross-mapping.
  - **PCIe AER** monitors with 60-second correctable burst windows, link width degradation detection, and ASPM idle speed-downshift filtering.
  - **NVMe** Identify ELPE, SMART/Health log, 64-byte Error Log entries, and block `ioerr_cnt`.
  - **Watchdog** `bootstatus` bitmask decoding, **`/dev/kmsg` / `journald`** fault & shutdown pattern parsing, and **`turbostat`** dynamic header parsing.
- Implemented cross-subsystem correlation (`timeline.rs`) merging PCIe BDF, SMBIOS Handle, and DIMM Locator keys, plus the deterministic **P0–P4** root-cause classifier (`classifier.rs`) with conflict reporting and `SilentResetSummary` generation.

### Isolated OS & Read-Only Safety Layer (`hwbox-os`)
- Implemented `RealSysfs` with `HWBOX_SYSFS_ROOT` hermetic override, `..` traversal rejection, `O_CLOEXEC | O_NOFOLLOW` reads, and a strict 4 MiB per-file read cap.
- Implemented atomic file persistence (`write_file_atomic`) and strict drop-in executable verification (`verify_trusted_executable`: absolute path, non-symlink, regular file, root UID 0, non-group/world-writable `0o022`).
- Implemented read-only Linux `ipmi_ioctl` (mandatory `IPMICTL_SET_GETS_EVENTS_CMD(0)`, 6-command NetFn/Cmd whitelist, 2s per-command / 15s session deadline) and `nvme_ioctl` (`O_RDONLY | O_CLOEXEC`, mandatory `RAE=1` on `Get Log Page`, 72-byte `NvmeAdminCmd` ABI check).
- Implemented non-blocking `/dev/kmsg` reading with `EPIPE` overrun recovery, SHA-256 deduplicated `pstore` salvage, and Kernel Lockdown-aware (`[integrity]` / `[confidentiality]`) chipset reset probing with zero `/dev/mem` or `/dev/port` access.

### Blackbox Ring, Telemetry Cascade & CLI (`hwbox-cli`)
- Implemented fixed-size pre-allocated `blackbox.ring` (8 MiB default, torn-slot tolerant via CRC32, monotonic `seq` recovery) and non-blocking UDP mirror + multi-host `hwbox receiver`.
- Implemented the 5-level telemetry cascade (`ingest.sock` -> drop-in `exec-json` -> `turbostat` -> `sensors -j` supplement -> native Linux sysfs/RAPL/hwmon/procfs) with `baseline_command` snapshots and `ok_pointer` degraded fallback.
- Implemented all 8 CLI subcommands (`doctor`, `collect`, `watch`, `analyze`, `events`, `bundle` with `--redact`, `receiver`, `api`), FIFO incident retention quota (default 50), and strict 0-stderr single-line `hwbox-api-v1` routing.

### Deployment, Packaging & CI
- Added hardened systemd units (`deploy/hwbox-collect.service`, `deploy/hwbox-watch.service`), commented example configs (`deploy/hwbox.toml.example`, `deploy/providers.d.example/90-custom-json.toml.example`), RPM spec, Debian packaging, POSIX/bash install & uninstall scripts.
- Added pure-ASCII PowerShell 5.1/7 compatible `release.ps1`, clean-room/safety gate `tests/audit_cleanroom.py`, and GitHub Actions CI/Release workflow (`.github/workflows/ci.yml`) including CentOS 7.9 static musl smoke tests.
