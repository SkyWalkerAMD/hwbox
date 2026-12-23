Name:           hwbox
Version:        0.9.1
Release:        1%{?dist}
Summary:        Read-only Linux hardware fault blackbox and reboot root-cause analyzer

License:        Apache-2.0
URL:            https://github.com/SkyWalkerAMD/hwbox
Source0:        %{name}-%{version}.tar.gz

# Cross-distro payload compatibility (CentOS 7.9 rpm 4.11 through Rocky 10).
%define _binary_payload w2.xzdio
%define _source_payload w2.xzdio

# Static musl ELF64 binary has zero shared library dependencies.
AutoReqProv:    no
Requires:       /bin/sh

# Prebuilt static musl binaries have no debuginfo sections.
%global debug_package %{nil}

%description
hwbox is a read-only Linux hardware fault blackbox and reboot forensic tool
written in Rust. It captures early-boot crash evidence (ACPI BERT/CPER, pstore,
BMC IPMI SEL, EDAC, PCIe AER, NVMe SMART/Error Log, watchdog bootstatus, wtmp,
journald) alongside a fixed-size 256-byte telemetry blackbox ring buffer and
classifies unexpected reboots across a P0-P4 root-cause hierarchy.

%prep
%setup -q

%build
if [ -n "${HWBOX_PREBUILT_BIN:-}" ] && [ -x "${HWBOX_PREBUILT_BIN}" ]; then
    cp "${HWBOX_PREBUILT_BIN}" ./hwbox
else
    cargo build --release --locked -p hwbox-cli
    cp target/release/hwbox ./hwbox
fi

%install
rm -rf %{buildroot}
install -D -m 0755 ./hwbox %{buildroot}%{_bindir}/hwbox
install -D -m 0644 deploy/hwbox-collect.service %{buildroot}%{_unitdir}/hwbox-collect.service
install -D -m 0644 deploy/hwbox-watch.service %{buildroot}%{_unitdir}/hwbox-watch.service
install -D -m 0644 deploy/hwbox-receiver.service %{buildroot}%{_unitdir}/hwbox-receiver.service
install -d -m 0755 %{buildroot}%{_datadir}/hwbox/systemd
install -m 0644 deploy/systemd/hwbox-watch.hardening.conf %{buildroot}%{_datadir}/hwbox/systemd/hwbox-watch.hardening.conf
install -m 0644 deploy/systemd/hwbox-watch.el7.conf %{buildroot}%{_datadir}/hwbox/systemd/hwbox-watch.el7.conf
install -m 0644 deploy/systemd/hwbox-collect.hardening.conf %{buildroot}%{_datadir}/hwbox/systemd/hwbox-collect.hardening.conf
install -m 0644 deploy/systemd/hwbox-receiver.hardening.conf %{buildroot}%{_datadir}/hwbox/systemd/hwbox-receiver.hardening.conf
install -m 0644 deploy/systemd/hwbox-receiver.el7.conf %{buildroot}%{_datadir}/hwbox/systemd/hwbox-receiver.el7.conf
install -m 0644 deploy/systemd/60-hwbox-persistent.conf %{buildroot}%{_datadir}/hwbox/systemd/60-hwbox-persistent.conf
install -D -m 0644 deploy/systemd/85-hwbox.preset %{buildroot}/usr/lib/systemd/system-preset/85-hwbox.preset
install -D -m 0644 deploy/hwbox.toml.example %{buildroot}%{_sysconfdir}/hwbox/hwbox.toml.example
install -D -m 0644 deploy/providers.d.example/90-custom-json.toml.example \
    %{buildroot}%{_sysconfdir}/hwbox/providers.d/90-custom-json.toml.example
install -d -m 0755 %{buildroot}%{_sharedstatedir}/hwbox
install -d -m 0750 %{buildroot}%{_sharedstatedir}/hwbox/receiver
install -d -m 0755 %{buildroot}%{_sysconfdir}/hwbox/providers.d

%post
install -d -m 0755 /var/lib/hwbox >/dev/null 2>&1 || :
install -d -m 0750 /var/lib/hwbox/receiver >/dev/null 2>&1 || :
SYSTEMD_VER=""
if command -v systemctl >/dev/null 2>&1; then
    SYSTEMD_VER="$(systemctl --version 2>/dev/null | sed -n '1s/^systemd[[:space:]]*\([0-9][0-9]*\).*/\1/p' || true)"
fi
if [ -n "${SYSTEMD_VER}" ] && [ -d /etc/systemd/system ]; then
    if [ "${SYSTEMD_VER}" -ge 235 ]; then
        if [ -f /usr/share/hwbox/systemd/hwbox-watch.hardening.conf ]; then
            install -d -m 0755 /etc/systemd/system/hwbox-watch.service.d
            install -m 0644 /usr/share/hwbox/systemd/hwbox-watch.hardening.conf \
                /etc/systemd/system/hwbox-watch.service.d/10-hwbox-hardening.conf
        fi
        if [ -f /usr/share/hwbox/systemd/hwbox-collect.hardening.conf ]; then
            install -d -m 0755 /etc/systemd/system/hwbox-collect.service.d
            install -m 0644 /usr/share/hwbox/systemd/hwbox-collect.hardening.conf \
                /etc/systemd/system/hwbox-collect.service.d/10-hwbox-hardening.conf
        fi
        if [ -f /usr/share/hwbox/systemd/hwbox-receiver.hardening.conf ]; then
            install -d -m 0755 /etc/systemd/system/hwbox-receiver.service.d
            install -m 0644 /usr/share/hwbox/systemd/hwbox-receiver.hardening.conf \
                /etc/systemd/system/hwbox-receiver.service.d/10-hwbox-hardening.conf
        fi
    else
        if [ -f /usr/share/hwbox/systemd/hwbox-watch.el7.conf ]; then
            install -d -m 0755 /etc/systemd/system/hwbox-watch.service.d
            install -m 0644 /usr/share/hwbox/systemd/hwbox-watch.el7.conf \
                /etc/systemd/system/hwbox-watch.service.d/10-hwbox-hardening.conf
        fi
        rm -f /etc/systemd/system/hwbox-collect.service.d/10-hwbox-hardening.conf
        rmdir /etc/systemd/system/hwbox-collect.service.d 2>/dev/null || :
        if [ -f /usr/share/hwbox/systemd/hwbox-receiver.el7.conf ]; then
            install -d -m 0755 /etc/systemd/system/hwbox-receiver.service.d
            install -m 0644 /usr/share/hwbox/systemd/hwbox-receiver.el7.conf \
                /etc/systemd/system/hwbox-receiver.service.d/10-hwbox-hardening.conf
        fi
    fi
fi
if [ -f /usr/share/hwbox/systemd/60-hwbox-persistent.conf ]; then
    mkdir -p /etc/systemd/journald.conf.d >/dev/null 2>&1 || :
    if [ ! -e /etc/systemd/journald.conf.d/60-hwbox-persistent.conf ] && [ ! -L /etc/systemd/journald.conf.d/60-hwbox-persistent.conf ]; then
        install -m 0644 /usr/share/hwbox/systemd/60-hwbox-persistent.conf \
            /etc/systemd/journald.conf.d/60-hwbox-persistent.conf >/dev/null 2>&1 || :
    fi
fi
mkdir -p /var/log/journal >/dev/null 2>&1 || :
if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create --prefix /var/log/journal >/dev/null 2>&1 || :
fi
if [ -d /run/systemd/system ]; then
    if command -v journalctl >/dev/null 2>&1; then
        journalctl --flush >/dev/null 2>&1 || :
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl kill -s USR1 systemd-journald >/dev/null 2>&1 \
            || systemctl try-reload-or-restart systemd-journald >/dev/null 2>&1 \
            || :
    fi
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    if [ "$1" -eq 1 ]; then
        systemctl preset hwbox-watch.service hwbox-collect.service >/dev/null 2>&1 \
            || systemctl enable hwbox-watch.service hwbox-collect.service >/dev/null 2>&1 \
            || :
    fi
fi

%preun
if [ "$1" -eq 0 ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl stop hwbox-watch.service >/dev/null 2>&1 || :
        systemctl --no-reload disable hwbox-watch.service >/dev/null 2>&1 || :
        systemctl stop hwbox-receiver.service >/dev/null 2>&1 || :
        systemctl --no-reload disable hwbox-receiver.service >/dev/null 2>&1 || :
        systemctl --no-reload disable hwbox-collect.service >/dev/null 2>&1 || :
    fi
    rm -f /etc/systemd/system/hwbox-watch.service.d/10-hwbox-hardening.conf
    rm -f /etc/systemd/system/hwbox-collect.service.d/10-hwbox-hardening.conf
    rm -f /etc/systemd/system/hwbox-receiver.service.d/10-hwbox-hardening.conf
    rmdir /etc/systemd/system/hwbox-watch.service.d 2>/dev/null || :
    rmdir /etc/systemd/system/hwbox-collect.service.d 2>/dev/null || :
    rmdir /etc/systemd/system/hwbox-receiver.service.d 2>/dev/null || :
    rm -f /etc/systemd/journald.conf.d/60-hwbox-persistent.conf
    rmdir /etc/systemd/journald.conf.d 2>/dev/null || :
fi

%postun
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
fi

%files
%license LICENSE
%doc README.md README.zh-CN.md CHANGELOG.md docs/ARCHITECTURE.md docs/BIOS-GUIDE.md docs/PROVIDER-PROTOCOL.md docs/API.md docs/INTEGRATION-CONTRACT-0.7.0.md docs/INTEGRATION-CONTRACT-0.8.0.md
%{_bindir}/hwbox
%{_unitdir}/hwbox-collect.service
%{_unitdir}/hwbox-watch.service
%{_unitdir}/hwbox-receiver.service
%dir %{_datadir}/hwbox
%dir %{_datadir}/hwbox/systemd
%{_datadir}/hwbox/systemd/hwbox-watch.hardening.conf
%{_datadir}/hwbox/systemd/hwbox-watch.el7.conf
%{_datadir}/hwbox/systemd/hwbox-collect.hardening.conf
%{_datadir}/hwbox/systemd/hwbox-receiver.hardening.conf
%{_datadir}/hwbox/systemd/hwbox-receiver.el7.conf
%{_datadir}/hwbox/systemd/60-hwbox-persistent.conf
/usr/lib/systemd/system-preset/85-hwbox.preset
%dir %{_sysconfdir}/hwbox
%dir %attr(0755, root, root) %{_sysconfdir}/hwbox/providers.d
%config(noreplace) %attr(0644, root, root) %{_sysconfdir}/hwbox/hwbox.toml.example
%config(noreplace) %attr(0644, root, root) %{_sysconfdir}/hwbox/providers.d/90-custom-json.toml.example
%dir %{_sharedstatedir}/hwbox
%dir %attr(0750, root, root) %{_sharedstatedir}/hwbox/receiver

%changelog
* Wed Dec 23 2026 hwbox Maintainers <maintainers@example.invalid> - 0.9.1-1
- Fix bare RFC 3164 syslog timestamp UTC conversion via root-confined TZif
  parsing (avoiding fake Z/+8h drift under --since-utc/--until-utc).
- Eliminate kernel log false positives on sp5100_tco/iTCO_wdt init banners
  and benign SCSI Unit Attention "Power-on or device reset occurred".
- Downgrade bmc_sel deasserted recovery events to Info with dedup isolation
  and exclude out-of-boot-window timestamped BMC SEL records from incident
  verdicts, PSU health, and attribution.
- Add --redact-net network identifier redaction (preserving protected schema
  keys), caller-aware REDACTION_NOTICE.txt header, schemas/live-report-v1.schema.json,
  and unified grab exports (DIAGNOSIS.md, telemetry_tail.csv, offline REPORT.html)
  with --lang zh|en and archive budget tiering.
- Ship default journald persistence drop-in template (60-hwbox-persistent.conf,
  SystemMaxUse=500M) with upgrade-safe install, EL7/container-safe scriptlets,
  and uninstall preservation of /var/log/journal; extend tests/distro_smoke.sh.

* Tue Dec 22 2026 hwbox Maintainers <maintainers@example.invalid> - 0.9.0-1
- Add interactive TTY wizard (`hwbox` / `hwbox menu`) with `HWBOX_NON_INTERACTIVE`
  and `HWBOX_FORCE_INTERACTIVE` overrides, bounded stdin reading, and safe EOF
  zero-write abort.
- Add interactive `y/n` redaction prompt on `grab` (skipped cleanly under
  non-TTY, `-y`/`--yes`, `--json`, `--quiet`, explicit `--redact`/`--raw`, and
  `api grab`).
- Upgrade `grab` defaults (4A: `--history` enabled by default and `16M` archive
  cap via `[bundle].default_max_archive_bytes`) while adding `--fast`, `--full`,
  `--raw`, `--no-history`, `-y`/`--yes`, and short aliases `pack`/`log`.
- Add pure-Rust deterministic `.zip` dual-format output (`--format tar.gz|tgz|zip`,
  output extension inference, `[bundle].default_format`, zero new external
  crates, UTF-8 flag bit 11, Unix `0o100644` entry attrs, outer `0600` on
  unredacted archives, and full `archive_budget` enforcement).
- Tier CLI help into compact `--help` (`<= 30` lines) and full `--help-all` /
  `help --all`, add optional `archive_format` to `grab-manifest-v1` and
  `hwbox-api-v1` (`ApiGrabSummaryData`), extend `tests/distro_smoke.sh`, and
  stabilize `grab.rs` tests with deterministic `statvfs.json` fixtures.

* Mon Dec 21 2026 hwbox Maintainers <maintainers@example.invalid> - 0.8.0-1
- Add RFC3339 UTC exact time-window filtering (`--since-utc`, `--until-utc`)
  across journald, rotated syslog, rasdaemon, IPMI SEL, and GPU Xid events,
  fixing clock injection in `hist_logs`.
- Add native archive byte-budget enforcement (`grab --max-archive-bytes`) with
  deterministic priority-tiered head+tail text truncation and structured
  `truncation_report` in `manifest.json`.
- Add `hwbox api grab --api 1` (`mode = "rw"`, 0 stderr) and `--neutral-root`
  safe single-segment neutral archive root & brand-free output mode with
  anti-traversal/anti-symlink archive verification.
- Add targeted collector allowlists and built-in fast groups (`--collectors`,
  including `fast`, `stress_fast`, `gpu`, `pcie`, `edac`, `sel`, `thermal`)
  recording `requested_collectors` and `skipped_collectors`.
- Add bounded, sanitized stress-batch context injection (`--context-json`,
  `--correlation-id`) and incremental baseline delta engine (`api diagnostics
  --since-baseline`) handling counter resets and reboots.
- Add pure read-only AMD `amdgpu` sysfs/RAS collector (18th canonical collector)
  with server BMC integrated GPU filtering (ASPEED/Matrox/SMI/HiSilicon/ATI
  ES1000/Rage XL) and harden subprocess execution with Unix process-group
  isolation (`setpgid`, `SIGTERM` -> `SIGKILL`, non-blocking D-state detach,
  `collector_status=timeout_isolated`).

* Tue Dec 15 2026 hwbox Maintainers <maintainers@example.invalid> - 0.7.0-1
- Add pre-install historical fault forensics (`--history` / `--include-pre-install`,
  `--since-boots`, `--since-days`, `--collector-timeout`, `--total-timeout`) and
  `hwbox api diagnostics --api 1` (`diagnostics-v1`) with strict read-only
  guarantees and non-failing exit code 0 partial degradation.
- Add accurate host resource probing (`/proc/meminfo` with pre-3.14 fallback,
  EL7-safe `libc::statvfs` for `/` and `state_dir`, `/proc/sys/kernel/tainted`),
  17-collector 6-state health map (`ok|disabled|not_supported|permission_denied|
  timeout|error`), pure-Rust read-only SQLite 3 + WAL `rasdaemon` reader (zero
  `libsqlite3`), gzip-bomb-safe rotated `.gz` log scanner, `/var/lib/systemd/pstore`
  and `kdump` head+tail readers, read-only `ipmitool`/`smartctl`/`nvme`/`nvidia-smi`
  probes, and deterministic 6-category / 4-scope `fault_timeline` deduplication.
- Align APEI/HEST Firmware-First EDAC status (`FirmwareFirst` / `disabled`),
  package `docs/INTEGRATION-CONTRACT-0.7.0.md`, and extend 8-distro smoke tests
  with `hwbox api diagnostics --api 1`.

* Sun Dec 06 2026 hwbox Maintainers <maintainers@example.invalid> - 0.6.0-1
- Add one-command unified support capture (`hwbox grab`) producing a flat
  single-layer `.tar.gz` archive (GRAB_SUMMARY.txt, manifest.json
  GrabManifestV1, live snapshot, top N recent incidents, full blackbox.ring,
  and pure-Rust /var/log/wtmp boot_history.txt; zero nested .tar.gz) with
  smart auto-collect, `[bundle]` config defaults, `--raw-id` 0600 permissions,
  terminal diagnostic card, `--json` GrabResultV1 output, and absolute
  zero-PSK-read guarantee.
- Add one-command read-only health dashboard (`hwbox check`) with zero
  subprocesses by default, zero PSK file reads, watch ring + tail frames +
  `idle=poll` auto-guard, latest incident summary, doctor readiness summary,
  `--strict` automation exit codes (0/2), and `--json` CheckReportV1 output.
- Promote `grab` and `check` to `QUICK COMMANDS (Recommended)` in top-level
  CLI help, add Draft-07 schemas (`grab-manifest-v1`, `check-report-v1`), and
  extend 8-distro smoke tests with `hwbox check --json` and `hwbox grab`.

* Sun Dec 06 2026 hwbox Maintainers <maintainers@example.invalid> - 0.5.0-1
- Add field-level native Linux telemetry backfill ([telemetry]
  backfill_from_native_linux = true) with thermal_zone* fallback, primary
  frequency non-overwrite guard, and doctor sysfs sensor summary.
- Add full-scenario `hwbox bundle` modes (--last <N>, --live read-only host
  snapshot, --full-ring <= 16 MiB, --incident <ID>) with unified redaction and
  preserved zero-PSK defense, plus `hwbox analyze --ring --idle-poll` /
  `--no-host-cmdline` and zero-subprocess `doctor` `systemd_units` check.
- Add userspace crash storm parser (UserspaceCrashSummary) and core-kernel GPF
  / invalid-opcode SDC heuristics (with BUG()/WARN_ON() UD2 exclusion) wired
  into attribution, triage, analyze, and report-v1 schema.
- Refactor systemd units to EL7 systemd 219-clean base directives with
  version-conditional hardening drop-ins (/usr/share/hwbox/systemd/*.conf),
  85-hwbox.preset fresh-install auto-enable, and user-drop-in-safe uninstall.

* Sun Dec 06 2026 hwbox Maintainers <maintainers@example.invalid> - 0.4.1-1
- Add stale /var/crash kdump anti-reuse (kdump_ownership.json <= 16 KiB / 32
  entries LRU / 0644 + prev_boot_start_s/prev_boot_end_s temporal causality
  filter + stale_kdump_ignored audit field).
- Fix EL7 IP:/RIP: Oops symbol extraction (40-line lookahead + trailing panic
  dedup) and 2-tier culprit_module attribution (RIP/IP -> Call Trace, removing
  Modules linked in: false blame; pure core-kernel renders module=core_kernel).
- Add core kernel pointer SDC heuristic (upper_32bit_zeroed_stack_ptr &
  single_bit_flip_kernel_ptr while excluding NULL < 0x10000) with balanced
  attribution split weights so Vmin/SDC crashes are not misattributed.
- Add /proc/cmdline (<= 8 KiB) probe for idle=poll/mce=ignore_ce/nmi_watchdog=0/
  nosoftlockup/noht (doctor, triage, idle=poll waveform guard), partial-stock
  weighting via OcPosture.power_baseline_observed, unified APEI/HEST pcie_aer
  alignment, and marker-frame skipping in api status and analyze --ring.

* Sat Dec 05 2026 hwbox Maintainers <maintainers@example.invalid> - 0.4.0-1
- Add 4-way deterministic fault attribution engine (software_kernel,
  hardware_oc_suspected, hardware_stock_defect, external_ops, indeterminate)
  with kernel software fault parsing (P3 kernel_software_fault), 5-domain MCA
  classification + bounded /var/log/mcelog reader, OC/undervolt posture with
  cross-boot provider_oc_baseline.json sidecar (256B IngestFrameV1 ABI frozen),
  HardwareHealthSummary, and bounded cross-boot HistoryPattern analysis.
- Add adaptive pre-crash slope window (3..=10s) and 5-state LoadWaveform
  fingerprinting on BlackboxTailSummary, optional latest_attribution on
  `hwbox api status --api 1`, and rich attribution rendering in `triage`,
  `analyze`, and `bundle` SUMMARY.txt.
- Fix `SIGTERM`/`SIGINT` interruption during in-flight `exec-json` polling so
  `hwbox watch` exits cleanly without writing spurious native/fallback frames
  before MARKER_SERVICE_STOP / MARKER_SHUTDOWN_SIGNAL.

* Thu Dec 03 2026 hwbox Maintainers <maintainers@example.invalid> - 0.3.3-1
- Fix same-boot `hwbox collect --force` blackbox ring anchoring (3-tier
  priority: distinct prev_boot_id match, second-newest boot in multi-boot ring,
  current-boot snapshot fallback only) and enforce strict monotonic invariant
  `prev_boot_end_s <= curr_boot_start_s` in `wtmp` `boot_continuity`.
- Upgrade BMC SEL dual-clock alignment to an O(N) 2-state deterministic DP
  solver preserving identical chronological UTC ordering during delayed
  post-crash inspections (+5.5h/+24h/+72h, positive or negative delta_s) with
  zero single-clock BMC regression.
- Add production bilingual user manuals (`README.md` + `README.zh-CN.md`),
  package `README.zh-CN.md` in RPM/DEB/musl releases, and enforce bilingual
  presence/cross-link guardrails in `tests/audit_cleanroom.py`.

* Thu Dec 03 2026 hwbox Maintainers <maintainers@example.invalid> - 0.3.2-1
- Filter non-PID-1 systemd user-session shutdown lines out of OS_JOURNAL_SHUTDOWN
  and validate journal shutdown recency against blackbox/journal tail activity.
- Calibrate AMD FCH S5_RESET_STATUS bit decoding to Linux kernel amd.c (Bit 0/9
  thermal trip, Bit 23 triple fault, Bit 27 sync flood, Bit 29 watchdog reset;
  non-fault bits emit Info CODE_CHIPSET_AMD_S5_RESET_INFO), adding safe read-only
  boot0 /dev/kmsg and journalctl -b 0 -k fallback.
- Prioritize confirmed P1/P2 hardware faults over P0 remote_bmc_reset (recording
  verdict.recovered_via) and demote untimestamped latched IPMI_CHASSIS_AC_FAILED
  when timestamped P2 faults exist; add BMC SEL dual-clock future-timestamp
  fallback (dual_clock_detected).
- Extend `hwbox analyze --ring` with multi-boot inspection (--list-boots,
  --prev-boot, --boot-hash, --tail-sec, --dump-frames) and universal
  blackbox_tail_summary with throttle_reported and missing_metrics.
- Raise default drop-in timeout_ms to 4000, add doctor headroom/cadence warnings
  and APEI/HEST Firmware-First pcie_aer info downgrade, preserve prev_boot_id on
  same-boot --force re-collect, add 6 bounded raw snapshots (<= 512 KiB budget),
  one-click `hwbox triage` diagnostics, and upgraded self-contained `hwbox bundle`
  with SUMMARY.txt and absolute zero-PSK guarantee.

* Thu Dec 03 2026 hwbox Maintainers <maintainers@example.invalid> - 0.3.1-1
- Split Intel PCH chipset reset whitelist strictly by architecture and PCI
  function (IntelLegacyLpcPciConfig func 0, IntelPmcPciConfig func 2,
  IntelModernEspiMmioOnly func 0) to eliminate false GLOBAL_RST_OR_THERMTRIP
  verdicts on modern Intel eSPI platforms (such as W790 0x8086:0x7a8a) and
  explicitly reject SPI controllers on 00:1f.5 (class 0x0c8000).
- Preserve safe read-only iTCO_wdt bootstatus fallback without fabricating
  GEN_PMCON register values, mask GEN_PMCON_LOCK on legacy C610 LPC, and add
  unit + E2E regression tests.

* Thu Dec 03 2026 hwbox Maintainers <maintainers@example.invalid> - 0.3.0-1
- Add UEFI 2.10 deep CPER decoding for IA32/X64 Processor (Cache/TLB/Bus/MS
  Check, CPUID signature, bounded Context Info), Platform Memory 1/2 (all 16
  memory error types + SMBIOS Type 17 DIMM correlation), and PCIe Error
  (packed BDF + full 96-byte AER bit decoding).
- Add read-only server motherboard OEM IPMI SEL dictionary across 7 IANA PEN
  vendors (Supermicro, Dell, HPE, Intel, Lenovo, ASUSTeK, OpenBMC) with
  IPMI_SEL_OEM_RAW zero-false-positive fallback and P1/P2/P3 classifier linkage.
- Harden cross-distro RPM packaging (w2.xzdio payload, AutoReqProv: no,
  container-safe systemd scriptlets) and add 8-distro CI smoke matrix.

* Wed Dec 02 2026 hwbox Maintainers <maintainers@example.invalid> - 0.2.0-1
- Add 364-byte authenticated remote UDP blackbox mirroring (HwboxUdpPacketV1,
  HMAC-SHA256, hwbox receiver, [remote_udp] forwarding, hwbox-receiver.service)
  and offline ring analyzer (`hwbox analyze --ring <PATH> [--json]`).
- Expand read-only Intel PCH and AMD FCH chipset reset whitelists (0 /dev/mem)
  and wire chipset events into the P1/P2/P3 classifier.
- Add zero-dependency Rust and C11 Channel B ingest reference clients.

* Wed Dec 02 2026 hwbox Maintainers <maintainers@example.invalid> - 0.1.3-1
- Switch Linux SystemClock::now_monotonic_ns() to kernel CLOCK_MONOTONIC so
  service restarts never reset blackbox frame mono_ns back to 0.
- Unify classifier tail-window slicing on (seq, mono_ns) ordering with wall_ns
  primary axis (2s NTP skew tolerance) and mono_ns discontinuity break guard
  across P4 10s/3s/5m summaries, P1 protection, and P0 shutdown validation.
- Add exponential backoff retry to git ls-remote calls in release.ps1.

* Wed Dec 02 2026 hwbox Maintainers <maintainers@example.invalid> - 0.1.2-1
- Distinguish host shutdown from routine service restart via MARKER_SERVICE_STOP
  (7), is_host_shutting_down() probe, cross-boot_id isolation, and terminal
  shutdown validation in classifier.
- Upgrade drop-in exec-json provider engine with wildcard aggregation prefixes
  (sum/max/min/avg/any_true/any_eq), nested wildcards, 4096-node cap, fallback
  pointer lists, all 18 physical quantities, and baseline ok_pointer guard.
- Add `hwbox doctor --test-providers` live security and field-extraction tester.

* Wed Dec 02 2026 hwbox Maintainers <maintainers@example.invalid> - 0.1.1-1
- PCIe bridge (0x0604xx) skip, parent max_link_width clamping, static zero-AER
  Info downgrade vs runtime link-width drop escalation.
- Removable/virtual/zero-size/optical block device filtering and static vs
  runtime watch ioerr_cnt split.
- Added 5 read-only blackbox tail-frame observability fields to hwbox api status.
- Normalized leading '/' on Linux paths printed by hwbox doctor.

* Wed Dec 02 2026 hwbox Maintainers <maintainers@example.invalid> - 0.1.0-1
- Initial public v0.1.0 release with 4-crate read-only architecture, 256-byte
  hwbox-ingest-v1 telemetry frame, 5-level telemetry cascade, P0-P4 reboot
  classifier, systemd units, and hwbox-api-v1 JSON interface.
