# BIOS, Firmware & Linux Kernel Configuration Guide

`hwbox` is strictly read-only: it extracts the highest-value crash forensics that the platform firmware (BIOS/UEFI, BMC) and Linux kernel are configured to retain across reboots. On servers and overclocked / high-frequency workstations, default BIOS or OS settings frequently discard crash records before Linux boots again.

Use this checklist together with `hwbox doctor` to verify that every evidence path is enabled.

---

## 1. ACPI APEI / BERT / ERST (Firmware Hardware Error Records)

ACPI Platform Error Interfaces (APEI) allow platform firmware to persist fatal CPU Machine Check (MCA), uncorrectable memory ECC, and PCIe fatal errors into non-volatile storage (`BERT` — Boot Error Record Table; `ERST` — Error Record Serialization Table) so Linux can read them on the next boot.

### BIOS / UEFI Settings
- **WHEA / ACPI Error Support**: Enable (`Enabled`) under Server Management / Advanced -> RAS Configuration.
- **APEI / BERT / ERST Support**: Enable `BERT` (Boot Error Record Table) and `ERST` (Error Record Serialization Table).
- **Error Handling Mode**:
  - **Firmware First (FFM / eMCA)** is common on enterprise Intel Xeon and AMD EPYC/Threadripper PRO boards; ensure BERT/ERST and BMC SEL logging are enabled so firmware hands CPER records to Linux on the next boot.
  - **OS First** allows Linux EDAC and PCIe AER drivers direct register access when firmware does not intercept errors.
- **Poison / MCA Recovery**: Keep Machine Check Architecture reporting enabled (`MCA Bank Error Injection` can remain disabled in production).

### Linux Kernel Verification
- Requires Linux **4.10+** for `/sys/firmware/acpi/tables/data/BERT` (hwbox never falls back to `/dev/mem`).
- Confirm kernel boot parameters do **not** contain `hest_disable` or `erst_disable`.
- Verify after boot:
  ```bash
  ls -l /sys/firmware/acpi/tables/BERT /sys/firmware/acpi/tables/data/BERT
  ```
  (Note: `BERT` only appears after firmware records at least one boot error, or if BIOS always allocates an empty BERT region.)

---

## 2. `pstore` & ERST Persistence

`pstore` (`/sys/fs/pstore`) stores kernel oops/panic backtraces (`dmesg-*`), console logs (`console-*`), and ACPI ERST CPER records (`erst-*`) in EFI NVRAM or ERST flash across hard reboots.

### Kernel Configuration & Boot Parameters
- Verify `pstore` is mounted:
  ```bash
  mount | grep pstore
  ```
- Recommended kernel parameters in `/etc/default/grub` (`GRUB_CMDLINE_LINUX`):
  ```text
  pstore.backend=efi_pstore printk.always_kmsg_dump=1
  ```
  (On platforms with working ACPI ERST flash, `erst` automatically registers as a pstore backend.)
- **`systemd-pstore` Interaction**:
  - `hwbox-collect.service` runs early (`After=local-fs.target`, `Before=multi-user.target`) and salvages `erst-*`, `dmesg-*`, and `console-*` (including zlib-compressed `*.enc.z` entries) deduplicated by SHA-256 into `/var/lib/hwbox/incidents/<id>/raw/`.
  - If `systemd-pstore.service` is configured to delete files from `/sys/fs/pstore` on boot (`Unlink=yes` in `/etc/systemd/pstore.conf`), ensure `hwbox-collect.service` runs before `systemd-pstore.service` or set `Unlink=no` (while monitoring EFI NVRAM free space so NVRAM does not fill up).

---

## 3. `kdump` / Kernel Crash Dumps

`kdump` captures kernel panic vmcore and dmesg logs under `/var/crash` when the kernel panics instead of silently hanging or rebooting.

### Recommended Setup (RHEL / Rocky / CentOS / Ubuntu)
1. Reserve crashkernel memory in `GRUB_CMDLINE_LINUX`:
   ```text
   crashkernel=512M
   ```
   (Use `crashkernel=auto` on EL8 or `crashkernel=1G` on large-memory multi-socket systems.)
2. Enable `kdump` service (`kdump.service` on RHEL/Rocky/CentOS; `kdump-tools` on Ubuntu/Debian).
3. Configure sysctl policies in `/etc/sysctl.d/90-hwbox-crash.conf` for unattended servers and burn-in workstations:
   ```ini
   kernel.panic = 10
   kernel.panic_on_oops = 1
   kernel.softlockup_panic = 1
   kernel.hardlockup_panic = 1
   kernel.nmi_watchdog = 1
   ```
   Verify `/var/crash` has sufficient free space and is probed cleanly by `hwbox doctor`.

---

## 4. Persistent `systemd-journald`

By default, many Linux distributions store `journald` logs in volatile `/run/log/journal`, losing the entire kernel log of the crashed boot.

Enable persistent storage so `hwbox collect` can inspect `journalctl -b -1`:

```bash
sudo mkdir -p /var/log/journal
sudo systemd-tmpfiles --create --prefix /var/log/journal
```

Set `/etc/systemd/journald.conf`:

```ini
[Journal]
Storage=persistent
SystemMaxUse=2G
SyncIntervalSec=5s
```

Then restart `systemd-journald`:

```bash
sudo systemctl restart systemd-journald
```

---

## 5. EDAC Memory ECC & Scrubbing

For servers and overclocked DDR4/DDR5 ECC workstations, EDAC exposes per-DIMM Correctable Error (CE) and Uncorrectable Error (UE) counters under `/sys/devices/system/edac/mc/`.

### BIOS Settings
- Enable **ECC Support**, **Patrol Scrub**, and **Demand Scrub**.
- Enable **Correctable Error Threshold** logging (avoid setting threshold so high that precursor CE storms before a UE crash go unreported).
- Keep SMBIOS Type 17 DIMM locator strings accurate so `hwbox` can correlate EDAC DIMM labels and CPER SMBIOS handles directly to physical slot silkscreens (`DIMM_A1`, etc.).

### Linux Verification
```bash
ls /sys/devices/system/edac/mc/
```
Verify the platform EDAC driver is loaded (`skx_edac`, `i10nm_edac`, `amd64_edac`, `sb_edac`, etc.).

---

## 6. PCIe AER & DPC

PCIe Advanced Error Reporting (AER) and Downstream Port Containment (DPC) diagnose GPU, NVMe, NIC, and riser/retimer instability common on high-frequency PCIe Gen4/Gen5 platforms.

### BIOS & Kernel Settings
- Enable **PCIe AER** and **DPC** in BIOS PCIe / IIO / NBIO settings.
- Confirm the Linux kernel receives AER control via ACPI `_OSC` (avoid booting with `pci=noaer`).
- Verify sysfs counters exist:
  ```bash
  ls /sys/bus/pci/devices/*/aer_dev_fatal
  ```
- Note: `hwbox` automatically filters PCIe ASPM idle speed downshifts so link power-saving modes do not cause false alerts when AER counters are zero.

---

## 7. BMC SEL Retention, RTC Calibration & Watchdog

### BMC / IPMI
- Ensure the Linux IPMI kernel modules (`ipmi_devintf`, `ipmi_si` or `ipmi_ssif`) are loaded and `/dev/ipmi0` exists.
- Configure **NTP** on the BMC so SEL timestamps align closely with host UTC time (even if BMC NTP is offline, `hwbox` automatically calibrates Host-BMC clock offset when BMC time is `>= 0x2000_0000`).
- Configure BMC SEL policy to **Circular / Rollover** (or monitor capacity before SEL overflow) rather than halting new event capture when full.
- Verify hardware watchdog module (`ipmi_watchdog`, `iTCO_wdt`, or `sp5100_tco`) exposes `/sys/class/watchdog/watchdog*/bootstatus`.

### Overclocked / High-Frequency Workstation Tip: Off-Box UDP Mirroring
Instantaneous VRM OCP trips, PSU transient shutdowns, or hard CPU rail droops cut host power before the OS can write a panic or flush disk caches. Enable the off-box UDP blackbox mirror in `/etc/hwbox/hwbox.toml` pointing at a separate host running `hwbox receiver`:

```toml
# RFC 5737 documentation example address; replace with your collector IP
udp_mirror = "192.0.2.10:9420"
```

---

## 8. Verifying Readiness

After applying BIOS and OS settings, run:

```bash
sudo hwbox doctor
```

Address any `degraded` or `unavailable` collector hints reported by `doctor` before starting burn-in or production workloads.
