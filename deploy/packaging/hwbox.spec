Name:           hwbox
Version:        0.1.1
Release:        1%{?dist}
Summary:        Read-only Linux hardware fault blackbox and reboot root-cause analyzer

License:        Apache-2.0
URL:            https://github.com/SkyWalkerAMD/hwbox
Source0:        %{name}-%{version}.tar.gz

Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd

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
install -D -m 0644 deploy/hwbox.toml.example %{buildroot}%{_sysconfdir}/hwbox/hwbox.toml.example
install -D -m 0644 deploy/providers.d.example/90-custom-json.toml.example \
    %{buildroot}%{_sysconfdir}/hwbox/providers.d/90-custom-json.toml.example
install -d -m 0755 %{buildroot}%{_sharedstatedir}/hwbox
install -d -m 0755 %{buildroot}%{_sysconfdir}/hwbox/providers.d

%post
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || :
fi

%preun
if [ "$1" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then
    systemctl --no-reload disable --now hwbox-watch.service >/dev/null 2>&1 || :
    systemctl --no-reload disable hwbox-collect.service >/dev/null 2>&1 || :
fi

%postun
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || :
fi

%files
%license LICENSE
%doc README.md CHANGELOG.md docs/ARCHITECTURE.md docs/BIOS-GUIDE.md docs/PROVIDER-PROTOCOL.md docs/API.md
%{_bindir}/hwbox
%{_unitdir}/hwbox-collect.service
%{_unitdir}/hwbox-watch.service
%dir %{_sysconfdir}/hwbox
%dir %{_sysconfdir}/hwbox/providers.d
%config(noreplace) %{_sysconfdir}/hwbox/hwbox.toml.example
%config(noreplace) %{_sysconfdir}/hwbox/providers.d/90-custom-json.toml.example
%dir %{_sharedstatedir}/hwbox

%changelog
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
