#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_DIR="$(cd "${DEPLOY_DIR}/.." && pwd)"

BIN_PATH=""
PREFIX="/usr"
SYSCONFDIR="/etc/hwbox"
STATEDIR="/var/lib/hwbox"
RUNDIR="/run/hwbox"
UNITDIR="/etc/systemd/system"
PRESETDIR="/usr/lib/systemd/system-preset"
ENABLE_SYSTEMD=0
SKIP_SYSTEMD=0

usage() {
    cat <<'EOF'
Usage: install.sh [OPTIONS]

Install hwbox binary, example configuration files, and systemd units.

Options:
  --bin PATH       Path to compiled hwbox binary (auto-detected if omitted)
  --prefix DIR     Installation prefix for binary (default: /usr)
  --enable         Enable and start hwbox-collect.service and hwbox-watch.service
  --no-systemd     Skip installing systemd unit files
  -h, --help       Show this help text
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --bin)
            if [ "$#" -lt 2 ]; then
                echo "error: --bin requires a path argument" >&2
                exit 1
            fi
            BIN_PATH="$2"
            shift 2
            ;;
        --prefix)
            if [ "$#" -lt 2 ]; then
                echo "error: --prefix requires a directory argument" >&2
                exit 1
            fi
            PREFIX="$2"
            shift 2
            ;;
        --enable)
            ENABLE_SYSTEMD=1
            shift
            ;;
        --no-systemd)
            SKIP_SYSTEMD=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "error: install.sh must be run as root" >&2
    exit 1
fi

if [ -z "${BIN_PATH}" ]; then
    if [ -x "${REPO_DIR}/target/x86_64-unknown-linux-musl/release/hwbox" ]; then
        BIN_PATH="${REPO_DIR}/target/x86_64-unknown-linux-musl/release/hwbox"
    elif [ -x "${REPO_DIR}/target/release/hwbox" ]; then
        BIN_PATH="${REPO_DIR}/target/release/hwbox"
    elif [ -x "${REPO_DIR}/hwbox" ]; then
        BIN_PATH="${REPO_DIR}/hwbox"
    else
        echo "error: compiled hwbox binary not found; pass --bin PATH" >&2
        exit 1
    fi
fi

if [ ! -f "${BIN_PATH}" ] || [ ! -x "${BIN_PATH}" ]; then
    echo "error: binary is not an executable regular file: ${BIN_PATH}" >&2
    exit 1
fi

SYSTEMD_TPL_DIR="${PREFIX}/share/hwbox/systemd"

install -D -m 0755 "${BIN_PATH}" "${PREFIX}/bin/hwbox"
install -d -m 0755 -o root -g root "${SYSCONFDIR}" "${SYSCONFDIR}/providers.d" "${STATEDIR}" "${RUNDIR}"
install -d -m 0750 -o root -g root "${STATEDIR}/receiver"

if [ -f "${DEPLOY_DIR}/hwbox.toml.example" ]; then
    install -m 0644 -o root -g root "${DEPLOY_DIR}/hwbox.toml.example" "${SYSCONFDIR}/hwbox.toml.example"
    if [ ! -f "${SYSCONFDIR}/hwbox.toml" ]; then
        install -m 0644 -o root -g root "${DEPLOY_DIR}/hwbox.toml.example" "${SYSCONFDIR}/hwbox.toml"
    fi
fi

if [ -f "${DEPLOY_DIR}/providers.d.example/90-custom-json.toml.example" ] && [ ! -f "${SYSCONFDIR}/providers.d/90-custom-json.toml.example" ]; then
    install -m 0644 -o root -g root "${DEPLOY_DIR}/providers.d.example/90-custom-json.toml.example" \
        "${SYSCONFDIR}/providers.d/90-custom-json.toml.example"
fi

if [ "${SKIP_SYSTEMD}" -eq 0 ] && [ -d "${UNITDIR}" ]; then
    install -m 0644 "${DEPLOY_DIR}/hwbox-collect.service" "${UNITDIR}/hwbox-collect.service"
    install -m 0644 "${DEPLOY_DIR}/hwbox-watch.service" "${UNITDIR}/hwbox-watch.service"
    if [ -f "${DEPLOY_DIR}/hwbox-receiver.service" ]; then
        install -m 0644 "${DEPLOY_DIR}/hwbox-receiver.service" "${UNITDIR}/hwbox-receiver.service"
    fi

    if [ -d "${DEPLOY_DIR}/systemd" ]; then
        install -d -m 0755 "${SYSTEMD_TPL_DIR}"
        for tpl in \
            hwbox-watch.hardening.conf \
            hwbox-watch.el7.conf \
            hwbox-collect.hardening.conf \
            hwbox-receiver.hardening.conf \
            hwbox-receiver.el7.conf \
            60-hwbox-persistent.conf; do
            if [ -f "${DEPLOY_DIR}/systemd/${tpl}" ]; then
                install -m 0644 "${DEPLOY_DIR}/systemd/${tpl}" "${SYSTEMD_TPL_DIR}/${tpl}"
            fi
        done
        if [ -f "${DEPLOY_DIR}/systemd/85-hwbox.preset" ]; then
            install -D -m 0644 "${DEPLOY_DIR}/systemd/85-hwbox.preset" "${PRESETDIR}/85-hwbox.preset"
        fi
    fi

    SYSTEMD_VER=""
    if command -v systemctl >/dev/null 2>&1; then
        SYSTEMD_VER="$(systemctl --version 2>/dev/null | sed -n '1s/^systemd[[:space:]]*\([0-9][0-9]*\).*/\1/p' || true)"
    fi
    if [ -n "${SYSTEMD_VER}" ]; then
        if [ "${SYSTEMD_VER}" -ge 235 ]; then
            if [ -f "${SYSTEMD_TPL_DIR}/hwbox-watch.hardening.conf" ]; then
                install -d -m 0755 "${UNITDIR}/hwbox-watch.service.d"
                install -m 0644 "${SYSTEMD_TPL_DIR}/hwbox-watch.hardening.conf" \
                    "${UNITDIR}/hwbox-watch.service.d/10-hwbox-hardening.conf"
            fi
            if [ -f "${SYSTEMD_TPL_DIR}/hwbox-collect.hardening.conf" ]; then
                install -d -m 0755 "${UNITDIR}/hwbox-collect.service.d"
                install -m 0644 "${SYSTEMD_TPL_DIR}/hwbox-collect.hardening.conf" \
                    "${UNITDIR}/hwbox-collect.service.d/10-hwbox-hardening.conf"
            fi
            if [ -f "${SYSTEMD_TPL_DIR}/hwbox-receiver.hardening.conf" ]; then
                install -d -m 0755 "${UNITDIR}/hwbox-receiver.service.d"
                install -m 0644 "${SYSTEMD_TPL_DIR}/hwbox-receiver.hardening.conf" \
                    "${UNITDIR}/hwbox-receiver.service.d/10-hwbox-hardening.conf"
            fi
        else
            if [ -f "${SYSTEMD_TPL_DIR}/hwbox-watch.el7.conf" ]; then
                install -d -m 0755 "${UNITDIR}/hwbox-watch.service.d"
                install -m 0644 "${SYSTEMD_TPL_DIR}/hwbox-watch.el7.conf" \
                    "${UNITDIR}/hwbox-watch.service.d/10-hwbox-hardening.conf"
            fi
            rm -f "${UNITDIR}/hwbox-collect.service.d/10-hwbox-hardening.conf"
            rmdir "${UNITDIR}/hwbox-collect.service.d" 2>/dev/null || true
            if [ -f "${SYSTEMD_TPL_DIR}/hwbox-receiver.el7.conf" ]; then
                install -d -m 0755 "${UNITDIR}/hwbox-receiver.service.d"
                install -m 0644 "${SYSTEMD_TPL_DIR}/hwbox-receiver.el7.conf" \
                    "${UNITDIR}/hwbox-receiver.service.d/10-hwbox-hardening.conf"
            fi
        fi
    fi

    if [ -f "${SYSTEMD_TPL_DIR}/60-hwbox-persistent.conf" ]; then
        mkdir -p /etc/systemd/journald.conf.d >/dev/null 2>&1 || true
        if [ ! -e /etc/systemd/journald.conf.d/60-hwbox-persistent.conf ] && [ ! -L /etc/systemd/journald.conf.d/60-hwbox-persistent.conf ]; then
            install -m 0644 "${SYSTEMD_TPL_DIR}/60-hwbox-persistent.conf" \
                /etc/systemd/journald.conf.d/60-hwbox-persistent.conf >/dev/null 2>&1 || true
        fi
    fi
    mkdir -p /var/log/journal >/dev/null 2>&1 || true
    if command -v systemd-tmpfiles >/dev/null 2>&1; then
        systemd-tmpfiles --create --prefix /var/log/journal >/dev/null 2>&1 || true
    fi
    if [ -d /run/systemd/system ]; then
        if command -v journalctl >/dev/null 2>&1; then
            journalctl --flush >/dev/null 2>&1 || true
        fi
        if command -v systemctl >/dev/null 2>&1; then
            systemctl kill -s USR1 systemd-journald >/dev/null 2>&1 \
                || systemctl try-reload-or-restart systemd-journald >/dev/null 2>&1 \
                || true
        fi
    fi

    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload
        if [ "${ENABLE_SYSTEMD}" -eq 1 ]; then
            systemctl preset hwbox-watch.service hwbox-collect.service >/dev/null 2>&1 \
                || systemctl enable hwbox-watch.service hwbox-collect.service
            systemctl start hwbox-watch.service
        fi
    fi
fi

echo "hwbox installed successfully to ${PREFIX}/bin/hwbox"
