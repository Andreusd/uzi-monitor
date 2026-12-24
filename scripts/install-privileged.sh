#!/usr/bin/env bash
# Optional one-time root setup for UziMonitor:
#  1. Installs locked-down /usr/local/sbin/uzimonitor-helper + passwordless sudoers rule
#     (enables Lenovo Conservation Mode, Camera Power, Fn Lock, USB Charging, Backlight, and headless power ops)
#  2. Grants read-only access to Intel RAPL energy counters (/sys/class/powercap/intel-rapl*/energy_uj)
#     now and persistently on boot via tmpfiles.d (zero subprocess overhead for live Watts!).
set -euo pipefail

if [[ "$EUID" -ne 0 ]]; then
  echo "Please run with sudo: sudo $0" >&2
  exit 1
fi

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_USER="${1:-${SUDO_USER:-}}"
if [[ -z "$TARGET_USER" || "$TARGET_USER" == "root" ]]; then
  echo "Could not detect non-root target user. Run with sudo as your normal user or pass username: sudo $0 <username>" >&2
  exit 1
fi

echo "==> Installing /usr/local/sbin/uzimonitor-helper..."
install -o root -g root -m 0755 \
  "${PROJECT_DIR}/scripts/uzimonitor-helper" \
  /usr/local/sbin/uzimonitor-helper

echo "==> Installing /etc/sudoers.d/uzimonitor for user '${TARGET_USER}'..."
TMP_SUDOERS="$(mktemp)"
trap 'rm -f "$TMP_SUDOERS"' EXIT
cat > "$TMP_SUDOERS" <<EOF
# Allow ${TARGET_USER} to invoke UziMonitor's allowlisted hardware helper without a password
${TARGET_USER} ALL=(root) NOPASSWD: /usr/local/sbin/uzimonitor-helper
EOF
visudo -cf "$TMP_SUDOERS"
install -o root -g root -m 0440 "$TMP_SUDOERS" /etc/sudoers.d/uzimonitor

echo "==> Enabling read-only Intel RAPL access (live CPU/Platform Watts)..."
cat > /etc/tmpfiles.d/uzimonitor-rapl.conf <<'EOF'
# Make Intel RAPL energy counters readable by non-root monitoring tools (UziMonitor)
z /sys/class/powercap/intel-rapl*/energy_uj 0444 root root -
EOF
systemd-tmpfiles --create /etc/tmpfiles.d/uzimonitor-rapl.conf 2>/dev/null || true
chmod 0444 /sys/class/powercap/intel-rapl*/energy_uj 2>/dev/null || true

echo "==> Done! Intel RAPL Watts and Lenovo hardware toggles are now active."
