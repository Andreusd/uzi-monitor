#!/usr/bin/env bash
set -euo pipefail

systemctl --user disable --now uzimonitor.service 2>/dev/null || true
rm -f "${HOME}/.config/systemd/user/uzimonitor.service"
systemctl --user daemon-reload
rm -f "${HOME}/.local/bin/uzimonitor"
rm -rf "${HOME}/.local/share/uzimonitor"
echo "UziMonitor uninstalled. Config kept in ~/.config/uzimonitor (remove manually if desired)."
