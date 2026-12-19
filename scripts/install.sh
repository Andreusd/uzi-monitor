#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DEST="${HOME}/.local/bin/uzimonitor"
ICONS_DEST="${HOME}/.local/share/uzimonitor/icons"
SERVICE_DEST="${HOME}/.config/systemd/user/uzimonitor.service"

echo "==> Generating tray icons..."
python3 "${PROJECT_DIR}/icons/generate_icons.py"

echo "==> Building UziMonitor (release)..."
cd "$PROJECT_DIR"
cargo build --release

echo "==> Installing binary to ${BIN_DEST}..."
mkdir -p "${HOME}/.local/bin"
install -m 755 "${PROJECT_DIR}/target/release/uzimonitor" "${BIN_DEST}"

echo "==> Installing 48x48 tray icons to ${ICONS_DEST}..."
mkdir -p "${ICONS_DEST}"
cp -f "${PROJECT_DIR}/icons/"uzimonitor-*.png "${ICONS_DEST}/"

echo "==> Installing systemd user service to ${SERVICE_DEST}..."
mkdir -p "${HOME}/.config/systemd/user"
cp -f "${PROJECT_DIR}/uzimonitor.service" "${SERVICE_DEST}"
systemctl --user daemon-reload

echo "==> Initializing default config (if missing)..."
"${BIN_DEST}" init-config

echo "==> Enabling & starting uzimonitor.service..."
systemctl --user enable --now uzimonitor.service

echo ""
"${BIN_DEST}" check
