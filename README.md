# UziMonitor

Lightweight 24/7 Linux system monitor, power telemetry, and mobile-first remote control PWA written in **Rust**.

Designed for always-on Linux servers/workstations (`Andreusd-Fedora`) with minimal idle RAM (~8–12 MB) and near-zero background CPU overhead.

## Features

- **Real-time & Historical Telemetry** (`/proc` & `/sys` direct reads, zero subprocess overhead):
  - CPU total + per-core usage, clock frequencies (MHz), load average, uptime
  - RAM + zRAM swap usage
  - Intel i915 GPU frequency (`gt_act_freq_mhz` / `gt_max_freq_mhz`)
  - Hardware temperatures (`coretemp` Package/Cores, NVMe Composite/NAND/Controller `Sensor 2`, PCH)
  - Power consumption in Watts via **Intel RAPL** (`psys` platform, `package-0`, `core`, `uncore`, `dram`) + battery (`BAT0`) + wireless peripheral batteries (`hidpp`)
  - Storage usage & live NVMe read/write MB/s
  - Network RX/TX rates (`enp*`, `wl*`)
  - Lightweight in-memory history ring buffer (15s cadence, **24h / 5760 points** default) with interactive touch-scrubbing SVG charts (`15m` / `1h` / `6h` / `24h`)
  - **Energy consumption & monthly cost estimator** (`W` wall avg, `kWh/day`, `kWh/mo`, `R$/mo`) with editable tariff persisted to `config.toml`
- **Mobile-First Remote Controls (LAN HTTPS + 6-digit PIN)**:
  - **Wi-Fi**: Radio on/off, scan & connect networks (`nmcli`)
  - **Bluetooth**: Power on/off, paired devices list with battery & 1-tap connect/disconnect (`bluetoothctl`)
  - **Power Profile**: `power-saver` / `balanced` / `performance` via `org.freedesktop.UPower.PowerProfiles` (`tuned`)
  - **Lenovo Ideapad ACPI**: Battery Conservation Mode (~60% cap), Webcam power, Fn Lock, Always-On USB charging
  - **Audio (PipeWire)**: Volume slider (0–150%), Mute, Output sink switcher (`wpctl`/`pactl`)
  - **Display & Session**: Backlight brightness slider, Lock screen, Wake display
  - **24/7 Services**: Status, RAM usage, Start/Stop/Restart, quick LAN web links, and **live `journalctl` log viewer** (`60`/`180` lines + auto-refresh)
  - **System Updates (On-Demand)**: Background check for pending **DNF RPM** and **Flatpak** updates (zero idle polling)
  - **Open Apps (GNOME / Flatpak)**: Lists running desktop apps via `systemd --user` cgroup scopes with friendly `.desktop` names, consolidated RAM across all tabs/child processes, graceful **Close** (`SIGTERM`), and **Force Kill** (`SIGKILL`)
  - **Top Processes**: Sort by CPU or RAM, safe SIGTERM for user-owned processes
  - **System Power**: Lock, Suspend, Reboot, Power Off (with confirmation)
- **Native GNOME Top Bar Tray Icon**:
  - `StatusNotifierItem` + `DBusMenu` via `zbus`
  - Dynamic thermal health icon (`ok` / `warn` / `hot`), live CPU/RAM/Temp/Watts summary, Pairing PIN display & reset, quick web launch, live logs, config editor, autostart toggle.

## Installation

```bash
~/Documents/Projects/UziMonitor/scripts/install.sh
```

### Optional: Unlock Live Intel RAPL Watts & Lenovo ACPI Toggles

```bash
sudo ~/Documents/Projects/UziMonitor/scripts/install-privileged.sh
```

This installs a strictly allowlisted `/usr/local/sbin/uzimonitor-helper`, `/etc/sudoers.d/uzimonitor`, and `/etc/tmpfiles.d/uzimonitor-rapl.conf` so Intel RAPL counters are readable without root and persist across reboots.

## CLI Commands

```bash
uzimonitor run          # Start daemon (HTTPS + history + GNOME tray)
uzimonitor pin          # Show LAN URL and 6-digit pairing PIN
uzimonitor reset-pin    # Rotate PIN and revoke all paired devices
uzimonitor check        # Run diagnostics
uzimonitor init-config  # Write default ~/.config/uzimonitor/config.toml
```
