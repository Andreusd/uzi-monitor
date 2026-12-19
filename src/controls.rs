use crate::config::{Config, ServiceDef};
use anyhow::{anyhow, bail, Context, Result};
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use std::future::Future;
use zbus::{Connection, Proxy};

fn dbus_block_on<F: Future>(fut: F) -> F::Output {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.block_on(fut)
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("failed to create temporary tokio runtime for D-Bus")
            .block_on(fut)
    }
}

const HELPER_BIN: &str = "/usr/local/sbin/uzimonitor-helper";
const LENOVO_ACPI_DIR: &str = "/sys/bus/platform/drivers/ideapad_acpi/VPC2004:00";

#[derive(Debug, Clone, Serialize)]
pub struct ControlsState {
    pub wifi: WifiState,
    pub bluetooth: BluetoothState,
    pub power_profile: PowerProfileState,
    pub lenovo: LenovoState,
    pub audio: AudioState,
    pub display: DisplayState,
    pub services: Vec<ServiceStatus>,
    pub privileged_helper_installed: bool,
    pub rapl_readable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WifiState {
    pub enabled: bool,
    pub connected: bool,
    pub ssid: Option<String>,
    pub device: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WifiNetwork {
    pub ssid: String,
    pub signal: u32,
    pub security: String,
    pub in_use: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BluetoothState {
    pub powered: bool,
    pub discoverable: bool,
    pub devices: Vec<BtDevice>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BtDevice {
    pub mac: String,
    pub name: String,
    pub connected: bool,
    pub battery_pct: Option<u32>,
    pub icon: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PowerProfileState {
    pub active: String,
    pub available: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LenovoState {
    pub available: bool,
    pub conservation_mode: Option<bool>,
    pub camera_power: Option<bool>,
    pub fn_lock: Option<bool>,
    pub usb_charging: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AudioState {
    pub volume_pct: u32,
    pub muted: bool,
    pub default_sink: String,
    pub sinks: Vec<AudioSink>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AudioSink {
    pub name: String,
    pub description: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DisplayState {
    pub screen_locked: Option<bool>,
    pub backlight_available: bool,
    pub brightness_pct: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceStatus {
    pub unit: String,
    pub label: String,
    pub system: bool,
    pub active_state: String,
    pub sub_state: String,
    pub memory_mb: Option<f32>,
    pub web_port: Option<u16>,
    pub web_https: bool,
    pub web_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OpenApp {
    pub scope: String,
    pub app_id: String,
    pub name: String,
    pub memory_mb: f32,
    pub tasks: u32,
    pub uptime_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessEntry {
    pub pid: i32,
    pub name: String,
    pub cpu_pct: f32,
    pub mem_mb: f32,
    pub owned_by_user: bool,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ControlAction {
    SetWifi { enabled: bool },
    ConnectWifi { ssid: String, password: Option<String> },
    SetBluetooth { enabled: bool },
    BtDevice { mac: String, connect: bool },
    SetPowerProfile { profile: String },
    SetLenovo { feature: String, enabled: bool },
    SetVolume { pct: u32 },
    SetMute { muted: bool },
    SetAudioSink { name: String },
    SetBrightness { pct: u32 },
    ScreenLock,
    ScreenWake,
    SystemPower { op: String },
    ServiceAction { unit: String, op: String },
    CloseApp { scope: String, #[serde(default)] force: bool },
    KillProcess { pid: i32 },
}

pub struct ProcessSampler {
    prev: Mutex<(HashMap<i32, u64>, u64, Instant)>,
}

impl ProcessSampler {
    pub fn new() -> Self {
        Self {
            prev: Mutex::new((HashMap::new(), read_total_cpu_jiffies(), Instant::now())),
        }
    }

    pub fn top_processes(&self, sort_by: &str, limit: usize) -> Vec<ProcessEntry> {
        let mut guard = self.prev.lock().unwrap();
        let curr_total = read_total_cpu_jiffies();
        let total_delta = curr_total.saturating_sub(guard.1).max(1) as f64;
        let num_cpus = num_logical_cpus() as f64;
        let my_uid = nix::unistd::Uid::current().as_raw();

        let mut next_map = HashMap::new();
        let mut rows = Vec::new();

        if let Ok(rd) = fs::read_dir("/proc") {
            for entry in rd.flatten() {
                let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
                    continue;
                };
                let pdir = entry.path();
                let Ok(stat) = fs::read_to_string(pdir.join("stat")) else {
                    continue;
                };
                let Some(rparen) = stat.rfind(')') else {
                    continue;
                };
                let name = stat
                    .find('(')
                    .map(|l| stat[l + 1..rparen].to_string())
                    .unwrap_or_else(|| "?".to_string());
                let after: Vec<&str> = stat[rparen + 2..].split_whitespace().collect();
                if after.len() < 22 {
                    continue;
                }
                let utime = after[11].parse::<u64>().unwrap_or(0);
                let stime = after[12].parse::<u64>().unwrap_or(0);
                let proc_jiffies = utime + stime;
                let rss_pages = after[21].parse::<u64>().unwrap_or(0);
                let mem_mb = ((rss_pages * 4096) as f64 / (1024.0 * 1024.0)) as f32;

                let cpu_pct = if let Some(&prev_j) = guard.0.get(&pid) {
                    let dj = proc_jiffies.saturating_sub(prev_j) as f64;
                    ((dj / total_delta) * 100.0 * num_cpus).clamp(0.0, 100.0 * num_cpus) as f32
                } else {
                    0.0
                };
                next_map.insert(pid, proc_jiffies);

                let owned_by_user = fs::metadata(&pdir)
                    .map(|m| {
                        use std::os::unix::fs::MetadataExt;
                        m.uid() == my_uid
                    })
                    .unwrap_or(false);

                rows.push(ProcessEntry {
                    pid,
                    name,
                    cpu_pct: (cpu_pct * 10.0).round() / 10.0,
                    mem_mb: (mem_mb * 10.0).round() / 10.0,
                    owned_by_user,
                });
            }
        }

        guard.0 = next_map;
        guard.1 = curr_total;
        guard.2 = Instant::now();

        if sort_by == "mem" {
            rows.sort_by(|a, b| b.mem_mb.total_cmp(&a.mem_mb));
        } else {
            rows.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct).then_with(|| b.mem_mb.total_cmp(&a.mem_mb)));
        }
        rows.truncate(limit);
        rows
    }
}

fn read_total_cpu_jiffies() -> u64 {
    fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|s| s.lines().next().map(str::to_string))
        .map(|l| {
            l.split_whitespace()
                .skip(1)
                .filter_map(|p| p.parse::<u64>().ok())
                .sum()
        })
        .unwrap_or(0)
}

fn num_logical_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceLogs {
    pub unit: String,
    pub label: String,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdatePackage {
    pub name: String,
    pub version: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct UpdatesSnapshot {
    pub checking: bool,
    pub checked_at: Option<u64>,
    pub dnf_count: usize,
    pub flatpak_count: usize,
    pub dnf: Vec<UpdatePackage>,
    pub flatpak: Vec<UpdatePackage>,
    pub error: Option<String>,
}

pub struct UpdatesCache {
    inner: Mutex<UpdatesSnapshot>,
}

impl UpdatesCache {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(UpdatesSnapshot::default()),
        })
    }

    pub fn snapshot(&self) -> UpdatesSnapshot {
        self.inner.lock().unwrap().clone()
    }

    pub fn trigger_check(self: &Arc<Self>) -> bool {
        {
            let mut g = self.inner.lock().unwrap();
            if g.checking {
                return false;
            }
            g.checking = true;
            g.error = None;
        }
        let cache = Arc::clone(self);
        let _ = thread::Builder::new()
            .name("uzimonitor-updates".to_string())
            .spawn(move || {
                let (dnf_res, fp_res) = (check_dnf_updates(), check_flatpak_updates());
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);

                let mut errs = Vec::new();
                let dnf = match dnf_res {
                    Ok(v) => v,
                    Err(e) => {
                        errs.push(format!("DNF: {e}"));
                        Vec::new()
                    }
                };
                let flatpak = match fp_res {
                    Ok(v) => v,
                    Err(e) => {
                        errs.push(format!("Flatpak: {e}"));
                        Vec::new()
                    }
                };

                let mut g = cache.inner.lock().unwrap();
                g.checking = false;
                g.checked_at = Some(ts);
                g.dnf_count = dnf.len();
                g.flatpak_count = flatpak.len();
                g.dnf = dnf;
                g.flatpak = flatpak;
                g.error = if errs.is_empty() {
                    None
                } else {
                    Some(errs.join(" · "))
                };
            });
        true
    }
}

fn check_dnf_updates() -> Result<Vec<UpdatePackage>> {
    let out = Command::new("dnf")
        .args(["check-upgrade", "--quiet"])
        .output()
        .context("Failed to execute dnf")?;
    let code = out.status.code().unwrap_or(1);
    // dnf check-upgrade returns 0 (no updates) or 100 (updates available)
    if code != 0 && code != 100 {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("exit {code}: {stderr}");
    }
    let mut pkgs = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let t = line.trim();
        if t.is_empty()
            || t.starts_with("Upgrades")
            || t.starts_with("Obsoleting")
            || t.starts_with("Security")
            || t.starts_with("Last metadata")
        {
            continue;
        }
        let cols: Vec<&str> = t.split_whitespace().collect();
        if cols.len() >= 3 && cols[0].contains('.') {
            pkgs.push(UpdatePackage {
                name: cols[0].to_string(),
                version: cols[1].to_string(),
                source: cols[2].to_string(),
            });
        }
    }
    Ok(pkgs)
}

fn check_flatpak_updates() -> Result<Vec<UpdatePackage>> {
    let out = Command::new("flatpak")
        .args(["remote-ls", "--updates", "--columns=name,application,version"])
        .output()
        .context("Failed to execute flatpak")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("{stderr}");
    }
    let mut pkgs = Vec::new();
    let mut seen = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        let name = cols.first().map(|s| s.trim()).unwrap_or("").to_string();
        let app_id = cols.get(1).map(|s| s.trim()).unwrap_or("").to_string();
        let version = cols.get(2).map(|s| s.trim()).unwrap_or("").to_string();
        if name.is_empty() && app_id.is_empty() {
            continue;
        }
        let key = format!("{app_id}|{version}");
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        pkgs.push(UpdatePackage {
            name: if name.is_empty() { app_id.clone() } else { name },
            version: if version.is_empty() { "update".into() } else { version },
            source: if app_id.is_empty() { "flatpak".into() } else { app_id },
        });
    }
    Ok(pkgs)
}

pub fn read_service_logs(cfg: &Config, unit: &str, lines: usize) -> Result<ServiceLogs> {
    let Some(def) = cfg.services.iter().find(|s| s.unit == unit) else {
        bail!("Service not in allowlist: {unit}");
    };
    let clamped = lines.clamp(10, 300).to_string();
    let mut cmd = Command::new("journalctl");
    if !def.system {
        cmd.arg("--user");
    }
    cmd.args(["-u", &def.unit, "-n", &clamped, "--no-pager", "--output=short-iso"]);
    let out = cmd.output().context("Failed to execute journalctl")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("journalctl failed: {err}");
    }
    let log_lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect();
    Ok(ServiceLogs {
        unit: def.unit.clone(),
        label: def.label.clone(),
        lines: log_lines,
    })
}

pub fn read_controls_state(cfg: &Config) -> ControlsState {
    ControlsState {
        wifi: read_wifi_state(),
        bluetooth: read_bluetooth_state(),
        power_profile: read_power_profile(),
        lenovo: read_lenovo_state(),
        audio: read_audio_state(),
        display: read_display_state(),
        services: read_services_status(&cfg.services),
        privileged_helper_installed: Path::new(HELPER_BIN).exists(),
        rapl_readable: Path::new("/sys/class/powercap/intel-rapl:0/energy_uj")
            .exists()
            && fs::read_to_string("/sys/class/powercap/intel-rapl:0/energy_uj").is_ok(),
    }
}

pub fn execute_action(cfg: &Config, action: ControlAction) -> Result<String> {
    match action {
        ControlAction::SetWifi { enabled } => {
            let arg = if enabled { "on" } else { "off" };
            run_checked("nmcli", &["radio", "wifi", arg])?;
            Ok(format!("Wi-Fi {}", if enabled { "enabled" } else { "disabled" }))
        }
        ControlAction::ConnectWifi { ssid, password } => {
            let ssid = ssid.trim();
            if ssid.is_empty() || ssid.len() > 64 {
                bail!("Invalid SSID");
            }
            // Try saved profile first when no password is supplied
            if password.as_deref().unwrap_or("").is_empty() {
                if run_checked("nmcli", &["connection", "up", ssid]).is_ok() {
                    return Ok(format!("Connected to {ssid}"));
                }
            }
            let mut args = vec!["dev", "wifi", "connect", ssid];
            let pw_owned;
            if let Some(pw) = password.filter(|p| !p.is_empty()) {
                pw_owned = pw;
                args.push("password");
                args.push(&pw_owned);
            }
            run_checked("nmcli", &args)?;
            Ok(format!("Connected to {ssid}"))
        }
        ControlAction::SetBluetooth { enabled } => {
            let arg = if enabled { "on" } else { "off" };
            run_checked("bluetoothctl", &["power", arg])?;
            Ok(format!(
                "Bluetooth {}",
                if enabled { "enabled" } else { "disabled" }
            ))
        }
        ControlAction::BtDevice { mac, connect } => {
            if !is_valid_mac(&mac) {
                bail!("Invalid Bluetooth MAC address");
            }
            let op = if connect { "connect" } else { "disconnect" };
            run_checked("bluetoothctl", &[op, &mac])?;
            Ok(format!(
                "Bluetooth device {} {}",
                mac,
                if connect { "connected" } else { "disconnected" }
            ))
        }
        ControlAction::SetPowerProfile { profile } => {
            if !matches!(profile.as_str(), "power-saver" | "balanced" | "performance") {
                bail!("Invalid power profile: {profile}");
            }
            set_power_profile_dbus(&profile)?;
            Ok(format!("Power profile set to {profile}"))
        }
        ControlAction::SetLenovo { feature, enabled } => {
            if !matches!(
                feature.as_str(),
                "conservation_mode" | "camera_power" | "fn_lock" | "usb_charging"
            ) {
                bail!("Unsupported Lenovo ACPI feature: {feature}");
            }
            let val = if enabled { "1" } else { "0" };
            let path = PathBuf::from(LENOVO_ACPI_DIR).join(&feature);
            if fs::write(&path, val).is_ok() {
                return Ok(format!("{feature} set to {val}"));
            }
            if !Path::new(HELPER_BIN).exists() {
                bail!("Install privileged helper first: sudo ~/Documents/Projects/UziMonitor/scripts/install-privileged.sh");
            }
            run_checked("sudo", &["-n", HELPER_BIN, "set-lenovo", &feature, val])?;
            Ok(format!("{feature} {}", if enabled { "enabled" } else { "disabled" }))
        }
        ControlAction::SetVolume { pct } => {
            let clamped = pct.min(150);
            let frac = format!("{:.2}", clamped as f32 / 100.0);
            run_checked("wpctl", &["set-volume", "-l", "1.5", "@DEFAULT_AUDIO_SINK@", &frac])?;
            Ok(format!("Volume set to {clamped}%"))
        }
        ControlAction::SetMute { muted } => {
            let arg = if muted { "1" } else { "0" };
            run_checked("wpctl", &["set-mute", "@DEFAULT_AUDIO_SINK@", arg])?;
            Ok(if muted { "Audio muted" } else { "Audio unmuted" }.to_string())
        }
        ControlAction::SetAudioSink { name } => {
            let sinks = read_audio_sinks();
            if !sinks.iter().any(|s| s.name == name) {
                bail!("Unknown audio sink");
            }
            run_checked("pactl", &["set-default-sink", &name])?;
            Ok("Audio output switched".to_string())
        }
        ControlAction::SetBrightness { pct } => {
            let clamped = pct.clamp(1, 100);
            let Some((dir, max_val)) = discover_backlight() else {
                bail!("No backlight device found");
            };
            let raw = ((max_val as f64 * clamped as f64) / 100.0).round().max(1.0) as u32;
            let raw_s = raw.to_string();
            if fs::write(dir.join("brightness"), &raw_s).is_ok() {
                return Ok(format!("Brightness set to {clamped}%"));
            }
            if !Path::new(HELPER_BIN).exists() {
                bail!("Install privileged helper first: sudo ~/Documents/Projects/UziMonitor/scripts/install-privileged.sh");
            }
            run_checked("sudo", &["-n", HELPER_BIN, "set-backlight", &raw_s])?;
            Ok(format!("Brightness set to {clamped}%"))
        }
        ControlAction::ScreenLock => {
            let locked = dbus_block_on(async {
                let conn = Connection::session().await.ok()?;
                let proxy = Proxy::new(
                    &conn,
                    "org.gnome.ScreenSaver",
                    "/org/gnome/ScreenSaver",
                    "org.gnome.ScreenSaver",
                )
                .await
                .ok()?;
                proxy.call_method("Lock", &()).await.ok().map(|_| ())
            });
            if locked.is_some() {
                return Ok("Screen locked".to_string());
            }
            run_checked("loginctl", &["lock-session"])?;
            Ok("Screen locked".to_string())
        }
        ControlAction::ScreenWake => {
            let woken = dbus_block_on(async {
                let conn = Connection::session().await.ok()?;
                let proxy = Proxy::new(
                    &conn,
                    "org.gnome.ScreenSaver",
                    "/org/gnome/ScreenSaver",
                    "org.gnome.ScreenSaver",
                )
                .await
                .ok()?;
                let _ = proxy.call_method("SimulateUserActivity", &()).await;
                let _ = proxy.call_method("SetActive", &(false,)).await;
                Some(())
            });
            if woken.is_some() {
                return Ok("Wake signal sent to display".to_string());
            }
            bail!("GNOME ScreenSaver D-Bus unavailable")
        }
        ControlAction::SystemPower { op } => {
            if !matches!(op.as_str(), "suspend" | "reboot" | "poweroff") {
                bail!("Unsupported power operation: {op}");
            }
            if run_checked("systemctl", &[&op]).is_ok() {
                return Ok(format!("System {op} initiated"));
            }
            if Path::new(HELPER_BIN).exists() {
                run_checked("sudo", &["-n", HELPER_BIN, "power", &op])?;
                return Ok(format!("System {op} initiated"));
            }
            bail!("Power action '{op}' rejected by polkit (install privileged helper for headless fallback)")
        }
        ControlAction::ServiceAction { unit, op } => {
            if !matches!(op.as_str(), "start" | "stop" | "restart") {
                bail!("Unsupported service operation: {op}");
            }
            let Some(def) = cfg.services.iter().find(|s| s.unit == unit) else {
                bail!("Service not in allowlist: {unit}");
            };
            if def.system {
                let unit_short = unit.strip_suffix(".service").unwrap_or(&unit);
                if run_checked("sudo", &["-n", "systemctl", &op, unit_short]).is_ok() {
                    return Ok(format!("{} {op}ed", def.label));
                }
                if Path::new(HELPER_BIN).exists() {
                    run_checked("sudo", &["-n", HELPER_BIN, "service", &op, unit_short])?;
                    return Ok(format!("{} {op}ed", def.label));
                }
                bail!("No sudo permission for system service {unit} ({op})")
            } else {
                run_checked("systemctl", &["--user", &op, &def.unit])?;
                Ok(format!("{} {op}ed", def.label))
            }
        }
        ControlAction::CloseApp { scope, force } => {
            if !scope.starts_with("app-") || !scope.ends_with(".scope") {
                bail!("Invalid app scope");
            }
            let open = list_open_apps();
            let Some(app) = open.iter().find(|a| a.scope == scope) else {
                bail!("App scope is not running: {scope}");
            };
            if force {
                run_checked("systemctl", &["--user", "kill", "--signal=SIGKILL", &scope])?;
                Ok(format!("Force killed {}", app.name))
            } else {
                run_checked("systemctl", &["--user", "stop", &scope])?;
                Ok(format!("Closed {}", app.name))
            }
        }
        ControlAction::KillProcess { pid } => {
            if pid <= 100 || pid == std::process::id() as i32 {
                bail!("Refusing to terminate protected PID {pid}");
            }
            let my_uid = nix::unistd::Uid::current().as_raw();
            let meta = fs::metadata(format!("/proc/{pid}"))
                .with_context(|| format!("Process {pid} not found"))?;
            {
                use std::os::unix::fs::MetadataExt;
                if meta.uid() != my_uid {
                    bail!("Cannot terminate process owned by another user");
                }
            }
            kill(Pid::from_raw(pid), Signal::SIGTERM)
                .with_context(|| format!("Failed to send SIGTERM to {pid}"))?;
            Ok(format!("Sent SIGTERM to PID {pid}"))
        }
    }
}

pub fn scan_wifi_networks() -> Result<Vec<WifiNetwork>> {
    let out = Command::new("nmcli")
        .args(["-t", "-f", "IN-USE,SSID,SIGNAL,SECURITY", "dev", "wifi", "list"])
        .output()
        .context("Failed to run nmcli")?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let mut best: HashMap<String, WifiNetwork> = HashMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 4 {
            continue;
        }
        let in_use = parts[0].trim() == "*";
        let ssid = parts[1].trim().to_string();
        if ssid.is_empty() {
            continue;
        }
        let signal = parts[2].trim().parse::<u32>().unwrap_or(0);
        let security = parts[3..].join(":").trim().to_string();

        let entry = best.entry(ssid.clone()).or_insert(WifiNetwork {
            ssid,
            signal,
            security: if security.is_empty() { "Open".into() } else { security.clone() },
            in_use,
        });
        if in_use {
            entry.in_use = true;
        }
        if signal > entry.signal {
            entry.signal = signal;
        }
    }
    let mut list: Vec<WifiNetwork> = best.into_values().collect();
    list.sort_by(|a, b| b.in_use.cmp(&a.in_use).then_with(|| b.signal.cmp(&a.signal)));
    Ok(list)
}

fn run_checked(bin: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("Failed to execute {bin}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !err.is_empty() { err } else { stdout };
        return Err(anyhow!("{bin} failed: {detail}"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn is_valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

fn read_wifi_state() -> WifiState {
    let enabled = Command::new("nmcli")
        .args(["radio", "wifi"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "enabled")
        .unwrap_or(false);

    let mut device = None;
    let mut connected = false;
    let mut ssid = None;

    if let Ok(out) = Command::new("nmcli")
        .args(["-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "dev", "status"])
        .output()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let cols: Vec<&str> = line.split(':').collect();
            if cols.len() >= 4 && cols[1] == "wifi" {
                device = Some(cols[0].to_string());
                if cols[2] == "connected" {
                    connected = true;
                    if !cols[3].is_empty() {
                        ssid = Some(cols[3].to_string());
                    }
                }
                break;
            }
        }
    }

    WifiState {
        enabled,
        connected,
        ssid,
        device,
    }
}

fn read_bluetooth_state() -> BluetoothState {
    let mut powered = false;
    let mut discoverable = false;

    if let Ok(out) = Command::new("bluetoothctl").arg("show").output() {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let trimmed = line.trim();
            if let Some(v) = trimmed.strip_prefix("Powered:") {
                powered = v.trim() == "yes";
            } else if let Some(v) = trimmed.strip_prefix("Discoverable:") {
                discoverable = v.trim() == "yes";
            }
        }
    }

    let mut devices = Vec::new();
    if let Ok(out) = Command::new("bluetoothctl")
        .args(["devices", "Paired"])
        .output()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let Some(rest) = line.strip_prefix("Device ") else {
                continue;
            };
            let Some((mac, name)) = rest.split_once(' ') else {
                continue;
            };
            let (connected, battery_pct, icon) = read_bt_device_info(mac);
            devices.push(BtDevice {
                mac: mac.to_string(),
                name: name.trim().to_string(),
                connected,
                battery_pct,
                icon,
            });
        }
    }
    devices.sort_by(|a, b| b.connected.cmp(&a.connected).then_with(|| a.name.cmp(&b.name)));

    BluetoothState {
        powered,
        discoverable,
        devices,
    }
}

fn read_bt_device_info(mac: &str) -> (bool, Option<u32>, String) {
    let mut connected = false;
    let mut battery_pct = None;
    let mut icon = "bluetooth".to_string();

    if let Ok(out) = Command::new("bluetoothctl").args(["info", mac]).output() {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let t = line.trim();
            if let Some(v) = t.strip_prefix("Connected:") {
                connected = v.trim() == "yes";
            } else if let Some(v) = t.strip_prefix("Icon:") {
                icon = v.trim().to_string();
            } else if let Some(v) = t.strip_prefix("Battery Percentage:") {
                // Format: "0x64 (100)"
                if let Some(start) = v.find('(') {
                    if let Some(end) = v.find(')') {
                        battery_pct = v[start + 1..end].trim().parse::<u32>().ok();
                    }
                }
            }
        }
    }
    (connected, battery_pct, icon)
}

fn read_power_profile() -> PowerProfileState {
    let available = vec![
        "power-saver".to_string(),
        "balanced".to_string(),
        "performance".to_string(),
    ];
    let active = dbus_block_on(async {
        let conn = Connection::system().await.ok()?;
        let proxy = Proxy::new(
            &conn,
            "org.freedesktop.UPower.PowerProfiles",
            "/org/freedesktop/UPower/PowerProfiles",
            "org.freedesktop.UPower.PowerProfiles",
        )
        .await
        .ok()?;
        proxy.get_property::<String>("ActiveProfile").await.ok()
    });
    if let Some(active) = active {
        return PowerProfileState { active, available };
    }
    let fallback = Command::new("tuned-adm")
        .arg("active")
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .split(':')
                .nth(1)
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| "balanced".to_string());
    PowerProfileState {
        active: fallback,
        available,
    }
}

fn set_power_profile_dbus(profile: &str) -> Result<()> {
    dbus_block_on(async {
        let conn = Connection::system()
            .await
            .context("Failed to connect to system D-Bus")?;
        let proxy = Proxy::new(
            &conn,
            "org.freedesktop.UPower.PowerProfiles",
            "/org/freedesktop/UPower/PowerProfiles",
            "org.freedesktop.UPower.PowerProfiles",
        )
        .await?;
        proxy
            .set_property("ActiveProfile", profile)
            .await
            .context("Failed to set ActiveProfile via UPower.PowerProfiles")?;
        Ok(())
    })
}

fn read_lenovo_state() -> LenovoState {
    let dir = Path::new(LENOVO_ACPI_DIR);
    if !dir.is_dir() {
        return LenovoState {
            available: false,
            conservation_mode: None,
            camera_power: None,
            fn_lock: None,
            usb_charging: None,
        };
    }
    let flag = |name: &str| {
        fs::read_to_string(dir.join(name))
            .ok()
            .map(|s| s.trim() == "1")
    };
    LenovoState {
        available: true,
        conservation_mode: flag("conservation_mode"),
        camera_power: flag("camera_power"),
        fn_lock: flag("fn_lock"),
        usb_charging: flag("usb_charging"),
    }
}

fn read_audio_state() -> AudioState {
    let mut volume_pct = 0;
    let mut muted = false;

    if let Ok(out) = Command::new("wpctl")
        .args(["get-volume", "@DEFAULT_AUDIO_SINK@"])
        .output()
    {
        let s = String::from_utf8_lossy(&out.stdout);
        muted = s.contains("[MUTED]");
        if let Some(val_str) = s.split_whitespace().nth(1) {
            if let Ok(v) = val_str.parse::<f32>() {
                volume_pct = (v * 100.0).round() as u32;
            }
        }
    }

    let default_sink = Command::new("pactl")
        .arg("get-default-sink")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();

    let mut sinks = read_audio_sinks();
    for sink in &mut sinks {
        sink.active = sink.name == default_sink;
    }

    AudioState {
        volume_pct,
        muted,
        default_sink,
        sinks,
    }
}

fn read_audio_sinks() -> Vec<AudioSink> {
    let mut sinks = Vec::new();
    let Ok(out) = Command::new("pactl").args(["list", "sinks"]).output() else {
        return sinks;
    };
    let mut cur_name: Option<String> = None;
    let mut cur_desc: Option<String> = None;

    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let t = line.trim();
        if t.starts_with("Sink #") {
            if let Some(n) = cur_name.take() {
                sinks.push(AudioSink {
                    description: cur_desc.take().unwrap_or_else(|| n.clone()),
                    name: n,
                    active: false,
                });
            }
        } else if let Some(v) = t.strip_prefix("Name:") {
            cur_name = Some(v.trim().to_string());
        } else if let Some(v) = t.strip_prefix("Description:") {
            cur_desc = Some(v.trim().to_string());
        }
    }
    if let Some(n) = cur_name {
        sinks.push(AudioSink {
            description: cur_desc.unwrap_or_else(|| n.clone()),
            name: n,
            active: false,
        });
    }
    sinks
}

fn discover_backlight() -> Option<(PathBuf, u32)> {
    let rd = fs::read_dir("/sys/class/backlight").ok()?;
    for entry in rd.flatten() {
        let dir = entry.path();
        if let Ok(max_s) = fs::read_to_string(dir.join("max_brightness")) {
            if let Ok(max_v) = max_s.trim().parse::<u32>() {
                if max_v > 0 {
                    return Some((dir, max_v));
                }
            }
        }
    }
    None
}

fn read_display_state() -> DisplayState {
    let screen_locked = dbus_block_on(async {
        let conn = Connection::session().await.ok()?;
        let proxy = Proxy::new(
            &conn,
            "org.gnome.ScreenSaver",
            "/org/gnome/ScreenSaver",
            "org.gnome.ScreenSaver",
        )
        .await
        .ok()?;
        proxy.call::<_, _, bool>("GetActive", &()).await.ok()
    });

    let (backlight_available, brightness_pct) = match discover_backlight() {
        Some((dir, max_v)) => {
            let cur = fs::read_to_string(dir.join("brightness"))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok());
            let pct = cur.map(|c| ((c as f32 / max_v as f32) * 100.0).round() as u32);
            (true, pct)
        }
        None => (false, None),
    };

    DisplayState {
        screen_locked,
        backlight_available,
        brightness_pct,
    }
}

fn read_services_status(defs: &[ServiceDef]) -> Vec<ServiceStatus> {
    defs.iter()
        .map(|d| {
            let mut cmd = Command::new("systemctl");
            if !d.system {
                cmd.arg("--user");
            }
            cmd.args([
                "show",
                &d.unit,
                "--property=ActiveState,SubState,MemoryCurrent",
            ]);

            let mut active_state = "unknown".to_string();
            let mut sub_state = "unknown".to_string();
            let mut memory_mb = None;

            if let Ok(out) = cmd.output() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        match k {
                            "ActiveState" => active_state = v.to_string(),
                            "SubState" => sub_state = v.to_string(),
                            "MemoryCurrent" => {
                                if let Ok(bytes) = v.parse::<u64>() {
                                    if bytes < (1u64 << 50) {
                                        memory_mb =
                                            Some(((bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() as f32 / 10.0);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }

            ServiceStatus {
                unit: d.unit.clone(),
                label: d.label.clone(),
                system: d.system,
                active_state,
                sub_state,
                memory_mb,
                web_port: d.web_port,
                web_https: d.web_https,
                web_path: d.web_path.clone(),
            }
        })
        .collect()
}

pub fn list_open_apps() -> Vec<OpenApp> {
    let Ok(out) = Command::new("systemctl")
        .args([
            "--user",
            "list-units",
            "--type=scope",
            "--state=running",
            "--full",
            "--no-legend",
            "--no-pager",
        ])
        .output()
    else {
        return Vec::new();
    };

    let sys_uptime_us = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|s| (s * 1_000_000.0) as u64);

    let mut apps = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some(unit) = line.split_whitespace().next() else {
            continue;
        };
        if !unit.starts_with("app-") || !unit.ends_with(".scope") {
            continue;
        }
        // Skip internal GNOME daemon helpers
        if unit.contains("SettingsDaemon")
            || unit.contains("at-spi")
            || unit.contains("xdg-desktop-portal")
            || unit.contains("gnome-shell")
        {
            continue;
        }

        let Ok(show) = Command::new("systemctl")
            .args([
                "--user",
                "show",
                unit,
                "--property=Description,MemoryCurrent,TasksCurrent,ActiveEnterTimestampMonotonic",
            ])
            .output()
        else {
            continue;
        };

        let mut desc = String::new();
        let mut memory_mb = 0.0_f32;
        let mut tasks = 0_u32;
        let mut enter_us = 0_u64;

        for kv in String::from_utf8_lossy(&show.stdout).lines() {
            if let Some((k, v)) = kv.split_once('=') {
                match k {
                    "Description" => desc = v.to_string(),
                    "MemoryCurrent" => {
                        if let Ok(bytes) = v.parse::<u64>() {
                            if bytes < (1u64 << 50) {
                                memory_mb = ((bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() as f32 / 10.0;
                            }
                        }
                    }
                    "TasksCurrent" => {
                        if let Ok(t) = v.parse::<u32>() {
                            if t < 100_000 {
                                tasks = t;
                            }
                        }
                    }
                    "ActiveEnterTimestampMonotonic" => {
                        enter_us = v.parse::<u64>().unwrap_or(0);
                    }
                    _ => {}
                }
            }
        }

        if desc.contains("gnome-session-service") {
            continue;
        }

        let app_id = parse_scope_app_id(unit);
        let name = resolve_desktop_name(&app_id);
        let uptime_secs = match (sys_uptime_us, enter_us) {
            (Some(now), start) if start > 0 && now >= start => Some((now - start) / 1_000_000),
            _ => None,
        };

        apps.push(OpenApp {
            scope: unit.to_string(),
            app_id,
            name,
            memory_mb,
            tasks,
            uptime_secs,
        });
    }

    apps.sort_by(|a, b| b.memory_mb.total_cmp(&a.memory_mb).then_with(|| a.name.cmp(&b.name)));
    apps
}

fn parse_scope_app_id(unit: &str) -> String {
    let trimmed = unit.strip_suffix(".scope").unwrap_or(unit);
    let body = trimmed
        .strip_prefix("app-gnome-")
        .or_else(|| trimmed.strip_prefix("app-flatpak-"))
        .or_else(|| trimmed.strip_prefix("app-"))
        .unwrap_or(trimmed);

    // Strip trailing -<pid> or @<instance>
    let without_pid = match body.rfind('-') {
        Some(idx) if body[idx + 1..].chars().all(|c| c.is_ascii_digit()) && !body[idx + 1..].is_empty() => {
            &body[..idx]
        }
        _ => body,
    };
    unescape_systemd_unit(without_pid)
}

fn unescape_systemd_unit(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 3 < bytes.len() && bytes[i] == b'\\' && bytes[i + 1] == b'x' {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val as char);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn resolve_desktop_name(app_id: &str) -> String {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let dirs = [
        PathBuf::from(&home).join(".local/share/applications"),
        PathBuf::from(&home).join(".local/share/flatpak/exports/share/applications"),
        PathBuf::from("/var/lib/flatpak/exports/share/applications"),
        PathBuf::from("/usr/share/applications"),
    ];
    let fname = if app_id.ends_with(".desktop") {
        app_id.to_string()
    } else {
        format!("{app_id}.desktop")
    };

    for dir in &dirs {
        let candidate = dir.join(&fname);
        if let Ok(raw) = fs::read_to_string(&candidate) {
            let mut in_entry = false;
            for line in raw.lines() {
                let t = line.trim();
                if t.starts_with('[') {
                    in_entry = t == "[Desktop Entry]";
                } else if in_entry {
                    if let Some(name) = t.strip_prefix("Name=") {
                        let clean = name.trim();
                        if !clean.is_empty() {
                            return clean.to_string();
                        }
                    }
                }
            }
        }
    }

    // Friendly fallback from reverse-DNS ID (e.g. org.mozilla.firefox -> Firefox)
    let short = app_id
        .strip_suffix(".desktop")
        .unwrap_or(app_id)
        .rsplit('.')
        .next()
        .unwrap_or(app_id);
    let mut chars = short.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => app_id.to_string(),
    }
}
