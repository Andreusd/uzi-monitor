use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub telemetry: TelemetryConfig,
    pub energy: EnergyConfig,
    pub tray: TrayConfig,
    pub services: Vec<ServiceDef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EnergyConfig {
    /// Electricity tariff in BRL per kWh (editable from the web UI).
    pub kwh_price_brl: f32,
    /// Estimated AC adapter efficiency (e.g., 0.85 = 85%).
    pub psu_efficiency: f32,
    /// Baseline DC overhead (NVMe, RAM, USB hub, Ethernet, fan) not always captured in CPU RAPL (Watts).
    pub base_overhead_w: f32,
}

impl Default for EnergyConfig {
    fn default() -> Self {
        Self {
            kwh_price_brl: 0.95,
            psu_efficiency: 0.85,
            base_overhead_w: 2.5,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub enabled: bool,
    pub bind: String,
    pub port: u16,
    pub tls: bool,
    pub require_pin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryConfig {
    /// Background sampling interval for the in-memory ring buffer (seconds).
    pub history_interval_secs: u64,
    /// Maximum history points stored in memory (e.g., 720 * 15s = 3 hours).
    pub history_max_points: usize,
    /// Live WebSocket push interval while at least one client is connected (ms).
    pub live_interval_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TrayConfig {
    pub enabled: bool,
    pub temp_warn_c: f32,
    pub temp_hot_c: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceDef {
    pub unit: String,
    pub label: String,
    #[serde(default)]
    pub system: bool,
    #[serde(default)]
    pub web_port: Option<u16>,
    #[serde(default)]
    pub web_https: bool,
    #[serde(default)]
    pub web_path: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: "0.0.0.0".to_string(),
            port: 8002,
            tls: true,
            require_pin: true,
        }
    }
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            history_interval_secs: 15,
            history_max_points: 5760,
            live_interval_ms: 2000,
        }
    }
}

impl Default for TrayConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            temp_warn_c: 70.0,
            temp_hot_c: 82.0,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            telemetry: TelemetryConfig::default(),
            energy: EnergyConfig::default(),
            tray: TrayConfig::default(),
            services: default_services(),
        }
    }
}

fn default_services() -> Vec<ServiceDef> {
    vec![
        ServiceDef {
            unit: "plexmediaserver.service".into(),
            label: "Plex Media Server".into(),
            system: true,
            web_port: Some(32400),
            web_https: false,
            web_path: Some("/web".into()),
        },
        ServiceDef {
            unit: "uziclaw.service".into(),
            label: "UziClaw".into(),
            system: false,
            web_port: None,
            web_https: false,
            web_path: None,
        },
        ServiceDef {
            unit: "uzilibrary.service".into(),
            label: "UziLibrary".into(),
            system: false,
            web_port: Some(8000),
            web_https: true,
            web_path: None,
        },
        ServiceDef {
            unit: "uzidrive.service".into(),
            label: "UziDrive".into(),
            system: false,
            web_port: Some(8001),
            web_https: true,
            web_path: None,
        },
        ServiceDef {
            unit: "uzimouse.service".into(),
            label: "UziMouse".into(),
            system: false,
            web_port: Some(8003),
            web_https: true,
            web_path: None,
        },
        ServiceDef {
            unit: "uzigamepad.service".into(),
            label: "UziGamepad".into(),
            system: false,
            web_port: Some(8006),
            web_https: true,
            web_path: None,
        },
        ServiceDef {
            unit: "uziwatch.service".into(),
            label: "UziWatch".into(),
            system: false,
            web_port: Some(8004),
            web_https: true,
            web_path: None,
        },
        ServiceDef {
            unit: "qbittorrent.service".into(),
            label: "qBittorrent".into(),
            system: false,
            web_port: Some(8080),
            web_https: false,
            web_path: None,
        },
        ServiceDef {
            unit: "tautulli.service".into(),
            label: "Tautulli".into(),
            system: false,
            web_port: Some(8181),
            web_https: false,
            web_path: None,
        },
    ]
}

impl Config {
    pub fn config_dir() -> PathBuf {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("uzimonitor");
            }
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home).join(".config").join("uzimonitor")
    }

    pub fn default_path() -> PathBuf {
        Self::config_dir().join("config.toml")
    }

    pub fn load(custom_path: Option<&Path>) -> Result<Self> {
        let path = custom_path
            .map(PathBuf::from)
            .unwrap_or_else(Self::default_path);
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("Failed to read config {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&raw)
            .with_context(|| format!("Failed to parse TOML config {}", path.display()))?;
        cfg.telemetry.history_interval_secs = cfg.telemetry.history_interval_secs.clamp(5, 300);
        cfg.telemetry.history_max_points = cfg.telemetry.history_max_points.clamp(30, 11520);
        cfg.telemetry.live_interval_ms = cfg.telemetry.live_interval_ms.clamp(500, 10000);
        cfg.energy.kwh_price_brl = cfg.energy.kwh_price_brl.clamp(0.05, 20.0);
        cfg.energy.psu_efficiency = cfg.energy.psu_efficiency.clamp(0.5, 1.0);
        cfg.energy.base_overhead_w = cfg.energy.base_overhead_w.clamp(0.0, 50.0);
        Ok(cfg)
    }

    pub fn save(&self, custom_path: Option<&Path>) -> Result<PathBuf> {
        let path = custom_path
            .map(PathBuf::from)
            .unwrap_or_else(Self::default_path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let content = toml::to_string_pretty(self)?;
        fs::write(&path, content)?;
        Ok(path)
    }

    pub fn write_default(custom_path: Option<&Path>, overwrite: bool) -> Result<PathBuf> {
        let path = custom_path
            .map(PathBuf::from)
            .unwrap_or_else(Self::default_path);
        if path.exists() && !overwrite {
            return Ok(path);
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let content = toml::to_string_pretty(&Self::default())?;
        fs::write(&path, content)?;
        Ok(path)
    }
}
