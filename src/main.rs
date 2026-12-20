mod auth;
mod config;
mod controls;
mod server;
mod telemetry;
mod tls;
mod tray;

use anyhow::Result;
use auth::AuthManager;
use clap::{Parser, Subcommand};
use config::Config;
use controls::{read_controls_state, ProcessSampler, UpdatesCache};
use server::{ServerContext, ServerHandle};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use telemetry::TelemetryStore;
use tracing::{info, warn};
use tray::{TrayCommand, TrayHandle, TrayHealth};

#[derive(Parser, Debug)]
#[command(name = "uzimonitor", version, about = "Lightweight 24/7 Linux system monitor & remote control PWA")]
struct Cli {
    #[arg(short, long)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the UziMonitor daemon (HTTPS server + history collector + GNOME tray)
    Run {
        /// Disable the GNOME system tray icon
        #[arg(long)]
        no_tray: bool,
    },
    /// Create default config.toml if missing
    InitConfig {
        #[arg(long)]
        force: bool,
    },
    /// Show current pairing PIN and LAN URL
    Pin,
    /// Rotate pairing PIN and revoke all paired devices
    ResetPin,
    /// Print diagnostics and sensor/control availability
    Check,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command.unwrap_or(Commands::Run { no_tray: false }) {
        Commands::InitConfig { force } => {
            let path = Config::write_default(cli.config.as_deref(), force)?;
            println!("Config ready at: {}", path.display());
            Ok(())
        }
        Commands::Pin => {
            let cfg = Config::load(cli.config.as_deref())?;
            let auth = AuthManager::load_or_create()?;
            let scheme = if cfg.server.tls { "https" } else { "http" };
            let ip = tls::detect_lan_ip().unwrap_or_else(|| "127.0.0.1".to_string());
            println!("URL: {scheme}://{ip}:{}", cfg.server.port);
            println!("PIN: {}", auth.pin());
            Ok(())
        }
        Commands::ResetPin => {
            let auth = AuthManager::load_or_create()?;
            let new_pin = auth.rotate()?;
            println!("New pairing PIN: {new_pin}");
            println!("All previously paired devices have been revoked.");
            Ok(())
        }
        Commands::Check => {
            let config_path = cli.config;
            tokio::task::spawn_blocking(move || run_check(config_path.as_deref())).await?
        }
        Commands::Run { no_tray } => run_daemon(cli.config.as_deref(), !no_tray).await,
    }
}

fn run_check(config_path: Option<&std::path::Path>) -> Result<()> {
    let cfg = Config::load(config_path)?;
    let auth = AuthManager::load_or_create()?;
    let store = TelemetryStore::new(&cfg.telemetry);
    std::thread::sleep(Duration::from_millis(350));
    let snap = store.sample(false);
    let ctrl = read_controls_state(&cfg);

    let scheme = if cfg.server.tls { "https" } else { "http" };
    println!("=== UziMonitor Diagnostics ===");
    println!("Host: {} ({})", snap.hostname, snap.lan_ip);
    println!("URL:  {scheme}://{}:{}", snap.lan_ip, cfg.server.port);
    println!("PIN:  {}", auth.pin());
    println!(
        "CPU:  {} ({:.1}% @ {} MHz)",
        snap.cpu.model, snap.cpu.usage_pct, snap.cpu.avg_mhz
    );
    println!(
        "RAM:  {} / {} MB ({:.1}%) · Swap {} / {} MB",
        snap.memory.used_mb,
        snap.memory.total_mb,
        snap.memory.used_pct,
        snap.memory.swap_used_mb,
        snap.memory.swap_total_mb
    );
    println!(
        "Temp: CPU={:?}°C · NVMe Ctrl={:?}°C · Max={:.1}°C",
        snap.temps.cpu_package_c, snap.temps.nvme_ctrl_c, snap.temps.max_c
    );
    println!(
        "Power: {:?} W ({}) · RAPL readable={}",
        snap.power.display_w, snap.power.display_source, snap.power.rapl_available
    );
    println!(
        "Controls: Wi-Fi={} · BT={} ({} paired) · Profile={} · Lenovo={} · Helper={}",
        ctrl.wifi.enabled,
        ctrl.bluetooth.powered,
        ctrl.bluetooth.devices.len(),
        ctrl.power_profile.active,
        ctrl.lenovo.available,
        ctrl.privileged_helper_installed
    );
    if !ctrl.privileged_helper_installed || !ctrl.rapl_readable {
        println!("\nTip: For live Intel RAPL wattage & Lenovo toggles (Conservation Mode, Camera, Backlight), run:");
        println!("  sudo ~/Documents/Projects/UziMonitor/scripts/install-privileged.sh");
    }
    Ok(())
}

async fn run_daemon(config_path: Option<&std::path::Path>, enable_tray: bool) -> Result<()> {
    let cfg = Config::load(config_path)?;
    let _ = Config::write_default(config_path, false);

    let auth = Arc::new(AuthManager::load_or_create()?);
    let telemetry = TelemetryStore::new(&cfg.telemetry);
    let procs = Arc::new(ProcessSampler::new());
    let updates = UpdatesCache::new();
    let running = Arc::new(AtomicBool::new(true));
    let active_ws = Arc::new(AtomicUsize::new(0));

    let ctx = Arc::new(ServerContext {
        cfg: RwLock::new(cfg.clone()),
        config_path: config_path.map(PathBuf::from),
        auth: Arc::clone(&auth),
        telemetry: Arc::clone(&telemetry),
        procs,
        updates,
        active_ws: Arc::clone(&active_ws),
        running: Arc::clone(&running),
    });

    let mut srv: Option<ServerHandle> = if cfg.server.enabled {
        match ServerHandle::start(Arc::clone(&ctx)).await {
            Ok(h) => Some(h),
            Err(err) => {
                warn!("Failed to start UziMonitor web server: {err:#}");
                None
            }
        }
    } else {
        info!("UziMonitor Web UI disabled (server.enabled=false)");
        None
    };

    let compute_url = |c: &Config| -> String {
        let scheme = if c.server.tls { "https" } else { "http" };
        let ip = tls::detect_lan_ip().unwrap_or_else(|| "127.0.0.1".to_string());
        format!("{scheme}://{ip}:{}", c.server.port)
    };
    let mut url = srv
        .as_ref()
        .map(|s| s.url())
        .unwrap_or_else(|| compute_url(&cfg));
    let pin = if cfg.server.require_pin {
        auth.pin()
    } else {
        String::new()
    };

    if srv.is_some() && cfg.server.require_pin {
        info!("Pairing PIN: {pin}");
    }

    let mut tray = if enable_tray && cfg.tray.enabled {
        match TrayHandle::start(srv.is_some(), url.clone(), pin.clone()) {
            Ok(t) => Some(t),
            Err(err) => {
                warn!("Could not start tray icon: {err:#}");
                None
            }
        }
    } else {
        None
    };

    let hist_interval = Duration::from_secs(cfg.telemetry.history_interval_secs);
    // Record first point shortly after startup so charts aren't empty
    tokio::time::sleep(Duration::from_millis(400)).await;
    let first = {
        let t = Arc::clone(&telemetry);
        tokio::task::spawn_blocking(move || t.sample(true)).await?
    };
    push_tray_update(&tray, &first, &cfg);

    let mut hist_tick =
        tokio::time::interval_at(tokio::time::Instant::now() + hist_interval, hist_interval);
    hist_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    while running.load(Ordering::Relaxed) {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("SIGINT received, stopping UziMonitor");
                running.store(false, Ordering::SeqCst);
            }
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                info!("SIGTERM received, stopping UziMonitor");
                running.store(false, Ordering::SeqCst);
            }
            Some(cmd) = async {
                match tray.as_mut() {
                    Some(t) => t.commands.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match cmd {
                    TrayCommand::ToggleWeb => {
                        let now_enabled = if let Some(mut s) = srv.take() {
                            s.stop();
                            false
                        } else {
                            match ServerHandle::start(Arc::clone(&ctx)).await {
                                Ok(h) => {
                                    url = h.url();
                                    srv = Some(h);
                                    true
                                }
                                Err(err) => {
                                    warn!("Failed to start UziMonitor web server: {err:#}");
                                    false
                                }
                            }
                        };
                        {
                            let mut c = ctx.cfg.write().unwrap();
                            c.server.enabled = now_enabled;
                            if let Err(err) = c.save(config_path) {
                                warn!("Failed saving server.enabled to config.toml: {err:#}");
                            }
                        }
                        let cur_pin = if cfg.server.require_pin { auth.pin() } else { String::new() };
                        if let Some(ref t) = tray {
                            t.update_web_state(now_enabled, url.clone(), cur_pin);
                        }
                    }
                    TrayCommand::ResetPin => match auth.rotate() {
                        Ok(new_pin) => {
                            info!("Pairing PIN rotated via tray: {new_pin}");
                            if let Some(ref t) = tray {
                                t.update_web_state(srv.is_some(), url.clone(), new_pin);
                            }
                        }
                        Err(err) => warn!("Failed to rotate PIN: {err:#}"),
                    },
                    TrayCommand::Quit => {
                        info!("Stop requested from tray");
                        running.store(false, Ordering::SeqCst);
                    }
                }
            }
            _ = hist_tick.tick() => {
                let t = Arc::clone(&telemetry);
                if let Ok(snap) = tokio::task::spawn_blocking(move || t.sample(true)).await {
                    push_tray_update(&tray, &snap, &cfg);
                }
            }
        }
    }

    if let Some(ref mut t) = tray {
        t.stop().await;
    }
    if let Some(mut s) = srv.take() {
        s.stop();
    }
    info!("UziMonitor stopped cleanly");
    Ok(())
}

fn push_tray_update(tray: &Option<TrayHandle>, snap: &telemetry::TelemetrySnapshot, cfg: &Config) {
    let Some(t) = tray else {
        return;
    };
    let max_t = snap.temps.max_c;
    let health = if max_t >= cfg.tray.temp_hot_c {
        TrayHealth::Hot
    } else if max_t >= cfg.tray.temp_warn_c {
        TrayHealth::Warn
    } else {
        TrayHealth::Ok
    };

    let cpu_t = snap
        .temps
        .cpu_package_c
        .map(|v| format!("{v:.0}°C"))
        .unwrap_or_else(|| "—".into());
    let nvme_t = snap
        .temps
        .nvme_ctrl_c
        .or(snap.temps.nvme_composite_c)
        .map(|v| format!("{v:.0}°C"))
        .unwrap_or_else(|| "—".into());
    let pwr = snap
        .power
        .display_w
        .map(|w| format!("{w:.1}W"))
        .unwrap_or_else(|| "—".into());

    let line1 = format!(
        "CPU {:.0}% ({cpu_t}) · RAM {:.0}%",
        snap.cpu.usage_pct, snap.memory.used_pct
    );
    let line2 = format!("⚡ {pwr} · NVMe {nvme_t}");
    let title = format!(
        "UziMonitor — CPU {:.0}% · {cpu_t} · {pwr}",
        snap.cpu.usage_pct
    );

    t.update_status(health, line1, line2, title);
}
