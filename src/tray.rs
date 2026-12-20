use crate::config::Config;
use anyhow::Result;
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use zbus::connection::Builder;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{ObjectPath, OwnedValue, Value};
use zbus::{Connection, Proxy, interface};

const SNI_PATH: &str = "/StatusNotifierItem";
const MENU_PATH: &str = "/MenuBar";
const SERVICE_NAME: &str = "uzimonitor.service";

const ID_HEADER: i32 = 10;
const ID_METRICS_1: i32 = 11;
const ID_METRICS_2: i32 = 12;
const ID_SEP_1: i32 = 20;
const ID_TOGGLE_WEB: i32 = 29;
const ID_OPEN_WEB: i32 = 30;
const ID_PIN_DISPLAY: i32 = 31;
const ID_RESET_PIN: i32 = 32;
const ID_SEP_2: i32 = 40;
const ID_VIEW_LOGS: i32 = 50;
const ID_EDIT_CONFIG: i32 = 51;
const ID_AUTOSTART: i32 = 52;
const ID_RESTART: i32 = 53;
const ID_STOP: i32 = 54;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayHealth {
    Ok,
    Warn,
    Hot,
}

impl TrayHealth {
    fn icon_name(self) -> &'static str {
        match self {
            Self::Ok => "uzimonitor-ok",
            Self::Warn => "uzimonitor-warn",
            Self::Hot => "uzimonitor-hot",
        }
    }

    fn badge(self) -> &'static str {
        match self {
            Self::Ok => "🟢",
            Self::Warn => "🟡",
            Self::Hot => "🔴",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    ToggleWeb,
    ResetPin,
    Quit,
}

enum TrayUpdate {
    Status {
        health: TrayHealth,
        line1: String,
        line2: String,
        title: String,
    },
    WebState {
        enabled: bool,
        url: String,
        pin: String,
    },
    RefreshLayout,
    Shutdown,
}

struct SharedTrayState {
    health: TrayHealth,
    title: String,
    line1: String,
    line2: String,
    web_enabled: bool,
    url: String,
    pin: String,
    autostart_enabled: bool,
    revision: u32,
    icon_theme_path: String,
    cmd_tx: UnboundedSender<TrayCommand>,
    update_tx: UnboundedSender<TrayUpdate>,
}

struct StatusNotifierItem {
    shared: Arc<Mutex<SharedTrayState>>,
}

#[interface(name = "org.kde.StatusNotifierItem")]
impl StatusNotifierItem {
    #[zbus(property)]
    fn category(&self) -> &str {
        "SystemServices"
    }

    #[zbus(property)]
    fn id(&self) -> &str {
        "uzimonitor"
    }

    #[zbus(property)]
    fn title(&self) -> String {
        self.shared
            .lock()
            .map(|s| s.title.clone())
            .unwrap_or_else(|_| "UziMonitor".to_string())
    }

    #[zbus(property)]
    fn status(&self) -> &str {
        "Active"
    }

    #[zbus(property)]
    fn icon_name(&self) -> String {
        self.shared
            .lock()
            .map(|s| s.health.icon_name().to_string())
            .unwrap_or_else(|_| "uzimonitor-ok".to_string())
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> String {
        self.shared
            .lock()
            .map(|s| s.icon_theme_path.clone())
            .unwrap_or_default()
    }

    #[zbus(property)]
    fn menu(&self) -> ObjectPath<'static> {
        ObjectPath::from_static_str_unchecked(MENU_PATH)
    }

    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        true
    }

    fn activate(&self, _x: i32, _y: i32) {
        if let Ok(s) = self.shared.lock() {
            if s.web_enabled && !s.url.is_empty() {
                let _ = Command::new("xdg-open").arg(&s.url).spawn();
            }
        }
    }

    fn secondary_activate(&self, _x: i32, _y: i32) {}

    fn scroll(&self, _delta: i32, _orientation: &str) {}

    #[zbus(signal)]
    async fn new_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_title(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

type MenuItemTuple = (i32, HashMap<String, OwnedValue>, Vec<OwnedValue>);

struct DBusMenu {
    shared: Arc<Mutex<SharedTrayState>>,
}

impl DBusMenu {
    fn snapshot(&self) -> (TrayHealth, String, String, bool, String, String, bool, u32) {
        self.shared
            .lock()
            .map(|s| {
                (
                    s.health,
                    s.line1.clone(),
                    s.line2.clone(),
                    s.web_enabled,
                    s.url.clone(),
                    s.pin.clone(),
                    s.autostart_enabled,
                    s.revision,
                )
            })
            .unwrap_or((
                TrayHealth::Ok,
                String::new(),
                String::new(),
                false,
                String::new(),
                String::new(),
                false,
                1,
            ))
    }

    fn build_root_layout(&self) -> (u32, MenuItemTuple) {
        let (health, line1, line2, web_enabled, url, pin, autostart, rev) = self.snapshot();

        let mut children = vec![
            menu_item(ID_HEADER, "📊 UziMonitor - System & Controls", false, false),
            menu_item(ID_METRICS_1, &format!("    {} {}", health.badge(), line1), false, false),
            menu_item(ID_METRICS_2, &format!("    {}", line2), false, false),
            menu_item(ID_SEP_1, "", false, true),
            check_menu_item(ID_TOGGLE_WEB, "🌐 Web Interface", web_enabled, true),
        ];

        if web_enabled {
            children.push(menu_item(
                ID_OPEN_WEB,
                "↗️ Open UziMonitor Web",
                !url.is_empty(),
                false,
            ));
            if !pin.is_empty() {
                children.push(menu_item(
                    ID_PIN_DISPLAY,
                    &format!("🔑 Pairing PIN: {pin} (Copy)"),
                    true,
                    false,
                ));
                children.push(menu_item(
                    ID_RESET_PIN,
                    "♻️ Reset Pairing PIN",
                    true,
                    false,
                ));
            }
        }

        children.extend([
            menu_item(ID_SEP_2, "", false, true),
            menu_item(ID_VIEW_LOGS, "📋 View Live Logs (Terminal)", true, false),
            menu_item(ID_EDIT_CONFIG, "⚙️ Edit Configuration", true, false),
            check_menu_item(ID_AUTOSTART, "🚀 Start with Linux", autostart, true),
            menu_item(ID_RESTART, "🔄 Restart Service", true, false),
            menu_item(ID_STOP, "⏹️ Stop Service", true, false),
        ]);

        let mut root_props = HashMap::new();
        root_props.insert(
            "children-display".to_string(),
            OwnedValue::from(zbus::zvariant::Str::from("submenu")),
        );

        (rev, (0, root_props, children))
    }

    fn props_for_id(
        id: i32,
        health: TrayHealth,
        line1: &str,
        line2: &str,
        web_enabled: bool,
        url: &str,
        pin: &str,
        autostart: bool,
    ) -> Option<HashMap<String, OwnedValue>> {
        let mut props = HashMap::new();
        match id {
            ID_HEADER => {
                props.insert("label".into(), OwnedValue::from(zbus::zvariant::Str::from("📊 UziMonitor - System & Controls")));
                props.insert("enabled".into(), OwnedValue::from(false));
            }
            ID_METRICS_1 => {
                props.insert("label".into(), OwnedValue::from(zbus::zvariant::Str::from(format!("    {} {}", health.badge(), line1))));
                props.insert("enabled".into(), OwnedValue::from(false));
            }
            ID_METRICS_2 => {
                props.insert("label".into(), OwnedValue::from(zbus::zvariant::Str::from(format!("    {}", line2))));
                props.insert("enabled".into(), OwnedValue::from(false));
            }
            ID_SEP_1 | ID_SEP_2 => {
                props.insert("type".into(), OwnedValue::from(zbus::zvariant::Str::from("separator")));
            }
            ID_TOGGLE_WEB => {
                props.insert("label".into(), OwnedValue::from(zbus::zvariant::Str::from("🌐 Web Interface")));
                props.insert("enabled".into(), OwnedValue::from(true));
                props.insert("toggle-type".into(), OwnedValue::from(zbus::zvariant::Str::from("checkmark")));
                props.insert("toggle-state".into(), OwnedValue::from(if web_enabled { 1_i32 } else { 0_i32 }));
            }
            ID_OPEN_WEB => {
                props.insert("label".into(), OwnedValue::from(zbus::zvariant::Str::from("↗️ Open UziMonitor Web")));
                props.insert("enabled".into(), OwnedValue::from(web_enabled && !url.is_empty()));
            }
            ID_PIN_DISPLAY => {
                props.insert("label".into(), OwnedValue::from(zbus::zvariant::Str::from(format!("🔑 Pairing PIN: {pin} (Copy)"))));
                props.insert("enabled".into(), OwnedValue::from(true));
            }
            ID_RESET_PIN => {
                props.insert("label".into(), OwnedValue::from(zbus::zvariant::Str::from("♻️ Reset Pairing PIN")));
                props.insert("enabled".into(), OwnedValue::from(true));
            }
            ID_VIEW_LOGS => {
                props.insert("label".into(), OwnedValue::from(zbus::zvariant::Str::from("📋 View Live Logs (Terminal)")));
                props.insert("enabled".into(), OwnedValue::from(true));
            }
            ID_EDIT_CONFIG => {
                props.insert("label".into(), OwnedValue::from(zbus::zvariant::Str::from("⚙️ Edit Configuration")));
                props.insert("enabled".into(), OwnedValue::from(true));
            }
            ID_AUTOSTART => {
                props.insert("label".into(), OwnedValue::from(zbus::zvariant::Str::from("🚀 Start with Linux")));
                props.insert("enabled".into(), OwnedValue::from(true));
                props.insert("toggle-type".into(), OwnedValue::from(zbus::zvariant::Str::from("checkmark")));
                props.insert("toggle-state".into(), OwnedValue::from(if autostart { 1_i32 } else { 0_i32 }));
            }
            ID_RESTART => {
                props.insert("label".into(), OwnedValue::from(zbus::zvariant::Str::from("🔄 Restart Service")));
                props.insert("enabled".into(), OwnedValue::from(true));
            }
            ID_STOP => {
                props.insert("label".into(), OwnedValue::from(zbus::zvariant::Str::from("⏹️ Stop Service")));
                props.insert("enabled".into(), OwnedValue::from(true));
            }
            _ => return None,
        }
        props.insert("visible".into(), OwnedValue::from(true));
        Some(props)
    }
}

fn menu_item(id: i32, label: &str, enabled: bool, separator: bool) -> OwnedValue {
    let mut props: HashMap<String, OwnedValue> = HashMap::new();
    if separator {
        props.insert("type".into(), OwnedValue::from(zbus::zvariant::Str::from("separator")));
    } else {
        props.insert("label".into(), OwnedValue::from(zbus::zvariant::Str::from(label.to_string())));
        props.insert("enabled".into(), OwnedValue::from(enabled));
    }
    props.insert("visible".into(), OwnedValue::from(true));
    let tuple: MenuItemTuple = (id, props, Vec::new());
    OwnedValue::try_from(Value::from(tuple)).expect("valid dbusmenu item")
}

fn check_menu_item(id: i32, label: &str, checked: bool, enabled: bool) -> OwnedValue {
    let mut props: HashMap<String, OwnedValue> = HashMap::new();
    props.insert("label".into(), OwnedValue::from(zbus::zvariant::Str::from(label.to_string())));
    props.insert("enabled".into(), OwnedValue::from(enabled));
    props.insert("visible".into(), OwnedValue::from(true));
    props.insert("toggle-type".into(), OwnedValue::from(zbus::zvariant::Str::from("checkmark")));
    props.insert("toggle-state".into(), OwnedValue::from(if checked { 1_i32 } else { 0_i32 }));
    let tuple: MenuItemTuple = (id, props, Vec::new());
    OwnedValue::try_from(Value::from(tuple)).expect("valid dbusmenu check item")
}

#[interface(name = "com.canonical.dbusmenu")]
impl DBusMenu {
    #[zbus(property)]
    fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    fn status(&self) -> &str {
        "normal"
    }

    fn get_layout(
        &self,
        parent_id: i32,
        _recursion_depth: i32,
        _property_names: Vec<String>,
    ) -> (u32, MenuItemTuple) {
        if parent_id == 0 {
            return self.build_root_layout();
        }
        let (health, line1, line2, web_enabled, url, pin, autostart, rev) = self.snapshot();
        let props = Self::props_for_id(
            parent_id,
            health,
            &line1,
            &line2,
            web_enabled,
            &url,
            &pin,
            autostart,
        )
        .unwrap_or_default();
        (rev, (parent_id, props, Vec::new()))
    }

    fn get_group_properties(
        &self,
        ids: Vec<i32>,
        _property_names: Vec<String>,
    ) -> Vec<(i32, HashMap<String, OwnedValue>)> {
        let (health, line1, line2, web_enabled, url, pin, autostart, _) = self.snapshot();
        ids.into_iter()
            .filter_map(|id| {
                Self::props_for_id(id, health, &line1, &line2, web_enabled, &url, &pin, autostart)
                    .map(|p| (id, p))
            })
            .collect()
    }

    fn event(&self, id: i32, event_id: String, _data: OwnedValue, _timestamp: u32) {
        if event_id != "clicked" {
            return;
        }
        match id {
            ID_TOGGLE_WEB => {
                if let Ok(s) = self.shared.lock() {
                    let _ = s.cmd_tx.send(TrayCommand::ToggleWeb);
                }
            }
            ID_OPEN_WEB => {
                if let Ok(s) = self.shared.lock() {
                    if !s.url.is_empty() {
                        let _ = Command::new("xdg-open").arg(&s.url).spawn();
                    }
                }
            }
            ID_PIN_DISPLAY => {
                if let Ok(s) = self.shared.lock() {
                    if !s.pin.is_empty() && copy_to_clipboard(&s.pin) {
                        info!("Copied UziMonitor Pairing PIN to clipboard");
                        notify_desktop("UziMonitor Pairing PIN", &format!("PIN {} copied to clipboard", s.pin));
                    }
                }
            }
            ID_RESET_PIN => {
                if let Ok(s) = self.shared.lock() {
                    let _ = s.cmd_tx.send(TrayCommand::ResetPin);
                }
            }
            ID_VIEW_LOGS => open_live_logs(),
            ID_EDIT_CONFIG => open_config_file(),
            ID_AUTOSTART => {
                let target = self.shared.lock().map(|s| !s.autostart_enabled).unwrap_or(true);
                let new_val = set_linux_autostart(target);
                if let Ok(mut s) = self.shared.lock() {
                    s.autostart_enabled = new_val;
                    s.revision = s.revision.wrapping_add(1).max(1);
                    let _ = s.update_tx.send(TrayUpdate::RefreshLayout);
                }
            }
            ID_RESTART => {
                let _ = Command::new("systemctl")
                    .args(["--user", "restart", SERVICE_NAME])
                    .spawn();
            }
            ID_STOP => {
                if let Ok(s) = self.shared.lock() {
                    let _ = s.cmd_tx.send(TrayCommand::Quit);
                }
            }
            _ => {}
        }
    }

    fn about_to_show(&self, id: i32) -> bool {
        if id == 0 {
            let live = is_linux_autostart_enabled();
            if let Ok(mut s) = self.shared.lock() {
                if s.autostart_enabled != live {
                    s.autostart_enabled = live;
                    s.revision = s.revision.wrapping_add(1).max(1);
                    return true;
                }
            }
        }
        false
    }

    #[zbus(signal)]
    async fn layout_updated(emitter: &SignalEmitter<'_>, revision: u32, parent: i32)
        -> zbus::Result<()>;
}

fn is_linux_autostart_enabled() -> bool {
    Command::new("systemctl")
        .args(["--user", "is-enabled", SERVICE_NAME])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn copy_to_clipboard(text: &str) -> bool {
    let candidates: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--input"]),
    ];
    for (bin, args) in candidates {
        if let Ok(mut child) = Command::new(bin)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                if stdin.write_all(text.as_bytes()).is_ok() {
                    drop(stdin);
                    if child.wait().map(|s| s.success()).unwrap_or(false) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn notify_desktop(title: &str, body: &str) {
    let _ = Command::new("notify-send")
        .args(["-a", "UziMonitor", "-i", "uzimonitor-ok", title, body])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

fn set_linux_autostart(enable: bool) -> bool {
    let action = if enable { "enable" } else { "disable" };
    if let Ok(st) = Command::new("systemctl")
        .args(["--user", action, SERVICE_NAME])
        .status()
    {
        if st.success() {
            info!("Autostart {action}d ({SERVICE_NAME})");
        }
    }
    is_linux_autostart_enabled()
}

fn resolve_icons_dir() -> String {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let installed = PathBuf::from(&home)
        .join(".local")
        .join("share")
        .join("uzimonitor")
        .join("icons");
    if installed.is_dir() {
        return installed.to_string_lossy().into_owned();
    }
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().skip(1).take(4) {
            let candidate = anc.join("icons");
            if candidate.join("uzimonitor-ok.png").exists() {
                return candidate.to_string_lossy().into_owned();
            }
        }
    }
    installed.to_string_lossy().into_owned()
}

fn open_config_file() {
    if let Ok(path) = Config::write_default(None, false) {
        let _ = Command::new("xdg-open").arg(path).spawn();
    }
}

fn open_live_logs() {
    let cmd = "journalctl --user -u uzimonitor.service -n 50 -f";
    for (term, args) in [
        ("ptyxis", vec!["--", "bash", "-c", cmd]),
        ("gnome-terminal", vec!["--", "bash", "-c", cmd]),
    ] {
        if Command::new(term).args(&args).spawn().is_ok() {
            return;
        }
    }
}

pub struct TrayHandle {
    pub commands: UnboundedReceiver<TrayCommand>,
    update_tx: UnboundedSender<TrayUpdate>,
    task: Option<JoinHandle<()>>,
}

impl TrayHandle {
    pub fn start(web_enabled: bool, url: String, pin: String) -> Result<Self> {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (update_tx, update_rx) = mpsc::unbounded_channel();
        let icons_dir = resolve_icons_dir();
        let autostart_enabled = is_linux_autostart_enabled();

        let shared = Arc::new(Mutex::new(SharedTrayState {
            health: TrayHealth::Ok,
            title: "UziMonitor".to_string(),
            line1: "Starting telemetry...".to_string(),
            line2: "Waiting for sample".to_string(),
            web_enabled,
            url,
            pin,
            autostart_enabled,
            revision: 1,
            icon_theme_path: icons_dir,
            cmd_tx,
            update_tx: update_tx.clone(),
        }));

        let shared_c = Arc::clone(&shared);
        let task = tokio::spawn(async move {
            if let Err(err) = run_tray_task(shared_c, update_rx).await {
                warn!("System tray unavailable: {err:#}");
            }
        });

        Ok(Self {
            commands: cmd_rx,
            update_tx,
            task: Some(task),
        })
    }

    pub fn update_status(&self, health: TrayHealth, line1: String, line2: String, title: String) {
        let _ = self.update_tx.send(TrayUpdate::Status {
            health,
            line1,
            line2,
            title,
        });
    }

    pub fn update_web_state(&self, enabled: bool, url: String, pin: String) {
        let _ = self.update_tx.send(TrayUpdate::WebState { enabled, url, pin });
    }

    pub async fn stop(&mut self) {
        let _ = self.update_tx.send(TrayUpdate::Shutdown);
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), t).await;
        }
    }
}

impl Drop for TrayHandle {
    fn drop(&mut self) {
        let _ = self.update_tx.send(TrayUpdate::Shutdown);
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

async fn run_tray_task(
    shared: Arc<Mutex<SharedTrayState>>,
    mut update_rx: UnboundedReceiver<TrayUpdate>,
) -> Result<()> {
    let bus_name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
    let sni = StatusNotifierItem {
        shared: Arc::clone(&shared),
    };
    let menu = DBusMenu {
        shared: Arc::clone(&shared),
    };

    let conn: Connection = Builder::session()?
        .name(bus_name.as_str())?
        .serve_at(SNI_PATH, sni)?
        .serve_at(MENU_PATH, menu)?
        .build()
        .await?;

    let mut last_watcher_owner = try_register_with_watcher(&conn, &bus_name, None).await;

    let sni_iface = conn
        .object_server()
        .interface::<_, StatusNotifierItem>(SNI_PATH)
        .await?;
    let menu_iface = conn
        .object_server()
        .interface::<_, DBusMenu>(MENU_PATH)
        .await?;

    while let Some(msg) = update_rx.recv().await {
        match msg {
            TrayUpdate::Shutdown => break,
            TrayUpdate::WebState { enabled, url, pin } => {
                let rev = {
                    let Ok(mut g) = shared.lock() else { continue };
                    g.web_enabled = enabled;
                    g.url = url;
                    g.pin = pin;
                    g.revision = g.revision.wrapping_add(1).max(1);
                    g.revision
                };
                let emitter = menu_iface.signal_emitter();
                let _ = DBusMenu::layout_updated(emitter, rev, 0).await;
            }
            TrayUpdate::RefreshLayout => {
                let rev = shared.lock().map(|g| g.revision).unwrap_or(1);
                let emitter = menu_iface.signal_emitter();
                let _ = DBusMenu::layout_updated(emitter, rev, 0).await;
            }
            TrayUpdate::Status {
                health,
                line1,
                line2,
                title,
            } => {
                // Re-register automatically if GNOME Shell unlocked / AppIndicator restarted
                last_watcher_owner =
                    try_register_with_watcher(&conn, &bus_name, last_watcher_owner.as_deref())
                        .await;

                let (icon_changed, rev) = {
                    let Ok(mut g) = shared.lock() else { continue };
                    let icon_changed = g.health != health;
                    g.health = health;
                    g.line1 = line1;
                    g.line2 = line2;
                    g.title = title;
                    g.revision = g.revision.wrapping_add(1).max(1);
                    (icon_changed, g.revision)
                };
                let sni_emitter = sni_iface.signal_emitter();
                let menu_emitter = menu_iface.signal_emitter();
                if icon_changed {
                    let _ = StatusNotifierItem::new_icon(sni_emitter).await;
                }
                let _ = StatusNotifierItem::new_title(sni_emitter).await;
                let _ = DBusMenu::layout_updated(menu_emitter, rev, 0).await;
            }
        }
    }

    Ok(())
}

async fn current_watcher_owner(conn: &Connection, dest: &str) -> Option<String> {
    let dbus = Proxy::new(
        conn,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    )
    .await
    .ok()?;
    dbus.call::<_, _, String>("GetNameOwner", &(dest,))
        .await
        .ok()
}

async fn try_register_with_watcher(
    conn: &Connection,
    bus_name: &str,
    prev_owner: Option<&str>,
) -> Option<String> {
    for (dest, path, iface) in [
        (
            "org.kde.StatusNotifierWatcher",
            "/StatusNotifierWatcher",
            "org.kde.StatusNotifierWatcher",
        ),
        (
            "org.freedesktop.StatusNotifierWatcher",
            "/StatusNotifierWatcher",
            "org.freedesktop.StatusNotifierWatcher",
        ),
    ] {
        if let Some(owner) = current_watcher_owner(conn, dest).await {
            if prev_owner == Some(owner.as_str()) {
                return Some(owner);
            }
            if let Ok(proxy) = Proxy::new(conn, dest, path, iface).await {
                let res: zbus::Result<()> = proxy
                    .call("RegisterStatusNotifierItem", &(bus_name,))
                    .await;
                if res.is_ok() {
                    info!("Registered UziMonitor tray icon ({bus_name}) with {dest}");
                    return Some(owner);
                }
            }
        }
    }
    if prev_owner.is_some() {
        debug!("StatusNotifierWatcher went away (e.g. screen locked); will auto-reregister on unlock");
    }
    None
}
