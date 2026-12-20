use crate::auth::{AuthManager, PairResult};
use crate::config::Config;
use crate::controls::{
    ControlAction, ProcessSampler, UpdatesCache, execute_action, list_open_apps,
    read_controls_state, read_service_logs, scan_wifi_networks,
};
use crate::telemetry::TelemetryStore;
use crate::tls::{detect_lan_ip, load_or_generate_tls_config, local_hostname};
use anyhow::{Context, Result};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{RawQuery, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use hyper_util::service::TowerToHyperService;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

const INDEX_HTML: &str = include_str!("../web/index.html");
const MANIFEST_JSON: &str = include_str!("../web/manifest.json");
const ICON_SVG: &str = include_str!("../web/icon.svg");

pub struct ServerContext {
    pub cfg: RwLock<Config>,
    pub config_path: Option<PathBuf>,
    pub auth: Arc<AuthManager>,
    pub telemetry: Arc<TelemetryStore>,
    pub procs: Arc<ProcessSampler>,
    pub updates: Arc<UpdatesCache>,
    pub active_ws: Arc<AtomicUsize>,
    pub running: Arc<AtomicBool>,
}

type Ctx = Arc<ServerContext>;

pub struct ServerHandle {
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    tls: bool,
    port: u16,
    task: Option<JoinHandle<()>>,
}

impl ServerHandle {
    pub async fn start(ctx: Ctx) -> Result<Self> {
        let (tls, bind, port, require_pin) = {
            let c = ctx.cfg.read().unwrap();
            (c.server.tls, c.server.bind.clone(), c.server.port, c.server.require_pin)
        };
        let tls_cfg = if tls {
            Some(load_or_generate_tls_config()?)
        } else {
            None
        };

        let addr = format!("{bind}:{port}");
        let listener = TcpListener::bind(&addr)
            .await
            .with_context(|| format!("Failed to bind UziMonitor server on {addr}"))?;

        let scheme = if tls { "https" } else { "http" };
        let lan_ip = detect_lan_ip().unwrap_or_else(|| "127.0.0.1".to_string());

        info!(
            "UziMonitor listening on {scheme}://{lan_ip}:{port} (TLS={tls}, PIN={require_pin})"
        );

        let router = create_router(Arc::clone(&ctx));
        let acceptor = tls_cfg.map(TlsAcceptor::from);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(run_accept_loop(listener, acceptor, router, port, shutdown_rx));

        Ok(Self {
            shutdown_tx,
            tls,
            port,
            task: Some(task),
        })
    }

    pub fn url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        let ip = detect_lan_ip().unwrap_or_else(|| "127.0.0.1".to_string());
        format!("{scheme}://{ip}:{}", self.port)
    }

    pub fn stop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.task.take() {
            t.abort();
        }
        info!("UziMonitor Web UI server stopped");
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn run_accept_loop(
    listener: TcpListener,
    acceptor: Option<TlsAcceptor>,
    router: Router,
    port: u16,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        let (stream, peer) = tokio::select! {
            _ = shutdown_rx.changed() => {
                break;
            }
            res = listener.accept() => {
                match res {
                    Ok(pair) => pair,
                    Err(e) => {
                        warn!("Accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        continue;
                    }
                }
            }
        };
        let _ = stream.set_nodelay(true);
        let router_c = router.clone();
        let acceptor_c = acceptor.clone();
        tokio::spawn(async move {
            let service = TowerToHyperService::new(router_c);
            let builder = AutoServerBuilder::new(TokioExecutor::new());
            let Some(acceptor) = acceptor_c else {
                if let Err(e) = builder
                    .serve_connection_with_upgrades(TokioIo::new(stream), service)
                    .await
                {
                    debug!("HTTP connection error from {peer}: {e}");
                }
                return;
            };

            // Peek first byte: TLS ClientHello always starts with 0x16.
            // If a browser hits plain http://host:port, redirect it cleanly to https://!
            let mut first = [0u8; 1];
            match tokio::time::timeout(Duration::from_secs(5), stream.peek(&mut first)).await {
                Ok(Ok(1)) if first[0] != 0x16 => {
                    redirect_http_to_https(stream, port).await;
                    return;
                }
                Ok(Ok(1)) => {}
                _ => return,
            }

            let tls_stream =
                match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(err)) => {
                        debug!("TLS init error from {peer}: {err}");
                        return;
                    }
                    Err(_) => {
                        debug!("TLS handshake timed out from {peer}");
                        return;
                    }
                };
            if let Err(e) = builder
                .serve_connection_with_upgrades(TokioIo::new(tls_stream), service)
                .await
            {
                debug!("HTTPS connection error from {peer}: {e}");
            }
        });
    }
}

async fn redirect_http_to_https(mut stream: TcpStream, port: u16) {
    let mut buf = [0u8; 2048];
    let n = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req.lines();
    let target = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .filter(|p| p.starts_with('/'))
        .unwrap_or("/");
    let host = lines
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.eq_ignore_ascii_case("host") {
                Some(v.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| {
            let ip = detect_lan_ip().unwrap_or_else(|| "127.0.0.1".to_string());
            format!("{ip}:{port}")
        });
    let location = format!("https://{host}{target}");
    let body = format!("Redirecting to {location}\n");
    let resp = format!(
        "HTTP/1.1 302 Found\r\n\
         Location: {location}\r\n\
         Content-Type: text/plain\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

fn create_router(ctx: Ctx) -> Router {
    Router::new()
        // Static embedded PWA assets
        .route("/", get(index_html))
        .route("/index.html", get(index_html))
        .route("/manifest.json", get(manifest_json))
        .route("/icon.svg", get(icon_svg))
        .route("/ws", get(ws_handler))
        // Public API
        .route("/api/info", get(api_info))
        .route("/api/pair", post(api_pair))
        // Authenticated API
        .route("/api/auth/check", get(api_auth_check))
        .route("/api/snapshot", get(api_snapshot))
        .route("/api/controls", get(api_controls))
        .route("/api/service/logs", get(api_service_logs))
        .route("/api/updates", get(api_updates))
        .route("/api/updates/check", post(api_updates_check))
        .route("/api/energy/config", post(api_energy_config))
        .route("/api/wifi/scan", get(api_wifi_scan))
        .route("/api/apps", get(api_apps))
        .route("/api/processes", get(api_processes))
        .route("/api/action", post(api_action))
        // Unknown paths / wrong methods keep the legacy semantics:
        // /api/* -> auth check then 404 JSON, everything else -> 404 text/plain.
        .fallback(not_found)
        .method_not_allowed_fallback(not_found)
        .with_state(ctx)
}

// ---------- response helpers (identical headers to the legacy hand-rolled server) ----------

fn bytes_response(code: StatusCode, content_type: &'static str, body: impl Into<Body>, cacheable: bool) -> Response {
    let cache_hdr = if cacheable {
        "public, max-age=3600"
    } else {
        "no-store"
    };
    let mut resp = Response::new(body.into());
    *resp.status_mut() = code;
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache_hdr));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp
}

fn json_response<T: Serialize>(code: StatusCode, val: &T) -> Response {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    bytes_response(code, "application/json; charset=utf-8", body, false)
}

fn ok_json(val: serde_json::Value) -> Response {
    json_response(StatusCode::OK, &val)
}

fn err_json(code: StatusCode, msg: impl Into<String>) -> Response {
    json_response(code, &serde_json::json!({"ok": false, "error": msg.into()}))
}

fn unauthorized() -> Response {
    err_json(StatusCode::UNAUTHORIZED, "Unauthorized")
}

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::AUTHORIZATION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.trim().strip_prefix("Bearer ").map(|t| t.trim().to_string()))
        .next_back()
}

fn is_authed(ctx: &ServerContext, headers: &HeaderMap) -> bool {
    let require_pin = ctx.cfg.read().unwrap().server.require_pin;
    !require_pin
        || bearer_token(headers)
            .as_deref()
            .is_some_and(|t| ctx.auth.verify_token(t))
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v.to_string());
        }
    }
    None
}

/// Run blocking work (shelling out, sysfs, blocking D-Bus) off the async workers.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f)
        .await
        .expect("blocking task panicked")
}

/// Rejects unauthenticated /api/* requests with the legacy 401 JSON body.
macro_rules! require_auth {
    ($ctx:expr, $headers:expr) => {
        if !is_authed(&$ctx, &$headers) {
            return unauthorized();
        }
    };
}

// ---------- static assets ----------

async fn index_html() -> Response {
    bytes_response(StatusCode::OK, "text/html; charset=utf-8", INDEX_HTML, false)
}

async fn manifest_json() -> Response {
    bytes_response(StatusCode::OK, "application/manifest+json", MANIFEST_JSON, false)
}

async fn icon_svg() -> Response {
    bytes_response(StatusCode::OK, "image/svg+xml", ICON_SVG, true)
}

async fn not_found(State(ctx): State<Ctx>, req: Request) -> Response {
    if req.uri().path().starts_with("/api/") {
        require_auth!(ctx, req.headers());
        return err_json(StatusCode::NOT_FOUND, "Not found");
    }
    bytes_response(StatusCode::NOT_FOUND, "text/plain", "Not Found", false)
}

// ---------- public API ----------

async fn api_info(State(ctx): State<Ctx>) -> Response {
    let cfg_snap = ctx.cfg.read().unwrap().clone();
    ok_json(serde_json::json!({
        "name": "UziMonitor",
        "version": env!("CARGO_PKG_VERSION"),
        "hostname": local_hostname(),
        "require_pin": cfg_snap.server.require_pin,
        "history_interval_secs": cfg_snap.telemetry.history_interval_secs,
        "live_interval_ms": cfg_snap.telemetry.live_interval_ms,
    }))
}

async fn api_pair(State(ctx): State<Ctx>, body: Bytes) -> Response {
    #[derive(Deserialize)]
    struct PairReq {
        pin: String,
    }
    let Ok(req) = serde_json::from_slice::<PairReq>(&body) else {
        return err_json(StatusCode::BAD_REQUEST, "Invalid JSON");
    };
    match ctx.auth.pair_with_pin(&req.pin) {
        PairResult::Ok(token) => ok_json(serde_json::json!({"ok": true, "token": token})),
        PairResult::InvalidPin => err_json(StatusCode::UNAUTHORIZED, "Invalid PIN"),
        PairResult::LockedOut { retry_after_secs } => json_response(
            StatusCode::TOO_MANY_REQUESTS,
            &serde_json::json!({
                "ok": false,
                "error": format!("Too many attempts. Retry in {retry_after_secs}s"),
                "retry_after_secs": retry_after_secs
            }),
        ),
    }
}

// ---------- authenticated API ----------

async fn api_auth_check(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    require_auth!(ctx, headers);
    ok_json(serde_json::json!({"ok": true}))
}

async fn api_snapshot(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    require_auth!(ctx, headers);
    blocking(move || {
        let cfg_snap = ctx.cfg.read().unwrap().clone();
        let telemetry = ctx.telemetry.sample(false);
        let history = ctx.telemetry.history();
        let energy_stats = ctx.telemetry.energy_stats(&cfg_snap.energy);
        let controls = read_controls_state(&cfg_snap);
        ok_json(serde_json::json!({
            "ok": true,
            "telemetry": telemetry,
            "history": history,
            "energy_stats": energy_stats,
            "controls": controls,
        }))
    })
    .await
}

async fn api_controls(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    require_auth!(ctx, headers);
    blocking(move || {
        let cfg_snap = ctx.cfg.read().unwrap().clone();
        let controls = read_controls_state(&cfg_snap);
        ok_json(serde_json::json!({"ok": true, "controls": controls}))
    })
    .await
}

async fn api_service_logs(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    require_auth!(ctx, headers);
    let query = query.unwrap_or_default();
    let unit = query_param(&query, "unit").unwrap_or_default();
    let lines = query_param(&query, "lines")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(80);
    blocking(move || {
        let cfg_snap = ctx.cfg.read().unwrap().clone();
        match read_service_logs(&cfg_snap, &unit, lines) {
            Ok(logs) => ok_json(serde_json::json!({"ok": true, "logs": logs})),
            Err(err) => err_json(StatusCode::BAD_REQUEST, format!("{err:#}")),
        }
    })
    .await
}

async fn api_updates(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    require_auth!(ctx, headers);
    let snap = ctx.updates.snapshot();
    ok_json(serde_json::json!({"ok": true, "updates": snap}))
}

async fn api_updates_check(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    require_auth!(ctx, headers);
    let started = ctx.updates.trigger_check();
    let snap = ctx.updates.snapshot();
    ok_json(serde_json::json!({"ok": true, "started": started, "updates": snap}))
}

async fn api_energy_config(State(ctx): State<Ctx>, headers: HeaderMap, body: Bytes) -> Response {
    require_auth!(ctx, headers);
    #[derive(Deserialize)]
    struct EnergyReq {
        kwh_price_brl: f32,
        base_overhead_w: Option<f32>,
        psu_efficiency: Option<f32>,
    }
    let Ok(req) = serde_json::from_slice::<EnergyReq>(&body) else {
        return err_json(StatusCode::BAD_REQUEST, "Invalid JSON");
    };
    blocking(move || {
        let energy_cfg = {
            let mut cfg_w = ctx.cfg.write().unwrap();
            cfg_w.energy.kwh_price_brl = req.kwh_price_brl.clamp(0.05, 20.0);
            if let Some(ov) = req.base_overhead_w {
                cfg_w.energy.base_overhead_w = ov.clamp(0.0, 50.0);
            }
            if let Some(eff) = req.psu_efficiency {
                cfg_w.energy.psu_efficiency = eff.clamp(0.5, 1.0);
            }
            let _ = cfg_w.save(ctx.config_path.as_deref());
            cfg_w.energy.clone()
        };
        let energy_stats = ctx.telemetry.energy_stats(&energy_cfg);
        ok_json(serde_json::json!({
            "ok": true,
            "message": "Energy settings saved",
            "energy_stats": energy_stats
        }))
    })
    .await
}

async fn api_wifi_scan(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    require_auth!(ctx, headers);
    blocking(|| match scan_wifi_networks() {
        Ok(networks) => ok_json(serde_json::json!({"ok": true, "networks": networks})),
        Err(err) => err_json(StatusCode::INTERNAL_SERVER_ERROR, format!("{err:#}")),
    })
    .await
}

async fn api_apps(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    require_auth!(ctx, headers);
    blocking(|| {
        let apps = list_open_apps();
        ok_json(serde_json::json!({"ok": true, "apps": apps}))
    })
    .await
}

async fn api_processes(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    require_auth!(ctx, headers);
    let sort = query_param(&query.unwrap_or_default(), "sort").unwrap_or_else(|| "cpu".to_string());
    blocking(move || {
        let list = ctx.procs.top_processes(&sort, 18);
        ok_json(serde_json::json!({"ok": true, "processes": list}))
    })
    .await
}

async fn api_action(State(ctx): State<Ctx>, headers: HeaderMap, body: Bytes) -> Response {
    require_auth!(ctx, headers);
    let Ok(act) = serde_json::from_slice::<ControlAction>(&body) else {
        return err_json(StatusCode::BAD_REQUEST, "Invalid action payload");
    };
    blocking(move || {
        let cfg_snap = ctx.cfg.read().unwrap().clone();
        match execute_action(&cfg_snap, act) {
            Ok(msg) => {
                let controls = read_controls_state(&cfg_snap);
                ok_json(serde_json::json!({"ok": true, "message": msg, "controls": controls}))
            }
            Err(err) => err_json(StatusCode::BAD_REQUEST, format!("{err:#}")),
        }
    })
    .await
}

// ---------- WebSocket ----------

async fn ws_handler(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    let is_upgrade = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    if !is_upgrade {
        // Plain GET /ws (no upgrade) was never a route: legacy 404 text/plain.
        return bytes_response(StatusCode::NOT_FOUND, "text/plain", "Not Found", false);
    }

    let require_pin = ctx.cfg.read().unwrap().server.require_pin;
    let query_token = query_param(&query.unwrap_or_default(), "token");
    let authed = !require_pin
        || bearer_token(&headers)
            .or(query_token)
            .is_some_and(|t| ctx.auth.verify_token(&t));
    if !authed {
        return unauthorized();
    }

    match ws {
        Ok(upgrade) => upgrade.on_upgrade(move |socket| handle_websocket(socket, ctx)),
        Err(rej) => rej.into_response(),
    }
}

async fn send_json(ws: &mut WebSocket, val: serde_json::Value) -> bool {
    ws.send(Message::Text(val.to_string().into())).await.is_ok()
}

async fn handle_websocket(mut ws: WebSocket, ctx: Ctx) {
    ctx.active_ws.fetch_add(1, Ordering::SeqCst);
    let interval = Duration::from_millis(ctx.cfg.read().unwrap().telemetry.live_interval_ms);

    // Send initial burst with history + energy stats + controls right away
    let ctx_c = Arc::clone(&ctx);
    let init_msg = blocking(move || {
        let cfg_snap = ctx_c.cfg.read().unwrap().clone();
        let telemetry = ctx_c.telemetry.latest();
        let history = ctx_c.telemetry.history();
        let energy_stats = ctx_c.telemetry.energy_stats(&cfg_snap.energy);
        let controls = read_controls_state(&cfg_snap);
        serde_json::json!({
            "type": "init",
            "telemetry": telemetry,
            "history": history,
            "energy_stats": energy_stats,
            "controls": controls,
        })
    })
    .await;

    if send_json(&mut ws, init_msg).await {
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Periodic wake-up so shutdown (running=false) is observed promptly.
        let mut watchdog = tokio::time::interval(Duration::from_millis(250));

        while ctx.running.load(Ordering::Relaxed) {
            tokio::select! {
                _ = ticker.tick() => {
                    let ctx_c = Arc::clone(&ctx);
                    let msg = blocking(move || {
                        let energy_cfg = ctx_c.cfg.read().unwrap().energy.clone();
                        let snap = ctx_c.telemetry.sample(false);
                        let energy_stats = ctx_c.telemetry.energy_stats(&energy_cfg);
                        serde_json::json!({
                            "type": "telemetry",
                            "telemetry": snap,
                            "energy_stats": energy_stats,
                        })
                    })
                    .await;
                    if !send_json(&mut ws, msg).await {
                        break;
                    }
                }
                _ = watchdog.tick() => {}
                incoming = ws.recv() => match incoming {
                    // Pings are answered automatically by the WebSocket layer.
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(Message::Text(txt))) => {
                        if txt.contains("refresh_controls") {
                            let ctx_c = Arc::clone(&ctx);
                            let resp = blocking(move || {
                                let cfg_snap = ctx_c.cfg.read().unwrap().clone();
                                let controls = read_controls_state(&cfg_snap);
                                serde_json::json!({
                                    "type": "controls",
                                    "controls": controls,
                                })
                            })
                            .await;
                            if !send_json(&mut ws, resp).await {
                                break;
                            }
                        }
                    }
                    Some(Ok(_)) => {}
                },
            }
        }
    }

    ctx.active_ws.fetch_sub(1, Ordering::SeqCst);
}
