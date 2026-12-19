use crate::auth::{AuthManager, PairResult};
use crate::config::Config;
use crate::controls::{
    execute_action, list_open_apps, read_controls_state, read_service_logs, scan_wifi_networks,
    ControlAction, ProcessSampler, UpdatesCache,
};
use crate::telemetry::TelemetryStore;
use crate::tls::{detect_lan_ip, load_or_generate_tls_config, local_hostname};
use anyhow::{Context, Result};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};
use tungstenite::Message;

const INDEX_HTML: &str = include_str!("../web/index.html");
const MANIFEST_JSON: &str = include_str!("../web/manifest.json");
const ICON_SVG: &str = include_str!("../web/icon.svg");

struct PeekableStream<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S: Read> PeekableStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            prefix: Vec::new(),
            pos: 0,
        }
    }

    fn read_http_request(&mut self) -> io::Result<Vec<u8>> {
        let mut buf = [0u8; 2048];
        let mut header_end = None;
        let mut content_length: usize = 0;

        while self.prefix.len() < 65536 {
            if let Some(end) = header_end {
                if self.prefix.len() >= end + content_length {
                    break;
                }
            }
            let n = match self.inner.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    if !self.prefix.is_empty() {
                        break;
                    }
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            self.prefix.extend_from_slice(&buf[..n]);
            if header_end.is_none() {
                if let Some(idx) = self.prefix.windows(4).position(|w| w == b"\r\n\r\n") {
                    let end = idx + 4;
                    header_end = Some(end);
                    let hdr_str = String::from_utf8_lossy(&self.prefix[..end]);
                    for line in hdr_str.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse::<usize>().unwrap_or(0).min(32768);
                            }
                        }
                    }
                    if self.prefix.len() >= end + content_length {
                        break;
                    }
                }
            }
        }
        Ok(self.prefix.clone())
    }
}

impl<S: Read> Read for PeekableStream<S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let n = avail.len().min(out.len());
            out[..n].copy_from_slice(&avail[..n]);
            self.pos += n;
            return Ok(n);
        }
        self.inner.read(out)
    }
}

impl<S: Write> Write for PeekableStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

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

pub struct ServerHandle {
    running: Arc<AtomicBool>,
    tls: bool,
    port: u16,
    thread: Option<JoinHandle<()>>,
}

impl ServerHandle {
    pub fn start(ctx: Arc<ServerContext>) -> Result<Self> {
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
            .with_context(|| format!("Failed to bind UziMonitor server on {addr}"))?;
        listener.set_nonblocking(true)?;

        let running = Arc::clone(&ctx.running);
        let scheme = if tls { "https" } else { "http" };
        let lan_ip = detect_lan_ip().unwrap_or_else(|| "127.0.0.1".to_string());

        info!(
            "UziMonitor listening on {scheme}://{lan_ip}:{port} (TLS={tls}, PIN={require_pin})"
        );

        let thread = thread::Builder::new()
            .name("uzimonitor-http".to_string())
            .spawn(move || {
                run_accept_loop(listener, tls_cfg, ctx);
            })?;

        Ok(Self {
            running,
            tls,
            port,
            thread: Some(thread),
        })
    }

    pub fn url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        let ip = detect_lan_ip().unwrap_or_else(|| "127.0.0.1".to_string());
        format!("{scheme}://{ip}:{}", self.port)
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_accept_loop(
    listener: TcpListener,
    tls_cfg: Option<Arc<ServerConfig>>,
    ctx: Arc<ServerContext>,
) {
    while ctx.running.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_nodelay(true);

                let ctx_c = Arc::clone(&ctx);
                let tls_c = tls_cfg.clone();
                let _ = thread::Builder::new()
                    .name("uzimonitor-conn".to_string())
                    .spawn(move || {
                        if let Some(scfg) = tls_c {
                            // Peek first byte: TLS ClientHello always starts with 0x16.
                            // If a browser hits plain http://host:port, redirect it cleanly to https://!
                            let mut first = [0u8; 1];
                            match stream.peek(&mut first) {
                                Ok(1) if first[0] != 0x16 => {
                                    let port = ctx_c.cfg.read().unwrap().server.port;
                                    redirect_http_to_https(stream, port);
                                    return;
                                }
                                Ok(0) | Err(_) => return,
                                _ => {}
                            }
                            match ServerConnection::new(scfg) {
                                Ok(conn) => {
                                    let tls_stream = StreamOwned::new(conn, stream);
                                    handle_connection(tls_stream, ctx_c, true);
                                }
                                Err(err) => debug!("TLS init error from {peer}: {err}"),
                            }
                        } else {
                            handle_connection(stream, ctx_c, false);
                        }
                    });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(60));
            }
            Err(e) => {
                warn!("Accept error: {e}");
                thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

fn redirect_http_to_https(mut stream: TcpStream, port: u16) {
    let mut buf = [0u8; 2048];
    let n = stream.read(&mut buf).unwrap_or(0);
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
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

trait StreamTimeout {
    fn set_ws_timeout(&mut self, dur: Option<Duration>);
}

impl StreamTimeout for TcpStream {
    fn set_ws_timeout(&mut self, dur: Option<Duration>) {
        let _ = self.set_read_timeout(dur);
    }
}

impl StreamTimeout for StreamOwned<ServerConnection, TcpStream> {
    fn set_ws_timeout(&mut self, dur: Option<Duration>) {
        let _ = self.get_mut().set_read_timeout(dur);
    }
}

impl<S: StreamTimeout> StreamTimeout for PeekableStream<S> {
    fn set_ws_timeout(&mut self, dur: Option<Duration>) {
        self.inner.set_ws_timeout(dur);
    }
}

fn handle_connection<S: Read + Write + StreamTimeout>(
    stream: S,
    ctx: Arc<ServerContext>,
    _is_tls: bool,
) {
    let mut peek = PeekableStream::new(stream);
    let raw = match peek.read_http_request() {
        Ok(b) if !b.is_empty() => b,
        _ => return,
    };

    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4) else {
        return;
    };
    let hdr_text = String::from_utf8_lossy(&raw[..hdr_end]);
    let body = &raw[hdr_end..];

    let mut lines = hdr_text.lines();
    let Some(req_line) = lines.next() else {
        return;
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let full_target = parts.next().unwrap_or("/");
    let (path, query) = full_target.split_once('?').unwrap_or((full_target, ""));

    let mut upgrade_ws = false;
    let mut bearer_token: Option<String> = None;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("upgrade") && v.trim().eq_ignore_ascii_case("websocket") {
                upgrade_ws = true;
            } else if k.eq_ignore_ascii_case("authorization") {
                if let Some(tok) = v.trim().strip_prefix("Bearer ") {
                    bearer_token = Some(tok.trim().to_string());
                }
            }
        }
    }

    let require_pin = ctx.cfg.read().unwrap().server.require_pin;

    if upgrade_ws && path == "/ws" {
        let query_token = query_param(query, "token");
        let authed = !require_pin
            || bearer_token
                .as_deref()
                .or(query_token.as_deref())
                .is_some_and(|t| ctx.auth.verify_token(t));
        if !authed {
            let _ = write_json(&mut peek, 401, "Unauthorized", &serde_json::json!({"ok": false, "error": "Unauthorized"}));
            return;
        }
        handle_websocket(peek, ctx);
        return;
    }

    // Static embedded PWA assets
    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            let _ = write_bytes(&mut peek, 200, "OK", "text/html; charset=utf-8", INDEX_HTML.as_bytes(), false);
            return;
        }
        ("GET", "/manifest.json") => {
            let _ = write_bytes(&mut peek, 200, "OK", "application/manifest+json", MANIFEST_JSON.as_bytes(), false);
            return;
        }
        ("GET", "/icon.svg") => {
            let _ = write_bytes(&mut peek, 200, "OK", "image/svg+xml", ICON_SVG.as_bytes(), true);
            return;
        }
        ("GET", "/api/info") => {
            let cfg_snap = ctx.cfg.read().unwrap().clone();
            let payload = serde_json::json!({
                "name": "UziMonitor",
                "version": env!("CARGO_PKG_VERSION"),
                "hostname": local_hostname(),
                "require_pin": cfg_snap.server.require_pin,
                "history_interval_secs": cfg_snap.telemetry.history_interval_secs,
                "live_interval_ms": cfg_snap.telemetry.live_interval_ms,
            });
            let _ = write_json(&mut peek, 200, "OK", &payload);
            return;
        }
        ("POST", "/api/pair") => {
            #[derive(Deserialize)]
            struct PairReq {
                pin: String,
            }
            let Ok(req) = serde_json::from_slice::<PairReq>(body) else {
                let _ = write_json(&mut peek, 400, "Bad Request", &serde_json::json!({"ok": false, "error": "Invalid JSON"}));
                return;
            };
            match ctx.auth.pair_with_pin(&req.pin) {
                PairResult::Ok(token) => {
                    let _ = write_json(&mut peek, 200, "OK", &serde_json::json!({"ok": true, "token": token}));
                }
                PairResult::InvalidPin => {
                    let _ = write_json(&mut peek, 401, "Unauthorized", &serde_json::json!({"ok": false, "error": "Invalid PIN"}));
                }
                PairResult::LockedOut { retry_after_secs } => {
                    let _ = write_json(&mut peek, 429, "Too Many Requests", &serde_json::json!({
                        "ok": false,
                        "error": format!("Too many attempts. Retry in {retry_after_secs}s"),
                        "retry_after_secs": retry_after_secs
                    }));
                }
            }
            return;
        }
        _ => {}
    }

    // All remaining /api/* endpoints require authentication
    if path.starts_with("/api/") {
        let authed = !require_pin
            || bearer_token
                .as_deref()
                .is_some_and(|t| ctx.auth.verify_token(t));
        if !authed {
            let _ = write_json(&mut peek, 401, "Unauthorized", &serde_json::json!({"ok": false, "error": "Unauthorized"}));
            return;
        }

        match (method, path) {
            ("GET", "/api/auth/check") => {
                let _ = write_json(&mut peek, 200, "OK", &serde_json::json!({"ok": true}));
            }
            ("GET", "/api/snapshot") => {
                let cfg_snap = ctx.cfg.read().unwrap().clone();
                let telemetry = ctx.telemetry.sample(false);
                let history = ctx.telemetry.history();
                let energy_stats = ctx.telemetry.energy_stats(&cfg_snap.energy);
                let controls = read_controls_state(&cfg_snap);
                let _ = write_json(
                    &mut peek,
                    200,
                    "OK",
                    &serde_json::json!({
                        "ok": true,
                        "telemetry": telemetry,
                        "history": history,
                        "energy_stats": energy_stats,
                        "controls": controls,
                    }),
                );
            }
            ("GET", "/api/controls") => {
                let cfg_snap = ctx.cfg.read().unwrap().clone();
                let controls = read_controls_state(&cfg_snap);
                let _ = write_json(&mut peek, 200, "OK", &serde_json::json!({"ok": true, "controls": controls}));
            }
            ("GET", "/api/service/logs") => {
                let cfg_snap = ctx.cfg.read().unwrap().clone();
                let unit = query_param(query, "unit").unwrap_or_default();
                let lines = query_param(query, "lines")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(80);
                match read_service_logs(&cfg_snap, &unit, lines) {
                    Ok(logs) => {
                        let _ = write_json(&mut peek, 200, "OK", &serde_json::json!({"ok": true, "logs": logs}));
                    }
                    Err(err) => {
                        let _ = write_json(&mut peek, 400, "Bad Request", &serde_json::json!({"ok": false, "error": format!("{err:#}")}));
                    }
                }
            }
            ("GET", "/api/updates") => {
                let snap = ctx.updates.snapshot();
                let _ = write_json(&mut peek, 200, "OK", &serde_json::json!({"ok": true, "updates": snap}));
            }
            ("POST", "/api/updates/check") => {
                let started = ctx.updates.trigger_check();
                let snap = ctx.updates.snapshot();
                let _ = write_json(
                    &mut peek,
                    200,
                    "OK",
                    &serde_json::json!({"ok": true, "started": started, "updates": snap}),
                );
            }
            ("POST", "/api/energy/config") => {
                #[derive(Deserialize)]
                struct EnergyReq {
                    kwh_price_brl: f32,
                    base_overhead_w: Option<f32>,
                    psu_efficiency: Option<f32>,
                }
                let Ok(req) = serde_json::from_slice::<EnergyReq>(body) else {
                    let _ = write_json(&mut peek, 400, "Bad Request", &serde_json::json!({"ok": false, "error": "Invalid JSON"}));
                    return;
                };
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
                let _ = write_json(
                    &mut peek,
                    200,
                    "OK",
                    &serde_json::json!({"ok": true, "message": "Energy settings saved", "energy_stats": energy_stats}),
                );
            }
            ("GET", "/api/wifi/scan") => match scan_wifi_networks() {
                Ok(networks) => {
                    let _ = write_json(&mut peek, 200, "OK", &serde_json::json!({"ok": true, "networks": networks}));
                }
                Err(err) => {
                    let _ = write_json(&mut peek, 500, "Internal Server Error", &serde_json::json!({"ok": false, "error": format!("{err:#}")}));
                }
            },
            ("GET", "/api/apps") => {
                let apps = list_open_apps();
                let _ = write_json(&mut peek, 200, "OK", &serde_json::json!({"ok": true, "apps": apps}));
            }
            ("GET", "/api/processes") => {
                let sort = query_param(query, "sort").unwrap_or_else(|| "cpu".to_string());
                let list = ctx.procs.top_processes(&sort, 18);
                let _ = write_json(&mut peek, 200, "OK", &serde_json::json!({"ok": true, "processes": list}));
            }
            ("POST", "/api/action") => {
                let Ok(act) = serde_json::from_slice::<ControlAction>(body) else {
                    let _ = write_json(&mut peek, 400, "Bad Request", &serde_json::json!({"ok": false, "error": "Invalid action payload"}));
                    return;
                };
                let cfg_snap = ctx.cfg.read().unwrap().clone();
                match execute_action(&cfg_snap, act) {
                    Ok(msg) => {
                        let controls = read_controls_state(&cfg_snap);
                        let _ = write_json(
                            &mut peek,
                            200,
                            "OK",
                            &serde_json::json!({"ok": true, "message": msg, "controls": controls}),
                        );
                    }
                    Err(err) => {
                        let _ = write_json(
                            &mut peek,
                            400,
                            "Bad Request",
                            &serde_json::json!({"ok": false, "error": format!("{err:#}")}),
                        );
                    }
                }
            }
            _ => {
                let _ = write_json(&mut peek, 404, "Not Found", &serde_json::json!({"ok": false, "error": "Not found"}));
            }
        }
        return;
    }

    let _ = write_bytes(&mut peek, 404, "Not Found", "text/plain", b"Not Found", false);
}

fn handle_websocket<S: Read + Write + StreamTimeout>(
    mut stream: PeekableStream<S>,
    ctx: Arc<ServerContext>,
) {
    stream.set_ws_timeout(Some(Duration::from_millis(250)));
    let Ok(mut ws) = tungstenite::accept(stream) else {
        return;
    };

    ctx.active_ws.fetch_add(1, Ordering::SeqCst);
    let interval = Duration::from_millis(ctx.cfg.read().unwrap().telemetry.live_interval_ms);
    let mut last_push: Instant;

    // Send initial burst with history + energy stats + controls right away
    {
        let cfg_snap = ctx.cfg.read().unwrap().clone();
        let telemetry = ctx.telemetry.latest();
        let history = ctx.telemetry.history();
        let energy_stats = ctx.telemetry.energy_stats(&cfg_snap.energy);
        let controls = read_controls_state(&cfg_snap);
        let init_msg = serde_json::json!({
            "type": "init",
            "telemetry": telemetry,
            "history": history,
            "energy_stats": energy_stats,
            "controls": controls,
        });
        if ws.send(Message::Text(init_msg.to_string())).is_err() {
            ctx.active_ws.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        last_push = Instant::now();
    }

    while ctx.running.load(Ordering::Relaxed) {
        if last_push.elapsed() >= interval {
            let energy_cfg = ctx.cfg.read().unwrap().energy.clone();
            let snap = ctx.telemetry.sample(false);
            let energy_stats = ctx.telemetry.energy_stats(&energy_cfg);
            let msg = serde_json::json!({
                "type": "telemetry",
                "telemetry": snap,
                "energy_stats": energy_stats,
            });
            if ws.send(Message::Text(msg.to_string())).is_err() {
                break;
            }
            last_push = Instant::now();
        }

        match ws.read() {
            Ok(Message::Ping(p)) => {
                if ws.send(Message::Pong(p)).is_err() {
                    break;
                }
            }
            Ok(Message::Close(_)) => break,
            Ok(Message::Text(txt)) => {
                if txt.contains("refresh_controls") {
                    let cfg_snap = ctx.cfg.read().unwrap().clone();
                    let controls = read_controls_state(&cfg_snap);
                    let resp = serde_json::json!({
                        "type": "controls",
                        "controls": controls,
                    });
                    if ws.send(Message::Text(resp.to_string())).is_err() {
                        break;
                    }
                }
            }
            Ok(_) => {}
            Err(tungstenite::Error::Io(ref e))
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }
    }

    ctx.active_ws.fetch_sub(1, Ordering::SeqCst);
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn write_json<W: Write, T: Serialize>(w: &mut W, code: u16, reason: &str, val: &T) -> io::Result<()> {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    write_bytes(w, code, reason, "application/json; charset=utf-8", &body, false)
}

fn write_bytes<W: Write>(
    w: &mut W,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    cacheable: bool,
) -> io::Result<()> {
    let cache_hdr = if cacheable {
        "public, max-age=3600"
    } else {
        "no-store"
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: {cache_hdr}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    w.write_all(head.as_bytes())?;
    w.write_all(body)?;
    w.flush()
}
