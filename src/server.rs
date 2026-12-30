//! Lightweight async HTTP/1.1 (+ optional self-signed TLS) server for both the local-only Host
//! dashboard and the LAN Browser Client. Zero external web frameworks; runs fully on `tokio`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::fs;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;

use crate::discovery::{DiscoveredDevice, Discovery};
use crate::look::{self, Look};
use crate::sandbox;
use crate::security::{self, AuthState};
use crate::settings::{self, AccessMode, Permission, Settings, SharedFolder};

const HOST_UI_HTML: &str = include_str!("host_ui.html");
const WEB_UI_HTML: &str = include_str!("web_ui.html");
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_JSON_BODY: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct IncomingItem {
    pub id: u64,
    pub from: String,
    pub item: String,
    pub size: u64,
    pub is_note: bool,
    pub note_text: Option<String>,
    pub staging_path: Option<PathBuf>,
    pub final_name: String,
    pub status: String, // "pending" | "saved" | "declined"
}

pub struct AppState {
    pub settings: Settings,
    pub look: Look,
    pub theme_override: Option<String>,
    pub host_secret: String,
    pub host_port: u16,
    pub lan_ip: String,
    pub lan_running: bool,
    pub lan_token: String,
    pub pin: String,
    pub expire_at: Option<Instant>,
    pub lan_shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    pub auth: AuthState,
    pub incoming: Vec<IncomingItem>,
    pub next_incoming_id: u64,
    pub discovery: Option<Discovery>,
}

impl AppState {
    pub fn share_url(&self) -> String {
        let scheme = if self.settings.https { "https" } else { "http" };
        format!("{scheme}://{}:{}/s/{}", self.lan_ip, self.settings.port, self.lan_token)
    }

    pub fn remaining_seconds(&self) -> Option<u64> {
        self.expire_at.map(|t| t.saturating_duration_since(Instant::now()).as_secs())
    }

    pub fn nearby_devices(&self) -> Vec<DiscoveredDevice> {
        self.discovery.as_ref().map(|d| d.snapshot()).unwrap_or_default()
    }
}

pub type SharedState = Arc<Mutex<AppState>>;

fn build_self_signed_tls(ip: &str) -> Result<TlsAcceptor, String> {
    let mut san = vec!["localhost".to_string()];
    if !ip.is_empty() && ip != "localhost" {
        san.push(ip.to_string());
    }
    let cert = rcgen::generate_simple_self_signed(san).map_err(|e| e.to_string())?;
    let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
    );
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| e.to_string())?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

pub async fn start_host_server(state: SharedState) -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    {
        let mut st = state.lock().await;
        st.host_port = port;
    }
    let st_loop = state.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else { break };
            let st_c = st_loop.clone();
            tokio::spawn(async move {
                let _ = handle_host_conn(stream, peer.ip(), st_c).await;
            });
        }
    });
    Ok(port)
}

pub async fn start_lan_server(state: SharedState) -> Result<(), String> {
    let (port, use_https, lan_ip, dev_name, discoverable, expire_min) = {
        let mut st = state.lock().await;
        if st.lan_running {
            return Ok(());
        }
        st.lan_ip = security::local_lan_ip();
        (
            st.settings.port,
            st.settings.https,
            st.lan_ip.clone(),
            st.settings.device_name.clone(),
            st.settings.discoverable_mdns,
            st.settings.expire_minutes,
        )
    };

    let addr = format!("0.0.0.0:{port}");
    let listener = TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("Could not listen on port {port}: {e}"))?;

    let tls = if use_https { Some(build_self_signed_tls(&lan_ip)?) } else { None };
    let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();

    {
        let mut st = state.lock().await;
        st.lan_running = true;
        st.lan_shutdown = Some(tx);
        st.expire_at = (expire_min > 0).then(|| Instant::now() + Duration::from_secs(expire_min as u64 * 60));
        st.discovery = Some(Discovery::start(&dev_name, &lan_ip, port, discoverable));
    }

    let st_loop = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        loop {
            tokio::select! {
                _ = &mut rx => break,
                _ = tick.tick() => {
                    let expired = {
                        let st = st_loop.lock().await;
                        st.expire_at.is_some_and(|t| Instant::now() >= t)
                    };
                    if expired {
                        break;
                    }
                }
                res = listener.accept() => {
                    let Ok((stream, peer)) = res else { break };
                    let st_c = st_loop.clone();
                    let tls_c = tls.clone();
                    tokio::spawn(async move {
                        if let Some(acceptor) = tls_c {
                            if let Ok(tls_stream) = acceptor.accept(stream).await {
                                let _ = handle_lan_conn(tls_stream, peer.ip(), st_c).await;
                            }
                        } else {
                            let _ = handle_lan_conn(stream, peer.ip(), st_c).await;
                        }
                    });
                }
            }
        }
        let mut st = st_loop.lock().await;
        st.lan_running = false;
        st.lan_shutdown = None;
        st.expire_at = None;
        st.discovery = None;
        st.auth.revoke_all();
    });

    Ok(())
}

pub async fn stop_lan_server(state: SharedState) {
    let tx = {
        let mut st = state.lock().await;
        st.lan_running = false;
        st.expire_at = None;
        st.discovery = None;
        st.auth.revoke_all();
        st.lan_shutdown.take()
    };
    if let Some(sender) = tx {
        let _ = sender.send(());
    }
}

struct Request {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body_prefix: Vec<u8>,
    content_len: usize,
}

fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hex, 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let mut it = pair.splitn(2, '=');
        let k = pct_decode(it.next().unwrap_or(""));
        let v = pct_decode(it.next().unwrap_or(""));
        map.insert(k, v);
    }
    map
}

fn parse_cookies(hdr: Option<&String>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(raw) = hdr else { return map };
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

async fn read_request_head<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Request> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let head_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos;
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return None;
        }
    }
    let head_str = std::str::from_utf8(&buf[..head_end]).ok()?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let raw_target = parts.next()?;
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query(q)),
        None => (raw_target.to_string(), HashMap::new()),
    };
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let body_prefix = buf[head_end + 4..].to_vec();
    Some(Request { method, path, query, headers, body_prefix, content_len })
}

async fn read_full_body<S: AsyncRead + Unpin>(stream: &mut S, req: &mut Request, limit: usize) -> Result<Vec<u8>, &'static str> {
    if req.content_len > limit {
        return Err("body too large");
    }
    let mut data = std::mem::take(&mut req.body_prefix);
    if data.len() > limit {
        return Err("body too large");
    }
    let mut tmp = [0u8; 4096];
    while data.len() < req.content_len {
        let to_read = (req.content_len - data.len()).min(tmp.len());
        let n = stream.read(&mut tmp[..to_read]).await.map_err(|_| "read error")?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&tmp[..n]);
    }
    data.truncate(req.content_len);
    Ok(data)
}

async fn write_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        hdr.push_str(&format!("{k}: {v}\r\n"));
    }
    hdr.push_str("\r\n");
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

async fn write_json<S: AsyncWrite + Unpin>(stream: &mut S, status: u16, val: serde_json::Value) -> std::io::Result<()> {
    let body = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        _ => "Error",
    };
    write_response(stream, status, reason, "application/json; charset=utf-8", &[], &body).await
}

fn mime_for(name: &str) -> &'static str {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "txt" | "md" | "log" | "csv" | "rs" | "js" | "ts" | "py" | "toml" => "text/plain; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

fn is_text_ext(name: &str) -> bool {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "txt" | "md" | "log" | "csv" | "json" | "toml" | "yaml" | "yml" | "xml" | "ini" | "rs" | "js" | "ts" | "py" | "html" | "css" | "bat" | "ps1" | "sh"
    )
}

async fn handle_host_conn<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    ip: IpAddr,
    state: SharedState,
) -> std::io::Result<()> {
    let Some(mut req) = read_request_head(&mut stream).await else {
        return Ok(());
    };
    if !ip.is_loopback() {
        return write_json(&mut stream, 403, serde_json::json!({"error": "host only"})).await;
    }
    handle_host(&mut stream, &mut req, state).await
}

async fn handle_lan_conn<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    ip: IpAddr,
    state: SharedState,
) -> std::io::Result<()> {
    let Some(mut req) = read_request_head(&mut stream).await else {
        return Ok(());
    };
    let lan_only = state.lock().await.settings.lan_only;
    if lan_only && !security::is_private_lan_ip(ip) {
        return write_json(&mut stream, 403, serde_json::json!({"error": "LAN only"})).await;
    }
    handle_lan(&mut stream, &mut req, ip, state).await
}

async fn handle_host<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req: &mut Request,
    state: SharedState,
) -> std::io::Result<()> {
    let secret = state.lock().await.host_secret.clone();
    let prefix = format!("/host/{secret}");
    let Some(sub) = req.path.strip_prefix(&prefix) else {
        return write_response(stream, 404, "Not Found", "text/plain", &[], b"Not Found").await;
    };

    match (req.method.as_str(), sub) {
        ("GET", "") | ("GET", "/") => {
            write_response(stream, 200, "OK", "text/html; charset=utf-8", &[], HOST_UI_HTML.as_bytes()).await
        }
        ("GET", "/api/state") => {
            let mut st = state.lock().await;
            st.look = look::load(st.theme_override.as_deref());
            let url = st.share_url();
            let qr_target = if st.settings.require_pin {
                format!("{url}#pin={}", st.pin)
            } else {
                url.clone()
            };
            let qr = security::make_qr_svg(&qr_target);
            let payload = serde_json::json!({
                "running": st.lan_running,
                "url": url,
                "qr_svg": qr,
                "pin": st.pin,
                "remaining_seconds": st.remaining_seconds(),
                "settings": st.settings,
                "look": st.look,
                "nearby": st.nearby_devices(),
                "incoming": st.incoming,
            });
            write_json(stream, 200, payload).await
        }
        ("POST", "/api/server") => {
            let body = read_full_body(stream, req, MAX_JSON_BODY).await.unwrap_or_default();
            let start = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("start").and_then(|b| b.as_bool()))
                .unwrap_or(false);
            if start {
                match start_lan_server(state.clone()).await {
                    Ok(()) => write_json(stream, 200, serde_json::json!({"ok": true})).await,
                    Err(e) => write_json(stream, 400, serde_json::json!({"error": e})).await,
                }
            } else {
                stop_lan_server(state).await;
                write_json(stream, 200, serde_json::json!({"ok": true})).await
            }
        }
        ("POST", "/api/regen-pin") => {
            let mut st = state.lock().await;
            st.pin = security::random_pin_6();
            st.auth.revoke_all();
            write_json(stream, 200, serde_json::json!({"pin": st.pin})).await
        }
        ("POST", "/api/regen-token") => {
            let mut st = state.lock().await;
            st.lan_token = security::random_token_128();
            st.auth.revoke_all();
            write_json(stream, 200, serde_json::json!({"url": st.share_url()})).await
        }
        ("POST", "/api/settings") => {
            let Ok(body) = read_full_body(stream, req, MAX_JSON_BODY).await else {
                return write_json(stream, 413, serde_json::json!({"error": "too large"})).await;
            };
            let Ok(mut new_cfg) = serde_json::from_slice::<Settings>(&body) else {
                return write_json(stream, 400, serde_json::json!({"error": "invalid settings"})).await;
            };
            new_cfg.port = new_cfg.port.max(1024);
            let mut st = state.lock().await;
            let autostart_changed = st.settings.start_with_windows != new_cfg.start_with_windows;
            st.settings = new_cfg;
            settings::save(&st.settings);
            if autostart_changed {
                crate::autostart::sync_run_entry(st.settings.start_with_windows);
            }
            write_json(stream, 200, serde_json::json!({"ok": true})).await
        }
        ("POST", "/api/pick-folder") => {
            let picked = tokio::task::spawn_blocking(pick_folder_windows).await.ok().flatten();
            if let Some(folder) = picked {
                let name = folder
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("Shared Folder")
                    .to_string();
                let id = format!("s-{}", security::random_hex(4));
                let mut st = state.lock().await;
                st.settings.shares.push(SharedFolder {
                    id,
                    name,
                    path: folder,
                    perm: Permission::Write,
                });
                settings::save(&st.settings);
                write_json(stream, 200, serde_json::json!({"ok": true})).await
            } else {
                write_json(stream, 200, serde_json::json!({"ok": false, "cancelled": true})).await
            }
        }
        ("POST", "/api/shares/update") => {
            let Ok(body) = read_full_body(stream, req, MAX_JSON_BODY).await else {
                return write_json(stream, 400, serde_json::json!({"error": "bad body"})).await;
            };
            #[derive(Deserialize)]
            struct UpdateShare {
                id: String,
                perm: Option<Permission>,
                remove: Option<bool>,
            }
            let Ok(upd) = serde_json::from_slice::<UpdateShare>(&body) else {
                return write_json(stream, 400, serde_json::json!({"error": "invalid"})).await;
            };
            let mut st = state.lock().await;
            if upd.remove == Some(true) {
                st.settings.shares.retain(|s| s.id != upd.id);
            } else if let Some(p) = upd.perm
                && let Some(sh) = st.settings.shares.iter_mut().find(|s| s.id == upd.id)
            {
                sh.perm = p;
            }
            settings::save(&st.settings);
            write_json(stream, 200, serde_json::json!({"ok": true})).await
        }
        ("POST", "/api/incoming/decide") => {
            let Ok(body) = read_full_body(stream, req, MAX_JSON_BODY).await else {
                return write_json(stream, 400, serde_json::json!({"error": "bad body"})).await;
            };
            #[derive(Deserialize)]
            struct Decide {
                id: u64,
                accept: bool,
            }
            let Ok(dec) = serde_json::from_slice::<Decide>(&body) else {
                return write_json(stream, 400, serde_json::json!({"error": "invalid"})).await;
            };
            let mut st = state.lock().await;
            let inbox = st.settings.inbox_dir.clone();
            if let Some(item) = st.incoming.iter_mut().find(|i| i.id == dec.id && i.status == "pending") {
                if dec.accept {
                    if let Some(staging) = item.staging_path.take() {
                        let _ = std::fs::create_dir_all(&inbox);
                        let dest = sandbox::unique_path(&inbox.join(&item.final_name));
                        let _ = std::fs::rename(&staging, &dest);
                    }
                    item.status = "saved".into();
                } else {
                    if let Some(staging) = item.staging_path.take() {
                        let _ = std::fs::remove_file(staging);
                    }
                    item.status = "declined".into();
                }
            }
            write_json(stream, 200, serde_json::json!({"ok": true})).await
        }
        _ => write_json(stream, 404, serde_json::json!({"error": "not found"})).await,
    }
}

fn pick_folder_windows() -> Option<PathBuf> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoTaskMemFree, CoUninitialize,
    };
    use windows::Win32::UI::Shell::{
        FOS_FORCEFILESYSTEM, FOS_PICKFOLDERS, FileOpenDialog, IFileOpenDialog, SIGDN_FILESYSPATH,
    };
    use windows::core::w;

    unsafe {
        let init = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
        let res = (|| -> Option<PathBuf> {
            let dialog: IFileOpenDialog =
                CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
            let opts = dialog.GetOptions().ok()?;
            dialog.SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM).ok()?;
            dialog.SetTitle(w!("Select folder to share with RustyDrop")).ok()?;
            dialog.Show(None).ok()?;
            let item = dialog.GetResult().ok()?;
            let raw = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
            let text = raw.to_string().ok()?;
            CoTaskMemFree(Some(raw.as_ptr() as *const core::ffi::c_void));
            if text.is_empty() { None } else { Some(PathBuf::from(text)) }
        })();
        if init {
            CoUninitialize();
        }
        res
    }
}

fn check_auth_and_csrf(st: &AppState, req: &Request, require_csrf: bool) -> Result<(), (u16, &'static str)> {
    if !st.settings.require_pin {
        return Ok(());
    }
    let cookies = parse_cookies(req.headers.get("cookie"));
    let Some(sid) = cookies.get("rd_session") else {
        return Err((401, "authentication required"));
    };
    let Some(sess) = st.auth.get_session(sid) else {
        return Err((401, "session expired"));
    };
    if require_csrf {
        let provided = req.headers.get("x-csrf-token").map(String::as_str).unwrap_or("");
        if provided != sess.csrf {
            return Err((403, "invalid CSRF token"));
        }
    }
    Ok(())
}

async fn handle_lan<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req: &mut Request,
    ip: IpAddr,
    state: SharedState,
) -> std::io::Result<()> {
    let token = state.lock().await.lan_token.clone();
    let prefix = format!("/s/{token}");
    let Some(sub) = req.path.strip_prefix(&prefix) else {
        return write_response(stream, 404, "Not Found", "text/plain", &[], b"Not Found").await;
    };

    if req.method == "GET" && (sub.is_empty() || sub == "/") {
        return write_response(stream, 200, "OK", "text/html; charset=utf-8", &[], WEB_UI_HTML.as_bytes()).await;
    }

    if req.method == "POST" && sub == "/api/auth" {
        let Ok(body) = read_full_body(stream, req, MAX_JSON_BODY).await else {
            return write_json(stream, 400, serde_json::json!({"error": "invalid body"})).await;
        };
        let pin_in = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("pin").and_then(|s| s.as_str()).map(str::to_string))
            .unwrap_or_default();
        let mut st = state.lock().await;
        if st.auth.is_blocked(ip) {
            return write_json(stream, 429, serde_json::json!({"error": "Too many attempts. Blocked for 5 minutes."})).await;
        }
        if !st.settings.require_pin || security::pin_matches(&st.pin, &pin_in) {
            st.auth.clear_failures(ip);
            let (sid, csrf) = st.auth.create_session();
            let cookie = format!("rd_session={sid}; HttpOnly; SameSite=Strict; Path={prefix}");
            let body = serde_json::to_vec(&serde_json::json!({"ok": true, "csrf": csrf})).unwrap();
            return write_response(
                stream,
                200,
                "OK",
                "application/json; charset=utf-8",
                &[("Set-Cookie", cookie)],
                &body,
            )
            .await;
        }
        let left = st.auth.record_failure(ip);
        return write_json(
            stream,
            401,
            serde_json::json!({"error": format!("Wrong PIN. Attempts left: {left}"), "attempts_left": left}),
        )
        .await;
    }

    if req.method == "POST" && sub == "/api/logout" {
        let cookies = parse_cookies(req.headers.get("cookie"));
        if let Some(sid) = cookies.get("rd_session") {
            state.lock().await.auth.revoke_session(sid);
        }
        let clear = format!("rd_session=; HttpOnly; SameSite=Strict; Max-Age=0; Path={prefix}");
        return write_response(stream, 200, "OK", "application/json", &[("Set-Cookie", clear)], br#"{"ok":true}"#).await;
    }

    if req.method == "GET" && sub == "/api/info" {
        let st = state.lock().await;
        let unlocked = !st.settings.require_pin
            || parse_cookies(req.headers.get("cookie"))
                .get("rd_session")
                .is_some_and(|sid| st.auth.get_session(sid).is_some());
        let csrf = if unlocked {
            parse_cookies(req.headers.get("cookie"))
                .get("rd_session")
                .and_then(|sid| st.auth.get_session(sid))
                .map(|s| s.csrf.clone())
                .unwrap_or_default()
        } else {
            String::new()
        };
        let shares: Vec<serde_json::Value> = if unlocked {
            st.settings
                .shares
                .iter()
                .map(|s| serde_json::json!({"id": s.id, "name": s.name, "perm": s.perm}))
                .collect()
        } else {
            Vec::new()
        };
        let payload = serde_json::json!({
            "device_name": st.settings.device_name,
            "require_pin": st.settings.require_pin,
            "unlocked": unlocked,
            "csrf": csrf,
            "access_mode": st.settings.access_mode,
            "max_upload_mb": st.settings.max_upload_mb,
            "allow_delete": st.settings.allow_delete,
            "render_pdf_images": st.settings.render_pdf_images,
            "shares": shares,
            "nearby": if unlocked { st.nearby_devices() } else { Vec::new() },
        });
        return write_json(stream, 200, payload).await;
    }

    // All remaining endpoints require valid session (+ CSRF on POST)
    let is_mutation = req.method == "POST";
    {
        let st = state.lock().await;
        if let Err((code, msg)) = check_auth_and_csrf(&st, req, is_mutation) {
            return write_json(stream, code, serde_json::json!({"error": msg})).await;
        }
    }

    match (req.method.as_str(), sub) {
        ("GET", "/api/list") => {
            let share_id = req.query.get("share").cloned().unwrap_or_default();
            let rel = req.query.get("path").cloned().unwrap_or_default();
            let (root, perm, allow_del) = {
                let st = state.lock().await;
                if st.settings.access_mode == AccessMode::Receive {
                    return write_json(stream, 403, serde_json::json!({"error": "receive-only mode"})).await;
                }
                let Some(sh) = st.settings.shares.iter().find(|s| s.id == share_id) else {
                    return write_json(stream, 404, serde_json::json!({"error": "share not found"})).await;
                };
                (sh.path.clone(), sh.perm, st.settings.allow_delete)
            };
            let Ok(dir) = sandbox::resolve_existing(&root, &rel) else {
                return write_json(stream, 403, serde_json::json!({"error": "invalid path"})).await;
            };
            let Ok(mut rd) = fs::read_dir(&dir).await else {
                return write_json(stream, 404, serde_json::json!({"error": "cannot read folder"})).await;
            };
            let mut items = Vec::new();
            while let Ok(Some(entry)) = rd.next_entry().await {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.ends_with(".ferrying") {
                    continue;
                }
                let Ok(meta) = entry.metadata().await else { continue };
                let is_dir = meta.is_dir();
                let child_rel = if rel.is_empty() { name.clone() } else { format!("{}/{name}", rel.trim_matches('/')) };
                items.push(serde_json::json!({
                    "name": name,
                    "path": child_rel,
                    "dir": is_dir,
                    "size": if is_dir { 0 } else { meta.len() },
                }));
            }
            items.sort_by(|a, b| {
                let da = a["dir"].as_bool().unwrap_or(false);
                let db = b["dir"].as_bool().unwrap_or(false);
                db.cmp(&da).then_with(|| {
                    a["name"].as_str().unwrap_or("").to_lowercase().cmp(&b["name"].as_str().unwrap_or("").to_lowercase())
                })
            });
            write_json(stream, 200, serde_json::json!({"perm": perm, "allow_delete": allow_del, "items": items})).await
        }
        ("GET", "/api/download") => {
            let share_id = req.query.get("share").cloned().unwrap_or_default();
            let rel = req.query.get("path").cloned().unwrap_or_default();
            let inline = req.query.get("inline").is_some_and(|v| v == "1");
            let root = {
                let st = state.lock().await;
                let Some(sh) = st.settings.shares.iter().find(|s| s.id == share_id) else {
                    return write_json(stream, 404, serde_json::json!({"error": "share not found"})).await;
                };
                sh.path.clone()
            };
            let Ok(target) = sandbox::resolve_existing(&root, &rel) else {
                return write_json(stream, 403, serde_json::json!({"error": "invalid path"})).await;
            };
            if !target.is_file() {
                return write_json(stream, 404, serde_json::json!({"error": "not a file"})).await;
            }
            let fname = target.file_name().and_then(|n| n.to_str()).unwrap_or("file");
            let Ok(bytes) = fs::read(&target).await else {
                return write_json(stream, 404, serde_json::json!({"error": "read failed"})).await;
            };
            let disp = if inline { "inline" } else { "attachment" };
            let ct = mime_for(fname);
            let total = bytes.len();

            // Support HTTP Range requests for video/audio streaming
            if let Some(range_hdr) = req.headers.get("range")
                && let Some(spec) = range_hdr.strip_prefix("bytes=")
                && let Some((s, e)) = spec.split_once('-')
                && let Ok(start) = s.parse::<usize>()
                && start < total
            {
                let end = e.parse::<usize>().ok().unwrap_or(total - 1).min(total - 1);
                let slice = &bytes[start..=end];
                let hdr = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Type: {ct}\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    slice.len()
                );
                stream.write_all(hdr.as_bytes()).await?;
                stream.write_all(slice).await?;
                return stream.flush().await;
            }

            let safe_disp = format!("{disp}; filename=\"{}\"", fname.replace('"', "_"));
            write_response(
                stream,
                200,
                "OK",
                ct,
                &[("Content-Disposition", safe_disp), ("Accept-Ranges", "bytes".into())],
                &bytes,
            )
            .await
        }
        ("GET", "/api/preview/info") => {
            let share_id = req.query.get("share").cloned().unwrap_or_default();
            let rel = req.query.get("path").cloned().unwrap_or_default();
            let (root, render_pdf) = {
                let st = state.lock().await;
                let Some(sh) = st.settings.shares.iter().find(|s| s.id == share_id) else {
                    return write_json(stream, 404, serde_json::json!({"error": "share not found"})).await;
                };
                (sh.path.clone(), st.settings.render_pdf_images)
            };
            let Ok(target) = sandbox::resolve_existing(&root, &rel) else {
                return write_json(stream, 403, serde_json::json!({"error": "invalid path"})).await;
            };
            let fname = target.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_string();
            let size = fs::metadata(&target).await.map(|m| m.len()).unwrap_or(0);
            let lower = fname.to_ascii_lowercase();
            let (kind, pages) = if lower.ends_with(".pdf") {
                let p = if render_pdf {
                    let t = target.clone();
                    tokio::task::spawn_blocking(move || crate::pdf::page_count(&t).unwrap_or(1))
                        .await
                        .unwrap_or(1)
                } else {
                    1
                };
                ("pdf", p)
            } else if lower.ends_with(".png") || lower.ends_with(".jpg") || lower.ends_with(".jpeg") || lower.ends_with(".webp") || lower.ends_with(".gif") {
                ("image", 1)
            } else if lower.ends_with(".mp4") || lower.ends_with(".webm") || lower.ends_with(".m4v") {
                ("video", 1)
            } else if lower.ends_with(".mp3") || lower.ends_with(".wav") || lower.ends_with(".ogg") {
                ("audio", 1)
            } else if is_text_ext(&fname) {
                ("text", 1)
            } else {
                ("other", 1)
            };
            write_json(
                stream,
                200,
                serde_json::json!({"name": fname, "size": size, "kind": kind, "pages": pages, "render_pdf_images": render_pdf}),
            )
            .await
        }
        ("GET", "/api/preview/pdf") => {
            let share_id = req.query.get("share").cloned().unwrap_or_default();
            let rel = req.query.get("path").cloned().unwrap_or_default();
            let page = req.query.get("page").and_then(|s| s.parse::<u32>().ok()).unwrap_or(1);
            let root = {
                let st = state.lock().await;
                if !st.settings.render_pdf_images {
                    return write_json(stream, 403, serde_json::json!({"error": "PDF rendering disabled"})).await;
                }
                let Some(sh) = st.settings.shares.iter().find(|s| s.id == share_id) else {
                    return write_json(stream, 404, serde_json::json!({"error": "share not found"})).await;
                };
                sh.path.clone()
            };
            let Ok(target) = sandbox::resolve_existing(&root, &rel) else {
                return write_json(stream, 403, serde_json::json!({"error": "invalid path"})).await;
            };
            let rendered = tokio::task::spawn_blocking(move || crate::pdf::render_page_png(&target, page, 1200)).await;
            match rendered {
                Ok(Ok((png, total))) => {
                    write_response(stream, 200, "OK", "image/png", &[("X-PDF-Pages", total.to_string())], &png).await
                }
                Ok(Err(e)) => write_json(stream, 500, serde_json::json!({"error": e})).await,
                Err(_) => write_json(stream, 500, serde_json::json!({"error": "render failed"})).await,
            }
        }
        ("GET", "/api/preview/text") => {
            let share_id = req.query.get("share").cloned().unwrap_or_default();
            let rel = req.query.get("path").cloned().unwrap_or_default();
            let root = {
                let st = state.lock().await;
                let Some(sh) = st.settings.shares.iter().find(|s| s.id == share_id) else {
                    return write_json(stream, 404, serde_json::json!({"error": "share not found"})).await;
                };
                sh.path.clone()
            };
            let Ok(target) = sandbox::resolve_existing(&root, &rel) else {
                return write_json(stream, 403, serde_json::json!({"error": "invalid path"})).await;
            };
            let Ok(mut f) = fs::File::open(&target).await else {
                return write_json(stream, 404, serde_json::json!({"error": "read failed"})).await;
            };
            let mut buf = vec![0u8; 512 * 1024];
            let n = f.read(&mut buf).await.unwrap_or(0);
            buf.truncate(n);
            write_response(stream, 200, "OK", "text/plain; charset=utf-8", &[], &buf).await
        }
        ("POST", "/api/upload") => {
            let share_id = req.query.get("share").cloned().unwrap_or_default();
            let rel = req.query.get("path").cloned().unwrap_or_default();
            let raw_name = req.query.get("name").cloned().unwrap_or_else(|| "upload.bin".into());
            let Some(clean_name) = sandbox::sanitize_name(&raw_name) else {
                return write_json(stream, 400, serde_json::json!({"error": "invalid file name"})).await;
            };
            let (max_bytes, ask_before, dest_root, is_drop) = {
                let st = state.lock().await;
                if st.settings.access_mode == AccessMode::Send {
                    return write_json(stream, 403, serde_json::json!({"error": "send-only mode"})).await;
                }
                let max_b = if st.settings.max_upload_mb == 0 {
                    u64::MAX
                } else {
                    st.settings.max_upload_mb * 1024 * 1024
                };
                if share_id == "__drop__" {
                    let _ = std::fs::create_dir_all(&st.settings.inbox_dir);
                    (max_b, st.settings.ask_before_save, st.settings.inbox_dir.clone(), true)
                } else {
                    let Some(sh) = st.settings.shares.iter().find(|s| s.id == share_id) else {
                        return write_json(stream, 404, serde_json::json!({"error": "share not found"})).await;
                    };
                    if sh.perm == Permission::Read {
                        return write_json(stream, 403, serde_json::json!({"error": "read-only share"})).await;
                    }
                    (max_b, false, sh.path.clone(), false)
                }
            };
            if (req.content_len as u64) > max_bytes {
                return write_json(stream, 413, serde_json::json!({"error": "file exceeds max upload size"})).await;
            }
            let target_dir = if is_drop {
                dest_root
            } else {
                match sandbox::resolve_existing(&dest_root, &rel) {
                    Ok(p) if p.is_dir() => p,
                    _ => return write_json(stream, 403, serde_json::json!({"error": "invalid target folder"})).await,
                }
            };
            let staging_path = target_dir.join(format!("{clean_name}.{}.ferrying", security::random_hex(4)));
            let Ok(mut file) = fs::File::create(&staging_path).await else {
                return write_json(stream, 500, serde_json::json!({"error": "cannot create file"})).await;
            };
            let mut hasher = blake3::Hasher::new();
            let mut written: u64 = 0;
            if !req.body_prefix.is_empty() {
                let slice = &req.body_prefix[..req.body_prefix.len().min(req.content_len)];
                let _ = file.write_all(slice).await;
                hasher.update(slice);
                written += slice.len() as u64;
            }
            let mut buf = vec![0u8; 64 * 1024];
            while written < req.content_len as u64 {
                let need = ((req.content_len as u64) - written).min(buf.len() as u64) as usize;
                let Ok(n) = stream.read(&mut buf[..need]).await else { break };
                if n == 0 {
                    break;
                }
                if written + n as u64 > max_bytes {
                    let _ = fs::remove_file(&staging_path).await;
                    return write_json(stream, 413, serde_json::json!({"error": "exceeded limit"})).await;
                }
                let _ = file.write_all(&buf[..n]).await;
                hasher.update(&buf[..n]);
                written += n as u64;
            }
            let _ = file.flush().await;
            drop(file);
            let hash = hasher.finalize().to_hex().to_string();

            if ask_before {
                let mut st = state.lock().await;
                let id = st.next_incoming_id;
                st.next_incoming_id += 1;
                st.incoming.insert(
                    0,
                    IncomingItem {
                        id,
                        from: format!("Browser ({ip})"),
                        item: clean_name.clone(),
                        size: written,
                        is_note: false,
                        note_text: None,
                        staging_path: Some(staging_path),
                        final_name: clean_name,
                        status: "pending".into(),
                    },
                );
                write_json(stream, 200, serde_json::json!({"ok": true, "pending": true, "blake3": hash})).await
            } else {
                let final_path = sandbox::unique_path(&target_dir.join(&clean_name));
                let _ = fs::rename(&staging_path, &final_path).await;
                if is_drop {
                    let mut st = state.lock().await;
                    let id = st.next_incoming_id;
                    st.next_incoming_id += 1;
                    st.incoming.insert(
                        0,
                        IncomingItem {
                            id,
                            from: format!("Browser ({ip})"),
                            item: clean_name.clone(),
                            size: written,
                            is_note: false,
                            note_text: None,
                            staging_path: None,
                            final_name: clean_name,
                            status: "saved".into(),
                        },
                    );
                }
                write_json(stream, 200, serde_json::json!({"ok": true, "pending": false, "blake3": hash})).await
            }
        }
        ("POST", "/api/mkdir") => {
            let Ok(body) = read_full_body(stream, req, MAX_JSON_BODY).await else {
                return write_json(stream, 400, serde_json::json!({"error": "bad body"})).await;
            };
            #[derive(Deserialize)]
            struct Mkdir { share: String, path: String, name: String }
            let Ok(m) = serde_json::from_slice::<Mkdir>(&body) else {
                return write_json(stream, 400, serde_json::json!({"error": "invalid"})).await;
            };
            let root = {
                let st = state.lock().await;
                let Some(sh) = st.settings.shares.iter().find(|s| s.id == m.share) else {
                    return write_json(stream, 404, serde_json::json!({"error": "share not found"})).await;
                };
                if sh.perm == Permission::Read {
                    return write_json(stream, 403, serde_json::json!({"error": "read-only share"})).await;
                }
                sh.path.clone()
            };
            let Ok(new_dir) = sandbox::resolve_new_child(&root, &m.path, &m.name) else {
                return write_json(stream, 403, serde_json::json!({"error": "invalid path"})).await;
            };
            match fs::create_dir(&new_dir).await {
                Ok(()) => write_json(stream, 200, serde_json::json!({"ok": true})).await,
                Err(e) => write_json(stream, 400, serde_json::json!({"error": e.to_string()})).await,
            }
        }
        ("POST", "/api/rename") => {
            let Ok(body) = read_full_body(stream, req, MAX_JSON_BODY).await else {
                return write_json(stream, 400, serde_json::json!({"error": "bad body"})).await;
            };
            #[derive(Deserialize)]
            struct Ren { share: String, path: String, new_name: String }
            let Ok(r) = serde_json::from_slice::<Ren>(&body) else {
                return write_json(stream, 400, serde_json::json!({"error": "invalid"})).await;
            };
            let root = {
                let st = state.lock().await;
                let Some(sh) = st.settings.shares.iter().find(|s| s.id == r.share) else {
                    return write_json(stream, 404, serde_json::json!({"error": "share not found"})).await;
                };
                if sh.perm != Permission::Full {
                    return write_json(stream, 403, serde_json::json!({"error": "full control required"})).await;
                }
                sh.path.clone()
            };
            let Ok(src) = sandbox::resolve_existing(&root, &r.path) else {
                return write_json(stream, 403, serde_json::json!({"error": "invalid path"})).await;
            };
            let Some(clean) = sandbox::sanitize_name(&r.new_name) else {
                return write_json(stream, 400, serde_json::json!({"error": "invalid name"})).await;
            };
            let Some(parent) = src.parent() else {
                return write_json(stream, 400, serde_json::json!({"error": "cannot rename root"})).await;
            };
            let dst = parent.join(clean);
            match fs::rename(&src, &dst).await {
                Ok(()) => write_json(stream, 200, serde_json::json!({"ok": true})).await,
                Err(e) => write_json(stream, 400, serde_json::json!({"error": e.to_string()})).await,
            }
        }
        ("POST", "/api/move") => {
            let Ok(body) = read_full_body(stream, req, MAX_JSON_BODY).await else {
                return write_json(stream, 400, serde_json::json!({"error": "bad body"})).await;
            };
            #[derive(Deserialize)]
            struct MoveReq { src_share: String, src_path: String, dst_share: String, dst_path: String }
            let Ok(m) = serde_json::from_slice::<MoveReq>(&body) else {
                return write_json(stream, 400, serde_json::json!({"error": "invalid"})).await;
            };
            let (src_root, dst_root) = {
                let st = state.lock().await;
                let (Some(s1), Some(s2)) = (
                    st.settings.shares.iter().find(|s| s.id == m.src_share),
                    st.settings.shares.iter().find(|s| s.id == m.dst_share),
                ) else {
                    return write_json(stream, 404, serde_json::json!({"error": "share not found"})).await;
                };
                if s1.perm != Permission::Full || s2.perm != Permission::Full {
                    return write_json(stream, 403, serde_json::json!({"error": "full control required"})).await;
                }
                (s1.path.clone(), s2.path.clone())
            };
            let (Ok(src), Ok(dst_dir)) = (
                sandbox::resolve_existing(&src_root, &m.src_path),
                sandbox::resolve_existing(&dst_root, &m.dst_path),
            ) else {
                return write_json(stream, 403, serde_json::json!({"error": "invalid path"})).await;
            };
            let Some(name) = src.file_name() else {
                return write_json(stream, 400, serde_json::json!({"error": "invalid source"})).await;
            };
            let dst = sandbox::unique_path(&dst_dir.join(name));
            match fs::rename(&src, &dst).await {
                Ok(()) => write_json(stream, 200, serde_json::json!({"ok": true})).await,
                Err(e) => write_json(stream, 400, serde_json::json!({"error": e.to_string()})).await,
            }
        }
        ("POST", "/api/delete") => {
            let Ok(body) = read_full_body(stream, req, MAX_JSON_BODY).await else {
                return write_json(stream, 400, serde_json::json!({"error": "bad body"})).await;
            };
            #[derive(Deserialize)]
            struct Del { share: String, path: String }
            let Ok(d) = serde_json::from_slice::<Del>(&body) else {
                return write_json(stream, 400, serde_json::json!({"error": "invalid"})).await;
            };
            let root = {
                let st = state.lock().await;
                if !st.settings.allow_delete {
                    return write_json(stream, 403, serde_json::json!({"error": "delete disabled on host"})).await;
                }
                let Some(sh) = st.settings.shares.iter().find(|s| s.id == d.share) else {
                    return write_json(stream, 404, serde_json::json!({"error": "share not found"})).await;
                };
                if sh.perm != Permission::Full {
                    return write_json(stream, 403, serde_json::json!({"error": "full control required"})).await;
                }
                sh.path.clone()
            };
            if d.path.trim().is_empty() {
                return write_json(stream, 403, serde_json::json!({"error": "cannot delete share root"})).await;
            }
            let Ok(target) = sandbox::resolve_existing(&root, &d.path) else {
                return write_json(stream, 403, serde_json::json!({"error": "invalid path"})).await;
            };
            let res = if target.is_dir() { fs::remove_dir_all(&target).await } else { fs::remove_file(&target).await };
            match res {
                Ok(()) => write_json(stream, 200, serde_json::json!({"ok": true})).await,
                Err(e) => write_json(stream, 400, serde_json::json!({"error": e.to_string()})).await,
            }
        }
        ("POST", "/api/note") => {
            let Ok(body) = read_full_body(stream, req, 64 * 1024).await else {
                return write_json(stream, 413, serde_json::json!({"error": "note too large"})).await;
            };
            let text = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("text").and_then(|s| s.as_str()).map(str::to_string))
                .unwrap_or_default();
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return write_json(stream, 400, serde_json::json!({"error": "empty note"})).await;
            }
            let mut st = state.lock().await;
            let id = st.next_incoming_id;
            st.next_incoming_id += 1;
            let short = if trimmed.len() > 48 { format!("{}…", &trimmed[..48]) } else { trimmed.to_string() };
            st.incoming.insert(
                0,
                IncomingItem {
                    id,
                    from: format!("Browser ({ip})"),
                    item: format!("Note: {short}"),
                    size: trimmed.len() as u64,
                    is_note: true,
                    note_text: Some(trimmed.to_string()),
                    staging_path: None,
                    final_name: String::new(),
                    status: "saved".into(),
                },
            );
            write_json(stream, 200, serde_json::json!({"ok": true})).await
        }
        _ => write_json(stream, 404, serde_json::json!({"error": "not found"})).await,
    }
}
