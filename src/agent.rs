//! Agent 接口：本机回环 HTTP 控制面 + stdio MCP 桥。
//!
//! 安全与协议约束：
//! - 仅监听 `127.0.0.1:<port>`，校验 `peer_addr().is_loopback()` 与 `Host` 头（必带且须为 `127.0.0.1`/`localhost`）；
//! - 拒绝 `Transfer-Encoding`（防 chunked POST 被误解析为空体 `{}` 把 `dry_run:true` 变真实清理）与重复 `Content-Length`；
//! - `Authorization: Bearer <token>` 常量时间比较，token 大小写统一小写、不进日志/status；
//! - 不再在 `agent.rs` 维护缩水 `LastClean`，`/v1/status` 直接保留 `policy::api_status()` 的完整 `last_clean`；
//! - 每个连接使用有界工作线程（上限 8 并发）+ 分块读取 + 总超时截止时间，防止慢客户端或长清理阻塞 `/v1/status`；
//! - MCP `call_tool` 按 `!(200..300).contains(&status) || !body_ok(&text)` 判定 `isError`，杜绝 200+`ok:false` 谎报成功。

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

pub(crate) const DEFAULT_PORT: u32 = 52427;
const DEFAULT_COOLDOWN_SEC: u64 = 10;
const MAX_BODY: usize = 64 * 1024;
const MAX_HEAD: usize = 16 * 1024;
const MAX_MCP_RESPONSE_BYTES: usize = 16 * MAX_BODY; // 1 MiB 封顶，防无 Content-Length 异常响应无限吃内存
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const MCP_HTTP_READ_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_CONCURRENT_CONNS: usize = 8;
const LOOPBACK_V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const MCP_PROTOCOL: &str = "2025-03-26";

// ===========================================================================
// 全局状态
// ===========================================================================

#[derive(Default)]
struct CleanGate {
    last_attempt: Option<Instant>,
}

struct Runtime {
    gate: Mutex<CleanGate>,
    last_error: Mutex<Option<String>>,
    listening: AtomicBool,
    active_conns: AtomicUsize,
}

fn runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| Runtime {
        gate: Mutex::new(CleanGate::default()),
        last_error: Mutex::new(None),
        listening: AtomicBool::new(false),
        active_conns: AtomicUsize::new(0),
    })
}

fn set_last_error(msg: &str) {
    if let Ok(mut e) = runtime().last_error.lock() {
        *e = Some(msg.to_string());
    }
}

fn clear_last_error() {
    if let Ok(mut e) = runtime().last_error.lock() {
        *e = None;
    }
}

fn last_error() -> Option<String> {
    runtime().last_error.lock().ok().and_then(|e| e.clone())
}

pub fn last_error_text() -> Option<String> {
    last_error()
}

fn set_listening(v: bool) {
    runtime().listening.store(v, Ordering::SeqCst);
}

fn is_listening() -> bool {
    runtime().listening.load(Ordering::SeqCst)
}

pub fn is_listening_now() -> bool {
    is_listening()
}

fn clean_gate() -> std::sync::MutexGuard<'static, CleanGate> {
    runtime().gate.lock().unwrap_or_else(|e| e.into_inner())
}

// ===========================================================================
// 配置与 token
// ===========================================================================

fn configured_port() -> u32 {
    let p = crate::config::get_u32("AgentApiPort", DEFAULT_PORT);
    if (1024..=65535).contains(&p) {
        p
    } else {
        let msg = format!("AgentApiPort={p} 超出 1024..=65535，回退默认端口 {DEFAULT_PORT}");
        if last_error().as_deref() != Some(msg.as_str()) {
            crate::log::error(&msg);
            set_last_error(&msg);
        }
        DEFAULT_PORT
    }
}

fn configured_cooldown() -> u64 {
    u64::from(crate::config::get_u32("AgentCleanCooldownSec", DEFAULT_COOLDOWN_SEC as u32))
}

fn config_dir() -> Option<PathBuf> {
    crate::config::ini_path().parent().map(Path::to_path_buf)
}

fn token_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("agent_token.txt"))
}

fn generate_token() -> String {
    let mut buf = [0u8; 32];
    // SAFETY: 栈上 32 字节有效可写内存。
    let status = unsafe {
        windows_sys::Win32::Security::Cryptography::BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            32,
            windows_sys::Win32::Security::Cryptography::BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status >= 0 {
        return hex(&buf);
    }
    let mut state: u64 = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
        ^ (u64::from(std::process::id()) << 32)
        ^ (&buf as *const _ as u64);
    for (i, b) in buf.iter_mut().enumerate() {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        *b = ((z >> ((i % 8) * 8)) & 0xff) as u8;
    }
    hex(&buf)
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn read_existing_token(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let t = text.trim();
    if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(t.to_ascii_lowercase())
    } else {
        None
    }
}

fn ensure_token(path: &Path) -> Result<String, String> {
    if let Some(t) = read_existing_token(path) {
        return Ok(t);
    }
    let token = generate_token();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    match std::fs::OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(mut f) => {
            if let Err(e) = f.write_all(token.as_bytes()).and_then(|_| f.sync_all()) {
                let _ = std::fs::remove_file(path);
                return Err(format!("写入 agent_token.txt 失败: {e}"));
            }
            Ok(token)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            read_existing_token(path).ok_or_else(|| "agent_token.txt 已存在但内容不是 64 位 hex".to_string())
        }
        Err(e) => Err(format!("创建 agent_token.txt 失败: {e}")),
    }
}

// ===========================================================================
// HTTP 控制面
// ===========================================================================

#[derive(Clone)]
struct HttpDeps {
    token: String,
    elevated: bool,
    allow_deep: bool,
    cooldown_sec: u64,
    port: u32,
}

struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    body: Value,
}

impl HttpResponse {
    fn json(status: u16, body: Value) -> Self {
        HttpResponse { status, body }
    }
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn serialize_response(resp: &HttpResponse) -> Vec<u8> {
    let body = resp.body.to_string();
    let mut out = Vec::with_capacity(body.len() + 128);
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        resp.status,
        status_text(resp.status),
        body.len()
    );
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body.as_bytes());
    out
}

fn parse_bearer(auth: &str) -> Option<&str> {
    let (scheme, rest) = auth.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let tok = rest.trim();
    if tok.is_empty() { None } else { Some(tok) }
}

fn bearer_ok(req: &HttpRequest, expected: &str) -> bool {
    req.headers
        .get("authorization")
        .and_then(|v| parse_bearer(v))
        .is_some_and(|t| ct_eq(t, expected))
}

fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// 分块读取 HTTP 请求（带总截止时间，拒绝 `Transfer-Encoding` 与重复 `Content-Length`）。
fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, (u16, String)> {
    let deadline = Instant::now() + IO_TIMEOUT;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let head_end: usize;

    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos + 4;
            break;
        }
        if buf.len() > MAX_HEAD {
            return Err((413, "request head too large".to_string()));
        }
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err((400, "request timeout".to_string()));
        };
        let _ = stream.set_read_timeout(Some(rem.max(Duration::from_millis(10))));
        match stream.read(&mut chunk) {
            Ok(0) => {
                return Err((400, "incomplete request headers".to_string()));
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                return Err((400, "request timeout".to_string()));
            }
            Err(_) => return Err((400, "bad request".to_string())),
        }
    }

    let head_text = String::from_utf8_lossy(&buf[..head_end - 4]);
    let mut lines = head_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty() || target.is_empty() || !version.starts_with("HTTP/") {
        return Err((400, "malformed request line".to_string()));
    }
    let path = target.split('?').next().unwrap_or(target).to_string();

    let mut headers = HashMap::new();
    let mut seen_content_length = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                if seen_content_length {
                    return Err((400, "duplicate Content-Length".to_string()));
                }
                seen_content_length = true;
            }
            headers.insert(key, val);
        }
    }

    // 显式拒绝 Transfer-Encoding（防止 chunked 请求体被当成空体 `{}` 把 dry_run 变真清理！）
    if headers.contains_key("transfer-encoding") {
        return Err((400, "transfer_encoding_not_supported".to_string()));
    }

    let content_length = match headers.get("content-length") {
        Some(v) => match v.trim().parse::<usize>() {
            Ok(n) => n,
            Err(_) => return Err((400, "invalid Content-Length".to_string())),
        },
        None => 0,
    };
    if content_length > MAX_BODY {
        return Err((413, "request body too large".to_string()));
    }

    let mut body = Vec::with_capacity(content_length);
    let already = &buf[head_end..];
    body.extend_from_slice(&already[..already.len().min(content_length)]);

    while body.len() < content_length {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err((400, "body timeout".to_string()));
        };
        let _ = stream.set_read_timeout(Some(rem.max(Duration::from_millis(10))));
        let need = (content_length - body.len()).min(chunk.len());
        match stream.read(&mut chunk[..need]) {
            Ok(0) => return Err((400, "incomplete body".to_string())),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                return Err((400, "body timeout".to_string()));
            }
            Err(_) => return Err((400, "bad body".to_string())),
        }
    }

    Ok(HttpRequest { method, path, headers, body })
}

fn parse_body_json(body: &[u8]) -> Result<Value, String> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(json!({}));
    }
    let v: Value = serde_json::from_slice(body).map_err(|_| "invalid JSON body".to_string())?;
    if !v.is_object() {
        return Err("JSON body must be an object".to_string());
    }
    Ok(v)
}

fn body_str<'a>(body: &'a Value, key: &str) -> Option<&'a str> {
    body.get(key).and_then(Value::as_str)
}

fn body_bool(body: &Value, key: &str) -> Option<bool> {
    body.get(key).and_then(Value::as_bool)
}

fn handle_http(req: &HttpRequest, deps: &HttpDeps) -> HttpResponse {
    if !bearer_ok(req, &deps.token) {
        return HttpResponse::json(401, json!({"ok": false, "error": "unauthorized"}));
    }
    if !matches!(req.method.as_str(), "GET" | "POST") {
        return HttpResponse::json(405, json!({"ok": false, "error": "method_not_allowed"}));
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/v1/status") => {
            // 保留 policy::api_status() 的完整 last_clean（含 freed_bytes/trims_ok/kernel_failures/auto 记录）
            let mut v = crate::policy::api_status();
            if let Some(obj) = v.as_object_mut() {
                obj.insert(
                    "agent".to_string(),
                    json!({"port": deps.port, "elevated": deps.elevated, "listening": is_listening()}),
                );
                if let Some(err) = last_error() {
                    obj.insert("agent_error".to_string(), Value::String(err));
                }
            }
            HttpResponse::json(200, v)
        }
        ("POST", "/v1/plan") => match parse_body_json(&req.body) {
            Ok(body) => HttpResponse::json(200, crate::policy::api_plan(&body)),
            Err(e) => HttpResponse::json(400, json!({"ok": false, "error": e})),
        },
        ("POST", "/v1/clean") => handle_clean(req, deps),
        _ => HttpResponse::json(404, json!({"ok": false, "error": "not_found"})),
    }
}

fn handle_clean(req: &HttpRequest, deps: &HttpDeps) -> HttpResponse {
    if !deps.elevated {
        return HttpResponse::json(
            403,
            json!({"ok": false, "error": "elevation_required", "hint": "请以管理员身份运行 memtide.exe 并启用 Agent 接口"}),
        );
    }
    let body = match parse_body_json(&req.body) {
        Ok(b) => b,
        Err(e) => return HttpResponse::json(400, json!({"ok": false, "error": e})),
    };
    let mode = body_str(&body, "mode").unwrap_or("standard").trim().to_string();
    let reason = body_str(&body, "reason").unwrap_or("").to_string();
    let force = body_bool(&body, "force").unwrap_or(false);
    let dry_run = body_bool(&body, "dry_run").unwrap_or(false);
    // 先 .trim() 再判 deep，堵住 `" deep"` 绕过 HTTP 403 的链条
    if mode.eq_ignore_ascii_case("deep") && !deps.allow_deep {
        crate::log::info(&format!("Agent clean request: reason={reason} mode={mode} ok=false error=deep_not_allowed"));
        return HttpResponse::json(403, json!({"ok": false, "error": "deep_not_allowed"}));
    }
    // 冷却检查：不提前消耗，只在真实执行（executed==true）后才记入 last_attempt
    if !force && !dry_run && deps.cooldown_sec > 0 {
        let gate = clean_gate();
        if let Some(last) = gate.last_attempt {
            let elapsed = last.elapsed();
            let cd = Duration::from_secs(deps.cooldown_sec);
            if elapsed < cd {
                let remain = cd.saturating_sub(elapsed).as_secs_f64().ceil() as u64;
                let remain = remain.max(1);
                drop(gate);
                crate::log::info(&format!("Agent clean request: reason={reason} mode={mode} ok=false error=cooldown"));
                return HttpResponse::json(429, json!({"ok": false, "error": "cooldown", "retry_after_sec": remain}));
            }
        }
    }

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| crate::policy::api_clean(&body)));
    let result = match result {
        Ok(v) => v,
        Err(_) => json!({"ok": false, "error": "policy_panic"}),
    };
    let ok = result.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let executed = result.get("executed").and_then(Value::as_bool).unwrap_or(false);
    crate::log::info(&format!("Agent clean request: reason={reason} mode={mode} executed={executed} ok={ok}"));
    if executed && !dry_run {
        clean_gate().last_attempt = Some(Instant::now());
    }
    HttpResponse::json(200, result)
}

fn serve_connection(mut stream: TcpStream, deps: &HttpDeps) {
    let peer_ok = stream.peer_addr().map(|a| a.ip().is_loopback()).unwrap_or(false);
    if !peer_ok {
        return;
    }
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let resp = match read_request(&mut stream) {
        Ok(req) => {
            // Host 头必带且须为本机回环（127.0.0.1 / localhost），防缺 Host 绕过与 DNS rebinding
            match req.headers.get("host") {
                None => HttpResponse::json(400, json!({"ok": false, "error": "missing_host"})),
                Some(h) => {
                    let name = h.split(':').next().unwrap_or("").to_ascii_lowercase();
                    if name == "127.0.0.1" || name == "localhost" {
                        handle_http(&req, deps)
                    } else {
                        HttpResponse::json(403, json!({"ok": false, "error": "forbidden_host"}))
                    }
                }
            }
        }
        Err((code, msg)) => HttpResponse::json(code, json!({"ok": false, "error": msg})),
    };
    let _ = stream.write_all(&serialize_response(&resp));
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}

struct ConnGuard;
impl Drop for ConnGuard {
    fn drop(&mut self) {
        runtime().active_conns.fetch_sub(1, Ordering::SeqCst);
    }
}

/// 在有界并发工作线程上处理连接（避免 /v1/clean 耗时数秒期间阻塞 /v1/status）。
fn dispatch_connection(stream: TcpStream, deps: Arc<HttpDeps>) {
    let prev = runtime().active_conns.fetch_add(1, Ordering::SeqCst);
    if prev >= MAX_CONCURRENT_CONNS {
        runtime().active_conns.fetch_sub(1, Ordering::SeqCst);
        let mut s = stream;
        let _ = s.set_write_timeout(Some(Duration::from_millis(500)));
        let resp = HttpResponse::json(503, json!({"ok": false, "error": "too_many_connections"}));
        let _ = s.write_all(&serialize_response(&resp));
        let _ = s.shutdown(Shutdown::Both);
        return;
    }
    let spawned = thread::Builder::new().name("agent-http-conn".to_string()).spawn(move || {
        let _guard = ConnGuard;
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            serve_connection(stream, &deps);
        }));
    });
    if spawned.is_err() {
        runtime().active_conns.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
fn serve_loop(listener: TcpListener, deps: &HttpDeps, stop: &AtomicBool) {
    let _ = listener.set_nonblocking(true);
    let shared_deps = Arc::new(deps.clone());
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                dispatch_connection(stream, Arc::clone(&shared_deps));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn bind_loopback(port: u32) -> std::io::Result<TcpListener> {
    let addr = SocketAddr::new(LOOPBACK_V4, port as u16);
    TcpListener::bind(addr)
}

fn server_loop() {
    let mut listener: Option<(u32, TcpListener)> = None;
    loop {
        let enable = crate::config::get_bool("AgentApiEnable", false);
        let port = configured_port();
        if !enable {
            if listener.take().is_some() {
                clear_last_error();
                set_listening(false);
                crate::log::info("Agent API disabled, listener closed");
            }
            thread::sleep(Duration::from_secs(1));
            continue;
        }
        // 先确保 token 可用；损坏/不可用时关闭并 drop listener，避免端口保持 LISTEN 挂起连接
        let token = token_path().and_then(|p| ensure_token(&p).ok()).unwrap_or_default();
        if token.is_empty() {
            if listener.take().is_some() {
                crate::log::error("agent_token.txt 不可用，已关闭回环监听");
            }
            set_listening(false);
            set_last_error("agent_token.txt 不可用，拒绝服务");
            thread::sleep(Duration::from_secs(1));
            continue;
        }

        match &listener {
            Some((p, _)) if *p == port => {}
            Some(_) => {
                listener = None;
                set_listening(false);
                clear_last_error();
            }
            None => {}
        }
        if listener.is_none() {
            match bind_loopback(port) {
                Ok(l) => {
                    let _ = l.set_nonblocking(true);
                    crate::log::info(&format!("Agent API listening on 127.0.0.1:{port}"));
                    clear_last_error();
                    set_listening(true);
                    listener = Some((port, l));
                }
                Err(e) => {
                    let msg = format!("Agent API 无法绑定 127.0.0.1:{port}: {e}");
                    if last_error().as_deref() != Some(msg.as_str()) {
                        crate::log::error(&msg);
                    }
                    set_last_error(&msg);
                    thread::sleep(Duration::from_secs(1));
                    continue;
                }
            }
        }
        if let Some((_, l)) = &listener {
            set_listening(true);
            let deps = Arc::new(HttpDeps {
                token,
                elevated: crate::sysinfo::is_elevated(),
                allow_deep: crate::config::get_bool("AgentAllowDeep", false),
                cooldown_sec: configured_cooldown(),
                port,
            });
            let deadline = Instant::now() + Duration::from_secs(1);
            while Instant::now() < deadline {
                match l.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        dispatch_connection(stream, Arc::clone(&deps));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        }
    }
}

pub fn start() {
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let spawned = thread::Builder::new().name("agent-http".to_string()).spawn(|| {
        let _ = std::panic::catch_unwind(server_loop);
    });
    if let Err(e) = spawned {
        crate::log::error(&format!("Agent API 线程启动失败: {e}"));
        STARTED.store(false, Ordering::SeqCst);
    }
}

// ===========================================================================
// MCP stdio 桥
// ===========================================================================

fn http_call(port: u32, method: &str, path: &str, token: &str, body: Option<&str>) -> Result<(u16, String), String> {
    let addr = SocketAddr::new(LOOPBACK_V4, port as u16);
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("无法连接本机回环接口 127.0.0.1:{port}（{e}）。请以管理员运行 memtide.exe 并开启 Agent 接口（AgentApiEnable=true）。"))?;
    let _ = stream.set_read_timeout(Some(MCP_HTTP_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if method == "POST" {
        req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.write_all(payload.as_bytes()))
        .map_err(|e| format!("发送请求失败: {e}"))?;
    let _ = stream.flush();
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).map_err(|e| format!("读取响应失败: {e}"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "无效的 HTTP 状态行".to_string())?;
    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|e| format!("读取响应头失败: {e}"))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse::<usize>().ok();
        }
    }
    let mut body = String::new();
    match content_length {
        Some(n) => {
            if n > MAX_MCP_RESPONSE_BYTES {
                return Err(format!("响应体超过 {MAX_MCP_RESPONSE_BYTES} 字节安全上限"));
            }
            let mut buf = vec![0u8; n];
            reader.read_exact(&mut buf).map_err(|e| format!("读取响应体失败: {e}"))?;
            body = String::from_utf8_lossy(&buf).into_owned();
        }
        None => {
            let mut raw = Vec::new();
            reader
                .take((MAX_MCP_RESPONSE_BYTES + 1) as u64)
                .read_to_end(&mut raw)
                .map_err(|e| format!("读取响应体失败: {e}"))?;
            if raw.len() > MAX_MCP_RESPONSE_BYTES {
                return Err(format!("响应体超过 {MAX_MCP_RESPONSE_BYTES} 字节安全上限"));
            }
            body = String::from_utf8_lossy(&raw).into_owned();
        }
    }
    Ok((status, body))
}

fn mcp_tools() -> Value {
    json!([
        {
            "name": "memory_status",
            "description": "本机内存摘要、进程分类、规则与节能状态（只读）",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        },
        {
            "name": "memory_plan",
            "description": "只读 dry-run：列出将清理/跳过的进程与原因",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "enum": ["light", "standard", "deep", "auto"]},
                    "allow_process_trim": {"type": "boolean", "default": true},
                    "allow_cooperative": {"type": "boolean", "default": true},
                    "reason": {"type": "string"}
                },
                "additionalProperties": false
            }
        },
        {
            "name": "memory_clean",
            "description": "按规则执行内存清理/协作释放（需管理员运行本程序并启用 Agent 接口）",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "enum": ["light", "standard", "deep", "auto"], "default": "standard"},
                    "dry_run": {"type": "boolean", "default": false},
                    "allow_process_trim": {"type": "boolean", "default": true},
                    "allow_cooperative": {"type": "boolean", "default": true},
                    "force": {"type": "boolean", "default": false},
                    "reason": {"type": "string"}
                },
                "additionalProperties": false
            }
        }
    ])
}

fn body_ok(text: &str) -> bool {
    serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|v| v.get("ok").and_then(Value::as_bool))
        .unwrap_or(false)
}

fn tool_result(text: String, is_error: bool) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": is_error})
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

enum CallOutcome {
    Result(Value),
    InvalidParams(&'static str),
}

fn call_tool_with_token(name: &str, arguments: &Value, port: u32, token: Option<&str>) -> CallOutcome {
    let (method, path) = match name {
        "memory_status" => ("GET", "/v1/status"),
        "memory_plan" => ("POST", "/v1/plan"),
        "memory_clean" => ("POST", "/v1/clean"),
        other => {
            return CallOutcome::Result(tool_result(
                format!("未知工具: {other}（可用: memory_status, memory_plan, memory_clean）"),
                true,
            ));
        }
    };
    let body = if method == "POST" {
        if !arguments.is_object() {
            return CallOutcome::InvalidParams("arguments 必须是 JSON 对象");
        }
        Some(arguments.to_string())
    } else {
        None
    };
    let token_owned;
    let tok = match token {
        Some(t) if !t.trim().is_empty() => t.trim().to_ascii_lowercase(),
        _ => {
            token_owned = token_path().and_then(|p| std::fs::read_to_string(p).ok());
            match token_owned.as_deref().map(str::trim) {
                Some(t) if !t.is_empty() => t.to_ascii_lowercase(),
                _ => {
                    return CallOutcome::Result(tool_result(
                        "未找到 Agent token（配置目录 agent_token.txt）。请以管理员运行 memtide.exe 并开启 Agent 接口（AgentApiEnable=true）。".to_string(),
                        true,
                    ));
                }
            }
        }
    };
    match http_call(port, method, path, &tok, body.as_deref()) {
        Ok((status, text)) => {
            // 修复 P1 Bug #6：非 2xx 或响应体 ok != true 一律记 isError=true
            let is_error = !(200..300).contains(&status) || !body_ok(&text);
            CallOutcome::Result(tool_result(text, is_error))
        }
        Err(e) => CallOutcome::Result(tool_result(e, true)),
    }
}

fn call_tool(name: &str, arguments: &Value, port: u32) -> CallOutcome {
    call_tool_with_token(name, arguments, port, None)
}

fn handle_rpc(msg: &Value, port: u32) -> Option<Value> {
    let id_present = msg.get("id").is_some();
    let id = msg.get("id").cloned().unwrap_or(Value::Null);
    let method = match msg.get("method").and_then(Value::as_str) {
        Some(m) => m,
        None => {
            return if id_present {
                Some(rpc_error(id, -32600, "Invalid Request"))
            } else {
                None
            };
        }
    };
    if !id_present {
        return None;
    }
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": MCP_PROTOCOL,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "memtide", "version": env!("CARGO_PKG_VERSION")}
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": mcp_tools()})),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let arguments = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match call_tool(name, &arguments, port) {
                CallOutcome::Result(v) => Ok(v),
                CallOutcome::InvalidParams(e) => Err((-32602, e)),
            }
        }
        _ => Err((-32601, "Method not found")),
    };
    Some(match result {
        Ok(v) => rpc_result(id, v),
        Err((code, m)) => rpc_error(id, code, m),
    })
}

fn handle_line(line: &str, port: u32) -> Option<String> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let msg: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => return Some(rpc_error(Value::Null, -32700, "Parse error").to_string()),
    };
    if !msg.is_object() {
        return Some(rpc_error(Value::Null, -32600, "Invalid Request").to_string());
    }
    handle_rpc(&msg, port).map(|v| v.to_string())
}

pub fn run_mcp_stdio() -> i32 {
    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut stdout = std::io::stdout();
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => return 0,
            Ok(_) => {
                // config.rs 现已按 mtime+len 自动失效缓存，长驻 -mcp 进程可即时感知端口变更
                let port = configured_port();
                if let Some(resp) = handle_line(&line, port)
                    && writeln!(stdout, "{resp}").and_then(|_| stdout.flush()).is_err()
                {
                    return 0;
                }
            }
            Err(_) => return 1,
        }
    }
}

// ===========================================================================
// 测试
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc_util::unix_secs;

    fn deps(elevated: bool) -> HttpDeps {
        HttpDeps { token: "t0k3n".to_string(), elevated, allow_deep: false, cooldown_sec: 10, port: 52427 }
    }

    fn req(method: &str, path: &str, auth: Option<&str>, body: &str) -> HttpRequest {
        let mut headers = HashMap::new();
        headers.insert("host".to_string(), "127.0.0.1:52427".to_string());
        if let Some(a) = auth {
            headers.insert("authorization".to_string(), a.to_string());
        }
        HttpRequest { method: method.to_string(), path: path.to_string(), headers, body: body.as_bytes().to_vec() }
    }

    #[test]
    fn bearer_token_and_ensure_token() {
        assert_eq!(parse_bearer("Bearer abc"), Some("abc"));
        assert_eq!(parse_bearer("bearer   abc "), Some("abc"));
        assert_eq!(parse_bearer("Basic abc"), None);
        assert!(ct_eq("abc", "abc") && !ct_eq("abc", "abd") && !ct_eq("abc", "ab"));

        let dir = std::env::temp_dir().join(format!("mr-agent-token-{}-{}", std::process::id(), unix_secs()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("agent_token.txt");
        let t1 = ensure_token(&path).unwrap();
        let t2 = ensure_token(&path).unwrap();
        assert_eq!(t1, t2);
        assert_eq!(t1.len(), 64);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_deep_trimmed_and_auto_skipped_does_not_burn_cooldown() {
        let d = deps(true);
        clean_gate().last_attempt = None;

        // 修复回归：带前后空格的 " deep " 必须被 HTTP 403 拦截，不得绕过到 200
        let r = handle_http(&req("POST", "/v1/clean", Some("Bearer t0k3n"), r#"{"mode":" deep "}"#), &d);
        assert_eq!(r.status, 403);
        assert_eq!(r.body["error"], "deep_not_allowed");

        // dry_run 不消耗冷却
        let r = handle_http(&req("POST", "/v1/clean", Some("Bearer t0k3n"), r#"{"mode":"light","dry_run":true}"#), &d);
        assert_eq!(r.status, 200);
        assert!(clean_gate().last_attempt.is_none());

        // /v1/status 不覆写 policy::last_clean（未真实清理时仍为 null）
        let st = handle_http(&req("GET", "/v1/status", Some("Bearer t0k3n"), ""), &d);
        assert_eq!(st.status, 200);
        assert!(st.body["last_clean"].is_null());
    }

    #[test]
    fn http_wire_rejects_chunked_missing_host_and_duplicate_cl() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let d = deps(false);
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let server = thread::spawn(move || serve_loop(listener, &d, &stop2));

        let send = |raw: &str| -> (u16, String) {
            let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut buf = String::new();
            s.read_to_string(&mut buf).unwrap();
            let mut it = buf.splitn(2, "\r\n\r\n");
            let head = it.next().unwrap();
            let body = it.next().unwrap_or("").to_string();
            let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
            assert!(!head.to_ascii_lowercase().contains("access-control"));
            (status, body)
        };

        // 回归 P1 Bug #5：chunked POST 必须返回 400，绝不能当成空体 `{}` 执行真实清理
        let (st, body) = send(
            "POST /v1/clean HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer t0k3n\r\nTransfer-Encoding: chunked\r\n\r\n1f\r\n{\"mode\":\"light\",\"dry_run\":true}\r\n0\r\n\r\n",
        );
        assert_eq!(st, 400);
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["error"], "transfer_encoding_not_supported");

        // 缺 Host 头 → 400
        let (st, body) = send("GET /v1/status HTTP/1.1\r\nAuthorization: Bearer t0k3n\r\n\r\n");
        assert_eq!(st, 400);
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["error"], "missing_host");

        // 非回环 Host → 403
        let (st, _) = send("GET /v1/status HTTP/1.1\r\nHost: evil.example\r\nAuthorization: Bearer t0k3n\r\n\r\n");
        assert_eq!(st, 403);

        // 重复 Content-Length → 400
        let (st, _) = send("POST /v1/plan HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer t0k3n\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}");
        assert_eq!(st, 400);

        // 正常 200 status + plan
        let (st, _) = send("GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer t0k3n\r\n\r\n");
        assert_eq!(st, 200);
        let (st, _) = send("POST /v1/plan HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer t0k3n\r\nContent-Length: 2\r\n\r\n{}");
        assert_eq!(st, 200);

        stop.store(true, Ordering::Relaxed);
        server.join().unwrap();
    }

    /// 回归 P1 Bug #6：端到端测 `call_tool_with_token`，HTTP 200 + `{"ok":false}` 必须返回 `isError: true`！
    #[test]
    fn mcp_call_tool_sets_is_error_on_http_200_ok_false_and_normalizes_token() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let expected_tok = "a".repeat(64);
        let expected_tok2 = expected_tok.clone();
        let server = thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !stop2.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let text = String::from_utf8_lossy(&buf[..n]).to_string();
                        assert!(text.contains(&format!("Authorization: Bearer {expected_tok2}")), "token 应统一小写");
                        let body = if text.starts_with("GET /v1/status") {
                            r#"{"ok":true,"fake":"status"}"#
                        } else {
                            r#"{"ok":false,"error":"busy"}"#
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
                    Err(_) => break,
                }
            }
        });

        let upper_tok = "A".repeat(64);
        match call_tool_with_token("memory_status", &json!({}), u32::from(port), Some(&upper_tok)) {
            CallOutcome::Result(v) => assert_eq!(v["isError"], json!(false)),
            _ => panic!("expected Result"),
        }
        match call_tool_with_token("memory_clean", &json!({}), u32::from(port), Some(&upper_tok)) {
            CallOutcome::Result(v) => {
                assert_eq!(v["isError"], json!(true), "HTTP 200 + ok:false 必须返回 isError=true");
            }
            _ => panic!("expected Result"),
        }

        // memory_plan schema 含 allow_process_trim 与 allow_cooperative
        let list = handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, DEFAULT_PORT).unwrap();
        let v: Value = serde_json::from_str(&list).unwrap();
        let plan_props = &v["result"]["tools"][1]["inputSchema"]["properties"];
        assert!(plan_props.get("allow_process_trim").is_some());
        assert!(plan_props.get("allow_cooperative").is_some());

        stop.store(true, Ordering::Relaxed);
        server.join().unwrap();
    }

    #[test]
    fn mcp_initialize_ping_notifications_and_error_codes() {
        let init = handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#, DEFAULT_PORT).unwrap();
        let v: Value = serde_json::from_str(&init).unwrap();
        assert_eq!(v["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(v["result"]["serverInfo"]["name"], "memtide");

        let ping = handle_line(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#, DEFAULT_PORT).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&ping).unwrap(), json!({"jsonrpc": "2.0", "id": null, "result": {}}));
        assert!(handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, DEFAULT_PORT).is_none());
        assert!(handle_line("", DEFAULT_PORT).is_none());

        let bad: Value = serde_json::from_str(&handle_line("{oops", DEFAULT_PORT).unwrap()).unwrap();
        assert_eq!(bad["error"]["code"], -32700);
        let unk: Value = serde_json::from_str(&handle_line(r#"{"jsonrpc":"2.0","id":7,"method":"nope"}"#, DEFAULT_PORT).unwrap()).unwrap();
        assert_eq!(unk["error"]["code"], -32601);
        let bogus: Value = serde_json::from_str(&handle_line(r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"bogus","arguments":{}}}"#, DEFAULT_PORT).unwrap()).unwrap();
        assert_eq!(bogus["result"]["isError"], true);
    }

    #[test]
    fn http_call_caps_response_without_content_length() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            for i in 0..2 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 1024];
                let _ = s.read(&mut req_buf);
                let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n";
                let _ = s.write_all(head.as_bytes());
                if i == 0 {
                    let _ = s.write_all(br#"{"ok":true}"#);
                } else {
                    let oversized = vec![b'x'; MAX_MCP_RESPONSE_BYTES + 64];
                    let _ = s.write_all(&oversized);
                }
            }
        });

        let (st, ok_body) = http_call(u32::from(port), "GET", "/v1/status", "tok", None).unwrap();
        assert_eq!(st, 200);
        assert_eq!(ok_body, r#"{"ok":true}"#);

        let err = http_call(u32::from(port), "GET", "/v1/status", "tok", None).unwrap_err();
        assert!(err.contains("上限"), "err={err}");

        server.join().unwrap();
    }
}
