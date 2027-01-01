//! MemTide local HTTP/CONNECT proxy (pure std, loopback-only, no TLS MITM).

use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_BODY_BYTES: u64 = 32 * 1024 * 1024;
const TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

const STATUS_400: &[u8] = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const STATUS_502: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const STATUS_503: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpProxyConfig {
    pub bind_port: u16,
    pub max_conns: usize,
}

impl Default for HttpProxyConfig {
    fn default() -> Self {
        Self { bind_port: 15380, max_conns: 128 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpProxyStats {
    pub accepted_total: u64,
    pub blocked_total: u64,
    pub active_conns: usize,
}

struct ActiveGuard(Arc<AtomicUsize>);
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Counters {
    accepted: AtomicU64,
    blocked: AtomicU64,
}

type BlockFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;
type ResolveFn = Arc<dyn Fn(&str) -> Result<Vec<IpAddr>, String> + Send + Sync>;

pub struct HttpProxyHandle {
    local_port: u16,
    internal_stop: Arc<AtomicBool>,
    counters: Arc<Counters>,
    active: Arc<AtomicUsize>,
    accept_thread: Option<JoinHandle<()>>,
}

impl HttpProxyHandle {
    pub fn start(
        cfg: HttpProxyConfig,
        external_stop: Arc<AtomicBool>,
        block_fn: Arc<dyn Fn(&str) -> bool + Send + Sync>,
        resolve_fn: Arc<dyn Fn(&str) -> Result<Vec<IpAddr>, String> + Send + Sync>,
    ) -> Result<HttpProxyHandle, String> {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], cfg.bind_port)))
            .map_err(|e| format!("http proxy bind 127.0.0.1:{} failed: {e}", cfg.bind_port))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("http proxy set_nonblocking failed: {e}"))?;
        let local_port = listener
            .local_addr()
            .map_err(|e| format!("http proxy local_addr failed: {e}"))?
            .port();

        let internal_stop = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(Counters {
            accepted: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
        });
        let active = Arc::new(AtomicUsize::new(0));

        let t_stop = Arc::clone(&internal_stop);
        let t_counters = Arc::clone(&counters);
        let t_active = Arc::clone(&active);

        let handle = thread::Builder::new()
            .name("memtide-http-proxy-accept".into())
            .spawn(move || {
                while !t_stop.load(Ordering::SeqCst) && !external_stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if t_stop.load(Ordering::SeqCst) || external_stop.load(Ordering::SeqCst) {
                                break;
                            }
                            // On Windows an accepted socket may inherit the listener's nonblocking mode;
                            // connection handlers rely on blocking reads with explicit timeouts.
                            if stream.set_nonblocking(false).is_err() {
                                continue;
                            }
                            let prev = t_active.fetch_add(1, Ordering::SeqCst);
                            if prev >= cfg.max_conns {
                                t_active.fetch_sub(1, Ordering::SeqCst);
                                let mut s = stream;
                                let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
                                let _ = s.write_all(STATUS_503);
                                continue;
                            }
                            t_counters.accepted.fetch_add(1, Ordering::SeqCst);
                            let guard = ActiveGuard(Arc::clone(&t_active));
                            let c_stop = Arc::clone(&t_stop);
                            let c_ext_stop = Arc::clone(&external_stop);
                            let c_block = Arc::clone(&block_fn);
                            let c_resolve = Arc::clone(&resolve_fn);
                            let c_counters = Arc::clone(&t_counters);
                            // If spawn fails, the closure (and guard) is dropped, restoring active count.
                            let _ = thread::Builder::new()
                                .name("memtide-http-proxy-conn".into())
                                .spawn(move || {
                                    let _guard = guard;
                                    handle_connection(
                                        stream,
                                        local_port,
                                        &c_stop,
                                        &c_ext_stop,
                                        &c_block,
                                        &c_resolve,
                                        &c_counters,
                                    );
                                });
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(50));
                        }
                        Err(_) => {
                            thread::sleep(Duration::from_millis(80));
                        }
                    }
                }
                drop(listener);
            })
            .map_err(|e| format!("http proxy spawn accept thread failed: {e}"))?;

        Ok(HttpProxyHandle {
            local_port,
            internal_stop,
            counters,
            active,
            accept_thread: Some(handle),
        })
    }

    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    pub fn stats(&self) -> HttpProxyStats {
        HttpProxyStats {
            accepted_total: self.counters.accepted.load(Ordering::SeqCst),
            blocked_total: self.counters.blocked.load(Ordering::SeqCst),
            active_conns: self.active.load(Ordering::SeqCst),
        }
    }

    pub fn shutdown(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        self.internal_stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for HttpProxyHandle {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

fn normalize_host(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.starts_with('[') && s.ends_with(']') {
        s = &s[1..s.len() - 1];
    }
    s = s.trim_end_matches('.');
    if s.is_empty()
        || s.chars().any(|c| c.is_control() || c.is_whitespace() || c == '/' || c == '?' || c == '@' || c == '[' || c == ']')
    {
        return None;
    }
    Some(s.to_ascii_lowercase())
}

fn parse_host_port(target: &str, default_port: u16) -> Option<(String, u16)> {
    let t = target.trim();
    if t.is_empty() || t.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let (host_raw, port_str): (&str, Option<&str>) = if t.starts_with('[') {
        let close = t.find(']')?;
        let rest = &t[close + 1..];
        let p = if rest.is_empty() {
            None
        } else {
            Some(rest.strip_prefix(':')?)
        };
        (&t[1..close], p)
    } else {
        let colons = t.bytes().filter(|&b| b == b':').count();
        if colons == 0 {
            (t, None)
        } else if colons == 1 {
            let (h, p) = t.split_once(':')?;
            (h, Some(p))
        } else {
            return None;
        }
    };
    let port = match port_str {
        Some(ps) => {
            if ps.is_empty() || !ps.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            ps.parse::<u16>().ok()?
        }
        None => default_port,
    };
    if port == 0 {
        return None;
    }
    let host = normalize_host(host_raw)?;
    Some((host, port))
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn read_headers(stream: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(end) = find_double_crlf(&buf) {
            if end > MAX_HEADER_BYTES {
                return None;
            }
            let head = buf[..end].to_vec();
            let body = buf[end..].to_vec();
            return Some((head, body));
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return None;
        }
        match stream.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
}

fn parse_request(head: &[u8]) -> Option<(String, String, Vec<(String, String)>)> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some()
        || method.is_empty()
        || target.is_empty()
        || !version.starts_with("HTTP/1.")
        || method.chars().any(|c| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
    {
        return None;
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        if name.is_empty() || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return None;
        }
        headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
    }
    Some((method.to_string(), target.to_string(), headers))
}

fn send_403(stream: &mut TcpStream, counters: &Counters) {
    let body = b"Blocked by MemTide policy";
    let head = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-MemTide-Blocked: 1\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
    counters.blocked.fetch_add(1, Ordering::SeqCst);
}

fn resolve_host(host: &str, resolve_fn: &ResolveFn) -> Result<Vec<IpAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let ips = resolve_fn(host)?;
    if ips.is_empty() {
        return Err("resolve returned empty list".into());
    }
    Ok(ips)
}

fn is_self_loop(host: &str, port: u16, local_port: u16, resolved: &[IpAddr]) -> bool {
    if port != local_port {
        return false;
    }
    if host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
    {
        return true;
    }
    resolved.iter().any(|ip| ip.is_loopback())
}

fn connect_upstream(ips: &[IpAddr], port: u16) -> Option<TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(5);
    for &ip in ips {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let per = (deadline - now).min(Duration::from_secs(3));
        if let Ok(s) = TcpStream::connect_timeout(&SocketAddr::new(ip, port), per) {
            return Some(s);
        }
    }
    None
}

/// Fixed hop-by-hop headers that are never forwarded in plaintext HTTP mode.
const FIXED_HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn send_400_with_body(stream: &mut TcpStream, detail: &str) {
    let body = detail.as_bytes();
    let head = format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

/// Canonical Host header value derived from the absolute-form target authority
/// (normalized host from parse_host_port; default port 80 elided; IPv6 bracketed).
fn format_host_header(host: &str, port: u16) -> String {
    let host_part = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == 80 {
        host_part
    } else {
        format!("{host_part}:{port}")
    }
}

/// Pure request-rewrite / validation step for plaintext HTTP (no I/O).
///
/// - Rejects (400, detail text) any `Transfer-Encoding` or `Upgrade` header, malformed or
///   conflicting `Content-Length` headers, bodies above 32 MiB, and `Content-Length` listed as
///   a connection-specific hop-by-hop token.
/// - Drops every hop-by-hop header: the fixed set plus any custom field names listed in the
///   client's `Connection` / `Proxy-Connection` headers (comma separated, trimmed, case-insensitive).
/// - Replaces all client `Host` headers with a single canonical `Host` for the target authority.
/// - Canonicalizes `Content-Length` to one numeric header `Content-Length: <n>` (only if the client sent one).
/// - Always appends `Connection: close`.
///
/// Returns `(upstream_head_bytes, content_length)`.
fn build_upstream_request(
    method: &str,
    path_query: &str,
    host: &str,
    port: u16,
    headers: &[(String, String)],
) -> Result<(Vec<u8>, u64), &'static str> {
    let mut hop: Vec<String> = FIXED_HOP_BY_HOP.iter().map(|s| s.to_string()).collect();
    for (k, v) in headers {
        if k == "connection" || k == "proxy-connection" {
            for token in v.split(',') {
                let tok = token.trim().to_ascii_lowercase();
                if tok.is_empty() {
                    continue;
                }
                // Content-Length is message framing; it must never be treated as hop-by-hop, and
                // stripping it while a body exists would desynchronize upstream framing.
                if tok == "content-length" {
                    return Err("Bad Request: Content-Length cannot be listed as a hop-by-hop header");
                }
                if !hop.iter().any(|h| h == &tok) {
                    hop.push(tok);
                }
            }
        }
    }

    let mut cl: Option<u64> = None;
    for (k, v) in headers {
        if k == "transfer-encoding" {
            return Err("Bad Request: Transfer-Encoding is not supported by this proxy");
        }
        if k == "upgrade" {
            return Err("Bad Request: Upgrade is not supported by this proxy");
        }
        if k == "content-length" {
            let t = v.trim();
            if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
                return Err("Bad Request: invalid Content-Length");
            }
            let n: u64 = match t.parse::<u64>() {
                Ok(n) => n,
                Err(_) => return Err("Bad Request: invalid Content-Length"),
            };
            if n > MAX_HTTP_BODY_BYTES {
                return Err("Bad Request: Content-Length exceeds the 32MiB proxy limit");
            }
            match cl {
                None => cl = Some(n),
                Some(prev) if prev == n => {}
                Some(_) => return Err("Bad Request: conflicting Content-Length headers"),
            }
        }
    }
    let content_length = cl.unwrap_or(0);

    let mut out = format!("{method} {path_query} HTTP/1.1\r\n");
    for (k, v) in headers {
        if k == "host" || k == "content-length" || hop.iter().any(|h| h == k) {
            continue;
        }
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out.push_str("Host: ");
    out.push_str(&format_host_header(host, port));
    out.push_str("\r\n");
    if cl.is_some() {
        out.push_str(&format!("Content-Length: {content_length}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    Ok((out.into_bytes(), content_length))
}

fn handle_connection(
    mut client: TcpStream,
    local_port: u16,
    stop: &AtomicBool,
    ext_stop: &AtomicBool,
    block_fn: &BlockFn,
    resolve_fn: &ResolveFn,
    counters: &Counters,
) {
    let (head, initial_body) = match read_headers(&mut client) {
        Some(v) => v,
        None => return,
    };
    let (method, target, headers) = match parse_request(&head) {
        Some(v) => v,
        None => {
            let _ = client.write_all(STATUS_400);
            return;
        }
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = match parse_host_port(&target, 443) {
            Some(v) => v,
            None => {
                let _ = client.write_all(STATUS_400);
                return;
            }
        };
        if block_fn(&host) {
            send_403(&mut client, counters);
            return;
        }
        if port == local_port
            && (host.eq_ignore_ascii_case("localhost")
                || host.parse::<IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false))
        {
            let _ = client.write_all(STATUS_400);
            return;
        }
        let ips = match resolve_host(&host, resolve_fn) {
            Ok(v) => v,
            Err(_) => {
                let _ = client.write_all(STATUS_502);
                return;
            }
        };
        if is_self_loop(&host, port, local_port, &ips) {
            let _ = client.write_all(STATUS_400);
            return;
        }
        let up = match connect_upstream(&ips, port) {
            Some(s) => s,
            None => {
                let _ = client.write_all(STATUS_502);
                return;
            }
        };
        relay_tunnel(client, up, initial_body, stop, ext_stop);
        return;
    }

    let is_http_abs = target
        .get(..7)
        .map(|p| p.eq_ignore_ascii_case("http://"))
        .unwrap_or(false);
    if !is_http_abs {
        let _ = client.write_all(STATUS_400);
        return;
    }
    let rest = &target[7..];
    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let remainder = &rest[auth_end..];
    let (host, port) = match parse_host_port(authority, 80) {
        Some(v) => v,
        None => {
            let _ = client.write_all(STATUS_400);
            return;
        }
    };
    let path_query = if remainder.is_empty() {
        "/".to_string()
    } else if remainder.starts_with('?') {
        format!("/{remainder}")
    } else {
        remainder.to_string()
    };
    if path_query.chars().any(|c| c.is_control()) {
        let _ = client.write_all(STATUS_400);
        return;
    }

    if block_fn(&host) {
        send_403(&mut client, counters);
        return;
    }

    // Validate request framing and build the rewritten upstream head BEFORE any DNS/connect:
    // unsupported transfer encodings / upgrades / ambiguous Content-Length are rejected here.
    let (upstream_head, content_length) =
        match build_upstream_request(&method, &path_query, &host, port, &headers) {
            Ok(v) => v,
            Err(detail) => {
                send_400_with_body(&mut client, detail);
                return;
            }
        };

    if port == local_port
        && (host.eq_ignore_ascii_case("localhost")
            || host.parse::<IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false))
    {
        let _ = client.write_all(STATUS_400);
        return;
    }
    let ips = match resolve_host(&host, resolve_fn) {
        Ok(v) => v,
        Err(_) => {
            let _ = client.write_all(STATUS_502);
            return;
        }
    };
    if is_self_loop(&host, port, local_port, &ips) {
        let _ = client.write_all(STATUS_400);
        return;
    }
    let mut up = match connect_upstream(&ips, port) {
        Some(s) => s,
        None => {
            let _ = client.write_all(STATUS_502);
            return;
        }
    };

    let _ = up.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = up.set_read_timeout(Some(Duration::from_millis(400)));
    let _ = client.set_read_timeout(Some(Duration::from_millis(300)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(5)));

    if up.write_all(&upstream_head).is_err() {
        return;
    }
    let mut already = initial_body.len() as u64;
    if already > content_length {
        already = content_length;
    }
    if already > 0 && up.write_all(&initial_body[..already as usize]).is_err() {
        return;
    }
    let body_start = Instant::now();
    while already < content_length {
        if stop.load(Ordering::SeqCst) || ext_stop.load(Ordering::SeqCst) {
            return;
        }
        let want = ((content_length - already).min(16384)) as usize;
        let mut buf = vec![0u8; want];
        match client.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => {
                if up.write_all(&buf[..n]).is_err() {
                    return;
                }
                already += n as u64;
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                if body_start.elapsed() > Duration::from_secs(10) {
                    return;
                }
            }
            Err(_) => return,
        }
    }

    let mut last_rx = Instant::now();
    let mut rbuf = [0u8; 16384];
    loop {
        if stop.load(Ordering::SeqCst) || ext_stop.load(Ordering::SeqCst) {
            break;
        }
        match up.read(&mut rbuf) {
            Ok(0) => break,
            Ok(n) => {
                if client.write_all(&rbuf[..n]).is_err() {
                    break;
                }
                last_rx = Instant::now();
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                if last_rx.elapsed() > Duration::from_secs(15) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = client.flush();
    let _ = client.shutdown(Shutdown::Both);
}

fn relay_tunnel(
    mut client: TcpStream,
    mut up: TcpStream,
    initial_body: Vec<u8>,
    stop: &AtomicBool,
    ext_stop: &AtomicBool,
) {
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = client.set_nonblocking(true);
    let _ = up.set_nonblocking(true);

    // Bytes the client piggybacked right after the CONNECT header block were already consumed by
    // read_headers(). They must be the first bytes written to upstream (before anything read
    // later), e.g. the TLS ClientHello, otherwise the first flight of the tunnelled protocol is lost.
    let mut pending_c2u: Vec<u8> = initial_body;
    let mut pending_u2c: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 16384];
    let mut c_open = true;
    let mut u_open = true;
    let mut c_fin_sent = false;
    let mut u_fin_sent = false;
    let mut last_active = Instant::now();

    'outer: loop {
        if stop.load(Ordering::SeqCst) || ext_stop.load(Ordering::SeqCst) {
            break;
        }
        if last_active.elapsed() > TUNNEL_IDLE_TIMEOUT {
            break;
        }
        let mut progressed = false;

        if c_open && pending_c2u.len() < 131072 {
            match client.read(&mut tmp) {
                Ok(0) => {
                    c_open = false;
                    progressed = true;
                }
                Ok(n) => {
                    pending_c2u.extend_from_slice(&tmp[..n]);
                    last_active = Instant::now();
                    progressed = true;
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break 'outer,
            }
        }
        while !pending_c2u.is_empty() {
            match up.write(&pending_c2u) {
                Ok(0) => break 'outer,
                Ok(n) => {
                    pending_c2u.drain(..n);
                    last_active = Instant::now();
                    progressed = true;
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break 'outer,
            }
        }

        if u_open && pending_u2c.len() < 131072 {
            match up.read(&mut tmp) {
                Ok(0) => {
                    u_open = false;
                    progressed = true;
                }
                Ok(n) => {
                    pending_u2c.extend_from_slice(&tmp[..n]);
                    last_active = Instant::now();
                    progressed = true;
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break 'outer,
            }
        }
        while !pending_u2c.is_empty() {
            match client.write(&pending_u2c) {
                Ok(0) => break 'outer,
                Ok(n) => {
                    pending_u2c.drain(..n);
                    last_active = Instant::now();
                    progressed = true;
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break 'outer,
            }
        }

        if !c_open && pending_c2u.is_empty() && !c_fin_sent {
            let _ = up.shutdown(Shutdown::Write);
            c_fin_sent = true;
        }
        if !u_open && pending_u2c.is_empty() && !u_fin_sent {
            let _ = client.shutdown(Shutdown::Write);
            u_fin_sent = true;
        }
        if !c_open && !u_open && pending_c2u.is_empty() && pending_u2c.is_empty() {
            break;
        }
        if !progressed {
            thread::sleep(Duration::from_millis(5));
        } else {
            thread::sleep(Duration::from_millis(1));
        }
    }
    let _ = client.shutdown(Shutdown::Both);
    let _ = up.shutdown(Shutdown::Both);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    fn mock_resolve(host: &str) -> Result<Vec<IpAddr>, String> {
        if host == "blocked.test" || host == "ads.example.com" || host == "http-block.test" {
            return Ok(vec!["127.0.0.1".parse().unwrap()]);
        }
        if host == "localhost" || host == "example.com" || host.ends_with(".test") {
            return Ok(vec!["127.0.0.1".parse().unwrap()]);
        }
        Err(format!("unknown host {host}"))
    }

    fn start_test_proxy(
        max_conns: usize,
        blocklist: &[&str],
    ) -> (HttpProxyHandle, Arc<AtomicUsize>) {
        let resolve_calls = Arc::new(AtomicUsize::new(0));
        let rc = Arc::clone(&resolve_calls);
        let list: Vec<String> = blocklist.iter().map(|s| s.to_string()).collect();
        let handle = HttpProxyHandle::start(
            HttpProxyConfig { bind_port: 0, max_conns },
            Arc::new(AtomicBool::new(false)),
            Arc::new(move |host: &str| list.iter().any(|b| b == host)),
            Arc::new(move |host: &str| {
                rc.fetch_add(1, Ordering::SeqCst);
                mock_resolve(host)
            }),
        )
        .expect("start proxy");
        (handle, resolve_calls)
    }

    fn read_http_head(stream: &mut TcpStream) -> Vec<u8> {
        let mut out = Vec::new();
        let mut one = [0u8; 1];
        while find_double_crlf(&out).is_none() && out.len() < 65536 {
            let n = stream.read(&mut one).expect("read head byte");
            if n == 0 {
                break;
            }
            out.push(one[0]);
        }
        out
    }

    fn read_to_end_with_limit(stream: &mut TcpStream, limit: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        while out.len() < limit {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(_) => break,
            }
        }
        out
    }

    #[test]
    fn default_config_and_local_port() {
        let d = HttpProxyConfig::default();
        assert_eq!(d.bind_port, 15380);
        assert_eq!(d.max_conns, 128);
        let (h, _) = start_test_proxy(16, &[]);
        assert!(h.local_port() > 0);
        assert_eq!(h.stats().active_conns, 0);
        assert_eq!(h.stats().blocked_total, 0);
        h.shutdown();
    }

    #[test]
    fn connect_tunnel_bidirectional_bytes() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut total = Vec::new();
            let mut buf = [0u8; 8192];
            // Read until peer half-closes, echoing as we go (bidirectional streaming).
            loop {
                match s.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        s.write_all(&buf[..n]).unwrap();
                        total.extend_from_slice(&buf[..n]);
                        if total.len() >= 120_000 {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = s.shutdown(Shutdown::Write);
        });

        let (h, _) = start_test_proxy(32, &[]);
        let mut c = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(
            format!("CONNECT Example.COM.:{up_port} HTTP/1.1\r\nHost: example.com\r\n\r\n").as_bytes(),
        )
        .unwrap();
        let head = read_http_head(&mut c);
        assert!(std::str::from_utf8(&head).unwrap().starts_with("HTTP/1.1 200 Connection Established"));

        // Payload larger than socket buffer to exercise partial nonblocking writes.
        let payload: Vec<u8> = (0..120_000usize).map(|i| ((i * 37 + 11) % 251) as u8).collect();
        let mut writer_c = c.try_clone().unwrap();
        let writer = thread::spawn(move || {
            writer_c.write_all(&payload).unwrap();
            let _ = writer_c.shutdown(Shutdown::Write);
        });
        let echoed = read_to_end_with_limit(&mut c, 120_000);
        writer.join().unwrap();
        assert_eq!(echoed.len(), 120_000);
        assert_eq!(echoed, (0..120_000usize).map(|i| ((i * 37 + 11) % 251) as u8).collect::<Vec<u8>>());
        drop(c);
        h.shutdown();
        srv.join().unwrap();
    }

    #[test]
    fn connect_blocked_returns_403_without_resolving() {
        let (h, resolve_calls) = start_test_proxy(16, &["ads.example.com"]);
        let mut c = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c.write_all(b"CONNECT ads.example.com:443 HTTP/1.1\r\nHost: ads.example.com\r\n\r\n").unwrap();
        let resp = read_to_end_with_limit(&mut c, 8192);
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 403 Forbidden"), "got: {text}");
        assert!(text.contains("X-MemTide-Blocked: 1"));
        assert!(text.contains("Connection: close"));
        assert!(text.contains("Content-Length: "));
        assert_eq!(resolve_calls.load(Ordering::SeqCst), 0, "must not resolve blocked host");
        let st = h.stats();
        assert_eq!(st.blocked_total, 1);
        assert!(st.accepted_total >= 1);
        drop(c);
        h.shutdown();
    }

    #[test]
    fn connect_self_loop_rejected() {
        let (h, _) = start_test_proxy(16, &[]);
        for target in [
            format!("127.0.0.1:{}", h.local_port()),
            format!("localhost:{}", h.local_port()),
        ] {
            let mut c = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            c.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).unwrap();
            let resp = read_to_end_with_limit(&mut c, 4096);
            assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400 Bad Request"));
        }
        h.shutdown();
    }

    #[test]
    fn parse_host_port_variants_ipv6_and_defaults() {
        assert_eq!(parse_host_port("example.com:443", 80), Some(("example.com".to_string(), 443)));
        assert_eq!(parse_host_port("Example.COM.", 443), Some(("example.com".to_string(), 443)));
        assert_eq!(parse_host_port("[2001:db8::1]:443", 80), Some(("2001:db8::1".to_string(), 443)));
        assert_eq!(parse_host_port("[2001:DB8::1]", 443), Some(("2001:db8::1".to_string(), 443)));
        assert_eq!(parse_host_port("http://x", 80), None);
        assert_eq!(parse_host_port("example.com:0", 80), None);
        assert_eq!(parse_host_port("example.com:", 80), None);
        assert_eq!(parse_host_port("example.com:44a", 80), None);
        assert_eq!(parse_host_port("exa mple.com:80", 80), None);
        assert_eq!(parse_host_port("example.com:80\r\nX: y", 80), None);
        assert_eq!(parse_host_port("", 80), None);
    }

    #[test]
    fn rejects_invalid_targets_and_origin_form() {
        let (h, _) = start_test_proxy(16, &[]);
        for req in [
            "CONNECT example.test:0 HTTP/1.1\r\nHost: x\r\n\r\n".to_string(),
            "CONNECT example.test:99999 HTTP/1.1\r\nHost: x\r\n\r\n".to_string(),
            "GET /origin HTTP/1.1\r\nHost: example.test\r\n\r\n".to_string(),
            "GET https://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n".to_string(),
        ] {
            let mut c = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            c.write_all(req.as_bytes()).unwrap();
            let resp = read_to_end_with_limit(&mut c, 4096);
            assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400 Bad Request"), "req={req}");
        }
        h.shutdown();
    }

    #[test]
    fn http_absolute_get_rewrites_origin_form_and_strips_proxy_headers() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let (head, _body) = read_headers(&mut s).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK").unwrap();
            String::from_utf8(head).unwrap()
        });

        let (h, _) = start_test_proxy(16, &[]);
        let mut c = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(
            format!(
                "GET http://allowed.test:{up_port}/path?x=1 HTTP/1.1\r\nHost: allowed.test:{up_port}\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\nX-Keep: yes\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let resp = read_to_end_with_limit(&mut c, 8192);
        let text = String::from_utf8_lossy(&resp);
        assert!(text.ends_with("OK"), "resp: {text}");
        let upstream_req = srv.join().unwrap();
        let low = upstream_req.to_ascii_lowercase();
        assert!(upstream_req.starts_with("GET /path?x=1 HTTP/1.1\r\n"), "got: {upstream_req}");
        assert!(!low.contains("proxy-connection"), "got: {upstream_req}");
        assert!(!low.contains("keep-alive"), "got: {upstream_req}");
        assert!(low.contains("connection: close\r\n"));
        assert!(low.contains("x-keep: yes\r\n"), "header names are lowercased on forward: {upstream_req}");
        assert!(upstream_req.contains(&format!("Host: allowed.test:{up_port}\r\n")), "Host regenerated from target authority: {upstream_req}");
        assert_eq!(low.matches("host:").count(), 1, "exactly one Host header: {upstream_req}");
        h.shutdown();
    }

    #[test]
    fn http_post_body_forward_and_http_block() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let (_head, mut body) = read_headers(&mut s).unwrap();
            while body.len() < 5000 {
                let mut b = [0u8; 1024];
                let n = s.read(&mut b).unwrap();
                if n == 0 { break; }
                body.extend_from_slice(&b[..n]);
            }
            s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body.len()).as_bytes()).unwrap();
            body.len()
        });

        let (h, _) = start_test_proxy(16, &["http-block.test"]);
        let mut c = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let body = vec![b'z'; 5000];
        let head = format!("POST http://allowed.test:{up_port} HTTP/1.1\r\nContent-Length: 5000\r\n\r\n");
        // Send headers and first part separately to exercise remaining Content-Length loop.
        let split = head.len() + 1234;
        let mut full = head.into_bytes();
        full.extend_from_slice(&body);
        c.write_all(&full[..split]).unwrap();
        thread::sleep(Duration::from_millis(30));
        c.write_all(&full[split..]).unwrap();
        let resp = read_to_end_with_limit(&mut c, 8192);
        assert!(String::from_utf8_lossy(&resp).contains("5000\r\n"));
        assert_eq!(srv.join().unwrap(), 5000);

        let mut c2 = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
        c2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c2.write_all(format!("GET http://http-block.test:{up_port}/a HTTP/1.1\r\nHost: http-block.test\r\n\r\n").as_bytes()).unwrap();
        let resp2 = read_to_end_with_limit(&mut c2, 4096);
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 403 Forbidden"));
        assert!(String::from_utf8_lossy(&resp2).contains("X-MemTide-Blocked: 1"));
        h.shutdown();
    }

    #[test]
    fn oversized_header_rejected() {
        let (h, _) = start_test_proxy(16, &[]);
        let mut c = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let big = format!("CONNECT allowed.test:443 HTTP/1.1\r\nX-Pad: {}\r\n\r\n", "A".repeat(20 * 1024));
        c.write_all(big.as_bytes()).unwrap();
        let resp = read_to_end_with_limit(&mut c, 4096);
        assert!(resp.is_empty(), "oversized header must be closed without any response, got {} bytes", resp.len());
        assert_eq!(h.stats().accepted_total, 1);
        assert_eq!(h.stats().blocked_total, 0);
        h.shutdown();
    }

    #[test]
    fn max_conns_overflow_returns_503() {
        let (h, _) = start_test_proxy(2, &[]);
        let mut holders = Vec::new();
        for _ in 0..2 {
            let mut c = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
            c.write_all(b"CONNECT allowed.test:443 HTTP/1.1\r\nX-Hold: ").unwrap();
            holders.push(c);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while h.stats().active_conns < 2 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(h.stats().active_conns, 2);

        let mut extra = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
        extra.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        extra.write_all(b"CONNECT allowed.test:443 HTTP/1.1\r\n\r\n").unwrap();
        let resp = read_to_end_with_limit(&mut extra, 4096);
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 503 Service Unavailable"));
        drop(extra);
        drop(holders);
        h.shutdown();
    }

    #[test]
    fn shutdown_releases_port_immediately_for_rebind() {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let h = HttpProxyHandle::start(
            HttpProxyConfig { bind_port: port, max_conns: 8 },
            Arc::new(AtomicBool::new(false)),
            Arc::new(|_: &str| false),
            Arc::new(|_: &str| Ok(vec!["127.0.0.1".parse().unwrap()])),
        )
        .unwrap();
        assert_eq!(h.local_port(), port);
        h.shutdown();
        let rebound = TcpListener::bind(("127.0.0.1", port)).expect("must rebind immediately after shutdown");
        drop(rebound);

        // Drop without explicit shutdown must also release the listener.
        {
            let h2 = HttpProxyHandle::start(
                HttpProxyConfig { bind_port: port, max_conns: 8 },
                Arc::new(AtomicBool::new(false)),
                Arc::new(|_: &str| false),
                Arc::new(|_: &str| Ok(vec!["127.0.0.1".parse().unwrap()])),
            )
            .unwrap();
            assert_eq!(h2.local_port(), port);
        }
        let _ = TcpListener::bind(("127.0.0.1", port)).expect("must rebind after drop");
    }

    fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut s = seed;
        (0..len)
            .map(|_| {
                s = s
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (s >> 33) as u8
            })
            .collect()
    }

    fn read_exact_len(stream: &mut TcpStream, want: usize, timeout: Duration) -> Vec<u8> {
        let mut out = Vec::with_capacity(want);
        let mut buf = [0u8; 8192];
        let deadline = Instant::now() + timeout;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
        while out.len() < want && Instant::now() < deadline {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut
                        || e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        out
    }

    #[test]
    fn connect_piggybacked_initial_payload_marker_not_lost() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();

        // P1 fits (with the ~60 byte CONNECT head) inside the proxy's first 2048-byte read, so the
        // complete P1 lands in read_headers()'s leftover buffer and must be forwarded from there.
        let mut p1 = Vec::new();
        p1.extend_from_slice(b"[P1-BEGIN-MARKER-7f3a]");
        p1.extend(pseudo_random_bytes(1700, 0x1234_5678_9abc_def0));
        p1.extend_from_slice(b"[P1-END-MARKER-7f3a]");
        assert!(p1.len() < 1900);
        let mut p2 = Vec::new();
        p2.extend_from_slice(b"[P2-AFTER-200]");
        p2.extend(pseudo_random_bytes(700, 0x0fed_cba9_8765_4321));
        p2.extend_from_slice(b"[P2-END]");

        let want = p1.len() + p2.len();
        let srv = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let got = read_exact_len(&mut s, want, Duration::from_secs(5));
            s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            let _ = s.write_all(&got);
            let _ = s.shutdown(Shutdown::Write);
            got
        });

        let (h, _) = start_test_proxy(16, &[]);
        let mut c = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        c.set_write_timeout(Some(Duration::from_secs(8))).unwrap();
        let mut sendall =
            format!("CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n")
                .into_bytes();
        sendall.extend_from_slice(&p1);
        // ONE send: CONNECT head and the first tunnelled bytes (TLS ClientHello analogue).
        c.write_all(&sendall).unwrap();

        let head = read_http_head(&mut c);
        assert!(
            String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200 Connection Established"),
            "head: {:?}",
            String::from_utf8_lossy(&head)
        );

        // Only now send P2; upstream must see P1 completely, then P2.
        c.write_all(&p2).unwrap();

        let echoed = read_to_end_with_limit(&mut c, want);
        let mut expected = Vec::with_capacity(want);
        expected.extend_from_slice(&p1);
        expected.extend_from_slice(&p2);
        let got = srv.join().unwrap();
        assert_eq!(got.len(), want, "upstream must receive all P1+P2 bytes");
        assert_eq!(got, expected, "upstream byte order must be P1 then P2");
        assert_eq!(echoed.len(), want, "relay must return all echoed bytes");
        assert_eq!(echoed, expected, "reverse direction must pass bytes through unchanged");
        let _ = c.shutdown(Shutdown::Both);
        h.shutdown();
    }

    #[test]
    fn connect_piggybacked_large_payload_partial_drain() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();

        // > socket buffers: exercises partial nonblocking drains of the seeded leftover bytes.
        let mut p1 = Vec::new();
        p1.extend_from_slice(b"<P1:64K-HEADER-MARK>");
        p1.extend(pseudo_random_bytes(64 * 1024, 0xdead_beef_cafe_f00d));
        p1.extend_from_slice(b"<P1:END-MARK>");
        let p2 = pseudo_random_bytes(16 * 1024, 0x0102_0304_0506_0708);

        let want = p1.len() + p2.len();
        let srv = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let got = read_exact_len(&mut s, want, Duration::from_secs(8));
            s.set_write_timeout(Some(Duration::from_secs(8))).unwrap();
            let _ = s.write_all(&got);
            let _ = s.shutdown(Shutdown::Write);
            got
        });

        let (h, _) = start_test_proxy(16, &[]);
        let mut c = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        c.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut sendall =
            format!("CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n")
                .into_bytes();
        sendall.extend_from_slice(&p1);
        c.write_all(&sendall).unwrap();
        let head = read_http_head(&mut c);
        assert!(
            String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200 Connection Established"),
            "head: {:?}",
            String::from_utf8_lossy(&head)
        );
        c.write_all(&p2).unwrap();

        let echoed = read_to_end_with_limit(&mut c, want);
        let mut expected = Vec::with_capacity(want);
        expected.extend_from_slice(&p1);
        expected.extend_from_slice(&p2);
        let got = srv.join().unwrap();
        assert_eq!(got.len(), want, "upstream must receive all 64KiB P1 + 16KiB P2");
        assert_eq!(got, expected, "large P1 must precede P2 and be complete");
        assert_eq!(echoed.len(), want, "relay must return all echoed bytes");
        assert_eq!(echoed, expected, "reverse direction must pass bytes through unchanged");
        let _ = c.shutdown(Shutdown::Both);
        h.shutdown();
    }

    #[test]
    fn http_host_header_rewritten_from_absolute_authority() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let (head, _body) = read_headers(&mut s).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .unwrap();
            String::from_utf8(head).unwrap()
        });

        let (h, _) = start_test_proxy(16, &[]);
        let mut c = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // The absolute-form target is 127.0.0.1:<up_port>; the client sends spoofed Host headers.
        c.write_all(
            format!(
                "GET http://127.0.0.1:{up_port}/x HTTP/1.1\r\nHost: evil.example\r\nhost: evil2.example\r\nX-Business: keep\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let resp = read_to_end_with_limit(&mut c, 8192);
        assert!(String::from_utf8_lossy(&resp).ends_with("OK"));
        let upstream_req = srv.join().unwrap();
        let low = upstream_req.to_ascii_lowercase();
        assert!(upstream_req.starts_with("GET /x HTTP/1.1\r\n"), "got: {upstream_req}");
        assert!(
            !low.contains("evil.example") && !low.contains("evil2.example"),
            "spoofed Host leaked upstream: {upstream_req}"
        );
        assert_eq!(low.matches("host:").count(), 1, "exactly one Host header: {upstream_req}");
        assert!(
            upstream_req.contains(&format!("Host: 127.0.0.1:{up_port}\r\n")),
            "Host must be generated from the target authority: {upstream_req}"
        );
        assert!(low.contains("x-business: keep\r\n"));
        assert!(low.contains("connection: close\r\n"));
        h.shutdown();
    }

    #[test]
    fn http_hop_by_hop_headers_stripped_including_connection_listed() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let (head, _body) = read_headers(&mut s).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .unwrap();
            String::from_utf8(head).unwrap()
        });

        let (h, _) = start_test_proxy(16, &[]);
        let mut c = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = format!(
            "GET http://allowed.test:{up_port}/hop HTTP/1.1\r\nHost: allowed.test:{up_port}\r\nConnection: x-custom-hop, keep-alive, X-Other-Hop\r\nX-Custom-Hop: secret\r\nX-Other-Hop: secret2\r\nX-Business: visible\r\nKeep-Alive: timeout=5, max=100\r\nTE: trailers\r\nTrailer: X-Checksum\r\nProxy-Connection: x-another-hop\r\nX-Another-Hop: secret3\r\nProxy-Authenticate: Basic realm=\"x\"\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let resp = read_to_end_with_limit(&mut c, 8192);
        assert!(String::from_utf8_lossy(&resp).ends_with("OK"));
        let upstream_req = srv.join().unwrap();
        assert!(upstream_req.starts_with("GET /hop HTTP/1.1\r\n"), "got: {upstream_req}");
        assert!(!upstream_req.contains("secret"), "hop-by-hop values leaked: {upstream_req}");
        let header_lines: Vec<String> = upstream_req
            .split("\r\n")
            .skip(1)
            .filter(|l| !l.is_empty())
            .map(|l| l.to_ascii_lowercase())
            .collect();
        let names: Vec<&str> = header_lines
            .iter()
            .filter_map(|l| l.split_once(':').map(|(n, _)| n))
            .collect();
        for forbidden in [
            "x-custom-hop",
            "x-other-hop",
            "keep-alive",
            "te",
            "trailer",
            "proxy-connection",
            "x-another-hop",
            "proxy-authenticate",
            "proxy-authorization",
            "upgrade",
            "transfer-encoding",
        ] {
            assert!(
                !names.contains(&forbidden),
                "hop-by-hop header '{forbidden}' leaked upstream: {upstream_req}"
            );
        }
        assert_eq!(names.iter().filter(|n| **n == "connection").count(), 1, "only our Connection header: {upstream_req}");
        assert_eq!(names.iter().filter(|n| **n == "host").count(), 1, "only our Host header: {upstream_req}");
        assert!(header_lines.contains(&"x-business: visible".to_string()), "business header must survive: {upstream_req}");
        assert!(header_lines.contains(&"connection: close".to_string()), "our Connection header present: {upstream_req}");
        assert!(header_lines.contains(&format!("host: allowed.test:{up_port}")), "canonical Host: {upstream_req}");
        h.shutdown();
    }

    #[test]
    fn http_transfer_encoding_rejected_before_upstream_connect() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        upstream.set_nonblocking(true).unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let (h, resolve_calls) = start_test_proxy(16, &[]);
        for te_header in [
            "Transfer-Encoding: chunked\r\n",
            "Transfer-Encoding: identity\r\n",
            "Transfer-Encoding:\r\n",
            "transfer-encoding: gzip, chunked\r\n",
        ] {
            let mut c = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let req = format!(
                "POST http://allowed.test:{up_port}/upload HTTP/1.1\r\nHost: allowed.test:{up_port}\r\n{te_header}Content-Length: 999999\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
            );
            c.write_all(req.as_bytes()).unwrap();
            let resp = read_to_end_with_limit(&mut c, 8192);
            let text = String::from_utf8_lossy(&resp);
            assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"), "te={te_header:?} resp={text}");
            assert!(text.contains("Connection: close\r\n"), "te={te_header:?} resp={text}");
            assert!(text.contains("Content-Length: "), "te={te_header:?} resp={text}");
            assert!(text.contains("\r\n\r\n"), "must carry a short explanatory body: {text}");
            assert!(text.to_ascii_lowercase().contains("transfer-encoding"), "te={te_header:?} resp={text}");
            assert!(!text.contains("X-MemTide-Blocked"), "framing reject must not be counted as policy block: {text}");
        }
        assert_eq!(resolve_calls.load(Ordering::SeqCst), 0, "must reject before resolve_fn");
        assert!(upstream.accept().is_err(), "upstream must never receive a connection");
        assert_eq!(h.stats().blocked_total, 0);
        h.shutdown();
    }

    #[test]
    fn http_upgrade_rejected_before_upstream_connect() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        upstream.set_nonblocking(true).unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let (h, resolve_calls) = start_test_proxy(16, &[]);
        for upgrade_line in ["Upgrade: websocket\r\n", "Upgrade: h2c\r\n", "Upgrade:\r\n"] {
            let mut c = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let req = format!(
                "GET http://allowed.test:{up_port}/ws HTTP/1.1\r\nHost: allowed.test:{up_port}\r\nConnection: Upgrade\r\n{upgrade_line}Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            );
            c.write_all(req.as_bytes()).unwrap();
            let resp = read_to_end_with_limit(&mut c, 8192);
            let text = String::from_utf8_lossy(&resp);
            assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"), "upgrade={upgrade_line:?} resp={text}");
            assert!(text.contains("Connection: close\r\n"), "upgrade={upgrade_line:?} resp={text}");
            assert!(text.to_ascii_lowercase().contains("upgrade"), "upgrade={upgrade_line:?} resp={text}");
            assert!(!text.contains("X-MemTide-Blocked"), "framing reject must not be counted as policy block: {text}");
        }
        assert_eq!(resolve_calls.load(Ordering::SeqCst), 0, "must reject before resolve_fn");
        assert!(upstream.accept().is_err(), "upstream must never receive a connection");
        assert_eq!(h.stats().blocked_total, 0);
        h.shutdown();
    }

    #[test]
    fn http_conflicting_or_malformed_content_length_rejected_before_connect() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        upstream.set_nonblocking(true).unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let (h, resolve_calls) = start_test_proxy(16, &[]);
        let bad_headers = [
            "Content-Length: 10\r\nContent-Length: 20\r\n",
            "Content-Length: 10\r\nContent-Length: 10\r\nContent-Length: 11\r\n",
            "Content-Length: -1\r\n",
            "Content-Length: +5\r\n",
            "Content-Length: 1e3\r\n",
            "Content-Length: 10, 10\r\n",
            "Content-Length: \r\n",
            "Content-Length: 0x10\r\n",
            "Content-Length: 999999999999999999999999\r\n",
            "Content-Length: 33554433\r\n",
            "Connection: content-length\r\nContent-Length: 0\r\n",
        ];
        for bad in bad_headers {
            let mut c = TcpStream::connect(("127.0.0.1", h.local_port())).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let req = format!(
                "POST http://allowed.test:{up_port}/cl HTTP/1.1\r\nHost: allowed.test:{up_port}\r\n{bad}\r\n"
            );
            c.write_all(req.as_bytes()).unwrap();
            let resp = read_to_end_with_limit(&mut c, 8192);
            let text = String::from_utf8_lossy(&resp);
            assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"), "bad={bad:?} resp={text}");
            assert!(text.contains("Connection: close\r\n"), "bad={bad:?} resp={text}");
            assert!(text.to_ascii_lowercase().contains("content-length"), "reason should mention Content-Length: bad={bad:?} resp={text}");
            assert!(!text.contains("X-MemTide-Blocked"), "framing reject must not be counted as policy block: {text}");
        }
        assert_eq!(resolve_calls.load(Ordering::SeqCst), 0, "must reject before resolve_fn");
        assert!(upstream.accept().is_err(), "upstream must never receive a connection");
        assert_eq!(h.stats().blocked_total, 0);
        h.shutdown();
    }

    #[test]
    fn build_request_canonical_host_single_content_length_and_default_port() {
        let headers: Vec<(String, String)> = vec![
            ("host".into(), "evil.example".into()),
            ("host".into(), "evil2.example".into()),
            ("content-length".into(), "10".into()),
            ("content-length".into(), "10".into()),
            ("x-business".into(), "yes".into()),
        ];
        // Non-default port: Host carries host:port, duplicates collapsed to one numeric CL.
        let (head, cl) = build_upstream_request("POST", "/p?q=1", "allowed.test", 8080, &headers).unwrap();
        let text = String::from_utf8(head).unwrap();
        assert_eq!(cl, 10);
        assert!(text.starts_with("POST /p?q=1 HTTP/1.1\r\n"));
        assert!(!text.contains("evil"), "spoofed host dropped: {text}");
        assert!(text.contains("Host: allowed.test:8080\r\n"), "Host from authority: {text}");
        assert_eq!(text.to_ascii_lowercase().matches("content-length:").count(), 1, "single canonical CLI: {text}");
        assert!(text.contains("Content-Length: 10\r\n"));
        assert!(text.contains("x-business: yes\r\n"));
        assert!(text.ends_with("Connection: close\r\n\r\n"));

        // Default port 80: elided from Host.
        let (head, cl) = build_upstream_request("GET", "/", "allowed.test", 80, &[]).unwrap();
        let text = String::from_utf8(head).unwrap();
        assert_eq!(cl, 0);
        assert!(text.contains("Host: allowed.test\r\n"), "default port 80 elided: {text}");
        assert!(!text.to_ascii_lowercase().contains("content-length:"), "no CL emitted when client sent none: {text}");

        // IPv6 target authority is bracketed.
        assert_eq!(format_host_header("2001:db8::1", 80), "[2001:db8::1]");
        assert_eq!(format_host_header("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(format_host_header("127.0.0.1", 80), "127.0.0.1");
        assert_eq!(format_host_header("127.0.0.1", 54321), "127.0.0.1:54321");
        assert_eq!(format_host_header("example.com", 80), "example.com");
        assert_eq!(format_host_header("example.com", 8080), "example.com:8080");
        let (head, _) = build_upstream_request("GET", "/", "2001:db8::1", 8080, &[]).unwrap();
        assert!(String::from_utf8(head).unwrap().contains("Host: [2001:db8::1]:8080\r\n"));
    }
}
