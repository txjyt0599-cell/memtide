//! 进程工作集修剪与协作释放
//!
//! - `trim_process_with`：对单个进程调用 `EmptyWorkingSet`；支持校验 `expected_name` 与
//!   `expected_creation_time`（防 PID 复用 TOCTOU），并与 `policy::build_plan` 共用同一份
//!   `shared_gate_allows` 闸门（同时约束共享占比 >= `SharedRatioThreshold` 且私有工作集
//!   <= `MaxSafePrivateWsMb`）。
//!   口径诚实：`EmptyWorkingSet` 会移除工作集里所有可移除页（包含剩余私有页），因此安全模式
//!   结果诚实标注 `mode="shared_dominant"` 而非误导性的 `"shared_only"`。
//! - `comfy_free`：先请求 `GET {base_url}/queue` 确认 `queue_running`/`queue_pending` 均为空，
//!   空闲时再发 `POST {base_url}/free` 并完整读完响应体再关闭连接（防 aiohttp 连接重置日志）。
//!   严格限制仅访问回环 `http://localhost` / `http://127.0.0.1`。

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use windows_sys::Win32::System::ProcessStatus::EmptyWorkingSet;
use windows_sys::Win32::System::Threading::{
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
};

use crate::proc_util::{
    OwnedHandle, open_process, query_image_name, query_memory_counters, query_process_times,
};

#[derive(Debug, Clone, Default, Serialize)]
pub struct TrimResult {
    pub pid: u32,
    pub name: String,
    pub ok: bool,
    pub ws_before: u64,
    pub ws_after: u64,
    pub shared_before: u64,
    pub private_before: u64,
    pub private_commit_before: u64,
    pub private_commit_after: u64,
    pub page_faults_before: u32,
    pub page_faults_after: u32,
    /// "shared_dominant" | "full" | "skipped_private" | "skipped_private_cap" | "skipped_small" | "denied"
    pub mode: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ComfyFreeResult {
    pub ok: bool,
    pub detail: String,
}

/// 单进程修剪请求（由 `policy` 规划层传入，确保规划闸门与执行闸门 100% 同口径）。
#[derive(Debug, Clone)]
pub struct TrimRequest {
    pub pid: u32,
    pub expected_name: Option<String>,
    pub expected_creation_time: Option<u64>,
    pub allow_private: bool,
    pub min_ws_bytes: u64,
    pub bypass_min_ws: bool,
    pub shared_ratio_threshold: u32,
    /// 安全模式下允许顺带换出的私有工作集绝对上限（字节）；0 表示不设上限。
    pub max_safe_private_ws_bytes: u64,
}

/// 统一共享占比（未舍入原始百分比，供 policy 与 trim 共用比较，避免四舍五入分歧）。
pub fn shared_ratio_raw(ws: u64, shared: u64) -> f64 {
    if ws == 0 {
        0.0
    } else {
        shared as f64 / ws as f64 * 100.0
    }
}

/// 统一安全修剪闸门（policy 与 trim 唯一判定源）：
/// 1) 共享占比 >= threshold；
/// 2) 若 `max_safe_private_ws_bytes > 0`，私有工作集不得超过该绝对上限。
pub fn shared_gate_allows(
    ws: u64,
    shared: u64,
    private_ws: u64,
    shared_ratio_threshold: u32,
    max_safe_private_ws_bytes: u64,
) -> Result<(), &'static str> {
    let threshold = shared_ratio_threshold.min(100) as f64;
    if shared_ratio_raw(ws, shared) < threshold {
        return Err("skipped_private");
    }
    if max_safe_private_ws_bytes > 0 && private_ws > max_safe_private_ws_bytes {
        return Err("skipped_private_cap");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 单进程工作集修剪
// ---------------------------------------------------------------------------

fn open_trim_handle(pid: u32) -> Result<OwnedHandle, u32> {
    let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA;
    if let Some(h) = open_process(pid, access) {
        return Ok(h);
    }
    let last_err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
    let access2 = PROCESS_QUERY_INFORMATION | PROCESS_SET_QUOTA;
    if let Some(h) = open_process(pid, access2) {
        return Ok(h);
    }
    Err(last_err)
}

/// 带完整防 TOCTOU 校验与统一闸门的单进程修剪。
pub fn trim_process_with(req: &TrimRequest) -> TrimResult {
    let mut res = TrimResult { pid: req.pid, ..Default::default() };
    if req.pid == 0 || req.pid == 4 {
        res.mode = "denied".into();
        res.error = Some("protected_pid".into());
        return res;
    }
    let handle = match open_trim_handle(req.pid) {
        Ok(h) => h,
        Err(err) => {
            res.mode = "denied".into();
            res.error = Some(format!("open_process_failed:{err}"));
            return res;
        }
    };
    res.name = query_image_name(handle.0);

    // PID 复用校验：核对映像名与进程创建时间，防规划到执行之间 PID 被复用
    if let Some(exp_name) = &req.expected_name
        && !exp_name.is_empty()
        && !res.name.eq_ignore_ascii_case(exp_name)
    {
        res.mode = "denied".into();
        res.error = Some("pid_name_mismatch".into());
        return res;
    }
    if let Some(exp_ct) = req.expected_creation_time
        && exp_ct != 0
    {
        let actual_ct = query_process_times(handle.0).map_or(0, |t| t.creation_100ns);
        if actual_ct != exp_ct {
            res.mode = "denied".into();
            res.error = Some("pid_creation_time_mismatch".into());
            return res;
        }
    }

    let Some(mem) = query_memory_counters(handle.0) else {
        res.mode = "denied".into();
        res.error = Some("query_memory_failed".into());
        return res;
    };
    res.ws_before = mem.ws;
    res.private_before = mem.private_ws;
    res.shared_before = mem.ws.saturating_sub(mem.private_ws);
    res.private_commit_before = mem.private_bytes;
    res.private_commit_after = mem.private_bytes;
    res.page_faults_before = mem.page_faults;
    res.page_faults_after = mem.page_faults;

    if !req.bypass_min_ws && mem.ws < req.min_ws_bytes {
        res.mode = "skipped_small".into();
        res.ok = false;
        return res;
    }
    if !req.allow_private
        && let Err(reason) = shared_gate_allows(
            mem.ws,
            res.shared_before,
            mem.private_ws,
            req.shared_ratio_threshold,
            req.max_safe_private_ws_bytes,
        )
    {
        res.mode = reason.into();
        res.ok = false;
        return res;
    }

    // SAFETY: handle 有效且带 PROCESS_SET_QUOTA；EmptyWorkingSet 仅作用于该进程工作集。
    let ok = unsafe { EmptyWorkingSet(handle.0) };
    if ok == 0 {
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
        res.mode = "denied".into();
        res.ok = false;
        res.error = Some(format!("empty_working_set_failed:{err}"));
        return res;
    }
    res.ok = true;
    res.mode = if req.allow_private { "full" } else { "shared_dominant" }.into();
    if let Some(after) = query_memory_counters(handle.0) {
        res.ws_after = after.ws;
        res.private_commit_after = after.private_bytes;
        res.page_faults_after = after.page_faults;
    }
    res
}

// ---------------------------------------------------------------------------
// ComfyUI 协作释放客户端（只访问回环地址；先查 /queue 再发 /free）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct LoopbackUrl {
    addr: SocketAddr,
    /// 不含末尾 `/` 的路径前缀（如 `""` 或 `"/api"`）
    prefix: String,
    host_header: String,
}

fn parse_loopback_url(base_url: &str) -> Result<LoopbackUrl, String> {
    let raw = base_url.trim();
    if raw.is_empty() {
        return Err("empty_url".into());
    }
    if raw.chars().any(|c| !c.is_ascii() || c.is_ascii_control() || c == ' ') {
        return Err("invalid_url_characters".into());
    }
    let Some(rest) = raw.strip_prefix("http://") else {
        if raw.starts_with("https://") {
            return Err("unsupported_scheme:https_not_allowed".into());
        }
        return Err("unsupported_scheme:only_http_loopback_allowed".into());
    };
    if rest.contains('@') {
        return Err("userinfo_not_allowed".into());
    }
    if rest.contains('?') || rest.contains('#') {
        return Err("query_or_fragment_not_allowed".into());
    }
    let (authority, path_part) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("missing_host".into());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.len() > 5 {
                return Err("invalid_port".into());
            }
            let port: u16 = p.parse().map_err(|_| "invalid_port".to_string())?;
            if port == 0 {
                return Err("invalid_port".into());
            }
            (h, port)
        }
        None => (authority, 80u16),
    };
    let host_lc = host.to_ascii_lowercase();
    if host_lc != "localhost" && host_lc != "127.0.0.1" {
        return Err("loopback_only".into());
    }
    let prefix = path_part.trim_end_matches('/');
    if !prefix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~' | b'%'))
    {
        return Err("invalid_path".into());
    }
    Ok(LoopbackUrl {
        addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        prefix: prefix.to_string(),
        host_header: format!("{host_lc}:{port}"),
    })
}

/// 从合法的回环 `ComfyUiUrl` 提取监听端口（供 `policy` 反查监听 PID）。
pub fn comfy_port_from_url(base_url: &str) -> Option<u16> {
    parse_loopback_url(base_url).ok().map(|u| u.addr.port())
}

/// 发起一次回环 HTTP/1.1 请求，并完整读完响应头与响应体（上限 64 KiB），避免提前断连触发对端 RST。
fn loopback_http_request(
    url: &LoopbackUrl,
    method: &str,
    subpath: &str,
    body: Option<&str>,
    timeout: Duration,
) -> Result<(u16, String, String), String> {
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&url.addr, timeout)
        .map_err(|e| format!("connect_failed:{e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let full_path = format!("{}{}", url.prefix, subpath);
    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\nUser-Agent: memtide\r\n",
        url.host_header
    );
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    req.push_str("\r\n");
    if let Err(e) = stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.write_all(payload.as_bytes()))
        .and_then(|_| stream.flush())
    {
        return Err(format!("write_failed:{e}"));
    }

    const MAX_RESP: usize = 64 * 1024;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 2048];
    let mut head_end: Option<usize> = None;
    let mut content_len: Option<usize> = None;

    loop {
        if Instant::now() >= deadline {
            if raw.is_empty() {
                return Err("read_failed:timeout".into());
            }
            break;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        let _ = stream.set_read_timeout(Some(rem.max(Duration::from_millis(10))));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_RESP.saturating_sub(raw.len()));
                raw.extend_from_slice(&chunk[..take]);
                if head_end.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    head_end = Some(pos + 4);
                    let head_str = String::from_utf8_lossy(&raw[..pos]);
                    for line in head_str.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse::<usize>().ok();
                        }
                    }
                }
                if let (Some(he), Some(cl)) = (head_end, content_len)
                    && raw.len() >= he.saturating_add(cl)
                {
                    break;
                }
                if raw.len() >= MAX_RESP {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                if raw.is_empty() {
                    return Err(format!("read_failed:{e}"));
                }
                break;
            }
        }
    }

    let split = head_end.unwrap_or(raw.len());
    let head_text = String::from_utf8_lossy(&raw[..split]);
    let status_line = head_text.lines().next().unwrap_or("").trim().to_string();
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            let short: String = status_line.chars().take(160).collect();
            format!("invalid_response:{short}")
        })?;
    let body_bytes = if let Some(he) = head_end {
        let b = &raw[he..];
        match content_len {
            Some(cl) => &b[..cl.min(b.len())],
            None => b,
        }
    } else {
        &[]
    };
    let resp_body = String::from_utf8_lossy(body_bytes).into_owned();
    Ok((code, status_line, resp_body))
}

/// 查询 ComfyUI `GET /queue` 确认队列是否完全空闲（`queue_running` 与 `queue_pending` 均为空数组）。
pub fn comfy_check_queue_idle(base_url: &str, timeout_ms: u64) -> Result<bool, String> {
    let url = parse_loopback_url(base_url)?;
    let timeout = Duration::from_millis(if timeout_ms == 0 {
        3000
    } else {
        timeout_ms.clamp(50, 30_000)
    });
    let (code, status_line, body) = loopback_http_request(&url, "GET", "/queue", None, timeout)?;
    if !(200..300).contains(&code) {
        let short: String = status_line.chars().take(120).collect();
        return Err(format!("http_status_{code}: {short}"));
    }
    let v: Value = serde_json::from_str(&body).map_err(|_| "invalid_queue_json".to_string())?;
    let running = v
        .get("queue_running")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing_queue_running".to_string())?;
    let pending = v
        .get("queue_pending")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing_queue_pending".to_string())?;
    Ok(running.is_empty() && pending.is_empty())
}

/// 调用 ComfyUI 协作释放：
/// 先查 `GET /queue` 确认队列空闲（防纯 GPU 低 CPU 出图时误触），空闲后再 `POST /free`。
/// - `unload_models = false`（默认）：仅释放 ComfyUI 缓存（`free_memory=true, unload_models=false`），保留已加载模型；
/// - `unload_models = true`（需显式开启）：同时请求卸载已加载模型权重。
pub fn comfy_free(base_url: &str, timeout_ms: u64, unload_models: bool) -> ComfyFreeResult {
    let url = match parse_loopback_url(base_url) {
        Ok(u) => u,
        Err(e) => return ComfyFreeResult { ok: false, detail: e },
    };
    let timeout = Duration::from_millis(if timeout_ms == 0 {
        5000
    } else {
        timeout_ms.clamp(50, 60_000)
    });
    match comfy_check_queue_idle(base_url, timeout_ms) {
        Ok(true) => {}
        Ok(false) => {
            return ComfyFreeResult {
                ok: false,
                detail: "comfy_queue_busy".into(),
            };
        }
        Err(e) => {
            return ComfyFreeResult {
                ok: false,
                detail: format!("queue_check_failed:{e}"),
            };
        }
    }

    let body = if unload_models {
        r#"{"unload_models":true,"free_memory":true}"#
    } else {
        r#"{"unload_models":false,"free_memory":true}"#
    };
    match loopback_http_request(&url, "POST", "/free", Some(body), timeout) {
        Ok((code, status_line, _)) if (200..300).contains(&code) => ComfyFreeResult {
            ok: true,
            detail: status_line,
        },
        Ok((code, status_line, _)) => {
            let short: String = status_line.chars().take(160).collect();
            ComfyFreeResult {
                ok: false,
                detail: format!("http_status_{code}: {short}"),
            }
        }
        Err(e) => ComfyFreeResult { ok: false, detail: e },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    /// 起一个可处理最多 `max_reqs` 次请求的本地假 ComfyUI 服务（支持 /queue 与 /free）。
    fn fake_comfy(
        queue_resp: &'static str,
        free_resp: &'static str,
        max_reqs: usize,
    ) -> (String, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..max_reqs {
                let (mut sock, _) = listener.accept().expect("accept");
                let _ = sock.set_read_timeout(Some(Duration::from_millis(1500)));
                let mut data = Vec::new();
                let mut buf = [0u8; 512];
                loop {
                    match sock.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            data.extend_from_slice(&buf[..n]);
                            let text = String::from_utf8_lossy(&data);
                            if let Some(idx) = text.find("\r\n\r\n") {
                                let head_len = idx + 4;
                                let cl = text[..idx]
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        if k.eq_ignore_ascii_case("content-length") {
                                            v.trim().parse::<usize>().ok()
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or(0);
                                if data.len() >= head_len + cl {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let req = String::from_utf8_lossy(&data).to_string();
                let resp = if req.starts_with("GET /queue") {
                    queue_resp
                } else {
                    free_resp
                };
                let _ = sock.write_all(resp.as_bytes());
                let _ = sock.flush();
                seen.push(req);
            }
            seen
        });
        (format!("http://127.0.0.1:{port}"), handle)
    }

    #[test]
    fn url_parser_accepts_only_loopback_http() {
        let u = parse_loopback_url("http://127.0.0.1:8188").unwrap();
        assert_eq!(u.addr, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8188));
        assert_eq!(u.prefix, "");
        assert_eq!(u.host_header, "127.0.0.1:8188");
        assert_eq!(comfy_port_from_url("http://localhost:8188/api/"), Some(8188));
        assert_eq!(comfy_port_from_url("http://127.0.0.1"), Some(80));
    }

    #[test]
    fn url_parser_rejects_non_loopback_and_injection() {
        for bad in [
            "https://127.0.0.1:8188",
            "http://192.168.1.10:8188",
            "http://example.com:8188",
            "http://127.0.0.1.evil.com:8188",
            "http://localhost.evil.com:8188",
            "http://user@127.0.0.1:8188",
            "http://127.0.0.1:8188/?x=1",
            "http://127.0.0.1:8188/#frag",
            "http://127.0.0.1:0",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:8188/a b",
            "http://127.0.0.1:8188/a\r\nX: y",
            "http://[::1]:8188",
            "localhost:8188",
            "",
        ] {
            assert!(parse_loopback_url(bad).is_err(), "应当拒绝: {bad:?}");
        }
        assert_eq!(parse_loopback_url("http://example.com").unwrap_err(), "loopback_only");
        assert_eq!(parse_loopback_url("https://localhost").unwrap_err(), "unsupported_scheme:https_not_allowed");
    }

    #[test]
    fn shared_gate_enforces_ratio_and_private_cap_identically() {
        let mb = 1024 * 1024u64;
        // 59.96% 不得因显示舍入绕过 60% 门槛
        assert_eq!(shared_gate_allows(10_000, 5_996, 4_004, 60, 64 * mb), Err("skipped_private"));
        // 61% 共享，但私有 WS 780MB 超过 64MB 绝对上限 → 拒绝
        assert_eq!(
            shared_gate_allows(2000 * mb, 1220 * mb, 780 * mb, 60, 64 * mb),
            Err("skipped_private_cap")
        );
        // 75% 共享且私有 WS 32MB <= 64MB → 放行
        assert_eq!(shared_gate_allows(128 * mb, 96 * mb, 32 * mb, 60, 64 * mb), Ok(()));
        // 上限 0 表示关闭绝对上限
        assert_eq!(shared_gate_allows(2000 * mb, 1220 * mb, 780 * mb, 60, 0), Ok(()));
    }

    #[test]
    fn comfy_free_defaults_to_cache_only_and_unloads_only_when_explicit() {
        let q_idle = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 39\r\nConnection: close\r\n\r\n{\"queue_running\":[],\"queue_pending\":[]}";
        let f_ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";

        // 默认仅释放缓存：unload_models 必须为 false，绝不隐式卸载已加载模型
        let (url_cache, h_cache) = fake_comfy(q_idle, f_ok, 2);
        let res_cache = comfy_free(&url_cache, 2000, false);
        assert!(res_cache.ok, "detail={}", res_cache.detail);
        let reqs_cache = h_cache.join().unwrap();
        assert_eq!(reqs_cache.len(), 2);
        assert!(reqs_cache[0].starts_with("GET /queue HTTP/1.1\r\n"));
        assert!(reqs_cache[1].starts_with("POST /free HTTP/1.1\r\n"));
        assert!(reqs_cache[1].contains(r#"{"unload_models":false,"free_memory":true}"#));

        // 显式开启卸载模型后：发送 unload_models=true
        let (url_unload, h_unload) = fake_comfy(q_idle, f_ok, 2);
        let res_unload = comfy_free(&url_unload, 2000, true);
        assert!(res_unload.ok, "detail={}", res_unload.detail);
        let reqs_unload = h_unload.join().unwrap();
        assert_eq!(reqs_unload.len(), 2);
        assert!(reqs_unload[1].contains(r#"{"unload_models":true,"free_memory":true}"#));
    }

    #[test]
    fn comfy_free_skips_when_queue_is_busy() {
        let q_busy = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\nConnection: close\r\n\r\n{\"queue_running\":[[1]],\"queue_pending\":[]}";
        let f_ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        let (url, handle) = fake_comfy(q_busy, f_ok, 1);
        let res = comfy_free(&url, 2000, false);
        assert!(!res.ok);
        assert_eq!(res.detail, "comfy_queue_busy");
        let reqs = handle.join().unwrap();
        assert_eq!(reqs.len(), 1, "队列忙时不得发 /free");
        assert!(reqs[0].starts_with("GET /queue HTTP/1.1\r\n"));
    }

    #[test]
    fn comfy_free_reports_http_error_status() {
        let q_idle = "HTTP/1.1 200 OK\r\nContent-Length: 39\r\nConnection: close\r\n\r\n{\"queue_running\":[],\"queue_pending\":[]}";
        let f_err = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (url, handle) = fake_comfy(q_idle, f_err, 2);
        let res = comfy_free(&url, 2000, false);
        assert!(!res.ok);
        assert!(res.detail.contains("http_status_503"), "detail={}", res.detail);
        let _ = handle.join();
    }

    #[test]
    fn comfy_free_rejects_non_loopback_without_connecting() {
        let res = comfy_free("http://192.168.1.10:8188", 1000, false);
        assert!(!res.ok);
        assert_eq!(res.detail, "loopback_only");
    }

    #[test]
    fn comfy_free_connection_refused_is_not_panic() {
        let res = comfy_free("http://127.0.0.1:1", 300, false);
        assert!(!res.ok);
        assert!(res.detail.contains("connect_failed"), "detail={}", res.detail);
    }

    #[test]
    fn trim_process_refuses_protected_pid_and_detects_mismatch() {
        let req = TrimRequest {
            pid: 0,
            expected_name: None,
            expected_creation_time: None,
            allow_private: true,
            min_ws_bytes: 0,
            bypass_min_ws: true,
            shared_ratio_threshold: 60,
            max_safe_private_ws_bytes: 0,
        };
        let r = trim_process_with(&req);
        assert!(!r.ok);
        assert_eq!(r.mode, "denied");
        assert_eq!(r.error.as_deref(), Some("protected_pid"));

        // 对自身进程传入错误期望名 → 在调 EmptyWorkingSet 前直接拒绝（安全只读）
        let mismatch = TrimRequest {
            pid: std::process::id(),
            expected_name: Some("definitely_not_this_process.exe".into()),
            expected_creation_time: None,
            allow_private: false,
            min_ws_bytes: 0,
            bypass_min_ws: true,
            shared_ratio_threshold: 60,
            max_safe_private_ws_bytes: 0,
        };
        let r2 = trim_process_with(&mismatch);
        assert!(!r2.ok);
        assert_eq!(r2.mode, "denied");
        assert_eq!(r2.error.as_deref(), Some("pid_name_mismatch"));

        // 对自身进程传入错误 creation_time → 同样在修剪前拒绝
        let ct_mismatch = TrimRequest {
            pid: std::process::id(),
            expected_name: None,
            expected_creation_time: Some(1),
            allow_private: false,
            min_ws_bytes: 0,
            bypass_min_ws: true,
            shared_ratio_threshold: 60,
            max_safe_private_ws_bytes: 0,
        };
        let r3 = trim_process_with(&ct_mismatch);
        assert!(!r3.ok);
        assert_eq!(r3.mode, "denied");
        assert_eq!(r3.error.as_deref(), Some("pid_creation_time_mismatch"));
    }
}
