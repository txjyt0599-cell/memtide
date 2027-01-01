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
    OwnedHandle, file_name_of, format_bytes, last_win32_error, open_process, query_image_name_ex,
    query_memory_counters_ex, query_process_times_ex, session_id_for_pid,
};

/// Win32 ERROR_ACCESS_DENIED / ERROR_INVALID_PARAMETER（OpenProcess 对不存在的 PID 返回后者）。
pub const WIN32_ACCESS_DENIED: u32 = 5;
pub const WIN32_INVALID_PARAMETER: u32 = 87;

/// 单进程修剪三分类（与 policy 的 trims_ok / trims_skipped / trims_failed 一一对应）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrimOutcome {
    Success,
    Skipped,
    Failed,
}

impl Default for TrimOutcome {
    fn default() -> Self {
        // 保守缺省：未判定一律按失败计，绝不被当成成功
        TrimOutcome::Failed
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TrimResult {
    pub pid: u32,
    pub name: String,
    pub ok: bool,
    /// 三分类唯一判定：success / skipped / failed（ok 仅为 outcome==Success 的便捷镜像）。
    pub outcome: TrimOutcome,
    /// 结束阶段："validate" | "open" | "identity" | "query" | "gate" | "trim" | "sample_after" | "done"
    pub stage: &'static str,
    /// 未测/不可得一律 None（JSON 为 null），绝不当 0 冒充已知。
    pub ws_before: Option<u64>,
    pub ws_after: Option<u64>,
    pub shared_before: Option<u64>,
    pub private_before: Option<u64>,
    pub private_commit_before: Option<u64>,
    pub private_commit_after: Option<u64>,
    pub page_faults_before: Option<u32>,
    pub page_faults_after: Option<u32>,
    /// "shared_dominant" | "full" | "skipped_private" | "skipped_private_cap" | "skipped_small" | "denied" | "skipped_exited" | "skipped_identity_changed"
    pub mode: String,
    pub error: Option<String>,
    /// 真实失败/已确认退出对应的 Win32 码（成功为 Some(0)）；策略跳过无码为 None。
    pub win32_code: Option<u32>,
    /// OpenProcess 两次尝试各自的实际 GetLastError（按尝试顺序），失败时保留各次错误。
    pub open_errors: Vec<u32>,
    /// 进程会话 ID（查询失败为 None → 展示为“未知”）。
    pub session_id: Option<u32>,
    /// 成功返回后再次采样失败时的 Win32 码（此时 ws_after 为 None，不虚报回收量）。
    pub sample_after_error: Option<u32>,
    /// 已脱敏单行中文诊断：名称+PID、会话、结果/原因、失败阶段、可得 Win32 码、工作集前→后。
    pub detail: String,
}

impl TrimResult {
    /// 真实权限拒绝（仅此类进入自动清理的有限退避）：打开句柄两次尝试均为 ERROR_ACCESS_DENIED，
    /// 或 EmptyWorkingSet 返回 ERROR_ACCESS_DENIED。策略跳过/已退出/身份变化/查询失败都不算。
    pub fn is_permission_denied(&self) -> bool {
        self.outcome == TrimOutcome::Failed
            && match self.stage {
                "open" => {
                    !self.open_errors.is_empty()
                        && self.open_errors.iter().all(|&c| c == WIN32_ACCESS_DENIED)
                }
                "trim" => self.win32_code == Some(WIN32_ACCESS_DENIED),
                _ => false,
            }
    }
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

/// 脱敏展示名：只取文件名部分，剔除控制/方向覆盖字符，折叠空白，限长 48 字符。
fn sanitize_display_name(raw: &str) -> String {
    let base = file_name_of(raw.trim());
    let mut out = String::new();
    let mut count = 0usize;
    let mut truncated = false;
    let mut prev_space = false;
    for ch in base.chars() {
        if matches!(ch, '\u{200b}' | '\u{2028}' | '\u{2029}' | '\u{202e}' | '\u{2066}'..='\u{2069}') {
            continue;
        }
        // 控制字符（换行/制表等）折叠为空格，避免单行诊断被注入换行或把词粘连
        let c = if ch.is_control() || ch.is_whitespace() { ' ' } else { ch };
        if c == ' ' {
            if prev_space || out.is_empty() {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        if count >= 48 {
            truncated = true;
            break;
        }
        out.push(c);
        count += 1;
    }
    let trimmed = out.trim_end();
    if trimmed.is_empty() {
        "未知名称".to_string()
    } else if truncated {
        format!("{trimmed}…")
    } else {
        trimmed.to_string()
    }
}

fn fmt_ws(v: Option<u64>) -> String {
    match v {
        Some(bytes) => format_bytes(bytes),
        None => "未知".to_string(),
    }
}

fn fmt_session(session_id: Option<u32>) -> String {
    session_id
        .map(|s| s.to_string())
        .unwrap_or_else(|| "未知".to_string())
}

fn win32_open_text(errors: &[u32]) -> String {
    let Some((first, rest)) = errors.split_first() else {
        return "Win32=—".to_string();
    };
    if rest.is_empty() {
        return format!("Win32={first}");
    }
    let retries = rest
        .iter()
        .map(|c| format!("Win32={c}"))
        .collect::<Vec<_>>()
        .join("，");
    format!("Win32={first}（重试 {retries}）")
}

#[allow(clippy::too_many_arguments)]
fn build_detail(
    pid: u32,
    raw_name: &str,
    session_id: Option<u32>,
    verdict: &str,
    reason: &str,
    win32_text: &str,
    ws_before: Option<u64>,
    ws_after: Option<u64>,
) -> String {
    format!(
        "{} (PID {}) · 会话 {} · {}：{} · {} · 工作集 {}→{}",
        sanitize_display_name(raw_name),
        pid,
        fmt_session(session_id),
        verdict,
        reason,
        win32_text,
        fmt_ws(ws_before),
        fmt_ws(ws_after),
    )
}

fn win32_text_for(code: u32) -> String {
    if code == 0 { "Win32=—".to_string() } else { format!("Win32={code}") }
}

impl TrimResult {
    #[allow(clippy::too_many_arguments)]
    fn finish(
        mut self,
        outcome: TrimOutcome,
        stage: &'static str,
        mode: &str,
        verdict: &str,
        reason: &str,
        win32_text: &str,
        error: Option<String>,
        win32_code: Option<u32>,
    ) -> TrimResult {
        self.ok = outcome == TrimOutcome::Success;
        self.outcome = outcome;
        self.stage = stage;
        self.mode = mode.to_string();
        self.error = error;
        self.win32_code = win32_code;
        self.detail = build_detail(
            self.pid,
            &self.name,
            self.session_id,
            verdict,
            reason,
            win32_text,
            self.ws_before,
            self.ws_after,
        );
        self
    }
}

/// 依次以两组权限尝试打开进程；两次都失败时按尝试顺序返回各自的实际 GetLastError。
fn open_trim_handle(pid: u32) -> Result<OwnedHandle, Vec<u32>> {
    let mut errors = Vec::with_capacity(2);
    for access in [
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA,
        PROCESS_QUERY_INFORMATION | PROCESS_SET_QUOTA,
    ] {
        if let Some(h) = open_process(pid, access) {
            return Ok(h);
        }
        errors.push(last_win32_error());
    }
    Err(errors)
}

/// 带完整防 TOCTOU 校验与统一闸门的单进程修剪。
///
/// 三分类口径（与 policy 统计/诊断/退避唯一对齐）：
/// - Success：EmptyWorkingSet 返回成功（后采样失败仍是成功，但 ws_after=None、不计回收量、不进回涨观察）；
/// - Skipped：执行期策略闸门（小工作集/共享占比/私有页上限）或安全跳过（进程已确认退出、身份已变化）；
/// - Failed：打开句柄失败（非“进程不存在”）、身份不可核实（查询失败/缺少可核对创建时间）、
///   内存计数查询失败、EmptyWorkingSet 返回失败等真实失败。
pub fn trim_process_with(req: &TrimRequest) -> TrimResult {
    let mut res = TrimResult { pid: req.pid, ..Default::default() };
    res.session_id = session_id_for_pid(req.pid);
    if req.pid == 0 || req.pid == 4 {
        res.name = req.expected_name.clone().unwrap_or_default();
        return res.finish(
            TrimOutcome::Failed,
            "validate",
            "denied",
            "失败",
            "受保护的系统 PID，拒绝操作（阶段 validate）",
            "Win32=—",
            Some("protected_pid".into()),
            None,
        );
    }
    let handle = match open_trim_handle(req.pid) {
        Ok(h) => h,
        Err(errors) => {
            // 展示名：优先计划期名称（此时尚未取得实际映像名）
            res.name = req.expected_name.clone().unwrap_or_default();
            let all_gone = !errors.is_empty()
                && errors.iter().all(|&c| c == WIN32_INVALID_PARAMETER);
            let primary = errors.first().copied();
            let code_text = win32_open_text(&errors);
            let err_codes = errors
                .iter()
                .map(|c| c.to_string())
                .collect::<Vec<_>>()
                .join("/");
            res.open_errors = errors;
            if all_gone {
                // OpenProcess 对不存在的 PID 返回 ERROR_INVALID_PARAMETER：已证实进程不存在（非失败）
                return res.finish(
                    TrimOutcome::Skipped,
                    "open",
                    "skipped_exited",
                    "跳过",
                    "进程已退出（打开句柄返回 ERROR_INVALID_PARAMETER，阶段 open，身份已不存在，未执行）",
                    &code_text,
                    Some("process_exited_before_trim".into()),
                    primary,
                );
            }
            let denied = !res.open_errors.is_empty()
                && res.open_errors.iter().all(|&c| c == WIN32_ACCESS_DENIED);
            let reason = if denied {
                "打开进程句柄被拒绝（ERROR_ACCESS_DENIED，两次权限尝试均失败，阶段 open）"
            } else {
                "打开进程句柄失败（两次权限尝试均失败，阶段 open）"
            };
            return res.finish(
                TrimOutcome::Failed,
                "open",
                "denied",
                "失败",
                reason,
                &code_text,
                Some(format!("open_process_failed:{err_codes}")),
                primary,
            );
        }
    };
    // 身份核验：映像名/创建时间任一读不到或缺失都视为身份不可核实 → 绝不执行
    match query_image_name_ex(handle.0) {
        Ok(name) => res.name = name,
        Err(code) => {
            res.name = req.expected_name.clone().unwrap_or_default();
            return res.finish(
                TrimOutcome::Failed,
                "identity",
                "denied",
                "失败",
                "无法读取进程映像名以核实身份（阶段 identity，未执行）",
                &win32_text_for(code),
                Some(format!("query_image_failed:{code}")),
                (code != 0).then_some(code),
            );
        }
    }
    if let Some(exp_name) = req.expected_name.as_deref()
        && !exp_name.is_empty()
        && !res.name.eq_ignore_ascii_case(exp_name)
    {
        return res.finish(
            TrimOutcome::Skipped,
            "identity",
            "skipped_identity_changed",
            "跳过",
            "进程身份已变化（映像名与计划不一致，阶段 identity，PID 可能已被复用，未执行）",
            "Win32=—",
            Some("pid_name_mismatch".into()),
            None,
        );
    }
    let exp_ct = req.expected_creation_time.unwrap_or(0);
    if exp_ct == 0 {
        return res.finish(
            TrimOutcome::Failed,
            "identity",
            "denied",
            "失败",
            "缺少可核对的进程创建时间，身份不可核实（阶段 identity，未执行）",
            "Win32=—",
            Some("identity_unverifiable".into()),
            None,
        );
    }
    match query_process_times_ex(handle.0) {
        Ok(times) if times.creation_100ns == exp_ct => {}
        Ok(_) => {
            return res.finish(
                TrimOutcome::Skipped,
                "identity",
                "skipped_identity_changed",
                "跳过",
                "进程身份已变化（创建时间与计划不一致，阶段 identity，PID 可能已被复用，未执行）",
                "Win32=—",
                Some("pid_creation_time_mismatch".into()),
                None,
            );
        }
        Err(code) => {
            return res.finish(
                TrimOutcome::Failed,
                "identity",
                "denied",
                "失败",
                "读取进程创建时间失败，身份不可核实（阶段 identity，未执行）",
                &win32_text_for(code),
                Some(format!("query_process_times_failed:{code}")),
                (code != 0).then_some(code),
            );
        }
    }
    let mem = match query_memory_counters_ex(handle.0) {
        Ok(m) => m,
        Err(code) => {
            return res.finish(
                TrimOutcome::Failed,
                "query",
                "denied",
                "失败",
                "读取进程内存计数失败（阶段 query，未执行）",
                &win32_text_for(code),
                Some(format!("query_memory_failed:{code}")),
                (code != 0).then_some(code),
            );
        }
    };
    let shared = mem.ws.saturating_sub(mem.private_ws);
    res.ws_before = Some(mem.ws);
    res.private_before = Some(mem.private_ws);
    res.shared_before = Some(shared);
    res.private_commit_before = Some(mem.private_bytes);
    res.page_faults_before = Some(mem.page_faults);

    if !req.bypass_min_ws && mem.ws < req.min_ws_bytes {
        let reason = format!(
            "低于最小工作集阈值（{} < {}，阶段 gate）",
            format_bytes(mem.ws),
            format_bytes(req.min_ws_bytes)
        );
        return res.finish(
            TrimOutcome::Skipped,
            "gate",
            "skipped_small",
            "策略跳过",
            &reason,
            "Win32=—",
            None,
            None,
        );
    }
    if !req.allow_private
        && let Err(gate) = shared_gate_allows(
            mem.ws,
            shared,
            mem.private_ws,
            req.shared_ratio_threshold,
            req.max_safe_private_ws_bytes,
        )
    {
        let reason = if gate == "skipped_private_cap" {
            format!(
                "私有工作集超过安全上限（{} > {}，阶段 gate）",
                format_bytes(mem.private_ws),
                format_bytes(req.max_safe_private_ws_bytes)
            )
        } else {
            format!(
                "共享占比低于阈值（{:.1}% < {}%，阶段 gate）",
                shared_ratio_raw(mem.ws, shared),
                req.shared_ratio_threshold.min(100)
            )
        };
        return res.finish(
            TrimOutcome::Skipped,
            "gate",
            gate,
            "策略跳过",
            &reason,
            "Win32=—",
            None,
            None,
        );
    }

    // SAFETY: handle 有效且带 PROCESS_SET_QUOTA；EmptyWorkingSet 仅作用于该进程工作集。
    let ok = unsafe { EmptyWorkingSet(handle.0) };
    if ok == 0 {
        let code = last_win32_error();
        let reason = if code == WIN32_ACCESS_DENIED {
            "EmptyWorkingSet 被拒绝（ERROR_ACCESS_DENIED，阶段 trim）"
        } else {
            "EmptyWorkingSet 返回失败（阶段 trim）"
        };
        return res.finish(
            TrimOutcome::Failed,
            "trim",
            "denied",
            "失败",
            reason,
            &win32_text_for(code),
            Some(format!("empty_working_set_failed:{code}")),
            (code != 0).then_some(code),
        );
    }
    let mode = if req.allow_private { "full" } else { "shared_dominant" };
    match query_memory_counters_ex(handle.0) {
        Ok(after) => {
            res.ws_after = Some(after.ws);
            res.private_commit_after = Some(after.private_bytes);
            res.page_faults_after = Some(after.page_faults);
            res.finish(
                TrimOutcome::Success,
                "done",
                mode,
                "成功",
                "EmptyWorkingSet 返回成功",
                "Win32=0",
                None,
                Some(0),
            )
        }
        Err(code) => {
            // API 已成功但后采样失败：仍算成功，但回收量未知（ws_after=None），不得虚报回收量或进入回涨观察
            res.sample_after_error = (code != 0).then_some(code);
            let reason = if code != 0 {
                format!("EmptyWorkingSet 返回成功，但修剪后采样失败（Win32={code}，回收量未知）")
            } else {
                "EmptyWorkingSet 返回成功，但修剪后采样失败（回收量未知）".to_string()
            };
            res.finish(
                TrimOutcome::Success,
                "sample_after",
                mode,
                "成功",
                &reason,
                "Win32=0",
                None,
                Some(0),
            )
        }
    }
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

    fn base_req(pid: u32) -> TrimRequest {
        TrimRequest {
            pid,
            expected_name: None,
            expected_creation_time: None,
            allow_private: false,
            min_ws_bytes: 0,
            bypass_min_ws: true,
            shared_ratio_threshold: 60,
            max_safe_private_ws_bytes: 0,
        }
    }

    #[test]
    fn trim_process_refuses_protected_pid_and_classifies_identity_safely() {
        // 受保护 PID：真实失败（非法目标），绝不执行
        let r = trim_process_with(&base_req(0));
        assert!(!r.ok);
        assert_eq!(r.outcome, TrimOutcome::Failed);
        assert_eq!(r.mode, "denied");
        assert_eq!(r.error.as_deref(), Some("protected_pid"));
        assert_eq!(r.stage, "validate");
        assert!(!r.is_permission_denied());

        // 对自身进程传入错误期望名 → 身份变化（PID 复用）→ 安全跳过，不执行 EmptyWorkingSet（安全只读）
        let mut mismatch = base_req(std::process::id());
        mismatch.expected_name = Some("definitely_not_this_process.exe".into());
        let r2 = trim_process_with(&mismatch);
        assert!(!r2.ok);
        assert_eq!(r2.outcome, TrimOutcome::Skipped);
        assert_eq!(r2.mode, "skipped_identity_changed");
        assert_eq!(r2.error.as_deref(), Some("pid_name_mismatch"));
        assert_eq!(r2.stage, "identity");
        assert!(r2.ws_before.is_none() && r2.ws_after.is_none(), "未测不得当 0");
        assert!(r2.detail.contains("跳过") && r2.detail.contains("身份已变化"), "{}", r2.detail);
        assert!(!r2.is_permission_denied());

        // 对自身进程传入错误 creation_time → 身份变化 → 安全跳过
        let mut ct_mismatch = base_req(std::process::id());
        ct_mismatch.expected_creation_time = Some(1);
        let r3 = trim_process_with(&ct_mismatch);
        assert_eq!(r3.outcome, TrimOutcome::Skipped);
        assert_eq!(r3.mode, "skipped_identity_changed");
        assert_eq!(r3.error.as_deref(), Some("pid_creation_time_mismatch"));
        assert!(!r3.is_permission_denied());
    }

    #[test]
    fn trim_refuses_unverifiable_identity_and_reports_confirmed_exit_as_skip() {
        let me = std::process::id();
        let h = crate::proc_util::open_query_limited(me).expect("open self");
        let my_name = crate::proc_util::query_image_name_ex(h.0).expect("own image name");
        let my_ct = crate::proc_util::query_process_times_ex(h.0).expect("own times").creation_100ns;

        // 映像名正确但缺少创建时间：身份不可核实 → 真实失败，绝不执行
        let mut unverifiable = base_req(me);
        unverifiable.expected_name = Some(my_name.clone());
        let r = trim_process_with(&unverifiable);
        assert!(!r.ok);
        assert_eq!(r.outcome, TrimOutcome::Failed);
        assert_eq!(r.error.as_deref(), Some("identity_unverifiable"));
        assert_eq!(r.stage, "identity");
        assert!(!r.is_permission_denied());
        assert!(r.detail.contains("身份不可核实") && r.detail.contains("未执行"), "{}", r.detail);

        // 已证实的退出：不存在的 PID，OpenProcess 两次都返回 ERROR_INVALID_PARAMETER → 跳过（非失败、非权限拒绝）
        let mut gone = base_req(0x7FFF_FFF0);
        gone.expected_name = Some("already_gone.exe".into());
        gone.expected_creation_time = Some(12345);
        let rg = trim_process_with(&gone);
        assert_eq!(rg.outcome, TrimOutcome::Skipped);
        assert_eq!(rg.mode, "skipped_exited");
        assert_eq!(rg.stage, "open");
        assert_eq!(rg.open_errors, vec![WIN32_INVALID_PARAMETER, WIN32_INVALID_PARAMETER]);
        assert_eq!(rg.win32_code, Some(WIN32_INVALID_PARAMETER));
        assert!(!rg.is_permission_denied());
        assert!(rg.detail.contains("进程已退出") && rg.detail.contains("Win32=87"), "{}", rg.detail);
        assert!(rg.ws_before.is_none() && rg.ws_after.is_none());

        // 只读闸门反例：对自身传入真实身份但最小工作集设为不可达 → 执行期 skipped_small，不调用 EmptyWorkingSet
        let mut small = base_req(me);
        small.expected_name = Some(my_name);
        small.expected_creation_time = Some(my_ct);
        small.bypass_min_ws = false;
        small.min_ws_bytes = u64::MAX;
        let rs = trim_process_with(&small);
        assert_eq!(rs.outcome, TrimOutcome::Skipped);
        assert_eq!(rs.mode, "skipped_small");
        assert_eq!(rs.stage, "gate");
        assert!(rs.ws_before.is_some_and(|v| v > 0));
        assert!(rs.ws_after.is_none(), "跳过不得伪造修剪后工作集");
        assert!(rs.win32_code.is_none());
        assert!(rs.detail.contains("策略跳过") && rs.detail.contains("阶段 gate"), "{}", rs.detail);
        assert!(rs.detail.contains("Win32=—") && rs.detail.contains("→未知"), "{}", rs.detail);
    }

    #[test]
    fn planning_pass_then_execution_private_cap_is_policy_skip_not_failure() {
        let mb = 1024 * 1024u64;
        // 规划时刻：120MiB 中共享 80 / 私有 40 → 通过（66.7% >= 60%，40 <= 64）
        assert_eq!(shared_gate_allows(120 * mb, 80 * mb, 40 * mb, 60, 64 * mb), Ok(()));
        // 执行时刻：200MiB 中共享 130 / 私有 70 → 共享占比仍 >= 60%，但私有 70 > 64 触发私有页上限
        assert_eq!(
            shared_gate_allows(200 * mb, 130 * mb, 70 * mb, 60, 64 * mb),
            Err("skipped_private_cap")
        );
        // 共享占比不足仍是 skipped_private
        assert_eq!(
            shared_gate_allows(200 * mb, 100 * mb, 100 * mb, 60, 64 * mb),
            Err("skipped_private")
        );
    }

    #[test]
    fn detail_line_is_single_line_sanitized_and_marks_unknown_values() {
        let dirty = "C:\\secret\\evil\nname\r\t.exe";
        let clean = sanitize_display_name(dirty);
        assert_eq!(clean, "evil name .exe");
        assert!(!clean.contains('\n') && !clean.contains('\r') && !clean.contains('\t'));
        let long = format!("{}.exe", "a".repeat(120));
        let s = sanitize_display_name(&long);
        assert!(s.ends_with('…'));
        assert!(s.chars().count() <= 49);
        assert_eq!(sanitize_display_name("\n\r"), "未知名称");

        let line = build_detail(
            4242,
            dirty,
            None,
            "失败",
            "打开进程句柄被拒绝（阶段 open）",
            "Win32=5（重试 Win32=5）",
            Some(120 * 1024 * 1024),
            None,
        );
        assert!(!line.contains('\n') && !line.contains('\r'), "必须单行: {line:?}");
        assert!(line.contains("evil name .exe (PID 4242)"), "{line}");
        assert!(line.contains("会话 未知"), "{line}");
        assert!(line.contains("阶段 open") && line.contains("Win32=5（重试 Win32=5）"), "{line}");
        assert!(line.contains("工作集 120.00 MB→未知"), "{line}");
        assert!(!line.contains("secret"), "不得泄露路径: {line}");
    }
}

