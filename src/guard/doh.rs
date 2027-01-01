//! RFC 8484 DoH 传输模块（纯 std + 原生 WinHTTP FFI，无第三方 crate）。
//!
//! 约束：
//! - 生产入口仅允许 https://，严格系统 TLS 证书校验（绝不设置任何 SECURITY_FLAG_IGNORE_* 标志）。
//! - WinHTTP 会话使用 WINHTTP_ACCESS_TYPE_NO_PROXY，避免 WPAD 自动代理探测拖慢 DNS worker。
//! - 仅做 RFC 8484 application/dns-message POST 传输与响应校验；上游切换/回退策略由 dns.rs 决定。

use std::cell::RefCell;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::net::Ipv6Addr;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

type HInternet = *mut c_void;

const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
const WINHTTP_QUERY_CUSTOM: u32 = 65535;

const MAX_DOH_URL_LEN: usize = 2048;
const MAX_DOH_BODY: usize = 65536;
const MAX_DNS_JUMPS: usize = 16;

#[link(name = "winhttp")]
unsafe extern "system" {
    fn WinHttpOpen(
        psz_agent_w: *const u16,
        dw_access_type: u32,
        psz_proxy_w: *const u16,
        psz_proxy_bypass_w: *const u16,
        dw_flags: u32,
    ) -> HInternet;
    fn WinHttpSetTimeouts(
        h_internet: HInternet,
        n_resolve_timeout: i32,
        n_connect_timeout: i32,
        n_send_timeout: i32,
        n_receive_timeout: i32,
    ) -> i32;
    fn WinHttpConnect(
        h_session: HInternet,
        psz_server_name: *const u16,
        n_server_port: u16,
        dw_reserved: u32,
    ) -> HInternet;
    fn WinHttpOpenRequest(
        h_connect: HInternet,
        pwsz_verb: *const u16,
        pwsz_object_name: *const u16,
        pwsz_version: *const u16,
        pwsz_referrer: *const u16,
        ppwsz_accept_types: *const *const u16,
        dw_flags: u32,
    ) -> HInternet;
    fn WinHttpSendRequest(
        h_request: HInternet,
        lpsz_headers: *const u16,
        dw_headers_length: u32,
        lp_optional: *mut c_void,
        dw_optional_length: u32,
        dw_total_length: u32,
        dw_context: usize,
    ) -> i32;
    fn WinHttpReceiveResponse(h_request: HInternet, lp_reserved: *mut c_void) -> i32;
    fn WinHttpQueryHeaders(
        h_request: HInternet,
        dw_info_level: u32,
        pwsz_name: *const u16,
        lp_buffer: *mut c_void,
        lpdw_buffer_length: *mut u32,
        lpdw_index: *mut u32,
    ) -> i32;
    fn WinHttpQueryDataAvailable(h_request: HInternet, lpdw_number_of_bytes_available: *mut u32)
        -> i32;
    fn WinHttpReadData(
        h_request: HInternet,
        lp_buffer: *mut c_void,
        dw_number_of_bytes_to_read: u32,
        lpdw_number_of_bytes_read: *mut u32,
    ) -> i32;
    fn WinHttpCloseHandle(h_internet: HInternet) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
}

fn last_err() -> u32 {
    // SAFETY: GetLastError 无参数、无副作用。
    unsafe { GetLastError() }
}

struct WinHttpHandle(HInternet);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: 句柄由本结构独占所有，Drop 只关闭一次。
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

thread_local! {
    // 每线程缓存一个 WinHTTP session（连接池在 session 内部复用）；线程退出时 RAII 关闭。
    static TLS_DOH_SESSION: RefCell<Option<Rc<WinHttpHandle>>> = const { RefCell::new(None) };
}

fn thread_session() -> Result<Rc<WinHttpHandle>, String> {
    TLS_DOH_SESSION.with(|cell| {
        // 只在极短借用内取出/克隆 Rc，绝不跨网络 I/O 持有 RefCell 借用。
        let mut slot = cell.borrow_mut();
        if let Some(s) = slot.as_ref() {
            return Ok(Rc::clone(s));
        }
        let agent_w = wide_null("MemTide-DoH/1.0");
        // SAFETY: agent_w NUL 结尾；NO_PROXY(1) 禁用 WPAD；dw_flags=0 同步句柄。
        let raw = unsafe {
            WinHttpOpen(
                agent_w.as_ptr(),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                std::ptr::null(),
                std::ptr::null(),
                0,
            )
        };
        if raw.is_null() {
            return Err(format!("WinHttpOpen 会话初始化失败 (GetLastError={})", last_err()));
        }
        let rc = Rc::new(WinHttpHandle(raw));
        *slot = Some(Rc::clone(&rc));
        Ok(rc)
    })
}

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct ParsedDohUrl {
    is_https: bool,
    /// 小写、去尾点的展示主机名；IPv6 保留方括号（与 WinHttpCrackUrl 的 lpszHostName 一致）。
    display_host: String,
    /// 传给 WinHttpConnect 的主机名（IPv6 去方括号）。
    connect_host: String,
    port: u16,
    /// origin-form 请求路径（含可选查询串），以 '/' 开头。
    object_name: String,
    normalized_url: String,
}

fn parse_doh_url(raw: &str, allow_http_for_test: bool) -> Result<ParsedDohUrl, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_DOH_URL_LEN {
        return Err(format!("DoH URL 为空或超过 {MAX_DOH_URL_LEN} 字节长度上限"));
    }
    if !s.is_ascii() || s.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err("DoH URL 含非 ASCII 字符、空白或控制字符".to_string());
    }
    if s.contains('#') || s.contains('\\') {
        return Err("DoH URL 不允许包含 fragment(#) 或反斜杠".to_string());
    }

    let lower = s.to_ascii_lowercase();
    let (is_https, scheme_len) = if lower.starts_with("https://") {
        (true, 8usize)
    } else if allow_http_for_test && lower.starts_with("http://") {
        (false, 7usize)
    } else {
        return Err("DoH URL 必须使用 https:// 协议".to_string());
    };

    let rest = &s[scheme_len..];
    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let tail = &rest[auth_end..];
    if authority.is_empty() || authority.contains('@') {
        return Err("DoH URL authority 为空或含 userinfo(@)（禁止凭据写入 URL）".to_string());
    }

    let object_name = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };

    let (display_host, connect_host, port_part): (String, String, Option<&str>) =
        if let Some(after_open) = authority.strip_prefix('[') {
            let close = after_open
                .find(']')
                .ok_or_else(|| "DoH URL IPv6 主机缺少右方括号".to_string())?;
            let v6_text = &after_open[..close];
            let v6: Ipv6Addr = v6_text
                .parse()
                .map_err(|_| "DoH URL IPv6 字面量无效".to_string())?;
            let after_close = &after_open[close + 1..];
            let pp = if after_close.is_empty() {
                None
            } else if let Some(p) = after_close.strip_prefix(':') {
                Some(p)
            } else {
                return Err("DoH URL IPv6 右括号后存在非法字符".to_string());
            };
            let canon = v6.to_string();
            (format!("[{canon}]"), canon, pp)
        } else {
            if authority.contains('[') || authority.contains(']') {
                return Err("DoH URL 方括号位置非法".to_string());
            }
            let mut parts = authority.split(':');
            let host_raw = parts.next().unwrap_or("");
            let pp = parts.next();
            if parts.next().is_some() {
                return Err("DoH URL 含多个冒号（IPv6 字面量必须用方括号包裹）".to_string());
            }
            if host_raw.is_empty() {
                return Err("DoH URL 主机名为空".to_string());
            }
            // 只允许一个根域尾点：先去掉至多一个尾点再逐 label 检查非空与字符合法性。
            let host_body = host_raw.strip_suffix('.').unwrap_or(host_raw);
            if host_body.is_empty() || host_body.len() > 253 {
                return Err("DoH URL 主机名长度非法".to_string());
            }
            for label in host_body.split('.') {
                if label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Err(format!("DoH URL 主机标签非法: {label}"));
                }
            }
            let h_lower = host_body.to_ascii_lowercase();
            (h_lower.clone(), h_lower, pp)
        };

    let default_port = if is_https { 443 } else { 80 };
    let port: u16 = match port_part {
        None => default_port,
        Some(p) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err("DoH URL 端口必须是非空十进制数字".to_string());
            }
            match p.parse::<u32>() {
                Ok(v) if (1..=65535).contains(&v) => v as u16,
                _ => return Err("DoH URL 端口超出合法范围 1..=65535".to_string()),
            }
        }
    };

    Ok(ParsedDohUrl {
        is_https,
        display_host,
        connect_host,
        port,
        object_name,
        normalized_url: s.to_string(),
    })
}

/// 校验生产 DoH 上游地址：仅放行 https://，拒绝 userinfo、非法端口、超长地址与 fragment。
pub fn validate_doh_url(raw: &str) -> Result<String, String> {
    parse_doh_url(raw, false).map(|p| p.normalized_url)
}

/// 从 URL 提取小写、去尾点的主机名（不含端口；IPv6 保留方括号），供防自举回环比较等场景使用。
pub fn doh_host_from_url(raw: &str) -> Option<String> {
    parse_doh_url(raw, true).ok().map(|p| p.display_host)
}

fn is_valid_doh_content_type(ct: Option<&str>) -> bool {
    match ct {
        Some(raw) => {
            let media_type = raw.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            media_type == "application/dns-message"
        }
        None => false,
    }
}

/// 安全读取 DNS 名称（支持压缩指针）。返回 (规范化小写去尾点名称, 原编码结束后的下一偏移)。
/// 防环：跳数 <=16、指针目标必须 < 包长且严格小于当前跳转位置、同一位置/跳转目标不重复访问、名称总长 <=255。
fn read_dns_name(pkt: &[u8], start: usize) -> Result<(String, usize), String> {
    if start >= pkt.len() {
        return Err("DNS 名称起始偏移超出报文范围".to_string());
    }
    let mut pos = start;
    let mut next_offset = start;
    let mut jumped = false;
    let mut jumps = 0usize;
    let mut visited = [0usize; 256];
    let mut visited_len = 0usize;
    let mut wire_len = 1usize; // 含根标签的终止 0 字节
    let mut labels: Vec<String> = Vec::new();

    loop {
        if pos >= pkt.len() {
            return Err("DNS 名称标签越界（超出报文长度）".to_string());
        }
        if visited[..visited_len].contains(&pos) {
            return Err("DNS 名称压缩指针成环（重复访问同一偏移）".to_string());
        }
        if visited_len >= visited.len() {
            return Err("DNS 名称展开步数超限".to_string());
        }
        visited[visited_len] = pos;
        visited_len += 1;

        let b = pkt[pos];
        if b & 0xC0 == 0xC0 {
            if pos + 1 >= pkt.len() {
                return Err("DNS 压缩指针缺少第二字节".to_string());
            }
            let target = (((b & 0x3F) as usize) << 8) | pkt[pos + 1] as usize;
            if target >= pkt.len() || target >= pos {
                return Err("DNS 压缩指针目标越界或未严格后退".to_string());
            }
            jumps += 1;
            if jumps > MAX_DNS_JUMPS {
                return Err("DNS 压缩指针跳转超过 16 次上限".to_string());
            }
            if !jumped {
                next_offset = pos + 2;
                jumped = true;
            }
            pos = target;
            continue;
        }
        if b & 0xC0 != 0 {
            return Err("DNS 标签含不支持的扩展标签类型位".to_string());
        }
        if b == 0 {
            if !jumped {
                next_offset = pos + 1;
            }
            break;
        }
        let len = b as usize;
        if len > 63 || pos + 1 + len > pkt.len() {
            return Err("DNS 标签长度非法或越界".to_string());
        }
        wire_len += 1 + len;
        if wire_len > 255 {
            return Err("DNS 展开名称超过 255 字节上限".to_string());
        }
        let label_bytes = &pkt[pos + 1..pos + 1 + len];
        if !label_bytes.iter().all(|c| c.is_ascii()) {
            return Err("DNS 名称含非 ASCII 字节".to_string());
        }
        labels.push(String::from_utf8_lossy(label_bytes).to_ascii_lowercase());
        pos += 1 + len;
    }

    Ok((labels.join("."), next_offset))
}

fn read_u16(pkt: &[u8], off: usize) -> Result<u16, String> {
    let slice = pkt
        .get(off..off + 2)
        .ok_or_else(|| "DNS 报文字段越界".to_string())?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

/// 校验 RFC 8484 响应体的 DNS wire 语义（ID/QR/Question/QCLASS/RCode）。
fn validate_doh_response(
    pkt: &[u8],
    expected_tid: u16,
    expected_qname_lower: &str,
    expected_qtype: u16,
) -> Result<(), String> {
    if pkt.len() < 12 {
        return Err("DoH 响应 DNS 报文长度不足 12 字节".to_string());
    }
    let id = read_u16(pkt, 0)?;
    if id != expected_tid {
        return Err(format!("DoH 响应 TXID 不匹配（期望 {expected_tid}，实得 {id}）"));
    }
    let flags = read_u16(pkt, 2)?;
    if flags & 0x8000 == 0 {
        return Err("DoH 响应 QR 位为 0（不是应答报文）".to_string());
    }
    let qdcount = read_u16(pkt, 4)?;
    if qdcount < 1 {
        return Err("DoH 响应 QDCOUNT 小于 1".to_string());
    }

    let (qname, after_name) = read_dns_name(pkt, 12)?;
    let qtype = read_u16(pkt, after_name)?;
    let qclass = read_u16(pkt, after_name + 2)?;

    let expected_norm = expected_qname_lower.trim().trim_end_matches('.').to_ascii_lowercase();
    let got_norm = qname.trim().trim_end_matches('.').to_ascii_lowercase();
    if got_norm != expected_norm {
        return Err(format!("DoH 响应 QNAME 不匹配（期望 {expected_norm}，实得 {got_norm}）"));
    }
    if qtype != expected_qtype {
        return Err(format!("DoH 响应 QTYPE 不匹配（期望 {expected_qtype}，实得 {qtype}）"));
    }
    if qclass != 1 {
        return Err(format!("DoH 响应 QCLASS 非 IN(1)（实得 {qclass}）"));
    }

    let rcode = flags & 0x000F;
    if rcode == 2 {
        return Err("DoH 响应 RCode=SERVFAIL(2)，交由上层回退 UDP".to_string());
    }
    if rcode == 1 {
        return Err("DoH 响应 RCode=FORMERR(1)，交由上层回退 UDP".to_string());
    }
    Ok(())
}

fn remaining_budget_ms(deadline: Instant) -> Result<u32, String> {
    let now = Instant::now();
    if now >= deadline {
        return Err("DoH 查询已超过总时间预算".to_string());
    }
    let ms = (deadline - now).as_millis();
    Ok(ms.clamp(1, u32::MAX as u128) as u32)
}

/// 每次阻塞 WinHTTP 调用前按剩余预算设置紧超时（只在 session/request 句柄上调用）。
/// 单步 receive 上限 600ms：worker 在调用方取消/超时后能快速退出阻塞调用并释放句柄、归还池槽位。
fn apply_timeouts_for_remaining(handle: HInternet, deadline: Instant) -> Result<(), String> {
    let rem = remaining_budget_ms(deadline)? as i32;
    let resolve = rem.min(1000).max(1);
    let connect = rem.min(600).max(1);
    let send = rem.min(600).max(1);
    let receive = rem.min(600).max(1);
    // SAFETY: handle 为有效 request/session 句柄；四个超时均为正有限毫秒值。
    let ok = unsafe { WinHttpSetTimeouts(handle, resolve, connect, send, receive) };
    if ok == 0 {
        return Err(format!("WinHttpSetTimeouts 失败 (GetLastError={})", last_err()));
    }
    Ok(())
}

// ── 硬墙钟上界：有界常驻 IO 工作池 + 调用方 recv_timeout 切片等待（方案乙） ────────────
// 设计约束：
// 1) 后台任务闭包只持有所有权数据与 Arc 原子标志，不借用调用方任何引用/缓冲——调用方超时先走也绝无 UAF/数据竞争。
// 2) 池线程数与在途任务数双重有界：准入以同一锁内 in_flight < MAX_SLOTS(32) 为准，满则秒回 Err 回退 UDP，绝不入队堆积。
// 3) 调用方取消或到达 deadline 时，仅置位内部 abort 标志并立即返回，绝不跨线程强关或访问 worker 正在使用的句柄。

const MAX_SLOTS: usize = 32;
const CALLER_POLL_SLICE_MS: u64 = 20;

static ACTIVE_JOBS: AtomicUsize = AtomicUsize::new(0);
static POOL_THREADS_LIVE: AtomicUsize = AtomicUsize::new(0);

type Job = Box<dyn FnOnce() + Send + 'static>;

struct PoolState {
    queue: VecDeque<Job>,
    idle: usize,
    total: usize,
    /// 已接受但尚未执行完成的任务总数（正在执行 + 已入队未开始）。准入的唯一权威计数。
    in_flight: usize,
}

struct PoolShared {
    state: Mutex<PoolState>,
    cv: Condvar,
    max_slots: usize,
}

fn lock_pool<'a>(m: &'a Mutex<PoolState>) -> MutexGuard<'a, PoolState> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn new_pool_shared(max_slots: usize) -> Arc<PoolShared> {
    Arc::new(PoolShared {
        state: Mutex::new(PoolState {
            queue: VecDeque::new(),
            idle: 0,
            total: 0,
            in_flight: 0,
        }),
        cv: Condvar::new(),
        max_slots,
    })
}

fn pool_shared() -> &'static Arc<PoolShared> {
    static POOL: OnceLock<Arc<PoolShared>> = OnceLock::new();
    POOL.get_or_init(|| new_pool_shared(MAX_SLOTS))
}

/// 名额由真正执行任务的池 worker 持有至闭包执行完毕才归还（Drop 覆盖正常完成与 panic unwind）。
/// 注意：调用方因超时/cancel 提前从 recv_timeout 返回时【绝不】归还名额——后台 IO 仍在实际占用槽位，
/// 只有 worker 闭包结束后在【同一个 state Mutex】内将 in_flight 减 1，才能保证在途 IO 永不超过 MAX_SLOTS。
struct InFlightSlotGuard {
    shared: Arc<PoolShared>,
}

impl Drop for InFlightSlotGuard {
    fn drop(&mut self) {
        {
            let mut st = lock_pool(&self.shared.state);
            debug_assert!(st.in_flight > 0, "in_flight invariant must be >= 1 while slot held");
            st.in_flight = st.in_flight.saturating_sub(1);
        }
        self.shared.cv.notify_all();
        ACTIVE_JOBS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn pool_worker(shared: Arc<PoolShared>) {
    loop {
        let job = {
            let mut st = lock_pool(&shared.state);
            loop {
                if let Some(j) = st.queue.pop_front() {
                    // 注意：出队【不】减 in_flight，in_flight 一直持有到本闭包执行完毕。
                    break j;
                }
                st.idle += 1;
                st = shared
                    .cv
                    .wait(st)
                    .unwrap_or_else(|e| e.into_inner());
                st.idle -= 1;
            }
        };
        ACTIVE_JOBS.fetch_add(1, Ordering::AcqRel);
        let _slot_guard = InFlightSlotGuard { shared: Arc::clone(&shared) };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
        // _slot_guard 在此处 Drop：worker 完成本任务后才归还 in_flight 名额。
    }
}

fn submit_job(job: Job) -> Result<(), String> {
    submit_job_to(pool_shared(), job)
}

fn submit_job_to(shared: &Arc<PoolShared>, job: Job) -> Result<(), String> {
    // 1) 在同一个 Mutex 内原子完成「检查 in_flight < max_slots → in_flight += 1」准入判断。
    //    拒绝时绝不 push 入队、绝不 notify；绝不使用 idle 瞬时值作为准入依据。
    let need_spawn = {
        let mut st = lock_pool(&shared.state);
        if st.in_flight >= shared.max_slots {
            return Err(format!("DoH 后台在途任务已达上限（{} 槽全占），立即回退 UDP", shared.max_slots));
        }
        st.in_flight += 1;
        let spawn = st.idle == 0 && st.total < shared.max_slots;
        if spawn {
            st.total += 1;
        }
        spawn
    };

    // 2) 若需起新 worker 但创建线程失败：回滚未入队的本次名额与 total，绝不遗留孤儿计数。
    if need_spawn {
        let sh = Arc::clone(shared);
        match thread::Builder::new()
            .name("memtide-doh-io".to_string())
            .stack_size(256 * 1024)
            .spawn(move || pool_worker(sh))
        {
            Ok(handle) => {
                POOL_THREADS_LIVE.fetch_add(1, Ordering::AcqRel);
                drop(handle); // detach 常驻池线程
            }
            Err(e) => {
                {
                    let mut st = lock_pool(&shared.state);
                    st.total -= 1;
                    st.in_flight -= 1;
                }
                shared.cv.notify_all();
                return Err(format!("创建 DoH 后台工作线程失败: {e}"));
            }
        }
    }

    // 3) 入队并唤醒（名额已预留，队列长度天然 <= in_flight <= max_slots，绝无无界堆积）。
    {
        let mut st = lock_pool(&shared.state);
        st.queue.push_back(job);
    }
    shared.cv.notify_all();
    Ok(())
}

fn check_abort_or_deadline(abort: &AtomicBool, deadline: Instant, phase: &str) -> Result<(), String> {
    if abort.load(Ordering::Acquire) {
        return Err(format!("DoH 后台请求已中止（{phase}）"));
    }
    remaining_budget_ms(deadline)?;
    Ok(())
}

/// 在工作池线程内执行的同步 WinHTTP 往返；所有句柄 RAII 关闭，缓冲全为栈/自有内存。
fn blocking_doh_roundtrip(
    parsed: &ParsedDohUrl,
    out_pkt_with_tid: &[u8],
    expected_tid: u16,
    expected_qname_lower: &str,
    expected_qtype: u16,
    deadline: Instant,
    abort: &AtomicBool,
) -> Result<Vec<u8>, String> {
    check_abort_or_deadline(abort, deadline, "开始前")?;
    let session = thread_session()?;
    let host_w = wide_null(&parsed.connect_host);
    // SAFETY: session.0 有效；host_w NUL 结尾；WinHttpConnect 只创建句柄，RAII 负责关闭。
    let conn_raw = unsafe { WinHttpConnect(session.0, host_w.as_ptr(), parsed.port, 0) };
    if conn_raw.is_null() {
        return Err(format!("WinHttpConnect 失败 (GetLastError={})", last_err()));
    }
    let conn = WinHttpHandle(conn_raw);

    let verb_w = wide_null("POST");
    let obj_w = wide_null(&parsed.object_name);
    let flags = if parsed.is_https { WINHTTP_FLAG_SECURE } else { 0 };
    // SAFETY: conn.0 有效；verb/obj 均 NUL 结尾；https 带 SECURE 走系统 TLS 严格校验。
    let req_raw = unsafe {
        WinHttpOpenRequest(
            conn.0,
            verb_w.as_ptr(),
            obj_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            flags,
        )
    };
    if req_raw.is_null() {
        return Err(format!("WinHttpOpenRequest 失败 (GetLastError={})", last_err()));
    }
    let req = WinHttpHandle(req_raw);

    check_abort_or_deadline(abort, deadline, "发送前")?;
    apply_timeouts_for_remaining(req.0, deadline)?;

    let headers = "Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n";
    let headers_w = wide_null(headers);
    let headers_len = (headers_w.len() - 1) as u32; // 不含 NUL 终止符
    let body_len = out_pkt_with_tid.len() as u32;
    // SAFETY: req.0 有效；headers_w 与 out_pkt_with_tid 在调用期间存活且长度匹配。
    let sent = unsafe {
        WinHttpSendRequest(
            req.0,
            headers_w.as_ptr(),
            headers_len,
            out_pkt_with_tid.as_ptr() as *mut c_void,
            body_len,
            body_len,
            0,
        )
    };
    if sent == 0 {
        return Err(format!("WinHttpSendRequest 失败 (GetLastError={})", last_err()));
    }

    check_abort_or_deadline(abort, deadline, "收响应头前")?;
    apply_timeouts_for_remaining(req.0, deadline)?;
    // SAFETY: req.0 有效；同步模式阻塞至响应头到达或 receive timeout。
    let recv = unsafe { WinHttpReceiveResponse(req.0, std::ptr::null_mut()) };
    if recv == 0 {
        return Err(format!("WinHttpReceiveResponse 失败 (GetLastError={})", last_err()));
    }
    check_abort_or_deadline(abort, deadline, "收到响应头后")?;
    apply_timeouts_for_remaining(req.0, deadline)?;

    let mut status_code: u32 = 0;
    let mut status_len = std::mem::size_of::<u32>() as u32; // 数值型状态码长度单位即字节（4 字节）
    let mut idx: u32 = 0;
    // SAFETY: status_code 为 4 字节可写变量，status_len 精确匹配。
    let q_ok = unsafe {
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&mut status_code as *mut u32).cast::<c_void>(),
            &mut status_len,
            &mut idx,
        )
    };
    if q_ok == 0 {
        return Err(format!("读取 DoH 响应 HTTP 状态码失败 (GetLastError={})", last_err()));
    }
    if status_code != 200 {
        return Err(format!("DoH 响应 HTTP 状态码非 200（实得 {status_code}）"));
    }

    let content_type = query_header_string(req.0, "Content-Type");
    if !is_valid_doh_content_type(content_type.as_deref()) {
        return Err(format!(
            "DoH 响应 Content-Type 非法（期望 application/dns-message，实得 {:?}）",
            content_type
        ));
    }

    if let Some(cl) = query_header_string(req.0, "Content-Length") {
        if let Ok(n) = cl.trim().parse::<u64>() {
            if n > MAX_DOH_BODY as u64 {
                return Err(format!("DoH 响应声明 Content-Length={n} 超过 {MAX_DOH_BODY} 字节上限"));
            }
        }
    }

    let mut body: Vec<u8> = Vec::with_capacity(2048);
    let mut chunk = [0u8; 16384];
    loop {
        check_abort_or_deadline(abort, deadline, "读取响应体循环")?;
        apply_timeouts_for_remaining(req.0, deadline)?;
        let mut avail: u32 = 0;
        // SAFETY: req.0 有效；avail 为 4 字节可写变量。
        if unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) } == 0 {
            return Err(format!("WinHttpQueryDataAvailable 失败 (GetLastError={})", last_err()));
        }
        if avail == 0 {
            break;
        }
        if body.len().saturating_add(avail as usize) > MAX_DOH_BODY {
            // 已发现超出 65536 字节：立即中止读取并返回，req 句柄由 RAII 关闭。
            return Err(format!("DoH 响应体超过 {MAX_DOH_BODY} 字节安全上限，已中断读取"));
        }
        let to_read = (avail as usize).min(chunk.len());
        let mut read_n: u32 = 0;
        check_abort_or_deadline(abort, deadline, "WinHttpReadData 前")?;
        apply_timeouts_for_remaining(req.0, deadline)?;
        // SAFETY: chunk 栈缓冲容量 16384 >= to_read；req.0 有效。
        let ok = unsafe {
            WinHttpReadData(
                req.0,
                chunk.as_mut_ptr().cast::<c_void>(),
                to_read as u32,
                &mut read_n,
            )
        };
        if ok == 0 {
            return Err(format!("WinHttpReadData 失败 (GetLastError={})", last_err()));
        }
        if read_n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read_n as usize]);
    }

    validate_doh_response(&body, expected_tid, expected_qname_lower, expected_qtype)?;
    Ok(body)
}

fn query_header_string(req: HInternet, name: &str) -> Option<String> {
    let name_w = wide_null(name);
    // WinHttpQueryHeaders 对字符串头的 lpdw_buffer_length 单位是「字节」（含终止 NUL 预算），不是 u16 单元数。
    let mut buf = [0u16; 2048]; // 4096 字节容量
    let mut byte_len = (buf.len() * std::mem::size_of::<u16>()) as u32;
    let mut idx: u32 = 0;
    // SAFETY: req 有效；buf 可写 4096 字节且 byte_len 精确给出该字节数；name_w NUL 结尾。
    let ok = unsafe {
        WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_CUSTOM,
            name_w.as_ptr(),
            buf.as_mut_ptr().cast::<c_void>(),
            &mut byte_len,
            &mut idx,
        )
    };
    if ok == 0 {
        return None;
    }
    // 返回的 byte_len 同样是字节数：先除以 size_of::<u16>() 换算为 u16 单元数，再兼容截尾 NUL。
    let mut n = ((byte_len as usize) / std::mem::size_of::<u16>()).min(buf.len());
    while n > 0 && buf[n - 1] == 0 {
        n -= 1;
    }
    Some(String::from_utf16_lossy(&buf[..n]))
}

fn query_doh_inner(
    url: &str,
    out_pkt_with_tid: &[u8],
    expected_tid: u16,
    expected_qname_lower: &str,
    expected_qtype: u16,
    total_budget_ms: u32,
    cancel: &AtomicBool,
    allow_http_for_test: bool,
) -> Result<Vec<u8>, String> {
    if cancel.load(Ordering::Acquire) {
        return Err("DoH 查询已取消（cancel 标志置位）".to_string());
    }
    if out_pkt_with_tid.len() < 12 || out_pkt_with_tid.len() > MAX_DOH_BODY {
        return Err("DoH 请求 DNS 查询报文长度非法（须为 12..=65536 字节）".to_string());
    }
    let parsed = parse_doh_url(url, allow_http_for_test)?;
    if total_budget_ms == 0 {
        return Err("DoH 查询总预算为 0ms".to_string());
    }
    let deadline = Instant::now() + Duration::from_millis(total_budget_ms as u64);
    let pkt_owned = out_pkt_with_tid.to_vec();
    let qname_owned = expected_qname_lower.to_string();
    let abort = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<Result<Vec<u8>, String>>();

    let job_abort = Arc::clone(&abort);
    let job = Box::new(move || {
        let res = blocking_doh_roundtrip(
            &parsed,
            &pkt_owned,
            expected_tid,
            &qname_owned,
            expected_qtype,
            deadline,
            &job_abort,
        );
        // 若调用方已超时/取消返回并丢弃 rx，这里 send 失败仅作 no-op，不触碰任何已释放内存。
        let _ = tx.send(res);
    });
    submit_job(job)?;

    // 调用方只以 <=20ms 切片阻塞等待 mpsc 结果，任何 WinHTTP 内部阶段累加都无法突破硬墙钟上界。
    loop {
        if cancel.load(Ordering::Acquire) {
            abort.store(true, Ordering::Release);
            return Err("DoH 查询已取消（调用方 cancel 标志置位）".to_string());
        }
        let now = Instant::now();
        if now >= deadline {
            abort.store(true, Ordering::Release);
            return Err(format!("DoH 查询超过 {total_budget_ms}ms 总预算硬墙钟上界，已中止等待"));
        }
        let slice = (deadline - now).min(Duration::from_millis(CALLER_POLL_SLICE_MS));
        match rx.recv_timeout(slice) {
            Ok(res) => return res,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                abort.store(true, Ordering::Release);
                return Err("DoH 后台传输任务异常退出（channel 断开）".to_string());
            }
        }
    }
}

/// RFC 8484 DoH 查询：POST application/dns-message，严格校验 HTTP 200 / media-type / DNS wire，
/// 返回未改写 TID 的原始 DNS 应答 wire（调用方负责把 ID 换回客户端原 TID）。
/// 具备硬墙钟上界：在 total_budget_ms（+调度余量）或 cancel 后快速返回 Err，不阻塞 DNS 转发 worker；
/// 池满（32 并发在途）立即返回 Err 供上层回退 UDP。
pub fn query_doh(
    url: &str,
    out_pkt_with_tid: &[u8],
    expected_tid: u16,
    expected_qname_lower: &str,
    expected_qtype: u16,
    total_budget_ms: u32,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<Vec<u8>, String> {
    query_doh_inner(
        url,
        out_pkt_with_tid,
        expected_tid,
        expected_qname_lower,
        expected_qtype,
        total_budget_ms,
        cancel,
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn GetProcessHandleCount(h_process: *mut c_void, pdw_handle_count: *mut u32) -> i32;
    }

    fn current_handle_count() -> u32 {
        let mut n: u32 = 0;
        // SAFETY: 伪句柄 GetCurrentProcess() 恒有效；n 为 4 字节可写变量。
        unsafe {
            let ok = GetProcessHandleCount(GetCurrentProcess(), &mut n);
            assert!(ok != 0);
        }
        n
    }
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc;
    use std::thread;

    fn push_qname(out: &mut Vec<u8>, name: &str) {
        let trimmed = name.trim_end_matches('.');
        if !trimmed.is_empty() {
            for label in trimmed.split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
        }
        out.push(0);
    }

    fn build_query(tid: u16, qname: &str, qtype: u16) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&tid.to_be_bytes());
        v.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        v.extend_from_slice(&1u16.to_be_bytes());
        v.extend_from_slice(&[0u8; 6]);
        push_qname(&mut v, qname);
        v.extend_from_slice(&qtype.to_be_bytes());
        v.extend_from_slice(&1u16.to_be_bytes());
        v
    }

    fn build_response(tid: u16, qname: &str, qtype: u16, rcode: u8) -> Vec<u8> {
        let mut v = build_query(tid, qname, qtype);
        let flags = 0x8180u16 | (rcode as u16 & 0x000F);
        v[2..4].copy_from_slice(&flags.to_be_bytes());
        v
    }

    struct CapturedHttp {
        head: String,
        body: Vec<u8>,
    }

    /// 本地 127.0.0.1 临时端口一次性假 HTTP 服务：回传捕获到的请求头/体供断言，并写回给定原始响应。
    fn spawn_one_shot_http(
        raw_response: Vec<u8>,
    ) -> (String, mpsc::Receiver<CapturedHttp>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).ok();
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            // 非阻塞 accept + 4s 有界等待：即使客户端提前失败，服务线程也必定有界退出，绝不卡死测试。
            let accept_start = Instant::now();
            let (stream, _) = loop {
                match listener.accept() {
                    Ok(pair) => break pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if accept_start.elapsed() > Duration::from_secs(4) {
                            return;
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return,
                }
            };
            stream.set_nonblocking(false).ok();
            let mut stream = stream;
            stream.set_read_timeout(Some(Duration::from_secs(4))).ok();
            stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
            let mut raw = Vec::new();
            let mut tmp = [0u8; 4096];
            let head_end = loop {
                if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break p + 4;
                }
                assert!(raw.len() < 65536, "request header too large");
                let n = stream.read(&mut tmp).expect("read request head");
                assert!(n > 0, "connection closed before headers");
                raw.extend_from_slice(&tmp[..n]);
            };
            let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
            let mut content_length = 0usize;
            for line in head.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_length = v.trim().parse::<usize>().unwrap();
                    }
                }
            }
            let mut body: Vec<u8> = raw[head_end..].to_vec();
            while body.len() < content_length {
                let n = stream.read(&mut tmp).expect("read request body");
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
            }
            let _ = tx.send(CapturedHttp { head, body });
            stream.write_all(&raw_response).expect("write fake response");
            stream.flush().ok();
        });
        (format!("http://127.0.0.1:{port}"), rx, handle)
    }

    fn http_response(status: &str, headers: &[&str], body: &[u8]) -> Vec<u8> {
        let mut head = format!("HTTP/1.1 {status}\r\n");
        for h in headers {
            head.push_str(h);
            head.push_str("\r\n");
        }
        head.push_str(&format!("Connection: close\r\nContent-Length: {}\r\n\r\n", body.len()));
        let mut out = head.into_bytes();
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn validate_doh_url_accepts_https_variants() {
        assert_eq!(
            validate_doh_url("https://dns.alidns.com/dns-query"),
            Ok("https://dns.alidns.com/dns-query".to_string())
        );
        assert!(validate_doh_url("https://cloudflare-dns.com:8443/dns-query?x=1").is_ok());
        assert!(validate_doh_url("  HTTPS://Example.COM./dns-query  ").is_ok());
        assert!(validate_doh_url("https://dns.example.com").is_ok()); // 默认 path '/'
        assert!(validate_doh_url("https://[2001:4860:4860::8888]:443/dns-query").is_ok());
    }

    #[test]
    fn validate_doh_url_rejects_non_https_schemes() {
        for bad in [
            "http://dns.alidns.com/dns-query",
            "ftp://dns.alidns.com/dns-query",
            "ws://dns.alidns.com/dns-query",
            "dns.alidns.com/dns-query",
            "https:dns.alidns.com",
            "",
        ] {
            assert!(validate_doh_url(bad).is_err(), "should reject: {bad}");
        }
    }

    #[test]
    fn validate_doh_url_rejects_empty_host_userinfo_bad_port() {
        for bad in [
            "https:///dns-query",
            "https://",
            "https://:443/dns-query",
            "https://user:pass@dns.example.com/dns-query",
            "https://user@dns.example.com/dns-query",
            "https://dns.example.com:0/dns-query",
            "https://dns.example.com:65536/dns-query",
            "https://dns.example.com:99999/dns-query",
            "https://dns.example.com:abc/dns-query",
            "https://dns.example.com:/dns-query",
            "https://2001:db8::1/dns-query",
            "https://[not-ipv6]/dns-query",
            "https://dns..example.com/dns-query",
            "https://-bad.example.com/dns-query",
        ] {
            assert!(validate_doh_url(bad).is_err(), "should reject: {bad}");
        }
        let long_label = format!("https://{}/dns-query", "a".repeat(64));
        assert!(validate_doh_url(&long_label).is_err());
    }

    #[test]
    fn validate_doh_url_rejects_fragment_whitespace_and_overlength() {
        assert!(validate_doh_url("https://dns.example.com/dns-query#frag").is_err());
        assert!(validate_doh_url("https://dns.example.com/dns query").is_err());
        assert!(validate_doh_url("https://dns.example.com/a\0b").is_err());
        assert!(validate_doh_url("https://dns.example.com/a\\b").is_err());
        let huge = format!("https://dns.example.com/{}", "a".repeat(2100));
        assert!(validate_doh_url(&huge).is_err());
    }

    #[test]
    fn doh_host_from_url_cases() {
        assert_eq!(
            doh_host_from_url("https://DNS.AliDNS.COM:8443/dns-query"),
            Some("dns.alidns.com".to_string())
        );
        assert_eq!(
            doh_host_from_url("https://Example.COM./dns-query"),
            Some("example.com".to_string())
        );
        assert_eq!(
            doh_host_from_url("https://example.com:443"),
            Some("example.com".to_string())
        );
        assert_eq!(
            doh_host_from_url("https://[2001:4860:4860::8888]:8443/dns-query"),
            Some("[2001:4860:4860::8888]".to_string())
        );
        assert_eq!(doh_host_from_url("http://127.0.0.1:8080/dns-query"), Some("127.0.0.1".to_string()));
        assert_eq!(doh_host_from_url("https:///dns-query"), None);
        assert_eq!(doh_host_from_url("https://u:p@example.com/dns-query"), None);
        assert_eq!(doh_host_from_url("https://example.com:0/x"), None);
    }

    #[test]
    fn content_type_media_type_strict_matching() {
        assert!(is_valid_doh_content_type(Some("application/dns-message")));
        assert!(is_valid_doh_content_type(Some("Application/DNS-Message; charset=utf-8")));
        assert!(is_valid_doh_content_type(Some("  application/dns-message ; foo=bar")));
        assert!(!is_valid_doh_content_type(Some("text/plain")));
        assert!(!is_valid_doh_content_type(Some("application/dns-message2")));
        assert!(!is_valid_doh_content_type(Some("application/dns-message+xml")));
        assert!(!is_valid_doh_content_type(Some("text/application/dns-message")));
        assert!(!is_valid_doh_content_type(Some("")));
        assert!(!is_valid_doh_content_type(None));
    }

    #[test]
    fn dns_response_accepts_noerror_nxdomain_and_normalized_qname() {
        let pkt = build_response(0x1234, "example.com", 1, 0);
        assert!(validate_doh_response(&pkt, 0x1234, "example.com", 1).is_ok());
        // 比较前规范化 trim_end_matches('.') + to_ascii_lowercase()
        assert!(validate_doh_response(&pkt, 0x1234, "ExAmPlE.CoM.", 1).is_ok());
        let nx = build_response(0x1234, "nonexistent.example.com", 28, 3);
        assert!(validate_doh_response(&nx, 0x1234, "nonexistent.example.com", 28).is_ok());
    }

    #[test]
    fn dns_response_rejects_txid_qr_short_and_qdcount0() {
        let pkt = build_response(0x1234, "example.com", 1, 0);
        assert!(validate_doh_response(&pkt[..11], 0x1234, "example.com", 1).is_err());
        assert!(validate_doh_response(&pkt, 0x1235, "example.com", 1).is_err());

        let mut qr0 = pkt.clone();
        qr0[2] &= 0x7F;
        assert!(validate_doh_response(&qr0, 0x1234, "example.com", 1).is_err());

        let mut qd0 = pkt.clone();
        qd0[4] = 0;
        qd0[5] = 0;
        assert!(validate_doh_response(&qd0, 0x1234, "example.com", 1).is_err());
    }

    #[test]
    fn dns_response_rejects_qname_qtype_qclass_mismatch_and_loops() {
        let pkt = build_response(0x1234, "example.com", 1, 0);
        assert!(validate_doh_response(&pkt, 0x1234, "other.example.com", 1).is_err());
        assert!(validate_doh_response(&pkt, 0x1234, "example.com", 28).is_err());

        let mut qclass_bad = pkt.clone();
        let qclass_off = qclass_bad.len() - 2;
        qclass_bad[qclass_off] = 0;
        qclass_bad[qclass_off + 1] = 2; // CH class
        assert!(validate_doh_response(&qclass_bad, 0x1234, "example.com", 1).is_err());

        // QNAME 自环压缩指针 0xC00C 指向自身偏移 12
        let mut self_loop = build_query(0x1234, "example.com", 1);
        self_loop[12] = 0xC0;
        self_loop[13] = 0x0C;
        assert!(validate_doh_response(&self_loop, 0x1234, "example.com", 1).is_err());

        // 指针指向超出包长的偏移
        self_loop[12] = 0xFF;
        self_loop[13] = 0xFF;
        assert!(validate_doh_response(&self_loop, 0x1234, "example.com", 1).is_err());
    }

    #[test]
    fn dns_name_compression_valid_and_jump_limit() {
        // 偏移 0 处放 'example' + 'com'，偏移 20 处用指针 0xC000 跳回偏移 0，再拼接后缀测试合法回跳。
        let mut buf = vec![0u8; 64];
        let labels = [7u8, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3u8, b'c', b'o', b'm', 0u8];
        buf[..labels.len()].copy_from_slice(&labels);
        // 偏移 20：label "mail" 后接压缩指针指向偏移 0 的完整名称 -> "mail.example.com"
        buf[20] = 4;
        buf[21..25].copy_from_slice(b"mail");
        buf[25] = 0xC0;
        buf[26] = 0x00;
        let (name, next_off) = read_dns_name(&buf, 20).expect("valid compressed name");
        assert_eq!(name, "mail.example.com");
        assert_eq!(next_off, 27);

        // 前向指针（未严格后退）必须拒绝
        let mut fwd = vec![0u8; 32];
        fwd[10] = 0xC0;
        fwd[11] = 20;
        assert!(read_dns_name(&fwd, 10).is_err());

        // 构造 18 跳逐层后退的压缩指针链，验证 >16 跳被拒
        let mut chain = vec![0u8; 256];
        let mut off = 200usize;
        for i in 0..18 {
            let next_off = off - 6;
            chain[off] = 1;
            chain[off + 1] = b'a';
            if i < 17 {
                chain[off + 2] = 0xC0 | ((next_off >> 8) as u8);
                chain[off + 3] = (next_off & 0xFF) as u8;
            } else {
                chain[off + 2] = 0;
            }
            off = next_off;
        }
        assert!(read_dns_name(&chain, 200).is_err());
    }

    #[test]
    fn dns_response_rcode_servfail_formerr_err_nxdomain_ok() {
        let srv = build_response(7, "example.com", 1, 2);
        let err = validate_doh_response(&srv, 7, "example.com", 1).unwrap_err();
        assert!(err.contains("SERVFAIL"));
        let fe = build_response(7, "example.com", 1, 1);
        let err = validate_doh_response(&fe, 7, "example.com", 1).unwrap_err();
        assert!(err.contains("FORMERR"));
        let nx = build_response(7, "example.com", 1, 3);
        assert!(validate_doh_response(&nx, 7, "example.com", 1).is_ok());
    }

    #[test]
    fn query_doh_public_guards_and_cancel() {
        let q = build_query(0xABCD, "example.com", 1);
        let cancel = AtomicBool::new(false);
        // 生产 query_doh 内部拒绝非 https（端口 1 不应被连接；快速在解析层拒绝）
        let t0 = Instant::now();
        let r = query_doh("http://127.0.0.1:1/dns-query", &q, 0xABCD, "example.com", 1, 3000, &cancel);
        assert!(r.is_err());
        assert!(t0.elapsed() < Duration::from_millis(500));

        cancel.store(true, Ordering::Release);
        assert!(query_doh("https://dns.alidns.com/dns-query", &q, 0xABCD, "example.com", 1, 3000, &cancel).is_err());
        cancel.store(false, Ordering::Release);
        assert!(query_doh("https://dns.alidns.com/dns-query", &q, 0xABCD, "example.com", 1, 0, &cancel).is_err());
        assert!(query_doh("https://dns.alidns.com/dns-query", &[0u8; 8], 0xABCD, "example.com", 1, 3000, &cancel).is_err());
    }

    #[test]
    fn winhttp_post_roundtrip_local_http_exact_method_headers_body() {
        let tid = 0xBEEFu16;
        let q = build_query(tid, "example.com", 1);
        let expected_resp = build_response(tid, "example.com", 1, 0);
        let raw_http = http_response(
            "200 OK",
            &["Content-Type: Application/DNS-Message; charset=binary"],
            &expected_resp,
        );
        let (base_url, rx, join) = spawn_one_shot_http(raw_http);
        let url = format!("{base_url}/dns-query?src=test");
        let cancel = AtomicBool::new(false);
        let got = query_doh_inner(&url, &q, tid, "example.com", 1, 5000, &cancel, true);
        join.join().unwrap();
        assert_eq!(got.expect("DoH roundtrip should succeed"), expected_resp);

        let captured = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let req_line = captured.head.lines().next().unwrap_or("");
        assert!(req_line.starts_with("POST /dns-query?src=test "), "request line: {req_line}");
        let lower_head = captured.head.to_ascii_lowercase();
        assert!(lower_head.contains("\ncontent-type: application/dns-message\r\n"), "headers: {}", captured.head);
        assert!(lower_head.contains("\naccept: application/dns-message\r\n"), "headers: {}", captured.head);
        assert_eq!(captured.body, q, "POST body must equal DNS query wire byte-for-byte");
    }

    #[test]
    fn winhttp_session_reused_across_sequential_queries() {
        // 同一工作线程连续查询不同临时端口上游：thread_local session 复用且各自 connect 独立。
        let tid = 0x2222u16;
        let q = build_query(tid, "example.org", 28);
        let expected_resp = build_response(tid, "example.org", 28, 3);
        let cancel = AtomicBool::new(false);
        for _ in 0..2 {
            let raw_http = http_response("200 OK", &["Content-Type: application/dns-message"], &expected_resp);
            let (base_url, _rx, join) = spawn_one_shot_http(raw_http);
            let got = query_doh_inner(&format!("{base_url}/dns-query"), &q, tid, "example.org", 28, 5000, &cancel, true);
            join.join().unwrap();
            assert_eq!(got.unwrap(), expected_resp);
        }
    }

    #[test]
    fn winhttp_rejects_wrong_or_missing_content_type_and_bad_status() {
        let tid = 0x33u16;
        let q = build_query(tid, "example.com", 1);
        let resp = build_response(tid, "example.com", 1, 0);
        let cancel = AtomicBool::new(false);

        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("wrong content-type", http_response("200 OK", &["Content-Type: text/plain"], &resp)),
            ("suffix content-type", http_response("200 OK", &["Content-Type: application/dns-message2"], &resp)),
            ("missing content-type", {
                let mut h = format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", resp.len()).into_bytes();
                h.extend_from_slice(&resp);
                h
            }),
            ("non-200 status", http_response("503 Service Unavailable", &["Content-Type: application/dns-message"], &resp)),
        ];

        for (label, raw) in cases {
            let (base_url, _rx, join) = spawn_one_shot_http(raw);
            let r = query_doh_inner(&format!("{base_url}/dns-query"), &q, tid, "example.com", 1, 5000, &cancel, true);
            join.join().unwrap();
            assert!(r.is_err(), "{label} should be rejected");
        }
    }

    #[test]
    fn winhttp_rejects_oversized_body_and_declared_length() {
        let tid = 0x44u16;
        let q = build_query(tid, "example.com", 1);
        let cancel = AtomicBool::new(false);

        // 1) 无 Content-Length 的流式响应：超过 65536 字节必须中断报错
        let mut streaming = b"HTTP/1.0 200 OK\r\nContent-Type: application/dns-message\r\nConnection: close\r\n\r\n".to_vec();
        streaming.resize(b"HTTP/1.0 200 OK\r\nContent-Type: application/dns-message\r\nConnection: close\r\n\r\n".len() + 70000, 0u8);
        let (base_url, _rx, join) = spawn_one_shot_http(streaming);
        let r1 = query_doh_inner(&format!("{base_url}/dns-query"), &q, tid, "example.com", 1, 5000, &cancel, true);
        let _ = join.join();
        let e1 = r1.expect_err("oversized streaming body must fail");
        assert!(e1.contains("65536"), "unexpected error: {e1}");

        // 2) Content-Length 声明超限：未读体即快速拒绝
        let raw_cl = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 70000\r\nConnection: close\r\n\r\n".to_vec();
        let (base_url, _rx2, join2) = spawn_one_shot_http(raw_cl);
        let r2 = query_doh_inner(&format!("{base_url}/dns-query"), &q, tid, "example.com", 1, 3000, &cancel, true);
        let _ = join2.join();
        assert!(r2.is_err());
    }

    /// 读取一次完整 HTTP 请求头与 body（带超时保护，失败仅返回 false）。
    fn read_full_request(stream: &mut std::net::TcpStream) -> bool {
        stream.set_nonblocking(false).ok();
        stream.set_read_timeout(Some(Duration::from_secs(4))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(4))).ok();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 2048];
        let head_end = loop {
            if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
            if raw.len() > 65536 {
                return false;
            }
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => return false,
                Ok(n) => raw.extend_from_slice(&tmp[..n]),
            }
        };
        let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
        let mut cl = 0usize;
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    cl = v.trim().parse::<usize>().unwrap_or(0);
                }
            }
        }
        let mut have = raw.len() - head_end;
        while have < cl {
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => return false,
                Ok(n) => have += n,
            }
        }
        true
    }

    fn accept_with_deadline(listener: &TcpListener) -> Option<std::net::TcpStream> {
        listener.set_nonblocking(true).ok();
        let t0 = Instant::now();
        loop {
            match listener.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(false).ok();
                    return Some(s);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if t0.elapsed() > Duration::from_secs(4) {
                        return None;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return None,
            }
        }
    }

    /// 假服务：accept 后读完请求便完全不回字节挂起（直到 stop 置位或最长 hold_ms）。
    fn spawn_hung_server(hold_ms: u64) -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind hung server");
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_th = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let Some(mut stream) = accept_with_deadline(&listener) else { return };
            let _ = read_full_request(&mut stream);
            let t0 = Instant::now();
            while !stop_th.load(Ordering::Acquire) && t0.elapsed() < Duration::from_millis(hold_ms) {
                thread::sleep(Duration::from_millis(20));
            }
        });
        (format!("http://127.0.0.1:{port}/dns-query"), stop, join)
    }

    /// 假服务：先回合法 200 响应头与较大 Content-Length，随后每 120ms 只滴漏 1 字节 body。
    fn spawn_slow_drip_server() -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind drip server");
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_th = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let Some(mut stream) = accept_with_deadline(&listener) else { return };
            if !read_full_request(&mut stream) {
                return;
            }
            let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 2000\r\nConnection: close\r\n\r\n";
            if stream.write_all(head).is_err() {
                return;
            }
            let t0 = Instant::now();
            while !stop_th.load(Ordering::Acquire) && t0.elapsed() < Duration::from_secs(10) {
                if stream.write_all(&[0u8]).and_then(|_| stream.flush()).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(120));
            }
        });
        (format!("http://127.0.0.1:{port}/dns-query"), stop, join)
    }

    #[test]
    fn winhttp_hard_budget_bound_on_hung_server() {
        let tid = 0x5151u16;
        let q = build_query(tid, "example.com", 1);
        let (url, stop, join) = spawn_hung_server(10_000);
        let cancel = AtomicBool::new(false);
        let t0 = Instant::now();
        let r = query_doh_inner(&url, &q, tid, "example.com", 1, 600, &cancel, true);
        let elapsed = t0.elapsed();
        stop.store(true, Ordering::Release);
        let _ = join.join();
        eprintln!("[budget-bound] budget=600ms elapsed={}ms err={:?}", elapsed.as_millis(), r.as_ref().err());
        assert!(r.is_err(), "hung server must fail");
        assert!(elapsed >= Duration::from_millis(500), "should wait near budget, got {elapsed:?}");
        assert!(elapsed <= Duration::from_millis(1200), "must return within hard budget upper bound 1.2s, got {elapsed:?}");
    }

    #[test]
    fn winhttp_cancel_interrupts_slow_drip_within_400ms() {
        let tid = 0x6262u16;
        let q = build_query(tid, "example.com", 1);
        let (url, stop, join) = spawn_slow_drip_server();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_th = Arc::clone(&cancel);
        let cancel_at_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mark_at = Arc::clone(&cancel_at_ms);
        let t0 = Instant::now();
        let canceller = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            cancel_th.store(true, Ordering::Release);
            mark_at.store(t0.elapsed().as_millis() as u64, Ordering::Release);
        });
        let r = query_doh_inner(&url, &q, tid, "example.com", 1, 8000, &cancel, true);
        let done_ms = t0.elapsed().as_millis() as u64;
        stop.store(true, Ordering::Release);
        let _ = canceller.join();
        let _ = join.join();
        let c_at = cancel_at_ms.load(Ordering::Acquire);
        let after_cancel = done_ms.saturating_sub(c_at);
        eprintln!("[cancel-bound] budget=8000ms cancel_at={c_at}ms done={done_ms}ms after_cancel={after_cancel}ms");
        assert!(r.is_err(), "cancelled query must return Err");
        assert!(c_at >= 280 && c_at < 900, "unexpected cancel trigger time {c_at}ms");
        assert!(after_cancel <= 400, "must return within 400ms after cancel, got {after_cancel}ms");
        assert!(done_ms < 1500, "total wall clock must be far below 8s budget, got {done_ms}ms");
    }

    #[test]
    fn winhttp_repeated_timeout_cancel_no_leak_and_recovery() {
        let tid = 0x7373u16;
        let q = build_query(tid, "example.com", 1);
        let cancel = AtomicBool::new(false);

        // 先预热一次健康请求，让池线程与 thread_local session 句柄就绪，再取句柄基线。
        let expected_resp = build_response(tid, "example.com", 1, 0);
        {
            let raw_http = http_response("200 OK", &["Content-Type: application/dns-message"], &expected_resp);
            let (base_url, _rx, join) = spawn_one_shot_http(raw_http);
            let got = query_doh_inner(&format!("{base_url}/dns-query"), &q, tid, "example.com", 1, 2000, &cancel, true);
            join.join().unwrap();
            assert_eq!(got.unwrap(), expected_resp);
        }
        let handles_before = current_handle_count();
        eprintln!("[handle-count] before storm = {handles_before}");

        for round in 0..10 {
            if round % 2 == 0 {
                // 5 次硬预算超时
                let (url, stop, join) = spawn_hung_server(5_000);
                let t0 = Instant::now();
                let r = query_doh_inner(&url, &q, tid, "example.com", 1, 120, &cancel, true);
                let el = t0.elapsed();
                stop.store(true, Ordering::Release);
                let _ = join.join();
                assert!(r.is_err());
                assert!(el <= Duration::from_millis(600), "timeout round {round} slow: {el:?}");
            } else {
                // 5 次取消中断
                let (url, stop, join) = spawn_slow_drip_server();
                let c = Arc::new(AtomicBool::new(false));
                let c_th = Arc::clone(&c);
                let canc = thread::spawn(move || {
                    thread::sleep(Duration::from_millis(60));
                    c_th.store(true, Ordering::Release);
                });
                let t0 = Instant::now();
                let r = query_doh_inner(&url, &q, tid, "example.com", 1, 5000, &c, true);
                let el = t0.elapsed();
                stop.store(true, Ordering::Release);
                let _ = canc.join();
                let _ = join.join();
                assert!(r.is_err());
                assert!(el <= Duration::from_millis(500), "cancel round {round} slow: {el:?}");
            }
        }

        // 池线程总数与活跃任务数均有界：等待遗留阻塞调用因紧超时退出并回收句柄。
        let pool_total = {
            let st = lock_pool(&pool_shared().state);
            st.total
        };
        assert!(pool_total <= MAX_SLOTS, "pool threads {pool_total} exceed cap");
        assert!(POOL_THREADS_LIVE.load(Ordering::Acquire) <= MAX_SLOTS);
        let settle_start = Instant::now();
        while ACTIVE_JOBS.load(Ordering::Acquire) > 0 && settle_start.elapsed() < Duration::from_secs(3) {
            thread::sleep(Duration::from_millis(30));
        }
        assert_eq!(ACTIVE_JOBS.load(Ordering::Acquire), 0, "all lingering jobs must finish and release handles");

        thread::sleep(Duration::from_millis(100)); // 给 OS 关闭句柄回收短暂余量
        let handles_after = current_handle_count();
        eprintln!("[handle-count] after storm+settle = {handles_after} (delta={})", handles_after as i64 - handles_before as i64);
        assert!(handles_after as i64 <= handles_before as i64 + 64, "handle leak suspected: {handles_before} -> {handles_after}");

        // 随后正常假服务请求连续 3 次成功
        for i in 0..3 {
            let raw_http = http_response("200 OK", &["Content-Type: application/dns-message"], &expected_resp);
            let (base_url, _rx, join) = spawn_one_shot_http(raw_http);
            let t0 = Instant::now();
            let got = query_doh_inner(&format!("{base_url}/dns-query"), &q, tid, "example.com", 1, 2000, &cancel, true);
            join.join().unwrap();
            eprintln!("[recovery] post-storm healthy query #{i} elapsed={}ms", t0.elapsed().as_millis());
            assert_eq!(got.expect("healthy query after storm must succeed"), expected_resp);
        }
    }

    #[test]
    fn winhttp_long_content_type_header_over_512_units() {
        let tid = 0x8484u16;
        let q = build_query(tid, "example.com", 1);
        let expected_resp = build_response(tid, "example.com", 1, 0);
        let cancel = AtomicBool::new(false);

        // 总长 ~760 UTF-16 单元（~1520 字节），远超旧实现折半后的 512 单元可用上限。
        let long_valid_ct = format!("Application/DNS-Message; charset=utf-8; x-pad={}", "a".repeat(700));
        assert!(long_valid_ct.chars().count() > 700);
        let mut raw_ok = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {long_valid_ct}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            expected_resp.len()
        )
        .into_bytes();
        raw_ok.extend_from_slice(&expected_resp);
        let (base_url, _rx, join) = spawn_one_shot_http(raw_ok);
        let got = query_doh_inner(&format!("{base_url}/dns-query"), &q, tid, "example.com", 1, 5000, &cancel, true);
        join.join().unwrap();
        assert_eq!(got.expect("long (>700 chars) Content-Type must parse without truncation/corruption"), expected_resp);

        // 长参数同样不能掩盖错误 media-type
        let long_bad_ct = format!("application/dns-message2; x-pad={}", "b".repeat(700));
        let mut raw_bad = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {long_bad_ct}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            expected_resp.len()
        )
        .into_bytes();
        raw_bad.extend_from_slice(&expected_resp);
        let (base_url2, _rx2, join2) = spawn_one_shot_http(raw_bad);
        let got_bad = query_doh_inner(&format!("{base_url2}/dns-query"), &q, tid, "example.com", 1, 5000, &cancel, true);
        join2.join().unwrap();
        assert!(got_bad.is_err());
    }

    #[test]
    fn pool_in_flight_admission_rejects_overflow_deterministically() {
        // 独立容量 2 的池实例（与生产共用同一套 submit_job_to / worker / InFlightSlotGuard 逻辑），不依赖 sleep 碰运气。
        let pool = new_pool_shared(2);
        let entered = Arc::new((Mutex::new(0usize), Condvar::new()));
        let gate = Arc::new((Mutex::new(false), Condvar::new()));

        for _ in 0..2 {
            let ent = Arc::clone(&entered);
            let gt = Arc::clone(&gate);
            let submitted = submit_job_to(&pool, Box::new(move || {
                {
                    let mut n = ent.0.lock().unwrap_or_else(|e| e.into_inner());
                    *n += 1;
                    ent.1.notify_all();
                }
                // 门闩等待带 5s 上限：即使测试中途断言失败，闭包也绝不永久阻塞挂死进程。
                let open = gt.0.lock().unwrap_or_else(|e| e.into_inner());
                let (open_after, _) = gt
                    .1
                    .wait_timeout_while(open, Duration::from_secs(5), |o| !*o)
                    .unwrap_or_else(|e| e.into_inner());
                drop(open_after);
            }));
            assert!(submitted.is_ok(), "first 2 jobs must be admitted");
        }

        // 用 Condvar 精确等待两个闭包都真正进入执行态（零 sleep 轮询、零碰运气）。
        {
            let n = entered.0.lock().unwrap_or_else(|e| e.into_inner());
            let (n_after, _) = entered
                .1
                .wait_timeout_while(n, Duration::from_secs(5), |v| *v < 2)
                .unwrap_or_else(|e| e.into_inner());
            assert_eq!(*n_after, 2, "both occupying jobs must have entered execution");
        }
        {
            let st = lock_pool(&pool.state);
            assert_eq!(st.in_flight, 2, "both running jobs hold in_flight slots");
            assert!(st.queue.is_empty(), "queue empty while both jobs are executing");
        }

        // 容量已满时连续快速提交 5 次：5 次全部立即 Err，总耗时 <50ms，绝不入队。
        let t0 = Instant::now();
        for i in 0..5 {
            let r = submit_job_to(&pool, Box::new(|| {}));
            assert!(r.is_err(), "overflow submit #{i} must be rejected");
        }
        let elapsed = t0.elapsed();
        eprintln!("[in-flight-admission] 5 overflow submits all Err in {}ms (in_flight stays 2)", elapsed.as_millis());
        assert!(elapsed < Duration::from_millis(50), "5 rejections took {elapsed:?}, expected <50ms");
        {
            let st = lock_pool(&pool.state);
            assert_eq!(st.in_flight, 2, "rejected submissions must not touch in_flight");
            assert!(st.queue.is_empty(), "rejected submissions must never be pushed to queue");
        }

        // 放开屏障前再次确认名额仍由 worker 持有（未被任何外部调用方归还）。
        {
            let mut open = gate.0.lock().unwrap_or_else(|e| e.into_inner());
            *open = true;
            gate.1.notify_all();
        }
        {
            let st = lock_pool(&pool.state);
            let (st_after, _) = pool
                .cv
                .wait_timeout_while(st, Duration::from_secs(5), |s| s.in_flight > 0)
                .unwrap_or_else(|e| e.into_inner());
            assert_eq!(st_after.in_flight, 0, "all slots must be returned after worker completion");
            assert!(st_after.queue.is_empty());
        }

        // 名额归还后：本池可再次接纳新任务；随后正常 DoH（本地假服务）请求成功。
        let (done_tx, done_rx) = mpsc::channel();
        let next_job = submit_job_to(&pool, Box::new(move || {
            let _ = done_tx.send(());
        }));
        assert!(next_job.is_ok(), "pool must admit new work after slots returned");
        done_rx.recv_timeout(Duration::from_secs(5)).expect("recycled slot task executed");

        let tid = 0x9696u16;
        let q = build_query(tid, "example.com", 1);
        let expected_resp = build_response(tid, "example.com", 1, 0);
        let raw_http = http_response("200 OK", &["Content-Type: application/dns-message"], &expected_resp);
        let (base_url, _rx, join) = spawn_one_shot_http(raw_http);
        let cancel = AtomicBool::new(false);
        let got = query_doh_inner(&format!("{base_url}/dns-query"), &q, tid, "example.com", 1, 2000, &cancel, true);
        join.join().unwrap();
        assert_eq!(got.expect("normal DoH query after pool recovery must succeed"), expected_resp);
    }
}
