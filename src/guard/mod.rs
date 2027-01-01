//! MemTide 轻量守护模块（方案 C：桌面软件弹窗守护 + 本地 DNS / 轻量 Hosts 双模广告域名拦截）。
//!
//! 两个子能力均默认关闭、彼此独立，绝不安装根证书（可选免证书 HTTP 代理与系统代理托管默认关闭，关闭/退出自动恢复原设置）：
//! - \`popup\`：纯 Win32 \`SetWinEventHook\` 事件驱动桌面弹窗识别与温和隐藏/关闭（支持 3 秒指针抓窗、导入外部规则与一键误杀还原）；
//! - \`dns\`：纯标准库本地 UDP DNS 广告过滤（30 万+ 域 <0.05ms 查表、真后缀匹配、实时计数与放行日志、Clash/TUN 安全跳过与断网自恢复）；
//! - \`hosts\`：多格式公开规则库解析/WinHTTP 订阅与轻量离线分段 Hosts 回退引擎（限额 10,000 域防卡顿）。
//!
//! 生命周期约束（本轮）：开机自动、手动应用/重载、关闭、紧急恢复、退出全部进入同一个
//! 单线程协调器串行执行。每次请求携带代号（epoch），代号失效/退出/超时的在途操作通过
//! 取消闭包在阶段间退出，返回结果只在同一提交临界区内核验代号后才合并落盘；旧代际结果
//! 不得写回配置、错误、运行态或成功计数。执行层（dns/hosts）只改工作副本并返回结果。

pub mod dns;
pub(crate) mod doh;
pub mod hosts;
pub(crate) mod http_proxy;
pub mod popup;
pub(crate) mod sysproxy;

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

static GUARD_SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

/// 开机自动启动的退避序列（毫秒）：初始尝试立即执行，失败后依次等待 3/5/8/12 秒再试，共 5 次。
const AUTOSTART_BACKOFFS_MS: [u64; 4] = [3_000, 5_000, 8_000, 12_000];
/// 与 dns-core 对齐的操作总预算（单个 Instant 截止贯穿一次调用，含 32 条备份的逐卡恢复尝试）：
/// 启动/重载 60s、停止/恢复备份 15s、紧急恢复 20s。guard 等待上限 = 最大单次操作预算 + 收尾余量，
/// 不再使用 600s 之类的超长等待；取消闭包使排队在后的请求只需等待在途后端调用的取消边界。
const DNS_START_BUDGET_MS: u64 = 60_000;
const DNS_STOP_BUDGET_MS: u64 = 15_000;
const DNS_RESTORE_BUDGET_MS: u64 = 20_000;
const GUARD_FINALIZE_MARGIN_MS: u64 = 4_000;
/// 调用方等待最终结果的上限；超时即取消本请求并排队做一次安全停止，绝不让旧操作事后接管。
const DEFAULT_WAIT_LIMIT_MS: u64 = DNS_START_BUDGET_MS + GUARD_FINALIZE_MARGIN_MS;
const EVENT_CAP: usize = 64;
/// 孤儿备份提示的最小重检间隔：避免 UI 频繁刷快照时反复触盘。
const ORPHAN_BACKUP_CACHE_TTL: Duration = Duration::from_secs(15);
/// 兼容仅监听模式默认回退端口：避开受阻的端口 53，并避开 Windows mDNS 独占占用的 UDP 5353（独占绑定会报 os error 10013）。
pub const LISTEN_ONLY_FALLBACK_PORT: u16 = 15353;

// ───────────────────────────── 公开快照 ─────────────────────────────

/// 供主界面、托盘浮窗与 \`/v1/status\` 消费的轻量守护运行态快照（零重计算）。
#[derive(Debug, Clone, Default)]
pub struct GuardSnapshot {
    pub popup_enabled: bool,
    pub popup_hook_active: bool,
    pub popup_mode: popup::PopupGuardMode,
    pub popup_rules_enabled: usize,
    pub popup_hits_session: u64,
    pub popup_blocked_session: u64,
    pub popup_hits_today: u64,
    pub popup_blocked_today: u64,
    pub popup_hits_total: u64,
    pub popup_blocked_total: u64,

    pub hosts_enabled: bool,
    pub domain_engine: hosts::DomainGuardEngine,
    pub hosts_active_domains: usize,
    pub hosts_sources_enabled: usize,
    pub hosts_last_error: Option<String>,
    /// 最近一次成功应用/关闭域名拦截的时间戳（Unix 秒，0 表示暂无记录）。
    pub hosts_last_applied_unix: i64,

    pub dns_running: bool,
    pub dns_listen_port: u16,
    pub dns_takeover_active: bool,
    pub dns_loaded_raw_rules: usize,
    pub dns_loaded_pruned_roots: usize,
    pub dns_queries_session: u64,
    pub dns_blocked_session: u64,
    pub dns_queries_today: u64,
    pub dns_blocked_today: u64,
    pub dns_queries_total: u64,
    pub dns_blocked_total: u64,

    /// 免证书本地 HTTP 代理运行态（只读内存计数快照，不在 UI 线程读 HKCU 或探测端口）。
    pub http_proxy_running: bool,
    pub http_proxy_port: u16,
    pub http_proxy_blocked_session: u64,
    pub http_proxy_active_conns: usize,

    /// 最新持久化意图是否要求本地 DNS 守护运行（enabled && engine == LocalDns）。
    pub dns_intent_enabled: bool,
    /// 已定小写阶段串：disabled/pending/starting/listening/takeover/failed/stopping。
    pub dns_phase: String,
    /// 当前代际最后一次经核验的失败原因；成功/明确关闭后清空，新尝试期间保留旧错并另记时间。
    pub dns_last_error: Option<String>,
    /// 最近一次停止/紧急恢复是否留下未完成的网卡 DNS 恢复（部分失败/坏备份留存）。
    pub dns_restore_partial: bool,
    /// 启动/恢复后低频缓存的非提权孤儿 `dns_backup.json` 告警（禁止每帧扫盘）。
    pub orphan_backup_warning: Option<String>,
    /// `LocalDns` + 网卡接管失败于回环 53 受阻/NoReply/10048/10013 时建议显示一键兼容降级按钮。
    pub dns_fallback_suggested: bool,

    // ── 独立诊断字段（与 last_applied_unix 无关；失败时刻独立记录）──
    pub dns_last_attempt_unix: i64,
    pub dns_last_success_unix: i64,
    pub dns_last_error_unix: i64,
    pub dns_attempt_count: u64,
    pub dns_success_count: u64,
    pub dns_failure_count: u64,
    pub dns_superseded_count: u64,
    pub dns_last_source: String,
    pub dns_last_stage: String,
    pub dns_last_result: String,
    pub dns_last_duration_ms: u64,
}

// ───────────────────────────── 内部状态 ─────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Disabled,
    Pending,
    Starting,
    Listening,
    Takeover,
    Failed,
    Stopping,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Phase::Disabled => "disabled",
            Phase::Pending => "pending",
            Phase::Starting => "starting",
            Phase::Listening => "listening",
            Phase::Takeover => "takeover",
            Phase::Failed => "failed",
            Phase::Stopping => "stopping",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Op {
    Apply,
    Clear,
    StopDns,
    Emergency,
    Shutdown,
    Rollback,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplyKind {
    Msg,
    Report,
}

enum Reply {
    Msg(Result<String, String>),
    Report(Result<dns::DnsRestoreReport, String>),
}

/// 单次请求的完成通知：完成/被取代/退出取消都会恰好写一次，等待方不会丢唤醒。
struct Waiter {
    kind: ReplyKind,
    slot: Mutex<Option<Reply>>,
    cv: Condvar,
}

impl Waiter {
    fn new(kind: ReplyKind) -> Arc<Waiter> {
        Arc::new(Waiter { kind, slot: Mutex::new(None), cv: Condvar::new() })
    }

    fn complete(&self, r: Reply) {
        let mut s = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if s.is_none() {
            *s = Some(r);
        }
        drop(s);
        self.cv.notify_all();
    }

    fn fail(&self, msg: &str) {
        let r = match self.kind {
            ReplyKind::Msg => Reply::Msg(Err(msg.to_string())),
            ReplyKind::Report => Reply::Report(Err(msg.to_string())),
        };
        self.complete(r);
    }

    fn wait(&self, limit: Duration) -> Option<Reply> {
        let mut s = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = Instant::now() + limit;
        loop {
            if let Some(r) = s.take() {
                return Some(r);
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (ng, _) = self.cv.wait_timeout(s, deadline - now).unwrap_or_else(|e| e.into_inner());
            s = ng;
        }
    }
}

struct Request {
    id: u64,
    op: Op,
    cfg: Option<hosts::HostsGuardConfig>,
    source: &'static str,
    round: usize,
    waiter: Option<Arc<Waiter>>,
}

struct InFlight {
    id: u64,
    op: Op,
    waiter: Option<Arc<Waiter>>,
    superseded: bool,
}

#[derive(Clone)]
struct Retry {
    round: usize,
    next_at: Instant,
    id: u64,
}

struct DiagEvent {
    seq: u64,
    unix: i64,
    source: String,
    phase: String,
    duration_ms: u64,
    result: String,
    attempt: u64,
    success: u64,
    failure: u64,
    superseded: u64,
}

struct Diag {
    seq: u64,
    attempt_count: u64,
    success_count: u64,
    failure_count: u64,
    superseded_count: u64,
    last_attempt_unix: i64,
    last_success_unix: i64,
    last_error_unix: i64,
    last_source: String,
    last_stage: String,
    last_result: String,
    last_duration_ms: u64,
    events: VecDeque<DiagEvent>,
}

impl Diag {
    fn new() -> Diag {
        Diag {
            seq: 0,
            attempt_count: 0,
            success_count: 0,
            failure_count: 0,
            superseded_count: 0,
            last_attempt_unix: 0,
            last_success_unix: 0,
            last_error_unix: 0,
            last_source: String::new(),
            last_stage: String::new(),
            last_result: String::new(),
            last_duration_ms: 0,
            events: VecDeque::new(),
        }
    }

    /// 只记录协调器自身的阶段/计数/耗时/结果分类；绝不写入后端错误原文或任何查询内容。
    fn event(&mut self, unix: i64, source: &str, phase: &str, duration_ms: u64, result: &str) {
        self.seq += 1;
        if self.events.len() >= EVENT_CAP {
            self.events.pop_front();
        }
        self.events.push_back(DiagEvent {
            seq: self.seq,
            unix,
            source: source.to_string(),
            phase: phase.to_string(),
            duration_ms,
            result: result.to_string(),
            attempt: self.attempt_count,
            success: self.success_count,
            failure: self.failure_count,
            superseded: self.superseded_count,
        });
    }
}

struct Inner {
    next_id: u64,
    epoch: u64,
    queue: VecDeque<Request>,
    retry: Option<Retry>,
    desired_cfg: Option<hosts::HostsGuardConfig>,
    reconcile: bool,
    shutting_down: bool,
    shutdown_done: bool,
    /// 退出收尾的最终核验结果（仅 shutdown_done 后有值；供后续重试调用者如实返回）。
    shutdown_result: Option<Result<(), String>>,
    /// 是否已记录过一次退出等待超时（并发/重试调用者超时不得重复计数或重复恢复）。
    shutdown_timeout_recorded: bool,
    worker_started: bool,
    worker_handle: Option<JoinHandle<()>>,
    init_done: bool,
    in_flight: Option<InFlight>,
    phase: Phase,
    last_error: Option<String>,
    restore_partial: bool,
    orphan_backup_warning: Option<String>,
    orphan_backup_checked_at: Option<Instant>,
    /// 单调代次：防止锁外旧 `snapshot()` 探测晚返回后回写覆盖较新的强制刷新结果。
    orphan_backup_gen: u64,
    diag: Diag,
}

impl Inner {
    fn new() -> Inner {
        Inner {
            next_id: 0,
            epoch: 0,
            queue: VecDeque::new(),
            retry: None,
            desired_cfg: None,
            reconcile: false,
            shutting_down: false,
            shutdown_done: false,
            shutdown_result: None,
            shutdown_timeout_recorded: false,
            worker_started: false,
            worker_handle: None,
            init_done: false,
            in_flight: None,
            phase: Phase::Disabled,
            last_error: None,
            restore_partial: false,
            orphan_backup_warning: None,
            orphan_backup_checked_at: None,
            orphan_backup_gen: 0,
            diag: Diag::new(),
        }
    }
}

fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn intent_of(cfg: &hosts::HostsGuardConfig) -> bool {
    cfg.enabled && cfg.engine == hosts::DomainGuardEngine::LocalDns
}

/// 纯函数：将配置切换为轻量 Hosts 拦截模式（无端口 53 冲突、零加速器影响）。
pub fn apply_hosts_engine_intent(cfg: &mut hosts::HostsGuardConfig) {
    cfg.engine = hosts::DomainGuardEngine::Hosts;
    cfg.enabled = true;
    cfg.dns_takeover_system = false;
}

/// 纯函数：将配置切换为 `LocalDns` 仅监听模式（不改系统 DNS；若原端口为 0 或 53 则改为默认回退端口 15353）。
pub fn apply_listen_only_fallback_intent(cfg: &mut hosts::HostsGuardConfig) {
    cfg.engine = hosts::DomainGuardEngine::LocalDns;
    cfg.enabled = true;
    cfg.dns_takeover_system = false;
    if cfg.dns_listen_port == 0 || cfg.dns_listen_port == dns::DEFAULT_DNS_PORT {
        cfg.dns_listen_port = LISTEN_ONLY_FALLBACK_PORT;
    }
}

/// 判定失败文本是否属于适合提示“改用 Hosts / 仅监听 15353”的回环 53 或权限/占用类错误。
fn is_dns_fallback_error(err: &str) -> bool {
    dns::is_loopback_sport53_blocked_error(err)
        || err.contains("10048")
        || err.contains("AddrInUse")
        || err.contains("已被占用")
        || err.contains("10013")
        || err.contains("权限不足")
        || err.contains("拒绝访问")
}

/// 纯判定：仅在 `LocalDns` + 系统接管模式下，当失败文本命中回环受阻 / NoReply / 10048 / 10013 时置 true。
fn compute_dns_fallback_suggested(
    h_cfg: &hosts::HostsGuardConfig,
    dns_running: bool,
    dns_takeover_active: bool,
    stored_phase: Phase,
    last_error: Option<&str>,
) -> bool {
    if h_cfg.engine != hosts::DomainGuardEngine::LocalDns || !h_cfg.dns_takeover_system {
        return false;
    }
    if dns_running && dns_takeover_active && stored_phase != Phase::Failed {
        return false;
    }
    let effective_err = if stored_phase == Phase::Failed {
        last_error.or(h_cfg.last_apply_error.as_deref())
    } else if !dns_running && h_cfg.enabled {
        last_error.or(h_cfg.last_apply_error.as_deref())
    } else {
        None
    };
    effective_err.is_some_and(is_dns_fallback_error)
}

fn runtime_phase(rt: &dns::DnsRuntimeStatus) -> Phase {
    if rt.takeover_active { Phase::Takeover } else { Phase::Listening }
}

fn stage_of(op: Op) -> &'static str {
    match op {
        Op::Apply => "starting",
        Op::Clear | Op::StopDns | Op::Shutdown => "stopping",
        Op::Emergency | Op::Rollback => "restore",
    }
}

/// 通知并清空队列中已被取代的请求；在途请求的等待方立即收到明确的“未生效”，
/// 其真实结果稍后由 worker 在代号核验后丢弃（不写回任何状态）。
fn supersede_pending(g: &mut Inner, reason: &str) {
    while let Some(req) = g.queue.pop_front() {
        if let Some(w) = &req.waiter {
            w.fail(reason);
        }
    }
    if let Some(f) = &mut g.in_flight {
        if !f.superseded {
            f.superseded = true;
            g.diag.superseded_count += 1;
            if let Some(w) = &f.waiter {
                w.fail(reason);
            }
        }
    }
}

// ───────────────────────────── 免证书本地 HTTP 代理生命周期（仅 RealBackend） ─────────────────────────────

/// HTTP 代理运行时句柄槽。仅在协调器 worker 线程的 reconcile / stop 中变更；
/// UI 快照读取使用 try_lock，绝不阻塞渲染帧，也绝不在这里读注册表。
struct ProxyRt {
    handle: Option<http_proxy::HttpProxyHandle>,
    external_stop: Arc<AtomicBool>,
    current_port: u16,
    last_error: Option<String>,
}

impl Default for ProxyRt {
    fn default() -> Self {
        Self {
            handle: None,
            external_stop: Arc::new(AtomicBool::new(false)),
            current_port: 0,
            last_error: None,
        }
    }
}

static PROXY_STATE: OnceLock<Mutex<ProxyRt>> = OnceLock::new();

fn proxy_rt_cell() -> &'static Mutex<ProxyRt> {
    PROXY_STATE.get_or_init(|| Mutex::new(ProxyRt::default()))
}

/// 纯判定：只有本地 DNS 引擎且总开关、HTTP 代理开关、DNS 实际监听同时就绪才允许跑代理。
fn should_run_http_proxy(cfg: &hosts::HostsGuardConfig, dns_running: bool) -> bool {
    cfg.enabled
        && cfg.engine == hosts::DomainGuardEngine::LocalDns
        && cfg.http_proxy_enabled
        && dns_running
}

/// 纯判定：已有句柄、外部停止位未置位且端口未变化时复用，避免热重载打断浏览器长连接。
fn should_reuse_http_proxy(
    has_handle: bool,
    external_stopped: bool,
    current_port: u16,
    target_port: u16,
) -> bool {
    has_handle && !external_stopped && target_port != 0 && current_port == target_port
}

fn sysproxy_backup_path() -> PathBuf {
    hosts::config_dir()
        .map(|d| d.join("sysproxy_backup.json"))
        .unwrap_or_else(|| std::env::temp_dir().join("memtide_sysproxy_backup.json"))
}

fn stop_http_proxy_locked(rt: &mut ProxyRt) {
    rt.external_stop.store(true, Ordering::SeqCst);
    if let Some(h) = rt.handle.take() {
        h.shutdown();
    }
    rt.current_port = 0;
}

/// 先恢复系统代理，确认注册表已脱离本代理后才停本地监听，杜绝“系统代理指向已停端口”的悬空窗口。
/// 若恢复失败则保留本地监听不停止（避免系统代理仍指向它时变成死代理），并原样返回真实 Err。
fn stop_http_proxy_and_restore_system_proxy() -> Result<(), String> {
    let backup = sysproxy_backup_path();
    sysproxy::restore_system_proxy(&backup)?;
    let mut rt = proxy_rt_cell().lock().unwrap_or_else(|e| e.into_inner());
    stop_http_proxy_locked(&mut rt);
    rt.last_error = None;
    Ok(())
}

/// 供 UI 状态行只读最近一次代理异常原因（try_lock 不等待，不触 HKCU/端口）。
pub(crate) fn http_proxy_last_error() -> Option<String> {
    PROXY_STATE
        .get()
        .and_then(|m| m.try_lock().ok())
        .and_then(|rt| rt.last_error.clone())
}

fn http_proxy_snapshot_fields() -> (bool, u16, u64, usize) {
    let Some(m) = PROXY_STATE.get() else {
        return (false, 0, 0, 0);
    };
    let Ok(rt) = m.try_lock() else {
        return (false, 0, 0, 0);
    };
    match rt.handle.as_ref() {
        Some(h) => {
            let st = h.stats();
            (true, h.local_port(), st.blocked_total, st.active_conns)
        }
        None => (false, 0, 0, 0),
    }
}

/// 纯判定：除“代理应运行且用户明确要求托管系统代理”外，其余情况一律无条件尝试幂等恢复系统代理。
/// 绝不拿新的目标端口去预筛当前 ProxyServer——归属核对由备份内 applied_server / extra_owned_server 完成。
fn should_attempt_sysproxy_restore(cfg: &hosts::HostsGuardConfig, dns_running: bool) -> bool {
    !(cfg.http_proxy_manage_system && should_run_http_proxy(cfg, dns_running))
}

/// 启动或复用本地监听（锁内调用）。端口变化重启时先绑新端口成功再停旧句柄：新端口绑定失败时旧监听继续服务。
fn ensure_http_listener_locked(rt: &mut ProxyRt, target_port: u16) -> Result<u16, String> {
    let reuse = should_reuse_http_proxy(
        rt.handle.is_some(),
        rt.external_stop.load(Ordering::SeqCst),
        rt.current_port,
        target_port,
    );
    if reuse {
        rt.last_error = None;
        return Ok(rt.current_port);
    }
    let external_stop = Arc::new(AtomicBool::new(false));
    let block_fn: Arc<dyn Fn(&str) -> bool + Send + Sync> =
        Arc::new(|domain: &str| dns::proxy_is_blocked(domain));
    let resolve_fn: Arc<dyn Fn(&str) -> Result<Vec<std::net::IpAddr>, String> + Send + Sync> =
        Arc::new(|host: &str| dns::proxy_resolve_host(host, 3_000));
    match http_proxy::HttpProxyHandle::start(
        http_proxy::HttpProxyConfig { bind_port: target_port, max_conns: 128 },
        Arc::clone(&external_stop),
        block_fn,
        resolve_fn,
    ) {
        Ok(h) => {
            let port = h.local_port();
            rt.external_stop.store(true, Ordering::SeqCst);
            if let Some(old) = rt.handle.take() {
                old.shutdown();
            }
            rt.external_stop = external_stop;
            rt.handle = Some(h);
            rt.current_port = port;
            rt.last_error = None;
            Ok(port)
        }
        Err(e) => {
            let msg = format!("HTTP 代理监听 127.0.0.1:{target_port} 启动失败：{e}");
            rt.last_error = Some(msg.clone());
            Err(msg)
        }
    }
}

fn reconcile_http_proxy(
    cfg: &hosts::HostsGuardConfig,
    dns_apply_ok: bool,
    cancelled: bool,
) -> Result<(), String> {
    let backup_path = sysproxy_backup_path();
    let backup: &Path = &backup_path;
    let dns_running = dns::runtime_status().running;
    let want_listener = should_run_http_proxy(cfg, dns_running);

    // 原 DNS apply 失败或请求已取消/被取代：绝不强制开新系统代理。
    if !dns_apply_ok || cancelled {
        let keep_managed_proxy = cfg.enabled
            && cfg.engine == hosts::DomainGuardEngine::LocalDns
            && cfg.http_proxy_enabled
            && cfg.http_proxy_manage_system
            && dns_running;
        if keep_managed_proxy {
            return Ok(());
        }
        // 先恢复系统代理（无条件幂等，归属由备份判定），成功后才停本地监听；失败返回真实 Err 由上层合并双方错误。
        if let Err(re) = sysproxy::restore_system_proxy(backup) {
            let msg = format!("系统代理恢复失败：{re}");
            {
                let mut rt = proxy_rt_cell().lock().unwrap_or_else(|e| e.into_inner());
                rt.last_error = Some(msg.clone());
            }
            return Err(msg);
        }
        if !dns_running || !cfg.http_proxy_enabled || cfg.engine != hosts::DomainGuardEngine::LocalDns {
            let mut rt = proxy_rt_cell().lock().unwrap_or_else(|e| e.into_inner());
            stop_http_proxy_locked(&mut rt);
            rt.last_error = None;
        }
        return Ok(());
    }

    // 1) 解除托管路径（manage_system=false、代理关闭、切 Hosts、DNS 未监听）：
    //    必须先无条件 restore 恢复原系统代理（如 Clash 7897），再启新 B / 停旧 A，绝不用新端口预筛！
    if should_attempt_sysproxy_restore(cfg, dns_running) {
        if let Err(re) = sysproxy::restore_system_proxy(backup) {
            let msg = format!("系统代理恢复失败：{re}");
            {
                let mut rt = proxy_rt_cell().lock().unwrap_or_else(|e| e.into_inner());
                rt.last_error = Some(msg.clone());
            }
            crate::log::error(&format!("http_proxy sysproxy restore failed: {re}"));
            return Err(msg);
        }
        if !want_listener {
            let mut rt = proxy_rt_cell().lock().unwrap_or_else(|e| e.into_inner());
            stop_http_proxy_locked(&mut rt);
            rt.last_error = if cfg.http_proxy_enabled
                && cfg.enabled
                && cfg.engine == hosts::DomainGuardEngine::LocalDns
                && !dns_running
            {
                Some("本地 DNS 监听未就绪，HTTP 代理已保持安全关闭".to_string())
            } else {
                None
            };
            return Ok(());
        }
        // 此处 want_listener=true 且 should_attempt_sysproxy_restore=true，必然为 manage_system=false 纯监听模式。
        let mut rt = proxy_rt_cell().lock().unwrap_or_else(|e| e.into_inner());
        if !(1024..=65535).contains(&cfg.http_proxy_port) {
            rt.last_error = Some(format!(
                "HTTP 代理端口 {} 不在 1024..=65535 合法范围内",
                cfg.http_proxy_port
            ));
            return Ok(());
        }
        let _ = ensure_http_listener_locked(&mut rt, cfg.http_proxy_port);
        return Ok(());
    }

    // 2) 开启/保持系统代理托管（want_listener=true 且 manage_system=true）。
    if !(1024..=65535).contains(&cfg.http_proxy_port) {
        let msg = format!("HTTP 代理端口 {} 不在 1024..=65535 合法范围内", cfg.http_proxy_port);
        let rr = sysproxy::restore_system_proxy(backup);
        {
            let mut rt = proxy_rt_cell().lock().unwrap_or_else(|e| e.into_inner());
            if rr.is_ok() {
                stop_http_proxy_locked(&mut rt);
            }
            rt.last_error = Some(msg.clone());
        }
        return Err(match rr {
            Ok(()) => format!("{msg}（系统代理已恢复）"),
            Err(re) => format!("{msg}；另系统代理恢复失败：{re}"),
        });
    }

    let port = {
        let mut rt = proxy_rt_cell().lock().unwrap_or_else(|e| e.into_inner());
        match ensure_http_listener_locked(&mut rt, cfg.http_proxy_port) {
            Ok(p) => p,
            Err(msg) => {
                let has_surviving = rt.handle.is_some();
                drop(rt);
                if has_surviving {
                    // 旧监听仍在运行且系统代理仍指向旧端口：保留旧监听避免死代理，同时如实返回 Err。
                    return Err(format!("{msg}（原监听仍保留运行）"));
                }
                return match sysproxy::restore_system_proxy(backup) {
                    Ok(()) => Err(msg),
                    Err(re) => Err(format!("{msg}；另系统代理恢复失败：{re}")),
                };
            }
        }
    };

    // 只有本地端口确认监听后才接管/更新系统代理（manage_system=true）。
    let expected = format!("127.0.0.1:{port}");
    let cur = sysproxy::read_system_proxy();
    if cur.proxy_enable != 1 || cur.proxy_server.as_deref() != Some(expected.as_str()) {
        if let Err(e) = sysproxy::apply_system_proxy_for_port(port, backup) {
            // 事务回滚：备份含新旧归属候选，restore 能识别当前注册表停在 A 还是 B；先 restore 再决定是否停代理。
            let rr = sysproxy::restore_system_proxy(backup);
            {
                let mut rt = proxy_rt_cell().lock().unwrap_or_else(|e| e.into_inner());
                if rr.is_ok() {
                    stop_http_proxy_locked(&mut rt);
                }
                rt.last_error = Some(format!("设置 Windows 系统代理失败：{e}"));
            }
            return Err(match rr {
                Ok(()) => format!("HTTP 代理已监听 127.0.0.1:{port}，但设置 Windows 系统代理失败：{e}"),
                Err(re) => format!(
                    "HTTP 代理已监听 127.0.0.1:{port}，但设置 Windows 系统代理失败：{e}；另回滚恢复系统代理失败：{re}"
                ),
            });
        }
    }
    Ok(())
}

/// 纯函数合并（apply 类 Result<String, String>）：Ok+Err 返回含原 DNS 成功摘要的 Err，绝不谎报全成功。
fn merge_restore_err(
    base: Result<String, String>,
    restore: Result<(), String>,
) -> Result<String, String> {
    match (base, restore) {
        (Ok(msg), Ok(())) => Ok(msg),
        (Ok(msg), Err(pe)) => Err(format!("{msg}；但 HTTP 代理/系统代理收尾失败：{pe}（DNS 独立结果保留）")),
        (Err(e), Ok(())) => Err(e),
        (Err(e), Err(pe)) => Err(format!("{e}；另 HTTP 代理/系统代理恢复失败：{pe}")),
    }
}

/// 纯函数合并（stop 类 Result<(), String>）：原 stop 与代理/系统代理恢复任一 Err 都合并返回，两边文本均保留。
fn merge_stop_with_proxy(r: Result<(), String>, pr: Result<(), String>) -> Result<(), String> {
    match (r, pr) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), Ok(())) => Err(e),
        (Ok(()), Err(pe)) => Err(format!("系统代理恢复失败：{pe}（DNS 停止独立结果已保留）")),
        (Err(e), Err(pe)) => Err(format!("{e}；另系统代理恢复失败：{pe}")),
    }
}

/// 纯函数合并（emergency 类）：不改 Result<DnsRestoreReport, String> 签名，失败文本内嵌 report 关键计数。
fn merge_emergency_with_proxy(
    base: Result<dns::DnsRestoreReport, String>,
    restore: Result<(), String>,
) -> Result<dns::DnsRestoreReport, String> {
    match (base, restore) {
        (Ok(rep), Ok(())) => Ok(rep),
        (Ok(rep), Err(pe)) => Err(format!(
            "DNS 紧急恢复已执行（restored={}、failed={}、pending_backup={}），但系统代理恢复失败：{pe}（DNS 独立结果保留）",
            rep.restored, rep.failed, rep.pending_backup
        )),
        (Err(e), Ok(())) => Err(e),
        (Err(e), Err(pe)) => Err(format!("{e}；另系统代理恢复失败：{pe}")),
    }
}

// ───────────────────────────── 后端适配 ─────────────────────────────

/// 生命周期协调器与真实 DNS/Hosts 引擎之间的窄接口。执行层只修改工作副本并返回结果，
/// 不直接写 ad_guard.json；取消闭包在每个阶段边界被查询，返回 true 表示本轮必须释放资源退出。
pub(crate) trait GuardBackend: Send + Sync {
    fn load_config(&self) -> hosts::HostsGuardConfig;
    fn save_config(&self, cfg: &hosts::HostsGuardConfig) -> Result<(), String>;
    /// 协调器在代号复核通过的同一临界区内提交“意图+运行结果”完整合并配置；实现方仍保护统计与规则元数据不回退。
    fn commit_merged_config(&self, cfg: &hosts::HostsGuardConfig) -> Result<(), String>;
    fn apply_current_config(
        &self,
        cfg: &mut hosts::HostsGuardConfig,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<String, String>;
    /// 带绝对截止的执行入口：默认兼容旧实现；`RealBackend` 接线 `hosts::apply_current_config_with_deadline`。
    fn apply_current_config_with_deadline(
        &self,
        cfg: &mut hosts::HostsGuardConfig,
        cancelled: &dyn Fn() -> bool,
        _deadline: Instant,
    ) -> Result<String, String> {
        self.apply_current_config(cfg, cancelled)
    }
    /// 单次、带总截止预算的停止/恢复：一次调用内尝试恢复全部备份条目并核验；Err 即终态（保留监听/备份），
    /// 调用方不得再调用 stop/best_effort 做二次恢复（避免同一恢复重复写网卡）。
    fn stop_checked(&self, budget: Duration) -> Result<(), String>;
    fn emergency_restore_dns(&self, budget: Duration) -> Result<dns::DnsRestoreReport, String>;
    fn runtime_status(&self) -> dns::DnsRuntimeStatus;
    fn recover_orphaned_on_startup(&self);
}

struct RealBackend;

impl GuardBackend for RealBackend {
    fn load_config(&self) -> hosts::HostsGuardConfig {
        hosts::load_config()
    }
    fn save_config(&self, cfg: &hosts::HostsGuardConfig) -> Result<(), String> {
        hosts::save_config(cfg)
    }
    fn commit_merged_config(&self, cfg: &hosts::HostsGuardConfig) -> Result<(), String> {
        hosts::commit_merged_config(cfg)
    }
    fn apply_current_config(
        &self,
        cfg: &mut hosts::HostsGuardConfig,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<String, String> {
        let r = hosts::apply_current_config_cancellable(cfg, cancelled);
        let pr = reconcile_http_proxy(cfg, r.is_ok(), cancelled());
        merge_restore_err(r, pr)
    }
    fn apply_current_config_with_deadline(
        &self,
        cfg: &mut hosts::HostsGuardConfig,
        cancelled: &dyn Fn() -> bool,
        deadline: Instant,
    ) -> Result<String, String> {
        let r = hosts::apply_current_config_with_deadline(cfg, cancelled, deadline);
        let pr = reconcile_http_proxy(cfg, r.is_ok(), cancelled());
        merge_restore_err(r, pr)
    }
    fn stop_checked(&self, budget: Duration) -> Result<(), String> {
        let r = dns::stop_checked_budget(budget);
        let pr = stop_http_proxy_and_restore_system_proxy();
        merge_stop_with_proxy(r, pr)
    }
    fn emergency_restore_dns(&self, budget: Duration) -> Result<dns::DnsRestoreReport, String> {
        let r = dns::emergency_restore_dns_budget(budget);
        // 紧急恢复会把网卡 DNS 指离本机，HTTP 代理与系统代理一并安全收敛；恢复失败如实合并报错并保留 DNS 报告计数。
        let pr = stop_http_proxy_and_restore_system_proxy();
        merge_emergency_with_proxy(r, pr)
    }
    fn runtime_status(&self) -> dns::DnsRuntimeStatus {
        dns::runtime_status()
    }
    fn recover_orphaned_on_startup(&self) {
        dns::recover_orphaned_dns_backup_on_startup();
        // 上次异常退出残留的 sysproxy_backup.json：仅当当前磁盘意图未要求系统代理托管时幂等恢复。
        // restore 内部校验当前 ProxyServer == applied_server，绝不覆盖第三方中途修改。
        let cfg = hosts::load_config();
        let want_manage = cfg.enabled
            && cfg.engine == hosts::DomainGuardEngine::LocalDns
            && cfg.http_proxy_enabled
            && cfg.http_proxy_manage_system;
        if !want_manage {
            if let Err(e) = sysproxy::restore_system_proxy(&sysproxy_backup_path()) {
                crate::log::error(&format!("startup orphan sysproxy restore failed: {e}"));
            }
        }
    }
}

static REAL_BACKEND: RealBackend = RealBackend;

// ───────────────────────────── 协调器 ─────────────────────────────

pub(crate) struct Coordinator {
    inner: Mutex<Inner>,
    cv: Condvar,
    backend: &'static dyn GuardBackend,
    /// 串行化“保存意图/落盘结果”的入口，保证 保存→代号推进 的顺序与 shutdown 拒绝保存的原子性。
    save_lock: Mutex<()>,
    backoffs_ms: [u64; 4],
    wait_limit_ms: AtomicU64,
}

impl Coordinator {
    pub(crate) fn new(backend: &'static dyn GuardBackend, backoffs_ms: [u64; 4]) -> Coordinator {
        Coordinator {
            inner: Mutex::new(Inner::new()),
            cv: Condvar::new(),
            backend,
            save_lock: Mutex::new(()),
            backoffs_ms,
            wait_limit_ms: AtomicU64::new(DEFAULT_WAIT_LIMIT_MS),
        }
    }

    pub(crate) fn set_wait_limit_ms(&self, ms: u64) {
        self.wait_limit_ms.store(ms, Ordering::SeqCst);
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn wait_limit(&self) -> Duration {
        Duration::from_millis(self.wait_limit_ms.load(Ordering::SeqCst).max(1))
    }

    /// 传给 dns-core 的本次操作总预算：取 DNS 操作默认预算与 guard 等待上限的较小者（测试小额时限走同一路径）。
    fn op_budget(&self, cap_ms: u64) -> Duration {
        Duration::from_millis(cap_ms.min(self.wait_limit_ms.load(Ordering::SeqCst).max(1)))
    }

    /// 当前在途请求是否已被取代/退出/超时取消：供执行层在阶段边界查询。
    fn request_cancelled(&self, id: u64) -> bool {
        let g = self.lock_inner();
        g.shutting_down
            || g.epoch != id
            || g.in_flight.as_ref().map(|f| f.id != id || f.superseded).unwrap_or(true)
    }

    fn ensure_worker(self: &'static Coordinator) -> bool {
        {
            let g = self.lock_inner();
            if g.worker_started {
                return true;
            }
            if g.shutdown_done {
                return false;
            }
        }
        {
            let mut g = self.lock_inner();
            if g.worker_started {
                return true;
            }
            g.worker_started = true;
        }
        let this: &'static Coordinator = self;
        match thread::Builder::new().name("guard-lifecycle".to_string()).spawn(move || this.worker_loop()) {
            Ok(h) => {
                let mut g = self.lock_inner();
                g.worker_handle = Some(h);
                true
            }
            Err(e) => {
                crate::log::error(&format!("guard-life event=spawn_failed source=lifecycle phase=init result=failed code={}", e.raw_os_error().unwrap_or(0)));
                let mut g = self.lock_inner();
                g.worker_started = false;
                false
            }
        }
    }

    // ── 公开入口（全局包装见文件末尾）──

    /// 保存意图：只落盘并通知协调器，不等待任何慢操作。若当前处于退避/在途启动，则推进代号
    /// 使旧代际立即失效，并按最新配置重新收敛（退避重置为第一档；在途由 worker 回滚后继续）。
    pub(crate) fn save_intent(self: &'static Coordinator, cfg: &hosts::HostsGuardConfig) -> Result<(), String> {
        let _save = self.save_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut g = self.lock_inner();
        if g.shutting_down {
            return Err("程序正在退出，已拒绝保存守护配置".to_string());
        }
        self.backend.save_config(cfg)?;
        let new_epoch = g.epoch + 1;
        g.epoch = new_epoch;
        let had_start = g.in_flight.as_ref().map(|f| f.op == Op::Apply).unwrap_or(false) || g.retry.is_some();
        let had_inflight = g.in_flight.is_some();
        g.retry = None;
        g.reconcile = false;
        supersede_pending(&mut g, "已被更新的配置取代，未生效");
        g.desired_cfg = Some(cfg.clone());
        let intent_on = intent_of(cfg);
        if had_inflight {
            // 在途操作（启动/停止/恢复）已失效：worker 收尾后按最新意图继续收敛。
            g.reconcile = true;
            g.phase = if intent_on { Phase::Pending } else { Phase::Stopping };
        } else if had_start {
            // 处于开机退避等待：取消旧退避，按最新配置重置为第一档退避（不叠加第二条链）。
            if intent_on {
                g.retry = Some(Retry { round: 0, next_at: Instant::now() + Duration::from_millis(self.backoffs_ms[0]), id: new_epoch });
                g.phase = Phase::Pending;
            } else {
                // 退避期间被关闭：若上一次失败曾留下运行实例（部分回滚保留监听），必须排队安全停止而不是只改状态。
                let rt = self.backend.runtime_status();
                if rt.running {
                    g.phase = Phase::Stopping;
                    g.queue.push_back(Request { id: new_epoch, op: Op::StopDns, cfg: Some(cfg.clone()), source: "intent", round: 0, waiter: None });
                } else {
                    g.phase = Phase::Disabled;
                }
            }
        } else {
            let rt = self.backend.runtime_status();
            if rt.running && !intent_on {
                g.phase = Phase::Stopping;
                g.queue.push_back(Request { id: new_epoch, op: Op::StopDns, cfg: Some(cfg.clone()), source: "intent", round: 0, waiter: None });
            } else if rt.running {
                g.phase = runtime_phase(&rt);
            } else if intent_on {
                g.phase = Phase::Pending;
            } else {
                g.phase = Phase::Disabled;
            }
        }
        self.cv.notify_all();
        Ok(())
    }

    /// 手动应用/重载：持久化意图 → 入队 → 在调用方（界面后台 worker）线程等待最终核验结果。
    pub(crate) fn apply_dns(self: &'static Coordinator, cfg: &mut hosts::HostsGuardConfig) -> Result<String, String> {
        if !cfg.enabled {
            // 关闭意图走 clear_guard：失败时保守保留原意图，不把 enabled=false 落盘后声称已关闭。
            return self.clear_guard(cfg);
        }
        if !self.ensure_worker() {
            return Err("无法启动守护生命周期线程，操作未执行".to_string());
        }
        let waiter = Waiter::new(ReplyKind::Msg);
        let id;
        {
            let _save = self.save_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut g = self.lock_inner();
            if g.shutting_down {
                return Err("程序正在退出，守护操作已取消".to_string());
            }
            self.backend.save_config(cfg)?;
            id = g.epoch + 1;
            g.epoch = id;
            g.retry = None;
            g.reconcile = false;
            supersede_pending(&mut g, "已被更新的操作取代，未生效");
            g.desired_cfg = Some(cfg.clone());
            g.phase = Phase::Pending;
            g.queue.push_back(Request {
                id,
                op: Op::Apply,
                cfg: Some(cfg.clone()),
                source: "manual",
                round: 0,
                waiter: Some(waiter.clone()),
            });
            self.cv.notify_all();
        }
        let r = self.await_msg(&waiter, id);
        self.refresh_caller_outcome(cfg);
        r
    }

    /// 用户显式切换为轻量 Hosts 拦截模式（走既有串行 worker 链路与取消预算）。
    pub(crate) fn switch_to_hosts_engine(self: &'static Coordinator, cfg: &mut hosts::HostsGuardConfig) -> Result<String, String> {
        apply_hosts_engine_intent(cfg);
        self.apply_dns(cfg)
    }

    /// 用户显式切换为 LocalDns 仅监听 15353 模式（不改系统 DNS；走既有串行 worker 链路与取消预算）。
    pub(crate) fn switch_to_listen_only_fallback(self: &'static Coordinator, cfg: &mut hosts::HostsGuardConfig) -> Result<String, String> {
        apply_listen_only_fallback_intent(cfg);
        self.apply_dns(cfg)
    }

    /// 仅当探测开始时的代次仍等于当前代次时提交缓存，丢弃过期锁外探测结果。
    fn commit_orphan_warning_if_current(
        g: &mut Inner,
        req_gen: u64,
        warn: Option<String>,
        now: Instant,
    ) -> Option<String> {
        if req_gen == g.orphan_backup_gen {
            g.orphan_backup_warning = warn.clone();
            g.orphan_backup_checked_at = Some(now);
            warn
        } else {
            g.orphan_backup_warning.clone()
        }
    }

    /// 低频刷新孤儿备份告警（锁外检查存在性，带单调代次防旧结果回写覆盖）。
    fn refresh_orphan_backup_warning(&self, force: bool) -> Option<String> {
        let now = Instant::now();
        let req_gen = {
            let mut g = self.lock_inner();
            if !force
                && let Some(checked_at) = g.orphan_backup_checked_at
                && now.duration_since(checked_at) < ORPHAN_BACKUP_CACHE_TTL
            {
                return g.orphan_backup_warning.clone();
            }
            if force {
                g.orphan_backup_gen = g.orphan_backup_gen.wrapping_add(1);
            }
            g.orphan_backup_gen
        };
        let warn = dns::pending_orphan_backup_warning();
        let mut g = self.lock_inner();
        Self::commit_orphan_warning_if_current(&mut g, req_gen, warn, now)
    }

    /// 清空/关闭：把意图置为关闭并落盘 → 入队 → 等待最终核验结果（两种引擎都走 apply_current_config）。
    pub(crate) fn clear_guard(self: &'static Coordinator, cfg: &mut hosts::HostsGuardConfig) -> Result<String, String> {
        if !self.ensure_worker() {
            return Err("无法启动守护生命周期线程，操作未执行".to_string());
        }
        let waiter = Waiter::new(ReplyKind::Msg);
        let id;
        {
            let _save = self.save_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut g = self.lock_inner();
            if g.shutting_down {
                return Err("程序正在退出，守护操作已取消".to_string());
            }
            // 关闭意图只在最终核验通过后落盘；先在工作副本里置 false 交给执行层，
            // 失败时保留原意图（与 dns::stop_checked 的“Err 不得声称已关闭”语义一致）。
            let prev_enabled = cfg.enabled;
            cfg.enabled = false;
            let working = cfg.clone();
            cfg.enabled = prev_enabled;
            if g.desired_cfg.is_none() {
                g.desired_cfg = Some(self.backend.load_config());
            }
            id = g.epoch + 1;
            g.epoch = id;
            g.retry = None;
            g.reconcile = false;
            supersede_pending(&mut g, "已被更新的操作取代，未生效");
            g.phase = Phase::Stopping;
            g.queue.push_back(Request {
                id,
                op: Op::Clear,
                cfg: Some(working),
                source: "manual_clear",
                round: 0,
                waiter: Some(waiter.clone()),
            });
            self.cv.notify_all();
        }
        let r = self.await_msg(&waiter, id);
        if r.is_ok() {
            cfg.enabled = false;
        }
        self.refresh_caller_outcome(cfg);
        r
    }

    /// 紧急恢复：取消退避/在途等待，只调用一次 dns::emergency_restore_dns()（不先 stop），
    /// 由协调器在代号核验后合并提交关闭意图与错误/待恢复状态。返回真实报告（部分失败用 Ok(报告) 表达）。
    pub(crate) fn emergency_restore(self: &'static Coordinator, cfg: &mut hosts::HostsGuardConfig) -> Result<dns::DnsRestoreReport, String> {
        if !self.ensure_worker() {
            return Err("无法启动守护生命周期线程，紧急恢复未执行".to_string());
        }
        let waiter = Waiter::new(ReplyKind::Report);
        let id;
        {
            let mut g = self.lock_inner();
            if g.shutting_down {
                return Err("程序正在退出，紧急恢复已取消".to_string());
            }
            id = g.epoch + 1;
            g.epoch = id;
            g.retry = None;
            g.reconcile = false;
            supersede_pending(&mut g, "已被更新的操作取代，未生效");
            g.phase = Phase::Stopping;
            g.queue.push_back(Request {
                id,
                op: Op::Emergency,
                cfg: Some(cfg.clone()),
                source: "emergency",
                round: 0,
                waiter: Some(waiter.clone()),
            });
            self.cv.notify_all();
        }
        let reply = match waiter.wait(self.wait_limit()) {
            Some(r) => r,
            None => {
                self.cancel_on_timeout(id);
                return Err("紧急恢复等待超时，已取消本次请求；请刷新状态并视需要重试".to_string());
            }
        };
        self.refresh_caller_outcome(cfg);
        match reply {
            Reply::Report(r) => r,
            Reply::Msg(_) => Err("紧急恢复返回了意外的结果类型".to_string()),
        }
    }

    fn await_msg(&self, waiter: &Arc<Waiter>, id: u64) -> Result<String, String> {
        match waiter.wait(self.wait_limit()) {
            Some(Reply::Msg(r)) => r,
            Some(Reply::Report(_)) => Err("守护操作返回了意外的结果类型".to_string()),
            None => {
                self.cancel_on_timeout(id);
                Err("操作等待超时，已取消本次请求；最终状态请以刷新结果为准".to_string())
            }
        }
    }

    /// 等待方超时：若请求仍是当前代际，推进代号使其失效，并排队一次安全停止，
    /// 由 worker 在旧在途操作有界收尾后执行（绝不让超时的启动事后接管）。
    fn cancel_on_timeout(&self, id: u64) {
        let mut g = self.lock_inner();
        if g.epoch != id {
            return;
        }
        let new_epoch = g.epoch + 1;
        g.epoch = new_epoch;
        g.retry = None;
        g.reconcile = false;
        supersede_pending(&mut g, "操作等待超时，已取消且未生效");
        g.phase = Phase::Stopping;
        let now = now_unix();
        g.last_error = Some("操作等待超时，已取消，未生效".to_string());
        g.diag.last_error_unix = now;
        g.diag.failure_count += 1;
        g.diag.last_result = "timeout".to_string();
        g.diag.event(now, "timeout", "stopping", 0, "timeout");
        g.queue.push_back(Request { id: new_epoch, op: Op::StopDns, cfg: None, source: "timeout", round: 0, waiter: None });
        self.cv.notify_all();
    }

    /// 把已落盘的最新运行结果字段回填到调用方的 cfg（意图字段保持调用方传入值）。
    fn refresh_caller_outcome(&self, cfg: &mut hosts::HostsGuardConfig) {
        let latest = self.backend.load_config();
        cfg.last_applied_domains = latest.last_applied_domains;
        cfg.last_applied_unix = latest.last_applied_unix;
        cfg.last_apply_error = latest.last_apply_error;
    }

    /// 退出：置位并拒绝新请求、取消退避与在途等待方、等待 worker 收尾并完成最终安全停止后才返回 Ok。
    /// 幂等；所有等待共用一个绝对截止时间（有界）；超时返回 Err 并记录明确的失败/待恢复状态，
    /// 不取走也不丢弃 worker 句柄，不重复调用恢复入口；后台线程继续且只会执行一次最终安全停止，
    /// 之后任意调用者重试 shutdown 都等待/取回并 join 该句柄，按真实核验结果返回。
    pub(crate) fn shutdown(self: &'static Coordinator) -> Result<(), String> {
        self.shutdown_with_limit(self.wait_limit())
    }

    /// 供退出流程使用的有界重试：只等待本次给定的时限（不改变已排队/在途 Shutdown 的唯一一次安全停止，
    /// 不重复调用任何恢复入口）；若 worker 已完成则取回并 join 句柄按真实结果返回。
    pub(crate) fn shutdown_with_limit(self: &'static Coordinator, limit: Duration) -> Result<(), String> {
        GUARD_SHUTTING_DOWN.store(true, Ordering::SeqCst);
        let waiter = Waiter::new(ReplyKind::Msg);
        let deadline = Instant::now() + limit.max(Duration::from_millis(1));
        let mut is_owner = false;
        {
            let mut g = self.lock_inner();
            if g.shutdown_done {
                let handle = g.worker_handle.take();
                let res = g.shutdown_result.clone().unwrap_or(Ok(()));
                drop(g);
                if let Some(h) = handle {
                    let _ = h.join();
                }
                return res;
            }
            if !g.shutting_down {
                g.shutting_down = true;
                is_owner = true;
                let id = g.epoch + 1;
                g.epoch = id;
                g.retry = None;
                g.reconcile = false;
                supersede_pending(&mut g, "程序正在退出，操作已取消");
                g.phase = Phase::Stopping;
                g.queue.push_back(Request { id, op: Op::Shutdown, cfg: None, source: "shutdown", round: 0, waiter: Some(waiter.clone()) });
                self.cv.notify_all();
            }
        }
        if is_owner && !self.ensure_worker() {
            // worker 无法启动：在当前线程直接做最终安全停止（仍按停止结果如实记录）。
            // 只调用一次带总预算的 stop_checked；Err 即终态（监听/备份保留），绝不再调 stop/best_effort 重复恢复。
            let r = self.backend.stop_checked(self.op_budget(DNS_STOP_BUDGET_MS));
            let mut g = self.lock_inner();
            self.commit_shutdown_locked(&mut g, r.clone());
            g.shutdown_done = true;
            self.cv.notify_all();
            return r;
        }
        let mut reply: Option<Reply> = None;
        if is_owner {
            // 在 worker 完成通知上等待至同一截止时间（不能持 inner 锁等，否则 worker 无法提交收尾）。
            let left = deadline.saturating_duration_since(Instant::now());
            reply = waiter.wait(left.max(Duration::from_millis(1)));
        }
        let mut g = self.lock_inner();
        while !g.shutdown_done {
            let now = Instant::now();
            if now >= deadline {
                // 有界等待结束仍未收尾：明确失败并留存可恢复状态；句柄保留在 g.worker_handle，
                // 不调用任何恢复入口（worker 仍会且只会执行一次 Shutdown 安全停止），不冒充核验成功。
                if !g.shutdown_timeout_recorded {
                    g.shutdown_timeout_recorded = true;
                    let ts = now_unix();
                    let msg = "退出等待超时：守护操作仍在收尾，未完成最终核验；后台线程保留并将继续收尾，请稍后重试退出并检查状态".to_string();
                    g.last_error = Some(msg);
                    g.diag.last_error_unix = ts;
                    g.diag.failure_count += 1;
                    g.diag.last_result = "shutdown_timeout".to_string();
                    g.diag.event(ts, "shutdown", "stopping", 0, "timeout");
                    g.restore_partial = true;
                    g.phase = Phase::Failed;
                    crate::log::error(&format!(
                        "guard-life event=timeout source=shutdown phase=stopping attempt={} success={} failure={} superseded={} duration_ms=0",
                        g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                    ));
                }
                return Err("退出等待超时：最终安全停止尚未完成核验，后台线程保留继续收尾；请稍后重试退出".to_string());
            }
            let left = deadline.saturating_duration_since(now);
            let (ng, _) = self.cv.wait_timeout(g, left.max(Duration::from_millis(1))).unwrap_or_else(|e| e.into_inner());
            g = ng;
        }
        // 只在核验完成后取走并 join 句柄。
        let handle = g.worker_handle.take();
        let stored = g.shutdown_result.clone().unwrap_or(Ok(()));
        drop(g);
        if let Some(h) = handle {
            let _ = h.join();
        }
        if is_owner {
            return match reply {
                Some(Reply::Msg(r)) => r.map(|_| ()),
                Some(Reply::Report(_)) => Err("退出返回了意外的结果类型".to_string()),
                None => stored,
            };
        }
        stored
    }

    /// 退出收尾是否仍在进行（worker 尚未完成最终安全停止核验）。供主程序决定是否做有界重试。
    pub(crate) fn shutdown_in_progress(&self) -> bool {
        let g = self.lock_inner();
        g.shutting_down && !g.shutdown_done
    }

    fn commit_shutdown_locked(&self, g: &mut Inner, r: Result<(), String>) {
        let now = now_unix();
        g.shutdown_result = Some(r.clone());
        match r {
            Ok(()) => {
                g.diag.success_count += 1;
                g.diag.last_success_unix = now;
                g.last_error = None;
                g.restore_partial = false;
                g.phase = Phase::Disabled;
                g.diag.last_result = "ok".to_string();
                g.diag.event(now, "shutdown", "stopping", 0, "ok");
                crate::log::info(&format!(
                    "guard-life event=ok source=shutdown phase=stopping attempt={} success={} failure={} superseded={} duration_ms=0",
                    g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                ));
            }
            Err(e) => {
                g.diag.failure_count += 1;
                g.diag.last_error_unix = now;
                g.diag.last_result = "failed".to_string();
                g.last_error = Some(e);
                g.restore_partial = true;
                g.phase = Phase::Failed;
                g.diag.event(now, "shutdown", "stopping", 0, "failed");
                crate::log::error(&format!(
                    "guard-life event=failed source=shutdown phase=stopping attempt={} success={} failure={} superseded={} duration_ms=0",
                    g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                ));
            }
        }
    }

    // ── 诊断/快照 ──

    pub(crate) fn snapshot(&self) -> GuardSnapshot {
        let p_cfg = popup::load_config();
        let (hook_active, sess_hits, sess_blocked, stats) = popup::stats_snapshot();
        let h_cfg = self.backend.load_config();
        let dns_rt = self.backend.runtime_status();
        let (http_proxy_running, http_proxy_port, http_proxy_blocked_session, http_proxy_active_conns) = http_proxy_snapshot_fields();
        let orphan_backup_warning = self.refresh_orphan_backup_warning(false);
        let (stored_phase, last_error, restore_partial, diag, shutting_down) = {
            let g = self.lock_inner();
            (g.phase, g.last_error.clone(), g.restore_partial, g.diag_snapshot(), g.shutting_down)
        };
        let dns_fallback_suggested = compute_dns_fallback_suggested(
            &h_cfg,
            dns_rt.running,
            dns_rt.takeover_active,
            stored_phase,
            last_error.as_deref(),
        );

        let intent_on = intent_of(&h_cfg);
        let phase = if shutting_down {
            // 退出已开始：保留收尾结果（disabled/failed），不再由“磁盘意图仍开启”推导出待启动。
            stored_phase
        } else {
            match stored_phase {
                Phase::Starting | Phase::Stopping | Phase::Pending | Phase::Failed => stored_phase,
                _ => {
                    if dns_rt.running {
                        runtime_phase(&dns_rt)
                    } else if intent_on {
                        Phase::Pending
                    } else {
                        Phase::Disabled
                    }
                }
            }
        };

        let active_domains = match h_cfg.engine {
            hosts::DomainGuardEngine::LocalDns => {
                // 未运行时不回落到历史 last_applied_domains（那是过期数字，不是当前生效数）。
                if dns_rt.running { dns_rt.loaded_raw_rules } else { 0 }
            }
            hosts::DomainGuardEngine::Hosts => {
                if h_cfg.enabled {
                    h_cfg.last_applied_domains.max(hosts::current_system_hosts_active_count())
                } else {
                    hosts::current_system_hosts_active_count()
                }
            }
        };

        GuardSnapshot {
            popup_enabled: p_cfg.enabled,
            popup_hook_active: hook_active,
            popup_mode: p_cfg.mode,
            popup_rules_enabled: p_cfg.rules.iter().filter(|r| r.enabled).count(),
            popup_hits_session: sess_hits,
            popup_blocked_session: sess_blocked,
            popup_hits_today: stats.today_hits,
            popup_blocked_today: stats.today_blocked,
            popup_hits_total: stats.lifetime_hits,
            popup_blocked_total: stats.lifetime_blocked,

            hosts_enabled: h_cfg.enabled,
            domain_engine: h_cfg.engine,
            hosts_active_domains: active_domains,
            hosts_sources_enabled: h_cfg.sources.iter().filter(|s| s.enabled).count(),
            hosts_last_error: h_cfg.last_apply_error.clone(),
            hosts_last_applied_unix: h_cfg.last_applied_unix,

            dns_running: dns_rt.running,
            dns_listen_port: dns_rt.listen_port,
            dns_takeover_active: dns_rt.takeover_active,
            dns_loaded_raw_rules: dns_rt.loaded_raw_rules,
            dns_loaded_pruned_roots: dns_rt.loaded_pruned_roots,
            dns_queries_session: dns_rt.session_queries,
            dns_blocked_session: dns_rt.session_blocked,
            dns_queries_today: dns_rt.stats.today_queries,
            dns_blocked_today: dns_rt.stats.today_blocked,
            dns_queries_total: dns_rt.stats.lifetime_queries,
            dns_blocked_total: dns_rt.stats.lifetime_blocked,

            http_proxy_running,
            http_proxy_port,
            http_proxy_blocked_session,
            http_proxy_active_conns,

            dns_intent_enabled: intent_on,
            dns_phase: phase.as_str().to_string(),
            dns_last_error: last_error,
            dns_restore_partial: restore_partial,
            orphan_backup_warning,
            dns_fallback_suggested,

            dns_last_attempt_unix: diag.0,
            dns_last_success_unix: diag.1,
            dns_last_error_unix: diag.2,
            dns_attempt_count: diag.3,
            dns_success_count: diag.4,
            dns_failure_count: diag.5,
            dns_superseded_count: diag.6,
            dns_last_source: diag.7,
            dns_last_stage: diag.8,
            dns_last_result: diag.9,
            dns_last_duration_ms: diag.10,
        }
    }

    pub(crate) fn diagnostics_json(&self) -> Value {
        let g = self.lock_inner();
        let events: Vec<Value> = g
            .diag
            .events
            .iter()
            .map(|e| {
                json!({
                    "seq": e.seq,
                    "unix": e.unix,
                    "source": e.source,
                    "phase": e.phase,
                    "duration_ms": e.duration_ms,
                    "result": e.result,
                    "attempt": e.attempt,
                    "success": e.success,
                    "failure": e.failure,
                    "superseded": e.superseded,
                })
            })
            .collect();
        json!({
            "attempt_count": g.diag.attempt_count,
            "success_count": g.diag.success_count,
            "failure_count": g.diag.failure_count,
            "superseded_count": g.diag.superseded_count,
            "last_attempt_unix": g.diag.last_attempt_unix,
            "last_success_unix": g.diag.last_success_unix,
            "last_error_unix": g.diag.last_error_unix,
            "last_source": g.diag.last_source,
            "last_stage": g.diag.last_stage,
            "last_result": g.diag.last_result,
            "last_duration_ms": g.diag.last_duration_ms,
            "phase": g.phase.as_str(),
            "in_flight": g.in_flight.as_ref().map(|f| f.op as u8),
            "retry_round": g.retry.as_ref().map(|r| r.round),
            "epoch": g.epoch,
            "shutdown_done": g.shutdown_done,
            "handle_retained": g.worker_handle.is_some(),
            "shutdown_timeout_recorded": g.shutdown_timeout_recorded,
            "shutdown_result": match &g.shutdown_result {
                Some(Ok(())) => "ok",
                Some(Err(_)) => "failed",
                None => "none",
            },
            "events": events,
        })
    }

    pub(crate) fn status_json(&self) -> Value {
        build_status_json(&self.snapshot())
    }

    // ── 初始化 ──

    pub(crate) fn init(self: &'static Coordinator) {
        if !self.ensure_worker() {
            return;
        }
        {
            let mut g = self.lock_inner();
            if g.init_done || g.shutting_down {
                return;
            }
            g.init_done = true;
        }
        // 上次异常退出残留的网卡 DNS 备份只在此处经协调器处理一次；具体恢复安全性由 dns.rs 保证。
        self.backend.recover_orphaned_on_startup();
        // 启动恢复完成后立即刷新一次孤儿备份告警缓存（非提权未恢复时供 UI 顶部醒目提示）。
        let _ = self.refresh_orphan_backup_warning(true);
        popup::init();

        if std::env::var_os("MEMTIDE_NO_DNS_AUTOSTART").is_some() {
            return;
        }
        let cfg = self.backend.load_config();
        let intent_on = intent_of(&cfg);
        let mut g = self.lock_inner();
        if g.shutting_down {
            return;
        }
        g.desired_cfg = Some(cfg);
        if intent_on {
            let id = g.epoch + 1;
            g.epoch = id;
            g.phase = Phase::Pending;
            g.retry = Some(Retry { round: 0, next_at: Instant::now(), id });
            self.cv.notify_all();
        }
    }

    // ── worker 主循环 ──

    fn worker_loop(self: &'static Coordinator) {
        let mut g = self.lock_inner();
        'outer: loop {
            let job: Request = loop {
                if let Some(req) = g.queue.pop_front() {
                    if req.id != g.epoch {
                        if let Some(w) = &req.waiter {
                            w.fail("请求已被更新的操作取代，未生效");
                        }
                        continue;
                    }
                    break req;
                }
                if let Some(r) = g.retry.clone() {
                    if g.shutting_down {
                        g.retry = None;
                        continue;
                    }
                    if Instant::now() >= r.next_at {
                        g.retry = None;
                        // 退避唤醒后必须重新读盘：意图已被外部改动时不得沿用旧配置启动。
                        let cfg = self.backend.load_config();
                        if !intent_of(&cfg) {
                            g.desired_cfg = Some(cfg);
                            let rt = self.backend.runtime_status();
                            if rt.running {
                                // 退避唤醒发现外部已把意图改为关闭/切 Hosts：不得再启动，并排队安全停止残留实例。
                                g.phase = Phase::Stopping;
                                let cur_epoch = g.epoch;
                                g.queue.push_back(Request { id: cur_epoch, op: Op::StopDns, cfg: None, source: "intent", round: 0, waiter: None });
                            } else {
                                g.phase = Phase::Disabled;
                            }
                            continue;
                        }
                        g.desired_cfg = Some(cfg.clone());
                        let source = if r.round == 0 { "autostart" } else { "autostart-retry" };
                        break Request { id: r.id, op: Op::Apply, cfg: Some(cfg), source, round: r.round, waiter: None };
                    }
                    let wait = r.next_at.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
                    let (ng, _) = self.cv.wait_timeout(g, wait).unwrap_or_else(|e| e.into_inner());
                    g = ng;
                    continue;
                }
                if g.reconcile && g.in_flight.is_none() {
                    g.reconcile = false;
                    let cfg = self.backend.load_config();
                    let intent_on = intent_of(&cfg);
                    g.desired_cfg = Some(cfg.clone());
                    if intent_on {
                        break Request { id: g.epoch, op: Op::Apply, cfg: Some(cfg), source: "intent", round: 0, waiter: None };
                    } else {
                        break Request { id: g.epoch, op: Op::StopDns, cfg: None, source: "intent", round: 0, waiter: None };
                    }
                }
                g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
            };

            let id = job.id;
            let op = job.op;
            let source = job.source;
            let round = job.round;
            let waiter = job.waiter.clone();
            let stage = stage_of(op);
            g.in_flight = Some(InFlight { id, op, waiter: waiter.clone(), superseded: false });
            match op {
                Op::Apply => g.phase = Phase::Starting,
                Op::Clear | Op::StopDns | Op::Shutdown => g.phase = Phase::Stopping,
                Op::Emergency | Op::Rollback => {}
            }
            if op != Op::Rollback {
                g.diag.attempt_count += 1;
                g.diag.last_attempt_unix = now_unix();
                g.diag.last_source = source.to_string();
                g.diag.last_stage = stage.to_string();
                g.diag.last_result = "attempt".to_string();
            }
            let attempt_n = g.diag.attempt_count;
            drop(g);
            crate::log::info(&format!(
                "guard-life event=attempt source={source} phase={stage} attempt={attempt_n} round={round}"
            ));
            let started = Instant::now();
            let started_unix = now_unix();

            // 执行层只改工作副本并返回结果；取消闭包在阶段边界查询本请求代号是否仍有效。
            let mut working: Option<hosts::HostsGuardConfig> = None;
            let outcome: OpResult = match op {
                Op::Apply | Op::Clear => {
                    let mut wcfg = job.cfg.clone().unwrap_or_else(|| self.backend.load_config());
                    let cancel = || self.request_cancelled(id);
                    let cap_ms = if wcfg.enabled { DNS_START_BUDGET_MS } else { DNS_STOP_BUDGET_MS };
                    let budget = self.op_budget(cap_ms);
                    let now = Instant::now();
                    let deadline = now.checked_add(budget).unwrap_or_else(|| now + Duration::from_secs(24 * 3600));
                    let r = self.backend.apply_current_config_with_deadline(&mut wcfg, &cancel, deadline);
                    working = Some(wcfg);
                    if op == Op::Apply { OpResult::Apply(r) } else { OpResult::Clear(r) }
                }
                Op::StopDns => OpResult::Stop(self.backend.stop_checked(self.op_budget(DNS_STOP_BUDGET_MS))),
                Op::Emergency => OpResult::Emergency(self.backend.emergency_restore_dns(self.op_budget(DNS_RESTORE_BUDGET_MS))),
                Op::Rollback => OpResult::Rollback(self.backend.stop_checked(self.op_budget(DNS_STOP_BUDGET_MS))),
                Op::Shutdown => {
                    // 退出唯一一次最终安全停止：带总预算调用 stop_checked；Err 即真实终态，不再二次调用 stop/best_effort。
                    let r = self.backend.stop_checked(self.op_budget(DNS_STOP_BUDGET_MS));
                    OpResult::Stop(r)
                }
            };
            let duration_ms = started.elapsed().as_millis() as u64;
            let refreshed_orphan = if matches!(op, Op::StopDns | Op::Clear | Op::Emergency | Op::Rollback) {
                Some(dns::pending_orphan_backup_warning())
            } else {
                None
            };
            g = self.lock_inner();
            if let Some(warn) = refreshed_orphan {
                g.orphan_backup_gen = g.orphan_backup_gen.wrapping_add(1);
                g.orphan_backup_warning = warn;
                g.orphan_backup_checked_at = Some(Instant::now());
            }
            if g.in_flight.as_ref().map(|f| f.id == id && f.op == op).unwrap_or(false) {
                g.in_flight = None;
            }
            let is_current = id == g.epoch && (!g.shutting_down || op == Op::Shutdown);

            if !is_current {
                // ── 过期结果：不写配置、不改错误、不计成功/失败，只记诊断 ──
                if let Some(w) = &waiter {
                    w.fail("请求已被更新的操作取代，未生效");
                }
                g.diag.last_source = source.to_string();
                g.diag.last_stage = stage.to_string();
                g.diag.last_result = "stale_discarded".to_string();
                g.diag.last_duration_ms = duration_ms;
                g.diag.event(started_unix, source, stage, duration_ms, "stale_discarded");
                crate::log::info(&format!(
                    "guard-life event=stale_discarded source={source} phase={stage} attempt={} success={} failure={} superseded={} duration_ms={duration_ms}",
                    g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                ));
                // 若旧操作可能留下了运行实例，而接下来要执行新的 Apply（或保存意图触发的重启），
                // 先排队一次安全停止（Rollback）把副作用清干净，再让新代际从头开始；Stop/Clear/Emergency/Shutdown 自行清理。
                if matches!(op, Op::Apply | Op::Clear | Op::Emergency | Op::StopDns | Op::Rollback) {
                    let rt = self.backend.runtime_status();
                    let front_apply = matches!(g.queue.front().map(|r| r.op), Some(Op::Apply));
                    let desired_on = g.desired_cfg.as_ref().map(intent_of).unwrap_or(false);
                    let reconcile_apply = g.queue.is_empty() && g.reconcile && desired_on;
                    if rt.running && (front_apply || reconcile_apply) {
                        let cur_epoch = g.epoch;
                        g.queue.push_front(Request { id: cur_epoch, op: Op::Rollback, cfg: None, source: "rollback", round: 0, waiter: None });
                    }
                }
                self.cv.notify_all();
                continue;
            }

            // ── 当前代际：在同一个持锁临界区内核验、合并并提交 ──
            match outcome {
                OpResult::Rollback(r) => {
                    let now = now_unix();
                    match r {
                        Ok(()) => {
                            g.restore_partial = false;
                            g.diag.event(started_unix, source, stage, duration_ms, "ok");
                            g.diag.last_result = "ok".to_string();
                            g.diag.last_duration_ms = duration_ms;
                            crate::log::info(&format!(
                                "guard-life event=ok source={source} phase={stage} attempt={} success={} failure={} superseded={} duration_ms={duration_ms}",
                                g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                            ));
                        }
                        Err(e) => {
                            g.restore_partial = true;
                            g.last_error = Some(e);
                            g.diag.last_error_unix = now;
                            g.diag.failure_count += 1;
                            g.diag.event(started_unix, source, stage, duration_ms, "failed");
                            g.diag.last_result = "failed".to_string();
                            g.diag.last_duration_ms = duration_ms;
                            crate::log::error(&format!(
                                "guard-life event=failed source={source} phase={stage} attempt={} success={} failure={} superseded={} duration_ms={duration_ms}",
                                g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                            ));
                        }
                    }
                }
                OpResult::Apply(r) | OpResult::Clear(r) => {
                    let is_apply = matches!(op, Op::Apply);
                    let Some(wcfg) = working.as_ref() else {
                        let msg = "内部状态异常：缺少 apply/clear 工作副本".to_string();
                        g.diag.failure_count += 1;
                        g.diag.last_error_unix = now_unix();
                        g.last_error = Some(msg.clone());
                        g.phase = Phase::Failed;
                        g.diag.event(started_unix, source, stage, duration_ms, "failed");
                        g.diag.last_result = "failed".to_string();
                        g.diag.last_duration_ms = duration_ms;
                        crate::log::error(&format!(
                            "guard-life event=failed source={source} phase={stage} reason=missing_working_cfg attempt={} success={} failure={} superseded={} duration_ms={duration_ms}",
                            g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                        ));
                        if let Some(w) = &waiter {
                            w.complete(Reply::Msg(Err(msg)));
                        }
                        self.cv.notify_all();
                        continue;
                    };
                    let rt = self.backend.runtime_status();
                    let mut final_r = r;
                    if final_r.is_ok() {
                        // 最终核验：成功/关闭必须与真实运行态一致。
                        let bad = match wcfg.engine {
                            hosts::DomainGuardEngine::LocalDns => {
                                if wcfg.enabled { !rt.running } else { rt.running }
                            }
                            hosts::DomainGuardEngine::Hosts => wcfg.enabled && rt.running,
                        };
                        if bad {
                            final_r = Err(if wcfg.enabled {
                                "应用返回成功但本地 DNS 未在运行（核验失败）".to_string()
                            } else {
                                "关闭返回成功但本地 DNS 仍在运行（核验失败）".to_string()
                            });
                        }
                    }
                    let now = now_unix();
                    match final_r {
                        Ok(msg) => {
                            // 合并提交：意图字段取协调器最新意图，结果字段取本次工作副本，统计沿用磁盘现值。
                            let mut merged = self.merge_commit(&g, wcfg, None);
                            if !is_apply {
                                // 关闭核验通过：此刻才把 enabled=false 提交进最新配置。
                                merged.enabled = false;
                            }
                            match self.backend.commit_merged_config(&merged) {
                                Ok(()) => {
                                    if !is_apply {
                                        g.desired_cfg = Some(merged.clone());
                                    }
                                    g.diag.success_count += 1;
                                    g.diag.last_success_unix = now;
                                    g.last_error = None;
                                    if !is_apply || !rt.running {
                                        g.restore_partial = false;
                                    }
                                    g.phase = if rt.running { runtime_phase(&rt) } else { Phase::Disabled };
                                    g.diag.event(started_unix, source, stage, duration_ms, "ok");
                                    g.diag.last_result = "ok".to_string();
                                    g.diag.last_duration_ms = duration_ms;
                                    crate::log::info(&format!(
                                        "guard-life event=ok source={source} phase={} attempt={} success={} failure={} superseded={} duration_ms={duration_ms}",
                                        g.phase.as_str(), g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                                    ));
                                    if let Some(w) = &waiter {
                                        w.complete(Reply::Msg(Ok(msg)));
                                    }
                                }
                                Err(se) => {
                                    let msg = format!("操作已生效，但保存守护状态失败：{se}");
                                    g.diag.failure_count += 1;
                                    g.diag.last_error_unix = now;
                                    g.last_error = Some(msg.clone());
                                    g.phase = Phase::Failed;
                                    g.diag.event(started_unix, source, stage, duration_ms, "failed");
                                    g.diag.last_result = "failed".to_string();
                                    g.diag.last_duration_ms = duration_ms;
                                    crate::log::error(&format!(
                                        "guard-life event=failed source={source} phase={stage} reason=persist attempt={} success={} failure={} superseded={} duration_ms={duration_ms}",
                                        g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                                    ));
                                    if let Some(w) = &waiter {
                                        w.complete(Reply::Msg(Err(msg)));
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            // 失败：把 last_apply_error 合并进最新配置（不覆盖意图），再提交错误状态。
                            let merged = self.merge_commit(&g, wcfg, Some(&e));
                            let save_failed = self.backend.commit_merged_config(&merged).err();
                            let reported = match save_failed {
                                Some(se) => format!("{e}（另：保存失败状态失败：{se}）"),
                                None => e,
                            };
                            g.diag.failure_count += 1;
                            g.diag.last_error_unix = now;
                            g.last_error = Some(reported.clone());
                            if !is_apply && wcfg.engine == hosts::DomainGuardEngine::LocalDns {
                                // 停止/关闭失败：可能仍有网卡指向本机或备份未清，置待恢复标记；
                                // Apply 失败时 rt.running 可能是“旧实例仍可用”或“部分回滚后保留新监听”，不臆断为待恢复。
                                g.restore_partial = true;
                            }
                            g.phase = Phase::Failed;
                            g.diag.event(started_unix, source, stage, duration_ms, "failed");
                            g.diag.last_result = "failed".to_string();
                            g.diag.last_duration_ms = duration_ms;
                            if source.starts_with("autostart") {
                                if round < self.backoffs_ms.len() {
                                    let wait = self.backoffs_ms[round];
                                    g.retry = Some(Retry {
                                        round: round + 1,
                                        next_at: Instant::now() + Duration::from_millis(wait),
                                        id: g.epoch,
                                    });
                                    g.phase = Phase::Pending;
                                }
                            }
                            crate::log::error(&format!(
                                "guard-life event=failed source={source} phase={} attempt={} success={} failure={} superseded={} duration_ms={duration_ms}",
                                g.phase.as_str(), g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                            ));
                            if let Some(w) = &waiter {
                                w.complete(Reply::Msg(Err(reported)));
                            }
                        }
                    }
                }
                OpResult::Stop(r) => {
                    let now = now_unix();
                    let is_shutdown = op == Op::Shutdown;
                    match r {
                        Ok(()) => {
                            let rt = self.backend.runtime_status();
                            if rt.running {
                                // 停止返回成功但运行态仍存在：核验失败，不能声称关闭成功。
                                let msg = "停止返回成功但本地 DNS 仍在运行（核验失败）".to_string();
                                g.diag.failure_count += 1;
                                g.diag.last_error_unix = now;
                                g.last_error = Some(msg.clone());
                                g.restore_partial = true;
                                g.phase = Phase::Failed;
                                g.diag.event(started_unix, source, stage, duration_ms, "failed");
                                g.diag.last_result = "failed".to_string();
                                g.diag.last_duration_ms = duration_ms;
                                crate::log::error(&format!(
                                    "guard-life event=failed source={source} phase={stage} reason=verify attempt={} success={} failure={} superseded={} duration_ms={duration_ms}",
                                    g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                                ));
                                if let Some(w) = &waiter {
                                    w.complete(Reply::Msg(Err(msg)));
                                }
                            } else {
                                let keep_error = source == "timeout";
                                let desired_on = g.desired_cfg.as_ref().map(intent_of).unwrap_or(false);
                                if !keep_error {
                                    g.diag.success_count += 1;
                                    g.diag.last_success_unix = now;
                                    g.last_error = None;
                                }
                                g.restore_partial = false;
                                // 超时取消后的收尾停止：意图仍开启时如实停在 failed（带超时错误），不伪装成 ready/pending。
                                g.phase = if keep_error && desired_on { Phase::Failed } else { Phase::Disabled };
                                g.diag.event(started_unix, source, stage, duration_ms, "ok");
                                g.diag.last_result = "ok".to_string();
                                g.diag.last_duration_ms = duration_ms;
                                crate::log::info(&format!(
                                    "guard-life event=ok source={source} phase={stage} attempt={} success={} failure={} superseded={} duration_ms={duration_ms}",
                                    g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                                ));
                                if let Some(w) = &waiter {
                                    w.complete(Reply::Msg(Ok("已停止本地 DNS 并恢复原始网卡 DNS".to_string())));
                                }
                            }
                        }
                        Err(e) => {
                            g.diag.failure_count += 1;
                            g.diag.last_error_unix = now;
                            g.last_error = Some(e.clone());
                            g.restore_partial = true;
                            g.phase = Phase::Failed;
                            g.diag.event(started_unix, source, stage, duration_ms, "failed");
                            g.diag.last_result = "failed".to_string();
                            g.diag.last_duration_ms = duration_ms;
                            crate::log::error(&format!(
                                "guard-life event=failed source={source} phase={stage} reason=stop attempt={} success={} failure={} superseded={} duration_ms={duration_ms}",
                                g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                            ));
                            if let Some(w) = &waiter {
                                w.complete(Reply::Msg(Err(e)));
                            }
                        }
                    }
                    if is_shutdown {
                        // 最终安全停止的真实核验结果：Ok→已验证停止；Err→保留错误与待恢复标记。
                        g.shutdown_result = Some(if g.phase == Phase::Failed {
                            Err(g.last_error.clone().unwrap_or_else(|| "退出最终安全停止失败".to_string()))
                        } else {
                            Ok(())
                        });
                        g.shutdown_done = true;
                        self.cv.notify_all();
                        break 'outer;
                    }
                }
                OpResult::Emergency(r) => {
                    let now = now_unix();
                    match r {
                        Ok(report) => {
                            let partial = report.failed > 0 || report.pending_backup;
                            if partial {
                                // 部分失败：保留待恢复标记与（可能的）运行实例，不声称已关闭；原意图保持不变。
                                let msg = format!(
                                    "紧急恢复部分失败：已恢复 {} 张，失败 {} 张{}",
                                    report.restored,
                                    report.failed,
                                    if report.pending_backup { "，仍有待恢复备份保留" } else { "" }
                                );
                                g.diag.failure_count += 1;
                                g.diag.last_error_unix = now;
                                g.last_error = Some(msg);
                                g.restore_partial = true;
                                g.phase = Phase::Failed;
                                g.diag.event(started_unix, source, stage, duration_ms, "partial");
                                g.diag.last_result = "partial".to_string();
                                g.diag.last_duration_ms = duration_ms;
                                crate::log::error(&format!(
                                    "guard-life event=partial source={source} phase={stage} restored={} failed={} pending_backup={} attempt={} success={} failure={} superseded={} duration_ms={duration_ms}",
                                    report.restored, report.failed, report.pending_backup,
                                    g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                                ));
                                if let Some(w) = &waiter {
                                    w.complete(Reply::Report(Ok(report)));
                                }
                            } else {
                                // 完整恢复：若仅监听实例仍存活（无备份、未接管网卡），补一次有核验的停止以兑现关闭意图。
                                let mut rt = self.backend.runtime_status();
                                let mut stop_err: Option<String> = None;
                                if rt.running && !rt.takeover_active {
                                    if let Err(se) = self.backend.stop_checked(self.op_budget(DNS_STOP_BUDGET_MS)) {
                                        stop_err = Some(se);
                                    }
                                    rt = self.backend.runtime_status();
                                }
                                if stop_err.is_none() && rt.running {
                                    stop_err = Some("紧急恢复返回成功但本地 DNS 仍在接管/运行（核验失败）".to_string());
                                }
                                match stop_err {
                                    Some(msg) => {
                                        g.diag.failure_count += 1;
                                        g.diag.last_error_unix = now;
                                        g.last_error = Some(msg.clone());
                                        g.restore_partial = rt.running;
                                        g.phase = Phase::Failed;
                                        g.diag.event(started_unix, source, stage, duration_ms, "failed");
                                        g.diag.last_result = "failed".to_string();
                                        g.diag.last_duration_ms = duration_ms;
                                        crate::log::error(&format!(
                                            "guard-life event=failed source={source} phase={stage} restored={} failed=0 pending_backup=false attempt={} success={} failure={} superseded={} duration_ms={duration_ms}",
                                            report.restored, g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                                        ));
                                        if let Some(w) = &waiter {
                                            w.complete(Reply::Report(Err(msg)));
                                        }
                                    }
                                    None => {
                                        // 取磁盘最新配置（保留最新统计/运行字段/规则元数据），只改意图与错误字段后整体提交。
                                        let mut cfg2 = self.backend.load_config();
                                        cfg2.enabled = false;
                                        cfg2.last_apply_error = None;
                                        match self.backend.commit_merged_config(&cfg2) {
                                            Ok(()) => {
                                                g.desired_cfg = Some(cfg2);
                                                g.diag.success_count += 1;
                                                g.diag.last_success_unix = now;
                                                g.last_error = None;
                                                g.restore_partial = false;
                                                g.phase = Phase::Disabled;
                                                g.diag.event(started_unix, source, stage, duration_ms, "ok");
                                                g.diag.last_result = "ok".to_string();
                                                g.diag.last_duration_ms = duration_ms;
                                                crate::log::info(&format!(
                                                    "guard-life event=ok source={source} phase={stage} restored={} failed=0 pending_backup=false attempt={} success={} failure={} superseded={} duration_ms={duration_ms}",
                                                    report.restored, g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                                                ));
                                                if let Some(w) = &waiter {
                                                    w.complete(Reply::Report(Ok(report)));
                                                }
                                            }
                                            Err(se) => {
                                                let msg = format!("网卡 DNS 已恢复（{} 张），但保存关闭意图失败：{se}", report.restored);
                                                g.diag.failure_count += 1;
                                                g.diag.last_error_unix = now;
                                                g.last_error = Some(msg.clone());
                                                g.restore_partial = false;
                                                g.phase = Phase::Failed;
                                                g.diag.event(started_unix, source, stage, duration_ms, "failed");
                                                g.diag.last_result = "failed".to_string();
                                                g.diag.last_duration_ms = duration_ms;
                                                crate::log::error(&format!(
                                                    "guard-life event=failed source={source} phase={stage} reason=persist attempt={} success={} failure={} superseded={} duration_ms={duration_ms}",
                                                    g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                                                ));
                                                if let Some(w) = &waiter {
                                                    w.complete(Reply::Report(Err(msg)));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            g.diag.failure_count += 1;
                            g.diag.last_error_unix = now;
                            g.last_error = Some(e.clone());
                            g.restore_partial = true;
                            g.phase = Phase::Failed;
                            g.diag.event(started_unix, source, stage, duration_ms, "failed");
                            g.diag.last_result = "failed".to_string();
                            g.diag.last_duration_ms = duration_ms;
                            crate::log::error(&format!(
                                "guard-life event=failed source={source} phase={stage} attempt={} success={} failure={} superseded={} duration_ms={duration_ms}",
                                g.diag.attempt_count, g.diag.success_count, g.diag.failure_count, g.diag.superseded_count
                            ));
                            if let Some(w) = &waiter {
                                w.complete(Reply::Report(Err(e)));
                            }
                        }
                    }
                }
            }
            self.cv.notify_all();
        }
    }

    /// 在同一提交临界区（调用方已持 inner 锁）内构造要落盘的最新配置：
    /// 结果字段来自本次工作副本，意图字段来自协调器记录的最新意图（若有），其余（统计等）取磁盘现值。
    fn merge_commit(&self, g: &Inner, working: &hosts::HostsGuardConfig, err: Option<&str>) -> hosts::HostsGuardConfig {
        let mut latest = self.backend.load_config();
        latest.last_applied_domains = working.last_applied_domains;
        latest.last_applied_unix = working.last_applied_unix;
        latest.last_apply_error = match err {
            Some(e) => Some(e.to_string()),
            None => working.last_apply_error.clone(),
        };
        if let Some(d) = &g.desired_cfg {
            latest.version = d.version;
            latest.enabled = d.enabled;
            latest.engine = d.engine;
            latest.dns_takeover_system = d.dns_takeover_system;
            latest.dns_listen_port = d.dns_listen_port;
            latest.dns_upstream = d.dns_upstream.clone();
            latest.dns_block_mode = d.dns_block_mode;
            latest.sources = d.sources.clone();
            latest.user_rules = d.user_rules.clone();
        }
        latest
    }
}

enum OpResult {
    Apply(Result<String, String>),
    Clear(Result<String, String>),
    Stop(Result<(), String>),
    Emergency(Result<dns::DnsRestoreReport, String>),
    Rollback(Result<(), String>),
}

impl Diag {
    fn summary(&self) -> (i64, i64, i64, u64, u64, u64, u64, String, String, String, u64) {
        (
            self.last_attempt_unix,
            self.last_success_unix,
            self.last_error_unix,
            self.attempt_count,
            self.success_count,
            self.failure_count,
            self.superseded_count,
            self.last_source.clone(),
            self.last_stage.clone(),
            self.last_result.clone(),
            self.last_duration_ms,
        )
    }
}

impl Inner {
    fn diag_snapshot(&self) -> (i64, i64, i64, u64, u64, u64, u64, String, String, String, u64) {
        self.diag.summary()
    }
}

// ───────────────────────────── 全局入口 ─────────────────────────────

static COORD: OnceLock<Coordinator> = OnceLock::new();

fn global() -> &'static Coordinator {
    COORD.get_or_init(|| Coordinator::new(&REAL_BACKEND, AUTOSTART_BACKOFFS_MS))
}

/// 采集轻量守护实时快照（仅读内存缓存、只读计数与配置，无网络请求）。
pub fn snapshot() -> GuardSnapshot {
    global().snapshot()
}

/// 只读诊断时序（不含任何错误原文/查询内容）；供界面刷新与独立验收断言。
pub fn diagnostics_json() -> Value {
    global().diagnostics_json()
}

/// 序列化为 \`/v1/status\` 只读 JSON 块（旧键全部保留，新键只增不改）。
fn build_status_json(s: &GuardSnapshot) -> Value {
    json!({
        "popup_guard": {
            "enabled": s.popup_enabled,
            "hook_active": s.popup_hook_active,
            "mode": match s.popup_mode {
                popup::PopupGuardMode::Observe => "observe",
                popup::PopupGuardMode::Block => "block",
            },
            "rules_enabled": s.popup_rules_enabled,
            "hits_session": s.popup_hits_session,
            "blocked_session": s.popup_blocked_session,
            "hits_today": s.popup_hits_today,
            "blocked_today": s.popup_blocked_today,
            "hits_total": s.popup_hits_total,
            "blocked_total": s.popup_blocked_total,
        },
        "hosts_guard": {
            "enabled": s.hosts_enabled,
            "engine": match s.domain_engine {
                hosts::DomainGuardEngine::LocalDns => "local_dns",
                hosts::DomainGuardEngine::Hosts => "hosts",
            },
            "active_domains": s.hosts_active_domains,
            "sources_enabled": s.hosts_sources_enabled,
            "last_error": s.hosts_last_error,
            "last_applied_unix": s.hosts_last_applied_unix,
        },
        "dns_guard": {
            "running": s.dns_running,
            "listen_port": s.dns_listen_port,
            "takeover_active": s.dns_takeover_active,
            "loaded_raw_rules": s.dns_loaded_raw_rules,
            "loaded_pruned_roots": s.dns_loaded_pruned_roots,
            "queries_session": s.dns_queries_session,
            "blocked_session": s.dns_blocked_session,
            "queries_today": s.dns_queries_today,
            "blocked_today": s.dns_blocked_today,
            "queries_total": s.dns_queries_total,
            "blocked_total": s.dns_blocked_total,
            "intent_enabled": s.dns_intent_enabled,
            "phase": s.dns_phase,
            "last_error": s.dns_last_error,
            "restore_partial": s.dns_restore_partial,
            "orphan_backup_warning": s.orphan_backup_warning,
            "dns_fallback_suggested": s.dns_fallback_suggested,
            "last_attempt_unix": s.dns_last_attempt_unix,
            "last_success_unix": s.dns_last_success_unix,
            "last_error_unix": s.dns_last_error_unix,
            "attempt_count": s.dns_attempt_count,
            "success_count": s.dns_success_count,
            "failure_count": s.dns_failure_count,
            "superseded_count": s.dns_superseded_count,
            "last_source": s.dns_last_source,
            "last_stage": s.dns_last_stage,
            "last_result": s.dns_last_result,
            "last_duration_ms": s.dns_last_duration_ms,
        },
    })
}

/// 序列化为 `/v1/status` 只读 JSON 块（旧键全部保留，新键只增不改）。
pub fn status_json() -> Value {
    build_status_json(&snapshot())
}

/// 应用/重载守护配置（兼容 LocalDns 与 Hosts 两种引擎，内部通过 `hosts::apply_current_config_with_deadline` 透传预算）。
/// 必须在界面后台 worker 线程调用：阻塞到最终核验结果；Ok 仅在核验通过后返回，Err 表示失败/被取代/退出取消。
pub fn apply_dns(cfg: &mut hosts::HostsGuardConfig) -> Result<String, String> {
    global().apply_dns(cfg)
}

/// 用户显式切换为轻量 Hosts 拦截模式（保持 `enabled=true`、`dns_takeover_system=false`），
/// 经既有单线程协调器串行执行与取消预算应用。
pub fn switch_to_hosts_engine(cfg: &mut hosts::HostsGuardConfig) -> Result<String, String> {
    global().switch_to_hosts_engine(cfg)
}

/// 用户显式切换为 `LocalDns` 仅监听 `127.0.0.1:15353` 模式（不改系统 DNS；若原端口为 0 或 53 则改为默认回退端口 15353），
/// 经既有单线程协调器串行执行与取消预算应用。
pub fn switch_to_listen_only_fallback(cfg: &mut hosts::HostsGuardConfig) -> Result<String, String> {
    global().switch_to_listen_only_fallback(cfg)
}

/// 关闭守护（两种引擎）：置 enabled=false 并落盘意图，串行停止 DNS/还原 Hosts 托管段，返回最终核验结果。
pub fn clear_guard(cfg: &mut hosts::HostsGuardConfig) -> Result<String, String> {
    global().clear_guard(cfg)
}

/// 紧急恢复网卡 DNS：只调用一次 dns::emergency_restore_dns()（不先 stop），返回真实报告。
/// Ok(report) 中 failed>0 或 pending_backup 表示部分失败（界面须如实显示）；Err 表示恢复失败/取消。
pub fn emergency_restore(cfg: &mut hosts::HostsGuardConfig) -> Result<dns::DnsRestoreReport, String> {
    global().emergency_restore(cfg)
}

/// 仅保存意图（不启动/停止任何服务，不等待慢操作）；退避/在途期间保存会使旧代际失效并按最新配置收敛。
pub fn save_intent(cfg: &hosts::HostsGuardConfig) -> Result<(), String> {
    global().save_intent(cfg)
}

/// 启动后台守护组件（先经协调器处理一次残留网卡 DNS 备份；意图开启时由协调器调度开机重试）。
pub fn init() {
    GUARD_SHUTTING_DOWN.store(false, Ordering::SeqCst);
    global().init();
}

/// 优雅关闭：置停止标记、取消退避与在途、等待 worker 收尾并完成最终安全停止后才返回 Ok；幂等。
/// 等待有界（默认 64s = dns 启动总预算 60s + 4s 收尾余量）：超时返回 Err 并记录明确失败/待恢复状态，
/// 后台线程句柄保留继续收尾，之后的调用可重试等待并按真实核验结果返回（不会重复调用恢复入口）。
pub fn shutdown() -> Result<(), String> {
    global().shutdown()
}

/// 退出流程的有界重试入口：本次最多等待 wait_ms；不改变唯一的最终安全停止作业，不重复调用恢复入口；
/// 若 worker 已完成则 join 句柄并返回真实核验结果。仅应在主程序后台/退出线程调用，不得在 UI 渲染线程等待。
pub fn shutdown_bounded(wait_ms: u64) -> Result<(), String> {
    global().shutdown_with_limit(Duration::from_millis(wait_ms.max(1)))
}

/// 退出收尾是否仍在进行（仍有后台收尾/待恢复工作）。失败后的自动更新/重启禁止依赖它继续运行。
pub fn shutdown_in_progress() -> bool {
    global().shutdown_in_progress()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeGuardBackend {
        cfg: Mutex<hosts::HostsGuardConfig>,
        rt: Mutex<dns::DnsRuntimeStatus>,
        seen_deadlines_ms: Mutex<Vec<u64>>,
        seen_engines: Mutex<Vec<(hosts::DomainGuardEngine, bool, bool, u16)>>,
    }

    impl FakeGuardBackend {
        fn new() -> Self {
            Self {
                cfg: Mutex::new(hosts::HostsGuardConfig::default()),
                rt: Mutex::new(dns::DnsRuntimeStatus::default()),
                seen_deadlines_ms: Mutex::new(Vec::new()),
                seen_engines: Mutex::new(Vec::new()),
            }
        }
    }

    impl GuardBackend for FakeGuardBackend {
        fn load_config(&self) -> hosts::HostsGuardConfig {
            self.cfg.lock().unwrap().clone()
        }
        fn save_config(&self, cfg: &hosts::HostsGuardConfig) -> Result<(), String> {
            *self.cfg.lock().unwrap() = cfg.clone();
            Ok(())
        }
        fn commit_merged_config(&self, cfg: &hosts::HostsGuardConfig) -> Result<(), String> {
            *self.cfg.lock().unwrap() = cfg.clone();
            Ok(())
        }
        fn apply_current_config(
            &self,
            _cfg: &mut hosts::HostsGuardConfig,
            _cancelled: &dyn Fn() -> bool,
        ) -> Result<String, String> {
            Err("不应走无 deadline 旧入口".to_string())
        }
        fn apply_current_config_with_deadline(
            &self,
            cfg: &mut hosts::HostsGuardConfig,
            _cancelled: &dyn Fn() -> bool,
            deadline: Instant,
        ) -> Result<String, String> {
            let rem_ms = deadline.saturating_duration_since(Instant::now()).as_millis() as u64;
            self.seen_deadlines_ms.lock().unwrap().push(rem_ms);
            self.seen_engines.lock().unwrap().push((
                cfg.engine,
                cfg.enabled,
                cfg.dns_takeover_system,
                cfg.dns_listen_port,
            ));
            let mut rt = self.rt.lock().unwrap();
            match cfg.engine {
                hosts::DomainGuardEngine::Hosts => {
                    rt.running = false;
                    rt.takeover_active = false;
                }
                hosts::DomainGuardEngine::LocalDns => {
                    rt.running = cfg.enabled;
                    rt.takeover_active = cfg.enabled && cfg.dns_takeover_system;
                    rt.listen_port = cfg.dns_listen_port;
                }
            }
            cfg.last_applied_unix = 1_800_000_000;
            cfg.last_apply_error = None;
            Ok("ok".to_string())
        }
        fn stop_checked(&self, _budget: Duration) -> Result<(), String> {
            let mut rt = self.rt.lock().unwrap();
            rt.running = false;
            rt.takeover_active = false;
            Ok(())
        }
        fn emergency_restore_dns(&self, _budget: Duration) -> Result<dns::DnsRestoreReport, String> {
            Ok(dns::DnsRestoreReport::default())
        }
        fn runtime_status(&self) -> dns::DnsRuntimeStatus {
            self.rt.lock().unwrap().clone()
        }
        fn recover_orphaned_on_startup(&self) {}
    }

    #[test]
    fn switch_helpers_transform_fields_correctly() {
        let mut cfg = hosts::HostsGuardConfig {
            enabled: false,
            engine: hosts::DomainGuardEngine::LocalDns,
            dns_takeover_system: true,
            dns_listen_port: 53,
            ..hosts::HostsGuardConfig::default()
        };
        apply_hosts_engine_intent(&mut cfg);
        assert_eq!(cfg.engine, hosts::DomainGuardEngine::Hosts);
        assert!(cfg.enabled);
        assert!(!cfg.dns_takeover_system);

        cfg.engine = hosts::DomainGuardEngine::LocalDns;
        cfg.dns_takeover_system = true;
        cfg.dns_listen_port = 53;
        apply_listen_only_fallback_intent(&mut cfg);
        assert_eq!(cfg.engine, hosts::DomainGuardEngine::LocalDns);
        assert!(cfg.enabled);
        assert!(!cfg.dns_takeover_system);
        assert_eq!(cfg.dns_listen_port, LISTEN_ONLY_FALLBACK_PORT);

        // 自定义非 53 端口保留不覆盖。
        cfg.dns_listen_port = 1053;
        cfg.dns_takeover_system = true;
        apply_listen_only_fallback_intent(&mut cfg);
        assert_eq!(cfg.dns_listen_port, 1053);
    }

    #[test]
    fn dns_fallback_suggested_matches_only_takeover_errors() {
        let mut cfg = hosts::HostsGuardConfig {
            enabled: true,
            engine: hosts::DomainGuardEngine::LocalDns,
            dns_takeover_system: true,
            last_apply_error: Some("os error 10060".to_string()),
            ..hosts::HostsGuardConfig::default()
        };
        // 重启后内存无错误但磁盘持久化 10060 -> 建议降级。
        assert!(compute_dns_fallback_suggested(&cfg, false, false, Phase::Pending, None));
        // 内存中失败文本命中 10048 / 10013 / sport53_blocked。
        for err in [
            "loopback_sport53_blocked=true",
            "client_no_reply",
            "NoReply",
            "os error 10048",
            "os error 10013",
        ] {
            assert!(
                compute_dns_fallback_suggested(&cfg, false, false, Phase::Failed, Some(err)),
                "应建议降级：{err}"
            );
        }
        // 已成功接管运行时不提示。
        assert!(!compute_dns_fallback_suggested(&cfg, true, true, Phase::Takeover, None));
        // 非接管或已切 Hosts 时不提示。
        cfg.dns_takeover_system = false;
        assert!(!compute_dns_fallback_suggested(&cfg, false, false, Phase::Failed, Some("10060")));
        cfg.dns_takeover_system = true;
        cfg.engine = hosts::DomainGuardEngine::Hosts;
        assert!(!compute_dns_fallback_suggested(&cfg, false, false, Phase::Failed, Some("10060")));
    }

    #[test]
    fn coordinator_switch_routes_via_single_worker_and_forwards_custom_deadline() {
        let backend: &'static FakeGuardBackend = Box::leak(Box::new(FakeGuardBackend::new()));
        let coord: &'static Coordinator = Box::leak(Box::new(Coordinator::new(backend, [10, 20, 30, 40])));
        coord.set_wait_limit_ms(1_500);

        let mut cfg = hosts::HostsGuardConfig {
            enabled: false,
            engine: hosts::DomainGuardEngine::LocalDns,
            dns_takeover_system: true,
            dns_listen_port: 53,
            ..hosts::HostsGuardConfig::default()
        };
        assert_eq!(coord.switch_to_listen_only_fallback(&mut cfg).unwrap(), "ok");
        assert_eq!(coord.switch_to_hosts_engine(&mut cfg).unwrap(), "ok");

        let deadlines = backend.seen_deadlines_ms.lock().unwrap().clone();
        assert_eq!(deadlines.len(), 2);
        for d in deadlines {
            assert!(d > 0 && d <= 1_500, "自定义 wait_limit=1500ms 应透传到底层 deadline，实得 {d}ms");
        }
        let seen = backend.seen_engines.lock().unwrap().clone();
        assert_eq!(
            seen,
            vec![
                (hosts::DomainGuardEngine::LocalDns, true, false, LISTEN_ONLY_FALLBACK_PORT),
                (hosts::DomainGuardEngine::Hosts, true, false, LISTEN_ONLY_FALLBACK_PORT),
            ]
        );
        assert!(coord.shutdown().is_ok());
    }

    #[test]
    fn orphan_backup_warning_gen_discards_stale_probe() {
        let mut inner = Inner::new();
        let t0 = Instant::now();
        // 模拟快照开始时读到代次 0，期间强制刷新推进到代次 1 并写入 None。
        let stale_gen = inner.orphan_backup_gen;
        let next_gen = inner.orphan_backup_gen.wrapping_add(1);
        inner.orphan_backup_gen = next_gen;
        let cur = Coordinator::commit_orphan_warning_if_current(
            &mut inner,
            next_gen,
            None,
            t0,
        );
        assert_eq!(cur, None);

        // 晚返回的旧探测携带旧代次 0，不得把已清空的告警回写复活。
        let res = Coordinator::commit_orphan_warning_if_current(
            &mut inner,
            stale_gen,
            Some("stale warning".to_string()),
            t0,
        );
        assert_eq!(res, None);
        assert_eq!(inner.orphan_backup_warning, None);

        // 匹配当前代次的新探测正常更新。
        let cur_gen = inner.orphan_backup_gen;
        let updated = Coordinator::commit_orphan_warning_if_current(
            &mut inner,
            cur_gen,
            Some("fresh warning".to_string()),
            t0,
        );
        assert_eq!(updated.as_deref(), Some("fresh warning"));
    }

    #[test]
    fn http_proxy_should_run_truth_table() {
        for enabled in [false, true] {
            for http_proxy_enabled in [false, true] {
                for dns_running in [false, true] {
                    for engine in [hosts::DomainGuardEngine::LocalDns, hosts::DomainGuardEngine::Hosts] {
                        let cfg = hosts::HostsGuardConfig {
                            enabled,
                            engine,
                            http_proxy_enabled,
                            ..hosts::HostsGuardConfig::default()
                        };
                        let expected = enabled
                            && http_proxy_enabled
                            && dns_running
                            && engine == hosts::DomainGuardEngine::LocalDns;
                        assert_eq!(
                            should_run_http_proxy(&cfg, dns_running),
                            expected,
                            "enabled={enabled} http_proxy_enabled={http_proxy_enabled} dns_running={dns_running} engine={engine:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn http_proxy_reuse_decision_matrix() {
        assert!(should_reuse_http_proxy(true, false, 15380, 15380));
        assert!(!should_reuse_http_proxy(false, false, 15380, 15380));
        assert!(!should_reuse_http_proxy(true, true, 15380, 15380));
        assert!(!should_reuse_http_proxy(true, false, 15380, 15381));
        assert!(!should_reuse_http_proxy(true, false, 0, 0));
        assert!(should_reuse_http_proxy(true, false, 15380, 15380));
    }

    #[test]
    fn http_proxy_merge_restore_err_quadrants_preserve_dns_info() {
        // Ok+Ok：原样返回 DNS 成功摘要。
        assert_eq!(
            merge_restore_err(Ok("DNS ok 15353".to_string()), Ok(())),
            Ok("DNS ok 15353".to_string())
        );
        // Ok+Err：必须返回 Err，且含原 DNS 成功摘要与恢复失败原文，绝不谎报成功。
        let e = merge_restore_err(
            Ok("DNS listening 15353".to_string()),
            Err("hkcu write denied".to_string()),
        )
        .unwrap_err();
        assert!(e.contains("DNS listening 15353") && e.contains("hkcu write denied") && e.contains("DNS 独立结果保留"));
        // Err+Ok：保留原 DNS 错误。
        assert_eq!(
            merge_restore_err(Err("dns 53 busy".to_string()), Ok(())),
            Err("dns 53 busy".to_string())
        );
        // Err+Err：双方错误文本都保留。
        let both = merge_restore_err(Err("dns apply fail".to_string()), Err("restore fail detail".to_string())).unwrap_err();
        assert!(both.contains("dns apply fail") && both.contains("restore fail detail"));
    }

    #[test]
    fn http_proxy_stop_and_emergency_merge_quadrants() {
        // stop_checked 四象限：任一 Err 都返回 Err。
        assert_eq!(merge_stop_with_proxy(Ok(()), Ok(())), Ok(()));
        let ok_e = merge_stop_with_proxy(Ok(()), Err("sysproxy restore failed".to_string())).unwrap_err();
        assert!(ok_e.contains("sysproxy restore failed"));
        assert_eq!(
            merge_stop_with_proxy(Err("dns stop failed".to_string()), Ok(())),
            Err("dns stop failed".to_string())
        );
        let both_s = merge_stop_with_proxy(
            Err("dns stop failed".to_string()),
            Err("sysproxy restore failed".to_string()),
        )
        .unwrap_err();
        assert!(both_s.contains("dns stop failed") && both_s.contains("sysproxy restore failed"));

        // emergency_restore 四象限：Ok+Err 文本含 report 关键字段。
        let rep = dns::DnsRestoreReport { restored: 3, failed: 1, pending_backup: true };
        assert_eq!(merge_emergency_with_proxy(Ok(rep), Ok(())), Ok(rep));
        let ee = merge_emergency_with_proxy(Ok(rep), Err("restore hkcu fail".to_string())).unwrap_err();
        assert!(
            ee.contains("restored=3")
                && ee.contains("failed=1")
                && ee.contains("pending_backup=true")
                && ee.contains("restore hkcu fail")
        );
        assert_eq!(
            merge_emergency_with_proxy(Err("emergency dns fail".to_string()), Ok(())).unwrap_err(),
            "emergency dns fail".to_string()
        );
        let eboth = merge_emergency_with_proxy(
            Err("emergency dns fail".to_string()),
            Err("restore hkcu fail".to_string()),
        )
        .unwrap_err();
        assert!(eboth.contains("emergency dns fail") && eboth.contains("restore hkcu fail"));
    }

    #[test]
    fn http_proxy_should_attempt_sysproxy_restore_port_ab_matrix() {
        let old_port = 15380u16; // 已托管端口 A（备份 applied_server 记录的是 A）
        let new_port = 15381u16; // 用户改为新端口 B
        for enabled in [false, true] {
            for http_proxy_enabled in [false, true] {
                for manage_system in [false, true] {
                    for dns_running in [false, true] {
                        for engine in [hosts::DomainGuardEngine::LocalDns, hosts::DomainGuardEngine::Hosts] {
                            let mut cfg = hosts::HostsGuardConfig {
                                enabled,
                                engine,
                                http_proxy_enabled,
                                http_proxy_port: new_port,
                                http_proxy_manage_system: manage_system,
                                ..hosts::HostsGuardConfig::default()
                            };
                            assert_ne!(cfg.http_proxy_port, old_port);
                            let expected_restore = !(manage_system
                                && should_run_http_proxy(&cfg, dns_running));
                            assert_eq!(
                                should_attempt_sysproxy_restore(&cfg, dns_running),
                                expected_restore,
                                "manage_system={manage_system} http_proxy_enabled={http_proxy_enabled} dns_running={dns_running}"
                            );

                            // Reviewer BLOCKER 核心场景：A(15380) 已托管 -> 改 B(15381) 同时关托管，但仍开 HTTP 监听。
                            if manage_system == false && enabled && http_proxy_enabled
                                && dns_running && engine == hosts::DomainGuardEngine::LocalDns
                            {
                                assert!(
                                    should_attempt_sysproxy_restore(&cfg, dns_running),
                                    "A->B 关托管必须无条件触发 restore（由备份 applied_server=A 匹配恢复），不能拿 B 预筛"
                                );
                            }
                            cfg.http_proxy_port = old_port;
                            assert_eq!(
                                should_attempt_sysproxy_restore(&cfg, dns_running),
                                expected_restore,
                                "restore 决策不得依赖目标端口取 A 还是 B"
                            );
                        }
                    }
                }
            }
        }
    }
}
