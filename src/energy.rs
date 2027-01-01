//! EcoQoS 后台节流——参考 EnergyStarX (JasonWei512/EnergyStarX) 规则与 Windows 进程电源节流 API。
//!
//! EcoQoS 节流实现参考 EnergyStarX 公开源码（JasonWei512/EnergyStarX）。
//! - EcoQoS：`SetProcessInformation(ProcessPowerThrottling, PROCESS_POWER_THROTTLING_STATE{1, EXECUTION_SPEED, EXECUTION_SPEED|0})`
//!   + `SetPriorityClass(IDLE_PRIORITY_CLASS / 原优先级)`。
//! - 状态机：`EnergyThrottleEnable=false` 或 `EnergyPaused` → stopped（全部恢复）；
//!   电池供电（ACLineStatus==0）或 `EnergyThrottleWhenPluggedIn=true` → blacklist_and_all_but_whitelist；
//!   插电且未开 → only_blacklist。
//! - 前台切换（每秒轮询）：
//!   1) 新前台进程若曾被本模块节流，立即恢复（不再受 `foreground_pids` 干扰而跳过）；
//!   2) 判断新前台“切回后台后是否需要节流”时调用 `classify_background`（忽略 `foreground_pids`/`pending_pid`），
//!      需要节流则记为 `st.pending`；
//!   3) 切离前台的上一 `prev_pending` 立刻按当前规则判定，需要节流则当拍立即节流（无需等 5 分钟 housekeeping）。
//! - 恢复：记录首次节流前的 `(原优先级, 映像名, creation_time)`；停止/暂停/退出时只要映像名与
//!   `creation_time` 仍一致就**强制清除 EcoQoS**，且若仍为 IDLE 则写回原优先级（不因进程自改优先级而漏清 EcoQoS）。

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows_sys::Win32::System::Threading::{
    GetPriorityClass, IDLE_PRIORITY_CLASS, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
    PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION, ProcessPowerThrottling,
    SetPriorityClass, SetProcessInformation,
};
#[cfg(test)]
use windows_sys::Win32::System::Threading::{
    GetProcessInformation, OpenProcess, PROCESS_QUERY_INFORMATION,
};

use crate::policy::HARD_PROTECTED_NAMES;
use crate::proc_util::{
    OwnedHandle, file_signature, foreground_process, glob_match, list_process_entries,
    open_process, query_image_name, query_process_times, session_id_for_pid,
};

const TICK: Duration = Duration::from_secs(1);
const HOUSEKEEPING_INTERVAL: Duration = Duration::from_secs(300);
const NORMAL_PRIORITY_CLASS: u32 = 0x20;

/// 默认白名单（EnergyStarX 英文默认 25 项 + 本工具 + DSH/AGY + 代理/实时音视频/反作弊/虚拟化/输入法）。
pub const DEFAULT_WHITELIST: &[&str] = &[
    // EnergyStarX 原版默认白名单
    "energystar.exe",
    "energystarx.exe",
    "msedge.exe",
    "webviewhost.exe",
    "applicationframehost.exe",
    "taskmgr.exe",
    "procmon.exe",
    "procmon64.exe",
    "widgets.exe",
    "dwm.exe",
    "explorer.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "sihost.exe",
    "fontdrvhost.exe",
    "lockapp.exe",
    "tabtip.exe",
    "chsime.exe",
    "ctfmon.exe",
    "csrss.exe",
    "smss.exe",
    "svchost.exe",
    "wudfrd.exe",
    "firefox.exe",
    // 本工具与 DSH / AGY 核心运行时
    "memtide.exe",
    "memreduct-rs.exe",
    "node.exe",
    "dsh-*.exe",
    "agy.exe",
    "agy-*.exe",
    // 实时音频 / 串流 / 代理 / 反作弊 / 虚拟化 / 常见中文输入法
    "audiodg.exe",
    "obs64.exe",
    "sunshine.exe",
    "verge-mihomo.exe",
    "mihomo*.exe",
    "clash*.exe",
    "sing-box.exe",
    "wireguard.exe",
    "sguard64.exe",
    "ace-tray.exe",
    "easyanticheat*.exe",
    "beservice*.exe",
    "vgc.exe",
    "vmmem*",
    "vmware-vmx.exe",
    "sogou*.exe",
    "wetype*.exe",
];

// ───────────────────────────── 纯函数：状态 / 名单 / 分类 ─────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ThrottleStatus {
    Stopped,
    OnlyBlacklist,
    BlacklistAndAllButWhitelist,
}

impl ThrottleStatus {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            ThrottleStatus::Stopped => "stopped",
            ThrottleStatus::OnlyBlacklist => "only_blacklist",
            ThrottleStatus::BlacklistAndAllButWhitelist => "blacklist_and_all_but_whitelist",
        }
    }
    fn stopped(self) -> bool {
        matches!(self, ThrottleStatus::Stopped)
    }
}

pub(crate) fn decide_status(enable: bool, paused: bool, on_battery: bool, plugged_in: bool) -> ThrottleStatus {
    if !enable || paused {
        ThrottleStatus::Stopped
    } else if on_battery || plugged_in {
        ThrottleStatus::BlacklistAndAllButWhitelist
    } else {
        ThrottleStatus::OnlyBlacklist
    }
}

/// 名单：精确集合 + `*`/`?` 通配集合（均小写）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProcessList {
    pub exact: HashSet<String>,
    pub globs: Vec<String>,
}

impl ProcessList {
    pub(crate) fn parse(text: &str) -> Self {
        let mut exact = HashSet::new();
        let mut globs = Vec::new();
        for raw in text.lines() {
            let line = raw.split("//").next().unwrap_or("");
            let name = line.trim().to_lowercase();
            if name.is_empty() {
                continue;
            }
            if name.contains('*') || name.contains('?') {
                if !globs.contains(&name) {
                    globs.push(name);
                }
            } else {
                exact.insert(name);
            }
        }
        ProcessList { exact, globs }
    }

    pub(crate) fn from_names(names: &[&str]) -> Self {
        let mut exact = HashSet::new();
        let mut globs = Vec::new();
        for n in names {
            let low = n.trim().to_lowercase();
            if low.is_empty() {
                continue;
            }
            if low.contains('*') || low.contains('?') {
                if !globs.contains(&low) {
                    globs.push(low);
                }
            } else {
                exact.insert(low);
            }
        }
        ProcessList { exact, globs }
    }

    pub(crate) fn len(&self) -> usize {
        self.exact.len() + self.globs.len()
    }

    pub(crate) fn contains(&self, name: &str) -> bool {
        let lower = name.to_lowercase();
        if self.exact.contains(&lower) {
            return true;
        }
        self.globs.iter().any(|g| glob_match(g, &lower))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RuleEnv {
    pub self_pid: u32,
    pub current_session: u32,
    pub foreground_pids: HashSet<u32>,
    /// 来自 `policy::throttle_exempt_pids()` 的非前台保护/活跃 PID（System/Self/Protected/AiBusy/Busy）
    pub exempt_pids: HashSet<u32>,
    pub pending_pid: Option<u32>,
    pub status: ThrottleStatus,
    pub whitelist: ProcessList,
    pub blacklist: ProcessList,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Verdict {
    Throttle,
    Bypass,
    Protected,
}

/// 不考虑前台/pending 状态，仅按系统硬保护、非前台豁免与黑白名单判定“若在后台是否应节流”。
/// 对齐上游 `ShouldBypassProcess`（只查保护与黑白名单，不查前台，从而避免前台进程永远被判 bypass）。
pub(crate) fn classify_background(pid: u32, name: &str, session: u32, env: &RuleEnv) -> Verdict {
    let lower = name.to_lowercase();
    if pid == 0 || pid == env.self_pid || session == 0 || session != env.current_session {
        return Verdict::Protected;
    }
    if env.exempt_pids.contains(&pid) {
        return Verdict::Protected;
    }
    if HARD_PROTECTED_NAMES.contains(&lower.as_str())
        || lower.starts_with("dsh")
        || lower.starts_with("memtide")
        || lower.starts_with("memreduct")
        || lower.starts_with("energystar")
    {
        return Verdict::Protected;
    }
    if env.status.stopped() {
        return Verdict::Bypass;
    }
    let should = match env.status {
        ThrottleStatus::Stopped => false,
        ThrottleStatus::OnlyBlacklist => env.blacklist.contains(&lower),
        ThrottleStatus::BlacklistAndAllButWhitelist => {
            env.blacklist.contains(&lower) || !env.whitelist.contains(&lower)
        }
    };
    if should { Verdict::Throttle } else { Verdict::Bypass }
}

/// 完整分类（含前台与 pending 保护，用于后台全量套用和切离前台的 prev_pending 判定）。
pub(crate) fn classify(pid: u32, name: &str, session: u32, env: &RuleEnv) -> Verdict {
    if env.foreground_pids.contains(&pid) || env.pending_pid == Some(pid) {
        return Verdict::Protected;
    }
    classify_background(pid, name, session, env)
}

// ───────────────────────────── Win32 EcoQoS 封装 ─────────────────────────────

fn open_query_set(pid: u32) -> Option<OwnedHandle> {
    open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION)
}

#[cfg_attr(test, allow(dead_code))]
fn is_on_battery() -> bool {
    let mut st = SYSTEM_POWER_STATUS::default();
    // SAFETY: 栈上有效结构。
    let ok = unsafe { GetSystemPowerStatus(&mut st) };
    ok != 0 && st.ACLineStatus == 0
}

fn set_eco_and_priority(h: &OwnedHandle, throttle: bool, restore_priority: Option<u32>) -> (bool, bool, u32) {
    let state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        StateMask: if throttle { PROCESS_POWER_THROTTLING_EXECUTION_SPEED } else { 0 },
    };
    // SAFETY: state 为 12 字节 C 布局；h 有效。
    let eco_ok = unsafe {
        SetProcessInformation(
            h.0,
            ProcessPowerThrottling,
            &state as *const _ as *const _,
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        ) != 0
    };
    let eco_err = std::io::Error::last_os_error();
    let pri_ok = if throttle {
        // SAFETY: h 有效。
        unsafe { SetPriorityClass(h.0, IDLE_PRIORITY_CLASS) != 0 }
    } else if let Some(target) = restore_priority {
        unsafe { SetPriorityClass(h.0, target) != 0 }
    } else {
        true
    };
    let pri_err = std::io::Error::last_os_error();
    let err = if eco_ok && pri_ok {
        0
    } else if !eco_ok {
        eco_err.raw_os_error().unwrap_or(0) as u32
    } else {
        pri_err.raw_os_error().unwrap_or(0) as u32
    };
    (eco_ok, pri_ok, err)
}

fn priority_class(h: &OwnedHandle) -> Option<u32> {
    // SAFETY: h 有效。
    let p = unsafe { GetPriorityClass(h.0) };
    if p == 0 { None } else { Some(p) }
}

fn enumerate_session_processes(self_pid: u32) -> Vec<(u32, String)> {
    let current_session = session_id_for_pid(self_pid);
    list_process_entries()
        .into_iter()
        .filter_map(|(pid, _ppid, name)| {
            if pid == 0 {
                return None;
            }
            let same = match (current_session, session_id_for_pid(pid)) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            };
            if same { Some((pid, name.to_lowercase())) } else { None }
        })
        .collect()
}

// ───────────────────────────── 名单文件加载 ─────────────────────────────

#[derive(Clone, PartialEq)]
struct ListsSnapshot {
    whitelist: ProcessList,
    blacklist: ProcessList,
    dir: PathBuf,
    wsig: Option<u64>,
    bsig: Option<u64>,
}

#[cfg_attr(test, allow(dead_code))]
fn config_dir() -> Option<PathBuf> {
    crate::config::ini_path().parent().map(|p| p.to_path_buf())
}

fn read_list_file(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
    String::from_utf8(bytes.to_vec()).ok()
}

fn load_lists(cache: &mut Option<ListsSnapshot>, dir: &Path, force: bool) -> ListsSnapshot {
    let wpath = dir.join("energy_whitelist.txt");
    let bpath = dir.join("energy_blacklist.txt");
    let wm = file_signature(&wpath);
    let bm = file_signature(&bpath);
    if !force
        && let Some(c) = cache.as_ref()
        && c.dir == dir
        && c.wsig == wm
        && c.bsig == bm
    {
        return c.clone();
    }
    let wl = match read_list_file(&wpath) {
        Some(text) => ProcessList::parse(&text),
        None => ProcessList::from_names(DEFAULT_WHITELIST),
    };
    let bl = match read_list_file(&bpath) {
        Some(text) => ProcessList::parse(&text),
        None => ProcessList::default(),
    };
    let snap = ListsSnapshot {
        whitelist: wl,
        blacklist: bl,
        dir: dir.to_path_buf(),
        wsig: wm,
        bsig: bm,
    };
    *cache = Some(snap.clone());
    snap
}

// ───────────────────────────── 状态与线程 ─────────────────────────────

/// 被本模块节流的进程记录：(原优先级, 小写映像名, creation_time_100ns)。
#[derive(Clone, Debug)]
struct ThrottledEntry {
    orig_priority: u32,
    name: String,
    creation_time: u64,
}

struct Shared {
    running: bool,
    enabled: bool,
    paused: bool,
    status: String,
    error: Option<String>,
    whitelist_entries: usize,
    blacklist_entries: usize,
    throttled: HashMap<u32, ThrottledEntry>,
}

fn shared() -> &'static Mutex<Shared> {
    static S: OnceLock<Mutex<Shared>> = OnceLock::new();
    S.get_or_init(|| {
        Mutex::new(Shared {
            running: false,
            enabled: false,
            paused: false,
            status: "stopped".to_string(),
            error: None,
            whitelist_entries: DEFAULT_WHITELIST.len(),
            blacklist_entries: 0,
            throttled: HashMap::new(),
        })
    })
}

struct Lifecycle {
    started: bool,
    handle: Option<std::thread::JoinHandle<()>>,
}

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static STOP_MUTEX: Mutex<()> = Mutex::new(());
static STOP_CV: Condvar = Condvar::new();

fn lifecycle() -> &'static Mutex<Lifecycle> {
    static L: OnceLock<Mutex<Lifecycle>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(Lifecycle { started: false, handle: None }))
}

pub fn init() {
    let mut lc = lifecycle().lock().unwrap_or_else(|e| e.into_inner());
    if lc.started {
        return;
    }
    STOP_FLAG.store(false, Ordering::SeqCst);
    let handle = match std::thread::Builder::new().name("memtide-energy".to_string()).spawn(worker_main) {
        Ok(h) => h,
        Err(e) => {
            let mut sh = shared().lock().unwrap_or_else(|e| e.into_inner());
            sh.error = Some(format!("spawn failed: {e}"));
            return;
        }
    };
    lc.started = true;
    lc.handle = Some(handle);
    let mut sh = shared().lock().unwrap_or_else(|e| e.into_inner());
    sh.running = true;
    sh.error = None;
}

pub fn shutdown() {
    let handle = {
        let mut lc = lifecycle().lock().unwrap_or_else(|e| e.into_inner());
        STOP_FLAG.store(true, Ordering::SeqCst);
        {
            let _g = STOP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
            STOP_CV.notify_all();
        }
        lc.handle.take()
    };
    if let Some(h) = handle {
        let _ = h.join();
    }
    restore_all_on_stop();
    let mut lc = lifecycle().lock().unwrap_or_else(|e| e.into_inner());
    lc.started = false;
    {
        let mut sh = shared().lock().unwrap_or_else(|e| e.into_inner());
        sh.running = false;
        sh.enabled = false;
        sh.status = "stopped".to_string();
    }
}

/// 核对句柄仍属于原进程（映像名与 creation_time 均吻合，防 PID 复用）。
fn entry_matches_handle(h: &OwnedHandle, entry: &ThrottledEntry) -> bool {
    if !query_image_name(h.0).eq_ignore_ascii_case(&entry.name) {
        return false;
    }
    if entry.creation_time != 0 {
        let actual_ct = query_process_times(h.0).map_or(0, |t| t.creation_100ns);
        if actual_ct != entry.creation_time {
            return false;
        }
    }
    true
}

/// 退出/暂停/停用时全量恢复：始终清除 EcoQoS；若优先级仍为 IDLE 则一并恢复原优先级。
fn restore_all_on_stop() {
    let entries: Vec<(u32, ThrottledEntry)> = {
        let mut sh = shared().lock().unwrap_or_else(|e| e.into_inner());
        sh.throttled.drain().collect()
    };
    for (pid, entry) in entries {
        if let Some(ph) = open_query_set(pid)
            && entry_matches_handle(&ph, &entry)
        {
            let restore_pri = if priority_class(&ph) == Some(IDLE_PRIORITY_CLASS) {
                Some(entry.orig_priority)
            } else {
                None
            };
            let _ = set_eco_and_priority(&ph, false, restore_pri);
        }
    }
}

/// 解除单个曾由本模块节流的 PID：核对映像名与 creation_time，强制清除 EcoQoS 并恢复原优先级。
fn unthrottle_if_ours(pid: u32) {
    let entry = shared().lock().unwrap_or_else(|e| e.into_inner()).throttled.remove(&pid);
    let Some(entry) = entry else {
        return;
    };
    if let Some(ph) = open_query_set(pid)
        && entry_matches_handle(&ph, &entry)
    {
        let restore_pri = if priority_class(&ph) == Some(IDLE_PRIORITY_CLASS) {
            Some(entry.orig_priority)
        } else {
            None
        };
        let _ = set_eco_and_priority(&ph, false, restore_pri);
    }
}

fn throttle_if_allowed(pid: u32, fallback_name: &str) {
    let prev = shared().lock().unwrap_or_else(|e| e.into_inner()).throttled.get(&pid).cloned();
    let Some(ph) = open_query_set(pid) else {
        return;
    };
    let actual_name = {
        let n = query_image_name(ph.0).to_lowercase();
        if n.is_empty() { fallback_name.to_lowercase() } else { n }
    };
    let ct = query_process_times(ph.0).map_or(0, |t| t.creation_100ns);
    let orig = match prev {
        Some(e) if e.creation_time == ct || e.creation_time == 0 => e.orig_priority,
        _ => priority_class(&ph).unwrap_or(NORMAL_PRIORITY_CLASS),
    };
    let (eco_ok, pri_ok, err) = set_eco_and_priority(&ph, true, None);
    if eco_ok || pri_ok {
        shared().lock().unwrap_or_else(|e| e.into_inner()).throttled.insert(
            pid,
            ThrottledEntry {
                orig_priority: orig,
                name: actual_name,
                creation_time: ct,
            },
        );
    } else if err != 0 {
        // 静默跳过权限不足或已退出进程
    }
}

/// 全量对账（Housekeeping / 配置或名单变更）：
/// 1) 解除当前不再满足节流条件的已节流 PID；
/// 2) 对当前同会话所有满足 `Verdict::Throttle` 的进程施加节流。
fn apply_all(env: &RuleEnv, pending: Option<&(u32, String)>) {
    let tracked: Vec<(u32, ThrottledEntry)> = shared()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .throttled
        .iter()
        .map(|(k, v)| (*k, v.clone()))
        .collect();
    for (pid, entry) in tracked {
        if pending.is_some_and(|(p, _)| *p == pid) {
            continue;
        }
        let sid = session_id_for_pid(pid).unwrap_or(0);
        if classify(pid, &entry.name, sid, env) != Verdict::Throttle {
            unthrottle_if_ours(pid);
        }
    }

    let procs = enumerate_session_processes(env.self_pid);
    for (pid, name) in procs {
        if pending.is_some_and(|(p, _)| *p == pid) {
            continue;
        }
        let sid = session_id_for_pid(pid).unwrap_or(0);
        if classify(pid, &name, sid, env) == Verdict::Throttle {
            throttle_if_allowed(pid, &name);
        }
    }
}

struct TickInputs {
    enable: bool,
    paused: bool,
    plugged_in: bool,
    on_battery: bool,
    lists_dir: PathBuf,
    #[cfg(test)]
    foreground_override: Option<Option<(u32, String)>>,
    #[cfg(test)]
    exempt_override: Option<HashSet<u32>>,
}

struct WorkerState {
    list_cache: Option<ListsSnapshot>,
    last_lists: Option<ListsSnapshot>,
    last_status: Option<ThrottleStatus>,
    last_cfg: Option<(bool, bool, bool)>,
    pending: Option<(u32, String)>,
    last_housekeeping: Instant,
}

fn worker_main() {
    let self_pid = std::process::id();
    let mut st = WorkerState {
        list_cache: None,
        last_lists: None,
        last_status: None,
        last_cfg: None,
        pending: None,
        last_housekeeping: Instant::now() - HOUSEKEEPING_INTERVAL,
    };
    while !STOP_FLAG.load(Ordering::SeqCst) {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let inputs = read_runtime_inputs();
            tick_body(self_pid, &inputs, &mut st);
        }));
        if let Err(payload) = res {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "unknown panic".to_string()
            };
            crate::log::error(&format!("energy tick panic: {msg}"));
            shared().lock().unwrap_or_else(|e| e.into_inner()).error = Some(format!("tick panic: {msg}"));
        }
        let guard = STOP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        if STOP_FLAG.load(Ordering::SeqCst) {
            break;
        }
        let _ = STOP_CV.wait_timeout(guard, TICK);
    }
    restore_all_on_stop();
}

#[cfg(not(test))]
fn read_runtime_inputs() -> TickInputs {
    TickInputs {
        enable: crate::config::get_bool("EnergyThrottleEnable", false),
        paused: crate::config::get_bool("EnergyPaused", false),
        plugged_in: crate::config::get_bool("EnergyThrottleWhenPluggedIn", false),
        on_battery: is_on_battery(),
        lists_dir: config_dir().unwrap_or_else(|| PathBuf::from(".")),
    }
}

#[cfg(test)]
fn read_runtime_inputs() -> TickInputs {
    // 测试进程后台线程默认不主动节流真实系统进程
    TickInputs {
        enable: false,
        paused: false,
        plugged_in: false,
        on_battery: false,
        lists_dir: std::env::temp_dir(),
        foreground_override: Some(None),
        exempt_override: Some(HashSet::new()),
    }
}

fn tick_body(self_pid: u32, inputs: &TickInputs, st: &mut WorkerState) {
    let status = decide_status(inputs.enable, inputs.paused, inputs.on_battery, inputs.plugged_in);
    let cfg_tuple = (inputs.enable, inputs.paused, inputs.plugged_in);
    let cfg_changed = st.last_cfg != Some(cfg_tuple);
    let status_changed = st.last_status != Some(status);

    let lists = load_lists(&mut st.list_cache, &inputs.lists_dir, cfg_changed);
    let lists_changed = st.last_lists.as_ref() != Some(&lists);

    st.last_cfg = Some(cfg_tuple);
    st.last_status = Some(status);
    st.last_lists = Some(lists.clone());

    {
        let mut sh = shared().lock().unwrap_or_else(|e| e.into_inner());
        sh.enabled = inputs.enable;
        sh.paused = inputs.paused;
        sh.status = status.as_str().to_string();
        sh.whitelist_entries = lists.whitelist.len();
        sh.blacklist_entries = lists.blacklist.len();
        sh.error = None;
    }

    if status.stopped() {
        if status_changed || cfg_changed || lists_changed {
            restore_all_on_stop();
        }
        st.pending = None;
        st.last_housekeeping = Instant::now();
        return;
    }

    #[cfg(test)]
    let fg = match &inputs.foreground_override {
        Some(v) => v.clone(),
        None => foreground_process(),
    };
    #[cfg(not(test))]
    let fg = foreground_process();

    #[cfg(test)]
    let exempt_pids = match &inputs.exempt_override {
        Some(s) => s.clone(),
        None => crate::policy::throttle_exempt_pids(),
    };
    #[cfg(not(test))]
    let exempt_pids = crate::policy::throttle_exempt_pids();

    let mut fg_pids: HashSet<u32> = HashSet::new();
    if let Some((fpid, _)) = &fg {
        fg_pids.insert(*fpid);
    }
    let mut env = RuleEnv {
        self_pid,
        current_session: session_id_for_pid(self_pid).unwrap_or(u32::MAX),
        foreground_pids: fg_pids,
        exempt_pids,
        pending_pid: st.pending.as_ref().map(|(p, _)| *p),
        status,
        whitelist: lists.whitelist.clone(),
        blacklist: lists.blacklist.clone(),
    };

    // 前台切换核心逻辑（修复原 P0 死代码）：
    // 1) 当前前台若曾被我们节流 → 立即解除节流；
    // 2) 上一前台 prev_pending 若已离开前台 → 立即按规则节流（或确认解节流）；
    // 3) 用 classify_background（忽略 foreground_pids）决定新前台是否登记为 pending。
    if let Some((fg_pid, fg_name)) = &fg {
        unthrottle_if_ours(*fg_pid);

        let prev_pending = st.pending.take();
        let env_after = RuleEnv {
            foreground_pids: HashSet::from([*fg_pid]),
            pending_pid: None,
            ..env.clone()
        };
        if let Some((ppid, pname)) = prev_pending {
            if ppid == *fg_pid {
                unthrottle_if_ours(ppid);
            } else {
                let p_session = session_id_for_pid(ppid).unwrap_or(0);
                if classify(ppid, &pname, p_session, &env_after) == Verdict::Throttle {
                    throttle_if_allowed(ppid, &pname);
                } else {
                    unthrottle_if_ours(ppid);
                }
            }
        }

        let fg_session = session_id_for_pid(*fg_pid).unwrap_or(0);
        let should_throttle_when_bg =
            classify_background(*fg_pid, fg_name, fg_session, &env_after) == Verdict::Throttle;
        if should_throttle_when_bg {
            st.pending = Some((*fg_pid, fg_name.clone()));
        }
        env = RuleEnv {
            pending_pid: st.pending.as_ref().map(|(p, _)| *p),
            ..env_after
        };
    } else if let Some((ppid, pname)) = st.pending.take() {
        // 锁屏/无前台窗口时，上一前台同样退回后台处理
        let p_session = session_id_for_pid(ppid).unwrap_or(0);
        let env_no_fg = RuleEnv {
            foreground_pids: HashSet::new(),
            pending_pid: None,
            ..env.clone()
        };
        if classify(ppid, &pname, p_session, &env_no_fg) == Verdict::Throttle {
            throttle_if_allowed(ppid, &pname);
        }
        env = env_no_fg;
    }

    // 修复 P2-07：每拍立即检查已被节流的后台进程是否新进入豁免集合（例如后台任务转 Busy / AiBusy），
    // 不再等到 300s housekeeping 才恢复，确保后台开始计算/推理时 1 秒内解除 EcoQoS 节流。
    let wake_pids: Vec<u32> = {
        let sh = shared().lock().unwrap_or_else(|e| e.into_inner());
        sh.throttled
            .keys()
            .copied()
            .filter(|pid| env.exempt_pids.contains(pid))
            .collect()
    };
    for pid in wake_pids {
        unthrottle_if_ours(pid);
    }

    let due = st.last_housekeeping.elapsed() >= HOUSEKEEPING_INTERVAL;
    if status_changed || cfg_changed || lists_changed || due {
        apply_all(&env, st.pending.as_ref());
        st.last_housekeeping = Instant::now();
    }
}

/// EcoQoS 后台节流当前是否处于启用且未暂停状态（供 `policy-auto` 判定是否需 1s 进程快照）。
pub fn is_active() -> bool {
    let sh = shared().lock().unwrap_or_else(|e| e.into_inner());
    sh.running && sh.enabled && !sh.paused
}

pub fn status() -> Value {
    let sh = shared().lock().unwrap_or_else(|e| e.into_inner());
    let mut pids: Vec<u32> = sh.throttled.keys().copied().collect();
    pids.sort_unstable();
    let mut v = json!({
        "ok": true,
        "running": sh.running,
        "enabled": sh.enabled,
        "paused": sh.paused,
        "status": sh.status,
        "throttled_pids": pids,
        "whitelist_entries": sh.whitelist_entries,
        "blacklist_entries": sh.blacklist_entries,
    });
    if let Some(err) = &sh.error {
        v["error"] = json!(err);
    } else if !sh.running {
        v["error"] = json!("not_initialized");
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(status: ThrottleStatus) -> RuleEnv {
        RuleEnv {
            self_pid: 100,
            current_session: 1,
            foreground_pids: HashSet::from([300]),
            exempt_pids: HashSet::from([400]),
            pending_pid: None,
            status,
            whitelist: ProcessList::from_names(DEFAULT_WHITELIST),
            blacklist: ProcessList::parse("evil.exe\nbad*.exe\n"),
        }
    }

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    static TEST_SERIAL: Mutex<()> = Mutex::new(());

    fn new_worker_state() -> WorkerState {
        WorkerState {
            list_cache: None,
            last_lists: None,
            last_status: None,
            last_cfg: None,
            pending: None,
            last_housekeeping: Instant::now(),
        }
    }

    fn read_eco_mask(pid: u32) -> u32 {
        let q = OwnedHandle::new(unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid) }).expect("open query");
        let mut s = PROCESS_POWER_THROTTLING_STATE { Version: 1, ControlMask: 0, StateMask: 0 };
        let ok = unsafe {
            GetProcessInformation(
                q.0,
                ProcessPowerThrottling,
                &mut s as *mut _ as *mut _,
                std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            )
        };
        assert_ne!(ok, 0, "GetProcessInformation failed");
        s.StateMask
    }

    #[test]
    fn default_whitelist_and_status_matrix() {
        assert!(DEFAULT_WHITELIST.len() >= 27);
        let wl = ProcessList::from_names(DEFAULT_WHITELIST);
        assert!(wl.contains("dsh-cua-windows.exe"));
        assert!(wl.contains("EasyAntiCheat_EOS.exe"));
        assert!(wl.contains("vmmemWSL"));
        assert_eq!(decide_status(false, false, true, true), ThrottleStatus::Stopped);
        assert_eq!(decide_status(true, true, true, true), ThrottleStatus::Stopped);
        assert_eq!(decide_status(true, false, true, false), ThrottleStatus::BlacklistAndAllButWhitelist);
        assert_eq!(decide_status(true, false, false, true), ThrottleStatus::BlacklistAndAllButWhitelist);
        assert_eq!(decide_status(true, false, false, false), ThrottleStatus::OnlyBlacklist);
    }

    #[test]
    fn classify_background_ignores_foreground_while_classify_protects_it() {
        let e = env(ThrottleStatus::OnlyBlacklist);
        // pid 300 在 foreground_pids 里：完整 classify 返回 Protected，而 classify_background 返回 Throttle
        assert_eq!(classify(300, "bad1.exe", 1, &e), Verdict::Protected);
        assert_eq!(classify_background(300, "bad1.exe", 1, &e), Verdict::Throttle);
        // 硬保护进程（ctfmon.exe / taskmgr.exe / explorer.exe）即便在黑名单也永不节流
        let mut e2 = e.clone();
        e2.blacklist = ProcessList::parse("ctfmon.exe\ntaskmgr.exe\n");
        assert_eq!(classify_background(500, "ctfmon.exe", 1, &e2), Verdict::Protected);
        assert_eq!(classify_background(500, "taskmgr.exe", 1, &e2), Verdict::Protected);
    }

    /// 回归 P0 Bug #1 & #15：前台切回必须立即解除节流，切离前台必须当拍立即重节流，
    /// 且即便进程自行改过优先级，stop/restore 也必须清除 EcoQoS！
    #[test]
    fn foreground_switch_unthrottles_rethrottles_and_stop_always_clears_eco() {
        struct Guard {
            child: Option<ChildGuard>,
            tmp: PathBuf,
        }
        impl Drop for Guard {
            fn drop(&mut self) {
                restore_all_on_stop();
                self.child.take();
                let _ = std::fs::remove_dir_all(&self.tmp);
            }
        }

        let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("memreduct_energy_fg_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("energy_whitelist.txt"), "*.exe\n").unwrap();
        std::fs::write(tmp.join("energy_blacklist.txt"), "zzenergyfg.exe\n").unwrap();
        let sysroot = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("C:\\Windows"));
        let probe_exe = tmp.join("zzenergyfg.exe");
        std::fs::copy(sysroot.join("System32").join("ping.exe"), &probe_exe).unwrap();
        let mut guard = Guard { child: None, tmp: tmp.clone() };

        shutdown();
        let spawned = std::process::Command::new(&probe_exe)
            .args(["-n", "120", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .stdin(std::process::Stdio::null())
            .spawn()
            .expect("spawn probe");
        let cpid = spawned.id();
        guard.child = Some(ChildGuard(spawned));
        const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x4000;
        let hp = open_query_set(cpid).unwrap();
        assert_ne!(unsafe { SetPriorityClass(hp.0, BELOW_NORMAL_PRIORITY_CLASS) }, 0);

        let mut st = new_worker_state();
        let mut inputs = TickInputs {
            enable: true,
            paused: false,
            plugged_in: false,
            on_battery: false,
            lists_dir: tmp.clone(),
            foreground_override: Some(Some((999_991, "other.exe".into()))),
            exempt_override: Some(HashSet::new()),
        };

        // 1) 首拍：probe 在后台且命中黑名单 → 立即被节流
        tick_body(std::process::id(), &inputs, &mut st);
        assert_eq!(priority_class(&hp), Some(IDLE_PRIORITY_CLASS));
        assert_ne!(read_eco_mask(cpid) & PROCESS_POWER_THROTTLING_EXECUTION_SPEED, 0);

        // 2) 切到 probe 为前台：单拍立即解除节流并登记 pending（旧代码此处 100% 死代码！）
        inputs.foreground_override = Some(Some((cpid, "zzenergyfg.exe".into())));
        tick_body(std::process::id(), &inputs, &mut st);
        assert_eq!(read_eco_mask(cpid) & PROCESS_POWER_THROTTLING_EXECUTION_SPEED, 0, "切前台必须立即清除 EcoQoS");
        assert_eq!(priority_class(&hp), Some(BELOW_NORMAL_PRIORITY_CLASS), "切前台必须立即恢复原优先级");
        assert_eq!(st.pending.as_ref().map(|(p, _)| *p), Some(cpid), "前台可节流进程必须登记 pending");

        // 3) 切离 probe 到另一窗口：单拍立即重新节流（无需等 5 分钟 housekeeping！）
        inputs.foreground_override = Some(Some((999_992, "another.exe".into())));
        tick_body(std::process::id(), &inputs, &mut st);
        assert_eq!(priority_class(&hp), Some(IDLE_PRIORITY_CLASS), "切离前台必须当拍重新节流");
        assert_ne!(read_eco_mask(cpid) & PROCESS_POWER_THROTTLING_EXECUTION_SPEED, 0);

        // 4) 修复 P2-07 回归：被节流的后台进程转入 Busy/AiBusy（进入 exempt_pids）时，下一拍必须立刻解节流（无需等 300s）
        inputs.exempt_override = Some(HashSet::from([cpid]));
        tick_body(std::process::id(), &inputs, &mut st);
        assert_eq!(
            read_eco_mask(cpid) & PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            0,
            "后台节流进程转忙进入 exempt_pids 时应下一拍立即解节流"
        );
        assert_eq!(priority_class(&hp), Some(BELOW_NORMAL_PRIORITY_CLASS));
        // 离开 exempt 后重新节流，再测 stop 强制清 EcoQoS
        inputs.exempt_override = Some(HashSet::new());
        st.last_housekeeping = Instant::now() - HOUSEKEEPING_INTERVAL - Duration::from_secs(1);
        tick_body(std::process::id(), &inputs, &mut st);
        assert_ne!(read_eco_mask(cpid) & PROCESS_POWER_THROTTLING_EXECUTION_SPEED, 0);

        // 5) 模拟进程自己把优先级改回 NORMAL，随后暂停/停止：EcoQoS 仍必须被清除（修复 restore_all 反转）
        assert_ne!(unsafe { SetPriorityClass(hp.0, NORMAL_PRIORITY_CLASS) }, 0);
        inputs.paused = true;
        tick_body(std::process::id(), &inputs, &mut st);
        assert_eq!(
            read_eco_mask(cpid) & PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            0,
            "即使进程自行恢复了优先级，暂停/退出时仍必须清除 EcoQoS"
        );
        assert_eq!(priority_class(&hp), Some(NORMAL_PRIORITY_CLASS), "不覆写进程已自行调整的优先级");
    }

    #[test]
    fn list_file_loading_and_mtime_reload() {
        let dir = std::env::temp_dir().join(format!("memreduct_energy_list_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cache: Option<ListsSnapshot> = None;
        let s0 = load_lists(&mut cache, &dir, false);
        assert_eq!(s0.whitelist.len(), DEFAULT_WHITELIST.len());
        assert_eq!(s0.blacklist.len(), 0);

        std::fs::write(dir.join("energy_whitelist.txt"), "\u{feff}MyApp.EXE // comment\r\n*.helper\r\n").unwrap();
        std::fs::write(dir.join("energy_blacklist.txt"), "evil.exe\r\n").unwrap();
        let s1 = load_lists(&mut cache, &dir, false);
        assert!(s1.whitelist.contains("myapp.exe"));
        assert!(s1.whitelist.contains("x.helper"));
        assert!(s1.blacklist.contains("evil.exe"));

        std::fs::write(dir.join("energy_blacklist.txt"), "evil.exe\r\nbad?.exe\r\n").unwrap();
        let s2 = load_lists(&mut cache, &dir, false);
        assert!(s2.blacklist.contains("bad1.exe"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn worker_thread_readonly_lifecycle_safe() {
        let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        shutdown();
        assert_eq!(status()["running"], false);
        assert!(!is_active());
        init();
        init();
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(status()["running"], true);
        shutdown();
        assert_eq!(status()["running"], false);
    }
}
