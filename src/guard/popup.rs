//! 轻量桌面软件弹窗守护（纯 Win32 `SetWinEventHook` 事件驱动，零轮询、零 DLL 注入）。
//!
//! 设计原则：
//! - **默认关闭 + 默认「仅观察记录」**：绝不在用户不知情时乱关窗口；
//! - **零轮询开销**：关闭时阻塞在 Condvar（0 钩子 / 0 唤醒）；开启时由内核按 `EVENT_OBJECT_SHOW` 唤醒 `GetMessageW`；
//! - **硬保护防误杀**：系统外壳、输入法、UAC/文件框、DSH/AGY、AI 推理引擎、反作弊、代理工具与用户白名单永不触碰；
//! - **可逆优先**：默认动作 `Hide`（`SW_HIDE`），保留最近 100 条命中记录，支持一键「还原窗口并加白名单」；
//! - **现成规则导入 + 3 秒指针抓窗**：支持导入 MemTide JSON / 火绒导出 JSON / `exe|class|title` 文本，以及指针抓窗自动生成规则。

use std::collections::VecDeque;
#[cfg(not(test))]
use std::ffi::c_void;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Duration;
#[cfg(not(test))]
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(not(test))]
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Foundation::{HWND, POINT, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow,
};
#[cfg(not(test))]
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
#[cfg(not(test))]
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetMessageW, KillTimer, MSG, PM_NOREMOVE, PeekMessageW, PostMessageW, SW_HIDE, SetTimer,
    WM_APP, WM_CLOSE, WM_TIMER, WM_USER,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GA_ROOT, GetAncestor, GetClassNameW, GetCursorPos, GetWindowRect, GetWindowTextW,
    GetWindowThreadProcessId, IsWindow, IsWindowVisible, PostThreadMessageW, SW_SHOW,
    ShowWindowAsync, WM_QUIT, WindowFromPoint,
};

use crate::config;
use crate::proc_util::{
    glob_match, open_query_limited, query_image_name, query_process_times, unix_ms, unix_secs,
};

#[cfg(not(test))]
type HWinEventHook = *mut c_void;
#[cfg(not(test))]
const EVENT_OBJECT_SHOW: u32 = 0x8002;
#[cfg(not(test))]
const OBJID_WINDOW: i32 = 0;
#[cfg(not(test))]
const CHILDID_SELF: i32 = 0;
#[cfg(not(test))]
const WINEVENT_OUTOFCONTEXT: u32 = 0x0000;
#[cfg(not(test))]
const WINEVENT_SKIPOWNPROCESS: u32 = 0x0002;

#[cfg(not(test))]
#[link(name = "user32")]
unsafe extern "system" {
    fn SetWinEventHook(
        event_min: u32,
        event_max: u32,
        hmod_win_event_proc: *mut c_void,
        pfn_win_event_proc: unsafe extern "system" fn(
            HWinEventHook,
            u32,
            HWND,
            i32,
            i32,
            u32,
            u32,
        ),
        id_process: u32,
        id_thread: u32,
        dw_flags: u32,
    ) -> HWinEventHook;
    fn UnhookWinEvent(h_win_event_hook: HWinEventHook) -> i32;
}

/// 永不触碰的核心系统 / 安全 / 开发 / AI / 代理进程（防止任何导入规则造成误关）。
const POPUP_HARD_PROTECTED_EXES: &[&str] = &[
    "memtide.exe",
    "memreduct-rs.exe",
    "explorer.exe",
    "dwm.exe",
    "csrss.exe",
    "smss.exe",
    "winlogon.exe",
    "sihost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "searchapp.exe",
    "lockapp.exe",
    "taskmgr.exe",
    "consent.exe",
    "credentialuibroker.exe",
    "ctfmon.exe",
    "chsime.exe",
    "textinputhost.exe",
    "tabtip.exe",
    "applicationframehost.exe",
    "systemsettings.exe",
    "node.exe",
    "dsh-*.exe",
    "agy.exe",
    "agy-*.exe",
    "verge-mihomo.exe",
    "mihomo*.exe",
    "clash*.exe",
    "sing-box.exe",
    "radiance*.exe",
    "brilliance*.exe",
    "strata*.exe",
    "polystrata*.exe",
    "llama*.exe",
    "ollama*.exe",
    "sguard64.exe",
    "easyanticheat*.exe",
    "beservice*.exe",
    "vgc.exe",
    "obs64.exe",
    "sunshine.exe",
];

const POPUP_HARD_PROTECTED_CLASSES: &[&str] = &[
    "Shell_TrayWnd",
    "Shell_SecondaryTrayWnd",
    "Progman",
    "WorkerW",
    "Windows.UI.Core.CoreWindow",
    "ApplicationFrameWindow",
    "NotifyIconOverflowWindow",
    "TopLevelWindowForOverflowXamlIsland",
    "TaskListThumbnailWnd",
    "tooltips_class32",
    "IME",
    "MSCTFIME UI",
];

/// 全局弹窗守护运行模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PopupGuardMode {
    /// 仅记录命中并展示于列表，不关闭/隐藏窗口（默认最安全）。
    #[default]
    Observe,
    /// 按命中规则的动作执行隐藏或关闭（默认 `Hide`，可一键还原）。
    Block,
}

impl PopupGuardMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Observe => "仅观察记录",
            Self::Block => "自动拦截",
        }
    }
}

/// 单条弹窗规则的处置动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PopupAction {
    /// 温和隐藏（`SW_HIDE`，支持误杀后一键还原显示）。
    #[default]
    Hide,
    /// 发送 `WM_CLOSE` 请求优雅关闭。
    Close,
    /// 仅观察记录。
    Observe,
}

impl PopupAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::Hide => "隐藏(可还原)",
            Self::Close => "关闭(WM_CLOSE)",
            Self::Observe => "仅记录",
        }
    }
}

/// 单条桌面弹窗拦截规则。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PopupRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub builtin: bool,
    /// 进程名或通配（如 `wpsnotify.exe`、`*pop*.exe`），留空不限进程名。
    pub exe: String,
    /// 窗口类名或通配（如 `TXGuiFoundation`、`Chrome_WidgetWin_*`），留空不限。
    pub class_name: String,
    /// 窗口标题包含/通配（大小写不敏感），留空不限。
    pub title_pattern: String,
    /// 仅命中边角/小尺寸弹窗（防误伤同进程的主业务窗口）。
    pub corner_popup_only: bool,
    pub action: PopupAction,
}

impl Default for PopupRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            builtin: false,
            exe: String::new(),
            class_name: String::new(),
            title_pattern: String::new(),
            corner_popup_only: true,
            action: PopupAction::Hide,
        }
    }
}

impl PopupRule {
    pub fn is_empty_matcher(&self) -> bool {
        self.exe.trim().is_empty()
            && self.class_name.trim().is_empty()
            && self.title_pattern.trim().is_empty()
    }
}

/// 弹窗守护持久化拦截统计（跨重启保留累计与今日次数，支持一键清零）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PopupStats {
    /// 当日日期键（本地 UTC+8/UTC 天号 `unix_secs / 86400`，换天自动归零今日计数）。
    pub day_key: i64,
    pub today_hits: u64,
    pub today_blocked: u64,
    pub lifetime_hits: u64,
    pub lifetime_blocked: u64,
}

impl PopupStats {
    pub fn record_at(&mut self, day_key: i64, blocked: bool) {
        if self.day_key != day_key {
            self.day_key = day_key;
            self.today_hits = 0;
            self.today_blocked = 0;
        }
        self.today_hits = self.today_hits.saturating_add(1);
        self.lifetime_hits = self.lifetime_hits.saturating_add(1);
        if blocked {
            self.today_blocked = self.today_blocked.saturating_add(1);
            self.lifetime_blocked = self.lifetime_blocked.saturating_add(1);
        }
    }

    pub fn normalized_for_day(&self, day_key: i64) -> Self {
        let mut s = self.clone();
        if s.day_key != day_key {
            s.day_key = day_key;
            s.today_hits = 0;
            s.today_blocked = 0;
        }
        s
    }
}

/// 持久化到 `%APPDATA%\MemTide\popup_guard.json` 的桌面弹窗守护配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PopupGuardConfig {
    pub version: u32,
    pub enabled: bool,
    pub mode: PopupGuardMode,
    pub rules: Vec<PopupRule>,
    pub whitelist_exes: Vec<String>,
    pub whitelist_classes: Vec<String>,
    pub stats: PopupStats,
}

impl Default for PopupGuardConfig {
    fn default() -> Self {
        Self {
            version: 1,
            enabled: false,
            mode: PopupGuardMode::Observe,
            rules: default_popup_rules(),
            whitelist_exes: Vec::new(),
            whitelist_classes: Vec::new(),
            stats: PopupStats::default(),
        }
    }
}

/// 内建高置信国产桌面弹窗起始规则集（全部启用 `corner_popup_only` 或专用弹窗子进程，默认温和 `Hide`）。
pub fn default_popup_rules() -> Vec<PopupRule> {
    let entries: &[(&str, &str, &str, &str, &str, bool)] = &[
        ("builtin_wps_notify", "WPS 热点与推广弹窗", "wpsnotify.exe", "", "", true),
        ("builtin_wps_center", "WPS 办公助手推荐小窗", "wpscenter.exe", "", "", true),
        ("builtin_sogou_popup", "搜狗输入法资讯弹窗", "sgpopup.exe", "", "", true),
        ("builtin_sogou_news", "搜狗微门户/新闻弹窗", "sogounews*.exe", "", "", true),
        ("builtin_qq_mininews", "腾讯迷你资讯弹窗", "mininews*.exe", "", "", true),
        ("builtin_qq_news_pop", "腾讯新闻推送弹窗", "qqnews*.exe", "", "", true),
        ("builtin_thunder_pop", "迅雷推荐弹窗", "thunderpop*.exe", "", "", true),
        ("builtin_xl_pop", "迅雷迷你推送窗", "xlpop*.exe", "", "", true),
        ("builtin_2345_mini", "2345 迷你首页弹窗", "2345minipage*.exe", "", "", true),
        ("builtin_2345_pic_pop", "2345 看图王推广弹窗", "2345pic*pop*.exe", "", "", true),
        ("builtin_ludashi_pop", "鲁大师桌面推广弹窗", "ludashipop*.exe", "", "", true),
        ("builtin_flash_pop", "Flash 中心推广弹窗", "flashcenter*.exe", "", "", true),
        ("builtin_qiyi_pop", "爱奇艺后台推广弹窗", "qiyiservice*.exe", "", "", true),
        ("builtin_youku_pop", "优酷客户端推广弹窗", "youku*pop*.exe", "", "", true),
        ("builtin_kugou_pop", "酷狗音乐推广弹窗", "kugou*pop*.exe", "", "", true),
        ("builtin_baidupan_pop", "百度网盘推广弹窗", "baidunetdisk*pop*.exe", "", "", true),
    ];
    entries
        .iter()
        .map(|&(id, name, exe, cls, title, corner)| PopupRule {
            id: id.into(),
            name: name.into(),
            enabled: true,
            builtin: true,
            exe: exe.into(),
            class_name: cls.into(),
            title_pattern: title.into(),
            corner_popup_only: corner,
            action: PopupAction::Hide,
        })
        .collect()
}

impl PopupGuardConfig {
    pub fn ensure_builtin_rules(&mut self) {
        self.version = 1;
        for br in default_popup_rules() {
            if !self.rules.iter().any(|r| r.id == br.id) {
                self.rules.push(br);
            }
        }
    }
}

/// 窗口属性只读快照（用于纯函数规则匹配与 3 秒指针抓窗）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowSnapshot {
    pub hwnd_raw: isize,
    pub pid: u32,
    pub creation_time: u64,
    pub exe_name: String,
    pub class_name: String,
    pub title: String,
    pub width: i32,
    pub height: i32,
    pub work_width: i32,
    pub work_height: i32,
}

impl WindowSnapshot {
    /// 是否像小尺寸/边角弹窗（非全屏、非大尺寸主界面）。
    pub fn looks_like_corner_popup(&self) -> bool {
        if self.width <= 0 || self.height <= 0 {
            return false;
        }
        let within_box = self.width <= 680 && self.height <= 560;
        let not_main_ratio = if self.work_width > 0 && self.work_height > 0 {
            (self.width as f32 / self.work_width as f32) < 0.65
                && (self.height as f32 / self.work_height as f32) < 0.65
        } else {
            true
        };
        within_box && not_main_ratio
    }
}

/// 单条命中历史（供 UI 展示「最近记录」及一键还原/加白名单）。
#[derive(Debug, Clone)]
pub struct PopupHitEvent {
    pub id: u64,
    pub time_unix: i64,
    pub hwnd_raw: isize,
    pub pid: u32,
    pub creation_time: u64,
    pub exe_name: String,
    pub class_name: String,
    pub title: String,
    pub rule_name: String,
    pub action_taken: PopupAction,
    pub restored: bool,
}

/// 纯函数：判定窗口是否属于硬保护范围或用户白名单（命中则永不拦截）。
pub fn is_protected_window(win: &WindowSnapshot, cfg: &PopupGuardConfig, self_pid: u32) -> bool {
    if win.pid == 0 || win.pid == self_pid {
        return true;
    }
    let exe_lo = win.exe_name.trim().to_ascii_lowercase();
    let cls_lo = win.class_name.trim().to_ascii_lowercase();
    if exe_lo.is_empty() {
        return true;
    }
    if POPUP_HARD_PROTECTED_EXES
        .iter()
        .any(|pat| glob_match(pat, &exe_lo))
    {
        return true;
    }
    if POPUP_HARD_PROTECTED_CLASSES
        .iter()
        .any(|&c| cls_lo.eq_ignore_ascii_case(c))
    {
        return true;
    }
    if cfg
        .whitelist_exes
        .iter()
        .any(|w| !w.trim().is_empty() && glob_match(w.trim(), &exe_lo))
    {
        return true;
    }
    if cfg
        .whitelist_classes
        .iter()
        .any(|c| !c.trim().is_empty() && glob_match(c.trim(), &cls_lo))
    {
        return true;
    }
    false
}

/// 纯函数：按规则集匹配窗口，返回首个命中的启用规则（遵守硬保护、白名单与边角小窗防误杀守卫）。
pub fn match_popup_rule<'a>(
    win: &WindowSnapshot,
    cfg: &'a PopupGuardConfig,
    self_pid: u32,
) -> Option<&'a PopupRule> {
    if is_protected_window(win, cfg, self_pid) {
        return None;
    }
    let exe_lo = win.exe_name.trim().to_ascii_lowercase();
    let cls_lo = win.class_name.trim().to_ascii_lowercase();
    let title_lo = win.title.trim().to_lowercase();

    for rule in &cfg.rules {
        if !rule.enabled || rule.is_empty_matcher() {
            continue;
        }
        if rule.corner_popup_only && !win.looks_like_corner_popup() {
            continue;
        }
        let exe_pat = rule.exe.trim();
        if !exe_pat.is_empty() && !glob_match(exe_pat, &exe_lo) {
            continue;
        }
        let cls_pat = rule.class_name.trim();
        if !cls_pat.is_empty() && !glob_match(cls_pat, &cls_lo) {
            continue;
        }
        let title_pat = rule.title_pattern.trim();
        if !title_pat.is_empty() {
            let pat_lo = title_pat.to_lowercase();
            let matched = if pat_lo.contains('*') || pat_lo.contains('?') {
                glob_match(&pat_lo, &title_lo)
            } else {
                title_lo.contains(&pat_lo)
            };
            if !matched {
                continue;
            }
        }
        return Some(rule);
    }
    None
}

/// 外部弹窗规则导入器：
/// 自动识别 4 种常见格式：
/// 1) MemTide 原生 JSON（`{"rules":[...]}` 或 `[PopupRule, ...]`）；
/// 2) 火绒/社区弹窗 JSON 导出（`data` / `rules` 数组中含 `procname` / `process` / `wndclass` / `classname` / `title`）；
/// 3) 竖线分隔文本：`exe|class|title|name`（支持 `#` / `//` 注释）；
/// 4) 纯进程名文本：每行一个 `.exe`（自动加边角小窗防误杀守卫）。
pub fn import_popup_rules_text(text: &str) -> Result<Vec<PopupRule>, String> {
    let body = text.strip_prefix('\u{FEFF}').unwrap_or(text).trim();
    if body.is_empty() {
        return Err("规则内容为空".to_string());
    }

    if body.starts_with('{') || body.starts_with('[') {
        let v: Value = serde_json::from_str(body)
            .map_err(|e| format!("解析 JSON 弹窗规则失败：{e}"))?;
        let arr = if let Some(a) = v.as_array() {
            a.clone()
        } else if let Some(a) = v.get("rules").and_then(Value::as_array) {
            a.clone()
        } else if let Some(a) = v.get("data").and_then(Value::as_array) {
            a.clone()
        } else {
            return Err("JSON 中未找到 rules 或 data 数组".to_string());
        };
        let mut out = Vec::new();
        let ts = unix_ms();
        for (idx, item) in arr.iter().enumerate() {
            let pick_str = |keys: &[&str]| -> String {
                for &k in keys {
                    if let Some(s) = item.get(k).and_then(Value::as_str)
                        && !s.trim().is_empty()
                    {
                        return s.trim().to_string();
                    }
                }
                String::new()
            };
            let exe = pick_str(&["exe", "procname", "proc_name", "process", "image"]);
            let class_name = pick_str(&["class_name", "wndclass", "classname", "class"]);
            let title_pattern = pick_str(&["title_pattern", "title", "wndtitle", "caption"]);
            if exe.is_empty() && class_name.is_empty() && title_pattern.is_empty() {
                continue;
            }
            let name = {
                let n = pick_str(&["name", "remark", "desc", "description"]);
                if n.is_empty() {
                    if !exe.is_empty() {
                        format!("导入规则 · {exe}")
                    } else {
                        format!("导入规则 · {class_name}")
                    }
                } else {
                    n
                }
            };
            let corner_popup_only = item
                .get("corner_popup_only")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let action = match pick_str(&["action"]).to_ascii_lowercase().as_str() {
                "close" => PopupAction::Close,
                "observe" => PopupAction::Observe,
                _ => PopupAction::Hide,
            };
            out.push(PopupRule {
                id: format!("imp_{ts}_{idx}"),
                name,
                enabled: item.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                builtin: false,
                exe,
                class_name,
                title_pattern,
                corner_popup_only,
                action,
            });
        }
        if out.is_empty() {
            return Err("JSON 数组中未识别到有效弹窗规则条目".to_string());
        }
        return Ok(out);
    }

    // 纯文本格式：`exe|class|title|name` 或单行 `xxx.exe`
    let mut out = Vec::new();
    let ts = unix_ms();
    for (idx, raw) in body.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") || line.starts_with('!') {
            continue;
        }
        if line.contains('|') {
            let parts: Vec<&str> = line.split('|').map(str::trim).collect();
            let exe = parts.first().copied().unwrap_or("").to_string();
            let class_name = parts.get(1).copied().unwrap_or("").to_string();
            let title_pattern = parts.get(2).copied().unwrap_or("").to_string();
            let name = parts
                .get(3)
                .copied()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    if !exe.is_empty() {
                        format!("导入 · {exe}")
                    } else {
                        format!("导入 · {class_name}")
                    }
                });
            let rule = PopupRule {
                id: format!("imp_{ts}_{idx}"),
                name,
                enabled: true,
                builtin: false,
                exe,
                class_name,
                title_pattern,
                corner_popup_only: true,
                action: PopupAction::Hide,
            };
            if !rule.is_empty_matcher() {
                out.push(rule);
            }
        } else if line.to_ascii_lowercase().ends_with(".exe") && !line.contains(' ') {
            out.push(PopupRule {
                id: format!("imp_{ts}_{idx}"),
                name: format!("导入 · {line}"),
                enabled: true,
                builtin: false,
                exe: line.to_string(),
                class_name: String::new(),
                title_pattern: String::new(),
                corner_popup_only: true,
                action: PopupAction::Hide,
            });
        }
    }
    if out.is_empty() {
        return Err("未解析到有效规则（支持 JSON / 火绒导出 / exe|class|title / 每行一个 .exe）".to_string());
    }
    Ok(out)
}

// ── 持久化与共享运行态 ────────────────────────────────────────────────────

pub fn popup_config_path() -> Option<PathBuf> {
    config::ini_path()
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|d| d.join("popup_guard.json"))
}

static POPUP_CFG: OnceLock<Mutex<PopupGuardConfig>> = OnceLock::new();
static PERSIST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static POPUP_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static RECENT_HITS: OnceLock<Mutex<VecDeque<PopupHitEvent>>> = OnceLock::new();
#[cfg(not(test))]
static NEXT_EVENT_ID: AtomicU64 = AtomicU64::new(1);
static TOTAL_HITS: AtomicU64 = AtomicU64::new(0);
static TOTAL_BLOCKED: AtomicU64 = AtomicU64::new(0);
static STATS_DIRTY: AtomicBool = AtomicBool::new(false);
static STATS_NOTIFY_PENDING: AtomicBool = AtomicBool::new(false);
#[cfg(not(test))]
static FLUSH_FAIL_STREAK: AtomicU32 = AtomicU32::new(0);
#[cfg(not(test))]
static LAST_FLUSH_ERROR: OnceLock<Mutex<Option<String>>> = OnceLock::new();

static HOOK_THREAD_ID: AtomicU32 = AtomicU32::new(0);
static HOOK_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(not(test))]
static LAST_HOOK_ERROR: OnceLock<Mutex<Option<String>>> = OnceLock::new();
#[cfg(not(test))]
static WORKER_STARTED: OnceLock<()> = OnceLock::new();
static WORKER_GATE: OnceLock<(Mutex<WorkerSignal>, Condvar)> = OnceLock::new();

/// `SetWinEventHook` 失败后重试前的退避时长（避免无退避 100% CPU 自旋）。
const HOOK_RETRY_BACKOFF: Duration = Duration::from_secs(5);
/// 命中弹窗事件后的统计异步落盘合并窗口（毫秒）。
const STATS_FLUSH_INTERVAL_MS: u32 = 2_000;
/// 统计异步落盘连续失败时的基础/最大退避时长（毫秒）。
const STATS_FLUSH_FAIL_BASE_MS: u32 = 5_000;
const STATS_FLUSH_FAIL_MAX_MS: u32 = 30_000;
/// 通知 `popup-guard` 消息循环安排统计异步落盘的私有线程消息。
#[cfg(not(test))]
const WM_APP_FLUSH_STATS: u32 = WM_APP + 1;

/// 统计异步落盘的重试延迟：正常 2s 合并；连续失败后指数退避 5s → 10s → 20s → 30s（封顶）。
fn stats_flush_delay_ms(fail_streak: u32) -> u32 {
    if fail_streak == 0 {
        STATS_FLUSH_INTERVAL_MS
    } else {
        let shift = (fail_streak - 1).min(4);
        STATS_FLUSH_FAIL_BASE_MS
            .saturating_mul(1u32 << shift)
            .min(STATS_FLUSH_FAIL_MAX_MS)
    }
}

/// 连续写盘失败时仅在错误文本变化或固定节点记录 ERROR 日志，避免刷屏。
fn should_log_flush_error(prev_err: Option<&str>, new_err: &str, fail_streak: u32) -> bool {
    if prev_err != Some(new_err) {
        return true;
    }
    matches!(fail_streak, 1 | 6 | 12) || (fail_streak > 12 && fail_streak.is_multiple_of(12))
}

/// 标记统计 dirty 并仅在投递成功时保持 `notify_pending`；失败或 `tid == 0` 立即复位以便重试。
fn request_stats_flush(
    dirty: &AtomicBool,
    notify_pending: &AtomicBool,
    hook_tid: &AtomicU32,
    post_msg: impl FnOnce(u32) -> bool,
    wake_idle: impl FnOnce(),
) -> bool {
    dirty.store(true, Ordering::SeqCst);
    if notify_pending.swap(true, Ordering::SeqCst) {
        return true;
    }
    let tid = hook_tid.load(Ordering::SeqCst);
    if tid != 0 {
        if post_msg(tid) {
            true
        } else {
            notify_pending.store(false, Ordering::SeqCst);
            false
        }
    } else {
        notify_pending.store(false, Ordering::SeqCst);
        wake_idle();
        false
    }
}

#[derive(Default)]
struct WorkerSignal {
    stop: bool,
    config_gen: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HookRetryDecision {
    Stop,
    GoIdle,
    RetryNow,
    RetryAfter(Duration),
}

fn decide_after_hook_failure(stop: bool, enabled: bool, config_changed: bool) -> HookRetryDecision {
    if stop {
        HookRetryDecision::Stop
    } else if !enabled {
        HookRetryDecision::GoIdle
    } else if config_changed {
        HookRetryDecision::RetryNow
    } else {
        HookRetryDecision::RetryAfter(HOOK_RETRY_BACKOFF)
    }
}

fn persist_lock() -> &'static Mutex<()> {
    PERSIST_LOCK.get_or_init(|| Mutex::new(()))
}

fn merge_newer_stats(target: &mut PopupStats, latest: &PopupStats) {
    if latest.lifetime_hits > target.lifetime_hits
        || latest.lifetime_blocked > target.lifetime_blocked
    {
        *target = latest.clone();
    }
}

fn next_popup_tmp_path(path: &Path) -> PathBuf {
    let seq = POPUP_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    path.with_file_name(format!(
        "popup_guard.{}.{}.{}.tmp",
        std::process::id(),
        unix_ms(),
        seq
    ))
}

#[cfg(not(test))]
fn record_hook_error(msg: &str) {
    let cell = LAST_HOOK_ERROR.get_or_init(|| Mutex::new(None));
    let mut g = cell.lock().unwrap_or_else(|e| e.into_inner());
    if g.as_deref() != Some(msg) {
        crate::log::error(msg);
        *g = Some(msg.to_string());
    }
}

#[cfg(not(test))]
fn clear_last_hook_error() {
    if let Some(cell) = LAST_HOOK_ERROR.get() {
        *cell.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

fn cfg_cell() -> &'static Mutex<PopupGuardConfig> {
    POPUP_CFG.get_or_init(|| {
        let mut loaded = popup_config_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str::<PopupGuardConfig>(&s).ok())
            .unwrap_or_default();
        loaded.ensure_builtin_rules();
        Mutex::new(loaded)
    })
}

fn hits_cell() -> &'static Mutex<VecDeque<PopupHitEvent>> {
    RECENT_HITS.get_or_init(|| Mutex::new(VecDeque::with_capacity(100)))
}

fn gate_pair() -> &'static (Mutex<WorkerSignal>, Condvar) {
    WORKER_GATE.get_or_init(|| (Mutex::new(WorkerSignal::default()), Condvar::new()))
}

pub fn load_config() -> PopupGuardConfig {
    cfg_cell().lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn current_day_key() -> i64 {
    // 按东八区/本地偏移粗略切分自然日（+8h 偏移避免国内上午 0:00-8:00 跨日错位）
    unix_secs().saturating_add(8 * 3600) / 86_400
}

pub fn save_config(cfg: &PopupGuardConfig) -> Result<(), String> {
    let _persist = persist_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut clean = cfg.clone();
    clean.ensure_builtin_rules();
    // 保留后台运行期间已经增长的最新统计计数，避免保存表单把刚记录的拦截数覆盖回旧值
    {
        let existing = cfg_cell().lock().unwrap_or_else(|e| e.into_inner());
        merge_newer_stats(&mut clean.stats, &existing.stats);
    }
    let Some(path) = popup_config_path() else {
        return Err("无法解析配置目录".to_string());
    };
    save_config_to_path(&path, &clean)?;
    {
        // 写盘期间回调线程可能仍在内存里推进 stats，提交前再次合并防回退；
        // STATS_DIRTY 会保持为 true，由后台线程随后把合并后的新配置+统计落盘。
        let mut existing = cfg_cell().lock().unwrap_or_else(|e| e.into_inner());
        merge_newer_stats(&mut clean.stats, &existing.stats);
        *existing = clean;
    }
    drop(_persist);
    notify_worker_config_changed();
    Ok(())
}

/// 一键清零本次、今日与累计拦截统计并持久化。
pub fn reset_stats() -> Result<(), String> {
    let _persist = persist_lock().lock().unwrap_or_else(|e| e.into_inner());
    TOTAL_HITS.store(0, Ordering::Relaxed);
    TOTAL_BLOCKED.store(0, Ordering::Relaxed);
    let updated = {
        let mut g = cfg_cell().lock().unwrap_or_else(|e| e.into_inner());
        g.stats = PopupStats {
            day_key: current_day_key(),
            ..PopupStats::default()
        };
        STATS_DIRTY.store(false, Ordering::SeqCst);
        g.clone()
    };
    if let Some(path) = popup_config_path() {
        save_config_to_path(&path, &updated)?;
    }
    Ok(())
}

pub fn save_config_to_path(path: &Path, cfg: &PopupGuardConfig) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败：{e}"))?;
    }
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("序列化弹窗守护配置失败：{e}"))?;
    let tmp = next_popup_tmp_path(path);
    {
        // 仅清理本次 create_new 独占创建的临时文件，杜绝同名撞车或误删既有文件
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("写入临时配置失败：{e}"))?;
        if let Err(e) = f.write_all(json.as_bytes()).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("写入临时配置失败：{e}"));
        }
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("原子保存弹窗守护配置失败：{e}"));
    }
    Ok(())
}

#[cfg(not(test))]
fn flush_dirty_stats() {
    if !STATS_DIRTY.load(Ordering::Acquire) {
        return;
    }
    let _persist = persist_lock().lock().unwrap_or_else(|e| e.into_inner());
    if !STATS_DIRTY.swap(false, Ordering::AcqRel) {
        return;
    }
    let snapshot = cfg_cell().lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(path) = popup_config_path() {
        match save_config_to_path(&path, &snapshot) {
            Ok(()) => {
                FLUSH_FAIL_STREAK.store(0, Ordering::Release);
                if let Some(cell) = LAST_FLUSH_ERROR.get() {
                    *cell.lock().unwrap_or_else(|e| e.into_inner()) = None;
                }
            }
            Err(e) => {
                STATS_DIRTY.store(true, Ordering::Release);
                let streak = FLUSH_FAIL_STREAK
                    .fetch_add(1, Ordering::AcqRel)
                    .saturating_add(1);
                let cell = LAST_FLUSH_ERROR.get_or_init(|| Mutex::new(None));
                let mut prev = cell.lock().unwrap_or_else(|e| e.into_inner());
                if should_log_flush_error(prev.as_deref(), &e, streak) {
                    let delay_s = stats_flush_delay_ms(streak) / 1000;
                    crate::log::error(&format!(
                        "弹窗守护异步保存统计失败（连续第 {streak} 次，将在 {delay_s}s 后重试）：{e}"
                    ));
                    *prev = Some(e);
                }
            }
        }
    }
}

pub fn recent_hits() -> Vec<PopupHitEvent> {
    hits_cell()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect()
}

/// 返回 `(hook_active, session_hits, session_blocked, persisted_stats)`。
pub fn stats_snapshot() -> (bool, u64, u64, PopupStats) {
    let persisted = cfg_cell()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .stats
        .normalized_for_day(current_day_key());
    (
        HOOK_ACTIVE.load(Ordering::Relaxed),
        TOTAL_HITS.load(Ordering::Relaxed),
        TOTAL_BLOCKED.load(Ordering::Relaxed),
        persisted,
    )
}

#[cfg(not(test))]
fn push_hit_event(ev: PopupHitEvent) {
    let is_blocked = ev.action_taken != PopupAction::Observe;
    TOTAL_HITS.fetch_add(1, Ordering::Relaxed);
    if is_blocked {
        TOTAL_BLOCKED.fetch_add(1, Ordering::Relaxed);
    }
    {
        let mut g = cfg_cell().lock().unwrap_or_else(|e| e.into_inner());
        g.stats.record_at(current_day_key(), is_blocked);
    }
    {
        let mut q = hits_cell().lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= 100 {
            q.pop_back();
        }
        q.push_front(ev);
    }
    // 回调线程只置 dirty 并投递线程消息，绝不同步 sync_all() 阻塞系统钩子；
    // PostThreadMessageW 返回 0 或 tid==0 时清回待通知标记以便后续重试，杜绝永久失活。
    let _ = request_stats_flush(
        &STATS_DIRTY,
        &STATS_NOTIFY_PENDING,
        &HOOK_THREAD_ID,
        |tid| {
            // SAFETY: 通知 popup-guard 消息循环启动合并定时器异步落盘。
            unsafe { PostThreadMessageW(tid, WM_APP_FLUSH_STATS, 0, 0) != 0 }
        },
        || {
            let (_, cv) = gate_pair();
            cv.notify_all();
        },
    );
}

// ── Win32 窗口探针、事件钩子与误杀还原 ────────────────────────────────────

/// 只读采集指定顶层 HWND 的进程名、类名、标题与几何尺寸。
pub fn inspect_hwnd(hwnd: HWND) -> Option<WindowSnapshot> {
    if hwnd.is_null() {
        return None;
    }
    // SAFETY: 全部为只读 Win32 窗口查询 API。
    unsafe {
        if IsWindow(hwnd) == 0 || IsWindowVisible(hwnd) == 0 {
            return None;
        }
        let root = GetAncestor(hwnd, GA_ROOT);
        if root.is_null() || root != hwnd {
            return None;
        }
        let mut pid: u32 = 0;
        let tid = GetWindowThreadProcessId(hwnd, &mut pid);
        if tid == 0 || pid == 0 {
            return None;
        }
        let (exe_name, creation_time) = {
            let h = open_query_limited(pid)?;
            let name = query_image_name(h.0);
            let ct = query_process_times(h.0).map(|t| t.creation_100ns).unwrap_or(0);
            (name, ct)
        };
        if exe_name.is_empty() {
            return None;
        }

        let mut cls_buf = [0u16; 256];
        let cls_len = GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32).max(0) as usize;
        let class_name = String::from_utf16_lossy(&cls_buf[..cls_len.min(cls_buf.len())]);

        let mut title_buf = [0u16; 512];
        let title_len =
            GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32).max(0) as usize;
        let title = String::from_utf16_lossy(&title_buf[..title_len.min(title_buf.len())]);

        let mut rc: RECT = std::mem::zeroed();
        if GetWindowRect(hwnd, &mut rc) == 0 {
            return None;
        }
        let width = rc.right - rc.left;
        let height = rc.bottom - rc.top;
        if width < 32 || height < 24 {
            return None;
        }

        let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        let mut mi: MONITORINFO = std::mem::zeroed();
        mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        let (work_width, work_height) = if !hmon.is_null() && GetMonitorInfoW(hmon, &mut mi) != 0 {
            (mi.rcWork.right - mi.rcWork.left, mi.rcWork.bottom - mi.rcWork.top)
        } else {
            (1920, 1040)
        };

        Some(WindowSnapshot {
            hwnd_raw: hwnd as isize,
            pid,
            creation_time,
            exe_name,
            class_name,
            title,
            width,
            height,
            work_width,
            work_height,
        })
    }
}

/// 捕获当前鼠标指针正下方的顶层窗口（用于 UI「3 秒指针抓窗建规」）。
pub fn capture_window_under_cursor() -> Result<WindowSnapshot, String> {
    let mut pt = POINT { x: 0, y: 0 };
    // SAFETY: 只读查询鼠标位置与顶层窗口句柄。
    let root = unsafe {
        if GetCursorPos(&mut pt) == 0 {
            return Err("无法读取当前鼠标坐标".to_string());
        }
        let w = WindowFromPoint(pt);
        if w.is_null() {
            return Err("当前指针下方未检测到窗口".to_string());
        }
        GetAncestor(w, GA_ROOT)
    };
    let snap = inspect_hwnd(root).ok_or_else(|| "无法读取目标窗口信息（可能是受保护或不可见窗口）".to_string())?;
    if snap.pid == std::process::id() {
        return Err("鼠标停留在 MemTide 自身窗口上，请移动到目标广告弹窗上方后再捕获。".to_string());
    }
    Ok(snap)
}

/// 一键还原被隐藏的窗口并将其进程加入白名单（验证 PID + creation_time 防复用误操作）。
pub fn restore_and_whitelist_event(event_id: u64) -> Result<String, String> {
    let ev = {
        let q = hits_cell().lock().unwrap_or_else(|e| e.into_inner());
        let Some(slot) = q.iter().find(|e| e.id == event_id) else {
            return Err("未找到对应的拦截记录".to_string());
        };
        slot.clone()
    };

    // 若窗口仍存在且 PID 与 creation_time 仍一致，执行异步恢复显示
    let hwnd = ev.hwnd_raw as HWND;
    let mut restored_window = false;
    if !hwnd.is_null() {
        // SAFETY: 先验 IsWindow + PID + creation_time 均匹配后再调用 ShowWindowAsync。
        unsafe {
            if IsWindow(hwnd) != 0 {
                let mut cur_pid: u32 = 0;
                GetWindowThreadProcessId(hwnd, &mut cur_pid);
                if cur_pid == ev.pid {
                    let ct_ok = ev.creation_time == 0
                        || open_query_limited(cur_pid)
                            .and_then(|h| query_process_times(h.0))
                            .is_some_and(|t| t.creation_100ns == ev.creation_time);
                    if ct_ok {
                        let _ = ShowWindowAsync(hwnd, SW_SHOW);
                        restored_window = true;
                    }
                }
            }
        }
    }

    let mut cfg = load_config();
    let exe_lo = ev.exe_name.trim().to_ascii_lowercase();
    if !exe_lo.is_empty()
        && !cfg
            .whitelist_exes
            .iter()
            .any(|w| w.eq_ignore_ascii_case(&exe_lo))
    {
        cfg.whitelist_exes.push(exe_lo.clone());
        save_config(&cfg)?;
    }

    // 仅在白名单持久化成功后才将内存记录标记为已还原，保存失败时允许用户重试
    {
        let mut q = hits_cell().lock().unwrap_or_else(|e| e.into_inner());
        mark_event_restored(&mut q, event_id);
    }

    Ok(if restored_window {
        format!("已还原 {} 窗口并加入白名单", ev.exe_name)
    } else {
        format!("已将 {} 加入白名单（原窗口已关闭或退出）", ev.exe_name)
    })
}

fn mark_event_restored(q: &mut VecDeque<PopupHitEvent>, event_id: u64) -> bool {
    if let Some(slot) = q.iter_mut().find(|e| e.id == event_id) {
        slot.restored = true;
        true
    } else {
        false
    }
}

#[cfg(not(test))]
unsafe extern "system" fn win_event_proc(
    _hook: HWinEventHook,
    event: u32,
    hwnd: HWND,
    id_object: i32,
    id_child: i32,
    _event_thread: u32,
    _event_time: u32,
) {
    if event != EVENT_OBJECT_SHOW || id_object != OBJID_WINDOW || id_child != CHILDID_SELF {
        return;
    }
    let Some(win) = inspect_hwnd(hwnd) else {
        return;
    };
    let cfg = load_config();
    if !cfg.enabled {
        return;
    }
    let Some(rule) = match_popup_rule(&win, &cfg, std::process::id()) else {
        return;
    };

    let effective_action = match cfg.mode {
        PopupGuardMode::Observe => PopupAction::Observe,
        PopupGuardMode::Block => rule.action,
    };

    match effective_action {
        PopupAction::Observe => {}
        PopupAction::Hide => {
            // SAFETY: 目标 hwnd 刚通过 inspect_hwnd 与硬保护/白名单校验。
            unsafe {
                let _ = ShowWindowAsync(hwnd, SW_HIDE);
            }
        }
        PopupAction::Close => {
            // SAFETY: 异步投递 WM_CLOSE，绝不阻塞事件循环。
            unsafe {
                let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
    }

    push_hit_event(PopupHitEvent {
        id: NEXT_EVENT_ID.fetch_add(1, Ordering::Relaxed),
        time_unix: unix_secs(),
        hwnd_raw: win.hwnd_raw,
        pid: win.pid,
        creation_time: win.creation_time,
        exe_name: win.exe_name,
        class_name: win.class_name,
        title: win.title,
        rule_name: rule.name.clone(),
        action_taken: effective_action,
        restored: false,
    });
}

/// 启动后台弹窗守护线程（未启用时阻塞在 Condvar 零钩子零唤醒；启用时挂载 WinEventHook）。
pub fn init() {
    #[cfg(not(test))]
    {
        if WORKER_STARTED.set(()).is_err() {
            return;
        }
        let _ = std::thread::Builder::new()
            .name("popup-guard".to_string())
            .spawn(worker_loop);
    }
}

pub fn notify_worker_config_changed() {
    let enabled = load_config().enabled;
    let tid = HOOK_THREAD_ID.load(Ordering::SeqCst);
    if !enabled && tid != 0 {
        // SAFETY: 向自身 popup-guard 线程发 WM_QUIT 解除钩子并退回 Condvar 休眠。
        unsafe {
            let _ = PostThreadMessageW(tid, WM_QUIT, 0, 0);
        }
    }
    let (lock, cv) = gate_pair();
    {
        let mut sig = lock.lock().unwrap_or_else(|e| e.into_inner());
        sig.config_gen = sig.config_gen.wrapping_add(1);
    }
    cv.notify_all();
}

pub fn shutdown() {
    let (lock, cv) = gate_pair();
    lock.lock().unwrap_or_else(|e| e.into_inner()).stop = true;
    let tid = HOOK_THREAD_ID.load(Ordering::SeqCst);
    if tid != 0 {
        // SAFETY: 通知 popup-guard 线程退出消息循环。
        unsafe {
            let _ = PostThreadMessageW(tid, WM_QUIT, 0, 0);
        }
    }
    cv.notify_all();
}

#[cfg(not(test))]
fn wait_after_hook_failure() {
    let (lock, cv) = gate_pair();
    let mut sig = lock.lock().unwrap_or_else(|e| e.into_inner());
    let observed_gen = sig.config_gen;
    let deadline = Instant::now() + HOOK_RETRY_BACKOFF;
    loop {
        match decide_after_hook_failure(
            sig.stop,
            load_config().enabled,
            sig.config_gen != observed_gen,
        ) {
            HookRetryDecision::Stop | HookRetryDecision::GoIdle | HookRetryDecision::RetryNow => {
                break;
            }
            HookRetryDecision::RetryAfter(_) => {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                if rem.is_zero() {
                    break;
                }
                let (next, _) = cv.wait_timeout(sig, rem).unwrap_or_else(|e| e.into_inner());
                sig = next;
            }
        }
    }
}

#[cfg(not(test))]
fn worker_loop() {
    let (lock, cv) = gate_pair();
    loop {
        if STATS_DIRTY.load(Ordering::Acquire) {
            flush_dirty_stats();
        }
        {
            let mut sig = lock.lock().unwrap_or_else(|e| e.into_inner());
            while !sig.stop && !load_config().enabled {
                sig = cv.wait(sig).unwrap_or_else(|e| e.into_inner());
            }
            if sig.stop {
                drop(sig);
                flush_dirty_stats();
                break;
            }
        }

        let hook_failed;
        // SAFETY: 当前线程专属 WinEventHook 与 GetMessageW 消息循环。
        unsafe {
            let tid = GetCurrentThreadId();
            // 先强制建立本线程 Win32 消息队列再公开 HOOK_THREAD_ID，避免早期 PostThreadMessageW 丢消息
            let mut init_msg: MSG = std::mem::zeroed();
            let _ = PeekMessageW(&mut init_msg, std::ptr::null_mut(), WM_USER, WM_USER, PM_NOREMOVE);
            HOOK_THREAD_ID.store(tid, Ordering::SeqCst);
            let hook = SetWinEventHook(
                EVENT_OBJECT_SHOW,
                EVENT_OBJECT_SHOW,
                std::ptr::null_mut(),
                win_event_proc,
                0,
                0,
                WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
            );
            if !hook.is_null() {
                hook_failed = false;
                clear_last_hook_error();
                HOOK_ACTIVE.store(true, Ordering::SeqCst);
                let mut msg: MSG = std::mem::zeroed();
                let mut flush_timer: usize = 0;
                // 若在 HOOK_THREAD_ID 发布前（tid == 0）已有待落盘统计，进入消息循环前先补挂定时器
                if STATS_DIRTY.load(Ordering::SeqCst) {
                    let delay_ms = stats_flush_delay_ms(FLUSH_FAIL_STREAK.load(Ordering::Acquire));
                    flush_timer = SetTimer(std::ptr::null_mut(), 0, delay_ms, None);
                    if flush_timer == 0 {
                        flush_dirty_stats();
                    }
                }
                while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                    if msg.message == WM_APP_FLUSH_STATS {
                        STATS_NOTIFY_PENDING.store(false, Ordering::SeqCst);
                        if flush_timer == 0 && STATS_DIRTY.load(Ordering::Acquire) {
                            let delay_ms =
                                stats_flush_delay_ms(FLUSH_FAIL_STREAK.load(Ordering::Acquire));
                            flush_timer = SetTimer(std::ptr::null_mut(), 0, delay_ms, None);
                            if flush_timer == 0 {
                                flush_dirty_stats();
                            }
                        }
                    } else if msg.message == WM_TIMER
                        && flush_timer != 0
                        && msg.wParam == flush_timer
                    {
                        let _ = KillTimer(std::ptr::null_mut(), flush_timer);
                        flush_timer = 0;
                        STATS_NOTIFY_PENDING.store(false, Ordering::SeqCst);
                        flush_dirty_stats();
                        if STATS_DIRTY.load(Ordering::Acquire) {
                            let delay_ms =
                                stats_flush_delay_ms(FLUSH_FAIL_STREAK.load(Ordering::Acquire));
                            flush_timer = SetTimer(std::ptr::null_mut(), 0, delay_ms, None);
                        }
                    }
                    if !load_config().enabled {
                        break;
                    }
                }
                if flush_timer != 0 {
                    let _ = KillTimer(std::ptr::null_mut(), flush_timer);
                }
                let _ = UnhookWinEvent(hook);
                HOOK_ACTIVE.store(false, Ordering::SeqCst);
                HOOK_THREAD_ID.store(0, Ordering::SeqCst);
                STATS_NOTIFY_PENDING.store(false, Ordering::SeqCst);
                flush_dirty_stats();
            } else {
                hook_failed = true;
                let last_error = GetLastError();
                HOOK_THREAD_ID.store(0, Ordering::SeqCst);
                STATS_NOTIFY_PENDING.store(false, Ordering::SeqCst);
                let msg = format!(
                    "SetWinEventHook 挂载失败 (返回 NULL, last_error={last_error})，将在 {}s 后重试",
                    HOOK_RETRY_BACKOFF.as_secs()
                );
                record_hook_error(&msg);
            }
        }

        if lock.lock().unwrap_or_else(|e| e.into_inner()).stop {
            flush_dirty_stats();
            break;
        }
        if hook_failed {
            flush_dirty_stats();
            wait_after_hook_failure();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_win(exe: &str, class: &str, title: &str, w: i32, h: i32) -> WindowSnapshot {
        WindowSnapshot {
            hwnd_raw: 0x1234,
            pid: 5555,
            creation_time: 99999,
            exe_name: exe.into(),
            class_name: class.into(),
            title: title.into(),
            width: w,
            height: h,
            work_width: 1920,
            work_height: 1040,
        }
    }

    #[test]
    fn popup_matcher_respects_hard_protect_whitelist_and_corner_guard() {
        let mut cfg = PopupGuardConfig::default();

        // 1) 内建高置信边角弹窗命中
        let wps_pop = sample_win("wpsnotify.exe", "Qt5QWindow", "WPS 热点资讯", 360, 260);
        assert!(match_popup_rule(&wps_pop, &cfg, 1000).is_some());

        // 2) 同进程全尺寸主窗口（1400x900）因 corner_popup_only=true 绝不误杀
        let wps_main = sample_win("wpsnotify.exe", "Qt5QWindow", "WPS 主窗口", 1400, 900);
        assert!(match_popup_rule(&wps_main, &cfg, 1000).is_none());

        // 3) 加入用户白名单后立即放行
        cfg.whitelist_exes.push("wpsnotify.exe".into());
        assert!(match_popup_rule(&wps_pop, &cfg, 1000).is_none());

        // 4) 即使恶意自定义规则试图拦截 explorer.exe / radiance.exe / node.exe 也必须被硬保护阻断
        cfg.rules.push(PopupRule {
            id: "bad_rule".into(),
            name: "too broad".into(),
            enabled: true,
            builtin: false,
            exe: "*.exe".into(),
            class_name: String::new(),
            title_pattern: String::new(),
            corner_popup_only: false,
            action: PopupAction::Close,
        });
        assert!(match_popup_rule(&sample_win("explorer.exe", "CabinetWClass", "桌面", 300, 200), &cfg, 1000).is_none());
        assert!(match_popup_rule(&sample_win("radiance.exe", "Win", "AI", 300, 200), &cfg, 1000).is_none());
        assert!(match_popup_rule(&sample_win("node.exe", "Win", "DSH", 300, 200), &cfg, 1000).is_none());
        assert!(match_popup_rule(&sample_win("verge-mihomo.exe", "Win", "Proxy", 300, 200), &cfg, 1000).is_none());
        // 自身 PID 也绝不命中
        let mut own = sample_win("random.exe", "Win", "Ad", 300, 200);
        own.pid = 1000;
        assert!(match_popup_rule(&own, &cfg, 1000).is_none());
    }

    #[test]
    fn importer_parses_huorong_json_native_json_pipe_and_exe_list() {
        // 1) 火绒风格 JSON
        let huorong = r#"{"data":[{"procname":"fooPop.exe","wndclass":"AdClass","title":"今日热点","remark":"火绒导入"}]}"#;
        let r1 = import_popup_rules_text(huorong).unwrap();
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].exe, "fooPop.exe");
        assert_eq!(r1[0].class_name, "AdClass");
        assert_eq!(r1[0].title_pattern, "今日热点");
        assert_eq!(r1[0].name, "火绒导入");

        // 2) 竖线文本 + 注释
        let pipe = "# comment\nmyad.exe | MyAdWnd | 促销 | 自定义促销窗\nplainpop.exe\n";
        let r2 = import_popup_rules_text(pipe).unwrap();
        assert_eq!(r2.len(), 2);
        assert_eq!(r2[0].exe, "myad.exe");
        assert_eq!(r2[0].class_name, "MyAdWnd");
        assert_eq!(r2[0].title_pattern, "促销");
        assert_eq!(r2[1].exe, "plainpop.exe");
        assert!(r2[1].corner_popup_only);
    }

    #[test]
    fn popup_stats_tracks_daily_rollover_and_lifetime_counts() {
        let mut st = PopupStats::default();
        st.record_at(100, false); // 观察命中
        st.record_at(100, true); // 实际拦截
        assert_eq!(st.today_hits, 2);
        assert_eq!(st.today_blocked, 1);
        assert_eq!(st.lifetime_hits, 2);
        assert_eq!(st.lifetime_blocked, 1);

        // 跨日后今日归零、累计保持
        let next_day = st.normalized_for_day(101);
        assert_eq!(next_day.today_hits, 0);
        assert_eq!(next_day.today_blocked, 0);
        assert_eq!(next_day.lifetime_hits, 2);
        assert_eq!(next_day.lifetime_blocked, 1);

        st.record_at(101, true);
        assert_eq!(st.today_hits, 1);
        assert_eq!(st.today_blocked, 1);
        assert_eq!(st.lifetime_hits, 3);
        assert_eq!(st.lifetime_blocked, 2);
    }

    #[test]
    fn hook_failure_backoff_decision_matrix() {
        assert_eq!(
            decide_after_hook_failure(true, true, false),
            HookRetryDecision::Stop
        );
        assert_eq!(
            decide_after_hook_failure(false, false, false),
            HookRetryDecision::GoIdle
        );
        assert_eq!(
            decide_after_hook_failure(false, true, true),
            HookRetryDecision::RetryNow
        );
        assert_eq!(
            decide_after_hook_failure(false, true, false),
            HookRetryDecision::RetryAfter(HOOK_RETRY_BACKOFF)
        );
    }

    #[test]
    fn save_config_tmp_paths_are_unique_and_merge_newer_stats_preserves_counts() {
        let dir = std::env::temp_dir().join(format!(
            "memtide_popup_test_{}_{}",
            std::process::id(),
            unix_ms()
        ));
        let path = dir.join("popup_guard.json");
        let t1 = next_popup_tmp_path(&path);
        let t2 = next_popup_tmp_path(&path);
        assert_ne!(t1, t2, "连续生成的临时文件名必须唯一");

        let mut cfg = PopupGuardConfig::default();
        cfg.whitelist_exes.push("demo.exe".into());
        save_config_to_path(&path, &cfg).expect("atomic save ok");
        let saved: PopupGuardConfig =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(saved.whitelist_exes, vec!["demo.exe"]);

        let mut stale = PopupStats {
            day_key: 100,
            today_hits: 2,
            today_blocked: 1,
            lifetime_hits: 10,
            lifetime_blocked: 4,
        };
        let newer = PopupStats {
            day_key: 100,
            today_hits: 3,
            today_blocked: 2,
            lifetime_hits: 11,
            lifetime_blocked: 5,
        };
        merge_newer_stats(&mut stale, &newer);
        assert_eq!(stale, newer);

        let mut q = VecDeque::new();
        q.push_front(PopupHitEvent {
            id: 7,
            time_unix: 1,
            hwnd_raw: 0,
            pid: 123,
            creation_time: 0,
            exe_name: "demo.exe".into(),
            class_name: "C".into(),
            title: "T".into(),
            rule_name: "R".into(),
            action_taken: PopupAction::Hide,
            restored: false,
        });
        assert!(!mark_event_restored(&mut q, 999));
        assert!(!q[0].restored);
        assert!(mark_event_restored(&mut q, 7));
        assert!(q[0].restored);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stats_flush_notify_retries_after_post_failure_and_backs_off_errors() {
        let dirty = AtomicBool::new(false);
        let pending = AtomicBool::new(false);
        let tid = AtomicU32::new(0);
        let mut woke_idle = 0usize;
        let mut post_calls = 0usize;

        // 1) tid == 0：保留 dirty，清回 pending 并唤醒 idle 线程
        assert!(!request_stats_flush(
            &dirty,
            &pending,
            &tid,
            |_| {
                post_calls += 1;
                true
            },
            || woke_idle += 1,
        ));
        assert!(dirty.load(Ordering::SeqCst));
        assert!(!pending.load(Ordering::SeqCst));
        assert_eq!(post_calls, 0);
        assert_eq!(woke_idle, 1);

        // 2) tid != 0 但 PostThreadMessageW 返回失败：清回 pending，下一次必须允许重试
        tid.store(4242, Ordering::SeqCst);
        assert!(!request_stats_flush(
            &dirty,
            &pending,
            &tid,
            |t| {
                assert_eq!(t, 4242);
                post_calls += 1;
                false
            },
            || woke_idle += 1,
        ));
        assert!(dirty.load(Ordering::SeqCst));
        assert!(!pending.load(Ordering::SeqCst));
        assert_eq!(post_calls, 1);

        // 3) 重试投递成功：pending 置 true，期间重入不再重复发消息
        assert!(request_stats_flush(
            &dirty,
            &pending,
            &tid,
            |_| {
                post_calls += 1;
                true
            },
            || woke_idle += 1,
        ));
        assert!(pending.load(Ordering::SeqCst));
        assert_eq!(post_calls, 2);
        assert!(request_stats_flush(
            &dirty,
            &pending,
            &tid,
            |_| {
                post_calls += 1;
                true
            },
            || woke_idle += 1,
        ));
        assert_eq!(post_calls, 2, "已挂起通知期间不应重复投递消息");

        // 4) 失败退避与日志限频
        assert_eq!(stats_flush_delay_ms(0), 2_000);
        assert_eq!(stats_flush_delay_ms(1), 5_000);
        assert_eq!(stats_flush_delay_ms(2), 10_000);
        assert_eq!(stats_flush_delay_ms(3), 20_000);
        assert_eq!(stats_flush_delay_ms(4), 30_000);
        assert_eq!(stats_flush_delay_ms(10), 30_000);

        assert!(should_log_flush_error(None, "disk full", 1));
        assert!(!should_log_flush_error(Some("disk full"), "disk full", 2));
        assert!(!should_log_flush_error(Some("disk full"), "disk full", 5));
        assert!(should_log_flush_error(Some("disk full"), "disk full", 6));
        assert!(should_log_flush_error(Some("disk full"), "disk full", 12));
        assert!(should_log_flush_error(Some("disk full"), "disk full", 24));
        assert!(should_log_flush_error(Some("disk full"), "access denied", 3));
    }
}
