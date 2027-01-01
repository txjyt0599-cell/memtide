//! 规则决策与清理编排
//!
//! 对外（agent.rs / ui）的稳定 JSON API 契约：
//! - `api_status()`：只读。返回 `{ok, version, elevated, memory:{...}, processes_summary:{...}, energy:{...}, last_clean:{...}}`
//! - `api_plan(req)`：dry-run。req: `{mode?, allow_process_trim?, allow_cooperative?, reason?}`；不产生任何副作用。
//! - `api_clean(req)`：执行。非提权返回 `{ok:false, error:"elevation_required"}`。
//! - `throttle_exempt_pids()`：供 energy.rs 过滤非前台的硬保护/活跃进程（System/Self/Protected/AiBusy/Busy）。
//!
//! ── 关键设计约束 ────────────────────────────────────────────────────────────
//! 1. 内核清理掩码**永不含 REDUCT_WORKINGSET**：
//!    - `light`    = `0xE6`（SystemFileCache | ModifiedFileCache | StandbyPriority0List | RegistryCache | CombineMemoryLists；不含 StandbyList/ModifiedList，避免清掉预读缓存导致卡顿）
//!    - `standard` = `0xEE`（light | StandbyList；`auto` 触发后沿用此集合）
//!    - `deep`     = `0xFE`（standard | ModifiedList；配合 `TrimAllowPrivate=true` 允许私有主导进程 full trim）
//! 2. 分类优先级：`System > Self > Protected > AiBusy > Foreground > AiIdle > Busy > Idle > Normal`：
//!    - `Protected` 与 `AiBusy` 排在 `Foreground` 之前：即使 AI 窗口或受保护进程处于前台，`auto_skipped:ai_busy`
//!      与 `hard_blocked` 保护仍然生效，`trim_allow` 永不可越过；
//!    - 具备进程树（`ppid`）感知：非壳前台进程的子进程继承 `Foreground`，`AiBusy` 的子进程继承 `AiBusy`。
//! 3. 安全修剪闸门与 `trim.rs` 共用 `trim::shared_gate_allows`：
//!    - 同时要求共享占比 >= `SharedRatioThreshold` 且私有工作集 <= `MaxSafePrivateWsMb`（默认 64 MiB）；
//!    - `llama-server`/`ollama`/`koboldcpp`/`sd.exe` 等 mmap 模型权重进程在 `AiIdle` 默认跳过 `EmptyWorkingSet`
//!      （避免把 GGUF 权重踢出 RAM）；
//!    - ComfyUI 协作释放先查 `GET /queue` 确认空闲后再发 `POST /free`。
//! 4. 共享 500ms TTL 进程快照缓存：`policy-auto` 每秒产出一帧只读 `Arc<Inventory>`，`auto_tick`、
//!    `energy::throttle_exempt_pids` 与 `/v1/status` / `/v1/plan` 复用同一快照，根治双采样与 CPU 误判。

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
#[cfg(not(test))]
use std::sync::atomic::AtomicI64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::clean;
use crate::inventory::{Inventory, ProcInfo, Sampler};
use crate::proc_util::{file_signature, glob_match, listening_pid_for_tcp_port, unix_ms, unix_secs};
use crate::profiles::CleanProfile;
use crate::trim::{
    ComfyFreeResult, TrimOutcome, TrimRequest, TrimResult, comfy_check_queue_idle,
    comfy_port_from_url, shared_gate_allows, shared_ratio_raw,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const DEFAULT_SHARED_RATIO_THRESHOLD: u32 = 60;
pub const DEFAULT_MAX_SAFE_PRIVATE_WS_MB: u32 = 64;
pub const DEFAULT_IDLE_SECONDS: u32 = 60;
pub const DEFAULT_CPU_BUSY_PERCENT: u32 = 3;
pub const DEFAULT_MIN_TRIM_WORKING_SET_MB: u32 = 64;
pub const DEFAULT_AUTOREDUCT_VALUE: u32 = 90;
pub const DEFAULT_COMFY_UI_URL: &str = "http://127.0.0.1:8188";
pub const MAX_TRIMS_PER_CLEAN: usize = 32;
pub const AUTO_COOLDOWN_SECS: u64 = 30;
/// 自动清理因 `ai_busy` / `no_op` / 失败未执行时的重试退避窗（秒），防止后台循环每秒空转并反复探测 ComfyUI。
pub const AUTO_SKIP_BACKOFF_SECS: i64 = 30;
pub const COMFY_FREE_TIMEOUT_MS: u64 = 5000;
/// 自动清理对“真实权限拒绝”的有限退避：按进程身份 (pid, creation_time) 记录，60s 起步指数增长，封顶 15 分钟；到期恢复。
pub const TRIM_DENIED_BACKOFF_BASE_SECS: u64 = 60;
pub const TRIM_DENIED_BACKOFF_MAX_SECS: u64 = 900;
/// 真实权限拒绝历史的保留时长（距最后一次拒绝）：期间即使退避窗已过、允许重试，也保留连续拒绝次数供下一次升级；超过则清理（历史有界）。
pub const TRIM_DENIED_HISTORY_TTL_SECS: u64 = 3600;
/// 真实权限拒绝历史表容量上限：超出时只淘汰“当前不拦截且历史最旧”的条目，正在退避窗内的条目永不淘汰。
pub const TRIM_DENIED_HISTORY_MAX_ENTRIES: usize = 256;
/// 进程快照复用 TTL（防 auto_tick / energy / HTTP 毫秒内争抢采样器）
const SNAPSHOT_TTL: Duration = Duration::from_millis(500);

// ---------------------------------------------------------------------------
// 清理级别与掩码
// ---------------------------------------------------------------------------

/// 系统缓存类清理位（不含 WS / StandbyList / ModifiedList）：
/// SystemFileCache | ModifiedFileCache | StandbyPriority0List | RegistryCache | CombineMemoryLists = 0xE6
pub const MASK_SYSTEM_CACHES: u32 = clean::REDUCT_SYSTEMFILECACHE
    | clean::REDUCT_STANDBYPRIORITY0LIST
    | clean::REDUCT_REGISTRYCACHE
    | clean::REDUCT_COMBINEMEMORYLISTS
    | clean::REDUCT_MODIFIEDFILECACHE;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    Light,
    Standard,
    Deep,
    Auto,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s.trim().to_ascii_lowercase().as_str() {
            "light" => Some(Mode::Light),
            "standard" => Some(Mode::Standard),
            "deep" => Some(Mode::Deep),
            "auto" => Some(Mode::Auto),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Light => "light",
            Mode::Standard => "standard",
            Mode::Deep => "deep",
            Mode::Auto => "auto",
        }
    }

    /// auto 触发后按 standard 的规则子集执行
    fn effective(self) -> Mode {
        match self {
            Mode::Auto => Mode::Standard,
            m => m,
        }
    }
}

/// 各清理级别的内核掩码（永不含 REDUCT_WORKINGSET）：
/// - light = 0xE6（不含 StandbyList，不清空正常预读缓存）
/// - standard / auto = 0xEE（含 StandbyList，同次回收已修剪的干净页）
/// - deep = 0xFE（再加 ModifiedList）
pub fn mode_mask(mode: Mode) -> u32 {
    match mode {
        Mode::Light => MASK_SYSTEM_CACHES,
        Mode::Standard | Mode::Auto => MASK_SYSTEM_CACHES | clean::REDUCT_STANDBYLIST,
        Mode::Deep => MASK_SYSTEM_CACHES | clean::REDUCT_STANDBYLIST | clean::REDUCT_MODIFIEDLIST,
    }
}

const KERNEL_ORDER: [clean::Region; 8] = [
    clean::Region::WorkingSet,
    clean::Region::SystemFileCache,
    clean::Region::ModifiedFileCache,
    clean::Region::ModifiedList,
    clean::Region::StandbyList,
    clean::Region::StandbyPriority0List,
    clean::Region::RegistryCache,
    clean::Region::CombineMemoryLists,
];

fn region_name(region: clean::Region) -> &'static str {
    match region {
        clean::Region::WorkingSet => "WorkingSet",
        clean::Region::SystemFileCache => "SystemFileCache",
        clean::Region::ModifiedFileCache => "ModifiedFileCache",
        clean::Region::ModifiedList => "ModifiedList",
        clean::Region::StandbyList => "StandbyList",
        clean::Region::StandbyPriority0List => "StandbyPriority0List",
        clean::Region::RegistryCache => "RegistryCache",
        clean::Region::CombineMemoryLists => "CombineMemoryLists",
    }
}

fn kernel_action_names(mask: u32) -> Vec<&'static str> {
    KERNEL_ORDER
        .iter()
        .filter(|r| mask & r.mask() != 0)
        .map(|r| region_name(*r))
        .collect()
}

// ---------------------------------------------------------------------------
// 配置
// ---------------------------------------------------------------------------

/// 自动清理触发来源（区分内存水位触发与固定时间间隔触发，修复 P1-01 二次误拦截）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoTrigger {
    None,
    Threshold,
    Interval,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoDecision {
    None,
    Trigger {
        trigger: AutoTrigger,
        reason: &'static str,
    },
}

/// 纯函数：判断当前节拍是否应触发自动清理（尊重退避窗与冷却窗，水位与定时独立触发）。
fn decide_auto_trigger(
    profile: &CleanProfile,
    physical_percent: f32,
    now_unix: i64,
    last_clean_unix: i64,
    cooldown_active: bool,
    backoff_until_unix: i64,
) -> AutoDecision {
    if now_unix < backoff_until_unix || cooldown_active {
        return AutoDecision::None;
    }
    if profile.auto_threshold_enable && physical_percent >= profile.auto_threshold_percent as f32 {
        return AutoDecision::Trigger {
            trigger: AutoTrigger::Threshold,
            reason: "auto_threshold",
        };
    }
    let elapsed = now_unix.saturating_sub(last_clean_unix);
    let interval_secs = (profile.auto_interval_minutes as i64).saturating_mul(60);
    if profile.auto_interval_enable && interval_secs > 0 && elapsed >= interval_secs {
        return AutoDecision::Trigger {
            trigger: AutoTrigger::Interval,
            reason: "auto_interval",
        };
    }
    AutoDecision::None
}

/// 自动清理返回结果后计算下一次重试退避截止时间戳：
/// 真正执行完成时清零退避（由正常冷却/周期接管）；若被跳过、空操作或失败则退避 `AUTO_SKIP_BACKOFF_SECS` 秒，杜绝每 1 秒空转。
fn next_auto_backoff_until(now_unix: i64, out: &CleanOutcome) -> i64 {
    if out.executed && out.ok {
        0
    } else {
        now_unix.saturating_add(AUTO_SKIP_BACKOFF_SECS)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub ai_protect_enable: bool,
    pub idle_trim_enable: bool,
    pub trim_allow_private: bool,
    /// 允许修剪空闲 AI 模型权重宿主（与 `trim_allow_private` 彻底解耦，默认关）。
    pub allow_ai_weight_trim: bool,
    /// AI 忙碌时是否暂停整机自动清理（默认关：保护 AI 同时仍清无关闲置进程）。
    pub ai_busy_blocks_auto: bool,
    /// 回涨学习冷却（快速回涨的进程自动降频防抖）。
    pub respect_bounce_cooldown: bool,
    pub shared_ratio_threshold: u32,
    pub max_safe_private_ws_mb: u32,
    pub idle_seconds: u32,
    pub cpu_busy_percent: u32,
    pub min_trim_working_set_mb: u32,
    pub cooperative_release_enable: bool,
    /// 协作释放时是否同时请求目标应用卸载已加载模型（默认关：仅清缓存 `unload_models=false`）。
    pub cooperative_unload_models: bool,
    pub comfy_ui_url: String,
    pub smart_clean_enable: bool,
    pub autoreduct_value: u32,
    pub agent_allow_deep: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            ai_protect_enable: true,
            idle_trim_enable: true,
            trim_allow_private: false,
            allow_ai_weight_trim: false,
            ai_busy_blocks_auto: false,
            respect_bounce_cooldown: true,
            shared_ratio_threshold: DEFAULT_SHARED_RATIO_THRESHOLD,
            max_safe_private_ws_mb: DEFAULT_MAX_SAFE_PRIVATE_WS_MB,
            idle_seconds: DEFAULT_IDLE_SECONDS,
            cpu_busy_percent: DEFAULT_CPU_BUSY_PERCENT,
            min_trim_working_set_mb: DEFAULT_MIN_TRIM_WORKING_SET_MB,
            cooperative_release_enable: true,
            cooperative_unload_models: false,
            comfy_ui_url: DEFAULT_COMFY_UI_URL.to_string(),
            smart_clean_enable: false,
            autoreduct_value: DEFAULT_AUTOREDUCT_VALUE,
            agent_allow_deep: false,
        }
    }
}

impl Config {
    pub fn load() -> Self {
        let d = Config::default();
        let comfy = crate::config::get_string("ComfyUiUrl", &d.comfy_ui_url);
        let comfy = comfy.trim();
        Config {
            ai_protect_enable: crate::config::get_bool("AiProtectEnable", d.ai_protect_enable),
            idle_trim_enable: crate::config::get_bool("IdleTrimEnable", d.idle_trim_enable),
            trim_allow_private: crate::config::get_bool("TrimAllowPrivate", d.trim_allow_private),
            allow_ai_weight_trim: crate::config::get_bool(
                "AllowAiWeightTrim",
                d.allow_ai_weight_trim,
            ),
            ai_busy_blocks_auto: crate::config::get_bool(
                "AiBusyBlocksAuto",
                d.ai_busy_blocks_auto,
            ),
            respect_bounce_cooldown: crate::config::get_bool(
                "RespectBounceCooldown",
                d.respect_bounce_cooldown,
            ),
            shared_ratio_threshold: crate::config::get_u32(
                "SharedRatioThreshold",
                d.shared_ratio_threshold,
            )
            .min(100),
            max_safe_private_ws_mb: crate::config::get_u32(
                "MaxSafePrivateWsMb",
                d.max_safe_private_ws_mb,
            )
            .min(1_048_576),
            idle_seconds: crate::config::get_u32("IdleSeconds", d.idle_seconds).min(86_400),
            cpu_busy_percent: crate::config::get_u32("CpuBusyPercent", d.cpu_busy_percent).min(100),
            min_trim_working_set_mb: crate::config::get_u32(
                "MinTrimWorkingSetMb",
                d.min_trim_working_set_mb,
            )
            .min(1_048_576),
            cooperative_release_enable: crate::config::get_bool(
                "CooperativeReleaseEnable",
                d.cooperative_release_enable,
            ),
            cooperative_unload_models: crate::config::get_bool(
                "CooperativeUnloadModels",
                d.cooperative_unload_models,
            ),
            comfy_ui_url: if comfy.is_empty() {
                d.comfy_ui_url.clone()
            } else {
                comfy.to_string()
            },
            smart_clean_enable: crate::config::get_bool("SmartCleanEnable", d.smart_clean_enable),
            autoreduct_value: crate::config::get_u32("AutoreductValue", d.autoreduct_value).min(100),
            agent_allow_deep: crate::config::get_bool("AgentAllowDeep", d.agent_allow_deep),
        }
    }

    /// 用指定场景配置叠加全局阈值，生成该场景专属的决策配置。
    pub fn for_profile(profile: &CleanProfile) -> Self {
        let mut cfg = Self::load();
        cfg.ai_protect_enable = profile.ai_protect_enable;
        cfg.idle_trim_enable = profile.idle_trim_enable;
        cfg.trim_allow_private = profile.trim_allow_private;
        cfg.allow_ai_weight_trim = profile.allow_ai_weight_trim;
        cfg.ai_busy_blocks_auto = profile.ai_busy_blocks_auto;
        cfg.respect_bounce_cooldown = profile.respect_bounce_cooldown;
        cfg.cooperative_release_enable = profile.cooperative_release_enable;
        cfg.cooperative_unload_models = profile.cooperative_unload_models;
        cfg.smart_clean_enable = profile.auto_threshold_enable;
        cfg.autoreduct_value = profile.auto_threshold_percent;
        cfg
    }
}

// ---------------------------------------------------------------------------
// 规则模型（内建 + 可选 rules.json 覆盖，支持 cmdline_contains / exe_contains）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct ProtectRule {
    pub name: String,
    pub cmdline_contains: Option<String>,
    pub exe_contains: Option<String>,
    pub reason: String,
}

impl ProtectRule {
    fn key(&self) -> (String, Option<String>, Option<String>) {
        (
            self.name.to_ascii_lowercase(),
            self.cmdline_contains.as_deref().map(str::to_lowercase),
            self.exe_contains.as_deref().map(str::to_lowercase),
        )
    }

    fn is_empty_matcher(&self) -> bool {
        self.name.is_empty()
            && self.cmdline_contains.as_deref().is_none_or(str::is_empty)
            && self.exe_contains.as_deref().is_none_or(str::is_empty)
    }
}

/// AI 画像规则：`name`、`cmdline_contains` 同时给时取「与」。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct AiRule {
    pub name: Option<String>,
    pub cmdline_contains: Option<String>,
}

fn default_rules_version() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
struct RulesFile {
    #[serde(default = "default_rules_version")]
    version: u32,
    protect: Option<Vec<ProtectRule>>,
    ai: Option<Vec<AiRule>>,
    trim_allow: Option<Vec<String>>,
    trim_deny: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    pub protect: Vec<ProtectRule>,
    pub ai: Vec<AiRule>,
    pub trim_allow: Vec<String>,
    pub trim_deny: Vec<String>,
    pub source: String,
    pub note: Option<String>,
}

type RulesCacheSlot = (PathBuf, Option<u64>, Rules);
static RULES_CACHE: OnceLock<Mutex<Option<RulesCacheSlot>>> = OnceLock::new();

impl Rules {
    pub fn builtin() -> Self {
        let prot = |name: &str, reason: &str| ProtectRule {
            name: name.to_string(),
            cmdline_contains: None,
            exe_contains: None,
            reason: reason.to_string(),
        };
        let prot_cmd = |name: &str, needle: &str, reason: &str| ProtectRule {
            name: name.to_string(),
            cmdline_contains: Some(needle.to_string()),
            exe_contains: None,
            reason: reason.to_string(),
        };
        let ai_name = |name: &str| AiRule { name: Some(name.to_string()), cmdline_contains: None };
        let ai_py = |needle: &str| AiRule {
            name: Some("python*.exe".to_string()),
            cmdline_contains: Some(needle.to_string()),
        };
        Rules {
            protect: vec![
                // ── 1) Windows 系统外壳与输入法（防桌面/任务栏/输入法卡死） ──
                prot("explorer.exe", "shell"),
                prot("sihost.exe", "shell infrastructure"),
                prot("ctfmon.exe", "text input"),
                prot("TextInputHost.exe", "text input host"),
                prot("ChsIME.exe", "text input (IME)"),
                prot("ChxIME.exe", "text input (IME)"),
                prot("TabTip.exe", "touch keyboard"),
                prot("StartMenuExperienceHost.exe", "start menu"),
                prot("SearchHost.exe", "shell search"),
                prot("ShellExperienceHost.exe", "shell experience"),
                prot("ApplicationFrameHost.exe", "uwp frame host"),
                prot("Widgets.exe", "desktop widgets"),
                prot("LockApp.exe", "lock screen"),
                prot("Taskmgr.exe", "task manager"),
                prot("WmiPrvSE.exe", "wmi provider"),
                prot("Sogou*.exe", "text input (IME)"),
                prot("WeType*.exe", "text input (IME)"),
                prot("BaiduIME*.exe", "text input (IME)"),
                prot("QQPY*.exe", "text input (IME)"),
                prot("Rime*.exe", "text input (IME)"),
                prot("WeaselServer.exe", "text input (IME)"),
                // ── 2) 显卡驱动守护（防黑屏/掉驱动） ──
                prot("AMDRSServ.exe", "gpu driver service"),
                prot("RadeonSoftware.exe", "gpu driver service"),
                prot("nvcontainer.exe", "gpu driver service"),
                prot("NVDisplay.Container.exe", "gpu driver service"),
                prot("igfxEM.exe", "gpu driver service"),
                // ── 3) DSH / AGY / Magpie 本机核心工具链 ──
                // 精准保护 DSH 宿主 node.exe（按命令行匹配 .dsh / deepseek-harness / dsh），
                // 不再一刀切锁死所有普通 Node.js 开发服务器。
                prot_cmd("node.exe", ".dsh", "DSH runtime (node)"),
                prot_cmd("node.exe", "deepseek-harness", "DSH runtime (node)"),
                prot_cmd("node.exe", "dsh", "DSH runtime (node)"),
                prot("dsh-*.exe", "DSH runtime"),
                prot("agy.exe", "AGY runtime"),
                prot("agy-*.exe", "AGY runtime"),
                prot("magpie.exe", "display scaler (Magpie)"),
                prot("magpie-*.exe", "display scaler (Magpie)"),
                // ── 4) 反作弊内核与游戏安全守护（公开清理器头号排除项，防安全违规/闪退） ──
                prot("SGuard64.exe", "anti-cheat (ACE/TP)"),
                prot("SGuardSvc64.exe", "anti-cheat (ACE/TP)"),
                prot("ACE-Tray.exe", "anti-cheat (ACE)"),
                prot("ACE-Guard*.exe", "anti-cheat (ACE)"),
                prot("AntiCheatExpert*.exe", "anti-cheat (ACE)"),
                prot("HoYoKProtect*.exe", "anti-cheat (HoYo)"),
                prot("mhyprot*.exe", "anti-cheat (HoYo)"),
                prot("EasyAntiCheat*.exe", "anti-cheat (EAC)"),
                prot("BEService*.exe", "anti-cheat (BattlEye)"),
                prot("BEDaisy*.exe", "anti-cheat (BattlEye)"),
                prot("vgc.exe", "anti-cheat (Vanguard)"),
                prot("vgtray.exe", "anti-cheat (Vanguard)"),
                prot("vgk*.exe", "anti-cheat (Vanguard)"),
                prot("GameGuard*.exe", "anti-cheat (GameGuard)"),
                prot("GameMon*.exe", "anti-cheat (GameGuard)"),
                prot("BlackCipher*.exe", "anti-cheat (Nexon)"),
                prot("NexonGameSecurity*.exe", "anti-cheat (Nexon)"),
                prot("nProtect*.exe", "anti-cheat (nProtect)"),
                prot("xhunter*.exe", "anti-cheat (XIGNCODE)"),
                prot("XIGNCODE*.exe", "anti-cheat (XIGNCODE)"),
                prot("PnkBstr*.exe", "anti-cheat (PunkBuster)"),
                prot("faceitclient.exe", "anti-cheat (FACEIT)"),
                prot("faceitservice.exe", "anti-cheat (FACEIT)"),
                prot("EABackgroundService.exe", "anti-cheat (EA)"),
                prot("EAAntiCheat*.exe", "anti-cheat (EA)"),
                prot("Ricochet*.exe", "anti-cheat (Ricochet)"),
                // ── 5) 虚拟化 / WSL / 容器（SmartTrim / WinMemoryCleaner 标准排除项） ──
                prot("vmmem*", "virtualization (WSL/Hyper-V)"),
                prot("vmwp.exe", "virtualization (Hyper-V)"),
                prot("vmware-vmx.exe", "virtualization (VMware)"),
                prot("VirtualBoxVM.exe", "virtualization (VirtualBox)"),
                prot("qemu-system-*.exe", "virtualization (QEMU)"),
                prot("dockerd.exe", "container runtime"),
                prot("com.docker.backend.exe", "container runtime"),
                prot("wslservice.exe", "virtualization (WSL)"),
                // ── 6) 实时音视频 / DAW / 串流 / 远程桌面（防爆音/丢帧/断连） ──
                prot("obs64.exe", "realtime streaming (OBS)"),
                prot("obs32.exe", "realtime streaming (OBS)"),
                prot("Streamlabs OBS.exe", "realtime streaming"),
                prot("Sunshine.exe", "game streaming (Sunshine)"),
                prot("moonlight*.exe", "game streaming (Moonlight)"),
                prot("Parsec*.exe", "remote desktop (Parsec)"),
                prot("rustdesk.exe", "remote desktop (RustDesk)"),
                prot("ToDesk*.exe", "remote desktop (ToDesk)"),
                prot("SunloginClient.exe", "remote desktop (Sunlogin)"),
                prot("AnyDesk.exe", "remote desktop (AnyDesk)"),
                prot("Ableton Live*.exe", "audio DAW"),
                prot("FL64.exe", "audio DAW"),
                prot("FL.exe", "audio DAW"),
                prot("Cubase*.exe", "audio DAW"),
                prot("Studio One.exe", "audio DAW"),
                prot("reaper.exe", "audio DAW"),
                prot("ProTools.exe", "audio DAW"),
                prot("Voicemeeter*.exe", "realtime audio routing"),
                prot("EqualizerAPO*.exe", "realtime audio routing"),
                // ── 7) 网络代理与 VPN 隧道内核（防全局断网/DNS 超时） ──
                prot("verge-mihomo.exe", "network proxy (Mihomo)"),
                prot("mihomo*.exe", "network proxy (Mihomo)"),
                prot("clash*.exe", "network proxy (Clash)"),
                prot("sing-box.exe", "network proxy (sing-box)"),
                prot("xray.exe", "network proxy (Xray)"),
                prot("v2ray.exe", "network proxy (V2Ray)"),
                prot("wireguard.exe", "vpn tunnel (WireGuard)"),
                prot("tailscaled.exe", "vpn tunnel (Tailscale)"),
                prot("zerotier-one*.exe", "vpn tunnel (ZeroTier)"),
                // ── 8) 本地数据库引擎（SmartTrim 推荐排除，防磁盘抖动） ──
                prot("postgres.exe", "local database"),
                prot("mysqld.exe", "local database"),
                prot("mariadbd.exe", "local database"),
                prot("mongod.exe", "local database"),
                prot("redis-server.exe", "local database"),
                prot("sqlservr.exe", "local database"),
                prot("elasticsearch*.exe", "local database"),
            ],
            ai: vec![
                // ── 本机实测 & 开源推理引擎（Brilliance/Radiance / Strata/PolyStrata / KVMem / llama.cpp / Ollama / ComfyUI / GPT-SoVITS / MaidWhisper） ──
                ai_name("radiance*.exe"),
                ai_name("rad-sidecar*.exe"),
                ai_name("rad-drafter*.exe"),
                ai_name("rad-convert*.exe"),
                ai_name("rad-kbench*.exe"),
                ai_name("Brilliance*.exe"),
                ai_name("brl-stacks.exe"),
                ai_name("strata*.exe"),
                ai_name("polystrata*.exe"),
                ai_name("llama-server*.exe"),
                ai_name("llama-cli*.exe"),
                ai_name("llama-bench*.exe"),
                ai_name("llama-kvmem*.exe"),
                ai_name("llama-mtmd*.exe"),
                ai_name("llama-quantize*.exe"),
                ai_name("llama-swap*.exe"),
                ai_name("ik_llama*.exe"),
                ai_name("ollama.exe"),
                ai_name("ollama_llama_server.exe"),
                ai_name("ollama*.exe"),
                ai_name("comfyui*.exe"),
                ai_name("MaidWhisperClient.exe"),
                // ── 主流本地大模型 / 绘图 / 语音推理引擎 ──
                ai_name("koboldcpp*.exe"),
                ai_name("LM Studio.exe"),
                ai_name("lms.exe"),
                ai_name("llmster*.exe"),
                ai_name("jan-desktop.exe"),
                ai_name("gpt4all*.exe"),
                ai_name("local-ai*.exe"),
                ai_name("sd.exe"),
                ai_name("sd-server*.exe"),
                ai_name("sd-cli*.exe"),
                ai_name("whisper-server*.exe"),
                ai_name("whisper-cli*.exe"),
                ai_name("SwarmUI.Server.exe"),
                ai_name("invoke.exe"),
                // ── Python AI 后端与推理服务（按命令行精准识别） ──
                ai_py("ComfyUI"),
                ai_py("main.py"),
                ai_py("brilliance"),
                ai_py("radiance"),
                ai_py("polystrata"),
                ai_py("--engine strata"),
                ai_py("strata_server"),
                ai_py("kvmem"),
                ai_py("gpt-sovits"),
                ai_py("gpt_sovits"),
                ai_py("maidwhisper"),
                ai_py("faster_whisper"),
                ai_py("fish_speech"),
                ai_py("cosyvoice"),
                ai_py("f5_tts"),
                ai_py("indextts"),
                ai_py("anime-seg"),
                ai_py("vllm"),
                ai_py("sglang"),
                ai_py("tabbyapi"),
                ai_py("exllama"),
                ai_py("text-generation-webui"),
                ai_py("stable-diffusion-webui"),
                ai_py("sd-webui"),
                ai_py("webui-forge"),
                ai_py("fooocus"),
                ai_py("invokeai"),
                ai_py("diffusers"),
                ai_py("kohya"),
                ai_py("lora-scripts"),
                ai_py("exo"),
            ],
            trim_allow: Vec::new(),
            trim_deny: Vec::new(),
            source: "builtin".to_string(),
            note: None,
        }
    }

    pub fn from_file_text(text: &str) -> Result<Self, String> {
        let file: RulesFile =
            serde_json::from_str(text).map_err(|e| format!("parse_error:{e}"))?;
        if file.version != 1 {
            return Err(format!("unsupported_version:{}", file.version));
        }
        let builtin = Rules::builtin();
        let mut protect = builtin.protect.clone();
        if let Some(user) = file.protect {
            for r in user {
                if r.is_empty_matcher() {
                    continue;
                }
                let k = r.key();
                match protect.iter_mut().find(|b| b.key() == k) {
                    Some(existing) => {
                        if !r.reason.is_empty() {
                            existing.reason = r.reason.clone();
                        }
                    }
                    None => protect.push(r),
                }
            }
        }
        Ok(Rules {
            protect,
            ai: file.ai.unwrap_or(builtin.ai),
            trim_allow: file.trim_allow.unwrap_or(builtin.trim_allow),
            trim_deny: file.trim_deny.unwrap_or(builtin.trim_deny),
            source: "rules.json".to_string(),
            note: None,
        })
    }

    /// 按文件指纹缓存加载 `rules.json`（mtime/长度未变化时不重复读盘与解析）。
    pub fn load() -> Self {
        let Some(dir) = crate::config::ini_path().parent().map(|p| p.to_path_buf()) else {
            return Rules::builtin();
        };
        let path = dir.join("rules.json");
        let sig = file_signature(&path);
        let cache = RULES_CACHE.get_or_init(|| Mutex::new(None));
        {
            let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((cached_path, cached_sig, rules)) = guard.as_ref()
                && *cached_path == path
                && *cached_sig == sig
            {
                return rules.clone();
            }
        }
        let loaded = match std::fs::read_to_string(&path) {
            Ok(text) => match Rules::from_file_text(&text) {
                Ok(r) => r,
                Err(e) => {
                    let mut b = Rules::builtin();
                    b.note = Some(format!("rules.json ignored: {e}"));
                    b
                }
            },
            Err(_) => Rules::builtin(),
        };
        *cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((path, sig, loaded.clone()));
        loaded
    }
}

// ---------------------------------------------------------------------------
// 共享硬保护名单与分类
// ---------------------------------------------------------------------------

/// 系统关键进程名（小写比较）。
const SYSTEM_CRITICAL_NAMES: &[&str] = &[
    "system",
    "system idle process",
    "registry",
    "secure system",
    "memory compression",
    "memcompression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "winlogon.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "logonui.exe",
    "spoolsv.exe",
    "svchost.exe",
    "audiodg.exe",
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "securityhealthservice.exe",
    "smartscreen.exe",
];

/// 与 `energy.rs` 共享的硬保护壳/输入法/系统进程名（用户清空或改写白名单也永不节流）。
pub(crate) const HARD_PROTECTED_NAMES: &[&str] = &[
    "system",
    "system idle process",
    "registry",
    "secure system",
    "memory compression",
    "memcompression",
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "winlogon.exe",
    "dwm.exe",
    "sihost.exe",
    "fontdrvhost.exe",
    "explorer.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "lockapp.exe",
    "ctfmon.exe",
    "textinputhost.exe",
    "taskmgr.exe",
    "memtide.exe",
    "memreduct-rs.exe",
    "memreduct-mcp.exe",
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "securityhealthservice.exe",
];

/// 自身/本工具进程名，永不修剪、永不节流。
const SELF_NAMES: &[&str] = &[
    "memtide.exe",
    "memtide",
    "memreduct-rs.exe",
    "memreduct-rs",
    "memreduct-mcp.exe",
    "memreduct-mcp",
];

/// 不应向其全部子进程传递“前台”属性的通用启动器/系统外壳。
const NON_PROPAGATING_SHELLS: &[&str] = &[
    "explorer.exe",
    "svchost.exe",
    "services.exe",
    "wininit.exe",
    "smss.exe",
    "sihost.exe",
    "applicationframehost.exe",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub enum ProcClass {
    System,
    #[serde(rename = "Self")]
    SelfProc,
    Foreground,
    Protected,
    AiBusy,
    AiIdle,
    Busy,
    Idle,
    Normal,
}

impl ProcClass {
    pub fn as_str(self) -> &'static str {
        match self {
            ProcClass::System => "System",
            ProcClass::SelfProc => "Self",
            ProcClass::Foreground => "Foreground",
            ProcClass::Protected => "Protected",
            ProcClass::AiBusy => "AiBusy",
            ProcClass::AiIdle => "AiIdle",
            ProcClass::Busy => "Busy",
            ProcClass::Idle => "Idle",
            ProcClass::Normal => "Normal",
        }
    }
}

struct ClassifyCtx<'a> {
    cfg: &'a Config,
    rules: &'a Rules,
    foreground_pid: Option<u32>,
    fg_tree: HashSet<u32>,
    ai_busy_tree: HashSet<u32>,
    comfy_port_pid: Option<u32>,
    comfy_queue_busy: bool,
    self_pid: u32,
    self_session: u32,
}

#[derive(Debug, Clone)]
struct Classification {
    class: ProcClass,
    reason: String,
    trim_deny: bool,
    trim_allow: bool,
}

fn protect_rule_matches(rule: &ProtectRule, info: &ProcInfo) -> bool {
    if rule.is_empty_matcher() {
        return false;
    }
    if !rule.name.is_empty() && !glob_match(&rule.name, &info.name) {
        return false;
    }
    if let Some(needle) = &rule.cmdline_contains
        && !needle.is_empty()
        && !info.cmdline.to_lowercase().contains(&needle.to_lowercase())
    {
        return false;
    }
    if let Some(needle) = &rule.exe_contains
        && !needle.is_empty()
        && !info.exe.to_lowercase().contains(&needle.to_lowercase())
    {
        return false;
    }
    true
}

fn ai_rule_matches(rule: &AiRule, info: &ProcInfo) -> bool {
    if rule.name.is_none() && rule.cmdline_contains.is_none() {
        return false;
    }
    if let Some(pattern) = &rule.name
        && (pattern.is_empty() || !glob_match(pattern, &info.name))
    {
        return false;
    }
    if let Some(needle) = &rule.cmdline_contains {
        if needle.is_empty() {
            return false;
        }
        let cmd = info.cmdline.to_lowercase();
        let needle_lc = needle.to_lowercase();
        if needle_lc == "main.py" {
            // 对 python + main.py 要求同时带有 ComfyUI 常见启动参数，避免误伤普通 main.py 脚本
            let comfy_flag = cmd.contains("comfyui")
                || cmd.contains("--listen")
                || cmd.contains("--port")
                || cmd.contains("8188");
            if !(cmd.contains("main.py") && comfy_flag) {
                return false;
            }
        } else if !cmd.contains(&needle_lc) {
            return false;
        }
    }
    true
}

fn classify_ai_hit(info: &ProcInfo, cfg: &Config, rules: &Rules, comfy_port_pid: Option<u32>) -> bool {
    if !cfg.ai_protect_enable {
        return false;
    }
    if comfy_port_pid == Some(info.pid) {
        return true;
    }
    rules.ai.iter().any(|r| ai_rule_matches(r, info))
}

/// 是否命中 ComfyUI 画像（用于协作释放 /queue + /free）：
/// 支持监听端口 PID、comfyui*.exe、命令行含 comfyui 或 main.py + (--listen/--port/8188)、
/// 以及用户 `rules.json` 自定义的 ComfyUI AI 规则。
fn is_comfyui_profile(info: &ProcInfo, comfy_port_pid: Option<u32>, rules: &Rules) -> bool {
    if comfy_port_pid == Some(info.pid) {
        return true;
    }
    if glob_match("comfyui*.exe", &info.name) {
        return true;
    }
    let cmd = info.cmdline.to_lowercase();
    if !cmd.is_empty() {
        if cmd.contains("comfyui") {
            return true;
        }
        if cmd.contains("main.py")
            && (cmd.contains("--listen") || cmd.contains("--port") || cmd.contains("8188"))
        {
            return true;
        }
    }
    // 尊重 rules.json 自定义 AI 规则中指向 comfy/main.py 的条目
    rules.ai.iter().any(|r| {
        r.cmdline_contains
            .as_deref()
            .is_some_and(|n| {
                let nl = n.to_lowercase();
                nl.contains("comfy") || nl.contains("main.py")
            })
            && ai_rule_matches(r, info)
    })
}

/// 返回内建规则计数 `(protect_count, ai_count)`（供 UI 规则抽屉展示速览）。
pub fn builtin_rule_stats() -> (usize, usize) {
    let b = Rules::builtin();
    (b.protect.len(), b.ai.len())
}

/// mmap / 常驻大模型权重宿主进程：GGUF/.rad/权重映射在 Windows 里记为共享/文件后备页，
/// 空闲时做 `EmptyWorkingSet` 会把权重踢出 RAM 造成下次推理重新读盘，默认保护免修剪且免 EcoQoS 节流。
fn is_mmap_model_profile(info: &ProcInfo) -> bool {
    const PATTERNS: &[&str] = &[
        // Brilliance (Radiance) / Strata (PolyStrata) / KVMem / llama.cpp / Ollama
        "radiance*.exe",
        "rad-sidecar*.exe",
        "rad-drafter*.exe",
        "strata*.exe",
        "polystrata*.exe",
        "llama-server*.exe",
        "llama-cli*.exe",
        "llama-bench*.exe",
        "llama-kvmem*.exe",
        "llama-mtmd*.exe",
        "llama-swap*.exe",
        "ik_llama*.exe",
        "ollama*.exe",
        // 其他主流原生 mmap 推理宿主
        "koboldcpp*.exe",
        "llmster*.exe",
        "local-ai*.exe",
        "sd.exe",
        "sd-server*.exe",
        "sd-cli*.exe",
        "whisper-server*.exe",
        "whisper-cli*.exe",
    ];
    if PATTERNS.iter().any(|p| glob_match(p, &info.name)) {
        return true;
    }
    // Python 进程内直载模型权重的推理服务端（如 Strata/PolyStrata `serve.server --engine strata`、vLLM、SGLang、ExLlama、TabbyAPI）
    if glob_match("python*.exe", &info.name) && !info.cmdline.is_empty() {
        let cmd = info.cmdline.to_lowercase();
        const PY_MODEL_SERVERS: &[&str] = &[
            "polystrata",
            "--engine strata",
            "strata_server",
            "vllm",
            "sglang",
            "exllama",
            "tabbyapi",
        ];
        if PY_MODEL_SERVERS.iter().any(|k| cmd.contains(k)) {
            return true;
        }
    }
    false
}

/// 基于 `ppid` 沿父子关系 BFS 收集后代 PID（跳过 0/4 与通用系统外壳，防止扩散到整个桌面）。
fn collect_descendants(processes: &[ProcInfo], roots: &[u32], skip_shells: bool) -> HashSet<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut names: HashMap<u32, String> = HashMap::with_capacity(processes.len());
    for p in processes {
        names.insert(p.pid, p.name.to_ascii_lowercase());
        if p.ppid != 0 && p.ppid != p.pid {
            children.entry(p.ppid).or_default().push(p.pid);
        }
    }
    let mut out = HashSet::new();
    let mut q = VecDeque::new();
    for &r in roots {
        if r == 0 || r == 4 {
            continue;
        }
        if skip_shells
            && names
                .get(&r)
                .is_some_and(|n| NON_PROPAGATING_SHELLS.contains(&n.as_str()))
        {
            continue;
        }
        if out.insert(r) {
            q.push_back(r);
        }
    }
    while let Some(cur) = q.pop_front() {
        if let Some(kids) = children.get(&cur) {
            for &kid in kids {
                if out.insert(kid) {
                    q.push_back(kid);
                }
            }
        }
    }
    out
}

fn build_classify_ctx<'a>(
    inv: &Inventory,
    cfg: &'a Config,
    rules: &'a Rules,
    self_pid: u32,
    self_session: u32,
    comfy_port_pid: Option<u32>,
    comfy_queue_busy: bool,
) -> ClassifyCtx<'a> {
    let mut fg_roots = Vec::new();
    if let Some(fg) = inv.foreground_pid {
        fg_roots.push(fg);
    }
    for p in &inv.processes {
        if p.is_foreground && !fg_roots.contains(&p.pid) {
            fg_roots.push(p.pid);
        }
    }
    let fg_tree = collect_descendants(&inv.processes, &fg_roots, true);

    // 找出所有处于活跃/忙碌状态的 AI 根进程（综合 CPU / I/O 吞吐 / 内存增长 / ComfyUI /queue 队列），
    // 将其整棵子进程树纳入 AiBusy 保护（修复 P1-05）。
    let mut ai_busy_roots = Vec::new();
    for p in &inv.processes {
        if classify_ai_hit(p, cfg, rules, comfy_port_pid) {
            let busy = p.cpu_percent >= cfg.cpu_busy_percent as f32 || p.io_active;
            let idle = p.idle_seconds >= cfg.idle_seconds as u64;
            let queue_busy = comfy_queue_busy && is_comfyui_profile(p, comfy_port_pid, rules);
            if busy || !idle || queue_busy {
                ai_busy_roots.push(p.pid);
            }
        }
    }
    let ai_busy_tree = collect_descendants(&inv.processes, &ai_busy_roots, true);

    ClassifyCtx {
        cfg,
        rules,
        foreground_pid: inv.foreground_pid,
        fg_tree,
        ai_busy_tree,
        comfy_port_pid,
        comfy_queue_busy,
        self_pid,
        self_session,
    }
}

/// 按优先级分类：System > Self > Protected > AiBusy > Foreground > AiIdle > Busy > Idle > Normal。
fn classify(info: &ProcInfo, ctx: &ClassifyCtx) -> Classification {
    let lname = info.name.to_ascii_lowercase();
    let ai_hit = classify_ai_hit(info, ctx.cfg, ctx.rules, ctx.comfy_port_pid);
    let trim_deny = ctx
        .rules
        .trim_deny
        .iter()
        .any(|p| !p.is_empty() && glob_match(p, &info.name));
    let trim_allow = ctx
        .rules
        .trim_allow
        .iter()
        .any(|p| !p.is_empty() && glob_match(p, &info.name));

    let mk = |class: ProcClass, reason: String| Classification {
        class,
        reason,
        trim_deny,
        trim_allow,
    };

    // 1) System：pid 0/4、session 0、非当前会话、关键进程名
    if info.pid == 0 || info.pid == 4 {
        return mk(ProcClass::System, "system_pid".to_string());
    }
    if info.session_id == 0 {
        return mk(ProcClass::System, "session0".to_string());
    }
    if ctx.self_session != 0 && info.session_id != ctx.self_session {
        return mk(ProcClass::System, "other_session".to_string());
    }
    if SYSTEM_CRITICAL_NAMES.contains(&lname.as_str()) {
        return mk(ProcClass::System, "critical_process".to_string());
    }

    // 2) Self：自身 PID 或本工具进程名
    if info.pid == ctx.self_pid || SELF_NAMES.contains(&lname.as_str()) {
        return mk(ProcClass::SelfProc, "self".to_string());
    }

    // 3) Protected（优先于 Foreground，防止受保护进程处于前台时被 trim_allow 绕过）
    if let Some(rule) = ctx.rules.protect.iter().find(|r| protect_rule_matches(r, info)) {
        let reason = if rule.reason.is_empty() {
            "protected_list".to_string()
        } else {
            format!("protected:{}", rule.reason)
        };
        return mk(ProcClass::Protected, reason);
    }
    // 对无法读到命令行的 node.exe 做保守保护（防非提权/受限权限下误伤 DSH）
    if lname == "node.exe" && info.cmdline.is_empty() {
        return mk(ProcClass::Protected, "protected:DSH runtime (node)".to_string());
    }

    let busy = info.cpu_percent >= ctx.cfg.cpu_busy_percent as f32;
    let idle = info.idle_seconds >= ctx.cfg.idle_seconds as u64;

    // 4) AiBusy（优先于 Foreground；综合队列/CPU/I/O/活跃期与父进程树继承，修复 P1-05）
    if ai_hit {
        if ctx.comfy_queue_busy && is_comfyui_profile(info, ctx.comfy_port_pid, ctx.rules) {
            return mk(ProcClass::AiBusy, "ai_queue_busy".to_string());
        }
        if busy {
            return mk(ProcClass::AiBusy, "ai_busy".to_string());
        }
        if info.io_active {
            return mk(ProcClass::AiBusy, "ai_io_active".to_string());
        }
        if !idle {
            return mk(ProcClass::AiBusy, "ai_active".to_string());
        }
    }
    // 独立判断（不再放在 else if 中）：即便子进程本身也命中 AI 画像且表面空闲，只要父进程 AiBusy 仍必须继承保护
    if ctx.ai_busy_tree.contains(&info.pid) {
        return mk(ProcClass::AiBusy, "ai_busy_child".to_string());
    }

    // 5) Foreground：当前前台窗口及其非壳子进程树
    if info.is_foreground || ctx.foreground_pid == Some(info.pid) {
        return mk(ProcClass::Foreground, "foreground".to_string());
    }
    if ctx.fg_tree.contains(&info.pid) {
        return mk(ProcClass::Foreground, "foreground_child".to_string());
    }

    // 6) AiIdle：命中 AI 画像且闲够时长（且不在前台）
    if ai_hit {
        return mk(ProcClass::AiIdle, "ai_idle".to_string());
    }

    // 7) Busy / 8) Idle / 9) Normal
    if busy {
        return mk(ProcClass::Busy, "cpu_busy".to_string());
    }
    if info.io_active {
        return mk(ProcClass::Busy, "io_busy".to_string());
    }
    if idle {
        return mk(ProcClass::Idle, "idle".to_string());
    }
    mk(ProcClass::Normal, "active".to_string())
}

// ---------------------------------------------------------------------------
// 计划（只读，单遍预分类）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrimKind {
    SharedDominant,
    Full,
}

impl TrimKind {
    pub fn action(self) -> &'static str {
        match self {
            TrimKind::SharedDominant => "trim_shared",
            TrimKind::Full => "trim_full",
        }
    }
}

/// 预览冻结的逐进程动作上限：从预览执行时只允许保持、降级（Full → SharedDominant → None，卸模型 → 仅清缓存）或跳过，
/// 严禁悄然升级动作强度或新增未预览对象（修复 P2-04）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreviewActionCap {
    pub max_trim: Option<TrimKind>,
    pub allow_cooperative: bool,
    pub allow_unload_models: bool,
}

/// 清理终态分类：显式区分成功、部分失败、失败、空操作（无可清理项）与按规则跳过（修复 P2-06）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CleanStatus {
    #[default]
    Ok,
    Partial,
    Failed,
    NoOp,
    Skipped,
}

impl CleanStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Partial => "partial",
            Self::Failed => "failed",
            Self::NoOp => "no_op",
            Self::Skipped => "skipped",
        }
    }
}

/// 强类型共享预览候选行（供 UI 预览与执行层共用，根除 JSON 字段名错位 P1-01）。
#[derive(Debug, Clone)]
pub struct PlanCandidate {
    pub pid: u32,
    pub creation_time: u64,
    pub name: String,
    pub class: String,
    pub ws_bytes: u64,
    pub private_ws_bytes: u64,
    pub shared_ratio_pct: f64,
    pub trim_kind: Option<TrimKind>,
    pub cooperative: bool,
    pub cooperative_unload_models: bool,
}

/// 强类型共享清理计划快照（预览展示与「按此方案执行」唯一数据源，修复 P1-01/P1-02/P2-04）。
#[derive(Debug, Clone)]
pub struct PlanSnapshot {
    pub profile: CleanProfile,
    pub profile_label: String,
    pub kernel_actions: Vec<String>,
    /// 本方案是否勾选了内核「全局工作集清空 (0x01)」——该动作无法按逐进程名单排除 AI / 受保护进程。
    pub global_ws_bypasses_protection: bool,
    pub auto_skip_reason: Option<String>,
    pub candidates: Vec<PlanCandidate>,
    pub skipped_count: usize,
    pub bounce_skipped_count: usize,
    pub protected_count: usize,
    pub protected_names: Vec<String>,
    pub estimated_reclaimable_bytes: u64,
    pub estimated_shared_bytes: u64,
}

impl PlanSnapshot {
    /// 导出本计划已预览的逐进程动作上限映射（执行时只允许保持、降级或跳过，绝不升级动作或新增对象）。
    pub fn action_caps(&self) -> HashMap<(u32, u64), PreviewActionCap> {
        self.candidates
            .iter()
            .map(|c| {
                (
                    (c.pid, c.creation_time),
                    PreviewActionCap {
                        max_trim: c.trim_kind,
                        allow_cooperative: c.cooperative,
                        allow_unload_models: c.cooperative && c.cooperative_unload_models,
                    },
                )
            })
            .collect()
    }
}

/// 强类型前端状态摘要（直接由 `policy` 产出，消除 `AiBusy` vs `ai_busy` 等手工 JSON 错配 P2-01）。
#[derive(Debug, Clone, Default)]
pub struct StatusSnapshot {
    pub elevated: bool,
    pub total_procs: usize,
    pub protected_count: usize,
    pub ai_busy_count: usize,
    pub ai_idle_count: usize,
    pub reclaimable_bytes: u64,
    pub bounce_cooled_count: usize,
    pub rules_source: String,
    pub rules_note: String,
    pub energy_status: String,
    pub energy_throttled_count: usize,
    pub energy_whitelist_count: usize,
    pub energy_blacklist_count: usize,
    pub agent_listening: bool,
    pub agent_error: Option<String>,
    pub token_ready: bool,
    pub guard: crate::guard::GuardSnapshot,
}

/// 诚实五维清理结果报告（区分物理可用增量、工作集回落、系统与目标进程提交量变化、缺页、空操作与失败明细）。
#[derive(Debug, Clone, Default)]
pub struct CleanOutcome {
    pub ok: bool,
    pub executed: bool,
    pub no_op: bool,
    pub status: CleanStatus,
    pub profile_label: String,
    pub physical_freed_bytes: u64,
    pub ws_reclaimed_bytes: u64,
    pub system_commit_delta_bytes: i64,
    pub target_private_commit_delta_bytes: i64,
    pub page_fault_delta: i64,
    pub trims_ok: u32,
    /// 进入修剪执行阶段、被策略闸门判定跳过（小工作集/共享占比/私有页上限）或安全跳过（已退出/身份变化）的数量。
    pub trims_skipped: u32,
    pub trims_failed: u32,
    /// 每个进入修剪执行阶段的进程恰一行（成功/跳过/真实失败），已脱敏单行中文，长度 == trims_ok+trims_skipped+trims_failed。
    pub trim_details: Vec<String>,
    pub coop_ok: u32,
    pub coop_failed: u32,
    pub kernel_ok: u32,
    /// 仅计内核区域跳过（跨会话闸门跳过 + 版本门控不支持），不计入 kernel_failures。
    pub kernel_skipped: u32,
    pub kernel_skip_reason: Option<String>,
    /// 内核已真实执行但跨会话共享状态写入失败（不算失败也不算跳过，仅显式告警）。
    pub kernel_state_write_failed: bool,
    pub kernel_failures: u32,
    pub auto_skipped: Option<String>,
    pub error: Option<String>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
struct PlannedItem {
    pid: u32,
    name: String,
    creation_time: u64,
    bypass_min_ws: bool,
    class: ProcClass,
    actions: Vec<&'static str>,
    reason: String,
    ws: u64,
    private_ws: u64,
    shared_ws: u64,
    shared_ratio: f64,
    reclaimable_bytes: u64,
    trim_kind: Option<TrimKind>,
    cooperative: bool,
    cooperative_unload_models: bool,
}

#[derive(Debug, Clone)]
struct SkippedItem {
    pid: u32,
    name: String,
    reason: String,
}

#[derive(Debug, Clone, Default)]
struct ProtectedSummary {
    count: u32,
    by_class: BTreeMap<String, u32>,
    by_reason: BTreeMap<String, u32>,
    names: Vec<String>,
}

impl ProtectedSummary {
    fn add(&mut self, class: ProcClass, reason: &str, name: &str) {
        self.count += 1;
        *self.by_class.entry(class.as_str().to_string()).or_insert(0) += 1;
        *self.by_reason.entry(reason.to_string()).or_insert(0) += 1;
        if self.names.len() < 60 && !self.names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            self.names.push(name.to_string());
        }
    }
}

#[derive(Debug, Clone)]
struct PlanOpts {
    mode: Mode,
    /// 自动清理触发类型（区分水位与定时触发；`None` 且 `mode==Auto` 时默认按 `Threshold` 兼容旧 API）。
    auto_trigger: AutoTrigger,
    /// 若设置则直接采用场景配置中的 8 区域掩码，彻底解除固定模式掩码限制。
    kernel_mask_override: Option<u32>,
    /// 若设置则直接决定是否允许私有主导进程修剪（不再强绑 Deep）。
    allow_private_override: Option<bool>,
    /// 是否允许修剪空闲 AI 模型权重宿主（与私有页修剪彻底解耦，修复 P1-03）。
    allow_ai_weight_trim: bool,
    /// 是否允许 `AiIdle` 进程进入修剪/协作候选（传统 light=false，场景模式按开关独立生效）。
    allow_ai_idle: bool,
    allow_process_trim: bool,
    allow_cooperative: bool,
    /// 是否允许协作释放同时请求卸载模型（默认 false：仅释放缓存，修复 P1-02）。
    allow_cooperative_unload_models: bool,
    self_pid: u32,
    self_session: u32,
    auto_cooldown_active: bool,
    ai_busy_blocks_auto: bool,
    comfy_port_pid: Option<u32>,
    comfy_queue_busy: bool,
    /// 回涨学习冷却集合 `(pid, creation_time)`。
    bounce_cooled: HashSet<(u32, u64)>,
    /// 预览后执行动作级冻结上限：只允许保持、降级或跳过，绝不升级动作或新增对象（修复 P2-04）。
    preview_caps: Option<HashMap<(u32, u64), PreviewActionCap>>,
    /// 自动清理专用：当前处于“真实权限拒绝”有限退避窗内的进程身份集合；手动/预览入口恒为空。
    denied_backoff: HashSet<(u32, u64)>,
}

#[derive(Debug, Clone)]
struct Plan {
    mode: Mode,
    mask: u32,
    allow_private: bool,
    allow_ai_weight_trim: bool,
    allow_process_trim: bool,
    allow_cooperative: bool,
    auto_skip_reason: Option<String>,
    items: Vec<PlannedItem>,
    skipped: Vec<SkippedItem>,
    protected: ProtectedSummary,
    estimated_reclaimable_bytes: u64,
    estimated_shared_bytes: u64,
}

fn shared_ratio_display(ws: u64, shared: u64) -> f64 {
    (shared_ratio_raw(ws, shared) * 10.0).round() / 10.0
}

/// 纯函数：单遍预分类并构造清理计划（不读全局状态、不产生副作用）。
fn build_plan(inv: &Inventory, cfg: &Config, rules: &Rules, opts: &PlanOpts) -> Plan {
    let requested = opts.mode;
    let eff = requested.effective();
    let mask = opts.kernel_mask_override.unwrap_or_else(|| mode_mask(requested));
    // 解除 Deep 强绑定：Standard/Deep/Auto 及所有场景均独立尊重 allow_private / cfg.trim_allow_private
    let allow_private = opts
        .allow_private_override
        .unwrap_or_else(|| eff != Mode::Light && cfg.trim_allow_private);
    let coop_effective = opts.allow_cooperative && cfg.cooperative_release_enable && opts.allow_ai_idle;

    let ctx = build_classify_ctx(
        inv,
        cfg,
        rules,
        opts.self_pid,
        opts.self_session,
        opts.comfy_port_pid,
        opts.comfy_queue_busy,
    );
    // 单遍预分类：避免后续 auto 检查 / trim 管道 / 协作管道重复调用 3 次 classify
    let classes: Vec<Classification> = inv.processes.iter().map(|p| classify(p, &ctx)).collect();

    let effective_trigger = match opts.auto_trigger {
        AutoTrigger::None if requested == Mode::Auto => AutoTrigger::Threshold,
        other => other,
    };
    let auto_skip_reason = match effective_trigger {
        AutoTrigger::None => None,
        AutoTrigger::Threshold => {
            if !cfg.smart_clean_enable {
                Some("auto_skipped:smart_clean_disabled".to_string())
            } else if inv.physical_percent < cfg.autoreduct_value as f32 {
                Some("auto_skipped:below_threshold".to_string())
            } else if opts.ai_busy_blocks_auto
                && classes.iter().any(|c| c.class == ProcClass::AiBusy)
            {
                Some("auto_skipped:ai_busy".to_string())
            } else if opts.auto_cooldown_active {
                Some("auto_skipped:cooldown".to_string())
            } else {
                None
            }
        }
        AutoTrigger::Interval => {
            // 定时自动清理绕过水位门控（修复 P1-01），仍严格遵守 AI 忙碌暂停与冷却保护
            if opts.ai_busy_blocks_auto && classes.iter().any(|c| c.class == ProcClass::AiBusy) {
                Some("auto_skipped:ai_busy".to_string())
            } else if opts.auto_cooldown_active {
                Some("auto_skipped:cooldown".to_string())
            } else {
                None
            }
        }
    };

    let mut protected = ProtectedSummary::default();
    let mut skipped: Vec<SkippedItem> = Vec::new();
    let mut trim_items: Vec<PlannedItem> = Vec::new();
    let min_ws_bytes = cfg.min_trim_working_set_mb as u64 * 1024 * 1024;
    let max_safe_private_bytes = cfg.max_safe_private_ws_mb as u64 * 1024 * 1024;

    // —— 管道 1：逐进程修剪候选 ——
    for (p, cls) in inv.processes.iter().zip(classes.iter()) {
        let hard_blocked = matches!(
            cls.class,
            ProcClass::System | ProcClass::SelfProc | ProcClass::Protected | ProcClass::AiBusy
        );
        if hard_blocked {
            let reason = if cls.trim_deny { "trim_deny" } else { cls.reason.as_str() };
            protected.add(cls.class, reason, &p.name);
            continue;
        }
        if cls.trim_deny {
            protected.add(cls.class, "trim_deny", &p.name);
            continue;
        }
        // 用户显式点名（trim_allow）对非硬保护、非 trim_deny 进程一致生效（无论空闲与否）
        let named = cls.trim_allow;
        let class_ok = named || matches!(cls.class, ProcClass::Idle | ProcClass::AiIdle);
        if !class_ok {
            protected.add(cls.class, &cls.reason, &p.name);
            continue;
        }
        // 身份不可核实（采样时读不到创建时间）：绝不进入执行阶段，规划期即排除，不计入执行期统计
        if p.creation_time == 0 {
            skipped.push(SkippedItem {
                pid: p.pid,
                name: p.name.clone(),
                reason: "identity_unverifiable".into(),
            });
            continue;
        }
        if cls.class == ProcClass::AiIdle && !opts.allow_ai_idle && !named {
            skipped.push(SkippedItem {
                pid: p.pid,
                name: p.name.clone(),
                reason: "ai_idle_requires_standard".into(),
            });
            continue;
        }
        // 修复 P1-03：AI 模型权重保护与私有页修剪彻底解耦！
        // 除非显式启用 allow_ai_weight_trim 或用户在 rules.json 点名 trim_allow，否则空闲 mmap 模型宿主永不踢出权重。
        if cls.class == ProcClass::AiIdle
            && is_mmap_model_profile(p)
            && !named
            && !opts.allow_ai_weight_trim
        {
            skipped.push(SkippedItem {
                pid: p.pid,
                name: p.name.clone(),
                reason: "ai_mmap_model_protected".into(),
            });
            continue;
        }
        // P3 #5 回涨学习防抖冷却：刚修剪完立刻回涨的进程自动跳过，避免无意义缺页与 I/O
        if !named && opts.bounce_cooled.contains(&(p.pid, p.creation_time)) {
            skipped.push(SkippedItem {
                pid: p.pid,
                name: p.name.clone(),
                reason: "bounce_back_cooldown".into(),
            });
            continue;
        }
        // 自动清理：对持续“真实权限拒绝”的进程按身份 (pid, creation_time) 有限退避，到期自动恢复；
        // 手动/预览入口 opts.denied_backoff 恒为空不受影响；PID 复用时 creation_time 不同不会命中旧条目。
        if opts.denied_backoff.contains(&(p.pid, p.creation_time)) {
            skipped.push(SkippedItem {
                pid: p.pid,
                name: p.name.clone(),
                reason: "trim_denied_backoff".into(),
            });
            continue;
        }
        // 修复 P2-04：从预览方案执行时，动作级冻结——禁止新增未预览进程，也禁止把无修剪/共享主导升级为完整修剪
        let cap_max_trim = if let Some(caps) = &opts.preview_caps {
            match caps.get(&(p.pid, p.creation_time)) {
                None => {
                    skipped.push(SkippedItem {
                        pid: p.pid,
                        name: p.name.clone(),
                        reason: "not_in_preview".into(),
                    });
                    continue;
                }
                Some(cap) => match cap.max_trim {
                    None => {
                        skipped.push(SkippedItem {
                            pid: p.pid,
                            name: p.name.clone(),
                            reason: "preview_forbids_trim".into(),
                        });
                        continue;
                    }
                    Some(max_k) => Some(max_k),
                },
            }
        } else {
            None
        };

        if !opts.allow_process_trim {
            skipped.push(SkippedItem { pid: p.pid, name: p.name.clone(), reason: "process_trim_disabled".into() });
            continue;
        }
        if !cfg.idle_trim_enable && !named {
            skipped.push(SkippedItem { pid: p.pid, name: p.name.clone(), reason: "idle_trim_disabled".into() });
            continue;
        }
        if p.ws_bytes == 0 {
            skipped.push(SkippedItem { pid: p.pid, name: p.name.clone(), reason: "no_memory_data".into() });
            continue;
        }
        if p.ws_bytes < min_ws_bytes && !named {
            skipped.push(SkippedItem { pid: p.pid, name: p.name.clone(), reason: "skipped_small".into() });
            continue;
        }

        let ratio_disp = shared_ratio_display(p.ws_bytes, p.shared_ws_bytes);
        let kind = match shared_gate_allows(
            p.ws_bytes,
            p.shared_ws_bytes,
            p.private_ws_bytes,
            cfg.shared_ratio_threshold,
            max_safe_private_bytes,
        ) {
            Ok(()) => TrimKind::SharedDominant,
            Err(skip_reason) => {
                if allow_private {
                    if cap_max_trim == Some(TrimKind::SharedDominant) {
                        skipped.push(SkippedItem {
                            pid: p.pid,
                            name: p.name.clone(),
                            reason: "preview_cap_no_private_upgrade".into(),
                        });
                        continue;
                    }
                    TrimKind::Full
                } else {
                    skipped.push(SkippedItem {
                        pid: p.pid,
                        name: p.name.clone(),
                        reason: skip_reason.into(),
                    });
                    continue;
                }
            }
        };

        let reason = trim_reason(cls.class, kind, named);
        let reclaimable = match kind {
            TrimKind::SharedDominant => p.shared_ws_bytes,
            TrimKind::Full => p.ws_bytes,
        };
        trim_items.push(PlannedItem {
            pid: p.pid,
            name: p.name.clone(),
            creation_time: p.creation_time,
            bypass_min_ws: named,
            class: cls.class,
            actions: Vec::new(),
            reason,
            ws: p.ws_bytes,
            private_ws: p.private_ws_bytes,
            shared_ws: p.shared_ws_bytes,
            shared_ratio: ratio_disp,
            reclaimable_bytes: reclaimable,
            trim_kind: Some(kind),
            cooperative: false,
            cooperative_unload_models: false,
        });
    }

    trim_items.sort_by(|a, b| b.reclaimable_bytes.cmp(&a.reclaimable_bytes).then(a.pid.cmp(&b.pid)));
    if trim_items.len() > MAX_TRIMS_PER_CLEAN {
        for item in trim_items.drain(MAX_TRIMS_PER_CLEAN..) {
            skipped.push(SkippedItem { pid: item.pid, name: item.name.clone(), reason: "trim_cap_exceeded".into() });
        }
    }

    // —— 管道 2：协作释放（ComfyUI 已在规划前验过 /queue，空闲时发 /free）——
    for (p, cls) in inv.processes.iter().zip(classes.iter()) {
        if cls.class != ProcClass::AiIdle {
            continue;
        }
        if !is_comfyui_profile(p, opts.comfy_port_pid, rules) {
            continue;
        }
        if !opts.allow_ai_idle {
            continue;
        }
        let cap_allow_unload = if let Some(caps) = &opts.preview_caps {
            match caps.get(&(p.pid, p.creation_time)) {
                None => continue,
                Some(cap) if !cap.allow_cooperative => {
                    skipped.push(SkippedItem {
                        pid: p.pid,
                        name: p.name.clone(),
                        reason: "preview_forbids_cooperative".into(),
                    });
                    continue;
                }
                Some(cap) => cap.allow_unload_models,
            }
        } else {
            true
        };
        if !coop_effective {
            let reason = if !opts.allow_cooperative {
                "cooperative_disabled"
            } else {
                "cooperative_release_disabled"
            };
            skipped.push(SkippedItem { pid: p.pid, name: p.name.clone(), reason: reason.into() });
            continue;
        }
        let unload_models = opts.allow_cooperative_unload_models && cap_allow_unload;
        if let Some(item) = trim_items.iter_mut().find(|it| it.pid == p.pid) {
            item.cooperative = true;
            item.cooperative_unload_models = unload_models;
        } else {
            trim_items.push(PlannedItem {
                pid: p.pid,
                name: p.name.clone(),
                creation_time: p.creation_time,
                bypass_min_ws: false,
                class: cls.class,
                actions: Vec::new(),
                reason: "ai_idle_cooperative".to_string(),
                ws: p.ws_bytes,
                private_ws: p.private_ws_bytes,
                shared_ws: p.shared_ws_bytes,
                shared_ratio: shared_ratio_display(p.ws_bytes, p.shared_ws_bytes),
                reclaimable_bytes: 0,
                trim_kind: None,
                cooperative: true,
                cooperative_unload_models: unload_models,
            });
        }
    }

    let mut estimated_reclaimable_bytes = 0u64;
    let mut estimated_shared_bytes = 0u64;
    for item in trim_items.iter_mut() {
        if let Some(kind) = item.trim_kind {
            item.actions.push(kind.action());
            estimated_reclaimable_bytes = estimated_reclaimable_bytes.saturating_add(item.reclaimable_bytes);
            if kind == TrimKind::SharedDominant {
                estimated_shared_bytes = estimated_shared_bytes.saturating_add(item.shared_ws);
            }
        }
        if item.cooperative {
            item.actions.push("cooperative_free");
            if item.cooperative_unload_models {
                item.actions.push("cooperative_unload_models");
            }
            if item.reason != "ai_idle_cooperative" {
                item.reason.push_str("+cooperative");
            }
        }
    }

    Plan {
        mode: requested,
        mask,
        allow_private,
        allow_ai_weight_trim: opts.allow_ai_weight_trim,
        allow_process_trim: opts.allow_process_trim,
        allow_cooperative: coop_effective,
        auto_skip_reason,
        items: trim_items,
        skipped,
        protected,
        estimated_reclaimable_bytes,
        estimated_shared_bytes,
    }
}

fn trim_reason(class: ProcClass, kind: TrimKind, named: bool) -> String {
    if named {
        return match kind {
            TrimKind::SharedDominant => "trim_allow_shared_dominant".to_string(),
            TrimKind::Full => "trim_allow_private_trim_allowed".to_string(),
        };
    }
    match (class, kind) {
        (ProcClass::AiIdle, TrimKind::SharedDominant) => "ai_idle_shared_dominant".to_string(),
        (ProcClass::AiIdle, TrimKind::Full) => "ai_idle_private_trim_allowed".to_string(),
        (_, TrimKind::SharedDominant) => "idle_shared_dominant".to_string(),
        (_, TrimKind::Full) => "idle_private_trim_allowed".to_string(),
    }
}

fn plan_notes() -> Vec<&'static str> {
    vec![
        "kernel mask never includes WorkingSet; light (0xE6) also excludes StandbyList to avoid dropping preload caches",
        "execution order is trim -> cooperative release -> kernel clean last",
        "shared_dominant requires both shared_ratio >= SharedRatioThreshold AND private_ws <= MaxSafePrivateWsMb (EmptyWorkingSet trims all trimmable pages of the matched process)",
        "full trim (private-dominated) is controlled independently by TrimAllowPrivate (no longer locked to mode=deep); it may compress or page out private dirty pages",
        "mmap AI runtimes (Brilliance/Radiance/Strata/llama-server/ollama/koboldcpp/sd.exe) skip EmptyWorkingSet while AiIdle unless AllowAiWeightTrim=true",
        "cooperative release checks ComfyUI GET /queue for empty running+pending before POST /free (loopback only, unload_models=false by default)",
        "System/Self/Protected/AiBusy take precedence over Foreground and can never be bypassed by trim_allow",
    ]
}

fn plan_to_json(plan: &Plan, cfg: &Config, rules: &Rules) -> Value {
    let candidates: Vec<Value> = plan
        .items
        .iter()
        .map(|it| {
            json!({
                "pid": it.pid,
                "name": it.name,
                "class": it.class.as_str(),
                "actions": it.actions,
                "reason": it.reason,
                "ws": it.ws,
                "private_ws": it.private_ws,
                "shared_ws": it.shared_ws,
                "shared_ratio": it.shared_ratio,
                "reclaimable_bytes": it.reclaimable_bytes,
                "cooperative_unload_models": it.cooperative_unload_models,
            })
        })
        .collect();
    let skipped: Vec<Value> = plan
        .skipped
        .iter()
        .map(|s| json!({"pid": s.pid, "name": s.name, "reason": s.reason}))
        .collect();
    json!({
        "ok": true,
        "mode": plan.mode.as_str(),
        "mask": plan.mask,
        "kernel_actions": kernel_action_names(plan.mask),
        "allow_private": plan.allow_private,
        "allow_ai_weight_trim": plan.allow_ai_weight_trim,
        "allow_process_trim": plan.allow_process_trim,
        "allow_cooperative": plan.allow_cooperative,
        "would_execute": plan.auto_skip_reason.is_none(),
        "auto_skip_reason": plan.auto_skip_reason,
        "candidates": candidates,
        "skipped_processes": skipped,
        "protected_summary": {
            "count": plan.protected.count,
            "by_class": plan.protected.by_class,
            "by_reason": plan.protected.by_reason,
            "names": plan.protected.names,
        },
        "estimated_reclaimable_bytes": plan.estimated_reclaimable_bytes,
        "estimated_shared_bytes": plan.estimated_shared_bytes,
        "thresholds": {
            "shared_ratio_threshold": cfg.shared_ratio_threshold,
            "max_safe_private_ws_mb": cfg.max_safe_private_ws_mb,
            "min_trim_working_set_mb": cfg.min_trim_working_set_mb,
            "idle_seconds": cfg.idle_seconds,
            "cpu_busy_percent": cfg.cpu_busy_percent,
            "trim_allow_private": cfg.trim_allow_private,
            "idle_trim_enable": cfg.idle_trim_enable,
            "ai_protect_enable": cfg.ai_protect_enable,
            "cooperative_release_enable": cfg.cooperative_release_enable,
            "cooperative_unload_models": cfg.cooperative_unload_models,
            "smart_clean_enable": cfg.smart_clean_enable,
            "autoreduct_value": cfg.autoreduct_value,
            "agent_allow_deep": cfg.agent_allow_deep,
        },
        "rules_source": rules.source,
        "rules_note": rules.note,
        "notes": plan_notes(),
    })
}

// ---------------------------------------------------------------------------
// 运行时状态：统一快照缓存、最近一次清理摘要、并发互斥
// ---------------------------------------------------------------------------

struct SamplerRuntime {
    sampler: Sampler,
    cached: Option<(Instant, Arc<Inventory>)>,
}

static SAMPLER_RT: OnceLock<Mutex<SamplerRuntime>> = OnceLock::new();
static LAST_CLEAN: OnceLock<Mutex<Option<LastClean>>> = OnceLock::new();
static CLEAN_BUSY: AtomicBool = AtomicBool::new(false);
static BOUNCE_MAP: OnceLock<Mutex<HashMap<(u32, u64), BounceEntry>>> = OnceLock::new();
#[cfg(not(test))]
static AUTO_BACKOFF_UNTIL: AtomicI64 = AtomicI64::new(0);

#[derive(Debug, Clone)]
struct BounceEntry {
    last_trimmed_at: Instant,
    ws_before: u64,
    ws_after: u64,
    bounce_count: u32,
    cooldown_until: Option<Instant>,
}

const BOUNCE_DETECT_WINDOW: Duration = Duration::from_secs(60);
const BOUNCE_MIN_DROP_BYTES: u64 = 16 * 1024 * 1024;
const BOUNCE_BASE_COOLDOWN_SECS: u64 = 300;
const BOUNCE_MAX_COOLDOWN_SECS: u64 = 1800;

fn bounce_map() -> &'static Mutex<HashMap<(u32, u64), BounceEntry>> {
    BOUNCE_MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 统一清理互斥锁守卫（智能清理、场景清理、经典路径共用同一把锁，消除并发冲突 P2-08）。
pub struct CleanBusyGuard;
impl Drop for CleanBusyGuard {
    fn drop(&mut self) {
        CLEAN_BUSY.store(false, Ordering::SeqCst);
    }
}

/// 尝试获取全局清理互斥锁；已有清理任务进行中返回 `None`。
pub fn try_acquire_clean_lock() -> Option<CleanBusyGuard> {
    if CLEAN_BUSY.swap(true, Ordering::SeqCst) {
        None
    } else {
        Some(CleanBusyGuard)
    }
}

/// 记录刚修剪成功的进程工作集落差，用于后续识别快速回涨。
fn record_trimmed_for_bounce_at(
    pid: u32,
    creation_time: u64,
    ws_before: u64,
    ws_after: u64,
    now: Instant,
) {
    if creation_time == 0 || ws_before.saturating_sub(ws_after) < BOUNCE_MIN_DROP_BYTES {
        return;
    }
    let mut map = bounce_map().lock().unwrap_or_else(|e| e.into_inner());
    let entry = map.entry((pid, creation_time)).or_insert(BounceEntry {
        last_trimmed_at: now,
        ws_before,
        ws_after,
        bounce_count: 0,
        cooldown_until: None,
    });
    entry.last_trimmed_at = now;
    entry.ws_before = ws_before;
    entry.ws_after = ws_after;
}

// ---------------------------------------------------------------------------
// 自动清理：真实权限拒绝的有限退避（按进程身份，不误伤 PID 复用；手动清理不受限）
// 当前是否拦截（retry_after > now）与历史保留（last_denied_at + TTL / 容量上限）分离
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct DeniedBackoffEntry {
    /// 连续真实权限拒绝次数（历史保留期内不清零，用于指数升级）。
    denials: u32,
    /// 当前退避窗截止时刻：仅 `retry_after > now` 的条目参与“拦截”判定。
    retry_after: Instant,
    /// 最近一次真实权限拒绝时刻：历史保留期从此刻起算（到期只是“放行重试”，不删除历史）。
    last_denied_at: Instant,
}

static TRIM_DENIED_BACKOFF: OnceLock<Mutex<HashMap<(u32, u64), DeniedBackoffEntry>>> = OnceLock::new();

fn trim_denied_map() -> &'static Mutex<HashMap<(u32, u64), DeniedBackoffEntry>> {
    TRIM_DENIED_BACKOFF.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 第 `denials` 次连续真实权限拒绝后的退避秒数：60, 120, 240, 480, 900, 900, ...（有限封顶，到期恢复）。
fn denied_backoff_secs(denials: u32) -> u64 {
    let shift = denials.saturating_sub(1).min(4);
    (TRIM_DENIED_BACKOFF_BASE_SECS << shift).min(TRIM_DENIED_BACKOFF_MAX_SECS)
}

/// 清理“历史保留期”已过的条目（按 `last_denied_at` 计，与是否仍在拦截窗无关）。
/// 仍在保留期内的过期条目**保留**：自动任务只有在退避到期后才会重试，重试再次被拒时要靠这段历史升级退避。
fn trim_denied_prune(map: &mut HashMap<(u32, u64), DeniedBackoffEntry>, now: Instant) {
    let ttl = Duration::from_secs(TRIM_DENIED_HISTORY_TTL_SECS);
    map.retain(|_, v| v.retry_after > now || now.saturating_duration_since(v.last_denied_at) < ttl);
}

/// 淘汰至多 `want` 个“当前不拦截（retry_after <= now）且历史最旧”的条目，返回实际淘汰数。
/// 正在退避窗内的活跃条目永不被淘汰。
fn trim_denied_evict_expired(
    map: &mut HashMap<(u32, u64), DeniedBackoffEntry>,
    now: Instant,
    want: usize,
) -> usize {
    if want == 0 {
        return 0;
    }
    let mut evictable: Vec<((u32, u64), Instant)> = map
        .iter()
        .filter(|(_, v)| v.retry_after <= now)
        .map(|(k, v)| (*k, v.last_denied_at))
        .collect();
    evictable.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    let mut evicted = 0usize;
    for (k, _) in evictable {
        if evicted >= want {
            break;
        }
        if map.remove(&k).is_some() {
            evicted += 1;
        }
    }
    evicted
}

/// 记录一次真实权限拒绝（仅自动清理调用）：同一进程身份连续拒绝则指数延长，封顶 15 分钟。
/// 只清理保留期已过的历史；到期放行后的再次被拒仍按上次历史升级（不会从 60s 重来）。
///
/// 容量上限（`TRIM_DENIED_HISTORY_MAX_ENTRIES`）：
/// - 已存在身份：始终可更新（不新增条目，不淘汰任何活跃记录）；
/// - 新身份：容量已满时，只有存在“当前不拦截且已到期”的可淘汰历史才按旧策略腾位（历史最旧优先）；
///   若全部条目都在拦截中（可淘汰集为空），**拒绝收录**该新身份——不抹除已有活跃记录、不突破上限；
///   这只是一条退避记录缺失，不影响本次真实失败统计（调用方仍计 trims_failed 并记录明细）。
fn trim_denied_record(map: &mut HashMap<(u32, u64), DeniedBackoffEntry>, identity: (u32, u64), now: Instant) {
    if identity.1 == 0 {
        return; // 无创建时间无法区分 PID 复用，不建退避条目
    }
    trim_denied_prune(map, now);
    if let Some(entry) = map.get_mut(&identity) {
        // 已存在身份：即使容量已满且全部活跃也可继续升级历史
        entry.denials = entry.denials.saturating_add(1);
        entry.retry_after = now + Duration::from_secs(denied_backoff_secs(entry.denials));
        entry.last_denied_at = now;
        return;
    }
    if map.len() >= TRIM_DENIED_HISTORY_MAX_ENTRIES {
        // 需要腾出 (超出量 + 1) 个位置才能收录新身份；先确认可淘汰历史足够，再动手淘汰（不足则原样拒绝，不动表）
        let need = map.len().saturating_sub(TRIM_DENIED_HISTORY_MAX_ENTRIES) + 1;
        let evictable = map.values().filter(|v| v.retry_after <= now).count();
        if evictable < need {
            // 可淘汰集不足（典型：全部条目都在拦截中）→ 拒绝收录新增身份，已有活跃记录原样保留
            return;
        }
        if trim_denied_evict_expired(map, now, need) < need {
            return; // 防御：可淘汰数已核对，理论上不会发生
        }
    }
    map.insert(
        identity,
        DeniedBackoffEntry {
            denials: 1,
            retry_after: now + Duration::from_secs(denied_backoff_secs(1)),
            last_denied_at: now,
        },
    );
}

/// 查询当前仍在权限拒绝退避窗内的进程身份集合（只读语义：仅清理保留期已过的历史，
/// 到期放行不删除历史，供 `record_trim_denied_at` 升级连续拒绝次数）。
fn trim_denied_blocked(map: &mut HashMap<(u32, u64), DeniedBackoffEntry>, now: Instant) -> HashSet<(u32, u64)> {
    trim_denied_prune(map, now);
    map.iter()
        .filter(|(_, v)| v.retry_after > now)
        .map(|(k, _)| *k)
        .collect()
}

fn record_trim_denied_at(identity: (u32, u64), now: Instant) {
    if identity.1 == 0 {
        return;
    }
    let mut map = trim_denied_map().lock().unwrap_or_else(|e| e.into_inner());
    trim_denied_record(&mut map, identity, now);
}

fn clear_trim_denied(identity: (u32, u64)) {
    if identity.1 == 0 {
        return;
    }
    let mut map = trim_denied_map().lock().unwrap_or_else(|e| e.into_inner());
    map.remove(&identity);
}

/// 当前仍在权限拒绝退避窗内的进程身份集合（`plan_opts_for_profile` 用于规划期排除）。
/// 到期条目会“放行重试”但历史保留至 `TRIM_DENIED_HISTORY_TTL_SECS`，避免每次重试都从 60s 重来。
fn denied_backoff_identities_at(now: Instant) -> HashSet<(u32, u64)> {
    let mut map = trim_denied_map().lock().unwrap_or_else(|e| e.into_inner());
    trim_denied_blocked(&mut map, now)
}

/// 检查是否存在仍在 60 秒回涨观察窗内且尚未触发冷却的进程（用于后台托盘按需轻探针，零空转）。
fn has_active_bounce_watches_at(now: Instant) -> bool {
    let map = bounce_map().lock().unwrap_or_else(|e| e.into_inner());
    map.values().any(|entry| {
        now.duration_since(entry.last_trimmed_at) <= BOUNCE_DETECT_WINDOW
            && entry.cooldown_until.is_none_or(|u| u <= now)
    })
}

/// 仅对处于 60 秒回涨观察窗内的少数已修剪进程做定向轻量探针（不扫描全机进程，观察窗结束立即恢复零开销休眠；修复 P2-05）。
fn poll_active_bounce_watches_with<F>(now: Instant, mut probe_ws: F) -> bool
where
    F: FnMut(u32, u64) -> Option<u64>,
{
    let targets: Vec<(u32, u64)> = {
        let map = bounce_map().lock().unwrap_or_else(|e| e.into_inner());
        map.iter()
            .filter(|(_, entry)| {
                now.duration_since(entry.last_trimmed_at) <= BOUNCE_DETECT_WINDOW
                    && entry.cooldown_until.is_none_or(|u| u <= now)
            })
            .map(|(&k, _)| k)
            .collect()
    };
    if targets.is_empty() {
        return false;
    }
    let mut observations: Vec<((u32, u64), Option<u64>)> = Vec::with_capacity(targets.len());
    for (pid, ct) in targets {
        observations.push(((pid, ct), probe_ws(pid, ct)));
    }
    let mut map = bounce_map().lock().unwrap_or_else(|e| e.into_inner());
    for (k, ws_opt) in observations {
        match ws_opt {
            Some(cur_ws) => {
                if let Some(entry) = map.get_mut(&k) {
                    let within_detect =
                        now.duration_since(entry.last_trimmed_at) <= BOUNCE_DETECT_WINDOW;
                    let rebounded = entry.ws_before > 0
                        && cur_ws.saturating_mul(100) >= entry.ws_before.saturating_mul(75);
                    if within_detect && rebounded && entry.cooldown_until.is_none_or(|u| u <= now) {
                        entry.bounce_count = entry.bounce_count.saturating_add(1);
                        let shift = entry.bounce_count.saturating_sub(1).min(3);
                        let secs =
                            (BOUNCE_BASE_COOLDOWN_SECS << shift).min(BOUNCE_MAX_COOLDOWN_SECS);
                        entry.cooldown_until = Some(now + Duration::from_secs(secs));
                    }
                }
            }
            None => {
                map.remove(&k);
            }
        }
    }
    map.retain(|_, v| {
        now.duration_since(v.last_trimmed_at) < Duration::from_secs(2700)
            || v.cooldown_until.is_some_and(|u| u > now)
    });
    map.values().any(|entry| {
        now.duration_since(entry.last_trimmed_at) <= BOUNCE_DETECT_WINDOW
            && entry.cooldown_until.is_none_or(|u| u <= now)
    })
}

#[cfg(not(test))]
fn probe_process_ws_if_same(pid: u32, expected_ct: u64) -> Option<u64> {
    let h = crate::proc_util::open_query_limited(pid)?;
    let times = crate::proc_util::query_process_times(h.0)?;
    if expected_ct != 0 && times.creation_100ns != expected_ct {
        return None;
    }
    let mem = crate::proc_util::query_memory_counters(h.0)?;
    Some(mem.ws)
}

/// 评估回涨学习冷却：若某进程修剪后 60 秒内工作集回涨至原值 75% 以上，进入递进冷却（5→10→20→30 分钟）。
fn evaluate_bounce_cooldown(inv: &Inventory, enabled: bool) -> HashSet<(u32, u64)> {
    evaluate_bounce_cooldown_at(inv, enabled, Instant::now())
}

fn evaluate_bounce_cooldown_at(inv: &Inventory, enabled: bool, now: Instant) -> HashSet<(u32, u64)> {
    let mut cooled = HashSet::new();
    let mut map = bounce_map().lock().unwrap_or_else(|e| e.into_inner());
    let live: HashMap<(u32, u64), u64> = inv
        .processes
        .iter()
        .filter(|p| p.creation_time != 0)
        .map(|p| ((p.pid, p.creation_time), p.ws_bytes))
        .collect();
    // 清理已退出进程或超过 45 分钟的历史
    map.retain(|k, v| {
        live.contains_key(k)
            && (now.duration_since(v.last_trimmed_at) < Duration::from_secs(2700)
                || v.cooldown_until.is_some_and(|u| u > now))
    });
    for (k, entry) in map.iter_mut() {
        if let Some(&cur_ws) = live.get(k) {
            let within_detect = now.duration_since(entry.last_trimmed_at) <= BOUNCE_DETECT_WINDOW;
            let rebounded = entry.ws_before > 0
                && cur_ws.saturating_mul(100) >= entry.ws_before.saturating_mul(75);
            if within_detect && rebounded && entry.cooldown_until.is_none_or(|u| u <= now) {
                entry.bounce_count = entry.bounce_count.saturating_add(1);
                let shift = entry.bounce_count.saturating_sub(1).min(3);
                let secs = (BOUNCE_BASE_COOLDOWN_SECS << shift).min(BOUNCE_MAX_COOLDOWN_SECS);
                entry.cooldown_until = Some(now + Duration::from_secs(secs));
            }
        }
        if enabled && entry.cooldown_until.is_some_and(|u| u > now) {
            cooled.insert(*k);
        }
    }
    cooled
}

/// 规划前先验检查 ComfyUI `/queue`（修复 P1-05：队列忙碌时在逐进程修剪前就将 ComfyUI 标为 AiBusy）。
fn probe_comfy_queue_busy(
    inv: &Inventory,
    cfg: &Config,
    rules: &Rules,
    comfy_port_pid: Option<u32>,
) -> bool {
    if !cfg.ai_protect_enable {
        return false;
    }
    let has_comfy = inv
        .processes
        .iter()
        .any(|p| is_comfyui_profile(p, comfy_port_pid, rules));
    if !has_comfy {
        return false;
    }
    // 400ms 快速探针：仅当明确确认队列非空（Ok(false)）时标为忙碌；不可达时保持常规判断不阻塞
    matches!(comfy_check_queue_idle(&cfg.comfy_ui_url, 400), Ok(false))
}

fn sampler_rt() -> &'static Mutex<SamplerRuntime> {
    SAMPLER_RT.get_or_init(|| {
        Mutex::new(SamplerRuntime {
            sampler: Sampler::new(),
            cached: None,
        })
    })
}

fn last_clean_cell() -> &'static Mutex<Option<LastClean>> {
    LAST_CLEAN.get_or_init(|| Mutex::new(None))
}

/// 读取进程快照：`force_fresh=false` 时 500ms 内直接复用缓存帧（根治三方争抢 SAMPLER 与双采样）。
fn sample_inventory(cfg: &Config, force_fresh: bool) -> Arc<Inventory> {
    let mut rt = sampler_rt().lock().unwrap_or_else(|e| e.into_inner());
    if !force_fresh
        && let Some((ts, inv)) = &rt.cached
        && ts.elapsed() < SNAPSHOT_TTL
    {
        return Arc::clone(inv);
    }
    rt.sampler.set_busy_percent(cfg.cpu_busy_percent as f32);
    let inv = Arc::new(rt.sampler.sample());
    rt.cached = Some((Instant::now(), Arc::clone(&inv)));
    inv
}

fn self_session_from(inv: &Inventory, self_pid: u32) -> u32 {
    inv.processes
        .iter()
        .find(|p| p.pid == self_pid)
        .map(|p| p.session_id)
        .unwrap_or(0)
}

fn comfy_port_pid_for(cfg: &Config) -> Option<u32> {
    if !cfg.ai_protect_enable {
        return None;
    }
    comfy_port_from_url(&cfg.comfy_ui_url).and_then(listening_pid_for_tcp_port)
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LastClean {
    pub time_unix: i64,
    pub time_ms: u64,
    pub mode: String,
    pub reason: String,
    pub ok: bool,
    /// 与 CleanOutcome.status 同口径：ok / partial / failed / skipped / no_op。
    pub status: String,
    pub freed_bytes: u64,
    pub before_used: u64,
    pub after_used: u64,
    pub duration_ms: u64,
    pub trims_ok: u32,
    pub trims_skipped: u32,
    pub trims_failed: u32,
    pub trim_details: Vec<String>,
    pub trimmed_pids: Vec<u32>,
    pub cooperative_ok: bool,
    pub coop_ok: u32,
    pub coop_failed: u32,
    pub kernel_ok: u32,
    pub kernel_skipped: u32,
    pub kernel_skip_reason: Option<String>,
    pub kernel_state_write_failed: bool,
    pub kernel_failures: u32,
    pub elevated: bool,
}

/// 两个执行入口共用的唯一统计/判定/落账口径（逐进程修剪、协作释放、内核区域）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CleanTally {
    trims_ok: u32,
    trims_skipped: u32,
    trims_failed: u32,
    coop_ok: u32,
    coop_failed: u32,
    kernel_ok: u32,
    kernel_skipped: u32,
    kernel_failures: u32,
}

impl CleanTally {
    fn actual_success(&self) -> u32 {
        self.trims_ok
            .saturating_add(self.coop_ok)
            .saturating_add(self.kernel_ok)
    }

    fn real_failures(&self) -> u32 {
        self.trims_failed
            .saturating_add(self.coop_failed)
            .saturating_add(self.kernel_failures)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CleanVerdict {
    ok: bool,
    status: CleanStatus,
    executed: bool,
}

/// 统一判定（两入口与 LastClean/日志/JSON 共用唯一口径）：
/// - 有真实失败：有真实成功 → Partial，否则 Failed；ok=false；
/// - 无真实失败且有真实成功 → Ok；ok=true；
/// - 既无真实成功也无真实失败（全跳过/零动作）→ Skipped，ok=false，executed=false：
///   不冒充已清理，不写 LastClean/StatisticLastReduct，靠 next_auto_backoff_until 的 30s 退避防空转。
fn classify_clean_tally(t: &CleanTally) -> CleanVerdict {
    let actual_success = t.actual_success();
    let real_failures = t.real_failures();
    if real_failures > 0 {
        let status = if actual_success > 0 {
            CleanStatus::Partial
        } else {
            CleanStatus::Failed
        };
        CleanVerdict {
            ok: false,
            status,
            executed: true,
        }
    } else if actual_success > 0 {
        CleanVerdict {
            ok: true,
            status: CleanStatus::Ok,
            executed: true,
        }
    } else {
        CleanVerdict {
            ok: false,
            status: CleanStatus::Skipped,
            executed: false,
        }
    }
}

/// 由统一统计构造 LastClean（两入口共用，保证本地/API/日志/LastClean 字段完全同源）。
#[allow(clippy::too_many_arguments)]
fn build_last_clean(
    time_unix: i64,
    time_ms: u64,
    mode: &str,
    reason: &str,
    tally: &CleanTally,
    verdict: &CleanVerdict,
    trimmed_pids: Vec<u32>,
    trim_details: &[String],
    freed_bytes: u64,
    before_used: u64,
    after_used: u64,
    duration_ms: u64,
    kernel_skip_reason: Option<String>,
    kernel_state_write_failed: bool,
) -> LastClean {
    LastClean {
        time_unix,
        time_ms,
        mode: mode.to_string(),
        reason: reason.to_string(),
        ok: verdict.ok,
        status: verdict.status.as_str().to_string(),
        freed_bytes,
        before_used,
        after_used,
        duration_ms,
        trims_ok: tally.trims_ok,
        trims_skipped: tally.trims_skipped,
        trims_failed: tally.trims_failed,
        trim_details: trim_details.to_vec(),
        trimmed_pids,
        cooperative_ok: tally.coop_ok > 0,
        coop_ok: tally.coop_ok,
        coop_failed: tally.coop_failed,
        kernel_ok: tally.kernel_ok,
        kernel_skipped: tally.kernel_skipped,
        kernel_skip_reason,
        kernel_state_write_failed,
        kernel_failures: tally.kernel_failures,
        elevated: true,
    }
}

/// 逐项修剪汇总（含逐项明细，长度恒等于 ok+skipped+failed）。
#[derive(Debug, Clone, Default)]
struct TrimTally {
    ok: u32,
    skipped: u32,
    failed: u32,
    ws_reclaimed_bytes: u64,
    target_commit_delta: i64,
    page_fault_delta: i64,
    ok_pids: Vec<u32>,
    details: Vec<String>,
}

/// 两入口共用的修剪请求构造（规划闸门与执行闸门 100% 同口径）。
fn trim_request_for(
    item: &PlannedItem,
    kind: TrimKind,
    cfg: &Config,
    min_ws_bytes: u64,
    max_safe_private_bytes: u64,
) -> TrimRequest {
    TrimRequest {
        pid: item.pid,
        expected_name: Some(item.name.clone()),
        expected_creation_time: Some(item.creation_time),
        allow_private: kind == TrimKind::Full,
        min_ws_bytes,
        bypass_min_ws: item.bypass_min_ws,
        shared_ratio_threshold: cfg.shared_ratio_threshold,
        max_safe_private_ws_bytes: max_safe_private_bytes,
    }
}

/// 归并单个修剪结果（两入口共用）：
/// - 只有 outcome==Success 才计成功；Skipped（策略闸门/已退出/身份变化）与 Failed 分开计数；
/// - 回收量只在“成功且前后采样都已知”时累加：后采样失败绝不把 ws_after 当 0 虚报回收量，也不加入回涨观察；
/// - 自动清理仅对真实权限拒绝（is_permission_denied）按进程身份建立/延长有限退避；
///   成功或非权限结果清除该身份的旧退避；手动清理不建立也不延长退避。
fn apply_trim_result(
    tr: &TrimResult,
    identity: (u32, u64),
    is_auto: bool,
    tally: &mut TrimTally,
    now: Instant,
) {
    match tr.outcome {
        TrimOutcome::Success => {
            tally.ok = tally.ok.saturating_add(1);
            tally.ok_pids.push(tr.pid);
            if let (Some(before), Some(after)) = (tr.ws_before, tr.ws_after) {
                let drop = before.saturating_sub(after);
                tally.ws_reclaimed_bytes = tally.ws_reclaimed_bytes.saturating_add(drop);
                // 后采样成功（回收量可信）且身份可核对时才进入回涨观察
                if identity.1 != 0 {
                    record_trimmed_for_bounce_at(identity.0, identity.1, before, after, now);
                }
            }
            if let (Some(before), Some(after)) = (tr.private_commit_before, tr.private_commit_after) {
                tally.target_commit_delta = tally
                    .target_commit_delta
                    .saturating_add(after as i64 - before as i64);
            }
            if let (Some(before), Some(after)) = (tr.page_faults_before, tr.page_faults_after) {
                tally.page_fault_delta = tally
                    .page_fault_delta
                    .saturating_add(after as i64 - before as i64);
            }
            // 成功说明权限拒绝已解除：清除该身份的退避记录
            clear_trim_denied(identity);
        }
        TrimOutcome::Skipped => {
            tally.skipped = tally.skipped.saturating_add(1);
            if is_auto {
                // 执行期策略/安全跳过不是权限拒绝，也不延续旧的拒绝退避
                clear_trim_denied(identity);
            }
        }
        TrimOutcome::Failed => {
            tally.failed = tally.failed.saturating_add(1);
            if is_auto {
                if tr.is_permission_denied() {
                    record_trim_denied_at(identity, now);
                } else {
                    clear_trim_denied(identity);
                }
            }
        }
    }
    tally.details.push(tr.detail.clone());
}

/// 从内核报告汇总三类内核计数（两入口共用；闸门跳过时 steps 为空、skipped_regions>0，与不支持步骤不相交，不重复计数）。
fn summarize_kernel_report(report: &clean::CleanReport) -> (u32, u32, u32, Option<String>, bool) {
    let kernel_ok = report.steps.iter().filter(|s| s.ok).count() as u32;
    let kernel_failures = report
        .steps
        .iter()
        .filter(|s| !s.ok && s.status != clean::STATUS_NOT_SUPPORTED)
        .count() as u32;
    let unsupported = report.steps.iter().filter(|s| s.is_not_supported()).count() as u32;
    let kernel_skipped = report.skipped_regions.saturating_add(unsupported);
    let kernel_skip_reason = report.skip_reason_code().map(str::to_string);
    (
        kernel_ok,
        kernel_skipped,
        kernel_failures,
        kernel_skip_reason,
        report.state_write_failed(),
    )
}

pub fn last_clean() -> Option<LastClean> {
    last_clean_cell().lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn set_last_clean(lc: LastClean) {
    *last_clean_cell().lock().unwrap_or_else(|e| e.into_inner()) = Some(lc);
}

fn last_clean_json() -> Value {
    match last_clean() {
        Some(lc) => json!(lc),
        None => Value::Null,
    }
}

fn auto_cooldown_active() -> bool {
    let now = unix_secs();
    let recent = |ts: i64| ts > 0 && ts <= now && now - ts < AUTO_COOLDOWN_SECS as i64;
    if let Some(lc) = last_clean()
        && recent(lc.time_unix)
    {
        return true;
    }
    recent(crate::config::get_i64("StatisticLastReduct", 0))
}

// ---------------------------------------------------------------------------
// 后台自动清理线程（每秒产出 1 帧共享快照，零双采样）
// ---------------------------------------------------------------------------

#[cfg(not(test))]
static AUTO_STARTED: OnceLock<()> = OnceLock::new();

pub fn start_auto() {
    #[cfg(not(test))]
    {
        if AUTO_STARTED.set(()).is_err() {
            return;
        }
        let spawned = std::thread::Builder::new()
            .name("policy-auto".to_string())
            .spawn(auto_loop);
        if let Err(e) = spawned {
            crate::log::error(&format!("policy-auto thread spawn failed: {e}"));
        }
    }
}

/// 主动释放闲置快照缓存（窗口收至托盘且无自动清理/节能任务时调用，减少后台驻留内存）。
pub fn release_idle_cache() {
    if let Ok(mut rt) = sampler_rt().lock() {
        rt.cached = None;
    }
}

#[cfg(not(test))]
fn auto_loop() {
    loop {
        let mut active = false;
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(auto_tick));
        match outcome {
            Ok(is_active) => active = is_active,
            Err(payload) => {
                let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                    (*s).to_string()
                } else if let Some(s) = payload.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "unknown panic payload".to_string()
                };
                crate::log::error(&format!("policy-auto tick panic (ignored): {msg}"));
            }
        }
        // 闲置时退避至 2s 且跳过全机进程扫描，彻底降低后台内存抖动与 CPU 唤醒
        std::thread::sleep(Duration::from_secs(if active { 1 } else { 2 }));
    }
}

#[cfg(not(test))]
fn auto_tick() -> bool {
    let profile = crate::profiles::active_profile();
    let cfg = Config::for_profile(&profile);
    let elevated = crate::sysinfo::is_elevated();
    let auto_active = elevated && (profile.auto_threshold_enable || profile.auto_interval_enable);
    let energy_active = crate::energy::is_active();
    let now_inst = Instant::now();
    if !auto_active && !energy_active {
        // 即使主窗关闭且自动/节能关闭，若 60 秒观察窗内存在刚修剪的进程，仅定向轻量探测这几个 PID（绝不扫全机）
        if has_active_bounce_watches_at(now_inst) {
            let _ = poll_active_bounce_watches_with(now_inst, probe_process_ws_if_same);
        }
        // 无人需要 1s 进程快照：若缓存已过期超过 5 秒则释放，保持后台零残留快照
        if let Ok(mut rt) = sampler_rt().lock()
            && rt
                .cached
                .as_ref()
                .is_some_and(|(at, _)| at.elapsed() > Duration::from_secs(5))
        {
            rt.cached = None;
        }
        return false;
    }
    // 每秒仅采样一次并更新缓存，随后直接复用本帧快照完成回涨观察与自动清理门控
    let inv = sample_inventory(&cfg, true);
    if has_active_bounce_watches_at(now_inst) {
        let _ = evaluate_bounce_cooldown(&inv, profile.respect_bounce_cooldown);
    }
    if !auto_active {
        return true;
    }

    let now = unix_secs();
    let last_ts = last_clean()
        .map(|l| l.time_unix)
        .unwrap_or(0)
        .max(crate::config::get_i64("StatisticLastReduct", 0));
    let backoff_until = AUTO_BACKOFF_UNTIL.load(Ordering::SeqCst);

    if let AutoDecision::Trigger { trigger, reason } = decide_auto_trigger(
        &profile,
        inv.physical_percent,
        now,
        last_ts,
        auto_cooldown_active(),
        backoff_until,
    ) {
        let out = execute_profile_with_inv(&profile, reason, None, trigger, inv);
        let next_backoff = next_auto_backoff_until(now, &out);
        AUTO_BACKOFF_UNTIL.store(next_backoff, Ordering::SeqCst);
        if out.executed && crate::config::get_bool("BalloonCleanResults", true) {
            let msg = format!(
                "自动清理（{}）：物理释放 {} · 工作集回落 {}",
                out.profile_label,
                crate::proc_util::format_bytes(out.physical_freed_bytes),
                crate::proc_util::format_bytes(out.ws_reclaimed_bytes),
            );
            crate::ui::main_window::post_balloon("MemTide".to_string(), msg, false);
        }
        if out.executed {
            crate::ui::main_window::post_tray_refresh();
        }
    }
    true
}

// ---------------------------------------------------------------------------
// 强类型场景规划 / 执行 / 状态摘要（供 CPUI 前端直连，彻底消除 JSON 字段错位 P1-01/P1-02）
// ---------------------------------------------------------------------------

/// 计算某场景在手动或无人值守自动清理时的有效内核掩码：
/// - 手动清理（`is_auto = false`）：100% 尊重用户显式勾选（包含可选的 `REDUCT_WORKINGSET`，前端会醒目警示其绕过逐进程保护）；
/// - 无人值守自动清理（`is_auto = true`）：若开启 `ai_protect_enable`，自动剥离 `REDUCT_WORKINGSET`（保留其余全部 7 项内核区域与逐进程安全/私有修剪），
///   防止后台自动清理在用户不知情时绕过 AI 保护清空常驻模型权重。
pub fn effective_kernel_mask(profile: &CleanProfile, is_auto: bool) -> u32 {
    if is_auto && profile.ai_protect_enable {
        profile.kernel_mask & !clean::REDUCT_WORKINGSET
    } else {
        profile.kernel_mask
    }
}

fn plan_opts_for_profile(
    profile: &CleanProfile,
    inv: &Inventory,
    cfg: &Config,
    rules: &Rules,
    auto_trigger: AutoTrigger,
    preview_caps: Option<HashMap<(u32, u64), PreviewActionCap>>,
) -> PlanOpts {
    let is_auto = auto_trigger != AutoTrigger::None;
    let self_pid = std::process::id();
    let self_session = self_session_from(inv, self_pid);
    let comfy_pid = comfy_port_pid_for(cfg);
    let comfy_queue_busy = probe_comfy_queue_busy(inv, cfg, rules, comfy_pid);
    let bounce_cooled = evaluate_bounce_cooldown(inv, profile.respect_bounce_cooldown);
    // 仅自动清理应用“真实权限拒绝”有限退避；手动/预览/热键/托盘入口恒为空，不受限
    let denied_backoff = if is_auto {
        denied_backoff_identities_at(Instant::now())
    } else {
        HashSet::new()
    };
    let eff_mask = effective_kernel_mask(profile, is_auto);
    if is_auto && (profile.kernel_mask & clean::REDUCT_WORKINGSET) != 0 && profile.ai_protect_enable
    {
        crate::log::info(
            "AutoClean stripped REDUCT_WORKINGSET (0x01) because ai_protect_enable=true (manual clean retains full control)",
        );
    }
    PlanOpts {
        mode: if is_auto { Mode::Auto } else { Mode::Standard },
        auto_trigger,
        kernel_mask_override: Some(eff_mask),
        allow_private_override: Some(profile.trim_allow_private),
        allow_ai_weight_trim: profile.allow_ai_weight_trim,
        allow_ai_idle: true,
        allow_process_trim: profile.idle_trim_enable,
        allow_cooperative: profile.cooperative_release_enable,
        allow_cooperative_unload_models: profile.cooperative_unload_models,
        self_pid,
        self_session,
        auto_cooldown_active: is_auto && auto_cooldown_active(),
        ai_busy_blocks_auto: profile.ai_busy_blocks_auto,
        comfy_port_pid: comfy_pid,
        comfy_queue_busy,
        bounce_cooled,
        preview_caps,
        denied_backoff,
    }
}

/// 生成强类型后端实时状态摘要（供 UI 主页与抽屉直读，`AiBusy` 不再依赖手写 JSON 键名）。
pub fn ui_status() -> StatusSnapshot {
    let profile = crate::profiles::active_profile();
    let cfg = Config::for_profile(&profile);
    let rules = Rules::load();
    let inv = sample_inventory(&cfg, false);
    let self_pid = std::process::id();
    let self_session = self_session_from(&inv, self_pid);
    let comfy_pid = comfy_port_pid_for(&cfg);
    let comfy_queue_busy = probe_comfy_queue_busy(&inv, &cfg, &rules, comfy_pid);
    let ctx = build_classify_ctx(
        &inv,
        &cfg,
        &rules,
        self_pid,
        self_session,
        comfy_pid,
        comfy_queue_busy,
    );
    let mut ai_busy_count = 0usize;
    let mut ai_idle_count = 0usize;
    for p in &inv.processes {
        match classify(p, &ctx).class {
            ProcClass::AiBusy => ai_busy_count += 1,
            ProcClass::AiIdle => ai_idle_count += 1,
            _ => {}
        }
    }

    let bounce_cooled = evaluate_bounce_cooldown(&inv, profile.respect_bounce_cooldown);
    let bounce_cooled_count = bounce_cooled.len();
    let opts = PlanOpts {
        mode: Mode::Standard,
        auto_trigger: AutoTrigger::None,
        kernel_mask_override: Some(profile.kernel_mask),
        allow_private_override: Some(profile.trim_allow_private),
        allow_ai_weight_trim: profile.allow_ai_weight_trim,
        allow_ai_idle: true,
        allow_process_trim: profile.idle_trim_enable,
        allow_cooperative: profile.cooperative_release_enable,
        allow_cooperative_unload_models: profile.cooperative_unload_models,
        self_pid,
        self_session,
        auto_cooldown_active: false,
        ai_busy_blocks_auto: profile.ai_busy_blocks_auto,
        comfy_port_pid: comfy_pid,
        comfy_queue_busy,
        bounce_cooled,
        preview_caps: None,
        denied_backoff: HashSet::new(),
    };
    let plan = build_plan(&inv, &cfg, &rules, &opts);
    let en = crate::energy::status();

    StatusSnapshot {
        elevated: crate::sysinfo::is_elevated(),
        total_procs: inv.processes.len(),
        protected_count: plan.protected.count as usize,
        ai_busy_count,
        ai_idle_count,
        reclaimable_bytes: plan.estimated_reclaimable_bytes,
        bounce_cooled_count,
        rules_source: rules.source,
        rules_note: rules.note.unwrap_or_default(),
        energy_status: en["status"].as_str().unwrap_or("stopped").to_string(),
        energy_throttled_count: en["throttled_pids"].as_array().map(|a| a.len()).unwrap_or(0),
        energy_whitelist_count: en["whitelist_entries"].as_u64().unwrap_or(0) as usize,
        energy_blacklist_count: en["blacklist_entries"].as_u64().unwrap_or(0) as usize,
        agent_listening: crate::agent::is_listening_now(),
        agent_error: crate::agent::last_error_text(),
        token_ready: crate::ui::main_window::token_exists(),
        guard: crate::guard::snapshot(),
    }
}

/// 按指定场景配置生成完整强类型 Dry-Run 预览计划（保留全部候选，不截断，前后端零字段错位）。
pub fn plan_for_profile(profile: &CleanProfile) -> PlanSnapshot {
    let cfg = Config::for_profile(profile);
    let rules = Rules::load();
    let inv = sample_inventory(&cfg, false);
    let opts = plan_opts_for_profile(profile, &inv, &cfg, &rules, AutoTrigger::None, None);
    let plan = build_plan(&inv, &cfg, &rules, &opts);
    plan_to_snapshot(profile, &plan)
}

fn plan_to_snapshot(profile: &CleanProfile, plan: &Plan) -> PlanSnapshot {
    let candidates: Vec<PlanCandidate> = plan
        .items
        .iter()
        .map(|it| PlanCandidate {
            pid: it.pid,
            creation_time: it.creation_time,
            name: it.name.clone(),
            class: it.class.as_str().to_string(),
            ws_bytes: it.ws,
            private_ws_bytes: it.private_ws,
            shared_ratio_pct: it.shared_ratio,
            trim_kind: it.trim_kind,
            cooperative: it.cooperative,
            cooperative_unload_models: it.cooperative_unload_models,
        })
        .collect();
    let bounce_skipped_count = plan
        .skipped
        .iter()
        .filter(|s| s.reason == "bounce_back_cooldown")
        .count();
    PlanSnapshot {
        profile: profile.clone(),
        profile_label: profile.id.label().to_string(),
        kernel_actions: kernel_action_names(plan.mask)
            .into_iter()
            .map(str::to_string)
            .collect(),
        // 仅当同时勾选「全局工作集清空 (0x01)」且启用 AI 保护时才存在保护冲突
        global_ws_bypasses_protection: (plan.mask & clean::REDUCT_WORKINGSET) != 0
            && profile.ai_protect_enable,
        auto_skip_reason: plan.auto_skip_reason.clone(),
        candidates,
        skipped_count: plan.skipped.len(),
        bounce_skipped_count,
        protected_count: plan.protected.count as usize,
        protected_names: plan.protected.names.clone(),
        estimated_reclaimable_bytes: plan.estimated_reclaimable_bytes,
        estimated_shared_bytes: plan.estimated_shared_bytes,
    }
}

fn plan_is_noop(plan: &Plan) -> bool {
    plan.mask == 0
        && !plan
            .items
            .iter()
            .any(|i| i.trim_kind.is_some() || i.cooperative)
}

/// 按指定场景配置执行清理（本地手动 / 热键 / 托盘 / 预览方案执行 / 自动触发统一入口）。
///
/// - 完全不受 `AgentAllowDeep` 限制（仅 HTTP/MCP Agent 控制面才受 Agent 权限门控）；
/// - 传入 `preview_caps` 时执行动作级冻结：仅允许保持、降级或跳过，绝不升级动作或悄悄新增对象（修复 P2-04）；
/// - 当内核掩码为 0 且无任何候选进程时诚实返回 `CleanStatus::NoOp`，绝不冒充清理成功或写入 `last_clean`（修复 P2-06）。
pub fn execute_profile(
    profile: &CleanProfile,
    reason: &str,
    preview_caps: Option<&HashMap<(u32, u64), PreviewActionCap>>,
) -> CleanOutcome {
    let cfg = Config::for_profile(profile);
    let inv = sample_inventory(&cfg, false);
    execute_profile_with_inv(profile, reason, preview_caps, AutoTrigger::None, inv)
}

fn execute_profile_with_inv(
    profile: &CleanProfile,
    reason: &str,
    preview_caps: Option<&HashMap<(u32, u64), PreviewActionCap>>,
    auto_trigger: AutoTrigger,
    inv: Arc<Inventory>,
) -> CleanOutcome {
    let is_auto = auto_trigger != AutoTrigger::None;
    let mut out = CleanOutcome {
        profile_label: profile.id.label().to_string(),
        status: CleanStatus::Failed,
        ..CleanOutcome::default()
    };

    if !crate::sysinfo::is_elevated() {
        out.error = Some("elevation_required".to_string());
        return out;
    }

    let cfg = Config::for_profile(profile);
    let rules = Rules::load();
    let opts = plan_opts_for_profile(
        profile,
        &inv,
        &cfg,
        &rules,
        auto_trigger,
        preview_caps.cloned(),
    );
    let plan = build_plan(&inv, &cfg, &rules, &opts);

    if let Some(skip) = plan.auto_skip_reason {
        out.ok = true;
        out.executed = false;
        out.status = CleanStatus::Skipped;
        out.auto_skipped = Some(skip);
        return out;
    }

    // 修复 P2-06：零内核区域且无任何修剪/协作对象 → 诚实返回 NoOp，绝不写 StatisticLastReduct 或伪造成功
    if plan_is_noop(&plan) {
        out.ok = true;
        out.executed = false;
        out.no_op = true;
        out.status = CleanStatus::NoOp;
        return out;
    }

    let Some(_clean_guard) = try_acquire_clean_lock() else {
        out.error = Some("busy".to_string());
        out.status = CleanStatus::Failed;
        return out;
    };

    let t0 = Instant::now();
    let mem_before = crate::sysinfo::memory_info();
    let before_used = mem_before.physical_memory.used_bytes;
    let before_commit = mem_before.page_file.used_bytes;
    let min_ws_bytes = cfg.min_trim_working_set_mb as u64 * 1024 * 1024;
    let max_safe_private_bytes = cfg.max_safe_private_ws_mb as u64 * 1024 * 1024;

    // 1) 逐进程修剪（与 API 入口共用 trim_request_for/apply_trim_result：三分类计数、真实回收量、有限退避）
    let mut trim_tally = TrimTally::default();
    let trim_now = Instant::now();
    for item in &plan.items {
        if let Some(kind) = item.trim_kind {
            let trim_req = trim_request_for(item, kind, &cfg, min_ws_bytes, max_safe_private_bytes);
            let tr = crate::trim::trim_process_with(&trim_req);
            apply_trim_result(&tr, (item.pid, item.creation_time), is_auto, &mut trim_tally, trim_now);
        }
    }

    // 2) 协作释放（ComfyUI /queue 验空 + /free；默认 unload_models=false 仅清缓存，修复 P1-02）
    let mut coop_ok = 0u32;
    let mut coop_failed = 0u32;
    let mut coop_pids: Vec<u32> = plan
        .items
        .iter()
        .filter(|i| i.cooperative)
        .map(|i| i.pid)
        .collect();
    coop_pids.sort_unstable();
    coop_pids.dedup();
    let coop_unload = plan
        .items
        .iter()
        .any(|i| i.cooperative && i.cooperative_unload_models);
    if !coop_pids.is_empty() {
        let r: ComfyFreeResult =
            crate::trim::comfy_free(&cfg.comfy_ui_url, COMFY_FREE_TIMEOUT_MS, coop_unload);
        if r.ok {
            coop_ok += 1;
        } else {
            coop_failed += 1;
            crate::log::error(&format!("ProfileClean cooperative release failed: {}", r.detail));
        }
    }

    // 3) 内核区域清理（按场景勾选掩码执行；真实自动触发走 Auto 去重，其余一律 Manual 仅受非阻塞互斥）
    let origin = if is_auto {
        clean::CleanOrigin::Auto
    } else {
        clean::CleanOrigin::Manual
    };
    let report = if plan.mask != 0 {
        clean::perform_clean_with(plan.mask, origin)
    } else {
        clean::CleanReport::default()
    };
    let (kernel_ok, kernel_skipped, kernel_failures, kernel_skip_reason, kernel_state_write_failed) =
        summarize_kernel_report(&report);
    if kernel_state_write_failed {
        crate::log::error(
            "Kernel clean executed but cross-session state write failed (kernel_state_write_failed=true)",
        );
    }

    let mem_after = crate::sysinfo::memory_info();
    let measured_after_used = mem_after.physical_memory.used_bytes;
    let measured_after_commit = mem_after.page_file.used_bytes;
    let duration_ms = t0.elapsed().as_millis() as u64;

    let tally = CleanTally {
        trims_ok: trim_tally.ok,
        trims_skipped: trim_tally.skipped,
        trims_failed: trim_tally.failed,
        coop_ok,
        coop_failed,
        kernel_ok,
        kernel_skipped,
        kernel_failures,
    };
    let verdict = classify_clean_tally(&tally);
    let clean_ok = verdict.ok;
    let executed = verdict.executed;
    // 全跳过/零实际动作：不申报物理释放/系统提交变化，也不写 LastClean/StatisticLastReduct
    let (after_used, after_commit) = if executed {
        (measured_after_used, measured_after_commit)
    } else {
        (before_used, before_commit)
    };
    let physical_freed_bytes = before_used.saturating_sub(after_used);
    let system_commit_delta_bytes = after_commit as i64 - before_commit as i64;

    let now_s = unix_secs();
    if executed {
        // 只有真正发生过成功动作才刷新“实际清理时间”；全失败不冒充成功时间
        if tally.actual_success() > 0 {
            crate::config::set_i64("StatisticLastReduct", now_s);
        }
        set_last_clean(build_last_clean(
            now_s,
            unix_ms(),
            profile.id.as_str(),
            reason,
            &tally,
            &verdict,
            trim_tally.ok_pids.clone(),
            &trim_tally.details,
            physical_freed_bytes,
            before_used,
            after_used,
            duration_ms,
            kernel_skip_reason.clone(),
            kernel_state_write_failed,
        ));
    }

    if crate::config::get_bool("LogCleanResults", false) || is_auto {
        crate::log::info(&format!(
            "ProfileClean profile={} reason={} ok={} status={} executed={} phys_freed={} ws_reclaimed={} sys_commit_delta={} proc_commit_delta={} mask=0x{:02X} trims={}/{} trims_skipped={} trims_failed={} coop={}/{} kernel_ok={} kernel_skipped={} kernel_fail={} kernel_skip_reason={} kernel_state_write_failed={} duration_ms={}",
            profile.id.as_str(),
            reason,
            clean_ok,
            verdict.status.as_str(),
            executed,
            physical_freed_bytes,
            trim_tally.ws_reclaimed_bytes,
            system_commit_delta_bytes,
            trim_tally.target_commit_delta,
            plan.mask,
            tally.trims_ok,
            tally.trims_ok + tally.trims_failed,
            tally.trims_skipped,
            tally.trims_failed,
            coop_ok,
            coop_ok + coop_failed,
            kernel_ok,
            kernel_skipped,
            kernel_failures,
            kernel_skip_reason.as_deref().unwrap_or("none"),
            kernel_state_write_failed,
            duration_ms,
        ));
    }

    out.ok = clean_ok;
    out.executed = executed;
    out.no_op = false;
    out.status = verdict.status;
    out.physical_freed_bytes = physical_freed_bytes;
    out.ws_reclaimed_bytes = trim_tally.ws_reclaimed_bytes;
    out.system_commit_delta_bytes = system_commit_delta_bytes;
    out.target_private_commit_delta_bytes = trim_tally.target_commit_delta;
    out.page_fault_delta = trim_tally.page_fault_delta;
    out.trims_ok = tally.trims_ok;
    out.trims_skipped = tally.trims_skipped;
    out.trims_failed = tally.trims_failed;
    out.trim_details = trim_tally.details;
    out.coop_ok = coop_ok;
    out.coop_failed = coop_failed;
    out.kernel_ok = kernel_ok;
    out.kernel_skipped = kernel_skipped;
    out.kernel_skip_reason = kernel_skip_reason;
    out.kernel_state_write_failed = kernel_state_write_failed;
    out.kernel_failures = kernel_failures;
    out.duration_ms = duration_ms;
    out
}

// ---------------------------------------------------------------------------
// 请求解析与对外 HTTP / MCP JSON API（保持向后兼容）
// ---------------------------------------------------------------------------

fn parse_mode_req(req: &Value) -> Result<Mode, &'static str> {
    match req.get("mode") {
        None | Some(Value::Null) => Ok(Mode::Standard),
        Some(Value::String(s)) => Mode::parse(s).ok_or("invalid_mode"),
        Some(_) => Err("invalid_mode"),
    }
}

fn req_bool(req: &Value, key: &str, default: bool) -> bool {
    req.get(key).and_then(Value::as_bool).unwrap_or(default)
}

fn memory_stat_json(s: &crate::sysinfo::MemoryStat) -> Value {
    json!({
        "total_bytes": s.total_bytes,
        "free_bytes": s.free_bytes,
        "used_bytes": s.used_bytes,
        "percent": s.percent,
        "percent_f": s.percent_f,
    })
}

pub fn api_status() -> Value {
    let profile = crate::profiles::active_profile();
    let cfg = Config::for_profile(&profile);
    let rules = Rules::load();
    let inv = sample_inventory(&cfg, false);
    let self_pid = std::process::id();
    let self_session = self_session_from(&inv, self_pid);
    let comfy_pid = comfy_port_pid_for(&cfg);
    let comfy_queue_busy = probe_comfy_queue_busy(&inv, &cfg, &rules, comfy_pid);
    let ctx = build_classify_ctx(
        &inv,
        &cfg,
        &rules,
        self_pid,
        self_session,
        comfy_pid,
        comfy_queue_busy,
    );

    let mut by_class: BTreeMap<&'static str, u32> = BTreeMap::new();
    let mut trim_eligible = 0u32;
    for p in &inv.processes {
        let c = classify(p, &ctx);
        *by_class.entry(c.class.as_str()).or_insert(0) += 1;
        if matches!(c.class, ProcClass::Idle | ProcClass::AiIdle) {
            trim_eligible += 1;
        }
    }

    let opts = plan_opts_for_profile(&profile, &inv, &cfg, &rules, AutoTrigger::None, None);
    let plan = build_plan(&inv, &cfg, &rules, &opts);
    let trim_candidates = plan.items.iter().filter(|i| i.trim_kind.is_some()).count();
    let coop_candidates = plan.items.iter().filter(|i| i.cooperative).count();

    let mem = crate::sysinfo::memory_info();
    json!({
        "ok": true,
        "version": VERSION,
        "elevated": crate::sysinfo::is_elevated(),
        "active_profile": {
            "id": profile.id.as_str(),
            "label": profile.id.label(),
            "kernel_mask": profile.kernel_mask,
            "trim_allow_private": profile.trim_allow_private,
            "allow_ai_weight_trim": profile.allow_ai_weight_trim,
            "ai_protect_enable": profile.ai_protect_enable,
            "ai_busy_blocks_auto": profile.ai_busy_blocks_auto,
        },
        "memory": {
            "physical_memory": memory_stat_json(&mem.physical_memory),
            "page_file": memory_stat_json(&mem.page_file),
            "system_cache": memory_stat_json(&mem.system_cache),
        },
        "processes_summary": {
            "total": inv.processes.len(),
            "by_class": by_class,
            "trim_eligible_classes": trim_eligible,
            "trim_candidates_standard": trim_candidates,
            "cooperative_candidates_standard": coop_candidates,
            "estimated_reclaimable_bytes": plan.estimated_reclaimable_bytes,
            "estimated_shared_bytes": plan.estimated_shared_bytes,
            "protected": {
                "count": plan.protected.count,
                "by_class": plan.protected.by_class,
                "by_reason": plan.protected.by_reason,
                "names": plan.protected.names,
            },
        },
        "energy": crate::energy::status(),
        "guard": crate::guard::status_json(),
        "last_clean": last_clean_json(),
        "foreground_pid": inv.foreground_pid,
        "rules_source": rules.source,
        "rules_note": rules.note,
    })
}

pub fn api_plan(req: &Value) -> Value {
    let mode = match parse_mode_req(req) {
        Ok(m) => m,
        Err(e) => return json!({"ok": false, "error": e}),
    };
    let cfg = Config::load();
    let rules = Rules::load();
    let inv = sample_inventory(&cfg, false);
    let self_pid = std::process::id();
    let self_session = self_session_from(&inv, self_pid);
    let comfy_pid = comfy_port_pid_for(&cfg);
    let comfy_queue_busy = probe_comfy_queue_busy(&inv, &cfg, &rules, comfy_pid);
    let bounce_cooled = evaluate_bounce_cooldown(&inv, cfg.respect_bounce_cooldown);
    let opts = PlanOpts {
        mode,
        auto_trigger: if mode == Mode::Auto {
            AutoTrigger::Threshold
        } else {
            AutoTrigger::None
        },
        kernel_mask_override: None,
        allow_private_override: None,
        allow_ai_weight_trim: cfg.allow_ai_weight_trim,
        allow_ai_idle: mode.effective() != Mode::Light,
        allow_process_trim: req_bool(req, "allow_process_trim", true),
        allow_cooperative: req_bool(req, "allow_cooperative", true),
        allow_cooperative_unload_models: req_bool(req, "unload_models", cfg.cooperative_unload_models),
        self_pid,
        self_session,
        auto_cooldown_active: mode == Mode::Auto && auto_cooldown_active(),
        ai_busy_blocks_auto: cfg.ai_busy_blocks_auto,
        comfy_port_pid: comfy_pid,
        comfy_queue_busy,
        bounce_cooled,
        preview_caps: None,
        denied_backoff: if mode == Mode::Auto {
            denied_backoff_identities_at(Instant::now())
        } else {
            HashSet::new()
        },
    };
    let plan = build_plan(&inv, &cfg, &rules, &opts);
    plan_to_json(&plan, &cfg, &rules)
}

pub fn api_clean(req: &Value) -> Value {
    let cfg = Config::load();
    let inv = sample_inventory(&cfg, false);
    api_clean_with_inv(req, &cfg, inv)
}

fn api_clean_with_inv(req: &Value, cfg: &Config, inv: Arc<Inventory>) -> Value {
    let mode = match parse_mode_req(req) {
        Ok(m) => m,
        Err(e) => return json!({"ok": false, "error": e}),
    };
    let dry_run = req_bool(req, "dry_run", false);
    let caller_reason = req
        .get("reason")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    // 注意：AgentAllowDeep 门控仅由 agent.rs HTTP/MCP 边界执行，不再误拦本地手动调用。
    if !dry_run && !crate::sysinfo::is_elevated() {
        return json!({"ok": false, "error": "elevation_required"});
    }

    let rules = Rules::load();
    let self_pid = std::process::id();
    let self_session = self_session_from(&inv, self_pid);
    let comfy_pid = comfy_port_pid_for(cfg);
    let comfy_queue_busy = probe_comfy_queue_busy(&inv, cfg, &rules, comfy_pid);
    let bounce_cooled = evaluate_bounce_cooldown(&inv, cfg.respect_bounce_cooldown);
    let opts = PlanOpts {
        mode,
        auto_trigger: if mode == Mode::Auto {
            AutoTrigger::Threshold
        } else {
            AutoTrigger::None
        },
        kernel_mask_override: None,
        allow_private_override: None,
        allow_ai_weight_trim: cfg.allow_ai_weight_trim,
        allow_ai_idle: mode.effective() != Mode::Light,
        allow_process_trim: req_bool(req, "allow_process_trim", true),
        allow_cooperative: req_bool(req, "allow_cooperative", true),
        allow_cooperative_unload_models: req_bool(req, "unload_models", cfg.cooperative_unload_models),
        self_pid,
        self_session,
        auto_cooldown_active: mode == Mode::Auto && auto_cooldown_active(),
        ai_busy_blocks_auto: cfg.ai_busy_blocks_auto,
        comfy_port_pid: comfy_pid,
        comfy_queue_busy,
        bounce_cooled,
        preview_caps: None,
        denied_backoff: if mode == Mode::Auto {
            denied_backoff_identities_at(Instant::now())
        } else {
            HashSet::new()
        },
    };
    let plan = build_plan(&inv, cfg, &rules, &opts);

    if dry_run {
        let mut v = plan_to_json(&plan, cfg, &rules);
        v["dry_run"] = json!(true);
        v["executed"] = json!(false);
        return v;
    }

    if let Some(skip) = &plan.auto_skip_reason {
        return json!({
            "ok": true,
            "status": CleanStatus::Skipped.as_str(),
            "no_op": false,
            "mode": mode.as_str(),
            "executed": false,
            "dry_run": false,
            "auto_skipped": true,
            "freed_bytes": 0,
            "before_used": inv.physical_used_bytes,
            "after_used": inv.physical_used_bytes,
            "duration_ms": 0,
            "trims_ok": 0,
            "trims_skipped": 0,
            "trims_failed": 0,
            "trim_details": [],
            "coop_ok": 0,
            "coop_failed": 0,
            "kernel_ok": 0,
            "kernel_skipped": 0,
            "kernel_failures": 0,
            "kernel_skip_reason": null,
            "kernel_state_write_failed": false,
            "kernel_steps": [],
            "trims": [],
            "cooperative": [],
            "skipped": [],
            "reason": skip,
            "estimated_reclaimable_bytes": plan.estimated_reclaimable_bytes,
        });
    }

    if plan_is_noop(&plan) {
        return json!({
            "ok": true,
            "status": CleanStatus::NoOp.as_str(),
            "no_op": true,
            "mode": mode.as_str(),
            "executed": false,
            "dry_run": false,
            "freed_bytes": 0,
            "before_used": inv.physical_used_bytes,
            "after_used": inv.physical_used_bytes,
            "duration_ms": 0,
            "trims_ok": 0,
            "trims_skipped": 0,
            "trims_failed": 0,
            "trim_details": [],
            "coop_ok": 0,
            "coop_failed": 0,
            "kernel_ok": 0,
            "kernel_skipped": 0,
            "kernel_failures": 0,
            "kernel_skip_reason": null,
            "kernel_state_write_failed": false,
            "kernel_steps": [],
            "trims": [],
            "cooperative": [],
            "skipped": [],
            "reason": "no_op",
            "estimated_reclaimable_bytes": 0,
        });
    }

    let Some(_clean_guard) = try_acquire_clean_lock() else {
        return json!({
            "ok": false,
            "error": "busy",
            "mode": mode.as_str(),
            "executed": false,
            "dry_run": false,
            "trims_ok": 0,
            "trims_skipped": 0,
            "trims_failed": 0,
            "trim_details": [],
            "kernel_skipped": 0,
            "reason": "busy",
        });
    };

    let t0 = Instant::now();
    let mem_before = crate::sysinfo::memory_info();
    let before_used = mem_before.physical_memory.used_bytes;
    let before_commit = mem_before.page_file.used_bytes;
    let min_ws_bytes = cfg.min_trim_working_set_mb as u64 * 1024 * 1024;
    let max_safe_private_bytes = cfg.max_safe_private_ws_mb as u64 * 1024 * 1024;
    let is_auto = mode == Mode::Auto;

    // 1) 逐进程修剪（与本地入口共用 trim_request_for/apply_trim_result：三分类计数、真实回收量、有限退避）
    let mut trims: Vec<TrimResult> = Vec::new();
    let mut trim_tally = TrimTally::default();
    let trim_now = Instant::now();
    for item in &plan.items {
        if let Some(kind) = item.trim_kind {
            let trim_req = trim_request_for(item, kind, cfg, min_ws_bytes, max_safe_private_bytes);
            let tr = crate::trim::trim_process_with(&trim_req);
            apply_trim_result(&tr, (item.pid, item.creation_time), is_auto, &mut trim_tally, trim_now);
            trims.push(tr);
        }
    }

    // 2) 协作释放：先验 /queue 空闲再 /free
    let mut cooperative: Vec<Value> = Vec::new();
    let mut coop_ok = 0u32;
    let mut coop_failed = 0u32;
    let mut coop_pids: Vec<u32> = plan
        .items
        .iter()
        .filter(|i| i.cooperative)
        .map(|i| i.pid)
        .collect();
    coop_pids.sort_unstable();
    coop_pids.dedup();
    let coop_unload = plan
        .items
        .iter()
        .any(|i| i.cooperative && i.cooperative_unload_models);
    if !coop_pids.is_empty() {
        let r: ComfyFreeResult =
            crate::trim::comfy_free(&cfg.comfy_ui_url, COMFY_FREE_TIMEOUT_MS, coop_unload);
        if r.ok {
            coop_ok += 1;
        } else {
            coop_failed += 1;
        }
        cooperative.push(json!({
            "target": "comfyui",
            "pids": coop_pids,
            "url": cfg.comfy_ui_url,
            "unload_models": coop_unload,
            "ok": r.ok,
            "detail": r.detail,
        }));
    }

    // 3) 内核清理最后执行（API mode=auto 走 Auto 去重，其余 Manual 仅受非阻塞互斥）
    let origin = if is_auto {
        clean::CleanOrigin::Auto
    } else {
        clean::CleanOrigin::Manual
    };
    let report = if plan.mask != 0 {
        clean::perform_clean_with(plan.mask, origin)
    } else {
        clean::CleanReport::default()
    };
    let kernel_steps: Vec<Value> = report
        .steps
        .iter()
        .map(|s| {
            json!({
                "region": region_name(s.region),
                "status": s.status as u32,
                "status_hex": format!("0x{:08X}", s.status as u32),
                "ok": s.ok,
                "not_supported": s.is_not_supported(),
            })
        })
        .collect();
    let (kernel_ok, kernel_skipped, kernel_failures, kernel_skip_reason, kernel_state_write_failed) =
        summarize_kernel_report(&report);
    if kernel_state_write_failed {
        crate::log::error(
            "AgentClean: kernel clean executed but cross-session state write failed (kernel_state_write_failed=true)",
        );
    }

    let mem_after = crate::sysinfo::memory_info();
    let measured_after_used = mem_after.physical_memory.used_bytes;
    let measured_after_commit = mem_after.page_file.used_bytes;
    let duration_ms = t0.elapsed().as_millis() as u64;
    let reason = if caller_reason.is_empty() {
        if mode == Mode::Auto { "auto".to_string() } else { "manual".to_string() }
    } else {
        caller_reason
    };

    let skipped: Vec<Value> = plan
        .skipped
        .iter()
        .map(|s| json!({"pid": s.pid, "name": s.name, "reason": s.reason}))
        .collect();

    let tally = CleanTally {
        trims_ok: trim_tally.ok,
        trims_skipped: trim_tally.skipped,
        trims_failed: trim_tally.failed,
        coop_ok,
        coop_failed,
        kernel_ok,
        kernel_skipped,
        kernel_failures,
    };
    let verdict = classify_clean_tally(&tally);
    let clean_ok = verdict.ok;
    let status = verdict.status;
    let executed = verdict.executed;
    // 全跳过/零实际动作：不申报物理释放/系统提交变化，不写 LastClean/StatisticLastReduct
    let (after_used, after_commit) = if executed {
        (measured_after_used, measured_after_commit)
    } else {
        (before_used, before_commit)
    };
    let freed_bytes = before_used.saturating_sub(after_used);
    let system_commit_delta_bytes = after_commit as i64 - before_commit as i64;

    if executed {
        let now_s = unix_secs();
        // 只有真正发生过成功动作才刷新“实际清理时间”；全失败不冒充成功时间
        if tally.actual_success() > 0 {
            crate::config::set_i64("StatisticLastReduct", now_s);
        }
        set_last_clean(build_last_clean(
            now_s,
            unix_ms(),
            mode.as_str(),
            &reason,
            &tally,
            &verdict,
            trim_tally.ok_pids.clone(),
            &trim_tally.details,
            freed_bytes,
            before_used,
            after_used,
            duration_ms,
            kernel_skip_reason.clone(),
            kernel_state_write_failed,
        ));
    }

    crate::log::info(&format!(
        "AgentClean mode={} reason={} ok={} status={} executed={} freed_bytes={} ws_reclaimed={} sys_commit_delta={} before_used={} after_used={} duration_ms={} trims_ok={} trims_skipped={} trims_failed={} cooperative_calls={} coop_ok={} coop_failed={} kernel_ok={} kernel_skipped={} kernel_failures={} kernel_skip_reason={} kernel_state_write_failed={}",
        mode.as_str(),
        reason,
        clean_ok,
        status.as_str(),
        executed,
        freed_bytes,
        trim_tally.ws_reclaimed_bytes,
        system_commit_delta_bytes,
        before_used,
        after_used,
        duration_ms,
        tally.trims_ok,
        tally.trims_skipped,
        tally.trims_failed,
        cooperative.len(),
        coop_ok,
        coop_failed,
        kernel_ok,
        kernel_skipped,
        kernel_failures,
        kernel_skip_reason.as_deref().unwrap_or("none"),
        kernel_state_write_failed,
    ));

    json!({
        "ok": clean_ok,
        "status": status.as_str(),
        "no_op": false,
        "mode": mode.as_str(),
        "executed": executed,
        "dry_run": false,
        "freed_bytes": freed_bytes,
        "ws_reclaimed_bytes": trim_tally.ws_reclaimed_bytes,
        "system_commit_delta_bytes": system_commit_delta_bytes,
        "target_private_commit_delta_bytes": trim_tally.target_commit_delta,
        "page_fault_delta": trim_tally.page_fault_delta,
        "before_used": before_used,
        "after_used": after_used,
        "duration_ms": duration_ms,
        "trims_ok": tally.trims_ok,
        "trims_skipped": tally.trims_skipped,
        "trims_failed": tally.trims_failed,
        "trim_details": trim_tally.details,
        "trimmed_pids": trim_tally.ok_pids,
        "coop_ok": coop_ok,
        "coop_failed": coop_failed,
        "kernel_ok": kernel_ok,
        "kernel_skipped": kernel_skipped,
        "kernel_failures": kernel_failures,
        "kernel_skip_reason": kernel_skip_reason,
        "kernel_state_write_failed": kernel_state_write_failed,
        "kernel_steps": kernel_steps,
        "trims": trims,
        "cooperative": cooperative,
        "skipped": skipped,
        "reason": reason,
        "estimated_reclaimable_bytes": plan.estimated_reclaimable_bytes,
        "allow_private": plan.allow_private,
        "allow_ai_weight_trim": plan.allow_ai_weight_trim,
        "mode_effective": mode.effective().as_str(),
    })
}

/// 纯判定：进程是否应从 EcoQoS 后台节流中豁免（含 System/Self/Protected/AiBusy/Busy 及常驻模型权重宿主 AiIdle）。
fn is_throttle_exempt(info: &ProcInfo, cls: &Classification) -> bool {
    matches!(
        cls.class,
        ProcClass::System
            | ProcClass::SelfProc
            | ProcClass::Protected
            | ProcClass::AiBusy
            | ProcClass::Busy
    ) || (cls.class == ProcClass::AiIdle && is_mmap_model_profile(info))
}

/// 供 `energy.rs` 使用的非前台豁免 PID 集合（System / Self / Protected / AiBusy / Busy / 常驻模型宿主 AiIdle）。
/// 刻意不包含 `Foreground`：前台切换由 `energy.rs` 独立跟踪并决定解节流与 pending 节流，
/// 避免把当前前台误判成永久 bypass。
pub fn throttle_exempt_pids() -> HashSet<u32> {
    let profile = crate::profiles::active_profile();
    let cfg = Config::for_profile(&profile);
    let rules = Rules::load();
    let inv = sample_inventory(&cfg, false);
    let self_pid = std::process::id();
    let self_session = self_session_from(&inv, self_pid);
    let comfy_pid = comfy_port_pid_for(&cfg);
    let comfy_queue_busy = probe_comfy_queue_busy(&inv, &cfg, &rules, comfy_pid);
    let ctx = build_classify_ctx(
        &inv,
        &cfg,
        &rules,
        self_pid,
        self_session,
        comfy_pid,
        comfy_queue_busy,
    );
    let mut set = HashSet::new();
    for p in &inv.processes {
        let c = classify(p, &ctx);
        if is_throttle_exempt(p, &c) {
            set.insert(p.pid);
        }
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: u32, name: &str) -> ProcInfo {
        ProcInfo {
            pid,
            ppid: 1,
            name: name.to_string(),
            session_id: 1,
            creation_time: 1000 + pid as u64,
            ..Default::default()
        }
    }

    fn ctx<'a>(cfg: &'a Config, rules: &'a Rules) -> ClassifyCtx<'a> {
        ClassifyCtx {
            cfg,
            rules,
            foreground_pid: None,
            fg_tree: HashSet::new(),
            ai_busy_tree: HashSet::new(),
            comfy_port_pid: None,
            comfy_queue_busy: false,
            self_pid: 999_999,
            self_session: 1,
        }
    }

    fn inv_with(procs: Vec<ProcInfo>, physical_percent: f32) -> Inventory {
        Inventory {
            timestamp_ms: 0,
            processes: procs,
            foreground_pid: None,
            physical_percent,
            physical_used_bytes: 0,
            physical_total_bytes: 0,
        }
    }

    fn opts(mode: Mode) -> PlanOpts {
        PlanOpts {
            mode,
            auto_trigger: if mode == Mode::Auto {
                AutoTrigger::Threshold
            } else {
                AutoTrigger::None
            },
            kernel_mask_override: None,
            allow_private_override: None,
            allow_ai_weight_trim: false,
            allow_ai_idle: mode.effective() != Mode::Light,
            allow_process_trim: true,
            allow_cooperative: true,
            allow_cooperative_unload_models: false,
            self_pid: 999_999,
            self_session: 1,
            auto_cooldown_active: false,
            ai_busy_blocks_auto: false,
            comfy_port_pid: None,
            comfy_queue_busy: false,
            bounce_cooled: HashSet::new(),
            preview_caps: None,
            denied_backoff: HashSet::new(),
        }
    }

    fn idle_shared(pid: u32, name: &str, ws_mb: u64, shared_pct: u64) -> ProcInfo {
        let ws = ws_mb * 1024 * 1024;
        let shared = ws * shared_pct / 100;
        let mut p = proc(pid, name);
        p.ws_bytes = ws;
        p.shared_ws_bytes = shared;
        p.private_ws_bytes = ws - shared;
        p.idle_seconds = 120;
        p.cpu_percent = 0.0;
        p
    }

    #[test]
    fn masks_never_include_working_set_and_light_excludes_standby() {
        use crate::clean::*;
        for m in [Mode::Light, Mode::Standard, Mode::Deep, Mode::Auto] {
            let mask = mode_mask(m);
            assert_eq!(mask & REDUCT_WORKINGSET, 0, "{:?} 不得含 WorkingSet", m);
            assert_ne!(mask & REDUCT_SYSTEMFILECACHE, 0);
            assert_ne!(mask & REDUCT_STANDBYPRIORITY0LIST, 0);
            assert_ne!(mask & REDUCT_REGISTRYCACHE, 0);
            assert_ne!(mask & REDUCT_COMBINEMEMORYLISTS, 0);
            assert_ne!(mask & REDUCT_MODIFIEDFILECACHE, 0);
        }
        // light = 0xE6（不含 StandbyList，不清空系统预读缓存）
        let light = mode_mask(Mode::Light);
        assert_eq!(light, 0xE6);
        assert_eq!(light & REDUCT_STANDBYLIST, 0);
        assert_eq!(light & REDUCT_MODIFIEDLIST, 0);
        // standard / auto = 0xEE
        let std = mode_mask(Mode::Standard);
        assert_eq!(std, 0xEE);
        assert_ne!(std & REDUCT_STANDBYLIST, 0);
        assert_eq!(std & REDUCT_MODIFIEDLIST, 0);
        assert_eq!(mode_mask(Mode::Auto), std);
        // deep = 0xFE
        let deep = mode_mask(Mode::Deep);
        assert_eq!(deep, 0xFE);
        assert_ne!(deep & REDUCT_MODIFIEDLIST, 0);
    }

    #[test]
    fn protected_and_ai_busy_take_precedence_over_foreground() {
        let cfg = Config { smart_clean_enable: true, ..Config::default() };
        let rules = Rules {
            trim_allow: vec!["explorer.exe".into(), "llama-server.exe".into()],
            ..Rules::builtin()
        };

        // 受保护进程在前台 → 仍是 Protected，trim_allow 不可越过
        let mut exp = idle_shared(505, "explorer.exe", 100, 90);
        exp.is_foreground = true;
        // 正在推理的 AI 窗口在前台 → 仍是 AiBusy，auto_skipped:ai_busy 仍生效且 trim_allow 不可越过
        let mut ai = idle_shared(506, "llama-server.exe", 200, 90);
        ai.is_foreground = true;
        ai.cpu_percent = 30.0;
        ai.idle_seconds = 0;

        let inv = inv_with(vec![exp, ai], 95.0);
        let c = build_classify_ctx(&inv, &cfg, &rules, 999_999, 1, None, false);
        assert_eq!(classify(&inv.processes[0], &c).class, ProcClass::Protected);
        assert_eq!(classify(&inv.processes[1], &c).class, ProcClass::AiBusy);

        // 显式启用 ai_busy_blocks_auto 时自动清理返回 auto_skipped:ai_busy
        let mut auto_block = opts(Mode::Auto);
        auto_block.ai_busy_blocks_auto = true;
        let plan = build_plan(&inv, &cfg, &rules, &auto_block);
        assert_eq!(plan.auto_skip_reason.as_deref(), Some("auto_skipped:ai_busy"));
        assert!(plan.items.is_empty(), "trim_allow 绝不可越过前台 Protected/AiBusy");
    }

    #[test]
    fn process_tree_inherits_foreground_and_ai_busy() {
        let cfg = Config::default();
        let rules = Rules::builtin();

        let mut game = idle_shared(600, "game.exe", 100, 90);
        game.is_foreground = true;
        let mut game_child = idle_shared(601, "anticheat.exe", 100, 90);
        game_child.ppid = 600;

        let mut ai_parent = idle_shared(700, "python.exe", 100, 90);
        ai_parent.cmdline = "python.exe main.py --lowvram --listen".into();
        ai_parent.cpu_percent = 20.0;
        ai_parent.idle_seconds = 0;
        let mut ai_worker = idle_shared(701, "worker.exe", 100, 90);
        ai_worker.ppid = 700;

        let inv = inv_with(vec![game, game_child, ai_parent, ai_worker], 50.0);
        let c = build_classify_ctx(&inv, &cfg, &rules, 999_999, 1, None, false);
        assert_eq!(classify(&inv.processes[1], &c).class, ProcClass::Foreground);
        assert_eq!(classify(&inv.processes[3], &c).class, ProcClass::AiBusy);
    }

    #[test]
    fn precision_dsh_node_protection_allows_ordinary_node_dev_server() {
        let rules = Rules::builtin();
        let cfg = Config { trim_allow_private: true, agent_allow_deep: true, ..Config::default() };

        // DSH 宿主 node.exe → 受保护
        let mut dsh_node = idle_shared(7101, "node.exe", 1500, 12);
        dsh_node.cmdline = r#"node.exe C:\Tools\.dsh\server.js"#.into();
        // 无法读命令行的 node.exe → 保守保护
        let unknown_node = idle_shared(7102, "node.exe", 500, 12);
        // 普通非 DSH 开发服务器 node.exe → 不再一刀切锁死
        let mut dev_node = idle_shared(7103, "node.exe", 200, 80);
        dev_node.cmdline = r#"node.exe D:\tmp\vite-dev.js"#.into();

        let inv = inv_with(vec![dsh_node, unknown_node, dev_node], 50.0);
        let c = build_classify_ctx(&inv, &cfg, &rules, 999_999, 1, None, false);
        assert_eq!(classify(&inv.processes[0], &c).class, ProcClass::Protected);
        assert_eq!(classify(&inv.processes[1], &c).class, ProcClass::Protected);
        assert_eq!(classify(&inv.processes[2], &c).class, ProcClass::Idle);

        // 用户 rules.json 的 protect 支持 exe_contains
        let custom = Rules::from_file_text(
            r#"{"version":1,"protect":[{"exe_contains":"\\MyTools\\","reason":"workspace"}]}"#,
        )
        .unwrap();
        let mut app = idle_shared(7104, "tool.exe", 100, 80);
        app.exe = r#"C:\MyTools\tool.exe"#.into();
        let c2 = ctx(&cfg, &custom);
        assert_eq!(classify(&app, &c2).class, ProcClass::Protected);
    }

    #[test]
    fn mmap_model_protected_when_ai_idle_and_comfyui_flexible_matching() {
        let cfg = Config::default();
        let rules = Rules::builtin();

        // llama-server 在 AiIdle 下默认免做 EmptyWorkingSet（避免踢出 mmap GGUF 权重）
        let llama = idle_shared(5000, "llama-server.exe", 500, 95);
        let plan = build_plan(&inv_with(vec![llama], 50.0), &cfg, &rules, &opts(Mode::Standard));
        assert!(plan.items.is_empty());
        assert!(plan.skipped.iter().any(|s| s.reason == "ai_mmap_model_protected"));

        // ComfyUI 非常规参数顺序（main.py --lowvram --port 8188）也能命中协作释放
        let mut comfy = idle_shared(5001, "python.exe", 120, 80);
        comfy.cmdline = r#"python.exe main.py --lowvram --port 8188"#.into();
        let plan = build_plan(&inv_with(vec![comfy], 50.0), &cfg, &rules, &opts(Mode::Standard));
        assert_eq!(plan.items.len(), 1);
        assert!(plan.items[0].cooperative);
        assert!(plan.items[0].actions.contains(&"cooperative_free"));

        // 监听端口 PID 直接识别 ComfyUI（即使命令行未知）
        let mut comfy_by_port = idle_shared(5002, "python3.exe", 120, 80);
        comfy_by_port.cmdline = String::new();
        let mut o = opts(Mode::Standard);
        o.comfy_port_pid = Some(5002);
        let plan = build_plan(&inv_with(vec![comfy_by_port], 50.0), &cfg, &rules, &o);
        assert_eq!(plan.items.len(), 1);
        assert!(plan.items[0].cooperative);
    }

    #[test]
    fn private_ws_absolute_cap_and_trim_allow_idle_consistency() {
        let cfg = Config { idle_trim_enable: false, max_safe_private_ws_mb: 64, ..Config::default() };
        let rules = Rules {
            trim_allow: vec!["target.exe".into()],
            ..Rules::builtin()
        };
        // 1) IdleTrimEnable=false 时，被 trim_allow 点名的 Idle 进程也应放行（修复前曾出现忙时修剪、闲时反而不修剪）
        let target_idle = idle_shared(8001, "target.exe", 100, 80); // private = 20MB <= 64MB
        let plan = build_plan(&inv_with(vec![target_idle], 50.0), &cfg, &rules, &opts(Mode::Standard));
        assert_eq!(plan.items.len(), 1);
        assert!(plan.items[0].bypass_min_ws);

        // 2) 2000MB 进程 61% 共享但私有 WS = 780MB > 64MB → 被 skipped_private_cap 拦截
        let cfg2 = Config::default();
        let big_priv = idle_shared(8002, "huge.exe", 2000, 61);
        let plan2 = build_plan(&inv_with(vec![big_priv], 50.0), &cfg2, &Rules::builtin(), &opts(Mode::Standard));
        assert!(plan2.items.is_empty());
        assert_eq!(plan2.skipped[0].reason, "skipped_private_cap");
    }

    #[test]
    fn json_plan_and_status_are_shape_stable_and_read_only() {
        let v = api_plan(&json!({"mode": "light"}));
        assert_eq!(v["ok"], json!(true));
        assert_eq!(v["mask"], json!(0xE6u32));
        let actions: Vec<String> = v["kernel_actions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        assert!(!actions.contains(&"WorkingSet".to_string()));
        assert!(!actions.contains(&"StandbyList".to_string()));
        assert_eq!(v["thresholds"]["max_safe_private_ws_mb"], json!(64));

        let st = api_status();
        assert_eq!(st["ok"], json!(true));
        assert_eq!(st["version"], json!(VERSION));
        assert!(st["last_clean"].is_null());

        let exempt = throttle_exempt_pids();
        assert!(exempt.contains(&std::process::id()));
    }

    #[test]
    fn rules_override_cap32_and_dry_run_gates() {
        // 1) rules.json 覆盖与内建保护不可清空
        let r = Rules::from_file_text(r#"{"version":1,"protect":[],"ai":[]}"#).unwrap();
        assert_eq!(r.protect, Rules::builtin().protect);
        assert!(r.ai.is_empty());
        assert!(Rules::from_file_text(r#"{"version":2}"#).is_err());

        // 2) 单次修剪 32 上限
        let cfg = Config::default();
        let rules = Rules::builtin();
        let mut procs = Vec::new();
        for i in 0..40u32 {
            procs.push(idle_shared(2000 + i, "idle_many.exe", 64 + i as u64, 90));
        }
        let plan = build_plan(&inv_with(procs, 50.0), &cfg, &rules, &opts(Mode::Standard));
        assert_eq!(plan.items.len(), MAX_TRIMS_PER_CLEAN);
        assert_eq!(plan.skipped.iter().filter(|s| s.reason == "trim_cap_exceeded").count(), 8);

        // 3) api_clean dry_run 与非法 mode 门控
        let dry = api_clean(&json!({"mode": "light", "dry_run": true}));
        assert_eq!(dry["ok"], json!(true));
        assert_eq!(dry["dry_run"], json!(true));
        assert_eq!(dry["executed"], json!(false));
        assert_eq!(dry["mask"], json!(0xE6u32));
        let bad = api_clean(&json!({"mode": "bogus"}));
        assert_eq!(bad["ok"], json!(false));
        assert_eq!(bad["error"], json!("invalid_mode"));
    }

    #[test]
    fn expanded_ai_engines_and_public_safety_rules_work() {
        let cfg = Config::default();
        let rules = Rules::builtin();

        // 1) 本机 Brilliance / Strata / PolyStrata / KVMem / GPT-SoVITS / MaidWhisper 及主流引擎均识别为 AI 并保护权重与 EcoQoS
        let mut radiance = idle_shared(9001, "radiance.exe", 4096, 95);
        radiance.cpu_percent = 12.0;
        radiance.idle_seconds = 0;
        let radiance_idle = idle_shared(9011, "radiance.exe", 8192, 95);
        let brl_desktop = idle_shared(9012, "Brilliance Desktop.exe", 256, 85);
        let strata_idle = idle_shared(9002, "strata-vision-hip.exe", 2048, 95);
        let strata_poly_idle = idle_shared(9013, "strata-poly.exe", 4096, 95);
        let mut strata_py_idle = idle_shared(9014, "python.exe", 1024, 30);
        strata_py_idle.cmdline =
            r#"C:\AI\Strata\python.exe -m serve.server --engine strata --config runtime.json"#.into();
        let kvmem_idle = idle_shared(9003, "llama-kvmem-server.exe", 2048, 95);
        let mut sovits = idle_shared(9004, "python.exe", 512, 85);
        sovits.cmdline = r#"E:\AI\GPT-SoVITS\runtime\python.exe api_v2.py"#.into();
        sovits.cpu_percent = 8.0;
        sovits.idle_seconds = 0;
        let lmstudio = idle_shared(9005, "LM Studio.exe", 512, 85);

        let inv_ai = inv_with(
            vec![
                radiance,
                radiance_idle,
                brl_desktop,
                strata_idle,
                strata_poly_idle,
                strata_py_idle,
                kvmem_idle,
                sovits,
                lmstudio,
            ],
            50.0,
        );
        let c_ai = build_classify_ctx(&inv_ai, &cfg, &rules, 999_999, 1, None, false);
        assert_eq!(classify(&inv_ai.processes[0], &c_ai).class, ProcClass::AiBusy);
        assert_eq!(classify(&inv_ai.processes[1], &c_ai).class, ProcClass::AiIdle);
        assert_eq!(classify(&inv_ai.processes[2], &c_ai).class, ProcClass::AiIdle);
        assert_eq!(classify(&inv_ai.processes[3], &c_ai).class, ProcClass::AiIdle);
        assert_eq!(classify(&inv_ai.processes[4], &c_ai).class, ProcClass::AiIdle);
        assert_eq!(classify(&inv_ai.processes[5], &c_ai).class, ProcClass::AiIdle);
        assert_eq!(classify(&inv_ai.processes[6], &c_ai).class, ProcClass::AiIdle);
        assert_eq!(classify(&inv_ai.processes[7], &c_ai).class, ProcClass::AiBusy);
        assert_eq!(classify(&inv_ai.processes[8], &c_ai).class, ProcClass::AiIdle);

        // 常驻 Brilliance/Strata 模型宿主即使处于 AiIdle 也自动豁免 EcoQoS 节能节流
        for idx in [0usize, 1, 3, 4, 5, 6] {
            let p = &inv_ai.processes[idx];
            let cls = classify(p, &c_ai);
            assert!(
                is_throttle_exempt(p, &cls),
                "模型宿主 {} 必须豁免 EcoQoS 后台节流",
                p.name
            );
        }

        // 即使在极限/Deep + 私有页修剪下（allow_ai_weight_trim=false），Brilliance 与 Strata 权重仍免修剪
        let cfg_extreme = Config { trim_allow_private: true, ..Config::default() };
        let plan_ai = build_plan(&inv_ai, &cfg_extreme, &rules, &opts(Mode::Deep));
        for protected_pid in [9011u32, 9002, 9013, 9014, 9003] {
            assert!(
                plan_ai
                    .skipped
                    .iter()
                    .any(|s| s.pid == protected_pid && s.reason == "ai_mmap_model_protected"),
                "PID {protected_pid} 闲置时必须受 ai_mmap_model_protected 保护免修剪"
            );
            assert!(
                !plan_ai.items.iter().any(|it| it.pid == protected_pid),
                "PID {protected_pid} 绝不可进入修剪候选"
            );
        }

        // 2) 公开防误杀规则：反作弊 / 虚拟化 / 实时音视频串流 / 网络代理 / 中文输入法
        let guarded = vec![
            idle_shared(9101, "SGuard64.exe", 200, 90),
            idle_shared(9102, "EasyAntiCheat_EOS.exe", 200, 90),
            idle_shared(9103, "vmmemWSL", 2048, 90),
            idle_shared(9104, "Sunshine.exe", 200, 90),
            idle_shared(9105, "obs64.exe", 400, 90),
            idle_shared(9106, "verge-mihomo.exe", 120, 90),
            idle_shared(9107, "dsh-cua-windows.exe", 100, 90),
            idle_shared(9108, "SogouCloud.exe", 100, 90),
        ];
        let inv_g = inv_with(guarded, 50.0);
        let c_g = build_classify_ctx(&inv_g, &cfg, &rules, 999_999, 1, None, false);
        for p in &inv_g.processes {
            assert_eq!(
                classify(p, &c_g).class,
                ProcClass::Protected,
                "应受内建规则保护: {}",
                p.name
            );
        }
        let plan_g = build_plan(&inv_g, &cfg, &rules, &opts(Mode::Deep));
        assert!(plan_g.items.is_empty(), "受保护进程在 Deep 下也绝不可被修剪");
    }

    /// 跨模块验收回归：覆盖独立审计报告全部 P1/P2 核心条目。
    #[test]
    fn audit_acceptance_decoupled_deep_ai_protection_preview_and_bounce() {
        let rules = Rules::builtin();

        // 1) Standard + 私有页修剪开启（不需要 Deep！）→ 私有主导空闲软件进入候选，同时 mmap AI 权重仍受保护（P1-03 + Deep 解绑）
        let cfg_priv = Config {
            trim_allow_private: true,
            allow_ai_weight_trim: false,
            ..Config::default()
        };
        let qq_priv = idle_shared(9201, "QQ.exe", 300, 15); // 私有占比 85%
        let radiance_idle = idle_shared(9202, "radiance.exe", 4096, 95); // 空闲 mmap 大模型
        let strata_idle = idle_shared(9203, "strata.exe", 2048, 95);
        let inv1 = inv_with(vec![qq_priv.clone(), radiance_idle, strata_idle], 70.0);
        let plan1 = build_plan(&inv1, &cfg_priv, &rules, &opts(Mode::Standard));
        assert!(plan1.allow_private, "Standard 开启私有页修剪不再要求 Deep");
        assert_eq!(plan1.items.len(), 1);
        assert_eq!(plan1.items[0].name, "QQ.exe");
        assert_eq!(plan1.items[0].trim_kind, Some(TrimKind::Full));
        assert_eq!(
            plan1.skipped.iter().filter(|s| s.reason == "ai_mmap_model_protected").count(),
            2,
            "开启私有页修剪绝不可解除 Brilliance/Strata 的 AI 权重保护"
        );

        // 2) 深度修改页掩码开启 + 私有页关闭 → 可单独执行修改页列表清理，且私有进程仍跳过
        let mut prof_mod_only = CleanProfile::default_for(crate::profiles::ProfileId::Daily);
        prof_mod_only.kernel_mask = clean::REDUCT_MODIFIEDLIST | clean::REDUCT_SYSTEMFILECACHE;
        prof_mod_only.trim_allow_private = false;
        let cfg_mod = Config::for_profile(&prof_mod_only);
        let mut o_mod = opts(Mode::Standard);
        o_mod.kernel_mask_override = Some(prof_mod_only.kernel_mask);
        o_mod.allow_private_override = Some(false);
        let plan_mod = build_plan(&inv_with(vec![qq_priv.clone()], 70.0), &cfg_mod, &rules, &o_mod);
        assert_eq!(plan_mod.mask, clean::REDUCT_MODIFIEDLIST | clean::REDUCT_SYSTEMFILECACHE);
        assert!(!plan_mod.allow_private);
        assert!(plan_mod.items.is_empty());

        // 3) P1-05：AI 子进程即便自身也命中 AI 画像且表面空闲，只要父进程 AiBusy 仍必须继承 AiBusy；
        //    且 ComfyUI /queue 忙碌标志在规划阶段即把 ComfyUI 标为 AiBusy（阻止先修剪后检查！）
        let mut ai_parent = idle_shared(9301, "radiance.exe", 4096, 90);
        ai_parent.io_active = true; // 低 CPU (<3%) 但 GPU/IOCTL 活跃
        ai_parent.cpu_percent = 0.5;
        let mut ai_child = idle_shared(9302, "rad-drafter.exe", 512, 90);
        ai_child.ppid = 9301;
        let mut comfy = idle_shared(9303, "python.exe", 400, 90);
        comfy.cmdline = "python.exe main.py --port 8188".into();
        let unrelated_idle = idle_shared(9304, "bloat.exe", 200, 85);

        let inv_ai = inv_with(vec![ai_parent, ai_child, comfy, unrelated_idle], 92.0);
        let cfg_auto = Config {
            smart_clean_enable: true,
            autoreduct_value: 85,
            ai_busy_blocks_auto: false,
            ..Config::default()
        };
        let mut o_ai = opts(Mode::Auto);
        o_ai.comfy_queue_busy = true;
        o_ai.ai_busy_blocks_auto = false;
        let plan_ai = build_plan(&inv_ai, &cfg_auto, &rules, &o_ai);
        assert!(plan_ai.auto_skip_reason.is_none(), "默认不因 AI 忙碌停止全机回收无关后台");
        assert_eq!(plan_ai.items.len(), 1);
        assert_eq!(plan_ai.items[0].name, "bloat.exe", "无关闲置程序仍被清理，AI 父/子/ComfyUI 全部受保护");
        assert_eq!(plan_ai.protected.by_class.get("AiBusy").copied().unwrap_or(0), 3);

        // 4) P1-01 & P1-02：强类型 PlanSnapshot 与 JSON 100% 同源，且 allowed_pids 阻止悄悄新增未预览对象
        let snap = plan_to_snapshot(&prof_mod_only, &plan_ai);
        assert_eq!(snap.candidates.len(), 1);
        assert_eq!(snap.candidates[0].ws_bytes, 200 * 1024 * 1024);
        assert_eq!(snap.protected_count, 3);
        assert_eq!(snap.kernel_actions.len(), kernel_action_names(plan_ai.mask).len());

        let mut o_preview_only = opts(Mode::Standard);
        o_preview_only.preview_caps = Some(snap.action_caps());
        let newcomer = idle_shared(9305, "newcomer.exe", 300, 90);
        let inv_new = inv_with(vec![inv_ai.processes[3].clone(), newcomer], 70.0);
        let plan_narrow = build_plan(&inv_new, &Config::default(), &rules, &o_preview_only);
        assert_eq!(plan_narrow.items.len(), 1);
        assert_eq!(plan_narrow.items[0].pid, 9304, "执行绝不悄悄纳入未预览的新进程");

        // 5) P3 #5：回涨学习冷却跳过刚回涨的进程
        let mut o_bounce = opts(Mode::Standard);
        o_bounce.bounce_cooled = HashSet::from([(9304, 1000 + 9304)]);
        let plan_bounce = build_plan(&inv_with(vec![inv_ai.processes[3].clone()], 70.0), &Config::default(), &rules, &o_bounce);
        assert!(plan_bounce.items.is_empty());
        assert!(plan_bounce.skipped.iter().any(|s| s.reason == "bounce_back_cooldown"));

        // 6) 二轮 P1-02：极限场景开启 0xFF 全局工作集清空且要求 AI 保护时：
        //    - 手动清理完整保留 0xFF（自主可选），但 PlanSnapshot 如实标记 global_ws_bypasses_protection = true；
        //    - 无人值守自动清理在 ai_protect_enable=true 时自动剥离 0x01（保留 0xFE 全部 7 项与逐进程修剪），关闭 AI 保护时保留 0xFF。
        let mut prof_conflict = CleanProfile::default_for(crate::profiles::ProfileId::Extreme);
        prof_conflict.kernel_mask = clean::REDUCT_MASK_ALL; // 0xFF
        prof_conflict.ai_protect_enable = true;
        assert_eq!(effective_kernel_mask(&prof_conflict, false), 0xFF);
        assert_eq!(effective_kernel_mask(&prof_conflict, true), 0xFE);
        let mut o_conflict = opts(Mode::Standard);
        o_conflict.kernel_mask_override = Some(effective_kernel_mask(&prof_conflict, false));
        let plan_conflict = build_plan(&inv_with(vec![], 50.0), &Config::for_profile(&prof_conflict), &rules, &o_conflict);
        let snap_conflict = plan_to_snapshot(&prof_conflict, &plan_conflict);
        assert!(snap_conflict.global_ws_bypasses_protection);
        prof_conflict.ai_protect_enable = false;
        assert_eq!(effective_kernel_mask(&prof_conflict, true), 0xFF);
        let snap_no_conflict = plan_to_snapshot(&prof_conflict, &plan_conflict);
        assert!(
            !snap_no_conflict.global_ws_bypasses_protection,
            "关闭 AI 保护时勾选全局工作集不存在冲突，不得亮红字报警"
        );
    }

    /// 三轮审计 P1-01 回归 #1/#2/#3：
    /// 1) 仅开启定时清理（关闭水位）不得返回 `smart_clean_disabled`；
    /// 2) 水位+定时同开、内存低于水位但间隔已到，不得返回 `below_threshold`；
    /// 3) 定时清理因 `ai_busy` 跳过后，30s 退避窗生效，绝不每秒空转。
    #[test]
    fn v032_timed_auto_clean_bypasses_threshold_and_applies_skip_backoff() {
        let rules = Rules::builtin();
        let bloat = idle_shared(9401, "bloat.exe", 200, 85);

        // #1：仅开启定时，关闭水位
        let mut p_interval_only = CleanProfile::default_for(crate::profiles::ProfileId::Daily);
        p_interval_only.auto_threshold_enable = false;
        p_interval_only.auto_interval_enable = true;
        p_interval_only.auto_interval_minutes = 30;
        let dec1 = decide_auto_trigger(&p_interval_only, 42.0, 4000, 1000, false, 0);
        assert_eq!(
            dec1,
            AutoDecision::Trigger {
                trigger: AutoTrigger::Interval,
                reason: "auto_interval",
            }
        );
        let cfg1 = Config::for_profile(&p_interval_only);
        assert!(!cfg1.smart_clean_enable, "水位未开启时 smart_clean_enable=false");
        let mut o1 = opts(Mode::Auto);
        o1.auto_trigger = AutoTrigger::Interval;
        o1.kernel_mask_override = Some(effective_kernel_mask(&p_interval_only, true));
        let plan1 = build_plan(&inv_with(vec![bloat.clone()], 42.0), &cfg1, &rules, &o1);
        assert_eq!(plan1.auto_skip_reason, None, "仅定时模式绝不可返回 smart_clean_disabled");
        assert_eq!(plan1.items.len(), 1);

        // #2：水位 (85%) + 定时 (30m) 同开，当前内存 50% < 85%，但已过 35 分钟
        let mut p_both = p_interval_only.clone();
        p_both.auto_threshold_enable = true;
        p_both.auto_threshold_percent = 85;
        let dec2 = decide_auto_trigger(&p_both, 50.0, 4100, 2000, false, 0);
        assert_eq!(
            dec2,
            AutoDecision::Trigger {
                trigger: AutoTrigger::Interval,
                reason: "auto_interval",
            }
        );
        let cfg2 = Config::for_profile(&p_both);
        let mut o2 = opts(Mode::Auto);
        o2.auto_trigger = AutoTrigger::Interval;
        let plan2 = build_plan(&inv_with(vec![bloat.clone()], 50.0), &cfg2, &rules, &o2);
        assert_eq!(plan2.auto_skip_reason, None, "低于水位但到点时绝不可返回 below_threshold");

        // 对照：如果是水位触发且内存低于 85%，依然正确拦截 below_threshold
        let mut o_th = opts(Mode::Auto);
        o_th.auto_trigger = AutoTrigger::Threshold;
        let plan_th = build_plan(&inv_with(vec![bloat.clone()], 50.0), &cfg2, &rules, &o_th);
        assert_eq!(plan_th.auto_skip_reason.as_deref(), Some("auto_skipped:below_threshold"));

        // #3：定时触发遇 ai_busy_blocks_auto 跳过后，必须产生 30s 退避窗，窗内每 1s 不重复触发
        let mut ai_busy = idle_shared(9402, "radiance.exe", 2048, 90);
        ai_busy.cpu_percent = 25.0;
        ai_busy.idle_seconds = 0;
        let mut o3 = opts(Mode::Auto);
        o3.auto_trigger = AutoTrigger::Interval;
        o3.ai_busy_blocks_auto = true;
        let plan3 = build_plan(&inv_with(vec![ai_busy, bloat], 50.0), &cfg1, &rules, &o3);
        assert_eq!(plan3.auto_skip_reason.as_deref(), Some("auto_skipped:ai_busy"));

        let skip_out = CleanOutcome {
            ok: true,
            executed: false,
            status: CleanStatus::Skipped,
            auto_skipped: plan3.auto_skip_reason.clone(),
            ..CleanOutcome::default()
        };
        let backoff_until = next_auto_backoff_until(5000, &skip_out);
        assert_eq!(backoff_until, 5000 + AUTO_SKIP_BACKOFF_SECS);
        // 1 秒后 / 29 秒后都不再触发（彻底杜绝 1s 空转与高频 /queue 探针）
        assert_eq!(
            decide_auto_trigger(&p_interval_only, 50.0, 5001, 1000, false, backoff_until),
            AutoDecision::None
        );
        assert_eq!(
            decide_auto_trigger(&p_interval_only, 50.0, 5029, 1000, false, backoff_until),
            AutoDecision::None
        );
        // 退避期满（第 30 秒）恢复可重试
        assert_eq!(
            decide_auto_trigger(&p_interval_only, 50.0, 5030, 1000, false, backoff_until),
            AutoDecision::Trigger {
                trigger: AutoTrigger::Interval,
                reason: "auto_interval",
            }
        );
    }

    /// 三轮审计 P2-04 & P1-02 回归 #5：
    /// 预览后执行实行动作级冻结：
    /// - 预览中为 `SharedDominant` 的进程，在执行前私有占比变化后绝不升级为 `Full`；
    /// - 预览中未授权修剪的进程（仅协作）绝不新增修剪；
    /// - 预览中 `cooperative_unload_models=false` 的协作项，执行时绝不升级为卸载模型；
    /// - 未出现在预览中的进程绝不悄悄纳入。
    #[test]
    fn v032_preview_action_freeze_forbids_upgrade_and_additions() {
        let rules = Rules::builtin();
        let mut prof = CleanProfile::default_for(crate::profiles::ProfileId::Extreme);
        prof.trim_allow_private = true;
        prof.cooperative_release_enable = true;
        prof.cooperative_unload_models = false;

        // 预览时刻：app1 满足 SharedDominant (80% 共享, 20MB 私有)；comfy 仅协作清缓存（不修剪且不卸模型）
        let app1_preview = idle_shared(9501, "app1.exe", 100, 80);
        let mut comfy_preview = idle_shared(9502, "python.exe", 400, 20);
        comfy_preview.cmdline = "python.exe main.py --port 8188".into();
        let mut cfg_preview = Config::for_profile(&prof);
        cfg_preview.trim_allow_private = false; // 预览时 comfy 仅走协作不走修剪
        let mut o_prev = opts(Mode::Standard);
        o_prev.allow_private_override = Some(false);
        o_prev.allow_cooperative_unload_models = false;
        let plan_prev = build_plan(
            &inv_with(vec![app1_preview, comfy_preview.clone()], 60.0),
            &cfg_preview,
            &rules,
            &o_prev,
        );
        let snap = plan_to_snapshot(&prof, &plan_prev);
        let caps = snap.action_caps();
        assert_eq!(caps.get(&(9501, 1000 + 9501)).unwrap().max_trim, Some(TrimKind::SharedDominant));
        assert_eq!(caps.get(&(9502, 1000 + 9502)).unwrap().max_trim, None);
        assert!(caps.get(&(9502, 1000 + 9502)).unwrap().allow_cooperative);
        assert!(!caps.get(&(9502, 1000 + 9502)).unwrap().allow_unload_models);

        // 执行时刻：即便开启了 allow_private=true & allow_unload_models=true，且 app1 私有占比暴涨、新增 app3
        let app1_now_private = idle_shared(9501, "app1.exe", 400, 15);
        let app3_newcomer = idle_shared(9503, "newcomer.exe", 200, 90);
        let mut o_exec = opts(Mode::Standard);
        o_exec.allow_private_override = Some(true);
        o_exec.allow_cooperative_unload_models = true;
        o_exec.preview_caps = Some(caps);

        let plan_exec = build_plan(
            &inv_with(vec![app1_now_private, comfy_preview, app3_newcomer], 60.0),
            &Config::for_profile(&prof),
            &rules,
            &o_exec,
        );
        // app1 不得从 SharedDominant 升级为 Full → 必须跳过
        assert!(
            plan_exec
                .skipped
                .iter()
                .any(|s| s.pid == 9501 && s.reason == "preview_cap_no_private_upgrade"),
            "SharedDominant 候选绝不可在执行时静默升级为 Full"
        );
        // app3 未出现在预览 → 必须跳过
        assert!(
            plan_exec
                .skipped
                .iter()
                .any(|s| s.pid == 9503 && s.reason == "not_in_preview")
        );
        // comfy 仅保留协作清缓存，绝不新增 trim，也绝不升级为 unload_models=true
        assert_eq!(plan_exec.items.len(), 1);
        assert_eq!(plan_exec.items[0].pid, 9502);
        assert_eq!(plan_exec.items[0].trim_kind, None);
        assert!(plan_exec.items[0].cooperative);
        assert!(!plan_exec.items[0].cooperative_unload_models);
    }

    /// 三轮审计 P2-05 回归 #10：
    /// 后台托盘模式（无主窗口、无自动清理、无节能全机扫描）下，已修剪进程在 20 秒内回涨至 >=75% 时，
    /// 轻量定向探针立刻触发冷却，并让后续 `build_plan` 跳过该进程。
    #[test]
    fn v032_tray_bounce_watch_triggers_cooldown_within_20s_without_full_scan() {
        let pid = 96_001u32;
        let ct = 9_600_100u64;
        let mb = 1024 * 1024u64;
        let t0 = Instant::now();
        record_trimmed_for_bounce_at(pid, ct, 200 * mb, 40 * mb, t0);
        assert!(has_active_bounce_watches_at(t0));

        // 20 秒后定向探测仅查该 PID：工作集已回涨至 170MB (85% >= 75%)
        let t20 = t0 + Duration::from_secs(20);
        let mut probed = Vec::new();
        let still_watching = poll_active_bounce_watches_with(t20, |p, c| {
            probed.push((p, c));
            if p == pid && c == ct {
                Some(170 * mb)
            } else {
                None
            }
        });
        assert!(probed.contains(&(pid, ct)), "应定向探测已修剪进程");
        assert!(!still_watching, "触发冷却后该进程退出活跃观察集合，后台重新归零扫描");

        // 随后的评估与规划必须把该进程纳入 bounce_back_cooldown 跳过
        let mut p_info = idle_shared(pid, "bouncer.exe", 170, 90);
        p_info.creation_time = ct;
        let inv = inv_with(vec![p_info], 60.0);
        let cooled = evaluate_bounce_cooldown_at(&inv, true, t20 + Duration::from_secs(1));
        assert!(cooled.contains(&(pid, ct)));

        let mut o = opts(Mode::Standard);
        o.bounce_cooled = cooled;
        let plan = build_plan(&inv, &Config::default(), &Rules::builtin(), &o);
        assert!(plan.items.is_empty());
        assert!(plan.skipped.iter().any(|s| s.pid == pid && s.reason == "bounce_back_cooldown"));

        // 清理测试注入的全局 BOUNCE_MAP 条目，避免影响同进程其它用例
        bounce_map().lock().unwrap_or_else(|e| e.into_inner()).remove(&(pid, ct));
    }

    /// 三轮审计 P2-06 回归 #11：
    /// 内核掩码为 0 且无任何候选进程时，`plan_is_noop` 返回 true；
    /// 并且存在任一内核区域或任一候选进程时返回 false。
    #[test]
    fn v032_empty_plan_is_classified_as_noop_without_faking_success() {
        let mut p_empty = CleanProfile::default_for(crate::profiles::ProfileId::Daily);
        p_empty.kernel_mask = 0;
        p_empty.idle_trim_enable = false;
        p_empty.cooperative_release_enable = false;
        let cfg = Config::for_profile(&p_empty);
        let rules = Rules::builtin();
        let mut o = opts(Mode::Standard);
        o.kernel_mask_override = Some(0);
        o.allow_process_trim = false;
        o.allow_cooperative = false;
        let plan_empty = build_plan(&inv_with(vec![idle_shared(9701, "x.exe", 100, 90)], 50.0), &cfg, &rules, &o);
        assert!(plan_is_noop(&plan_empty), "零内核区域 + 零候选必须判定为 NoOp");

        // 仅勾选 1 项内核区域 → 不是 NoOp
        let mut o_kernel = o.clone();
        o_kernel.kernel_mask_override = Some(clean::REDUCT_SYSTEMFILECACHE);
        let plan_k = build_plan(&inv_with(vec![], 50.0), &cfg, &rules, &o_kernel);
        assert!(!plan_is_noop(&plan_k));

        // 零内核区域但有 1 个可修剪进程 → 不是 NoOp
        let mut o_proc = o;
        o_proc.allow_process_trim = true;
        let cfg_trim = Config { idle_trim_enable: true, ..cfg };
        let plan_p = build_plan(&inv_with(vec![idle_shared(9701, "x.exe", 100, 90)], 50.0), &cfg_trim, &rules, &o_proc);
        assert!(!plan_is_noop(&plan_p));
    }

    // -----------------------------------------------------------------------
    // MemTide 修剪判定 / 诊断 / 有限退避 回归（全部合成数据，不触碰真实进程或系统缓存）
    // -----------------------------------------------------------------------

    /// 串行化共享全局退避表的合成时钟用例：避免并行线程用未来时钟清理/改写其它用例的条目。
    static DENIED_BACKOFF_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn synth_trim(
        pid: u32,
        name: &str,
        outcome: TrimOutcome,
        mode: &str,
        stage: &'static str,
    ) -> TrimResult {
        TrimResult {
            pid,
            name: name.to_string(),
            ok: outcome == TrimOutcome::Success,
            outcome,
            stage,
            mode: mode.to_string(),
            ..TrimResult::default()
        }
    }

    #[test]
    fn trim_three_way_tally_and_detail_lines_are_exhaustive() {
        let now = Instant::now();
        let mut tally = TrimTally::default();
        let ok = TrimResult {
            ws_before: Some(120 * 1024 * 1024),
            ws_after: Some(20 * 1024 * 1024),
            private_commit_before: Some(90 * 1024 * 1024),
            private_commit_after: Some(50 * 1024 * 1024),
            page_faults_before: Some(10),
            page_faults_after: Some(16),
            win32_code: Some(0),
            detail: "ok.exe (PID 1) · 会话 1 · 成功：EmptyWorkingSet 返回成功 · Win32=0 · 工作集 120.00 MB→20.00 MB".into(),
            ..synth_trim(1, "ok.exe", TrimOutcome::Success, "shared_dominant", "done")
        };
        let skipped = TrimResult {
            ws_before: Some(200 * 1024 * 1024),
            detail: "cap.exe (PID 2) · 会话 1 · 策略跳过：私有工作集超过安全上限（70.00 MB > 64.00 MB，阶段 gate） · Win32=— · 工作集 200.00 MB→未知".into(),
            ..synth_trim(2, "cap.exe", TrimOutcome::Skipped, "skipped_private_cap", "gate")
        };
        let mut denied = synth_trim(3, "denied.exe", TrimOutcome::Failed, "denied", "open");
        denied.open_errors = vec![5, 5];
        denied.win32_code = Some(5);
        denied.detail = "denied.exe (PID 3) · 会话 1 · 失败：打开进程句柄被拒绝（阶段 open） · Win32=5（重试 Win32=5） · 工作集 未知→未知".into();
        assert!(denied.is_permission_denied());
        assert!(!skipped.is_permission_denied());

        apply_trim_result(&ok, (1, 1001), false, &mut tally, now);
        apply_trim_result(&skipped, (2, 1002), false, &mut tally, now);
        apply_trim_result(&denied, (3, 1003), false, &mut tally, now);

        assert_eq!((tally.ok, tally.skipped, tally.failed), (1, 1, 1), "拒绝访问绝不能混成跳过");
        assert_eq!(tally.ok_pids, vec![1]);
        assert_eq!(tally.details.len(), (tally.ok + tally.skipped + tally.failed) as usize);
        assert_eq!(tally.ws_reclaimed_bytes, 100 * 1024 * 1024);
        assert_eq!(tally.target_commit_delta, -40 * 1024 * 1024);
        assert_eq!(tally.page_fault_delta, 6);
        // 手动清理的权限拒绝不建立自动退避
        assert!(!denied_backoff_identities_at(now).contains(&(3, 1003)));
        // 清理回涨观察（ok 项 100MiB 落差已记录，避免污染其它用例）
        bounce_map().lock().unwrap_or_else(|e| e.into_inner()).remove(&(1, 1001));
    }

    #[test]
    fn post_trim_sampling_failure_never_inflates_reclaim_or_enters_bounce_watch() {
        let now = Instant::now();
        let identity = (424_242u32, 424_242_000u64);
        bounce_map().lock().unwrap_or_else(|e| e.into_inner()).remove(&identity);
        let mut tally = TrimTally::default();
        // 成功返回但修剪后采样失败：ws_after/commit_after/page_faults_after 全为 None
        let unknown_after = TrimResult {
            ws_before: Some(300 * 1024 * 1024),
            ws_after: None,
            private_commit_before: Some(200 * 1024 * 1024),
            private_commit_after: None,
            page_faults_before: Some(100),
            page_faults_after: None,
            sample_after_error: Some(6),
            win32_code: Some(0),
            detail: "unknown.exe (PID 424242) · 会话 1 · 成功：EmptyWorkingSet 返回成功，但修剪后采样失败（Win32=6，回收量未知） · Win32=0 · 工作集 300.00 MB→未知".into(),
            ..synth_trim(424_242, "unknown.exe", TrimOutcome::Success, "shared_dominant", "sample_after")
        };
        apply_trim_result(&unknown_after, identity, false, &mut tally, now);
        assert_eq!(tally.ok, 1, "EmptyWorkingSet 已返回成功，仍计成功");
        assert_eq!(tally.ws_reclaimed_bytes, 0, "后采样失败不得把 ws_after 当 0 虚报回收量");
        assert_eq!(tally.target_commit_delta, 0);
        assert_eq!(tally.page_fault_delta, 0);
        assert!(
            !bounce_map().lock().unwrap_or_else(|e| e.into_inner()).contains_key(&identity),
            "后采样未知的成功项不得加入回涨观察"
        );

        // 对照：前后采样都已知且落差 >= 16MiB → 计入回收量并进入回涨观察
        let known = TrimResult {
            ws_before: Some(300 * 1024 * 1024),
            ws_after: Some(100 * 1024 * 1024),
            ..synth_trim(424_243, "known.exe", TrimOutcome::Success, "shared_dominant", "done")
        };
        let known_id = (424_243u32, 424_243_000u64);
        bounce_map().lock().unwrap_or_else(|e| e.into_inner()).remove(&known_id);
        apply_trim_result(&known, known_id, false, &mut tally, now);
        assert_eq!(tally.ws_reclaimed_bytes, 200 * 1024 * 1024);
        assert!(bounce_map().lock().unwrap_or_else(|e| e.into_inner()).contains_key(&known_id));
        bounce_map().lock().unwrap_or_else(|e| e.into_inner()).remove(&known_id);
    }

    #[test]
    fn planning_pass_then_private_cap_at_execution_is_skip_not_failure() {
        // 合成反例：规划时 120MiB / 共享 80 / 私有 40 → 通过安全闸门成为 SharedDominant 候选
        let mb = 1024 * 1024u64;
        let mut p = idle_shared(880_001, "capdemo.exe", 120, 66);
        p.ws_bytes = 120 * mb;
        p.shared_ws_bytes = 80 * mb;
        p.private_ws_bytes = 40 * mb;
        let cfg = Config { trim_allow_private: false, ..Config::default() };
        let plan = build_plan(&inv_with(vec![p], 50.0), &cfg, &Rules::builtin(), &opts(Mode::Standard));
        assert_eq!(plan.items.len(), 1, "规划期应通过共享闸门");
        assert_eq!(plan.items[0].trim_kind, Some(TrimKind::SharedDominant));

        // 执行时刻：工作集 200MiB / 共享 130 / 私有 70 → 共享占比仍 >= 60%，但私有 70 > 64 触发私有页上限
        assert_eq!(shared_gate_allows(120 * mb, 80 * mb, 40 * mb, 60, 64 * mb), Ok(()));
        assert_eq!(
            shared_gate_allows(200 * mb, 130 * mb, 70 * mb, 60, 64 * mb),
            Err("skipped_private_cap")
        );
        let skipped = TrimResult {
            ws_before: Some(200 * mb),
            ws_after: None,
            detail: "capdemo.exe (PID 880001) · 会话 1 · 策略跳过：私有工作集超过安全上限（70.00 MB > 64.00 MB，阶段 gate） · Win32=— · 工作集 200.00 MB→未知".into(),
            ..synth_trim(880_001, "capdemo.exe", TrimOutcome::Skipped, "skipped_private_cap", "gate")
        };
        let mut tally = TrimTally::default();
        apply_trim_result(&skipped, (880_001, 1000 + 880_001), false, &mut tally, Instant::now());
        assert_eq!((tally.ok, tally.skipped, tally.failed), (0, 1, 0), "执行期私有页上限属策略跳过，不是失败");
        assert_eq!(tally.ws_reclaimed_bytes, 0);
        assert_eq!(tally.details.len(), 1);
        assert!(tally.details[0].contains("策略跳过") && tally.details[0].contains("→未知"));
    }

    #[test]
    fn auto_clean_permission_denied_backoff_is_identity_scoped_and_manual_unrestricted() {
        let _guard = DENIED_BACKOFF_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let id = (881_001u32, 881_001_111u64);
        clear_trim_denied(id);
        assert_eq!(
            (1..=7).map(denied_backoff_secs).collect::<Vec<_>>(),
            vec![60, 120, 240, 480, 900, 900, 900],
            "有限退避：60s 起步指数增长、封顶 15 分钟"
        );

        // 合成“打开句柄两次均被拒绝（5/5）”的真实失败结果：自动清理才建立退避，且计失败不计跳过
        let mut denied = synth_trim(881_001, "denied.exe", TrimOutcome::Failed, "denied", "open");
        denied.open_errors = vec![5, 5];
        denied.win32_code = Some(5);
        denied.detail = "denied.exe (PID 881001) · 会话 1 · 失败：打开进程句柄被拒绝（ERROR_ACCESS_DENIED，两次权限尝试均失败，阶段 open） · Win32=5（重试 Win32=5） · 工作集 未知→未知".into();
        assert!(denied.is_permission_denied());
        let mut tally = TrimTally::default();
        apply_trim_result(&denied, id, true, &mut tally, now);
        assert_eq!((tally.ok, tally.skipped, tally.failed), (0, 0, 1));
        // 窗内拦截；到期放行重试（历史保留供下一次被拒升级——升级序列见
        // auto_clean_denied_backoff_escalates_across_real_scheduling_retries）
        let mid_window = denied_backoff_identities_at(now + Duration::from_secs(59));
        assert!(mid_window.contains(&id));
        let after_expiry = denied_backoff_identities_at(now + Duration::from_secs(60));
        assert!(!after_expiry.contains(&id), "到期放行重试");

        // PID 复用：同一 PID 的新进程（不同 creation_time）不命中旧身份的退避
        let reused = (id.0, id.1 + 777);
        assert!(!mid_window.contains(&reused), "PID 复用不得误伤新身份");

        // 自动清理规划期按身份排除（规划排除，不计执行期 trims_skipped），到期/新身份可再次入列
        let mut p = idle_shared(id.0, "denied.exe", 128, 90);
        p.creation_time = id.1;
        let auto_cfg = Config { smart_clean_enable: true, autoreduct_value: 85, ..Config::default() };
        let mut o = opts(Mode::Auto);
        o.denied_backoff = mid_window.clone();
        let plan = build_plan(&inv_with(vec![p.clone()], 95.0), &auto_cfg, &Rules::builtin(), &o);
        assert!(plan.items.is_empty(), "退避窗内自动清理不再重试该身份");
        assert!(plan.skipped.iter().any(|s| s.pid == id.0 && s.reason == "trim_denied_backoff"));
        // 手动入口的 opts.denied_backoff 恒为空 → 不受退避限制
        let plan_manual = build_plan(&inv_with(vec![p.clone()], 50.0), &Config::default(), &Rules::builtin(), &opts(Mode::Standard));
        assert_eq!(plan_manual.items.len(), 1, "手动清理不受自动退避限制");
        // PID 被复用（新 creation_time）→ 不误伤
        let mut reused_proc = p.clone();
        reused_proc.creation_time = reused.1;
        let plan_reused = build_plan(&inv_with(vec![reused_proc], 95.0), &auto_cfg, &Rules::builtin(), &o);
        assert_eq!(plan_reused.items.len(), 1, "同 PID 新身份不命中旧退避");
        // 到期后同一身份重新进入候选
        o.denied_backoff = after_expiry.clone();
        let plan_expired = build_plan(&inv_with(vec![p], 95.0), &auto_cfg, &Rules::builtin(), &o);
        assert_eq!(plan_expired.items.len(), 1, "退避到期自动恢复重试");

        // 手动清理即使真的被拒也不建立退避（手动不受限、不建不退）
        let manual_id = (881_003u32, 881_003_333u64);
        clear_trim_denied(manual_id);
        let mut manual_denied = synth_trim(manual_id.0, "manual.exe", TrimOutcome::Failed, "denied", "open");
        manual_denied.open_errors = vec![5, 5];
        manual_denied.win32_code = Some(5);
        let mut tm = TrimTally::default();
        apply_trim_result(&manual_denied, manual_id, false, &mut tm, now);
        assert_eq!(tm.failed, 1);
        assert!(!denied_backoff_identities_at(now).contains(&manual_id), "手动清理不建立自动退避");

        // 非权限失败（如查询失败，即使 Win32 码为 5）不得进入权限退避
        let query_fail = TrimResult {
            win32_code: Some(5),
            ..synth_trim(881_002, "q.exe", TrimOutcome::Failed, "denied", "query")
        };
        assert!(!query_fail.is_permission_denied());
        let mut t2 = TrimTally::default();
        apply_trim_result(&query_fail, (881_002, 5), true, &mut t2, now);
        assert!(!denied_backoff_identities_at(now).contains(&(881_002, 5)));

        // 成功会清除该身份的旧退避与历史
        let mut ok_res = synth_trim(id.0, "denied.exe", TrimOutcome::Success, "shared_dominant", "done");
        ok_res.ws_before = Some(100);
        ok_res.ws_after = Some(90);
        apply_trim_result(&ok_res, id, true, &mut tally, now);
        assert!(!denied_backoff_identities_at(now).contains(&id), "成功后清除退避");
        clear_trim_denied(id);
        clear_trim_denied(reused);
        clear_trim_denied(manual_id);
    }

    #[test]
    fn identity_unverifiable_is_planning_exclusion_not_execution_skip() {
        let mut p = idle_shared(882_001, "noidentity.exe", 128, 90);
        p.creation_time = 0; // 采样时读不到创建时间 → 身份不可核实
        let plan = build_plan(&inv_with(vec![p], 50.0), &Config::default(), &Rules::builtin(), &opts(Mode::Standard));
        assert!(plan.items.is_empty(), "身份不可核实绝不进入执行阶段");
        assert!(plan.skipped.iter().any(|s| s.pid == 882_001 && s.reason == "identity_unverifiable"));
        // 规划排除不计入执行期三分类（不是 trims_skipped 也不是 trims_failed）
        let tally = TrimTally::default();
        assert_eq!((tally.ok, tally.skipped, tally.failed), (0, 0, 0));
    }

    #[test]
    fn clean_tally_classifies_all_skip_mixed_and_failures_consistently() {
        // 全跳过（执行期策略/安全跳过 + 内核闸门/版本门控跳过）：不是成功也不是失败，不执行落账
        let all_skip = CleanTally { trims_skipped: 2, kernel_skipped: 3, ..CleanTally::default() };
        let v = classify_clean_tally(&all_skip);
        assert!(!v.ok && v.status == CleanStatus::Skipped && !v.executed, "全跳过不得报成功: {v:?}");
        // 仅内核跳过（如自动 StateUnavailable / 去重窗 RecentlyCleaned）
        let kernel_skip = CleanTally { kernel_skipped: 5, ..CleanTally::default() };
        let v = classify_clean_tally(&kernel_skip);
        assert_eq!((v.ok, v.status, v.executed), (false, CleanStatus::Skipped, false));
        // 混合成功 + 跳过：真实成功成立，跳过不拖成失败
        let mixed_ok_skip = CleanTally { trims_ok: 1, trims_skipped: 1, kernel_ok: 5, kernel_skipped: 1, ..CleanTally::default() };
        let v = classify_clean_tally(&mixed_ok_skip);
        assert_eq!((v.ok, v.status, v.executed), (true, CleanStatus::Ok, true));
        // 混合成功 + 真实失败 → Partial，ok=false（不隐藏真实失败）
        let mixed_fail = CleanTally { trims_ok: 1, trims_failed: 1, kernel_ok: 6, ..CleanTally::default() };
        let v = classify_clean_tally(&mixed_fail);
        assert_eq!((v.ok, v.status, v.executed), (false, CleanStatus::Partial, true));
        // 全部真实失败 → Failed
        let all_fail = CleanTally { trims_failed: 2, kernel_failures: 1, ..CleanTally::default() };
        let v = classify_clean_tally(&all_fail);
        assert_eq!((v.ok, v.status, v.executed), (false, CleanStatus::Failed, true));
        // 协作失败同样计入真实失败（两个入口同口径）
        let coop_only_fail = CleanTally { coop_failed: 1, kernel_ok: 2, ..CleanTally::default() };
        let v = classify_clean_tally(&coop_only_fail);
        assert_eq!((v.ok, v.status), (false, CleanStatus::Partial), "有内核成功但协作失败 → Partial");
        let coop_fail_all = CleanTally { coop_failed: 1, ..CleanTally::default() };
        assert_eq!(classify_clean_tally(&coop_fail_all).status, CleanStatus::Failed);
        let trim_ok_coop_fail = CleanTally { trims_ok: 1, coop_failed: 1, ..CleanTally::default() };
        let v = classify_clean_tally(&trim_ok_coop_fail);
        assert_eq!((v.ok, v.status, v.executed), (false, CleanStatus::Partial, true), "协作失败必须使 ok=false");
        // 全跳过 + 真实失败 → 仍为 Failed（失败不被跳过掩盖）
        let skip_and_fail = CleanTally { trims_skipped: 3, trims_failed: 1, kernel_skipped: 2, ..CleanTally::default() };
        let v = classify_clean_tally(&skip_and_fail);
        assert_eq!((v.ok, v.status, v.executed), (false, CleanStatus::Failed, true));
        // 零动作（无成功/无失败/无跳过）→ Skipped/ok=false/未执行
        let zero = classify_clean_tally(&CleanTally::default());
        assert_eq!((zero.ok, zero.status, zero.executed), (false, CleanStatus::Skipped, false));
    }

    #[test]
    fn kernel_report_summary_counts_gate_skip_and_unsupported_separately() {
        // 闸门跳过（如跨会话 StateUnavailable）：steps 为空、skipped_regions = 区域数、原因显式
        let gate = clean::CleanReport {
            skipped_regions: 3,
            skip_reason: Some(clean::KernelSkipReason::StateUnavailable),
            ..clean::CleanReport::default()
        };
        let (ok, skipped, failures, reason, write_failed) = summarize_kernel_report(&gate);
        assert_eq!((ok, skipped, failures), (0, 3, 0), "闸门跳过不计成功也不计失败");
        assert_eq!(reason.as_deref(), Some("state_unavailable"));
        assert!(!write_failed);

        // 版本门控不支持（STATUS_NOT_SUPPORTED）计跳过；真实失败计失败；成功计成功；互不重复
        let mixed = clean::CleanReport {
            steps: vec![
                clean::StepResult { region: clean::Region::SystemFileCache, status: 0, ok: true },
                clean::StepResult { region: clean::Region::RegistryCache, status: clean::STATUS_NOT_SUPPORTED, ok: false },
                clean::StepResult { region: clean::Region::StandbyList, status: 0xC000_0022u32 as i32, ok: false },
            ],
            ..clean::CleanReport::default()
        };
        let (ok, skipped, failures, reason, write_failed) = summarize_kernel_report(&mixed);
        assert_eq!((ok, skipped, failures), (1, 1, 1));
        assert_eq!(reason, None, "版本门控跳过没有协调原因");
        assert!(write_failed, "有成功步骤但未写共享状态 → 告警标记");

        // 去重窗跳过（RecentlyCleaned）：原因显式、steps 为空、不计失败
        let dedup = clean::CleanReport {
            steps: vec![],
            skipped_regions: 2,
            skip_reason: Some(clean::KernelSkipReason::RecentlyCleaned),
            ..clean::CleanReport::default()
        };
        let (_, skipped, failures, reason, _) = summarize_kernel_report(&dedup);
        assert_eq!((skipped, failures), (2, 0));
        assert_eq!(reason.as_deref(), Some("recently_cleaned"));
    }

    #[test]
    fn last_clean_is_built_from_same_tally_as_outcome() {
        let tally = CleanTally { trims_ok: 1, trims_skipped: 1, trims_failed: 1, coop_ok: 1, coop_failed: 1, kernel_ok: 6, kernel_skipped: 2, kernel_failures: 1 };
        let verdict = classify_clean_tally(&tally);
        assert_eq!((verdict.ok, verdict.status, verdict.executed), (false, CleanStatus::Partial, true));
        let details = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        assert_eq!(details.len(), (tally.trims_ok + tally.trims_skipped + tally.trims_failed) as usize);
        let lc = build_last_clean(
            1234,
            5678,
            "game",
            "auto_interval",
            &tally,
            &verdict,
            vec![101],
            &details,
            4096,
            8192,
            4096,
            77,
            Some("state_unavailable".into()),
            true,
        );
        assert!(!lc.ok);
        assert_eq!(lc.status, "partial");
        assert_eq!((lc.trims_ok, lc.trims_skipped, lc.trims_failed), (1, 1, 1));
        assert_eq!(lc.trim_details, details);
        assert_eq!(lc.trimmed_pids, vec![101]);
        assert!(lc.cooperative_ok && lc.coop_ok == 1 && lc.coop_failed == 1);
        assert_eq!((lc.kernel_ok, lc.kernel_skipped, lc.kernel_failures), (6, 2, 1));
        assert_eq!(lc.kernel_skip_reason.as_deref(), Some("state_unavailable"));
        assert!(lc.kernel_state_write_failed);
        // 同一份 LastClean 序列化给 /v1/status 的 last_clean，字段与 out 同源
        let v = serde_json::to_value(&lc).unwrap();
        assert_eq!(v["trims_skipped"], json!(1));
        assert_eq!(v["trim_details"].as_array().map(|a| a.len()), Some(3));
        assert_eq!(v["kernel_skipped"], json!(2));
        assert_eq!(v["kernel_skip_reason"], json!("state_unavailable"));
        assert_eq!(v["status"], json!("partial"));
        assert_eq!(v["ok"], json!(false));

        // 全跳过不落账：verdict.executed=false（两个入口据此跳过 set_last_clean / StatisticLastReduct）
        let skip_verdict = classify_clean_tally(&CleanTally { trims_skipped: 3, kernel_skipped: 2, ..CleanTally::default() });
        assert!(!skip_verdict.executed && !skip_verdict.ok && skip_verdict.status == CleanStatus::Skipped);
    }

    /// 返修反例（真实调度路径）：自动任务只有在退避到期后才会再次尝试；
    /// 到期查询必须“放行重试”但保留连续拒绝历史，再次被拒后才能按 60→120→240→480→900 升级并封顶。
    /// 合成时钟：查询 denied_backoff_identities_at → build_plan 放行 → apply_trim_result 真实归并“再次被拒”。
    #[test]
    fn auto_clean_denied_backoff_escalates_across_real_scheduling_retries() {
        let _guard = DENIED_BACKOFF_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base = Instant::now();
        let id = (883_001u32, 883_001_777u64);
        let other_b = (883_002u32, 883_002_777u64);
        let other_c = (883_003u32, 883_003_777u64);
        for k in [id, other_b, other_c] {
            clear_trim_denied(k);
        }
        let mut p = idle_shared(id.0, "denied.exe", 128, 90);
        p.creation_time = id.1;
        let auto_cfg = Config { smart_clean_enable: true, autoreduct_value: 85, ..Config::default() };
        let denied_result = {
            let mut d = synth_trim(id.0, "denied.exe", TrimOutcome::Failed, "denied", "open");
            d.open_errors = vec![5, 5];
            d.win32_code = Some(5);
            d.detail = "denied.exe (PID 883001) · 会话 1 · 失败：打开进程句柄被拒绝（ERROR_ACCESS_DENIED，两次权限尝试均失败，阶段 open） · Win32=5（重试 Win32=5） · 工作集 未知→未知".into();
            d
        };
        let other_denied = |pid: u32| {
            let mut d = synth_trim(pid, "other.exe", TrimOutcome::Failed, "denied", "open");
            d.open_errors = vec![5, 5];
            d.win32_code = Some(5);
            d.detail = "other.exe · 失败：打开进程句柄被拒绝（阶段 open） · Win32=5（重试 Win32=5） · 工作集 未知→未知".into();
            d
        };
        // 真实调度：plan_opts_for_profile 对自动清理调用 denied_backoff_identities_at(now)，结果喂给 build_plan
        let plan_for = |blocked: &HashSet<(u32, u64)>| {
            let mut o = opts(Mode::Auto);
            o.denied_backoff = blocked.clone();
            build_plan(&inv_with(vec![p.clone()], 95.0), &auto_cfg, &Rules::builtin(), &o)
        };
        // 真实执行归并：被拒结果经 apply_trim_result(is_auto=true) 进入退避记录（不直接调记录函数）
        let auto_attempt_denied_at = |t: Instant, who: (u32, u64), res: &TrimResult| {
            let mut tally = TrimTally::default();
            apply_trim_result(res, who, true, &mut tally, t);
            assert_eq!((tally.ok, tally.skipped, tally.failed), (0, 0, 1));
        };

        // 第 1 次被拒 → 60s
        let mut last_denied = base;
        auto_attempt_denied_at(last_denied, id, &denied_result);

        // 期望的退避序列：60 → 120 → 240 → 480 → 900 → 900（封顶）
        let expected = [60u64, 120, 240, 480, 900, 900];
        for (round, &secs) in expected.iter().enumerate() {
            // 窗内（起始与末秒）：仍被拦截，且规划期被排除（规划排除，不计执行期 trims_skipped）
            for probe in [1u64, secs - 1] {
                let blocked = denied_backoff_identities_at(last_denied + Duration::from_secs(probe));
                assert!(blocked.contains(&id), "第 {} 轮：退避窗 {}s 内第 {}s 应仍拦截", round + 1, secs, probe);
                let plan = plan_for(&blocked);
                assert!(plan.items.is_empty(), "第 {} 轮：退避窗内不应进入执行", round + 1);
                assert!(plan.skipped.iter().any(|s| s.pid == id.0 && s.reason == "trim_denied_backoff"));
            }
            // 中途其他目标也被拒绝并写入退避（不得清掉/重置本目标历史）
            if round == 0 {
                auto_attempt_denied_at(last_denied + Duration::from_secs(30), other_b, &other_denied(other_b.0));
                auto_attempt_denied_at(last_denied + Duration::from_secs(45), other_c, &other_denied(other_c.0));
                assert!(denied_backoff_identities_at(last_denied + Duration::from_secs(50)).contains(&other_b));
            }
            // 到期：真实查询必须放行重试（不再拦截），规划也放行
            let retry_at = last_denied + Duration::from_secs(secs);
            let blocked = denied_backoff_identities_at(retry_at);
            assert!(!blocked.contains(&id), "第 {} 轮：{}s 到期应放行重试", round + 1, secs);
            let plan = plan_for(&blocked);
            assert_eq!(plan.items.len(), 1, "第 {} 轮：到期后自动任务应重新纳入候选", round + 1);
            assert_eq!(plan.items[0].pid, id.0);
            // 到期后自动任务真的再试一次 → 再次被拒 → 走真实归并记录
            auto_attempt_denied_at(retry_at, id, &denied_result);
            last_denied = retry_at;
            // 下一次退避必须按序列升级（旧版在到期查询时删除历史 → 每次都从 60s 重来）
            if let Some(&next_secs) = expected.get(round + 1) {
                let next_blocked = denied_backoff_identities_at(last_denied + Duration::from_secs(next_secs - 1));
                assert!(
                    next_blocked.contains(&id),
                    "第 {} 次连续拒绝后应退避 {}s，但第 {}s 已不拦截（旧版到期查询删除历史 → 从 60s 重来）",
                    round + 2, next_secs, next_secs - 1
                );
            } else {
                // 封顶验证：第 7 次拒绝后仍为 900s（窗内拦截、到期放行）
                assert!(denied_backoff_identities_at(last_denied + Duration::from_secs(899)).contains(&id));
                assert!(!denied_backoff_identities_at(last_denied + Duration::from_secs(900)).contains(&id));
            }
        }
        // 手动入口不受退避限制：即使当前仍在拦截窗内，手动规划 opts.denied_backoff 恒为空
        let manual = build_plan(&inv_with(vec![p.clone()], 50.0), &Config::default(), &Rules::builtin(), &opts(Mode::Standard));
        assert_eq!(manual.items.len(), 1, "手动清理不受自动退避限制");
        // 成功会清除历史：下一次被拒从 60s 重新开始
        let mut ok_res = synth_trim(id.0, "denied.exe", TrimOutcome::Success, "shared_dominant", "done");
        ok_res.ws_before = Some(100);
        ok_res.ws_after = Some(90);
        let mut tally = TrimTally::default();
        apply_trim_result(&ok_res, id, true, &mut tally, last_denied);
        assert!(!denied_backoff_identities_at(last_denied).contains(&id), "成功后清除退避与历史");
        auto_attempt_denied_at(last_denied, id, &denied_result);
        assert!(denied_backoff_identities_at(last_denied + Duration::from_secs(59)).contains(&id));
        assert!(!denied_backoff_identities_at(last_denied + Duration::from_secs(60)).contains(&id), "成功后重新从 60s 起步");
        for k in [id, other_b, other_c] {
            clear_trim_denied(k);
        }
    }

    /// 合成“打开句柄两次均被拒绝（5/5）”的真实失败结果（供退避历史/容量用例走 apply_trim_result 真实归并）。
    fn synth_denied(pid: u32) -> TrimResult {
        let mut d = synth_trim(pid, "denied.exe", TrimOutcome::Failed, "denied", "open");
        d.open_errors = vec![5, 5];
        d.win32_code = Some(5);
        d.detail = "denied.exe · 失败：打开进程句柄被拒绝（阶段 open） · Win32=5（重试 Win32=5） · 工作集 未知→未知".into();
        d
    }

    /// 历史保留与清理：到期只放行重试、不删历史；TTL-1 仍保留（再次被拒升级），TTL 整点才清理；
    /// 中途写入其它目标不得清掉/重置已有历史；清理过期条目不得误删较新历史。
    #[test]
    fn denied_backoff_history_is_retained_across_expiry_then_cleaned_after_ttl() {
        let _guard = DENIED_BACKOFF_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let t0 = Instant::now();
        let ttl = Duration::from_secs(TRIM_DENIED_HISTORY_TTL_SECS);
        assert!(
            TRIM_DENIED_HISTORY_TTL_SECS > TRIM_DENIED_BACKOFF_MAX_SECS,
            "历史保留期须长于退避上限，到期重试再次被拒时才能升级"
        );
        let x = (884_001u32, 884_001_111u64); // 保留期边界：TTL-1 时历史仍在 → 升级
        let y = (884_002u32, 884_002_222u64); // TTL 整点：历史被清理 → 从 60s 重来
        let z = (884_003u32, 884_003_333u64); // 先被拒，后过期清理（不误伤他人）
        let w = (884_004u32, 884_004_444u64); // 中途写入的其它目标：历史较新，清理 z 时不受影响
        for k in [x, y, z, w] {
            clear_trim_denied(k);
        }

        // t0：x/y/z 各被拒一次（60s 窗），经真实归并 apply_trim_result(is_auto=true) 记录
        for k in [x, y, z] {
            let mut tally = TrimTally::default();
            apply_trim_result(&synth_denied(k.0), k, true, &mut tally, t0);
            assert_eq!((tally.ok, tally.skipped, tally.failed), (0, 0, 1));
        }
        // 到期查询：放行重试但不删历史（直接看内部表仍在）
        assert!(!denied_backoff_identities_at(t0 + Duration::from_secs(60)).contains(&x));
        {
            let map = trim_denied_map().lock().unwrap_or_else(|e| e.into_inner());
            assert!(map.contains_key(&x), "到期查询不得删除仍在保留期内的历史");
        }
        // 中途写入其它目标（t0+1000s），不得清掉/重置 x/y/z 的历史
        let mut tw = TrimTally::default();
        apply_trim_result(&synth_denied(w.0), w, true, &mut tw, t0 + Duration::from_secs(1000));
        assert!(denied_backoff_identities_at(t0 + Duration::from_secs(1059)).contains(&w));
        {
            let map = trim_denied_map().lock().unwrap_or_else(|e| e.into_inner());
            assert!(map.contains_key(&x) && map.contains_key(&y) && map.contains_key(&z),
                "写入其它目标不得清掉已有历史");
            assert_eq!(map.get(&x).map(|e| e.denials), Some(1), "其它目标写入不得重置已有连续拒绝次数");
        }

        // 保留期边界 TTL-1：x 的历史仍在 → 再次被拒升级为 120s
        let x_retry = t0 + ttl - Duration::from_secs(1);
        assert!(!denied_backoff_identities_at(x_retry).contains(&x));
        let mut tx = TrimTally::default();
        apply_trim_result(&synth_denied(884_001), x, true, &mut tx, x_retry);
        assert!(
            denied_backoff_identities_at(x_retry + Duration::from_secs(119)).contains(&x),
            "保留期内（TTL-1）历史仍在 → 应升级为 120s"
        );
        assert!(!denied_backoff_identities_at(x_retry + Duration::from_secs(120)).contains(&x));

        // TTL 整点：y、z 的历史到期被清理；w（较新）与 x（刚续拒）保留
        let at_ttl = t0 + ttl;
        assert!(!denied_backoff_identities_at(at_ttl).contains(&y));
        {
            let map = trim_denied_map().lock().unwrap_or_else(|e| e.into_inner());
            assert!(!map.contains_key(&y), "超过保留期的 y 历史应被清理");
            assert!(!map.contains_key(&z), "超过保留期的 z 历史应被清理");
            assert!(map.contains_key(&w), "中途写入的 w 历史较新，清理过期条目时不得误删");
            assert!(map.contains_key(&x), "x 刚在 TTL-1 重新被拒，历史最新，不得误删");
        }
        let mut ty = TrimTally::default();
        apply_trim_result(&synth_denied(884_002), y, true, &mut ty, at_ttl);
        assert!(denied_backoff_identities_at(at_ttl + Duration::from_secs(59)).contains(&y));
        assert!(
            !denied_backoff_identities_at(at_ttl + Duration::from_secs(60)).contains(&y),
            "历史到期清理后从 60s 重新起步"
        );
        // w 历史保留 → 在 t0+TTL 再次被拒升级为 120s
        let mut tw2 = TrimTally::default();
        apply_trim_result(&synth_denied(884_004), w, true, &mut tw2, at_ttl);
        assert!(
            denied_backoff_identities_at(at_ttl + Duration::from_secs(119)).contains(&w),
            "未过期的 w 历史应保留并升级为 120s"
        );
        assert!(!denied_backoff_identities_at(at_ttl + Duration::from_secs(120)).contains(&w));
        for k in [x, y, z, w] {
            clear_trim_denied(k);
        }
    }

    /// 历史表容量上限：局部表用与全局同一组纯函数（trim_denied_record / trim_denied_blocked），
    /// 覆盖“当前拦截”与“历史保留”分离：只淘汰当前不拦截且历史最旧的条目，活跃条目不淘汰。
    #[test]
    fn denied_backoff_history_capacity_is_bounded_and_keeps_active_entries() {
        let mut book: HashMap<(u32, u64), DeniedBackoffEntry> = HashMap::new();
        let base = Instant::now();
        let max = TRIM_DENIED_HISTORY_MAX_ENTRIES;
        let n = max + 20;
        // 依次写入 n 个不同目标（彼此隔离，写入时刻递增 1s）：超过上限时只淘汰“已到期且历史最旧”的条目
        for i in 0..n {
            trim_denied_record(
                &mut book,
                (885_000 + i as u32, 885_000 + i as u64),
                base + Duration::from_secs(i as u64),
            );
        }
        assert!(book.len() <= max, "历史表必须有界: len={} max={}", book.len(), max);
        let oldest = (885_000u32, 885_000u64);
        assert!(!book.contains_key(&oldest), "最旧的过期历史应被容量淘汰");
        // 仍在退避窗内的活跃条目不可被容量淘汰
        let active = (886_000u32, 886_000_000u64);
        let now2 = base + Duration::from_secs(n as u64 + 1);
        trim_denied_record(&mut book, active, now2);
        assert!(book.len() <= max);
        assert!(
            trim_denied_blocked(&mut book, now2 + Duration::from_secs(59)).contains(&active),
            "正在拦截的活跃条目不得被容量淘汰"
        );
        // 被淘汰的旧目标：历史重置 → 再次被拒从 60s 起步
        trim_denied_record(&mut book, oldest, now2);
        assert!(trim_denied_blocked(&mut book, now2 + Duration::from_secs(59)).contains(&oldest));
        assert!(
            !trim_denied_blocked(&mut book, now2 + Duration::from_secs(60)).contains(&oldest),
            "被容量淘汰的目标重新从 60s 起步"
        );
        // 未被淘汰的较新历史（仍在该表内且未过 TTL）→ 再次被拒升级为 120s
        let kept = (885_200u32, 885_200u64);
        assert!(book.contains_key(&kept), "较新的历史不应被淘汰");
        trim_denied_record(&mut book, kept, now2);
        assert!(
            trim_denied_blocked(&mut book, now2 + Duration::from_secs(119)).contains(&kept),
            "保留的历史应使退避升级为 120s"
        );
        assert!(!trim_denied_blocked(&mut book, now2 + Duration::from_secs(120)).contains(&kept));
        assert!(book.len() <= max);
        // TTL 清理同样作用于局部表：全部条目历史保留期过后，一次查询即清空（有界且可清空）
        let far = now2 + Duration::from_secs(TRIM_DENIED_HISTORY_TTL_SECS + 120);
        let _ = trim_denied_blocked(&mut book, far);
        assert!(book.is_empty(), "历史保留期过后应全部清理，表有界可清空");
    }

    /// 第二轮返修反例：同一时刻写入 max+1 个不同身份，全部处于拦截中（可淘汰集为空）。
    /// 总容量已满且全活跃时必须拒绝收录新增身份：不得突破上限、不得抹除已有活跃记录；
    /// 已存在身份仍可更新；本次真实失败统计不受影响；有可淘汰历史时仍按旧策略腾位。
    #[test]
    fn denied_backoff_full_active_table_refuses_new_identity_without_evicting() {
        let _guard = DENIED_BACKOFF_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut book: HashMap<(u32, u64), DeniedBackoffEntry> = HashMap::new();
        let base = Instant::now();
        let max = TRIM_DENIED_HISTORY_MAX_ENTRIES;
        let id = |i: usize| (887_000u32 + i as u32, 887_000_000u64 + i as u64);
        // 同一时刻写入 max 个不同身份 → 全部 retry_after = base+60s，全部活跃
        for i in 0..max {
            trim_denied_record(&mut book, id(i), base);
        }
        assert_eq!(book.len(), max);
        let blocked_at = base + Duration::from_secs(59);
        assert_eq!(
            trim_denied_blocked(&mut book, blocked_at).len(),
            max,
            "全部 {} 个身份都应处于拦截中",
            max
        );
        // 第 max+1 个新身份（同一时刻，全部活跃 → 可淘汰集为空）：必须拒绝收录，不得超限、不得抹除活跃记录
        let newcomer = id(max);
        trim_denied_record(&mut book, newcomer, base);
        assert!(book.len() <= max, "全活跃满容量时不得突破上限: len={} max={}", book.len(), max);
        assert!(!book.contains_key(&newcomer), "全活跃满容量时应拒绝收录新身份");
        assert_eq!(trim_denied_blocked(&mut book, blocked_at).len(), max, "已有活跃记录不得被抹除");
        for i in 0..max {
            assert!(book.contains_key(&id(i)), "既有活跃身份 {} 不得被淘汰", i);
        }
        // 拒绝收录退避不得影响“本次真实失败统计”：仍计 failed，明细照常记录
        let mut tally = TrimTally::default();
        apply_trim_result(&synth_denied(newcomer.0), newcomer, true, &mut tally, base);
        assert_eq!((tally.ok, tally.skipped, tally.failed), (0, 0, 1), "拒绝收录退避不得改变真实失败统计");
        assert_eq!(tally.details.len(), 1);
        assert!(!book.contains_key(&newcomer), "统计已计失败，但退避表仍不得超限收录");
        // 已存在身份在全活跃满容量时仍可更新：再次被拒 → 120s（原退避序列不受影响）
        let existing = id(0);
        trim_denied_record(&mut book, existing, base);
        assert!(
            trim_denied_blocked(&mut book, base + Duration::from_secs(119)).contains(&existing),
            "已存在身份满容量时仍可升级为 120s"
        );
        assert!(!trim_denied_blocked(&mut book, base + Duration::from_secs(120)).contains(&existing));
        assert!(book.len() <= max);
        // 到期后腾位：base+60s 时其余条目 retry_after<=now 成为可淘汰历史 → 新身份可收录，只淘汰到期最旧历史
        let after_expiry = base + Duration::from_secs(60);
        let newcomer2 = id(max + 1);
        trim_denied_record(&mut book, newcomer2, after_expiry);
        assert_eq!(book.len(), max, "到期腾位后新身份应收录且总数不超限");
        assert!(book.contains_key(&newcomer2), "到期后出现可淘汰历史，应允许新身份收录");
        assert!(book.contains_key(&existing), "仍在拦截中的身份（120s 窗内）不得被淘汰");
        // 原退避序列不变（全新局部表，沿“到期放行 → 再次被拒”调度路径）：60→120→240→480→900→900 封顶
        let mut seq: HashMap<(u32, u64), DeniedBackoffEntry> = HashMap::new();
        let fresh = (888_001u32, 888_001_000u64);
        let mut t = base;
        for (round, secs) in [60u64, 120, 240, 480, 900, 900].iter().enumerate() {
            trim_denied_record(&mut seq, fresh, t);
            assert!(
                trim_denied_blocked(&mut seq, t + Duration::from_secs(secs - 1)).contains(&fresh),
                "round {round}: 应在 {secs}s 内拦截"
            );
            assert!(
                !trim_denied_blocked(&mut seq, t + Duration::from_secs(*secs)).contains(&fresh),
                "round {round}: 到期 {secs}s 应放行重试"
            );
            t += Duration::from_secs(*secs); // 到期后才再次被拒（真实调度节奏）
        }
        assert_eq!(seq.len(), 1, "同一身份沿调度重试只保留一条历史，不因续拒新增条目");
    }
}
