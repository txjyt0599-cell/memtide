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
    ComfyFreeResult, TrimRequest, TrimResult, comfy_check_queue_idle, comfy_port_from_url,
    shared_gate_allows, shared_ratio_raw,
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
const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BBu32 as i32;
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
                // ── 3) 桌面增强与常用工具链 ──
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
                // ── 主流本地大模型 / 绘图 / 语音推理引擎（含 Brilliance/Radiance、Strata/PolyStrata 等） ──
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
                ai_name("llama-mtmd*.exe"),
                ai_name("llama-quantize*.exe"),
                ai_name("llama-swap*.exe"),
                ai_name("ik_llama*.exe"),
                ai_name("ollama.exe"),
                ai_name("ollama_llama_server.exe"),
                ai_name("ollama*.exe"),
                ai_name("comfyui*.exe"),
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
                ai_py("gpt-sovits"),
                ai_py("gpt_sovits"),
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
        // Brilliance (Radiance) / Strata (PolyStrata) / llama.cpp / Ollama 原生推理宿主
        "radiance*.exe",
        "rad-sidecar*.exe",
        "rad-drafter*.exe",
        "strata*.exe",
        "polystrata*.exe",
        "llama-server*.exe",
        "llama-cli*.exe",
        "llama-bench*.exe",
        "llama-mtmd*.exe",
        "llama-quantize*.exe",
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
    pub trims_failed: u32,
    pub coop_ok: u32,
    pub coop_failed: u32,
    pub kernel_ok: u32,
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
        "mmap AI runtimes (Brilliance/Radiance/Strata/PolyStrata/llama-server/ollama/koboldcpp/sd.exe/whisper-server) skip EmptyWorkingSet while AiIdle unless AllowAiWeightTrim=true",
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
fn record_trimmed_for_bounce(pid: u32, creation_time: u64, ws_before: u64, ws_after: u64) {
    record_trimmed_for_bounce_at(pid, creation_time, ws_before, ws_after, Instant::now());
}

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
    pub freed_bytes: u64,
    pub before_used: u64,
    pub after_used: u64,
    pub duration_ms: u64,
    pub trims_ok: u32,
    pub trims_failed: u32,
    pub trimmed_pids: Vec<u32>,
    pub cooperative_ok: bool,
    pub kernel_failures: u32,
    pub elevated: bool,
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

    // 1) 逐进程修剪（先收后扫，记录回涨跟踪与五维真实指标）
    let mut trims: Vec<TrimResult> = Vec::new();
    let mut ws_reclaimed_bytes: u64 = 0;
    let mut target_commit_delta: i64 = 0;
    let mut page_fault_delta: i64 = 0;
    for item in &plan.items {
        if let Some(kind) = item.trim_kind {
            let trim_req = TrimRequest {
                pid: item.pid,
                expected_name: Some(item.name.clone()),
                expected_creation_time: Some(item.creation_time),
                allow_private: kind == TrimKind::Full,
                min_ws_bytes,
                bypass_min_ws: item.bypass_min_ws,
                shared_ratio_threshold: cfg.shared_ratio_threshold,
                max_safe_private_ws_bytes: max_safe_private_bytes,
            };
            let tr = crate::trim::trim_process_with(&trim_req);
            if tr.ok {
                ws_reclaimed_bytes = ws_reclaimed_bytes
                    .saturating_add(tr.ws_before.saturating_sub(tr.ws_after));
                target_commit_delta = target_commit_delta
                    .saturating_add(tr.private_commit_after as i64 - tr.private_commit_before as i64);
                page_fault_delta = page_fault_delta
                    .saturating_add(tr.page_faults_after as i64 - tr.page_faults_before as i64);
                record_trimmed_for_bounce(item.pid, item.creation_time, tr.ws_before, tr.ws_after);
            }
            trims.push(tr);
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
        }
    }

    // 3) 内核区域清理（完全按场景勾选掩码执行）
    let report = if plan.mask != 0 {
        clean::perform_clean(plan.mask)
    } else {
        clean::CleanReport { steps: Vec::new() }
    };

    let mem_after = crate::sysinfo::memory_info();
    let after_used = mem_after.physical_memory.used_bytes;
    let after_commit = mem_after.page_file.used_bytes;
    let physical_freed_bytes = before_used.saturating_sub(after_used);
    let system_commit_delta_bytes = after_commit as i64 - before_commit as i64;
    let duration_ms = t0.elapsed().as_millis() as u64;

    let trims_ok = trims.iter().filter(|t| t.ok).count() as u32;
    let trims_failed = trims.iter().filter(|t| !t.ok).count() as u32;
    let trimmed_pids: Vec<u32> = trims.iter().filter(|t| t.ok).map(|t| t.pid).collect();
    let kernel_failures = report
        .steps
        .iter()
        .filter(|s| !s.ok && s.status != STATUS_NOT_SUPPORTED)
        .count() as u32;
    let kernel_ok = report.steps.iter().filter(|s| s.ok).count() as u32;
    let any_ok = trims_ok > 0 || coop_ok > 0 || kernel_ok > 0;
    let any_fail = trims_failed > 0 || coop_failed > 0 || kernel_failures > 0;
    let status = if !any_fail {
        CleanStatus::Ok
    } else if any_ok {
        CleanStatus::Partial
    } else {
        CleanStatus::Failed
    };
    let clean_ok = kernel_failures == 0 && coop_failed == 0 && !(trims_ok == 0 && trims_failed > 0);

    let now_s = unix_secs();
    crate::config::set_i64("StatisticLastReduct", now_s);
    set_last_clean(LastClean {
        time_unix: now_s,
        time_ms: unix_ms(),
        mode: profile.id.as_str().to_string(),
        reason: reason.to_string(),
        ok: clean_ok,
        freed_bytes: physical_freed_bytes,
        before_used,
        after_used,
        duration_ms,
        trims_ok,
        trims_failed,
        trimmed_pids,
        cooperative_ok: coop_ok > 0,
        kernel_failures,
        elevated: true,
    });

    if crate::config::get_bool("LogCleanResults", false) || is_auto {
        crate::log::info(&format!(
            "ProfileClean profile={} reason={} ok={} phys_freed={} ws_reclaimed={} sys_commit_delta={} proc_commit_delta={} mask=0x{:02X} trims={}/{} coop={}/{} kernel_fail={} duration_ms={}",
            profile.id.as_str(),
            reason,
            clean_ok,
            physical_freed_bytes,
            ws_reclaimed_bytes,
            system_commit_delta_bytes,
            target_commit_delta,
            plan.mask,
            trims_ok,
            trims_ok + trims_failed,
            coop_ok,
            coop_ok + coop_failed,
            kernel_failures,
            duration_ms,
        ));
    }

    out.ok = clean_ok;
    out.executed = true;
    out.no_op = false;
    out.status = status;
    out.physical_freed_bytes = physical_freed_bytes;
    out.ws_reclaimed_bytes = ws_reclaimed_bytes;
    out.system_commit_delta_bytes = system_commit_delta_bytes;
    out.target_private_commit_delta_bytes = target_commit_delta;
    out.page_fault_delta = page_fault_delta;
    out.trims_ok = trims_ok;
    out.trims_failed = trims_failed;
    out.coop_ok = coop_ok;
    out.coop_failed = coop_failed;
    out.kernel_ok = kernel_ok;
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
            "reason": "busy",
        });
    };

    let t0 = Instant::now();
    let mem_before = crate::sysinfo::memory_info();
    let before_used = mem_before.physical_memory.used_bytes;
    let before_commit = mem_before.page_file.used_bytes;
    let min_ws_bytes = cfg.min_trim_working_set_mb as u64 * 1024 * 1024;
    let max_safe_private_bytes = cfg.max_safe_private_ws_mb as u64 * 1024 * 1024;

    // 1) 逐进程修剪（传入 name + creation_time 防 TOCTOU，共用同一阈值闸门）
    let mut trims: Vec<TrimResult> = Vec::new();
    let mut ws_reclaimed_bytes = 0u64;
    let mut target_commit_delta = 0i64;
    let mut page_fault_delta = 0i64;
    for item in &plan.items {
        if let Some(kind) = item.trim_kind {
            let trim_req = TrimRequest {
                pid: item.pid,
                expected_name: Some(item.name.clone()),
                expected_creation_time: Some(item.creation_time),
                allow_private: kind == TrimKind::Full,
                min_ws_bytes,
                bypass_min_ws: item.bypass_min_ws,
                shared_ratio_threshold: cfg.shared_ratio_threshold,
                max_safe_private_ws_bytes: max_safe_private_bytes,
            };
            let tr = crate::trim::trim_process_with(&trim_req);
            if tr.ok {
                ws_reclaimed_bytes = ws_reclaimed_bytes
                    .saturating_add(tr.ws_before.saturating_sub(tr.ws_after));
                target_commit_delta = target_commit_delta
                    .saturating_add(tr.private_commit_after as i64 - tr.private_commit_before as i64);
                page_fault_delta = page_fault_delta
                    .saturating_add(tr.page_faults_after as i64 - tr.page_faults_before as i64);
                record_trimmed_for_bounce(item.pid, item.creation_time, tr.ws_before, tr.ws_after);
            }
            trims.push(tr);
        }
    }

    // 2) 协作释放：先验 /queue 空闲再 /free
    let mut cooperative: Vec<Value> = Vec::new();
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
        cooperative.push(json!({
            "target": "comfyui",
            "pids": coop_pids,
            "url": cfg.comfy_ui_url,
            "unload_models": coop_unload,
            "ok": r.ok,
            "detail": r.detail,
        }));
    }

    // 3) 内核清理最后执行
    let report = clean::perform_clean(plan.mask);
    let kernel_steps: Vec<Value> = report
        .steps
        .iter()
        .map(|s| {
            json!({
                "region": region_name(s.region),
                "status": s.status as u32,
                "status_hex": format!("0x{:08X}", s.status as u32),
                "ok": s.ok,
            })
        })
        .collect();

    let mem_after = crate::sysinfo::memory_info();
    let after_used = mem_after.physical_memory.used_bytes;
    let after_commit = mem_after.page_file.used_bytes;
    let freed_bytes = before_used.saturating_sub(after_used);
    let system_commit_delta_bytes = after_commit as i64 - before_commit as i64;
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

    let trims_ok = trims.iter().filter(|t| t.ok).count() as u32;
    let trims_failed = trims.iter().filter(|t| !t.ok).count() as u32;
    let trimmed_pids: Vec<u32> = trims.iter().filter(|t| t.ok).map(|t| t.pid).collect();
    let cooperative_ok = cooperative
        .iter()
        .any(|c| c.get("ok").and_then(Value::as_bool).unwrap_or(false));
    let kernel_failures = report
        .steps
        .iter()
        .filter(|s| !s.ok && s.status != STATUS_NOT_SUPPORTED)
        .count() as u32;
    let kernel_ok = report.steps.iter().filter(|s| s.ok).count() as u32;
    let coop_failed = cooperative
        .iter()
        .filter(|c| !c.get("ok").and_then(Value::as_bool).unwrap_or(false))
        .count() as u32;
    let any_ok = trims_ok > 0 || cooperative_ok || kernel_ok > 0;
    let any_fail = trims_failed > 0 || coop_failed > 0 || kernel_failures > 0;
    let status = if !any_fail {
        CleanStatus::Ok
    } else if any_ok {
        CleanStatus::Partial
    } else {
        CleanStatus::Failed
    };
    let clean_ok = kernel_failures == 0 && !(trims_ok == 0 && trims_failed > 0);

    let summary = LastClean {
        time_unix: unix_secs(),
        time_ms: unix_ms(),
        mode: mode.as_str().to_string(),
        reason: reason.clone(),
        ok: clean_ok,
        freed_bytes,
        before_used,
        after_used,
        duration_ms,
        trims_ok,
        trims_failed,
        trimmed_pids,
        cooperative_ok,
        kernel_failures,
        elevated: true,
    };
    set_last_clean(summary);

    crate::log::info(&format!(
        "AgentClean mode={} reason={} ok={} freed_bytes={} ws_reclaimed={} sys_commit_delta={} before_used={} after_used={} duration_ms={} trims_ok={} trims_failed={} cooperative_calls={} kernel_failures={}",
        mode.as_str(),
        reason,
        clean_ok,
        freed_bytes,
        ws_reclaimed_bytes,
        system_commit_delta_bytes,
        before_used,
        after_used,
        duration_ms,
        trims_ok,
        trims_failed,
        cooperative.len(),
        kernel_failures
    ));

    json!({
        "ok": clean_ok,
        "status": status.as_str(),
        "no_op": false,
        "mode": mode.as_str(),
        "executed": true,
        "dry_run": false,
        "freed_bytes": freed_bytes,
        "ws_reclaimed_bytes": ws_reclaimed_bytes,
        "system_commit_delta_bytes": system_commit_delta_bytes,
        "target_private_commit_delta_bytes": target_commit_delta,
        "page_fault_delta": page_fault_delta,
        "before_used": before_used,
        "after_used": after_used,
        "duration_ms": duration_ms,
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
    fn precision_cmdline_and_exe_protection_allows_ordinary_dev_servers() {
        let custom = Rules::from_file_text(
            r#"{"version":1,"protect":[{"name":"node.exe","cmdline_contains":"mcp-host","reason":"MCP host"},{"exe_contains":"\\MyTools\\","reason":"workspace"}]}"#,
        )
        .unwrap();
        let cfg = Config { trim_allow_private: true, agent_allow_deep: true, ..Config::default() };

        // 命中命令行关键词的宿主 node.exe → 受保护
        let mut mcp_node = idle_shared(7101, "node.exe", 1500, 12);
        mcp_node.cmdline = r#"node.exe C:\Tools\mcp-host\server.js"#.into();
        // 普通前端开发服务器 node.exe → 不误锁
        let mut dev_node = idle_shared(7103, "node.exe", 200, 80);
        dev_node.cmdline = r#"node.exe C:\Projects\vite-dev.js"#.into();
        // 命中 exe_contains 路径前缀的工具进程 → 受保护
        let mut app = idle_shared(7104, "tool.exe", 100, 80);
        app.exe = r#"C:\MyTools\tool.exe"#.into();

        let inv = inv_with(vec![mcp_node, dev_node, app], 50.0);
        let c = build_classify_ctx(&inv, &cfg, &custom, 999_999, 1, None, false);
        assert_eq!(classify(&inv.processes[0], &c).class, ProcClass::Protected);
        assert_eq!(classify(&inv.processes[1], &c).class, ProcClass::Idle);
        assert_eq!(classify(&inv.processes[2], &c).class, ProcClass::Protected);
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

        // 1) 主流本地大模型 / 绘图 / 语音引擎（含 Brilliance/Radiance 与 Strata/PolyStrata）均识别为 AI 并保护权重与 EcoQoS
        let mut llama_busy = idle_shared(9001, "llama-server.exe", 4096, 95);
        llama_busy.cpu_percent = 12.0;
        llama_busy.idle_seconds = 0;
        let ollama_idle = idle_shared(9002, "ollama_llama_server.exe", 2048, 95);
        let kobold_idle = idle_shared(9003, "koboldcpp.exe", 2048, 95);
        let radiance_idle = idle_shared(9011, "radiance.exe", 8192, 95);
        let brl_desktop = idle_shared(9012, "Brilliance Desktop.exe", 256, 85);
        let strata_poly_idle = idle_shared(9013, "strata-poly.exe", 4096, 95);
        let mut strata_py_idle = idle_shared(9014, "python.exe", 1024, 30);
        strata_py_idle.cmdline =
            r#"C:\AI\Strata\python.exe -m serve.server --engine strata --config runtime.json"#.into();
        let mut sovits = idle_shared(9004, "python.exe", 512, 85);
        sovits.cmdline = r#"C:\AI\GPT-SoVITS\runtime\python.exe api_v2.py"#.into();
        sovits.cpu_percent = 8.0;
        sovits.idle_seconds = 0;
        let lmstudio = idle_shared(9005, "LM Studio.exe", 512, 85);

        let inv_ai = inv_with(
            vec![
                llama_busy,
                ollama_idle,
                kobold_idle,
                radiance_idle,
                brl_desktop,
                strata_poly_idle,
                strata_py_idle,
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

        for idx in [0usize, 1, 2, 3, 5, 6] {
            let p = &inv_ai.processes[idx];
            let cls = classify(p, &c_ai);
            assert!(
                is_throttle_exempt(p, &cls),
                "模型宿主 {} 必须豁免 EcoQoS 后台节流",
                p.name
            );
        }

        let cfg_extreme = Config { trim_allow_private: true, ..Config::default() };
        let plan_ai = build_plan(&inv_ai, &cfg_extreme, &rules, &opts(Mode::Deep));
        for protected_pid in [9002u32, 9003, 9011, 9013, 9014] {
            assert!(
                plan_ai
                    .skipped
                    .iter()
                    .any(|s| s.pid == protected_pid && s.reason == "ai_mmap_model_protected"),
                "PID {protected_pid} 闲置时也应走模型权重免修剪保护"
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
            idle_shared(9107, "magpie.exe", 100, 90),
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

    /// 跨模块回归：覆盖独立策略解耦、AI 权重与活跃树保护、预览冻结与回涨冷却。
    #[test]
    fn acceptance_decoupled_deep_ai_protection_preview_and_bounce() {
        let rules = Rules::builtin();

        // 1) Standard + 私有页修剪开启（不需要 Deep！）→ 私有主导空闲软件进入候选，同时 mmap AI 权重仍受保护
        let cfg_priv = Config {
            trim_allow_private: true,
            allow_ai_weight_trim: false,
            ..Config::default()
        };
        let qq_priv = idle_shared(9201, "QQ.exe", 300, 15); // 私有占比 85%
        let llama_idle = idle_shared(9202, "llama-server.exe", 4096, 95); // 空闲 mmap 大模型
        let sd_idle = idle_shared(9203, "sd-server.exe", 2048, 95);
        let inv1 = inv_with(vec![qq_priv.clone(), llama_idle, sd_idle], 70.0);
        let plan1 = build_plan(&inv1, &cfg_priv, &rules, &opts(Mode::Standard));
        assert!(plan1.allow_private, "Standard 开启私有页修剪不再要求 Deep");
        assert_eq!(plan1.items.len(), 1);
        assert_eq!(plan1.items[0].name, "QQ.exe");
        assert_eq!(plan1.items[0].trim_kind, Some(TrimKind::Full));
        assert_eq!(
            plan1.skipped.iter().filter(|s| s.reason == "ai_mmap_model_protected").count(),
            2,
            "开启私有页修剪绝不可解除 llama-server/sd-server 的 AI 权重保护"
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

        // 3) AI 子进程即便自身也命中 AI 画像且表面空闲，只要父进程 AiBusy 仍必须继承 AiBusy；
        //    且 ComfyUI /queue 忙碌标志在规划阶段即把 ComfyUI 标为 AiBusy
        let mut ai_parent = idle_shared(9301, "llama-server.exe", 4096, 90);
        ai_parent.io_active = true; // 低 CPU (<3%) 但 GPU/IOCTL 活跃
        ai_parent.cpu_percent = 0.5;
        let mut ai_child = idle_shared(9302, "llama-cli.exe", 512, 90);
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

        // 4) 强类型 PlanSnapshot 与 JSON 100% 同源，且 preview_caps 阻止悄悄新增未预览对象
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

        // 5) 回涨学习冷却跳过刚回涨的进程
        let mut o_bounce = opts(Mode::Standard);
        o_bounce.bounce_cooled = HashSet::from([(9304, 1000 + 9304)]);
        let plan_bounce = build_plan(&inv_with(vec![inv_ai.processes[3].clone()], 70.0), &Config::default(), &rules, &o_bounce);
        assert!(plan_bounce.items.is_empty());
        assert!(plan_bounce.skipped.iter().any(|s| s.reason == "bounce_back_cooldown"));

        // 6) 极限场景开启 0xFF 全局工作集清空且要求 AI 保护时：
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

    /// 定时自动清理门控与退避回归：
    /// 1) 仅开启定时清理（关闭水位）不得返回 `smart_clean_disabled`；
    /// 2) 水位+定时同开、内存低于水位但间隔已到，不得返回 `below_threshold`；
    /// 3) 定时清理因 `ai_busy` 跳过后，30s 退避窗生效，绝不每秒空转。
    #[test]
    fn timed_auto_clean_bypasses_threshold_and_applies_skip_backoff() {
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
        let mut ai_busy = idle_shared(9402, "llama-server.exe", 2048, 90);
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

    /// 后台托盘模式轻量回涨探测：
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

    /// 诚实空操作终态：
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
}
