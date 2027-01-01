//! 统一场景配置系统（`profiles.json`）。
//!
//! 设计原则：
//! - **规则**决定保护谁（`rules.json` + 内建防护/AI 画像）；
//! - **清理选项**决定清什么（8 项系统内存区域、空闲修剪、私有主导进程修剪、协作释放、AI 权重保护、自动触发全部彼此独立，绝不强行绑定 Deep 或 Agent 权限）；
//! - **场景预设**保存用户在不同工作流下的独立配置（日常 / AI 工作 / 游戏 / 极限回收），切换场景不覆盖其他场景的自定义，GUI、热键、托盘与自动清理默认共用当前激活场景。

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use crate::clean;
use crate::config;
use crate::proc_util::{file_signature, unix_ms, unix_secs};

pub const PROFILES_VERSION: u32 = 1;

/// 四个独立保存的场景预设标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileId {
    Daily,
    AiWork,
    Gaming,
    Extreme,
}

impl ProfileId {
    pub const ALL: [ProfileId; 4] = [
        ProfileId::Daily,
        ProfileId::AiWork,
        ProfileId::Gaming,
        ProfileId::Extreme,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::AiWork => "ai_work",
            Self::Gaming => "gaming",
            Self::Extreme => "extreme",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "daily" | "standard" => Some(Self::Daily),
            "ai_work" | "ai" => Some(Self::AiWork),
            "gaming" | "game" | "light" => Some(Self::Gaming),
            "extreme" | "deep" | "custom" => Some(Self::Extreme),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Daily => "日常",
            Self::AiWork => "AI 工作",
            Self::Gaming => "游戏",
            Self::Extreme => "极限回收",
        }
    }

    pub fn subtitle(self) -> &'static str {
        match self {
            Self::Daily => "兼顾缓存回收与系统流畅，所有区域与进程策略均可自由调整",
            Self::AiWork => "保留活跃 AI 推理、队列与模型权重，照常清理无关闲置后台",
            Self::Gaming => "低抖动缓存清理，默认避开完整备用/修改页列表与反作弊进程",
            Self::Extreme => "开启修改页列表与私有主导进程修剪，仍默认保护 AI 模型权重",
        }
    }
}

/// 单个场景的完整独立配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CleanProfile {
    pub id: ProfileId,
    /// 01 · 系统内存区域掩码（8 位均可自由开关，含可选 WorkingSet 原版兼容位）。
    pub kernel_mask: u32,
    /// 02 · 智能修剪空闲进程。
    pub idle_trim_enable: bool,
    /// 02 · 允许修剪私有页占主导的空闲进程（任意场景独立生效，不再绑定 Deep）。
    pub trim_allow_private: bool,
    /// 02 · 应用协作式释放缓存（如 ComfyUI `/free`，默认仅 `free_memory=true` 不卸载模型）。
    pub cooperative_release_enable: bool,
    /// 02 · 协作释放时是否同时卸载已加载模型（高风险独立开关，默认关闭）。
    pub cooperative_unload_models: bool,
    /// 02 · 允许修剪空闲 AI 模型权重宿主（与私有页修剪彻底解耦，默认关闭）。
    pub allow_ai_weight_trim: bool,
    /// 03 · AI 推理、任务队列与活跃子进程树保护。
    pub ai_protect_enable: bool,
    /// 03 · AI 忙碌时暂停整机自动清理（默认关：保护 AI 同时仍清无关闲置进程）。
    pub ai_busy_blocks_auto: bool,
    /// 03 · 回涨学习冷却（刚修剪完立刻回涨的进程自动进入冷却，避免反复缺页抖动）。
    pub respect_bounce_cooldown: bool,
    /// 04 · 自动执行：按内存水位触发。
    pub auto_threshold_enable: bool,
    /// 04 · 自动执行：内存水位百分比（50..=98）。
    pub auto_threshold_percent: u32,
    /// 04 · 自动执行：按固定时间间隔触发。
    pub auto_interval_enable: bool,
    /// 04 · 自动执行：时间间隔分钟数（1..=1440）。
    pub auto_interval_minutes: u32,
}

impl Default for CleanProfile {
    fn default() -> Self {
        Self::default_for(ProfileId::Daily)
    }
}

impl CleanProfile {
    /// 安全系统缓存基础掩码（不含 WorkingSet / StandbyList / ModifiedList）：`0xE6`。
    pub const MASK_SAFE_CACHES: u32 = clean::REDUCT_SYSTEMFILECACHE
        | clean::REDUCT_MODIFIEDFILECACHE
        | clean::REDUCT_STANDBYPRIORITY0LIST
        | clean::REDUCT_REGISTRYCACHE
        | clean::REDUCT_COMBINEMEMORYLISTS;

    pub fn default_for(id: ProfileId) -> Self {
        match id {
            ProfileId::Daily => Self {
                id,
                kernel_mask: Self::MASK_SAFE_CACHES | clean::REDUCT_STANDBYLIST,
                idle_trim_enable: true,
                trim_allow_private: false,
                cooperative_release_enable: true,
                cooperative_unload_models: false,
                allow_ai_weight_trim: false,
                ai_protect_enable: true,
                ai_busy_blocks_auto: false,
                respect_bounce_cooldown: true,
                auto_threshold_enable: false,
                auto_threshold_percent: 85,
                auto_interval_enable: false,
                auto_interval_minutes: 30,
            },
            ProfileId::AiWork => Self {
                id,
                // 默认避开完整 StandbyList / ModifiedList，保持模型与磁盘预读热缓存
                kernel_mask: Self::MASK_SAFE_CACHES,
                idle_trim_enable: true,
                trim_allow_private: false,
                cooperative_release_enable: true,
                cooperative_unload_models: false,
                allow_ai_weight_trim: false,
                ai_protect_enable: true,
                ai_busy_blocks_auto: false,
                respect_bounce_cooldown: true,
                auto_threshold_enable: false,
                auto_threshold_percent: 88,
                auto_interval_enable: false,
                auto_interval_minutes: 30,
            },
            ProfileId::Gaming => Self {
                id,
                // 低抖动缓存掩码（用户如需 ISLC 式清备用列表可随时单独勾选 StandbyList）
                kernel_mask: Self::MASK_SAFE_CACHES,
                idle_trim_enable: true,
                trim_allow_private: false,
                cooperative_release_enable: false,
                cooperative_unload_models: false,
                allow_ai_weight_trim: false,
                ai_protect_enable: true,
                ai_busy_blocks_auto: false,
                respect_bounce_cooldown: true,
                auto_threshold_enable: false,
                auto_threshold_percent: 90,
                auto_interval_enable: false,
                auto_interval_minutes: 30,
            },
            ProfileId::Extreme => Self {
                id,
                kernel_mask: Self::MASK_SAFE_CACHES
                    | clean::REDUCT_STANDBYLIST
                    | clean::REDUCT_MODIFIEDLIST,
                idle_trim_enable: true,
                trim_allow_private: true,
                cooperative_release_enable: true,
                cooperative_unload_models: false,
                // 即使在极限回收场景，默认也不卸载 AI 模型权重；需用户显式勾选才放开
                allow_ai_weight_trim: false,
                ai_protect_enable: true,
                ai_busy_blocks_auto: false,
                respect_bounce_cooldown: true,
                auto_threshold_enable: false,
                auto_threshold_percent: 90,
                auto_interval_enable: false,
                auto_interval_minutes: 30,
            },
        }
    }

    pub fn enabled_region_count(&self) -> u32 {
        (self.kernel_mask & clean::REDUCT_MASK_ALL).count_ones()
    }

    /// 生成主页与托盘用的一行真实动作摘要（完全反映当前场景实际勾选）。
    pub fn action_summary(&self) -> String {
        let mut parts: Vec<String> = Vec::with_capacity(5);
        let reg = self.enabled_region_count();
        if (self.kernel_mask & clean::REDUCT_WORKINGSET) != 0 {
            parts.push(format!("{reg} 项内核区（含全局工作集）"));
        } else if (self.kernel_mask & clean::REDUCT_MODIFIEDLIST) != 0 {
            parts.push(format!("{reg} 项内核区（含修改页列表）"));
        } else {
            parts.push(format!("{reg} 项内核缓存"));
        }
        if self.idle_trim_enable {
            if self.trim_allow_private {
                parts.push("空闲修剪（含私有主导）".to_string());
            } else {
                parts.push("空闲安全修剪".to_string());
            }
        } else {
            parts.push("仅系统缓存".to_string());
        }
        if self.cooperative_release_enable {
            if self.cooperative_unload_models {
                parts.push("协作释放（含卸模型）".to_string());
            } else {
                parts.push("协作清缓存".to_string());
            }
        }
        if self.ai_protect_enable {
            if self.allow_ai_weight_trim {
                parts.push("AI 活跃保护（允许卸空闲权重）".to_string());
            } else {
                parts.push("AI 活跃与权重保护".to_string());
            }
        }
        parts.join(" · ")
    }

    pub fn sanitized(mut self) -> Self {
        self.kernel_mask &= clean::REDUCT_MASK_ALL;
        self.auto_threshold_percent = self.auto_threshold_percent.clamp(50, 98);
        self.auto_interval_minutes = self.auto_interval_minutes.clamp(1, 1440);
        self
    }
}

/// 持久化到配置目录 `profiles.json` 的场景集合。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileStore {
    pub version: u32,
    pub active: ProfileId,
    pub profiles: Vec<CleanProfile>,
}

impl Default for ProfileStore {
    fn default() -> Self {
        Self {
            version: PROFILES_VERSION,
            active: ProfileId::Daily,
            profiles: ProfileId::ALL.into_iter().map(CleanProfile::default_for).collect(),
        }
    }
}

impl ProfileStore {
    /// 首次迁移旧版 INI 键值（`memtide.ini` / 兼容 `[memreduct]` 节）到 `Daily` 场景，确保老用户习惯平滑衔接。
    fn seed_from_legacy_ini() -> Self {
        let mut store = Self::default();
        let active = ProfileId::parse(&config::get_string("ActiveProfile", "daily"))
            .unwrap_or(ProfileId::Daily);
        store.active = active;
        if let Some(daily) = store.get_mut(ProfileId::Daily) {
            daily.idle_trim_enable = config::get_bool("IdleTrimEnable", true);
            daily.trim_allow_private = config::get_bool("TrimAllowPrivate", false);
            daily.cooperative_release_enable = config::get_bool("CooperativeReleaseEnable", true);
            daily.ai_protect_enable = config::get_bool("AiProtectEnable", true);
            daily.auto_threshold_enable =
                config::get_bool("SmartCleanEnable", false) || config::get_bool("AutoreductEnable", false);
            daily.auto_threshold_percent = config::get_u32("AutoreductValue", 85).clamp(50, 98);
            daily.auto_interval_enable = config::get_bool("AutoreductIntervalEnable", false);
            daily.auto_interval_minutes = config::get_u32("AutoreductIntervalValue", 30).clamp(1, 1440);
        }
        store
    }

    pub fn ensure_all_profiles(&mut self) {
        self.version = PROFILES_VERSION;
        let mut ordered = Vec::with_capacity(ProfileId::ALL.len());
        for id in ProfileId::ALL {
            if let Some(existing) = self.profiles.iter().find(|p| p.id == id) {
                ordered.push(existing.clone().sanitized());
            } else {
                ordered.push(CleanProfile::default_for(id));
            }
        }
        self.profiles = ordered;
    }

    pub fn get(&self, id: ProfileId) -> &CleanProfile {
        self.profiles
            .iter()
            .find(|p| p.id == id)
            .expect("ProfileStore always contains all 4 profiles")
    }

    pub fn get_mut(&mut self, id: ProfileId) -> Option<&mut CleanProfile> {
        self.profiles.iter_mut().find(|p| p.id == id)
    }

    pub fn active_profile(&self) -> &CleanProfile {
        self.get(self.active)
    }

    pub fn active_profile_mut(&mut self) -> &mut CleanProfile {
        let id = self.active;
        self.get_mut(id).expect("ProfileStore always contains active profile")
    }

    pub fn reset_profile(&mut self, id: ProfileId) {
        if let Some(slot) = self.get_mut(id) {
            *slot = CleanProfile::default_for(id);
        }
    }
}

/// 场景配置加载结果：显式携带损坏/读取告警，绝不静默丢弃或覆写原文件（修复 P2-03）。
#[derive(Debug, Clone)]
pub struct ProfileLoadReport {
    pub store: ProfileStore,
    pub warning: Option<String>,
}

type CacheSlot = (PathBuf, Option<u64>, ProfileStore, Option<String>);
static CACHE: OnceLock<Mutex<Option<CacheSlot>>> = OnceLock::new();

pub fn profiles_path() -> Option<PathBuf> {
    config::ini_path()
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|d| d.join("profiles.json"))
}

/// 从指定路径加载场景配置（可测试、零全局污染）。
/// 若文件存在但损坏/不可读，绝不覆写原文件：优先保留内存最近有效配置，并附带清晰告警。
pub fn load_store_from_path(
    path: &Path,
    prev_valid: Option<&ProfileStore>,
) -> ProfileLoadReport {
    if !path.exists() {
        let mut seeded = ProfileStore::seed_from_legacy_ini();
        seeded.ensure_all_profiles();
        return ProfileLoadReport {
            store: seeded,
            warning: None,
        };
    }
    match std::fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<ProfileStore>(&text) {
            Ok(mut parsed) => {
                parsed.ensure_all_profiles();
                ProfileLoadReport {
                    store: parsed,
                    warning: None,
                }
            }
            Err(e) => {
                let mut fallback = prev_valid
                    .cloned()
                    .unwrap_or_else(ProfileStore::seed_from_legacy_ini);
                fallback.ensure_all_profiles();
                let keep_hint = if prev_valid.is_some() {
                    "已继续沿用内存中最近一份有效配置"
                } else {
                    "本次暂以默认配置运行"
                };
                ProfileLoadReport {
                    store: fallback,
                    warning: Some(format!(
                        "profiles.json 解析失败（{e}），{keep_hint}，原文件已保留未覆写；若您手动保存新设置，系统会先将其备份为 .corrupt.*.bak。"
                    )),
                }
            }
        },
        Err(e) => {
            let mut fallback = prev_valid
                .cloned()
                .unwrap_or_else(ProfileStore::seed_from_legacy_ini);
            fallback.ensure_all_profiles();
            ProfileLoadReport {
                store: fallback,
                warning: Some(format!("读取 profiles.json 失败（{e}），暂保留当前内存配置。")),
            }
        }
    }
}

/// 严格原子保存场景配置到指定路径：
/// 1. 若目标文件当前已损坏（无法解析为有效 JSON），先备份为 `profiles.json.corrupt.<ts>.bak`，备份失败则中止；
/// 2. 写入同目录唯一临时文件并 `sync_all()`；
/// 3. 仅通过原子 `rename` 替换，**绝不**在失败时降级为非原子 `fs::write` 截断覆写原文件。
pub fn save_store_to_path(path: &Path, store: &ProfileStore) -> Result<(), String> {
    let mut clean_store = store.clone();
    clean_store.ensure_all_profiles();

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败：{e}"))?;
    }

    // 保护已损坏的原文件：仅在目标确为普通文件且 JSON 不可解析时先留备份
    if path.is_file()
        && let Ok(existing_text) = std::fs::read_to_string(path)
        && serde_json::from_str::<ProfileStore>(&existing_text).is_err()
    {
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("profiles.json");
        let bak_name = format!("{file_name}.corrupt.{}.bak", unix_secs().max(0));
        let bak_path = path.with_file_name(bak_name);
        std::fs::copy(path, &bak_path).map_err(|e| {
            format!("检测到现有 profiles.json 已损坏，备份至 {} 失败，已中止覆盖：{e}", bak_path.display())
        })?;
    }

    let json = serde_json::to_string_pretty(&clean_store)
        .map_err(|e| format!("序列化场景配置失败：{e}"))?;
    let tmp_name = format!(
        "{}.{}.{}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("profiles.json"),
        std::process::id(),
        unix_ms()
    );
    let tmp = path.with_file_name(tmp_name);
    {
        let mut f = std::fs::File::create(&tmp)
            .map_err(|e| format!("创建临时场景文件失败：{e}"))?;
        if let Err(e) = f.write_all(json.as_bytes()).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("写入临时场景文件失败：{e}"));
        }
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("原子替换场景文件失败（原有配置文件保持完整）：{e}"));
    }
    Ok(())
}

/// 加载全部场景配置及潜在告警（按文件指纹热重载；损坏时不覆盖、保留最近有效缓存）。
pub fn load_store_report() -> ProfileLoadReport {
    let Some(path) = profiles_path() else {
        let mut seeded = ProfileStore::seed_from_legacy_ini();
        seeded.ensure_all_profiles();
        return ProfileLoadReport {
            store: seeded,
            warning: None,
        };
    };
    let sig = file_signature(&path);
    let cell = CACHE.get_or_init(|| Mutex::new(None));
    let prev_valid = {
        let guard = cell.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cached_path, cached_sig, store, warn)) = guard.as_ref() {
            if *cached_path == path && *cached_sig == sig {
                return ProfileLoadReport {
                    store: store.clone(),
                    warning: warn.clone(),
                };
            }
            if *cached_path == path && warn.is_none() {
                Some(store.clone())
            } else {
                None
            }
        } else {
            None
        }
    };
    let report = load_store_from_path(&path, prev_valid.as_ref());
    *cell.lock().unwrap_or_else(|e| e.into_inner()) =
        Some((path, sig, report.store.clone(), report.warning.clone()));
    report
}

/// 加载全部场景配置（按文件指纹热重载）。
pub fn load_store() -> ProfileStore {
    load_store_report().store
}

/// 原子保存全部场景配置，并把当前激活场景的兼容摘要键同步到 INI（便于外部脚本/旧键兼容）。
pub fn save_store(store: &ProfileStore) -> Result<(), String> {
    let mut clean_store = store.clone();
    clean_store.ensure_all_profiles();

    let Some(path) = profiles_path() else {
        return Err("无法解析配置目录".to_string());
    };
    save_store_to_path(&path, &clean_store)?;

    // 仅在原子保存成功后，再同步当前激活场景的关键摘要到 memtide.ini（保留旧键名以兼容 MCP/历史读取）
    let p = clean_store.active_profile();
    config::set_string("ActiveProfile", clean_store.active.as_str());
    config::set_u32("ReductMask2", p.kernel_mask);
    config::set_bool("IdleTrimEnable", p.idle_trim_enable);
    config::set_bool("TrimAllowPrivate", p.trim_allow_private);
    config::set_bool("CooperativeReleaseEnable", p.cooperative_release_enable);
    config::set_bool("CooperativeUnloadModels", p.cooperative_unload_models);
    config::set_bool("AllowAiWeightTrim", p.allow_ai_weight_trim);
    config::set_bool("AiProtectEnable", p.ai_protect_enable);
    config::set_bool("AiBusyBlocksAuto", p.ai_busy_blocks_auto);
    config::set_bool("SmartCleanEnable", p.auto_threshold_enable);
    config::set_u32("AutoreductValue", p.auto_threshold_percent);
    config::set_bool("AutoreductIntervalEnable", p.auto_interval_enable);
    config::set_u32("AutoreductIntervalValue", p.auto_interval_minutes);

    let sig = file_signature(&path);
    let cell = CACHE.get_or_init(|| Mutex::new(None));
    *cell.lock().unwrap_or_else(|e| e.into_inner()) = Some((path, sig, clean_store, None));
    Ok(())
}

/// 读取当前激活的场景配置。
pub fn active_profile() -> CleanProfile {
    load_store().active_profile().clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switching_profiles_preserves_independent_customizations() {
        let mut store = ProfileStore::default();
        store.get_mut(ProfileId::Daily).unwrap().trim_allow_private = true;
        store.get_mut(ProfileId::Daily).unwrap().kernel_mask |= clean::REDUCT_MODIFIEDLIST;
        store.active = ProfileId::AiWork;
        // 切到 AI 工作后，日常的定制完全保留，AI 工作仍保持自己独立配置
        assert!(!store.active_profile().trim_allow_private);
        assert_eq!(store.active_profile().kernel_mask & clean::REDUCT_MODIFIEDLIST, 0);
        assert!(!store.active_profile().allow_ai_weight_trim);

        store.active = ProfileId::Daily;
        assert!(store.active_profile().trim_allow_private);
        assert_ne!(store.active_profile().kernel_mask & clean::REDUCT_MODIFIEDLIST, 0);
    }

    #[test]
    fn extreme_protects_ai_weights_by_default_even_with_private_trim() {
        let ext = CleanProfile::default_for(ProfileId::Extreme);
        assert!(ext.trim_allow_private);
        assert!(ext.ai_protect_enable);
        assert!(!ext.allow_ai_weight_trim);
        assert_ne!(ext.kernel_mask & clean::REDUCT_MODIFIEDLIST, 0);
        assert_eq!(ext.kernel_mask & clean::REDUCT_WORKINGSET, 0);
    }

    #[test]
    fn json_roundtrip_sanitizes_and_fills_missing_profiles() {
        let partial = r#"{"version":1,"active":"gaming","profiles":[{"id":"gaming","kernel_mask":238,"trim_allow_private":true,"auto_threshold_percent":120}]}"#;
        let mut parsed: ProfileStore = serde_json::from_str(partial).unwrap();
        parsed.ensure_all_profiles();
        assert_eq!(parsed.active, ProfileId::Gaming);
        assert_eq!(parsed.profiles.len(), 4);
        assert!(parsed.active_profile().trim_allow_private);
        assert!(!parsed.active_profile().cooperative_unload_models);
        assert_eq!(parsed.active_profile().auto_threshold_percent, 98);
    }

    #[test]
    fn corrupted_profiles_json_is_preserved_on_load_and_backed_up_on_explicit_save() {
        let dir = std::env::temp_dir().join(format!(
            "memtide_prof_corrupt_{}_{}",
            std::process::id(),
            unix_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profiles.json");
        let corrupt_payload = "{ broken json ::: not valid";
        std::fs::write(&path, corrupt_payload).unwrap();

        // 上一次内存中的有效配置在文件损坏时应优先保留，绝不静默覆写磁盘文件
        let mut prev_valid = ProfileStore {
            active: ProfileId::AiWork,
            ..ProfileStore::default()
        };
        prev_valid.active_profile_mut().auto_interval_minutes = 45;
        let report = load_store_from_path(&path, Some(&prev_valid));
        assert!(report.warning.is_some(), "损坏文件必须产出告警");
        assert_eq!(report.store.active, ProfileId::AiWork);
        assert_eq!(report.store.active_profile().auto_interval_minutes, 45);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            corrupt_payload,
            "加载损坏配置不得覆写原文件"
        );

        // 用户显式保存后：损坏原文件必须先备份为 .corrupt.*.bak，再原子写入新配置
        save_store_to_path(&path, &report.store).unwrap();
        let baks: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("profiles.json.corrupt.") && n.ends_with(".bak"))
            })
            .collect();
        assert_eq!(baks.len(), 1, "显式保存前应生成损坏备份文件");
        assert_eq!(std::fs::read_to_string(&baks[0]).unwrap(), corrupt_payload);

        let reloaded = load_store_from_path(&path, None);
        assert!(reloaded.warning.is_none());
        assert_eq!(reloaded.store.active, ProfileId::AiWork);
        assert_eq!(reloaded.store.active_profile().auto_interval_minutes, 45);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_failure_returns_err_and_never_corrupts_or_leaves_tmp() {
        let dir = std::env::temp_dir().join(format!(
            "memtide_prof_unwritable_{}_{}",
            std::process::id(),
            unix_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // 把目标路径占成目录，模拟原子 rename 失败（不依赖特权也能在任何 Windows 账号稳定复现）
        let blocked_target = dir.join("profiles.json");
        std::fs::create_dir_all(&blocked_target).unwrap();

        let store = ProfileStore::default();
        let err = save_store_to_path(&blocked_target, &store)
            .expect_err("目标不可原子替换时必须返回 Err");
        assert!(
            err.contains("原子替换") || err.contains("失败"),
            "unexpected err: {err}"
        );
        // 确认失败后未遗留临时 .tmp 文件
        let leftover_tmp: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftover_tmp.is_empty(), "失败路径不应残留 .tmp 文件");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reset_profile_restores_only_target_from_its_own_builtin_default_and_is_repeatable() {
        let mut store = ProfileStore::default();
        store.active = ProfileId::AiWork;
        for id in ProfileId::ALL {
            let p = store.get_mut(id).unwrap();
            p.kernel_mask = 0;
            p.idle_trim_enable = false;
            p.trim_allow_private = true;
            p.cooperative_unload_models = true;
            p.allow_ai_weight_trim = true;
            p.ai_protect_enable = false;
            p.auto_threshold_percent = 97;
            p.auto_interval_minutes = 7;
        }
        for target in ProfileId::ALL {
            assert_ne!(store.get(target), &CleanProfile::default_for(target));
        }

        for target in ProfileId::ALL {
            let before = store.clone();
            store.reset_profile(target);
            assert_eq!(
                store.get(target),
                &CleanProfile::default_for(target),
                "恢复 {target:?} 必须命中它自己的内置默认源"
            );
            assert_eq!(store.get(target).id, target, "恢复后场景标识不得串档");
            assert_eq!(store.active, before.active, "恢复不得改变活跃选择");
            for other in ProfileId::ALL.into_iter().filter(|id| *id != target) {
                assert_eq!(
                    store.get(other),
                    before.get(other),
                    "恢复 {target:?} 不得改动 {other:?}"
                );
            }
            let once = store.clone();
            store.reset_profile(target);
            assert_eq!(store, once, "重复恢复必须幂等");
        }

        for id in ProfileId::ALL {
            let d = CleanProfile::default_for(id);
            assert_eq!(d.id, id);
            assert!(d.ai_protect_enable && !d.allow_ai_weight_trim, "内置默认必须保留 AI 权重保护");
        }
        assert_ne!(
            CleanProfile::default_for(ProfileId::Daily).kernel_mask,
            CleanProfile::default_for(ProfileId::Extreme).kernel_mask
        );
    }
}
