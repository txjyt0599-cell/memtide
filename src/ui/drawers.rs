//! 统一收拢式抽屉面板（右滑总控抽屉 `ui.sheet("hub")` + 底部候选预览抽屉 `ui.drawer("plan")`）。
//!
//! 设计原则：
//! - 把所有冗余、繁杂、同类配置彻底收拢到统一的抽屉中心，主页绝不被设置项铺满；
//! - 顶部用 `Segmented` 在 4 个精简分组间秒切：`规则与区域` / `后台节能` / `Agent/MCP` / `常规与托盘`；
//! - 抽屉内部再以 `Collapsible` 分层折叠同类条目（智能规则开关、高级阈值、8 项经典区域、热键与托盘样式），
//!   让高频开关一目了然、低频参数按需展开。

use cpui::{Color, IconName, Side, Style, Tone, Ui};

use crate::clean;
use crate::config;
use crate::locale;
use crate::policy::{self, PlanSnapshot, StatusSnapshot, TrimKind};
use crate::profiles::{self, ProfileId, ProfileStore};
use crate::sysinfo;

use super::autostart;
use super::icon::{
    self, TRAY_COLOR_BG, TRAY_COLOR_DANGER, TRAY_COLOR_TEXT, TRAY_COLOR_WARNING,
};
use super::ids::{self, sid};
use super::main_window::{
    self, AGENT_PORT_DEFAULT, DrawerKind, ENERGY_BLACKLIST_TEMPLATE, HOTKEY_CLEAN_DEFAULT,
    RULES_TEMPLATE, energy_whitelist_template,
};
use super::theme::{UiAppearance, colorref_to_cpui, cpui_to_colorref, draw_slim_meter};
use super::util::format_bytes;

/// 抽屉中发回给主控层的即时动作（避免在渲染闭包内阻塞或破坏借用）。
#[derive(Debug, Clone)]
pub enum DrawerAction {
    AppearanceChanged(UiAppearance),
    AlwaysOnTopChanged(bool),
    LanguageChanged(String),
    TrayStyleChanged,
    HotkeyChanged,
    RunPlanPreview,
    ExecutePlannedClean,
    RelaunchAdmin,
    GuardStartWindowPick,
    GuardRefreshSources { apply_after: bool },
    GuardAddSource { name: String, location: String },
    GuardApplyHosts,
    GuardClearHosts,
    GuardEmergencyRestoreDns,
    GuardWhitelistBlockedDomain(String),
    GuardResetStats,
    CheckUpdatesNow,
    InstallUpdateNow(Box<crate::update::ReleaseInfo>),
    OpenReleaseUrl(String),
    Toast { title: String, desc: Option<String>, tone: Tone },
}

/// 抽屉双向绑定的配置快照（场景集合来自 `profiles.json`，全局阈值与偏好来自 `memtide.ini`）。
#[derive(Debug, Clone)]
pub struct UiSettings {
    // ── 统一场景配置集合（日常 / AI 工作 / 游戏 / 极限回收，独立保存） ──
    pub store: ProfileStore,
    /// 最近一次保存 `profiles.json` 失败的明确错误信息（绝不静默丢弃，修复 P2-02）。
    pub profile_save_error: Option<String>,
    /// 加载 `profiles.json` 时的损坏/读取告警（原文件未被覆盖，修复 P2-03）。
    pub profile_load_warning: Option<String>,
    /// 勾选冻结类区域（Modified/Standby）时暂存待确认的掩码位。
    pub pending_freeze_bit: Option<u32>,
    /// 点击「恢复默认设置」后待二次确认的目标场景；只保存意图，不提前改动任何预设。
    pub pending_reset_profile: Option<ProfileId>,
    /// 单测专用落盘路径覆盖：设置后确认恢复只写该临时文件，绝不触碰真实 profiles.json。
    #[cfg(test)]
    pub test_profile_save_path: Option<std::path::PathBuf>,

    // ── 全局安全阈值（跨场景共享） ──
    pub shared_ratio_threshold: u32,
    pub max_safe_private_ws_mb: u32,
    pub idle_seconds: u32,
    pub cpu_busy_percent: u32,
    pub min_trim_ws_mb: u32,
    pub comfy_ui_url: String,

    // ── 后台节能 EcoQoS ──
    pub energy_enable: bool,
    pub energy_plugged_in: bool,
    pub energy_paused: bool,

    // ── 轻量守护（桌面弹窗拦截 + 受控分段 Hosts 域名规则库） ──
    pub guard: super::guard_drawer::GuardUiState,

    // ── Agent / MCP 控制面 ──
    pub agent_enable: bool,
    pub agent_port_text: String,
    pub agent_port_invalid: bool,
    pub agent_allow_deep: bool,
    pub agent_cooldown_sec: u32,

    // ── 常规与偏好 ──
    pub appearance: UiAppearance,
    pub always_on_top: bool,
    pub load_on_startup: bool,
    pub elevated_autorun: bool,
    pub elevated_autorun_status: autostart::TaskStatus,
    pub skip_uac: bool,
    pub skip_uac_status: autostart::TaskStatus,
    /// 检测到的旧版 MemReduct 计划任务 / HKCU Run 残留（只读，供显式迁移确认）。
    pub legacy_startup: autostart::LegacyStartupReport,
    pub start_minimized: bool,
    pub confirm_before_clean: bool,
    pub balloon_results: bool,
    pub notification_sound: bool,
    pub log_clean_results: bool,
    pub language: String,

    // ── 版本与 GitHub 更新检测 ──
    pub check_updates_enable: bool,
    pub update_mode: crate::update::UpdateMode,
    pub ignored_update_version: String,
    pub update_state: crate::update::UpdateCheckState,
    pub current_exe_name: String,

    // ── 全局热键 ──
    pub hotkey_enable: bool,
    pub hotkey_ctrl: bool,
    pub hotkey_alt: bool,
    pub hotkey_shift: bool,
    pub hotkey_vk: u32,

    // ── 托盘外观与交互 ──
    pub tray_transparency: bool,
    pub tray_border: bool,
    pub tray_round_corners: bool,
    pub tray_change_bg: bool,
    pub tray_antialias: bool,
    pub tray_warn_level: u32,
    pub tray_danger_level: u32,
    pub tray_action_dc: u32,
    pub tray_action_mc: u32,
    pub tray_font_face: String,
    pub tray_font_size: i32,
    pub tray_color_text: Color,
    pub tray_color_bg: Color,
    pub tray_color_warning: Color,
    pub tray_color_danger: Color,
}

impl UiSettings {
    /// 加载配置快照；`query_tasks=false` 时跳过 `schtasks` 子进程查询（用于 `-minimized` 静默启动与离屏测试）。
    pub fn load_with_tasks(query_tasks: bool) -> Self {
        let hk = config::get_u32("HotkeyClean", HOTKEY_CLEAN_DEFAULT);
        let hi = (hk >> 8) & 0xFF;
        let vk = (hk & 0xFF).clamp(0x70, 0x7B); // F1..F12
        let raw_port = config::get_u32("AgentApiPort", AGENT_PORT_DEFAULT);
        let port = if main_window::agent_port_valid(raw_port) {
            raw_port
        } else {
            AGENT_PORT_DEFAULT
        };
        let font_spec = icon::load_font_spec();
        let prof_report = profiles::load_store_report();
        let elevated_status = if query_tasks {
            autostart::elevated_autorun_status()
        } else {
            autostart::TaskStatus::Disabled
        };
        let skip_status = if query_tasks {
            autostart::skipuac_status()
        } else {
            autostart::TaskStatus::Disabled
        };

        Self {
            store: prof_report.store,
            profile_save_error: None,
            profile_load_warning: prof_report.warning,
            pending_freeze_bit: None,
            pending_reset_profile: None,
            #[cfg(test)]
            test_profile_save_path: None,

            shared_ratio_threshold: config::get_u32(
                "SharedRatioThreshold",
                policy::DEFAULT_SHARED_RATIO_THRESHOLD,
            )
            .clamp(10, 95),
            max_safe_private_ws_mb: config::get_u32(
                "MaxSafePrivateWsMb",
                policy::DEFAULT_MAX_SAFE_PRIVATE_WS_MB,
            )
            .clamp(8, 2048),
            idle_seconds: config::get_u32("IdleSeconds", policy::DEFAULT_IDLE_SECONDS)
                .clamp(5, 3600),
            cpu_busy_percent: config::get_u32("CpuBusyPercent", policy::DEFAULT_CPU_BUSY_PERCENT)
                .clamp(1, 80),
            min_trim_ws_mb: config::get_u32(
                "MinTrimWorkingSetMb",
                policy::DEFAULT_MIN_TRIM_WORKING_SET_MB,
            )
            .clamp(8, 2048),
            comfy_ui_url: config::get_string("ComfyUiUrl", policy::DEFAULT_COMFY_UI_URL),

            energy_enable: config::get_bool("EnergyThrottleEnable", false),
            energy_plugged_in: config::get_bool("EnergyThrottleWhenPluggedIn", false),
            energy_paused: config::get_bool("EnergyPaused", false),

            guard: super::guard_drawer::GuardUiState::load(),

            agent_enable: config::get_bool("AgentApiEnable", false),
            agent_port_text: port.to_string(),
            agent_port_invalid: false,
            agent_allow_deep: config::get_bool("AgentAllowDeep", false),
            agent_cooldown_sec: config::get_u32("AgentCleanCooldownSec", 10).clamp(1, 300),

            appearance: UiAppearance::from_config(&config::get_string("UiAppearance", "dark")),
            always_on_top: config::get_bool("AlwaysOnTop", false),
            load_on_startup: autostart::autorun_enabled(),
            elevated_autorun: elevated_status.is_enabled(),
            elevated_autorun_status: elevated_status,
            skip_uac: skip_status.is_enabled(),
            skip_uac_status: skip_status,
            legacy_startup: if query_tasks {
                autostart::detect_legacy_startup()
            } else {
                autostart::LegacyStartupReport::default()
            },
            start_minimized: config::get_bool("IsStartMinimized", false),
            confirm_before_clean: config::get_bool("IsShowReductConfirmation", true),
            balloon_results: config::get_bool("BalloonCleanResults", true),
            notification_sound: config::get_bool("IsNotificationsSound", true),
            log_clean_results: config::get_bool("LogCleanResults", false),
            language: locale::current_language(),

            check_updates_enable: config::get_bool("CheckUpdatesEnable", true),
            update_mode: crate::update::UpdateMode::from_config(&config::get_string(
                "UpdateMode",
                "manual",
            )),
            ignored_update_version: config::get_string("IgnoredUpdateVersion", ""),
            update_state: crate::update::UpdateCheckState::Idle,
            current_exe_name: crate::update::current_exe_filename()
                .unwrap_or_else(|| crate::update::CANONICAL_EXE_NAME.to_string()),

            hotkey_enable: config::get_bool("HotkeyCleanEnable", false),
            hotkey_ctrl: (hi & 2) != 0,
            hotkey_alt: (hi & 4) != 0,
            hotkey_shift: (hi & 1) != 0,
            hotkey_vk: vk,

            tray_transparency: config::get_bool("TrayUseTransparency", false),
            tray_border: config::get_bool("TrayShowBorder", false),
            tray_round_corners: config::get_bool("TrayRoundCorners", true),
            tray_change_bg: config::get_bool("TrayChangeBg", true),
            tray_antialias: config::get_bool("TrayUseAntialiasing", true),
            tray_warn_level: icon::warning_level(),
            tray_danger_level: icon::danger_level(),
            tray_action_dc: config::get_u32("TrayActionDc", 0).min(2),
            tray_action_mc: config::get_u32("TrayActionMc", 1).min(2),
            tray_font_face: font_spec.face,
            tray_font_size: font_spec.size_pt.clamp(6, 16),
            tray_color_text: colorref_to_cpui(config::get_u32("TrayColorText", TRAY_COLOR_TEXT)),
            tray_color_bg: colorref_to_cpui(config::get_u32("TrayColorBg", TRAY_COLOR_BG)),
            tray_color_warning: colorref_to_cpui(config::get_u32(
                "TrayColorWarning",
                TRAY_COLOR_WARNING,
            )),
            tray_color_danger: colorref_to_cpui(config::get_u32(
                "TrayColorDanger",
                TRAY_COLOR_DANGER,
            )),
        }
    }

    /// 将四态计划任务检测结果应用到设置快照：遇到 `QueryError` 时保留上一次可信开关值，绝不误翻为关闭（修复 P2-01）。
    pub fn apply_task_statuses(
        &mut self,
        elevated_status: autostart::TaskStatus,
        skip_status: autostart::TaskStatus,
    ) {
        if !matches!(elevated_status, autostart::TaskStatus::QueryError(_)) {
            self.elevated_autorun = elevated_status.is_enabled();
        }
        self.elevated_autorun_status = elevated_status;

        if !matches!(skip_status, autostart::TaskStatus::QueryError(_)) {
            self.skip_uac = skip_status.is_enabled();
        }
        self.skip_uac_status = skip_status;
    }

    /// 窗口打开时按需刷新管理员计划任务与旧版残留状态（避免 `-minimized` 启动时拉起 `schtasks.exe`）。
    pub fn refresh_startup_tasks(&mut self) {
        self.load_on_startup = autostart::autorun_enabled();
        self.apply_task_statuses(
            autostart::elevated_autorun_status(),
            autostart::skipuac_status(),
        );
        self.legacy_startup = autostart::detect_legacy_startup();
    }

    fn save_hotkey(&self) {
        let mut hi = 0u32;
        if self.hotkey_shift {
            hi |= 1;
        }
        if self.hotkey_ctrl {
            hi |= 2;
        }
        if self.hotkey_alt {
            hi |= 4;
        }
        let val = (hi << 8) | (self.hotkey_vk & 0xFF);
        config::set_u32("HotkeyClean", val);
    }

    /// 保存全部场景配置到 `profiles.json`，失败时保留错误提示并返回 `Err`（修复 P2-02，绝不静默丢弃）。
    pub fn persist_profiles(&mut self) -> Result<(), String> {
        match profiles::save_store(&self.store) {
            Ok(()) => {
                self.profile_save_error = None;
                self.profile_load_warning = None;
                Ok(())
            }
            Err(e) => {
                self.profile_save_error = Some(e.clone());
                Err(e)
            }
        }
    }

    /// 面向指定路径保存场景配置（用于沙箱/单测验证保存失败报错与切页持久化，绝不污染真实配置）。
    #[cfg(test)]
    pub fn persist_profiles_to_path(&mut self, path: &std::path::Path) -> Result<(), String> {
        match profiles::save_store_to_path(path, &self.store) {
            Ok(()) => {
                self.profile_save_error = None;
                self.profile_load_warning = None;
                Ok(())
            }
            Err(e) => {
                self.profile_save_error = Some(e.clone());
                Err(e)
            }
        }
    }

    /// 二次确认后仅恢复当前仍处于编辑态的目标预设。
    ///
    /// 先尝试原子落盘；失败时把内存草稿回滚到恢复前，保证界面、磁盘与运行缓存仍是同一份旧配置，
    /// 并通过 `profile_save_error` 与 Danger Toast 明确报错，绝不静默宣称成功。
    fn reset_profile_with<F>(
        &mut self,
        target: ProfileId,
        actions: &mut Vec<DrawerAction>,
        save: F,
    ) -> bool
    where
        F: FnOnce(&ProfileStore) -> Result<(), String>,
    {
        // 确认框打开期间场景被切走：过期确认直接作废，绝不串档恢复。
        if self.store.active != target {
            return false;
        }
        let previous = self.store.get(target).clone();
        self.store.reset_profile(target);
        match save(&self.store) {
            Ok(()) => {
                self.profile_save_error = None;
                self.profile_load_warning = None;
                actions.push(DrawerAction::Toast {
                    title: format!("已恢复「{}」默认策略", target.label()),
                    desc: None,
                    tone: Tone::Neutral,
                });
                true
            }
            Err(e) => {
                if let Some(slot) = self.store.get_mut(target) {
                    *slot = previous;
                }
                self.profile_save_error = Some(e.clone());
                actions.push(DrawerAction::Toast {
                    title: "恢复默认设置失败".to_string(),
                    desc: Some(format!("「{}」保持原设置，未写入配置：{e}", target.label())),
                    tone: Tone::Danger,
                });
                false
            }
        }
    }

    /// 确认恢复：复用 `profiles::save_store`（原子写 profiles.json 并同步激活场景兼容键）。
    pub fn confirm_profile_reset(
        &mut self,
        target: ProfileId,
        actions: &mut Vec<DrawerAction>,
    ) -> bool {
        #[cfg(test)]
        if let Some(path) = self.test_profile_save_path.clone() {
            return self.reset_profile_with(target, actions, |store| {
                profiles::save_store_to_path(&path, store)
            });
        }
        self.reset_profile_with(target, actions, |store| profiles::save_store(store))
    }

    /// 沙箱单测入口：只允许写入调用方给出的临时路径，绝不触碰真实配置。
    #[cfg(test)]
    pub fn confirm_profile_reset_to_path(
        &mut self,
        target: ProfileId,
        path: &std::path::Path,
        actions: &mut Vec<DrawerAction>,
    ) -> bool {
        self.reset_profile_with(target, actions, |store| {
            profiles::save_store_to_path(path, store)
        })
    }

    fn persist_or_toast(&mut self, actions: &mut Vec<DrawerAction>) -> bool {
        match self.persist_profiles() {
            Ok(()) => true,
            Err(e) => {
                actions.push(DrawerAction::Toast {
                    title: "保存场景配置失败".to_string(),
                    desc: Some(e),
                    tone: Tone::Danger,
                });
                false
            }
        }
    }

    /// 当前激活场景的勾选区域计数。
    pub fn enabled_region_count(&self) -> u32 {
        self.store.active_profile().enabled_region_count()
    }
}

/// 统一右滑总控抽屉的 dialog key。
pub const HUB_SHEET_KEY: &str = "control_hub_sheet";
/// 底部 Dry-Run 候选预览抽屉的 dialog key。
pub const PLAN_DRAWER_KEY: &str = "plan_preview_drawer";
/// 冻结类区域确认对话框 key。
pub const FREEZE_CONFIRM_KEY: &str = "freeze_region_confirm";
/// 当前预设恢复默认设置的二次确认对话框 key。
pub const RESET_CONFIRM_KEY: &str = "profile_reset_confirm";

/// 渲染统一右滑控制抽屉（5 分类收敛于一处，零主页杂乱）。
pub fn render_control_hub_sheet(
    ui: &mut Ui<'_>,
    active_tab: &mut DrawerKind,
    cfg: &mut UiSettings,
    snap: &StatusSnapshot,
    actions: &mut Vec<DrawerAction>,
) {
    // 抽屉已被外部关闭（Esc / 托盘收起等）：作废尚未确认的恢复意图，下次打开抽屉时绝不闪现旧确认框。
    if !ui.is_dialog_open(HUB_SHEET_KEY)
        && (cfg.pending_reset_profile.take().is_some() || ui.is_dialog_open(RESET_CONFIRM_KEY))
    {
        cfg.pending_reset_profile = None;
        ui.close_dialog(RESET_CONFIRM_KEY);
    }

    let (title, subtitle) = match *active_tab {
        DrawerKind::Rules => (
            "清理策略与规则",
            "8 项系统内存区域、进程策略、AI 保护与自动触发彼此独立，按场景分别保存。",
        ),
        DrawerKind::Guard => (
            "轻量守护 · 防广告与弹窗",
            "本地 DNS 广告域名过滤（30 万+ 域零卡顿）+ Win32 零轮询桌面弹窗守护。",
        ),
        DrawerKind::Energy => (
            "后台节能 · EcoQoS",
            "复刻 EnergyStarX 前台实时解节流与白/黑名单规则，后台转忙 1 秒内恢复。",
        ),
        DrawerKind::Agent => (
            "Agent & MCP 控制面",
            "仅监听本机回环 127.0.0.1，Bearer Token 鉴权；Agent 权限不影响本机手动清理。",
        ),
        DrawerKind::Prefs => (
            "常规与托盘外观",
            "主题、免 UAC 开机自启与 SkipUAC、全局热键与任务栏百分比图标统合设置。",
        ),
    };

    ui.sheet(HUB_SHEET_KEY)
        .side(Side::Right)
        .size(452)
        .title(title)
        .description(subtitle)
        .children(|ui| {
            // 顶部统一分类切换器 + 收起按钮
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.segmented(active_tab)
                    .small()
                    .w_fill()
                    .aria_label("控制抽屉分类")
                    .children(|g| {
                        g.item(DrawerKind::Rules, "策略").icon(IconName::Shield);
                        g.item(DrawerKind::Guard, "守护").icon(IconName::ShieldCheck);
                        g.item(DrawerKind::Energy, "节能").icon(IconName::Leaf);
                        g.item(DrawerKind::Agent, "Agent").icon(IconName::Terminal);
                        g.item(DrawerKind::Prefs, "偏好").icon(IconName::Settings);
                    });
                if ui
                    .button("收起抽屉")
                    .icon(IconName::Close)
                    .icon_only()
                    .ghost()
                    .small()
                    .tooltip("收起抽屉 (Esc)")
                    .clicked()
                {
                    // 关闭抽屉即取消未确认的恢复请求，绝不把旧确认带到下一次打开。
                    cfg.pending_reset_profile = None;
                    ui.close_dialog(RESET_CONFIRM_KEY);
                    ui.close_dialog(HUB_SHEET_KEY);
                }
            });

            ui.separator();

            // 可滚动抽屉正文（按标签页隔离 ID 命名空间，防止跨页串扰折叠态/滚动位置/开关动画）
            let tab_key: &'static str = match *active_tab {
                DrawerKind::Rules => "tab_rules",
                DrawerKind::Guard => "tab_guard",
                DrawerKind::Energy => "tab_energy",
                DrawerKind::Agent => "tab_agent",
                DrawerKind::Prefs => "tab_prefs",
            };
            ui.key(tab_key, |ui| {
                ui.scroll().fill().scrollbar_gutter().children(|ui| {
                    ui.column().w_fill().gap(12).pr(4).pb(12).children(|ui| match *active_tab {
                        DrawerKind::Rules => render_rules_tab(ui, cfg, snap, actions),
                        DrawerKind::Guard => {
                            super::guard_drawer::render_guard_tab(ui, &mut cfg.guard, snap, actions)
                        }
                        DrawerKind::Energy => render_energy_tab(ui, cfg, snap, actions),
                        DrawerKind::Agent => render_agent_tab(ui, cfg, snap, actions),
                        DrawerKind::Prefs => render_prefs_tab(ui, cfg, snap.elevated, actions),
                    });
                });
            });
        });

    // 勾选冻结类系统区域（ModifiedList / StandbyList）时的安全确认弹框
    if let Some(bit) = cfg.pending_freeze_bit {
        let name = main_window::region_label_for_mask(bit);
        let confirmed = ui
            .alert_dialog(FREEZE_CONFIRM_KEY, format!("启用「{name}」？"))
            .description(ids::tr(sid::QUESTION_WARNING))
            .cancel("取消")
            .confirm("确认启用")
            .danger()
            .confirmed();
        if confirmed {
            cfg.store.active_profile_mut().kernel_mask |= bit;
            cfg.persist_or_toast(actions);
            cfg.pending_freeze_bit = None;
        } else if ui.dialog_dismissed(FREEZE_CONFIRM_KEY) {
            cfg.pending_freeze_bit = None;
        }
    }

    // 恢复当前预设默认设置的二次确认：目标场景在打开确认框时锁定，切换场景/分类或关闭抽屉即作废。
    if let Some(target) = cfg.pending_reset_profile {
        if *active_tab != DrawerKind::Rules || cfg.store.active != target {
            cfg.pending_reset_profile = None;
            ui.close_dialog(RESET_CONFIRM_KEY);
        } else {
            let confirmed = ui
                .alert_dialog(RESET_CONFIRM_KEY, reset_confirm_title(target))
                .description(reset_confirm_description(target))
                .cancel("取消")
                .confirm("恢复默认设置")
                .danger()
                .confirmed();
            if confirmed {
                cfg.pending_reset_profile = None;
                // 仅恢复仍处于编辑态的目标；落盘失败时由 helper 回滚并提示，不改变其他场景。
                cfg.confirm_profile_reset(target, actions);
            } else if ui.dialog_dismissed(RESET_CONFIRM_KEY) {
                cfg.pending_reset_profile = None;
            }
        }
    }
}

fn reset_confirm_title(target: ProfileId) -> String {
    format!("恢复「{}」的默认设置？", target.label())
}

fn reset_confirm_description(target: ProfileId) -> String {
    format!(
        "仅将当前正在编辑的「{}」预设还原为内置默认值，其他预设、当前活跃选择与全局偏好均不会改变；该预设已保存的自定义设置将被覆盖。",
        target.label()
    )
}

fn candidate_action_label(
    trim_kind: Option<TrimKind>,
    cooperative: bool,
    unload_models: bool,
) -> &'static str {
    match (trim_kind, cooperative, unload_models) {
        (Some(TrimKind::Full), true, true) => "完整修剪 + 卸模型",
        (Some(TrimKind::Full), true, false) => "完整修剪 + 清缓存",
        (Some(TrimKind::SharedDominant), true, true) => "安全修剪 + 卸模型",
        (Some(TrimKind::SharedDominant), true, false) => "安全修剪 + 清缓存",
        (None, true, true) => "ComfyUI 卸模型+清缓存",
        (None, true, false) => "ComfyUI 清缓存",
        (Some(TrimKind::SharedDominant), false, _) => "共享主导安全修剪",
        (Some(TrimKind::Full), false, _) => "完整工作集修剪",
        (None, false, _) => "无动作",
    }
}

/// 渲染底部 Dry-Run 候选预览抽屉（直接消费强类型 `PlanSnapshot`，零字段错位、不截断候选、与执行完全一致）。
pub fn render_plan_preview_drawer(
    ui: &mut Ui<'_>,
    preview: Option<&PlanSnapshot>,
    loading: bool,
    elevated: bool,
    actions: &mut Vec<DrawerAction>,
) {
    ui.drawer(PLAN_DRAWER_KEY)
        .title("清理方案预览（只读 Dry-Run）")
        .description("展示本场景即将执行的完整内核区域与全部候选进程；执行时可因状态变忙缩小，绝不悄悄新增对象。")
        .w(512)
        .children(|ui| {
            if loading {
                ui.row().w_fill().py(20).gap(10).center().children(|ui| {
                    ui.spinner();
                    ui.text("正在采样进程并评估安全闸门…").muted();
                });
                return;
            }
            let Some(plan) = preview else {
                ui.text("暂无预览数据，请点击重新扫描。").muted();
                return;
            };

            let t = ui.theme();

            // 顶部 4 指标概览条
            ui.row()
                .w_fill()
                .p(12)
                .gap(12)
                .bg(t.muted)
                .rounded_md()
                .justify_between()
                .children(|ui| {
                    stat_chip(ui, "场景", &plan.profile_label, t.accent);
                    stat_chip(
                        ui,
                        "预计工作集回收",
                        &format!(
                            "{} (共享 {})",
                            format_bytes(plan.estimated_reclaimable_bytes),
                            format_bytes(plan.estimated_shared_bytes)
                        ),
                        t.success,
                    );
                    stat_chip(
                        ui,
                        "内核清理区域",
                        &format!("{} 项", plan.kernel_actions.len()),
                        t.foreground,
                    );
                    stat_chip(
                        ui,
                        "已保护进程",
                        &format!("{} 个", plan.protected_count),
                        t.warning,
                    );
                });

            if plan.global_ws_bypasses_protection {
                ui.alert(
                    "保护范围提示：当前场景勾选了「全局工作集清空 (0x01)」，内核全机无差别生效，逐进程 AI 保护与权重常驻无法排除此步骤。",
                )
                .danger();
            }

            if let Some(skip) = &plan.auto_skip_reason {
                ui.alert(format!("自动门控提示：{skip}")).warning();
            }

            // 明确列出将执行的内核区域
            let regions_str = if plan.kernel_actions.is_empty() {
                "无（当前场景未勾选内核区域）".to_string()
            } else {
                plan.kernel_actions.join(" · ")
            };
            ui.text(format!("内核步骤：{regions_str}"))
                .text_sm()
                .muted();

            if !plan.protected_names.is_empty() {
                let shown: Vec<&str> = plan.protected_names.iter().take(8).map(String::as_str).collect();
                let extra = plan.protected_names.len().saturating_sub(shown.len());
                let suffix = if extra > 0 { format!(" 等 +{extra} 个") } else { String::new() };
                let bounce_note = if plan.bounce_skipped_count > 0 {
                    format!(" · 回涨冷却跳过 {} 个", plan.bounce_skipped_count)
                } else {
                    String::new()
                };
                ui.row().w_fill().gap(6).items_center().children(|ui| {
                    ui.icon(IconName::ShieldCheck).size(14).text_color(t.success);
                    ui.text(format!("保护中：{}{}{}", shown.join("、"), suffix, bounce_note))
                        .text_sm()
                        .muted()
                        .truncate();
                });
            }

            if plan.candidates.is_empty() {
                ui.container(
                    Style::row()
                        .w_fill()
                        .p(14)
                        .rounded(t.radius)
                        .border(1, t.border)
                        .justify_center(),
                )
                .children(|ui| {
                    ui.text("当前无满足修剪条件的空闲进程，本次仅执行上述已勾选的内核区域。")
                        .text_sm()
                        .muted();
                });
            } else {
                ui.text(format!(
                    "全部候选进程（共 {} 个，跳过 {} 个，按可回收降序，无截断）：",
                    plan.candidates.len(),
                    plan.skipped_count
                ))
                    .text_sm()
                    .font_medium();
                ui.scroll().w_fill().h(176).scrollbar_gutter().children(|ui| {
                    ui.column().w_fill().gap(6).pr(4).children(|ui| {
                        for row in &plan.candidates {
                            let action_lbl = candidate_action_label(
                                row.trim_kind,
                                row.cooperative,
                                row.cooperative_unload_models,
                            );
                            ui.row()
                                .w_fill()
                                .px(10)
                                .py(7)
                                .bg(t.surface)
                                .border(1, t.border)
                                .rounded_sm()
                                .items_center()
                                .justify_between()
                                .gap(8)
                                .children(|ui| {
                                    ui.column().w_fill().gap(2).children(|ui| {
                                        ui.row().gap(6).items_center().children(|ui| {
                                            ui.text(&row.name).font_medium().text_sm().truncate();
                                            ui.text(format!("PID {}", row.pid))
                                                .mono()
                                                .text_sm()
                                                .muted();
                                        });
                                        ui.text(format!(
                                            "工作集 {} · 共享 {:.1}% · 私有 {} · {}",
                                            format_bytes(row.ws_bytes),
                                            row.shared_ratio_pct,
                                            format_bytes(row.private_ws_bytes),
                                            row.class
                                        ))
                                        .text_sm()
                                        .muted();
                                    });
                                    ui.badge(action_lbl).primary();
                                });
                        }
                    });
                });
            }

            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                if ui.button("重新扫描").icon(IconName::Refresh).outline().small().clicked() {
                    actions.push(DrawerAction::RunPlanPreview);
                }
                if elevated {
                    if ui
                        .button("按此方案立即清理")
                        .icon(IconName::Zap)
                        .primary()
                        .small()
                        .clicked()
                    {
                        ui.close_dialog(PLAN_DRAWER_KEY);
                        actions.push(DrawerAction::ExecutePlannedClean);
                    }
                } else if ui
                    .button("提权运行以执行")
                    .icon(IconName::Shield)
                    .primary()
                    .small()
                    .clicked()
                {
                    actions.push(DrawerAction::RelaunchAdmin);
                }
            });
        });
}

// ── 抽屉子页 1：清理策略与规则（四组完全独立，按场景分别持久化） ───────────

fn render_rules_tab(
    ui: &mut Ui<'_>,
    cfg: &mut UiSettings,
    snap: &StatusSnapshot,
    actions: &mut Vec<DrawerAction>,
) {
    let t = ui.theme();

    // 顶部配置加载/保存异常提示（修复 P2-02/P2-03：绝不静默丢弃写盘失败或覆盖损坏配置）
    if let Some(warn) = cfg.profile_load_warning.clone() {
        ui.alert(warn).warning();
    }
    if let Some(err) = cfg.profile_save_error.clone() {
        ui.column()
            .w_fill()
            .p(10)
            .gap(6)
            .bg(t.danger.alpha(0.12))
            .border(1, t.danger)
            .rounded_md()
            .children(|ui| {
                ui.text(format!("场景配置未落盘：{err}"))
                    .text_sm()
                    .text_color(t.danger);
                ui.row().w_fill().justify_end().children(|ui| {
                    if ui
                        .button("重试保存")
                        .icon(IconName::Refresh)
                        .outline()
                        .small()
                        .clicked()
                        && cfg.persist_or_toast(actions)
                    {
                        actions.push(DrawerAction::Toast {
                            title: "场景配置已保存".to_string(),
                            desc: None,
                            tone: Tone::Success,
                        });
                    }
                });
            });
    }

    // 顶部场景选择与恢复默认条
    ui.column()
        .w_fill()
        .p(10)
        .gap(8)
        .bg(t.muted)
        .rounded_md()
        .children(|ui| {
            ui.row().w_fill().justify_between().items_center().children(|ui| {
                ui.text(format!("正在编辑场景：{}", cfg.store.active.label()))
                    .font_semibold()
                    .text_sm();
                if ui
                    .button("恢复默认设置")
                    .icon(IconName::Refresh)
                    .ghost()
                    .small()
                    .clicked()
                {
                    // 只登记待确认目标并弹出确认框；真正恢复必须等用户二次确认。
                    let cur = cfg.store.active;
                    cfg.pending_reset_profile = Some(cur);
                    ui.open_dialog(RESET_CONFIRM_KEY);
                }
            });
            let mut active = cfg.store.active;
            if ui
                .segmented(&mut active)
                .w_fill()
                .small()
                .aria_label("选择编辑的场景")
                .children(|g| {
                    for id in ProfileId::ALL {
                        g.item(id, id.label());
                    }
                })
            {
                cfg.store.active = active;
                // 切换场景即放弃未确认的恢复请求，旧场景的确认绝不落到新场景。
                if cfg.pending_reset_profile.take().is_some() {
                    ui.close_dialog(RESET_CONFIRM_KEY);
                }
                let _ = cfg.persist_or_toast(actions);
                main_window::post_tray_refresh();
            }
            ui.text(cfg.store.active.subtitle()).text_sm().muted();
            ui.text(format!(
                "AI 进程实时探测：活跃 {} 个 · 空闲 {} 个（热键/托盘/自动共用当前场景）",
                snap.ai_busy_count, snap.ai_idle_count
            ))
            .text_sm()
            .muted();
        });

    let mut dirty = false;

    // 01 · 系统内存区域（8 项全独立勾选）
    let region_cnt = cfg.enabled_region_count();
    ui.collapsible(format!("01 · 系统内存区域（已选 {region_cnt}/8 项）"))
        .default_open(true)
        .children(|ui| {
            ui.column().w_fill().gap(8).children(|ui| {
                ui.text("本场景所有手动、热键与自动清理均严格按以下勾选执行；标 * 项可能带来短暂卡顿。")
                    .text_sm()
                    .muted();
                let order: [u32; 8] = [
                    clean::REDUCT_SYSTEMFILECACHE,
                    clean::REDUCT_MODIFIEDFILECACHE,
                    clean::REDUCT_MODIFIEDLIST,
                    clean::REDUCT_STANDBYLIST,
                    clean::REDUCT_STANDBYPRIORITY0LIST,
                    clean::REDUCT_REGISTRYCACHE,
                    clean::REDUCT_COMBINEMEMORYLISTS,
                    clean::REDUCT_WORKINGSET,
                ];
                let mask_now = cfg.store.active_profile().kernel_mask;
                let ai_protect_now = cfg.store.active_profile().ai_protect_enable;
                if (mask_now & clean::REDUCT_WORKINGSET) != 0 && ai_protect_now {
                    ui.alert(
                        "冲突提示：已勾选「工作集（全局）」。该内核动作对全机无差别生效，逐进程 AI 保护与权重常驻无法排除此步骤（后台自动清理开启 AI 保护时自动剥离此项；手动清理仍按您的勾选执行）。",
                    )
                    .danger();
                }
                for bit in order {
                    let supported = match bit {
                        b if b == clean::REDUCT_REGISTRYCACHE => sysinfo::is_os_at_least(6, 3),
                        b if b == clean::REDUCT_COMBINEMEMORYLISTS => sysinfo::is_os_at_least(10, 0),
                        _ => true,
                    };
                    let mut label = main_window::region_label_for_mask(bit);
                    if bit == clean::REDUCT_WORKINGSET {
                        label.push_str("（全局 · 原版兼容）");
                    } else if bit == clean::REDUCT_MODIFIEDLIST {
                        label.push_str("（深度清理）");
                    }
                    let mut checked = (mask_now & bit) == bit;
                    if ui
                        .checkbox(&mut checked, &label)
                        .disabled(!supported)
                        .changed()
                    {
                        if checked {
                            if (bit & clean::REDUCT_MASK_FREEZES) != 0
                                && config::get_bool("IsShowWarningConfirmation", true)
                            {
                                cfg.pending_freeze_bit = Some(bit);
                                ui.open_dialog(FREEZE_CONFIRM_KEY);
                            } else {
                                cfg.store.active_profile_mut().kernel_mask |= bit;
                                dirty = true;
                            }
                        } else {
                            cfg.store.active_profile_mut().kernel_mask &= !bit;
                            dirty = true;
                        }
                    }
                }
            });
        });

    ui.separator();

    // 02 · 进程内存策略（彻底解除 Deep 强绑定，全部独立勾选）
    ui.collapsible("02 · 进程内存策略（独立于模式）")
        .default_open(true)
        .children(|ui| {
            ui.column().w_fill().gap(10).children(|ui| {
                let p = cfg.store.active_profile_mut();
                if ui
                    .switch(&mut p.idle_trim_enable, "智能修剪空闲进程（逐进程安全闸门）")
                    .changed()
                {
                    dirty = true;
                }
                if ui
                    .switch(
                        &mut p.trim_allow_private,
                        "允许修剪私有页占主导的空闲进程（任意场景生效）",
                    )
                    .disabled(!p.idle_trim_enable)
                    .changed()
                {
                    dirty = true;
                }
                if p.idle_trim_enable && p.trim_allow_private {
                    ui.text("提示：仅针对普通空闲后台进程（工作集移出至压缩/页面文件），不会解除 AI 模型权重保护。")
                        .text_sm()
                        .text_color(t.warning);
                }
                if ui
                    .switch(
                        &mut p.cooperative_release_enable,
                        "应用协作式释放缓存（ComfyUI 空闲 /free，默认不卸模型）",
                    )
                    .changed()
                {
                    dirty = true;
                }
                if ui
                    .switch(
                        &mut p.cooperative_unload_models,
                        "协作释放时同时卸载已加载模型（高风险 · 默认关闭）",
                    )
                    .disabled(!p.cooperative_release_enable)
                    .changed()
                {
                    dirty = true;
                }
                if p.cooperative_release_enable {
                    if p.cooperative_unload_models {
                        ui.text("警告：将发送 unload_models=true，空闲 ComfyUI 会主动卸载已加载模型权重，下次推理需重新加载。")
                            .text_sm()
                            .text_color(t.danger);
                    } else {
                        ui.text("说明：默认发送 free_memory=true 且 unload_models=false（仅清缓存）；实际释放效果取决于目标应用对接口的实现。")
                            .text_sm()
                            .muted();
                    }
                }
                if ui
                    .switch(
                        &mut p.allow_ai_weight_trim,
                        "允许修剪空闲 AI 模型权重宿主（默认关闭）",
                    )
                    .changed()
                {
                    dirty = true;
                }
                if p.allow_ai_weight_trim {
                    ui.text("警告：关闭权重常驻保护后，Brilliance / Strata / llama.cpp 等空闲时可能被移出物理内存。")
                        .text_sm()
                        .text_color(t.danger);
                }
            });
        });

    ui.separator();

    // 03 · 独立保护策略
    ui.collapsible("03 · 独立保护策略与回涨防抖")
        .default_open(true)
        .children(|ui| {
            ui.column().w_fill().gap(10).children(|ui| {
                let p = cfg.store.active_profile_mut();
                if ui
                    .switch(
                        &mut p.ai_protect_enable,
                        "AI 推理、队列与活跃子进程树保护（含 I/O 感知）",
                    )
                    .changed()
                {
                    dirty = true;
                }
                if ui
                    .switch(
                        &mut p.ai_busy_blocks_auto,
                        "AI 忙碌时暂停整机自动清理（默认仅保护 AI，仍清无关后台）",
                    )
                    .changed()
                {
                    dirty = true;
                }
                if ui
                    .switch(
                        &mut p.respect_bounce_cooldown,
                        "回涨学习防抖冷却（60 秒内快速回涨进程自动冷却 5–30 分钟）",
                    )
                    .changed()
                {
                    dirty = true;
                }
            });
        });

    ui.separator();

    // 04 · 自动执行（水位 + 定时统一归属当前场景，不再互斥！）
    ui.collapsible("04 · 自动执行（水位与定时可同时开启）")
        .default_open(true)
        .children(|ui| {
            ui.column().w_fill().gap(10).children(|ui| {
                if !snap.elevated {
                    ui.text("当前为标准权限，自动清理需管理员提权后生效。")
                        .text_sm()
                        .text_color(t.warning);
                }
                let p = cfg.store.active_profile_mut();
                if ui
                    .switch(&mut p.auto_threshold_enable, "按物理内存水位自动触发")
                    .disabled(!snap.elevated)
                    .changed()
                {
                    dirty = true;
                }
                if p.auto_threshold_enable {
                    let mut pct = p.auto_threshold_percent;
                    slider_row(ui, "触发内存水位", format!("{pct}%"), |ui| {
                        if ui.slider(&mut pct, 50..=98).step(1).changed() {
                            p.auto_threshold_percent = pct;
                            dirty = true;
                        }
                    });
                }
                ui.row()
                    .w_fill()
                    .items_center()
                    .justify_between()
                    .gap(8)
                    .children(|ui| {
                        if ui
                            .switch(&mut p.auto_interval_enable, "按固定间隔触发 (分钟)")
                            .disabled(!snap.elevated)
                            .changed()
                        {
                            dirty = true;
                        }
                        if ui
                            .number_input(&mut p.auto_interval_minutes, 1..=1440)
                            .step(5)
                            .w(104)
                            .small()
                            .disabled(!snap.elevated || !p.auto_interval_enable)
                            .changed()
                        {
                            dirty = true;
                        }
                    });
            });
        });

    if dirty {
        let _ = cfg.persist_or_toast(actions);
    }

    ui.separator();

    // 05 · 高级安全闸门阈值（折叠收纳，跨场景共享）
    ui.collapsible("高级安全闸门阈值与 ComfyUI 地址").children(|ui| {
        ui.column().w_fill().gap(10).children(|ui| {
            slider_row(
                ui,
                "共享页安全门槛（安全模式下高于此值才修剪）",
                format!("{}%", cfg.shared_ratio_threshold),
                |ui| {
                    if ui
                        .slider(&mut cfg.shared_ratio_threshold, 20..=90)
                        .step(5)
                        .changed()
                    {
                        config::set_u32("SharedRatioThreshold", cfg.shared_ratio_threshold);
                    }
                },
            );
            labelled_row(ui, "安全私有页上限 (MB)", |ui| {
                if ui
                    .number_input(&mut cfg.max_safe_private_ws_mb, 8..=1024)
                    .step(16)
                    .w(116)
                    .small()
                    .changed()
                {
                    config::set_u32("MaxSafePrivateWsMb", cfg.max_safe_private_ws_mb);
                }
            });
            labelled_row(ui, "最小修剪工作集 (MB)", |ui| {
                if ui
                    .number_input(&mut cfg.min_trim_ws_mb, 8..=1024)
                    .step(16)
                    .w(116)
                    .small()
                    .changed()
                {
                    config::set_u32("MinTrimWorkingSetMb", cfg.min_trim_ws_mb);
                }
            });
            labelled_row(ui, "空闲判定时长 (秒)", |ui| {
                if ui
                    .number_input(&mut cfg.idle_seconds, 10..=600)
                    .step(10)
                    .w(116)
                    .small()
                    .changed()
                {
                    config::set_u32("IdleSeconds", cfg.idle_seconds);
                }
            });
            labelled_row(ui, "CPU 忙碌保护线 (%)", |ui| {
                if ui
                    .number_input(&mut cfg.cpu_busy_percent, 1..=50)
                    .step(1)
                    .w(116)
                    .small()
                    .changed()
                {
                    config::set_u32("CpuBusyPercent", cfg.cpu_busy_percent);
                }
            });
            ui.field("ComfyUI 协作接口地址").children(|ui| {
                if ui
                    .text_input(&mut cfg.comfy_ui_url)
                    .placeholder("http://127.0.0.1:8188")
                    .w_fill()
                    .small()
                    .changed()
                {
                    config::set_string("ComfyUiUrl", cfg.comfy_ui_url.trim());
                }
            });
        });
    });

    ui.separator();

    // rules.json 来源与直达
    ui.column()
        .w_fill()
        .p(12)
        .gap(8)
        .bg(t.muted)
        .rounded_md()
        .children(|ui| {
            ui.row().w_fill().justify_between().items_center().children(|ui| {
                ui.text("规则清单 rules.json").font_medium().text_sm();
                ui.badge(&snap.rules_source).primary();
            });
            if !snap.rules_note.is_empty() {
                ui.text(&snap.rules_note).text_sm().muted();
            } else {
                ui.text("支持 protect / trim_allow / trim_deny 与自定义 AI 画像，保存后热重载。")
                    .text_sm()
                    .muted();
            }
            ui.row().w_fill().gap(8).children(|ui| {
                if ui
                    .button("编辑 rules.json")
                    .icon(IconName::FileJson)
                    .outline()
                    .small()
                    .clicked()
                {
                    match main_window::open_config_file("rules.json", RULES_TEMPLATE) {
                        Ok(p) => actions.push(DrawerAction::Toast {
                            title: "已打开规则文件".to_string(),
                            desc: Some(p.display().to_string()),
                            tone: Tone::Neutral,
                        }),
                        Err(e) => actions.push(DrawerAction::Toast {
                            title: "打开失败".to_string(),
                            desc: Some(e),
                            tone: Tone::Danger,
                        }),
                    }
                }
                if ui
                    .button("立即预览候选")
                    .icon(IconName::Eye)
                    .small()
                    .clicked()
                {
                    ui.close_dialog(HUB_SHEET_KEY);
                    actions.push(DrawerAction::RunPlanPreview);
                }
            });
        });

    ui.separator();

    // 内建规则覆盖速览（折叠收纳，透明可查）
    let (prot_n, ai_n) = policy::builtin_rule_stats();
    ui.collapsible(format!("内建规则库速览（防护 {prot_n} 项 · AI 引擎 {ai_n} 项）"))
        .children(|ui| {
            ui.column().w_fill().gap(8).children(|ui| {
                ui.text("本机 & 主流 AI 推理保护（含 mmap 权重免踢出）：")
                    .text_sm()
                    .font_medium();
                ui.text("Brilliance (radiance / rad-sidecar / rad-drafter) · Strata / PolyStrata · KVMem (llama-kvmem) · llama.cpp / llama-swap / ik_llama · Ollama · ComfyUI · GPT-SoVITS · MaidWhisper / Whisper.cpp · LM Studio · KoboldCpp · SD.cpp · vLLM / SGLang / TabbyAPI / Forge / Fooocus / SwarmUI / InvokeAI")
                    .text_sm()
                    .muted();
                ui.text("公开防误杀规则（参考 WinMemoryCleaner / SmartTrim / ReduceMemory / EnergyStarX）：")
                    .text_sm()
                    .font_medium();
                ui.text("反作弊内核 (SGuard / ACE / HoYo / EAC / BattlEye / Vanguard / GameGuard / Nexon) · 虚拟化与 WSL (vmmem / VMware / Hyper-V / Docker) · 实时音视频与串流 (OBS / Sunshine / Parsec / DAW) · 网络代理与隧道 (Mihomo / Clash / sing-box / WireGuard) · DSH / AGY / Magpie / 中文输入法 / 本地数据库")
                    .text_sm()
                    .muted();
            });
        });
}

// ── 抽屉子页 2：后台节能 · EcoQoS ────────────────────────────────────────

fn render_energy_tab(
    ui: &mut Ui<'_>,
    cfg: &mut UiSettings,
    snap: &StatusSnapshot,
    actions: &mut Vec<DrawerAction>,
) {
    let t = ui.theme();

    // 实时运行态卡
    let (status_zh, tone) = match snap.energy_status.as_str() {
        "only_blacklist" => ("运行中 · 仅黑名单模式", Tone::Success),
        "blacklist_and_all_but_whitelist" => ("运行中 · 除白名单外全节流", Tone::Success),
        _ if cfg.energy_enable && cfg.energy_paused => ("已暂停 · 已恢复全部进程", Tone::Warning),
        _ => ("已停止", Tone::Neutral),
    };

    ui.column()
        .w_fill()
        .p(12)
        .gap(8)
        .bg(t.muted)
        .rounded_md()
        .children(|ui| {
            ui.row().w_fill().justify_between().items_center().children(|ui| {
                ui.text("EcoQoS 引擎状态").font_medium().text_sm();
                ui.badge(status_zh).tone(tone);
            });
            ui.row().w_fill().gap(16).children(|ui| {
                stat_chip(
                    ui,
                    "当前节流进程",
                    &format!("{} 个", snap.energy_throttled_count),
                    t.foreground,
                );
                stat_chip(
                    ui,
                    "白名单条目",
                    &format!("{} 项", snap.energy_whitelist_count),
                    t.muted_foreground,
                );
                stat_chip(
                    ui,
                    "黑名单条目",
                    &format!("{} 项", snap.energy_blacklist_count),
                    t.muted_foreground,
                );
            });
        });

    // 开关组
    ui.column().w_fill().gap(10).children(|ui| {
        if ui
            .switch(&mut cfg.energy_enable, "启用 EcoQoS 后台节流（EnergyStarX 规则）")
            .changed()
        {
            config::set_bool("EnergyThrottleEnable", cfg.energy_enable);
        }
        if ui
            .switch(&mut cfg.energy_plugged_in, "插电时也对非白名单后台进程节流")
            .disabled(!cfg.energy_enable)
            .changed()
        {
            config::set_bool("EnergyThrottleWhenPluggedIn", cfg.energy_plugged_in);
        }
        if ui
            .switch(&mut cfg.energy_paused, "临时暂停节流（立即恢复全部被节流进程）")
            .disabled(!cfg.energy_enable)
            .changed()
        {
            config::set_bool("EnergyPaused", cfg.energy_paused);
        }
    });

    ui.text("切回前台窗口会实时解除 EcoQoS 与 IDLE 优先级；AI 忙碌进程、受保护进程及同会话系统组件自动豁免。")
        .text_sm()
        .muted();

    ui.separator();

    // 白名单 / 黑名单直达
    ui.column().w_fill().gap(8).children(|ui| {
        ui.text("进程名单配置（支持 * 与 ? 通配符，修改保存后自动重载）")
            .text_sm()
            .font_medium();
        ui.row().w_fill().gap(8).children(|ui| {
            if ui
                .button("编辑白名单")
                .icon(IconName::FileText)
                .outline()
                .w_fill()
                .clicked()
            {
                let tpl = energy_whitelist_template();
                match main_window::open_config_file("energy_whitelist.txt", &tpl) {
                    Ok(p) => actions.push(DrawerAction::Toast {
                        title: "已打开白名单".to_string(),
                        desc: Some(p.display().to_string()),
                        tone: Tone::Neutral,
                    }),
                    Err(e) => actions.push(DrawerAction::Toast {
                        title: "打开失败".to_string(),
                        desc: Some(e),
                        tone: Tone::Danger,
                    }),
                }
            }
            if ui
                .button("编辑黑名单")
                .icon(IconName::FileText)
                .outline()
                .w_fill()
                .clicked()
            {
                match main_window::open_config_file(
                    "energy_blacklist.txt",
                    ENERGY_BLACKLIST_TEMPLATE,
                ) {
                    Ok(p) => actions.push(DrawerAction::Toast {
                        title: "已打开黑名单".to_string(),
                        desc: Some(p.display().to_string()),
                        tone: Tone::Neutral,
                    }),
                    Err(e) => actions.push(DrawerAction::Toast {
                        title: "打开失败".to_string(),
                        desc: Some(e),
                        tone: Tone::Danger,
                    }),
                }
            }
        });
    });
}

// ── 抽屉子页 3：Agent / MCP 控制面 ───────────────────────────────────────

fn render_agent_tab(
    ui: &mut Ui<'_>,
    cfg: &mut UiSettings,
    snap: &StatusSnapshot,
    actions: &mut Vec<DrawerAction>,
) {
    let t = ui.theme();

    let (listen_label, listen_tone) = if snap.agent_listening {
        (format!("监听中 · 127.0.0.1:{}", cfg.agent_port_text), Tone::Success)
    } else if cfg.agent_enable {
        ("等待启动 / 需管理员运行".to_string(), Tone::Warning)
    } else {
        ("已关闭".to_string(), Tone::Neutral)
    };

    ui.column()
        .w_fill()
        .p(12)
        .gap(8)
        .bg(t.muted)
        .rounded_md()
        .children(|ui| {
            ui.row().w_fill().justify_between().items_center().children(|ui| {
                ui.text("本机回环 HTTP API").font_medium().text_sm();
                ui.badge(&listen_label).tone(listen_tone);
            });
            ui.row().w_fill().justify_between().items_center().children(|ui| {
                ui.text("Bearer 鉴权凭证").text_sm().muted();
                if snap.token_ready {
                    ui.badge("Token 已生成").success().icon(IconName::ShieldCheck);
                } else {
                    ui.badge("尚未生成").tone(Tone::Neutral);
                }
            });
            if let Some(err) = &snap.agent_error {
                ui.text(format!("最近错误：{err}"))
                    .text_sm()
                    .text_color(t.danger);
            }
        });

    ui.column().w_fill().gap(10).children(|ui| {
        if ui
            .switch(&mut cfg.agent_enable, "启用本机回环 Agent 接口 (127.0.0.1)")
            .changed()
        {
            config::set_bool("AgentApiEnable", cfg.agent_enable);
        }

        labelled_row(ui, "监听端口 (1024–65535)", |ui| {
            let resp = ui
                .text_input(&mut cfg.agent_port_text)
                .w(116)
                .small()
                .placeholder("52427")
                .response();
            if resp.changed() {
                if let Some(p) = main_window::parse_agent_port(&cfg.agent_port_text) {
                    cfg.agent_port_invalid = false;
                    config::set_u32("AgentApiPort", p);
                } else {
                    cfg.agent_port_invalid = true;
                }
            }
        });
        if cfg.agent_port_invalid {
            ui.text("端口需在 1024..=65535 之间（非法输入不会覆盖现有配置）。")
                .text_sm()
                .text_color(t.danger);
        }

        if ui
            .switch(&mut cfg.agent_allow_deep, "允许 Agent 触发 Deep 深度清理")
            .changed()
        {
            config::set_bool("AgentAllowDeep", cfg.agent_allow_deep);
        }

        labelled_row(ui, "Agent 清理冷却时间 (秒)", |ui| {
            if ui
                .number_input(&mut cfg.agent_cooldown_sec, 1..=300)
                .step(5)
                .w(116)
                .small()
                .changed()
            {
                config::set_u32("AgentCleanCooldownSec", cfg.agent_cooldown_sec);
            }
        });
    });

    ui.separator();

    ui.column().w_fill().gap(8).children(|ui| {
        ui.text("MCP 工具集（stdio 桥接）").font_medium().text_sm();
        ui.text("暴露 memory_status（只读）/ memory_plan（dry-run）/ memory_clean（按规则清理）。为防泄露，界面永不展示明文 Token。")
            .text_sm()
            .muted();

        let mcp_cmd = std::env::current_exe()
            .map(|p| format!("\"{}\" -mcp", p.display()))
            .unwrap_or_else(|_| "memtide.exe -mcp".to_string());

        ui.row()
            .w_fill()
            .px(10)
            .py(8)
            .bg(t.muted)
            .rounded_sm()
            .items_center()
            .justify_between()
            .gap(8)
            .children(|ui| {
                ui.text(&mcp_cmd).mono().text_sm().truncate().w_fill();
                if ui
                    .button("复制")
                    .icon(IconName::Copy)
                    .outline()
                    .small()
                    .clicked()
                {
                    ui.copy_text(&mcp_cmd);
                    actions.push(DrawerAction::Toast {
                        title: "已复制 MCP 启动命令".to_string(),
                        desc: None,
                        tone: Tone::Success,
                    });
                }
            });
    });
}

// ── 抽屉子页 4：常规与托盘外观 ────────────────────────────────────────────

fn render_prefs_tab(
    ui: &mut Ui<'_>,
    cfg: &mut UiSettings,
    elevated: bool,
    actions: &mut Vec<DrawerAction>,
) {
    let t = ui.theme();

    // 0a) GitHub 新版本高亮提醒 / 自动下载替换进度卡（点击顶栏徽章直达此处）
    match cfg.update_state.clone() {
        crate::update::UpdateCheckState::Downloading {
            info,
            downloaded_bytes,
            total_bytes,
        } => {
            let frac = total_bytes
                .filter(|&tot| tot > 0)
                .map(|tot| (downloaded_bytes as f32 / tot as f32).clamp(0.0, 1.0))
                .unwrap_or(0.0);
            let progress_text = match total_bytes {
                Some(tot) if tot > 0 => format!(
                    "已下载 {} / {} ({:.0}%)",
                    format_bytes(downloaded_bytes),
                    format_bytes(tot),
                    frac * 100.0
                ),
                _ => format!("已下载 {}", format_bytes(downloaded_bytes)),
            };
            ui.column()
                .w_fill()
                .p(12)
                .gap(8)
                .bg(t.accent.alpha(0.12))
                .border(1, t.accent)
                .rounded_md()
                .children(|ui| {
                    ui.row()
                        .w_fill()
                        .justify_between()
                        .items_center()
                        .children(|ui| {
                            ui.text(format!("正在下载新版 {}", info.title))
                                .font_semibold()
                                .text_sm()
                                .text_color(t.accent);
                            ui.text(progress_text).text_sm().mono().muted();
                        });
                    draw_slim_meter(ui, frac, t.accent);
                    ui.text("下载完成后将强制校验 SHA-256 与 PE 文件头，校验通过再原子替换 memtide.exe 并无缝重启。")
                        .text_sm()
                        .muted();
                });
        }
        crate::update::UpdateCheckState::Verifying { info } => {
            ui.column()
                .w_fill()
                .p(12)
                .gap(6)
                .bg(t.accent.alpha(0.12))
                .border(1, t.accent)
                .rounded_md()
                .children(|ui| {
                    ui.text(format!("正在校验 {} 的 SHA-256 完整性…", info.title))
                        .font_semibold()
                        .text_sm()
                        .text_color(t.accent);
                    draw_slim_meter(ui, 1.0, t.accent);
                });
        }
        crate::update::UpdateCheckState::Applying { info } => {
            ui.column()
                .w_fill()
                .p(12)
                .gap(6)
                .bg(t.success.alpha(0.12))
                .border(1, t.success)
                .rounded_md()
                .children(|ui| {
                    ui.text(format!("SHA-256 校验通过，正在原子替换并重启至 v{}…", info.version))
                        .font_semibold()
                        .text_sm()
                        .text_color(t.success);
                    ui.text("正在优雅释放本地 DNS 守护、节能节流与系统托盘，随后直接拉起新版 memtide.exe。")
                        .text_sm()
                        .muted();
                });
        }
        _ => {
            if let Some(info) = cfg
                .update_state
                .visible_update(&cfg.ignored_update_version)
                .cloned()
            {
                ui.column()
                    .w_fill()
                    .p(12)
                    .gap(8)
                    .bg(t.accent.alpha(0.12))
                    .border(1, t.accent)
                    .rounded_md()
                    .children(|ui| {
                        ui.row()
                            .w_fill()
                            .justify_between()
                            .items_center()
                            .gap(8)
                            .children(|ui| {
                                ui.text(format!("发现新版本 {}", info.title))
                                    .font_semibold()
                                    .text_sm()
                                    .text_color(t.accent);
                                if !info.published_date.is_empty() {
                                    ui.text(&info.published_date).text_sm().mono().muted();
                                }
                            });
                        ui.text(format!(
                            "当前 v{} → 最新 v{}。支持一键校验 SHA-256 并原地覆盖 memtide.exe，开机提权与本地 DNS 守护无需重新配置。",
                            policy::VERSION,
                            info.version
                        ))
                        .text_sm()
                        .muted();
                        if !info.summary.is_empty() {
                            ui.text(&info.summary).text_sm();
                        }
                        ui.row().w_fill().gap(6).children(|ui| {
                            if info.exe_download_url.is_some()
                                && ui
                                    .button("一键下载并替换")
                                    .primary()
                                    .small()
                                    .clicked()
                            {
                                actions.push(DrawerAction::InstallUpdateNow(Box::new(info.clone())));
                            }
                            if ui
                                .button("前往发布页")
                                .outline()
                                .small()
                                .clicked()
                            {
                                actions.push(DrawerAction::OpenReleaseUrl(info.html_url.clone()));
                            }
                            ui.spacer();
                            if ui.button("忽略此版").ghost().small().clicked() {
                                cfg.ignored_update_version = info.version.clone();
                                config::set_string(
                                    "IgnoredUpdateVersion",
                                    &cfg.ignored_update_version,
                                );
                            }
                        });
                    });
            }
        }
    }

    // 0b) 升级迁移提示卡：若检测到旧版 MemReduct 计划任务或 HKCU Run 残留，显式列出目标路径并提供一键迁移/清理
    if cfg.legacy_startup.has_any() {
        let need_admin = cfg.legacy_startup.needs_elevation() && !elevated;
        ui.column()
            .w_fill()
            .p(12)
            .gap(8)
            .bg(t.warning.alpha(0.12))
            .border(1, t.warning)
            .rounded_md()
            .children(|ui| {
                ui.row().gap(6).items_center().children(|ui| {
                    ui.icon(IconName::Warning).size(15).text_color(t.warning);
                    ui.text(format!(
                        "检测到 {} 项旧版 MemReduct 自启残留",
                        cfg.legacy_startup.count()
                    ))
                    .font_semibold()
                    .text_sm()
                    .text_color(t.warning);
                });
                ui.text("下次登录 Windows 仍可能启动旧版程序，建议显式迁移为 MemTide 并移除旧任务（完成后自动复查仅保留一套启动配置）：")
                    .text_sm()
                    .muted();
                for entry in cfg.legacy_startup.entries() {
                    ui.column().w_fill().gap(1).children(|ui| {
                        ui.text(format!("• {} ({})", entry.label, entry.name))
                            .text_sm()
                            .font_medium();
                        ui.text(format!("  目标：{}", entry.target))
                            .text_sm()
                            .mono()
                            .muted()
                            .truncate();
                    });
                }
                if need_admin {
                    ui.text("当前为普通权限，修改计划任务需要管理员权限；点击下方按钮提权重启后再一键迁移：")
                        .text_sm()
                        .text_color(t.warning);
                    ui.row().w_fill().gap(8).children(|ui| {
                        if ui
                            .button("提权重启并继续迁移")
                            .icon(IconName::Shield)
                            .primary()
                            .small()
                            .clicked()
                        {
                            actions.push(DrawerAction::RelaunchAdmin);
                        }
                    });
                } else {
                    ui.row().w_fill().gap(8).children(|ui| {
                        if ui
                            .button("确认迁移至 MemTide 并清理旧项")
                            .primary()
                            .small()
                            .clicked()
                        {
                            match autostart::migrate_legacy_startup() {
                                Ok((summary, _)) => {
                                    cfg.refresh_startup_tasks();
                                    actions.push(DrawerAction::Toast {
                                        title: "自启迁移完成并已复查".to_string(),
                                        desc: Some(summary),
                                        tone: Tone::Success,
                                    });
                                }
                                Err(e) => {
                                    cfg.refresh_startup_tasks();
                                    actions.push(DrawerAction::Toast {
                                        title: "迁移旧版启动项失败".to_string(),
                                        desc: Some(e),
                                        tone: Tone::Danger,
                                    });
                                }
                            }
                        }
                        if ui
                            .button("仅移除旧项")
                            .outline()
                            .small()
                            .clicked()
                        {
                            match autostart::cleanup_legacy_startup() {
                                Ok(_) => {
                                    cfg.refresh_startup_tasks();
                                    actions.push(DrawerAction::Toast {
                                        title: "已移除全部旧版启动项".to_string(),
                                        desc: Some(
                                            "已复查确认无旧版计划任务或 Run 项残留。".to_string(),
                                        ),
                                        tone: Tone::Success,
                                    });
                                }
                                Err(e) => {
                                    cfg.refresh_startup_tasks();
                                    actions.push(DrawerAction::Toast {
                                        title: "移除旧版启动项失败".to_string(),
                                        desc: Some(e),
                                        tone: Tone::Danger,
                                    });
                                }
                            }
                        }
                    });
                }
            });
    }

    // 1) 常规行为与外观（默认展开）
    ui.collapsible("界面与常规行为")
        .default_open(true)
        .children(|ui| {
            ui.column().w_fill().gap(10).children(|ui| {
                labelled_row(ui, "外观主题", |ui| {
                    let changed = ui
                        .segmented(&mut cfg.appearance)
                        .small()
                        .aria_label("外观主题")
                        .children(|g| {
                            g.item(UiAppearance::Dark, "暗色");
                            g.item(UiAppearance::Light, "亮色");
                            g.item(UiAppearance::System, "系统");
                        });
                    if changed {
                        config::set_string("UiAppearance", cfg.appearance.as_config());
                        actions.push(DrawerAction::AppearanceChanged(cfg.appearance));
                    }
                });

                let langs = locale::available_languages();
                if !langs.is_empty() {
                    let opts: Vec<(String, String)> =
                        langs.into_iter().map(|l| (l.clone(), l)).collect();
                    labelled_row(ui, "区域名称语言", |ui| {
                        if ui.select(&mut cfg.language, &opts).small().w(168).changed() {
                            config::set_string("Language", &cfg.language);
                            let _ = locale::set_language(&cfg.language);
                            actions.push(DrawerAction::LanguageChanged(cfg.language.clone()));
                        }
                    });
                }

                if ui.switch(&mut cfg.always_on_top, "窗口始终置顶").changed() {
                    config::set_bool("AlwaysOnTop", cfg.always_on_top);
                    actions.push(DrawerAction::AlwaysOnTopChanged(cfg.always_on_top));
                }

                // ── 开机自启与免 UAC 提权（四态状态徽章 + 手动重新检测，修复 P2-01） ──
                ui.row().w_fill().justify_between().items_center().children(|ui| {
                    ui.text("管理员计划任务状态").text_sm().muted();
                    if ui
                        .button("重新检测")
                        .icon(IconName::Refresh)
                        .ghost()
                        .small()
                        .clicked()
                    {
                        cfg.refresh_startup_tasks();
                        actions.push(DrawerAction::Toast {
                            title: "已重新检测系统计划任务".to_string(),
                            desc: Some(format!(
                                "开机提权：{} · SkipUAC：{}",
                                cfg.elevated_autorun_status.badge_label(),
                                cfg.skip_uac_status.badge_label()
                            )),
                            tone: Tone::Neutral,
                        });
                    }
                });

                ui.row()
                    .w_fill()
                    .justify_between()
                    .items_center()
                    .gap(8)
                    .children(|ui| {
                        if ui
                            .switch(
                                &mut cfg.elevated_autorun,
                                "开机自动提权启动（免 UAC）",
                            )
                            .disabled(!elevated)
                            .changed()
                        {
                            let want = cfg.elevated_autorun;
                            match autostart::set_elevated_autorun(want) {
                                Ok(()) => {
                                    cfg.refresh_startup_tasks();
                                    match &cfg.elevated_autorun_status {
                                        autostart::TaskStatus::QueryError(err) => {
                                            actions.push(DrawerAction::Toast {
                                                title: "计划任务写入完成但复查失败".to_string(),
                                                desc: Some(err.clone()),
                                                tone: Tone::Warning,
                                            });
                                        }
                                        autostart::TaskStatus::Mismatch(reason) => {
                                            actions.push(DrawerAction::Toast {
                                                title: "计划任务状态复查不一致".to_string(),
                                                desc: Some(reason.clone()),
                                                tone: Tone::Warning,
                                            });
                                        }
                                        _ if cfg.elevated_autorun == want => {
                                            actions.push(DrawerAction::Toast {
                                                title: if want {
                                                    "已启用开机自动提权启动".to_string()
                                                } else {
                                                    "已关闭开机自动提权启动".to_string()
                                                },
                                                desc: if want {
                                                    Some("下次登录将静默提权直达托盘，零 UAC 弹窗。".to_string())
                                                } else {
                                                    None
                                                },
                                                tone: Tone::Success,
                                            });
                                        }
                                        _ => {
                                            actions.push(DrawerAction::Toast {
                                                title: "计划任务状态复查不一致".to_string(),
                                                desc: Some("已执行写入，但任务状态与预期不符，请点击「重新检测」或查看任务计划程序。".to_string()),
                                                tone: Tone::Warning,
                                            });
                                        }
                                    }
                                }
                                Err(e) => {
                                    cfg.refresh_startup_tasks();
                                    actions.push(DrawerAction::Toast {
                                        title: "配置计划任务失败".to_string(),
                                        desc: Some(e),
                                        tone: Tone::Danger,
                                    });
                                }
                            }
                        }
                        task_status_badge(ui, &cfg.elevated_autorun_status);
                    });
                if let Some(detail) = cfg.elevated_autorun_status.detail() {
                    let color = match cfg.elevated_autorun_status {
                        autostart::TaskStatus::QueryError(_) => t.danger,
                        _ => t.warning,
                    };
                    ui.text(format!("开机提权任务异常：{detail}"))
                        .text_sm()
                        .text_color(color);
                }

                ui.row()
                    .w_fill()
                    .justify_between()
                    .items_center()
                    .gap(8)
                    .children(|ui| {
                        if ui
                            .switch(
                                &mut cfg.skip_uac,
                                "双击启动跳过 UAC（SkipUAC）",
                            )
                            .disabled(!elevated)
                            .changed()
                        {
                            let want = cfg.skip_uac;
                            match autostart::set_skipuac(want) {
                                Ok(()) => {
                                    cfg.refresh_startup_tasks();
                                    match &cfg.skip_uac_status {
                                        autostart::TaskStatus::QueryError(err) => {
                                            actions.push(DrawerAction::Toast {
                                                title: "SkipUAC 写入完成但复查失败".to_string(),
                                                desc: Some(err.clone()),
                                                tone: Tone::Warning,
                                            });
                                        }
                                        autostart::TaskStatus::Mismatch(reason) => {
                                            actions.push(DrawerAction::Toast {
                                                title: "SkipUAC 状态复查不一致".to_string(),
                                                desc: Some(reason.clone()),
                                                tone: Tone::Warning,
                                            });
                                        }
                                        _ if cfg.skip_uac == want => {
                                            actions.push(DrawerAction::Toast {
                                                title: if want {
                                                    "已启用跳过 UAC 提示".to_string()
                                                } else {
                                                    "已关闭跳过 UAC 提示".to_string()
                                                },
                                                desc: None,
                                                tone: Tone::Success,
                                            });
                                        }
                                        _ => {
                                            actions.push(DrawerAction::Toast {
                                                title: "SkipUAC 状态复查不一致".to_string(),
                                                desc: Some("已执行写入，但任务状态与预期不符，请点击「重新检测」或查看任务计划程序。".to_string()),
                                                tone: Tone::Warning,
                                            });
                                        }
                                    }
                                }
                                Err(e) => {
                                    cfg.refresh_startup_tasks();
                                    actions.push(DrawerAction::Toast {
                                        title: "配置 SkipUAC 失败".to_string(),
                                        desc: Some(e),
                                        tone: Tone::Danger,
                                    });
                                }
                            }
                        }
                        task_status_badge(ui, &cfg.skip_uac_status);
                    });
                if let Some(detail) = cfg.skip_uac_status.detail() {
                    let color = match cfg.skip_uac_status {
                        autostart::TaskStatus::QueryError(_) => t.danger,
                        _ => t.warning,
                    };
                    ui.text(format!("SkipUAC 任务异常：{detail}"))
                        .text_sm()
                        .text_color(color);
                }

                if !elevated {
                    ui.text("提示：点击顶栏「提权运行」后即可启用管理员开机自启与 SkipUAC。")
                        .text_sm()
                        .text_color(t.warning);
                }

                if ui
                    .switch(&mut cfg.load_on_startup, "普通开机自启（HKCU Run，无提权）")
                    .changed()
                {
                    if autostart::set_autorun(cfg.load_on_startup) {
                        if cfg.load_on_startup && cfg.elevated_autorun && elevated {
                            let _ = autostart::set_elevated_autorun(false);
                            cfg.elevated_autorun = false;
                        }
                    } else {
                        cfg.load_on_startup = autostart::autorun_enabled();
                        actions.push(DrawerAction::Toast {
                            title: "写入自启动失败".to_string(),
                            desc: None,
                            tone: Tone::Danger,
                        });
                    }
                }

                if ui
                    .switch(&mut cfg.start_minimized, "启动时最小化到系统托盘")
                    .changed()
                {
                    config::set_bool("IsStartMinimized", cfg.start_minimized);
                }
                if ui
                    .switch(&mut cfg.confirm_before_clean, "手动清理前弹出确认")
                    .changed()
                {
                    config::set_bool("IsShowReductConfirmation", cfg.confirm_before_clean);
                }
                if ui
                    .switch(&mut cfg.balloon_results, "清理完成后显示系统托盘通知")
                    .changed()
                {
                    config::set_bool("BalloonCleanResults", cfg.balloon_results);
                }
                if ui
                    .switch(&mut cfg.notification_sound, "通知提示音")
                    .changed()
                {
                    config::set_bool("IsNotificationsSound", cfg.notification_sound);
                }
                if ui
                    .switch(&mut cfg.log_clean_results, "记录每次清理结果到日志文件")
                    .changed()
                {
                    config::set_bool("LogCleanResults", cfg.log_clean_results);
                }
            });
        });

    ui.separator();

    // 2) 全局热键（折叠）
    ui.collapsible("全局清理热键").children(|ui| {
        ui.column().w_fill().gap(10).children(|ui| {
            let elevated = sysinfo::is_elevated();
            if ui
                .switch(&mut cfg.hotkey_enable, "启用全局清理快捷键（需管理员）")
                .disabled(!elevated)
                .changed()
            {
                config::set_bool("HotkeyCleanEnable", cfg.hotkey_enable);
                actions.push(DrawerAction::HotkeyChanged);
            }
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                let mut changed = false;
                changed |= ui
                    .checkbox(&mut cfg.hotkey_ctrl, "Ctrl")
                    .disabled(!elevated || !cfg.hotkey_enable)
                    .changed();
                changed |= ui
                    .checkbox(&mut cfg.hotkey_alt, "Alt")
                    .disabled(!elevated || !cfg.hotkey_enable)
                    .changed();
                changed |= ui
                    .checkbox(&mut cfg.hotkey_shift, "Shift")
                    .disabled(!elevated || !cfg.hotkey_enable)
                    .changed();
                const FKEYS: [(u32, &str); 12] = [
                    (0x70, "F1"),
                    (0x71, "F2"),
                    (0x72, "F3"),
                    (0x73, "F4"),
                    (0x74, "F5"),
                    (0x75, "F6"),
                    (0x76, "F7"),
                    (0x77, "F8"),
                    (0x78, "F9"),
                    (0x79, "F10"),
                    (0x7A, "F11"),
                    (0x7B, "F12"),
                ];
                changed |= ui
                    .select(&mut cfg.hotkey_vk, &FKEYS)
                    .small()
                    .w(76)
                    .disabled(!elevated || !cfg.hotkey_enable)
                    .changed();
                if changed {
                    cfg.save_hotkey();
                    actions.push(DrawerAction::HotkeyChanged);
                }
            });
        });
    });

    ui.separator();

    // 3) 托盘图标外观、阈值、动作与 4 色自定义（折叠）
    ui.collapsible("系统托盘图标与交互").children(|ui| {
        ui.column().w_fill().gap(10).children(|ui| {
            let mut style_dirty = false;
            if ui.switch(&mut cfg.tray_transparency, "透明背景").changed() {
                config::set_bool("TrayUseTransparency", cfg.tray_transparency);
                style_dirty = true;
            }
            if ui.switch(&mut cfg.tray_border, "显示图标边框").changed() {
                config::set_bool("TrayShowBorder", cfg.tray_border);
                style_dirty = true;
            }
            if ui.switch(&mut cfg.tray_round_corners, "圆角背景").changed() {
                config::set_bool("TrayRoundCorners", cfg.tray_round_corners);
                style_dirty = true;
            }
            if ui
                .switch(&mut cfg.tray_change_bg, "超阈值时切换背景色（否则换文字色）")
                .changed()
            {
                config::set_bool("TrayChangeBg", cfg.tray_change_bg);
                style_dirty = true;
            }
            if ui.switch(&mut cfg.tray_antialias, "数字抗锯齿渲染").changed() {
                config::set_bool("TrayUseAntialiasing", cfg.tray_antialias);
                style_dirty = true;
            }

            slider_row(
                ui,
                "警告水位阈值",
                format!("{}%", cfg.tray_warn_level),
                |ui| {
                    if ui.slider(&mut cfg.tray_warn_level, 30..=95).step(1).changed() {
                        config::set_u32("TrayLevelWarning", cfg.tray_warn_level);
                        style_dirty = true;
                    }
                },
            );
            slider_row(
                ui,
                "危险水位阈值",
                format!("{}%", cfg.tray_danger_level),
                |ui| {
                    if ui.slider(&mut cfg.tray_danger_level, 50..=99).step(1).changed() {
                        config::set_u32("TrayLevelDanger", cfg.tray_danger_level);
                        style_dirty = true;
                    }
                },
            );

            const TRAY_ACTS: [(u32, &str); 3] = [
                (0, "显示 / 隐藏主窗口"),
                (1, "立即清理内存"),
                (2, "打开任务管理器"),
            ];
            labelled_row(ui, "双击托盘图标", |ui| {
                if ui.select(&mut cfg.tray_action_dc, &TRAY_ACTS).small().w(168).changed() {
                    config::set_u32("TrayActionDc", cfg.tray_action_dc);
                }
            });
            labelled_row(ui, "中键点击托盘", |ui| {
                if ui.select(&mut cfg.tray_action_mc, &TRAY_ACTS).small().w(168).changed() {
                    config::set_u32("TrayActionMc", cfg.tray_action_mc);
                }
            });

            let font_choices: Vec<(String, &str)> = vec![
                ("Lucida Console".to_string(), "Lucida Console"),
                ("Consolas".to_string(), "Consolas"),
                ("Segoe UI".to_string(), "Segoe UI"),
                ("Microsoft YaHei UI".to_string(), "Microsoft YaHei UI"),
            ];
            let mut font_dirty = false;
            labelled_row(ui, "托盘数字字体", |ui| {
                font_dirty |= ui
                    .select(&mut cfg.tray_font_face, &font_choices)
                    .small()
                    .w(168)
                    .changed();
            });
            labelled_row(ui, "托盘字号 (pt)", |ui| {
                font_dirty |= ui
                    .number_input(&mut cfg.tray_font_size, 6..=16)
                    .step(1)
                    .w(104)
                    .small()
                    .changed();
            });
            if font_dirty {
                icon::save_font_spec(&icon::TrayFontSpec {
                    face: cfg.tray_font_face.clone(),
                    size_pt: cfg.tray_font_size,
                    weight: 400,
                });
                style_dirty = true;
            }

            labelled_row(ui, "文字色", |ui| {
                if ui.color_picker(&mut cfg.tray_color_text).changed() {
                    config::set_u32("TrayColorText", cpui_to_colorref(cfg.tray_color_text));
                    style_dirty = true;
                }
            });
            labelled_row(ui, "正常背景色", |ui| {
                if ui.color_picker(&mut cfg.tray_color_bg).changed() {
                    config::set_u32("TrayColorBg", cpui_to_colorref(cfg.tray_color_bg));
                    style_dirty = true;
                }
            });
            labelled_row(ui, "警告色", |ui| {
                if ui.color_picker(&mut cfg.tray_color_warning).changed() {
                    config::set_u32("TrayColorWarning", cpui_to_colorref(cfg.tray_color_warning));
                    style_dirty = true;
                }
            });
            labelled_row(ui, "危险色", |ui| {
                if ui.color_picker(&mut cfg.tray_color_danger).changed() {
                    config::set_u32("TrayColorDanger", cpui_to_colorref(cfg.tray_color_danger));
                    style_dirty = true;
                }
            });

            if style_dirty {
                actions.push(DrawerAction::TrayStyleChanged);
            }
        });
    });

    ui.separator();

    // 4) 版本信息与 GitHub 更新检测（折叠）
    ui.collapsible("版本与 GitHub 更新")
        .default_open(true)
        .children(|ui| {
            ui.column().w_fill().gap(8).children(|ui| {
                ui.row()
                    .w_fill()
                    .justify_between()
                    .items_center()
                    .gap(8)
                    .children(|ui| {
                        ui.text(format!("当前版本：MemTide v{}", policy::VERSION))
                            .text_sm()
                            .font_medium();
                        ui.badge(&cfg.current_exe_name).tone(Tone::Neutral);
                    });

                if crate::update::has_versioned_exe_name(&cfg.current_exe_name) {
                    ui.text(format!(
                        "提示：当前程序名（{}）带版本号，建议重命名为 {} 后再开启提权自启与 DNS 守护，避免下次更新因文件名变更导致计划任务失效。",
                        cfg.current_exe_name,
                        crate::update::CANONICAL_EXE_NAME
                    ))
                    .text_sm()
                    .text_color(t.warning);
                } else {
                    ui.text("主程序名固定为 memtide.exe（版本号内置于程序界面与文件属性），升级直接覆盖替换即可保留自启与守护配置。")
                        .text_sm()
                        .muted();
                }

                if ui
                    .switch(
                        &mut cfg.check_updates_enable,
                        "启用 GitHub 版本更新检测（打开主窗每 24 小时检查一次）",
                    )
                    .changed()
                {
                    config::set_bool("CheckUpdatesEnable", cfg.check_updates_enable);
                }

                labelled_row(ui, "新版本更新方式", |ui| {
                    let prev_mode = cfg.update_mode;
                    let changed = ui
                        .segmented(&mut cfg.update_mode)
                        .small()
                        .aria_label("新版本更新方式")
                        .children(|g| {
                            g.item(crate::update::UpdateMode::Manual, "手动选择");
                            g.item(crate::update::UpdateMode::Auto, "自动更新");
                        });
                    if changed && cfg.update_mode != prev_mode {
                        config::set_string("UpdateMode", cfg.update_mode.as_config());
                        // 若已检出未忽略的新版本且刚切换为自动更新，立即开始下载校验替换
                        if cfg.update_mode == crate::update::UpdateMode::Auto
                            && cfg.check_updates_enable
                            && let Some(info) = cfg
                                .update_state
                                .visible_update(&cfg.ignored_update_version)
                                .cloned()
                            && info.exe_download_url.is_some()
                        {
                            actions.push(DrawerAction::InstallUpdateNow(Box::new(info)));
                        }
                    }
                });

                let mode_desc = if !cfg.check_updates_enable {
                    "已关闭自动检测（零网络请求）；仍可随时点击下方「立即检查更新」手动查询。"
                } else {
                    match cfg.update_mode {
                        crate::update::UpdateMode::Manual => {
                            "检测到新版本后仅展示提示，由你点击「一键下载并替换」或前往发布页下载。"
                        }
                        crate::update::UpdateMode::Auto => {
                            "检测到新版本后自动后台下载、强制校验 SHA-256、原地原子替换 memtide.exe 并无缝重启。"
                        }
                    }
                };
                ui.text(mode_desc).text_sm().muted();

                match cfg.update_state.clone() {
                    crate::update::UpdateCheckState::Idle => {
                        ui.text(format!("仓库：{}", crate::update::GITHUB_REPO))
                            .text_sm()
                            .mono()
                            .muted();
                    }
                    crate::update::UpdateCheckState::Checking => {
                        ui.text("正在连接 GitHub 检测最新版本…")
                            .text_sm()
                            .text_color(t.accent);
                    }
                    crate::update::UpdateCheckState::Downloading {
                        info,
                        downloaded_bytes,
                        total_bytes,
                    } => {
                        let detail = match total_bytes {
                            Some(tot) if tot > 0 => format!(
                                "正在下载 v{}（{} / {}）…",
                                info.version,
                                format_bytes(downloaded_bytes),
                                format_bytes(tot)
                            ),
                            _ => format!(
                                "正在下载 v{}（{}）…",
                                info.version,
                                format_bytes(downloaded_bytes)
                            ),
                        };
                        ui.text(detail).text_sm().text_color(t.accent);
                    }
                    crate::update::UpdateCheckState::Verifying { info } => {
                        ui.text(format!("正在校验 v{} 的 SHA-256 完整性…", info.version))
                            .text_sm()
                            .text_color(t.accent);
                    }
                    crate::update::UpdateCheckState::Applying { info } => {
                        ui.text(format!("正在原子替换至 v{} 并准备重启…", info.version))
                            .text_sm()
                            .text_color(t.success);
                    }
                    crate::update::UpdateCheckState::UpToDate { latest_version, .. } => {
                        ui.text(format!("已是最新版本（GitHub 最新 v{latest_version}）"))
                            .text_sm()
                            .text_color(t.success);
                    }
                    crate::update::UpdateCheckState::UpdateAvailable { info, .. } => {
                        let ignored = cfg
                            .update_state
                            .visible_update(&cfg.ignored_update_version)
                            .is_none();
                        ui.row()
                            .w_fill()
                            .justify_between()
                            .items_center()
                            .gap(8)
                            .children(|ui| {
                                ui.text(if ignored {
                                    format!("存在新版本 v{}（已忽略提醒）", info.version)
                                } else {
                                    format!("发现新版本 v{}（可在上方卡片一键替换）", info.version)
                                })
                                .text_sm()
                                .text_color(t.accent);
                                if ignored && ui.button("恢复提醒").ghost().small().clicked() {
                                    cfg.ignored_update_version.clear();
                                    config::set_string("IgnoredUpdateVersion", "");
                                }
                            });
                    }
                    crate::update::UpdateCheckState::Failed {
                        error,
                        last_release,
                        ..
                    } => {
                        ui.text(format!("更新提示：{error}"))
                            .text_sm()
                            .text_color(t.warning);
                        if let Some(info) = last_release
                            && info.exe_download_url.is_some()
                            && ui.button(format!("重试下载替换 v{}", info.version)).outline().small().clicked()
                        {
                            actions.push(DrawerAction::InstallUpdateNow(Box::new(info)));
                        }
                    }
                }

                ui.row().w_fill().gap(8).children(|ui| {
                    let busy = cfg.update_state.is_busy();
                    if ui
                        .button(if cfg.update_state.is_updating() {
                            "更新中…"
                        } else if cfg.update_state.is_checking() {
                            "检测中…"
                        } else {
                            "立即检查更新"
                        })
                        .icon(IconName::Refresh)
                        .outline()
                        .small()
                        .loading(busy)
                        .disabled(busy)
                        .w_fill()
                        .clicked()
                    {
                        actions.push(DrawerAction::CheckUpdatesNow);
                    }
                    if ui
                        .button("GitHub 发布页")
                        .outline()
                        .small()
                        .w_fill()
                        .clicked()
                    {
                        actions.push(DrawerAction::OpenReleaseUrl(
                            crate::update::RELEASES_PAGE_URL.to_string(),
                        ));
                    }
                });
            });
        });

    ui.separator();

    // 5) 快捷直达：配置目录与日志
    ui.row().w_fill().gap(8).children(|ui| {
        if ui
            .button("打开配置目录")
            .icon(IconName::FolderOpen)
            .outline()
            .small()
            .w_fill()
            .clicked()
            && let Err(e) = main_window::open_config_dir()
        {
            actions.push(DrawerAction::Toast {
                title: "打开失败".to_string(),
                desc: Some(e),
                tone: Tone::Danger,
            });
        }
        if ui
            .button("查看清理日志")
            .icon(IconName::FileText)
            .outline()
            .small()
            .w_fill()
            .clicked()
            && let Err(e) = main_window::open_log_file()
        {
            actions.push(DrawerAction::Toast {
                title: "提示".to_string(),
                desc: Some(e),
                tone: Tone::Neutral,
            });
        }
    });
}

// ── 通用排版小助手 ────────────────────────────────────────────────────────

fn labelled_row(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row()
        .w_fill()
        .gap(10)
        .items_center()
        .justify_between()
        .children(|ui| {
            ui.text(label).text_sm().muted();
            control(ui);
        });
}

fn slider_row(ui: &mut Ui<'_>, label: &str, value_text: String, slider: impl FnOnce(&mut Ui<'_>)) {
    ui.column().w_fill().gap(6).children(|ui| {
        ui.row().w_fill().justify_between().items_center().children(|ui| {
            ui.text(label).text_sm().muted();
            ui.text(value_text).text_sm().mono().font_medium();
        });
        slider(ui);
    });
}

fn stat_chip(ui: &mut Ui<'_>, label: &str, value: &str, color: Color) {
    ui.column().gap(2).children(|ui| {
        ui.text(label).text_sm().muted();
        ui.text(value).font_semibold().mono().text_color(color);
    });
}

fn task_status_badge(ui: &mut Ui<'_>, status: &autostart::TaskStatus) {
    let tone = match status {
        autostart::TaskStatus::Enabled => Tone::Success,
        autostart::TaskStatus::Disabled => Tone::Neutral,
        autostart::TaskStatus::Mismatch(_) => Tone::Warning,
        autostart::TaskStatus::QueryError(_) => Tone::Danger,
    };
    ui.badge(status.badge_label()).tone(tone);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::CleanProfile;
    use cpui::{App, Context, Key, Offscreen};

    fn customized_store(active: ProfileId) -> ProfileStore {
        let mut store = ProfileStore::default();
        store.active = active;
        for id in ProfileId::ALL {
            let p = store.get_mut(id).unwrap();
            p.kernel_mask = 0;
            p.idle_trim_enable = false;
            p.trim_allow_private = true;
            p.cooperative_release_enable = false;
            p.cooperative_unload_models = true;
            p.allow_ai_weight_trim = true;
            p.ai_protect_enable = false;
            p.ai_busy_blocks_auto = true;
            p.respect_bounce_cooldown = false;
            p.auto_threshold_enable = true;
            p.auto_threshold_percent = 97;
            p.auto_interval_enable = true;
            p.auto_interval_minutes = 7;
        }
        store
    }

    fn temp_bucket(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "memtide_preset_reset_{}_{}_{}",
            tag,
            std::process::id(),
            crate::proc_util::unix_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    impl UiSettings {
        fn sandbox_for_tests(store: ProfileStore) -> Self {
            let guard = super::super::guard_drawer::GuardUiState {
                popup_cfg: Default::default(),
                hosts_cfg: Default::default(),
                hosts_busy: false,
                picker_countdown: None,
                dns_port_text: "53".to_string(),
                http_proxy_port_text: "15380".to_string(),
                new_popup_name: String::new(),
                new_popup_exe: String::new(),
                new_popup_class: String::new(),
                new_popup_title: String::new(),
                new_popup_corner_only: true,
                new_popup_action: Default::default(),
                import_popup_path: String::new(),
                new_source_name: String::new(),
                new_source_location: String::new(),
                new_domain_rule: String::new(),
            };
            Self {
                store,
                profile_save_error: None,
                profile_load_warning: None,
                pending_freeze_bit: None,
                pending_reset_profile: None,
                test_profile_save_path: None,
                shared_ratio_threshold: policy::DEFAULT_SHARED_RATIO_THRESHOLD,
                max_safe_private_ws_mb: policy::DEFAULT_MAX_SAFE_PRIVATE_WS_MB,
                idle_seconds: policy::DEFAULT_IDLE_SECONDS,
                cpu_busy_percent: policy::DEFAULT_CPU_BUSY_PERCENT,
                min_trim_ws_mb: policy::DEFAULT_MIN_TRIM_WORKING_SET_MB,
                comfy_ui_url: policy::DEFAULT_COMFY_UI_URL.to_string(),
                energy_enable: false,
                energy_plugged_in: false,
                energy_paused: false,
                guard,
                agent_enable: false,
                agent_port_text: AGENT_PORT_DEFAULT.to_string(),
                agent_port_invalid: false,
                agent_allow_deep: false,
                agent_cooldown_sec: 10,
                appearance: UiAppearance::Dark,
                always_on_top: false,
                load_on_startup: false,
                elevated_autorun: false,
                elevated_autorun_status: autostart::TaskStatus::Disabled,
                skip_uac: false,
                skip_uac_status: autostart::TaskStatus::Disabled,
                legacy_startup: autostart::LegacyStartupReport::default(),
                start_minimized: false,
                confirm_before_clean: true,
                balloon_results: true,
                notification_sound: true,
                log_clean_results: false,
                language: "zh-CN".to_string(),
                check_updates_enable: false,
                update_mode: crate::update::UpdateMode::Manual,
                ignored_update_version: String::new(),
                update_state: crate::update::UpdateCheckState::Idle,
                current_exe_name: "memtide.exe".to_string(),
                hotkey_enable: false,
                hotkey_ctrl: false,
                hotkey_alt: false,
                hotkey_shift: false,
                hotkey_vk: 0x70,
                tray_transparency: false,
                tray_border: false,
                tray_round_corners: true,
                tray_change_bg: true,
                tray_antialias: true,
                tray_warn_level: 80,
                tray_danger_level: 90,
                tray_action_dc: 0,
                tray_action_mc: 1,
                tray_font_face: "Segoe UI".to_string(),
                tray_font_size: 10,
                tray_color_text: colorref_to_cpui(TRAY_COLOR_TEXT),
                tray_color_bg: colorref_to_cpui(TRAY_COLOR_BG),
                tray_color_warning: colorref_to_cpui(TRAY_COLOR_WARNING),
                tray_color_danger: colorref_to_cpui(TRAY_COLOR_DANGER),
            }
        }
    }

    struct ResetHarness {
        cfg: UiSettings,
        snap: StatusSnapshot,
        active_tab: DrawerKind,
        actions: Vec<DrawerAction>,
        open_once: bool,
        force_close_hub: bool,
        force_open_hub: bool,
        reset_dialog_open: bool,
    }

    impl ResetHarness {
        fn new(cfg: UiSettings) -> Self {
            Self {
                cfg,
                snap: StatusSnapshot::default(),
                active_tab: DrawerKind::Rules,
                actions: Vec::new(),
                open_once: true,
                force_close_hub: false,
                force_open_hub: false,
                reset_dialog_open: false,
            }
        }
    }

    impl App for ResetHarness {
        fn ui(&mut self, ui: &mut Ui<'_>) {
            if self.open_once {
                self.open_once = false;
                ui.open_dialog(HUB_SHEET_KEY);
            }
            if self.force_close_hub {
                self.force_close_hub = false;
                ui.close_dialog(HUB_SHEET_KEY);
            }
            if self.force_open_hub {
                self.force_open_hub = false;
                ui.open_dialog(HUB_SHEET_KEY);
            }
            render_control_hub_sheet(
                ui,
                &mut self.active_tab,
                &mut self.cfg,
                &self.snap,
                &mut self.actions,
            );
            self.reset_dialog_open = ui.is_dialog_open(RESET_CONFIRM_KEY);
        }
    }

    fn write_bmp(path: &std::path::Path, w: u32, h: u32, pixels: &[u32]) {
        let row_bytes = w * 4;
        let img_bytes = row_bytes * h;
        let file_size = 54 + img_bytes;
        let mut buf = Vec::with_capacity(file_size as usize);
        buf.extend_from_slice(b"BM");
        buf.extend_from_slice(&file_size.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&54u32.to_le_bytes());
        buf.extend_from_slice(&40u32.to_le_bytes());
        buf.extend_from_slice(&(w as i32).to_le_bytes());
        // 负高度 = top-down DIB，直接按行写入 0xAARRGGBB（小端即 B,G,R,A）
        buf.extend_from_slice(&(-(h as i32)).to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&32u16.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&img_bytes.to_le_bytes());
        buf.extend_from_slice(&2835i32.to_le_bytes());
        buf.extend_from_slice(&2835i32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        for &px in pixels {
            buf.extend_from_slice(&px.to_le_bytes());
        }
        std::fs::write(path, buf).unwrap();
    }

    fn dump_preset_shot(target: &Offscreen, name: &str) {
        if let Some(dir) = std::env::var_os("MEMTIDE_DUMP_SHOTS") {
            let s = target.snapshot();
            write_bmp(&std::path::PathBuf::from(dir).join(name), s.width, s.height, &s.pixels);
        }
    }

    #[test]
    fn preset_reset_confirm_commits_only_active_target_and_is_repeatable() {
        let dir = temp_bucket("commit");
        let path = dir.join("profiles.json");
        let mut cfg = UiSettings::sandbox_for_tests(customized_store(ProfileId::AiWork));
        let original = cfg.store.clone();
        let mut actions = Vec::new();

        assert!(cfg.confirm_profile_reset_to_path(ProfileId::AiWork, &path, &mut actions));
        assert_eq!(cfg.store.get(ProfileId::AiWork), &CleanProfile::default_for(ProfileId::AiWork));
        assert_eq!(cfg.store.active, ProfileId::AiWork, "恢复默认不得改变活跃选择");
        for other in ProfileId::ALL.into_iter().filter(|id| *id != ProfileId::AiWork) {
            assert_eq!(cfg.store.get(other), original.get(other), "不得改动其他预设 {other:?}");
        }
        let disk = profiles::load_store_from_path(&path, None);
        assert!(disk.warning.is_none());
        assert_eq!(disk.store, cfg.store, "落盘内容必须与内存一致");
        assert!(cfg.profile_save_error.is_none());
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            DrawerAction::Toast { title, desc, tone } => {
                assert!(title.contains("AI 工作"), "title={title}");
                assert!(desc.is_none());
                assert!(matches!(tone, Tone::Neutral));
            }
            _ => panic!("expected success toast"),
        }

        // 重复恢复：再次确认仍成功、结果幂等、落盘仍一致。
        let after_first = cfg.store.clone();
        actions.clear();
        assert!(cfg.confirm_profile_reset_to_path(ProfileId::AiWork, &path, &mut actions));
        assert_eq!(cfg.store, after_first);
        assert_eq!(profiles::load_store_from_path(&path, None).store, cfg.store);
        assert!(cfg.profile_save_error.is_none());
        assert_eq!(actions.len(), 1);

        // 目标已不是当前编辑场景：过期确认必须无效，不写盘、不发提示。
        let snapshot = cfg.store.clone();
        let bytes_before = std::fs::read(&path).unwrap();
        actions.clear();
        assert!(!cfg.confirm_profile_reset_to_path(ProfileId::Gaming, &path, &mut actions));
        assert_eq!(cfg.store, snapshot);
        assert_eq!(std::fs::read(&path).unwrap(), bytes_before);
        assert!(actions.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn preset_reset_rolls_back_and_reports_when_atomic_save_fails_then_retry_succeeds() {
        let dir = temp_bucket("rollback");
        let blocked = dir.join("profiles.json");
        // 目标位置被目录占用 → 原子 rename 必然失败（不依赖权限，也不触碰真实配置目录）。
        std::fs::create_dir_all(&blocked).unwrap();
        let mut cfg = UiSettings::sandbox_for_tests(customized_store(ProfileId::Extreme));
        let before = cfg.store.clone();
        let mut actions = Vec::new();

        assert!(!cfg.confirm_profile_reset_to_path(ProfileId::Extreme, &blocked, &mut actions));
        assert_eq!(cfg.store, before, "落盘失败必须把目标预设完整回滚，内存与磁盘保持一致");
        assert_eq!(cfg.store.active, ProfileId::Extreme);
        let err = cfg.profile_save_error.clone().expect("必须暴露落盘错误");
        assert!(err.contains("失败") || err.contains("原子替换"), "err={err}");
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            DrawerAction::Toast { title, desc, tone } => {
                assert!(title.contains("失败"), "title={title}");
                let d = desc.as_deref().unwrap_or_default();
                assert!(d.contains("极限回收") && d.contains("保持原设置"), "desc={d}");
                assert!(matches!(tone, Tone::Danger));
            }
            _ => panic!("expected danger toast"),
        }
        let leftover_tmp = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftover_tmp, 0, "失败后不得遗留 .tmp");
        assert!(blocked.is_dir(), "阻塞目录不得被改写为文件");

        // 解除阻塞后重试：同一目标恢复成功、错误清除、落盘与内存一致。
        std::fs::remove_dir_all(&blocked).unwrap();
        actions.clear();
        assert!(cfg.confirm_profile_reset_to_path(ProfileId::Extreme, &blocked, &mut actions));
        assert!(cfg.profile_save_error.is_none());
        assert_eq!(cfg.store.get(ProfileId::Extreme), &CleanProfile::default_for(ProfileId::Extreme));
        assert_eq!(cfg.store.active, ProfileId::Extreme);
        for other in ProfileId::ALL.into_iter().filter(|id| *id != ProfileId::Extreme) {
            assert_eq!(cfg.store.get(other), before.get(other));
        }
        assert_eq!(profiles::load_store_from_path(&blocked, None).store, cfg.store);

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn reset_ctx_and_target() -> (Context, Offscreen) {
        let mut fonts = cpui::FontSet::default();
        fonts.ui = vec![
            cpui::FontSpec::Name("Segoe UI".into()),
            cpui::FontSpec::Name("Microsoft YaHei UI".into()),
        ];
        fonts.mono = vec![
            cpui::FontSpec::Name("Cascadia Mono".into()),
            cpui::FontSpec::Name("Consolas".into()),
        ];
        let target = Offscreen::with_fonts(548.0, 558.0, 1.0, &fonts).expect("offscreen");
        let dark = cpui::Theme { motion: 0.0, ..crate::ui::theme::dark_theme() };
        let mut ctx = Context::new(dark);
        ctx.set_themes(crate::ui::theme::light_theme(), crate::ui::theme::dark_theme());
        ctx.set_appearance(cpui::Appearance::Dark);
        ctx.set_locale(cpui::Locale::zh_cn());
        (ctx, target)
    }

    fn settle(ctx: &mut Context, target: &mut Offscreen, h: &mut ResetHarness, frames: usize) {
        for _ in 0..frames {
            ctx.frame(target, h);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    fn click_at(ctx: &mut Context, target: &mut Offscreen, h: &mut ResetHarness, x: f32, y: f32) {
        ctx.input.pointer = Some((x, y));
        ctx.input.down = true;
        ctx.input.pressed = true;
        ctx.frame(target, h);
        ctx.input.pressed = false;
        ctx.input.down = false;
        ctx.input.released = true;
        ctx.frame(target, h);
        ctx.input.released = false;
    }

    fn press_key(ctx: &mut Context, target: &mut Offscreen, h: &mut ResetHarness, key: Key) {
        ctx.input.push_key(key);
        ctx.frame(target, h);
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    #[test]
    fn preset_reset_all_four_builtin_profiles_restore_their_own_defaults() {
        let dir = temp_bucket("all_profiles");
        let path = dir.join("profiles.json");
        for target in ProfileId::ALL {
            let mut cfg = UiSettings::sandbox_for_tests(customized_store(target));
            let before = cfg.store.clone();
            let mut actions = Vec::new();
            assert!(
                cfg.confirm_profile_reset_to_path(target, &path, &mut actions),
                "恢复 {target:?} 应成功"
            );
            assert_eq!(cfg.store.active, target, "恢复不得改变活跃选择");
            assert_eq!(
                cfg.store.get(target),
                &CleanProfile::default_for(target),
                "目标必须命中自身内置默认"
            );
            assert_eq!(cfg.store.get(target).id, target);
            for other in ProfileId::ALL.into_iter().filter(|id| *id != target) {
                assert_eq!(
                    cfg.store.get(other),
                    before.get(other),
                    "恢复 {target:?} 不得串改 {other:?}"
                );
            }
            let disk = profiles::load_store_from_path(&path, None);
            assert!(disk.warning.is_none());
            assert_eq!(disk.store, cfg.store, "恢复 {target:?} 后落盘必须与内存一致");
            assert!(cfg.profile_save_error.is_none());
            assert!(matches!(
                &actions[0],
                DrawerAction::Toast { title, tone: Tone::Neutral, .. } if title.contains(target.label())
            ));
            let title = reset_confirm_title(target);
            assert!(title.contains(target.label()), "确认框标题必须明确显示目标场景：{title}");
            let desc = reset_confirm_description(target);
            assert!(
                desc.contains(target.label()) && desc.contains("仅将当前正在编辑"),
                "确认框说明必须限定只还原目标场景：{desc}"
            );
            // 防止“所有场景都恢复成同一份默认”蒙混过关；极限回收额外核对其保护性默认。
            if target != ProfileId::Daily {
                assert_ne!(
                    CleanProfile::default_for(target),
                    CleanProfile::default_for(ProfileId::Daily)
                );
            }
            if target == ProfileId::Extreme {
                let d = cfg.store.get(target);
                assert!(d.trim_allow_private && d.ai_protect_enable && !d.allow_ai_weight_trim);
                assert_ne!(d.kernel_mask & clean::REDUCT_MODIFIEDLIST, 0);
                assert_eq!(d.kernel_mask & clean::REDUCT_WORKINGSET, 0);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn preset_reset_offscreen_requires_confirmation_and_never_writes_on_cancel_switch_or_close() {
        let dir = temp_bucket("ui");
        let path = dir.join("profiles.json");
        let mut cfg = UiSettings::sandbox_for_tests(customized_store(ProfileId::AiWork));
        // 单测唯一落盘出口：只允许写临时桶，绝不触碰真实 profiles.json。
        cfg.test_profile_save_path = Some(path.clone());
        let original = cfg.store.clone();
        let mut h = ResetHarness::new(cfg);
        let (mut ctx, mut target) = reset_ctx_and_target();

        settle(&mut ctx, &mut target, &mut h, 45);
        dump_preset_shot(&target, "01_rules_before_click.bmp");
        assert!(!h.reset_dialog_open);
        assert_eq!(h.cfg.store, original);

        // 1) 首次点击「恢复默认设置」只打开二次确认，不提前恢复、不落盘、不提示。
        click_at(&mut ctx, &mut target, &mut h, 465.0, 185.0);
        settle(&mut ctx, &mut target, &mut h, 25);
        assert_eq!(h.cfg.pending_reset_profile, Some(ProfileId::AiWork));
        assert!(h.reset_dialog_open, "点击后必须显示二次确认框");
        assert_eq!(h.cfg.store, original, "确认前绝不能提前恢复");
        assert!(h.actions.is_empty());
        assert!(!path.exists(), "确认前不得落盘");
        dump_preset_shot(&target, "02_reset_confirm_dialog.bmp");

        // 2) Esc 取消：关闭确认框、清空意图，不恢复、不落盘、无提示。
        press_key(&mut ctx, &mut target, &mut h, Key::Escape);
        settle(&mut ctx, &mut target, &mut h, 10);
        assert!(!h.reset_dialog_open, "Esc 应关闭确认框");
        assert!(h.cfg.pending_reset_profile.is_none());
        assert_eq!(h.cfg.store, original);
        assert!(h.actions.is_empty());
        assert!(!path.exists());
        dump_preset_shot(&target, "03_after_cancel.bmp");

        // 2b) 重新打开后点击可见的「取消」按钮：同样关闭、不恢复、不落盘、无提示。
        click_at(&mut ctx, &mut target, &mut h, 465.0, 185.0);
        settle(&mut ctx, &mut target, &mut h, 20);
        assert!(h.reset_dialog_open);
        click_at(&mut ctx, &mut target, &mut h, 316.0, 330.0);
        settle(&mut ctx, &mut target, &mut h, 10);
        assert!(!h.reset_dialog_open, "点击「取消」应关闭确认框");
        assert!(h.cfg.pending_reset_profile.is_none());
        assert_eq!(h.cfg.store, original);
        assert!(h.actions.is_empty());
        assert!(!path.exists());

        // 3) 确认期间场景被切走（例如托盘/外部切换）：过期确认作废并关闭，不串档恢复。
        click_at(&mut ctx, &mut target, &mut h, 465.0, 185.0);
        settle(&mut ctx, &mut target, &mut h, 20);
        assert!(h.reset_dialog_open);
        h.cfg.store.active = ProfileId::Gaming;
        settle(&mut ctx, &mut target, &mut h, 5);
        assert!(!h.reset_dialog_open, "目标已非当前编辑场景时确认框必须关闭");
        assert!(h.cfg.pending_reset_profile.is_none());
        assert_eq!(h.cfg.store.active, ProfileId::Gaming);
        assert_eq!(h.cfg.store.get(ProfileId::AiWork), original.get(ProfileId::AiWork));
        assert_eq!(h.cfg.store.get(ProfileId::Gaming), original.get(ProfileId::Gaming));
        assert!(h.actions.is_empty());
        assert!(!path.exists());
        dump_preset_shot(&target, "04_after_scene_switch.bmp");
        h.cfg.store.active = ProfileId::AiWork; // 仅恢复测试夹具的内存活跃场景，不写盘

        // 4) 确认期间切换到其他分类：同样作废确认，不恢复。
        click_at(&mut ctx, &mut target, &mut h, 465.0, 185.0);
        settle(&mut ctx, &mut target, &mut h, 20);
        assert!(h.reset_dialog_open);
        h.active_tab = DrawerKind::Energy;
        settle(&mut ctx, &mut target, &mut h, 5);
        assert!(!h.reset_dialog_open);
        assert!(h.cfg.pending_reset_profile.is_none());
        assert_eq!(h.cfg.store, original);
        assert!(h.actions.is_empty());
        assert!(!path.exists());
        h.active_tab = DrawerKind::Rules;
        settle(&mut ctx, &mut target, &mut h, 5);

        // 5) 确认期间关闭抽屉：作废并关闭确认框；重新打开抽屉绝不闪现旧确认框。
        click_at(&mut ctx, &mut target, &mut h, 465.0, 185.0);
        settle(&mut ctx, &mut target, &mut h, 20);
        assert!(h.reset_dialog_open);
        h.force_close_hub = true;
        settle(&mut ctx, &mut target, &mut h, 3);
        assert!(!h.reset_dialog_open, "关闭抽屉后旧确认框不得残留");
        assert!(h.cfg.pending_reset_profile.is_none());
        assert_eq!(h.cfg.store, original);
        assert!(h.actions.is_empty());
        assert!(!path.exists());
        h.force_open_hub = true;
        settle(&mut ctx, &mut target, &mut h, 50);
        assert!(!h.reset_dialog_open, "重新打开抽屉不得自动弹出旧确认框");
        assert_eq!(h.cfg.store, original);
        assert!(!path.exists());
        dump_preset_shot(&target, "05_after_close_and_reopen.bmp");

        // 6) 真正确认：Tab 从默认聚焦的「取消」切到「恢复默认设置」，Enter 触发。
        click_at(&mut ctx, &mut target, &mut h, 465.0, 185.0);
        settle(&mut ctx, &mut target, &mut h, 20);
        assert!(h.reset_dialog_open);
        press_key(&mut ctx, &mut target, &mut h, Key::Tab);
        press_key(&mut ctx, &mut target, &mut h, Key::Enter);
        settle(&mut ctx, &mut target, &mut h, 25);
        assert!(!h.reset_dialog_open, "确认后对话框应关闭");
        assert!(h.cfg.pending_reset_profile.is_none());
        assert_eq!(
            h.cfg.store.get(ProfileId::AiWork),
            &CleanProfile::default_for(ProfileId::AiWork),
            "确认后应恢复当前编辑场景的内置默认"
        );
        assert_eq!(h.cfg.store.active, ProfileId::AiWork);
        for other in ProfileId::ALL.into_iter().filter(|id| *id != ProfileId::AiWork) {
            assert_eq!(h.cfg.store.get(other), original.get(other), "确认恢复不得改动其他预设");
        }
        assert!(h.cfg.profile_save_error.is_none());
        let disk = profiles::load_store_from_path(&path, None);
        assert!(disk.warning.is_none());
        assert_eq!(disk.store, h.cfg.store, "确认恢复后落盘必须与内存一致");
        assert_eq!(h.actions.len(), 1);
        assert!(matches!(
            &h.actions[0],
            DrawerAction::Toast { title, tone: Tone::Neutral, .. } if title.contains("AI 工作")
        ));
        dump_preset_shot(&target, "06_after_confirm.bmp");

        // 7) 重复恢复（同一 UI 路径，改用鼠标点击红色「恢复默认设置」确认按钮）：
        //    仍成功、结果幂等、落盘一致并再次提示。
        let after_first = h.cfg.store.clone();
        h.actions.clear();
        click_at(&mut ctx, &mut target, &mut h, 465.0, 185.0);
        settle(&mut ctx, &mut target, &mut h, 20);
        assert!(h.reset_dialog_open);
        click_at(&mut ctx, &mut target, &mut h, 408.0, 330.0);
        settle(&mut ctx, &mut target, &mut h, 25);
        assert_eq!(h.cfg.store, after_first, "重复恢复必须幂等");
        assert_eq!(profiles::load_store_from_path(&path, None).store, h.cfg.store);
        assert_eq!(h.actions.len(), 1);
        assert!(matches!(&h.actions[0], DrawerAction::Toast { tone: Tone::Neutral, .. }));
        assert!(h.cfg.profile_save_error.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
