//! MemTide 现代化 CPUI 前端（主控台 + 统一右滑抽屉 + 底部 Dry-Run 预览 + 主题化托盘浮窗）。
//!
//! 视觉与交互骨架：
//! 1. 顶部无边框一体化标题栏（Win11 原生圆角与阴影，`.drag_window()` 拖拽，含权限胶囊与主题/置顶/最小化/收至托盘）；
//! 2. 顶部全局场景切换栏（日常 / AI 工作 / 游戏 / 极限回收 独立场景切换器 + 单行策略摘要，一眼定调）；
//! 3. 核心遥测舞台（左：240° 弹簧缓动物理内存圆弧仪表盘；右：60 秒渐变趋势折线 + 页面文件/系统缓存细进度条）；
//! 4. 聚焦操作区（安全护盾 / 诚实五维反馈胶囊条 + 主 CTA「立即清理」+ 只读「预览候选」）；
//! 5. 底部统一抽屉入口栏（把清理策略/8 项系统区域、守护、EcoQoS 节能、Agent/MCP、偏好全部收拢进单一右滑总控抽屉，主页零杂乱）。

use std::collections::{HashMap, VecDeque};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use cpui::raw_window_handle::{HasWindowHandle, RawWindowHandle};
use cpui::{
    App, AppControl, CursorIcon, FontSpec, IconName, Locale, Options, Spring, Style, ToastPosition,
    Tone, Ui, Waker, Window,
};

use crate::config;
use crate::locale;
use crate::policy::{self, CleanOutcome, CleanStatus, PlanSnapshot, PreviewActionCap, StatusSnapshot};
use crate::profiles::{self, CleanProfile, ProfileId};
use crate::sysinfo;

use super::drawers::{
    DrawerAction, HUB_SHEET_KEY, PLAN_DRAWER_KEY, UiSettings, render_control_hub_sheet,
    render_plan_preview_drawer,
};
use super::guard_drawer::{DomainDisplayKind, domain_guard_status};
use super::main_window::{self, DrawerKind, TrayBridge, UiCommand};
use super::theme::{
    UiAppearance, dark_theme, draw_brand_mark, draw_memory_arc_gauge, draw_memory_sparkline,
    draw_slim_meter, draw_status_dot, light_theme, usage_color,
};
use super::tray_menu::{
    TrayAnchor, TrayMenuAction, TrayMenuState, build_tray_menu_options, render_tray_menu,
    tray_menu_window,
};
use super::util::format_bytes;

const CLEAN_CONFIRM_KEY: &str = "manual_clean_confirm";
const SPARKLINE_CAPACITY: usize = 60;

/// 后台异步工作线程发回 UI 的事件（全强类型，零手工 JSON 字段解析）。
enum WorkerEvent {
    Telemetry {
        mem: sysinfo::MemoryInfo,
        snap: StatusSnapshot,
    },
    PlanReady(PlanSnapshot),
    CleanFinished {
        feedback: CleanFeedback,
    },
    GuardPickTick(u8),
    GuardPickDone(Result<crate::guard::popup::WindowSnapshot, String>),
    GuardHostsDone {
        req_id: u64,
        guard_snap: crate::guard::GuardSnapshot,
        patch: GuardDraftPatch,
        clear_source_inputs: bool,
        superseded: bool,
        title: String,
        desc: Option<String>,
        tone: Tone,
    },
    UpdateCheckFinished {
        result: Result<crate::update::UpdateCheckOutcome, String>,
        manual: bool,
    },
    UpdateApplyProgress {
        info: Box<crate::update::ReleaseInfo>,
        progress: crate::update::UpdateApplyProgress,
    },
    UpdateApplyDone {
        info: Box<crate::update::ReleaseInfo>,
        result: Result<std::path::PathBuf, String>,
    },
}

/// 守护后台请求的唯一草稿补丁：只补本请求负责的字段，绝不整份覆盖用户未提交编辑。
#[derive(Debug, Default)]
struct GuardDraftPatch {
    /// 按 id+location 匹配，仅合并来源刷新元数据（计数/时间/阶段错误）。
    merge_source_meta: Vec<crate::guard::hosts::AdRuleSource>,
    /// 新增来源（仅“添加规则库”成功时）追加，不删除草稿里已有来源。
    append_sources: Vec<crate::guard::hosts::AdRuleSource>,
    /// 成功写入的白名单规则，追加到草稿用户规则列表（若尚无）。
    add_user_rule: Option<String>,
    /// 停止/紧急恢复后以磁盘真实意图校准开关，失败时可把误关的开关拨回。
    set_enabled: Option<bool>,
}

/// 守护后台 worker 的最终结果（仅在当前代际完成事件消费时生效）。
struct GuardTaskDone {
    patch: GuardDraftPatch,
    clear_source_inputs: bool,
    superseded: bool,
    title: String,
    desc: Option<String>,
    tone: Tone,
}

impl GuardTaskDone {
    fn ok(title: impl Into<String>, desc: Option<String>, tone: Tone) -> Self {
        Self {
            patch: GuardDraftPatch::default(),
            clear_source_inputs: false,
            superseded: false,
            title: title.into(),
            desc,
            tone,
        }
    }

    /// 被更新请求/配置取代：不是失败，不提示成功或红错、不打草稿补丁。
    fn superseded() -> Self {
        Self {
            patch: GuardDraftPatch::default(),
            clear_source_inputs: false,
            superseded: true,
            title: String::new(),
            desc: None,
            tone: Tone::Neutral,
        }
    }

    /// 失败：若错误是“已被更新的…取代”，按过期请求静默收尾；超时/取消防照常反馈。
    fn failed(title: impl Into<String>, err: String) -> Self {
        if guard_error_was_superseded(&err) {
            Self::superseded()
        } else {
            Self {
                patch: GuardDraftPatch::default(),
                clear_source_inputs: false,
                superseded: false,
                title: title.into(),
                desc: Some(err),
                tone: Tone::Danger,
            }
        }
    }
}

/// 生命周期协调器以这些措辞区分“被更新代际取代”的 Err；不得渲染成红色失败。
fn guard_error_was_superseded(err: &str) -> bool {
    (err.contains("已被更新的") && err.contains("取代"))
        || (err.contains("程序正在退出") && err.contains("取消"))
}

/// 等待确认或执行的统一场景清理载荷（预览与执行共享同一份场景配置与可选动作级冻结上限）。
#[derive(Debug, Clone)]
struct PendingClean {
    profile: CleanProfile,
    reason: &'static str,
    preview_caps: Option<HashMap<(u32, u64), PreviewActionCap>>,
}

fn format_signed_bytes(delta: i64) -> String {
    if delta == 0 {
        "0 B".to_string()
    } else if delta > 0 {
        format!("+{}", format_bytes(delta as u64))
    } else {
        format!("-{}", format_bytes(delta.unsigned_abs()))
    }
}

/// 内核跳过原因类别：正常并发占用/去重与版本门控不告警；协调权限/状态异常及未知新码需提示，但都不计入失败数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KernelSkipClass {
    Normal,
    Coordination,
    Unknown,
}

#[derive(Debug, Clone)]
struct KernelSkipReason {
    class: KernelSkipClass,
    label: String,
}

impl KernelSkipReason {
    fn needs_attention(&self) -> bool {
        self.class != KernelSkipClass::Normal
    }
}

/// 把 `CleanOutcome::kernel_skip_reason` 的固定英文码映射为中文展示，绝不把跳过计入失败。
/// 引擎约定：Some 时必然 kernel_skipped>0；skipped>0 但 None 是版本门控 STATUS_NOT_SUPPORTED。
fn map_kernel_skip_reason(skipped: u32, reason: Option<&str>) -> Option<KernelSkipReason> {
    let raw = reason.map(str::trim).filter(|r| !r.is_empty());
    let (class, label) = match raw {
        Some("busy") => (
            KernelSkipClass::Normal,
            "另一会话正在清理内核，本次跳过".to_string(),
        ),
        Some("recently_cleaned") => (
            KernelSkipClass::Normal,
            "最近已完成内核清理（30 秒内），本次去重跳过".to_string(),
        ),
        Some("access_denied") => (
            KernelSkipClass::Coordination,
            "协调权限不足，内核清理已跳过".to_string(),
        ),
        Some("gate_unavailable") => (
            KernelSkipClass::Coordination,
            "跨会话协调不可用，内核清理已跳过".to_string(),
        ),
        Some("state_unavailable") => (
            KernelSkipClass::Coordination,
            "跨会话共享状态不可用，内核清理已跳过".to_string(),
        ),
        Some(other) => {
            // 不把未来新增/未知码当成功：去除控制字符后原样标明「未知原因」，仅作提示。
            let cleaned: String = other
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect();
            let cleaned = cleaned.trim();
            if cleaned.is_empty() {
                (KernelSkipClass::Unknown, "未知原因，内核清理已跳过".to_string())
            } else {
                (
                    KernelSkipClass::Unknown,
                    format!("未知原因（{cleaned}），内核清理已跳过"),
                )
            }
        }
        None if skipped > 0 => (
            KernelSkipClass::Normal,
            "系统版本不支持部分内核操作，已跳过".to_string(),
        ),
        None => return None,
    };
    Some(KernelSkipReason { class, label })
}

/// 原位清理反馈：摘要、各项独立计数、内核跳过原因与可展开的逐项诊断行（引擎脱敏后传入，UI 不重分类）。
#[derive(Debug, Clone)]
struct CleanFeedback {
    headline: String,
    detail: Option<String>,
    tone: Tone,
    trims_ok: u32,
    trims_skipped: u32,
    trims_failed: u32,
    kernel_skip_reason: Option<KernelSkipReason>,
    trim_details: Vec<String>,
    expanded: bool,
}

impl CleanFeedback {
    fn plain(headline: String, detail: Option<String>, tone: Tone) -> Self {
        Self {
            headline,
            detail,
            tone,
            trims_ok: 0,
            trims_skipped: 0,
            trims_failed: 0,
            kernel_skip_reason: None,
            trim_details: Vec::new(),
            expanded: false,
        }
    }

    fn trim_attempts(&self) -> u32 {
        self.trims_ok
            .saturating_add(self.trims_skipped)
            .saturating_add(self.trims_failed)
    }
}

/// 将强类型 `CleanOutcome` 转换为诚实的反馈（五维指标 + 修剪成功/策略跳过/真实失败独立计数）。
/// 纯跳过或零实际动作永不显示成释放成功；`ok=true` 也不能掩盖非零失败计数。
fn format_clean_feedback(out: &CleanOutcome) -> CleanFeedback {
    if let Some(ref err) = out.error {
        let msg = match err.as_str() {
            "busy" => "上一次清理尚未结束，请稍候重试。".to_string(),
            "elevation_required" => "需要管理员权限才能执行清理。".to_string(),
            other => format!("清理未执行：{other}"),
        };
        return CleanFeedback::plain(msg, None, Tone::Warning);
    }
    if let Some(ref skip) = out.auto_skipped {
        return CleanFeedback::plain(format!("已按规则跳过：{skip}"), None, Tone::Warning);
    }

    let trim_attempts = out
        .trims_ok
        .saturating_add(out.trims_skipped)
        .saturating_add(out.trims_failed);
    let actual_success = out
        .trims_ok
        .saturating_add(out.coop_ok)
        .saturating_add(out.kernel_ok);
    let total_failures = out
        .trims_failed
        .saturating_add(out.coop_failed)
        .saturating_add(out.kernel_failures);
    let no_op = out.no_op || out.status == CleanStatus::NoOp;
    // 只有「无可清理候选」的零动作空操作才走 NoOp；若已有跳过记录，则必须如实展示为纯跳过。
    if no_op
        && trim_attempts == 0
        && out.kernel_ok == 0
        && out.kernel_skipped == 0
        && out.kernel_failures == 0
        && out.coop_ok == 0
        && out.coop_failed == 0
    {
        return CleanFeedback::plain(
            format!("{}：无可清理项", out.profile_label),
            Some("未勾选内核区域且当前无符合条件的候选进程，未执行任何清理。".to_string()),
            Tone::Neutral,
        );
    }

    let mut fail_parts = Vec::new();
    if out.trims_failed > 0 {
        fail_parts.push(format!("修剪失败 {}", out.trims_failed));
    }
    if out.coop_failed > 0 {
        fail_parts.push(format!("协作失败 {}", out.coop_failed));
    }
    if out.kernel_failures > 0 {
        fail_parts.push(format!("内核失败 {}", out.kernel_failures));
    }
    let fail_suffix = if fail_parts.is_empty() {
        String::new()
    } else {
        format!("（{}）", fail_parts.join(" · "))
    };

    let mut detail_parts = vec![
        format!("系统提交 {}", format_signed_bytes(out.system_commit_delta_bytes)),
        format!(
            "修剪成功 {} · 策略跳过 {} · 失败 {}",
            out.trims_ok, out.trims_skipped, out.trims_failed
        ),
        format!(
            "内核成功 {} · 内核跳过 {} · 内核失败 {}",
            out.kernel_ok, out.kernel_skipped, out.kernel_failures
        ),
    ];
    if out.target_private_commit_delta_bytes != 0 {
        detail_parts.push(format!(
            "进程私有提交 {}",
            format_signed_bytes(out.target_private_commit_delta_bytes)
        ));
    }
    if out.coop_ok + out.coop_failed > 0 {
        detail_parts.push(format!("协作 {}/{}", out.coop_ok, out.coop_ok + out.coop_failed));
    }
    if out.page_fault_delta > 0 {
        detail_parts.push(format!("缺页 +{}", out.page_fault_delta));
    }
    detail_parts.push(format!("{}ms", out.duration_ms));

    let kernel_skip_reason =
        map_kernel_skip_reason(out.kernel_skipped, out.kernel_skip_reason.as_deref());
    let kernel_needs_attention = kernel_skip_reason
        .as_ref()
        .is_some_and(|r| r.needs_attention());
    let has_skip = out.trims_skipped > 0 || out.kernel_skipped > 0;
    let (headline, tone) = if actual_success == 0 && total_failures > 0 {
        // 全部失败：不把 0 B 释放包装成成功标题，只报未成功与真实失败项。
        (
            format!("{}：清理未成功{}", out.profile_label, fail_suffix),
            Tone::Warning,
        )
    } else if actual_success == 0 && total_failures == 0 && has_skip {
        // 纯策略跳过（含内核跳过）：跳过不是失败，也不是清理成功。
        // 正常并发占用/去重/版本门控用中性色；协调受限或未知原因用警示色说明，但绝不写成清理失败。
        let mut parts = Vec::new();
        if out.trims_skipped > 0 {
            parts.push(format!("策略跳过 {} 项修剪", out.trims_skipped));
        }
        if out.kernel_skipped > 0 {
            parts.push(format!("内核清理跳过 {} 项", out.kernel_skipped));
        }
        let tone = if kernel_needs_attention {
            Tone::Warning
        } else {
            Tone::Neutral
        };
        (
            format!("{}：{}（未实际清理）", out.profile_label, parts.join(" · ")),
            tone,
        )
    } else if actual_success == 0 && total_failures == 0 {
        let tone = if kernel_needs_attention
            || !out.ok
            || matches!(out.status, CleanStatus::Partial | CleanStatus::Failed)
        {
            Tone::Warning
        } else {
            Tone::Neutral
        };
        (format!("{}：未执行实际清理", out.profile_label), tone)
    } else {
        let headline = format!(
            "{}：物理释放 {} · 工作集回落 {}{}",
            out.profile_label,
            format_bytes(out.physical_freed_bytes),
            format_bytes(out.ws_reclaimed_bytes),
            fail_suffix,
        );
        // 部分失败（哪怕引擎 ok 标志或状态未同步）或协调受限的内核跳过，都必须降为警示态，不能显示成绿色成功。
        let tone = if !out.ok
            || !fail_parts.is_empty()
            || matches!(out.status, CleanStatus::Partial | CleanStatus::Failed)
            || kernel_needs_attention
        {
            Tone::Warning
        } else {
            Tone::Success
        };
        (headline, tone)
    };

    CleanFeedback {
        headline,
        detail: Some(detail_parts.join(" · ")),
        tone,
        trims_ok: out.trims_ok,
        trims_skipped: out.trims_skipped,
        trims_failed: out.trims_failed,
        kernel_skip_reason,
        trim_details: out.trim_details.clone(),
        expanded: false,
    }
}

/// 在原位反馈条内渲染摘要与点击展开明细：只占文档流高度，不叠加弹层遮挡下方清理操作。
fn render_clean_feedback_banner(ui: &mut Ui<'_>, fb: &mut CleanFeedback) {
    let t = ui.theme();
    let banner_color = match fb.tone {
        Tone::Success => t.success,
        Tone::Warning => t.warning,
        Tone::Danger => t.danger,
        _ => t.accent,
    };
    ui.column()
        .w_fill()
        .px(12)
        .py(6)
        .gap(0)
        .rounded_md()
        .bg(banner_color.alpha(0.10))
        .border(1, banner_color.alpha(0.28))
        .children(|ui| {
            ui.row().gap(6).items_center().w_fill().children(|ui| {
                draw_status_dot(ui, banner_color, false);
                // 摘要与计数必须完整换行显示，失败后缀不得被省略号截掉。
                ui.text(&fb.headline)
                    .text_sm()
                    .font_medium()
                    .text_color(banner_color)
                    .w_fill();
            });
            if let Some(d) = &fb.detail {
                ui.text(d).text_sm().mono().muted().w_fill();
            }
            if let Some(reason) = &fb.kernel_skip_reason {
                let line = format!("内核跳过原因：{}", reason.label);
                if reason.needs_attention() {
                    ui.text(line)
                        .text_sm()
                        .font_medium()
                        .text_color(t.warning)
                        .w_fill();
                } else {
                    ui.text(line).text_sm().muted().w_fill();
                }
            }
            let attempts = fb.trim_attempts();
            if attempts > 0 || !fb.trim_details.is_empty() {
                // 拆开字段借用：cpui 在 .children() 期间仍持有 expanded 的可变借用，
                // 这里只读同一结构体的 trim_details，避免整结构体借用冲突。
                let CleanFeedback { expanded, trim_details, .. } = &mut *fb;
                let detail_count = trim_details.len();
                let title = if *expanded {
                    format!("逐项明细 · {detail_count} 项（点击收起）")
                } else {
                    format!("逐项明细 · {detail_count} 项（点击展开）")
                };
                ui.collapsible(title)
                    .open(expanded)
                    .children(|ui| {
                        if attempts as usize != detail_count {
                            ui.text(format!(
                                "计数合计 {attempts} 项，逐项记录 {detail_count} 条；缺失项无法展示目标或工作集变化。"
                            ))
                            .text_sm()
                            .text_color(t.warning)
                            .w_fill();
                        }
                        if detail_count == 0 {
                            ui.text("逐项明细不可用。").text_sm().muted().w_fill();
                        } else {
                            for (idx, line) in trim_details.iter().enumerate() {
                                ui.text(format!("{}. {}", idx + 1, line))
                                    .text_sm()
                                    .mono()
                                    .muted()
                                    .w_fill();
                            }
                        }
                    });
            }
        });
}

/// 后台遥测休眠闸门：窗口收至托盘后线程阻塞在 Condvar 上（零唤醒、零 CPU），
/// 窗口重新打开时立刻唤醒并刷新首帧状态。
#[derive(Clone)]
struct TelemetryGate {
    inner: Arc<(Mutex<(bool, bool)>, Condvar)>,
}

impl TelemetryGate {
    fn new(visible: bool) -> Self {
        Self {
            inner: Arc::new((Mutex::new((visible, false)), Condvar::new())),
        }
    }

    fn set_visible(&self, visible: bool) {
        let (lock, cv) = &*self.inner;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        if st.0 != visible {
            st.0 = visible;
            if visible {
                cv.notify_all();
            }
        }
    }

    fn is_visible(&self) -> bool {
        let (lock, _) = &*self.inner;
        let st = lock.lock().unwrap_or_else(|e| e.into_inner());
        st.0 && !st.1
    }

    fn stop(&self) {
        let (lock, cv) = &*self.inner;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        st.1 = true;
        cv.notify_all();
    }

    /// 若当前隐藏则一直阻塞直到窗口打开或退出；返回 `false` 表示应终止线程。
    fn wait_until_visible(&self) -> bool {
        let (lock, cv) = &*self.inner;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !st.0 && !st.1 {
            st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        !st.1
    }

    /// 窗口可见期间定时等待 `dur`；期间收到退出信号立即返回 `false`。
    fn sleep_visible(&self, dur: Duration) -> bool {
        let (lock, cv) = &*self.inner;
        let st = lock.lock().unwrap_or_else(|e| e.into_inner());
        if st.1 {
            return false;
        }
        let (st, _) = cv
            .wait_timeout_while(st, dur, |s| s.0 && !s.1)
            .unwrap_or_else(|e| e.into_inner());
        !st.1
    }
}

pub struct MemTideApp {
    /// 双向绑定的配置快照（全部收敛在右滑总控抽屉中编辑）。
    cfg: UiSettings,
    /// 当前物理/页面文件/缓存快照。
    mem: sysinfo::MemoryInfo,
    /// 60 秒物理内存占比历史（折线图）。
    history: VecDeque<f32>,
    /// 后端实时摘要（强类型：AI 保护、回涨冷却、EcoQoS、Agent 监听、规则来源）。
    snap: StatusSnapshot,
    /// 统一右滑总控抽屉当前激活的分类页。
    active_tab: DrawerKind,
    /// 待打开的抽屉（由托盘/菜单触发，在下一帧 `ui()` 打开）。
    pending_open_hub: Option<DrawerKind>,
    /// 待打开底部候选预览抽屉。
    pending_open_plan: bool,
    /// 待弹窗确认的清理动作。
    pending_confirm: Option<PendingClean>,
    /// 清理进行中标志（驱动主按钮加载态）。
    cleaning: bool,
    /// 预览扫描进行中标志。
    planning: bool,
    /// 最近一次强类型 Dry-Run 候选预览结果（点击「按此方案执行」直接复用）。
    plan_preview: Option<PlanSnapshot>,
    /// 主页原位最近清理反馈（摘要 + 独立计数 + 可展开逐项明细 + 生成时刻）。
    last_feedback: Option<(CleanFeedback, Instant)>,

    /// 窗口可见性 & 退出条件变量（隐藏到托盘后 0 唤醒、0 进程采样）。
    telemetry_gate: TelemetryGate,
    /// 异步启动标志（首次 `update` 时拉起托盘宿主与遥测线程）。
    runtime_booted: bool,
    /// 是否已完成首次启动窗口决策。
    initial_window_handled: bool,
    /// 启动时是否隐藏在托盘。
    start_minimized: bool,
    /// 上一次 `update` 时是否存在打开的窗口（用于捕获关闭入托盘瞬间释放内存）。
    window_was_open: bool,
    /// 当前主窗口是否处于打开状态（供托盘浮窗自适应显示「打开主窗口 / 收至托盘」）。
    main_window_open: bool,
    /// 已绑定 `WM_SETICON` 任务栏/Alt+Tab 图标的主窗口 HWND（关闭重建后自动重新绑定）。
    main_icon_applied_hwnd: isize,
    /// 上一次 `update` 时托盘浮窗是否已存在（防止打开首拍误清 `tray_menu` 导致落回左上角）。
    tray_menu_was_open: bool,
    /// 主题化 CPUI 托盘右键浮窗状态。
    tray_menu: Option<TrayMenuState>,
    /// 托盘浮窗内部点击后派发给 `App::update` 的指令队列。
    pending_tray_cmds: Vec<UiCommand>,
    /// 是否尚未刷新计划任务（`-minimized` 启动推迟到首次开窗再查）。
    startup_tasks_loaded: bool,
    /// 本进程周期内是否已尝试过一次自动更新检查（推迟到首次打开主窗触发，最小化驻留零网络请求）。
    auto_update_triggered: bool,
    /// 本进程周期内是否已检查过一次「刚刚完成自动更新」欢迎提示。
    post_update_toast_checked: bool,
    /// 若自更新替换落盘时恰好正在执行内存清理，等清理结束再无缝重启。
    deferred_update_restart: Option<(String, std::path::PathBuf)>,
    /// 是否正在请求完全退出。
    pending_quit: bool,
    /// 待立即应用的主题外观。
    pending_appearance: Option<UiAppearance>,
    /// 待展示的一次性 Toast。
    pending_toasts: Vec<(String, Option<String>, Tone)>,
    /// 桌面窗口图标/控制句柄。
    tray_bridge: Option<TrayBridge>,
    /// 托盘指令接收端。
    cmd_rx: Option<Receiver<UiCommand>>,
    /// 后台工作事件通道。
    worker_tx: Sender<WorkerEvent>,
    worker_rx: Receiver<WorkerEvent>,
    /// 守护后台请求代际号（单调递增）；完成事件必须与之配对，过期事件不得改忙碌态/提示/草稿。
    guard_req_seq: u64,
    guard_req_active: Option<u64>,
    /// CPUI 唤醒器（首次进入 `update` 后缓存）。
    waker: Option<Waker>,
    /// 是否运行在纯离屏测试模式（不启动托盘/后台线程）。
    headless: bool,
}

impl MemTideApp {
    pub fn new(start_minimized: bool, headless: bool) -> Self {
        let query_tasks = !headless && !start_minimized;
        let cfg = UiSettings::load_with_tasks(query_tasks);
        let mem = sysinfo::memory_info();
        let mut history = VecDeque::with_capacity(SPARKLINE_CAPACITY);
        let initial_pct = mem.physical_memory.percent_f as f32;
        for _ in 0..12 {
            history.push_back(initial_pct);
        }
        // `-minimized` 静默启动与离屏测试均不做启动期全机 300+ 进程扫描，将常驻内存压到最低
        let snap = if headless || start_minimized {
            StatusSnapshot {
                elevated: sysinfo::is_elevated(),
                rules_source: "builtin".to_string(),
                energy_status: "stopped".to_string(),
                agent_listening: crate::agent::is_listening_now(),
                token_ready: main_window::token_exists(),
                ..StatusSnapshot::default()
            }
        } else {
            policy::ui_status()
        };
        let (worker_tx, worker_rx) = mpsc::channel();
        Self {
            cfg,
            mem,
            history,
            snap,
            active_tab: DrawerKind::Rules,
            pending_open_hub: None,
            pending_open_plan: false,
            pending_confirm: None,
            cleaning: false,
            planning: false,
            plan_preview: None,
            last_feedback: None,
            telemetry_gate: TelemetryGate::new(!start_minimized),
            runtime_booted: headless,
            initial_window_handled: headless,
            start_minimized,
            window_was_open: false,
            main_window_open: false,
            main_icon_applied_hwnd: 0,
            tray_menu_was_open: false,
            tray_menu: None,
            pending_tray_cmds: Vec::new(),
            startup_tasks_loaded: query_tasks || headless,
            auto_update_triggered: headless,
            post_update_toast_checked: headless,
            deferred_update_restart: None,
            pending_quit: false,
            pending_appearance: None,
            pending_toasts: Vec::new(),
            tray_bridge: None,
            cmd_rx: None,
            worker_tx,
            worker_rx,
            guard_req_seq: 0,
            guard_req_active: None,
            waker: None,
            headless,
        }
    }

    fn main_window_options(&self) -> Options {
        build_window_options(self.cfg.appearance, self.cfg.always_on_top, true)
    }

    fn ensure_main_window_open(&mut self, app: &mut AppControl<'_>) {
        if !self.startup_tasks_loaded {
            self.cfg.refresh_startup_tasks();
            self.startup_tasks_loaded = true;
        }
        if !self.headless && !self.post_update_toast_checked {
            self.post_update_toast_checked = true;
            let just_ver = config::get_string("JustUpdatedToVersion", "");
            if !just_ver.trim().is_empty() {
                config::set_string("JustUpdatedToVersion", "");
                if crate::update::normalize_version(&just_ver)
                    .eq_ignore_ascii_case(policy::VERSION)
                {
                    self.pending_toasts.push((
                        format!("已更新至 MemTide v{}", policy::VERSION),
                        Some(
                            "memtide.exe 已通过 SHA-256 校验并原地替换，开机提权与本地 DNS 守护配置完整保留。"
                                .to_string(),
                        ),
                        Tone::Success,
                    ));
                }
            }
        }
        if !self.headless && !self.auto_update_triggered {
            self.auto_update_triggered = true;
            let last_unix = config::get_i64("LastUpdateCheckUnix", 0);
            let now = crate::proc_util::unix_secs();
            if crate::update::should_auto_check(self.cfg.check_updates_enable, last_unix, now) {
                self.spawn_update_check(false);
            }
        }
        self.telemetry_gate.set_visible(true);
        if app.windows().contains(&Window::MAIN) {
            app.focus_window(Window::MAIN);
        } else {
            self.pending_appearance = Some(self.cfg.appearance);
            app.open_window(Window::MAIN, self.main_window_options());
        }
    }

    /// 窗口关闭入托盘后的后台瘦身：暂停遥测、释放预览清单与闲置进程快照，并向系统归还多余工作集页。
    fn enter_tray_idle(&mut self) {
        self.telemetry_gate.set_visible(false);
        self.plan_preview = None;
        self.pending_confirm = None;
        self.pending_open_hub = None;
        self.pending_open_plan = false;
        self.pending_toasts.clear();
        policy::release_idle_cache();
        main_window::trim_self_working_set();
        // 延迟 350ms 再裁一次：等待 DWM/winit 句柄与托盘首帧资源彻底释放后，将后台工作集压至最低
        if !self.headless {
            let gate = self.telemetry_gate.clone();
            let _ = std::thread::Builder::new()
                .name("ui-idle-trim".to_string())
                .spawn(move || {
                    std::thread::sleep(Duration::from_millis(350));
                    if !gate.is_visible() {
                        policy::release_idle_cache();
                        main_window::trim_self_working_set();
                    }
                });
        }
    }

    fn boot_runtime(&mut self, waker: Waker) {
        if self.runtime_booted {
            return;
        }
        self.runtime_booted = true;
        self.waker = Some(waker.clone());

        let (cmd_tx, cmd_rx) = mpsc::channel();
        self.tray_bridge = Some(TrayBridge::start(cmd_tx, waker.clone()));
        self.cmd_rx = Some(cmd_rx);

        // 后台遥测线程：窗口关闭入托盘时阻塞在 Condvar 上零唤醒；开窗瞬间立刻刷新并每秒跟进。
        let gate = self.telemetry_gate.clone();
        let tx = self.worker_tx.clone();
        let _ = std::thread::Builder::new()
            .name("ui-telemetry".to_string())
            .spawn(move || {
                loop {
                    if !gate.wait_until_visible() {
                        break;
                    }
                    let mem = sysinfo::memory_info();
                    let snap = policy::ui_status();
                    if tx.send(WorkerEvent::Telemetry { mem, snap }).is_err() {
                        break;
                    }
                    waker.wake();
                    if !gate.sleep_visible(Duration::from_secs(1)) {
                        break;
                    }
                }
            });
    }

    fn spawn_plan_preview(&mut self) {
        if self.planning || self.headless {
            return;
        }
        self.planning = true;
        self.pending_open_plan = true;
        let profile = self.cfg.store.active_profile().clone();
        let tx = self.worker_tx.clone();
        let waker = self.waker.clone();
        let _ = std::thread::Builder::new()
            .name("ui-plan-worker".to_string())
            .spawn(move || {
                let preview = policy::plan_for_profile(&profile);
                let _ = tx.send(WorkerEvent::PlanReady(preview));
                if let Some(w) = waker {
                    w.wake();
                }
            });
    }

    fn request_clean(&mut self, action: PendingClean, skip_confirm: bool) {
        if self.cleaning {
            return;
        }
        if !sysinfo::is_elevated() {
            // 先落盘当前场景配置，提权重启后自动保留主人的全部选择（不虚报重启后自动执行）
            if let Err(e) = self.cfg.persist_profiles() {
                self.pending_toasts.push((
                    "保存场景配置失败".to_string(),
                    Some(e),
                    Tone::Danger,
                ));
            }
            if main_window::relaunch_as_admin_safe() {
                self.pending_quit = true;
            } else {
                self.pending_toasts.push((
                    "需要管理员权限".to_string(),
                    Some("已取消 UAC 提权，无法执行系统内存清理。".to_string()),
                    Tone::Warning,
                ));
            }
            return;
        }
        if !skip_confirm && self.cfg.confirm_before_clean {
            self.pending_confirm = Some(action);
            return;
        }
        self.spawn_clean(action);
    }

    fn spawn_clean(&mut self, action: PendingClean) {
        if self.cleaning || self.headless {
            return;
        }
        self.cleaning = true;
        let tx = self.worker_tx.clone();
        let waker = self.waker.clone();
        let _ = std::thread::Builder::new()
            .name("ui-clean-worker".to_string())
            .spawn(move || {
                let out = policy::execute_profile(
                    &action.profile,
                    action.reason,
                    action.preview_caps.as_ref(),
                );
                let feedback = format_clean_feedback(&out);
                if out.executed && config::get_bool("BalloonCleanResults", true) {
                    main_window::post_balloon(
                        "MemTide".to_string(),
                        feedback.headline.clone(),
                        false,
                    );
                }
                main_window::post_tray_refresh();
                let mem = sysinfo::memory_info();
                let snap = policy::ui_status();
                let _ = tx.send(WorkerEvent::Telemetry { mem, snap });
                let _ = tx.send(WorkerEvent::CleanFinished { feedback });
                if let Some(w) = waker {
                    w.wake();
                }
            });
    }

    fn drain_worker_events(&mut self) {
        while let Ok(ev) = self.worker_rx.try_recv() {
            match ev {
                WorkerEvent::Telemetry { mem, snap } => {
                    let pct = mem.physical_memory.percent_f as f32;
                    if self.history.len() >= SPARKLINE_CAPACITY {
                        self.history.pop_front();
                    }
                    self.history.push_back(pct);
                    self.mem = mem;
                    self.snap = snap;
                }
                WorkerEvent::PlanReady(preview) => {
                    self.planning = false;
                    self.plan_preview = Some(preview);
                }
                WorkerEvent::CleanFinished { feedback } => {
                    self.cleaning = false;
                    self.last_feedback = Some((feedback, Instant::now()));
                    // 主窗已有原位反馈条（可展开逐项明细），不再叠加底部 Toast 遮挡主操作行；
                    // 托盘气泡通知仍由后台线程按 BalloonCleanResults 发出，其他事件 Toast 不变。
                    if let Some((ver, exe_path)) = self.deferred_update_restart.take() {
                        self.begin_update_restart(ver, exe_path);
                    }
                }
                WorkerEvent::GuardPickTick(sec) => {
                    self.cfg.guard.picker_countdown = Some(sec);
                }
                WorkerEvent::GuardPickDone(res) => {
                    self.cfg.guard.picker_countdown = None;
                    match res {
                        Ok(win) => {
                            let summary = format!(
                                "{} · 类 {} ({}×{})",
                                win.exe_name, win.class_name, win.width, win.height
                            );
                            self.cfg.guard.fill_from_window_snapshot(&win);
                            self.pending_toasts.push((
                                "已捕获目标窗口，表单已自动回填".to_string(),
                                Some(format!("{summary} — 展开下方「新增或导入弹窗规则」核对后添加")),
                                Tone::Success,
                            ));
                        }
                        Err(e) => {
                            self.pending_toasts.push((
                                "抓窗未成功".to_string(),
                                Some(e),
                                Tone::Warning,
                            ));
                        }
                    }
                }
                WorkerEvent::GuardHostsDone {
                    req_id,
                    guard_snap,
                    patch,
                    clear_source_inputs,
                    superseded,
                    title,
                    desc,
                    tone,
                } => {
                    // 旧代际的完成事件晚于新请求才到：整包丢弃，不清新请求忙碌态、不提示、不覆盖草稿。
                    if self.guard_req_active == Some(req_id) {
                        self.guard_req_active = None;
                        self.cfg.guard.hosts_busy = false;
                        self.snap.guard = guard_snap;
                        if !superseded {
                            self.apply_guard_draft_patch(patch);
                            if clear_source_inputs {
                                self.cfg.guard.new_source_name.clear();
                                self.cfg.guard.new_source_location.clear();
                            }
                            self.pending_toasts.push((title, desc, tone));
                        }
                    }
                }
                WorkerEvent::UpdateCheckFinished { result, manual } => {
                    let now = crate::proc_util::unix_secs();
                    match result {
                        Ok(crate::update::UpdateCheckOutcome::UpToDate {
                            latest_version, ..
                        }) => {
                            config::set_i64("LastUpdateCheckUnix", now);
                            self.cfg.update_state = crate::update::UpdateCheckState::UpToDate {
                                checked_at_unix: now,
                                latest_version: latest_version.clone(),
                            };
                            if manual && self.main_window_open {
                                self.pending_toasts.push((
                                    "当前已是最新版本".to_string(),
                                    Some(format!(
                                        "当前 v{} · GitHub 最新 v{latest_version}",
                                        policy::VERSION
                                    )),
                                    Tone::Success,
                                ));
                            }
                        }
                        Ok(crate::update::UpdateCheckOutcome::UpdateAvailable(info)) => {
                            let info = *info;
                            config::set_i64("LastUpdateCheckUnix", now);
                            if manual
                                && crate::update::normalize_version(&self.cfg.ignored_update_version)
                                    .eq_ignore_ascii_case(&info.version)
                            {
                                self.cfg.ignored_update_version.clear();
                                config::set_string("IgnoredUpdateVersion", "");
                            }
                            let ignored = !manual
                                && crate::update::normalize_version(&self.cfg.ignored_update_version)
                                    .eq_ignore_ascii_case(&info.version);
                            self.cfg.update_state =
                                crate::update::UpdateCheckState::UpdateAvailable {
                                    checked_at_unix: now,
                                    info: info.clone(),
                                };
                            let should_auto_apply = self.cfg.update_mode
                                == crate::update::UpdateMode::Auto
                                && (manual || self.cfg.check_updates_enable)
                                && !ignored
                                && info.exe_download_url.is_some();
                            if should_auto_apply {
                                if self.main_window_open {
                                    self.pending_toasts.push((
                                        format!("发现新版本 v{}，正在自动下载并校验…", info.version),
                                        Some(
                                            "校验 SHA-256 通过后将原子替换 memtide.exe 并自动重启。"
                                                .to_string(),
                                        ),
                                        Tone::Accent,
                                    ));
                                }
                                self.spawn_update_install(info);
                            } else if self.main_window_open && (manual || !ignored) {
                                self.pending_toasts.push((
                                    format!("发现新版本 MemTide v{}", info.version),
                                    Some(
                                        "点击顶栏「新版本」或在偏好抽屉一键下载并替换 memtide.exe。"
                                            .to_string(),
                                    ),
                                    Tone::Accent,
                                ));
                            }
                        }
                        Err(err) => {
                            let prev_release = self.cfg.update_state.installable_release().cloned();
                            self.cfg.update_state = crate::update::UpdateCheckState::Failed {
                                checked_at_unix: now,
                                error: err.clone(),
                                last_release: prev_release,
                            };
                            if manual && self.main_window_open {
                                self.pending_toasts.push((
                                    "检查 GitHub 更新失败".to_string(),
                                    Some(err),
                                    Tone::Warning,
                                ));
                            }
                        }
                    }
                }
                WorkerEvent::UpdateApplyProgress { info, progress } => {
                    let info = *info;
                    self.cfg.update_state = match progress {
                        crate::update::UpdateApplyProgress::Downloading {
                            downloaded_bytes,
                            total_bytes,
                        } => crate::update::UpdateCheckState::Downloading {
                            info,
                            downloaded_bytes,
                            total_bytes,
                        },
                        crate::update::UpdateApplyProgress::Verifying => {
                            crate::update::UpdateCheckState::Verifying { info }
                        }
                        crate::update::UpdateApplyProgress::Applying => {
                            crate::update::UpdateCheckState::Applying { info }
                        }
                    };
                }
                WorkerEvent::UpdateApplyDone { info, result } => {
                    let info = *info;
                    let now = crate::proc_util::unix_secs();
                    match result {
                        Ok(exe_path) => {
                            if self.cleaning {
                                self.deferred_update_restart = Some((info.version, exe_path));
                            } else {
                                self.begin_update_restart(info.version, exe_path);
                            }
                        }
                        Err(err) => {
                            self.cfg.update_state = crate::update::UpdateCheckState::Failed {
                                checked_at_unix: now,
                                error: err.clone(),
                                last_release: Some(info),
                            };
                            if self.main_window_open {
                                self.pending_toasts.push((
                                    "自动下载替换未完成".to_string(),
                                    Some(err),
                                    Tone::Warning,
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    fn spawn_update_check(&mut self, manual: bool) {
        if self.cfg.update_state.is_busy() || self.headless {
            return;
        }
        self.cfg.update_state = crate::update::UpdateCheckState::Checking;
        let tx = self.worker_tx.clone();
        let waker = self.waker.clone();
        let _ = std::thread::Builder::new()
            .name("github-update-check".to_string())
            .spawn(move || {
                let result = crate::update::check_for_updates();
                let _ = tx.send(WorkerEvent::UpdateCheckFinished { result, manual });
                if let Some(w) = waker {
                    w.wake();
                }
            });
    }

    fn spawn_update_install(&mut self, info: crate::update::ReleaseInfo) {
        if self.cfg.update_state.is_updating() || self.headless {
            return;
        }
        self.cfg.update_state = crate::update::UpdateCheckState::Downloading {
            info: info.clone(),
            downloaded_bytes: 0,
            total_bytes: None,
        };
        let tx = self.worker_tx.clone();
        let waker = self.waker.clone();
        let _ = std::thread::Builder::new()
            .name("github-update-apply".to_string())
            .spawn(move || {
                let tx_prog = tx.clone();
                let waker_prog = waker.clone();
                let info_prog = info.clone();
                let result = crate::update::download_and_apply_update(&info, move |progress| {
                    let _ = tx_prog.send(WorkerEvent::UpdateApplyProgress {
                        info: Box::new(info_prog.clone()),
                        progress,
                    });
                    if let Some(ref w) = waker_prog {
                        w.wake();
                    }
                });
                let _ = tx.send(WorkerEvent::UpdateApplyDone {
                    info: Box::new(info),
                    result,
                });
                if let Some(w) = waker {
                    w.wake();
                }
            });
    }

    fn begin_update_restart(&mut self, version: String, exe_path: std::path::PathBuf) {
        let _ = self.cfg.persist_profiles();
        config::set_string("JustUpdatedToVersion", &version);
        crate::update::schedule_pending_restart(crate::update::PendingRestart {
            exe_path,
            start_minimized: !self.main_window_open,
        });
        self.pending_quit = true;
    }

    fn spawn_guard_window_pick(&mut self) {
        if self.cfg.guard.picker_countdown.is_some() || self.headless {
            return;
        }
        self.cfg.guard.picker_countdown = Some(3);
        let tx = self.worker_tx.clone();
        let waker = self.waker.clone();
        let _ = std::thread::Builder::new()
            .name("guard-pick-worker".to_string())
            .spawn(move || {
                for sec in [3u8, 2, 1] {
                    let _ = tx.send(WorkerEvent::GuardPickTick(sec));
                    if let Some(ref w) = waker {
                        w.wake();
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                let res = crate::guard::popup::capture_window_under_cursor();
                let _ = tx.send(WorkerEvent::GuardPickDone(res));
                if let Some(ref w) = waker {
                    w.wake();
                }
            });
    }

    /// 开启新一轮守护后台请求：新请求立即成为唯一当前代际（忙碌态持续），旧代际由协调器取消；
    /// 旧 worker 的完成事件稍后到达时因 req_id 不匹配而被整包忽略。
    fn begin_guard_request(&mut self) -> Option<u64> {
        if self.headless {
            return None;
        }
        self.guard_req_seq = self.guard_req_seq.wrapping_add(1);
        if self.guard_req_seq == 0 {
            self.guard_req_seq = 1;
        }
        let id = self.guard_req_seq;
        self.guard_req_active = Some(id);
        self.cfg.guard.hosts_busy = true;
        Some(id)
    }

    /// 合并当前（非过期）完成事件带来的最小草稿补丁；未涉及的用户输入一律不动。
    fn apply_guard_draft_patch(&mut self, patch: GuardDraftPatch) {
        let draft = &mut self.cfg.guard.hosts_cfg;
        if let Some(enabled) = patch.set_enabled {
            draft.enabled = enabled;
        }
        if let Some(rule) = patch.add_user_rule
            && !draft.user_rules.iter().any(|r| r.eq_ignore_ascii_case(&rule))
        {
            draft.user_rules.push(rule);
        }
        for meta in &patch.merge_source_meta {
            if let Some(src) = draft
                .sources
                .iter_mut()
                .find(|s| s.id == meta.id && s.location == meta.location)
            {
                // 只合并来源元数据（计数/时间/错误阶段），不触碰启停与来源增删。
                src.domain_count = meta.domain_count;
                src.ignored_count = meta.ignored_count;
                src.updated_at_unix = meta.updated_at_unix;
                src.last_error = meta.last_error.clone();
                src.last_refresh_stage = meta.last_refresh_stage.clone();
            }
        }
        for add in patch.append_sources {
            if !draft.sources.iter().any(|s| s.id == add.id) {
                draft.sources.push(add);
            }
        }
    }

    fn spawn_guard_hosts_task(&mut self, task: impl FnOnce() -> GuardTaskDone + Send + 'static) {
        let Some(req_id) = self.begin_guard_request() else {
            return;
        };
        let tx = self.worker_tx.clone();
        let waker = self.waker.clone();
        let spawned = std::thread::Builder::new()
            .name("guard-hosts-worker".to_string())
            .spawn(move || {
                // 只把工作结果作为候选返回；生命周期协调器在提交临界区内核验代际并合并落盘。
                let done = task();
                let guard_snap = crate::guard::snapshot();
                let _ = tx.send(WorkerEvent::GuardHostsDone {
                    req_id,
                    guard_snap,
                    patch: done.patch,
                    clear_source_inputs: done.clear_source_inputs,
                    superseded: done.superseded,
                    title: done.title,
                    desc: done.desc,
                    tone: done.tone,
                });
                if let Some(ref w) = waker {
                    w.wake();
                }
            });
        if let Err(e) = spawned {
            if self.guard_req_active == Some(req_id) {
                self.guard_req_active = None;
                self.cfg.guard.hosts_busy = false;
            }
            self.pending_toasts.push((
                "守护后台任务启动失败".to_string(),
                Some(e.to_string()),
                Tone::Danger,
            ));
        }
    }

    fn open_hub(&mut self, kind: DrawerKind) {
        self.active_tab = kind;
        self.pending_open_hub = Some(kind);
    }

    /// 长反馈折叠态必须一屏同时容纳主操作、预览与底栏；仅在反馈仍有效时收紧纵向留白。
    fn feedback_compact_layout(&self) -> bool {
        self.last_feedback
            .as_ref()
            .is_some_and(|(_, at)| at.elapsed() < Duration::from_secs(120))
    }

    fn render_header(&mut self, ui: &mut Ui<'_>) {
        let t = ui.theme();
        let pct = self.mem.physical_memory.percent_f as f32;

        ui.row()
            .w_fill()
            .h(44)
            .px(14)
            .gap(8)
            .items_center()
            .bg(t.surface)
            .border(1, t.border)
            .drag_window()
            .children(|ui| {
                draw_brand_mark(ui, pct, self.cfg.tray_warn_level, self.cfg.tray_danger_level);
                ui.text("MemTide").font_semibold();
                ui.text(format!("v{}", policy::VERSION))
                    .text_sm()
                    .mono()
                    .muted();

                if self.snap.elevated {
                    ui.badge("管理员").success().icon(IconName::ShieldCheck);
                } else if ui
                    .button("提权运行")
                    .icon(IconName::Shield)
                    .outline()
                    .small()
                    .tooltip("以管理员身份重启以解锁内核清理与热键")
                    .clicked()
                    && main_window::relaunch_as_admin_safe()
                {
                    self.pending_quit = true;
                    ui.quit();
                }

                if self.cfg.update_state.is_updating() {
                    if ui
                        .button("更新中…")
                        .outline()
                        .small()
                        .tooltip("正在下载校验新版 memtide.exe，点击查看实时进度")
                        .clicked()
                    {
                        self.open_hub(DrawerKind::Prefs);
                    }
                } else if self.cfg.check_updates_enable
                    && let Some(info) = self
                        .cfg
                        .update_state
                        .visible_update(&self.cfg.ignored_update_version)
                        .cloned()
                    && ui
                        .button(format!("新 v{}", info.version))
                        .outline()
                        .small()
                        .tooltip(format!(
                            "GitHub 发现新版本 {}，点击查看更新说明或一键替换",
                            info.title
                        ))
                        .clicked()
                {
                    self.open_hub(DrawerKind::Prefs);
                }

                ui.spacer();

                // 主题切换（暗色 / 亮色 / 跟随系统）
                let (theme_icon, theme_tip) = match self.cfg.appearance {
                    UiAppearance::Dark => (IconName::Moon, "外观：暗色 Moonlight（点击切换）"),
                    UiAppearance::Light => (IconName::Sun, "外观：亮色 Porcelain（点击切换）"),
                    UiAppearance::System => (IconName::Contrast, "外观：跟随系统（点击切换）"),
                };
                if ui
                    .button("切换主题")
                    .icon(theme_icon)
                    .icon_only()
                    .ghost()
                    .small()
                    .tooltip(theme_tip)
                    .clicked()
                {
                    self.cfg.appearance = self.cfg.appearance.cycle();
                    config::set_string("UiAppearance", self.cfg.appearance.as_config());
                    ui.set_appearance(self.cfg.appearance.to_cpui());
                }

                // 窗口置顶
                let pin_icon = if self.cfg.always_on_top {
                    IconName::Pin
                } else {
                    IconName::PinOff
                };
                let pin_btn = ui
                    .button("置顶窗口")
                    .icon(pin_icon)
                    .icon_only()
                    .small()
                    .when(self.cfg.always_on_top, |b| b.primary())
                    .when(!self.cfg.always_on_top, |b| b.ghost())
                    .tooltip(if self.cfg.always_on_top {
                        "已置顶（点击取消）"
                    } else {
                        "置顶窗口"
                    });
                if pin_btn.clicked() {
                    self.cfg.always_on_top = !self.cfg.always_on_top;
                    config::set_bool("AlwaysOnTop", self.cfg.always_on_top);
                    ui.set_always_on_top(self.cfg.always_on_top);
                }

                // 最小化
                if ui
                    .button("最小化")
                    .icon(IconName::Minus)
                    .icon_only()
                    .ghost()
                    .small()
                    .tooltip("最小化窗口")
                    .clicked()
                {
                    ui.minimize_window();
                }

                // 收至系统托盘（彻底销毁窗口与软件渲染帧缓冲，将后台内存压到最低，点击托盘秒开）
                if ui
                    .button("收至系统托盘")
                    .icon(IconName::Close)
                    .icon_only()
                    .ghost()
                    .small()
                    .tooltip("收至系统托盘并释放界面内存（后台节能与 Agent 保持运行）")
                    .clicked()
                {
                    ui.close_window();
                }
            });
    }

    /// 顶部全局场景切换栏（日常 / AI 工作 / 游戏 / 极限回收 + 单行策略摘要）。
    fn render_profile_bar(&mut self, ui: &mut Ui<'_>) {
        let prev_active = self.cfg.store.active;
        let compact = self.feedback_compact_layout();

        ui.column()
            .w_fill()
            .gap(if compact { 2 } else { 6 })
            .children(|ui| {
            // 全局场景切换器（独立持久化且热键/托盘/自动共享）
            ui.segmented(&mut self.cfg.store.active)
                .w_fill()
                .aria_label("清理场景")
                .children(|g| {
                    for id in ProfileId::ALL {
                        g.item(id, id.label());
                    }
                });
            if self.cfg.store.active != prev_active {
                if let Err(e) = self.cfg.persist_profiles() {
                    self.pending_toasts.push((
                        "保存场景切换失败".to_string(),
                        Some(e),
                        Tone::Danger,
                    ));
                }
                self.plan_preview = None;
                main_window::post_tray_refresh();
            }

            let summary = self.cfg.store.active_profile().action_summary();
            ui.row().w_fill().px(2).children(|ui| {
                ui.text(summary).text_sm().muted().truncate();
            });
        });
    }

    fn render_telemetry_stage(&mut self, ui: &mut Ui<'_>) {
        let t = ui.theme();
        let phys = &self.mem.physical_memory;
        let page = &self.mem.page_file;
        let cache = &self.mem.system_cache;
        let compact = self.feedback_compact_layout();

        // 弹簧平滑物理内存与副进度条，清理瞬间顺滑回落
        let spring = Spring::critically_damped();
        let anim_phys = ui.spring_with("phys_pct", phys.percent_f as f32, spring);
        let anim_page = ui.spring_with("page_pct", (page.percent_f / 100.0) as f32, spring);
        let anim_cache = ui.spring_with("cache_pct", (cache.percent_f / 100.0) as f32, spring);

        ui.row()
            .w_fill()
            .p(if compact { 8 } else { 16 })
            .gap(16)
            .bg(t.surface)
            .border(1, t.border)
            .rounded_lg()
            .items_center()
            .children(|ui| {
                // 左侧：240° 精密圆弧仪表盘
                draw_memory_arc_gauge(
                    ui,
                    anim_phys,
                    phys.used_bytes,
                    phys.total_bytes,
                    self.cfg.tray_warn_level,
                    self.cfg.tray_danger_level,
                    true,
                );

                // 右侧：60s 实时脉冲折线 + 两个精炼次级指标
                ui.column()
                    .w_fill()
                    .gap(if compact { 6 } else { 10 })
                    .children(|ui| {
                    ui.row().w_fill().justify_between().items_center().children(|ui| {
                        ui.text("实时占用趋势 (60s)").text_sm().font_medium();
                        ui.text(format!("可用 {}", format_bytes(phys.free_bytes)))
                            .text_sm()
                            .mono()
                            .text_color(t.success);
                    });

                    draw_memory_sparkline(
                        ui,
                        &self.history,
                        self.cfg.tray_warn_level,
                        self.cfg.tray_danger_level,
                    );

                    // 页面文件
                    compact_meter_row(
                        ui,
                        "页面文件",
                        page.used_bytes,
                        page.total_bytes,
                        page.percent_f,
                        anim_page,
                        usage_color(
                            &t,
                            page.percent_f as f32,
                            self.cfg.tray_warn_level,
                            self.cfg.tray_danger_level,
                        ),
                    );

                    // 系统工作集缓存
                    compact_meter_row(
                        ui,
                        "系统缓存",
                        cache.used_bytes,
                        cache.total_bytes,
                        cache.percent_f,
                        anim_cache,
                        t.accent.mix(t.success, 0.35),
                    );
                });
            });
    }

    fn render_action_deck(&mut self, ui: &mut Ui<'_>) {
        let t = ui.theme();
        let active_profile = self.cfg.store.active_profile().clone();
        let compact = self.feedback_compact_layout();

        ui.column()
            .w_fill()
            .gap(if compact { 6 } else { 10 })
            .children(|ui| {
            // 实时状态 / 原位清理结果反馈（摘要 + 独立计数 + 点击展开逐项明细）
            if let Some((feedback, at)) = self.last_feedback.as_mut()
                && at.elapsed() < Duration::from_secs(120)
            {
                render_clean_feedback_banner(ui, feedback);
            } else {
                let status_msg = if self.snap.ai_busy_count > 0 {
                    format!(
                        "检测到 {} 个 AI 活跃进程已保护{} · 可回收约 {}",
                        self.snap.ai_busy_count,
                        if active_profile.ai_busy_blocks_auto {
                            "（暂停自动）"
                        } else {
                            "（其余可清）"
                        },
                        format_bytes(self.snap.reclaimable_bytes)
                    )
                } else if self.snap.bounce_cooled_count > 0 {
                    format!(
                        "护盾保护 {} 进程 · 回涨冷却 {} 进程 · 可回收约 {}",
                        self.snap.protected_count,
                        self.snap.bounce_cooled_count,
                        format_bytes(self.snap.reclaimable_bytes)
                    )
                } else if self.snap.protected_count > 0 {
                    format!(
                        "安全护盾生效 · 已保护 {} 个关键进程 · 可回收约 {}",
                        self.snap.protected_count,
                        format_bytes(self.snap.reclaimable_bytes)
                    )
                } else {
                    format!("监控 {} 个进程 · 待命", self.snap.total_procs)
                };
                let banner_color = if self.snap.ai_busy_count > 0 {
                    t.warning
                } else if self.snap.protected_count > 0 {
                    t.success
                } else {
                    t.accent
                };
                ui.row()
                    .w_fill()
                    .px(12)
                    .py(8)
                    .gap(8)
                    .items_center()
                    .rounded_md()
                    .bg(banner_color.alpha(0.10))
                    .border(1, banner_color.alpha(0.28))
                    .children(|ui| {
                        draw_status_dot(ui, banner_color, self.snap.ai_busy_count > 0);
                        ui.text(status_msg).text_sm().truncate();
                    });
            }

            // 核心操作行：主 CTA + 只读预览（二者完全共享同一场景配置）
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                let cta_label = if !self.snap.elevated {
                    "提权运行（保留当前配置）".to_string()
                } else if self.cleaning {
                    "正在清理…".to_string()
                } else {
                    format!("立即清理 · {}", active_profile.id.label())
                };

                if ui
                    .button(&cta_label)
                    .icon(IconName::Zap)
                    .primary()
                    .large()
                    .w_fill()
                    .loading(self.cleaning)
                    .clicked()
                {
                    self.request_clean(
                        PendingClean {
                            profile: active_profile.clone(),
                            reason: "ui_manual",
                            preview_caps: None,
                        },
                        false,
                    );
                }

                if ui
                    .button("预览候选")
                    .icon(IconName::Eye)
                    .outline()
                    .large()
                    .loading(self.planning)
                    .tooltip("只读扫描当前场景的完整候选清单、内核区域与保护名单（预览即所清）")
                    .clicked()
                {
                    self.spawn_plan_preview();
                }
            });
        });
    }

    /// 底部单一统一抽屉入口栏：把所有设置、规则、节能、Agent 统合进一排精致胶囊按钮。
    fn render_unified_drawer_dock(&mut self, ui: &mut Ui<'_>) {
        let t = ui.theme();
        let active_p = self.cfg.store.active_profile();
        let rules_auto = active_p.auto_threshold_enable || active_p.auto_interval_enable;
        let rules_sub = if rules_auto {
            format!("自动·{}", active_p.id.label())
        } else {
            active_p.id.label().to_string()
        };
        let rules_dot = if rules_auto || active_p.ai_protect_enable {
            t.accent
        } else {
            t.muted_foreground
        };

        let g = &self.snap.guard;
        let fmt_k = |n: usize| -> String {
            if n >= 10_000 {
                format!("{}w域", n / 10_000)
            } else if n >= 1_000 {
                format!("{}k域", n / 1_000)
            } else {
                format!("{n}域")
            }
        };
        let fmt_cnt = |n: u64| -> String {
            if n >= 10_000 {
                format!("{:.1}w", n as f64 / 10_000.0)
            } else if n >= 1_000 {
                format!("{:.1}k", n as f64 / 1_000.0)
            } else {
                n.to_string()
            }
        };
        // 底栏与托盘/抽屉同源派生：弹窗已开时也不得用旧 DNS 规则数/拦截数点亮绿色。
        let ds = domain_guard_status(g);
        let (guard_sub, guard_dot, guard_active) = if g.popup_enabled {
            match ds.kind {
                DomainDisplayKind::DnsTakeover => (
                    format!("广{}·弹{}", fmt_cnt(g.dns_blocked_total), g.popup_blocked_total),
                    t.success,
                    true,
                ),
                DomainDisplayKind::DnsListening => (
                    format!("仅监听·弹{}", g.popup_blocked_total),
                    t.accent,
                    true,
                ),
                DomainDisplayKind::HostsActive => (
                    format!("弹{}·{}", g.popup_blocked_total, fmt_k(g.hosts_active_domains)),
                    t.success,
                    true,
                ),
                DomainDisplayKind::Disabled => {
                    if g.popup_mode == crate::guard::popup::PopupGuardMode::Observe {
                        (format!("观察 {}", g.popup_hits_total), t.warning, true)
                    } else {
                        (format!("已拦 {}", g.popup_blocked_total), t.success, true)
                    }
                }
                // 待启动/仅监听以外未核验态、失败、待恢复与 Hosts 异常：明确短签 + 非绿色。
                _ => (ds.short.clone(), ds.level.color(&t), false),
            }
        } else {
            match ds.kind {
                DomainDisplayKind::DnsTakeover => (
                    if g.dns_blocked_total > 0 {
                        format!("DNS {}", fmt_cnt(g.dns_blocked_total))
                    } else {
                        "已接管".to_string()
                    },
                    t.success,
                    true,
                ),
                DomainDisplayKind::DnsListening => (ds.short.clone(), t.accent, true),
                DomainDisplayKind::HostsActive => (fmt_k(g.hosts_active_domains), t.success, true),
                _ => (ds.short.clone(), ds.level.color(&t), false),
            }
        };

        let (energy_sub, energy_dot, energy_active) = if !self.cfg.energy_enable {
            ("已关闭".to_string(), t.muted_foreground, false)
        } else if self.cfg.energy_paused {
            ("已暂停".to_string(), t.warning, false)
        } else if self.snap.energy_throttled_count > 0 {
            (
                format!("节流 {} 个", self.snap.energy_throttled_count),
                t.success,
                true,
            )
        } else {
            ("待命".to_string(), t.success, true)
        };

        let (agent_sub, agent_dot, agent_active) = if self.snap.agent_listening {
            (format!(":{}", self.cfg.agent_port_text), t.success, true)
        } else if self.cfg.agent_enable {
            ("待提权".to_string(), t.warning, false)
        } else {
            ("已关闭".to_string(), t.muted_foreground, false)
        };

        ui.row()
            .w_fill()
            .p(6)
            .gap(6)
            .bg(t.surface)
            .border(1, t.border)
            .rounded_lg()
            .children(|ui| {
                if dock_trigger(ui, IconName::Shield, "策略", &rules_sub, rules_dot, false) {
                    self.open_hub(DrawerKind::Rules);
                }
                if dock_trigger(
                    ui,
                    IconName::ShieldCheck,
                    "守护",
                    &guard_sub,
                    guard_dot,
                    guard_active,
                ) {
                    self.open_hub(DrawerKind::Guard);
                }
                if dock_trigger(
                    ui,
                    IconName::Leaf,
                    "节能",
                    &energy_sub,
                    energy_dot,
                    energy_active,
                ) {
                    self.open_hub(DrawerKind::Energy);
                }
                if dock_trigger(
                    ui,
                    IconName::Terminal,
                    "Agent",
                    &agent_sub,
                    agent_dot,
                    agent_active,
                ) {
                    self.open_hub(DrawerKind::Agent);
                }
                let (prefs_sub, prefs_dot, prefs_active) = if self.cfg.update_state.is_updating() {
                    ("更新中…".to_string(), t.accent, true)
                } else if self.cfg.check_updates_enable
                    && let Some(info) = self
                        .cfg
                        .update_state
                        .visible_update(&self.cfg.ignored_update_version)
                {
                    (format!("新 v{}", info.version), t.accent, true)
                } else {
                    ("热键/自启".to_string(), t.muted_foreground, false)
                };
                if dock_trigger(
                    ui,
                    IconName::Settings,
                    "偏好",
                    &prefs_sub,
                    prefs_dot,
                    prefs_active,
                ) {
                    self.open_hub(DrawerKind::Prefs);
                }
            });
    }

    fn render_tray_menu_window(&mut self, ui: &mut Ui<'_>) {
        self.window_was_open = true;
        self.tray_menu_was_open = true;
        if let Some(ap) = self.pending_appearance.take() {
            ui.set_appearance(ap.to_cpui());
        }
        let state = self
            .tray_menu
            .get_or_insert_with(|| TrayMenuState::new(TrayAnchor::Cursor(0, 0)));
        let mut actions = Vec::new();
        render_tray_menu(
            ui,
            state,
            &mut self.cfg,
            &self.mem,
            &self.snap,
            self.main_window_open,
            self.cleaning,
            self.headless,
            &mut actions,
        );
        let mut close_now = false;
        let mut wake_needed = false;
        for act in actions {
            match act {
                TrayMenuAction::Close => {
                    close_now = true;
                }
                TrayMenuAction::ShowMain => {
                    self.pending_tray_cmds.push(UiCommand::ShowMain);
                    wake_needed = true;
                }
                TrayMenuAction::ToggleMain => {
                    self.pending_tray_cmds.push(UiCommand::ToggleMain);
                    wake_needed = true;
                }
                TrayMenuAction::OpenDrawer(kind) => {
                    self.pending_tray_cmds.push(UiCommand::OpenDrawer(kind));
                    wake_needed = true;
                }
                TrayMenuAction::RunActiveProfileClean => {
                    // 托盘右键「立即清理」直接后台静默执行，不再强弹主窗口二次确认
                    self.pending_tray_cmds.push(UiCommand::RunActiveProfileClean {
                        source: "tray_menu",
                        skip_confirm: true,
                    });
                    wake_needed = true;
                }
                TrayMenuAction::ProfileChanged => {
                    self.plan_preview = None;
                    main_window::post_tray_refresh();
                }
                TrayMenuAction::EnergyToggled => {
                    main_window::post_tray_refresh();
                }
                TrayMenuAction::RelaunchAdmin => {
                    let _ = self.cfg.persist_profiles();
                    if main_window::relaunch_as_admin_safe() {
                        self.pending_tray_cmds.push(UiCommand::Quit);
                        wake_needed = true;
                    }
                }
                TrayMenuAction::Quit => {
                    self.pending_tray_cmds.push(UiCommand::Quit);
                    wake_needed = true;
                }
            }
        }
        if close_now {
            self.tray_menu = None;
            ui.close_window();
        }
        if wake_needed && let Some(w) = &self.waker {
            w.wake();
        }
    }

    fn render_confirm_dialog(&mut self, ui: &mut Ui<'_>) {
        if let Some(pending) = self.pending_confirm.clone() {
            let title = format!("执行「{}」清理？", pending.profile.id.label());
            let regions = main_window::regions_text(pending.profile.kernel_mask);
            let ws_warn = if (pending.profile.kernel_mask & crate::clean::REDUCT_WORKINGSET) != 0
                && pending.profile.ai_protect_enable
            {
                "\n⚠ 冲突警告：本方案勾选了「全局工作集清空 (0x01)」，该内核步骤无法按逐进程名单排除 AI 权重或受保护进程。"
            } else {
                ""
            };
            let desc = format!(
                "策略：{}\n系统内存区域：\n{}{}",
                pending.profile.action_summary(),
                if regions.trim().is_empty() {
                    "（未勾选任何系统区域）".to_string()
                } else {
                    regions
                },
                ws_warn
            );
            let confirmed = ui
                .alert_dialog(CLEAN_CONFIRM_KEY, title)
                .description(desc)
                .cancel("取消")
                .confirm("立即清理")
                .confirmed();
            if confirmed {
                self.pending_confirm = None;
                self.spawn_clean(pending);
            } else if ui.dialog_dismissed(CLEAN_CONFIRM_KEY) {
                self.pending_confirm = None;
            }
        }
    }
}

impl App for MemTideApp {
    fn update(&mut self, app: &mut AppControl<'_>) {
        if !self.runtime_booted {
            self.boot_runtime(app.waker());
        }

        self.drain_worker_events();

        // 收集托盘宿主 / 托盘浮窗 / 热键 / 第二实例发来的指令
        let mut cmds: Vec<UiCommand> = std::mem::take(&mut self.pending_tray_cmds);
        if let Some(rx) = &self.cmd_rx {
            while let Ok(c) = rx.try_recv() {
                cmds.push(c);
            }
        }
        for cmd in cmds {
            match cmd {
                UiCommand::ShowMain => {
                    self.ensure_main_window_open(app);
                }
                UiCommand::ToggleMain => {
                    if app.windows().contains(&Window::MAIN) {
                        if app.is_window_minimized(Window::MAIN) || !app.is_window_visible(Window::MAIN) {
                            self.ensure_main_window_open(app);
                        } else {
                            // 彻底关闭窗口释放渲染器/字库/帧缓冲内存，而非 hide 留驻内存
                            app.close_window(Window::MAIN);
                        }
                    } else {
                        self.ensure_main_window_open(app);
                    }
                }
                UiCommand::OpenTrayMenu { anchor } => {
                    let menu_win = tray_menu_window();
                    if app.windows().contains(&menu_win) {
                        self.tray_menu = None;
                        app.close_window(menu_win);
                    } else {
                        // 轻量刷新实时内存、场景与节能计数（零全机进程扫描，<0.2ms）
                        self.mem = sysinfo::memory_info();
                        let prof_rep = profiles::load_store_report();
                        self.cfg.store = prof_rep.store;
                        self.cfg.profile_load_warning = prof_rep.warning;
                        self.cfg.energy_enable = config::get_bool("EnergyThrottleEnable", false);
                        self.cfg.energy_paused = config::get_bool("EnergyPaused", false);
                        self.snap.elevated = sysinfo::is_elevated();
                        self.snap.agent_listening = crate::agent::is_listening_now();
                        let en = crate::energy::status();
                        self.snap.energy_status =
                            en["status"].as_str().unwrap_or("stopped").to_string();
                        self.snap.energy_throttled_count = en["throttled_pids"]
                            .as_array()
                            .map(|a| a.len())
                            .unwrap_or(0);
                        self.snap.guard = crate::guard::snapshot();
                        self.tray_menu = Some(TrayMenuState::new(anchor));
                        app.open_window(menu_win, build_tray_menu_options(anchor));
                    }
                }
                UiCommand::OpenDrawer(kind) => {
                    self.open_hub(kind);
                    self.ensure_main_window_open(app);
                }
                UiCommand::RunActiveProfileClean {
                    source,
                    skip_confirm,
                } => {
                    let prof_rep = profiles::load_store_report();
                    self.cfg.store = prof_rep.store;
                    self.cfg.profile_load_warning = prof_rep.warning;
                    if !skip_confirm && self.cfg.confirm_before_clean {
                        self.ensure_main_window_open(app);
                    }
                    let profile = self.cfg.store.active_profile().clone();
                    self.request_clean(
                        PendingClean {
                            profile,
                            reason: source,
                            preview_caps: None,
                        },
                        skip_confirm,
                    );
                }
                UiCommand::Quit => {
                    self.pending_quit = true;
                }
            }
        }

        if self.pending_quit {
            self.telemetry_gate.stop();
            if let Some(mut tb) = self.tray_bridge.take() {
                tb.shutdown();
            }
            app.quit();
            return;
        }

        // 首次启动决策：非最小化时打开主窗一次；最小化启动则保持零窗口并主动裁剪工作集
        if !self.initial_window_handled {
            self.initial_window_handled = true;
            if !self.start_minimized {
                self.ensure_main_window_open(app);
            } else {
                self.enter_tray_idle();
            }
        }

        let is_open = !app.windows().is_empty();
        self.main_window_open = app.windows().contains(&Window::MAIN);
        let tray_open = app.windows().contains(&tray_menu_window());
        // 仅在托盘浮窗确实打开后又关闭时清理状态；绝不在 `open_window` 同拍提前清空，避免坐标丢失退回左上角
        if self.tray_menu_was_open && !tray_open {
            self.tray_menu = None;
        }
        self.tray_menu_was_open = tray_open;
        if self.window_was_open && !is_open {
            self.enter_tray_idle();
        }
        self.window_was_open = is_open;
    }

    fn close_requested(&mut self, _window: Window) -> bool {
        // 允许关闭主窗并彻底释放渲染表面/字体缓冲；应用由 run_in_background 留在托盘继续运行
        true
    }

    fn ui(&mut self, ui: &mut Ui<'_>) {
        if ui.window() == tray_menu_window() {
            self.render_tray_menu_window(ui);
            return;
        }
        // 首帧真正渲染后标记窗口已打开，避免在 open_window 尚未生效的同拍误触 enter_tray_idle
        self.window_was_open = true;
        // 显式为无边框主窗口写入 WM_SETICON (ICON_BIG/ICON_SMALL) 与窗口类 HICON，
        // 确保 Windows 11 任务栏、Alt+Tab 与任务管理器立即展示原创 memtide.ico（不依赖壳图标缓存）
        if !self.headless
            && let Ok(handle) = ui.window_handle()
            && let RawWindowHandle::Win32(win32) = handle.as_raw()
        {
            let raw = win32.hwnd.get();
            if self.main_icon_applied_hwnd != raw {
                self.main_icon_applied_hwnd = raw;
                super::icon::apply_window_app_icon(raw as windows_sys::Win32::Foundation::HWND);
            }
        }
        self.drain_worker_events();
        ui.set_toast_position(ToastPosition::BottomCenter);

        if let Some(ap) = self.pending_appearance.take() {
            ui.set_appearance(ap.to_cpui());
        }
        for (title, desc, tone) in self.pending_toasts.drain(..) {
            let mut toast = ui.toast(title).tone(tone);
            if let Some(d) = desc {
                toast = toast.description(d);
            }
            drop(toast);
        }

        let t = ui.theme();
        ui.column()
            .fill()
            .bg(t.background)
            .border(1, t.border)
            .children(|ui| {
                // 1) 一体化无边框标题栏
                self.render_header(ui);

                // 2) 主舞台（默认尺寸一屏完整展示零滚动条，缩小时自适应滚动）
                let has_legacy = self.cfg.legacy_startup.has_any();
                let compact = self.feedback_compact_layout();
                ui.scroll().fill().children(|ui| {
                    ui.column()
                        .w_fill()
                        .px(14)
                        .py(if compact { 6 } else if has_legacy { 10 } else { 14 })
                        .gap(if compact { 6 } else if has_legacy { 8 } else { 12 })
                        .children(|ui| {
                            if has_legacy {
                                ui.row()
                                    .w_fill()
                                    .px(10)
                                    .py(5)
                                    .gap(8)
                                    .bg(t.warning.alpha(0.14))
                                    .border(1, t.warning)
                                    .rounded_md()
                                    .items_center()
                                    .justify_between()
                                    .children(|ui| {
                                        ui.row().gap(6).items_center().w_fill().children(|ui| {
                                            ui.icon(IconName::Warning)
                                                .size(14)
                                                .text_color(t.warning);
                                            ui.text(format!(
                                                "发现 {} 项旧版自启任务仍在启用（下次开机可能启动旧版）",
                                                self.cfg.legacy_startup.count()
                                            ))
                                            .text_sm()
                                            .text_color(t.warning)
                                            .truncate();
                                        });
                                        if ui.button("去迁移").outline().small().clicked() {
                                            self.open_hub(DrawerKind::Prefs);
                                        }
                                    });
                            }
                            self.render_profile_bar(ui);
                            self.render_telemetry_stage(ui);
                            self.render_action_deck(ui);
                            self.render_unified_drawer_dock(ui);
                        });
                });
            });

        // 3) 统一右滑总控抽屉 & 底部 Dry-Run 预览抽屉（先消费本帧按钮触发的 open 请求，实现零延迟同帧弹出）
        if let Some(kind) = self.pending_open_hub.take() {
            self.active_tab = kind;
            ui.open_dialog(HUB_SHEET_KEY);
        }
        if std::mem::take(&mut self.pending_open_plan) {
            ui.open_dialog(PLAN_DRAWER_KEY);
        }
        if self.pending_confirm.is_some() && !ui.is_dialog_open(CLEAN_CONFIRM_KEY) {
            ui.open_dialog(CLEAN_CONFIRM_KEY);
        }
        let mut actions = Vec::new();
        render_control_hub_sheet(
            ui,
            &mut self.active_tab,
            &mut self.cfg,
            &self.snap,
            &mut actions,
        );
        render_plan_preview_drawer(
            ui,
            self.plan_preview.as_ref(),
            self.planning,
            self.snap.elevated,
            &mut actions,
        );
        self.render_confirm_dialog(ui);

        for act in actions {
            match act {
                DrawerAction::AppearanceChanged(ap) => {
                    ui.set_appearance(ap.to_cpui());
                }
                DrawerAction::AlwaysOnTopChanged(on) => {
                    ui.set_always_on_top(on);
                }
                DrawerAction::LanguageChanged(lang) => {
                    let is_zh = lang.to_ascii_lowercase().contains("chinese");
                    ui.set_locale(if is_zh { Locale::zh_cn() } else { Locale::en() });
                    main_window::post_tray_refresh();
                }
                DrawerAction::TrayStyleChanged => {
                    main_window::post_tray_refresh();
                }
                DrawerAction::HotkeyChanged => {
                    main_window::post_hotkey_reinit();
                }
                DrawerAction::RunPlanPreview => {
                    self.spawn_plan_preview();
                }
                DrawerAction::ExecutePlannedClean => {
                    if let Some(plan) = self.plan_preview.clone() {
                        let caps = Some(plan.action_caps());
                        self.request_clean(
                            PendingClean {
                                profile: plan.profile,
                                reason: "ui_preview_exec",
                                preview_caps: caps,
                            },
                            true,
                        );
                    } else {
                        let profile = self.cfg.store.active_profile().clone();
                        self.request_clean(
                            PendingClean {
                                profile,
                                reason: "ui_preview_exec",
                                preview_caps: None,
                            },
                            true,
                        );
                    }
                }
                DrawerAction::RelaunchAdmin => {
                    if let Err(e) = self.cfg.persist_profiles() {
                        let _ = ui.toast("保存场景配置失败").description(e).tone(Tone::Danger);
                    }
                    if main_window::relaunch_as_admin_safe() {
                        self.pending_quit = true;
                        ui.quit();
                    }
                }
                DrawerAction::GuardStartWindowPick => {
                    self.spawn_guard_window_pick();
                }
                DrawerAction::GuardRefreshSources { apply_after } => {
                    self.spawn_guard_hosts_task(move || {
                        // 后台只读最新落盘配置，绝不拿界面旧草稿整份回写。
                        let mut hcfg = crate::guard::hosts::load_config();
                        let (ok_n, err_n, summary) =
                            crate::guard::hosts::refresh_enabled_sources(&mut hcfg);
                        let mut done;
                        if apply_after && hcfg.enabled {
                            // 刷新成功后经统一协调入口应用（返回最终核验结果，不把入队当成功）。
                            match crate::guard::apply_dns(&mut hcfg) {
                                Ok(msg) => {
                                    done = GuardTaskDone::ok(
                                        "规则库已更新并生效",
                                        Some(format!("{summary} · {msg}")),
                                        if err_n == 0 { Tone::Success } else { Tone::Warning },
                                    );
                                }
                                Err(e) => {
                                    if guard_error_was_superseded(&e) {
                                        return GuardTaskDone::superseded();
                                    }
                                    done = GuardTaskDone::ok(
                                        "规则库已更新，但应用失败",
                                        Some(format!("{summary} · {e}")),
                                        Tone::Danger,
                                    );
                                }
                            }
                        } else {
                            done = GuardTaskDone::ok(
                                summary,
                                if ok_n == 0 && err_n == 0 {
                                    Some("当前未勾选任何规则源。".to_string())
                                } else {
                                    None
                                },
                                if err_n == 0 { Tone::Success } else { Tone::Warning },
                            );
                        }
                        // 只回传来源元数据；完成事件按 id+location 合并进当前草稿。
                        done.patch.merge_source_meta = hcfg.sources.clone();
                        done
                    });
                }
                DrawerAction::GuardAddSource { name, location } => {
                    self.spawn_guard_hosts_task(move || {
                        let mut hcfg = crate::guard::hosts::load_config();
                        match crate::guard::hosts::add_custom_source(&mut hcfg, &name, &location) {
                            Ok(src) => {
                                let (title, mut desc, tone) = if let Some(err) = &src.last_error {
                                    (
                                        format!("已添加规则库：{}", src.name),
                                        format!("已添加但首次拉取失败：{err}"),
                                        Tone::Warning,
                                    )
                                } else {
                                    (
                                        format!("已添加规则库：{}", src.name),
                                        format!("已解析 {} 条广告域名", src.domain_count),
                                        Tone::Success,
                                    )
                                };
                                let mut title = title;
                                let mut tone = tone;
                                let can_apply = hcfg.enabled
                                    && src.last_error.is_none()
                                    && (sysinfo::is_elevated()
                                        || (hcfg.engine
                                            == crate::guard::hosts::DomainGuardEngine::LocalDns
                                            && !hcfg.dns_takeover_system));
                                if can_apply {
                                    match crate::guard::apply_dns(&mut hcfg) {
                                        Ok(msg) => desc.push_str(&format!(" · {msg}")),
                                        Err(e) => {
                                            if guard_error_was_superseded(&e) {
                                                return GuardTaskDone::superseded();
                                            }
                                            title = format!("规则库已添加，但应用失败：{}", src.name);
                                            desc.push_str(&format!(" · {e}"));
                                            tone = Tone::Danger;
                                        }
                                    }
                                }
                                let mut done = GuardTaskDone::ok(title, Some(desc), tone);
                                done.clear_source_inputs = true;
                                done.patch.append_sources.push(src);
                                done
                            }
                            Err(e) => GuardTaskDone::failed("添加规则库失败", e),
                        }
                    });
                }
                DrawerAction::GuardApplyHosts => {
                    self.spawn_guard_hosts_task(move || {
                        let mut hcfg = crate::guard::hosts::load_config();
                        match crate::guard::apply_dns(&mut hcfg) {
                            Ok(msg) => GuardTaskDone::ok(msg, None, Tone::Success),
                            Err(e) => GuardTaskDone::failed("应用域名过滤失败", e),
                        }
                    });
                }
                DrawerAction::GuardClearHosts => {
                    self.spawn_guard_hosts_task(move || {
                        let mut hcfg = crate::guard::hosts::load_config();
                        match crate::guard::clear_guard(&mut hcfg) {
                            Ok(msg) => {
                                let mut done = GuardTaskDone::ok(
                                    "已关闭并还原域名过滤",
                                    Some(msg),
                                    Tone::Success,
                                );
                                // 成功时 clear_guard 已核验并落盘 enabled=false，用真实意图校准开关。
                                done.patch.set_enabled = Some(crate::guard::hosts::load_config().enabled);
                                done
                            }
                            Err(e) => {
                                if guard_error_was_superseded(&e) {
                                    return GuardTaskDone::superseded();
                                }
                                let mut done = GuardTaskDone::failed("关闭守护/还原未完成", e);
                                // 失败时不清开关：以磁盘仍保留的真实意图为准（失败不得声称关闭）。
                                done.patch.set_enabled = Some(crate::guard::hosts::load_config().enabled);
                                done
                            }
                        }
                    });
                }
                DrawerAction::GuardEmergencyRestoreDns => {
                    self.spawn_guard_hosts_task(move || {
                        let mut hcfg = crate::guard::hosts::load_config();
                        // 紧急恢复只走一次安全入口：协调器内部取消在途/退避并调用一次 emergency_restore_dns，
                        // 不先 stop，也不在外层再 save_config。
                        match crate::guard::emergency_restore(&mut hcfg) {
                            Ok(report) => {
                                let incomplete = report.failed > 0 || report.pending_backup;
                                let mut done = if incomplete {
                                    let title = if report.restored == 0 && report.failed == 0 {
                                        "恢复未完成：仍有待恢复的 DNS 备份".to_string()
                                    } else if report.failed > 0 {
                                        format!(
                                            "紧急恢复部分完成：已恢复 {} 张，失败 {} 张",
                                            report.restored, report.failed
                                        )
                                    } else {
                                        format!(
                                            "已恢复 {} 张，仍有待恢复的 DNS 备份",
                                            report.restored
                                        )
                                    };
                                    let mut desc = format!(
                                        "已恢复 {} 张 · 失败 {} 张{}",
                                        report.restored,
                                        report.failed,
                                        if report.pending_backup { " · 仍有待恢复备份" } else { "" }
                                    );
                                    desc.push_str("；未完成的备份已保留，请查看守护页状态后重试。");
                                    GuardTaskDone::ok(title, Some(desc), Tone::Danger)
                                } else if report.restored == 0 {
                                    // 0/0/false 也可能是“仅监听实例无备份”：协调器已补一次安全停止并关闭守护，
                                    // 不能提示成“什么都没发生”。
                                    GuardTaskDone::ok(
                                        "未发现待恢复的网卡 DNS 备份",
                                        Some("本地 DNS 已安全停止，守护已关闭；未改动任何网卡或系统 DNS 设置。".to_string()),
                                        Tone::Neutral,
                                    )
                                } else {
                                    GuardTaskDone::ok(
                                        format!("已恢复 {} 张网卡 DNS 的原始设置", report.restored),
                                        Some("已取消在途启动/重载与退避，并刷新系统解析缓存。".to_string()),
                                        Tone::Success,
                                    )
                                };
                                done.patch.set_enabled =
                                    Some(crate::guard::hosts::load_config().enabled);
                                done
                            }
                            Err(e) => {
                                if guard_error_was_superseded(&e) {
                                    return GuardTaskDone::superseded();
                                }
                                let mut done = GuardTaskDone::failed("紧急恢复网卡 DNS 未完成", e);
                                done.patch.set_enabled =
                                    Some(crate::guard::hosts::load_config().enabled);
                                done
                            }
                        }
                    });
                }
                DrawerAction::GuardWhitelistBlockedDomain(domain) => {
                    self.spawn_guard_hosts_task(move || {
                        let mut hcfg = crate::guard::hosts::load_config();
                        let rule = format!("@@||{domain}^");
                        let added = if !hcfg.user_rules.iter().any(|r| r.eq_ignore_ascii_case(&rule)) {
                            hcfg.user_rules.push(rule.clone());
                            true
                        } else {
                            false
                        };
                        if let Err(e) = crate::guard::save_intent(&hcfg) {
                            return GuardTaskDone::failed("保存白名单失败", e);
                        }
                        let mut done = if hcfg.enabled {
                            match crate::guard::apply_dns(&mut hcfg) {
                                Ok(msg) => GuardTaskDone::ok(
                                    format!("已放行 {domain}"),
                                    Some(msg),
                                    Tone::Success,
                                ),
                                Err(e) => {
                                    if guard_error_was_superseded(&e) {
                                        return GuardTaskDone::superseded();
                                    }
                                    GuardTaskDone::ok(
                                        format!("已写入白名单，但热重载未完成：{domain}"),
                                        Some(e),
                                        Tone::Warning,
                                    )
                                }
                            }
                        } else {
                            GuardTaskDone::ok(
                                format!("已加入域名白名单：{domain}"),
                                None,
                                Tone::Success,
                            )
                        };
                        if added {
                            done.patch.add_user_rule = Some(rule);
                        }
                        done
                    });
                }
                DrawerAction::GuardResetStats => {
                    let p_res = crate::guard::popup::reset_stats();
                    let d_res = crate::guard::dns::reset_stats();
                    match (p_res, d_res) {
                        (Ok(()), Ok(())) => {
                            // 只刷新运行态快照；不重载/覆盖守护草稿，保留未提交编辑。
                            self.snap.guard = crate::guard::snapshot();
                            let _ = ui.toast("已清零弹窗与 DNS 拦截计数").tone(Tone::Neutral);
                        }
                        (Err(e), _) | (_, Err(e)) => {
                            let _ = ui
                                .toast("清零计数失败")
                                .description(e)
                                .tone(Tone::Danger);
                        }
                    }
                }
                DrawerAction::CheckUpdatesNow => {
                    self.spawn_update_check(true);
                }
                DrawerAction::InstallUpdateNow(info) => {
                    self.spawn_update_install(*info);
                }
                DrawerAction::OpenReleaseUrl(url) => {
                    if let Err(e) = main_window::open_release_url(&url) {
                        let _ = ui.toast("打开链接失败").description(e).tone(Tone::Danger);
                    }
                }
                DrawerAction::Toast { title, desc, tone } => {
                    let mut toast = ui.toast(title).tone(tone);
                    if let Some(d) = desc {
                        toast = toast.description(d);
                    }
                    drop(toast);
                }
            }
        }
    }
}

fn compact_meter_row(
    ui: &mut Ui<'_>,
    label: &str,
    used_bytes: u64,
    total_bytes: u64,
    percent: f64,
    animated_frac: f32,
    color: cpui::Color,
) {
    ui.column().w_fill().gap(4).children(|ui| {
        ui.row().w_fill().justify_between().items_center().children(|ui| {
            ui.text(label).text_sm().muted();
            ui.text(format!(
                "{} / {}  ({:.0}%)",
                format_bytes(used_bytes),
                format_bytes(total_bytes),
                percent
            ))
            .text_sm()
            .mono();
        });
        draw_slim_meter(ui, animated_frac, color);
    });
}

fn dock_trigger(
    ui: &mut Ui<'_>,
    icon: IconName,
    title: &str,
    status: &str,
    dot_color: cpui::Color,
    pulse: bool,
) -> bool {
    let t = ui.theme();
    let (_, resp) = ui
        .column()
        .w_fill()
        .px(10)
        .py(8)
        .gap(4)
        .rounded_md()
        .bg(t.background.alpha(0.55))
        .border(1, t.border.alpha(0.6))
        .hover(|s: Style| s.bg(t.muted).border(1, t.border_strong))
        .active(|s: Style| s.bg(t.secondary))
        .children_with_response(|ui| {
            ui.row().w_fill().justify_between().items_center().children(|ui| {
                ui.icon(icon).size(15).text_color(t.foreground);
                draw_status_dot(ui, dot_color, pulse);
            });
            ui.text(title).text_sm().font_medium().truncate();
            ui.text(status).text_sm().muted().truncate();
        });
    if resp.hovered() {
        ui.set_cursor(CursorIcon::Pointer);
    }
    resp.clicked()
}

fn build_window_options(appearance: UiAppearance, always_on_top: bool, visible: bool) -> Options {
    let is_zh = locale::current_language()
        .to_ascii_lowercase()
        .contains("chinese");
    Options::new("MemTide")
        .size(548, 558)
        .min_size(500, 528)
        .centered()
        .resizable(true)
        .decorations(false)
        .always_on_top(always_on_top)
        .visible(visible)
        .appearance(appearance.to_cpui())
        .themes(light_theme(), dark_theme())
        .locale(if is_zh { Locale::zh_cn() } else { Locale::en() })
        .font(FontSpec::Name("Segoe UI".into()))
        .font(FontSpec::Name("Microsoft YaHei UI".into()))
        .mono_font(FontSpec::Name("Cascadia Mono".into()))
        .mono_font(FontSpec::Name("Consolas".into()))
        .app_id("MemTide.Desktop")
}

/// GUI 主入口：后台托盘模式启动 `cpui` 事件循环，由 `App::update` 控制显隐与优雅退出。
pub fn run() -> i32 {
    let start_min = config::get_bool("IsStartMinimized", false) || main_window::arg_minimized();
    let app = MemTideApp::new(start_min, false);
    let opts = build_window_options(app.cfg.appearance, app.cfg.always_on_top, !start_min);
    match cpui::run_in_background(opts, app) {
        Ok(()) => 0,
        Err(e) => {
            crate::log::error(&format!("cpui run failed: {e}"));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cpui::{Context, Offscreen};

    fn dump_shots_dir() -> Option<std::path::PathBuf> {
        std::env::var_os("MEMTIDE_DUMP_SHOTS")
            .or_else(|| std::env::var_os("MEMREDUCT_DUMP_SHOTS"))
            .map(std::path::PathBuf::from)
    }

    #[test]
    fn clean_feedback_reports_five_metrics_and_partial_failures_honestly() {
        let out = CleanOutcome {
            ok: false,
            executed: true,
            no_op: false,
            status: CleanStatus::Partial,
            profile_label: "极限回收".into(),
            physical_freed_bytes: 512 * 1024 * 1024,
            ws_reclaimed_bytes: 384 * 1024 * 1024,
            system_commit_delta_bytes: -64 * 1024 * 1024,
            target_private_commit_delta_bytes: -32 * 1024 * 1024,
            page_fault_delta: 42,
            trims_ok: 1,
            trims_skipped: 1,
            trims_failed: 1,
            trim_details: vec![
                "chrome.exe (PID 101) · 成功 · Win32=0 · 工作集 120 MB→35 MB".into(),
                "server.exe (PID 202) · 策略跳过：受保护进程 · Win32=— · 工作集 未知→未知".into(),
                "game.exe (PID 303) · 失败：EmptyWorkingSet 被拒绝 · Win32=5 · 工作集 80 MB→未知".into(),
            ],
            coop_ok: 1,
            coop_failed: 0,
            kernel_ok: 6,
            kernel_skipped: 2,
            kernel_skip_reason: Some("recently_cleaned".into()),
            kernel_failures: 1,
            auto_skipped: None,
            error: None,
            duration_ms: 812,
            ..CleanOutcome::default()
        };
        let fb = format_clean_feedback(&out);
        assert!(fb.headline.contains("物理释放"));
        assert!(fb.headline.contains("工作集回落"));
        assert!(fb.headline.contains("修剪失败 1"));
        assert!(fb.headline.contains("内核失败 1"));
        assert!(!fb.headline.contains("策略跳过"), "跳过不得混入失败后缀: {}", fb.headline);
        let d = fb.detail.as_deref().expect("detail metrics");
        assert!(d.contains("系统提交 -"));
        assert!(d.contains("进程私有提交 -"));
        assert!(d.contains("缺页 +42"));
        assert!(d.contains("修剪成功 1 · 策略跳过 1 · 失败 1"), "detail: {d}");
        assert!(d.contains("内核成功 6 · 内核跳过 2 · 内核失败 1"), "detail: {d}");
        assert_eq!(fb.tone, Tone::Warning);
        assert_eq!((fb.trims_ok, fb.trims_skipped, fb.trims_failed), (1, 1, 1));
        let reason = fb.kernel_skip_reason.as_ref().expect("正常去重原因应映射为中文");
        assert_eq!(reason.class, KernelSkipClass::Normal);
        assert!(!reason.needs_attention());
        assert!(reason.label.contains("最近已完成内核清理") && reason.label.contains("去重"), "{}", reason.label);
        assert_eq!(fb.trim_attempts(), 3);
        assert_eq!(fb.trim_details.len(), 3, "逐项明细应原样保留给 UI 展开");
        assert!(fb.trim_details[1].contains("未知"));
        assert!(fb.trim_details[1].contains("Win32=—"));
        assert!(!fb.expanded, "新反馈默认折叠，由点击展开");
    }

    #[test]
    fn clean_feedback_pure_skips_are_neutral_and_never_claim_success() {
        let out = CleanOutcome {
            // 引擎最终语义：全跳过时 ok=false / executed=false / status=Skipped；UI 不得因此误报为失败。
            ok: false,
            executed: false,
            no_op: false,
            status: CleanStatus::Skipped,
            profile_label: "日常".into(),
            trims_ok: 0,
            trims_skipped: 4,
            trims_failed: 0,
            trim_details: vec![
                "a.exe (PID 11) · 策略跳过：低于最小工作集 · Win32=— · 工作集 未知→未知".into(),
                "b.exe (PID 12) · 策略跳过：受保护进程 · Win32=— · 工作集 未知→未知".into(),
                "c.exe (PID 13) · 策略跳过：回涨冷却中 · Win32=— · 工作集 未知→未知".into(),
                "d.exe (PID 14) · 策略跳过：预览冻结上限更低 · Win32=— · 工作集 未知→未知".into(),
            ],
            kernel_ok: 0,
            kernel_skipped: 3,
            kernel_skip_reason: Some("recently_cleaned".into()),
            kernel_failures: 0,
            duration_ms: 21,
            ..CleanOutcome::default()
        };
        let fb = format_clean_feedback(&out);
        assert_eq!(fb.tone, Tone::Neutral, "纯跳过既不是失败也不是成功");
        assert!(!fb.headline.contains("物理释放"), "跳过不得伪装成释放成功: {}", fb.headline);
        assert!(!fb.headline.contains("清理成功"), "{}", fb.headline);
        assert!(
            !fb.headline.contains("清理未成功") && !fb.headline.contains("失败"),
            "全跳过不得误报为失败: {}",
            fb.headline
        );
        assert!(fb.headline.contains("策略跳过 4 项修剪"), "{}", fb.headline);
        assert!(fb.headline.contains("内核清理跳过 3 项"), "{}", fb.headline);
        assert!(fb.headline.contains("未实际清理"), "{}", fb.headline);
        let d = fb.detail.as_deref().expect("detail metrics");
        assert!(d.contains("修剪成功 0 · 策略跳过 4 · 失败 0"), "detail: {d}");
        assert!(d.contains("内核成功 0 · 内核跳过 3 · 内核失败 0"), "detail: {d}");
        assert_eq!(fb.trim_attempts(), 4);
        assert_eq!(fb.trim_details.len(), 4);
        assert!(fb.trim_details.iter().all(|l| l.contains("未知")));
        let reason = fb.kernel_skip_reason.as_ref().expect("正常去重原因");
        assert_eq!(reason.class, KernelSkipClass::Normal);
        assert!(!reason.needs_attention());
        assert!(reason.label.contains("最近已完成内核清理"), "{}", reason.label);
    }

    #[test]
    fn clean_feedback_real_failures_never_report_success_even_with_ok_flag() {
        let out = CleanOutcome {
            ok: false,
            executed: true,
            no_op: false,
            status: CleanStatus::Failed,
            profile_label: "游戏".into(),
            trims_ok: 0,
            trims_skipped: 0,
            trims_failed: 2,
            trim_details: vec![
                "a.exe (PID 21) · 失败：EmptyWorkingSet 拒绝访问 · Win32=5 · 工作集 90 MB→未知".into(),
                "b.exe (PID 22) · 失败：进程已退出或身份变化 · Win32=1168 · 工作集 未知→未知".into(),
            ],
            kernel_ok: 0,
            kernel_skipped: 0,
            kernel_failures: 1,
            duration_ms: 33,
            ..CleanOutcome::default()
        };
        let fb = format_clean_feedback(&out);
        assert_eq!(fb.tone, Tone::Warning);
        assert!(fb.headline.contains("清理未成功"), "{}", fb.headline);
        assert!(fb.headline.contains("修剪失败 2"), "{}", fb.headline);
        assert!(fb.headline.contains("内核失败 1"), "{}", fb.headline);
        assert!(!fb.headline.contains("物理释放"), "全失败不得包装成释放成功: {}", fb.headline);
        let d = fb.detail.as_deref().expect("detail metrics");
        assert!(d.contains("修剪成功 0 · 策略跳过 0 · 失败 2"), "detail: {d}");
        assert!(d.contains("内核成功 0 · 内核跳过 0 · 内核失败 1"), "detail: {d}");
        assert_eq!(fb.trim_details.len(), 2);

        // 反例：即便引擎误把部分失败标成 ok=true / Ok，非零失败计数仍必须触发警示且列出失败。
        let mut partial = out.clone();
        partial.ok = true;
        partial.status = CleanStatus::Ok;
        partial.trims_ok = 1;
        partial.trims_failed = 1;
        partial.kernel_failures = 0;
        partial.trim_details = vec![
            "ok.exe (PID 23) · 成功 · Win32=0 · 工作集 70 MB→40 MB".into(),
            "bad.exe (PID 24) · 失败：EmptyWorkingSet 拒绝访问 · Win32=5 · 工作集 80 MB→未知".into(),
        ];
        let fb = format_clean_feedback(&partial);
        assert_eq!(fb.tone, Tone::Warning, "部分失败不得显示为成功");
        assert!(fb.headline.contains("修剪失败 1"), "{}", fb.headline);
        let d = fb.detail.as_deref().expect("detail metrics");
        assert!(d.contains("修剪成功 1 · 策略跳过 0 · 失败 1"), "detail: {d}");
    }

    #[test]
    fn clean_feedback_kernel_skip_reason_distinguishes_coordination_from_normal_skips() {
        let kernel_only = |reason: Option<&str>| CleanOutcome {
            // 与引擎最终语义一致：纯跳过写入 ok=false / executed=false / status=Skipped。
            ok: false,
            executed: false,
            no_op: false,
            status: CleanStatus::Skipped,
            profile_label: "日常".into(),
            kernel_ok: 0,
            kernel_skipped: 3,
            kernel_skip_reason: reason.map(str::to_string),
            kernel_failures: 0,
            duration_ms: 11,
            ..CleanOutcome::default()
        };

        // 正常并发占用（busy）：资料齐全但纯跳过，中性不告警。
        let fb = format_clean_feedback(&kernel_only(Some("busy")));
        assert_eq!(fb.tone, Tone::Neutral);
        assert!(fb.headline.contains("内核清理跳过 3 项"), "{}", fb.headline);
        assert!(!fb.headline.contains("清理未成功") && !fb.headline.contains("失败"));
        let reason = fb.kernel_skip_reason.as_ref().expect("busy 原因");
        assert_eq!(reason.class, KernelSkipClass::Normal);
        assert!(!reason.needs_attention());
        assert!(reason.label.contains("另一会话正在清理内核"), "{}", reason.label);

        // 权限受限与两类协调不可用：必须与正常去重区分，用警示色+原因提示；
        // 但计数仍是内核跳过 3 / 内核失败 0，标题不能写成「清理未成功」或「失败」。
        for (code, needle) in [
            ("access_denied", "协调权限不足"),
            ("gate_unavailable", "跨会话协调不可用"),
            ("state_unavailable", "跨会话共享状态不可用"),
        ] {
            let fb = format_clean_feedback(&kernel_only(Some(code)));
            assert_eq!(fb.tone, Tone::Warning, "{code} 应提示而非绿色成功或普通中性");
            assert!(!fb.headline.contains("清理未成功"), "{code}: {}", fb.headline);
            assert!(!fb.headline.contains("失败"), "{code} 全跳过不得误报为失败: {}", fb.headline);
            assert!(fb.headline.contains("内核清理跳过 3 项"), "{code}: {}", fb.headline);
            assert!(fb.headline.contains("未实际清理"), "{code}: {}", fb.headline);
            let d = fb.detail.as_deref().expect("detail metrics");
            assert!(d.contains("内核成功 0 · 内核跳过 3 · 内核失败 0"), "{code}: {d}");
            let reason = fb.kernel_skip_reason.as_ref().expect("reason mapped");
            assert_eq!(reason.class, KernelSkipClass::Coordination, "{code}");
            assert!(reason.needs_attention(), "{code}");
            assert!(reason.label.contains(needle), "{code}: {}", reason.label);
        }

        // 反例：即使有其他进程修剪成功且 ok=true，协调权限受限也不能呈现普通绿色成功，但不得伪造失败数。
        let mut partial = kernel_only(Some("access_denied"));
        partial.ok = true;
        partial.executed = true;
        partial.status = CleanStatus::Ok;
        partial.trims_ok = 1;
        partial.trim_details = vec![
            "ok.exe (PID 31) · 成功：EmptyWorkingSet · Win32=0 · 工作集 64 MB→8 MB".into(),
        ];
        let fb = format_clean_feedback(&partial);
        assert_eq!(fb.tone, Tone::Warning);
        assert!(fb.headline.contains("物理释放"), "{}", fb.headline);
        assert!(!fb.headline.contains("失败"), "协调受限不计真实失败: {}", fb.headline);
        let d = fb.detail.as_deref().expect("detail metrics");
        assert!(d.contains("修剪成功 1 · 策略跳过 0 · 失败 0"), "detail: {d}");
        assert!(d.contains("内核成功 0 · 内核跳过 3 · 内核失败 0"), "detail: {d}");
        assert_eq!(fb.kernel_skip_reason.as_ref().map(|r| r.class), Some(KernelSkipClass::Coordination));

        // 未知/未来新增码：不得当成功，原样提示为未知原因。
        let fb = format_clean_feedback(&kernel_only(Some("future_state_gate")));
        assert_eq!(fb.tone, Tone::Warning);
        assert!(!fb.headline.contains("清理未成功"), "{}", fb.headline);
        let reason = fb.kernel_skip_reason.as_ref().expect("unknown reason");
        assert_eq!(reason.class, KernelSkipClass::Unknown);
        assert!(reason.needs_attention());
        assert!(reason.label.contains("未知原因") && reason.label.contains("future_state_gate"), "{}", reason.label);
        let cleaned = map_kernel_skip_reason(1, Some("future\ncode")).expect("sanitized unknown");
        assert!(!cleaned.label.contains('\n') && cleaned.label.contains("futurecode"), "{}", cleaned.label);

        // skipped>0 但 reason=None：引擎约定为版本门控 STATUS_NOT_SUPPORTED，属正常跳过，不是失败。
        let fb = format_clean_feedback(&kernel_only(None));
        assert_eq!(fb.tone, Tone::Neutral);
        assert!(!fb.headline.contains("清理未成功") && !fb.headline.contains("失败"));
        let reason = fb.kernel_skip_reason.as_ref().expect("版本门控说明");
        assert_eq!(reason.class, KernelSkipClass::Normal);
        assert!(reason.label.contains("系统版本"), "{}", reason.label);
        assert!(map_kernel_skip_reason(0, None).is_none(), "无跳过不应显示原因");
    }

    #[test]
    fn clean_feedback_actual_success_with_kernel_skip_stays_success_but_counts_skip_separately() {
        let out = CleanOutcome {
            ok: true,
            executed: true,
            no_op: false,
            status: CleanStatus::Ok,
            profile_label: "日常".into(),
            trims_ok: 1,
            trims_skipped: 0,
            trims_failed: 0,
            trim_details: vec![
                "a.exe (PID 31) · 成功：EmptyWorkingSet · Win32=0 · 工作集 64 MB→8 MB".into(),
            ],
            kernel_ok: 5,
            kernel_skipped: 1,
            kernel_skip_reason: Some("busy".into()),
            kernel_failures: 0,
            duration_ms: 17,
            ..CleanOutcome::default()
        };
        let fb = format_clean_feedback(&out);
        assert_eq!(fb.tone, Tone::Success);
        assert!(fb.headline.contains("物理释放"), "{}", fb.headline);
        assert!(!fb.headline.contains("失败"));
        let d = fb.detail.as_deref().expect("detail metrics");
        assert!(d.contains("修剪成功 1 · 策略跳过 0 · 失败 0"), "detail: {d}");
        assert!(d.contains("内核成功 5 · 内核跳过 1 · 内核失败 0"), "detail: {d}");
        let reason = fb.kernel_skip_reason.as_ref().expect("并发占用原因");
        assert_eq!(reason.class, KernelSkipClass::Normal);
        assert!(reason.label.contains("另一会话正在清理内核"), "{}", reason.label);
    }

    fn write_bmp(path: &std::path::Path, w: u32, h: u32, pixels: &[u32]) {
        use std::io::Write;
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
        if let Ok(mut f) = std::fs::File::create(path) {
            let _ = f.write_all(&buf);
        }
    }

    #[test]
    fn offscreen_renders_main_and_all_drawer_tabs_cleanly() {
        crate::config::init();
        crate::locale::init();
        let fonts = build_window_options(UiAppearance::Dark, false, false).fonts;
        let dump_dir = dump_shots_dir();
        let scale = if dump_dir.is_some() { 2.0 } else { 1.0 };
        let mut target =
            Offscreen::with_fonts(548.0, 558.0, scale, &fonts).expect("offscreen renderer");
        let dark_static = cpui::Theme { motion: 0.0, ..dark_theme() };
        let light_static = cpui::Theme { motion: 0.0, ..light_theme() };
        let mut ctx = Context::new(dark_static);
        ctx.set_themes(light_static, dark_static);
        ctx.set_appearance(cpui::Appearance::Dark);
        ctx.set_locale(Locale::zh_cn());

        let mut app = MemTideApp::new(false, true);
        // 注入丰富示例历史曲线与状态，便于同时检验视觉层次
        app.history.clear();
        for i in 0..48 {
            let v = 54.0 + (i as f32 * 0.22).sin() * 6.5 + (i as f32 * 0.08);
            app.history.push_back(v.clamp(10.0, 95.0));
        }
        app.snap.protected_count = 4;
        app.snap.ai_busy_count = 1;
        app.snap.reclaimable_bytes = 1_320_000_000;
        app.snap.energy_status = "blacklist_and_all_but_whitelist".to_string();
        app.snap.energy_throttled_count = 11;
        app.snap.energy_whitelist_count = 27;
        app.snap.agent_listening = true;
        app.snap.token_ready = true;
        app.snap.guard.popup_enabled = true;
        app.snap.guard.popup_mode = crate::guard::popup::PopupGuardMode::Block;
        app.snap.guard.popup_blocked_total = 18;
        app.snap.guard.popup_blocked_today = 4;
        app.snap.guard.popup_blocked_session = 2;
        app.snap.guard.popup_hits_total = 25;
        app.snap.guard.popup_hits_today = 6;
        app.snap.guard.popup_hits_session = 3;
        app.snap.guard.hosts_enabled = true;
        app.snap.guard.domain_engine = crate::guard::hosts::DomainGuardEngine::LocalDns;
        app.snap.guard.hosts_active_domains = 326_540;
        app.snap.guard.hosts_sources_enabled = 4;
        app.snap.guard.dns_running = true;
        app.snap.guard.dns_listen_port = 53;
        app.snap.guard.dns_takeover_active = true;
        app.snap.guard.dns_loaded_raw_rules = 326_540;
        app.snap.guard.dns_loaded_pruned_roots = 198_420;
        app.snap.guard.dns_blocked_total = 1_284;
        app.snap.guard.dns_blocked_today = 142;
        app.snap.guard.dns_blocked_session = 37;
        app.snap.guard.dns_queries_total = 14_920;
        app.cfg.guard.popup_cfg.enabled = true;
        app.cfg.guard.popup_cfg.mode = crate::guard::popup::PopupGuardMode::Block;
        app.cfg.guard.hosts_cfg.enabled = true;
        app.cfg.guard.hosts_cfg.engine = crate::guard::hosts::DomainGuardEngine::LocalDns;
        app.cfg.energy_enable = true;
        app.cfg.agent_enable = true;

        if let Some(ref d) = dump_dir {
            let _ = std::fs::create_dir_all(d);
        }

        // 1) 主界面暗色渲染
        for _ in 0..3 {
            ctx.frame(&mut target, &mut app);
        }
        let snap = target.snapshot();
        assert_eq!(
            (snap.width, snap.height),
            ((548.0 * scale) as u32, (558.0 * scale) as u32)
        );
        assert_eq!(snap.pixels.len(), (snap.width * snap.height) as usize);
        if let Some(ref d) = dump_dir {
            write_bmp(&d.join("01_main_dark.bmp"), snap.width, snap.height, &snap.pixels);
        }

        // 2) 依次打开统一右滑总控抽屉的 5 个分类页并渲染
        for (idx, tab) in [
            DrawerKind::Rules,
            DrawerKind::Guard,
            DrawerKind::Energy,
            DrawerKind::Agent,
            DrawerKind::Prefs,
        ]
        .into_iter()
        .enumerate()
        {
            app.open_hub(tab);
            for _ in 0..3 {
                ctx.frame(&mut target, &mut app);
            }
            if let Some(ref d) = dump_dir {
                let s = target.snapshot();
                write_bmp(
                    &d.join(format!("0{}_drawer_{:?}.bmp", idx + 2, tab)),
                    s.width,
                    s.height,
                    &s.pixels,
                );
            }
        }

        // 3) 切换亮色主题，渲染主界面亮色 + 底部 Dry-Run 预览抽屉
        let mut ctx_light = Context::new(light_static);
        ctx_light.set_themes(light_static, dark_static);
        ctx_light.set_appearance(cpui::Appearance::Light);
        ctx_light.set_locale(Locale::zh_cn());
        app.cfg.appearance = UiAppearance::Light;
        app.pending_appearance = Some(UiAppearance::Light);
        app.pending_open_hub = None;
        for _ in 0..3 {
            ctx_light.frame(&mut target, &mut app);
        }
        if let Some(ref d) = dump_dir {
            let s = target.snapshot();
            write_bmp(&d.join("06_main_light.bmp"), s.width, s.height, &s.pixels);
        }

        app.plan_preview = Some(PlanSnapshot {
            profile: CleanProfile::default_for(ProfileId::Daily),
            profile_label: "日常".to_string(),
            kernel_actions: vec![
                "SystemFileCache".into(),
                "ModifiedFileCache".into(),
                "StandbyList".into(),
                "StandbyPriority0List".into(),
                "RegistryCache".into(),
                "CombineMemoryLists".into(),
            ],
            global_ws_bypasses_protection: false,
            auto_skip_reason: None,
            candidates: vec![
                policy::PlanCandidate {
                    pid: 4180,
                    creation_time: 1001,
                    name: "msedge.exe".into(),
                    class: "idle".into(),
                    ws_bytes: 310 * 1024 * 1024,
                    private_ws_bytes: 42 * 1024 * 1024,
                    shared_ratio_pct: 86.5,
                    trim_kind: Some(policy::TrimKind::SharedDominant),
                    cooperative: false,
                    cooperative_unload_models: false,
                },
                policy::PlanCandidate {
                    pid: 8824,
                    creation_time: 1002,
                    name: "electron.exe".into(),
                    class: "idle".into(),
                    ws_bytes: 164 * 1024 * 1024,
                    private_ws_bytes: 38 * 1024 * 1024,
                    shared_ratio_pct: 76.8,
                    trim_kind: Some(policy::TrimKind::SharedDominant),
                    cooperative: false,
                    cooperative_unload_models: false,
                },
            ],
            skipped_count: 14,
            bounce_skipped_count: 1,
            protected_count: 4,
            protected_names: vec!["llama-server.exe".into(), "ComfyUI".into()],
            estimated_reclaimable_bytes: 394 * 1024 * 1024,
            estimated_shared_bytes: 394 * 1024 * 1024,
        });
        app.pending_open_plan = true;
        for _ in 0..4 {
            ctx_light.frame(&mut target, &mut app);
        }
        if let Some(ref d) = dump_dir {
            let s = target.snapshot();
            write_bmp(&d.join("07_plan_drawer_light.bmp"), s.width, s.height, &s.pixels);
        }

        // 4) v0.3.1 专项视觉检查：旧版启动项迁移横幅 + Prefs 迁移卡片 + 0xFF 全局工作集风险提示
        app.cfg.legacy_startup = super::super::autostart::LegacyStartupReport {
            elevated_autorun: Some(super::super::autostart::LegacyEntry {
                label: "旧版高权限自启任务",
                name: "\\MemReductRs_ElevatedAutorun",
                target: "D:\\...\\memreduct-rs.exe -minimized".to_string(),
            }),
            skip_uac: Some(super::super::autostart::LegacyEntry {
                label: "旧版跳过 UAC 任务",
                name: "\\MemReductRs_SkipUAC",
                target: "D:\\...\\memreduct-rs.exe".to_string(),
            }),
            hkcu_run: None,
        };
        app.pending_open_plan = false;
        // 切回暗色并关闭抽屉，检查主屏顶部迁移提示条
        let mut ctx_v031 = Context::new(dark_static);
        ctx_v031.set_themes(light_static, dark_static);
        ctx_v031.set_appearance(cpui::Appearance::Dark);
        ctx_v031.set_locale(Locale::zh_cn());
        app.cfg.appearance = UiAppearance::Dark;
        app.pending_appearance = Some(UiAppearance::Dark);
        app.pending_open_hub = None;
        for _ in 0..3 {
            ctx_v031.frame(&mut target, &mut app);
        }
        if let Some(ref d) = dump_dir {
            let s = target.snapshot();
            write_bmp(&d.join("11_v031_main_legacy_banner.bmp"), s.width, s.height, &s.pixels);
        }
        // 打开 Prefs 抽屉，检查迁移卡片
        app.open_hub(DrawerKind::Prefs);
        for _ in 0..3 {
            ctx_v031.frame(&mut target, &mut app);
        }
        if let Some(ref d) = dump_dir {
            let s = target.snapshot();
            write_bmp(&d.join("12_v031_prefs_legacy_card.bmp"), s.width, s.height, &s.pixels);
        }
        // 打开 Rules 抽屉且勾选 0xFF（含全局工作集 + AI 保护），检查冲突警示
        app.cfg.store.active_profile_mut().kernel_mask = 0xFF;
        app.cfg.store.active_profile_mut().ai_protect_enable = true;
        app.open_hub(DrawerKind::Rules);
        for _ in 0..3 {
            ctx_v031.frame(&mut target, &mut app);
        }
        if let Some(ref d) = dump_dir {
            let s = target.snapshot();
            write_bmp(&d.join("13_v031_rules_ws_conflict.bmp"), s.width, s.height, &s.pixels);
        }
        // 打开 Plan Preview（global_ws_bypasses_protection = true），检查预览冲突警示
        if let Some(ref mut plan) = app.plan_preview {
            plan.global_ws_bypasses_protection = true;
            plan.profile.kernel_mask = 0xFF;
        }
        app.pending_open_hub = None;
        app.pending_open_plan = true;
        for _ in 0..4 {
            ctx_v031.frame(&mut target, &mut app);
        }
        if let Some(ref d) = dump_dir {
            let s = target.snapshot();
            write_bmp(&d.join("14_v031_plan_ws_conflict.bmp"), s.width, s.height, &s.pixels);
        }
    }

    #[test]
    fn legacy_banner_go_migrate_click_opens_prefs_drawer_immediately() {
        crate::config::init();
        crate::locale::init();
        let fonts = build_window_options(UiAppearance::Dark, false, false).fonts;
        let mut target = Offscreen::with_fonts(548.0, 558.0, 1.0, &fonts).expect("offscreen");
        let dark_static = cpui::Theme { motion: 0.0, ..dark_theme() };
        let light_static = cpui::Theme { motion: 0.0, ..light_theme() };
        let mut ctx = Context::new(dark_static);
        ctx.set_themes(light_static, dark_static);
        ctx.set_appearance(cpui::Appearance::Dark);
        ctx.set_locale(Locale::zh_cn());

        let mut app = MemTideApp::new(false, true);
        app.active_tab = DrawerKind::Rules;
        app.cfg.legacy_startup = super::super::autostart::LegacyStartupReport {
            elevated_autorun: Some(super::super::autostart::LegacyEntry {
                label: "旧版高权限自启任务",
                name: "\\MemReductRs_ElevatedAutorun",
                target: "D:\\...\\memreduct-rs.exe -minimized".to_string(),
            }),
            skip_uac: None,
            hkcu_run: None,
        };

        // 首帧排版稳定
        for _ in 0..2 {
            ctx.frame(&mut target, &mut app);
        }
        assert_eq!(app.active_tab, DrawerKind::Rules);

        // 模拟真实鼠标点击「去迁移」按钮（位于顶栏下方琥珀提示条右端，约 x=495, y=72）
        ctx.input.pointer = Some((495.0, 72.0));
        ctx.input.down = true;
        ctx.input.pressed = true;
        ctx.frame(&mut target, &mut app);
        ctx.input.pressed = false;
        ctx.input.down = false;
        ctx.input.released = true;
        ctx.frame(&mut target, &mut app);
        ctx.input.released = false;

        assert_eq!(
            app.active_tab,
            DrawerKind::Prefs,
            "clicking '去迁移' must switch active_tab to Prefs immediately"
        );
        assert!(
            app.pending_open_hub.is_none(),
            "HUB_SHEET_KEY must be opened on the exact same click frame without 1-frame delay"
        );
    }

    #[test]
    fn drawer_switches_sliders_and_tab_key_isolation_work_with_live_motion() {
        // 纯内存 CPUI 回归：仍用真实 live-motion 主题与真实布局；仅把帧时钟换成 Input.time 的受控单调时间，
        // 并用控件 Response 的真实布局矩形定位。禁止扫描式盲点标题，避免误触折叠动画把测试变成时序竞争。
        struct SheetHarness {
            tab: DrawerKind,
            open_once: bool,
            sw_prefs: bool,
            sw_rules: bool,
            slider_val: u32,
            prefs_switch_rect: cpui::Rect,
            rules_switch_rect: cpui::Rect,
            slider_rect: cpui::Rect,
            scroll_rect: cpui::Rect,
            scroll_offset: f32,
            scroll_viewport: f32,
            scroll_extent: f32,
            rules_strategy_body_seen: bool,
        }
        impl App for SheetHarness {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                if self.open_once {
                    self.open_once = false;
                    ui.open_dialog("test_hub_sheet");
                }
                ui.sheet("test_hub_sheet")
                    .side(cpui::Side::Right)
                    .size(416)
                    .title("测试抽屉")
                    .children(|ui| {
                        let tab_key = match self.tab {
                            DrawerKind::Rules => "tab_rules",
                            DrawerKind::Prefs => "tab_prefs",
                            _ => "tab_other",
                        };
                        ui.key(tab_key, |ui| {
                            let (_, scroll_response) = ui.scroll().fill().scrollbar_gutter().children_with_response(|ui| {
                                ui.column().w_fill().gap(10).pr(4).pb(12).children(|ui| match self.tab {
                                    DrawerKind::Prefs => {
                                        ui.collapsible("分组一").default_open(true).children(|ui| {
                                            let response = ui.switch(&mut self.sw_prefs, "偏好开关").response();
                                            self.prefs_switch_rect = response.rect();
                                        });
                                        ui.collapsible("折叠二").children(|ui| {
                                            ui.text("默认折叠");
                                        });
                                        ui.collapsible("折叠三").children(|ui| {
                                            ui.text("默认折叠");
                                        });
                                    }
                                    DrawerKind::Rules => {
                                        ui.collapsible("区域一").default_open(true).children(|ui| {
                                            for i in 0..14 {
                                                ui.text(format!("区域占位行 {i}"));
                                            }
                                        });
                                        // 若无 ui.key 隔离，此处会错误继承 Prefs「折叠二」的 false 状态！
                                        ui.collapsible("策略二").default_open(true).children(|ui| {
                                            self.rules_strategy_body_seen = true;
                                            let switch = ui.switch(&mut self.sw_rules, "规则开关").response();
                                            self.rules_switch_rect = switch.rect();
                                            let slider = ui.slider(&mut self.slider_val, 50..=98).step(1).response();
                                            self.slider_rect = slider.rect();
                                        });
                                    }
                                    _ => {}
                                });
                            });
                            self.scroll_rect = scroll_response.rect();
                            if let Some(metrics) = ui.scroll_metrics(&scroll_response) {
                                self.scroll_offset = metrics.offset;
                                self.scroll_viewport = metrics.viewport;
                                self.scroll_extent = metrics.extent;
                            }
                        });
                    });
            }
        }

        let fonts = build_window_options(UiAppearance::Dark, false, false).fonts;
        let rect_inside = |inner: cpui::Rect, outer: cpui::Rect| -> bool {
            inner.w > 0.0 && inner.h > 0.0
                && inner.x >= outer.x - 0.01 && inner.y >= outer.y - 0.01
                && inner.x + inner.w <= outer.x + outer.w + 0.01
                && inner.y + inner.h <= outer.y + outer.h + 0.01
        };
        let point_inside = |x: f32, y: f32, area: cpui::Rect| -> bool {
            x >= area.x && x <= area.x + area.w && y >= area.y && y <= area.y + area.h
        };
        // 三组固定帧间隔、真实滑块起终位置和滚动步长；全部由测试内置单调钟驱动，无 sleep。
        let cases = [(8_u64, 0.15_f32, 0.85_f32, 100.0_f32), (16, 0.25, 0.75, 120.0), (33, 0.30, 0.90, 150.0)];
        for (dt_ms, start_frac, end_frac, scroll_step) in cases {
            let mut target = Offscreen::with_fonts(548.0, 558.0, 1.0, &fonts).expect("offscreen");
            let mut ctx = Context::new(dark_theme());
            ctx.set_themes(light_theme(), dark_theme());
            ctx.set_appearance(cpui::Appearance::Dark);
            ctx.set_locale(Locale::zh_cn());
            let mut h = SheetHarness {
                tab: DrawerKind::Prefs,
                open_once: true,
                sw_prefs: false,
                sw_rules: false,
                slider_val: 80,
                prefs_switch_rect: cpui::Rect::new(0.0, 0.0, 0.0, 0.0),
                rules_switch_rect: cpui::Rect::new(0.0, 0.0, 0.0, 0.0),
                slider_rect: cpui::Rect::new(0.0, 0.0, 0.0, 0.0),
                scroll_rect: cpui::Rect::new(0.0, 0.0, 0.0, 0.0),
                scroll_offset: 0.0,
                scroll_viewport: 0.0,
                scroll_extent: 0.0,
                rules_strategy_body_seen: false,
            };
            let base = std::time::Instant::now();
            let frame = |ctx: &mut Context, target: &mut Offscreen, h: &mut SheetHarness, at_ms: u64| {
                ctx.input.time = Some(base + std::time::Duration::from_millis(at_ms));
                ctx.frame(target, h);
            };
            let mut tick_ms = 0_u64;
            // 首帧 dt=0 启动 CPUI 过渡；其后每帧固定 dt_ms。累计受控时间 >=300ms，覆盖 0.14*(5/3)=233.3ms 入场。
            let warm_intervals = (300 + dt_ms - 1) / dt_ms;
            for _ in 0..=warm_intervals {
                frame(&mut ctx, &mut target, &mut h, tick_ms);
                tick_ms += dt_ms;
            }
            assert!(rect_inside(h.prefs_switch_rect, h.scroll_rect), "warmup后 Prefs 开关应确实位于滚动可见区");
            let prefs_switch_rect = h.prefs_switch_rect;
            println!("[timing-ui] case dt_ms={dt_ms} warm_intervals={warm_intervals} warm_total_ms={} prefs_rect=({:.2},{:.2},{:.2},{:.2}) scroll_rect=({:.2},{:.2},{:.2},{:.2})",
                warm_intervals * dt_ms, prefs_switch_rect.x, prefs_switch_rect.y, prefs_switch_rect.w, prefs_switch_rect.h,
                h.scroll_rect.x, h.scroll_rect.y, h.scroll_rect.w, h.scroll_rect.h);

            // 1) 从真实布局矩形取中心点击 Prefs 开关，不做纵向扫描。
            let (px, py) = (prefs_switch_rect.x + prefs_switch_rect.w * 0.5, prefs_switch_rect.y + prefs_switch_rect.h * 0.5);
            assert!(point_inside(px, py, h.scroll_rect));
            ctx.input.pointer = Some((px, py));
            ctx.input.down = true;
            ctx.input.pressed = true;
            frame(&mut ctx, &mut target, &mut h, tick_ms);
            tick_ms += dt_ms;
            ctx.input.pressed = false;
            ctx.input.down = false;
            ctx.input.released = true;
            frame(&mut ctx, &mut target, &mut h, tick_ms);
            tick_ms += dt_ms;
            ctx.input.released = false;
            assert!(h.sw_prefs, "Prefs switch must toggle on click");
            assert!(!h.sw_rules, "点击 Prefs 开关不得串改 Rules 开关");

            // 2) 切到 Rules：验证「策略二」未被 Prefs「折叠二」串扰折叠；真实输入滚动应改变可见布局。
            h.tab = DrawerKind::Rules;
            h.rules_strategy_body_seen = false;
            for _ in 0..5 {
                frame(&mut ctx, &mut target, &mut h, tick_ms);
                tick_ms += dt_ms;
            }
            assert!(h.rules_strategy_body_seen, "切到 Rules 后「策略二」分组体必须仍在构建/展开");
            assert!(h.sw_prefs, "切页后 Prefs 开关状态应保持且不影响 Rules");
            assert!(!h.sw_rules, "Rules 开关在点击前应保持关闭");
            assert_eq!(h.scroll_offset, 0.0, "切页初始应从滚动起点布局");
            assert!(h.scroll_extent > h.scroll_viewport && h.scroll_viewport > 0.0, "Rules 长内容应真实溢出可滚动");
            let before_scroll_offset = h.scroll_offset;
            let before_rules_switch_rect = h.rules_switch_rect;
            let before_slider_rect = h.slider_rect;
            assert!(before_rules_switch_rect.w > 0.0 && before_rules_switch_rect.h > 0.0, "切页后应取得真实 Rules 开关矩形");
            assert!(before_slider_rect.w > 0.0 && before_slider_rect.h > 0.0, "切页后应取得真实滑块矩形");
            let (sx, sy) = (h.scroll_rect.x + h.scroll_rect.w * 0.5, h.scroll_rect.y + h.scroll_rect.h * 0.5);
            assert!(point_inside(sx, sy, h.scroll_rect));
            ctx.input.pointer = Some((sx, sy));
            for _ in 0..6 {
                ctx.input.scroll = scroll_step;
                frame(&mut ctx, &mut target, &mut h, tick_ms);
                tick_ms += dt_ms;
                ctx.input.scroll = 0.0;
                frame(&mut ctx, &mut target, &mut h, tick_ms);
                tick_ms += dt_ms;
            }
            for _ in 0..2 {
                frame(&mut ctx, &mut target, &mut h, tick_ms);
                tick_ms += dt_ms;
            }
            assert!(h.scroll_offset > before_scroll_offset, "真实 scroll 输入应推进滚动偏移");
            assert!(h.scroll_extent > h.scroll_viewport && h.scroll_viewport > 0.0, "滚动后仍应是同一可滚动 Rules 页");
            assert!(h.rules_switch_rect.y < before_rules_switch_rect.y - 0.5, "滚动必须改变 Rules 开关的实际布局纵坐标");
            assert!(h.slider_rect.y < before_slider_rect.y - 0.5, "滚动必须改变滑块的实际布局纵坐标");
            assert!(rect_inside(h.rules_switch_rect, h.scroll_rect), "滚动后 Rules 开关应完整落在可见区，不做盲坐标猜测");
            assert!(rect_inside(h.slider_rect, h.scroll_rect), "滚动后滑块应完整落在可见区，不做盲坐标猜测");
            println!("[timing-ui] case dt_ms={dt_ms} scroll_step={scroll_step} offset {before_scroll_offset:.2}->{:.2} extent={:.2} viewport={:.2} rules_switch_y {:.2}->{:.2} slider_y {:.2}->{:.2}",
                h.scroll_offset, h.scroll_extent, h.scroll_viewport, before_rules_switch_rect.y, h.rules_switch_rect.y, before_slider_rect.y, h.slider_rect.y);

            // 3) 从滚动后真实矩形取中心点击 Rules 开关；成功本身证明分组在切页后仍展开可交互。
            let rules_switch_rect = h.rules_switch_rect;
            let (rx, ry) = (rules_switch_rect.x + rules_switch_rect.w * 0.5, rules_switch_rect.y + rules_switch_rect.h * 0.5);
            assert!(point_inside(rx, ry, h.scroll_rect));
            ctx.input.pointer = Some((rx, ry));
            ctx.input.down = true;
            ctx.input.pressed = true;
            frame(&mut ctx, &mut target, &mut h, tick_ms);
            tick_ms += dt_ms;
            ctx.input.pressed = false;
            ctx.input.down = false;
            ctx.input.released = true;
            frame(&mut ctx, &mut target, &mut h, tick_ms);
            tick_ms += dt_ms;
            ctx.input.released = false;
            assert!(h.sw_rules, "Rules switch inside 2nd collapsible must remain expanded and respond after switching from Prefs");
            assert!(h.sw_prefs, "Rules 开关切换不得串改 Prefs 开关状态");
            assert!(h.rules_strategy_body_seen, "点击 Rules 开关后分组体仍应保持展开");

            // 4) 基于滚动后实际滑块矩形在可见区按下并拖动；不直接写 slider_val。
            let slider_rect = h.slider_rect;
            assert!(rect_inside(slider_rect, h.scroll_rect));
            let slider_y = slider_rect.y + slider_rect.h * 0.5;
            let (start_x, end_x) = (slider_rect.x + slider_rect.w * start_frac, slider_rect.x + slider_rect.w * end_frac);
            assert!(end_x > start_x, "拖动终点应在起点右侧");
            assert!(start_x > slider_rect.x && end_x < slider_rect.x + slider_rect.w, "起止点应位于实际滑块矩形内部");
            let before_drag = h.slider_val;
            assert_eq!(before_drag, 80, "拖动前应保持初值，未被扫描误写");
            ctx.input.pointer = Some((start_x, slider_y));
            ctx.input.down = true;
            ctx.input.pressed = true;
            frame(&mut ctx, &mut target, &mut h, tick_ms);
            tick_ms += dt_ms;
            ctx.input.pressed = false;
            let after_press = h.slider_val;
            assert_ne!(after_press, before_drag, "真实按下命中滑块应即时更新值");
            ctx.input.pointer = Some((end_x, slider_y));
            frame(&mut ctx, &mut target, &mut h, tick_ms);
            tick_ms += dt_ms;
            let after_move = h.slider_val;
            assert!(after_move > after_press, "按住并向右真实拖动应使值相对按下位置继续增大: {after_press} -> {after_move}");
            assert!((50..=98).contains(&after_move), "拖动结果应在滑块范围内");
            ctx.input.down = false;
            ctx.input.released = true;
            frame(&mut ctx, &mut target, &mut h, tick_ms);
            ctx.input.released = false;
            let final_val = h.slider_val;
            assert_eq!(final_val, after_move, "松开后应保持拖动到的值");
            assert_ne!(h.slider_val, 80, "Rules slider must respond to drag after scroll");
            println!("[timing-ui] case dt_ms={dt_ms} slider_rect=({:.2},{:.2},{:.2},{:.2}) drag_x={start_x:.2}->{end_x:.2} y={slider_y:.2} start_frac={start_frac} end_frac={end_frac} value {before_drag}->{after_press}->{after_move}->{final_val} switched prefs={} rules={}",
                slider_rect.x, slider_rect.y, slider_rect.w, slider_rect.h, h.sw_prefs, h.sw_rules);
        }
    }

    #[test]
    fn offscreen_renders_tray_menu_dark_light_and_tune_cleanly() {
        use super::super::tray_menu::{TRAY_MENU_H, TRAY_MENU_W, TrayMenuPage};

        struct TrayHarness {
            state: TrayMenuState,
            cfg: UiSettings,
            mem: sysinfo::MemoryInfo,
            snap: StatusSnapshot,
            main_open: bool,
        }
        impl App for TrayHarness {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                let mut acts = Vec::new();
                render_tray_menu(
                    ui,
                    &mut self.state,
                    &mut self.cfg,
                    &self.mem,
                    &self.snap,
                    self.main_open,
                    false,
                    true,
                    &mut acts,
                );
            }
        }

        crate::config::init();
        crate::locale::init();
        let fonts = build_window_options(UiAppearance::Dark, false, false).fonts;
        let dump_dir = dump_shots_dir();
        let scale = if dump_dir.is_some() { 2.0 } else { 1.0 };
        let mut target = Offscreen::with_fonts(TRAY_MENU_W, TRAY_MENU_H, scale, &fonts)
            .expect("tray offscreen");
        let dark_static = cpui::Theme { motion: 0.0, ..dark_theme() };
        let light_static = cpui::Theme { motion: 0.0, ..light_theme() };

        let mut h = TrayHarness {
            state: TrayMenuState::new(TrayAnchor::IconRect {
                left: 1824,
                top: 1040,
                right: 1856,
                bottom: 1080,
            }),
            cfg: UiSettings::load_with_tasks(false),
            mem: sysinfo::memory_info(),
            snap: StatusSnapshot {
                elevated: true,
                ai_busy_count: 1,
                energy_status: "blacklist_and_all_but_whitelist".into(),
                energy_throttled_count: 9,
                agent_listening: true,
                guard: crate::guard::GuardSnapshot {
                    popup_enabled: true,
                    popup_blocked_total: 18,
                    hosts_enabled: true,
                    domain_engine: crate::guard::hosts::DomainGuardEngine::LocalDns,
                    dns_running: true,
                    dns_listen_port: 53,
                    dns_takeover_active: true,
                    dns_blocked_total: 1_284,
                    dns_blocked_today: 142,
                    ..crate::guard::GuardSnapshot::default()
                },
                ..StatusSnapshot::default()
            },
            main_open: false,
        };
        h.cfg.energy_enable = true;
        h.cfg.energy_paused = false;
        h.cfg.agent_enable = true;

        if let Some(ref d) = dump_dir {
            let _ = std::fs::create_dir_all(d);
        }

        // 1) 暗色托盘主浮窗
        let mut ctx_dark = Context::new(dark_static);
        ctx_dark.set_themes(light_static, dark_static);
        ctx_dark.set_appearance(cpui::Appearance::Dark);
        ctx_dark.set_locale(Locale::zh_cn());
        for _ in 0..3 {
            ctx_dark.frame(&mut target, &mut h);
        }
        let s1 = target.snapshot();
        assert_eq!(
            (s1.width, s1.height),
            ((TRAY_MENU_W * scale) as u32, (TRAY_MENU_H * scale) as u32)
        );
        if let Some(ref d) = dump_dir {
            write_bmp(&d.join("08_tray_menu_dark.bmp"), s1.width, s1.height, &s1.pixels);
        }

        // 2) 暗色内联快捷调参子页（8 区域 + 私有页开关 + 水位/间隔快捷档）
        h.state.page = TrayMenuPage::QuickTune;
        for _ in 0..3 {
            ctx_dark.frame(&mut target, &mut h);
        }
        if let Some(ref d) = dump_dir {
            let s = target.snapshot();
            write_bmp(&d.join("10_tray_menu_tune_dark.bmp"), s.width, s.height, &s.pixels);
        }

        // 3) 亮色 Porcelain 托盘主浮窗
        h.state.page = TrayMenuPage::Main;
        h.main_open = true;
        let mut ctx_light = Context::new(light_static);
        ctx_light.set_themes(light_static, dark_static);
        ctx_light.set_appearance(cpui::Appearance::Light);
        ctx_light.set_locale(Locale::zh_cn());
        for _ in 0..3 {
            ctx_light.frame(&mut target, &mut h);
        }
        if let Some(ref d) = dump_dir {
            let s = target.snapshot();
            write_bmp(&d.join("09_tray_menu_light.bmp"), s.width, s.height, &s.pixels);
        }
    }

    /// 三轮审计 P2-06 回归 #11（UI 反馈层）：
    /// 空操作（NoOp）不得宣称释放成功，必须返回明确「无可清理项」中性反馈。
    #[test]
    fn v032_noop_clean_feedback_never_claims_success() {
        let out = CleanOutcome {
            ok: true,
            executed: false,
            no_op: true,
            status: CleanStatus::NoOp,
            profile_label: "日常".into(),
            ..CleanOutcome::default()
        };
        let fb = format_clean_feedback(&out);
        assert!(fb.headline.contains("无可清理项"), "got: {}", fb.headline);
        assert!(!fb.headline.contains("物理释放"), "空操作不得伪装成释放成功");
        assert!(fb.detail.as_deref().is_some_and(|d| d.contains("未执行")));
        assert_eq!(fb.tone, Tone::Neutral);
        assert_eq!(fb.trim_attempts(), 0);
        assert!(fb.trim_details.is_empty(), "无候选时不应凭空生成逐项明细");
    }

    /// 反馈条交互回归：摘要与明细在原位文档流内；点击「逐项明细」才展开，可再次点击收起。
    /// 不触达任何真实清理路径，只驱动离屏渲染的反馈条组件。
    #[test]
    fn clean_feedback_banner_click_expands_and_collapses_details_in_place() {
        struct FeedbackHarness {
            fb: CleanFeedback,
        }
        impl App for FeedbackHarness {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                ui.column().w_fill().p(12).children(|ui| {
                    render_clean_feedback_banner(ui, &mut self.fb);
                });
            }
        }

        crate::config::init();
        crate::locale::init();
        let fonts = build_window_options(UiAppearance::Dark, false, false).fonts;
        let mut target = Offscreen::with_fonts(548.0, 460.0, 1.0, &fonts).expect("offscreen");
        let dark_static = cpui::Theme { motion: 0.0, ..dark_theme() };
        let light_static = cpui::Theme { motion: 0.0, ..light_theme() };
        let mut ctx = Context::new(dark_static);
        ctx.set_themes(light_static, dark_static);
        ctx.set_appearance(cpui::Appearance::Dark);
        ctx.set_locale(Locale::zh_cn());

        let out = CleanOutcome {
            ok: false,
            executed: true,
            no_op: false,
            status: CleanStatus::Partial,
            profile_label: "极限回收".into(),
            physical_freed_bytes: 320 * 1024 * 1024,
            ws_reclaimed_bytes: 256 * 1024 * 1024,
            trims_ok: 2,
            trims_skipped: 2,
            trims_failed: 1,
            trim_details: vec![
                "game.exe (PID 4101) · 成功：EmptyWorkingSet · Win32=0 · 工作集 120 MB→24 MB".into(),
                "browser.exe (PID 5102) · 成功：EmptyWorkingSet · Win32=0 · 工作集 210 MB→96 MB".into(),
                "server.exe (PID 6103) · 策略跳过：受保护进程 · Win32=— · 工作集 未知→未知".into(),
                "cache.exe (PID 7104) · 策略跳过：低于最小工作集阈值 · Win32=— · 工作集 未知→未知".into(),
                "denied.exe (PID 8105) · 失败：EmptyWorkingSet 拒绝访问 · Win32=5 · 工作集 90 MB→未知".into(),
            ],
            kernel_ok: 4,
            kernel_skipped: 2,
            kernel_skip_reason: Some("recently_cleaned".into()),
            kernel_failures: 1,
            duration_ms: 650,
            ..CleanOutcome::default()
        };
        let mut h = FeedbackHarness { fb: format_clean_feedback(&out) };
        for _ in 0..3 {
            ctx.frame(&mut target, &mut h);
        }
        assert!(!h.fb.expanded, "反馈条默认收起，不遮挡操作");
        if let Some(ref d) = dump_shots_dir() {
            let _ = std::fs::create_dir_all(d);
            let s = target.snapshot();
            write_bmp(&d.join("feedback_collapsed.bmp"), s.width, s.height, &s.pixels);
        }

        // 反馈条内只有折叠标题可交互；逐点寻找标题的命中行后点击展开。
        let mut hit = None;
        'search: for x in [80u16, 140, 200, 260] {
            for y in (10..300).step_by(4) {
                ctx.input.pointer = Some((x as f32, y as f32));
                ctx.input.down = true;
                ctx.input.pressed = true;
                ctx.frame(&mut target, &mut h);
                ctx.input.pressed = false;
                ctx.input.down = false;
                ctx.input.released = true;
                ctx.frame(&mut target, &mut h);
                ctx.input.released = false;
                if h.fb.expanded {
                    hit = Some((x, y));
                    break 'search;
                }
            }
        }
        let (hit_x, hit_y) = hit.expect("点击逐项明细标题应展开");
        for _ in 0..3 {
            ctx.frame(&mut target, &mut h);
        }
        assert!(h.fb.expanded, "展开状态应跨帧保持");
        assert_eq!(h.fb.trim_details.len(), 5, "全部逐项行保留，含未知工作集与失败码");
        let snap = target.snapshot();
        assert_eq!((snap.width, snap.height), (548, 460));
        assert_eq!(snap.pixels.len(), 548 * 460);
        if let Some(ref d) = dump_shots_dir() {
            write_bmp(&d.join("feedback_expanded.bmp"), snap.width, snap.height, &snap.pixels);
        }

        // 同一标题再次点击应收起，不能只能展开不能关闭。
        ctx.input.pointer = Some((hit_x as f32, hit_y as f32));
        ctx.input.down = true;
        ctx.input.pressed = true;
        ctx.frame(&mut target, &mut h);
        ctx.input.pressed = false;
        ctx.input.down = false;
        ctx.input.released = true;
        ctx.frame(&mut target, &mut h);
        ctx.input.released = false;
        for _ in 0..2 {
            ctx.frame(&mut target, &mut h);
        }
        assert!(!h.fb.expanded, "再次点击应原地收起逐项明细");

        // 内核跳过原因截图对照：正常去重（中性） vs 协调权限不足（警示但内核失败为 0，不写清理未成功/失败）。
        let kernel_only = |reason: &str| CleanOutcome {
            ok: false,
            executed: false,
            no_op: false,
            status: CleanStatus::Skipped,
            profile_label: "日常".into(),
            kernel_ok: 0,
            kernel_skipped: 3,
            kernel_skip_reason: Some(reason.into()),
            kernel_failures: 0,
            duration_ms: 12,
            ..CleanOutcome::default()
        };
        for (reason, file, expect_tone, needle) in [
            (
                "recently_cleaned",
                "feedback_kernel_dedup.bmp",
                Tone::Neutral,
                "最近已完成内核清理",
            ),
            (
                "access_denied",
                "feedback_kernel_coordination.bmp",
                Tone::Warning,
                "协调权限不足",
            ),
        ] {
            h.fb = format_clean_feedback(&kernel_only(reason));
            for _ in 0..3 {
                ctx.frame(&mut target, &mut h);
            }
            assert_eq!(h.fb.tone, expect_tone, "{reason}");
            let view = h.fb.kernel_skip_reason.as_ref().expect("kernel skip reason");
            assert!(view.label.contains(needle), "{reason}: {}", view.label);
            assert!(
                !h.fb.headline.contains("清理未成功") && !h.fb.headline.contains("失败"),
                "{reason}: {}",
                h.fb.headline
            );
            if let Some(ref d) = dump_shots_dir() {
                let s = target.snapshot();
                write_bmp(&d.join(file), s.width, s.height, &s.pixels);
            }
        }
    }

    /// 三轮审计 P2-01/P2-02/切页持久化 回归 #6/#8/#12：
    /// 1) `UiSettings::apply_task_statuses` 遇 `QueryError` 时保留上次可信开关状态，绝不误翻为关闭；
    /// 2) 抽屉切换标签页后再变更场景开关，落盘与重读完全一致；
    /// 3) 保存失败时 `profile_save_error` 必须明确记录错误，绝不静默假装成功。
    #[test]
    fn v032_drawer_tab_switch_persistence_save_error_and_task_query_error() {
        use crate::ui::autostart::TaskStatus;

        let mut cfg = UiSettings::load_with_tasks(false);
        // 1) TaskStatus 四态保护：开启后遇到 QueryError 必须保持原开关值并暴露状态未知
        cfg.apply_task_statuses(TaskStatus::Enabled, TaskStatus::Enabled);
        assert!(cfg.elevated_autorun);
        assert!(cfg.skip_uac);
        cfg.apply_task_statuses(
            TaskStatus::QueryError("RPC 不可用".into()),
            TaskStatus::Mismatch("计划任务已被禁用".into()),
        );
        assert!(cfg.elevated_autorun, "QueryError 时必须保留上次可信开启态，绝不静默翻成关闭");
        assert_eq!(cfg.elevated_autorun_status.badge_label(), "状态未知");
        assert!(!cfg.skip_uac, "Mismatch(禁用) 绝不显示为开启");
        assert_eq!(cfg.skip_uac_status.badge_label(), "配置不一致");

        // 2) 抽屉切页后变更策略开关 → 写入沙箱路径 → 重读完全一致（回归 #12）
        let dir = std::env::temp_dir().join(format!(
            "memtide_ui_persist_{}_{}",
            std::process::id(),
            crate::proc_util::unix_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("profiles.json");

        let fonts = build_window_options(UiAppearance::Dark, false, false).fonts;
        let mut target = Offscreen::with_fonts(548.0, 558.0, 1.0, &fonts).expect("offscreen");
        let dark_static = cpui::Theme { motion: 0.0, ..dark_theme() };
        let mut ctx = Context::new(dark_static);
        let mut app = MemTideApp::new(false, true);
        app.cfg.apply_task_statuses(
            TaskStatus::QueryError("测试查询失败".into()),
            TaskStatus::Mismatch("测试任务禁用".into()),
        );
        // 先切到 Rules → Energy → Prefs → 切回 Rules，验证跨页渲染稳定无 panic/串扰
        for tab in [DrawerKind::Rules, DrawerKind::Energy, DrawerKind::Prefs, DrawerKind::Rules] {
            app.open_hub(tab);
            ctx.frame(&mut target, &mut app);
        }
        // 切页后再修改核心策略开关并持久化到临时文件
        app.cfg.store.active = ProfileId::AiWork;
        let p = app.cfg.store.active_profile_mut();
        p.auto_interval_enable = true;
        p.auto_interval_minutes = 45;
        p.cooperative_unload_models = true;
        p.trim_allow_private = true;
        app.cfg.persist_profiles_to_path(&file_path).expect("sandbox save ok");
        assert!(app.cfg.profile_save_error.is_none());

        let rep = profiles::load_store_from_path(&file_path, None);
        assert!(rep.warning.is_none());
        assert_eq!(rep.store.active, ProfileId::AiWork);
        let rp = rep.store.active_profile();
        assert!(rp.auto_interval_enable);
        assert_eq!(rp.auto_interval_minutes, 45);
        assert!(rp.cooperative_unload_models);
        assert!(rp.trim_allow_private);

        // 3) 保存到不可替换路径时必须返回 Err 且设置 profile_save_error（回归 #6）
        let blocked = dir.join("blocked_dir");
        std::fs::create_dir_all(&blocked).unwrap();
        let err = app.cfg.persist_profiles_to_path(&blocked).expect_err("must report save error");
        assert!(!err.is_empty());
        assert_eq!(app.cfg.profile_save_error.as_deref(), Some(err.as_str()));

        // 验证带错误横幅的 Rules 抽屉与带 GitHub 更新卡片的 Prefs 抽屉在离屏下渲染稳定
        app.open_hub(DrawerKind::Rules);
        ctx.frame(&mut target, &mut app);
        app.cfg.update_state = crate::update::UpdateCheckState::UpdateAvailable {
            checked_at_unix: 1_798_660_000,
            info: crate::update::ReleaseInfo {
                tag_name: "v0.9.0".into(),
                version: "0.9.0".into(),
                title: "MemTide v0.9.0".into(),
                html_url: "https://github.com/txjyt0599-cell/memtide/releases/tag/v0.9.0".into(),
                published_date: "2026-12-31".into(),
                summary: "• 新增 GitHub 更新检测\n• 固定主程序名 memtide.exe".into(),
                exe_asset_name: Some("memtide.exe".into()),
                exe_download_url: Some(
                    "https://github.com/txjyt0599-cell/memtide/releases/download/v0.9.0/memtide.exe"
                        .into(),
                ),
                exe_sha256: None,
                sha256sums_url: None,
                zip_download_url: None,
                via_redirect_fallback: false,
            },
        };
        app.open_hub(DrawerKind::Prefs);
        ctx.frame(&mut target, &mut app);
        // 再验证下载中进度卡在离屏下渲染稳定
        if let crate::update::UpdateCheckState::UpdateAvailable { info, .. } =
            app.cfg.update_state.clone()
        {
            app.cfg.update_state = crate::update::UpdateCheckState::Downloading {
                info,
                downloaded_bytes: 2_400_000,
                total_bytes: Some(5_800_000),
            };
            ctx.frame(&mut target, &mut app);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
