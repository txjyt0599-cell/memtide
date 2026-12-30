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
        headline: String,
        detail: Option<String>,
        tone: Tone,
    },
    GuardPickTick(u8),
    GuardPickDone(Result<crate::guard::popup::WindowSnapshot, String>),
    GuardHostsDone {
        hosts_cfg: crate::guard::hosts::HostsGuardConfig,
        guard_snap: crate::guard::GuardSnapshot,
        clear_source_inputs: bool,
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

/// 将强类型 `CleanOutcome` 转换为诚实的五维反馈（明确区分物理内存可用增量、工作集回落与提交量变化，如实上报部分失败）。
fn format_clean_feedback(out: &CleanOutcome) -> (String, Option<String>, Tone) {
    if let Some(ref err) = out.error {
        let msg = match err.as_str() {
            "busy" => "上一次清理尚未结束，请稍候重试。".to_string(),
            "elevation_required" => "需要管理员权限才能执行清理。".to_string(),
            other => format!("清理未执行：{other}"),
        };
        return (msg, None, Tone::Warning);
    }
    if let Some(ref skip) = out.auto_skipped {
        return (format!("已按规则跳过：{skip}"), None, Tone::Warning);
    }
    if out.no_op || out.status == CleanStatus::NoOp {
        return (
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

    let headline = format!(
        "{}：物理释放 {} · 工作集回落 {}{}",
        out.profile_label,
        format_bytes(out.physical_freed_bytes),
        format_bytes(out.ws_reclaimed_bytes),
        fail_suffix,
    );

    let mut detail_parts = vec![
        format!("系统提交 {}", format_signed_bytes(out.system_commit_delta_bytes)),
        format!("修剪 {}/{}", out.trims_ok, out.trims_ok + out.trims_failed),
        format!("内核 {}/{}", out.kernel_ok, out.kernel_ok + out.kernel_failures),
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

    let tone = if !out.ok || !fail_parts.is_empty() {
        Tone::Warning
    } else {
        Tone::Success
    };
    (headline, Some(detail_parts.join(" · ")), tone)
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
    /// 主页紧凑最近清理反馈（标题 + 五维副行明细）。
    last_feedback: Option<(String, Option<String>, Tone, Instant)>,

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
            // 先落盘当前场景配置，提权重启后自动保留全部用户选择（不虚报重启后自动执行）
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
                let (headline, detail, tone) = format_clean_feedback(&out);
                if out.executed && config::get_bool("BalloonCleanResults", true) {
                    main_window::post_balloon(
                        "MemTide".to_string(),
                        headline.clone(),
                        false,
                    );
                }
                main_window::post_tray_refresh();
                let mem = sysinfo::memory_info();
                let snap = policy::ui_status();
                let _ = tx.send(WorkerEvent::Telemetry { mem, snap });
                let _ = tx.send(WorkerEvent::CleanFinished {
                    headline,
                    detail,
                    tone,
                });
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
                WorkerEvent::CleanFinished {
                    headline,
                    detail,
                    tone,
                } => {
                    self.cleaning = false;
                    self.last_feedback =
                        Some((headline.clone(), detail.clone(), tone, Instant::now()));
                    if self.main_window_open {
                        self.pending_toasts.push((headline, detail, tone));
                    }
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
                    hosts_cfg,
                    guard_snap,
                    clear_source_inputs,
                    title,
                    desc,
                    tone,
                } => {
                    self.cfg.guard.hosts_busy = false;
                    self.cfg.guard.hosts_cfg = hosts_cfg;
                    if clear_source_inputs {
                        self.cfg.guard.new_source_name.clear();
                        self.cfg.guard.new_source_location.clear();
                    }
                    self.snap.guard = guard_snap;
                    self.pending_toasts.push((title, desc, tone));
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

    fn spawn_guard_hosts_task(
        &mut self,
        task: impl FnOnce(
                crate::guard::hosts::HostsGuardConfig,
            ) -> (
                crate::guard::hosts::HostsGuardConfig,
                bool,
                String,
                Option<String>,
                Tone,
            ) + Send
            + 'static,
    ) {
        if self.cfg.guard.hosts_busy || self.headless {
            return;
        }
        self.cfg.guard.hosts_busy = true;
        let cur_cfg = self.cfg.guard.hosts_cfg.clone();
        let tx = self.worker_tx.clone();
        let waker = self.waker.clone();
        let _ = std::thread::Builder::new()
            .name("guard-hosts-worker".to_string())
            .spawn(move || {
                let (hosts_cfg, clear_source_inputs, title, desc, tone) = task(cur_cfg);
                let guard_snap = crate::guard::snapshot();
                let _ = tx.send(WorkerEvent::GuardHostsDone {
                    hosts_cfg,
                    guard_snap,
                    clear_source_inputs,
                    title,
                    desc,
                    tone,
                });
                if let Some(ref w) = waker {
                    w.wake();
                }
            });
    }

    fn open_hub(&mut self, kind: DrawerKind) {
        self.active_tab = kind;
        self.pending_open_hub = Some(kind);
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

        ui.column().w_fill().gap(6).children(|ui| {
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

        // 弹簧平滑物理内存与副进度条，清理瞬间顺滑回落
        let spring = Spring::critically_damped();
        let anim_phys = ui.spring_with("phys_pct", phys.percent_f as f32, spring);
        let anim_page = ui.spring_with("page_pct", (page.percent_f / 100.0) as f32, spring);
        let anim_cache = ui.spring_with("cache_pct", (cache.percent_f / 100.0) as f32, spring);

        ui.row()
            .w_fill()
            .p(16)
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
                ui.column().w_fill().gap(10).children(|ui| {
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

        ui.column().w_fill().gap(10).children(|ui| {
            // 实时状态 / 诚实五维清理结果反馈胶囊条
            if let Some((ref text, ref detail, tone, at)) = self.last_feedback
                && at.elapsed() < Duration::from_secs(120)
            {
                let banner_color = match tone {
                    Tone::Success => t.success,
                    Tone::Warning => t.warning,
                    Tone::Danger => t.danger,
                    _ => t.accent,
                };
                ui.column()
                    .w_fill()
                    .px(12)
                    .py(8)
                    .gap(2)
                    .rounded_md()
                    .bg(banner_color.alpha(0.10))
                    .border(1, banner_color.alpha(0.28))
                    .children(|ui| {
                        ui.row().gap(6).items_center().w_fill().children(|ui| {
                            draw_status_dot(ui, banner_color, false);
                            ui.text(text).text_sm().font_medium().text_color(banner_color).truncate();
                        });
                        if let Some(d) = detail {
                            ui.text(d).text_sm().mono().muted().truncate();
                        }
                    });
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
        let domain_on = g.hosts_enabled || g.dns_running;
        let is_dns = g.domain_engine == crate::guard::hosts::DomainGuardEngine::LocalDns;
        let (guard_sub, guard_dot, guard_active) = match (g.popup_enabled, domain_on) {
            (true, true) => {
                if is_dns {
                    (
                        format!("广{}·弹{}", fmt_cnt(g.dns_blocked_total), g.popup_blocked_total),
                        t.success,
                        true,
                    )
                } else {
                    (
                        format!("弹{}·{}", g.popup_blocked_total, fmt_k(g.hosts_active_domains)),
                        t.success,
                        true,
                    )
                }
            }
            (true, false) => {
                if g.popup_mode == crate::guard::popup::PopupGuardMode::Observe {
                    (format!("观察 {}", g.popup_hits_total), t.warning, true)
                } else {
                    (format!("已拦 {}", g.popup_blocked_total), t.success, true)
                }
            }
            (false, true) => {
                if is_dns {
                    if g.dns_running {
                        (
                            if g.dns_blocked_total > 0 {
                                format!("DNS {}", fmt_cnt(g.dns_blocked_total))
                            } else {
                                "DNS 运行".to_string()
                            },
                            t.success,
                            true,
                        )
                    } else {
                        ("DNS 待启".to_string(), t.warning, false)
                    }
                } else {
                    (fmt_k(g.hosts_active_domains), t.success, true)
                }
            }
            (false, false) => ("已关闭".to_string(), t.muted_foreground, false),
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
                ui.scroll().fill().children(|ui| {
                    ui.column()
                        .w_fill()
                        .px(14)
                        .py(if has_legacy { 10 } else { 14 })
                        .gap(if has_legacy { 8 } else { 12 })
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
                    self.spawn_guard_hosts_task(move |mut hcfg| {
                        let (ok_n, err_n, summary) =
                            crate::guard::hosts::refresh_enabled_sources(&mut hcfg);
                        if apply_after {
                            match crate::guard::hosts::apply_current_config(&mut hcfg) {
                                Ok(apply_msg) => (
                                    hcfg,
                                    false,
                                    "规则库已更新并生效".to_string(),
                                    Some(format!("{summary} · {apply_msg}")),
                                    if err_n == 0 { Tone::Success } else { Tone::Warning },
                                ),
                                Err(e) => (
                                    hcfg,
                                    false,
                                    "规则库已更新，但应用失败".to_string(),
                                    Some(format!("{summary} · {e}")),
                                    Tone::Danger,
                                ),
                            }
                        } else {
                            (
                                hcfg,
                                false,
                                summary,
                                if ok_n == 0 && err_n == 0 {
                                    Some("当前未勾选任何规则源。".to_string())
                                } else {
                                    None
                                },
                                if err_n == 0 { Tone::Success } else { Tone::Warning },
                            )
                        }
                    });
                }
                DrawerAction::GuardAddSource { name, location } => {
                    self.spawn_guard_hosts_task(move |mut hcfg| {
                        match crate::guard::hosts::add_custom_source(&mut hcfg, &name, &location) {
                            Ok(src) => {
                                let mut desc = if let Some(err) = &src.last_error {
                                    format!("已添加但首次拉取失败：{err}")
                                } else {
                                    format!("已解析 {} 条广告域名", src.domain_count)
                                };
                                let tone = if src.last_error.is_some() {
                                    Tone::Warning
                                } else {
                                    Tone::Success
                                };
                                let can_apply = hcfg.enabled
                                    && src.last_error.is_none()
                                    && (sysinfo::is_elevated()
                                        || (hcfg.engine
                                            == crate::guard::hosts::DomainGuardEngine::LocalDns
                                            && !hcfg.dns_takeover_system));
                                if can_apply
                                    && let Ok(msg) =
                                        crate::guard::hosts::apply_current_config(&mut hcfg)
                                {
                                    desc.push_str(&format!(" · {msg}"));
                                }
                                (hcfg, true, format!("已添加规则库：{}", src.name), Some(desc), tone)
                            }
                            Err(e) => (hcfg, false, "添加规则库失败".to_string(), Some(e), Tone::Danger),
                        }
                    });
                }
                DrawerAction::GuardApplyHosts => {
                    self.spawn_guard_hosts_task(move |mut hcfg| {
                        match crate::guard::hosts::apply_current_config(&mut hcfg) {
                            Ok(msg) => (
                                hcfg,
                                false,
                                msg,
                                None,
                                Tone::Success,
                            ),
                            Err(e) => (hcfg, false, "应用域名过滤失败".to_string(), Some(e), Tone::Danger),
                        }
                    });
                }
                DrawerAction::GuardClearHosts => {
                    self.spawn_guard_hosts_task(move |mut hcfg| {
                        match crate::guard::hosts::clear_and_restore_system_hosts(&mut hcfg) {
                            Ok(removed) => (
                                hcfg,
                                false,
                                format!("已清空 Hosts 托管段（移除 {removed} 条）"),
                                Some("段外用户自定义 Hosts 条目毫发无损，DNS 缓存已刷新。".to_string()),
                                Tone::Success,
                            ),
                            Err(e) => (hcfg, false, "还原 Hosts 失败".to_string(), Some(e), Tone::Danger),
                        }
                    });
                }
                DrawerAction::GuardEmergencyRestoreDns => {
                    self.spawn_guard_hosts_task(move |mut hcfg| {
                        crate::guard::dns::stop();
                        match crate::guard::dns::restore_system_dns_from_backup() {
                            Ok(cnt) => {
                                hcfg.enabled = false;
                                hcfg.last_apply_error = None;
                                let _ = crate::guard::hosts::save_config(&hcfg);
                                (
                                    hcfg,
                                    false,
                                    format!("已紧急恢复 {cnt} 张物理网卡 DNS"),
                                    Some("已停止本地 DNS 并刷新系统解析缓存。".to_string()),
                                    Tone::Success,
                                )
                            }
                            Err(e) => (
                                hcfg,
                                false,
                                "恢复网卡 DNS 失败".to_string(),
                                Some(e),
                                Tone::Danger,
                            ),
                        }
                    });
                }
                DrawerAction::GuardWhitelistBlockedDomain(domain) => {
                    self.spawn_guard_hosts_task(move |mut hcfg| {
                        let rule = format!("@@||{domain}^");
                        if !hcfg.user_rules.iter().any(|r| r.eq_ignore_ascii_case(&rule)) {
                            hcfg.user_rules.push(rule);
                        }
                        if let Err(e) = crate::guard::hosts::save_config(&hcfg) {
                            return (hcfg, false, "保存白名单失败".to_string(), Some(e), Tone::Danger);
                        }
                        if hcfg.enabled {
                            match crate::guard::hosts::apply_current_config(&mut hcfg) {
                                Ok(msg) => (
                                    hcfg,
                                    false,
                                    format!("已放行 {domain}"),
                                    Some(msg),
                                    Tone::Success,
                                ),
                                Err(e) => (
                                    hcfg,
                                    false,
                                    format!("已写入白名单，但热重载失败：{domain}"),
                                    Some(e),
                                    Tone::Warning,
                                ),
                            }
                        } else {
                            (
                                hcfg,
                                false,
                                format!("已加入域名白名单：{domain}"),
                                None,
                                Tone::Success,
                            )
                        }
                    });
                }
                DrawerAction::GuardResetStats => {
                    let p_res = crate::guard::popup::reset_stats();
                    let d_res = crate::guard::dns::reset_stats();
                    match (p_res, d_res) {
                        (Ok(()), Ok(())) => {
                            self.cfg.guard.popup_cfg = crate::guard::popup::load_config();
                            self.cfg.guard.hosts_cfg = crate::guard::hosts::load_config();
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
            trims_ok: 4,
            trims_failed: 1,
            coop_ok: 1,
            coop_failed: 0,
            kernel_ok: 6,
            kernel_failures: 1,
            auto_skipped: None,
            error: None,
            duration_ms: 812,
        };
        let (headline, detail, tone) = format_clean_feedback(&out);
        assert!(headline.contains("物理释放"));
        assert!(headline.contains("工作集回落"));
        assert!(headline.contains("修剪失败 1"));
        assert!(headline.contains("内核失败 1"));
        let d = detail.expect("detail metrics");
        assert!(d.contains("系统提交 -"));
        assert!(d.contains("进程私有提交 -"));
        assert!(d.contains("缺页 +42"));
        assert_eq!(tone, Tone::Warning);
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
                target: r"C:\Apps\MemReduct\memreduct-rs.exe -minimized".to_string(),
            }),
            skip_uac: Some(super::super::autostart::LegacyEntry {
                label: "旧版跳过 UAC 任务",
                name: "\\MemReductRs_SkipUAC",
                target: r"C:\Apps\MemReduct\memreduct-rs.exe".to_string(),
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
                target: r"C:\Apps\MemReduct\memreduct-rs.exe -minimized".to_string(),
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
        // 纯内存 CPUI 回归：验证 Sheet + ui.key 标签隔离 + ui.scroll + Collapsible + Switch + Slider
        // 在真实 motion 下点击开关、拖动滑块、拖动滚动条均即时响应，且跨标签切换绝不串扰折叠态。
        struct SheetHarness {
            tab: DrawerKind,
            open_once: bool,
            sw_prefs: bool,
            sw_rules: bool,
            slider_val: u32,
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
                            ui.scroll().fill().scrollbar_gutter().children(|ui| {
                                ui.column().w_fill().gap(10).pr(4).pb(12).children(|ui| match self.tab {
                                    DrawerKind::Prefs => {
                                        ui.collapsible("分组一").default_open(true).children(|ui| {
                                            ui.switch(&mut self.sw_prefs, "偏好开关");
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
                                            ui.switch(&mut self.sw_rules, "规则开关");
                                            ui.slider(&mut self.slider_val, 50..=98).step(1);
                                        });
                                    }
                                    _ => {}
                                });
                            });
                        });
                    });
            }
        }

        let fonts = build_window_options(UiAppearance::Dark, false, false).fonts;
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
        };
        for _ in 0..35 {
            ctx.frame(&mut target, &mut h);
            std::thread::sleep(std::time::Duration::from_millis(8));
        }

        // 1) 点击 Prefs 开关
        let mut hit_prefs = false;
        for y in (100..260).step_by(8) {
            ctx.input.pointer = Some((200.0, y as f32));
            ctx.input.down = true;
            ctx.input.pressed = true;
            ctx.frame(&mut target, &mut h);
            ctx.input.pressed = false;
            ctx.input.down = false;
            ctx.input.released = true;
            ctx.frame(&mut target, &mut h);
            ctx.input.released = false;
            if h.sw_prefs {
                hit_prefs = true;
                break;
            }
        }
        assert!(hit_prefs, "Prefs switch must toggle on click");

        // 2) 切到 Rules：验证「策略二」未被 Prefs「折叠二」串扰折叠，滚轮滚动后开关与滑块均生效
        h.tab = DrawerKind::Rules;
        for _ in 0..5 {
            ctx.frame(&mut target, &mut h);
        }
        ctx.input.pointer = Some((340.0, 300.0));
        for _ in 0..6 {
            ctx.input.scroll = 100.0;
            ctx.frame(&mut target, &mut h);
            ctx.input.scroll = 0.0;
            ctx.frame(&mut target, &mut h);
        }
        let mut hit_rules_sw_y = None;
        for y in (100..520).step_by(8) {
            ctx.input.pointer = Some((200.0, y as f32));
            ctx.input.down = true;
            ctx.input.pressed = true;
            ctx.frame(&mut target, &mut h);
            ctx.input.pressed = false;
            ctx.input.down = false;
            ctx.input.released = true;
            ctx.frame(&mut target, &mut h);
            ctx.input.released = false;
            if h.sw_rules {
                hit_rules_sw_y = Some(y);
                break;
            }
        }
        let sw_y = hit_rules_sw_y.expect(
            "Rules switch inside 2nd collapsible must remain expanded and respond after switching from Prefs",
        );

        let mut hit_slider = false;
        for y in ((sw_y + 12)..(sw_y + 64)).step_by(4) {
            ctx.input.pointer = Some((200.0, y as f32));
            ctx.input.down = true;
            ctx.input.pressed = true;
            ctx.frame(&mut target, &mut h);
            ctx.input.pressed = false;
            ctx.input.pointer = Some((430.0, y as f32));
            ctx.frame(&mut target, &mut h);
            ctx.input.down = false;
            ctx.input.released = true;
            ctx.frame(&mut target, &mut h);
            ctx.input.released = false;
            if h.slider_val != 80 {
                hit_slider = true;
                break;
            }
        }
        assert!(hit_slider, "Rules slider must respond to drag after scroll");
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

    /// UI 反馈回归：空操作（NoOp）不得宣称释放成功，必须返回明确「无可清理项」中性反馈。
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
        let (headline, detail, tone) = format_clean_feedback(&out);
        assert!(headline.contains("无可清理项"), "got: {headline}");
        assert!(!headline.contains("物理释放"), "空操作不得伪装成释放成功");
        assert!(detail.as_deref().is_some_and(|d| d.contains("未执行")));
        assert_eq!(tone, Tone::Neutral);
    }

    /// 抽屉持久化与任务四态回归：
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
