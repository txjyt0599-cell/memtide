//! 主题同步的 CPUI 托盘右键悬浮菜单（替代旧版 Win32 `TrackPopupMenu`）。
//!
//! 设计特点：
//! - 透明无边框置顶浮点窗（`skip_taskbar + transparent + always_on_top`），自带真圆角与柔和投影，
//!   自动跟随主界面 Moonlight Slate 深色 / Porcelain Daylight 浅色 / 系统外观；
//! - 顶栏实时展示物理内存百分比与迷你进度条，点击直达主窗；
//! - 一键按当前场景清理 + 4 场景瞬时切换（日常 / AI 工作 / 游戏 / 极限回收）+ EcoQoS 快捷开关；
//! - 内联「区域与自动策略」子页（8 项系统区域 + 水位/间隔快捷档位），无需跳出三级级联菜单；
//! - 失焦（点击桌面/任务栏/任意外部窗口）或按 `Esc` 立即关闭并销毁渲染表面，后台零额外内存残留。

use std::time::{Duration, Instant};

use cpui::raw_window_handle::{HasWindowHandle, RawWindowHandle};
use cpui::{BoxShadow, Color, CursorIcon, IconName, Key, Options, Style, Ui, Window};
use windows_sys::Win32::Foundation::{HWND, POINT, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromPoint,
};
use windows_sys::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetCursorPos, GetWindowRect, HWND_TOPMOST, SWP_NOACTIVATE, SWP_NOSIZE, SetForegroundWindow,
    SetWindowPos,
};

use crate::clean;
use crate::config;
use crate::policy::{self, StatusSnapshot};
use crate::profiles::ProfileId;
use crate::sysinfo;

use super::drawers::UiSettings;
use super::main_window::{self, DrawerKind};
use super::theme::{draw_brand_mark, draw_slim_meter, draw_status_dot, usage_color};
use super::util::format_bytes;

/// 托盘弹出卡片逻辑尺寸（含四周 10px 透明投影留白，内部卡片 304×532）。
pub const TRAY_MENU_W: f32 = 324.0;
pub const TRAY_MENU_H: f32 = 552.0;
const SHADOW_PAD: i32 = 10;

/// CPUI 托盘菜单独立窗口标识。
pub fn tray_menu_window() -> Window {
    Window::named("tray_menu")
}

/// 托盘浮窗内部页面（主面板 / 内联快速调参页，同窗无跳动切换）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrayMenuPage {
    #[default]
    Main,
    QuickTune,
}

/// 托盘弹窗锚点：优先使用 `Shell_NotifyIconGetRect` 返回的真实图标矩形，失败时回退鼠标物理坐标。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAnchor {
    IconRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    },
    Cursor(i32, i32),
}

impl TrayAnchor {
    /// 锚点中心物理坐标（用于定位目标显示器与水平轴心）。
    pub fn center(self) -> (i32, i32) {
        match self {
            Self::IconRect {
                left,
                top,
                right,
                bottom,
            } => (left + (right - left) / 2, top + (bottom - top) / 2),
            Self::Cursor(x, y) => (x, y),
        }
    }
}

/// 托盘浮窗单次弹出生命周期状态。
#[derive(Debug, Clone)]
pub struct TrayMenuState {
    pub anchor: TrayAnchor,
    pub page: TrayMenuPage,
    pub opened_at: Instant,
    pub seen_focus: bool,
    pub positioned: bool,
    pub foreground_nudged: bool,
}

impl TrayMenuState {
    pub fn new(anchor: TrayAnchor) -> Self {
        Self {
            anchor,
            page: TrayMenuPage::Main,
            opened_at: Instant::now(),
            seen_focus: false,
            positioned: false,
            foreground_nudged: false,
        }
    }
}

/// 托盘浮窗触发给主控层的动作。
#[derive(Debug, Clone)]
pub enum TrayMenuAction {
    Close,
    ShowMain,
    ToggleMain,
    OpenDrawer(DrawerKind),
    RunActiveProfileClean,
    ProfileChanged,
    EnergyToggled,
    RelaunchAdmin,
    Quit,
}

/// 构造托盘浮窗 `Options`（按托盘图标锚点所在显示器预估逻辑坐标，避免跨屏闪跳）。
pub fn build_tray_menu_options(anchor: TrayAnchor) -> Options {
    let (lx, ly) = initial_popup_pos_logical(anchor, TRAY_MENU_W, TRAY_MENU_H);
    Options::new("MemTide Tray Menu")
        .size(TRAY_MENU_W, TRAY_MENU_H)
        .position(lx, ly)
        .resizable(false)
        .decorations(false)
        .transparent(true)
        .always_on_top(true)
        .skip_taskbar(true)
        .focused(true)
        .visible(true)
}

/// 物理像素精算：基于真实图标矩形（或鼠标回退坐标）将浮窗居中悬停在托盘图标正上方，
/// 并严格钳制在目标显示器工作区内（完整支持副屏负坐标、混合 DPI、自动隐藏任务栏与 Win11 `^` 折叠托盘）。
pub fn compute_popup_pos_phys(
    anchor: TrayAnchor,
    win_w: i32,
    win_h: i32,
    work: (i32, i32, i32, i32), // (left, top, right, bottom)
    margin: i32,
    shadow_pad: i32,
) -> (i32, i32) {
    let (cx, cy) = anchor.center();
    let (anchor_top, anchor_bottom) = match anchor {
        TrayAnchor::IconRect { top, bottom, .. } => (top, bottom),
        TrayAnchor::Cursor(_, y) => (y, y),
    };
    let (wl, wt, wr, wb) = work;
    let work_h = (wb - wt).max(1);

    // 水平：严格以托盘图标矩形中心（点击图标左侧/中央/右侧位置完全一致）为轴居中，贴边时向内钳制
    let prefer_left = cx - win_w / 2;

    // 垂直：
    // - 底部任务栏（anchor_bottom >= wb，或光标在任务栏区）：卡片可见底边稳稳悬停在任务栏/图标上沿上方 margin 处；
    // - 顶部任务栏（anchor_top <= wt）：卡片可见顶边稳稳悬停在任务栏/图标下沿下方 margin 处；
    // - 工作区内（Win11 折叠托盘 ^ 浮层、自动隐藏任务栏或左右侧任务栏）：优先在图标/光标上沿正上方弹出，空间不足则向下。
    let up_edge = anchor_top.min(wb);
    let down_edge = anchor_bottom.max(wt);
    let prefer_top = if anchor_bottom >= wb {
        up_edge - win_h + shadow_pad - margin
    } else if anchor_top <= wt {
        down_edge - shadow_pad + margin
    } else if up_edge - win_h + shadow_pad - margin >= wt - shadow_pad {
        up_edge - win_h + shadow_pad - margin
    } else if down_edge + win_h - shadow_pad + margin <= wb + shadow_pad {
        down_edge - shadow_pad + margin
    } else if cy - wt > work_h / 2 {
        wb - win_h + shadow_pad - margin
    } else {
        wt - shadow_pad + margin
    };

    let min_x = wl - shadow_pad + margin;
    let max_x = (wr - win_w + shadow_pad - margin).max(min_x);
    let min_y = wt - shadow_pad + margin;
    let max_y = (wb - win_h + shadow_pad - margin).max(min_y);

    (prefer_left.clamp(min_x, max_x), prefer_top.clamp(min_y, max_y))
}

fn monitor_work_and_scale(cursor_phys: (i32, i32)) -> ((i32, i32, i32, i32), f32) {
    let pt = POINT {
        x: cursor_phys.0,
        y: cursor_phys.1,
    };
    // SAFETY: MonitorFromPoint / GetMonitorInfoW / GetDpiForMonitor 均为只读 Win32 屏幕查询。
    unsafe {
        let hmon = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
        let mut mi: MONITORINFO = std::mem::zeroed();
        mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        let work = if !hmon.is_null() && GetMonitorInfoW(hmon, &mut mi) != 0 {
            (mi.rcWork.left, mi.rcWork.top, mi.rcWork.right, mi.rcWork.bottom)
        } else {
            (0, 0, 1920, 1040)
        };
        let mut dpi_x = 96u32;
        let mut dpi_y = 96u32;
        let scale = if !hmon.is_null()
            && GetDpiForMonitor(hmon, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y) == 0
            && dpi_x >= 96
        {
            dpi_x as f32 / 96.0
        } else {
            1.0
        };
        (work, scale)
    }
}

fn initial_popup_pos_logical(anchor: TrayAnchor, w_log: f32, h_log: f32) -> (f32, f32) {
    let (work, scale) = monitor_work_and_scale(anchor.center());
    let win_w = (w_log * scale).round() as i32;
    let win_h = (h_log * scale).round() as i32;
    let pad = (SHADOW_PAD as f32 * scale).round() as i32;
    let margin = (6.0 * scale).round() as i32;
    let (px, py) = compute_popup_pos_phys(anchor, win_w, win_h, work, margin, pad);
    (px as f32 / scale, py as f32 / scale)
}

/// 首帧精确对齐物理像素并夺取前台焦点（保证浮窗紧贴托盘图标上方，且失焦即关与 Esc 响应 100% 生效）。
fn sync_native_popup_window(ui: &Ui<'_>, state: &mut TrayMenuState) {
    let Ok(handle) = ui.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(win32) = handle.as_raw() else {
        return;
    };
    let hwnd = win32.hwnd.get() as HWND;
    if !state.positioned {
        state.positioned = true;
        // 兜底防误归零：若坐标异常未写入，实时读取鼠标位置而非落到左上角
        if state.anchor == TrayAnchor::Cursor(0, 0) {
            let mut pt = POINT { x: 0, y: 0 };
            // SAFETY: 只读查询当前光标位置。
            unsafe {
                if GetCursorPos(&mut pt) != 0 {
                    state.anchor = TrayAnchor::Cursor(pt.x, pt.y);
                }
            }
        }
        let (work, scale) = monitor_work_and_scale(state.anchor.center());
        let pad = (SHADOW_PAD as f32 * scale).round() as i32;
        let margin = (6.0 * scale).round() as i32;
        let mut rc = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        // SAFETY: hwnd 来自当前活动 CPUI 窗口；首帧在窗口 ShowWindow 前完成物理坐标精排，零闪烁。
        unsafe {
            let (w, h) = if GetWindowRect(hwnd, &mut rc) != 0
                && (rc.right - rc.left) > 32
                && (rc.bottom - rc.top) > 32
            {
                (rc.right - rc.left, rc.bottom - rc.top)
            } else {
                (
                    (TRAY_MENU_W * scale).round() as i32,
                    (TRAY_MENU_H * scale).round() as i32,
                )
            };
            let (px, py) = compute_popup_pos_phys(state.anchor, w, h, work, margin, pad);
            let _ = SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                px,
                py,
                0,
                0,
                SWP_NOSIZE | SWP_NOACTIVATE,
            );
        }
    }
    if !state.foreground_nudged {
        state.foreground_nudged = true;
        // SAFETY: 同一进程已由 tray-host 在 WM_RBUTTONUP 获得前台切换权，将焦点正式移交托盘浮窗。
        unsafe {
            let _ = SetForegroundWindow(hwnd);
        }
    }
}

/// 渲染 CPUI 主题化托盘右键悬浮菜单（同时支持真机窗口与 `cpui::Offscreen` 视觉测试）。
#[allow(clippy::too_many_arguments)]
pub fn render_tray_menu(
    ui: &mut Ui<'_>,
    state: &mut TrayMenuState,
    cfg: &mut UiSettings,
    mem: &sysinfo::MemoryInfo,
    snap: &StatusSnapshot,
    main_window_open: bool,
    cleaning: bool,
    headless: bool,
    actions: &mut Vec<TrayMenuAction>,
) {
    if !headless {
        sync_native_popup_window(ui, state);

        // Esc 立即收起
        if ui.key_pressed(Key::Escape) {
            actions.push(TrayMenuAction::Close);
            return;
        }
        // 失焦自动收起（带首次获焦判定 + 180ms 宽限，防止创建首帧误关）
        let focused = ui.window_focused();
        if focused {
            state.seen_focus = true;
        } else if state.seen_focus && state.opened_at.elapsed() >= Duration::from_millis(120) {
            actions.push(TrayMenuAction::Close);
            return;
        }
    }

    let t = ui.theme();
    let shadow = BoxShadow::new(14, t.shadow).offset(0, 5);

    // 外层透明容器留出 10px 阴影呼吸空间，内部绘制圆角悬浮卡片
    ui.column().fill().p(10).children(|ui| {
        ui.column()
            .fill()
            .p(12)
            .gap(8)
            .bg(t.surface)
            .border(1, t.border_strong)
            .rounded_lg()
            .box_shadow(shadow)
            .children(|ui| match state.page {
                TrayMenuPage::Main => {
                    render_main_page(ui, state, cfg, mem, snap, main_window_open, cleaning, actions);
                }
                TrayMenuPage::QuickTune => {
                    render_quick_tune_page(ui, state, cfg, snap.elevated, actions);
                }
            });
    });
}

#[allow(clippy::too_many_arguments)]
fn render_main_page(
    ui: &mut Ui<'_>,
    state: &mut TrayMenuState,
    cfg: &mut UiSettings,
    mem: &sysinfo::MemoryInfo,
    snap: &StatusSnapshot,
    main_window_open: bool,
    cleaning: bool,
    actions: &mut Vec<TrayMenuAction>,
) {
    let t = ui.theme();
    let phys = &mem.physical_memory;
    let pct = phys.percent_f as f32;
    let pct_color = usage_color(&t, pct, cfg.tray_warn_level, cfg.tray_danger_level);

    // 1) 顶部实时内存摘要卡（点击打开/聚焦主界面）
    let (_, header_resp) = ui
        .column()
        .w_fill()
        .px(10)
        .py(8)
        .gap(6)
        .rounded_md()
        .bg(t.background.alpha(0.65))
        .border(1, t.border.alpha(0.75))
        .hover(|s: Style| s.bg(t.muted).border(1, t.border_strong))
        .children_with_response(|ui| {
            ui.row().w_fill().items_center().justify_between().children(|ui| {
                ui.row().gap(6).items_center().children(|ui| {
                    draw_brand_mark(ui, pct, cfg.tray_warn_level, cfg.tray_danger_level);
                    ui.text("MemTide").font_semibold().text_sm();
                    ui.text(format!("v{}", policy::VERSION))
                        .text_sm()
                        .mono()
                        .muted();
                });
                ui.row().gap(4).items_center().children(|ui| {
                    ui.text(format!("{:.0}%", pct))
                        .font_semibold()
                        .mono()
                        .text_color(pct_color);
                    ui.icon(IconName::ArrowUpRight)
                        .size(13)
                        .text_color(t.muted_foreground);
                });
            });
            draw_slim_meter(ui, (pct / 100.0).clamp(0.0, 1.0), pct_color);
            ui.row().w_fill().justify_between().items_center().gap(6).children(|ui| {
                ui.text(format!(
                    "{} / {}",
                    format_bytes(phys.used_bytes),
                    format_bytes(phys.total_bytes)
                ))
                .text_sm()
                .mono()
                .muted()
                .truncate();
                ui.text(format!("可用 {}", format_bytes(phys.free_bytes)))
                    .text_sm()
                    .mono()
                    .text_color(t.success);
            });
        });
    if header_resp.hovered() {
        ui.set_cursor(CursorIcon::Pointer);
    }
    if header_resp.clicked() {
        actions.push(TrayMenuAction::ShowMain);
        actions.push(TrayMenuAction::Close);
    }

    // 2) 主 CTA：一键按当前场景清理（非提权诚实引导提权）
    let active_profile = cfg.store.active_profile().clone();
    let cta_label = if !snap.elevated {
        "提权运行（保留当前配置）".to_string()
    } else if cleaning {
        "正在清理…".to_string()
    } else {
        format!("立即清理 · {}", active_profile.id.label())
    };
    if ui
        .button(&cta_label)
        .icon(if snap.elevated {
            IconName::Zap
        } else {
            IconName::Shield
        })
        .primary()
        .w_fill()
        .loading(cleaning)
        .clicked()
    {
        if snap.elevated {
            actions.push(TrayMenuAction::RunActiveProfileClean);
        } else {
            actions.push(TrayMenuAction::RelaunchAdmin);
        }
        actions.push(TrayMenuAction::Close);
    }

    // 3) 4 场景瞬时切换器（点击立刻落盘生效，不关闭浮窗以便紧接点击清理）
    let prev = cfg.store.active;
    ui.segmented(&mut cfg.store.active)
        .small()
        .w_fill()
        .aria_label("切换清理场景")
        .children(|g| {
            for id in ProfileId::ALL {
                g.item(id, id.label());
            }
        });
    if cfg.store.active != prev {
        let _ = cfg.persist_profiles();
        actions.push(TrayMenuAction::ProfileChanged);
    }
    if let Some(ref err) = cfg.profile_save_error {
        ui.text(format!("⚠ 配置保存失败：{err}"))
            .text_sm()
            .text_color(t.danger)
            .truncate();
    }

    // 4) 两条高密度快捷行：区域/自动策略内联子页 + 后台节能快捷开关
    let p = cfg.store.active_profile();
    let auto_tag = match (p.auto_threshold_enable, p.auto_interval_enable) {
        (true, true) => format!("≥{}% / {}m", p.auto_threshold_percent, p.auto_interval_minutes),
        (true, false) => format!("≥{}%", p.auto_threshold_percent),
        (false, true) => format!("每 {}m", p.auto_interval_minutes),
        (false, false) => "自动关".to_string(),
    };
    let has_global_ws_conflict =
        (p.kernel_mask & clean::REDUCT_WORKINGSET) != 0 && p.ai_protect_enable;
    let tune_sub = if has_global_ws_conflict {
        format!("{}/8 区域 · ⚠ 含全局工作集（绕过AI保护）", p.enabled_region_count())
    } else {
        format!(
            "{}/8 区域 · {}{}",
            p.enabled_region_count(),
            auto_tag,
            if p.trim_allow_private { " · 含私有" } else { "" }
        )
    };
    if nav_row(
        ui,
        IconName::Layers,
        "区域与自动策略",
        &tune_sub,
        if has_global_ws_conflict { t.danger } else { t.accent },
        false,
    ) {
        state.page = TrayMenuPage::QuickTune;
    }

    // EcoQoS 后台节能行（行内直接暂停/恢复或一键启用）
    let (eco_label, eco_dot, eco_pulse) = if !cfg.energy_enable {
        ("未启用".to_string(), t.muted_foreground, false)
    } else if cfg.energy_paused {
        ("已暂停".to_string(), t.warning, false)
    } else if snap.energy_throttled_count > 0 {
        (format!("节流 {} 个", snap.energy_throttled_count), t.success, true)
    } else {
        ("运行中".to_string(), t.success, true)
    };
    let mut eco_running = cfg.energy_enable && !cfg.energy_paused;
    ui.row()
        .w_fill()
        .px(10)
        .py(7)
        .gap(8)
        .rounded_md()
        .bg(t.background.alpha(0.45))
        .border(1, t.border.alpha(0.65))
        .items_center()
        .justify_between()
        .children(|ui| {
            ui.row().gap(8).items_center().children(|ui| {
                ui.icon(IconName::Leaf).size(15).text_color(eco_dot);
                ui.column().gap(1).children(|ui| {
                    ui.text("后台节能 EcoQoS").text_sm().font_medium();
                    ui.row().gap(5).items_center().children(|ui| {
                        draw_status_dot(ui, eco_dot, eco_pulse);
                        ui.text(&eco_label).text_sm().muted();
                    });
                });
            });
            if ui
                .switch(&mut eco_running, "")
                .aria_label("切换后台节能 EcoQoS")
                .changed()
            {
                if !cfg.energy_enable {
                    cfg.energy_enable = true;
                    cfg.energy_paused = false;
                    config::set_bool("EnergyThrottleEnable", true);
                    config::set_bool("EnergyPaused", false);
                } else {
                    cfg.energy_paused = !eco_running;
                    config::set_bool("EnergyPaused", cfg.energy_paused);
                }
                actions.push(TrayMenuAction::EnergyToggled);
            }
        });

    // 4b) 轻量守护快捷入口（本地 DNS 广告过滤 / 轻量 Hosts + 桌面弹窗守护）
    // 与主窗底栏/守护抽屉共用同一派生：弹窗已启用时也必须暴露 DNS 失败，不拿旧拦截数亮绿。
    let g = &snap.guard;
    let ds = super::guard_drawer::domain_guard_status(g);
    let (guard_sub, guard_dot, guard_pulse) = if g.popup_enabled {
        match ds.kind {
            super::guard_drawer::DomainDisplayKind::DnsTakeover => (
                format!("DNS 拦 {} · 弹窗 {}", g.dns_blocked_total, g.popup_blocked_total),
                t.success,
                true,
            ),
            super::guard_drawer::DomainDisplayKind::DnsListening => (
                format!("仅监听 · 弹窗 {}", g.popup_blocked_total),
                t.accent,
                true,
            ),
            super::guard_drawer::DomainDisplayKind::HostsActive => (
                format!("弹窗 {} · {} 域", g.popup_blocked_total, g.hosts_active_domains),
                t.success,
                true,
            ),
            super::guard_drawer::DomainDisplayKind::Disabled => (
                format!("弹窗{} · 命中 {}", g.popup_mode.label(), g.popup_hits_total),
                if g.popup_mode == crate::guard::popup::PopupGuardMode::Observe {
                    t.warning
                } else {
                    t.success
                },
                true,
            ),
            // 新配置失败但旧服务仍在运行：托盘宽度允许明确写出两者，不隐藏故障也不冒充新配置生效。
            super::guard_drawer::DomainDisplayKind::DnsFailedOldRunning => (
                "新配置失败 · 旧配置运行".to_string(),
                ds.level.color(&t),
                false,
            ),
            // 待启动/启动中/停止中/故障/待恢复/Hosts 异常：短签明确显示，绝不为绿。
            _ => (ds.short.clone(), ds.level.color(&t), false),
        }
    } else {
        match ds.kind {
            super::guard_drawer::DomainDisplayKind::DnsTakeover => (
                format!("DNS 拦 {} · 今日 {}", g.dns_blocked_total, g.dns_blocked_today),
                t.success,
                true,
            ),
            super::guard_drawer::DomainDisplayKind::DnsListening => (
                format!("仅监听 :{} · 拦 {}", g.dns_listen_port, g.dns_blocked_total),
                t.accent,
                true,
            ),
            super::guard_drawer::DomainDisplayKind::HostsActive => (
                format!("Hosts 生效 {} 域", g.hosts_active_domains),
                t.success,
                false,
            ),
            super::guard_drawer::DomainDisplayKind::DnsFailedOldRunning => (
                "新配置失败 · 旧配置运行".to_string(),
                ds.level.color(&t),
                false,
            ),
            _ => (ds.short.clone(), ds.level.color(&t), false),
        }
    };
    if nav_row(
        ui,
        IconName::ShieldCheck,
        "轻量守护 · 防广告弹窗",
        &guard_sub,
        guard_dot,
        guard_pulse,
    ) {
        actions.push(TrayMenuAction::OpenDrawer(DrawerKind::Guard));
        actions.push(TrayMenuAction::Close);
    }

    // 5) 四个控制抽屉直达格（2×2 精致磁贴，呼应主窗底栏设计语言）
    let agent_sub = if snap.agent_listening {
        format!(":{}", cfg.agent_port_text)
    } else if cfg.agent_enable {
        "待提权".to_string()
    } else {
        "已关闭".to_string()
    };
    let ai_sub = if snap.ai_busy_count > 0 {
        format!("AI 活跃 {}", snap.ai_busy_count)
    } else {
        "规则/权重".to_string()
    };

    ui.column().w_fill().gap(6).children(|ui| {
        ui.row().w_fill().gap(6).children(|ui| {
            if mini_tile(
                ui,
                IconName::Shield,
                "清理策略",
                &ai_sub,
                if snap.ai_busy_count > 0 { t.warning } else { t.accent },
            ) {
                actions.push(TrayMenuAction::OpenDrawer(DrawerKind::Rules));
                actions.push(TrayMenuAction::Close);
            }
            if mini_tile(ui, IconName::Leaf, "节能名单", "白/黑名单", eco_dot) {
                actions.push(TrayMenuAction::OpenDrawer(DrawerKind::Energy));
                actions.push(TrayMenuAction::Close);
            }
        });
        ui.row().w_fill().gap(6).children(|ui| {
            if mini_tile(
                ui,
                IconName::Terminal,
                "Agent/MCP",
                &agent_sub,
                if snap.agent_listening {
                    t.success
                } else {
                    t.muted_foreground
                },
            ) {
                actions.push(TrayMenuAction::OpenDrawer(DrawerKind::Agent));
                actions.push(TrayMenuAction::Close);
            }
            if mini_tile(ui, IconName::Settings, "偏好设置", "热键/自启", t.muted_foreground) {
                actions.push(TrayMenuAction::OpenDrawer(DrawerKind::Prefs));
                actions.push(TrayMenuAction::Close);
            }
        });
    });

    ui.spacer();
    ui.separator();

    // 6) 底栏：显隐主窗口 + 退出程序
    ui.row().w_fill().justify_between().items_center().gap(6).children(|ui| {
        let toggle_lbl = if main_window_open {
            "收至托盘"
        } else {
            "打开主窗口"
        };
        if ui
            .button(toggle_lbl)
            .icon(IconName::Eye)
            .ghost()
            .small()
            .clicked()
        {
            actions.push(TrayMenuAction::ToggleMain);
            actions.push(TrayMenuAction::Close);
        }
        let (_, quit_resp) = ui
            .row()
            .px(8)
            .py(5)
            .gap(5)
            .rounded_sm()
            .items_center()
            .hover(|s: Style| s.bg(t.danger.alpha(0.14)))
            .active(|s: Style| s.bg(t.danger.alpha(0.22)))
            .children_with_response(|ui| {
                ui.icon(IconName::Power).size(13).text_color(t.danger);
                ui.text("退出").text_sm().text_color(t.danger);
            });
        if quit_resp.hovered() {
            ui.set_cursor(CursorIcon::Pointer);
        }
        if quit_resp.clicked() {
            actions.push(TrayMenuAction::Quit);
            actions.push(TrayMenuAction::Close);
        }
    });
}

/// 内联子页：在托盘浮窗内直接勾选当前场景的 8 项内核区域与自动清理档位。
fn render_quick_tune_page(
    ui: &mut Ui<'_>,
    state: &mut TrayMenuState,
    cfg: &mut UiSettings,
    elevated: bool,
    actions: &mut Vec<TrayMenuAction>,
) {
    let t = ui.theme();
    let label = cfg.store.active.label();

    // 顶部返回栏
    ui.row().w_fill().justify_between().items_center().gap(6).children(|ui| {
        if ui
            .button("返回")
            .icon(IconName::ChevronLeft)
            .ghost()
            .small()
            .clicked()
        {
            state.page = TrayMenuPage::Main;
        }
        ui.text(format!("{label} · 快捷调参"))
            .font_semibold()
            .text_sm()
            .truncate();
        if ui.button("完整抽屉").ghost().small().clicked() {
            actions.push(TrayMenuAction::OpenDrawer(DrawerKind::Rules));
            actions.push(TrayMenuAction::Close);
        }
    });

    ui.separator();

    let mut dirty = false;

    ui.scroll().fill().scrollbar_gutter().children(|ui| {
        ui.column().w_fill().gap(10).pr(4).pb(4).children(|ui| {
            // A) 系统内存区域 8 项独立勾选
            ui.text(format!(
                "系统内存区域（已选 {}/8）",
                cfg.enabled_region_count()
            ))
            .text_sm()
            .font_medium();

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
            ui.column().w_fill().gap(5).children(|ui| {
                for bit in order {
                    let supported = match bit {
                        b if b == clean::REDUCT_REGISTRYCACHE => sysinfo::is_os_at_least(6, 3),
                        b if b == clean::REDUCT_COMBINEMEMORYLISTS => sysinfo::is_os_at_least(10, 0),
                        _ => true,
                    };
                    let mut text = main_window::region_label_for_mask(bit);
                    if bit == clean::REDUCT_WORKINGSET {
                        text.push_str("（全局）");
                    } else if bit == clean::REDUCT_MODIFIEDLIST {
                        text.push_str("（深度）");
                    }
                    let mut checked = (mask_now & bit) == bit;
                    if ui
                        .checkbox(&mut checked, &text)
                        .disabled(!supported)
                        .changed()
                    {
                        if checked {
                            cfg.store.active_profile_mut().kernel_mask |= bit;
                        } else {
                            cfg.store.active_profile_mut().kernel_mask &= !bit;
                        }
                        dirty = true;
                    }
                }
            });

            let active_p = cfg.store.active_profile();
            if (active_p.kernel_mask & clean::REDUCT_WORKINGSET) != 0 && active_p.ai_protect_enable {
                ui.text("⚠ 已勾选「工作集（全局）」：手动清理将无差别清空全机工作集，无法按逐进程名单保护 AI 模型权重（后台自动清理在开启 AI 保护时会自动剥离此项）。")
                    .text_sm()
                    .text_color(t.danger);
            }

            ui.separator();

            // A2) 进程私有页修剪独立开关（不再强绑 Deep）
            {
                let p = cfg.store.active_profile_mut();
                if ui
                    .switch(&mut p.trim_allow_private, "允许修剪私有主导空闲进程")
                    .disabled(!p.idle_trim_enable)
                    .changed()
                {
                    dirty = true;
                }
            }

            ui.separator();

            // B) 自动清理水位快捷档位
            ui.row().w_fill().justify_between().items_center().children(|ui| {
                ui.text("按内存水位自动清理").text_sm().font_medium();
                if !elevated {
                    ui.text("需提权").text_sm().text_color(t.warning);
                }
            });
            let (th_on, th_val) = {
                let p = cfg.store.active_profile();
                (p.auto_threshold_enable, p.auto_threshold_percent)
            };
            ui.row().w_fill().gap(4).children(|ui| {
                if quick_pill(ui, "关", !th_on, !elevated) {
                    cfg.store.active_profile_mut().auto_threshold_enable = false;
                    dirty = true;
                }
                for v in [80u32, 85, 90, 95] {
                    if quick_pill(ui, &format!("{v}%"), th_on && th_val == v, !elevated) {
                        let p = cfg.store.active_profile_mut();
                        p.auto_threshold_enable = true;
                        p.auto_threshold_percent = v;
                        dirty = true;
                    }
                }
            });

            // C) 自动清理间隔快捷档位
            ui.text("按固定间隔自动清理").text_sm().font_medium();
            let (iv_on, iv_val) = {
                let p = cfg.store.active_profile();
                (p.auto_interval_enable, p.auto_interval_minutes)
            };
            ui.row().w_fill().gap(4).children(|ui| {
                if quick_pill(ui, "关", !iv_on, !elevated) {
                    cfg.store.active_profile_mut().auto_interval_enable = false;
                    dirty = true;
                }
                for m in [15u32, 30, 60] {
                    if quick_pill(ui, &format!("{m}m"), iv_on && iv_val == m, !elevated) {
                        let p = cfg.store.active_profile_mut();
                        p.auto_interval_enable = true;
                        p.auto_interval_minutes = m;
                        dirty = true;
                    }
                }
            });
        });
    });

    if dirty {
        let _ = cfg.persist_profiles();
        actions.push(TrayMenuAction::ProfileChanged);
    }
    if let Some(ref err) = cfg.profile_save_error {
        ui.text(format!("⚠ 保存失败：{err}"))
            .text_sm()
            .text_color(t.danger)
            .truncate();
    }
}

fn nav_row(
    ui: &mut Ui<'_>,
    icon: IconName,
    title: &str,
    sub: &str,
    icon_color: Color,
    pulse: bool,
) -> bool {
    let t = ui.theme();
    let (_, resp) = ui
        .row()
        .w_fill()
        .px(10)
        .py(7)
        .gap(8)
        .rounded_md()
        .bg(t.background.alpha(0.45))
        .border(1, t.border.alpha(0.65))
        .hover(|s: Style| s.bg(t.muted).border(1, t.border_strong))
        .active(|s: Style| s.bg(t.secondary))
        .items_center()
        .justify_between()
        .children_with_response(|ui| {
            ui.row().gap(8).items_center().w_fill().children(|ui| {
                ui.icon(icon).size(15).text_color(icon_color);
                ui.column().w_fill().gap(1).children(|ui| {
                    ui.text(title).text_sm().font_medium().truncate();
                    ui.row().gap(5).items_center().children(|ui| {
                        if pulse {
                            draw_status_dot(ui, icon_color, true);
                        }
                        ui.text(sub).text_sm().muted().truncate();
                    });
                });
            });
            ui.icon(IconName::ChevronRight)
                .size(14)
                .text_color(t.muted_foreground);
        });
    if resp.hovered() {
        ui.set_cursor(CursorIcon::Pointer);
    }
    resp.clicked()
}

fn mini_tile(
    ui: &mut Ui<'_>,
    icon: IconName,
    title: &str,
    sub: &str,
    dot_color: Color,
) -> bool {
    let t = ui.theme();
    let (_, resp) = ui
        .column()
        .w_fill()
        .px(9)
        .py(6)
        .gap(2)
        .rounded_md()
        .bg(t.background.alpha(0.45))
        .border(1, t.border.alpha(0.65))
        .hover(|s: Style| s.bg(t.muted).border(1, t.border_strong))
        .active(|s: Style| s.bg(t.secondary))
        .children_with_response(|ui| {
            ui.row().w_fill().justify_between().items_center().children(|ui| {
                ui.icon(icon).size(14).text_color(t.foreground);
                draw_status_dot(ui, dot_color, false);
            });
            ui.text(title).text_sm().font_medium().truncate();
            ui.text(sub).text_sm().muted().truncate();
        });
    if resp.hovered() {
        ui.set_cursor(CursorIcon::Pointer);
    }
    resp.clicked()
}

fn quick_pill(ui: &mut Ui<'_>, label: &str, selected: bool, disabled: bool) -> bool {
    let btn = ui
        .button(label)
        .small()
        .w_fill()
        .disabled(disabled)
        .when(selected, |b| b.primary())
        .when(!selected, |b| b.outline());
    btn.clicked()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn popup_position_anchors_on_icon_rect_and_handles_multimonitor_hidpi_autohide() {
        let work = (0, 0, 1920, 1040);
        // 1) Shell_NotifyIconGetRect 真实图标矩形：无论点击图标左/中/右，浮窗水平位置完全一致
        let icon = TrayAnchor::IconRect {
            left: 1740,
            top: 1040,
            right: 1772,
            bottom: 1080,
        };
        let (ix, iy) = compute_popup_pos_phys(icon, 324, 504, work, 6, 10);
        assert_eq!(ix, 1756 - 324 / 2);
        assert_eq!(iy, 1040 - 504 + 10 - 6);

        // 2) 150% DPI 2560×1440 底部任务栏托盘右键
        let work_hidpi = (0, 0, 2560, 1380);
        let (xh, yh) = compute_popup_pos_phys(
            TrayAnchor::IconRect {
                left: 2296,
                top: 1380,
                right: 2344,
                bottom: 1440,
            },
            486,
            756,
            work_hidpi,
            9,
            15,
        );
        assert_eq!(xh, 2320 - 486 / 2);
        assert_eq!(yh, 1380 - 756 + 15 - 9);

        // 3) 副屏负坐标（位于主屏左侧：[-1920, 0) × [0, 1040)）
        let work_neg = (-1920, 0, 0, 1040);
        let (xn, yn) = compute_popup_pos_phys(
            TrayAnchor::IconRect {
                left: -120,
                top: 1040,
                right: -88,
                bottom: 1080,
            },
            324,
            504,
            work_neg,
            6,
            10,
        );
        assert!(xn >= -1920 - 10 + 6 && xn + 324 <= 10 - 6);
        assert_eq!(yn, 1040 - 504 + 10 - 6);

        // 4) 自动隐藏任务栏（work_area 占满整屏 1080，图标在底部 1040..1080）
        let work_autohide = (0, 0, 1920, 1080);
        let (_, ya) = compute_popup_pos_phys(
            TrayAnchor::IconRect {
                left: 1740,
                top: 1040,
                right: 1772,
                bottom: 1080,
            },
            324,
            504,
            work_autohide,
            6,
            10,
        );
        // 卡片底边停在图标上沿 1040 上方 6px，不遮挡自动隐藏的任务栏图标
        assert_eq!(ya, 1040 - 504 + 10 - 6);

        // 5) Win11 折叠托盘 ^ 浮层内右键（回退 Cursor 锚点）
        let (xo, yo) = compute_popup_pos_phys(TrayAnchor::Cursor(1720, 960), 324, 504, work, 6, 10);
        assert_eq!(xo, 1720 - 324 / 2);
        assert_eq!(yo, 960 - 504 + 10 - 6);

        // 6) 顶部任务栏托盘右键：向下贴边弹出
        let work_top = (0, 40, 1920, 1080);
        let (_, yt) = compute_popup_pos_phys(
            TrayAnchor::IconRect {
                left: 1820,
                top: 0,
                right: 1852,
                bottom: 40,
            },
            324,
            504,
            work_top,
            6,
            10,
        );
        assert_eq!(yt, 40 - 10 + 6);

        // 7) 左上角边缘右键（超出左边界时钳制到 min_x = -SHADOW_PAD + margin）
        let (x2, y2) = compute_popup_pos_phys(TrayAnchor::Cursor(4, 10), 324, 504, work, 6, 10);
        assert_eq!(x2, -10 + 6);
        assert!(y2 >= -10 + 6);
    }
}
