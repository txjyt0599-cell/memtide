//! 现代化 CPUI 前端与系统托盘集成
//!
//! 架构：
//! - `app`：CPUI 主窗口、实时遥测舞台、精简清理台与底部统一抽屉入口栏；
//! - `drawers`：统一右滑总控抽屉（规则/区域、EcoQoS、Agent/MCP、常规与托盘）+ 底部 Dry-Run 预览抽屉；
//! - `theme`：Moonlight Slate / Porcelain Daylight 主题令牌与矢量圆弧/折线画布；
//! - `main_window`：独立 `tray-host` Win32 托盘宿主、单实例互斥量、全局热键与传统清理执行器；
//! - `tray` / `icon` / `tray_menu` / `autostart` / `ids` / `util`：原生任务栏百分比图标、气泡与主题化 CPUI 托盘浮窗菜单。

pub mod app;
pub mod autostart;
pub mod drawers;
pub mod guard_drawer;
pub mod icon;
pub mod ids;
pub mod main_window;
pub mod theme;
pub mod tray;
pub mod tray_menu;
pub mod util;

/// GUI 入口：启动现代化 CPUI 前端与独立托盘宿主线程，直至用户从托盘选择退出。
pub fn run() -> i32 {
    app::run()
}

/// 托盘三行 tooltip：物理内存 / 页面文件 / 系统缓存 的百分比（三位小数）。
pub fn build_tooltip(physical: f64, page_file: f64, system_cache: f64) -> String {
    fn pct(v: f64) -> String {
        let v = if v.is_finite() { v.clamp(0.0, 100.0) } else { 0.0 };
        format!("{:.3}%", v)
    }
    format!(
        "{}: {}\r\n{}: {}\r\n{}: {}",
        ids::tr(ids::sid::GROUP_1),
        pct(physical),
        ids::tr(ids::sid::GROUP_2),
        pct(page_file),
        ids::tr(ids::sid::GROUP_3),
        pct(system_cache)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tooltip_has_three_lines() {
        let t = build_tooltip(12.345, 3.5, 0.0);
        assert_eq!(t.lines().count(), 3);
        assert!(t.contains("12.345%"));
    }
}
