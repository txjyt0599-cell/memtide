//! Moonlight Slate & Porcelain Daylight 主题系统与自定义矢量遥测画布。
//!
//! 视觉原则（参考 Operate / Distill）：
//! - 克制配色：单一冷蓝主强调色 + 语义色（绿/琥珀/红），高对比度（正文 > 10:1，次要文本 > 5:1）；
//! - 灵动反馈：圆弧仪表盘与实时折线图使用矢量抗锯齿路径 + 渐变填充，随数值平滑过渡；
//! - 零 Emoji：全部采用 `cpui` 矢量图标与几何图形。

use std::collections::VecDeque;
use std::f32::consts::PI;

use cpui::{
    Appearance, Color, ColorStop, FillRule, Font, FontWeight, GradientShape, LineCap, LineJoin,
    Path, Rect, Sizing, StrokeStyle, Theme, Ui,
};

use super::util::format_bytes;

/// 界面主题预设（持久化到 `UiAppearance`: system / dark / light）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiAppearance {
    System,
    Dark,
    Light,
}

impl UiAppearance {
    pub fn from_config(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "light" => Self::Light,
            "dark" => Self::Dark,
            "system" => Self::System,
            // 默认深色 Moonlight Slate，与系统托盘/桌面工具氛围一致且护眼
            _ => Self::Dark,
        }
    }

    pub fn as_config(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }

    pub fn to_cpui(self) -> Appearance {
        match self {
            Self::System => Appearance::System,
            Self::Dark => Appearance::Dark,
            Self::Light => Appearance::Light,
        }
    }

    pub fn cycle(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::System,
            Self::System => Self::Dark,
        }
    }
}

/// Porcelain Daylight 亮色主题：干净、克制、微冷纸白底。
pub fn light_theme() -> Theme {
    let accent = Color::hex(0x2563EB);
    Theme {
        background: Color::hex(0xF5F7FB),
        foreground: Color::hex(0x111827),
        surface: Color::hex(0xFFFFFF),
        muted: Color::hex(0xEBF0F7),
        muted_foreground: Color::hex(0x526075),
        border: Color::hex(0xDAE2EE),
        border_strong: Color::hex(0xB9C6DA),
        accent,
        accent_hover: Color::hex(0x1D4ED8),
        accent_active: Color::hex(0x1E40AF),
        accent_foreground: Color::hex(0xFFFFFF),
        secondary: Color::hex(0xE6ECF5),
        secondary_foreground: Color::hex(0x172033),
        danger: Color::hex(0xDC2626),
        danger_hover: Color::hex(0xB91C1C),
        danger_active: Color::hex(0x991B1B),
        danger_foreground: Color::hex(0xFFFFFF),
        success: Color::hex(0x16A34A),
        success_foreground: Color::hex(0x052E16),
        warning: Color::hex(0xD97706),
        warning_foreground: Color::hex(0x451A03),
        ring: accent.alpha(0.28),
        shadow: Color::hex(0x0F172A).alpha(0.08),
        scrim: Color::hex(0x0F172A).alpha(0.32),
        tooltip: Color::hex(0x131B28),
        tooltip_foreground: Color::hex(0xF8FAFC),
        selection: accent.alpha(0.20),
        radius_sm: 6.0,
        radius: 9.0,
        radius_lg: 14.0,
        motion: 0.14,
        ..Theme::light().with_font_size(13.5)
    }
}

/// Moonlight Slate 暗色主题：深邃蓝灰分层、高可读性、无刺眼荧光。
pub fn dark_theme() -> Theme {
    let accent = Color::hex(0x2B7BF4);
    Theme {
        background: Color::hex(0x0E131C),
        foreground: Color::hex(0xEDF2FA),
        surface: Color::hex(0x151C28),
        muted: Color::hex(0x1D2636),
        muted_foreground: Color::hex(0x8D9DB5),
        border: Color::hex(0x273347),
        border_strong: Color::hex(0x3D4F6B),
        accent,
        accent_hover: Color::hex(0x418DF8),
        accent_active: Color::hex(0x1F69DB),
        accent_foreground: Color::hex(0xFFFFFF),
        switch_thumb_off: Color::hex(0xDCE5F3),
        secondary: Color::hex(0x212B3D),
        secondary_foreground: Color::hex(0xE6EDF8),
        danger: Color::hex(0xF05252),
        danger_hover: Color::hex(0xF57070),
        danger_active: Color::hex(0xDC2626),
        danger_foreground: Color::hex(0xFFFFFF),
        success: Color::hex(0x22C55E),
        success_foreground: Color::hex(0x052E16),
        warning: Color::hex(0xF59E0B),
        warning_foreground: Color::hex(0x451A03),
        ring: accent.alpha(0.36),
        shadow: Color::hex(0x000000).alpha(0.45),
        scrim: Color::hex(0x05080F).alpha(0.62),
        tooltip: Color::hex(0xE8EEF8),
        tooltip_foreground: Color::hex(0x0F172A),
        selection: accent.alpha(0.34),
        radius_sm: 6.0,
        radius: 9.0,
        radius_lg: 14.0,
        motion: 0.14,
        ..Theme::dark().with_font_size(13.5)
    }
}

/// 根据物理内存使用率与警告/危险阈值计算动态遥测色。
pub fn usage_color(theme: &Theme, pct: f32, warn_level: u32, danger_level: u32) -> Color {
    if pct >= danger_level as f32 {
        theme.danger
    } else if pct >= warn_level as f32 {
        theme.warning
    } else {
        theme.accent
    }
}

/// `0x00BBGGRR` (Win32 COLORREF) <-> `cpui::Color` 互转，供托盘 4 色选择器实时联动。
pub fn colorref_to_cpui(cr: u32) -> Color {
    let r = (cr & 0xFF) as f32 / 255.0;
    let g = ((cr >> 8) & 0xFF) as f32 / 255.0;
    let b = ((cr >> 16) & 0xFF) as f32 / 255.0;
    Color { r, g, b, a: 1.0 }
}

pub fn cpui_to_colorref(c: Color) -> u32 {
    let r = (c.r.clamp(0.0, 1.0) * 255.0).round() as u32;
    let g = (c.g.clamp(0.0, 1.0) * 255.0).round() as u32;
    let b = (c.b.clamp(0.0, 1.0) * 255.0).round() as u32;
    (r & 0xFF) | ((g & 0xFF) << 8) | ((b & 0xFF) << 16)
}

/// 顶部微型矢量徽标：与程序图标 `memtide.ico` 同源的 240° 潮汐仪表盘 + 实时涨落波纹。
pub fn draw_brand_mark(ui: &mut Ui<'_>, pct: f32, warn: u32, danger: u32) {
    ui.canvas(24, 24).paint(|p| {
        let t = *p.theme();
        let active = usage_color(&t, pct, warn, danger);
        let aqua = Color::hex(0x38BDF8).mix(active, 0.45);
        // 1) 深海玻璃圆角底壳 + 微光边框
        let shell_bg = Color::hex(0x0E182B).mix(active, 0.08);
        p.rounded(Rect::new(1.0, 1.0, 22.0, 22.0), 6.5, shell_bg);
        let mut rim = Path::new();
        rim.rounded_rect(Rect::new(1.5, 1.5, 21.0, 21.0), 6.0);
        p.stroke_path(&rim, StrokeStyle::new(1.0), aqua.alpha(0.55));

        let cx = 12.0_f32;
        let cy = 12.5_f32;
        let r_arc = 7.1_f32;
        let start = 150.0_f32.to_radians();
        let span = 240.0_f32.to_radians();

        // 2) 240° 精密底轨
        let mut track = Path::new();
        track.arc((cx, cy), r_arc, start, start + span);
        p.stroke_path(
            &track,
            StrokeStyle::new(2.1).cap(LineCap::Round),
            Color::hex(0x253652),
        );

        // 3) 内腔潮汐波纹（随实时内存占用平滑涨落）
        let norm = (pct / 100.0).clamp(0.18, 0.96);
        let wave_y = cy + 3.2 - norm * 4.2;
        let mut wave = Path::new();
        wave.move_to(cx - 4.3, wave_y + 0.4)
            .cubic_to(cx - 1.6, wave_y - 1.6, cx + 1.6, wave_y + 1.8, cx + 4.3, wave_y - 0.3)
            .line_to(cx + 3.8, cy + 4.2)
            .cubic_to(cx + 1.6, cy + 5.2, cx - 1.6, cy + 5.2, cx - 3.8, cy + 4.2)
            .close();
        p.fill_path(&wave, FillRule::NonZero, active.alpha(0.85));

        let mut crest = Path::new();
        crest
            .move_to(cx - 4.1, wave_y + 0.3)
            .cubic_to(cx - 1.6, wave_y - 1.6, cx + 1.6, wave_y + 1.8, cx + 4.1, wave_y - 0.3);
        p.stroke_path(
            &crest,
            StrokeStyle::new(0.95).cap(LineCap::Round),
            Color::hex(0xE0F7FF).alpha(0.88),
        );
        if norm < 0.72 {
            p.rounded(
                Rect::new(cx + 0.4, cy - 2.9, 1.8, 1.8),
                0.9,
                Color::hex(0xDFF6FF).alpha(0.90),
            );
        }

        // 4) 动态有效弧 + 弧端明珠
        let sweep = span * norm;
        let mut arc = Path::new();
        arc.arc((cx, cy), r_arc, start, start + sweep);
        p.stroke_path(&arc, StrokeStyle::new(2.2).cap(LineCap::Round), aqua);

        let tip_ang = start + sweep;
        let tx = cx + r_arc * tip_ang.cos();
        let ty = cy + r_arc * tip_ang.sin();
        p.rounded(
            Rect::new(tx - 1.25, ty - 1.25, 2.5, 2.5),
            1.25,
            Color::hex(0xFFFFFF).alpha(0.95),
        );
    });
}

/// 240° 精密物理内存圆弧仪表盘（平滑弹簧插值）。
pub fn draw_memory_arc_gauge(
    ui: &mut Ui<'_>,
    animated_pct: f32,
    used_bytes: u64,
    total_bytes: u64,
    warn_level: u32,
    danger_level: u32,
    is_zh: bool,
) {
    let pct_clamped = animated_pct.clamp(0.0, 100.0);
    let used_str = format_bytes(used_bytes);
    let total_str = format_bytes(total_bytes);
    let label = if is_zh { "物理内存" } else { "PHYSICAL RAM" };
    let pct_font = Font::ui(27.0).bold().tabular_nums();
    let sub_font = Font::ui(11.0).weight(FontWeight::MEDIUM);
    let cap_font = Font::ui(11.5).tabular_nums();
    let pct_text = format!("{:.1}%", pct_clamped);
    let cap_text = format!("{used_str} / {total_str}");
    let (pct_w, sub_w, cap_w) = {
        let fs = ui.font_system();
        (
            fs.measure(pct_font, &pct_text),
            fs.measure(sub_font, label),
            fs.measure(cap_font, &cap_text),
        )
    };

    ui.canvas(164, 152).paint(|p| {
        let (w, h) = p.size();
        let t = *p.theme();
        let cx = w * 0.5;
        let cy = h * 0.51;
        let radius = 58.0_f32;
        // 起始角 150°（左下），扫过 240° 到 390°（右下）
        let start = 150.0_f32.to_radians();
        let span = 240.0_f32.to_radians();
        let end = start + span;

        let stroke_color = usage_color(&t, pct_clamped, warn_level, danger_level);

        // 1) 柔和底轨
        let mut track = Path::new();
        track.arc((cx, cy), radius, start, end);
        p.stroke_path(
            &track,
            StrokeStyle::new(10.0).cap(LineCap::Round),
            t.muted,
        );

        // 2) 警告阈值刻度微点
        let warn_ang = start + span * (warn_level as f32 / 100.0).clamp(0.0, 1.0);
        let wx = cx + (radius + 9.5) * warn_ang.cos();
        let wy = cy + (radius + 9.5) * warn_ang.sin();
        p.rounded(Rect::new(wx - 1.5, wy - 1.5, 3.0, 3.0), 1.5, t.warning.alpha(0.65));

        // 3) 动态有效弧（含外层极微光晕，仅一层克制柔和）
        let sweep = span * (pct_clamped / 100.0);
        if sweep > 0.015 {
            let mut active = Path::new();
            active.arc((cx, cy), radius, start, start + sweep);
            p.stroke_path(
                &active,
                StrokeStyle::new(14.5).cap(LineCap::Round),
                stroke_color.alpha(0.16),
            );
            p.stroke_path(
                &active,
                StrokeStyle::new(10.0).cap(LineCap::Round),
                stroke_color,
            );
            // 弧端亮点指示珠
            let tip_ang = start + sweep;
            let tx = cx + radius * tip_ang.cos();
            let ty = cy + radius * tip_ang.sin();
            p.rounded(Rect::new(tx - 3.0, ty - 3.0, 6.0, 6.0), 3.0, Color::hex(0xFFFFFF).alpha(0.92));
        }

        // 4) 中心数字与标题（精确测量居中 + 等宽数字防抖）
        p.text(pct_font, ((w - pct_w) * 0.5, cy - 20.0), &pct_text, t.foreground);
        p.text(sub_font, ((w - sub_w) * 0.5, cy + 14.0), label, t.muted_foreground);
        p.text(
            cap_font,
            (((w - cap_w) * 0.5).max(2.0), h - 16.0),
            &cap_text,
            t.muted_foreground,
        );
    });
}

/// 60 秒实时内存占用折线趋势图（渐变面积填充 + 末端脉动光点）。
pub fn draw_memory_sparkline(
    ui: &mut Ui<'_>,
    history: &VecDeque<f32>,
    warn_level: u32,
    danger_level: u32,
) {
    let points: Vec<f32> = history.iter().copied().collect();
    ui.canvas(Sizing::FILL, 64).paint(|p| {
        let (w, h) = p.size();
        if w <= 8.0 || h <= 8.0 {
            return;
        }
        let t = *p.theme();

        // 背景微面板 + 两条淡参考线（50% 与 警告线）
        p.rounded(Rect::new(0.0, 0.0, w, h), 8.0, t.muted.alpha(0.55));
        let pad_x = 8.0_f32;
        let pad_y = 8.0_f32;
        let inner_w = (w - pad_x * 2.0).max(1.0);
        let inner_h = (h - pad_y * 2.0).max(1.0);

        let warn_y = pad_y + inner_h * (1.0 - (warn_level as f32 / 100.0).clamp(0.0, 1.0));
        let dashes = [3.0_f32, 3.0_f32];
        let mut ref_line = Path::new();
        ref_line.move_to(pad_x, warn_y).line_to(w - pad_x, warn_y);
        p.stroke_path(
            &ref_line,
            StrokeStyle::new(1.0).dash(&dashes, 0.0),
            t.warning.alpha(0.32),
        );

        if points.len() < 2 {
            return;
        }

        // 动态 Y 轴范围：保持诚实但不贴死底边（至少展示 0..100 的合理视野，或自适应聚焦上下留余量）
        let latest = *points.last().unwrap_or(&0.0);
        let line_color = usage_color(&t, latest, warn_level, danger_level);

        let n = points.len();
        let step_x = inner_w / (n.saturating_sub(1).max(1)) as f32;

        let mut stroke_path = Path::new();
        let mut area_path = Path::new();
        let mut last_pt = (pad_x, pad_y + inner_h);

        for (i, &val) in points.iter().enumerate() {
            let x = pad_x + i as f32 * step_x;
            let norm = (val / 100.0).clamp(0.0, 1.0);
            let y = pad_y + inner_h * (1.0 - norm);
            if i == 0 {
                stroke_path.move_to(x, y);
                area_path.move_to(x, pad_y + inner_h);
                area_path.line_to(x, y);
            } else {
                stroke_path.line_to(x, y);
                area_path.line_to(x, y);
            }
            last_pt = (x, y);
        }
        area_path.line_to(last_pt.0, pad_y + inner_h).close();

        let stops = [
            ColorStop::new(line_color.alpha(0.28), 0.0),
            ColorStop::new(line_color.alpha(0.02), 1.0),
        ];
        p.fill_path_gradient(
            &area_path,
            FillRule::NonZero,
            GradientShape::Linear(180.0),
            &stops,
            Rect::new(0.0, 0.0, w, h),
        );
        p.stroke_path(
            &stroke_path,
            StrokeStyle::new(2.0).cap(LineCap::Round).join(LineJoin::Round),
            line_color,
        );

        // 末端当前采样点
        p.rounded(
            Rect::new(last_pt.0 - 4.5, last_pt.1 - 4.5, 9.0, 9.0),
            4.5,
            line_color.alpha(0.26),
        );
        p.rounded(
            Rect::new(last_pt.0 - 2.5, last_pt.1 - 2.5, 5.0, 5.0),
            2.5,
            line_color,
        );
    });
}

/// 精致细进度条（用于页面文件与系统缓存，支持平滑动态色与圆角）。
pub fn draw_slim_meter(ui: &mut Ui<'_>, fraction: f32, color: Color) {
    let f = fraction.clamp(0.0, 1.0);
    ui.canvas(Sizing::FILL, 6).paint(|p| {
        let (w, h) = p.size();
        if w <= 2.0 {
            return;
        }
        let r = h * 0.5;
        p.rounded(Rect::new(0.0, 0.0, w, h), r, p.theme().muted);
        let fw = (w * f).max(if f > 0.005 { h } else { 0.0 });
        if fw > 0.0 {
            p.rounded(Rect::new(0.0, 0.0, fw, h), r, color);
        }
    });
}

/// 呼吸感状态圆点（用于指示 AI 保护 / EcoQoS / Agent API 实时运行态）。
pub fn draw_status_dot(ui: &mut Ui<'_>, color: Color, active: bool) {
    let phase = if active {
        (ui.elapsed().as_secs_f32() * PI).sin() * 0.5 + 0.5
    } else {
        0.0
    };
    ui.canvas(12, 12).paint(|p| {
        if active {
            let glow_r = 4.5 + phase * 1.2;
            p.rounded(
                Rect::new(6.0 - glow_r, 6.0 - glow_r, glow_r * 2.0, glow_r * 2.0),
                glow_r,
                color.alpha(0.20),
            );
        }
        p.rounded(Rect::new(3.0, 3.0, 6.0, 6.0), 3.0, color);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colorref_roundtrip() {
        let cr = 0x0040_80FF; // RGB(255, 128, 64)
        let c = colorref_to_cpui(cr);
        assert_eq!(cpui_to_colorref(c), cr);
    }

    #[test]
    fn appearance_cycle_covers_all() {
        assert_eq!(UiAppearance::Dark.cycle(), UiAppearance::Light);
        assert_eq!(UiAppearance::Light.cycle(), UiAppearance::System);
        assert_eq!(UiAppearance::System.cycle(), UiAppearance::Dark);
    }
}
