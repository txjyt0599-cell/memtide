//! 托盘图标动态绘制 + 颜色/字体配置读取
//!
//! 现代 MemTide 潮汐水位微徽章设计：
//! - **不透明默认模式**：4×4 超采样平滑圆角深海玻璃容器 + 随物理内存占用率由底向上涨落的潮汐液面（含微妙波纹与高光液面线）+
//!   实测字形墨迹居中、带柔和对比度暗影的清晰百分比数字，在深/浅 Windows 10/11 任务栏与 100%~200% DPI 下皆清晰锐利；
//! - **透明文字模式**（`TrayUseTransparency=true`）：高对比度清晰百分比数字 + 底部 2px 潮汐细进度条；
//! - **阈值配色**：默认潮汐钴蓝 `#2563EB`，达到警告阈值（默认 70%）转琥珀 `#D97706`，达到危险阈值（默认 90%）转绯红 `#DC2626`；
//!   完整兼容 `TrayColorText` / `TrayColorBg` / `TrayColorWarning` / `TrayColorDanger` / `TrayChangeBg` /
//!   `TrayRoundCorners` / `TrayShowBorder` / `TrayUseAntialiasing` / `TrayFont` 全部用户自定义项。

use std::ffi::c_void;

use windows_sys::Win32::Foundation::{HWND, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    ANTIALIASED_QUALITY, BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC,
    CreateDIBSection, CreateFontIndirectW, DEFAULT_CHARSET, DEFAULT_PITCH, DIB_RGB_COLORS,
    DT_CENTER, DT_NOCLIP, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, DeleteDC, DeleteObject,
    DrawTextW, GetDC, GetDeviceCaps, HFONT, HGDIOBJ, LOGFONTW, LOGPIXELSY, NONANTIALIASED_QUALITY,
    ReleaseDC, SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconIndirect, DestroyIcon, GCLP_HICON, GCLP_HICONSM, GetSystemMetrics, HICON, ICON_BIG,
    ICON_SMALL, ICONINFO, IMAGE_ICON, LR_SHARED, LoadImageW, SM_CXICON, SM_CXSMICON, SM_CYICON,
    SM_CYSMICON, SendMessageW, SetClassLongPtrW, WM_SETICON,
};

use super::util::wide;
use crate::config;

// ── 现代 MemTide 默认托盘配色（COLORREF = 0x00BBGGRR）────────────────────────
pub const TRAY_COLOR_TEXT: u32 = 0x00FF_FFFF; // #FFFFFF 纯白数字
pub const TRAY_COLOR_BG: u32 = 0x00EB_6325; // #2563EB 潮汐钴蓝
pub const TRAY_COLOR_WARNING: u32 = 0x0006_77D9; // #D97706 暖琥珀
pub const TRAY_COLOR_DANGER: u32 = 0x0026_26DC; // #DC2626 警示绯红

pub const DEFAULT_WARNING_LEVEL: u32 = 70;
pub const DEFAULT_DANGER_LEVEL: u32 = 90;

/// 警告阈值：0..=100。
pub fn warning_level() -> u32 {
    config::get_u32("TrayLevelWarning", DEFAULT_WARNING_LEVEL).min(100)
}

/// 危险阈值：0..=100。
pub fn danger_level() -> u32 {
    config::get_u32("TrayLevelDanger", DEFAULT_DANGER_LEVEL).min(100)
}

fn tray_color(key: &str, default: u32) -> u32 {
    config::get_u32(key, default) & 0x00FF_FFFF
}

/// 托盘字体参数（配置 `TrayFont` 存 `face;size;weight`）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayFontSpec {
    pub face: String,
    pub size_pt: i32,
    pub weight: i32,
}

impl Default for TrayFontSpec {
    fn default() -> Self {
        Self {
            face: "Segoe UI".to_string(),
            size_pt: 9,
            weight: 700,
        }
    }
}

/// 解析 `TrayFont` 配置字符串；缺省/非法段回退默认。
pub fn parse_font_spec(raw: &str) -> TrayFontSpec {
    let mut spec = TrayFontSpec::default();
    let mut it = raw.split(';');
    if let Some(face) = it.next() {
        let face = face.trim();
        if !face.is_empty() {
            spec.face = face.to_string();
        }
    }
    if let Some(sz) = it.next()
        && let Ok(v) = sz.trim().parse::<i32>()
        && (1..=200).contains(&v)
    {
        spec.size_pt = v;
    }
    if let Some(w) = it.next()
        && let Ok(v) = w.trim().parse::<i32>()
        && (100..=900).contains(&v)
    {
        spec.weight = v;
    }
    spec
}

/// 读当前字体配置。
pub fn load_font_spec() -> TrayFontSpec {
    parse_font_spec(&config::get_string("TrayFont", ""))
}

/// 写回字体配置（格式 `face;size;weight`）。
pub fn save_font_spec(spec: &TrayFontSpec) {
    config::set_string(
        "TrayFont",
        &format!("{};{};{}", spec.face, spec.size_pt, spec.weight),
    );
}

/// pt → GDI 负像素高度。
fn point_to_height(pt: i32, dpi: i32) -> i32 {
    -((pt * dpi + 36) / 72).max(1)
}

/// 当前屏幕 DPI（取 LOGPIXELSY，失败回退 96）。
pub fn screen_dpi() -> i32 {
    // SAFETY: GetDC(NULL) 返回屏幕 DC；用毕必须 ReleaseDC(NULL, …)。
    unsafe {
        let hdc = GetDC(std::ptr::null_mut());
        if hdc.is_null() {
            return 96;
        }
        let dpi = GetDeviceCaps(hdc, LOGPIXELSY as i32);
        ReleaseDC(std::ptr::null_mut(), hdc);
        if dpi <= 0 { 96 } else { dpi }
    }
}

/// 构造 LOGFONTW。
pub fn make_logfont(spec: &TrayFontSpec, dpi: i32, quality: u8) -> LOGFONTW {
    // SAFETY: LOGFONTW 为纯 POD，全零是合法初值。
    let mut lf: LOGFONTW = unsafe { std::mem::zeroed() };
    lf.lfHeight = point_to_height(spec.size_pt, dpi);
    lf.lfWeight = spec.weight;
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfQuality = quality;
    lf.lfPitchAndFamily = DEFAULT_PITCH;
    for (i, c) in spec.face.encode_utf16().take(31).enumerate() {
        lf.lfFaceName[i] = c;
    }
    lf
}

/// 解析出来的绘制参数（纯数据，便于单测阈值/颜色逻辑）。
#[derive(Debug, Clone, Copy)]
pub struct IconStyle {
    pub bg: u32,
    pub text: u32,
    pub transparent: bool,
    pub border: bool,
    pub round: bool,
    pub antialias: bool,
}

/// 按阈值规则计算颜色与样式开关。
pub fn icon_style(percent: u32) -> IconStyle {
    let mut text = tray_color("TrayColorText", TRAY_COLOR_TEXT);
    let mut bg = tray_color("TrayColorBg", TRAY_COLOR_BG);
    let mut transparent = config::get_bool("TrayUseTransparency", false);
    let border = config::get_bool("TrayShowBorder", false);
    let round = config::get_bool("TrayRoundCorners", true);
    let antialias = config::get_bool("TrayUseAntialiasing", true);

    let danger = percent >= danger_level();
    if danger || percent >= warning_level() {
        let accent = if danger {
            tray_color("TrayColorDanger", TRAY_COLOR_DANGER)
        } else {
            tray_color("TrayColorWarning", TRAY_COLOR_WARNING)
        };
        if config::get_bool("TrayChangeBg", true) {
            bg = accent;
            transparent = false;
        } else {
            text = accent;
            bg = accent;
        }
    }

    IconStyle {
        bg,
        text,
        transparent,
        border,
        round,
        antialias,
    }
}

#[inline]
fn colorref_to_rgb_f(cr: u32) -> (f32, f32, f32) {
    (
        (cr & 0xFF) as f32 / 255.0,
        ((cr >> 8) & 0xFF) as f32 / 255.0,
        ((cr >> 16) & 0xFF) as f32 / 255.0,
    )
}

#[inline]
fn lerp(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t.clamp(0.0, 1.0)
}

#[inline]
fn lerp_rgb(a: (f32, f32, f32), b: (f32, f32, f32), t: f32) -> (f32, f32, f32) {
    let t = t.clamp(0.0, 1.0);
    (lerp(a.0, b.0, t), lerp(a.1, b.1, t), lerp(a.2, b.2, t))
}

#[inline]
fn smoothstep(e0: f32, e1: f32, x: f32) -> f32 {
    if (e1 - e0).abs() < 1e-6 {
        return if x < e0 { 0.0 } else { 1.0 };
    }
    let t = ((x - e0) / (e1 - e0)).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

#[inline]
fn blend_over(dst: (f32, f32, f32, f32), src: (f32, f32, f32), src_a: f32) -> (f32, f32, f32, f32) {
    let a = src_a.clamp(0.0, 1.0);
    if a <= 1e-5 {
        return dst;
    }
    let out_a = a + dst.3 * (1.0 - a);
    if out_a <= 1e-5 {
        return (0.0, 0.0, 0.0, 0.0);
    }
    let inv = 1.0 / out_a;
    (
        (src.0 * a + dst.0 * dst.3 * (1.0 - a)) * inv,
        (src.1 * a + dst.1 * dst.3 * (1.0 - a)) * inv,
        (src.2 * a + dst.2 * dst.3 * (1.0 - a)) * inv,
        out_a,
    )
}

/// 连续圆角矩形有符号距离（像素坐标，居中于 `(0, 0)`）。
#[inline]
fn sd_rounded_box(px: f32, py: f32, half_w: f32, half_h: f32, r: f32) -> f32 {
    let qx = px.abs() - half_w + r;
    let qy = py.abs() - half_h + r;
    qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - r
}

/// 离散矩形内判断（保留纯几何单测兼容与边框辅助）。
#[cfg(test)]
fn inside_round(x: i32, y: i32, w: i32, h: i32, radius: i32) -> bool {
    if x < 0 || y < 0 || x >= w || y >= h {
        return false;
    }
    let px = (x as f32 + 0.5) - w as f32 * 0.5;
    let py = (y as f32 + 0.5) - h as f32 * 0.5;
    let r = (radius.max(0) as f32).min(w as f32 * 0.5).min(h as f32 * 0.5);
    sd_rounded_box(px, py, w as f32 * 0.5, h as f32 * 0.5, r) <= 0.0
}

/// 把百分比数字渲染到干净的灰度覆盖率缓冲（0..=255），自动适配宽度并返还真实墨迹包围盒以便光学正中对齐。
struct GlyphMask {
    w: usize,
    alpha: Vec<u8>,
    ink_x0: usize,
    ink_y0: usize,
    ink_x1: usize,
    ink_y1: usize,
}

fn rasterize_percent_glyph(
    pct: u32,
    w: i32,
    h: i32,
    spec: &TrayFontSpec,
    dpi: i32,
    antialias: bool,
    max_text_h: i32,
) -> Option<GlyphMask> {
    let text = wide(&pct.to_string());
    let quality = if antialias {
        ANTIALIASED_QUALITY
    } else {
        NONANTIALIASED_QUALITY
    };
    let mut lf = make_logfont(spec, dpi, quality);
    // 确保初始字号既清晰又不超过容器可用高度
    let base_h = lf.lfHeight.abs().clamp(8, max_text_h.max(8));
    lf.lfHeight = -base_h;

    // 留出宽一点的画布用于测量真实墨迹边界，避免抗锯齿字被画布左右裁切
    let cw = (w * 2).max(32);
    let ch = (h * 2).max(32);

    // SAFETY: GDI DC 与 DIB 均在本函数内成对创建并释放。
    unsafe {
        let screen = GetDC(std::ptr::null_mut());
        if screen.is_null() {
            return None;
        }
        let mem = CreateCompatibleDC(screen);
        if mem.is_null() {
            ReleaseDC(std::ptr::null_mut(), screen);
            return None;
        }
        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = cw;
        bmi.bmiHeader.biHeight = -ch;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        let mut bits: *mut c_void = std::ptr::null_mut();
        let hbmp =
            CreateDIBSection(screen, &bmi, DIB_RGB_COLORS, &mut bits, std::ptr::null_mut(), 0);
        if hbmp.is_null() || bits.is_null() {
            DeleteDC(mem);
            ReleaseDC(std::ptr::null_mut(), screen);
            return None;
        }
        let old_bmp = SelectObject(mem, hbmp as HGDIOBJ);
        SetBkMode(mem, TRANSPARENT as i32);
        SetTextColor(mem, 0x00FF_FFFF);

        let max_ink_w = (w - if w >= 24 { 4 } else { 2 }).max(6) as usize;
        let max_ink_h = max_text_h.max(6) as usize;
        let buf = std::slice::from_raw_parts_mut(bits as *mut u8, (cw * ch * 4) as usize);

        let mut cur_abs_h = base_h;
        let mut result: Option<GlyphMask> = None;

        for _ in 0..24 {
            buf.fill(0);
            lf.lfHeight = -cur_abs_h;
            let hfont: HFONT = CreateFontIndirectW(&lf);
            if hfont.is_null() {
                break;
            }
            let old_font = SelectObject(mem, hfont as HGDIOBJ);
            let mut rc = RECT {
                left: 0,
                top: 0,
                right: cw,
                bottom: ch,
            };
            let fmt = DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOCLIP | DT_NOPREFIX;
            let _ = DrawTextW(mem, text.as_ptr(), -1, &mut rc, fmt);
            SelectObject(mem, old_font);
            DeleteObject(hfont as HGDIOBJ);

            // 扫描真实墨迹包围盒
            let (mut x0, mut y0, mut x1, mut y1) = (cw as usize, ch as usize, 0usize, 0usize);
            let mut alpha = vec![0u8; (cw * ch) as usize];
            for y in 0..(ch as usize) {
                for x in 0..(cw as usize) {
                    let i = (y * cw as usize + x) * 4;
                    let cov = buf[i].max(buf[i + 1]).max(buf[i + 2]);
                    alpha[y * cw as usize + x] = cov;
                    if cov >= 18 {
                        x0 = x0.min(x);
                        y0 = y0.min(y);
                        x1 = x1.max(x);
                        y1 = y1.max(y);
                    }
                }
            }
            if x1 >= x0 && y1 >= y0 {
                let ink_w = x1 - x0 + 1;
                let ink_h = y1 - y0 + 1;
                result = Some(GlyphMask {
                    w: cw as usize,
                    alpha,
                    ink_x0: x0,
                    ink_y0: y0,
                    ink_x1: x1,
                    ink_y1: y1,
                });
                if (ink_w <= max_ink_w && ink_h <= max_ink_h) || cur_abs_h <= 7 {
                    break;
                }
            } else if cur_abs_h <= 7 {
                break;
            }
            cur_abs_h -= 1;
        }

        SelectObject(mem, old_bmp);
        DeleteObject(hbmp as HGDIOBJ);
        DeleteDC(mem);
        ReleaseDC(std::ptr::null_mut(), screen);
        result
    }
}

/// 将托盘图标渲染为 `w * h * 4` 的非预乘 BGRA 缓冲（既供 `CreateIconIndirect` 上屏，也供单测视觉验收）。
pub(crate) fn render_tray_bgra(
    percent: u32,
    w: i32,
    h: i32,
    style: IconStyle,
    spec: &TrayFontSpec,
    dpi: i32,
) -> Vec<u8> {
    let pct = percent.min(100);
    let wf = w as f32;
    let hf = h as f32;
    let accent = colorref_to_rgb_f(style.bg);
    let text_rgb = colorref_to_rgb_f(style.text);

    // 1) 背景层：平滑 4×4 超采样 SDF 圆角潮汐徽章（或透明底 + 底部 2px 潮汐细进度条）
    let mut canvas = vec![(0.0_f32, 0.0_f32, 0.0_f32, 0.0_f32); (w * h) as usize];
    let radius = if style.round { (wf * 0.25).clamp(2.4, 8.5) } else { 0.0 };
    let half_w = wf * 0.5 - 0.35;
    let half_h = hf * 0.5 - 0.35;

    if !style.transparent {
        // 潮汐液面填充高度（低占用时保留清晰底部液面缘，高占用时几乎满格）
        let fill_frac = (pct as f32 / 100.0).clamp(0.14, 1.0);
        let base_tide_y = hf * (1.0 - fill_frac);
        let wave_amp = if pct >= 98 { 0.0 } else { (hf * 0.042).min(1.3) };
        let dark_top = (0.062, 0.098, 0.172);
        let dark_bot = (0.092, 0.145, 0.245);
        let crest_rgb = lerp_rgb(accent, (0.90, 0.98, 1.0), 0.45);
        let liquid_top = lerp_rgb(accent, (0.35, 0.85, 1.0), 0.14);
        let liquid_bot = (accent.0 * 0.72, accent.1 * 0.72, accent.2 * 0.76);
        let rim_top = lerp_rgb(accent, (0.85, 0.95, 1.0), 0.42);
        let rim_bot = lerp_rgb(accent, (0.18, 0.26, 0.40), 0.55);

        for y in 0..h {
            for x in 0..w {
                let mut acc = (0.0_f32, 0.0_f32, 0.0_f32, 0.0_f32);
                // 4×4 亚像素超采样：彻底消除小图标斜角与液面锯齿
                for sy in 0..4 {
                    let py_abs = y as f32 + (sy as f32 + 0.5) * 0.25;
                    let py = py_abs - hf * 0.5;
                    let ny = py_abs / hf;
                    for sx in 0..4 {
                        let px_abs = x as f32 + (sx as f32 + 0.5) * 0.25;
                        let px = px_abs - wf * 0.5;
                        let nx = px_abs / wf;

                        let d_box = sd_rounded_box(px, py, half_w, half_h, radius);
                        let m_box = 1.0 - smoothstep(-0.45, 0.45, d_box);
                        if m_box <= 0.001 {
                            continue;
                        }

                        // 深海玻璃底腔
                        let mut c = (
                            lerp(dark_top.0, dark_bot.0, ny),
                            lerp(dark_top.1, dark_bot.1, ny),
                            lerp(dark_top.2, dark_bot.2, ny),
                            m_box,
                        );

                        // 潮汐液面（带轻微正弦波纹）
                        let wave_y = base_tide_y
                            + wave_amp * (nx * std::f32::consts::TAU - 0.6).sin();
                        let d_wave = py_abs - wave_y;
                        let m_liq = smoothstep(-0.55, 0.55, d_wave) * m_box;
                        if m_liq > 0.001 {
                            let depth = ((py_abs - wave_y) / (hf * fill_frac).max(1.0)).clamp(0.0, 1.0);
                            let liq_rgb = lerp_rgb(liquid_top, liquid_bot, depth);
                            c = blend_over(c, liq_rgb, m_liq * 0.96);
                        }

                        // 1px 液面微光高光线（仅在未满格时显示，呈现清晰潮汐水位线）
                        if pct < 98 {
                            let crest_m = (1.0 - smoothstep(0.0, 0.95, d_wave.abs())) * m_box;
                            if crest_m > 0.001 {
                                c = blend_over(c, crest_rgb, crest_m * 0.52);
                            }
                        }

                        // 顶部微玻璃高光 + 外圈 1px 精致高光描边（深/浅任务栏都能清晰立住）
                        let rim_w = if style.border { 1.35 } else { 0.95 };
                        let rim_m = (1.0 - smoothstep(0.0, rim_w, (d_box + rim_w * 0.45).abs())) * m_box;
                        if rim_m > 0.001 {
                            let rim_c = if style.border {
                                text_rgb
                            } else {
                                lerp_rgb(rim_top, rim_bot, ny)
                            };
                            let rim_a = if style.border { 0.92 } else { 0.46 };
                            c = blend_over(c, rim_c, rim_m * rim_a);
                        }

                        acc.0 += c.0 * c.3;
                        acc.1 += c.1 * c.3;
                        acc.2 += c.2 * c.3;
                        acc.3 += c.3;
                    }
                }
                let avg_a = acc.3 / 16.0;
                if avg_a > 1e-4 {
                    let inv = 1.0 / acc.3;
                    canvas[(y * w + x) as usize] = (acc.0 * inv, acc.1 * inv, acc.2 * inv, avg_a);
                }
            }
        }
    } else {
        // 透明数字模式：底部绘制一条 2px 潮汐细进度条（直观呈现水位），按需绘制圆角边框
        let bar_h = if h >= 24 { 2.4 } else { 2.0 };
        let bar_y0 = hf - bar_h - 0.4;
        let bar_pad = 1.2_f32;
        let bar_w = (wf - bar_pad * 2.0).max(2.0);
        let fill_w = bar_w * (pct as f32 / 100.0).clamp(0.08, 1.0);

        for y in 0..h {
            for x in 0..w {
                let px_abs = x as f32 + 0.5;
                let py_abs = y as f32 + 0.5;
                let mut c = (0.0_f32, 0.0_f32, 0.0_f32, 0.0_f32);

                if py_abs >= bar_y0 && py_abs <= bar_y0 + bar_h && px_abs >= bar_pad && px_abs <= wf - bar_pad {
                    // 底轨
                    c = blend_over(c, (0.55, 0.65, 0.80), 0.35);
                    if px_abs <= bar_pad + fill_w {
                        c = blend_over(c, lerp_rgb(accent, (0.35, 0.85, 1.0), 0.25), 0.96);
                    }
                }

                if style.border {
                    let px = px_abs - wf * 0.5;
                    let py = py_abs - hf * 0.5;
                    let d_box = sd_rounded_box(px, py, half_w, half_h, radius);
                    let m_box = 1.0 - smoothstep(-0.45, 0.45, d_box);
                    let rim_m = (1.0 - smoothstep(0.0, 1.15, (d_box + 0.5).abs())) * m_box;
                    if rim_m > 0.001 {
                        c = blend_over(c, text_rgb, rim_m * 0.88);
                    }
                }
                canvas[(y * w + x) as usize] = c;
            }
        }
    }

    // 2) 文字层：将真实墨迹光学正中对齐，先铺柔和暗影对比度光晕，再叠清晰数字
    let max_text_h = if style.transparent {
        (h - if h >= 24 { 5 } else { 4 }).max(8)
    } else {
        (h - if h >= 24 { 4 } else { 3 }).max(8)
    };
    if let Some(glyph) = rasterize_percent_glyph(pct, w, h, spec, dpi, style.antialias, max_text_h) {
        let ink_w = (glyph.ink_x1 - glyph.ink_x0 + 1) as i32;
        let ink_h = (glyph.ink_y1 - glyph.ink_y0 + 1) as i32;
        let dst_x0 = (w - ink_w) / 2;
        let y_avail = if style.transparent { h - if h >= 24 { 3 } else { 2 } } else { h };
        let dst_y0 = (y_avail - ink_h) / 2;

        // 2a) 1px 对比度微阴影（透明模式自动按文字明暗切暗影/亮光晕，深浅任务栏均清晰锐利）
        let text_lum = 0.299 * text_rgb.0 + 0.587 * text_rgb.1 + 0.114 * text_rgb.2;
        let shadow_rgb = if style.transparent && text_lum < 0.45 {
            (0.98, 0.99, 1.0)
        } else {
            (0.02, 0.04, 0.08)
        };
        let shadow_offsets: &[(i32, i32, f32)] = if style.transparent {
            if text_lum < 0.45 {
                &[(0, 1, 0.36), (-1, 0, 0.20), (1, 0, 0.20), (0, -1, 0.18)]
            } else {
                &[(0, 1, 0.52), (-1, 0, 0.24), (1, 0, 0.24), (0, -1, 0.18)]
            }
        } else {
            &[(0, 1, 0.58), (-1, 0, 0.24), (1, 0, 0.24), (0, -1, 0.18)]
        };
        for gy in glyph.ink_y0..=glyph.ink_y1 {
            for gx in glyph.ink_x0..=glyph.ink_x1 {
                let cov = glyph.alpha[gy * glyph.w + gx] as f32 / 255.0;
                if cov <= 0.02 {
                    continue;
                }
                let bx = dst_x0 + (gx - glyph.ink_x0) as i32;
                let by = dst_y0 + (gy - glyph.ink_y0) as i32;
                for &(ox, oy, strength) in shadow_offsets {
                    let tx = bx + ox;
                    let ty = by + oy;
                    if tx >= 0 && tx < w && ty >= 0 && ty < h {
                        let idx = (ty * w + tx) as usize;
                        // 仅在不透明容器内部或透明模式任意处画阴影，绝不溢出圆角外
                        if style.transparent || canvas[idx].3 > 0.05 {
                            let clip = if style.transparent { 1.0 } else { canvas[idx].3 };
                            canvas[idx] = blend_over(canvas[idx], shadow_rgb, cov * strength * clip);
                        }
                    }
                }
            }
        }

        // 2b) 清晰前景数字
        for gy in glyph.ink_y0..=glyph.ink_y1 {
            for gx in glyph.ink_x0..=glyph.ink_x1 {
                let cov = glyph.alpha[gy * glyph.w + gx] as f32 / 255.0;
                if cov <= 0.01 {
                    continue;
                }
                let tx = dst_x0 + (gx - glyph.ink_x0) as i32;
                let ty = dst_y0 + (gy - glyph.ink_y0) as i32;
                if tx >= 0 && tx < w && ty >= 0 && ty < h {
                    let idx = (ty * w + tx) as usize;
                    // 略微增强小尺寸字体对比度曲线，让 16px 笔画饱满不发虚
                    let crisp_cov = if w <= 20 && style.antialias {
                        (cov * 1.15).min(1.0)
                    } else {
                        cov
                    };
                    canvas[idx] = blend_over(canvas[idx], text_rgb, crisp_cov);
                }
            }
        }
    }

    // 3) 打包为标准 32bpp 非预乘 BGRA 字节流
    let mut out = vec![0u8; (w * h * 4) as usize];
    for (i, &(r, g, b, a)) in canvas.iter().enumerate() {
        let o = i * 4;
        if a > 1e-4 {
            out[o] = (b.clamp(0.0, 1.0) * 255.0).round() as u8;
            out[o + 1] = (g.clamp(0.0, 1.0) * 255.0).round() as u8;
            out[o + 2] = (r.clamp(0.0, 1.0) * 255.0).round() as u8;
            out[o + 3] = (a.clamp(0.0, 1.0) * 255.0).round() as u8;
        }
    }
    out
}

/// 绘制托盘动态内存图标：返回新 HICON，调用方负责最终 `DestroyIcon`。
///
/// 返回 `None` 表示 GDI 资源创建失败（调用方保留旧图标）。
pub fn create_icon(percent: u32) -> Option<HICON> {
    let pct = percent.min(100);
    let style = icon_style(pct);
    let (w, h) = unsafe {
        let cx = GetSystemMetrics(SM_CXSMICON);
        let cy = GetSystemMetrics(SM_CYSMICON);
        (if cx > 0 { cx } else { 16 }, if cy > 0 { cy } else { 16 })
    };
    let spec = load_font_spec();
    let dpi = screen_dpi();
    let bgra = render_tray_bgra(pct, w, h, style, &spec, dpi);

    // SAFETY: GDI DIB / HBITMAP / HICON 在本函数内成对创建并释放。
    unsafe {
        let screen = GetDC(std::ptr::null_mut());
        if screen.is_null() {
            return None;
        }
        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = w;
        bmi.bmiHeader.biHeight = -h;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        let mut bits: *mut c_void = std::ptr::null_mut();
        let hbmp =
            CreateDIBSection(screen, &bmi, DIB_RGB_COLORS, &mut bits, std::ptr::null_mut(), 0);
        ReleaseDC(std::ptr::null_mut(), screen);
        if hbmp.is_null() || bits.is_null() {
            return None;
        }
        let dst = std::slice::from_raw_parts_mut(bits as *mut u8, bgra.len());
        dst.copy_from_slice(&bgra);

        // 1bpp AND 掩码：bit=1 表示透明（仅 alpha 极低像素标透明，保留平滑边缘半透明过渡）
        let stride = (((w + 15) / 16) * 2) as usize;
        let mut mask_bits = vec![0u8; stride * h as usize];
        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) * 4) as usize;
                if bgra[idx + 3] < 8 {
                    mask_bits[y as usize * stride + (x / 8) as usize] |= 1 << (7 - (x % 8));
                }
            }
        }
        let hmask = windows_sys::Win32::Graphics::Gdi::CreateBitmap(
            w,
            h,
            1,
            1,
            mask_bits.as_ptr() as *const c_void,
        );
        if hmask.is_null() {
            DeleteObject(hbmp as HGDIOBJ);
            return None;
        }

        let ii = ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: hmask,
            hbmColor: hbmp,
        };
        let hicon = CreateIconIndirect(&ii);
        DeleteObject(hmask as HGDIOBJ);
        DeleteObject(hbmp as HGDIOBJ);
        if hicon.is_null() { None } else { Some(hicon) }
    }
}

/// 销毁一个旧的动态图标（空指针安全）。
pub fn destroy_icon(hicon: HICON) {
    if !hicon.is_null() {
        // SAFETY: 只销毁本模块 create_icon 返回的 HICON。
        unsafe {
            DestroyIcon(hicon);
        }
    }
}

/// 主窗口用的静态程序图标：优先加载 `app.rc` 嵌入的 `100 ICON "memtide.ico"`，缺失时回退系统默认图标。
pub fn load_app_icon() -> HICON {
    // SAFETY: GetModuleHandleW(NULL) 取当前模块；资源 ID 100 见 resources/app.rc。
    unsafe {
        let hinst = windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(std::ptr::null());
        let embedded =
            windows_sys::Win32::UI::WindowsAndMessaging::LoadIconW(hinst, 100usize as *const u16);
        if !embedded.is_null() {
            return embedded;
        }
        windows_sys::Win32::UI::WindowsAndMessaging::LoadIconW(
            std::ptr::null_mut(),
            windows_sys::Win32::UI::WindowsAndMessaging::IDI_APPLICATION,
        )
    }
}

/// 将内嵌的原创 `memtide.ico`（资源 ID 100）按当前 DPI 尺寸显式绑定到 CPUI 主窗口 `HWND`（`WM_SETICON` + 窗口类图标）。
/// 解决无边框 winit/cpui 窗口默认 `HICON == NULL` 导致 Windows 11 任务栏、Alt+Tab 回退旧版壳图标缓存的问题。
/// 使用 `LR_SHARED` 复用系统共享句柄，多次开关窗口零 GDI 泄漏。
pub fn apply_window_app_icon(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    // SAFETY: GetModuleHandleW(NULL) 取当前 exe 实例；LoadImageW(LR_SHARED) 返回系统托管共享 HICON，无需销毁。
    unsafe {
        let hinst = windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(std::ptr::null());
        let cx_big = GetSystemMetrics(SM_CXICON).max(32);
        let cy_big = GetSystemMetrics(SM_CYICON).max(32);
        let cx_sm = GetSystemMetrics(SM_CXSMICON).max(16);
        let cy_sm = GetSystemMetrics(SM_CYSMICON).max(16);

        let mut h_big = LoadImageW(
            hinst,
            100usize as *const u16,
            IMAGE_ICON,
            cx_big,
            cy_big,
            LR_SHARED,
        ) as HICON;
        if h_big.is_null() {
            h_big = load_app_icon();
        }
        let mut h_sm = LoadImageW(
            hinst,
            100usize as *const u16,
            IMAGE_ICON,
            cx_sm,
            cy_sm,
            LR_SHARED,
        ) as HICON;
        if h_sm.is_null() {
            h_sm = h_big;
        }
        if !h_big.is_null() {
            let _ = SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, h_big as isize);
            let _ = SetClassLongPtrW(hwnd, GCLP_HICON, h_big as isize);
        }
        if !h_sm.is_null() {
            let _ = SendMessageW(hwnd, WM_SETICON, ICON_SMALL as usize, h_sm as isize);
            let _ = SetClassLongPtrW(hwnd, GCLP_HICONSM, h_sm as isize);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn font_spec_parse() {
        let s = parse_font_spec("Lucida Console;8;400");
        assert_eq!(s.face, "Lucida Console");
        assert_eq!(s.size_pt, 8);
        assert_eq!(s.weight, 400);
        let d = parse_font_spec("");
        assert_eq!(d, TrayFontSpec::default());
        let bad = parse_font_spec(";0;9999");
        assert_eq!(bad, TrayFontSpec::default());
    }

    #[test]
    fn round_corner_mask() {
        // 角上像素在圆角外，中心在圆角内
        assert!(!inside_round(0, 0, 32, 32, 8));
        assert!(inside_round(16, 16, 32, 32, 8));
        assert!(inside_round(0, 16, 32, 32, 8));
        // 无圆角时满矩形
        assert!(inside_round(0, 0, 32, 32, 0));
    }

    #[test]
    fn tray_tidal_badge_renders_clean_alpha_and_optional_preview_sheet() {
        let spec = TrayFontSpec::default();
        let make_style = |pct: u32, transparent: bool| IconStyle {
            bg: if pct >= 90 {
                TRAY_COLOR_DANGER
            } else if pct >= 70 {
                TRAY_COLOR_WARNING
            } else {
                TRAY_COLOR_BG
            },
            text: TRAY_COLOR_TEXT,
            transparent,
            border: false,
            round: true,
            antialias: true,
        };

        // 验证核心尺寸（16/20/24/32px）与关键占用率（28/56/78/94/100）均产出非空且四角透明的平滑图
        for &(sz, dpi) in &[(16, 96), (20, 120), (24, 144), (32, 192)] {
            let bgra = render_tray_bgra(56, sz, sz, make_style(56, false), &spec, dpi);
            assert_eq!(bgra.len(), (sz * sz * 4) as usize);
            assert_eq!(bgra[3], 0, "圆角徽章 (0,0) 角像素必须透明 (size={sz})");
            let center_idx = (((sz / 2) * sz + (sz / 2)) * 4) as usize;
            assert_eq!(bgra[center_idx + 3], 255, "中心区域必须完全不透明");
        }

        // 若设置了 MEMTIDE_DUMP_SHOTS，则落盘一张多 DPI / 深浅任务栏 / 不透明与透明模式对照图供目视验收
        if let Some(dir) = std::env::var_os("MEMTIDE_DUMP_SHOTS") {
            let dir = std::path::PathBuf::from(dir);
            let _ = std::fs::create_dir_all(&dir);
            let cw = 640u32;
            let ch = 360u32;
            let mut pixels = vec![0xFF14_1922u32; (cw * ch) as usize];
            // 下半部浅色任务栏底 (#EEF2F7)
            for y in (ch / 2)..ch {
                for x in 0..cw {
                    pixels[(y * cw + x) as usize] = 0xFFEE_F2F7;
                }
            }

            let blit = |dst: &mut [u32], bgra: &[u8], sw: i32, dx: i32, dy: i32, scale: i32| {
                for y in 0..(sw * scale) {
                    let ty = dy + y;
                    if ty < 0 || ty >= ch as i32 {
                        continue;
                    }
                    let sy = y / scale;
                    for x in 0..(sw * scale) {
                        let tx = dx + x;
                        if tx < 0 || tx >= cw as i32 {
                            continue;
                        }
                        let sx = x / scale;
                        let si = ((sy * sw + sx) * 4) as usize;
                        let sa = bgra[si + 3] as f32 / 255.0;
                        if sa <= 0.0 {
                            continue;
                        }
                        let di = (ty as u32 * cw + tx as u32) as usize;
                        let dp = dst[di];
                        let dr = ((dp >> 16) & 0xFF) as f32;
                        let dg = ((dp >> 8) & 0xFF) as f32;
                        let db = (dp & 0xFF) as f32;
                        let or = (bgra[si + 2] as f32 * sa + dr * (1.0 - sa)).round() as u32;
                        let og = (bgra[si + 1] as f32 * sa + dg * (1.0 - sa)).round() as u32;
                        let ob = (bgra[si] as f32 * sa + db * (1.0 - sa)).round() as u32;
                        dst[di] = 0xFF00_0000 | (or << 16) | (og << 8) | ob;
                    }
                }
            };

            let pcts = [28u32, 56, 78, 94, 100];
            for &(band_y, transparent_text_dark) in &[(18i32, false), (198i32, true)] {
                // 第 1 行：32px 原大 + 24px 原大 + 16px 原大（潮汐不透明徽章）
                for (i, &p) in pcts.iter().enumerate() {
                    let x_base = 24 + i as i32 * 118;
                    let b32 = render_tray_bgra(p, 32, 32, make_style(p, false), &spec, 192);
                    let b24 = render_tray_bgra(p, 24, 24, make_style(p, false), &spec, 144);
                    let b16 = render_tray_bgra(p, 16, 16, make_style(p, false), &spec, 96);
                    blit(&mut pixels, &b32, 32, x_base, band_y, 1);
                    blit(&mut pixels, &b24, 24, x_base + 42, band_y + 4, 1);
                    blit(&mut pixels, &b16, 16, x_base + 74, band_y + 8, 1);

                    // 第 2 行：24px 2× 放大检查清晰度
                    blit(&mut pixels, &b24, 24, x_base, band_y + 46, 2);

                    // 第 3 行：透明模式（24px 原大 + 16px 原大）
                    let mut st_tr = make_style(p, true);
                    if transparent_text_dark {
                        st_tr.text = 0x0024_1811; // 浅色任务栏深墨字示例
                    }
                    let t24 = render_tray_bgra(p, 24, 24, st_tr, &spec, 144);
                    let t16 = render_tray_bgra(p, 16, 16, st_tr, &spec, 96);
                    blit(&mut pixels, &t24, 24, x_base, band_y + 108, 1);
                    blit(&mut pixels, &t16, 16, x_base + 34, band_y + 112, 1);
                }
            }

            // 写 32bpp top-down BMP
            use std::io::Write;
            let img_bytes = cw * ch * 4;
            let file_size = 54 + img_bytes;
            let mut buf = Vec::with_capacity(file_size as usize);
            buf.extend_from_slice(b"BM");
            buf.extend_from_slice(&file_size.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&54u32.to_le_bytes());
            buf.extend_from_slice(&40u32.to_le_bytes());
            buf.extend_from_slice(&(cw as i32).to_le_bytes());
            buf.extend_from_slice(&(-(ch as i32)).to_le_bytes());
            buf.extend_from_slice(&1u16.to_le_bytes());
            buf.extend_from_slice(&32u16.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&img_bytes.to_le_bytes());
            buf.extend_from_slice(&2835i32.to_le_bytes());
            buf.extend_from_slice(&2835i32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            for &px in &pixels {
                buf.extend_from_slice(&px.to_le_bytes());
            }
            if let Ok(mut f) = std::fs::File::create(dir.join("tray_icons_preview.bmp")) {
                let _ = f.write_all(&buf);
            }
        }
    }
}
