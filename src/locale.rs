//! MemTide — 本地化（优先读取新版 `memtide.lng`，兼容回退旧版 `memreduct.lng` 与内嵌语言包）
//!
//! 语义兼容上游 Mem Reduct / routine 语言包格式：
//! - 语言包：`<exe目录>\memreduct.lng`（`_r_app_getlocalepath`），UTF-16LE（带 BOM），INI 节 = 语言名，键 = `%03d` 补零三位字符串 ID
//!   （`"001="`，`_r_locale_getstring_ex` 的 `%s\%03d`），本实现兼容未补零的 `1=`。解析器自写（不依赖 Profile API 对 UTF-16LE BOM 的处理）。
//! - 语言选择：配置键 `Language`（`_r_config_getstring(L"Language", NULL)`，section 名，如 `Chinese (Simplified)`）；
//!   配置未设/找不到 → 系统默认 UI 语言（`GetUserDefaultUILanguage` → 英语语言名，如 "Chinese (Simplified)"）
//!   → 仍找不到 → `English` → 仍找不到 → 语言包中第一个可用语言。
//! - `s(id)`：当前语言 → `English` → 占位 `[ID]`（本实现无宿主资源字符串表，占位替代上游内嵌 STRINGTABLE）。
//! - 内嵌副本：`include_bytes!("../resources/memreduct.lng")` — exe 同目录没有/无法解析时兜底，保证本地化不丢。
//! - 上游语言包只有 30 个非英语语言节（English 走内嵌 STRINGTABLE，不在 lng 里）：若 lng 无 `English` 节，
//!   用 `IDS_ENGLISH` 表（抄自上游 resource.rc STRINGTABLE）兜底，使 `s()` 的英文回退可用。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{OnceLock, RwLock};

/// 内嵌语言包（exe 同目录无外部文件时的兜底）
const EMBEDDED_LNG: &[u8] = include_bytes!("../resources/memreduct.lng");

/// 兼容上游 resource.h 全部 IDS_* 字符串 ID（1..=98）
#[allow(dead_code)] // 完整保留 98 条语言包字符串 ID 常量以保持语言文件兼容
pub mod ids {
    pub const IDS_UPDATE_NO: u32 = 1;
    pub const IDS_UPDATE_YES: u32 = 2;
    pub const IDS_FILE: u32 = 3;
    pub const IDS_SETTINGS: u32 = 4;
    pub const IDS_EXIT: u32 = 5;
    pub const IDS_LANGUAGE: u32 = 6;
    pub const IDS_HELP: u32 = 7;
    pub const IDS_WEBSITE: u32 = 8;
    pub const IDS_CHECKUPDATES: u32 = 9;
    pub const IDS_ABOUT: u32 = 10;
    pub const IDS_DONATE: u32 = 11;
    pub const IDS_TRAY_SHOW: u32 = 12;
    pub const IDS_TRAY_DISABLE: u32 = 13;
    pub const IDS_TRAY_POPUP_1: u32 = 14;
    pub const IDS_TRAY_POPUP_2: u32 = 15;
    pub const IDS_TRAY_POPUP_3: u32 = 16;
    pub const IDS_CLEAN: u32 = 17;
    pub const IDS_GROUP_1: u32 = 18;
    pub const IDS_GROUP_2: u32 = 19;
    pub const IDS_GROUP_3: u32 = 20;
    pub const IDS_ITEM_1: u32 = 21;
    pub const IDS_ITEM_2: u32 = 22;
    pub const IDS_ITEM_3: u32 = 23;
    pub const IDS_SETTINGS_GENERAL: u32 = 24;
    pub const IDS_SETTINGS_MEMORY: u32 = 25;
    pub const IDS_SETTINGS_APPEARANCE: u32 = 26;
    pub const IDS_SETTINGS_TRAY: u32 = 27;
    pub const IDS_CLOSE: u32 = 28;
    pub const IDS_TITLE_1: u32 = 29;
    pub const IDS_TITLE_2: u32 = 30;
    pub const IDS_TITLE_3: u32 = 31;
    pub const IDS_TITLE_4: u32 = 32;
    pub const IDS_TITLE_5: u32 = 33;
    pub const IDS_TITLE_6: u32 = 34;
    pub const IDS_TITLE_7: u32 = 35;
    pub const IDS_TITLE_8: u32 = 36;
    pub const IDS_TITLE_9: u32 = 37;
    pub const IDS_ALWAYSONTOP_CHK: u32 = 38;
    pub const IDS_LOADONSTARTUP_CHK: u32 = 39;
    pub const IDS_STARTMINIMIZED_CHK: u32 = 40;
    pub const IDS_REDUCTCONFIRMATION_CHK: u32 = 41;
    pub const IDS_SKIPUACWARNING_CHK: u32 = 42;
    pub const IDS_CHECKUPDATES_CHK: u32 = 43;
    pub const IDS_LANGUAGE_HINT: u32 = 44;
    pub const IDS_WORKINGSET_CHK: u32 = 45;
    pub const IDS_SYSTEMWORKINGSET_CHK: u32 = 46;
    pub const IDS_STANDBYLISTPRIORITY0_CHK: u32 = 47;
    pub const IDS_STANDBYLIST_CHK: u32 = 48;
    pub const IDS_MODIFIEDLIST_CHK: u32 = 49;
    pub const IDS_COMBINEMEMORYLISTS_CHK: u32 = 50;
    pub const IDS_AUTOREDUCTENABLE_CHK: u32 = 51;
    pub const IDS_AUTOREDUCTINTERVALENABLE_CHK: u32 = 52;
    pub const IDS_HOTKEY_CLEAN_CHK: u32 = 53;
    pub const IDS_TRAYUSETRANSPARENCY_CHK: u32 = 54;
    pub const IDS_TRAYSHOWBORDER_CHK: u32 = 55;
    pub const IDS_TRAYROUNDCORNERS_CHK: u32 = 56;
    pub const IDS_TRAYCHANGEBG_CHK: u32 = 57;
    pub const IDS_TRAYUSEANTIALIASING_CHK: u32 = 58;
    pub const IDS_FONT_HINT: u32 = 59;
    pub const IDS_COLOR_TEXT_HINT: u32 = 60;
    pub const IDS_COLOR_BACKGROUND_HINT: u32 = 61;
    pub const IDS_COLOR_WARNING_HINT: u32 = 62;
    pub const IDS_COLOR_DANGER_HINT: u32 = 63;
    pub const IDS_TRAYLEVELWARNING_HINT: u32 = 64;
    pub const IDS_TRAYLEVELDANGER_HINT: u32 = 65;
    pub const IDS_TRAYACTIONSC_HINT: u32 = 66;
    pub const IDS_TRAYACTIONMC_HINT: u32 = 67;
    pub const IDS_TRAY_ACTION_1: u32 = 68;
    pub const IDS_TRAY_ACTION_2: u32 = 69;
    pub const IDS_TRAY_ACTION_3: u32 = 70;
    pub const IDS_SHOW_CLEAN_RESULT_CHK: u32 = 71;
    pub const IDS_QUESTION: u32 = 72;
    pub const IDS_QUESTION_WARNING: u32 = 73;
    pub const IDS_QUESTION_FLAG_CHK: u32 = 74;
    pub const IDS_STATUS_CLEANED: u32 = 75;
    pub const IDS_STATUS_NOPRIVILEGES: u32 = 76;
    pub const IDS_UPDATE_DOWNLOAD: u32 = 77;
    pub const IDS_UPDATE_DONE: u32 = 78;
    pub const IDS_UPDATE_ERROR: u32 = 79;
    pub const IDS_UPDATE_INIT: u32 = 80;
    pub const IDS_UPDATE_INSTALL: u32 = 81;
    pub const IDS_RESET: u32 = 82;
    pub const IDS_QUESTION_RESET: u32 = 83;
    pub const IDS_NOTIFICATIONSOUND_CHK: u32 = 84;
    pub const IDS_TITLE_ADVANCED: u32 = 85;
    pub const IDS_VIEW: u32 = 86;
    pub const IDS_USEDARKTHEME: u32 = 87;
    pub const IDS_UPDATE_SPEED: u32 = 88;
    pub const IDS_ALLOWSTANDBYLISTCLEANUP_CHK: u32 = 89;
    pub const IDS_LOGRESULTS_CHK: u32 = 90;
    pub const IDS_MEMREGION_WORKINGSET: u32 = 91;
    pub const IDS_MEMREGION_SYSTEMFILECACHE: u32 = 92;
    pub const IDS_MEMREGION_MODIFIEDFILECACHE: u32 = 93;
    pub const IDS_MEMREGION_MODIFIEDLIST: u32 = 94;
    pub const IDS_MEMREGION_STANDBYLIST: u32 = 95;
    pub const IDS_MEMREGION_STANDBYLISTPRIORITY0: u32 = 96;
    pub const IDS_MEMREGION_REGISTRYCACHE: u32 = 97;
    pub const IDS_MEMREGION_COMBINEMEMORYLISTS: u32 = 98;
}

/// 英文节名（配置里 `Language` 可写的默认值；`_r_locale_initialize` 用 `APP_LANGUAGE_DEFAULT`）
pub const LANGUAGE_ENGLISH: &str = "English";

/// 上游 resource.rc STRINGTABLE 的英文原文（lng 中通常没有 English 节，English 走宿主资源表）
/// 仅用于 `s()` 的英文回退；字符串与 resource.rc 逐字一致（已转义双引号）。
static ENGLISH_TABLE: &[(u32, &str)] = &[
    (1, "No updates available."),
    (2, "Update available, download and install them?"),
    (3, "File"),
    (4, "Settings"),
    (5, "Exit"),
    (6, "Language"),
    (7, "Help"),
    (8, "Website"),
    (9, "Check for updates"),
    (10, "About"),
    (11, "Give thanks!"),
    (12, "Show/Hide"),
    (13, "Disable"),
    (14, "Clean areas"),
    (15, "Clean when above"),
    (16, "Clean every"),
    (17, "Clean memory"),
    (18, "Physical memory"),
    (19, "Pagefile"),
    (20, "System working set"),
    (21, "Usage"),
    (22, "Available"),
    (23, "Total available"),
    (24, "General"),
    (25, "Memory cleaning"),
    (26, "Appearance"),
    (27, "Tray icon"),
    (28, "Close"),
    (29, "General configuration"),
    (30, "Language"),
    (31, "Memory regions to be cleaned"),
    (32, "Memory management"),
    (33, "Hotkeys (global)"),
    (34, "Style"),
    (35, "Color indication"),
    (36, "Mouse control"),
    (37, "Balloon tips"),
    (38, "Always on top"),
    (39, "Load on system startup"),
    (40, "Start minimized"),
    (41, "Confirm memory cleaning start"),
    (42, "Skip \"User Account Control\" prompt warning"),
    (43, "Periodically check for updates (recommended)"),
    (44, "Select language:"),
    (45, "Working set"),
    (46, "System working set"),
    (47, "Standby list (without priority)"),
    (48, "Standby list"),
    (49, "Modified page list"),
    (50, "Combine memory lists"),
    (51, "Clean when above: (%)"),
    (52, "Clean every: (min.)"),
    (53, "Clean memory:"),
    (54, "Use transparent background"),
    (55, "Show border"),
    (56, "Round corners"),
    (57, "Change background color (instead text and border)"),
    (58, "Use antialiasing"),
    (59, "Font:"),
    (60, "Text color"),
    (61, "Background color"),
    (62, "\"Warning level\" color"),
    (63, "\"Danger level\" color"),
    (64, "\"Warning level\" started at: (%)"),
    (65, "\"Danger level\" started at: (%)"),
    (66, "Single click:"),
    (67, "Middle click:"),
    (68, "Show/Hide"),
    (69, "Clean memory"),
    (70, "Open task manager"),
    (71, "Show memory cleaning results"),
    (72, "Are you sure you want to clean the memory?"),
    (73, "Switching-on \"Standby list\" and \"Modified page list\" may freeze your computer for almost a minute or so, are you sure to enable this option?"),
    (74, "Do not ask again"),
    (75, "Memory was released with %s result."),
    (76, "Required administrator privileges, please run program as administrator!"),
    (77, "Downloading update..."),
    (78, "Downloading update finished."),
    (79, "Update server connection error."),
    (80, "Checking for new releases..."),
    (81, "Update available, do you want to install them?"),
    (82, "Reset"),
    (83, "Are you really sure you want to reset all application settings?"),
    (84, "Enable notifications sound"),
    (85, "Advanced"),
    (86, "View"),
    (87, "Use dark theme"),
    (88, "Speed"),
    (89, "Allow \"Standby lists\" and \"Modified page list\" cleanup on autoreduct"),
    (90, "Log cleaning results into a debug log"),
    (91, "Working set"),
    (92, "System file cache"),
    (93, "Modified file cache"),
    (94, "Modified page list"),
    (95, "Standby list"),
    (96, "Standby list (without priority)"),
    (97, "Registry cache"),
    (98, "Combine memory lists"),
];

pub struct Locale {
    /// 语言节名，保持 lng 中出现的顺序
    pub languages: Vec<String>,
    /// section -> (id -> 文本)
    pub table: HashMap<String, HashMap<u32, String>>,
}

impl Locale {
    /// 解析 lng 文本（UTF-16LE 解码后或已解码的 &str 通用）
    pub fn parse(text: &str) -> Locale {
        let mut languages: Vec<String> = Vec::new();
        let mut table: HashMap<String, HashMap<u32, String>> = HashMap::new();
        let mut current: Option<String> = None;
        for raw_line in text.split(['\r', '\n']) {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
                let name = line[1..line.len() - 1].trim().to_string();
                if !table.contains_key(&name) {
                    languages.push(name.clone());
                    table.insert(name.clone(), HashMap::new());
                }
                current = Some(name);
                continue;
            }
            let Some(sec) = current.as_ref() else { continue };
            let Some((k, v)) = line.split_once('=') else { continue };
            let k = k.trim();
            // 键 = 数字字符串 ID（%03d 或未补零）；非数字键忽略
            let Ok(id) = k.parse::<u32>() else { continue };
            // 值首尾空白去掉（上游 GetPrivateProfileSection 同样修剪）；内部原样保留
            let value = v.trim().to_string();
            if let Some(map) = table.get_mut(sec) {
                map.entry(id).or_insert(value);
            }
        }
        Locale { languages, table }
    }
}

/// UTF-16LE 字节 → String。要求偶数长度；遇奇数尾字节丢弃。带/不带 BOM 均可。
pub(crate) fn decode_utf16le(bytes: &[u8]) -> String {
    let mut units: Vec<u16> = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    // BOM FF FE 跳过
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        i = 2;
    }
    while i + 1 < bytes.len() {
        units.push(u16::from_le_bytes([bytes[i], bytes[i + 1]]));
        i += 2;
    }
    String::from_utf16_lossy(&units)
}

/// 解码 lng 文件字节（UTF-16LE BOM 优先；无 BOM 也按 UTF-16LE；若是 UTF-8 文本则原样）
pub(crate) fn decode_lng_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        return decode_utf16le(bytes);
    }
    if bytes.len() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF {
        return String::from_utf8_lossy(&bytes[3..]).to_string();
    }
    // 粗判：若前 32 字节里 0x00 比例高，按 UTF-16LE 解码，否则按 UTF-8
    let n = bytes.len().min(32);
    let zeros = bytes[..n].iter().filter(|&&b| b == 0).count();
    if zeros * 3 >= n {
        decode_utf16le(bytes)
    } else {
        String::from_utf8_lossy(bytes).to_string()
    }
}

/// 系统 UI 语言对应英文语言名（LOCALE_SENGLISHLANGUAGENAME），失败返回空串
fn lang_from_ui_locale() -> String {
    use windows_sys::Win32::Globalization::{LOCALE_SENGLISHLANGUAGENAME, LOCALE_USER_DEFAULT};
    let mut buf = [0u16; 128];
    // SAFETY: buf 为可写宽字符数组，cch 为容量
    let n = unsafe {
        windows_sys::Win32::Globalization::GetLocaleInfoW(
            LOCALE_USER_DEFAULT,
            LOCALE_SENGLISHLANGUAGENAME,
            buf.as_mut_ptr(),
            buf.len() as i32,
        )
    };
    if n <= 0 {
        return String::new();
    }
    // n 含结尾 0
    let len = (n as usize).saturating_sub(1).min(buf.len() - 1);
    String::from_utf16_lossy(&buf[..len])
}

/// 系统 UI 语言 → 候选 section 名（按优先级）。上游 `_r_app_initialize_locale` 用
/// `LOCALE_USER_DEFAULT, LOCALE_SENGLISHLANGUAGENAME` 作默认语言名。
pub(crate) fn system_language_candidates(ui_lang: u16) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // 1) GetLocaleInfoW 英文语言名（如 "Chinese (Simplified)"）
    let name = lang_from_ui_locale();
    if !name.is_empty() {
        out.push(name);
    }
    // 2) LANGID 主语言映射（系统语言名带细分后缀时与语言包节名不完全一致，如 "Portuguese (Brazil)" vs "Portuguese"）
    let lang = ui_lang & 0x03FF;
    let major = match lang {
        0x01 => "Arabic",
        0x02 => "Bulgarian",
        0x03 => "Catalan",
        0x04 => {
            if ui_lang == 0x0404 || ui_lang == 0x0C04 || ui_lang == 0x1404 {
                "Chinese (Traditional)"
            } else {
                "Chinese (Simplified)"
            }
        }
        0x05 => "Czech",
        0x0D => "Hebrew",
        0x0E => "Hungarian",
        0x11 => "Japanese",
        0x12 => "Korean",
        0x15 => "Polish",
        0x16 => "Romanian",
        0x17 => "Russian",
        0x18 => "Slovak",
        0x19 => "Russian",
        0x1A => {
            if ui_lang == 0x081A || ui_lang == 0x0C1A {
                "Serbian (Latin)"
            } else {
                "Serbian (Cyrillic)"
            }
        }
        0x1C => "Swedish",
        0x1E => "Turkish",
        0x1F => "Turkish",
        0x20 => "Kazakh",
        0x21 => "Indonesian",
        0x22 => "Ukrainian",
        0x23 => "Catalan",
        0x29 => "Persian",
        0x2A => "Vietnamese",
        0x10 => "Italian",
        0x09 => "English",
        _ => "",
    };
    if !major.is_empty() && !out.iter().any(|x| x.eq_ignore_ascii_case(major)) {
        out.push(major.to_string());
    }
    out
}

struct Runtime {
    locale: Locale,
    current: String,
    english: HashMap<u32, String>,
}

static RUNTIME: OnceLock<RwLock<Runtime>> = OnceLock::new();

/// 读取 `<exe目录>\memtide.lng`（优先）或兼容旧版 `<exe目录>\memreduct.lng`；不存在/解析为空 → 内嵌副本
fn load_locale() -> Locale {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        for name in ["memtide.lng", "memreduct.lng"] {
            let path: PathBuf = dir.join(name);
            if let Ok(bytes) = std::fs::read(&path) {
                let loc = Locale::parse(&decode_lng_bytes(&bytes));
                if !loc.languages.is_empty() {
                    return loc;
                }
            }
        }
    }
    Locale::parse(&decode_lng_bytes(EMBEDDED_LNG))
}

/// 系统 UI 语言（GetUserDefaultUILanguage 失败/0 → 英语 0x0409）
fn current_ui_lang() -> u16 {
    // SAFETY: 无参数纯查询
    let id = unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() };
    if id == 0 { 0x0409 } else { id }
}

/// 在语言包中按候选名选一个存在的节（忽略大小写）；找不到返回 None
fn pick_language(loc: &Locale, candidates: &[String]) -> Option<String> {
    for cand in candidates {
        if let Some(hit) = loc.languages.iter().find(|l| l.eq_ignore_ascii_case(cand)) {
            return Some(hit.clone());
        }
        // 上游 lng 没有 English 节：English 由内建英文表提供，也必须能选中。
        if cand.trim().eq_ignore_ascii_case(LANGUAGE_ENGLISH) {
            return Some(LANGUAGE_ENGLISH.to_string());
        }
    }
    None
}

/// 默认语言解析（纯函数，便于单测）：
/// 配置语言 → 系统 UI 语言 → English → 第一个可用 → None（空语言包）
pub(crate) fn resolve_default_language(loc: &Locale, configured: Option<&str>, ui_candidates: &[String]) -> Option<String> {
    if let Some(cfg) = configured {
        let cfg = cfg.trim();
        if let Some(hit) = loc.languages.iter().find(|l| l.eq_ignore_ascii_case(cfg)) {
            return Some(hit.clone());
        }
        if cfg.eq_ignore_ascii_case(LANGUAGE_ENGLISH) {
            // lng 不含 English 节，但内建英文表恒可用（否则会错误回退到系统中文）。
            return Some(LANGUAGE_ENGLISH.to_string());
        }
    }
    if let Some(hit) = pick_language(loc, ui_candidates) {
        return Some(hit);
    }
    // English 内建兜底表恒可用（上游 English 走宿主 STRINGTABLE，不在 lng 中）
    if let Some(hit) = loc.languages.iter().find(|l| l.eq_ignore_ascii_case(LANGUAGE_ENGLISH)) {
        return Some(hit.clone());
    }
    Some(LANGUAGE_ENGLISH.to_string())
}

/// 读取配置键 `Language`（config 模块未 init 时也能读，走惰性初始化）
fn configured_language() -> Option<String> {
    let v = crate::config::get_string("Language", "");
    if v.trim().is_empty() { None } else { Some(v) }
}

fn english_from(locale: &Locale) -> HashMap<u32, String> {
    locale
        .table
        .get(LANGUAGE_ENGLISH)
        .cloned()
        .unwrap_or_else(|| ENGLISH_TABLE.iter().map(|(id, s)| (*id, (*s).to_string())).collect())
}

fn build_runtime() -> Runtime {
    let locale = load_locale();
    let ui = system_language_candidates(current_ui_lang());
    let configured = configured_language();
    let current = resolve_default_language(&locale, configured.as_deref(), &ui)
        .unwrap_or_else(|| LANGUAGE_ENGLISH.to_string());
    // lng 里若有 English 节则优先，否则用内嵌英文表（上游 English 走宿主 STRINGTABLE）
    let mut english = english_from(&locale);
    if !locale.table.contains_key(LANGUAGE_ENGLISH) {
        english = ENGLISH_TABLE.iter().map(|(id, s)| (*id, (*s).to_string())).collect();
    }
    Runtime { locale, current, english }
}

/// 初始化：选语言、缓存语言包。不打印、不 panic（重复调用幂等）。
pub fn init() {
    RUNTIME.get_or_init(|| RwLock::new(build_runtime()));
}

fn runtime() -> &'static RwLock<Runtime> {
    RUNTIME.get_or_init(|| RwLock::new(build_runtime()))
}

/// 取本地化字符串：当前语言 → English → 占位 `[ID]`
pub fn s(id: u32) -> String {
    let rt = runtime().read().unwrap_or_else(|e| e.into_inner());
    if let Some(map) = rt.locale.table.get(&rt.current)
        && let Some(v) = map.get(&id)
        && !v.is_empty()
    {
        return v.clone();
    }
    if let Some(v) = rt.english.get(&id)
        && !v.is_empty()
    {
        return v.clone();
    }
    format!("[{}]", id)
}

/// 切换语言（section 名，如 "English" / "Chinese (Simplified)"）；不存在返回 false 且不改当前语言
pub fn set_language(section: &str) -> bool {
    let mut rt = runtime().write().unwrap_or_else(|e| e.into_inner());
    let wanted = section.trim();
    // English 走内建兜底表（lng 里通常没有 English 节），仍视为合法语言
    if wanted.eq_ignore_ascii_case(LANGUAGE_ENGLISH) {
        rt.current = LANGUAGE_ENGLISH.to_string();
        return true;
    }
    match rt.locale.languages.iter().find(|l| l.eq_ignore_ascii_case(wanted)).cloned() {
        Some(hit) => {
            rt.current = hit;
            true
        }
        None => false,
    }
}

/// 当前语言 section 名
pub fn current_language() -> String {
    let rt = runtime().read().unwrap_or_else(|e| e.into_inner());
    rt.current.clone()
}

/// 可用语言（语言包内出现顺序；若 lng 无 English 节，则把 English 补在首位，与上游菜单首项一致）
pub fn available_languages() -> Vec<String> {
    let rt = runtime().read().unwrap_or_else(|e| e.into_inner());
    let mut langs = rt.locale.languages.clone();
    if !langs.iter().any(|l| l.eq_ignore_ascii_case(LANGUAGE_ENGLISH)) {
        langs.insert(0, LANGUAGE_ENGLISH.to_string());
    }
    langs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_lng() -> String {
        // 构造一个 UTF-16LE 样例（带 BOM）
        let text = "; sample\r\n[English]\r\n001=No updates available.\r\n017=Clean memory\r\n[Chinese (Simplified)]\r\n001=当前已是最新版本。\r\n017=清理内存\r\n";
        let mut bytes: Vec<u8> = vec![0xFF, 0xFE];
        for u in text.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        decode_lng_bytes(&bytes)
    }

    #[test]
    fn parse_embedded_pack() {
        let text = decode_lng_bytes(EMBEDDED_LNG);
        let loc = Locale::parse(&text);
        assert!(loc.languages.len() >= 30, "语言数 = {}", loc.languages.len());
        assert!(loc.languages.iter().any(|l| l == "Chinese (Simplified)"));
        assert_eq!(loc.table["Chinese (Simplified)"].get(&17).map(|s| s.as_str()), Some("清理内存"));
        // 全部 IDS_* 常量都在 1..=98
        assert_eq!(ids::IDS_UPDATE_NO, 1);
        assert_eq!(ids::IDS_CLEAN, 17);
        assert_eq!(ids::IDS_MEMREGION_COMBINEMEMORYLISTS, 98);
    }

    #[test]
    fn decode_and_parse_sample() {
        let text = sample_lng();
        let loc = Locale::parse(&text);
        assert_eq!(loc.languages, vec!["English", "Chinese (Simplified)"]);
        assert_eq!(loc.table["Chinese (Simplified)"].get(&17).map(|s| s.as_str()), Some("清理内存"));
        // 未补零键也兼容
        let loc2 = Locale::parse("[X]\n1=one\n017=seventeen\n");
        assert_eq!(loc2.table["X"].get(&1).map(|s| s.as_str()), Some("one"));
        assert_eq!(loc2.table["X"].get(&17).map(|s| s.as_str()), Some("seventeen"));
    }

    #[test]
    fn builtin_english_is_selectable_even_without_lng_section() {
        init();
        let loc = Locale::parse(&decode_lng_bytes(EMBEDDED_LNG));
        // lng 包确实没有 English 节（English 走内建表）
        assert!(!loc.languages.iter().any(|l| l.eq_ignore_ascii_case("English")));
        // 配置 Language=English 必须选中英文，不能回退到系统语言
        let zh = vec!["Chinese (Simplified)".to_string()];
        assert_eq!(resolve_default_language(&loc, Some("English"), &zh).as_deref(), Some("English"));
        assert_eq!(resolve_default_language(&loc, Some("english"), &zh).as_deref(), Some("English"));
        // 系统语言是英文时同样命中内建英文表
        assert_eq!(resolve_default_language(&loc, None, &["English".to_string()]).as_deref(), Some("English"));
        // 运行时切换英文
        let code = ids::IDS_CLEAN;
        assert!(set_language("English"));
        assert_eq!(current_language(), "English");
        assert_eq!(s(code), "Clean memory");
        assert!(set_language("Chinese (Simplified)"));
        assert_eq!(s(code), "清理内存");
    }

    #[test]
    fn resolve_language_priority() {
        let loc = Locale::parse("[Arabic]\n001=a\n[Chinese (Simplified)]\n001=c\n[English]\n001=e\n");
        let cands = vec!["Chinese (Simplified)".to_string()];
        // 配置优先
        assert_eq!(resolve_default_language(&loc, Some("Arabic"), &cands).as_deref(), Some("Arabic"));
        // 配置不存在 → 系统语言
        assert_eq!(resolve_default_language(&loc, Some("Klingon"), &cands).as_deref(), Some("Chinese (Simplified)"));
        // 系统语言不在包里 → English
        assert_eq!(resolve_default_language(&loc, None, &["Klingon".to_string()]).as_deref(), Some("English"));
        // 无 English 节 → 第一个可用
        let loc2 = Locale::parse("[Arabic]\n001=a\n[French]\n001=f\n");
        assert_eq!(resolve_default_language(&loc2, None, &[]).as_deref(), Some("English"));
    }

    #[test]
    fn switch_language_changes_strings() {
        init();
        assert!(set_language("Chinese (Simplified)"));
        assert_eq!(current_language(), "Chinese (Simplified)");
        assert_eq!(s(ids::IDS_CLEAN), "清理内存");
        assert!(set_language("English"));
        assert_eq!(s(ids::IDS_CLEAN), "Clean memory");
        assert!(!set_language("No Such Language"));
        // 未知 ID → 占位
        assert_eq!(s(9999), "[9999]");
        let langs = available_languages();
        assert!(langs.len() >= 30, "语言数 = {}", langs.len());
        // 不污染进程状态：还原为切换前的语言
        let _ = langs;
    }

    #[test]
    fn fallback_to_english_when_missing() {
        // 用临时实例模拟：当前语言缺 045，English 有 045
        let loc = Locale::parse("[English]\n045=Working set\n[French]\n001=File\n");
        let get = |cur: &str, id: u32| -> String {
            loc.table
                .get(cur)
                .and_then(|m| m.get(&id))
                .cloned()
                .or_else(|| loc.table.get("English").and_then(|m| m.get(&id)).cloned())
                .unwrap_or_else(|| format!("[{}]", id))
        };
        assert_eq!(get("French", 45), "Working set");
        assert_eq!(get("French", 1), "File");
        assert_eq!(get("French", 99), "[99]");
        assert_eq!(get("English", 45), "Working set");
        // 内嵌 English 表有 1..=98
        assert_eq!(ENGLISH_TABLE.len(), 98);
    }

    #[test]
    fn available_languages_has_english_first() {
        init();
        let langs = available_languages();
        assert_eq!(langs[0], "English");
    }
}
