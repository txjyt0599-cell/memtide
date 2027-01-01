//! MemTide Windows system proxy (WinINet / HKCU Internet Settings) management.
//!
//! Pure std + raw Win32 FFI (advapi32 / wininet / kernel32). No external crates.
//! Safety model: apply writes a rollback backup (original snapshot + applied_server) before
//! touching the registry; restore refuses to overwrite third-party changes and archives the
//! backup as ".restored" / ".superseded" instead of deleting it.

#![allow(dead_code)]

use std::ffi::c_void;
use std::fs;
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const INTERNET_SETTINGS_SUBKEY: &str =
    "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
const VALUE_PROXY_ENABLE: &str = "ProxyEnable";
const VALUE_PROXY_SERVER: &str = "ProxyServer";
const VALUE_PROXY_OVERRIDE: &str = "ProxyOverride";

/// Bypass entries always appended (deduplicated) when MemTide manages the system proxy.
pub(crate) const PROXY_BYPASS_EXTRA: &[&str] = &[
    "localhost",
    "127.*",
    "10.*",
    "172.16.*",
    "192.168.*",
    "<local>",
];

const BACKUP_SCHEMA_VERSION: u32 = 1;

type Hkey = *mut c_void;

const HKEY_CURRENT_USER: Hkey = (0x8000_0001u32 as i32 as isize) as Hkey;
const KEY_READ: u32 = 0x0002_0019;
const KEY_SET_VALUE: u32 = 0x0000_0002;
const REG_OPTION_NON_VOLATILE: u32 = 0;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;
const ERROR_SUCCESS: i32 = 0;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_MORE_DATA: i32 = 234;
const INTERNET_OPTION_REFRESH: u32 = 37;
const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        hkey: Hkey,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut Hkey,
    ) -> i32;
    fn RegCreateKeyExW(
        hkey: Hkey,
        lp_sub_key: *const u16,
        reserved: u32,
        lp_class: *mut u16,
        options: u32,
        sam_desired: u32,
        lp_security_attributes: *mut c_void,
        phk_result: *mut Hkey,
        lpdw_disposition: *mut u32,
    ) -> i32;
    fn RegQueryValueExW(
        hkey: Hkey,
        lp_value_name: *const u16,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> i32;
    fn RegSetValueExW(
        hkey: Hkey,
        lp_value_name: *const u16,
        reserved: u32,
        dw_type: u32,
        lp_data: *const u8,
        cb_data: u32,
    ) -> i32;
    fn RegDeleteValueW(hkey: Hkey, lp_value_name: *const u16) -> i32;
    fn RegCloseKey(hkey: Hkey) -> i32;
}

#[link(name = "wininet")]
unsafe extern "system" {
    fn InternetSetOptionW(
        h_internet: *mut c_void,
        dw_option: u32,
        lp_buffer: *mut c_void,
        dw_buffer_length: u32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn MoveFileExW(
        lp_existing_file_name: *const u16,
        lp_new_file_name: *const u16,
        dw_flags: u32,
    ) -> i32;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemProxyState {
    pub proxy_enable: u32,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
}

// ---------------------------------------------------------------------------
// Pure logic (unit-testable without touching the real HKCU)
// ---------------------------------------------------------------------------

pub(crate) fn format_proxy_server(port: u16) -> String {
    format!("127.0.0.1:{port}")
}

fn push_bypass_token(out: &mut Vec<String>, seen: &mut Vec<String>, raw: &str) {
    let token = raw.trim();
    if token.is_empty() {
        return;
    }
    let key = token.to_ascii_lowercase();
    if seen.iter().any(|s| s == &key) {
        return;
    }
    seen.push(key);
    out.push(token.to_string());
}

/// Merge existing ProxyOverride tokens with extra bypass entries.
/// Keeps original order and first-seen spelling; de-duplicates case-insensitively.
pub(crate) fn merge_bypass(existing: &str, extra: &[&str]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for raw in existing.split(';') {
        push_bypass_token(&mut out, &mut seen, raw);
    }
    for item in extra {
        for raw in item.split(';') {
            push_bypass_token(&mut out, &mut seen, raw);
        }
    }
    out.join(";")
}

/// Only restore when the current ProxyServer is still exactly the one we applied.
pub(crate) fn should_restore(current_proxy_server: Option<&str>, applied_server: &str) -> bool {
    let applied = applied_server.trim();
    if applied.is_empty() {
        return false;
    }
    match current_proxy_server {
        Some(cur) => cur.trim().eq_ignore_ascii_case(applied),
        None => false,
    }
}

// ---------------------------------------------------------------------------
// Backup format: minimal hand-written JSON
// {"version":1,"proxy_enable":0,"proxy_server":null,"proxy_override":"a;b","applied_server":"127.0.0.1:15380","extra_owned_server":null,"applied_override":"a;b;localhost;127.*;...;<local>"}
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Backup {
    snapshot: SystemProxyState,
    applied_server: String,
    /// 过渡旧归属：端口切换 A->B 时先把 applied_server=B 与 extra_owned_server=A 一起原子落盘，
    /// 即使随后注册表写入中途失败，当前 ProxyServer 无论停在 A 还是 B 都能被识别并恢复。
    extra_owned_server: Option<String>,
    /// 本模块最近一次 apply 实际写入注册表的完整 ProxyOverride 值（merge_bypass 的结果 `new_override`）。
    /// 与 applied_server / extra_owned_server 一样在写注册表【之前】原子落盘；换端口/重入时同步更新。
    /// restore 逐字段判断归属时，只有"当前 ProxyOverride 仍严格等于该值"才允许写回快照的 Override，
    /// 因此用户/第三方改过的 Override 绝不会被覆盖。
    /// 架构上这里是 Option<String>：新备份恒为 Some(new_override)；旧格式备份缺省该键（或显式 null）
    /// 解析为 None —— 无法证明 Override 归属，restore 对 Override 字段一律跳过不写（向后兼容）。
    applied_override: Option<String>,
}

/// 纯函数：计算 apply 在动注册表【之前】需要先持久化的备份归属。
/// 原始 snapshot 永不被后续重入覆盖；端口变化时旧 applied_server 转入 extra_owned_server 候选；
/// `applied_override` 每次同步为本次即将写入注册表的完整 `new_override`（换端口/重入同样更新）。
fn next_backup_for_apply(
    existing: Option<&Backup>,
    fresh_snapshot: SystemProxyState,
    applied: &str,
    new_override: &str,
) -> Backup {
    match existing {
        Some(old) => {
            let extra = if !old.applied_server.eq_ignore_ascii_case(applied) {
                Some(old.applied_server.clone())
            } else {
                old.extra_owned_server.clone()
            };
            Backup {
                snapshot: old.snapshot.clone(),
                applied_server: applied.to_string(),
                extra_owned_server: extra,
                applied_override: Some(new_override.to_string()),
            }
        }
        None => Backup {
            snapshot: fresh_snapshot,
            applied_server: applied.to_string(),
            extra_owned_server: None,
            applied_override: Some(new_override.to_string()),
        },
    }
}

/// 可选字符串字段（ProxyServer / ProxyOverride）的规范化：
/// 注册表真实读取语义为——值缺失 → None；值存在但为 REG_SZ 空串 → Some("")；值存在但纯空白 → Some("  ")；
/// 值存在但非字符串类型 → None（见 decode_reg_string / read_reg_string）。WinINet 语义上"缺失 / 空串 /
/// 纯空白"都表示没有有效配置，因此统一归一为 None；非空值仅 trim（比较时再 ASCII 大小写不敏感），
/// 不做其它改写。用于"当前字段是否已等于目标快照值（无需写）"的规范化比较。
fn normalized_optional_value<'a>(value: Option<&'a str>) -> Option<&'a str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

/// 两个可选字符串字段规范化后是否相等：
/// None ↔ None、None ↔ Some("")、Some("") ↔ None、Some(" ") ↔ None 等"双方均无有效值"的边界
/// 全部视为相等；两侧均为非空时 trim + ASCII 大小写不敏感比较；一侧空一侧非空 → false。
fn optional_value_equal_normalized(a: Option<&str>, b: Option<&str>) -> bool {
    match (normalized_optional_value(a), normalized_optional_value(b)) {
        (None, None) => true,
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
        _ => false,
    }
}

/// 三个字段逐个 CAS 的恢复计划（仅内部使用）：
/// 每个字段一个"可写值"——外层 None = 跳过不写（注册表保持当前值）；Some(v) = 把该字段写成 v。
/// - `server: Some(None)` → 删除 ProxyServer 值；`Some(Some(s))` → 写 REG_SZ s。
/// - `r#override`（Rust 保留字 override 的 raw identifier）同 server：Some(None) → 删除 ProxyOverride；
///   Some(Some(s)) → 写 REG_SZ s。
/// - `enable: Some(v)` → 写 REG_DWORD v。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct RestorePlan {
    server: Option<Option<String>>,
    r#override: Option<Option<String>>,
    enable: Option<u32>,
}

impl RestorePlan {
    fn is_empty(&self) -> bool {
        self.server.is_none() && self.r#override.is_none() && self.enable.is_none()
    }
}

/// 逐字段所有权判断（纯函数，无任何 I/O）：
/// 不再用"Server 地址等于原快照"猜整个配置归属（相同地址 ≠ 相同配置）。
/// 规则：
/// - `owned_server_now`：当前 ProxyServer 非空且等于备份里的 applied_server 或 extra_owned_server
///   （沿用 `should_restore` 的非空严格比较：trim 后 ASCII 大小写不敏感）。
/// - ProxyServer：当前与快照 `snapshot.proxy_server` 规范化相等 → 跳过（已是原值）；
///   否则若 `owned_server_now` → 写回 `snapshot.proxy_server`；否则（第三方改成的新地址）→ 跳过不写。
/// - ProxyOverride：当前与快照 `snapshot.proxy_override` 规范化相等（空串/None 统一）→ 跳过（已恢复原值）；
///   否则若"当前 ProxyOverride 严格等于备份的 applied_override（且 applied_override 存在）" → 写回
///   `snapshot.proxy_override`；否则（用户/第三方改过，或旧备份无 applied_override）→ 跳过不写。
///   这是写回 Override 的【唯一】条件，不需要 owned_server_now：即使 Server 仍是我们的，
///   用户单独把 Override 改成自定义值 Y 也绝不覆盖；而部分失败"Override 写成功、Server 写失败"时
///   当前 Override 恰等于 applied_override 所以命中恢复，Override 没写成功时当前==快照本身跳过。
/// - ProxyEnable：当前值等于快照 `snapshot.proxy_enable` → 跳过；否则若 `owned_server_now` → 写回
///   `snapshot.proxy_enable`；否则（Server 已不是我们的，Enable 的改动不是本次托管留下的）→ 跳过不写。
///
/// 幂等/可重入：每个字段规则只依赖"当前值"与"备份里的常量"；已恢复的字段重试时命中"当前==快照"自动跳过，
/// 未恢复的字段仍满足原归属条件，失败后重算计划并重试天然安全。
fn compute_restore_plan(current: &SystemProxyState, backup: &Backup) -> RestorePlan {
    let cur_server = current.proxy_server.as_deref();
    let snapshot = &backup.snapshot;

    let owned_server_now = should_restore(cur_server, &backup.applied_server)
        || backup
            .extra_owned_server
            .as_deref()
            .is_some_and(|extra| should_restore(cur_server, extra));

    // ProxyServer 字段
    let server = if optional_value_equal_normalized(cur_server, snapshot.proxy_server.as_deref()) {
        None // 已经是原值（含 None ↔ 空串等价），不写
    } else if owned_server_now {
        Some(snapshot.proxy_server.clone()) // 仍是我们的值 → 写回原快照值
    } else {
        None // 第三方改成的新地址 → 跳过不写
    };

    // ProxyOverride 字段：唯一写回条件是"当前 Override 严格等于我们写入的 applied_override"
    let override_owned_now = match (
        current.proxy_override.as_deref(),
        backup.applied_override.as_deref(),
    ) {
        (Some(cur), Some(applied)) => cur == applied,
        _ => false,
    };
    let r#override = if optional_value_equal_normalized(
        current.proxy_override.as_deref(),
        snapshot.proxy_override.as_deref(),
    ) {
        None // 已等于原快照值（含 None/空串等价），不写
    } else if override_owned_now {
        Some(snapshot.proxy_override.clone()) // 仍是我们写入的值 → 写回原快照值
    } else {
        None // 用户/第三方改过，或旧备份无 applied_override 无法证明归属 → 跳过不写
    };

    // ProxyEnable 字段
    let enable = if current.proxy_enable == snapshot.proxy_enable {
        None // 已等于原值，不写
    } else if owned_server_now {
        Some(snapshot.proxy_enable) // ProxyServer 仍是我们的 → Enable 复位到原值
    } else {
        None // ProxyServer 已不是我们的 → 不覆盖 Enable
    };

    RestorePlan { server, r#override, enable }
}

/// 当前注册表的三个字段是否已全部（规范化后）等于快照原值。
/// 用于零写入收尾：若已与快照一致（例如上次恢复已写完字段但归档改名失败后重试）归档 .restored；
/// 否则（用户/第三方配置完全取代，我们无字段可恢复）归档 .superseded。
fn state_matches_snapshot(current: &SystemProxyState, snapshot: &SystemProxyState) -> bool {
    current.proxy_enable == snapshot.proxy_enable
        && optional_value_equal_normalized(
            current.proxy_server.as_deref(),
            snapshot.proxy_server.as_deref(),
        )
        && optional_value_equal_normalized(
            current.proxy_override.as_deref(),
            snapshot.proxy_override.as_deref(),
        )
}

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_string(value: &Option<String>) -> String {
    match value {
        Some(s) => json_string(s),
        None => "null".to_string(),
    }
}

fn serialize_backup(backup: &Backup) -> String {
    format!(
        "{{\"version\":{},\"proxy_enable\":{},\"proxy_server\":{},\"proxy_override\":{},\"applied_server\":{},\"extra_owned_server\":{},\"applied_override\":{}}}\n",
        BACKUP_SCHEMA_VERSION,
        backup.snapshot.proxy_enable,
        json_opt_string(&backup.snapshot.proxy_server),
        json_opt_string(&backup.snapshot.proxy_override),
        json_string(&backup.applied_server),
        json_opt_string(&backup.extra_owned_server),
        json_opt_string(&backup.applied_override),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Obj(Vec<(String, JsonValue)>),
}

struct JsonParser {
    chars: Vec<char>,
    pos: usize,
}

impl JsonParser {
    fn ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn parse_value(&mut self) -> Option<JsonValue> {
        self.ws();
        match self.peek()? {
            '{' => self.parse_object(),
            '"' => Some(JsonValue::Str(self.parse_string()?)),
            'n' => self.parse_literal("null", JsonValue::Null),
            't' => self.parse_literal("true", JsonValue::Bool(true)),
            'f' => self.parse_literal("false", JsonValue::Bool(false)),
            '-' | '0'..='9' => self.parse_int(),
            _ => None,
        }
    }

    fn parse_literal(&mut self, lit: &str, value: JsonValue) -> Option<JsonValue> {
        for expected in lit.chars() {
            if self.next()? != expected {
                return None;
            }
        }
        Some(value)
    }

    fn parse_int(&mut self) -> Option<JsonValue> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digits_start {
            return None;
        }
        if matches!(self.peek(), Some('.') | Some('e') | Some('E')) {
            return None;
        }
        let s: String = self.chars[start..self.pos].iter().collect();
        s.parse::<i64>().ok().map(JsonValue::Int)
    }

    fn parse_object(&mut self) -> Option<JsonValue> {
        if self.next()? != '{' {
            return None;
        }
        let mut fields = Vec::new();
        self.ws();
        if self.peek() == Some('}') {
            self.pos += 1;
            return Some(JsonValue::Obj(fields));
        }
        loop {
            self.ws();
            let key = self.parse_string()?;
            self.ws();
            if self.next()? != ':' {
                return None;
            }
            let value = self.parse_value()?;
            fields.push((key, value));
            self.ws();
            match self.next()? {
                ',' => continue,
                '}' => return Some(JsonValue::Obj(fields)),
                _ => return None,
            }
        }
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let mut v: u16 = 0;
        for _ in 0..4 {
            let c = self.next()?;
            let d = c.to_digit(16)?;
            v = v.wrapping_mul(16).wrapping_add(d as u16);
        }
        Some(v)
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.next()? != '"' {
            return None;
        }
        let mut out = String::new();
        loop {
            let c = self.next()?;
            match c {
                '"' => return Some(out),
                '\\' => {
                    let esc = self.next()?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{08}'),
                        'f' => out.push('\u{0c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let hi = self.parse_hex4()?;
                            let code: u32 = if (0xD800..=0xDBFF).contains(&hi) {
                                if self.next()? != '\\' || self.next()? != 'u' {
                                    return None;
                                }
                                let lo = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&lo) {
                                    return None;
                                }
                                0x1_0000 + (((hi as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00))
                            } else if (0xDC00..=0xDFFF).contains(&hi) {
                                return None;
                            } else {
                                hi as u32
                            };
                            out.push(char::from_u32(code)?);
                        }
                        _ => return None,
                    }
                }
                c if (c as u32) < 0x20 => return None,
                c => out.push(c),
            }
        }
    }
}

fn parse_json(input: &str) -> Option<JsonValue> {
    let mut p = JsonParser { chars: input.chars().collect(), pos: 0 };
    let v = p.parse_value()?;
    p.ws();
    if p.pos != p.chars.len() {
        return None;
    }
    Some(v)
}

fn parse_backup(text: &str) -> Option<Backup> {
    let fields = match parse_json(text)? {
        JsonValue::Obj(f) => f,
        _ => return None,
    };
    let find = |name: &str| -> Option<&JsonValue> {
        fields.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    };
    match find("version")? {
        JsonValue::Int(1) => {}
        _ => return None,
    }
    let proxy_enable = match find("proxy_enable")? {
        JsonValue::Int(n) if *n >= 0 && *n <= u32::MAX as i64 => *n as u32,
        _ => return None,
    };
    let opt_string = |name: &str| -> Option<Option<String>> {
        match find(name)? {
            JsonValue::Null => Some(None),
            JsonValue::Str(s) => Some(Some(s.clone())),
            _ => None,
        }
    };
    let proxy_server = opt_string("proxy_server")?;
    let proxy_override = opt_string("proxy_override")?;
    let applied_server = match find("applied_server")? {
        JsonValue::Str(s) if !s.is_empty() => s.clone(),
        _ => return None,
    };
    // 可选字段：旧格式备份无此键时默认 None，向后兼容；显式非字符串/非 null 视为损坏拒绝。
    let extra_owned_server = match find("extra_owned_server") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Str(s)) if s.trim().is_empty() => None,
        Some(JsonValue::Str(s)) => Some(s.clone()),
        _ => return None,
    };
    // 可选持久化字段：旧备份缺省该键 → None（无法证明 Override 归属，restore 对 Override 跳过）；
    // 显式 null → None；字符串 → Some（原样保留，不做 trim/合并改写）；其它类型视为损坏拒绝。
    let applied_override = match find("applied_override") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Str(s)) => Some(s.clone()),
        _ => return None,
    };
    Some(Backup {
        snapshot: SystemProxyState { proxy_enable, proxy_server, proxy_override },
        applied_server,
        extra_owned_server,
        applied_override,
    })
}

// ---------------------------------------------------------------------------
// Win32 registry / file helpers
// ---------------------------------------------------------------------------

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_os(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

fn win_err(what: &str, code: i32) -> String {
    format!("{what} failed: {} (Win32 {code})", io::Error::from_raw_os_error(code))
}

struct KeyHandle(Hkey);

impl Drop for KeyHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn open_settings_key(access: u32) -> Result<Option<KeyHandle>, String> {
    let sub = wide(INTERNET_SETTINGS_SUBKEY);
    let mut h: Hkey = std::ptr::null_mut();
    let rc = unsafe {
        RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, access, &mut h)
    };
    if rc == ERROR_SUCCESS && !h.is_null() {
        Ok(Some(KeyHandle(h)))
    } else if rc == ERROR_FILE_NOT_FOUND {
        Ok(None)
    } else {
        Err(win_err("RegOpenKeyExW(HKCU\\Internet Settings)", rc))
    }
}

fn create_settings_key(access: u32) -> Result<KeyHandle, String> {
    let sub = wide(INTERNET_SETTINGS_SUBKEY);
    let mut h: Hkey = std::ptr::null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            0,
            std::ptr::null_mut(),
            REG_OPTION_NON_VOLATILE,
            access,
            std::ptr::null_mut(),
            &mut h,
            std::ptr::null_mut(),
        )
    };
    if rc == ERROR_SUCCESS && !h.is_null() {
        Ok(KeyHandle(h))
    } else {
        Err(win_err("RegCreateKeyExW(HKCU\\Internet Settings)", rc))
    }
}

fn query_value_raw(key: Hkey, name: &str) -> Result<Option<(u32, Vec<u8>)>, String> {
    let wname = wide(name);
    let mut typ: u32 = 0;
    let mut size: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(
            key,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut typ,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc != ERROR_SUCCESS {
        return Err(win_err(&format!("RegQueryValueExW({name}, size probe)"), rc));
    }
    loop {
        let mut buf: Vec<u8> = vec![0u8; size as usize + 2];
        let mut size2 = size;
        let rc2 = unsafe {
            RegQueryValueExW(
                key,
                wname.as_ptr(),
                std::ptr::null_mut(),
                &mut typ,
                buf.as_mut_ptr(),
                &mut size2,
            )
        };
        if rc2 == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc2 == ERROR_MORE_DATA {
            size = size2;
            continue;
        }
        if rc2 != ERROR_SUCCESS {
            return Err(win_err(&format!("RegQueryValueExW({name})"), rc2));
        }
        buf.truncate(size2 as usize);
        return Ok(Some((typ, buf)));
    }
}

fn decode_reg_string(typ: u32, data: &[u8]) -> Option<String> {
    if typ != REG_SZ && typ != REG_EXPAND_SZ {
        return None;
    }
    let mut units: Vec<u16> = data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    while let Some(&0) = units.last() {
        units.pop();
    }
    Some(String::from_utf16_lossy(&units))
}

fn read_reg_string(key: Hkey, name: &str) -> Result<Option<String>, String> {
    match query_value_raw(key, name)? {
        None => Ok(None),
        Some((typ, data)) => Ok(decode_reg_string(typ, &data)),
    }
}

fn read_reg_dword(key: Hkey, name: &str) -> Result<Option<u32>, String> {
    match query_value_raw(key, name)? {
        None => Ok(None),
        Some((typ, data)) if typ == REG_DWORD && data.len() >= 4 => {
            Ok(Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]])))
        }
        Some(_) => Ok(None),
    }
}

fn write_reg_string(key: Hkey, name: &str, value: &str) -> Result<(), String> {
    let wname = wide(name);
    let wval = wide(value);
    let bytes = (wval.len() * 2) as u32;
    let rc = unsafe {
        RegSetValueExW(key, wname.as_ptr(), 0, REG_SZ, wval.as_ptr() as *const u8, bytes)
    };
    if rc == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(win_err(&format!("RegSetValueExW({name})"), rc))
    }
}

fn write_reg_dword(key: Hkey, name: &str, value: u32) -> Result<(), String> {
    let wname = wide(name);
    let bytes = value.to_le_bytes();
    let rc = unsafe { RegSetValueExW(key, wname.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4) };
    if rc == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(win_err(&format!("RegSetValueExW({name})"), rc))
    }
}

fn delete_reg_value(key: Hkey, name: &str) -> Result<(), String> {
    let wname = wide(name);
    let rc = unsafe { RegDeleteValueW(key, wname.as_ptr()) };
    if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(win_err(&format!("RegDeleteValueW({name})"), rc))
    }
}

fn notify_wininet_settings_changed() {
    unsafe {
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
    }
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn move_file_replace(src: &Path, dst: &Path) -> io::Result<()> {
    let sw = wide_os(src);
    let dw = wide_os(dst);
    let ok = unsafe {
        MoveFileExW(
            sw.as_ptr(),
            dw.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!("create_dir_all({}) failed: {e}", parent.display())
            })?;
        }
    }
    let mut tmp_name = path.as_os_str().to_os_string();
    tmp_name.push(format!(
        ".tmp.{}.{}",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let tmp = PathBuf::from(tmp_name);
    let write_res = (|| -> io::Result<()> {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write temp backup {} failed: {e}", tmp.display()));
    }
    if let Err(e) = move_file_replace(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("replace backup {} failed: {e}", path.display()));
    }
    Ok(())
}

fn write_backup_atomic(path: &Path, backup: &Backup) -> Result<(), String> {
    let text = serialize_backup(backup);
    write_file_atomic(path, text.as_bytes())
}

fn rename_trace(backup_path: &Path, suffix: &str) -> Result<PathBuf, String> {
    let mut base = backup_path.as_os_str().to_os_string();
    base.push(suffix);
    let mut dest = PathBuf::from(base);
    let mut n: u32 = 1;
    while dest.exists() {
        let mut alt = backup_path.as_os_str().to_os_string();
        alt.push(format!("{suffix}.{n}"));
        dest = PathBuf::from(alt);
        n += 1;
        if n > 10_000 {
            return Err(format!("too many archived backups for {}", backup_path.display()));
        }
    }
    fs::rename(backup_path, &dest).map_err(|e| {
        format!("rename {} -> {} failed: {e}", backup_path.display(), dest.display())
    })?;
    Ok(dest)
}

// ---------------------------------------------------------------------------
// Registry read / apply / restore
// ---------------------------------------------------------------------------

fn default_state() -> SystemProxyState {
    SystemProxyState { proxy_enable: 0, proxy_server: None, proxy_override: None }
}

fn read_state_from_key(key: &KeyHandle) -> Result<SystemProxyState, String> {
    let proxy_enable = read_reg_dword(key.0, VALUE_PROXY_ENABLE)?.unwrap_or(0);
    let proxy_server = read_reg_string(key.0, VALUE_PROXY_SERVER)?;
    let proxy_override = read_reg_string(key.0, VALUE_PROXY_OVERRIDE)?;
    Ok(SystemProxyState { proxy_enable, proxy_server, proxy_override })
}

fn read_system_proxy_checked() -> Result<SystemProxyState, String> {
    match open_settings_key(KEY_READ)? {
        None => Ok(default_state()),
        Some(key) => read_state_from_key(&key),
    }
}

/// Read the current WinINet manual proxy settings. Never fails: missing key/values yield defaults.
pub fn read_system_proxy() -> SystemProxyState {
    read_system_proxy_checked().unwrap_or_else(|_| default_state())
}

fn apply_values(key: &KeyHandle, applied: &str, new_override: &str) -> Result<(), String> {
    // 备份归属（applied_server / extra_owned_server / applied_override = new_override）已先落盘；
    // 这里写入的 ProxyOverride 必须与备份里的 applied_override 是同一个字符串（同一变量传入），
    // 后续 restore 才能用"当前 Override == applied_override"做逐字段 CAS。
    // 写序保持不变：先 Override，再 Server，最后置 Enable，避免半截启用。
    write_reg_string(key.0, VALUE_PROXY_OVERRIDE, new_override)?;
    write_reg_string(key.0, VALUE_PROXY_SERVER, applied)?;
    write_reg_dword(key.0, VALUE_PROXY_ENABLE, 1)?;
    Ok(())
}

/// 按 RestorePlan 逐字段执行非 None 写入项（无计划项的字段绝不触碰注册表）。
/// 固定执行顺序：Override -> Enable -> Server（ProxyServer 最后写）。
/// 任一写入失败立即 Err：此前失败的字段保持"仍满足归属/等于快照"的状态，调用方保留备份，
/// 下次 restore 重新读取 current、重算计划即可幂等重试。
fn execute_restore_plan(key: &KeyHandle, plan: &RestorePlan) -> Result<(), String> {
    if let Some(value) = &plan.r#override {
        match value {
            Some(v) => write_reg_string(key.0, VALUE_PROXY_OVERRIDE, v)?,
            None => delete_reg_value(key.0, VALUE_PROXY_OVERRIDE)?,
        }
    }
    if let Some(enable) = plan.enable {
        write_reg_dword(key.0, VALUE_PROXY_ENABLE, enable)?;
    }
    if let Some(server) = &plan.server {
        match server {
            Some(v) => write_reg_string(key.0, VALUE_PROXY_SERVER, v)?,
            None => delete_reg_value(key.0, VALUE_PROXY_SERVER)?,
        }
    }
    Ok(())
}

/// Point WinINet's manual proxy at 127.0.0.1:port, merging bypass entries.
/// Persists ownership facts atomically BEFORE registry writes: original snapshot, applied_server,
/// transition candidate extra_owned_server, and applied_override (= the exact ProxyOverride string
/// about to be written). Original snapshot fields are preserved on re-entry; applied_override is
/// refreshed together with applied_server on every apply (including port switches).
pub fn apply_system_proxy_for_port(port: u16, backup_json_path: &Path) -> Result<(), String> {
    if port == 0 {
        return Err("refusing to apply system proxy for port 0".to_string());
    }
    let applied = format_proxy_server(port);

    let existing: Option<Backup> = if backup_json_path.exists() {
        let text = fs::read_to_string(backup_json_path).map_err(|e| {
            format!("read backup {} failed: {e}", backup_json_path.display())
        })?;
        let parsed = parse_backup(&text).ok_or_else(|| {
            format!(
                "backup {} is corrupted or has an unsupported format; refusing to modify the system proxy",
                backup_json_path.display()
            )
        })?;
        Some(parsed)
    } else {
        None
    };
    // 首次捕获原始快照；重入沿用备份中的原始 snapshot，绝不拿当前已改写的值覆盖原始快照。
    let fresh_snapshot = match existing.as_ref() {
        Some(_) => default_state(), // 不被使用：next_backup_for_apply 在 Some 分支取 old.snapshot
        None => read_system_proxy_checked()?,
    };
    // 在写注册表【之前】算出本次即将写入的完整 ProxyOverride：merge_bypass(当前 Override, 固定绕过项)。
    // 同一字符串 `new_override` 既原样写入注册表，又原样记入备份 applied_override —— 后续 restore 的
    // 逐字段 CAS 正是拿"当前 Override == applied_override"证明该字段仍是本次托管写入的值。
    let current_override = match open_settings_key(KEY_READ)? {
        Some(read_key) => read_reg_string(read_key.0, VALUE_PROXY_OVERRIDE)?.unwrap_or_default(),
        None => String::new(),
    };
    let new_override = merge_bypass(&current_override, PROXY_BYPASS_EXTRA);
    let next_backup =
        next_backup_for_apply(existing.as_ref(), fresh_snapshot, &applied, &new_override);

    // 事务核心：在写任何注册表值【之前】原子落盘新归属（applied_server / extra_owned_server /
    // applied_override）+ 原始快照 snapshot。若本步失败直接 Err，注册表尚未触碰。
    write_backup_atomic(backup_json_path, &next_backup)?;

    let key = create_settings_key(KEY_READ | KEY_SET_VALUE)?;
    let write_result = apply_values(&key, &applied, &new_override);
    drop(key);
    write_result?;

    notify_wininet_settings_changed();
    Ok(())
}

/// Undo a previous apply — per-field ownership compare (CAS), never a whole-config guess.
///
/// Idempotent:
/// - no backup file -> Ok(())
/// - corrupt/unsupported backup -> Err, registry untouched
/// - otherwise: read current registry state, compute `compute_restore_plan(current, &backup)`, and execute
///   ONLY the fields planned as writable (Override -> Enable -> Server):
///     * ProxyServer: skipped if already equal to snapshot (normalized); written back to snapshot only if
///       current still equals our applied_server / extra_owned_server; skipped if a third party changed it.
///     * ProxyOverride: skipped if already equal to snapshot (normalized); written back to snapshot ONLY
///       if current strictly equals backup.applied_override (what we actually wrote); user/third-party
///       edits (or legacy backups without applied_override) are never overwritten.
///     * ProxyEnable: skipped if already equal to snapshot; written back only if ProxyServer is still ours.
///   Fields that are skipped are NOT touched at all. This covers first-hosting partial failure
///   (Override written, Server write failed => only Override is rolled back) and the "user re-enables the
///   original 7897 server with new Enable/Override" case (zero writes, user's fields fully preserved).
/// - if any registry write fails -> Err and the backup file is kept (each field rule is idempotent, so the
///   next restore recomputes the plan from fresh current state and safely retries the remaining fields)
/// - on success -> notify WinINet (InternetSetOptionW 39/37) and archive the backup:
///     * ".restored" when any field was written OR the registry already equals the snapshot;
///     * ".superseded" when zero fields were writable AND the registry differs from the snapshot
///       (user/third-party config fully replaced ours: registry untouched, backup kept as trace).
pub fn restore_system_proxy(backup_json_path: &Path) -> Result<(), String> {
    if !backup_json_path.exists() {
        return Ok(());
    }
    let text = fs::read_to_string(backup_json_path).map_err(|e| {
        format!("read backup {} failed: {e}", backup_json_path.display())
    })?;
    let backup = parse_backup(&text).ok_or_else(|| {
        format!(
            "backup {} is corrupted or has an unsupported format; refusing to touch the registry",
            backup_json_path.display()
        )
    })?;

    let current = read_system_proxy_checked()?;
    // 逐字段所有权判断：只写"仍在我们写入状态"或"已等于快照"，第三方/用户改过的字段一律跳过。
    let plan = compute_restore_plan(&current, &backup);

    if !plan.is_empty() {
        // 仅当确有字段可写时才打开/创建可写键；计划全跳过时连写键都不打开，注册表零写入。
        let key = create_settings_key(KEY_READ | KEY_SET_VALUE)?;
        // 固定顺序 Override -> Enable -> Server（Server 最后写）；任一 Err 直接返回且不改名备份。
        let restore_result = execute_restore_plan(&key, &plan);
        drop(key);
        restore_result?;
    }

    // 计划执行成功（含零写入）：通知 WinINet 刷新（零写入时也调一次，无害）。
    notify_wininet_settings_changed();

    if !plan.is_empty() || state_matches_snapshot(&current, &backup.snapshot) {
        rename_trace(backup_json_path, ".restored")?;
    } else {
        // 零字段可写且当前注册表与快照不同：用户/第三方配置已完全取代本次托管，注册表一字未动，
        // 按契约只把备份改名 .superseded 保留痕迹并 Ok。
        rename_trace(backup_json_path, ".superseded")?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pure-function unit tests ONLY. No test below calls read_system_proxy,
// apply_system_proxy_for_port, restore_system_proxy or any registry/FFI helper.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_server_is_loopback_with_port() {
        assert_eq!(format_proxy_server(15380), "127.0.0.1:15380");
        assert_eq!(format_proxy_server(1024), "127.0.0.1:1024");
        assert_eq!(format_proxy_server(65535), "127.0.0.1:65535");
        assert_eq!(format_proxy_server(1), "127.0.0.1:1");
    }

    #[test]
    fn merge_preserves_existing_then_appends_extra() {
        let merged = merge_bypass("corp.local;*.intranet", PROXY_BYPASS_EXTRA);
        assert_eq!(
            merged,
            "corp.local;*.intranet;localhost;127.*;10.*;172.16.*;192.168.*;<local>"
        );
    }

    #[test]
    fn merge_dedupes_prefix_and_case_insensitively() {
        // Firefox/IE often leave trailing entries; we must not duplicate them.
        let merged = merge_bypass(
            "*;*.local;LOCALHOST;127.*;<local>",
            PROXY_BYPASS_EXTRA,
        );
        assert_eq!(
            merged,
            "*;*.local;LOCALHOST;127.*;<local>;10.*;172.16.*;192.168.*"
        );
        assert_eq!(merged.to_ascii_lowercase().matches("localhost").count(), 1);
        assert!(merged.contains("LOCALHOST"), "first-seen spelling is preserved");
    }

    #[test]
    fn merge_dedupes_existing_and_extra_internal_duplicates() {
        let merged = merge_bypass("a;a;b;A", &["b", "b", "c", "a"]);
        assert_eq!(merged, "a;b;c");
        assert_eq!(merge_bypass("localhost;localhost", &["localhost"]), "localhost");
    }

    #[test]
    fn merge_handles_empty_inputs() {
        assert_eq!(merge_bypass("", &[]), "");
        assert_eq!(merge_bypass("", &["localhost", "127.*"]), "localhost;127.*");
        assert_eq!(merge_bypass(";", &["", "  ", "<local>"]), "<local>");
        assert_eq!(merge_bypass("existing", &[]), "existing");
        assert_eq!(merge_bypass("existing", &[""]), "existing");
    }

    #[test]
    fn merge_trims_whitespace_and_drops_empty_segments() {
        assert_eq!(merge_bypass(" a ; ; b ;", &[" c ;d"]), "a;b;c;d");
        assert_eq!(merge_bypass("  spaced  ", &[]), "spaced");
        assert_eq!(merge_bypass("", &[" x ; ; y "]), "x;y");
    }

    #[test]
    fn merge_splits_extra_items_containing_separators() {
        assert_eq!(merge_bypass("", &["a;b", "b;c;d"]), "a;b;c;d");
    }

    #[test]
    fn merge_keeps_wildcard_patterns_verbatim() {
        let merged = merge_bypass("192.168.*;172.16.*", PROXY_BYPASS_EXTRA);
        assert_eq!(
            merged,
            "192.168.*;172.16.*;localhost;127.*;10.*;<local>"
        );
        // 172.16.* must not swallow 172.17.* or *.172.16.* patterns; distinct tokens survive.
        assert!(merge_bypass("172.17.*;*.example.com", &["172.16.*"]).contains("172.17.*;*.example.com;172.16.*"));
    }

    #[test]
    fn should_restore_only_when_server_still_ours() {
        let applied = "127.0.0.1:15380";
        assert!(should_restore(Some("127.0.0.1:15380"), applied));
        assert!(should_restore(Some(" 127.0.0.1:15380 "), applied));
        assert!(!should_restore(None, applied));
        // Third-party changed the address (different port / different host / extra scheme entry).
        assert!(!should_restore(Some("127.0.0.1:7890"), applied));
        assert!(!should_restore(Some("10.0.0.1:15380"), applied));
        assert!(!should_restore(Some("http=127.0.0.1:15380"), applied));
        assert!(!should_restore(Some("127.0.0.1:153801"), applied));
        assert!(!should_restore(Some("127.0.0.1:1538"), applied));
        // A different port applied for this same run must not match the old backup.
        assert!(!should_restore(Some("127.0.0.1:15381"), "127.0.0.1:15380"));
        // Degenerate empty applied marker never matches.
        assert!(!should_restore(Some(""), ""));
        assert!(!should_restore(Some("127.0.0.1:15380"), ""));
    }

    #[test]
    fn json_roundtrip_full_snapshot() {
        let original = Backup {
            snapshot: SystemProxyState {
                proxy_enable: 1,
                proxy_server: Some("proxy.corp:8080".to_string()),
                proxy_override: Some("*.local;<local>".to_string()),
            },
            applied_server: "127.0.0.1:15380".to_string(),
            extra_owned_server: None,
            applied_override: Some("*.local;<local>;localhost;127.*;10.*;172.16.*;192.168.*".to_string()),
        };
        let text = serialize_backup(&original);
        assert!(text.starts_with("{\"version\":1,\"proxy_enable\":1,"));
        assert!(text.contains("\"applied_override\":\"*.local;<local>;localhost;127.*;10.*;172.16.*;192.168.*\""));
        assert_eq!(parse_backup(&text), Some(original));
    }

    #[test]
    fn json_roundtrip_none_markers_and_empty_strings() {
        let none_both = Backup {
            snapshot: SystemProxyState { proxy_enable: 0, proxy_server: None, proxy_override: None },
            applied_server: "127.0.0.1:15381".to_string(),
            extra_owned_server: None,
            applied_override: None,
        };
        let text = serialize_backup(&none_both);
        assert!(text.contains("\"proxy_server\":null"));
        assert!(text.contains("\"proxy_override\":null"));
        assert!(text.contains("\"applied_override\":null"));
        assert_eq!(parse_backup(&text), Some(none_both));

        let some_empty = Backup {
            snapshot: SystemProxyState {
                proxy_enable: 1,
                proxy_server: Some(String::new()),
                proxy_override: Some(String::new()),
            },
            applied_server: "127.0.0.1:15382".to_string(),
            extra_owned_server: None,
            applied_override: Some(String::new()),
        };
        let text2 = serialize_backup(&some_empty);
        assert!(text2.contains("\"proxy_server\":\"\""));
        assert!(text2.contains("\"applied_override\":\"\""));
        assert_eq!(parse_backup(&text2), Some(some_empty));
    }

    #[test]
    fn json_roundtrip_escapes_control_quotes_backslashes_and_unicode() {
        let tricky = "a\"b\\c\nd\re\tf\u{08}g\u{0c}h;i;j\r\n".to_string();
        let unicode = "中文代理;<local>;😀".to_string();
        let backup = Backup {
            snapshot: SystemProxyState {
                proxy_enable: 42,
                proxy_server: Some(tricky.clone()),
                proxy_override: Some(unicode.clone()),
            },
            applied_server: "127.0.0.1:15380".to_string(),
            extra_owned_server: None,
            applied_override: Some(tricky.clone()),
        };
        let text = serialize_backup(&backup);
        // Raw newlines/CR must be escaped so the backup stays single-line valid JSON.
        assert!(text.contains("\\n") && text.contains("\\r") && text.contains("\\\"") && text.contains("\\\\"));
        assert!(!text.contains('\n') || text.matches('\n').count() == 1 && text.ends_with('\n'));
        let parsed = parse_backup(&text).expect("roundtrip parse");
        assert_eq!(parsed, backup);
        assert_eq!(parsed.snapshot.proxy_server.as_deref(), Some(tricky.as_str()));
        assert_eq!(parsed.snapshot.proxy_override.as_deref(), Some(unicode.as_str()));
        assert_eq!(parsed.applied_override.as_deref(), Some(tricky.as_str()), "applied_override uses the same JSON escaping");
    }

    #[test]
    fn json_parse_tolerates_whitespace_key_order_and_u_escapes() {
        let text = "  {\n  \"applied_override\": \"x\\u003By\", \"applied_server\" : \"127.0.0.1:15380\", \"proxy_override\": \"a\\u003Bb\\u4e2d\\ud83d\\ude00\", \"proxy_enable\": 1, \"proxy_server\": null, \"version\": 1 }  ";
        let parsed = parse_backup(text).expect("parse reordered json");
        assert_eq!(
            parsed.snapshot,
            SystemProxyState {
                proxy_enable: 1,
                proxy_server: None,
                proxy_override: Some("a;b中😀".to_string()),
            }
        );
        assert_eq!(parsed.applied_server, "127.0.0.1:15380");
        assert_eq!(parsed.applied_override.as_deref(), Some("x;y"));
    }

    #[test]
    fn json_parse_rejects_malformed_or_wrong_schema() {
        assert_eq!(parse_backup(""), None);
        assert_eq!(parse_backup("not json"), None);
        assert_eq!(parse_backup("{\"version\":1}"), None);
        let good = "{\"version\":1,\"proxy_enable\":0,\"proxy_server\":null,\"proxy_override\":null,\"applied_server\":\"127.0.0.1:15380\"}";
        assert!(parse_backup(good).is_some());
        assert_eq!(parse_backup(&good.replace("\"version\":1", "\"version\":2")), None);
        assert_eq!(parse_backup(&good.replace("\"proxy_enable\":0", "\"proxy_enable\":-1")), None);
        assert_eq!(parse_backup(&good.replace("\"proxy_enable\":0", "\"proxy_enable\":\"0\"")), None);
        assert_eq!(parse_backup(&good.replace("\"proxy_override\":null", "\"proxy_override\":123")), None);
        assert_eq!(parse_backup(&good.replace("\"applied_server\":\"127.0.0.1:15380\"", "\"applied_server\":\"\"")), None);
        assert_eq!(parse_backup(&good.replace("\"applied_server\":\"127.0.0.1:15380\"", "\"applied_server\":null")), None);
        assert_eq!(parse_backup(&good.replace("\"proxy_server\":null", "\"proxy_server\":\"unterminated")), None);
        assert_eq!(parse_backup(&format!("{good} trailing")), None);
        assert_eq!(parse_backup(&format!("[{good}]")), None);
        assert_eq!(parse_backup(&good.replace("\"proxy_enable\":0", "\"proxy_enable\":1.5")), None);
        assert_eq!(parse_backup(&good.replace("\"proxy_server\":null", "\"proxy_server\":\"bad\\u12\"")), None);
        // applied_override 可选字段：缺省 → None（旧备份）；null → None；字符串 → Some；其它类型拒绝。
        assert_eq!(parse_backup(good).unwrap().applied_override, None);
        let with_ao = good.replace(
            "\"applied_server\":\"127.0.0.1:15380\"",
            "\"applied_server\":\"127.0.0.1:15380\",\"applied_override\":\"X;merged\"",
        );
        assert_eq!(parse_backup(&with_ao).unwrap().applied_override.as_deref(), Some("X;merged"));
        assert_eq!(parse_backup(&with_ao.replace("\"applied_override\":\"X;merged\"", "\"applied_override\":null")).unwrap().applied_override, None);
        assert_eq!(parse_backup(&with_ao.replace("\"applied_override\":\"X;merged\"", "\"applied_override\":123")), None);
        assert_eq!(parse_backup(&with_ao.replace("\"applied_override\":\"X;merged\"", "\"applied_override\":[\"X\"]")), None);
    }

    #[test]
    fn json_roundtrip_extra_owned_server_and_legacy_missing_field() {
        let with_extra = Backup {
            snapshot: SystemProxyState {
                proxy_enable: 0,
                proxy_server: Some("127.0.0.1:7897".to_string()),
                proxy_override: None,
            },
            applied_server: "127.0.0.1:15381".to_string(),
            extra_owned_server: Some("127.0.0.1:15380".to_string()),
            applied_override: Some("localhost;127.*;10.*;172.16.*;192.168.*;<local>".to_string()),
        };
        let text = serialize_backup(&with_extra);
        assert!(text.contains("\"extra_owned_server\":\"127.0.0.1:15380\""));
        assert!(text.contains("\"applied_override\":\"localhost;127.*;10.*;172.16.*;192.168.*;<local>\""));
        assert_eq!(parse_backup(&text), Some(with_extra));

        // 旧格式备份（既没有 extra_owned_server 键也没有 applied_override 键）必须向后兼容解析为 None。
        let legacy = "{\"version\":1,\"proxy_enable\":0,\"proxy_server\":\"127.0.0.1:7897\",\"proxy_override\":null,\"applied_server\":\"127.0.0.1:15380\"}";
        let legacy_parsed = parse_backup(legacy).expect("legacy backup without optional keys must parse");
        assert_eq!(legacy_parsed.applied_server, "127.0.0.1:15380");
        assert_eq!(legacy_parsed.extra_owned_server, None);
        assert_eq!(legacy_parsed.applied_override, None);
        assert_eq!(legacy_parsed.snapshot.proxy_server.as_deref(), Some("127.0.0.1:7897"));
        // 旧备份：Server 仍是我们的 applied → 计划恢复 Server 与 Enable；但无 applied_override，
        // 无法证明 Override 归属 → 即使当前 Override 被改成任意值也绝不写回。
        let legacy_current = SystemProxyState {
            proxy_enable: 1,
            proxy_server: Some("127.0.0.1:15380".to_string()),
            proxy_override: Some("Y".to_string()),
        };
        let legacy_plan = compute_restore_plan(&legacy_current, &legacy_parsed);
        assert_eq!(legacy_plan.server, Some(Some("127.0.0.1:7897".to_string())));
        assert_eq!(legacy_plan.enable, Some(0));
        assert_eq!(legacy_plan.r#override, None, "legacy backup has no applied_override -> ProxyOverride skipped");

        // 显式 null 兼容；错误类型拒绝解析。
        let null_extra = text.replace("\"extra_owned_server\":\"127.0.0.1:15380\"", "\"extra_owned_server\":null");
        assert_eq!(parse_backup(&null_extra).unwrap().extra_owned_server, None);
        let bad_type = text.replace("\"extra_owned_server\":\"127.0.0.1:15380\"", "\"extra_owned_server\":123");
        assert_eq!(parse_backup(&bad_type), None);
        let ao_json = "\"applied_override\":\"localhost;127.*;10.*;172.16.*;192.168.*;<local>\"";
        let null_ao = text.replace(ao_json, "\"applied_override\":null");
        assert_eq!(parse_backup(&null_ao).unwrap().applied_override, None);
        let bad_ao = text.replace(ao_json, "\"applied_override\":123");
        assert_eq!(parse_backup(&bad_ao), None);
    }

    #[test]
    fn backup_pre_persist_keeps_old_and_new_ownership_and_refreshes_applied_override() {
        // 模拟原始系统代理是 Clash 7897（Enable=1，Override="localhost"），首次托管 A=15380 后再切到 B=15381。
        let clash = SystemProxyState {
            proxy_enable: 1,
            proxy_server: Some("127.0.0.1:7897".to_string()),
            proxy_override: Some("localhost".to_string()),
        };
        let ov_a = merge_bypass("localhost", PROXY_BYPASS_EXTRA); // 首次即将写入的完整 Override
        assert_eq!(ov_a, "localhost;127.*;10.*;172.16.*;192.168.*;<local>");
        let first = next_backup_for_apply(None, clash.clone(), "127.0.0.1:15380", &ov_a);
        assert_eq!(first.snapshot, clash, "原始快照必须原样保留");
        assert_eq!(first.applied_server, "127.0.0.1:15380");
        assert_eq!(first.extra_owned_server, None);
        assert_eq!(first.applied_override.as_deref(), Some(ov_a.as_str()), "首次 apply 必须先持久化 applied_override");

        // 换端口重入：本次 merge 基于当前 Override 算出不同的新值 ov_b（模拟期间 Override 被合法重合并）。
        let ov_b = merge_bypass("localhost;new-bypass", PROXY_BYPASS_EXTRA);
        assert_ne!(ov_a, ov_b);
        let second = next_backup_for_apply(Some(&first), default_state(), "127.0.0.1:15381", &ov_b);
        // 原始快照仍是 Clash 7897 / Enable=1 / Override="localhost"，不被 default_state() 或中间态污染。
        assert_eq!(second.snapshot, clash);
        assert_eq!(second.applied_server, "127.0.0.1:15381");
        assert_eq!(second.extra_owned_server.as_deref(), Some("127.0.0.1:15380"));
        assert_eq!(second.applied_override.as_deref(), Some(ov_b.as_str()), "applied_override 必须同步更新为新的 new_override");
        assert_ne!(second.applied_override.as_deref(), Some(ov_a.as_str()));

        // 无论注册表停在旧 A 还是已写到新 B，只要 Override 仍是本次 applied_override(ov_b) → 三个字段都恢复。
        let stuck_old_a = SystemProxyState { proxy_enable: 1, proxy_server: Some("127.0.0.1:15380".into()), proxy_override: Some(ov_b.clone()) };
        let plan_a = compute_restore_plan(&stuck_old_a, &second);
        assert_eq!(plan_a.server, Some(Some("127.0.0.1:7897".to_string())), "extra_owned_server(A) 命中 → 写回快照 Server");
        assert_eq!(plan_a.r#override, Some(Some("localhost".to_string())));
        assert_eq!(plan_a.enable, None, "Enable 仍等于快照 1 → 跳过");

        let on_new_b = SystemProxyState { proxy_enable: 0, proxy_server: Some("127.0.0.1:15381".into()), proxy_override: Some(ov_b.clone()) };
        let plan_b = compute_restore_plan(&on_new_b, &second);
        assert_eq!(plan_b.server, Some(Some("127.0.0.1:7897".to_string())), "applied_server(B) 命中 → 写回快照 Server");
        assert_eq!(plan_b.r#override, Some(Some("localhost".to_string())));
        assert_eq!(plan_b.enable, Some(1), "Enable 0 != 快照 1 且 Server 仍属我们 → 写回 1");

        // Server 停在原快照 7897 时不再凭"等于快照"猜整个配置：只恢复仍等于 applied_override 的 Override；
        // 若 Override 也已是原快照值（或别的值）则一律跳过。
        let srv_is_snapshot_ov_ours = SystemProxyState { proxy_enable: 1, proxy_server: Some("127.0.0.1:7897".into()), proxy_override: Some(ov_b.clone()) };
        let plan_s = compute_restore_plan(&srv_is_snapshot_ov_ours, &second);
        assert_eq!(plan_s.server, None, "Server 已==快照 → 跳过");
        assert_eq!(plan_s.r#override, Some(Some("localhost".to_string())), "Override 仍==applied_override → 只还原 Override");
        assert_eq!(plan_s.enable, None);
        let already_snapshot = SystemProxyState { proxy_enable: 1, proxy_server: Some("127.0.0.1:7897".into()), proxy_override: Some("localhost".into()) };
        assert!(compute_restore_plan(&already_snapshot, &second).is_empty(), "三字段均已等于快照 → 零写入");

        // 当前 Server=None（与快照 Some(7897) 不同、也不命中任何归属候选）→ Server 跳过。
        let srv_none = SystemProxyState { proxy_enable: 1, proxy_server: None, proxy_override: Some(ov_b.clone()) };
        let plan_none = compute_restore_plan(&srv_none, &second);
        assert_eq!(plan_none.server, None);
        assert_eq!(plan_none.enable, None, "owned_server_now=false → Enable 跳过");

        // 同端口幂等重入不丢已有过渡归属、不改 applied_server；applied_override 仍同步为本次传入值。
        let same_port = next_backup_for_apply(Some(&second), default_state(), "127.0.0.1:15381", &ov_b);
        assert_eq!(same_port.extra_owned_server.as_deref(), Some("127.0.0.1:15380"));
        assert_eq!(same_port.applied_server, "127.0.0.1:15381");
        assert_eq!(same_port.applied_override.as_deref(), Some(ov_b.as_str()));
        assert_eq!(same_port.snapshot, clash);
    }

    #[test]
    fn ownership_candidate_matching_never_overwrites_third_party() {
        // applied=15381, extra=15380, 原始快照 7897/Enable 0/Override X, 本次写入的 applied_override="X;merged"。
        let backup = Backup {
            snapshot: SystemProxyState {
                proxy_enable: 0,
                proxy_server: Some("127.0.0.1:7897".to_string()),
                proxy_override: Some("X".to_string()),
            },
            applied_server: "127.0.0.1:15381".to_string(),
            extra_owned_server: Some("127.0.0.1:15380".to_string()),
            applied_override: Some("X;merged".to_string()),
        };
        let expect_ours = RestorePlan {
            server: Some(Some("127.0.0.1:7897".to_string())),
            r#override: Some(Some("X".to_string())),
            enable: Some(0),
        };
        // 命中 applied（含首尾空白规范化）→ Server/Enable 只有 owned_server_now 才写。
        assert_eq!(
            compute_restore_plan(&SystemProxyState { proxy_enable: 1, proxy_server: Some(" 127.0.0.1:15381 ".into()), proxy_override: Some("X;merged".into()) }, &backup),
            expect_ours
        );
        // 命中 extra 过渡候选 A → 同样恢复三字段。
        assert_eq!(
            compute_restore_plan(&SystemProxyState { proxy_enable: 1, proxy_server: Some("127.0.0.1:15380".into()), proxy_override: Some("X;merged".into()) }, &backup),
            expect_ours
        );
        // 第三方新地址 15382 / 畸形串 / 其它值 / 空址 / 缺席：Server 与 Enable 一律跳过；
        // Override 只因仍严格==applied_override 才恢复为 X。
        for cur_server in [Some("127.0.0.1:15382"), Some("http=127.0.0.1:15380"), Some("127.0.0.1:15383"), Some(""), None] {
            let plan = compute_restore_plan(&SystemProxyState { proxy_enable: 1, proxy_server: cur_server.map(|s| s.to_string()), proxy_override: Some("X;merged".into()) }, &backup);
            assert_eq!(plan.server, None, "third-party/none server {cur_server:?} must not be overwritten");
            assert_eq!(plan.enable, None, "owned_server_now=false for {cur_server:?} -> enable untouched");
            assert_eq!(plan.r#override, Some(Some("X".to_string())), "override still exactly applied_override -> only override restored");
        }
        // 若第三方连 Override 也改了（Y）→ 三字段全跳过，第三方值一个都不被覆盖。
        let all_third = SystemProxyState { proxy_enable: 1, proxy_server: Some("127.0.0.1:15382".into()), proxy_override: Some("Y".into()) };
        let plan_all = compute_restore_plan(&all_third, &backup);
        assert_eq!(plan_all, RestorePlan::default());
        assert!(plan_all.is_empty());
        // 当前值恰好等于快照原值（Server=7897、Enable=0、Override=X）→ 三字段都命中"已是原值"跳过，零写入。
        let back_to_snapshot = SystemProxyState { proxy_enable: 0, proxy_server: Some("127.0.0.1:7897".into()), proxy_override: Some("X".into()) };
        assert!(compute_restore_plan(&back_to_snapshot, &backup).is_empty());
    }

    // -----------------------------------------------------------------------
    // 逐字段所有权 / compute_restore_plan 回归测试（A-F）
    // 公共夹具：原始快照 (Enable=0, Server=127.0.0.1:7897, Override="X")；
    // 本次托管写入 applied_server=127.0.0.1:15380、applied_override="X;merged"、Enable 置 1。
    // -----------------------------------------------------------------------

    fn plan_state(server: Option<&str>, override_value: Option<&str>, enable: u32) -> SystemProxyState {
        SystemProxyState {
            proxy_enable: enable,
            proxy_server: server.map(|s| s.to_string()),
            proxy_override: override_value.map(|s| s.to_string()),
        }
    }

    fn plan_backup() -> Backup {
        Backup {
            snapshot: SystemProxyState {
                proxy_enable: 0,
                proxy_server: Some("127.0.0.1:7897".to_string()),
                proxy_override: Some("X".to_string()),
            },
            applied_server: "127.0.0.1:15380".to_string(),
            extra_owned_server: None,
            applied_override: Some("X;merged".to_string()),
        }
    }

    /// 模拟 execute_restore_plan：只把计划里 Some(...) 的字段写成目标值，None 字段保持当前值不变。
    fn apply_plan_to_state(mut current: SystemProxyState, plan: &RestorePlan) -> SystemProxyState {
        if let Some(v) = &plan.server {
            current.proxy_server = v.clone();
        }
        if let Some(v) = &plan.r#override {
            current.proxy_override = v.clone();
        }
        if let Some(e) = plan.enable {
            current.proxy_enable = e;
        }
        current
    }

    // 测试 A：首次托管部分失败 —— Override 写了 new_override，Server 写失败仍是原快照值。
    #[test]
    fn restore_plan_a_first_hosting_partial_failure_rolls_back_only_written_override() {
        let backup = plan_backup();
        // 部分失败现场：current = (Enable=0 /*未置位，仍是原值*/, Server=7897 /*写失败未变*/, Override="X;merged" /*已写成新值*/)。
        let current = plan_state(Some("127.0.0.1:7897"), Some("X;merged"), 0);
        // 前提：current.Server(7897) 不命中 applied_server(15380)，也无 extra 候选 —— 不是"我们的 Server"。
        assert!(!should_restore(current.proxy_server.as_deref(), &backup.applied_server));
        assert_eq!(backup.extra_owned_server, None);

        let plan = compute_restore_plan(&current, &backup);
        assert_eq!(plan.r#override, Some(Some("X".to_string())), "A: Override 当前严格==applied_override → 写回快照 X");
        assert_eq!(plan.server, None, "A: Server 当前==快照 7897 → 跳过不写");
        assert_eq!(plan.enable, None, "A: Enable 当前 0==快照 0 → 跳过不写");
        assert!(!plan.is_empty(), "A: 仅 Override 一项可写");
        assert_eq!(
            plan,
            RestorePlan { server: None, r#override: Some(Some("X".to_string())), enable: None },
            "A: 计划精确值 Override=Some(Some(X)), Server=None, Enable=None"
        );

        let after = apply_plan_to_state(current.clone(), &plan);
        assert_eq!(
            after,
            SystemProxyState {
                proxy_enable: 0,
                proxy_server: Some("127.0.0.1:7897".to_string()),
                proxy_override: Some("X".to_string()),
            },
            "A: 结果 = 原快照（残留 Override 被还原，其它字段未动）"
        );
        // 幂等：恢复后的状态重算计划为空，且三字段已等于快照。
        let again = compute_restore_plan(&after, &backup);
        assert!(again.is_empty(), "A: 恢复后重试计划为空");
        assert!(state_matches_snapshot(&after, &backup.snapshot), "A: 恢复后等于快照 → 收尾归档 .restored");

        // 对照：若 Override 根本没写成功（当前仍是原快照 X）→ Override 命中"已等于快照"同样跳过，三字段全空。
        let override_not_written = plan_state(Some("127.0.0.1:7897"), Some("X"), 0);
        assert!(compute_restore_plan(&override_not_written, &backup).is_empty(), "A: Override 没写成功时无残留可恢复 → 零写入");
        assert!(state_matches_snapshot(&override_not_written, &backup.snapshot));
    }

    // 测试 B：Reviewer 场景 —— 快照 7897/0/X，托管成功后用户自行改回 7897/1/Y（相同地址不等于相同配置）。
    #[test]
    fn restore_plan_b_user_reenabled_original_server_with_new_config_zero_writes() {
        let backup = plan_backup();
        // 当前 (Enable=1, Server=7897, Override="Y")：Server 与快照同地址，但 Enable/Override 都是用户自己新改的。
        let current = plan_state(Some("127.0.0.1:7897"), Some("Y"), 1);
        let plan = compute_restore_plan(&current, &backup);
        assert_eq!(plan.server, None, "B: Server 当前==快照 7897 → 跳过不写（不因地址相同就猜整体归属）");
        assert_eq!(plan.r#override, None, "B: Override=Y 既非 applied_override 也非快照 X → 跳过，不覆盖用户的 Y");
        assert_eq!(plan.enable, None, "B: Enable=1 != 快照 0，但 owned_server_now=false（7897 不是我们的 15380）→ 跳过");
        assert!(plan.is_empty(), "B: 三字段全为 None → 零写入");
        assert_eq!(plan, RestorePlan::default(), "B: 计划 == RestorePlan::default()（三字段全 None）");

        let after = apply_plan_to_state(current.clone(), &plan);
        assert_eq!(after, current, "B: 用户的 7897 / Enable=1 / Override=Y 必须完整保留");
        assert_eq!(after.proxy_enable, 1);
        assert_eq!(after.proxy_override.as_deref(), Some("Y"));
        assert_eq!(after.proxy_server.as_deref(), Some("127.0.0.1:7897"));
        assert!(!state_matches_snapshot(&after, &backup.snapshot), "B: 当前 != 快照 → 零写入收尾归档 .superseded，注册表一字未动");

        // 对照：同样的 Enable/Override 改动若发生在"Server 仍是我们的 15380"时 → Server/Enable 按归属恢复，但 Override 仍不覆盖（见 D）。
        // 另证 Override 归属是严格字符串比较：即使当前值只是在我们写入值两侧加了空白 → 不再是 applied_override，跳过。
        let spaced_ours = plan_state(Some("127.0.0.1:7897"), Some(" X;merged "), 0);
        assert_eq!(compute_restore_plan(&spaced_ours, &backup).r#override, None, "B: Override 被改过（含空白差异）→ 跳过，严格 CAS");
    }

    // 测试 C：正常全托管恢复 —— 用户没动过：current = (Enable=1, Server=15380, Override="X;merged")。
    #[test]
    fn restore_plan_c_normal_full_hosting_restores_override_enable_server() {
        let backup = plan_backup();
        let current = plan_state(Some("127.0.0.1:15380"), Some("X;merged"), 1);
        let plan = compute_restore_plan(&current, &backup);
        assert_eq!(plan.r#override, Some(Some("X".to_string())), "C: Override 写回 X");
        assert_eq!(plan.enable, Some(0), "C: Enable 写回 0");
        assert_eq!(plan.server, Some(Some("127.0.0.1:7897".to_string())), "C: Server 写回 Some(7897)");
        assert_eq!(
            plan,
            RestorePlan {
                server: Some(Some("127.0.0.1:7897".to_string())),
                r#override: Some(Some("X".to_string())),
                enable: Some(0),
            },
            "C: 计划精确值三字段全非 None"
        );
        assert!(!plan.is_empty());
        let after = apply_plan_to_state(current, &plan);
        assert_eq!(after, backup.snapshot, "C: 恢复后三字段 == 原快照");
        let retry = compute_restore_plan(&after, &backup);
        assert!(retry.is_empty(), "C: 恢复后重算为空（幂等）");
        assert!(state_matches_snapshot(&after, &backup.snapshot));

        // C2：换端口过渡场景，注册表 Server 停在旧 A=15380（extra_owned_server），Override 仍是本次 applied_override → 三字段同 C 恢复。
        let extra_backup = Backup {
            applied_server: "127.0.0.1:15381".to_string(),
            extra_owned_server: Some("127.0.0.1:15380".to_string()),
            ..plan_backup()
        };
        let cur_old_a = plan_state(Some("127.0.0.1:15380"), Some("X;merged"), 1);
        assert_eq!(compute_restore_plan(&cur_old_a, &extra_backup), plan, "C2: extra 候选命中 → 三字段恢复同 C");
    }

    // 测试 D：用户只改了 Override（Y2），但 Server 仍是我们写入的 15380。
    #[test]
    fn restore_plan_d_user_changed_only_override_keeps_it_restores_server_and_enable() {
        let backup = plan_backup();
        let current = plan_state(Some("127.0.0.1:15380"), Some("Y2"), 1);
        let plan = compute_restore_plan(&current, &backup);
        assert_eq!(plan.server, Some(Some("127.0.0.1:7897".to_string())), "D: Server 仍是我们的 15380（owned_server_now=true）→ 写回快照 7897");
        assert_eq!(plan.enable, Some(0), "D: Enable=1 != 快照 0 且 owned_server_now=true → 写回 0");
        assert_eq!(plan.r#override, None, "D: Override=Y2 严格不等于 applied_override → 跳过，绝不覆盖用户的 Y2");
        let after = apply_plan_to_state(current, &plan);
        assert_eq!(after.proxy_override.as_deref(), Some("Y2"), "D: 用户的 Override=Y2 完整保留");
        assert_eq!(after.proxy_server.as_deref(), Some("127.0.0.1:7897"), "D: Server 已回快照");
        assert_eq!(after.proxy_enable, 0, "D: Enable 已回快照");
        // 重试/再次恢复：已恢复的两个字段命中"当前==快照"跳过，用户字段继续跳过 → 空计划（幂等且不回头覆盖 Y2）。
        let retry = compute_restore_plan(&after, &backup);
        assert!(retry.is_empty(), "D: 重算为空");
        assert_eq!(after.proxy_override.as_deref(), Some("Y2"));
    }

    // 测试 E：第三方把 Server 改成新地址 17891。
    #[test]
    fn restore_plan_e_third_party_server_not_overwritten_override_only_if_still_ours() {
        let backup = plan_backup();
        // E1：第三方 Server=17891，Enable 也被改成 1（快照 0），但 Override 仍严格==applied_override → 仅恢复 Override。
        let cur_override_ours = plan_state(Some("127.0.0.1:17891"), Some("X;merged"), 1);
        let plan = compute_restore_plan(&cur_override_ours, &backup);
        assert_eq!(plan.server, None, "E1: 第三方 Server 17891 → 跳过，不覆盖");
        assert_eq!(plan.enable, None, "E1: owned_server_now=false（17891 不属于我们）→ Enable 跳过，保留第三方的 1");
        assert_eq!(plan.r#override, Some(Some("X".to_string())), "E1: Override 仍==applied_override → 只恢复 X");
        let after = apply_plan_to_state(cur_override_ours, &plan);
        assert_eq!(after.proxy_server.as_deref(), Some("127.0.0.1:17891"), "E1: 第三方 Server 保留");
        assert_eq!(after.proxy_enable, 1, "E1: 第三方 Enable 保留");
        assert_eq!(after.proxy_override.as_deref(), Some("X"), "E1: 仅恢复仍属我们的 Override");

        // E2：第三方连 Override 也改成 Y2 → Server/Enable/Override 三字段全跳过，零写入。
        let all_third = plan_state(Some("127.0.0.1:17891"), Some("Y2"), 1);
        let plan_all = compute_restore_plan(&all_third, &backup);
        assert_eq!(plan_all, RestorePlan::default(), "E2: 三方配置完整取代 → 计划全 None");
        assert!(plan_all.is_empty());
        assert_eq!(apply_plan_to_state(all_third.clone(), &plan_all), all_third, "E2: 三方三字段分毫不损");
        assert!(!state_matches_snapshot(&all_third, &backup.snapshot));

        // E3：第三方只改 Server=17891，Override 仍等于快照 X、Enable 仍等于快照 0 → 三字段全跳过（零写入）。
        let only_server_changed = plan_state(Some("127.0.0.1:17891"), Some("X"), 0);
        let plan_only = compute_restore_plan(&only_server_changed, &backup);
        assert!(plan_only.is_empty(), "E3: 无需写任何字段");
    }

    // 测试 F：None / Some("") / 纯空白 的等价归一；备份 JSON 带/不带 applied_override 均可解析。
    #[test]
    fn restore_plan_f_none_empty_normalized_and_applied_override_json_compat() {
        // F1：快照 None vs 当前 Some("") / 纯空白 → 规范化相等 → 不触发多余写入。
        let snapshot_none = SystemProxyState { proxy_enable: 0, proxy_server: None, proxy_override: None };
        let backup_none = Backup {
            snapshot: snapshot_none.clone(),
            applied_server: "127.0.0.1:15380".to_string(),
            extra_owned_server: None,
            applied_override: Some("X;merged".to_string()),
        };
        for empty_variant in ["", "   "] {
            let current = SystemProxyState {
                proxy_enable: 0,
                proxy_server: Some(empty_variant.to_string()),
                proxy_override: Some(empty_variant.to_string()),
            };
            let plan = compute_restore_plan(&current, &backup_none);
            assert_eq!(plan.server, None, "F1: 快照 None vs 当前 {empty_variant:?} → 归一相等，Server 跳过");
            assert_eq!(plan.r#override, None, "F1: 快照 None vs 当前 {empty_variant:?} → 归一相等，Override 跳过（即使它不同于 applied_override）");
            assert_eq!(plan.enable, None);
            assert!(plan.is_empty(), "F1: 无多余写入");
        }
        // 但若快照 None、而当前 Override 是 applied_override（我们写入了）→ Override 该还原为快照 None（删除该值）；
        // Server 当前 Some("") 仍与快照 None 归一相等 → 跳过。体现两字段独立判断。
        let empty_server_our_override = SystemProxyState {
            proxy_enable: 0,
            proxy_server: Some(String::new()),
            proxy_override: Some("X;merged".to_string()),
        };
        let mixed = compute_restore_plan(&empty_server_our_override, &backup_none);
        assert_eq!(mixed.server, None, "F1b: Server 空串 == 快照 None → 跳过");
        assert_eq!(mixed.r#override, Some(None), "F1b: Override==applied_override 且 != 快照 None → 写回快照 None（删除 ProxyOverride）");
        assert_eq!(mixed.enable, None);
        let mixed_after = apply_plan_to_state(empty_server_our_override, &mixed);
        assert_eq!(mixed_after.proxy_override, None);
        assert!(state_matches_snapshot(&mixed_after, &backup_none.snapshot));

        // F2：对称边界 —— 快照 Some("")（原值存在但为空 REG_SZ）vs 当前 None → 归一相等 → 跳过。
        let backup_empty_snapshot = Backup {
            snapshot: SystemProxyState {
                proxy_enable: 0,
                proxy_server: Some(String::new()),
                proxy_override: Some(String::new()),
            },
            applied_server: "127.0.0.1:15380".to_string(),
            extra_owned_server: None,
            applied_override: Some(String::new()),
        };
        let cur_none = SystemProxyState { proxy_enable: 0, proxy_server: None, proxy_override: None };
        assert!(compute_restore_plan(&cur_none, &backup_empty_snapshot).is_empty(), "F2: 快照空串 vs 当前 None → 跳过");
        // 快照 Some(7897) vs 当前 Some("")：不归一相等；当前又不是 applied/extra → Server 跳过不写（不被 "" 覆写，也不写回）。
        let cur_empty_fixture = plan_state(Some(""), Some("X"), 0);
        let p = compute_restore_plan(&cur_empty_fixture, &plan_backup());
        assert_eq!(p.server, None, "F2: 7897 vs 空 → 不相等且非 owned → 跳过");
        assert_eq!(p.r#override, None, "F2: Override 当前 X == 快照 X → 跳过");
        assert_eq!(p.enable, None);

        // F3：归一辅助函数边界直测。
        assert_eq!(normalized_optional_value(None), None);
        assert_eq!(normalized_optional_value(Some("")), None);
        assert_eq!(normalized_optional_value(Some("   ")), None);
        assert_eq!(normalized_optional_value(Some(" 127.0.0.1:7897 ")), Some("127.0.0.1:7897"));
        assert!(optional_value_equal_normalized(None, Some("")));
        assert!(optional_value_equal_normalized(Some(""), None));
        assert!(optional_value_equal_normalized(Some("  "), Some("")));
        assert!(optional_value_equal_normalized(Some(" X "), Some("x")));
        assert!(!optional_value_equal_normalized(None, Some("X")));
        assert!(!optional_value_equal_normalized(Some("X"), None));
        assert!(!optional_value_equal_normalized(Some("127.0.0.1:7897"), Some("127.0.0.1:17891")));

        // F4：备份 JSON —— 不带 applied_override 的旧格式可解析为 None；带字段的新格式往返保留原串。
        let legacy_json = "{\"version\":1,\"proxy_enable\":0,\"proxy_server\":\"127.0.0.1:7897\",\"proxy_override\":\"X\",\"applied_server\":\"127.0.0.1:15380\"}";
        let legacy = parse_backup(legacy_json).expect("legacy backup without applied_override must parse");
        assert_eq!(legacy.applied_override, None, "F4: 旧格式缺省 applied_override → None");
        assert_eq!(legacy.snapshot.proxy_override.as_deref(), Some("X"));
        // 旧备份无 applied_override → Override 字段无所有权凭据：即使当前 Override 是任意值也绝不写回；
        // 而 Server 仍是我们的 → Server 与 Enable 按规则写回。
        let legacy_current = plan_state(Some("127.0.0.1:15380"), Some("X;merged"), 1);
        let legacy_plan = compute_restore_plan(&legacy_current, &legacy);
        assert_eq!(legacy_plan.r#override, None, "F4: applied_override=None → Override 一律跳过不写");
        assert_eq!(legacy_plan.server, Some(Some("127.0.0.1:7897".to_string())));
        assert_eq!(legacy_plan.enable, Some(0));

        let with_ao = plan_backup();
        let text = serialize_backup(&with_ao);
        assert!(text.contains("\"applied_override\":\"X;merged\""), "F4: serialize 写出 applied_override 字段: {text}");
        assert_eq!(parse_backup(&text), Some(with_ao), "F4: 带 applied_override 的往返一致");

        let null_ao = text.replace("\"applied_override\":\"X;merged\"", "\"applied_override\":null");
        let parsed_null = parse_backup(&null_ao).expect("explicit null applied_override parses");
        assert_eq!(parsed_null.applied_override, None, "F4: 显式 null → None");
        // 显式 null（无 ownership）→ 当前 Override=Y 时跳过不写，保住用户的 Y。
        let null_ao_plan = compute_restore_plan(&plan_state(Some("127.0.0.1:7897"), Some("Y"), 0), &parsed_null);
        assert_eq!(null_ao_plan.r#override, None);

        let bad_ao = text.replace("\"applied_override\":\"X;merged\"", "\"applied_override\":123");
        assert_eq!(parse_backup(&bad_ao), None, "F4: applied_override 非字符串/非 null → 损坏拒绝");
    }
}
