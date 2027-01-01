//! 开机自启（HKCU Run 与管理员免 UAC 计划任务）+ 原版 SkipUAC 跳过提权弹窗
//!
//! 能力分层：
//! 1. 普通自启（`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`）：
//!    标准权限即可写入，但 Windows 不会赋予管理员令牌。
//! 2. 开机自动提权启动（计划任务 `\MemTide_ElevatedAutorun`）：
//!    对齐原版管理员驻留场景，使用 `LogonTrigger` + `RunLevel=HighestAvailable` + `-minimized`，
//!    开机静默直达托盘并自动拥有内核清理与全局热键权限，零 UAC 弹窗。
//! 3. 双击运行跳过 UAC 提示（计划任务 `\MemTide_SkipUAC`，对齐上游 `_r_skipuac_*`）：
//!    允许普通用户双击本程序时通过计划任务无弹窗拉起管理员实例（仅匹配当前 exe 完整路径）。
//!
//! 安全边界：所有注册表与计划任务改动**仅在用户显式点击开关时触发**，程序启动/退出绝不偷偷创建。

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, HANDLE, LocalFree};
use windows_sys::Win32::Globalization::{
    CP_ACP, CP_OEMCP, GetLocaleInfoEx, LOCALE_IDEFAULTANSICODEPAGE, LOCALE_IDEFAULTCODEPAGE,
    LOCALE_NAME_SYSTEM_DEFAULT, LOCALE_RETURN_NUMBER, MB_ERR_INVALID_CHARS, MultiByteToWideChar,
};
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, REG_SZ, RegCloseKey,
    RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertSidToStringSidW(sid: *mut core::ffi::c_void, string_sid: *mut *mut u16) -> i32;
}

use crate::sysinfo;

use super::util::wide;

pub const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
/// Run 键值名（仅在用户点击自启时写/删）。
pub const VALUE_NAME: &str = "MemTide";
/// 旧版 Run 键值名（用于升级检测与显式迁移清理）。
pub const LEGACY_VALUE_NAME: &str = "Mem Reduct";
/// 开机自动提权启动计划任务名（LogonTrigger + HighestAvailable + -minimized）。
pub const ELEVATED_AUTORUN_TASK: &str = r"\MemTide_ElevatedAutorun";
/// 旧版开机自动提权启动计划任务名。
pub const LEGACY_ELEVATED_AUTORUN_TASK: &str = r"\MemReductRs_ElevatedAutorun";
/// 双击运行跳过 UAC 提示计划任务名（On-Demand + HighestAvailable）。
pub const SKIPUAC_TASK: &str = r"\MemTide_SkipUAC";
/// 旧版跳过 UAC 计划任务名。
pub const LEGACY_SKIPUAC_TASK: &str = r"\MemReductRs_SkipUAC";

/// Windows 计划任务四态检测结果：区分已开启、未注册、配置不一致（路径/权限不符或被禁用）与查询失败（修复 P2-01）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum TaskStatus {
    Enabled,
    #[default]
    Disabled,
    Mismatch(String),
    QueryError(String),
}

impl TaskStatus {
    pub fn is_enabled(&self) -> bool {
        matches!(self, Self::Enabled)
    }

    pub fn badge_label(&self) -> &'static str {
        match self {
            Self::Enabled => "已开启",
            Self::Disabled => "已关闭",
            Self::Mismatch(_) => "配置不一致",
            Self::QueryError(_) => "状态未知",
        }
    }

    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::Mismatch(s) | Self::QueryError(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// 检测到的单个旧版系统启动集成项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyEntry {
    pub label: &'static str,
    pub name: &'static str,
    pub target: String,
}

/// 旧版 MemReduct 自启/计划任务检测结果（只读探查，绝不静默改动系统）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyStartupReport {
    pub elevated_autorun: Option<LegacyEntry>,
    pub skip_uac: Option<LegacyEntry>,
    pub hkcu_run: Option<LegacyEntry>,
}

impl LegacyStartupReport {
    pub fn has_any(&self) -> bool {
        self.elevated_autorun.is_some() || self.skip_uac.is_some() || self.hkcu_run.is_some()
    }

    pub fn count(&self) -> usize {
        usize::from(self.elevated_autorun.is_some())
            + usize::from(self.skip_uac.is_some())
            + usize::from(self.hkcu_run.is_some())
    }

    pub fn needs_elevation(&self) -> bool {
        self.elevated_autorun.is_some() || self.skip_uac.is_some()
    }

    pub fn entries(&self) -> Vec<&LegacyEntry> {
        let mut out = Vec::with_capacity(3);
        if let Some(ref e) = self.elevated_autorun {
            out.push(e);
        }
        if let Some(ref e) = self.skip_uac {
            out.push(e);
        }
        if let Some(ref e) = self.hkcu_run {
            out.push(e);
        }
        out
    }
}

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 当前 exe 完整路径。
pub fn exe_path() -> String {
    let mut buf = vec![0u16; 1024];
    // SAFETY: 缓冲区与长度一致；失败返回 0。
    let n = unsafe { GetModuleFileNameW(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 {
        String::new()
    } else {
        buf.truncate(n as usize);
        String::from_utf16_lossy(&buf)
    }
}

/// 从注册表命令行里取出第一个参数（去掉首尾引号；无引号时以第一个空格分隔）。
fn first_arg(cmd: &str) -> &str {
    let s = cmd.trim();
    if let Some(rest) = s.strip_prefix('"') {
        match rest.find('"') {
            Some(i) => &rest[..i],
            None => rest,
        }
    } else {
        match s.find([' ', '\t']) {
            Some(i) => &s[..i],
            None => s,
        }
    }
}

// ── 1) 普通 HKCU Run 自启 ─────────────────────────────────────────────────

/// 读 Run 键里指定名称的值（不存在返回 None）。
fn query_run_value(value_name: &str) -> Option<String> {
    let subkey = wide(RUN_SUBKEY);
    let value = wide(value_name);
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: 输出句柄在成功后由 RegCloseKey 关闭；其余参数为只读。
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != 0 {
        return None;
    }
    let mut ty: u32 = 0;
    let mut len: u32 = 0;
    // SAFETY: 第一次传空缓冲取长度，RegQueryValueExW 允许 lpData 为 NULL。
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            value.as_ptr(),
            std::ptr::null(),
            &mut ty,
            std::ptr::null_mut(),
            &mut len,
        )
    };
    if rc != 0 || ty != REG_SZ || len == 0 || len > 64 * 1024 {
        // SAFETY: hkey 有效。
        unsafe { RegCloseKey(hkey) };
        return None;
    }
    let mut buf = vec![0u16; (len as usize).div_ceil(2) + 1];
    let mut cap = (buf.len() * 2) as u32;
    // SAFETY: buf 长度 >= len；按字节长度传入。
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            value.as_ptr(),
            std::ptr::null(),
            &mut ty,
            buf.as_mut_ptr() as *mut u8,
            &mut cap,
        )
    };
    // SAFETY: hkey 有效且只关闭一次。
    unsafe { RegCloseKey(hkey) };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

/// 删除 Run 键中指定名称的值（不存在视为成功）。
fn delete_run_value(value_name: &str) -> bool {
    let subkey = wide(RUN_SUBKEY);
    let value = wide(value_name);
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: 只打开已存在的 Run 键。
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_QUERY_VALUE,
            &mut hkey,
        )
    };
    if rc != 0 {
        return false;
    }
    // SAFETY: 删除不存在值返回 ERROR_FILE_NOT_FOUND，视为成功。
    let del = unsafe { RegDeleteValueW(hkey, value.as_ptr()) };
    unsafe { RegCloseKey(hkey) };
    del == 0 || del == ERROR_FILE_NOT_FOUND
}

/// 当前是否已为「本 exe」注册普通自启（路径需一致）。
pub fn autorun_enabled() -> bool {
    let exe = exe_path();
    if exe.is_empty() {
        return false;
    }
    match query_run_value(VALUE_NAME) {
        Some(cmd) => first_arg(&cmd).eq_ignore_ascii_case(&exe),
        None => false,
    }
}

/// 启用/取消普通自启。返回是否成功。仅应在用户显式操作时调用。
pub fn set_autorun(enable: bool) -> bool {
    if !enable {
        return delete_run_value(VALUE_NAME);
    }
    let subkey = wide(RUN_SUBKEY);
    let value = wide(VALUE_NAME);
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: 只打开已存在的 Run 键，不创建新键。
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_QUERY_VALUE,
            &mut hkey,
        )
    };
    if rc != 0 {
        return false;
    }

    let exe = exe_path();
    if exe.is_empty() {
        // SAFETY: hkey 有效。
        unsafe { RegCloseKey(hkey) };
        return false;
    }
    let cmd = format!("\"{}\" -minimized", exe);
    let data = wide(&cmd);
    // SAFETY: REG_SZ 数据为 UTF-16 含结尾 NUL；字节数 = u16 个数 * 2。
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            value.as_ptr(),
            0,
            REG_SZ,
            data.as_ptr() as *const u8,
            (data.len() * 2) as u32,
        )
    };
    // SAFETY: hkey 有效。
    unsafe { RegCloseKey(hkey) };
    if rc == 0 {
        // 启用新版普通自启时顺手清掉旧版同名 Run 项，防止登录拉起双实例
        let _ = delete_run_value(LEGACY_VALUE_NAME);
        true
    } else {
        false
    }
}

// ── 2) 管理员计划任务（开机自动提权启动 & SkipUAC） ────────────────────────

fn schtasks_path() -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join("schtasks.exe")
}

/// 查询当前进程令牌的用户不可变 SID（如 `S-1-5-21-...-500`），避免计算机改名后 `<LogonTrigger><UserId>` 失效。
fn current_user_sid() -> Option<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess 返回伪句柄；token 成功后于函数末尾关闭。
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let mut needed: u32 = 0;
    unsafe {
        let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 || needed > 64 * 1024 {
        unsafe {
            let _ = CloseHandle(token);
        }
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    unsafe {
        let _ = CloseHandle(token);
    }
    if ok == 0 {
        return None;
    }
    // SAFETY: GetTokenInformation(TokenUser) 写入对齐的 TOKEN_USER 前缀。
    let user_sid = unsafe { (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    if user_sid.is_null() {
        return None;
    }
    let mut wide_ptr: *mut u16 = std::ptr::null_mut();
    // SAFETY: ConvertSidToStringSidW 由系统 LocalAlloc 分配宽串，下方用 LocalFree 释放。
    if unsafe { ConvertSidToStringSidW(user_sid, &mut wide_ptr) } == 0 || wide_ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    unsafe {
        while len < 256 && *wide_ptr.add(len) != 0 {
            len += 1;
        }
    }
    let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(wide_ptr, len) });
    unsafe {
        let _ = LocalFree(wide_ptr.cast());
    }
    (!s.is_empty()).then_some(s)
}

fn current_user_id() -> Option<String> {
    if let Some(sid) = current_user_sid() {
        return Some(sid);
    }
    let user = std::env::var("USERNAME").ok()?.trim().to_string();
    if user.is_empty() {
        return None;
    }
    let domain = std::env::var("USERDOMAIN")
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if domain.is_empty() {
        Some(user)
    } else {
        Some(format!("{domain}\\{user}"))
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// 生成符合 Windows Task Scheduler 1.2 规范的计划任务 XML。
fn build_task_xml(
    exe: &str,
    args: Option<&str>,
    user_id: Option<&str>,
    on_logon: bool,
    description: &str,
) -> String {
    let exe_clean = exe.trim().trim_matches('"');
    let exe_cmd = if exe_clean.contains(' ') {
        format!("\"{}\"", xml_escape(exe_clean))
    } else {
        xml_escape(exe_clean)
    };
    let dir = Path::new(exe_clean)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let dir_esc = xml_escape(&dir);
    let desc_esc = xml_escape(description);

    let user_xml = user_id
        .filter(|u| !u.trim().is_empty())
        .map(|u| format!("      <UserId>{}</UserId>\r\n", xml_escape(u.trim())))
        .unwrap_or_default();

    let trigger_xml = if on_logon {
        let trig_user = user_id
            .filter(|u| !u.trim().is_empty())
            .map(|u| format!("      <UserId>{}</UserId>\r\n", xml_escape(u.trim())))
            .unwrap_or_default();
        // 延迟 5 秒拉起：让桌面任务栏与物理网卡先完成初始化，避免开机第 1 秒竞态。
        format!(
            "    <LogonTrigger>\r\n\
             {trig_user}\
             \x20     <Enabled>true</Enabled>\r\n\
             \x20     <Delay>PT5S</Delay>\r\n\
             \x20   </LogonTrigger>\r\n"
        )
    } else {
        String::new()
    };

    let args_xml = args
        .filter(|a| !a.trim().is_empty())
        .map(|a| format!("      <Arguments>{}</Arguments>\r\n", xml_escape(a.trim())))
        .unwrap_or_default();

    let wd_xml = if dir_esc.is_empty() {
        String::new()
    } else {
        format!("      <WorkingDirectory>{dir_esc}</WorkingDirectory>\r\n")
    };

    let multi = if on_logon { "IgnoreNew" } else { "Parallel" };

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
         <Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
         \x20 <RegistrationInfo>\r\n\
         \x20   <Author>MemTide</Author>\r\n\
         \x20   <Description>{desc_esc}</Description>\r\n\
         \x20 </RegistrationInfo>\r\n\
         \x20 <Triggers>\r\n\
         {trigger_xml}\
         \x20 </Triggers>\r\n\
         \x20 <Principals>\r\n\
         \x20   <Principal id=\"Author\">\r\n\
         {user_xml}\
         \x20     <LogonType>InteractiveToken</LogonType>\r\n\
         \x20     <RunLevel>HighestAvailable</RunLevel>\r\n\
         \x20   </Principal>\r\n\
         \x20 </Principals>\r\n\
         \x20 <Settings>\r\n\
         \x20   <MultipleInstancesPolicy>{multi}</MultipleInstancesPolicy>\r\n\
         \x20   <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
         \x20   <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
         \x20   <AllowHardTerminate>false</AllowHardTerminate>\r\n\
         \x20   <StartWhenAvailable>true</StartWhenAvailable>\r\n\
         \x20   <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n\
         \x20   <AllowStartOnDemand>true</AllowStartOnDemand>\r\n\
         \x20   <Enabled>true</Enabled>\r\n\
         \x20   <Hidden>false</Hidden>\r\n\
         \x20   <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n\
         \x20   <WakeToRun>false</WakeToRun>\r\n\
         \x20   <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n\
         \x20   <Priority>5</Priority>\r\n\
         \x20 </Settings>\r\n\
         \x20 <Actions Context=\"Author\">\r\n\
         \x20   <Exec>\r\n\
         \x20     <Command>{exe_cmd}</Command>\r\n\
         {args_xml}\
         {wd_xml}\
         \x20   </Exec>\r\n\
         \x20 </Actions>\r\n\
         </Task>\r\n"
    )
}

fn encode_utf16le_bom(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + s.len() * 2);
    out.push(0xFF);
    out.push(0xFE);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn decode_multibyte_cp(bytes: &[u8], codepage: u32, flags: u32) -> Option<String> {
    if bytes.is_empty() {
        return Some(String::new());
    }
    let Ok(in_len) = i32::try_from(bytes.len()) else {
        return None;
    };
    // SAFETY: 仅传入只读切片指针与精确长度；先探测所需 UTF-16 缓冲长度再写入。
    let needed = unsafe {
        MultiByteToWideChar(
            codepage,
            flags,
            bytes.as_ptr(),
            in_len,
            std::ptr::null_mut(),
            0,
        )
    };
    if needed <= 0 {
        return None;
    }
    let mut wide_buf = vec![0u16; needed as usize];
    // SAFETY: wide_buf 长度严格等于 needed。
    let written = unsafe {
        MultiByteToWideChar(
            codepage,
            flags,
            bytes.as_ptr(),
            in_len,
            wide_buf.as_mut_ptr(),
            needed,
        )
    };
    if written <= 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&wide_buf[..written as usize]))
}

/// 读取操作系统真实的默认 OEM / ANSI 代码页（绕过本程序 manifest 中 `<activeCodePage>UTF-8</activeCodePage>`
/// 对 `GetOEMCP()`/`CP_OEMCP` 的进程级覆写，确保能正确解码 `schtasks.exe` 等系统无 UTF-8 清单工具的 stdout）。
fn system_default_codepage(lctype: u32) -> Option<u32> {
    let mut cp: u32 = 0;
    // SAFETY: LOCALE_RETURN_NUMBER 要求传入 u32 缓冲与 u16 单位长度（2 个 u16 = 4 字节）。
    let n = unsafe {
        GetLocaleInfoEx(
            LOCALE_NAME_SYSTEM_DEFAULT,
            lctype | LOCALE_RETURN_NUMBER,
            (&mut cp as *mut u32).cast::<u16>(),
            2,
        )
    };
    (n > 0 && cp != 0).then_some(cp)
}

fn decode_schtasks_output(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if bytes.len() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    // `schtasks.exe` 在无控制台的 GUI 进程以 `CREATE_NO_WINDOW` 启动时按系统真实 OEM 代码页输出
    // （简体中文 Windows 为 CP936/GBK），而本程序 manifest 启用了 `<activeCodePage>UTF-8</activeCodePage>`，
    // 会导致 `CP_OEMCP`/`CP_ACP` 在本进程内退化为 65001。必须先用 `GetLocaleInfoEx` 查真实系统代码页！
    if let Some(sys_oem) = system_default_codepage(LOCALE_IDEFAULTCODEPAGE)
        && let Some(s) = decode_multibyte_cp(bytes, sys_oem, MB_ERR_INVALID_CHARS)
    {
        return s;
    }
    if let Some(sys_acp) = system_default_codepage(LOCALE_IDEFAULTANSICODEPAGE)
        && let Some(s) = decode_multibyte_cp(bytes, sys_acp, MB_ERR_INVALID_CHARS)
    {
        return s;
    }
    if let Some(s) = decode_multibyte_cp(bytes, CP_OEMCP, MB_ERR_INVALID_CHARS) {
        return s;
    }
    if let Some(s) = decode_multibyte_cp(bytes, CP_ACP, MB_ERR_INVALID_CHARS) {
        return s;
    }
    if let Some(sys_oem) = system_default_codepage(LOCALE_IDEFAULTCODEPAGE)
        && let Some(s) = decode_multibyte_cp(bytes, sys_oem, 0)
    {
        return s;
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml_unescape(xml[start..end].trim()))
}

fn extract_xml_section<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open_prefix = format!("<{tag}");
    let open_pos = xml.find(&open_prefix)?;
    let after_open = &xml[open_pos + open_prefix.len()..];
    let gt = after_open.find('>')?;
    // 自闭合标签（如 <LogonTrigger/>）无内部子节点
    if after_open[..gt].trim_end().ends_with('/') {
        return Some("");
    }
    let body_start = open_pos + open_prefix.len() + gt + 1;
    let close = format!("</{tag}>");
    let body_end = xml[body_start..].find(&close)? + body_start;
    Some(&xml[body_start..body_end])
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum QueryXmlResult {
    Found(String),
    NotFound,
    Error(String),
}

fn classify_schtasks_query_output(
    success: bool,
    code: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
) -> QueryXmlResult {
    if success {
        let xml = decode_schtasks_output(stdout);
        if xml.contains("<Task") {
            return QueryXmlResult::Found(xml);
        }
        return QueryXmlResult::Error("计划任务返回的 XML 为空或格式异常".to_string());
    }
    let err_s = decode_schtasks_output(stderr);
    let out_s = decode_schtasks_output(stdout);
    let msg = if !err_s.trim().is_empty() {
        err_s.trim().to_string()
    } else {
        out_s.trim().to_string()
    };
    let lower = msg.to_ascii_lowercase();
    let is_not_found = lower.contains("cannot find the file")
        || lower.contains("cannot find the path")
        || lower.contains("does not exist")
        || msg.contains("找不到指定的文件")
        || msg.contains("找不到指定的路径")
        || msg.contains("任务不存在")
        || msg.contains("不存在");
    if is_not_found {
        QueryXmlResult::NotFound
    } else if msg.is_empty() {
        QueryXmlResult::Error(format!("查询计划任务失败（退出码 {:?}）", code))
    } else {
        QueryXmlResult::Error(msg)
    }
}

fn evaluate_task_xml(res: QueryXmlResult, exe: &str, require_logon_trigger: bool) -> TaskStatus {
    match res {
        QueryXmlResult::NotFound => TaskStatus::Disabled,
        QueryXmlResult::Error(e) => TaskStatus::QueryError(e),
        QueryXmlResult::Found(xml) => {
            if let Some(settings) = extract_xml_section(&xml, "Settings")
                && extract_xml_tag(settings, "Enabled")
                    .is_some_and(|v| v.eq_ignore_ascii_case("false"))
            {
                return TaskStatus::Mismatch("计划任务在任务计划程序中已被禁用".to_string());
            }
            if require_logon_trigger {
                if !xml.contains("<LogonTrigger") {
                    return TaskStatus::Mismatch("计划任务缺少登录触发器 (LogonTrigger)".to_string());
                }
                if let Some(logon) = extract_xml_section(&xml, "LogonTrigger")
                    && extract_xml_tag(logon, "Enabled")
                        .is_some_and(|v| v.eq_ignore_ascii_case("false"))
                {
                    return TaskStatus::Mismatch("计划任务的登录触发器已被禁用".to_string());
                }
            }
            let Some(cmd) = extract_xml_tag(&xml, "Command") else {
                return TaskStatus::Mismatch("计划任务缺少可执行文件路径".to_string());
            };
            let cmd_clean = cmd.trim().trim_matches('"');
            if !cmd_clean.eq_ignore_ascii_case(exe.trim().trim_matches('"')) {
                return TaskStatus::Mismatch(format!("目标路径指向其他程序：{cmd_clean}"));
            }
            if !extract_xml_tag(&xml, "RunLevel")
                .is_some_and(|lvl| lvl.eq_ignore_ascii_case("HighestAvailable"))
            {
                return TaskStatus::Mismatch("计划任务未配置最高权限 (HighestAvailable)".to_string());
            }
            TaskStatus::Enabled
        }
    }
}

#[cfg(test)]
fn task_xml_matches_exe(xml: &str, exe: &str) -> bool {
    matches!(
        evaluate_task_xml(QueryXmlResult::Found(xml.to_string()), exe, false),
        TaskStatus::Enabled
    )
}

fn query_task_xml_result(task_name: &str) -> QueryXmlResult {
    let out = match Command::new(schtasks_path())
        .args(["/Query", "/TN", task_name, "/XML"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) => o,
        Err(e) => return QueryXmlResult::Error(format!("调用 schtasks 失败：{e}")),
    };
    classify_schtasks_query_output(
        out.status.success(),
        out.status.code(),
        &out.stdout,
        &out.stderr,
    )
}

fn query_task_xml(task_name: &str) -> Option<String> {
    match query_task_xml_result(task_name) {
        QueryXmlResult::Found(xml) => Some(xml),
        _ => None,
    }
}

fn register_task_xml(task_name: &str, xml: &str) -> Result<(), String> {
    let tmp = std::env::temp_dir().join(format!(
        "memtide_task_{}_{}.xml",
        std::process::id(),
        crate::proc_util::unix_ms()
    ));
    std::fs::write(&tmp, encode_utf16le_bom(xml))
        .map_err(|e| format!("写入临时任务 XML 失败：{e}"))?;

    let output = Command::new(schtasks_path())
        .args(["/Create", "/TN", task_name, "/XML"])
        .arg(&tmp)
        .arg("/F")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = std::fs::remove_file(&tmp);

    let out = output.map_err(|e| format!("调用 schtasks 失败：{e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = decode_schtasks_output(&out.stderr);
        let stdout = decode_schtasks_output(&out.stdout);
        let msg = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else if !stdout.trim().is_empty() {
            stdout.trim().to_string()
        } else {
            format!("退出码 {:?}", out.status.code())
        };
        Err(format!("创建计划任务失败：{msg}"))
    }
}

fn delete_task(task_name: &str) -> Result<(), String> {
    let out = Command::new(schtasks_path())
        .args(["/Delete", "/TN", task_name, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("调用 schtasks 失败：{e}"))?;
    if out.status.success() {
        return Ok(());
    }
    // 仅在确认任务不存在时视为已关闭成功；若查询本身失败则如实报错
    if matches!(query_task_xml_result(task_name), QueryXmlResult::NotFound) {
        return Ok(());
    }
    Err(format!("删除计划任务失败（退出码 {:?}）", out.status.code()))
}

/// 四态查询「开机自动提权启动」计划任务（区分已开启 / 未注册 / 配置不一致或已禁用 / 查询失败）。
pub fn elevated_autorun_status() -> TaskStatus {
    let exe = exe_path();
    if exe.is_empty() {
        return TaskStatus::QueryError("无法解析当前程序路径".to_string());
    }
    evaluate_task_xml(query_task_xml_result(ELEVATED_AUTORUN_TASK), &exe, true)
}

/// 是否已为当前 exe 注册「开机自动提权启动」计划任务。
pub fn elevated_autorun_enabled() -> bool {
    elevated_autorun_status().is_enabled()
}

/// 启用/取消「开机自动提权启动」（LogonTrigger + HighestAvailable + -minimized）。
/// 启用时自动移除重复的普通 HKCU Run 项，防止登录启动双实例。
pub fn set_elevated_autorun(enable: bool) -> Result<(), String> {
    if !sysinfo::is_elevated() {
        return Err("需要管理员权限才能配置开机自动提权计划任务，请先点击顶栏「提权运行」。".to_string());
    }
    if enable {
        let exe = exe_path();
        if exe.is_empty() {
            return Err("无法解析当前程序路径".to_string());
        }
        let xml = build_task_xml(
            &exe,
            Some("-minimized"),
            current_user_id().as_deref(),
            true,
            "MemTide elevated logon startup (minimized to tray, no UAC prompt)",
        );
        register_task_xml(ELEVATED_AUTORUN_TASK, &xml)?;
        // 清理普通自启与旧版计划任务，彻底杜绝新旧双版本同启
        let _ = set_autorun(false);
        let _ = delete_run_value(LEGACY_VALUE_NAME);
        let _ = delete_task(LEGACY_ELEVATED_AUTORUN_TASK);
        Ok(())
    } else {
        delete_task(ELEVATED_AUTORUN_TASK)
    }
}

/// 四态查询「双击跳过 UAC（SkipUAC）」计划任务（区分已开启 / 未注册 / 配置不一致或已禁用 / 查询失败）。
pub fn skipuac_status() -> TaskStatus {
    let exe = exe_path();
    if exe.is_empty() {
        return TaskStatus::QueryError("无法解析当前程序路径".to_string());
    }
    evaluate_task_xml(query_task_xml_result(SKIPUAC_TASK), &exe, false)
}

/// 是否已为当前 exe 注册「跳过 UAC 提示（SkipUAC）」计划任务。
pub fn skipuac_enabled() -> bool {
    skipuac_status().is_enabled()
}

/// 启用/取消「双击运行跳过 UAC 提示（SkipUAC）」计划任务。
pub fn set_skipuac(enable: bool) -> Result<(), String> {
    if !sysinfo::is_elevated() {
        return Err("需要管理员权限才能配置跳过 UAC 计划任务，请先点击顶栏「提权运行」。".to_string());
    }
    if enable {
        let exe = exe_path();
        if exe.is_empty() {
            return Err("无法解析当前程序路径".to_string());
        }
        let xml = build_task_xml(
            &exe,
            None,
            current_user_id().as_deref(),
            false,
            "MemTide SkipUAC on-demand elevated launcher",
        );
        register_task_xml(SKIPUAC_TASK, &xml)?;
        let _ = delete_task(LEGACY_SKIPUAC_TASK);
        Ok(())
    } else {
        delete_task(SKIPUAC_TASK)
    }
}

/// 通过已注册的 SkipUAC 计划任务无弹窗启动提权实例（仅在路径与 HighestAvailable 匹配时触发）。
pub fn run_skipuac() -> bool {
    if !skipuac_enabled() {
        return false;
    }
    Command::new(schtasks_path())
        .args(["/Run", "/TN", SKIPUAC_TASK])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|s| s.success())
}

// ── 3) 旧版系统集成检测与显式迁移（修复 P1-01：绝不静默遗留双版本自启） ────

fn legacy_task_entry(label: &'static str, task_name: &'static str) -> Option<LegacyEntry> {
    let xml = query_task_xml(task_name)?;
    let target = extract_xml_tag(&xml, "Command")
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "(未知目标路径)".to_string());
    Some(LegacyEntry {
        label,
        name: task_name,
        target,
    })
}

/// 只读检测系统中是否残留旧版 MemReduct 计划任务或 HKCU Run 项。
pub fn detect_legacy_startup() -> LegacyStartupReport {
    let elevated_autorun =
        legacy_task_entry("旧版开机自动提权任务", LEGACY_ELEVATED_AUTORUN_TASK);
    let skip_uac = legacy_task_entry("旧版 SkipUAC 提权任务", LEGACY_SKIPUAC_TASK);
    let hkcu_run = query_run_value(LEGACY_VALUE_NAME).map(|cmd| LegacyEntry {
        label: "旧版普通开机自启 (HKCU Run)",
        name: LEGACY_VALUE_NAME,
        target: first_arg(&cmd).to_string(),
    });
    LegacyStartupReport {
        elevated_autorun,
        skip_uac,
        hkcu_run,
    }
}

/// 仅在用户显式点击「移除旧项」时执行：删除全部残留的旧版任务与旧版 Run 项，并复查验证清空。
pub fn cleanup_legacy_startup() -> Result<LegacyStartupReport, String> {
    let before = detect_legacy_startup();
    if !before.has_any() {
        return Ok(before);
    }
    if before.needs_elevation() && !sysinfo::is_elevated() {
        return Err("删除旧版计划任务需要管理员权限，请先点击顶栏「提权运行」。".to_string());
    }
    if before.elevated_autorun.is_some() {
        delete_task(LEGACY_ELEVATED_AUTORUN_TASK)?;
    }
    if before.skip_uac.is_some() {
        delete_task(LEGACY_SKIPUAC_TASK)?;
    }
    if before.hkcu_run.is_some() && !delete_run_value(LEGACY_VALUE_NAME) {
        return Err("删除旧版 HKCU Run 自启项失败。".to_string());
    }
    let after = detect_legacy_startup();
    if after.has_any() {
        return Err(format!("复查仍存在 {} 项旧版启动项，请检查任务计划程序权限。", after.count()));
    }
    Ok(after)
}

/// 仅在用户显式点击「迁移至 MemTide」时执行：将旧版自启/SkipUAC 迁移为指向当前 `memtide.exe` 的新任务、
/// 删除旧任务，并重新查询任务计划程序与注册表验证系统仅保留一套有效启动配置。
pub fn migrate_legacy_startup() -> Result<(String, LegacyStartupReport), String> {
    let before = detect_legacy_startup();
    if !before.has_any() {
        return Ok(("未发现旧版启动项，无需迁移。".to_string(), before));
    }
    if before.needs_elevation() && !sysinfo::is_elevated() {
        return Err("迁移旧版计划任务需要管理员权限，请先点击顶栏「提权运行」。".to_string());
    }

    let mut migrated = Vec::new();
    if before.elevated_autorun.is_some() {
        set_elevated_autorun(true)?;
        migrated.push("开机自动提权");
    }
    if before.skip_uac.is_some() {
        set_skipuac(true)?;
        migrated.push("SkipUAC");
    }
    if before.hkcu_run.is_some() {
        if before.elevated_autorun.is_none() && !elevated_autorun_enabled() {
            if !set_autorun(true) {
                return Err("写入新版普通自启项失败。".to_string());
            }
            migrated.push("普通开机自启");
        } else {
            let _ = delete_run_value(LEGACY_VALUE_NAME);
        }
    }

    // 迁移后强制复查：确认旧项归零且新任务真实生效
    let after = detect_legacy_startup();
    if after.has_any() {
        return Err(format!(
            "迁移后复查仍检测到 {} 项旧版残留，请手动核查任务计划程序。",
            after.count()
        ));
    }
    if before.elevated_autorun.is_some() && !elevated_autorun_enabled() {
        return Err("已删除旧任务，但复查新版 \\MemTide_ElevatedAutorun 未生效。".to_string());
    }
    if before.skip_uac.is_some() && !skipuac_enabled() {
        return Err("已删除旧任务，但复查新版 \\MemTide_SkipUAC 未生效。".to_string());
    }
    let summary = if migrated.is_empty() {
        "已清理旧版启动项并验证系统仅保留 MemTide 配置。".to_string()
    } else {
        format!(
            "已迁移 {} 至 MemTide 并彻底移除旧版任务（复查通过）。",
            migrated.join(" + ")
        )
    };
    Ok((summary, after))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arg_parse() {
        assert_eq!(
            first_arg("\"C:\\Program Files\\a b\\memreduct-rs.exe\" -minimized"),
            "C:\\Program Files\\a b\\memreduct-rs.exe"
        );
        assert_eq!(first_arg("C:\\a.exe -minimized"), "C:\\a.exe");
        assert_eq!(first_arg(""), "");
    }

    #[test]
    fn task_xml_builds_and_matches_unicode_and_special_paths() {
        let exe = r"C:\Program Files\MemTide-中文目录\R&D\memtide.exe";
        let xml = build_task_xml(
            exe,
            Some("-minimized"),
            Some(r"PC\User"),
            true,
            "Elevated logon",
        );
        assert!(xml.contains("<LogonTrigger>"));
        assert!(xml.contains("<Delay>PT5S</Delay>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<Arguments>-minimized</Arguments>"));
        assert!(xml.contains("<Command>\"C:\\Program Files\\MemTide-中文目录\\R&amp;D\\memtide.exe\"</Command>"));
        assert!(task_xml_matches_exe(&xml, exe));
        assert!(!task_xml_matches_exe(&xml, r"C:\other\memtide.exe"));
        // 当前用户 SID 查询应返回标准 S-1-... 形式（抗计算机改名）
        assert!(
            current_user_sid().is_some_and(|s| s.starts_with("S-1-")),
            "current_user_sid must resolve valid Windows SID"
        );

        // UTF-16LE BOM 编解码往返
        let bytes = encode_utf16le_bom(&xml);
        assert_eq!(&bytes[..2], &[0xFF, 0xFE]);
        let decoded = decode_schtasks_output(&bytes);
        assert!(task_xml_matches_exe(&decoded, exe));

        // SkipUAC XML 不含 LogonTrigger 且支持并行启动
        let skip_xml = build_task_xml(exe, None, None, false, "SkipUAC");
        assert!(!skip_xml.contains("<LogonTrigger>"));
        assert!(skip_xml.contains("<MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>"));
        assert!(task_xml_matches_exe(&skip_xml, exe));

        // 模拟中文 Windows（CP936/GBK）下 `schtasks /Query /XML` 在 CREATE_NO_WINDOW 时的原始 OEM 字节流：
        // "内存工具" 的 GBK 编码为 C4 DA B4 E6 B9 A4 BE DF；确保非 ASCII 中文路径精确解码。
        let gbk_exe = r"C:\Tools\MemTide-内存工具\release\memtide.exe";
        let mut raw_gbk_xml = Vec::new();
        raw_gbk_xml.extend_from_slice(
            b"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
              <Task><Principals><Principal><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n\
              <Triggers><LogonTrigger/></Triggers>\r\n\
              <Actions><Exec><Command>C:\\Tools\\MemTide-",
        );
        raw_gbk_xml.extend_from_slice(&[0xC4, 0xDA, 0xB4, 0xE6, 0xB9, 0xA4, 0xBE, 0xDF]);
        raw_gbk_xml.extend_from_slice(
            b"\\release\\memtide.exe</Command></Exec></Actions></Task>",
        );
        let decoded_gbk = decode_schtasks_output(&raw_gbk_xml);
        // 仅在系统真实 OEM 代码页为 936（简体中文 Windows，即使本进程启用了 UTF-8 activeCodePage）时断言精确还原中文
        if system_default_codepage(LOCALE_IDEFAULTCODEPAGE) == Some(936) {
            assert!(
                task_xml_matches_exe(&decoded_gbk, gbk_exe),
                "GBK schtasks XML must decode Chinese path cleanly, got: {decoded_gbk}"
            );
            assert!(decoded_gbk.contains("<LogonTrigger/>"));
        }

        // UTF-8 BOM 与纯 UTF-8 亦完整兼容
        let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
        utf8_bom.extend_from_slice(xml.as_bytes());
        assert!(task_xml_matches_exe(&decode_schtasks_output(&utf8_bom), exe));
        assert!(task_xml_matches_exe(&decode_schtasks_output(xml.as_bytes()), exe));
    }

    /// 三轮审计 P2-01 回归 #8：
    /// 计划任务查询失败（如权限不足/RPC不可用/返回异常内容）必须返回 `TaskStatus::QueryError`，绝不坍缩为 `Disabled`。
    #[test]
    fn query_error_never_collapses_to_disabled() {
        let exe = r"C:\Apps\MemTide\memtide.exe";

        // 1) 非"未找到"错误（权限不足 / RPC 服务不可用 / 空错误信息）→ QueryError
        let err_denied = classify_schtasks_query_output(
            false,
            Some(1),
            b"",
            "ERROR: Access is denied.".as_bytes(),
        );
        assert!(matches!(
            evaluate_task_xml(err_denied, exe, true),
            TaskStatus::QueryError(_)
        ));

        let err_rpc = classify_schtasks_query_output(
            false,
            Some(1),
            b"",
            "错误: RPC 服务器不可用。".as_bytes(),
        );
        assert!(matches!(
            evaluate_task_xml(err_rpc, exe, false),
            TaskStatus::QueryError(_)
        ));

        let err_empty_ok = classify_schtasks_query_output(true, Some(0), b"not xml at all", b"");
        assert!(matches!(
            evaluate_task_xml(err_empty_ok, exe, true),
            TaskStatus::QueryError(_)
        ));

        // 2) 明确的"任务不存在"（英文与中文）→ Disabled
        let not_found_en = classify_schtasks_query_output(
            false,
            Some(1),
            b"",
            b"ERROR: The system cannot find the file specified.",
        );
        assert_eq!(evaluate_task_xml(not_found_en, exe, true), TaskStatus::Disabled);

        let not_found_zh = classify_schtasks_query_output(
            false,
            Some(1),
            b"",
            "错误: 系统找不到指定的文件。".as_bytes(),
        );
        assert_eq!(evaluate_task_xml(not_found_zh, exe, false), TaskStatus::Disabled);
    }

    /// 三轮审计 P2-01 回归 #9：
    /// 计划任务在 Task Scheduler XML 中被设为 `<Enabled>false</Enabled>`（任务整体或登录触发器被禁用）、
    /// 目标路径指向其他程序或权限不足 HighestAvailable 时，均绝不误报为 `Enabled`。
    #[test]
    fn disabled_task_and_mismatched_config_are_never_reported_as_enabled() {
        let exe = r"C:\Apps\MemTide\memtide.exe";
        let valid = build_task_xml(exe, Some("-minimized"), None, true, "Autorun");
        assert_eq!(
            evaluate_task_xml(QueryXmlResult::Found(valid.clone()), exe, true),
            TaskStatus::Enabled
        );

        // 1) Settings 中 <Enabled>false</Enabled>（用户在任务计划程序里禁用了整个任务）
        let settings_disabled = valid.replacen(
            "<AllowStartOnDemand>true</AllowStartOnDemand>\r\n    <Enabled>true</Enabled>",
            "<AllowStartOnDemand>true</AllowStartOnDemand>\r\n    <Enabled>false</Enabled>",
            1,
        );
        assert!(matches!(
            evaluate_task_xml(QueryXmlResult::Found(settings_disabled), exe, true),
            TaskStatus::Mismatch(ref msg) if msg.contains("禁用")
        ));

        // 2) LogonTrigger 内 <Enabled>false</Enabled>
        let trigger_disabled = valid.replacen(
            "<LogonTrigger>\r\n      <Enabled>true</Enabled>",
            "<LogonTrigger>\r\n      <Enabled>false</Enabled>",
            1,
        );
        assert!(matches!(
            evaluate_task_xml(QueryXmlResult::Found(trigger_disabled), exe, true),
            TaskStatus::Mismatch(ref msg) if msg.contains("禁用")
        ));

        // 3) 路径指向其他 exe
        assert!(matches!(
            evaluate_task_xml(QueryXmlResult::Found(valid.clone()), r"D:\Other\memtide.exe", true),
            TaskStatus::Mismatch(ref msg) if msg.contains("目标路径")
        ));

        // 4) RunLevel 不是 HighestAvailable
        let low_priv = valid.replace("HighestAvailable", "LeastPrivilege");
        assert!(matches!(
            evaluate_task_xml(QueryXmlResult::Found(low_priv), exe, true),
            TaskStatus::Mismatch(ref msg) if msg.contains("最高权限")
        ));
    }
}
