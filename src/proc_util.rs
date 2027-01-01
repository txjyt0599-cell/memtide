//! 共享基础工具与 Win32 进程查询薄层。
//!
//! 统一承载原本在 `inventory` / `energy` / `trim` / `policy` / `config` / `ui` 重复实现的：
//! - UTF-16 与时间戳/字节格式化、文件指纹（mtime + len）、大小写不敏感 `*`/`?` glob 匹配；
//! - `OwnedHandle` RAII 句柄、`ProcessIdToSessionId`、Toolhelp 进程枚举、只读进程查询；
//! - `K32GetProcessMemoryInfo`（EX2 优先 + EX 兜底）、`GetProcessTimes`（含 creation_time）、
//!   前台窗口与 UWP `ApplicationFrameHost` 解析、以及本机 TCP 监听端口反查 PID。

use std::ffi::c_void;
use std::mem::size_of;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
    PROCESS_MEMORY_COUNTERS_EX2,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, GetForegroundWindow, GetWindowThreadProcessId,
};

#[repr(C)]
struct IoCounters {
    read_ops: u64,
    write_ops: u64,
    other_ops: u64,
    read_bytes: u64,
    write_bytes: u64,
    other_bytes: u64,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn ProcessIdToSessionId(dwprocessid: u32, psessionid: *mut u32) -> i32;
    fn GetProcessIoCounters(hprocess: HANDLE, lpiocounters: *mut IoCounters) -> i32;
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetExtendedTcpTable(
        p_tcp_table: *mut c_void,
        pdw_size: *mut u32,
        b_order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
}

/// UWP 窗口宿主进程名（实际应用内容窗口属于另一个子进程）。
const UWP_FRAME_HOST: &str = "ApplicationFrameHost.exe";

/// 自动关闭的 Win32 内核句柄。
pub struct OwnedHandle(pub HANDLE);

impl OwnedHandle {
    pub fn new(h: HANDLE) -> Option<Self> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(OwnedHandle(h))
        }
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: 句柄由本结构独占且有效，只关闭一次。
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

// ---------------------------------------------------------------------------
// 字符串 / 时间 / 文件指纹 / Glob
// ---------------------------------------------------------------------------

/// Rust `str` → 以 NUL 结尾的 UTF-16。
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// UTF-16（含或不含结尾 NUL）→ Rust `String`。
pub fn from_wide(v: &[u16]) -> String {
    let end = v.iter().position(|&c| c == 0).unwrap_or(v.len());
    String::from_utf16_lossy(&v[..end])
}

/// 取路径最后一段作为文件名（同时兼容 `\` 与 `/`）。
pub fn file_name_of(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// 当前 Unix 秒时间戳。
pub fn unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 当前 Unix 毫秒时间戳。
pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 文件指纹：mtime 纳秒 + 文件长度混合哈希；文件不存在/不可读返回 None。
pub fn file_signature(path: &Path) -> Option<u64> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut h = mtime ^ meta.len().rotate_left(17);
    h ^= h >> 29;
    h = h.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    Some(h ^ (h >> 32))
}

/// 1024 进制字节格式化（如 `1.25 GB` / `512.00 MB` / `0 B`）。
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut i = 0usize;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{} {}", bytes, UNITS[0])
    } else {
        format!("{:.2} {}", v, UNITS[i])
    }
}

/// 大小写不敏感的简单通配匹配：`*` 任意串、`?` 任意单字符（双指针回溯，无指数退化）。
/// 对纯 ASCII 走零堆分配快速路径，含非 ASCII 时退回 `char` 比较。
pub fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        let p = pattern.as_bytes();
        let t = text.as_bytes();
        let (mut pi, mut ti) = (0usize, 0usize);
        let mut star: Option<usize> = None;
        let mut mark = 0usize;
        while ti < t.len() {
            if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
                pi += 1;
                ti += 1;
            } else if pi < p.len() && p[pi] == b'*' {
                star = Some(pi);
                pi += 1;
                mark = ti;
            } else if let Some(s) = star {
                pi = s + 1;
                mark += 1;
                ti = mark;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == b'*' {
            pi += 1;
        }
        return pi == p.len();
    }

    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

// ---------------------------------------------------------------------------
// Win32 进程查询封装
// ---------------------------------------------------------------------------

/// 最近一次 Win32 调用的错误码（GetLastError）；必须紧跟失败调用读取。
pub fn last_win32_error() -> u32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

/// 以指定权限打开进程句柄；失败返回 None。
pub fn open_process(pid: u32, access: u32) -> Option<OwnedHandle> {
    // SAFETY: OpenProcess 只打开句柄不修改目标进程；失败返回 NULL。
    let h = unsafe { OpenProcess(access, 0, pid) };
    OwnedHandle::new(h)
}

/// 以最小只读权限打开进程（Vista+ 下 `PROCESS_QUERY_LIMITED_INFORMATION` 已支持映像路径、
/// 命令行、CPU 时间和 `K32GetProcessMemoryInfo`，不再先尝试易被拒绝的 `PROCESS_VM_READ`）。
pub fn open_query_limited(pid: u32) -> Option<OwnedHandle> {
    open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)
}

/// 会话 ID；查询失败返回 None。
pub fn session_id_for_pid(pid: u32) -> Option<u32> {
    let mut sid: u32 = 0;
    // SAFETY: sid 是栈上有效 u32。
    let ok = unsafe { ProcessIdToSessionId(pid, &mut sid) };
    if ok != 0 { Some(sid) } else { None }
}

/// Toolhelp 快照枚举全系统进程 `(pid, ppid, exe_name)`。
pub fn list_process_entries() -> Vec<(u32, u32, String)> {
    let mut out = Vec::new();
    // SAFETY: TH32CS_SNAPPROCESS + pid=0 取全系统快照。
    let Some(snap) = OwnedHandle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return out;
    };
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    // SAFETY: snap 有效且 dwSize 已填。
    let mut ok = unsafe { Process32FirstW(snap.0, &mut entry) };
    while ok != 0 {
        let name = from_wide(&entry.szExeFile);
        out.push((entry.th32ProcessID, entry.th32ParentProcessID, name));
        // SAFETY: 同上。
        ok = unsafe { Process32NextW(snap.0, &mut entry) };
    }
    out
}

/// `QueryFullProcessImageNameW` 取完整 exe 路径；失败返回实际 Win32 错误码（0 表示调用成功但结果异常）。
pub fn query_image_path_ex(handle: HANDLE) -> Result<String, u32> {
    let mut buf = [0u16; 1024];
    let mut size = buf.len() as u32;
    // SAFETY: handle 有效；buf 为可写 1024×u16 缓冲区。
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) };
    if ok == 0 {
        return Err(last_win32_error());
    }
    if size as usize > buf.len() {
        return Err(0);
    }
    Ok(String::from_utf16_lossy(&buf[..size as usize]))
}

/// `QueryFullProcessImageNameW` 取完整 exe 路径；失败返回空串。
pub fn query_image_path(handle: HANDLE) -> String {
    query_image_path_ex(handle).unwrap_or_default()
}

/// 取进程文件名（不含路径）；失败保留实际 Win32 错误码，绝不把“读不到”当成空名字蒙混过关。
pub fn query_image_name_ex(handle: HANDLE) -> Result<String, u32> {
    let path = query_image_path_ex(handle)?;
    let name = file_name_of(&path).to_string();
    if name.is_empty() {
        Err(0)
    } else {
        Ok(name)
    }
}

/// 取进程文件名（不含路径）；失败返回空串。
pub fn query_image_name(handle: HANDLE) -> String {
    query_image_name_ex(handle).unwrap_or_default()
}

/// 进程内存计数（字节与累计缺页次数）。
#[derive(Debug, Clone, Copy)]
pub struct MemCounters {
    pub ws: u64,
    pub private_ws: u64,
    pub private_bytes: u64,
    pub page_faults: u32,
}

/// 读进程累计 I/O 传输字节（Read + Write + Other，含 GPU/ROCm/HIP 设备 IOCTL 传输量）。
pub fn query_io_transfer_bytes(handle: HANDLE) -> Option<u64> {
    // SAFETY: POD 全零合法。
    let mut io: IoCounters = unsafe { std::mem::zeroed() };
    // SAFETY: handle 有效且具备 PROCESS_QUERY_LIMITED_INFORMATION。
    let ok = unsafe { GetProcessIoCounters(handle, &mut io) };
    if ok == 0 {
        None
    } else {
        Some(
            io.read_bytes
                .saturating_add(io.write_bytes)
                .saturating_add(io.other_bytes),
        )
    }
}

/// 读内存计数：优先 EX2（含 `PrivateWorkingSetSize`）；老系统未填 EX2 时退回 EX 并用
/// `PrivateUsage` 作私有工作集保守上界。失败返回实际 Win32 错误码（优先最后一次失败调用的码）。
pub fn query_memory_counters_ex(handle: HANDLE) -> Result<MemCounters, u32> {
    // SAFETY: POD 全零合法。
    let mut ex2: PROCESS_MEMORY_COUNTERS_EX2 = unsafe { std::mem::zeroed() };
    ex2.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32;
    // SAFETY: handle 有效，缓冲区大小与 cb 一致。
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            handle,
            &mut ex2 as *mut PROCESS_MEMORY_COUNTERS_EX2 as *mut PROCESS_MEMORY_COUNTERS,
            ex2.cb,
        )
    };
    let mut ex2_err = 0u32;
    if ok != 0 {
        let ws = ex2.WorkingSetSize as u64;
        // ws == 0（例如刚修剪完）直接认为 EX2 有效，不再浪费一次 EX 兜底调用；
        // 老系统不识别 EX2 时 WorkingSetSize > 0 且 PrivateWorkingSetSize == 0 但 PrivateUsage > 0。
        let ex2_filled = ws == 0 || ex2.PrivateWorkingSetSize != 0 || ex2.PrivateUsage == 0;
        if ex2_filled {
            let private_ws = (ex2.PrivateWorkingSetSize as u64).min(ws);
            return Ok(MemCounters {
                ws,
                private_ws,
                private_bytes: ex2.PrivateUsage as u64,
                page_faults: ex2.PageFaultCount,
            });
        }
    } else {
        ex2_err = last_win32_error();
    }
    // EX 兜底
    let mut ex: PROCESS_MEMORY_COUNTERS_EX = unsafe { std::mem::zeroed() };
    ex.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
    // SAFETY: 同上。
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            handle,
            &mut ex as *mut PROCESS_MEMORY_COUNTERS_EX as *mut PROCESS_MEMORY_COUNTERS,
            ex.cb,
        )
    };
    if ok == 0 {
        let ex_err = last_win32_error();
        return Err(if ex_err != 0 { ex_err } else { ex2_err });
    }
    let ws = ex.WorkingSetSize as u64;
    let private_usage = ex.PrivateUsage as u64;
    Ok(MemCounters {
        ws,
        private_ws: private_usage.min(ws),
        private_bytes: private_usage,
        page_faults: ex.PageFaultCount,
    })
}

/// 读内存计数（失败返回 None）；需要保留 Win32 错误码的调用方用 `query_memory_counters_ex`。
pub fn query_memory_counters(handle: HANDLE) -> Option<MemCounters> {
    query_memory_counters_ex(handle).ok()
}

fn filetime_to_u64(ft: &FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
}

/// 进程时间信息（100ns 单位）：创建时间（用于防 PID 复用）+ 累计 CPU 时间（内核 + 用户）。
#[derive(Debug, Clone, Copy)]
pub struct ProcTimes {
    pub creation_100ns: u64,
    pub cpu_100ns: u64,
}

/// 查进程创建时间与累计 CPU 时间；失败保留实际 Win32 错误码。
pub fn query_process_times_ex(handle: HANDLE) -> Result<ProcTimes, u32> {
    let mut creation: FILETIME = unsafe { std::mem::zeroed() };
    let mut exit: FILETIME = unsafe { std::mem::zeroed() };
    let mut kernel: FILETIME = unsafe { std::mem::zeroed() };
    let mut user: FILETIME = unsafe { std::mem::zeroed() };
    // SAFETY: handle 有效，四个输出参数为栈上有效 POD。
    let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return Err(last_win32_error());
    }
    Ok(ProcTimes {
        creation_100ns: filetime_to_u64(&creation),
        cpu_100ns: filetime_to_u64(&kernel).saturating_add(filetime_to_u64(&user)),
    })
}

/// 查进程创建时间与累计 CPU 时间；失败返回 None。
pub fn query_process_times(handle: HANDLE) -> Option<ProcTimes> {
    query_process_times_ex(handle).ok()
}

/// 当前前台窗口所属 `(pid, exe_name_lower)`；若为 `ApplicationFrameHost.exe` 自动穿透到实际 UWP 子进程。
/// 仅需 `PROCESS_QUERY_LIMITED_INFORMATION`，即使前台为提权/反作弊窗口也能拿到 PID。
pub fn foreground_process() -> Option<(u32, String)> {
    // SAFETY: GetForegroundWindow 只读。
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.is_null() {
        return None;
    }
    let mut pid: u32 = 0;
    // SAFETY: 栈上 u32。
    let tid = unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    if tid == 0 || pid == 0 {
        return None;
    }
    let mut name = open_query_limited(pid)
        .map(|h| query_image_name(h.0).to_lowercase())
        .unwrap_or_default();

    if name.eq_ignore_ascii_case(UWP_FRAME_HOST)
        && let Some((child_pid, child_name)) = find_uwp_child(hwnd, pid)
    {
        pid = child_pid;
        name = child_name;
    }
    Some((pid, name))
}

fn find_uwp_child(frame_hwnd: HWND, frame_pid: u32) -> Option<(u32, String)> {
    struct Search {
        frame_pid: u32,
        found: Option<(u32, String)>,
    }
    unsafe extern "system" fn enum_cb(child: HWND, lparam: LPARAM) -> i32 {
        // SAFETY: lparam 指向调用方栈上 Search，生命周期覆盖 EnumChildWindows。
        let search = unsafe { &mut *(lparam as *mut Search) };
        let mut child_pid: u32 = 0;
        unsafe {
            GetWindowThreadProcessId(child, &mut child_pid);
        }
        if child_pid == 0 || child_pid == search.frame_pid {
            return 1;
        }
        if let Some(h) = open_query_limited(child_pid) {
            let name = query_image_name(h.0).to_lowercase();
            search.found = Some((child_pid, name));
            return 0;
        }
        1
    }
    let mut search = Search {
        frame_pid,
        found: None,
    };
    // SAFETY: 同步枚举，search 在调用期间有效。
    unsafe {
        EnumChildWindows(frame_hwnd, Some(enum_cb), &mut search as *mut Search as LPARAM);
    }
    search.found
}

/// 查询当前在 IPv4 TCP 上 LISTEN 于指定端口的进程 PID（用于识别 ComfyUI 等本地服务进程）。
/// 失败或无监听返回 None，不 panic。
pub fn listening_pid_for_tcp_port(port: u16) -> Option<u32> {
    if port == 0 {
        return None;
    }
    const AF_INET: u32 = 2;
    const TCP_TABLE_OWNER_PID_LISTENER: u32 = 3;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const NO_ERROR: u32 = 0;

    #[repr(C)]
    struct MibTcpRowOwnerPid {
        state: u32,
        local_addr: u32,
        local_port: u32,
        remote_addr: u32,
        remote_port: u32,
        owning_pid: u32,
    }

    let mut size: u32 = 0;
    // SAFETY: 首次探测所需缓冲区大小，p_tcp_table 可传 NULL。
    let rc = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if rc != ERROR_INSUFFICIENT_BUFFER || !(4..=16 * 1024 * 1024).contains(&size) {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    // SAFETY: buf 长度 >= size。
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if rc != NO_ERROR || (size as usize) < 4 {
        return None;
    }
    let len = (size as usize).min(buf.len());
    let num = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = size_of::<MibTcpRowOwnerPid>();
    for i in 0..num {
        let Some(off) = i
            .checked_mul(row_size)
            .and_then(|o| o.checked_add(4))
            .filter(|o| o.checked_add(row_size).is_some_and(|end| end <= len))
        else {
            break;
        };
        // SAFETY: off..off+row_size 落在 buf 范围内，read_unaligned 无对齐要求。
        let row = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off) as *const MibTcpRowOwnerPid) };
        let local_port = u16::from_be((row.local_port & 0xFFFF) as u16);
        if local_port == port && row.owning_pid != 0 {
            return Some(row.owning_pid);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_match_ascii_and_unicode() {
        assert!(glob_match("*.exe", "chrome.exe"));
        assert!(glob_match("*.EXE", "Chrome.exe"));
        assert!(!glob_match("*.exe", "chrome.exe.bak"));
        assert!(glob_match("foo?.exe", "foo1.exe"));
        assert!(!glob_match("foo?.exe", "foo12.exe"));
        assert!(glob_match("a*b*c", "aXXbYYc"));
        assert!(glob_match("", ""));
        assert!(!glob_match("", "a"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("测试*.exe", "测试程序.EXE"));
    }

    #[test]
    fn listening_pid_finds_own_listener() {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(listening_pid_for_tcp_port(port), Some(std::process::id()));
        drop(listener);
    }

    #[test]
    fn process_times_and_memory_work_on_self() {
        let me = std::process::id();
        let h = open_query_limited(me).expect("open self");
        let times = query_process_times(h.0).expect("times");
        assert!(times.creation_100ns > 0);
        let mem = query_memory_counters(h.0).expect("mem");
        assert!(mem.ws > 0);
        assert!(mem.private_ws <= mem.ws);
    }
}
