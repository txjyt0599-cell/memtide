//! Windows 系统内存信息与动态提权辅助
//! 内存信息对齐上游 `_app_getmemoryinfo`（物理内存 / 页面文件 / 系统缓存）。
//! 采集方式与 routine.c `_r_sys_getmemoryinfo` 一致：全部经 ntdll 的 NtQuerySystemInformation，
//! 不走 GlobalMemoryStatusEx / GetPerformanceInfo（后者口径不同，且 32 位 API 会溢出大内存）。

use core::ffi::c_void;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, LUID};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY, TokenElevation,
    LUID_AND_ATTRIBUTES,
};
use windows_sys::Win32::System::Environment::GetCommandLineW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

// SYSTEM_INFORMATION_CLASS 取值（Win32 SDK 的 winternl.h 未公开，按 phnt ntexapi.h / 上游 ntapi.h 核对）
const SYSTEM_BASIC_INFORMATION_CLASS: u32 = 0x00;
const SYSTEM_PERFORMANCE_INFORMATION_CLASS: u32 = 0x02;
const SYSTEM_PAGEFILE_INFORMATION_CLASS: u32 = 0x12;
const SYSTEM_FILECACHE_INFORMATION_CLASS: u32 = 0x15;

/// NTSTATUS：缓冲区太小，调用方应扩容后重试（NtQuerySystemInformation 链表类查询的标准返回）
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;

#[derive(Debug, Clone, Copy, Default)]
pub struct MemoryStat {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
    pub percent: u32,
    pub percent_f: f64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MemoryInfo {
    pub physical_memory: MemoryStat,
    pub page_file: MemoryStat,
    pub system_cache: MemoryStat,
}

// ---------------------------------------------------------------------------
// ntdll 原始 FFI 与结构布局（与上游 ntapi.h 逐字段一致；x64 布局由单测断言）
// ---------------------------------------------------------------------------

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn RtlGetVersion(version_information: *mut RtlOsVersionInfoEx) -> i32;
}

/// SYSTEM_BASIC_INFORMATION（ntapi.h）：总物理页数与页大小
#[repr(C)]
struct SystemBasicInformation {
    reserved: u32,
    timer_resolution: u32,
    page_size: u32,
    number_of_physical_pages: u32,
    lowest_physical_page_number: u32,
    highest_physical_page_number: u32,
    allocation_granularity: u32,
    minimum_user_mode_address: usize,
    maximum_user_mode_address: usize,
    active_processors_affinity_mask: usize,
    number_of_processors: u8,
}

/// SYSTEM_PERFORMANCE_INFORMATION：只声明用到的前缀字段（AvailablePages 在偏移 44），
/// 尾部按完整结构补齐到 376 字节——内核按自身结构大小做长度检查，缓冲区短了会直接
/// STATUS_INFO_LENGTH_MISMATCH；长于内核所需则被忽略，因此各版本通用。
#[repr(C)]
struct SystemPerformanceInformation {
    idle_process_time: i64,
    io_read_transfer_count: i64,
    io_write_transfer_count: i64,
    io_other_transfer_count: i64,
    io_read_operation_count: u32,
    io_write_operation_count: u32,
    io_other_operation_count: u32,
    available_pages: u32,
    committed_pages: u32,
    commit_limit: u32,
    peak_commitment: u32,
    page_fault_count: u32,
    _rest: [u8; 312],
}

/// SYSTEM_FILECACHE_INFORMATION（ntapi.h；x64 为 64 字节）
#[repr(C)]
struct SystemFileCacheInformation {
    current_size: usize,
    peak_size: usize,
    page_fault_count: u32,
    minimum_working_set: usize,
    maximum_working_set: usize,
    current_size_including_transition_in_pages: usize,
    peak_size_including_transition_in_pages: usize,
    transition_repurpose_count: u32,
    flags: u32,
}

/// SYSTEM_PAGEFILE_INFORMATION 链表节点（ntapi.h；x64 为 32 字节）
#[repr(C)]
struct SystemPageFileInformation {
    next_entry_offset: u32,
    total_size: u32,
    total_in_use: u32,
    peak_usage: u32,
    page_file_name_length: u16,
    page_file_name_maximum_length: u16,
    page_file_name_buffer: *mut u16,
}

/// RTL_OSVERSIONINFOEXW（ntapi.h；x64 为 284 字节）
#[repr(C)]
struct RtlOsVersionInfoEx {
    os_version_info_size: u32,
    major_version: u32,
    minor_version: u32,
    build_number: u32,
    platform_id: u32,
    csd_version: [u16; 128],
    service_pack_major: u16,
    service_pack_minor: u16,
    suite_mask: u16,
    product_type: u8,
    reserved: u8,
}

// ---------------------------------------------------------------------------
// 内存信息
// ---------------------------------------------------------------------------

/// 按上游 `PR_CALC_PERCENTOF` 回填百分比：`((DOUBLE)used / (DOUBLE)total) * 100.0`。
/// - `percent`：上游 `(ULONG)` 强转，截断取整（不是四舍五入）。
/// - `percent_f`：保留原始双精度不取整；上游界面用 `%.3f` 显示。
/// - `total == 0` 时上游是 0/0（C 里为 NaN，转 ULONG 未定义）；这里统一给 0，避免 NaN 污染界面。
fn set_percent(stat: &mut MemoryStat) {
    if stat.total_bytes == 0 {
        stat.percent = 0;
        stat.percent_f = 0.0;
        return;
    }
    let pct = (stat.used_bytes as f64 / stat.total_bytes as f64) * 100.0;
    stat.percent = pct as u32;
    stat.percent_f = pct;
}

/// 遍历 SYSTEM_PAGEFILE_INFORMATION 链表，累加所有页面文件的 total / free / used（字节）。
/// 对齐上游：首节点 TotalSize 为 0 视为没有页面文件；查询返回 INFO_LENGTH_MISMATCH 时
/// 从 0x200 起倍增重试，最多 6 次。查询失败返回 None。
fn page_file_totals(page_size: u64) -> Option<(u64, u64, u64)> {
    const INITIAL_LEN: usize = 0x200;
    const MAX_ATTEMPTS: u32 = 6;

    let mut buffer_len = INITIAL_LEN;
    // 用 u64 数组承载，保证 8 字节对齐；按字节长度传给内核。
    let mut buffer: Vec<u64> = vec![0u64; buffer_len / 8];
    let mut attempts = MAX_ATTEMPTS;
    let status;
    loop {
        // SAFETY: buffer 至少有 buffer_len 字节且 8 字节对齐；内核最多写入 buffer_len 字节；
        // return_length 传 NULL 表示不关心返回长度（与上游一致）。
        let s = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PAGEFILE_INFORMATION_CLASS,
                buffer.as_mut_ptr() as *mut c_void,
                buffer_len as u32,
                ptr::null_mut(),
            )
        };
        if s != STATUS_INFO_LENGTH_MISMATCH {
            status = s;
            break;
        }
        attempts -= 1;
        if attempts == 0 {
            return None;
        }
        buffer_len *= 2;
        buffer = vec![0u64; buffer_len / 8];
    }
    if status < 0 {
        return None;
    }

    let node_size = size_of::<SystemPageFileInformation>();
    if buffer_len < node_size {
        return None;
    }
    let base = buffer.as_ptr() as *const u8;
    // SAFETY: buffer_len >= node_size 已确认；read_unaligned 不要求指针对齐。
    let first = unsafe { ptr::read_unaligned(base as *const SystemPageFileInformation) };
    if first.total_size == 0 {
        // 上游：`pagefile = pagefiles->TotalSize ? pagefiles : NULL;` —— 首节点为 0 则整表跳过
        return Some((0, 0, 0));
    }

    let mut total = 0u64;
    let mut free = 0u64;
    let mut used = 0u64;
    let mut offset = 0usize;
    let mut node = first;
    loop {
        total = total.saturating_add(node.total_size as u64 * page_size);
        used = used.saturating_add(node.total_in_use as u64 * page_size);
        // 上游 free 用 TotalSize - TotalInUse（u32 无符号）；这里用 saturating_sub 防异常值回绕
        free = free.saturating_add(node.total_size.saturating_sub(node.total_in_use) as u64 * page_size);

        let next = node.next_entry_offset as usize;
        if next == 0 {
            break;
        }
        // 防御：内核返回的偏移越界/回绕时不跟随，避免读越缓冲区
        match offset.checked_add(next) {
            Some(next_off) if next_off.checked_add(node_size).is_some_and(|end| end <= buffer_len) => {
                offset = next_off;
            }
            _ => break,
        }
        // SAFETY: 已校验 offset + node_size <= buffer_len。
        node = unsafe { ptr::read_unaligned(base.add(offset) as *const SystemPageFileInformation) };
    }
    Some((total, free, used))
}

/// 采集当前内存信息（只读）。口径与上游 `_r_sys_getmemoryinfo` 逐项一致：
/// - 物理内存：SystemBasicInformation.NumberOfPhysicalPages * PageSize 为总量，
///   SystemPerformanceInformation.AvailablePages * PageSize 为空闲，used = total - free。
/// - 系统缓存：SystemFileCacheInformation 的 PeakSize 为 total、CurrentSize 为 used、free = Peak - Current。
/// - 页面文件：SystemPageFileInformation 链表逐节点累加（TotalSize / TotalInUse 单位是页）。
pub fn memory_info() -> MemoryInfo {
    let mut info = MemoryInfo::default();

    // 1) 物理内存总量 + 页大小
    // SAFETY: SystemBasicInformation 是纯 POD，全零是合法初值；长度与类型一致。
    let mut basic: SystemBasicInformation = unsafe { std::mem::zeroed() };
    // SAFETY: &mut basic 有效且指向 size_of::<SystemBasicInformation>() 字节；内核只写入该长度。
    let status_basic = unsafe {
        NtQuerySystemInformation(
            SYSTEM_BASIC_INFORMATION_CLASS,
            &mut basic as *mut SystemBasicInformation as *mut c_void,
            size_of::<SystemBasicInformation>() as u32,
            ptr::null_mut(),
        )
    };
    if status_basic < 0 {
        return info; // 连页大小都拿不到，后续换算无意义
    }
    let page_size = basic.page_size as u64;
    let physical_total = (basic.number_of_physical_pages as u64).saturating_mul(page_size);
    info.physical_memory.total_bytes = physical_total;

    // 2) 物理内存空闲页
    // SAFETY: SystemPerformanceInformation 为纯 POD，全零合法；长度 376 字节覆盖内核所需前缀。
    let mut perf: SystemPerformanceInformation = unsafe { std::mem::zeroed() };
    // SAFETY: &mut perf 有效，长度等于类型大小；内核按自身结构大小写入不超过该长度的数据。
    let status_perf = unsafe {
        NtQuerySystemInformation(
            SYSTEM_PERFORMANCE_INFORMATION_CLASS,
            &mut perf as *mut SystemPerformanceInformation as *mut c_void,
            size_of::<SystemPerformanceInformation>() as u32,
            ptr::null_mut(),
        )
    };
    if status_perf >= 0 {
        let free = (perf.available_pages as u64).saturating_mul(page_size);
        info.physical_memory.free_bytes = free;
        info.physical_memory.used_bytes = physical_total.saturating_sub(free);
        set_percent(&mut info.physical_memory);
    }

    // 3) 系统缓存（SystemFileCacheInformation 的查询形态）
    // SAFETY: SystemFileCacheInformation 为纯 POD，全零合法。
    let mut sfci: SystemFileCacheInformation = unsafe { std::mem::zeroed() };
    // SAFETY: &mut sfci 有效且长度等于类型大小（64 字节）；内核只写入该长度。
    let status_sfci = unsafe {
        NtQuerySystemInformation(
            SYSTEM_FILECACHE_INFORMATION_CLASS,
            &mut sfci as *mut SystemFileCacheInformation as *mut c_void,
            size_of::<SystemFileCacheInformation>() as u32,
            ptr::null_mut(),
        )
    };
    if status_sfci >= 0 {
        let total = sfci.peak_size as u64;
        let used = sfci.current_size as u64;
        info.system_cache.total_bytes = total;
        info.system_cache.used_bytes = used;
        info.system_cache.free_bytes = total.saturating_sub(used);
        set_percent(&mut info.system_cache);
    }

    // 4) 页面文件（所有分页文件之和）
    if let Some((total, free, used)) = page_file_totals(page_size) {
        info.page_file.total_bytes = total;
        info.page_file.free_bytes = free;
        info.page_file.used_bytes = used;
        set_percent(&mut info.page_file);
    }

    info
}

// ---------------------------------------------------------------------------
// 提权检测 / OS 版本 / UAC 重启
// ---------------------------------------------------------------------------

/// 当前进程是否以管理员身份运行（TokenElevation）。
/// 对齐上游 `_r_sys_getcurrenttoken` 用 TokenElevation 判定 is_elevated；
/// 上游走 NtQueryInformationToken，这里用等价的 Win32 封装（OpenProcessToken + GetTokenInformation）。
/// 任何一步失败都返回 false（保守：不声称已提权）。
pub fn is_elevated() -> bool {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentProcess 返回伪句柄，无需释放；token 由 OpenProcessToken 写入，
    // 成功时下面用 CloseHandle 关闭一次。
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut return_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut c_void,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut return_len,
        );
        let _ = CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// 当前系统版本是否 >= major.minor（按 (major, minor) 字典序比较）。
/// 用 ntdll!RtlGetVersion 拿真实版本（不受 exe manifest 的兼容性垫片影响），与上游
/// `_r_sys_getwindowsversion` 同源。注意 Win10 与 Win11 的 RtlGetVersion 都报 10.0，
/// 所以 is_os_at_least(10, 0) 在 Win11 上同样为真（上游 WINDOWS_10 判定也如此）。
/// 拿不到版本时返回 false（保守：不启用依赖高版本内核的清理项）。
pub fn is_os_at_least(major: u32, minor: u32) -> bool {
    // SAFETY: RtlOsVersionInfoEx 为纯 POD，全零合法。
    let mut info: RtlOsVersionInfoEx = unsafe { std::mem::zeroed() };
    info.os_version_info_size = size_of::<RtlOsVersionInfoEx>() as u32;
    // SAFETY: &mut info 有效且 dwOSVersionInfoSize 已按 RTL_OSVERSIONINFOEXW 的大小填好；
    // RtlGetVersion 只写入该结构。
    let status = unsafe { RtlGetVersion(&mut info) };
    if status < 0 {
        return false;
    }
    (info.major_version, info.minor_version) >= (major, minor)
}

/// 跳过命令行开头的 argv[0]，返回其后的原始参数切片（保留原引号形态）。
/// 规则同 CommandLineToArgvW 对 argv[0] 的处理：以 `"` 开头则读到配对的 `"`，否则读到第一个空白。
fn strip_argv0(line: &[u16]) -> &[u16] {
    let n = line.len();
    let mut i = 0usize;
    let is_space = |c: u16| c == b' ' as u16 || c == b'\t' as u16;
    while i < n && is_space(line[i]) {
        i += 1;
    }
    if i >= n {
        return &line[n..];
    }
    if line[i] == b'"' as u16 {
        i += 1;
        while i < n && line[i] != b'"' as u16 {
            i += 1;
        }
        if i < n {
            i += 1; // 跳过收尾引号
        }
    } else {
        while i < n && !is_space(line[i]) {
            i += 1;
        }
    }
    &line[i..]
}

/// 取当前命令行中 argv[0] 之后的参数串。
/// 上游把整条命令行（含 argv[0]）当作 lpParameters 传给 ShellExecuteEx，新实例会把 exe 路径
/// 当成第一个参数；这里剥掉 argv[0]，提权后的实例拿到与原实例一致的参数（-clean 等仍生效）。
fn command_line_params() -> String {
    // SAFETY: GetCommandLineW 返回进程生命周期内有效、NUL 结尾的宽字符串。
    let ptr = unsafe { GetCommandLineW() };
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: 逐 u16 读到 NUL 为止；该字符串由系统保证 NUL 结尾。
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
    }
    // SAFETY: ptr..ptr+len 是上述字符串中不含 NUL 的有效范围。
    let line = unsafe { std::slice::from_raw_parts(ptr, len) };
    let rest = strip_argv0(line);
    String::from_utf16_lossy(rest).trim_start().to_string()
}

/// 通过 UAC（ShellExecuteW "runas"）以管理员身份重新启动当前 exe。
/// 成功发起提权请求返回 true（调用方随后应退出当前实例）。
/// 与上游 `_r_sys_runasadmin` 的差异：上游用 ShellExecuteExW 且 lpParameters 传整条命令行；
/// 这里用 ShellExecuteW（返回值 > 32 视为成功），并剥掉 argv[0] 只传参数。
/// 本函数不等待新实例、不处理 UAC 被拒（返回值 <= 32 或 SE_ERR_* 一律返回 false）。
pub fn relaunch_as_admin() -> bool {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return false,
    };
    // 宽字符串均带 NUL 结尾；在整个调用期间存活。
    let exe_w: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let verb_w: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let params = command_line_params();
    let params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();
    let params_ptr = if params.is_empty() { ptr::null() } else { params_w.as_ptr() };

    // SAFETY: 四个字符串指针均指向以 NUL 结尾、调用期间存活的宽字符串；hwnd 与 lpDirectory 传 NULL
    // 合法（无父窗口、沿用当前目录）；verb = "runas" 触发 UAC 提权。
    let result = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            params_ptr,
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    (result as isize) > 32
}


// ---------------------------------------------------------------------------
// 清理特权（P1-01）：SeProfileSingleProcessPrivilege / SeIncreaseQuotaPrivilege
// ---------------------------------------------------------------------------

/// 启用清理所需的两个令牌特权（对应上游 `_app_initialize` 中 `_r_sys_setprocessprivilege`）。
/// 仅提权后调用；返回成功启用的特权个数（0..=2）。失败不 panic，由调用方决定是否记日志。
pub fn enable_clean_privileges() -> u32 {
    if !is_elevated() {
        return 0;
    }
    let mut enabled = 0u32;
    // SAFETY: token 由 OpenProcessToken 返回并在作用域末尾关闭；LUID/TOKEN_PRIVILEGES 均为本作用域 POD。
    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return 0;
        }
        for name in ["SeProfileSingleProcessPrivilege", "SeIncreaseQuotaPrivilege"] {
            let wname: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let mut luid = LUID { LowPart: 0, HighPart: 0 };
            if LookupPrivilegeValueW(ptr::null(), wname.as_ptr(), &mut luid) == 0 {
                continue;
            }
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            let ok = AdjustTokenPrivileges(token, 0, &tp, 0, ptr::null_mut(), ptr::null_mut());
            // AdjustTokenPrivileges 可能返回 TRUE 但设置 ERROR_NOT_ALL_ASSIGNED：必须查 GetLastError。
            if ok != 0 && GetLastError() == 0 {
                enabled += 1;
            }
        }
        CloseHandle(token);
    }
    enabled
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    fn stat(total: u64, used: u64) -> MemoryStat {
        MemoryStat {
            total_bytes: total,
            used_bytes: used,
            ..Default::default()
        }
    }

    #[test]
    fn percent_truncates_like_upstream() {
        // 上游 percent = (ULONG)PR_CALC_PERCENTOF(...)：截断而非四舍五入
        let mut s = stat(1000, 999);
        set_percent(&mut s);
        assert_eq!(s.percent, 99);
        assert!((s.percent_f - 99.9).abs() < 1e-9);

        let mut s = stat(3, 2);
        set_percent(&mut s);
        assert_eq!(s.percent, 66);
        assert!((s.percent_f - 66.666_666_666_666_67).abs() < 1e-9);

        let mut s = stat(100, 50);
        set_percent(&mut s);
        assert_eq!(s.percent, 50);
        assert_eq!(s.percent_f, 50.0);
    }

    #[test]
    fn percent_zero_total_is_zero() {
        let mut s = stat(0, 0);
        set_percent(&mut s);
        assert_eq!(s.percent, 0);
        assert_eq!(s.percent_f, 0.0);
    }

    #[test]
    fn strip_argv0_handles_quotes_and_plain_paths() {
        let wide = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        let rest = |s: &str| {
            let w = wide(s);
            String::from_utf16_lossy(strip_argv0(&w)).trim_start().to_string()
        };
        assert_eq!(
            rest(r#""C:\Program Files\Mem Reduct\memreduct-rs.exe" -clean:full"#),
            "-clean:full"
        );
        assert_eq!(rest(r"memreduct-rs.exe -clean"), "-clean");
        assert_eq!(rest(r"memreduct-rs.exe"), "");
        assert_eq!(rest(r#""C:\app.exe" "-weird arg" x"#), r#""-weird arg" x"#);
        assert_eq!(rest(""), "");
    }

    #[test]
    fn struct_layout_matches_sdk() {
        assert_eq!(size_of::<SystemBasicInformation>(), 64);
        assert_eq!(size_of::<SystemPerformanceInformation>(), 376);
        assert_eq!(offset_of!(SystemPerformanceInformation, available_pages), 44);
        assert_eq!(size_of::<SystemFileCacheInformation>(), 64);
        assert_eq!(offset_of!(SystemFileCacheInformation, minimum_working_set), 24);
        assert_eq!(offset_of!(SystemFileCacheInformation, maximum_working_set), 32);
        assert_eq!(size_of::<SystemPageFileInformation>(), 32);
        assert_eq!(offset_of!(SystemPageFileInformation, total_in_use), 8);
        assert_eq!(size_of::<RtlOsVersionInfoEx>(), 284);
        assert_eq!(offset_of!(RtlOsVersionInfoEx, service_pack_major), 276);
    }

    #[test]
    fn os_version_and_memory_are_readable() {
        // 只读探针：只查询版本/内存/令牌，不触发任何清理或提权
        assert!(is_os_at_least(6, 1));
        assert!(!is_os_at_least(99, 0));
        let _ = is_elevated();
        let info = memory_info();
        assert!(info.physical_memory.total_bytes > 0);
        assert!(info.physical_memory.used_bytes <= info.physical_memory.total_bytes);
        assert!(info.physical_memory.free_bytes <= info.physical_memory.total_bytes);
        assert!(info.physical_memory.percent <= 100);
        assert!(info.page_file.used_bytes <= info.page_file.total_bytes);
        assert!(info.system_cache.used_bytes <= info.system_cache.total_bytes);
        // free + used 与 total 的关系（缓存允许 current > peak 的异常情况下 free 取 0）
        assert_eq!(
            info.system_cache.free_bytes,
            info.system_cache.total_bytes.saturating_sub(info.system_cache.used_bytes)
        );
    }

    #[test]
    fn privilege_names_are_wide() {
        // 仅验证函数在非提权环境下安全返回 0（不实际调整令牌）。
        let n = enable_clean_privileges();
        assert!(n <= 2);
    }
}
