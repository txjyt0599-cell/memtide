//! 清理引擎
//! 对齐上游 main.c `_app_memoryclean` / `_app_flushvolumecache` 的清理步骤。
//! 本模块不做权限判断、不弹窗、不读配置；这些由调用方（main / ui）负责。
//! 内核步骤的跨会话协调（命名互斥体 + 持久共享冷却记录）也只在本模块内：仅内核步骤被协调，
//! 各会话 UI、逐进程安全修剪与协作释放完全由调用方各自执行，不受闸门影响。

use core::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

// kernel32 的闸门同步原语（与下方 ntdll 原始 FFI 同风格：只声明本模块实际调用到的入口）。
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateMutexW(
        lp_mutex_attributes: *const c_void,
        b_initial_owner: i32,
        lp_name: *const u16,
    ) -> *mut c_void;
    fn ReleaseMutex(h_mutex: *mut c_void) -> i32;
    fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn GetTickCount64() -> u64;
    fn GetLastError() -> u32;
}

pub const REDUCT_WORKINGSET: u32 = 0x01;
pub const REDUCT_SYSTEMFILECACHE: u32 = 0x02;
pub const REDUCT_STANDBYPRIORITY0LIST: u32 = 0x04;
pub const REDUCT_STANDBYLIST: u32 = 0x08;
pub const REDUCT_MODIFIEDLIST: u32 = 0x10;
pub const REDUCT_COMBINEMEMORYLISTS: u32 = 0x20;
pub const REDUCT_REGISTRYCACHE: u32 = 0x40;
pub const REDUCT_MODIFIEDFILECACHE: u32 = 0x80;

pub const REDUCT_MASK_ALL: u32 = REDUCT_WORKINGSET
    | REDUCT_SYSTEMFILECACHE
    | REDUCT_STANDBYPRIORITY0LIST
    | REDUCT_STANDBYLIST
    | REDUCT_MODIFIEDLIST
    | REDUCT_COMBINEMEMORYLISTS
    | REDUCT_REGISTRYCACHE
    | REDUCT_MODIFIEDFILECACHE;

pub const REDUCT_MASK_DEFAULT: u32 = REDUCT_WORKINGSET
    | REDUCT_SYSTEMFILECACHE
    | REDUCT_STANDBYPRIORITY0LIST
    | REDUCT_REGISTRYCACHE
    | REDUCT_COMBINEMEMORYLISTS
    | REDUCT_MODIFIEDFILECACHE;

pub const REDUCT_MASK_FREEZES: u32 = REDUCT_STANDBYLIST | REDUCT_MODIFIEDLIST;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Region {
    WorkingSet,
    SystemFileCache,
    StandbyPriority0List,
    StandbyList,
    ModifiedList,
    CombineMemoryLists,
    RegistryCache,
    ModifiedFileCache,
}

impl Region {
    #[cfg(test)]
    pub const ALL: [Region; 8] = [
        Region::WorkingSet,
        Region::SystemFileCache,
        Region::StandbyPriority0List,
        Region::StandbyList,
        Region::ModifiedList,
        Region::CombineMemoryLists,
        Region::RegistryCache,
        Region::ModifiedFileCache,
    ];

    pub fn mask(self) -> u32 {
        match self {
            Region::WorkingSet => REDUCT_WORKINGSET,
            Region::SystemFileCache => REDUCT_SYSTEMFILECACHE,
            Region::StandbyPriority0List => REDUCT_STANDBYPRIORITY0LIST,
            Region::StandbyList => REDUCT_STANDBYLIST,
            Region::ModifiedList => REDUCT_MODIFIEDLIST,
            Region::CombineMemoryLists => REDUCT_COMBINEMEMORYLISTS,
            Region::RegistryCache => REDUCT_REGISTRYCACHE,
            Region::ModifiedFileCache => REDUCT_MODIFIEDFILECACHE,
        }
    }
}

/// 单个清理步骤的结果（status 为 NTSTATUS，0 = STATUS_SUCCESS；非 NT 调用步骤约定 0）
#[derive(Debug, Clone, Copy)]
pub struct StepResult {
    pub region: Region,
    pub status: i32,
    pub ok: bool,
}

/// 内核清理发起方：显式手动只受非阻塞互斥约束；无人值守自动任务另受跨会话去重冷却窗约束。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanOrigin {
    /// 本地手动 / 热键 / 托盘 / 预览执行 / CLI / API 非 auto 请求。
    Manual,
    /// 无人值守自动任务 / API `mode=auto`。
    Auto,
}

/// 内核清理闸门未放行的原因：本次**未执行**内核步骤（不是成功，也不是失败）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelSkipReason {
    /// 另一会话/实例正在执行内核清理（互斥体被占用）。
    Busy,
    /// 无法打开跨会话互斥体（ERROR_ACCESS_DENIED：权限或完整性级别不足）。
    AccessDenied,
    /// 创建/等待跨会话互斥体时发生其他系统错误。
    Unavailable,
    /// 仅 Auto：跨会话共享去重状态不可读/不可写（含授权不足、IO 错误、内容损坏）。
    StateUnavailable,
    /// 仅 Auto：距最近一次实际内核成功结束不足去重冷却窗（`AUTO_KERNEL_DEDUP_WINDOW_MS`）。
    RecentlyCleaned,
}

impl KernelSkipReason {
    /// 稳定机器码：日志 / API JSON / CleanOutcome 用。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::AccessDenied => "access_denied",
            Self::Unavailable => "gate_unavailable",
            Self::StateUnavailable => "state_unavailable",
            Self::RecentlyCleaned => "recently_cleaned",
        }
    }

    /// 面向用户的中文说明。
    pub fn display_zh(self) -> &'static str {
        match self {
            Self::Busy => "另一个 MemTide 会话正在清理内核",
            Self::AccessDenied => "无法访问跨会话内核清理互斥体（权限或完整性级别不足）",
            Self::Unavailable => "无法建立跨会话内核清理互斥体（系统错误）",
            Self::StateUnavailable => "跨会话共享去重状态不可用（无法读取或写入）",
            Self::RecentlyCleaned => "另一个 MemTide 会话刚刚已清理内核",
        }
    }

    /// 是否由其他会话的活动造成（对端正在清理 / 对端刚清过）。
    pub fn is_peer_activity(self) -> bool {
        matches!(self, Self::Busy | Self::RecentlyCleaned)
    }
}

#[derive(Debug, Clone, Default)]
pub struct CleanReport {
    /// 本次实际尝试过的内核清理步骤；闸门跳过时为空，真实失败以 `ok=false` 留在其中。
    pub steps: Vec<StepResult>,
    /// 闸门未放行时本该尝试的内核区域数（与 kernel_ok / kernel_failures 同为步骤数口径）；
    /// 未跳过（含掩码为 0）时为 0。跳过的区域不写入 `steps`，避免被误计为成功或真实失败。
    pub skipped_regions: u32,
    /// 闸门跳过原因；`Some` 时 `steps` 必为空且 `skipped_regions > 0`。
    pub skip_reason: Option<KernelSkipReason>,
    /// 仅 `skip_reason == Some(RecentlyCleaned)`：最近一次实际内核成功结束距今的毫秒数。
    pub last_clean_age_ms: Option<u64>,
    /// 取得互斥体时遇到 `WAIT_ABANDONED`（上一持有者异常退出），系统已把所有权交给本次调用并继续执行。
    pub recovered_abandoned: bool,
    /// 跨会话共享去重状态在本次调用中是否可用（Auto 由预检决定，不可用即跳过；Manual 仅作尽力而为的记录）。
    pub state_available: bool,
    /// 本次确有步骤成功，且已把成功结束时刻写入共享状态。
    pub state_recorded: bool,
}

impl CleanReport {
    /// 本次内核阶段是否被跨会话闸门整体跳过（未调用任何内核清理接口）。
    pub fn was_skipped(&self) -> bool {
        self.skip_reason.is_some()
    }

    /// 跳过原因的稳定机器码；未跳过为 `None`。
    pub fn skip_reason_code(&self) -> Option<&'static str> {
        self.skip_reason.map(KernelSkipReason::as_str)
    }

    /// 实际执行了成功步骤、但结束时刻未能写入共享状态（已执行的事实不因此改变，调用方可记录告警）。
    pub fn state_write_failed(&self) -> bool {
        self.skip_reason.is_none() && !self.state_recorded && self.steps.iter().any(|s| s.ok)
    }

    /// 按步骤归类计数（CLI / 统计 / UI 共用口径）：`ok` 只计实际成功；`failed` 只计真实失败；
    /// `unsupported` 只计版本门控未执行（STATUS_NOT_SUPPORTED）。闸门跳过时 steps 为空，三者皆 0，
    /// 未执行区域见 `skipped_regions`/`skip_reason`，绝不混入成功或失败。
    pub fn tally(&self) -> KernelStepTally {
        let mut t = KernelStepTally::default();
        for step in &self.steps {
            if step.ok {
                t.ok += 1;
            } else if step.is_not_supported() {
                t.unsupported += 1;
            } else {
                t.failed += 1;
            }
        }
        t
    }
}

/// 内核步骤归类计数（互不相交；无任何实际成功 ⇔ `ok == 0`）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelStepTally {
    pub ok: u32,
    pub failed: u32,
    pub unsupported: u32,
}

impl StepResult {
    /// 因系统版本门控未发起系统调用（`STATUS_NOT_SUPPORTED`）：既非成功也非真实失败。
    pub fn is_not_supported(&self) -> bool {
        !self.ok && self.status == STATUS_NOT_SUPPORTED
    }
}

/// 自动清理时按 `IsAllowStandbyListCleanup` 决定是否保留冻结位（上游兼容单测辅助）
#[cfg(test)]
pub fn mask_for_auto(mask: u32, allow_standby_list: bool) -> u32 {
    if allow_standby_list {
        mask
    } else {
        mask & !REDUCT_MASK_FREEZES
    }
}

// ---------------------------------------------------------------------------
// NT 常量（Win32 SDK 未公开；取值已按 phnt ntexapi.h / 上游 ntapi.h / Geoff Chappell 核对）
// ---------------------------------------------------------------------------

/// SYSTEM_INFORMATION_CLASS::SystemMemoryListInformation
const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 0x50;
/// SYSTEM_INFORMATION_CLASS::SystemFileCacheInformationEx
const SYSTEM_FILECACHE_INFORMATION_EX: u32 = 0x51;
/// SYSTEM_INFORMATION_CLASS::SystemCombinePhysicalMemoryInformation
const SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION: u32 = 0x82;
/// SYSTEM_INFORMATION_CLASS::SystemRegistryReconciliationInformation
const SYSTEM_REGISTRY_RECONCILIATION_INFORMATION: u32 = 0x9B;

/// SYSTEM_MEMORY_LIST_COMMAND（写 SystemMemoryListInformation 时缓冲区就是一个 4 字节命令值）
const MEMORY_EMPTY_WORKING_SETS: u32 = 2;
const MEMORY_FLUSH_MODIFIED_LIST: u32 = 3;
const MEMORY_PURGE_STANDBY_LIST: u32 = 4;
const MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST: u32 = 5;

const STATUS_SUCCESS: i32 = 0;
/// STATUS_NOT_SUPPORTED：本步骤被官方版本门控拦下（未发起系统调用）；既非成功也非真实失败。
pub const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BBu32 as i32;
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;

/// IOCTL_MOUNTMGR_QUERY_POINTS = CTL_CODE('m', 2, METHOD_BUFFERED, FILE_ANY_ACCESS)
const IOCTL_MOUNTMGR_QUERY_POINTS: u32 = 0x006D_0008;

// NtCreateFile 参数
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const FILE_READ_ATTRIBUTES: u32 = 0x0080;
const FILE_WRITE_DATA: u32 = 0x0002;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_SHARE_READ: u32 = 0x1;
const FILE_SHARE_WRITE: u32 = 0x2;
const FILE_OPEN: u32 = 0x1;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;

// ---------------------------------------------------------------------------
// ntdll 原始 FFI 与结构布局（字段顺序/大小与上游 ntapi.h 一致，x64 布局由单测断言）
// ---------------------------------------------------------------------------

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSetSystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
    ) -> i32;
    fn NtCreateFile(
        file_handle: *mut *mut c_void,
        desired_access: u32,
        object_attributes: *mut ObjectAttributes,
        io_status_block: *mut IoStatusBlock,
        allocation_size: *mut i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *mut c_void,
        ea_length: u32,
    ) -> i32;
    fn NtDeviceIoControlFile(
        file_handle: *mut c_void,
        event: *mut c_void,
        apc_routine: *mut c_void,
        apc_context: *mut c_void,
        io_status_block: *mut IoStatusBlock,
        io_control_code: u32,
        input_buffer: *mut c_void,
        input_buffer_length: u32,
        output_buffer: *mut c_void,
        output_buffer_length: u32,
    ) -> i32;
    fn NtFlushBuffersFile(file_handle: *mut c_void, io_status_block: *mut IoStatusBlock) -> i32;
    fn NtClose(handle: *mut c_void) -> i32;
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

/// MEMORY_COMBINE_INFORMATION_EX（ntapi.h；x64 为 24 字节）
#[repr(C)]
struct MemoryCombineInformationEx {
    handle: *mut c_void,
    pages_combined: usize,
    flags: u32,
}

/// UNICODE_STRING（x64 为 16 字节）；长度单位是字节，不含 NUL
#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

/// OBJECT_ATTRIBUTES（x64 为 48 字节）
#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: *mut c_void,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

/// IO_STATUS_BLOCK（x64 为 16 字节；联合体首字段按指针宽度取 isize）
#[repr(C)]
struct IoStatusBlock {
    status_or_pointer: isize,
    information: usize,
}

/// MOUNTMGR_MOUNT_POINT（mountmgr.h；x64 自然对齐为 24 字节）
#[repr(C)]
struct MountMgrMountPoint {
    symbolic_link_name_offset: u32,
    symbolic_link_name_length: u16,
    unique_id_offset: u32,
    unique_id_length: u16,
    device_name_offset: u32,
    device_name_length: u16,
}

fn nt_success(status: i32) -> bool {
    status >= 0
}

// ---------------------------------------------------------------------------
// 单步实现
// ---------------------------------------------------------------------------

/// SystemMemoryListInformation + SYSTEM_MEMORY_LIST_COMMAND（WorkingSet / ModifiedList / Standby* 共用）
fn nt_memory_list_command(command: u32) -> (i32, bool) {
    let mut cmd = command;
    // SAFETY: 写形态的 SystemMemoryListInformation 要求缓冲区指向一个 4 字节 SYSTEM_MEMORY_LIST_COMMAND；
    // &mut cmd 有效、对齐，长度 = size_of::<u32>()；内核只读取该值。
    let status = unsafe {
        NtSetSystemInformation(
            SYSTEM_MEMORY_LIST_INFORMATION,
            &mut cmd as *mut u32 as *mut c_void,
            size_of::<u32>() as u32,
        )
    };
    (status, nt_success(status))
}

/// SystemFileCacheInformationEx：Minimum/MaximumWorkingSet = SIZE_T MAX（其余字段保持 0）
fn set_system_file_cache() -> (i32, bool) {
    // SAFETY: SYSTEM_FILECACHE_INFORMATION 是纯 POD，全零是合法初值（上游同样零初始化）。
    let mut sfci: SystemFileCacheInformation = unsafe { std::mem::zeroed() };
    sfci.minimum_working_set = usize::MAX;
    sfci.maximum_working_set = usize::MAX;
    // SAFETY: &mut sfci 有效、对齐，长度等于 SYSTEM_FILECACHE_INFORMATION 大小（64 字节）；
    // 内核只读取该结构（上游传 sizeof(SYSTEM_FILECACHE_INFORMATION)）。
    let status = unsafe {
        NtSetSystemInformation(
            SYSTEM_FILECACHE_INFORMATION_EX,
            &mut sfci as *mut SystemFileCacheInformation as *mut c_void,
            size_of::<SystemFileCacheInformation>() as u32,
        )
    };
    (status, nt_success(status))
}

/// SystemRegistryReconciliationInformation：写形态忽略缓冲区（上游传 NULL, 0）。
/// 需要 Win8.1+（上游 `_r_sys_isosversiongreaterorequal(WINDOWS_8_1)` 门控）。
fn flush_registry_cache() -> (i32, bool) {
    // SAFETY: 该类号写形态的缓冲区被内核忽略，NULL + 长度 0 合法（上游原样如此）；调用方已做版本门控。
    let status = unsafe {
        NtSetSystemInformation(SYSTEM_REGISTRY_RECONCILIATION_INFORMATION, ptr::null_mut(), 0)
    };
    (status, nt_success(status))
}

/// SystemCombinePhysicalMemoryInformation + 零初始化的 MEMORY_COMBINE_INFORMATION_EX。
/// 需要 Win10+（上游 `_r_sys_isosversiongreaterorequal(WINDOWS_10)` 门控）。
fn combine_memory_lists() -> (i32, bool) {
    // SAFETY: MEMORY_COMBINE_INFORMATION_EX 是纯 POD，全零是合法初值（上游同样零初始化后传入）。
    let mut info: MemoryCombineInformationEx = unsafe { std::mem::zeroed() };
    // SAFETY: &mut info 有效、对齐，长度等于 MEMORY_COMBINE_INFORMATION_EX 大小（24 字节）；
    // 内核按该结构读取（上游传 sizeof(MEMORY_COMBINE_INFORMATION_EX)）。
    let status = unsafe {
        NtSetSystemInformation(
            SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION,
            &mut info as *mut MemoryCombineInformationEx as *mut c_void,
            size_of::<MemoryCombineInformationEx>() as u32,
        )
    };
    (status, nt_success(status))
}

/// 按上游 `_app_flushvolumecache` 走 MountMgr 原生路径：
/// NtCreateFile(`\Device\MountPointManager`) → IOCTL_MOUNTMGR_QUERY_POINTS 枚举挂载点 →
/// 对每个 `\??\Volume{...}` 符号链接 NtCreateFile(FILE_WRITE_DATA) → NtFlushBuffersFile → NtClose。
/// 返回 (NTSTATUS, 是否全部成功)：枚举失败返回枚举状态；逐个卷刷新时记录首个失败状态，
/// 其余卷仍继续处理（与上游循环语义一致，上游的返回值被调用方忽略，这里汇总后写入报告）。
fn flush_volume_cache() -> (i32, bool) {
    let device_name: Vec<u16> = "\\Device\\MountPointManager".encode_utf16().collect();
    let device = match nt_open_object(&device_name, FILE_READ_ATTRIBUTES | SYNCHRONIZE) {
        Ok(h) => h,
        Err(status) => return (status, false),
    };
    let (status, ok) = match query_mount_points(device) {
        Ok(points) => flush_each_volume(&points),
        Err(status) => (status, false),
    };
    // SAFETY: device 是 nt_open_object 成功返回的句柄，此处只关闭一次。
    unsafe {
        let _ = NtClose(device);
    }
    (status, ok)
}

/// 用 NtCreateFile 打开一个 NT 对象路径（链接名/设备名），返回句柄或 NTSTATUS。
fn nt_open_object(name: &[u16], desired_access: u32) -> Result<*mut c_void, i32> {
    let byte_len = name.len() * 2;
    if byte_len == 0 || byte_len > u16::MAX as usize {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // 上游把 MaximumLength 设为 Length + sizeof(UNICODE_NULL)；这里缓冲区并不保证以 NUL 结尾
    // （卷名指向挂载点缓冲内部），所以 MaximumLength 只声明实际长度，内核按 Length 读取。
    let unicode_name = UnicodeString {
        length: byte_len as u16,
        maximum_length: byte_len as u16,
        buffer: name.as_ptr(),
    };
    let mut attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: ptr::null_mut(),
        object_name: &unicode_name,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: ptr::null_mut(),
        security_quality_of_service: ptr::null_mut(),
    };
    let mut handle: *mut c_void = ptr::null_mut();
    let mut iosb = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    // SAFETY: 对象名、OBJECT_ATTRIBUTES、IO_STATUS_BLOCK、句柄输出指针都在调用期间有效；
    // EA 缓冲区传 NULL/0；打开选项与共享模式照搬上游（同步非 alert I/O、非目录）。
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            desired_access,
            &mut attributes,
            &mut iosb,
            ptr::null_mut(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            ptr::null_mut(),
            0,
        )
    };
    if nt_success(status) {
        Ok(handle)
    } else {
        Err(status)
    }
}

/// 通过 IOCTL_MOUNTMGR_QUERY_POINTS 取全部挂载点（输出是可变长 MOUNTMGR_MOUNT_POINTS）。
/// 返回以 u16 为单位的输出缓冲区；STATUS_BUFFER_OVERFLOW 时按 `iosb.Information` 给出的
/// 所需字节数扩容重试（上限 16 MiB、最多 16 次，防异常长度导致无限循环）。
fn query_mount_points(device: *mut c_void) -> Result<Vec<u16>, i32> {
    const INITIAL_BYTES: usize = 0x800;
    const MAX_BYTES: usize = 0x0100_0000;
    const MAX_ATTEMPTS: u32 = 16;

    // 输入：全零的 MOUNTMGR_MOUNT_POINT（三元组长度全 0）→ 查询全部挂载点。
    let mut input = MountMgrMountPoint {
        symbolic_link_name_offset: 0,
        symbolic_link_name_length: 0,
        unique_id_offset: 0,
        unique_id_length: 0,
        device_name_offset: 0,
        device_name_length: 0,
    };
    let mut output_len = INITIAL_BYTES;
    let mut output: Vec<u16> = vec![0u16; output_len / 2];
    let mut iosb = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    let mut attempts = MAX_ATTEMPTS;
    loop {
        // SAFETY: 输入缓冲区长度等于 MountMgrMountPoint 大小；输出缓冲区至少 output_len 字节且 2 字节对齐；
        // iosb 有效。NtDeviceIoControlFile 同步完成（不加 FILE_SYNCHRONOUS_IO_NONALERT 时用 NULL 事件也可同步返回）。
        let status = unsafe {
            NtDeviceIoControlFile(
                device,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut iosb,
                IOCTL_MOUNTMGR_QUERY_POINTS,
                &mut input as *mut MountMgrMountPoint as *mut c_void,
                size_of::<MountMgrMountPoint>() as u32,
                output.as_mut_ptr() as *mut c_void,
                output_len as u32,
            )
        };
        if nt_success(status) {
            return Ok(output);
        }
        if status == STATUS_BUFFER_OVERFLOW || status == STATUS_BUFFER_TOO_SMALL {
            let needed = iosb.information;
            if needed == 0 || needed > MAX_BYTES || needed <= output_len {
                return Err(status);
            }
            attempts -= 1;
            if attempts == 0 {
                return Err(status);
            }
            output_len = (needed + 7) & !7; // 向上取整到 8 字节（u16 数组整元素）
            output = vec![0u16; output_len / 2];
            continue;
        }
        return Err(status);
    }
}

/// 对只读/未就绪/锁定/瞬态卸载（如 BitLocker 锁定卷、空光驱、热拔出或独占占用卷）的卷错误视为非致命跳过，
/// 不因单个不可写或瞬态卷把整步判失败；其余错误仍保留在 `hard_failure`。
fn is_skippable_volume_error(status: i32) -> bool {
    const STATUS_NO_SUCH_DEVICE: i32 = 0xC000_000Eu32 as i32;
    const STATUS_INVALID_DEVICE_REQUEST: i32 = 0xC000_0010u32 as i32;
    const STATUS_NO_MEDIA_IN_DEVICE: i32 = 0xC000_0013u32 as i32;
    const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
    const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
    const STATUS_SHARING_VIOLATION: i32 = 0xC000_0043u32 as i32;
    const STATUS_MEDIA_WRITE_PROTECTED: i32 = 0xC000_00A2u32 as i32;
    const STATUS_DEVICE_NOT_READY: i32 = 0xC000_00A3u32 as i32;
    const STATUS_UNRECOGNIZED_VOLUME: i32 = 0xC000_014Fu32 as i32;
    const STATUS_VOLUME_DISMOUNTED: i32 = 0xC000_026Eu32 as i32;
    const STATUS_DEVICE_REMOVED: i32 = 0xC000_02B6u32 as i32;
    const STATUS_FVE_LOCKED_VOLUME: i32 = 0xC021_0000u32 as i32;
    matches!(
        status,
        STATUS_NO_SUCH_DEVICE
            | STATUS_INVALID_DEVICE_REQUEST
            | STATUS_NO_MEDIA_IN_DEVICE
            | STATUS_ACCESS_DENIED
            | STATUS_OBJECT_NAME_NOT_FOUND
            | STATUS_SHARING_VIOLATION
            | STATUS_MEDIA_WRITE_PROTECTED
            | STATUS_DEVICE_NOT_READY
            | STATUS_UNRECOGNIZED_VOLUME
            | STATUS_VOLUME_DISMOUNTED
            | STATUS_DEVICE_REMOVED
            | STATUS_FVE_LOCKED_VOLUME
    )
}

/// 遍历 MOUNTMGR_MOUNT_POINTS：对每个卷 GUID 符号链接打开卷句柄并刷新其缓冲区。
/// 返回 (状态, 是否成功)；跳过只读/锁定卷（若至少存在一个成功刷新或仅遇可跳过卷，视为成功）。
fn flush_each_volume(points: &[u16]) -> (i32, bool) {
    let bytes = points.len() * 2;
    let entry_size = size_of::<MountMgrMountPoint>();
    // 头部至少要有 Size + NumberOfMountPoints 两个 u32（8 字节）
    if bytes >= 8 {
        let base = points.as_ptr() as *const u8;
        // SAFETY: bytes >= 8，偏移 4 处读一个 u32 不越界；read_unaligned 不要求对齐。
        let count = unsafe { ptr::read_unaligned(base.add(4) as *const u32) } as usize;
        let mut first_failure: i32 = STATUS_SUCCESS;
        let mut hard_failure: i32 = STATUS_SUCCESS;
        let mut flushed_ok: usize = 0;

        for i in 0..count {
            // 防御：条目数组越出缓冲区（内核返回的 count 与缓冲区大小不符）时停止
            let Some(entry_off) = i
                .checked_mul(entry_size)
                .and_then(|off| off.checked_add(8))
                .filter(|off| off.checked_add(entry_size).is_some_and(|end| end <= bytes))
            else {
                break;
            };
            // SAFETY: entry_off + entry_size <= bytes 已校验；read_unaligned 不要求对齐。
            let mp =
                unsafe { ptr::read_unaligned(base.add(entry_off) as *const MountMgrMountPoint) };
            let link_off = mp.symbolic_link_name_offset as usize;
            let link_len = mp.symbolic_link_name_length as usize; // 字节
            if link_len == 0 || !link_len.is_multiple_of(2) || !link_off.is_multiple_of(2) {
                continue;
            }
            // 防御：符号链接名范围越出缓冲区时跳过该条目
            if link_off.checked_add(link_len).is_none_or(|end| end > bytes) {
                continue;
            }
            // SAFETY: link_off..link_off+link_len 落在 points 的范围内且按 u16 对齐；只读借用。
            let link =
                unsafe { std::slice::from_raw_parts(base.add(link_off) as *const u16, link_len / 2) };
            if !is_volume_name(link) {
                continue; // 只要卷 GUID 名（\??\Volume{...}），跳过 \??\C: 等 DOS 设备链接
            }
            match nt_open_object(link, FILE_WRITE_DATA | SYNCHRONIZE) {
                Ok(handle) => {
                    let mut iosb = IoStatusBlock {
                        status_or_pointer: 0,
                        information: 0,
                    };
                    // SAFETY: handle 是本轮刚打开的有效卷句柄；iosb 有效。NtFlushBuffersFile 只有该句柄与 iosb 两个参数。
                    let status = unsafe { NtFlushBuffersFile(handle, &mut iosb) };
                    // SAFETY: 关闭本轮刚打开的卷句柄，只关闭一次。
                    unsafe {
                        let _ = NtClose(handle);
                    }
                    if nt_success(status) {
                        flushed_ok += 1;
                    } else {
                        if first_failure == STATUS_SUCCESS {
                            first_failure = status;
                        }
                        if !is_skippable_volume_error(status) && hard_failure == STATUS_SUCCESS {
                            hard_failure = status;
                        }
                    }
                }
                Err(status) => {
                    if first_failure == STATUS_SUCCESS {
                        first_failure = status;
                    }
                    if !is_skippable_volume_error(status) && hard_failure == STATUS_SUCCESS {
                        hard_failure = status;
                    }
                }
            }
        }
        if hard_failure != STATUS_SUCCESS {
            return (hard_failure, false);
        }
        if flushed_ok > 0 || first_failure == STATUS_SUCCESS || is_skippable_volume_error(first_failure) {
            return (STATUS_SUCCESS, true);
        }
        return (first_failure, false);
    }
    (STATUS_INVALID_PARAMETER, false)
}

/// 复刻 mountmgr.h 的 `MOUNTMGR_IS_VOLUME_NAME` 宏：
/// 只认 `\??\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`（48 字符 / 96 字节），
/// 或带尾随 `\` 的 49 字符 / 98 字节形态；`\??\C:` 之类 DOS 设备链接不算。
fn is_volume_name(name: &[u16]) -> bool {
    let len = name.len() * 2;
    let shape_ok = len == 96 || (len == 98 && name.get(48) == Some(&(b'\\' as u16)));
    if !shape_ok || name.len() < 48 {
        return false;
    }
    let at = |i: usize| name[i];
    let w = |c: u8| c as u16;
    at(0) == w(b'\\')
        && (at(1) == w(b'?') || at(1) == w(b'\\'))
        && at(2) == w(b'?')
        && at(3) == w(b'\\')
        && at(4) == w(b'V')
        && at(5) == w(b'o')
        && at(6) == w(b'l')
        && at(7) == w(b'u')
        && at(8) == w(b'm')
        && at(9) == w(b'e')
        && at(10) == w(b'{')
        && at(19) == w(b'-')
        && at(24) == w(b'-')
        && at(29) == w(b'-')
        && at(34) == w(b'-')
        && at(47) == w(b'}')
}

// ---------------------------------------------------------------------------
// 对外入口
// ---------------------------------------------------------------------------

/// 实际执行顺序，与上游 `_app_memoryclean` 的调用顺序逐条一致：
/// WorkingSet → SystemFileCache → ModifiedFileCache → ModifiedList → StandbyList
/// → StandbyPriority0List → RegistryCache → CombineMemoryLists。
const EXECUTION_ORDER: [Region; 8] = [
    Region::WorkingSet,
    Region::SystemFileCache,
    Region::ModifiedFileCache,
    Region::ModifiedList,
    Region::StandbyList,
    Region::StandbyPriority0List,
    Region::RegistryCache,
    Region::CombineMemoryLists,
];

// ---------------------------------------------------------------------------
// 跨会话内核清理闸门（task-4）
//
// 目标：不同登录会话/实例的自动任务在同一时间窗内前后脚重复清内核，既不互相封死 UI 与逐进程
// 安全修剪，也不等待。只有真正进入内核清理这一段才经过本闸门：
//   · 跨会话非阻塞互斥体（Global\ 命名互斥体，WaitForSingleObject 超时 0）——永远不等锁；
//   · Auto 额外遵守跨会话共享冷却：距最近一次「实际内核成功」的结束时刻不足 30s 时跳过内核；
//   · 共享记录是 %ProgramData% 下的持久文件（不随最后一个句柄关闭而消失，跨会话/跨调用有效）；
//   · 跳过 = 未执行任何内核 API：steps 为空、skipped_regions>0、skip_reason 明确；绝不算成功或失败。
// ---------------------------------------------------------------------------

/// 跨会话内核清理互斥体名：必须 `Global\` 前缀才能跨登录会话；生产调用方仅提权会话会走到这里。
const GATE_MUTEX_NAME: &str = "Global\\MemTide.KernelClean.v1";
/// Auto 去重冷却窗：沿用 `policy::AUTO_COOLDOWN_SECS`（30s），以最近一次实际内核成功**结束**时刻为起点。
/// 不额外加长（否则会吞掉下一轮正常清理）；单测断言其与 policy 常量一致。
pub const AUTO_KERNEL_DEDUP_WINDOW_MS: u64 = 30_000;
/// 共享状态文件格式：8 字节魔数 + u64 LE 结束 tick + u64 LE 结束墙钟秒（用于识别重启/时钟跳变后的陈旧记录）。
const GATE_STATE_MAGIC: [u8; 8] = *b"MTKGATE1";
const GATE_STATE_LEN: usize = 24;
/// 记录中墙钟锚点与 tick 推算写入时刻的允许偏差（容纳秒级取整与少量时钟校正；超过即视为陈旧）。
const GATE_STATE_CLOCK_TOLERANCE_SECS: u64 = 600;

const WAIT_OBJECT_0: u32 = 0;
const WAIT_ABANDONED: u32 = 0x80;
const WAIT_TIMEOUT: u32 = 0x102;
const ERROR_ACCESS_DENIED: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StateRecord {
    end_tick_ms: u64,
    end_unix_secs: u64,
}

#[derive(Debug, Clone, Copy)]
struct GateClock {
    tick_ms: u64,
    unix_secs: u64,
}

fn system_clock() -> GateClock {
    // SAFETY: 两个查询都无参数、无副作用；GetTickCount64 为全系统单调的启动后毫秒数。
    let tick_ms = unsafe { GetTickCount64() };
    let unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    GateClock { tick_ms, unix_secs }
}

/// GUID（`FOLDERID_ProgramData` 的原始布局；不依赖环境变量或当前目录）。
#[repr(C)]
struct KnownFolderGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

/// `FOLDERID_ProgramData` = {62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}（knownfolders.h）。
const FOLDERID_PROGRAM_DATA: KnownFolderGuid = KnownFolderGuid {
    data1: 0x62AB_5D82,
    data2: 0xFDC1,
    data3: 0x4DC3,
    data4: [0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97],
};

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetKnownFolderPath(
        rfid: *const KnownFolderGuid,
        dwflags: u32,
        htoken: *mut c_void,
        ppszpath: *mut *mut u16,
    ) -> i32;
}
#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(pv: *mut c_void);
}

/// 机器级共享状态路径：只取自 Windows 已知文件夹 `FOLDERID_ProgramData`（`%ProgramData%\MemTide\`）。
/// 不读环境变量、不从当前目录/用户目录兜底、不修改也不放宽任何目录权限（新目录仅继承 ProgramData 默认 ACL）。
/// 已知文件夹查询失败或返回值不是绝对路径 → None：Auto 将明确跳 `StateUnavailable`，绝不换到低可信路径。
fn production_state_path() -> Option<PathBuf> {
    let mut raw: *mut u16 = ptr::null_mut();
    // SAFETY: FOLDERID_PROGRAM_DATA 为有效 GUID 常量；raw 为本函数栈上输出指针；hToken=NULL 表示当前用户。
    let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_PROGRAM_DATA, 0, ptr::null_mut(), &mut raw) };
    if hr < 0 || raw.is_null() {
        if !raw.is_null() {
            // SAFETY: 失败路径仍按文档释放可能非空的输出缓冲区（只释放一次）。
            unsafe { CoTaskMemFree(raw as *mut c_void) };
        }
        return None;
    }
    // SAFETY: 成功时 shell 返回以 NUL 结尾的 CoTaskMemAlloc 缓冲区；先求长度再切片，只在释放前读取。
    let mut len = 0usize;
    unsafe {
        while *raw.add(len) != 0 {
            len += 1;
        }
    }
    let path = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(raw, len) });
    // SAFETY: raw 由 SHGetKnownFolderPath 分配，本函数只释放一次。
    unsafe { CoTaskMemFree(raw as *mut c_void) };
    let base = PathBuf::from(path);
    if !base.is_absolute() {
        return None;
    }
    Some(base.join("MemTide").join("kernel-clean-gate-v1.state"))
}

#[derive(Debug, Clone)]
struct GateConfig<'a> {
    mutex_name: &'a str,
    /// `None` = 无法可信定位共享状态（生产路径查询失败）→ Auto 明确跳 StateUnavailable；Manual 仍可执行。
    state_path: Option<PathBuf>,
    dedup_window_ms: u64,
}

/// 共享状态预检：必须能创建/以读写方式打开（Auto 的授权与可写性证明）；空文件视为「无历史记录」。
/// 读取有硬上限：最多读 `GATE_STATE_LEN + 1` 字节（25B）——合法文件恰 24B；多读的 1B 仅用于识别尾随垃圾/超长文件并判损坏，
/// 绝不把任意大小文件整个读入内存。
/// `Err(())` = 状态不可用或内容损坏：Auto 据此跳过内核并报告 `StateUnavailable`，绝不静默放行；
/// Manual 不依赖它，仍可执行并在成功后原子重写为有效记录。
fn state_preflight(path: &Path) -> Result<Option<StateRecord>, ()> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).ok_or(())?;
    fs::create_dir_all(dir).map_err(|_| ())?;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(path)
        .map_err(|_| ())?;
    // 限长读取：take(25) 后 read_to_end 至多读 25 字节；>24B（含合法24B+1B垃圾）在下方按长度不符判损坏。
    let mut raw = Vec::with_capacity(GATE_STATE_LEN + 1);
    std::io::Read::by_ref(&mut file)
        .take(GATE_STATE_LEN as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.len() != GATE_STATE_LEN || raw[..8] != GATE_STATE_MAGIC[..] {
        return Err(());
    }
    let end_tick_ms = u64::from_le_bytes(raw[8..16].try_into().map_err(|_| ())?);
    let end_unix_secs = u64::from_le_bytes(raw[16..24].try_into().map_err(|_| ())?);
    Ok(Some(StateRecord { end_tick_ms, end_unix_secs }))
}

/// 原子写入结束时刻：同目录临时文件 → sync → rename 覆盖（其他进程在互斥保护下只会看到完整旧记录或完整新记录）。
fn state_write_atomic(path: &Path, record: StateRecord) -> bool {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) else {
        return false;
    };
    if fs::create_dir_all(dir).is_err() {
        return false;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(path.file_name().unwrap_or_else(|| std::ffi::OsStr::new("gate-state")));
    tmp_name.push(format!(".tmp-{}-{seq}-{}", std::process::id(), record.end_tick_ms));
    let tmp = dir.join(tmp_name);
    state_commit_atomic(&tmp, path, record)
}

/// 原子提交的清理边界：只有本次确实成功 `create_new` 出来的临时文件，才允许在后续失败时清理。
/// 若临时名已存在/被他人占用（create_new 失败），绝不删除、改写或截断该既有路径；
/// 只有 write/sync/rename 失败且 `created_here==true` 时才删除自己的临时文件。
fn state_commit_atomic(tmp: &Path, path: &Path, record: StateRecord) -> bool {
    let mut raw = [0u8; GATE_STATE_LEN];
    raw[..8].copy_from_slice(&GATE_STATE_MAGIC);
    raw[8..16].copy_from_slice(&record.end_tick_ms.to_le_bytes());
    raw[16..24].copy_from_slice(&record.end_unix_secs.to_le_bytes());
    let mut created_here = false;
    let result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(tmp)?;
        created_here = true;
        file.write_all(&raw)?;
        file.sync_all()?;
        drop(file);
        fs::rename(tmp, path)
    })();
    if result.is_err() && created_here {
        let _ = fs::remove_file(tmp);
    }
    result.is_ok()
}

/// `None`（无法可信定位共享路径）与打不开/损坏同等对待：`Err(())`。
fn state_preflight_opt(path: Option<&Path>) -> Result<Option<StateRecord>, ()> {
    let path = path.ok_or(())?;
    state_preflight(path)
}

/// `None`（无法可信定位共享路径）时直接视为写入失败（false），绝不改写到其他路径。
fn state_write_atomic_opt(path: Option<&Path>, record: StateRecord) -> bool {
    let Some(path) = path else {
        return false;
    };
    state_write_atomic(path, record)
}

/// 记录是否仍可信：tick 必须可回溯，且由 tick 差推算出的写入墙钟与记录锚点偏差不超过容差。
/// 重启后 tick 归零（记录 tick 大于当前）或墙钟大幅跳变 → 判陈旧返回 None，不会用陈旧记录压掉本轮清理。
fn trustworthy_age_ms(record: &StateRecord, now: GateClock) -> Option<u64> {
    let age = now.tick_ms.checked_sub(record.end_tick_ms)?;
    let expected_written_unix = now.unix_secs.saturating_sub(age / 1000);
    if record.end_unix_secs.abs_diff(expected_written_unix) > GATE_STATE_CLOCK_TOLERANCE_SECS {
        return None;
    }
    Some(age)
}

enum MutexAttempt {
    Acquired { handle: *mut c_void, abandoned: bool },
    Skipped(KernelSkipReason),
}

/// 非阻塞尝试取得跨会话互斥体；严格不等锁、不重试。
fn acquire_kernel_mutex(name: &str) -> MutexAttempt {
    let wide = crate::proc_util::wide(name);
    // SAFETY: wide 以 NUL 结尾；属性指针为 NULL（默认安全描述符），初始不占有，内核创建/打开命名互斥体。
    let handle = unsafe { CreateMutexW(ptr::null(), 0, wide.as_ptr()) };
    if handle.is_null() {
        // SAFETY: 紧邻失败调用读取线程局部 LastError。
        let err = unsafe { GetLastError() };
        return MutexAttempt::Skipped(if err == ERROR_ACCESS_DENIED {
            KernelSkipReason::AccessDenied
        } else {
            KernelSkipReason::Unavailable
        });
    }
    // SAFETY: handle 是本函数刚取得的有效互斥体句柄；超时 0ms = 严格非阻塞，绝不等待。
    let wait = unsafe { WaitForSingleObject(handle, 0) };
    if wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED {
        return MutexAttempt::Acquired { handle, abandoned: wait == WAIT_ABANDONED };
    }
    // SAFETY: 未取得所有权（超时/失败），只关闭本函数自己的句柄，绝不调用 ReleaseMutex。
    unsafe {
        let _ = CloseHandle(handle);
    }
    MutexAttempt::Skipped(if wait == WAIT_TIMEOUT {
        KernelSkipReason::Busy
    } else {
        KernelSkipReason::Unavailable
    })
}

/// 已取得所有权的跨会话互斥体 RAII 守卫：由取得所有权的同一线程在栈上持有，Drop 释放所有权并关闭句柄。
/// 若进程被强杀/崩溃/线程异常终止，系统会把互斥体标记为 abandoned，由下一次获取者接管（WAIT_ABANDONED）。
struct KernelMutexGuard {
    handle: *mut c_void,
    abandoned: bool,
}

impl Drop for KernelMutexGuard {
    fn drop(&mut self) {
        // SAFETY: handle 是 acquire_kernel_mutex 成功获取所有权的句柄，且本守卫在取得它的线程上释放。
        unsafe {
            let _ = ReleaseMutex(self.handle);
            let _ = CloseHandle(self.handle);
        }
    }
}

/// 统一内核入口的可注入核心：now 提供 (tick, wall) 时钟，run_steps 才真正触碰内核（测试注入假执行器）。
fn perform_clean_gated<F, N>(
    mask: u32,
    origin: CleanOrigin,
    cfg: &GateConfig<'_>,
    now: N,
    run_steps: F,
) -> CleanReport
where
    F: FnOnce(u32) -> Vec<StepResult>,
    N: Fn() -> GateClock,
{
    let mut report = CleanReport::default();
    let wanted = mask & REDUCT_MASK_ALL;
    if wanted == 0 {
        // 无有效掩码：没有要尝试的区域，不碰互斥/共享状态，也不算闸门跳过，更不写成功时间。
        return report;
    }
    // 返修（首轮）：绝不在取得互斥之前采时。判定用的当前时刻只能在“持锁 + 读完共享记录”之后读取，
    // 否则线程在“采时→拿锁”之间被抢占时，旧样本会早于对端新写入的结束时刻，被误判为陈旧记录而重复清理。
    let mutex_guard = match acquire_kernel_mutex(cfg.mutex_name) {
        MutexAttempt::Acquired { handle, abandoned } => KernelMutexGuard { handle, abandoned },
        MutexAttempt::Skipped(reason) => {
            report.skipped_regions = wanted.count_ones();
            report.skip_reason = Some(reason);
            return report;
        }
    };
    report.recovered_abandoned = mutex_guard.abandoned;

    let state_path = cfg.state_path.as_deref();
    if origin == CleanOrigin::Auto {
        // 自动任务：共享状态必须可读、可写、内容有效；否则明确报告原因并跳过内核（不静默放行）。
        match state_preflight_opt(state_path) {
            Ok(existing) => {
                report.state_available = true;
                if let Some(record) = existing {
                    // 判定时刻：已在持锁之后、且共享记录已读完才 now() 采样（与记录同在一个互斥临界区内，
                    // 期间对端不可能写入新记录）。被抢占后恢复的陈旧样本不会早于记录 tick，不会被误判为陈旧。
                    let judge_clock = now();
                    if let Some(age_ms) = trustworthy_age_ms(&record, judge_clock)
                        && age_ms < cfg.dedup_window_ms
                    {
                        // 距上一次实际内核成功结束不足冷却窗：跳过且不调用任何内核 API。
                        // mutex_guard 在 return 时 Drop，自动释放互斥体。
                        report.skipped_regions = wanted.count_ones();
                        report.skip_reason = Some(KernelSkipReason::RecentlyCleaned);
                        report.last_clean_age_ms = Some(age_ms);
                        return report;
                    }
                }
            }
            Err(()) => {
                report.skipped_regions = wanted.count_ones();
                report.skip_reason = Some(KernelSkipReason::StateUnavailable);
                return report;
            }
        }
    } else {
        // 手动请求仅受非阻塞互斥约束；共享状态只做尽力而为的记录，不可用绝不阻止手动清理。
        report.state_available = state_preflight_opt(state_path).is_ok();
    }

    report.steps = run_steps(mask);
    if report.steps.iter().any(|s| s.ok) {
        // 只有“确有内核步骤成功”才以执行结束时刻刷新共享冷却时间；全失败/全跳过/无步骤一律不写。
        let end_clock = now();
        report.state_recorded = state_write_atomic_opt(
            state_path,
            StateRecord { end_tick_ms: end_clock.tick_ms, end_unix_secs: end_clock.unix_secs },
        );
        if report.state_recorded {
            report.state_available = true;
        }
    }
    report
}

/// 兼容入口：等价 `perform_clean_with(mask, CleanOrigin::Manual)`（显式手动/CLI/API 非 auto）。
/// 只受跨会话非阻塞互斥约束；需要自动任务去重语义的调用方必须改用 `perform_clean_with(.., Auto)`。
pub fn perform_clean(mask: u32) -> CleanReport {
    perform_clean_with(mask, CleanOrigin::Manual)
}

/// 统一内核清理入口（全工程唯一的 NtSetSystemInformation / 卷缓存刷新执行点）：
/// 跨会话非阻塞互斥 + Auto 共享冷却去重，详见本文件“跨会话内核清理闸门”段与 `CleanReport` 字段说明。
/// - `Manual`：只受互斥约束（Busy / AccessDenied / Unavailable 时跳过且不执行）；不受去重窗限制；
///   共享状态不可用不阻止执行，成功后仍尽力刷新共享结束时刻。
/// - `Auto`：先取互斥；再预检并读取共享状态（不可用/损坏 → StateUnavailable 跳过）；**判断时刻在持锁且
///   读完记录之后才采样**，距上次成功结束不足 `AUTO_KERNEL_DEDUP_WINDOW_MS` → RecentlyCleaned 跳过；否则执行。
/// - 跳过时 `steps` 为空、`skipped_regions>0`、`skip_reason=Some(..)`；真实失败永远是 `steps` 里 `ok=false` 的项。
pub fn perform_clean_with(mask: u32, origin: CleanOrigin) -> CleanReport {
    let cfg = GateConfig {
        mutex_name: GATE_MUTEX_NAME,
        state_path: production_state_path(),
        dedup_window_ms: AUTO_KERNEL_DEDUP_WINDOW_MS,
    };
    perform_clean_gated(mask, origin, &cfg, system_clock, execute_kernel_steps)
}

/// 执行 mask 指定的清理步骤。步骤顺序与上游 `_app_memoryclean` 一致：
/// WorkingSet → SystemFileCache → ModifiedFileCache → ModifiedList → StandbyList
/// → StandbyPriority0List → RegistryCache → CombineMemoryLists。
///
/// 版本门控（与上游一致：不满足时不发起系统调用）：
/// - RegistryCache 需 Win8.1+；CombineMemoryLists 需 Win10+。
/// - 被门控拦下的步骤仍记入 steps，状态为 STATUS_NOT_SUPPORTED、ok = false，
///   调用方可据此区分「未执行（版本不支持）」与「内核拒绝」（如 STATUS_PRIVILEGE_NOT_HELD）。
///
/// 每一步独立执行：某步失败不中断后续步骤（上游亦如此，仅记录错误日志）。
/// 仅供 `perform_clean_with` 在闸门放行后调用；不在任何测试中执行。
fn execute_kernel_steps(mask: u32) -> Vec<StepResult> {
    let mut steps = Vec::new();
    for region in EXECUTION_ORDER {
        if mask & region.mask() == 0 {
            continue;
        }
        let (status, ok) = match region {
            Region::WorkingSet => nt_memory_list_command(MEMORY_EMPTY_WORKING_SETS),
            Region::SystemFileCache => set_system_file_cache(),
            Region::ModifiedFileCache => flush_volume_cache(),
            Region::ModifiedList => nt_memory_list_command(MEMORY_FLUSH_MODIFIED_LIST),
            Region::StandbyList => nt_memory_list_command(MEMORY_PURGE_STANDBY_LIST),
            Region::StandbyPriority0List => nt_memory_list_command(MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST),
            // 需要 Win8.1+（6.3），上游 `_r_sys_isosversiongreaterorequal(WINDOWS_8_1)` 门控
            Region::RegistryCache => {
                if crate::sysinfo::is_os_at_least(6, 3) {
                    flush_registry_cache()
                } else {
                    (STATUS_NOT_SUPPORTED, false)
                }
            }
            // 需要 Win10+（10.0），上游 `_r_sys_isosversiongreaterorequal(WINDOWS_10)` 门控
            Region::CombineMemoryLists => {
                if crate::sysinfo::is_os_at_least(10, 0) {
                    combine_memory_lists()
                } else {
                    (STATUS_NOT_SUPPORTED, false)
                }
            }
        };
        steps.push(StepResult { region, status, ok });
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    #[test]
    fn masks_match_upstream_constants() {
        assert_eq!(REDUCT_WORKINGSET, 0x01);
        assert_eq!(REDUCT_SYSTEMFILECACHE, 0x02);
        assert_eq!(REDUCT_STANDBYPRIORITY0LIST, 0x04);
        assert_eq!(REDUCT_STANDBYLIST, 0x08);
        assert_eq!(REDUCT_MODIFIEDLIST, 0x10);
        assert_eq!(REDUCT_COMBINEMEMORYLISTS, 0x20);
        assert_eq!(REDUCT_REGISTRYCACHE, 0x40);
        assert_eq!(REDUCT_MODIFIEDFILECACHE, 0x80);

        assert_eq!(REDUCT_MASK_ALL, 0xFF);
        // 默认掩码 = WS | SFC | StandbyP0 | Registry | Combine | ModifiedFileCache（不含两个冻结位）
        assert_eq!(REDUCT_MASK_DEFAULT, 0x01 | 0x02 | 0x04 | 0x40 | 0x20 | 0x80);
        assert_eq!(REDUCT_MASK_DEFAULT, REDUCT_MASK_ALL & !REDUCT_MASK_FREEZES);
        assert_eq!(REDUCT_MASK_FREEZES, REDUCT_STANDBYLIST | REDUCT_MODIFIEDLIST);
    }

    #[test]
    fn region_masks_are_distinct_and_cover_all() {
        let mut union = 0u32;
        for r in Region::ALL {
            let m = r.mask();
            assert!(m.is_power_of_two());
            assert_eq!(union & m, 0, "区域掩码重复: {r:?}");
            union |= m;
        }
        assert_eq!(union, REDUCT_MASK_ALL);
        assert_eq!(Region::ALL.len(), 8);

        assert_eq!(Region::WorkingSet.mask(), REDUCT_WORKINGSET);
        assert_eq!(Region::SystemFileCache.mask(), REDUCT_SYSTEMFILECACHE);
        assert_eq!(Region::StandbyPriority0List.mask(), REDUCT_STANDBYPRIORITY0LIST);
        assert_eq!(Region::StandbyList.mask(), REDUCT_STANDBYLIST);
        assert_eq!(Region::ModifiedList.mask(), REDUCT_MODIFIEDLIST);
        assert_eq!(Region::CombineMemoryLists.mask(), REDUCT_COMBINEMEMORYLISTS);
        assert_eq!(Region::RegistryCache.mask(), REDUCT_REGISTRYCACHE);
        assert_eq!(Region::ModifiedFileCache.mask(), REDUCT_MODIFIEDFILECACHE);
    }

    #[test]
    fn auto_mask_respects_standby_setting() {
        assert_eq!(mask_for_auto(REDUCT_MASK_ALL, true), REDUCT_MASK_ALL);
        assert_eq!(mask_for_auto(REDUCT_MASK_ALL, false), REDUCT_MASK_DEFAULT);
        assert_eq!(
            mask_for_auto(REDUCT_MASK_ALL, false),
            REDUCT_MASK_ALL & !(REDUCT_STANDBYLIST | REDUCT_MODIFIEDLIST)
        );
        // 只有冻结位时被清成 0
        assert_eq!(mask_for_auto(REDUCT_MASK_FREEZES, false), 0);
        // 非冻结位不受影响
        assert_eq!(
            mask_for_auto(REDUCT_WORKINGSET | REDUCT_STANDBYLIST, false),
            REDUCT_WORKINGSET
        );
        assert_eq!(
            mask_for_auto(REDUCT_WORKINGSET | REDUCT_STANDBYLIST, true),
            REDUCT_WORKINGSET | REDUCT_STANDBYLIST
        );
        assert_eq!(mask_for_auto(REDUCT_MASK_DEFAULT, false), REDUCT_MASK_DEFAULT);
    }

    #[test]
    fn execution_order_matches_upstream_memoryclean() {
        assert_eq!(
            EXECUTION_ORDER,
            [
                Region::WorkingSet,
                Region::SystemFileCache,
                Region::ModifiedFileCache,
                Region::ModifiedList,
                Region::StandbyList,
                Region::StandbyPriority0List,
                Region::RegistryCache,
                Region::CombineMemoryLists,
            ]
        );
    }

    #[test]
    fn nt_constants_match_authoritative_headers() {
        // phnt ntexapi.h / 上游 ntapi.h / Geoff Chappell 三处交叉核对
        assert_eq!(SYSTEM_MEMORY_LIST_INFORMATION, 80);
        assert_eq!(SYSTEM_FILECACHE_INFORMATION_EX, 81);
        assert_eq!(SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION, 130);
        assert_eq!(SYSTEM_REGISTRY_RECONCILIATION_INFORMATION, 155);
        assert_eq!(MEMORY_EMPTY_WORKING_SETS, 2);
        assert_eq!(MEMORY_FLUSH_MODIFIED_LIST, 3);
        assert_eq!(MEMORY_PURGE_STANDBY_LIST, 4);
        assert_eq!(MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST, 5);
        assert_eq!(IOCTL_MOUNTMGR_QUERY_POINTS, 0x006D_0008);
    }

    #[test]
    fn struct_layouts_match_sdk() {
        assert_eq!(size_of::<SystemFileCacheInformation>(), 64);
        assert_eq!(offset_of!(SystemFileCacheInformation, page_fault_count), 16);
        assert_eq!(offset_of!(SystemFileCacheInformation, minimum_working_set), 24);
        assert_eq!(offset_of!(SystemFileCacheInformation, maximum_working_set), 32);
        assert_eq!(size_of::<MemoryCombineInformationEx>(), 24);
        assert_eq!(offset_of!(MemoryCombineInformationEx, pages_combined), 8);
        assert_eq!(offset_of!(MemoryCombineInformationEx, flags), 16);
        assert_eq!(size_of::<UnicodeString>(), 16);
        assert_eq!(size_of::<ObjectAttributes>(), 48);
        assert_eq!(offset_of!(ObjectAttributes, object_name), 16);
        assert_eq!(offset_of!(ObjectAttributes, attributes), 24);
        assert_eq!(size_of::<IoStatusBlock>(), 16);
        assert_eq!(size_of::<MountMgrMountPoint>(), 24);
        assert_eq!(offset_of!(MountMgrMountPoint, symbolic_link_name_length), 4);
        assert_eq!(offset_of!(MountMgrMountPoint, unique_id_offset), 8);
        assert_eq!(offset_of!(MountMgrMountPoint, device_name_offset), 16);
    }

    #[test]
    fn volume_name_filter_matches_mountmgr_macro() {
        let wide = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        assert!(is_volume_name(&wide(
            r"\??\Volume{11111111-2222-3333-4444-555555555555}"
        )));
        assert!(is_volume_name(&wide(
            r"\??\Volume{11111111-2222-3333-4444-555555555555}\"
        )));
        assert!(is_volume_name(&wide(
            r"\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"
        )));
        assert!(!is_volume_name(&wide(r"\??\C:")));
        assert!(!is_volume_name(&wide(r"\Device\HarddiskVolume1")));
        // 长度对但内容不对（GUID 位置缺连字符）
        assert!(!is_volume_name(&wide(
            r"\??\Volume{1111111122223333444455555555555555555555}"
        )));
        assert!(!is_volume_name(&[]));
    }

    #[test]
    fn is_volume_name_has_no_overlap_with_drive_letters() {
        // \??\C: 的 UTF-16 长度远小于 48；确保不会把 DOS 设备链接当卷名打开
        let dos = "\\??\\C:".encode_utf16().collect::<Vec<u16>>();
        assert_eq!(dos.len(), 6);
        assert!(!is_volume_name(&dos));
    }

    #[test]
    fn skippable_volume_errors_cover_bitlocker_and_readonly_media() {
        assert!(is_skippable_volume_error(0xC000_000Eu32 as i32)); // NO_SUCH_DEVICE
        assert!(is_skippable_volume_error(0xC000_0022u32 as i32)); // ACCESS_DENIED
        assert!(is_skippable_volume_error(0xC000_0034u32 as i32)); // OBJECT_NAME_NOT_FOUND
        assert!(is_skippable_volume_error(0xC000_0043u32 as i32)); // SHARING_VIOLATION
        assert!(is_skippable_volume_error(0xC000_00A2u32 as i32)); // MEDIA_WRITE_PROTECTED
        assert!(is_skippable_volume_error(0xC000_00A3u32 as i32)); // DEVICE_NOT_READY
        assert!(is_skippable_volume_error(0xC000_014Fu32 as i32)); // UNRECOGNIZED_VOLUME
        assert!(is_skippable_volume_error(0xC000_026Eu32 as i32)); // VOLUME_DISMOUNTED
        assert!(is_skippable_volume_error(0xC000_02B6u32 as i32)); // DEVICE_REMOVED
        assert!(is_skippable_volume_error(0xC021_0000u32 as i32)); // FVE_LOCKED_VOLUME
        assert!(!is_skippable_volume_error(0xC000_0001u32 as i32)); // UNSUCCESSFUL
        assert!(!is_skippable_volume_error(0xC000_0061u32 as i32)); // PRIVILEGE_NOT_HELD
        assert!(!is_skippable_volume_error(0xC000_0185u32 as i32)); // IO_DEVICE_ERROR
    }

    // ── task-4：跨会话内核清理闸门（隔离测试：假执行器 + 假时钟 + Local\ 测试专用互斥名 + 临时状态文件） ──

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    static TEST_GATE_SEQ: AtomicU32 = AtomicU32::new(0);

    /// 每个测试独立的闸门配置：互斥体只用 Local\ 测试专用名（绝不触碰生产 Global\ 命名对象），
    /// 共享状态文件放进程临时目录的独立子目录；返回 (配置, 目录) 供结束时清理。
    fn unique_gate(tag: &str) -> (GateConfig<'static>, PathBuf) {
        let seq = TEST_GATE_SEQ.fetch_add(1, Ordering::SeqCst);
        let pid = std::process::id();
        let mutex_name: &'static str = Box::leak(
            format!("Local\\MemTideTest-{pid}-{seq}-{tag}-mutex").into_boxed_str(),
        );
        let dir = std::env::temp_dir().join(format!("MemTide-kernel-gate-selftest-{pid}-{seq}-{tag}"));
        let _ = fs::remove_dir_all(&dir);
        let cfg = GateConfig {
            mutex_name,
            state_path: Some(dir.join("gate.state")),
            dedup_window_ms: AUTO_KERNEL_DEDUP_WINDOW_MS,
        };
        (cfg, dir)
    }

    fn tstate<'a, 'b>(cfg: &'a GateConfig<'b>) -> &'a Path {
        cfg.state_path.as_deref().expect("测试配置必须带状态路径")
    }

    fn clock(tick_ms: u64, unix_secs: u64) -> GateClock {
        GateClock { tick_ms, unix_secs }
    }

    /// 双执行者：A 持有闸门执行中（阻塞在假执行器），B 非阻塞尝试必须立刻 Busy 跳过且一次内核步骤都不跑；
    /// A 释放后 B 重试恢复正常。A 的状态记录（500_000/1_800_000_000）不会挡 Manual 重试。
    #[test]
    fn gate_contention_skips_second_executor_and_recovers_after_release() {
        let (cfg, dir) = unique_gate("contend");
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let cfg_a = cfg.clone();
        let a = thread::spawn(move || {
            perform_clean_gated(
                REDUCT_MASK_DEFAULT,
                CleanOrigin::Manual,
                &cfg_a,
                || clock(500_000, 1_800_000_000),
                |_mask| {
                    entered_tx.send(()).unwrap();
                    release_rx.recv_timeout(Duration::from_secs(10)).expect("A 应收到放行信号");
                    vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
                },
            )
        });
        entered_rx.recv_timeout(Duration::from_secs(10)).expect("A 应取得闸门并进入执行器");
        // A 仍持有互斥体并阻塞在步骤执行中；B 此刻到达。
        let mut b_runs = 0u32;
        let report_b = perform_clean_gated(
            REDUCT_MASK_DEFAULT,
            CleanOrigin::Manual,
            &cfg,
            || clock(500_001, 1_800_000_000),
            |_| {
                b_runs += 1;
                vec![]
            },
        );
        assert_eq!(report_b.skip_reason, Some(KernelSkipReason::Busy));
        assert!(report_b.was_skipped());
        assert_eq!(report_b.skip_reason_code(), Some("busy"));
        assert_eq!(report_b.skipped_regions, REDUCT_MASK_DEFAULT.count_ones());
        assert!(report_b.steps.is_empty(), "被跳过的执行者不得产生任何步骤");
        assert_eq!(b_runs, 0, "被跳过的第二执行者绝不能运行内核步骤");
        assert!(!report_b.state_recorded);
        release_tx.send(()).unwrap();
        let report_a = a.join().unwrap();
        assert_eq!(report_a.skip_reason, None);
        assert!(!report_a.was_skipped());
        assert_eq!(report_a.skipped_regions, 0);
        assert_eq!(report_a.steps.len(), 1);
        assert!(report_a.steps[0].ok);
        assert!(report_a.state_recorded);
        // A 已释放并退出（句柄全部关闭）；B 稍后重试必须成功。
        let mut retry_runs = 0u32;
        let report_retry = perform_clean_gated(
            REDUCT_WORKINGSET,
            CleanOrigin::Manual,
            &cfg,
            || clock(500_100, 1_800_000_000),
            |_| {
                retry_runs += 1;
                vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
            },
        );
        assert_eq!(report_retry.skip_reason, None, "释放后重试应恢复");
        assert_eq!(report_retry.steps.len(), 1);
        assert_eq!(retry_runs, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    /// 异常退出：持有线程未 ReleaseMutex 即终止 → 系统标记 abandoned，下一次取得者应接管并继续执行。
    #[test]
    fn gate_abandoned_mutex_is_recovered_and_reported() {
        let (cfg, dir) = unique_gate("abandoned");
        let name = crate::proc_util::wide(cfg.mutex_name);
        let (tx, rx) = mpsc::channel::<usize>();
        let owner = thread::spawn(move || {
            // 全新命名互斥体 + 初始占有；线程退出前不 ReleaseMutex，由系统标记为 abandoned。
            // SAFETY: name 以 NUL 结尾；默认安全描述符；bInitialOwner=1 仅对新对象生效。
            let h = unsafe { CreateMutexW(ptr::null(), 1, name.as_ptr()) };
            assert!(!h.is_null(), "创建测试互斥体失败: {}", unsafe { GetLastError() });
            tx.send(h as usize).unwrap();
        });
        let leaked_handle = rx.recv_timeout(Duration::from_secs(10)).expect("owner 线程应回传句柄") as *mut c_void;
        owner.join().unwrap();
        let mut runs = 0u32;
        let report = perform_clean_gated(
            REDUCT_WORKINGSET,
            CleanOrigin::Manual,
            &cfg,
            || clock(700_000, 1_800_000_000),
            |_| {
                runs += 1;
                vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
            },
        );
        assert!(report.recovered_abandoned, "WAIT_ABANDONED 应被识别为上一持有者异常退出并接管");
        assert_eq!(report.skip_reason, None, "接管成功不是跳过");
        assert_eq!(report.steps.len(), 1);
        assert_eq!(runs, 1);
        // 关闭 owner 线程遗留的原句柄（本守卫已 ReleaseMutex 并关闭自己的句柄）。
        // SAFETY: 句柄来自上面的 CreateMutexW，仅关闭一次。
        unsafe {
            let _ = CloseHandle(leaked_handle);
        }
        let again = perform_clean_gated(
            REDUCT_WORKINGSET,
            CleanOrigin::Manual,
            &cfg,
            || clock(700_100, 1_800_000_000),
            |_| vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }],
        );
        assert!(!again.recovered_abandoned, "正常取得的互斥体不应报 abandoned");
        assert_eq!(again.skip_reason, None);
        let _ = fs::remove_dir_all(&dir);
    }

    /// 自动任务 30s 共享冷却：锚点是“实际成功结束时刻”，前后脚重复被挡；满 30s 的边界放行；
    /// 手动入口不受冷却窗限制，但手动成功同样刷新共享结束时刻。
    #[test]
    fn auto_dedup_window_uses_end_time_and_expires_at_30s() {
        let (cfg, dir) = unique_gate("dedup");
        let tick = AtomicU64::new(1_000_000);
        let unix = AtomicU64::new(1_800_000_000);
        let now = || clock(tick.load(Ordering::SeqCst), unix.load(Ordering::SeqCst));
        let runs = AtomicU32::new(0);
        assert!(!dir.exists() && !tstate(&cfg).exists(), "首次运行前应无任何共享状态（首次无状态可用）");
        // 1) 第一次自动清理（首次无状态）：开始 1_000_000，执行耗时 500ms → 记录必须是结束时刻 1_000_500。
        let first = perform_clean_gated(REDUCT_MASK_DEFAULT, CleanOrigin::Auto, &cfg, &now, |_| {
            runs.fetch_add(1, Ordering::SeqCst);
            tick.fetch_add(500, Ordering::SeqCst); // 模拟真实内核步骤耗时
            vec![
                StepResult { region: Region::WorkingSet, status: 0, ok: true },
                StepResult { region: Region::SystemFileCache, status: 0, ok: true },
            ]
        });
        assert_eq!(first.skip_reason, None);
        assert_eq!(first.steps.len(), 2);
        assert!(first.state_available && first.state_recorded);
        assert!(!first.state_write_failed());
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(tick.load(Ordering::SeqCst), 1_000_500);
        let stored = state_preflight(tstate(&cfg)).unwrap().expect("成功结束应写入共享记录");
        assert_eq!(stored.end_tick_ms, 1_000_500, "冷却起点必须是实际成功结束时刻，而不是开始时刻");
        assert_eq!(stored.end_unix_secs, 1_800_000_000);
        // 2) 前后脚：互斥已释放、本次未持有任何持久句柄，但共享记录跨调用有效 → 另一执行者 0/1/29_999ms 后到达均跳过。
        for offset in [0u64, 1, 29_999] {
            tick.store(1_000_500 + offset, Ordering::SeqCst);
            let mut skipped_runs = 0u32;
            let r = perform_clean_gated(REDUCT_MASK_DEFAULT, CleanOrigin::Auto, &cfg, &now, |_| {
                skipped_runs += 1;
                vec![]
            });
            assert_eq!(r.skip_reason, Some(KernelSkipReason::RecentlyCleaned), "offset={offset}");
            assert_eq!(r.skip_reason_code(), Some("recently_cleaned"));
            assert!(r.was_skipped());
            assert!(r.steps.is_empty(), "RecentlyCleaned 不得调用执行器");
            assert_eq!(r.skipped_regions, REDUCT_MASK_DEFAULT.count_ones());
            assert_eq!(r.last_clean_age_ms, Some(offset));
            assert!(r.state_available && !r.state_recorded);
            assert_eq!(skipped_runs, 0);
        }
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        // 3) 恰好满 30s（== 窗口）→ 不再算“刚清过”，必须放行；本轮结束时刻再次后移。
        tick.store(1_000_500 + AUTO_KERNEL_DEDUP_WINDOW_MS, Ordering::SeqCst);
        let boundary = perform_clean_gated(REDUCT_WORKINGSET, CleanOrigin::Auto, &cfg, &now, |_| {
            runs.fetch_add(1, Ordering::SeqCst);
            tick.fetch_add(120, Ordering::SeqCst);
            vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
        });
        assert_eq!(boundary.skip_reason, None, "满 30s 的边界应放行，不许吞掉下一轮");
        assert_eq!(boundary.last_clean_age_ms, None);
        assert!(boundary.state_recorded);
        assert_eq!(runs.load(Ordering::SeqCst), 2);
        let end2 = 1_000_500 + AUTO_KERNEL_DEDUP_WINDOW_MS + 120;
        let stored2 = state_preflight(tstate(&cfg)).unwrap().unwrap();
        assert_eq!(stored2.end_tick_ms, end2);
        // 4) 第二轮结束 29_999ms 后又跳过（时间戳随每次成功前移）；同一瞬的手动入口不受冷却窗限制且刷新时间戳。
        tick.store(end2 + 29_999, Ordering::SeqCst);
        let r2 = perform_clean_gated(REDUCT_WORKINGSET, CleanOrigin::Auto, &cfg, &now, |_| {
            runs.fetch_add(1, Ordering::SeqCst);
            vec![]
        });
        assert_eq!(r2.skip_reason, Some(KernelSkipReason::RecentlyCleaned));
        assert_eq!(r2.last_clean_age_ms, Some(29_999));
        assert_eq!(runs.load(Ordering::SeqCst), 2);
        let manual = perform_clean_gated(REDUCT_WORKINGSET, CleanOrigin::Manual, &cfg, &now, |_| {
            runs.fetch_add(1, Ordering::SeqCst);
            tick.fetch_add(50, Ordering::SeqCst);
            vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
        });
        assert_eq!(manual.skip_reason, None, "手动请求只受非阻塞互斥约束，不受 30s 去重窗限制");
        assert_eq!(manual.steps.len(), 1);
        assert!(manual.state_recorded, "手动成功同样刷新共享成功结束时刻");
        assert_eq!(runs.load(Ordering::SeqCst), 3);
        let stored3 = state_preflight(tstate(&cfg)).unwrap().unwrap();
        assert_eq!(stored3.end_tick_ms, end2 + 29_999 + 50);
        let _ = fs::remove_dir_all(&dir);
    }

    /// 共享状态不可用/损坏：Auto 必须明确跳过（StateUnavailable）绝不静默放行；Manual 仍执行并在成功后修复状态。
    #[test]
    fn auto_requires_shared_state_and_manual_still_runs_without_it() {
        // A) 状态文件路径被目录占住 → 打不开也写不了。
        let (cfg, dir) = unique_gate("statebad");
        fs::create_dir_all(tstate(&cfg)).unwrap();
        let mut runs = 0u32;
        let auto_blocked = perform_clean_gated(
            REDUCT_MASK_DEFAULT,
            CleanOrigin::Auto,
            &cfg,
            || clock(2_000_000, 1_800_000_000),
            |_| {
                runs += 1;
                vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
            },
        );
        assert_eq!(auto_blocked.skip_reason, Some(KernelSkipReason::StateUnavailable));
        assert_eq!(auto_blocked.skip_reason_code(), Some("state_unavailable"));
        assert_eq!(auto_blocked.skipped_regions, REDUCT_MASK_DEFAULT.count_ones());
        assert!(auto_blocked.steps.is_empty());
        assert!(!auto_blocked.state_available && !auto_blocked.state_recorded);
        assert_eq!(runs, 0, "共享状态不可用时自动内核不得静默放行");
        // 手动：只受互斥约束 → 照样执行；本次无法记录成功时间（state_write_failed 可判别，不算跳过/失败）。
        let manual = perform_clean_gated(
            REDUCT_WORKINGSET,
            CleanOrigin::Manual,
            &cfg,
            || clock(2_000_100, 1_800_000_000),
            |_| {
                runs += 1;
                vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
            },
        );
        assert_eq!(manual.skip_reason, None, "共享状态不可用不得阻止手动清理");
        assert_eq!(manual.steps.len(), 1);
        assert_eq!(runs, 1);
        assert!(!manual.state_available);
        assert!(!manual.state_recorded);
        assert!(manual.state_write_failed());
        let _ = fs::remove_dir_all(&dir);

        // B) 状态文件内容损坏：Auto 跳过；Manual 照常执行并用原子替换重写为有效记录，随后 Auto 恢复去重。
        let (cfg2, dir2) = unique_gate("statecorrupt");
        fs::create_dir_all(&dir2).unwrap();
        fs::write(tstate(&cfg2), b"not-a-valid-gate-state").unwrap();
        let mut runs2 = 0u32;
        let auto_corrupt = perform_clean_gated(
            REDUCT_MASK_DEFAULT,
            CleanOrigin::Auto,
            &cfg2,
            || clock(3_000_000, 1_800_000_000),
            |_| {
                runs2 += 1;
                vec![]
            },
        );
        assert_eq!(auto_corrupt.skip_reason, Some(KernelSkipReason::StateUnavailable));
        assert_eq!(runs2, 0);
        let healed = perform_clean_gated(
            REDUCT_WORKINGSET,
            CleanOrigin::Manual,
            &cfg2,
            || clock(3_000_100, 1_800_000_000),
            |_| {
                runs2 += 1;
                vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
            },
        );
        assert_eq!(healed.skip_reason, None);
        assert!(healed.state_recorded, "手动成功应把损坏状态重写为有效记录");
        assert_eq!(runs2, 1);
        let rec = state_preflight(tstate(&cfg2)).unwrap().expect("损坏状态应已被修复为有效记录");
        assert_eq!(rec.end_tick_ms, 3_000_100);
        let auto_after = perform_clean_gated(
            REDUCT_MASK_DEFAULT,
            CleanOrigin::Auto,
            &cfg2,
            || clock(3_000_200, 1_800_000_000),
            |_| {
                runs2 += 1;
                vec![]
            },
        );
        assert_eq!(auto_after.skip_reason, Some(KernelSkipReason::RecentlyCleaned));
        assert_eq!(auto_after.last_clean_age_ms, Some(100));
        assert_eq!(runs2, 1);
        let _ = fs::remove_dir_all(&dir2);
    }

    /// 无掩码、全失败、全版本门控：都不得刷新成功时间；跳过/失败/成功的 CleanReport 形态互不混淆。
    #[test]
    fn failed_or_unsupported_or_zero_mask_runs_never_refresh_success_time() {
        let (cfg, dir) = unique_gate("norecord");
        let now = || clock(4_000_000, 1_800_000_000);
        // 全失败（真实 NT 失败）：不是闸门跳过；steps 保留 ok=false；不写成功时间。
        let all_failed = perform_clean_gated(REDUCT_MASK_DEFAULT, CleanOrigin::Auto, &cfg, now, |_| {
            vec![
                StepResult { region: Region::WorkingSet, status: 0xC000_0022u32 as i32, ok: false }, // ACCESS_DENIED
                StepResult { region: Region::SystemFileCache, status: 0xC000_0062u32 as i32, ok: false }, // PRIVILEGE_NOT_HELD
            ]
        });
        assert_eq!(all_failed.skip_reason, None);
        assert!(!all_failed.was_skipped());
        assert_eq!(all_failed.skipped_regions, 0);
        assert_eq!(all_failed.steps.len(), 2);
        assert_eq!(
            all_failed.steps.iter().filter(|s| !s.ok && !s.is_not_supported()).count(),
            2,
            "全是真实失败：应被 policy 计为 kernel_failures=2，而不是跳过"
        );
        assert!(!all_failed.state_recorded);
        assert!(!all_failed.state_write_failed(), "无成功步骤不属于写入失败");
        assert!(state_preflight(tstate(&cfg)).unwrap().is_none(), "全失败不得写入成功时间");
        // 紧接着另一执行者的 Auto 必须仍能执行（上一轮全失败没写时间戳）。
        let mut runs = 0u32;
        let mixed = perform_clean_gated(REDUCT_MASK_DEFAULT, CleanOrigin::Auto, &cfg, now, |_| {
            runs += 1;
            vec![
                StepResult { region: Region::WorkingSet, status: 0, ok: true },
                StepResult { region: Region::RegistryCache, status: STATUS_NOT_SUPPORTED, ok: false },
                StepResult { region: Region::CombineMemoryLists, status: 0xC000_0062u32 as i32, ok: false },
            ]
        });
        assert_eq!(mixed.skip_reason, None, "全失败的上一轮未写时间戳，本轮 Auto 应放行");
        assert_eq!(mixed.steps.len(), 3);
        assert_eq!(mixed.steps.iter().filter(|s| s.ok).count(), 1);
        assert_eq!(mixed.steps.iter().filter(|s| s.is_not_supported()).count(), 1);
        assert_eq!(
            mixed.steps.iter().filter(|s| !s.ok && !s.is_not_supported()).count(),
            1,
            "真实失败只计 1；NOT_SUPPORTED 单独计 1"
        );
        assert!(mixed.state_recorded, "至少一步真实成功即记录结束时刻");
        assert_eq!(runs, 1);
        // 全为版本门控（没有任何 ok）不得刷新成功时间。
        let (cfg2, dir2) = unique_gate("notsupported");
        let gate_only = perform_clean_gated(REDUCT_REGISTRYCACHE, CleanOrigin::Auto, &cfg2, now, |_| {
            vec![StepResult { region: Region::RegistryCache, status: STATUS_NOT_SUPPORTED, ok: false }]
        });
        assert_eq!(gate_only.skip_reason, None);
        assert!(!gate_only.state_recorded);
        assert!(state_preflight(tstate(&cfg2)).unwrap().is_none(), "全 NOT_SUPPORTED 不得刷新成功时间");
        let mut runs2 = 0u32;
        let auto_again = perform_clean_gated(REDUCT_WORKINGSET, CleanOrigin::Auto, &cfg2, now, |_| {
            runs2 += 1;
            vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
        });
        assert_eq!(auto_again.skip_reason, None);
        assert_eq!(runs2, 1);
        let _ = fs::remove_dir_all(&dir2);
        // 无有效掩码：不碰互斥/共享状态、不算跳过、不写时间，也不进入执行器。
        let (cfg3, dir3) = unique_gate("zeromask");
        let zero = perform_clean_gated(0, CleanOrigin::Auto, &cfg3, now, |_| panic!("无掩码不得进入执行器"));
        assert_eq!(zero.skip_reason, None);
        assert_eq!(zero.skipped_regions, 0);
        assert!(zero.steps.is_empty());
        assert!(!zero.state_recorded);
        assert!(!tstate(&cfg3).exists(), "无掩码不得触碰共享状态");
        let badbits = perform_clean_gated(0x100, CleanOrigin::Auto, &cfg3, now, |_| panic!("无效位不得进入执行器"));
        assert_eq!(badbits.skip_reason, None);
        assert_eq!(badbits.skipped_regions, 0);
        assert!(!tstate(&cfg3).exists());
        let _ = fs::remove_dir_all(&dir3);
        // 兼容入口 perform_clean(0)：纯早返回，不触碰任何内核清理/闸门。
        let zero_compat = perform_clean(0);
        assert!(!zero_compat.was_skipped());
        assert!(zero_compat.steps.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    /// 持久状态跨重启/时钟跳变的处理：tick 倒退或墙钟锚点大幅不符的记录视为陈旧 → 放行并覆盖；
    /// 正常新鲜记录（墙钟秒级误差内）仍受 30s 冷却保护。
    #[test]
    fn stale_shared_record_after_reboot_or_clock_jump_is_ignored() {
        let (cfg, dir) = unique_gate("stale");
        fs::create_dir_all(&dir).unwrap();
        assert!(state_write_atomic(tstate(&cfg), StateRecord { end_tick_ms: 5_000, end_unix_secs: 1_800_000_000 }));
        let mut runs = 0u32;
        // 模拟重启：tick 归零后走到 1_000ms（记录 tick=5_000 大于当前 → 不可回溯）→ 陈旧，放行。
        let after_reboot = perform_clean_gated(
            REDUCT_WORKINGSET,
            CleanOrigin::Auto,
            &cfg,
            || clock(1_000, 1_800_000_200),
            |_| {
                runs += 1;
                vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
            },
        );
        assert_eq!(after_reboot.skip_reason, None, "tick 倒退的陈旧记录不得压制清理");
        assert_eq!(runs, 1);
        assert!(after_reboot.state_recorded);
        let rec_written = state_preflight(tstate(&cfg)).unwrap().unwrap();
        assert_eq!(rec_written.end_tick_ms, 1_000);
        // tick 看似“新鲜”，但墙钟比记录锚点快 1 小时 → 判陈旧，放行。
        assert!(state_write_atomic(
            tstate(&cfg),
            StateRecord { end_tick_ms: 2_000, end_unix_secs: 1_803_599_800 - 3_600 },
        ));
        let before = runs;
        let skewed = perform_clean_gated(
            REDUCT_WORKINGSET,
            CleanOrigin::Auto,
            &cfg,
            || clock(2_100, 1_803_599_800),
            |_| {
                runs += 1;
                vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
            },
        );
        assert_eq!(skewed.skip_reason, None, "墙钟与 tick 锚点偏差超容差的记录应视为陈旧");
        assert_eq!(runs, before + 1);
        // 正常新鲜记录（墙钟误差 0s）仍受冷却保护。
        let fresh_end = 2_100u64;
        let fresh_unix = 1_803_599_800u64;
        assert!(state_write_atomic(tstate(&cfg), StateRecord { end_tick_ms: fresh_end, end_unix_secs: fresh_unix }));
        let blocked = perform_clean_gated(
            REDUCT_WORKINGSET,
            CleanOrigin::Auto,
            &cfg,
            || clock(fresh_end + 1_000, fresh_unix + 1),
            |_| {
                runs += 1;
                vec![]
            },
        );
        assert_eq!(blocked.skip_reason, Some(KernelSkipReason::RecentlyCleaned));
        assert_eq!(blocked.last_clean_age_ms, Some(1_000));
        assert_eq!(runs, before + 1);
        let _ = fs::remove_dir_all(&dir);
    }

    /// 互斥体权限不足（受限 DACL 导致 CreateMutexW→ERROR_ACCESS_DENIED）：跳过且不执行，不是成功/失败；占用解除后可恢复。
    #[test]
    fn mutex_access_denied_is_skipped_then_recovers() {
        #[repr(C, align(8))]
        struct SdRaw([u8; 64]);
        #[repr(C, align(4))]
        struct AclRaw([u8; 16]);
        #[repr(C)]
        struct SecurityAttributesRaw {
            n_length: u32,
            lp_security_descriptor: *mut c_void,
            b_inherit_handle: i32,
        }
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn InitializeSecurityDescriptor(psecuritydescriptor: *mut c_void, dwrevision: u32) -> i32;
            fn SetSecurityDescriptorDacl(
                psecuritydescriptor: *mut c_void,
                bdaclpresent: i32,
                pdacl: *const c_void,
                bdacldefaulted: i32,
            ) -> i32;
            fn InitializeAcl(pacl: *mut c_void, nacllength: u32, dwaclrevision: u32) -> i32;
        }
        let (cfg, dir) = unique_gate("acl");
        let name = crate::proc_util::wide(cfg.mutex_name);
        // 用“空 DACL”创建同名互斥体：创建者持有唯一句柄，其他任何 CreateMutexW(MUTEX_ALL_ACCESS) 一律 ERROR_ACCESS_DENIED。
        let holder = unsafe {
            let mut sd = SdRaw([0u8; 64]);
            let mut acl = AclRaw([0u8; 16]);
            let sd_ptr = sd.0.as_mut_ptr() as *mut c_void;
            let acl_ptr = acl.0.as_mut_ptr() as *mut c_void;
            assert_ne!(InitializeSecurityDescriptor(sd_ptr, 1), 0);
            assert_ne!(InitializeAcl(acl_ptr, acl.0.len() as u32, 2), 0);
            assert_ne!(SetSecurityDescriptorDacl(sd_ptr, 1, acl_ptr as *const c_void, 0), 0);
            let sa = SecurityAttributesRaw {
                n_length: size_of::<SecurityAttributesRaw>() as u32,
                lp_security_descriptor: sd_ptr,
                b_inherit_handle: 0,
            };
            let h = CreateMutexW(&sa as *const SecurityAttributesRaw as *const c_void, 0, name.as_ptr());
            let _ = (&sd, &acl);
            assert!(!h.is_null(), "创建受限测试互斥体失败: {}", GetLastError());
            h
        };
        let mut runs = 0u32;
        let denied = perform_clean_gated(
            REDUCT_MASK_DEFAULT,
            CleanOrigin::Manual,
            &cfg,
            || clock(6_000_000, 1_800_000_000),
            |_| {
                runs += 1;
                vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
            },
        );
        assert_eq!(denied.skip_reason, Some(KernelSkipReason::AccessDenied));
        assert_eq!(denied.skip_reason_code(), Some("access_denied"));
        assert_eq!(denied.skipped_regions, REDUCT_MASK_DEFAULT.count_ones());
        assert!(denied.steps.is_empty());
        assert_eq!(runs, 0, "权限不足时不得执行内核步骤，也不能冒充成功或真实失败");
        // SAFETY: holder 来自上面的 CreateMutexW，仅关闭一次；关闭后命名对象销毁，限制解除。
        unsafe {
            let _ = CloseHandle(holder);
        }
        let recovered = perform_clean_gated(
            REDUCT_MASK_DEFAULT,
            CleanOrigin::Manual,
            &cfg,
            || clock(6_000_100, 1_800_000_000),
            |_| {
                runs += 1;
                vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
            },
        );
        assert_eq!(recovered.skip_reason, None, "权限/占用解除后应可恢复");
        assert_eq!(recovered.steps.len(), 1);
        assert_eq!(runs, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    /// 契约常量/枚举/Default 与状态编解码往返（纯本地，无系统调用）。
    #[test]
    fn gate_codes_window_and_defaults_match_contract() {
        assert_eq!(AUTO_KERNEL_DEDUP_WINDOW_MS, 30_000);
        assert_eq!(
            AUTO_KERNEL_DEDUP_WINDOW_MS,
            crate::policy::AUTO_COOLDOWN_SECS * 1000,
            "跨会话去重窗必须沿用既有自动冷却 30s，不得另设更长的窗"
        );
        assert!(GATE_MUTEX_NAME.starts_with("Global\\") && GATE_MUTEX_NAME.contains("MemTide"));
        assert_eq!(KernelSkipReason::Busy.as_str(), "busy");
        assert_eq!(KernelSkipReason::AccessDenied.as_str(), "access_denied");
        assert_eq!(KernelSkipReason::Unavailable.as_str(), "gate_unavailable");
        assert_eq!(KernelSkipReason::StateUnavailable.as_str(), "state_unavailable");
        assert_eq!(KernelSkipReason::RecentlyCleaned.as_str(), "recently_cleaned");
        assert!(KernelSkipReason::Busy.is_peer_activity());
        assert!(KernelSkipReason::RecentlyCleaned.is_peer_activity());
        assert!(!KernelSkipReason::AccessDenied.is_peer_activity());
        assert!(!KernelSkipReason::Unavailable.is_peer_activity());
        assert!(!KernelSkipReason::StateUnavailable.is_peer_activity());
        for r in [
            KernelSkipReason::Busy,
            KernelSkipReason::AccessDenied,
            KernelSkipReason::Unavailable,
            KernelSkipReason::StateUnavailable,
            KernelSkipReason::RecentlyCleaned,
        ] {
            assert!(!r.display_zh().is_empty());
        }
        let d = CleanReport::default();
        assert!(!d.was_skipped());
        assert_eq!(d.skip_reason_code(), None);
        assert_eq!(d.skipped_regions, 0);
        assert!(d.steps.is_empty());
        assert!(!d.state_recorded && !d.state_available && !d.recovered_abandoned);
        assert!(!d.state_write_failed());
        assert_eq!(d.last_clean_age_ms, None);
        let origin = CleanOrigin::Auto;
        let copied = origin;
        let cloned = origin.clone();
        assert_eq!(copied, cloned);
        assert_ne!(CleanOrigin::Manual, CleanOrigin::Auto);
        // 生产状态路径只来自 SHGetKnownFolderPath(FOLDERID_ProgramData)：绝对路径、固定在 MemTide\ 下；
        // 本测试只计算/校验路径，绝不创建、读取或写入真实 ProgramData 文件。
        let prod = production_state_path().expect("SHGetKnownFolderPath(FOLDERID_ProgramData) 应可用");
        assert!(prod.is_absolute(), "生产状态路径必须是绝对路径: {prod:?}");
        assert_eq!(prod.file_name().and_then(|n| n.to_str()), Some("kernel-clean-gate-v1.state"));
        assert_eq!(prod.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()), Some("MemTide"));
        // 状态编解码往返：空文件=无记录（不是损坏），有效记录可读回，长度损坏判不可用。
        let (cfg, dir) = unique_gate("roundtrip");
        fs::create_dir_all(&dir).unwrap();
        fs::write(tstate(&cfg), b"").unwrap();
        assert!(state_preflight(tstate(&cfg)).unwrap().is_none(), "空状态文件应视为无历史记录");
        assert!(state_write_atomic(tstate(&cfg), StateRecord { end_tick_ms: 123_456, end_unix_secs: 1_700_000_000 }));
        let rec = state_preflight(tstate(&cfg)).unwrap().unwrap();
        assert_eq!(rec, StateRecord { end_tick_ms: 123_456, end_unix_secs: 1_700_000_000 });
        fs::write(tstate(&cfg), [0u8; 10]).unwrap();
        assert!(state_preflight(tstate(&cfg)).is_err(), "长度不符的状态文件应判损坏");
        // 原子写留下的临时文件不应残存（目录里只剩状态文件本身）。
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "不应残留临时状态文件: {leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// 预检通过（状态可读写）→ 内核步骤真实成功后，末次提交失败必须可见：不冒充成功记录、不伪报跳过/真实失败。
    #[test]
    fn final_commit_failure_after_preflight_is_visible() {
        let (cfg, dir) = unique_gate("commitfail");
        let mut runs = 0u32;
        let report = perform_clean_gated(
            REDUCT_MASK_DEFAULT,
            CleanOrigin::Auto,
            &cfg,
            || clock(7_000_000, 1_800_000_000),
            |_| {
                runs += 1;
                // 模拟：预检已通过、内核步骤确实执行成功后，落盘前目标目录变得不可用（被普通文件占位）。
                let _ = fs::remove_dir_all(&dir);
                fs::write(&dir, b"blocker").unwrap();
                vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
            },
        );
        assert_eq!(report.skip_reason, None, "内核步骤已真实执行，不得伪报为跳过");
        assert_eq!(report.steps.len(), 1);
        assert!(report.steps[0].ok);
        assert!(report.state_available, "预检当时共享状态可用");
        assert!(!report.state_recorded, "末次提交失败必须如实反映在 state_recorded");
        assert!(report.state_write_failed(), "state_write_failed() 应显式可见");
        assert_eq!(runs, 1);
        // 后续 Auto 到达：因为上轮没写成成功时刻，不得把它当“刚清过”压制；但此时状态路径被占仍会 StateUnavailable。
        let after = perform_clean_gated(
            REDUCT_WORKINGSET,
            CleanOrigin::Auto,
            &cfg,
            || clock(7_000_100, 1_800_000_000),
            |_| {
                runs += 1;
                vec![]
            },
        );
        assert_ne!(after.skip_reason, Some(KernelSkipReason::RecentlyCleaned), "失败提交不得留下可压制下一轮的成功时间");
        assert_eq!(after.skip_reason, Some(KernelSkipReason::StateUnavailable));
        assert_eq!(runs, 1);
        // 移除占位文件后，Manual 仍可执行并原子建立新状态 → 恢复 Auto 去重。
        let _ = fs::remove_file(&dir);
        let manual = perform_clean_gated(
            REDUCT_WORKINGSET,
            CleanOrigin::Manual,
            &cfg,
            || clock(7_000_200, 1_800_000_000),
            |_| {
                runs += 1;
                vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
            },
        );
        assert_eq!(manual.skip_reason, None);
        assert!(manual.state_recorded);
        assert_eq!(runs, 2);
        let auto_after = perform_clean_gated(
            REDUCT_MASK_DEFAULT,
            CleanOrigin::Auto,
            &cfg,
            || clock(7_000_250, 1_800_000_000),
            |_| {
                runs += 1;
                vec![]
            },
        );
        assert_eq!(auto_after.skip_reason, Some(KernelSkipReason::RecentlyCleaned));
        assert_eq!(auto_after.last_clean_age_ms, Some(50));
        assert_eq!(runs, 2);
        let _ = fs::remove_dir_all(&dir);
    }

    /// 首次无状态 → 首次成功建立记录；连续第二次成功原子替换同一状态文件为新结束时刻，无临时文件残留。
    #[test]
    fn consecutive_successes_atomically_replace_state_record() {
        let (cfg, dir) = unique_gate("replace");
        assert!(!dir.exists() && !tstate(&cfg).exists(), "首次运行前应无状态目录与状态文件");
        let tick = AtomicU64::new(9_000_000);
        let unix = AtomicU64::new(1_800_000_000);
        let now = || clock(tick.load(Ordering::SeqCst), unix.load(Ordering::SeqCst));
        let runs = AtomicU32::new(0);
        let first = perform_clean_gated(REDUCT_MASK_DEFAULT, CleanOrigin::Auto, &cfg, &now, |_| {
            runs.fetch_add(1, Ordering::SeqCst);
            tick.fetch_add(100, Ordering::SeqCst);
            vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
        });
        assert_eq!(first.skip_reason, None);
        assert!(first.state_available && first.state_recorded);
        assert_eq!(state_preflight(tstate(&cfg)).unwrap().unwrap().end_tick_ms, 9_000_100);
        // 冷却窗满后第二轮成功：同一路径原子替换为新结束时刻（开始 9_030_100 + 执行 250ms）。
        tick.store(9_000_100 + AUTO_KERNEL_DEDUP_WINDOW_MS, Ordering::SeqCst);
        let second = perform_clean_gated(REDUCT_MASK_DEFAULT, CleanOrigin::Auto, &cfg, &now, |_| {
            runs.fetch_add(1, Ordering::SeqCst);
            tick.fetch_add(250, Ordering::SeqCst);
            vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
        });
        assert_eq!(second.skip_reason, None);
        assert!(second.state_recorded);
        assert_eq!(runs.load(Ordering::SeqCst), 2);
        let rec = state_preflight(tstate(&cfg)).unwrap().unwrap();
        assert_eq!(rec, StateRecord { end_tick_ms: 9_030_350, end_unix_secs: 1_800_000_000 });
        let mut names: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["gate.state".to_string()], "原子替换后目录只应有最终状态文件，无临时残留");
        // 第三次到达距第二次结束仅 1ms → 被新记录挡住（证明替换后的记录生效）。
        tick.store(9_030_350 + 1, Ordering::SeqCst);
        let third = perform_clean_gated(REDUCT_MASK_DEFAULT, CleanOrigin::Auto, &cfg, &now, |_| {
            runs.fetch_add(1, Ordering::SeqCst);
            vec![]
        });
        assert_eq!(third.skip_reason, Some(KernelSkipReason::RecentlyCleaned));
        assert_eq!(third.last_clean_age_ms, Some(1));
        assert_eq!(runs.load(Ordering::SeqCst), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    /// 生产共享状态路径无法可信定位（None）时：Auto 必须 fail-closed 报告 StateUnavailable；
    /// Manual 仍在互斥保护下执行（状态不可用只影响记录，不阻止手动、不伪报成功记录）。
    #[test]
    fn missing_state_path_fails_closed_for_auto_only() {
        let (cfg, dir) = unique_gate("nopath");
        let cfg_none = GateConfig {
            mutex_name: cfg.mutex_name,
            state_path: None,
            dedup_window_ms: AUTO_KERNEL_DEDUP_WINDOW_MS,
        };
        let mut runs = 0u32;
        let auto_blocked = perform_clean_gated(
            REDUCT_MASK_DEFAULT,
            CleanOrigin::Auto,
            &cfg_none,
            || clock(8_000_000, 1_800_000_000),
            |_| {
                runs += 1;
                vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
            },
        );
        assert_eq!(auto_blocked.skip_reason, Some(KernelSkipReason::StateUnavailable));
        assert_eq!(auto_blocked.skipped_regions, REDUCT_MASK_DEFAULT.count_ones());
        assert!(auto_blocked.steps.is_empty());
        assert_eq!(runs, 0, "无状态路径时 Auto 不得静默放行");
        let manual = perform_clean_gated(
            REDUCT_WORKINGSET,
            CleanOrigin::Manual,
            &cfg_none,
            || clock(8_000_100, 1_800_000_000),
            |_| {
                runs += 1;
                vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
            },
        );
        assert_eq!(manual.skip_reason, None, "无状态路径不得阻止手动清理");
        assert_eq!(manual.steps.len(), 1);
        assert_eq!(runs, 1);
        assert!(!manual.state_available && !manual.state_recorded);
        assert!(manual.state_write_failed());
        assert!(!dir.exists(), "本用例不触碰任何文件系统状态路径");
    }

    // ── 首轮返修回归（task-4 rev5）：判定时刻必须在“取得互斥 + 读完共享记录”之后采样 ──

    /// 从当前线程探测测试互斥体是否正被另一线程持有：能立刻取得→未被持有(false)；WAIT_TIMEOUT→被持有(true)。
    fn probe_mutex_held_by_other(name: &str) -> bool {
        let wide = crate::proc_util::wide(name);
        // SAFETY: wide 以 NUL 结尾；只用测试专用 Local\ 名字；超时 0 不等待；未取得所有权时绝不调用 ReleaseMutex。
        unsafe {
            let h = CreateMutexW(ptr::null(), 0, wide.as_ptr());
            if h.is_null() {
                return false;
            }
            let w = WaitForSingleObject(h, 0);
            if w == WAIT_OBJECT_0 || w == WAIT_ABANDONED {
                let _ = ReleaseMutex(h);
                let _ = CloseHandle(h);
                false
            } else {
                let _ = CloseHandle(h);
                w == WAIT_TIMEOUT
            }
        }
    }

    /// 确定性回归（不依赖线程竞速的随机时序）：
    /// 共享状态已有甲在 T1=1_000_400 成功结束的记录；乙的假时钟在“第一次读钟”处被通道暂停，主线程此时把时间推进到
    /// T2=1_000_410 再放行（模拟：乙在 T0 读钟后被抢占，甲完成写入并释放，乙直到 T2 才继续）。
    /// 主线程用互斥体探针判别乙第一次读钟时是否已持锁：
    ///   · 修前逻辑：start_clock 在取锁前采样 → 探针可取得互斥体 → 返回抢占前的旧值 T0；随后读到甲写入的 T1，
    ///     trustworthy_age_ms 的 checked_sub(T1) 得 None → 被当作“陈旧记录” → 乙重复执行内核步骤(runs_b=1) → 本测试失败。
    ///   · 修后逻辑：判定时刻在持锁并读完记录之后才 now() → 探针见互斥体被乙持有 → 返回 T2；age=T2-T1=10ms
    ///     < 30_000 → RecentlyCleaned 跳过，乙的执行器零调用（runs_b=0）→ 本测试通过。
    #[test]
    fn regression_judgment_clock_is_sampled_after_lock_and_state_read() {
        let (cfg, dir) = unique_gate("judge-clock-regression");
        fs::create_dir_all(&dir).unwrap();
        const T0: u64 = 1_000_000; // 乙若在拿锁前读钟，会读到被抢占前的旧值
        const T1: u64 = 1_000_400; // 甲已成功结束并写入共享记录的结束时刻
        const T2: u64 = 1_000_410; // 乙真正拿到锁并读完记录之后的时刻（甲已完成并释放）
        const UNIX: u64 = 1_800_000_000;
        assert!(state_write_atomic(
            tstate(&cfg),
            StateRecord { end_tick_ms: T1, end_unix_secs: UNIX }
        ));
        let tick = Arc::new(AtomicU64::new(T0));
        let first_call = Arc::new(AtomicBool::new(false));
        let return_post = Arc::new(AtomicBool::new(false));
        let runs_b = Arc::new(AtomicU32::new(0));
        let (hit_tx, hit_rx) = mpsc::channel::<()>();
        let (resume_tx, resume_rx) = mpsc::channel::<()>();
        let cfg_b = cfg.clone();
        let tick_b = Arc::clone(&tick);
        let first_b = Arc::clone(&first_call);
        let post_b = Arc::clone(&return_post);
        let runs_b_b = Arc::clone(&runs_b);
        let b = thread::spawn(move || {
            let now_b = move || -> GateClock {
                if !first_b.swap(true, Ordering::SeqCst) {
                    let pre = tick_b.load(Ordering::SeqCst);
                    hit_tx.send(()).unwrap();
                    resume_rx.recv_timeout(Duration::from_secs(10)).expect("乙的读钟应被放行");
                    if post_b.load(Ordering::SeqCst) {
                        clock(tick_b.load(Ordering::SeqCst), UNIX)
                    } else {
                        clock(pre, UNIX)
                    }
                } else {
                    clock(tick_b.load(Ordering::SeqCst), UNIX)
                }
            };
            perform_clean_gated(REDUCT_WORKINGSET, CleanOrigin::Auto, &cfg_b, now_b, |_| {
                runs_b_b.fetch_add(1, Ordering::SeqCst);
                vec![StepResult { region: Region::WorkingSet, status: 0, ok: true }]
            })
        });
        hit_rx.recv_timeout(Duration::from_secs(10)).expect("乙应在第一次读钟处暂停");
        // 修前：乙尚未拿锁即可读钟 → 探针能取得互斥体(false)；修后：乙已持锁并读完记录才读钟 → 探针超时(true)。
        let held_when_clocked = probe_mutex_held_by_other(cfg.mutex_name);
        return_post.store(held_when_clocked, Ordering::SeqCst);
        tick.store(T2, Ordering::SeqCst);
        resume_tx.send(()).unwrap();
        let report_b = b.join().unwrap();
        if held_when_clocked {
            // 修后路径：判断用 T2 取自“持锁 + 读完记录”之后；距甲的成功结束 T1 仅 10ms → 必跳过，零调用。
            assert_eq!(report_b.skip_reason, Some(KernelSkipReason::RecentlyCleaned));
            assert_eq!(report_b.last_clean_age_ms, Some(T2 - T1));
            assert!(report_b.steps.is_empty(), "第二执行器不得产生任何步骤");
            assert_eq!(runs_b.load(Ordering::SeqCst), 0, "修后第二执行器必须零调用内核步骤");
            assert_eq!(
                state_preflight(tstate(&cfg)).unwrap().unwrap().end_tick_ms,
                T1,
                "跳过不得改写甲的成功记录"
            );
        } else {
            // 修前路径（取锁前采时）：旧逻辑把甲刚写入的 T1 误判为陈旧而重复清理；此断言在修前快照上必然失败。
            assert_eq!(
                report_b.skip_reason,
                Some(KernelSkipReason::RecentlyCleaned),
                "旧逻辑在拿锁前采时，把甲刚写入的 T1 记录误判为陈旧并重复执行内核清理"
            );
            assert_eq!(runs_b.load(Ordering::SeqCst), 0, "修后第二执行器必须零调用内核步骤");
        }
        let _ = fs::remove_dir_all(&dir);
    }
    /// 状态文件读取限长（24B 合法 + 最多多读 1B 识别超长）：25B 尾部垃圾与 1 MiB 大文件一律判损坏，
    /// 不按文件大小分配/读取整文件，也不把“魔数碰巧正确但超长”的文件当有效记录。
    #[test]
    fn state_read_is_length_limited() {
        let (cfg, dir) = unique_gate("readlimit");
        fs::create_dir_all(&dir).unwrap();
        assert!(state_write_atomic(
            tstate(&cfg),
            StateRecord { end_tick_ms: 77, end_unix_secs: 1_700_000_000 }
        ));
        assert_eq!(
            state_preflight(tstate(&cfg)).unwrap(),
            Some(StateRecord { end_tick_ms: 77, end_unix_secs: 1_700_000_000 }),
            "合法 24B 应正常解析"
        );
        // 合法 24B + 1 字节尾部垃圾 → 25B → 判损坏
        let mut valid_plus_tail = fs::read(tstate(&cfg)).unwrap();
        assert_eq!(valid_plus_tail.len(), GATE_STATE_LEN);
        valid_plus_tail.push(b'X');
        fs::write(tstate(&cfg), &valid_plus_tail).unwrap();
        assert!(state_preflight(tstate(&cfg)).is_err(), "25B（合法 24B+1B 尾随垃圾）必须判损坏");
        // 1 MiB 全 'A' 垃圾 → 判损坏
        fs::write(tstate(&cfg), vec![b'A'; 1024 * 1024]).unwrap();
        assert!(state_preflight(tstate(&cfg)).is_err(), "1 MiB 垃圾文件必须判损坏");
        // 1 MiB 但合法魔数开头 → 仍判损坏（长度上限优先于魔数）
        let mut huge_magic = b"MTKGATE1".to_vec();
        huge_magic.extend_from_slice(&vec![b'B'; 1024 * 1024]);
        fs::write(tstate(&cfg), &huge_magic).unwrap();
        assert!(state_preflight(tstate(&cfg)).is_err(), "魔数正确但超长的文件仍必须判损坏");
        assert_eq!(
            fs::metadata(tstate(&cfg)).unwrap().len(),
            1024 * 1024 + 8,
            "判损坏的预检不应改写/截断超长文件"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// 临时文件清理边界：只有本次成功 create_new 出来的临时文件，才允许在 write/sync/rename 失败后清理。
    /// 预先存在的同名路径（他人/残留/被占）绝不能被删除、截断或覆盖。
    #[test]
    fn temp_file_cleanup_only_for_self_created_file() {
        let (cfg, dir) = unique_gate("tmpcleanup");
        fs::create_dir_all(&dir).unwrap();
        let state = tstate(&cfg).to_path_buf();
        let foreign = dir.join(".gate.state.tmp-selftest-preexisting");
        let sentinel = b"preexisting-foreign-temp-must-survive";
        fs::write(&foreign, sentinel).unwrap();
        // create_new 失败（同名路径已存在）→ 返回 false，绝不删除/改写既有文件，也不产生状态文件。
        assert!(!state_commit_atomic(
            &foreign,
            &state,
            StateRecord { end_tick_ms: 111, end_unix_secs: 1_800_000_000 }
        ));
        assert_eq!(fs::read(&foreign).unwrap(), sentinel, "非本次创建的临时路径绝不能被删除或覆盖");
        assert!(!state.exists(), "提交失败不得产生状态文件");
        // 本次成功创建临时文件，但 rename 目标不可替换（目标路径是已存在目录）→ 必须清理自己创建的那份临时文件。
        let blocked_target = dir.join("dest-is-dir");
        fs::create_dir_all(&blocked_target).unwrap();
        let own_tmp = dir.join(".gate.state.tmp-own-blocked");
        assert!(!state_commit_atomic(
            &own_tmp,
            &blocked_target,
            StateRecord { end_tick_ms: 222, end_unix_secs: 1_800_000_000 }
        ));
        assert!(!own_tmp.exists(), "本次成功创建的临时文件在提交失败后应被清理");
        assert!(blocked_target.is_dir(), "失败不得影响目标目录");
        // 正常路径：成功提交并替换已有状态文件，本次临时文件不残留，他人的预存在临时文件保持原样。
        fs::write(&state, b"old-content").unwrap();
        let own_ok = dir.join(".gate.state.tmp-own-ok");
        assert!(state_commit_atomic(
            &own_ok,
            &state,
            StateRecord { end_tick_ms: 333, end_unix_secs: 1_800_000_000 }
        ));
        assert!(!own_ok.exists());
        assert_eq!(
            state_preflight(&state).unwrap(),
            Some(StateRecord { end_tick_ms: 333, end_unix_secs: 1_800_000_000 })
        );
        assert_eq!(fs::read(&foreign).unwrap(), sentinel, "预存在临时路径全程保持原样");
        let mut names: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert!(
            !names.iter().any(|n| n == ".gate.state.tmp-own-blocked" || n == ".gate.state.tmp-own-ok"),
            "本次创建的临时文件不应残留: {names:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// 步骤归类计数（CLI 与统计同口径）：成功 / 真实失败 / 版本门控未支持三者互不相交；
    /// 覆盖“全部不支持”(exit 3 场景)、“无成功且真实失败”(exit 4 场景)、“部分成功”(保持 exit 0 兼容)与闸门跳过。
    #[test]
    fn kernel_tally_separates_success_failure_and_unsupported() {
        let ok = |region: Region| StepResult { region, status: 0, ok: true };
        let fail = |region: Region, status: i32| StepResult { region, status, ok: false };
        let unsup = |region: Region| StepResult { region, status: STATUS_NOT_SUPPORTED, ok: false };
        let with_steps = |steps: Vec<StepResult>| CleanReport { steps, ..CleanReport::default() };

        // 全部版本门控不支持：无任何实际成功、也没有真实失败 → CLI 走“全部不支持未执行”(exit 3)，不显示“已释放”。
        let all_unsup = with_steps(vec![unsup(Region::RegistryCache), unsup(Region::CombineMemoryLists)]);
        assert_eq!(all_unsup.tally(), KernelStepTally { ok: 0, failed: 0, unsupported: 2 });
        // 全真实失败：无成功、failed>0 → CLI 走“未成功/真实失败”(exit 4)。
        let all_fail = with_steps(vec![
            fail(Region::WorkingSet, 0xC000_0022u32 as i32),
            fail(Region::SystemFileCache, 0xC000_0062u32 as i32),
        ]);
        assert_eq!(all_fail.tally(), KernelStepTally { ok: 0, failed: 2, unsupported: 0 });
        // 真实失败 + 版本不支持混合且无成功：真实失败优先(exit 4)；不支持项不得被算成失败，也不得把整轮说成不支持。
        let fail_plus_unsup = with_steps(vec![
            fail(Region::WorkingSet, 0xC000_0062u32 as i32),
            unsup(Region::RegistryCache),
        ]);
        assert_eq!(fail_plus_unsup.tally(), KernelStepTally { ok: 0, failed: 1, unsupported: 1 });
        // 部分成功：ok>0 → CLI 保持“已释放”展示与退出码 0 兼容；同时真实失败/不支持仍分别可见。
        let partial = with_steps(vec![
            ok(Region::WorkingSet),
            fail(Region::RegistryCache, 0xC000_0062u32 as i32),
            unsup(Region::CombineMemoryLists),
        ]);
        assert_eq!(partial.tally(), KernelStepTally { ok: 1, failed: 1, unsupported: 1 });
        // 全部成功。
        let all_ok = with_steps(vec![ok(Region::WorkingSet), ok(Region::SystemFileCache)]);
        assert_eq!(all_ok.tally(), KernelStepTally { ok: 2, failed: 0, unsupported: 0 });
        // 闸门跳过：steps 为空 → 三项皆 0，不冒充成功也不记真实失败；未执行区域由 skipped_regions 单列。
        let skipped = CleanReport {
            skipped_regions: 6,
            skip_reason: Some(KernelSkipReason::Busy),
            ..CleanReport::default()
        };
        assert_eq!(skipped.tally(), KernelStepTally::default());
        assert!(skipped.was_skipped());
        assert!(!skipped.state_write_failed(), "跳过不得被当成写入失败或已执行");
        // 无有效掩码/空步骤：同样三项皆 0，且不是跳过。
        let empty = CleanReport::default();
        assert_eq!(empty.tally(), KernelStepTally::default());
        assert!(!empty.was_skipped());
    }

}


