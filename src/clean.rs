//! Windows 系统内存区域清理引擎
//! 对齐上游 main.c `_app_memoryclean` / `_app_flushvolumecache` 的清理步骤。
//! 本模块不做权限判断、不弹窗、不读配置；这些由调用方（main / ui）负责。

use core::ffi::c_void;
use std::mem::size_of;
use std::ptr;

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

#[derive(Debug, Clone, Default)]
pub struct CleanReport {
    pub steps: Vec<StepResult>,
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
/// STATUS_NOT_SUPPORTED：本步骤被官方版本门控拦下（未发起系统调用）
const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BBu32 as i32;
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

/// 对只读/未就绪/锁定（如 BitLocker 锁定卷、空光驱）的卷错误视为非致命跳过，不因单个不可写卷把整步判失败。
fn is_skippable_volume_error(status: i32) -> bool {
    const STATUS_INVALID_DEVICE_REQUEST: i32 = 0xC000_0010u32 as i32;
    const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
    const STATUS_NO_MEDIA_IN_DEVICE: i32 = 0xC000_0013u32 as i32;
    const STATUS_MEDIA_WRITE_PROTECTED: i32 = 0xC000_00A2u32 as i32;
    const STATUS_DEVICE_NOT_READY: i32 = 0xC000_00A3u32 as i32;
    const STATUS_FVE_LOCKED_VOLUME: i32 = 0xC021_0000u32 as i32;
    matches!(
        status,
        STATUS_INVALID_DEVICE_REQUEST
            | STATUS_ACCESS_DENIED
            | STATUS_NO_MEDIA_IN_DEVICE
            | STATUS_MEDIA_WRITE_PROTECTED
            | STATUS_DEVICE_NOT_READY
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

/// 执行 mask 指定的清理步骤。步骤顺序与上游 `_app_memoryclean` 一致：
/// WorkingSet → SystemFileCache → ModifiedFileCache → ModifiedList → StandbyList
/// → StandbyPriority0List → RegistryCache → CombineMemoryLists。
///
/// 版本门控（与上游一致：不满足时不发起系统调用）：
/// - RegistryCache 需 Win8.1+；CombineMemoryLists 需 Win10+。
/// - 被门控拦下的步骤仍记入 steps，状态为 STATUS_NOT_SUPPORTED、ok = false，
///   调用方可据此区分「未执行」与「内核拒绝」（如 STATUS_PRIVILEGE_NOT_HELD）。
///
/// 每一步独立执行：某步失败不中断后续步骤（上游亦如此，仅记录错误日志）。
pub fn perform_clean(mask: u32) -> CleanReport {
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
    CleanReport { steps }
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
        assert!(is_skippable_volume_error(0xC000_0022u32 as i32)); // ACCESS_DENIED
        assert!(is_skippable_volume_error(0xC000_00A2u32 as i32)); // MEDIA_WRITE_PROTECTED
        assert!(is_skippable_volume_error(0xC000_00A3u32 as i32)); // DEVICE_NOT_READY
        assert!(is_skippable_volume_error(0xC021_0000u32 as i32)); // FVE_LOCKED_VOLUME
        assert!(!is_skippable_volume_error(0xC000_0001u32 as i32)); // UNSUCCESSFUL
    }
}
