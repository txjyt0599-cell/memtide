//! 只读进程遥测与工作集分类采集
//!
//! 供规则决策引擎、EcoQoS 节流模块与 Agent 接口读取的只读进程快照。
//! 约定：采样不修改任何进程状态；`Sampler` 保存上次 CPU 时间与 `creation_time`（防 PID 复用）
//! 用于计算 `cpu_percent` / `idle_seconds`。
//!
//! 防抖与时钟粒度：Windows `GetProcessTimes` 按 ~15.6 ms 时钟滴答更新；若连续两次 `sample()`
//! 间隔 `< 50 ms`，不覆盖已有 `cpu_percent` 与 `last_cpu_100ns` 基线，防止毫秒内双采样把满载进程误判为 0%。

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::ptr;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::HANDLE;

use crate::proc_util::{
    foreground_process, list_process_entries, open_query_limited, query_image_path,
    query_io_transfer_bytes, query_memory_counters, query_process_times, session_id_for_pid,
    unix_ms,
};

// NtQueryInformationProcess 为 ntdll 导出；ProcessCommandLineInformation = 60（Win8.1+）。
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;
const MAX_CMDLINE_BYTES: u32 = 64 * 1024;
/// 两次 CPU 差值计算的最小墙上间隔（大于 Windows ~15.6 ms 时钟滴答，避免抖动/假零）
const MIN_CPU_DELTA_MS: u64 = 50;
/// 允许累计连续空闲的最大单拍间隔（修复 P2-09：防止托盘暂停采样几分钟后把整段未观测窗口误计为空闲）
const MAX_IDLE_CREDIT_WINDOW_MS: u64 = 5_000;
/// 超过该间隔视为采样中断，重置历史空闲累计而非沿用过期的旧空闲时长
const IDLE_RESET_GAP_MS: u64 = 15_000;
/// I/O 活跃阈值（256 KiB/s，用于捕捉低 CPU 下的 GPU/ROCm/模型流式 IOCTL 推理）
const IO_ACTIVE_BYTES_PER_SEC: u64 = 256 * 1024;
/// 单拍私有提交显著增长阈值（4 MiB，视为正在分配张量/缓存而非真正空闲）
const PRIVATE_GROWTH_ACTIVE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe: String,
    pub cmdline: String,
    pub session_id: u32,
    /// 进程创建时间（FILETIME 100ns），用于防止 PID 复用导致的 TOCTOU 与空闲计时串味
    #[serde(default)]
    pub creation_time: u64,
    /// 工作集（物理驻留）字节
    pub ws_bytes: u64,
    /// 私有工作集字节（PROCESS_MEMORY_COUNTERS_EX2.PrivateWorkingSetSize）
    pub private_ws_bytes: u64,
    /// 共享/文件后备工作集近似字节：ws_bytes - private_ws_bytes
    pub shared_ws_bytes: u64,
    /// 私有提交字节（PrivateUsage）
    pub private_bytes: u64,
    /// 区间 CPU 占用：整机百分比 0..=100
    pub cpu_percent: f32,
    /// 连续低于 CpuBusyPercent 且无显著 I/O/内存增长的累计秒数
    pub idle_seconds: u64,
    /// 区间 I/O 传输速率（字节/秒，含设备 IOCTL 传输）
    #[serde(default)]
    pub io_bytes_per_sec: u64,
    /// 是否存在显著 I/O 吞吐或私有内存快速增长（辅助识别低 CPU 的 GPU/ROCm 推理负载）
    #[serde(default)]
    pub io_active: bool,
    /// 累计缺页计数
    #[serde(default)]
    pub page_faults: u32,
    pub is_foreground: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Inventory {
    pub timestamp_ms: u64,
    pub processes: Vec<ProcInfo>,
    pub foreground_pid: Option<u32>,
    pub physical_percent: f32,
    pub physical_used_bytes: u64,
    pub physical_total_bytes: u64,
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

/// 单个 PID 的跨采样状态（含 creation_time，PID 复用时自动重置基线）。
#[derive(Debug, Clone, Default)]
struct PidState {
    creation_time: u64,
    last_cpu_100ns: Option<u64>,
    last_cpu_percent: f32,
    last_io_bytes: Option<u64>,
    last_io_bps: u64,
    last_io_active: bool,
    last_private_bytes: Option<u64>,
    idle_ms: u64,
}

/// 采样器：首次 `sample()` 只建立 CPU 基线（cpu_percent=0）；后续间隔 >= 50ms 计算区间差值。
pub struct Sampler {
    busy_percent: f32,
    cpu_count: f64,
    start: Instant,
    last_tick_ms: Option<u64>,
    states: HashMap<u32, PidState>,
}

impl Default for Sampler {
    fn default() -> Self {
        Self::new()
    }
}

impl Sampler {
    pub fn new() -> Self {
        Self::with_busy_percent(3.0)
    }

    pub fn with_busy_percent(busy_percent: f32) -> Self {
        let busy = if busy_percent.is_finite() && busy_percent >= 0.0 {
            busy_percent
        } else {
            3.0
        };
        let cpu_count = std::thread::available_parallelism()
            .map(|n| n.get() as f64)
            .unwrap_or(1.0)
            .max(1.0);
        Sampler {
            busy_percent: busy,
            cpu_count,
            start: Instant::now(),
            last_tick_ms: None,
            states: HashMap::new(),
        }
    }

    pub fn set_busy_percent(&mut self, busy_percent: f32) {
        if busy_percent.is_finite() && busy_percent >= 0.0 {
            self.busy_percent = busy_percent;
        }
    }

    /// 采集一次只读快照。任何底层调用失败都降级为字段缺省/空串，不 panic、不阻塞。
    pub fn sample(&mut self) -> Inventory {
        let tick_ms = self.start.elapsed().as_millis() as u64;
        let wall_delta_ms = self.last_tick_ms.map_or(0, |last| tick_ms.saturating_sub(last));
        // 若距上次采样不足 MIN_CPU_DELTA_MS，不更新 CPU 基线时间戳，避免 15.6ms 滴答导致假 0%
        let enough_window = self.last_tick_ms.is_none() || wall_delta_ms >= MIN_CPU_DELTA_MS;
        if enough_window {
            self.last_tick_ms = Some(tick_ms);
        }

        let fg = foreground_process().map(|(pid, _)| pid);
        let mem = crate::sysinfo::memory_info();

        let snap = list_process_entries();
        let mut processes: Vec<ProcInfo> = Vec::with_capacity(snap.len());
        let mut seen: HashSet<u32> = HashSet::with_capacity(snap.len());

        for (pid, ppid, name) in snap {
            seen.insert(pid);
            let handle = open_query_limited(pid);

            let (exe, cmdline, memc, times, io_total) = match &handle {
                Some(h) => (
                    query_image_path(h.0),
                    query_command_line(h.0),
                    query_memory_counters(h.0),
                    query_process_times(h.0),
                    query_io_transfer_bytes(h.0),
                ),
                None => (String::new(), String::new(), None, None, None),
            };
            drop(handle);

            let session_id = session_id_for_pid(pid).unwrap_or(0);
            let creation_time = times.map_or(0, |t| t.creation_100ns);
            let cpu_100ns = times.map(|t| t.cpu_100ns);
            let (ws, private_ws, private_bytes, page_faults) = match memc {
                Some(m) => (m.ws, m.private_ws, m.private_bytes, m.page_faults),
                None => (0, 0, 0, 0),
            };

            let state = self.states.entry(pid).or_default();
            // PID 复用检测：creation_time 变了则丢弃旧进程的空闲、CPU 与 I/O 历史
            if creation_time != 0 && state.creation_time != 0 && state.creation_time != creation_time {
                state.last_cpu_100ns = None;
                state.last_cpu_percent = 0.0;
                state.last_io_bytes = None;
                state.last_io_bps = 0;
                state.last_io_active = false;
                state.last_private_bytes = None;
                state.idle_ms = 0;
            }
            if creation_time != 0 {
                state.creation_time = creation_time;
            }

            let (io_bytes_per_sec, io_active) = if enough_window && wall_delta_ms >= MIN_CPU_DELTA_MS {
                let bps = match (io_total, state.last_io_bytes) {
                    (Some(cur), Some(prev)) => {
                        let delta = cur.saturating_sub(prev);
                        delta.saturating_mul(1000) / wall_delta_ms.max(1)
                    }
                    _ => 0,
                };
                let priv_growing = state
                    .last_private_bytes
                    .is_some_and(|prev| private_bytes.saturating_sub(prev) >= PRIVATE_GROWTH_ACTIVE_BYTES);
                if let Some(cur) = io_total {
                    state.last_io_bytes = Some(cur);
                }
                state.last_private_bytes = Some(private_bytes);
                let active = (wall_delta_ms <= MAX_IDLE_CREDIT_WINDOW_MS && bps >= IO_ACTIVE_BYTES_PER_SEC)
                    || (wall_delta_ms <= MAX_IDLE_CREDIT_WINDOW_MS && priv_growing);
                state.last_io_bps = bps;
                state.last_io_active = active;
                (bps, active)
            } else {
                if state.last_io_bytes.is_none() {
                    state.last_io_bytes = io_total;
                }
                if state.last_private_bytes.is_none() {
                    state.last_private_bytes = Some(private_bytes);
                }
                (state.last_io_bps, state.last_io_active)
            };

            let cpu_percent = match (cpu_100ns, state.last_cpu_100ns) {
                (Some(now_cpu), Some(prev_cpu)) if enough_window && wall_delta_ms >= MIN_CPU_DELTA_MS => {
                    let delta_cpu = now_cpu.saturating_sub(prev_cpu);
                    let pct = cpu_percent_from(delta_cpu, wall_delta_ms, self.cpu_count);
                    if wall_delta_ms > IDLE_RESET_GAP_MS {
                        // 长时间未采样后重连：绝不把整段未观测窗口当成连续空闲（修复 P2-09）
                        state.idle_ms = 0;
                    } else if wall_delta_ms <= MAX_IDLE_CREDIT_WINDOW_MS {
                        if pct < self.busy_percent && !io_active {
                            state.idle_ms = state.idle_ms.saturating_add(wall_delta_ms);
                        } else {
                            state.idle_ms = 0;
                        }
                    } else if pct >= self.busy_percent {
                        state.idle_ms = 0;
                    }
                    state.last_cpu_100ns = Some(now_cpu);
                    state.last_cpu_percent = pct;
                    pct
                }
                (Some(_), Some(_)) => {
                    // 短间隔重采样：沿用上一帧 CPU 与空闲累计，不改基线
                    state.last_cpu_percent
                }
                (Some(now_cpu), None) => {
                    // 首次建立基线：不把未知历史当空闲
                    state.last_cpu_100ns = Some(now_cpu);
                    state.last_cpu_percent = 0.0;
                    state.idle_ms = 0;
                    0.0
                }
                (None, _) => {
                    state.idle_ms = 0;
                    state.last_cpu_100ns = None;
                    state.last_cpu_percent = 0.0;
                    0.0
                }
            };
            let idle_seconds = state.idle_ms / 1000;
            let shared_ws = ws.saturating_sub(private_ws);

            processes.push(ProcInfo {
                pid,
                ppid,
                name,
                exe,
                cmdline,
                session_id,
                creation_time,
                ws_bytes: ws,
                private_ws_bytes: private_ws,
                shared_ws_bytes: shared_ws,
                private_bytes,
                cpu_percent,
                idle_seconds,
                io_bytes_per_sec,
                io_active,
                page_faults,
                is_foreground: fg == Some(pid),
            });
        }

        // O(N) 清理已退出 PID 的历史，容量严重富余时收缩堆占用
        self.states.retain(|pid, _| seen.contains(pid));
        if self.states.capacity() > self.states.len().saturating_mul(2) + 128 {
            self.states.shrink_to_fit();
        }

        Inventory {
            timestamp_ms: unix_ms(),
            processes,
            foreground_pid: fg,
            physical_percent: mem.physical_memory.percent as f32,
            physical_used_bytes: mem.physical_memory.used_bytes,
            physical_total_bytes: mem.physical_memory.total_bytes,
        }
    }
}

/// CPU 百分比：delta_cpu（100ns 单位）/ 墙上毫秒 / 逻辑 CPU 数换算成整机百分比（0..=100）。
fn cpu_percent_from(delta_cpu_100ns: u64, wall_delta_ms: u64, cpu_count: f64) -> f32 {
    if wall_delta_ms == 0 || !cpu_count.is_finite() || cpu_count <= 0.0 {
        return 0.0;
    }
    let cpu_ms = delta_cpu_100ns as f64 / 10_000.0;
    let pct = (cpu_ms / wall_delta_ms as f64) * 100.0 / cpu_count;
    if !pct.is_finite() {
        return 0.0;
    }
    (pct.clamp(0.0, 100.0) * 100.0).round() as f32 / 100.0
}

/// 通过 NtQueryInformationProcess(ProcessCommandLineInformation=60) 取命令行（Win8.1+）。
fn query_command_line(handle: HANDLE) -> String {
    let mut needed: u32 = 0;
    // SAFETY: 先以 NULL/0 探测所需长度。
    let first = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    let cap: usize = if needed > 0 {
        if needed > MAX_CMDLINE_BYTES {
            return String::new();
        }
        needed as usize
    } else if first >= 0 {
        return String::new();
    } else if first == STATUS_INFO_LENGTH_MISMATCH || first == STATUS_BUFFER_TOO_SMALL {
        4096
    } else {
        return String::new();
    };
    let mut buffer: Vec<u64> = vec![0u64; cap.div_ceil(8)];
    let bytes = buffer.len() * 8;
    let mut returned: u32 = 0;
    // SAFETY: buffer 至少 bytes 字节且 8 字节对齐。
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            buffer.as_mut_ptr() as *mut c_void,
            bytes as u32,
            &mut returned,
        )
    };
    if status < 0 {
        return String::new();
    }
    let base = buffer.as_ptr() as *const u8;
    // SAFETY: buffer 至少容纳一个 UNICODE_STRING。
    let us = unsafe { ptr::read_unaligned(base as *const UnicodeString) };
    let str_len = us.length as usize;
    if str_len == 0 || !str_len.is_multiple_of(2) || us.buffer.is_null() {
        return String::new();
    }
    let start = us.buffer as usize;
    let base_usize = base as usize;
    let in_range = start >= base_usize
        && start.checked_add(str_len).is_some_and(|end| end <= base_usize + bytes);
    if !in_range {
        return String::new();
    }
    // SAFETY: start..start+str_len 已校验落在本缓冲内。
    let slice = unsafe { std::slice::from_raw_parts(us.buffer, str_len / 2) };
    String::from_utf16_lossy(slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc_util::file_name_of;

    #[test]
    fn cpu_percent_is_machine_wide_and_clamped() {
        let pct = cpu_percent_from(10_000_000, 1000, 4.0);
        assert!((pct - 25.0).abs() < 1e-3, "pct={pct}");
        let pct = cpu_percent_from(50_000_000 / 100 * 2, 1000, 4.0);
        assert!((0.0..=100.0).contains(&pct));
        let pct = cpu_percent_from(40_000_000, 1000, 4.0);
        assert_eq!(pct, 100.0);
        assert_eq!(cpu_percent_from(10_000_000, 0, 4.0), 0.0);
        assert_eq!(cpu_percent_from(10_000_000, 1000, 0.0), 0.0);
        assert_eq!(cpu_percent_from(0, 1000, 8.0), 0.0);
    }

    #[test]
    fn cpu_percent_matches_expected_fraction() {
        let pct = cpu_percent_from(1_250_000, 500, 16.0);
        assert!((pct - 1.56).abs() < 1e-3, "pct={pct}");
    }

    #[test]
    fn file_name_of_handles_windows_and_forward_slashes() {
        assert_eq!(file_name_of(r"C:\Windows\System32\ApplicationFrameHost.exe"), "ApplicationFrameHost.exe");
        assert_eq!(file_name_of(r"D:/ComfyUI/python_embeded/python.exe"), "python.exe");
        assert_eq!(file_name_of("python.exe"), "python.exe");
        assert_eq!(file_name_of(""), "");
    }

    #[test]
    fn sampler_read_only_smoke_and_short_interval_preserves_cpu() {
        let mut s = Sampler::new();
        let inv1 = s.sample();
        assert!(!inv1.processes.is_empty());
        let me = std::process::id();
        let self_proc = inv1.processes.iter().find(|p| p.pid == me).expect("快照里应包含自身进程");
        assert!(self_proc.ws_bytes > 0);
        assert!(self_proc.creation_time > 0, "应采集 creation_time 用于防 PID 复用");
        assert!(self_proc.private_ws_bytes <= self_proc.ws_bytes);
        assert_eq!(self_proc.shared_ws_bytes, self_proc.ws_bytes - self_proc.private_ws_bytes);
        assert!(inv1.processes.iter().all(|p| p.cpu_percent == 0.0 && p.idle_seconds == 0));

        // 注入上一次非零 CPU 并在 <50ms 内再次采样：不得被重置为 0
        if let Some(st) = s.states.get_mut(&me) {
            st.last_cpu_percent = 42.5;
            st.idle_ms = 5000;
        }
        let inv2 = s.sample();
        let p2 = inv2.processes.iter().find(|p| p.pid == me).unwrap();
        assert_eq!(p2.cpu_percent, 42.5, "短间隔采样应保留上一次 cpu_percent");
        assert_eq!(p2.idle_seconds, 5, "短间隔采样应保留 idle_seconds");

        // 模拟 PID 复用：把状态表里的 creation_time 改成不同值，再采样应清零 idle_ms
        if let Some(st) = s.states.get_mut(&me) {
            st.creation_time = 1;
            st.idle_ms = 99_000;
        }
        let inv3 = s.sample();
        let p3 = inv3.processes.iter().find(|p| p.pid == me).unwrap();
        assert_eq!(p3.idle_seconds, 0, "PID 复用（creation_time 变化）必须清零 idle_seconds");
    }
}
