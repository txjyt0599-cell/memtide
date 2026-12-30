//! MemTide 运行日志（轻量 UTF-8 行格式）
//!
//! - 便携模式写到 `<exe目录>\memtide.log`，否则 `%APPDATA%\MemTide\memtide.log`（首次写入创建目录）；
//! - `info(msg)` / `error(msg)` 追加一行 `[本地时间] level msg`（UTF-8），写入失败静默忽略绝不 panic。

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// 解析并缓存日志路径。不打印、不 panic；重复调用幂等。
pub fn init() {
    LOG_PATH.get_or_init(resolve_log_path);
}

/// 返回当前日志文件路径（不创建文件）。
pub fn log_path() -> PathBuf {
    LOG_PATH.get_or_init(resolve_log_path).clone()
}

static LOG_PATH: OnceLock<PathBuf> = OnceLock::new();

fn resolve_log_path() -> PathBuf {
    crate::config::ini_path().with_file_name("memtide.log")
}

/// 纯函数：日志行格式（本地时间戳 ISO-8601 格式 + 级别 + 消息；消息内换行折叠为 `\n` 转义保持单行）
pub(crate) fn format_line(level: &str, msg: &str, ts: &LocalTime) -> String {
    let clean: String = msg
        .chars()
        .map(|c| match c {
            '\r' => String::new(),
            '\n' => "\\n".to_string(),
            c => c.to_string(),
        })
        .collect();
    format!(
        "[{:04}-{:02}-{:02} {:02}:{:02}:{:02}] {} {}\r\n",
        ts.year, ts.month, ts.day, ts.hour, ts.minute, ts.second, level, clean
    )
}

/// 本地时间（UTC + UTC 偏移，由 `SystemTime` 推算；不依赖时区库）
pub(crate) struct LocalTime {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

impl LocalTime {
    pub fn now() -> LocalTime {
        let since = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        // Windows 系统时区偏移（分钟）：GetTimeZoneInformation → Bias 分钟
        let offset_min = local_utc_offset_minutes();
        Self::from_unix_utc(since + offset_min as i64 * 60)
    }

    /// 从 Unix 秒（视为 UTC 秒）拆成公历日期时间（Howard Hinnant civil_from_days 算法）
    pub fn from_unix_utc(secs: i64) -> LocalTime {
        let days = secs.div_euclid(86_400);
        let rem = secs.rem_euclid(86_400);
        let (hour, minute, second) = ((rem / 3600) as u32, ((rem % 3600) / 60) as u32, (rem % 60) as u32);
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097; // [0, 146096]
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
        let mp = (5 * doy + 2) / 153; // [0, 11]
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
        LocalTime { year, month: m as u32, day: d as u32, hour, minute, second }
    }
}

/// 当前本地 UTC 偏移（分钟）；查询失败返回 0（视为 UTC）
fn local_utc_offset_minutes() -> i32 {
    use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    // SAFETY: 传入指向栈上缓冲的指针；结构体为 #[repr(C)] POD
    unsafe {
        let mut tzi: TIME_ZONE_INFORMATION = std::mem::zeroed();
        let r = GetTimeZoneInformation(&mut tzi);
        // Bias 单位分钟：UTC = local + bias（Win 定义），即 local = UTC - bias；夏令时再减 60
        let mut bias = tzi.Bias;
        if r == 2 {
            bias += tzi.DaylightBias;
        }
        -bias
    }
}

fn append_line(path: &Path, level: &str, msg: &str) {
    let ts = LocalTime::now();
    let line = format_line(level, msg, &ts);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(line.as_bytes());
    }
}

pub fn info(msg: &str) {
    let path = LOG_PATH.get_or_init(resolve_log_path);
    append_line(path, "INFO", msg);
}

pub fn error(msg: &str) {
    let path = LOG_PATH.get_or_init(resolve_log_path);
    append_line(path, "ERROR", msg);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_conversion() {
        // 2024-01-01 00:00:00 UTC = 1704067200
        let t = LocalTime::from_unix_utc(1_704_067_200);
        assert_eq!((t.year, t.month, t.day, t.hour, t.minute, t.second), (2024, 1, 1, 0, 0, 0));
        // 2026-12-29 14:15:16 UTC = 1798553716
        let t = LocalTime::from_unix_utc(1_798_553_716);
        assert_eq!((t.year, t.month, t.day, t.hour, t.minute, t.second), (2026, 12, 29, 14, 15, 16));
    }

    #[test]
    fn format_line_shape() {
        let ts = LocalTime { year: 2026, month: 12, day: 29, hour: 8, minute: 5, second: 9 };
        let line = format_line("INFO", "清理完成 42 MB", &ts);
        assert_eq!(line, "[2026-12-29 08:05:09] INFO 清理完成 42 MB\r\n");
        // 换行折叠为单行
        let line = format_line("ERROR", "a\nb\rc", &ts);
        assert_eq!(line, "[2026-12-29 08:05:09] ERROR a\\nbc\r\n");
    }
}
