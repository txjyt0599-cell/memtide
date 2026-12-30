//! MemTide — Rust + CPUI 智能化内存流控与后台节能引擎入口

#![cfg_attr(not(test), windows_subsystem = "windows")]

mod agent;
mod clean;
mod cli;
mod config;
mod energy;
mod guard;
mod inventory;
mod locale;
mod log;
mod policy;
mod proc_util;
mod profiles;
mod sysinfo;
mod trim;
mod ui;
mod update;

use windows_sys::Win32::UI::Shell::{SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT, StrFormatByteSizeEx};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MB_ICONINFORMATION, MB_ICONSTOP, MB_OK, MessageBoxW,
};

use crate::proc_util::{unix_secs, wide};

/// 与上游 `_r_show_message` 等价的简单 MessageBox 封装
fn message_box(title: &str, text: &str, flags: u32) -> i32 {
    let t = wide(title);
    let x = wide(text);
    // SAFETY: 两个指针均指向本作用域内以 NUL 结尾的 UTF-16 缓冲区，调用期间存活。
    unsafe { MessageBoxW(std::ptr::null_mut(), x.as_ptr(), t.as_ptr(), flags) }
}

/// 与上游 `_r_format_bytesize64` 等价：shlwapi!StrFormatByteSizeEx（就近显示位舍入）
fn fmt_bytes(bytes: u64) -> String {
    let mut buf = [0u16; 64];
    // SAFETY: buf 有 64 个 u16，cchbuf 为实际容量；函数写入以 NUL 结尾的字符串。
    let hr = unsafe {
        StrFormatByteSizeEx(
            bytes,
            SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT as _,
            buf.as_mut_ptr(),
            buf.len() as u32,
        )
    };
    if hr >= 0 {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    } else {
        format!("{bytes} B")
    }
}

/// 按上游 `_app_memoryclean` 的拼装顺序列出将要清理的内存区域（含 `*` 与版本后缀）
fn build_region_list(mask: u32) -> String {
    let text = ui::main_window::regions_text(mask);
    if text.is_empty() { text } else { format!("{text}\r\n") }
}

/// 清理结果文本：`Memory was released with {size} result.\r\n\r\n{title}:\r\n{regions}`
fn clean_result_text(mask: u32, freed_bytes: u64) -> String {
    let cleaned = locale::s(locale::ids::IDS_STATUS_CLEANED)
        .replacen("%s", &fmt_bytes(freed_bytes), 1);
    format!(
        "{cleaned}\r\n\r\n{}:\r\n{}",
        locale::s(locale::ids::IDS_TITLE_3),
        build_region_list(mask)
    )
}

/// `-help` 命令行帮助弹窗
fn show_help() -> i32 {
    let text = "Available options for memtide.exe:\r\n\r\n\
        -clean - clear default memory regions\r\n\
        -clean:full - clear all memory regions\r\n\
        -mcp - run stdio MCP server bridging to local Agent API\r\n\
        -portable - use portable configuration in executable directory\r\n\
        -minimized - start minimized to system tray";
    message_box("MemTide", text, MB_OK | MB_ICONINFORMATION);
    0
}

/// 命令行 `-clean` / `-clean:full`：
/// 未提权 → 尝试 UAC 重新启动（成功则本进程退出）；提权后 → 执行清理 → 结果弹窗 → 写统计。
fn run_clean_cli(full: bool) -> i32 {
    let mask = if full {
        clean::REDUCT_MASK_ALL
    } else {
        clean::REDUCT_MASK_DEFAULT
    };
    let title = locale::s(locale::ids::IDS_SETTINGS_MEMORY);

    if !sysinfo::is_elevated() {
        if sysinfo::relaunch_as_admin() {
            // 已发起 UAC 提权，新实例会完成清理；当前实例退出。
            return 0;
        }
        message_box(
            &title,
            &locale::s(locale::ids::IDS_STATUS_NOPRIVILEGES),
            MB_OK | MB_ICONSTOP,
        );
        return 1;
    }

    // 提权后启用清理所需的两个令牌特权（P1-01；对应上游 _app_initialize 的 _r_sys_setprocessprivilege）
    let enabled_privs = sysinfo::enable_clean_privileges();
    if enabled_privs < 2 {
        log::error(&format!("enable_clean_privileges: {enabled_privs}/2"));
    }

    // 清理前后物理内存 used 差值 = 本次释放量（上游同款口径）
    let before = sysinfo::memory_info().physical_memory.used_bytes;
    let report = clean::perform_clean(mask);
    let after = sysinfo::memory_info().physical_memory.used_bytes;
    let freed = before.saturating_sub(after);

    // 与上游一致：无论成功失败都更新上次清理时间，避免自动清理反复触发
    config::set_i64("StatisticLastReduct", unix_secs());

    // 版本门控跳过的步骤（STATUS_NOT_SUPPORTED）不算失败（与 GUI clean_request 一致，P2-02）
    const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BBu32 as i32;
    let mut failures = 0usize;
    for step in &report.steps {
        if !step.ok && step.status != STATUS_NOT_SUPPORTED {
            failures += 1;
            log::error(&format!(
                "NtSetSystemInformation region={:?} status=0x{:08X}",
                step.region, step.status as u32
            ));
        }
    }

    let freed_text = fmt_bytes(freed);
    if config::get_bool("LogCleanResults", false) {
        log::info(&format!(
            "Cleanup (Command-line): {freed_text} (failures={failures}, mask=0x{mask:02X})"
        ));
    }

    message_box(
        &title,
        &clean_result_text(mask, freed),
        MB_OK | MB_ICONINFORMATION,
    );
    0
}

/// 崩溃诊断：把 panic 信息追加到 `%TEMP%\memtide-panic.log`（GUI 子系统没有 stderr）。
/// 只写诊断信息，不改变业务行为。
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        use std::io::Write;
        // 若 panic 发生时正接管了系统网卡 DNS，第一时间按备份无损还原防断网
        guard::dns::recover_orphaned_dns_backup_on_startup();
        let path = std::env::temp_dir().join("memtide-panic.log");
        let bt = std::backtrace::Backtrace::force_capture();
        let text = format!("[{}] panic: {info}\nbacktrace:\n{bt}\n", unix_secs());
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = f.write_all(text.as_bytes());
        }
    }));
}

fn main() {
    install_panic_hook();
    // 命令行也要先初始化：locale 提供弹窗文案，config 提供 LogCleanResults 与统计写入位置。
    config::init();
    locale::init();
    log::init();

    let args: Vec<String> = std::env::args().collect();
    let code = match cli::parse(&args) {
        cli::Command::Help => show_help(),
        cli::Command::Clean { full } => run_clean_cli(full),
        cli::Command::Mcp => agent::run_mcp_stdio(),
        cli::Command::Gui => {
            // 自更新重启交接：先等待旧版 PID 彻底退出并清理同目录 `.old` / `.update.new` 残留，再获取单实例互斥量
            update::handle_post_update_startup(&args);
            // 修复 P2 Bug #9：单实例检查必须早于 3 个后台线程启动，避免第二实例抢端口或跑出一拍节流/清理
            if !ui::main_window::acquire_single_instance() {
                return;
            }
            // 原版 SkipUAC：若未提权且用户已显式注册 SkipUAC 计划任务，静默拉起管理员实例并退出当前壳
            if !sysinfo::is_elevated()
                && std::env::var_os("MEMTIDE_NO_SKIPUAC").is_none()
                && std::env::var_os("MEMREDUCT_NO_SKIPUAC").is_none()
                && ui::autostart::skipuac_enabled()
            {
                ui::main_window::release_single_instance();
                if ui::autostart::run_skipuac() {
                    return;
                }
                if !ui::main_window::acquire_single_instance() {
                    return;
                }
            }
            if sysinfo::is_elevated() {
                let enabled = sysinfo::enable_clean_privileges();
                if enabled < 2 && config::get_bool("LogCleanResults", false) {
                    log::error(&format!("enable_clean_privileges: {enabled}/2"));
                }
            }
            policy::start_auto();
            energy::init();
            guard::init();
            agent::start();
            let rc = ui::run();
            guard::shutdown();
            energy::shutdown();
            ui::main_window::release_single_instance();
            // 若本次退出由自动/一键更新触发，此时所有守护、端口与互斥量均已释放，直接拉起新版 memtide.exe（继承权限免 UAC）
            update::launch_pending_restart_if_any();
            rc
        }
    };
    if code != 0 {
        std::process::exit(code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_is_nul_terminated() {
        let w = wide("abc");
        assert_eq!(w, vec![97, 98, 99, 0]);
    }

    #[test]
    fn fmt_bytes_non_empty() {
        let s = fmt_bytes(0);
        assert!(!s.is_empty());
        let s2 = fmt_bytes(5 * 1024 * 1024);
        assert!(!s2.is_empty());
    }

    #[test]
    fn region_list_counts_match_mask() {
        locale::init();
        let one = build_region_list(clean::REDUCT_WORKINGSET);
        assert_eq!(one.matches("- ").count(), 1);
        let all = build_region_list(clean::REDUCT_MASK_ALL);
        assert_eq!(all.matches("- ").count(), 8);
        let def = build_region_list(clean::REDUCT_MASK_DEFAULT);
        assert_eq!(def.matches("- ").count(), 6);
        let freeze = build_region_list(clean::REDUCT_MASK_FREEZES);
        assert!(freeze.contains('*'));
    }

    #[test]
    fn clean_result_text_has_size_and_title() {
        locale::init();
        let text = clean_result_text(clean::REDUCT_WORKINGSET, 1024);
        assert!(text.contains("\r\n\r\n"));
        assert!(!text.contains("%s"));
    }
}
