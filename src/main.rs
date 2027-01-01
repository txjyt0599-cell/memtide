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
/// 退出码：
/// - 0 = 至少一项内核步骤实际成功（含部分成功；真实失败/版本不支持的步骤照实写日志，沿用上游“已释放”结果展示）；
/// - 1 = 权限/UAC 未完成；
/// - 2 = 跨会话内核闸门跳过（未执行任何内核清理接口）或没有任何可执行步骤：不显示“已释放”、不刷新 StatisticLastReduct；
/// - 3 = 所选步骤全部因当前系统版本不支持而未执行（无任何实际成功，不是真实失败）；
/// - 4 = 没有任何实际成功且存在真实失败（不显示“已释放”，失败明细见日志）。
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
    // CLI 是显式手动请求：只受跨会话非阻塞互斥约束；另一会话正在清内核时立即跳过（不等锁）。
    let report = clean::perform_clean_with(mask, clean::CleanOrigin::Manual);
    let after = sysinfo::memory_info().physical_memory.used_bytes;
    let freed = before.saturating_sub(after);

    // 跨会话闸门未放行 = 未执行：明确说明“已跳过（未执行）”，不冒充成功；也不刷新上次清理时间。
    if let Some(reason) = report.skip_reason {
        log::info(&format!(
            "Cleanup (Command-line): skipped reason={} regions={} mask=0x{mask:02X}",
            reason.as_str(),
            report.skipped_regions
        ));
        let text = format!(
            "内核清理已跳过（未执行）：{}。\r\n\r\n本次未调用任何内核清理接口，不视为成功或失败；可稍后重试。",
            reason.display_zh()
        );
        message_box(&title, &text, MB_OK | MB_ICONINFORMATION);
        return 2;
    }

    // 与上游一致：实际执行后无论成功失败都更新上次清理时间，避免自动清理反复触发
    config::set_i64("StatisticLastReduct", unix_secs());

    // 逐项分类（tally 与统计/UI 同口径）：实际成功 / 版本门控未执行（不算失败）/ 真实失败互不相交。
    let tally = report.tally();
    let successes = tally.ok;
    let failures = tally.failed;
    let unsupported = tally.unsupported;
    for step in &report.steps {
        if !step.ok && !step.is_not_supported() {
            log::error(&format!(
                "NtSetSystemInformation region={:?} status=0x{:08X}",
                step.region, step.status as u32
            ));
        }
    }
    if report.state_write_failed() {
        log::error("Cleanup (Command-line): kernel steps executed but shared cooldown state could not be recorded");
    }

    let freed_text = fmt_bytes(freed);
    if config::get_bool("LogCleanResults", false) {
        log::info(&format!(
            "Cleanup (Command-line): {freed_text} (ok={successes}, failures={failures}, unsupported={unsupported}, mask=0x{mask:02X}, abandoned_recovered={})",
            report.recovered_abandoned
        ));
    }

    // 无任何实际成功：绝不输出“已释放”或返回成功；区分全部版本不支持 / 真实失败 / 空步骤。
    if successes == 0 {
        let (text, icon, code) = if failures > 0 {
            (
                format!(
                    "内核清理未成功：{failures} 个区域真实失败、{unsupported} 个区域当前系统不支持，未释放任何内存。\r\n失败详情已写入日志。"
                ),
                MB_ICONSTOP,
                4i32,
            )
        } else if unsupported > 0 {
            (
                format!("内核清理未执行：所选 {unsupported} 个区域均不被当前系统版本支持。"),
                MB_ICONINFORMATION,
                3i32,
            )
        } else {
            (
                "内核清理未执行：没有可用的清理步骤。".to_string(),
                MB_ICONINFORMATION,
                2i32,
            )
        };
        log::info(&format!(
            "Cleanup (Command-line): no kernel step succeeded (exit={code} ok={successes} failures={failures} unsupported={unsupported} mask=0x{mask:02X})"
        ));
        message_box(&title, &text, MB_OK | icon);
        return code;
    }

    // 至少一项实际成功（含部分成功）：保持上游“已释放”结果展示与退出码 0 兼容；失败/不支持项已如实记录。
    message_box(
        &title,
        &clean_result_text(mask, freed),
        MB_OK | MB_ICONINFORMATION,
    );
    0
}

/// 脱敏崩溃告警文案（固定静态文本，不含查询内容、网卡名、路径或令牌）。
const PANIC_DNS_ALERT_LOG: &str = "Panic hook: process panicked; synchronous DNS restore intentionally skipped because active takeover (runtime_peek().is_some()) or PanicContext/held locks make PowerShell recovery unsafe; restart MemTide as administrator to recover any retained dns_backup.json";

/// 崩溃诊断：把脱敏告警写入运行日志，并将 panic 信息追加到 `%TEMP%\memtide-panic.log`（GUI 子系统没有 stderr）。
/// 注意（P0-5）：接管态下 `recover_orphaned_dns_backup_on_startup()` 会因 `runtime_peek().is_some()` 或
/// `PanicContext` 直接跳过；持锁 panic 线程也不能安全拉起 PowerShell 修改网卡 DNS。残留 `dns_backup.json`
/// 由下次以管理员身份启动时恢复（非提权启动会在守护抽屉顶部醒目告警）。
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        use std::io::Write;
        log::error(PANIC_DNS_ALERT_LOG);
        let path = std::env::temp_dir().join("memtide-panic.log");
        let bt = std::backtrace::Backtrace::force_capture();
        let text = format!(
            "[{}] panic (DNS restore skipped in panic hook; restart as admin if dns_backup.json exists): {info}\nbacktrace:\n{bt}\n",
            unix_secs()
        );
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = f.write_all(text.as_bytes());
        }
    }));
}

/// 退出时守护核验失败后的有界重试策略：仅在 worker 仍在收尾时重试，每次等待均有上限。
const GUARD_EXIT_RETRY_MAX: u32 = 3;
const GUARD_EXIT_RETRY_WAIT_MS: u64 = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardExitAction {
    /// 守护退出已核验成功（监听已停/仍按核验结果安全），允许释放单实例并拉起待安装的新版本。
    LaunchPendingUpdate,
    /// 核验失败但 worker 仍在收尾且还有重试预算：做一次有界等待后重新判定。
    RetryShutdown,
    /// 终态失败或重试用尽：必须明确告警、脱敏记录、跳过自动更新/重启并保留备份供下次启动继续恢复。
    WarnAndSkipUpdate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardExitFailureKind {
    Timeout,
    CancelledOrSuperseded,
    RestoreNotVerified,
}

/// 纯决策：只有核验成功才允许自动重启/更新；失败时不得忽略返回值或仅记日志后照常更新。
fn guard_exit_action(verified_ok: bool, shutdown_in_progress: bool, retries_left: u32) -> GuardExitAction {
    if verified_ok {
        GuardExitAction::LaunchPendingUpdate
    } else if shutdown_in_progress && retries_left > 0 {
        GuardExitAction::RetryShutdown
    } else {
        GuardExitAction::WarnAndSkipUpdate
    }
}

/// 脱敏分类：只依据 guard 的固定错误前缀分类，不消费/不回显原始错误（可能含网卡名或 PowerShell 文本）。
fn classify_guard_exit_failure(err: &str) -> GuardExitFailureKind {
    if err.contains("退出等待超时") {
        GuardExitFailureKind::Timeout
    } else if err.contains("已被更新的操作取代") || err.contains("程序正在退出") {
        GuardExitFailureKind::CancelledOrSuperseded
    } else {
        GuardExitFailureKind::RestoreNotVerified
    }
}

/// 退出失败时写入日志的固定脱敏文案：不含原始错误、网卡名、路径、令牌或查询内容。
fn guard_exit_failure_log(kind: GuardExitFailureKind) -> &'static str {
    match kind {
        GuardExitFailureKind::Timeout => "Guard exit: shutdown wait timeout; DNS/NIC restore or listener stop not verified within budget; auto-update/restart cancelled; pending DNS backup retained for next-start recovery",
        GuardExitFailureKind::CancelledOrSuperseded => "Guard exit: shutdown not verified because the guard operation was cancelled or superseded; auto-update/restart cancelled; pending DNS backup retained for next-start recovery",
        GuardExitFailureKind::RestoreNotVerified => "Guard exit: DNS/NIC restore not verified (single stop_checked reported failure); auto-update/restart cancelled; pending DNS backup retained for next-start recovery",
    }
}

/// 退出失败时向用户明确提示风险与可用的继续恢复路径（固定文案，不回显原始错误）。
fn guard_exit_warning_text(kind: GuardExitFailureKind) -> &'static str {
    match kind {
        GuardExitFailureKind::Timeout => "MemTide 退出时未能在等待上限内确认本地 DNS 已停止且网卡 DNS 已恢复。\r\n\r\n风险：本地 DNS 监听与后台收尾线程会随进程退出而消失；若仍有网卡指向 127.0.0.1，可能暂时无法解析域名。\r\n\r\n已做处理：已停止自动更新/重启；未删除任何恢复备份；已尝试有限次等待但不假定退出后后台还能继续运行。\r\n\r\n继续恢复：请重新启动 MemTide（启动时会读取保留的 DNS 备份并继续安全恢复），或稍后重试退出。",
        GuardExitFailureKind::CancelledOrSuperseded => "MemTide 退出时守护操作被新的操作或退出流程取消，未能完成最终核验。\r\n\r\n风险：本地 DNS 监听会随进程退出而消失；若仍有网卡指向 127.0.0.1，可能暂时无法解析域名。\r\n\r\n已做处理：已停止自动更新/重启；恢复备份已保留。\r\n\r\n继续恢复：请重新启动 MemTide（启动时会读取保留的 DNS 备份并继续安全恢复）。",
        GuardExitFailureKind::RestoreNotVerified => "MemTide 退出时未能确认网卡 DNS 已全部恢复（安全停止报告了真实失败）。\r\n\r\n风险：为防断网，本地 DNS 监听可能仍保留在后台；它会随进程退出而消失；若仍有网卡指向 127.0.0.1，可能暂时无法解析域名。\r\n\r\n已做处理：已停止自动更新/重启；未重复写网卡；未恢复条目与备份原样保留；本程序不假定退出后后台还能继续恢复。\r\n\r\n继续恢复：请重新启动 MemTide（启动时会读取保留的 DNS 备份并继续恢复），恢复成功后再更新或重启。",
    }
}

/// 纯副作用编排：只有守护退出核验成功才释放单实例并拉起待安装更新；失败分支两者都不执行。
fn apply_guard_exit_effects(
    guard_verified: bool,
    release_single_instance: impl FnOnce(),
    launch_pending_update: impl FnOnce(),
) -> bool {
    if !guard_verified {
        return false;
    }
    release_single_instance();
    launch_pending_update();
    true
}

/// 退出时守护处理：先做一次完整有界等待；仅在 worker 仍收尾时做有限次有界重试；
/// 失败绝不忽略、绝不回显原始错误、绝不自动启动新实例；返回是否已核验可安全退出/更新。
fn settle_guard_for_exit() -> bool {
    let mut guard_exit = guard::shutdown();
    let mut retries_left = GUARD_EXIT_RETRY_MAX;
    loop {
        match guard_exit_action(guard_exit.is_ok(), guard::shutdown_in_progress(), retries_left) {
            GuardExitAction::LaunchPendingUpdate => break,
            GuardExitAction::RetryShutdown => {
                retries_left -= 1;
                guard_exit = guard::shutdown_bounded(GUARD_EXIT_RETRY_WAIT_MS);
            }
            GuardExitAction::WarnAndSkipUpdate => break,
        }
    }
    let verified = guard_exit.is_ok();
    if !verified {
        let kind = classify_guard_exit_failure(guard_exit.as_ref().err().map(String::as_str).unwrap_or(""));
        // 只记录固定脱敏分类，不写原始错误文本；明确告知失败、禁用自动更新并保留备份。
        log::error(guard_exit_failure_log(kind));
        message_box(
            "MemTide — 退出前 DNS 恢复未完成",
            guard_exit_warning_text(kind),
            MB_OK | MB_ICONSTOP,
        );
    }
    verified
}

fn main() {
    // 命令行也要先初始化：config 解析 INI 路径，log 缓存日志路径（避免 panic hook 重入 OnceLock），locale 提供弹窗文案。
    config::init();
    log::init();
    install_panic_hook();
    locale::init();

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
            // 退出闸门：必须以最终核验结果为准；失败时明确告警、脱敏记录、禁止自动更新/重启并保留备份。
            // 不假定进程退出后后台线程或监听仍能运行；仅在 worker 仍收尾时做有限次有界重试。
            let guard_verified = settle_guard_for_exit();
            energy::shutdown();
            // 只有守护退出已核验成功，才释放单实例并拉起待安装的新版本（成功分支保持原有更新路径）；
            // 失败分支不释放、不拉新实例，避免旧监听/备份状态未收尾时与新实例并发。
            apply_guard_exit_effects(
                guard_verified,
                || ui::main_window::release_single_instance(),
                || update::launch_pending_restart_if_any(),
            );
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

    #[test]
    fn guard_exit_only_launches_update_after_verified_success() {
        // 成功分支正常：核验成功直接允许释放单实例并拉起待更新版本。
        assert_eq!(guard_exit_action(true, false, 0), GuardExitAction::LaunchPendingUpdate);
        assert_eq!(guard_exit_action(true, true, 2), GuardExitAction::LaunchPendingUpdate);
        // 失败且仍在收尾：仅在还有预算时有界重试；终态失败或预算用尽必须告警并跳过更新。
        assert_eq!(guard_exit_action(false, true, 3), GuardExitAction::RetryShutdown);
        assert_eq!(guard_exit_action(false, true, 0), GuardExitAction::WarnAndSkipUpdate);
        assert_eq!(guard_exit_action(false, false, 3), GuardExitAction::WarnAndSkipUpdate);
    }

    #[test]
    fn guard_exit_effects_never_launch_on_failure_and_success_still_launches() {
        use std::cell::RefCell;
        // 主程序错误分支：既不释放单实例（避免窗口内新实例并发），也绝不拉起待更新实例。
        let events = RefCell::new(Vec::<&'static str>::new());
        let called = apply_guard_exit_effects(
            false,
            || events.borrow_mut().push("release"),
            || events.borrow_mut().push("launch"),
        );
        assert!(!called);
        assert!(events.borrow().is_empty(), "失败分支不得释放单实例/拉新实例");
        // 成功分支：保持原有顺序（先释放单实例，再拉起待更新版本）。
        let events = RefCell::new(Vec::<&'static str>::new());
        let called = apply_guard_exit_effects(
            true,
            || events.borrow_mut().push("release"),
            || events.borrow_mut().push("launch"),
        );
        assert!(called);
        assert_eq!(&*events.borrow(), &["release", "launch"], "成功分支保持原更新顺序");
    }

    #[test]
    fn guard_exit_failure_logs_and_warning_are_redacted_and_keep_recovery_path() {
        let raw = "模拟停止失败：adapter=以太网 3，PowerShell stderr secret-token-xyz，查询 secret.example";
        let kind = classify_guard_exit_failure(raw);
        assert_eq!(kind, GuardExitFailureKind::RestoreNotVerified);
        let log_line = guard_exit_failure_log(kind);
        let warn = guard_exit_warning_text(kind);
        for leak in ["以太网", "PowerShell", "secret-token-xyz", "secret.example", "模拟停止失败"] {
            assert!(!log_line.contains(leak), "脱敏日志不得包含原始错误内容: {leak}");
            assert!(!warn.contains(leak), "用户提示不得回显原始错误内容: {leak}");
        }
        assert!(log_line.contains("auto-update/restart cancelled"), "日志须明确已取消自动更新/重启");
        assert!(log_line.contains("backup retained"), "日志须明确备份保留");
        assert!(warn.contains("自动更新/重启") && warn.contains("继续恢复") && warn.contains("重新启动 MemTide"), "提示须说明风险与继续恢复路径");
        // 超时/取消有独立脱敏分类；任何分类都必须说明自动更新已取消并保留备份。
        for (sample, expect) in [
            ("退出等待超时：最终安全停止尚未完成核验", GuardExitFailureKind::Timeout),
            ("请求已被更新的操作取代，未生效", GuardExitFailureKind::CancelledOrSuperseded),
            ("模拟监听已停但备份仍待恢复", GuardExitFailureKind::RestoreNotVerified),
        ] {
            let k = classify_guard_exit_failure(sample);
            assert_eq!(k, expect);
            assert!(guard_exit_failure_log(k).contains("auto-update/restart cancelled"));
            assert!(guard_exit_warning_text(k).contains("重新启动 MemTide"));
        }
    }

    #[test]
    fn panic_alert_log_is_sanitized_and_documents_skipped_restore() {
        assert!(PANIC_DNS_ALERT_LOG.contains("intentionally skipped"));
        assert!(PANIC_DNS_ALERT_LOG.contains("runtime_peek().is_some()"));
        assert!(PANIC_DNS_ALERT_LOG.contains("PanicContext"));
        assert!(PANIC_DNS_ALERT_LOG.contains("dns_backup.json"));
        assert!(PANIC_DNS_ALERT_LOG.contains("restart MemTide as administrator"));
    }
}
