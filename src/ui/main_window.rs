//! 系统托盘宿主线程、单实例互斥量、全局热键、传统清理执行器与配置文件工具。
//!
//! 架构分层：
//! - 主线程由 `cpui` 驱动现代化窗口渲染（`ui::app` + `ui::drawers`）；
//! - 本模块在独立轻量的 `tray-host` 线程上维护隐藏 Win32 消息窗口，承载：
//!   1) 任务栏动态百分比托盘图标、气泡通知、`TaskbarCreated` 重建与右键菜单；
//!   2) 全局清理热键（`RegisterHotKey`）与第二实例唤醒（`WM_APP_WAKE_MAIN`）；
//!   3) 后台 1s 托盘刷新与传统 `AutoreductEnable` / `AutoreductIntervalEnable` 兜底检查
//!      （主窗口隐藏时 `cpui` 零帧渲染，托盘仍保持实时更新）。

use std::cell::RefCell;
use std::collections::VecDeque;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, mpsc};
use std::thread::JoinHandle;

use cpui::Waker;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, LPARAM,
    LRESULT, POINT, WPARAM,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::ProcessStatus::EmptyWorkingSet;
use windows_sys::Win32::System::Threading::{CreateMutexW, GetCurrentProcess};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{RegisterHotKey, UnregisterHotKey};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    ChangeWindowMessageFilterEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    FindWindowW, GetCursorPos, GetMessageW, KillTimer, MB_ICONINFORMATION, MB_OK, MSG,
    MSGFLT_ALLOW, MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassExW,
    RegisterWindowMessageW, SW_SHOWNORMAL, SetForegroundWindow, SetTimer, TranslateMessage,
    WM_DESTROY, WM_HOTKEY, WM_LBUTTONDBLCLK, WM_MBUTTONDOWN, WM_RBUTTONUP, WM_TIMER, WNDCLASSEXW,
    WS_OVERLAPPED,
};

use crate::clean;
use crate::config;
use crate::log;
use crate::sysinfo;

use super::ids::{self, sid};
use super::tray;
use super::tray_menu::TrayAnchor;
use super::util::wide;

pub const CLASS_NAME: &str = "MemTideMainWnd";
const APP_TITLE: &str = "MemTide";
const TIMER_ID: usize = 1;
const HOTKEY_ID: usize = 1337;
const TIMER_INTERVAL_MS: u32 = 1000;
/// `HotkeyClean` 默认值：MAKEWORD(VK_F1=0x70, HOTKEYF_CONTROL=0x02) = 0x0270。
pub const HOTKEY_CLEAN_DEFAULT: u32 = 0x0270;
/// Agent 回环 HTTP 端口常量。
pub const AGENT_PORT_DEFAULT: u32 = 52427;
pub const AGENT_PORT_MIN: u32 = 1024;
pub const AGENT_PORT_MAX: u32 = 65535;

/// 规则文件模板（缺省即沿用内建 AI 画像，不覆盖用户已有文件）。
pub const RULES_TEMPLATE: &str =
    "{\n  \"version\": 1,\n  \"protect\": [],\n  \"trim_allow\": [],\n  \"trim_deny\": []\n}\n";

/// 黑名单模板：默认黑名单为空。
pub const ENERGY_BLACKLIST_TEMPLATE: &str = "// MemTide energy throttle blacklist\n// One process name per line; text after // is ignored; supports ? and * wildcards.\n// Processes listed here are always throttled when energy throttling is active.\n";

/// 白名单模板：直接由 `energy::DEFAULT_WHITELIST` 生成，消除双源漂移。
pub fn energy_whitelist_template() -> String {
    let mut out = String::from(
        "// MemTide energy throttle whitelist\n\
         // One process name per line; text after // is ignored; supports ? and * wildcards.\n\
         // Processes listed here are not throttled. Delete this file to fall back to built-in defaults.\n\n",
    );
    for name in crate::energy::DEFAULT_WHITELIST {
        out.push_str(name);
        out.push('\n');
    }
    out
}

/// 抽屉标识：主界面 5 个分类右抽屉 + 底部 Dry-Run 候选预览抽屉。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrawerKind {
    Rules,
    Guard,
    Energy,
    Agent,
    Prefs,
}

/// 托盘宿主 / 热键 / 第二实例发往 CPUI 主界面的事件指令。
#[derive(Debug, Clone)]
pub enum UiCommand {
    ShowMain,
    ToggleMain,
    /// 右键托盘图标：优先按 `Shell_NotifyIconGetRect` 真实图标矩形定位弹出主题同步 CPUI 悬浮菜单。
    OpenTrayMenu { anchor: TrayAnchor },
    OpenDrawer(DrawerKind),
    /// 统一按当前激活场景执行清理（热键、托盘中键、托盘菜单与主页完全同源，修复 P1-04）。
    RunActiveProfileClean { source: &'static str, skip_confirm: bool },
    Quit,
}

// ── 单实例互斥量与 UAC 提权 ──────────────────────────────────────────────

static INSTANCE_MUTEX: Mutex<Option<usize>> = Mutex::new(None);

/// 尝试获取单实例互斥量 `"memtide"`：
/// 已存在实例时向隐藏托盘宿主投递 `WM_APP_WAKE_MAIN` 唤醒主界面并返回 `false`。
pub fn acquire_single_instance() -> bool {
    let mutex_name = std::env::var("MEMTIDE_MUTEX_NAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("MEMREDUCT_MUTEX_NAME")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| "memtide".to_string());
    let mname = wide(&mutex_name);
    // SAFETY: 标准互斥量创建。
    let mutex = unsafe { CreateMutexW(std::ptr::null(), 1, mname.as_ptr()) };
    let last_err = unsafe { GetLastError() };
    // 当管理员实例已持有同名互斥量时，普通权限双击创建会返回 NULL + ERROR_ACCESS_DENIED；
    // 必须按「已存在实例」统一唤醒现有主窗，避免放行启动重复进程。
    let already_running = if mutex.is_null() {
        last_err == ERROR_ACCESS_DENIED
    } else if last_err == ERROR_ALREADY_EXISTS {
        unsafe {
            let _ = CloseHandle(mutex);
        }
        true
    } else {
        false
    };
    if already_running {
        let cls = wide(CLASS_NAME);
        let existing = unsafe { FindWindowW(cls.as_ptr(), std::ptr::null()) };
        if !existing.is_null() {
            unsafe {
                PostMessageW(existing, ids::WM_APP_WAKE_MAIN, 0, 0);
            }
        } else {
            let text = wide(
                "MemTide is already running (single-instance mutex \"memtide\" is in use).",
            );
            let title = wide(APP_TITLE);
            unsafe {
                MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONINFORMATION);
            }
        }
        return false;
    }
    if mutex.is_null() {
        return true;
    }
    let mut slot = INSTANCE_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(old) = slot.replace(mutex as usize) {
        unsafe {
            let _ = CloseHandle(old as HANDLE);
        }
    }
    true
}

/// 主动释放单实例互斥量（UAC 提权重启前与进程退出前调用）。
pub fn release_single_instance() {
    let mut slot = INSTANCE_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(raw) = slot.take() {
        // SAFETY: 句柄由 acquire_single_instance 创建，只关闭一次。
        unsafe {
            let _ = CloseHandle(raw as HANDLE);
        }
    }
}

/// 安全的 UAC 提权重启：先释放单实例互斥量再拉起新实例，避免免弹窗环境下新旧双双退出。
pub fn relaunch_as_admin_safe() -> bool {
    release_single_instance();
    if sysinfo::relaunch_as_admin() {
        true
    } else {
        let _ = acquire_single_instance();
        false
    }
}

/// 主动回收本进程闲置工作集页（窗口收至托盘后调用，显著降低后台常驻内存）。
///
/// 使用系统标准 `EmptyWorkingSet(GetCurrentProcess())`，无需管理员权限且不丢失任何内存状态。
pub fn trim_self_working_set() {
    // SAFETY: GetCurrentProcess() 返回当前进程伪句柄，始终拥有 PROCESS_SET_QUOTA。
    unsafe {
        let _ = EmptyWorkingSet(GetCurrentProcess());
    }
}

/// 命令行是否携带 `-minimized` / `--minimized` / `/minimized`。
pub fn arg_minimized() -> bool {
    std::env::args().any(|a| {
        let a = a.to_ascii_lowercase();
        a == "-minimized" || a == "/minimized" || a == "--minimized"
    })
}

// ── 区域标签与热键工具 ────────────────────────────────────────────────────

/// 区域掩码位 → 本地化标签（带上游 `*` 冻结标记与版本后缀）。
pub fn region_label_for_mask(bit: u32) -> String {
    match bit {
        b if b == clean::REDUCT_WORKINGSET => ids::region_label(sid::MEMREGION_WORKINGSET),
        b if b == clean::REDUCT_SYSTEMFILECACHE => ids::region_label(sid::MEMREGION_SYSTEMFILECACHE),
        b if b == clean::REDUCT_MODIFIEDFILECACHE => {
            ids::region_label(sid::MEMREGION_MODIFIEDFILECACHE)
        }
        b if b == clean::REDUCT_MODIFIEDLIST => {
            format!("{}*", ids::region_label(sid::MEMREGION_MODIFIEDLIST))
        }
        b if b == clean::REDUCT_STANDBYLIST => {
            format!("{}*", ids::region_label(sid::MEMREGION_STANDBYLIST))
        }
        b if b == clean::REDUCT_STANDBYPRIORITY0LIST => {
            ids::region_label(sid::MEMREGION_STANDBYLISTPRIORITY0)
        }
        b if b == clean::REDUCT_REGISTRYCACHE => {
            format!("{} (win8.1+)", ids::region_label(sid::MEMREGION_REGISTRYCACHE))
        }
        b if b == clean::REDUCT_COMBINEMEMORYLISTS => {
            format!("{} (win10+)", ids::region_label(sid::MEMREGION_COMBINEMEMORYLISTS))
        }
        _ => String::new(),
    }
}

/// 按上游顺序拼出将被清理的区域清单（`- 名称` 每行一项）。
pub fn regions_text(mask: u32) -> String {
    let order: [u32; 8] = [
        clean::REDUCT_WORKINGSET,
        clean::REDUCT_SYSTEMFILECACHE,
        clean::REDUCT_MODIFIEDFILECACHE,
        clean::REDUCT_MODIFIEDLIST,
        clean::REDUCT_STANDBYLIST,
        clean::REDUCT_STANDBYPRIORITY0LIST,
        clean::REDUCT_REGISTRYCACHE,
        clean::REDUCT_COMBINEMEMORYLISTS,
    ];
    let mut out = String::new();
    for bit in order {
        if (mask & bit) == bit {
            let line = region_label_for_mask(bit);
            if !line.is_empty() {
                out.push_str("- ");
                out.push_str(&line);
                out.push_str("\r\n");
            }
        }
    }
    out.trim_end_matches("\r\n").to_string()
}

/// `HotkeyClean` 高字节（HOTKEYF_*）→ `RegisterHotKey` 的 MOD_*。
pub fn hotkey_modifiers(hi: u32) -> u32 {
    let hi = hi & 0xFF;
    (hi & 2) | ((hi & 4) >> 2) | ((hi & 1) << 2)
}

/// 端口是否在允许范围（1024..=65535）。
pub fn agent_port_valid(port: u32) -> bool {
    (AGENT_PORT_MIN..=AGENT_PORT_MAX).contains(&port)
}

/// 解析端口输入文本。
pub fn parse_agent_port(text: &str) -> Option<u32> {
    text.trim().parse::<u32>().ok().filter(|v| agent_port_valid(*v))
}

// ── 配置文件与外部编辑器打开工具 ──────────────────────────────────────────

/// 配置目录 = `config::ini_path()` 的父目录。
pub fn config_dir() -> Option<PathBuf> {
    config::ini_path()
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
}

/// `agent_token.txt` 是否已生成（只读存在性检查，不读内容不泄露 token）。
pub fn token_exists() -> bool {
    config_dir()
        .map(|d| d.join("agent_token.txt").is_file())
        .unwrap_or(false)
}

/// 不存在才写模板：`create_new(true)` 保证绝不覆盖已存在文件。
pub fn ensure_file_template(path: &Path, template: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(mut f) => {
            use std::io::Write;
            f.write_all(template.as_bytes())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

/// 用系统关联程序打开文件或目录；文件无关联时回退记事本。
pub fn open_path_shell(path: &Path, fallback_notepad: bool) {
    let op = wide("open");
    let file = wide(&path.to_string_lossy());
    // SAFETY: 宽字符串在本调用期间有效。
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if fallback_notepad && (rc as isize) <= 32 {
        let exe = wide("notepad.exe");
        let params = wide(&format!("\"{}\"", path.to_string_lossy()));
        unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                exe.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            );
        }
    }
}

/// 打开配置目录下的规则/名单文件（不存在则先写模板）。
pub fn open_config_file(name: &str, template: &str) -> Result<PathBuf, String> {
    let dir = config_dir().ok_or_else(|| "无法解析配置目录".to_string())?;
    let path = dir.join(name);
    ensure_file_template(&path, template).map_err(|e| format!("创建 {} 失败: {e}", path.display()))?;
    open_path_shell(&path, true);
    Ok(path)
}

/// 在资源管理器中打开配置目录。
pub fn open_config_dir() -> Result<PathBuf, String> {
    let dir = config_dir().ok_or_else(|| "无法解析配置目录".to_string())?;
    let _ = std::fs::create_dir_all(&dir);
    open_path_shell(&dir, false);
    Ok(dir)
}

/// 打开清理日志文件（若尚未生成则提示路径）。
pub fn open_log_file() -> Result<PathBuf, String> {
    let path = log::log_path();
    if !path.is_file() {
        return Err(format!("日志文件尚未生成：{}", path.display()));
    }
    open_path_shell(&path, true);
    Ok(path)
}

/// 在默认浏览器中打开受信任的本仓库 GitHub HTTPS 链接。
pub fn open_release_url(url: &str) -> Result<(), String> {
    if !crate::update::is_safe_release_url(url) {
        return Err("已拦截不受信任的外部链接。".to_string());
    }
    let op = wide("open");
    let target = wide(url.trim());
    // SAFETY: 宽字符串在 ShellExecuteW 调用期间存活。
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (rc as isize) <= 32 {
        return Err("调用系统浏览器打开链接失败。".to_string());
    }
    Ok(())
}

// ── 托盘宿主线程（隐藏 Win32 窗口）───────────────────────────────────────

static TRAY_HOST_HWND: AtomicUsize = AtomicUsize::new(0);
static BALLOON_QUEUE: OnceLock<Mutex<VecDeque<(String, String, bool)>>> = OnceLock::new();

fn balloon_queue() -> &'static Mutex<VecDeque<(String, String, bool)>> {
    BALLOON_QUEUE.get_or_init(|| Mutex::new(VecDeque::new()))
}

struct HostContext {
    tx: mpsc::Sender<UiCommand>,
    waker: Waker,
    taskbar_msg: u32,
}

thread_local! {
    static HOST: RefCell<Option<HostContext>> = const { RefCell::new(None) };
}

fn send_ui(cmd: UiCommand) {
    HOST.with(|cell| {
        if let Some(ctx) = cell.borrow().as_ref() {
            let _ = ctx.tx.send(cmd);
            ctx.waker.wake();
        }
    });
}

fn tray_hwnd() -> HWND {
    TRAY_HOST_HWND.load(Ordering::SeqCst) as HWND
}

/// 通知托盘宿主立即重画图标（颜色/阈值/风格改动后调用）。
pub fn post_tray_refresh() {
    let hwnd = tray_hwnd();
    if !hwnd.is_null() {
        unsafe {
            PostMessageW(hwnd, ids::WM_APP_REFRESH, 0, 0);
        }
    }
}

/// 通知托盘宿主重新注册全局热键。
pub fn post_hotkey_reinit() {
    let hwnd = tray_hwnd();
    if !hwnd.is_null() {
        unsafe {
            PostMessageW(hwnd, ids::WM_APP_HOTKEY_REINIT, 0, 0);
        }
    }
}

/// 向系统托盘投递气泡通知（线程安全，供 CPUI 主线程与后台清理线程调用）。
pub fn post_balloon(title: String, text: String, warning: bool) {
    if let Ok(mut q) = balloon_queue().lock() {
        if q.len() >= 8 {
            q.pop_front();
        }
        q.push_back((title, text, warning));
    }
    let hwnd = tray_hwnd();
    if !hwnd.is_null() {
        unsafe {
            PostMessageW(hwnd, ids::WM_APP_BALLOON, 0, 0);
        }
    }
}

/// 托盘宿主句柄（由 CPUI 应用持有，退出时干净销毁托盘图标）。
pub struct TrayBridge {
    join: Option<JoinHandle<()>>,
}

impl TrayBridge {
    pub fn start(tx: mpsc::Sender<UiCommand>, waker: Waker) -> Self {
        let handle = std::thread::Builder::new()
            .name("tray-host".to_string())
            .spawn(move || run_tray_host(tx, waker))
            .ok();
        Self { join: handle }
    }

    pub fn shutdown(&mut self) {
        let hwnd = tray_hwnd();
        if !hwnd.is_null() {
            unsafe {
                PostMessageW(hwnd, ids::WM_APP_TRAY_QUIT, 0, 0);
            }
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for TrayBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn register_host_class() {
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::SeqCst) {
        return;
    }
    // SAFETY: 窗口类仅注册一次。
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls = wide(CLASS_NAME);
        let mut wc: WNDCLASSEXW = std::mem::zeroed();
        wc.cbSize = size_of::<WNDCLASSEXW>() as u32;
        wc.lpfnWndProc = Some(host_wndproc);
        wc.hInstance = hinst;
        wc.lpszClassName = cls.as_ptr();
        RegisterClassExW(&wc);
    }
}

fn run_tray_host(tx: mpsc::Sender<UiCommand>, waker: Waker) {
    register_host_class();
    let cls = wide(CLASS_NAME);
    let title = wide(APP_TITLE);
    // SAFETY: 隐藏宿主窗口（WS_OVERLAPPED 且不显示），接收托盘回调、热键与 TaskbarCreated 广播。
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            cls.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            GetModuleHandleW(std::ptr::null()),
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        return;
    }

    let tb_name = wide("TaskbarCreated");
    let taskbar_msg = unsafe { RegisterWindowMessageW(tb_name.as_ptr()) };
    // UIPI 放行：管理员高权限宿主必须显式放行来自中权限 Explorer 的 TaskbarCreated 广播
    // 与双击唤醒消息 WM_APP_WAKE_MAIN，防止开机抢跑/资源管理器重启丢图标或双击唤不醒主窗。
    unsafe {
        if taskbar_msg != 0 {
            let _ = ChangeWindowMessageFilterEx(
                hwnd,
                taskbar_msg,
                MSGFLT_ALLOW,
                std::ptr::null_mut(),
            );
        }
        let _ = ChangeWindowMessageFilterEx(
            hwnd,
            ids::WM_APP_WAKE_MAIN,
            MSGFLT_ALLOW,
            std::ptr::null_mut(),
        );
    }

    HOST.with(|cell| {
        *cell.borrow_mut() = Some(HostContext {
            tx,
            waker,
            taskbar_msg,
        });
    });
    TRAY_HOST_HWND.store(hwnd as usize, Ordering::SeqCst);

    tray::create(hwnd);
    if sysinfo::is_elevated() {
        reinit_hotkey_on_host(hwnd);
    }
    refresh_tray_now();
    unsafe {
        SetTimer(hwnd, TIMER_ID, TIMER_INTERVAL_MS, None);
    }

    let mut msg: MSG = unsafe { std::mem::zeroed() };
    loop {
        let r = unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) };
        if r <= 0 {
            break;
        }
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    TRAY_HOST_HWND.store(0, Ordering::SeqCst);
    HOST.with(|cell| {
        *cell.borrow_mut() = None;
    });
}

fn reinit_hotkey_on_host(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    unsafe {
        let _ = UnregisterHotKey(hwnd, HOTKEY_ID as i32);
    }
    if !sysinfo::is_elevated() || !config::get_bool("HotkeyCleanEnable", false) {
        return;
    }
    let hk = config::get_u32("HotkeyClean", HOTKEY_CLEAN_DEFAULT);
    let vk = hk & 0xFF;
    let mods = hotkey_modifiers(hk >> 8);
    if vk != 0 {
        unsafe {
            let _ = RegisterHotKey(hwnd, HOTKEY_ID as i32, mods, vk);
        }
    }
}

fn refresh_tray_now() {
    let mem = sysinfo::memory_info();
    let tip = super::build_tooltip(
        mem.physical_memory.percent_f,
        mem.page_file.percent_f,
        mem.system_cache.percent_f,
    );
    tray::update(mem.physical_memory.percent, &tip);
}

fn handle_tray_action(action: u32) {
    match action {
        0 => send_ui(UiCommand::ToggleMain),
        1 => send_ui(UiCommand::RunActiveProfileClean {
            source: "tray_quick",
            skip_confirm: true,
        }),
        2 => {
            // 打开任务管理器
            open_path_shell(Path::new("taskmgr.exe"), false);
        }
        _ => send_ui(UiCommand::ToggleMain),
    }
}

unsafe extern "system" fn host_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let tb_msg = HOST.with(|c| c.borrow().as_ref().map(|h| h.taskbar_msg).unwrap_or(0));
    if tb_msg != 0 && msg == tb_msg {
        tray::recreate();
        refresh_tray_now();
        return 0;
    }

    match msg {
        WM_TIMER => {
            if wparam == TIMER_ID {
                let mem = sysinfo::memory_info();
                let tip = super::build_tooltip(
                    mem.physical_memory.percent_f,
                    mem.page_file.percent_f,
                    mem.system_cache.percent_f,
                );
                tray::update(mem.physical_memory.percent, &tip);
            }
            0
        }
        WM_HOTKEY => {
            if wparam == HOTKEY_ID {
                // 修复 P1-04：全局热键固定跟随当前激活场景配置，不再因开关差异切到全机 WorkingSet
                send_ui(UiCommand::RunActiveProfileClean {
                    source: "hotkey",
                    skip_confirm: true,
                });
            }
            0
        }
        ids::WM_APP_TRAY => {
            let ev = (lparam & 0xFFFF) as u32;
            match ev {
                WM_LBUTTONDBLCLK => {
                    let act = config::get_u32("TrayActionDc", 0);
                    handle_tray_action(act);
                }
                WM_MBUTTONDOWN => {
                    let act = config::get_u32("TrayActionMc", 1);
                    handle_tray_action(act);
                }
                WM_RBUTTONUP => {
                    let mut pt = POINT { x: 0, y: 0 };
                    // SAFETY: 在托盘右键瞬间先用当前隐藏宿主声明本进程前台切换权，优先读取真实托盘图标矩形。
                    unsafe {
                        let _ = GetCursorPos(&mut pt);
                        let _ = SetForegroundWindow(hwnd);
                    }
                    let anchor = match tray::icon_rect() {
                        Some((left, top, right, bottom)) => TrayAnchor::IconRect {
                            left,
                            top,
                            right,
                            bottom,
                        },
                        None => TrayAnchor::Cursor(pt.x, pt.y),
                    };
                    send_ui(UiCommand::OpenTrayMenu { anchor });
                }
                _ => {}
            }
            0
        }
        ids::WM_APP_REFRESH => {
            tray::invalidate();
            refresh_tray_now();
            0
        }
        ids::WM_APP_HOTKEY_REINIT => {
            reinit_hotkey_on_host(hwnd);
            0
        }
        ids::WM_APP_WAKE_MAIN => {
            send_ui(UiCommand::ShowMain);
            0
        }
        ids::WM_APP_BALLOON => {
            let sound = config::get_bool("IsNotificationsSound", true);
            while let Some((title, text, warn)) =
                balloon_queue().lock().ok().and_then(|mut q| q.pop_front())
            {
                let base = if warn { tray::FLAG_WARNING } else { 1 /* NIIF_INFO */ };
                tray::balloon(tray::info_flags(base, sound), &title, &text);
            }
            0
        }
        ids::WM_APP_TRAY_QUIT => {
            unsafe {
                let _ = KillTimer(hwnd, TIMER_ID);
                let _ = UnregisterHotKey(hwnd, HOTKEY_ID as i32);
                DestroyWindow(hwnd);
            }
            0
        }
        WM_DESTROY => {
            tray::destroy();
            unsafe {
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hotkey_modifiers_mapping() {
        assert_eq!(hotkey_modifiers(0), 0);
        assert_eq!(hotkey_modifiers(2), 2); // HOTKEYF_CONTROL -> MOD_CONTROL(2)
        assert_eq!(hotkey_modifiers(4), 1); // HOTKEYF_ALT -> MOD_ALT(1)
        assert_eq!(hotkey_modifiers(1), 4); // HOTKEYF_SHIFT -> MOD_SHIFT(4)
        assert_eq!(hotkey_modifiers(7), 7);
    }

    #[test]
    fn region_label_and_regions_text_valid() {
        crate::locale::init();
        let ws = region_label_for_mask(clean::REDUCT_WORKINGSET);
        assert!(!ws.is_empty());
        assert!(!ws.contains("latest version"));
        assert!(!ws.contains("最新版本"));
        let list = regions_text(clean::REDUCT_MASK_ALL);
        assert_eq!(list.lines().count(), 8);
    }

    #[test]
    fn agent_port_validation_bounds() {
        assert_eq!(AGENT_PORT_DEFAULT, 52427);
        assert!(agent_port_valid(AGENT_PORT_DEFAULT));
        assert_eq!(parse_agent_port("52427"), Some(52427));
        assert_eq!(parse_agent_port(" 9000 "), Some(9000));
        assert_eq!(parse_agent_port("1024"), Some(1024));
        assert_eq!(parse_agent_port("65535"), Some(65535));
        assert_eq!(parse_agent_port("1023"), None);
        assert_eq!(parse_agent_port("65536"), None);
        assert_eq!(parse_agent_port("abc"), None);
    }

    #[test]
    fn templates_are_sane() {
        let rules: serde_json::Value =
            serde_json::from_str(RULES_TEMPLATE).expect("rules template must be valid JSON");
        assert_eq!(rules["version"], 1);
        assert!(rules["protect"].is_array() && rules["trim_allow"].is_array() && rules["trim_deny"].is_array());
        assert!(rules.get("ai").is_none());
        let wl = energy_whitelist_template();
        for name in crate::energy::DEFAULT_WHITELIST {
            assert!(wl.lines().any(|l| l == *name), "白名单模板漏项: {name}");
        }
    }

    #[test]
    fn ensure_file_template_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("memreduct_ui_tpl_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("rules.json");
        ensure_file_template(&path, RULES_TEMPLATE).expect("create template");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), RULES_TEMPLATE);
        std::fs::write(&path, "{\"user\":true}\n").unwrap();
        ensure_file_template(&path, RULES_TEMPLATE).expect("existing untouched");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"user\":true}\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
