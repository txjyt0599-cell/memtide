//! 托盘图标：Shell_NotifyIconW 的增/改/删 与气泡通知
//!
//! 对齐上游 `routine.c` 的 `_r_tray_create` / `_r_tray_destroy` / `_r_tray_setinfo` /
//! `_r_tray_popup`：使用 NOTIFYICON_VERSION_4，私有回调消息 `WM_APP_TRAY`（窗口过程只看
//! `LOWORD(lParam)` 的事件码）。
//!
//! 状态放在 `thread_local!`：所有调用都发生在 UI 线程（窗口过程 / 定时器 / 菜单命令）。

use std::cell::RefCell;

use windows_sys::Win32::Foundation::{HWND, RECT};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_REALTIME, NIF_SHOWTIP, NIF_TIP, NIIF_NOSOUND,
    NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION, NOTIFYICONDATAW,
    NOTIFYICONIDENTIFIER, NOTIFYICON_VERSION_4, Shell_NotifyIconGetRect, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::HICON;

use super::ids::WM_APP_TRAY;
use super::icon;
use super::util::copy_wide;

/// 托盘图标 ID（NIM_* 的 uID；上游用 GUID，本工程用 uID）。
pub const TRAY_UID: u32 = 1;

struct TrayState {
    hwnd: HWND,
    added: bool,
    hicon: HICON,
    /// 当前托盘上那份图标的百分比（`u32::MAX` = 尚未画）。
    icon_pct: u32,
    tip: [u16; 128],
}

impl TrayState {
    fn new() -> Self {
        Self {
            hwnd: std::ptr::null_mut(),
            added: false,
            hicon: std::ptr::null_mut(),
            icon_pct: u32::MAX,
            tip: [0u16; 128],
        }
    }

    fn nid(&self, flags: u32) -> NOTIFYICONDATAW {
        // SAFETY: NOTIFYICONDATAW 全零是合法初值；cbSize 由下面的赋值决定。
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_UID;
        nid.uFlags = flags;
        nid.uCallbackMessage = WM_APP_TRAY;
        nid
    }
}

thread_local! {
    static TRAY: RefCell<TrayState> = RefCell::new(TrayState::new());
}

/// 向任务栏注册托盘图标（重复调用会先删后加，等价于上游 `_r_tray_create` 的 NIM_DELETE + NIM_ADD）。
///
/// 必须在 `hwnd` 有效时调用；TaskbarCreated 广播后也要再调一次。
pub fn create(hwnd: HWND) {
    TRAY.with(|t| {
        let mut st = t.borrow_mut();
        st.hwnd = hwnd;
        let nid = st.nid(0);
        // SAFETY: nid 为本地结构，Shell_NotifyIconW 只读它。
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
        st.added = false;
        st.icon_pct = u32::MAX; // 强制下一次 update 重画

        // 用上一次的图标（如有），否则先画一张 0% 的占位图标。
        let mut hicon = st.hicon;
        if hicon.is_null() {
            match icon::create_icon(0) {
                Some(h) => {
                    hicon = h;
                    st.hicon = h;
                    st.icon_pct = 0;
                }
                None => {
                    hicon = icon::load_app_icon();
                }
            }
        }

        let mut n = st.nid(NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP);
        n.hIcon = hicon;
        n.szTip = st.tip;

        // SAFETY: 同上；本线程拥有窗口和图标句柄。
        let ok = unsafe { Shell_NotifyIconW(NIM_ADD, &n) };
        if ok != 0 {
            st.added = true;
            // 通知栏用 V4 回调格式（LOWORD(lParam) = 事件码，wParam 低/高 16 位 = x/y）。
            let mut vnid = st.nid(0);
            vnid.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            // SAFETY: v4 设置只读结构体。
            unsafe {
                Shell_NotifyIconW(NIM_SETVERSION, &vnid);
            }
        }
    });
}

/// 删除托盘图标并释放动态图标句柄。窗口销毁时调用。
pub fn destroy() {
    TRAY.with(|t| {
        let mut st = t.borrow_mut();
        if !st.hwnd.is_null() {
            let nid = st.nid(0);
            // SAFETY: 仅当曾注册过的 hwnd 有效时调用；失败无副作用。
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &nid);
            }
        }
        st.added = false;
        st.hwnd = std::ptr::null_mut();
        let old = st.hicon;
        st.hicon = std::ptr::null_mut();
        st.icon_pct = u32::MAX;
        if !old.is_null() {
            icon::destroy_icon(old);
        }
    });
}

/// 强制下次 `update` 重画图标（配置改动/设置阈值变化后调用）。
pub fn invalidate() {
    TRAY.with(|t| {
        t.borrow_mut().icon_pct = u32::MAX;
    });
}

/// 刷新托盘图标与 tooltip：百分比变化才重画图标；tooltip 变了才修改 NIF_TIP。
/// 若开机初期任务栏尚未就绪或 Explorer 重启导致托盘丢失，自动重新 `NIM_ADD` 自愈。
/// 返回是否重画了图标。
pub fn update(percent: u32, tip: &str) -> bool {
    let mut redrawn = false;
    let need_create_hwnd: Option<HWND> = TRAY.with(|t| {
        let st = t.borrow();
        if !st.hwnd.is_null() && !st.added {
            Some(st.hwnd)
        } else {
            None
        }
    });
    if let Some(hwnd) = need_create_hwnd {
        create(hwnd);
    }

    TRAY.with(|t| {
        let mut st = t.borrow_mut();
        if st.hwnd.is_null() || !st.added {
            return;
        }
        let pct = percent.min(100);
        let mut flags = 0u32;
        let mut new_icon: HICON = std::ptr::null_mut();

        if st.icon_pct != pct
            && let Some(h) = icon::create_icon(pct) {
                new_icon = h;
                flags |= NIF_ICON;
            }

        let mut next_tip = [0u16; 128];
        copy_wide(&mut next_tip, tip);
        if next_tip != st.tip {
            st.tip = next_tip;
            flags |= NIF_TIP | NIF_SHOWTIP;
        }
        if flags == 0 {
            return;
        }

        let mut n = st.nid(flags);
        if !new_icon.is_null() {
            n.hIcon = new_icon;
        }
        n.szTip = st.tip;
        // SAFETY: n 在栈上且已完整初始化；Shell_NotifyIconW 只读。
        let ok = unsafe { Shell_NotifyIconW(NIM_MODIFY, &n) };
        if ok != 0 {
            if !new_icon.is_null() {
                let old = st.hicon;
                st.hicon = new_icon;
                st.icon_pct = pct;
                redrawn = true;
                if !old.is_null() && old != new_icon {
                    icon::destroy_icon(old);
                }
            }
        } else {
            // 修改失败（典型场景：Explorer 重启后旧托盘句柄失效）：释放未接管图标并立刻重新 ADD 自愈。
            if !new_icon.is_null() {
                icon::destroy_icon(new_icon);
            }
            let hwnd = st.hwnd;
            st.added = false;
            drop(st);
            create(hwnd);
        }
    });
    redrawn
}

/// 气泡通知（`_r_tray_popup` 语义）：`flags` 用 NIIF_INFO/NIIF_WARNING/NIIF_ERROR 组合。
/// 返回是否成功投递。
pub fn balloon(flags: u32, title: &str, text: &str) -> bool {
    TRAY.with(|t| {
        let st = t.borrow();
        if st.hwnd.is_null() {
            return false;
        }
        let mut n = st.nid(NIF_INFO | NIF_REALTIME);
        n.dwInfoFlags = flags;
        copy_wide(&mut n.szInfoTitle, title);
        copy_wide(&mut n.szInfo, text);
        // SAFETY: 结构体局部、只读。
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &n) != 0 }
    })
}

pub fn info_flags(base: u32, sound_enabled: bool) -> u32 {
    if sound_enabled {
        base
    } else {
        base | NIIF_NOSOUND
    }
}

pub const FLAG_WARNING: u32 = NIIF_WARNING;
/// 通过 `Shell_NotifyIconGetRect` 查询托盘图标在屏幕上的精确物理像素矩形 `(left, top, right, bottom)`。
/// 折叠托盘或自定义任务栏无法返回矩形时返回 `None`，由调用方回退到光标坐标。
pub fn icon_rect() -> Option<(i32, i32, i32, i32)> {
    TRAY.with(|t| {
        let st = t.borrow();
        if st.hwnd.is_null() || !st.added {
            return None;
        }
        // SAFETY: NOTIFYICONIDENTIFIER 全零初始化后写入 cbSize/hWnd/uID；guidItem 为零表示按 uID 查找。
        let mut id: NOTIFYICONIDENTIFIER = unsafe { std::mem::zeroed() };
        id.cbSize = std::mem::size_of::<NOTIFYICONIDENTIFIER>() as u32;
        id.hWnd = st.hwnd;
        id.uID = TRAY_UID;
        let mut rc = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        let hr = unsafe { Shell_NotifyIconGetRect(&id, &mut rc) };
        if hr >= 0 && rc.right > rc.left && rc.bottom > rc.top {
            Some((rc.left, rc.top, rc.right, rc.bottom))
        } else {
            None
        }
    })
}

/// 任务栏重建后重新注册（`TaskbarCreated` 广播处理）。
pub fn recreate() {
    let hwnd = TRAY.with(|t| t.borrow().hwnd);
    if !hwnd.is_null() {
        create(hwnd);
    }
}
