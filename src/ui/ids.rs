//! 托盘宿主私有窗口消息与本地化字符串 ID 别名
//!
//! 字符串统一走 `crate::locale::s(id)`（内置完整 98 条英文回退表）。

// ── 托盘宿主私有窗口消息 ──────────────────────────────────────────────────
pub const WM_APP_TRAY: u32 = 0x8000 + 1;
pub const WM_APP_REFRESH: u32 = 0x8000 + 2;
pub const WM_APP_HOTKEY_REINIT: u32 = 0x8000 + 3;
pub const WM_APP_WAKE_MAIN: u32 = 0x8000 + 4;
pub const WM_APP_BALLOON: u32 = 0x8000 + 5;
pub const WM_APP_TRAY_QUIT: u32 = 0x8000 + 6;

/// 字符串 ID 别名（透传 `locale::ids`，仅保留当前 UI 实际使用的常量）。
pub mod sid {
    use crate::locale::ids::*;

    pub const GROUP_1: u32 = IDS_GROUP_1;
    pub const GROUP_2: u32 = IDS_GROUP_2;
    pub const GROUP_3: u32 = IDS_GROUP_3;

    pub const QUESTION_WARNING: u32 = IDS_QUESTION_WARNING;

    pub const MEMREGION_WORKINGSET: u32 = IDS_MEMREGION_WORKINGSET;
    pub const MEMREGION_SYSTEMFILECACHE: u32 = IDS_MEMREGION_SYSTEMFILECACHE;
    pub const MEMREGION_MODIFIEDFILECACHE: u32 = IDS_MEMREGION_MODIFIEDFILECACHE;
    pub const MEMREGION_MODIFIEDLIST: u32 = IDS_MEMREGION_MODIFIEDLIST;
    pub const MEMREGION_STANDBYLIST: u32 = IDS_MEMREGION_STANDBYLIST;
    pub const MEMREGION_STANDBYLISTPRIORITY0: u32 = IDS_MEMREGION_STANDBYLISTPRIORITY0;
    pub const MEMREGION_REGISTRYCACHE: u32 = IDS_MEMREGION_REGISTRYCACHE;
    pub const MEMREGION_COMBINEMEMORYLISTS: u32 = IDS_MEMREGION_COMBINEMEMORYLISTS;
}

/// 统一走 `locale::s`（已内置全部 98 条英文回退表）。
#[inline]
pub fn tr(sid: u32) -> String {
    crate::locale::s(sid)
}

/// 内存区域标签（传入 `sid::MEMREGION_*`，禁止传入原始掩码位）。
#[inline]
pub fn region_label(sid: u32) -> String {
    crate::locale::s(sid)
}
