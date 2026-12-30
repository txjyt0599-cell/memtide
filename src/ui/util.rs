//! Win32 UI 公共小工具（薄转发至 `crate::proc_util`）。

pub use crate::proc_util::{format_bytes, wide};
#[cfg(test)]
use crate::proc_util::from_wide;

/// 把 Rust 字符串写进定长 `[u16; N]`（截断并保证 NUL 结尾）。
pub fn copy_wide<const N: usize>(dst: &mut [u16; N], s: &str) {
    dst.fill(0);
    for (i, c) in s.encode_utf16().take(N.saturating_sub(1)).enumerate() {
        dst[i] = c;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_roundtrip() {
        let v = wide("物理内存");
        assert_eq!(v.last(), Some(&0));
        assert_eq!(from_wide(&v), "物理内存");
    }

    #[test]
    fn bytes_format() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1_048_576), "1.00 MB");
    }
}
