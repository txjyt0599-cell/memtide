//! MemTide 配置读写（支持便携模式、自动从旧版 `%APPDATA%\Henry++\Mem Reduct` 无损迁移）。
//!
//! - 便携模式：命令行含 `-portable`（`/portable`、`--portable` 同义），或 exe 同目录存在
//!   `portable.dat` / `memtide.ini` / 旧版 `memreduct.ini`；
//! - 非便携路径：`%APPDATA%\MemTide\memtide.ini`（首次若不存在且旧目录存在，自动无损拷贝旧配置与规则）；
//! - 节名：写入 `[memtide]`，读取优先 `[memtide]` 并无缝回退兼容旧 `[memreduct]` 节；
//! - 读取前按文件指纹（mtime + 长度）校验缓存，外部修改 INI 或 `-mcp` 长驻读端口均可即时感知。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::System::WindowsProgramming::{
    GetPrivateProfileStringW, WritePrivateProfileStringW,
};

use crate::proc_util::{file_signature, wide};

const APP_NAME_SHORT: &str = "memtide";
const LEGACY_NAME_SHORT: &str = "memreduct";
const APP_DIR_NAME: &str = "MemTide";
const LEGACY_AUTHOR: &str = "Henry++";
const LEGACY_APP_NAME: &str = "Mem Reduct";
/// 当前 INI 节名（读取兼容旧 `[memreduct]`）。
pub const SECTION: &str = APP_NAME_SHORT;
const LEGACY_SECTION: &str = LEGACY_NAME_SHORT;

struct State {
    ini_path: PathBuf,
    /// 最近一次校验到的 INI 文件指纹；外部改写导致变化时清空缓存重读。
    ini_sig: Option<u64>,
    /// 进程内缓存，避免每次读取都走磁盘
    cache: HashMap<String, String>,
}

static STATE: OnceLock<Mutex<State>> = OnceLock::new();

/// 纯函数：给定 exe 目录、APPDATA 与命令行，决定是否便携
pub(crate) fn decide_portable(exe_dir: &Path, _appdata: Option<&Path>, args: &[String]) -> bool {
    if args_have_portable(args) {
        return true;
    }
    exe_dir.join("portable.dat").is_file()
        || exe_dir.join(format!("{}.ini", APP_NAME_SHORT)).is_file()
        || exe_dir.join(format!("{}.ini", LEGACY_NAME_SHORT)).is_file()
}

/// 命令行是否含 `portable` 开关（`_r_sys_getopt(cmdline, L"portable", NULL)`：
/// 仅接受 `/` 或 `-` 前缀，`--` 亦可；大小写不敏感；允许 `:值` / `=值` / 空格值；跳过 argv[0]）
pub(crate) fn args_have_portable(args: &[String]) -> bool {
    for arg in args.iter().skip(1) {
        let Some(name) = opt_name(arg) else { continue };
        if name.eq_ignore_ascii_case("portable") {
            return true;
        }
    }
    false
}

/// 取 `-xxx` / `/xxx` / `--xxx` 的选项名部分（不含值）。不是选项返回 None。
fn opt_name(arg: &str) -> Option<&str> {
    let rest = arg.strip_prefix('-').or_else(|| arg.strip_prefix('/'))?;
    let rest = rest.strip_prefix('-').unwrap_or(rest);
    if rest.is_empty() {
        return None;
    }
    let end = rest.find([':', '=', ' ']).unwrap_or(rest.len());
    let name = &rest[..end];
    if name.is_empty() { None } else { Some(name) }
}

/// 纯函数：决定 INI 路径（便携优先 `memtide.ini`，若仅存在旧 `memreduct.ini` 则继续使用）
pub(crate) fn decide_ini_path(exe_dir: &Path, appdata: Option<&Path>, portable: bool) -> Option<PathBuf> {
    let file = format!("{}.ini", APP_NAME_SHORT);
    if portable {
        let primary = exe_dir.join(&file);
        let legacy = exe_dir.join(format!("{}.ini", LEGACY_NAME_SHORT));
        if !primary.is_file() && legacy.is_file() {
            Some(legacy)
        } else {
            Some(primary)
        }
    } else {
        appdata.map(|base| base.join(APP_DIR_NAME).join(&file))
    }
}

const MIGRATION_SENTINEL: &str = ".migrated_from_memreduct.done";

/// 原子复制单个旧文件到新路径（绝不覆盖已存在的新版配置；写临时文件校验长度后重命名）。
fn copy_file_atomic_if_missing(src: &Path, dst: &Path) -> Result<bool, String> {
    if !src.is_file() || dst.is_file() {
        return Ok(false);
    }
    let bytes = std::fs::read(src).map_err(|e| format!("读取 {} 失败：{e}", src.display()))?;
    let tmp = dst.with_extension(format!("mig.{}.tmp", std::process::id()));
    std::fs::write(&tmp, &bytes).map_err(|e| format!("写入 {} 失败：{e}", tmp.display()))?;
    let written_len = std::fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
    if written_len != bytes.len() as u64 {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("校验长度不一致：{}", dst.display()));
    }
    if let Err(e) = std::fs::rename(&tmp, dst) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("落盘 {} 失败：{e}", dst.display()));
    }
    Ok(true)
}

/// 非便携模式下：逐文件原子迁移旧版 `%APPDATA%\Henry++\Mem Reduct\` 到 `%APPDATA%\MemTide\`。
///
/// 可靠性保证（修复二轮 P2-03）：
/// - 不以 `memtide.ini` 存在作为迁移完成判据，而是使用独立完成哨兵 `.migrated_from_memreduct.done`；
/// - 逐文件独立检查、原子复制并校验字节数，**绝不覆盖目标目录中用户已有新配置**；
/// - 若任意附属文件复制失败则不写哨兵，下次启动自动断点续迁缺失项。
fn migrate_legacy_appdata_if_needed(appdata: &Path, new_ini: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(new_dir) = new_ini.parent() else {
        return errors;
    };
    let sentinel = new_dir.join(MIGRATION_SENTINEL);
    if sentinel.is_file() {
        return errors;
    }
    let legacy_dir = appdata.join(LEGACY_AUTHOR).join(LEGACY_APP_NAME);
    if !legacy_dir.is_dir() {
        return errors;
    }
    let pairs: [(&str, &str); 6] = [
        ("memreduct.ini", "memtide.ini"),
        ("profiles.json", "profiles.json"),
        ("rules.json", "rules.json"),
        ("agent_token.txt", "agent_token.txt"),
        ("energy_whitelist.txt", "energy_whitelist.txt"),
        ("energy_blacklist.txt", "energy_blacklist.txt"),
    ];
    let has_any_legacy = pairs.iter().any(|(s, _)| legacy_dir.join(s).is_file());
    if !has_any_legacy {
        return errors;
    }
    if let Err(e) = std::fs::create_dir_all(new_dir) {
        errors.push(format!("创建配置目录失败：{e}"));
        return errors;
    }

    let mut copied: Vec<String> = Vec::new();
    for (src_name, dst_name) in pairs {
        let src = legacy_dir.join(src_name);
        let dst = new_dir.join(dst_name);
        match copy_file_atomic_if_missing(&src, &dst) {
            Ok(true) => copied.push(format!("{src_name}->{dst_name}")),
            Ok(false) => {}
            Err(e) => errors.push(e),
        }
    }

    // 仅当全部存在且零错误时写入完成哨兵，失败项留待下次启动断点恢复
    if errors.is_empty() {
        let body = format!(
            "migrated_from={}\r\ncopied={}\r\n",
            legacy_dir.display(),
            copied.join(",")
        );
        let _ = std::fs::write(&sentinel, body);
    }
    errors
}

/// 读单个键（Profile API，null 结尾宽字符串）。失败/空返回 None。
fn read_ini_string(path: &Path, section: &str, key: &str) -> Option<String> {
    let path_w = wide(&path.to_string_lossy());
    let section_w = wide(section);
    let key_w = wide(key);
    let mut buf: Vec<u16> = vec![0; 2048];
    loop {
        // GetPrivateProfileStringW(section, key, default, out, size, path)
        // SAFETY: 所有指针来自存活到调用结束的 Vec；nSize 为 buf 的 u16 数量。
        let n = unsafe {
            GetPrivateProfileStringW(
                section_w.as_ptr(),
                key_w.as_ptr(),
                std::ptr::null(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                path_w.as_ptr(),
            )
        };
        if n == 0 {
            return None;
        }
        // 缓冲区不足：Windows 返回 size-1 并填满，需扩大。单个值上限约 32K（Profile API 限制）。
        if (n as usize) >= buf.len() - 1 {
            if buf.len() >= 32768 {
                return Some(String::from_utf16_lossy(&buf[..n as usize]));
            }
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        return Some(String::from_utf16_lossy(&buf[..n as usize]));
    }
}

/// 写单个键（null value 删除键）；返回是否成功（API 返回非 0）。
fn write_ini_string(path: &Path, section: &str, key: &str, value: &str) -> bool {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        // 仅首次写入时创建目录（计划：目录不存在时在首次写入时创建）
        let _ = std::fs::create_dir_all(parent);
    }
    let path_w = wide(&path.to_string_lossy());
    let section_w = wide(section);
    let key_w = wide(key);
    let value_w = wide(value);
    // SAFETY: 指针均指向以 0 结尾的存活宽字符串
    unsafe {
        WritePrivateProfileStringW(section_w.as_ptr(), key_w.as_ptr(), value_w.as_ptr(), path_w.as_ptr()) != 0
    }
}

/// 默认的 exe 目录（当前可执行文件所在目录；取不到时用当前目录）
fn default_exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

fn default_appdata() -> Option<PathBuf> {
    std::env::var_os("APPDATA").filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// 解析 exe 目录/APPDATA/argv 并构造进程级状态（不打印、不 panic）
fn build_state() -> Mutex<State> {
    let exe_dir = default_exe_dir();
    let appdata = default_appdata();
    let args: Vec<String> = std::env::args().collect();
    let portable = decide_portable(&exe_dir, appdata.as_deref(), &args);
    let ini_path = decide_ini_path(&exe_dir, appdata.as_deref(), portable)
        // APPDATA 缺失且非便携：退回 exe 同目录（不 panic）
        .unwrap_or_else(|| exe_dir.join(format!("{}.ini", APP_NAME_SHORT)));
    if !portable && let Some(ref base) = appdata {
        let _ = migrate_legacy_appdata_if_needed(base, &ini_path);
    }
    let ini_sig = file_signature(&ini_path);
    Mutex::new(State { ini_path, ini_sig, cache: HashMap::new() })
}

/// 解析并缓存路径。不打印、不 panic；重复调用幂等。
pub fn init() {
    STATE.get_or_init(build_state);
}

fn state() -> &'static Mutex<State> {
    STATE.get_or_init(build_state)
}

/// 当前生效的 INI 路径（未 init 时按需惰性解析）
pub fn ini_path() -> PathBuf {
    let st = state().lock().unwrap_or_else(|e| e.into_inner());
    st.ini_path.clone()
}

impl State {
    fn get_cached(&mut self, key: &str) -> Option<String> {
        let cur_sig = file_signature(&self.ini_path);
        if cur_sig != self.ini_sig {
            self.cache.clear();
            self.ini_sig = cur_sig;
        }
        if let Some(v) = self.cache.get(key) {
            return if v.is_empty() { None } else { Some(v.clone()) };
        }
        let value = read_ini_string(&self.ini_path, SECTION, key)
            .or_else(|| read_ini_string(&self.ini_path, LEGACY_SECTION, key))
            .unwrap_or_default();
        self.cache.insert(key.to_string(), value.clone());
        if value.is_empty() { None } else { Some(value) }
    }

    fn set_cached(&mut self, key: &str, value: &str) {
        let _ = write_ini_string(&self.ini_path, SECTION, key, value);
        self.ini_sig = file_signature(&self.ini_path);
        self.cache.insert(key.to_string(), value.to_string());
    }
}

/// 原始字符串读取（未设/为空返回 None，供类型方法区分“缺省”）
fn raw_get(key: &str) -> Option<String> {
    let mut st = state().lock().unwrap_or_else(|e| e.into_inner());
    st.get_cached(key)
}

fn raw_set(key: &str, value: &str) {
    let mut st = state().lock().unwrap_or_else(|e| e.into_inner());
    st.set_cached(key, value);
}

/// 解析 bool 文本（宽容）：true/false、1/0、yes/no、on/off；其余 None
pub(crate) fn parse_bool_text(s: &str) -> Option<bool> {
    let t = s.trim().trim_matches('"').trim();
    if t.eq_ignore_ascii_case("true") || t == "1" || t.eq_ignore_ascii_case("yes") || t.eq_ignore_ascii_case("on") {
        Some(true)
    } else if t.eq_ignore_ascii_case("false") || t == "0" || t.eq_ignore_ascii_case("no") || t.eq_ignore_ascii_case("off") {
        Some(false)
    } else {
        None
    }
}

/// 解析无符号整数（十进制或 0x 十六进制），失败 None
pub(crate) fn parse_u32_text(s: &str) -> Option<u32> {
    let t = s.trim().trim_matches('"').trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

/// 解析有符号 64 位整数（十进制或 0x 十六进制），失败 None
pub(crate) fn parse_i64_text(s: &str) -> Option<i64> {
    let t = s.trim().trim_matches('"').trim();
    let (neg, body) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t),
    };
    let parsed = if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        body.parse::<i64>().ok()
    }?;
    if neg { parsed.checked_neg() } else { Some(parsed) }
}

pub fn get_bool(key: &str, default: bool) -> bool {
    raw_get(key).and_then(|s| parse_bool_text(&s)).unwrap_or(default)
}

pub fn set_bool(key: &str, value: bool) {
    raw_set(key, if value { "true" } else { "false" });
}

pub fn get_u32(key: &str, default: u32) -> u32 {
    raw_get(key).and_then(|s| parse_u32_text(&s)).unwrap_or(default)
}

pub fn set_u32(key: &str, value: u32) {
    raw_set(key, &value.to_string());
}

pub fn get_i64(key: &str, default: i64) -> i64 {
    raw_get(key).and_then(|s| parse_i64_text(&s)).unwrap_or(default)
}

pub fn set_i64(key: &str, value: i64) {
    raw_set(key, &value.to_string());
}

pub fn get_string(key: &str, default: &str) -> String {
    raw_get(key).unwrap_or_else(|| default.to_string())
}

pub fn set_string(key: &str, value: &str) {
    raw_set(key, value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bool_variants() {
        assert_eq!(parse_bool_text("true"), Some(true));
        assert_eq!(parse_bool_text(" TRUE "), Some(true));
        assert_eq!(parse_bool_text("1"), Some(true));
        assert_eq!(parse_bool_text("false"), Some(false));
        assert_eq!(parse_bool_text("0"), Some(false));
        assert_eq!(parse_bool_text("\"true\""), Some(true));
        assert_eq!(parse_bool_text("maybe"), None);
    }

    #[test]
    fn parse_numbers() {
        assert_eq!(parse_u32_text("90"), Some(90));
        assert_eq!(parse_u32_text(" 0x1F "), Some(0x1F));
        assert_eq!(parse_u32_text("-1"), None);
        assert_eq!(parse_i64_text("-5"), Some(-5));
        assert_eq!(parse_i64_text("1720000000"), Some(1720000000));
        assert_eq!(parse_i64_text("0x10"), Some(16));
        assert_eq!(parse_i64_text("abc"), None);
    }

    #[test]
    fn portable_detection_pure() {
        let dir = std::env::temp_dir().join("memtide_cfg_test_nonexistent_dir_xyz");
        let exe_dir = dir.join("exe");
        let appdata = dir.join("appdata");
        // 无文件、无参数 → 非便携
        assert!(!decide_portable(&exe_dir, Some(&appdata), &["memtide.exe".into()]));
        // 命令行 -portable
        let args: Vec<String> = ["memtide.exe", "-portable"].iter().map(|s| s.to_string()).collect();
        assert!(decide_portable(&exe_dir, Some(&appdata), &args));
        // /PORTABLE 与 --portable
        assert!(args_have_portable(&["x".into(), "/PORTABLE".into()]));
        assert!(args_have_portable(&["x".into(), "--portable".into()]));
        assert!(!args_have_portable(&["x".into(), "portable".into()]));
        // 路径选择
        let p = decide_ini_path(&exe_dir, Some(&appdata), true).unwrap();
        assert_eq!(p, exe_dir.join("memtide.ini"));
        let r = decide_ini_path(&exe_dir, Some(&appdata), false).unwrap();
        assert_eq!(r, appdata.join("MemTide").join("memtide.ini"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ini_roundtrip_and_legacy_section_fallback() {
        let dir = std::env::temp_dir().join(format!("memtide_cfg_test_{}", std::process::id()));
        let ini = dir.join("memtide.ini");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(read_ini_string(&ini, SECTION, "AutoreductEnable").is_none());
        assert!(write_ini_string(&ini, LEGACY_SECTION, "LegacyKey", "77"));
        let mut st = State {
            ini_path: ini.clone(),
            ini_sig: file_signature(&ini),
            cache: HashMap::new(),
        };
        assert_eq!(st.get_cached("LegacyKey").as_deref(), Some("77"));
        st.set_cached("LegacyKey", "88");
        assert_eq!(st.get_cached("LegacyKey").as_deref(), Some("88"));
        assert!(write_ini_string(&ini, SECTION, "TrayFont", "微软雅黑, 12"));
        assert_eq!(read_ini_string(&ini, SECTION, "TrayFont").as_deref(), Some("微软雅黑, 12"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_appdata_migration_is_nondestructive_and_recovers_partial_failure() {
        let dir = std::env::temp_dir().join(format!("memtide_mig_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let legacy_dir = dir.join(LEGACY_AUTHOR).join(LEGACY_APP_NAME);
        let new_dir = dir.join(APP_DIR_NAME);
        std::fs::create_dir_all(&legacy_dir).unwrap();
        std::fs::create_dir_all(&new_dir).unwrap();

        std::fs::write(legacy_dir.join("memreduct.ini"), "[memreduct]\r\nAgentApiPort=52429\r\n").unwrap();
        std::fs::write(legacy_dir.join("profiles.json"), "{\"version\":1,\"active\":\"daily\"}").unwrap();
        std::fs::write(legacy_dir.join("rules.json"), "{\"version\":1,\"protect\":[]}").unwrap();

        // 模拟「上次迁移中途中断」：新版 memtide.ini 已存在且被用户修改过，但 profiles.json / rules.json 尚未迁完且无完成哨兵
        let new_ini = new_dir.join("memtide.ini");
        std::fs::write(&new_ini, "[memtide]\r\nAgentApiPort=55555\r\n").unwrap();

        let errs = migrate_legacy_appdata_if_needed(&dir, &new_ini);
        assert!(errs.is_empty(), "断点续迁应零错误：{errs:?}");
        // 已有新版配置绝不被静默覆盖
        assert_eq!(
            std::fs::read_to_string(&new_ini).unwrap(),
            "[memtide]\r\nAgentApiPort=55555\r\n"
        );
        // 缺失的附属文件完整补迁
        assert!(new_dir.join("profiles.json").is_file());
        assert!(new_dir.join("rules.json").is_file());
        assert!(new_dir.join(MIGRATION_SENTINEL).is_file());
        assert!(legacy_dir.join("memreduct.ini").is_file(), "旧目录文件保持只读不删");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_invalidates_on_external_ini_change() {
        let dir = std::env::temp_dir().join(format!("memtide_cfg_hotreload_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ini = dir.join("memtide.ini");
        std::fs::write(&ini, "[memtide]\r\nAgentApiPort=52427\r\n").unwrap();
        let mut st = State {
            ini_path: ini.clone(),
            ini_sig: file_signature(&ini),
            cache: HashMap::new(),
        };
        assert_eq!(st.get_cached("AgentApiPort").as_deref(), Some("52427"));
        std::fs::write(&ini, "[memtide]\r\nAgentApiPort=52499\r\nExtra=1\r\n").unwrap();
        assert_eq!(st.get_cached("AgentApiPort").as_deref(), Some("52499"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
