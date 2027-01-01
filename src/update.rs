//! GitHub Release 版本更新检测与安全原子自更新模块（原生 WinHTTP + SHA-256 强校验 + 无缝重启）。
//!
//! 设计要点：
//! - **可开关检测 + 手动/自动双模式**：
//!   - `CheckUpdatesEnable` 控制是否启用定期检测（仅打开主窗且满 24 小时触发一次，托盘驻留零网络唤醒）；
//!   - `UpdateMode::Manual`（手动选择更新）：发现新版本后提醒并由用户一键「下载并替换」或前往发布页；
//!   - `UpdateMode::Auto`（自动更新）：发现新版本后自动后台流式下载、强校验 SHA-256、原子替换并无缝重启；
//! - **限流自愈**：优先调 GitHub Releases REST API；若共享代理触发 `403/429` 限流，自动降级探测
//!   `/releases/latest` 的 `302 Location` 重定向头（零 API 额度消耗）；
//! - **强制完整性校验**：自动/一键替换必须验证 `MZ` PE 文件头、合理体积区间以及与 GitHub API
//!   `asset.digest` 或同版本 `SHA256SUMS.txt` 逐字节一致的 SHA-256 摘要，缺摘要或校验失败一律拒绝替换；
//! - **Windows NTFS 零弹窗原子替换**：在同目录流式落盘 `.update.new` → 校验通过后将运行中的 `memtide.exe`
//!   重命名为 `.old` → 将 `.update.new` 原子重命名为 `memtide.exe`（失败立即回滚 `.old`）；随后由主流程
//!   优雅关闭托盘、本地 DNS 守护、EcoQoS 与单实例互斥量，直接拉起新版 `memtide.exe`（继承管理员令牌免 UAC），
//!   新进程启动先等待旧 PID 退出并自动清理 `.old`。

use std::cmp::Ordering;
use std::ffi::c_void;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::Deserialize;
use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject};

use crate::proc_util::wide;

pub const GITHUB_REPO: &str = "txjyt0599-cell/memtide";
pub const REPO_URL: &str = "https://github.com/txjyt0599-cell/memtide";
pub const RELEASES_PAGE_URL: &str = "https://github.com/txjyt0599-cell/memtide/releases";
pub const LATEST_API_URL: &str = "https://api.github.com/repos/txjyt0599-cell/memtide/releases/latest";
pub const LATEST_WEB_URL: &str = "https://github.com/txjyt0599-cell/memtide/releases/latest";

/// 固定主程序文件名（后续版本均保持 `memtide.exe` 不带版本号，避免更新后破坏计划任务与 DNS 守护）。
pub const CANONICAL_EXE_NAME: &str = "memtide.exe";
/// 便携压缩包稳定文件名（便于 `/releases/latest/download/...` 永久直链与更新器识别）。
pub const CANONICAL_PORTABLE_ZIP_NAME: &str = "MemTide-windows-x64-portable.zip";
/// 发布包 SHA-256 校验清单文件名。
pub const SHA256SUMS_NAME: &str = "SHA256SUMS.txt";

/// 自动更新检测最小间隔（24 小时），避免频繁访问 GitHub 触发匿名限流。
pub const AUTO_CHECK_INTERVAL_SECS: i64 = 24 * 3600;

const MAX_UPDATE_RESPONSE_BYTES: usize = 512 * 1024;
const MIN_BINARY_BYTES: u64 = 512 * 1024;
const MAX_BINARY_BYTES: u64 = 32 * 1024 * 1024;
const DOWNLOAD_TOTAL_BUDGET: std::time::Duration = std::time::Duration::from_secs(120);
const GITHUB_API_HEADERS: &str =
    "Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n";

/// 检测到新版本后的更新策略（设置项 `UpdateMode`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpdateMode {
    /// 发现新版本后仅提示，由用户手动点击「下载并替换」或前往发布页。
    #[default]
    Manual,
    /// 发现新版本后自动下载、校验 SHA-256、原子替换并无缝重启。
    Auto,
}

impl UpdateMode {
    pub fn from_config(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "automatic" | "1" | "true" => Self::Auto,
            _ => Self::Manual,
        }
    }

    pub fn as_config(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Auto => "auto",
        }
    }
}

/// 解析后的语义化版本号（遵循 SemVer 2.0 比较顺序）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => cmp_prerelease(a, b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn cmp_prerelease(a: &str, b: &str) -> Ordering {
    let mut ai = a.split('.');
    let mut bi = b.split('.');
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(pa), Some(pb)) => {
                let ord = match (pa.parse::<u64>(), pb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => pa.cmp(pb),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

/// 去掉前导 `v`/`V` 与首尾空白。
pub fn normalize_version(raw: &str) -> String {
    raw.trim().trim_start_matches(['v', 'V']).trim().to_string()
}

/// 解析版本号（支持 `v0.5.3`、`0.5.3`、`0.5.3-rc.1`、`0.5.3+build`）。
pub fn parse_semver(raw: &str) -> Option<SemVer> {
    let cleaned = normalize_version(raw);
    if cleaned.is_empty() {
        return None;
    }
    let without_build = cleaned.split('+').next().unwrap_or("");
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) if !p.trim().is_empty() => (c, Some(p.trim().to_string())),
        Some((c, _)) => (c, None),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = match parts.next() {
        Some(p) => p.parse::<u64>().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some(SemVer {
        major,
        minor,
        patch,
        prerelease: pre,
    })
}

/// 判断 `latest` 是否严格高于 `current`。
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

/// 严格校验准备交由系统浏览器打开或发起自更新请求的本仓 GitHub HTTPS 链接。
pub fn is_safe_release_url(url: &str) -> bool {
    let u = url.trim();
    if u.is_empty() || u.chars().any(|c| c.is_whitespace() || c.is_control() || c == '"') {
        return false;
    }
    u == REPO_URL || u.starts_with(&format!("{REPO_URL}/"))
}

/// 当前正在运行的可执行文件名（如 `memtide.exe`）。
pub fn current_exe_filename() -> Option<String> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
}

/// 检测可执行文件名是否仍带有版本号后缀（如 `memtide-v0.5.2-windows-x64.exe`）。
pub fn has_versioned_exe_name(filename: &str) -> bool {
    let name = Path::new(filename)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(filename)
        .trim();
    let lower = name.to_ascii_lowercase();
    if lower == CANONICAL_EXE_NAME || !lower.ends_with(".exe") {
        return false;
    }
    let stem = lower.trim_end_matches(".exe");
    if !stem.starts_with("memtide") {
        return false;
    }
    let suffix = &stem["memtide".len()..];
    if suffix.is_empty() {
        return false;
    }
    let bytes = suffix.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'v'
            && i + 1 < bytes.len()
            && bytes[i + 1].is_ascii_digit()
            && (i == 0 || matches!(bytes[i - 1], b'-' | b'_' | b'.' | b' '))
        {
            return true;
        }
        if bytes[i] == b'.'
            && i > 0
            && i + 1 < bytes.len()
            && bytes[i - 1].is_ascii_digit()
            && bytes[i + 1].is_ascii_digit()
        {
            return true;
        }
    }
    false
}

/// 判断是否应触发每 24 小时一次的自动检查。
pub fn should_auto_check(enabled: bool, last_check_unix: i64, now_unix: i64) -> bool {
    if !enabled {
        return false;
    }
    last_check_unix <= 0 || now_unix.saturating_sub(last_check_unix) >= AUTO_CHECK_INTERVAL_SECS
}

/// 校验并规范化 64 位小写 SHA-256 十六进制字符串（自动剥离可选 `sha256:` 前缀）。
pub fn parse_sha256_hex(raw: &str) -> Option<String> {
    let s = raw.trim();
    let hex = s
        .strip_prefix("sha256:")
        .or_else(|| s.strip_prefix("SHA256:"))
        .unwrap_or(s)
        .trim();
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

/// 从 `SHA256SUMS.txt` 文本中查找匹配目标文件名（如 `memtide.exe`）的 SHA-256 校验值。
pub fn parse_sha256sums_for_asset(content: &str, asset_name: &str) -> Option<String> {
    let want = asset_name.trim().to_ascii_lowercase();
    if want.is_empty() {
        return None;
    }
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash_tok) = parts.next() else {
            continue;
        };
        let Some(file_tok) = parts.next() else {
            continue;
        };
        let clean_name = file_tok
            .trim_start_matches('*')
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(file_tok)
            .to_ascii_lowercase();
        if clean_name == want
            && let Some(hex) = parse_sha256_hex(hash_tok)
        {
            return Some(hex);
        }
    }
    None
}

/// 从 GitHub Release 解析出的新版本元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub version: String,
    pub title: String,
    pub html_url: String,
    pub published_date: String,
    pub summary: String,
    pub exe_asset_name: Option<String>,
    pub exe_download_url: Option<String>,
    pub exe_sha256: Option<String>,
    pub sha256sums_url: Option<String>,
    pub zip_download_url: Option<String>,
    pub via_redirect_fallback: bool,
}

/// 单次更新检查结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckOutcome {
    UpToDate {
        latest_version: String,
        html_url: String,
    },
    UpdateAvailable(Box<ReleaseInfo>),
}

/// 自更新下载/校验/替换阶段进度回调。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateApplyProgress {
    Downloading {
        downloaded_bytes: u64,
        total_bytes: Option<u64>,
    },
    Verifying,
    Applying,
}

/// 前端展示用更新状态机。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum UpdateCheckState {
    #[default]
    Idle,
    Checking,
    UpToDate {
        checked_at_unix: i64,
        latest_version: String,
    },
    UpdateAvailable {
        checked_at_unix: i64,
        info: ReleaseInfo,
    },
    Downloading {
        info: ReleaseInfo,
        downloaded_bytes: u64,
        total_bytes: Option<u64>,
    },
    Verifying {
        info: ReleaseInfo,
    },
    Applying {
        info: ReleaseInfo,
    },
    Failed {
        checked_at_unix: i64,
        error: String,
        last_release: Option<ReleaseInfo>,
    },
}

impl UpdateCheckState {
    /// 若存在新版本且未被用户忽略，则返回该版本元数据。
    pub fn visible_update(&self, ignored_version: &str) -> Option<&ReleaseInfo> {
        match self {
            Self::UpdateAvailable { info, .. } => {
                let ign = normalize_version(ignored_version);
                if !ign.is_empty() && ign.eq_ignore_ascii_case(&info.version) {
                    None
                } else {
                    Some(info)
                }
            }
            _ => None,
        }
    }

    pub fn is_checking(&self) -> bool {
        matches!(self, Self::Checking)
    }

    pub fn is_updating(&self) -> bool {
        matches!(
            self,
            Self::Downloading { .. } | Self::Verifying { .. } | Self::Applying { .. }
        )
    }

    pub fn is_busy(&self) -> bool {
        self.is_checking() || self.is_updating()
    }

    /// 返回当前可立即安装的版本元数据（包括下载失败后可一键重试的缓存版本）。
    pub fn installable_release(&self) -> Option<&ReleaseInfo> {
        match self {
            Self::UpdateAvailable { info, .. } => Some(info),
            Self::Failed {
                last_release: Some(info),
                ..
            } => Some(info),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct GitHubReleaseDto {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    published_at: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GitHubAssetDto>,
}

#[derive(Debug, Deserialize)]
struct GitHubAssetDto {
    #[serde(default)]
    name: String,
    #[serde(default)]
    browser_download_url: String,
    #[serde(default)]
    digest: Option<String>,
}

fn summarize_release_body(body: &str) -> String {
    let mut lines = Vec::new();
    let mut in_code_fence = false;
    for raw in body.lines() {
        let t = raw.trim();
        if t.starts_with("```") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence || t.is_empty() || t.starts_with('#') {
            continue;
        }
        let lower = t.to_ascii_lowercase();
        if lower.contains("sha256") || lower.contains("sha-256") {
            continue;
        }
        let cleaned = t
            .trim_start_matches(['-', '*', '•', ' '])
            .replace("**", "")
            .replace('`', "");
        let cleaned = cleaned.trim();
        if cleaned.is_empty() {
            continue;
        }
        let clipped: String = if cleaned.chars().count() > 64 {
            let mut s: String = cleaned.chars().take(63).collect();
            s.push('…');
            s
        } else {
            cleaned.to_string()
        };
        lines.push(format!("• {clipped}"));
        if lines.len() >= 3 {
            break;
        }
    }
    lines.join("\n")
}

/// 纯函数：解析 GitHub Releases API JSON 为安全的 `ReleaseInfo`。
pub fn parse_github_release_json(json_text: &str) -> Result<ReleaseInfo, String> {
    let dto: GitHubReleaseDto =
        serde_json::from_str(json_text).map_err(|e| format!("解析 GitHub Release JSON 失败：{e}"))?;
    if dto.draft || dto.prerelease {
        return Err("最新版本为草稿或预发布版，已跳过。".to_string());
    }
    let tag_name = dto.tag_name.trim().to_string();
    let version = normalize_version(&tag_name);
    if parse_semver(&version).is_none() {
        return Err(format!("GitHub 标签版本号无效：{tag_name}"));
    }

    let fallback_html = format!("{RELEASES_PAGE_URL}/tag/{tag_name}");
    let html_url = if is_safe_release_url(&dto.html_url) {
        dto.html_url.trim().to_string()
    } else {
        fallback_html
    };

    let title = if dto.name.trim().is_empty() {
        format!("MemTide v{version}")
    } else {
        dto.name.trim().to_string()
    };
    let published_date = dto
        .published_at
        .trim()
        .split('T')
        .next()
        .unwrap_or("")
        .to_string();

    // 优先匹配固定主程序名 `memtide.exe`；兼容旧版 `memtide-v*.exe` 资产
    let mut exe_exact: Option<(String, String, Option<String>)> = None;
    let mut exe_fallback: Option<(String, String, Option<String>)> = None;
    let mut zip_exact: Option<String> = None;
    let mut zip_fallback: Option<String> = None;
    let mut sha256sums_url: Option<String> = None;

    for asset in &dto.assets {
        let url = asset.browser_download_url.trim();
        if !is_safe_release_url(url) {
            continue;
        }
        let orig_name = asset.name.trim();
        let lower_name = orig_name.to_ascii_lowercase();
        let digest = asset.digest.as_deref().and_then(parse_sha256_hex);

        if lower_name == CANONICAL_EXE_NAME {
            exe_exact = Some((orig_name.to_string(), url.to_string(), digest));
        } else if lower_name.starts_with("memtide") && lower_name.ends_with(".exe") {
            exe_fallback.get_or_insert_with(|| (orig_name.to_string(), url.to_string(), digest));
        } else if lower_name == CANONICAL_PORTABLE_ZIP_NAME.to_ascii_lowercase() {
            zip_exact = Some(url.to_string());
        } else if lower_name.starts_with("memtide") && lower_name.ends_with(".zip") {
            zip_fallback.get_or_insert_with(|| url.to_string());
        } else if lower_name == SHA256SUMS_NAME.to_ascii_lowercase() {
            sha256sums_url = Some(url.to_string());
        }
    }

    let (exe_asset_name, exe_download_url, exe_sha256) = match exe_exact.or(exe_fallback) {
        Some((n, u, d)) => (Some(n), Some(u), d),
        None => (None, None, None),
    };

    Ok(ReleaseInfo {
        tag_name,
        version,
        title,
        html_url,
        published_date,
        summary: summarize_release_body(&dto.body),
        exe_asset_name,
        exe_download_url,
        exe_sha256,
        sha256sums_url,
        zip_download_url: zip_exact.or(zip_fallback),
        via_redirect_fallback: false,
    })
}

/// 纯函数：从 `/releases/latest` 的 302 `Location` 头中提取标签并构建 `ReleaseInfo`（不消耗 GitHub API 额度）。
pub fn parse_redirect_location(location: &str) -> Result<ReleaseInfo, String> {
    let loc = location.trim();
    let marker = "/releases/tag/";
    let idx = loc
        .find(marker)
        .ok_or_else(|| "GitHub 重定向地址未包含发布标签（仓库可能尚无 Release）".to_string())?;
    let raw_tag = loc[idx + marker.len()..]
        .split(['?', '#', '/'])
        .next()
        .unwrap_or("")
        .trim();
    let version = normalize_version(raw_tag);
    if raw_tag.is_empty() || parse_semver(&version).is_none() {
        return Err(format!("GitHub 重定向标签格式无效：{raw_tag}"));
    }
    let tag_name = raw_tag.to_string();
    let html_url = format!("{RELEASES_PAGE_URL}/tag/{tag_name}");
    let exe_download_url = Some(format!(
        "{RELEASES_PAGE_URL}/download/{tag_name}/{CANONICAL_EXE_NAME}"
    ));
    let sha256sums_url = Some(format!(
        "{RELEASES_PAGE_URL}/download/{tag_name}/{SHA256SUMS_NAME}"
    ));
    let zip_download_url = Some(format!(
        "{RELEASES_PAGE_URL}/download/{tag_name}/{CANONICAL_PORTABLE_ZIP_NAME}"
    ));
    Ok(ReleaseInfo {
        tag_name,
        version: version.clone(),
        title: format!("MemTide v{version}"),
        html_url,
        published_date: String::new(),
        summary: String::new(),
        exe_asset_name: Some(CANONICAL_EXE_NAME.to_string()),
        exe_download_url,
        exe_sha256: None,
        sha256sums_url,
        zip_download_url,
        via_redirect_fallback: true,
    })
}

/// 检查 GitHub 最新 Release（主通道 API + 403/429 限流或网络异常时自动回退 302 重定向探测）。
pub fn check_for_updates() -> Result<UpdateCheckOutcome, String> {
    check_latest_release_with_endpoints(crate::policy::VERSION, LATEST_API_URL, LATEST_WEB_URL)
}

/// 可测试入口：允许单元测试传入本地 `127.0.0.1` 模拟端点验证真实 WinHTTP 行为。
pub fn check_latest_release_with_endpoints(
    current_version: &str,
    api_url: &str,
    latest_web_url: &str,
) -> Result<UpdateCheckOutcome, String> {
    let api_result = winhttp_get_text(api_url, Some(GITHUB_API_HEADERS), true);
    let info = match api_result {
        Ok(resp) if resp.status_code == 200 => parse_github_release_json(&resp.body)?,
        Ok(resp) if matches!(resp.status_code, 403 | 429) => {
            fetch_via_redirect_fallback(latest_web_url).map_err(|fb_err| {
                format!(
                    "GitHub API 触发匿名限流 (HTTP {})，且回退检测失败：{fb_err}",
                    resp.status_code
                )
            })?
        }
        Ok(resp) if resp.status_code == 404 => {
            fetch_via_redirect_fallback(latest_web_url)
                .map_err(|_| "GitHub 仓库暂无可检测的正式 Release。".to_string())?
        }
        Ok(resp) => {
            fetch_via_redirect_fallback(latest_web_url)
                .map_err(|_| format!("GitHub 接口返回异常状态码 HTTP {}", resp.status_code))?
        }
        Err(api_err) => fetch_via_redirect_fallback(latest_web_url).map_err(|_| api_err)?,
    };

    if is_newer_version(current_version, &info.version) {
        Ok(UpdateCheckOutcome::UpdateAvailable(Box::new(info)))
    } else {
        Ok(UpdateCheckOutcome::UpToDate {
            latest_version: info.version,
            html_url: info.html_url,
        })
    }
}

fn fetch_via_redirect_fallback(latest_web_url: &str) -> Result<ReleaseInfo, String> {
    let resp = winhttp_get_text(latest_web_url, None, false)?;
    if (300..400).contains(&resp.status_code) {
        let loc = resp
            .location
            .as_deref()
            .ok_or_else(|| "GitHub 重定向响应缺少 Location 头".to_string())?;
        parse_redirect_location(loc)
    } else {
        Err(format!("回退页返回非重定向状态码 HTTP {}", resp.status_code))
    }
}

// ── 下载、SHA-256 强制校验、NTFS 原子替换与无缝重启交接 ────────────────────

fn sibling_with_suffix(exe_path: &Path, suffix: &str) -> PathBuf {
    let mut name = exe_path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| CANONICAL_EXE_NAME.into());
    name.push(suffix);
    exe_path.with_file_name(name)
}

/// 在下载前快速检查当前程序目录是否可写（避免下载 5MB 后因 `Program Files` 缺管理员权限才报错）。
fn verify_dir_writable(exe_path: &Path) -> Result<(), String> {
    let probe = sibling_with_suffix(exe_path, &format!(".writeprobe.{}.tmp", std::process::id()));
    match std::fs::File::create(&probe) {
        Ok(f) => {
            drop(f);
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(
            "当前程序目录无写入权限，请先点击顶栏「提权运行」后再自动替换，或前往发布页手动覆盖。"
                .to_string(),
        ),
        Err(e) => Err(format!("无法写入程序目录：{e}")),
    }
}

/// 解析本次更新目标可执行文件的预期 SHA-256（优先用 GitHub API `asset.digest`，其次拉取同版本 `SHA256SUMS.txt`）。
fn resolve_expected_sha256(info: &ReleaseInfo, require_safe_url: bool) -> Result<String, String> {
    if let Some(ref d) = info.exe_sha256
        && let Some(hex) = parse_sha256_hex(d)
    {
        return Ok(hex);
    }
    let asset_name = info
        .exe_asset_name
        .as_deref()
        .unwrap_or(CANONICAL_EXE_NAME);
    let Some(ref sums_url) = info.sha256sums_url else {
        return Err("发布包缺少 SHA-256 校验清单，出于安全考虑已拒绝自动替换（请前往发布页核对下载）。".to_string());
    };
    if require_safe_url && !is_safe_release_url(sums_url) {
        return Err("SHA256SUMS 下载地址未通过本仓库域名校验，已拒绝自动替换。".to_string());
    }
    let resp = winhttp_get_text(sums_url, None, true)?;
    if resp.status_code != 200 {
        return Err(format!(
            "拉取 SHA256SUMS.txt 失败（HTTP {}），已中止自动替换。",
            resp.status_code
        ));
    }
    parse_sha256sums_for_asset(&resp.body, asset_name).ok_or_else(|| {
        format!("SHA256SUMS.txt 中未找到 {asset_name} 的校验记录，已拒绝自动替换。")
    })
}

/// 原子替换运行中的可执行文件：先将旧 exe 重命名为 `.old`，再将新 exe 移入原位；任一步失败立即回滚。
pub fn replace_executable_atomically(
    current_exe: &Path,
    staged_new: &Path,
) -> Result<PathBuf, String> {
    if !staged_new.is_file() {
        return Err("待替换的新版临时文件不存在。".to_string());
    }
    let mut old_exe = sibling_with_suffix(current_exe, ".old");
    if old_exe.exists() && std::fs::remove_file(&old_exe).is_err() {
        old_exe = sibling_with_suffix(current_exe, &format!(".old.{}", std::process::id()));
        let _ = std::fs::remove_file(&old_exe);
    }

    std::fs::rename(current_exe, &old_exe).map_err(|e| {
        let _ = std::fs::remove_file(staged_new);
        format!("备份旧版主程序失败（请检查目录权限或安全软件拦截）：{e}")
    })?;

    if let Err(e) = std::fs::rename(staged_new, current_exe) {
        // 关键回滚：立即把原 exe 迁回原位，绝不让目录丢失 memtide.exe
        let _ = std::fs::rename(&old_exe, current_exe);
        let _ = std::fs::remove_file(staged_new);
        return Err(format!("落盘新版主程序失败（已自动回滚保留原程序）：{e}"));
    }
    Ok(old_exe)
}

/// 生产入口：下载新版 `memtide.exe` → 强制校验 PE 头与 SHA-256 → 原子替换当前可执行文件，返回替换后的路径。
pub fn download_and_apply_update(
    info: &ReleaseInfo,
    mut on_progress: impl FnMut(UpdateApplyProgress),
) -> Result<PathBuf, String> {
    let current_exe =
        std::env::current_exe().map_err(|e| format!("无法获取当前程序路径：{e}"))?;
    let exe_url = info
        .exe_download_url
        .as_deref()
        .ok_or_else(|| "该 Release 未提供可直接替换的 .exe 资产，请前往发布页手动下载。".to_string())?;
    if !is_safe_release_url(exe_url) {
        return Err("下载链接未通过本仓库域名校验，已拒绝自动替换。".to_string());
    }
    download_and_apply_update_to_path(
        info,
        exe_url,
        &current_exe,
        MIN_BINARY_BYTES,
        true,
        &mut on_progress,
    )
}

/// 可测试核心流水线：下载 + 实时 SHA-256 + PE 头与字节区间校验 + NTFS 原子替换。
pub fn download_and_apply_update_to_path(
    info: &ReleaseInfo,
    exe_url: &str,
    target_exe: &Path,
    min_bytes: u64,
    require_safe_url: bool,
    on_progress: &mut dyn FnMut(UpdateApplyProgress),
) -> Result<PathBuf, String> {
    verify_dir_writable(target_exe)?;
    let expected_sha256 = resolve_expected_sha256(info, require_safe_url)?;

    let staged_new = sibling_with_suffix(target_exe, ".update.new");
    let _ = std::fs::remove_file(&staged_new);

    let dl_res = winhttp_download_binary_with_sha256(exe_url, &staged_new, |done, total| {
        on_progress(UpdateApplyProgress::Downloading {
            downloaded_bytes: done,
            total_bytes: total,
        });
    });

    let (written_bytes, first_two, actual_sha256) = match dl_res {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&staged_new);
            return Err(e);
        }
    };

    on_progress(UpdateApplyProgress::Verifying);

    if written_bytes < min_bytes {
        let _ = std::fs::remove_file(&staged_new);
        return Err(format!(
            "下载文件体积异常（仅 {written_bytes} 字节），已中止替换。"
        ));
    }
    if first_two != *b"MZ" {
        let _ = std::fs::remove_file(&staged_new);
        return Err("下载文件不是有效的 Windows 可执行程序（缺少 MZ 头），已中止替换。".to_string());
    }
    if !actual_sha256.eq_ignore_ascii_case(&expected_sha256) {
        let _ = std::fs::remove_file(&staged_new);
        return Err(format!(
            "SHA-256 完整性校验失败（预期 {}…，实际 {}…），已删除临时文件并保留当前版本。",
            &expected_sha256[..12],
            &actual_sha256[..12]
        ));
    }

    on_progress(UpdateApplyProgress::Applying);
    let _old_path = replace_executable_atomically(target_exe, &staged_new)?;
    Ok(target_exe.to_path_buf())
}

// ── 无缝重启交接与启动期 `.old` 清理 ────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct PendingRestart {
    pub exe_path: PathBuf,
    pub start_minimized: bool,
}

static PENDING_RESTART: Mutex<Option<PendingRestart>> = Mutex::new(None);

/// 登记待执行的新版自启交接（在主循环优雅关闭托盘、DNS 守护、EcoQoS 与互斥量后由 `main()` 拉起）。
pub fn schedule_pending_restart(restart: PendingRestart) {
    let mut slot = PENDING_RESTART.lock().unwrap_or_else(|e| e.into_inner());
    *slot = Some(restart);
}

/// 若已登记自更新重启，在全部后台服务与单实例互斥量释放完成后直接拉起新版 `memtide.exe`（继承管理员令牌免 UAC）。
pub fn launch_pending_restart_if_any() {
    let pending = {
        let mut slot = PENDING_RESTART.lock().unwrap_or_else(|e| e.into_inner());
        slot.take()
    };
    let Some(req) = pending else {
        return;
    };
    let mut cmd = std::process::Command::new(&req.exe_path);
    cmd.arg(format!("-updated-from-pid:{}", std::process::id()));
    if req.start_minimized {
        cmd.arg("-minimized");
    }
    let cur_args: Vec<String> = std::env::args().collect();
    if crate::config::args_have_portable(&cur_args) {
        cmd.arg("-portable");
    }
    if let Some(dir) = req.exe_path.parent()
        && !dir.as_os_str().is_empty()
    {
        cmd.current_dir(dir);
    }
    if let Err(e) = cmd.spawn() {
        crate::log::error(&format!("post-update relaunch failed: {e}"));
    }
}

/// 解析命令行中可选的 `-updated-from-pid:<pid>`。
pub fn parse_updated_from_pid(args: &[String]) -> Option<u32> {
    for arg in args.iter().skip(1) {
        let rest = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .or_else(|| arg.strip_prefix('/'))?;
        let lower = rest.to_ascii_lowercase();
        if let Some(val) = lower
            .strip_prefix("updated-from-pid:")
            .or_else(|| lower.strip_prefix("updated-from-pid="))
            && let Ok(pid) = val.trim().parse::<u32>()
            && pid > 0
        {
            return Some(pid);
        }
    }
    None
}

/// 清理指定主程序同目录残留的 `.old` / `.old.*` / `.update.new` 临时文件。
pub fn cleanup_old_binaries_near(exe_path: &Path) {
    let Some(dir) = exe_path.parent() else {
        return;
    };
    let Some(base_name) = exe_path.file_name().and_then(|s| s.to_str()) else {
        return;
    };
    let base_lower = base_name.to_ascii_lowercase();
    let old_exact = format!("{base_lower}.old");
    let old_prefix = format!("{base_lower}.old.");
    let new_exact = format!("{base_lower}.update.new");

    for attempt in 0..6 {
        let mut any_remaining = false;
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if (name == old_exact || name.starts_with(&old_prefix) || name == new_exact)
                    && std::fs::remove_file(entry.path()).is_err()
                {
                    any_remaining = true;
                }
            }
        }
        if !any_remaining {
            break;
        }
        if attempt < 5 {
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
    }
}

/// 新进程启动极早期调用（早于单实例互斥量与端口绑定）：
/// 若由旧版自更新拉起，先等待旧 PID 彻底退出，再清理 `.old` 旧备份文件。
pub fn handle_post_update_startup(args: &[String]) {
    if let Some(old_pid) = parse_updated_from_pid(args)
        && old_pid != std::process::id()
    {
        // SAFETY: OpenProcess(PROCESS_SYNCHRONIZE) 仅用于等待旧进程退出，句柄立即关闭。
        unsafe {
            let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, old_pid);
            if !h.is_null() {
                let _ = WaitForSingleObject(h, 5_000) == WAIT_OBJECT_0;
                let _ = CloseHandle(h);
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        cleanup_old_binaries_near(&exe);
    }
}

// ── 纯 Rust 标准 FIPS 180-4 SHA-256（零依赖、零 unsafe） ───────────────────

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (i, &wi) in w.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) << 3);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress(&mut self.state, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        let bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut out = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{word:08x}");
        }
        out
    }
}

// ── 轻量 WinHTTP 客户端（自动适配系统代理，支持禁重定向读取 Location 与流式落盘） ──

#[repr(C)]
struct UrlComponentsW {
    dw_struct_size: u32,
    lpsz_scheme: *mut u16,
    dw_scheme_length: u32,
    n_scheme: i32,
    lpsz_host_name: *mut u16,
    dw_host_name_length: u32,
    n_port: u16,
    lpsz_user_name: *mut u16,
    dw_user_name_length: u32,
    lpsz_password: *mut u16,
    dw_password_length: u32,
    lpsz_url_path: *mut u16,
    dw_url_path_length: u32,
    lpsz_extra_info: *mut u16,
    dw_extra_info_length: u32,
}

type HInternet = *mut c_void;

const WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
const INTERNET_SCHEME_HTTPS: i32 = 2;
const WINHTTP_QUERY_CONTENT_LENGTH: u32 = 5;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_LOCATION: u32 = 33;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
const WINHTTP_OPTION_DISABLE_FEATURE: u32 = 63;
const WINHTTP_DISABLE_REDIRECTS: u32 = 0x0000_0002;

#[link(name = "winhttp")]
unsafe extern "system" {
    fn WinHttpOpen(
        psz_agent_w: *const u16,
        dw_access_type: u32,
        psz_proxy_w: *const u16,
        psz_proxy_bypass_w: *const u16,
        dw_flags: u32,
    ) -> HInternet;
    fn WinHttpSetTimeouts(
        h_internet: HInternet,
        n_resolve_timeout: i32,
        n_connect_timeout: i32,
        n_send_timeout: i32,
        n_receive_timeout: i32,
    ) -> i32;
    fn WinHttpSetOption(
        h_internet: HInternet,
        dw_option: u32,
        lp_buffer: *const c_void,
        dw_buffer_length: u32,
    ) -> i32;
    fn WinHttpCrackUrl(
        pwsz_url: *const u16,
        dw_url_length: u32,
        dw_flags: u32,
        lp_url_components: *mut UrlComponentsW,
    ) -> i32;
    fn WinHttpConnect(
        h_session: HInternet,
        pswz_server_name: *const u16,
        n_server_port: u16,
        dw_reserved: u32,
    ) -> HInternet;
    fn WinHttpOpenRequest(
        h_connect: HInternet,
        pwsz_verb: *const u16,
        pwsz_object_name: *const u16,
        pwsz_version: *const u16,
        pwsz_referrer: *const u16,
        ppwsz_accept_types: *const *const u16,
        dw_flags: u32,
    ) -> HInternet;
    fn WinHttpSendRequest(
        h_request: HInternet,
        lpsz_headers: *const u16,
        dw_headers_length: u32,
        lp_optional: *mut c_void,
        dw_optional_length: u32,
        dw_total_length: u32,
        dw_context: usize,
    ) -> i32;
    fn WinHttpReceiveResponse(h_request: HInternet, lp_reserved: *mut c_void) -> i32;
    fn WinHttpQueryHeaders(
        h_request: HInternet,
        dw_info_level: u32,
        pwsz_name: *const u16,
        lp_buffer: *mut c_void,
        lpdw_buffer_length: *mut u32,
        lpdw_index: *mut u32,
    ) -> i32;
    fn WinHttpQueryDataAvailable(h_request: HInternet, lpdw_number_of_bytes_available: *mut u32)
        -> i32;
    fn WinHttpReadData(
        h_request: HInternet,
        lp_buffer: *mut c_void,
        dw_number_of_bytes_to_read: u32,
        lpdw_number_of_bytes_read: *mut u32,
    ) -> i32;
    fn WinHttpCloseHandle(h_internet: HInternet) -> i32;
}

struct OwnedWinHttp(HInternet);
impl Drop for OwnedWinHttp {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: 句柄由本结构独占管理，关闭一次。
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

struct HttpResponse {
    status_code: u32,
    location: Option<String>,
    body: String,
}

fn open_winhttp_request(
    url: &str,
    extra_headers: Option<&str>,
    follow_redirects: bool,
    receive_timeout_ms: i32,
) -> Result<(OwnedWinHttp, OwnedWinHttp, OwnedWinHttp, u32), String> {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("https://") && !lower.starts_with("http://") {
        return Err("仅支持 http:// 或 https:// 更新地址".to_string());
    }

    let url_w = wide(trimmed);
    let mut host_buf = [0u16; 512];
    let mut path_buf = [0u16; 2048];
    let mut extra_buf = [0u16; 1024];
    let mut comps = UrlComponentsW {
        dw_struct_size: std::mem::size_of::<UrlComponentsW>() as u32,
        lpsz_scheme: std::ptr::null_mut(),
        dw_scheme_length: 0,
        n_scheme: 0,
        lpsz_host_name: host_buf.as_mut_ptr(),
        dw_host_name_length: host_buf.len() as u32,
        n_port: 0,
        lpsz_user_name: std::ptr::null_mut(),
        dw_user_name_length: 0,
        lpsz_password: std::ptr::null_mut(),
        dw_password_length: 0,
        lpsz_url_path: path_buf.as_mut_ptr(),
        dw_url_path_length: path_buf.len() as u32,
        lpsz_extra_info: extra_buf.as_mut_ptr(),
        dw_extra_info_length: extra_buf.len() as u32,
    };
    // SAFETY: 所有缓冲区在栈上有效且长度字段匹配。
    let cracked = unsafe { WinHttpCrackUrl(url_w.as_ptr(), 0, 0, &mut comps) };
    if cracked == 0 || comps.dw_host_name_length == 0 {
        return Err("更新地址格式无效".to_string());
    }
    let host = String::from_utf16_lossy(&host_buf[..comps.dw_host_name_length as usize]);
    let mut object = String::from_utf16_lossy(&path_buf[..comps.dw_url_path_length as usize]);
    if object.is_empty() {
        object.push('/');
    }
    if comps.dw_extra_info_length > 0 {
        object.push_str(&String::from_utf16_lossy(
            &extra_buf[..comps.dw_extra_info_length as usize],
        ));
    }
    let is_https = comps.n_scheme == INTERNET_SCHEME_HTTPS;
    let port = comps.n_port;

    let agent_w = wide(&format!("MemTide/{} UpdateChecker", crate::policy::VERSION));
    // SAFETY: 标准 WinHTTP 会话打开。
    let session = unsafe {
        WinHttpOpen(
            agent_w.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    if session.is_null() {
        return Err("初始化 WinHTTP 会话失败".to_string());
    }
    let session = OwnedWinHttp(session);
    unsafe {
        let _ = WinHttpSetTimeouts(session.0, 6_000, 10_000, 10_000, receive_timeout_ms);
    }

    let host_w = wide(&host);
    // SAFETY: session 句柄有效。
    let conn = unsafe { WinHttpConnect(session.0, host_w.as_ptr(), port, 0) };
    if conn.is_null() {
        return Err(format!("连接 {host} 失败（请检查网络或代理设置）"));
    }
    let conn = OwnedWinHttp(conn);

    let verb_w = wide("GET");
    let obj_w = wide(&object);
    let flags = if is_https { WINHTTP_FLAG_SECURE } else { 0 };
    // SAFETY: conn 句柄有效。
    let req = unsafe {
        WinHttpOpenRequest(
            conn.0,
            verb_w.as_ptr(),
            obj_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            flags,
        )
    };
    if req.is_null() {
        return Err("构造更新请求失败".to_string());
    }
    let req = OwnedWinHttp(req);

    if !follow_redirects {
        let disable_flag = WINHTTP_DISABLE_REDIRECTS;
        // SAFETY: disable_flag 为 4 字节栈变量，req 句柄有效。
        unsafe {
            let _ = WinHttpSetOption(
                req.0,
                WINHTTP_OPTION_DISABLE_FEATURE,
                (&disable_flag as *const u32).cast::<c_void>(),
                std::mem::size_of::<u32>() as u32,
            );
        }
    }

    let headers_w = extra_headers.map(wide);
    let (hdr_ptr, hdr_len) = match &headers_w {
        Some(w) => (w.as_ptr(), u32::MAX),
        None => (std::ptr::null(), 0),
    };
    // SAFETY: req 与可选 headers_w 在调用期间均有效。
    let sent = unsafe {
        WinHttpSendRequest(
            req.0,
            hdr_ptr,
            hdr_len,
            std::ptr::null_mut(),
            0,
            0,
            0,
        )
    };
    if sent == 0 {
        return Err(format!("请求 {host} 失败（请检查网络或代理设置）"));
    }
    let recv = unsafe { WinHttpReceiveResponse(req.0, std::ptr::null_mut()) };
    if recv == 0 {
        return Err(format!("等待 {host} 响应超时或连接中断"));
    }

    let mut status_code: u32 = 0;
    let mut status_len = std::mem::size_of::<u32>() as u32;
    let mut idx: u32 = 0;
    // SAFETY: status_code 为 4 字节栈上变量。
    let q_ok = unsafe {
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&mut status_code as *mut u32).cast::<c_void>(),
            &mut status_len,
            &mut idx,
        )
    };
    if q_ok == 0 {
        return Err("无法读取 HTTP 响应状态码".to_string());
    }
    Ok((session, conn, req, status_code))
}

fn winhttp_get_text(
    url: &str,
    extra_headers: Option<&str>,
    follow_redirects: bool,
) -> Result<HttpResponse, String> {
    let (_session, _conn, req, status_code) =
        open_winhttp_request(url, extra_headers, follow_redirects, 12_000)?;

    if (300..400).contains(&status_code) {
        let mut loc_buf = [0u16; 1024];
        let mut loc_bytes = (loc_buf.len() * 2) as u32;
        let mut loc_idx: u32 = 0;
        // SAFETY: loc_buf 字节长度精确传入。
        let loc_ok = unsafe {
            WinHttpQueryHeaders(
                req.0,
                WINHTTP_QUERY_LOCATION,
                std::ptr::null(),
                loc_buf.as_mut_ptr().cast::<c_void>(),
                &mut loc_bytes,
                &mut loc_idx,
            )
        };
        let location = if loc_ok != 0 && loc_bytes > 0 {
            let u16_len = (loc_bytes as usize / 2).min(loc_buf.len());
            let trimmed_len = loc_buf[..u16_len]
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(u16_len);
            Some(String::from_utf16_lossy(&loc_buf[..trimmed_len]))
        } else {
            None
        };
        return Ok(HttpResponse {
            status_code,
            location,
            body: String::new(),
        });
    }

    if status_code != 200 {
        return Ok(HttpResponse {
            status_code,
            location: None,
            body: String::new(),
        });
    }

    let mut raw: Vec<u8> = Vec::with_capacity(16 * 1024);
    loop {
        let mut avail: u32 = 0;
        // SAFETY: req 句柄有效。
        if unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) } == 0 {
            return Err("读取 GitHub 响应流失败".to_string());
        }
        if avail == 0 {
            break;
        }
        let to_read = (avail as usize).min(32 * 1024);
        if raw.len().saturating_add(to_read) > MAX_UPDATE_RESPONSE_BYTES {
            return Err("更新响应体积超过 512 KiB 安全上限，已中止".to_string());
        }
        let old_len = raw.len();
        raw.resize(old_len + to_read, 0);
        let mut read_n: u32 = 0;
        // SAFETY: raw 尾部已预分配 to_read 字节。
        let ok = unsafe {
            WinHttpReadData(
                req.0,
                raw[old_len..].as_mut_ptr().cast::<c_void>(),
                to_read as u32,
                &mut read_n,
            )
        };
        if ok == 0 {
            return Err("读取 GitHub 响应内容失败".to_string());
        }
        raw.truncate(old_len + read_n as usize);
        if read_n == 0 {
            break;
        }
    }

    Ok(HttpResponse {
        status_code,
        location: None,
        body: String::from_utf8_lossy(&raw).into_owned(),
    })
}

fn check_download_deadline(
    deadline: std::time::Instant,
    now: std::time::Instant,
) -> Result<(), String> {
    if now >= deadline {
        return Err("下载新版主程序超过 120 秒总时长上限，已中止。".to_string());
    }
    Ok(())
}

fn verify_downloaded_length(written: u64, total_bytes: Option<u64>) -> Result<(), String> {
    if let Some(expected) = total_bytes
        && expected > 0
        && written != expected
    {
        return Err(format!(
            "下载文件长度不完整（预期 {expected} 字节，实际 {written} 字节），已中止替换。"
        ));
    }
    Ok(())
}

/// 流式下载可执行文件到 `dest_path`，同步计算 SHA-256 并上报字节进度。
fn winhttp_download_binary_with_sha256(
    url: &str,
    dest_path: &Path,
    mut on_progress: impl FnMut(u64, Option<u64>),
) -> Result<(u64, [u8; 2], String), String> {
    let deadline = std::time::Instant::now() + DOWNLOAD_TOTAL_BUDGET;
    let (_session, _conn, req, status_code) = open_winhttp_request(url, None, true, 30_000)?;
    if status_code != 200 {
        return Err(format!("下载新版主程序失败（HTTP {status_code}）"));
    }

    let mut content_len: u32 = 0;
    let mut cl_size = std::mem::size_of::<u32>() as u32;
    let mut cl_idx: u32 = 0;
    let total_bytes = unsafe {
        if WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&mut content_len as *mut u32).cast::<c_void>(),
            &mut cl_size,
            &mut cl_idx,
        ) != 0
            && content_len > 0
        {
            Some(u64::from(content_len))
        } else {
            None
        }
    };
    if let Some(tot) = total_bytes
        && tot > MAX_BINARY_BYTES
    {
        return Err("远端程序体积超过 32 MiB 安全上限，已中止下载。".to_string());
    }

    let mut file =
        std::fs::File::create(dest_path).map_err(|e| format!("创建临时更新文件失败：{e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    let mut written: u64 = 0;
    let mut last_reported: u64 = 0;
    let mut first_two = [0u8; 2];

    on_progress(0, total_bytes);

    loop {
        check_download_deadline(deadline, std::time::Instant::now())?;
        let mut avail: u32 = 0;
        // SAFETY: req 句柄有效。
        if unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) } == 0 {
            return Err("下载新版程序数据流中断".to_string());
        }
        if avail == 0 {
            break;
        }
        let to_read = (avail as usize).min(buf.len());
        let mut read_n: u32 = 0;
        // SAFETY: buf 容量 >= to_read。
        let ok = unsafe {
            WinHttpReadData(
                req.0,
                buf.as_mut_ptr().cast::<c_void>(),
                to_read as u32,
                &mut read_n,
            )
        };
        if ok == 0 {
            return Err("读取新版程序下载数据失败".to_string());
        }
        check_download_deadline(deadline, std::time::Instant::now())?;
        if read_n == 0 {
            break;
        }
        let chunk = &buf[..read_n as usize];
        if written < 2 {
            for &b in chunk {
                if written < 2 {
                    first_two[written as usize] = b;
                }
                written += 1;
            }
            // 回退计数以便下面统一累加
            written -= chunk.len() as u64;
        }
        written = written.saturating_add(chunk.len() as u64);
        if written > MAX_BINARY_BYTES {
            return Err("下载体积超过 32 MiB 安全上限，已中止。".to_string());
        }
        file.write_all(chunk)
            .map_err(|e| format!("写入更新临时文件失败：{e}"))?;
        hasher.update(chunk);

        if written.saturating_sub(last_reported) >= 128 * 1024 {
            last_reported = written;
            on_progress(written, total_bytes);
        }
    }

    // 在刷盘与 SHA-256 校验之前显式核对 Content-Length，给出更精准的截断/长度异常报错
    verify_downloaded_length(written, total_bytes)?;

    file.sync_all()
        .map_err(|e| format!("刷写更新临时文件失败：{e}"))?;
    drop(file);
    on_progress(written, total_bytes);
    Ok((written, first_two, hasher.finalize_hex()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        let h_empty = Sha256::new().finalize_hex();
        assert_eq!(
            h_empty,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut h_abc = Sha256::new();
        h_abc.update(b"abc");
        assert_eq!(
            h_abc.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut h_multi = Sha256::new();
        h_multi.update(b"abcdbcdecdefdefgefghfghighij");
        h_multi.update(b"hijkijkljklmklmnlmnomnopnopq");
        assert_eq!(
            h_multi.finalize_hex(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn semver_parse_and_compare_matrix() {
        assert!(is_newer_version("0.5.2", "0.5.3"));
        assert!(is_newer_version("0.5.2", "v0.5.3"));
        assert!(is_newer_version("0.5.9", "0.10.0"));
        assert!(is_newer_version("0.5.3-rc.1", "0.5.3"));
        assert!(is_newer_version("0.5.3-rc.1", "0.5.3-rc.2"));
        assert!(!is_newer_version("0.5.3", "0.5.3"));
        assert!(!is_newer_version("0.5.3", "v0.5.2"));
        assert!(!is_newer_version("0.5.3", "0.5.3-rc.9"));
        assert!(!is_newer_version("0.5.3", "invalid"));
        assert_eq!(parse_semver("v1.2.3+meta").unwrap().patch, 3);
        assert_eq!(UpdateMode::from_config("auto"), UpdateMode::Auto);
        assert_eq!(UpdateMode::from_config("manual"), UpdateMode::Manual);
        assert_eq!(UpdateMode::from_config(""), UpdateMode::Manual);
    }

    #[test]
    fn github_release_json_parses_canonical_and_legacy_assets_and_sanitizes_urls() {
        let sample = r###"{
            "tag_name": "v0.5.4",
            "name": "MemTide v0.5.4",
            "html_url": "https://github.com/txjyt0599-cell/memtide/releases/tag/v0.5.4",
            "published_at": "2026-12-31T10:20:30Z",
            "draft": false,
            "prerelease": false,
            "body": "## 更新\n- **新增 GitHub 更新检测**\n- 固定主程序名 `memtide.exe`\n### SHA-256\n```text\nabcd memtide.exe\n```",
            "assets": [
                {
                    "name": "memtide-v0.5.4-windows-x64.exe",
                    "browser_download_url": "https://github.com/txjyt0599-cell/memtide/releases/download/v0.5.4/memtide-v0.5.4-windows-x64.exe"
                },
                {
                    "name": "memtide.exe",
                    "browser_download_url": "https://github.com/txjyt0599-cell/memtide/releases/download/v0.5.4/memtide.exe",
                    "digest": "sha256:800c1ae579e2e8a0ee020745cb8a865b4fcbb3c2125ef9079d8a5eb50c8812b1"
                },
                {
                    "name": "MemTide-windows-x64-portable.zip",
                    "browser_download_url": "https://github.com/txjyt0599-cell/memtide/releases/download/v0.5.4/MemTide-windows-x64-portable.zip"
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://github.com/txjyt0599-cell/memtide/releases/download/v0.5.4/SHA256SUMS.txt"
                },
                {
                    "name": "evil.exe",
                    "browser_download_url": "https://evil.example.com/memtide.exe"
                }
            ]
        }"###;
        let info = parse_github_release_json(sample).expect("parse ok");
        assert_eq!(info.tag_name, "v0.5.4");
        assert_eq!(info.version, "0.5.4");
        assert_eq!(info.published_date, "2026-12-31");
        assert_eq!(info.exe_asset_name.as_deref(), Some("memtide.exe"));
        assert_eq!(
            info.exe_download_url.as_deref(),
            Some("https://github.com/txjyt0599-cell/memtide/releases/download/v0.5.4/memtide.exe")
        );
        assert_eq!(
            info.exe_sha256.as_deref(),
            Some("800c1ae579e2e8a0ee020745cb8a865b4fcbb3c2125ef9079d8a5eb50c8812b1")
        );
        assert_eq!(
            info.sha256sums_url.as_deref(),
            Some("https://github.com/txjyt0599-cell/memtide/releases/download/v0.5.4/SHA256SUMS.txt")
        );
        assert_eq!(
            info.zip_download_url.as_deref(),
            Some("https://github.com/txjyt0599-cell/memtide/releases/download/v0.5.4/MemTide-windows-x64-portable.zip")
        );
        assert!(info.summary.contains("新增 GitHub 更新检测"));
        assert!(!info.summary.contains("abcd"));

        let pre = r#"{"tag_name":"v0.6.0-rc.1","prerelease":true}"#;
        assert!(parse_github_release_json(pre).is_err());

        let spoofed = r#"{"tag_name":"v0.5.5","html_url":"https://evil.example.com/phish"}"#;
        let safe = parse_github_release_json(spoofed).expect("sanitized");
        assert_eq!(
            safe.html_url,
            "https://github.com/txjyt0599-cell/memtide/releases/tag/v0.5.5"
        );
    }

    #[test]
    fn redirect_location_parser_and_sha256sums_parsing() {
        let info = parse_redirect_location(
            "https://github.com/txjyt0599-cell/memtide/releases/tag/v0.5.6",
        )
        .expect("redirect ok");
        assert!(info.via_redirect_fallback);
        assert_eq!(info.version, "0.5.6");
        assert_eq!(info.exe_asset_name.as_deref(), Some("memtide.exe"));
        assert_eq!(
            info.exe_download_url.as_deref(),
            Some("https://github.com/txjyt0599-cell/memtide/releases/download/v0.5.6/memtide.exe")
        );
        assert_eq!(
            info.sha256sums_url.as_deref(),
            Some("https://github.com/txjyt0599-cell/memtide/releases/download/v0.5.6/SHA256SUMS.txt")
        );
        assert!(parse_redirect_location("https://github.com/txjyt0599-cell/memtide/releases").is_err());

        let sums = "\
e04cbc8876410652c012334b0e36ef3625ecc5419367c21be543f1abb2f06f13  MemTide-windows-x64-portable.zip
800c1ae579e2e8a0ee020745cb8a865b4fcbb3c2125ef9079d8a5eb50c8812b1  *memtide.exe
";
        assert_eq!(
            parse_sha256sums_for_asset(sums, "memtide.exe").as_deref(),
            Some("800c1ae579e2e8a0ee020745cb8a865b4fcbb3c2125ef9079d8a5eb50c8812b1")
        );
        assert!(parse_sha256sums_for_asset(sums, "missing.exe").is_none());
    }

    #[test]
    fn versioned_exe_name_detection_pid_arg_and_url_safety_guards() {
        assert!(!has_versioned_exe_name("memtide.exe"));
        assert!(!has_versioned_exe_name("C:\\Tools\\MemTide\\memtide.exe"));
        assert!(!has_versioned_exe_name("memtide-f67e334caa664055.exe"));
        assert!(has_versioned_exe_name("memtide-v0.5.2-windows-x64.exe"));
        assert!(has_versioned_exe_name("MemTide_0.5.2.exe"));
        assert!(has_versioned_exe_name("C:\\Downloads\\memtide-v1.0.exe"));

        assert_eq!(
            parse_updated_from_pid(&["memtide.exe".into(), "-updated-from-pid:4242".into()]),
            Some(4242)
        );
        assert_eq!(
            parse_updated_from_pid(&["memtide.exe".into(), "--updated-from-pid=99".into()]),
            Some(99)
        );
        assert_eq!(parse_updated_from_pid(&["memtide.exe".into()]), None);

        assert!(is_safe_release_url(REPO_URL));
        assert!(is_safe_release_url(RELEASES_PAGE_URL));
        assert!(is_safe_release_url(
            "https://github.com/txjyt0599-cell/memtide/releases/download/v0.5.3/memtide.exe"
        ));
        assert!(!is_safe_release_url("https://github.com/txjyt0599-cell/memtide-evil"));
        assert!(!is_safe_release_url("http://github.com/txjyt0599-cell/memtide"));
        assert!(!is_safe_release_url("file:///C:/Windows/System32/cmd.exe"));
        assert!(!is_safe_release_url("https://github.com/txjyt0599-cell/memtide \"--arg\""));

        assert!(should_auto_check(true, 0, 1_700_000_000));
        assert!(!should_auto_check(false, 0, 1_700_000_000));
        assert!(!should_auto_check(true, 1_700_000_000, 1_700_003_600));
        assert!(should_auto_check(
            true,
            1_700_000_000,
            1_700_000_000 + AUTO_CHECK_INTERVAL_SECS
        ));
    }

    #[test]
    fn loopback_winhttp_api_check_and_403_redirect_fallback() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();

        let srv = std::thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut sock, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.contains("GET /api/ok") {
                    let body = r#"{"tag_name":"v0.9.0","name":"MemTide v0.9.0","html_url":"https://github.com/txjyt0599-cell/memtide/releases/tag/v0.9.0","published_at":"2026-12-31T00:00:00Z","body":"- Fixed exe filename","assets":[{"name":"memtide.exe","browser_download_url":"https://github.com/txjyt0599-cell/memtide/releases/download/v0.9.0/memtide.exe"}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes());
                } else if first_line.contains("GET /api/ratelimit") {
                    let body = r#"{"message":"API rate limit exceeded"}"#;
                    let resp = format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes());
                } else if first_line.contains("GET /web/latest") {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: https://github.com/txjyt0599-cell/memtide/releases/tag/v0.9.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes());
                }
            }
        });

        let api_ok = format!("http://127.0.0.1:{port}/api/ok");
        let api_403 = format!("http://127.0.0.1:{port}/api/ratelimit");
        let web_latest = format!("http://127.0.0.1:{port}/web/latest");

        let out1 = check_latest_release_with_endpoints("0.5.3", &api_ok, &web_latest)
            .expect("api 200 ok");
        match out1 {
            UpdateCheckOutcome::UpdateAvailable(info) => {
                assert_eq!(info.version, "0.9.0");
                assert!(!info.via_redirect_fallback);
                assert!(info.exe_download_url.as_deref().unwrap().ends_with("/memtide.exe"));
            }
            other => panic!("expected UpdateAvailable, got {other:?}"),
        }

        let out2 = check_latest_release_with_endpoints("0.5.3", &api_403, &web_latest)
            .expect("403 fallback ok");
        match out2 {
            UpdateCheckOutcome::UpdateAvailable(info) => {
                assert_eq!(info.version, "0.9.1");
                assert!(info.via_redirect_fallback);
                assert!(info.exe_download_url.as_deref().unwrap().ends_with("/memtide.exe"));
            }
            other => panic!("expected fallback UpdateAvailable, got {other:?}"),
        }

        let _ = srv.join();
    }

    #[test]
    fn loopback_download_sha256_verify_atomic_replace_and_tamper_rejection() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        // 构造合法伪 PE 载荷（MZ 开头，4096 字节）和非法非 PE 载荷
        let mut valid_pe = vec![0x90u8; 4096];
        valid_pe[0] = b'M';
        valid_pe[1] = b'Z';
        let mut h = Sha256::new();
        h.update(&valid_pe);
        let valid_hash = h.finalize_hex();

        let mut tampered_pe = valid_pe.clone();
        tampered_pe[128] ^= 0xFF;

        let html_payload = vec![b'<'; 4096];
        let mut h_html = Sha256::new();
        h_html.update(&html_payload);
        let html_hash = h_html.finalize_hex();

        let sums_body = format!("{valid_hash}  memtide.exe\n");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let pe_ok_srv = valid_pe.clone();
        let pe_bad_srv = tampered_pe.clone();
        let html_srv = html_payload.clone();
        let sums_srv = sums_body.clone();

        // 模拟 5 次请求：1) SHA256SUMS.txt 2) 302 跳转 3) CDN 真包 4) 篡改包 5) 非 PE HTML 包
        let srv = std::thread::spawn(move || {
            for _ in 0..5 {
                let Ok((mut sock, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                if first.contains("GET /sums.txt") {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        sums_srv.len()
                    );
                    let _ = sock.write_all(head.as_bytes());
                    let _ = sock.write_all(sums_srv.as_bytes());
                } else if first.contains("GET /dl/redirect") {
                    let head = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/cdn/memtide.exe\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(head.as_bytes());
                } else if first.contains("GET /cdn/memtide.exe") {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        pe_ok_srv.len()
                    );
                    let _ = sock.write_all(head.as_bytes());
                    let _ = sock.write_all(&pe_ok_srv);
                } else if first.contains("GET /dl/tampered") {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        pe_bad_srv.len()
                    );
                    let _ = sock.write_all(head.as_bytes());
                    let _ = sock.write_all(&pe_bad_srv);
                } else if first.contains("GET /dl/html") {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        html_srv.len()
                    );
                    let _ = sock.write_all(head.as_bytes());
                    let _ = sock.write_all(&html_srv);
                }
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "memtide_selfupdate_test_{}_{}",
            std::process::id(),
            crate::proc_util::unix_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target_exe = dir.join("memtide.exe");
        std::fs::write(&target_exe, b"MZ_OLD_VERSION_BYTES").unwrap();

        let base_info = ReleaseInfo {
            tag_name: "v0.9.0".into(),
            version: "0.9.0".into(),
            title: "MemTide v0.9.0".into(),
            html_url: "https://github.com/txjyt0599-cell/memtide/releases/tag/v0.9.0".into(),
            published_date: "2026-12-31".into(),
            summary: String::new(),
            exe_asset_name: Some("memtide.exe".into()),
            exe_download_url: Some(format!("http://127.0.0.1:{port}/dl/redirect")),
            exe_sha256: None,
            sha256sums_url: Some(format!("http://127.0.0.1:{port}/sums.txt")),
            zip_download_url: None,
            via_redirect_fallback: true,
        };

        // 1) 通过 SHA256SUMS.txt + 302 跳转下载，校验通过并完成原子替换
        let mut stages = Vec::new();
        let applied = download_and_apply_update_to_path(
            &base_info,
            &format!("http://127.0.0.1:{port}/dl/redirect"),
            &target_exe,
            1024,
            false,
            &mut |p| stages.push(p),
        )
        .expect("valid update should succeed");
        assert_eq!(applied, target_exe);
        assert_eq!(std::fs::read(&target_exe).unwrap(), valid_pe);
        assert_eq!(
            std::fs::read(dir.join("memtide.exe.old")).unwrap(),
            b"MZ_OLD_VERSION_BYTES"
        );
        assert!(stages.iter().any(|s| matches!(s, UpdateApplyProgress::Verifying)));
        assert!(stages.iter().any(|s| matches!(s, UpdateApplyProgress::Applying)));

        // 启动期清理旧 `.old` 文件
        cleanup_old_binaries_near(&target_exe);
        assert!(!dir.join("memtide.exe.old").exists());

        // 2) 篡改字节（SHA-256 不匹配）：必须拒绝替换且原文件完好无损
        let mut info_direct_hash = base_info.clone();
        info_direct_hash.exe_sha256 = Some(valid_hash.clone());
        let err = download_and_apply_update_to_path(
            &info_direct_hash,
            &format!("http://127.0.0.1:{port}/dl/tampered"),
            &target_exe,
            1024,
            false,
            &mut |_| {},
        )
        .expect_err("tampered binary must fail sha256");
        assert!(err.contains("SHA-256"), "err={err}");
        assert_eq!(std::fs::read(&target_exe).unwrap(), valid_pe);
        assert!(!dir.join("memtide.exe.update.new").exists());

        // 3) 非 PE 内容（即使 SHA-256 匹配）：必须被 MZ 头校验拒绝
        let mut info_html = base_info.clone();
        info_html.exe_sha256 = Some(html_hash);
        let err_mz = download_and_apply_update_to_path(
            &info_html,
            &format!("http://127.0.0.1:{port}/dl/html"),
            &target_exe,
            1024,
            false,
            &mut |_| {},
        )
        .expect_err("non-PE must fail MZ check");
        assert!(err_mz.contains("MZ"), "err={err_mz}");
        assert_eq!(std::fs::read(&target_exe).unwrap(), valid_pe);

        let _ = srv.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn download_deadline_and_content_length_checks_reject_truncation_and_timeout() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::{Duration, Instant};

        let now = Instant::now();
        assert!(check_download_deadline(now + Duration::from_secs(1), now).is_ok());
        assert!(check_download_deadline(now, now).is_err());

        assert!(verify_downloaded_length(4096, Some(4096)).is_ok());
        assert!(verify_downloaded_length(2048, None).is_ok());
        assert!(verify_downloaded_length(2048, Some(0)).is_ok());
        let len_err = verify_downloaded_length(2048, Some(4096)).unwrap_err();
        assert!(len_err.contains("4096") && len_err.contains("2048"), "err={len_err}");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf);
                let mut partial = vec![0x90u8; 2048];
                partial[0] = b'M';
                partial[1] = b'Z';
                let head = "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(head.as_bytes());
                let _ = sock.write_all(&partial);
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "memtide_dl_trunc_test_{}_{}",
            std::process::id(),
            crate::proc_util::unix_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target_exe = dir.join("memtide.exe");
        std::fs::write(&target_exe, b"MZ_OLD").unwrap();
        let info = ReleaseInfo {
            tag_name: "v0.9.9".into(),
            version: "0.9.9".into(),
            title: "MemTide v0.9.9".into(),
            html_url: "https://github.com/txjyt0599-cell/memtide/releases/tag/v0.9.9".into(),
            published_date: "2026-12-31".into(),
            summary: String::new(),
            exe_asset_name: Some("memtide.exe".into()),
            exe_download_url: Some(format!("http://127.0.0.1:{port}/dl/trunc")),
            exe_sha256: Some("0".repeat(64)),
            sha256sums_url: None,
            zip_download_url: None,
            via_redirect_fallback: true,
        };
        let err = download_and_apply_update_to_path(
            &info,
            &format!("http://127.0.0.1:{port}/dl/trunc"),
            &target_exe,
            1024,
            false,
            &mut |_| {},
        )
        .expect_err("truncated response must fail before sha256 check");
        assert!(
            err.contains("长度不完整") || err.contains("中断") || err.contains("失败"),
            "unexpected err={err}"
        );
        assert!(!err.contains("SHA-256"), "should fail before sha256: {err}");
        assert!(!dir.join("memtide.exe.update.new").exists());
        assert_eq!(std::fs::read(&target_exe).unwrap(), b"MZ_OLD");

        let _ = srv.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
