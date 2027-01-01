//! 轻量广告域名拦截引擎（受控分段 Hosts + 多格式公开规则库订阅/导入）。
//!
//! 设计原则：
//! - **零代理侵入 / 零根证书 / 零后台常驻开销**：不劫持系统代理、不安装 CA 证书、不与 Mihomo/Clash 冲突；
//! - **通用现成规则库兼容**：一套纯 Rust 解析器同时兼容 AdGuard DNS (`||domain^` / `@@||allow^`)、
//!   Hosts (`0.0.0.0` / `127.0.0.1` / `::`)、anti-AD、Dnsmasq (`address=/domain/`) 与纯域名列表；
//! - **原生 WinHTTP 拉取**：复用系统 `winhttp.dll`（`AUTOMATIC_PROXY` 自动适配本机代理），零新增重型依赖；
//! - **受控分段 Hosts + 永久首备 + 一键无损还原**：仅在 `# >>> MEMTIDE ADGUARD BEGIN >>>` 与
//!   `# <<< MEMTIDE ADGUARD END <<<` 之间写入，段外用户自定义条目逐字节保留。

use std::collections::{BTreeSet, HashSet};
use std::ffi::c_void;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::config;
use crate::proc_util::{file_signature, unix_ms, unix_secs, wide};

pub const BLOCK_BEGIN: &str = "# >>> MEMTIDE ADGUARD BEGIN >>>";
pub const BLOCK_END: &str = "# <<< MEMTIDE ADGUARD END <<<";
/// 轻量 Hosts 模式安全上限（1 万域名）：防止写入十万行拖慢 Windows DNS Client (`Dnscache`)。
/// 大规模公开规则库（10 万~50 万域）请使用默认的「本地 DNS 过滤」引擎，内存 O(1) 毫秒查表无上限。
pub const MAX_HOSTS_DOMAINS: usize = 10_000;
/// 单条远程规则库最大下载体积（16 MiB），防恶意大文件打爆内存。
const MAX_DOWNLOAD_BYTES: usize = 16 * 1024 * 1024;

/// 仅这两条内置预设允许回退到同项目 jsDelivr HTTPS 镜像：ID、原始地址、内置标记三者同时匹配才算，自定义源绝不回退。
pub const ADGUARD_DNS_PRESET_LOCATION: &str =
    "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt";
pub const ADGUARD_DNS_PRESET_FALLBACK: &str =
    "https://cdn.jsdelivr.net/gh/AdguardTeam/AdGuardSDNSFilter@gh-pages/Filters/filter.txt";
pub const STEVENBLACK_PRESET_LOCATION: &str =
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts";
pub const STEVENBLACK_PRESET_FALLBACK: &str =
    "https://cdn.jsdelivr.net/gh/StevenBlack/hosts@master/hosts";

/// 单次下载的 WinHTTP 分阶段超时（毫秒）与总预算：原源/备用源各自独立计一份预算，避免慢源无限挂起。
const RULE_FETCH_RESOLVE_TIMEOUT_MS: i32 = 3_000;
const RULE_FETCH_CONNECT_TIMEOUT_MS: i32 = 3_500;
const RULE_FETCH_SEND_TIMEOUT_MS: i32 = 3_500;
const RULE_FETCH_RECEIVE_TIMEOUT_MS: i32 = 5_000;
const RULE_FETCH_TOTAL_TIMEOUT: Duration = Duration::from_secs(14);

/// 绝不允许任何第三方规则库封锁的核心安全域名（防误杀导致断网、证书吊销检查或登录失效）。
pub(crate) const HARD_SAFE_DOMAINS: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "msftconnecttest.com",
    "msftncsi.com",
    "dns.msftncsi.com",
    "windowsupdate.com",
    "update.microsoft.com",
    "microsoft.com",
    "live.com",
    "login.microsoftonline.com",
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "cdn.jsdelivr.net",
    "deepseek.com",
    "openai.com",
    "anthropic.com",
    "googleapis.com",
    "qq.com",
    "weixin.qq.com",
    "wx.qq.com",
    "wechat.com",
    "alipay.com",
    "taobao.com",
    "jd.com",
    "bilibili.com",
    "baidu.com",
];

/// 内置离线精简高置信广告 / 弹窗素材 / 遥测域名（借鉴 AdGuard / AdGod 常见广告域名，默认关闭，启用守护后生效）。
pub const BUILTIN_AD_DOMAINS: &str = r#"
! MemTide Built-in Starter Ad & Popup Domain List
! Format: AdGuard DNS (||domain^)

! ── 国内常见桌面弹窗 / 广告联盟 ──
||pos.baidu.com^
||cpro.baidu.com^
||hm.baidu.com^
||eclick.baidu.com^
||nsclick.baidu.com^
||wn.pos.baidu.com^
||als.baidu.com^
||gdt.qq.com^
||e.qq.com^
||mi.gdt.qq.com^
||v.gdt.qq.com^
||tajs.qq.com^
||pingjs.qq.com^
||beacon.qq.com^
||bugly.qq.com^
||adsmind.gdtimg.com^
||tanx.com^
||mmstat.com^
||cnzz.com^
||umeng.com^
||alog.umeng.com^
||pangolin-sdk-toutiao.com^
||ad.toutiao.com^
||mon.snssdk.com^
||log.snssdk.com^
||extlog.snssdk.com^
||adx.jd.com^
||dsp-x.jd.com^
||mars.jd.com^
||sax.sina.com.cn^
||ad.iqiyi.com^
||cupid.iqiyi.com^
||atm.youku.com^
||cm.bilibili.com^
||ad.360.cn^
||s.360.cn^
||miaozhen.com^
||admaster.com.cn^
||mediav.com^
||ipinyou.com^
||talkingdata.com^
||growingio.com^
||sensorsdata.cn^
||ad.xiaomi.com^
||tracking.miui.com^
||ad.hicloud.com^
||metrics.data.hicloud.com^
||ad.wps.cn^
||push.wps.cn^
||info.wps.cn^
||mininews.wps.cn^
||news.wps.cn^
||p.sogou.com^
||pb.sogou.com^
||galaxy.sogoucdn.com^
||ad.kugou.com^
||adsfile.bssdlbig.kugou.com^
||ad.xunlei.com^
||hub5btmain.sandai.net^
||ad.2345.com^
||union2.50bang.org^

! ── 国际常见广告 / 弹窗 / 追踪联盟 ──
||doubleclick.net^
||googlesyndication.com^
||googleadservices.com^
||pagead2.googlesyndication.com^
||adservice.google.com^
||google-analytics.com^
||googletagmanager.com^
||adnxs.com^
||adroll.com^
||adsafeprotected.com^
||adform.net^
||adcolony.com^
||admob.com^
||adsrvr.org^
||amazon-adsystem.com^
||applovin.com^
||appnexus.com^
||bidswitch.net^
||casalemedia.com^
||chartboost.com^
||criteo.com^
||criteo.net^
||demdex.net^
||exoclick.com^
||flurry.com^
||inmobi.com^
||ironsrc.com^
||media.net^
||mgid.com^
||moatads.com^
||openx.net^
||outbrain.com^
||popads.net^
||popcash.net^
||propellerads.com^
||propellerpops.com^
||monetag.com^
||propu.sh^
||pubmatic.com^
||quantserve.com^
||revcontent.com^
||rubiconproject.com^
||serving-sys.com^
||smartadserver.com^
||taboola.com^
||teads.tv^
||triplelift.com^
||unityads.unity3d.com^
||vungle.com^
||yieldmo.com^
||2mdn.net^
||scorecardresearch.com^
||hotjar.com^
||hotjar.io^
||mixpanel.com^
||amplitude.com^
||segment.io^
||clarity.ms^
||omtrdc.net^
||bluekai.com^
||bat.bing.com^
||analytics.tiktok.com^
||ads-api.tiktok.com^
||telemetry.microsoft.com^
||vortex.data.microsoft.com^
||watson.telemetry.microsoft.com^
||settings-win.data.microsoft.com^
||an.yandex.ru^
||mc.yandex.ru^
"#;

/// 单条规则库来源（内置 / 远程 HTTPS 订阅 / 本地规则文件）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AdRuleSource {
    pub id: String,
    pub name: String,
    /// `builtin://memtide-starter`、`https://...`、`http://...` 或本地文件路径。
    pub location: String,
    pub enabled: bool,
    pub builtin: bool,
    pub domain_count: usize,
    /// 导入老派 ABP/EasyList 等混合列表时自动跳过的非整域/路径/元素规则数（不可用于 hosts，绝不误加）。
    pub ignored_count: usize,
    pub updated_at_unix: i64,
    pub last_error: Option<String>,
    /// 最近一次刷新所处阶段（界面显示来源阶段与故障分层，不参与成功计数）：
    /// `""` 未刷新 / `"ok"` 原源成功 / `"fallback_ok"` 备用源成功 /
    /// `"fetch_failed"` 下载或本地读取失败 / `"validation_failed"` 内容校验失败 /
    /// `"cache_failed"` 缓存应用失败（旧缓存保持不动）。
    #[serde(default)]
    pub last_refresh_stage: String,
}

impl AdRuleSource {
    pub fn is_remote(&self) -> bool {
        let lower = self.location.trim().to_ascii_lowercase();
        lower.starts_with("https://") || lower.starts_with("http://")
    }

    pub fn is_builtin_starter(&self) -> bool {
        self.builtin && self.location == "builtin://memtide-starter"
    }

    /// 最近一次刷新的来源阶段中文标签（未刷新时为空）。
    pub fn refresh_stage_label(&self) -> &'static str {
        match self.last_refresh_stage.as_str() {
            "ok" => "原源成功",
            "fallback_ok" => "备用源成功",
            "fetch_failed" => "下载/读取失败",
            "validation_failed" => "内容校验失败",
            "cache_failed" => "缓存应用失败",
            _ => "",
        }
    }
}

/// 内置预设允许使用的同项目 jsDelivr HTTPS 备用地址。
/// 只认内置 ID + 原始预设地址 + `builtin == true`；任何自定义源或改过地址的内置源一律 `None`。
pub fn builtin_fallback_url(src: &AdRuleSource) -> Option<&'static str> {
    if !src.builtin {
        return None;
    }
    match (src.id.as_str(), src.location.trim()) {
        ("preset_adguard_dns", ADGUARD_DNS_PRESET_LOCATION) => Some(ADGUARD_DNS_PRESET_FALLBACK),
        ("preset_stevenblack", STEVENBLACK_PRESET_LOCATION) => Some(STEVENBLACK_PRESET_FALLBACK),
        _ => None,
    }
}

/// 广告域名拦截执行引擎。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainGuardEngine {
    /// 纯标准库本地 UDP DNS 过滤（默认推荐）：30 万+ 域 <0.05ms 查表、真后缀匹配、实时计数与最近日志、绝不拖慢 Windows hosts。
    #[default]
    LocalDns,
    /// 传统离线轻量分段 Hosts 模式（自动限额 10,000 域名防 Windows Dnscache 卡顿）。
    Hosts,
}

fn default_true() -> bool {
    true
}

fn default_dns_port() -> u16 {
    super::dns::DEFAULT_DNS_PORT
}

fn default_dns_upstream() -> String {
    super::dns::DEFAULT_UPSTREAM_PRIMARY.to_string()
}

/// 上游 DNS 协议（默认 UDP；DoH 为 RFC 8484 HTTPS 加密查询，失败自动回退 UDP）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsUpstreamProtocol {
    #[default]
    Udp,
    Doh,
}

fn default_doh_url() -> String {
    "https://dns.alidns.com/dns-query".to_string()
}

fn default_http_proxy_port() -> u16 {
    15380
}

/// 规范化本地 HTTP 代理端口：避开特权低端口（<1024）、mDNS 5353 与本地 DNS 监听端口；
/// 冲突时回退 15380（若 15380 与 DNS 监听端口冲突则回退 15381）。
pub(crate) fn normalize_http_proxy_port(port: u16, dns_listen_port: u16) -> u16 {
    if port < 1024 || port == 5353 || port == dns_listen_port {
        let candidate = default_http_proxy_port();
        if candidate == dns_listen_port {
            candidate + 1
        } else {
            candidate
        }
    } else {
        port
    }
}

/// 持久化到 `%APPDATA%\MemTide\ad_guard.json` 的轻量域名拦截配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostsGuardConfig {
    pub version: u32,
    /// 总开关（默认关闭；接管系统网卡 DNS 或写入系统 hosts 需管理员权限）。
    pub enabled: bool,
    /// 域名拦截引擎（`local_dns` 推荐 / `hosts` 轻量离线限额 1 万域）。
    pub engine: DomainGuardEngine,
    /// 本地 DNS 模式：是否自动接管活动物理网卡 DNS 指向 `127.0.0.1:53`（自动跳过 Clash/TUN/VPN 虚拟网卡）。
    #[serde(default = "default_true")]
    pub dns_takeover_system: bool,
    /// 本地 DNS 监听端口（接管系统网卡时固定 53；仅监听模式默认回退端口 15353 或自定义端口）。
    #[serde(default = "default_dns_port")]
    pub dns_listen_port: u16,
    /// 上游 DNS 服务器（如 `223.5.5.5`、`119.29.29.29`、`1.1.1.1` 或 `ip:port`）。
    #[serde(default = "default_dns_upstream")]
    pub dns_upstream: String,
    /// 本地 DNS 拦截响应模式（`zero_ip` 返回 `0.0.0.0`/`::` 或 `nx_domain`）。
    pub dns_block_mode: super::dns::DnsBlockMode,
    /// 上游 DNS 协议（udp 或 doh；DoH 失败或解析 DoH 自身域名时自动回退 UDP）。
    #[serde(default)]
    pub dns_upstream_protocol: DnsUpstreamProtocol,
    /// DoH 上游 URL（默认 https://dns.alidns.com/dns-query）。
    #[serde(default = "default_doh_url")]
    pub dns_doh_url: String,
    /// 本地轻量 HTTP 代理开关（默认关闭，绝不默认开启或劫持系统代理）。
    #[serde(default)]
    pub http_proxy_enabled: bool,
    /// 本地轻量 HTTP 代理监听端口（默认 15380，仅绑定 127.0.0.1）。
    #[serde(default = "default_http_proxy_port")]
    pub http_proxy_port: u16,
    /// 是否同时将本地 HTTP 代理设为 Windows 系统代理（默认 false）。
    #[serde(default)]
    pub http_proxy_manage_system: bool,
    /// 持久化本地 DNS 实时拦截计数（跨重启保留累计与今日统计）。
    pub dns_stats: super::dns::DnsStats,
    pub sources: Vec<AdRuleSource>,
    /// 用户快速添加的自定义规则（支持 `||domain^`、`@@||allow^`、`0.0.0.0 domain`、纯域名）。
    pub user_rules: Vec<String>,
    /// 最近一次成功应用/加载的生效域名数与时间戳。
    pub last_applied_domains: usize,
    pub last_applied_unix: i64,
    pub last_apply_error: Option<String>,
}

impl Default for HostsGuardConfig {
    fn default() -> Self {
        Self {
            version: 2,
            enabled: false,
            engine: DomainGuardEngine::LocalDns,
            dns_takeover_system: true,
            dns_listen_port: super::dns::DEFAULT_DNS_PORT,
            dns_upstream: super::dns::DEFAULT_UPSTREAM_PRIMARY.to_string(),
            dns_block_mode: super::dns::DnsBlockMode::ZeroIp,
            dns_upstream_protocol: DnsUpstreamProtocol::default(),
            dns_doh_url: default_doh_url(),
            http_proxy_enabled: false,
            http_proxy_port: default_http_proxy_port(),
            http_proxy_manage_system: false,
            dns_stats: super::dns::DnsStats::default(),
            sources: default_rule_sources(),
            user_rules: Vec::new(),
            last_applied_domains: 0,
            last_applied_unix: 0,
            last_apply_error: None,
        }
    }
}

pub fn default_rule_sources() -> Vec<AdRuleSource> {
    vec![
        AdRuleSource {
            id: "builtin_starter".into(),
            name: "内置精简广告与弹窗域名库（离线可用）".into(),
            location: "builtin://memtide-starter".into(),
            enabled: true,
            builtin: true,
            domain_count: parse_ad_rules(BUILTIN_AD_DOMAINS).blocked.len(),
            ignored_count: 0,
            updated_at_unix: 0,
            last_error: None,
            last_refresh_stage: String::new(),
        },
        AdRuleSource {
            id: "preset_anti_ad".into(),
            name: "anti-AD 中文精准广告规则库".into(),
            location: "https://anti-ad.net/domains.txt".into(),
            enabled: false,
            builtin: true,
            domain_count: 0,
            ignored_count: 0,
            updated_at_unix: 0,
            last_error: None,
            last_refresh_stage: String::new(),
        },
        AdRuleSource {
            id: "preset_adguard_dns".into(),
            name: "AdGuard DNS Filter 官方规则库".into(),
            location: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt".into(),
            enabled: false,
            builtin: true,
            domain_count: 0,
            ignored_count: 0,
            updated_at_unix: 0,
            last_error: None,
            last_refresh_stage: String::new(),
        },
        AdRuleSource {
            id: "preset_hagezi_light".into(),
            name: "HaGeZi Multi Light（轻量去广告）".into(),
            location: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt"
                .into(),
            enabled: false,
            builtin: true,
            domain_count: 0,
            ignored_count: 0,
            updated_at_unix: 0,
            last_error: None,
            last_refresh_stage: String::new(),
        },
        AdRuleSource {
            id: "preset_stevenblack".into(),
            name: "StevenBlack Unified Hosts（广告+恶意）".into(),
            location: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts".into(),
            enabled: false,
            builtin: true,
            domain_count: 0,
            ignored_count: 0,
            updated_at_unix: 0,
            last_error: None,
            last_refresh_stage: String::new(),
        },
    ]
}

impl HostsGuardConfig {
    pub fn ensure_builtin_sources(&mut self) {
        self.version = 2;
        if self.dns_upstream.trim().is_empty() {
            self.dns_upstream = super::dns::DEFAULT_UPSTREAM_PRIMARY.to_string();
        }
        if self.dns_listen_port == 0 {
            self.dns_listen_port = super::dns::DEFAULT_DNS_PORT;
        }
        self.http_proxy_port =
            normalize_http_proxy_port(self.http_proxy_port, self.dns_listen_port);
        if self.dns_doh_url.trim().is_empty() {
            self.dns_doh_url = default_doh_url();
        } else {
            self.dns_doh_url = self.dns_doh_url.trim().to_string();
        }
        for preset in default_rule_sources() {
            if !self.sources.iter().any(|s| s.id == preset.id) {
                self.sources.push(preset);
            }
        }
    }
}

/// 规则解析产出（拦截域名集合 + 放行例外集合 + 跳过行数统计）。
#[derive(Debug, Clone, Default)]
pub struct ParsedDomainRules {
    pub blocked: HashSet<String>,
    pub allowed: HashSet<String>,
    pub ignored_lines: usize,
}

/// 校验合法 DNS 主机名（ASCII 字母/数字/连字符/点，不含通配符、斜杠、端口与纯 IP）。
pub fn is_valid_domain(s: &str) -> bool {
    if s.len() < 3 || s.len() > 253 || !s.contains('.') {
        return false;
    }
    if s.starts_with('.') || s.ends_with('.') || s.contains("..") {
        return false;
    }
    // 跳过 IPv4 字面量（全数字和点）
    if s.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return false;
    }
    for label in s.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    true
}

fn clean_adblock_domain(rest: &str) -> Option<String> {
    // 去掉修饰符 `$important`、`^` 与注释；排除带路径 `/...` 或通配符 `*` 的 URL 规则（hosts 只能拦主机名）
    let before_opt = rest.split('$').next().unwrap_or("");
    let before_caret = before_opt.split('^').next().unwrap_or("");
    let candidate = before_caret.trim().trim_end_matches('.').to_ascii_lowercase();
    if candidate.contains('/') || candidate.contains('*') || candidate.contains(':') {
        return None;
    }
    is_valid_domain(&candidate).then_some(candidate)
}

/// 严格白名单校验 ABP `$` 修饰符：仅接受真正代表“整域”的修饰符（`important` / `all`；例外规则另允许 `document`）。
/// 任何资源类型限定（`$script`/`$image`/`$popup`/`$xmlhttprequest`/`$subdocument`/`$stylesheet` 等）或条件限定
/// （`$third-party`/`$domain=`/`$badfilter`/`$csp=`/`$removeparam=` 等）一律跳过，绝不把局部规则误升级成整站封锁！
fn abp_options_are_whole_domain(rest: &str, is_exception: bool) -> bool {
    let Some((_, opts)) = rest.split_once('$') else {
        return true;
    };
    let mut saw_any = false;
    for raw_tok in opts.split(',') {
        let tok = raw_tok.trim().to_ascii_lowercase();
        if tok.is_empty() {
            continue;
        }
        saw_any = true;
        let allowed = match tok.as_str() {
            "important" | "all" => true,
            "document" if is_exception => true,
            _ => false,
        };
        if !allowed {
            return false;
        }
    }
    saw_any
}

/// 解析多格式现成广告规则文本：
/// - AdGuard DNS / EasyList 域名规则：`||example.com^`、`@@||safe.example.com^`
/// - Hosts 规则：`0.0.0.0 a.com b.com`、`127.0.0.1 a.com`、`:: a.com`
/// - Dnsmasq / Clash 常见格式：`address=/example.com/`、`server=/example.com/`、`DOMAIN,example.com`、`DOMAIN-SUFFIX,example.com`
/// - 纯域名清单：`ads.example.com`
pub fn parse_ad_rules(text: &str) -> ParsedDomainRules {
    let mut out = ParsedDomainRules::default();
    let body = text.strip_prefix('\u{FEFF}').unwrap_or(text);

    for raw in body.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('!')
            || trimmed.starts_with('#')
            || trimmed.starts_with("//")
            || trimmed.starts_with('[')
        {
            continue;
        }
        // 跳过网页元素隐藏/脚本注入规则（cosmetic）
        if trimmed.contains("##")
            || trimmed.contains("#@#")
            || trimmed.contains("#?#")
            || trimmed.contains("#%#")
        {
            out.ignored_lines += 1;
            continue;
        }

        // 1) AdGuard / ABP 例外规则 `@@||domain^`（仅放行纯整域例外，跳过 `$image`/`$script` 等局部例外）
        if let Some(rest) = trimmed.strip_prefix("@@||") {
            if abp_options_are_whole_domain(rest, true)
                && let Some(d) = clean_adblock_domain(rest)
            {
                out.allowed.insert(d);
            } else {
                out.ignored_lines += 1;
            }
            continue;
        }
        // 2) AdGuard / ABP 屏蔽规则 `||domain^`（严格仅放行无修饰符或 `$important`/`$all` 整域规则，防老派 EasyList 误封主站）
        if let Some(rest) = trimmed.strip_prefix("||") {
            if abp_options_are_whole_domain(rest, false)
                && let Some(d) = clean_adblock_domain(rest)
            {
                out.blocked.insert(d);
            } else {
                out.ignored_lines += 1;
            }
            continue;
        }
        // 3) Dnsmasq `address=/domain/` / `server=/domain/` / `local=/domain/`
        if let Some(rest) = trimmed
            .strip_prefix("address=/")
            .or_else(|| trimmed.strip_prefix("server=/"))
            .or_else(|| trimmed.strip_prefix("local=/"))
        {
            let dom = rest.split('/').next().unwrap_or("").trim().to_ascii_lowercase();
            if is_valid_domain(&dom) {
                out.blocked.insert(dom);
            } else {
                out.ignored_lines += 1;
            }
            continue;
        }
        // 4) Clash / Surge 规则 `DOMAIN,xxx` / `DOMAIN-SUFFIX,xxx`
        if let Some(rest) = trimmed
            .strip_prefix("DOMAIN,")
            .or_else(|| trimmed.strip_prefix("DOMAIN-SUFFIX,"))
            .or_else(|| trimmed.strip_prefix("domain,"))
            .or_else(|| trimmed.strip_prefix("domain-suffix,"))
        {
            let dom = rest.split(',').next().unwrap_or("").trim().to_ascii_lowercase();
            if is_valid_domain(&dom) {
                out.blocked.insert(dom);
            } else {
                out.ignored_lines += 1;
            }
            continue;
        }
        // 5) Hosts 行：`0.0.0.0 domain1 domain2 # comment` / `127.0.0.1 domain` / `:: domain`
        let no_comment = trimmed.split('#').next().unwrap_or("").trim();
        let mut parts = no_comment.split_whitespace();
        if let Some(first) = parts.next() {
            if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::0" | "::1") {
                let mut matched_any = false;
                for tok in parts {
                    let dom = tok.trim_end_matches('.').to_ascii_lowercase();
                    if is_valid_domain(&dom) {
                        out.blocked.insert(dom);
                        matched_any = true;
                    }
                }
                if !matched_any {
                    out.ignored_lines += 1;
                }
                continue;
            }
            // 6) 纯域名单行（如 anti-AD domains.txt）
            if parts.next().is_none() {
                let dom = first.trim_end_matches('^').trim_end_matches('.').to_ascii_lowercase();
                if is_valid_domain(&dom) {
                    out.blocked.insert(dom);
                    continue;
                }
            }
        }
        out.ignored_lines += 1;
    }

    out
}

fn domain_is_hard_safe(domain: &str) -> bool {
    HARD_SAFE_DOMAINS.contains(&domain)
}

fn domain_in_allowlist(domain: &str, allowed: &HashSet<String>) -> bool {
    if allowed.contains(domain) {
        return true;
    }
    let mut rem = domain;
    while let Some(pos) = rem.find('.') {
        rem = &rem[pos + 1..];
        if allowed.contains(rem) {
            return true;
        }
    }
    false
}

/// 合并结果（已排序去重、扣减例外与硬保护、执行容量上限，并记录降级源）。
#[derive(Debug, Clone)]
pub struct CompiledHostsPlan {
    pub domains: Vec<String>,
    pub total_before_cap: usize,
    pub truncated: bool,
    pub excluded_by_allow_or_safety: usize,
    /// 缓存缺失、不可读或内容为空白的已启用来源 ID（与 `DnsRuleSet::compile` 对齐）。
    pub degraded_sources: Vec<String>,
}

/// 编译当前配置与规则缓存目录中的全部启用规则源 + 用户规则 + `ad_user_rules.txt`。
pub fn compile_enabled_domains(
    cfg: &HostsGuardConfig,
    filters_dir: &Path,
    extra_user_file: Option<&Path>,
) -> CompiledHostsPlan {
    let mut blocked = BTreeSet::new();
    let mut allowed = HashSet::new();
    let mut degraded_sources = Vec::new();

    for src in &cfg.sources {
        if !src.enabled {
            continue;
        }
        let text = if src.is_builtin_starter() {
            Some(BUILTIN_AD_DOMAINS.to_string())
        } else if src.is_remote() {
            match std::fs::read_to_string(cache_path_for_source(filters_dir, &src.id)) {
                Ok(t) if !t.trim().is_empty() => Some(t),
                _ => {
                    degraded_sources.push(src.id.clone());
                    None
                }
            }
        } else {
            match std::fs::read_to_string(src.location.trim()) {
                Ok(t) if !t.trim().is_empty() => Some(t),
                _ => {
                    degraded_sources.push(src.id.clone());
                    None
                }
            }
        };
        if let Some(content) = text {
            let parsed = parse_ad_rules(&content);
            blocked.extend(parsed.blocked);
            allowed.extend(parsed.allowed);
        }
    }

    if let Some(p) = extra_user_file
        && let Ok(content) = std::fs::read_to_string(p)
    {
        let parsed = parse_ad_rules(&content);
        blocked.extend(parsed.blocked);
        allowed.extend(parsed.allowed);
    }

    if !cfg.user_rules.is_empty() {
        let joined = cfg.user_rules.join("\n");
        let parsed = parse_ad_rules(&joined);
        blocked.extend(parsed.blocked);
        allowed.extend(parsed.allowed);
    }

    let mut final_domains = Vec::with_capacity(blocked.len().min(MAX_HOSTS_DOMAINS));
    let mut excluded = 0usize;
    let mut total_valid = 0usize;
    for dom in blocked {
        if domain_is_hard_safe(&dom) || domain_in_allowlist(&dom, &allowed) {
            excluded += 1;
            continue;
        }
        total_valid += 1;
        if final_domains.len() < MAX_HOSTS_DOMAINS {
            final_domains.push(dom);
        }
    }
    let truncated = total_valid > final_domains.len();
    CompiledHostsPlan {
        domains: final_domains,
        total_before_cap: total_valid,
        truncated,
        excluded_by_allow_or_safety: excluded,
        degraded_sources,
    }
}

/// 纯函数：剥离 hosts 文件中的 MemTide 托管分段，段外内容原样保留。
pub fn strip_managed_block(existing: &str) -> String {
    let mut out = String::with_capacity(existing.len());
    let mut in_block = false;
    for line in existing.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed == BLOCK_BEGIN {
            in_block = true;
            continue;
        }
        if in_block {
            if trimmed == BLOCK_END {
                in_block = false;
            }
            continue;
        }
        out.push_str(line);
    }
    // 清理因剥离分段留下的多余末尾连续空行，但保留用户原本的文本与换行
    while out.ends_with("\r\n\r\n\r\n") {
        out.truncate(out.len() - 2);
    }
    while out.ends_with("\n\n\n") {
        out.truncate(out.len() - 1);
    }
    out
}

/// 纯函数：将 MemTide 托管域名段安全拼入 hosts 原文（先剥离旧段再追加新段，不触碰段外任意行）。
pub fn merge_managed_block(existing: &str, domains: &[String]) -> String {
    let base = strip_managed_block(existing);
    if domains.is_empty() {
        return base;
    }
    let mut out = String::with_capacity(base.len() + domains.len() * 30 + 160);
    out.push_str(&base);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push_str("\r\n");
    }
    if !out.is_empty() && !out.ends_with("\r\n\r\n") && !out.ends_with("\n\n") {
        out.push_str("\r\n");
    }
    out.push_str(BLOCK_BEGIN);
    out.push_str("\r\n# Managed by MemTide Ad Guard — do not edit inside this block\r\n");
    for d in domains {
        out.push_str("0.0.0.0 ");
        out.push_str(d);
        out.push_str("\r\n");
    }
    out.push_str(BLOCK_END);
    out.push_str("\r\n");
    out
}

/// 统计给定 hosts 文本中 MemTide 托管分段当前生效的域名数量。
pub fn count_managed_domains_in_text(text: &str) -> usize {
    let mut in_block = false;
    let mut count = 0usize;
    for raw in text.lines() {
        let t = raw.trim();
        if t == BLOCK_BEGIN {
            in_block = true;
            continue;
        }
        if t == BLOCK_END {
            in_block = false;
            continue;
        }
        if in_block && t.starts_with("0.0.0.0 ") {
            count += 1;
        }
    }
    count
}

/// 系统 Windows hosts 文件路径（`%SystemRoot%\System32\drivers\etc\hosts`）。
pub fn system_hosts_path() -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join("drivers").join("etc").join("hosts")
}

pub fn config_dir() -> Option<PathBuf> {
    config::ini_path()
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
}

pub fn ad_guard_config_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("ad_guard.json"))
}

pub fn filters_cache_dir() -> Option<PathBuf> {
    config_dir().map(|d| d.join("ad_filters"))
}

pub fn user_rules_file_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("ad_user_rules.txt"))
}

pub const AD_USER_RULES_TEMPLATE: &str = "\
! MemTide 自定义广告域名规则（保存后点击「重新应用 Hosts」立即生效）\n\
! 支持格式：||ads.example.com^（拦截）、@@||safe.example.com^（白名单放行）、0.0.0.0 tracker.example.com、纯域名\n\
!\n";

fn sanitize_source_id(id: &str) -> String {
    id.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect()
}

pub fn cache_path_for_source(filters_dir: &Path, id: &str) -> PathBuf {
    filters_dir.join(format!("{}.txt", sanitize_source_id(id)))
}

static CONFIG_CACHE: OnceLock<Mutex<Option<HostsGuardConfig>>> = OnceLock::new();

fn config_cell() -> &'static Mutex<Option<HostsGuardConfig>> {
    CONFIG_CACHE.get_or_init(|| Mutex::new(None))
}

/// 读取磁盘配置；坏 JSON/缺文件均退回默认配置（不 panic、不改写磁盘）。
fn read_config_file(path: &Path) -> Option<HostsGuardConfig> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<HostsGuardConfig>(&s).ok())
}

/// 调用方必须已持有 `cell` 锁：优先内存缓存，否则从 `path` 读取并回填；绝不嵌套加锁。
fn load_from_state(state: &mut Option<HostsGuardConfig>, path: Option<&Path>) -> HostsGuardConfig {
    if let Some(cfg) = state.as_ref() {
        return cfg.clone();
    }
    let mut cfg = path.and_then(read_config_file).unwrap_or_default();
    cfg.ensure_builtin_sources();
    *state = Some(cfg.clone());
    cfg
}

pub fn load_config() -> HostsGuardConfig {
    let cell = config_cell();
    let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
    let path = ad_guard_config_path();
    load_from_state(&mut guard, path.as_deref())
}

/// 把 `sources` 的身份（id + 原地址）与 `metadata_from` 对齐：匹配的沿用其刷新元数据，
/// 新身份清零，旧快照既不能回退也不能伪造来源的成功计数/更新时间。
fn merge_source_metadata(sources: &mut [AdRuleSource], metadata_from: &[AdRuleSource]) {
    for s in sources.iter_mut() {
        match metadata_from
            .iter()
            .find(|o| o.id == s.id && o.location.trim() == s.location.trim())
        {
            Some(old) => {
                s.domain_count = old.domain_count;
                s.ignored_count = old.ignored_count;
                s.updated_at_unix = old.updated_at_unix;
                s.last_error = old.last_error.clone();
                s.last_refresh_stage = old.last_refresh_stage.clone();
            }
            None => {
                s.domain_count = 0;
                s.ignored_count = 0;
                s.updated_at_unix = 0;
                s.last_error = None;
                s.last_refresh_stage.clear();
            }
        }
    }
}

/// `save_config` 核心（测试可注入独立 cell/path）：意图字段取 `cfg`；
/// 运行态字段、规则元数据、统计取库中最新，UI 旧快照不可能回退它们。
/// dns_stats 只由 `persist_dns_stats_only`（DNS 线程，含清零复位）写入配置库，这里原样保留库中值，
/// 因此既不会回退并发统计，也不会让旧快照在清零复位后复活旧计数。
fn store_save_intent(
    cell: &Mutex<Option<HostsGuardConfig>>,
    path: &Path,
    cfg: &HostsGuardConfig,
) -> Result<HostsGuardConfig, String> {
    let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
    let stored = load_from_state(&mut guard, Some(path));
    let mut merged = cfg.clone();
    merged.ensure_builtin_sources();
    merged.last_applied_domains = stored.last_applied_domains;
    merged.last_applied_unix = stored.last_applied_unix;
    merged.last_apply_error = stored.last_apply_error.clone();
    merged.dns_stats = stored.dns_stats.clone();
    merge_source_metadata(&mut merged.sources, &stored.sources);
    save_config_to_path(path, &merged)?;
    *guard = Some(merged.clone());
    Ok(merged)
}

/// 保存意图（`ad_guard.json` 的意图字段）：串行原子写盘并刷新内存缓存。
/// 不清空/不改写 `last_applied_*`、`last_apply_error`、`dns_stats` 与匹配来源的规则元数据；
/// 锁内只做内存合并+原子写盘，不调用 DNS/网络/任何慢回调，不取任何运行态锁。
pub fn save_config(cfg: &HostsGuardConfig) -> Result<(), String> {
    let Some(path) = ad_guard_config_path() else {
        return Err("无法解析配置目录".to_string());
    };
    store_save_intent(config_cell(), &path, cfg).map(|_| ())
}

/// `commit_merged_config` 核心：协调器已在自身提交临界区核对代际并构造好完整 `merged`。
/// 配置锁内只做串行原子写盘；额外保护两处非协调器所有字段：统计沿用 DNS 写入者已落库的值（不被旧快照回退/复活），
/// 匹配来源的规则元数据沿用库中最新值（防止协调器意图副本里的旧 sources 回退刚完成的刷新结果）。
fn store_commit_merged(
    cell: &Mutex<Option<HostsGuardConfig>>,
    path: &Path,
    merged: &HostsGuardConfig,
) -> Result<HostsGuardConfig, String> {
    let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
    let stored = load_from_state(&mut guard, Some(path));
    let mut out = merged.clone();
    out.ensure_builtin_sources();
    // 统计归 DNS 写入者所有：库中值已由 persist_dns_stats_only 同步（含清零复位），
    // 协调器 merged 里的旧统计快照不得覆盖它，也不能让复位后复活。
    out.dns_stats = stored.dns_stats.clone();
    merge_source_metadata(&mut out.sources, &stored.sources);
    save_config_to_path(path, &out)?;
    *guard = Some(out.clone());
    Ok(out)
}

/// 协调器专用：提交已在 epoch 复核临界区内合并好的完整配置（意图 + 本次运行结果字段），
/// 由本函数串行化落盘；只额外保留库中统计与匹配来源的规则元数据。执行层（apply/clear/dns）不得调用。
pub fn commit_merged_config(merged: &HostsGuardConfig) -> Result<(), String> {
    let Some(path) = ad_guard_config_path() else {
        return Err("无法解析配置目录".to_string());
    };
    store_commit_merged(config_cell(), &path, merged).map(|_| ())
}

/// 配置锁内的定向字段更新（刷新元数据合并等）：读库中最新值→闭包只改负责字段→原子写。
fn store_update_runtime(
    cell: &Mutex<Option<HostsGuardConfig>>,
    path: &Path,
    mutate: impl FnOnce(&mut HostsGuardConfig),
) -> Result<HostsGuardConfig, String> {
    let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
    let mut stored = load_from_state(&mut guard, Some(path));
    mutate(&mut stored);
    stored.ensure_builtin_sources();
    save_config_to_path(path, &stored)?;
    *guard = Some(stored.clone());
    Ok(stored)
}

fn store_persist_stats(
    cell: &Mutex<Option<HostsGuardConfig>>,
    path: &Path,
    stats: &super::dns::DnsStats,
) -> Result<(), String> {
    store_update_runtime(cell, path, |stored| stored.dns_stats = stats.clone()).map(|_| ())
}

/// 仅将最新 DNS 拦截统计合并进配置库与 `ad_guard.json`（保留意图/规则元数据/运行字段不动，也支持清零复位）。
/// 高频调用：锁内只做内存字段合并 + 一次小文件原子写；不回调 DNS/网络/任何慢操作，不取其他锁、不嵌套同锁。
pub fn persist_dns_stats_only(stats: &super::dns::DnsStats) {
    let Some(path) = ad_guard_config_path() else {
        return;
    };
    let _ = store_persist_stats(config_cell(), &path, stats);
}
static HOSTS_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
const RENAME_RETRY_MAX: usize = 3;
const RENAME_RETRY_DELAY: Duration = Duration::from_millis(20);

/// 在目标同目录独占创建唯一临时文件（`create_new(true)` + 全局原子递增序号），防撞名或截断他人文件。
fn create_unique_tmp_file(dir: &Path, prefix: &str) -> std::io::Result<(PathBuf, std::fs::File)> {
    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..32 {
        let seq = HOSTS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(
            "{prefix}.{}.{}.{seq}.tmp",
            std::process::id(),
            unix_ms()
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(f) => return Ok((tmp, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "独占创建临时文件连续 32 次冲突",
        )
    }))
}

/// 仅对 Windows 瞬态文件占用/共享/锁冲突错误（与 `dns.rs` 对齐）重试 rename，永久错误立即返回。
fn is_transient_rename_error(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(5) | Some(32) | Some(33))
}

/// 原子替换目标文件，遇 Defender/索引器短暂句柄占用（5/32/33）时最多重试 3 次（每次 20ms）。
fn rename_with_retry(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    for attempt in 0..=RENAME_RETRY_MAX {
        match std::fs::rename(tmp, dst) {
            Ok(()) => return Ok(()),
            Err(e) if attempt < RENAME_RETRY_MAX && is_transient_rename_error(&e) => {
                std::thread::sleep(RENAME_RETRY_DELAY);
            }
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("rename_with_retry exhausted"))
}

/// 通用原子写入：`create_new(true)` 独占临时文件 → `write_all` + `sync_all` → 最多 3 次 20ms `rename` 重试。
/// 任意失败只清理本次创建的临时文件，绝不截断/原地覆写原目标文件。
fn write_bytes_atomically(dst: &Path, tmp_prefix: &str, bytes: &[u8]) -> std::io::Result<()> {
    let dir = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "目标文件路径缺少父目录")
        })?;
    let (tmp, mut f) = create_unique_tmp_file(dir, tmp_prefix)?;
    let write_res = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = rename_with_retry(&tmp, dst) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

pub fn save_config_to_path(path: &Path, cfg: &HostsGuardConfig) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败：{e}"))?;
    }
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("序列化广告拦截配置失败：{e}"))?;
    write_bytes_atomically(path, "ad_guard", json.as_bytes())
        .map_err(|e| format!("原子保存广告拦截配置失败：{e}"))
}

/// 刷新 Windows 系统 DNS 解析缓存（调用 `dnsapi!DnsFlushResolverCache`，零控制台闪窗）。
pub fn flush_dns_cache() -> bool {
    #[link(name = "dnsapi")]
    unsafe extern "system" {
        fn DnsFlushResolverCache() -> i32;
    }
    // SAFETY: 无参数标准 Win32 DNS 缓存刷新 API。
    unsafe { DnsFlushResolverCache() != 0 }
}

/// 将受控域名段写入指定 hosts 路径（可单测隔离，绝不污染真实系统 hosts）。
/// 首次写入前先在 `backup_dir` 原子落一份永久初始备份 `hosts.pre-memtide.bak`；备份失败直接中止并返回 `Err`。
pub fn apply_hosts_to_path(
    hosts_path: &Path,
    backup_dir: Option<&Path>,
    domains: &[String],
) -> Result<usize, String> {
    let existing = if hosts_path.exists() {
        std::fs::read_to_string(hosts_path)
            .map_err(|e| format!("读取 hosts 文件失败（请确认管理员权限或安全软件放行）：{e}"))?
    } else {
        String::new()
    };

    if let Some(bdir) = backup_dir {
        let bak = bdir.join("hosts.pre-memtide.bak");
        if !bak.exists() && !existing.is_empty() {
            std::fs::create_dir_all(bdir).map_err(|e| {
                apply_log_error("guard-hosts stage=backup_dir result=failed");
                format!("创建 hosts 备份目录失败（已中止写入系统 hosts）：{e}")
            })?;
            let stripped = strip_managed_block(&existing);
            write_bytes_atomically(&bak, "hosts.pre-memtide.bak", stripped.as_bytes()).map_err(
                |e| {
                    apply_log_error("guard-hosts stage=backup_write result=failed");
                    format!("写入 hosts 初始备份失败（已中止写入系统 hosts）：{e}")
                },
            )?;
        }
    }

    let merged = merge_managed_block(&existing, domains);
    write_hosts_safely(hosts_path, &merged)?;
    Ok(domains.len())
}

/// 仅清除指定 hosts 文件中的 MemTide 托管分段，完整保留用户所有自定义行。
pub fn restore_hosts_at_path(hosts_path: &Path) -> Result<usize, String> {
    if !hosts_path.exists() {
        return Ok(0);
    }
    let existing = std::fs::read_to_string(hosts_path)
        .map_err(|e| format!("读取 hosts 文件失败：{e}"))?;
    let removed = count_managed_domains_in_text(&existing);
    if removed == 0 && !existing.contains(BLOCK_BEGIN) {
        return Ok(0);
    }
    let restored = strip_managed_block(&existing);
    write_hosts_safely(hosts_path, &restored)?;
    Ok(removed)
}

fn write_hosts_safely(hosts_path: &Path, content: &str) -> Result<(), String> {
    // 严格同目录独占临时文件 + 最多 3 次 20ms 原子 rename 重试；
    // 禁止无备份 `truncate(true)` 原地覆盖兜底：替换失败时保留原 hosts 完好并报错。
    write_bytes_atomically(hosts_path, "hosts.memtide", content.as_bytes()).map_err(|e| {
        apply_log_error("guard-hosts stage=atomic_replace result=failed");
        format!("写入 hosts 失败（原文件已保持完好；请确认管理员权限与安全软件放行）：{e}")
    })
}

/// 执行层阶段日志：生产写 memtide.log；单元测试不触碰真实日志文件（测试只用注入 sink 验证刷新日志）。
fn apply_log_info(msg: &str) {
    #[cfg(not(test))]
    crate::log::info(msg);
    #[cfg(test)]
    let _ = msg;
}

fn apply_log_error(msg: &str) {
    #[cfg(not(test))]
    crate::log::error(msg);
    #[cfg(test)]
    let _ = msg;
}

// ── 应用/清空路径：一次绝对截止 + 可注入的 DNS 子操作端口 ─────────────────────
//
// 生产入口 apply_current_config_cancellable 在进入时只建立一次单调时钟截止：
//   * 启用（cfg.enabled=true）：DNS_START_BUDGET（60s）；
//   * 停用/清理（cfg.enabled=false、clear）：DNS_STOP_BUDGET（15s）。
// 每次嵌套 DNS 调用都重新读取剩余时间，并传 min(剩余, 对应上限) 给 dns 的 *_budget 入口；
// 提交窗口取消后的回滚 stop 也吃同一个截止的剩余，不另起满额 15s。
// 这是 hosts 执行层的绝对截止；协调器通过 apply_current_config_with_deadline 透传自定义 op_budget 截止。

/// 应用/清空路径的 DNS 子操作端口。生产实现调用 dns 的 *_budget 入口；
/// 离线定向测试用假端口与手动时钟驱动同一个生产调度核心（不做真实 DNS/网卡调用）。
trait ApplyDnsPort {
    /// 对应 dns::stop_checked_budget(budget)：一次停止/恢复共用传入预算。
    fn stop_checked(&self, budget: Duration) -> Result<(), String>;
    /// 对应 dns::start_or_reload_cancellable_budget(cfg, cancelled, budget)。
    fn start_or_reload(
        &self,
        cfg: &mut HostsGuardConfig,
        cancelled: &dyn Fn() -> bool,
        budget: Duration,
    ) -> Result<String, String>;
}

struct RealApplyDnsPort;
impl ApplyDnsPort for RealApplyDnsPort {
    fn stop_checked(&self, budget: Duration) -> Result<(), String> {
        super::dns::stop_checked_budget(budget)
    }
    fn start_or_reload(
        &self,
        cfg: &mut HostsGuardConfig,
        cancelled: &dyn Fn() -> bool,
        budget: Duration,
    ) -> Result<String, String> {
        super::dns::start_or_reload_cancellable_budget(cfg, cancelled, budget)
    }
}

/// 嵌套 DNS 调用的预算：既不超过原截止的剩余，也不超过该子操作自己的既有上限。
fn bounded_dns_budget(remaining: Duration, cap: Duration) -> Duration {
    remaining.min(cap)
}

/// 一次生产 apply 的总预算：启用 60s；停用/关闭 15s。
fn apply_total_budget(cfg: &HostsGuardConfig) -> Duration {
    if cfg.enabled {
        super::dns::DNS_START_BUDGET
    } else {
        super::dns::DNS_STOP_BUDGET
    }
}

fn deadline_from_total(total: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(total).unwrap_or_else(|| now + Duration::from_secs(24 * 3600))
}

/// 取消统一出口：只把取消写入工作副本，便于协调器丢弃/诊断；过期结果不会由本层落盘。
fn mark_cancelled(cfg: &mut HostsGuardConfig) -> String {
    let msg = "应用已取消：请求已过期或程序正在退出，本轮结果不生效".to_string();
    cfg.last_apply_error = Some(msg.clone());
    apply_log_info("guard-apply stage=cancelled result=aborted");
    msg
}

/// 预算耗尽且后续必需步骤未完成时的明确失败：不改写已应用的计数/意图，不伪称成功。
fn mark_budget_exhausted(cfg: &mut HostsGuardConfig, total_budget: Duration, stage: &str) -> String {
    let msg = format!(
        "应用未完成：本次操作的总时间预算（{} ms）在 {} 阶段已用尽；已完成的停止/恢复步骤保持生效，未完成步骤保留可恢复状态，请重试",
        total_budget.as_millis(),
        stage
    );
    cfg.last_apply_error = Some(msg.clone());
    apply_log_error(&format!("guard-apply stage=budget_exhausted at={stage} result=incomplete"));
    msg
}

/// 按当前所选引擎（本地 DNS 过滤 / 轻量 Hosts）应用或关闭广告域名拦截（每请求可取消）。
///
/// 执行层契约（裁定③）：只修改调用方传入的工作副本 `cfg` 并返回结果，**绝不写 ad_guard.json、不碰配置缓存**；
/// 落盘由生命周期协调器在代号（epoch）复核后的同一提交临界区内完成（`commit_merged_config`）。
/// `cancelled()` 是协调器按请求代号捕获的取消闭包，在阶段边界查询；返回 true 时释放本轮资源，
/// 已产生的系统副作用（Hosts 写入 / 本地 DNS 启动）尽量安全回滚，回滚不了就明示失败，绝不声称成功。
///
/// 本入口在首行建立一次绝对截止（启用 60s / 停用 15s），所有嵌套 DNS 调用只吃该截止的剩余；
/// 协调器生产路径走 `apply_current_config_with_deadline` 透传其自身预算截止。
pub fn apply_current_config_cancellable(
    cfg: &mut HostsGuardConfig,
    cancelled: &dyn Fn() -> bool,
) -> Result<String, String> {
    let total_budget = apply_total_budget(cfg);
    let deadline = deadline_from_total(total_budget);
    apply_current_config_core(
        cfg,
        cancelled,
        total_budget,
        &|| deadline.saturating_duration_since(Instant::now()),
        &RealApplyDnsPort,
    )
}

/// 可传绝对截止的内部入口：由协调器 `RealBackend::apply_current_config_with_deadline` 调用，
/// 将协调器自定义的 `wait_limit` / `op_budget` 真正透传到底层执行层（与兼容入口共用同一调度核心）。
pub(crate) fn apply_current_config_with_deadline(
    cfg: &mut HostsGuardConfig,
    cancelled: &dyn Fn() -> bool,
    deadline: Instant,
) -> Result<String, String> {
    let total_budget = deadline.saturating_duration_since(Instant::now());
    apply_current_config_core(
        cfg,
        cancelled,
        total_budget,
        &|| deadline.saturating_duration_since(Instant::now()),
        &RealApplyDnsPort,
    )
}

/// 生产 apply 与测试共用的调度核心：`remaining()` 每次返回原截止的剩余时间；
/// `dns_ops` 仅在真实入口绑定为 RealApplyDnsPort，测试绑定为可控时钟的假端口。
fn apply_current_config_core(
    cfg: &mut HostsGuardConfig,
    cancelled: &dyn Fn() -> bool,
    total_budget: Duration,
    remaining: &dyn Fn() -> Duration,
    dns_ops: &dyn ApplyDnsPort,
) -> Result<String, String> {
    // 取消检查放在任何目录创建/系统动作之前：过期请求不得产生任何副作用。
    if cancelled() {
        return Err(mark_cancelled(cfg));
    }
    let Some(fdir) = filters_cache_dir() else {
        let msg = "无法解析规则缓存目录".to_string();
        cfg.last_apply_error = Some(msg.clone());
        return Err(msg);
    };
    apply_log_info(&format!(
        "guard-apply stage=begin engine={} enabled={} budget_ms={}",
        match cfg.engine {
            DomainGuardEngine::LocalDns => "local_dns",
            DomainGuardEngine::Hosts => "hosts",
        },
        cfg.enabled,
        total_budget.as_millis()
    ));

    match cfg.engine {
        DomainGuardEngine::LocalDns => {
            if !cfg.enabled {
                // 停用（含协调器 clear_guard 的 Op::Clear 实际路径：cfg.enabled=false）：先确认监听已停且本实例网卡备份已恢复；
                // Err 绝不当作关闭成功，也不再改 hosts。停用总预算 15s，嵌套 stop 只吃 min(剩余, 15s)。
                let stop_budget = bounded_dns_budget(remaining(), super::dns::DNS_STOP_BUDGET);
                if let Err(e) = dns_ops.stop_checked(stop_budget) {
                    let msg = format!("停止本地 DNS 并恢复网卡 DNS 未完成，未关闭：{e}");
                    cfg.last_apply_error = Some(msg.clone());
                    apply_log_error("guard-apply stage=stop engine=local_dns result=failed");
                    return Err(msg);
                }
                if cancelled() {
                    // DNS 已停（向关闭方向的既成事实，监听已释放）；不再动 hosts，如实报告已取消。
                    return Err(mark_cancelled(cfg));
                }
                // 关闭时若系统 hosts 里仍残留旧版 MemTide 托管段，且具备权限，一并清干净。
                // 预算已耗尽的极端情况下不再启动这项可选的系统 hosts 清理（不属于关闭成功的必要条件）；
                // 但仍如实报告 DNS 已关闭。系统 hosts/刷新缓存的阻塞不计入 DNS 预算（见报告边界）。
                if !remaining().is_zero() && crate::sysinfo::is_elevated() && current_system_hosts_active_count() > 0 {
                    let _ = restore_hosts_at_path(&system_hosts_path());
                    let _ = flush_dns_cache();
                }
                cfg.last_applied_domains = 0;
                cfg.last_applied_unix = unix_secs();
                cfg.last_apply_error = None;
                apply_log_info("guard-apply stage=done engine=local_dns enabled=false result=ok");
                return Ok("已关闭本地 DNS 广告过滤并恢复原始网卡 DNS".to_string());
            }
            // 启用/热重载：取消检查、资源释放与回滚由 dns::start_or_reload_*_budget 逐阶段负责；
            // 传入的是 min(原截止剩余, DNS_START_BUDGET)，不是无预算旧入口。
            let start_budget = bounded_dns_budget(remaining(), super::dns::DNS_START_BUDGET);
            match dns_ops.start_or_reload(cfg, cancelled, start_budget) {
                Ok(msg) => {
                    if cancelled() {
                        // 兜底：start 返回 Ok 的瞬间请求被取代/退出。回滚本轮实例必须继续吃**同一个原截止**的剩余：
                        // min(remaining, 15s)。刚启动成功就取消时剩余已不足 15s（甚至为 0），绝不能再领满 15s。
                        let rollback_budget = bounded_dns_budget(remaining(), super::dns::DNS_STOP_BUDGET);
                        if let Err(e) = dns_ops.stop_checked(rollback_budget) {
                            let m = format!(
                                "应用已取消，但回滚本地 DNS 未完成（本地 DNS 可能仍在运行；监听/网卡备份按 DNS 安全策略保留，可重试恢复；本轮结果不生效）：{e}"
                            );
                            cfg.last_apply_error = Some(m.clone());
                            apply_log_error("guard-apply stage=rollback engine=local_dns result=failed");
                            return Err(m);
                        }
                        return Err(mark_cancelled(cfg));
                    }
                    apply_log_info("guard-apply stage=done engine=local_dns enabled=true result=ok");
                    Ok(msg)
                }
                Err(e) => {
                    // 预算已在原截止处耗尽、且并非调用方取消：明确说明未完成；DNS 层已按其安全策略保留监听/备份。
                    let msg = if remaining().is_zero() && !cancelled() {
                        format!(
                            "应用未完成：本地 DNS 启动未成功且本次时间预算已用尽；DNS 层保留的监听/备份或未改动状态可重试恢复：{e}"
                        )
                    } else {
                        e
                    };
                    cfg.last_apply_error = Some(msg.clone());
                    apply_log_error("guard-apply stage=start_or_reload engine=local_dns result=failed");
                    Err(msg)
                }
            }
        }
        DomainGuardEngine::Hosts => {
            // 切回 Hosts 模式前必须先确认本地 DNS 已停并还原物理网卡 DNS；失败绝不继续写 hosts/切引擎。
            // 本分支没有 DNS 启动；嵌套 DNS 只有这一次 stop，预算 min(原截止剩余, 15s)。
            let stop_budget = bounded_dns_budget(remaining(), super::dns::DNS_STOP_BUDGET);
            if let Err(e) = dns_ops.stop_checked(stop_budget) {
                let msg = format!("停止本地 DNS 并恢复网卡 DNS 未完成，未切换到 Hosts 模式：{e}");
                cfg.last_apply_error = Some(msg.clone());
                apply_log_error("guard-apply stage=stop engine=local_dns result=failed");
                return Err(msg);
            }
            if cancelled() {
                return Err(mark_cancelled(cfg));
            }
            if remaining().is_zero() {
                return Err(mark_budget_exhausted(cfg, total_budget, "hosts_after_dns_stop"));
            }
            if !crate::sysinfo::is_elevated() {
                let msg = "修改系统 hosts 需要管理员权限，请先点击顶栏「提权运行」。".to_string();
                cfg.last_apply_error = Some(msg.clone());
                return Err(msg);
            }
            let hosts_path = system_hosts_path();
            let bdir = config_dir();

            if !cfg.enabled {
                if let Err(e) = restore_hosts_at_path(&hosts_path) {
                    cfg.last_apply_error = Some(e.clone());
                    return Err(e);
                }
                let _ = flush_dns_cache();
                cfg.last_applied_domains = 0;
                cfg.last_applied_unix = unix_secs();
                cfg.last_apply_error = None;
                apply_log_info("guard-apply stage=done engine=hosts enabled=false result=ok");
                return Ok("已关闭轻量 Hosts 拦截并移除托管分段".to_string());
            }

            let plan = compile_enabled_domains(cfg, &fdir, user_rules_file_path().as_deref());
            let degraded_n = plan.degraded_sources.len();
            if degraded_n > 0 {
                let ids: Vec<String> = plan.degraded_sources.iter().map(|id| log_safe_id(id)).collect();
                apply_log_info(&format!(
                    "guard-apply stage=compile engine=hosts domains={} degraded_sources={degraded_n} degraded_ids={}",
                    plan.domains.len(),
                    ids.join(",")
                ));
            } else {
                apply_log_info(&format!(
                    "guard-apply stage=compile engine=hosts domains={} degraded_sources=0",
                    plan.domains.len()
                ));
            }
            if cancelled() {
                return Err(mark_cancelled(cfg));
            }
            // 编译/读取规则可能耗时：写系统 hosts 前再核一次原截止，耗尽则明确未完成（不写半截）。
            if remaining().is_zero() {
                return Err(mark_budget_exhausted(cfg, total_budget, "hosts_before_write"));
            }
            // 写前快照留在内存，用于写入在途被取消时把 hosts 恢复到本轮之前的内容。
            let before: Option<Vec<u8>> = std::fs::read(&hosts_path).ok();
            let existed = hosts_path.exists();
            match apply_hosts_to_path(&hosts_path, bdir.as_deref(), &plan.domains) {
                Ok(cnt) => {
                    let _ = flush_dns_cache();
                    if cancelled() {
                        let rollback: Result<(), String> = if let Some(bytes) = &before {
                            let prev = String::from_utf8_lossy(bytes).into_owned();
                            write_hosts_safely(&hosts_path, &prev)
                        } else if existed {
                            Err("缺少写入前的 hosts 快照，无法回滚".to_string())
                        } else {
                            std::fs::remove_file(&hosts_path).map_err(|e| format!("{e}"))
                        };
                        let _ = flush_dns_cache();
                        return match rollback {
                            Ok(()) => Err(mark_cancelled(cfg)),
                            Err(re) => {
                                let msg = format!("应用已取消，但 Hosts 回滚失败（系统 hosts 可能残留本轮托管段）：{re}");
                                cfg.last_apply_error = Some(msg.clone());
                                apply_log_error("guard-apply stage=rollback engine=hosts result=failed");
                                Err(msg)
                            }
                        };
                    }
                    cfg.last_applied_domains = cnt;
                    cfg.last_applied_unix = unix_secs();
                    cfg.last_apply_error = None;
                    apply_log_info("guard-apply stage=done engine=hosts enabled=true result=ok");
                    let degraded_suffix = if degraded_n > 0 {
                        format!("，{degraded_n} 个规则源缓存缺失/不可读已降级跳过")
                    } else {
                        String::new()
                    };
                    if plan.truncated {
                        Ok(format!(
                            "已应用轻量 Hosts（已限额 {cnt} / {} 域，跳过 {} 条安全/白名单{degraded_suffix}；完整规则请切回本地 DNS）",
                            plan.total_before_cap,
                            plan.excluded_by_allow_or_safety
                        ))
                    } else {
                        Ok(format!(
                            "已应用轻量 Hosts（共 {cnt} 条广告域名生效，跳过 {} 条安全/白名单{degraded_suffix}）",
                            plan.excluded_by_allow_or_safety
                        ))
                    }
                }
                Err(e) => {
                    cfg.last_apply_error = Some(e.clone());
                    apply_log_error("guard-apply stage=write_hosts engine=hosts result=failed");
                    Err(e)
                }
            }
        }
    }
}

/// 兼容包装（旧签名仅作内部入口，生产由协调器调用 `apply_current_config_cancellable`）；等价于永不取消。
#[allow(dead_code)]
pub fn apply_current_config(cfg: &mut HostsGuardConfig) -> Result<String, String> {
    apply_current_config_cancellable(cfg, &|| false)
}

/// 一键停止本地 DNS + 移除系统 hosts 中的 MemTide 托管段并关闭开关（可取消）。
/// 只改工作副本，不写 ad_guard.json；enabled=false 的意图提交与结果落盘由协调器负责。
/// 本入口进入时建立一次 15s 总截止，嵌套 stop 只吃 min(原截止剩余, 15s)。
pub fn clear_and_restore_system_hosts_cancellable(
    cfg: &mut HostsGuardConfig,
    cancelled: &dyn Fn() -> bool,
) -> Result<usize, String> {
    let total_budget = super::dns::DNS_STOP_BUDGET;
    let deadline = deadline_from_total(total_budget);
    clear_and_restore_system_hosts_core(
        cfg,
        cancelled,
        total_budget,
        &|| deadline.saturating_duration_since(Instant::now()),
        &RealApplyDnsPort,
    )
}

/// 清空调度核心（与生产入口、测试假端口共用）：停止 DNS → 取消/预算边界 → 移除系统 hosts 托管段。
fn clear_and_restore_system_hosts_core(
    cfg: &mut HostsGuardConfig,
    cancelled: &dyn Fn() -> bool,
    total_budget: Duration,
    remaining: &dyn Fn() -> Duration,
    dns_ops: &dyn ApplyDnsPort,
) -> Result<usize, String> {
    if cancelled() {
        return Err(mark_cancelled(cfg));
    }
    let stop_budget = bounded_dns_budget(remaining(), super::dns::DNS_STOP_BUDGET);
    if let Err(e) = dns_ops.stop_checked(stop_budget) {
        let msg = format!("停止本地 DNS 并恢复网卡 DNS 未完成，未清空：{e}");
        cfg.last_apply_error = Some(msg.clone());
        apply_log_error("guard-apply stage=stop engine=clear result=failed");
        return Err(msg);
    }
    // 维护/清空阶段取消：stop 期间请求可能已过期；停止已完成（关闭方向的既成事实），不再继续移除 hosts。
    if cancelled() {
        return Err(mark_cancelled(cfg));
    }
    // 预算已耗尽且还有必需的 hosts 清理步骤未做：明确未完成，工作副本保持 enabled 原值（协调器不提交过期/失败结果）。
    if remaining().is_zero() {
        return Err(mark_budget_exhausted(cfg, total_budget, "clear_before_hosts_restore"));
    }
    if !crate::sysinfo::is_elevated() {
        let msg = "还原系统 hosts / 网卡 DNS 需要管理员权限，请先点击顶栏「提权运行」。".to_string();
        cfg.last_apply_error = Some(msg.clone());
        return Err(msg);
    }
    let removed = match restore_hosts_at_path(&system_hosts_path()) {
        Ok(n) => n,
        Err(e) => {
            cfg.last_apply_error = Some(e.clone());
            return Err(e);
        }
    };
    let _ = flush_dns_cache();
    // hosts 还原是同步、不可中途取消的系统步骤；完成后若请求已过期，不把它当作成功结果提交。
    if cancelled() {
        return Err(mark_cancelled(cfg));
    }
    cfg.enabled = false;
    cfg.last_applied_domains = 0;
    cfg.last_applied_unix = unix_secs();
    cfg.last_apply_error = None;
    Ok(removed)
}

/// 兼容包装：等价于永不取消；生产只走协调器的 clear_guard / cancellable 入口。
#[allow(dead_code)]
pub fn clear_and_restore_system_hosts(cfg: &mut HostsGuardConfig) -> Result<usize, String> {
    clear_and_restore_system_hosts_cancellable(cfg, &|| false)
}

/// 将当前合并后的广告域名导出为通用 AdGuard DNS 规则文件（不设 Hosts 1 万域上限，便于共享给 Mihomo / 浏览器扩展）。
pub fn export_merged_rules_to_config_dir(cfg: &HostsGuardConfig) -> Result<(PathBuf, usize), String> {
    let Some(cdir) = config_dir() else {
        return Err("无法解析配置目录".to_string());
    };
    let fdir = filters_cache_dir().unwrap_or_else(|| cdir.join("ad_filters"));
    let rs = super::dns::DnsRuleSet::compile(cfg, &fdir, user_rules_file_path().as_deref());
    let mut domains: Vec<&String> = rs.blocked.iter().collect();
    domains.sort();
    let out_path = cdir.join("ad_merged_export.txt");
    let mut text = String::with_capacity(domains.len() * 26 + 128);
    text.push_str("! MemTide Merged Ad Domain Rules (AdGuard DNS format, pruned suffix roots)\n");
    for d in &domains {
        text.push_str("||");
        text.push_str(d);
        text.push_str("^\n");
    }
    std::fs::write(&out_path, text).map_err(|e| format!("导出规则失败：{e}"))?;
    Ok((out_path, domains.len()))
}

// ── 规则源更新（限时限量下载 → 内容校验 → 原子换缓存 → 仅合并仍匹配来源的元数据） ───────

/// 一次规则刷新尝试的失败分层（与缓存是否被替换分开报告）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshStage {
    FetchFailed,
    ValidationFailed,
    CacheFailed,
}

impl RefreshStage {
    fn code(self) -> &'static str {
        match self {
            RefreshStage::FetchFailed => "fetch_failed",
            RefreshStage::ValidationFailed => "validation_failed",
            RefreshStage::CacheFailed => "cache_failed",
        }
    }
    fn rank(self) -> u8 {
        match self {
            RefreshStage::FetchFailed => 1,
            RefreshStage::ValidationFailed => 2,
            RefreshStage::CacheFailed => 3,
        }
    }
}

#[derive(Debug, Clone)]
struct SourceIssue {
    stage: RefreshStage,
    message: String,
}

#[derive(Debug, Clone)]
struct SourceSuccess {
    domain_count: usize,
    ignored_count: usize,
    via_fallback: bool,
    updated_at_unix: i64,
}

/// 单源一次刷新尝试的结构化结果（不直接持有配置锁，也不改任何配置）。
#[derive(Debug, Clone)]
struct SourceAttempt {
    id: String,
    /// 刷新开始时的原地址：提交元数据时用来确认来源身份未变（改址/删除后的过期结果一律丢弃）。
    original_location: String,
    result: Result<SourceSuccess, SourceIssue>,
}

/// 只把一次尝试写入「当前仍启用且身份仍匹配」的来源（enabled + id + 原地址）：
/// 已停用/改址/删除的失效来源一律不回写迟到元数据。
/// 成功更新计数/时间并清错；失败只写阶段与原因，**保留上次成功的 domain_count / ignored_count / updated_at_unix**。
fn apply_attempt_to_source(src: &mut AdRuleSource, attempt: &SourceAttempt) -> bool {
    if !src.enabled || src.id != attempt.id || src.location.trim() != attempt.original_location {
        return false;
    }
    match &attempt.result {
        Ok(ok) => {
            src.domain_count = ok.domain_count;
            src.ignored_count = ok.ignored_count;
            src.updated_at_unix = ok.updated_at_unix;
            src.last_error = None;
            src.last_refresh_stage = if ok.via_fallback { "fallback_ok" } else { "ok" }.to_string();
        }
        Err(issue) => {
            src.last_error = Some(issue.message.clone());
            src.last_refresh_stage = issue.stage.code().to_string();
        }
    }
    true
}

/// 日志里的来源 ID 只保留安全字符并限长（防换行注入/超长噪声）。
fn log_safe_id(id: &str) -> String {
    id.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .take(48)
        .collect()
}

/// 刷新单条规则源（会直接更新传入 `src` 的元数据；不写 ad_guard.json）。`filters_dir` 可指向隔离目录。
/// 供旧调用方/测试使用的单源入口；批量刷新走 `refresh_enabled_sources`。
#[allow(dead_code)]
pub fn refresh_source(src: &mut AdRuleSource, filters_dir: &Path) -> Result<usize, String> {
    let fetcher = WinHttpRuleFetcher;
    let log = |m: &str| crate::log::info(m);
    let attempt = run_source_attempt(src, filters_dir, &fetcher, &log);
    apply_attempt_to_source(src, &attempt);
    match attempt.result {
        Ok(ok) => Ok(ok.domain_count),
        Err(issue) => Err(issue.message),
    }
}

/// 以配置库中最新「已启用来源」为准刷新（下载慢操作全程在配置锁外），随后只把元数据合并回仍匹配的来源。
/// 传入 `cfg` 仅作出参：返回时被填充为配置库最新合并结果（含并发保存的意图/运行态），
/// 调用方不得再用旧草稿整份回写。返回 `(成功源数, 失败源数, 摘要)`。
pub fn refresh_enabled_sources(cfg: &mut HostsGuardConfig) -> (usize, usize, String) {
    let Some(fdir) = filters_cache_dir() else {
        return (0, 1, "无法解析规则缓存目录".to_string());
    };
    let Some(cpath) = ad_guard_config_path() else {
        return (0, 1, "无法解析配置目录".to_string());
    };
    let _ = std::fs::create_dir_all(&fdir);
    let fetcher = WinHttpRuleFetcher;
    let log = |m: &str| crate::log::info(m);
    refresh_enabled_sources_in(cfg, config_cell(), &cpath, &fdir, &fetcher, &log)
}

/// 可注入假上游/隔离配置库的刷新核心（离线测试直接调用；不注入钩子）。
fn refresh_enabled_sources_in(
    cfg: &mut HostsGuardConfig,
    cell: &Mutex<Option<HostsGuardConfig>>,
    config_path: &Path,
    filters_dir: &Path,
    fetcher: &dyn RuleFetcher,
    log: &dyn Fn(&str),
) -> (usize, usize, String) {
    refresh_enabled_sources_with_hook(cfg, cell, config_path, filters_dir, fetcher, log, None)
}

/// 刷新核心（测试可注入确定性钩子）：逐源执行 下载 → 完整性校验 → 独占临时文件准备（write+sync+回读，
/// 全程在配置锁外）；随后由 `finalize_source_probe` 在**同一个配置短临界区**内完成
/// 「当前来源仍启用且 id+原地址一致」的最终复核 + 真正的原子替换 + 仅该来源元数据入账 + 小配置落盘。
/// 锁内不做下载、解析、临时文件写入/sync/回读或任何慢操作。
/// `after_temp_prepared`：仅离线测试注入，在临时文件已备妥、取得配置锁做最终复核之前调用 (source_id, tmp_path)，
/// 用于确定性模拟“恰在替换前被并发改址/禁用/删除”。
fn refresh_enabled_sources_with_hook(
    cfg: &mut HostsGuardConfig,
    cell: &Mutex<Option<HostsGuardConfig>>,
    config_path: &Path,
    filters_dir: &Path,
    fetcher: &dyn RuleFetcher,
    log: &dyn Fn(&str),
    after_temp_prepared: Option<&dyn Fn(&str, &Path)>,
) -> (usize, usize, String) {
    log("rule-refresh stage=start");
    // 配置锁只用于读取初始启用来源快照；下载/校验/临时文件写入全程不持锁。
    let live = {
        let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
        load_from_state(&mut guard, Some(config_path))
    };
    let targets: Vec<AdRuleSource> = live.sources.iter().filter(|s| s.enabled).cloned().collect();
    let mut attempts: Vec<SourceAttempt> = Vec::with_capacity(targets.len());
    let mut first_persist_err: Option<String> = None;
    for src in &targets {
        let probe = probe_source(src, filters_dir, fetcher, log);
        if let ProbeOutcome::Prepared(prepared) = &probe.outcome
            && let Some(hook) = after_temp_prepared
        {
            // 此时临时文件已独占创建、写完并 sync+回读通过，但尚未取得配置锁、尚未替换缓存。
            hook(&probe.id, &prepared.tmp_path);
        }
        let finalized = finalize_source_probe(cell, config_path, probe, log);
        if first_persist_err.is_none() {
            first_persist_err = finalized.metadata_persist_error.clone();
        }
        attempts.push(finalized.attempt);
    }
    // 出参 cfg 始终是配置库最新合并结果（各源已在短临界区逐条入账；并发保存的意图/运行态/统计不丢）。
    {
        let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
        *cfg = load_from_state(&mut guard, Some(config_path));
    }
    let mut ok_cnt = 0usize;
    let mut err_cnt = 0usize;
    let mut fallback_ok = 0usize;
    let mut cache_failed = 0usize;
    for attempt in &attempts {
        match &attempt.result {
            Ok(ok) => {
                ok_cnt += 1;
                if ok.via_fallback {
                    fallback_ok += 1;
                }
            }
            Err(issue) => {
                err_cnt += 1;
                if issue.stage == RefreshStage::CacheFailed {
                    cache_failed += 1;
                }
            }
        }
    }
    let mut msg = if err_cnt == 0 {
        format!("已更新 {ok_cnt} 个规则源")
    } else {
        format!("成功 {ok_cnt} 个 · 失败 {err_cnt} 个（详情见各源状态）")
    };
    if fallback_ok > 0 {
        msg.push_str(&format!(" · {fallback_ok} 个经备用源"));
    }
    if cache_failed > 0 {
        msg.push_str(&format!(" · {cache_failed} 个缓存应用失败（旧规则保持）"));
    }
    if let Some(e) = &first_persist_err {
        msg.push_str(&format!(" · 元数据保存失败：{e}"));
    }
    log(&format!(
        "rule-refresh stage=done ok={ok_cnt} fail={err_cnt} fallback_ok={fallback_ok} cache_failed={cache_failed} metadata_saved={}",
        first_persist_err.is_none()
    ));
    (ok_cnt, err_cnt, msg)
}

/// 添加用户自定义规则源（支持 `https://...` / `http://...` 订阅 URL 或本地规则文件路径）。
/// 只新增这一条来源到配置库最新值（不整份覆盖并发意图）；自定义源绝不走内置备用镜像。
pub fn add_custom_source(
    cfg: &mut HostsGuardConfig,
    name: &str,
    location: &str,
) -> Result<AdRuleSource, String> {
    let loc = location.trim().trim_matches('"');
    if loc.is_empty() {
        return Err("请填写规则库 URL（https://...）或本地规则文件路径。".to_string());
    }
    let lower = loc.to_ascii_lowercase();
    let is_http = lower.starts_with("https://") || lower.starts_with("http://");
    if !is_http && !Path::new(loc).is_file() {
        return Err("本地路径不存在，或请以 https:// 开头填写远程规则订阅地址。".to_string());
    }
    if cfg
        .sources
        .iter()
        .any(|s| s.location.eq_ignore_ascii_case(loc))
    {
        return Err("该规则源已存在，无需重复添加。".to_string());
    }
    let display = if name.trim().is_empty() {
        if is_http {
            loc.rsplit('/')
                .find(|seg| !seg.is_empty())
                .unwrap_or("自定义远程规则库")
                .to_string()
        } else {
            Path::new(loc)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("自定义本地规则")
                .to_string()
        }
    } else {
        name.trim().to_string()
    };
    let mut src = AdRuleSource {
        id: format!("custom_{}", unix_ms()),
        name: display,
        location: loc.to_string(),
        enabled: true,
        builtin: false,
        domain_count: 0,
        ignored_count: 0,
        updated_at_unix: 0,
        last_error: None,
        last_refresh_stage: String::new(),
    };
    let fdir = filters_cache_dir().ok_or_else(|| "无法解析规则缓存目录".to_string())?;
    let _ = std::fs::create_dir_all(&fdir);
    let cpath = ad_guard_config_path().ok_or_else(|| "无法解析配置目录".to_string())?;
    let fetcher = WinHttpRuleFetcher;
    let log = |m: &str| crate::log::info(m);
    // 下载/校验/换缓存都在配置锁外完成，失败也保留首次拉取错误供界面显示。
    let attempt = run_source_attempt(&src, &fdir, &fetcher, &log);
    apply_attempt_to_source(&mut src, &attempt);
    let mut inserted_ok = false;
    let inserted = store_update_runtime(config_cell(), &cpath, |stored| {
        if !stored.sources.iter().any(|s| s.location.eq_ignore_ascii_case(loc)) {
            stored.sources.push(src.clone());
            inserted_ok = true;
        }
    });
    match inserted {
        Ok(merged) => {
            if inserted_ok {
                *cfg = merged;
                Ok(src)
            } else {
                Err("该规则源已存在，无需重复添加。".to_string())
            }
        }
        Err(e) => Err(format!("添加规则源失败：{e}")),
    }
}
static HOSTS_COUNT_CACHE: OnceLock<Mutex<(Option<u64>, usize)>> = OnceLock::new();

/// 读取当前系统 hosts 中实际生效的 MemTide 托管域名计数（按文件指纹缓存，未变化时零磁盘读取）。
pub fn current_system_hosts_active_count() -> usize {
    let path = system_hosts_path();
    let sig = file_signature(&path);
    let cell = HOSTS_COUNT_CACHE.get_or_init(|| Mutex::new((None, 0)));
    {
        let g = cell.lock().unwrap_or_else(|e| e.into_inner());
        if g.0 == sig && sig.is_some() {
            return g.1;
        }
    }
    let count = std::fs::read_to_string(&path)
        .map(|s| count_managed_domains_in_text(&s))
        .unwrap_or(0);
    *cell.lock().unwrap_or_else(|e| e.into_inner()) = (sig, count);
    count
}

// ── 轻量 WinHTTP 下载器（原生系统 TLS 校验不降级 + 自动适配本机系统代理；限时限量） ─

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
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
const WINHTTP_QUERY_CUSTOM: u32 = 65535;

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
    fn WinHttpCrackUrl(
        pwsz_url: *const u16,
        dw_url_length: u32,
        dw_flags: u32,
        lp_url_components: *mut UrlComponentsW,
    ) -> i32;
    fn WinHttpConnect(
        h_session: HInternet,
        psz_server_name: *const u16,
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

/// 单次 HTTP 拉取的原始响应（已限时限量读取；状态/长度/完整性/内容由 validate_rule_response 判定）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleHttpResponse {
    pub status: u16,
    pub content_length: Option<u64>,
    pub content_type: Option<String>,
    pub content_range: Option<String>,
    pub body: Vec<u8>,
}

/// 规则下载器抽象：生产实现走系统 WinHTTP（TLS 保持系统默认校验）；离线测试注入假上游，不联网。
pub trait RuleFetcher {
    fn fetch(&self, url: &str) -> Result<RuleHttpResponse, String>;
}

/// 生产下载器：WinHTTP 原生 TLS，不设置任何忽略证书/降级校验的标志。
pub struct WinHttpRuleFetcher;

impl RuleFetcher for WinHttpRuleFetcher {
    fn fetch(&self, url: &str) -> Result<RuleHttpResponse, String> {
        winhttp_fetch_rule(url)
    }
}

/// 脱敏 URL 供阶段日志展示：去掉查询串、片段与 userinfo，只保留 scheme://host[:port]/path。
pub fn redact_url_for_log(url: &str) -> String {
    let raw = url.trim();
    let no_frag = raw.split('#').next().unwrap_or("");
    let no_query = no_frag.split('?').next().unwrap_or("");
    let (scheme, rest) = match no_query.split_once("://") {
        Some((s, r)) => (format!("{s}://"), r),
        None => (String::new(), no_query),
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    format!("{scheme}{host_port}{path}")
}

/// 查询响应头的字符串值（WinHTTP 原生 API；缺失返回 None）。
fn winhttp_query_header_string(req: HInternet, name: &str) -> Option<String> {
    let name_w = wide(name);
    let mut buf = [0u16; 512];
    let mut len = buf.len() as u32;
    let mut idx: u32 = 0;
    // SAFETY: req 为有效请求句柄；buf 可写，长度为字符数；name_w 以 NUL 结尾。
    let ok = unsafe {
        WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_CUSTOM,
            name_w.as_ptr(),
            buf.as_mut_ptr().cast::<c_void>(),
            &mut len,
            &mut idx,
        )
    };
    if ok == 0 {
        return None;
    }
    let mut n = (len as usize).min(buf.len());
    while n > 0 && buf[n - 1] == 0 {
        n -= 1;
    }
    Some(String::from_utf16_lossy(&buf[..n]).trim().to_string())
}

/// 用 WinHTTP 发起 GET 并读取响应（不跳过/不降级 TLS 证书校验）。任意 HTTP 状态码都返回 RuleHttpResponse，
/// 由校验层判定；传输失败、超时或超过 16 MiB 返回 Err。单次尝试总预算 14 秒 + 分阶段超时。
fn winhttp_fetch_rule(url: &str) -> Result<RuleHttpResponse, String> {
    let lower = url.trim().to_ascii_lowercase();
    if !lower.starts_with("https://") && !lower.starts_with("http://") {
        return Err("仅支持 http:// 或 https:// 规则订阅地址".to_string());
    }
    let deadline = Instant::now() + RULE_FETCH_TOTAL_TIMEOUT;
    let url_w = wide(url.trim());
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
    // SAFETY: 全部缓冲均在栈上有效且长度匹配。
    let cracked = unsafe { WinHttpCrackUrl(url_w.as_ptr(), 0, 0, &mut comps) };
    if cracked == 0 || comps.dw_host_name_length == 0 {
        return Err("规则地址格式无效".to_string());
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

    let agent_w = wide(&format!("MemTide/{} AdGuardFetcher", crate::policy::VERSION));
    // SAFETY: 标准 WinHTTP 会话打开；AUTOMATIC_PROXY 沿用系统代理，https 请求带 SECURE 标志走系统 TLS 校验。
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
    // SAFETY: session 有效；四个超时均有限，避免慢源无限挂起。
    unsafe {
        let _ = WinHttpSetTimeouts(
            session.0,
            RULE_FETCH_RESOLVE_TIMEOUT_MS,
            RULE_FETCH_CONNECT_TIMEOUT_MS,
            RULE_FETCH_SEND_TIMEOUT_MS,
            RULE_FETCH_RECEIVE_TIMEOUT_MS,
        );
    }

    let host_w = wide(&host);
    // SAFETY: session 句柄有效。
    let conn = unsafe { WinHttpConnect(session.0, host_w.as_ptr(), port, 0) };
    if conn.is_null() {
        return Err(format!("连接规则服务器 {host} 失败"));
    }
    let conn = OwnedWinHttp(conn);
    if Instant::now() >= deadline {
        return Err(format!("下载 {host} 超时"));
    }

    let verb_w = wide("GET");
    let obj_w = wide(&object);
    let flags = if is_https { WINHTTP_FLAG_SECURE } else { 0 };
    // SAFETY: conn 句柄有效；不设置任何忽略证书/跳转策略，TLS 行为保持系统默认。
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
        return Err("构造 HTTP 请求失败".to_string());
    }
    let req = OwnedWinHttp(req);

    // SAFETY: req 句柄有效。
    let sent = unsafe {
        WinHttpSendRequest(
            req.0,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            0,
            0,
        )
    };
    if sent == 0 {
        return Err(format!("请求 {host} 失败（请检查网络或代理设置）"));
    }
    if Instant::now() >= deadline {
        return Err(format!("下载 {host} 超时"));
    }
    // SAFETY: req 句柄有效。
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
        return Err("读取规则响应状态码失败".to_string());
    }
    let status = u16::try_from(status_code).unwrap_or(0);

    let content_length = match winhttp_query_header_string(req.0, "Content-Length") {
        Some(raw) if !raw.is_empty() => match raw.trim().parse::<u64>() {
            Ok(v) => Some(v),
            Err(_) => return Err("规则响应 Content-Length 头格式无效".to_string()),
        },
        _ => None,
    };
    let content_type = winhttp_query_header_string(req.0, "Content-Type").filter(|s| !s.is_empty());
    let content_range = winhttp_query_header_string(req.0, "Content-Range").filter(|s| !s.is_empty());

    // 声明的体积已超上限时直接拒绝，不再读取响应体（防大文件打爆内存）。
    if let Some(cl) = content_length
        && cl > MAX_DOWNLOAD_BYTES as u64
    {
        return Err(format!(
            "规则文件声明体积超过 16 MiB 安全上限（Content-Length {cl}），已中止下载"
        ));
    }

    // 只有 200/206 需要响应体；其余状态（204/3xx/4xx/5xx 等）不读流，交给校验层给出明确拒绝原因。
    let no_body = status != 200 && status != 206;
    let mut raw: Vec<u8> = Vec::with_capacity(64 * 1024);
    if !no_body {
        loop {
            if Instant::now() >= deadline {
                return Err(format!(
                    "下载 {host} 超时（超过 {} 秒总预算）",
                    RULE_FETCH_TOTAL_TIMEOUT.as_secs()
                ));
            }
            let mut avail: u32 = 0;
            // SAFETY: req 句柄有效。
            if unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) } == 0 {
                return Err(format!("读取 {host} 响应数据流失败"));
            }
            if avail == 0 {
                break;
            }
            let to_read = (avail as usize).min(64 * 1024);
            if raw.len().saturating_add(to_read) > MAX_DOWNLOAD_BYTES {
                return Err("规则文件体积超过 16 MiB 安全上限，已中止下载".to_string());
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "下载 {host} 超时（超过 {} 秒总预算）",
                    RULE_FETCH_TOTAL_TIMEOUT.as_secs()
                ));
            }
            let old_len = raw.len();
            raw.resize(old_len + to_read, 0);
            let mut read_n: u32 = 0;
            // SAFETY: raw 已扩容到 old_len + to_read，req 句柄有效。
            let ok = unsafe {
                WinHttpReadData(
                    req.0,
                    raw[old_len..].as_mut_ptr().cast::<c_void>(),
                    to_read as u32,
                    &mut read_n,
                )
            };
            if ok == 0 {
                return Err(format!("读取 {host} 响应体失败"));
            }
            raw.truncate(old_len + read_n as usize);
            if read_n == 0 {
                break;
            }
        }
    }

    Ok(RuleHttpResponse {
        status,
        content_length,
        content_type,
        content_range,
        body: raw,
    })
}

/// 兼容入口：用系统 WinHTTP 拉取远程规则文本（仅服务 200 且长度完整的响应；不写缓存、不做规则语义校验）。
pub fn download_rule_text_winhttp(url: &str) -> Result<String, String> {
    let resp = winhttp_fetch_rule(url)?;
    if resp.status != 200 {
        return Err(format!("规则服务器返回异常状态码 HTTP {}", resp.status));
    }
    if let Some(cl) = resp.content_length
        && cl != resp.body.len() as u64
    {
        return Err(format!(
            "规则响应不完整（Content-Length {cl}，实收 {} 字节）",
            resp.body.len()
        ));
    }
    if resp.body.len() > MAX_DOWNLOAD_BYTES {
        return Err("规则文件体积超过 16 MiB 安全上限，已中止下载".to_string());
    }
    Ok(String::from_utf8_lossy(&resp.body).into_owned())
}

// ── 规则响应校验（纯函数，离线夹具直接喂 RuleHttpResponse） ─────────────────

fn validate_issue(stage: RefreshStage, message: impl Into<String>) -> SourceIssue {
    SourceIssue {
        stage,
        message: message.into(),
    }
}

/// 仅当 Content-Range 证明 206 覆盖整个表示（bytes 0-(N-1)/N，实收正好 N 字节且 N 不超上限）才算完整。
fn content_range_proves_complete(resp: &RuleHttpResponse) -> bool {
    let Some(cr) = resp.content_range.as_deref() else {
        return false;
    };
    let s = cr.trim();
    let Some(head) = s.get(..6) else {
        return false;
    };
    if !head.eq_ignore_ascii_case("bytes ") {
        return false;
    }
    let rest = &s[6..];
    let Some((range, total)) = rest.split_once('/') else {
        return false;
    };
    let Some((start, end)) = range.trim().split_once('-') else {
        return false;
    };
    let (Ok(start), Ok(end), Ok(total)) = (
        start.trim().parse::<u64>(),
        end.trim().parse::<u64>(),
        total.trim().parse::<u64>(),
    ) else {
        return false;
    };
    total > 0
        && total <= MAX_DOWNLOAD_BYTES as u64
        && start == 0
        && end.checked_add(1) == Some(total)
        && resp.body.len() as u64 == total
}

/// 校验一次下载响应并返回 (有效拦截规则数, 跳过行数)。任何一项不满足都给出带阶段的拒绝原因：
/// 状态码（只接受 200；206 必须被 Content-Range 证明完整）→ 体积上限 → 非空白 →
/// Content-Length 完整（实收必须等于声明）→ 非 HTML/JSON/XML 错误页 → 至少解析出 1 条有效拦截规则。
fn validate_rule_response(resp: &RuleHttpResponse) -> Result<(usize, usize), SourceIssue> {
    match resp.status {
        200 => {}
        206 => {
            if !content_range_proves_complete(resp) {
                return Err(validate_issue(
                    RefreshStage::FetchFailed,
                    "规则服务器返回 HTTP 206 部分内容且未证明覆盖完整表示，已拒收",
                ));
            }
        }
        204 => {
            return Err(validate_issue(
                RefreshStage::FetchFailed,
                "规则服务器返回 HTTP 204（无内容）",
            ));
        }
        other => {
            return Err(validate_issue(
                RefreshStage::FetchFailed,
                format!("规则服务器返回异常状态码 HTTP {other}"),
            ));
        }
    }
    if resp.body.len() > MAX_DOWNLOAD_BYTES {
        return Err(validate_issue(
            RefreshStage::FetchFailed,
            format!(
                "规则响应体超过 16 MiB 安全上限（{} 字节），已拒收",
                resp.body.len()
            ),
        ));
    }
    if resp.body.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(validate_issue(
            RefreshStage::ValidationFailed,
            "规则响应内容为空白",
        ));
    }
    if let Some(cl) = resp.content_length
        && cl != resp.body.len() as u64
    {
        return Err(validate_issue(
            RefreshStage::ValidationFailed,
            format!(
                "规则响应体不完整/被截断（Content-Length 声明 {cl} 字节，实收 {} 字节）",
                resp.body.len()
            ),
        ));
    }
    if let Some(ct) = resp.content_type.as_deref() {
        let ct_l = ct.to_ascii_lowercase();
        for bad in [
            "text/html",
            "application/xhtml",
            "application/json",
            "text/xml",
            "application/xml",
            "text/css",
            "application/javascript",
            "text/javascript",
        ] {
            if ct_l.contains(bad) {
                let shown: String = ct.trim().chars().take(80).collect();
                return Err(validate_issue(
                    RefreshStage::ValidationFailed,
                    format!("疑似错误页/非规则文本（Content-Type: {shown}）"),
                ));
            }
        }
    }
    let text = String::from_utf8_lossy(&resp.body);
    let head = text.trim_start_matches('\u{FEFF}').trim_start();
    let head_l: String = head.chars().take(16).collect::<String>().to_ascii_lowercase();
    for sniff in [
        "<!doctype", "<html", "<?xml", "<head", "<body", "<script", "<title", "{\"", "[{",
    ] {
        if head_l.starts_with(sniff) {
            return Err(validate_issue(
                RefreshStage::ValidationFailed,
                "响应内容疑似 HTML/JSON 错误页而非规则文本",
            ));
        }
    }
    let parsed = parse_ad_rules(&text);
    if parsed.blocked.is_empty() {
        return Err(validate_issue(
            RefreshStage::ValidationFailed,
            format!(
                "未解析到任何有效拦截规则（空白、仅注释或错误页；跳过 {} 行）",
                parsed.ignored_lines
            ),
        ));
    }
    Ok((parsed.blocked.len(), parsed.ignored_lines))
}

// ── 规则缓存原子替换（先验后换；临时文件独占创建；任何失败保留旧缓存字节） ─────

static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn replace_cache_file(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::rename(tmp, dst)
}

/// 本次独占创建并已 sync + 回读校验的缓存临时文件。只允许清理这一个路径。
struct PreparedRuleTemp {
    tmp_path: PathBuf,
    cache_path: PathBuf,
}

impl PreparedRuleTemp {
    /// 只清理本次独占创建的临时文件（绝不触碰目录中其它文件）。
    fn cleanup_own_tmp(self) {
        let _ = std::fs::remove_file(&self.tmp_path);
    }
}

/// 准备待替换的缓存包（全程在配置锁外）：在目标同目录**独占创建**唯一临时文件
/// （`create_new`，绝不截断/复用已有文件；冲突则换序号重试），write_all → sync_all → 回读字节比对。
/// 任一步失败只清理本次创建的这个路径；这里不做 rename（真正替换在配置短临界区内完成）。
fn prepare_rule_temp(cache_path: &Path, bytes: &[u8]) -> Result<PreparedRuleTemp, String> {
    let Some(dir) = cache_path.parent() else {
        return Err("规则缓存路径无父目录".to_string());
    };
    std::fs::create_dir_all(dir).map_err(|e| format!("创建规则缓存目录失败：{e}"))?;
    let file_name = cache_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("rule.txt");
    let mut last_err: Option<std::io::Error> = None;
    let mut created: Option<(PathBuf, std::fs::File)> = None;
    for _ in 0..32 {
        let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(
            ".{file_name}.{}.{}.{}.tmp",
            std::process::id(),
            unix_ms(),
            seq
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(f) => {
                created = Some((tmp, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(format!("独占创建规则缓存临时文件失败：{e}")),
        }
    }
    let Some((tmp_path, mut f)) = created else {
        return Err(format!(
            "独占创建规则缓存临时文件失败（重试 32 次仍冲突）：{}",
            last_err.map(|e| e.to_string()).unwrap_or_default()
        ));
    };
    // 从这里开始 tmp_path 必为本次独占创建的文件；任何失败只删它。
    let write_res = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("写入规则缓存临时文件失败：{e}"));
    }
    match std::fs::read(&tmp_path) {
        Ok(written) if written == bytes => {}
        Ok(written) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!(
                "规则缓存临时文件校验失败（写入 {} 字节，读回 {} 字节），未替换旧缓存",
                bytes.len(),
                written.len()
            ));
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("回读规则缓存临时文件失败：{e}"));
        }
    }
    Ok(PreparedRuleTemp {
        tmp_path,
        cache_path: cache_path.to_path_buf(),
    })
}

/// 对已备妥的临时文件执行真正替换（可注入 replace 故障）。失败只清本次临时文件，旧缓存字节保持。
fn commit_prepared_temp(
    prepared: PreparedRuleTemp,
    replace: &dyn Fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<(), String> {
    if let Err(e) = replace(&prepared.tmp_path, &prepared.cache_path) {
        prepared.cleanup_own_tmp();
        return Err(format!("替换规则缓存失败（旧缓存保持原样）：{e}"));
    }
    Ok(())
}

/// 测试兼容入口：准备独占临时文件 → 注入替换。失败路径旧缓存字节保持、只清本次临时文件。
fn commit_rule_cache_to(
    cache_path: &Path,
    bytes: &[u8],
    replace: &dyn Fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<(), String> {
    let prepared = prepare_rule_temp(cache_path, bytes)?;
    commit_prepared_temp(prepared, replace)
}

/// 兼容旧测试夹具的入口：准备独占临时文件 → 用真实 rename 替换（失败保留旧缓存字节）。
#[allow(dead_code)]
fn commit_rule_cache(cache_path: &Path, bytes: &[u8]) -> Result<(), String> {
    commit_rule_cache_to(cache_path, bytes, &replace_cache_file)
}

// ── 单源刷新：原源 →（仅指定内置预设）同项目 jsDelivr HTTPS 备用源 → 校验 → 独占临时文件准备 ─

/// 远程源已通过完整性校验、临时文件已独占写妥（write+sync+回读）但尚未替换的待换包。
struct PreparedRuleSwap {
    tmp_path: PathBuf,
    cache_path: PathBuf,
    via_fallback: bool,
    blocked_count: usize,
    ignored_count: usize,
}

/// 单源探测结果：尚未替换缓存、尚未写配置、尚未改任何元数据。
enum ProbeOutcome {
    Prepared(PreparedRuleSwap),
    /// 本地规则文件 / 内置 starter：无需换缓存，直接带成功计数等待短临界区元数据入账。
    LocalSuccess { domain_count: usize, ignored_count: usize },
    Failed(SourceIssue),
}

struct SourceProbe {
    id: String,
    original_location: String,
    outcome: ProbeOutcome,
}

/// 探测一条来源（不持配置锁）：内置/本地直接计数；远程按 原源→允许的备用源 严格校验，
/// 通过后仅**准备**独占临时文件（大文件写入/sync/回读都在锁外）。阶段日志只写脱敏 URL 与安全化 ID。
fn probe_source(
    src: &AdRuleSource,
    filters_dir: &Path,
    fetcher: &dyn RuleFetcher,
    log: &dyn Fn(&str),
) -> SourceProbe {
    let id = src.id.clone();
    let original_location = src.location.trim().to_string();
    let sid = log_safe_id(&id);
    let mk = |outcome: ProbeOutcome| SourceProbe {
        id: id.clone(),
        original_location: original_location.clone(),
        outcome,
    };

    if src.is_builtin_starter() {
        let parsed = parse_ad_rules(BUILTIN_AD_DOMAINS);
        return mk(ProbeOutcome::LocalSuccess {
            domain_count: parsed.blocked.len(),
            ignored_count: parsed.ignored_lines,
        });
    }

    if !src.is_remote() {
        match std::fs::read(Path::new(&original_location)) {
            Err(e) => {
                log(&format!("rule-refresh [{sid}] stage=local_read result=failed"));
                mk(ProbeOutcome::Failed(SourceIssue {
                    stage: RefreshStage::FetchFailed,
                    message: format!("读取本地规则文件失败：{e}"),
                }))
            }
            Ok(bytes) => {
                let resp = RuleHttpResponse {
                    status: 200,
                    content_length: Some(bytes.len() as u64),
                    content_type: None,
                    content_range: None,
                    body: bytes,
                };
                match validate_rule_response(&resp) {
                    Ok((blocked, ignored)) => {
                        log(&format!("rule-refresh [{sid}] stage=local_read result=ok rules={blocked}"));
                        mk(ProbeOutcome::LocalSuccess {
                            domain_count: blocked,
                            ignored_count: ignored,
                        })
                    }
                    Err(issue) => {
                        log(&format!(
                            "rule-refresh [{sid}] stage=validate src=local result=failed kind={}",
                            issue.stage.code()
                        ));
                        mk(ProbeOutcome::Failed(issue))
                    }
                }
            }
        }
    } else {
        let mut candidates: Vec<(&str, bool)> = vec![(original_location.as_str(), false)];
        if let Some(fallback) = builtin_fallback_url(src) {
            candidates.push((fallback, true));
        }
        let mut failures: Vec<String> = Vec::new();
        let mut worst_stage = RefreshStage::FetchFailed;
        for (url, is_fallback) in candidates {
            let label = if is_fallback { "fallback" } else { "original" };
            let cn = if is_fallback { "备用源" } else { "原源" };
            log(&format!(
                "rule-refresh [{sid}] stage=fetch src={label} url={}",
                redact_url_for_log(url)
            ));
            let resp = match fetcher.fetch(url) {
                Ok(resp) => resp,
                Err(e) => {
                    log(&format!("rule-refresh [{sid}] stage=fetch src={label} result=failed"));
                    failures.push(format!("{cn}下载失败：{e}"));
                    continue;
                }
            };
            match validate_rule_response(&resp) {
                Err(issue) => {
                    log(&format!(
                        "rule-refresh [{sid}] stage=validate src={label} result=failed kind={}",
                        issue.stage.code()
                    ));
                    failures.push(format!("{cn}：{}", issue.message));
                    if issue.stage.rank() > worst_stage.rank() {
                        worst_stage = issue.stage;
                    }
                    continue;
                }
                Ok((blocked, ignored)) => {
                    log(&format!(
                        "rule-refresh [{sid}] stage=validate src={label} result=ok rules={blocked} ignored={ignored} bytes={}",
                        resp.body.len()
                    ));
                    let cache_path = cache_path_for_source(filters_dir, &src.id);
                    log(&format!(
                        "rule-refresh [{sid}] stage=cache_apply src={label} result=start bytes={}",
                        resp.body.len()
                    ));
                    // 在配置锁外独占创建临时文件并 write+sync+回读（大文件写入不进临界区）。
                    match prepare_rule_temp(&cache_path, &resp.body) {
                        Ok(prepared) => {
                            log(&format!(
                                "rule-refresh [{sid}] stage=cache_prepare src={label} result=ok bytes={}",
                                resp.body.len()
                            ));
                            return mk(ProbeOutcome::Prepared(PreparedRuleSwap {
                                tmp_path: prepared.tmp_path,
                                cache_path: prepared.cache_path,
                                via_fallback: is_fallback,
                                blocked_count: blocked,
                                ignored_count: ignored,
                            }));
                        }
                        Err(e) => {
                            log(&format!("rule-refresh [{sid}] stage=cache_apply src={label} result=failed"));
                            // 临时文件准备失败与下载失败分开：内容已通过校验但落盘失败，不再试备用源。
                            return mk(ProbeOutcome::Failed(SourceIssue {
                                stage: RefreshStage::CacheFailed,
                                message: format!("{cn}：{e}"),
                            }));
                        }
                    }
                }
            }
        }
        mk(ProbeOutcome::Failed(SourceIssue {
            stage: worst_stage,
            message: failures.join("；"),
        }))
    }
}

struct FinalizeOutcome {
    attempt: SourceAttempt,
    /// 元数据/配置落盘失败信息（若有），用于摘要明示“未持久化”。
    metadata_persist_error: Option<String>,
}

/// 来源是否仍是「启用 + id + 原地址」三要素都一致的当前有效来源。
fn has_live_enabled_source(stored: &HostsGuardConfig, id: &str, loc: &str) -> bool {
    stored
        .sources
        .iter()
        .any(|s| s.enabled && s.id == id && s.location.trim() == loc)
}

/// 在**同一个配置短临界区**内完成单源最终入账：
/// - `Prepared`：读库最新 → 复核来源仍存在、enabled==true、id 与原地址一致 → 仅这时才在锁内执行
///   一次 O(1) 的同目录 rename 替换（不做写入/sync/回读/解析/下载）→ 只更新这些匹配且启用来源的元数据 →
///   小配置原子写盘 → 更新内存缓存。
/// - `LocalSuccess`：复核启用+身份一致后只更新元数据并落盘。
/// - `Failed`：仅当来源仍启用且身份一致时写入阶段/原因（保留成功计数/时间）；已失效来源不回写任何元数据。
/// 过期/失效的 Prepared 只清理由本次独占创建的临时文件；旧缓存字节、统计、新意图保持不动。
fn finalize_source_probe(
    cell: &Mutex<Option<HostsGuardConfig>>,
    config_path: &Path,
    probe: SourceProbe,
    log: &dyn Fn(&str),
) -> FinalizeOutcome {
    let SourceProbe { id, original_location, outcome } = probe;
    let sid = log_safe_id(&id);
    let mk = |result: Result<SourceSuccess, SourceIssue>| SourceAttempt {
        id: id.clone(),
        original_location: original_location.clone(),
        result,
    };
    let stale_issue = || SourceIssue {
        stage: RefreshStage::FetchFailed,
        message: "来源在刷新期间已被停用、改址或删除，本轮结果已丢弃（未替换缓存、未写元数据）"
            .to_string(),
    };
    // 配置短临界区开始：锁内只做内存判定、一次同目录 rename（O(1)）、元数据字段更新与一份小配置原子写盘；
    // 不做下载/解析/大文件写入/sync/回读，不回调 DNS/网络/任何其它锁。
    let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
    let mut stored = load_from_state(&mut guard, Some(config_path));
    let live = has_live_enabled_source(&stored, &id, &original_location);
    match outcome {
        ProbeOutcome::Prepared(prepared) => {
            let label = if prepared.via_fallback { "fallback" } else { "original" };
            let cn = if prepared.via_fallback { "备用源" } else { "原源" };
            if !live {
                drop(guard);
                // 过期结果：只清理本次独占创建的临时文件；旧缓存/统计/新意图保持。
                let _ = std::fs::remove_file(&prepared.tmp_path);
                log(&format!(
                    "rule-refresh [{sid}] stage=final_check src={label} result=stale_discarded"
                ));
                return FinalizeOutcome {
                    attempt: mk(Err(stale_issue())),
                    metadata_persist_error: None,
                };
            }
            // 最终复核通过（此刻仍启用且 id+原地址一致）：在锁内做唯一一次真正的原子替换。
            match std::fs::rename(&prepared.tmp_path, &prepared.cache_path) {
                Ok(()) => {
                    let success = SourceSuccess {
                        domain_count: prepared.blocked_count,
                        ignored_count: prepared.ignored_count,
                        via_fallback: prepared.via_fallback,
                        updated_at_unix: unix_secs(),
                    };
                    let attempt = mk(Ok(success));
                    for src in stored.sources.iter_mut().filter(|s| s.id == id) {
                        apply_attempt_to_source(src, &attempt);
                    }
                    match save_config_to_path(config_path, &stored) {
                        Ok(()) => {
                            *guard = Some(stored);
                            drop(guard);
                            log(&format!(
                                "rule-refresh [{sid}] stage=done src={label} result=ok rules={}",
                                prepared.blocked_count
                            ));
                            FinalizeOutcome {
                                attempt,
                                metadata_persist_error: None,
                            }
                        }
                        Err(e) => {
                            // 缓存已换入新内容，但本次元数据/配置未能持久化：不更新内存缓存（不假称元数据入账），
                            // 也不把已换入的新缓存误报成“缓存应用失败（旧规则保持）”；摘要与日志明确标出元数据保存失败。
                            drop(guard);
                            log(&format!(
                                "rule-refresh [{sid}] stage=metadata_persist src={label} result=failed"
                            ));
                            FinalizeOutcome {
                                attempt,
                                metadata_persist_error: Some(e),
                            }
                        }
                    }
                }
                Err(e) => {
                    // 替换失败：旧缓存保持原样；来源此刻仍启用且身份一致 → 记录 cache_failed 阶段（不清成功元数据）。
                    let issue = SourceIssue {
                        stage: RefreshStage::CacheFailed,
                        message: format!("{cn}：替换规则缓存失败（旧缓存保持原样）：{e}"),
                    };
                    let attempt = mk(Err(issue));
                    for src in stored.sources.iter_mut().filter(|s| s.id == id) {
                        apply_attempt_to_source(src, &attempt);
                    }
                    let persist_err = match save_config_to_path(config_path, &stored) {
                        Ok(()) => {
                            *guard = Some(stored);
                            None
                        }
                        Err(pe) => Some(pe),
                    };
                    drop(guard);
                    let _ = std::fs::remove_file(&prepared.tmp_path); // 只清本次独占创建的临时文件
                    log(&format!("rule-refresh [{sid}] stage=cache_apply src={label} result=failed"));
                    FinalizeOutcome {
                        attempt,
                        metadata_persist_error: persist_err,
                    }
                }
            }
        }
        ProbeOutcome::LocalSuccess { domain_count, ignored_count } => {
            if !live {
                drop(guard);
                return FinalizeOutcome {
                    attempt: mk(Err(stale_issue())),
                    metadata_persist_error: None,
                };
            }
            let success = SourceSuccess {
                domain_count,
                ignored_count,
                via_fallback: false,
                updated_at_unix: unix_secs(),
            };
            let attempt = mk(Ok(success));
            for src in stored.sources.iter_mut().filter(|s| s.id == id) {
                apply_attempt_to_source(src, &attempt);
            }
            match save_config_to_path(config_path, &stored) {
                Ok(()) => {
                    *guard = Some(stored);
                    drop(guard);
                    FinalizeOutcome {
                        attempt,
                        metadata_persist_error: None,
                    }
                }
                Err(e) => {
                    // 本地/内置计数成功，但元数据未持久化：不假称入账，摘要明示“元数据保存失败”；
                    // 不归入“缓存应用失败（旧规则保持）”（此路径未触碰缓存）。
                    drop(guard);
                    log(&format!(
                        "rule-refresh [{sid}] stage=metadata_persist src=local result=failed"
                    ));
                    FinalizeOutcome {
                        attempt,
                        metadata_persist_error: Some(e),
                    }
                }
            }
        }
        ProbeOutcome::Failed(issue) => {
            let mut persist_err = None;
            if live {
                let attempt = mk(Err(issue.clone()));
                for src in stored.sources.iter_mut().filter(|s| s.id == id) {
                    apply_attempt_to_source(src, &attempt);
                }
                match save_config_to_path(config_path, &stored) {
                    Ok(()) => {
                        *guard = Some(stored);
                    }
                    Err(e) => persist_err = Some(e),
                }
            }
            drop(guard);
            FinalizeOutcome {
                attempt: mk(Err(issue)),
                metadata_persist_error: persist_err,
            }
        }
    }
}

/// 单源兼容入口（legacy `refresh_source` / `add_custom_source` / 离线夹具）：探测 →（若待换）直接替换
/// → 返回结果；不读写 ad_guard.json。生产批量刷新走 `refresh_enabled_sources_with_hook` 的短临界区最终复核路径。
fn run_source_attempt(
    src: &AdRuleSource,
    filters_dir: &Path,
    fetcher: &dyn RuleFetcher,
    log: &dyn Fn(&str),
) -> SourceAttempt {
    let probe = probe_source(src, filters_dir, fetcher, log);
    let SourceProbe { id, original_location, outcome } = probe;
    let sid = log_safe_id(&id);
    let mk = |result: Result<SourceSuccess, SourceIssue>| SourceAttempt {
        id: id.clone(),
        original_location: original_location.clone(),
        result,
    };
    match outcome {
        ProbeOutcome::Prepared(prepared) => {
            let label = if prepared.via_fallback { "fallback" } else { "original" };
            let cn = if prepared.via_fallback { "备用源" } else { "原源" };
            match std::fs::rename(&prepared.tmp_path, &prepared.cache_path) {
                Ok(()) => {
                    log(&format!(
                        "rule-refresh [{sid}] stage=done src={label} result=ok rules={}",
                        prepared.blocked_count
                    ));
                    mk(Ok(SourceSuccess {
                        domain_count: prepared.blocked_count,
                        ignored_count: prepared.ignored_count,
                        via_fallback: prepared.via_fallback,
                        updated_at_unix: unix_secs(),
                    }))
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&prepared.tmp_path);
                    log(&format!("rule-refresh [{sid}] stage=cache_apply src={label} result=failed"));
                    mk(Err(SourceIssue {
                        stage: RefreshStage::CacheFailed,
                        message: format!("{cn}：替换规则缓存失败（旧缓存保持原样）：{e}"),
                    }))
                }
            }
        }
        ProbeOutcome::LocalSuccess { domain_count, ignored_count } => mk(Ok(SourceSuccess {
            domain_count,
            ignored_count,
            via_fallback: false,
            updated_at_unix: unix_secs(),
        })),
        ProbeOutcome::Failed(issue) => mk(Err(issue)),
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_format_ad_rule_parser_handles_adguard_hosts_dnsmasq_clash_and_exceptions() {
        let sample = r#"
! AdGuard comment
# Hosts comment
[Adblock Plus 2.0]
||doubleclick.net^
||ads.example.com^$important
@@||safe.doubleclick.net^
||bad.com/path/ad.js^
||ignore.com^$third-party
example.com##.ad-banner
0.0.0.0 pop1.example.org pop2.example.org # inline comment
127.0.0.1 tracker.example.net
:: ipv6ad.example.net
address=/dnsmasq-ad.example.com/
DOMAIN-SUFFIX,clash-ad.example.com
plain-ad.example.cn
127.0.0.1 localhost
"#;
        let parsed = parse_ad_rules(sample);
        assert!(parsed.blocked.contains("doubleclick.net"));
        assert!(parsed.blocked.contains("ads.example.com"));
        assert!(parsed.blocked.contains("pop1.example.org"));
        assert!(parsed.blocked.contains("pop2.example.org"));
        assert!(parsed.blocked.contains("tracker.example.net"));
        assert!(parsed.blocked.contains("ipv6ad.example.net"));
        assert!(parsed.blocked.contains("dnsmasq-ad.example.com"));
        assert!(parsed.blocked.contains("clash-ad.example.com"));
        assert!(parsed.blocked.contains("plain-ad.example.cn"));
        assert!(parsed.allowed.contains("safe.doubleclick.net"));
        assert!(!parsed.blocked.contains("bad.com"));
        assert!(!parsed.blocked.contains("ignore.com"));
        assert!(!parsed.blocked.contains("localhost"));
    }

    #[test]
    fn classic_abp_resource_and_path_modifiers_are_safely_skipped_for_hosts() {
        let abp_sample = r#"
[Adblock Plus 2.0]
! Classic EasyList / 乘风 style mixed rules
||pure-ad.example.com^
||important-ad.example.com^$important
||all-ad.example.com^$all
@@||safe-allow.example.com^
@@||safe-doc.example.com^$document
! 以下全部为资源/条件/路径/元素规则，绝不能升级成 hosts 整域封锁：
||normal-site.example.com^$script
||normal-img.example.com^$image
||normal-pop.example.com^$popup
||normal-xhr.example.com^$xmlhttprequest
||normal-sub.example.com^$subdocument
||normal-3p.example.com^$third-party
||normal-dom.example.com^$domain=foo.com
||normal-path.example.com/ads/banner.js
@@||keep-blocked.example.com^$image
normal-site.example.com##.ad-box
/ads/popup_*.gif
"#;
        let p = parse_ad_rules(abp_sample);
        assert!(p.blocked.contains("pure-ad.example.com"));
        assert!(p.blocked.contains("important-ad.example.com"));
        assert!(p.blocked.contains("all-ad.example.com"));
        assert_eq!(p.blocked.len(), 3, "只有纯整域规则可以进入 hosts 集合");
        assert!(p.allowed.contains("safe-allow.example.com"));
        assert!(p.allowed.contains("safe-doc.example.com"));
        assert!(!p.allowed.contains("keep-blocked.example.com"), "局部资源例外不可整域放行");
        assert!(p.ignored_lines >= 10, "不可用于 hosts 的规则应计入 ignored_lines");
    }

    #[test]
    fn compiler_respects_hard_safety_and_allowlist_exceptions() {
        let dir = std::env::temp_dir().join(format!(
            "memtide_hosts_compile_{}_{}",
            std::process::id(),
            unix_ms()
        ));
        let filters = dir.join("filters");
        std::fs::create_dir_all(&filters).unwrap();

        let local_list = dir.join("third_party.txt");
        std::fs::write(
            &local_list,
            "0.0.0.0 github.com\n0.0.0.0 sub.allow.example.com\n||real-ad.example.com^\n",
        )
        .unwrap();

        let cfg = HostsGuardConfig {
            version: 1,
            enabled: true,
            sources: vec![AdRuleSource {
                id: "local_1".into(),
                name: "local".into(),
                location: local_list.display().to_string(),
                enabled: true,
                builtin: false,
                ..AdRuleSource::default()
            }],
            user_rules: vec!["@@||allow.example.com^".into()],
            ..HostsGuardConfig::default()
        };

        let plan = compile_enabled_domains(&cfg, &filters, None);
        assert_eq!(plan.domains, vec!["real-ad.example.com".to_string()]);
        assert_eq!(plan.excluded_by_allow_or_safety, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn managed_hosts_block_preserves_user_lines_and_restores_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "memtide_hosts_rw_{}_{}",
            std::process::id(),
            unix_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let fake_hosts = dir.join("hosts");
        let bak_dir = dir.join("bak");

        let original = "# User custom hosts\r\n127.0.0.1 dev.local\r\n192.168.1.9 nas.home\r\n";
        std::fs::write(&fake_hosts, original).unwrap();

        let domains = vec!["ads.a.com".to_string(), "pop.b.com".to_string()];
        let applied = apply_hosts_to_path(&fake_hosts, Some(&bak_dir), &domains).unwrap();
        assert_eq!(applied, 2);
        assert!(bak_dir.join("hosts.pre-memtide.bak").is_file());

        let after_apply = std::fs::read_to_string(&fake_hosts).unwrap();
        assert!(after_apply.contains("127.0.0.1 dev.local"));
        assert!(after_apply.contains("192.168.1.9 nas.home"));
        assert!(after_apply.contains("0.0.0.0 ads.a.com"));
        assert!(after_apply.contains("0.0.0.0 pop.b.com"));
        assert_eq!(count_managed_domains_in_text(&after_apply), 2);

        // 二次覆盖不会产生重复分段
        let applied2 = apply_hosts_to_path(&fake_hosts, Some(&bak_dir), &["only.c.com".into()]).unwrap();
        assert_eq!(applied2, 1);
        let after_second = std::fs::read_to_string(&fake_hosts).unwrap();
        assert_eq!(after_second.matches(BLOCK_BEGIN).count(), 1);
        assert_eq!(count_managed_domains_in_text(&after_second), 1);

        // 一键还原：完全清空托管段，用户行一字不差
        let removed = restore_hosts_at_path(&fake_hosts).unwrap();
        assert_eq!(removed, 1);
        let after_restore = std::fs::read_to_string(&fake_hosts).unwrap();
        assert!(!after_restore.contains(BLOCK_BEGIN));
        assert!(after_restore.contains("127.0.0.1 dev.local"));
        assert!(after_restore.contains("192.168.1.9 nas.home"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hosts_mode_enforces_10k_cap_to_protect_windows_dnscache() {
        let dir = std::env::temp_dir().join(format!(
            "memtide_hosts_cap_{}_{}",
            std::process::id(),
            unix_ms()
        ));
        let filters = dir.join("filters");
        std::fs::create_dir_all(&filters).unwrap();
        let big = dir.join("big_list.txt");
        let mut content = String::with_capacity(12_500 * 24);
        for i in 0..12_500 {
            content.push_str(&format!("||ad{i}.example.test^\n"));
        }
        std::fs::write(&big, content).unwrap();

        let cfg = HostsGuardConfig {
            sources: vec![AdRuleSource {
                id: "big".into(),
                name: "big".into(),
                location: big.display().to_string(),
                enabled: true,
                ..AdRuleSource::default()
            }],
            ..HostsGuardConfig::default()
        };
        let plan = compile_enabled_domains(&cfg, &filters, None);
        assert_eq!(MAX_HOSTS_DOMAINS, 10_000);
        assert_eq!(plan.domains.len(), 10_000);
        assert_eq!(plan.total_before_cap, 12_500);
        assert!(plan.truncated);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn builtin_starter_list_parses_cleanly() {
        let p = parse_ad_rules(BUILTIN_AD_DOMAINS);
        assert!(p.blocked.len() >= 100, "内置广告库应覆盖 100+ 常见广告域名，实际 {}", p.blocked.len());
    }

    #[test]
    fn winhttp_downloader_fetches_loopback_rule_list_and_rejects_http_error() {
        use std::io::Read;
        use std::net::{Ipv4Addr, TcpListener};
        use std::thread;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.contains("GET /ok.txt") {
                    let body = "! test list\n||ad1.example.com^\n0.0.0.0 ad2.example.org\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = sock.write_all(resp.as_bytes());
                let _ = sock.flush();
            }
        });

        let ok_text = download_rule_text_winhttp(&format!("http://127.0.0.1:{port}/ok.txt"))
            .expect("WinHTTP 应成功拉取回环规则文本");
        let parsed = parse_ad_rules(&ok_text);
        assert!(parsed.blocked.contains("ad1.example.com"));
        assert!(parsed.blocked.contains("ad2.example.org"));

        let err = download_rule_text_winhttp(&format!("http://127.0.0.1:{port}/missing.txt"))
            .expect_err("HTTP 404 必须报错");
        assert!(err.contains("404"), "unexpected err: {err}");

        handle.join().unwrap();
    }

    // ── 规则下载容错 / 缓存保护 / 配置持久化合并（离线夹具：假上游 + 隔离临时目录 + 独立配置库单元） ──

    use crate::guard::dns::DnsStats;
    use std::collections::HashMap;
    use std::io;
    use std::sync::Mutex as StdMutex;

    type FetchHook<'a> = Box<dyn Fn(&str) + Send + Sync + 'a>;

    /// 假上游：按 URL 返回预置响应/错误并记录请求（断言备用只在允许时被请求）；绝不联网。
    struct FakeFetcher<'a> {
        routes: HashMap<String, Result<RuleHttpResponse, String>>,
        calls: StdMutex<Vec<String>>,
        on_fetch: Option<FetchHook<'a>>,
    }

    impl<'a> FakeFetcher<'a> {
        fn new() -> Self {
            Self {
                routes: HashMap::new(),
                calls: StdMutex::new(Vec::new()),
                on_fetch: None,
            }
        }
        fn ok(mut self, url: &str, body: &str) -> Self {
            self.routes.insert(url.to_string(), Ok(ok_resp(body)));
            self
        }
        fn resp(mut self, url: &str, resp: RuleHttpResponse) -> Self {
            self.routes.insert(url.to_string(), Ok(resp));
            self
        }
        fn err(mut self, url: &str, e: &str) -> Self {
            self.routes.insert(url.to_string(), Err(e.to_string()));
            self
        }
        fn hook(mut self, f: impl Fn(&str) + Send + Sync + 'a) -> Self {
            self.on_fetch = Some(Box::new(f));
            self
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl<'a> RuleFetcher for FakeFetcher<'a> {
        fn fetch(&self, url: &str) -> Result<RuleHttpResponse, String> {
            self.calls.lock().unwrap().push(url.to_string());
            if let Some(h) = &self.on_fetch {
                h(url);
            }
            match self.routes.get(url) {
                Some(Ok(r)) => Ok(r.clone()),
                Some(Err(e)) => Err(e.clone()),
                None => Err("模拟连接超时（假上游未提供该地址）".to_string()),
            }
        }
    }

    fn ok_resp(body: &str) -> RuleHttpResponse {
        RuleHttpResponse {
            status: 200,
            content_length: Some(body.len() as u64),
            content_type: Some("text/plain; charset=utf-8".to_string()),
            content_range: None,
            body: body.as_bytes().to_vec(),
        }
    }

    fn temp_rule_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "memtide_rule_{tag}_{}_{}",
            std::process::id(),
            unix_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn preset_source(id: &str, location: &str, builtin: bool) -> AdRuleSource {
        AdRuleSource {
            id: id.to_string(),
            name: id.to_string(),
            location: location.to_string(),
            enabled: true,
            builtin,
            ..AdRuleSource::default()
        }
    }

    fn snapshot_from_cell(
        cell: &Mutex<Option<HostsGuardConfig>>,
        path: &Path,
    ) -> HostsGuardConfig {
        let mut g = cell.lock().unwrap_or_else(|e| e.into_inner());
        load_from_state(&mut g, Some(path))
    }

    fn read_disk_config(path: &Path) -> HostsGuardConfig {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn rule_response_validation_rejects_bad_payloads_and_accepts_valid_lists() {
        let valid = "! comment\n||ad1.example.com^\n||ad2.example.org^\n0.0.0.0 ad3.example.net\n";
        assert_eq!(validate_rule_response(&ok_resp(valid)).unwrap(), (3, 0));

        // 204 无内容 → 下载阶段拒绝
        let r = RuleHttpResponse {
            status: 204,
            ..RuleHttpResponse::default()
        };
        let e = validate_rule_response(&r).unwrap_err();
        assert_eq!(e.stage, RefreshStage::FetchFailed);
        assert!(e.message.contains("204"), "{}", e.message);

        // 404 等异常状态
        let r = RuleHttpResponse {
            status: 404,
            body: valid.as_bytes().to_vec(),
            ..RuleHttpResponse::default()
        };
        assert!(validate_rule_response(&r).unwrap_err().message.contains("404"));

        // 未证明完整的 206：缺 Content-Range
        let mut r = ok_resp(valid);
        r.status = 206;
        let e = validate_rule_response(&r).unwrap_err();
        assert_eq!(e.stage, RefreshStage::FetchFailed);
        assert!(e.message.contains("206"), "{}", e.message);
        // 未证明完整的 206：只覆盖前 10 字节
        let total = valid.len();
        let mut r = ok_resp(valid);
        r.status = 206;
        r.content_range = Some(format!("bytes 0-9/{total}"));
        assert!(validate_rule_response(&r).is_err(), "部分范围 206 必须拒收");
        // 未证明完整的 206：总长未知或起止不覆盖全量
        let mut r = ok_resp(valid);
        r.status = 206;
        r.content_range = Some("bytes 0-5/*".to_string());
        assert!(validate_rule_response(&r).is_err());
        let mut r = ok_resp(valid);
        r.status = 206;
        r.content_range = Some(format!("bytes 1-{}/{total}", total - 1));
        assert!(validate_rule_response(&r).is_err());
        // 证明完整的 206（bytes 0-(N-1)/N 且实收 N 字节）可接受
        let mut r = ok_resp(valid);
        r.status = 206;
        r.content_range = Some(format!("bytes 0-{}/{total}", total - 1));
        assert_eq!(validate_rule_response(&r).unwrap(), (3, 0));

        // 空白
        let e = validate_rule_response(&ok_resp(" \r\n\t ")).unwrap_err();
        assert_eq!(e.stage, RefreshStage::ValidationFailed);
        assert!(e.message.contains("空白"), "{}", e.message);

        // 仅注释（含 Adblock Plus 头、注释行）无任何有效规则
        let only_comments = "[Adblock Plus 2.0]\n! comment\n# hosts comment\n// comment\n";
        let e = validate_rule_response(&ok_resp(only_comments)).unwrap_err();
        assert_eq!(e.stage, RefreshStage::ValidationFailed);
        assert!(e.message.contains("未解析到任何有效拦截规则"), "{}", e.message);

        // HTML 错误页（Content-Type 命中）
        let html = "<!DOCTYPE html><html><body>502 Bad Gateway</body></html>";
        let mut r = ok_resp(html);
        r.content_type = Some("text/html; charset=utf-8".to_string());
        let e = validate_rule_response(&r).unwrap_err();
        assert_eq!(e.stage, RefreshStage::ValidationFailed);
        assert!(e.message.contains("错误页"), "{}", e.message);
        // 错误页伪装 text/plain 也按内容嗅探拒绝
        let mut r = ok_resp(html);
        r.content_type = Some("text/plain".to_string());
        let e = validate_rule_response(&r).unwrap_err();
        assert_eq!(e.stage, RefreshStage::ValidationFailed);
        assert!(e.message.contains("错误页"), "{}", e.message);
        // JSON 错误页
        let mut r = ok_resp("{\"error\":\"rate limited\"}");
        r.content_type = Some("application/json".to_string());
        assert!(validate_rule_response(&r).is_err());

        // 截断：Content-Length 声明长度大于实收
        let mut r = ok_resp(valid);
        r.content_length = Some(total as u64 + 10);
        let e = validate_rule_response(&r).unwrap_err();
        assert_eq!(e.stage, RefreshStage::ValidationFailed);
        assert!(e.message.contains("截断") || e.message.contains("不完整"), "{}", e.message);

        // 过大：超过 16 MiB 安全上限
        let huge = vec![b'a'; MAX_DOWNLOAD_BYTES + 1];
        let r = RuleHttpResponse {
            status: 200,
            content_length: None,
            content_type: None,
            content_range: None,
            body: huge,
        };
        let e = validate_rule_response(&r).unwrap_err();
        assert!(e.message.contains("16 MiB"), "{}", e.message);
    }

    #[test]
    fn fallback_is_restricted_to_named_builtin_presets_with_original_location() {
        assert_eq!(
            ADGUARD_DNS_PRESET_FALLBACK,
            "https://cdn.jsdelivr.net/gh/AdguardTeam/AdGuardSDNSFilter@gh-pages/Filters/filter.txt"
        );
        assert_eq!(
            STEVENBLACK_PRESET_FALLBACK,
            "https://cdn.jsdelivr.net/gh/StevenBlack/hosts@master/hosts"
        );
        assert_eq!(
            builtin_fallback_url(&preset_source("preset_adguard_dns", ADGUARD_DNS_PRESET_LOCATION, true)),
            Some(ADGUARD_DNS_PRESET_FALLBACK)
        );
        assert_eq!(
            builtin_fallback_url(&preset_source("preset_stevenblack", STEVENBLACK_PRESET_LOCATION, true)),
            Some(STEVENBLACK_PRESET_FALLBACK)
        );
        // 同一 URL 但自定义 ID / builtin=false：不给备用
        assert_eq!(
            builtin_fallback_url(&preset_source("custom_1", ADGUARD_DNS_PRESET_LOCATION, false)),
            None
        );
        assert_eq!(
            builtin_fallback_url(&preset_source("custom_1", ADGUARD_DNS_PRESET_LOCATION, true)),
            None
        );
        // 指定内置 ID 但原地址不匹配（改址 / 带查询串 / 已是镜像地址）：不给备用
        assert_eq!(
            builtin_fallback_url(&preset_source("preset_adguard_dns", "https://example.com/other.txt", true)),
            None
        );
        assert_eq!(
            builtin_fallback_url(&preset_source(
                "preset_adguard_dns",
                &format!("{ADGUARD_DNS_PRESET_LOCATION}?x=1"),
                true
            )),
            None
        );
        assert_eq!(
            builtin_fallback_url(&preset_source("preset_adguard_dns", ADGUARD_DNS_PRESET_FALLBACK, true)),
            None
        );
        assert_eq!(
            builtin_fallback_url(&preset_source("preset_stevenblack", STEVENBLACK_PRESET_LOCATION, false)),
            None
        );
        // 其它内置预设（无同项目备用约定）不给备用
        let hagezi = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt";
        assert_eq!(builtin_fallback_url(&preset_source("preset_hagezi_light", hagezi, true)), None);
        assert_eq!(builtin_fallback_url(&preset_source("preset_anti_ad", "https://anti-ad.net/domains.txt", true)), None);
    }

    #[test]
    fn fallback_recovery_keeps_other_sources_and_failures_preserve_cache_and_success_metadata() {
        let dir = temp_rule_dir("refresh_e2e");
        let config_path = dir.join("ad_guard.json");
        let filters = dir.join("ad_filters");
        std::fs::create_dir_all(&filters).unwrap();
        let local_list = dir.join("local_rules.txt");
        std::fs::write(&local_list, "||local-v1.example.com^\n").unwrap();
        let cell: Mutex<Option<HostsGuardConfig>> = Mutex::new(None);

        let hagezi_url =
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt";
        let mut cfg = HostsGuardConfig {
            enabled: true,
            sources: vec![
                preset_source("builtin_starter", "builtin://memtide-starter", true),
                preset_source("preset_adguard_dns", ADGUARD_DNS_PRESET_LOCATION, true),
                preset_source("preset_stevenblack", STEVENBLACK_PRESET_LOCATION, true),
                preset_source("preset_hagezi_light", hagezi_url, true),
                preset_source("local_1", local_list.to_str().unwrap(), false),
                AdRuleSource {
                    enabled: false,
                    ..preset_source("preset_anti_ad", "https://anti-ad.net/domains.txt", true)
                },
            ],
            ..HostsGuardConfig::default()
        };
        // 初始意图落盘（隔离临时路径 + 独立 cell，不触碰真实配置）
        store_save_intent(&cell, &config_path, &cfg).unwrap();

        // 第一轮：全部原源成功，建立旧缓存与成功元数据
        let ag_v1 = "! v1\n||adguard-old.example.com^\n";
        let sb_v1 = "0.0.0.0 steven-old.example.com\n";
        let hz_v1 = "||hagezi-old.example.com^\n";
        let f1 = FakeFetcher::new()
            .ok(ADGUARD_DNS_PRESET_LOCATION, ag_v1)
            .ok(STEVENBLACK_PRESET_LOCATION, sb_v1)
            .ok(hagezi_url, hz_v1);
        let logs: StdMutex<Vec<String>> = StdMutex::new(Vec::new());
        let log = |m: &str| logs.lock().unwrap().push(m.to_string());
        let (ok1, err1, msg1) =
            refresh_enabled_sources_in(&mut cfg, &cell, &config_path, &filters, &f1, &log);
        assert_eq!((ok1, err1), (5, 0), "msg={msg1}");
        assert_eq!(
            std::fs::read(filters.join("preset_adguard_dns.txt")).unwrap(),
            ag_v1.as_bytes()
        );
        assert_eq!(
            std::fs::read(filters.join("preset_stevenblack.txt")).unwrap(),
            sb_v1.as_bytes()
        );
        let after_v1 = snapshot_from_cell(&cell, &config_path);
        let meta = |c: &HostsGuardConfig, id: &str| {
            let s = c.sources.iter().find(|s| s.id == id).unwrap();
            (
                s.domain_count,
                s.ignored_count,
                s.updated_at_unix,
                s.last_refresh_stage.clone(),
                s.last_error.clone(),
            )
        };
        let ag_meta_v1 = meta(&after_v1, "preset_adguard_dns");
        let sb_meta_v1 = meta(&after_v1, "preset_stevenblack");
        assert_eq!(ag_meta_v1.0, 1);
        assert_eq!(ag_meta_v1.3, "ok");
        assert!(ag_meta_v1.4.is_none());
        assert!(ag_meta_v1.2 > 0);
        assert_eq!(meta(&after_v1, "local_1").0, 1, "本地源同样走内容校验并更新计数");
        assert_eq!(cfg.sources, after_v1.sources, "出参 cfg 必须被填充为配置库最新合并结果");

        // 第二轮：AdGuard 原源+备用都超时；StevenBlack 原源错误页 + 备用截断；hagezi 与本地源正常更新
        std::fs::write(
            &local_list,
            "||local-v2.example.com^\n||local-v2b.example.com^\n",
        )
        .unwrap();
        let sb_html = "<html><body>rate limited</body></html>";
        let f2 = FakeFetcher::new()
            .err(ADGUARD_DNS_PRESET_LOCATION, "模拟连接超时")
            .err(ADGUARD_DNS_PRESET_FALLBACK, "模拟备用连接超时")
            .resp(
                STEVENBLACK_PRESET_LOCATION,
                RuleHttpResponse {
                    status: 200,
                    content_length: Some(sb_html.len() as u64),
                    content_type: Some("text/html".to_string()),
                    content_range: None,
                    body: sb_html.as_bytes().to_vec(),
                },
            )
            .resp(
                STEVENBLACK_PRESET_FALLBACK,
                RuleHttpResponse {
                    status: 200,
                    content_length: Some(999_999),
                    content_type: Some("text/plain".to_string()),
                    content_range: None,
                    body: b"0.0.0.0 partial.example.com\n".to_vec(),
                },
            )
            .ok(
                hagezi_url,
                "||hagezi-new.example.com^\n||hagezi-new2.example.com^\n",
            );
        logs.lock().unwrap().clear();
        let (ok2, err2, msg2) =
            refresh_enabled_sources_in(&mut cfg, &cell, &config_path, &filters, &f2, &log);
        assert_eq!((ok2, err2), (3, 2), "ok2={ok2} err2={err2} msg={msg2}");
        assert!(msg2.contains("失败 2 个"), "msg={msg2}");
        // 旧缓存字节逐字节不变（绝不被错误页/截断/半成品污染）
        assert_eq!(
            std::fs::read(filters.join("preset_adguard_dns.txt")).unwrap(),
            ag_v1.as_bytes()
        );
        assert_eq!(
            std::fs::read(filters.join("preset_stevenblack.txt")).unwrap(),
            sb_v1.as_bytes()
        );
        // 可用来源不被坏源阻塞
        assert_eq!(
            std::fs::read(filters.join("preset_hagezi_light.txt")).unwrap(),
            b"||hagezi-new.example.com^\n||hagezi-new2.example.com^\n"
        );
        let after_v2 = snapshot_from_cell(&cell, &config_path);
        assert_eq!(meta(&after_v2, "preset_hagezi_light").0, 2);
        let local_meta_v2 = meta(&after_v2, "local_1");
        assert_eq!(local_meta_v2.0, 2);
        assert_eq!(local_meta_v2.3, "ok");
        // 失败源保留上次成功计数/时间，只更新阶段与原因
        let ag_meta_v2 = meta(&after_v2, "preset_adguard_dns");
        assert_eq!(
            (ag_meta_v2.0, ag_meta_v2.1, ag_meta_v2.2),
            (ag_meta_v1.0, ag_meta_v1.1, ag_meta_v1.2),
            "失败不得清掉成功元数据"
        );
        assert_eq!(ag_meta_v2.3, "fetch_failed");
        let ag_err = ag_meta_v2.4.clone().unwrap();
        assert!(
            ag_err.contains("原源下载失败") && ag_err.contains("备用源下载失败"),
            "{ag_err}"
        );
        let sb_meta_v2 = meta(&after_v2, "preset_stevenblack");
        assert_eq!(
            (sb_meta_v2.0, sb_meta_v2.1, sb_meta_v2.2),
            (sb_meta_v1.0, sb_meta_v1.1, sb_meta_v1.2),
            "失败不得清掉成功元数据"
        );
        assert_eq!(sb_meta_v2.3, "validation_failed");
        let sb_err = sb_meta_v2.4.clone().unwrap();
        assert!(
            sb_err.contains("错误页") || sb_err.contains("截断"),
            "{sb_err}"
        );
        // 缓存目录不残留临时文件；两轮都请求了原源与备用源（且按此顺序）
        let leftovers: Vec<String> = std::fs::read_dir(&filters)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "缓存目录不应残留临时文件: {leftovers:?}");
        let calls2 = f2.calls();
        let ag_pos = calls2
            .iter()
            .position(|u| u == ADGUARD_DNS_PRESET_LOCATION)
            .expect("应请求 AdGuard 原源");
        assert_eq!(calls2[ag_pos + 1], ADGUARD_DNS_PRESET_FALLBACK, "原源失败后按序尝试备用源");
        // 未启用源没有被请求，也没有元数据变化
        assert!(!calls2.iter().any(|u| u.contains("anti-ad")));
        assert_eq!(meta(&after_v2, "preset_anti_ad").2, 0);
        // 磁盘 JSON 与内存缓存一致（元数据已落盘）
        assert_eq!(read_disk_config(&config_path).sources, after_v2.sources);

        // 第三轮：本地源改成仅注释 → 校验失败保留旧成功元数据；其余远程源超时互不影响内置源
        std::fs::write(&local_list, "! comment only\n# nothing\n").unwrap();
        let f3 = FakeFetcher::new();
        let (ok3, err3, _msg3) =
            refresh_enabled_sources_in(&mut cfg, &cell, &config_path, &filters, &f3, &log);
        assert_eq!((ok3, err3), (1, 4));
        let after_v3 = snapshot_from_cell(&cell, &config_path);
        let local_meta_v3 = meta(&after_v3, "local_1");
        assert_eq!(
            (local_meta_v3.0, local_meta_v3.1, local_meta_v3.2),
            (local_meta_v2.0, local_meta_v2.1, local_meta_v2.2),
            "仅注释的本地文件不得清掉旧成功元数据"
        );
        assert_eq!(local_meta_v3.3, "validation_failed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_apply_failure_is_distinct_from_download_and_keeps_success_metadata() {
        let dir = temp_rule_dir("cache_fail");
        let config_path = dir.join("ad_guard.json");
        let filters = dir.join("ad_filters");
        let cell: Mutex<Option<HostsGuardConfig>> = Mutex::new(None);
        let mut cfg = HostsGuardConfig {
            enabled: true,
            sources: vec![preset_source(
                "preset_stevenblack",
                STEVENBLACK_PRESET_LOCATION,
                true,
            )],
            ..HostsGuardConfig::default()
        };
        store_save_intent(&cell, &config_path, &cfg).unwrap();
        let v1 = "0.0.0.0 cache-v1.example.com\n";
        let f1 = FakeFetcher::new().ok(STEVENBLACK_PRESET_LOCATION, v1);
        let noop = |_m: &str| {};
        let (ok, err, _) =
            refresh_enabled_sources_in(&mut cfg, &cell, &config_path, &filters, &f1, &noop);
        // ensure_builtin_sources 会补齐内置预设：启用者为 builtin_starter(离线) + preset_stevenblack
        assert_eq!((ok, err), (2, 0));
        let before = snapshot_from_cell(&cell, &config_path);
        let m1 = before
            .sources
            .iter()
            .find(|s| s.id == "preset_stevenblack")
            .unwrap()
            .clone();
        let cache_file = filters.join("preset_stevenblack.txt");
        assert_eq!(std::fs::read(&cache_file).unwrap(), v1.as_bytes());

        // 制造「替换失败」：把缓存目标换成同名非空目录（rename 在 Windows/Unix 都失败）。
        std::fs::remove_file(&cache_file).unwrap();
        std::fs::create_dir(&cache_file).unwrap();
        std::fs::write(cache_file.join("sentinel"), b"keep").unwrap();

        let v2 = "0.0.0.0 cache-v2.example.com\n";
        let f2 = FakeFetcher::new().ok(STEVENBLACK_PRESET_LOCATION, v2);
        let logs: StdMutex<Vec<String>> = StdMutex::new(Vec::new());
        let log = |m: &str| logs.lock().unwrap().push(m.to_string());
        let (ok2, err2, msg2) =
            refresh_enabled_sources_in(&mut cfg, &cell, &config_path, &filters, &f2, &log);
        // builtin_starter 仍成功，只有 preset_stevenblack 在缓存应用阶段失败
        assert_eq!((ok2, err2), (1, 1), "msg={msg2}");
        assert!(msg2.contains("缓存应用失败"), "msg={msg2}");
        assert!(msg2.contains("失败 1 个"), "msg={msg2}");
        let after = snapshot_from_cell(&cell, &config_path);
        let m2 = after
            .sources
            .iter()
            .find(|s| s.id == "preset_stevenblack")
            .unwrap()
            .clone();
        assert_eq!(m2.last_refresh_stage, "cache_failed", "缓存应用失败必须与下载/校验失败分开报告");
        let e = m2.last_error.clone().unwrap();
        assert!(!e.is_empty(), "缓存应用失败要写明原因");
        assert_eq!(
            (m2.domain_count, m2.ignored_count, m2.updated_at_unix),
            (m1.domain_count, m1.ignored_count, m1.updated_at_unix),
            "缓存应用失败必须保留成功元数据"
        );
        // 原源内容已通过校验，不再尝试备用源（同一落盘路径）；也不能打印 done
        assert_eq!(f2.calls(), vec![STEVENBLACK_PRESET_LOCATION.to_string()]);
        let names: Vec<String> = std::fs::read_dir(&filters)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(!names.iter().any(|n| n.ends_with(".tmp")), "names={names:?}");
        assert_eq!(std::fs::read(cache_file.join("sentinel")).unwrap(), b"keep");
        let captured = logs.lock().unwrap().clone();
        assert!(
            !captured.iter().any(|l| l.contains("stage=done src=")),
            "cache_failed 的来源不得打印 done: {captured:?}"
        );
        assert!(
            captured.iter().any(|l| l.contains("stage=cache_apply src=original result=failed")),
            "应记录缓存应用失败阶段: {captured:?}"
        );
        assert!(
            captured.iter().any(|l| l.contains("rule-refresh stage=done ok=1 fail=1")),
            "汇总行应如实写 成功1/失败1: {captured:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn injected_replace_failure_keeps_old_cache_bytes_and_cleans_tmp_file() {
        let dir = temp_rule_dir("replace_fail");
        let cache = dir.join("preset_x.txt");
        std::fs::write(&cache, b"old-cache-bytes").unwrap();
        let failed: &dyn Fn(&Path, &Path) -> io::Result<()> =
            &|_tmp: &Path, _dst: &Path| -> io::Result<()> {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "模拟替换被拒绝",
                ))
            };
        let e = commit_rule_cache_to(&cache, b"new-bytes", failed).unwrap_err();
        assert!(e.contains("替换规则缓存失败"), "{e}");
        assert_eq!(std::fs::read(&cache).unwrap(), b"old-cache-bytes");
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "tmp leftovers: {leftovers:?}");
        // 正常路径：原子替换成功
        commit_rule_cache(&cache, b"new-bytes").unwrap();
        assert_eq!(std::fs::read(&cache).unwrap(), b"new-bytes");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refresh_only_updates_metadata_for_sources_still_matching_id_and_location() {
        let dir = temp_rule_dir("meta_merge");
        let config_path = dir.join("ad_guard.json");
        let filters = dir.join("ad_filters");
        let cell: Mutex<Option<HostsGuardConfig>> = Mutex::new(None);
        let l1 = "https://rules.example.test/one.txt";
        let l2 = "https://rules.example.test/two.txt";
        let l3 = "https://rules.example.test/three.txt";
        let mut cfg = HostsGuardConfig {
            enabled: true,
            user_rules: vec!["||user-rule.example.com^".to_string()],
            sources: vec![
                preset_source("custom_1", l1, false),
                preset_source("custom_2", l2, false),
                preset_source("custom_3", l3, false),
            ],
            ..HostsGuardConfig::default()
        };
        store_save_intent(&cell, &config_path, &cfg).unwrap();
        // 旧成功元数据作为“库中现值”
        store_update_runtime(&cell, &config_path, |stored| {
            for s in stored.sources.iter_mut() {
                s.domain_count = 5;
                s.updated_at_unix = 111;
                s.last_refresh_stage = "ok".to_string();
            }
        })
        .unwrap();

        // 下载 l2 的时候并发保存意图：custom_2 改址、新增用户规则、禁用 custom_3。
        let l2_new = "https://rules.example.test/two-moved.txt";
        let cell_ref = &cell;
        let cpath_ref = &config_path;
        let f = FakeFetcher::new()
            .ok(l1, "||one-new.example.com^\n||one-new2.example.com^\n")
            .ok(l2, "||two-old-address.example.com^\n")
            .ok(l3, "||three.example.com^\n")
            .hook(move |url| {
                if url == l2 {
                    let mut latest = snapshot_from_cell(cell_ref, cpath_ref);
                    latest
                        .user_rules
                        .push("||added-during-refresh.example.com^".to_string());
                    if let Some(s) = latest.sources.iter_mut().find(|s| s.id == "custom_2") {
                        s.location = l2_new.to_string();
                        s.domain_count = 0;
                        s.updated_at_unix = 0;
                    }
                    if let Some(s) = latest.sources.iter_mut().find(|s| s.id == "custom_3") {
                        s.enabled = false;
                    }
                    store_save_intent(cell_ref, cpath_ref, &latest).unwrap();
                }
            });
        let logs: StdMutex<Vec<String>> = StdMutex::new(Vec::new());
        let log = |m: &str| logs.lock().unwrap().push(m.to_string());
        let (ok, err, msg) =
            refresh_enabled_sources_in(&mut cfg, &cell, &config_path, &filters, &f, &log);
        // custom_2 下载虽成功但换缓存前身份已不匹配 → 过期丢弃；custom_3 期间被禁用 → 不再属于有效来源，
        // 迟到结果同样丢弃（不换缓存、不写元数据）；另有自动补齐的 builtin_starter 离线成功。
        // ok = builtin_starter + custom_1 = 2；err = custom_2(改址) + custom_3(禁用) = 2。
        assert_eq!((ok, err), (2, 2), "ok={ok} err={err} msg={msg}");
        let after = snapshot_from_cell(&cell, &config_path);
        let get = |c: &HostsGuardConfig, id: &str| {
            c.sources.iter().find(|s| s.id == id).unwrap().clone()
        };
        let s1 = get(&after, "custom_1");
        assert_eq!((s1.domain_count, s1.last_refresh_stage.as_str()), (2, "ok"));
        let s2 = get(&after, "custom_2");
        assert_eq!(s2.location, l2_new, "刷新期间的改址意图必须保留");
        assert_eq!(
            (s2.domain_count, s2.updated_at_unix, s2.last_refresh_stage.as_str()),
            (0, 0, ""),
            "改址来源的过期成功结果不得写入元数据"
        );
        assert!(
            !filters.join("custom_2.txt").exists(),
            "身份已不匹配的过期下载不得写入该 id 的缓存"
        );
        let s3 = get(&after, "custom_3");
        assert!(!s3.enabled, "刷新期间保存的禁用意图不得被覆盖");
        assert_eq!(
            (s3.domain_count, s3.updated_at_unix, s3.last_refresh_stage.as_str()),
            (5, 111, "ok"),
            "刷新期间被禁用的来源不得回写迟到元数据（保留禁用时刻的库中值）"
        );
        assert!(
            !filters.join("custom_3.txt").exists(),
            "刷新期间被禁用的来源不得再替换/创建缓存"
        );
        assert!(
            after
                .user_rules
                .iter()
                .any(|r| r == "||added-during-refresh.example.com^"),
            "刷新期间保存的新意图规则不得被覆盖"
        );
        assert!(after.user_rules.iter().any(|r| r == "||user-rule.example.com^"));
        assert_eq!(read_disk_config(&config_path), after);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_config_merges_intent_and_never_rolls_back_runtime_metadata_or_stats() {
        let dir = temp_rule_dir("merge_fields");
        let config_path = dir.join("ad_guard.json");
        let cell: Mutex<Option<HostsGuardConfig>> = Mutex::new(None);
        let base = HostsGuardConfig {
            enabled: true,
            engine: DomainGuardEngine::LocalDns,
            sources: vec![preset_source(
                "preset_adguard_dns",
                ADGUARD_DNS_PRESET_LOCATION,
                true,
            )],
            user_rules: vec!["||intent-v1.example.com^".to_string()],
            ..HostsGuardConfig::default()
        };
        store_save_intent(&cell, &config_path, &base).unwrap();
        // 模拟其它写入者已落盘的最新运行态 + 规则刷新元数据 + DNS 统计
        let live_stats = DnsStats {
            day_key: 9,
            today_queries: 12,
            today_blocked: 3,
            lifetime_queries: 500,
            lifetime_blocked: 120,
        };
        store_update_runtime(&cell, &config_path, |stored| {
            stored.last_applied_domains = 1234;
            stored.last_applied_unix = 111;
            stored.last_apply_error = Some("上次应用失败的旧错误".to_string());
            stored.dns_stats = live_stats.clone();
            let s = stored
                .sources
                .iter_mut()
                .find(|s| s.id == "preset_adguard_dns")
                .unwrap();
            s.domain_count = 777;
            s.ignored_count = 9;
            s.updated_at_unix = 222;
            s.last_error = None;
            s.last_refresh_stage = "fallback_ok".to_string();
        })
        .unwrap();

        // UI 旧快照：意图改了 user_rules，但运行态/统计/来源元数据都是更旧的值
        let mut stale = base.clone();
        stale.sources[0].domain_count = 0;
        stale.sources[0].updated_at_unix = 0;
        stale.sources[0].last_refresh_stage = "ok".to_string();
        stale.user_rules.push("||intent-v2.example.com^".to_string());
        stale.last_applied_domains = 0;
        stale.last_apply_error = Some("更旧的历史错误".to_string());
        store_save_intent(&cell, &config_path, &stale).unwrap();

        let disk = read_disk_config(&config_path);
        assert_eq!(
            disk.user_rules,
            vec![
                "||intent-v1.example.com^".to_string(),
                "||intent-v2.example.com^".to_string()
            ],
            "意图必须采纳最新保存"
        );
        assert_eq!(
            (disk.last_applied_domains, disk.last_applied_unix),
            (1234, 111),
            "旧快照不得回退运行态"
        );
        assert_eq!(disk.last_apply_error.as_deref(), Some("上次应用失败的旧错误"));
        assert_eq!(disk.dns_stats, live_stats, "旧快照不得回退统计");
        let s = disk
            .sources
            .iter()
            .find(|s| s.id == "preset_adguard_dns")
            .unwrap();
        assert_eq!(
            (s.domain_count, s.ignored_count, s.updated_at_unix),
            (777, 9, 222),
            "匹配来源的成功元数据必须保留"
        );
        assert_eq!(s.last_refresh_stage, "fallback_ok");
        assert_eq!(snapshot_from_cell(&cell, &config_path), disk, "内存缓存与磁盘一致");

        // 统计写入只合并 dns_stats，不动意图/运行态/元数据
        let stats2 = DnsStats {
            lifetime_queries: 900,
            lifetime_blocked: 300,
            ..live_stats.clone()
        };
        store_persist_stats(&cell, &config_path, &stats2).unwrap();
        let disk2 = read_disk_config(&config_path);
        assert_eq!(disk2.dns_stats, stats2);
        assert_eq!(disk2.user_rules, disk.user_rules);
        assert_eq!(disk2.last_applied_domains, 1234);
        assert_eq!(disk2.sources, disk.sources);

        // 协调器合并提交：采纳其 runtime 字段；但统计不得回退，匹配来源的元数据不得被其旧 sources 回退
        let mut merged = disk2.clone();
        merged.last_applied_domains = 2000;
        merged.last_applied_unix = 333;
        merged.last_apply_error = None;
        merged.sources[0].domain_count = 0;
        merged.sources[0].last_refresh_stage = "ok".to_string();
        merged.user_rules = vec!["||intent-v3.example.com^".to_string()];
        merged.dns_stats = live_stats.clone(); // 协调器持有的是较旧统计
        store_commit_merged(&cell, &config_path, &merged).unwrap();
        let disk3 = read_disk_config(&config_path);
        assert_eq!((disk3.last_applied_domains, disk3.last_applied_unix), (2000, 333));
        assert_eq!(disk3.last_apply_error, None);
        assert_eq!(disk3.user_rules, vec!["||intent-v3.example.com^".to_string()]);
        assert_eq!(disk3.dns_stats, stats2, "提交不得回退并发统计");
        let s3 = disk3
            .sources
            .iter()
            .find(|s| s.id == "preset_adguard_dns")
            .unwrap();
        assert_eq!(
            (s3.domain_count, s3.ignored_count, s3.updated_at_unix),
            (777, 9, 222)
        );
        assert_eq!(s3.last_refresh_stage, "fallback_ok");

        // 新身份来源（不同 id / location）的元数据从零开始，不继承旧快照里的伪造/过期计数
        let mut with_new = disk3.clone();
        with_new.sources.push(AdRuleSource {
            id: "custom_new".to_string(),
            location: "https://new.example.test/list.txt".to_string(),
            enabled: true,
            domain_count: 9999,
            updated_at_unix: 888,
            last_refresh_stage: "ok".to_string(),
            ..AdRuleSource::default()
        });
        store_save_intent(&cell, &config_path, &with_new).unwrap();
        let disk4 = read_disk_config(&config_path);
        let ns = disk4.sources.iter().find(|s| s.id == "custom_new").unwrap();
        assert_eq!(
            (ns.domain_count, ns.updated_at_unix, ns.last_refresh_stage.as_str()),
            (0, 0, ""),
            "新身份不得带入旧快照里的过期计数"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_stats_intent_metadata_and_outcome_commits_lose_no_updates() {
        let dir = temp_rule_dir("concurrency");
        let config_path = dir.join("ad_guard.json");
        let cell: Mutex<Option<HostsGuardConfig>> = Mutex::new(None);
        let seed = HostsGuardConfig {
            enabled: true,
            sources: vec![preset_source(
                "preset_adguard_dns",
                ADGUARD_DNS_PRESET_LOCATION,
                true,
            )],
            ..HostsGuardConfig::default()
        };
        store_save_intent(&cell, &config_path, &seed).unwrap();
        let n = 40u64;
        // 协调器用 save_lock 把「读取最新意图→合并→提交」与 save_intent 串行化；这里等价模拟。
        let coord_mutex: StdMutex<()> = StdMutex::new(());
        std::thread::scope(|scope| {
            // 统计线程：只合并 dns_stats（DNS 监听/转发线程的高频路径）
            scope.spawn(|| {
                for i in 1..=n {
                    let stats = DnsStats {
                        day_key: 7,
                        today_queries: i,
                        today_blocked: i / 2,
                        lifetime_queries: i,
                        lifetime_blocked: i / 2,
                    };
                    store_persist_stats(&cell, &config_path, &stats).unwrap();
                }
            });
            // 意图线程：协调器 save_intent 路径（持 save_lock），每轮写入新的规则标记与开关
            scope.spawn(|| {
                for i in 1..=n {
                    let _guard = coord_mutex.lock().unwrap();
                    let mut latest = snapshot_from_cell(&cell, &config_path);
                    latest.user_rules = vec![format!("||intent-{i}.example.com^")];
                    latest.enabled = i % 2 == 0;
                    store_save_intent(&cell, &config_path, &latest).unwrap();
                }
            });
            // 规则刷新元数据线程：只改匹配来源的元数据
            scope.spawn(|| {
                for i in 1..=n {
                    store_update_runtime(&cell, &config_path, |stored| {
                        for s in stored
                            .sources
                            .iter_mut()
                            .filter(|s| s.id == "preset_adguard_dns")
                        {
                            s.domain_count = i as usize;
                            s.updated_at_unix = i as i64;
                            s.last_refresh_stage = "ok".to_string();
                        }
                    })
                    .unwrap();
                }
            });
            // 协调器提交线程：持 save_lock 读取最新意图 → 只改运行态 → commit
            scope.spawn(|| {
                for i in 1..=n {
                    let _guard = coord_mutex.lock().unwrap();
                    let mut merged = snapshot_from_cell(&cell, &config_path);
                    merged.last_applied_domains = (1000 + i) as usize;
                    merged.last_applied_unix = (100 + i) as i64;
                    merged.last_apply_error = None;
                    store_commit_merged(&cell, &config_path, &merged).unwrap();
                }
            });
        });
        let disk = read_disk_config(&config_path);
        assert_eq!(disk.dns_stats.lifetime_queries, n, "统计更新不得丢失");
        assert_eq!(disk.dns_stats.today_queries, n);
        assert_eq!(
            disk.user_rules,
            vec![format!("||intent-{n}.example.com^")],
            "最新意图不得丢失"
        );
        assert_eq!(disk.enabled, n % 2 == 0);
        let s = disk
            .sources
            .iter()
            .find(|s| s.id == "preset_adguard_dns")
            .unwrap();
        assert_eq!(
            (s.domain_count, s.updated_at_unix),
            (n as usize, n as i64),
            "规则元数据更新不得丢失"
        );
        assert_eq!(
            (disk.last_applied_domains, disk.last_applied_unix),
            ((1000 + n) as usize, (100 + n) as i64),
            "运行态结果不得丢失"
        );
        assert_eq!(disk.last_apply_error, None);
        assert_eq!(snapshot_from_cell(&cell, &config_path), disk, "内存缓存与磁盘一致");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stage_logs_redact_url_query_and_fragment_and_never_log_error_details() {
        assert_eq!(
            redact_url_for_log(
                "https://user:pass@rules.example.test:8443/path/list.txt?token=TOPSECRET&x=1#frag"
            ),
            "https://rules.example.test:8443/path/list.txt"
        );
        assert_eq!(
            redact_url_for_log("https://rules.example.test/x.txt?a=1"),
            "https://rules.example.test/x.txt"
        );
        let dir = temp_rule_dir("log_redact");
        let url = "https://rules.example.test/list.txt?api_key=TOPSECRET#frag";
        let body = "||ad.example.com^\n";
        let fetcher = FakeFetcher::new().ok(url, body);
        let src = preset_source("custom_log", url, false);
        let logs: StdMutex<Vec<String>> = StdMutex::new(Vec::new());
        let log = |m: &str| logs.lock().unwrap().push(m.to_string());
        let attempt = run_source_attempt(&src, &dir, &fetcher, &log);
        assert!(attempt.result.is_ok());
        let joined = logs.lock().unwrap().join("\n");
        assert!(
            joined.contains(
                "rule-refresh [custom_log] stage=fetch src=original url=https://rules.example.test/list.txt"
            ),
            "{joined}"
        );
        assert!(joined.contains("stage=validate src=original result=ok"), "{joined}");
        assert!(joined.contains("stage=cache_apply src=original result=start"), "{joined}");
        assert!(joined.contains("stage=done src=original result=ok"), "{joined}");
        assert!(!joined.contains("TOPSECRET"), "日志不得含查询串内容: {joined}");
        assert!(!joined.contains('?'), "日志不得含查询串: {joined}");
        assert!(!joined.contains("frag"), "日志不得含片段: {joined}");

        // 失败路径日志也不写原始错误详情/URL；来源 ID 的换行等控制字符被清洗
        let evil = preset_source("bad\nid\r\t?x=1", "https://rules.example.test/e.txt?k=SECRET2", false);
        let f2 = FakeFetcher::new().err(
            "https://rules.example.test/e.txt?k=SECRET2",
            "失败 https://rules.example.test/e.txt?k=SECRET2",
        );
        let logs2: StdMutex<Vec<String>> = StdMutex::new(Vec::new());
        let log2 = |m: &str| logs2.lock().unwrap().push(m.to_string());
        let bad = run_source_attempt(&evil, &dir, &f2, &log2);
        assert!(bad.result.is_err());
        let entries2 = logs2.lock().unwrap().clone();
        assert!(
            entries2.iter().all(|l| !l.contains('\n') && !l.contains('\r')),
            "每条日志必须单行: {entries2:?}"
        );
        let joined2 = entries2.join(" || ");
        assert!(!joined2.contains("SECRET2"), "日志不得含查询串内容: {joined2}");
        assert!(!joined2.contains('?'), "日志不得含查询串: {joined2}");
        assert!(joined2.contains("bad_id___x_1"), "{joined2}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancelled_request_aborts_before_any_system_or_config_action() {
        let mut cfg = HostsGuardConfig {
            enabled: true,
            engine: DomainGuardEngine::LocalDns,
            ..HostsGuardConfig::default()
        };
        let before = cfg.clone();
        let r = apply_current_config_cancellable(&mut cfg, &|| true);
        let e = r.expect_err("已过期的请求必须返回 Err 而不是成功");
        assert!(e.contains("取消"), "{e}");
        assert!(cfg.last_apply_error.unwrap_or_default().contains("取消"));
        assert_eq!(
            (cfg.last_applied_domains, cfg.last_applied_unix, cfg.enabled, cfg.engine),
            (before.last_applied_domains, before.last_applied_unix, before.enabled, before.engine),
            "取消不得改动意图或声称已应用"
        );
        // Hosts 引擎 + 停用同样在触碰 dns/hosts 之前取消
        let mut cfg2 = HostsGuardConfig {
            enabled: false,
            engine: DomainGuardEngine::Hosts,
            ..HostsGuardConfig::default()
        };
        let e2 = apply_current_config_cancellable(&mut cfg2, &|| true).expect_err("必须取消");
        assert!(e2.contains("取消"), "{e2}");
        assert_eq!(cfg2.last_applied_domains, 0);
        // 清空路径：取消时直接返回错误且不改 enabled
        let mut cfg3 = HostsGuardConfig {
            enabled: true,
            ..HostsGuardConfig::default()
        };
        let e3 = clear_and_restore_system_hosts_cancellable(&mut cfg3, &|| true).expect_err("必须取消");
        assert!(e3.contains("取消"), "{e3}");
        assert!(cfg3.enabled);
    }

    #[test]
    fn unproven_206_and_204_are_rejected_then_allowed_fallback_recovers() {
        let dir = temp_rule_dir("fallback_206");
        // 原源返回未证明完整的 206：即使实体里有规则也拒收 → 备用源 200 完整规则恢复成功
        let mut partial = ok_resp("0.0.0.0 partial206.example.com\n");
        partial.status = 206;
        let good = "0.0.0.0 good.example.com\n0.0.0.0 good2.example.com\n";
        let f = FakeFetcher::new()
            .resp(STEVENBLACK_PRESET_LOCATION, partial)
            .ok(STEVENBLACK_PRESET_FALLBACK, good);
        let src = preset_source("preset_stevenblack", STEVENBLACK_PRESET_LOCATION, true);
        let logs: StdMutex<Vec<String>> = StdMutex::new(Vec::new());
        let log = |m: &str| logs.lock().unwrap().push(m.to_string());
        let attempt = run_source_attempt(&src, &dir, &f, &log);
        let ok = attempt.result.as_ref().expect("备用源应成功");
        assert_eq!((ok.domain_count, ok.via_fallback), (2, true));
        assert_eq!(
            f.calls(),
            vec![
                STEVENBLACK_PRESET_LOCATION.to_string(),
                STEVENBLACK_PRESET_FALLBACK.to_string()
            ]
        );
        let cache = cache_path_for_source(&dir, "preset_stevenblack");
        assert_eq!(std::fs::read(&cache).unwrap(), good.as_bytes());
        let joined = logs.lock().unwrap().join(" || ");
        assert!(
            joined.contains("stage=validate src=original result=failed kind=fetch_failed"),
            "{joined}"
        );
        assert!(joined.contains("stage=validate src=fallback result=ok"), "{joined}");
        assert!(joined.contains("stage=done src=fallback result=ok"), "{joined}");

        // 原源 204 与备用源未证明完整 206 → 两者都拒收，不创建/覆盖缓存
        let dir2 = temp_rule_dir("fallback_204");
        let mut partial2 = ok_resp("0.0.0.0 partial206.example.com\n");
        partial2.status = 206;
        let f2 = FakeFetcher::new()
            .resp(
                ADGUARD_DNS_PRESET_LOCATION,
                RuleHttpResponse {
                    status: 204,
                    ..RuleHttpResponse::default()
                },
            )
            .resp(ADGUARD_DNS_PRESET_FALLBACK, partial2);
        let src2 = preset_source("preset_adguard_dns", ADGUARD_DNS_PRESET_LOCATION, true);
        let attempt2 = run_source_attempt(&src2, &dir2, &f2, &log);
        let issue = attempt2.result.as_ref().expect_err("204/206 必须失败");
        assert_eq!(issue.stage, RefreshStage::FetchFailed);
        assert!(
            issue.message.contains("204") && issue.message.contains("206"),
            "{}",
            issue.message
        );
        assert!(!cache_path_for_source(&dir2, "preset_adguard_dns").exists());
        assert_eq!(
            f2.calls(),
            vec![
                ADGUARD_DNS_PRESET_LOCATION.to_string(),
                ADGUARD_DNS_PRESET_FALLBACK.to_string()
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn fallback_request_never_happens_for_custom_moved_or_builtin_flag_false_sources() {
        let dir = temp_rule_dir("fallback_guard");
        let logs: StdMutex<Vec<String>> = StdMutex::new(Vec::new());
        let log = |m: &str| logs.lock().unwrap().push(m.to_string());
        // 自定义源（即使地址与内置原址相同）：只请求原地址，不请求镜像
        let f = FakeFetcher::new().ok(
            ADGUARD_DNS_PRESET_FALLBACK,
            "||only-mirror.example.com^\n",
        );
        let custom = preset_source("custom_123", ADGUARD_DNS_PRESET_LOCATION, false);
        let a = run_source_attempt(&custom, &dir, &f, &log);
        assert!(a.result.is_err());
        assert_eq!(
            f.calls(),
            vec![ADGUARD_DNS_PRESET_LOCATION.to_string()],
            "自定义源绝不走备用镜像"
        );
        // 内置 ID 但原地址被改：只请求它现在的地址，不请求指定镜像
        let f2 = FakeFetcher::new()
            .ok(
                ADGUARD_DNS_PRESET_FALLBACK,
                "||only-mirror.example.com^\n",
            )
            .ok("https://example.test/other.txt", "||moved.example.com^\n");
        let moved = preset_source(
            "preset_adguard_dns",
            "https://example.test/other.txt",
            true,
        );
        let b = run_source_attempt(&moved, &dir, &f2, &log);
        assert!(b.result.is_ok());
        assert_eq!(
            f2.calls(),
            vec!["https://example.test/other.txt".to_string()]
        );
        // 内置 ID + 原地址但 builtin=false：不享备用
        let f3 = FakeFetcher::new().ok(
            ADGUARD_DNS_PRESET_FALLBACK,
            "||only-mirror.example.com^\n",
        );
        let fake_builtin = preset_source("preset_stevenblack", STEVENBLACK_PRESET_LOCATION, false);
        let c = run_source_attempt(&fake_builtin, &dir, &f3, &log);
        assert!(c.result.is_err());
        assert_eq!(
            f3.calls(),
            vec![STEVENBLACK_PRESET_LOCATION.to_string()]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stats_reset_is_not_undone_by_stale_save_or_commit() {
        let dir = temp_rule_dir("stats_reset");
        let config_path = dir.join("ad_guard.json");
        let cell: Mutex<Option<HostsGuardConfig>> = Mutex::new(None);
        let cfg = HostsGuardConfig {
            enabled: true,
            ..HostsGuardConfig::default()
        };
        store_save_intent(&cell, &config_path, &cfg).unwrap();
        let big = DnsStats {
            day_key: 3,
            today_queries: 10,
            today_blocked: 4,
            lifetime_queries: 800,
            lifetime_blocked: 300,
        };
        store_persist_stats(&cell, &config_path, &big).unwrap();
        // 清零复位（persist_dns_stats_only 是统计的唯一写入者，可合法下降）
        let fresh = DnsStats::default();
        store_persist_stats(&cell, &config_path, &fresh).unwrap();
        assert_eq!(read_disk_config(&config_path).dns_stats, fresh);

        // 旧意图快照仍带旧统计 → save_config 不得复活
        let mut stale = read_disk_config(&config_path);
        stale.dns_stats = big.clone();
        stale.last_applied_domains = 999;
        stale
            .user_rules
            .push("||after-reset.example.com^".to_string());
        store_save_intent(&cell, &config_path, &stale).unwrap();
        let after_save = read_disk_config(&config_path);
        assert_eq!(after_save.dns_stats, fresh, "旧快照的旧统计不得在清零后复活");
        assert!(
            after_save
                .user_rules
                .iter()
                .any(|r| r == "||after-reset.example.com^"),
            "意图仍然要保存"
        );
        // 协调器 merge_commit 的旧 merged（含旧统计）也不得复活
        let mut merged = after_save.clone();
        merged.dns_stats = big.clone();
        merged.last_applied_domains = 4321;
        store_commit_merged(&cell, &config_path, &merged).unwrap();
        let after_commit = read_disk_config(&config_path);
        assert_eq!(
            after_commit.dns_stats, fresh,
            "协调器提交的旧统计快照不得复活已清零计数"
        );
        assert_eq!(after_commit.last_applied_domains, 4321, "运行态结果照常提交");
        // 复位后新的统计照常写入、并能被后续 save_config 保持
        let next = DnsStats {
            day_key: 4,
            today_queries: 2,
            today_blocked: 1,
            lifetime_queries: 2,
            lifetime_blocked: 1,
        };
        store_persist_stats(&cell, &config_path, &next).unwrap();
        let mut intent = read_disk_config(&config_path);
        intent.dns_stats = fresh.clone();
        intent
            .user_rules
            .push("||after-next-stats.example.com^".to_string());
        store_save_intent(&cell, &config_path, &intent).unwrap();
        let last = read_disk_config(&config_path);
        assert_eq!(last.dns_stats, next, "save_config 不得回退复位后的新统计");
        assert!(
            last.user_rules
                .iter()
                .any(|r| r == "||after-next-stats.example.com^")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// rev8 返修反例（确定性钩子）：临时文件已备妥（write+sync+回读）、真正替换之前并发改址/禁用/删除。
    /// 旧行为（仅 id+location、最终复核不在替换临界区内）会替换缓存/回写迟到元数据 → 本用例失败；
    /// 修后：不替换缓存、不写迟到元数据，旧缓存字节、统计与新意图全部保持。
    #[test]
    fn deterministic_hook_after_temp_prepared_blocks_late_swap_and_metadata_for_invalidated_sources() {
        let mut failures: Vec<String> = Vec::new();
        for kind in ["disable", "relocate", "delete"] {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let dir = temp_rule_dir(&format!("hook_{kind}"));
            let config_path = dir.join("ad_guard.json");
            let filters = dir.join("ad_filters");
            std::fs::create_dir_all(&filters).unwrap();
            let cell: Mutex<Option<HostsGuardConfig>> = Mutex::new(None);
            let l1 = "https://rules.example.test/hook-v1.txt";
            let l2 = "https://rules.example.test/hook-v2-new-location.txt";
            let mut cfg = HostsGuardConfig {
                enabled: true,
                sources: vec![preset_source("custom_hook", l1, false)],
                ..HostsGuardConfig::default()
            };
            store_save_intent(&cell, &config_path, &cfg).unwrap();

            // 先建立旧缓存与成功元数据，并把统计入库
            let v1 = "||hook-old.example.com^\n";
            let v2 = "||hook-new.example.com^\n||hook-new2.example.com^\n";
            let f1 = FakeFetcher::new().ok(l1, v1);
            let noop = |_m: &str| {};
            let (ok1, err1, msg1) =
                refresh_enabled_sources_in(&mut cfg, &cell, &config_path, &filters, &f1, &noop);
            assert_eq!((ok1, err1), (2, 0), "kind={kind} msg={msg1}");
            let cache_file = filters.join("custom_hook.txt");
            assert_eq!(std::fs::read(&cache_file).unwrap(), v1.as_bytes());
            let stats_before = DnsStats {
                day_key: 11,
                today_queries: 7,
                today_blocked: 2,
                lifetime_queries: 77,
                lifetime_blocked: 20,
            };
            store_persist_stats(&cell, &config_path, &stats_before).unwrap();
            let before = snapshot_from_cell(&cell, &config_path);
            let m1 = before
                .sources
                .iter()
                .find(|s| s.id == "custom_hook")
                .unwrap()
                .clone();
            assert!(
                m1.enabled
                    && m1.domain_count == 1
                    && m1.last_refresh_stage == "ok"
                    && m1.updated_at_unix > 0
            );

            // 预置一个“别人的”临时文件：本轮清理只能删本次独占创建的那个 tmp，绝不能碰它。
            let bystander = filters.join(".custom_hook.txt.other-owner.tmp");
            let bystander_bytes = b"other-owner-in-progress";
            std::fs::write(&bystander, bystander_bytes).unwrap();

            // 第二轮假上游：新内容 v2 完整有效 → 会完成独占临时文件准备（write+sync+回读）。
            let f2 = FakeFetcher::new().ok(l1, v2);
            let cell_ref = &cell;
            let cpath_ref = &config_path;
            let cache_ref = &cache_file;
            let hook = move |id: &str, tmp: &Path| {
                assert_eq!(id, "custom_hook");
                // 钩子触发时：临时文件已备妥（回读字节=v2），旧缓存仍是 v1，且配置锁未被持有。
                assert!(tmp.exists(), "钩子触发时临时文件应已存在: {}", tmp.display());
                assert_eq!(
                    std::fs::read(tmp).unwrap(),
                    v2.as_bytes(),
                    "临时文件应已完成写入+sync+回读"
                );
                assert!(tmp.file_name().unwrap().to_string_lossy().ends_with(".tmp"));
                assert_eq!(
                    std::fs::read(cache_ref).unwrap(),
                    v1.as_bytes(),
                    "替换前旧缓存必须仍是 v1"
                );
                let mut latest = snapshot_from_cell(cell_ref, cpath_ref);
                latest
                    .user_rules
                    .push(format!("||intent-during-refresh-{kind}.example.com^"));
                match kind {
                    "disable" => {
                        let s = latest
                            .sources
                            .iter_mut()
                            .find(|s| s.id == "custom_hook")
                            .unwrap();
                        s.enabled = false;
                    }
                    "relocate" => {
                        let s = latest
                            .sources
                            .iter_mut()
                            .find(|s| s.id == "custom_hook")
                            .unwrap();
                        s.location = l2.to_string();
                    }
                    "delete" => {
                        latest.sources.retain(|s| s.id != "custom_hook");
                    }
                    _ => unreachable!(),
                }
                store_save_intent(cell_ref, cpath_ref, &latest).unwrap();
            };
            let (ok2, err2, msg2) = refresh_enabled_sources_with_hook(
                &mut cfg,
                &cell,
                &config_path,
                &filters,
                &f2,
                &noop,
                Some(&hook),
            );
            // 只允许 builtin_starter 成功；custom_hook 的迟到结果必须被丢弃（不替换、不入账）
            assert_eq!((ok2, err2), (1, 1), "kind={kind} ok={ok2} err={err2} msg={msg2}");
            assert!(msg2.contains("失败 1 个"), "kind={kind} msg={msg2}");
            // 旧缓存字节逐字节保持（绝不被 v2 覆盖）
            assert_eq!(
                std::fs::read(&cache_file).unwrap(),
                v1.as_bytes(),
                "kind={kind} 旧缓存被过期结果覆盖"
            );
            // 本次独占创建的临时文件必须被清理，且唯一剩下的 .tmp 只能是预置的“别人的”文件（内容不变）
            let leftovers: Vec<String> = std::fs::read_dir(&filters)
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.ends_with(".tmp"))
                .collect();
            assert_eq!(
                leftovers,
                vec![".custom_hook.txt.other-owner.tmp".to_string()],
                "kind={kind} 只应清理本次独占创建的 tmp，不得误删/残留其它 tmp：{leftovers:?}"
            );
            assert_eq!(
                std::fs::read(&bystander).unwrap(),
                bystander_bytes,
                "kind={kind} 不得改写/截断他人已存在的临时文件"
            );
            // 统计与新意图保持；磁盘与内存缓存一致
            let after = snapshot_from_cell(&cell, &config_path);
            assert_eq!(read_disk_config(&config_path), after, "kind={kind} 磁盘与缓存一致");
            assert_eq!(after.dns_stats, stats_before, "kind={kind} 统计不得被刷新改动");
            assert!(
                after
                    .user_rules
                    .iter()
                    .any(|r| r == &format!("||intent-during-refresh-{kind}.example.com^")),
                "kind={kind} 刷新期间保存的新意图被冲掉"
            );
            let custom = after.sources.iter().find(|s| s.id == "custom_hook");
            match kind {
                "disable" => {
                    let s = custom.expect("禁用来源仍应存在");
                    assert!(!s.enabled, "禁用意图必须保持");
                    assert_eq!(
                        (
                            s.domain_count,
                            s.ignored_count,
                            s.updated_at_unix,
                            s.last_refresh_stage.as_str(),
                            s.last_error.clone()
                        ),
                        (
                            m1.domain_count,
                            m1.ignored_count,
                            m1.updated_at_unix,
                            m1.last_refresh_stage.as_str(),
                            m1.last_error.clone()
                        ),
                        "kind=disable 迟到元数据回写了已禁用来源"
                    );
                }
                "relocate" => {
                    let s = custom.expect("改址来源仍应存在");
                    assert_eq!(s.location, l2, "改址意图必须保持");
                    assert_eq!(
                        (s.domain_count, s.updated_at_unix, s.last_refresh_stage.as_str()),
                        (0, 0, ""),
                        "kind=relocate 旧地址的迟到结果污染了改址来源元数据"
                    );
                    assert!(
                        s.last_error.is_none(),
                        "kind=relocate 旧地址的迟到失败不得写入新地址来源"
                    );
                }
                "delete" => {
                    assert!(custom.is_none(), "删除意图必须保持（不得被刷新复活）");
                }
                _ => unreachable!(),
            }
            let starter = after
                .sources
                .iter()
                .find(|s| s.id == "builtin_starter")
                .unwrap();
            assert_eq!(starter.last_refresh_stage, "ok");
            let _ = std::fs::remove_dir_all(&dir);
            }));
            if let Err(payload) = outcome {
                let msg = payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_else(|| "unknown panic".to_string());
                failures.push(format!("[{kind}] {msg}"));
            }
        }
        assert!(
            failures.is_empty(),
            "确定性钩子反例未通过（旧稿会覆盖缓存/回写迟到元数据，新稿不应覆盖）：\n{}",
            failures.join("\n---\n")
        );
    }

    // ── task-19：共享总截止、嵌套 DNS 预算、提交窗口取消/预算耗尽（假端口 + 手动时钟） ──

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum DnsPortCall {
        Start { budget_ms: u64, clock_ms: u64 },
        Stop { budget_ms: u64, clock_ms: u64 },
    }

    #[derive(Clone)]
    enum FakeStart {
        Ok { advance_ms: u64, cancel_on_return: Option<std::rc::Rc<std::cell::Cell<bool>>> },
        Err { advance_ms: u64, message: &'static str },
    }

    #[derive(Clone)]
    enum FakeStop {
        Ok { advance_ms: u64, cancel_on_return: Option<std::rc::Rc<std::cell::Cell<bool>>> },
        Err { advance_ms: u64, message: &'static str },
    }

    /// 模拟后端：只记录 hosts 调度核心实际传给 DNS *_budget 入口的预算与当时的手动时钟。
    struct FakeDnsPort<'a> {
        clock: &'a std::cell::Cell<u64>,
        calls: std::cell::RefCell<Vec<DnsPortCall>>,
        start: std::cell::RefCell<FakeStart>,
        stops: std::cell::RefCell<std::collections::VecDeque<FakeStop>>,
    }

    impl<'a> FakeDnsPort<'a> {
        fn new(clock: &'a std::cell::Cell<u64>, start: FakeStart, stops: Vec<FakeStop>) -> Self {
            Self {
                clock,
                calls: std::cell::RefCell::new(Vec::new()),
                start: std::cell::RefCell::new(start),
                stops: std::cell::RefCell::new(stops.into()),
            }
        }
        fn advance(&self, ms: u64) {
            self.clock.set(self.clock.get().saturating_add(ms));
        }
        fn calls(&self) -> Vec<DnsPortCall> {
            self.calls.borrow().clone()
        }
    }

    impl ApplyDnsPort for FakeDnsPort<'_> {
        fn stop_checked(&self, budget: Duration) -> Result<(), String> {
            self.calls.borrow_mut().push(DnsPortCall::Stop {
                budget_ms: budget.as_millis() as u64,
                clock_ms: self.clock.get(),
            });
            let behavior = self.stops.borrow_mut().pop_front().unwrap_or(FakeStop::Ok {
                advance_ms: 0,
                cancel_on_return: None,
            });
            match behavior {
                FakeStop::Ok { advance_ms, cancel_on_return } => {
                    self.advance(advance_ms);
                    if let Some(flag) = cancel_on_return {
                        flag.set(true);
                    }
                    Ok(())
                }
                FakeStop::Err { advance_ms, message } => {
                    self.advance(advance_ms);
                    Err(message.to_string())
                }
            }
        }
        fn start_or_reload(
            &self,
            _cfg: &mut HostsGuardConfig,
            _cancelled: &dyn Fn() -> bool,
            budget: Duration,
        ) -> Result<String, String> {
            self.calls.borrow_mut().push(DnsPortCall::Start {
                budget_ms: budget.as_millis() as u64,
                clock_ms: self.clock.get(),
            });
            let behavior = self.start.borrow().clone();
            match behavior {
                FakeStart::Ok { advance_ms, cancel_on_return } => {
                    self.advance(advance_ms);
                    if let Some(flag) = cancel_on_return {
                        flag.set(true);
                    }
                    Ok("fake start ok".to_string())
                }
                FakeStart::Err { advance_ms, message } => {
                    self.advance(advance_ms);
                    Err(message.to_string())
                }
            }
        }
    }

    fn run_apply_core(
        cfg: &mut HostsGuardConfig,
        total_ms: u64,
        clock: &std::cell::Cell<u64>,
        cancel: &std::rc::Rc<std::cell::Cell<bool>>,
        dns_ops: &FakeDnsPort<'_>,
    ) -> Result<String, String> {
        let remaining = || Duration::from_millis(total_ms.saturating_sub(clock.get()));
        let cancelled = || cancel.get();
        apply_current_config_core(cfg, &cancelled, Duration::from_millis(total_ms), &remaining, dns_ops)
    }

    fn run_clear_core(
        cfg: &mut HostsGuardConfig,
        total_ms: u64,
        clock: &std::cell::Cell<u64>,
        cancel: &std::rc::Rc<std::cell::Cell<bool>>,
        dns_ops: &FakeDnsPort<'_>,
    ) -> Result<usize, String> {
        let remaining = || Duration::from_millis(total_ms.saturating_sub(clock.get()));
        let cancelled = || cancel.get();
        clear_and_restore_system_hosts_core(cfg, &cancelled, Duration::from_millis(total_ms), &remaining, dns_ops)
    }

    #[test]
    fn task19_commit_window_cancel_and_exhaustion_share_one_apply_deadline() {
        use std::cell::Cell;
        use std::rc::Rc;
        assert!(filters_cache_dir().is_some(), "测试需要隔离环境下可解析的规则缓存目录");

        // A. 提交窗口：start 在 60s 总预算里耗去 59s 才返回 Ok，返回瞬间请求被取代。
        //    修后回滚 stop 只拿到原截止剩余的 1000ms（旧稿反例：新起满额 15000ms，超支 14000ms）。
        let clock = Cell::new(0u64);
        let cancel = Rc::new(Cell::new(false));
        let ops = FakeDnsPort::new(
            &clock,
            FakeStart::Ok { advance_ms: 59_000, cancel_on_return: Some(Rc::clone(&cancel)) },
            vec![FakeStop::Ok { advance_ms: 0, cancel_on_return: None }],
        );
        let mut cfg = HostsGuardConfig { enabled: true, engine: DomainGuardEngine::LocalDns, ..HostsGuardConfig::default() };
        let e = run_apply_core(&mut cfg, 60_000, &clock, &cancel, &ops).expect_err("取消不能返回成功");
        assert!(e.contains("取消"), "{e}");
        assert_eq!(
            ops.calls(),
            vec![
                DnsPortCall::Start { budget_ms: 60_000, clock_ms: 0 },
                DnsPortCall::Stop { budget_ms: 1_000, clock_ms: 59_000 },
            ],
            "回滚 stop 必须吃同一截止的剩余 1000ms"
        );
        assert!(cfg.last_apply_error.as_deref().unwrap_or("").contains("取消"));
        assert_eq!((cfg.last_applied_domains, cfg.last_applied_unix), (0, 0));

        // B. start 返回 Ok 时总预算恰好耗尽（剩余 0）且请求已取消：仍须尝试 stop(0)；
        //    stop 因预算 0 返回未完成时，必须明确报“回滚未完成/可能仍在运行/可重试”，不能谎称已取消回滚成功。
        let clock = Cell::new(0u64);
        let cancel = Rc::new(Cell::new(false));
        let ops = FakeDnsPort::new(
            &clock,
            FakeStart::Ok { advance_ms: 60_000, cancel_on_return: Some(Rc::clone(&cancel)) },
            vec![FakeStop::Err {
                advance_ms: 0,
                message: "停止未完成：仍有 1 张网卡 DNS 指向 127.0.0.1，已保留本地 DNS 监听与备份可重试",
            }],
        );
        let mut cfg = HostsGuardConfig { enabled: true, engine: DomainGuardEngine::LocalDns, ..HostsGuardConfig::default() };
        let e = run_apply_core(&mut cfg, 60_000, &clock, &cancel, &ops).expect_err("回滚未完成不得返回成功");
        assert!(e.contains("回滚本地 DNS 未完成"), "{e}");
        assert!(e.contains("可能仍在运行") && e.contains("保留") && e.contains("可重试") && e.contains("不生效"), "{e}");
        assert_eq!(cfg.last_apply_error.as_deref(), Some(e.as_str()));
        assert_eq!(
            ops.calls(),
            vec![
                DnsPortCall::Start { budget_ms: 60_000, clock_ms: 0 },
                DnsPortCall::Stop { budget_ms: 0, clock_ms: 60_000 },
            ],
            "剩余为 0 时回滚 stop 也只能拿 0ms，不能再领 15s"
        );

        // C. 启动本身耗到预算 0 并返回 Err（未取消）：包装层明确“应用未完成/预算已用尽/可重试恢复”。
        let clock = Cell::new(0u64);
        let cancel = Rc::new(Cell::new(false));
        let ops = FakeDnsPort::new(
            &clock,
            FakeStart::Err { advance_ms: 60_000, message: "启动时间预算在接管前已用尽，未改动任何网卡" },
            vec![],
        );
        let mut cfg = HostsGuardConfig { enabled: true, engine: DomainGuardEngine::LocalDns, ..HostsGuardConfig::default() };
        let e = run_apply_core(&mut cfg, 60_000, &clock, &cancel, &ops).expect_err("启动失败不得返回成功");
        assert!(e.contains("应用未完成") && e.contains("时间预算已用尽") && e.contains("可重试恢复"), "{e}");
        assert!(e.contains("未改动任何网卡"), "保留 DNS 层原始原因: {e}");
        assert_eq!(cfg.last_apply_error.as_deref(), Some(e.as_str()));
        assert_eq!(ops.calls(), vec![DnsPortCall::Start { budget_ms: 60_000, clock_ms: 0 }]);

        // D. 正常启用：start 拿到满额 60s；未取消且已启动成功时即便时钟已耗 59s 也不做回滚。
        let clock = Cell::new(0u64);
        let cancel = Rc::new(Cell::new(false));
        let ops = FakeDnsPort::new(
            &clock,
            FakeStart::Ok { advance_ms: 59_000, cancel_on_return: None },
            vec![FakeStop::Ok { advance_ms: 0, cancel_on_return: None }],
        );
        let mut cfg = HostsGuardConfig { enabled: true, engine: DomainGuardEngine::LocalDns, ..HostsGuardConfig::default() };
        let ok = run_apply_core(&mut cfg, 60_000, &clock, &cancel, &ops).expect("正常启动应成功");
        assert_eq!(ok, "fake start ok");
        assert_eq!(ops.calls(), vec![DnsPortCall::Start { budget_ms: 60_000, clock_ms: 0 }]);
    }

    #[test]
    fn task19_disable_switch_and_clear_bound_nested_stop_and_abort_on_cancel_or_exhaustion() {
        use std::cell::Cell;
        use std::rc::Rc;

        // 总预算口径：启用（任一引擎）60s；停用（任一引擎）15s。
        assert_eq!(
            apply_total_budget(&HostsGuardConfig { enabled: true, engine: DomainGuardEngine::LocalDns, ..HostsGuardConfig::default() }),
            super::super::dns::DNS_START_BUDGET
        );
        assert_eq!(
            apply_total_budget(&HostsGuardConfig { enabled: true, engine: DomainGuardEngine::Hosts, ..HostsGuardConfig::default() }),
            super::super::dns::DNS_START_BUDGET
        );
        assert_eq!(
            apply_total_budget(&HostsGuardConfig { enabled: false, engine: DomainGuardEngine::LocalDns, ..HostsGuardConfig::default() }),
            super::super::dns::DNS_STOP_BUDGET
        );
        assert_eq!(
            apply_total_budget(&HostsGuardConfig { enabled: false, engine: DomainGuardEngine::Hosts, ..HostsGuardConfig::default() }),
            super::super::dns::DNS_STOP_BUDGET
        );

        // A. 停用（LocalDns，enabled=false；协调器 Op::Clear 也走这里）：嵌套 stop 吃 15s；
        //    stop 在这 15s 内成功完成后，即便逻辑时钟已到截止，也如实报告 DNS 已关闭且不再触碰系统 hosts 清理。
        let clock = Cell::new(0u64);
        let cancel = Rc::new(Cell::new(false));
        let ops = FakeDnsPort::new(&clock, FakeStart::Err { advance_ms: 0, message: "不应调用 start" }, vec![FakeStop::Ok { advance_ms: 15_000, cancel_on_return: None }]);
        let mut cfg = HostsGuardConfig { enabled: false, engine: DomainGuardEngine::LocalDns, ..HostsGuardConfig::default() };
        let ok = run_apply_core(&mut cfg, 15_000, &clock, &cancel, &ops).expect("stop 成功应完成停用");
        assert!(ok.contains("已关闭本地 DNS"), "{ok}");
        assert_eq!(ops.calls(), vec![DnsPortCall::Stop { budget_ms: 15_000, clock_ms: 0 }]);
        assert_eq!((cfg.last_applied_domains, cfg.last_apply_error.is_none()), (0, true));
        assert!(cfg.last_applied_unix > 0);

        // B. 停用但 DNS stop 返回未完成：原样上报“未完成，未关闭”，绝不当作成功，也不改 hosts/计数。
        let clock = Cell::new(0u64);
        let cancel = Rc::new(Cell::new(false));
        let ops = FakeDnsPort::new(&clock, FakeStart::Err { advance_ms: 0, message: "不应调用 start" }, vec![FakeStop::Err { advance_ms: 0, message: "停止未完成：已保留本地 DNS 监听与备份可重试" }]);
        let mut cfg = HostsGuardConfig { enabled: false, engine: DomainGuardEngine::LocalDns, ..HostsGuardConfig::default() };
        let e = run_apply_core(&mut cfg, 15_000, &clock, &cancel, &ops).expect_err("stop 未完成不得宣称已关闭");
        assert!(e.contains("未完成，未关闭") && e.contains("已保留") && e.contains("可重试"), "{e}");
        assert_eq!(cfg.last_apply_error.as_deref(), Some(e.as_str()));
        assert_eq!((cfg.last_applied_domains, cfg.last_applied_unix), (0, 0));
        assert_eq!(ops.calls(), vec![DnsPortCall::Stop { budget_ms: 15_000, clock_ms: 0 }]);

        // C. 切引擎（LocalDns → Hosts，enabled=true）：stop 上限仍 15s；stop 期间请求被取代 → 在触碰权限/hosts 前取消。
        let clock = Cell::new(0u64);
        let cancel = Rc::new(Cell::new(false));
        let ops = FakeDnsPort::new(&clock, FakeStart::Err { advance_ms: 0, message: "Hosts 引擎不应调用 DNS start" }, vec![FakeStop::Ok { advance_ms: 5_000, cancel_on_return: Some(Rc::clone(&cancel)) }]);
        let mut cfg = HostsGuardConfig { enabled: true, engine: DomainGuardEngine::Hosts, ..HostsGuardConfig::default() };
        let e = run_apply_core(&mut cfg, 60_000, &clock, &cancel, &ops).expect_err("切换期间被取代必须取消");
        assert!(e.contains("取消"), "{e}");
        assert_eq!(ops.calls(), vec![DnsPortCall::Stop { budget_ms: 15_000, clock_ms: 0 }], "切引擎也不得给嵌套 stop 超过 15s");
        assert_eq!((cfg.last_applied_domains, cfg.last_applied_unix), (0, 0));
        assert!(cfg.last_apply_error.as_deref().unwrap_or("").contains("取消"));

        // D. 切引擎 enabled=true：stop 返回时系统阻塞导致原截止已耗尽（手动时钟到 60s，超过 stop 名义 15s 上限）→
        //    必须在写 hosts 前报告未完成/可恢复状态，不进入特权/hosts 路径。
        let clock = Cell::new(0u64);
        let cancel = Rc::new(Cell::new(false));
        let ops = FakeDnsPort::new(&clock, FakeStart::Err { advance_ms: 0, message: "Hosts 引擎不应调用 DNS start" }, vec![FakeStop::Ok { advance_ms: 60_000, cancel_on_return: None }]);
        let mut cfg = HostsGuardConfig { enabled: true, engine: DomainGuardEngine::Hosts, ..HostsGuardConfig::default() };
        let e = run_apply_core(&mut cfg, 60_000, &clock, &cancel, &ops).expect_err("预算耗尽不得继续写 hosts 并宣称成功");
        assert!(e.contains("应用未完成") && e.contains("已用尽") && e.contains("可恢复") && e.contains("hosts_after_dns_stop"), "{e}");
        assert_eq!(cfg.last_apply_error.as_deref(), Some(e.as_str()));
        assert_eq!((cfg.last_applied_domains, cfg.last_applied_unix), (0, 0));
        assert_eq!(ops.calls(), vec![DnsPortCall::Stop { budget_ms: 15_000, clock_ms: 0 }]);

        // E. 停用 Hosts（enabled=false）：总预算 15s；stop 耗尽全部预算并成功 → 仍有必需的 hosts 移除步骤未做，
        //    明确未完成（不进入权限/hosts 路径），cfg 保持停用工作副本，不伪称成功。
        let clock = Cell::new(0u64);
        let cancel = Rc::new(Cell::new(false));
        let ops = FakeDnsPort::new(&clock, FakeStart::Err { advance_ms: 0, message: "Hosts 引擎不应调用 DNS start" }, vec![FakeStop::Ok { advance_ms: 15_000, cancel_on_return: None }]);
        let mut cfg = HostsGuardConfig { enabled: false, engine: DomainGuardEngine::Hosts, ..HostsGuardConfig::default() };
        let e = run_apply_core(&mut cfg, 15_000, &clock, &cancel, &ops).expect_err("预算耗尽不得继续改 hosts");
        assert!(e.contains("应用未完成") && e.contains("可恢复") && e.contains("hosts_after_dns_stop"), "{e}");
        assert_eq!(cfg.last_apply_error.as_deref(), Some(e.as_str()));
        assert_eq!((cfg.last_applied_domains, cfg.last_applied_unix), (0, 0));
        assert_eq!(ops.calls(), vec![DnsPortCall::Stop { budget_ms: 15_000, clock_ms: 0 }]);

        // F. 独立 clear 入口共用核心：停止 15s 内完成后请求被取消（维护阶段取消）→ 在触碰权限/hosts 前取消，
        //    cfg.enabled 保持原值（旧实现只在入口查一次取消，stop 后仍会继续走 hosts）。
        let clock = Cell::new(0u64);
        let cancel = Rc::new(Cell::new(false));
        let ops = FakeDnsPort::new(&clock, FakeStart::Err { advance_ms: 0, message: "clear 不应调用 start" }, vec![FakeStop::Ok { advance_ms: 4_000, cancel_on_return: Some(Rc::clone(&cancel)) }]);
        let mut cfg = HostsGuardConfig { enabled: true, engine: DomainGuardEngine::LocalDns, ..HostsGuardConfig::default() };
        let e = run_clear_core(&mut cfg, 15_000, &clock, &cancel, &ops).expect_err("维护阶段取消不得返回清空成功");
        assert!(e.contains("取消"), "{e}");
        assert_eq!(ops.calls(), vec![DnsPortCall::Stop { budget_ms: 15_000, clock_ms: 0 }]);
        assert!(cfg.enabled && cfg.last_applied_domains == 0, "取消不得改工作副本的意图/成功计数");
        assert!(cfg.last_apply_error.as_deref().unwrap_or("").contains("取消"));

        // G. clear 共享核心在进入时原截止只剩 4s：stop 只能拿 min(4000ms, 15000ms)=4000ms；
        //    这 4s 被 stop 用完后仍有必需 hosts 还原步骤 → 明确未完成、保持 enabled 原值、可重试。
        let clock = Cell::new(11_000u64);
        let cancel = Rc::new(Cell::new(false));
        let ops = FakeDnsPort::new(&clock, FakeStart::Err { advance_ms: 0, message: "clear 不应调用 start" }, vec![FakeStop::Ok { advance_ms: 4_000, cancel_on_return: None }]);
        let mut cfg = HostsGuardConfig { enabled: true, engine: DomainGuardEngine::LocalDns, ..HostsGuardConfig::default() };
        let e = run_clear_core(&mut cfg, 15_000, &clock, &cancel, &ops).expect_err("预算耗尽不得继续还原 hosts");
        assert!(e.contains("应用未完成") && e.contains("已用尽") && e.contains("可恢复") && e.contains("clear_before_hosts_restore"), "{e}");
        assert_eq!(cfg.last_apply_error.as_deref(), Some(e.as_str()));
        assert!(cfg.enabled && cfg.last_applied_domains == 0);
        assert_eq!(ops.calls(), vec![DnsPortCall::Stop { budget_ms: 4_000, clock_ms: 11_000 }]);

        // H. clear 的 stop 返回未完成：原样上报“未完成，未清空”，不改 enabled，不继续 hosts。
        let clock = Cell::new(0u64);
        let cancel = Rc::new(Cell::new(false));
        let ops = FakeDnsPort::new(&clock, FakeStart::Err { advance_ms: 0, message: "clear 不应调用 start" }, vec![FakeStop::Err { advance_ms: 0, message: "停止未完成：监听/网卡备份已保留可重试" }]);
        let mut cfg = HostsGuardConfig { enabled: true, engine: DomainGuardEngine::LocalDns, ..HostsGuardConfig::default() };
        let e = run_clear_core(&mut cfg, 15_000, &clock, &cancel, &ops).expect_err("stop 未完成不得宣称已清空");
        assert!(e.contains("未完成，未清空") && e.contains("已保留") && e.contains("可重试"), "{e}");
        assert_eq!(cfg.last_apply_error.as_deref(), Some(e.as_str()));
        assert!(cfg.enabled && cfg.last_applied_domains == 0);
        assert_eq!(ops.calls(), vec![DnsPortCall::Stop { budget_ms: 15_000, clock_ms: 0 }]);

        // I. 生产公开入口兼容性：入口即取消时不触碰任何后端；工作副本只记取消原因，成功计数/意图不变。
        let mut cfg = HostsGuardConfig { enabled: true, engine: DomainGuardEngine::LocalDns, ..HostsGuardConfig::default() };
        let e = apply_current_config_cancellable(&mut cfg, &|| true).expect_err("入口即取消必须 Err");
        assert!(e.contains("取消"), "{e}");
        assert_eq!((cfg.last_applied_domains, cfg.last_applied_unix), (0, 0));
        let mut cfg = HostsGuardConfig { enabled: true, engine: DomainGuardEngine::LocalDns, ..HostsGuardConfig::default() };
        let e = clear_and_restore_system_hosts_cancellable(&mut cfg, &|| true).expect_err("清空入口即取消必须 Err");
        assert!(e.contains("取消"), "{e}");
        assert!(cfg.enabled && cfg.last_applied_domains == 0);
    }

    #[test]
    fn compile_enabled_domains_records_degraded_sources_without_dropping_valid_ones() {
        let dir = std::env::temp_dir().join(format!(
            "memtide_hosts_degraded_{}_{}",
            std::process::id(),
            unix_ms()
        ));
        let filters = dir.join("filters");
        std::fs::create_dir_all(&filters).unwrap();

        let good_local = dir.join("good.txt");
        std::fs::write(&good_local, "||ok-ad.example.test^\n").unwrap();
        let empty_local = dir.join("empty.txt");
        std::fs::write(&empty_local, "   \r\n").unwrap();
        let missing_local = dir.join("missing.txt");

        let cfg = HostsGuardConfig {
            enabled: true,
            sources: vec![
                AdRuleSource {
                    id: "good_local".into(),
                    location: good_local.display().to_string(),
                    enabled: true,
                    ..AdRuleSource::default()
                },
                AdRuleSource {
                    id: "empty_local".into(),
                    location: empty_local.display().to_string(),
                    enabled: true,
                    ..AdRuleSource::default()
                },
                AdRuleSource {
                    id: "missing_local".into(),
                    location: missing_local.display().to_string(),
                    enabled: true,
                    ..AdRuleSource::default()
                },
                AdRuleSource {
                    id: "missing_remote".into(),
                    location: "https://example.invalid/filter.txt".into(),
                    enabled: true,
                    ..AdRuleSource::default()
                },
                AdRuleSource {
                    id: "disabled_missing".into(),
                    location: missing_local.display().to_string(),
                    enabled: false,
                    ..AdRuleSource::default()
                },
            ],
            ..HostsGuardConfig::default()
        };

        let plan = compile_enabled_domains(&cfg, &filters, None);
        assert_eq!(plan.domains, vec!["ok-ad.example.test".to_string()]);
        assert_eq!(
            plan.degraded_sources,
            vec!["empty_local", "missing_local", "missing_remote"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_hosts_aborts_when_backup_fails_and_write_hosts_never_truncates_on_rename_failure() {
        let dir = std::env::temp_dir().join(format!(
            "memtide_hosts_atomic_{}_{}",
            std::process::id(),
            unix_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let fake_hosts = dir.join("hosts");
        let original = "127.0.0.1 keep.local\r\n";
        std::fs::write(&fake_hosts, original).unwrap();

        // 备份目录位置放一个普通文件，确定性触发 create_dir_all / 备份写入失败。
        let bad_bak_dir = dir.join("not_a_dir");
        std::fs::write(&bad_bak_dir, "blocker").unwrap();
        let err = apply_hosts_to_path(&fake_hosts, Some(&bad_bak_dir), &["ads.test.com".into()])
            .expect_err("初始备份失败必须阻止写入 hosts");
        assert!(err.contains("已中止写入系统 hosts"), "{err}");
        assert_eq!(std::fs::read_to_string(&fake_hosts).unwrap(), original);

        // 验证 create_unique_tmp_file 连续创建的临时文件彼此唯一且遵循 create_new。
        let (t1, f1) = create_unique_tmp_file(&dir, "hosts.memtide").unwrap();
        let (t2, f2) = create_unique_tmp_file(&dir, "hosts.memtide").unwrap();
        drop(f1);
        drop(f2);
        assert_ne!(t1, t2);
        let _ = std::fs::remove_file(&t1);
        let _ = std::fs::remove_file(&t2);

        // 目标为目录时 rename 必然失败；write_hosts_safely 必须返回 Err 且不遗留临时文件。
        let target_dir = dir.join("hosts_is_dir");
        std::fs::create_dir_all(&target_dir).unwrap();
        let werr = write_hosts_safely(&target_dir, "0.0.0.0 a.com\r\n")
            .expect_err("rename 失败不得静默覆写或吞错");
        assert!(werr.contains("原文件已保持完好"), "{werr}");
        let leftover_tmps: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("hosts.memtide."))
            .collect();
        assert!(leftover_tmps.is_empty(), "失败后应清理本次独占临时文件");

        // 仅 Windows 瞬态错误 {5, 32, 33} 触发 rename 重试，永久错误立即返回。
        for code in [5, 32, 33] {
            assert!(is_transient_rename_error(&std::io::Error::from_raw_os_error(code)));
        }
        for code in [2, 3, 183, 267] {
            assert!(!is_transient_rename_error(&std::io::Error::from_raw_os_error(code)));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_ad_guard_json_missing_new_fields_deserializes_defaults() {
        assert_eq!(serde_json::to_string(&DnsUpstreamProtocol::Udp).unwrap(), "\"udp\"");
        assert_eq!(serde_json::to_string(&DnsUpstreamProtocol::Doh).unwrap(), "\"doh\"");
        assert_eq!(DnsUpstreamProtocol::default(), DnsUpstreamProtocol::Udp);

        // 老版本 ad_guard.json 完全不包含本次新增的 5 个字段。
        let legacy = r#"{
            "version": 2,
            "enabled": true,
            "engine": "local_dns",
            "dns_takeover_system": false,
            "dns_listen_port": 5353,
            "dns_upstream": "223.5.5.5",
            "dns_block_mode": "zero_ip"
        }"#;
        let cfg: HostsGuardConfig = serde_json::from_str(legacy).unwrap();
        assert_eq!(cfg.dns_upstream_protocol, DnsUpstreamProtocol::Udp);
        assert_eq!(cfg.dns_doh_url, "https://dns.alidns.com/dns-query");
        assert!(!cfg.http_proxy_enabled);
        assert_eq!(cfg.http_proxy_port, 15380);
        assert!(!cfg.http_proxy_manage_system);
        let def = HostsGuardConfig::default();
        assert_eq!(def.http_proxy_port, 15380);
        assert!(!def.http_proxy_enabled);
        assert!(!def.http_proxy_manage_system);
        assert_eq!(def.dns_upstream_protocol, DnsUpstreamProtocol::Udp);
    }

    #[test]
    fn new_dns_doh_and_http_proxy_fields_round_trip() {
        let cfg = HostsGuardConfig {
            dns_upstream_protocol: DnsUpstreamProtocol::Doh,
            dns_doh_url: "https://1.1.1.1/dns-query".to_string(),
            http_proxy_enabled: true,
            http_proxy_port: 18080,
            http_proxy_manage_system: true,
            ..HostsGuardConfig::default()
        };
        let s = serde_json::to_string(&cfg).unwrap();
        assert!(s.contains("\"dns_upstream_protocol\":\"doh\""));
        assert!(s.contains("\"http_proxy_port\":18080"));
        let back: HostsGuardConfig = serde_json::from_str(&s).unwrap();
        assert_eq!(back, cfg);
    }

    #[test]
    fn normalize_http_proxy_port_and_ensure_builtin_sources_rules() {
        assert_eq!(normalize_http_proxy_port(80, 53), 15380);
        assert_eq!(normalize_http_proxy_port(1023, 53), 15380);
        assert_eq!(normalize_http_proxy_port(0, 53), 15380);
        assert_eq!(normalize_http_proxy_port(5353, 53), 15380);
        assert_eq!(normalize_http_proxy_port(15353, 15353), 15380);
        assert_eq!(normalize_http_proxy_port(15380, 15380), 15381);
        assert_eq!(normalize_http_proxy_port(1024, 53), 1024);
        assert_eq!(normalize_http_proxy_port(65535, 53), 65535);
        assert_eq!(normalize_http_proxy_port(15380, 53), 15380);

        let mut cfg = HostsGuardConfig {
            http_proxy_port: 5353,
            dns_doh_url: "   ".to_string(),
            ..HostsGuardConfig::default()
        };
        cfg.ensure_builtin_sources();
        assert_eq!(cfg.http_proxy_port, 15380);
        assert_eq!(cfg.dns_doh_url, "https://dns.alidns.com/dns-query");
    }
}
