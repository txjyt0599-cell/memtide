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
use std::sync::{Mutex, OnceLock};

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
}

impl AdRuleSource {
    pub fn is_remote(&self) -> bool {
        let lower = self.location.trim().to_ascii_lowercase();
        lower.starts_with("https://") || lower.starts_with("http://")
    }

    pub fn is_builtin_starter(&self) -> bool {
        self.builtin && self.location == "builtin://memtide-starter"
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
    /// 本地 DNS 监听端口（接管系统网卡时固定 53；仅监听模式默认 53 或自定义如 5353）。
    #[serde(default = "default_dns_port")]
    pub dns_listen_port: u16,
    /// 上游 DNS 服务器（如 `223.5.5.5`、`119.29.29.29`、`1.1.1.1` 或 `ip:port`）。
    #[serde(default = "default_dns_upstream")]
    pub dns_upstream: String,
    /// 本地 DNS 拦截响应模式（`zero_ip` 返回 `0.0.0.0`/`::` 或 `nx_domain`）。
    pub dns_block_mode: super::dns::DnsBlockMode,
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

/// 合并结果（已排序去重、扣减例外与硬保护、执行容量上限）。
#[derive(Debug, Clone)]
pub struct CompiledHostsPlan {
    pub domains: Vec<String>,
    pub total_before_cap: usize,
    pub truncated: bool,
    pub excluded_by_allow_or_safety: usize,
}

/// 编译当前配置与规则缓存目录中的全部启用规则源 + 用户规则 + `ad_user_rules.txt`。
pub fn compile_enabled_domains(
    cfg: &HostsGuardConfig,
    filters_dir: &Path,
    extra_user_file: Option<&Path>,
) -> CompiledHostsPlan {
    let mut blocked = BTreeSet::new();
    let mut allowed = HashSet::new();

    for src in &cfg.sources {
        if !src.enabled {
            continue;
        }
        let text = if src.is_builtin_starter() {
            Some(BUILTIN_AD_DOMAINS.to_string())
        } else if src.is_remote() {
            std::fs::read_to_string(cache_path_for_source(filters_dir, &src.id)).ok()
        } else {
            std::fs::read_to_string(src.location.trim()).ok()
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

pub fn load_config() -> HostsGuardConfig {
    let cell = CONFIG_CACHE.get_or_init(|| Mutex::new(None));
    {
        let guard = cell.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cfg) = guard.as_ref() {
            return cfg.clone();
        }
    }
    let mut cfg = ad_guard_config_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str::<HostsGuardConfig>(&s).ok())
        .unwrap_or_default();
    cfg.ensure_builtin_sources();
    *cell.lock().unwrap_or_else(|e| e.into_inner()) = Some(cfg.clone());
    cfg
}

pub fn save_config(cfg: &HostsGuardConfig) -> Result<(), String> {
    let mut clean = cfg.clone();
    clean.ensure_builtin_sources();
    // 防止前端持有旧配置克隆时把内存中更新的 DNS 拦截计数覆盖回退
    let live_stats = super::dns::current_persisted_stats();
    if live_stats.lifetime_queries > clean.dns_stats.lifetime_queries {
        clean.dns_stats = live_stats;
    }
    let Some(path) = ad_guard_config_path() else {
        return Err("无法解析配置目录".to_string());
    };
    save_config_to_path(&path, &clean)?;
    let cell = CONFIG_CACHE.get_or_init(|| Mutex::new(None));
    *cell.lock().unwrap_or_else(|e| e.into_inner()) = Some(clean);
    Ok(())
}

/// 仅将最新 DNS 拦截统计写入配置缓存与 `ad_guard.json`（保留其余字段不动，也支持清零复位）。
pub fn persist_dns_stats_only(stats: &super::dns::DnsStats) {
    let mut cfg = load_config();
    cfg.dns_stats = stats.clone();
    cfg.ensure_builtin_sources();
    if let Some(path) = ad_guard_config_path() {
        let _ = save_config_to_path(&path, &cfg);
    }
    let cell = CONFIG_CACHE.get_or_init(|| Mutex::new(None));
    *cell.lock().unwrap_or_else(|e| e.into_inner()) = Some(cfg);
}

pub fn save_config_to_path(path: &Path, cfg: &HostsGuardConfig) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败：{e}"))?;
    }
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("序列化广告拦截配置失败：{e}"))?;
    let tmp = path.with_file_name(format!("ad_guard.{}.{}.tmp", std::process::id(), unix_ms()));
    {
        let mut f = std::fs::File::create(&tmp).map_err(|e| format!("写入临时配置失败：{e}"))?;
        if let Err(e) = f.write_all(json.as_bytes()).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("写入临时配置失败：{e}"));
        }
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("原子保存广告拦截配置失败：{e}"));
    }
    Ok(())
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
/// 首次写入前先在 `backup_dir` 落一份永久初始备份 `hosts.pre-memtide.bak`。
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
            let _ = std::fs::create_dir_all(bdir);
            let _ = std::fs::write(&bak, strip_managed_block(&existing));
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
    // 优先同目录临时文件原子替换；若因安全软件限制 etc 目录创建/重命名则仅在备份完成后就地覆盖
    let tmp = hosts_path.with_file_name(format!("hosts.memtide.{}.tmp", std::process::id()));
    let atomic_ok = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, hosts_path)?;
        Ok(())
    })();
    if atomic_ok.is_ok() {
        return Ok(());
    }
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(hosts_path)
        .map_err(|e| format!("写入 hosts 失败（请确认管理员权限与安全软件放行）：{e}"))?;
    f.write_all(content.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("刷写 hosts 失败：{e}"))?;
    Ok(())
}

/// 按当前所选引擎（本地 DNS 过滤 / 轻量 Hosts）应用或关闭广告域名拦截。
pub fn apply_current_config(cfg: &mut HostsGuardConfig) -> Result<String, String> {
    let Some(fdir) = filters_cache_dir() else {
        return Err("无法解析规则缓存目录".to_string());
    };
    let _ = std::fs::create_dir_all(&fdir);

    match cfg.engine {
        DomainGuardEngine::LocalDns => {
            if !cfg.enabled {
                super::dns::stop();
                // 关闭时若系统 hosts 里仍残留旧版 MemTide 托管段，且具备权限，一并清干净
                if crate::sysinfo::is_elevated() && current_system_hosts_active_count() > 0 {
                    let _ = restore_hosts_at_path(&system_hosts_path());
                    let _ = flush_dns_cache();
                }
                cfg.last_applied_domains = 0;
                cfg.last_applied_unix = unix_secs();
                cfg.last_apply_error = None;
                save_config(cfg)?;
                return Ok("已关闭本地 DNS 广告过滤并恢复原始网卡 DNS".to_string());
            }
            super::dns::start_or_reload(cfg)
        }
        DomainGuardEngine::Hosts => {
            // 切回 Hosts 模式前必须先停掉本地 DNS 并还原物理网卡 DNS
            super::dns::stop();

            if !crate::sysinfo::is_elevated() {
                let msg = "修改系统 hosts 需要管理员权限，请先点击顶栏「提权运行」。".to_string();
                cfg.last_apply_error = Some(msg.clone());
                let _ = save_config(cfg);
                return Err(msg);
            }
            let hosts_path = system_hosts_path();
            let bdir = config_dir();

            if !cfg.enabled {
                restore_hosts_at_path(&hosts_path)?;
                let _ = flush_dns_cache();
                cfg.last_applied_domains = 0;
                cfg.last_applied_unix = unix_secs();
                cfg.last_apply_error = None;
                save_config(cfg)?;
                return Ok("已关闭轻量 Hosts 拦截并移除托管分段".to_string());
            }

            let plan = compile_enabled_domains(cfg, &fdir, user_rules_file_path().as_deref());
            match apply_hosts_to_path(&hosts_path, bdir.as_deref(), &plan.domains) {
                Ok(cnt) => {
                    let _ = flush_dns_cache();
                    cfg.last_applied_domains = cnt;
                    cfg.last_applied_unix = unix_secs();
                    cfg.last_apply_error = None;
                    save_config(cfg)?;
                    if plan.truncated {
                        Ok(format!(
                            "已应用轻量 Hosts（已限额 {cnt} / {} 域，跳过 {} 条安全/白名单；完整规则请切回本地 DNS）",
                            plan.total_before_cap,
                            plan.excluded_by_allow_or_safety
                        ))
                    } else {
                        Ok(format!(
                            "已应用轻量 Hosts（共 {cnt} 条广告域名生效，跳过 {} 条安全/白名单）",
                            plan.excluded_by_allow_or_safety
                        ))
                    }
                }
                Err(e) => {
                    cfg.last_apply_error = Some(e.clone());
                    let _ = save_config(cfg);
                    Err(e)
                }
            }
        }
    }
}

/// 一键停止本地 DNS + 移除系统 hosts 中的 MemTide 托管段并关闭开关。
pub fn clear_and_restore_system_hosts(cfg: &mut HostsGuardConfig) -> Result<usize, String> {
    super::dns::stop();
    if !crate::sysinfo::is_elevated() {
        return Err("还原系统 hosts / 网卡 DNS 需要管理员权限，请先点击顶栏「提权运行」。".to_string());
    }
    let removed = restore_hosts_at_path(&system_hosts_path())?;
    let _ = flush_dns_cache();
    cfg.enabled = false;
    cfg.last_applied_domains = 0;
    cfg.last_applied_unix = unix_secs();
    cfg.last_apply_error = None;
    save_config(cfg)?;
    Ok(removed)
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

// ── 规则源更新（支持远程 HTTPS WinHTTP 自动代理拉取 + 本地文件重读） ─────────

/// 刷新单条规则源内容并更新统计计数。
pub fn refresh_source(src: &mut AdRuleSource, filters_dir: &Path) -> Result<usize, String> {
    if src.is_builtin_starter() {
        let parsed = parse_ad_rules(BUILTIN_AD_DOMAINS);
        let count = parsed.blocked.len();
        src.domain_count = count;
        src.ignored_count = parsed.ignored_lines;
        src.updated_at_unix = unix_secs();
        src.last_error = None;
        return Ok(count);
    }

    let text = if src.is_remote() {
        match download_rule_text_winhttp(src.location.trim()) {
            Ok(t) => {
                let _ = std::fs::create_dir_all(filters_dir);
                let cache = cache_path_for_source(filters_dir, &src.id);
                let tmp = cache.with_extension("txt.tmp");
                std::fs::write(&tmp, &t)
                    .and_then(|()| std::fs::rename(&tmp, &cache))
                    .map_err(|e| format!("缓存规则文件失败：{e}"))?;
                t
            }
            Err(e) => {
                src.last_error = Some(e.clone());
                return Err(e);
            }
        }
    } else {
        let p = Path::new(src.location.trim());
        match std::fs::read_to_string(p) {
            Ok(t) => t,
            Err(e) => {
                let msg = format!("读取本地规则文件失败：{e}");
                src.last_error = Some(msg.clone());
                return Err(msg);
            }
        }
    };

    let parsed = parse_ad_rules(&text);
    let count = parsed.blocked.len();
    src.domain_count = count;
    src.ignored_count = parsed.ignored_lines;
    src.updated_at_unix = unix_secs();
    src.last_error = None;
    Ok(count)
}

/// 刷新全部已启用的规则源（返回 `(成功源数, 失败源数, 摘要)`）。
pub fn refresh_enabled_sources(cfg: &mut HostsGuardConfig) -> (usize, usize, String) {
    let Some(fdir) = filters_cache_dir() else {
        return (0, 1, "无法解析规则缓存目录".to_string());
    };
    let _ = std::fs::create_dir_all(&fdir);
    let mut ok_cnt = 0usize;
    let mut err_cnt = 0usize;
    for src in &mut cfg.sources {
        if !src.enabled {
            continue;
        }
        match refresh_source(src, &fdir) {
            Ok(_) => ok_cnt += 1,
            Err(_) => err_cnt += 1,
        }
    }
    let _ = save_config(cfg);
    let msg = if err_cnt == 0 {
        format!("已更新 {ok_cnt} 个规则源")
    } else {
        format!("成功 {ok_cnt} 个 · 失败 {err_cnt} 个（详情见各源状态）")
    };
    (ok_cnt, err_cnt, msg)
}

/// 添加用户自定义规则源（支持 `https://...` / `http://...` 订阅 URL 或本地规则文件路径）。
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
    };
    let fdir = filters_cache_dir().ok_or_else(|| "无法解析规则缓存目录".to_string())?;
    let _ = refresh_source(&mut src, &fdir);
    cfg.sources.push(src.clone());
    save_config(cfg)?;
    Ok(src)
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

// ── 轻量 WinHTTP 下载器（原生系统 TLS + 自动适配本机 Clash/Mihomo 系统代理） ─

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

/// 使用原生 Windows WinHTTP 下载远程广告规则文本（自动沿用系统代理、限定 16 MiB 上限与 15s 超时）。
pub fn download_rule_text_winhttp(url: &str) -> Result<String, String> {
    let lower = url.trim().to_ascii_lowercase();
    if !lower.starts_with("https://") && !lower.starts_with("http://") {
        return Err("仅支持 http:// 或 https:// 规则订阅地址".to_string());
    }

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
        let _ = WinHttpSetTimeouts(session.0, 10_000, 12_000, 10_000, 20_000);
    }

    let host_w = wide(&host);
    // SAFETY: session 句柄有效。
    let conn = unsafe { WinHttpConnect(session.0, host_w.as_ptr(), port, 0) };
    if conn.is_null() {
        return Err(format!("连接规则服务器 {host} 失败"));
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
    if q_ok == 0 || !(200..300).contains(&status_code) {
        return Err(format!("规则服务器返回异常状态码 HTTP {status_code}"));
    }

    let mut raw: Vec<u8> = Vec::with_capacity(64 * 1024);
    loop {
        let mut avail: u32 = 0;
        // SAFETY: req 句柄有效。
        if unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) } == 0 {
            return Err("读取规则数据流失败".to_string());
        }
        if avail == 0 {
            break;
        }
        let to_read = (avail as usize).min(64 * 1024);
        if raw.len().saturating_add(to_read) > MAX_DOWNLOAD_BYTES {
            return Err("规则文件体积超过 16 MiB 安全上限，已中止下载".to_string());
        }
        let old_len = raw.len();
        raw.resize(old_len + to_read, 0);
        let mut read_n: u32 = 0;
        let ok = unsafe {
            WinHttpReadData(
                req.0,
                raw[old_len..].as_mut_ptr().cast::<c_void>(),
                to_read as u32,
                &mut read_n,
            )
        };
        if ok == 0 {
            return Err("读取规则响应体失败".to_string());
        }
        raw.truncate(old_len + read_n as usize);
        if read_n == 0 {
            break;
        }
    }

    Ok(String::from_utf8_lossy(&raw).into_owned())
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
}
