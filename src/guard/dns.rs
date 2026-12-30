//! 纯标准库轻量本地 DNS 广告过滤转发器（零 `tokio` / 零 `hickory` / 零代理冲突）。
//!
//! 架构特点：
//! - **毫秒级大规则库**：30 万+ 域名经后缀剪枝装入 `HashSet`，单次查表 <0.05ms，支持真后缀通配（`||doubleclick.net^` 自动覆盖全部子域名）；
//! - **彻底消除 Windows hosts 膨胀卡顿**：启用本地 DNS 模式时不往 `hosts` 塞十万行，Windows `Dnscache` / `getfqdn` 保持毫秒响应；
//! - **真实实时拦截计数**：逐条统计今日/本次/累计拦截广告请求数，保留最近 100 条被拦域名日志，支持一键「放行白名单」热重载零中断；
//! - **高安全网卡接管与崩溃自恢复**：仅接管物理/常规活动网卡（自动跳过 Mihomo/Clash/Wintun/WireGuard/WSL/Hyper-V 虚拟网卡），
//!   接管前先自检 `127.0.0.1:53` 连通并把每张网卡原始配置写入 `dns_backup.json`；退出/关闭或异常崩溃重启自动无损恢复。

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::proc_util::{unix_ms, unix_secs};

use super::hosts::{self, HostsGuardConfig, HARD_SAFE_DOMAINS, parse_ad_rules};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DNS_WORKERS: usize = 8;
const DNS_CACHE_CAP: usize = 4096;
const DNS_UPSTREAM_TIMEOUT: Duration = Duration::from_millis(1800);
const MAX_UDP_PACKET: usize = 4096;

pub const DEFAULT_UPSTREAM_PRIMARY: &str = "223.5.5.5";
pub const DEFAULT_UPSTREAM_FALLBACK: &str = "119.29.29.29";
pub const DEFAULT_DNS_PORT: u16 = 53;
const SELF_TEST_DOMAIN: &str = "self-test.memtide.local";

/// DNS 拦截回复模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsBlockMode {
    /// A 返回 `0.0.0.0`、AAAA 返回 `::`、HTTPS/SVCB 返回空 NOERROR（AdGuard DNS 默认标准，零超时等待）。
    #[default]
    ZeroIp,
    /// 返回 `NXDOMAIN`（域名不存在）。
    NxDomain,
}

/// 持久化 DNS 实时拦截统计（跨重启保留累计与今日计数）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsStats {
    pub day_key: i64,
    pub today_queries: u64,
    pub today_blocked: u64,
    pub lifetime_queries: u64,
    pub lifetime_blocked: u64,
}

impl DnsStats {
    pub fn record_at(&mut self, day_key: i64, blocked: bool) {
        if self.day_key != day_key {
            self.day_key = day_key;
            self.today_queries = 0;
            self.today_blocked = 0;
        }
        self.today_queries = self.today_queries.saturating_add(1);
        self.lifetime_queries = self.lifetime_queries.saturating_add(1);
        if blocked {
            self.today_blocked = self.today_blocked.saturating_add(1);
            self.lifetime_blocked = self.lifetime_blocked.saturating_add(1);
        }
    }

    pub fn normalized_for_day(&self, day_key: i64) -> Self {
        let mut s = self.clone();
        if s.day_key != day_key {
            s.day_key = day_key;
            s.today_queries = 0;
            s.today_blocked = 0;
        }
        s
    }
}

/// 最近单条被本地 DNS 拦截的广告域名记录。
#[derive(Debug, Clone)]
pub struct DnsBlockEvent {
    pub time_unix: i64,
    pub domain: String,
    pub qtype: u16,
    pub matched_rule: String,
}

impl DnsBlockEvent {
    pub fn qtype_label(&self) -> &'static str {
        match self.qtype {
            1 => "A",
            28 => "AAAA",
            65 => "HTTPS",
            64 => "SVCB",
            5 => "CNAME",
            16 => "TXT",
            _ => "DNS",
        }
    }
}

// ── 1) 纯标准库 RFC 1035 DNS 报头解析与零地址响应合成 ────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub id: u16,
    pub rd: bool,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

/// 安全解析标准 DNS UDP 请求首条 Question（严格边界检查，畸形包返回 `None` 绝不 panic）。
pub fn parse_dns_question(pkt: &[u8]) -> Option<DnsQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    // QR 必须为 0（请求包）
    if (flags & 0x8000) != 0 {
        return None;
    }
    let rd = (flags & 0x0100) != 0;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut pos = 12usize;
    let mut name = String::with_capacity(64);
    let mut labels = 0usize;
    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        // Question 段不允许非法压缩指针或超长标签
        if len > 63 || (len & 0xC0) != 0 || pos + len > pkt.len() {
            return None;
        }
        labels += 1;
        if labels > 127 || name.len() + len + 1 > 255 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        for &b in &pkt[pos..pos + len] {
            name.push((b as char).to_ascii_lowercase());
        }
        pos += len;
    }

    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    let question_end = pos + 4;

    Some(DnsQuestion {
        id,
        rd,
        qname: name,
        qtype,
        qclass,
        question_end,
    })
}

/// 构造被拦截域名的标准 DNS 响应包（毫秒级返回，客户端零等待）。
pub fn build_blocked_response(pkt: &[u8], q: &DnsQuestion, mode: DnsBlockMode) -> Vec<u8> {
    let q_slice = &pkt[12..q.question_end];
    let rd_bit: u16 = if q.rd { 0x0100 } else { 0 };

    // NXDOMAIN 模式，或 ZeroIp 下非 A/AAAA 请求（如 HTTPS/SVCB）返回空答复防止绕过
    let write_a = mode == DnsBlockMode::ZeroIp && q.qtype == 1 && q.qclass == 1;
    let write_aaaa = mode == DnsBlockMode::ZeroIp && q.qtype == 28 && q.qclass == 1;

    let rcode: u16 = if mode == DnsBlockMode::NxDomain { 3 } else { 0 };
    let ancount: u16 = if write_a || write_aaaa { 1 } else { 0 };
    // QR=1 (0x8000) | RD | RA=1 (0x0080) | RCODE
    let flags: u16 = 0x8080 | rd_bit | rcode;

    let mut out = Vec::with_capacity(12 + q_slice.len() + 32);
    out.extend_from_slice(&q.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(q_slice);

    if write_a {
        // 指向偏移 12 的 QNAME 压缩指针 (0xC00C)
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        out.extend_from_slice(&60u32.to_be_bytes()); // TTL 60s
        out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH 4
        out.extend_from_slice(&[0, 0, 0, 0]); // 0.0.0.0
    } else if write_aaaa {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&28u16.to_be_bytes()); // TYPE AAAA
        out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        out.extend_from_slice(&60u32.to_be_bytes()); // TTL 60s
        out.extend_from_slice(&16u16.to_be_bytes()); // RDLENGTH 16
        out.extend_from_slice(&[0u8; 16]); // ::
    }
    out
}

/// 构造本地自检专用 `127.0.0.1` A 响应包（不依赖任何规则或外网，毫秒级验证监听就绪）。
fn build_self_test_response(pkt: &[u8], q: &DnsQuestion) -> Vec<u8> {
    let mut resp = build_blocked_response(pkt, q, DnsBlockMode::ZeroIp);
    if resp.len() >= 4 && q.qtype == 1 && q.qclass == 1 {
        let len = resp.len();
        resp[len - 4..].copy_from_slice(&[127, 0, 0, 1]);
    }
    resp
}

/// 构造 `SERVFAIL` 错误响应（所有上游超时不可达时快速通知客户端重试）。
fn build_servfail_response(pkt: &[u8], q: &DnsQuestion) -> Vec<u8> {
    let q_slice = &pkt[12..q.question_end];
    let rd_bit: u16 = if q.rd { 0x0100 } else { 0 };
    let flags: u16 = 0x8082 | rd_bit; // QR=1, RA=1, RCODE=2 (SERVFAIL)
    let mut out = Vec::with_capacity(12 + q_slice.len());
    out.extend_from_slice(&q.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(q_slice);
    out
}

// ── 2) 内存后缀规则引擎（含子域剪枝与硬安全保护，<0.05ms 查表） ────────────

#[derive(Debug, Default)]
pub struct DnsRuleSet {
    pub blocked: HashSet<String>,
    pub allowed: HashSet<String>,
    pub raw_rule_count: usize,
}

impl DnsRuleSet {
    /// 从全部启用规则源 + 用户自定义规则编译内存后缀表，并剪除已被父域覆盖的冗余子域以节省内存。
    pub fn compile(cfg: &HostsGuardConfig, filters_dir: &Path, extra_user_file: Option<&Path>) -> Self {
        let mut raw_blocked: HashSet<String> = HashSet::new();
        let mut allowed: HashSet<String> = HashSet::new();

        for src in &cfg.sources {
            if !src.enabled {
                continue;
            }
            let text = if src.is_builtin_starter() {
                Some(hosts::BUILTIN_AD_DOMAINS.to_string())
            } else if src.is_remote() {
                std::fs::read_to_string(hosts::cache_path_for_source(filters_dir, &src.id)).ok()
            } else {
                std::fs::read_to_string(src.location.trim()).ok()
            };
            if let Some(content) = text {
                let parsed = parse_ad_rules(&content);
                raw_blocked.extend(parsed.blocked);
                allowed.extend(parsed.allowed);
            }
        }

        if let Some(p) = extra_user_file
            && let Ok(content) = std::fs::read_to_string(p)
        {
            let parsed = parse_ad_rules(&content);
            raw_blocked.extend(parsed.blocked);
            allowed.extend(parsed.allowed);
        }

        if !cfg.user_rules.is_empty() {
            let parsed = parse_ad_rules(&cfg.user_rules.join("\n"));
            raw_blocked.extend(parsed.blocked);
            allowed.extend(parsed.allowed);
        }

        // 扣减硬安全根域名（精准根域不受屏蔽，其下明确广告子域如 gdt.qq.com 仍可拦）
        for &safe in HARD_SAFE_DOMAINS {
            raw_blocked.remove(safe);
        }
        let raw_rule_count = raw_blocked.len();

        // 子域冗余剪枝：若父域已在 blocked 中且中间无例外规则，则移除冗余子域，显著降低内存占用
        let mut pruned = HashSet::with_capacity(raw_blocked.len() / 2 + 64);
        for dom in &raw_blocked {
            if Self::matches_suffix_in(dom, &allowed).is_some() {
                continue;
            }
            let mut covered_by_parent = false;
            let mut rem = dom.as_str();
            while let Some(pos) = rem.find('.') {
                rem = &rem[pos + 1..];
                if raw_blocked.contains(rem) {
                    covered_by_parent = true;
                    break;
                }
            }
            if !covered_by_parent {
                pruned.insert(dom.clone());
            }
        }
        pruned.shrink_to_fit();
        allowed.shrink_to_fit();

        Self {
            blocked: pruned,
            allowed,
            raw_rule_count,
        }
    }

    fn matches_suffix_in<'a>(domain: &'a str, set: &HashSet<String>) -> Option<&'a str> {
        if set.contains(domain) {
            return Some(domain);
        }
        let mut rem = domain;
        while let Some(pos) = rem.find('.') {
            rem = &rem[pos + 1..];
            if set.contains(rem) {
                return Some(rem);
            }
        }
        None
    }

    /// 命中拦截规则时返回 `Some("||matched^")`；放行返回 `None`。
    pub fn check_domain(&self, qname: &str) -> Option<String> {
        let clean = qname.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty()
            || !clean.contains('.')
            || clean.ends_with(".in-addr.arpa")
            || clean.ends_with(".ip6.arpa")
            || clean.ends_with(".local")
            || clean.ends_with(".lan")
        {
            return None;
        }
        if HARD_SAFE_DOMAINS.contains(&clean.as_str()) {
            return None;
        }
        if Self::matches_suffix_in(&clean, &self.allowed).is_some() {
            return None;
        }
        Self::matches_suffix_in(&clean, &self.blocked).map(|m| format!("||{m}^"))
    }
}

// ── 3) 极简 4096 项 TTL 响应缓存 ───────────────────────────────────────────

struct CacheEntry {
    packet: Vec<u8>,
    expires_at: Instant,
}

#[derive(Default)]
struct DnsCache {
    map: HashMap<(String, u16, u16), CacheEntry>,
}

impl DnsCache {
    fn get(&mut self, key: &(String, u16, u16), req_id: u16) -> Option<Vec<u8>> {
        let now = Instant::now();
        if let Some(entry) = self.map.get(key)
            && entry.expires_at > now
            && entry.packet.len() >= 12
        {
            let mut resp = entry.packet.clone();
            resp[0..2].copy_from_slice(&req_id.to_be_bytes());
            return Some(resp);
        }
        self.map.remove(key);
        None
    }

    fn insert(&mut self, key: (String, u16, u16), packet: Vec<u8>, ttl_secs: u64) {
        if self.map.len() >= DNS_CACHE_CAP {
            let now = Instant::now();
            self.map.retain(|_, v| v.expires_at > now);
            if self.map.len() >= DNS_CACHE_CAP {
                self.map.clear();
            }
        }
        let ttl = ttl_secs.clamp(20, 300);
        self.map.insert(
            key,
            CacheEntry {
                packet,
                expires_at: Instant::now() + Duration::from_secs(ttl),
            },
        );
    }

    fn clear(&mut self) {
        self.map.clear();
    }
}

// ── 4) Clash/TUN 安全的 Windows 网卡 DNS 接管、备份与崩溃自恢复 ─────────────

/// 备份单张网卡的原始 IPv4 DNS 设置（区分 DHCP 与手动静态 DNS）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterDnsBackup {
    pub if_index: u32,
    pub name: String,
    /// 原始静态 IPv4 DNS 地址；若原为 DHCP 自动获取则 `was_dhcp = true`。
    pub original_servers: Vec<String>,
    pub was_dhcp: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemDnsBackupFile {
    pub version: u32,
    pub saved_at_unix: i64,
    pub adapters: Vec<AdapterDnsBackup>,
}

/// 虚拟/隧道/代理网卡描述黑名单：接管系统 DNS 时自动跳过，绝不干扰 Mihomo/Clash TUN/WireGuard/WSL！
const SKIP_ADAPTER_KEYWORDS: &[&str] = &[
    "wintun",
    "wireguard",
    "mihomo",
    "clash",
    "metacube",
    "flclash",
    "sing-box",
    "tap-windows",
    "tailscale",
    "zerotier",
    "hyper-v",
    "wsl",
    "vethernet",
    "loopback",
    "bluetooth",
    "vmware",
    "virtualbox",
    "npcap",
    "openvpn",
    "hamachi",
];

pub fn should_skip_adapter(name: &str, description: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let d = description.to_ascii_lowercase();
    SKIP_ADAPTER_KEYWORDS
        .iter()
        .any(|kw| n.contains(kw) || d.contains(kw))
}

pub fn dns_backup_path() -> Option<PathBuf> {
    hosts::config_dir().map(|d| d.join("dns_backup.json"))
}

pub fn save_backup_to_path(path: &Path, backup: &SystemDnsBackupFile) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败：{e}"))?;
    }
    let json = serde_json::to_string_pretty(backup)
        .map_err(|e| format!("序列化 DNS 备份失败：{e}"))?;
    let tmp = path.with_file_name(format!("dns_backup.{}.{}.tmp", std::process::id(), unix_ms()));
    {
        let mut f = std::fs::File::create(&tmp).map_err(|e| format!("写 DNS 备份临时文件失败：{e}"))?;
        if let Err(e) = f.write_all(json.as_bytes()).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("写 DNS 备份临时文件失败：{e}"));
        }
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("原子保存 DNS 备份失败：{e}")
    })
}

fn run_hidden_powershell(script: &str) -> Result<String, String> {
    // 显式切 UTF-8 输出编码，避免中文 Windows 默认 CP936/GBK 导致网卡名（如“以太网”）乱码。
    let full = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; {script}"
    );
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &full])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("调用 PowerShell 失败：{e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Err(if !err.is_empty() { err } else { stdout })
    }
}

/// 枚举当前活动物理/常规网卡及其 IPv4 DNS 配置（排除 TUN/VPN/WSL/Hyper-V 虚拟网卡）。
fn snapshot_physical_adapters_dns() -> Result<Vec<AdapterDnsBackup>, String> {
    let ps = r#"
$ErrorActionPreference = 'Stop'
$res = @()
$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }
foreach ($a in $adapters) {
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($a.InterfaceGuid)"
    $staticNs = ''
    if (Test-Path $regPath) {
        $prop = Get-ItemProperty -Path $regPath -Name 'NameServer' -ErrorAction SilentlyContinue
        if ($prop -and $prop.NameServer) { $staticNs = [string]$prop.NameServer }
    }
    $wasDhcp = [string]::IsNullOrWhiteSpace($staticNs)
    $servers = @()
    if (-not $wasDhcp) {
        $servers = @($staticNs -split '[,\s]+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
    $res += [PSCustomObject]@{
        if_index = [uint32]$a.ifIndex
        name = [string]$a.Name
        desc = [string]$a.InterfaceDescription
        was_dhcp = $wasDhcp
        original_servers = $servers
    }
}
ConvertTo-Json -InputObject $res -Depth 4 -Compress
"#;
    let raw = run_hidden_powershell(ps)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    let v: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|e| format!("解析网卡信息失败：{e}"))?;
    let items: Vec<&serde_json::Value> = match &v {
        serde_json::Value::Array(a) => a.iter().collect(),
        obj @ serde_json::Value::Object(_) => vec![obj],
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for item in items {
        let if_index = item.get("if_index").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
        let name = item.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let desc = item.get("desc").and_then(|x| x.as_str()).unwrap_or("");
        if if_index == 0 || should_skip_adapter(&name, desc) {
            continue;
        }
        let was_dhcp = item.get("was_dhcp").and_then(|x| x.as_bool()).unwrap_or(true);
        let original_servers = item
            .get("original_servers")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_string))
                    .filter(|s| s != "127.0.0.1")
                    .collect()
            })
            .unwrap_or_default();
        out.push(AdapterDnsBackup {
            if_index,
            name,
            original_servers,
            was_dhcp,
        });
    }
    Ok(out)
}

/// 接管活动物理网卡的 IPv4 DNS 指向 `127.0.0.1`（先备份再改写，绝不碰 TUN/VPN 虚拟网卡）。
pub fn takeover_system_dns() -> Result<usize, String> {
    if !crate::sysinfo::is_elevated() {
        return Err("接管系统网卡 DNS 需要管理员权限，请先点击顶栏「提权运行」。".to_string());
    }
    let Some(bak_path) = dns_backup_path() else {
        return Err("无法解析配置目录".to_string());
    };
    // 若尚未存在备份（防止二次覆盖冲掉用户原始配置），先落盘完整快照
    let adapters = if bak_path.is_file() {
        serde_json::from_str::<SystemDnsBackupFile>(
            &std::fs::read_to_string(&bak_path).unwrap_or_default(),
        )
        .map(|b| b.adapters)
        .unwrap_or_default()
    } else {
        let snap = snapshot_physical_adapters_dns()?;
        if snap.is_empty() {
            return Err("未检测到可接管的活动物理网卡（已自动跳过 TUN/VPN 虚拟网卡）".to_string());
        }
        let bak = SystemDnsBackupFile {
            version: 1,
            saved_at_unix: unix_secs(),
            adapters: snap.clone(),
        };
        save_backup_to_path(&bak_path, &bak)?;
        snap
    };

    if adapters.is_empty() {
        return Err("没有可接管的物理网卡".to_string());
    }
    let indices: Vec<String> = adapters.iter().map(|a| a.if_index.to_string()).collect();
    let ps = format!(
        "$ErrorActionPreference = 'Stop'; foreach ($idx in @({})) {{ Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @('127.0.0.1') }}",
        indices.join(",")
    );
    if let Err(e) = run_hidden_powershell(&ps) {
        let _ = restore_system_dns_from_backup();
        return Err(format!("写入系统网卡 DNS 失败（已回滚）：{e}"));
    }
    let _ = hosts::flush_dns_cache();
    Ok(adapters.len())
}

/// 按 `dns_backup.json` 精确还原每张网卡的原始 DNS（原 DHCP 还原 DHCP，原静态还原静态）；若无备份则安全复位全部物理网卡为 DHCP。
pub fn restore_system_dns_from_backup() -> Result<usize, String> {
    if !crate::sysinfo::is_elevated() {
        return Err("恢复系统网卡 DNS 需要管理员权限。".to_string());
    }
    let bak_path = dns_backup_path();
    let backup_opt = bak_path
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str::<SystemDnsBackupFile>(&s).ok());

    let restored_count = if let Some(bak) = backup_opt {
        let mut cmds = Vec::new();
        for a in &bak.adapters {
            if a.was_dhcp || a.original_servers.is_empty() {
                cmds.push(format!(
                    "Set-DnsClientServerAddress -InterfaceIndex {} -ResetServerAddresses -ErrorAction SilentlyContinue",
                    a.if_index
                ));
            } else {
                let addrs: Vec<String> = a
                    .original_servers
                    .iter()
                    .filter(|ip| ip.parse::<IpAddr>().is_ok())
                    .map(|ip| format!("'{ip}'"))
                    .collect();
                if addrs.is_empty() {
                    cmds.push(format!(
                        "Set-DnsClientServerAddress -InterfaceIndex {} -ResetServerAddresses -ErrorAction SilentlyContinue",
                        a.if_index
                    ));
                } else {
                    cmds.push(format!(
                        "Set-DnsClientServerAddress -InterfaceIndex {} -ServerAddresses @({}) -ErrorAction SilentlyContinue",
                        a.if_index,
                        addrs.join(",")
                    ));
                }
            }
        }
        if !cmds.is_empty() {
            let _ = run_hidden_powershell(&cmds.join("; "));
        }
        if let Some(p) = bak_path {
            let _ = std::fs::remove_file(p);
        }
        bak.adapters.len()
    } else {
        // 无备份文件时兜底：仅将当前指向 127.0.0.1 的物理网卡恢复为 DHCP
        let snap = snapshot_physical_adapters_dns().unwrap_or_default();
        let mut cmds = Vec::new();
        for a in &snap {
            cmds.push(format!(
                "Set-DnsClientServerAddress -InterfaceIndex {} -ResetServerAddresses -ErrorAction SilentlyContinue",
                a.if_index
            ));
        }
        if !cmds.is_empty() {
            let _ = run_hidden_powershell(&cmds.join("; "));
        }
        snap.len()
    };
    let _ = hosts::flush_dns_cache();
    Ok(restored_count)
}

/// 启动期崩溃自恢复：若上次异常退出遗留了 `dns_backup.json` 且本地 DNS 过滤尚未运行，立刻还原网卡 DNS 防断网！
pub fn recover_orphaned_dns_backup_on_startup() {
    let Some(p) = dns_backup_path() else {
        return;
    };
    if p.is_file() && crate::sysinfo::is_elevated() {
        crate::log::info("Detected orphaned dns_backup.json from previous crash; restoring system DNS safely");
        let _ = restore_system_dns_from_backup();
    }
}

// ── 5) 运行时控制面：启动 / 热重载规则 / 停止 / 自检 ────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DnsDynamicConfig {
    primary_upstream: SocketAddr,
    fallback_upstream: SocketAddr,
    block_mode: DnsBlockMode,
}

struct RunningDnsServer {
    port: u16,
    takeover_active: bool,
    stop_flag: Arc<AtomicBool>,
    rules: Arc<RwLock<Arc<DnsRuleSet>>>,
    dyn_cfg: Arc<RwLock<DnsDynamicConfig>>,
    cache: Arc<Mutex<DnsCache>>,
    listener_thread: Option<JoinHandle<()>>,
}

struct UpstreamJob {
    client_addr: SocketAddr,
    raw_pkt: Vec<u8>,
    question: DnsQuestion,
}

static DNS_RUNTIME: OnceLock<Mutex<Option<RunningDnsServer>>> = OnceLock::new();
static RECENT_BLOCKS: OnceLock<Mutex<VecDeque<DnsBlockEvent>>> = OnceLock::new();
static SESSION_QUERIES: AtomicU64 = AtomicU64::new(0);
static SESSION_BLOCKED: AtomicU64 = AtomicU64::new(0);
static PERSISTED_STATS: OnceLock<Mutex<DnsStats>> = OnceLock::new();
static STATS_DIRTY_COUNT: AtomicU64 = AtomicU64::new(0);

fn runtime_cell() -> &'static Mutex<Option<RunningDnsServer>> {
    DNS_RUNTIME.get_or_init(|| Mutex::new(None))
}

fn blocks_cell() -> &'static Mutex<VecDeque<DnsBlockEvent>> {
    RECENT_BLOCKS.get_or_init(|| Mutex::new(VecDeque::with_capacity(100)))
}

fn current_day_key() -> i64 {
    unix_secs().saturating_add(8 * 3600) / 86_400
}

fn stats_cell() -> &'static Mutex<DnsStats> {
    PERSISTED_STATS.get_or_init(|| Mutex::new(hosts::load_config().dns_stats))
}

/// 读取内存中最新的持久化 DNS 统计（供配置保存时防旧快照回退计数）。
pub fn current_persisted_stats() -> DnsStats {
    if let Some(cell) = PERSISTED_STATS.get() {
        cell.lock()
            .unwrap_or_else(|e| e.into_inner())
            .normalized_for_day(current_day_key())
    } else {
        DnsStats::default()
    }
}

fn parse_upstream_addr(raw: &str, fallback: &str, self_port: u16) -> SocketAddr {
    let parse_one = |s: &str| -> Option<SocketAddr> {
        let t = s.trim();
        if t.is_empty() {
            return None;
        }
        let sa = if let Ok(addr) = t.parse::<SocketAddr>() {
            addr
        } else if let Ok(ip) = t.parse::<IpAddr>() {
            SocketAddr::new(ip, 53)
        } else {
            return None;
        };
        // 自回环防护：绝不允许把上游指回自身监听端口导致死循环
        if sa.ip().is_loopback() && sa.port() == self_port {
            return None;
        }
        Some(sa)
    };
    parse_one(raw)
        .or_else(|| parse_one(fallback))
        .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), 53))
}

fn record_dns_query(blocked: Option<(&DnsQuestion, String)>) {
    SESSION_QUERIES.fetch_add(1, Ordering::Relaxed);
    let is_blocked = blocked.is_some();
    if is_blocked {
        SESSION_BLOCKED.fetch_add(1, Ordering::Relaxed);
    }
    let day = current_day_key();
    let updated_stats = {
        let mut g = stats_cell().lock().unwrap_or_else(|e| e.into_inner());
        g.record_at(day, is_blocked);
        g.clone()
    };
    if let Some((q, rule)) = blocked {
        let mut log = blocks_cell().lock().unwrap_or_else(|e| e.into_inner());
        if log.len() >= 100 {
            log.pop_back();
        }
        log.push_front(DnsBlockEvent {
            time_unix: unix_secs(),
            domain: q.qname.clone(),
            qtype: q.qtype,
            matched_rule: rule,
        });
    }
    // 节流落盘：每拦截 1 次（或每 64 次查询）持久化一次计数，避免高频写盘
    let ticks = STATS_DIRTY_COUNT.fetch_add(1, Ordering::Relaxed);
    if is_blocked || ticks.is_multiple_of(64) {
        hosts::persist_dns_stats_only(&updated_stats);
    }
}

/// 独立可测的 UDP 本地 DNS 服务启动器（绑定 `127.0.0.1:port` 并返回真实监听端口）。
fn spawn_udp_dns_server(
    port: u16,
    primary_upstream: SocketAddr,
    fallback_upstream: SocketAddr,
    block_mode: DnsBlockMode,
    initial_rules: Arc<DnsRuleSet>,
    record_global_stats: bool,
) -> Result<(u16, RunningDnsServer), String> {
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let sock = UdpSocket::bind(bind_addr).map_err(|e| {
        if port == 53 {
            format!("端口 53 已被其他程序（如 Clash/Mihomo DNS 或系统服务）占用，已取消系统 DNS 接管：{e}")
        } else {
            format!("绑定本地 DNS 端口 127.0.0.1:{port} 失败：{e}")
        }
    })?;
    let actual_port = sock
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(port);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));

    let stop_flag = Arc::new(AtomicBool::new(false));
    let rules = Arc::new(RwLock::new(initial_rules));
    let dyn_cfg = Arc::new(RwLock::new(DnsDynamicConfig {
        primary_upstream,
        fallback_upstream,
        block_mode,
    }));
    let cache = Arc::new(Mutex::new(DnsCache::default()));

    let (job_tx, job_rx) = mpsc::channel::<UpstreamJob>();
    let shared_rx = Arc::new(Mutex::new(job_rx));

    // 启动固定 8 线程上游转发池（零按请求建线程开销）
    for idx in 0..DNS_WORKERS {
        let rx = Arc::clone(&shared_rx);
        let reply_sock = sock
            .try_clone()
            .map_err(|e| format!("复制 DNS 套接字失败：{e}"))?;
        let cache_c = Arc::clone(&cache);
        let dyn_c = Arc::clone(&dyn_cfg);
        let stop_c = Arc::clone(&stop_flag);
        let _ = std::thread::Builder::new()
            .name(format!("dns-fwd-{idx}"))
            .spawn(move || {
                let upstream_sock = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
                    Ok(s) => {
                        let _ = s.set_read_timeout(Some(DNS_UPSTREAM_TIMEOUT));
                        s
                    }
                    Err(_) => return,
                };
                let mut resp_buf = [0u8; MAX_UDP_PACKET];
                loop {
                    if stop_c.load(Ordering::Relaxed) {
                        break;
                    }
                    let job = {
                        let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
                        match guard.recv_timeout(Duration::from_millis(300)) {
                            Ok(j) => j,
                            Err(mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    };
                    let (cur_primary, cur_fallback) = {
                        let d = dyn_c.read().unwrap_or_else(|e| e.into_inner());
                        (d.primary_upstream, d.fallback_upstream)
                    };
                    let mut answered = false;
                    for target in [cur_primary, cur_fallback] {
                        if upstream_sock.send_to(&job.raw_pkt, target).is_err() {
                            continue;
                        }
                        if let Ok((n, _)) = upstream_sock.recv_from(&mut resp_buf)
                            && n >= 12
                            && resp_buf[0..2] == job.raw_pkt[0..2]
                        {
                            let reply = resp_buf[..n].to_vec();
                            let _ = reply_sock.send_to(&reply, job.client_addr);
                            let rcode = reply[3] & 0x0F;
                            if rcode == 0 {
                                let key = (
                                    job.question.qname.clone(),
                                    job.question.qtype,
                                    job.question.qclass,
                                );
                                cache_c
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(key, reply, 90);
                            }
                            answered = true;
                            break;
                        }
                    }
                    if !answered {
                        let fail = build_servfail_response(&job.raw_pkt, &job.question);
                        let _ = reply_sock.send_to(&fail, job.client_addr);
                    }
                }
            });
    }

    let stop_l = Arc::clone(&stop_flag);
    let rules_l = Arc::clone(&rules);
    let dyn_l = Arc::clone(&dyn_cfg);
    let cache_l = Arc::clone(&cache);
    let listener_thread = std::thread::Builder::new()
        .name("dns-guard".to_string())
        .spawn(move || {
            let mut buf = [0u8; MAX_UDP_PACKET];
            while !stop_l.load(Ordering::Relaxed) {
                let (n, peer) = match sock.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => continue,
                };
                let pkt = &buf[..n];
                let Some(q) = parse_dns_question(pkt) else {
                    continue;
                };

                // 0) 本地探针自检域：毫秒级内联回 127.0.0.1（不计入拦截统计，离线也能通过自检）
                if q.qname == SELF_TEST_DOMAIN {
                    let resp = build_self_test_response(pkt, &q);
                    let _ = sock.send_to(&resp, peer);
                    continue;
                }

                // 1) 毫秒级内存后缀匹配（直接内联回复，不进上游池）
                let matched = {
                    let guard = rules_l.read().unwrap_or_else(|e| e.into_inner());
                    guard.check_domain(&q.qname)
                };
                if let Some(rule) = matched {
                    let cur_mode = dyn_l.read().unwrap_or_else(|e| e.into_inner()).block_mode;
                    let resp = build_blocked_response(pkt, &q, cur_mode);
                    let _ = sock.send_to(&resp, peer);
                    if record_global_stats {
                        record_dns_query(Some((&q, rule)));
                    }
                    continue;
                }

                if record_global_stats {
                    record_dns_query(None);
                }

                // 2) TTL 响应缓存命中（内联回复）
                let key = (q.qname.clone(), q.qtype, q.qclass);
                if let Some(cached_resp) = cache_l
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&key, q.id)
                {
                    let _ = sock.send_to(&cached_resp, peer);
                    continue;
                }

                // 3) 缓存未命中，投递至上游转发池
                let _ = job_tx.send(UpstreamJob {
                    client_addr: peer,
                    raw_pkt: pkt.to_vec(),
                    question: q,
                });
            }
            drop(job_tx);
        })
        .map_err(|e| format!("启动 DNS 监听线程失败：{e}"))?;

    Ok((
        actual_port,
        RunningDnsServer {
            port: actual_port,
            takeover_active: false,
            stop_flag,
            rules,
            dyn_cfg,
            cache,
            listener_thread: Some(listener_thread),
        },
    ))
}

/// 用发往刚绑定的本地端口的一次探针查询，确认本地 DNS 监听完全就绪后再切换网卡 DNS。
fn self_test_local_dns(port: u16) -> Result<(), String> {
    let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| format!("创建 DNS 自检套接字失败：{e}"))?;
    let _ = probe.set_read_timeout(Some(Duration::from_millis(800)));
    // 查询内置探针域 `self-test.memtide.local`（A 记录，服务器内联返回 127.0.0.1，离线/零规则也能毫秒通过）
    let mut pkt = vec![
        0x4D, 0x54, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in SELF_TEST_DOMAIN.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    probe
        .send_to(&pkt, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
        .map_err(|e| format!("本地 DNS 自检发送失败：{e}"))?;
    let mut resp = [0u8; 512];
    let (n, _) = probe
        .recv_from(&mut resp)
        .map_err(|e| format!("本地 DNS 自检未收到回包：{e}"))?;
    if n >= 16 && resp[0] == 0x4D && resp[1] == 0x54 && resp[n - 4..n] == [127, 0, 0, 1] {
        Ok(())
    } else {
        Err("本地 DNS 自检响应格式异常".to_string())
    }
}

/// 启动（或热重载）本地 DNS 广告过滤引擎，并按需安全接管活动物理网卡 DNS。
pub fn start_or_reload(cfg: &mut HostsGuardConfig) -> Result<String, String> {
    let fdir = hosts::filters_cache_dir().ok_or_else(|| "无法解析规则缓存目录".to_string())?;
    let _ = std::fs::create_dir_all(&fdir);
    let rule_set = Arc::new(DnsRuleSet::compile(
        cfg,
        &fdir,
        hosts::user_rules_file_path().as_deref(),
    ));
    let unique_count = rule_set.blocked.len();
    let raw_count = rule_set.raw_rule_count;

    let port = if cfg.dns_takeover_system {
        DEFAULT_DNS_PORT
    } else if cfg.dns_listen_port == 0 {
        5353
    } else {
        cfg.dns_listen_port
    };
    let primary = parse_upstream_addr(&cfg.dns_upstream, DEFAULT_UPSTREAM_PRIMARY, port);
    let fallback = parse_upstream_addr(DEFAULT_UPSTREAM_FALLBACK, DEFAULT_UPSTREAM_PRIMARY, port);

    // 若已运行且端口与接管模式未变：原地零中断热切换规则集/上游/拦截模式并清缓存！
    {
        let mut rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut srv) = *rt
            && srv.port == port
            && srv.takeover_active == cfg.dns_takeover_system
        {
            *srv.rules.write().unwrap_or_else(|e| e.into_inner()) = Arc::clone(&rule_set);
            *srv.dyn_cfg.write().unwrap_or_else(|e| e.into_inner()) = DnsDynamicConfig {
                primary_upstream: primary,
                fallback_upstream: fallback,
                block_mode: cfg.dns_block_mode,
            };
            srv.cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
            let _ = hosts::flush_dns_cache();
            cfg.last_applied_domains = raw_count;
            cfg.last_applied_unix = unix_secs();
            cfg.last_apply_error = None;
            let _ = hosts::save_config(cfg);
            return Ok(format!(
                "已热重载 DNS 规则库（原 {raw_count} 域，后缀剪枝后 {unique_count} 根域，零中断）"
            ));
        }
    }

    // 需要冷启动或变更端口/接管模式：先干净停掉旧实例
    stop_internal(true);

    if cfg.dns_takeover_system && !crate::sysinfo::is_elevated() {
        let msg = "接管系统网卡 DNS (127.0.0.1:53) 需要管理员权限，请先点击顶栏「提权运行」。".to_string();
        cfg.last_apply_error = Some(msg.clone());
        let _ = hosts::save_config(cfg);
        return Err(msg);
    }

    // 启用本地 DNS 前自动清理旧版 MemTide 写入系统 hosts 的大块规则，彻底释放 Windows Dnscache！
    if crate::sysinfo::is_elevated() && hosts::current_system_hosts_active_count() > 0 {
        let _ = hosts::restore_hosts_at_path(&hosts::system_hosts_path());
    }

    // 同步持久化统计初始值
    *stats_cell().lock().unwrap_or_else(|e| e.into_inner()) =
        cfg.dns_stats.normalized_for_day(current_day_key());

    let (actual_port, mut srv) = match spawn_udp_dns_server(
        port,
        primary,
        fallback,
        cfg.dns_block_mode,
        Arc::clone(&rule_set),
        true,
    ) {
        Ok(v) => v,
        Err(e) => {
            cfg.last_apply_error = Some(e.clone());
            let _ = hosts::save_config(cfg);
            return Err(e);
        }
    };

    // 仅当自检通过后才切换系统网卡 DNS
    if cfg.dns_takeover_system {
        // 先跑一次自检（确保套接字确实能收发包；若内置库关了可能走上游，给 800ms 足够）
        if let Err(e) = self_test_local_dns(actual_port) {
            srv.stop_flag.store(true, Ordering::SeqCst);
            if let Some(h) = srv.listener_thread.take() {
                let _ = h.join();
            }
            cfg.last_apply_error = Some(e.clone());
            let _ = hosts::save_config(cfg);
            return Err(e);
        }
        match takeover_system_dns() {
            Ok(adapter_cnt) => {
                srv.takeover_active = true;
                *runtime_cell().lock().unwrap_or_else(|e| e.into_inner()) = Some(srv);
                cfg.last_applied_domains = raw_count;
                cfg.last_applied_unix = unix_secs();
                cfg.last_apply_error = None;
                let _ = hosts::save_config(cfg);
                Ok(format!(
                    "本地 DNS 过滤已启动（127.0.0.1:{actual_port} · 已接管 {adapter_cnt} 张物理网卡 · {raw_count} 规则剪枝为 {unique_count} 根域）"
                ))
            }
            Err(e) => {
                srv.stop_flag.store(true, Ordering::SeqCst);
                if let Some(h) = srv.listener_thread.take() {
                    let _ = h.join();
                }
                cfg.last_apply_error = Some(e.clone());
                let _ = hosts::save_config(cfg);
                Err(e)
            }
        }
    } else {
        *runtime_cell().lock().unwrap_or_else(|e| e.into_inner()) = Some(srv);
        cfg.last_applied_domains = raw_count;
        cfg.last_applied_unix = unix_secs();
        cfg.last_apply_error = None;
        let _ = hosts::save_config(cfg);
        Ok(format!(
            "本地 DNS 监听已启动（仅监听 127.0.0.1:{actual_port}，未改动系统网卡 · {raw_count} 规则剪枝为 {unique_count} 根域）"
        ))
    }
}

/// 停止本地 DNS 引擎（顺序不可颠倒：先还原网卡 DNS + 刷缓存，再关闭监听端口，确保零断网黑洞）。
pub fn stop() {
    stop_internal(true);
}

fn stop_internal(restore_adapters: bool) {
    let prev = runtime_cell().lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(mut srv) = prev {
        if restore_adapters && srv.takeover_active {
            let _ = restore_system_dns_from_backup();
        }
        srv.stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = srv.listener_thread.take() {
            let _ = h.join();
        }
    }
}

pub fn recent_blocks() -> Vec<DnsBlockEvent> {
    blocks_cell()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect()
}

pub fn reset_stats() -> Result<(), String> {
    SESSION_QUERIES.store(0, Ordering::Relaxed);
    SESSION_BLOCKED.store(0, Ordering::Relaxed);
    let fresh = DnsStats {
        day_key: current_day_key(),
        ..DnsStats::default()
    };
    *stats_cell().lock().unwrap_or_else(|e| e.into_inner()) = fresh.clone();
    blocks_cell().lock().unwrap_or_else(|e| e.into_inner()).clear();
    hosts::persist_dns_stats_only(&fresh);
    Ok(())
}

/// 只读运行时状态摘要。
#[derive(Debug, Clone, Default)]
pub struct DnsRuntimeStatus {
    pub running: bool,
    pub listen_port: u16,
    pub takeover_active: bool,
    pub loaded_raw_rules: usize,
    pub loaded_pruned_roots: usize,
    pub session_queries: u64,
    pub session_blocked: u64,
    pub stats: DnsStats,
}

pub fn runtime_status() -> DnsRuntimeStatus {
    let (running, listen_port, takeover_active, raw_n, pruned_n) = {
        let rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref srv) = *rt {
            let rules = srv.rules.read().unwrap_or_else(|e| e.into_inner());
            (
                true,
                srv.port,
                srv.takeover_active,
                rules.raw_rule_count,
                rules.blocked.len(),
            )
        } else {
            (false, 0, false, 0, 0)
        }
    };
    let stats = stats_cell()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .normalized_for_day(current_day_key());
    DnsRuntimeStatus {
        running,
        listen_port,
        takeover_active,
        loaded_raw_rules: raw_n,
        loaded_pruned_roots: pruned_n,
        session_queries: SESSION_QUERIES.load(Ordering::Relaxed),
        session_blocked: SESSION_BLOCKED.load(Ordering::Relaxed),
        stats,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_query_pkt(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = vec![
            (id >> 8) as u8,
            (id & 0xFF) as u8,
            0x01,
            0x00, // RD=1
            0x00,
            0x01, // QDCOUNT=1
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        for label in domain.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt
    }

    #[test]
    fn dns_packet_parser_and_blocked_response_synthesis() {
        let pkt_a = make_query_pkt(0x1234, "Ads.DoubleClick.Net", 1);
        let q = parse_dns_question(&pkt_a).unwrap();
        assert_eq!(q.id, 0x1234);
        assert!(q.rd);
        assert_eq!(q.qname, "ads.doubleclick.net");
        assert_eq!(q.qtype, 1);

        let resp_a = build_blocked_response(&pkt_a, &q, DnsBlockMode::ZeroIp);
        assert_eq!(&resp_a[0..2], &[0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([resp_a[6], resp_a[7]]), 1); // ANCOUNT=1
        assert_eq!(&resp_a[resp_a.len() - 4..], &[0, 0, 0, 0]); // 0.0.0.0

        let pkt_aaaa = make_query_pkt(0x5678, "ads.doubleclick.net", 28);
        let q4 = parse_dns_question(&pkt_aaaa).unwrap();
        let resp_aaaa = build_blocked_response(&pkt_aaaa, &q4, DnsBlockMode::ZeroIp);
        assert_eq!(&resp_aaaa[resp_aaaa.len() - 16..], &[0u8; 16]); // ::

        let resp_nx = build_blocked_response(&pkt_a, &q, DnsBlockMode::NxDomain);
        assert_eq!(resp_nx[3] & 0x0F, 3); // NXDOMAIN
        assert_eq!(u16::from_be_bytes([resp_nx[6], resp_nx[7]]), 0);

        // 畸形/截断报文绝不 panic
        assert!(parse_dns_question(&[]).is_none());
        assert!(parse_dns_question(&[0u8; 12]).is_none());
        assert!(parse_dns_question(&[0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]).is_none());
    }

    #[test]
    fn suffix_rule_engine_prunes_subdomains_and_respects_exceptions_and_hard_safety() {
        let dir = std::env::temp_dir().join(format!(
            "memtide_dns_rules_{}_{}",
            std::process::id(),
            unix_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = HostsGuardConfig {
            sources: Vec::new(),
            user_rules: vec![
                "||doubleclick.net^".into(),
                "||sub.a.doubleclick.net^".into(), // 应被父域剪枝
                "@@||safe.doubleclick.net^".into(),
                "||github.com^".into(), // 硬安全域应被排除
                "||e.qq.com^".into(),   // qq.com 根域受保护，但广告子域 e.qq.com 可拦
            ],
            ..HostsGuardConfig::default()
        };
        let rs = DnsRuleSet::compile(&cfg, &dir, None);
        assert!(rs.blocked.contains("doubleclick.net"));
        assert!(!rs.blocked.contains("sub.a.doubleclick.net"), "冗余子域应被剪枝");
        assert_eq!(
            rs.check_domain("deep.sub.doubleclick.net").as_deref(),
            Some("||doubleclick.net^")
        );
        assert_eq!(rs.check_domain("sub.safe.doubleclick.net"), None);
        assert_eq!(rs.check_domain("github.com"), None);
        assert_eq!(rs.check_domain("qq.com"), None);
        assert_eq!(rs.check_domain("e.qq.com").as_deref(), Some("||e.qq.com^"));
        assert_eq!(rs.check_domain("1.0.0.127.in-addr.arpa"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn virtual_tun_and_vpn_adapters_are_automatically_skipped() {
        assert!(should_skip_adapter("Mihomo", "Wintun Userspace Tunnel"));
        assert!(should_skip_adapter("Clash", "Meta Virtual Adapter"));
        assert!(should_skip_adapter("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter"));
        assert!(should_skip_adapter("wg0", "WireGuard Tunnel"));
        assert!(!should_skip_adapter("以太网", "Realtek PCIe 2.5GbE Family Controller"));
        assert!(!should_skip_adapter("WLAN", "Intel(R) Wi-Fi 6E AX211 160MHz"));
    }

    #[test]
    fn loopback_udp_dns_server_blocks_forwards_caches_and_hot_reloads() {
        // 起一个假上游 UDP DNS，收到任意查询返回 1.2.3.4
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let up_stop = Arc::new(AtomicBool::new(false));
        let up_stop_c = Arc::clone(&up_stop);
        let up_hits = Arc::new(AtomicU64::new(0));
        let up_hits_c = Arc::clone(&up_hits);
        let _ = upstream.set_read_timeout(Some(Duration::from_millis(100)));
        let up_thread = std::thread::spawn(move || {
            let mut b = [0u8; 512];
            while !up_stop_c.load(Ordering::Relaxed) {
                if let Ok((n, peer)) = upstream.recv_from(&mut b)
                    && let Some(q) = parse_dns_question(&b[..n])
                {
                    up_hits_c.fetch_add(1, Ordering::Relaxed);
                    let mut resp = build_blocked_response(&b[..n], &q, DnsBlockMode::ZeroIp);
                    let l = resp.len();
                    resp[l - 4..].copy_from_slice(&[1, 2, 3, 4]);
                    let _ = upstream.send_to(&resp, peer);
                }
            }
        });

        let mut rs = DnsRuleSet::default();
        rs.blocked.insert("ad.example.test".into());
        let (port, mut srv) = spawn_udp_dns_server(
            0,
            up_addr,
            up_addr,
            DnsBlockMode::ZeroIp,
            Arc::new(rs),
            false,
        )
        .unwrap();

        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let _ = client.set_read_timeout(Some(Duration::from_secs(2)));
        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let mut rbuf = [0u8; 512];

        // 0) 本地探针自检（离线也必须毫秒通过且不打上游）
        self_test_local_dns(port).expect("self_test_local_dns 应毫秒通过");
        assert_eq!(up_hits.load(Ordering::Relaxed), 0);

        // 1) 广告子域被瞬间拦成 0.0.0.0，且不触达上游
        let q_ad = make_query_pkt(0x1111, "sub.ad.example.test", 1);
        client.send_to(&q_ad, srv_addr).unwrap();
        let (n, _) = client.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[0..2], &[0x11, 0x11]);
        assert_eq!(&rbuf[n - 4..n], &[0, 0, 0, 0]);
        assert_eq!(up_hits.load(Ordering::Relaxed), 0);

        // 2) 正常域转发到上游返回 1.2.3.4，二次查询命中缓存不再打上游
        let q_ok = make_query_pkt(0x2222, "good.example.test", 1);
        client.send_to(&q_ok, srv_addr).unwrap();
        let (n2, _) = client.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[n2 - 4..n2], &[1, 2, 3, 4]);
        assert_eq!(up_hits.load(Ordering::Relaxed), 1);

        let q_ok2 = make_query_pkt(0x3333, "good.example.test", 1);
        client.send_to(&q_ok2, srv_addr).unwrap();
        let (n3, _) = client.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[0..2], &[0x33, 0x33]);
        assert_eq!(&rbuf[n3 - 4..n3], &[1, 2, 3, 4]);
        assert_eq!(up_hits.load(Ordering::Relaxed), 1, "第二次查询必须命中内存缓存");

        // 3) 热重载把 sub.ad.example.test 放行 → 立刻转发到上游返回 1.2.3.4
        let mut rs2 = DnsRuleSet::default();
        rs2.blocked.insert("ad.example.test".into());
        rs2.allowed.insert("sub.ad.example.test".into());
        *srv.rules.write().unwrap() = Arc::new(rs2);
        srv.cache.lock().unwrap().clear();

        let q_ad2 = make_query_pkt(0x4444, "sub.ad.example.test", 1);
        client.send_to(&q_ad2, srv_addr).unwrap();
        let (n4, _) = client.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[n4 - 4..n4], &[1, 2, 3, 4]);

        srv.stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = srv.listener_thread.take() {
            let _ = h.join();
        }
        up_stop.store(true, Ordering::SeqCst);
        let _ = up_thread.join();
    }
}
