//! 纯标准库轻量本地 DNS 广告过滤转发器（零 `tokio` / 零 `hickory` / 零代理冲突）。
//!
//! 架构特点：
//! - **毫秒级大规则库**：30 万+ 域名经后缀剪枝装入 `HashSet`，单次查表 <0.05ms，支持真后缀通配（`||doubleclick.net^` 自动覆盖全部子域名）；
//! - **彻底消除 Windows hosts 膨胀卡顿**：启用本地 DNS 模式时不往 `hosts` 塞十万行，Windows `Dnscache` / `getfqdn` 保持毫秒响应；
//! - **真实实时拦截计数**：逐条统计今日/本次/累计拦截广告请求数，保留最近 100 条被拦域名日志，支持一键「放行白名单」热重载零中断；
//! - **高安全网卡接管与崩溃自恢复**：仅接管物理/常规活动网卡（自动跳过 Mihomo/Clash/Wintun/WireGuard/WSL/Hyper-V 虚拟网卡），
//!   接管前先自检 `127.0.0.1:53` 连通并把每张网卡原始配置写入 `dns_backup.json`；退出/关闭或异常崩溃重启自动无损恢复。

use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::windows::io::{AsRawSocket, FromRawSocket, RawSocket};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, RwLock, TryLockError, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::proc_util::{unix_ms, unix_secs};

use super::hosts::{self, DnsUpstreamProtocol, HARD_SAFE_DOMAINS, HostsGuardConfig, parse_ad_rules};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DNS_WORKERS: usize = 8;
const DNS_CACHE_CAP: usize = 4096;
const DNS_CACHE_MIN_TTL_SECS: u64 = 5;
const DNS_CACHE_MAX_TTL_SECS: u64 = 300;
const DNS_UPSTREAM_TIMEOUT: Duration = Duration::from_millis(1800);
const DOH_UPSTREAM_BUDGET_MS: u32 = 2_000;
const DNS_TCP_IO_TIMEOUT: Duration = Duration::from_secs(2);
const DNS_TCP_POLL_SLICE: Duration = Duration::from_millis(100);
const DNS_TCP_MAX_CONNS: usize = 16;
const DNS_TCP_MAX_QUERIES_PER_CONN: usize = 8;
const MAX_UDP_PACKET: usize = 4096;
const MAX_TCP_PACKET: usize = 65535;
const STATS_FLUSH_INTERVAL: Duration = Duration::from_secs(5);
const HIGH_PORT_LOOPBACK_TIMEOUT: Duration = Duration::from_millis(150);
const SPORT53_BLOCK_ADVICE: &str = "本机高位 UDP 回环正常，但 UDP 源端口 53 回包被静默丢弃（常见于 UU 等游戏加速器或安全软件 WFP 过滤）。未接管系统 DNS 以防断网；建议切换‘Hosts 拦截模式’或‘仅监听 15353’。";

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
    /// 已启用但缓存/规则文件不可读或为空的来源 id（用于明确降级提示，绝不静默假装规则已加载）。
    pub degraded_sources: Vec<String>,
}

impl DnsRuleSet {
    /// 从全部启用规则源 + 用户自定义规则编译内存后缀表，并剪除已被父域覆盖的冗余子域以节省内存。
    /// 不可读/空白的已启用来源记入 degraded_sources；其余可用来源照常生效。
    pub fn compile(
        cfg: &HostsGuardConfig,
        filters_dir: &Path,
        extra_user_file: Option<&Path>,
    ) -> Self {
        let mut raw_blocked: HashSet<String> = HashSet::new();
        let mut allowed: HashSet<String> = HashSet::new();
        let mut degraded_sources: Vec<String> = Vec::new();

        for src in &cfg.sources {
            if !src.enabled {
                continue;
            }
            let text: Option<String> = if src.is_builtin_starter() {
                Some(hosts::BUILTIN_AD_DOMAINS.to_string())
            } else if src.is_remote() {
                match std::fs::read_to_string(hosts::cache_path_for_source(filters_dir, &src.id)) {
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
            degraded_sources,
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

    /// 命中拦截规则时返回 Some("||matched^")；放行返回 None。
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

// ── 3) 极简 4096 项 TTL 响应缓存（真实 TTL 递减 + CD/EDNS/DO 键 + 淘汰最旧 25%） ──

const CACHE_FLAG_CD: u8 = 0x01;
const CACHE_FLAG_EDNS: u8 = 0x02;
const CACHE_FLAG_DO: u8 = 0x04;

type DnsCacheKey = (String, u16, u16, u8);

/// 跳过 DNS 报文中前 count 条 Question 段，返回之后偏移。
fn skip_dns_questions(pkt: &[u8], mut pos: usize, qdcount: u16) -> Option<usize> {
    for _ in 0..qdcount {
        let (_, next) = decode_dns_name(pkt, pos).ok()?;
        pos = next.checked_add(4)?;
        if pos > pkt.len() {
            return None;
        }
    }
    Some(pos)
}

/// 解析查询包的缓存附加特征位（CD / EDNS0 OPT / DNSSEC DO），避免不同语义查询互相串缓存。
fn parse_query_cache_flags(pkt: &[u8]) -> u8 {
    if pkt.len() < 12 {
        return 0;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let mut out = if (flags & 0x0010) != 0 {
        CACHE_FLAG_CD
    } else {
        0
    };
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]);
    if arcount == 0 {
        return out;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]);
    let Some(mut pos) = skip_dns_questions(pkt, 12, qdcount) else {
        return out;
    };
    for _ in 0..ancount.saturating_add(nscount) {
        let Ok((_, next)) = decode_dns_name(pkt, pos) else {
            return out;
        };
        if next + 10 > pkt.len() {
            return out;
        }
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        pos = match next.checked_add(10).and_then(|p| p.checked_add(rdlen)) {
            Some(p) if p <= pkt.len() => p,
            _ => return out,
        };
    }
    for _ in 0..arcount {
        let Ok((_, next)) = decode_dns_name(pkt, pos) else {
            return out;
        };
        if next + 10 > pkt.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        if rtype == 41 {
            out |= CACHE_FLAG_EDNS;
            // OPT 记录的 TTL 字段第 3 字节最高位为 DO (DNSSEC OK)
            if (pkt[next + 6] & 0x80) != 0 {
                out |= CACHE_FLAG_DO;
            }
            break;
        }
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        pos = match next.checked_add(10).and_then(|p| p.checked_add(rdlen)) {
            Some(p) if p <= pkt.len() => p,
            _ => return out,
        };
    }
    out
}

fn cache_key_from_packet(pkt: &[u8], q: &DnsQuestion) -> DnsCacheKey {
    (
        q.qname.clone(),
        q.qtype,
        q.qclass,
        parse_query_cache_flags(pkt),
    )
}

/// 提取上游响应 Answer/Authority 段中全部非 OPT 记录的最小 TTL；返回 `Some(0)` 表示显式不可缓存。
fn extract_min_ttl(pkt: &[u8]) -> Option<u64> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]);
    let total_rr = ancount.saturating_add(nscount);
    if total_rr == 0 {
        return None;
    }
    let mut pos = skip_dns_questions(pkt, 12, qdcount)?;
    let mut min_ttl: Option<u64> = None;
    for _ in 0..total_rr {
        let (_, next) = decode_dns_name(pkt, pos).ok()?;
        if next + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let ttl = u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]])
            as u64;
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        pos = next.checked_add(10)?.checked_add(rdlen)?;
        if pos > pkt.len() {
            return None;
        }
        if rtype != 41 {
            min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
        }
    }
    min_ttl
}

/// 缓存命中回包时按已流逝秒数逐记录递减 Answer/Authority 段 TTL（未过期前至少回写 1 秒）。
fn rewrite_response_ttls(pkt: &mut [u8], elapsed_secs: u32) {
    if pkt.len() < 12 {
        return;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]);
    let Some(mut pos) = skip_dns_questions(pkt, 12, qdcount) else {
        return;
    };
    for _ in 0..ancount.saturating_add(nscount) {
        let Ok((_, next)) = decode_dns_name(pkt, pos) else {
            return;
        };
        if next + 10 > pkt.len() {
            return;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let end = match next.checked_add(10).and_then(|p| p.checked_add(rdlen)) {
            Some(p) if p <= pkt.len() => p,
            _ => return,
        };
        if rtype != 41 {
            let orig =
                u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
            let rem = orig.saturating_sub(elapsed_secs).max(1);
            pkt[next + 4..next + 8].copy_from_slice(&rem.to_be_bytes());
        }
        pos = end;
    }
}

struct CacheEntry {
    packet: Vec<u8>,
    inserted_at: Instant,
    expires_at: Instant,
}

#[derive(Default)]
struct DnsCache {
    map: HashMap<DnsCacheKey, CacheEntry>,
}

impl DnsCache {
    fn get_at(&mut self, key: &DnsCacheKey, req_id: u16, now: Instant) -> Option<Vec<u8>> {
        if let Some(entry) = self.map.get(key)
            && entry.expires_at > now
            && entry.packet.len() >= 12
        {
            let elapsed_secs = now
                .saturating_duration_since(entry.inserted_at)
                .as_secs()
                .min(u32::MAX as u64) as u32;
            let mut resp = entry.packet.clone();
            resp[0..2].copy_from_slice(&req_id.to_be_bytes());
            rewrite_response_ttls(&mut resp, elapsed_secs);
            return Some(resp);
        }
        self.map.remove(key);
        None
    }

    fn get(&mut self, key: &DnsCacheKey, req_id: u16) -> Option<Vec<u8>> {
        self.get_at(key, req_id, Instant::now())
    }

    fn insert_at(&mut self, key: DnsCacheKey, packet: Vec<u8>, ttl_secs: u64, now: Instant) {
        if ttl_secs == 0 {
            return;
        }
        if self.map.len() >= DNS_CACHE_CAP {
            self.map.retain(|_, v| v.expires_at > now);
            if self.map.len() >= DNS_CACHE_CAP {
                let mut order: Vec<(DnsCacheKey, Instant, Instant)> = self
                    .map
                    .iter()
                    .map(|(k, v)| (k.clone(), v.inserted_at, v.expires_at))
                    .collect();
                order.sort_by_key(|&(_, ins, exp)| (ins, exp));
                let evict_n = (self.map.len() / 4).max(1);
                for (old_key, _, _) in order.into_iter().take(evict_n) {
                    self.map.remove(&old_key);
                }
            }
        }
        let ttl = ttl_secs.clamp(DNS_CACHE_MIN_TTL_SECS, DNS_CACHE_MAX_TTL_SECS);
        self.map.insert(
            key,
            CacheEntry {
                packet,
                inserted_at: now,
                expires_at: now + Duration::from_secs(ttl),
            },
        );
    }

    fn insert(&mut self, key: DnsCacheKey, packet: Vec<u8>, ttl_secs: u64) {
        self.insert_at(key, packet, ttl_secs, Instant::now());
    }

    fn clear(&mut self) {
        self.map.clear();
    }
}
// ── 4) 网卡 DNS 备份、逐项核验恢复与可注入系统后端 ─────────────────────────

/// 本软件接管时写入网卡的唯一 DNS 值。
const TAKEOVER_DNS: &str = "127.0.0.1";
/// v2 备份格式：携带稳定网卡 GUID、实例令牌、进程 PID 与代次号；v1 旧备份仍可严格匹配读取。
pub const DNS_BACKUP_VERSION: u32 = 2;

/// 备份单张网卡的原始 IPv4 DNS 设置（区分 DHCP 与手动静态 DNS）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdapterDnsBackup {
    pub if_index: u32,
    pub name: String,
    /// 原始静态 IPv4 DNS 地址；若原为 DHCP 自动获取则 was_dhcp = true 且本列表为空。
    pub original_servers: Vec<String>,
    pub was_dhcp: bool,
    /// v2 稳定身份：Windows 接口 GUID（含花括号）；旧版 v1 备份为空，只能按 if_index+name 严格匹配。
    pub guid: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemDnsBackupFile {
    pub version: u32,
    pub saved_at_unix: i64,
    pub adapters: Vec<AdapterDnsBackup>,
    /// 写备份的 MemTide 实例令牌（仅本进程知道）；旧版为空。
    pub owner_token: String,
    /// 写备份的进程 PID：属主仍存活时，其他实例一律不得恢复/覆盖该备份。
    pub owner_pid: u32,
    /// 备份代次：同一实例每次新接管递增，旧任务不得恢复新代次备份。
    pub generation: u64,
}

/// 一次安全恢复结果的准确计数；pending_backup=true 表示仍有可重试备份留在磁盘。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DnsRestoreReport {
    pub restored: usize,
    pub failed: usize,
    pub pending_backup: bool,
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

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// 独占创建唯一临时文件（`create_new` + 原子递增序号），`sync_all` 后对 Windows 短暂句柄占用做最多 3 次 20ms `rename` 重试。
fn atomic_write_with_retry(
    path: &Path,
    tmp_prefix: &str,
    bytes: &[u8],
    label: &str,
) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败：{e}"))?;
    }
    let mut created: Option<(PathBuf, std::fs::File)> = None;
    let mut last_create_err: Option<std::io::Error> = None;
    for _ in 0..8 {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_file_name(format!(
            "{tmp_prefix}.{}.{}.{}.tmp",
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
                last_create_err = Some(e);
                continue;
            }
            Err(e) => return Err(format!("写{label}临时文件失败：{e}")),
        }
    }
    let Some((tmp, mut f)) = created else {
        return Err(format!(
            "创建{label}唯一临时文件失败：{}",
            last_create_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "重试次数耗尽".to_string())
        ));
    };
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("写{label}临时文件失败：{e}"));
    }
    drop(f);
    for attempt in 0..=3 {
        match std::fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(e)
                if attempt < 3
                    && matches!(e.raw_os_error(), Some(5) | Some(32) | Some(33)) =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(format!("原子保存{label}失败：{e}"));
            }
        }
    }
    let _ = std::fs::remove_file(&tmp);
    Err(format!("原子保存{label}失败：重试耗尽"))
}

pub fn save_backup_to_path(path: &Path, backup: &SystemDnsBackupFile) -> Result<(), String> {
    let json =
        serde_json::to_string_pretty(backup).map_err(|e| format!("序列化 DNS 备份失败：{e}"))?;
    atomic_write_with_retry(path, "dns_backup", json.as_bytes(), " DNS 备份")
}

/// 跨文件契约（纯只读 + 零 PowerShell）：非管理员模式下若存在孤儿 `dns_backup.json` 返回醒目中文危险提示。
fn pending_orphan_backup_warning_at(
    backup_path: Option<&Path>,
    elevated: bool,
    runtime_active: bool,
) -> Option<String> {
    if elevated || runtime_active {
        return None;
    }
    let path = backup_path?;
    if !path.is_file() {
        return None;
    }
    Some("检测到上次异常退出残留的 DNS 备份（dns_backup.json），当前为非管理员模式无法自动恢复；若上网异常，请以管理员身份重启 MemTide 自动恢复或点击「提权运行」。".to_string())
}

pub fn pending_orphan_backup_warning() -> Option<String> {
    let path = dns_backup_path();
    let elevated = crate::sysinfo::is_elevated();
    let runtime_active = runtime_peek().is_some();
    pending_orphan_backup_warning_at(path.as_deref(), elevated, runtime_active)
}

/// 跨文件契约（纯字符串判断）：识别回环 UDP 源端口 53 被静默丢弃 / `client_no_reply` / `10060` 语义。
pub fn is_loopback_sport53_blocked_error(err_msg: &str) -> bool {
    let lower = err_msg.to_ascii_lowercase();
    lower.contains("loopback_sport53_blocked=true")
        || lower.contains("client_no_reply")
        || lower.contains("noreply")
        || err_msg.contains("10060")
}

/// 纯技术、无品牌猜测的 WinSock 错误码中文诊断提示。
fn win_sock_hint(raw_os_error: Option<i32>) -> Option<&'static str> {
    match raw_os_error {
        Some(10013) => Some("权限、策略或防火墙拒绝访问（WSAEACCES 10013）"),
        Some(10048) => Some("地址或端口已被占用（WSAEADDRINUSE 10048）"),
        Some(10054) => Some("对端不可达或连接被重置（WSAECONNRESET 10054）"),
        Some(10060) => Some("等待回包超时（WSAETIMEDOUT 10060）"),
        Some(10040) => Some("数据包超出接收缓冲区大小（WSAEMSGSIZE 10040）"),
        _ => None,
    }
}

fn format_probe_recv_error(err: &std::io::Error) -> String {
    let code = err.raw_os_error();
    match win_sock_hint(code) {
        Some(hint) => format!("{err}；诊断：{hint}"),
        None => err.to_string(),
    }
}

// ── WinSock 原生辅助（零新增 Cargo 依赖：SO_EXCLUSIVEADDRUSE + SIO_UDP_CONNRESET） ──

const WS_SOL_SOCKET: i32 = 0xFFFF;
const WS_SO_EXCLUSIVEADDRUSE: i32 = !0x0004;
const WS_SO_ERROR: i32 = 0x1007;
const WS_SIO_UDP_CONNRESET: u32 = 0x9800_000C;
const WS_FIONBIO: i32 = 0x8004_667Eu32 as i32;
const WS_WSAEWOULDBLOCK: i32 = 10035;
const WS_WSAEISCONN: i32 = 10056;
const WS_AF_INET: i32 = 2;
const WS_AF_INET6: i32 = 23;
const WS_SOCK_DGRAM: i32 = 2;
const WS_SOCK_STREAM: i32 = 1;
const WS_IPPROTO_UDP: i32 = 17;
const WS_IPPROTO_TCP: i32 = 6;
const WS_INVALID_SOCKET: usize = !0usize;
const WS_SOCKET_ERROR: i32 = -1;

#[repr(C)]
struct WinSockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

#[repr(C)]
struct WinSockAddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

#[repr(C)]
struct WinFdSetOne {
    fd_count: u32,
    fd_array: [usize; 1],
}

#[repr(C)]
struct WinTimeVal {
    tv_sec: i32,
    tv_usec: i32,
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAStartup(w_version_requested: u16, lp_wsa_data: *mut u8) -> i32;
    fn socket(af: i32, kind: i32, protocol: i32) -> usize;
    fn bind(s: usize, name: *const u8, namelen: i32) -> i32;
    fn connect(s: usize, name: *const u8, namelen: i32) -> i32;
    fn listen(s: usize, backlog: i32) -> i32;
    fn ioctlsocket(s: usize, cmd: i32, argp: *mut u32) -> i32;
    fn select(
        nfds: i32,
        readfds: *mut WinFdSetOne,
        writefds: *mut WinFdSetOne,
        exceptfds: *mut WinFdSetOne,
        timeout: *const WinTimeVal,
    ) -> i32;
    fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    fn getsockopt(s: usize, level: i32, optname: i32, optval: *mut u8, optlen: *mut i32) -> i32;
    fn closesocket(s: usize) -> i32;
    fn WSAGetLastError() -> i32;
    fn WSAIoctl(
        s: usize,
        dw_io_control_code: u32,
        lpv_in_buffer: *const u8,
        cb_in_buffer: u32,
        lpv_out_buffer: *mut u8,
        cb_out_buffer: u32,
        lpcb_bytes_returned: *mut u32,
        lp_overlapped: *mut u8,
        lp_completion_routine: usize,
    ) -> i32;
}

static WSA_INIT: OnceLock<Result<(), i32>> = OnceLock::new();
static CONNRESET_WARN_SEQ: AtomicU64 = AtomicU64::new(0);

fn ensure_wsa_started() -> std::io::Result<()> {
    let res = *WSA_INIT.get_or_init(|| {
        let mut data = [0u64; 64]; // 512B, 8B 对齐，足以容纳 x64 WSADATA
        // SAFETY: 栈上足够大的可写 WSADATA 缓冲，仅初始化进程 Winsock 引用计数。
        let rc = unsafe { WSAStartup(0x0202, data.as_mut_ptr() as *mut u8) };
        if rc == 0 { Ok(()) } else { Err(rc) }
    });
    res.map_err(std::io::Error::from_raw_os_error)
}

struct RawSocketGuard(usize);

impl RawSocketGuard {
    fn into_raw(self) -> usize {
        let raw = self.0;
        std::mem::forget(self);
        raw
    }
}

impl Drop for RawSocketGuard {
    fn drop(&mut self) {
        if self.0 != WS_INVALID_SOCKET {
            // SAFETY: 尚未转移所有权的本函数新建 socket 句柄，关闭一次。
            unsafe {
                closesocket(self.0);
            }
        }
    }
}

fn disable_udp_connreset_raw(raw: usize) -> Result<(), i32> {
    let enable: i32 = 0; // FALSE: 关闭 ICMP Port Unreachable 触发的假 10054
    let mut bytes_returned: u32 = 0;
    // SAFETY: 传入有效 socket 句柄与栈上 4B BOOL 输入缓冲、4B bytes_returned 输出缓冲。
    let rc = unsafe {
        WSAIoctl(
            raw,
            WS_SIO_UDP_CONNRESET,
            (&enable as *const i32) as *const u8,
            std::mem::size_of::<i32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        // SAFETY: 无参数查询当前线程最后一次 Winsock 错误码。
        Err(unsafe { WSAGetLastError() })
    }
}

/// 关闭 Windows UDP `SIO_UDP_CONNRESET`；失败仅低频告警，绝不阻断套接字创建。
fn log_warn(msg: &str) {
    crate::log::info(&format!("WARN {msg}"));
}

fn disable_udp_connreset(sock: &UdpSocket) {
    if let Err(code) = disable_udp_connreset_raw(sock.as_raw_socket() as usize) {
        let n = CONNRESET_WARN_SEQ.fetch_add(1, Ordering::Relaxed);
        if n < 3 || n.is_multiple_of(1000) {
            log_warn(&format!(
                "dns stage=udp_connreset result=warn os_err={code} count={}",
                n + 1
            ));
        }
    }
}

fn set_exclusive_addr_use_raw(raw: usize) -> std::io::Result<()> {
    let one: i32 = 1;
    // SAFETY: 有效未绑定 socket 句柄与栈上 4B BOOL 值。
    let rc = unsafe {
        setsockopt(
            raw,
            WS_SOL_SOCKET,
            WS_SO_EXCLUSIVEADDRUSE,
            (&one as *const i32) as *const u8,
            std::mem::size_of::<i32>() as i32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        // SAFETY: 无参数查询 Winsock 错误码。
        Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
    }
}

#[cfg(test)]
fn query_exclusive_addr_use_raw(raw: usize) -> std::io::Result<i32> {
    let mut val: i32 = 0;
    let mut len: i32 = std::mem::size_of::<i32>() as i32;
    // SAFETY: 有效 socket 句柄与栈上 4B 输出缓冲。
    let rc = unsafe {
        getsockopt(
            raw,
            WS_SOL_SOCKET,
            WS_SO_EXCLUSIVEADDRUSE,
            (&mut val as *mut i32) as *mut u8,
            &mut len,
        )
    };
    if rc == 0 {
        Ok(val)
    } else {
        // SAFETY: 无参数查询 Winsock 错误码。
        Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
    }
}

fn make_sockaddr_in(addr: SocketAddrV4) -> WinSockAddrIn {
    WinSockAddrIn {
        sin_family: WS_AF_INET as u16,
        sin_port: addr.port().to_be(),
        sin_addr: addr.ip().octets(),
        sin_zero: [0u8; 8],
    }
}

/// 先创建未绑定 UDP socket → 显式设置 `SO_EXCLUSIVEADDRUSE=1`（禁用 `SO_REUSEADDR`）→ 关 `SIO_UDP_CONNRESET` → bind。
fn bind_exclusive_udp_v4(addr: SocketAddrV4) -> std::io::Result<UdpSocket> {
    ensure_wsa_started()?;
    // SAFETY: 标准 Winsock socket 创建，返回值立即交由 RAII guard 托管。
    let raw = unsafe { socket(WS_AF_INET, WS_SOCK_DGRAM, WS_IPPROTO_UDP) };
    if raw == WS_INVALID_SOCKET {
        return Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    let guard = RawSocketGuard(raw);
    set_exclusive_addr_use_raw(guard.0)?;
    if let Err(code) = disable_udp_connreset_raw(guard.0) {
        let n = CONNRESET_WARN_SEQ.fetch_add(1, Ordering::Relaxed);
        if n < 3 || n.is_multiple_of(1000) {
            log_warn(&format!(
                "dns stage=udp_connreset result=warn os_err={code} count={}",
                n + 1
            ));
        }
    }
    let sin = make_sockaddr_in(addr);
    // SAFETY: `sin` 为 16B 栈上有效 `sockaddr_in`。
    let rc = unsafe {
        bind(
            guard.0,
            (&sin as *const WinSockAddrIn) as *const u8,
            std::mem::size_of::<WinSockAddrIn>() as i32,
        )
    };
    if rc == WS_SOCKET_ERROR {
        return Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    // SAFETY: `guard.into_raw()` 为已成功绑定的独占 Winsock UDP 句柄，所有权唯一转移给 `UdpSocket`。
    Ok(unsafe { UdpSocket::from_raw_socket(guard.into_raw() as RawSocket) })
}

/// 先创建未绑定 TCP socket → 显式设置 `SO_EXCLUSIVEADDRUSE=1` → bind → listen。
fn bind_exclusive_tcp_v4(addr: SocketAddrV4, backlog: i32) -> std::io::Result<TcpListener> {
    ensure_wsa_started()?;
    // SAFETY: 标准 Winsock socket 创建，返回值立即交由 RAII guard 托管。
    let raw = unsafe { socket(WS_AF_INET, WS_SOCK_STREAM, WS_IPPROTO_TCP) };
    if raw == WS_INVALID_SOCKET {
        return Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    let guard = RawSocketGuard(raw);
    set_exclusive_addr_use_raw(guard.0)?;
    let sin = make_sockaddr_in(addr);
    // SAFETY: `sin` 为 16B 栈上有效 `sockaddr_in`。
    let rc = unsafe {
        bind(
            guard.0,
            (&sin as *const WinSockAddrIn) as *const u8,
            std::mem::size_of::<WinSockAddrIn>() as i32,
        )
    };
    if rc == WS_SOCKET_ERROR {
        return Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    // SAFETY: 有效已绑定 TCP socket。
    let lrc = unsafe { listen(guard.0, backlog) };
    if lrc == WS_SOCKET_ERROR {
        return Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    // SAFETY: `guard.into_raw()` 为已成功监听的独占 Winsock TCP 句柄，所有权唯一转移给 `TcpListener`。
    Ok(unsafe { TcpListener::from_raw_socket(guard.into_raw() as RawSocket) })
}

/// 可按 `stop_flag` 分段中断的 TCP 连接（100ms 切片 `select` 轮询，支持 IPv4/IPv6，防止停服被黑洞上游拖死）。
fn connect_tcp_cancellable(
    target: SocketAddr,
    stop_flag: &AtomicBool,
    timeout: Duration,
) -> std::io::Result<TcpStream> {
    if stop_flag.load(Ordering::Relaxed) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "TCP 连接已随停服中断",
        ));
    }
    ensure_wsa_started()?;
    let af = if target.is_ipv4() {
        WS_AF_INET
    } else {
        WS_AF_INET6
    };
    // SAFETY: 标准 Winsock 非阻塞 socket 创建，立即交给 RAII 守卫托管。
    let raw = unsafe { socket(af, WS_SOCK_STREAM, WS_IPPROTO_TCP) };
    if raw == WS_INVALID_SOCKET {
        return Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    let guard = RawSocketGuard(raw);
    let mut nonblock: u32 = 1;
    // SAFETY: 有效 socket 句柄与栈上 4B 非阻塞开关。
    if unsafe { ioctlsocket(guard.0, WS_FIONBIO, &mut nonblock) } == WS_SOCKET_ERROR {
        return Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    let crc = match target {
        SocketAddr::V4(v4) => {
            let sin = make_sockaddr_in(v4);
            // SAFETY: 16B 有效 IPv4 `sockaddr_in`。
            unsafe {
                connect(
                    guard.0,
                    (&sin as *const WinSockAddrIn) as *const u8,
                    std::mem::size_of::<WinSockAddrIn>() as i32,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sin6 = WinSockAddrIn6 {
                sin6_family: WS_AF_INET6 as u16,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: v6.ip().octets(),
                sin6_scope_id: v6.scope_id(),
            };
            // SAFETY: 28B 有效 IPv6 `sockaddr_in6`。
            unsafe {
                connect(
                    guard.0,
                    (&sin6 as *const WinSockAddrIn6) as *const u8,
                    std::mem::size_of::<WinSockAddrIn6>() as i32,
                )
            }
        }
    };
    if crc == WS_SOCKET_ERROR {
        // SAFETY: 立即读取当前线程 connect 错误码。
        let err = unsafe { WSAGetLastError() };
        if err != WS_WSAEWOULDBLOCK && err != WS_WSAEISCONN {
            return Err(std::io::Error::from_raw_os_error(err));
        }
        if err == WS_WSAEWOULDBLOCK {
            let deadline = deadline_from_budget(timeout);
            loop {
                if stop_flag.load(Ordering::Relaxed) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "TCP 连接已随停服中断",
                    ));
                }
                let rem = remaining_budget(deadline);
                if rem.is_zero() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "TCP 连接超时",
                    ));
                }
                let slice = rem.min(DNS_TCP_POLL_SLICE);
                let tv = WinTimeVal {
                    tv_sec: 0,
                    tv_usec: (slice.as_micros().max(1000)) as i32,
                };
                let mut writefds = WinFdSetOne {
                    fd_count: 1,
                    fd_array: [guard.0],
                };
                let mut exceptfds = WinFdSetOne {
                    fd_count: 1,
                    fd_array: [guard.0],
                };
                // SAFETY: 两个仅含 1 个有效 socket 句柄的 `fd_set` 与有效 `timeval`。
                let sr = unsafe {
                    select(
                        0,
                        std::ptr::null_mut(),
                        &mut writefds,
                        &mut exceptfds,
                        &tv,
                    )
                };
                if sr == WS_SOCKET_ERROR {
                    return Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
                }
                if sr == 0 {
                    continue;
                }
                let mut so_err: i32 = 0;
                let mut opt_len: i32 = std::mem::size_of::<i32>() as i32;
                // SAFETY: 查询本 socket 异步连接终态错误码。
                let grc = unsafe {
                    getsockopt(
                        guard.0,
                        WS_SOL_SOCKET,
                        WS_SO_ERROR,
                        (&mut so_err as *mut i32) as *mut u8,
                        &mut opt_len,
                    )
                };
                if grc == WS_SOCKET_ERROR {
                    return Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
                }
                if so_err != 0 {
                    return Err(std::io::Error::from_raw_os_error(so_err));
                }
                break;
            }
        }
    }
    let mut blocking: u32 = 0;
    // SAFETY: 恢复阻塞模式后移交标准 `TcpStream`。
    if unsafe { ioctlsocket(guard.0, WS_FIONBIO, &mut blocking) } == WS_SOCKET_ERROR {
        return Err(std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    // SAFETY: `guard.into_raw()` 为已连接的阻塞 TCP 句柄，所有权唯一移交给 `TcpStream`。
    Ok(unsafe { TcpStream::from_raw_socket(guard.into_raw() as RawSocket) })
}

/// 单次后端调用（枚举 / 写入 / 核验）在剩余总预算内的超时上限；实际超时取剩余总预算与本值较小者。
/// 注意：这不是绝对墙钟硬保证：进程创建/kill/try_wait/文件与系统调用不可强中断，且超时后最多再额外等待
/// PS_KILL_REAP_GRACE 确认退出；对外文案只陈述实际等待与是否确认退出，不得假报已终止。
const BACKEND_CALL_TIMEOUT: Duration = Duration::from_millis(10_000);
/// 单次接管允许改写的活动物理网卡上限（控制接管 + 回滚的耗时上界；恢复侧不受此限，最多 32 条备份）。
const MAX_TAKEOVER_ADAPTERS: usize = 8;
/// 单个备份文件允许的最大条目数（恢复按总截止时间分轮推进，32 条可跨多次调用重试完成）。
const MAX_BACKUP_ADAPTERS: usize = 32;

/// 无预算旧入口的默认总预算：一次完整调用共用同一个 Instant 截止时间。
pub const DNS_START_BUDGET: Duration = Duration::from_secs(60);
pub const DNS_RESTORE_BUDGET: Duration = Duration::from_secs(20);
pub const DNS_STOP_BUDGET: Duration = Duration::from_secs(15);
pub const DNS_ORPHAN_RECOVERY_BUDGET: Duration = Duration::from_secs(15);

fn deadline_from_budget(budget: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(budget)
        .unwrap_or_else(|| now + Duration::from_secs(24 * 3600))
}

fn remaining_budget(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// 单次后端调用的实际超时：既不超过剩余总预算，也不超过单次上限；预算为 0 返回 None（不得再调用后端）。
fn backend_timeout(deadline: Instant) -> Option<Duration> {
    let rem = remaining_budget(deadline);
    if rem.is_zero() {
        None
    } else {
        Some(rem.min(BACKEND_CALL_TIMEOUT))
    }
}

static PS_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
/// 真实 PowerShell 子进程在超时/查询失败后未能确认退出时，保存其 `Child` 句柄以便后续 `try_wait()` 复查：
/// 若仍存活或查询失败则继续保持 fail-closed；若已真实退出则自动解除保守闸并记日志。
/// `PS_EXIT_UNCONFIRMED_STICKY` 仅在没有可跟踪 OS 句柄的极端路径作兜底。
static PS_UNCONFIRMED_CHILDREN: OnceLock<Mutex<Vec<(u32, std::process::Child)>>> = OnceLock::new();
static PS_EXIT_UNCONFIRMED_STICKY: AtomicBool = AtomicBool::new(false);
const PS_OUTPUT_CAP_BYTES: usize = 64 * 1024;
const PS_POLL_INTERVAL: Duration = Duration::from_millis(5);
/// 超时或 try_wait 查询失败后，在已请求 kill 之外允许用 try_wait 确认退出的**额外**等待上限。
/// 这是总预算之外的收尾余量（每次进入收尾的调用最多额外等待该值，另加不可强中断的系统调用自身耗时）；
/// 绝不调用无界 Child::wait；仍未确认退出时如实返回“可能仍在运行”，由上层保守保留备份。
const PS_KILL_REAP_GRACE: Duration = Duration::from_millis(150);

fn unconfirmed_children_cell() -> &'static Mutex<Vec<(u32, std::process::Child)>> {
    PS_UNCONFIRMED_CHILDREN.get_or_init(|| Mutex::new(Vec::new()))
}

fn recheck_unconfirmed_children_with_log(
    children: &mut Vec<(u32, std::process::Child)>,
    mut on_log: impl FnMut(&str),
) -> usize {
    let mut exited = 0usize;
    children.retain_mut(|(pid, child)| match child.try_wait() {
        Ok(Some(st)) => {
            exited += 1;
            on_log(&format!(
                "dns stage=ps_exit_reconfirmed pid={pid} success={}",
                st.success()
            ));
            false
        }
        Ok(None) => true,
        Err(e) => {
            on_log(&format!(
                "WARN dns stage=ps_exit_recheck_err pid={pid} err={e}"
            ));
            true
        }
    });
    exited
}

fn real_exit_unconfirmed() -> bool {
    if PS_EXIT_UNCONFIRMED_STICKY.load(Ordering::SeqCst) {
        return true;
    }
    let Some(cell) = PS_UNCONFIRMED_CHILDREN.get() else {
        return false;
    };
    let mut list = cell.lock().unwrap_or_else(|e| e.into_inner());
    if list.is_empty() {
        return false;
    }
    let _ = recheck_unconfirmed_children_with_log(&mut list, |line| {
        crate::log::info(line);
    });
    !list.is_empty()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PsExit {
    success: bool,
}

/// 可注入的受限子进程句柄：只暴露有界必需的 try_wait / kill；不提供无界 wait。
trait PsChildHandle {
    fn try_wait(&mut self) -> std::io::Result<Option<PsExit>>;
    fn kill(&mut self) -> std::io::Result<()>;
    fn into_os_child(self: Box<Self>) -> Option<std::process::Child> {
        None
    }
}

struct RealPsChild(std::process::Child);

impl PsChildHandle for RealPsChild {
    fn try_wait(&mut self) -> std::io::Result<Option<PsExit>> {
        self.0.try_wait().map(|o| {
            o.map(|st| PsExit {
                success: st.success(),
            })
        })
    }

    fn kill(&mut self) -> std::io::Result<()> {
        self.0.kill()
    }

    fn into_os_child(self: Box<Self>) -> Option<std::process::Child> {
        Some(self.0)
    }
}

#[derive(Debug)]
struct PsRun {
    /// 在截止时间之前且无查询错误地观察到退出（只有这种情况才可采用输出/退出码）。
    completed: bool,
    /// 最后一次 try_wait 确认到的退出状态（含收尾确认阶段）；None 表示始终未确认。
    exit: Option<PsExit>,
    timed_out: bool,
    query_error: Option<String>,
    kill_attempted: bool,
    kill_error: Option<String>,
    poll_elapsed: Duration,
    reap_elapsed: Duration,
    total_elapsed: Duration,
    /// 收尾后仍未确认退出：子进程可能仍在运行，不得声称已终止/已回收。
    unconfirmed_exit: bool,
}

#[derive(Debug)]
struct PsCommandOutcome {
    result: Result<String, String>,
    unconfirmed_exit: bool,
    unconfirmed_child: Option<std::process::Child>,
}

/// 监督子进程直到退出、超时或 try_wait 查询失败；任何路径都不调用无界 wait。
/// 超时/查询失败时尝试 kill 一次，再用 PS_KILL_REAP_GRACE 内有界的 try_wait 确认；
/// kill 失败或确认窗口耗尽仍未退出时 unconfirmed_exit=true（如实报告“可能仍在运行”）。
fn supervise_ps_child(child: &mut dyn PsChildHandle, deadline: Instant, started: Instant) -> PsRun {
    let poll_started = Instant::now();
    let mut timed_out = false;
    let mut query_error: Option<String> = None;
    let mut exit: Option<PsExit> = None;
    let mut completed = false;
    loop {
        if deadline.saturating_duration_since(Instant::now()).is_zero() {
            timed_out = true;
            break;
        }
        match child.try_wait() {
            Ok(Some(st)) => {
                exit = Some(st);
                completed = true;
                break;
            }
            Ok(None) => {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    timed_out = true;
                    break;
                }
                std::thread::sleep(rem.min(PS_POLL_INTERVAL));
            }
            Err(e) => {
                // 查询失败不等于退出成功或已终止：立即进入有界收尾并如实保留错误。
                query_error = Some(e.to_string());
                break;
            }
        }
    }
    let poll_elapsed = poll_started.elapsed();
    let mut kill_attempted = false;
    let mut kill_error: Option<String> = None;
    let mut reap_elapsed = Duration::ZERO;
    let mut unconfirmed_exit = false;
    if !completed {
        kill_attempted = true;
        let reap_started = Instant::now();
        if let Err(e) = child.kill() {
            kill_error = Some(e.to_string());
        }
        let reap_deadline = Instant::now()
            .checked_add(PS_KILL_REAP_GRACE)
            .unwrap_or_else(Instant::now);
        loop {
            match child.try_wait() {
                Ok(Some(st)) => {
                    exit = Some(st);
                    break;
                }
                Ok(None) => {}
                Err(e) => {
                    if query_error.is_none() {
                        query_error = Some(e.to_string());
                    }
                }
            }
            let rem = reap_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            std::thread::sleep(rem.min(PS_POLL_INTERVAL));
        }
        reap_elapsed = reap_started.elapsed();
        unconfirmed_exit = exit.is_none();
    }
    PsRun {
        completed,
        exit,
        timed_out,
        query_error,
        kill_attempted,
        kill_error,
        poll_elapsed,
        reap_elapsed,
        total_elapsed: started.elapsed(),
        unconfirmed_exit,
    }
}

fn format_ps_supervision_failure(
    timeout: Duration,
    run: &PsRun,
    spawn_elapsed: Duration,
) -> String {
    let why = if run.timed_out {
        match &run.query_error {
            Some(q) => format!(
                "超时（本次调用预算 {} ms）；确认阶段查询失败：{q}",
                timeout.as_millis()
            ),
            None => format!("超时（本次调用预算 {} ms）", timeout.as_millis()),
        }
    } else if let Some(q) = &run.query_error {
        format!("等待子进程状态失败：{q}")
    } else {
        "未能获得子进程退出状态".to_string()
    };
    let kill_txt = if !run.kill_attempted {
        "未尝试终止".to_string()
    } else if let Some(e) = &run.kill_error {
        format!("终止请求(kill)失败：{e}")
    } else {
        "已请求终止(kill 返回成功)".to_string()
    };
    let exit_txt = if run.exit.is_some() {
        "随后 try_wait 确认子进程已退出（未调用无界 wait）".to_string()
    } else {
        format!(
            "在额外 {} ms 确认等待内仍未能确认子进程退出，子进程可能仍在运行、系统资源未确认回收；本次结果不声称已终止",
            PS_KILL_REAP_GRACE.as_millis()
        )
    };
    format!(
        "调用 PowerShell {why}；{kill_txt}；{exit_txt}。实际等待：从开始计时共 {} ms（其中创建进程约 {} ms、进入收尾前查询等待 {} ms、终止后确认等待 {} ms）；本次不复用输出、不视作成功，原始备份与核验状态保持保守；捕获文件仅尽力尝试清理",
        run.total_elapsed.as_millis(),
        spawn_elapsed.as_millis(),
        run.poll_elapsed.as_millis(),
        run.reap_elapsed.as_millis()
    )
}

fn read_capped_utf8(path: &Path, cap: usize) -> String {
    let Ok(mut f) = std::fs::File::open(path) else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = std::io::Read::by_ref(&mut f)
        .take(cap as u64)
        .read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

/// 可注入 spawner 的 PowerShell 执行器：deadline 在任何捕获文件创建与进程创建之前建立；
/// 进程创建、kill、try_wait 等系统调用本身不可强中断（实际耗时计入 total_elapsed）。
fn execute_ps_script_with_spawner<F>(
    script: &str,
    timeout: Duration,
    spawner: F,
) -> PsCommandOutcome
where
    F: FnOnce(&str, std::fs::File, std::fs::File) -> std::io::Result<Box<dyn PsChildHandle>>,
{
    if timeout.is_zero() {
        return PsCommandOutcome {
            result: Err("PowerShell 调用超出剩余时间预算（0 ms），未启动进程".to_string()),
            unconfirmed_exit: false,
            unconfirmed_child: None,
        };
    }
    let started = Instant::now();
    let deadline = started
        .checked_add(timeout)
        .unwrap_or_else(|| started + Duration::from_secs(24 * 3600));
    // 显式切 UTF-8 输出编码，避免中文 Windows 默认 CP936/GBK 导致网卡名（如“以太网”）乱码。
    let full = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; {script}"
    );
    let mut created: Option<(PathBuf, std::fs::File, PathBuf, std::fs::File)> = None;
    let mut last_err: Option<String> = None;
    for _ in 0..8 {
        let seq = PS_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("memtide_ps_{}_{}", std::process::id(), seq));
        let out_path = base.with_extension("out");
        let err_path = base.with_extension("err");
        let out_file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out_path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e.to_string());
                continue;
            }
            Err(e) => {
                return PsCommandOutcome {
                    result: Err(format!("创建 PowerShell 输出捕获文件失败：{e}")),
                    unconfirmed_exit: false,
                    unconfirmed_child: None,
                };
            }
        };
        let err_file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&err_path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                drop(out_file);
                let _ = std::fs::remove_file(&out_path);
                last_err = Some(e.to_string());
                continue;
            }
            Err(e) => {
                drop(out_file);
                let _ = std::fs::remove_file(&out_path);
                return PsCommandOutcome {
                    result: Err(format!("创建 PowerShell 错误捕获文件失败：{e}")),
                    unconfirmed_exit: false,
                    unconfirmed_child: None,
                };
            }
        };
        created = Some((out_path, out_file, err_path, err_file));
        break;
    }
    let Some((out_path, out_file, err_path, err_file)) = created else {
        return PsCommandOutcome {
            result: Err(format!(
                "创建 PowerShell 唯一捕获文件失败：{}",
                last_err.unwrap_or_else(|| "重试耗尽".to_string())
            )),
            unconfirmed_exit: false,
            unconfirmed_child: None,
        };
    };
    if remaining_budget(deadline).is_zero() {
        let _ = std::fs::remove_file(&out_path);
        let _ = std::fs::remove_file(&err_path);
        return PsCommandOutcome {
            result: Err(format!(
                "PowerShell 调用在创建进程前预算已耗尽（预算 {} ms，捕获文件准备已用 {} ms），未启动进程",
                timeout.as_millis(),
                started.elapsed().as_millis()
            )),
            unconfirmed_exit: false,
            unconfirmed_child: None,
        };
    }
    let spawn_started = Instant::now();
    let spawn_res = spawner(&full, out_file, err_file);
    let spawn_elapsed = spawn_started.elapsed();
    let mut child = match spawn_res {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&out_path);
            let _ = std::fs::remove_file(&err_path);
            return PsCommandOutcome {
                result: Err(format!(
                    "调用 PowerShell 失败：{e}（创建进程等待约 {} ms）",
                    spawn_elapsed.as_millis()
                )),
                unconfirmed_exit: false,
                unconfirmed_child: None,
            };
        }
    };
    let run = supervise_ps_child(&mut *child, deadline, started);
    let unconfirmed_exit = run.unconfirmed_exit;
    // 未确认退出的真实 OS 子进程保留句柄供后续 try_wait() 复查；不调用无界 wait。
    let unconfirmed_child = if unconfirmed_exit {
        child.into_os_child()
    } else {
        drop(child);
        None
    };
    let stdout = read_capped_utf8(&out_path, PS_OUTPUT_CAP_BYTES);
    let stderr = read_capped_utf8(&err_path, PS_OUTPUT_CAP_BYTES);
    let _ = std::fs::remove_file(&out_path);
    let _ = std::fs::remove_file(&err_path);
    let result = if run.completed {
        if let Some(exit) = run.exit {
            if exit.success {
                Ok(stdout)
            } else {
                let err = stderr.trim().to_string();
                let so = stdout.trim().to_string();
                Err(if !err.is_empty() { err } else { so })
            }
        } else {
            Err(format_ps_supervision_failure(timeout, &run, spawn_elapsed))
        }
    } else {
        Err(format_ps_supervision_failure(timeout, &run, spawn_elapsed))
    };
    PsCommandOutcome {
        result,
        unconfirmed_exit,
        unconfirmed_child,
    }
}

fn spawn_real_hidden_powershell(
    full: &str,
    out_file: std::fs::File,
    err_file: std::fs::File,
) -> std::io::Result<Box<dyn PsChildHandle>> {
    let child = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            full,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file))
        .spawn()?;
    Ok(Box::new(RealPsChild(child)))
}

/// 有界执行 PowerShell：stdout/stderr 走独立临时捕获文件（无管道读线程、无 join 死等）。
/// deadline 在捕获文件与进程创建之前建立，包含 spawn 自身耗时；超时/查询失败只做一次 kill 与至多 PS_KILL_REAP_GRACE 的 try_wait 确认，
/// 不调用无界 wait，不假报“已终止并回收”。确认未退出时置位 PS_EXIT_UNCONFIRMED（保守闸，后续不再写网卡/删备份）。
/// 不可强中断边界：CreateProcess/spawn、kill、try_wait、文件 IO 等系统调用无法被强制打断；本函数只保证逻辑上的有界轮询与不无界等待，
/// 不承诺绝对墙钟上界（实际耗时=预算内等待+最多一次 PS_KILL_REAP_GRACE+不可中断系统调用耗时）。
fn run_hidden_powershell(script: &str, timeout: Duration) -> Result<String, String> {
    let out = execute_ps_script_with_spawner(script, timeout, spawn_real_hidden_powershell);
    if out.unconfirmed_exit {
        if let Some(child) = out.unconfirmed_child {
            let pid = child.id();
            log_warn(&format!("dns stage=ps_exit_unconfirmed pid={pid} tracked=true"));
            unconfirmed_children_cell()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((pid, child));
        } else {
            PS_EXIT_UNCONFIRMED_STICKY.store(true, Ordering::SeqCst);
        }
    }
    out.result
}

static INSTANCE_TOKEN: OnceLock<String> = OnceLock::new();
static GENERATION_SEQ: AtomicU64 = AtomicU64::new(1);
static PROBE_SEQ: AtomicU32 = AtomicU32::new(0x4D54);

fn instance_token() -> &'static str {
    INSTANCE_TOKEN.get_or_init(|| format!("mt-{}-{}", std::process::id(), unix_ms()))
}

fn next_generation() -> u64 {
    GENERATION_SEQ.fetch_add(1, Ordering::SeqCst)
}

/// 恢复目标：接管值 / 恢复自动获取 / 恢复原始静态列表。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsTarget {
    Takeover,
    Automatic,
    Static(Vec<String>),
}

/// 当前网卡快照（枚举结果，不是备份）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterSnapshot {
    pub guid: String,
    pub if_index: u32,
    pub name: String,
    pub description: String,
    pub is_up: bool,
    pub servers: Vec<String>,
    pub static_servers: Vec<String>,
    /// 操作系统网卡能力报告：HardwareInterface（None=缺失/未知，绝不当作物理）。
    pub hardware_interface: Option<bool>,
    /// 操作系统网卡能力报告：Virtual（None=缺失/未知，绝不当作非虚拟）。
    pub virtual_adapter: Option<bool>,
}

fn normalize_servers(list: &[String]) -> Vec<String> {
    let mut v: Vec<String> = list
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    v.sort();
    v.dedup();
    v
}

fn is_exactly_local(list: &[String]) -> bool {
    normalize_servers(list) == vec![TAKEOVER_DNS.to_string()]
}

impl AdapterSnapshot {
    /// 只有当前配置恰好等于本软件接管值时才视为“仍被本软件接管”；已被用户手改的配置绝不再动。
    fn is_pointing_to_local(&self) -> bool {
        is_exactly_local(&self.static_servers) || is_exactly_local(&self.servers)
    }

    /// 新增接管的能力门槛：操作系统明确报告 HardwareInterface=true 且 Virtual=false。
    /// 任一字段缺失/为 null/类型不符都按“未确认”，不是按名称或品牌猜测。恢复路径不使用此门槛。
    fn is_confirmed_physical_nonvirtual(&self) -> bool {
        self.hardware_interface == Some(true) && self.virtual_adapter == Some(false)
    }
}

/// 可注入的系统后端：生产实现调用 Windows PowerShell；测试注入假网卡/模拟执行器，绝不运行真实系统命令。
pub trait DnsSystemBackend: Send + Sync {
    fn is_elevated(&self) -> bool;
    fn list_adapters(&self, timeout: Duration) -> Result<Vec<AdapterSnapshot>, String>;
    fn apply_adapter_dns(
        &self,
        adapter: &AdapterSnapshot,
        target: &DnsTarget,
        timeout: Duration,
    ) -> Result<(), String>;
    fn flush_cache(&self) -> bool;
    fn cleanup_legacy_hosts(&self);
    /// 是否存在“超时/查询失败且收尾后仍未确认退出”的后端子进程（保守闸，默认无）。
    /// 一旦为 true，上层不得再写入/恢复网卡、删除原始备份或停止必要监听。
    fn exit_unconfirmed(&self) -> bool {
        false
    }
    fn pid_alive(&self, pid: u32) -> bool;
}

trait DnsStageLog: Send + Sync {
    fn emit(&self, line: &str);
}

struct RealStageLog;
impl DnsStageLog for RealStageLog {
    fn emit(&self, line: &str) {
        crate::log::info(line);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelfTestKind {
    /// 监听线程在预算内没有进入接收循环（不是端口占用）。
    NotReady,
    /// 监听线程进入过接收循环，但自检结束前已退出。
    ThreadExited,
    /// 探针套接字 send_to 失败。
    Send,
    /// 探针套接字 recv_from 返回硬错误。
    Recv,
    /// 只收到无关/错源/错ID/格式错误或预期 A 不符的包，没有合法应答。
    Invalid,
    /// 探针已实际发出，但该监听实例从未观测到本次请求。
    ListenerNotObserved,
    /// 监听实例观测到请求，但它对探针源端口的 send_to 失败。
    ListenerSendFailed,
    /// 客户端已收到合法回包，但监听侧发送成功标记在总预算内一直未落定。
    ListenerSendUnconfirmed,
    /// 监听实例确认已成功发送，但客户端在尝试窗口内没有收到合法回包。
    NoReply,
    /// 真正用户取消（原始用户取消闭包为 true；绝不包含自检截止到期）。
    Cancelled,
    /// 入口固定的绝对截止已到（预算耗尽；不是用户取消，也不是已观测但未确认）。
    BudgetExpired,
}

#[derive(Debug, Clone)]
struct SelfTestError {
    kind: SelfTestKind,
    detail: String,
    attempts: u32,
    elapsed_ms: u64,
    /// 本次自检收到的格式/预期值错误或同源错ID等不合格包数（不含无关来源/旧批次）。
    bad_packets: u32,
    /// 本次自检收到的错源或不属于本次已发送ID集合的无关包数。
    unrelated_packets: u32,
    /// 全部 4 轮探针槽终态与时间戳脱敏摘要（不再只保留末轮）。
    round_summary: String,
    /// 仅在 `:53` `NoReply` 且高位 UDP 回环对照通过时置 `true`。
    loopback_sport53_blocked: bool,
}

impl SelfTestError {
    fn kind_label(&self) -> &'static str {
        match self.kind {
            SelfTestKind::NotReady => "thread_not_ready",
            SelfTestKind::ThreadExited => "thread_exited",
            SelfTestKind::Send => "probe_send_failed",
            SelfTestKind::Recv => "probe_recv_failed",
            SelfTestKind::Invalid => "invalid_reply",
            SelfTestKind::ListenerNotObserved => "listener_not_observed",
            SelfTestKind::ListenerSendFailed => "listener_send_failed",
            SelfTestKind::ListenerSendUnconfirmed => "listener_send_unconfirmed",
            SelfTestKind::NoReply => "client_no_reply",
            SelfTestKind::Cancelled => "cancelled",
            SelfTestKind::BudgetExpired => "budget_exhausted",
        }
    }
}

impl std::fmt::Display for SelfTestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

struct ProbeReply {
    from: SocketAddr,
    bytes: Vec<u8>,
}

/// 自检传输抽象：生产为本机回环 UDP；测试可注入脚本化丢包/错源/无效包/分段取消。
/// recv 只返回一个到达的报文（None=本片段内无包/可重试超时），由 runner 统一维护绝对截止时间。
trait SelfTestProbe {
    fn local_addr(&self) -> Result<SocketAddr, String>;
    fn send(&mut self, request: &[u8], target: SocketAddr) -> Result<(), String>;
    fn recv(&mut self, timeout: Duration) -> Result<Option<ProbeReply>, String>;
}

struct UdpSelfTestProbe {
    sock: UdpSocket,
}

impl UdpSelfTestProbe {
    fn new() -> Result<Self, String> {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|e| format!("创建 DNS 自检套接字失败：{e}"))?;
        disable_udp_connreset(&sock);
        Ok(Self { sock })
    }
}

impl SelfTestProbe for UdpSelfTestProbe {
    fn local_addr(&self) -> Result<SocketAddr, String> {
        self.sock
            .local_addr()
            .map_err(|e| format!("读取 DNS 自检套接字地址失败：{e}"))
    }

    fn send(&mut self, request: &[u8], target: SocketAddr) -> Result<(), String> {
        self.sock
            .send_to(request, target)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn recv(&mut self, timeout: Duration) -> Result<Option<ProbeReply>, String> {
        if timeout.is_zero() {
            return Ok(None);
        }
        // 每次只阻塞一个很短的片段：调用方据此检查取消、总预算和监听线程是否已退出。
        self.sock
            .set_read_timeout(Some(timeout))
            .map_err(|e| e.to_string())?;
        let mut buf = [0u8; 512];
        match self.sock.recv_from(&mut buf) {
            Ok((n, from)) => Ok(Some(ProbeReply {
                from,
                bytes: buf[..n].to_vec(),
            })),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(format_probe_recv_error(&e)),
        }
    }
}

fn build_self_test_query(id: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(48);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in SELF_TEST_DOMAIN.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    pkt
}

/// 解码 DNS 名称（支持标准压缩指针，拒绝环/前向指针/越界/非法标签）；返回小写全名和紧邻名称后的偏移。
fn decode_dns_name(msg: &[u8], start: usize) -> Result<(String, usize), &'static str> {
    if start >= msg.len() {
        return Err("DNS 名称越界");
    }
    let mut pos = start;
    let mut end: Option<usize> = None;
    let mut jumps = 0usize;
    let mut labels = 0usize;
    let mut name = String::new();
    loop {
        if pos >= msg.len() {
            return Err("DNS 名称截断");
        }
        let b = msg[pos];
        if b == 0 {
            if end.is_none() {
                end = Some(pos + 1);
            }
            break;
        }
        if (b & 0xC0) == 0xC0 {
            if pos + 1 >= msg.len() {
                return Err("DNS 压缩指针截断");
            }
            let ptr = (((b & 0x3F) as usize) << 8) | (msg[pos + 1] as usize);
            if ptr >= msg.len() {
                return Err("DNS 压缩指针越界");
            }
            // 只接受指向更早位置：既防自环/互环，也保证任何合法压缩名称的读取必然终止。
            if ptr >= pos {
                return Err("DNS 压缩指针未指向更早位置");
            }
            if end.is_none() {
                end = Some(pos + 2);
            }
            jumps += 1;
            if jumps > 16 {
                return Err("DNS 压缩指针层数异常");
            }
            pos = ptr;
            continue;
        }
        if (b & 0xC0) != 0 {
            return Err("DNS 标签类型异常");
        }
        let len = b as usize;
        if len > 63 {
            return Err("DNS 标签过长");
        }
        if pos + 1 + len > msg.len() {
            return Err("DNS 标签截断");
        }
        labels += 1;
        if labels > 127 {
            return Err("DNS 标签数量异常");
        }
        if !name.is_empty() {
            name.push('.');
        }
        if name.len() + len + 1 > 255 {
            return Err("DNS 名称过长");
        }
        for &c in &msg[pos + 1..pos + 1 + len] {
            if c == b'.' || c == 0 {
                return Err("DNS 标签含非法字符");
            }
            name.push((c as char).to_ascii_lowercase());
        }
        pos += 1 + len;
    }
    let end = end.ok_or("DNS 名称缺少结束符")?;
    Ok((name, end))
}

/// 严格校验自检回包：事务 ID、QR/OpCode/RCODE/TC、问题段唯一且等于自检域/A/IN、
/// 所有应答记录归属问题域且为 IN A 127.0.0.1、无附加/尾部垃圾。固定合成域只用于自检，不记录用户查询。
fn validate_self_test_reply(req_id: u16, reply: &[u8]) -> Result<(), &'static str> {
    if reply.len() < 12 {
        return Err("回包过短");
    }
    let id = u16::from_be_bytes([reply[0], reply[1]]);
    if id != req_id {
        return Err("事务 ID 不匹配");
    }
    let flags = u16::from_be_bytes([reply[2], reply[3]]);
    if (flags & 0x8000) == 0 {
        return Err("不是 DNS 响应包");
    }
    if (flags & 0x7800) != 0 {
        return Err("DNS OpCode 非标准查询");
    }
    if (flags & 0x0200) != 0 {
        return Err("DNS 回包被截断");
    }
    if (flags & 0x000F) != 0 {
        return Err("响应 RCODE 非成功");
    }
    let qd = u16::from_be_bytes([reply[4], reply[5]]);
    let an = u16::from_be_bytes([reply[6], reply[7]]);
    let ns = u16::from_be_bytes([reply[8], reply[9]]);
    let ar = u16::from_be_bytes([reply[10], reply[11]]);
    if qd != 1 {
        return Err("问题段数量异常");
    }
    if an == 0 {
        return Err("无应答记录");
    }
    if ns != 0 || ar != 0 {
        return Err("附加段数量异常");
    }
    let (qname, mut pos) =
        decode_dns_name(reply, 12).map_err(|_| "问题段格式异常")?;
    if qname != SELF_TEST_DOMAIN {
        return Err("问题域名不匹配");
    }
    if pos + 4 > reply.len() {
        return Err("问题段截断");
    }
    let qtype = u16::from_be_bytes([reply[pos], reply[pos + 1]]);
    let qclass = u16::from_be_bytes([reply[pos + 2], reply[pos + 3]]);
    pos += 4;
    if qtype != 1 || qclass != 1 {
        return Err("问题类型不匹配");
    }
    let mut found = false;
    for _ in 0..an {
        let (owner, next) =
            decode_dns_name(reply, pos).map_err(|_| "应答名字段异常")?;
        pos = next;
        if owner != SELF_TEST_DOMAIN {
            return Err("应答记录归属不属于问题域");
        }
        if pos + 10 > reply.len() {
            return Err("应答记录截断");
        }
        let rtype = u16::from_be_bytes([reply[pos], reply[pos + 1]]);
        let rclass = u16::from_be_bytes([reply[pos + 2], reply[pos + 3]]);
        let rdlen = u16::from_be_bytes([reply[pos + 8], reply[pos + 9]]) as usize;
        pos += 10;
        if rtype != 1 {
            return Err("应答记录类型异常");
        }
        if rclass != 1 {
            return Err("应答记录类别异常");
        }
        if rdlen != 4 {
            return Err("应答数据长度异常");
        }
        if pos + rdlen > reply.len() {
            return Err("应答数据截断");
        }
        if reply[pos..pos + 4] != [127, 0, 0, 1] {
            return Err("应答 A 值不是预期 127.0.0.1");
        }
        pos += rdlen;
        found = true;
    }
    if pos != reply.len() {
        return Err("回包含未消费的尾部数据");
    }
    if !found {
        return Err("应答未包含 127.0.0.1 的 A 记录");
    }
    Ok(())
}

const SELF_TEST_ATTEMPTS: u32 = 4;
const SELF_TEST_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(300);
const SELF_TEST_RETRY_DELAY: Duration = Duration::from_millis(80);
const SELF_TEST_TOTAL_BUDGET: Duration = Duration::from_millis(1600);
const SELF_TEST_POLL_SLICE: Duration = Duration::from_millis(10);
const SELF_TEST_RETRY_SLICE: Duration = Duration::from_millis(4);
const SELF_TEST_MARKER_SLICE: Duration = Duration::from_millis(1);

// ── 监听实例侧的真实收发观测（无锁等待：固定4槽原子状态，自检前清空，只在本次内匹配） ──
const SELFTEST_SLOTS: usize = SELF_TEST_ATTEMPTS as usize;
const LISTENER_STARTING: u8 = 0;
const LISTENER_RECEIVING: u8 = 1;
const LISTENER_EXITED: u8 = 2;
const PROBE_EMPTY: u8 = 0;
const PROBE_ARMED: u8 = 1;
const PROBE_SENT: u8 = 2;
const PROBE_RECEIVED: u8 = 3;
const PROBE_SENT_OK: u8 = 4;
const PROBE_CLIENT_SEND_FAILED: u8 = 5;
const PROBE_LISTENER_SEND_FAILED: u8 = 6;
static LISTENER_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);

const RX_NONE: u8 = 0;
const RX_VALID: u8 = 1;
const RX_LATE: u8 = 2;
const RX_BAD: u8 = 3;
const RX_UNRELATED: u8 = 4;
const RX_HARD_ERR: u8 = 5;

fn probe_state_label(st: u8) -> &'static str {
    match st {
        PROBE_EMPTY => "empty",
        PROBE_ARMED => "armed",
        PROBE_SENT => "sent",
        PROBE_RECEIVED => "received",
        PROBE_SENT_OK => "sent_ok",
        PROBE_CLIENT_SEND_FAILED => "client_send_failed",
        PROBE_LISTENER_SEND_FAILED => "listener_send_failed",
        _ => "unknown",
    }
}

fn rx_result_label(st: u8) -> &'static str {
    match st {
        RX_NONE => "none",
        RX_VALID => "valid",
        RX_LATE => "late",
        RX_BAD => "bad",
        RX_UNRELATED => "unrelated",
        RX_HARD_ERR => "hard_err",
        _ => "unknown",
    }
}

fn elapsed_us_nz(origin: Instant) -> u64 {
    (origin.elapsed().as_micros().min((u64::MAX - 1) as u128) as u64).saturating_add(1)
}

fn fmt_opt_us_ms(v: u64) -> String {
    if v == 0 {
        "-".to_string()
    } else {
        format!("{:.2}", (v - 1) as f64 / 1000.0)
    }
}

struct ProbeSlot {
    id: AtomicU32,
    peer_port: AtomicU32,
    state: AtomicU8,
    tx_us: AtomicU64,
    obs_us: AtomicU64,
    reply_send_us: AtomicU64,
    rx_us: AtomicU64,
    rx_result: AtomicU8,
}

impl ProbeSlot {
    const fn new() -> Self {
        Self {
            id: AtomicU32::new(0),
            peer_port: AtomicU32::new(0),
            state: AtomicU8::new(PROBE_EMPTY),
            tx_us: AtomicU64::new(0),
            obs_us: AtomicU64::new(0),
            reply_send_us: AtomicU64::new(0),
            rx_us: AtomicU64::new(0),
            rx_result: AtomicU8::new(RX_NONE),
        }
    }
}

/// 每个监听线程独享一份：instance_id 防止拿旧监听/另一实例的收发标记冒充本实例就绪。
struct ListenerShared {
    instance_id: u64,
    origin: Instant,
    state: AtomicU8,
    slots: [ProbeSlot; SELFTEST_SLOTS],
}

#[derive(Clone)]
struct ListenerHandle {
    shared: Arc<ListenerShared>,
}

impl ListenerShared {
    fn new() -> Self {
        Self {
            instance_id: LISTENER_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed),
            origin: Instant::now(),
            state: AtomicU8::new(LISTENER_STARTING),
            slots: [const { ProbeSlot::new() }; SELFTEST_SLOTS],
        }
    }

    fn state(&self) -> u8 {
        self.state.load(Ordering::SeqCst)
    }

    fn mark_receiving(&self) {
        self.state.store(LISTENER_RECEIVING, Ordering::SeqCst);
    }

    fn mark_exited(&self) {
        self.state.store(LISTENER_EXITED, Ordering::SeqCst);
    }

    fn reset_probe_slots(&self) {
        for s in &self.slots {
            s.state.store(PROBE_EMPTY, Ordering::SeqCst);
            s.id.store(0, Ordering::SeqCst);
            s.peer_port.store(0, Ordering::SeqCst);
            s.tx_us.store(0, Ordering::SeqCst);
            s.obs_us.store(0, Ordering::SeqCst);
            s.reply_send_us.store(0, Ordering::SeqCst);
            s.rx_us.store(0, Ordering::SeqCst);
            s.rx_result.store(RX_NONE, Ordering::SeqCst);
        }
    }

    fn arm_probe(&self, id: u16, peer_port: u16) -> Option<usize> {
        for (idx, s) in self.slots.iter().enumerate() {
            if s.state.load(Ordering::SeqCst) != PROBE_EMPTY {
                continue;
            }
            s.id.store(id as u32, Ordering::SeqCst);
            s.peer_port.store(peer_port as u32, Ordering::SeqCst);
            if s.state
                .compare_exchange(PROBE_EMPTY, PROBE_ARMED, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return Some(idx);
            }
        }
        None
    }

    /// send_to 返回 Ok 后置 SENT；若监听线程已抢先观测并置 RECEIVED，保留 RECEIVED 交给它完成发送标记。
    fn mark_probe_sent(&self, idx: usize) {
        self.slots[idx]
            .tx_us
            .store(elapsed_us_nz(self.origin), Ordering::SeqCst);
        let _ = self.slots[idx].state.compare_exchange(
            PROBE_ARMED,
            PROBE_SENT,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }

    fn abort_probe_send(&self, idx: usize) {
        self.slots[idx]
            .tx_us
            .store(elapsed_us_nz(self.origin), Ordering::SeqCst);
        let _ = self.slots[idx].state.compare_exchange(
            PROBE_ARMED,
            PROBE_CLIENT_SEND_FAILED,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }

    fn record_probe_rx(&self, idx: usize, code: u8) {
        let slot = &self.slots[idx];
        let prev = slot.rx_result.load(Ordering::SeqCst);
        if prev == RX_VALID && code != RX_VALID {
            return;
        }
        slot.rx_us
            .store(elapsed_us_nz(self.origin), Ordering::SeqCst);
        slot.rx_result.store(code, Ordering::SeqCst);
    }

    fn slot_summary(&self) -> String {
        let mut parts = Vec::with_capacity(SELFTEST_SLOTS);
        for (idx, s) in self.slots.iter().enumerate() {
            let st = s.state.load(Ordering::SeqCst);
            if st == PROBE_EMPTY {
                continue;
            }
            parts.push(format!(
                "s{idx}:st={},tx={}ms,obs={}ms,lsend={}ms,rx={}ms/{}",
                probe_state_label(st),
                fmt_opt_us_ms(s.tx_us.load(Ordering::SeqCst)),
                fmt_opt_us_ms(s.obs_us.load(Ordering::SeqCst)),
                fmt_opt_us_ms(s.reply_send_us.load(Ordering::SeqCst)),
                fmt_opt_us_ms(s.rx_us.load(Ordering::SeqCst)),
                rx_result_label(s.rx_result.load(Ordering::SeqCst)),
            ));
        }
        parts.join("|")
    }

    fn slot_for_id(&self, id: u16) -> Option<usize> {
        self.slots.iter().enumerate().find_map(|(idx, s)| {
            let st = s.state.load(Ordering::SeqCst);
            (st != PROBE_EMPTY && s.id.load(Ordering::SeqCst) == id as u32).then_some(idx)
        })
    }

    /// 监听线程在收到自检域请求后调用：仅当来源端口/ID与本实例本次已登记的探针槽一致才认领。
    fn claim_probe(&self, id: u16, peer: SocketAddr) -> Option<usize> {
        if peer.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
            return None;
        }
        let port = peer.port() as u32;
        for (idx, s) in self.slots.iter().enumerate() {
            let st = s.state.load(Ordering::SeqCst);
            if (st == PROBE_ARMED || st == PROBE_SENT)
                && s.id.load(Ordering::SeqCst) == id as u32
                && s.peer_port.load(Ordering::SeqCst) == port
                && s.state
                    .compare_exchange(st, PROBE_RECEIVED, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                s.obs_us
                    .store(elapsed_us_nz(self.origin), Ordering::SeqCst);
                return Some(idx);
            }
        }
        None
    }

    fn finish_probe(&self, idx: usize, send_ok: bool) {
        self.slots[idx]
            .reply_send_us
            .store(elapsed_us_nz(self.origin), Ordering::SeqCst);
        self.slots[idx].state.store(
            if send_ok {
                PROBE_SENT_OK
            } else {
                PROBE_LISTENER_SEND_FAILED
            },
            Ordering::SeqCst,
        );
    }
}

struct ListenerExitGuard(Arc<ListenerShared>);
impl Drop for ListenerExitGuard {
    fn drop(&mut self) {
        self.0.mark_exited();
    }
}

#[derive(Debug, Clone, Copy)]
struct SelfTestSuccess {
    attempts: u32,
    elapsed_ms: u64,
    bad_packets: u32,
    unrelated_packets: u32,
}

/// 自检单调时钟抽象：生产为系统 Instant/线程睡眠；测试可注入手动时钟，明确构造“阻塞返回时已过期”，不用毫秒边界抖动。
trait SelfTestClock: Sync {
    fn now(&self) -> Instant;
    fn sleep(&self, duration: Duration);
}

struct SystemSelfTestClock;
impl SelfTestClock for SystemSelfTestClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn sleep(&self, duration: Duration) {
        if !duration.is_zero() {
            std::thread::sleep(duration);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeMarkerWait {
    Confirmed,
    SendFailed,
    Exited,
    Cancelled,
    /// 已到入口固定截止：合法字节到达，但成功标记尚未落定（已认领未完成/零认领导致不能确认）。
    Unconfirmed,
    /// 已到入口固定截止，槽在截止检查时仍为 ARMED/SENT：本实例从未认领本次探针。
    NotObserved,
    /// 已到入口固定截止，槽的 SENT_OK 在截止后（或截止检查之后）才可见：迟到成功不得算成功。
    BudgetExpired,
}

/// 客户端收到合法字节后，等待监听线程写出“发送成功”标记。
/// 只读原子状态 + 1ms 分段睡眠：绝不取 DNS_OP_LOCK/运行时锁，也不会因监听侧标记晚于客户端收包而误判或卡死。
/// 截止与真实用户取消都在读取标记成功之前、以及标记读取之后再次检查；截止后绝不返回 Confirmed。
fn wait_listener_send_marker(
    listener: &ListenerHandle,
    idx: usize,
    cancelled: &dyn Fn() -> bool,
    deadline: Instant,
    clock: &dyn SelfTestClock,
) -> ProbeMarkerWait {
    let shared = &listener.shared;
    loop {
        if cancelled() {
            return ProbeMarkerWait::Cancelled;
        }
        if shared.state() == LISTENER_EXITED {
            return ProbeMarkerWait::Exited;
        }
        let now = clock.now();
        let slot_state = shared.slots[idx].state.load(Ordering::SeqCst);
        if now >= deadline {
            return match slot_state {
                PROBE_SENT_OK => ProbeMarkerWait::BudgetExpired,
                PROBE_LISTENER_SEND_FAILED => ProbeMarkerWait::SendFailed,
                PROBE_ARMED | PROBE_SENT => ProbeMarkerWait::NotObserved,
                _ => ProbeMarkerWait::Unconfirmed,
            };
        }
        match slot_state {
            PROBE_SENT_OK => {
                if shared.state() != LISTENER_RECEIVING {
                    return ProbeMarkerWait::Exited;
                }
                // 标记读取后再检查：阻塞/调度使时钟越过截止或用户取消，绝不能随后返回成功。
                if cancelled() {
                    return ProbeMarkerWait::Cancelled;
                }
                if clock.now() >= deadline {
                    return ProbeMarkerWait::BudgetExpired;
                }
                return ProbeMarkerWait::Confirmed;
            }
            PROBE_LISTENER_SEND_FAILED => return ProbeMarkerWait::SendFailed,
            PROBE_CLIENT_SEND_FAILED => return ProbeMarkerWait::Unconfirmed,
            _ => {
                let remain = deadline.saturating_duration_since(now);
                if remain.is_zero() {
                    return match slot_state {
                        PROBE_ARMED | PROBE_SENT => ProbeMarkerWait::NotObserved,
                        _ => ProbeMarkerWait::Unconfirmed,
                    };
                }
                clock.sleep(SELF_TEST_MARKER_SLICE.min(remain));
            }
        }
    }
}

/// 生成脱敏成功日志：只含实际监听端口、次数、耗时毫秒、错包/无关包计数，不含任何用户查询域名或地址。
fn self_test_ok_stage(port: u16, ok: &SelfTestSuccess) -> String {
    format!(
        "dns stage=self_test port={port} result=ok attempts={} elapsed_ms={} bad_pkts={} unrelated_pkts={}",
        ok.attempts, ok.elapsed_ms, ok.bad_packets, ok.unrelated_packets
    )
}

/// 每次成功/发包/收包/标记检查前的统一停止判定：只把原始用户闭包为 true 记为 Cancelled，截止到期单独记 BudgetExpired。
fn self_test_stop_error(
    cancelled: &dyn Fn() -> bool,
    clock: &dyn SelfTestClock,
    deadline: Instant,
    started: Instant,
    attempts: u32,
    bad_packets: u32,
    unrelated_packets: u32,
    context: &str,
) -> Option<SelfTestError> {
    if cancelled() {
        return Some(make_self_test_error(
            SelfTestKind::Cancelled,
            format!("本地 DNS 自检已取消（{context}）"),
            attempts,
            started,
            bad_packets,
            unrelated_packets,
        ));
    }
    if clock.now() >= deadline {
        return Some(make_self_test_error(
            SelfTestKind::BudgetExpired,
            format!("本地 DNS 自检预算已耗尽：在{context}前已到入口固定的绝对截止时间（不是用户取消）"),
            attempts,
            started,
            bad_packets,
            unrelated_packets,
        ));
    }
    None
}

fn make_self_test_error(
    kind: SelfTestKind,
    detail: String,
    attempts: u32,
    started: Instant,
    bad_packets: u32,
    unrelated_packets: u32,
) -> SelfTestError {
    SelfTestError {
        kind,
        detail,
        attempts,
        elapsed_ms: started.elapsed().as_millis() as u64,
        bad_packets,
        unrelated_packets,
        round_summary: String::new(),
        loopback_sport53_blocked: false,
    }
}

fn attach_round_summary(
    mut err: SelfTestError,
    rounds: &[String],
    listener: Option<&ListenerHandle>,
) -> SelfTestError {
    if let Some(lh) = listener {
        let slots = lh.shared.slot_summary();
        if rounds.is_empty() {
            err.round_summary = slots;
        } else if slots.is_empty() {
            err.round_summary = rounds.join("; ");
        } else {
            err.round_summary = format!("{} || slots={slots}", rounds.join("; "));
        }
    } else {
        err.round_summary = rounds.join("; ");
    }
    err
}

/// 有界自检核心（生产与回环测试共用同一路径）。
/// - `started`/`deadline` 由入口在创建套接字之前固定为 min(调用方原截止, 入口时刻+1600ms) 后透传；本函数不重新计时、不重算预算；
/// - 最多4次实际 send；每次尝试收包窗口为固定绝对截止（错包/无关包不重置）；收包/重试/取消均用短片段；
/// - 阻塞 send/recv 返回后、标记读取前后、一切 Ok 返回前都重新检查真实用户取消与绝对截止；截止后绝不返回 Ok；
/// - 仅接受同次自检同一探针套接字已实际发送成功的ID集合内的合法包（含前轮迟到合法应答）；
/// - 生产中 listener=Some(本监听实例)：还要求该实例的同一来源端口/请求槽真实观测且 send_to 成功；
/// - listener=None 仅供不依赖监听实例的回环自检单元测试；生产启动/热重载/重建一律传 Some。
fn run_self_test_until(
    probe: &mut dyn SelfTestProbe,
    server: SocketAddr,
    listener: Option<&ListenerHandle>,
    cancelled: &dyn Fn() -> bool,
    started: Instant,
    deadline: Instant,
    clock: &dyn SelfTestClock,
) -> Result<SelfTestSuccess, SelfTestError> {
    let mut attempts_done: u32 = 0;
    let mut bad_packets: u32 = 0;
    let mut unrelated_packets: u32 = 0;
    let mut last_kind = SelfTestKind::NotReady;
    let mut last_detail = String::new();
    let mut sent_ids: Vec<u16> = Vec::with_capacity(SELFTEST_SLOTS);
    let mut round_summaries: Vec<String> = Vec::with_capacity(SELFTEST_SLOTS);
    if server.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) || server.port() == 0 {
        return Err(make_self_test_error(
            SelfTestKind::NotReady,
            "本地 DNS 自检目标必须精确为 127.0.0.1 的实际监听端口".to_string(),
            0,
            started,
            bad_packets,
            unrelated_packets,
        ));
    }
    let local = match probe.local_addr() {
        Ok(a) if a.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) && a.port() != 0 => a,
        Ok(_) => {
            return Err(make_self_test_error(
                SelfTestKind::NotReady,
                "本地 DNS 自检探针必须绑定 127.0.0.1 的实际源端口".to_string(),
                0,
                started,
                bad_packets,
                unrelated_packets,
            ));
        }
        Err(e) => {
            return Err(make_self_test_error(
                SelfTestKind::NotReady,
                format!("本地 DNS 自检未就绪：{e}"),
                0,
                started,
                bad_packets,
                unrelated_packets,
            ));
        }
    };
    if let Some(lh) = listener {
        lh.shared.reset_probe_slots();
    }

    // 等待本监听实例的线程真正进入接收循环；保持未就绪(thread_not_ready)与已退出(thread_exited)独立分类。
    // 到截止时若仍 STARTING 记未就绪；若已经 RECEIVING 但此刻已到截止，记预算耗尽，不能继续发探针。
    if let Some(lh) = listener {
        loop {
            if cancelled() {
                return Err(make_self_test_error(
                    SelfTestKind::Cancelled,
                    "本地 DNS 自检已取消（等待监听线程进入接收循环）".to_string(),
                    0,
                    started,
                    bad_packets,
                    unrelated_packets,
                ));
            }
            match lh.shared.state() {
                LISTENER_RECEIVING => {
                    if clock.now() >= deadline {
                        return Err(make_self_test_error(
                            SelfTestKind::BudgetExpired,
                            "本地 DNS 自检预算已耗尽：监听线程虽已进入接收循环，但已到入口固定的绝对截止时间（不是用户取消）".to_string(),
                            0,
                            started,
                            bad_packets,
                            unrelated_packets,
                        ));
                    }
                    break;
                }
                LISTENER_EXITED => {
                    return Err(make_self_test_error(
                        SelfTestKind::ThreadExited,
                        "本地 DNS 监听线程在进入接收循环前已退出，未就绪".to_string(),
                        0,
                        started,
                        bad_packets,
                        unrelated_packets,
                    ));
                }
                _ => {
                    let remain = deadline.saturating_duration_since(clock.now());
                    if remain.is_zero() {
                        return Err(make_self_test_error(
                            SelfTestKind::NotReady,
                            "本地 DNS 监听线程在总预算内未进入接收循环，未就绪".to_string(),
                            0,
                            started,
                            bad_packets,
                            unrelated_packets,
                        ));
                    }
                    clock.sleep(Duration::from_millis(1).min(remain));
                }
            }
        }
    }

    for attempt in 1..=SELF_TEST_ATTEMPTS {
        if let Some(err) = self_test_stop_error(
            cancelled, clock, deadline, started, attempts_done, bad_packets, unrelated_packets,
            &format!("发起第 {attempt} 次探针前"),
        ) {
            return Err(err);
        }
        if let Some(lh) = listener {
            match lh.shared.state() {
                LISTENER_RECEIVING => {}
                LISTENER_EXITED => {
                    return Err(make_self_test_error(
                        SelfTestKind::ThreadExited,
                        "本地 DNS 监听线程在自检期间已退出，未就绪".to_string(),
                        attempts_done,
                        started,
                        bad_packets,
                        unrelated_packets,
                    ));
                }
                _ => {
                    return Err(make_self_test_error(
                        SelfTestKind::NotReady,
                        "本地 DNS 监听线程未处于接收循环，未就绪".to_string(),
                        attempts_done,
                        started,
                        bad_packets,
                        unrelated_packets,
                    ));
                }
            }
        }
        let now = clock.now();
        let remaining_total = deadline.saturating_duration_since(now);
        if remaining_total.is_zero() {
            return Err(make_self_test_error(
                SelfTestKind::BudgetExpired,
                "本地 DNS 自检预算已耗尽：尝试窗口起点已到入口固定的绝对截止时间（不是用户取消）".to_string(),
                attempts_done,
                started,
                bad_packets,
                unrelated_packets,
            ));
        }
        let per_try = SELF_TEST_ATTEMPT_TIMEOUT.min(remaining_total);
        let attempt_deadline = now.checked_add(per_try).unwrap_or(deadline).min(deadline);
        let mut id = 0u16;
        for _ in 0..65536 {
            let cand = (PROBE_SEQ.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16;
            if !sent_ids.contains(&cand) {
                id = cand;
                break;
            }
        }
        if sent_ids.len() >= SELFTEST_SLOTS || sent_ids.contains(&id) {
            return Err(make_self_test_error(
                SelfTestKind::NotReady,
                "本地 DNS 自检无法获得本次批次内唯一的事务 ID".to_string(),
                attempts_done,
                started,
                bad_packets,
                unrelated_packets,
            ));
        }
        let req = build_self_test_query(id);
        let current_slot = if let Some(lh) = listener {
            match lh.shared.arm_probe(id, local.port()) {
                Some(idx) => Some(idx),
                None => {
                    return Err(make_self_test_error(
                        SelfTestKind::NotReady,
                        "本地 DNS 自检本次批次的收发观测槽不可用".to_string(),
                        attempts_done,
                        started,
                        bad_packets,
                        unrelated_packets,
                    ));
                }
            }
        } else {
            None
        };
        // 登记槽后、实际 send 前再次检查；截止后不得发起新的探针发送，并把已登记槽标为未发送。
        if let Some(err) = self_test_stop_error(
            cancelled, clock, deadline, started, attempts_done, bad_packets, unrelated_packets,
            &format!("发起第 {attempt} 次探针 send 前"),
        ) {
            if let (Some(lh), Some(idx)) = (listener, current_slot) {
                lh.shared.abort_probe_send(idx);
            }
            return Err(err);
        }
        let round_tx_ms = clock.now().saturating_duration_since(started).as_millis() as u64;
        let round_bad_before = bad_packets;
        let round_unrel_before = unrelated_packets;
        if let Err(e) = probe.send(&req, server) {
            if let (Some(lh), Some(idx)) = (listener, current_slot) {
                lh.shared.abort_probe_send(idx);
            }
            round_summaries.push(format!("r{attempt}:tx={round_tx_ms}ms/send_err"));
            return Err(attach_round_summary(
                make_self_test_error(
                    SelfTestKind::Send,
                    format!("本地 DNS 自检探针发送失败：{e}"),
                    attempt,
                    started,
                    bad_packets,
                    unrelated_packets,
                ),
                &round_summaries,
                listener,
            ));
        }
        attempts_done = attempt;
        if let (Some(lh), Some(idx)) = (listener, current_slot) {
            lh.shared.mark_probe_sent(idx);
        }
        // 只有 send 返回 Ok 的ID才进入本次已发送集合；更早批次/未发送ID即使字节合法也不得被认可。
        sent_ids.push(id);
        // 阻塞 send 可能晚于入口固定截止才返回：返回后立即复核，预算耗尽/用户取消都不得继续等待成功。
        if let Some(err) = self_test_stop_error(
            cancelled, clock, deadline, started, attempt, bad_packets, unrelated_packets,
            "阻塞 send 返回后",
        ) {
            round_summaries.push(format!("r{attempt}:tx={round_tx_ms}ms/post_send_stop"));
            return Err(attach_round_summary(err, &round_summaries, listener));
        }

        let mut recv_hard_error: Option<String> = None;
        'recv_loop: loop {
            if let Some(err) = self_test_stop_error(
                cancelled, clock, deadline, started, attempt, bad_packets, unrelated_packets,
                "等待探针回包/下一收包片段前",
            ) {
                round_summaries.push(format!("r{attempt}:tx={round_tx_ms}ms/stop_wait"));
                return Err(attach_round_summary(err, &round_summaries, listener));
            }
            if let Some(lh) = listener
                && lh.shared.state() == LISTENER_EXITED
            {
                round_summaries.push(format!("r{attempt}:tx={round_tx_ms}ms/listener_exited"));
                return Err(attach_round_summary(
                    make_self_test_error(
                        SelfTestKind::ThreadExited,
                        "本地 DNS 监听线程在自检期间已退出，未就绪".to_string(),
                        attempt,
                        started,
                        bad_packets,
                        unrelated_packets,
                    ),
                    &round_summaries,
                    listener,
                ));
            }
            let now = clock.now();
            if now >= attempt_deadline {
                break 'recv_loop;
            }
            let slice = (attempt_deadline - now).min(SELF_TEST_POLL_SLICE);
            match probe.recv(slice) {
                Ok(None) => continue,
                Err(e) => {
                    if let (Some(lh), Some(idx)) = (listener, current_slot) {
                        lh.shared.record_probe_rx(idx, RX_HARD_ERR);
                    }
                    recv_hard_error = Some(e);
                    break 'recv_loop;
                }
                Ok(Some(reply)) => {
                    // 阻塞 recv 返回后先复核：即使这一片段刚返回合法字节，超过入口固定截止就只能是失败。
                    if let Some(err) = self_test_stop_error(
                        cancelled, clock, deadline, started, attempt, bad_packets, unrelated_packets,
                        "阻塞 recv 返回后",
                    ) {
                        if let (Some(lh), Some(idx)) = (listener, current_slot) {
                            lh.shared.record_probe_rx(idx, RX_LATE);
                        }
                        round_summaries.push(format!(
                            "r{attempt}:tx={round_tx_ms}ms,rx=late@{}ms",
                            clock.now().saturating_duration_since(started).as_millis()
                        ));
                        return Err(attach_round_summary(err, &round_summaries, listener));
                    }
                    if reply.from != server {
                        // 错源：计数后继续等，不结束本轮、不影响后续合法应答。
                        unrelated_packets += 1;
                        if let (Some(lh), Some(idx)) = (listener, current_slot) {
                            lh.shared.record_probe_rx(idx, RX_UNRELATED);
                        }
                        continue;
                    }
                    if reply.bytes.len() < 2 {
                        bad_packets += 1;
                        if let (Some(lh), Some(idx)) = (listener, current_slot) {
                            lh.shared.record_probe_rx(idx, RX_BAD);
                        }
                        continue;
                    }
                    let rid = u16::from_be_bytes([reply.bytes[0], reply.bytes[1]]);
                    if !sent_ids.contains(&rid) {
                        // 不是本次自检同一套接字已发送的请求ID（旧批次/伪造/无关）。
                        unrelated_packets += 1;
                        if let (Some(lh), Some(idx)) = (listener, current_slot) {
                            lh.shared.record_probe_rx(idx, RX_UNRELATED);
                        }
                        continue;
                    }
                    if validate_self_test_reply(rid, &reply.bytes).is_err() {
                        bad_packets += 1;
                        if let (Some(lh), Some(idx)) = (listener, current_slot) {
                            lh.shared.record_probe_rx(idx, RX_BAD);
                        }
                        continue;
                    }
                    // 字节层合法：生产中还必须由本监听实例对同一来源端口/请求槽真实发送成功。
                    let Some(lh) = listener else {
                        if let Some(err) = self_test_stop_error(
                            cancelled, clock, deadline, started, attempt, bad_packets, unrelated_packets,
                            "合法应答成功返回前",
                        ) {
                            round_summaries.push(format!("r{attempt}:tx={round_tx_ms}ms,rx=late_ok"));
                            return Err(attach_round_summary(err, &round_summaries, None));
                        }
                        return Ok(SelfTestSuccess {
                            attempts: attempt,
                            elapsed_ms: clock.now().saturating_duration_since(started).as_millis() as u64,
                            bad_packets,
                            unrelated_packets,
                        });
                    };
                    let Some(idx) = lh.shared.slot_for_id(rid) else {
                        unrelated_packets += 1;
                        if let Some(cur_idx) = current_slot {
                            lh.shared.record_probe_rx(cur_idx, RX_UNRELATED);
                        }
                        continue;
                    };
                    lh.shared.record_probe_rx(idx, RX_VALID);
                    match wait_listener_send_marker(lh, idx, cancelled, deadline, clock) {
                        ProbeMarkerWait::Confirmed => {
                            if let Some(err) = self_test_stop_error(
                                cancelled, clock, deadline, started, attempt, bad_packets, unrelated_packets,
                                "监听发送成功标记确认后、成功返回前",
                            ) {
                                round_summaries.push(format!("r{attempt}:tx={round_tx_ms}ms,rx=late_confirmed"));
                                return Err(attach_round_summary(err, &round_summaries, listener));
                            }
                            return Ok(SelfTestSuccess {
                                attempts: attempt,
                                elapsed_ms: clock.now().saturating_duration_since(started).as_millis() as u64,
                                bad_packets,
                                unrelated_packets,
                            });
                        }
                        ProbeMarkerWait::BudgetExpired => {
                            round_summaries.push(format!("r{attempt}:tx={round_tx_ms}ms,rx=valid_marker_expired"));
                            return Err(attach_round_summary(
                                make_self_test_error(
                                    SelfTestKind::BudgetExpired,
                                    "本地 DNS 自检预算已耗尽：到达入口固定绝对截止后才确认到监听发送成功标记（不是用户取消，也不计成功）".to_string(),
                                    attempt,
                                    started,
                                    bad_packets,
                                    unrelated_packets,
                                ),
                                &round_summaries,
                                listener,
                            ));
                        }
                        ProbeMarkerWait::SendFailed => {
                            if Some(idx) == current_slot {
                                round_summaries.push(format!("r{attempt}:tx={round_tx_ms}ms,rx=valid_lsend_fail"));
                                return Err(attach_round_summary(
                                    make_self_test_error(
                                        SelfTestKind::ListenerSendFailed,
                                        "本地 DNS 监听线程已观测到本次自检请求，但发送应答失败"
                                            .to_string(),
                                        attempt,
                                        started,
                                        bad_packets,
                                        unrelated_packets,
                                    ),
                                    &round_summaries,
                                    listener,
                                ));
                            }
                            // 旧尝试槽的发送失败不能借一个看起来合法的字节包冒充成功；继续等待。
                            bad_packets += 1;
                            continue;
                        }
                        ProbeMarkerWait::Exited => {
                            round_summaries.push(format!("r{attempt}:tx={round_tx_ms}ms,rx=valid_listener_exited"));
                            return Err(attach_round_summary(
                                make_self_test_error(
                                    SelfTestKind::ThreadExited,
                                    "本地 DNS 监听线程在确认应答发送前已退出，未就绪".to_string(),
                                    attempt,
                                    started,
                                    bad_packets,
                                    unrelated_packets,
                                ),
                                &round_summaries,
                                listener,
                            ));
                        }
                        ProbeMarkerWait::Cancelled => {
                            round_summaries.push(format!("r{attempt}:tx={round_tx_ms}ms,rx=cancelled"));
                            return Err(attach_round_summary(
                                make_self_test_error(
                                    SelfTestKind::Cancelled,
                                    "本地 DNS 自检已取消".to_string(),
                                    attempt,
                                    started,
                                    bad_packets,
                                    unrelated_packets,
                                ),
                                &round_summaries,
                                listener,
                            ));
                        }
                        ProbeMarkerWait::NotObserved => {
                            round_summaries.push(format!("r{attempt}:tx={round_tx_ms}ms,rx=valid_zero_claim"));
                            return Err(attach_round_summary(
                                make_self_test_error(
                                    SelfTestKind::ListenerNotObserved,
                                    "本地 DNS 自检客户端已收到合法字节，但该监听实例在入口固定截止前未认领本次探针（零认领，不计成功）"
                                        .to_string(),
                                    attempt,
                                    started,
                                    bad_packets,
                                    unrelated_packets,
                                ),
                                &round_summaries,
                                listener,
                            ));
                        }
                        ProbeMarkerWait::Unconfirmed => {
                            round_summaries.push(format!("r{attempt}:tx={round_tx_ms}ms,rx=valid_unconfirmed"));
                            return Err(attach_round_summary(
                                make_self_test_error(
                                    SelfTestKind::ListenerSendUnconfirmed,
                                    "本地 DNS 自检客户端已收到合法字节，但监听侧发送成功标记在入口固定截止前未确认（不是用户取消）"
                                        .to_string(),
                                    attempt,
                                    started,
                                    bad_packets,
                                    unrelated_packets,
                                ),
                                &round_summaries,
                                listener,
                            ));
                        }
                    }
                    // 理论上以上分支全部 return/continue；continue 时仍受同一绝对截止约束。
                }
            }
        }

        if let Some(e) = recv_hard_error {
            round_summaries.push(format!("r{attempt}:tx={round_tx_ms}ms,rx=hard_err"));
            return Err(attach_round_summary(
                make_self_test_error(
                    SelfTestKind::Recv,
                    format!("本地 DNS 自检探针收包失败：{e}"),
                    attempt,
                    started,
                    bad_packets,
                    unrelated_packets,
                ),
                &round_summaries,
                listener,
            ));
        }

        let round_end_ms = clock.now().saturating_duration_since(started).as_millis() as u64;
        let round_bad_delta = bad_packets.saturating_sub(round_bad_before);
        let round_unrel_delta = unrelated_packets.saturating_sub(round_unrel_before);

        // 本次尝试窗口到期（未被合法应答确认）：按监听实例的真实观测状态分类。
        if let Some(lh) = listener {
            let Some(idx) = current_slot else {
                round_summaries.push(format!("r{attempt}:tx={round_tx_ms}ms,end={round_end_ms}ms,slot=missing"));
                return Err(attach_round_summary(
                    make_self_test_error(
                        SelfTestKind::NotReady,
                        "本地 DNS 自检内部观测槽缺失".to_string(),
                        attempt,
                        started,
                        bad_packets,
                        unrelated_packets,
                    ),
                    &round_summaries,
                    listener,
                ));
            };
            let slot_st = lh.shared.slots[idx].state.load(Ordering::SeqCst);
            let obs_ms = fmt_opt_us_ms(lh.shared.slots[idx].obs_us.load(Ordering::SeqCst));
            let lsend_ms = fmt_opt_us_ms(lh.shared.slots[idx].reply_send_us.load(Ordering::SeqCst));
            round_summaries.push(format!(
                "r{attempt}:tx={round_tx_ms}ms,end={round_end_ms}ms,st={},obs={obs_ms}ms,lsend={lsend_ms}ms,bad={round_bad_delta},unrel={round_unrel_delta}",
                probe_state_label(slot_st)
            ));
            match slot_st {
                PROBE_SENT_OK => {
                    last_kind = SelfTestKind::NoReply;
                    last_detail = format!(
                        "第 {attempt} 次探针已发出且监听线程确认已观测/发送，但客户端未在 {} ms 窗口内收到合法回包",
                        per_try.as_millis()
                    );
                }
                PROBE_LISTENER_SEND_FAILED => {
                    last_kind = SelfTestKind::ListenerSendFailed;
                    last_detail = format!("第 {attempt} 次探针已到达监听线程，但发送应答失败");
                }
                PROBE_CLIENT_SEND_FAILED => {
                    return Err(attach_round_summary(
                        make_self_test_error(
                            SelfTestKind::Send,
                            "本地 DNS 自检探针发送失败（发送结果标记为失败）".to_string(),
                            attempt,
                            started,
                            bad_packets,
                            unrelated_packets,
                        ),
                        &round_summaries,
                        listener,
                    ));
                }
                PROBE_RECEIVED => {
                    last_kind = SelfTestKind::ListenerSendUnconfirmed;
                    last_detail = format!(
                        "第 {attempt} 次探针监听线程已观测，但发送成功标记在窗口内未落定"
                    );
                }
                _ => {
                    last_kind = SelfTestKind::ListenerNotObserved;
                    last_detail = format!(
                        "第 {attempt} 次探针已由本套接字发出，但该监听实例未观测到本次请求"
                    );
                }
            }
        } else {
            round_summaries.push(format!(
                "r{attempt}:tx={round_tx_ms}ms,end={round_end_ms}ms,st=no_listener,bad={round_bad_delta},unrel={round_unrel_delta}"
            ));
            last_kind = SelfTestKind::ListenerNotObserved;
            last_detail = format!("第 {attempt} 次探针在 {} ms 内未收到合法回包", per_try.as_millis());
        }
        if attempt < SELF_TEST_ATTEMPTS {
            let nap_deadline = clock
                .now()
                .checked_add(SELF_TEST_RETRY_DELAY)
                .unwrap_or(deadline)
                .min(deadline);
            loop {
                if cancelled() {
                    return Err(attach_round_summary(
                        make_self_test_error(
                            SelfTestKind::Cancelled,
                            "本地 DNS 自检已取消（重试等待）".to_string(),
                            attempt,
                            started,
                            bad_packets,
                            unrelated_packets,
                        ),
                        &round_summaries,
                        listener,
                    ));
                }
                if let Some(lh) = listener
                    && lh.shared.state() == LISTENER_EXITED
                {
                    return Err(attach_round_summary(
                        make_self_test_error(
                            SelfTestKind::ThreadExited,
                            "本地 DNS 监听线程在自检重试等待期间已退出，未就绪".to_string(),
                            attempt,
                            started,
                            bad_packets,
                            unrelated_packets,
                        ),
                        &round_summaries,
                        listener,
                    ));
                }
                let now = clock.now();
                if now >= deadline {
                    return Err(attach_round_summary(
                        make_self_test_error(
                            SelfTestKind::BudgetExpired,
                            "本地 DNS 自检预算已耗尽：重试等待已到入口固定的绝对截止时间（不是用户取消）".to_string(),
                            attempt,
                            started,
                            bad_packets,
                            unrelated_packets,
                        ),
                        &round_summaries,
                        listener,
                    ));
                }
                if now >= nap_deadline {
                    break;
                }
                clock.sleep(SELF_TEST_RETRY_SLICE.min(nap_deadline - now));
            }
        }
    }

    // 仅错包必须最终失败：只要本轮确实收到过不合格/错值包且没有合法应答，就归为错包而不是就绪。
    if (bad_packets > 0 || unrelated_packets > 0)
        && matches!(
            last_kind,
            SelfTestKind::ListenerNotObserved | SelfTestKind::NoReply | SelfTestKind::Invalid
        )
    {
        last_kind = SelfTestKind::Invalid;
        if last_detail.is_empty() {
            last_detail = "本地 DNS 自检只收到错包/无关包，未收到本次请求的合法应答".to_string();
        }
    }
    let final_detail = if last_kind == SelfTestKind::Invalid {
        format!(
            "本地 DNS 自检未通过：{last_detail}（不合格包 {} 个，无关/旧批次包 {} 个，已发送 {} 次）",
            bad_packets, unrelated_packets, attempts_done
        )
    } else if attempts_done < SELF_TEST_ATTEMPTS && clock.now() >= deadline {
        format!(
            "本地 DNS 自检未通过：总预算已用尽（{last_detail}；不合格包 {} 个，无关/旧批次包 {} 个，已发送 {} 次）",
            bad_packets, unrelated_packets, attempts_done
        )
    } else {
        format!(
            "本地 DNS 自检未通过：{last_detail}（不合格包 {} 个，无关/旧批次包 {} 个，已发送 {} 次）",
            bad_packets, unrelated_packets, attempts_done
        )
    };
    Err(attach_round_summary(
        make_self_test_error(
            last_kind,
            final_detail,
            attempts_done,
            started,
            bad_packets,
            unrelated_packets,
        ),
        &round_summaries,
        listener,
    ))
}

/// 测试兼容包装：只在调用时取一次系统时钟并夹到1600ms，然后与生产共用 `run_self_test_until`；生产入口不使用本包装。
fn run_self_test_with_probe(
    probe: &mut dyn SelfTestProbe,
    server: SocketAddr,
    listener: Option<&ListenerHandle>,
    cancelled: &dyn Fn() -> bool,
    budget: Duration,
) -> Result<SelfTestSuccess, SelfTestError> {
    let clock = SystemSelfTestClock;
    let started = clock.now();
    let deadline = started
        .checked_add(budget.min(SELF_TEST_TOTAL_BUDGET))
        .unwrap_or_else(|| started + Duration::from_secs(24 * 3600));
    run_self_test_until(probe, server, listener, cancelled, started, deadline, &clock)
}

/// 仅用于不绑定监听实例的回环自检（旧测试对照/协议单测）；生产启动路径必须使用 self_test_listener_instance。
fn self_test_local_dns_cancellable(
    port: u16,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), SelfTestError> {
    let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let mut probe = UdpSelfTestProbe::new().map_err(|e| {
        make_self_test_error(
            SelfTestKind::NotReady,
            format!("本地 DNS 自检未就绪：{e}"),
            0,
            Instant::now(),
            0,
            0,
        )
    })?;
    run_self_test_with_probe(
        &mut probe,
        server,
        None,
        cancelled,
        SELF_TEST_TOTAL_BUDGET,
    )
    .map(|_| ())
}

fn self_test_local_dns(port: u16) -> Result<(), SelfTestError> {
    self_test_local_dns_cancellable(port, &|| false)
}

/// 无害高位端口回环对照探测（`127.0.0.1:0 -> 127.0.0.1:0`，≤150ms，零 `:53` 接触、零系统改动）。
fn probe_high_port_loopback_ok(timeout: Duration) -> bool {
    let deadline = deadline_from_budget(timeout.min(HIGH_PORT_LOOPBACK_TIMEOUT));
    let Ok(srv) = bind_exclusive_udp_v4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)) else {
        return false;
    };
    let Ok(cli) = bind_exclusive_udp_v4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)) else {
        return false;
    };
    let Ok(srv_addr) = srv.local_addr() else {
        return false;
    };
    let Ok(cli_addr) = cli.local_addr() else {
        return false;
    };
    let req_id = (PROBE_SEQ.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16;
    let req = build_self_test_query(req_id);
    if cli.send_to(&req, srv_addr).is_err() {
        return false;
    }
    let rem = remaining_budget(deadline);
    if rem.is_zero() || srv.set_read_timeout(Some(rem)).is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    let Ok((n, from)) = srv.recv_from(&mut buf) else {
        return false;
    };
    if from != cli_addr {
        return false;
    }
    let Some(q) = parse_dns_question(&buf[..n]) else {
        return false;
    };
    let resp = build_self_test_response(&buf[..n], &q);
    if srv.send_to(&resp, cli_addr).is_err() {
        return false;
    }
    let rem2 = remaining_budget(deadline);
    if rem2.is_zero() || cli.set_read_timeout(Some(rem2)).is_err() {
        return false;
    }
    let Ok((rn, rfrom)) = cli.recv_from(&mut buf) else {
        return false;
    };
    rfrom == srv_addr && validate_self_test_reply(req_id, &buf[..rn]).is_ok()
}

fn maybe_annotate_sport53_block(
    actual_port: u16,
    err: &mut SelfTestError,
    probe_fn: impl FnOnce() -> bool,
) {
    if actual_port != DEFAULT_DNS_PORT || err.kind != SelfTestKind::NoReply {
        return;
    }
    if probe_fn() {
        err.loopback_sport53_blocked = true;
        err.detail.push_str(&format!(
            "；loopback_sport53_blocked=true：{SPORT53_BLOCK_ADVICE}"
        ));
    }
}

/// 生产自检入口：在创建探针套接字之前只取一次时钟，固定绝对截止 `min(调用方原截止, 入口时刻+1600ms)`，
/// 之后连同 started 原样透传至全流程（建socket、就绪、send/recv、重试、标记读取、成功返回）；绝不重新起算预算。
fn self_test_listener_instance(
    listener: &ListenerHandle,
    port: u16,
    cancelled: &dyn Fn() -> bool,
    caller_deadline: Instant,
) -> Result<SelfTestSuccess, SelfTestError> {
    let clock = SystemSelfTestClock;
    let mut res = self_test_listener_instance_with(
        listener,
        port,
        cancelled,
        caller_deadline,
        &clock,
        || UdpSelfTestProbe::new(),
    );
    if let Err(ref mut err) = res {
        maybe_annotate_sport53_block(port, err, || {
            probe_high_port_loopback_ok(HIGH_PORT_LOOPBACK_TIMEOUT)
        });
    }
    res
}

/// 可控时钟/可注入探针构造的入口实现（测试专用注入点；生产固定 System 时钟 + 真回环 Udp 套接字）。
fn self_test_listener_instance_with<P: SelfTestProbe, F: FnOnce() -> Result<P, String>>(
    listener: &ListenerHandle,
    port: u16,
    cancelled: &dyn Fn() -> bool,
    caller_deadline: Instant,
    clock: &dyn SelfTestClock,
    create_probe: F,
) -> Result<SelfTestSuccess, SelfTestError> {
    let started = clock.now();
    let hard_deadline = started
        .checked_add(SELF_TEST_TOTAL_BUDGET)
        .unwrap_or_else(|| started + Duration::from_secs(24 * 3600));
    let deadline = caller_deadline.min(hard_deadline);
    if started >= deadline {
        return Err(make_self_test_error(
            SelfTestKind::BudgetExpired,
            "本地 DNS 自检预算已耗尽：入口时刻已到固定绝对截止，未创建探针套接字、未发包、未发起接管（不是用户取消）".to_string(),
            0,
            started,
            0,
            0,
        ));
    }
    let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let mut probe = create_probe().map_err(|e| {
        make_self_test_error(
            SelfTestKind::NotReady,
            format!("本地 DNS 自检未就绪：{e}"),
            0,
            started,
            0,
            0,
        )
    })?;
    // create_probe 的耗时计入同一入口固定截止；绝不在建 socket 之后重算/增加预算。
    run_self_test_until(&mut probe, server, Some(listener), cancelled, started, deadline, clock)
}


// ── Windows 真实后端（仅生产路径调用；测试一律注入假后端） ───────────────────

fn json_string_list(v: Option<&serde_json::Value>) -> Vec<String> {
    match v {
        Some(serde_json::Value::Array(a)) => a
            .iter()
            .filter_map(|s| s.as_str().map(|x| x.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        Some(serde_json::Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                Vec::new()
            } else {
                vec![t.to_string()]
            }
        }
        _ => Vec::new(),
    }
}

fn parse_adapter_snapshots_json(trimmed: &str) -> Result<Vec<AdapterSnapshot>, String> {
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
        let name = item
            .get("name")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let guid = item
            .get("guid")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let description = item
            .get("desc")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let is_up = item.get("is_up").and_then(|x| x.as_bool()).unwrap_or(false);
        if if_index == 0 {
            continue;
        }
        let static_raw = item.get("static_ns").and_then(|x| x.as_str()).unwrap_or("");
        let static_servers: Vec<String> = static_raw
            .split(|c: char| c == ',' || c.is_whitespace())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let servers = json_string_list(item.get("servers"));
        // 能力位缺失/null/非布尔统一为 None：只认操作系统明确给出的 true/false 配对。
        let hardware_interface = item.get("hardware").and_then(|x| x.as_bool());
        let virtual_adapter = item.get("virtual").and_then(|x| x.as_bool());
        out.push(AdapterSnapshot {
            guid,
            if_index,
            name,
            description,
            is_up,
            servers,
            static_servers,
            hardware_interface,
            virtual_adapter,
        });
    }
    Ok(out)
}

fn snapshot_adapters_windows(timeout: Duration) -> Result<Vec<AdapterSnapshot>, String> {
    let ps = r#"
$ErrorActionPreference = 'Stop'
$res = @()
$adapters = @(Get-NetAdapter)
foreach ($a in $adapters) {
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($a.InterfaceGuid)"
    $staticNs = ''
    if (Test-Path $regPath) {
        $prop = Get-ItemProperty -Path $regPath -Name 'NameServer' -ErrorAction SilentlyContinue
        if ($prop -and $prop.NameServer) { $staticNs = [string]$prop.NameServer }
    }
    $servers = @()
    $dns = Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if ($dns) { $servers = @($dns.ServerAddresses | Where-Object { $_ }) }
    $hw = $null
    if ($null -ne $a.HardwareInterface) { $hw = [bool]$a.HardwareInterface }
    $virt = $null
    if ($null -ne $a.Virtual) { $virt = [bool]$a.Virtual }
    $res += [PSCustomObject]@{
        guid = [string]$a.InterfaceGuid
        if_index = [uint32]$a.ifIndex
        name = [string]$a.Name
        desc = [string]$a.InterfaceDescription
        is_up = [bool]($a.Status -eq 'Up')
        static_ns = [string]$staticNs
        servers = @($servers)
        hardware = $hw
        virtual = $virt
    }
}
ConvertTo-Json -InputObject $res -Depth 4 -Compress
"#;
    let raw = run_hidden_powershell(ps, timeout)?;
    parse_adapter_snapshots_json(raw.trim())
}

fn windows_pid_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, GetLastError, STILL_ACTIVE,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    // SAFETY: 仅查询进程存活，不写入目标进程；句柄用后立即关闭。
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            // 拒绝访问通常说明进程仍存在（受保护/更高权限）；保守视为存活。
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(h, &mut code);
        CloseHandle(h);
        ok != 0 && code == STILL_ACTIVE as u32
    }
}

struct WindowsDnsBackend;

impl DnsSystemBackend for WindowsDnsBackend {
    fn is_elevated(&self) -> bool {
        crate::sysinfo::is_elevated()
    }

    fn list_adapters(&self, timeout: Duration) -> Result<Vec<AdapterSnapshot>, String> {
        snapshot_adapters_windows(timeout)
    }

    fn apply_adapter_dns(
        &self,
        adapter: &AdapterSnapshot,
        target: &DnsTarget,
        timeout: Duration,
    ) -> Result<(), String> {
        if timeout.is_zero() {
            return Err("后端调用超出剩余时间预算（0 ms），未执行".to_string());
        }
        if adapter.if_index == 0 {
            return Err("网卡接口索引无效".to_string());
        }
        let action = match target {
            DnsTarget::Takeover => {
                "Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @('127.0.0.1')"
                    .to_string()
            }
            DnsTarget::Automatic => {
                "Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses".to_string()
            }
            DnsTarget::Static(servers) => {
                let mut quoted = Vec::new();
                for s in servers {
                    let t = s.trim();
                    if t.parse::<Ipv4Addr>().is_err() {
                        return Err("原始静态 DNS 含非法 IPv4 地址，拒绝写入".to_string());
                    }
                    quoted.push(format!("'{t}'"));
                }
                if quoted.is_empty() {
                    return Err("静态 DNS 列表为空".to_string());
                }
                format!(
                    "Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @({})",
                    quoted.join(",")
                )
            }
        };
        let ps = format!(
            "$ErrorActionPreference = 'Stop'; $idx = {}; try {{ {action} }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}",
            adapter.if_index
        );
        run_hidden_powershell(&ps, timeout).map(|_| ())
    }

    fn flush_cache(&self) -> bool {
        hosts::flush_dns_cache()
    }

    fn cleanup_legacy_hosts(&self) {
        if crate::sysinfo::is_elevated() && hosts::current_system_hosts_active_count() > 0 {
            let _ = hosts::restore_hosts_at_path(&hosts::system_hosts_path());
            let _ = hosts::flush_dns_cache();
        }
    }

    fn exit_unconfirmed(&self) -> bool {
        real_exit_unconfirmed()
    }

    fn pid_alive(&self, pid: u32) -> bool {
        windows_pid_alive(pid)
    }
}

struct DnsEnv<'a> {
    backend: &'a dyn DnsSystemBackend,
    log: &'a dyn DnsStageLog,
    backup_path: Option<PathBuf>,
    filters_dir: PathBuf,
    user_rules_file: Option<PathBuf>,
    /// 生产固定 53；测试注入 0 使用临时端口，绝不绑定真实 53。
    takeover_port: u16,
    /// 生产 true（查询计数落盘）；测试 false，保证绝不写真实配置。
    record_global_stats: bool,
    /// 测试注入自检结果；生产 None 走真实本机回环握手。
    selftest_override: Option<&'a (dyn Fn(u16) -> Result<SelfTestSuccess, SelfTestError> + Send + Sync)>,
    /// 测试观察阶段点（生产 None）。
    stage_hook: Option<&'a (dyn Fn(&str) + Send + Sync)>,
}

impl DnsEnv<'_> {
    fn stage(&self, line: &str) {
        self.log.emit(line);
        if let Some(h) = self.stage_hook {
            h(line);
        }
    }

    /// 自检只针对传入的这个监听实例句柄/端口；`cancelled` 必须是原始用户取消闭包（不含截止），
    /// `deadline` 是调用方原截止；入口内部固定 min(deadline, 入口+1600ms) 并返回完整 SelfTestSuccess 供脱敏成功日志使用。
    fn run_self_test_on(
        &self,
        listener: &ListenerHandle,
        port: u16,
        cancelled: &dyn Fn() -> bool,
        deadline: Instant,
    ) -> Result<SelfTestSuccess, SelfTestError> {
        if let Some(f) = self.selftest_override {
            return f(port);
        }
        self_test_listener_instance(listener, port, cancelled, deadline)
    }
}

fn production_env() -> DnsEnv<'static> {
    static REAL_BACKEND: WindowsDnsBackend = WindowsDnsBackend;
    static REAL_LOG: RealStageLog = RealStageLog;
    DnsEnv {
        backend: &REAL_BACKEND,
        log: &REAL_LOG,
        backup_path: dns_backup_path(),
        filters_dir: hosts::filters_cache_dir().unwrap_or_default(),
        user_rules_file: hosts::user_rules_file_path(),
        takeover_port: DEFAULT_DNS_PORT,
        record_global_stats: true,
        selftest_override: None,
        stage_hook: None,
    }
}
// ── 5) 运行时控制面：监听 / 自检 / 热重载 / 接管 / 停止 ─────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
struct DnsDynamicConfig {
    primary_upstream: SocketAddr,
    fallback_upstream: SocketAddr,
    block_mode: DnsBlockMode,
    upstream_protocol: DnsUpstreamProtocol,
    doh_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BackupRef {
    owner_token: String,
    generation: u64,
}

struct RunningDnsServer {
    port: u16,
    takeover_active: bool,
    backup_ref: Option<BackupRef>,
    stop_flag: Arc<AtomicBool>,
    rules: Arc<RwLock<Arc<DnsRuleSet>>>,
    dyn_cfg: Arc<RwLock<DnsDynamicConfig>>,
    cache: Arc<Mutex<DnsCache>>,
    listener_thread: Option<JoinHandle<()>>,
    /// 同端口轻量 TCP DNS 监听线程（随 stop_flag 优雅停止并 join）。
    tcp_thread: Option<JoinHandle<()>>,
    /// 持有监听端口套接字克隆的转发工作线程；停止时必须一并回收后再允许同端口重建。
    worker_threads: Vec<JoinHandle<()>>,
    /// 该监听线程实例专属的自检观测句柄（随服务器对象移动/克隆，旧实例无法冒充新实例）。
    listener: ListenerHandle,
    record_global_stats: bool,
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
static PERSISTED_STATS: OnceLock<Mutex<Option<DnsStats>>> = OnceLock::new();
static STATS_VERSION: AtomicU64 = AtomicU64::new(0);
static STATS_FLUSHED_VERSION: AtomicU64 = AtomicU64::new(0);
static STATS_DIRTY: AtomicBool = AtomicBool::new(false);
static STATS_FLUSH_LOCK: Mutex<()> = Mutex::new(());
static STATS_FLUSHER_STARTED: AtomicBool = AtomicBool::new(false);
static STATS_FLUSH_NOTIFY: OnceLock<(Mutex<u64>, Condvar)> = OnceLock::new();
static UDP_RECV_ERR_TOTAL: AtomicU64 = AtomicU64::new(0);
static JOB_SEND_FAIL_TOTAL: AtomicU64 = AtomicU64::new(0);
static TCP_CONN_REJECTED_TOTAL: AtomicU64 = AtomicU64::new(0);
static DOH_OK_TOTAL: AtomicU64 = AtomicU64::new(0);
static DOH_FALLBACK_TOTAL: AtomicU64 = AtomicU64::new(0);
static DOH_FALLBACK_WARN_LAST_MS: AtomicU64 = AtomicU64::new(0);
/// 仅串行化 dns.rs 内部的状态变更（不是取消标志；取消只由每次请求传入的闭包决定）。
static DNS_OP_LOCK: Mutex<()> = Mutex::new(());

thread_local! {
    /// 本线程当前持有的 DNS 操作租约深度：用于同线程重入立即拒绝（包括 panic hook 同线程自死锁路径）。
    static DNS_OP_HELD_DEPTH: Cell<u32> = const { Cell::new(0) };
}

/// 有界取得的 DNS 操作租约；释放时同时清除线程本地持锁标记。
struct DnsOpLease {
    _guard: MutexGuard<'static, ()>,
}

impl Drop for DnsOpLease {
    fn drop(&mut self) {
        DNS_OP_HELD_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnsOpLockError {
    PanicContext,
    Reentrant,
    Timeout { waited: Duration },
}

impl DnsOpLockError {
    fn tag(self) -> &'static str {
        match self {
            DnsOpLockError::PanicContext => "panic_context",
            DnsOpLockError::Reentrant => "reentrant_same_thread",
            DnsOpLockError::Timeout { .. } => "lock_timeout",
        }
    }

    fn notice(self, budget: Duration) -> String {
        match self {
            DnsOpLockError::PanicContext => {
                "处于 panic 处理上下文，已在入口立即跳过 DNS 操作（未取锁、未发起后端调用、未改动网卡/监听/备份）".to_string()
            }
            DnsOpLockError::Reentrant => {
                "当前线程已持有 DNS 操作锁，拒绝重入（未取锁、未发起后端调用、未改动网卡/监听/备份）".to_string()
            }
            DnsOpLockError::Timeout { waited } => format!(
                "等待 DNS 操作锁超时（总预算 {} ms，已等待 {} ms）；未取得锁，未执行任何 DNS 操作，未改动网卡/监听/备份",
                budget.as_millis(),
                waited.as_millis()
            ),
        }
    }
}

/// 预算入口统一的限时取锁：
/// - panic 上下文（如 main 的 panic hook 调孤儿恢复）：入口立即跳过，不取锁、不等待，避免自死锁/拖慢崩溃日志；
/// - 同线程重入：入口立即拒绝，避免自锁；
/// - 其他线程持锁：每 2ms try_lock 轮询直到本次 deadline；预算为 0 且锁空闲时仍允许一次 try_lock（保留零预算既有语义），
///   锁忙则立即报争锁超时；争锁失败不产生任何后端/文件/配置副作用；
/// - 锁中毒（持锁线程 panic 展开）时取回内部 guard 继续，不让一次 panic 永久瘫痪后续恢复。
fn acquire_dns_op_lock(budget: Duration) -> Result<DnsOpLease, DnsOpLockError> {
    if std::thread::panicking() {
        return Err(DnsOpLockError::PanicContext);
    }
    if DNS_OP_HELD_DEPTH.with(|d| d.get()) > 0 {
        return Err(DnsOpLockError::Reentrant);
    }
    let started = Instant::now();
    let deadline = deadline_from_budget(budget);
    let mut waited = false;
    loop {
        if waited && remaining_budget(deadline).is_zero() {
            return Err(DnsOpLockError::Timeout {
                waited: started.elapsed(),
            });
        }
        let guard = match DNS_OP_LOCK.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => {
                waited = true;
                let rem = remaining_budget(deadline);
                if rem.is_zero() {
                    return Err(DnsOpLockError::Timeout {
                        waited: started.elapsed(),
                    });
                }
                std::thread::sleep(rem.min(Duration::from_millis(2)));
                continue;
            }
        };
        DNS_OP_HELD_DEPTH.with(|d| d.set(d.get() + 1));
        return Ok(DnsOpLease { _guard: guard });
    }
}

fn runtime_cell() -> &'static Mutex<Option<RunningDnsServer>> {
    DNS_RUNTIME.get_or_init(|| Mutex::new(None))
}

fn blocks_cell() -> &'static Mutex<VecDeque<DnsBlockEvent>> {
    RECENT_BLOCKS.get_or_init(|| Mutex::new(VecDeque::with_capacity(100)))
}

fn current_day_key() -> i64 {
    unix_secs().saturating_add(8 * 3600) / 86_400
}

fn stats_cell() -> &'static Mutex<Option<DnsStats>> {
    PERSISTED_STATS.get_or_init(|| Mutex::new(None))
}

/// 读取内存中最新的持久化 DNS 统计（供配置保存时防旧快照回退计数）。
pub fn current_persisted_stats() -> DnsStats {
    if let Some(cell) = PERSISTED_STATS.get() {
        let g = cell.lock().unwrap_or_else(|e| e.into_inner());
        g.as_ref()
            .cloned()
            .unwrap_or_default()
            .normalized_for_day(current_day_key())
    } else {
        DnsStats::default()
    }
}

fn stats_for_status() -> DnsStats {
    let mut g = stats_cell().lock().unwrap_or_else(|e| e.into_inner());
    if g.is_none() {
        // 仅状态查询路径读取一次持久化计数；测试若使用带假后端的 start_or_reload 会在成功时初始化 cell，不触碰真实配置。
        *g = Some(hosts::load_config().dns_stats);
    }
    g.as_ref()
        .cloned()
        .unwrap_or_default()
        .normalized_for_day(current_day_key())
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

fn stats_flush_notify() -> &'static (Mutex<u64>, Condvar) {
    STATS_FLUSH_NOTIFY.get_or_init(|| (Mutex::new(0), Condvar::new()))
}

/// 可测试的单调版本号落盘决策：仅当 dirty && version > flushed 才需要写盘，防止旧快照回写复活。
fn stats_flush_needed(dirty: bool, version: u64, flushed_version: u64) -> bool {
    dirty && version > flushed_version
}

/// 在 `stats_cell()` 锁内原子推进 `STATS_FLUSHED_VERSION` 并仅当无更新版本时清 `STATS_DIRTY`（消除 TOCTOU）。
fn mark_stats_flushed(ver: u64) {
    let _g = stats_cell().lock().unwrap_or_else(|e| e.into_inner());
    STATS_FLUSHED_VERSION.fetch_max(ver, Ordering::SeqCst);
    if STATS_VERSION.load(Ordering::SeqCst) <= STATS_FLUSHED_VERSION.load(Ordering::SeqCst) {
        STATS_DIRTY.store(false, Ordering::SeqCst);
    }
}

/// 异步低频落盘入口（由独立后台线程或停服路径调用，绝不在 `dns-guard` 收包循环上调用）。
fn flush_pending_stats_now() {
    if !STATS_DIRTY.load(Ordering::SeqCst) {
        return;
    }
    let _disk_guard = STATS_FLUSH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ver, snapshot) = {
        let g = stats_cell().lock().unwrap_or_else(|e| e.into_inner());
        let ver = STATS_VERSION.load(Ordering::SeqCst);
        let flushed = STATS_FLUSHED_VERSION.load(Ordering::SeqCst);
        let dirty = STATS_DIRTY.load(Ordering::SeqCst);
        if !stats_flush_needed(dirty, ver, flushed) {
            return;
        }
        let Some(s) = g.as_ref().cloned() else {
            return;
        };
        (ver, s)
    };
    hosts::persist_dns_stats_only(&snapshot);
    mark_stats_flushed(ver);
}

fn ensure_stats_flusher_started() {
    if STATS_FLUSHER_STARTED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let pair = stats_flush_notify();
    let res = std::thread::Builder::new()
        .name("dns-stats-flush".to_string())
        .spawn(move || {
            let mut last_gen = *pair.0.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                {
                    let g = pair.0.lock().unwrap_or_else(|e| e.into_inner());
                    if *g == last_gen {
                        let (g2, _) = pair
                            .1
                            .wait_timeout(g, STATS_FLUSH_INTERVAL)
                            .unwrap_or_else(|e| e.into_inner());
                        last_gen = *g2;
                    } else {
                        last_gen = *g;
                    }
                }
                flush_pending_stats_now();
            }
        });
    if let Err(e) = res {
        STATS_FLUSHER_STARTED.store(false, Ordering::SeqCst);
        log_warn(&format!("dns stage=stats_flusher result=spawn_failed err={e}"));
    }
}

fn record_dns_query(blocked: Option<(&DnsQuestion, String)>) {
    SESSION_QUERIES.fetch_add(1, Ordering::Relaxed);
    let is_blocked = blocked.is_some();
    if is_blocked {
        SESSION_BLOCKED.fetch_add(1, Ordering::Relaxed);
    }
    let day = current_day_key();
    {
        let mut g = stats_cell().lock().unwrap_or_else(|e| e.into_inner());
        let entry = g.get_or_insert_with(DnsStats::default);
        entry.record_at(day, is_blocked);
        STATS_VERSION.fetch_add(1, Ordering::SeqCst);
        STATS_DIRTY.store(true, Ordering::SeqCst);
    }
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
    // 彻底移出同步磁盘 IO：由独立 `dns-stats-flush` 线程低频合并落盘，停服/重置时同步 flush。
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnsListenErrorKind {
    AddressInUse,
    OtherBind,
    SocketClone,
    ListenerSpawn,
}

impl DnsListenErrorKind {
    fn label(self) -> &'static str {
        match self {
            DnsListenErrorKind::AddressInUse => "address_in_use",
            DnsListenErrorKind::OtherBind => "other_bind_error",
            DnsListenErrorKind::SocketClone => "socket_clone_failed",
            DnsListenErrorKind::ListenerSpawn => "listener_spawn_failed",
        }
    }
}

#[derive(Debug, Clone)]
struct DnsListenError {
    kind: DnsListenErrorKind,
    message: String,
}

impl std::fmt::Display for DnsListenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// 只有真正的地址占用才报 address_in_use；非地址占用的绑定/权限/策略错误一律 other_bind_error，绝不猜测品牌或占用者。
fn classify_bind_error(port: u16, err: &std::io::Error) -> DnsListenError {
    let in_use = err.kind() == std::io::ErrorKind::AddrInUse || err.raw_os_error() == Some(10048);
    if in_use {
        let hint = win_sock_hint(err.raw_os_error())
            .map(|h| format!("；诊断：{h}"))
            .unwrap_or_default();
        DnsListenError {
            kind: DnsListenErrorKind::AddressInUse,
            message: format!(
                "绑定本地 DNS 端口 127.0.0.1:{port} 失败：地址已被占用（address_in_use，具体占用者未确认）：{err}{hint}"
            ),
        }
    } else {
        let hint = win_sock_hint(err.raw_os_error())
            .map(|h| format!("；诊断：{h}"))
            .unwrap_or_default();
        DnsListenError {
            kind: DnsListenErrorKind::OtherBind,
            message: format!(
                "绑定本地 DNS 端口 127.0.0.1:{port} 失败：非地址占用的绑定错误（other_bind_error）：{err}{hint}"
            ),
        }
    }
}

static UPSTREAM_TX_SEQ: OnceLock<AtomicU32> = OnceLock::new();

fn random_u32_seed() -> u32 {
    let mut buf = [0u8; 4];
    // SAFETY: 栈上 4B 可写缓冲，仅请求系统首选随机源生成非敏感事务 ID 初值。
    let status = unsafe {
        windows_sys::Win32::Security::Cryptography::BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            windows_sys::Win32::Security::Cryptography::BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status >= 0 {
        return u32::from_le_bytes(buf);
    }
    let mut h = RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    h.write_u64(unix_ms());
    (h.finish() & 0xFFFF_FFFF) as u32
}

fn next_upstream_txid() -> u16 {
    let seq = UPSTREAM_TX_SEQ.get_or_init(|| AtomicU32::new(random_u32_seed()));
    // 奇数步长 0x9E37 与 65536 互质：全周期不重复且不按连续 +1 顺序暴露。
    (seq.fetch_add(0x9E37, Ordering::Relaxed) & 0xFFFF) as u16
}

fn next_upstream_txid_excluding(client_id: u16) -> u16 {
    let id = next_upstream_txid();
    if id == client_id {
        next_upstream_txid()
    } else {
        id
    }
}

/// 上游回包必须同时满足：本次重写后的上游事务ID、QR=1、问题段唯一且域名/类型/类别与本次问题一致。
/// 来源地址由调用方在 recv_from 处单独严格比较；此处绝不查看/记录任何用户查询以外的日志。
fn upstream_reply_matches_query(reply: &[u8], question: &DnsQuestion, upstream_id: u16) -> bool {
    if reply.len() < 12 {
        return false;
    }
    if u16::from_be_bytes([reply[0], reply[1]]) != upstream_id {
        return false;
    }
    if (u16::from_be_bytes([reply[2], reply[3]]) & 0x8000) == 0 {
        return false;
    }
    if u16::from_be_bytes([reply[4], reply[5]]) != 1 {
        return false;
    }
    let Ok((qname, pos)) = decode_dns_name(reply, 12) else {
        return false;
    };
    if qname != question.qname || pos + 4 > reply.len() {
        return false;
    }
    let qtype = u16::from_be_bytes([reply[pos], reply[pos + 1]]);
    let qclass = u16::from_be_bytes([reply[pos + 2], reply[pos + 3]]);
    qtype == question.qtype && qclass == question.qclass
}

fn join_thread_logged_with(label: &str, h: JoinHandle<()>, on_err: impl FnOnce(&str)) {
    if let Err(payload) = h.join() {
        let kind = if payload.is::<&'static str>() || payload.is::<String>() {
            "string_panic"
        } else {
            "other_panic"
        };
        on_err(&format!("guard-dns thread_panic thread={label} kind={kind}"));
    }
}

fn join_thread_logged(label: &str, h: JoinHandle<()>) {
    join_thread_logged_with(label, h, |line| crate::log::error(line));
}

/// 启动期 RAII 守卫：任一早退路径自动置 `stop_flag=true`、丢弃 `job_tx` 并 join 所有已启动线程，杜绝端口句柄泄漏。
struct SpawnAbortGuard {
    armed: bool,
    stop_flag: Arc<AtomicBool>,
    job_tx: Option<mpsc::Sender<UpstreamJob>>,
    tcp_thread: Option<JoinHandle<()>>,
    worker_threads: Vec<JoinHandle<()>>,
}

impl SpawnAbortGuard {
    fn disarm(mut self) -> (Option<JoinHandle<()>>, Vec<JoinHandle<()>>) {
        self.armed = false;
        self.job_tx.take();
        (
            self.tcp_thread.take(),
            std::mem::take(&mut self.worker_threads),
        )
    }
}

impl Drop for SpawnAbortGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.stop_flag.store(true, Ordering::SeqCst);
        self.job_tx.take();
        if let Some(h) = self.tcp_thread.take() {
            join_thread_logged("dns-tcp-abort", h);
        }
        for (idx, h) in self.worker_threads.drain(..).enumerate() {
            join_thread_logged(&format!("dns-fwd-{idx}-abort"), h);
        }
    }
}

/// 按目标地址族惰性创建并复用 IPv4/IPv6 上游 UDP socket（均关闭 Windows `SIO_UDP_CONNRESET`）。
#[derive(Default)]
struct UpstreamSockets {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
}

impl UpstreamSockets {
    fn socket_for(&mut self, target: SocketAddr) -> Option<&UdpSocket> {
        if target.is_ipv4() {
            if self.v4.is_none() {
                let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
                disable_udp_connreset(&s);
                self.v4 = Some(s);
            }
            self.v4.as_ref()
        } else {
            if self.v6.is_none() {
                let s = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()?;
                disable_udp_connreset(&s);
                self.v6 = Some(s);
            }
            self.v6.as_ref()
        }
    }
}

fn cache_upstream_reply_if_safe(
    cache: &Mutex<DnsCache>,
    raw_query: &[u8],
    question: &DnsQuestion,
    reply: &[u8],
    came_from_tcp: bool,
) {
    if reply.len() < 12 {
        return;
    }
    let flags = u16::from_be_bytes([reply[2], reply[3]]);
    let rcode = flags & 0x000F;
    let truncated = (flags & 0x0200) != 0;
    if rcode != 0 || truncated {
        return;
    }
    // TCP 截断回退获得的超大响应不塞进共享 UDP 缓存，避免普通 UDP 客户端收到超长包。
    if came_from_tcp && reply.len() > 512 {
        return;
    }
    let Some(min_ttl) = extract_min_ttl(reply) else {
        return;
    };
    if min_ttl == 0 {
        return;
    }
    let key = cache_key_from_packet(raw_query, question);
    cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, reply.to_vec(), min_ttl);
}

fn forward_dns_upstream_udp(
    sockets: &mut UpstreamSockets,
    raw_pkt: &[u8],
    question: &DnsQuestion,
    targets: [SocketAddr; 2],
    stop_flag: &AtomicBool,
    resp_buf: &mut [u8],
) -> Option<Vec<u8>> {
    let client_id = u16::from_be_bytes([raw_pkt[0], raw_pkt[1]]);
    let upstream_id = next_upstream_txid_excluding(client_id);
    let mut out_pkt = raw_pkt.to_vec();
    out_pkt[0..2].copy_from_slice(&upstream_id.to_be_bytes());
    for target in targets {
        if stop_flag.load(Ordering::Relaxed) {
            return None;
        }
        let Some(upstream_sock) = sockets.socket_for(target) else {
            continue;
        };
        if upstream_sock.send_to(&out_pkt, target).is_err() {
            continue;
        }
        let target_deadline = Instant::now()
            .checked_add(DNS_UPSTREAM_TIMEOUT)
            .unwrap_or_else(|| Instant::now() + DNS_UPSTREAM_TIMEOUT);
        loop {
            if stop_flag.load(Ordering::Relaxed) {
                return None;
            }
            let remain = target_deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                break;
            }
            if upstream_sock
                .set_read_timeout(Some(remain.min(Duration::from_millis(100))))
                .is_err()
            {
                break;
            }
            match upstream_sock.recv_from(resp_buf) {
                Ok((n, from)) => {
                    if from != target {
                        continue;
                    }
                    if !upstream_reply_matches_query(&resp_buf[..n], question, upstream_id) {
                        continue;
                    }
                    let mut reply = resp_buf[..n].to_vec();
                    reply[0..2].copy_from_slice(&raw_pkt[0..2]);
                    return Some(reply);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
    }
    None
}

/// 判断当前查询是否应走 DoH：Udp 一律 false；Doh 模式下仅当 qname 精确等于 DoH URL 的 host
/// （忽略大小写与尾部点）时返回 false 强制走 UDP 上游，防 OS 解析 DoH 域名自身造成自举回环。
fn should_route_via_doh(qname: &str, protocol: DnsUpstreamProtocol, doh_host: &str) -> bool {
    if protocol != DnsUpstreamProtocol::Doh {
        return false;
    }
    let q = qname.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = doh_host.trim().trim_end_matches('.').to_ascii_lowercase();
    h.is_empty() || q != h
}

/// 运行期 DoH 统计计数（成功数, 回退数），供外部验证与状态核对。
#[allow(dead_code)]
pub(crate) fn doh_runtime_counters() -> (u64, u64) {
    (
        DOH_OK_TOTAL.load(Ordering::Relaxed),
        DOH_FALLBACK_TOTAL.load(Ordering::Relaxed),
    )
}

fn record_doh_success() {
    let ok = DOH_OK_TOTAL.fetch_add(1, Ordering::Relaxed) + 1;
    if ok == 1 {
        crate::log::info("dns stage=doh_upstream result=ok msg=首次 DoH 上游查询成功");
    }
}

fn record_doh_fallback(err: &str) {
    let fb = DOH_FALLBACK_TOTAL.fetch_add(1, Ordering::Relaxed) + 1;
    let now = unix_ms();
    let last = DOH_FALLBACK_WARN_LAST_MS.load(Ordering::Relaxed);
    if now.saturating_sub(last) >= 10_000
        && DOH_FALLBACK_WARN_LAST_MS
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        log_warn(&format!(
            "dns stage=doh_upstream result=fallback reason=query_doh_failed fallback_total={fb} err={err}"
        ));
    }
}

/// 重写上游事务 ID 后调用 DoH，并把应答前 2 字节恢复为客户端原 ID（返回前做本地二次一致性校验）。
fn query_upstream_doh(
    raw_pkt: &[u8],
    question: &DnsQuestion,
    doh_url: &str,
    stop_flag: &AtomicBool,
    budget_ms: u32,
) -> Result<Vec<u8>, String> {
    if raw_pkt.len() < 12 || doh_url.trim().is_empty() || budget_ms == 0 {
        return Err("DoH 查询参数无效或预算为零".to_string());
    }
    let client_id = u16::from_be_bytes([raw_pkt[0], raw_pkt[1]]);
    let upstream_id = next_upstream_txid_excluding(client_id);
    let mut out_pkt = raw_pkt.to_vec();
    out_pkt[0..2].copy_from_slice(&upstream_id.to_be_bytes());
    let mut reply = super::doh::query_doh(
        doh_url,
        &out_pkt,
        upstream_id,
        &question.qname,
        question.qtype,
        budget_ms,
        stop_flag,
    )?;
    if !upstream_reply_matches_query(&reply, question, upstream_id) {
        return Err("DoH 应答未通过本地二次一致性校验".to_string());
    }
    reply[0..2].copy_from_slice(&client_id.to_be_bytes());
    Ok(reply)
}

/// 构造纯 RD=1 A/IN 查询包（非 cfg(test)，供生产代理解析与离线单测共用）。
fn build_a_query_pkt(id: u16, domain: &str) -> Result<Vec<u8>, String> {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 253 {
        return Err("A 查询域名长度非法".to_string());
    }
    let mut pkt = Vec::with_capacity(40);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in clean.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 63
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return Err("A 查询域名标签非法".to_string());
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    Ok(pkt)
}

/// 安全解析 DNS 应答中的 A 记录：严格校验边界，复用 decode_dns_name（拒绝前向/循环压缩指针），
/// 过滤 0.0.0.0 与重复项；畸形包返回 Err 而不产出部分脏结果。
fn parse_a_answer_ips(reply: &[u8]) -> Result<Vec<IpAddr>, String> {
    if reply.len() < 12 {
        return Err("DNS 应答长度小于 12 字节报头".to_string());
    }
    let flags = u16::from_be_bytes([reply[2], reply[3]]);
    if (flags & 0x8000) == 0 {
        return Err("报文不是 DNS 应答（QR=0）".to_string());
    }
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(format!("DNS 应答非 NOERROR（rcode={rcode}）"));
    }
    let qdcount = u16::from_be_bytes([reply[4], reply[5]]);
    let ancount = u16::from_be_bytes([reply[6], reply[7]]);
    let mut pos = skip_dns_questions(reply, 12, qdcount)
        .ok_or_else(|| "DNS 应答 Question 段畸形或越界".to_string())?;
    let mut out: Vec<IpAddr> = Vec::new();
    for _ in 0..ancount {
        let (_, next) = decode_dns_name(reply, pos)
            .map_err(|e| format!("Answer 名称解析失败: {e}"))?;
        if next + 10 > reply.len() {
            return Err("Answer RR 固定字段越界".to_string());
        }
        let rtype = u16::from_be_bytes([reply[next], reply[next + 1]]);
        let rdlen = u16::from_be_bytes([reply[next + 8], reply[next + 9]]) as usize;
        let end = next
            .checked_add(10)
            .and_then(|p| p.checked_add(rdlen))
            .ok_or_else(|| "Answer RDATA 偏移溢出".to_string())?;
        if end > reply.len() {
            return Err("Answer RDATA 越界".to_string());
        }
        if rtype == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(
                reply[next + 10],
                reply[next + 11],
                reply[next + 12],
                reply[next + 13],
            );
            if ip != Ipv4Addr::UNSPECIFIED {
                let cand = IpAddr::V4(ip);
                if !out.contains(&cand) {
                    out.push(cand);
                }
            }
        }
        pos = end;
    }
    Ok(out)
}

/// 切分主/备 UDP 上游预算：remaining_ms >= 2 时主站拿 floor(rem/2)，备站保底拿到剩余另一半（非零且 >= 主站）；
/// remaining_ms <= 1 时全部留给备站窗口（返回 (0, remaining_ms)）。总预算之和恒等于 remaining_ms。
fn split_primary_fallback_budget(remaining_ms: u64) -> (u64, u64) {
    if remaining_ms <= 1 {
        return (0, remaining_ms);
    }
    let primary_ms = remaining_ms / 2;
    (primary_ms, remaining_ms - primary_ms)
}

/// 带严格绝对预算的 UDP A 查询：主站限时最多用一半剩余预算后立即试备站，备站使用整体 deadline 内全部剩余窗口。
fn forward_a_via_udp_bounded(
    pkt: &[u8],
    question: &DnsQuestion,
    targets: [SocketAddr; 2],
    deadline: Instant,
    stop_flag: &AtomicBool,
) -> Option<Vec<u8>> {
    if pkt.len() < 12 {
        return None;
    }
    let client_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let upstream_id = next_upstream_txid_excluding(client_id);
    let mut out_pkt = pkt.to_vec();
    out_pkt[0..2].copy_from_slice(&upstream_id.to_be_bytes());
    let mut sockets = UpstreamSockets::default();
    let mut buf = [0u8; MAX_UDP_PACKET];
    let distinct_targets = targets[0] != targets[1];
    for (idx, target) in targets.into_iter().enumerate() {
        if stop_flag.load(Ordering::Relaxed) || remaining_budget(deadline).is_zero() {
            return None;
        }
        let target_deadline = if idx == 0 && distinct_targets {
            let rem_ms = remaining_budget(deadline).as_millis().min(3_000) as u64;
            let (primary_ms, _) = split_primary_fallback_budget(rem_ms);
            if primary_ms == 0 {
                continue;
            }
            (Instant::now() + Duration::from_millis(primary_ms)).min(deadline)
        } else {
            deadline
        };
        let Some(upstream_sock) = sockets.socket_for(target) else {
            continue;
        };
        if upstream_sock.send_to(&out_pkt, target).is_err() {
            continue;
        }
        loop {
            if stop_flag.load(Ordering::Relaxed) {
                return None;
            }
            let remain = remaining_budget(target_deadline);
            if remain.is_zero() {
                break;
            }
            if upstream_sock
                .set_read_timeout(Some(remain.min(Duration::from_millis(100))))
                .is_err()
            {
                break;
            }
            match upstream_sock.recv_from(&mut buf) {
                Ok((n, from)) => {
                    if from != target || n < 12 {
                        continue;
                    }
                    if !upstream_reply_matches_query(&buf[..n], question, upstream_id) {
                        continue;
                    }
                    let mut reply = buf[..n].to_vec();
                    reply[0..2].copy_from_slice(&client_id.to_be_bytes());
                    return Some(reply);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
    }
    None
}

/// 供轻量 HTTP 代理判定域名是否命中当前运行实例的拦截规则（未运行返回 false）。
/// 锁顺序：runtime_cell 锁仅在短临界区内 clone Arc，释放后才读 rules，绝不嵌套持锁。
pub(crate) fn proxy_is_blocked(domain: &str) -> bool {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 253 {
        return false;
    }
    let rules = {
        let rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
        let Some(srv) = rt.as_ref() else {
            return false;
        };
        Arc::clone(&srv.rules)
    };
    let guard = rules.read().unwrap_or_else(|e| e.into_inner());
    guard.check_domain(&clean).is_some()
}

/// 供轻量 HTTP 代理解析目标域名 IPv4：IP 字面量（支持方括号）直接返回；否则查共享缓存并走
/// 当前活跃实例的 DoH（失败/自举域名回退 UDP）上游查询 A 记录，预算严格限制在 1..=3000 ms。
/// 不读写 HKCU，不绑定固定端口。锁顺序同上，runtime_cell 锁与 cache/dyn_cfg 锁不交叉嵌套。
pub(crate) fn proxy_resolve_host(host: &str, timeout_ms: u64) -> Result<Vec<std::net::IpAddr>, String> {
    let raw = host.trim();
    let unbracketed = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw)
        .trim();
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let domain = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    let budget_ms = timeout_ms.clamp(1, 3_000);
    let deadline = Instant::now() + Duration::from_millis(budget_ms);

    let (cache, dyn_cfg, stop_flag) = {
        let rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
        let Some(srv) = rt.as_ref() else {
            return Err("本地 DNS 未运行，无法解析代理目标域名".to_string());
        };
        (
            Arc::clone(&srv.cache),
            Arc::clone(&srv.dyn_cfg),
            Arc::clone(&srv.stop_flag),
        )
    };

    let query_id = next_upstream_txid();
    let pkt = build_a_query_pkt(query_id, &domain)?;
    let q = parse_dns_question(&pkt).ok_or_else(|| "构造 A 查询包解析失败".to_string())?;
    let key = cache_key_from_packet(&pkt, &q);
    {
        let mut c = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = c.get(&key, query_id)
            && let Ok(ips) = parse_a_answer_ips(&cached)
            && !ips.is_empty()
        {
            return Ok(ips);
        }
    }

    let (primary, fallback, protocol, doh_url) = {
        let d = dyn_cfg.read().unwrap_or_else(|e| e.into_inner());
        (
            d.primary_upstream,
            d.fallback_upstream,
            d.upstream_protocol,
            d.doh_url.clone(),
        )
    };

    let doh_host = if protocol == DnsUpstreamProtocol::Doh {
        super::doh::doh_host_from_url(&doh_url).unwrap_or_default()
    } else {
        String::new()
    };
    if should_route_via_doh(&q.qname, protocol, &doh_host) {
        let rem_ms = remaining_budget(deadline).as_millis().min(3000) as u32;
        if rem_ms > 0 {
            let doh_budget = if rem_ms >= 200 { rem_ms / 2 } else { rem_ms };
            match query_upstream_doh(&pkt, &q, &doh_url, &stop_flag, doh_budget) {
                Ok(reply) => {
                    record_doh_success();
                    if let Ok(ips) = parse_a_answer_ips(&reply)
                        && !ips.is_empty()
                    {
                        cache_upstream_reply_if_safe(&cache, &pkt, &q, &reply, true);
                        return Ok(ips);
                    }
                }
                Err(err) => {
                    if !stop_flag.load(Ordering::Relaxed) {
                        record_doh_fallback(&err);
                    }
                }
            }
        }
    }

    if let Some(reply) = forward_a_via_udp_bounded(
        &pkt,
        &q,
        [primary, fallback],
        deadline,
        &stop_flag,
    ) {
        if let Ok(ips) = parse_a_answer_ips(&reply)
            && !ips.is_empty()
        {
            cache_upstream_reply_if_safe(&cache, &pkt, &q, &reply, false);
            return Ok(ips);
        }
    }

    Err(format!(
        "解析 {domain} 的 A 记录失败或上游未返回有效 IPv4（预算 {budget_ms} ms）"
    ))
}

fn read_tcp_bytes_bounded(
    stream: &mut TcpStream,
    buf: &mut [u8],
    stop_flag: &AtomicBool,
    deadline: Instant,
    allow_clean_eof_at_start: bool,
    eof_err_msg: &'static str,
) -> std::io::Result<bool> {
    let mut got = 0usize;
    while got < buf.len() {
        if stop_flag.load(Ordering::Relaxed) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "TCP DNS 读取已随停服中断",
            ));
        }
        let rem = remaining_budget(deadline);
        if rem.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "TCP DNS 整帧读取超时",
            ));
        }
        let _ = stream.set_read_timeout(Some(rem.min(DNS_TCP_POLL_SLICE)));
        match stream.read(&mut buf[got..]) {
            Ok(0) => {
                if allow_clean_eof_at_start && got == 0 {
                    return Ok(false);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    eof_err_msg,
                ));
            }
            Ok(n) => got += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// 带整帧绝对截止（防止 slow-loris 逐字节重置超时）与 `stop_flag` 短片中断的 TCP DNS 读帧函数。
fn read_tcp_dns_msg_bounded(
    stream: &mut TcpStream,
    stop_flag: &AtomicBool,
    frame_timeout: Duration,
) -> std::io::Result<Option<Vec<u8>>> {
    let deadline = deadline_from_budget(frame_timeout);
    let mut len_buf = [0u8; 2];
    if !read_tcp_bytes_bounded(
        stream,
        &mut len_buf,
        stop_flag,
        deadline,
        true,
        "TCP DNS 长度前缀截断",
    )? {
        return Ok(None);
    }
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if msg_len < 12 || msg_len > MAX_TCP_PACKET {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "TCP DNS 报文长度越界",
        ));
    }
    let mut body = vec![0u8; msg_len];
    let _ = read_tcp_bytes_bounded(
        stream,
        &mut body,
        stop_flag,
        deadline,
        false,
        "TCP DNS 报文体截断",
    )?;
    Ok(Some(body))
}

#[cfg(test)]
fn read_tcp_dns_msg(stream: &mut TcpStream) -> std::io::Result<Option<Vec<u8>>> {
    let never_stop = AtomicBool::new(false);
    read_tcp_dns_msg_bounded(stream, &never_stop, DNS_TCP_IO_TIMEOUT)
}

fn write_tcp_bytes_bounded(
    stream: &mut TcpStream,
    bytes: &[u8],
    stop_flag: &AtomicBool,
    deadline: Instant,
) -> std::io::Result<()> {
    let mut sent = 0usize;
    while sent < bytes.len() {
        if stop_flag.load(Ordering::Relaxed) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "TCP DNS 写入已随停服中断",
            ));
        }
        let rem = remaining_budget(deadline);
        if rem.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "TCP DNS 整帧写入超时",
            ));
        }
        let _ = stream.set_write_timeout(Some(rem.min(DNS_TCP_POLL_SLICE)));
        match stream.write(&bytes[sent..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "TCP DNS 写入零字节",
                ));
            }
            Ok(n) => sent += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn write_tcp_dns_msg_bounded(
    stream: &mut TcpStream,
    msg: &[u8],
    stop_flag: &AtomicBool,
    frame_timeout: Duration,
) -> std::io::Result<()> {
    if msg.len() > MAX_TCP_PACKET {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "TCP DNS 响应超出长度上限",
        ));
    }
    let deadline = deadline_from_budget(frame_timeout);
    let len_bytes = (msg.len() as u16).to_be_bytes();
    write_tcp_bytes_bounded(stream, &len_bytes, stop_flag, deadline)?;
    write_tcp_bytes_bounded(stream, msg, stop_flag, deadline)
}

#[cfg(test)]
fn write_tcp_dns_msg(stream: &mut TcpStream, msg: &[u8]) -> std::io::Result<()> {
    let never_stop = AtomicBool::new(false);
    write_tcp_dns_msg_bounded(stream, msg, &never_stop, DNS_TCP_IO_TIMEOUT)
}

fn forward_dns_upstream_tcp(
    raw_pkt: &[u8],
    question: &DnsQuestion,
    targets: [SocketAddr; 2],
    stop_flag: &AtomicBool,
) -> Option<Vec<u8>> {
    let client_id = u16::from_be_bytes([raw_pkt[0], raw_pkt[1]]);
    let upstream_id = next_upstream_txid_excluding(client_id);
    let mut out_pkt = raw_pkt.to_vec();
    out_pkt[0..2].copy_from_slice(&upstream_id.to_be_bytes());
    for target in targets {
        if stop_flag.load(Ordering::Relaxed) {
            return None;
        }
        let Ok(mut stream) = connect_tcp_cancellable(target, stop_flag, DNS_TCP_IO_TIMEOUT) else {
            continue;
        };
        if write_tcp_dns_msg_bounded(&mut stream, &out_pkt, stop_flag, DNS_TCP_IO_TIMEOUT).is_err() {
            continue;
        }
        if let Ok(Some(mut reply)) =
            read_tcp_dns_msg_bounded(&mut stream, stop_flag, DNS_TCP_IO_TIMEOUT)
            && upstream_reply_matches_query(&reply, question, upstream_id)
        {
            reply[0..2].copy_from_slice(&raw_pkt[0..2]);
            return Some(reply);
        }
    }
    None
}

struct ActiveConnGuard(Arc<AtomicUsize>);
impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn handle_tcp_dns_conn(
    mut stream: TcpStream,
    stop_flag: Arc<AtomicBool>,
    rules: Arc<RwLock<Arc<DnsRuleSet>>>,
    dyn_cfg: Arc<RwLock<DnsDynamicConfig>>,
    cache: Arc<Mutex<DnsCache>>,
    record_global_stats: bool,
    _conn_guard: ActiveConnGuard,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(DNS_TCP_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(DNS_TCP_IO_TIMEOUT));
    let mut sockets = UpstreamSockets::default();
    let mut resp_buf = [0u8; MAX_UDP_PACKET];

    for _ in 0..DNS_TCP_MAX_QUERIES_PER_CONN {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        let pkt = match read_tcp_dns_msg_bounded(&mut stream, &stop_flag, DNS_TCP_IO_TIMEOUT) {
            Ok(Some(p)) => p,
            Ok(None) | Err(_) => break,
        };
        let Some(q) = parse_dns_question(&pkt) else {
            break;
        };
        if q.qname == SELF_TEST_DOMAIN {
            let resp = build_self_test_response(&pkt, &q);
            if write_tcp_dns_msg_bounded(&mut stream, &resp, &stop_flag, DNS_TCP_IO_TIMEOUT)
                .is_err()
            {
                break;
            }
            continue;
        }
        let matched = {
            let guard = rules.read().unwrap_or_else(|e| e.into_inner());
            guard.check_domain(&q.qname)
        };
        if let Some(rule) = matched {
            let cur_mode = dyn_cfg.read().unwrap_or_else(|e| e.into_inner()).block_mode;
            let resp = build_blocked_response(&pkt, &q, cur_mode);
            let _ = write_tcp_dns_msg_bounded(&mut stream, &resp, &stop_flag, DNS_TCP_IO_TIMEOUT);
            if record_global_stats {
                record_dns_query(Some((&q, rule)));
            }
            continue;
        }
        if record_global_stats {
            record_dns_query(None);
        }
        let key = cache_key_from_packet(&pkt, &q);
        if let Some(cached_resp) = cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key, q.id)
        {
            if write_tcp_dns_msg_bounded(&mut stream, &cached_resp, &stop_flag, DNS_TCP_IO_TIMEOUT)
                .is_err()
            {
                break;
            }
            continue;
        }
        let (cur_primary, cur_fallback, cur_protocol, cur_doh_url) = {
            let d = dyn_cfg.read().unwrap_or_else(|e| e.into_inner());
            (
                d.primary_upstream,
                d.fallback_upstream,
                d.upstream_protocol,
                if d.upstream_protocol == DnsUpstreamProtocol::Doh {
                    d.doh_url.clone()
                } else {
                    String::new()
                },
            )
        };
        let doh_host = if cur_protocol == DnsUpstreamProtocol::Doh {
            super::doh::doh_host_from_url(&cur_doh_url).unwrap_or_default()
        } else {
            String::new()
        };
        let mut doh_reply: Option<Vec<u8>> = None;
        if should_route_via_doh(&q.qname, cur_protocol, &doh_host) {
            match query_upstream_doh(
                &pkt,
                &q,
                &cur_doh_url,
                &stop_flag,
                DOH_UPSTREAM_BUDGET_MS,
            ) {
                Ok(r) => {
                    record_doh_success();
                    doh_reply = Some(r);
                }
                Err(err) => {
                    if !stop_flag.load(Ordering::Relaxed) {
                        record_doh_fallback(&err);
                    }
                }
            }
        }
        let (final_reply, from_tcp) = if let Some(r) = doh_reply {
            (Some(r), true)
        } else {
            let udp_reply = forward_dns_upstream_udp(
                &mut sockets,
                &pkt,
                &q,
                [cur_primary, cur_fallback],
                &stop_flag,
                &mut resp_buf,
            );
            match udp_reply {
                Some(r) => {
                    let tc = r.len() >= 4 && (u16::from_be_bytes([r[2], r[3]]) & 0x0200) != 0;
                    if tc {
                        match forward_dns_upstream_tcp(
                            &pkt,
                            &q,
                            [cur_primary, cur_fallback],
                            &stop_flag,
                        ) {
                            Some(full) => (Some(full), true),
                            None => (Some(r), false),
                        }
                    } else {
                        (Some(r), false)
                    }
                }
                None => (
                    forward_dns_upstream_tcp(&pkt, &q, [cur_primary, cur_fallback], &stop_flag),
                    true,
                ),
            }
        };
        match final_reply {
            Some(reply) => {
                cache_upstream_reply_if_safe(&cache, &pkt, &q, &reply, from_tcp);
                if write_tcp_dns_msg_bounded(&mut stream, &reply, &stop_flag, DNS_TCP_IO_TIMEOUT)
                    .is_err()
                {
                    break;
                }
            }
            None => {
                if !stop_flag.load(Ordering::Relaxed) {
                    let fail = build_servfail_response(&pkt, &q);
                    let _ = write_tcp_dns_msg_bounded(
                        &mut stream,
                        &fail,
                        &stop_flag,
                        DNS_TCP_IO_TIMEOUT,
                    );
                }
                break;
            }
        }
    }
}

fn spawn_tcp_dns_listener(
    port: u16,
    stop_flag: Arc<AtomicBool>,
    rules: Arc<RwLock<Arc<DnsRuleSet>>>,
    dyn_cfg: Arc<RwLock<DnsDynamicConfig>>,
    cache: Arc<Mutex<DnsCache>>,
    record_global_stats: bool,
) -> Option<JoinHandle<()>> {
    let tcp_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let tcp_listener = match bind_exclusive_tcp_v4(tcp_addr, 32) {
        Ok(l) => l,
        Err(e) => {
            log_warn(&format!(
                "dns stage=tcp_listen port={port} result=warn reason=bind_failed err={e}"
            ));
            return None;
        }
    };
    if let Err(e) = tcp_listener.set_nonblocking(true) {
        log_warn(&format!(
            "dns stage=tcp_listen port={port} result=warn reason=nonblocking_failed err={e}"
        ));
        return None;
    }
    let spawned = std::thread::Builder::new()
        .name("dns-tcp".to_string())
        .spawn(move || {
            let active = Arc::new(AtomicUsize::new(0));
            let mut conns: Vec<JoinHandle<()>> = Vec::new();
            let mut err_count: u64 = 0;
            while !stop_flag.load(Ordering::Relaxed) {
                if conns.len() >= DNS_TCP_MAX_CONNS {
                    conns.retain(|h| !h.is_finished());
                }
                match tcp_listener.accept() {
                    Ok((stream, _peer)) => {
                        let prev = active.fetch_add(1, Ordering::AcqRel);
                        if prev >= DNS_TCP_MAX_CONNS {
                            active.fetch_sub(1, Ordering::AcqRel);
                            let rej = TCP_CONN_REJECTED_TOTAL.fetch_add(1, Ordering::Relaxed) + 1;
                            if rej <= 3 || rej.is_multiple_of(256) {
                                log_warn(&format!(
                                    "dns stage=tcp_conn result=rejected_cap total={rej}"
                                ));
                            }
                            drop(stream);
                            continue;
                        }
                        let guard = ActiveConnGuard(Arc::clone(&active));
                        let stop_c = Arc::clone(&stop_flag);
                        let rules_c = Arc::clone(&rules);
                        let dyn_c = Arc::clone(&dyn_cfg);
                        let cache_c = Arc::clone(&cache);
                        match std::thread::Builder::new()
                            .name("dns-tcp-conn".to_string())
                            .spawn(move || {
                                handle_tcp_dns_conn(
                                    stream,
                                    stop_c,
                                    rules_c,
                                    dyn_c,
                                    cache_c,
                                    record_global_stats,
                                    guard,
                                );
                            }) {
                            Ok(h) => conns.push(h),
                            Err(e) => {
                                log_warn(&format!(
                                    "dns stage=tcp_conn result=spawn_failed err={e}"
                                ));
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        conns.retain(|h| !h.is_finished());
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(e) => {
                        err_count += 1;
                        if err_count <= 3 || err_count.is_multiple_of(256) {
                            log_warn(&format!(
                                "dns stage=tcp_accept result=err total={err_count} err={e}"
                            ));
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
            }
            for (i, h) in conns.drain(..).enumerate() {
                join_thread_logged(&format!("dns-tcp-conn-{i}"), h);
            }
        });
    match spawned {
        Ok(h) => Some(h),
        Err(e) => {
            log_warn(&format!(
                "dns stage=tcp_listen port={port} result=warn reason=spawn_failed err={e}"
            ));
            None
        }
    }
}

/// 独立可测的本地 DNS 服务启动器（绑定 127.0.0.1:port 的独占 UDP + 同端口轻量 TCP 并返回真实监听端口）。
/// 绑定成功后仍必须由调用方用返回实例的 ListenerHandle 自检；本函数不把“绑定成功/仅监听”当作接管成功。
fn spawn_udp_dns_server(
    port: u16,
    primary_upstream: SocketAddr,
    fallback_upstream: SocketAddr,
    block_mode: DnsBlockMode,
    initial_rules: Arc<DnsRuleSet>,
    record_global_stats: bool,
    upstream_protocol: DnsUpstreamProtocol,
    doh_url: String,
) -> Result<(u16, RunningDnsServer), DnsListenError> {
    if record_global_stats {
        ensure_stats_flusher_started();
    }
    let bind_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let sock = bind_exclusive_udp_v4(bind_addr).map_err(|e| classify_bind_error(port, &e))?;
    let actual_port = sock
        .local_addr()
        .map_err(|e| DnsListenError {
            kind: DnsListenErrorKind::OtherBind,
            message: format!("读取本地 DNS 实际监听端口失败（other_bind_error）：{e}"),
        })?
        .port();
    // 短收包片段只是让停止/退出能及时分段，不改变单实例阻塞语义。
    let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));

    let stop_flag = Arc::new(AtomicBool::new(false));
    let rules = Arc::new(RwLock::new(initial_rules));
    let dyn_cfg = Arc::new(RwLock::new(DnsDynamicConfig {
        primary_upstream,
        fallback_upstream,
        block_mode,
        upstream_protocol,
        doh_url,
    }));
    let cache = Arc::new(Mutex::new(DnsCache::default()));

    let (job_tx, job_rx) = mpsc::channel::<UpstreamJob>();
    let shared_rx = Arc::new(Mutex::new(job_rx));
    let mut abort_guard = SpawnAbortGuard {
        armed: true,
        stop_flag: Arc::clone(&stop_flag),
        job_tx: Some(job_tx),
        tcp_thread: None,
        worker_threads: Vec::new(),
    };

    // 启动固定 8 线程上游转发池（零按请求建线程开销）；失败不再静默吞掉，至少要求 1 个存活。
    let mut last_worker_err: Option<String> = None;
    for idx in 0..DNS_WORKERS {
        let rx = Arc::clone(&shared_rx);
        let reply_sock = sock.try_clone().map_err(|e| DnsListenError {
            kind: DnsListenErrorKind::SocketClone,
            message: format!("复制 DNS 套接字失败（socket_clone_failed）：{e}"),
        })?;
        let cache_c = Arc::clone(&cache);
        let dyn_c = Arc::clone(&dyn_cfg);
        let stop_c = Arc::clone(&stop_flag);
        match std::thread::Builder::new()
            .name(format!("dns-fwd-{idx}"))
            .spawn(move || {
                let mut upstream_socks = UpstreamSockets::default();
                let mut resp_buf = [0u8; MAX_UDP_PACKET];
                loop {
                    if stop_c.load(Ordering::Relaxed) {
                        break;
                    }
                    let job = {
                        let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
                        match guard.recv_timeout(Duration::from_millis(100)) {
                            Ok(j) => j,
                            Err(mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    };
                    let (cur_primary, cur_fallback, cur_protocol, cur_doh_url) = {
                        let d = dyn_c.read().unwrap_or_else(|e| e.into_inner());
                        (
                            d.primary_upstream,
                            d.fallback_upstream,
                            d.upstream_protocol,
                            if d.upstream_protocol == DnsUpstreamProtocol::Doh {
                                d.doh_url.clone()
                            } else {
                                String::new()
                            },
                        )
                    };
                    let doh_host = if cur_protocol == DnsUpstreamProtocol::Doh {
                        super::doh::doh_host_from_url(&cur_doh_url).unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let mut doh_reply: Option<Vec<u8>> = None;
                    if should_route_via_doh(&job.question.qname, cur_protocol, &doh_host) {
                        match query_upstream_doh(
                            &job.raw_pkt,
                            &job.question,
                            &cur_doh_url,
                            &stop_c,
                            DOH_UPSTREAM_BUDGET_MS,
                        ) {
                            Ok(r) => {
                                record_doh_success();
                                doh_reply = Some(r);
                            }
                            Err(err) => {
                                if !stop_c.load(Ordering::Relaxed) {
                                    record_doh_fallback(&err);
                                }
                            }
                        }
                    }
                    let from_doh = doh_reply.is_some();
                    let udp_or_doh_reply = match doh_reply {
                        Some(r) => Some(r),
                        None => forward_dns_upstream_udp(
                            &mut upstream_socks,
                            &job.raw_pkt,
                            &job.question,
                            [cur_primary, cur_fallback],
                            &stop_c,
                            &mut resp_buf,
                        ),
                    };
                    match udp_or_doh_reply {
                        Some(reply) => {
                            let _ = reply_sock.send_to(&reply, job.client_addr);
                            cache_upstream_reply_if_safe(
                                &cache_c,
                                &job.raw_pkt,
                                &job.question,
                                &reply,
                                from_doh,
                            );
                        }
                        None => {
                            if !stop_c.load(Ordering::Relaxed) {
                                let fail = build_servfail_response(&job.raw_pkt, &job.question);
                                let _ = reply_sock.send_to(&fail, job.client_addr);
                            }
                        }
                    }
                }
            }) {
            Ok(handle) => abort_guard.worker_threads.push(handle),
            Err(e) => {
                let msg = e.to_string();
                crate::log::error(&format!("dns stage=worker_spawn idx={idx} err={msg}"));
                last_worker_err = Some(msg);
            }
        }
    }
    if abort_guard.worker_threads.is_empty() {
        return Err(DnsListenError {
            kind: DnsListenErrorKind::ListenerSpawn,
            message: format!(
                "启动 DNS 转发工作线程全部失败（0/{DNS_WORKERS}，listener_spawn_failed）：{}",
                last_worker_err.unwrap_or_else(|| "未知错误".to_string())
            ),
        });
    }
    if abort_guard.worker_threads.len() < DNS_WORKERS {
        log_warn(&format!(
            "dns stage=worker_spawn alive={}/{} degraded=true",
            abort_guard.worker_threads.len(),
            DNS_WORKERS
        ));
    }

    // 同端口轻量 TCP DNS 监听器：失败仅记 warning，不阻断 UDP 监听。
    abort_guard.tcp_thread = spawn_tcp_dns_listener(
        actual_port,
        Arc::clone(&stop_flag),
        Arc::clone(&rules),
        Arc::clone(&dyn_cfg),
        Arc::clone(&cache),
        record_global_stats,
    );

    let stop_l = Arc::clone(&stop_flag);
    let rules_l = Arc::clone(&rules);
    let dyn_l = Arc::clone(&dyn_cfg);
    let cache_l = Arc::clone(&cache);
    // 该监听线程实例的专属观测状态：只把“来源端口+事务ID+本次自检槽”都命中的请求计入真实收发。
    let listener = ListenerHandle {
        shared: Arc::new(ListenerShared::new()),
    };
    let listener_l = listener.clone();
    let Some(job_tx_listener) = abort_guard.job_tx.take() else {
        return Err(DnsListenError {
            kind: DnsListenErrorKind::ListenerSpawn,
            message: "初始化 DNS 任务通道失败（listener_spawn_failed）".to_string(),
        });
    };
    let listener_thread = std::thread::Builder::new()
        .name("dns-guard".to_string())
        .spawn(move || {
            // 任何 return/panic 展开都会把本实例标为已退出；就绪状态绝不会在退出后残留为 Receiving。
            let _exit_guard = ListenerExitGuard(Arc::clone(&listener_l.shared));
            if stop_l.load(Ordering::Relaxed) {
                return;
            }
            // 只有线程真正到达接收循环入口才发布 Receiving；启动线程成功/绑定成功本身都不算就绪。
            listener_l.shared.mark_receiving();
            let mut buf = [0u8; MAX_UDP_PACKET];
            let mut consecutive_recv_errs: u32 = 0;
            while !stop_l.load(Ordering::Relaxed) {
                let (n, peer) = match sock.recv_from(&mut buf) {
                    Ok(v) => {
                        consecutive_recv_errs = 0;
                        v
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => {
                        consecutive_recv_errs = consecutive_recv_errs.saturating_add(1);
                        let total = UDP_RECV_ERR_TOTAL.fetch_add(1, Ordering::Relaxed) + 1;
                        if consecutive_recv_errs <= 3 || total.is_multiple_of(100) {
                            log_warn(&format!(
                                "dns stage=udp_recv_error consecutive={consecutive_recv_errs} total={total} os_err={:?}",
                                e.raw_os_error()
                            ));
                        }
                        if consecutive_recv_errs >= 10 {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        continue;
                    }
                };
                let pkt = &buf[..n];
                let Some(q) = parse_dns_question(pkt) else {
                    continue;
                };

                // 0) 本地探针自检域：毫秒级内联回 127.0.0.1（不计入拦截统计，离线也能通过自检）
                if q.qname == SELF_TEST_DOMAIN {
                    let resp = build_self_test_response(pkt, &q);
                    if let Some(idx) = listener_l.shared.claim_probe(q.id, peer) {
                        // 先认领（RECEIVED）再真实 send_to：发送结果落 SENT_OK/LISTENER_SEND_FAILED 供自检核对。
                        let ok = sock.send_to(&resp, peer).is_ok();
                        listener_l.shared.finish_probe(idx, ok);
                    } else {
                        // 非本次自检槽的普通自检域请求保持既有应答行为，但不计入本次真实收发。
                        let _ = sock.send_to(&resp, peer);
                    }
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

                // 2) TTL 响应缓存命中（内联回复，包含 CD/EDNS/DO 键与 TTL 递减）
                let key = cache_key_from_packet(pkt, &q);
                if let Some(cached_resp) = cache_l
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&key, q.id)
                {
                    let _ = sock.send_to(&cached_resp, peer);
                    continue;
                }

                // 3) 缓存未命中，投递至上游转发池；失败时脱敏计数并尽力回发 SERVFAIL。
                if let Err(send_err) = job_tx_listener.send(UpstreamJob {
                    client_addr: peer,
                    raw_pkt: pkt.to_vec(),
                    question: q,
                }) {
                    let total = JOB_SEND_FAIL_TOTAL.fetch_add(1, Ordering::Relaxed) + 1;
                    if total <= 3 || total.is_multiple_of(256) {
                        crate::log::error(&format!(
                            "dns stage=job_send_failed total={total}"
                        ));
                    }
                    let job = send_err.0;
                    let fail = build_servfail_response(&job.raw_pkt, &job.question);
                    let _ = sock.send_to(&fail, job.client_addr);
                }
            }
            drop(job_tx_listener);
        })
        .map_err(|e| DnsListenError {
            kind: DnsListenErrorKind::ListenerSpawn,
            message: format!("启动 DNS 监听线程失败（listener_spawn_failed）：{e}"),
        })?;

    let (tcp_thread, worker_threads) = abort_guard.disarm();
    Ok((
        actual_port,
        RunningDnsServer {
            port: actual_port,
            takeover_active: false,
            backup_ref: None,
            stop_flag,
            rules,
            dyn_cfg,
            cache,
            listener_thread: Some(listener_thread),
            tcp_thread,
            listener,
            worker_threads,
            record_global_stats,
        },
    ))
}

fn stop_runtime_server(mut srv: RunningDnsServer) {
    srv.stop_flag.store(true, Ordering::SeqCst);
    // 先停并等监听线程释放/断开任务通道，再停 TCP 监听器，最后回收转发线程；
    // 否则同端口重建/冷切换可能在旧线程退出前短暂遇到地址占用（Windows 共享句柄仍存活）。
    if let Some(h) = srv.listener_thread.take() {
        join_thread_logged("dns-guard", h);
    }
    if let Some(h) = srv.tcp_thread.take() {
        join_thread_logged("dns-tcp", h);
    }
    for (idx, h) in srv.worker_threads.drain(..).enumerate() {
        join_thread_logged(&format!("dns-fwd-{idx}"), h);
    }
    if srv.record_global_stats {
        flush_pending_stats_now();
    }
}

fn take_runtime() -> Option<RunningDnsServer> {
    runtime_cell()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
}

/// 只读窥视当前 runtime 的 (端口, 是否接管中, 备份代次引用)，不长期持锁。
fn runtime_peek() -> Option<(u16, bool, Option<BackupRef>)> {
    let rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
    rt.as_ref()
        .map(|s| (s.port, s.takeover_active, s.backup_ref.clone()))
}
/// 取出当前运行监听实例的轻量句柄（仅用于自检确认）；克隆 Arc 后立即释放运行时锁，自检全程不持锁。
fn runtime_listener_snapshot() -> Option<(u16, ListenerHandle)> {
    let rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
    rt.as_ref().map(|s| (s.port, s.listener.clone()))
}

// ── 6) 备份读取校验、逐项核验恢复与幂等收敛 ───────────────────────────────

const BACKUP_KEEP_NOTE: &str = "（已保留原备份文件，未改动任何网卡）";

fn load_backup_file(path: &Path) -> Result<Option<SystemDnsBackupFile>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "读取 DNS 备份失败（已保留原文件，未改动网卡）：{e}"
            ));
        }
    };
    let bak = serde_json::from_str::<SystemDnsBackupFile>(&text)
        .map_err(|_| format!("DNS 备份已损坏，无法解析{BACKUP_KEEP_NOTE}"))?;
    validate_backup(&bak)?;
    Ok(Some(bak))
}

fn validate_backup(bak: &SystemDnsBackupFile) -> Result<(), String> {
    if bak.version != 1 && bak.version != DNS_BACKUP_VERSION {
        return Err(format!(
            "DNS 备份版本不受支持（version={}），拒绝恢复{BACKUP_KEEP_NOTE}",
            bak.version
        ));
    }
    if bak.adapters.is_empty() {
        return Err(format!("DNS 备份没有网卡条目，拒绝恢复{BACKUP_KEEP_NOTE}"));
    }
    if bak.adapters.len() > MAX_BACKUP_ADAPTERS {
        return Err(format!(
            "DNS 备份条目数量异常（超过 {MAX_BACKUP_ADAPTERS} 条），拒绝恢复{BACKUP_KEEP_NOTE}"
        ));
    }
    if bak.version >= DNS_BACKUP_VERSION
        && (bak.owner_token.trim().is_empty() || bak.owner_pid == 0)
    {
        return Err(format!(
            "DNS 备份缺少实例归属信息，无法确认所有者，拒绝自动恢复{BACKUP_KEEP_NOTE}"
        ));
    }
    let mut seen_guids: HashSet<String> = HashSet::new();
    let mut seen_legacy: HashSet<(u32, String)> = HashSet::new();
    for a in &bak.adapters {
        if a.if_index == 0 || (a.name.is_empty() && a.guid.is_empty()) {
            return Err(format!(
                "DNS 备份条目身份字段缺失或无效，拒绝恢复{BACKUP_KEEP_NOTE}"
            ));
        }
        if !a.guid.trim().is_empty() {
            let key = a.guid.trim().to_ascii_lowercase();
            if !seen_guids.insert(key) {
                return Err(format!(
                    "DNS 备份存在重复网卡条目，拒绝恢复{BACKUP_KEEP_NOTE}"
                ));
            }
        } else if !seen_legacy.insert((a.if_index, a.name.clone())) {
            return Err(format!(
                "DNS 备份存在重复网卡条目，拒绝恢复{BACKUP_KEEP_NOTE}"
            ));
        }
        if !a.was_dhcp {
            if a.original_servers.is_empty() {
                return Err(format!(
                    "DNS 备份缺少原始静态 DNS 地址，拒绝恢复{BACKUP_KEEP_NOTE}"
                ));
            }
            for s in &a.original_servers {
                let ip = s.trim().parse::<Ipv4Addr>().map_err(|_| {
                    format!("DNS 备份中的原始 DNS 地址无效，拒绝恢复{BACKUP_KEEP_NOTE}")
                })?;
                if ip == Ipv4Addr::LOCALHOST {
                    return Err(format!(
                        "DNS 备份的原始地址包含 127.0.0.1，疑似无效快照，拒绝恢复{BACKUP_KEEP_NOTE}"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn same_backup_identity(a: &SystemDnsBackupFile, b: &SystemDnsBackupFile) -> bool {
    a.owner_token == b.owner_token
        && a.owner_pid == b.owner_pid
        && a.generation == b.generation
        && a.saved_at_unix == b.saved_at_unix
}

fn backup_file_identity_matches(path: &Path, bak: &SystemDnsBackupFile) -> bool {
    match load_backup_file(path) {
        Ok(Some(cur)) => same_backup_identity(&cur, bak),
        _ => false,
    }
}

fn guid_eq(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

enum FindResult<'a> {
    Found(&'a AdapterSnapshot),
    Missing,
    Ambiguous,
}

fn find_adapter<'a>(adapters: &'a [AdapterSnapshot], entry: &AdapterDnsBackup) -> FindResult<'a> {
    if !entry.guid.is_empty() {
        if let Some(a) = adapters.iter().find(|a| guid_eq(&a.guid, &entry.guid)) {
            return FindResult::Found(a);
        }
        return FindResult::Missing;
    }
    // 旧版备份没有稳定 GUID：只接受 if_index 与名称同时匹配；索引被其他名字占用视为身份冲突，绝不误写。
    if let Some(a) = adapters.iter().find(|a| a.if_index == entry.if_index) {
        if a.name == entry.name {
            return FindResult::Found(a);
        }
        return FindResult::Ambiguous;
    }
    FindResult::Missing
}

fn target_for_entry(a: &AdapterDnsBackup) -> DnsTarget {
    if a.was_dhcp {
        DnsTarget::Automatic
    } else {
        DnsTarget::Static(a.original_servers.clone())
    }
}

fn restored_matches(cur: &AdapterSnapshot, entry: &AdapterDnsBackup) -> bool {
    if entry.was_dhcp {
        // 原始为自动获取：静态覆盖必须已清空（有效的 DHCP 下发服务器可能为空或路由器地址）。
        cur.static_servers.iter().all(|s| s.trim().is_empty())
    } else {
        let want = normalize_servers(&entry.original_servers);
        normalize_servers(&cur.static_servers) == want
            && (!cur.is_up || normalize_servers(&cur.servers) == want)
    }
}

struct RestoreCoreOutcome {
    restored: usize,
    pending: Vec<AdapterDnsBackup>,
    hijacked_remaining: usize,
}

/// 逐项恢复核心：只处理“当前 DNS 恰好为 127.0.0.1”的条目；手改/无关网卡绝不触碰。
/// 每条目写入后重新枚举核验（标准不降）。deadline 为本次调用共享的逻辑截止时间：
/// 每次后端调用前取剩余预算（≤单次上限）作为该次调用的超时参数；预算不足/耗尽时未处理与未核验条目原样进 pending。
/// 不承诺绝对墙钟：已发起的不可强中断系统调用与子进程收尾额外等待可能让实际返回晚于预算（见 §4/维护边界注释）。
fn restore_backup_core(
    env: &DnsEnv,
    bak: &SystemDnsBackupFile,
    cancelled: &dyn Fn() -> bool,
    deadline: Instant,
) -> Result<RestoreCoreOutcome, String> {
    if env.backend.exit_unconfirmed() {
        return Err("存在未能确认退出的后端子进程（可能仍在运行并写入网卡）；拒绝继续叠加写入或恢复，原始备份保留".to_string());
    }
    let initial_timeout = match backend_timeout(deadline) {
        Some(t) => t,
        None => {
            return Err("恢复时间预算已用尽，尚未枚举网卡；未改动任何网卡，备份保留".to_string());
        }
    };
    let mut current = env
        .backend
        .list_adapters(initial_timeout)
        .map_err(|e| format!("枚举网卡失败或超时，无法恢复 DNS（备份保留）：{e}"))?;
    let mut restored = 0usize;
    let mut pending: Vec<AdapterDnsBackup> = Vec::new();
    for (idx, entry) in bak.adapters.iter().enumerate() {
        if cancelled() || remaining_budget(deadline).is_zero() {
            pending.push(entry.clone());
            continue;
        }
        let cur = match find_adapter(&current, entry) {
            FindResult::Found(a) => a.clone(),
            FindResult::Missing | FindResult::Ambiguous => {
                pending.push(entry.clone());
                continue;
            }
        };
        if !cur.is_pointing_to_local() {
            // 已被用户手改或不再是本软件接管值：不动该网卡，旧快照不再保留。
            continue;
        }
        let target = target_for_entry(entry);
        let apply_timeout = match backend_timeout(deadline) {
            Some(t) => t,
            None => {
                pending.push(entry.clone());
                continue;
            }
        };
        if env.backend.exit_unconfirmed() {
            // 恢复写前再检查保守闸：未确认退出的子进程仍可能写网卡，禁止实际写入本张/后续张；
            // 当前项尚未 push，连本项与后续全部原始条目一次性保留 pending，不得重复、不信任旧视图继续写。
            pending.extend(bak.adapters[idx..].iter().cloned());
            env.stage(&format!(
                "dns stage=restore result=unconfirmed_before_apply pending={}",
                bak.adapters.len() - idx
            ));
            break;
        }
        let _apply_res = env.backend.apply_adapter_dns(&cur, &target, apply_timeout);
        if env.backend.exit_unconfirmed() {
            // 后端子进程未能确认退出，可能仍会向本卡写入；禁止继续叠加写入或复查。
            // 本项与其余全部保留为 pending；current 保持调用前最后一次已知状态（本卡此时仍指向本机→hijacked 保守计数）。
            pending.extend(bak.adapters[idx..].iter().cloned());
            env.stage(&format!(
                "dns stage=restore result=unconfirmed_child_stop remaining_pending={}",
                bak.adapters.len() - idx
            ));
            break;
        }
        // 无论写入命令返回什么，都以重新枚举到的实际配置为准；核验时间同样只能来自剩余总预算。
        let verify_timeout = match backend_timeout(deadline) {
            Some(t) => t,
            None => {
                pending.push(entry.clone());
                continue;
            }
        };
        let verify_res = env.backend.list_adapters(verify_timeout);
        if env.backend.exit_unconfirmed() {
            // 核验枚举返回后（无论 Ok/Err）若保守闸置位：本次核验不可信，当前项未核验；
            // 立即把当前项与后续全部原始条目一次性保留 pending（当前项尚未 push，严禁重复）；
            // 不再用旧 current 视图驱动下一张写入。
            pending.extend(bak.adapters[idx..].iter().cloned());
            env.stage(&format!(
                "dns stage=restore result=unconfirmed_after_verify pending={}",
                bak.adapters.len() - idx
            ));
            break;
        }
        match verify_res {
            Ok(list) => {
                let ok = match find_adapter(&list, entry) {
                    FindResult::Found(after) => restored_matches(after, entry),
                    _ => false,
                };
                if ok {
                    restored += 1;
                } else {
                    pending.push(entry.clone());
                }
                current = list;
            }
            Err(_) => {
                // 普通核验枚举失败（未置未确认标记）：维持原策略，保守计入未恢复并保留快照；
                // current 仍是上一次已知状态，供后续“是否仍指向本机”判断（可继续下一张正常恢复）。
                pending.push(entry.clone());
            }
        }
    }
    let hijacked_remaining = pending
        .iter()
        .filter(|entry| matches!(find_adapter(&current, entry), FindResult::Found(a) if a.is_pointing_to_local()))
        .count();
    Ok(RestoreCoreOutcome {
        restored,
        pending,
        hijacked_remaining,
    })
}

/// 原子写回未恢复条目或删除已全部解决的备份；写回/删除前核对磁盘文件仍是同一代次快照。
/// 返回磁盘上是否仍有备份文件（可作为可重试备份）。
fn finalize_backup_file(
    env: &DnsEnv,
    path: &Path,
    original: &SystemDnsBackupFile,
    pending: &[AdapterDnsBackup],
) -> bool {
    if !backup_file_identity_matches(path, original) {
        env.stage("dns stage=restore_backup_file result=replaced_or_missing action=keep");
        return path.is_file();
    }
    if pending.is_empty() {
        match std::fs::remove_file(path) {
            Ok(()) => {
                env.stage("dns stage=restore_backup_file result=removed");
                false
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => {
                env.stage("dns stage=restore_backup_file result=remove_failed keep=true");
                true
            }
        }
    } else if pending.len() == original.adapters.len() && pending == original.adapters.as_slice() {
        // 没有任何条目被核验移除（零预算/保守闸/枚举失败等）：原备份逐字不动，不再做无谓改写。
        env.stage("dns stage=restore_backup_file result=unchanged_pending_all action=keep");
        true
    } else {
        let mut rest = original.clone();
        rest.adapters = pending.to_vec();
        // version/owner/gen/saved_at 原样保留；未恢复条目的原始字段逐字保留，只移除已核验恢复的条目。
        match save_backup_to_path(path, &rest) {
            Ok(()) => {
                env.stage("dns stage=restore_backup_file result=rewritten_remainder");
                true
            }
            Err(_) => {
                // 写回失败不删原备份：旧文件仍含完整原始快照，下次恢复会跳过已不再是本软件接管的网卡。
                env.stage("dns stage=restore_backup_file result=rewrite_failed keep_full=true");
                path.is_file()
            }
        }
    }
}

fn remove_backup_if_same(path: &Path, bak: &SystemDnsBackupFile) -> bool {
    if backup_file_identity_matches(path, bak) {
        if std::fs::remove_file(path).is_ok() {
            return true;
        }
        return !path.is_file();
    }
    // 文件已被替换：绝不删除别人的备份；原文件不存在视为已清理。
    !path.is_file()
}

enum RestoreAuthority<'a> {
    Owned { token: &'a str, generation: u64 },
    SafeAny,
}

#[derive(Debug)]
struct RestorePassOutcome {
    report: DnsRestoreReport,
    hijacked_remaining: usize,
}

/// 一次安全恢复通道。Ok(None) 表示磁盘上没有备份文件（未做任何改动）。
fn restore_pass_inner(
    env: &DnsEnv,
    authority: RestoreAuthority<'_>,
    cancelled: &dyn Fn() -> bool,
    deadline: Instant,
) -> Result<Option<RestorePassOutcome>, String> {
    let Some(path) = env.backup_path.as_deref() else {
        return Err("无法解析 DNS 备份路径".to_string());
    };
    let Some(bak) = load_backup_file(path)? else {
        return Ok(None);
    };
    match &authority {
        RestoreAuthority::Owned { token, generation } => {
            if bak.owner_token != *token || bak.generation != *generation {
                return Err(
                    "DNS 备份已被更新或替换，不属于当前接管代次；拒绝恢复，已保留监听与本机原备份"
                        .to_string(),
                );
            }
        }
        RestoreAuthority::SafeAny => {
            let legacy = bak.version < DNS_BACKUP_VERSION || bak.owner_token.is_empty();
            if !legacy
                && bak.owner_token != instance_token()
                && env.backend.pid_alive(bak.owner_pid)
            {
                return Err(format!(
                    "DNS 备份属于另一运行中的 MemTide 实例（PID {}），本实例不会恢复或删除它；已保留备份",
                    bak.owner_pid
                ));
            }
        }
    }
    let core = if remaining_budget(deadline).is_zero() {
        // 预算已耗尽：不做任何后端调用、不改写快照；全部条目算未完成并保留。
        env.stage(&format!(
            "dns stage=restore result=budget_exhausted_unprocessed pending={}",
            bak.adapters.len()
        ));
        RestoreCoreOutcome {
            restored: 0,
            pending: bak.adapters.clone(),
            hijacked_remaining: bak.adapters.len(),
        }
    } else {
        match restore_backup_core(env, &bak, cancelled, deadline) {
            Ok(c) => c,
            Err(_) => {
                // 首次枚举失败/超时：尚未写入任何网卡；按全部未完成处理并原样保留备份（保守认为可能仍指向本机）。
                env.stage(&format!(
                    "dns stage=restore result=enumeration_failed_or_timeout pending={}",
                    bak.adapters.len()
                ));
                RestoreCoreOutcome {
                    restored: 0,
                    pending: bak.adapters.clone(),
                    hijacked_remaining: bak.adapters.len(),
                }
            }
        }
    };
    let pending_backup = finalize_backup_file(env, path, &bak, &core.pending);
    let report = DnsRestoreReport {
        restored: core.restored,
        failed: core.pending.len(),
        pending_backup,
    };
    Ok(Some(RestorePassOutcome {
        report,
        hijacked_remaining: core.hijacked_remaining,
    }))
}

/// 维护类系统调用的可中断性边界：flush_cache / cleanup_legacy_hosts 是同步且不可被强制中断的系统调用，
/// 本模块无法给单次调用设硬中断，也不能在超时后安全地“停掉”它；因此：
/// 1) 仅在进入调用前 deadline 尚有剩余预算时发起；预算已耗尽则跳过并记日志，绝不为“限时”另起后台线程/进程异步补做；
/// 2) 调用返回后记录实际等待（call_wait_ms），超过调用前剩余预算则另记 overran_budget；
/// 3) 它们不计入“绝对墙钟上界”承诺：真实耗时可能超过剩余预算（不可强中断），只保证耗尽后不再发起这类非必要调用。
fn flush_cache_if_budget(env: &DnsEnv, deadline: Instant, at: &str) {
    let before = remaining_budget(deadline);
    if before.is_zero() {
        env.stage(&format!(
            "dns stage=maintenance op=flush_cache at={at} result=skipped_budget_exhausted non_interruptible=true"
        ));
        return;
    }
    let t0 = Instant::now();
    let ok = env.backend.flush_cache();
    let waited = t0.elapsed();
    env.stage(&format!(
        "dns stage=maintenance op=flush_cache at={at} result={} call_wait_ms={} remaining_before_ms={} non_interruptible=true within_hard_wall_guarantee=false",
        if ok { "ok" } else { "fail" },
        waited.as_millis(),
        before.as_millis()
    ));
    if waited > before {
        env.stage(&format!(
            "dns stage=maintenance op=flush_cache at={at} result=overran_budget call_wait_ms={} remaining_before_ms={} non_interruptible=true",
            waited.as_millis(),
            before.as_millis()
        ));
    }
}

fn cleanup_legacy_hosts_if_budget(env: &DnsEnv, deadline: Instant, at: &str) {
    let before = remaining_budget(deadline);
    if before.is_zero() {
        env.stage(&format!(
            "dns stage=maintenance op=cleanup_legacy_hosts at={at} result=skipped_budget_exhausted non_interruptible=true"
        ));
        return;
    }
    let t0 = Instant::now();
    env.backend.cleanup_legacy_hosts();
    let waited = t0.elapsed();
    env.stage(&format!(
        "dns stage=maintenance op=cleanup_legacy_hosts at={at} result=done call_wait_ms={} remaining_before_ms={} non_interruptible=true within_hard_wall_guarantee=false",
        waited.as_millis(),
        before.as_millis()
    ));
    if waited > before {
        env.stage(&format!(
            "dns stage=maintenance op=cleanup_legacy_hosts at={at} result=overran_budget call_wait_ms={} remaining_before_ms={} non_interruptible=true",
            waited.as_millis(),
            before.as_millis()
        ));
    }
}

// ── 7) 对生命周期/规则/界面公开的安全入口 ──────────────────────────────────

/// 只做一次安全恢复（幂等），逻辑预算默认 DNS_RESTORE_BUDGET；不承诺绝对墙钟上界（等锁超时/不可强中断维护调用/子进程收尾额外等待见边界注释）。
/// 不先停监听；恢复核验通过且不再有网卡指向本机后才停止接管中的监听。
pub fn emergency_restore_dns() -> Result<DnsRestoreReport, String> {
    emergency_restore_dns_budget(DNS_RESTORE_BUDGET)
}

/// 可传递总预算的紧急恢复：一次调用共用同一个逻辑截止时间（等锁计入，预算耗尽后不再发起后端调用；绝对墙钟不保证，见边界注释）；
/// 预算内逐卡写入并重新枚举核验，预算耗尽后未处理项原样保留在备份里并准确计入 failed，监听按“是否仍可能指向本机”保守保留。
pub fn emergency_restore_dns_budget(budget: Duration) -> Result<DnsRestoreReport, String> {
    let env = production_env();
    emergency_restore_with_budget(&env, budget)
}

fn emergency_restore_with(env: &DnsEnv) -> Result<DnsRestoreReport, String> {
    emergency_restore_with_budget(env, DNS_RESTORE_BUDGET)
}

fn emergency_restore_with_budget(
    env: &DnsEnv,
    budget: Duration,
) -> Result<DnsRestoreReport, String> {
    let deadline = deadline_from_budget(budget);
    match acquire_dns_op_lock(budget) {
        Ok(_op) => emergency_restore_locked(env, deadline),
        Err(e) => {
            env.stage(&format!(
                "dns stage=emergency_restore result=lock_not_acquired reason={}",
                e.tag()
            ));
            Err(format!("本地 DNS 紧急恢复未执行：{}", e.notice(budget)))
        }
    }
}

fn emergency_restore_locked(env: &DnsEnv, deadline: Instant) -> Result<DnsRestoreReport, String> {
    env.stage(&format!(
        "dns stage=emergency_restore begin budget_ms={}",
        remaining_budget(deadline).as_millis()
    ));
    let rt = runtime_peek();
    match restore_pass_inner(env, RestoreAuthority::SafeAny, &|| false, deadline) {
        Err(e) => {
            env.stage("dns stage=emergency_restore result=error");
            Err(e)
        }
        Ok(None) => {
            if let Some((_, true, _)) = rt {
                env.stage("dns stage=emergency_restore result=backup_missing listener_kept=true");
                return Err("接管运行中但未找到 DNS 备份，无法确认原始配置，未改动任何网卡；已保留本地 DNS 监听避免断网".to_string());
            }
            env.stage("dns stage=emergency_restore result=empty restored=0 failed=0 pending=false");
            Ok(DnsRestoreReport::default())
        }
        Ok(Some(out)) => {
            let report = out.report;
            env.stage(&format!(
                "dns stage=emergency_restore result=done restored={} failed={} pending_backup={} hijacked={}",
                report.restored, report.failed, report.pending_backup, out.hijacked_remaining
            ));
            if let Some((_, true, _)) = rt {
                if out.hijacked_remaining == 0 {
                    // 没有任何网卡再依赖本机 DNS：可安全停止监听并清理 runtime。
                    if let Some(srv) = take_runtime() {
                        stop_runtime_server(srv);
                    }
                    flush_cache_if_budget(env, deadline, "emergency_restore");
                }
                // 仍有网卡指向本机：runtime 原样保留继续服务，备份已保留待重试。
            }
            Ok(report)
        }
    }
}

/// 停止本地 DNS 并检查网卡恢复是否完全成功。
/// Ok 保证监听已停止且本实例无待恢复备份；Err 表示未完成（仍指向本机的网卡会保留监听防断网，备份不丢）。
pub fn stop_checked() -> Result<(), String> {
    stop_checked_budget(DNS_STOP_BUDGET)
}

/// 可传递总预算的停止：一次调用内用同一逻辑截止时间完成全部备份条目的恢复尝试 + 必要时停监听（等锁计入；绝对墙钟不保证，见边界注释）；
/// 返回 Err 即终态（未恢复备份原样保留、必要监听保留），不得再调 stop()/best_effort 二次恢复。
pub fn stop_checked_budget(budget: Duration) -> Result<(), String> {
    let env = production_env();
    stop_checked_with_budget(&env, budget)
}

fn stop_checked_with(env: &DnsEnv) -> Result<(), String> {
    stop_checked_with_budget(env, DNS_STOP_BUDGET)
}

fn stop_checked_with_budget(env: &DnsEnv, budget: Duration) -> Result<(), String> {
    let deadline = deadline_from_budget(budget);
    match acquire_dns_op_lock(budget) {
        Ok(_op) => stop_checked_locked(env, deadline),
        Err(e) => {
            env.stage(&format!(
                "dns stage=stop result=lock_not_acquired reason={}",
                e.tag()
            ));
            Err(format!("本地 DNS 停止未执行：{}", e.notice(budget)))
        }
    }
}

fn stop_without_runtime_locked(env: &DnsEnv, deadline: Instant) -> Result<(), String> {
    let Some(path) = env.backup_path.as_deref() else {
        return Ok(());
    };
    match load_backup_file(path) {
        Ok(Some(bak)) if bak.owner_token == instance_token() => {
            match restore_pass_inner(env, RestoreAuthority::SafeAny, &|| false, deadline) {
                Ok(Some(out)) if !out.report.pending_backup && out.report.failed == 0 => {
                    env.stage("dns stage=stop result=ok_no_runtime");
                    Ok(())
                }
                Ok(Some(out)) => {
                    env.stage(&format!(
                        "dns stage=stop result=partial_no_runtime restored={} failed={} pending={}",
                        out.report.restored, out.report.failed, out.report.pending_backup
                    ));
                    Err(format!(
                        "本地 DNS 未运行，但本实例遗留的网卡 DNS 备份未能完全恢复（本次恢复 {} 张、待处理 {} 张），备份已保留可重试",
                        out.report.restored, out.report.failed
                    ))
                }
                Ok(None) => Ok(()),
                Err(e) => Err(format!("本地 DNS 未运行，但清理遗留备份失败：{e}")),
            }
        }
        Err(e) => Err(format!(
            "本地 DNS 未运行，但检测到无法解析的 DNS 备份（已保留原文件）：{e}"
        )),
        _ => {
            env.stage("dns stage=stop result=ok_no_runtime");
            Ok(())
        }
    }
}

fn stop_checked_locked(env: &DnsEnv, deadline: Instant) -> Result<(), String> {
    env.stage(&format!(
        "dns stage=stop begin budget_ms={}",
        remaining_budget(deadline).as_millis()
    ));
    let Some((_port, takeover_active, bref)) = runtime_peek() else {
        return stop_without_runtime_locked(env, deadline);
    };
    if !takeover_active {
        // 仅监听：无需恢复网卡。若磁盘有本实例遗留备份，先尝试恢复；仍有网卡指向本机则保留监听防断网。
        if let Some(path) = env.backup_path.as_deref() {
            match load_backup_file(path) {
                Ok(Some(bak)) if bak.owner_token == instance_token() => {
                    match restore_pass_inner(env, RestoreAuthority::SafeAny, &|| false, deadline) {
                        Ok(Some(out)) => {
                            if out.hijacked_remaining > 0 {
                                env.stage("dns stage=stop result=partial_listener_kept");
                                return Err(format!(
                                    "停止未完成：仍有 {} 张网卡 DNS 指向本地，已保留本地 DNS 监听避免断网；备份已保留可重试（本次恢复 {} 张、待处理 {} 张）",
                                    out.hijacked_remaining, out.report.restored, out.report.failed
                                ));
                            }
                            if out.report.pending_backup || out.report.failed > 0 {
                                if let Some(srv) = take_runtime() {
                                    stop_runtime_server(srv);
                                }
                                env.stage("dns stage=stop result=listener_stopped_backup_pending");
                                return Err(format!(
                                    "监听已停止，但仍有 {} 张网卡的原始 DNS 未能确认恢复，备份已保留可重试",
                                    out.report.failed
                                ));
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            if let Some(srv) = take_runtime() {
                                stop_runtime_server(srv);
                            }
                            return Err(format!("监听已停止，但遗留 DNS 备份清理失败：{e}"));
                        }
                    }
                }
                Err(e) => {
                    if let Some(srv) = take_runtime() {
                        stop_runtime_server(srv);
                    }
                    return Err(format!(
                        "监听已停止，但检测到损坏的 DNS 备份（已保留原文件）：{e}"
                    ));
                }
                _ => {}
            }
        }
        if let Some(srv) = take_runtime() {
            stop_runtime_server(srv);
        }
        env.stage("dns stage=stop result=ok_listen_only_stopped");
        return Ok(());
    }
    // 接管中：先在监听保持运行的情况下恢复/核验网卡，再决定是否停止监听。
    let Some(bref) = bref else {
        env.stage("dns stage=stop result=fail missing_backup_ref listener_kept=true");
        return Err(
            "运行状态缺少备份代次，拒绝盲目恢复；本地 DNS 监听保持运行以避免断网".to_string(),
        );
    };
    let outcome = restore_pass_inner(
        env,
        RestoreAuthority::Owned {
            token: &bref.owner_token,
            generation: bref.generation,
        },
        &|| false,
        deadline,
    );
    match outcome {
        Err(e) => {
            env.stage("dns stage=stop result=fail restore_error listener_kept=true");
            Err(format!(
                "停止时恢复网卡 DNS 失败，已保留本地 DNS 监听避免断网、备份原样保留：{e}"
            ))
        }
        Ok(None) => {
            env.stage("dns stage=stop result=fail backup_missing listener_kept=true");
            Err(
                "停止时未找到接管备份，无法确认原始 DNS，未改动网卡；已保留本地 DNS 监听避免断网"
                    .to_string(),
            )
        }
        Ok(Some(out)) => {
            if out.hijacked_remaining > 0 {
                env.stage(&format!(
                    "dns stage=stop result=partial_listener_kept restored={} failed={} hijacked={} pending_backup={}",
                    out.report.restored, out.report.failed, out.hijacked_remaining, out.report.pending_backup
                ));
                return Err(format!(
                    "停止未完成：仍有 {} 张网卡 DNS 指向 127.0.0.1，已保留本地 DNS 监听避免断网；本次已恢复 {} 张、失败 {} 张，备份已保留可重试",
                    out.hijacked_remaining, out.report.restored, out.report.failed
                ));
            }
            if let Some(srv) = take_runtime() {
                stop_runtime_server(srv);
            }
            flush_cache_if_budget(env, deadline, "stop_checked");
            if out.report.pending_backup || out.report.failed > 0 {
                env.stage(&format!(
                    "dns stage=stop result=listener_stopped_backup_pending restored={} failed={} pending_backup={}",
                    out.report.restored, out.report.failed, out.report.pending_backup
                ));
                return Err(format!(
                    "监听已停止，但仍有 {} 张网卡的原始 DNS 未能确认恢复，备份已保留可重试（本次恢复 {} 张）",
                    out.report.failed, out.report.restored
                ));
            }
            env.stage(&format!(
                "dns stage=stop result=ok restored={}",
                out.report.restored
            ));
            Ok(())
        }
    }
}

fn stop_with_budget_quiet(env: &DnsEnv, budget: Duration) {
    let deadline = deadline_from_budget(budget);
    match acquire_dns_op_lock(budget) {
        Ok(_op) => {
            if stop_checked_locked(env, deadline).is_err() {
                env.stage("dns stage=stop result=fail_kept_listener_or_pending_backup");
            }
        }
        Err(e) => {
            env.stage(&format!(
                "dns stage=stop result=lock_not_acquired reason={} budget_ms={}",
                e.tag(),
                budget.as_millis()
            ));
        }
    }
}

/// 兼容旧入口：与预算入口共用限时取锁（DNS_STOP_BUDGET），阻塞只到本次预算；失败只记脱敏日志不 panic。
pub fn stop() {
    let env = production_env();
    stop_with_budget_quiet(&env, DNS_STOP_BUDGET);
}

/// 启动期孤儿恢复：仅在未运行任何本地 DNS 实例、具备管理员权限、备份不属于另一存活实例时安全恢复。
pub fn recover_orphaned_dns_backup_on_startup() {
    recover_orphaned_dns_backup_on_startup_budget(DNS_ORPHAN_RECOVERY_BUDGET);
}

/// 可传递总预算的启动期孤儿恢复（旧入口同样有界，默认 DNS_ORPHAN_RECOVERY_BUDGET）。
pub fn recover_orphaned_dns_backup_on_startup_budget(budget: Duration) {
    let env = production_env();
    recover_orphaned_with_budget(&env, budget);
}

fn recover_orphaned_with(env: &DnsEnv) {
    recover_orphaned_with_budget(env, DNS_ORPHAN_RECOVERY_BUDGET);
}

fn recover_orphaned_with_budget(env: &DnsEnv, budget: Duration) {
    let deadline = deadline_from_budget(budget);
    let _op = match acquire_dns_op_lock(budget) {
        Ok(g) => g,
        Err(e) => {
            env.stage(&format!(
                "dns stage=orphan_recovery result=skipped_lock_not_acquired reason={} budget_ms={}",
                e.tag(),
                budget.as_millis()
            ));
            return;
        }
    };
    let Some(path) = env.backup_path.as_deref() else {
        return;
    };
    if !path.is_file() {
        return;
    }
    if runtime_peek().is_some() {
        env.stage("dns stage=orphan_recovery result=skipped_runtime_active");
        return;
    }
    if !env.backend.is_elevated() {
        env.stage("dns stage=orphan_recovery result=skipped_not_elevated");
        return;
    }
    match restore_pass_inner(env, RestoreAuthority::SafeAny, &|| false, deadline) {
        Ok(Some(out)) => env.stage(&format!(
            "dns stage=orphan_recovery result=done restored={} failed={} pending_backup={}",
            out.report.restored, out.report.failed, out.report.pending_backup
        )),
        Ok(None) => {}
        Err(_) => env.stage("dns stage=orphan_recovery result=skipped_or_error"),
    }
}

/// 兼容旧 UI 的安全包装：转调 emergency_restore_dns；部分失败不再谎报成功。
pub fn restore_system_dns_from_backup() -> Result<usize, String> {
    let report = emergency_restore_dns()?;
    if report.pending_backup || report.failed > 0 {
        return Err(format!(
            "网卡 DNS 未完全恢复：已恢复 {} 张，仍有 {} 张待处理（重试备份已保留）",
            report.restored, report.failed
        ));
    }
    Ok(report.restored)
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
    let _disk_guard = STATS_FLUSH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    SESSION_QUERIES.store(0, Ordering::Relaxed);
    SESSION_BLOCKED.store(0, Ordering::Relaxed);
    let fresh = DnsStats {
        day_key: current_day_key(),
        ..DnsStats::default()
    };
    let ver = {
        let mut g = stats_cell().lock().unwrap_or_else(|e| e.into_inner());
        *g = Some(fresh.clone());
        STATS_VERSION.fetch_add(1, Ordering::SeqCst) + 1
    };
    blocks_cell()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    hosts::persist_dns_stats_only(&fresh);
    mark_stats_flushed(ver);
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
    let stats = stats_for_status();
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
// ── 8) 启动 / 热重载 / 冷切换（仅监听与接管） ───────────────────────────────

fn fail_start(cfg: &mut HostsGuardConfig, env: &DnsEnv, msg: String) -> Result<String, String> {
    cfg.last_apply_error = Some(msg.clone());
    env.stage("dns stage=start result=fail");
    Err(msg)
}

/// 组合 abort（原始用户取消 || 总截止到期）命中后，按真实原因生成阶段文案：
/// 只有原始用户闭包为 true 才写“已取消”；其余 abort 均为入口/调用方总截止已到（预算耗尽），不得误记为取消。
/// 本函数只决定文案，绝不改变既有的停止、回滚、保留监听/备份等动作。
fn abort_outcome_message(
    user_cancelled: &dyn Fn() -> bool,
    user_cancel_message: &str,
    budget_expired_message: &str,
) -> String {
    if user_cancelled() {
        user_cancel_message.to_string()
    } else {
        budget_expired_message.to_string()
    }
}

fn mark_start_success(cfg: &mut HostsGuardConfig, raw_count: usize) {
    cfg.last_applied_domains = raw_count;
    cfg.last_applied_unix = unix_secs();
    cfg.last_apply_error = None;
}

/// 兼容旧签名；生产请使用 start_or_reload_cancellable 以传入每请求取消闭包。
pub fn start_or_reload(cfg: &mut HostsGuardConfig) -> Result<String, String> {
    start_or_reload_cancellable(cfg, &|| false)
}

/// 每个阶段都检查 cancelled()（编译后、绑定后、自检各轮、热切换前、写备份前、每次网卡接管前后、提交前）。
/// 本函数只改传入 cfg 的工作副本，不写 ad_guard.json；调用方在代际复核后统一合并提交。
pub fn start_or_reload_cancellable(
    cfg: &mut HostsGuardConfig,
    cancelled: &dyn Fn() -> bool,
) -> Result<String, String> {
    start_or_reload_cancellable_budget(cfg, cancelled, DNS_START_BUDGET)
}

/// 可传递启动总预算（编译→监听→自检→接管/回滚共用同一截止时间）。
pub fn start_or_reload_cancellable_budget(
    cfg: &mut HostsGuardConfig,
    cancelled: &dyn Fn() -> bool,
    budget: Duration,
) -> Result<String, String> {
    let env = production_env();
    start_or_reload_with_budget(cfg, &env, cancelled, budget)
}

fn start_or_reload_with(
    cfg: &mut HostsGuardConfig,
    env: &DnsEnv,
    cancelled: &dyn Fn() -> bool,
) -> Result<String, String> {
    start_or_reload_with_budget(cfg, env, cancelled, DNS_START_BUDGET)
}

fn start_or_reload_with_budget(
    cfg: &mut HostsGuardConfig,
    env: &DnsEnv,
    cancelled: &dyn Fn() -> bool,
    budget: Duration,
) -> Result<String, String> {
    let deadline = deadline_from_budget(budget);
    // 预算耗尽与取消同样生效：所有阶段检查都用这个组合闭包；后端调用另行受 deadline 约束。
    let abort = || cancelled() || remaining_budget(deadline).is_zero();
    match acquire_dns_op_lock(budget) {
        Ok(_op) => start_or_reload_locked(cfg, env, cancelled, &abort, deadline),
        Err(e) => {
            env.stage(&format!(
                "dns stage=start result=lock_not_acquired reason={}",
                e.tag()
            ));
            Err(format!("本地 DNS 启动/重载未执行：{}", e.notice(budget)))
        }
    }
}

struct OldListenerRevival {
    port: u16,
    primary: SocketAddr,
    fallback: SocketAddr,
    block_mode: DnsBlockMode,
    upstream_protocol: DnsUpstreamProtocol,
    doh_url: String,
    rules: Arc<DnsRuleSet>,
}

/// 仅当旧实例是仅监听且正好占用新实例要用的端口时，临时停下并保存可复活参数；新实例失败时用同规则/同端口复活。
fn take_old_listener_on_port(port: u16, env: &DnsEnv) -> Option<OldListenerRevival> {
    let (old_port, old_takeover, _) = runtime_peek()?;
    if old_takeover || old_port != port {
        return None;
    }
    let old_srv = take_runtime()?;
    let rules: Arc<DnsRuleSet> = old_srv
        .rules
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let (primary, fallback, block_mode, upstream_protocol, doh_url) = {
        let d = old_srv.dyn_cfg.read().unwrap_or_else(|e| e.into_inner());
        (
            d.primary_upstream,
            d.fallback_upstream,
            d.block_mode,
            d.upstream_protocol,
            d.doh_url.clone(),
        )
    };
    stop_runtime_server(old_srv);
    env.stage(&format!(
        "dns stage=cold_switch stopped_old_listen_only port={old_port}"
    ));
    Some(OldListenerRevival {
        port: old_port,
        primary,
        fallback,
        block_mode,
        upstream_protocol,
        doh_url,
        rules,
    })
}

fn revive_old_listener(env: &DnsEnv, info: Option<OldListenerRevival>) -> bool {
    let Some(info) = info else {
        return true;
    };
    match spawn_udp_dns_server(
        info.port,
        info.primary,
        info.fallback,
        info.block_mode,
        info.rules,
        env.record_global_stats,
        info.upstream_protocol,
        info.doh_url.clone(),
    ) {
        Ok((actual_port, srv)) => {
            if actual_port != info.port {
                stop_runtime_server(srv);
                env.stage("dns stage=revive_old_listener result=port_mismatch");
                return false;
            }
            let mut rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
            if rt.is_some() {
                drop(rt);
                stop_runtime_server(srv);
                return false;
            }
            *rt = Some(srv);
            drop(rt);
            env.stage(&format!(
                "dns stage=revive_old_listener port={} result=ok",
                info.port
            ));
            true
        }
        Err(_) => {
            env.stage("dns stage=revive_old_listener result=fail");
            false
        }
    }
}

fn start_listen_only_locked(
    cfg: &mut HostsGuardConfig,
    env: &DnsEnv,
    user_cancelled: &dyn Fn() -> bool,
    cancelled: &dyn Fn() -> bool,
    rule_set: Arc<DnsRuleSet>,
    raw_count: usize,
    unique_count: usize,
    degraded_note: String,
    desired_port: u16,
    primary: SocketAddr,
    fallback: SocketAddr,
    deadline: Instant,
) -> Result<String, String> {
    env.stage(&format!("dns stage=listen port={desired_port} begin"));
    let (actual_port, srv) = match spawn_udp_dns_server(
        desired_port,
        primary,
        fallback,
        cfg.dns_block_mode,
        Arc::clone(&rule_set),
        env.record_global_stats,
        cfg.dns_upstream_protocol,
        cfg.dns_doh_url.clone(),
    ) {
        Ok(v) => v,
        Err(e) => {
            env.stage(&format!(
                "dns stage=listen port={desired_port} result=fail reason={}",
                e.kind.label()
            ));
            return fail_start(
                cfg,
                env,
                format!("启动本地 DNS 监听失败（原有服务保持不变）：{e}"),
            );
        }
    };
    env.stage(&format!("dns stage=listen port={actual_port} result=ok"));
    // 自检只接收原始用户取消闭包；deadline 到期由自检单独报 budget_exhausted，不记为用户取消。
    let ok = match env.run_self_test_on(&srv.listener, actual_port, user_cancelled, deadline) {
        Ok(ok) => ok,
        Err(e) => {
            stop_runtime_server(srv);
            if e.loopback_sport53_blocked {
                env.stage(&format!(
                    "dns stage=self_test_diag port={actual_port} loopback_sport53_blocked=true high_port_udp_ok=true"
                ));
            }
            env.stage(&format!(
                "dns stage=self_test port={actual_port} result=fail kind={} attempts={} elapsed_ms={} bad_pkts={} unrelated_pkts={} rounds=[{}]",
                e.kind_label(),
                e.attempts,
                e.elapsed_ms,
                e.bad_packets,
                e.unrelated_packets,
                e.round_summary
            ));
            let msg = if user_cancelled() {
                "本地 DNS 启动已取消（自检阶段），新监听已清理，原有服务保持不变".to_string()
            } else {
                format!("本地 DNS 自检未通过，未启用新监听（原有服务保持不变）：{e}")
            };
            return fail_start(cfg, env, msg);
        }
    };
    // 一切成功/进入运行态之前复核调用方总截止与用户取消；预算在自检返回后耗尽也不得提交成功。
    if cancelled() {
        stop_runtime_server(srv);
        let msg = if user_cancelled() {
            "本地 DNS 启动已取消（自检通过后），新监听已清理，原有服务保持不变".to_string()
        } else {
            "本地 DNS 自检预算已耗尽（自检返回后总截止已到），新监听已清理，未启用、未接管（不是用户取消）".to_string()
        };
        return fail_start(cfg, env, msg);
    }
    env.stage(&self_test_ok_stage(actual_port, &ok));
    let old = take_runtime();
    {
        let mut rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
        *rt = Some(srv);
    }
    if let Some(old_srv) = old {
        stop_runtime_server(old_srv);
    }
    flush_cache_if_budget(env, deadline, "listen_only_start");
    {
        let mut g = stats_cell().lock().unwrap_or_else(|e| e.into_inner());
        *g = Some(cfg.dns_stats.normalized_for_day(current_day_key()));
        STATS_VERSION.fetch_add(1, Ordering::SeqCst);
    }
    mark_start_success(cfg, raw_count);
    env.stage(&format!(
        "dns stage=start result=ok_listen_only port={actual_port} roots={unique_count}"
    ));
    Ok(format!(
        "本地 DNS 监听已启动（仅监听 127.0.0.1:{actual_port}，未改动系统网卡 · {raw_count} 规则剪枝为 {unique_count} 根域）{degraded_note}"
    ))
}

fn start_or_reload_locked(
    cfg: &mut HostsGuardConfig,
    env: &DnsEnv,
    user_cancelled: &dyn Fn() -> bool,
    cancelled: &dyn Fn() -> bool,
    deadline: Instant,
) -> Result<String, String> {
    if env.filters_dir.as_os_str().is_empty() {
        return fail_start(cfg, env, "无法解析规则缓存目录".to_string());
    }
    if cancelled() {
        let msg = abort_outcome_message(
            user_cancelled,
            "本地 DNS 启动已取消（编译规则前）",
            "本地 DNS 启动未执行：调用方总截止已到（预算耗尽，不是用户取消，编译规则前），未改动监听与网卡",
        );
        return fail_start(cfg, env, msg);
    }
    env.stage("dns stage=compile begin");
    let _ = std::fs::create_dir_all(&env.filters_dir);
    let rule_set = Arc::new(DnsRuleSet::compile(
        cfg,
        &env.filters_dir,
        env.user_rules_file.as_deref(),
    ));
    let unique_count = rule_set.blocked.len();
    let raw_count = rule_set.raw_rule_count;
    let degraded_n = rule_set.degraded_sources.len();
    let degraded_note = if degraded_n == 0 {
        String::new()
    } else {
        format!("；注意：{degraded_n} 个已启用规则源缓存不可读，已降级跳过，其余规则仍生效")
    };
    env.stage(&format!(
        "dns stage=compile rules_raw={raw_count} roots={unique_count} degraded_sources={degraded_n}"
    ));
    if cancelled() {
        let msg = abort_outcome_message(
            user_cancelled,
            "本地 DNS 启动已取消（编译规则后），未改动监听与网卡",
            "本地 DNS 启动未执行：调用方总截止已到（预算耗尽，不是用户取消，编译规则后），未改动监听与网卡",
        );
        return fail_start(cfg, env, msg);
    }

    let desired_port = if cfg.dns_takeover_system {
        env.takeover_port
    } else if cfg.dns_listen_port == 0 {
        crate::guard::LISTEN_ONLY_FALLBACK_PORT
    } else {
        cfg.dns_listen_port
    };
    let primary = parse_upstream_addr(&cfg.dns_upstream, DEFAULT_UPSTREAM_PRIMARY, desired_port);
    let fallback = parse_upstream_addr(
        DEFAULT_UPSTREAM_FALLBACK,
        DEFAULT_UPSTREAM_PRIMARY,
        desired_port,
    );

    // 热重载：同一实例、同端口、同接管模式 → 旧监听仍存活时原地热切换规则，不重启。
    if let Some((old_port, old_takeover, _)) = runtime_peek()
        && old_port == desired_port
        && old_takeover == cfg.dns_takeover_system
    {
        env.stage(&format!("dns stage=pre_hot_reload port={old_port}"));
        if cancelled() {
            let msg = abort_outcome_message(
                user_cancelled,
                "本地 DNS 热重载已取消，旧规则保持不变",
                "本地 DNS 热重载未应用：调用方总截止已到（预算耗尽，不是用户取消），旧规则保持不变",
            );
            return fail_start(cfg, env, msg);
        }
        // 只克隆当前运行实例的轻量句柄；自检期间不持运行时锁。
        let Some((snap_port, old_listener)) = runtime_listener_snapshot() else {
            return fail_start(
                cfg,
                env,
                "本地 DNS 运行实例已不存在，热重载未应用".to_string(),
            );
        };
        if snap_port != old_port {
            return fail_start(
                cfg,
                env,
                "本地 DNS 运行实例在热重载前已变化，热重载未应用".to_string(),
            );
        }
        match env.run_self_test_on(&old_listener, old_port, user_cancelled, deadline) {
            Ok(ok) => {
                if cancelled() {
                    let msg = if user_cancelled() {
                        "本地 DNS 热重载已取消，旧规则保持不变".to_string()
                    } else {
                        "本地 DNS 热重载未应用：自检返回后调用方总截止已到（预算耗尽，不是用户取消），旧规则保持不变".to_string()
                    };
                    return fail_start(cfg, env, msg);
                }
                env.stage(&self_test_ok_stage(old_port, &ok));
                let mut rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
                let Some(srv) = rt.as_mut() else {
                    drop(rt);
                    return fail_start(
                        cfg,
                        env,
                        "本地 DNS 运行实例已不存在，热重载未应用".to_string(),
                    );
                };
                *srv.rules.write().unwrap_or_else(|e| e.into_inner()) = Arc::clone(&rule_set);
                *srv.dyn_cfg.write().unwrap_or_else(|e| e.into_inner()) = DnsDynamicConfig {
                    primary_upstream: primary,
                    fallback_upstream: fallback,
                    block_mode: cfg.dns_block_mode,
                    upstream_protocol: cfg.dns_upstream_protocol,
                    doh_url: cfg.dns_doh_url.clone(),
                };
                srv.cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
                let mode_txt = if cfg.dns_takeover_system {
                    "接管保持"
                } else {
                    "仅监听保持"
                };
                drop(rt);
                flush_cache_if_budget(env, deadline, "hot_reload");
                mark_start_success(cfg, raw_count);
                env.stage(&format!(
                    "dns stage=hot_reload result=ok rules_raw={raw_count} roots={unique_count} degraded_sources={degraded_n}"
                ));
                return Ok(format!(
                    "已热重载 DNS 规则库（{mode_txt}，原 {raw_count} 域，后缀剪枝后 {unique_count} 根域，零中断）{degraded_note}"
                ));
            }
            Err(e) => {
                if e.loopback_sport53_blocked {
                    env.stage(&format!(
                        "dns stage=self_test_diag port={old_port} loopback_sport53_blocked=true high_port_udp_ok=true"
                    ));
                }
                env.stage(&format!(
                    "dns stage=hot_reload_self_test result=fail kind={} attempts={} elapsed_ms={} bad_pkts={} unrelated_pkts={} rounds=[{}]",
                    e.kind_label(),
                    e.attempts,
                    e.elapsed_ms,
                    e.bad_packets,
                    e.unrelated_packets,
                    e.round_summary
                ));
                let existing = runtime_peek();
                return recover_unhealthy_runtime(
                    cfg,
                    env,
                    user_cancelled,
                    cancelled,
                    rule_set,
                    raw_count,
                    unique_count,
                    degraded_note,
                    desired_port,
                    primary,
                    fallback,
                    existing,
                    deadline,
                );
            }
        }
    }

    // 冷切换：若旧实例正在接管系统网卡（端口/环境变更），先在旧监听仍运行时恢复并核验旧网卡；
    // 失败或仍有网卡指向本机时保留旧监听，绝不先杀旧服务。
    if let Some((_, true, bref)) = runtime_peek() {
        let Some(bref) = bref else {
            return fail_start(
                cfg,
                env,
                "旧接管实例缺少备份代次，拒绝盲目切换；旧服务保持运行".to_string(),
            );
        };
        match restore_pass_inner(
            env,
            RestoreAuthority::Owned {
                token: &bref.owner_token,
                generation: bref.generation,
            },
            cancelled,
            deadline,
        ) {
            Err(e) => {
                return fail_start(
                    cfg,
                    env,
                    format!("切换前恢复旧网卡 DNS 失败，旧服务保持运行：{e}"),
                );
            }
            Ok(None) => {
                return fail_start(
                    cfg,
                    env,
                    "切换前未找到旧接管备份，无法确认原始 DNS；旧服务保持运行".to_string(),
                );
            }
            Ok(Some(out)) => {
                if out.hijacked_remaining > 0 {
                    return fail_start(
                        cfg,
                        env,
                        format!(
                            "切换失败：仍有 {} 张网卡未能恢复原始 DNS，旧服务保持运行以免断网；备份已保留可重试（本次恢复 {} 张、待处理 {} 张）",
                            out.hijacked_remaining, out.report.restored, out.report.failed
                        ),
                    );
                }
                if let Some(srv) = take_runtime() {
                    stop_runtime_server(srv);
                }
                if out.report.pending_backup || out.report.failed > 0 {
                    return fail_start(
                        cfg,
                        env,
                        format!(
                            "旧网卡 DNS 恢复未完全（已恢复 {} 张、待处理 {} 张），已停止旧监听并保留重试备份，未执行新的启动",
                            out.report.restored, out.report.failed
                        ),
                    );
                }
                if cancelled() {
                    let msg = abort_outcome_message(
                        user_cancelled,
                        "本地 DNS 切换已取消（旧接管已恢复并停止监听）",
                        "本地 DNS 切换未执行：调用方总截止已到（预算耗尽，不是用户取消；旧接管已恢复并停止监听）",
                    );
                    return fail_start(cfg, env, msg);
                }
            }
        }
    }

    if cancelled() {
        let msg = abort_outcome_message(
            user_cancelled,
            "本地 DNS 启动已取消，未改动监听与网卡",
            "本地 DNS 启动未执行：调用方总截止已到（预算耗尽，不是用户取消），未改动监听与网卡",
        );
        return fail_start(cfg, env, msg);
    }

    if !cfg.dns_takeover_system {
        start_listen_only_locked(
            cfg,
            env,
            user_cancelled,
            cancelled,
            rule_set,
            raw_count,
            unique_count,
            degraded_note,
            desired_port,
            primary,
            fallback,
            deadline,
        )
    } else {
        start_takeover_locked(
            cfg,
            env,
            user_cancelled,
            cancelled,
            rule_set,
            raw_count,
            unique_count,
            degraded_note,
            desired_port,
            primary,
            fallback,
            deadline,
        )
    }
}
#[allow(clippy::too_many_arguments)]
fn start_takeover_locked(
    cfg: &mut HostsGuardConfig,
    env: &DnsEnv,
    user_cancelled: &dyn Fn() -> bool,
    cancelled: &dyn Fn() -> bool,
    rule_set: Arc<DnsRuleSet>,
    raw_count: usize,
    unique_count: usize,
    degraded_note: String,
    desired_port: u16,
    primary: SocketAddr,
    fallback: SocketAddr,
    deadline: Instant,
) -> Result<String, String> {
    let Some(path) = env.backup_path.clone() else {
        return fail_start(cfg, env, "无法解析 DNS 备份路径，无法安全接管".to_string());
    };
    if !env.backend.is_elevated() {
        return fail_start(
            cfg,
            env,
            "接管系统网卡 DNS (127.0.0.1:53) 需要管理员权限，请先点击顶栏「提权运行」。"
                .to_string(),
        );
    }
    if cancelled() {
        let msg = abort_outcome_message(
            user_cancelled,
            "本地 DNS 接管已取消（接管准备前），未改动网卡",
            "本地 DNS 接管未执行：调用方总截止已到（预算耗尽，不是用户取消，接管准备前），未改动网卡",
        );
        return fail_start(cfg, env, msg);
    }
    // 已有备份（本实例上次残留、旧版本、或已死实例的孤儿）：先安全收敛；任何未解决项都拒绝新接管，绝不覆盖快照。
    match load_backup_file(&path) {
        Err(e) => {
            return fail_start(
                cfg,
                env,
                format!("检测到损坏或不可识别的 DNS 备份，已保留原文件并拒绝接管：{e}"),
            );
        }
        Ok(Some(_)) => {
            match restore_pass_inner(env, RestoreAuthority::SafeAny, cancelled, deadline) {
                Err(e) => {
                    return fail_start(
                        cfg,
                        env,
                        format!("存在未解决的 DNS 备份，拒绝新的接管：{e}"),
                    );
                }
                Ok(None) => {}
                Ok(Some(out)) => {
                    if out.hijacked_remaining > 0
                        || out.report.pending_backup
                        || out.report.failed > 0
                    {
                        return fail_start(
                            cfg,
                            env,
                            format!(
                                "存在未完成的网卡 DNS 恢复（本次恢复 {} 张、待处理 {} 张），为避免覆盖未恢复快照已拒绝新的接管；请先重试紧急恢复",
                                out.report.restored, out.report.failed
                            ),
                        );
                    }
                }
            }
            if path.exists() {
                return fail_start(
                    cfg,
                    env,
                    "DNS 备份文件未能清除，为避免覆盖旧快照已拒绝新的接管".to_string(),
                );
            }
        }
        Ok(None) => {}
    }
    if env.backend.exit_unconfirmed() {
        // 已置位未确认退出保守闸且无未解决备份：在清理旧 hosts、枚举网卡、新建备份、创建/改动监听与实际写卡之前拒绝新接管；
        // 不重置标记。已有备份的归属/完整性判断由上方的 load_backup_file/restore_pass_inner 先行保留：
        // 他存活实例备份、损坏备份、未完成恢复仍按原逻辑拒绝，绝不被本闸短路掉。
        return fail_start(
            cfg,
            env,
            "存在超时/查询失败且未能确认退出的后端子进程（可能仍在运行并写入网卡）；拒绝新的接管请求（未清理、未枚举、未新建备份、未改动监听或网卡）".to_string(),
        );
    }
    if cancelled() {
        let msg = abort_outcome_message(
            user_cancelled,
            "本地 DNS 接管已取消（接管准备后），未改动网卡",
            "本地 DNS 接管未执行：调用方总截止已到（预算耗尽，不是用户取消，接管准备后），未改动网卡",
        );
        return fail_start(cfg, env, msg);
    }
    // 清理旧版 MemTide 写入系统 hosts 的大块规则（生产后端内部先判权限与受控段；测试假后端为空操作）。
    // 与 flush 同属不可强中断的维护调用：仅当调用前尚有剩余预算才发起，耗尽则跳过并记日志。
    cleanup_legacy_hosts_if_budget(env, deadline, "takeover_prepare");

    let Some(list_timeout) = backend_timeout(deadline) else {
        return fail_start(
            cfg,
            env,
            "启动时间预算在接管前已用尽，未改动任何网卡".to_string(),
        );
    };
    let all = match env.backend.list_adapters(list_timeout) {
        Ok(v) => v,
        Err(e) => return fail_start(cfg, env, format!("枚举活动网卡失败或超时，拒绝接管：{e}")),
    };
    let mut eligible: Vec<AdapterSnapshot> = Vec::new();
    // 新增接管按能力筛选，不改恢复视图（all 始终完整用于既有备份核对/恢复）：
    // 1) 活动；2) OS 明确报告 HardwareInterface=true 且 Virtual=false；3) 保留既有已知虚拟名称防线；
    // 4) 有稳定 GUID；5) 原 DNS 不是本机回环管理值。未知/缺失能力、虚拟设备一律不新增接管。
    for a in &all {
        if !a.is_up {
            continue;
        }
        if !a.is_confirmed_physical_nonvirtual() {
            continue;
        }
        if should_skip_adapter(&a.name, &a.description) {
            continue;
        }
        if a.guid.trim().is_empty() {
            // 无稳定身份无法保证以后按 GUID 精确恢复：宁可不接管该网卡。
            continue;
        }
        if a.is_pointing_to_local() {
            // 已由本机/其他本地 DNS 管理的物理网卡不属于新增接管候选；缺少可确认原始备份时保持既有整次拒绝保护。
            return fail_start(cfg, env, "检测到网卡 DNS 已指向 127.0.0.1 且缺少可确认的原始备份，无法安全接管，已取消（未写入任何网卡）".to_string());
        }
        eligible.push(a.clone());
    }
    if eligible.is_empty() {
        return fail_start(
            cfg,
            env,
            "未检测到可接管的活动物理网卡（仅接管明确物理、非虚拟且非本机 DNS 管理的网卡）".to_string(),
        );
    }
    if eligible.len() > MAX_TAKEOVER_ADAPTERS {
        return fail_start(
            cfg,
            env,
            format!(
                "活动物理网卡数量（{}）超过安全上限 {MAX_TAKEOVER_ADAPTERS}，为控制接管与回滚耗时上界已拒绝接管（未写入任何网卡）",
                eligible.len()
            ),
        );
    }
    let mut entries: Vec<AdapterDnsBackup> = Vec::new();
    for a in &eligible {
        let was_dhcp = a.static_servers.iter().all(|s| s.trim().is_empty());
        let original_servers: Vec<String> = if was_dhcp {
            Vec::new()
        } else {
            a.static_servers
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        };
        if !was_dhcp {
            for s in &original_servers {
                match s.parse::<Ipv4Addr>() {
                    Ok(ip) if ip != Ipv4Addr::LOCALHOST => {}
                    _ => {
                        return fail_start(
                            cfg,
                            env,
                            "网卡原始静态 DNS 配置无法可靠解析，拒绝接管（未写入任何网卡）"
                                .to_string(),
                        );
                    }
                }
            }
        }
        entries.push(AdapterDnsBackup {
            if_index: a.if_index,
            name: a.name.clone(),
            original_servers,
            was_dhcp,
            guid: a.guid.clone(),
        });
    }
    let generation = next_generation();
    let bak = SystemDnsBackupFile {
        version: DNS_BACKUP_VERSION,
        saved_at_unix: unix_secs(),
        adapters: entries,
        owner_token: instance_token().to_string(),
        owner_pid: std::process::id(),
        generation,
    };
    if let Err(e) = save_backup_to_path(&path, &bak) {
        return fail_start(
            cfg,
            env,
            format!("保存网卡原始 DNS 备份失败，已取消接管（未改动任何网卡）：{e}"),
        );
    }
    let bref = BackupRef {
        owner_token: bak.owner_token.clone(),
        generation,
    };
    env.stage(&format!(
        "dns stage=backup_saved adapters={}",
        bak.adapters.len()
    ));
    if cancelled() {
        let cleaned = remove_backup_if_same(&path, &bak);
        let extra = if cleaned {
            "已清理本轮未使用的备份"
        } else {
            "本轮备份文件仍保留"
        };
        let msg = if user_cancelled() {
            format!("本地 DNS 接管已取消（写备份后、改动网卡前），未改动网卡，{extra}")
        } else {
            format!("本地 DNS 接管未执行：写备份后、改动网卡前调用方总截止已到（预算耗尽，不是用户取消），未改动网卡，{extra}")
        };
        return fail_start(cfg, env, msg);
    }

    let old_revival = take_old_listener_on_port(desired_port, env);
    let had_revival = old_revival.is_some();
    env.stage(&format!("dns stage=listen port={desired_port} begin"));
    let (actual_port, mut new_srv) = match spawn_udp_dns_server(
        desired_port,
        primary,
        fallback,
        cfg.dns_block_mode,
        Arc::clone(&rule_set),
        env.record_global_stats,
        cfg.dns_upstream_protocol,
        cfg.dns_doh_url.clone(),
    ) {
        Ok(v) => v,
        Err(e) => {
            env.stage(&format!(
                "dns stage=listen port={desired_port} result=fail reason={}",
                e.kind.label()
            ));
            let cleaned = remove_backup_if_same(&path, &bak);
            let revived = revive_old_listener(env, old_revival);
            let mut extra = String::new();
            if !cleaned {
                extra.push_str("；本轮备份文件仍保留");
            }
            if had_revival && !revived {
                extra.push_str("；旧仅监听实例已为释放端口停止且未能恢复");
            }
            return fail_start(
                cfg,
                env,
                format!("启动本地 DNS 监听失败，未接管任何网卡：{e}{extra}"),
            );
        }
    };
    env.stage(&format!("dns stage=listen port={actual_port} result=ok"));
    // 接管前自检只接收原始用户取消闭包；截止到期必须报 budget_exhausted 并走既有清理/回滚，不写任何网卡。
    let ok = match env.run_self_test_on(&new_srv.listener, actual_port, user_cancelled, deadline) {
        Ok(ok) => ok,
        Err(e) => {
            if e.loopback_sport53_blocked {
                env.stage(&format!(
                    "dns stage=self_test_diag port={actual_port} loopback_sport53_blocked=true high_port_udp_ok=true"
                ));
            }
            env.stage(&format!(
                "dns stage=self_test port={actual_port} result=fail kind={} attempts={} elapsed_ms={} bad_pkts={} unrelated_pkts={} rounds=[{}]",
                e.kind_label(),
                e.attempts,
                e.elapsed_ms,
                e.bad_packets,
                e.unrelated_packets,
                e.round_summary
            ));
            stop_runtime_server(new_srv);
            let cleaned = remove_backup_if_same(&path, &bak);
            let revived = revive_old_listener(env, old_revival);
            let mut extra = String::new();
            if !cleaned {
                extra.push_str("；本轮备份文件仍保留");
            }
            if had_revival && !revived {
                extra.push_str("；旧仅监听实例未能恢复");
            }
            let msg = if user_cancelled() {
                format!("本地 DNS 接管已取消（自检阶段），新监听已清理、未改动任何网卡{extra}")
            } else {
                format!("本地 DNS 自检未通过，未接管任何网卡，新监听已清理{extra}：{e}")
            };
            return fail_start(cfg, env, msg);
        }
    };
    // 自检返回后、记录成功/发起任何接管写之前再次复核调用方总截止与用户取消。
    if cancelled() {
        stop_runtime_server(new_srv);
        let cleaned = remove_backup_if_same(&path, &bak);
        let revived = revive_old_listener(env, old_revival);
        let mut extra = String::new();
        if !cleaned {
            extra.push_str("；本轮备份文件仍保留");
        }
        if had_revival && !revived {
            extra.push_str("；旧仅监听实例未能恢复");
        }
        let msg = if user_cancelled() {
            format!("本地 DNS 接管已取消（自检通过后、改动网卡前），未改动任何网卡{extra}")
        } else {
            format!("本地 DNS 接管未执行：自检返回后调用方总截止已到（预算耗尽，不是用户取消），未改动任何网卡，新监听已清理{extra}")
        };
        return fail_start(cfg, env, msg);
    }
    env.stage(&self_test_ok_stage(actual_port, &ok));

    env.stage(&format!(
        "dns stage=pre_takeover adapters={}",
        bak.adapters.len()
    ));
    let mut failure_reason: Option<String> = None;
    for (idx, snap) in eligible.iter().enumerate() {
        if cancelled() {
            failure_reason = Some(if user_cancelled() {
                "取消于接管阶段".to_string()
            } else {
                "调用方总截止已到（预算耗尽，不是用户取消）于接管阶段".to_string()
            });
            break;
        }
        let Some(apply_timeout) = backend_timeout(deadline) else {
            failure_reason = Some("启动时间预算已用尽（接管前）".to_string());
            break;
        };
        if env.backend.exit_unconfirmed() {
            // 接管实际写前再检查保守闸：已置位时不得写卡；走既有失败收尾（回滚入口会拒绝叠加写并保留监听与完整备份）。
            env.stage(&format!(
                "dns stage=takeover_progress applied={} ok=false unconfirmed_before_apply=true",
                idx
            ));
            failure_reason = Some(
                "接管写前检测到未能确认退出的后端子进程，可能仍在运行并写入网卡；未继续任何写入"
                    .to_string(),
            );
            break;
        }
        let res = env
            .backend
            .apply_adapter_dns(snap, &DnsTarget::Takeover, apply_timeout);
        if env.backend.exit_unconfirmed() {
            // 后端子进程未能确认退出：可能仍会写网卡，禁止继续核验枚举/下一张写入/回滚叠加写，保留监听与完整备份。
            env.stage(&format!(
                "dns stage=takeover_progress applied={} ok=false unconfirmed_child=true",
                idx + 1
            ));
            failure_reason = Some(format!(
                "第 {} 张网卡接管后 PowerShell 子进程未能确认退出，可能仍在运行；未继续叠加写入或核验",
                idx + 1
            ));
            break;
        }
        let write_err = match &res {
            Err(e) => Some(e.clone()),
            Ok(()) => None,
        };
        let verify = match backend_timeout(deadline) {
            None => false,
            Some(verify_timeout) => match env.backend.list_adapters(verify_timeout) {
                Ok(list) => list
                    .iter()
                    .find(|a| guid_eq(&a.guid, &snap.guid))
                    .map(|a| {
                        is_exactly_local(&a.static_servers)
                            && (!a.is_up || is_exactly_local(&a.servers))
                    })
                    .unwrap_or(false),
                Err(_) => false,
            },
        };
        let ok = write_err.is_none() && verify;
        env.stage(&format!(
            "dns stage=takeover_progress applied={} ok={}",
            idx + 1,
            ok
        ));
        if !ok {
            failure_reason = Some(match write_err {
                Some(e) => format!("第 {} 张网卡接管写入失败：{e}", idx + 1),
                None => format!(
                    "第 {} 张网卡接管后核验不符（当前 DNS 未确认指向 127.0.0.1）",
                    idx + 1
                ),
            });
            break;
        }
    }
    if failure_reason.is_none() && cancelled() {
        failure_reason = Some(if user_cancelled() {
            "取消于接管完成、提交前".to_string()
        } else {
            "调用方总截止已到（预算耗尽，不是用户取消）于接管完成、提交前".to_string()
        });
    }
    let Some(reason) = failure_reason else {
        // 全部接管核验通过：提交 runtime（旧仅监听实例此时才停止）。
        env.stage("dns stage=pre_commit");
        let old_srv = take_runtime();
        new_srv.takeover_active = true;
        new_srv.backup_ref = Some(bref);
        {
            let mut rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
            *rt = Some(new_srv);
        }
        if let Some(os) = old_srv {
            stop_runtime_server(os);
        }
        flush_cache_if_budget(env, deadline, "takeover_commit");
        {
            let mut g = stats_cell().lock().unwrap_or_else(|e| e.into_inner());
            *g = Some(cfg.dns_stats.normalized_for_day(current_day_key()));
            STATS_VERSION.fetch_add(1, Ordering::SeqCst);
        }
        mark_start_success(cfg, raw_count);
        env.stage(&format!(
            "dns stage=takeover result=ok adapters={}",
            bak.adapters.len()
        ));
        return Ok(format!(
            "本地 DNS 过滤已启动（127.0.0.1:{actual_port} · 已接管 {} 张物理网卡 · {raw_count} 规则剪枝为 {unique_count} 根域）{degraded_note}",
            bak.adapters.len()
        ));
    };

    // 接管失败/取消：按原始快照逐项回滚并核验；只有“没有任何网卡再指向本机”时才允许停新监听。
    env.stage("dns stage=rollback begin");
    let rollback = restore_backup_core(env, &bak, &|| false, deadline);
    match rollback {
        Err(e) => {
            env.stage("dns stage=rollback result=unverifiable listener_kept=true");
            let old_srv = take_runtime();
            new_srv.takeover_active = true;
            new_srv.backup_ref = Some(bref);
            {
                let mut rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
                *rt = Some(new_srv);
            }
            if let Some(os) = old_srv {
                stop_runtime_server(os);
            }
            return fail_start(
                cfg,
                env,
                format!(
                    "接管失败（{reason}），回滚时无法枚举网卡核验（{e}）；已保留本地 DNS 监听与本轮完整备份以防断网，请重试紧急恢复"
                ),
            );
        }
        Ok(core) => {
            let pending_backup = finalize_backup_file(env, &path, &bak, &core.pending);
            env.stage(&format!(
                "dns stage=rollback result=restored={} pending={} hijacked={} pending_backup={}",
                core.restored,
                core.pending.len(),
                core.hijacked_remaining,
                pending_backup
            ));
            if core.pending.is_empty() {
                stop_runtime_server(new_srv);
                let revived = revive_old_listener(env, old_revival);
                let mut extra = String::new();
                if had_revival && !revived {
                    extra.push_str("；旧仅监听实例未能恢复");
                }
                if pending_backup {
                    extra.push_str("；本轮备份文件未能清除，请重试紧急恢复清理");
                }
                return fail_start(
                    cfg,
                    env,
                    format!("接管失败，已逐项核验回滚已改动的网卡（{reason}）{extra}"),
                );
            }
            if core.hijacked_remaining > 0 {
                let old_srv = take_runtime();
                new_srv.takeover_active = true;
                new_srv.backup_ref = Some(bref);
                {
                    let mut rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
                    *rt = Some(new_srv);
                }
                if let Some(os) = old_srv {
                    stop_runtime_server(os);
                }
                return fail_start(
                    cfg,
                    env,
                    format!(
                        "接管部分失败（{reason}）；已核验回滚 {} 张，仍有 {} 张网卡无法回滚且 DNS 指向本地，已保留本地 DNS 监听与本轮备份以防断网，可重试恢复",
                        core.restored, core.hijacked_remaining
                    ),
                );
            }
            stop_runtime_server(new_srv);
            let revived = revive_old_listener(env, old_revival);
            let mut extra = String::new();
            if had_revival && !revived {
                extra.push_str("；旧仅监听实例未能恢复");
            }
            fail_start(
                cfg,
                env,
                format!(
                    "接管失败（{reason}）；已核验回滚 {} 张，仍有 {} 项原始 DNS 未能确认恢复，已保留重试备份{extra}",
                    core.restored,
                    core.pending.len()
                ),
            )
        }
    }
}

/// 热重载前自检发现旧监听不健康：不能假装热重载成功，也不能让已接管网卡失去监听。
#[allow(clippy::too_many_arguments)]
fn recover_unhealthy_runtime(
    cfg: &mut HostsGuardConfig,
    env: &DnsEnv,
    user_cancelled: &dyn Fn() -> bool,
    cancelled: &dyn Fn() -> bool,
    rule_set: Arc<DnsRuleSet>,
    raw_count: usize,
    unique_count: usize,
    degraded_note: String,
    desired_port: u16,
    primary: SocketAddr,
    fallback: SocketAddr,
    existing: Option<(u16, bool, Option<BackupRef>)>,
    deadline: Instant,
) -> Result<String, String> {
    let Some((_old_port, old_takeover, old_bref)) = existing else {
        return fail_start(
            cfg,
            env,
            "本地 DNS 运行实例已不存在，无法重启恢复".to_string(),
        );
    };
    if cancelled() {
        let msg = abort_outcome_message(
            user_cancelled,
            "本地 DNS 热重载恢复已取消，未改动现有监听",
            "本地 DNS 热重载恢复未执行：调用方总截止已到（预算耗尽，不是用户取消），未改动现有监听",
        );
        return fail_start(cfg, env, msg);
    }
    if !old_takeover {
        // 旧仅监听自检不通过：尝试在同端口重启新监听；失败则按旧规则/旧端口复活旧监听。
        let Some(old_srv) = take_runtime() else {
            return fail_start(cfg, env, "旧仅监听实例已不存在".to_string());
        };
        let (r_primary, r_fallback, r_mode, r_protocol, r_doh_url) = {
            let d = old_srv.dyn_cfg.read().unwrap_or_else(|e| e.into_inner());
            (
                d.primary_upstream,
                d.fallback_upstream,
                d.block_mode,
                d.upstream_protocol,
                d.doh_url.clone(),
            )
        };
        let r_rules: Arc<DnsRuleSet> = old_srv
            .rules
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let revival = OldListenerRevival {
            port: old_srv.port,
            primary: r_primary,
            fallback: r_fallback,
            block_mode: r_mode,
            upstream_protocol: r_protocol,
            doh_url: r_doh_url,
            rules: r_rules,
        };
        stop_runtime_server(old_srv);
        env.stage(&format!("dns stage=listen port={desired_port} begin"));
        match spawn_udp_dns_server(
            desired_port,
            primary,
            fallback,
            cfg.dns_block_mode,
            Arc::clone(&rule_set),
            env.record_global_stats,
            cfg.dns_upstream_protocol,
            cfg.dns_doh_url.clone(),
        ) {
            Ok((actual_port, srv)) => {
                match env.run_self_test_on(&srv.listener, actual_port, user_cancelled, deadline) {
                    Ok(ok) => {
                        if cancelled() {
                            stop_runtime_server(srv);
                            let revived = revive_old_listener(env, Some(revival));
                            let why = if user_cancelled() {
                                "本地 DNS 热重载恢复已取消"
                            } else {
                                "本地 DNS 热重载恢复未应用：自检返回后调用方总截止已到（预算耗尽，不是用户取消）"
                            };
                            return fail_start(
                                cfg,
                                env,
                                format!(
                                    "{why}，旧监听{}",
                                    if revived { "已恢复" } else { "未能恢复" }
                                ),
                            );
                        }
                        env.stage(&self_test_ok_stage(actual_port, &ok));
                        {
                            let mut rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
                            *rt = Some(srv);
                        }
                        flush_cache_if_budget(env, deadline, "hot_reload_restart_listen_only");
                        mark_start_success(cfg, raw_count);
                        env.stage(&format!("dns stage=hot_reload_restart result=ok port={actual_port} listen_only=true"));
                        return Ok(format!(
                            "已热重载 DNS 规则库（原监听无响应，已重启仅监听 127.0.0.1:{actual_port} · {raw_count} 域剪枝为 {unique_count} 根域）{degraded_note}"
                        ));
                    }
                    Err(e) => {
                        if e.loopback_sport53_blocked {
                            env.stage(&format!(
                                "dns stage=self_test_diag port={actual_port} loopback_sport53_blocked=true high_port_udp_ok=true"
                            ));
                        }
                        env.stage(&format!(
                            "dns stage=hot_reload_restart_self_test result=fail kind={} attempts={} elapsed_ms={} bad_pkts={} unrelated_pkts={} rounds=[{}]",
                            e.kind_label(), e.attempts, e.elapsed_ms, e.bad_packets, e.unrelated_packets, e.round_summary
                        ));
                        stop_runtime_server(srv);
                        let revived = revive_old_listener(env, Some(revival));
                        return fail_start(
                            cfg,
                            env,
                            format!(
                                "原 DNS 监听未响应且重启自检也未通过，{}：{e}",
                                if revived {
                                    "已恢复旧监听"
                                } else {
                                    "旧监听未能恢复"
                                }
                            ),
                        );
                    }
                }
            }
            Err(e) => {
                env.stage(&format!(
                    "dns stage=listen port={desired_port} result=fail reason={}",
                    e.kind.label()
                ));
                let revived = revive_old_listener(env, Some(revival));
                return fail_start(
                    cfg,
                    env,
                    format!(
                        "原 DNS 监听未响应且重启绑定失败，{}：{e}",
                        if revived {
                            "已恢复旧监听"
                        } else {
                            "旧监听未能恢复"
                        }
                    ),
                );
            }
        }
    }
    // 旧接管中且自检不通过：旧监听已不可用，停下并在同端口重启；期间不恢复网卡（仍保持接管），重启成功后无缝继续服务。
    let Some(bref) = old_bref else {
        return fail_start(
            cfg,
            env,
            "原接管监听无响应且运行状态缺少备份代次，无法安全重启；保持现场以便人工核验"
                .to_string(),
        );
    };
    if let Some(old_srv) = take_runtime() {
        stop_runtime_server(old_srv);
    }
    env.stage(&format!(
        "dns stage=hot_reload_restart begin port={desired_port}"
    ));
    match spawn_udp_dns_server(
        desired_port,
        primary,
        fallback,
        cfg.dns_block_mode,
        Arc::clone(&rule_set),
        env.record_global_stats,
        cfg.dns_upstream_protocol,
        cfg.dns_doh_url.clone(),
    ) {
        Err(e) => {
            env.stage(&format!(
                "dns stage=listen port={desired_port} result=fail reason={}",
                e.kind.label()
            ));
            // 无法重建监听：尝试恢复网卡 DNS，避免指向本机却无监听。
            match restore_pass_inner(
                env,
                RestoreAuthority::Owned {
                    token: &bref.owner_token,
                    generation: bref.generation,
                },
                &|| false,
                deadline,
            ) {
                Ok(Some(out)) if out.hijacked_remaining == 0 => {
                    env.stage(&format!(
                        "dns stage=hot_reload_restart result=fail restored={} failed={}",
                        out.report.restored, out.report.failed
                    ));
                    let tail = if out.report.pending_backup || out.report.failed > 0 {
                        format!(
                            "；仍有 {} 项原始 DNS 未能确认恢复，备份已保留可重试",
                            out.report.failed
                        )
                    } else {
                        String::new()
                    };
                    fail_start(
                        cfg,
                        env,
                        format!(
                            "原监听无响应且重启绑定失败，已恢复网卡 DNS 并停止本地 DNS 服务{tail}：{e}"
                        ),
                    )
                }
                Ok(Some(out)) => {
                    env.stage("dns stage=hot_reload_restart result=fail_no_listener_backup_kept");
                    fail_start(
                        cfg,
                        env,
                        format!(
                            "原监听无响应且重启绑定失败；网卡 DNS 恢复未完成（本次恢复 {} 张，仍有 {} 张指向本机但暂无本地监听），备份已保留，请立即重试紧急恢复：{e}",
                            out.report.restored, out.hijacked_remaining
                        ),
                    )
                }
                _ => {
                    env.stage("dns stage=hot_reload_restart result=fail_restore_unavailable");
                    fail_start(
                        cfg,
                        env,
                        format!(
                            "原监听无响应且重启绑定失败，同时无法恢复网卡 DNS（备份缺失/损坏/被换代）；已保留备份与现场，请立即重试紧急恢复：{e}"
                        ),
                    )
                }
            }
        }
        Ok((actual_port, fresh_srv)) => {
            env.stage(&format!("dns stage=listen port={actual_port} result=ok"));
            match env.run_self_test_on(&fresh_srv.listener, actual_port, user_cancelled, deadline) {
                Ok(ok) => {
                    if cancelled() {
                        let why = if user_cancelled() {
                            "本地 DNS 热重载恢复已取消"
                        } else {
                            "本地 DNS 热重载恢复未应用：自检返回后调用方总截止已到（预算耗尽，不是用户取消）"
                        };
                        match restore_pass_inner(
                            env,
                            RestoreAuthority::Owned {
                                token: &bref.owner_token,
                                generation: bref.generation,
                            },
                            &|| false,
                            deadline,
                        ) {
                            Ok(Some(out)) if out.hijacked_remaining == 0 => {
                                stop_runtime_server(fresh_srv);
                                let tail = if out.report.pending_backup || out.report.failed > 0 {
                                    "；仍有待处理原始 DNS 未能确认恢复，备份已保留可重试"
                                } else {
                                    ""
                                };
                                return fail_start(
                                    cfg,
                                    env,
                                    format!(
                                        "{why}，已恢复网卡 DNS 并停止服务{tail}"
                                    ),
                                );
                            }
                            Ok(Some(out)) => {
                                let mut s2 = fresh_srv;
                                s2.takeover_active = true;
                                s2.backup_ref = Some(bref);
                                {
                                    let mut rt =
                                        runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
                                    *rt = Some(s2);
                                }
                                return fail_start(
                                    cfg,
                                    env,
                                    format!(
                                        "{why}，但仍有 {} 张网卡指向本机，已保留通过自检的新监听与备份（本次恢复 {} 张）",
                                        out.hijacked_remaining, out.report.restored
                                    ),
                                );
                            }
                            _ => {
                                let mut s2 = fresh_srv;
                                s2.takeover_active = true;
                                s2.backup_ref = Some(bref);
                                {
                                    let mut rt =
                                        runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
                                    *rt = Some(s2);
                                }
                                return fail_start(
                                    cfg,
                                    env,
                                    format!("{why}，已保留通过自检的新监听与备份"),
                                );
                            }
                        }
                    }
                    env.stage(&self_test_ok_stage(actual_port, &ok));
                    let mut ok_srv = fresh_srv;
                    ok_srv.takeover_active = true;
                    ok_srv.backup_ref = Some(bref);
                    {
                        let mut rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
                        *rt = Some(ok_srv);
                    }
                    flush_cache_if_budget(env, deadline, "hot_reload_restart_takeover");
                    mark_start_success(cfg, raw_count);
                    env.stage(&format!("dns stage=hot_reload_restart result=ok port={actual_port} takeover_kept=true"));
                    return Ok(format!(
                        "已热重载 DNS 规则库（原监听无响应，已重启监听并保持网卡接管 · 127.0.0.1:{actual_port} · {raw_count} 域剪枝为 {unique_count} 根域）{degraded_note}"
                    ));
                }
                Err(e) => {
                    if e.loopback_sport53_blocked {
                        env.stage(&format!(
                            "dns stage=self_test_diag port={actual_port} loopback_sport53_blocked=true high_port_udp_ok=true"
                        ));
                    }
                    env.stage(&format!(
                        "dns stage=hot_reload_restart_self_test result=fail kind={} attempts={} elapsed_ms={} bad_pkts={} unrelated_pkts={} rounds=[{}]",
                        e.kind_label(), e.attempts, e.elapsed_ms, e.bad_packets, e.unrelated_packets, e.round_summary
                    ));
                    // 重启后的监听自检也失败：先尝试恢复网卡 DNS；仍有网卡指向本机则保留这份监听进程与备份并报 Err。
                    match restore_pass_inner(
                        env,
                        RestoreAuthority::Owned {
                            token: &bref.owner_token,
                            generation: bref.generation,
                        },
                        &|| false,
                        deadline,
                    ) {
                        Ok(Some(out)) if out.hijacked_remaining == 0 => {
                            stop_runtime_server(fresh_srv);
                            env.stage(&format!(
                                "dns stage=hot_reload_restart result=fail_dns_restored restored={} failed={}",
                                out.report.restored, out.report.failed
                            ));
                            let tail = if out.report.pending_backup || out.report.failed > 0 {
                                format!(
                                    "；仍有 {} 项原始 DNS 未能确认恢复，备份已保留可重试",
                                    out.report.failed
                                )
                            } else {
                                String::new()
                            };
                            fail_start(
                                cfg,
                                env,
                                format!(
                                    "原监听无响应且重启后自检仍失败，已恢复网卡 DNS 并停止本地 DNS 服务{tail}：{e}"
                                ),
                            )
                        }
                        Ok(Some(out)) => {
                            let mut s2 = fresh_srv;
                            s2.takeover_active = true;
                            s2.backup_ref = Some(bref);
                            {
                                let mut rt =
                                    runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
                                *rt = Some(s2);
                            }
                            env.stage(&format!(
                                "dns stage=hot_reload_restart result=fail_listener_kept hijacked={} restored={}",
                                out.hijacked_remaining, out.report.restored
                            ));
                            fail_start(
                                cfg,
                                env,
                                format!(
                                    "原监听无响应且重启后自检仍失败；网卡 DNS 恢复未完成（已恢复 {} 张，仍有 {} 张指向本机），已保留新监听进程与备份以防断网：{e}",
                                    out.report.restored, out.hijacked_remaining
                                ),
                            )
                        }
                        _ => {
                            let mut s2 = fresh_srv;
                            s2.takeover_active = true;
                            s2.backup_ref = Some(bref);
                            {
                                let mut rt =
                                    runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
                                *rt = Some(s2);
                            }
                            env.stage("dns stage=hot_reload_restart result=fail_listener_kept_restore_error");
                            fail_start(
                                cfg,
                                env,
                                format!(
                                    "原监听无响应且重启后自检仍失败，同时无法确认网卡 DNS 恢复（备份缺失/损坏/被换代）；已保留新监听进程与备份，请立即重试紧急恢复：{e}"
                                ),
                            )
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_SERIAL: Mutex<()> = Mutex::new(());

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
        assert!(
            !rs.blocked.contains("sub.a.doubleclick.net"),
            "冗余子域应被剪枝"
        );
        assert_eq!(
            rs.check_domain("deep.sub.doubleclick.net").as_deref(),
            Some("||doubleclick.net^")
        );
        assert_eq!(rs.check_domain("sub.safe.doubleclick.net"), None);
        assert_eq!(rs.check_domain("github.com"), None);
        assert_eq!(rs.check_domain("qq.com"), None);
        assert_eq!(rs.check_domain("e.qq.com").as_deref(), Some("||e.qq.com^"));
        assert_eq!(rs.check_domain("1.0.0.127.in-addr.arpa"), None);
        assert!(rs.degraded_sources.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn virtual_tun_and_vpn_adapters_are_automatically_skipped() {
        assert!(should_skip_adapter("Mihomo", "Wintun Userspace Tunnel"));
        assert!(should_skip_adapter("Clash", "Meta Virtual Adapter"));
        assert!(should_skip_adapter(
            "vEthernet (WSL)",
            "Hyper-V Virtual Ethernet Adapter"
        ));
        assert!(should_skip_adapter("wg0", "WireGuard Tunnel"));
        assert!(!should_skip_adapter(
            "以太网",
            "Realtek PCIe 2.5GbE Family Controller"
        ));
        assert!(!should_skip_adapter(
            "WLAN",
            "Intel(R) Wi-Fi 6E AX211 160MHz"
        ));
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
            DnsUpstreamProtocol::Udp,
            String::new(),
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
        assert_eq!(
            up_hits.load(Ordering::Relaxed),
            1,
            "第二次查询必须命中内存缓存"
        );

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

    // ── 新修复的离线自测：假网卡 + 模拟执行器 + 隔离临时目录，绝不调用真实接管/清理/配置 ──

    fn fresh_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "memtide_dns_fix_{}_{}_{}",
            tag,
            std::process::id(),
            unix_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn free_udp_port() -> u16 {
        let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        s.local_addr().unwrap().port()
    }

    fn free_port_other_than(ex: u16) -> u16 {
        loop {
            let p = free_udp_port();
            if p != ex {
                return p;
            }
        }
    }

    fn reset_runtime_for_test() {
        let srv = runtime_cell()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(s) = srv {
            stop_runtime_server(s);
        }
    }

    #[derive(Default, Debug)]
    struct CaptureLog {
        lines: Mutex<Vec<String>>,
    }

    impl DnsStageLog for CaptureLog {
        fn emit(&self, line: &str) {
            self.lines.lock().unwrap().push(line.to_string());
        }
    }

    impl CaptureLog {
        fn contains(&self, needle: &str) -> bool {
            self.lines
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains(needle))
        }
    }

    #[derive(Clone)]
    enum FakeApply {
        Normal,
        ErrNoChange,
        OkNoChange,
    }

    #[derive(Clone)]
    struct FakeAdapter {
        snap: AdapterSnapshot,
        dhcp_servers: Vec<String>,
        on_takeover: FakeApply,
        on_restore: FakeApply,
    }

    struct FakeState {
        adapters: Vec<FakeAdapter>,
        apply_calls: Vec<(String, DnsTarget)>,
        list_calls: usize,
        /// 所有 list_adapters 调用尝试次数（含被注入失败的调用）。
        list_attempts: usize,
    }

    struct FakeBackend {
        state: Mutex<FakeState>,
        elevated: AtomicBool,
        alive_pids: Mutex<HashSet<u32>>,
        fail_list: AtomicBool,
        /// 假后端每次调用的模拟耗时；大于本次传入 timeout 时睡满 timeout 后返回超时错误（绝不调用真实系统）。
        call_delay_ms: AtomicU64,
        /// 记录每次后端调用收到的超时预算：（调用类型, 传入 timeout 毫秒）。
        timeouts: Mutex<Vec<(String, u64)>>,
        /// 模拟“后端子进程收尾后仍未确认退出”的保守闸状态。
        unconfirmed_exit: AtomicBool,
        /// 下一次 apply 调用模拟“超时/查询失败且 kill 后未确认退出”：置位保守闸并返回 Err。
        unconfirmed_on_apply: AtomicBool,
        flush_calls: AtomicU64,
        cleanup_calls: AtomicU64,
        /// 维护调用（假后端内 sleep 模拟不可强中断的同步系统调用）。
        maintenance_delay_ms: AtomicU64,
        /// G1/G2 测试域枚举序号注入：第 N 次 list_adapters 尝试立即失败（0=禁用）。
        list_fail_at_attempt: AtomicU64,
        /// 上述注入失败时是否同时置位 unconfirmed_exit（模拟快速查询失败且退出未确认）。
        list_fail_sets_unconfirmed: AtomicBool,
    }

    impl FakeBackend {
        fn new(adapters: Vec<FakeAdapter>) -> Self {
            Self {
                state: Mutex::new(FakeState {
                    adapters,
                    apply_calls: Vec::new(),
                    list_calls: 0,
                    list_attempts: 0,
                }),
                elevated: AtomicBool::new(true),
                alive_pids: Mutex::new(HashSet::new()),
                fail_list: AtomicBool::new(false),
                call_delay_ms: AtomicU64::new(0),
                timeouts: Mutex::new(Vec::new()),
                unconfirmed_exit: AtomicBool::new(false),
                unconfirmed_on_apply: AtomicBool::new(false),
                flush_calls: AtomicU64::new(0),
                cleanup_calls: AtomicU64::new(0),
                maintenance_delay_ms: AtomicU64::new(0),
                list_fail_at_attempt: AtomicU64::new(0),
                list_fail_sets_unconfirmed: AtomicBool::new(false),
            }
        }

        /// 指定枚举序号（1-based，按所有 list_adapters 调用尝试计数）立即失败；
        /// set_unconfirmed=true 时同时置位假后端的未确认退出保守闸（全局真实标记绝不由测试改动）。
        fn set_list_failure_at_attempt(&self, attempt: u64, set_unconfirmed: bool) {
            self.list_fail_sets_unconfirmed
                .store(set_unconfirmed, Ordering::SeqCst);
            self.list_fail_at_attempt.store(attempt, Ordering::SeqCst);
        }

        fn list_attempts(&self) -> usize {
            self.state.lock().unwrap().list_attempts
        }

        fn set_unconfirmed_on_apply(&self, v: bool) {
            self.unconfirmed_on_apply.store(v, Ordering::SeqCst);
        }

        fn set_unconfirmed_exit(&self, v: bool) {
            self.unconfirmed_exit.store(v, Ordering::SeqCst);
        }

        fn set_maintenance_delay_ms(&self, ms: u64) {
            self.maintenance_delay_ms.store(ms, Ordering::SeqCst);
        }

        fn flush_calls(&self) -> u64 {
            self.flush_calls.load(Ordering::SeqCst)
        }

        fn cleanup_calls(&self) -> u64 {
            self.cleanup_calls.load(Ordering::SeqCst)
        }

        fn set_call_delay_ms(&self, ms: u64) {
            self.call_delay_ms.store(ms, Ordering::SeqCst);
        }

        fn timeouts(&self) -> Vec<(String, u64)> {
            self.timeouts.lock().unwrap().clone()
        }

        fn simulated_call(&self, kind: &str, timeout: Duration) -> Result<(), String> {
            self.timeouts
                .lock()
                .unwrap()
                .push((kind.to_string(), timeout.as_millis() as u64));
            if timeout.is_zero() {
                return Err("fake backend: zero timeout budget, call refused".to_string());
            }
            let delay = self.call_delay_ms.load(Ordering::SeqCst);
            if delay == 0 {
                return Ok(());
            }
            let budget_ms = timeout.as_millis() as u64;
            if delay > budget_ms {
                std::thread::sleep(timeout);
                return Err(format!("fake backend timeout after {budget_ms} ms"));
            }
            std::thread::sleep(Duration::from_millis(delay));
            Ok(())
        }

        fn adapter(&self, guid: &str) -> AdapterSnapshot {
            self.state
                .lock()
                .unwrap()
                .adapters
                .iter()
                .find(|a| a.snap.guid == guid)
                .unwrap()
                .snap
                .clone()
        }

        fn mutate<F: FnOnce(&mut FakeAdapter)>(&self, guid: &str, f: F) {
            let mut st = self.state.lock().unwrap();
            let a = st
                .adapters
                .iter_mut()
                .find(|a| a.snap.guid == guid)
                .unwrap();
            f(a);
        }

        fn set_rules(
            &self,
            guid: &str,
            on_takeover: Option<FakeApply>,
            on_restore: Option<FakeApply>,
        ) {
            self.mutate(guid, |a| {
                if let Some(x) = on_takeover {
                    a.on_takeover = x;
                }
                if let Some(x) = on_restore {
                    a.on_restore = x;
                }
            });
        }

        fn set_alive(&self, pid: u32, alive: bool) {
            let mut s = self.alive_pids.lock().unwrap();
            if alive {
                s.insert(pid);
            } else {
                s.remove(&pid);
            }
        }

        fn set_elevated(&self, v: bool) {
            self.elevated.store(v, Ordering::SeqCst);
        }

        fn apply_calls(&self) -> Vec<(String, DnsTarget)> {
            self.state.lock().unwrap().apply_calls.clone()
        }

        fn apply_count(&self) -> usize {
            self.state.lock().unwrap().apply_calls.len()
        }

        fn list_calls(&self) -> usize {
            self.state.lock().unwrap().list_calls
        }
    }

    impl DnsSystemBackend for FakeBackend {
        fn is_elevated(&self) -> bool {
            self.elevated.load(Ordering::SeqCst)
        }

        fn list_adapters(&self, timeout: Duration) -> Result<Vec<AdapterSnapshot>, String> {
            let attempt = {
                let mut st = self.state.lock().unwrap();
                st.list_attempts += 1;
                st.list_attempts
            };
            let fail_at = self.list_fail_at_attempt.load(Ordering::SeqCst);
            if fail_at != 0 && attempt as u64 == fail_at {
                // 快速查询失败（不睡 timeout、不依赖剩余预算 >10s）：可模拟 try_wait 查询立即失败且未确认退出。
                if self.list_fail_sets_unconfirmed.load(Ordering::SeqCst) {
                    self.unconfirmed_exit.store(true, Ordering::SeqCst);
                }
                return Err(format!(
                    "fake backend: injected immediate list query failure at attempt {attempt}"
                ));
            }
            self.simulated_call("list", timeout)?;
            if self.fail_list.load(Ordering::SeqCst) {
                return Err("fake list failure".to_string());
            }
            let mut st = self.state.lock().unwrap();
            st.list_calls += 1;
            Ok(st.adapters.iter().map(|a| a.snap.clone()).collect())
        }

        fn apply_adapter_dns(
            &self,
            adapter: &AdapterSnapshot,
            target: &DnsTarget,
            timeout: Duration,
        ) -> Result<(), String> {
            {
                let mut st = self.state.lock().unwrap();
                st.apply_calls.push((adapter.guid.clone(), target.clone()));
            }
            if self.unconfirmed_on_apply.load(Ordering::SeqCst) {
                // 模拟：PowerShell 超时/查询失败，kill 也失败，未确认子进程退出（可能仍在运行并稍后写入网卡）。
                // 假后端不改变本卡状态，但置位粘滞保守闸；上层必须停止继续写入并保留原始备份/监听。
                self.unconfirmed_on_apply.store(false, Ordering::SeqCst);
                self.unconfirmed_exit.store(true, Ordering::SeqCst);
                return Err(
                    "fake backend: 子进程超时且终止失败，未能确认退出，可能仍在运行".to_string(),
                );
            }
            // 超时的假写入不改变网卡状态（模拟“尚未写入即超时/被终止”的反例场景）。
            self.simulated_call("apply", timeout)?;
            let mut st = self.state.lock().unwrap();
            let Some(a) = st.adapters.iter_mut().find(|a| a.snap.guid == adapter.guid) else {
                return Err("fake adapter gone".to_string());
            };
            let mode = if matches!(target, DnsTarget::Takeover) {
                a.on_takeover.clone()
            } else {
                a.on_restore.clone()
            };
            match mode {
                FakeApply::ErrNoChange => return Err("fake apply error".to_string()),
                FakeApply::OkNoChange => return Ok(()),
                FakeApply::Normal => {}
            }
            match target {
                DnsTarget::Takeover => {
                    a.snap.static_servers = vec!["127.0.0.1".to_string()];
                    a.snap.servers = vec!["127.0.0.1".to_string()];
                }
                DnsTarget::Automatic => {
                    a.snap.static_servers.clear();
                    a.snap.servers = a.dhcp_servers.clone();
                }
                DnsTarget::Static(list) => {
                    a.snap.static_servers = list.clone();
                    a.snap.servers = list.clone();
                }
            }
            Ok(())
        }

        fn flush_cache(&self) -> bool {
            self.flush_calls.fetch_add(1, Ordering::SeqCst);
            let d = self.maintenance_delay_ms.load(Ordering::SeqCst);
            if d > 0 {
                std::thread::sleep(Duration::from_millis(d));
            }
            true
        }

        fn cleanup_legacy_hosts(&self) {
            self.cleanup_calls.fetch_add(1, Ordering::SeqCst);
            let d = self.maintenance_delay_ms.load(Ordering::SeqCst);
            if d > 0 {
                std::thread::sleep(Duration::from_millis(d));
            }
        }

        fn exit_unconfirmed(&self) -> bool {
            self.unconfirmed_exit.load(Ordering::SeqCst)
        }

        fn pid_alive(&self, pid: u32) -> bool {
            pid == std::process::id() || self.alive_pids.lock().unwrap().contains(&pid)
        }
    }

    fn fake_adapter(
        guid: &str,
        if_index: u32,
        name: &str,
        static_servers: &[&str],
        dhcp_servers: &[&str],
    ) -> FakeAdapter {
        let statics: Vec<String> = static_servers.iter().map(|s| s.to_string()).collect();
        let dhcp: Vec<String> = dhcp_servers.iter().map(|s| s.to_string()).collect();
        FakeAdapter {
            snap: AdapterSnapshot {
                guid: guid.to_string(),
                if_index,
                name: name.to_string(),
                description: "Fake PCIe NIC".to_string(),
                is_up: true,
                servers: if statics.is_empty() {
                    dhcp.clone()
                } else {
                    statics.clone()
                },
                static_servers: statics,
                // 测试默认模拟 OS 明确报告的普通物理网卡；虚拟/未知场景由能力字段与名称单独建例。
                hardware_interface: Some(true),
                virtual_adapter: Some(false),
            },
            dhcp_servers: dhcp,
            on_takeover: FakeApply::Normal,
            on_restore: FakeApply::Normal,
        }
    }

    fn test_env<'a>(backend: &'a FakeBackend, log: &'a CaptureLog, dir: &Path) -> DnsEnv<'a> {
        let filters = dir.join("ad_filters");
        let _ = std::fs::create_dir_all(&filters);
        DnsEnv {
            backend,
            log,
            backup_path: Some(dir.join("dns_backup.json")),
            filters_dir: filters,
            user_rules_file: None,
            takeover_port: 0,
            record_global_stats: false,
            selftest_override: None,
            stage_hook: None,
        }
    }

    fn base_cfg(takeover: bool, listen_port: u16) -> HostsGuardConfig {
        HostsGuardConfig {
            enabled: true,
            engine: hosts::DomainGuardEngine::LocalDns,
            dns_takeover_system: takeover,
            dns_listen_port: listen_port,
            sources: Vec::new(),
            user_rules: vec!["||ads.example.test^".to_string()],
            ..Default::default()
        }
    }

    fn entry_dhcp(guid: &str, idx: u32, name: &str) -> AdapterDnsBackup {
        AdapterDnsBackup {
            if_index: idx,
            name: name.to_string(),
            original_servers: Vec::new(),
            was_dhcp: true,
            guid: guid.to_string(),
        }
    }

    fn entry_static(guid: &str, idx: u32, name: &str, servers: &[&str]) -> AdapterDnsBackup {
        AdapterDnsBackup {
            if_index: idx,
            name: name.to_string(),
            original_servers: servers.iter().map(|s| s.to_string()).collect(),
            was_dhcp: false,
            guid: guid.to_string(),
        }
    }

    fn v2_backup(
        token: &str,
        pid: u32,
        generation: u64,
        adapters: Vec<AdapterDnsBackup>,
    ) -> SystemDnsBackupFile {
        SystemDnsBackupFile {
            version: 2,
            saved_at_unix: 1_790_000_000,
            adapters,
            owner_token: token.to_string(),
            owner_pid: pid,
            generation,
        }
    }

    fn legacy_backup(adapters: Vec<AdapterDnsBackup>) -> SystemDnsBackupFile {
        SystemDnsBackupFile {
            version: 1,
            saved_at_unix: 1_790_000_000,
            adapters,
            owner_token: String::new(),
            owner_pid: 0,
            generation: 0,
        }
    }

    fn point_local(b: &FakeBackend, guid: &str) {
        b.mutate(guid, |a| {
            a.snap.static_servers = vec!["127.0.0.1".to_string()];
            a.snap.servers = vec!["127.0.0.1".to_string()];
        });
    }

    #[test]
    fn restore_without_backup_is_noop_and_never_batch_resets() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("nobak");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &["223.5.5.5"], &[]),
            fake_adapter("{WLAN}", 12, "WLAN", &[], &["10.0.0.1"]),
        ]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let r1 = emergency_restore_with(&env).unwrap();
        assert_eq!(
            r1,
            DnsRestoreReport {
                restored: 0,
                failed: 0,
                pending_backup: false
            }
        );
        assert!(b.apply_calls().is_empty(), "无备份绝不能批量重置任何网卡");
        assert_eq!(
            b.adapter("{ETH}").static_servers,
            vec!["223.5.5.5".to_string()]
        );
        assert!(b.adapter("{WLAN}").static_servers.is_empty());
        assert!(!dir.join("dns_backup.json").exists());
        let r2 = emergency_restore_with(&env).unwrap();
        assert_eq!(r2, DnsRestoreReport::default());
        assert!(b.apply_calls().is_empty());
        // 启动期孤儿恢复对无备份同样零操作
        recover_orphaned_with(&env);
        assert!(b.apply_calls().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_or_unsupported_backup_is_kept_and_never_touched() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("corrupt");
        let b = FakeBackend::new(vec![fake_adapter("{ETH}", 7, "以太网", &[], &["10.0.0.1"])]);
        point_local(&b, "{ETH}");
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let path = dir.join("dns_backup.json");
        std::fs::write(&path, b"not-json{{{").unwrap();
        let e = emergency_restore_with(&env).unwrap_err();
        assert!(e.contains("损坏"), "{e}");
        assert_eq!(std::fs::read(&path).unwrap(), b"not-json{{{");
        assert!(b.apply_calls().is_empty());
        let mut badv = v2_backup(
            instance_token(),
            std::process::id(),
            1,
            vec![entry_dhcp("{ETH}", 7, "以太网")],
        );
        badv.version = 99;
        save_backup_to_path(&path, &badv).unwrap();
        let before = std::fs::read(&path).unwrap();
        let e2 = emergency_restore_with(&env).unwrap_err();
        assert!(e2.contains("版本不受支持"), "{e2}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let noowner = v2_backup("", 0, 1, vec![entry_dhcp("{ETH}", 7, "以太网")]);
        save_backup_to_path(&path, &noowner).unwrap();
        let before2 = std::fs::read(&path).unwrap();
        assert!(emergency_restore_with(&env).unwrap_err().contains("归属"));
        assert_eq!(std::fs::read(&path).unwrap(), before2);
        let empty = v2_backup(instance_token(), std::process::id(), 1, vec![]);
        save_backup_to_path(&path, &empty).unwrap();
        let before3 = std::fs::read(&path).unwrap();
        assert!(
            emergency_restore_with(&env)
                .unwrap_err()
                .contains("没有网卡条目")
        );
        assert_eq!(std::fs::read(&path).unwrap(), before3);
        assert!(b.apply_calls().is_empty(), "坏备份不得产生任何网卡写入");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_v2_verifies_per_adapter_and_is_idempotent() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("happy");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 17, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5", "119.29.29.29"], &[]),
            fake_adapter("{USB}", 20, "USB网卡", &["9.9.9.9"], &[]),
        ]);
        point_local(&b, "{ETH}");
        point_local(&b, "{WLAN}");
        let bak = v2_backup(
            instance_token(),
            std::process::id(),
            7,
            vec![
                entry_dhcp("{ETH}", 7, "以太网"), // 旧索引 7，现在 17：必须按 GUID 找到并写到当前索引
                entry_static("{WLAN}", 12, "WLAN", &["223.5.5.5", "119.29.29.29"]),
            ],
        );
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let r = emergency_restore_with(&env).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: 2,
                failed: 0,
                pending_backup: false
            }
        );
        assert!(!path.exists(), "全部恢复核验后备份才删除");
        let eth = b.adapter("{ETH}");
        assert!(eth.static_servers.is_empty());
        assert_eq!(eth.servers, vec!["192.168.1.1".to_string()]);
        assert_eq!(
            b.adapter("{WLAN}").static_servers,
            vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()]
        );
        assert_eq!(
            b.adapter("{WLAN}").servers,
            vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()]
        );
        assert_eq!(
            b.adapter("{USB}").static_servers,
            vec!["9.9.9.9".to_string()],
            "无关网卡不动"
        );
        let calls = b.apply_calls();
        assert_eq!(calls.len(), 2);
        assert!(calls.iter().all(|(g, _)| g != "{USB}"));
        assert!(calls.iter().any(|(g, t)| g == "{WLAN}" && matches!(t, DnsTarget::Static(v) if v == &vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()])));
        let r2 = emergency_restore_with(&env).unwrap();
        assert_eq!(r2, DnsRestoreReport::default());
        assert_eq!(b.apply_calls().len(), 2, "重复恢复必须幂等且零新增写入");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_leaves_user_modified_and_unrelated_adapters_untouched() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("handmodified");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["8.8.8.8"], &[]), // 用户手改成 8.8.8.8
            fake_adapter("{USB}", 20, "USB网卡", &["9.9.9.9"], &[]),
        ]);
        point_local(&b, "{ETH}");
        let bak = v2_backup(
            instance_token(),
            std::process::id(),
            3,
            vec![
                entry_dhcp("{ETH}", 7, "以太网"),
                entry_static("{WLAN}", 12, "WLAN", &["223.5.5.5"]),
            ],
        );
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let r = emergency_restore_with(&env).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: 1,
                failed: 0,
                pending_backup: false
            }
        );
        assert!(!path.exists());
        assert_eq!(
            b.adapter("{WLAN}").static_servers,
            vec!["8.8.8.8".to_string()],
            "已手改设置不得被重置"
        );
        assert_eq!(
            b.adapter("{USB}").static_servers,
            vec!["9.9.9.9".to_string()]
        );
        let calls = b.apply_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "{ETH}");
        assert!(b.adapter("{ETH}").static_servers.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_partial_failure_keeps_only_unrestored_snapshot_and_retry_converges() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("partial");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5", "119.29.29.29"], &[]),
        ]);
        point_local(&b, "{ETH}");
        point_local(&b, "{WLAN}");
        let bak = v2_backup(
            instance_token(),
            std::process::id(),
            11,
            vec![
                entry_dhcp("{ETH}", 7, "以太网"),
                entry_static("{WLAN}", 12, "WLAN", &["223.5.5.5", "119.29.29.29"]),
            ],
        );
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        b.set_rules("{WLAN}", None, Some(FakeApply::ErrNoChange));
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let r = emergency_restore_with(&env).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: 1,
                failed: 1,
                pending_backup: true
            }
        );
        assert!(path.exists(), "部分失败必须保留可重试备份");
        let rem: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(rem.version, 2);
        assert_eq!(rem.owner_token, bak.owner_token);
        assert_eq!(rem.generation, bak.generation);
        assert_eq!(rem.saved_at_unix, bak.saved_at_unix);
        assert_eq!(
            rem.adapters,
            vec![bak.adapters[1].clone()],
            "只保留未恢复条目且原始快照逐字不变"
        );
        assert!(b.adapter("{ETH}").static_servers.is_empty());
        // “报告成功但实际没生效”也必须被重新枚举核验发现，绝不计入 restored
        b.set_rules("{WLAN}", None, Some(FakeApply::OkNoChange));
        let r2 = emergency_restore_with(&env).unwrap();
        assert_eq!(
            r2,
            DnsRestoreReport {
                restored: 0,
                failed: 1,
                pending_backup: true
            }
        );
        assert!(path.exists());
        let rem2: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(rem2.adapters, vec![bak.adapters[1].clone()]);
        // 放开后重试成功；此前已恢复的 ETH 不再被重复写
        let calls_before = b.apply_count();
        b.set_rules("{WLAN}", None, Some(FakeApply::Normal));
        let r3 = emergency_restore_with(&env).unwrap();
        assert_eq!(
            r3,
            DnsRestoreReport {
                restored: 1,
                failed: 0,
                pending_backup: false
            }
        );
        assert!(!path.exists());
        assert_eq!(
            b.adapter("{WLAN}").static_servers,
            vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()]
        );
        let calls = b.apply_calls();
        assert!(calls[calls.len() - 1].0 == "{WLAN}");
        assert!(calls[calls_before..].iter().all(|(g, _)| g == "{WLAN}"));
        let r4 = emergency_restore_with(&env).unwrap();
        assert_eq!(r4, DnsRestoreReport::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_interface_changed_or_missing_keeps_pending_and_never_touches_reused_index() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("ifchanged");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH-NEW}", 7, "新网卡", &["127.0.0.1"], &[]), // 占用了旧 index 7，但不是旧 GUID
            fake_adapter("{WLAN}", 19, "WLAN", &["127.0.0.1"], &[]),     // GUID 相同、索引变化
        ]);
        let bak = v2_backup(
            instance_token(),
            std::process::id(),
            5,
            vec![
                entry_dhcp("{ETH-GONE}", 7, "以太网"),
                entry_static("{WLAN}", 12, "WLAN", &["223.5.5.5"]),
            ],
        );
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let r = emergency_restore_with(&env).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: 1,
                failed: 1,
                pending_backup: true
            }
        );
        assert_eq!(
            b.adapter("{ETH-NEW}").static_servers,
            vec!["127.0.0.1".to_string()],
            "索引被复用也绝不按索引误写别的网卡"
        );
        let calls = b.apply_calls();
        assert!(calls.iter().all(|(g, _)| g == "{WLAN}"));
        let rem: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(rem.adapters.len(), 1);
        assert_eq!(rem.adapters[0].guid, "{ETH-GONE}");
        assert!(rem.adapters[0].was_dhcp);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_v1_backup_restores_only_exact_index_and_name_still_pointing_local() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("legacy");
        let b = FakeBackend::new(vec![
            fake_adapter("{A}", 7, "以太网", &["127.0.0.1"], &[]),
            fake_adapter("{B}", 8, "新网卡", &["127.0.0.1"], &[]),
            fake_adapter("{C}", 9, "USB", &["8.8.8.8"], &[]),
            fake_adapter("{D}", 10, "打印机网卡", &[], &["192.168.1.1"]),
        ]);
        let legacy = legacy_backup(vec![
            AdapterDnsBackup {
                if_index: 7,
                name: "以太网".into(),
                original_servers: vec![],
                was_dhcp: true,
                guid: String::new(),
            },
            AdapterDnsBackup {
                if_index: 8,
                name: "WLAN".into(),
                original_servers: vec!["223.5.5.5".into()],
                was_dhcp: false,
                guid: String::new(),
            },
            AdapterDnsBackup {
                if_index: 9,
                name: "USB".into(),
                original_servers: vec!["1.0.0.1".into()],
                was_dhcp: false,
                guid: String::new(),
            },
            AdapterDnsBackup {
                if_index: 10,
                name: "打印机网卡".into(),
                original_servers: vec![],
                was_dhcp: true,
                guid: String::new(),
            },
        ]);
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &legacy).unwrap();
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let r = emergency_restore_with(&env).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: 1,
                failed: 1,
                pending_backup: true
            }
        );
        assert!(b.adapter("{A}").static_servers.is_empty());
        assert_eq!(
            b.adapter("{B}").static_servers,
            vec!["127.0.0.1".to_string()],
            "身份冲突的索引绝不能被写入"
        );
        assert_eq!(
            b.adapter("{C}").static_servers,
            vec!["8.8.8.8".to_string()],
            "已手改的旧条目网卡不得被触碰"
        );
        assert!(b.adapter("{D}").static_servers.is_empty());
        let calls = b.apply_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "{A}");
        let rem: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(rem.version, 1);
        assert_eq!(rem.adapters.len(), 1);
        assert_eq!(rem.adapters[0].if_index, 8);
        assert_eq!(
            rem.adapters[0].original_servers,
            vec!["223.5.5.5".to_string()]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn other_live_instance_backup_is_never_restored_but_dead_orphan_is() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("owner");
        let b = FakeBackend::new(vec![fake_adapter(
            "{ETH}",
            7,
            "以太网",
            &["127.0.0.1"],
            &[],
        )]);
        let bak = v2_backup(
            "other-instance-token",
            4242,
            9,
            vec![entry_dhcp("{ETH}", 7, "以太网")],
        );
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let before = std::fs::read(&path).unwrap();
        b.set_alive(4242, true);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let e = emergency_restore_with(&env).unwrap_err();
        assert!(e.contains("另一运行中"), "{e}");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "他实例备份必须原样保留"
        );
        assert!(b.apply_calls().is_empty());
        recover_orphaned_with(&env);
        assert!(
            b.apply_calls().is_empty(),
            "另一实例运行时孤儿恢复不得触碰其备份"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        b.set_alive(4242, false);
        let r = emergency_restore_with(&env).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: 1,
                failed: 0,
                pending_backup: false
            }
        );
        assert!(!path.exists());
        assert!(b.adapter("{ETH}").static_servers.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn owned_restore_refuses_replaced_generation_and_keeps_file() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("gen");
        let b = FakeBackend::new(vec![fake_adapter(
            "{ETH}",
            7,
            "以太网",
            &["127.0.0.1"],
            &[],
        )]);
        let newer = v2_backup(
            instance_token(),
            std::process::id(),
            22,
            vec![entry_dhcp("{ETH}", 7, "以太网")],
        );
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &newer).unwrap();
        let before = std::fs::read(&path).unwrap();
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let e = restore_pass_inner(
            &env,
            RestoreAuthority::Owned {
                token: instance_token(),
                generation: 21,
            },
            &|| false,
            deadline_from_budget(Duration::from_secs(20)),
        )
        .unwrap_err();
        assert!(e.contains("不属于当前接管代次"), "{e}");
        assert!(b.apply_calls().is_empty());
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "旧代次不得覆盖/删除新代次备份"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn orphan_recovery_requires_elevation_and_skips_active_runtime() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("orphan_skip");
        let b = FakeBackend::new(vec![fake_adapter(
            "{ETH}",
            7,
            "以太网",
            &["127.0.0.1"],
            &[],
        )]);
        let bak = v2_backup(
            "dead-other-instance",
            4747,
            4,
            vec![entry_dhcp("{ETH}", 7, "以太网")],
        );
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        b.set_elevated(false);
        recover_orphaned_with(&env);
        assert!(b.apply_calls().is_empty(), "未提权不得尝试恢复网卡");
        assert!(path.exists());
        assert!(log.contains("skipped_not_elevated"));
        b.set_elevated(true);
        recover_orphaned_with(&env);
        assert_eq!(b.apply_calls().len(), 1);
        assert!(!path.exists());
        assert!(b.adapter("{ETH}").static_servers.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[derive(Clone)]
    enum Scripted {
        Silence,
        RecvErr,
        Valid,
        WrongSource,
        WrongId,
        BadRdata,
        BadRcode,
        WrongQname,
        ShortJunk,
        /// 字节完全合法但使用上一轮/旧批次的已发送ID（不属本次 sent_ids）。
        StaleBatch,
    }

    fn silences(n: usize) -> Vec<Scripted> {
        vec![Scripted::Silence; n]
    }

    struct ScriptedProbe {
        script: std::collections::VecDeque<Scripted>,
        requests: Vec<Vec<u8>>,
        last_request: Vec<u8>,
        send_fail_at: Option<usize>,
        send_calls: usize,
        stale_id: Option<u16>,
    }

    impl ScriptedProbe {
        fn new(script: Vec<Scripted>) -> Self {
            Self {
                script: script.into(),
                requests: Vec::new(),
                last_request: Vec::new(),
                send_fail_at: None,
                send_calls: 0,
                stale_id: None,
            }
        }
    }

    impl SelfTestProbe for ScriptedProbe {
        fn local_addr(&self) -> Result<SocketAddr, String> {
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 49152))
        }

        fn send(&mut self, request: &[u8], _target: SocketAddr) -> Result<(), String> {
            self.send_calls += 1;
            self.requests.push(request.to_vec());
            self.last_request = request.to_vec();
            if self.send_fail_at == Some(self.send_calls) {
                return Err("fake send".into());
            }
            Ok(())
        }

        fn recv(&mut self, timeout: Duration) -> Result<Option<ProbeReply>, String> {
            match self.script.pop_front().unwrap_or(Scripted::Silence) {
                Scripted::Silence => {
                    std::thread::sleep(timeout);
                    Ok(None)
                }
                Scripted::RecvErr => Err("fake recv".into()),
                other => {
                    let expected = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53530);
                    let q = parse_dns_question(&self.last_request).unwrap();
                    let mut resp = build_self_test_response(&self.last_request, &q);
                    match other {
                        Scripted::Valid => Ok(Some(ProbeReply { from: expected, bytes: resp })),
                        Scripted::WrongSource => Ok(Some(ProbeReply {
                            from: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), expected.port()),
                            bytes: resp,
                        })),
                        Scripted::WrongId => {
                            resp[0] ^= 0xFF;
                            Ok(Some(ProbeReply { from: expected, bytes: resp }))
                        }
                        Scripted::BadRdata => {
                            let n = resp.len();
                            resp[n - 4..].copy_from_slice(&[1, 2, 3, 4]);
                            Ok(Some(ProbeReply { from: expected, bytes: resp }))
                        }
                        Scripted::BadRcode => {
                            resp[3] |= 0x02;
                            Ok(Some(ProbeReply { from: expected, bytes: resp }))
                        }
                        Scripted::WrongQname => {
                            resp[13] = b'x';
                            Ok(Some(ProbeReply { from: expected, bytes: resp }))
                        }
                        Scripted::ShortJunk => Ok(Some(ProbeReply {
                            from: expected,
                            bytes: vec![0xAB],
                        })),
                        Scripted::StaleBatch => {
                            let old_id = self.stale_id.expect("旧批次ID");
                            let old_req = build_self_test_query(old_id);
                            let oq = parse_dns_question(&old_req).unwrap();
                            let old_resp = build_self_test_response(&old_req, &oq);
                            Ok(Some(ProbeReply { from: expected, bytes: old_resp }))
                        }
                        _ => unreachable!(),
                    }
                }
            }
        }
    }

    #[test]
    fn self_test_categories_and_first_packet_loss_retry() {
        let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53530);
        let no_cancel = || false;
        let mut p = ScriptedProbe::new([silences(40), vec![Scripted::Valid]].concat());
        let ok = run_self_test_with_probe(&mut p, server, None, &no_cancel, SELF_TEST_TOTAL_BUDGET)
            .expect("丢首轮回包后第二次探针应成功");
        assert_eq!(ok.attempts, 2);
        assert_eq!(p.requests.len(), 2);
        assert_eq!(ok.bad_packets, 0);
        assert_eq!(ok.unrelated_packets, 0);
        assert_ne!(
            &p.requests[0][0..2],
            &p.requests[1][0..2],
            "每次重试必须换事务 ID，迟到旧回包不能误认"
        );
        let mut p = ScriptedProbe::new(Vec::<Scripted>::new());
        let started = Instant::now();
        let err = run_self_test_with_probe(&mut p, server, None, &no_cancel, SELF_TEST_TOTAL_BUDGET)
            .unwrap_err();
        assert_eq!(err.kind, SelfTestKind::ListenerNotObserved);
        assert_eq!(err.attempts, 4);
        assert_eq!(p.requests.len(), 4, "超时重试必须有界");
        assert!(err.elapsed_ms <= 1700, "自检总预算不得超过1600ms：{}", err.elapsed_ms);
        assert!(started.elapsed() < Duration::from_millis(2000));
        let mut p = ScriptedProbe::new(vec![]);
        p.send_fail_at = Some(1);
        let err = run_self_test_with_probe(&mut p, server, None, &no_cancel, SELF_TEST_TOTAL_BUDGET)
            .unwrap_err();
        assert_eq!(err.kind, SelfTestKind::Send);
        assert_eq!(err.kind_label(), "probe_send_failed");
        assert_eq!(p.requests.len(), 1);
        let mut p = ScriptedProbe::new(vec![Scripted::RecvErr]);
        let err = run_self_test_with_probe(&mut p, server, None, &no_cancel, SELF_TEST_TOTAL_BUDGET)
            .unwrap_err();
        assert_eq!(err.kind, SelfTestKind::Recv);
        assert_eq!(p.requests.len(), 1);
        // 错源/旧ID属于无关包；格式/问题/RC/预期A错误属于不合格包。二者都只计数、继续等到窗口结束并重试，
        // 全程没有合法应答时必须最终失败为 Invalid。
        for (script, label, is_unrelated) in [
            (Scripted::WrongSource, "错源", true),
            (Scripted::WrongId, "错事务ID", true),
            (Scripted::BadRdata, "错误应答地址", false),
            (Scripted::BadRcode, "SERVFAIL", false),
            (Scripted::WrongQname, "错误问题域", false),
        ] {
            let mut p = ScriptedProbe::new(vec![script]);
            let err =
                run_self_test_with_probe(&mut p, server, None, &no_cancel, SELF_TEST_TOTAL_BUDGET)
                    .unwrap_err();
            assert_eq!(err.kind, SelfTestKind::Invalid, "{label} 必须最终判为 Invalid");
            assert_eq!(err.attempts, 4, "{label}: 错包不得终止重试或成功");
            assert_eq!(p.requests.len(), 4);
            if is_unrelated {
                assert_eq!(err.unrelated_packets, 1, "{label}");
                assert_eq!(err.bad_packets, 0, "{label}");
            } else {
                assert_eq!(err.bad_packets, 1, "{label}");
                assert_eq!(err.unrelated_packets, 0, "{label}");
            }
            assert!(
                !err.detail.contains("ads.") && !err.detail.contains("good.example"),
                "错误消息不得包含用户查询"
            );
        }
        // 取消闭包在发包前即生效。
        let mut p = ScriptedProbe::new(vec![Scripted::Valid]);
        let err = run_self_test_with_probe(&mut p, server, None, &|| true, SELF_TEST_TOTAL_BUDGET)
            .unwrap_err();
        assert_eq!(err.kind, SelfTestKind::Cancelled);
        assert!(err.detail.contains("已取消"), "{}", err.detail);
        assert!(p.requests.is_empty(), "已取消则一轮都不应发包");
        assert_eq!(err.kind_label(), "cancelled");
    }

    #[test]
    fn self_test_rejects_previous_batch_id_even_when_bytes_are_valid() {
        let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53530);
        let no_cancel = || false;
        // 上一轮自检确实发送过该ID并获得过合法回包。
        let mut first = ScriptedProbe::new(vec![Scripted::Valid]);
        run_self_test_with_probe(&mut first, server, None, &no_cancel, SELF_TEST_TOTAL_BUDGET)
            .expect("第一轮应成功");
        let old_id = u16::from_be_bytes([first.requests[0][0], first.requests[0][1]]);
        // 新一轮换了发送端套接字/自检批次：即使回包字节（旧ID + 固定自检域 + A 127.0.0.1）完全合法，
        // 也不属于本轮已发送ID，只能计为无关旧批次并最终失败，绝不能成功。
        let mut second = ScriptedProbe::new(vec![Scripted::StaleBatch]);
        second.stale_id = Some(old_id);
        let err = run_self_test_with_probe(
            &mut second,
            server,
            None,
            &no_cancel,
            Duration::from_millis(350),
        )
        .unwrap_err();
        let new_id = u16::from_be_bytes([second.requests[0][0], second.requests[0][1]]);
        assert_ne!(new_id, old_id);
        assert_eq!(err.kind, SelfTestKind::BudgetExpired, "旧包已计无关且350ms预算在重试等待耗尽，不是成功也不是用户取消：{err:?}");
        assert_eq!(err.kind_label(), "budget_exhausted");
        assert!(!err.detail.contains("已取消"), "{err:?}");
        assert_eq!(err.attempts, 1);
        assert_eq!(err.unrelated_packets, 1, "旧批次ID必须计为无关包而不是本次合法应答");
        assert_eq!(err.bad_packets, 0);
    }

    #[test]
    fn real_loopback_self_test_passes_on_live_listener_and_fails_bounded_on_silent_socket() {
        let rules = Arc::new(DnsRuleSet::default());
        let up = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 9);
        let (port, mut srv) =
            spawn_udp_dns_server(0, up, up, DnsBlockMode::ZeroIp, rules, false, DnsUpstreamProtocol::Udp, String::new()).unwrap();
        let ok = self_test_listener_instance(
            &srv.listener,
            port,
            &|| false,
            Instant::now() + SELF_TEST_TOTAL_BUDGET,
        )
        .expect("真实回环自检应通过本监听实例观测");
        assert!(ok.attempts >= 1 && ok.attempts <= 4);
        assert_eq!(ok.bad_packets, 0);
        assert_eq!(ok.unrelated_packets, 0);
        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let silent_port = silent.local_addr().unwrap().port();
        let started = Instant::now();
        let err = self_test_local_dns(silent_port).unwrap_err();
        assert_eq!(err.kind, SelfTestKind::ListenerNotObserved);
        assert_eq!(err.kind_label(), "listener_not_observed");
        assert_eq!(err.attempts, 4);
        assert!(err.elapsed_ms <= 1700);
        assert!(started.elapsed() < Duration::from_millis(2000));
        srv.stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = srv.listener_thread.take() {
            let _ = h.join();
        }
        assert_eq!(srv.listener.shared.state(), LISTENER_EXITED);
        drop(silent);
    }

    #[test]
    fn rule_compile_reports_degraded_unreadable_sources_explicitly() {
        let dir = fresh_dir("degraded");
        let mut cfg = base_cfg(false, 0);
        let builtin = hosts::default_rule_sources()
            .into_iter()
            .find(|s| s.id == "builtin_starter")
            .unwrap();
        let mut remote_ok = builtin.clone();
        remote_ok.id = "remote_ok".into();
        remote_ok.builtin = false;
        remote_ok.location = "https://example.invalid/list.txt".into();
        remote_ok.enabled = true;
        let mut remote_missing = remote_ok.clone();
        remote_missing.id = "remote_missing".into();
        let mut local_missing = remote_ok.clone();
        local_missing.id = "local_missing".into();
        local_missing.location = "/no/such/memtide-local-rules.txt".into();
        cfg.sources = vec![builtin, remote_ok.clone(), remote_missing, local_missing];
        let fd = dir.join("ad_filters");
        std::fs::create_dir_all(&fd).unwrap();
        std::fs::write(
            hosts::cache_path_for_source(&fd, "remote_ok"),
            "||cached-ad.example^\n",
        )
        .unwrap();
        let rs = DnsRuleSet::compile(&cfg, &fd, None);
        assert!(
            rs.check_domain("x.cached-ad.example").is_some(),
            "可读缓存照常生效"
        );
        assert!(
            rs.check_domain("ads.example.test").is_some(),
            "用户规则照常生效"
        );
        assert_eq!(
            rs.degraded_sources,
            vec!["remote_missing".to_string(), "local_missing".to_string()]
        );
        // 启动消息中必须出现明确降级提示（不静默假装已加载全部规则）
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let b = FakeBackend::new(vec![fake_adapter(
            "{ETH}",
            7,
            "以太网",
            &["192.168.1.1"],
            &[],
        )]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let mut lcfg = cfg.clone();
        lcfg.dns_listen_port = free_udp_port();
        let msg = start_or_reload_with(&mut lcfg, &env, &|| false).unwrap();
        assert!(msg.contains("2 个已启用规则源缓存不可读"), "{msg}");
        stop_checked_with(&env).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn listen_only_start_self_tests_serves_and_stop_checked_is_idempotent() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("listen_only");
        let b = FakeBackend::new(vec![fake_adapter(
            "{ETH}",
            7,
            "以太网",
            &["192.168.1.1"],
            &[],
        )]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let port = free_udp_port();
        let mut cfg = base_cfg(false, port);
        let msg = start_or_reload_with(&mut cfg, &env, &|| false).expect("仅监听应启动成功");
        assert!(msg.contains("仅监听"), "{msg}");
        let st = runtime_status();
        assert!(
            st.running && !st.takeover_active && st.listen_port == port,
            "{st:?}"
        );
        assert_eq!(st.loaded_raw_rules, 1);
        assert!(cfg.last_apply_error.is_none());
        assert!(cfg.last_applied_unix > 0);
        assert_eq!(cfg.last_applied_domains, 1);
        assert!(b.apply_calls().is_empty(), "仅监听绝不写网卡");
        assert!(!dir.join("dns_backup.json").exists());
        assert!(log.contains("dns stage=self_test port="));
        // 本机真回环自检域应答（不触发统计落盘）
        let probe_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let _ = probe_sock.set_read_timeout(Some(Duration::from_millis(800)));
        let q = make_query_pkt(0x7777, SELF_TEST_DOMAIN, 1);
        probe_sock
            .send_to(&q, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
            .unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = probe_sock.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[0..2], &[0x77, 0x77]);
        assert_eq!(&buf[n - 4..n], &[127, 0, 0, 1]);
        // 热重载同端口：不重启监听，只更新规则
        cfg.user_rules.push("||tracker.example.test^".into());
        let msg2 = start_or_reload_with(&mut cfg, &env, &|| false).unwrap();
        assert!(msg2.contains("热重载"), "{msg2}");
        assert_eq!(runtime_status().loaded_raw_rules, 2);
        assert_eq!(runtime_status().listen_port, port);
        assert!(b.apply_calls().is_empty());
        // 取消（已取消的闭包）不得改变现状
        let mut cfg_c = base_cfg(false, port);
        cfg_c.user_rules.push("||cancel.example.test^".into());
        let e = start_or_reload_with(&mut cfg_c, &env, &|| true).unwrap_err();
        assert!(e.contains("已取消"), "{e}");
        assert_eq!(runtime_status().loaded_raw_rules, 2, "取消后旧规则数不变");
        assert!(cfg_c.last_apply_error.is_some());
        // stop_checked 幂等；无备份紧急恢复也幂等零写入
        stop_checked_with(&env).expect("停止应成功");
        assert!(!runtime_status().running);
        stop_checked_with(&env).expect("再次停止应幂等成功");
        assert!(b.apply_calls().is_empty());
        let r = emergency_restore_with(&env).unwrap();
        assert_eq!(r, DnsRestoreReport::default());
        assert!(b.apply_calls().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn listen_only_cold_switch_failure_keeps_old_service_then_retry_succeeds() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("listen_switch");
        let b = FakeBackend::new(vec![fake_adapter(
            "{ETH}",
            7,
            "以太网",
            &["192.168.1.1"],
            &[],
        )]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let port_a = free_udp_port();
        let port_b = free_port_other_than(port_a);
        let mut cfg_a = base_cfg(false, port_a);
        start_or_reload_with(&mut cfg_a, &env, &|| false).unwrap();
        let fail_override = |_p: u16| {
            Err(SelfTestError {
                kind: SelfTestKind::NotReady,
                detail: "fake not ready".into(),
                attempts: 4,
                elapsed_ms: 1,
                bad_packets: 0,
                unrelated_packets: 0,
                round_summary: String::new(),
                loopback_sport53_blocked: false,
            })
        };
        let mut env_fail = test_env(&b, &log, &dir);
        env_fail.selftest_override = Some(&fail_override);
        let mut cfg_b = base_cfg(false, port_b);
        let err = start_or_reload_with(&mut cfg_b, &env_fail, &|| false).unwrap_err();
        assert!(err.contains("自检未通过"), "{err}");
        assert!(
            cfg_b
                .last_apply_error
                .as_deref()
                .unwrap()
                .contains("自检未通过")
        );
        let st = runtime_status();
        assert!(st.running && st.listen_port == port_a && !st.takeover_active);
        self_test_local_dns(port_a).expect("旧监听应仍在原端口服务");
        assert!(
            self_test_local_dns(port_b).is_err(),
            "失败的端口不应留下监听"
        );
        // 正常重试新端口成功，旧监听退出
        let mut cfg_b3 = base_cfg(false, port_b);
        let msg = start_or_reload_with(&mut cfg_b3, &env, &|| false).unwrap();
        assert!(msg.contains("仅监听"), "{msg}");
        assert_eq!(runtime_status().listen_port, port_b);
        assert!(self_test_local_dns(port_b).is_ok());
        assert!(self_test_local_dns(port_a).is_err());
        stop_checked_with(&env).unwrap();
        assert!(!runtime_status().running);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn takeover_happy_path_backs_up_self_tests_takes_over_and_stop_restores() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("takeover_ok");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5", "119.29.29.29"], &[]),
            fake_adapter("{VM}", 30, "Mihomo", &[], &["172.16.0.2"]),
            fake_adapter("{DOWN}", 31, "未连接网卡", &[], &["172.16.0.3"]),
        ]);
        b.mutate("{VM}", |a| {
            a.snap.description = "Wintun Userspace Tunnel".into()
        });
        b.mutate("{DOWN}", |a| a.snap.is_up = false);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let mut cfg = base_cfg(true, 0);
        let msg = start_or_reload_with(&mut cfg, &env, &|| false).expect("接管应成功");
        assert!(msg.contains("已接管 2 张"), "{msg}");
        let st = runtime_status();
        assert!(
            st.running && st.takeover_active && st.listen_port > 0,
            "{st:?}"
        );
        assert_ne!(st.listen_port, 53, "测试绝不能绑定真实 53");
        let path = dir.join("dns_backup.json");
        let bak: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(bak.version, DNS_BACKUP_VERSION);
        assert_eq!(bak.owner_token, instance_token());
        assert_eq!(bak.owner_pid, std::process::id());
        assert!(bak.generation >= 1);
        assert_eq!(bak.adapters.len(), 2);
        let a_eth = bak.adapters.iter().find(|a| a.guid == "{ETH}").unwrap();
        assert!(a_eth.was_dhcp && a_eth.original_servers.is_empty());
        let a_wlan = bak.adapters.iter().find(|a| a.guid == "{WLAN}").unwrap();
        assert!(
            !a_wlan.was_dhcp
                && a_wlan.original_servers
                    == vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()]
        );
        assert_eq!(
            b.adapter("{ETH}").static_servers,
            vec!["127.0.0.1".to_string()]
        );
        assert_eq!(b.adapter("{WLAN}").servers, vec!["127.0.0.1".to_string()]);
        assert!(
            b.adapter("{VM}").static_servers.is_empty(),
            "虚拟网卡不得触碰"
        );
        assert!(
            b.adapter("{DOWN}").static_servers.is_empty(),
            "未连接网卡不得触碰"
        );
        let calls = b.apply_calls();
        assert_eq!(calls.len(), 2, "只对两张可接管网卡各写一次");
        assert!(
            calls
                .iter()
                .all(|(g, t)| (g == "{ETH}" || g == "{WLAN}") && matches!(t, DnsTarget::Takeover))
        );
        assert!(log.contains("dns stage=self_test port="));
        assert!(
            log.lines
                .lock()
                .unwrap()
                .iter()
                .all(|l| !l.contains("ads.example.test")),
            "阶段日志不得记录用户查询/规则"
        );
        assert!(cfg.last_apply_error.is_none());
        stop_checked_with(&env).expect("停止并恢复应成功");
        assert!(!runtime_status().running);
        assert_eq!(b.adapter("{ETH}").static_servers, Vec::<String>::new());
        assert_eq!(b.adapter("{ETH}").servers, vec!["192.168.1.1".to_string()]);
        assert_eq!(
            b.adapter("{WLAN}").static_servers,
            vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()]
        );
        assert!(!path.exists());
        assert!(log.contains("dns stage=stop result=ok"));
        let n_calls = b.apply_count();
        stop_checked_with(&env).expect("再次停止应幂等");
        assert_eq!(b.apply_count(), n_calls);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn takeover_self_test_failure_cleans_listener_and_backup_without_touching_adapters() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("takeover_selftest_fail");
        let b = FakeBackend::new(vec![fake_adapter(
            "{ETH}",
            7,
            "以太网",
            &[],
            &["192.168.1.1"],
        )]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let old_port = free_udp_port();
        let mut old_cfg = base_cfg(false, old_port);
        start_or_reload_with(&mut old_cfg, &env, &|| false).unwrap();
        let fail_override = |_p: u16| {
            Err(SelfTestError {
                kind: SelfTestKind::Invalid,
                detail: "本地 DNS 自检收到无效响应：fake".into(),
                attempts: 1,
                elapsed_ms: 1,
                bad_packets: 0,
                unrelated_packets: 0,
                round_summary: String::new(),
                loopback_sport53_blocked: false,
            })
        };
        let mut env_fail = test_env(&b, &log, &dir);
        env_fail.selftest_override = Some(&fail_override);
        let mut cfg = base_cfg(true, 0);
        let err = start_or_reload_with(&mut cfg, &env_fail, &|| false).unwrap_err();
        assert!(
            err.contains("无效响应") && err.contains("未接管任何网卡"),
            "{err}"
        );
        assert!(b.apply_calls().is_empty(), "自检失败绝不写任何网卡");
        assert!(
            !dir.join("dns_backup.json").exists(),
            "未接管时本轮备份应清理"
        );
        let st = runtime_status();
        assert!(
            st.running && !st.takeover_active && st.listen_port == old_port,
            "旧仅监听服务应保持不变: {st:?}"
        );
        self_test_local_dns(old_port).expect("旧服务仍在服务");
        stop_checked_with(&env).unwrap();
        assert!(!runtime_status().running);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn takeover_partial_failure_rolls_back_or_keeps_listener_when_rollback_incomplete() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        // A) 第二张卡接管失败，第一张卡可回滚 → 全量回滚、清备份、不留监听
        let dir = fresh_dir("takeover_partial_a");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5"], &[]),
        ]);
        b.set_rules("{WLAN}", Some(FakeApply::ErrNoChange), None);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let mut cfg = base_cfg(true, 0);
        let err = start_or_reload_with(&mut cfg, &env, &|| false).unwrap_err();
        assert!(err.contains("已逐项核验回滚"), "{err}");
        assert!(b.adapter("{ETH}").static_servers.is_empty());
        assert_eq!(b.adapter("{ETH}").servers, vec!["192.168.1.1".to_string()]);
        assert_eq!(
            b.adapter("{WLAN}").static_servers,
            vec!["223.5.5.5".to_string()],
            "从未成功写入的网卡保持原样"
        );
        assert!(!dir.join("dns_backup.json").exists());
        assert!(!runtime_status().running, "完全回滚后不应留监听");
        let _ = std::fs::remove_dir_all(&dir);
        // B) 第一张卡接管成功但回滚失败，第二张卡接管失败 → 保留监听 + 待重试备份
        reset_runtime_for_test();
        let b2 = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5"], &[]),
        ]);
        b2.set_rules("{WLAN}", Some(FakeApply::ErrNoChange), None);
        b2.set_rules("{ETH}", None, Some(FakeApply::ErrNoChange));
        let log2 = CaptureLog::default();
        let dir2 = fresh_dir("takeover_partial_b");
        let env2 = test_env(&b2, &log2, &dir2);
        let mut cfg2 = base_cfg(true, 0);
        let err2 = start_or_reload_with(&mut cfg2, &env2, &|| false).unwrap_err();
        assert!(
            err2.contains("已保留本地 DNS 监听") && err2.contains("可重试恢复"),
            "{err2}"
        );
        let st = runtime_status();
        assert!(
            st.running && st.takeover_active,
            "回滚未完成时新监听必须保留防断网: {st:?}"
        );
        assert_eq!(
            b2.adapter("{ETH}").static_servers,
            vec!["127.0.0.1".to_string()]
        );
        let path2 = dir2.join("dns_backup.json");
        let rem: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path2).unwrap()).unwrap();
        assert_eq!(rem.adapters.len(), 1);
        assert_eq!(rem.adapters[0].guid, "{ETH}");
        assert!(rem.adapters[0].was_dhcp);
        assert_eq!(rem.owner_token, instance_token());
        self_test_local_dns(st.listen_port).expect("保留的监听必须真实可用");
        b2.set_rules("{ETH}", None, Some(FakeApply::Normal));
        stop_checked_with(&env2).expect("重试恢复应成功");
        assert!(!runtime_status().running);
        assert!(b2.adapter("{ETH}").static_servers.is_empty());
        assert_eq!(b2.adapter("{ETH}").servers, vec!["192.168.1.1".to_string()]);
        assert!(!path2.exists());
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn takeover_never_overwrites_pending_corrupt_or_other_live_backup_and_resolves_dead_orphan() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("takeover_preexisting");
        let b = FakeBackend::new(vec![fake_adapter(
            "{ETH}",
            7,
            "以太网",
            &[],
            &["192.168.1.1"],
        )]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let path = dir.join("dns_backup.json");
        std::fs::write(&path, b"corrupt-backup").unwrap();
        let mut cfg = base_cfg(true, 0);
        let e = start_or_reload_with(&mut cfg, &env, &|| false).unwrap_err();
        assert!(e.contains("损坏") && e.contains("拒绝接管"), "{e}");
        assert_eq!(std::fs::read(&path).unwrap(), b"corrupt-backup");
        assert!(b.apply_calls().is_empty());
        assert!(!runtime_status().running);
        let stranded = v2_backup(
            instance_token(),
            std::process::id(),
            2,
            vec![entry_dhcp("{GONE}", 9, "消失网卡")],
        );
        save_backup_to_path(&path, &stranded).unwrap();
        let before_stranded = std::fs::read(&path).unwrap();
        let mut cfg2 = base_cfg(true, 0);
        let e2 = start_or_reload_with(&mut cfg2, &env, &|| false).unwrap_err();
        assert!(e2.contains("未完成") || e2.contains("未解决"), "{e2}");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before_stranded,
            "未恢复快照不得被新备份覆盖"
        );
        assert!(b.apply_calls().is_empty());
        let other = v2_backup(
            "live-other-instance",
            4343,
            5,
            vec![entry_static("{ETH}", 7, "以太网", &["223.5.5.5"])],
        );
        save_backup_to_path(&path, &other).unwrap();
        b.set_alive(4343, true);
        let before_other = std::fs::read(&path).unwrap();
        let mut cfg3 = base_cfg(true, 0);
        let e3 = start_or_reload_with(&mut cfg3, &env, &|| false).unwrap_err();
        assert!(e3.contains("未解决") || e3.contains("另一运行中"), "{e3}");
        assert_eq!(std::fs::read(&path).unwrap(), before_other);
        assert!(b.apply_calls().is_empty());
        recover_orphaned_with(&env);
        assert!(b.apply_calls().is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), before_other);
        // 属主已死且网卡仍指向本机：先恢复旧快照，再以新代次重新接管
        point_local(&b, "{ETH}");
        b.set_alive(4343, false);
        let mut cfg4 = base_cfg(true, 0);
        let msg = start_or_reload_with(&mut cfg4, &env, &|| false).expect("孤儿恢复后应能新接管");
        assert!(msg.contains("已接管 1 张"), "{msg}");
        let bak: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(bak.owner_token, instance_token());
        assert_ne!(bak.generation, 5);
        assert_eq!(bak.adapters.len(), 1);
        assert!(
            !bak.adapters[0].was_dhcp,
            "孤儿恢复后 ETH 为静态 223.5.5.5，新备份必须记录这一原始配置"
        );
        assert_eq!(
            bak.adapters[0].original_servers,
            vec!["223.5.5.5".to_string()]
        );
        let calls = b.apply_calls();
        assert_eq!(calls.len(), 2, "先恢复孤儿(Static) 再新接管(Takeover)");
        assert!(matches!(&calls[0].1, DnsTarget::Static(v) if v == &vec!["223.5.5.5".to_string()]));
        assert!(matches!(calls[1].1, DnsTarget::Takeover));
        assert_eq!(
            b.adapter("{ETH}").static_servers,
            vec!["127.0.0.1".to_string()]
        );
        stop_checked_with(&env).expect("新接管应可安全停止");
        assert_eq!(
            b.adapter("{ETH}").static_servers,
            vec!["223.5.5.5".to_string()],
            "新备份记录的是恢复后的静态配置"
        );
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stop_checked_reports_restore_failure_and_keeps_listener_until_retry_succeeds() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("stop_partial");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5"], &[]),
        ]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let mut cfg = base_cfg(true, 0);
        start_or_reload_with(&mut cfg, &env, &|| false).unwrap();
        let port = runtime_status().listen_port;
        b.set_rules("{ETH}", None, Some(FakeApply::ErrNoChange));
        let e = stop_checked_with(&env).unwrap_err();
        assert!(
            e.contains("停止未完成") && e.contains("已保留本地 DNS 监听"),
            "{e}"
        );
        let st = runtime_status();
        assert!(
            st.running && st.takeover_active && st.listen_port == port,
            "仍有网卡指向本地时必须保留监听: {st:?}"
        );
        self_test_local_dns(port).expect("保留的监听必须仍可服务");
        assert_eq!(
            b.adapter("{ETH}").static_servers,
            vec!["127.0.0.1".to_string()]
        );
        assert_eq!(
            b.adapter("{WLAN}").static_servers,
            vec!["223.5.5.5".to_string()],
            "WLAN 应已恢复为原始静态 223.5.5.5"
        );
        let path = dir.join("dns_backup.json");
        let rem: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(rem.adapters.len(), 1);
        assert_eq!(rem.adapters[0].guid, "{ETH}");
        assert!(stop_checked_with(&env).is_err());
        assert!(path.exists());
        b.set_rules("{ETH}", None, Some(FakeApply::Normal));
        stop_checked_with(&env).expect("修复后停止应成功");
        assert!(!runtime_status().running);
        assert!(b.adapter("{ETH}").static_servers.is_empty());
        assert_eq!(b.adapter("{ETH}").servers, vec!["192.168.1.1".to_string()]);
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn emergency_restore_single_pass_stops_listener_only_when_no_adapter_depends_on_it() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("emergency_runtime");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5"], &[]),
        ]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let mut cfg = base_cfg(true, 0);
        start_or_reload_with(&mut cfg, &env, &|| false).unwrap();
        let port = runtime_status().listen_port;
        b.set_rules("{WLAN}", None, Some(FakeApply::ErrNoChange));
        let calls_before = b.apply_count();
        let r = emergency_restore_with(&env).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: 1,
                failed: 1,
                pending_backup: true
            }
        );
        assert_eq!(
            b.apply_count(),
            calls_before + 2,
            "紧急恢复只做一轮逐项尝试，不先 stop 再恢复"
        );
        let st = runtime_status();
        assert!(
            st.running && st.takeover_active && st.listen_port == port,
            "部分失败时监听必须保留: {st:?}"
        );
        self_test_local_dns(port).expect("保留监听可用");
        assert!(b.adapter("{ETH}").static_servers.is_empty());
        assert_eq!(
            b.adapter("{WLAN}").static_servers,
            vec!["127.0.0.1".to_string()],
            "恢复失败的 WLAN 仍指向本机以便后续重试"
        );
        let path = dir.join("dns_backup.json");
        let rem: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(rem.adapters.len(), 1);
        assert_eq!(rem.adapters[0].guid, "{WLAN}");
        b.set_rules("{WLAN}", None, Some(FakeApply::Normal));
        let r2 = emergency_restore_with(&env).unwrap();
        assert_eq!(
            r2,
            DnsRestoreReport {
                restored: 1,
                failed: 0,
                pending_backup: false
            }
        );
        assert!(!runtime_status().running);
        assert_eq!(
            b.adapter("{WLAN}").static_servers,
            vec!["223.5.5.5".to_string()],
            "WLAN 应回到原始静态值而非 DHCP"
        );
        assert!(!path.exists());
        let r3 = emergency_restore_with(&env).unwrap();
        assert_eq!(r3, DnsRestoreReport::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn old_runtime_stop_refuses_replaced_backup_and_keeps_listener() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("old_gen");
        let b = FakeBackend::new(vec![fake_adapter(
            "{ETH}",
            7,
            "以太网",
            &[],
            &["192.168.1.1"],
        )]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let mut cfg = base_cfg(true, 0);
        start_or_reload_with(&mut cfg, &env, &|| false).unwrap();
        let path = dir.join("dns_backup.json");
        let ours: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let mut newer = ours.clone();
        newer.owner_token = "new-instance-token".to_string();
        newer.owner_pid = 5555;
        newer.generation = ours.generation + 50;
        newer.saved_at_unix = ours.saved_at_unix + 1;
        save_backup_to_path(&path, &newer).unwrap();
        b.set_alive(5555, true);
        let before = std::fs::read(&path).unwrap();
        let calls_before = b.apply_count();
        let e = stop_checked_with(&env).unwrap_err();
        assert!(
            e.contains("不属于当前接管代次") && e.contains("已保留本地 DNS 监听"),
            "{e}"
        );
        assert_eq!(
            b.apply_count(),
            calls_before,
            "旧实例不得写入/恢复新代次快照"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "旧实例不得改写新代次备份"
        );
        let st = runtime_status();
        assert!(
            st.running && st.takeover_active,
            "旧实例不得让仍指向本机的网卡失去监听"
        );
        reset_runtime_for_test();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cold_switch_takeover_to_listen_only_restores_old_first_and_keeps_old_on_restore_failure() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("switch_takeover_to_listen");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5"], &[]),
        ]);
        let log = CaptureLog::default();
        let port = free_udp_port();
        let listen_port = free_port_other_than(port);
        let mut env = test_env(&b, &log, &dir);
        env.takeover_port = port;
        let mut cfg = base_cfg(true, 0);
        start_or_reload_with(&mut cfg, &env, &|| false).unwrap();
        assert!(runtime_status().takeover_active);
        b.set_rules("{ETH}", None, Some(FakeApply::ErrNoChange));
        let mut cfg_listen = base_cfg(false, listen_port);
        let err = start_or_reload_with(&mut cfg_listen, &env, &|| false).unwrap_err();
        assert!(
            err.contains("切换失败") || err.contains("切换前恢复旧网卡 DNS 失败"),
            "{err}"
        );
        let st = runtime_status();
        assert!(
            st.running && st.takeover_active && st.listen_port == port,
            "切换失败必须保留旧接管服务: {st:?}"
        );
        assert_eq!(
            b.adapter("{ETH}").static_servers,
            vec!["127.0.0.1".to_string()]
        );
        assert_eq!(
            b.adapter("{WLAN}").static_servers,
            vec!["223.5.5.5".to_string()],
            "可恢复的 WLAN 已恢复原始静态值"
        );
        assert!(
            self_test_local_dns(listen_port).is_err(),
            "失败的切换不应留下新监听"
        );
        self_test_local_dns(port).expect("旧监听仍可用");
        let path = dir.join("dns_backup.json");
        let rem: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(rem.adapters.len(), 1);
        assert_eq!(rem.adapters[0].guid, "{ETH}");
        b.set_rules("{ETH}", None, Some(FakeApply::Normal));
        let msg =
            start_or_reload_with(&mut cfg_listen, &env, &|| false).expect("恢复后切换仅监听应成功");
        assert!(msg.contains("仅监听"), "{msg}");
        let st2 = runtime_status();
        assert!(
            st2.running && !st2.takeover_active && st2.listen_port == listen_port,
            "{st2:?}"
        );
        assert!(b.adapter("{ETH}").static_servers.is_empty());
        assert_eq!(b.adapter("{ETH}").servers, vec!["192.168.1.1".to_string()]);
        assert!(!path.exists());
        self_test_local_dns(listen_port).expect("新仅监听服务可用");
        assert!(self_test_local_dns(port).is_err(), "旧监听应已停止");
        stop_checked_with(&env).unwrap();
        assert!(!runtime_status().running);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancellation_before_and_during_takeover_rolls_back_and_never_reports_success() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        // A) 写备份后、改动网卡前取消 → 清理备份与监听、网卡不动
        let dir = fresh_dir("cancel_before_takeover");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5"], &[]),
        ]);
        let log = CaptureLog::default();
        let cancelled = AtomicBool::new(false);
        let hook = |line: &str| {
            if line.starts_with("dns stage=backup_saved") {
                cancelled.store(true, Ordering::SeqCst);
            }
        };
        let mut env = test_env(&b, &log, &dir);
        env.stage_hook = Some(&hook);
        let mut cfg = base_cfg(true, 0);
        let err =
            start_or_reload_with(&mut cfg, &env, &|| cancelled.load(Ordering::SeqCst)).unwrap_err();
        assert!(err.contains("已取消"), "{err}");
        assert!(b.apply_calls().is_empty(), "写备份后取消：不得改写任何网卡");
        assert!(
            !dir.join("dns_backup.json").exists(),
            "未产生副作用的取消应清理本轮自写备份"
        );
        assert!(!runtime_status().running, "取消后不得遗留监听");
        let _ = std::fs::remove_dir_all(&dir);
        // B) 第一张卡接管成功后取消 → 已改动网卡必须核验回滚、清备份、无残留监听
        reset_runtime_for_test();
        let dir2 = fresh_dir("cancel_mid_takeover");
        let b2 = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5"], &[]),
        ]);
        let log2 = CaptureLog::default();
        let cancelled2 = AtomicBool::new(false);
        let hook2 = |line: &str| {
            if line.starts_with("dns stage=takeover_progress applied=1") {
                cancelled2.store(true, Ordering::SeqCst);
            }
        };
        let mut env2 = test_env(&b2, &log2, &dir2);
        env2.stage_hook = Some(&hook2);
        let mut cfg2 = base_cfg(true, 0);
        let err2 = start_or_reload_with(&mut cfg2, &env2, &|| cancelled2.load(Ordering::SeqCst))
            .unwrap_err();
        assert!(
            err2.contains("取消于接管阶段") || err2.contains("接管失败"),
            "{err2}"
        );
        assert!(!runtime_status().running, "回滚完成后不得保留监听");
        assert!(
            b2.adapter("{ETH}").static_servers.is_empty(),
            "已改写的 ETH 必须回滚为自动获取"
        );
        assert_eq!(b2.adapter("{ETH}").servers, vec!["192.168.1.1".to_string()]);
        assert_eq!(
            b2.adapter("{WLAN}").static_servers,
            vec!["223.5.5.5".to_string()],
            "尚未接管的 WLAN 保持原样"
        );
        assert!(
            !dir2.join("dns_backup.json").exists(),
            "回滚核验完成才删除备份"
        );
        assert!(
            err2.contains("已逐项核验回滚"),
            "取消必须明确报告回滚结果: {err2}"
        );
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn hot_reload_unhealthy_old_takeover_recovers_dns_or_keeps_listener() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("hot_unhealthy");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5"], &[]),
        ]);
        let log = CaptureLog::default();
        let port = free_udp_port();
        let mut env = test_env(&b, &log, &dir);
        env.takeover_port = port;
        let mut cfg = base_cfg(true, 0);
        start_or_reload_with(&mut cfg, &env, &|| false).unwrap();
        assert!(runtime_status().takeover_active);
        assert_eq!(runtime_status().listen_port, port);
        let fail_override = |_p: u16| {
            Err(SelfTestError {
                kind: SelfTestKind::Recv,
                detail: "fake recv failure".into(),
                attempts: 1,
                elapsed_ms: 1,
                bad_packets: 0,
                unrelated_packets: 0,
                round_summary: String::new(),
                loopback_sport53_blocked: false,
            })
        };
        let mut env_fail = test_env(&b, &log, &dir);
        env_fail.takeover_port = port;
        env_fail.selftest_override = Some(&fail_override);
        let mut cfg2 = base_cfg(true, 0);
        cfg2.user_rules.push("||another.example.test^".into());
        let err = start_or_reload_with(&mut cfg2, &env_fail, &|| false).unwrap_err();
        assert!(err.contains("已恢复网卡 DNS 并停止本地 DNS 服务"), "{err}");
        assert!(
            !runtime_status().running,
            "没有网卡再指向本机时应停止重启后的监听"
        );
        assert!(b.adapter("{ETH}").static_servers.is_empty());
        assert_eq!(
            b.adapter("{WLAN}").static_servers,
            vec!["223.5.5.5".to_string()]
        );
        assert!(!dir.join("dns_backup.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn budget_32_entries_times_out_partially_keeps_retryable_snapshot_and_retry_converges() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("budget32");
        let mut adapters = Vec::new();
        let mut entries = Vec::new();
        for i in 0..32u32 {
            let guid = format!("{{B32-{:02}}}", i);
            let name = format!("NIC-{:02}", i);
            adapters.push(fake_adapter(&guid, 100 + i, &name, &[], &["192.168.1.1"]));
            entries.push(entry_dhcp(&guid, 100 + i, &name));
        }
        let b = FakeBackend::new(adapters);
        for e in &entries {
            point_local(&b, &e.guid);
        }
        let bak = v2_backup(instance_token(), std::process::id(), 77, entries.clone());
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let before_bytes = std::fs::read(&path).unwrap();
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        // ① 预算 0：不得发起任何后端调用，快照原样保留，全部计未完成
        let r0 = emergency_restore_with_budget(&env, Duration::ZERO).unwrap();
        assert_eq!(
            r0,
            DnsRestoreReport {
                restored: 0,
                failed: 32,
                pending_backup: true
            }
        );
        assert!(b.timeouts().is_empty(), "预算 0 时不得发起任何后端调用");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before_bytes,
            "预算耗尽不得改写/删除备份"
        );
        // ② 小预算 + 刻意慢的假后端：到总截止时间即返回，部分恢复，剩余快照可重试
        b.set_call_delay_ms(25);
        let budget = Duration::from_millis(260);
        let t0 = Instant::now();
        let r = emergency_restore_with_budget(&env, budget).unwrap();
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(180),
            "应在预算附近才返回: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(900),
            "无总预算的旧行为需约 1.6s；本次必须到点收敛: {elapsed:?}"
        );
        assert!(r.restored >= 1 && r.restored < 32, "应部分恢复: {r:?}");
        assert_eq!(r.failed, 32 - r.restored);
        assert!(r.pending_backup);
        let recorded = b.timeouts();
        assert!(!recorded.is_empty());
        assert!(
            recorded
                .iter()
                .all(|(_, ms)| *ms > 0 && *ms <= budget.as_millis() as u64),
            "单次后端超时必须取自剩余预算: {recorded:?}"
        );
        assert!(
            recorded
                .iter()
                .any(|(_, ms)| *ms < budget.as_millis() as u64),
            "后续调用必须吃剩余预算: {recorded:?}"
        );
        let rem: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(rem.version, 2);
        assert_eq!(rem.owner_token, bak.owner_token);
        assert_eq!(rem.owner_pid, bak.owner_pid);
        assert_eq!(rem.generation, 77);
        assert_eq!(rem.saved_at_unix, bak.saved_at_unix);
        assert_eq!(rem.adapters.len(), r.failed);
        assert_eq!(
            rem.adapters,
            entries[r.restored..].to_vec(),
            "仅保留未处理/未核验条目的原始快照，逐字不变"
        );
        // restored 只计本次写入并复查通过的条目；pending 里既可能有尚未处理的（仍指向 127.0.0.1），
        // 也可能有“写入成功但复查前总预算耗尽”的（已是目标值但未核验，必须仍留在快照里待重试）。
        let mut already_at_target = 0usize;
        for (i, e) in entries.iter().enumerate() {
            let a = b.adapter(&e.guid);
            if i < r.restored {
                assert!(
                    a.static_servers.is_empty(),
                    "已核验恢复的 {} 应为自动获取",
                    e.guid
                );
                assert_eq!(a.servers, vec!["192.168.1.1".to_string()]);
            } else if a.is_pointing_to_local() {
                assert_eq!(
                    a.static_servers,
                    vec!["127.0.0.1".to_string()],
                    "未写入条目必须保持原状: {}",
                    e.guid
                );
            } else {
                already_at_target += 1;
                assert!(
                    a.static_servers.is_empty(),
                    "待复查条目只应是已写入目标值: {}",
                    e.guid
                );
                assert_eq!(
                    a.servers,
                    vec!["192.168.1.1".to_string()],
                    "待复查条目只应是已写入目标值: {}",
                    e.guid
                );
            }
        }
        // ③ 放开假后端后重试：只补写残留的 failed 条，收敛为 0 failed 且删备份
        let needs_apply = entries[r.restored..]
            .iter()
            .filter(|e| b.adapter(&e.guid).is_pointing_to_local())
            .count();
        assert_eq!(needs_apply + already_at_target, r.failed, "待办账必须守恒");
        b.set_call_delay_ms(0);
        let calls_before = b.apply_count();
        let r2 = emergency_restore_with_budget(&env, Duration::from_secs(5)).unwrap();
        // 重试只补写仍指向本机的条目；上一轮已写成目标值的未核验条目重新枚举确认‘已非接管值’后只从快照移除，
        // 不重复写也不计入本轮 restored（与 legacy_v1 测试‘已等于目标值的条目不算 restored’口径一致）。
        assert_eq!(
            r2,
            DnsRestoreReport {
                restored: needs_apply,
                failed: 0,
                pending_backup: false
            }
        );
        assert_eq!(
            b.apply_count() - calls_before,
            needs_apply,
            "重试只补写仍指向本机的未恢复条目，不重复写"
        );
        assert!(!path.exists());
        for e in &entries {
            assert!(
                b.adapter(&e.guid).static_servers.is_empty(),
                "重试后全部 32 张应恢复为自动获取: {}",
                e.guid
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stop_budget_expires_keeps_listener_and_pending_backup_then_emergency_retry_completes() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("stop_budget32");
        let mut adapters = Vec::new();
        let mut entries = Vec::new();
        for i in 0..32u32 {
            let guid = format!("{{S32-{:02}}}", i);
            let name = format!("NIC-{:02}", i);
            adapters.push(fake_adapter(&guid, 200 + i, &name, &[], &["192.168.1.1"]));
            entries.push(entry_dhcp(&guid, 200 + i, &name));
        }
        let b = FakeBackend::new(adapters);
        for e in &entries {
            point_local(&b, &e.guid);
        }
        let bak = v2_backup(instance_token(), std::process::id(), 4242, entries.clone());
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        // 安装一个“已在接管中”的假 runtime（回环临时端口，不碰真实 53）；备份代次与 backup_ref 对齐
        let up = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
        let (port, mut srv) = spawn_udp_dns_server(
            0,
            up,
            up,
            DnsBlockMode::ZeroIp,
            Arc::new(DnsRuleSet::default()),
            false,
            DnsUpstreamProtocol::Udp,
            String::new(),
        )
        .unwrap();
        srv.takeover_active = true;
        srv.backup_ref = Some(BackupRef {
            owner_token: instance_token().to_string(),
            generation: 4242,
        });
        *runtime_cell().lock().unwrap_or_else(|e| e.into_inner()) = Some(srv);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        b.set_call_delay_ms(25);
        let budget = Duration::from_millis(260);
        let t0 = Instant::now();
        let err = stop_checked_with_budget(&env, budget).unwrap_err();
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(900),
            "stop_checked_budget 必须在预算附近返回 Err: {elapsed:?}"
        );
        assert!(
            err.contains("停止未完成") && err.contains("已保留本地 DNS 监听"),
            "{err}"
        );
        let st = runtime_status();
        assert!(
            st.running && st.takeover_active && st.listen_port == port,
            "预算耗尽且仍有网卡指向本机时监听必须保留: {st:?}"
        );
        self_test_local_dns(port).expect("保留的监听必须仍可用");
        let rem: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(
            rem.adapters.len() >= 1 && rem.adapters.len() < 32,
            "Partially restored entries removed, rest kept: {}",
            rem.adapters.len()
        );
        assert_eq!(rem.owner_token, bak.owner_token);
        assert_eq!(rem.generation, 4242);
        let pending_n = rem.adapters.len();
        let restored_n = 32 - pending_n;
        assert_eq!(
            rem.adapters,
            entries[restored_n..].to_vec(),
            "待重试快照只能包含未恢复条目的原始内容"
        );
        let mut already_at_target = 0usize;
        for (i, e) in entries.iter().enumerate() {
            let a = b.adapter(&e.guid);
            if i < restored_n {
                assert!(a.static_servers.is_empty());
            } else if a.is_pointing_to_local() {
                assert_eq!(
                    a.static_servers,
                    vec!["127.0.0.1".to_string()],
                    "未写入条目保持原状: {}",
                    e.guid
                );
            } else {
                already_at_target += 1;
                assert!(
                    a.static_servers.is_empty(),
                    "待复查条目只应是已写入目标值: {}",
                    e.guid
                );
                assert_eq!(
                    a.servers,
                    vec!["192.168.1.1".to_string()],
                    "待复查条目只应是已写入目标值: {}",
                    e.guid
                );
            }
        }
        let needs_apply = entries[restored_n..]
            .iter()
            .filter(|e| b.adapter(&e.guid).is_pointing_to_local())
            .count();
        assert_eq!(needs_apply + already_at_target, pending_n, "待办账必须守恒");
        // 下一次 emergency 用充足预算把剩余全部恢复 → 才允许停监听并删备份
        b.set_call_delay_ms(0);
        let calls_before = b.apply_count();
        let r = emergency_restore_with_budget(&env, Duration::from_secs(5)).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: needs_apply,
                failed: 0,
                pending_backup: false
            }
        );
        assert_eq!(
            b.apply_count() - calls_before,
            needs_apply,
            "只补写仍指向本机的剩余条目；已写入未核验的只移除快照不重复写"
        );
        assert!(!runtime_status().running);
        assert!(!path.exists());
        for e in &entries {
            assert!(
                b.adapter(&e.guid).static_servers.is_empty(),
                "全部 32 张恢复为自动获取: {}",
                e.guid
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn start_takeover_budget_exhaustion_keeps_listener_and_full_backup_for_retry() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("start_budget");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5"], &[]),
        ]);
        b.set_call_delay_ms(45);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let mut cfg = base_cfg(true, 0);
        let t0 = Instant::now();
        let err =
            start_or_reload_with_budget(&mut cfg, &env, &|| false, Duration::from_millis(160))
                .unwrap_err();
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(900),
            "启动接管必须受总预算约束: {elapsed:?}"
        );
        assert!(
            err.contains("已保留本地 DNS 监听") || err.contains("回滚"),
            "{err}"
        );
        let st = runtime_status();
        assert!(
            st.running && st.takeover_active,
            "预算耗尽在接管中途且回滚未完成时必须保留监听: {st:?}"
        );
        let path = dir.join("dns_backup.json");
        let rem: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(rem.adapters.len(), 2, "预算耗尽不得丢原始备份条目");
        assert!(rem.adapters[0].was_dhcp && rem.adapters[0].original_servers.is_empty());
        assert_eq!(
            rem.adapters[1].original_servers,
            vec!["223.5.5.5".to_string()]
        );
        assert_eq!(
            b.adapter("{ETH}").static_servers,
            vec!["127.0.0.1".to_string()]
        );
        // 假后端放开后，用一次 emergency 核验回滚并收敛
        b.set_call_delay_ms(0);
        let r = emergency_restore_with_budget(&env, Duration::from_secs(5)).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: 1,
                failed: 0,
                pending_backup: false
            }
        );
        assert!(!runtime_status().running);
        assert!(b.adapter("{ETH}").static_servers.is_empty());
        assert_eq!(
            b.adapter("{WLAN}").static_servers,
            vec!["223.5.5.5".to_string()],
            "从未被改写的 WLAN 保持原样"
        );
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
    // ── task-18 r3：B1 子进程有界监督（可注入假子进程，绝不启动真实 PowerShell） ──
    #[derive(Clone)]
    enum FakePsMode {
        Exited {
            success: bool,
            kill_ok: bool,
        },
        Hang {
            kill_ok: bool,
            exit_after_kill: Option<PsExit>,
        },
        QueryFail {
            kill_ok: bool,
            exit_after_kill: Option<PsExit>,
        },
    }

    struct FakePsChild {
        mode: FakePsMode,
        killed: bool,
        kills: Arc<AtomicU32>,
        waits: Arc<AtomicU32>,
    }

    impl PsChildHandle for FakePsChild {
        fn try_wait(&mut self) -> std::io::Result<Option<PsExit>> {
            self.waits.fetch_add(1, Ordering::SeqCst);
            match &self.mode {
                FakePsMode::Exited { success, .. } => Ok(Some(PsExit { success: *success })),
                FakePsMode::Hang {
                    exit_after_kill, ..
                } => {
                    if self.killed {
                        Ok(*exit_after_kill)
                    } else {
                        Ok(None)
                    }
                }
                FakePsMode::QueryFail {
                    exit_after_kill, ..
                } => {
                    if self.killed {
                        Ok(*exit_after_kill)
                    } else {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::Other,
                            "simulated try_wait query failure",
                        ))
                    }
                }
            }
        }

        fn kill(&mut self) -> std::io::Result<()> {
            self.kills.fetch_add(1, Ordering::SeqCst);
            self.killed = true;
            let kill_ok = match &self.mode {
                FakePsMode::Exited { kill_ok, .. }
                | FakePsMode::Hang { kill_ok, .. }
                | FakePsMode::QueryFail { kill_ok, .. } => *kill_ok,
            };
            if kill_ok {
                Ok(())
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated kill denied",
                ))
            }
        }
    }

    fn run_fake_ps(
        mode: FakePsMode,
        timeout: Duration,
        spawn_delay_ms: u64,
        stderr: &'static str,
    ) -> (PsCommandOutcome, Arc<AtomicU32>, Arc<AtomicU32>) {
        let kills = Arc::new(AtomicU32::new(0));
        let waits = Arc::new(AtomicU32::new(0));
        let k = kills.clone();
        let w = waits.clone();
        let outcome = execute_ps_script_with_spawner(
            "fake-script",
            timeout,
            move |_full, mut out, mut err| {
                if spawn_delay_ms > 0 {
                    std::thread::sleep(Duration::from_millis(spawn_delay_ms));
                }
                let _ = std::io::Write::write_all(&mut out, b"fake-stdout");
                if !stderr.is_empty() {
                    let _ = std::io::Write::write_all(&mut err, stderr.as_bytes());
                }
                Ok(Box::new(FakePsChild {
                    mode,
                    killed: false,
                    kills: k,
                    waits: w,
                }))
            },
        );
        (outcome, kills, waits)
    }

    #[test]
    fn r3_ps_exit_success_and_failure_within_budget_never_kill() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (out, kills, _waits) = run_fake_ps(
            FakePsMode::Exited {
                success: true,
                kill_ok: true,
            },
            Duration::from_millis(500),
            0,
            "",
        );
        assert!(!out.unconfirmed_exit);
        assert_eq!(out.result.unwrap(), "fake-stdout");
        assert_eq!(
            kills.load(Ordering::SeqCst),
            0,
            "预算内正常退出不得调用 kill"
        );
        let (out, kills, _waits) = run_fake_ps(
            FakePsMode::Exited {
                success: false,
                kill_ok: true,
            },
            Duration::from_millis(500),
            0,
            "fake-stderr",
        );
        assert!(!out.unconfirmed_exit);
        assert_eq!(out.result.unwrap_err(), "fake-stderr");
        assert_eq!(kills.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn r3_ps_spawn_time_is_inside_deadline_before_process_creation() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        // 假 spawner 耗时 45ms > timeout 20ms；子进程之后立即成功退出。若 deadline 在 spawn 之后才计算会误报 Ok。
        let t0 = Instant::now();
        let (out, kills, _waits) = run_fake_ps(
            FakePsMode::Exited {
                success: true,
                kill_ok: true,
            },
            Duration::from_millis(20),
            45,
            "",
        );
        let elapsed = t0.elapsed();
        let msg = out.result.unwrap_err();
        assert!(!out.unconfirmed_exit);
        assert!(
            msg.contains("超时") && msg.contains("实际等待") && msg.contains("创建进程约"),
            "{msg}"
        );
        assert!(
            kills.load(Ordering::SeqCst) >= 1,
            "spawn 已耗尽预算也必须进入收尾而不采用成功输出"
        );
        assert!(
            elapsed >= Duration::from_millis(40) && elapsed < Duration::from_millis(700),
            "实际耗时 {elapsed:?}（实际等待应在错误中如实报告）"
        );
    }

    #[test]
    fn r3_ps_timeout_kill_ok_confirmed_exit_reports_actual_wait() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let t0 = Instant::now();
        let (out, kills, waits) = run_fake_ps(
            FakePsMode::Hang {
                kill_ok: true,
                exit_after_kill: Some(PsExit { success: true }),
            },
            Duration::from_millis(30),
            0,
            "",
        );
        let elapsed = t0.elapsed();
        let msg = out.result.unwrap_err();
        assert!(!out.unconfirmed_exit);
        assert!(
            msg.contains("超时")
                && msg.contains("kill 返回成功")
                && msg.contains("确认子进程已退出"),
            "{msg}"
        );
        assert!(
            msg.contains("实际等待") && msg.contains("从开始计时共"),
            "{msg}"
        );
        assert!(
            !msg.contains("可能仍在运行"),
            "读取到确认退出后不得误报可能仍在运行: {msg}"
        );
        assert_eq!(kills.load(Ordering::SeqCst), 1);
        assert!(waits.load(Ordering::SeqCst) >= 2);
        assert!(
            elapsed >= Duration::from_millis(25) && elapsed < Duration::from_millis(700),
            "实际耗时 {elapsed:?}"
        );
    }

    #[test]
    fn r3_ps_timeout_kill_fails_unconfirmed_is_bounded_and_never_claims_terminated() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let t0 = Instant::now();
        let (out, kills, waits) = run_fake_ps(
            FakePsMode::Hang {
                kill_ok: false,
                exit_after_kill: None,
            },
            Duration::from_millis(25),
            0,
            "",
        );
        let elapsed = t0.elapsed();
        let msg = out.result.unwrap_err();
        assert!(out.unconfirmed_exit, "kill 失败且未确认退出必须置保守闸");
        assert!(
            msg.contains("超时")
                && msg.contains("终止请求(kill)失败")
                && msg.contains("simulated kill denied"),
            "{msg}"
        );
        assert!(
            msg.contains("可能仍在运行") && msg.contains("未能确认"),
            "{msg}"
        );
        assert!(
            msg.contains("在额外 150 ms") && msg.contains("实际等待"),
            "{msg}"
        );
        assert!(
            !msg.contains("已终止并回收"),
            "未确认退出不得假报已终止: {msg}"
        );
        assert_eq!(
            kills.load(Ordering::SeqCst),
            1,
            "只尝试一次 kill，不盲目重复/不无界 wait"
        );
        assert!(waits.load(Ordering::SeqCst) >= 2);
        assert!(
            elapsed >= Duration::from_millis(140) && elapsed < Duration::from_millis(800),
            "收尾等待必须有界且不是无界 wait: {elapsed:?}"
        );
    }

    #[test]
    fn r3_ps_try_wait_error_is_not_treated_as_exit_and_is_bounded() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        // 查询失败但 kill 后 try_wait 确认已退出：返回明确 Err，不把查询错误当作成功，也不称可能仍在运行。
        let t0 = Instant::now();
        let (out, kills, _waits) = run_fake_ps(
            FakePsMode::QueryFail {
                kill_ok: true,
                exit_after_kill: Some(PsExit { success: true }),
            },
            Duration::from_millis(500),
            0,
            "fake-stderr",
        );
        let elapsed = t0.elapsed();
        let msg = out.result.unwrap_err();
        assert!(!out.unconfirmed_exit);
        assert!(
            msg.contains("等待子进程状态失败") && msg.contains("simulated try_wait query failure"),
            "{msg}"
        );
        assert!(
            msg.contains("kill 返回成功")
                && msg.contains("确认子进程已退出")
                && msg.contains("实际等待"),
            "{msg}"
        );
        assert!(!msg.contains("可能仍在运行"), "{msg}");
        assert_eq!(kills.load(Ordering::SeqCst), 1);
        assert!(
            elapsed < Duration::from_millis(500),
            "查询错误必须立即进入有界收尾，不得等满原 timeout: {elapsed:?}"
        );
        // 查询失败且 kill 失败/未确认退出：仍然有界返回并置保守闸。
        let t1 = Instant::now();
        let (out2, kills2, _waits2) = run_fake_ps(
            FakePsMode::QueryFail {
                kill_ok: false,
                exit_after_kill: None,
            },
            Duration::from_millis(500),
            0,
            "",
        );
        let elapsed2 = t1.elapsed();
        let msg2 = out2.result.unwrap_err();
        assert!(out2.unconfirmed_exit);
        assert!(
            msg2.contains("等待子进程状态失败")
                && msg2.contains("终止请求(kill)失败")
                && msg2.contains("可能仍在运行"),
            "{msg2}"
        );
        assert!(msg2.contains("simulated try_wait query failure"), "{msg2}");
        assert!(!msg2.contains("已终止并回收"), "{msg2}");
        assert_eq!(kills2.load(Ordering::SeqCst), 1);
        assert!(
            elapsed2 >= Duration::from_millis(140) && elapsed2 < Duration::from_millis(800),
            "{elapsed2:?}"
        );
    }

    #[test]
    fn r3_ps_zero_budget_refuses_before_spawn_or_capture() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let spawned = Arc::new(AtomicBool::new(false));
        let s2 = spawned.clone();
        let out = execute_ps_script_with_spawner("fake", Duration::ZERO, move |_, _o, _e| {
            s2.store(true, Ordering::SeqCst);
            Ok(Box::new(FakePsChild {
                mode: FakePsMode::Exited {
                    success: true,
                    kill_ok: true,
                },
                killed: false,
                kills: Arc::new(AtomicU32::new(0)),
                waits: Arc::new(AtomicU32::new(0)),
            }))
        });
        assert!(!out.unconfirmed_exit);
        assert!(
            !spawned.load(Ordering::SeqCst),
            "零预算必须在创建子进程前拒绝"
        );
        assert!(out.result.unwrap_err().contains("未启动进程"));
    }

    // ── task-18 r3：M2 限时取锁、panic 上下文跳过、争锁/重入无副作用 ──
    #[test]
    fn r3_lock_contention_times_out_for_all_entries_without_side_effects() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r3_lock_busy");
        let b = FakeBackend::new(vec![fake_adapter("{ETH}", 7, "以太网", &[], &["10.0.0.1"])]);
        point_local(&b, "{ETH}");
        let bak = v2_backup(
            instance_token(),
            std::process::id(),
            9001,
            vec![entry_dhcp("{ETH}", 7, "以太网")],
        );
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let before = std::fs::read(&path).unwrap();
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let (tx, rx) = mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _g = DNS_OP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(500));
        });
        rx.recv().unwrap();
        let budget = Duration::from_millis(30);
        let t0 = Instant::now();
        let r1 = emergency_restore_with_budget(&env, budget);
        let e1 = t0.elapsed();
        let t1 = Instant::now();
        let r2 = stop_checked_with_budget(&env, budget);
        let e2 = t1.elapsed();
        let t2 = Instant::now();
        let mut cfg = base_cfg(true, 0);
        let r3 = start_or_reload_with_budget(&mut cfg, &env, &|| false, budget);
        let e3 = t2.elapsed();
        let t3 = Instant::now();
        recover_orphaned_with_budget(&env, budget);
        let e4 = t3.elapsed();
        let t4 = Instant::now();
        stop_with_budget_quiet(&env, budget);
        let e5 = t4.elapsed();
        holder.join().unwrap();
        for (name, msg, elapsed) in [
            ("emergency", r1.unwrap_err(), e1),
            ("stop_checked", r2.unwrap_err(), e2),
            ("start", r3.unwrap_err(), e3),
        ] {
            assert!(msg.contains("等待 DNS 操作锁超时"), "{name}: {msg}");
            assert!(
                msg.contains("未执行") || msg.contains("未取得锁"),
                "{name}: {msg}"
            );
            assert!(
                elapsed >= Duration::from_millis(20) && elapsed < Duration::from_millis(250),
                "{name} 等锁应在预算附近有界返回: {elapsed:?}"
            );
        }
        assert!(
            e4 >= Duration::from_millis(20) && e4 < Duration::from_millis(250),
            "orphan 等锁: {e4:?}"
        );
        assert!(
            e5 >= Duration::from_millis(20) && e5 < Duration::from_millis(250),
            "compat stop 等锁: {e5:?}"
        );
        assert!(
            cfg.last_apply_error.is_none(),
            "争锁超时不得修改配置/启动结果"
        );
        assert!(
            log.contains("orphan_recovery result=skipped_lock_not_acquired reason=lock_timeout"),
            "{log:?}"
        );
        assert!(
            log.contains("stage=stop result=lock_not_acquired reason=lock_timeout"),
            "{log:?}"
        );
        assert_eq!(b.list_calls(), 0, "争锁超时不得枚举网卡");
        assert_eq!(b.apply_count(), 0, "争锁超时不得写网卡");
        assert_eq!(b.flush_calls(), 0);
        assert_eq!(b.cleanup_calls(), 0);
        assert!(
            runtime_status().running == false,
            "争锁超时不得启动/停止监听"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "争锁超时不得改写或删除备份"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r3_same_thread_reentrant_lock_refused_immediately_then_normal_restore_works() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r3_reentrant");
        let b = FakeBackend::new(vec![fake_adapter("{ETH}", 7, "以太网", &[], &["10.0.0.1"])]);
        point_local(&b, "{ETH}");
        let bak = v2_backup(
            instance_token(),
            std::process::id(),
            9002,
            vec![entry_dhcp("{ETH}", 7, "以太网")],
        );
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let before = std::fs::read(&path).unwrap();
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let lease = acquire_dns_op_lock(Duration::from_secs(2)).unwrap();
        let t0 = Instant::now();
        let r1 = emergency_restore_with_budget(&env, Duration::from_secs(2));
        let r2 = stop_checked_with_budget(&env, Duration::from_secs(2));
        let mut cfg = base_cfg(true, 0);
        let r3 = start_or_reload_with_budget(&mut cfg, &env, &|| false, Duration::from_secs(2));
        recover_orphaned_with_budget(&env, Duration::from_secs(2));
        stop_with_budget_quiet(&env, Duration::from_secs(2));
        let elapsed = t0.elapsed();
        for (name, msg) in [
            ("emergency", r1.unwrap_err()),
            ("stop", r2.unwrap_err()),
            ("start", r3.unwrap_err()),
        ] {
            assert!(
                msg.contains("拒绝重入") && msg.contains("当前线程已持有 DNS 操作锁"),
                "{name}: {msg}"
            );
        }
        assert!(
            elapsed < Duration::from_millis(200),
            "同线程重入必须立即拒绝而不是等满 2s 预算: {elapsed:?}"
        );
        assert!(
            log.contains(
                "orphan_recovery result=skipped_lock_not_acquired reason=reentrant_same_thread"
            ),
            "{log:?}"
        );
        assert!(
            log.contains("stage=stop result=lock_not_acquired reason=reentrant_same_thread"),
            "{log:?}"
        );
        assert_eq!(b.list_calls(), 0);
        assert_eq!(b.apply_count(), 0);
        assert_eq!(b.flush_calls(), 0);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!runtime_status().running);
        drop(lease);
        let r = emergency_restore_with_budget(&env, Duration::from_secs(2)).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: 1,
                failed: 0,
                pending_backup: false
            }
        );
        assert_eq!(b.apply_count(), 1);
        assert!(!path.exists());
        assert!(b.adapter("{ETH}").static_servers.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r3_panic_hook_context_skips_immediately_without_lock_or_side_effects() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir: &'static PathBuf = Box::leak(Box::new(fresh_dir("r3_panic_hook")));
        let b: &'static FakeBackend = Box::leak(Box::new(FakeBackend::new(vec![fake_adapter(
            "{ETH}",
            7,
            "以太网",
            &[],
            &["10.0.0.1"],
        )])));
        point_local(b, "{ETH}");
        let bak = v2_backup(
            instance_token(),
            std::process::id(),
            9003,
            vec![entry_dhcp("{ETH}", 7, "以太网")],
        );
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let before = std::fs::read(&path).unwrap();
        let log: &'static CaptureLog = Box::leak(Box::new(CaptureLog::default()));
        let env: &'static DnsEnv<'static> = Box::leak(Box::new(test_env(b, log, dir)));
        let hook_ms = Arc::new(AtomicU64::new(u64::MAX));
        let hm = hook_ms.clone();
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |_| {
            let t = Instant::now();
            recover_orphaned_with_budget(env, Duration::from_secs(5));
            hm.store(t.elapsed().as_millis() as u64, Ordering::SeqCst);
        }));
        let joined = std::thread::spawn(|| {
            panic!("simulated worker panic for hook skip test");
        })
        .join();
        std::panic::set_hook(prev);
        assert!(joined.is_err());
        let ms = hook_ms.load(Ordering::SeqCst);
        assert!(
            ms < 500,
            "panic hook 内的孤儿恢复必须在入口立即跳过而不是等 5s 预算: {ms} ms"
        );
        assert!(
            log.contains("orphan_recovery result=skipped_lock_not_acquired reason=panic_context"),
            "{log:?}"
        );
        assert_eq!(b.list_calls(), 0, "panic 上下文不得读网卡");
        assert_eq!(b.apply_count(), 0, "panic 上下文不得写网卡");
        assert_eq!(b.flush_calls(), 0);
        assert_eq!(b.cleanup_calls(), 0);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "panic 上下文不得改写/删除备份"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn r3_panic_while_holding_dns_lock_does_not_block_future_restore() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r3_poison_lock");
        let b = FakeBackend::new(vec![fake_adapter("{ETH}", 7, "以太网", &[], &["10.0.0.1"])]);
        point_local(&b, "{ETH}");
        let bak = v2_backup(
            instance_token(),
            std::process::id(),
            9004,
            vec![entry_dhcp("{ETH}", 7, "以太网")],
        );
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let holder = std::thread::spawn(|| {
            let _lease = acquire_dns_op_lock(Duration::from_millis(50)).unwrap();
            panic!("simulated holder panic poisons DNS_OP_LOCK");
        });
        assert!(holder.join().is_err());
        let r = emergency_restore_with_budget(&env, Duration::from_secs(2)).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: 1,
                failed: 0,
                pending_backup: false
            },
            "锁因持锁线程 panic 中毒后仍必须能继续恢复"
        );
        assert_eq!(b.apply_count(), 1);
        assert!(!path.exists());
        assert!(b.adapter("{ETH}").static_servers.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── task-18 r3：M3 非必要 cleanup/flush 耗尽后不发起、实际等待与不可强中断边界 ──
    #[test]
    fn r3_maintenance_skipped_when_exhausted_logs_actual_wait_and_non_interruptible_boundary() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = fresh_dir("r3_maint");
        let b = FakeBackend::new(vec![]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        cleanup_legacy_hosts_if_budget(&env, Instant::now(), "expired");
        flush_cache_if_budget(&env, Instant::now(), "expired");
        assert_eq!(
            b.cleanup_calls(),
            0,
            "预算耗尽后不得发起 cleanup_legacy_hosts"
        );
        assert_eq!(b.flush_calls(), 0, "预算耗尽后不得发起 flush_cache");
        assert!(log.contains("op=cleanup_legacy_hosts at=expired result=skipped_budget_exhausted"));
        assert!(log.contains("op=flush_cache at=expired result=skipped_budget_exhausted"));
        b.set_maintenance_delay_ms(20);
        let active = deadline_from_budget(Duration::from_millis(120));
        cleanup_legacy_hosts_if_budget(&env, active, "active");
        flush_cache_if_budget(&env, active, "active");
        assert_eq!(b.cleanup_calls(), 1);
        assert_eq!(b.flush_calls(), 1);
        assert!(
            log.contains("op=cleanup_legacy_hosts at=active result=done call_wait_ms="),
            "{log:?}"
        );
        assert!(
            log.contains("op=flush_cache at=active result=ok call_wait_ms="),
            "{log:?}"
        );
        assert!(log.contains("non_interruptible=true"));
        assert!(log.contains("within_hard_wall_guarantee=false"));
        // 20ms 假维护调用 vs 5ms 剩余预算：同步系统调用不可强中断→仍会完成/超预算；日志如实记录，耗尽后下一次跳过。
        b.set_maintenance_delay_ms(30);
        let tight = deadline_from_budget(Duration::from_millis(5));
        flush_cache_if_budget(&env, tight, "overrun");
        assert_eq!(
            b.flush_calls(),
            2,
            "已发起的不可强中断调用只能等其返回并记录超支"
        );
        assert!(
            log.contains("op=flush_cache at=overrun result=overran_budget call_wait_ms="),
            "{log:?}"
        );
        assert!(
            log.contains("op=flush_cache at=overrun result=overran_budget")
                && log.contains("non_interruptible=true")
        );
        flush_cache_if_budget(&env, tight, "after_overrun");
        assert_eq!(b.flush_calls(), 2, "预算耗尽后不得再次发起 flush");
        assert!(log.contains("op=flush_cache at=after_overrun result=skipped_budget_exhausted"));
        cleanup_legacy_hosts_if_budget(&env, tight, "after_overrun");
        assert_eq!(b.cleanup_calls(), 1, "预算耗尽后不得再次发起 cleanup");
        assert!(
            log.contains(
                "op=cleanup_legacy_hosts at=after_overrun result=skipped_budget_exhausted"
            )
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r3_zero_budget_start_does_not_call_maintenance_or_write_adapters() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r3_zero_start");
        let b = FakeBackend::new(vec![fake_adapter(
            "{ETH}",
            7,
            "以太网",
            &[],
            &["192.168.1.1"],
        )]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let mut cfg = base_cfg(true, 0);
        let err =
            start_or_reload_with_budget(&mut cfg, &env, &|| false, Duration::ZERO).unwrap_err();
        assert!(!err.is_empty());
        assert_eq!(
            b.cleanup_calls(),
            0,
            "零预算/耗尽后不得调用 cleanup_legacy_hosts"
        );
        assert_eq!(b.flush_calls(), 0, "零预算/耗尽后不得调用 flush_cache");
        assert_eq!(b.list_calls(), 0);
        assert_eq!(b.apply_count(), 0);
        assert!(!runtime_status().running);
        assert!(!dir.join("dns_backup.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── task-18 r3：B1 未确认退出时的保守闸（不叠加写、不删备份、不停必要监听） ──
    #[test]
    fn r3_unconfirmed_apply_in_restore_stops_further_writes_and_keeps_original_backup() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r3_restore_unconfirmed");
        let mut adapters = Vec::new();
        let mut entries = Vec::new();
        for i in 0..3u32 {
            let guid = format!("{{R3-{i}}}");
            let name = format!("NIC-{i}");
            adapters.push(fake_adapter(&guid, 300 + i, &name, &[], &["192.168.1.1"]));
            entries.push(entry_dhcp(&guid, 300 + i, &name));
        }
        let b = FakeBackend::new(adapters);
        for e in &entries {
            point_local(&b, &e.guid);
        }
        let bak = v2_backup(instance_token(), std::process::id(), 9100, entries.clone());
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let before = std::fs::read(&path).unwrap();
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        b.set_unconfirmed_on_apply(true);
        let r = emergency_restore_with_budget(&env, Duration::from_secs(3)).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: 0,
                failed: 3,
                pending_backup: true
            }
        );
        assert_eq!(
            b.apply_count(),
            1,
            "首张后子进程未确认退出必须立刻停止，不得继续叠加写后续网卡"
        );
        assert_eq!(
            b.list_calls(),
            1,
            "未确认退出后不得再用后续核验/枚举继续操作"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "保守闸命中必须原样保留完整备份"
        );
        assert!(
            log.contains("restore result=unconfirmed_child_stop"),
            "{log:?}"
        );
        for e in &entries {
            assert_eq!(
                b.adapter(&e.guid).static_servers,
                vec!["127.0.0.1".to_string()],
                "假后端未确认写入不改状态，任何卡都不得被后续盲写"
            );
        }
        // 保守闸粘滞：同一进程内再次恢复仍不得发起任何后端调用/改写备份，直到重启后重新评估。
        let r2 = emergency_restore_with_budget(&env, Duration::from_secs(3)).unwrap();
        assert_eq!(
            r2,
            DnsRestoreReport {
                restored: 0,
                failed: 3,
                pending_backup: true
            }
        );
        assert_eq!(b.apply_count(), 1);
        assert_eq!(b.list_calls(), 1);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r3_unconfirmed_takeover_apply_keeps_listener_and_full_backup_without_rollback_writes() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r3_takeover_unconfirmed");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5"], &[]),
        ]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let mut cfg = base_cfg(true, 0);
        b.set_unconfirmed_on_apply(true);
        let err = start_or_reload_with_budget(&mut cfg, &env, &|| false, Duration::from_secs(5))
            .unwrap_err();
        assert!(
            err.contains("未能确认退出") && err.contains("已保留本地 DNS 监听"),
            "{err}"
        );
        assert!(
            err.contains("回滚") || err.contains("原始备份") || err.contains("完整备份"),
            "{err}"
        );
        let st = runtime_status();
        assert!(
            st.running && st.takeover_active,
            "未确认退出的子进程可能稍后写入 127.0.0.1，必须保留本地监听: {st:?}"
        );
        assert_eq!(b.apply_count(), 1, "未确认退出后不得进行回滚叠加写入");
        assert_eq!(
            b.list_calls(),
            1,
            "回滚入口应被保守闸直接拒绝，不再枚举/写网卡"
        );
        let path = dir.join("dns_backup.json");
        let rem: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            rem.adapters.len(),
            2,
            "原始备份必须完整保留待重启/后续保守处理"
        );
        assert!(rem.adapters[0].was_dhcp && rem.adapters[0].original_servers.is_empty());
        assert_eq!(
            rem.adapters[1].original_servers,
            vec!["223.5.5.5".to_string()]
        );
        assert_eq!(
            b.adapter("{WLAN}").static_servers,
            vec!["223.5.5.5".to_string()],
            "从未写入的 WLAN 保持原样"
        );
        // 同一进程内保守闸粘滞：后续 emergency 也不得再写网卡/删备份/停监听。
        let r = emergency_restore_with_budget(&env, Duration::from_secs(3)).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: 0,
                failed: 2,
                pending_backup: true
            }
        );
        assert_eq!(b.apply_count(), 1);
        assert_eq!(b.list_calls(), 1);
        assert!(
            runtime_status().running && runtime_status().takeover_active,
            "保守闸命中后 emergency 也不得停必要监听"
        );
        let rem2: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(rem2.adapters.len(), 2);
        reset_runtime_for_test();
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── task-22 G1/G2 专项：枚举注入只在测试域；保留真实写调用记录与实际状态变化，不在桩内拦写 ──
    fn r4_install_takeover_runtime(generation: u64) -> u16 {
        let up = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
        let (port, mut srv) = spawn_udp_dns_server(
            0,
            up,
            up,
            DnsBlockMode::ZeroIp,
            Arc::new(DnsRuleSet::default()),
            false,
            DnsUpstreamProtocol::Udp,
            String::new(),
        )
        .unwrap();
        srv.takeover_active = true;
        srv.backup_ref = Some(BackupRef {
            owner_token: instance_token().to_string(),
            generation,
        });
        *runtime_cell().lock().unwrap_or_else(|e| e.into_inner()) = Some(srv);
        port
    }

    fn r4_make_three_local_cards(
        tag: &str,
        guid_prefix: &str,
        idx_base: u32,
    ) -> (FakeBackend, Vec<AdapterDnsBackup>) {
        let mut adapters = Vec::new();
        let mut entries = Vec::new();
        for i in 0..3u32 {
            let guid = format!("{{{}-{}}}", guid_prefix, i);
            let name = format!("{}-NIC-{}", tag, i);
            adapters.push(fake_adapter(
                &guid,
                idx_base + i,
                &name,
                &[],
                &["192.168.1.1"],
            ));
            entries.push(entry_dhcp(&guid, idx_base + i, &name));
        }
        let b = FakeBackend::new(adapters);
        for e in &entries {
            point_local(&b, &e.guid);
        }
        (b, entries)
    }

    #[test]
    fn r4_g1_fast_verify_failure_three_cards_single_write_backup_unchanged_listener_kept() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r4_g1_fast_three");
        let (b, entries) = r4_make_three_local_cards("G1A", "G1A", 400);
        let bak = v2_backup(instance_token(), std::process::id(), 9501, entries.clone());
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let before = std::fs::read(&path).unwrap();
        let port = r4_install_takeover_runtime(9501);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        // 第2次枚举=第一张恢复写后的核验：立即失败并置位未确认退出标记；预算仅5s，不依赖剩余>10s。
        b.set_list_failure_at_attempt(2, true);
        let t0 = Instant::now();
        let err = stop_checked_with_budget(&env, Duration::from_secs(5)).unwrap_err();
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "快速失败必须立即收敛: {elapsed:?}"
        );
        assert!(
            err.contains("停止未完成") && err.contains("已保留本地 DNS 监听"),
            "{err}"
        );
        assert!(err.contains("本次已恢复 0 张、失败 3 张"), "{err}");
        assert!(b.exit_unconfirmed(), "枚举失败必须置位未确认退出标记");
        assert_eq!(
            b.list_attempts(),
            2,
            "核验枚举失败并置位后不得再发起任何枚举"
        );
        assert_eq!(
            b.apply_count(),
            1,
            "修后第一张核验未确认必须立即停：总恢复写仅1次（旧逻辑此处为2）"
        );
        assert_eq!(
            b.apply_calls(),
            vec![(entries[0].guid.clone(), DnsTarget::Automatic)],
            "只允许第一张的真实恢复写"
        );
        assert!(
            b.adapter(&entries[0].guid).static_servers.is_empty(),
            "第一张已实际写入目标值但未核验"
        );
        assert_eq!(
            b.adapter(&entries[0].guid).servers,
            vec!["192.168.1.1".to_string()]
        );
        for e in &entries[1..] {
            assert_eq!(
                b.adapter(&e.guid).static_servers,
                vec!["127.0.0.1".to_string()],
                "后续网卡不得被旧视图驱动继续写入: {}",
                e.guid
            );
        }
        let rem: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(rem.adapters.len(), 3, "未核验的第一张与后续两张全部保留");
        assert_eq!(
            rem.adapters, entries,
            "待处理三项字段/顺序与原始快照一致，不重复不漏"
        );
        assert_eq!(rem.owner_token, bak.owner_token);
        assert_eq!(rem.owner_pid, bak.owner_pid);
        assert_eq!(rem.generation, 9501);
        assert_eq!(rem.saved_at_unix, bak.saved_at_unix);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "pending==原全部时原备份必须逐字节不动"
        );
        let st = runtime_status();
        assert!(
            st.running && st.takeover_active && st.listen_port == port,
            "仍有未核验/未恢复卡，必须保留监听: {st:?}"
        );
        self_test_local_dns(port).expect("保留的监听必须仍可用");
        assert!(log.contains("unconfirmed_after_verify"), "{log:?}");
        // 再次恢复：同进程粘滞标记 -> 零新后端调用、备份不动、监听仍保留。
        let r = emergency_restore_with_budget(&env, Duration::from_secs(5)).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: 0,
                failed: 3,
                pending_backup: true
            }
        );
        assert_eq!(b.apply_count(), 1, "再次恢复不得新增写");
        assert_eq!(b.list_attempts(), 2, "再次恢复不得新增枚举");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "再次恢复不得改写/删除备份"
        );
        assert!(
            runtime_status().running && runtime_status().takeover_active,
            "再次恢复不得误停必要监听"
        );
        reset_runtime_for_test();
    }

    #[test]
    fn r4_g1_partial_verified_then_unverified_keeps_remaining_two_in_order() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r4_g1_partial_three");
        let (b, entries) = r4_make_three_local_cards("G1B", "G1B", 500);
        let bak = v2_backup(instance_token(), std::process::id(), 9502, entries.clone());
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let port = r4_install_takeover_runtime(9502);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        // 第1次初始枚举、第2次第一张核验均成功；第3次第二张写后的核验立即失败并置位标记。
        b.set_list_failure_at_attempt(3, true);
        let err = stop_checked_with_budget(&env, Duration::from_secs(5)).unwrap_err();
        assert!(
            err.contains("停止未完成") && err.contains("已保留本地 DNS 监听"),
            "{err}"
        );
        assert!(err.contains("本次已恢复 1 张、失败 2 张"), "{err}");
        assert_eq!(
            b.apply_count(),
            2,
            "第一张通过、第二张未核验后第三张不得写（旧逻辑为3）"
        );
        assert_eq!(
            b.apply_calls(),
            vec![
                (entries[0].guid.clone(), DnsTarget::Automatic),
                (entries[1].guid.clone(), DnsTarget::Automatic),
            ],
            "只写第一、二两张"
        );
        assert_eq!(b.list_attempts(), 3, "第二张核验失败并置位后不得继续枚举");
        assert!(
            b.adapter(&entries[0].guid).static_servers.is_empty(),
            "第一张已核验恢复"
        );
        assert!(
            b.adapter(&entries[1].guid).static_servers.is_empty(),
            "第二张已写但未核验，仍保留在待处理"
        );
        assert_eq!(
            b.adapter(&entries[2].guid).static_servers,
            vec!["127.0.0.1".to_string()],
            "第三张绝不能被旧视图驱动写入"
        );
        let rem: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            rem.adapters,
            entries[1..].to_vec(),
            "剩余两项必须字段与顺序原样不变，且仅两项"
        );
        assert_eq!(rem.adapters.len(), 2);
        assert_eq!(rem.owner_token, bak.owner_token);
        assert_eq!(rem.generation, 9502);
        assert_eq!(rem.saved_at_unix, bak.saved_at_unix);
        let st = runtime_status();
        assert!(
            st.running && st.takeover_active && st.listen_port == port,
            "仍有未核验项，监听必须保留: {st:?}"
        );
        self_test_local_dns(port).expect("保留监听必须仍可用");
        let rem_before_retry = std::fs::read(&path).unwrap();
        let r = emergency_restore_with_budget(&env, Duration::from_secs(5)).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: 0,
                failed: 2,
                pending_backup: true
            }
        );
        assert_eq!(b.apply_count(), 2);
        assert_eq!(b.list_attempts(), 3);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            rem_before_retry,
            "再次恢复不得改写剩余两项备份"
        );
        assert!(runtime_status().running && runtime_status().takeover_active);
        reset_runtime_for_test();
    }

    #[test]
    fn r4_g1_last_entry_verify_failure_keeps_last_once_without_duplicate_or_later_write() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r4_g1_last_entry");
        let (b, entries) = r4_make_three_local_cards("G1C", "G1C", 600);
        let bak = v2_backup(instance_token(), std::process::id(), 9503, entries.clone());
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let port = r4_install_takeover_runtime(9503);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        // 第1次初始枚举；第2、3次分别核验第一、二张成功；第4次=末条第三张核验立即失败并置位标记。
        b.set_list_failure_at_attempt(4, true);
        let err = stop_checked_with_budget(&env, Duration::from_secs(5)).unwrap_err();
        assert!(err.contains("本次已恢复 2 张、失败 1 张"), "{err}");
        assert_eq!(
            b.apply_count(),
            3,
            "前两张已写并核验，末条写入1次后核验未确认即停；不得重复写"
        );
        assert_eq!(b.list_attempts(), 4);
        let rem: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            rem.adapters,
            entries[2..].to_vec(),
            "仅末条保留一次、字段原样，不重复首项或漏项"
        );
        assert_eq!(rem.adapters.len(), 1);
        let rem_before = std::fs::read(&path).unwrap();
        assert!(runtime_status().running && runtime_status().takeover_active);
        self_test_local_dns(port).expect("末条未核验仍须保留监听");
        let r = emergency_restore_with_budget(&env, Duration::from_secs(5)).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: 0,
                failed: 1,
                pending_backup: true
            }
        );
        assert_eq!(b.apply_count(), 3);
        assert_eq!(b.list_attempts(), 4);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            rem_before,
            "仅剩末条时再次恢复不得改写原剩余备份"
        );
        reset_runtime_for_test();
    }

    #[test]
    fn r4_g1_ordinary_verify_enum_failure_without_taint_keeps_normal_policy() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r4_g1_ordinary_verify");
        let mut adapters = Vec::new();
        let mut entries = Vec::new();
        for i in 0..2u32 {
            let guid = format!("{{G1D-{i}}}");
            let name = format!("G1D-NIC-{i}");
            adapters.push(fake_adapter(&guid, 700 + i, &name, &[], &["192.168.1.1"]));
            entries.push(entry_dhcp(&guid, 700 + i, &name));
        }
        let b = FakeBackend::new(adapters);
        for e in &entries {
            point_local(&b, &e.guid);
        }
        let bak = v2_backup(instance_token(), std::process::id(), 9504, entries.clone());
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        // 第2次枚举（第一张核验）是普通失败，不置未确认标记：必须维持原策略，继续第二张写入并核验。
        b.set_list_failure_at_attempt(2, false);
        let r = emergency_restore_with_budget(&env, Duration::from_secs(5)).unwrap();
        assert_eq!(
            r,
            DnsRestoreReport {
                restored: 1,
                failed: 1,
                pending_backup: true
            }
        );
        assert!(!b.exit_unconfirmed(), "普通枚举失败不得置位未确认标记");
        assert_eq!(
            b.apply_count(),
            2,
            "非粘滞普通枚举失败必须继续下一张正常恢复"
        );
        assert_eq!(b.list_attempts(), 3, "普通失败未置位时继续核验第二张成功");
        for e in &entries {
            assert!(
                b.adapter(&e.guid).static_servers.is_empty(),
                "两张均实际恢复为自动获取"
            );
        }
        let rem: SystemDnsBackupFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            rem.adapters,
            entries[0..1].to_vec(),
            "只有未核验的第一张保留一次，不得重复或丢第二张之外的项"
        );
        assert_eq!(rem.owner_token, bak.owner_token);
        assert_eq!(rem.generation, 9504);
    }

    #[test]
    fn r4_g2_first_enum_failure_then_same_process_retry_refuses_without_new_side_effects() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r4_g2_retry_after_taint");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5"], &[]),
        ]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let path = dir.join("dns_backup.json");
        // 第一次接管：无备份，初始无备份枚举第1次立即失败并置位未确认退出标记。
        b.set_list_failure_at_attempt(1, true);
        let mut cfg1 = base_cfg(true, 0);
        let e1 = start_or_reload_with_budget(&mut cfg1, &env, &|| false, Duration::from_secs(5))
            .unwrap_err();
        assert!(e1.contains("枚举活动网卡失败或超时"), "{e1}");
        assert!(b.exit_unconfirmed(), "初始枚举失败必须置位粘滞未确认标记");
        assert_eq!(b.list_attempts(), 1);
        assert_eq!(b.list_calls(), 0);
        assert_eq!(b.cleanup_calls(), 1, "首次接管准备清理各1次");
        assert_eq!(b.flush_calls(), 0);
        assert_eq!(b.apply_count(), 0, "首次枚举失败不得写卡");
        assert!(!path.exists(), "首次枚举失败不产生备份");
        assert!(!runtime_status().running, "首次枚举失败不启动监听");
        let snapshot = (
            b.list_attempts(),
            b.list_calls(),
            b.cleanup_calls(),
            b.flush_calls(),
            b.apply_count(),
        );
        // 同进程再次接管（新 cfg）：必须在清理/枚举/新建备份/动监听/写卡之前拒绝。
        let mut cfg2 = base_cfg(true, 0);
        let e2 = start_or_reload_with_budget(&mut cfg2, &env, &|| false, Duration::from_secs(5))
            .unwrap_err();
        assert!(e2.contains("未能确认退出"), "{e2}");
        assert!(e2.contains("拒绝新的接管"), "{e2}");
        assert_eq!(
            (
                b.list_attempts(),
                b.list_calls(),
                b.cleanup_calls(),
                b.flush_calls(),
                b.apply_count()
            ),
            snapshot,
            "修后同进程重试不得增加枚举/清理/刷新/写入（旧逻辑会多枚举、多清理并写首张）"
        );
        assert!(!path.exists(), "已置位请求不得新建备份");
        assert!(!runtime_status().running, "已置位请求不得启动新监听");
        assert!(b.exit_unconfirmed(), "粘滞标记不得被重置");
    }

    #[test]
    fn r4_g2_preset_taint_without_backup_refused_before_cleanup_enum_backup_or_listener() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r4_g2_preset_no_backup");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5"], &[]),
        ]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        // 预置异常标记（无备份、无历史调用）：新接管必须在任何副作用前拒绝。
        b.set_unconfirmed_exit(true);
        let mut cfg = base_cfg(true, 0);
        let err = start_or_reload_with_budget(&mut cfg, &env, &|| false, Duration::from_secs(5))
            .unwrap_err();
        assert!(
            err.contains("未能确认退出") && err.contains("拒绝新的接管"),
            "{err}"
        );
        assert_eq!(b.list_attempts(), 0, "预置异常不得枚举");
        assert_eq!(b.list_calls(), 0);
        assert_eq!(b.cleanup_calls(), 0, "预置异常不得清理旧 hosts");
        assert_eq!(b.flush_calls(), 0, "预置异常不得刷新 DNS 缓存");
        assert_eq!(b.apply_count(), 0, "预置异常不得写首张卡");
        assert!(
            !dir.join("dns_backup.json").exists(),
            "预置异常不得新建备份"
        );
        assert!(!runtime_status().running, "预置异常不得启动监听");
        assert!(b.exit_unconfirmed(), "预置标记不得被重置");
    }

    #[test]
    fn r4_g2_preset_taint_with_existing_backup_keeps_backup_and_original_listen_only_port() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r4_g2_preset_existing_backup");
        let b = FakeBackend::new(vec![fake_adapter(
            "{ETH}",
            7,
            "以太网",
            &[],
            &["192.168.1.1"],
        )]);
        point_local(&b, "{ETH}");
        let bak = v2_backup(
            instance_token(),
            std::process::id(),
            9603,
            vec![entry_dhcp("{ETH}", 7, "以太网")],
        );
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let before = std::fs::read(&path).unwrap();
        // 原仅监听实例（临时回环端口）：预置异常+已有备份的接管必须保持其端口/模式/可用性。
        let up = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
        let (port, srv) = spawn_udp_dns_server(
            0,
            up,
            up,
            DnsBlockMode::ZeroIp,
            Arc::new(DnsRuleSet::default()),
            false,
            DnsUpstreamProtocol::Udp,
            String::new(),
        )
        .unwrap();
        let orig_port = port;
        *runtime_cell().lock().unwrap_or_else(|e| e.into_inner()) = Some(srv);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        b.set_unconfirmed_exit(true);
        let mut cfg = base_cfg(true, 0);
        let err = start_or_reload_with_budget(&mut cfg, &env, &|| false, Duration::from_secs(5))
            .unwrap_err();
        assert!(
            err.contains("存在未完成的网卡 DNS 恢复") || err.contains("未能确认退出"),
            "{err}"
        );
        assert_eq!(b.list_attempts(), 0, "已有备份+预置异常不得再枚举");
        assert_eq!(b.apply_count(), 0, "已有备份+预置异常不得写卡");
        assert_eq!(b.cleanup_calls(), 0, "已有备份+预置异常不得清理 hosts");
        assert_eq!(b.flush_calls(), 0);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "已有备份必须原字节保留（归属/代次不变）"
        );
        let st = runtime_status();
        assert!(
            st.running && !st.takeover_active && st.listen_port == orig_port,
            "原仅监听端口/模式不得改变: {st:?}"
        );
        self_test_local_dns(orig_port).expect("原仅监听必须仍可用");
        reset_runtime_for_test();
    }

    #[test]
    fn r4_g2_existing_foreign_live_backup_ownership_refusal_preserved_with_preset_taint() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r4_g2_foreign_live_backup");
        let b = FakeBackend::new(vec![fake_adapter(
            "{ETH}",
            7,
            "以太网",
            &[],
            &["192.168.1.1"],
        )]);
        let foreign_pid = 42424;
        b.set_alive(foreign_pid, true);
        let bak = v2_backup(
            "another-live-instance-token",
            foreign_pid,
            9604,
            vec![entry_dhcp("{ETH}", 7, "以太网")],
        );
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let before = std::fs::read(&path).unwrap();
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        b.set_unconfirmed_exit(true);
        let mut cfg = base_cfg(true, 0);
        let err = start_or_reload_with_budget(&mut cfg, &env, &|| false, Duration::from_secs(5))
            .unwrap_err();
        assert!(
            err.contains("另一运行中的 MemTide 实例"),
            "必须保留已有备份归属判断: {err}"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "他存活实例的备份绝不能被改写/删除"
        );
        assert_eq!(b.list_attempts(), 0);
        assert_eq!(b.apply_count(), 0);
        assert_eq!(b.cleanup_calls(), 0);
        assert_eq!(b.flush_calls(), 0);
        assert!(!runtime_status().running);
    }

    #[test]
    fn r4_g2_normal_two_card_takeover_and_stop_restore_still_work_without_taint() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r4_g2_normal_two_cards");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5"], &[]),
        ]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let mut cfg = base_cfg(true, 0);
        let msg = start_or_reload_with_budget(&mut cfg, &env, &|| false, Duration::from_secs(5))
            .expect("正常两卡接管应成功");
        assert!(msg.contains("已接管 2 张"), "{msg}");
        let st = runtime_status();
        assert!(st.running && st.takeover_active, "{st:?}");
        assert_eq!(
            b.adapter("{ETH}").static_servers,
            vec!["127.0.0.1".to_string()]
        );
        assert_eq!(
            b.adapter("{WLAN}").static_servers,
            vec!["127.0.0.1".to_string()]
        );
        assert_eq!(b.apply_count(), 2, "正常接管两张各写一次");
        assert!(!b.exit_unconfirmed());
        let path = dir.join("dns_backup.json");
        assert!(path.exists(), "接管应保存备份");
        stop_checked_with_budget(&env, Duration::from_secs(5)).expect("正常两卡停止恢复应成功");
        assert!(!runtime_status().running);
        assert!(
            b.adapter("{ETH}").static_servers.is_empty(),
            "ETH 恢复自动获取"
        );
        assert_eq!(b.adapter("{ETH}").servers, vec!["192.168.1.1".to_string()]);
        assert_eq!(
            b.adapter("{WLAN}").static_servers,
            vec!["223.5.5.5".to_string()],
            "WLAN 恢复原静态 DNS"
        );
        assert_eq!(
            b.apply_count(),
            4,
            "接管两张 + 恢复两张，无异常正常路径不增减写"
        );
        assert!(!b.exit_unconfirmed());
        assert!(!path.exists(), "全部核验恢复后备份删除");
    }

    #[test]
    fn r4_g2_ordinary_initial_enum_failure_without_taint_allows_clean_retry() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r4_g2_ordinary_retry");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5"], &[]),
        ]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let path = dir.join("dns_backup.json");
        // 第1次初始枚举普通失败，不置未确认标记：允许同进程无异常重试，不得被 G2 拦截。
        b.set_list_failure_at_attempt(1, false);
        let mut cfg1 = base_cfg(true, 0);
        let err = start_or_reload_with_budget(&mut cfg1, &env, &|| false, Duration::from_secs(5))
            .unwrap_err();
        assert!(err.contains("枚举活动网卡失败或超时"), "{err}");
        assert!(!b.exit_unconfirmed(), "普通枚举失败不得置位未确认标记");
        assert_eq!(b.list_attempts(), 1);
        assert_eq!(b.cleanup_calls(), 1);
        assert_eq!(b.apply_count(), 0);
        assert!(!path.exists());
        assert!(!runtime_status().running);
        let mut cfg2 = base_cfg(true, 0);
        let msg = start_or_reload_with_budget(&mut cfg2, &env, &|| false, Duration::from_secs(5))
            .expect("普通枚举失败后重试应正常成功");
        assert!(msg.contains("已接管 2 张"), "{msg}");
        let st = runtime_status();
        assert!(st.running && st.takeover_active);
        assert_eq!(b.apply_count(), 2, "重试成功接管两张各写一次");
        assert_eq!(b.cleanup_calls(), 2, "重试时才再次进行接管前清理 1 次");
        assert_eq!(
            b.list_attempts(),
            4,
            "失败枚举1次 + 重试初始枚举 + 两张核验枚举各1"
        );
        assert_eq!(b.list_calls(), 3);
        assert!(!b.exit_unconfirmed(), "这里的假标记应保持 false");
        stop_checked_with_budget(&env, Duration::from_secs(5))
            .expect("普通重试后的两卡停止恢复应成功");
        assert!(!runtime_status().running);
        assert_eq!(b.apply_count(), 4);
        assert_eq!(b.list_attempts(), 7, "停止恢复：初始枚举 + 两张核验枚举各1");
        assert_eq!(b.list_calls(), 6);
        assert!(b.adapter("{ETH}").static_servers.is_empty());
        assert_eq!(b.adapter("{ETH}").servers, vec!["192.168.1.1".to_string()]);
        assert_eq!(
            b.adapter("{WLAN}").static_servers,
            vec!["223.5.5.5".to_string()]
        );
        assert!(!path.exists());
        assert!(!b.exit_unconfirmed(), "全程普通失败无未确认标记");
    }

    // ── RC2 修复前反例（仅本机回环高端口，不使用真实53/系统网卡/已有监听） ──────────────
    fn rc2_fake_responder(
        mut on_query: impl FnMut(&[u8], &UdpSocket, SocketAddr) + Send + 'static,
    ) -> (SocketAddr, Arc<AtomicBool>, JoinHandle<()>) {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = sock.local_addr().unwrap();
        let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while !stop_c.load(Ordering::Relaxed) {
                match sock.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        if parse_dns_question(&buf[..n]).is_some() {
                            on_query(&buf[..n], &sock, peer);
                        }
                    }
                    Err(_) => continue,
                }
            }
        });
        (addr, stop, h)
    }

    #[test]
    fn rc2_repro_junk_first_then_late_valid_within_attempt_must_pass() {
        let (addr, stop, h) = rc2_fake_responder(|pkt, sock, peer| {
            let q = parse_dns_question(pkt).unwrap();
            let mut junk = build_self_test_response(pkt, &q);
            junk[3] |= 0x02; // 同源同ID但RCODE=SERVFAIL的错包先到
            let _ = sock.send_to(&junk, peer);
            std::thread::sleep(Duration::from_millis(30));
            let good = build_self_test_response(pkt, &q);
            let _ = sock.send_to(&good, peer);
        });
        let res = self_test_local_dns(addr.port());
        stop.store(true, Ordering::Relaxed);
        let _ = h.join();
        assert!(
            res.is_ok(),
            "同一尝试内错包先至后，仍在300ms窗口内的合法应答必须被接收：{:?}",
            res.err().map(|e| (e.kind, e.detail))
        );
    }

    #[test]
    fn rc2_repro_late_valid_reply_for_prior_attempt_id_must_pass_same_batch() {
        let first: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
        let first_c = Arc::clone(&first);
        let seen = Arc::new(AtomicU32::new(0));
        let seen_c = Arc::clone(&seen);
        let (addr, stop, h) = rc2_fake_responder(move |pkt, sock, peer| {
            let n = seen_c.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
                *first_c.lock().unwrap() = Some(pkt.to_vec());
            } else if n == 2 {
                let old = first_c.lock().unwrap().clone().unwrap();
                let q_old = parse_dns_question(&old).unwrap();
                // 第2次请求到达后才补发第1次请求的真实合法应答（迟到但属于同次自检、同一客户端套接字已发送的ID）。
                let late = build_self_test_response(&old, &q_old);
                let _ = sock.send_to(&late, peer);
            }
        });
        let res = self_test_local_dns(addr.port());
        stop.store(true, Ordering::Relaxed);
        let _ = h.join();
        assert_eq!(seen.load(Ordering::SeqCst), 2, "应先经历首轮超时再发第2次");
        assert!(
            res.is_ok(),
            "同次自检中前一轮已实际发送请求的迟到合法应答必须被认可：{:?}",
            res.err().map(|e| (e.kind, e.detail))
        );
    }

    #[test]
    fn rc2_repro_only_wrong_replies_must_fail_bounded_after_all_attempts() {
        let hits = Arc::new(AtomicU32::new(0));
        let hits_c = Arc::clone(&hits);
        let (addr, stop, h) = rc2_fake_responder(move |pkt, sock, peer| {
            hits_c.fetch_add(1, Ordering::SeqCst);
            let q = parse_dns_question(pkt).unwrap();
            let mut wrong = build_self_test_response(pkt, &q);
            let n = wrong.len();
            wrong[n - 4..].copy_from_slice(&[1, 2, 3, 4]); // 同源同ID同问题，但A值不是127.0.0.1
            let _ = sock.send_to(&wrong, peer);
        });
        let started = Instant::now();
        let err = self_test_local_dns(addr.port()).unwrap_err();
        let elapsed = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        let _ = h.join();
        assert_eq!(err.kind, SelfTestKind::Invalid, "{:?}", err.detail);
        assert_eq!(err.attempts, 4, "仅错包不得成功，必须耗尽至多4次重新发送");
        assert_eq!(hits.load(Ordering::SeqCst), 4, "错包不能终止重试或挤掉后续合法机会");
        assert!(elapsed < Duration::from_millis(2000), "总预算仍须有界：{elapsed:?}");
        assert!(err.elapsed_ms <= 1700, "自检总预算不超过1600ms（允许少量调度余量）：{}", err.elapsed_ms);
    }

    #[test]
    fn rc2_repro_cancel_during_blocking_recv_must_be_segmented() {
        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = silent.local_addr().unwrap().port();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_t = Arc::clone(&cancel);
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            cancel_t.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let err = self_test_local_dns_cancellable(port, &|| cancel.load(Ordering::SeqCst)).unwrap_err();
        let elapsed = started.elapsed();
        trigger.join().unwrap();
        assert!(err.detail.contains("已取消"), "{:?}", err);
        assert!(
            elapsed < Duration::from_millis(180),
            "取消不应被单次300ms阻塞收包或80ms睡眠拖死：{elapsed:?}"
        );
    }

    #[test]
    fn rc2_repro_foreign_fake_reply_must_not_prove_this_listener_instance_ready() {
        let (addr, stop, h) = rc2_fake_responder(|pkt, sock, peer| {
            if let Some(q) = parse_dns_question(pkt) {
                let good = build_self_test_response(pkt, &q);
                let _ = sock.send_to(&good, peer);
            }
        });
        // 模拟“绑定成功但该监听线程从未进入接收循环/已退出”：即使同端口有伪造的合法回包也不能通过。
        let unstarted = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        let res = self_test_listener_instance(&unstarted, addr.port(), &|| false, Instant::now() + SELF_TEST_TOTAL_BUDGET);
        stop.store(true, Ordering::Relaxed);
        let _ = h.join();
        let err = res.expect_err("一个非该监听实例的伪造合法回包不能证明监听线程已入环或真实收发");
        assert_eq!(err.kind, SelfTestKind::NotReady, "{err:?}");
        assert_eq!(err.kind_label(), "thread_not_ready");
        // 从未进入接收循环的实例，即使另一个实例已Receiving也不会冒用其观测：换用未就绪实例的端口（此处无监听）仍失败。
        let exited = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        exited.shared.mark_receiving();
        exited.shared.mark_exited();
        let err2 = self_test_listener_instance(&exited, addr.port(), &|| false, Instant::now() + SELF_TEST_TOTAL_BUDGET).unwrap_err();
        assert_eq!(err2.kind, SelfTestKind::ThreadExited, "{err2:?}");
        assert_eq!(err2.kind_label(), "thread_exited");
    }

    fn rc2_spawn_fake_listener_ack(
        shared: Arc<ListenerShared>,
        peer_port: u16,
        delay: Duration,
        send_ok: bool,
        stop: Arc<AtomicBool>,
    ) -> JoinHandle<()> {
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), peer_port);
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let mut claimed_any = false;
                for s in shared.slots.iter() {
                    let st = s.state.load(Ordering::SeqCst);
                    if st != PROBE_ARMED && st != PROBE_SENT {
                        continue;
                    }
                    let id = s.id.load(Ordering::SeqCst) as u16;
                    if id == 0 {
                        continue;
                    }
                    if let Some(idx) = shared.claim_probe(id, peer) {
                        if !delay.is_zero() {
                            std::thread::sleep(delay);
                        }
                        shared.finish_probe(idx, send_ok);
                        claimed_any = true;
                    }
                }
                if !claimed_any {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        })
    }

    #[test]
    fn self_test_short_poll_ignores_unrelated_and_malformed_then_accepts_valid_same_attempt() {
        let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53530);
        let no_cancel = || false;
        for (script, label, bad, unrelated) in [
            (Scripted::WrongSource, "错源", 0u32, 1u32),
            (Scripted::WrongId, "旧/未发送ID", 0, 1),
            (Scripted::BadRdata, "错误A值", 1, 0),
            (Scripted::BadRcode, "SERVFAIL", 1, 0),
            (Scripted::WrongQname, "错误问题域", 1, 0),
            (Scripted::ShortJunk, "过短垃圾包", 1, 0),
        ] {
            let mut p = ScriptedProbe::new(vec![script, Scripted::Valid]);
            let ok = run_self_test_with_probe(
                &mut p,
                server,
                None,
                &no_cancel,
                SELF_TEST_TOTAL_BUDGET,
            )
            .unwrap_or_else(|e| panic!("{label}: 后续合法应答必须被接受: {e:?}"));
            assert_eq!(ok.attempts, 1, "{label}: 错包不得重启下一轮而挤掉同一尝试的合法应答");
            assert_eq!(p.requests.len(), 1, "{label}: 不得因错包额外发包");
            assert_eq!(ok.bad_packets, bad, "{label}: bad_packets");
            assert_eq!(ok.unrelated_packets, unrelated, "{label}: unrelated_packets");
            assert!(
                ok.elapsed_ms <= SELF_TEST_ATTEMPT_TIMEOUT.as_millis() as u64 + 100,
                "{label}: 错包不得重置/延长尝试窗口: {}ms",
                ok.elapsed_ms
            );
        }
    }

    #[test]
    fn self_test_validator_enforces_owner_format_and_expected_a() {
        let id = 0x5A5Au16;
        let req = build_self_test_query(id);
        let q = parse_dns_question(&req).unwrap();
        let good = build_self_test_response(&req, &q);
        assert!(validate_self_test_reply(id, &good).is_ok());
        // 头部格式/OpCode/TC/附加段异常与尾部垃圾全部拒绝。
        let mut bad = good.clone();
        bad[2] |= 0x08;
        assert!(validate_self_test_reply(id, &bad).is_err(), "非标准OpCode");
        let mut bad = good.clone();
        bad[2] |= 0x02;
        assert!(validate_self_test_reply(id, &bad).is_err(), "TC截断响应");
        let mut bad = good.clone();
        bad[8..10].copy_from_slice(&1u16.to_be_bytes());
        assert!(validate_self_test_reply(id, &bad).is_err(), "NSCOUNT非零");
        let mut bad = good.clone();
        bad.push(0);
        assert!(validate_self_test_reply(id, &bad).is_err(), "尾部未消费字节");
        let ans = q.question_end;
        let mut bad = good.clone();
        bad[ans + 2..ans + 4].copy_from_slice(&28u16.to_be_bytes());
        assert!(validate_self_test_reply(id, &bad).is_err(), "应答类型非A");
        // 构造未压缩的自定义报文：问题名相同但应答记录 owner 不是问题域时必须拒绝；合法 owner 则接受。
        fn enc_name(domain: &str) -> Vec<u8> {
            let mut v = Vec::new();
            for label in domain.split('.') {
                v.push(label.len() as u8);
                v.extend_from_slice(label.as_bytes());
            }
            v.push(0);
            v
        }
        let craft = |owner: &str| -> Vec<u8> {
            let mut pkt = Vec::new();
            pkt.extend_from_slice(&id.to_be_bytes());
            pkt.extend_from_slice(&[0x81, 0x80]);
            pkt.extend_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(&enc_name(SELF_TEST_DOMAIN));
            pkt.extend_from_slice(&[0, 1, 0, 1]);
            pkt.extend_from_slice(&enc_name(owner));
            pkt.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            pkt
        };
        let wrong_owner = craft("other.invalid");
        assert_eq!(
            validate_self_test_reply(id, &wrong_owner),
            Err("应答记录归属不属于问题域")
        );
        assert!(validate_self_test_reply(id, &craft(SELF_TEST_DOMAIN)).is_ok());
        let mut wrong_a = good.clone();
        let n = wrong_a.len();
        wrong_a[n - 4..].copy_from_slice(&[1, 2, 3, 4]);
        assert!(validate_self_test_reply(id, &wrong_a).is_err());
    }

    #[test]
    fn self_test_waits_for_late_listener_marker_and_classifies_listener_failures() {
        let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53530);
        let no_cancel = || false;
        // (1) 客户端先收到合法字节，监听线程 40ms 后才落 SENT_OK：必须等待并成功，不能误判也不能持锁。
        let lh = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        lh.shared.mark_receiving();
        let stop = Arc::new(AtomicBool::new(false));
        let ack = rc2_spawn_fake_listener_ack(
            Arc::clone(&lh.shared),
            49152,
            Duration::from_millis(40),
            true,
            Arc::clone(&stop),
        );
        let mut p = ScriptedProbe::new(vec![Scripted::Valid]);
        let started = Instant::now();
        let result = run_self_test_with_probe(
            &mut p,
            server,
            Some(&lh),
            &no_cancel,
            Duration::from_millis(900),
        );
        let wall = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        let _ = ack.join();
        let ok = result.expect("晚到的监听发送成功标记仍须被确认");
        assert_eq!(ok.attempts, 1);
        assert!(wall >= Duration::from_millis(35), "确实发生了标记晚于收包：{wall:?}");
        assert!(wall < Duration::from_millis(500), "不得为等待标记超时：{wall:?}");

        // (2) 监听线程观测到请求但 send_to 失败：即使客户端拿到貌似合法字节，也不得成功。
        let lh = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        lh.shared.mark_receiving();
        let stop = Arc::new(AtomicBool::new(false));
        let ack = rc2_spawn_fake_listener_ack(
            Arc::clone(&lh.shared),
            49152,
            Duration::from_millis(5),
            false,
            Arc::clone(&stop),
        );
        let mut p = ScriptedProbe::new(vec![Scripted::Valid]);
        let err = run_self_test_with_probe(
            &mut p,
            server,
            Some(&lh),
            &no_cancel,
            Duration::from_millis(800),
        )
        .unwrap_err();
        stop.store(true, Ordering::Relaxed);
        let _ = ack.join();
        assert_eq!(err.kind, SelfTestKind::ListenerSendFailed, "{err:?}");
        assert_eq!(err.kind_label(), "listener_send_failed");

        // (3) 客户端先收到合法字节，但发送成功标记在本次预算内一直未落定：不得冒充成功。
        let lh = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        lh.shared.mark_receiving();
        let stop = Arc::new(AtomicBool::new(false));
        let ack = rc2_spawn_fake_listener_ack(
            Arc::clone(&lh.shared),
            49152,
            Duration::from_millis(500),
            true,
            Arc::clone(&stop),
        );
        let mut p = ScriptedProbe::new(vec![Scripted::Valid]);
        let started = Instant::now();
        let err = run_self_test_with_probe(
            &mut p,
            server,
            Some(&lh),
            &no_cancel,
            Duration::from_millis(120),
        )
        .unwrap_err();
        let wall = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        let _ = ack.join();
        assert_eq!(err.kind, SelfTestKind::ListenerSendUnconfirmed, "{err:?}");
        assert_eq!(err.kind_label(), "listener_send_unconfirmed");
        assert!(wall < Duration::from_millis(450), "等待受总预算限制：{wall:?}");

        // (4) 监听侧每次都确认发送成功，但客户端窗口内始终无合法回包：分类 client_no_reply，4次后失败。
        let lh = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        lh.shared.mark_receiving();
        let stop = Arc::new(AtomicBool::new(false));
        let ack = rc2_spawn_fake_listener_ack(
            Arc::clone(&lh.shared),
            49152,
            Duration::ZERO,
            true,
            Arc::clone(&stop),
        );
        let mut p = ScriptedProbe::new(vec![]);
        let err = run_self_test_with_probe(
            &mut p,
            server,
            Some(&lh),
            &no_cancel,
            SELF_TEST_TOTAL_BUDGET,
        )
        .unwrap_err();
        stop.store(true, Ordering::Relaxed);
        let _ = ack.join();
        assert_eq!(err.kind, SelfTestKind::NoReply, "{err:?}");
        assert_eq!(err.kind_label(), "client_no_reply");
        assert_eq!(err.attempts, 4);
        assert_eq!(p.requests.len(), 4);
        assert_eq!(err.bad_packets, 0);
        assert_eq!(err.unrelated_packets, 0);
        assert!(err.elapsed_ms <= 1700);
    }

    #[test]
    fn self_test_thread_exit_and_budget_caps_respect_caller_deadline() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        // 实际监听线程进入接收循环后停止退出：实例状态必须为 EXITED，自检不得用已退出线程冒充就绪。
        let rules = Arc::new(DnsRuleSet::default());
        let up = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
        let (port, mut srv) =
            spawn_udp_dns_server(0, up, up, DnsBlockMode::ZeroIp, rules.clone(), false, DnsUpstreamProtocol::Udp, String::new()).unwrap();
        // spawn 返回只代表线程已创建；监听线程需要调度后才会发布 Receiving。
        let wait_until = Instant::now() + Duration::from_millis(300);
        while srv.listener.shared.state() == LISTENER_STARTING && Instant::now() < wait_until {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(srv.listener.shared.state(), LISTENER_RECEIVING);
        srv.stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = srv.listener_thread.take() {
            let _ = h.join();
        }
        for h in srv.worker_threads.drain(..) {
            let _ = h.join();
        }
        assert_eq!(srv.listener.shared.state(), LISTENER_EXITED);
        let started = Instant::now();
        let err = self_test_listener_instance(
            &srv.listener,
            port,
            &|| false,
            Instant::now() + SELF_TEST_TOTAL_BUDGET,
        )
        .unwrap_err();
        assert_eq!(err.kind, SelfTestKind::ThreadExited, "{err:?}");
        assert_eq!(err.attempts, 0);
        assert!(started.elapsed() < Duration::from_millis(200));

        // 传入更大预算（10s）也不得扩大自检上限：仍至多4次发包且在约1600ms内失败。
        let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53530);
        let mut p = ScriptedProbe::new(vec![]);
        let started = Instant::now();
        let err = run_self_test_with_probe(
            &mut p,
            server,
            None,
            &|| false,
            Duration::from_secs(10),
        )
        .unwrap_err();
        assert_eq!(err.attempts, 4);
        assert_eq!(p.requests.len(), 4);
        assert!(started.elapsed() < Duration::from_millis(2000));
        assert!(err.elapsed_ms <= 1700, "{}", err.elapsed_ms);

        // 调用方剩余仅120ms：自检不得按自己的1600ms预算继续跑。
        let lh = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        lh.shared.mark_receiving();
        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let silent_port = silent.local_addr().unwrap().port();
        let started = Instant::now();
        let deadline = started + Duration::from_millis(120);
        let err = self_test_listener_instance(&lh, silent_port, &|| false, deadline).unwrap_err();
        let wall = started.elapsed();
        assert_eq!(err.kind, SelfTestKind::BudgetExpired, "{err:?}");
        assert_eq!(err.kind_label(), "budget_exhausted");
        assert!(!err.detail.contains("已取消"), "预算到期不是用户取消：{err:?}");
        assert_eq!(err.attempts, 1, "预算只允许一次300ms上限内的实际发包：{err:?}");
        assert!(wall < Duration::from_millis(320), "不得绕开调用方剩余预算继续重试：{wall:?}");
        drop(silent);
    }
    #[test]
    fn bind_failure_classification_distinguishes_address_in_use_from_other_errors_without_brand_guess() {
        let in_use = std::io::Error::from_raw_os_error(10048);
        let c = classify_bind_error(53, &in_use);
        assert_eq!(c.kind, DnsListenErrorKind::AddressInUse);
        assert_eq!(c.kind.label(), "address_in_use");
        assert!(c.to_string().contains("address_in_use"));
        for forbidden in ["Clash", "Mihomo", "系统服务", "其他程序", "UU"] {
            assert!(!c.to_string().contains(forbidden), "不得猜测占用品牌/程序：{c}");
        }
        for (code, label) in [(10013, "access_denied"), (10049, "addr_not_available"), (5, "access_denied_win32")] {
            let other = classify_bind_error(53, &std::io::Error::from_raw_os_error(code));
            assert_eq!(other.kind, DnsListenErrorKind::OtherBind, "{label}");
            assert_eq!(other.kind.label(), "other_bind_error", "{label}");
            let msg = other.to_string();
            assert!(msg.contains("other_bind_error") && msg.contains("非地址占用"), "{label}: {msg}");
            assert!(!msg.contains("address_in_use") && !msg.contains("已被占用"), "{label}: {msg}");
            for forbidden in ["Clash", "Mihomo", "系统服务", "其他程序", "UU"] {
                assert!(!msg.contains(forbidden), "{label}: {msg}");
            }
        }
    }

    #[test]
    fn rc2_two_self_created_high_ports_conflict_never_preempts_or_writes_adapters() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        // 高端口 P：由测试自己长期持有的 UDP 套接字模拟已被占用的地址；绝不碰真实53或既有外部监听。
        let holder = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let occupied = holder.local_addr().unwrap();
        let _ = holder.set_read_timeout(Some(Duration::from_millis(300)));
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let up = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
        let hold_rx = |tag: &[u8]| {
            sender.send_to(tag, occupied).unwrap();
            let mut b = [0u8; 64];
            let (n, _) = holder.recv_from(&mut b).unwrap();
            assert_eq!(&b[..n], tag, "测试占位套接字必须仍是该高端口实际接收者（未被抢占）");
        };
        // ① 两个自建高端口套接字的第三方对照：第二个绑定者 spawn 必须识别为 address_in_use 并失败。
        let rules = Arc::new(DnsRuleSet::default());
        let err = match spawn_udp_dns_server(occupied.port(), up, up, DnsBlockMode::ZeroIp, Arc::clone(&rules), false, DnsUpstreamProtocol::Udp, String::new()) {
            Err(e) => e,
            Ok((_p, srv)) => {
                stop_runtime_server(srv);
                panic!("第二个启动者不得抢占已占用高端口");
            }
        };
        assert_eq!(err.kind, DnsListenErrorKind::AddressInUse);
        assert!(err.to_string().contains("address_in_use"), "{err}");
        hold_rx(b"holder-probe-1");
        assert!(!runtime_status().running, "失败的 spawn 不得留下运行实例");

        // ② 接管模式在自建占用端口绑定失败：不得写任何网卡/留备份/产生运行监听，报错不猜品牌。
        let dir = fresh_dir("rc2_bind_takeover");
        let b = FakeBackend::new(vec![fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"])]);
        let log = CaptureLog::default();
        let mut env = test_env(&b, &log, &dir);
        env.takeover_port = occupied.port();
        let mut cfg = base_cfg(true, 0);
        let err = start_or_reload_with(&mut cfg, &env, &|| false).unwrap_err();
        assert!(err.contains("address_in_use"), "{err}");
        assert!(log.contains("reason=address_in_use"), "原始阶段日志必须区分地址占用");
        assert!(!log.contains("Clash") && !log.contains("Mihomo") && !log.contains("UU"), "日志不得猜测品牌");
        assert!(b.apply_calls().is_empty(), "绑定失败不得写入任何网卡");
        assert_eq!(b.apply_count(), 0);
        assert!(!dir.join("dns_backup.json").exists(), "失败的接管不得遗留本轮备份");
        assert!(!runtime_status().running);
        hold_rx(b"holder-probe-2");
        let _ = std::fs::remove_dir_all(&dir);

        // ③ 已有一个自建 MemTide 高端口监听 A 在服务；第二个启动目标 B 由另一自建高端口占位失败后，A 不被抢占/停止。
        let dir2 = fresh_dir("rc2_bind_existing_listener");
        let b2 = FakeBackend::new(vec![fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"])]);
        let log2 = CaptureLog::default();
        let env2 = test_env(&b2, &log2, &dir2);
        let port_a = free_udp_port();
        let mut cfg_a = base_cfg(false, port_a);
        let msg = start_or_reload_with(&mut cfg_a, &env2, &|| false).expect("测试自建监听A应首次启动成功");
        assert!(msg.contains("仅监听"), "{msg}");
        assert_eq!(runtime_status().listen_port, port_a);
        let mut cfg_b = base_cfg(false, occupied.port());
        let err = start_or_reload_with(&mut cfg_b, &env2, &|| false).unwrap_err();
        assert!(err.contains("address_in_use"), "{err}");
        let st = runtime_status();
        assert!(st.running && !st.takeover_active && st.listen_port == port_a, "{st:?}");
        self_test_local_dns(port_a).expect("已有高端口监听A必须保持可服务");
        assert!(b2.apply_calls().is_empty(), "仅监听及失败启动均不得写网卡");
        assert!(!dir2.join("dns_backup.json").exists());
        hold_rx(b"holder-probe-3");
        stop_checked_with(&env2).expect("仅停止测试自建的 A 监听");
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn rc2_takeover_selects_only_confirmed_physical_nonvirtual_and_nonlocal_adapters() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("rc2_capability");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5"], &[]),
            // 以下设备故意起普通网卡名称/描述：必须由 OS 能力位而不是名称/品牌关键词排除。
            fake_adapter("{VIRT}", 21, "以太网 3", &["192.168.50.1"], &[]),
            fake_adapter("{MISS_HW}", 22, "以太网 4", &["192.168.60.1"], &[]),
            fake_adapter("{MISS_VIRT}", 23, "WLAN 2", &["192.168.61.1"], &[]),
            fake_adapter("{NONE}", 24, "Corporate Adapter", &["192.168.62.1"], &[]),
            fake_adapter("{CONTRADICT}", 25, "WLAN 3", &["192.168.63.1"], &[]),
            fake_adapter("{KW}", 26, "Mihomo", &["192.168.64.1"], &[]),
            fake_adapter("{DOWN}", 27, "以太网 5", &["192.168.65.1"], &[]),
        ]);
        b.mutate("{VIRT}", |a| {
            a.snap.hardware_interface = Some(false);
            a.snap.virtual_adapter = Some(true);
        });
        b.mutate("{MISS_HW}", |a| a.snap.hardware_interface = None);
        b.mutate("{MISS_VIRT}", |a| a.snap.virtual_adapter = None);
        b.mutate("{NONE}", |a| {
            a.snap.hardware_interface = None;
            a.snap.virtual_adapter = None;
        });
        b.mutate("{CONTRADICT}", |a| a.snap.virtual_adapter = Some(true));
        b.mutate("{KW}", |a| a.snap.description = "Generic Userspace Adapter".into());
        b.mutate("{DOWN}", |a| a.snap.is_up = false);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let mut cfg = base_cfg(true, 0);
        let msg = start_or_reload_with(&mut cfg, &env, &|| false).expect("只有明确物理非虚拟的普通以太网/无线应被接管");
        assert!(msg.contains("已接管 2 张"), "{msg}");
        let path = dir.join("dns_backup.json");
        let raw = std::fs::read_to_string(&path).unwrap();
        let bak: SystemDnsBackupFile = serde_json::from_str(&raw).unwrap();
        assert_eq!(bak.version, DNS_BACKUP_VERSION, "备份格式版本未改");
        let mut guids: Vec<String> = bak.adapters.iter().map(|a| a.guid.clone()).collect();
        guids.sort();
        assert_eq!(guids, vec!["{ETH".to_string() + "}", "{WLAN}".to_string()]);
        let calls = b.apply_calls();
        assert_eq!(calls.len(), 2, "仅普通以太网/无线各写一次");
        assert!(calls.iter().all(|(g, _)| g != "{VIRT}" && g != "{MISS_HW}" && g != "{MISS_VIRT}" && g != "{NONE}" && g != "{CONTRADICT}" && g != "{KW}" && g != "{DOWN}"));
        for g in ["{VIRT}", "{MISS_HW}", "{MISS_VIRT}", "{NONE}", "{CONTRADICT}", "{KW}", "{DOWN}"] {
            let a = b.adapter(g);
            assert_ne!(a.static_servers, vec!["127.0.0.1".to_string()], "{g} 不得被触碰");
        }
        assert!(dir.join("dns_backup.json").exists());
        stop_checked_with(&env).expect("仅恢复已接管的 ETH/WLAN");
        let restored_calls = b.apply_calls();
        assert_eq!(restored_calls.len(), 4, "停止仅恢复两张已接管网卡");
        assert!(b.adapter("{ETH}").static_servers.is_empty());
        assert_eq!(b.adapter("{WLAN}").static_servers, vec!["223.5.5.5".to_string()]);
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rc2_locally_managed_physical_adapter_blocks_new_takeover_without_writes() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("rc2_local_managed");
        let b = FakeBackend::new(vec![
            fake_adapter("{ETH}", 7, "以太网", &["127.0.0.1"], &[]),
            fake_adapter("{WLAN}", 12, "WLAN", &["223.5.5.5"], &[]),
        ]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let mut cfg = base_cfg(true, 0);
        let err = start_or_reload_with(&mut cfg, &env, &|| false).unwrap_err();
        assert!(err.contains("已指向 127.0.0.1") && err.contains("无法安全接管"), "{err}");
        assert!(b.apply_calls().is_empty(), "已有本地DNS归属但无可确认原始备份时不得接管任何网卡");
        assert_eq!(b.adapter("{WLAN}").static_servers, vec!["223.5.5.5".to_string()]);
        assert!(!dir.join("dns_backup.json").exists());
        assert!(!runtime_status().running);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rc2_restore_keeps_full_view_for_virtual_and_unknown_backup_entries() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("rc2_restore_full_view");
        let b = FakeBackend::new(vec![
            fake_adapter("{VIRT}", 21, "以太网 3", &["192.168.50.1"], &[]),
            fake_adapter("{UNKNOWN}", 22, "Corporate Adapter", &["192.168.60.1"], &[]),
            fake_adapter("{NORMAL}", 23, "以太网", &["192.168.1.1"], &[]),
        ]);
        b.mutate("{VIRT}", |a| {
            a.snap.hardware_interface = Some(false);
            a.snap.virtual_adapter = Some(true);
        });
        b.mutate("{UNKNOWN}", |a| {
            a.snap.hardware_interface = None;
            a.snap.virtual_adapter = None;
        });
        for g in ["{VIRT}", "{UNKNOWN}", "{NORMAL}"] {
            point_local(&b, g);
        }
        let bak = v2_backup(
            instance_token(),
            std::process::id(),
            99,
            vec![
                entry_static("{VIRT}", 21, "以太网 3", &["192.168.50.1"]),
                entry_static("{UNKNOWN}", 22, "Corporate Adapter", &["192.168.60.1"]),
                entry_static("{NORMAL}", 23, "以太网", &["192.168.1.1"]),
            ],
        );
        let path = dir.join("dns_backup.json");
        save_backup_to_path(&path, &bak).unwrap();
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let r = emergency_restore_with(&env).unwrap();
        assert_eq!(r, DnsRestoreReport { restored: 3, failed: 0, pending_backup: false });
        assert_eq!(b.adapter("{VIRT}").static_servers, vec!["192.168.50.1".to_string()]);
        assert_eq!(b.adapter("{UNKNOWN}").static_servers, vec!["192.168.60.1".to_string()]);
        assert_eq!(b.adapter("{NORMAL}").static_servers, vec!["192.168.1.1".to_string()]);
        assert_eq!(b.adapter("{VIRT}").hardware_interface, Some(false), "恢复不改网卡能力信息/归属");
        assert_eq!(b.apply_calls().len(), 3, "新增接管过滤不得隐藏恢复所需的原快照条目");
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn rc2_real_cold_start_healthy_hot_reload_and_rebuild_use_instance_selftest() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("rc2_rebuild_real");
        let b = FakeBackend::new(vec![]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let port = free_udp_port();
        let mut cfg = base_cfg(false, port);
        // 冷启动：真实监听线程 + 真实实例自检通过。
        let msg = start_or_reload_with(&mut cfg, &env, &|| false).expect("冷启动应通过真实自检");
        assert!(msg.contains("仅监听"), "{msg}");
        assert_eq!(runtime_status().listen_port, port);
        let (old_id, old_state) = {
            let rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
            let srv = rt.as_ref().unwrap();
            (srv.listener.shared.instance_id, srv.listener.shared.state())
        };
        assert_eq!(old_state, LISTENER_RECEIVING);
        // 健康热重载：同端口、同一实例，真实自检通过后原地替换规则。
        cfg.user_rules.push("||hot-real.example.test^".into());
        let msg = start_or_reload_with(&mut cfg, &env, &|| false).expect("健康热重载应通过原实例自检");
        assert!(msg.contains("热重载"), "{msg}");
        assert!(!msg.contains("重启"), "健康热重载不应重建监听：{msg}");
        let same_id = {
            let rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
            rt.as_ref().unwrap().listener.shared.instance_id
        };
        assert_eq!(same_id, old_id);
        assert_eq!(runtime_status().loaded_raw_rules, 2);
        // 重建：仅把旧实例标记为已退出（线程仍活跃，由恢复流程停止并回收）；新实例必须重新绑定同端口并通过自己的真实自检。
        {
            let rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
            rt.as_ref().unwrap().listener.shared.mark_exited();
        }
        cfg.user_rules.push("||rebuilt-real.example.test^".into());
        let msg = start_or_reload_with(&mut cfg, &env, &|| false).expect("重建应真实成功而非用伪造override");
        assert!(msg.contains("已重启仅监听"), "{msg}");
        let st = runtime_status();
        assert!(st.running && !st.takeover_active && st.listen_port == port, "{st:?}");
        let (new_id, new_state) = {
            let rt = runtime_cell().lock().unwrap_or_else(|e| e.into_inner());
            let srv = rt.as_ref().unwrap();
            (srv.listener.shared.instance_id, srv.listener.shared.state())
        };
        assert_ne!(new_id, old_id, "重建必须是新监听实例");
        assert_eq!(new_state, LISTENER_RECEIVING);
        self_test_local_dns(port).expect("重建后的同端口真实监听应可服务");
        assert!(b.apply_calls().is_empty(), "仅监听冷启动/热重载/重建均不得写网卡");
        assert!(!dir.join("dns_backup.json").exists());
        assert!(log.contains("dns stage=hot_reload result=ok"));
        assert!(log.contains("dns stage=hot_reload_restart result=ok"));
        let lines = log.lines.lock().unwrap().clone();
        let ok_lines: Vec<&String> = lines.iter().filter(|l| l.contains("dns stage=self_test") && l.contains("result=ok")).collect();
        assert_eq!(ok_lines.len(), 3, "冷启动、健康热重载、真实重建各有一条自检成功日志：{lines:?}");
        for l in ok_lines {
            assert!(l.contains("attempts=") && l.contains("elapsed_ms=") && l.contains("bad_pkts=") && l.contains("unrelated_pkts="), "成功日志缺计数：{l}");
            assert!(l.contains("bad_pkts=0") && l.contains("unrelated_pkts=0"), "本次真实健康路径无错包/无关包：{l}");
            assert!(!l.contains("hot-real.example.test") && !l.contains("rebuilt-real.example.test") && !l.contains("127.0.0.1"), "成功日志不得泄露用户域名或地址：{l}");
        }
        stop_checked_with(&env).expect("停止应成功回收监听与转发线程");
        assert!(!runtime_status().running);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn rc2_spawn_upstream_responder(
        answer: [u8; 4],
        delay: Duration,
        hits: Arc<AtomicU32>,
        stop: Arc<AtomicBool>,
    ) -> (SocketAddr, JoinHandle<()>) {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = sock.local_addr().unwrap();
        let _ = sock.set_read_timeout(Some(Duration::from_millis(40)));
        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            while !stop.load(Ordering::Relaxed) {
                match sock.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        if let Some(q) = parse_dns_question(&buf[..n]) {
                            hits.fetch_add(1, Ordering::SeqCst);
                            if !delay.is_zero() {
                                std::thread::sleep(delay);
                            }
                            let mut resp = build_blocked_response(&buf[..n], &q, DnsBlockMode::ZeroIp);
                            let l = resp.len();
                            resp[l - 4..].copy_from_slice(&answer);
                            let _ = sock.send_to(&resp, peer);
                        }
                    }
                    Err(_) => continue,
                }
            }
        });
        (addr, h)
    }

    #[test]
    fn upstream_reply_matcher_requires_txid_question_and_response_bit() {
        let req = make_query_pkt(0x1234, "corr.example.test", 1);
        let q = parse_dns_question(&req).unwrap();
        let upstream_id = 0xBEEFu16;
        let mut resp = build_blocked_response(&req, &q, DnsBlockMode::ZeroIp);
        resp[0..2].copy_from_slice(&upstream_id.to_be_bytes());
        assert!(upstream_reply_matches_query(&resp, &q, upstream_id));
        let mut bad_id = resp.clone();
        bad_id[0] ^= 0xFF;
        assert!(!upstream_reply_matches_query(&bad_id, &q, upstream_id), "事务ID不符");
        let mut bad_qname = resp.clone();
        bad_qname[13] = b'x';
        assert!(!upstream_reply_matches_query(&bad_qname, &q, upstream_id), "问题域不符");
        let mut bad_qtype = resp.clone();
        bad_qtype[q.question_end - 4..q.question_end - 2].copy_from_slice(&28u16.to_be_bytes());
        assert!(!upstream_reply_matches_query(&bad_qtype, &q, upstream_id), "问题类型不符");
        let mut not_response = resp.clone();
        not_response[2] &= 0x7F;
        assert!(!upstream_reply_matches_query(&not_response, &q, upstream_id), "QR必须为响应");
        assert!(!upstream_reply_matches_query(&resp[..11], &q, upstream_id), "过短");
    }

    #[test]
    fn rc2_forward_ignores_late_primary_reply_during_fallback_and_caches_fallback_answer() {
        let stop = Arc::new(AtomicBool::new(false));
        let primary_hits = Arc::new(AtomicU32::new(0));
        let fallback_hits = Arc::new(AtomicU32::new(0));
        // 主上游在1800ms单目标超时之后（1850ms）才回1.2.3.4；备用上游300ms回2.2.2.2。旧实现会把迟到的主回包当作备用回包。
        let (primary, ph) = rc2_spawn_upstream_responder(
            [1, 2, 3, 4],
            Duration::from_millis(1850),
            Arc::clone(&primary_hits),
            Arc::clone(&stop),
        );
        let (fallback, fh) = rc2_spawn_upstream_responder(
            [2, 2, 2, 2],
            Duration::from_millis(300),
            Arc::clone(&fallback_hits),
            Arc::clone(&stop),
        );
        let rules = Arc::new(DnsRuleSet::default());
        let (port, srv) = spawn_udp_dns_server(0, primary, fallback, DnsBlockMode::ZeroIp, rules, false, DnsUpstreamProtocol::Udp, String::new()).unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let _ = client.set_read_timeout(Some(Duration::from_secs(6)));
        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let mut rbuf = [0u8; 512];
        let started = Instant::now();
        let q = make_query_pkt(0x2222, "late.example.test", 1);
        client.send_to(&q, srv_addr).unwrap();
        let (n, from) = client.recv_from(&mut rbuf).unwrap();
        let elapsed = started.elapsed();
        assert_eq!(from, srv_addr);
        assert_eq!(&rbuf[0..2], &[0x22, 0x22], "还原客户端事务ID");
        assert_eq!(&rbuf[n - 4..n], &[2, 2, 2, 2], "迟到主回包不得冒充备用目标回包/被缓存");
        assert!(elapsed >= Duration::from_millis(1950), "必须等备用回包而不是约1850ms接受迟到主包：{elapsed:?}");
        assert!(elapsed < Duration::from_millis(3500), "转发超时有界：{elapsed:?}");
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
        assert_eq!(fallback_hits.load(Ordering::SeqCst), 1);
        // 第二次同域查询命中已核验的备用回包缓存，ID改成新客户端事务ID且不再打任何上游。
        let q2 = make_query_pkt(0x3333, "late.example.test", 1);
        client.send_to(&q2, srv_addr).unwrap();
        let (n2, _) = client.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[0..2], &[0x33, 0x33]);
        assert_eq!(&rbuf[n2 - 4..n2], &[2, 2, 2, 2]);
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1, "缓存命中不得再打主上游");
        assert_eq!(fallback_hits.load(Ordering::SeqCst), 1, "缓存命中不得再打备用上游");
        stop_runtime_server(srv);
        stop.store(true, Ordering::SeqCst);
        let _ = ph.join();
        let _ = fh.join();
    }

    #[test]
    fn rc2_forward_uses_unique_upstream_txid_and_ignores_previous_job_late_reply() {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicU32::new(0));
        let seen_ids: Arc<Mutex<Vec<[u8; 2]>>> = Arc::new(Mutex::new(Vec::new()));
        let primary_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let primary_addr = primary_sock.local_addr().unwrap();
        let _ = primary_sock.set_read_timeout(Some(Duration::from_millis(10)));
        let silent_fb = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fb_addr = silent_fb.local_addr().unwrap();
        let hits_c = Arc::clone(&hits);
        let stop_c = Arc::clone(&stop_flag);
        let seen_c = Arc::clone(&seen_ids);
        let ph = std::thread::spawn(move || {
            let make_reply = |pkt: &[u8], answer: [u8; 4]| -> Vec<u8> {
                let q = parse_dns_question(pkt).unwrap();
                let mut r = build_blocked_response(pkt, &q, DnsBlockMode::ZeroIp);
                let l = r.len();
                r[l - 4..].copy_from_slice(&answer);
                r
            };
            let mut buf = [0u8; 1024];
            let mut first: Option<(Vec<u8>, SocketAddr)> = None;
            let mut second: Option<(Vec<u8>, SocketAddr)> = None;
            let mut late1_sent = false;
            let mut last_reply2_at: Option<Instant> = None;
            let mut reply2_sent_count = 0u32;
            // 用 stop_c 而非“发完一次就退出”控制 mock 生命周期：mock 套接字在任务2完成前始终保活。
            while !stop_c.load(Ordering::Relaxed) {
                if let Ok((n, peer)) = primary_sock.recv_from(&mut buf)
                    && parse_dns_question(&buf[..n]).is_some()
                {
                    hits_c.fetch_add(1, Ordering::SeqCst);
                    let pkt = buf[..n].to_vec();
                    seen_c.lock().unwrap().push([pkt[0], pkt[1]]);
                    if first.is_none() {
                        first = Some((pkt, peer));
                    } else if second.is_none() {
                        second = Some((pkt, peer));
                    }
                }
                // 纯事件驱动锚点：任务2查询已到达上游（worker 正在等待主上游回包），再注入任务1迟到回包，
                // 不再使用与任务1 2*1800ms 超时赛程硬编码绑定的 t0+4000/4030ms 绝对时刻。
                if !late1_sent
                    && let Some((ref pkt2, peer2)) = second
                {
                    std::thread::sleep(Duration::from_millis(60));
                    if stop_c.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Some((ref pkt1, peer1)) = first {
                        let late1 = make_reply(pkt1, [1, 2, 3, 4]);
                        // 迟到包同时发往任务2当前上游套接字 peer2 与任务1旧 peer1（若不同），确保迟到包
                        // 必然在任务2正在等待期间真实到达其上游监听套接字，且仅靠上游 TXID 区分而必须被拒。
                        let _ = primary_sock.send_to(&late1, peer2);
                        if peer1 != peer2 {
                            let _ = primary_sock.send_to(&late1, peer1);
                        }
                        std::thread::sleep(Duration::from_millis(40));
                        if stop_c.load(Ordering::Relaxed) {
                            break;
                        }
                        let _ = primary_sock.send_to(&make_reply(pkt2, [3, 3, 3, 3]), peer2);
                        late1_sent = true;
                        last_reply2_at = Some(Instant::now());
                        reply2_sent_count = 1;
                    }
                } else if late1_sent
                    && reply2_sent_count < 6
                    && let Some(sent_at) = last_reply2_at
                    && sent_at.elapsed() >= Duration::from_millis(120)
                    && let Some((ref pkt2, peer2)) = second
                {
                    // 有界重发任务2正确应答（属于响应不是新查询，不增加 hits/seen_ids），防单次回环丢包；
                    // 主线程收到正确任务2应答后立即置 stop_c，本循环在毫秒级退出，不影响断言或 wall time。
                    let _ = primary_sock.send_to(&make_reply(pkt2, [3, 3, 3, 3]), peer2);
                    last_reply2_at = Some(Instant::now());
                    reply2_sent_count += 1;
                }
            }
        });
        let rules = Arc::new(DnsRuleSet::default());
        let (port, srv) = spawn_udp_dns_server(0, primary_addr, fb_addr, DnsBlockMode::ZeroIp, rules, false, DnsUpstreamProtocol::Udp, String::new()).unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let _ = client.set_read_timeout(Some(Duration::from_secs(8)));
        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let mut rbuf = [0u8; 512];
        // 任务1：主/备都超时 -> 有界 SERVFAIL；主上游在之后才送任务1迟到应答。
        let q = make_query_pkt(0x4444, "jitter.example.test", 1);
        let t_start = Instant::now();
        client.send_to(&q, srv_addr).unwrap();
        let (n1, _) = client.recv_from(&mut rbuf).unwrap();
        let first_elapsed = t_start.elapsed();
        assert_eq!((rbuf[3] & 0x0F), 2, "两个目标都超时应返回SERVFAIL");
        assert_eq!(n1, 12 + q.len() - 12, "SERVFAIL应保留问题段");
        assert!(first_elapsed >= Duration::from_millis(3300) && first_elapsed < Duration::from_millis(5200), "转发超时必须有界：{first_elapsed:?}");
        // 任务2：客户端故意复用同一事务ID与同一问题；任务1的迟到主回包在任务2等待期间到达，不得被当成本次事务/写缓存。
        client.send_to(&q, srv_addr).unwrap();
        let (n2, _) = client.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[0..2], &[0x44, 0x44], "还原客户端复用的事务ID");
        assert_eq!(&rbuf[n2 - 4..n2], &[3, 3, 3, 3], "必须接受任务2自己的回包，而不是任务1迟到回包");
        stop_flag.store(true, Ordering::SeqCst);
        stop_runtime_server(srv);
        let _ = ph.join();
        drop(silent_fb);
        let seen = seen_ids.lock().unwrap().clone();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(seen.len(), 2);
        assert_ne!(seen[0], seen[1], "每个上游任务必须使用本次唯一事务ID，即使客户端复用原ID");
        assert_ne!(seen[0], [0x44, 0x44], "上游事务ID不得直接沿用客户端ID");
        assert_ne!(seen[1], [0x44, 0x44], "任务2上游事务ID同样不得直接沿用客户端ID");
    }
    #[test]
    fn adapter_json_parser_maps_capabilities_and_missing_info_fails_closed() {
        let raw = r#"[
            {"guid":"{ETH}","if_index":7,"name":"以太网","desc":"Realtek PCIe","is_up":true,"static_ns":"","servers":["10.0.0.1"],"hardware":true,"virtual":false},
            {"guid":"{WLAN}","if_index":12,"name":"WLAN","desc":"Intel Wi-Fi","is_up":true,"static_ns":"","servers":["10.0.0.2"],"hardware":true,"virtual":false},
            {"guid":"{VIRT}","if_index":21,"name":"以太网 3","desc":"Generic Adapter","is_up":true,"static_ns":"","servers":["10.0.0.3"],"hardware":false,"virtual":true},
            {"guid":"{MISS_HW}","if_index":22,"name":"以太网 4","desc":"Unknown Device","is_up":true,"static_ns":"","servers":["10.0.0.4"],"virtual":false},
            {"guid":"{NULL_VIRT}","if_index":23,"name":"WLAN 2","desc":"Unknown Device","is_up":true,"static_ns":"","servers":["10.0.0.5"],"hardware":true,"virtual":null},
            {"guid":"{NONE}","if_index":24,"name":"Corporate Adapter","desc":"Unknown Device","is_up":true,"static_ns":"","servers":["10.0.0.6"],"hardware":null,"virtual":null},
            {"guid":"{WRONG_TYPE}","if_index":25,"name":"以太网 5","desc":"Unknown Device","is_up":true,"static_ns":"","servers":["10.0.0.7"],"hardware":"true","virtual":false}
        ]"#;
        let snaps = parse_adapter_snapshots_json(raw).expect("合法JSON应解析，未知能力字段不得导致panic");
        assert_eq!(snaps.len(), 7);
        for idx in [0usize, 1] {
            assert_eq!(snaps[idx].hardware_interface, Some(true));
            assert_eq!(snaps[idx].virtual_adapter, Some(false));
            assert!(snaps[idx].is_confirmed_physical_nonvirtual(), "普通以太网/无线明确能力位应合格");
        }
        assert_eq!(snaps[2].hardware_interface, Some(false));
        assert_eq!(snaps[2].virtual_adapter, Some(true));
        assert!(!snaps[2].is_confirmed_physical_nonvirtual(), "未知虚拟设备按能力拒绝，哪怕名字叫以太网");
        for idx in [3usize, 4, 5, 6] {
            assert!(!snaps[idx].is_confirmed_physical_nonvirtual(), "能力缺失/null/类型不符必须 fail-closed：{}", snaps[idx].name);
        }
        assert_eq!(snaps[3].hardware_interface, None);
        assert_eq!(snaps[4].virtual_adapter, None);
        assert_eq!(snaps[5].hardware_interface, None);
        assert_eq!(snaps[5].virtual_adapter, None);
        assert_eq!(snaps[6].hardware_interface, None, "字符串不当作布尔 true");
        // 恢复快照全量保留：解析层不因能力不合资格丢弃任何设备或其 DNS 原始值。
        assert_eq!(snaps[3].servers, vec!["10.0.0.4".to_string()]);
        assert_eq!(snaps[3].guid, "{MISS_HW}");
        assert_eq!(snaps[2].static_servers.len(), 0);
    }
    // ── r1 针对性修前反例（第一版 fdae36c2 可编译/可运行；不引用 r1 新增类型） ─────────
    /// 模拟阻塞 recv 超过入口预算后才返回：期间监听线程已真实认领并成功落标记。
    struct R1SlowValidProbe {
        shared: Arc<ListenerShared>,
        peer_port: u16,
        last_request: Vec<u8>,
        target: Option<SocketAddr>,
    }

    impl SelfTestProbe for R1SlowValidProbe {
        fn local_addr(&self) -> Result<SocketAddr, String> {
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.peer_port))
        }
        fn send(&mut self, request: &[u8], target: SocketAddr) -> Result<(), String> {
            self.last_request = request.to_vec();
            self.target = Some(target);
            Ok(())
        }
        fn recv(&mut self, _timeout: Duration) -> Result<Option<ProbeReply>, String> {
            let q = parse_dns_question(&self.last_request).unwrap();
            let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.peer_port);
            if let Some(idx) = self.shared.claim_probe(q.id, peer) {
                self.shared.finish_probe(idx, true);
            }
            // 明确晚于80ms入口预算（约+140ms），不依赖119ms边界抖动。
            std::thread::sleep(Duration::from_millis(140));
            let resp = build_self_test_response(&self.last_request, &q);
            Ok(Some(ProbeReply { from: self.target.unwrap(), bytes: resp }))
        }
    }

    #[test]
    fn r1_repro_blocking_recv_returning_after_deadline_must_not_succeed() {
        let lh = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        lh.shared.mark_receiving();
        let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53530);
        let mut p = R1SlowValidProbe {
            shared: Arc::clone(&lh.shared),
            peer_port: 49153,
            last_request: Vec::new(),
            target: None,
        };
        let started = Instant::now();
        let result = run_self_test_with_probe(
            &mut p,
            server,
            Some(&lh),
            &|| false,
            Duration::from_millis(80),
        );
        let wall = started.elapsed();
        let err = result.expect_err(&format!(
            "阻塞 recv 在入口预算80ms之后约{:?}才返回合法字节+SENT_OK，绝不能成功",
            wall
        ));
        assert_eq!(err.kind, SelfTestKind::BudgetExpired, "{err:?}");
        assert_eq!(err.kind_label(), "budget_exhausted");
        assert!(!err.detail.contains("已取消"), "截止不是用户取消：{err:?}");
        assert!(wall >= Duration::from_millis(130), "阻塞确已明显越过80ms预算：{wall:?}");
    }

    #[test]
    fn r1_repro_success_log_includes_selftest_counts_without_user_domain() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r1_success_log");
        let b = FakeBackend::new(vec![]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let port = free_udp_port();
        let mut cfg = base_cfg(false, port);
        cfg.user_rules.push("||r1-private-user-query.example^".into());
        let msg = start_or_reload_with(&mut cfg, &env, &|| false).expect("真实回环冷启动应成功");
        assert!(msg.contains("仅监听"), "{msg}");
        let lines = log.lines.lock().unwrap().clone();
        assert!(
            lines.iter().any(|l| l.contains("dns stage=self_test") && l.contains("result=ok") && l.contains("attempts=") && l.contains("elapsed_ms=") && l.contains("bad_pkts=") && l.contains("unrelated_pkts=")),
            "成功日志必须保留脱敏的尝试次数/耗时/错包/无关包计数：{lines:?}"
        );
        assert!(!lines.iter().any(|l| l.contains("r1-private-user-query")), "成功日志不得泄露用户查询域名：{lines:?}");
        stop_checked_with(&env).unwrap();
        // 生产成功分支必须实际消费返回的 SelfTestSuccess 四项统计，而不是只打印硬编码/零值。
        let log2 = CaptureLog::default();
        let ok_override = |_p: u16| {
            Ok(SelfTestSuccess { attempts: 2, elapsed_ms: 7, bad_packets: 3, unrelated_packets: 4 })
        };
        let mut env_stats = test_env(&b, &log2, &dir);
        env_stats.selftest_override = Some(&ok_override);
        let port2 = free_udp_port();
        let mut cfg2 = base_cfg(false, port2);
        let msg = start_or_reload_with(&mut cfg2, &env_stats, &|| false).expect("成功日志注入统计应沿真实成功分支输出");
        assert!(msg.contains("仅监听"), "{msg}");
        let lines2 = log2.lines.lock().unwrap().clone();
        assert!(
            lines2.iter().any(|l| l.contains("dns stage=self_test") && l.contains("result=ok") && l.contains("attempts=2") && l.contains("elapsed_ms=7") && l.contains("bad_pkts=3") && l.contains("unrelated_pkts=4")),
            "成功分支必须原样记录 SelfTestSuccess 的次数/耗时/错包/无关包：{lines2:?}"
        );
        assert!(!lines2.iter().any(|l| l.contains("r1-private-user-query")), "{lines2:?}");
        stop_checked_with(&env_stats).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
    // ── r1 可控时钟/明确过期输入/零认领真回环/成功统计绑定 ────────────────────────
    struct R1ManualClock {
        base: Instant,
        now_ms: AtomicU64,
    }

    impl R1ManualClock {
        fn new() -> Arc<Self> {
            Arc::new(Self { base: Instant::now(), now_ms: AtomicU64::new(0) })
        }
        fn advance_ms(&self, ms: u64) {
            self.now_ms.fetch_add(ms, Ordering::SeqCst);
        }
    }

    impl SelfTestClock for R1ManualClock {
        fn now(&self) -> Instant {
            self.base + Duration::from_millis(self.now_ms.load(Ordering::SeqCst))
        }
        fn sleep(&self, _duration: Duration) {
            // 手动时钟的睡眠不自动推进时间：测试通过 probe/factory 钩子明确推进，避免毫秒边界抖动。
            std::thread::sleep(Duration::from_micros(50));
        }
    }

    struct R1StepClock {
        base: Instant,
        calls: AtomicU32,
        schedule_ms: Vec<u64>,
    }

    impl R1StepClock {
        fn new(base: Instant, schedule_ms: Vec<u64>) -> Self {
            Self { base, calls: AtomicU32::new(0), schedule_ms }
        }
    }

    impl SelfTestClock for R1StepClock {
        fn now(&self) -> Instant {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst) as usize;
            let ms = self.schedule_ms.get(idx).copied().unwrap_or_else(|| *self.schedule_ms.last().unwrap_or(&0));
            self.base + Duration::from_millis(ms)
        }
        fn sleep(&self, _duration: Duration) {
            std::thread::yield_now();
        }
    }

    #[derive(Clone, Copy)]
    enum R1ClockProbeMode {
        SendReturnsAfterDeadline,
        RecvNoneReturnsAfterDeadline,
        RecvValidReturnsAfterDeadline,
    }

    struct R1ClockProbe {
        clock: Arc<R1ManualClock>,
        mode: R1ClockProbeMode,
        last_request: Vec<u8>,
        target: Option<SocketAddr>,
    }

    impl SelfTestProbe for R1ClockProbe {
        fn local_addr(&self) -> Result<SocketAddr, String> {
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 49154))
        }
        fn send(&mut self, request: &[u8], target: SocketAddr) -> Result<(), String> {
            self.last_request = request.to_vec();
            self.target = Some(target);
            if matches!(self.mode, R1ClockProbeMode::SendReturnsAfterDeadline) {
                self.clock.advance_ms(200);
            }
            Ok(())
        }
        fn recv(&mut self, _timeout: Duration) -> Result<Option<ProbeReply>, String> {
            match self.mode {
                R1ClockProbeMode::SendReturnsAfterDeadline => Ok(None),
                R1ClockProbeMode::RecvNoneReturnsAfterDeadline => {
                    self.clock.advance_ms(200);
                    Ok(None)
                }
                R1ClockProbeMode::RecvValidReturnsAfterDeadline => {
                    self.clock.advance_ms(200);
                    let q = parse_dns_question(&self.last_request).unwrap();
                    let resp = build_self_test_response(&self.last_request, &q);
                    Ok(Some(ProbeReply { from: self.target.unwrap(), bytes: resp }))
                }
            }
        }
    }

    #[test]
    fn r1_controlled_clock_blocking_send_or_recv_returning_after_deadline_must_fail_as_budget_expired() {
        let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53530);
        for (mode, label) in [
            (R1ClockProbeMode::SendReturnsAfterDeadline, "阻塞 send 返回后"),
            (R1ClockProbeMode::RecvNoneReturnsAfterDeadline, "阻塞 recv 超时返回后"),
            (R1ClockProbeMode::RecvValidReturnsAfterDeadline, "阻塞 recv 返回合法字节后"),
        ] {
            let clock = R1ManualClock::new();
            let started = clock.now();
            let deadline = started + Duration::from_millis(100);
            let mut p = R1ClockProbe { clock: Arc::clone(&clock), mode, last_request: Vec::new(), target: None };
            let err = run_self_test_until(&mut p, server, None, &|| false, started, deadline, &*clock)
                .unwrap_err();
            assert_eq!(err.kind, SelfTestKind::BudgetExpired, "{label}: {err:?}");
            assert_eq!(err.kind_label(), "budget_exhausted", "{label}");
            assert!(!err.detail.contains("已取消"), "{label}: 截止不得记为用户取消：{err:?}");
            assert_eq!(err.attempts, 1, "{label}: 截止后不得重试再发包");
            assert_eq!(p.last_request.len(), build_self_test_query(1).len(), "{label}: 只允许截止前发起的那一次 send");
        }
    }

    #[test]
    fn r1_controlled_clock_real_user_cancel_stays_cancelled_and_sends_nothing() {
        let clock = R1ManualClock::new();
        let started = clock.now();
        let deadline = started + Duration::from_millis(100);
        let mut p = ScriptedProbe::new(vec![Scripted::Valid]);
        let err = run_self_test_until(
            &mut p,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53530),
            None,
            &|| true,
            started,
            deadline,
            &*clock,
        )
        .unwrap_err();
        assert_eq!(err.kind, SelfTestKind::Cancelled, "{err:?}");
        assert_eq!(err.kind_label(), "cancelled");
        assert!(err.detail.contains("已取消"));
        assert_eq!(err.attempts, 0);
        assert!(p.requests.is_empty(), "真实用户取消也不得发包");
    }

    #[test]
    fn r1_entry_deadline_fixed_before_probe_creation_caps_socket_setup_and_respects_caller_deadline() {
        let lh = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        lh.shared.mark_receiving();
        // 1) 入口时刻已等于调用方截止：未创建探针套接字、未发包，明确 BudgetExpired，不是用户取消。
        let clock = R1ManualClock::new();
        let start = clock.now();
        let created = Arc::new(AtomicBool::new(false));
        let created_c = Arc::clone(&created);
        let err = self_test_listener_instance_with(
            &lh, 53530, &|| false, start, &*clock,
            move || {
                created_c.store(true, Ordering::SeqCst);
                Ok(ScriptedProbe::new(vec![Scripted::Valid]))
            },
        )
        .unwrap_err();
        assert_eq!(err.kind, SelfTestKind::BudgetExpired, "{err:?}");
        assert_eq!(err.attempts, 0);
        assert!(!created.load(Ordering::SeqCst), "明确过期输入不得再创建探针套接字");
        assert!(err.detail.contains("未创建探针套接字"));
        assert!(!err.detail.contains("已取消"));
        // 2) 调用方原截止只剩100ms；创建探针套接字（时钟受控推进150ms）计入同一截止 -> 截止在发包前已到。
        let clock = R1ManualClock::new();
        let start = clock.now();
        let caller_deadline = start + Duration::from_millis(100);
        let clock_c = Arc::clone(&clock);
        let err = self_test_listener_instance_with(
            &lh, 53530, &|| false, caller_deadline, &*clock,
            move || {
                clock_c.advance_ms(150); // 模拟 bind/分配/调度耗时，不再重新起算预算
                Ok(ScriptedProbe::new(vec![Scripted::Valid]))
            },
        )
        .unwrap_err();
        assert_eq!(err.kind, SelfTestKind::BudgetExpired, "{err:?}");
        assert_eq!(err.kind_label(), "budget_exhausted");
        assert_eq!(err.attempts, 0, "创建阶段越过截止后不得发起探针 send");
        assert!(!err.detail.contains("已取消"));
        // 3) 调用方原截止很宽(5000ms)时仍受入口+1600ms硬上限约束；创建耗时1700ms已超过窗口，不得再发探针。
        let clock = R1ManualClock::new();
        let start = clock.now();
        let caller_deadline = start + Duration::from_millis(5000);
        let clock_c = Arc::clone(&clock);
        let err = self_test_listener_instance_with(
            &lh, 53530, &|| false, caller_deadline, &*clock,
            move || {
                clock_c.advance_ms(1700); // 入口+1600ms硬上限包含建 socket 前/后耗时，不重算为 1700+1600
                Ok(ScriptedProbe::new(vec![Scripted::Valid]))
            },
        )
        .unwrap_err();
        assert_eq!(err.kind, SelfTestKind::BudgetExpired, "{err:?}");
        assert_eq!(err.attempts, 0, "不得在超过入口+1600ms后再发探针");
        assert!(!err.detail.contains("已取消"));
    }

    #[test]
    fn r1_wait_listener_marker_controlled_clock_rejects_late_marker_zero_claim_and_unconfirmed() {
        let base = Instant::now();
        let deadline = base + Duration::from_millis(100);
        let peer_port = 49152u16;
        let no_cancel = || false;
        fn prepare(lh: &ListenerHandle, id: u16, claimed: bool, finished_ok: bool) -> usize {
            lh.shared.reset_probe_slots();
            let idx = lh.shared.arm_probe(id, 49152).unwrap();
            lh.shared.mark_probe_sent(idx);
            if claimed {
                let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 49152);
                assert_eq!(lh.shared.claim_probe(id, peer), Some(idx));
                if finished_ok {
                    lh.shared.finish_probe(idx, true);
                }
            }
            idx
        }
        let _ = peer_port;
        // 正常：截止前读取到 SENT_OK 且 Receiving -> Confirmed。
        let lh = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        lh.shared.mark_receiving();
        let idx = prepare(&lh, 0x1101, true, true);
        let clock = R1StepClock::new(base, vec![0, 0]);
        assert_eq!(wait_listener_send_marker(&lh, idx, &no_cancel, deadline, &clock), ProbeMarkerWait::Confirmed);
        // 标记读取前未到截止，读取 SENT_OK 后同一时钟步进已到/越过截止 -> BudgetExpired，不得确认成功。
        let lh = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        lh.shared.mark_receiving();
        let idx = prepare(&lh, 0x1102, true, true);
        let clock = R1StepClock::new(base, vec![0, 100]);
        assert_eq!(wait_listener_send_marker(&lh, idx, &no_cancel, deadline, &clock), ProbeMarkerWait::BudgetExpired);
        // 已认领(SENT_OK)但读标记时已到截止（迟到成功标记） -> BudgetExpired，不计成功。
        let lh = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        lh.shared.mark_receiving();
        let idx = prepare(&lh, 0x1103, true, true);
        let clock = R1StepClock::new(base, vec![100]);
        assert_eq!(wait_listener_send_marker(&lh, idx, &no_cancel, deadline, &clock), ProbeMarkerWait::BudgetExpired);
        // Receiving + 已发出探针且截止前客户端已收到合法字节，但该实例从未认领（ARMED/SENT 零认领）。
        let lh = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        lh.shared.mark_receiving();
        let idx = prepare(&lh, 0x1104, false, false);
        assert_eq!(lh.shared.slots[idx].state.load(Ordering::SeqCst), PROBE_SENT);
        let clock = R1StepClock::new(base, vec![100]);
        assert_eq!(wait_listener_send_marker(&lh, idx, &no_cancel, deadline, &clock), ProbeMarkerWait::NotObserved);
        // 已认领(RECEIVED)但发送成功标记在截止时仍未落定 -> Unconfirmed，不冒充成功。
        let lh = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        lh.shared.mark_receiving();
        let idx = prepare(&lh, 0x1105, true, false);
        assert_eq!(lh.shared.slots[idx].state.load(Ordering::SeqCst), PROBE_RECEIVED);
        let clock = R1StepClock::new(base, vec![100]);
        assert_eq!(wait_listener_send_marker(&lh, idx, &no_cancel, deadline, &clock), ProbeMarkerWait::Unconfirmed);
    }

    #[test]
    fn rc2_r1_receiving_instance_zero_claim_real_loopback_valid_reply_must_fail() {
        // 同一原始反例的形：临时高端口真实 UDP 应答器；另设 Receiving 句柄但不认领本探针。
        let responder = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = responder.local_addr().unwrap();
        let _ = responder.set_read_timeout(Some(Duration::from_millis(40)));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let requests = Arc::new(AtomicU32::new(0));
        let responses = Arc::new(AtomicU32::new(0));
        let valid_responses = Arc::new(AtomicU32::new(0));
        let req_c = Arc::clone(&requests);
        let resp_c = Arc::clone(&responses);
        let valid_c = Arc::clone(&valid_responses);
        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while !stop_c.load(Ordering::Relaxed) {
                match responder.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        if let Some(q) = parse_dns_question(&buf[..n]) {
                            req_c.fetch_add(1, Ordering::SeqCst);
                            let resp = build_self_test_response(&buf[..n], &q);
                            if responder.send_to(&resp, peer).is_ok() {
                                resp_c.fetch_add(1, Ordering::SeqCst);
                                if validate_self_test_reply(q.id, &resp).is_ok() {
                                    valid_c.fetch_add(1, Ordering::SeqCst);
                                }
                            }
                        }
                    }
                    Err(_) => continue,
                }
            }
        });
        let lh = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        lh.shared.mark_receiving();
        let started = Instant::now();
        let err = self_test_listener_instance(
            &lh,
            addr.port(),
            &|| false,
            started + Duration::from_millis(500),
        )
        .unwrap_err();
        let wall = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        let _ = h.join();
        assert_eq!(err.kind, SelfTestKind::ListenerNotObserved, "{err:?}");
        assert_eq!(err.kind_label(), "listener_not_observed");
        assert_eq!(err.attempts, 1, "客户端收到合法字节后等待本实例标记至截止，不得靠重试/超时冒充：{err:?}");
        assert!(wall >= Duration::from_millis(400), "必须等完客户端收到合法字节后的标记确认窗口：{wall:?}");
        assert_eq!(requests.load(Ordering::SeqCst), 1, "真实回环探针请求必须到达测试临时监听端口");
        assert!(responses.load(Ordering::SeqCst) >= 1);
        assert!(valid_responses.load(Ordering::SeqCst) >= 1, "该端口确实发出了通过校验器的合法响应");
        for s in lh.shared.slots.iter() {
            let st = s.state.load(Ordering::SeqCst);
            assert!(st != PROBE_RECEIVED && st != PROBE_SENT_OK, "该 Receiving 实例从未认领/发送，不得出现完成标记：{st}");
        }
    }

    #[test]
    fn r1_success_stage_log_is_bound_to_junk_or_unrelated_first_then_valid_stats() {
        let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53530);
        let no_cancel = || false;
        // 同一类“先错包、后合法”的真实协议结果：坏包/无关包计数保留在 SelfTestSuccess 中，并由生产成功日志同一格式化函数输出。
        let mut p = ScriptedProbe::new(vec![Scripted::BadRdata, Scripted::Valid]);
        let ok = run_self_test_with_probe(&mut p, server, None, &no_cancel, SELF_TEST_TOTAL_BUDGET)
            .expect("错值包后同一尝试的合法包必须成功");
        assert_eq!((ok.attempts, ok.bad_packets, ok.unrelated_packets), (1, 1, 0));
        let line = self_test_ok_stage(53531, &ok);
        assert!(line.contains("dns stage=self_test port=53531 result=ok attempts=1 "), "{line}");
        assert!(line.contains("bad_pkts=1 unrelated_pkts=0"), "{line}");
        assert!(line.contains("elapsed_ms="), "{line}");
        assert!(!line.contains("example") && !line.contains("127.0.0.1") && !line.contains("查询"), "成功日志仅端口+脱敏计数，不含用户域名/地址：{line}");
        let mut p = ScriptedProbe::new(vec![Scripted::WrongSource, Scripted::Valid]);
        let ok = run_self_test_with_probe(&mut p, server, None, &no_cancel, SELF_TEST_TOTAL_BUDGET)
            .expect("错源包后同一尝试的合法包必须成功");
        assert_eq!((ok.attempts, ok.bad_packets, ok.unrelated_packets), (1, 0, 1));
        let line = self_test_ok_stage(53532, &ok);
        assert!(line.contains("result=ok attempts=1 ") && line.contains("bad_pkts=0 unrelated_pkts=1"), "{line}");
        assert!(!line.contains("example") && !line.contains("127.0.0.1"));
    }
    #[test]
    fn r1_env_selftest_wrapper_keeps_budget_expired_distinct_from_real_user_cancel_and_unconfirmed() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = fresh_dir("r1_env_wrapper");
        let b = FakeBackend::new(vec![]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let lh = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        lh.shared.mark_receiving();
        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = silent.local_addr().unwrap().port();
        // 原始用户闭包为 false、调用方剩余120ms：DnsEnv 包装必须返回 budget_exhausted，不得误记 cancelled。
        let started = Instant::now();
        let err = env.run_self_test_on(&lh, port, &|| false, started + Duration::from_millis(120)).unwrap_err();
        assert_eq!(err.kind, SelfTestKind::BudgetExpired, "{err:?}");
        assert_eq!(err.kind_label(), "budget_exhausted");
        assert!(!err.detail.contains("已取消"));
        assert_eq!(err.attempts, 1);
        assert!(started.elapsed() < Duration::from_millis(320));
        // 同一入口、远未到截止但真实用户闭包为 true：才报 cancelled，且不发包。
        let err = env.run_self_test_on(&lh, port, &|| true, Instant::now() + SELF_TEST_TOTAL_BUDGET).unwrap_err();
        assert_eq!(err.kind, SelfTestKind::Cancelled, "{err:?}");
        assert_eq!(err.kind_label(), "cancelled");
        assert!(err.detail.contains("已取消"));
        assert_eq!(err.attempts, 0);
        drop(silent);
        let _ = std::fs::remove_dir_all(&dir);
    }
    // ── r2 确定性反例：合并 abort 命中但原始用户取消=false（预算/总截止已到）不得写成“已取消” ──
    #[test]
    fn r2_repro_recover_expired_deadline_raw_cancel_false_must_report_budget_not_cancelled() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r2_recover_expired");
        let b = FakeBackend::new(vec![]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let port = free_udp_port();
        let mut cfg = base_cfg(false, port);
        start_or_reload_with(&mut cfg, &env, &|| false).expect("测试先建立真实回环仅监听旧实例");
        let before = runtime_status();
        assert!(before.running && before.listen_port == port && !before.takeover_active);
        // 明确已到期截止 + 原始用户取消=false；abort 组合闭包模拟生产：raw || remaining_budget(deadline).is_zero()。
        let expired_deadline = Instant::now();
        let raw_cancel = || false;
        let combined_abort = || raw_cancel() || remaining_budget(expired_deadline).is_zero();
        let existing = runtime_peek();
        assert!(existing.is_some());
        let rules = Arc::new(DnsRuleSet::default());
        let upstream = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
        let err = recover_unhealthy_runtime(
            &mut cfg,
            &env,
            &raw_cancel,
            &combined_abort,
            rules,
            0,
            0,
            String::new(),
            port,
            upstream,
            upstream,
            existing,
            expired_deadline,
        )
        .unwrap_err();
        // 先验证安全不变量（旧/新实现都必须成立），最后验证文案；旧实现将在此处失败并保留原始失败日志。
        let after = runtime_status();
        assert!(after.running && after.listen_port == port && !after.takeover_active, "不得拆除/替换现有监听：{after:?}");
        self_test_local_dns(port).expect("恢复入口因截止退出后，旧监听必须仍可服务");
        assert!(b.apply_calls().is_empty(), "恢复入口因已到期截止退出不得写任何网卡");
        assert_eq!(b.apply_count(), 0);
        assert!(!dir.join("dns_backup.json").exists());
        assert!(
            !err.contains("已取消"),
            "原始用户未取消，仅总截止已到，不得写成用户取消：{err}"
        );
        assert!(
            (err.contains("预算") || err.contains("截止")) && err.contains("不是用户取消"),
            "应明确说明预算/总截止耗尽且不是用户取消：{err}"
        );
        stop_checked_with(&env).unwrap();
        assert!(!runtime_status().running);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_recover_true_user_cancel_control_keeps_cancel_message_and_listener() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r2_recover_user_cancel");
        let b = FakeBackend::new(vec![]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let port = free_udp_port();
        let mut cfg = base_cfg(false, port);
        start_or_reload_with(&mut cfg, &env, &|| false).expect("测试先建立真实回环仅监听旧实例");
        let deadline = Instant::now() + SELF_TEST_TOTAL_BUDGET;
        let raw_cancel = || true;
        let combined_abort = || raw_cancel() || remaining_budget(deadline).is_zero();
        let existing = runtime_peek();
        let rules = Arc::new(DnsRuleSet::default());
        let upstream = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
        let err = recover_unhealthy_runtime(
            &mut cfg,
            &env,
            &raw_cancel,
            &combined_abort,
            rules,
            0,
            0,
            String::new(),
            port,
            upstream,
            upstream,
            existing,
            deadline,
        )
        .unwrap_err();
        assert!(err.contains("已取消") && err.contains("未改动现有监听"), "真用户取消保留原取消文案：{err}");
        let after = runtime_status();
        assert!(after.running && after.listen_port == port && !after.takeover_active, "真取消对照同样不得拆旧监听：{after:?}");
        self_test_local_dns(port).expect("真取消对照旧监听仍可服务");
        assert!(b.apply_calls().is_empty());
        assert!(!dir.join("dns_backup.json").exists());
        stop_checked_with(&env).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_repro_locked_start_expired_deadline_raw_cancel_false_must_not_say_cancelled() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r2_locked_start_expired");
        let b = FakeBackend::new(vec![]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let deadline = Instant::now();
        let raw_cancel = || false;
        let combined_abort = || raw_cancel() || remaining_budget(deadline).is_zero();
        let port = free_udp_port();
        let mut cfg = base_cfg(false, port);
        let _ = port;
        let err = start_or_reload_locked(&mut cfg, &env, &raw_cancel, &combined_abort, deadline).unwrap_err();
        assert!(!runtime_status().running);
        assert!(b.apply_calls().is_empty());
        assert!(!dir.join("dns_backup.json").exists());
        assert!(!err.contains("已取消"), "启动阶段预算已到但原始未取消，不得写已取消：{err}");
        assert!(err.contains("预算") || err.contains("截止"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_repro_takeover_expired_deadline_raw_cancel_false_must_not_say_cancelled() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset_runtime_for_test();
        let dir = fresh_dir("r2_takeover_expired");
        let b = FakeBackend::new(vec![fake_adapter("{ETH}", 7, "以太网", &[], &["192.168.1.1"])]);
        let log = CaptureLog::default();
        let env = test_env(&b, &log, &dir);
        let deadline = Instant::now();
        let raw_cancel = || false;
        let combined_abort = || raw_cancel() || remaining_budget(deadline).is_zero();
        let port = free_udp_port();
        let mut cfg = base_cfg(true, 0);
        let rules = Arc::new(DnsRuleSet::default());
        let upstream = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
        let err = start_takeover_locked(
            &mut cfg,
            &env,
            &raw_cancel,
            &combined_abort,
            rules,
            0,
            0,
            String::new(),
            port,
            upstream,
            upstream,
            deadline,
        )
        .unwrap_err();
        assert!(!runtime_status().running);
        assert!(b.apply_calls().is_empty(), "已到期截止接管准备不得写网卡");
        assert!(!dir.join("dns_backup.json").exists());
        assert!(!err.contains("已取消"), "接管阶段预算已到但原始未取消，不得写已取消：{err}");
        assert!(err.contains("预算") || err.contains("截止"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn r2_abort_outcome_message_distinguishes_raw_instruction_and_deadline_and_keeps_user_messages() {
        let raw_cancel = || true;
        let raw_not_cancelled = || false;
        assert_eq!(
            abort_outcome_message(&raw_cancel, "用户取消原文", "预算耗尽不是用户取消"),
            "用户取消原文"
        );
        assert_eq!(
            abort_outcome_message(&raw_not_cancelled, "用户取消原文", "预算耗尽不是用户取消"),
            "预算耗尽不是用户取消"
        );
        // 真取消对照：启动/接管锁内阶段仍保留原用户取消文案（截止尚远）。
        let raw_cancel = || true;
        assert_eq!(
            abort_outcome_message(&raw_cancel, "本地 DNS 启动已取消（编译规则前）", "预算耗尽"),
            "本地 DNS 启动已取消（编译规则前）"
        );
        assert_eq!(
            abort_outcome_message(&raw_cancel, "本地 DNS 接管已取消（接管准备前），未改动网卡", "预算耗尽"),
            "本地 DNS 接管已取消（接管准备前），未改动网卡"
        );
        assert_eq!(
            abort_outcome_message(&raw_cancel, "本地 DNS 热重载恢复已取消，未改动现有监听", "预算耗尽"),
            "本地 DNS 热重载恢复已取消，未改动现有监听"
        );
    }

    // ── 阶段 3 核心 DNS 修复专项单测（全程隔离，不绑真实 :53、不写 %APPDATA%\MemTide） ──

    fn make_a_reply_with_ttl(req: &[u8], ttl: u32, ip: [u8; 4], tc: bool) -> Vec<u8> {
        let q = parse_dns_question(req).unwrap();
        let mut r = build_blocked_response(req, &q, DnsBlockMode::ZeroIp);
        if tc {
            r[2] |= 0x02;
        }
        let l = r.len();
        r[l - 10..l - 6].copy_from_slice(&ttl.to_be_bytes());
        r[l - 4..l].copy_from_slice(&ip);
        r
    }

    fn make_edns_query(id: u16, domain: &str, cd: bool, edns: bool, do_bit: bool) -> Vec<u8> {
        let mut pkt = make_query_pkt(id, domain, 1);
        if cd {
            pkt[3] |= 0x10;
        }
        if edns {
            pkt[11] = 1; // ARCOUNT = 1
            pkt.push(0); // root owner
            pkt.extend_from_slice(&41u16.to_be_bytes()); // TYPE OPT
            pkt.extend_from_slice(&1232u16.to_be_bytes()); // UDP payload size
            pkt.extend_from_slice(&[0, 0, if do_bit { 0x80 } else { 0 }, 0]); // ext RCODE/ver/DO
            pkt.extend_from_slice(&0u16.to_be_bytes()); // RDLEN 0
        }
        pkt
    }

    #[test]
    fn phase3_orphan_warning_and_sport53_error_contract() {
        let dir = fresh_dir("p3_contract");
        let bak_path = dir.join("dns_backup.json");
        std::fs::write(&bak_path, b"{}").unwrap();
        assert!(pending_orphan_backup_warning_at(Some(&bak_path), false, false).is_some());
        assert!(pending_orphan_backup_warning_at(Some(&bak_path), true, false).is_none());
        assert!(pending_orphan_backup_warning_at(Some(&bak_path), false, true).is_none());
        let missing = dir.join("missing.json");
        assert!(pending_orphan_backup_warning_at(Some(&missing), false, false).is_none());
        assert!(pending_orphan_backup_warning_at(None, false, false).is_none());
        let _ = std::fs::remove_dir_all(&dir);

        assert!(is_loopback_sport53_blocked_error("loopback_sport53_blocked=true"));
        assert!(is_loopback_sport53_blocked_error("kind=client_no_reply"));
        assert!(is_loopback_sport53_blocked_error("SelfTestKind::NoReply"));
        assert!(is_loopback_sport53_blocked_error("等待超时 (os error 10060)"));
        assert!(!is_loopback_sport53_blocked_error("address_in_use (os error 10048)"));
        assert!(!is_loopback_sport53_blocked_error("other_bind_error (os error 10013)"));
    }

    #[test]
    fn phase3_win_sock_hint_and_probe_recv_error_codes() {
        for (code, needle) in [
            (10013, "10013"),
            (10048, "10048"),
            (10054, "10054"),
            (10060, "10060"),
            (10040, "10040"),
        ] {
            let hint = win_sock_hint(Some(code)).expect("常见 WinSock 错误码必须有中文诊断");
            assert!(hint.contains(needle), "{code}: {hint}");
            for forbidden in ["Clash", "Mihomo", "UU", "系统服务", "其他程序"] {
                assert!(!hint.contains(forbidden), "不得猜测品牌：{hint}");
            }
            let msg = format_probe_recv_error(&std::io::Error::from_raw_os_error(code));
            assert!(msg.contains("诊断：") && msg.contains(needle), "{msg}");
        }
        assert!(win_sock_hint(Some(12345)).is_none());
    }

    #[test]
    fn phase3_exclusive_udp_and_tcp_sockets_block_second_bind() {
        let u1 = bind_exclusive_udp_v4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert_eq!(query_exclusive_addr_use_raw(u1.as_raw_socket() as usize).unwrap(), 1);
        let uport = u1.local_addr().unwrap().port();
        assert!(
            bind_exclusive_udp_v4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, uport)).is_err(),
            "SO_EXCLUSIVEADDRUSE 必须阻止同端口二次 UDP 绑定"
        );
        drop(u1);

        let t1 = bind_exclusive_tcp_v4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 8).unwrap();
        assert_eq!(query_exclusive_addr_use_raw(t1.as_raw_socket() as usize).unwrap(), 1);
        let tport = t1.local_addr().unwrap().port();
        assert!(
            bind_exclusive_tcp_v4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, tport), 8).is_err(),
            "SO_EXCLUSIVEADDRUSE 必须阻止同端口二次 TCP 绑定"
        );
        drop(t1);
    }

    #[test]
    fn phase3_spawn_abort_guard_stops_and_joins_workers_on_drop() {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let exited = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<UpstreamJob>();
        let stop_c = Arc::clone(&stop_flag);
        let exited_c = Arc::clone(&exited);
        let handle = std::thread::spawn(move || {
            loop {
                if stop_c.load(Ordering::Relaxed) {
                    break;
                }
                if matches!(rx.recv_timeout(Duration::from_millis(20)), Err(mpsc::RecvTimeoutError::Disconnected)) {
                    break;
                }
            }
            exited_c.store(true, Ordering::SeqCst);
        });
        {
            let _guard = SpawnAbortGuard {
                armed: true,
                stop_flag: Arc::clone(&stop_flag),
                job_tx: Some(tx),
                tcp_thread: None,
                worker_threads: vec![handle],
            };
        }
        assert!(stop_flag.load(Ordering::SeqCst));
        assert!(exited.load(Ordering::SeqCst), "AbortGuard drop 必须等 worker 退出释放句柄");
    }

    #[test]
    fn phase3_stats_flush_version_guard_and_atomic_write_retry() {
        assert!(!stats_flush_needed(false, 10, 0));
        assert!(!stats_flush_needed(true, 5, 5));
        assert!(!stats_flush_needed(true, 4, 5));
        assert!(stats_flush_needed(true, 6, 5));

        let dir = fresh_dir("p3_atomic");
        let target = dir.join("test_atomic.json");
        atomic_write_with_retry(&target, "p3_test", br#"{"v":1}"#, "测试").unwrap();
        atomic_write_with_retry(&target, "p3_test", br#"{"v":2}"#, "测试").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), br#"{"v":2}"#);
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "原子写完成后不得遗留 .tmp 文件");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase3_cache_min_ttl_decrement_keys_and_quarter_eviction() {
        let q_plain = make_edns_query(0x1001, "ttl.example.test", false, false, false);
        let q_cd = make_edns_query(0x1002, "ttl.example.test", true, false, false);
        let q_edns = make_edns_query(0x1003, "ttl.example.test", false, true, false);
        let q_do = make_edns_query(0x1004, "ttl.example.test", false, true, true);
        let k_plain = cache_key_from_packet(&q_plain, &parse_dns_question(&q_plain).unwrap());
        let k_cd = cache_key_from_packet(&q_cd, &parse_dns_question(&q_cd).unwrap());
        let k_edns = cache_key_from_packet(&q_edns, &parse_dns_question(&q_edns).unwrap());
        let k_do = cache_key_from_packet(&q_do, &parse_dns_question(&q_do).unwrap());
        assert_ne!(k_plain, k_cd);
        assert_ne!(k_plain, k_edns);
        assert_ne!(k_edns, k_do);

        // Answer TTL=60 + Authority SOA-like RR TTL=15 -> min_ttl=15
        let mut resp = make_a_reply_with_ttl(&q_plain, 60, [1, 2, 3, 4], false);
        resp[9] = 1; // NSCOUNT = 1
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&15u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[5, 6, 7, 8]);
        assert_eq!(extract_min_ttl(&resp), Some(15));

        let zero_ttl = make_a_reply_with_ttl(&q_plain, 0, [1, 2, 3, 4], false);
        assert_eq!(extract_min_ttl(&zero_ttl), Some(0));

        let t0 = Instant::now();
        let mut cache = DnsCache::default();
        cache.insert_at(k_plain.clone(), zero_ttl, 0, t0);
        assert!(cache.get_at(&k_plain, 0x2000, t0).is_none(), "TTL=0 不得入缓存");

        cache.insert_at(k_plain.clone(), resp, 15, t0);
        let hit = cache.get_at(&k_plain, 0x2222, t0 + Duration::from_secs(10)).unwrap();
        assert_eq!(&hit[0..2], &[0x22, 0x22]);
        let an_ttl_pos = parse_dns_question(&q_plain).unwrap().question_end + 6;
        let an_ttl = u32::from_be_bytes([
            hit[an_ttl_pos],
            hit[an_ttl_pos + 1],
            hit[an_ttl_pos + 2],
            hit[an_ttl_pos + 3],
        ]);
        let ns_ttl_pos = hit.len() - 10;
        let ns_ttl = u32::from_be_bytes([
            hit[ns_ttl_pos],
            hit[ns_ttl_pos + 1],
            hit[ns_ttl_pos + 2],
            hit[ns_ttl_pos + 3],
        ]);
        assert_eq!(an_ttl, 50, "Answer TTL 应按已流逝 10s 递减");
        assert_eq!(ns_ttl, 5, "Authority TTL 应按已流逝 10s 递减");

        // 满 4096 淘汰最旧 25%，绝不整表 clear()
        let mut full = DnsCache::default();
        for i in 0..DNS_CACHE_CAP {
            let k = (format!("k{i}.example.test"), 1u16, 1u16, 0u8);
            full.insert_at(k, make_a_reply_with_ttl(&q_plain, 300, [1, 2, 3, 4], false), 300, t0 + Duration::from_millis(i as u64));
        }
        let newest_key = ("newest.example.test".to_string(), 1u16, 1u16, 0u8);
        full.insert_at(
            newest_key.clone(),
            make_a_reply_with_ttl(&q_plain, 300, [9, 9, 9, 9], false),
            300,
            t0 + Duration::from_millis(5000),
        );
        assert_eq!(full.map.len(), DNS_CACHE_CAP - (DNS_CACHE_CAP / 4) + 1);
        assert!(!full.map.contains_key(&("k0.example.test".to_string(), 1, 1, 0)));
        assert!(full.map.contains_key(&("k4095.example.test".to_string(), 1, 1, 0)));
        assert!(full.map.contains_key(&newest_key));
    }

    #[test]
    fn phase3_selftest_keeps_all_four_rounds_and_sport53_bypass_diag() {
        let lh = ListenerHandle { shared: Arc::new(ListenerShared::new()) };
        lh.shared.mark_receiving();
        let stop = Arc::new(AtomicBool::new(false));
        let ack = rc2_spawn_fake_listener_ack(
            Arc::clone(&lh.shared),
            49152,
            Duration::ZERO,
            true,
            Arc::clone(&stop),
        );
        let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53530);
        let mut p = ScriptedProbe::new(vec![]);
        let mut err = run_self_test_with_probe(&mut p, server, Some(&lh), &|| false, SELF_TEST_TOTAL_BUDGET).unwrap_err();
        stop.store(true, Ordering::Relaxed);
        let _ = ack.join();
        assert_eq!(err.kind, SelfTestKind::NoReply);
        assert_eq!(err.attempts, 4);
        for token in ["r1:", "r2:", "r3:", "r4:", "s0:st=sent_ok", "s1:st=sent_ok", "s2:st=sent_ok", "s3:st=sent_ok"] {
            assert!(err.round_summary.contains(token), "必须保留全部 4 轮槽状态与时间戳（缺 {token}）：{}", err.round_summary);
        }

        // 高端口不触发 sport53 诊断注解
        maybe_annotate_sport53_block(crate::guard::LISTEN_ONLY_FALLBACK_PORT, &mut err, || true);
        assert!(!err.loopback_sport53_blocked);

        // port=53 + 高位探测失败不触发
        maybe_annotate_sport53_block(53, &mut err, || false);
        assert!(!err.loopback_sport53_blocked);

        // port=53 + NoReply + 高位探测成功 -> 精确中文提示与标志
        maybe_annotate_sport53_block(53, &mut err, || true);
        assert!(err.loopback_sport53_blocked);
        assert!(err.detail.contains("loopback_sport53_blocked=true"));
        assert!(err.detail.contains(SPORT53_BLOCK_ADVICE));
        assert!(SPORT53_BLOCK_ADVICE.contains("15353"), "建议文案须含新默认回退端口 15353");
        // 注意 "15353" 的字面子串包含 "5353"，故按数字词元断言不存在独立旧端口 5353。
        assert!(!SPORT53_BLOCK_ADVICE.split(|c: char| !c.is_ascii_digit()).any(|tok| tok == "5353"), "建议文案不得再含独立端口 5353");
        assert!(is_loopback_sport53_blocked_error(&err.detail));

        // 真实高位临时端口对照（127.0.0.1:0 -> 127.0.0.1:0，零 :53）必须畅通
        assert!(probe_high_port_loopback_ok(HIGH_PORT_LOOPBACK_TIMEOUT));
    }

    #[test]
    fn phase3_tcp_dns_listener_blocks_forwards_truncates_and_stops() {
        // 找到一对同端口空闲 UDP+TCP 上游（仅 127.0.0.1 随机高位端口，绝不碰 :53）
        let mut pair = None;
        for _ in 0..8 {
            let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let p = udp.local_addr().unwrap().port();
            if let Ok(tcp) = TcpListener::bind((Ipv4Addr::LOCALHOST, p)) {
                pair = Some((udp, tcp, p));
                break;
            }
        }
        let (up_udp, up_tcp, up_port) = pair.expect("应能绑定一对临时高位 UDP+TCP 上游");
        let up_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), up_port);
        let up_stop = Arc::new(AtomicBool::new(false));
        let up_udp_hits = Arc::new(AtomicU32::new(0));
        let up_tcp_hits = Arc::new(AtomicU32::new(0));
        let _ = up_udp.set_read_timeout(Some(Duration::from_millis(50)));
        let _ = up_tcp.set_nonblocking(true);

        let s1 = Arc::clone(&up_stop);
        let uh = Arc::clone(&up_udp_hits);
        let udp_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while !s1.load(Ordering::Relaxed) {
                if let Ok((n, peer)) = up_udp.recv_from(&mut buf)
                    && let Some(q) = parse_dns_question(&buf[..n])
                {
                    uh.fetch_add(1, Ordering::SeqCst);
                    let resp = if q.qname == "trunc.example.test" {
                        make_a_reply_with_ttl(&buf[..n], 60, [0, 0, 0, 0], true)
                    } else {
                        make_a_reply_with_ttl(&buf[..n], 60, [1, 2, 3, 4], false)
                    };
                    let _ = up_udp.send_to(&resp, peer);
                }
            }
        });
        let s2 = Arc::clone(&up_stop);
        let th = Arc::clone(&up_tcp_hits);
        let tcp_thread = std::thread::spawn(move || {
            while !s2.load(Ordering::Relaxed) {
                match up_tcp.accept() {
                    Ok((mut st, _)) => {
                        let _ = st.set_nonblocking(false);
                        let _ = st.set_read_timeout(Some(Duration::from_secs(2)));
                        if let Ok(Some(req)) = read_tcp_dns_msg(&mut st) {
                            th.fetch_add(1, Ordering::SeqCst);
                            let resp = make_a_reply_with_ttl(&req, 60, [5, 6, 7, 8], false);
                            let _ = write_tcp_dns_msg(&mut st, &resp);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut rs = DnsRuleSet::default();
        rs.blocked.insert("ad.example.test".into());
        let (port, srv) = spawn_udp_dns_server(0, up_addr, up_addr, DnsBlockMode::ZeroIp, Arc::new(rs), false, DnsUpstreamProtocol::Udp, String::new()).unwrap();
        assert!(srv.tcp_thread.is_some(), "同端口轻量 TCP 监听器必须成功启动");
        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

        let tcp_query = |domain: &str, id: u16| -> Vec<u8> {
            let mut st = TcpStream::connect_timeout(&srv_addr, Duration::from_secs(2)).unwrap();
            let _ = st.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = st.set_write_timeout(Some(Duration::from_secs(2)));
            let req = make_query_pkt(id, domain, 1);
            write_tcp_dns_msg(&mut st, &req).unwrap();
            read_tcp_dns_msg(&mut st).unwrap().expect("TCP 应返回完整响应")
        };

        // 0) 自检域
        let r0 = tcp_query(SELF_TEST_DOMAIN, 0x0101);
        assert_eq!(&r0[r0.len() - 4..], &[127, 0, 0, 1]);

        // 1) 拦截域
        let r1 = tcp_query("sub.ad.example.test", 0x0102);
        assert_eq!(&r1[r1.len() - 4..], &[0, 0, 0, 0]);
        assert_eq!(up_udp_hits.load(Ordering::SeqCst), 0);

        // 2) 透传域
        let r2 = tcp_query("good.example.test", 0x0103);
        assert_eq!(&r2[r2.len() - 4..], &[1, 2, 3, 4]);
        assert_eq!(up_udp_hits.load(Ordering::SeqCst), 1);
        assert_eq!(up_tcp_hits.load(Ordering::SeqCst), 0);

        // 3) 截断 TC=1 自动回退 TCP 上游
        let r3 = tcp_query("trunc.example.test", 0x0104);
        assert_eq!(u16::from_be_bytes([r3[2], r3[3]]) & 0x0200, 0, "TCP 回退应答不应再截断");
        assert_eq!(&r3[r3.len() - 4..], &[5, 6, 7, 8]);
        assert_eq!(up_tcp_hits.load(Ordering::SeqCst), 1);

        // 4) 停服退出后端口不再监听
        stop_runtime_server(srv);
        assert!(
            TcpStream::connect_timeout(&srv_addr, Duration::from_millis(200)).is_err(),
            "停服后 TCP 监听器必须退出并释放端口"
        );
        up_stop.store(true, Ordering::SeqCst);
        let _ = udp_thread.join();
        let _ = tcp_thread.join();
    }

    #[test]
    fn phase3_upstream_txid_and_ipv6_socket_helper() {
        let a = next_upstream_txid();
        let b = next_upstream_txid();
        assert_ne!(a, b);
        let c = next_upstream_txid_excluding(b);
        assert_ne!(c, b);
        let mut socks = UpstreamSockets::default();
        assert!(socks.socket_for(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)).is_some());
        // 本机若支持 IPv6 应可创建；若禁用则不报错
        let _ = socks.socket_for(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53));
    }

    #[test]
    fn phase3_unconfirmed_child_recheck_and_panic_join_guard() {
        let child = Command::new("cmd.exe")
            .args(["/C", "exit 0"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("cmd exit 0");
        let pid = child.id();
        let mut list = vec![(pid, child)];
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut logs = Vec::new();
        while !list.is_empty() && Instant::now() < deadline {
            let _ = recheck_unconfirmed_children_with_log(&mut list, |l| logs.push(l.to_string()));
            if !list.is_empty() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert!(list.is_empty(), "已退出子进程必须解除保守闸");
        assert!(logs.iter().any(|l| l.contains("ps_exit_reconfirmed")));

        let panic_handle = std::thread::spawn(|| panic!("secret-user-domain.example"));
        let mut err_logs = Vec::new();
        join_thread_logged_with("test-panic", panic_handle, |l| err_logs.push(l.to_string()));
        assert_eq!(err_logs.len(), 1);
        assert!(err_logs[0].contains("guard-dns thread_panic thread=test-panic kind=string_panic"));
        assert!(!err_logs[0].contains("secret-user-domain"));
    }

    #[test]
    fn phase45_tcp_frame_deadline_and_stop_flag_interrupt() {
        // 1) slow-loris 逐字节发送超过整帧总截止（120ms），必须超时中止而不是重置计时器
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let server_slow = std::thread::spawn(move || {
            let (mut st, _) = listener.accept().unwrap();
            let _ = st.write_all(&[0x00, 0x20]); // 声明 32B
            for _ in 0..10 {
                if st.write_all(&[0xAA]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        });
        let mut cli = TcpStream::connect_timeout(&addr, Duration::from_secs(1)).unwrap();
        let never_stop = AtomicBool::new(false);
        let t0 = Instant::now();
        let res = read_tcp_dns_msg_bounded(&mut cli, &never_stop, Duration::from_millis(120));
        let elapsed = t0.elapsed();
        assert!(
            matches!(res, Err(e) if e.kind() == std::io::ErrorKind::TimedOut),
            "slow-loris 必须按整帧总截止超时：{elapsed:?}"
        );
        assert!(elapsed < Duration::from_millis(500), "超时过慢：{elapsed:?}");
        drop(cli);
        let _ = server_slow.join();

        // 2) forward_dns_upstream_tcp 在上游接受连接但不回包时，stop_flag 置位后应在 <400ms 中断
        let blackhole = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let bh_addr = blackhole.local_addr().unwrap();
        let bh_stop = Arc::new(AtomicBool::new(false));
        let bh_stop_c = Arc::clone(&bh_stop);
        let bh_thread = std::thread::spawn(move || {
            if let Ok((st, _)) = blackhole.accept() {
                let end = Instant::now() + Duration::from_millis(1500);
                while !bh_stop_c.load(Ordering::Relaxed) && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(20));
                }
                drop(st);
            }
        });
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_trigger = Arc::clone(&stop_flag);
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            stop_trigger.store(true, Ordering::SeqCst);
        });
        let q_pkt = make_query_pkt(0x5555, "hang.example.test", 1);
        let q = parse_dns_question(&q_pkt).unwrap();
        let t1 = Instant::now();
        let out = forward_dns_upstream_tcp(&q_pkt, &q, [bh_addr, bh_addr], &stop_flag);
        let stop_elapsed = t1.elapsed();
        assert!(out.is_none());
        assert!(
            stop_elapsed < Duration::from_millis(500),
            "stop_flag 置位后 TCP 上游转发必须迅速中断：{stop_elapsed:?}"
        );
        bh_stop.store(true, Ordering::SeqCst);
        let _ = trigger.join();
        let _ = bh_thread.join();

        // 3) mark_stats_flushed 在更新版本存在时不得误清 STATS_DIRTY（验证无 TOCTOU）
        let prev_ver = STATS_VERSION.load(Ordering::SeqCst);
        let prev_flushed = STATS_FLUSHED_VERSION.load(Ordering::SeqCst);
        let prev_dirty = STATS_DIRTY.load(Ordering::SeqCst);
        {
            let _g = stats_cell().lock().unwrap_or_else(|e| e.into_inner());
            let v1 = prev_ver + 1;
            let v2 = prev_ver + 2;
            STATS_VERSION.store(v2, Ordering::SeqCst);
            STATS_FLUSHED_VERSION.store(prev_ver, Ordering::SeqCst);
            STATS_DIRTY.store(true, Ordering::SeqCst);
            drop(_g);
            mark_stats_flushed(v1);
            assert!(
                STATS_DIRTY.load(Ordering::SeqCst),
                "有更新版本 v2 未落盘时，flush v1 不得清掉 STATS_DIRTY"
            );
            mark_stats_flushed(v2);
            assert!(
                !STATS_DIRTY.load(Ordering::SeqCst),
                "全部版本均已落盘后才清掉 STATS_DIRTY"
            );
        }
        // 还原全局统计状态，不污染后续测试
        STATS_VERSION.store(prev_ver, Ordering::SeqCst);
        STATS_FLUSHED_VERSION.store(prev_flushed, Ordering::SeqCst);
        STATS_DIRTY.store(prev_dirty, Ordering::SeqCst);
    }

    #[test]
    fn should_route_via_doh_protocol_and_bootstrap_host_rules() {
        assert!(!should_route_via_doh("example.com", DnsUpstreamProtocol::Udp, "dns.alidns.com"));
        assert!(!should_route_via_doh("dns.alidns.com", DnsUpstreamProtocol::Udp, "dns.alidns.com"));
        assert!(should_route_via_doh("example.com", DnsUpstreamProtocol::Doh, "dns.alidns.com"));
        assert!(should_route_via_doh("sub.dns.alidns.com", DnsUpstreamProtocol::Doh, "dns.alidns.com"));
        assert!(!should_route_via_doh("DNS.AliDNS.com.", DnsUpstreamProtocol::Doh, "dns.alidns.com"));
        assert!(!should_route_via_doh("dns.alidns.com", DnsUpstreamProtocol::Doh, "DNS.AliDNS.com."));
        assert!(should_route_via_doh("example.com", DnsUpstreamProtocol::Doh, ""));
    }

    #[test]
    fn parse_a_answer_ips_filters_zero_and_rejects_bad_pointers() {
        let q_pkt = build_a_query_pkt(0x1234, "example.com").unwrap();
        let q = parse_dns_question(&q_pkt).unwrap();
        let mut reply = Vec::new();
        reply.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00]);
        reply.extend_from_slice(&q_pkt[12..q.question_end]);
        // Answer 1: 压缩名指针指向偏移 12，0.0.0.0 必须被过滤
        reply.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 0, 0, 0, 0]);
        // Answer 2: 压缩名指针，正常公网 IPv4
        reply.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 93, 184, 216, 34]);
        // Answer 3: 未压缩的 owner name，同样正常解析
        reply.extend_from_slice(&[3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
        reply.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 2, 3, 4]);

        let ips = parse_a_answer_ips(&reply).unwrap();
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            ]
        );
        assert!(parse_a_answer_ips(&reply[..11]).is_err());

        let first_rr = skip_dns_questions(&reply, 12, 1).unwrap();
        let mut self_ptr = reply.clone();
        self_ptr[first_rr] = 0xC0;
        self_ptr[first_rr + 1] = (first_rr & 0x3F) as u8;
        assert!(parse_a_answer_ips(&self_ptr).is_err());

        let mut fwd_ptr = reply.clone();
        fwd_ptr[12] = 0xC0;
        fwd_ptr[13] = 0x28;
        assert!(parse_a_answer_ips(&fwd_ptr).is_err());

        let mut bad_rdlen = reply.clone();
        bad_rdlen[first_rr + 10] = 0xFF;
        bad_rdlen[first_rr + 11] = 0xFF;
        assert!(parse_a_answer_ips(&bad_rdlen).is_err());
    }

    #[test]
    fn split_primary_fallback_budget_reserves_fallback_window() {
        assert_eq!(split_primary_fallback_budget(0), (0, 0));
        assert_eq!(split_primary_fallback_budget(1), (0, 1));
        assert_eq!(split_primary_fallback_budget(2), (1, 1));
        assert_eq!(split_primary_fallback_budget(3000), (1500, 1500));
        for m in 2..=10_000u64 {
            let (p_ms, f_ms) = split_primary_fallback_budget(m);
            assert_eq!(p_ms + f_ms, m);
            assert!(p_ms >= 1 && f_ms >= 1, "remaining_ms={m}");
            assert!(p_ms <= f_ms, "primary must not exceed fallback window: m={m}");
        }
    }

    #[test]
    fn forward_a_via_udp_bounded_gives_fallback_window_after_silent_primary() {
        let silent_primary = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let p_addr = silent_primary.local_addr().unwrap();
        let fb_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let f_addr = fb_sock.local_addr().unwrap();
        let _ = fb_sock.set_read_timeout(Some(Duration::from_secs(2)));
        let fb_h = std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (n, peer) = fb_sock.recv_from(&mut buf).unwrap();
            let q = parse_dns_question(&buf[..n]).unwrap();
            let mut r = build_blocked_response(&buf[..n], &q, DnsBlockMode::ZeroIp);
            let l = r.len();
            r[l - 4..].copy_from_slice(&[9, 8, 7, 6]);
            let _ = n;
            fb_sock.send_to(&r, peer).unwrap();
        });
        let pkt = build_a_query_pkt(0x2222, "fallback-budget.example.test").unwrap();
        let q = parse_dns_question(&pkt).unwrap();
        let stop = AtomicBool::new(false);
        let started = Instant::now();
        let reply = forward_a_via_udp_bounded(
            &pkt,
            &q,
            [p_addr, f_addr],
            started + Duration::from_millis(900),
            &stop,
        );
        let elapsed = started.elapsed();
        fb_h.join().unwrap();
        let r = reply.expect("主站静默时备站必须在其保底窗口内完成应答");
        assert_eq!(&r[r.len() - 4..], &[9, 8, 7, 6]);
        assert!(elapsed < Duration::from_millis(850), "总耗时不得超出整体预算：{elapsed:?}");
        drop(silent_primary);
    }

    #[test]
    fn proxy_a_query_builder_and_in_memory_cache_roundtrip() {
        let pkt = build_a_query_pkt(0xBEEF, "Example.COM.").unwrap();
        let q = parse_dns_question(&pkt).unwrap();
        assert_eq!(q.id, 0xBEEF);
        assert_eq!(q.qname, "example.com");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.qclass, 1);
        assert_eq!(q.question_end, pkt.len());
        assert!(q.rd);
        assert!(build_a_query_pkt(1, "").is_err());
        assert!(build_a_query_pkt(1, "bad..name").is_err());
        let long_label = format!("{}.com", "a".repeat(64));
        assert!(build_a_query_pkt(1, &long_label).is_err());

        let mut reply = build_blocked_response(&pkt, &q, DnsBlockMode::ZeroIp);
        let n = reply.len();
        reply[n - 4..].copy_from_slice(&[1, 2, 3, 4]);
        let cache = Mutex::new(DnsCache::default());
        cache_upstream_reply_if_safe(&cache, &pkt, &q, &reply, false);
        let got = cache
            .lock()
            .unwrap()
            .get(&cache_key_from_packet(&pkt, &q), 0x4321)
            .unwrap();
        assert_eq!(&got[0..2], &[0x43, 0x21]);
        assert_eq!(
            parse_a_answer_ips(&got).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
        );
    }
}
