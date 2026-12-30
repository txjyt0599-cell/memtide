//! MemTide 轻量守护模块（方案 C：桌面软件弹窗守护 + 本地 DNS / 轻量 Hosts 双模广告域名拦截）。
//!
//! 两个子能力均默认关闭、彼此独立，绝不接管系统代理或安装根证书：
//! - `popup`：纯 Win32 `SetWinEventHook` 事件驱动桌面弹窗识别与温和隐藏/关闭（支持 3 秒指针抓窗、导入外部规则与一键误杀还原）；
//! - `dns`：纯标准库本地 UDP DNS 广告过滤（30 万+ 域 <0.05ms 查表、真后缀匹配、实时计数与放行日志、Clash/TUN 安全跳过与断网自恢复）；
//! - `hosts`：多格式公开规则库解析/WinHTTP 订阅与轻量离线分段 Hosts 回退引擎（限额 10,000 域防卡顿）。

pub mod dns;
pub mod hosts;
pub mod popup;

use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(test))]
use std::time::Duration;

use serde_json::{Value, json};

static GUARD_SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

/// 供主界面、托盘浮窗与 `/v1/status` 消费的轻量守护运行态快照（零重计算）。
#[derive(Debug, Clone, Default)]
pub struct GuardSnapshot {
    pub popup_enabled: bool,
    pub popup_hook_active: bool,
    pub popup_mode: popup::PopupGuardMode,
    pub popup_rules_enabled: usize,
    pub popup_hits_session: u64,
    pub popup_blocked_session: u64,
    pub popup_hits_today: u64,
    pub popup_blocked_today: u64,
    pub popup_hits_total: u64,
    pub popup_blocked_total: u64,

    pub hosts_enabled: bool,
    pub domain_engine: hosts::DomainGuardEngine,
    pub hosts_active_domains: usize,
    pub hosts_sources_enabled: usize,
    pub hosts_last_error: Option<String>,

    pub dns_running: bool,
    pub dns_listen_port: u16,
    pub dns_takeover_active: bool,
    pub dns_loaded_raw_rules: usize,
    pub dns_loaded_pruned_roots: usize,
    pub dns_queries_session: u64,
    pub dns_blocked_session: u64,
    pub dns_queries_today: u64,
    pub dns_blocked_today: u64,
    pub dns_queries_total: u64,
    pub dns_blocked_total: u64,
}

/// 采集轻量守护实时快照（仅读内存缓存与只读计数，无网络请求）。
pub fn snapshot() -> GuardSnapshot {
    let p_cfg = popup::load_config();
    let (hook_active, sess_hits, sess_blocked, stats) = popup::stats_snapshot();
    let h_cfg = hosts::load_config();
    let dns_rt = dns::runtime_status();

    let active_domains = match h_cfg.engine {
        hosts::DomainGuardEngine::LocalDns => {
            if dns_rt.running {
                dns_rt.loaded_raw_rules
            } else {
                h_cfg.last_applied_domains
            }
        }
        hosts::DomainGuardEngine::Hosts => {
            if h_cfg.enabled {
                h_cfg
                    .last_applied_domains
                    .max(hosts::current_system_hosts_active_count())
            } else {
                hosts::current_system_hosts_active_count()
            }
        }
    };

    GuardSnapshot {
        popup_enabled: p_cfg.enabled,
        popup_hook_active: hook_active,
        popup_mode: p_cfg.mode,
        popup_rules_enabled: p_cfg.rules.iter().filter(|r| r.enabled).count(),
        popup_hits_session: sess_hits,
        popup_blocked_session: sess_blocked,
        popup_hits_today: stats.today_hits,
        popup_blocked_today: stats.today_blocked,
        popup_hits_total: stats.lifetime_hits,
        popup_blocked_total: stats.lifetime_blocked,

        hosts_enabled: h_cfg.enabled,
        domain_engine: h_cfg.engine,
        hosts_active_domains: active_domains,
        hosts_sources_enabled: h_cfg.sources.iter().filter(|s| s.enabled).count(),
        hosts_last_error: h_cfg.last_apply_error,

        dns_running: dns_rt.running,
        dns_listen_port: dns_rt.listen_port,
        dns_takeover_active: dns_rt.takeover_active,
        dns_loaded_raw_rules: dns_rt.loaded_raw_rules,
        dns_loaded_pruned_roots: dns_rt.loaded_pruned_roots,
        dns_queries_session: dns_rt.session_queries,
        dns_blocked_session: dns_rt.session_blocked,
        dns_queries_today: dns_rt.stats.today_queries,
        dns_blocked_today: dns_rt.stats.today_blocked,
        dns_queries_total: dns_rt.stats.lifetime_queries,
        dns_blocked_total: dns_rt.stats.lifetime_blocked,
    }
}

/// 序列化为 `/v1/status` 只读 JSON 块。
pub fn status_json() -> Value {
    let s = snapshot();
    json!({
        "popup_guard": {
            "enabled": s.popup_enabled,
            "hook_active": s.popup_hook_active,
            "mode": match s.popup_mode {
                popup::PopupGuardMode::Observe => "observe",
                popup::PopupGuardMode::Block => "block",
            },
            "rules_enabled": s.popup_rules_enabled,
            "hits_session": s.popup_hits_session,
            "blocked_session": s.popup_blocked_session,
            "hits_today": s.popup_hits_today,
            "blocked_today": s.popup_blocked_today,
            "hits_total": s.popup_hits_total,
            "blocked_total": s.popup_blocked_total,
        },
        "hosts_guard": {
            "enabled": s.hosts_enabled,
            "engine": match s.domain_engine {
                hosts::DomainGuardEngine::LocalDns => "local_dns",
                hosts::DomainGuardEngine::Hosts => "hosts",
            },
            "active_domains": s.hosts_active_domains,
            "sources_enabled": s.hosts_sources_enabled,
            "last_error": s.hosts_last_error,
        },
        "dns_guard": {
            "running": s.dns_running,
            "listen_port": s.dns_listen_port,
            "takeover_active": s.dns_takeover_active,
            "loaded_raw_rules": s.dns_loaded_raw_rules,
            "loaded_pruned_roots": s.dns_loaded_pruned_roots,
            "queries_session": s.dns_queries_session,
            "blocked_session": s.dns_blocked_session,
            "queries_today": s.dns_queries_today,
            "blocked_today": s.dns_blocked_today,
            "queries_total": s.dns_queries_total,
            "blocked_total": s.dns_blocked_total,
        },
    })
}

/// 启动后台守护组件（优先检测并自愈上次异常退出残留的网卡 DNS 备份；未开启时零钩子零唤醒）。
pub fn init() {
    GUARD_SHUTTING_DOWN.store(false, Ordering::SeqCst);
    dns::recover_orphaned_dns_backup_on_startup();
    popup::init();

    #[cfg(not(test))]
    {
        if std::env::var_os("MEMTIDE_NO_DNS_AUTOSTART").is_none() {
            let mut cfg = hosts::load_config();
            if cfg.enabled && cfg.engine == hosts::DomainGuardEngine::LocalDns {
                let _ = std::thread::Builder::new()
                    .name("dns-autostart".to_string())
                    .spawn(move || {
                        // 开机登录初期物理网卡可能尚未 Up / DHCP 尚未就绪，失败时按短退避最多重试 4 轮
                        let backoffs = [3u64, 5, 8, 12];
                        let mut attempt = 0usize;
                        loop {
                            if GUARD_SHUTTING_DOWN.load(Ordering::SeqCst) {
                                return;
                            }
                            match dns::start_or_reload(&mut cfg) {
                                Ok(_) => return,
                                Err(e) => {
                                    if attempt >= backoffs.len() {
                                        crate::log::error(&format!(
                                            "dns autostart failed after {} retries: {e}",
                                            backoffs.len()
                                        ));
                                        return;
                                    }
                                    let wait_secs = backoffs[attempt];
                                    attempt += 1;
                                    crate::log::info(&format!(
                                        "dns autostart retry {attempt}/{} in {wait_secs}s: {e}",
                                        backoffs.len()
                                    ));
                                    for _ in 0..(wait_secs * 4) {
                                        if GUARD_SHUTTING_DOWN.load(Ordering::SeqCst) {
                                            return;
                                        }
                                        std::thread::sleep(Duration::from_millis(250));
                                    }
                                }
                            }
                        }
                    });
            }
        }
    }
}

/// 优雅关闭后台守护组件（先还原被接管的物理网卡 DNS 再关本地 53 端口，解除 WinEventHook）。
pub fn shutdown() {
    GUARD_SHUTTING_DOWN.store(true, Ordering::SeqCst);
    dns::stop();
    popup::shutdown();
}
