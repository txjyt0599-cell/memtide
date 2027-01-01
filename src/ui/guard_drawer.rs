//! 轻量守护抽屉子页（纯标准库本地 DNS 广告过滤 / 轻量分段 Hosts + 桌面软件弹窗守护）。
//!
//! 所有网络拉取、DNS 网卡切换、Hosts 写盘与 3 秒指针抓窗均经 `DrawerAction` 派发至后台工作线程执行，
//! 绝不阻塞 CPUI 渲染帧；全部配置与规则均收拢在抽屉折叠组中，主页零堆砌。

use cpui::{IconName, Tone, Ui};

use crate::guard::dns::{self, DnsBlockMode};
use crate::guard::hosts::{
    self, AD_USER_RULES_TEMPLATE, DomainGuardEngine, HostsGuardConfig, MAX_HOSTS_DOMAINS,
};
use crate::guard::popup::{self, PopupAction, PopupGuardConfig, PopupGuardMode, PopupRule};
use crate::guard::{self, GuardSnapshot};
use crate::policy::StatusSnapshot;
use crate::proc_util::{unix_ms, unix_secs};

use super::drawers::DrawerAction;
use super::main_window;

/// 托盘、底栏与抽屉共用的语义色级：只表达核验后的状态，不从配置开关猜测“生效”。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardLevel {
    Off,
    Accent,
    Success,
    Warning,
    Danger,
}

impl GuardLevel {
    pub fn tone(self) -> Tone {
        match self {
            Self::Off => Tone::Neutral,
            Self::Accent => Tone::Accent,
            Self::Success => Tone::Success,
            Self::Warning => Tone::Warning,
            Self::Danger => Tone::Danger,
        }
    }

    pub fn color(self, t: &cpui::Theme) -> cpui::Color {
        match self {
            Self::Off => t.muted_foreground,
            Self::Accent => t.accent,
            Self::Success => t.success,
            Self::Warning => t.warning,
            Self::Danger => t.danger,
        }
    }
}

/// 域名拦截的统一展示状态（DNS 与 Hosts 双引擎）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainDisplayKind {
    Disabled,
    DnsPending,
    DnsStarting,
    DnsStopping,
    DnsListening,
    DnsTakeover,
    DnsFailed,
    DnsFailedOldRunning,
    DnsRestorePending,
    HostsActive,
    HostsPending,
    HostsFailed,
    HostsResidual,
}

impl DomainDisplayKind {
    /// 真正经核验在拦截的状态；待启动/故障/仅监听都不算“已接管生效”。
    pub fn is_effective(self) -> bool {
        matches!(self, Self::DnsTakeover | Self::HostsActive)
    }

}

/// 由 GuardSnapshot 同源派生的域名守护状态，供托盘、底栏与抽屉共享。
#[derive(Debug, Clone)]
pub struct DomainGuardStatus {
    pub kind: DomainDisplayKind,
    /// 抽屉内徽章（可带监听端口）。
    pub badge: String,
    /// 托盘/底栏短签（宽度受限，不显示未经核验的拦截数）。
    pub short: String,
    pub level: GuardLevel,
    /// 仅当次故障/待恢复时给出；pending/starting 不把旧错当新错显示。
    pub error: Option<String>,
}

impl DomainGuardStatus {
    /// 带状态前缀的故障文案（抽屉告警与证据共用），明确区分“新配置失败，旧配置运行”。
    pub fn error_text(&self) -> Option<String> {
        let err = self.error.as_ref()?;
        let prefix = match self.kind {
            DomainDisplayKind::DnsFailedOldRunning => "新配置失败（旧配置仍运行）",
            DomainDisplayKind::DnsRestorePending => "DNS 恢复未完成",
            DomainDisplayKind::HostsResidual => "Hosts 托管段待还原",
            _ => "当前未生效",
        };
        Some(format!("{prefix}：{err}"))
    }
}

/// 拒绝把旧规则数/旧生效域数当成当前成功。顺序：待恢复 > 当次失败 > 核验后的运行态。
pub fn domain_guard_status(g: &GuardSnapshot) -> DomainGuardStatus {
    let err = g.dns_last_error.clone();
    if g.dns_restore_partial {
        let running = g.dns_running;
        return DomainGuardStatus {
            kind: DomainDisplayKind::DnsRestorePending,
            badge: if running { "恢复未完成".to_string() } else { "DNS 待恢复".to_string() },
            short: if running { "恢复未完成".to_string() } else { "DNS未恢复".to_string() },
            level: GuardLevel::Danger,
            error: Some(err.unwrap_or_else(|| {
                "存在未完成的网卡 DNS 恢复（保留待恢复备份，请以管理员身份重试紧急恢复）".to_string()
            })),
        };
    }
    if g.domain_engine == DomainGuardEngine::Hosts {
        return hosts_domain_status(g);
    }
    let running = g.dns_running;
    let takeover = running && g.dns_takeover_active;
    let port = g.dns_listen_port;
    let failed_msg = |fallback: &str| Some(err.clone().unwrap_or_else(|| fallback.to_string()));
    let takeover_state = || DomainGuardStatus {
        kind: DomainDisplayKind::DnsTakeover,
        badge: format!("已接管 :{port}"),
        short: "已接管".to_string(),
        level: GuardLevel::Success,
        error: None,
    };
    let listening_state = || DomainGuardStatus {
        kind: DomainDisplayKind::DnsListening,
        badge: format!("仅监听 :{port}"),
        short: "仅监听".to_string(),
        level: GuardLevel::Accent,
        error: None,
    };
    let failed_state = || DomainGuardStatus {
        kind: DomainDisplayKind::DnsFailed,
        badge: "DNS 未生效".to_string(),
        short: "DNS未生效".to_string(),
        level: GuardLevel::Danger,
        error: failed_msg("DNS 守护尚未通过监听就绪与接管核验，当前未生效"),
    };
    match g.dns_phase.trim().to_ascii_lowercase().as_str() {
        "failed" => {
            if running {
                DomainGuardStatus {
                    kind: DomainDisplayKind::DnsFailedOldRunning,
                    badge: "新配置失败".to_string(),
                    short: "新配置失败".to_string(),
                    level: GuardLevel::Danger,
                    error: failed_msg(if takeover {
                        "新配置未通过核验，旧配置仍在运行并接管 DNS"
                    } else {
                        "新配置未通过核验，旧配置仍在仅监听运行"
                    }),
                }
            } else {
                failed_state()
            }
        }
        "pending" => DomainGuardStatus {
            kind: DomainDisplayKind::DnsPending,
            badge: "待启动".to_string(),
            short: "待启动".to_string(),
            level: GuardLevel::Warning,
            error: None,
        },
        "starting" => DomainGuardStatus {
            kind: DomainDisplayKind::DnsStarting,
            badge: "启动中".to_string(),
            short: "启动中".to_string(),
            level: GuardLevel::Warning,
            error: None,
        },
        "stopping" => DomainGuardStatus {
            kind: DomainDisplayKind::DnsStopping,
            badge: "停止中".to_string(),
            short: "停止中".to_string(),
            level: GuardLevel::Warning,
            error: None,
        },
        "listening" => {
            if !running {
                failed_state()
            } else if takeover {
                takeover_state()
            } else {
                listening_state()
            }
        }
        "takeover" => {
            if running && takeover {
                takeover_state()
            } else if running {
                listening_state()
            } else {
                failed_state()
            }
        }
        "disabled" => {
            if running {
                DomainGuardStatus {
                    kind: DomainDisplayKind::DnsStopping,
                    badge: "停止中".to_string(),
                    short: "停止中".to_string(),
                    level: GuardLevel::Warning,
                    error: None,
                }
            } else {
                DomainGuardStatus {
                    kind: DomainDisplayKind::Disabled,
                    badge: "已关闭".to_string(),
                    short: "已关闭".to_string(),
                    level: GuardLevel::Off,
                    error: None,
                }
            }
        }
        _ => {
            // 兼容旧快照/空阶段串：只看运行时自检结果，不用配置开关注水。
            if running {
                if takeover { takeover_state() } else { listening_state() }
            } else if err.is_some() {
                failed_state()
            } else if g.dns_intent_enabled || g.hosts_enabled {
                DomainGuardStatus {
                    kind: DomainDisplayKind::DnsPending,
                    badge: "待启动".to_string(),
                    short: "待启动".to_string(),
                    level: GuardLevel::Warning,
                    error: None,
                }
            } else {
                DomainGuardStatus {
                    kind: DomainDisplayKind::Disabled,
                    badge: "已关闭".to_string(),
                    short: "已关闭".to_string(),
                    level: GuardLevel::Off,
                    error: None,
                }
            }
        }
    }
}

fn hosts_domain_status(g: &GuardSnapshot) -> DomainGuardStatus {
    if g.hosts_enabled {
        if let Some(err) = &g.hosts_last_error {
            return DomainGuardStatus {
                kind: DomainDisplayKind::HostsFailed,
                badge: "Hosts 未生效".to_string(),
                short: "Hosts未生效".to_string(),
                level: GuardLevel::Danger,
                error: Some(err.clone()),
            };
        }
        if g.hosts_active_domains == 0 {
            return DomainGuardStatus {
                kind: DomainDisplayKind::HostsPending,
                badge: "Hosts 待生效".to_string(),
                short: "待生效".to_string(),
                level: GuardLevel::Warning,
                error: None,
            };
        }
        return DomainGuardStatus {
            kind: DomainDisplayKind::HostsActive,
            badge: format!("Hosts 生效 {} 域", fmt_count(g.hosts_active_domains as u64)),
            short: format!("{}域", fmt_count(g.hosts_active_domains as u64)),
            level: GuardLevel::Success,
            error: None,
        };
    }
    if g.hosts_active_domains > 0 {
        DomainGuardStatus {
            kind: DomainDisplayKind::HostsResidual,
            badge: "有托管残留".to_string(),
            short: "有残留".to_string(),
            level: GuardLevel::Warning,
            error: Some("系统 hosts 中仍有 MemTide 托管段未还原".to_string()),
        }
    } else {
        DomainGuardStatus {
            kind: DomainDisplayKind::Disabled,
            badge: "已关闭".to_string(),
            short: "已关闭".to_string(),
            level: GuardLevel::Off,
            error: None,
        }
    }
}

/// 将 Unix 秒时间戳格式化为可读 UTC 时间（零新增依赖，复用 `log::LocalTime::from_unix_utc`）。
pub(crate) fn format_unix_utc(secs: i64) -> String {
    if secs <= 0 {
        return "暂无".to_string();
    }
    let dt = crate::log::LocalTime::from_unix_utc(secs);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    )
}

/// P1-10：在 `LocalDns` 模式下，当内存 `dns_last_error` 为空但磁盘持久化 `hosts_last_error` 非空时
/// （如进程重启后首轮尝试完成前），提取弱提示文案，避免重启后看不到上次记录的失败原因。
fn persisted_last_error(g: &GuardSnapshot) -> Option<&str> {
    if g.domain_engine != DomainGuardEngine::LocalDns || g.dns_running || g.dns_last_error.is_some()
    {
        return None;
    }
    g.hosts_last_error
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// 与 `guard::apply_listen_only_fallback_intent` 一致的目标仅监听端口（原 0/53 改为 15353，自定端口保留）。
fn listen_only_target_port(current_port: u16) -> u16 {
    if current_port == 0 || current_port == dns::DEFAULT_DNS_PORT {
        guard::LISTEN_ONLY_FALLBACK_PORT
    } else {
        current_port
    }
}

/// 是否在错误区域展示一键兼容降级按钮（改用 Hosts / 仅监听 15353）。
fn should_show_dns_fallback(
    g: &GuardSnapshot,
    ui_dns_mode: bool,
    ui_takeover: bool,
    ds_error: Option<&str>,
    prev_error: Option<&str>,
) -> bool {
    if !ui_dns_mode {
        return false;
    }
    if g.dns_fallback_suggested {
        return true;
    }
    ui_takeover
        && !g.dns_takeover_active
        && ds_error
            .or(prev_error)
            .is_some_and(dns::is_loopback_sport53_blocked_error)
}

/// 当前权限/开关下是否应立刻把新意图交给后台 apply（不具备条件时只保存为待启动意图）。
fn can_apply_now(cfg: &HostsGuardConfig, elevated: bool) -> bool {
    cfg.enabled
        && match cfg.engine {
            DomainGuardEngine::LocalDns => !cfg.dns_takeover_system || elevated,
            DomainGuardEngine::Hosts => elevated,
        }
}

/// 保存意图：不等待任何慢操作；失败时返回错误给调用点回滚与提示。
fn save_intent_checked(cfg: &HostsGuardConfig, actions: &mut Vec<DrawerAction>, what: &str) -> bool {
    match guard::save_intent(cfg) {
        Ok(()) => true,
        Err(e) => {
            actions.push(DrawerAction::Toast {
                title: format!("保存{what}失败"),
                desc: Some(e),
                tone: Tone::Danger,
            });
            false
        }
    }
}

/// 「守护」抽屉的双向绑定状态（含表单草稿与异步执行态）。
#[derive(Debug, Clone)]
pub struct GuardUiState {
    pub popup_cfg: PopupGuardConfig,
    pub hosts_cfg: HostsGuardConfig,
    pub hosts_busy: bool,
    pub picker_countdown: Option<u8>,
    pub dns_port_text: String,
    pub http_proxy_port_text: String,

    // 新增弹窗规则草稿（可由 3 秒指针抓窗自动回填）
    pub new_popup_name: String,
    pub new_popup_exe: String,
    pub new_popup_class: String,
    pub new_popup_title: String,
    pub new_popup_corner_only: bool,
    pub new_popup_action: PopupAction,
    pub import_popup_path: String,

    // 添加广告规则库源 / 自定义域名草稿
    pub new_source_name: String,
    pub new_source_location: String,
    pub new_domain_rule: String,
}

impl GuardUiState {
    pub fn load() -> Self {
        let hosts_cfg = hosts::load_config();
        let dns_port_text = hosts_cfg.dns_listen_port.to_string();
        let http_proxy_port_text = hosts_cfg.http_proxy_port.to_string();
        Self {
            popup_cfg: popup::load_config(),
            hosts_cfg,
            hosts_busy: false,
            picker_countdown: None,
            dns_port_text,
            http_proxy_port_text,
            new_popup_name: String::new(),
            new_popup_exe: String::new(),
            new_popup_class: String::new(),
            new_popup_title: String::new(),
            new_popup_corner_only: true,
            new_popup_action: PopupAction::Hide,
            import_popup_path: String::new(),
            new_source_name: String::new(),
            new_source_location: String::new(),
            new_domain_rule: String::new(),
        }
    }

    /// 用 3 秒指针抓窗捕获到的窗口快照自动回填新增弹窗规则表单。
    pub fn fill_from_window_snapshot(&mut self, win: &popup::WindowSnapshot) {
        self.new_popup_exe = win.exe_name.clone();
        self.new_popup_class = win.class_name.clone();
        self.new_popup_title = if win.title.chars().count() > 28 {
            win.title.chars().take(28).collect()
        } else {
            win.title.clone()
        };
        self.new_popup_name = if !win.title.trim().is_empty() {
            format!("{} · {}", win.exe_name, self.new_popup_title)
        } else {
            format!("弹窗规则 · {}", win.exe_name)
        };
        self.new_popup_corner_only = win.looks_like_corner_popup();
    }
}

/// 格式化千分位计数（如 `48,320`）。
fn fmt_count(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

/// 格式化紧凑数量标签（如 `32.6w` / `1w` / `8.4k`）。
fn fmt_compact_cn(n: usize) -> String {
    if n >= 10_000 {
        if n.is_multiple_of(10_000) {
            format!("{}w", n / 10_000)
        } else {
            format!("{:.1}w", n as f64 / 10_000.0)
        }
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

fn counter_tile(
    ui: &mut Ui<'_>,
    label: &str,
    big_value: &str,
    sub: &str,
    accent: cpui::Color,
) {
    let t = ui.theme();
    ui.column()
        .w_fill()
        .px(10)
        .py(9)
        .gap(3)
        .bg(t.surface)
        .border(1, t.border)
        .rounded_md()
        .children(|ui| {
            ui.text(label).text_sm().muted().truncate();
            ui.text(big_value)
                .text_size(20.0)
                .font_semibold()
                .mono()
                .text_color(accent)
                .truncate();
            ui.text(sub).text_sm().muted().truncate();
        });
}

/// 渲染「守护」抽屉正文（三列拦截仪表卡 + 本地 DNS/Hosts 广告规则引擎 + 桌面弹窗守护）。
pub fn render_guard_tab(
    ui: &mut Ui<'_>,
    st: &mut GuardUiState,
    snap: &StatusSnapshot,
    actions: &mut Vec<DrawerAction>,
) {
    let t = ui.theme();
    let g = &snap.guard;
    let is_dns_mode = st.hosts_cfg.engine == DomainGuardEngine::LocalDns;

    // P1-8：检测到非提权启动残留的孤儿 `dns_backup.json` 时，在抽屉顶部显示醒目 Danger 告警条。
    if let Some(ref warn) = g.orphan_backup_warning {
        ui.alert(warn).danger();
    }

    // ── 顶部直观三列拦截统计仪表卡 ──
    let (pop_badge, pop_tone) = if !st.popup_cfg.enabled {
        ("已关闭".to_string(), Tone::Neutral)
    } else if st.popup_cfg.mode == PopupGuardMode::Observe {
        ("观察中".to_string(), Tone::Warning)
    } else {
        ("拦截中".to_string(), Tone::Success)
    };
    // 状态与核验结果同源：仅在途请求显示“处理中”，否则严格按 GuardSnapshot 派生，
    // 弹窗开启或旧草稿里的 enabled/错误字段都不能把 DNS 失败染成绿色。
    let ds = domain_guard_status(g);
    let (domain_badge, domain_tone) = if st.hosts_busy {
        ("处理中…".to_string(), Tone::Warning)
    } else {
        (ds.badge.clone(), ds.level.tone())
    };

    ui.column()
        .w_fill()
        .p(10)
        .gap(10)
        .bg(t.muted)
        .rounded_md()
        .children(|ui| {
            // 三列直观大数字指标
            ui.row().w_fill().gap(8).children(|ui| {
                if is_dns_mode {
                    counter_tile(
                        ui,
                        "拦截广告域名",
                        &fmt_count(g.dns_blocked_total),
                        &format!("今日 {} · 本次 {}", g.dns_blocked_today, g.dns_blocked_session),
                        if g.dns_blocked_total > 0 {
                            t.accent
                        } else {
                            t.foreground
                        },
                    );
                } else {
                    counter_tile(
                        ui,
                        "Hosts 拦截域",
                        &fmt_count(g.hosts_active_domains as u64),
                        "上限 1 万 · 静态",
                        if g.hosts_active_domains > 0 {
                            t.accent
                        } else {
                            t.foreground
                        },
                    );
                }

                counter_tile(
                    ui,
                    "累计拦截弹窗",
                    &fmt_count(g.popup_blocked_total),
                    &format!("今日 {} · 观察 {}", g.popup_blocked_today, g.popup_hits_total),
                    if g.popup_blocked_total > 0 {
                        t.success
                    } else {
                        t.foreground
                    },
                );

                if is_dns_mode {
                    // 未运行时不回落到历史生效域数，也不拿旧计数撑出“正在生效”的大数字。
                    let (roots_text, sub, roots_color) = if g.dns_running {
                        let roots = if g.dns_loaded_pruned_roots > 0 {
                            g.dns_loaded_pruned_roots
                        } else {
                            g.dns_loaded_raw_rules
                        };
                        (
                            fmt_count(roots as u64),
                            format!("原 {} · <0.1ms", fmt_compact_cn(g.dns_loaded_raw_rules)),
                            t.success,
                        )
                    } else {
                        (
                            "—".to_string(),
                            format!("已启 {} 个规则库 · 未运行", g.hosts_sources_enabled),
                            t.foreground,
                        )
                    };
                    counter_tile(ui, "DNS 规则根域", &roots_text, &sub, roots_color);
                } else {
                    counter_tile(
                        ui,
                        "已启规则源",
                        &fmt_count(g.hosts_sources_enabled as u64),
                        "多格式规则库",
                        t.foreground,
                    );
                }
            });

            // 紧凑运行态徽章条 + 一键清零计数
            ui.row()
                .w_fill()
                .justify_between()
                .items_center()
                .gap(6)
                .children(|ui| {
                    ui.row().gap(6).items_center().children(|ui| {
                        ui.text(if is_dns_mode { "DNS" } else { "Hosts" })
                            .text_sm()
                            .muted();
                        ui.badge(&domain_badge).tone(domain_tone);
                        ui.text("弹窗").text_sm().muted();
                        ui.badge(&pop_badge).tone(pop_tone);
                    });
                    let has_any_count = g.popup_hits_total > 0
                        || g.popup_blocked_total > 0
                        || g.dns_blocked_total > 0
                        || g.dns_queries_total > 0;
                    if has_any_count && ui.button("清零计数").ghost().small().clicked() {
                        actions.push(DrawerAction::GuardResetStats);
                    }
                });

            // P1-10：状态栏补充渲染 `last_applied_unix`（以及本次错误时间），无依赖 UTC 可读格式。
            let applied_line = if g.dns_last_error.is_some() && g.dns_last_error_unix > 0 {
                format!(
                    "上次应用：{} · 本次失败：{}",
                    format_unix_utc(g.hosts_last_applied_unix),
                    format_unix_utc(g.dns_last_error_unix)
                )
            } else {
                format!("上次应用：{}", format_unix_utc(g.hosts_last_applied_unix))
            };
            ui.text(applied_line).text_sm().muted().mono();

            let footer_hint = if is_dns_mode {
                "纯标准库本地 DNS 过滤（零代理/零证书）：30 万+ 域 <0.05ms 内存查表、不写大 Hosts，实时拦截次数跨重启保留。"
            } else {
                "轻量分段 Hosts 模式限额 1 万域防 Windows DNS 缓存卡顿；完整规则库与实时拦截计数请切回「本地 DNS」。"
            };
            ui.text(footer_hint).text_sm().muted();
        });

    // ── 01 · 广告域名过滤引擎与规则库（本地 DNS 优先 / 轻量 Hosts 回退） ──
    let enabled_src_cnt = st.hosts_cfg.sources.iter().filter(|s| s.enabled).count();
    ui.collapsible(format!(
        "01 · 广告域名过滤引擎与规则库（已启 {enabled_src_cnt} 源）"
    ))
    .default_open(true)
    .children(|ui| {
        ui.column().w_fill().gap(10).children(|ui| {
            // 引擎切换器：本地 DNS（推荐） vs 轻量 Hosts（≤1万）
            let mut engine = st.hosts_cfg.engine;
            if ui
                .segmented(&mut engine)
                .w_fill()
                .small()
                .aria_label("广告域名拦截引擎")
                .children(|g| {
                    g.item(DomainGuardEngine::LocalDns, "本地 DNS（推荐）");
                    g.item(
                        DomainGuardEngine::Hosts,
                        format!("轻量 Hosts（≤{}）", fmt_compact_cn(MAX_HOSTS_DOMAINS)),
                    );
                })
            {
                let prev_engine = st.hosts_cfg.engine;
                st.hosts_cfg.engine = engine;
                if save_intent_checked(&st.hosts_cfg, actions, "引擎设置") {
                    // 引擎切换可能需要在途的旧引擎停止/还原：即使总开关已关，只要旧服务或托管段仍在也走统一协调入口。
                    let need_apply = st.hosts_cfg.enabled
                        || g.dns_running
                        || g.hosts_active_domains > 0;
                    if need_apply {
                        actions.push(DrawerAction::GuardApplyHosts);
                    } else if prev_engine != engine {
                        actions.push(DrawerAction::Toast {
                            title: "已切换拦截引擎（未启用）".to_string(),
                            desc: None,
                            tone: Tone::Neutral,
                        });
                    }
                } else {
                    st.hosts_cfg.engine = prev_engine;
                }
            }

            let needs_admin = !is_dns_mode || st.hosts_cfg.dns_takeover_system;
            if !snap.elevated && needs_admin {
                let warn = if is_dns_mode {
                    "自动接管物理网卡 DNS (127.0.0.1:53) 需要管理员权限；当前可点击顶栏「提权运行」，或关闭下方网卡接管改用「仅监听模式」。"
                } else {
                    "写入/还原系统 hosts 需要管理员权限；当前可先编辑与订阅规则库，点击顶栏「提权运行」后即可一键生效。"
                };
                ui.alert(warn).warning();
            }
            // 只展示快照里的当次故障/待恢复；草稿里的旧 last_apply_error 在成功后必须消失。
            let current_err_text = ds.error_text();
            if let Some(text) = current_err_text.as_deref() {
                ui.alert(text).danger();
            }
            // P1-10：重启后内存 `dns_last_error` 为空但磁盘持久化 `hosts_last_error` 非空时弱提示。
            let prev_err = if current_err_text.is_none() {
                persisted_last_error(g)
            } else {
                None
            };
            if let Some(prev) = prev_err {
                ui.row()
                    .w_fill()
                    .px(9)
                    .py(6)
                    .bg(t.muted)
                    .border(1, t.border)
                    .rounded_sm()
                    .children(|ui| {
                        ui.text(format!("上次记录的错误：{prev}"))
                            .text_sm()
                            .muted();
                    });
            }
            // 一键兼容降级按钮：仅在显式点击时切换，绝不自动静默切换用户引擎。
            // 注：`ui/drawers.rs` 与 `ui/app.rs` 在本轮白名单外，按钮复用 `guard::apply_*_intent`
            // （与 `switch_to_hosts_engine` / `switch_to_listen_only_fallback` 同源），保存意图后经
            // 既有 `DrawerAction::GuardApplyHosts` -> UI 后台线程 -> `guard::apply_dns` 串行 worker 执行。
            if should_show_dns_fallback(
                g,
                is_dns_mode,
                st.hosts_cfg.dns_takeover_system,
                ds.error.as_deref(),
                prev_err,
            ) {
                ui.column()
                    .w_fill()
                    .p(9)
                    .gap(7)
                    .bg(t.surface)
                    .border(1, t.border)
                    .rounded_md()
                    .children(|ui| {
                        ui.text("检测到本机回环 53 端口可能受阻（不会自动切换），可选兼容模式：")
                            .text_sm()
                            .font_medium();
                        ui.column().w_fill().gap(2).children(|ui| {
                            if ui
                                .button("改用 Hosts 拦截（无端口冲突）")
                                .icon(IconName::Shield)
                                .outline()
                                .small()
                                .disabled(st.hosts_busy || !snap.elevated)
                                .w_fill()
                                .clicked()
                            {
                                let prev_cfg = st.hosts_cfg.clone();
                                guard::apply_hosts_engine_intent(&mut st.hosts_cfg);
                                if save_intent_checked(&st.hosts_cfg, actions, "Hosts 拦截模式")
                                {
                                    actions.push(DrawerAction::GuardApplyHosts);
                                } else {
                                    st.hosts_cfg = prev_cfg;
                                }
                            }
                            let hosts_cap = if snap.elevated {
                                "精确域名 ≤10,000、无端口 53 冲突、零加速器影响"
                            } else {
                                "精确域名 ≤10,000、无端口 53 冲突、零加速器影响（需先点击顶栏「提权运行」）"
                            };
                            ui.text(hosts_cap).text_sm().muted();
                        });
                        ui.column().w_fill().gap(2).children(|ui| {
                            let target_port = listen_only_target_port(st.hosts_cfg.dns_listen_port);
                            let listen_label = format!("仅监听 {target_port}（配合代理上游）");
                            if ui
                                .button(&listen_label)
                                .icon(IconName::Zap)
                                .outline()
                                .small()
                                .disabled(st.hosts_busy)
                                .w_fill()
                                .clicked()
                            {
                                let prev_cfg = st.hosts_cfg.clone();
                                let prev_port_text = st.dns_port_text.clone();
                                guard::apply_listen_only_fallback_intent(&mut st.hosts_cfg);
                                st.dns_port_text = st.hosts_cfg.dns_listen_port.to_string();
                                let save_label = format!("仅监听 {target_port} 模式");
                                if save_intent_checked(&st.hosts_cfg, actions, &save_label) {
                                    actions.push(DrawerAction::GuardApplyHosts);
                                } else {
                                    st.hosts_cfg = prev_cfg;
                                    st.dns_port_text = prev_port_text;
                                }
                            }
                            ui.text("全量通配规则 + 实时计数，不改系统 DNS，需配合 Clash/Mihomo 等上游")
                                .text_sm()
                                .muted();
                        });
                    });
            }

            // 域名过滤总开关
            let main_switch_label = if is_dns_mode {
                "启用本地 DNS 广告拦截（热重载零中断，不写大 Hosts）"
            } else {
                "启用轻量分段 Hosts 拦截（上限 1 万域防系统卡顿）"
            };
            if ui
                .switch(&mut st.hosts_cfg.enabled, main_switch_label)
                .disabled(needs_admin && !snap.elevated)
                .changed()
            {
                if st.hosts_cfg.enabled {
                    if save_intent_checked(&st.hosts_cfg, actions, "守护开关") {
                        actions.push(DrawerAction::GuardApplyHosts);
                    } else {
                        st.hosts_cfg.enabled = false;
                    }
                } else {
                    // 停用不预先把 enabled=false 落盘：clear_guard 仅在最终核验停止/还原成功后提交关闭意图。
                    actions.push(DrawerAction::GuardClearHosts);
                }
            }

            if is_dns_mode {
                // 网卡自动接管开关（安全跳过 Clash/Mihomo/Wintun/WSL）
                if ui
                    .switch(
                        &mut st.hosts_cfg.dns_takeover_system,
                        "自动接管物理网卡 DNS → 127.0.0.1（自动跳过 Clash/TUN 虚拟网卡）",
                    )
                    .changed()
                {
                    let prev_takeover = !st.hosts_cfg.dns_takeover_system;
                    let prev_port = st.hosts_cfg.dns_listen_port;
                    let prev_port_text = st.dns_port_text.clone();
                    if st.hosts_cfg.dns_takeover_system {
                        st.hosts_cfg.dns_listen_port = dns::DEFAULT_DNS_PORT;
                        st.dns_port_text = dns::DEFAULT_DNS_PORT.to_string();
                    } else if st.hosts_cfg.dns_listen_port == dns::DEFAULT_DNS_PORT {
                        st.hosts_cfg.dns_listen_port = guard::LISTEN_ONLY_FALLBACK_PORT;
                        st.dns_port_text = guard::LISTEN_ONLY_FALLBACK_PORT.to_string();
                    }
                    if save_intent_checked(&st.hosts_cfg, actions, "网卡接管设置") {
                        if st.hosts_cfg.enabled
                            && (!st.hosts_cfg.dns_takeover_system || snap.elevated)
                        {
                            actions.push(DrawerAction::GuardApplyHosts);
                        }
                    } else {
                        st.hosts_cfg.dns_takeover_system = prev_takeover;
                        st.hosts_cfg.dns_listen_port = prev_port;
                        st.dns_port_text = prev_port_text;
                    }
                }

                // 顶部快捷操作条
                ui.row().w_fill().gap(6).children(|ui| {
                    if ui
                        .button("更新规则库")
                        .icon(IconName::Refresh)
                        .primary()
                        .small()
                        .loading(st.hosts_busy)
                        .w_fill()
                        .clicked()
                    {
                        actions.push(DrawerAction::GuardRefreshSources {
                            apply_after: st.hosts_cfg.enabled
                                && (!st.hosts_cfg.dns_takeover_system || snap.elevated),
                        });
                    }
                    if ui
                        .button("重载规则")
                        .icon(IconName::Zap)
                        .outline()
                        .small()
                        .disabled(
                            !st.hosts_cfg.enabled
                                || (st.hosts_cfg.dns_takeover_system && !snap.elevated),
                        )
                        .tooltip(if !st.hosts_cfg.enabled {
                            "请先启用上方本地 DNS 广告拦截开关"
                        } else if st.hosts_cfg.dns_takeover_system && !snap.elevated {
                            "自动接管系统 DNS 需要管理员权限"
                        } else {
                            "重新编译并热重载当前规则"
                        })
                        .clicked()
                    {
                        actions.push(DrawerAction::GuardApplyHosts);
                    }
                });
                ui.row().w_fill().gap(6).children(|ui| {
                    if ui
                        .button("紧急恢复网卡 DNS")
                        .icon(IconName::Shield)
                        .outline()
                        .small()
                        .disabled(!snap.elevated)
                        .w_fill()
                        .clicked()
                    {
                        actions.push(DrawerAction::GuardEmergencyRestoreDns);
                    }
                    if ui
                        .button("导出合并规则")
                        .icon(IconName::FileText)
                        .outline()
                        .small()
                        .w_fill()
                        .clicked()
                    {
                        match hosts::export_merged_rules_to_config_dir(&st.hosts_cfg) {
                            Ok((p, n)) => actions.push(DrawerAction::Toast {
                                title: format!("已导出 {n} 条剪枝根域规则"),
                                desc: Some(p.display().to_string()),
                                tone: Tone::Success,
                            }),
                            Err(e) => actions.push(DrawerAction::Toast {
                                title: "导出失败".to_string(),
                                desc: Some(e),
                                tone: Tone::Danger,
                            }),
                        }
                    }
                });

                // 实时被拦广告域名日志（最新 6 条，支持一键「放行」热重载白名单）
                let recent_dns = dns::recent_blocks();
                if !recent_dns.is_empty() {
                    ui.text(format!(
                        "最近拦截的广告域名（共 {} 条，展示最新 6 条）：",
                        recent_dns.len()
                    ))
                    .text_sm()
                    .font_medium();
                    ui.column().w_fill().gap(5).children(|ui| {
                        for ev in recent_dns.iter().take(6) {
                            let age = unix_secs().saturating_sub(ev.time_unix);
                            let ago = if age < 60 {
                                format!("{age}s 前")
                            } else {
                                format!("{}m 前", age / 60)
                            };
                            ui.row()
                                .w_fill()
                                .px(9)
                                .py(6)
                                .bg(t.surface)
                                .border(1, t.border)
                                .rounded_sm()
                                .items_center()
                                .justify_between()
                                .gap(6)
                                .children(|ui| {
                                    ui.column().w_fill().gap(1).children(|ui| {
                                        ui.row().gap(5).items_center().children(|ui| {
                                            ui.badge(ev.qtype_label()).tone(Tone::Neutral);
                                            ui.text(&ev.domain)
                                                .text_sm()
                                                .mono()
                                                .font_medium()
                                                .truncate();
                                        });
                                        ui.text(format!("命中 {} · {ago}", ev.matched_rule))
                                            .text_sm()
                                            .muted()
                                            .truncate();
                                    });
                                    if ui.button("放行").outline().small().clicked() {
                                        actions.push(DrawerAction::GuardWhitelistBlockedDomain(
                                            ev.domain.clone(),
                                        ));
                                    }
                                });
                        }
                    });
                } else if g.dns_running {
                    ui.text("本地 DNS 正在监听，广告域名命中后将实时显示于此并支持一键放行白名单。")
                        .text_sm()
                        .muted();
                }

                // 折叠：上游 DNS、拦截回复模式与端口
                ui.collapsible(format!(
                    "DNS 上游与高级选项（上游 {}）",
                    st.hosts_cfg.dns_upstream
                ))
                .children(|ui| {
                    ui.column().w_fill().gap(8).children(|ui| {
                        // 上游协议：普通 UDP vs 加密 DoH（HTTPS 443）
                        ui.row()
                            .w_fill()
                            .justify_between()
                            .items_center()
                            .gap(8)
                            .children(|ui| {
                                ui.text("上游协议").text_sm().muted();
                                let mut proto = st.hosts_cfg.dns_upstream_protocol;
                                if ui
                                    .segmented(&mut proto)
                                    .small()
                                    .aria_label("DNS 上游协议")
                                    .children(|g| {
                                        g.item(hosts::DnsUpstreamProtocol::Udp, "普通 UDP");
                                        g.item(
                                            hosts::DnsUpstreamProtocol::Doh,
                                            "加密 DoH（HTTPS 443）",
                                        );
                                    })
                                {
                                    let prev_proto = st.hosts_cfg.dns_upstream_protocol;
                                    let prev_url = st.hosts_cfg.dns_doh_url.clone();
                                    st.hosts_cfg.dns_upstream_protocol = proto;
                                    if proto == hosts::DnsUpstreamProtocol::Doh {
                                        match guard::doh::validate_doh_url(&st.hosts_cfg.dns_doh_url) {
                                            Ok(norm) => st.hosts_cfg.dns_doh_url = norm,
                                            Err(e) => {
                                                st.hosts_cfg.dns_upstream_protocol = prev_proto;
                                                st.hosts_cfg.dns_doh_url = prev_url;
                                                actions.push(DrawerAction::Toast {
                                                    title: "DoH 地址无效".to_string(),
                                                    desc: Some(e),
                                                    tone: Tone::Danger,
                                                });
                                                return;
                                            }
                                        }
                                    }
                                    if save_intent_checked(&st.hosts_cfg, actions, "上游协议") {
                                        if can_apply_now(&st.hosts_cfg, snap.elevated) {
                                            actions.push(DrawerAction::GuardApplyHosts);
                                        } else {
                                            let desc = if proto == hosts::DnsUpstreamProtocol::Doh {
                                                format!("加密 DoH：{}", st.hosts_cfg.dns_doh_url)
                                            } else {
                                                format!("普通 UDP：{}", st.hosts_cfg.dns_upstream)
                                            };
                                            actions.push(DrawerAction::Toast {
                                                title: "已保存上游协议".to_string(),
                                                desc: Some(desc),
                                                tone: Tone::Success,
                                            });
                                        }
                                    } else {
                                        st.hosts_cfg.dns_upstream_protocol = prev_proto;
                                        st.hosts_cfg.dns_doh_url = prev_url;
                                    }
                                }
                            });
                        if st.hosts_cfg.dns_upstream_protocol == hosts::DnsUpstreamProtocol::Doh {
                            ui.text("加密 DoH 上游（RFC 8484，走系统证书链严格校验）：")
                                .text_sm()
                                .muted();
                            ui.row().w_fill().gap(6).children(|ui| {
                                for (label, url) in [
                                    ("阿里", "https://dns.alidns.com/dns-query"),
                                    ("腾讯", "https://doh.pub/dns-query"),
                                    ("AdGuard", "https://dns.adguard-dns.com/dns-query"),
                                    ("Cloudflare", "https://cloudflare-dns.com/dns-query"),
                                ] {
                                    let selected = st.hosts_cfg.dns_doh_url.trim() == url;
                                    let btn = ui
                                        .button(label)
                                        .small()
                                        .w_fill()
                                        .when(selected, |b| b.primary())
                                        .when(!selected, |b| b.outline());
                                    if btn.clicked() {
                                        let prev_url = st.hosts_cfg.dns_doh_url.clone();
                                        st.hosts_cfg.dns_doh_url = url.to_string();
                                        if save_intent_checked(&st.hosts_cfg, actions, "DoH 上游") {
                                            if can_apply_now(&st.hosts_cfg, snap.elevated) {
                                                actions.push(DrawerAction::GuardApplyHosts);
                                            } else {
                                                actions.push(DrawerAction::Toast {
                                                    title: "已保存 DoH 上游".to_string(),
                                                    desc: Some(st.hosts_cfg.dns_doh_url.clone()),
                                                    tone: Tone::Success,
                                                });
                                            }
                                        } else {
                                            st.hosts_cfg.dns_doh_url = prev_url;
                                        }
                                    }
                                }
                            });
                            ui.field("自定义 DoH URL（仅 https://）").children(|ui| {
                                ui.row().w_fill().gap(6).children(|ui| {
                                    let _ = ui
                                        .text_input(&mut st.hosts_cfg.dns_doh_url)
                                        .placeholder("https://dns.alidns.com/dns-query")
                                        .w_fill()
                                        .small();
                                    if ui.button("应用").outline().small().clicked() {
                                        match guard::doh::validate_doh_url(&st.hosts_cfg.dns_doh_url) {
                                            Ok(norm) => {
                                                st.hosts_cfg.dns_doh_url = norm;
                                                if save_intent_checked(&st.hosts_cfg, actions, "DoH 上游") {
                                                    if can_apply_now(&st.hosts_cfg, snap.elevated) {
                                                        actions.push(DrawerAction::GuardApplyHosts);
                                                    } else {
                                                        actions.push(DrawerAction::Toast {
                                                            title: "已保存 DoH 上游".to_string(),
                                                            desc: Some(st.hosts_cfg.dns_doh_url.clone()),
                                                            tone: Tone::Success,
                                                        });
                                                    }
                                                }
                                            }
                                            Err(e) => {
                                                actions.push(DrawerAction::Toast {
                                                    title: "DoH 地址无效（未保存）".to_string(),
                                                    desc: Some(e),
                                                    tone: Tone::Danger,
                                                });
                                            }
                                        }
                                    }
                                });
                            });
                            ui.text("UDP 上游（当前 dns_upstream）保留为 DoH 失败与自举回退")
                                .text_sm()
                                .muted();
                        }
                        let udp_hint = if st.hosts_cfg.dns_upstream_protocol == hosts::DnsUpstreamProtocol::Doh {
                            "UDP 回退上游快捷切换（供 DoH 失败与自举回退使用，自动防自身回环）："
                        } else {
                            "快捷切换上游 DNS（用于正常域名转发，自动防自身回环）："
                        };
                        ui.text(udp_hint)
                            .text_sm()
                            .muted();
                        ui.row().w_fill().gap(6).children(|ui| {
                            for (label, ip) in [
                                ("阿里 223.5.5.5", "223.5.5.5"),
                                ("腾讯 119.29.29.29", "119.29.29.29"),
                                ("CF 1.1.1.1", "1.1.1.1"),
                            ] {
                                let selected = st.hosts_cfg.dns_upstream.trim() == ip;
                                let btn = ui
                                    .button(label)
                                    .small()
                                    .w_fill()
                                    .when(selected, |b| b.primary())
                                    .when(!selected, |b| b.outline());
                                if btn.clicked() {
                                    let prev_upstream = st.hosts_cfg.dns_upstream.clone();
                                    st.hosts_cfg.dns_upstream = ip.to_string();
                                    if save_intent_checked(&st.hosts_cfg, actions, "上游 DNS") {
                                        if can_apply_now(&st.hosts_cfg, snap.elevated) {
                                            actions.push(DrawerAction::GuardApplyHosts);
                                        } else if !st.hosts_cfg.enabled {
                                            actions.push(DrawerAction::Toast {
                                                title: "已保存上游 DNS".to_string(),
                                                desc: Some(st.hosts_cfg.dns_upstream.clone()),
                                                tone: Tone::Success,
                                            });
                                        } else {
                                            actions.push(DrawerAction::Toast {
                                                title: "已保存上游 DNS（待提权后生效）".to_string(),
                                                desc: Some(st.hosts_cfg.dns_upstream.clone()),
                                                tone: Tone::Warning,
                                            });
                                        }
                                    } else {
                                        st.hosts_cfg.dns_upstream = prev_upstream;
                                    }
                                }
                            }
                        });
                        ui.field("自定义上游 DNS（IP 或 IP:端口）").children(|ui| {
                            ui.row().w_fill().gap(6).children(|ui| {
                                let _ = ui
                                    .text_input(&mut st.hosts_cfg.dns_upstream)
                                    .placeholder("223.5.5.5 或 127.0.0.1:7874")
                                    .w_fill()
                                    .small();
                                if ui.button("应用").outline().small().clicked() {
                                    // 文本输入是未提交草稿：保存失败不回滚输入框内容，只提示错误。
                                    if save_intent_checked(&st.hosts_cfg, actions, "上游 DNS") {
                                        if can_apply_now(&st.hosts_cfg, snap.elevated) {
                                            actions.push(DrawerAction::GuardApplyHosts);
                                        } else {
                                            actions.push(DrawerAction::Toast {
                                                title: "已保存上游 DNS".to_string(),
                                                desc: Some(st.hosts_cfg.dns_upstream.clone()),
                                                tone: Tone::Success,
                                            });
                                        }
                                    }
                                }
                            });
                        });
                        ui.row()
                            .w_fill()
                            .justify_between()
                            .items_center()
                            .gap(8)
                            .children(|ui| {
                                ui.text("拦截回复方式").text_sm().muted();
                                let mut bmode = st.hosts_cfg.dns_block_mode;
                                if ui
                                    .segmented(&mut bmode)
                                    .small()
                                    .aria_label("DNS 拦截回复模式")
                                    .children(|g| {
                                        g.item(DnsBlockMode::ZeroIp, "0.0.0.0（推荐）");
                                        g.item(DnsBlockMode::NxDomain, "NXDOMAIN");
                                    })
                                {
                                    let prev_mode = st.hosts_cfg.dns_block_mode;
                                    st.hosts_cfg.dns_block_mode = bmode;
                                    if save_intent_checked(&st.hosts_cfg, actions, "拦截回复方式") {
                                        if can_apply_now(&st.hosts_cfg, snap.elevated) {
                                            actions.push(DrawerAction::GuardApplyHosts);
                                        }
                                    } else {
                                        st.hosts_cfg.dns_block_mode = prev_mode;
                                    }
                                }
                            });
                        if !st.hosts_cfg.dns_takeover_system {
                            ui.field("仅监听端口（可配置给 Mihomo / Clash 作为上游）")
                                .children(|ui| {
                                    ui.row().w_fill().gap(6).children(|ui| {
                                        let _ = ui
                                            .text_input(&mut st.dns_port_text)
                                            .placeholder("15353")
                                            .w_fill()
                                            .small();
                                        if ui.button("更新端口").outline().small().clicked() {
                                            match st.dns_port_text.trim().parse::<u16>() {
                                                Ok(p) if p >= 53 => {
                                                    let prev_port = st.hosts_cfg.dns_listen_port;
                                                    st.hosts_cfg.dns_listen_port = p;
                                                    if save_intent_checked(&st.hosts_cfg, actions, "监听端口") {
                                                        if can_apply_now(&st.hosts_cfg, snap.elevated) {
                                                            actions.push(DrawerAction::GuardApplyHosts);
                                                        }
                                                    } else {
                                                        // 保留输入框文本供重试，只回滚已保存意图。
                                                        st.hosts_cfg.dns_listen_port = prev_port;
                                                    }
                                                }
                                                _ => actions.push(DrawerAction::Toast {
                                                    title: "端口无效".to_string(),
                                                    desc: Some("请输入 53 ~ 65535 之间的端口号".to_string()),
                                                    tone: Tone::Warning,
                                                }),
                                            }
                                        }
                                    });
                                });
                        }
                    });
                });

                // 折叠：免证书 HTTP 代理（CONNECT 域名级过滤，绕过加速器对本机 UDP 53 的拦截）
                ui.collapsible("免证书 HTTP 代理（绕过加速器 UDP 53 拦截）")
                    .children(|ui| {
                        ui.column().w_fill().gap(8).children(|ui| {
                            ui.text("仅监听 127.0.0.1：不解析 TLS 内容、不安装根证书，只在 CONNECT / HTTP Host 域名命中规则时拒绝连接。")
                                .text_sm()
                                .muted();

                            if ui
                                .switch(
                                    &mut st.hosts_cfg.http_proxy_enabled,
                                    "启用 HTTP 代理监听（127.0.0.1，免证书）",
                                )
                                .changed()
                            {
                                let prev = !st.hosts_cfg.http_proxy_enabled;
                                if save_intent_checked(&st.hosts_cfg, actions, "HTTP 代理监听") {
                                    if can_apply_now(&st.hosts_cfg, snap.elevated)
                                        || g.http_proxy_running
                                        || st.hosts_cfg.http_proxy_manage_system
                                    {
                                        actions.push(DrawerAction::GuardApplyHosts);
                                    } else {
                                        actions.push(DrawerAction::Toast {
                                            title: "已保存 HTTP 代理监听设置".to_string(),
                                            desc: Some("当前守护未运行或需提权，开启本地 DNS 守护后自动生效".to_string()),
                                            tone: Tone::Success,
                                        });
                                    }
                                } else {
                                    st.hosts_cfg.http_proxy_enabled = prev;
                                }
                            }

                            ui.field("HTTP 代理监听端口（1024 ~ 65535）").children(|ui| {
                                ui.row().w_fill().gap(6).children(|ui| {
                                    let _ = ui
                                        .text_input(&mut st.http_proxy_port_text)
                                        .placeholder("15380")
                                        .w_fill()
                                        .small();
                                    if ui.button("应用端口").outline().small().clicked() {
                                        match st.http_proxy_port_text.trim().parse::<u16>() {
                                            Ok(p) if (1024..=65535).contains(&p) && p != st.hosts_cfg.dns_listen_port => {
                                                let prev_port = st.hosts_cfg.http_proxy_port;
                                                st.hosts_cfg.http_proxy_port = p;
                                                if save_intent_checked(&st.hosts_cfg, actions, "HTTP 代理端口") {
                                                    if can_apply_now(&st.hosts_cfg, snap.elevated) || g.http_proxy_running {
                                                        actions.push(DrawerAction::GuardApplyHosts);
                                                    } else {
                                                        actions.push(DrawerAction::Toast {
                                                            title: "已保存 HTTP 代理端口".to_string(),
                                                            desc: Some(format!("端口 {p}（开启守护后生效）")),
                                                            tone: Tone::Success,
                                                        });
                                                    }
                                                } else {
                                                    st.hosts_cfg.http_proxy_port = prev_port;
                                                }
                                            }
                                            _ => actions.push(DrawerAction::Toast {
                                                title: "HTTP 代理端口无效".to_string(),
                                                desc: Some(format!(
                                                    "请输入 1024 ~ 65535 之间的端口，且不能与 DNS 监听端口（{}）相同",
                                                    st.hosts_cfg.dns_listen_port
                                                )),
                                                tone: Tone::Warning,
                                            }),
                                        }
                                    }
                                });
                            });

                            if ui
                                .switch(
                                    &mut st.hosts_cfg.http_proxy_manage_system,
                                    "设为 Windows 系统代理（自动备份，关闭自动恢复）",
                                )
                                .changed()
                            {
                                let prev_manage = !st.hosts_cfg.http_proxy_manage_system;
                                let prev_enabled = st.hosts_cfg.http_proxy_enabled;
                                let mut linked = false;
                                if st.hosts_cfg.http_proxy_manage_system && !st.hosts_cfg.http_proxy_enabled {
                                    st.hosts_cfg.http_proxy_enabled = true;
                                    linked = true;
                                }
                                if save_intent_checked(&st.hosts_cfg, actions, "系统代理设置") {
                                    if linked {
                                        actions.push(DrawerAction::Toast {
                                            title: "已联动开启本地 HTTP 代理监听".to_string(),
                                            desc: Some("系统代理需依赖本地监听端口，已一并启用并保存".to_string()),
                                            tone: Tone::Success,
                                        });
                                    }
                                    if can_apply_now(&st.hosts_cfg, snap.elevated)
                                        || g.http_proxy_running
                                        || !st.hosts_cfg.http_proxy_manage_system
                                    {
                                        actions.push(DrawerAction::GuardApplyHosts);
                                    } else if !linked {
                                        actions.push(DrawerAction::Toast {
                                            title: "已保存系统代理设置".to_string(),
                                            desc: Some("开启本地 DNS 守护后生效；关闭/退出会自动恢复原系统代理".to_string()),
                                            tone: Tone::Success,
                                        });
                                    }
                                } else {
                                    st.hosts_cfg.http_proxy_manage_system = prev_manage;
                                    st.hosts_cfg.http_proxy_enabled = prev_enabled;
                                }
                            }
                            ui.text("说明：只过滤走系统代理的浏览器/软件，HTTPS 域名在 CONNECT 阶段拦截；关闭/退出会恢复原系统代理（如 Clash 7897 配置）。")
                                .text_sm()
                                .muted();

                            let proxy_status_line = if g.http_proxy_running {
                                format!(
                                    "运行中 127.0.0.1:{} · 本次拦截 {} 次 · 活跃连接 {}",
                                    g.http_proxy_port,
                                    fmt_count(g.http_proxy_blocked_session),
                                    g.http_proxy_active_conns
                                )
                            } else {
                                let reason = if !st.hosts_cfg.http_proxy_enabled {
                                    "开关未启用".to_string()
                                } else if let Some(err) = guard::http_proxy_last_error() {
                                    format!("未启动/已安全收敛：{err}")
                                } else if !st.hosts_cfg.enabled {
                                    "域名守护总开关未开启，当前仅保存了配置意图".to_string()
                                } else if !g.dns_running {
                                    "本地 DNS 监听未就绪".to_string()
                                } else {
                                    "待应用或正在后台协调".to_string()
                                };
                                format!("未运行（{reason}）")
                            };
                            ui.text(proxy_status_line).text_sm().muted();
                        });
                    });
            } else {
                // 轻量 Hosts 模式操作条
                ui.row().w_fill().gap(6).children(|ui| {
                    if ui
                        .button("更新规则库")
                        .icon(IconName::Refresh)
                        .primary()
                        .small()
                        .loading(st.hosts_busy)
                        .w_fill()
                        .clicked()
                    {
                        actions.push(DrawerAction::GuardRefreshSources {
                            apply_after: st.hosts_cfg.enabled && snap.elevated,
                        });
                    }
                    if ui
                        .button("应用 Hosts")
                        .icon(IconName::Zap)
                        .outline()
                        .small()
                        .disabled(!snap.elevated)
                        .clicked()
                    {
                        actions.push(DrawerAction::GuardApplyHosts);
                    }
                });
                ui.row().w_fill().gap(6).children(|ui| {
                    if ui
                        .button("清空并还原 Hosts")
                        .icon(IconName::Close)
                        .outline()
                        .small()
                        .disabled(!snap.elevated)
                        .w_fill()
                        .clicked()
                    {
                        actions.push(DrawerAction::GuardClearHosts);
                    }
                    if ui
                        .button("导出合并规则")
                        .icon(IconName::FileText)
                        .outline()
                        .small()
                        .w_fill()
                        .clicked()
                    {
                        match hosts::export_merged_rules_to_config_dir(&st.hosts_cfg) {
                            Ok((p, n)) => actions.push(DrawerAction::Toast {
                                title: format!("已导出 {n} 条剪枝根域规则"),
                                desc: Some(p.display().to_string()),
                                tone: Tone::Success,
                            }),
                            Err(e) => actions.push(DrawerAction::Toast {
                                title: "导出失败".to_string(),
                                desc: Some(e),
                                tone: Tone::Danger,
                            }),
                        }
                    }
                });
            }

            // 规则库源列表（内置 + 4 套现成公开规则库预设 + 用户自定义订阅/本地源）
            ui.text("规则库来源（兼容 AdGuard / anti-AD / Hosts / Dnsmasq / Clash / 纯域名）：")
                .text_sm()
                .font_medium();
            // 保存失败时回滚到本帧编辑前；保存成功才保留编辑，不整份覆盖草稿。
            let sources_before = st.hosts_cfg.sources.clone();
            let mut src_dirty = false;
            let mut remove_src_idx: Option<usize> = None;
            ui.column().w_fill().gap(6).children(|ui| {
                for (idx, src) in st.hosts_cfg.sources.iter_mut().enumerate() {
                    let count_tag = if src.domain_count > 0 {
                        format!("{} 条", fmt_count(src.domain_count as u64))
                    } else if src.is_remote() {
                        "待更新".to_string()
                    } else {
                        "未解析".to_string()
                    };
                    let badge_tone = if src.last_error.is_some() {
                        Tone::Danger
                    } else if src.domain_count > 0 {
                        Tone::Success
                    } else {
                        Tone::Neutral
                    };
                    ui.column()
                        .w_fill()
                        .px(9)
                        .py(7)
                        .gap(3)
                        .bg(t.surface)
                        .border(1, t.border)
                        .rounded_sm()
                        .children(|ui| {
                            ui.row()
                                .w_fill()
                                .justify_between()
                                .items_center()
                                .gap(6)
                                .children(|ui| {
                                    if ui.checkbox(&mut src.enabled, &src.name).changed() {
                                        src_dirty = true;
                                    }
                                    ui.row().gap(4).items_center().children(|ui| {
                                        ui.badge(&count_tag).tone(badge_tone);
                                        if !src.builtin
                                            && ui
                                                .button("删除源")
                                                .icon(IconName::Close)
                                                .icon_only()
                                                .ghost()
                                                .small()
                                                .tooltip("删除该规则源")
                                                .clicked()
                                        {
                                            remove_src_idx = Some(idx);
                                        }
                                    });
                                });
                            ui.text(&src.location)
                                .text_sm()
                                .mono()
                                .muted()
                                .truncate();
                            if src.ignored_count > 0 {
                                ui.text(format!(
                                    "已自动过滤 {} 条网页元素/路径/局部修饰规则（防误封主站）",
                                    fmt_count(src.ignored_count as u64)
                                ))
                                .text_sm()
                                .muted();
                            }
                            if let Some(ref err) = src.last_error {
                                let stage = src.refresh_stage_label();
                                let msg = if stage.is_empty() {
                                    format!("拉取失败：{err}")
                                } else {
                                    format!("{stage}：{err}")
                                };
                                ui.text(msg).text_sm().text_color(t.danger);
                            }
                        });
                }
            });
            if let Some(i) = remove_src_idx {
                st.hosts_cfg.sources.remove(i);
                src_dirty = true;
            }
            if src_dirty && !save_intent_checked(&st.hosts_cfg, actions, "规则源") {
                st.hosts_cfg.sources = sources_before;
            }

            // 折叠：添加自定义现成规则库（URL 订阅 / 本地文件）
            ui.collapsible("添加新规则库（粘贴 URL 或本地规则路径）")
                .children(|ui| {
                    ui.column().w_fill().gap(8).children(|ui| {
                        ui.field("规则库名称（可选）").children(|ui| {
                            let _ = ui
                                .text_input(&mut st.new_source_name)
                                .placeholder("例如：乘风广告规则 / EasyList China")
                                .w_fill()
                                .small();
                        });
                        ui.field("订阅地址 (https://...) 或本地文件路径").children(|ui| {
                            let _ = ui
                                .text_input(&mut st.new_source_location)
                                .placeholder("https://... 或 C:\\rules\\adlist.txt")
                                .w_fill()
                                .small();
                        });
                        if ui
                            .button("添加并拉取规则库")
                            .icon(IconName::ShieldCheck)
                            .primary()
                            .small()
                            .loading(st.hosts_busy)
                            .w_fill()
                            .clicked()
                        {
                            let loc = st.new_source_location.trim().to_string();
                            let name = st.new_source_name.trim().to_string();
                            if loc.is_empty() {
                                actions.push(DrawerAction::Toast {
                                    title: "请输入规则库 URL 或本地文件路径".to_string(),
                                    desc: None,
                                    tone: Tone::Warning,
                                });
                            } else {
                                actions.push(DrawerAction::GuardAddSource { name, location: loc });
                            }
                        }
                    });
                });

            // 折叠：单条自定义域名屏蔽 / 白名单放行
            ui.collapsible(format!(
                "自定义域名屏蔽与白名单放行（{} 条）",
                st.hosts_cfg.user_rules.len()
            ))
            .children(|ui| {
                ui.column().w_fill().gap(8).children(|ui| {
                    ui.row().w_fill().gap(6).children(|ui| {
                        let _ = ui
                            .text_input(&mut st.new_domain_rule)
                            .placeholder("||ads.example.com^ 或 @@||safe.com^")
                            .w_fill()
                            .small();
                        if ui.button("添加").outline().small().clicked() {
                            let line = st.new_domain_rule.trim().to_string();
                            if !line.is_empty() {
                                let parsed = hosts::parse_ad_rules(&line);
                                if parsed.blocked.is_empty() && parsed.allowed.is_empty() {
                                    actions.push(DrawerAction::Toast {
                                        title: "未识别为有效域名规则".to_string(),
                                        desc: Some(
                                            "示例：||ads.example.com^、@@||allow.com^ 或 ads.example.com"
                                                .to_string(),
                                        ),
                                        tone: Tone::Warning,
                                    });
                                } else {
                                    st.hosts_cfg.user_rules.push(line);
                                    if save_intent_checked(&st.hosts_cfg, actions, "自定义域名规则") {
                                        // 只有真正落盘成功才清空输入框，失败时保留未提交编辑供重试。
                                        st.new_domain_rule.clear();
                                        if can_apply_now(&st.hosts_cfg, snap.elevated) {
                                            actions.push(DrawerAction::GuardApplyHosts);
                                        } else {
                                            actions.push(DrawerAction::Toast {
                                                title: "已添加自定义域名规则".to_string(),
                                                desc: None,
                                                tone: Tone::Success,
                                            });
                                        }
                                    } else {
                                        st.hosts_cfg.user_rules.pop();
                                    }
                                }
                            }
                        }
                    });
                    if ui
                        .button("批量编辑 ad_user_rules.txt")
                        .icon(IconName::FileText)
                        .outline()
                        .small()
                        .w_fill()
                        .clicked()
                    {
                        match main_window::open_config_file(
                            "ad_user_rules.txt",
                            AD_USER_RULES_TEMPLATE,
                        ) {
                            Ok(p) => actions.push(DrawerAction::Toast {
                                title: "已打开自定义域名规则文件".to_string(),
                                desc: Some(p.display().to_string()),
                                tone: Tone::Neutral,
                            }),
                            Err(e) => actions.push(DrawerAction::Toast {
                                title: "打开失败".to_string(),
                                desc: Some(e),
                                tone: Tone::Danger,
                            }),
                        }
                    }
                    let mut remove_rule: Option<usize> = None;
                    for (idx, r) in st.hosts_cfg.user_rules.iter().enumerate() {
                        ui.row()
                            .w_fill()
                            .justify_between()
                            .items_center()
                            .children(|ui| {
                                ui.text(r).text_sm().mono().truncate();
                                if ui.button("删除").ghost().small().clicked() {
                                    remove_rule = Some(idx);
                                }
                            });
                    }
                    if let Some(i) = remove_rule {
                        let removed = st.hosts_cfg.user_rules.remove(i);
                        if save_intent_checked(&st.hosts_cfg, actions, "自定义域名规则") {
                            if can_apply_now(&st.hosts_cfg, snap.elevated) {
                                actions.push(DrawerAction::GuardApplyHosts);
                            }
                        } else {
                            st.hosts_cfg.user_rules.insert(i, removed);
                        }
                    }
                });
            });
        });
    });

    ui.separator();

    // ── 02 · 桌面软件弹窗守护（Win32 SetWinEventHook 零轮询） ──
    let popup_enabled_cnt = st.popup_cfg.rules.iter().filter(|r| r.enabled).count();
    let popup_total_cnt = st.popup_cfg.rules.len();
    ui.collapsible(format!(
        "02 · 桌面弹窗守护（已启 {popup_enabled_cnt}/{popup_total_cnt} 条）"
    ))
    .default_open(true)
    .children(|ui| {
        ui.column().w_fill().gap(10).children(|ui| {
            let mut popup_dirty = false;
            if ui
                .switch(
                    &mut st.popup_cfg.enabled,
                    "启用桌面弹窗守护（EVENT_OBJECT_SHOW 零轮询）",
                )
                .changed()
            {
                popup_dirty = true;
            }

            ui.row()
                .w_fill()
                .justify_between()
                .items_center()
                .gap(8)
                .children(|ui| {
                    ui.text("处置模式").text_sm().muted();
                    let mut mode = st.popup_cfg.mode;
                    if ui
                        .segmented(&mut mode)
                        .small()
                        .aria_label("弹窗处置模式")
                        .children(|g| {
                            g.item(PopupGuardMode::Observe, PopupGuardMode::Observe.label());
                            g.item(PopupGuardMode::Block, PopupGuardMode::Block.label());
                        })
                    {
                        st.popup_cfg.mode = mode;
                        popup_dirty = true;
                    }
                });

            if st.popup_cfg.mode == PopupGuardMode::Observe {
                ui.text("推荐先用「仅观察记录」试跑，确认命中无误后再切「自动拦截」；所有系统壳、AI 引擎与代理进程均受硬保护。")
                    .text_sm()
                    .muted();
            } else {
                ui.text("自动拦截默认优先执行温和隐藏（SW_HIDE），可在下方最近记录中随时一键「还原并加白名单」。")
                    .text_sm()
                    .text_color(t.warning);
            }

            if popup_dirty && let Err(e) = popup::save_config(&st.popup_cfg) {
                actions.push(DrawerAction::Toast {
                    title: "保存弹窗守护配置失败".to_string(),
                    desc: Some(e),
                    tone: Tone::Danger,
                });
            }

            // 快捷行：3 秒抓窗建规 + 打开配置文件
            let pick_label = match st.picker_countdown {
                Some(sec) => format!("请将鼠标移至目标弹窗… ({sec}s)"),
                None => "3 秒指针抓窗建规".to_string(),
            };
            ui.row().w_fill().gap(8).children(|ui| {
                if ui
                    .button(&pick_label)
                    .icon(IconName::Eye)
                    .primary()
                    .small()
                    .loading(st.picker_countdown.is_some())
                    .w_fill()
                    .clicked()
                {
                    actions.push(DrawerAction::GuardStartWindowPick);
                }
                if ui
                    .button("编辑 JSON")
                    .icon(IconName::FileJson)
                    .outline()
                    .small()
                    .clicked()
                {
                    match popup::save_config(&st.popup_cfg) {
                        Ok(()) => match main_window::open_config_file("popup_guard.json", "{}") {
                            Ok(p) => actions.push(DrawerAction::Toast {
                                title: "已打开弹窗规则文件".to_string(),
                                desc: Some(p.display().to_string()),
                                tone: Tone::Neutral,
                            }),
                            Err(e) => actions.push(DrawerAction::Toast {
                                title: "打开失败".to_string(),
                                desc: Some(e),
                                tone: Tone::Danger,
                            }),
                        },
                        Err(e) => actions.push(DrawerAction::Toast {
                            title: "保存弹窗守护配置失败".to_string(),
                            desc: Some(e),
                            tone: Tone::Danger,
                        }),
                    }
                }
            });

            // 最近命中记录（支持一键还原被隐藏窗口并加入白名单）
            let hits = popup::recent_hits();
            if !hits.is_empty() {
                ui.text(format!("最近命中记录（共 {} 条，展示最新 6 条）：", hits.len()))
                    .text_sm()
                    .font_medium();
                ui.column().w_fill().gap(6).children(|ui| {
                    for ev in hits.iter().take(6) {
                        ui.row()
                            .w_fill()
                            .px(10)
                            .py(7)
                            .bg(t.surface)
                            .border(1, t.border)
                            .rounded_sm()
                            .items_center()
                            .justify_between()
                            .gap(6)
                            .children(|ui| {
                                ui.column().w_fill().gap(1).children(|ui| {
                                    ui.text(format!("{} · {}", ev.exe_name, ev.rule_name))
                                        .text_sm()
                                        .font_medium()
                                        .truncate();
                                    let age = unix_secs().saturating_sub(ev.time_unix);
                                    let ago = if age < 60 {
                                        format!("{age}s 前")
                                    } else {
                                        format!("{}m 前", age / 60)
                                    };
                                    let detail = if ev.title.trim().is_empty() {
                                        format!(
                                            "类 {} · {} · {ago}",
                                            ev.class_name,
                                            ev.action_taken.label()
                                        )
                                    } else {
                                        format!(
                                            "{} · {} · {ago}",
                                            ev.title.trim(),
                                            ev.action_taken.label()
                                        )
                                    };
                                    ui.text(detail).text_sm().muted().truncate();
                                });
                                if ev.restored {
                                    ui.badge("已还原").success();
                                } else if ui
                                    .button("还原并加白")
                                    .outline()
                                    .small()
                                    .clicked()
                                {
                                    match popup::restore_and_whitelist_event(ev.id) {
                                        Ok(msg) => {
                                            st.popup_cfg = popup::load_config();
                                            actions.push(DrawerAction::Toast {
                                                title: msg,
                                                desc: None,
                                                tone: Tone::Success,
                                            });
                                        }
                                        Err(e) => actions.push(DrawerAction::Toast {
                                            title: "还原失败".to_string(),
                                            desc: Some(e),
                                            tone: Tone::Danger,
                                        }),
                                    }
                                }
                            });
                    }
                });
            }

            // 折叠：新增自定义弹窗规则 + 导入外部弹窗规则库
            ui.collapsible("新增或导入弹窗规则（支持火绒 JSON / 文本）")
                .children(|ui| {
                    ui.column().w_fill().gap(8).children(|ui| {
                        ui.field("进程名（如 wpsnotify.exe，支持 * 通配）").children(|ui| {
                            let _ = ui
                                .text_input(&mut st.new_popup_exe)
                                .placeholder("wpsnotify.exe")
                                .w_fill()
                                .small();
                        });
                        ui.field("窗口类名（可选，抓窗自动回填）").children(|ui| {
                            let _ = ui
                                .text_input(&mut st.new_popup_class)
                                .placeholder("如 TXGuiFoundation / Qt5QWindow")
                                .w_fill()
                                .small();
                        });
                        ui.field("标题关键词（可选）").children(|ui| {
                            let _ = ui
                                .text_input(&mut st.new_popup_title)
                                .placeholder("如 热点资讯 / 每日推荐")
                                .w_fill()
                                .small();
                        });
                        ui.field("规则名称（可选）").children(|ui| {
                            let _ = ui
                                .text_input(&mut st.new_popup_name)
                                .placeholder("自定义弹窗规则")
                                .w_fill()
                                .small();
                        });
                        let _ = ui.switch(
                            &mut st.new_popup_corner_only,
                            "仅限边角/小尺寸弹窗（防误关主窗口）",
                        );
                        ui.row()
                            .w_fill()
                            .justify_between()
                            .items_center()
                            .gap(8)
                            .children(|ui| {
                                ui.text("命中动作").text_sm().muted();
                                let _ = ui
                                    .segmented(&mut st.new_popup_action)
                                    .small()
                                    .aria_label("新增弹窗规则动作")
                                    .children(|g| {
                                        g.item(PopupAction::Hide, "隐藏");
                                        g.item(PopupAction::Close, "关闭");
                                        g.item(PopupAction::Observe, "仅记录");
                                    });
                            });
                        if ui
                            .button("添加弹窗规则")
                            .icon(IconName::ShieldCheck)
                            .primary()
                            .small()
                            .w_fill()
                            .clicked()
                        {
                            let exe = st.new_popup_exe.trim().to_string();
                            let cls = st.new_popup_class.trim().to_string();
                            let title = st.new_popup_title.trim().to_string();
                            if exe.is_empty() && cls.is_empty() && title.is_empty() {
                                actions.push(DrawerAction::Toast {
                                    title: "请至少填写进程名、类名或标题之一".to_string(),
                                    desc: None,
                                    tone: Tone::Warning,
                                });
                            } else {
                                let name = if st.new_popup_name.trim().is_empty() {
                                    if !exe.is_empty() {
                                        format!("自定义 · {exe}")
                                    } else {
                                        format!("自定义 · {cls}")
                                    }
                                } else {
                                    st.new_popup_name.trim().to_string()
                                };
                                st.popup_cfg.rules.push(PopupRule {
                                    id: format!("usr_{}", unix_ms()),
                                    name: name.clone(),
                                    enabled: true,
                                    builtin: false,
                                    exe,
                                    class_name: cls,
                                    title_pattern: title,
                                    corner_popup_only: st.new_popup_corner_only,
                                    action: st.new_popup_action,
                                });
                                match popup::save_config(&st.popup_cfg) {
                                    Ok(()) => {
                                        st.new_popup_name.clear();
                                        st.new_popup_exe.clear();
                                        st.new_popup_class.clear();
                                        st.new_popup_title.clear();
                                        actions.push(DrawerAction::Toast {
                                            title: format!("已添加弹窗规则：{name}"),
                                            desc: None,
                                            tone: Tone::Success,
                                        });
                                    }
                                    Err(e) => actions.push(DrawerAction::Toast {
                                        title: "保存失败".to_string(),
                                        desc: Some(e),
                                        tone: Tone::Danger,
                                    }),
                                }
                            }
                        }

                        ui.separator();

                        ui.field("从本地文件导入弹窗规则（支持火绒导出 JSON / exe|class|title 文本）")
                            .children(|ui| {
                                ui.row().w_fill().gap(6).children(|ui| {
                                    let _ = ui
                                        .text_input(&mut st.import_popup_path)
                                        .placeholder(r"C:\path\to\popup_rules.json 或 .txt")
                                        .w_fill()
                                        .small();
                                    if ui.button("导入").outline().small().clicked() {
                                        let p = st.import_popup_path.trim().trim_matches('"');
                                        match std::fs::read_to_string(p)
                                            .map_err(|e| format!("读取文件失败：{e}"))
                                            .and_then(|txt| popup::import_popup_rules_text(&txt))
                                        {
                                            Ok(mut rules) => {
                                                let n = rules.len();
                                                st.popup_cfg.rules.append(&mut rules);
                                                match popup::save_config(&st.popup_cfg) {
                                                    Ok(()) => {
                                                        st.import_popup_path.clear();
                                                        actions.push(DrawerAction::Toast {
                                                            title: format!("已导入 {n} 条弹窗规则"),
                                                            desc: None,
                                                            tone: Tone::Success,
                                                        });
                                                    }
                                                    Err(e) => actions.push(DrawerAction::Toast {
                                                        title: "导入后保存失败".to_string(),
                                                        desc: Some(e),
                                                        tone: Tone::Danger,
                                                    }),
                                                }
                                            }
                                            Err(e) => actions.push(DrawerAction::Toast {
                                                title: "导入弹窗规则失败".to_string(),
                                                desc: Some(e),
                                                tone: Tone::Danger,
                                            }),
                                        }
                                    }
                                });
                            });
                    });
                });

            // 折叠：弹窗规则清单与白名单管理
            ui.collapsible(format!(
                "管理全部弹窗规则与白名单（规则 {popup_total_cnt} · 白名单 {}）",
                st.popup_cfg.whitelist_exes.len()
            ))
            .children(|ui| {
                ui.column().w_fill().gap(6).children(|ui| {
                    let mut remove_rule_idx: Option<usize> = None;
                    let mut changed = false;
                    for (idx, rule) in st.popup_cfg.rules.iter_mut().enumerate() {
                        ui.row()
                            .w_fill()
                            .px(8)
                            .py(5)
                            .bg(t.surface)
                            .border(1, t.border)
                            .rounded_sm()
                            .items_center()
                            .justify_between()
                            .gap(6)
                            .children(|ui| {
                                ui.column().w_fill().gap(1).children(|ui| {
                                    if ui.checkbox(&mut rule.enabled, &rule.name).changed() {
                                        changed = true;
                                    }
                                    let matcher = [
                                        (!rule.exe.is_empty()).then_some(rule.exe.as_str()),
                                        (!rule.class_name.is_empty())
                                            .then_some(rule.class_name.as_str()),
                                        (!rule.title_pattern.is_empty())
                                            .then_some(rule.title_pattern.as_str()),
                                    ]
                                    .into_iter()
                                    .flatten()
                                    .collect::<Vec<_>>()
                                    .join(" · ");
                                    ui.text(format!(
                                        "{} ({})",
                                        matcher,
                                        rule.action.label()
                                    ))
                                    .text_sm()
                                    .mono()
                                    .muted()
                                    .truncate();
                                });
                                if !rule.builtin
                                    && ui
                                        .button("删除")
                                        .icon(IconName::Close)
                                        .icon_only()
                                        .ghost()
                                        .small()
                                        .tooltip("删除该弹窗规则")
                                        .clicked()
                                {
                                    remove_rule_idx = Some(idx);
                                }
                            });
                    }
                    if let Some(i) = remove_rule_idx {
                        st.popup_cfg.rules.remove(i);
                        changed = true;
                    }
                    if !st.popup_cfg.whitelist_exes.is_empty() {
                        ui.separator();
                        ui.text("已放行白名单进程（永不拦截）：").text_sm().font_medium();
                        let mut remove_wl: Option<usize> = None;
                        for (idx, exe) in st.popup_cfg.whitelist_exes.iter().enumerate() {
                            ui.row()
                                .w_fill()
                                .justify_between()
                                .items_center()
                                .children(|ui| {
                                    ui.text(exe).text_sm().mono();
                                    if ui.button("移除").ghost().small().clicked() {
                                        remove_wl = Some(idx);
                                    }
                                });
                        }
                        if let Some(i) = remove_wl {
                            st.popup_cfg.whitelist_exes.remove(i);
                            changed = true;
                        }
                    }
                    if changed && let Err(e) = popup::save_config(&st.popup_cfg) {
                        actions.push(DrawerAction::Toast {
                            title: "保存规则变更失败".to_string(),
                            desc: Some(e),
                            tone: Tone::Danger,
                        });
                    }
                });
            });
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_unix_utc_handles_zero_leap_and_normal_dates() {
        assert_eq!(format_unix_utc(0), "暂无");
        assert_eq!(format_unix_utc(-10), "暂无");
        assert_eq!(format_unix_utc(1), "1970-01-01 00:00:01 UTC");
        // 2024-02-29 12:34:56 UTC
        assert_eq!(format_unix_utc(1_709_210_096), "2024-02-29 12:34:56 UTC");
        // 2027-01-01 00:00:00 UTC
        assert_eq!(format_unix_utc(1_798_761_600), "2027-01-01 00:00:00 UTC");
    }

    #[test]
    fn persisted_last_error_only_surfaces_when_memory_error_is_empty() {
        let mut g = GuardSnapshot {
            domain_engine: DomainGuardEngine::LocalDns,
            dns_running: false,
            dns_last_error: None,
            hosts_last_error: Some("上次 10060 超时".to_string()),
            ..GuardSnapshot::default()
        };
        assert_eq!(persisted_last_error(&g), Some("上次 10060 超时"));

        g.dns_last_error = Some("当前错误".to_string());
        assert_eq!(persisted_last_error(&g), None);

        g.dns_last_error = None;
        g.dns_running = true;
        assert_eq!(persisted_last_error(&g), None);

        g.dns_running = false;
        g.domain_engine = DomainGuardEngine::Hosts;
        assert_eq!(persisted_last_error(&g), None);
    }

    #[test]
    fn should_show_dns_fallback_respects_flag_and_error_text() {
        let mut g = GuardSnapshot {
            domain_engine: DomainGuardEngine::LocalDns,
            dns_fallback_suggested: true,
            ..GuardSnapshot::default()
        };
        assert!(should_show_dns_fallback(&g, true, true, None, None));
        assert!(!should_show_dns_fallback(&g, false, false, None, None));

        g.dns_fallback_suggested = false;
        assert!(should_show_dns_fallback(
            &g,
            true,
            true,
            Some("loopback_sport53_blocked=true"),
            None
        ));
        assert!(should_show_dns_fallback(
            &g,
            true,
            true,
            None,
            Some("os error 10060")
        ));
        assert!(!should_show_dns_fallback(&g, true, false, Some("10060"), None));
        g.dns_takeover_active = true;
        assert!(!should_show_dns_fallback(&g, true, true, Some("10060"), None));
    }

    #[test]
    fn listen_only_target_port_matches_intent_transform() {
        assert_eq!(listen_only_target_port(0), guard::LISTEN_ONLY_FALLBACK_PORT);
        assert_eq!(listen_only_target_port(53), guard::LISTEN_ONLY_FALLBACK_PORT);
        assert_eq!(listen_only_target_port(15353), 15353);
        assert_eq!(listen_only_target_port(1053), 1053);
        // 自定义 5353 非默认回退端口（非 0 非 53），切换仅监听意图时仍保留不覆盖。
        assert_eq!(listen_only_target_port(5353), 5353);
    }
}
