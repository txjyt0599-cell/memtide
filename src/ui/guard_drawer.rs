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
use crate::policy::StatusSnapshot;
use crate::proc_util::{unix_ms, unix_secs};

use super::drawers::DrawerAction;
use super::main_window;

/// 「守护」抽屉的双向绑定状态（含表单草稿与异步执行态）。
#[derive(Debug, Clone)]
pub struct GuardUiState {
    pub popup_cfg: PopupGuardConfig,
    pub hosts_cfg: HostsGuardConfig,
    pub hosts_busy: bool,
    pub picker_countdown: Option<u8>,
    pub dns_port_text: String,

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
        Self {
            popup_cfg: popup::load_config(),
            hosts_cfg,
            hosts_busy: false,
            picker_countdown: None,
            dns_port_text,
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

    // ── 顶部直观三列拦截统计仪表卡 ──
    let (pop_badge, pop_tone) = if !st.popup_cfg.enabled {
        ("已关闭".to_string(), Tone::Neutral)
    } else if st.popup_cfg.mode == PopupGuardMode::Observe {
        ("观察中".to_string(), Tone::Warning)
    } else {
        ("拦截中".to_string(), Tone::Success)
    };
    let (domain_badge, domain_tone) = if st.hosts_busy {
        ("处理中…".to_string(), Tone::Warning)
    } else if is_dns_mode {
        if g.dns_running && g.dns_takeover_active {
            (format!("127.0.0.1:{}", g.dns_listen_port), Tone::Success)
        } else if g.dns_running {
            (format!("仅监听 :{}", g.dns_listen_port), Tone::Accent)
        } else if st.hosts_cfg.enabled {
            ("待启动".to_string(), Tone::Warning)
        } else {
            ("已关闭".to_string(), Tone::Neutral)
        }
    } else if st.hosts_cfg.enabled {
        ("Hosts 生效".to_string(), Tone::Success)
    } else if g.hosts_active_domains > 0 {
        ("有托管残留".to_string(), Tone::Warning)
    } else {
        ("已关闭".to_string(), Tone::Neutral)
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
                    let roots = if g.dns_loaded_pruned_roots > 0 {
                        g.dns_loaded_pruned_roots
                    } else {
                        g.hosts_active_domains
                    };
                    let sub = if g.dns_running {
                        format!("原 {} · <0.1ms", fmt_compact_cn(g.dns_loaded_raw_rules))
                    } else {
                        format!("已启 {} 个规则库", g.hosts_sources_enabled)
                    };
                    counter_tile(
                        ui,
                        "DNS 规则根域",
                        &fmt_count(roots as u64),
                        &sub,
                        if g.dns_running { t.success } else { t.foreground },
                    );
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
                st.hosts_cfg.engine = engine;
                let _ = hosts::save_config(&st.hosts_cfg);
                if st.hosts_cfg.enabled {
                    actions.push(DrawerAction::GuardApplyHosts);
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
            if let Some(ref err) = st.hosts_cfg.last_apply_error {
                ui.alert(format!("最近应用失败：{err}")).danger();
            }

            // 域名过滤总开关
            let main_switch_label = if is_dns_mode {
                "启用本地 DNS 广告拦截（热重载零中断，不写大 Hosts）"
            } else {
                "启用轻量分段 Hosts 拦截（上限 1 万域防系统卡顿）"
            };
            if ui
                .switch(&mut st.hosts_cfg.enabled, main_switch_label)
                .disabled((needs_admin && !snap.elevated) || st.hosts_busy)
                .changed()
            {
                let _ = hosts::save_config(&st.hosts_cfg);
                actions.push(DrawerAction::GuardApplyHosts);
            }

            if is_dns_mode {
                // 网卡自动接管开关（安全跳过 Clash/Mihomo/Wintun/WSL）
                if ui
                    .switch(
                        &mut st.hosts_cfg.dns_takeover_system,
                        "自动接管物理网卡 DNS → 127.0.0.1（自动跳过 Clash/TUN 虚拟网卡）",
                    )
                    .disabled(st.hosts_busy)
                    .changed()
                {
                    if st.hosts_cfg.dns_takeover_system {
                        st.hosts_cfg.dns_listen_port = dns::DEFAULT_DNS_PORT;
                        st.dns_port_text = dns::DEFAULT_DNS_PORT.to_string();
                    } else if st.hosts_cfg.dns_listen_port == dns::DEFAULT_DNS_PORT {
                        st.hosts_cfg.dns_listen_port = 5353;
                        st.dns_port_text = "5353".to_string();
                    }
                    let _ = hosts::save_config(&st.hosts_cfg);
                    if st.hosts_cfg.enabled && (!st.hosts_cfg.dns_takeover_system || snap.elevated) {
                        actions.push(DrawerAction::GuardApplyHosts);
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
                        .disabled((st.hosts_cfg.dns_takeover_system && !snap.elevated) || st.hosts_busy)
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
                        .disabled(!snap.elevated || st.hosts_busy)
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
                        ui.text("快捷切换上游 DNS（用于正常域名转发，自动防自身回环）：")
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
                                    st.hosts_cfg.dns_upstream = ip.to_string();
                                    let _ = hosts::save_config(&st.hosts_cfg);
                                    if st.hosts_cfg.enabled {
                                        actions.push(DrawerAction::GuardApplyHosts);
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
                                    let _ = hosts::save_config(&st.hosts_cfg);
                                    if st.hosts_cfg.enabled {
                                        actions.push(DrawerAction::GuardApplyHosts);
                                    } else {
                                        actions.push(DrawerAction::Toast {
                                            title: "已保存上游 DNS".to_string(),
                                            desc: Some(st.hosts_cfg.dns_upstream.clone()),
                                            tone: Tone::Success,
                                        });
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
                                    st.hosts_cfg.dns_block_mode = bmode;
                                    let _ = hosts::save_config(&st.hosts_cfg);
                                    if st.hosts_cfg.enabled {
                                        actions.push(DrawerAction::GuardApplyHosts);
                                    }
                                }
                            });
                        if !st.hosts_cfg.dns_takeover_system {
                            ui.field("仅监听端口（可配置给 Mihomo / Clash 作为上游）")
                                .children(|ui| {
                                    ui.row().w_fill().gap(6).children(|ui| {
                                        let _ = ui
                                            .text_input(&mut st.dns_port_text)
                                            .placeholder("5353")
                                            .w_fill()
                                            .small();
                                        if ui.button("更新端口").outline().small().clicked() {
                                            match st.dns_port_text.trim().parse::<u16>() {
                                                Ok(p) if p >= 53 => {
                                                    st.hosts_cfg.dns_listen_port = p;
                                                    let _ = hosts::save_config(&st.hosts_cfg);
                                                    if st.hosts_cfg.enabled {
                                                        actions.push(DrawerAction::GuardApplyHosts);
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
                        .disabled(!snap.elevated || st.hosts_busy)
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
                        .disabled(!snap.elevated || st.hosts_busy)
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
                                ui.text(format!("拉取失败：{err}"))
                                    .text_sm()
                                    .text_color(t.danger);
                            }
                        });
                }
            });
            if let Some(i) = remove_src_idx {
                st.hosts_cfg.sources.remove(i);
                src_dirty = true;
            }
            if src_dirty && let Err(e) = hosts::save_config(&st.hosts_cfg) {
                actions.push(DrawerAction::Toast {
                    title: "保存规则源失败".to_string(),
                    desc: Some(e),
                    tone: Tone::Danger,
                });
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
                                    st.new_domain_rule.clear();
                                    let _ = hosts::save_config(&st.hosts_cfg);
                                    if st.hosts_cfg.enabled
                                        && (!needs_admin || snap.elevated)
                                    {
                                        actions.push(DrawerAction::GuardApplyHosts);
                                    } else {
                                        actions.push(DrawerAction::Toast {
                                            title: "已添加自定义域名规则".to_string(),
                                            desc: None,
                                            tone: Tone::Success,
                                        });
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
                        st.hosts_cfg.user_rules.remove(i);
                        let _ = hosts::save_config(&st.hosts_cfg);
                        if st.hosts_cfg.enabled && (!needs_admin || snap.elevated) {
                            actions.push(DrawerAction::GuardApplyHosts);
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
                    let _ = popup::save_config(&st.popup_cfg);
                    match main_window::open_config_file("popup_guard.json", "{}") {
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
