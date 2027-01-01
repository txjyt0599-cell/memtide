# MemTide

基于 **Rust + [`cpui`](https://crates.io/crates/cpui)** 打造的现代化 Windows 轻量内存治理、AI 负载防护、EcoQoS 后台节能、本地 DNS/弹窗轻量守护与 Agent/MCP 控制引擎，适用于 Windows 10/11 x64。

- **开源协议**：GPL-3.0（见 [LICENSE](LICENSE)）
- **上游致谢**：内存区域清理与语言包格式基于 [henrypp/memreduct](https://github.com/henrypp/memreduct)（GPL-3.0）；EcoQoS 后台节流规则参考 [JasonWei512/EnergyStarX](https://github.com/JasonWei512/EnergyStarX) 与 [imbushuo/EnergyStar](https://github.com/imbushuo/EnergyStar)。本项目为独立 Rust 重构版本，非上游官方发布渠道。

---

## 核心特性

### 1. 统一四场景内存治理（策略与区域完全解耦）
- **4 套独立场景**（`日常` / `AI 工作` / `游戏` / `极限回收`）：每套场景独立保存 8 项经典 Windows 系统内存区域勾选、进程修剪策略、AI 保护、回涨防抖以及「水位 + 定时」自动触发条件，热键、托盘与主窗实时共享。
- **预览即所清（动作级冻结）**：支持只读 Dry-Run 候选预览，展示预计可回收字节、共享占比、内核清理步骤与受保护进程名单；点击「按此方案立即清理」后严格锁定已预览进程与动作上限，绝不静默升级为高风险修剪。
- **回涨学习防抖**：清理后 60 秒内由极轻定向探针跟踪刚修剪进程；若工作集快速回涨 ≥ 75%，自动纳入递进冷却（5–30 分钟），杜绝无效反复抖动。
- **诚实五维结果反馈**：同时汇报物理内存净变化、工作集修剪汇总、内核清理步骤、协作释放结果与跳过明细；零内核区域且无候选进程时如实返回「无可清理项」。

### 2. 主流 AI 推理负载与 mmap 模型权重保护
- 内置覆盖 **llama.cpp / llama-swap / ik_llama、Brilliance (Radiance)、Strata / PolyStrata、Ollama、ComfyUI、KoboldCpp、LM Studio、Stable Diffusion (sd.cpp / WebUI / Forge / Fooocus / SwarmUI / InvokeAI)、Whisper.cpp / faster-whisper、GPT-SoVITS / Fish-Speech / CosyVoice / F5-TTS / IndexTTS、vLLM / SGLang / TabbyAPI / ExLlama / Jan / GPT4All / LocalAI** 等主流本地推理引擎。
- **多维活跃感知与常驻权重保护**：结合 CPU、I/O 吞吐、父子进程树继承与 ComfyUI `/queue` 队列检测，精准识别 `AiBusy`；空闲原生 mmap 及进程内直载模型权重宿主默认免做 `EmptyWorkingSet`（防止把已加载的大模型权重踢出物理内存），且自动豁免 EcoQoS 后台节流以保障首字响应速度。
- **ComfyUI 协作释放**：默认仅发送 `{"unload_models": false, "free_memory": true}` 清理显存/缓存而不卸载已加载模型（高风险卸载模型为独立显式开关，默认关闭）。
- **广泛防误杀内建保护**：内置保护系统关键进程、常见反作弊内核（SGuard / ACE / HoYo / EAC / BattlEye / Vanguard / GameGuard / Nexon / FACEIT / EA / Ricochet）、虚拟化与 WSL（`vmmem*` / VMware / Hyper-V / Docker）、实时音视频与串流（OBS / Sunshine / Moonlight / Parsec / DAW）、代理与 VPN 隧道（Mihomo / Clash / sing-box / Xray / WireGuard / Tailscale）、Magpie、中文输入法与本地数据库；支持通过 `rules.json` 按进程名、命令行关键词或路径自定义扩展。

### 3. EcoQoS 后台节能节流
- 复刻 EnergyStarX 前台实时解除节流与后台自动节流机制（`ProcessPowerThrottling` + `IDLE_PRIORITY_CLASS`），解除节流时恢复进程原始优先级类。
- 自动豁免系统/受保护/前台/忙碌/AI 活跃及常驻模型权重宿主进程，支持 `energy_whitelist.txt` 与 `energy_blacklist.txt`（支持 `*` / `?` 通配符与热重载）。

### 4. 轻量守护 · 本地 DNS 广告过滤与桌面弹窗守护
- **纯标准库本地 UDP DNS 广告过滤**（默认关闭，零 `tokio` / 零代理劫持 / 零根证书）：
  - 自研 RFC 1035 解析器 + 内存后缀剪枝引擎，轻松承载 30 万+ 公开广告规则（`< 0.1 ms` 查表），支持真后缀匹配（`||doubleclick.net^` 自动拦截全部子域）与 `0.0.0.0` / `NXDOMAIN` 双模式。
  - 兼容现成公开规则库格式：**AdGuard DNS (`||domain^` / `@@||allow^`)、anti-AD、Hosts (`0.0.0.0` / `127.0.0.1` / `::`)、Dnsmasq、Clash/Surge 与纯域名清单**；解析老派 Adblock Plus 混合规则时自动过滤 `$script` / `$image` / `$popup` / `##` 等非整域修饰符防止误封主站。
  - 物理网卡安全接管自动跳过 Clash / Mihomo / Wintun / WireGuard / WSL / Hyper-V 虚拟网卡；接管前内置探针自检连通并备份每张网卡原始配置至 `dns_backup.json`，退出、Panic 或异常崩溃重启自动无损还原，界面另提供「紧急恢复网卡 DNS」与「仅监听端口」模式。
  - 实时展示跨重启累计/今日/本次广告拦截次数与最近被拦域名列表，支持一键「放行」热重载白名单（零中断）。
  - 另保留可选「轻量 Hosts」离线模式（自动限额 10,000 域防止拖慢 Windows `Dnscache`，分段托管并保留用户原有条目）。
- **DoH 加密上游与加速器共存兼容（v0.5.4）**：
  - 支持「加密 DoH（HTTPS 443）」上游（RFC 8484，原生 WinHTTP 严格系统证书链校验，内置阿里 / 腾讯 / AdGuard / Cloudflare 四预设与自定义 URL），保留原 UDP 上游自动回退；自举域名强制 UDP 防死循环，有界 IO 工作池提供硬超时/取消保护。
  - 面对特定加速器/安全软件静默丢弃源端口 53 UDP 回包的环境，内置回环诊断自动识别特征并安全拒绝改网卡，提供一键「Hosts 拦截」或「仅监听高位端口」（默认回退端口已避开 mDNS 5353 改为 15353）。
- **免证书 HTTP 广告代理入口（默认关闭）**：
  - 仅监听 `127.0.0.1:15380`（可配置），复用同一套广告域名规则与白名单做 CONNECT 域名级过滤：不解析 TLS 内容、不安装根证书、不写大 Hosts，适合配合浏览器/系统代理过滤走代理的应用。
  - 可选「设为 Windows 系统代理」（默认关闭）：自动备份并合并原绕过列表，关闭开关或退出时按逐字段所有权自动恢复原系统代理，不覆盖第三方后续改动。
- **Win32 零轮询桌面弹窗守护**（默认关闭，默认「仅观察记录」）：
  - 基于 `SetWinEventHook(EVENT_OBJECT_SHOW)` 内核事件驱动，关闭时零钩子零唤醒；支持边角小窗防误关、3 秒指针抓窗建规、火绒 JSON / 文本规则导入与一键「还原并加白名单」。

### 5. 现代化原生界面、极致低占用与 Agent / MCP 接口
- **极简高信噪比 UI 与原创视觉体系**：548×558 原生无边框窗口（暗色 / 亮色 / 跟随系统），采用「顶部场景切换栏 → 居中 240° 矢量内存仪表盘与 60 秒曲线 → 状态胶囊与一键清理 → 底部 5 分类抽屉入口」动线，原创纯代码绘制 `memtide.ico` 潮汐仪表盘图标；所有复杂规则与参数收拢在 5 分类右滑总控抽屉（`策略` / `守护` / `节能` / `Agent` / `偏好`），主页零堆砌；搭配主题化 CPUI 托盘右键浮窗与「液面实时涨落」平滑抗锯齿托盘内存微徽章。
- **极致后台轻量化**：收至系统托盘时自动销毁窗口与渲染帧缓冲，空闲工作集约 2–4 MiB，点击托盘秒开。
- **完整系统集成与 GitHub 双模更新**：支持普通自启、免 UAC 管理员开机自启（`\MemTide_ElevatedAutorun`）、原版风格双击 SkipUAC（`\MemTide_SkipUAC`）、全局热键、31 种内嵌语言包，以及可开关的 GitHub Release 更新检测与「手动选择 / 自动更新」双模式自更新（原生 WinHTTP 自动代理 + API 限流 302 兜底 + 强制 SHA-256 校验 + NTFS 原子替换无缝重启）。
- **回环 HTTP API + MCP stdio 桥**：可选开启 `127.0.0.1:<port>`（默认 `52427`）Bearer Token 鉴权接口（`/v1/status`、`/v1/plan`、`/v1/clean`），并提供 `memtide.exe -mcp` 标准 stdio MCP 服务（`memory_status` / `memory_plan` / `memory_clean`）。

---

## 快速使用（便携版 / 单文件）

前往 [Releases](https://github.com/txjyt0599-cell/memtide/releases) 下载：
- **`MemTide-windows-x64-portable.zip`**：解压即用的完整便携包（内置 `memtide.exe` + `portable.dat`，全部配置与规则保存在程序同目录，零注册表残留）。
- **`memtide.exe`**：单文件可执行程序（内嵌图标、高 DPI 清单、Windows 原生版本号元数据与 31 种语言包，无需任何外部 DLL；主程序文件名固定不带版本号，升级直接覆盖替换即可保留开机提权与本地 DNS 守护配置；默认将配置保存至 `%APPDATA%\MemTide\`，放入空文件 `portable.dat` 或加 `-portable` 参数即可切换便携模式）。

> 提示：执行 Windows 内核内存清理、管理员开机自启或自动接管物理网卡 DNS 时，需要管理员权限（可在界面顶栏点击「提权运行」）。

### 命令行参数

```text
memtide.exe -minimized   # 静默启动到系统托盘
memtide.exe -portable    # 强制启用便携模式（配置写入 exe 同目录）
memtide.exe -clean       # 执行默认区域清理（非提权自动拉起 UAC）
memtide.exe -clean:full  # 执行全区域清理
memtide.exe -mcp         # 启动 stdio MCP Server（连接运行中的 GUI 本地接口）
memtide.exe -help        # 显示命令行帮助
```

### MCP 客户端接入示例

先在 MemTide 右滑抽屉的 **「Agent」** 页启用本地回环 HTTP 接口（需管理员权限），然后在任意支持 stdio MCP 的客户端中配置：

```json
{
  "mcpServers": {
    "memtide": {
      "command": "C:/Path/To/MemTide/memtide.exe",
      "args": ["-mcp"]
    }
  }
}
```

---

## 从源码构建

### 环境要求
- Windows 10 / 11 x64
- Rust 工具链（`stable-x86_64-pc-windows-msvc`，支持 Rust Edition 2024）
- Windows SDK（提供 `rc.exe`，用于自动嵌入应用图标与 DPI/UTF-8 清单）

### 构建与测试

```powershell
# 静态检查（零告警）
cargo clippy --all-targets -- -D warnings

# 运行全部单元测试
cargo test

# 编译优化发布版（体积约 5.4 MiB）
cargo build --release
```

编译产物位于 `target\release\memtide.exe`。在同目录新建空文件 `portable.dat` 即可直接以便携模式运行。

---

## 配置文件说明

非便携模式下默认存放于 `%APPDATA%\MemTide\`（若存在旧版 `%APPDATA%\Henry++\Mem Reduct\` 会自动原子无损迁移，不覆盖已有文件）；便携模式下全部存放于 `memtide.exe` 同目录：

| 文件 | 用途 |
|---|---|
| `memtide.ini` | 基础设置、安全阈值、热键、托盘样式、Agent 与节能开关 |
| `profiles.json` | 4 套清理场景独立配置（原子写入，损坏时自动备份保护） |
| `rules.json` | 自定义进程保护（`protect`）、AI 画像（`ai`）与修剪白/黑名单 |
| `ad_guard.json` / `ad_filters/` | 本地 DNS / 轻量 Hosts 广告规则源订阅、自定义规则与拦截统计 |
| `dns_backup.json` | 物理网卡接管期间的原始 DNS 快照（关闭或异常恢复后自动清除） |
| `popup_guard.json` | 桌面软件弹窗守护规则、白名单与统计 |
| `energy_whitelist.txt` / `energy_blacklist.txt` | EcoQoS 节能白名单 / 黑名单（支持 `*` / `?` 通配符） |
| `agent_token.txt` | 本地回环 HTTP API 64 位随机 Bearer Token（首次开启自动生成） |

---

## 许可证

本项目遵循 [GNU General Public License v3.0](LICENSE) 开源协议。
