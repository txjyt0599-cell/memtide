# Changelog

## v0.5.4 (2027-01-01)

- **DoH 加密上游（RFC 8484）与加速器共存兼容**
  - 本地 DNS 新增「加密 DoH（HTTPS 443）」上游协议（纯 WinHTTP 原生实现，严格系统证书链校验，零新增第三方 HTTP 依赖），内置阿里 / 腾讯 / AdGuard / Cloudflare 四预设与自定义 URL，保留原 UDP 上游作自动回退。
  - 防自举死循环（DoH 服务器自身域名强制走 UDP 回退解析）与 32 槽有界 IO 工作池硬超时/取消保护，上游故障秒级回退不卡 DNS 工作线程。
- **免证书 HTTP 广告代理入口（CONNECT 域名级过滤）**
  - 新增只监听 `127.0.0.1`（默认 `15380`）的轻量 HTTP/CONNECT 代理，直接复用本地 DNS 同一份规则引擎与域名缓存，在 CONNECT/Host 域名级拦截广告（不解析 TLS 内容、不安装根证书、不写大 Hosts）。
  - 可选「设为 Windows 系统代理」（默认关闭）：自动备份并合并原绕过列表，按逐字段所有权安全恢复，关闭开关、切换引擎或退出程序时自动还原原系统代理（兼容 Clash 等既有代理配置）。
- **本地 DNS 与游戏加速器/防火墙共存加固**
  - 锁定特定环境下 `UDP` 源端口 `53` 回包被 WFP/加速器过滤的特征：自检失败安全拒绝接管网卡（防断网），输出 4 轮探针终态日志与准确中文建议，并提供一键切换「Hosts 拦截模式」或「仅监听高位端口」。
  - 默认仅监听回退端口从 `5353`（与 Windows mDNS 共享占用冲突导致 `os error 10013`）改为 `15353`，统一常量覆盖默认值、开关分支与提示文案。
  - 完善 TCP `:53` 回退/大包处理、IPv6 上游、TTL 递减缓存与 642B 大包隔离；修复桌面弹窗守护死循环与内存治理健壮性问题。
- **质量门禁**：全量离线单测 380 passed / 0 failed / 0 ignored；导入 DLL 仅新增 Windows 系统自带 `WININET.dll`。

# CHANGELOG — MemTide（原 memreduct-rs）

## v0.5.3 (2026-12-31)

- **GitHub Release 版本更新检测与自动/手动双模自更新**
  - 新增纯 WinHTTP 原生更新检测与自更新模块（自动适配系统代理，零新增第三方 HTTP 依赖），支持 SemVer 2.0 语义比较并自动跳过草稿与预发布版；公共代理节点触发 GitHub API 403/429 限流时自动回退探测 `/releases/latest` 的 302 重定向头（零 API 额度消耗）。
  - 偏好抽屉内置 **「启用 GitHub 版本更新检测」开关**（仅首次开窗每 24 小时检查一次，托盘后台零网络唤醒）以及 **「手动选择 / 自动更新」双模式切换**：
    - `手动选择`（默认）：发现新版本后顶栏与底栏提示，点击直达偏好抽屉顶部卡片，可按需点击「一键下载并替换」、前往发布页或忽略此版。
    - `自动更新`：发现新版本后自动流式下载 `memtide.exe`，强制校验 `MZ` PE 头与 SHA-256（优先匹配 GitHub API `asset.digest`，回退同版本 `SHA256SUMS.txt`），通过后原地 NTFS 原子替换（失败自动回滚保留旧程序）并优雅释放 DNS 守护、节能节流与托盘后无缝重启（继承管理员权限免 UAC，重启自动清理 `.old`）。
- **主程序固定命名为 `memtide.exe` + 原生 PE 版本元数据**
  - 后续发布的单文件主程序统一固定命名为 `memtide.exe`（便携包固定为 `MemTide-windows-x64-portable.zip`），不再在可执行文件名中拼接版本号，覆盖升级时完整保留 `\MemTide_ElevatedAutorun` / `\MemTide_SkipUAC` 计划任务与本地 DNS 守护配置。
  - `build.rs` 自动按 `Cargo.toml` 版本动态嵌入 Windows 原生 `VERSIONINFO` 资源（`FileVersion` / `ProductVersion` / `OriginalFilename = memtide.exe` / `ProductName = MemTide`），在界面与 EXE 文件属性中清晰标注版本号；若当前程序名带版本号后缀，偏好抽屉自动给出重命名提醒。

## v0.5.2 (2026-12-31)

- **开机自动提权启动与高权限托盘稳定性加固**
  - 为管理员权限隐藏托盘宿主窗口显式调用 `ChangeWindowMessageFilterEx(MSGFLT_ALLOW)` 放行 `TaskbarCreated` 与 `WM_APP_WAKE_MAIN`；普通权限双击遇到高权限互斥量 `ERROR_ACCESS_DENIED` 时精准唤醒现有主窗，彻底解决跨权限双击无响应或误启重复实例的问题。
  - 修复托盘刷新 `NIM_MODIFY` 失败时的自愈死分支：开机早于任务栏就绪或 `explorer.exe` 重启后，1 秒内自动重新注册托盘内存徽章。
  - 管理员开机自启计划任务 `<LogonTrigger>` 增加 5 秒延迟（`<Delay>PT5S</Delay>`）避开登录第 1 秒竞态；`<UserId>` 优先写入当前用户不可变 SID（抗计算机改名）；含空格可执行路径规范加引号（向下兼容旧任务校验）。
- **开机本地 DNS 守护自愈与网卡编码修复**
  - 本地 DNS 自启动在开机网卡尚未 `Up` 时自动按短退避（`3s / 5s / 8s / 12s`）重试最多 4 轮，并在程序退出时立即中断等待。
  - PowerShell 网卡快照显式切换 UTF-8 输出编码，根治中文 Windows 下 `dns_backup.json` 中网卡名乱码问题。
- **交互体验优化**
  - **托盘右键原地直清**：托盘右键浮窗「立即清理」与托盘中键快捷清理直接在后台静默执行并实时刷新托盘百分比，不再弹出主窗口二次确认；隐藏到托盘期间后台清理不堆积过期 Toast。
  - **工作集红字告警精准化**：仅在同时勾选「工作集（全局）」与开启「AI 保护」存在实际冲突时才显示红字提醒；关闭 AI 保护后勾选工作集不再误报红字。

## v0.5.1 (2026-12-31)

- **主窗口布局升级（顶部场景栏动线）**
  - 将「`日常` / `AI 工作` / `游戏` / `极限回收`」四场景分段切换器与单行策略摘要上移至标题栏正下方，核心遥测表盘与 60 秒实时曲线居中展示，底部收束为「护盾 / 五维反馈淡色状态胶囊」与「立即清理 / 预览候选」双按钮行，在 `548×558` 默认窗口内暗色 / 亮色全态零滚动条。
- **Brilliance (Radiance) & Strata / PolyStrata 本地模型全链路保护**
  - 内置 AI 画像新增覆盖 **Brilliance / Radiance**（`radiance*.exe`、`rad-sidecar*`、`rad-drafter*`、`rad-convert*`、`rad-kbench*`、`Brilliance*.exe`、`brl-stacks.exe` 及 Python 辅助进程）与 **Strata / PolyStrata**（`strata*.exe`、`polystrata*.exe` 及 `python -m serve.server --engine strata` / `polystrata` / `strata_server`）。
  - 闲置权重保护（`ai_mmap_model_protected`）同步覆盖原生 mmap 宿主与 Python 进程内直载模型服务端（Strata / PolyStrata / vLLM / SGLang / ExLlama / TabbyAPI），即便在 `极限回收` 启用私有页修剪时也默认不踢出已加载模型权重。
  - **EcoQoS 节能豁免增强**：常驻已加载模型的 `AiIdle` 推理宿主自动豁免后台节能节流，避免等待下一轮对话时被降级至 `IDLE_PRIORITY_CLASS` 拖慢首字延迟。
  - 桌面弹窗守护硬保护名单同步补充 `radiance*.exe`、`brilliance*.exe`、`strata*.exe`、`polystrata*.exe`。
- **Windows 11 任务栏 / Alt+Tab 图标显式绑定**
  - 无边框主窗口首帧显式设置 `WM_SETICON(ICON_BIG / ICON_SMALL)` 与窗口类 `GCLP_HICON / GCLP_HICONSM`，修复部分系统下任务栏图标回退到壳缓存旧图标的问题。

## v0.5.0 (2026-12-30)

MemTide 首个公开开源版本，整合全部内存治理、AI 保护、后台节能、轻量守护与 Agent/MCP 能力：

- **现代化 Rust + `cpui` 桌面前端与托盘浮窗**
  - 无边框原生高 DPI 主窗口（暗色 / 亮色 / 跟随系统）、240° 矢量内存表盘与 60 秒实时占用曲线；5 分类右滑总控抽屉（`策略` / `守护` / `节能` / `Agent` / `偏好`）与底部只读 Dry-Run 预览抽屉。
  - **原创程序图标与潮汐水位托盘小图标**：纯代码超采样绘制的 8 尺寸原创 `memtide.ico`（240° 精密仪表盘 + 潮汐波纹深海玻璃方圆图标）与标题栏实时矢量徽标；右下角托盘内存小图标升级为 4×4 超采样平滑圆角潮汐液面徽章（液面随实时内存占比自然涨落，字形实测墨迹光学居中 + 自适应对比度微阴影，透明模式附带底部 2px 潮汐细进度条）。
  - 主题化 CPUI 托盘右键浮窗（`Shell_NotifyIconGetRect` 精准居中定位 + 多屏/HiDPI 适配 + 内联快捷调参）。
  - 收至托盘彻底销毁渲染帧缓冲，后台工作集常驻 ~2–4 MiB。
- **统一四场景内存治理与 AI 权重保护**
  - `日常` / `AI 工作` / `游戏` / `极限回收` 四场景独立持久化，8 项内核区域、私有页修剪与「水位 + 定时」自动清理彼此解耦。
  - 预览到执行动作级冻结、60 秒后台定向回涨探测与递进冷却、诚实五维结果反馈与空操作终态。
  - 覆盖 llama.cpp、Ollama、ComfyUI、KoboldCpp、LM Studio、SD.cpp、Whisper.cpp、GPT-SoVITS、vLLM、SGLang 等主流本地 AI 推理引擎；原生 mmap 模型权重默认免修剪，ComfyUI 协作释放默认仅清缓存不卸模型。
  - 内置防误杀规则库覆盖反作弊内核、WSL/虚拟机、实时音视频串流、代理与 VPN 隧道、中文输入法与本地数据库。
- **EcoQoS 后台节能节流**
  - 参考 EnergyStarX 的前台即时解节流与后台自动节流状态机，解除节流时恢复进程原始优先级，支持白/黑名单通配与热重载。
- **轻量守护：纯标准库本地 DNS 广告过滤 + Win32 桌面弹窗守护**
  - 零 `tokio` / 零代理劫持 / 零根证书的纯 Rust 本地 UDP DNS 过滤引擎：RFC 1035 解析与响应合成、内存后缀剪枝（30 万+ 域 `< 0.1 ms` 查表）、8 线程上游转发池与 4096 条 TTL 缓存、零中断热重载。
  - 兼容 AdGuard DNS / anti-AD / Hosts / Dnsmasq / Clash / 纯域名公开规则库，老派 ABP 修饰符严格白名单防误封主站；支持原生 WinHTTP 自动代理拉取与合并规则导出。
  - Clash / Mihomo / Wintun / WireGuard / WSL 虚拟网卡自动跳过，物理网卡接管前探针自检 + `dns_backup.json` 原始配置快照 + 退出/崩溃自动恢复 + 一键「紧急恢复网卡 DNS」；保留 10,000 域安全上限的轻量 Hosts 离线模式。
  - 实时跨重启统计广告域名与弹窗拦截次数，提供最近拦截广告域名日志与一键「放行」热重载白名单。
  - Win32 `SetWinEventHook` 零轮询桌面弹窗守护，支持观察/拦截双模式、边角小窗防误关、3 秒指针抓窗建规、火绒 JSON/文本规则导入与一键「还原并加白名单」。
- **系统集成与 Agent / MCP 接口**
  - 支持便携模式（`portable.dat` / `-portable`）、HKCU 普通自启、免 UAC 管理员开机自启、SkipUAC 计划任务、全局热键与 31 种内嵌语言包。
  - 提供本机回环 HTTP API（Bearer Token 鉴权）与 `-mcp` stdio MCP Server。
