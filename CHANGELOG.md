# Changelog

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
