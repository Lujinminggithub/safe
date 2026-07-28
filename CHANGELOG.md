# 修改日志

本文档记录 PersonalSafer 的重要功能变更、问题修复和验证结果。

## [1.0.0.1] - 2026-07-25

### 新增

- 增加 LocalSystem `PersonalSaferBroker` SCM 服务，以及受限命名管道控制协议。
- 增加 broker 健康检查、故障恢复、协议版本和请求方法校验。
- 增加自保护 RSA challenge 可信解锁、自动重锁和维护操作通道。
- 增加文件操作方向与通道上下文，区分本地、VMware、网络共享和可移动介质。
- 增加异步文件内容裁决、内核 verdict 缓存、TTL、策略 generation 和 broker heartbeat。
- 增加真实文件类型识别，以及 ZIP、7z、Office Open XML 和 PDF 内容解析。
- 增加关键字、Unicode 正则、字典、EDM、IDM、OCR 和分级标签检测。
- 增加外发文件暂存、恢复、证据摘要和持久化审计链路。
- 增加 M1/M2 边界验证、内容扫描测试、broker 协议 fuzz、出站恢复测试和 Driver Verifier 操作脚本。

### 变更

- ECharts 升级到 6.1 并移除未使用的 Vue-ECharts，生产依赖审计不再包含已知漏洞。
- 设备 ACL 调整为 LocalSystem 可写，管理员和认证用户只读。
- 控制 IOCTL 与只读 IOCTL 使用不同 access mask，桌面客户端不再直接持有控制句柄。
- 内容检测仅参与外发裁决；本地写入和 VMware 入站复制默认允许或仅审计。
- 文件策略增加真实动作、进程白名单、失败模式和分通道超时配置。
- 生产环境数据源不可用时显式返回错误，不再使用 mock 数据伪装成功。
- 版本号统一为 `1.0.0.1`，安装程序同步注册驱动和 SYSTEM broker 服务。
- Electron 客户端窗口改为无菜单栏和无系统边框布局，并保留最小化、关闭和托盘入口。

### 修复

- 修复 SYSTEM broker 裁决提交的 TypeScript 空值收窄错误，以及 PDF.js 已移除参数导致的类型检查错误。
- 修复发布目录未重新生成导致 SYSTEM broker 入口缺失的问题，并重新生成 `1.0.0.1` 安装包。
- broker 服务改用 PowerShell `New-Service` 直接调用 SCM API 注册，避免 `sc.exe binPath=` 在带空格路径下的参数解析错误；安装失败保留完整诊断日志。
- broker 管道增加连接错误处理并将安装器就绪探测改为完整 health 协议握手，排除空连接和协议探测因素。
- broker 事件泵依次排除 native AsyncWorker、批量对象转换和单事件对象转换；检查点日志最终证明 `0x80000003` 发生在首次 IOCTL 之前。
- SYSTEM 服务不再于 Session 0 启动 Electron/Chromium 主循环，改由 service host 设置 `ELECTRON_RUN_AS_NODE=1` 并运行独立 broker 入口。
- SYSTEM broker 使用固定长度原始事件 Buffer 跨越 N-API，并在 TypeScript 中按编译期校验的 ABI 解析。
- 安装器内嵌旧版本停止脚本，可通过短暂可用的旧 broker 解锁自保护，等待进程退出后卸载 minifilter；维护命令增加 broker 不可用时的直接 N-API 回退。
- 安装器停止脚本统一按原生命令退出码处理 stderr，并在终止前枚举进程；目标进程或服务已经不存在时不再被 PowerShell 当作致命错误。
- 保存策略时在 renderer/contextBridge 边界前递归转换 Vue 响应式对象为纯 JSON DTO，修复嵌套内容检测规则触发 `An object could not be cloned`。
- 修复驱动已由 SCM 启动但客户端仍显示未加载的问题。
- 修复系统目录 DLL/EXE、本产品进程和受信进程被文件策略错误拦截的问题。
- 修复 VMware 入站文件复制被误判为外发并阻止的问题。
- 修复网络 DLP 启用后非目标域名也无法访问的问题。
- 修复 broker 服务尚未创建控制管道却提前报告 `RUNNING` 的启动竞态。
- 修复客户端首次连接 broker 遇到 `ENOENT`、`ECONNREFUSED` 或 `EPIPE` 时立即失败的问题。
- 修复安装程序只检查服务启动返回值、不验证 `PersonalSafer\Control` 管道就绪的问题。
- 修复客户端无托盘图标、界面空白闪烁和监控数据刷新抖动问题。

### 安全加固

- Broker 仅在控制管道可连接后向 SCM 报告运行状态，并记录子进程退出、Win32 错误和启动超时。
- Broker 服务诊断日志写入 `%ProgramData%\PersonalSafer\log\broker-service.log`。
- 内容扫描运行在可终止 Worker 中，并限制源文件大小、展开大小、归档条目、递归深度、压缩比、PDF 页数和 OCR 输入大小。
- Verdict 缓存绑定策略 generation、规范化路径、文件大小和最后写入时间，避免复用过期裁决。
- 对归档路径穿越、加密归档、压缩炸弹、扫描期间源文件变化和协议回滚进行拒绝或显式降级处理。

### 验证

- Kernel Release x64 构建及 1024 字节栈帧门禁通过。
- Native N-API 与 `PersonalSaferBroker.exe` Release 构建通过。
- Vue TypeScript 检查和 Electron/Vite production build 通过。
- M1 边界、M2 内容引擎、内容扫描、broker 协议 fuzz、出站暂存和故障恢复测试通过。
- NSIS `PersonalSafer Setup 1.0.0.1.exe` 完整构建及打包驱动签名检查通过。

### 已知限制

- 仍需在隔离测试虚拟机完成 Driver Verifier、Explorer/Office/VMware 回归、压力、掉电恢复和安装升级回滚验收。
- 旧版 OLE Office 文件当前只识别真实类型，不提取正文。
- 扫描型 PDF 尚未自动逐页渲染并执行 OCR。
- 当前 npm 依赖审计报告包含 37 个问题，其中 1 个 critical；需要单独升级依赖并完成兼容性回归，不应直接执行破坏性强制修复。
