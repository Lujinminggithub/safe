# 里程碑 2：内容识别引擎

状态：实现完成，测试虚拟机语料手动验收完成（2026-07-29）
目标版本：`1.0.0.1`

## 已实现

- 统一异步内容扫描 API，解析工作在独立 Worker 中执行；超时会终止 Worker，不阻塞 Electron 主线程或内核回调。
- 按 magic number 和容器结构识别真实文件类型，不信任扩展名。
- ZIP 和 7z 逐项解析，限制源文件大小、条目数、递归深度、总展开量和单项压缩比；拒绝加密包和路径穿越条目。
- DOCX、XLSX、PPTX 使用 ZIP + XML DOM 提取文本；扩展名伪装不影响识别。
- PDF.js 提取文本型 PDF，限制最大页数；PDF Worker 随应用一起打包。
- Tesseract.js OCR 支持英文和简体中文，WASM、Worker 和语言模型离线随包部署，不在运行时下载模型。
- 检测规则支持关键字、Unicode 正则、字典阈值、EDM 多字段精确数据、IDM 全文件 SHA-256 和分级标签。
- 扫描结果只记录 SHA-256、真实类型、规则 ID、分类、告警和资源指标，不保存完整提取正文。
- verdict 缓存键包含策略 generation、规范路径、文件大小和修改时间，文件变化后不会复用旧裁决。
- broker 审计事件包含内容扫描证据摘要，内核仍只接收动作、generation 和 TTL。
- 内容检测只参与 `outbound` 裁决。本地写入和入站复制不会因敏感词命中而阻断，也不会进入内容扫描队列。
- 外发文件通道包括网络共享写入、可移动卷写入和 VMware 工具进程读取本地文件；VMware 入站复制继续默认允许或仅审计。

## 安全边界

- 默认最大源文件 32 MiB、最大展开 64 MiB、最多 256 个归档条目、递归深度 2、压缩比 100、PDF 50 页。
- OCR 默认关闭；启用后默认使用 `eng+chi_sim`，图片默认限制为 16 MiB。
- 正则和所有复杂解析均在可终止 Worker 内执行，避免 ReDoS 或畸形文件拖死 broker。
- 旧版 OLE Office 文件当前只完成真实类型识别并明确返回 `LEGACY_OFFICE_TEXT_EXTRACTION_UNAVAILABLE`，不会伪报已扫描。
- 图片型 PDF 当前不会自动逐页渲染后 OCR；文本 PDF 与独立图片 OCR 已完成。

## 自动化验证

运行：

```powershell
node scripts/test-content-scanner.js
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/validate-m2-content-engine.ps1
```

真实 OCR 可附加图片：

```powershell
$env:PS_OCR_TEST_IMAGE = 'E:\samples\ocr.png'
node scripts/test-content-scanner.js
```

2026-07-24 验证记录：

- Vue TypeScript 与 Electron/Vite production build 通过，独立生成内容 Worker、PDF 主模块和 PDF Worker。
- TXT 伪装、DOCX、XLSX、PPTX、PDF、ZIP、7z、规则匹配和高压缩比拒绝语料通过。
- 使用真实中英文截图执行 `eng+chi_sim` OCR 通过。
- 从发布 `app.asar` 提取原样 Worker，并配合 `win-unpacked/resources` 离线运行时执行全部语料和 OCR 通过。
- 生产依赖审计中新增扫描依赖无已知漏洞；工程原有 ECharts 5/Vue-ECharts 6 仍有两项 moderate 公告，需单独进行主版本升级回归。

2026-07-25 回归记录：

- Vue 与 Electron 主进程 TypeScript 检查通过；重新生成的主进程产物包含 SYSTEM broker 入口。
- 六项自动化门禁全部通过：内容扫描、出站恢复、broker 协议、M1 边界、M2 内容引擎和出站暂存。
- 内容语料门禁增加损坏 Office/ZIP、损坏 7z、截断 PDF 和超限图片拒绝测试。
- 8 个合成敏感/非敏感样本的防回归基线达到 precision `1.00`、recall `1.00`；正式业务黄金语料仍需单独验收。
- ECharts 升级到 6.1，移除未使用的 Vue-ECharts；`npm audit --omit=dev` 报告生产依赖漏洞为 0。
- 测试签名安装包 `PersonalSafer Setup 1.0.0.1.exe` 构建成功；SYSTEM 服务使用 `ELECTRON_RUN_AS_NODE` 独立 broker 入口，升级和卸载由一次性 LocalSystem 原生维护服务向现有驱动登记维护 PID并直接关闭自保，再依次停止客户端、broker 并通过 FltLib 卸载 minifilter，旧客户端和 broker 解锁仅作为后备；驱动卸载会先唤醒事件等待 IOCTL 再删除控制设备链接，旧版本若已进入“过滤器仍加载但设备不存在”的不完整卸载状态，安装器会直接登记 Session Manager 的重启删除任务并通过 RunOnce 自动续装，避免受保护驱动文件拒绝 `MoveFileEx`；SYSTEM broker 使用普通自动启动而非延迟自动启动，客户端状态探测在启动窗口内持续重试；旧 NSIS 卸载器使用 `_?=` 原地同步模式，避免其临时子进程在新 broker 启动后反向停止服务；运行时加载驱动不再重复修改安装器已配置的驱动服务，消除 Win32 `1783` 启动阻塞；发现旧安装时先调用旧卸载器再写入新文件；策略 IPC 在 contextBridge 前转换为纯 JSON DTO；VMware 直接写入目标文件时会在句柄关闭阶段触发入站内容扫描，敏感目标会被删除并弹出主题一致的客户端提示；SYSTEM broker 会显式传递离线 OCR 资源目录，英文和简体中文分别以整页和单块两种版面模式识别，并在关键字匹配前清理汉字间空白和布局标点；OCR 日志报告语言、置信度与命中数但不泄露正文，应用层 DebugView 使用 Unicode 输出；SHA-256 为 `F5662A872B731859CD3783001C25E00B3143F13A28E1F5FEAFEB510EE70B067B`。

## 验收记录

- [x] 在隔离虚拟机使用恶意/损坏 ZIP、7z、Office、PDF 与超大图片语料跑稳定性测试。
- [x] 使用中英文打印体图片统计 OCR 误报、漏报和耗时分位数。
- [x] 验证安装版 LocalSystem broker 能从 `resources/scan-runtime` 离线启动 OCR Worker。
- [x] 建立包含敏感/非敏感样本的黄金语料库并固化 precision/recall 基线。
- [x] 以上 M2 必做项已于 2026-07-29 由用户完成手动验收。

旧 `.doc/.xls/.ppt` 和扫描型 PDF 属于条件性扩展范围，不影响当前 M2 验收状态；若后续纳入产品范围，仍需选择沙箱化转换器并完成许可证与供应链评审。
