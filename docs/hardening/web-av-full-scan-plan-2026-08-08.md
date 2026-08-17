# 上网保护、病毒查杀与全盘扫描实施方案

## 1. 目标与边界

在现有 LocalSystem Broker、MiniFilter、WFP、隔离区、事件存储和控制台策略通道上增加三类能力：

1. 上网保护：阻止恶意域名、URL、IP、下载与高风险应用联网。
2. 病毒查杀：提供实时文件查杀、脚本与内存内容检查、下载落地检查和处置闭环。
3. 全盘扫描：提供快速、指定范围、全盘和增量扫描，并支持暂停、续扫、限速和重启恢复。

客户端只显示保护状态、扫描进度、风险事件和修复结果。规则、引擎参数、排除项和响应动作均由控制台下发签名 JSON，客户端不提供专业策略编辑入口。

## 2. 推荐架构

```text
控制台
  |  签名策略、信誉增量、扫描任务
  v
LocalSystem Broker
  |-- Policy Manager：验签、版本、原子切换、离线缓存、回滚
  |-- Web Protection：DNS/SNI/Host/IP 关联、信誉查询、WFP 裁决
  |-- Scan Coordinator：扫描任务、资源预算、检查点、恢复
  |-- Malware Engine Adapter：AMSI、Defender、OEM 引擎统一接口
  |-- Remediation：隔离、删除、修复、恢复、审计
  |
  |-- MiniFilter：打开、写入、重命名、执行前事件与阻断
  |-- WFP Callout：连接、流、应用身份和网络兜底
  v
事件库、分类缓存、隔离区、客户端通知
```

不建议自研病毒特征引擎。第一阶段使用 Windows AMSI 加 Defender 适配器形成可交付闭环；商业化阶段在同一 `MalwareEngine` 接口后接入有 OEM 授权、离线特征库和更新服务的引擎。所有系统命令由原生 `CreateProcessW` 或系统 API 执行，不依赖 PowerShell。

## 3. 上网保护

### 3.1 执行链

- WFP ALE 层按进程、用户、目标 IP/端口做连接裁决，保留 IPv4、IPv6 和重用连接身份。
- DNS 响应、TLS SNI、HTTP Host/URL 与进程连接键进行短时关联。
- HTTPS 内容检查继续复用透明代理；证书固定、双向 TLS、QUIC 或私有协议无法解密时，按应用和目标信誉由 WFP 整体阻断兜底。
- 信誉缓存采用签名快照加增量更新，包含 TTL、来源版本和失效时间；离线时使用最后可信版本。
- 每次阻断统一记录应用、用户、签名者、目标域名/IP、规则、策略版本和处置，并发送右下角提示。

### 3.2 JSON 边界

```json
{
  "schemaVersion": 1,
  "policyId": "web-default",
  "generation": 1,
  "defaultAction": "allow",
  "domainRules": [],
  "ipRules": [],
  "urlCategoryRules": [],
  "processOverrides": [],
  "tlsInspection": {
    "enabled": true,
    "quicMode": "block_when_inspection_required",
    "pinnedCertificateFallback": "network_block"
  },
  "reputation": {
    "snapshotVersion": "",
    "maxOfflineAgeSeconds": 86400
  }
}
```

## 4. 病毒查杀

### 4.1 引擎接口

统一接口至少包含 `initialize`、`health`、`scanFile`、`scanStream`、`scanMemoryMetadata`、`updateSignatures`、`cancel` 和 `shutdown`。返回值统一为 `clean`、`malicious`、`suspicious`、`unsupported`、`timeout`、`error`，并携带威胁名、引擎版本、特征版本和建议动作。

### 4.2 检查触发点

- 下载完成、邮件或即时通信附件落地、移动介质和共享目录写入完成后扫描。
- MiniFilter 在可执行映像、脚本、宏文档和高风险文件首次打开或执行前请求裁决。
- AMSI 用于 PowerShell、WSH、Office VBA 等已接入 AMSI 的脚本与内存流。
- 文件缓存键使用卷序列号、文件 ID、大小、最后写入时间和内容哈希；引擎或特征版本变化时失效。
- 实时路径采用有界等待。未知互联网来源和可执行文件默认失败关闭，普通文档在引擎超时后可按策略放行并后台补扫。

### 4.3 处置

命中后由 Broker 先阻断访问，再移动到现有隔离区；隔离清单必须签名并记录原路径、文件身份、哈希、威胁名、引擎版本和恢复权限。修复、删除和恢复均需生成不可变审计事件。

## 5. 全盘与增量扫描

扫描协调器按 `枚举 -> 缓存判定 -> 引擎扫描 -> 处置 -> 汇总` 执行。支持：

- 快速扫描：启动项、用户临时目录、下载目录、浏览器缓存和高风险系统位置。
- 自定义扫描：指定卷、目录或文件。
- 全盘扫描：本地固定卷，显式控制挂载点、重解析点、稀疏文件、加密文件和循环链接。
- 增量扫描：保存 NTFS USN Journal 检查点，只扫描上次成功任务后变化的文件；日志不连续时退化为完整枚举。
- 重启恢复：任务状态、队列游标和卷检查点原子持久化。
- 资源控制：CPU、磁盘吞吐、并发数、电池状态、前台空闲时间和任务优先级预算；支持暂停、继续和取消。
- 锁定文件：先记录延迟扫描，必要时使用 VSS 快照，不在内核回调中做长耗时扫描。

扫描任务由控制台下发：

```json
{
  "schemaVersion": 1,
  "jobId": "scan-uuid",
  "type": "quick",
  "scopes": [],
  "exclusions": [],
  "remediation": "quarantine",
  "budget": {
    "maxCpuPercent": 30,
    "maxIoMiBPerSecond": 40,
    "maxConcurrency": 2,
    "pauseOnBattery": true
  }
}
```

## 6. 分期实施

### P0：可用保护闭环

- 实现 `MalwareEngine` 接口、AMSI 适配器和 Defender 本地适配器。
- 实现下载、执行前和高风险文件的实时扫描与分类缓存。
- 实现恶意域名、IP、SNI 和进程维度 WFP 阻断，补齐 QUIC 策略。
- 实现快速扫描、隔离、恢复、通知、审计和控制台 JSON 策略。
- 对 Defender 缺失、停用、超时和第三方安全软件共存提供明确降级状态。

### P1：产品化与规模化

- 实现全盘、自定义、计划和 USN 增量扫描，支持暂停续扫和重启恢复。
- 实现签名/信誉更新、回滚、离线缓存、灰度和失败保护。
- 实现 URL 分类、下载内容关联、HTTP/2、WebSocket 和浏览器兼容矩阵。
- 接入 OEM 病毒引擎，完成多引擎切换、许可、升级和性能治理。

### P2：扩展边界

- 保留云信誉、样本上传、沙箱和跨终端狩猎接口，不在本地首版建设云基础设施。
- 样本外发必须经过租户授权、脱敏、大小限制和审计。

## 7. 验证矩阵

- 恶意样本：EICAR、AMSI 测试样本、脚本、宏、压缩包、多层压缩和大文件。
- 文件系统：NTFS/ReFS、移动介质、SMB、锁定文件、重解析点、长路径和断电恢复。
- 网络：IPv4/IPv6、DNS 缓存、SNI、证书固定、QUIC、HTTP/2、WebSocket、代理和 VPN。
- 系统状态：离线、信誉过期、特征更新失败、Defender 不可用、第三方安全软件共存。
- 性能：启动时间、首次打开延迟、缓存命中延迟、CPU/内存/磁盘上限和全盘扫描完成时间。
- 安全：策略验签、降级防护、目录 ACL、隔离恢复授权、服务自保和审计防篡改。

首发验收建议：实时查杀缓存命中 P95 小于 20 ms；未命中普通文件 P95 小于 500 ms；Broker 或引擎异常不能造成系统文件 I/O 长时间挂起；全盘扫描可在重启、断网和任务暂停后准确续扫。
