# PersonalSafer 简化客户端分发与受控卸载设计

日期：2026-08-17

## 1. 目标

将现有的 EXE + PSUP 双文件发布、每设备一次性注册令牌 ZIP，简化为单 EXE 发布、固定公开下载链接和无密钥直接注册。同时保留在线与离线两种受控卸载能力。

本设计的核心结果：

- 只有 `system_admin` 可以上传或回滚客户端安装包；
- 上传单个 EXE 后，管理服务生成包含 EXE 与非秘密 bootstrap JSON 的 ZIP；
- 所有设备通过同一个无需登录的固定链接下载当前 ZIP；
- 新设备不使用注册密钥，注册成功后立即激活并接收策略；
- 设备管理 ID 由 MAC、SMBIOS UUID 和租户 ID 确定性生成并持久化；
- 卸载必须使用在线 8 位验证码或离线签名授权码/文件。

## 2. 非目标

- 不校验上传 EXE 的 Authenticode 签名；
- 不接收或生成 PSUP；
- 不维护发布签名指纹；
- 不为公开下载链接增加登录、换链、停用或频率限制；
- 不为新设备增加注册令牌、人工批准或待批准状态；
- 不移除现有驱动自保护、卸载授权和签名管理地址迁移机制。

## 3. 发布模型

### 3.1 上传权限与输入

发布接口只接受一个 `.exe` 文件，并要求当前管理会话拥有 `system_admin` 角色和 `client_release.write` 权限。服务端执行流式写入，限制单文件和请求总大小，不将完整安装包载入进程内存。

服务端不执行 Authenticode、PSUP 或签名指纹校验，只记录：

- 原始安全文件名；
- 文件字节数；
- SHA-256；
- 上传用户 ID；
- 上传时间；
- 从受限文件名或显式表单字段解析并严格校验的版本号。

### 3.2 Bootstrap 配置

每次发布由管理服务生成 `PersonalSafer-bootstrap.json`。该文件只包含：

- 配置格式版本；
- 管理服务精确 HTTPS origin；
- tenantId；
- 策略、任务、卸载和后续地址迁移所需的公开验证密钥。

Bootstrap 不包含注册令牌、共享秘密、私钥、管理凭据或可兑换的一次性授权。

### 3.3 不可变 ZIP

每个发布版本生成一个不可变 ZIP，精确包含：

1. `PersonalSafer Setup <version>.exe`
2. `PersonalSafer-bootstrap.json`

ZIP 使用 store 模式写入，生成期间写入受控临时目录。服务端在切换当前版本前完成 ZIP 关闭、fsync、大小检查和 SHA-256 计算。内容对象按 SHA-256 存储，目标路径不接受外部输入。

ZIP、发布行和上传审计全部成功后，数据库事务原子更新租户的 `current_package_id`。任何失败都保持旧指针不变，并清理本次受控临时文件。

### 3.4 固定公开下载链接

固定路径为：

```text
GET /downloads/PersonalSafer-latest.zip
```

该接口无需登录，不设置下载票据、停用开关或频率限制。它从数据库当前指针解析不可变 ZIP，并以只读流响应，设置正确的 `Content-Length`、`Content-Type`、`Content-Disposition`、`ETag` 和 `X-Content-Type-Options`。

下载开始后即绑定到已打开的不可变对象。并发发布或回滚不会改变正在下载的响应字节。

### 3.5 历史与回滚

每个租户只保留最近 3 个完整 ZIP。清理规则不得删除当前指针引用的 ZIP，也不得删除仍被数据库发布记录引用的对象。

`system_admin` 可以将最近 3 个版本中的任一版本设为当前版本。回滚只在事务中切换当前指针并写审计，不重新打包、不修改历史对象。

普通下载链接始终只返回当前版本，不提供版本枚举接口。

## 4. 无密钥直接注册

### 4.1 设备 ID

SYSTEM 服务在首次注册时收集：

- 有效物理网卡 MAC，排除回环、空地址和已知虚拟适配器；
- SMBIOS UUID；
- bootstrap 中的 tenantId。

MAC 先规范化为小写无分隔十六进制，去重后按字节序排序。设备 ID 使用以下域分离输入计算：

```text
deviceId = base64url(SHA-256(
  "PersonalSafer-device-v1\n" +
  tenantId + "\n" +
  normalizedSmbiosUuid + "\n" +
  sortedNormalizedMacs.join(",")
))
```

生成的 deviceId 与原始身份材料一起写入受保护 registration 文件。后续网卡变化不得重新生成 deviceId。

MAC 和 SMBIOS UUID 只用于稳定管理标识，不作为认证凭据。设备认证仍依赖本机生成的私钥和 mTLS 证书。

### 4.2 安装实例

每次全新安装生成随机 `installationId`。同一 deviceId 的不同 installationId 表示同一物理设备的不同安装实例。卸载授权必须同时绑定 deviceId 与 installationId。

### 4.3 注册流程

1. 严格解析 bootstrap 精确字段、HTTPS origin、tenantId 和公开密钥；
2. 生成并持久化 deviceId；
3. 生成 installationId、本机设备私钥和 CSR；
4. 无注册令牌调用管理端直接注册接口；
5. 管理端严格校验 tenant、CSR、deviceId、installationId 和输入边界；
6. 管理端签发设备证书并立即将设备置为激活状态；
7. 客户端原子保存证书、服务器地址、公开密钥和身份信息；
8. 注册成功后删除安装阶段 bootstrap 临时文件。

相同 deviceId + installationId + 公钥的重试必须幂等。相同 deviceId 的新 installationId 创建新的安装实例，不静默覆盖旧记录或旧证书。

网络超时和 5xx 使用有界指数退避并保留 bootstrap。格式错误、租户不存在、CSR 非法和身份冲突是稳定终态错误，不进行无限重试。

## 5. 管理地址迁移

Bootstrap 地址只用于首次注册。注册完成后继续使用现有签名管理策略迁移地址：迁移声明绑定旧 origin、新 HTTPS origin、信任锚、代次和回滚窗口；客户端探测并验证新端签名策略成功后才原子切换。下载包无需因服务器地址变化而立即重新部署到已注册设备。

## 6. 卸载授权

### 6.1 在线 8 位验证码

只有 `system_admin` 可以在设备详情页生成在线卸载码。授权绑定 tenantId、deviceId、installationId 和卸载原因摘要。

- 使用 CSPRNG 生成 8 位数字；
- 10 分钟有效；
- 仅可成功消费一次；
- 数据库只保存 tenant 派生 HMAC 指纹，不保存明文；
- 客户端通过设备 mTLS 兑换；
- 连续错误 5 次后锁定该设备在线验证 15 分钟；
- 替换授权不得清除设备级失败计数或锁定状态。

### 6.2 离线签名授权

只有 `system_admin` 可以为指定安装实例生成离线授权。管理端提供可复制长文本和 `.psua` 文件两种交付形式，二者承载同一 canonical JSON token。

Token 使用独立 Ed25519 离线卸载私钥签名，并精确包含：

- schema/version；
- tenantId；
- deviceId；
- installationId；
- scope=`product_uninstall`；
- reasonDigest；
- issuedAt；
- expiresAt；
- nonce；
- keyId；
- signature。

默认有效期 24 小时。客户端只加载安装资源中的受信离线公钥，严格解析、规范化验签，并将已消费 nonce 写入双副本受保护重放库。过期、设备不匹配、安装实例不匹配、未知 keyId、篡改和重放均拒绝。

### 6.3 卸载门禁

图形卸载、静默卸载和其他直接卸载入口必须使用同一授权门禁。升级的 `product_repair` 授权与 `product_uninstall` scope 隔离。

只有授权成功并由 SYSTEM 维护 worker 单次消费后，才允许：

- 停止客户端服务；
- 打开驱动维护窗口；
- 停止或卸载驱动；
- 删除安装目录和持久化身份。

命令行参数、日志和审计不得记录明文验证码、离线 token 或维护句柄。

## 7. 管理界面

“客户端发布”页面提供：

- 单 EXE 选择和真实上传进度；
- 当前版本、文件大小、SHA-256、上传人和上传时间；
- 固定公开下载链接及复制按钮；
- 最近 3 个版本；
- `system_admin` 的“设为当前版本”回滚操作。

页面删除：

- PSUP 文件选择；
- Authenticode 和签名指纹状态；
- 单设备部署包生成；
- enrollment token 状态和撤销操作。

设备详情页保留在线 8 位码、离线长文本和 `.psua` 下载入口。

## 8. API 边界

管理 API：

- `POST /api/v1/client-package-releases`：system_admin 上传单 EXE；
- `GET /api/v1/client-package-releases`：system_admin 查询最近 3 个版本；
- `POST /api/v1/client-package-releases/:id/activate`：system_admin 原子切换当前版本；
- `GET /api/v1/client-package-current`：登录管理页面读取当前版本元数据；
- `POST /api/v1/devices/:deviceId/uninstall-authorizations`：生成在线卸载码；
- 现有离线卸载授权接口继续提供签名文本/文件。

公开 API：

- `GET /downloads/PersonalSafer-latest.zip`：无需认证，返回当前不可变 ZIP；
- 新的直接注册接口：无需注册令牌，成功后立即激活，但仍严格校验 tenant、CSR 和输入边界。

旧的 EXE+PSUP 上传、部署令牌生成和部署 ticket 下载接口返回稳定 `410 Gone`。旧数据保留为只读审计历史。

## 9. 审计与错误处理

必须审计：上传成功或失败、版本激活、回滚、历史清理、直接注册、身份冲突、在线卸载码生成/失败/锁定/消费、离线授权生成和消费。

审计只记录公开元数据、对象 SHA-256、操作者、设备/安装 ID、来源 IP、结果和稳定错误码。不得记录注册私钥、验证码、token 明文、维护句柄或文件系统内部路径。

发布失败不得改变当前下载指针。ZIP 对象缺失、哈希不匹配或非普通文件时，公开下载接口返回稳定 503，不回退到未验证路径。没有当前版本时返回 404。

## 10. 数据迁移

新增独立的 package release、current pointer 和安装实例数据结构。现有 client release、PSUP、deployment package 和 enrollment token 表不删除，迁移后只用于历史查询和审计。

迁移部署顺序：

1. 部署数据库和后端兼容代码；
2. 部署新管理界面；
3. system_admin 上传第一个单 EXE 版本并激活；
4. 验证固定公开链接；
5. 将旧发布和部署 API 切换为 410；
6. 构建使用无秘密 bootstrap 的新安装器。

任一步失败都不删除旧发布数据。

## 11. 测试与验收

自动化测试必须覆盖：

- 非 system_admin 上传、激活和回滚均拒绝；
- EXE 流式写入、短写、容量、大小和 SHA-256；
- ZIP 精确两个文件且 bootstrap 无秘密；
- ZIP 生成失败、审计失败、数据库失败时旧指针保持不变；
- 并发上传和并发激活的原子性；
- 固定公开链接无需认证并始终返回完整当前对象；
- 下载期间切换版本不改变响应；
- 最近 3 个 ZIP 保留及当前版本保护；
- deviceId 对 MAC 顺序稳定，网卡变化后读取持久化值；
- SMBIOS/MAC 缺失、重复 MAC、虚拟适配器过滤和输入规范化；
- 直接注册立即激活、幂等重试、重装 installationId 分离；
- CSR、tenant、字段长度和身份冲突边界；
- 在线码 10 分钟、单次消费、设备绑定和设备级锁定；
- 离线 token canonical 签名、24 小时、设备/安装绑定、未知 key、篡改和重放拒绝；
- 所有卸载入口在授权前不能停止服务、解锁驱动或删除目录；
- 管理 UI 的单文件上传、固定链接、历史 3 版本和回滚操作。

Windows VM 验收必须执行：

1. 从固定公开链接下载 ZIP；
2. 解压并安装；
3. 验证无注册密钥直接注册且立即激活；
4. 验证管理端 deviceId、MAC/SMBIOS 派生和 installationId；
5. 验证在线 8 位码卸载；
6. 断网后验证离线文本和 `.psua` 卸载；
7. 验证无授权静默卸载失败；
8. 发布新版本并确认固定链接切换，旧下载流保持完整；
9. 回滚到历史版本并确认固定链接原子切换。

## 12. 已接受的风险

用户明确接受以下简化带来的风险：

- 公开链接可被任何可访问管理服务的人下载，且不做限流；
- 上传 EXE 不做 Authenticode、PSUP 或签名指纹校验，安全责任集中于 system_admin 账户和上传审计；
- 无密钥注册并立即激活允许任何可访问注册端点且能构造有效 CSR 的设备进入租户；
- MAC 和 SMBIOS UUID 可被伪造，因此 deviceId 只用于管理标识，不能替代证书认证。

这些风险不得通过隐藏行为补偿；如未来需要收紧，必须作为新的显式设计变更处理。
