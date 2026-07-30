# 里程碑 4：网络、运营与工程化

状态：开发中

## 2026-07-29 已完成

- [x] 抽象中心 `PolicySource`，支持 HTTPS（仅回环测试允许 HTTP）和可选 mTLS。
- [x] 中心策略信封支持 RSA-SHA256 或 Ed25519 签名校验、签发时间、过期时间和 generation 一致性校验。
- [x] 拒绝旧 generation 和同 generation 不同内容，防止策略降级或版本冲突。
- [x] 验签后的策略写入原子离线缓存，服务重启和断网时可恢复。
- [x] 策略缓存、策略源配置和公钥目录限制为 LocalSystem/Administrators ACL；信任公钥必须位于受保护配置目录。
- [x] broker 提供策略源状态和手动刷新 RPC，DLP 页面显示状态、generation、上次成功时间和错误。
- [x] 新增 M3/M4 自动门禁，覆盖身份规则、身份缺失、签名接受、篡改拒绝和防回滚。
- [x] DLP 阻断提示改为桌面右下角非阻塞通知，支持手动关闭和 30 秒倒计时自动关闭。

## 策略源配置

配置文件：`C:\ProgramData\PersonalSafer\config\policy-source.json`

```json
{
  "version": 1,
  "enabled": true,
  "kind": "central-http",
  "url": "https://policy.example.com/v1/nodes/current/policy",
  "pollIntervalSeconds": 300,
  "publicKeyPath": "center-policy-public.pem",
  "tenantId": "tenant-id",
  "nodeId": "node-id"
}
```

`publicKeyPath` 可以是相对配置目录的文件名，但最终路径必须位于受保护的 `config` 目录内。可选字段包括 `bearerToken`、`caPath`、`clientCertPath`、`clientKeyPath` 和 `timeoutMs`。

中心对以下规范化 JSON 对象签名，签名以 Base64 放入信封的 `signature` 字段：`version`、`policyGeneration`、`issuedAt`、`expiresAt`、`policy`。对象键按字典序递归排序，数组保持原顺序。

## 后续范围

## 2026-07-29 P1 HTTPS implementation closure

- [x] Root CA status, repair, rotation and removal are available through restricted IPC and the DLP UI. Rotation preserves the old thumbprint in the lifecycle manifest and restarts a previously running proxy even after failure.
- [x] The root key is non-exportable in the Windows CurrentUser certificate store. Leaf PFX files and their DPAPI password directory are restricted to the current SID and LocalSystem; the public root certificate and lifecycle manifest form the recovery record.
- [x] Chrome, Edge, Office and WebView use the Windows trust store. Firefox enterprise-root policy is enabled with prior-value backup and exact restoration on CA removal.
- [x] Explicit and transparent TLS support audited compatibility bypass lists for certificate-pinned, mTLS and exceptional applications. Strict inspection remains the default.
- [x] Responses without body rules are streamed with backpressure. Inspected bodies are capped at 8 MiB and decoded output at 16 MiB; limit or decode failures are fail-closed.
- [x] HTTP/2 sessions are reused by origin. WebSocket `permessage-deflate` is removed at negotiation to avoid context-takeover inspection bypass; fragmented messages are capped and UTF-8 binary frames use the same content rules.
- [x] HTTP/HTTPS 上传在转发前解析 multipart 文件 part 并复用文件内容/OCR裁决；`Content-Range` 和常见 upload-id 分块请求按进程、目标、会话和文件名关联，限制为 32 MiB，缺块及超限 fail-closed。
- [ ] Execute and sign the real application compatibility matrix on the release VM: Chrome, Edge, Firefox, Office and WebView, including pinned TLS, mTLS, proxy bypass, HTTP/2 and WebSocket cases.

- [ ] 完成透明 HTTPS 在受支持浏览器和应用中的端到端验收，以及 CA 轮换、吊销和私钥生命周期审计。
- [ ] 使用系统凭据存储替代配置文件中的可选 bearer token。
- [ ] 中心注册、设备身份、远程操作和中心告警闭环。
- [ ] 防篡改证据清单、签名导出包和分层留存策略。
- [ ] 协议 fuzz、安装升级/回滚和恢复矩阵进入正式发布门禁。
