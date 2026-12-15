# M1 虚拟机验收矩阵

仅在有快照、已启用完整内核转储的 Windows 10/11 x64 测试虚拟机执行。

## 安装与权限

1. 安装后确认 `PersonalSafer` 为文件系统驱动，`PersonalSaferBroker` 为 LocalSystem 自动延迟启动服务。
2. 普通客户端进程只能以只读方式打开 `\\.\PersonalSafer`；控制 IOCTL 返回拒绝访问。
3. broker 停止时界面显示 `SYSTEM_BROKER_UNAVAILABLE`，重启后 15 秒内恢复。
4. 更新、卸载必须通过 broker 解锁；完成后保护状态立即回到 locked。

## 文件与内容裁决

1. 对 `.txt` 启用审计，设置关键字 `M1-CONFIDENTIAL` 和匹配动作为 block。
2. 首次写入只产生采集事件；broker 扫描后，相同文件的后续打开/写入被内核缓存 verdict 阻断。
3. 修改策略后旧 generation verdict 立即失效。
4. 分别验证 local、VMware inbound、network share、removable 的 broker 失联动作。
5. `C:\Windows`、`C:\Program Files` 的 DLL/EXE 加载、本产品进程、System 进程不受内容裁决影响。

## 稳定性与恢复

1. Explorer 连续创建、复制、重命名、删除 10,000 个小文件，期间每 30 秒终止一次 broker 子进程。
2. Office 保存、另存为和临时文件替换持续 30 分钟。
3. VMware 拖拽和剪贴板文件入站持续 1,000 次。
4. broker 停止、驱动继续运行、broker 恢复三个阶段均不得出现永久等待。
5. 强制断电后验证策略快照、事件队列和隔离目录可恢复，损坏文件明确隔离并报告。

## Driver Verifier

```powershell
.\scripts\driver-verifier-m1.ps1 -Mode Enable -AcknowledgeRebootAndCrashRisk
# 重启并执行上述压力场景
.\scripts\driver-verifier-m1.ps1 -Mode Disable -AcknowledgeGlobalReset
```

任何蓝屏必须保存完整 dump、测试步骤、策略 generation、broker 日志和驱动哈希。
# Windows IM Text DLP Validation

1. Build the native addon, Broker, x86/x64 Hook DLLs, and Electron application from the same commit.
2. Provide the approved offline-uninstall public-key bundle and signed driver inputs; run the full Electron build.
3. Verify `resources/im-hook/x86/PersonalSaferImHook.dll`, `resources/im-hook/x64/PersonalSaferImHook.dll`, and `resources/im-runtime/manifest.json` exist and match the manifest SHA-256 values.
4. Configure managed policy `applicationControl.imProcessNames` and `imTrustedPublishers` for the test application, with `fileContentInspection.enabled=true` and a unique sensitive test expression.
5. Confirm Broker health reports one active IM supervisor for the interactive session and no raw token, mapping name, window handle, or compose text.
6. Validate public text sends once; sensitive text via Enter and Send button remains in the editor and is not delivered; Ctrl+Enter inserts a newline.
7. Validate Chinese IME committed sensitive text is blocked after composition commit.
8. Change policy generation and confirm the Agent applies it without duplicate Hooks or restart.
9. Terminate the Agent and verify bounded 1/2/5/10/30-second restart behavior and degraded health during backoff.
10. Enter maintenance, upgrade, uninstall, and logout flows; require zero active Hooks, revoked session authentication, deleted bootstrap file, and no restart during maintenance.
11. Recursively scan logs, audit exports, crash reports, and validation evidence for the sensitive test literal; require zero matches.

