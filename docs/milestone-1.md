# 里程碑 1：稳定基线与文件异步裁决

状态：实现完成，测试虚拟机手动验收完成（2026-07-29）
目标版本：`1.0.0.1`

## 工作项

- [x] 文件策略支持动作、方向、通道和 VMware 入站默认仅审计
- [x] 本产品进程/受信进程旁路，并下发进程白名单
- [x] SYSTEM broker 独立进程、SCM service host、健康检查和失败自动重启
- [x] 自保护 RSA challenge 解锁、SYSTEM 身份维护通道和自动重锁
- [x] 设备 ACL 收紧为 SYSTEM 可写、管理员和认证用户只读
- [x] 控制与只读 IOCTL 使用不同 access mask
- [x] 策略 IOCTL magic、协议版本和 generation 校验及回滚拒绝
- [x] 文件进程黑名单进入内核裁决链
- [x] 审计数据源不可用显式返回，移除生产 mock fallback
- [x] 文件前缀内容采集、关键字/正则检测、超时和串行异步任务队列
- [x] 内核短期 verdict 缓存、TTL、策略 generation 隔离和策略变更失效
- [x] broker heartbeat 和 local/VMware/network-share/removable 分通道 fail-open/fail-closed
- [x] broker 协议 fuzz smoke test、权限边界静态门禁和 Driver Verifier 操作脚本
- [x] Explorer、Office、VMware、系统目录和本产品进程的测试虚拟机回归
- [x] Driver Verifier、10,000 文件压力、broker 故障恢复和掉电恢复实测

## 架构结果

生产环境中，桌面客户端不再持有驱动控制句柄。`PersonalSaferBroker.exe` 向 SCM 报告服务生命周期，并以 LocalSystem 拉起 `PersonalSafer.exe --ps-broker`。broker 独占策略、隔离、自保护和 verdict 控制 IOCTL；客户端只读事件和状态通过受限 broker RPC 获取。

文件内容裁决不在 MiniFilter 回调中等待用户态。内核先按基础策略完成当前操作并产生事件，broker 异步读取有限大小的文件内容，计算摘要并执行关键字/正则规则，再提交带 policy generation 和 TTL 的 verdict。后续访问命中缓存后执行允许、审计、阻断或隔离。broker 失联时，内核依据通道配置立即 fail-open 或 fail-closed，不进行无限等待。

## 2026-07-24 验证记录

- Kernel Release x64 构建通过，栈帧门禁通过；INF 保持 `DriverVer=07/24/2026,1.0.0.1`。
- Native N-API 和 `PersonalSaferBroker.exe` Release 构建通过。
- Vue TypeScript 检查和 Electron/Vite production 构建通过。
- broker 开发模式健康检查通过；正确返回协议版本、请求 ID、运行身份、连接和可信解锁状态。
- broker 协议 malformed JSON、错误版本和未知方法 fuzz smoke test 通过。
- M1 权限边界静态门禁通过；当前主机 Driver Verifier 查询确认未启用任何规则。
- `electron-builder --dir` 打包验证通过，包内 `.sys`、`.node`、broker EXE 与构建产物 SHA-256 一致。
- 正式 EXE 资源版本写入仍因本机无法下载 `winCodeSign-2.6.0` 未验证。
- 尚未在快照测试虚拟机加载本批次驱动。协议升级后必须成对部署新的 `.sys` 与 `.node`。

## VM 验收

执行步骤和证据要求见 [m1-vm-validation.md](m1-vm-validation.md)。该矩阵已于 2026-07-29 由用户完成手动验收。

## 2026-07-24 最终重构建补充

- 内核 Release x64、原生 N-API、`PersonalSaferBroker.exe`、Vue TypeScript 和 Electron/Vite production build 再次通过。
- 完整 NSIS 已生成：`dist/PersonalSafer Setup 1.0.0.1.exe`；安装宏已通过 makensis 编译。
- 本次测试安装包使用 `win.signAndEditExecutable=false` 绕过本机构建依赖下载，因此它是 VM 验收包，不是最终签名发布包。
- broker 协议门禁现在会在管道不存在时自行启动隐藏的开发 broker，并在测试后通过 `service.shutdown` 清理。
- 安装升级先停止 broker SCM 服务，再解锁/卸载驱动；broker 不再声明对驱动服务的 SCM 依赖，避免维护卸载被依赖关系阻塞。
