# EDR V2 协议与双优先级队列验证记录

日期：2026-08-06
分支：`codex/edr`
范围：完整本地 EDR 实施路线图阶段一

## 交付结论

阶段一已完成：在不改变现有 DLP ABI 和 `0x800` 至 `0x816` IOCTL 的前提下，新增独立 EDR V2 共享协议、critical/normal 固定队列、只读批量 IOCTL、N-API 严格解码器以及 Broker 传输健康状态。

本阶段尚未注册新的内核事件生产者，也未新增阻断规则。该限制符合阶段边界；进程、镜像、句柄、注册表、文件和网络生产者在阶段二接入。

## ABI 与资源边界

| 项目 | 固定值 |
| --- | ---: |
| 协议 magic | `0x32524445` |
| 协议版本 | `2.0` |
| 事件头 | 80 字节 |
| record 头 | 8 字节 |
| 单事件最大 payload | 1536 字节 |
| 单批最大事件数 | 16 |
| 单批结构大小 | 25864 字节 |
| critical 队列容量 | 128 |
| normal 队列容量 | 512 |
| 两个槽数组有效载荷 | 1034240 字节非分页内存 |
| 事件批量 IOCTL | `PS_IOCTL_READ(0x817)` |
| 队列统计 IOCTL | `PS_IOCTL_READ(0x818)` |

队列满时不覆盖未消费事件，只增加对应 `dropped` 计数。出队始终优先 critical；传输序号在出队时用 64 位原子操作分配，保证 Broker 看到严格递增序号。队列清理先停止生产者接收，再在各自自旋锁下释放非分页槽数组。

## 自动化验证

以下命令均在 2026-08-06 实际执行并返回退出码 0：

| 门禁 | 结果 |
| --- | --- |
| `node scripts/test-edr-v2-protocol.js` | 协议、工程 include、队列及 IOCTL 合同通过 |
| `node scripts/test-edr-event-reader.js` | N-API 导出和原生 smoke 通过 |
| `node scripts/test-edr-ingestion.js` | 重复、倒序、缺口、畸形和 dropped 状态机通过 |
| `node scripts/test-edr-process-sensor.js` | 进程传感器与 PID 创建时间 smoke 通过 |
| `node scripts/test-edr-engine.js` | 规则引擎回归通过 |
| `node scripts/test-edr-runtime.js` | 运行时与持久化回归通过 |
| `node scripts/test-edr-ui-mode.js` | EDR 产品模式合同通过 |
| `node scripts/test-broker-protocol.js` | named-pipe fuzz smoke 通过，`edr.status` 包含 `event_transport` |
| 主进程 `tsc --noEmit -p tsconfig.main.json` | 通过 |
| Renderer `vue-tsc --noEmit -p tsconfig.json` | 通过 |
| Vite renderer/main/preload production build | 通过 |
| 原生 `node-gyp rebuild --target=24.4.1 --arch=x64` | `personal_safer.node` 与 Broker 均通过 |
| `scripts/build-kernel.ps1 -Configuration Release -Platform x64` | 内核 Release x64 通过 |
| 内核栈帧门禁 | 项目函数上限 1024 字节，通过 |

DLP/M3-M4 回归实际通过：剪贴板方向、内容扫描、提示窗口与倒计时、文件分类缓存、混合文件独立扫描、身份矩阵与签名策略源、网络策略刷新、外发恢复、截屏内容控制、启动日志隔离和 multipart 上传。合成黄金语料 precision 为 `1.00`，recall 为 `1.00`。

## 构建产物证据

| 产物 | 大小 | SHA-256 |
| --- | ---: | --- |
| `build/kernel/x64/Release/PersonalSafer.sys` | 140800 | `F56D866FC15D444DD7FA4BDE0083CA68C9A8654884DC21E8D04572DBEF0733DF` |
| `src/native/build/Release/personal_safer.node` | 396800 | `7DAC9015103E45AEBA753524C86F3CABF99A1F6E0FC1929970A0C2B8B0E9D5BA` |
| `src/native/build/Release/PersonalSaferBroker.exe` | 199168 | `2F8F03D75E2DC2A427BA4167731DAC9DA95EAA0F93397F4A63A29A0394237137` |

## 未执行项目

以下项目需要新传感器或真实测试环境，本阶段未执行，也不标记为通过：

- Driver Verifier 压力和队列饱和故障注入；
- 驱动升级、崩溃、掉电和重启恢复；
- VMware、SMB、U 盘及多会话兼容矩阵；
- 完整 P0/P1 攻击模拟与误报回放；
- 生产签名驱动与生产安装包验证。
