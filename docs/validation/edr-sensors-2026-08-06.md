# EDR 内核与本地传感器验证记录

日期：2026-08-06
分支：`codex/edr`
范围：完整本地 EDR 路线图阶段二

## 交付结论

阶段二代码与自动化门禁已完成。EDR V2 通道现可发布并严格解码以下事件：

- 进程创建和退出，以 `PID + 创建时间` 作为实例身份；
- 用户态镜像和系统驱动镜像加载；
- 进程、线程句柄创建与复制；
- 注册表创建、写值、删除、重命名、保存 hive、修改信息和安全描述符；
- MiniFilter 文件操作、文件身份和有界路径；
- WFP 网络端点、方向、协议和裁决结果；
- 计划任务、WMI 永久订阅、账户及本地特权组的本地差异快照。

内核回调中不执行签名、哈希、网络访问或同步用户态等待，不把文件正文或网络正文复制到 EDR 事件。N-API 对已知 record 执行精确尺寸和编码校验，未知 record 按声明长度跳过并计数；畸形、重复或越界 record 会拒绝整条事件并把传输能力标记为 degraded。

## 自动化验证

以下命令于 2026-08-06 实际执行，退出码均为 0。

| 分组 | 命令或门禁 | 结果 |
| --- | --- | --- |
| EDR 核心 | `test-edr-engine.js`、`test-edr-runtime.js` | 规则引擎、权威进程生命周期、PID 复用和持久化回归通过 |
| V2 传输 | `test-edr-v2-protocol.js`、`test-edr-event-reader.js`、`test-edr-ingestion.js` | ABI、批量读取、序号缺口、重复、malformed 和 dropped 健康状态通过 |
| record 解码 | `test-edr-record-decoder.js` | 越界、奇数 UTF-16、错误编码、重复字段、未知字段和固定结构尺寸通过 |
| 内核传感器 | `test-edr-sensor-contract.js` | 进程、镜像、句柄、注册表、文件和网络 record 合同通过 |
| 原生进程 | `test-edr-process-sensor.js` | 原生进程快照 smoke 通过 |
| 本地传感器 | `test-edr-local-sensors.js` | 首次基线、增改删差异、序号、非重入和故障隔离通过 |
| 原生本地采集 | `test-edr-local-sensor-native.js` | Task Scheduler COM、WMI COM、NetAPI 导出与实时快照通过 |
| 产品模式 | `test-edr-ui-mode.js` | EDR 产品界面合同通过 |
| Broker | `test-broker-protocol.js` | named-pipe fuzz smoke 通过 |
| TypeScript | `tsc -p tsconfig.main.json --noEmit` | 主进程和 preload 通过 |
| Renderer | `vue-tsc --noEmit -p tsconfig.json` | 通过 |
| Vite | `vite build` | renderer、main、preload production build 通过 |
| 原生 | `node-gyp rebuild --target=24.4.1 --arch=x64` | addon 与服务宿主 Release x64 通过 |
| 内核 | `build-kernel.ps1 -Configuration Release -Platform x64` | WDK Release x64 通过，339 个函数完成栈帧检查 |

内核项目栈帧上限为 1024 字节；本阶段新增函数中最大列示项为 `NetEventEmitEdr` 的 472 字节，门禁通过。构建日志中 `_woutput_l` 为 1168 字节，但不属于项目函数，未触发项目门禁。

## 旧功能回归

以下现有门禁实际执行且退出码为 0：

- `test-content-scanner.js`：合成黄金语料 precision=`1.00`、recall=`1.00`；存在既有 PDF `DOMMatrix`/`Path2D` polyfill 警告；
- `test-file-classification-cache.js`；
- `test-m3-m4-foundation.js`；
- `test-network-policy-refresh.js`；
- `test-outbound-recovery.js`；
- `test-startup-log-isolation.js`；
- `test-dlp-tip.js`：Electron 窗口创建、截图和倒计时关闭通过，截图 SHA-256 为 `AD5A8A3F2029564B47B5A8C96B00A98019ADFD82C31772141C03C76CAE345594`。

## 当前主机能力状态

原生本地快照在当前开发主机上的实测结果：

| 传感器 | 状态 | 结果 |
| --- | --- | --- |
| 账户与本地组 | Active | NetAPI 成功，枚举 8 个本地账户 |
| 计划任务 | Degraded | `HRESULT=0x80070003`；系统自带 `schtasks /query` 在同一主机也返回“找不到指定路径” |
| WMI 永久订阅 | Degraded | `HRESULT=0x80041003`，当前调用身份无 `ROOT\subscription` 访问权限 |

上述状态按 capability 如实上报，不标记为 active。生产安装后需以 LocalSystem 身份重跑，确认 WMI 权限；计划任务需先修复该测试机 Task Scheduler 存储状态。

## 构建产物

| 产物 | 大小 | SHA-256 |
| --- | ---: | --- |
| `build/kernel/x64/Release/PersonalSafer.sys` | 150016 | `D3F90E657ECCC77AB4970B63DCBD418B1450017D4AF977538402C2CD3799FA62` |
| `src/native/build/Release/personal_safer.node` | 498176 | `AC857C106CE919AF8A9F4C2EC91B1B0700857D6EF9AA4A7B9DAF65445756BB8B` |
| `src/native/build/Release/PersonalSaferBroker.exe` | 199168 | `B66E2589C970818D89BF7DCAC3920145E51E3C2D4EE8E2E1492907E32E83CF29` |
| `src/electron/dist-electron/main/system_broker-cgojjzFR.js` | 99747 | `A9A7AF36EED188DF9875D834FE7DD1F865094DB92AFA3D5FE004B4A3BB7B4329` |

## 尚未执行

以下项目需要真实内核、LocalSystem、攻击流量或 VM 环境，本轮未执行，也不标记为通过：

- Driver Verifier、回调风暴、队列饱和、内存压力和故障注入；
- 真实进程注入、凭据访问、恶意驱动加载、注册表持久化和 WMI 永久订阅攻击回放；
- PID 高频复用、进程退出与异步内容扫描并发矩阵；
- VMware、SMB、U 盘、多会话、睡眠、重启、掉电和驱动升级恢复；
- LocalSystem 下计划任务、WMI、账户传感器的长期基线与权限验证；
- 生产签名驱动、生产安装包和升级/卸载闭环。
