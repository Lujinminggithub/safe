# EDR 持久化与本地响应验证记录

日期：2026-08-06  
分支：`codex/edr`

## 本阶段交付

- 逐行 SHA-256、单调 sequence、按日/大小轮转的 observation 分段仓库；支持尾部半写修复、中间损坏拒绝、2 GB/90 天保留和 ENOSPC 背压。
- finding、incident 和进程图检查点的独立主/备原子文件；incident 按规则、进程实例和关联目标聚合，严重度只升不降。
- 追加式响应/恢复 journal、合法状态迁移、重复 responseId 幂等、未完成响应恢复枚举、180 天双快照压缩。
- 原生异步进程实例处置：创建时间复验、当前进程/PersonalSafer 自保护、最多 256 个目标和 10 秒 deadline。
- WFP 网络隔离：`0x819` 写控制、`0x81A` 只读状态、generation 防回滚、64 条管理旁路，以及 DHCP/DNS/NTP/回环基础旁路。
- 文件隔离和持久化恢复边界：移动前先写恢复记录，校验 dev/file ID/size/mtime/SHA-256，拒绝漂移目标和未受信恢复 blob。
- 本地响应协调状态机：策略代次、finding/incident、capability、动作兼容、进程实例、自保护和管理旁路校验；最多三次有界重试。

## 自动化结果

| 门禁 | 结果 |
| --- | --- |
| `scripts/test-edr-*.js` 共 19 项 | 全部通过；含事件仓库、incident、响应 journal、恢复、协调器、协议、原生 live smoke 和 UI 模式 |
| 主进程 `tsc -p tsconfig.main.json --noEmit` | 通过 |
| Renderer `vue-tsc --noEmit -p tsconfig.json` | 通过 |
| Vite production build | 通过；仅保留既有 CJS deprecation 和大 chunk 提示 |
| DLP/M3-M4 回归 | Broker fuzz、剪贴板方向、内容扫描、M3/M4、网络策略刷新、截图内容控制通过 |
| Electron DLP tip | 窗口创建、截图、30 秒倒计时逻辑通过 |
| Electron 策略存储 | write/read 两阶段退出码均为 0 |
| 原生 Release x64 | `node-gyp rebuild --target=24.4.1 --arch=x64` 通过 |
| 内核 Release x64 | `scripts/build-kernel.ps1 -Configuration Release -Platform x64` 通过 |
| 内核栈帧 | 343 个项目函数通过 1024 字节门禁；新增 `PublishBlocked` 为 520 字节 |

内容扫描测试的合成黄金语料为 precision=1.00、recall=1.00；PDF 仍输出既有 DOMMatrix/Path2D polyfill 警告。

## 产物证据

| 产物 | 字节 | SHA-256 |
| --- | ---: | --- |
| `build/kernel/x64/Release/PersonalSafer.sys` | 151552 | `CDD5BC8FBBB0E4AB613413E18588C618910C806CF5D9D048DF55BFAD89E17D5A` |
| `src/native/build/Release/personal_safer.node` | 518656 | `CD12381BE8DEE1FF3D1F177220D6912B50FAB744FFE51AF9D19AEAC9D297CA10` |
| `src/native/build/Release/PersonalSaferBroker.exe` | 199168 | `36AE5D564BC5D2B0A4A4A0AFDE1153FB217B644D7C48DA27F77A10538F96E57A` |
| `test-results/edr-phase3-dlp-tip.png` | - | `E82BBD82D8E4041313CD8096F926AFBAFE45AC848FACD7513A4EC2C64E8146DE` |

## 故障矩阵覆盖

已自动覆盖：尾部半写、逐行 checksum 损坏、主/备副本损坏、ENOSPC、队列上限、跨日轮转、重复 sequence/responseId、非法状态倒退、PID 复用、自身处置拒绝、文件身份漂移、未受信恢复 blob、策略代次不匹配、管理旁路为空和执行重试耗尽。

未执行：Driver Verifier、真实装载驱动后的双向网络隔离、Broker/驱动中断恢复、多会话、队列饱和压力、掉电、VMware/Hyper-V 兼容、攻击模拟、生产签名和安装包升级。上述项目必须在隔离 VM 中完成，当前不标记为通过。

## 阶段边界

协调器、原生执行器和内核隔离均已具备本地接口，但自动 block 尚未接入。原因是现有签名 EDR 策略尚未携带管理端点明细和有界进程树目标；阶段四会先扩展并验证该 schema，再由 Broker 内部规则链调用协调器。Renderer 不提供任意处置、证据删除、旁路修改或策略提权 API。
