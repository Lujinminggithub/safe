# PersonalSafer 完整本地 EDR 实施路线图

> **给代理执行者：** 必须使用 `superpowers:subagent-driven-development`（推荐）或
> `superpowers:executing-plans` 逐项实施；每一步使用复选框跟踪。

**目标：** 在不破坏现有 DLP ABI 的前提下，完整交付 P0/P1、本地响应、持久化、P2 接口和验证矩阵。

**架构：** 新增独立 EDR V2 内核事件/响应协议，LocalSystem Broker 负责富化、图谱、关联、响应和持久化。
所有阶段均可独立回滚，未经验证的规则保持审计或 unsupported。

**技术栈：** Windows Kernel C、WFP、MiniFilter、N-API C++17、Electron/TypeScript、Vue 3、PowerShell、Node.js。

---

## 子计划与交付依赖

| 阶段 | 中文计划文件 | 独立交付 | 进入下一阶段的门禁 |
| --- | --- | --- | --- |
| 1 | `2026-08-06-edr-v2-protocol-and-queue.md` | V2 ABI、双优先级队列、批量 IOCTL、N-API 和 health | ABI、畸形输入、队列丢失、内核/原生构建通过 |
| 2 | `2026-08-06-edr-kernel-and-broker-sensors.md` | 进程、镜像、句柄、注册表、文件、网络、任务/WMI/账户传感器 | PID 复用、事件顺序、传感器卸载和审计回放通过 |
| 3 | `2026-08-06-edr-storage-and-response.md` | 分段仓库、检查点、incident、响应协调器、恢复和隔离旁路 | 崩溃、磁盘满、幂等、恢复、隔离管理通道通过 |
| 4 | `2026-08-06-edr-p0-p1-rule-pack.md` | 全部 P0/P1 规则、例外和签名阻断提升 | 每条规则正反例、原子模拟和兼容门禁通过 |
| 5 | `2026-08-06-edr-p2-ui-validation.md` | P2 provider API、态势 UI、自动化/VM/性能矩阵和发布证据 | 全量构建、Driver Verifier、安装升级和哈希证据通过 |

## 全局提交原则

- 每个子计划严格执行 RED、GREEN、REFACTOR，不在失败用例之前写生产代码。
- 每个可以独立回滚的能力单独提交；不得把生成安装包或 VM 证据混入源码提交。
- DLP 现有结构尺寸、IOCTL 编号和行为回归门禁在每个阶段保持不变。
- 只有阶段 4 明确列出的确定性规则允许默认阻断；其他规则保持 audit。
- 每个阶段结束更新中文能力矩阵和中文验证记录。

