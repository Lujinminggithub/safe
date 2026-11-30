# 即时通信文字发送 DLP Hook 设计

日期：2026-11-30  
状态：已确认设计，待实施计划  
适用产品：PersonalSafer Windows 客户端

## 1. 背景

PersonalSafer 已能够通过 MiniFilter、剪贴板、HTTP/HTTPS 上传检查和 WFP 兜底控制即时通信附件，但直接在聊天输入框中键入、输入法上屏、语音转文字或应用内部生成的文字不会经过文件和剪贴板通道。对于没有官方 DLP、审计或插件接口的封闭即时通信客户端，要在加密和序列化前识别并阻止敏感文字发送，必须增加应用会话内的发送动作适配能力。

本设计采用窗口消息 Hook 与 Windows UI Automation 组合，而不是函数地址、二进制偏移或全局键盘记录：

- 窗口消息 Hook 只负责识别并阻止发送动作；
- UI Automation 或标准 Win32 控件接口负责读取当前完整编辑内容；
- 用户态会话代理提前执行 DLP 扫描并缓存 verdict；
- SYSTEM Broker 负责签名策略、适配器授权、健康状态和脱敏审计；
- 原始聊天正文不写入磁盘、不上传管理端、不写日志。

## 2. 目标

1. 在用户点击发送按钮、按发送快捷键或应用触发等价发送命令前，对当前完整文字执行 DLP 裁决。
2. 支持中文输入法、粘贴、语音上屏、自动补全和程序填充，而不是依赖逐键重组。
3. 对命中策略的文字执行同步阻断，并显示明确、非泄密的用户提示。
4. 不依赖应用内部函数地址，不因小版本升级直接崩溃。
5. 通过运行时能力探测判断应用是否受支持；不支持时明确报告 `unsupported` 或 `audit_only`。
6. 与现有统一规则模型、用户/进程身份、Broker 权限和管理端审计闭环复用。
7. 不采集密码、登录输入、历史聊天、会话令牌或全局按键。

## 3. 非目标

- 不实现全局键盘记录器。
- 不记录或上传完整聊天正文。
- 不读取密码框、登录窗口、验证码和系统安全桌面。
- 不通过 Hook 获取账号密码、Cookie、Token 或加密密钥。
- 不在内核中安装 SSDT、系统调用、窗口管理器或网络栈 Hook。
- 不承诺一个通用适配器覆盖所有聊天软件。
- 不自动对未知应用或未知发布者注入 DLL。
- 不以网络层 `send/WSASend` Hook 作为正文识别手段。
- 不解析或修改即时通信协议密文。

## 4. 总体架构

```text
管理端签名策略
      |
      v
SYSTEM Broker
  - 策略验签/代次
  - 应用授权清单
  - 健康与审计
      |
      | 受认证本机 IPC
      v
ImSessionAgent.exe（当前交互用户会话）
  - 进程/窗口发现
  - 签名与身份校验
  - UIA/Win32 文本快照
  - DLP 快速裁决
  - verdict cache
      |
      | 受限共享内存 + 控制管道
      v
ImMessageHook32.dll / ImMessageHook64.dll
  - 目标 UI 线程消息观察
  - 发送动作识别
  - verdict 查询
  - allow 或吞掉发送消息
```

### 4.1 SYSTEM Broker

Broker 不向聊天软件注入，也不在发送热路径扫描正文。其职责为：

- 从已验签策略中投影 IM 文字规则、失败模式和应用授权描述；
- 校验会话代理和 Hook 模块签名、哈希、版本及发布路径；
- 创建具有明确 ACL 的本机 IPC、共享内存和审计通道；
- 接收仅含正文哈希、规则 ID、动作、应用和用户身份的审计事件；
- 汇总适配器状态：`active / audit_only / unsupported / degraded / disabled`；
- 在策略代次变化、用户注销、维护窗口和产品卸载时停止会话代理并撤销 Hook。

### 4.2 ImSessionAgent

每个活动交互用户会话最多运行一个签名的 `ImSessionAgent.exe`，由 Broker 监护。它负责：

- 使用进程创建事件和 `SetWinEventHook` 发现目标窗口、焦点和可访问性变化；
- 通过现有进程身份解析器确认 PID、创建时间、映像路径、签名发布者和会话 ID；
- 只对策略允许的进程建立适配；
- 解析应用描述符，发现编辑控件、发送按钮和发送快捷键；
- 使用 UIA `TextPattern`、`ValuePattern` 或标准 Win32 Edit 接口获取完整文本；
- 排除 `IsPassword=true`、登录窗口和受保护控件；
- 对文字变化进行短 debounce，调用现有 DLP 规则引擎并写入 verdict cache；
- 向 Hook 发布只含哈希和裁决的快照；
- 向桌面 UI 发送阻断提示，不直接弹出模态窗口阻塞聊天软件。

### 4.3 ImMessageHook

提供 x86 和 x64 两个 Hook DLL。Hook 必须是最小、无复杂依赖、无磁盘 I/O 的模块：

- 由 `ImSessionAgent` 对已授权目标 UI 线程安装线程级 `SetWindowsHookEx`；
- 观察 `WH_GETMESSAGE`、必要时的 `WH_CALLWNDPROC`；
- 识别应用描述符定义的 Enter、Ctrl+Enter、按钮点击或发送命令；
- 发送动作到来时读取当前焦点控件标识和会话代理发布的单调内容 revision；Hook 自身不读取正文、不计算正文哈希；
- 从共享 verdict cache 查询相同策略代次、进程创建时间、控件标识和 revision 的结果；
- `allow/audit` 时不修改消息；
- `block` 时将可取消的队列消息替换为 `WM_NULL` 或按适配器契约返回阻止结果；
- 不等待网络、不加载策略、不执行正则、不调用管理端；
- 不捕获非目标进程按键，不记录按键序列。

Hook 不是万能阻断点。如果某应用的发送动作不经过可取消的窗口消息，能力探测必须拒绝宣称支持，并转入应用专用适配器或 `audit_only`。

## 5. 应用描述符

应用适配使用签名描述符，不使用硬编码函数地址：

```json
{
  "schemaVersion": 1,
  "adapterId": "wechat-windows",
  "process": {
    "names": ["WeChat.exe", "Weixin.exe"],
    "publishers": ["Tencent Technology"],
    "architectures": ["x86", "x64"]
  },
  "windows": {
    "topLevelClasses": [],
    "titlePatterns": []
  },
  "editor": {
    "automationIds": [],
    "controlTypes": ["Edit", "Document"],
    "patterns": ["TextPattern", "ValuePattern"],
    "allowStandardEditFallback": true
  },
  "send": {
    "automationIds": [],
    "names": ["发送", "Send"],
    "keyboardGestures": ["Enter"],
    "newlineGestures": ["Ctrl+Enter"]
  },
  "capabilityProbe": {
    "requireReadableEditor": true,
    "requireCancelableSend": true
  }
}
```

描述符允许按应用覆盖，但不将应用版本号作为唯一判断。运行时必须执行 capability probe：

1. 目标进程签名与发布者通过；
2. UI 线程和顶层窗口属于同一 PID/创建时间；
3. 能定位当前会话编辑控件；
4. 能读取非密码文本；
5. 能区分发送与换行手势；
6. 能证明发送消息可取消；
7. 自测完成后才将状态设为 `active`。

任一条件失败时状态不得为 `active`。

## 6. 正文获取

正文获取按以下优先级执行：

1. UIA `TextPattern.DocumentRange.GetText`；
2. UIA `ValuePattern.Current.Value`；
3. 标准 Edit/RichEdit 的 `WM_GETTEXTLENGTH + WM_GETTEXT`，必须使用 `SendMessageTimeout`；
4. 应用专用、经单独验收的文本提供器。

不使用逐键拼接作为正文来源。原因包括中文输入法候选、组合字符、删除、撤销、光标移动、选区替换、拖放、粘贴、语音输入和应用自动填充均会使逐键还原失真。

正文读取限制：

- 单次最大 UTF-16 字符数有界，默认 32 KiB；
- 超限时返回 `content_too_large`，动作由策略决定；
- 只读取当前活动编辑区；
- `IsPassword=true` 或登录场景立即拒绝读取；
- 原文仅存在于会话代理受控内存，扫描结束后清零临时缓冲；
- 不向 Hook、Broker、日志或管理端传递原文。

## 7. 裁决与缓存

正文变化后，ImSessionAgent 使用短 debounce（建议 50–100 ms）计算 verdict。缓存键：

```text
sessionId
+ processId
+ processCreateTime
+ topLevelWindow
+ editorRuntimeId
+ monotonicContentRevision
+ SHA-256(normalized UTF-8 text)
+ policyGeneration
```

缓存值：

```text
action: allow | audit | block
ruleIds: bounded list
classification: optional label/level
contentHash: SHA-256
createdAtMonotonic
expiresAtMonotonic
```

文字规则首版复用现有用户态内容检测的轻量层：

- Unicode 规范化；
- 关键字；
- Unicode 正则；
- 字典阈值；
- EDM 多字段规则；
- 分级标签和统一策略矩阵。

不在 Hook 回调中执行规则扫描。发送动作到来时只做有界缓存查询。

## 8. 发送动作与 IME

必须支持：

- Enter 发送；
- Ctrl+Enter 发送；
- Enter 换行；
- 点击发送按钮；
- 粘贴后发送；
- 语音转文字后发送；
- 多窗口、多会话和多账号。

IME 组合期间不得裁决中间候选字符串。会话代理根据 UIA 变化和输入法组合状态，只对已上屏的编辑内容生成 verdict。应用描述符必须定义该应用的发送键和换行键；无法区分时不得启用同步阻断。

## 9. 失败策略

失败模式按策略配置，且必须可审计：

| 状态 | 推荐默认动作 |
|---|---|
| 缓存命中 allow/audit | 放行 |
| 缓存命中 block | 阻断 |
| 正文为空 | 放行 |
| 正文超限 | audit 或 block，由策略决定 |
| verdict 正在计算且短期可完成 | 最多等待 20 ms 本地预算 |
| verdict 缺失/过期 | 默认 audit，严格策略可 block |
| UIA 不可用 | `unsupported`，不宣称保护 |
| Hook 失效/崩溃 | 卸载适配器并标记 degraded |
| Broker 离线但本地签名策略有效 | 使用缓存策略和有界审计队列 |
| 策略过期或签名无效 | 停止 Hook，显式 degraded |

Hook 不得在目标 UI 线程等待 Broker、管理端、磁盘或网络。短等待只能使用本地共享内存同步原语，硬上限为 20 ms；超时按失败模式处理。

## 10. IPC 与内存边界

- Broker 与 ImSessionAgent 使用现有认证 Broker 协议的独立 IM 方法集；
- Hook 与 ImSessionAgent 使用随机命名共享内存和控制管道；
- ACL 只允许 LocalSystem 和目标交互用户 SID；
- 共享头包含 magic、schema、policy generation、session ID、PID、创建时间和 nonce；
- 所有长度、计数和字符串必须有界；
- Hook 拒绝 PID/创建时间不匹配、过期代次、未知 nonce 和损坏记录；
- 共享内存不包含正文、Cookie、Token、密码或历史聊天；
- 审计队列满时按优先级丢弃低等级事件，并记录聚合丢失计数。

## 11. 审计与用户提示

允许记录：

- 时间；
- 应用名称、签名发布者和映像哈希；
- 用户 SID/解析名称；
- 会话类型（单聊/群聊，仅应用能可靠提供时）；
- 动作；
- 正文 SHA-256；
- 规则 ID、分类和策略代次；
- 适配器 ID、能力状态和错误码。

禁止记录：

- 完整正文或命中片段；
- 按键序列；
- 密码、验证码、Cookie、Token；
- 历史聊天正文；
- 未经策略允许的联系人名称。

阻断提示使用现有桌面非模态通知体系，显示应用、阻断动作和规则说明，不显示敏感原文。

## 12. 安全与稳定性

- Hook DLL、会话代理和描述符均必须签名并进行哈希验证；
- 注入目标必须同时匹配进程名、发布者、会话和架构；
- 不向提升进程、系统进程、登录进程和未知发布者注入；
- 支持 CFG/CET 的构建和加载方式；
- Hook DLL 禁止启动线程、写文件、访问网络或加载非系统 DLL；
- 会话代理崩溃时 Broker 有界重启，但不重复注入形成风暴；
- 维护、升级和卸载前先撤销 Hook，再结束会话代理；
- 应用升级或 capability probe 变化时自动停用同步阻断；
- 不支持版本不得使用旧描述符继续强制阻断。

## 13. 分期实施

### Phase 1：通用基础设施

- ImSessionAgent 生命周期与 Broker 监护；
- x86/x64 最小 Hook DLL；
- SetWinEventHook 与 UIA 文本提供器；
- 标准 Edit/RichEdit 回退；
- 共享 verdict cache；
- 关键字/正则/字典裁决；
- 用户提示和脱敏审计；
- capability probe 和状态上报；
- 测试用标准 Win32 聊天样例程序。

### Phase 2：首个真实应用适配

- 选择一个微信/QQ/钉钉/飞书客户端；
- 建立签名、窗口、编辑器和发送动作描述；
- 覆盖输入法、粘贴、点击发送和快捷键；
- 完成升级前后兼容性和崩溃注入测试；
- 不可访问的自绘控件进入应用专用文本提供器评审。

### Phase 3：多应用产品化

- 适配器目录和签名更新；
- 管理端应用能力状态；
- 多应用兼容矩阵；
- 灰度启用、回滚和遥测；
- 应用更新后的自动降级与重新验收流程。

## 14. 测试与验收

### 14.1 功能测试

- 关键字、正则、字典、EDM 和标签 allow/audit/block；
- Enter、Ctrl+Enter、点击按钮和应用菜单发送；
- 中文、英文、Emoji、组合字符和多行文字；
- 中文输入法候选、上屏、撤销、选区替换；
- 粘贴、语音上屏、自动填充；
- 多窗口、多会话、多账号；
- 策略热更新和 generation 失效；
- 文字与附件同时发送时分别裁决。

### 14.2 安全测试

- 密码框和登录窗口不可读取；
- 非目标进程、伪造同名进程和错误发布者不注入；
- 共享内存篡改、长度溢出、旧 nonce 和 PID 重用拒绝；
- 普通用户不能伪造 allow verdict；
- Renderer 和 Hook 无权修改签名策略；
- 日志、审计、崩溃转储中不存在正文和按键；
- Hook DLL 无网络和磁盘能力。

### 14.3 稳定性测试

- 10 万次输入变化和发送动作；
- 应用启动/退出/升级循环；
- Hook 安装、卸载和进程崩溃风暴；
- Broker 和 ImSessionAgent 中断恢复；
- 用户注销、快速用户切换、睡眠恢复；
- x86/x64、DPI、多显示器和不同 Windows 版本；
- UI 线程延迟 P95/P99；
- 消息不丢失、不重复发送、不误阻断换行。

### 14.4 验收标准

1. 支持列表中的发送路径 100% 在发送前获得明确 verdict。
2. 命中 block 时正文未发送，应用保持可用且输入内容按产品决定保留。
3. allow 时不产生可感知发送延迟，目标 P95 小于 50 ms。
4. 未支持控件或发送路径明确显示 `unsupported/audit_only`。
5. 应用升级后能力探测失败会自动停用阻断，不崩溃、不误保护。
6. 日志、管理端和审计包中不存在正文、密码和按键序列。
7. Driver Verifier、应用压力和升级/卸载矩阵无死锁、蓝屏和保护残留。

## 15. 关键决策

- 采用窗口消息 Hook 作为发送触发层，不作为正文来源；
- 采用 UIA/标准控件作为通用取文层；
- 不采用全局键盘 Hook；
- 不采用网络明文还原；
- 不依赖函数偏移作为通用能力；
- 运行时能力探测优先于应用版本号；
- 应用无法通过通用层支持时，使用独立适配器并单独验收；
- Hook 热路径只查本地缓存，不调用 Broker 或管理端；
- 原文不持久化，管理端只接收脱敏证据。
