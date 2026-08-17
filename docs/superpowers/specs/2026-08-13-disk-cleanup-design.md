# 磁盘垃圾清理设计

## 目标

首版提供可审计、可中止、不会接收任意路径的系统盘安全缓存清理。界面只提交固定规则 ID，SYSTEM Broker 解析活动用户目录、扫描并执行删除；内核自保继续独立保护 PersonalSafer 安装目录和进程。

## 首版规则

- `user-temp`：活动用户 `%LOCALAPPDATA%\Temp`
- `windows-temp`：`%WINDIR%\Temp`
- `go-build`：活动用户 `%LOCALAPPDATA%\go-build`
- `npm-cache`：活动用户 `%LOCALAPPDATA%\npm-cache`
- `vscode-cache`：VS Code 的 `Cache`、`CachedData`、`Code Cache`、`GPUCache`、`logs`，明确排除 `User` 和 `WebStorage`

下载目录、回收站、浏览器站点数据和 PersonalSafer 自身日志不纳入首版。自身日志通过独立容量轮换处理，不能由通用清理路径删除。

## 安全边界

1. Renderer 和普通 Electron 主进程只能传固定规则 ID，不能传文件路径。
2. Broker 根据受信活动会话解析目录；规则解析结果必须是绝对路径，且不能等于磁盘根、用户根、AppData 根或 Windows 根。
3. 扫描和删除均使用 `lstat`，不跟随符号链接、目录联接或其他重解析点。
4. 扫描生成带 SHA-256 摘要的不可变计划。执行只接受短期有效的 `planId + digest`，并重新验证根路径和每个条目。
5. 删除目录内容但保留规则根目录。锁定、拒绝访问和竞态项记录为跳过，不终止其他进程。
6. 扫描和执行都有文件数、运行时间上限与取消信号，结果使用整数字节统计。
7. 审计只记录规则、数量、字节数和有界错误摘要，不记录文件内容。

## 界面

安全工具页增加“磁盘清理”。进入后先扫描，按规则显示可释放空间和文件数；用户选择后执行清理，显示已删除、跳过、失败和实际释放空间。首版所有规则均为安全缓存，但执行前仍显示一次主题内确认。

