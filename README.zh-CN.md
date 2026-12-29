# Gemini DevSpace

> **免责声明（非官方第三方项目）**
>
> **Gemini DevSpace**（`gemini-devspace`）是由 **moonbai-studio / Mio Moon** 独立维护的非官方开源项目，与 **Google LLC** 及 Google Gemini 团队**无任何关联，亦未获得 Google 官方背书、授权或赞助**。"Gemini" 为 Google LLC 的注册商标。

[English README](README.md) | [安全说明 (SECURITY.md)](SECURITY.md)

零第三方依赖的纯 Python 3 本地 [MCP](https://modelcontextprotocol.io/) 服务器，面向 **Gemini macOS 桌面版**（以及任意 stdio MCP 客户端）。**默认只读**，按你配置的 `allowedDirs` 严格限制文件访问范围；需要时可通过一键脚本开启通用命令执行（`run_shell`）与独立沙盒外本机回环代理。

> **重要安全警告 — 开启 `run_shell` 前必读**
>
> 默认配置下，`allowShell` 与 `shellProxy.enabled` **均为 `false`**。
> 一旦同时开启 `allowShell: true` 与 `shellProxy.enabled: true`，接入的 LLM 客户端就可以在 **Gemini 桌面版 macOS 沙盒之外** 执行任意终端命令，权限等同于你当前登录的 macOS 用户账号。
>
> 开启前请务必通读 [SECURITY.md](SECURITY.md)。不要在开启 `run_shell` 的对话里喂入不可信网页或第三方文档。

---

## 为什么做这个工具

macOS 上的桌面端 AI 应用（如 Gemini 桌面版）会把本地 stdio MCP 子进程关在系统 App Sandbox 里。这虽然默认更安全，但也拦住了常见的本机开发与自动化操作（Homebrew 命令、`git`、浏览器自动化、`pgrep`、钥匙串工具、以及容器外的本机目录）。

**Gemini DevSpace**（`gemini-devspace`）将能力拆成清晰的两层：

1. **默认只读层（`list_dir`、`read_file`、`search_files`）**：
   - 严格限定在你配置的 `allowedDirs` 内。
   - 拦截 `..` 路径穿越、软链接、二进制文件、常见凭据文件名（`*.pem`、`id_rsa*`、`.env*` 等）和敏感隐藏目录（`.ssh`、`.aws`、`.git`、`.gnupg` 等）。
   - 切行和返回搜索命中前先做凭据脱敏。
2. **按需开启的本机命令层（`run_shell` + 沙盒外回环代理）**：
   - 默认关闭（`allowShell: false`、`shellProxy.enabled: false`）。
   - 开启后保持 **4 个工具并存**（3 个只读文件工具 + `run_shell`）。
   - 代理以独立 macOS GUI `LaunchAgent`（`io.gemini-devspace.shell-proxy`）运行在沙盒外，严格只监听 `127.0.0.1:18796`。
   - 每次请求校验 `0600` 本地随机 Bearer 令牌（服务端与客户端均拒绝软链接和过宽权限）。
   - 拒绝带 `Origin` 头的浏览器请求（防 CSRF），要求唯一且合法的回环 `Host` 头（`127.0.0.1` / `localhost[:port]`），并对连接读取设置超时。
   - **每次执行前重读 `config.json`**（包含读完请求后、拉起子进程前的二次复核）：运行 `./scripts/disable-shell.sh` 立即生效，无需重启代理。
   - 保留超时进程组回收（`SIGTERM` -> `SIGKILL`）、先脱敏再截断的输出处理，以及本机 `0600` 尽力记录（best-effort）操作摘要审计日志。

纯 Python 3.9+ 标准库实现，零第三方 `pip` 依赖。

---

## 快速上手

### 1. 安装

```bash
git clone https://github.com/moonbai-studio/gemini-devspace.git ~/Projects/gemini-devspace
cd ~/Projects/gemini-devspace
./scripts/install.sh
```

`install.sh` 会自动完成：
- 检测 Python 3.9+，并将验证通过的解释器路径写入 `~/.config/gemini-devspace/python-path`（`0600`），确保 Gemini 桌面版在精简 `PATH` 下启动 `bin/mcp-stdio` 时使用一致的 Python。
- 若 `~/.config/gemini-devspace/config.json` 不存在，从 `config.example.json` 复制生成 `0600` 配置文件（默认只读：`allowedDirs: ["~/Documents"]`、`allowShell: false`、`shellProxy.enabled: false`）。
- 在 `~/.local/state/gemini-devspace/shell-proxy.token` 生成 `0600` 随机令牌。
- 在 macOS 上安装并启动 LaunchAgent `io.gemini-devspace.shell-proxy`（监听 `127.0.0.1:18796`；如果只想用只读模式，可传 `--no-launchagent` 跳过）。
- 打印可直接粘贴到 Gemini 桌面版的 `bin/mcp-stdio` 绝对路径。

### 2. 接入 Gemini 桌面版

1. 打开 **Gemini 桌面版** → **连接器（Connectors）** → **自定义 MCP** → **自定义本地 MCP 服务器** → **添加自定义应用**。
2. 在「命令（Command）」栏粘贴 `install.sh` 输出的绝对路径：
   ```text
   /Users/<你的用户名>/Projects/gemini-devspace/bin/mcp-stdio
   ```
3. 在「说明（Description）」栏写清使用指引，例如：
   ```text
   本机 Mac MCP 服务（Gemini DevSpace）。查看允许目录内的文件时使用 list_dir、read_file、search_files；开启 run_shell 后可用于执行本机终端命令、git、测试与构建。
   ```
4. 在具体对话里输入 `@` 选中该连接器，才把工具授权给这个对话使用。

> **提示**：Gemini 桌面版会在添加连接器时缓存工具列表。后续开启或关闭 `run_shell` 后，请在 Gemini 桌面版里移除并重新添加该连接器，以刷新工具清单。

### 3. 一键开启 / 关闭本机命令执行（推荐）

无需手动编辑 JSON，直接用内置一键脚本安全切换（原子写入、保持 `0600` 权限、拒绝软链接、保留其余配置项）：

```bash
# 1. 阅读 SECURITY.md 后，一键开启沙盒外 run_shell（支持 -y / --yes 跳过确认）
./scripts/enable-shell.sh

# 2. 一键关闭 run_shell（下一次调用立即生效，无需重启代理）
./scripts/disable-shell.sh

# 或者在关闭的同时顺带停止后台代理
./scripts/disable-shell.sh --stop-proxy
```

运行 `./scripts/enable-shell.sh` 后：
- 确认脚本输出的代理状态正常（若未运行，按提示执行 `./scripts/proxy.sh start`）。
- 在 Gemini 桌面版中移除并重新添加连接器，即可刷新出 `run_shell`（与 3 个只读文件工具并存）。

> **从 `--no-launchagent` 后续切换到启用 `run_shell`：**
> 如果初次安装时使用了 `./scripts/install.sh --no-launchagent`，可按以下三步切换：
> 1. 重新运行 `./scripts/install.sh`（不带 `--no-launchagent`）安装并启动 LaunchAgent——已有的 `config.json` 和 `allowedDirs` 会原样保留。
> 2. 运行 `./scripts/enable-shell.sh` 开启 `allowShell: true` 与 `shellProxy.enabled: true`。
> 3. 在 Gemini 桌面版中移除并重新添加自定义 MCP 连接器，刷新缓存的工具列表。

> **环境变量与 `~/.zshenv` 提示**：`run_shell` 会继承父进程环境，且 `/bin/zsh -c` 会自动加载用户的 `~/.zshenv`。父进程环境或 `~/.zshenv` 中导出的 API Key、令牌等凭据可能被执行的命令读取，详见 [SECURITY.md](SECURITY.md)。

### 4. 自定义允许目录（可选）

如果希望只读文件工具（`list_dir`、`read_file`、`search_files`）能访问 `~/Documents` 以外的目录，再按需编辑 `~/.config/gemini-devspace/config.json` 中的 `allowedDirs`：

```json
{
  "allowedDirs": [
    "~/Documents",
    "~/Code"
  ],
  "excludePaths": [],
  "allowHiddenPaths": [],
  "allowShell": false,
  "shellProxy": {
    "enabled": false,
    "url": "http://127.0.0.1:18796",
    "tokenFile": "~/.local/state/gemini-devspace/shell-proxy.token",
    "fallbackLocal": false
  },
  "maxOutputChars": 40000,
  "auditLog": "~/.local/state/gemini-devspace/audit.log"
}
```

环境变量覆盖：
- `GEMINI_DEVSPACE_CONFIG`：覆盖 `config.json` 路径。
- `GEMINI_DEVSPACE_PORT`：覆盖辅助脚本使用的默认代理端口（`18796`）。

---

## 代理管理与卸载

```bash
./scripts/enable-shell.sh                # 一键开启本机命令执行（带安全提示）
./scripts/disable-shell.sh               # 一键关闭本机命令执行（即时生效）
./scripts/disable-shell.sh --stop-proxy  # 关闭命令执行并停止后台代理

./scripts/proxy.sh status                # 查看 LaunchAgent 与 /health 健康状态
./scripts/proxy.sh start                 # 启动沙盒外代理
./scripts/proxy.sh stop                  # 立即停止沙盒外代理
./scripts/proxy.sh restart               # 重启代理
./scripts/proxy.sh rotate-token          # 原子轮换 0600 令牌

./scripts/uninstall.sh                   # 停服务、删 plist 和令牌（保留 config.json）
./scripts/uninstall.sh --purge           # 彻底清理配置、令牌、状态和日志
```

---

## 审计日志与排查

工具调用与 stdio 生命周期事件（`start`、`initialize`、`tools_list`、`exit`、`crash`）会以 **尽力记录（best-effort）** 方式按 JSONL 格式追加到 `~/.local/state/gemini-devspace/audit.log`（权限 `0600`）。部分早期拒绝（例如配置加载前的非法请求头、无效令牌或损坏配置）以及审计文件写入失败不保证留痕，日志 I/O 异常也不会阻断工具调用。单条记录字段包括：
- 时间戳 `ts`、来源 `transport`、工具名 `tool`、状态 `status`
- `cwd`（执行目录或目标路径）、`exit_code`（命令退出码）
- `command_summary`（脱敏并压缩为单行的命令摘要，最多 200 字）
- 耗时 `duration_ms`、脱敏命中次数 `redacted_hits`、错误码 `error_code`

---

## 运行单元测试

全部测试使用隔离临时目录，不触碰真实 `~/Library/LaunchAgents` 与 `~/.config/gemini-devspace`：

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

---

## 作者与许可证

由 **moonbai-studio / Mio Moon** 创建维护。
采用 [Apache License 2.0](LICENSE) 开源 — `Copyright 2026 moonbai-studio`。
