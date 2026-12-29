# Gemini DevSpace

> **Disclaimer (Unofficial Third-Party Project)**
>
> **Gemini DevSpace** (`gemini-devspace`) is an independent, unofficial open-source project by **moonbai-studio / Mio Moon**. It is **not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC** or the Google Gemini team. "Gemini" is a trademark of Google LLC.

[中文文档](README.zh-CN.md) | [Security Model](SECURITY.md)

A zero-dependency Python 3 local [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server built for **Gemini Desktop on macOS** (and other stdio MCP clients). It starts **read-only by default** with strict `allowedDirs` boundaries, and optionally enables full host shell execution (`run_shell`) routed through an authenticated, loopback-only out-of-sandbox LaunchAgent proxy.

> **WARNING — READ BEFORE ENABLING `run_shell`**
>
> By default, `allowShell` and `shellProxy.enabled` are **both `false`**.
> Enabling `allowShell: true` with `shellProxy.enabled: true` grants the connected LLM client the ability to run arbitrary shell commands **outside Gemini Desktop's macOS App Sandbox**, with the same privileges as your local macOS user account.
>
> Read [SECURITY.md](SECURITY.md) thoroughly before turning on shell execution. Never connect untrusted prompts or untrusted web content to a session with `run_shell` enabled.

---

## Why This Exists

Desktop LLM apps on macOS (such as Gemini Desktop) run local stdio MCP child processes inside the macOS App Sandbox. While that protects the host by default, it also blocks common developer workflows (Homebrew CLIs, `git`, browsers, `pgrep`, Keychain-backed tools, or directories outside the sandbox container).

**Gemini DevSpace** (`gemini-devspace`) solves this cleanly with two explicit layers:

1. **Default Read-Only Layer (`list_dir`, `read_file`, `search_files`)**:
   - Strictly restricted to user-configured `allowedDirs`.
   - Rejects `..` traversal, symlinks, binary files, common secret filenames (`*.pem`, `id_rsa*`, `.env*`, etc.), and sensitive hidden directories (`.ssh`, `.aws`, `.git`, `.gnupg`, etc.).
   - Redacts common credential patterns before slicing lines or returning search matches.
2. **Opt-In Host Shell Layer (`run_shell` + Loopback Proxy)**:
   - Disabled by default (`allowShell: false`, `shellProxy.enabled: false`).
   - When enabled, all **4 tools** (`list_dir`, `read_file`, `search_files`, and `run_shell`) remain available side by side.
   - Runs an independent macOS GUI `LaunchAgent` (`io.gemini-devspace.shell-proxy`) strictly bound to `127.0.0.1:18796`.
   - Authenticated on every request with a `0600` local random Bearer token (symlinks and broad permissions rejected on both client and server).
   - Rejects browser `Origin` headers (CSRF defense), requires a single valid loopback `Host` header (`127.0.0.1` / `localhost[:port]`), and enforces socket read timeouts.
   - Re-reads `config.json` before **every single command** (including right before spawning the child process) — run `./scripts/disable-shell.sh` for an instant kill switch without restarting the daemon.
   - Includes process-group timeout termination (`SIGTERM` -> `SIGKILL`), redact-before-truncate output handling, and a best-effort `0600` local audit log.

Zero third-party `pip` dependencies — pure Python 3.9+ standard library.

---

## Quick Start

### 1. Clone and install

```bash
git clone https://github.com/moonbai-studio/gemini-devspace.git ~/Projects/gemini-devspace
cd ~/Projects/gemini-devspace
./scripts/install.sh
```

What `install.sh` does:
- Verifies Python 3.9+ and records that exact interpreter path in `~/.config/gemini-devspace/python-path` (`0600`) so `bin/mcp-stdio` uses the same verified Python even when Gemini Desktop launches it with a minimal `PATH`.
- Creates `~/.config/gemini-devspace/config.json` (`0600`) from `config.example.json` if it does not already exist (defaults to **read-only** `allowedDirs: ["~/Documents"]`, `allowShell: false`, `shellProxy.enabled: false`).
- Generates a `0600` random Bearer token at `~/.local/state/gemini-devspace/shell-proxy.token`.
- Installs and loads the macOS LaunchAgent `io.gemini-devspace.shell-proxy` on `127.0.0.1:18796` (pass `--no-launchagent` to skip this if you only want read-only mode).
- Prints the exact absolute path to `bin/mcp-stdio` to paste into Gemini Desktop.

### 2. Connect to Gemini Desktop

1. Open **Gemini Desktop** -> **Connectors** -> **Custom MCP** -> **Custom Local MCP Server** -> **Add Custom App**.
2. In **Command**, paste the absolute path printed by `install.sh`:
   ```text
   /Users/<your-username>/Projects/gemini-devspace/bin/mcp-stdio
   ```
3. In **Description / Instructions**, add a clear hint so Gemini knows when to invoke the connector (for example):
   ```text
   Local Mac MCP server (Gemini DevSpace). Use list_dir, read_file, and search_files to inspect files inside my configured allowedDirs. When run_shell is enabled, use it to run local shell commands, git, tests, and builds on my Mac.
   ```
4. Mention (`@`) the connector inside a conversation to grant that conversation access.

> **Note:** Gemini Desktop caches the tool list at registration time. Whenever you enable or disable `run_shell`, remove and re-add the custom MCP connector in Gemini Desktop so it refreshes the exposed tool list.

### 3. Enable or disable shell execution (one-command scripts)

You do **not** need to hand-edit JSON to toggle `run_shell`. Use the built-in helper scripts (atomic `0600` writes, symlink-safe, preserves all other settings):

```bash
# 1. Read SECURITY.md, then enable out-of-sandbox run_shell (pass -y / --yes to skip prompt)
./scripts/enable-shell.sh

# 2. Immediately disable run_shell (effective on the very next call, no restart required)
./scripts/disable-shell.sh

# Or disable run_shell AND stop the background LaunchAgent proxy at the same time
./scripts/disable-shell.sh --stop-proxy
```

After running `./scripts/enable-shell.sh`:
- Confirm the script reports the proxy is healthy (or start it with `./scripts/proxy.sh start`).
- Remove and re-add the connector in Gemini Desktop so `run_shell` appears alongside `list_dir`, `read_file`, and `search_files`.

> **Switching later from `--no-launchagent` to `run_shell`:**
> If you originally installed with `./scripts/install.sh --no-launchagent`, enable out-of-sandbox shell execution in three steps:
> 1. Run `./scripts/install.sh` (without `--no-launchagent`) to install and start the LaunchAgent — your existing `config.json` and `allowedDirs` are preserved.
> 2. Run `./scripts/enable-shell.sh` to set `allowShell: true` and `shellProxy.enabled: true`.
> 3. Remove and re-add the custom MCP connector in Gemini Desktop so it refreshes the cached tool list.

> **Environment & `~/.zshenv` note:** `run_shell` inherits the parent process environment and runs `/bin/zsh -c`, which loads `~/.zshenv`. Any API keys or credentials exported in the parent environment or `~/.zshenv` can be read by executed commands. See [SECURITY.md](SECURITY.md) for full details.

### 4. Customize allowed directories (optional)

If you want read-only file tools (`list_dir`, `read_file`, `search_files`) to access folders beyond `~/Documents`, edit `allowedDirs` in `~/.config/gemini-devspace/config.json`:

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

---

## Configuration Reference

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `allowedDirs` | `string[]` | `["~/Documents"]` | Directories accessible to `list_dir`, `read_file`, and `search_files`. Also sets the default `cwd` for `run_shell` (first existing entry, falling back to `~`). |
| `excludePaths` | `string[]` | `[]` | Subpaths excluded from read-only file tools even if inside `allowedDirs`. |
| `allowHiddenPaths` | `string[]` | `[]` | Specific hidden paths inside `allowedDirs` to permit (cannot override hard-blocked secrets like `.env`, `.ssh`, `.git`, `.aws`). |
| `allowShell` | `boolean` | `false` | Master switch for the `run_shell` tool. Re-read on every call. Prefer `./scripts/enable-shell.sh` and `./scripts/disable-shell.sh`. |
| `shellProxy.enabled` | `boolean` | `false` | Routes `run_shell` to the out-of-sandbox loopback proxy. Re-read on every call. |
| `shellProxy.url` | `string` | `http://127.0.0.1:18796` | Loopback-only HTTP endpoint for the proxy. |
| `shellProxy.tokenFile` | `string` | `~/.local/state/gemini-devspace/shell-proxy.token` | Path to the `0600` Bearer token file (symlinks rejected). |
| `shellProxy.fallbackLocal` | `boolean` | `false` | If `true`, falls back to direct local execution **only** when TCP connect to the proxy fails before dispatch. Never falls back after a request is sent. |
| `maxOutputChars` | `integer` | `40000` | Maximum characters returned per tool call (`2000`–`100000`). |
| `auditLog` | `string \| null` | `~/.local/state/gemini-devspace/audit.log` | Path to the `0600` JSONL audit log, or `null` to disable. |

Environment overrides:
- `GEMINI_DEVSPACE_CONFIG`: override path to `config.json`.
- `GEMINI_DEVSPACE_PORT`: override default proxy port (`18796`) used by helper scripts.

---

## Managing the Proxy & Uninstalling

```bash
./scripts/enable-shell.sh          # Enable allowShell + shellProxy.enabled (with safety prompt)
./scripts/disable-shell.sh         # Disable shell execution immediately
./scripts/disable-shell.sh --stop-proxy  # Disable shell execution and stop the proxy

./scripts/proxy.sh status          # Check LaunchAgent state and /health endpoint
./scripts/proxy.sh start           # Start the LaunchAgent proxy
./scripts/proxy.sh stop            # Stop the LaunchAgent proxy immediately
./scripts/proxy.sh restart         # Restart the LaunchAgent proxy
./scripts/proxy.sh rotate-token    # Atomically rotate the 0600 Bearer token

./scripts/uninstall.sh             # Stop service, remove plist and token (keeps config.json)
./scripts/uninstall.sh --purge     # Remove everything including config.json and audit logs
```

---

## Audit Log & Troubleshooting

Tool calls and stdio lifecycle events (`start`, `initialize`, `tools_list`, `exit`, `crash`) are appended on a **best-effort** basis as JSONL to `~/.local/state/gemini-devspace/audit.log` (`0600` permissions). Early rejections before configuration is loaded (such as malformed HTTP requests or invalid `Host`/`Origin`/token) and local audit I/O errors are not guaranteed to leave an entry, and log write failures never block tool calls. Each recorded call logs:
- `ts` (UTC timestamp), `transport` (`stdio` / `shell-proxy`), `tool`, `status`
- `cwd` (effective working directory or file path)
- `exit_code` (for `run_shell`)
- `command_summary` (single-line redacted summary capped at 200 chars, for `run_shell`)
- `duration_ms`, `redacted_hits`, `error_code`

If Gemini Desktop does not show your tools, inspect `audit.log`:
- No `start` event -> Gemini Desktop did not launch `bin/mcp-stdio` (check path or executable bit).
- `start` without `initialize` -> MCP handshake issue.
- `tools_list` succeeded -> make sure you `@`-mentioned the connector in the active chat, or remove and re-add it after running `./scripts/enable-shell.sh`.

---

## Running Tests

Tests run completely isolated in temporary directories and never touch your real `~/Library/LaunchAgents` or `~/.config/gemini-devspace`:

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

---

## Author & License

Created by **moonbai-studio / Mio Moon**.
Licensed under the [Apache License 2.0](LICENSE) — `Copyright 2026 moonbai-studio`.
