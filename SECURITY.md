# Security Model & Threat Analysis

> **Disclaimer (Unofficial Third-Party Project)**
>
> **Gemini DevSpace** (`gemini-devspace`) is an independent, unofficial open-source project by **moonbai-studio / Mio Moon**. It is **not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC** or the Google Gemini team. "Gemini" is a trademark of Google LLC.

This document explains honestly how `gemini-devspace` works, what risks it introduces, what each configuration switch actually protects (and does **not** protect), and what data is sent back to Gemini.

---

## 1. How Out-of-Sandbox Execution Works

When Gemini Desktop (or another sandboxed macOS app) launches a local stdio MCP server (`bin/mcp-stdio`), macOS applies the parent app's **App Sandbox** to that child process. Inside the sandbox, many host operations fail (accessing paths outside the container, invoking certain system tools or browsers, reading Keychain credentials, running `pgrep`, etc.).

`gemini-devspace` breaks out of that sandbox **only if you explicitly opt in**:

```
Gemini Desktop (macOS App Sandbox)
  └── bin/mcp-stdio (stdio JSON-RPC 2.0, still inside App Sandbox)
        ├── list_dir / read_file / search_files   [runs locally, strictly scoped to allowedDirs]
        └── run_shell (only when allowShell=true)
              ├── shellProxy.enabled=false  ──> runs /bin/zsh inside Gemini's sandbox
              └── shellProxy.enabled=true   ──> HTTP POST 127.0.0.1:18796 + 0600 Bearer token
                                                  └── bin/shell-proxy (macOS Aqua LaunchAgent,
                                                      outside App Sandbox, normal user privileges)
```

Because macOS App Sandbox typically permits loopback TCP connections to `127.0.0.1` and reading the local token file you granted access to, `bin/mcp-stdio` can forward `run_shell` requests to the separate `LaunchAgent` running in your regular desktop session.

---

## 2. Real Boundaries of Each Switch

Do not confuse the read-only file sandbox with shell permissions:

| Setting | Real Security Boundary |
| --- | --- |
| `allowedDirs`, `excludePaths`, `allowHiddenPaths` | **Applies ONLY to `list_dir`, `read_file`, and `search_files`.** It does **NOT** restrict `run_shell`. |
| `allowShell: false` (default) | Completely disables `run_shell` in both `bin/mcp-stdio` and `bin/shell-proxy`. Even if `bin/shell-proxy` is running, it rejects every `POST /v1/run_shell` with HTTP 403. |
| `allowShell: true` + `shellProxy.enabled: false` | Allows `run_shell` directly inside Gemini Desktop's macOS App Sandbox. Still powerful within whatever Gemini's sandbox permits, but constrained by macOS sandbox rules. |
| `allowShell: true` + `shellProxy.enabled: true` | **Full local user shell access.** Any command your macOS user account can execute in Terminal can be executed by `run_shell` (reading/modifying/deleting files anywhere your user can reach, accessing git/SSH/Keychain tools, making outbound network requests, etc.). |
| `shellProxy.fallbackLocal: false` (default) | If the proxy is stopped or unreachable, `run_shell` fails with an error instead of silently falling back. If set to `true`, fallback happens **only** when TCP connect fails before the request is sent; if a connection drops after dispatch, it never retries or falls back. |

---

## 3. Prompt Injection Risk

**Prompt injection is the #1 threat when `run_shell` is enabled.**

If you ask Gemini to read an untrusted webpage, third-party README, issue comment, email, or cloned repository while `gemini-devspace` (with `run_shell` enabled) is attached to that conversation:
- Malicious instructions embedded in that untrusted text can attempt to trick the model into running arbitrary commands (for example, exfiltrating files via `curl`, modifying dotfiles, or deleting local work).
- Even in read-only mode (`allowShell: false`), prompt injection can try to read non-secret files inside `allowedDirs` and echo them into the chat.

**Mitigations you should practice:**
- Keep `allowShell: false` unless you actively need local command execution (use `./scripts/disable-shell.sh` as soon as you finish a shell task).
- Keep `allowedDirs` minimal (only the folders you actually want exposed in read-only mode).
- Only `@`-mention the connector in conversations where you actually need it.
- Do not mix untrusted web research or untrusted third-party inputs with an active `run_shell` session.
- Inspect `~/.local/state/gemini-devspace/audit.log` regularly.

---

## 4. Built-In Defenses & Their Honest Limits

### What IS enforced
- **Loopback-only binding & URL checks**: `bin/shell-proxy` refuses to start if `--bind` is anything other than `127.0.0.1`. Both Python and shell scripts validate `shellProxy.url` with the same IPv4 loopback-only rule (`http://` on `127.0.0.1` or `localhost`, rejecting IPv6 literals such as `[::1]`, userinfo, query strings, fragments, and invalid ports).
- **Local `0600` Bearer token**: Generated with `secrets.token_hex(32)` via atomic `O_EXCL` temp file + `os.replace`. Both server (`bin/shell-proxy`) and client (`src/shell_cmd.py` and health-check scripts) reject symlinks and fail closed if permissions are wider than `0600`. On startup, `bin/shell-proxy` refuses to reuse an existing token file with overly broad permissions instead of silently `chmod`-ing it.
- **Browser CSRF, Host validation & socket timeouts**: Any request carrying an `Origin` header is rejected (`403 origin_forbidden`). Requests must carry exactly one valid loopback `Host` header (`127.0.0.1` or `localhost[:port]`); missing, duplicate, or malformed `Host` headers are rejected (`403 host_forbidden`). Connection reads enforce an explicit socket timeout to prevent slow connections from stalling worker threads.
- **Live config reload (instant kill switch)**: Both `bin/mcp-stdio` and `bin/shell-proxy` re-read `config.json` before every execution — and `bin/shell-proxy` re-verifies `allowShell` and `shellProxy.enabled` again after reading the request body and right before spawning the child process. Running `./scripts/disable-shell.sh` blocks new commands immediately without restarting the daemon.
- **Strict no-symlink, root-policy & fd-pinned checks in file tools**: `list_dir`, `read_file`, and `search_files` reject `..`, refuse symlinks in `allowedDirs` roots and every segment of requested paths before resolution, apply the same sensitive/hidden directory policy to `allowedDirs` roots as to subpaths, and pin directory/file traversal via `O_NOFOLLOW` + `dir_fd` to reduce TOCTOU swaps.
- **Process-group timeout cleanup & redact-before-truncate bounds**: Commands run in a dedicated process group (`start_new_session=True`), terminated via `SIGTERM` then `SIGKILL` across the entire process group on timeout (even if the main shell process exits before background children), with honest reclamation reporting, capped pipe draining, and credential redaction applied **before** middle truncation.
- **Best-effort `0600` operation summary audit log**: Records timestamp, tool, `cwd`, `exit_code`, and a single-line redacted command summary (up to 200 chars), rejecting symlinks via `O_NOFOLLOW`.

### What is NOT guaranteed (honest limits)
- **Not a multi-user or hostile-local-process boundary**: Any process running as your same macOS user that can read `~/.local/state/gemini-devspace/shell-proxy.token` already has your user privileges anyway. The token blocks unauthenticated local web pages, other OS users, and accidental requests.
- **Inherited parent environment & `~/.zshenv` exposure**: `run_shell` inherits the parent process environment (Gemini Desktop's or the LaunchAgent's) and invokes `/bin/zsh -c`, which automatically sources `~/.zshenv`. Any API keys, tokens, or secrets exported in the parent environment or `~/.zshenv` can be read by commands executed via `run_shell` — blocking `.env` files in read-only file tools does not prevent `run_shell` from accessing environment variables.
- **Redaction (`src/redact.py`) is best-effort, NOT foolproof DLP**: Regex patterns catch common private key blocks, API keys (`sk-*`, `ghp_*`, `AKIA*`, `AIza*`), `Bearer`/`Basic` headers, common `KEY=value` / JSON secret fields, cookies, and 48+ char hex tokens. Custom secret formats, base64-encoded secrets, or split/obfuscated strings will bypass regex redaction.
- **Audit logging is best-effort, NOT a guaranteed audit trail**: Early rejections before `config.json` is loaded (such as malformed HTTP requests, missing/bad `Host`, `Origin` blocks, invalid Bearer tokens, or unparseable config in the proxy) and local audit I/O failures (disk full, permission errors, symlink refusal) are not guaranteed to be recorded; audit log write failures never block or fail a tool call.
- **Best-effort bounds on 256 KiB output capture & same-account local microsecond races**: Per-stream shell output capture is capped at 256 KiB (excess bytes are drained rather than buffered in memory, so secrets spanning or appearing beyond the 256 KiB capture boundary cannot be inspected or redacted), and against concurrent same-account local processes, microsecond-level TOCTOU windows remain a best-effort defense boundary rather than kernel-enforced isolation.
- **Shell commands are NOT sandboxed against `allowedDirs`**: Once `allowShell: true`, do not assume `allowedDirs` or `excludePaths` restricts `run_shell`.

---

## 5. Data Sent Back to Gemini

Any MCP tool response returned by `gemini-devspace` is handed to Gemini Desktop and transmitted to Google's cloud model context as part of your conversation:
- `list_dir`: directory and file paths inside `allowedDirs`.
- `read_file`: redacted UTF-8 text slices from the requested file.
- `search_files`: matching file paths, line numbers, and redacted matching lines (up to 300 chars per line).
- `run_shell`: `cwd`, `exit_code`, `timed_out`, `duration_ms`, and redacted/truncated `stdout` and `stderr`.

The local `audit.log` and `shell-proxy.token` are **never** sent by `gemini-devspace` itself (unless you explicitly ask `run_shell` to print them, though long hex tokens are redacted on output).

---

## 6. Emergency Kill Switch & Token Rotation

If you suspect unwanted behavior:
1. **Disable shell execution AND stop the proxy immediately**:
   ```bash
   ./scripts/disable-shell.sh --stop-proxy
   ```
   (Setting `"allowShell": false` and `"shellProxy": { "enabled": false, ... }` takes effect immediately even if the proxy restarts.)
2. **Rotate the Bearer token**:
   ```bash
   ./scripts/proxy.sh rotate-token
   ```
3. **Review what ran**:
   ```bash
   tail -n 50 ~/.local/state/gemini-devspace/audit.log
   ```
