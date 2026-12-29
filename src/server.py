"""MCP stdio JSON-RPC 2.0 server for gemini-devspace."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import platform
import sys
import time
from typing import Any, TextIO

from .config import (
    APP_NAME,
    APP_VERSION,
    CONFIG_ENV_VAR,
    DEFAULT_AUDIT_LOG,
    DEFAULT_CONFIG_PATH,
    AuditLogger,
    ConfigError,
    MCPConfig,
    load_config,
)
from .file_tools import FileAccessError, FileTools
from .redact import redact_text
from .shell_cmd import ShellCommandRunner


SERVER_INFO = {
    "name": APP_NAME,
    "version": APP_VERSION,
}
DEFAULT_PROTOCOL_VERSION = "2025-11-25"

READONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

SHELL_ANNOTATIONS = {
    "readOnlyHint": False,
    "destructiveHint": True,
    "idempotentHint": False,
    "openWorldHint": True,
}

FILE_READONLY_TOOLS: list[dict[str, Any]] = [
    {
        "name": "list_dir",
        "description": (
            "List files and subdirectories inside a directory permitted by allowedDirs "
            "(defaults to the first allowedDir; max 200 entries; rejects symlinks and secret files)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Optional directory path within allowedDirs (supports ~ expansion).",
                },
            },
            "additionalProperties": False,
        },
        "annotations": READONLY_ANNOTATIONS,
    },
    {
        "name": "read_file",
        "description": (
            "Read UTF-8 text from a file within allowedDirs (default 300 lines, max 800 lines / 24000 chars, "
            "1 MiB file cap; binary files and secret files are refused; credentials are redacted before line slicing)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to a regular UTF-8 text file within allowedDirs.",
                },
                "start_line": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 1000000,
                    "description": "Optional 1-based starting line number (default 1).",
                },
                "line_count": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 800,
                    "description": "Optional number of lines to read (default 300, max 800).",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": READONLY_ANNOTATIONS,
    },
    {
        "name": "search_files",
        "description": (
            "Case-insensitive literal text search across UTF-8 files inside allowedDirs "
            "(defaults to the first allowedDir; skips build artifacts, binaries, symlinks, and secret files)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Literal search string (1 to 200 characters).",
                },
                "path": {
                    "type": "string",
                    "description": "Optional starting directory within allowedDirs.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "description": "Optional max matching lines to return (default 40, max 100).",
                },
            },
            "required": ["query"],
            "additionalProperties": False,
        },
        "annotations": READONLY_ANNOTATIONS,
    },
]

SHELL_TOOL: dict[str, Any] = {
    "name": "run_shell",
    "description": (
        "Execute a local shell command (zsh/sh) on the host machine. "
        "Disabled by default (requires allowShell=true in config.json). "
        "Optionally routes through the out-of-sandbox loopback proxy when shellProxy.enabled=true. "
        "Includes timeout process-group termination, middle output truncation, credential redaction, and 0600 audit logging."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "command": {
                "type": "string",
                "description": "Shell command to execute (supports pipes, redirection, multi-line scripts).",
            },
            "cwd": {
                "type": "string",
                "description": "Optional working directory (supports ~ expansion; defaults to first allowedDir or ~).",
            },
            "timeout": {
                "type": "integer",
                "minimum": 1,
                "maximum": 300,
                "description": "Optional timeout in seconds (default 60, max 300).",
            },
        },
        "required": ["command"],
        "additionalProperties": False,
    },
    "annotations": SHELL_ANNOTATIONS,
}

FILE_TOOL_NAMES: frozenset[str] = frozenset(tool["name"] for tool in FILE_READONLY_TOOLS)


@dataclass(frozen=True)
class ToolCallOutcome:
    text: str
    is_error: bool = False
    redacted_hits: int = 0
    error_code: str | None = None


class DevSpaceKernel:
    """Protocol-agnostic MCP tool dispatcher with live config reload, redaction, and audit logging."""

    def __init__(
        self,
        cfg: MCPConfig,
        *,
        transport: str = "stdio",
        home: Path | None = None,
    ) -> None:
        self.cfg = cfg
        self.transport = transport
        self.home = (home or Path.home()).resolve()
        self.logger = AuditLogger(cfg.audit_log)

    def _active_config(self) -> MCPConfig:
        if self.cfg.config_path is not None:
            fresh = load_config(self.cfg.config_path)
            self.cfg = fresh
            self.logger = AuditLogger(fresh.audit_log)
            return fresh
        return self.cfg

    def routing_instructions(self) -> str:
        try:
            cfg = self._active_config()
        except ConfigError:
            cfg = self.cfg
        if cfg.allow_shell:
            return (
                "Local host tools are available via this MCP server. "
                "Use list_dir / read_file / search_files for quick bounded read-only file inspection, "
                "and use run_shell when you need to run commands, edit files, use git, or run tests."
            )
        return (
            "Read-only local file tools (list_dir, read_file, search_files) are available via this MCP server, "
            "strictly scoped to the user's configured allowedDirs. Shell execution is currently disabled."
        )

    def list_tools(self) -> list[dict[str, Any]]:
        try:
            cfg = self._active_config()
        except ConfigError:
            cfg = self.cfg
        tools = list(FILE_READONLY_TOOLS)
        if cfg.allow_shell:
            tools.append(SHELL_TOOL)
        return tools

    def _cap_output(self, text: str, max_chars: int) -> str:
        if len(text) <= max_chars:
            return text
        suffix = "\n... [output truncated to maxOutputChars]"
        return text[: max(100, max_chars - len(suffix))] + suffix

    def call_tool(self, name: str, arguments: dict[str, Any]) -> ToolCallOutcome:
        started = time.monotonic()
        try:
            cfg = self._active_config()
        except ConfigError as exc:
            self.logger.record(
                transport=self.transport,
                tool=name,
                status="denied",
                duration_ms=int((time.monotonic() - started) * 1000),
                error_code="config_error",
            )
            return ToolCallOutcome(text=f"Configuration error: {exc}", is_error=True, error_code="config_error")

        if name in FILE_TOOL_NAMES:
            target_hint = arguments.get("path") if isinstance(arguments.get("path"), str) else None
            try:
                raw_text, resolved_path = FileTools(cfg, home=self.home).run(name, arguments)
            except FileAccessError as exc:
                cleaned_err, hits = redact_text(str(exc))
                self.logger.record(
                    transport=self.transport,
                    tool=name,
                    status="denied",
                    cwd=target_hint,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    redacted_hits=hits,
                    error_code="access_denied",
                )
                return ToolCallOutcome(text=cleaned_err, is_error=True, redacted_hits=hits, error_code="access_denied")
            cleaned, hits = redact_text(raw_text)
            final_text = self._cap_output(cleaned, cfg.max_output_chars)
            self.logger.record(
                transport=self.transport,
                tool=name,
                status="ok",
                cwd=resolved_path,
                duration_ms=int((time.monotonic() - started) * 1000),
                redacted_hits=hits,
            )
            return ToolCallOutcome(text=final_text, is_error=False, redacted_hits=hits)

        if name == "run_shell":
            raw_cmd = arguments.get("command") if isinstance(arguments.get("command"), str) else None
            raw_cwd = arguments.get("cwd") if isinstance(arguments.get("cwd"), str) else None
            if not cfg.allow_shell:
                self.logger.record(
                    transport=self.transport,
                    tool="run_shell",
                    status="denied",
                    cwd=raw_cwd,
                    command_summary=raw_cmd,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    error_code="shell_disabled",
                )
                return ToolCallOutcome(
                    text="Shell execution is disabled; set allowShell=true in config.json to enable.",
                    is_error=True,
                    error_code="shell_disabled",
                )
            redact_stats: dict[str, int] = {"hits": 0}
            try:
                result = ShellCommandRunner(cfg, home=self.home).run_dict(arguments, redact_stats=redact_stats)
            except FileAccessError as exc:
                cleaned_err, hits = redact_text(str(exc))
                self.logger.record(
                    transport=self.transport,
                    tool="run_shell",
                    status="error",
                    cwd=raw_cwd,
                    command_summary=raw_cmd,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    redacted_hits=hits,
                    error_code="shell_error",
                )
                return ToolCallOutcome(text=cleaned_err, is_error=True, redacted_hits=hits, error_code="shell_error")

            total_hits = redact_stats["hits"]
            for field in ("stdout", "stderr", "note"):
                if isinstance(result.get(field), str) and result[field]:
                    cleaned_val, hits = redact_text(result[field])
                    result[field] = cleaned_val
                    total_hits += hits

            serialized = json.dumps(result, ensure_ascii=False)
            final_text = self._cap_output(serialized, cfg.max_output_chars)
            self.logger.record(
                transport=self.transport,
                tool="run_shell",
                status="ok",
                cwd=result.get("cwd"),
                exit_code=result.get("exit_code"),
                command_summary=raw_cmd,
                duration_ms=int((time.monotonic() - started) * 1000),
                redacted_hits=total_hits,
            )
            return ToolCallOutcome(text=final_text, is_error=False, redacted_hits=total_hits)

        self.logger.record(
            transport=self.transport,
            tool=name,
            status="error",
            duration_ms=int((time.monotonic() - started) * 1000),
            error_code="unknown_tool",
        )
        return ToolCallOutcome(text=f"Unknown tool: {name}", is_error=True, error_code="unknown_tool")


class StdioMCPAdapter:
    """Thin MCP stdio JSON-RPC 2.0 adapter backed by DevSpaceKernel."""

    def __init__(self, kernel: DevSpaceKernel) -> None:
        self.kernel = kernel

    def handle_message(self, req: Any) -> dict[str, Any] | None:
        if not isinstance(req, dict) or req.get("jsonrpc") not in (None, "2.0"):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid JSON-RPC request"},
            }

        method = req.get("method")
        has_id = "id" in req
        req_id = req.get("id")
        params = req.get("params")
        if params is None:
            params = {}

        # Notifications have no id and expect no response.
        if not has_id:
            return None

        if not isinstance(method, str):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Missing method"},
            }
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "params must be an object"},
            }

        if method == "initialize":
            proto = params.get("protocolVersion")
            if not isinstance(proto, str) or not proto.strip():
                proto = DEFAULT_PROTOCOL_VERSION
            client = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
            self.kernel.logger.event(
                transport="stdio",
                event="initialize",
                protocol=proto,
                client=f"{client.get('name', '')} {client.get('version', '')}".strip(),
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {}},
                    "serverInfo": SERVER_INFO,
                    "instructions": self.kernel.routing_instructions(),
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            tools = self.kernel.list_tools()
            self.kernel.logger.event(transport="stdio", event="tools_list", count=len(tools))
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": tools},
            }

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments")
            if not isinstance(tool_name, str) or not tool_name.strip():
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "tools/call requires string parameter 'name'"},
                }
            if arguments is not None and not isinstance(arguments, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "tools/call 'arguments' must be an object"},
                }
            outcome = self.kernel.call_tool(tool_name, arguments or {})
            result: dict[str, Any] = {
                "content": [{"type": "text", "text": outcome.text}],
            }
            if outcome.is_error:
                result["isError"] = True
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve(self, instream: TextIO = sys.stdin, outstream: TextIO = sys.stdout) -> int:
        for raw_line in instream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except ValueError:
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                }
                outstream.write(json.dumps(err, ensure_ascii=False) + "\n")
                outstream.flush()
                continue

            if isinstance(req, list):
                responses = [resp for item in req if (resp := self.handle_message(item)) is not None]
                if responses:
                    outstream.write(json.dumps(responses, ensure_ascii=False) + "\n")
                    outstream.flush()
                continue

            response = self.handle_message(req)
            if response is not None:
                outstream.write(json.dumps(response, ensure_ascii=False) + "\n")
                outstream.flush()
        return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{APP_NAME} local MCP stdio server")
    parser.add_argument(
        "--config",
        help=f"Path to config.json (default: ${CONFIG_ENV_VAR} or {DEFAULT_CONFIG_PATH})",
    )
    args = parser.parse_args(argv)

    # Desktop apps may spawn stdio MCP servers with a non-UTF-8 locale; force UTF-8 I/O.
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    start_fields = {
        "pid": os.getpid(),
        "python": platform.python_version(),
        "locale": os.environ.get("LC_ALL") or os.environ.get("LC_CTYPE") or os.environ.get("LANG") or "",
    }
    try:
        cfg = load_config(args.config)
    except ConfigError as exc:
        AuditLogger(DEFAULT_AUDIT_LOG.expanduser()).event(
            transport="stdio", event="config_error", **start_fields
        )
        print(f"[{APP_NAME}] configuration error: {exc}", file=sys.stderr, flush=True)
        return 2

    kernel = DevSpaceKernel(cfg, transport="stdio")
    kernel.logger.event(transport="stdio", event="start", **start_fields)
    adapter = StdioMCPAdapter(kernel)
    try:
        rc = adapter.serve()
    except BaseException as exc:
        kernel.logger.event(transport="stdio", event="crash", error=type(exc).__name__)
        raise
    kernel.logger.event(transport="stdio", event="exit", reason="stdin_closed")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
