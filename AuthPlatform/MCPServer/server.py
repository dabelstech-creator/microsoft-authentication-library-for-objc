#!/usr/bin/env python3
"""Minimal authenticated MCP Streamable HTTP server for AuthPlatform development."""
from __future__ import annotations

import json
import os
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(os.environ.get("AUTOMATION_REPO_ROOT", "/workspace/authplatform")).resolve()
TOKEN = os.environ.get("AUTHPLATFORM_MCP_TOKEN", "")
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8765"))
MAX_BODY = 1_000_000

TOOLS = [
    {"name": "repo_status", "description": "Read the current branch, commit, and worktree status for the configured AuthPlatform repository.", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "list_files", "description": "List tracked or untracked repository files under a relative directory (default repository root).", "inputSchema": {"type": "object", "properties": {"path": {"type": "string", "default": "."}}, "additionalProperties": False}},
    {"name": "read_file", "description": "Read a UTF-8 text file inside the repository. Secrets and environment files are blocked.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"], "additionalProperties": False}},
    {"name": "git_diff", "description": "Read the current unstaged and staged diff. No changes are made.", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "validate_config", "description": "Validate presence of required environment variable names without revealing values.", "inputSchema": {"type": "object", "properties": {"required": {"type": "array", "items": {"type": "string"}}}, "required": ["required"], "additionalProperties": False}},
    {"name": "run_checks", "description": "Run the fixed, non-production Python backup-runner syntax and unit-test checks. No arbitrary shell commands are accepted.", "inputSchema": {"type": "object", "properties": {"suite": {"type": "string", "enum": ["backup-runner"]}}, "required": ["suite"], "additionalProperties": False}},
]


def _repo() -> Path:
    # Production images contain a read-only source snapshot, not Git metadata.
    if not ROOT.is_dir() or not (ROOT / "AuthPlatform").is_dir():
        raise RuntimeError("Configured repository source snapshot is unavailable")
    return ROOT


def _has_git() -> bool:
    return (ROOT / ".git").exists()


def _safe_path(raw: str) -> Path:
    root = _repo()
    candidate = (root / raw).resolve()
    if candidate != root and root not in candidate.parents:
        raise ValueError("Path must remain inside the configured repository")
    if any(part in {".git", ".env", ".venv", "node_modules"} for part in candidate.relative_to(root).parts):
        raise ValueError("Access to this path is blocked")
    if candidate.name.startswith((".env", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")) or candidate.name.endswith((".pem", ".key", ".p12", ".pfx", ".kdbx")) or ".ssh" in candidate.parts:
        raise ValueError("Sensitive files are blocked")
    return candidate


def _run(args: list[str], timeout: int = 90) -> str:
    result = subprocess.run(args, cwd=_repo(), text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=timeout, check=False)
    output = result.stdout[-30000:]
    if result.returncode:
        raise RuntimeError(f"Command exited {result.returncode}:\n{output}")
    return output


def call_tool(name: str, args: dict[str, Any]) -> str:
    if name == "repo_status":
        if _has_git():
            return _run(["git", "status", "--short", "--branch"]) + _run(["git", "log", "-1", "--oneline"])
        branch = os.environ.get("RAILWAY_GIT_BRANCH", "unknown")
        commit = os.environ.get("RAILWAY_GIT_COMMIT_SHA", "unknown")
        return f"Read-only deployment snapshot\nbranch: {branch}\ncommit: {commit}\nworktree: not mounted"
    if name == "list_files":
        directory = _safe_path(str(args.get("path", ".")))
        if not directory.is_dir():
            raise ValueError("Requested path is not a directory")
        entries = sorted(p.relative_to(ROOT).as_posix() for p in directory.rglob("*") if p.is_file() and ".git" not in p.parts and not p.name.startswith(".env"))
        return "\n".join(entries[:500]) or "No files found"
    if name == "read_file":
        path = _safe_path(str(args["path"]))
        if not path.is_file():
            raise ValueError("File not found")
        if path.stat().st_size > 200_000:
            raise ValueError("File exceeds 200 KB read limit")
        return path.read_text(encoding="utf-8")
    if name == "git_diff":
        if not _has_git():
            return "No writable Git worktree is mounted in this deployment. Use the connected GitHub integration for branch diffs and code changes."
        return _run(["git", "diff", "--no-ext-diff", "--", "."]) + _run(["git", "diff", "--cached", "--no-ext-diff", "--", "."])
    if name == "validate_config":
        required = args["required"]
        if not isinstance(required, list) or len(required) > 100 or not all(isinstance(x, str) and x.isidentifier() for x in required):
            raise ValueError("required must be an array of at most 100 environment variable names")
        missing = [key for key in required if not os.environ.get(key)]
        return json.dumps({"valid": not missing, "present": len(required) - len(missing), "required": len(required), "missing_names": missing})
    if name == "run_checks":
        if args["suite"] != "backup-runner":
            raise ValueError("Unsupported test suite")
        compile_out = _run(["python3", "-m", "py_compile", "AuthPlatform/BackupRunner/backup_once.py", "AuthPlatform/BackupRunner/server.py", "AuthPlatform/BackupRunner/authplatform_backup_cli.py", "AuthPlatform/BackupRunner/test_totp.py", "AuthPlatform/BackupRunner/test_backup_cli.py"])
        tests_out = _run(["python3", "-m", "unittest", "discover", "-s", "AuthPlatform/BackupRunner", "-p", "test_*.py", "-v"], timeout=180)
        return compile_out + tests_out
    raise ValueError("Unknown tool")


class Handler(BaseHTTPRequestHandler):
    server_version = "AuthPlatformMCP/0.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        # Avoid logging headers, request bodies, or credential material.
        print("AuthPlatformMCP", self.command, self.path, fmt % args)

    def _send(self, status: int, payload: dict[str, Any] | None = None) -> None:
        body = b"" if payload is None else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send(200, {"status": "ok", "service": "authplatform-mcp", "auth_configured": bool(TOKEN and len(TOKEN) >= 32)})
        elif self.path == "/ready":
            ready = bool(TOKEN and len(TOKEN) >= 32)
            self._send(200 if ready else 503, {"ready": ready, "reason": None if ready else "AUTHPLATFORM_MCP_TOKEN is not configured"})
        else:
            self._send(405, {"error": "POST /mcp or GET /health"})

    def do_POST(self) -> None:
        if self.path != "/mcp":
            self._send(404, {"error": "not found"})
            return
        if not TOKEN or len(TOKEN) < 32:
            self._send(503, {"error": "service authentication is not configured"})
            return
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            self._send(401, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 1 or length > MAX_BODY:
                self._send(413, {"error": "invalid request size"})
                return
            request = json.loads(self.rfile.read(length))
            method, params, request_id = request.get("method"), request.get("params", {}), request.get("id")
            if method == "notifications/initialized":
                self._send(202)
                return
            if method == "initialize":
                result = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {"listChanged": False}}, "serverInfo": {"name": "authplatform-mcp", "version": "0.1.0"}}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                content = call_tool(str(params.get("name", "")), params.get("arguments", {}))
                result = {"content": [{"type": "text", "text": content}], "isError": False}
            else:
                self._send(200, {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "Method not found"}})
                return
            self._send(200, {"jsonrpc": "2.0", "id": request_id, "result": result})
        except Exception as exc:
            self._send(200, {"jsonrpc": "2.0", "id": locals().get("request_id"), "error": {"code": -32000, "message": str(exc)[:1000]}})


def main() -> None:
    _repo()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"AuthPlatform MCP listening on {HOST}:{PORT}; repository={ROOT}; authentication_configured={bool(TOKEN and len(TOKEN) >= 32)}")
    server.serve_forever()


if __name__ == "__main__":
    main()
