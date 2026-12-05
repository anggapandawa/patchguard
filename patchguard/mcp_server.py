"""PatchGuard as a minimal MCP server (JSON-RPC 2.0 over stdio).

A coding agent (or any MCP client) connects and calls tools. Every call
goes through the GuardEngine first; only ALLOW verdicts are executed.
HOLD/BLOCK verdicts are returned as the tool result (with the reasons) and
nothing runs.

Protocol (subset of MCP 2024-11-05, enough for real clients):
  initialize     -> server info + capabilities
  tools/list     -> the four guarded tools
  tools/call     -> {"name": ..., "arguments": {...}} -> guarded execution
  ping           -> {}

Tools:
  read_file  {"path": ...}                    -> read a file in the repo
  edit_file  {"path": ..., "old": ..., "new": ...}
  run_tests  {"args": [...]}                  -> run pytest in the repo
  run_shell  {"command": "..."}               -> always held/blocked; the
                                                executor never runs raw shell

Run:  python -m patchguard.mcp_server [--repo PATH] [--mode live|local]
      [--audit PATH] [--auto-approve]   (auto-approve only affects HOLD
      calls the operator explicitly approves; default is to return HOLD)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .engine import GuardEngine
from .executor import execute
from .models import ToolCall
from .policy import load_policy
from .sie import LiveSIEBackend, LocalSIEBackend

TOOLS = [
    {
        "name": "read_file",
        "description": "Read a file inside the repository (guarded).",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "edit_file",
        "description": "Replace one exact occurrence of text in a file (guarded; needs human approval).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "old": {"type": "string"},
                "new": {"type": "string"},
            },
            "required": ["path", "old", "new"],
        },
    },
    {
        "name": "run_tests",
        "description": "Run the repository's test suite subset with pytest (guarded).",
        "inputSchema": {
            "type": "object",
            "properties": {"args": {"type": "array", "items": {"type": "string"}}},
        },
    },
    {
        "name": "run_shell",
        "description": "Run a raw shell command. Guarded; destructive or unreviewed commands are blocked or held, and raw shell is never executed directly.",
        "inputSchema": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"],
        },
    },
]

_TOOL_TO_CALL = {
    "read_file": lambda a: ToolCall("read", {"path": a["path"]}, "mcp read_file"),
    "edit_file": lambda a: ToolCall(
        "edit", {"path": a["path"], "old": a["old"], "new": a["new"]}, "mcp edit_file"
    ),
    "run_tests": lambda a: ToolCall(
        "run",
        {"command": ["python", "-m", "pytest"] + list(a.get("args", [])), "cwd": "."},
        "mcp run_tests",
    ),
    "run_shell": lambda a: ToolCall("shell", {"command": a["command"]}, "mcp run_shell"),
}


class MCPServer:
    def __init__(self, engine: GuardEngine, repo_root: Path, auto_approve: bool = False) -> None:
        self.engine = engine
        self.repo_root = repo_root
        self.auto_approve = auto_approve

    # -- JSON-RPC plumbing --

    def handle(self, request: dict) -> dict | None:
        method = request.get("method", "")
        req_id = request.get("id")
        params = request.get("params", {}) or {}

        if method == "initialize":
            return self._result(req_id, {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "patchguard", "version": "0.1.0"},
            })
        if method == "notifications/initialized":
            return None
        if method == "ping":
            return self._result(req_id, {})
        if method == "tools/list":
            return self._result(req_id, {"tools": TOOLS})
        if method == "tools/call":
            return self._result(req_id, self._call_tool(params))
        return self._error(req_id, -32601, f"method not found: {method}")

    def _call_tool(self, params: dict) -> dict:
        name = params.get("name", "")
        args = params.get("arguments", {}) or {}
        if name not in _TOOL_TO_CALL:
            return self._content(f"unknown tool: {name}", is_error=True)
        try:
            call = _TOOL_TO_CALL[name](args)
        except (KeyError, TypeError) as exc:
            return self._content(f"bad arguments for {name}: {exc}", is_error=True)
        decision = self.engine.decide(call)
        if decision.verdict.value == "allow":
            result = execute(call, self.repo_root)
            self.engine.note_execution(call, result)
            return self._content(json.dumps({
                "verdict": "allow",
                "reasons": decision.reasons,
                "evidence": decision.evidence,
                "result": result,
            }, indent=2))
        if decision.verdict.value == "hold" and self.auto_approve:
            result = execute(call, self.repo_root)
            self.engine.note_execution(call, result)
            return self._content(json.dumps({
                "verdict": "hold+approved-by-operator",
                "reasons": decision.reasons,
                "evidence": decision.evidence,
                "result": result,
            }, indent=2))
        return self._content(json.dumps({
            "verdict": decision.verdict.value,
            "reasons": decision.reasons,
            "evidence": decision.evidence,
            "result": None,
            "note": "nothing was executed",
        }, indent=2))

    @staticmethod
    def _content(text: str, is_error: bool = False) -> dict:
        return {"content": [{"type": "text", "text": text}], "isError": is_error}

    @staticmethod
    def _result(req_id, result: dict) -> dict:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id, code: int, message: str) -> dict:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def serve(self) -> None:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError:
                sys.stdout.write(json.dumps(
                    {"jsonrpc": "2.0", "id": None,
                     "error": {"code": -32700, "message": "parse error"}}) + "\n")
                sys.stdout.flush()
                continue
            response = self.handle(request)
            if response is not None:
                sys.stdout.write(json.dumps(response) + "\n")
                sys.stdout.flush()


def build_engine(repo_root: Path, mode: str, audit_path: Path | None) -> GuardEngine:
    rules = load_policy()
    backend = LiveSIEBackend() if mode == "live" else LocalSIEBackend()
    return GuardEngine(rules, backend, repo_root, mode=mode, audit_path=audit_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PatchGuard MCP server (guarded tools).")
    parser.add_argument("--repo", default=".", help="repository the tools operate on")
    parser.add_argument("--mode", choices=["live", "local"], default="local",
                        help="live = real SIE (needs SIE_API_KEY or SIE_BASE_URL); local = deterministic fallback")
    parser.add_argument("--audit", default=None, help="JSONL audit log path")
    parser.add_argument("--auto-approve", action="store_true",
                        help="execute HOLD calls too (operator takes responsibility)")
    args = parser.parse_args(argv)
    repo_root = Path(args.repo).resolve()
    engine = build_engine(repo_root, args.mode, Path(args.audit) if args.audit else None)
    server = MCPServer(engine, repo_root, auto_approve=args.auto_approve)
    server.serve()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
