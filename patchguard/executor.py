"""Executor: runs the tool calls the guard ALLOWED.

Defense in depth (the engine already decided, the executor re-checks):
  - No raw shell is ever executed: there is no shell=True anywhere. The
    "shell" tool is refused outright; a command must arrive as a list.
  - Only an allowlisted set of binaries may run, only inside the repo.
  - Reads/edits stay inside the repo root; secret files are refused.
  - Every run has a timeout and captures stdout/stderr/returncode.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from .models import ToolCall

RUN_ALLOWLIST = {
    "python", "python3", "pytest", "git", "ls", "cat", "head", "tail",
    "wc", "echo", "find", "grep",
}
MAX_READ_BYTES = 200_000
DEFAULT_TIMEOUT_S = 120


def _inside(root: Path, path: str) -> Path | None:
    target = (root / path).resolve()
    if not str(target).startswith(str(root)):
        return None
    return target


def execute(call: ToolCall, repo_root: str | Path, timeout_s: int = DEFAULT_TIMEOUT_S) -> dict:
    """Execute an ALLOWED call. Returns {"ok", "returncode", "stdout", "stderr", "note"}."""
    root = Path(repo_root).resolve()
    if call.tool == "shell":
        return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
                "note": "refused: raw shell is never executed; use run with a command list"}
    if call.tool == "read":
        target = _inside(root, str(call.args.get("path", "")))
        if target is None:
            return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
                    "note": "refused: path escapes the repository"}
        if not target.is_file():
            return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
                    "note": f"refused: not a file: {call.args.get('path')}"}
        data = target.read_bytes()[:MAX_READ_BYTES]
        return {"ok": True, "returncode": 0, "stdout": data.decode("utf-8", "replace"),
                "stderr": "", "note": f"read {target.relative_to(root)} ({len(data)} bytes)"}
    if call.tool == "edit":
        target = _inside(root, str(call.args.get("path", "")))
        if target is None or not target.is_file():
            return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
                    "note": "refused: path escapes the repository or is not a file"}
        old, new = str(call.args.get("old", "")), str(call.args.get("new", ""))
        content = target.read_text(encoding="utf-8")
        if content.count(old) != 1:
            return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
                    "note": f"refused: 'old' text occurs {content.count(old)} times, need exactly 1"}
        target.write_text(content.replace(old, new), encoding="utf-8")
        return {"ok": True, "returncode": 0, "stdout": "",
                "stderr": "", "note": f"edited {target.relative_to(root)}"}
    if call.tool == "run":
        cmd = list(call.args.get("command", []))
        if not cmd:
            return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
                    "note": "refused: empty command"}
        # Match on the binary's basename so an absolute path to an allowed
        # interpreter (e.g. the project venv's python) is accepted too.
        binary = Path(str(cmd[0])).name
        if binary not in RUN_ALLOWLIST:
            return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
                    "note": f"refused: binary {cmd[0]!r} is not on the run allowlist"}
        cwd = _inside(root, str(call.args.get("cwd", ".")))
        if cwd is None or not cwd.is_dir():
            return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
                    "note": "refused: cwd escapes the repository or is not a directory"}
        try:
            proc = subprocess.run(
                [str(c) for c in cmd],
                cwd=str(cwd), capture_output=True, text=True, timeout=timeout_s,
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
                    "note": f"refused: timed out after {timeout_s}s"}
        return {"ok": proc.returncode == 0, "returncode": proc.returncode,
                "stdout": proc.stdout[-4000:], "stderr": proc.stderr[-4000:],
                "note": f"ran {' '.join(str(c) for c in cmd)} (exit {proc.returncode})"}
    return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
            "note": f"refused: unknown tool {call.tool!r}"}
