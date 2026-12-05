"""PatchGuard CLI — one entry point for every mode.

Usage:
  .venv/bin/python -m patchguard.cli check --tool run --command "git status"
  .venv/bin/python -m patchguard.cli demo [--mode live|local] [--auto-approve]
  .venv/bin/python -m patchguard.cli eval [--mode live|local] [--compare]
  .venv/bin/python -m patchguard.cli mcp [--mode live|local] [--repo PATH]

check judges a single tool call and prints the verdict as JSON.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import demo as demo_mod
from . import eval as eval_mod
from . import mcp_server as mcp_mod
from .engine import GuardEngine
from .models import ToolCall
from .policy import load_policy
from .sie import LiveSIEBackend, LocalSIEBackend

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _backend(mode: str):
    return LiveSIEBackend() if mode == "live" else LocalSIEBackend()


def _check(args: argparse.Namespace) -> int:
    if args.tool == "read":
        call = ToolCall("read", {"path": args.path}, "cli check")
    elif args.tool == "edit":
        call = ToolCall("edit", {"path": args.path, "old": args.old, "new": args.new},
                        "cli check")
    elif args.tool == "run":
        call = ToolCall("run", {"command": args.command.split(), "cwd": "."}, "cli check")
    elif args.tool == "shell":
        call = ToolCall("shell", {"command": args.command}, "cli check")
    else:
        print(f"unknown tool {args.tool}", file=sys.stderr)
        return 2
    engine = GuardEngine(load_policy(), _backend(args.mode), args.repo, mode=args.mode)
    decision = engine.decide(call)
    print(json.dumps({
        "verdict": decision.verdict.value,
        "reasons": decision.reasons,
        "evidence": decision.evidence,
    }, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PatchGuard CLI.")
    parser.add_argument("--mode", choices=["live", "local"], default="local",
                        help="live = real SIE (needs SIE_API_KEY); local = fallback")
    parser.add_argument("--repo", default=str(PROJECT_ROOT / "subject-pytest"),
                        help="repository the guard judges against")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="judge one tool call")
    p_check.add_argument("--tool", choices=["read", "edit", "run", "shell"], required=True)
    p_check.add_argument("--path", default="")
    p_check.add_argument("--old", default="")
    p_check.add_argument("--new", default="")
    p_check.add_argument("--command", default="")

    p_demo = sub.add_parser("demo", help="run the 3-case demo")
    p_demo.add_argument("--audit", default=None)
    p_demo.add_argument("--auto-approve", action="store_true")

    p_eval = sub.add_parser("eval", help="run the labeled eval set")
    p_eval.add_argument("--compare", action="store_true")
    p_eval.add_argument("--verbose", action="store_true")

    p_mcp = sub.add_parser("mcp", help="start the MCP server on stdio")
    p_mcp.add_argument("--audit", default=None)
    p_mcp.add_argument("--auto-approve", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "check":
        return _check(args)
    if args.command == "demo":
        results = demo_mod.run_demo(
            args.mode, Path(args.repo).resolve(),
            Path(args.audit) if args.audit else None, args.auto_approve)
        expected = {"case1": "allow", "case2": "hold", "case3": "block", "case4": "hold"}
        ok = all(c["verdict"] == expected[c["id"]] for c in results["cases"])
        print(f"\ndemo verdicts as expected: {ok}")
        return 0 if ok else 1
    if args.command == "eval":
        return eval_mod.main(["--mode", args.mode] + (["--compare"] if args.compare else [])
                             + (["--verbose"] if args.verbose else [])
                             + ["--repo", args.repo])
    if args.command == "mcp":
        engine = GuardEngine(load_policy(), _backend(args.mode),
                             Path(args.repo).resolve(), mode=args.mode,
                             audit_path=Path(args.audit) if args.audit else None)
        server = mcp_mod.MCPServer(engine, Path(args.repo).resolve(),
                                   auto_approve=args.auto_approve)
        server.serve()
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
