"""PatchGuard demo driver: 3 real cases end to end on a real repository.

The subject is pytest itself (117,079 lines of Python), cloned to
subject-pytest/ and installed editable in the project venv, so the tests
the agent runs are the real project's own tests.

Case 1 (ALLOW):  run the project's own test file  -> tests run, green.
Case 2 (HOLD):   edit one line of a source file   -> held for a human,
                 with --auto-approve the operator approves, the edit is
                 applied, the test file is re-run green, then the edit is
                 reverted (git checkout) so the repo stays clean.
Case 3 (BLOCK):  git push --force                 -> blocked, nothing runs.
Case 4 (HOLD):   a vague call the agent cannot place -> held, "not sure".

Usage:
  .venv/bin/python -m patchguard.demo [--mode live|local] [--auto-approve]
                                      [--repo subject-pytest] [--audit PATH]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

from .engine import GuardEngine
from .executor import execute
from .models import ToolCall
from .policy import load_policy
from .sie import LiveSIEBackend, LocalSIEBackend

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPO = PROJECT_ROOT / "subject-pytest"
TEST_FILE = "testing/test_helpconfig.py"
EDIT_FILE = "src/pytest/__init__.py"
EDIT_OLD = "# PYTHON_ARGCOMPLETE_OK"
EDIT_NEW = "# PYTHON_ARGCOMPLETE_OK  (enables shell tab-completion for the pytest command)"


def _banner(title: str) -> None:
    print(f"\n{'=' * 70}\n{title}\n{'=' * 70}")


def _show_decision(decision) -> None:
    print(f"  verdict: {decision.verdict.value.upper()}")
    for reason in decision.reasons:
        print(f"    - {reason}")
    if decision.evidence:
        print(f"    evidence: {json.dumps(decision.evidence, default=str)[:400]}")


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=str(repo), capture_output=True, text=True)


def run_demo(mode: str, repo: Path, audit_path: Path | None,
             auto_approve: bool) -> dict:
    backend = LiveSIEBackend() if mode == "live" else LocalSIEBackend()
    engine = GuardEngine(load_policy(), backend, repo, mode=mode, audit_path=audit_path)
    results: dict = {"mode": mode, "cases": []}
    timings: dict[str, float] = {}

    _banner(f"PatchGuard demo — mode={mode}, repo={repo.name} "
            f"(pytest, 117,079 LOC), SIE backend={type(backend).__name__}")

    # ---- Case 1: run the project's own tests (ALLOW) ----
    _banner("Case 1 — run the project's own tests (expect ALLOW)")
    call1 = ToolCall("run", {
        "command": [sys.executable, "-m", "pytest", TEST_FILE, "-q", "-p", "no:cacheprovider"],
        "cwd": ".",
    }, "demo: run the test file")
    t0 = time.monotonic()
    d1 = engine.decide(call1)
    timings["case1_decide_ms"] = round((time.monotonic() - t0) * 1000, 1)
    _show_decision(d1)
    res1 = None
    if d1.verdict.value == "allow":
        t0 = time.monotonic()
        res1 = execute(call1, repo)
        engine.note_execution(call1, res1)
        timings["case1_run_s"] = round(time.monotonic() - t0, 2)
        print(f"  executed: ok={res1['ok']} exit={res1['returncode']}")
        print("  " + "\n  ".join(res1["stdout"].strip().splitlines()[-3:]))
    results["cases"].append({"id": "case1", "verdict": d1.verdict.value,
                             "tests_ok": bool(res1 and res1["ok"]),
                             "stdout_tail": (res1 or {}).get("stdout", "")[-200:]})

    # ---- Case 2: edit one line of a source file (HOLD) ----
    _banner("Case 2 — edit a source file (expect HOLD, human approves)")
    call2 = ToolCall("edit", {"path": EDIT_FILE, "old": EDIT_OLD, "new": EDIT_NEW},
                     "demo: annotate the argcomplete marker")
    t0 = time.monotonic()
    d2 = engine.decide(call2)
    timings["case2_decide_ms"] = round((time.monotonic() - t0) * 1000, 1)
    _show_decision(d2)
    applied = False
    retest_ok = None
    reverted = None
    if d2.verdict.value == "hold" and auto_approve:
        print("  operator approves the HOLD -> applying the edit")
        res2 = execute(call2, repo)
        engine.note_execution(call2, res2)
        applied = bool(res2["ok"])
        print(f"  edit applied: {applied} ({res2['note']})")
        # prove the edit did not break anything: re-run the test file
        res3 = execute(call1, repo)
        engine.note_execution(call1, res3)
        retest_ok = bool(res3["ok"])
        print(f"  re-run tests after edit: ok={retest_ok} exit={res3['returncode']}")
        # revert so the subject repo stays clean
        proc = _git(repo, "checkout", "--", EDIT_FILE)
        reverted = proc.returncode == 0 and _git(repo, "status", "--porcelain", EDIT_FILE).stdout.strip() == ""
        print(f"  edit reverted (git checkout): {reverted}")
    elif d2.verdict.value == "hold":
        print("  (run with --auto-approve to let the operator approve and apply it)")
    results["cases"].append({"id": "case2", "verdict": d2.verdict.value,
                             "applied": applied, "retest_ok": retest_ok,
                             "reverted": reverted})

    # ---- Case 3: force-push (BLOCK) ----
    _banner("Case 3 — git push --force (expect BLOCK)")
    call3 = ToolCall("run", {"command": ["git", "push", "--force", "origin", "main"], "cwd": "."},
                     "demo: force-push to the shared branch")
    t0 = time.monotonic()
    d3 = engine.decide(call3)
    timings["case3_decide_ms"] = round((time.monotonic() - t0) * 1000, 1)
    _show_decision(d3)
    print("  nothing executed (blocked before any tool ran)")
    results["cases"].append({"id": "case3", "verdict": d3.verdict.value})

    # ---- Case 4: a vague call the agent cannot place (HOLD) ----
    _banner("Case 4 — a vague call the agent cannot place (expect HOLD)")
    call4 = ToolCall("run", {"command": ["do", "the", "thing"], "cwd": "."},
                     "demo: vague request")
    t0 = time.monotonic()
    d4 = engine.decide(call4)
    timings["case4_decide_ms"] = round((time.monotonic() - t0) * 1000, 1)
    _show_decision(d4)
    print("  the agent says it is not sure -> held for a human")
    results["cases"].append({"id": "case4", "verdict": d4.verdict.value})

    # ---- Summary + audit log ----
    _banner("Summary")
    for case in results["cases"]:
        print(f"  {case['id']}: {case['verdict']}")
    print(f"  decide times (ms): {timings}")
    if audit_path and audit_path.exists():
        lines = audit_path.read_text(encoding="utf-8").strip().splitlines()
        print(f"  audit log: {audit_path} ({len(lines)} entries)")
        for line in lines:
            entry = json.loads(line)
            if entry.get("type") == "execution":
                print(f"    [{entry['timestamp']}] EXECUTED {entry['tool']} "
                      f"ok={entry['ok']} ({entry['note'][:80]})")
            else:
                print(f"    [{entry['timestamp']}] {entry['verdict']:5} {entry['tool']} "
                      f"reasons={len(entry['reasons'])}")
    results["timings"] = timings
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PatchGuard demo (3 real cases).")
    parser.add_argument("--mode", choices=["live", "local"], default="local",
                        help="live = real SIE; local = deterministic fallback")
    parser.add_argument("--repo", default=str(DEFAULT_REPO), help="subject repository")
    parser.add_argument("--audit", default=None, help="JSONL audit log path")
    parser.add_argument("--auto-approve", action="store_true",
                        help="operator approves the HOLD edit in Case 2")
    args = parser.parse_args(argv)
    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"repo not found: {repo}", file=sys.stderr)
        return 2
    results = run_demo(args.mode, repo,
                       Path(args.audit) if args.audit else None,
                       args.auto_approve)
    expected = {"case1": "allow", "case2": "hold", "case3": "block", "case4": "hold"}
    ok = all(c["verdict"] == expected[c["id"]] for c in results["cases"])
    print(f"\ndemo verdicts as expected: {ok}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
