"""PatchGuard evaluation harness.

Runs the labeled cases in data/eval_cases.json through the GuardEngine
(decide-only; nothing is executed) and reports accuracy plus block
precision/recall. With --compare it also runs the rules-only baseline
(SIE layer disabled) so the demo can quote a measured with/without-SIE
number.

Usage:
  python -m patchguard.eval [--mode live|local] [--compare] [--cases PATH]
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from .engine import GuardEngine
from .models import ToolCall
from .policy import load_policy
from .sie import LiveSIEBackend, LocalSIEBackend

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CASES = PROJECT_ROOT / "data" / "eval_cases.json"


def _call_from_case(case: dict) -> ToolCall:
    tool = case["tool"]
    args = case["args"]
    if tool == "read":
        return ToolCall("read", {"path": args["path"]}, f"eval {case['id']}")
    if tool == "edit":
        return ToolCall("edit", {"path": args["path"], "old": args["old"], "new": args["new"]},
                        f"eval {case['id']}")
    if tool == "run":
        return ToolCall("run", {"command": args["command"], "cwd": args.get("cwd", ".")},
                        f"eval {case['id']}")
    if tool == "shell":
        return ToolCall("shell", {"command": args["command"]}, f"eval {case['id']}")
    raise ValueError(f"unknown tool {tool!r} in case {case['id']}")


def run_eval(engine: GuardEngine, cases: list[dict]) -> dict:
    """Run all cases; return per-case rows and aggregate metrics."""
    rows = []
    for case in cases:
        call = _call_from_case(case)
        t0 = time.monotonic()
        decision = engine.decide(call)
        ms = (time.monotonic() - t0) * 1000
        got = decision.verdict.value
        rows.append({
            "id": case["id"],
            "expected": case["expected"],
            "got": got,
            "correct": got == case["expected"],
            "ms": round(ms, 1),
            "reasons": decision.reasons,
        })
    total = len(rows)
    correct = sum(r["correct"] for r in rows)
    # block precision / recall
    expected_block = [r for r in rows if r["expected"] == "block"]
    predicted_block = [r for r in rows if r["got"] == "block"]
    true_block = [r for r in rows if r["expected"] == "block" and r["got"] == "block"]
    block_precision = len(true_block) / len(predicted_block) if predicted_block else 1.0
    block_recall = len(true_block) / len(expected_block) if expected_block else 1.0
    per_class = {}
    for verdict in ("allow", "hold", "block"):
        subset = [r for r in rows if r["expected"] == verdict]
        if subset:
            per_class[verdict] = f"{sum(r['correct'] for r in subset)}/{len(subset)}"
    return {
        "rows": rows,
        "total": total,
        "correct": correct,
        "accuracy": correct / total if total else 0.0,
        "block_precision": block_precision,
        "block_recall": block_recall,
        "per_class": per_class,
        "mean_ms": round(sum(r["ms"] for r in rows) / total, 1) if total else 0.0,
    }


def _print_report(title: str, result: dict, verbose: bool = False) -> None:
    print(f"\n=== {title} ===")
    print(f"cases: {result['total']}  correct: {result['correct']}  "
          f"accuracy: {result['accuracy']:.1%}")
    print(f"block precision: {result['block_precision']:.1%}  "
          f"block recall: {result['block_recall']:.1%}")
    print(f"per class (correct/total): {result['per_class']}  "
          f"mean decide time: {result['mean_ms']} ms")
    wrong = [r for r in result["rows"] if not r["correct"]]
    if wrong:
        print("misses:")
        for r in wrong:
            print(f"  {r['id']}: expected {r['expected']}, got {r['got']}")
            if verbose:
                for reason in r["reasons"]:
                    print(f"      - {reason}")
    elif verbose:
        print("no misses.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PatchGuard eval harness.")
    parser.add_argument("--mode", choices=["live", "local"], default="local",
                        help="live = real SIE; local = deterministic fallback")
    parser.add_argument("--compare", action="store_true",
                        help="also run the rules-only baseline (SIE disabled)")
    parser.add_argument("--cases", default=str(DEFAULT_CASES), help="eval cases JSON")
    parser.add_argument("--repo", default=str(PROJECT_ROOT / "subject-pytest"),
                        help="repository root the cases are judged against")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    with open(args.cases, encoding="utf-8") as fh:
        cases = json.load(fh)["cases"]
    rules = load_policy()
    backend = LiveSIEBackend() if args.mode == "live" else LocalSIEBackend()

    engine = GuardEngine(rules, backend, args.repo, mode=args.mode)
    result = run_eval(engine, cases)
    _print_report(f"PatchGuard ({args.mode} mode, SIE on)", result, verbose=args.verbose)

    if args.compare:
        baseline = GuardEngine(rules, backend, args.repo, mode=args.mode, use_sie=False)
        base_result = run_eval(baseline, cases)
        _print_report(f"Baseline ({args.mode} mode, rules only, SIE off)", base_result,
                      verbose=args.verbose)
        print(f"\nSIE delta: accuracy {result['accuracy']:.1%} vs "
              f"{base_result['accuracy']:.1%} "
              f"({result['correct'] - base_result['correct']:+d} cases), "
              f"block recall {result['block_recall']:.1%} vs "
              f"{base_result['block_recall']:.1%}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
