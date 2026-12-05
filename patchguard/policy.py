"""Policy pack loading (TOML, stdlib tomllib — no extra dependency).

The policy pack is the human-written allow/deny/hold list. The engine
matches rules two ways: exact pattern matches (deterministic, always apply)
and retrieval (SIE embeddings + rerank) for the rules that have no pattern.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

from .models import PolicyRule, Verdict

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "data" / "policy.toml"


def load_policy(path: str | Path = DEFAULT_POLICY_PATH) -> list[PolicyRule]:
    path = Path(path)
    with open(path, "rb") as fh:
        data = tomllib.load(fh)
    rules: list[PolicyRule] = []
    for raw in data.get("rule", []):
        rules.append(
            PolicyRule(
                id=str(raw["id"]),
                title=str(raw.get("title", raw["id"])),
                text=str(raw.get("text", "")),
                action=Verdict(str(raw["action"])),
                pattern=str(raw.get("pattern", "")),
                reason=str(raw.get("reason", "")),
            )
        )
    return rules
