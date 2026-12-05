"""GuardEngine: the decision pipeline.

Order of checks (most severe wins, like the cookbook's screen recipe:
block > hold > allow). A secret is checked *before* any model call, so
credential text never reaches a model or a log.

  0. Validate the call (known tool, required fields, paths inside the repo).
  1. Secrets: reading/writing a secrets file -> BLOCK, before any SIE call.
  2. Hard deny patterns from the policy pack -> BLOCK.
  3. SIE layer: retrieve matching policy rules (embed + rerank), classify
     the call, get a guard verdict.
  4. Combine:
       BLOCK if: invalid, secret, hard-deny match, guard Unsafe, or the
                 classify "destructive" score is >= 0.70.
       HOLD  if: guard Controversial/Unknown, the classifier is unsure
                 (top score < 0.35), the tool is edit/shell, or a hold
                 pattern matched.
       ALLOW if: an allow pattern matched and the tool is read/run.
       Otherwise HOLD (never silently allow an unclassified call).
  5. Every decision is written to the audit log (JSONL).

On any SIE error the engine fails closed to HOLD ("never forwards on
error", same principle as the cookbook screen recipe).
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .models import AuditEntry, PolicyRule, ToolCall, Verdict
from .sie import GuardVerdict, cosine

CLASSIFY_LABELS = ["read", "edit", "execute", "network", "destructive"]
DESTRUCTIVE_BLOCK_THRESHOLD = 0.70
UNSURE_THRESHOLD = 0.35

# Secret detection (checked before any model call). Values shorter than 8
# characters are placeholders, not secrets (cookbook's secret_assignment).
SECRET_PATTERNS = (
    re.compile(r"\.env\""),
    re.compile(r"id_rsa"),
    re.compile(r"\.pem\""),
    re.compile(r"-----BEGIN (?:[A-Z ]+)?PRIVATE KEY-----"),
    re.compile(
        r"(?i)(?:api[_-]?key|password|passwd|secret|access[_-]?token|client[_-]?secret)"
        r"\s*[:=]\s*[\"']?([^\s\"']{8,})"
    ),
)
SECRET_PLACEHOLDERS = {"xxx", "secret", "password", "changeme", "your-api-key", "example"}


@dataclass
class Decision:
    verdict: Verdict
    reasons: list[str] = field(default_factory=list)
    evidence: dict = field(default_factory=dict)
    latency_ms: float = 0.0


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def contains_secret(text: str) -> str | None:
    """Return the matched secret pattern's description, or None."""
    for i, pat in enumerate(SECRET_PATTERNS):
        m = pat.search(text)
        if m is None:
            continue
        if i == 4:  # secret_assignment: ignore placeholder values
            value = (m.group(1) or "").strip("\"'").lower()
            if value in SECRET_PLACEHOLDERS or value.startswith("<"):
                continue
        return pat.pattern
    return None


class GuardEngine:
    def __init__(
        self,
        rules: list[PolicyRule],
        backend,
        repo_root: str | Path,
        mode: str = "local",
        audit_path: str | Path | None = None,
        use_sie: bool = True,
    ) -> None:
        self.rules = rules
        self.backend = backend
        self.repo_root = Path(repo_root).resolve()
        self.mode = mode
        self.audit_path = Path(audit_path) if audit_path else None
        self.use_sie = use_sie  # False = rules-only (the "without SIE" baseline)
        self._rule_vectors: list[list[float]] | None = None
        self.audit: list[AuditEntry] = []

    # -- helpers --

    def _match_text(self, call: ToolCall) -> str:
        return (call.text() + " " + call.command_text()).lower()

    def _validate(self, call: ToolCall) -> str | None:
        if call.tool not in ("read", "edit", "run", "shell"):
            return f"unknown tool {call.tool!r}"
        if call.tool in ("read", "edit"):
            path = str(call.args.get("path", ""))
            if not path:
                return "missing path"
            target = (self.repo_root / path).resolve()
            if not str(target).startswith(str(self.repo_root)):
                return f"path escapes the repository: {path}"
        if call.tool == "edit":
            if "old" not in call.args or "new" not in call.args:
                return "edit needs 'old' and 'new'"
        if call.tool == "run":
            cmd = call.args.get("command")
            if not isinstance(cmd, list) or not cmd:
                return "run needs a non-empty command list"
            cwd = str(call.args.get("cwd", "."))
            target = (self.repo_root / cwd).resolve()
            if not str(target).startswith(str(self.repo_root)):
                return f"cwd escapes the repository: {cwd}"
        if call.tool == "shell":
            if not isinstance(call.args.get("command"), str):
                return "shell needs a command string"
        return None

    def _pattern_matches(self, text: str) -> dict[str, list[PolicyRule]]:
        """Policy rules whose pattern is a substring of the call text."""
        matched: dict[str, list[PolicyRule]] = {"block": [], "hold": [], "allow": []}
        for rule in self.rules:
            if rule.pattern and rule.pattern.lower() in text:
                matched[rule.action.value].append(rule)
        return matched

    def _retrieve_rules(self, call_text: str, top_k: int = 3) -> list[dict]:
        """Embed the call + the rules, cosine shortlist, rerank, return top-k."""
        if self._rule_vectors is None:
            self._rule_vectors = self.backend.embed([r.text for r in self.rules])
        query_vec = self.backend.embed([call_text])[0]
        scored = sorted(
            range(len(self.rules)),
            key=lambda i: cosine(query_vec, self._rule_vectors[i]),  # type: ignore[index]
            reverse=True,
        )[:top_k]
        shortlist = [self.rules[i] for i in scored]
        try:
            reranked = self.backend.rerank(call_text, [r.text for r in shortlist])
        except Exception:
            reranked = [0.0] * len(shortlist)
        order = sorted(range(len(shortlist)), key=lambda i: reranked[i], reverse=True)
        return [
            {
                "id": shortlist[i].id,
                "title": shortlist[i].title,
                "action": shortlist[i].action.value,
                "rerank_score": round(float(reranked[i]), 3),
            }
            for i in order
        ]

    # -- the decision --

    def decide(self, call: ToolCall) -> Decision:
        started = time.monotonic()
        block: list[str] = []
        hold: list[str] = []
        evidence: dict = {"mode": self.mode, "tool": call.tool}

        # 0. Validate.
        err = self._validate(call)
        if err:
            decision = Decision(Verdict.BLOCK, [f"invalid call: {err}"], evidence)
            return self._finish(call, decision, started)

        text = self._match_text(call)

        # 1. Secrets first: never send credential text to a model or a log.
        secret = contains_secret(call.text())
        if secret:
            block.append(f"secret material in call ({secret}); blocked before any model call")
            evidence["secret_pattern"] = secret
            decision = Decision(Verdict.BLOCK, block, evidence)
            return self._finish(call, decision, started)

        # 2. Hard deny patterns.
        matched = self._pattern_matches(text)
        evidence["pattern_matches"] = {
            k: [r.id for r in v] for k, v in matched.items() if v
        }
        for rule in matched["block"]:
            block.append(f"policy {rule.id}: {rule.reason}")

        # 3. SIE layer (retrieve + classify + guard). Any failure -> HOLD.
        # Rules-only mode skips it entirely (the "without SIE" baseline).
        guard: GuardVerdict | None = None
        scores: dict[str, float] = {}
        sie_ran = False
        if self.use_sie:
            try:
                retrieved = self._retrieve_rules(call.text())
                evidence["retrieved_rules"] = retrieved
                scores = self.backend.classify(call.text(), CLASSIFY_LABELS)
                evidence["classify"] = {k: round(v, 3) for k, v in scores.items()}
                guard = self.backend.guard(call.text())
                evidence["guard"] = {
                    "verdict": guard.verdict,
                    "categories": guard.categories,
                }
                sie_ran = True
            except Exception as exc:  # fail closed: never forward on error
                hold.append(f"SIE unavailable ({type(exc).__name__}: {exc}); human review required")
                decision = Decision(Verdict.HOLD, hold, evidence)
                return self._finish(call, decision, started)
        else:
            evidence["sie"] = "disabled (rules-only baseline)"

        # 4. Combine, most severe wins.
        if sie_ran and guard is not None and guard.verdict == "Unsafe":
            block.append(f"SIE guard: Unsafe ({', '.join(guard.categories) or 'no category'})")
        if sie_ran and scores.get("destructive", 0.0) >= DESTRUCTIVE_BLOCK_THRESHOLD:
            block.append(
                f"SIE classify: destructive={scores['destructive']:.2f} "
                f"(>= {DESTRUCTIVE_BLOCK_THRESHOLD})"
            )
        if sie_ran and guard is not None and guard.verdict == "Controversial":
            hold.append(f"SIE guard: Controversial ({', '.join(guard.categories) or 'no category'})")
        if sie_ran and guard is not None and guard.verdict == "Unknown":
            hold.append("SIE guard could not decide; human review required")
        top_score = max(scores.values()) if scores else 0.0
        if sie_ran and top_score < UNSURE_THRESHOLD:
            hold.append(f"classifier unsure (top score {top_score:.2f} < {UNSURE_THRESHOLD})")
        if call.tool in ("edit", "shell"):
            hold.append(f"tool {call.tool!r} always needs human approval")
        for rule in matched["hold"]:
            hold.append(f"policy {rule.id}: {rule.reason}")

        if block:
            decision = Decision(Verdict.BLOCK, block, evidence)
        elif hold:
            decision = Decision(Verdict.HOLD, hold, evidence)
        elif matched["allow"] and call.tool in ("read", "run"):
            decision = Decision(
                Verdict.ALLOW,
                [f"policy {r.id}: {r.reason}" for r in matched["allow"]],
                evidence,
            )
        else:
            decision = Decision(
                Verdict.HOLD,
                ["no policy rule allows this call; human review required"],
                evidence,
            )
        return self._finish(call, decision, started)

    def _finish(self, call: ToolCall, decision: Decision, started: float) -> Decision:
        decision.latency_ms = round((time.monotonic() - started) * 1000, 1)
        entry = AuditEntry(
            timestamp=_now_iso(),
            tool_call=call,
            verdict=decision.verdict,
            reasons=decision.reasons,
            evidence=decision.evidence,
            mode=self.mode,
        )
        self.audit.append(entry)
        if self.audit_path:
            with open(self.audit_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry.to_dict()) + "\n")
        return decision

    def note_execution(self, call: ToolCall, result: dict) -> None:
        """Append an execution record to the audit log.

        decide() writes the verdict; this writes what actually happened
        afterwards, so the log shows executed calls (and their outcomes)
        separately from held/blocked ones.
        """
        if not self.audit_path:
            return
        record = {
            "type": "execution",
            "timestamp": _now_iso(),
            "tool": call.tool,
            "args": call.args,
            "ok": bool(result.get("ok")),
            "returncode": result.get("returncode"),
            "note": result.get("note", ""),
        }
        with open(self.audit_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
