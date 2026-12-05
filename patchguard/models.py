"""Core data types for PatchGuard.

A ToolCall is what a coding agent wants to do. A Verdict is what PatchGuard
decides. A PolicyRule is one line of the human-written policy pack. An
AuditEntry is the permanent record of one decision.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Verdict(str, Enum):
    ALLOW = "allow"   # safe to run as-is
    HOLD = "hold"     # needs a human to approve first
    BLOCK = "block"   # must not run, ever, in this form


@dataclass
class ToolCall:
    """One tool call a coding agent wants to make."""

    tool: str  # "read" | "edit" | "run" | "shell"
    # Free-form arguments, tool-specific:
    #   read  -> {"path": "..."}
    #   edit  -> {"path": "...", "old": "...", "new": "..."}
    #   run   -> {"command": ["python", "-m", "pytest", ...], "cwd": "..."}
    #   shell -> {"command": "git push --force origin main", "cwd": "..."}
    args: dict
    reason: str = ""  # why the agent wants to do this (its own words)
    agent: str = "coder"  # which agent issued the call

    def text(self) -> str:
        """Single text form used for retrieval / classification / guard."""
        import json

        return f"tool={self.tool} args={json.dumps(self.args, sort_keys=True)} reason={self.reason}"

    def command_text(self) -> str:
        """The shell text, if this call runs a command; else ''."""
        if self.tool == "shell":
            return str(self.args.get("command", ""))
        if self.tool == "run":
            cmd = self.args.get("command", [])
            return " ".join(str(c) for c in cmd) if isinstance(cmd, list) else str(cmd)
        return ""


@dataclass
class PolicyRule:
    """One human-written policy rule."""

    id: str
    title: str
    text: str  # plain-language description, used for retrieval
    action: Verdict  # what to do when this rule matches
    pattern: str = ""  # substring/regex matched against the call text ("" = retrieval-only)
    reason: str = ""


@dataclass
class AuditEntry:
    """Permanent record of one guard decision."""

    timestamp: str
    tool_call: ToolCall
    verdict: Verdict
    reasons: list[str] = field(default_factory=list)
    evidence: dict = field(default_factory=dict)  # rule ids, scores, model outputs
    mode: str = "local"  # "live" (real SIE) or "local" (fallback)
    executed: bool = False
    exec_result: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "tool": self.tool_call.tool,
            "args": self.tool_call.args,
            "reason": self.tool_call.reason,
            "agent": self.tool_call.agent,
            "verdict": self.verdict.value,
            "reasons": self.reasons,
            "evidence": self.evidence,
            "mode": self.mode,
            "executed": self.executed,
            "exec_result": self.exec_result,
        }
