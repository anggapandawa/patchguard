"""PatchGuard — SIE-powered guardrails for coding agents.

Design notes (see README.md for the full story):
- A coding agent does its job by issuing *tool calls* (read / edit / run /
  shell). Every call passes through PatchGuard first.
- PatchGuard retrieves the matching policy rules (SIE embeddings + rerank),
  classifies the call (SIE Decide), gets a safety verdict (SIE Guard), then
  returns ALLOW, HOLD (needs a human) or BLOCK — and logs everything.
- The SIE layer is pluggable: a live backend (SIE Serverless, needs
  SIE_API_KEY) and a deterministic local backend (stdlib only) that
  implements the same interface for development, tests and demo.
"""

from .models import AuditEntry, PolicyRule, ToolCall, Verdict
from .engine import GuardEngine
from .policy import load_policy, DEFAULT_POLICY_PATH

__all__ = [
    "AuditEntry",
    "GuardEngine",
    "PolicyRule",
    "ToolCall",
    "Verdict",
    "load_policy",
    "DEFAULT_POLICY_PATH",
]

__version__ = "0.1.0"
