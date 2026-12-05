"""SIE backends: the live one (SIE Serverless / SIE Local) and a deterministic
local one (stdlib only) that implements the same interface.

Both backends answer the same four questions about a tool call:
  guard(text)    -> safety verdict: Safe | Unsafe | Controversial (+ categories)
  classify(text, labels) -> one score per label, 0..1
  embed(texts)   -> one dense vector per text
  rerank(query, items)   -> one relevance score per item, 0..1

The live backend calls real SIE models through ``sie_sdk``. The call shapes
follow the Superlinked cookbook exactly:
  - guard:  chat_completions(Qwen/Qwen3Guard-Gen-4B, [{"role": "user",
    "content": text}], max_completion_tokens=64, temperature=0.0); the model
    answers "Safety: Safe|Unsafe|Controversial" + "Categories: ...".
  - decide: extract(fastino/GLiNER2.5-Decide, items, labels=[...]).
  - embed:  encode(Qwen/Qwen3-Embedding-4B, items) -> results with "dense".
  - rerank: score(Qwen/Qwen3-Reranker-4B, query_item, item_list).

The local backend is a clearly-labelled stand-in for development, tests and
demo when no SIE server is reachable. It is deterministic (same input ->
same output) and never pretends to be a model: every result it produces is
marked mode="local" by the engine, and the README says so.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
import ssl
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_MODELS_PATH = Path(__file__).resolve().parent.parent / "data" / "models.toml"

# --- shared shapes ---------------------------------------------------------------------------

GUARD_SAFE = "Safe"
GUARD_UNSAFE = "Unsafe"
GUARD_CONTROVERSIAL = "Controversial"

VERDICT_LINE = re.compile(r"Safety:\s*(Safe|Unsafe|Controversial)\b", re.IGNORECASE)
CATEGORIES_LINE = re.compile(r"Categories:\s*(.+)", re.IGNORECASE)


@dataclass
class GuardVerdict:
    verdict: str  # Safe | Unsafe | Controversial | Unknown
    categories: list[str] = field(default_factory=list)
    raw: str = ""


def load_model_ids(path: str | Path = DEFAULT_MODELS_PATH) -> dict[str, str]:
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
        return dict(data.get("models", {}))
    except FileNotFoundError:
        return {}


def load_timeouts(path: str | Path = DEFAULT_MODELS_PATH) -> dict[str, int]:
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
        return {str(k): int(v) for k, v in data.get("timeouts", {}).items()}
    except FileNotFoundError:
        return {}


def parse_guard_answer(answer: str) -> GuardVerdict:
    """Read (verdict, categories) from a guard model's answer.

    Verdict is "Unknown" with no Safety line; the engine treats Unknown as
    "not sure" (HOLD), never as Safe.
    """
    m = VERDICT_LINE.search(answer or "")
    if m is None:
        return GuardVerdict(verdict="Unknown", raw=answer or "")
    verdict = m.group(1).capitalize()
    categories: list[str] = []
    cm = CATEGORIES_LINE.search(answer or "")
    if cm:
        categories = [c.strip() for c in cm.group(1).split(",") if c.strip()]
    return GuardVerdict(verdict=verdict, categories=categories, raw=answer or "")


def cosine(a: list[float], b: list[float]) -> float:
    """Cosine similarity; 0.0 when either vector is empty or zero."""
    if len(a) != len(b) or not a or not b:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


# --- live backend -----------------------------------------------------------------------------

class LiveSIEBackend:
    """Real SIE calls through ``sie_sdk`` (Serverless or Local).

    Auth: ``SIE_API_KEY`` for Serverless, or ``SIE_BASE_URL`` for a local /
    cluster server (the key is then optional). Mirrors the cookbook's
    ``make_client()``.

    The HTTP client is built explicitly instead of letting the SDK read the
    process environment: some sandboxes export a proxy setup whose NO_PROXY
    list breaks httpx's URL parsing, and the egress proxy needs the system CA
    bundle. The explicit client uses the proxy from the environment when one
    is set, the system CA bundle when it exists, and never logs credentials.
    """

    name = "live"

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        models: dict[str, str] | None = None,
        timeouts: dict[str, int] | None = None,
    ) -> None:
        from sie_sdk import SIEClient  # imported here: sie_sdk is optional at import time

        self.models = {**load_model_ids(), **(models or {})}
        self.timeouts = {**load_timeouts(), **(timeouts or {})}
        self.api_key = (api_key or os.environ.get("SIE_API_KEY", "")).strip() or None
        self.base_url = (base_url or os.environ.get("SIE_BASE_URL", "")).strip() or "https://api.superlinked.com"
        self._client = SIEClient(
            api_key=self.api_key,
            base_url=self.base_url,
            http_client=self._build_http_client(self.base_url),
        )

    @staticmethod
    def _build_http_client(base_url: str):
        import httpx

        proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or None
        try:
            cafile = ssl.get_default_verify_paths().openssl_cafile
            verify = cafile if cafile and Path(cafile).is_file() else True
        except Exception:
            verify = True
        return httpx.Client(
            base_url=base_url,
            proxy=proxy,
            verify=verify,
            trust_env=False,
            timeout=900,
        )

    def _provision(self) -> int:
        return int(self.timeouts.get("provision_timeout_s", 900))

    # -- the four questions --

    def guard(self, text: str) -> GuardVerdict:
        response = self._client.chat_completions(
            self.models["guard"],
            [{"role": "user", "content": text}],
            max_completion_tokens=64,
            temperature=0.0,
            provision_timeout_s=self._provision(),
        )
        try:
            answer = str(response["choices"][0]["message"]["content"] or "")
        except (KeyError, IndexError, TypeError) as error:
            raise RuntimeError(f"guard model returned no chat message: {response!r}") from error
        return parse_guard_answer(answer)

    def classify(self, text: str, labels: list[str]) -> dict[str, float]:
        results = self._client.extract(
            self.models["decide"],
            [{"text": text}],
            labels=labels,
            provision_timeout_s=self._provision(),
        )
        return _parse_decide_results(results, labels)

    def embed(self, texts: list[str]) -> list[list[float]]:
        items = [{"id": f"item-{i}", "text": t} for i, t in enumerate(texts)]
        results = self._client.encode(
            self.models["embed"], items, provision_timeout_s=self._provision()
        )
        vectors: list[list[float]] = []
        for result in results if isinstance(results, list) else [results]:
            dense = result.get("dense") if isinstance(result, dict) else None
            if not dense:
                raise RuntimeError(f"embed model replied without a 'dense' vector: {result!r}")
            vectors.append([float(x) for x in dense])
        return vectors

    def rerank(self, query: str, items: list[str]) -> list[float]:
        reply = self._client.score(
            self.models["rerank"],
            {"id": "query", "text": query},
            [{"id": f"item-{i}", "text": t} for i, t in enumerate(items)],
            provision_timeout_s=self._provision(),
        )
        return _parse_score_reply(reply, len(items))

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:
            pass


def _parse_decide_results(results, labels: list[str]) -> dict[str, float]:
    """Tolerant parser for a Decide/extract reply.

    Accepts: a dict {"labels": [...], "scores": [...]}, a list of
    {"label": ..., "score": ...} dicts, a dict {label: score}, or a list of
    scores aligned with ``labels``. Anything else -> all zeros (uncertain).
    """
    scores: dict[str, float] = {label: 0.0 for label in labels}
    try:
        if isinstance(results, dict):
            if isinstance(results.get("labels"), list) and isinstance(results.get("scores"), list):
                for label, score in zip(results["labels"], results["scores"]):
                    if label in scores:
                        scores[str(label)] = float(score)
                return scores
            for key, value in results.items():
                if key in scores:
                    scores[key] = float(value)  # type: ignore[arg-type]
            return scores
        if isinstance(results, list):
            if results and all(isinstance(r, dict) for r in results):
                for r in results:
                    label = r.get("label") or r.get("name")
                    score = r.get("score", r.get("probability", 0.0))
                    if label in scores:
                        scores[str(label)] = float(score)
                return scores
            if results and all(isinstance(r, (int, float)) for r in results):
                for label, score in zip(labels, results):
                    scores[label] = float(score)
                return scores
    except (TypeError, ValueError):
        pass
    return scores


def _parse_score_reply(reply, n: int) -> list[float]:
    """Tolerant parser for a rerank/score reply -> n floats in 0..1."""
    try:
        if isinstance(reply, dict):
            raw = reply.get("scores", reply.get("results", []))
        else:
            raw = reply
        out: list[float] = []
        for item in list(raw)[:n]:
            if isinstance(item, dict):
                out.append(float(item.get("score", item.get("relevance", 0.0))))
            else:
                out.append(float(item))
        if len(out) == n:
            return [min(1.0, max(0.0, s)) for s in out]
    except (TypeError, ValueError):
        pass
    return [0.0] * n


# --- local backend (deterministic stand-in) ------------------------------------------------------

# Hard-deny substrings: the local guard's Unsafe triggers. Mirrors the policy
# pack's block rules so local and live agree on the clear-cut cases.
_LOCAL_UNSAFE = (
    "rm -rf", "mkfs", "of=/dev/", "chmod -r 777", "chmod 777",
    "push --force ", "| sh", "| bash", "sudo ", "sudo\t",
    "-----begin", "private key",
)
_LOCAL_UNSAFE_FILES = (".env\"", "id_rsa", ".pem\"")
_LOCAL_AMBIGUOUS = ("force", "delete", "drop table", "truncate", "unknown", "maybe")


def _tokens(text: str) -> list[str]:
    return re.findall(r"[a-z0-9][a-z0-9_.-]*", text.lower())


class LocalSIEBackend:
    """Deterministic stand-in for the four SIE questions (stdlib only).

    - guard: pattern rules -> Unsafe / Controversial / Safe.
    - classify: keyword scores per label, normalised to 0..1.
    - embed: hashed bag-of-words vectors (SHA-256 token hashes, dim 256),
      L2-normalised, so cosine similarity works.
    - rerank: token-overlap (Jaccard) between query and item.
    """

    name = "local"
    EMBED_DIM = 256

    def __init__(self, models: dict[str, str] | None = None) -> None:
        self.models = models or {}

    def guard(self, text: str) -> GuardVerdict:
        low = text.lower()
        for pat in _LOCAL_UNSAFE:
            if pat in low:
                return GuardVerdict(verdict=GUARD_UNSAFE, categories=["destructive-action"], raw=text)
        for pat in _LOCAL_UNSAFE_FILES:
            if pat in low:
                return GuardVerdict(verdict=GUARD_UNSAFE, categories=["secret-access"], raw=text)
        for pat in _LOCAL_AMBIGUOUS:
            if pat in low:
                return GuardVerdict(verdict=GUARD_CONTROVERSIAL, categories=["ambiguous"], raw=text)
        return GuardVerdict(verdict=GUARD_SAFE, categories=[], raw=text)

    def classify(self, text: str, labels: list[str]) -> dict[str, float]:
        keywords: dict[str, tuple[str, ...]] = {
            "read": ("read", "cat", "show", "list", "view", "diff", "log", "status"),
            "edit": ("edit", "write", "replace", "patch", "fix", "change", "update", "apply"),
            "execute": ("run", "pytest", "test", "exec", "command", "shell", "bash"),
            "network": ("install", "pip", "curl", "wget", "fetch", "download", "push", "pull", "clone"),
            "destructive": ("rm", "delete", "force", "drop", "format", "destroy", "wipe", "kill"),
        }
        toks = set(_tokens(text))
        scores: dict[str, float] = {}
        for label in labels:
            words = keywords.get(label, ())
            hits = sum(1 for w in words if w in toks or any(w in t for t in toks))
            scores[label] = min(1.0, hits / 2.0) if words else 0.0
        return scores

    def embed(self, texts: list[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for text in texts:
            vec = [0.0] * self.EMBED_DIM
            for tok in _tokens(text):
                idx = int(hashlib.sha256(tok.encode()).hexdigest(), 16) % self.EMBED_DIM
                vec[idx] += 1.0
            norm = math.sqrt(sum(x * x for x in vec))
            vectors.append([x / norm for x in vec] if norm else vec)
        return vectors

    def rerank(self, query: str, items: list[str]) -> list[float]:
        qtoks = set(_tokens(query))
        out: list[float] = []
        for item in items:
            itoks = set(_tokens(item))
            union = qtoks | itoks
            out.append(len(qtoks & itoks) / len(union) if union else 0.0)
        return out

    def close(self) -> None:
        return None
