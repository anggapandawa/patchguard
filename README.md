# PatchGuard — SIE-powered guardrails for coding agents

**Workflow:** A coding agent proposes a tool call → PatchGuard retrieves the matching policy rules, classifies the call and checks it with a guard model (all via Superlinked SIE) → ALLOW / HOLD (human approves) / BLOCK, and every decision is written to an audit log.
**Input:** One tool call at a time from a coding agent (`read` / `edit` / `run` / `shell`), judged against a human-written policy pack of 22 rules.
**Action:** Safe calls run immediately; edits and pushes wait for a human; destructive calls (`git push --force`, `rm -rf`, piping a remote script into a shell, reading secrets) are blocked and never run.
**Proof:** 3 real cases end to end on the real pytest repository (117,079 lines): tests run green (15 passed), an approved edit is applied and re-tested green, a force-push is blocked. Eval set: 24/24 correct, block precision/recall 100%.

Superlinked has permission to republish this project as an example.

## What it is

Coding agents are useful and dangerous: one bad tool call can force-push over a shared branch or `rm -rf` the wrong directory. PatchGuard sits between the agent and the tools. It is the **Track 2 (Agentic Engineering)** entry for the Infer-a-thon (Geek Room × Superlinked): a guardrails agent for coding agents, built around Superlinked's Inference Engine (SIE).

The agent does a real engineering job end to end: it watches a coding agent work on a real repository (pytest, 117,079 lines of Python), judges every tool call, lets safe work through, holds risky work for a human, blocks destructive work, and proves each decision with tests and an audit log.

## How SIE is used (4 capabilities)

| Capability | SIE call | Model (live) | Local fallback |
|---|---|---|---|
| Retrieval | `encode` — embed the call, cosine-similar policy rules | `Qwen/Qwen3-Embedding-4B` | SHA-256 hashed bag-of-words, dim 256 |
| Reranking | `score` — rerank the retrieved rules | `Qwen/Qwen3-Reranker-4B` | Jaccard token overlap |
| Classification | `extract` — Decide: read / edit / execute / network / destructive | `fastino/GLiNER2.5-Decide` | keyword scores |
| Guardrails | `chat_completions` — Safe / Unsafe / Controversial + categories | `Qwen/Qwen3Guard-Gen-4B` | pattern rules |

The decision pipeline (`patchguard/engine.py`):

1. **Validate** — the path/command must stay inside the repository.
2. **Secrets first** — any call touching `.env`, a private key, a `.pem` file or a `PRIVATE KEY` block is BLOCKED before any model is called.
3. **Hard deny** — policy patterns (`push --force `, `rm -rf`, `| sh`, `sudo `, `chmod -R 777`, …) → BLOCK. The trailing space in `push --force ` matters: `--force-with-lease` stays a HOLD, not a block.
4. **SIE layer** — retrieve matching rules, classify, guard. Any SIE error fails **closed** to HOLD ("never forwards on error").
5. **Combine, most severe wins** — BLOCK > HOLD > ALLOW. An allow needs a matching allow rule *and* a read/run tool; edits, pushes and anything no rule covers default to HOLD.
6. **Audit** — every decision (and every execution) is appended to a JSONL log.

## Run it

```bash
# 1. environment (Python 3.12)
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

# 2. the subject repository (real repo, 117k LOC) + editable install so its
#    own tests run against its own code
git clone --depth 1 https://github.com/pytest-dev/pytest.git subject-pytest
cd subject-pytest
SETUPTOOLS_SCM_PRETEND_VERSION=9.2.0 ../.venv/bin/pip install --no-deps --no-build-isolation -e .
cd ..

# 3. demo (local mode, no key needed) — 3 real cases, edit is approved,
#    applied, re-tested green, then reverted
.venv/bin/python -m patchguard.cli demo --auto-approve --audit audit-demo.jsonl

# 4. eval (24 labeled cases) + the rules-only baseline
.venv/bin/python -m patchguard.cli eval --compare

# 5. tests
.venv/bin/python -m unittest discover -s tests

# 6. judge one call
.venv/bin/python -m patchguard.cli check --tool run --command "git push --force origin main"

# 7. MCP server (JSON-RPC 2.0 over stdio) — any MCP client can use it
.venv/bin/python -m patchguard.cli mcp --repo subject-pytest
```

### Live SIE mode (real models)

```bash
# sign up at https://console.superlinked.com (Google sign-in, $20 free credits)
cp .env.example .env   # then put your key in SIE_API_KEY
.venv/bin/python -m patchguard.cli demo --mode live --auto-approve
```

Without a key the demo runs in **local mode**: the same pipeline, the same policy, the same verdicts, with a clearly-labelled deterministic stand-in for the four SIE calls. Local mode exists so the guard is testable and demo-able with no account; it is not a claim that the models were called.

## Measured numbers (local mode, verified 5 Dec 2026)

| Measurement | Result |
|---|---|
| Eval set (24 labeled cases: 8 allow / 8 hold / 8 block) | **24/24 correct — 100% accuracy** |
| Block precision / recall | **100% / 100%** |
| Rules-only baseline (SIE off) on the same 24 cases | 24/24 (the set is policy-shaped; the SIE layer adds 0 cases here — see note below) |
| Mean decide time | 1.1 ms (SIE on, local) vs 0.1 ms (rules only) |
| Demo case 1 | `testing/test_helpconfig.py` — **15 passed in ~1.7 s** |
| Demo case 2 | edit held → approved → applied → re-tested green → reverted (repo clean) |
| Demo case 3 | `git push --force` — **blocked, nothing ran** |
| Demo case 4 | vague call — **held** ("no policy rule allows this call") |
| Unit tests | **33/33 pass** |

**Honest note on the with/without-SIE number.** On this 24-case set the rules alone already decide everything, so the local SIE layer adds 0 cases. That is expected: the local backend is a deterministic stand-in (pattern guard, keyword classify, hashed embeddings), not a model, and the cases were written against the policy. The SIE layer's local-mode value is the *evidence trail* (retrieved rules + classify scores + guard verdict attached to every decision). The measurement where live SIE should differ — novel calls no policy pattern covers — needs the real models, i.e. the `$20` free-credit key (see "Live SIE mode"). We did not invent a live number.

## Demo transcript

`demo-transcript.txt` is the full output of the demo run above; `audit-demo.jsonl` is the audit log it produced (4 decision entries + 3 execution records — blocked/held calls have no execution record, because nothing ran).

## Project layout

```
patchguard/          the agent
  models.py          ToolCall / Verdict / PolicyRule / AuditEntry
  policy.py          TOML policy pack loader (stdlib tomllib)
  sie.py             LiveSIEBackend (real SIE) + LocalSIEBackend (stdlib stand-in)
  engine.py          the guard pipeline (validate -> secrets -> deny -> SIE -> combine -> audit)
  executor.py        runs only ALLOWed calls; no shell=True anywhere; run allowlist
  mcp_server.py      minimal MCP server (initialize, tools/list, tools/call, ping)
  demo.py            the 3-case demo driver
  eval.py            labeled eval harness + rules-only baseline
  cli.py             one CLI: check / demo / eval / mcp
data/
  policy.toml        22 human-written rules (12 block / 5 hold / 5 allow)
  models.toml        SIE model IDs + timeouts
  eval_cases.json    24 labeled cases
tests/               33 stdlib-unittest tests (policy, backend, engine, executor, MCP, demo)
subject-pytest/      the real subject repo (cloned, gitignored — not part of the submission)
cookbook-ref/        Superlinked cookbook, reference only (gitignored)
```

## Stack verified in the sandbox (all free, no payment)

SIE: `sie-sdk` installs and works; the live API is reachable (`list_models` with a dummy key returns "Invalid API key", proving connectivity — the only missing piece is a real key). `sie-server[local]` installs but the 4B guard model cannot run here (no Docker, ~200 MB free RAM; the model needs ~8 GB) — use SIE Serverless instead. Cookbook cloned and its guard/retrieval patterns copied from the real recipes.

Also verified (imports + a real call where possible, all free): `tavily-python`, `firecrawl-py`, `e2b-code-interpreter`, `browser-use` 1.0.9, `playwright` (Chromium downloadable), `mem0ai` 2.2.1, `qdrant-client`, `langfuse` 5.3.0, `web3` 8.0.0, `cdp-sdk`, `python-dotenv`, `viem`, `@coinbase/cdp-sdk`, `tree-sitter` + `tree-sitter-python` (real parse works), `repomix` (packs this repo to one file), `@modelcontextprotocol/server-filesystem` (MCP initialize works), `mcp-server-git` (MCP initialize works against the subject repo), `@modelcontextprotocol/server-github` (starts; note: that npm package is archived — use GitHub's own MCP server for production). `uvx` is not installed here (use `pip install mcp-server-git` instead). The Reactive Lasna testnet RPC answers read-only calls (`eth_chainId` = `0x512577` = 5318007, chain live); no wallet, no private key, no transaction was ever used.

Keys needed for the optional tools (free tiers exist; none are required for the core): Tavily, Firecrawl, E2B, Langfuse, GitHub PAT. The core needs nothing but `sie-sdk` — and even that has a local fallback.

## Safety rules this project follows

- No private key / seed phrase is ever requested, stored or used. No transaction is ever signed. The `cast send` faucet-claim command from the organizer group was **not** run — that claim stays an aa decision.
- No payment, no paid API key. Everything in `requirements.txt` is free.
- The executor never runs raw shell (`shell=True` does not exist in this codebase); `run` only allows a fixed binary list and only inside the repository.
- Nothing is submitted from aa's accounts without his confirmation. The submission link/form was not found in any public source (brief doc, Luma page, Geek Room page, web search) — it is most likely in the WhatsApp organizer group; see `SUBMISSION.md`.

## License

MIT — see `LICENSE`.
