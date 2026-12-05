# PatchGuard — submission package checklist

**Event:** Infer-a-thon (Geek Room × Superlinked), Track 2 Agentic Engineering.
**Team:** Angga (solo). **Registered:** Luma "Kamu Terdaftar", 5 Dec 2026 11:05 WIB.
**Build deadline:** 7 Dec 2026 (official Luma page + problem-statement doc both say
"December 7 is the submission deadline"; no exact cutoff time is stated anywhere —
target 7 Dec daytime WIB to be safe). Mentoring/eval 12 Dec, finalists 14–15 Dec,
finals 20 Dec.

## Brief (verified, not guessed)

Source: "Infer-a-Thon: Problem Statements" (Google Doc, reached via Superlinked's
LinkedIn short link) — https://docs.google.com/document/d/1WWQrRUKV_aTIXQmEFK6JAyJlaMu_EO0FhKWhgwlS-L8/edit?tab=t.0

Track 2 asks for a real engineering job done end to end with SIE, on something real
(a 50,000+ line repo, a running system, or real history), using tools, checking its
own work (tests pass / build green — "the model said it's fixed" doesn't count),
not breaking anything (allow-list, human approves before changing a shared branch,
block destructive actions, keep a log). The demo must show 3 real cases end to end,
how each was checked, a measured number, and one unsafe action blocked OR one case
where the agent says it isn't sure. README must start with Workflow / Input /
Action / Proof. Repo must be public, Apache 2.0 or MIT, and the README must include
"Superlinked has permission to republish this project as an example."

## What is ready (verified 5 Dec 2026, all in this directory)

- [x] Code: `patchguard/` (models, policy, SIE backends, engine, executor,
      MCP server, demo driver, eval harness, CLI) — stdlib + `sie-sdk` only.
- [x] Policy pack: `data/policy.toml` (22 rules: 12 block / 5 hold / 5 allow),
      `data/models.toml` (SIE model IDs), `data/eval_cases.json` (24 labeled cases).
- [x] Tests: **33/33 pass** (`.venv/bin/python -m unittest discover -s tests`).
- [x] Demo: 3 real cases on the real pytest repo (117,079 LOC) — tests run green
      (15 passed), an approved edit is applied + re-tested green + reverted, a
      force-push is blocked, a vague call is held. Transcript: `demo-transcript.txt`,
      audit log: `audit-demo.jsonl` (4 decisions + 3 execution records).
- [x] Eval: **24/24 correct, block precision/recall 100%** (local mode);
      rules-only baseline also 24/24 — see the honest note in README.md.
- [x] README.md (starts with Workflow/Input/Action/Proof, includes the republish
      permission line), LICENSE (MIT), requirements.txt, .env.example, .gitignore.
- [x] MCP server: `tools/list` + `tools/call` verified (read allowed, force-push
      blocked, nothing executed on block).
- [x] Local git commit (this directory is a git repo; see `git log`).

## Open items (need a human — parent / aa)

1. **SIE_API_KEY (live demo).** The demo currently runs in local mode (deterministic
   stand-in, clearly labelled). For the live demo with real SIE models, sign up at
   https://console.superlinked.com (Google sign-in, **$20 free credits**), put the
   key in `.env` as `SIE_API_KEY`, then run:
   `.venv/bin/python -m patchguard.cli demo --mode live --auto-approve`
   (No account, key or payment was created by the agent — that step needs a browser
   sign-in. The live API plumbing is already proven: `list_models()` with a dummy
   key returns "Invalid API key", so connectivity/TLS/proxy all work; only a real
   key is missing.)

2. **Submission link / form — NOT FOUND in any public source.** Checked: the brief
   doc, the Luma page, the Geek Room event page, and web search. It is most likely
   shared in the **WhatsApp organizer group** (inaccessible to the agent). **aa
   needs to forward the submission link/form** (or the exact submission instructions)
   when he sees it. Until then: nothing can be submitted, and nothing has been.

3. **GitHub repo (public) + push — DONE 5 Dec 2026.** Repo publik
   https://github.com/anggapandawa/patchguard (branch `main`, commit
   `298d82c2f7bfed06e123f758e014a3f28ce075d5`, 22 files, lisensi MIT
   terdeteksi GitHub) — dibuat dan di-push via GitHub REST API dengan akun
   `anggapandawa`. Do not push from any other account.

4. **Demo video.** The brief's demo is the terminal run above; a recorded
   walkthrough (terminal + narration) still needs to be recorded by a human.

## What was deliberately NOT done

- No `cast send` / faucet claim was run (the organizer-group command sends 0.1 ether
  with `--private-key`). No private key or seed phrase was ever requested, stored or
  used. No transaction was signed. The lREACT faucet claim stays an aa decision.
- No payment, no paid key. SIE Local was not run (no Docker, ~200 MB free RAM here;
  the 4B guard model needs ~8 GB) — SIE Serverless is the path instead.
- Nothing was submitted from aa's accounts, and no account was created for him
  (LinkedIn/others) beyond what was already done for the Luma registration.
- The Apart project (`~/workspace/bounty-hunt/apart-threat-model/`) was not touched.
