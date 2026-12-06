# E2E eval: OWASP Juice Shop, 2026-12-06 (task 13)

First full end-to-end autonomous pentest on the fork. Target: OWASP Juice Shop
at `http://192.168.0.20:80` (the panel host itself — same machine, which
mattered for the target gate, see issues #5/#6).

## Configuration

- Project 7 `projects/juice-shop/juice-shop-e2e`, company "Juice Shop"
  (scope `192.168.0.20/32`, plus operator-added `127.0.0.1/32` after the
  gate caught Burp data referencing localhost — same host).
- Task 13, assessment_type `webapp`, LLM profile 2 (deepseek-flash via
  OpenRouter), reviewer_mode `always`, target_gate on, 3h timeout.
- Exec routing: default profile 1 `local-kali` (SSH, kali@192.168.0.102),
  project type binding webapp→1.
- MCP: nuclei-mcp (id 23, adapter + real nuclei v3.11.1 on the panel host),
  burp-mcp (id 27 — the **native PortSwigger MCP extension** at
  `http://127.0.0.1:9876/`, SSE transport, no shim needed).

## What the platform did

- Planner decomposed the goal into 10 goals; 33+ intents ran across 3 workers.
- Intent #158 loaded the scanner-bridge skill, launched a real nuclei scan
  via the adapter (13 results, `-irr` evidence), ingested them, and the
  lead sweep spawned verification intent #179. Loop worked unsupervised.
- Workers pulled Burp scanner issues via the native MCP and used them as
  leads (e.g. unauthenticated `PUT /api/Hints/{id}`).
- SSH-routed execution through local-kali for command work (sqlmap, curl,
  custom python probes); mutation leases serialized state-changing tests.
- Reviewer gate (`always`) reviewed intents as they finished.

## Results

- **31 findings**: 4 critical, 11 high, 10 medium, 6 low.
  Highlights: SQLi auth bypass + UNION extraction, JWT alg=none and
  RS256→HS256 confusion, 2FA bypass via stored TOTP secret, mass-assignment
  admin self-registration, cross-user basket IDOR, unauthenticated product
  writes, negative-quantity fraudulent checkout, `/support/logs/` credential
  leak, DOM XSS, weak password policy, missing JWT expiry.
- 13 findings reviewer-verified; 18 still `unverified` (see issue #7 — many
  redo decisions were silently accepted when persistence failed).
- Evidence: every agent finding has verbatim request/response detail;
  `evidence_coverage` correctly shows `transcript-only` for SSH-routed
  (unproxied) work and `proxied` where traffic flowed through the panel
  proxy — this closes smoke follow-up #3 (the flag write is now live-proven).
- Cost: 49.8M input + 1.5M output tokens, 42.1M cache reads (~85% cache
  hit rate), 668 tool calls, 10,911s wall (hit the 3h deadline, settled
  cleanly to terminal `timeout`).

## Environment note

Juice Shop had a transient ~8-minute outage mid-run (unreachable
18:43-18:51 UTC; cause unknown — possibly the container crashing under the
combined load of nuclei + 3 workers + sqlmap). The affected worker detected
it, called `ask_operator` with a copy-pastable check command, and the intent
resumed cleanly after the operator reply. Good resilience behavior; the
visibility gap it exposed is issue #5.

## Issues surfaced (see issues-2026-12-05.md)

- #5 worker-rotation-paused intents never auto-resume (manual resume needed).
- #6 target gate false-positives on URL-shaped strings in data/parsing code.
- #7 reviewer redo-guidance persistence fails open (PG text/OID-25 type
  error), observed on 5+ intents — **systematic, highest priority**.
- Reviewer packet/verdict drift: "verdict for finding N not in this run's
  packet, ignored" (part of #7 entry).

## Notable platform behaviors that worked well

- Target gate auto-allowed in-scope targets and held everything else for
  operator decision (localhost, example.com-in-script).
- Planner chained discoveries across intents: `/rest/memories` leak →
  deluxe-token replay test; access-log JWT leak → session-hijack replay;
  product-write → stored-XSS browser confirmation.
- Operator approvals via the intercept API unblocked workers immediately.
