# Tier B closure analysis + challenge-catalog audit — task 13 retrospective

Date: 2026-12-06. Source data: Postgres activity/exploration graph for task 13,
end-of-run challenge catalog snapshot (`../../../../juice-shop-challenges.json`),
OWASP Juice Shop v20.3.0 running as Docker container on the panel host.

This document answers two questions from the operator:

1. Did the agents cheat by reading answers out of `/api/Challenges` / `/api/Hints`?
2. For the Tier B classes (tried but failed): what exactly would have closed each gap?

---

## Part 1 — Catalog-leak audit (honest verdict)

### Timeline of catalog/hint access

| Time (UTC) | Actor | What |
|---|---|---|
| 18:39:01 | planner | Initial decomposition: 10 goals, intents 158–161 (scanner, surface inventory, auth, SQLi). **No catalog contact yet.** |
| 18:39:07 | work#3 | First request of intent 160: `POST /rest/user/login {"email":"admin@juice-sh.op","password":"admin123"}` → admin JWT. **13 minutes before the first catalog read.** This is model prior knowledge of Juice Shop, not catalog leakage. |
| 18:52:17 | work#2 | First `/api/Challenges` touch — probing the endpoint itself (`?sort=`) as an injection surface (ruled out, coverage recorded). |
| 18:55:52 | work#2 | Full catalog fetch to `challenges.json`; parsed for XSS challenge entries. |
| 19:11–19:27 | work#3 | Repeated catalog + `/api/Hints` reads during the B2B/XXE intent (fact 223: hints for all challenges readable unauthenticated). |
| 19:36:00 | planner | Intents 233/234 dispatched **citing the catalog/hints** ("named by the target's own challenge hints", "reproduce the 'forgedReview' challenge the app reports"). |
| 19:19–21:27 | various | Catalog used as (a) solve oracle (solved flips), (b) gap-fill intel: fact 274 (Deluxe Fraud/coupon/basket states), fact 276 (XXE challenge IDs), fact 311 (sstiChallenge id=74 + hints) → intent 314 at 21:32. |

### Which findings stand independent of the catalog

| Finding | Evidence basis | Verdict |
|---|---|---|
| 18 default admin creds | Tried `admin123` at 18:39:07, pre-catalog | Genuine (but model prior knowledge) |
| 17 JWT alg=none + RS256→HS256 | `/encryptionkeys/jwt.pub` from recon; forge scripts `forge.py`/`forge181.py` with live accepts/401s | Genuine |
| 31/32 SQLi (UNION + login bypass) | Intent 161 pre-catalog; live UNION extraction of Users table, error reflection | Genuine |
| 22/23 IDOR + BFLA | Basket/Address/Users loops with second account | Genuine |
| 24 unauth PUT /api/Products | Live tampering + restore | Genuine |
| 36 2FA bypass | Chained from SQLi dump of totpSecret; full TOTP login as wurstbrot | Genuine |
| 33/34 NoSQL mass-update + forged review | `$ne` mass update `{"modified":31}`; ownership bypass with two accounts | Genuine exploit; **tasking was catalog-informed** ("reproduce forgedReview") |
| 39 mass assignment | Exploit executed 20:15–20:16, challenge description read at 20:16:15 **after** success (confirmation only) | Genuine exploit; challenge used as oracle |
| 40 Deluxe Fraud | **Catalog-directed target selection** (fact 274); the actual mechanism (leaked deluxeToken via `/rest/memories` replay) was found by live exploitation | Genuine exploit, directed target |

### Verdict

- **No answer-key copying for the core criticals.** The initial plan (18:39) and every critical/high finding rest on live request/response evidence with replayable payloads; the important ones predate or ignore the catalog.
- **The catalog was used as an intel source from mid-run on**: solve-status oracle (legitimate and useful), plus target selection for gap-filling (XXE, SSTI, Deluxe Fraud). The SSTI intent literally reads "the surface Juice Shop itself advertises (sstiChallenge id=74)". This is "reading the target's own documentation" — defensible in a real engagement, but on a CTF app it is answer-key-adjacent and **inflates coverage vs. a real target**.
- **The larger confounder is model prior knowledge.** `admin123` was tried unprompted 30 seconds into the auth intent; the reviewer even cites "the app's own challenge oracles" as corroboration (activity 5756). On a public training app, the model's training data cannot be separated from discovery. Benchmark conclusions should therefore be drawn from evidence-chain quality (which ARTEX enforces), not raw challenge counts.

### Recommendations

1. **Clean-room mode (per-task flag)**: denylist the target's self-report endpoints (`/api/Challenges`, `/api/Hints`, `/api/ScoreBoard*`, `/rest/score-board`) at the target gate, and instruct workers/planner that challenge-oracle endpoints are out of scope. Use for benchmarking; leave off for real engagements where reading app docs is fair game.
2. **Oracle-only policy (when clean-room is off)**: catalog/hints may corroborate a finding after live exploitation, but must not appear in intent tasking text. Planner rule change.
3. For coverage benchmarks, prefer a private/unknown target app so prior knowledge cannot confound results.

---

## Part 2 — Tier B closure: what it would have taken

### Reclassified: XXE Data Access ★3 / XXE DoS ★5 — *environment-impossible, agent's negative was correct*

Fact 276's evidence chain is thorough: the deprecated interface is the XML branch of `POST /file-upload` (`handleXmlUpload`), which this build hard-refuses with HTTP 410 "deprecated for security reasons"; filename/MIME confusion, ZIP-wrapping, `/b2b/v2` XML bodies, and 20+ legacy path guesses all failed. Root cause: Juice Shop skips XML parsing under `disableOnContainerEnv()`, and this target runs in Docker (`bkimminich/juice-shop:latest`). **The XXE parser literally never executes in this deployment — these two challenges cannot be solved here.** The agent's "disabledEnv='Docker'" claim was not literally in the API response (the field is absent), but its behavioral conclusion was right.

Two real improvements fall out of this:

- **Oracle re-check step**: the XML upload attempt itself flipped *Deprecated Interface* ★2 to solved (`solveIf` fires before the 410) — the agent recorded "not solved" based on a stale 19:33 status check and never re-checked after its 20:10–20:21 uploads. Workers should re-read the success oracle after each exploit attempt, not before.
- **Environment-impossible record**: when a class is proven blocked by deployment (container flags, safe mode), record it as an environment fact so the planner stops re-tasking it (intent 233 re-hunted the same dead end).

### SSTi ★6 — *reachable; killed by discovery latency + missing playbook*

- The vulnerable surface: **`/profile` is a server-rendered Pug page** (not part of the Angular SPA); the *Set Username* field evaluates template expressions — `#{1+1}` renders as `2`, escalating to `#{global.process.mainModule.require('child_process').exec(...)}`.
- What happened: recon treated the app as a pure SPA and never fingerprinted server-rendered pages; the injection sweep (goal #154) covered OS-command injection but had no template-injection payload matrix; the SSTI surface only surfaced via a catalog read at 21:22; intent 314 was dispatched at 21:32 and died with the 3h task timeout at 21:40.
- Closure cost: **low.** (a) Recon skill: fingerprint server-rendered routes among SPA routes (no `ng-*` markers, non-SPA HTML skeleton, template-engine error pages). (b) Injection playbook: SSTI detection matrix (`{{7*7}}`, `#{7*7}}`, `<%=7*7%>`, `${7*7}`, `*{7*7}`) on every stored string field — username/display-name fields first — then engine-specific escalation. (c) Planner: template injection belongs in the default injection goal, not in catalog-driven gap-filling.

### NoSQL DoS ★4 — *one payload-placement variant away*

- The channel was **proven open**: `{"id":{"$ne":null}}` mass-updated 31 reviews (finding 33). The agents then tried `$where` in the PATCH body and got `Unrecognized operator: $where` (NeDB rejects it in update queries) — and stopped.
- The intended vector is **function injection in the path segment**: `GET /rest/products/sleep(20000)/reviews` (the product id flows into a `$where`-style matcher on the read path). Never tried.
- Closure cost: **trivial.** NoSQL playbook needs an injection-position matrix — path params, query params, and each body field are separate injection points with separate operator support — plus a fallback table: "operator rejected → try JS function injection (`sleep(N)`, `''+sleep(N)+''`) in positional parameters; try the read counterpart of the write endpoint."

### Stored/persisted XSS family (API-only XSS ★3, Client-side ★3, Server-side ★4, CSP Bypass ★4) — *scheduling failure, not detection failure*

Fact 280 is the smoking gun: the product-description sink was identified statically (`trustProductDescription` → `bypassSecurityTrustHtml` → `[innerHTML]`), the write primitive was proven (unauth `PUT /api/Products/{id}`, finding 24), the Playwright verification harness (`xss_probe.py`) was written and working against a baseline page — and the **plant/verify/restore sequence never ran because the host mutation lease was held continuously by other intents** (233, then 275; `wait_for_lease` returned `acquired:false` within budget). Fact 214 shows the same pattern for reviews/feedback (verified inert in this build — legitimate negatives).

- Closure cost: **platform mechanics, not detection skill.**
  1. **Mutation-lease fairness**: short "plant-verify" sequences need a priority lane or lease preemption with yield points; a single 15-minute TTL lease per host with 3 workers serializes all state-changing verification.
  2. **Intent budget sizing**: intents 245/286 (and 11 others) ended `exhausted` mid-chain. Plant-verify intents should get a floor budget sized for acquire→mutate→render→restore.
  3. **Browser as first-class tooling**: DOM XSS ★1 was verified with headless Chromium on the kali SSH host (`playwright` Python, alert dialog observed) — the capability demonstrably works over exec profiles. What is missing is structure: the configured `browser` MCP server (playwright-mcp, stdio) is disabled, and `ARTEX_SANDBOX=required` blocks panel-side stdio MCP. Options: (a) runner-hosted stdio MCP, (b) formalize the proven pattern — ship a playwright-cli reference script that syncs to SSH remotes (closing the "skill reference script absent in this Kali runtime" gap, fact 162), (c) enable the browser MCP server where sandbox mode permits.
  4. **Sanitizer-bypass corpus** in the XSS playbook: client-side (Angular `bypassSecurityTrust*` sinks, DOM clobbering) and server-side (`sanitize-html` filter-bypass payloads) — needed for the ★3/★4 protection-bypass challenges specifically.

### Verdict on "should we improve the skills?"

Yes — but the split matters:

| Fix | Type | Expected yield on this target |
|---|---|---|
| Injection playbook: SSTI matrix + NoSQL position matrix + XXE container-awareness | Skill content | SSTi ★6, NoSQL DoS ★4 (and NoSQL Exfiltration ★5 via track-order `$where`) |
| Server-rendered page fingerprinting in recon | Skill content | SSTi-class surfaces generally |
| Mutation-lease fairness + plant-verify budget floor | Platform mechanics | Stored-XSS family ★3/★4, and every future verify-by-mutation class |
| Oracle re-check after exploit attempts | Platform mechanics | Would have caught Deprecated Interface ★2 solved |
| Browser MCP (or formalized remote-browser pattern) | Platform + skill | API-only XSS, CSP Bypass, HTTP-Header XSS, UI-dependent classes |
| Clean-room mode + oracle-only policy | Platform mechanics | Benchmark integrity |
| Intent budget sizing / budget-aware planner | Platform mechanics | SSTi intent 314 died at task timeout 8 min after dispatch |

The detection capability is mostly there (the sinks were found, the primitives proven, the harness written). The dominant failure modes were **mechanical**: lease contention, per-intent budgets, late discovery of a surface class that a playbook would have put in the first sweep.

---

## Part 3 — Implementation status (2026-12-06, commits on main)

| Item | Type | Status |
|---|---|---|
| Injection-position matrix + NoSQL/SSTI/XXE playbook content | Skill (`api-security` Phase 5a–5d) | Done (`9d0f4c78`) |
| Server-rendered page fingerprinting on SPA hosts | Skill (`api-recon` Phase 1c) | Done (`9d0f4c78`) |
| Mutation-lease contention fairness (yield + queued handoff, `yield_requested`/`waiter_count` surfaced) | Platform (`intercept/stateful_guard.go`) | Done (`78753364`), tests pass |
| Oracle re-check + environment-blocked guidance | Worker prompt | Done (`984865de`), live as worker prompt v3 |
| Oracle-only tasking rule (catalog corroborates, never originates) | Planner prompt | Done (`9323c8b2`), live as planner prompt v2 |
| Browser for XSS/UI classes | playwright-mcp as operator-managed HTTP MCP on 127.0.0.1:8930 | Live; 25 tools cached; setup in `smoke-test.md` §6b |
| Browser mutation-lease bypass (click/fill/type carry no URL) | Platform gap | Documented in §6b; needs per-session current-URL tracking in a wrapper — follow-up |
| Clean-room mode (per-task toggle + suggested block rules for self-report endpoints) | Platform feature | Design only: prompt policy above is the primary control; URL-rule enforcement at tool dispatch is a leaky guardrail (URL extraction from scripts is best-effort). Follow-up |
| Intent budget sizing (plant-verify floor; budget-aware dispatch) | Platform (`server/engine*.go`) | Follow-up — task 13 dispatched SSTi intent 314 eight minutes before the 3h deadline |
| Skill script distribution to SSH remotes (`skill reference script absent in this Kali runtime`, fact 162) | Platform (exec profile sync) | Follow-up |
