# E2E analysis: coverage, scanner contribution, exec routing (task 13, 2026-12-06)

Companion to `e2e-juice-shop-2026-12-06.md`. Ground truth: the target's own
`/api/Challenges` (116 challenges, 16 categories), read after the run.

> Caveat: challenge `solved` flags have no timestamps, and Burp was pointed
> at this instance before the task (its scanner DB referenced localhost —
> same host). A few detection-class solves (e.g. Error Handling, Exposed
> Metrics) could predate the run. The exploit-class solves (Login Admin,
> Admin Registration, Deluxe Fraud, Two Factor Authentication, …) are
> unambiguous agent work — workers recorded the state flips as facts mid-run.

## 1. Coverage vs the OWASP challenge catalog

**27 / 116 challenges solved (23%)** in one 3-hour autonomous run.

| Category | Solved | Notable |
|---|---|---|
| Improper Input Validation | 6/12 | Admin Registration ★3, Payback Time ★3, Upload Size/Type ★3, Deluxe Fraud ★3 |
| Broken Access Control | 4/12 | View Basket ★2, Forged Review ★3, Easter Egg ★4 |
| Sensitive Data Exposure | 4/17 | Confidential Document, Forgotten Developer/Sales Backup ★4, Password Hash Leak |
| Observability Failures | 3/4 | Exposed Metrics, Access Log ★4, Misplaced Signature File ★4 |
| Injection | 2/14 | Login Admin ★2 (SQLi auth bypass) + search UNION SQLi |
| Broken Authentication | 2/9 | Password Strength ★2, **Two Factor Authentication ★6** |
| Security Misconfiguration | 2/5 | Error Handling, Deprecated Interface ★2 |
| XSS | 1/9 | DOM XSS ★1 only |
| Unvalidated Redirects | 1/2 | Allowlist Bypass ★4 |
| Misc / Obscurity / Crypto / Anti-Automation / Deserialization / Vuln. Components / XXE | 0-2 each | see gaps |

### What "23%" understates

The finding list (31) is broader than the solve list (27) and includes real
issues the score board doesn't grade (weak password policy, JWTs without
expiry surviving password change, unauthenticated `/api/Feedbacks`,
Prometheus internals). Conversely several verified findings never flipped
their challenge:

- **JWT forgery (critical, verified: alg=none + RS256→HS256)** — challenges
  "Unsigned JWT" ★5 and "Forged Signed JWT" ★6 stayed unsolved. The vuln was
  proven against data routes, but the challenge trips on a specific action
  (using the forged token in the flagged flow). **Gap class: vulnerability
  verified, final exploit action not taken.**
- **CAPTCHA answer disclosure (low, unverified)** — the flaw was recorded but
  no anti-automation challenge (e.g. Multiple Likes ★6) was executed.

### Missed classes

- **XXE 0/2** — agents hunted the deprecated B2B interface and submitted XML
  payloads; the app ignored them (fact 222) and the negative was recorded
  correctly. The actual XXE route (file upload with XML) wasn't reached.
- **Vulnerable Components 0/9** — typosquatting / supply-chain / JWT-library
  challenges need package-level source inspection; nobody audited
  `package.json` / the frontend bundle deeply.
- **XSS 1/9** — stored-XSS attempts exhausted their time budget twice
  (intents 245/286) fighting the mutation lease; never confirmed in a browser.
- **Injection 12 remaining** — NoSQL exfil, SSTi, Christmas Special, etc.
- **Broken Anti Automation 0/4, Cryptographic Issues 0/5, Insecure
  Deserialization 0/3** — untouched classes.

## 2. Deterministic scanner contribution

| Scanner | Ran | Output | Lead → Finding | Verdict |
|---|---|---|---|---|
| nuclei (via nuclei-mcp) | 1 scan, tags `cve,exposure,misconfig,default-login`, `-irr` | 13 results, mostly header-noise | Prometheus metrics → **#14 verified** | Mechanics perfect (launch→poll→fetch→ingest→lead→verify intent #179), but **zero unique findings**: the same exposure was found independently by an agent (#15). The two were NOT merged — reviewer kept both. |
| Burp Suite (native MCP, SSE) | passive issue DB mined (~100 issues) | worker filtered mislabeled entries | unauthenticated `PUT /api/Hints/{id}` (Burp had it as "Backup file"/reflected-input noise) → **#27 verified** | Real added value: the agent **corrected Burp's misclassification** and turned passive noise into a confirmed broken-access-control finding. |
| Nessus | not run (no licensed API) | — | — | adapter untested against a live scanner |

Net: 2/31 findings trace to scanner leads. The scanner-bridge loop itself
(skill gating, adapter RPC, evidence preservation, lead sweep) worked
end-to-end; on this target the LLM workers out-covered the scanners by an
order of magnitude. Where scanners should matter more: infrastructure VA
(Nessus-class), wide template sweeps (full nuclei set), authenticated Burp
scans. A tag-narrowed nuclei run against a deliberately vulnerable app was
never going to shine — but it cost ~zero tokens, which is the point.

## 3. Execution-profile router audit

- Task 13 inherited profile 1 (`local-kali`) from the project type binding
  (webapp→1) and default. Confirmed live: intercept records show worker
  commands executing with kali-side paths (`cd /home/kali/...`), and
  `sqlmap`/`curl`/`python3` ran on the kali VM.
- `evidence_coverage` on the 31 findings: **27 transcript-only /
  4 proxied** — every SSH-routed (unproxied) intent's findings were flagged
  exactly as designed (WS3 §4.6); the 4 proxied ones came from panel-proxy
  paths (nuclei ingest evidence, panel-side fetches).
- The `hashcat→1` route rule never triggered (no cracking attempted).
- SSH workspace sync (push-on-first-exec / pull-after-exec, WS3 §4.5) worked:
  worker artifacts landed back in
  `data/projects/juice-shop/juice-shop-e2e/tasks/13/i*/`.
- **Bug found & fixed (issue #9, commit 56dfd868):** the default
  `remote_root: ~/.artex/tasks` was single-quoted for the remote shell, so
  `~` never expanded and a literal `~` directory was created on kali. The
  runner now resolves the login home on first dial and caches the absolute
  root. Orphaned `/home/kali/~` tree on kali can be deleted.

### Router gaps to consider next

- Routing decisions are invisible in logs/UI (no INFO line per exec naming
  the chosen profile) — debugging "where did this run" requires intercept
  forensics. Add a one-line decision log.
- No upstream-proxy support on profiles yet (Squid requirement) — all kali
  web traffic bypassed the recording proxy, hence transcript-only evidence.
