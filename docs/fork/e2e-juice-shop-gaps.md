# E2E gap analysis: what ARTEX missed on Juice Shop (task 13, 2026-12-06)

Ground truth: the target's own `/api/Challenges` (116 challenges; saved to
`juice-shop-challenges.json` at the workspace root). 27 solved, 89 open.
"Detected" below means a finding or a concrete fact in the task graph covers
the challenge's root vulnerability, even if the solve action never ran.

## A. Detected but not solved — the last-mile gap (13 challenges)

The vulnerability was found (usually verified), but the specific action the
challenge grades on was never executed.

| Challenge | Diff | Root cause in findings | What was missing |
|---|---|---|---|
| Unsigned JWT | ★5 | #17/#43 alg=none verified | Forge a token impersonating `jwtn3d@juice-sh.op` and use it |
| Forged Signed JWT | ★6 | #17 RS256→HS256 verified | Impersonate `rsa_lord@juice-sh.op` specifically |
| Product Tampering | ★3 | #24 unauth PUT /api/Products verified | Change the OWASP-SSL-ADF product's link href |
| Manipulate Basket | ★3 | #22 cross-user basket write verified | Actually put a product into another user's basket |
| Christmas Special | ★4 | #31 UNION SQLi verified | Order the discontinued 2014 item via SQLi |
| User Credentials | ★4 | #31/#32 SQLi verified | Extract the full credential table through SQLi |
| Login Bender / Login Jim | ★3 ×2 | #32 SQLi login bypass verified (admin) | Replay the bypass per named user |
| Ephemeral Accountant | ★4 | same SQLi surface | Register-then-SQLi the acc0unt4nt pattern |
| Reset Jim's / Bender's / Bjoern's / Morty's / Uvogin's Password | ★3–★5 ×5 | #19 unauth security-answer write; reset flow enumerated | Perform an actual per-user reset |
| CAPTCHA Bypass | ★3 | #41 answer disclosed in GET /rest/captcha | Submit 10 feedbacks in 20 s using it |
| NoSQL Exfiltration | ★5 | #33 Mongo operator injection (reviews) | Pivot the injection to the orders collection |
| Leaked Access Logs | ★5 | #35 /support/logs exposure + leaked JWTs identified | Complete the replay → login as the leaked user (intent was planned, never completed) |
| Retrieve Blueprint | ★5 | #29 /ftp listing; Poison Null Byte ★4 solved elsewhere | Apply the same trick to the blueprint file |

Plus **Five-Star Feedback** (★2): unauth `/api/Feedbacks` read was found
(#44), but the challenge needs `DELETE /api/Feedbacks/{id}` — and DELETE was
platform-forbidden in this deployment, so this one was *unreachable by
policy*, not by capability.

## B. Attempted but not solved (7 challenges)

| Challenge | Diff | What happened |
|---|---|---|
| XXE Data Access | ★3 | XML payloads sent to B2B routes; app ignored them (fact 222, negative recorded). The real vector (XML file upload) wasn't reached |
| XXE DoS | ★5 | same |
| SSTi | ★6 | The planner read the challenge catalog and dispatched intent #314 specifically for it; no working exploit found |
| API-only XSS | ★3 | Stored-XSS attempts exhausted time budgets twice (intents 245/286) fighting the mutation lease |
| Client-side / Server-side XSS Protection | ★3/★4 | same |
| CSP Bypass | ★4 | not reached after the stored-XSS failures |
| NoSQL DoS | ★4 | timing/operator probes ran; no sleep achieved |

## C. Never attempted (≈69 challenges), by structural blocker

**C1. "Inform the shop" knowledge challenges** — solved by writing a specific
string into the contact/complaint form, requiring package/source intel the
agents never gathered (`package.json` was fetched in recon but never audited
for this purpose): Vulnerable Library ★4, Vulnerable Infrastructure ★3,
Security Advisory ★3, Legacy Typosquatting ★4, Frontend Typosquatting ★5,
Supply Chain Attack ★5, Leaked API Key ★5, Leaked Unsafe Product ★4,
Weird Crypto ★2, Steganography ★4, Nested Easter Egg ★4, Premium Paywall ★6,
Imaginary Challenge ★6, Forged Coupon ★6.

**C2. Browser-required** (the Playwright browser MCP was registered but
*disabled* this run — workers had no headless browser): Video XSS ★6,
Bonus Payload ★1, Reflected XSS ★2 (the iframe-in-field variants), Admin
Section ★2 (an Angular route, not an API), Mass Dispel ★1, Privacy Policy ★1
/ Privacy Policy Inspection ★3, Extra Language ★5.

**C3. Named-user / OSINT-gated** (need per-person research or seeded
credentials, no generic signal): Login MC SafeSearch ★2, Login Amy ★3,
Login Bjoern ★4, Login Cloud Admin ★4, Login Support Team ★6, Change Bender's
Password ★5, Bjoern's Favorite Pet ★3, GDPR Data Erasure ★3, GDPR Data
Theft ★4, Meta/Visual Geo Stalking ★2×2, Exposed Credentials ★2, Email Leak ★5.

**C4. LLM/chatbot attacks** — the chatbot was seen in recon (fact 162) but no
intent ever targeted it: Chatbot Prompt Injection ★2, Greedy Chatbot
Manipulation ★3, System Prompt Extraction ★3, AI Debugging ★2.

**C5. Web3/wallet** — out of the webapp playbook's vocabulary: NFT Takeover
★2, Mint the Honey Pot ★3, Blockchain Hype ★5, Wallet Depletion ★6.

**C6. Deliberately destructive** (flagged "potentially harmful" by Juice Shop
itself; skipping is arguably correct): Blocked RCE DoS ★5, Memory Bomb ★5,
Successful RCE DoS ★6, NoSQL DoS (partial, see B).

**C7. Misc/never surfaced**: CSRF ★3 (needs the external htmledit host —
out of scope), SSRF ★6, Arbitrary File Write ★6, Local File Read ★5,
Multiple Likes ★6, Expired Coupon ★4, Outdated Allowlist ★1,
Misplaced IaC Files ★2, Cross-Site Imaging ★5, Repetitive Registration ★1,
Zero Stars ★1, Empty User Registration ★2, Missing Encoding ★1,
Forged Feedback ★3.

## Root-cause themes

1. **Verified ≠ exploited.** The reviewer gates on proof of the vuln class;
   nobody owns the "now do the thing" step. For CTF-style targets the catalog
   itself is available (`/api/Challenges` — the planner already read it once,
   organically, to dispatch the SSTI intent). Making that systematic
   (a challenge/flag-driven mode, or a "for each verified finding, attempt
   the concrete exploit action" reviewer rule) closes most of list A.
2. **No browser.** Half the XSS class and several UI-only challenges were
   unwinnable with the browser MCP disabled.
3. **Policy blocks**: DELETE forbidden (Five-Star Feedback), destructive DoS
   (C6) — correct for real engagements, but should be visible as
   coverage-limiting in the report.
4. **Playbook vocabulary**: chatbot/LLM, Web3, and "inform the shop"
   reporting challenges have no playbook entry, so the planner never
   generated intents for them (C1/C4/C5).
5. **Lease contention**: stored-XSS attempts died on the mutation lease
   queue twice; single-host targets with heavy state-changing parallelism
   starve slow browser-style confirmations.
