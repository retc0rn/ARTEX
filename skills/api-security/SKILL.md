---
name: api-security
description: "Invoke this skill when the task is authorized offensive testing of a REST, GraphQL, WebSocket, or SOAP API beyond recon: authentication and authorization flaws (BOLA, IDOR, BFLA), JWT and OAuth weaknesses, GraphQL-specific abuse, input validation, business logic, rate-limit trust confusion, and excessive data exposure."
---

# API Security Testing (REST, GraphQL, WebSocket, SOAP)

This is the hunting counterpart of api-recon. api-recon maps the API surface and stops; this skill attacks the mapped surface under an authorized engagement. The standing finding quality gates and the adversarial gate in your system prompt apply throughout, and an access-control finding only exists once a second account or role has proven the boundary is real.

Attribution: adapted from the `api-security` playbook of [zhaoxuya520/reverse-skill](https://github.com/zhaoxuya520/reverse-skill) (MIT License).

## Boundaries

- Rate-limit and load tests only within the engagement's written impact budget. Most bounty programs forbid denial of service outright; volume that degrades the service for other users is out of bounds. Race-condition tests use a handful of concurrent requests, never load tools.
- Do not exfiltrate real user data to prove a BOLA. One record you are authorized to touch, or your own second account, is sufficient evidence.
- Destructive payloads (deletion, mass assignment on write endpoints) only against accounts and resources created for the test.
- Every confirmed finding needs a replayable artifact: the exact request, the exact response, and the authorization context that produced it.

## Phase checklists

### Phase 1: discovery (handoff from api-recon)

- Spec sources: `/swagger.json`, `/openapi.json`, `/api-docs`, `/graphql`, JS bundles, robots.txt.
- Undocumented path brute force: ffuf or kiterunner with API wordlists.
- GraphQL introspection, three tiers: the full introspection query; a trimmed query if the full one is blocked; minimal `__schema { types { name } }` as the last probe.

### Phase 2: authentication

JWT (jwt_tool or manual):

- [ ] `alg: none`: header rewritten, signature stripped.
- [ ] key confusion: RS256 public key accepted as an HS256 secret.
- [ ] weak HMAC secret: dictionary attack (`jwt_tool -C -d wordlist.txt`).
- [ ] expired or tampered claims: `exp`, `iat`, `sub`, `role`.
- [ ] `kid` injection: path traversal inside the key id.

OAuth 2.0:

- [ ] `redirect_uri` manipulation leading to authorization-code theft.
- [ ] missing `state` (CSRF on the authorization flow).
- [ ] token leakage via `Referer` or platform logs.
- [ ] missing PKCE on public clients.

GraphQL auth:

- [ ] mutation reachable through GET (CSRF).
- [ ] batched queries bypassing per-operation authorization.

### Phase 3: authorization (BOLA / IDOR / BFLA)

BOLA, object level:

- [ ] enumerate numeric ids: `/user/1` to `/user/2`.
- [ ] enumerate UUIDs harvested from other responses.
- [ ] substitute usernames or emails in paths and bodies.
- [ ] two-session replay: user A's session requesting user B's objects (Burp Autorize or a manual response diff).

BFLA, function level:

- [ ] standard user calling admin endpoints.
- [ ] HTTP method swap: GET to PUT, PATCH, DELETE.
- [ ] version downgrade: `/v2/admin` to `/v1/admin`.
- [ ] batch-operation injection: append an admin id to the bulk body.

### Phase 4: GraphQL-specific

- [ ] introspection exposing schema details it should hide.
- [ ] alias overload (dozens of aliases in one query) and batched queries as compute amplification, within the impact budget.
- [ ] field-suggestion error messages leaking schema names.
- [ ] GraphiQL or a playground exposed unauthenticated.
- [ ] deep nesting as a resource-exhaustion vector, within the impact budget.
- [ ] trace or debug mode returning metadata.

### Phase 5: REST input validation

- [ ] HTTP method swap on every endpoint.
- [ ] SSRF through URL-taking parameters (webhooks, avatar imports, fetchers).
- [ ] HTTP parameter pollution: `?role=user&role=admin`.
- [ ] mass assignment: `is_admin: true` added to request bodies.

#### 5a: injection-position matrix (applies to every injection class)

Path segments, query params, header values, and each body field are separate injection points with separate server-side handling — a payload rejected in one position may execute in another. Sweep all positions before recording a negative. When a payload shape is rejected (`Unrecognized operator`, 400, silent ignore), rotate through the fallback table before moving on:

| Rejected | Try next |
|---|---|
| NoSQL operator rejected in an update body (`PATCH`/`PUT`) | same operator on the read counterpart (`GET` list/detail); JS function injection in path segments, e.g. `/rest/products/sleep(2000)/reviews`, timed against a baseline |
| XML entity ignored in a JSON body | resend as `application/xml` and `text/xml`; multipart upload with `.xml` filename; XML nested inside a ZIP |
| template expression returned verbatim in the API response | the value may evaluate where it is rendered (server page, email, PDF, export) — plant it, then fetch every rendering context of that field |
| payload works but nothing visible changes | re-read the success oracle / state endpoint after the attempt — exploits can land without response-body evidence |

#### 5b: NoSQL injection

- [ ] operator injection in every JSON body field: `{"$gt":""}`, `{"$ne":null}`, `{"$regex":".*"}`, `{"$exists":true}`.
- [ ] read/write split: operators rejected on update paths may be accepted on query/find paths — test both directions of the same resource.
- [ ] path-segment injection: `/resource/<payload>/sub` with `sleep(N)` or quote-break expressions; confirm with a timing baseline, never at volume (see Boundaries).
- [ ] `$where` data-return probes on order/search/list endpoints, both as JSON value and concatenated into string literals.
- [ ] a confirmed operator-injection channel is not fully explored until read, write, and timing variants have each been tried.

#### 5c: SSTI (server-side template injection)

Detection matrix — plant one expression per engine on every stored or reflected string field (username / display-name / profile fields first, then comments, reviews, feedback, order metadata):

| Payload | Renders as | Engine |
|---|---|---|
| `{{7*7}}` | `49` | Jinja2, Twig (Angular also evaluates this client-side — not SSTI) |
| `#{7*7}` | `49` | Pug/Jade |
| `<%=7*7%>` | `49` | EJS, ERB |
| `${7*7}` | `49` | FreeMarker, Velocity, Spring EL |
| `*{7*7}` | `49` | Thymeleaf |

- [ ] a verbatim API response does NOT rule SSTI out: evaluation happens where the value is rendered. Plant, then fetch every rendering context (profile pages, emails, exports, error pages).
- [ ] fingerprint server-rendered pages before concluding the host is a pure SPA (api-recon Phase 1c).
- [ ] on confirmation, escalate per engine (Pug: `#{global.process.mainModule.require('child_process').exec(...)}`; Jinja2: `{{ self.__init__.__globals__ }}` traversal) only within the written impact budget.

#### 5d: XXE and content-type tampering

- [ ] Content-Type tampering: JSON to XML to multipart on every body-accepting endpoint.
- [ ] where XML parses: plain entity, file entity (`file:///etc/passwd`, `file:///c:/windows/system.ini`), parameter entities, XInclude, error-based exfil.
- [ ] upload variants: `.xml` filename, XML inside ZIP, case/MIME confusion (`xxe.xml.pdf`, `Application/XML`).
- [ ] container awareness first: apps that detect container runtimes may stub out XML parsing entirely (hard 410/501 "deprecated" responses despite XXE functionality existing in source). Probe with malformed non-entity XML; if the parser never runs by design, record an environment-blocked fact (`source=target_response`) and stop re-tasking the class.

### Phase 6: business logic and differential testing

- [ ] diff v1 against v2 of the same API: status-code changes, removed fields, latency regressions.
- [ ] role matrix: admin, user, readonly through the same workflow.
- [ ] coupon, credit, and price manipulation on test accounts.
- [ ] TOCTOU races with a few concurrent requests.

### Phase 7: WebSocket

- [ ] endpoint discovery (upgrade handshakes).
- [ ] message injection, prototype pollution through frames.
- [ ] oversized-message handling.
- [ ] type confusion in frame payloads.
- [ ] cross-site WebSocket hijacking (CSWH).

### Phase 8: rate-limit trust confusion

- [ ] header spoofing: `X-Forwarded-For`, `X-Real-IP`, reported as a trust-boundary finding, never scaled into volume.
- [ ] path variants: `/api/`, `/api`, `/Api/`, `/API/` bypassing a path-keyed limiter.
- [ ] the finding is the bypass mechanism itself; do not demonstrate it under load.

### Phase 9: data exposure

- [ ] response fields beyond what the UI renders (diff the API response against the page).
- [ ] pagination enumeration: `?page=1&limit=10000`.
- [ ] error messages leaking stack traces, internal paths, or SQL.
- [ ] GraphQL nested traversal reaching unauthorized data.
- [ ] spec files exposing internal endpoints.

### Phase 10: regression handoff

- [ ] persist every confirmed finding as a replayable request (curl command or HAR artifact) so retests and the reporter can re-verify.
- [ ] mark which findings are safe to re-run and which are one-shot (nonce or state dependent).

## Tools

| Tool | Use | Notes |
|---|---|---|
| curl + jq | request replay and diffing | always available |
| jwt_tool | JWT attack automation | pip-installable; verify before use |
| ffuf, kiterunner | endpoint brute force | verify container availability |
| Burp Autorize, AuthMatrix | two-session authorization diffing | only where a Burp instance exists |

The upstream playbook also names Vespasian, Entropy, Escape DAST, FireTail, and api.sh; treat those as references until verified in this environment, and prefer the manual checklists over unverified tooling.

## Completion self-check

- [ ] every executed phase produced artifacts (requests, responses, diffs) in the work dir.
- [ ] each access-control finding was confirmed with a second session or role.
- [ ] injection negatives name the positions swept (path / query / body field) and the fallbacks tried.
- [ ] stored payloads were checked in their rendering context, not just the API response.
- [ ] nothing in the report relies on a tool or output you did not actually run.
