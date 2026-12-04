# ARTEX2 fork — design and roadmap

This document is the design baseline for the ARTEX fork (`retc0rn/ARTEX`). It records the six
workstreams, what upstream already provides, the seam each workstream builds on, and the order
of implementation. Section 2 (ingestion v2) is detailed to buildable level; the others are
architectural direction to be detailed when their turn comes.

Design invariants — every workstream must preserve these upstream properties:

1. **Prompt-injection hygiene.** Scanner output, BloodHound data, target responses and tool
   output are target/third-party-shaped. Only typed, validated fields influence scope, routing
   or agent instructions; free text stays Go-quoted and inert (the `bbot_ingest.go` /
   `scan_ingest.go` rule).
2. **Approval and scope gates stay in the path.** New execution routes (SSH profiles, MCP
   scanners) pass through `intercept` argv rules and the target gate like any other command.
3. **Findings keep receipts.** No finding without bound evidence; imported scanner results are
   leads until an agent verifies them (see §2.4).
4. **Fix forward.** Never edit a published migration in `db/migrations/`; add a new one.

---

## 1. Workstream overview

| # | Workstream | Upstream seam | Size |
|---|------------|---------------|------|
| WS1 | Scan-result ingestion v2 (Nessus, Burp, MobSF, BloodHound + analysis agent) | `agent/scan_ingest*.go`, `scanReaders` map, findings `verification_status` | Medium |
| WS2 | Reviewer agent in the engine loop | `server/engine.go` write-back → planner-wake boundary; retester precedent (`agent/retester.go`) | Medium |
| WS3 | SSH execution profiles (global + per-project) | `sandbox.Backend` interface (`sandbox/runner.go`), `agent.SandboxExecutor` | Large |
| WS4 | Project-level segregation | `companies`/`task_scope` model, per-task workspaces, S3 archive | Largest |
| WS5 | Assessment types (mobile, internal, wireless, …) | `skills/`, task schema, asset type vocabulary | Medium |
| WS6 | Deterministic scanner control plane (Burp/Nessus/MobSF via MCP) | `mcphttp/`, `server/mcpdiscover.go`, `mcp_servers` table | Small (config + adapters) |

Build order: **WS1 → WS2 → WS3**, with WS4 designed early (it touches the schema broadly) and
WS5/WS6 incremental alongside.

---

## 2. WS1 — Scan ingestion v2 (first buildable piece)

### 2.1 What exists

`ingest_scan_output` (`agent/scan_ingest_tool.go`) is an agent-callable tool with pluggable
readers (`scanReaders`): `nmap-xml`, `nuclei-jsonl`, `httpx-jsonl`, `ffuf-json`, plus the
dedicated BBOT event-graph parser. Files are opened confined to the run work root
(symlink/hardlink refusal, `..` refusal, 256 MiB cap). Output becomes `insert_assets` items +
`tool_output` facts + capped notable lists. **It deliberately creates no findings** — a scanner
match is not a finding (`scan_ingest.go`, addNuclei comment).

### 2.2 New readers

Add to `scanReaders`, each one typed struct + tests, following the nmap reader pattern:

| Reader | Format | Notes |
|--------|--------|-------|
| `nessus-xml` | `.nessus` v2 XML | ReportHost/ReportItem; typed: host, port, pluginID, severity, cvss; free text (plugin output, synopsis) quoted only |
| `burp-xml` | Burp site-map/issue export XML | typed: host, path, issue type, severity, confidence; request/response pairs base64 → evidence store candidates |
| `burp-json` | Burp Suite Enterprise / REST JSON | same mapping as burp-xml |
| `mobsf-json` | MobSF REST report JSON | typed: app package, findings by rule, severity; feeds `mobile_app` assets (WS5) |
| `bloodhound-json` | BloodHound CE / SharpHound JSON (users, computers, groups, sessions, ACL edges) | dedicated parser: typed nodes/edges into facts + assets (`ad_object` type, WS5); never feed raw query output to the model |

Reader selection: explicit `type` argument (as today) plus filename-sniffing fallback
(`.nessus` → nessus-xml, `bloodhound` zip → bloodhound-json).

### 2.3 Operator-initiated import API

Today ingestion is agent-initiated mid-run. A real engagement starts with a VA scan *before*
agents run. Add:

- `POST /api/tasks/{id}/imports` (multipart file + type) — uploads into the task workspace
  under `imports/`, runs the same deterministic parser server-side, returns counters
  (events / assets / facts / skipped / truncated) like the agent tool does.
- `GET /api/tasks/{id}/imports` — list prior imports with counters.
- Same confinement rules as `openScanOutput`; the upload path reuses the `chatupload.go`
  symlink-safe staging pattern.

### 2.4 Leads: imported findings without pretending they're verified

New concept between fact and finding:

- Scanner-reported vulnerabilities ingest as **leads**: a `finding` row with
  `verification_status='unverified'` (column already exists), a new `source` tag
  (`scanner:nessus`, `scanner:burp`, …), confidence mapped from the scanner's own
  severity/confidence, and the raw quoted excerpt attached.
- Leads appear in the UI filtered by source so operators can distinguish agent-verified
  findings from scanner claims.
- **Leads → intents:** the planner's coverage check gains a rule — an unverified lead on an
  in-scope asset spawns a *verification intent* ("reproduce lead #N on asset X, minimal
  conditions only"), prioritized by severity. This is the WS1↔WS2 bridge: the reviewer (WS2)
  gates the lead→finding promotion.
- Schema: one new migration — `findings.source TEXT NOT NULL DEFAULT 'agent'` +
  `findings.lead_payload JSONB` (scanner-native identifiers: plugin ID, issue type, path) +
  index on `(verification_status, source)`.

### 2.5 Import analyst agent

A specialized conversation role (precedent: `agent/retester.go` seeded prompt) seeded per
task when imports exist:

- Reads only the **deterministic parser output** (counters, notable lists, typed lead
  summaries) — never raw files.
- Produces a triage digest as `hint` nodes: dedup observations, prioritization rationale,
  suggested first verification intents, false-positive suspicions with reasons.
- BloodHound variant: instructed to reason over attack-path structure (shortest paths to
  DA-tier groups, kerberoastable accounts) from the typed edge facts.

### 2.6 File-level plan

```
agent/scan_ingest_nessus.go        + _test.go     nessus-xml reader
agent/scan_ingest_burp.go          + _test.go     burp-xml + burp-json readers
agent/scan_ingest_mobsf.go         + _test.go     mobsf-json reader
agent/scan_ingest_bloodhound.go    + _test.go     bloodhound-json parser
agent/scan_ingest_tool.go                        register readers, sniffing fallback
agent/scan_ingest.go                             lead emission path (shared)
agent/import_analyst.go                          seeded role prompt + wiring
server/imports.go                  + _test.go    upload/list API, staging confinement
server/routes (assembly.go)                      register /api/tasks/{id}/imports
db/migrations/0NN_findings_source_leads.sql      source + lead_payload + index
db/findings.go                                   source filter, lead insert path
web/src/...                                      import upload UI, lead filter chip
```

Tests mirror the existing style: golden scanner fixtures under `agent/testdata/`,
pg-backed tests for the API and lead→intent flow (`*_pg_test.go` convention).

### 2.7 Decisions (locked 2026-12-03)

1. **Lead→intent: planner rule.** The planner's coverage check spawns verification intents
   for unverified leads on in-scope assets; no one-shot triage button. The closed loop stays
   authoritative.
2. **BloodHound: full node/edge ingest, summarized and indexed.** Nodes/edges go into
   dedicated queryable tables (not a flood of facts), with a deterministic summary (counts by
   kind, high-value targets, shortest-path candidates) and indexes so agents query slices via
   a tool instead of loading the dataset. No arbitrary item cap for this parser; resource
   limits stay at the file-size and per-query level. (The generic 50k fact/asset cap remains
   for the other readers.)
3. **Burp evidence: attach at import time, indexed.** Request/response pairs are written to
   the evidence store during import, and indexed (host, path, issue type) so agents search
   evidence without replaying the export.

---

## 3. WS2 — Reviewer agent

### 3.1 Role and insertion point

New built-in agent key `reviewer` (seeded like goals/planner/worker, prompt editable via
`BuiltinPromptSeeds`). Insertion point: `server/engine.go runIntent`, after the worker's
terminal state is computed and **before** `SettleIntentClaim` + `NotifyDone` — the review
decides what the intent settles into:

- `accept` → settle as the worker earned (done/exhausted/blocked); apply per-finding verdicts.
- `redo(guidance)` → settle back to `open` with the guidance written into the intent payload
  (`review_guidance`, plus a `review_redos` counter, cap 2). The worker resumes its prior
  transcript on re-claim; the guidance rides in the rendered intent block. Cap reached →
  escalate instead.
- `escalate` → settle `paused` + operator-handoff activity (the `askOperatorActivity`
  precedent), so a human decides.

Chat-continuation runs (`runDetachedIntent`, worker name `chat`) are never reviewed — they
are already human-supervised.

### 3.2 Reviewer construction

`agent/reviewer.go`: a `Reviewer` (provider = `taskLLMRuntime{agentKey:"reviewer"}`, so a
stronger model can be bound per-role while workers run cheap). One-shot agentcore session,
**read-only tools only** (`review_node_detail`, `review_finding_detail`), plus the terminal
`submit_review` tool that captures the structured verdict. No Bash, no WebFetch, no writes —
the engine applies every state change.

Input is a deterministic **review packet** rendered in Go (never model-shaped): intent
payload, terminal state, write counts, this intent's facts/assets/findings with evidence
excerpts, and a bounded trace digest (last N activity summaries). All target-derived text is
data-envelope framed and Go-quoted per invariant 1.

`submit_review(verdict, reason, guidance, finding_verdicts[])` where each finding verdict is
`{finding_id, verdict: verified|needs_work|false_positive, note}`. On `accept` the engine
promotes explicitly-verified findings via the existing `db.SetFindingVerification`
(verified / unverified+note / false_positive); unmentioned findings stay unverified. A review
that ends without `submit_review`, or any reviewer LLM error, **fails open**: the intent
settles as earned, findings stay unverified, and an activity records the skipped gate.

### 3.3 Trigger policy and budget

Task setting `tasks.reviewer_mode` (migration 0033): `off` (default) | `on-failure` |
`always`. on-failure reviews when the run settled non-done, wrote zero nodes, or reported
findings (the finding gate); always reviews every pool-worker run. Reviewer usage counts
against the task budget via `BudgetLedger.Record` as the llmrec usage sink, and is tracked by
`BeginLLMCall`/`EndLLMCall` like planner/worker calls. Reviewer activities are emitted with
`Worker="reviewer"`, `Kind="review"` so the transcript shows verdicts inline.

### 3.4 File-level plan

```
agent/reviewer.go            + _test.go   Reviewer, packet renderer, submit_review capture
agent/promptcatalog.go                    reviewer seed in BuiltinPromptSeeds
db/migrations/0033_reviewer_mode.sql      tasks.reviewer_mode
db/tasks.go                               Task.ReviewerMode threading
db/review.go               + _test.go     packet queries (writes/findings by intent),
                                           ReopenIntentWithGuidance
server/engine_review.go    + _test.go     runIntent gate, redo/escalate, fail-open
server/task_llm.go                        reviewerRuntime + resolver wiring
server/dto.go, task update handler        reviewer_mode in task API
web/                                      task settings toggle
```

## 4. WS3 — SSH execution profiles

- **Backend seam:** implement `sandbox.Backend` (`sandbox/runner.go`: Exec/Kill/Delete/Ping/
  WorkerCount/Recover) as `SSHBackend` in the runner. `ExecRequest` (argv/workdir/env/timeout)
  maps directly onto an SSH session.
- **Profile model** (two scopes, matching Mitchell's workflow):
  - *Global profiles* — external Kali VM (static public IP), GPU hashcat server, Mac+iPhone
    mobile rig; each optionally with an upstream HTTP proxy (the Squid egress) injected via
    `ExecRequest.Env`.
  - *Project profiles* — per-client internal VMs, several per project; bound to assessment
    types at project setup (external → kali-external, internal → client VM, …).
- **Routing:** default profile per assessment type (WS5 field), argv-prefix overrides
  (`hashcat` → gpu profile), per-intent override from the planner with operator approval.
- **Audit/logging gap (the hard part):** SSH execution bypasses the MITM proxy, so traffic
  evidence isn't captured automatically. Design: per-profile policy — (a) route remote egress
  through the Squid/egress proxy where possible, (b) capture a full SSH transcript
  (stdin/stdout/stderr + timing) into the activity log regardless, (c) mark findings from
  unproxied profiles with an evidence-coverage flag so reports are honest about what's traced.

## 5. WS4 — Project segregation

- New `projects` entity above tasks: owns scope defaults, execution-profile bindings, reports,
  artifact root (`data/projects/<slug>/` with task workspaces beneath).
- Decide early: per-project asset-graph namespace vs. global graph with project filters
  (schema-wide decision; namespace is safer for client confidentiality).
- UI: project switcher; all task/traffic/report views scoped to the active project.

## 6. WS5 — Assessment types

- `tasks.assessment_type` (webapp | external | internal | mobile | wireless | …) driving:
  goal-decomposition template, activated skill subset, reviewer strictness defaults, and the
  WS3 default execution profile.
- Asset vocabulary extensions (`mobile_app`, `ssid`, `ad_object`) via migration; coverage
  graph learns per-type coverage rules.

## 7. WS6 — Scanner control plane

- Thin MCP adapter servers in front of Burp (Montoya/REST), Nessus (REST), MobSF (REST);
  registered in System → MCP, health-tracked by the existing `mcp_health` machinery.
- No core changes; deliver as a separate small repo per adapter plus docs.
