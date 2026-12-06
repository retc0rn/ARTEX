# ARTEX2 fork — design and roadmap

This document is the design baseline for the ARTEX fork (`retc0rn/ARTEX`). It records the six
workstreams, what upstream already provides, the seam each workstream builds on, and the order
of implementation. All sections are detailed to buildable level.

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

Goal: let agents run commands on remote machines (external Kali VM, GPU hashcat box,
per-client internal VMs, Mac+iPhone rig) instead of the local worker container, with
profile routing, full transcripts, and honest evidence-coverage flags.

### 4.1 Seam (verified against the tree)

Exec path today: tool call → `agent.ExecInSandbox` (`agent/sandbox.go`) →
`SandboxExecutor.Runner` (interface `agent.SandboxRunner`, one method
`Exec(ctx, taskID, sandbox.ExecRequest)`) → `*sandbox.Client` → HTTP → artex-runner →
`sandbox.Backend` (docker/kubernetes). Kill/Delete/Health ride `server.SandboxClient`.

WS3 inserts a **routing SandboxRunner in the panel** — no artex-runner changes, no
worker image changes:

```
agent.ExecInSandbox
  └─ ProfileRouter (implements agent.SandboxRunner + Kill/Delete/Health)
       ├─ resolve(taskID, argv) → profile
       │    ├─ profile.kind == ssh  → SSHRunner.Exec (x/crypto/ssh, in-panel)
       │    └─ profile.kind == local → default *sandbox.Client (today's path)
       └─ Kill/Delete fan out to every runner that has state for taskID
```

`golang.org/x/crypto v0.59.0` is already in go.mod; SFTP adds `github.com/pkg/sftp`.

### 4.2 Profile model

`exec_profiles` table (migration 0034):

| column | notes |
| --- | --- |
| id, name | unique name shown in UI (`kali-external`, `gpu-hashcat`, `client-a-vm`) |
| kind | `ssh` now; `local` reserved for the default runner pseudo-profile |
| host, port, user | SSH endpoint |
| auth_kind | `key` (private key stored AES-GCM under data dir, like other secrets) or `password` (same store) |
| host_key | pinned SSH host public key (TOFU on first connect, then enforced) |
| remote_root | remote workspace root, e.g. `/opt/artex/tasks` |
| upstream_proxy | optional `http://squid:3128` injected as HTTP(S)_PROXY env on every exec |
| concurrency | max simultaneous exec sessions (WorkerCount semantics) |
| enabled | disabled profile fails closed at resolve time |
| created_at / updated_at | |

Task binding: `tasks.exec_profile_id` (NULL = default local runner). Project-level
per-assessment-type bindings land with WS4/WS5; until then the task field + global
argv rules carry the workflow.

### 4.3 Routing rules (resolution order, first hit wins)

1. **Per-intent override** — `intents.payload.exec_profile` set by the planner via a
   `route_exec_profile` tool call; requires operator approval (activity ask) when it
   differs from the task binding. (Locked: planner-driven routing rule.)
2. **Task binding** — `tasks.exec_profile_id`.
3. **Global argv-prefix rules** — `exec_route_rules` table (prefix → profile_id);
   seeded example `hashcat` → GPU profile. Longest-prefix match on argv[0] basename.
4. **Default** — the configured artex-runner client (today's behavior).

Resolution failures (profile disabled, SSH down) fail closed: the tool call errors
and `OnUnavailable` pauses the task, same as runner-unavailable today.

### 4.4 SSHRunner

- One `ssh.Client` per profile with keepalive + reconnect; per-exec `ssh.Session`.
- argv → safely quoted `sh -c` line (single-quote escaping); Workdir maps under
  `remote_root/<taskID>/…` (never escapes the root); Env merged after
  `sandbox.FilterPanelEnv`, then profile env (upstream proxy) appended.
- stdout/stderr capped at `sandbox.MaxOutputBytes` per stream; exit code, duration,
  and timeout mapped onto `sandbox.ExecResponse` so agents see zero difference.
- Kill(taskID): close all live sessions of the task (remote process group gets
  SIGHUP; shell started with `setsid`-style group so children die too).
- Delete(taskID): `rm -rf remote_root/<taskID>`.
- Concurrency: per-profile semaphore; excess calls block until a slot frees
  (matches docker WorkerCount behavior).
- Host key: pinned; mismatch = hard error, never auto-accept.

### 4.5 Workspace sync

Remote hosts don't share the panel task dir. Sync policy (per profile):

- **push-on-first-exec**: SFTP mirror of the task workspace (cap 256 MiB, skip
  `traffic/` and `.git`) to `remote_root/<taskID>/` before the first exec of a run.
- **pull-after-exec**: pull changed files back so evidence lands in the panel task
  workspace (same cap, same skips).
- Explicit `sync_workspace` agent tool for large one-off transfers (wordlists TO the
  GPU box, loot FROM the Kali box).

### 4.6 Evidence, logging, honesty

- Every SSH exec writes a transcript record (argv, env keys, timing, stdout/stderr
  hash + truncated body) into the task activity log — the MITM proxy never sees this
  traffic, so the transcript is the audit trail.
- Findings recorded from an intent that ran any unproxied SSH exec get
  `evidence_coverage='transcript-only'` (vs. proxied runs) so reports state what's
  traced; where a profile has an upstream Squid, the proxy log remains the network
  evidence and the flag stays clean.
- SSH secrets never enter prompts/activity: auth material stays in the secret store;
  transcripts scrub env values.

### 4.7 API + UI

- `GET/POST /api/exec-profiles`, `PATCH/DELETE /api/exec-profiles/{id}`,
  `POST /api/exec-profiles/{id}/test` (SSH ping + remote `uname -a`).
- System settings: profile list + editor (name, host, user, key upload, proxy,
  concurrency, enabled), test button with latency + remote uname.
- Task creation + task overview: execution profile select (default / a profile).
- Global argv rules editor (simple table: prefix → profile).

### 4.8 File-level plan

```
db/migrations/0034_exec_profiles.sql     exec_profiles, exec_route_rules,
                                         tasks.exec_profile_id
db/exec_profiles.go       + _test.go     CRUD + routing queries
agent/ssh_runner.go       + _test.go     SSHRunner (session lifecycle, caps, kill)
agent/exec_router.go      + _test.go     ProfileRouter + resolution order
agent/ssh_sync.go         + _test.go     SFTP push/pull + sync_workspace tool
server/exec_profiles.go   + _test.go     REST API + test endpoint + secret store
server/sandbox.go                        install ProfileRouter as SandboxRunner
cmd/artex/main.go                        wire router behind WithSandbox
web/                                     settings page section + task selects
```

### 4.9 Decisions (locked 2026-12-04)

- Auth: key and password both supported; both live in the existing secret store,
  never written to prompts, transcripts, or activity logs.
- Workspace sync: push-on-first-exec + pull-after-exec with 256 MiB caps
  (`traffic/`, `.git` excluded) + explicit `sync_workspace` tool for big transfers.
- Planner per-intent override requires operator approval when it differs from the
  task binding. (locked 2026-12-03)
- Host keys: TOFU on first connect (shown in UI for verification), strict pin
  afterwards; mismatch is a hard error.

## 5. WS4 — Project segregation

Goal: one engagement = one **project**. Projects group tasks, own scope defaults and
execution-profile defaults, and give the UI a hard context switch so client data from one
engagement never surfaces inside another. Reporting later rolls up per project.

### 5.1 Current scoping model (verified against the tree)

- `companies` + `company_scope`: the global client registry. `assets.company_id` is
  attributed from company scope rules (domain → IP/CIDR → ICP precedence) or set
  explicitly (`recomputeAttributionTx`, `db/companies.go`). Scope mutations serialize on
  advisory lock `7337741003`.
- `tasks`: top-level work unit, 1:1 with `explorations`. Already carries a singular
  `tasks.company_id` (FK, ON DELETE SET NULL) **plus** multi-company association via
  `task_scope(kind='company')` (`insertTaskCompanies` copies the company inventory into
  `task_asset_links` at creation).
- `findings.task_id` is nullable; the global findings list filters by company through a
  `task_scope` join. `traffic_evidence_snapshots` are global rows referenced from findings
  (`finding_traffic_bindings`); raw traffic blobs live under the traffic archive dir.
- Disk: task workspaces at `<dataDir>/tasks/<taskID>/` (`taskSandboxRunInfo`,
  `server/sandbox.go:95`); scan imports stage under `<taskDir>/main/imports/`; the
  workspace file manager (`server/workspace.go`) serves over workDir; cold archives go to
  `data/archives/tasks` (+ optional S3 via `archivestore/`).
- Reports (`report/`) render per task from the exploration graph; no cross-task rollup
  exists yet.
- Web: sidebar entries in `web/src/navigation/sidebar/sidebar-items.ts`; client-side
  persistence in `web/src/stores/preferences/`; task surfaces under
  `app/(main)/function/{tasks,findings,assets,traffic,workspace}`.

### 5.2 Project model

`projects` table (migration 0035):

| column | notes |
| --- | --- |
| id, name | `nkey` unique normalized name (same pattern as companies) |
| slug | filesystem-safe, unique; used for the artifact root |
| company_id | nullable FK → companies (ON DELETE SET NULL); the client this engagement belongs to |
| description | free text, operator-only |
| default_exec_profile_id | nullable FK → exec_profiles (ON DELETE SET NULL); new tasks inherit it (WS3 binding stays overridable per task) |
| artifact_root | optional override directory for report/export output; empty = `<workspace_dir>/exports/` |
| workspace_dir | relative workspace root under the data dir, `projects/<client-slug>/<slug>`, frozen at creation so renames never move data underneath a running engagement |
| status | `active` / `archived`; archived projects are read-only in the UI and hidden from the switcher default |
| created_at / updated_at | |

`tasks.project_id` (nullable FK → projects, ON DELETE SET NULL) + index
`(project_id, created_at DESC) WHERE deleted_at IS NULL`. NULL = unassigned ("No project"
group in the UI); a task can be moved between projects with PATCH. Per-assessment-type
profile bindings (external → Kali, internal → client VM) land with WS5 on top of this —
for WS4 the single project default + the WS3 task binding + argv rules carry the workflow.

### 5.3 Segregation semantics

- **Grouping, not multi-tenancy.** One ARTEX instance is one operator/team; projects are an
  organizational and contamination boundary, not an ACL. The global `assets`/`companies`
  attribution engine is unchanged — cross-client mixing is already prevented there by
  company scope ownership, and namespacing that engine per project would fork
  `recomputeAttributionTx`, `ResolveCompany`, asset DSL and intercept matching for no
  real-world gain.
- **Everything the operator sees is project-scoped.** Task list, dashboard, findings,
  traffic, imports and workspace views filter to the active project; an explicit "All
  projects" view remains for cross-engagement search. Server side, list endpoints gain a
  `project_id` filter param; no existing response shape changes.
- **Task creation inherits the project context.** Creating a task inside a project sets
  `project_id`, inherits `company_id` (both the singular field and the
  `task_scope(kind='company')` association, operator-approved because the operator set up
  the project), and defaults `exec_profile_id` from the project when the task doesn't name
  one explicitly.
- **Findings/traffic/report queries scope through the task.** Findings already carry
  `task_id`; project filtering is a join through `tasks.project_id` — no schema change on
  findings, traffic or evidence tables.
- **Disk layout nests under the project.** Task workspaces live at
  `data/projects/<client-slug>/<project-slug>/tasks/<id>/`, where client-slug derives from
  the project's company (projects without a company use `_no-client`). The resolved root is
  stored on the project row (`projects.workspace_dir`) at creation so a later company
  rename or re-link never silently moves data; moving a task between projects physically
  moves its workspace (task must be stopped; see §5.6). Unassigned tasks keep the legacy
  flat `data/tasks/<id>/`. Project-level outputs (report bundles, exports) go to
  `artifact_root` (empty = `<workspace_dir>/exports/`).

### 5.4 API + UI

- `GET/POST /api/projects`, `GET/PATCH/DELETE /api/projects/{id}`. Delete is blocked while
  tasks reference the project unless `?detach=true` (sets their `project_id` NULL).
- `GET /api/tasks?project_id=` filter; task create/PATCH accept `project_id`;
  `GET /api/projects/{id}/summary` (task counts by status, finding counts by severity) for
  the project header.
- Web: project switcher in the sidebar header (persisted in the preferences store);
  `function/projects` list + detail page (scope/company, default exec profile, artifact
  root, task list, archive action); new-task dialog defaults to the active project;
  dashboard and function pages show an active-project badge.

### 5.5 File-level plan

```
db/migrations/0035_projects.sql          projects table, tasks.project_id + index
db/projects.go            + _test.go     CRUD, nkey/slug validation, summary query
db/tasks.go                              project_id threading, create-time inheritance
server/projects.go        + _test.go     REST API + detach semantics
server/taskdir.go         + _test.go     taskDataDir resolver (project-nested vs flat),
                                         workspace move on project change
server/sandbox.go, engine.go, manager.go, finding_retest_sandbox.go,
  ask_operator.go, task_archive_package.go, workspace.go,
  agent/chat.go, agent/worker.go           route every task-workspace path through
                                           the resolver
server/tasks (handlers)                  project_id filter + create/patch wiring
web/src/stores/preferences               activeProjectId persistence
web/src/navigation/sidebar               project switcher
web/src/app/(main)/function/projects/    list + detail pages
web/src/app/(main)/function/tasks/       project filter + new-task default
```

### 5.6 Decisions (locked 2026-12-04)

1. **Asset graph: global + project filters.** Projects group tasks; the companies/assets
   attribution engine is unchanged. Cross-client isolation stays a company-scope property;
   segregation is enforced at the view/report layer through `tasks.project_id`. A client
   can have many projects (`projects.company_id` is 1:N from companies), so project
   filtering is always by `project_id` and never inferred from company — findings, traffic
   and asset views treat company and project as independent filter dimensions.
2. **Existing tasks: unassigned.** `tasks.project_id` backfills NULL; the UI groups them
   under "No project" and they can be moved with PATCH. No invented default project.
3. **Project default exec profile ships now.** `projects.default_exec_profile_id` applies
   at task creation when the task doesn't name one; WS3 task bindings, per-intent routing
   and argv rules still take precedence in that order. Per-assessment-type bindings are
   WS5's job.
4. **Disk layout nests under `projects/<client-slug>/<slug>/tasks/<id>/`.** The client
   level comes from the project's company (`_no-client` when unset). The resolved relative
   root is frozen into `projects.workspace_dir` at creation. All task-workspace path
   construction routes through one resolver (`server.taskDataDir`): sandbox RunInfo,
   engine kill sweep, SSH sync roots, finding-retest sandbox, chat uploads, imports
   staging, archives and the workspace file manager. Moving a task to a different project
   (or assigning an unassigned task) requires the task stopped, then moves the directory
   and updates the row in one API call; unassigning moves it back to `data/tasks/<id>/`.
   SSH remotes are unaffected (remote root keys on taskID, which never changes).

## 6. WS5 — Assessment types

### 6.1 What exists (verified against the tree)

- A task is a goal string + scope; there is no assessment-type concept. Goal
  decomposition runs `agent.DecomposeGoalsWithProvider` (server/goals.go:438) →
  `renderSystem("goals", goalsDefaultTmpl, GoalsVars{...})`. The built-in template
  (`agent/goals.go:21`) is webapp-flavored.
- Prompts: `renderSystem(agentKey, def, vars)` (agent/prompt.go:58) prefers the
  DB-seeded per-agentKey template (`agent_prompts`, global — **not per task**) over
  the built-in default, and callers append code-owned tails AFTER the render. That
  tail pattern is exactly where per-type guidance belongs: a DB-edited template can
  never suppress it, and an old seeded template missing a new template variable
  stays valid.
- Skills: filesystem registry per agent (server/assembly.go:50-64), filtered by the
  GLOBAL `agent_skill_visibility(agent_id, skill_name, enabled)` table
  (db/config.go). There is no per-task or per-type skill gating.
- Assets: `assets.type` CHECK is a fixed list
  ('root_domain','ip','subdomain','app','service','endpoint', schema.sql:43); the
  DSL type map mirrors it (db/asset_dsl.go:32). The row already carries
  mobile-flavored fields (bundle_id, app_name) under type 'app'.
- Reviewer: `tasks.reviewer_mode` (WS2, migration 0033): off | on-failure | always.
- Exec routing (WS3): per-intent payload → task binding (tasks.exec_profile_id) →
  argv rules → default. Task creation already inherits
  `projects.default_exec_profile_id` when the caller didn't pick one.

### 6.2 Model (migration 0036)

- `tasks.assessment_type TEXT NOT NULL DEFAULT 'webapp'` with a CHECK over the v1
  enum (see 6.6 for the locked list). Existing rows migrate to 'webapp' — that
  preserves today's behavior, which is webapp-shaped.
- `project_type_profiles(project_id BIGINT REFERENCES projects(id) ON DELETE
  CASCADE, assessment_type TEXT, exec_profile_id BIGINT REFERENCES
  exec_profiles(id) ON DELETE CASCADE, UNIQUE(project_id, assessment_type))` — the
  "configure the execution profile of each sub-assessment type at project setup"
  ask. Task creation resolves the exec profile as: explicit pick →
  project_type_profiles[task.assessment_type] → projects.default_exec_profile_id →
  none. This stacks with WS3's runtime resolution (per-intent payload and argv
  rules still win at run time; this is only the task's binding).
- `assets.type` CHECK extended with 'mobile_app', 'ssid', 'ad_object' (Postgres
  needs DROP CONSTRAINT + re-ADD; the DSL type map gains the same entries).

### 6.3 Behavior wiring

- **Goal decomposition**: `DecomposeGoalsWithProvider` gains an assessmentType
  param; after renderSystem it appends a code-owned per-type guidance block
  (`agent/assess_types.go`): what "done" means for the type, the asset vocabulary
  to register, the must-cover classes (e.g. internal → AD enumeration, lateral
  movement, privilege escalation, BloodHound data; mobile → static + dynamic +
  transport; wireless → SSID survey, handshake capture, rogue AP).
- **Planner / worker prompts**: a short type banner appended the same way, so
  lead-triage and intent phrasing stay type-aware mid-run.
- **Reviewer defaults**: task creation maps type → reviewer_mode ONLY when the
  caller left it unset (see 6.6). The reviewer prompt also gets the type banner so
  its coverage check is type-aware.
- **Skills**: new skill directories per type (e.g. `internal-pentest`,
  `mobile-assessment`, `wireless-assessment`) shipped in the managed skills dir —
  the workflow knowledge lives in SKILL.md as Mitchell wants. The type banner names
  the recommended skills for the task's type. Hard per-type tool gating is NOT in
  v1 (see 6.6).
- **Coverage**: the coverage ledger's risk-area vocabulary gains per-type rule sets
  in a follow-up; v1 only records the type and exposes it to the reviewer.

### 6.4 API + UI

- `createTaskReq.assessment_type`, `TaskDTO.assessment_type`, PATCH-able while the
  task is created/done/failed/timeout (same rule as the project move).
- `GET/PUT /api/projects/{id}/type-profiles` (map assessment_type →
  exec_profile_id).
- Task create sheet: type select (defaults to 'webapp'); task overview card shows
  the type; project edit dialog gets a per-type exec-profile editor.

### 6.5 File-level plan

- `db/migrations/0036_assessment_types.sql`; `db/tasks.go` (column, options,
  patch, validation); `db/projects.go` (type-profile CRUD); `db/assets.go` /
  `db/asset_dsl.go` (new types); `db/task_archives_restore.go` (carry
  assessment_type; FK-guard warning for the new table not needed — profiles live
  under projects).
- `agent/assess_types.go` (type registry: enum, guidance blocks, reviewer-mode
  defaults); `agent/goals.go` + `server/goals.go` (pass the type through);
  planner/worker/reviewer prompt tails.
- `server/server.go` (create/patch/DTO), `server/projects.go` (type-profile
  endpoint); `server/exec_router.go` (creation-time resolution only).
- Web: create-task sheet, task overview, project dialog; `types.ts` / `api.ts`.

### 6.6 Decisions (locked 2026-12-04)

1. v1 enum: webapp, api, external, internal, mobile, wireless, generic — fixed
   CHECK constraint (like reviewer_mode); existing rows migrate to 'webapp'.
2. Skills: prompt-level guidance + new per-type skill directories; NO hard
   per-type tool gating in v1.
3. Reviewer defaults: task creation maps internal/external → on-failure,
   everything else → off; applies only when the caller left reviewer_mode unset,
   always overridable per task.
4. Per-type guidance blocks are code-owned constants (`agent/assess_types.go`)
   appended after the prompt render; never DB-seeded.

## 7. WS6 — Scanner control plane

Goal: let agents drive deterministic scanners (Nessus, Burp, MobSF, nuclei) through a small,
stable tool surface, with results landing in the task workspace and flowing through the
WS1 ingestion machinery — coverage without spending tokens on what a scanner does better.

### 7.1 What exists (verified against the tree)

- MCP registry: `mcp_servers` table (schema.sql:883) — name, transport CHECK
  (`stdio`|`http`|`sse`), command/args/env for stdio (env carries secrets), url for
  http/sse, enabled, insecure, timeout_seconds, plus health columns
  (last_connect_at/ok/err). REST CRUD lives in db/config.go; registered servers appear
  in System → MCP and are health-tracked.
- Visibility: per-agent visibility (`AgentVisible(agentID, "mcp")`) plus skill gating —
  a server named in any visible skill's `mcps:` frontmatter is deferred and locked until
  that skill loads (server/assembly.go:74-88). This is exactly the delivery mechanism for
  scanner tooling: adapter tools only appear when the agent loads the scanner skill.
- Ingestion is done (WS1): `ingest_scan_output` + the imports API turn nessus-xml /
  burp-xml|json / mobsf-json files into assets, facts and unverified leads. WS6 only has
  to get those files into the task workspace — nothing new is needed downstream.

### 7.2 Architecture

```
worker/planner
  └─ MCP tools (skill-gated by the scanner-bridge skill)
       └─ scanner adapter (thin MCP server, separate process or host)
            └─ scanner REST API (Nessus :8834, burp-rest-api :8090, MobSF :8000)
```

- Adapters are **thin MCP servers**, one per scanner, translating a small stable tool
  surface onto the scanner's native REST API. No ARTEX core changes; an adapter is
  registered in System → MCP like any other server and is health-tracked there.
- **Transport**: `http` preferred — the scanner usually lives on another host (the Kali
  VM, the Nessus box) and the adapter can sit next to it; `stdio` remains supported for
  same-host deployments.
- **Credentials**: scanner URL + API key are adapter-side configuration. For stdio
  deployments they ride `mcp_servers.env` (the existing secret-carrying column); for
  http deployments they live in the adapter's own env and never touch ARTEX. Adapters
  never receive ARTEX API credentials and never call back into ARTEX.
- **Delivery pattern**: worker calls `start_scan` → polls `scan_status` →
  `fetch_results` → the raw report lands in the task workspace → worker calls WS1
  `ingest_scan_output` (or the operator uses the Imports tab). Leads stay `unverified`;
  the planner sweep + reviewer loop (WS1/WS2) takes it from there.
- **fetch_results two modes**: when the adapter shares a filesystem with the worker
  (stdio or same-host http), it writes the report to a worker-supplied `dest_path`
  directly; otherwise it returns the report body (base64, chunked past a size
  threshold) and the worker writes the file itself.
- **Evidence preservation**: the scanner's raw output is always saved verbatim first —
  adapters never filter, summarize or truncate what the scanner produced. Any filtering
  (e.g. the Burp host filter) is a *derived view* written alongside the raw file, never
  a reason to drop data.

### 7.3 Common tool surface

Same tool names across adapters where the scanner supports them:

| tool | semantics |
| --- | --- |
| `adapter_info` | scanner version, license/edition, export capability |
| `list_scans` | recent scans with handles, states, targets |
| `start_scan(...)` | launch; returns a scan handle; scanner-specific spec args |
| `scan_status(handle)` | state + progress |
| `stop_scan(handle)` | cancel/abort |
| `fetch_results(handle, format, dest_path?)` | raw report into the workspace |

Launch is side-effecting: the scanner-bridge skill instructs agents to confirm the
target is in scope before calling `start_scan`, and MCP tool calls pass through the
same approval surface as other agent tools (invariant 2).

### 7.4 Per-scanner specifics

**nessus-mcp** — Nessus 10.x REST (`:8834`): `POST /scans` launch, `GET /scans/{id}`
status, `POST /scans/{id}/export` → poll → download `.nessus` v2 XML → WS1 `nessus-xml`
reader. Extra tools: `list_policies` / `list_templates` so an agent can pick a scan
policy. **Trial/Essentials fallback**: export is license-gated; when the export endpoint
is refused, the adapter reconstructs a `.nessus`-shaped document from the read
endpoints (`GET /scans/{id}`, `/scans/{id}/hosts/{h}`, `/hosts/{h}/plugins/{p}`) — the
approach `setuidloot/nessus-export` (MIT) is verified to use against Nessus 10.12.1 —
so a trial license still yields ingestible output.

**burp-mcp** — Burp Suite Pro. Control-path options (decision pending, §7.7): (a) the
community `burp-rest-api` shim (archived but reported working with 2025.x, headless,
REST on :8090) — fastest to v1; (b) a Montoya extension exposing the same surface
in-process — the modern, maintained route; (c) Burp Suite DAST (Enterprise) GraphQL —
a different product, only if that is the deployment. Either way the adapter emits Burp
XML/JSON site map + issues → WS1 `burp-xml`/`burp-json` readers. `fetch_results`
supports an optional **host filter** (Mitchell's ask): the filtered export is written
alongside the full one, and the full raw export is always preserved. v1 covers
scan/status/stop/results; proxy-history pull is a v2 candidate.

**mobsf-mcp** — MobSF REST v1 (`:8000`, `Authorization` API key): `POST /api/v1/upload`
(multipart; the adapter takes a workspace file path and streams it), `/api/v1/scan`,
`/api/v1/report_json` → WS1 `mobsf-json` reader; `/api/v1/scans` backs `list_scans`;
`download_pdf` kept as a raw evidence attachment. v1 is static analysis only; the
dynamic endpoints (`dynamic/start_analysis`, `android/adb_command`, `frida/*`) are a v2
candidate aligned with the mobile-assessment skill.

**nuclei-mcp** — nuclei is a CLI, not a daemon, so this adapter owns the processes
instead of wrapping a REST API: `start_scan` spawns nuclei with a targets list file
(`-l`, `-jsonl -o`, `-rl`, `-duc`, `-silent`; `-t`/`-tags`/`-s` as given) and
`scan_status` polls the process plus the JSONL so far (result + severity counts).
`fetch_results` delivers the raw JSONL verbatim → WS1 `nuclei-jsonl` reader; a stopped
scan still delivers its partial output (`partial: true`) — evidence is never dropped.
`include_rr` turns on nuclei's `-irr`: each result then carries its raw request/response
pair, which the `nuclei-jsonl` reader streams into the traffic store as evidence
(deduped within the file, oversized messages keep their head and count as truncated)
alongside the typed `ip`/`timestamp`/`curl-command` detail fields. `NUCLEI_EXTRA_FLAGS`
(e.g. `-proxy` for an upstream Squid) is appended to every scan, keeping the proxy
concern adapter-side like Burp's own upstream config. No credentials needed — nuclei
has none.

### 7.5 Agent-facing workflow

New managed skill `scanner-bridge` with `mcps: [nessus-mcp, burp-mcp, mobsf-mcp, nuclei-mcp]` so
adapter tools stay locked until the skill loads. The skill teaches the loop: check
`adapter_info` → confirm scope → `start_scan` → poll `scan_status` → `fetch_results`
into the task workspace → `ingest_scan_output` → leads stay unverified and flow through
the planner sweep and reviewer gate. The per-type guidance blocks (WS5) name the
relevant scanner per assessment type (external/internal → Nessus; webapp/api → Burp for
the proxied deep dive plus nuclei for template-based web coverage; mobile → MobSF), and
the planner's coverage check can propose a "run baseline scan" intent when an
assessment starts with no imports of the matching kind — subject to the
normal approval gates, never automatic.

### 7.6 Repo layout

Separate small repo per adapter (as sketched), each self-contained with its own README
(config, System → MCP registration snippet, health check):

```
retc0rn/nessus-mcp
retc0rn/burp-mcp
retc0rn/mobsf-mcp
retc0rn/nuclei-mcp
```

In this fork: `skills/scanner-bridge/SKILL.md`, this document, and a
`docs/fork/scanners.md` operator guide (deploy adapter → register → health check → run).

### 7.7 Decisions

- **locked**: Burp adapter targets the `burp-rest-api` shim first (headless REST on
  :8090, works with 2025.x); a Montoya extension is the v2 upgrade path
  (locked 2026-12-04).
- **locked**: adapters are implemented in Python with FastMCP — fastest to write for
  REST wrappers, ubiquitous on pentest boxes (locked 2026-12-04).
- **locked**: separate small repo per adapter under the `retc0rn` account
  (locked 2026-12-04).
- **locked**: raw scanner output is always preserved verbatim; filtering is a derived
  view, never destructive (locked 2026-12-04).
- **locked**: results always enter via WS1 ingestion; imported items stay unverified
  leads until the reviewer loop promotes them.
- **locked**: the nuclei adapter owns CLI processes rather than wrapping a REST API
  (nuclei has none); `-irr` request/response pairs stream into the traffic store as
  evidence at ingest time (locked 2026-12-05).
