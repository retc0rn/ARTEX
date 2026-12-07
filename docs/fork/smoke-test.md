# Live smoke-test checklist

One-session walkthrough of everything the fork adds on top of upstream
(WS1–WS6, see `docs/fork/DESIGN.md`). Each step states the expected result and
where to look when it fails. Steps build on each other — run them in order.

Test fixtures for the import steps live in `docs/fork/testdata/`.

> **Run log — 2026-12-05 (retc0rn, Windows 11 + Docker Desktop + Kali VM
> 192.168.0.102, LLMs via OpenRouter): completed. Results are inline per
> section; six bugs were found and fixed during the run (see "Bugs fixed"
> at the bottom), four follow-up issues were filed.**

**Prerequisites**

- A checkout of this fork at `main`, built and started against a fresh or
  migrated PostgreSQL instance.
- For the SSH-profile steps: one reachable Linux host you can SSH into
  (a Kali VM is ideal; any host with a shell works).
- For the MCP steps: Python 3.11+ with `fastmcp` installed
  (`pip install fastmcp`), and checkouts of `retc0rn/nessus-mcp`,
  `retc0rn/burp-mcp`, `retc0rn/mobsf-mcp`. The scanners themselves are NOT
  needed — the adapters fail connectivity checks gracefully.

**Operator notes from the 2026-12-05 run**

- Avoid the OpenRouter alias `~moonshotai/kimi-latest` for workers/planners:
  it produced degenerate output all session (dropped JSON keys it claimed to
  have sent, garbage `"... ..."` padding, planner doom-loops that never closed
  a trivial goal). `~deepseek/deepseek-flash-latest` completed every smoke
  task cleanly, including routing-tool use and fact provenance. Pin exact
  model versions in LLM profiles rather than moving aliases.
- Tasks that are `running`, `paused` or `queued` cannot be moved between
  projects (the workspace stays mounted — by design). Moves need a terminal
  (`done`/`failed`/`timeout`) or never-started task; a short
  `timeout_seconds` task is the cheap way to get one.
- stdio MCP servers are refused under `ARTEX_SANDBOX=required` (by design,
  clear error message) — run adapters over HTTP/SSE. Loopback MCP URLs need
  `ARTEX_MCP_ALLOW_LOCAL=1` (SSRF guard).

---

## 0. Startup & migrations

- [x] Start the panel with `ARTEX_PG_DSN` pointing at your instance.
- [x] Server log shows migrations applied through `0037_evidence_coverage`
      (no ERROR lines from the migrator).
      **Run:** fresh-DB startup initially failed seeding builtin agents —
      `agents_role_ck` excluded the `reviewer` role. Fixed (`22ca9929`,
      migration `0038_agents_role_reviewer.sql`); migrations now apply through
      0038 and 9 builtin agents seed.
- [x] Log in; the sidebar shows **Projects** and, under System,
      **Execution Profiles**.

*If it fails:* migration errors print the failing file name; check for a
hand-modified `findings` table on an old dev database.

## 1. WS4 — Projects & segregation

- [x] **Projects → New project**: client `Acme`, name `Acme Q1 external`,
      create. It appears in the list with 0 tasks.
      **Run:** created via API; slug `acme-q1-external`, workspace
      `projects/acme/acme-q1-external`. UI bug spotted: the auto-opened "Edit
      project" dialog renders header-only and its Close button is dead until a
      page reload (filed).
- [x] Create a task, set **Project (engagement)** to the new project.
      Expected: the task workspace is created under
      `data/projects/acme/acme-q1-external/` (not `data/tasks/<id>`), and the
      overview tab shows "Part of Acme Q1 external; the workspace nests under
      data/projects/…".
      **Run:** task #2 verified both on disk and in the overview text.
- [x] Sidebar project switcher: select the project; task list filters to it;
      "All projects" restores the full list.
- [x] Move the task to "No project". Expected: the workspace moves back to
      `data/tasks/<id>` on disk (check the filesystem).
      **Run:** verified on task #3 (terminal state, `timeout`) in BOTH
      directions — `data/projects/otherco/otherco-q1-internal/tasks/3` →
      `data/tasks/3` → back, contents (`main/`, `i51/`) intact. Note: the move
      initially failed with "destination workspace already exists" because the
      artex-runner scratch shared `./data/tasks` — fixed by giving the runner
      its own scratch tree (`3cf9ae15`, compose now uses `./data/runner/`).
- [x] Archive the project → it disappears from the switcher default view;
      Reactivate brings it back.
      **Run:** archived project left `GET /api/projects` default listing;
      reactivation restored it.
- [x] Create a second project `OtherCo` and a task in it. Confirm the two
      tasks' workspaces are disjoint directories.
      **Run:** `data/projects/acme/acme-q1-external/tasks/2` vs
      `data/projects/otherco/otherco-q1-internal/tasks/3` — disjoint, nested
      `projects/<client>/<slug>/tasks/<id>` as designed.

*If it fails:* workspace moves are logged at `[projects]`; a failed move
leaves the task untouched and reports the error in the UI.

## 2. WS3 — SSH execution profiles

Setup: **System → Execution Profiles → Add profile**.

- [x] Name `kali-external`, host/user of your Linux VM, auth = SSH private key
      (paste a PEM). Save. Expected: "host key pinned on first connect" state
      after the first **Test**; the key fingerprint is shown for verification.
      **Run:** profile `local-kali` (`kali@192.168.0.102`, password auth —
      password path exercised instead of key). First **Test** pinned the
      `ecdsa-sha2-nistp256` host key via TOFU and persisted it on the profile.
- [x] **Test** button returns `{name}: connected in {ms} ms` with the remote
      `uname` line.
      **Run:** `{"ok": true, "latency_ms": 247}`. Deviation: the response
      carries no remote `uname` line (UX gap vs this checklist, filed).
- [ ] Edit the profile and set **Upstream proxy** to `http://squid:3128`
      (or leave empty for the evidence-coverage test below — decide now).
      **Run:** NOT TESTED — needs the real squid endpoint (operator input).
- [x] **Command routing rules**: add a rule `hashcat` → this profile.
      **Run:** rule created (`PUT /api/exec-route-rules`). Live routing then
      failed silently — every Bash call reaches the router as
      `["bash","-c",script]` so argv[0] was always `bash`. Fixed by unwrapping
      the shell wrapper before matching (`e87a903f`); afterwards
      `hashcat --version` executed on the Kali VM (`stdout: v6.2.6`) while
      `hostname` stayed in the worker container.
- [x] Create a task (no project binding), bind its **Execution profile** to
      `kali-external` in the overview tab. Run the task with a goal that makes
      the worker run shell commands (e.g. "run `whoami` and `uname -a`").
      Expected: commands execute on the VM, and full transcripts (argv,
      timing, stdout/stderr) appear in the task activity log.
      **Run:** task #9 inherited `exec_profile_id=1` from the Acme project's
      per-type binding and ran entirely on the VM — transcript shows
      `whoami → kali`, `hostname → kali`,
      `Linux kali 6.11.2-amd64 … Kali 6.11.2-1kali1`. `exec_transcript`
      activity rows carry argv/workdir/timing/exit code/stdout+stderr tails
      and hashes.
- [x] **route_exec_profile park/approve**: with the task bound to the default
      runner, ask the planner (via task chat) to "route this intent to the
      kali-external profile". Expected: the intent parks, an activity ask
      appears, and the overview tab shows the **Execution profile approvals**
      card with the profile name and reason. Click **Approve** → the intent
      runs on the VM. Repeat and click **Reject** → the intent runs locally.
      **Run:** task #5 — planner called `route_exec_profile`, intent #71
      parked, "EXEC ROUTE APPROVAL" ask posted; `POST …/exec-profile
      {"approve":true}` → `SSH exec on local-kali: bash -c id (exit 0)`.
      Task #6 — `{"approve":false}` on intent #83 → override dropped, intent
      reclaimed and ran on the default runner (zero `exec_transcript` rows for
      the task).
- [ ] **Evidence coverage (§4.6)**: with the profile's upstream proxy EMPTY,
      run a task on the profile until a finding is recorded. Expected: the
      finding's API row and report show `evidence_coverage: transcript-only`
      and the report renders the transcript-only notice. With the proxy set
      (and the MITM proxy actually seeing traffic), the flag stays `proxied`.
      **Run:** PARTIAL — SSH-routed intents were confirmed unproxied in the
      router's tracking, but no SSH-routed intent produced a finding, so the
      flag write itself is only code-reviewed (filed as a test gap).

*If it fails:* SSH errors surface in the profile Test result and in the
activity log; transcripts are per-exec activity entries; the approvals card
reads intent payloads (`exec_profile_pending`) from
`GET /api/exploration/intents?task=<id>`.

## 3. WS1 — Scan ingestion

In a task, open the **Imports** tab. For each fixture in
`docs/fork/testdata/` (upload via the UI, format auto/selected):

- [x] `nmap-sample.xml` → assets: host 10.10.10.10 with ports 445/88/8080.
- [x] `nessus-sample.nessus` → 1 high lead (EternalBlue, medium+ → lead) +
      1 low fact; host asset.
- [x] `burp-sample.xml` → 1 high lead (SQL injection) with **request/response
      evidence preserved** in the traffic store (open the lead → evidence).
      **Run:** `evidence_written: 1`; the exchange sits in the traffic store.
      Note: `finding_traffic_bindings` stays empty — binding an external
      exchange to a finding is a separate flow; the findings UI therefore
      shows "Traffic evidence: 0" on the lead. `GET
      /api/exploration/findings/{id}/traffic` 500'd on a column-count bug;
      fixed (`358b9e26`).
- [x] `nuclei-sample.jsonl` → 2 leads (high + medium), info-level line is a
      fact only.
- [x] `20251205_users.json` (bloodhound-json) → summary facts + bh graph;
      `query_bloodhound` returns the SVC_DEPLOY → GenericAll → ADMINISTRATOR
      edge.
      **Run:** graph rows verified directly (`bh_nodes` 2, `bh_edges`
      SVC_DEPLOY→GenericAll→ADMINISTRATOR). `query_bloodhound` itself was not
      exercised by an agent run. Re-import originally failed on the staged
      `name-N.json` rename; fixed (`51875d07`).
- [x] `mobsf-sample.json` → app asset `com.example.smokebank`, leads for the
      high findings.
- [x] Re-upload `nessus-sample.nessus` → the import summary reports
      `leads_existing` / `facts_existing` (dedup, no duplicates).
- [x] Findings page: leads show **Lead · {scanner}** and the
      "Imported from a scanner export…" tooltip; they are NOT findings until
      reproduced.
      **Run:** 5 leads (4 High / 1 Medium), all `Unverified`, pending.
      Import-path fact writes initially failed wholesale ("intent_id must be
      an intent of this task"); fixed (`de8d78fb`), re-import verified
      `facts_written` per fixture.

*If it fails:* the import summary JSON (`Result` column) names the failing
stage; server log tag is `[imports]`.

## 4. WS2 — Reviewer agent

- [x] Task overview → **Reviewer agent**: set "On failure". Run a task whose
      worker fails an intent (or stop one mid-run). Expected: a review entry
      in the activity log; if the reviewer calls for redo, the intent is
      re-queued with guidance.
      **Run:** task #7 used the finding gate (on-failure also triggers when a
      run reports findings): worker reported a synthetic finding → reviewer
      read the packet (`review_finding_detail`, `review_node_detail`), verdict
      `accept`, and the per-finding verdict was applied to the DB
      (`verification_note: "reviewer: Explicit synthetic smoke-test record…"`,
      correctly left `unverified`). The redo/re-queue path did not trigger
      naturally (reviewer accepted) — code-reviewed only.
- [x] Set "Always" on a small task; confirm every terminal run gets a review
      entry (and the extra model call shows in token stats).
      **Run:** task #8 — clean `done` run still got a full review (24
      `reviewer` activity entries).

## 5. WS5 — Assessment types

- [x] Create tasks of type `internal`, `external`, and `mobile`.
      Expected: the planner's goal decomposition differs by type (internal
      covers AD/BloodHound angles; mobile covers app analysis).
      **Run:** tasks #9 (external), #10 (internal), #11 (mobile) all
      accepted; decomposition follows each type's posture (external →
      read-only perimeter recon framing; internal → local-recon framing;
      mobile → static-analysis-only framing for the app).
- [x] On the `Acme Q1 external` project, bind **Execution profile per
      assessment type**: external → `kali-external`. New external tasks in the
      project inherit the binding automatically.
      **Run:** `PUT /api/projects/2/type-profiles/external {"exec_profile_id":1}`;
      task #9 was created with `exec_profile_id: 1` automatically and all its
      execs ran on the Kali VM (see §2).

## 6. WS6 — Scanner MCP adapters

Config (system settings → MCP servers, or config file):

```json
{ "name": "nessus-mcp", "command": "python",
  "args": ["-m", "nessus_mcp"], "cwd": "<checkout>/nessus-mcp",
  "env": {"NESSUS_URL": "https://nessus:8834",
          "NESSUS_ACCESS_KEY": "…", "NESSUS_SECRET_KEY": "…"} }
```

(burp-mcp / mobsf-mcp analogous — see each repo's README.)

- [x] With no scanner running: the `scanner-bridge` skill loads (skills list),
      adapter calls fail with a clean connectivity error, and the task keeps
      going.
      **Run:** under `ARTEX_SANDBOX=required` stdio MCP is refused by design,
      so the adapter was run in its HTTP mode (`NESSUS_MCP_TRANSPORT=http`,
      port 8765) and registered as `transport: http` — 8 tools discovered and
      cached (`mcp__nessus-mcp__adapter_info`, `list_scans`, `start_scan`,
      `scan_status`, `stop_scan`, `fetch_results`, …). Loopback URLs need
      `ARTEX_MCP_ALLOW_LOCAL=1`. Live adapter calls against a (nonexistent)
      Nessus backend not exercised.
- [ ] With a real Nessus/Burp/MobSF reachable: `adapter_info` returns the
      scanner version; a small `start_scan` → `scan_status` → `fetch_results`
      loop writes a report into the task workspace, which the Imports tab (or
      `ingest_scan_output`) then ingests as in §3.
      **Run:** NOT TESTED — needs a reachable scanner (operator input).

## 6b. Browser MCP (playwright-mcp over HTTP) — live since 2026-12-06

Under `ARTEX_SANDBOX=required` the seeded stdio `browser` MCP row is refused
by design (the panel never spawns agent-controlled processes). The working
path mirrors the scanner adapters — run playwright-mcp as an operator-managed
HTTP service and register it with `transport: http`:

```bash
cd <workspace>/playwright-mcp
npm install @playwright/mcp
# --browser msedge uses the system Edge (no browser download);
# --browser chrome-for-testing needs: npx @playwright/mcp install-browser chrome-for-testing
npx @playwright/mcp --port 8930 --host 127.0.0.1 --headless --browser msedge --isolated
```

Panel: system settings → MCP servers → edit the seeded `browser` row →
`transport: http`, `url: http://127.0.0.1:8930/mcp`, enabled → Refresh.
Verified live: 25 tools cached (`mcp__browser__browser_navigate`,
`browser_snapshot`, `browser_evaluate`, `browser_fill_form`, …), headless
Edge loaded `http://192.168.0.20:80` and evaluated `document.title` =
"OWASP Juice Shop". Empty `agent_visibility` table = all enabled MCPs are
visible to every agent by default.

**Known gap (lease bypass)**: `browser_click` / `browser_fill_form` /
`browser_type` etc. carry no URL in their input, so ClassifyHTTPAction cannot
attribute them to a host and they bypass the per-host mutation lease.
`browser_navigate` (has a URL) classifies as read-only and only records a
baseline. Until per-session current-URL tracking exists, treat the browser as
a verification/oracle tool (navigate, snapshot, evaluate, screenshot) and keep
state-changing writes on lease-gated HTTP primitives. Workers should acquire
the host lease before browser-driven state changes even though nothing
enforces it yet.

---

## Bugs fixed during the 2026-12-05 run

| Commit | Area | Bug |
| --- | --- | --- |
| `22ca9929` | WS2 | `agents_role_ck` rejected the `reviewer` role → fresh-DB startup failure (migration 0038 added) |
| `de8d78fb` | WS1 | Import-path fact writes failed on the owner-node kind check (nessus/nuclei/burp/mobsf/nmap wrote 0 facts) |
| `51875d07` | WS1 | BloodHound re-import broke: staged `name-N.json` rename confused kind detection |
| `358b9e26` | WS1 | `GetFinding`/export scans missed 2 columns → finding-traffic endpoint 500 |
| `b99b7f2d` | WS4 | Runner never created per-intent workdirs → every worker Bash died with OCI chdir exit 127 |
| `3cf9ae15` | WS4 | Runner scratch shared `./data/tasks` → blocked task moves to "No project" |
| `e87a903f` | WS3 | argv-prefix route rules never fired: Bash execs arrive as `bash -c` and only argv[0] was matched |

## After the run

File issues on `retc0rn/ARTEX` with the section number, the failing step, the
server log excerpt, and (for pg issues) the migration state:
`SELECT version FROM schema_migrations` (or the panel's startup log).

### Filed after the 2026-12-05 run

1. §1 — UI: "Edit project" dialog broken right after project creation.
2. §2 — Profile Test response lacks the remote `uname` line the checklist/UI
   copy promises.
3. §2/§4.6 — `evidence_coverage: transcript-only` flag lacks a live test
   (needs a finding from an SSH-routed intent).
4. §4 follow-up — Sandbox mode has no worker→panel artifact sync: files a
   worker writes live only in the runner scratch tree. Proposal: extend the
   runner HTTP contract with the per-task `LocalTaskDir` (already carried for
   panel-resident runners) so a co-located runner bind-mounts the panel's real
   — possibly project-nested — task dir.

## Addendum 2026-12-05 (evening) — nuclei integration live validation

The nuclei-mcp adapter (github.com/retc0rn/nuclei-mcp) was validated end to end
against a real nuclei v3.11.1 binary on this host, registered in the panel as
MCP id 23 (`http://127.0.0.1:8768/mcp`, enabled; visibility via the
scanner-bridge skill like the other adapters).

Loop (adapter → scan → fetch → ingest), all live:

1. `adapter_info` → real `nuclei -version` output (v3.11.1).
2. `start_scan(targets=http://127.0.0.1:8899, templates=artex-validation-match,
   include_rr=true)` → `scan_status` → `completed`, `results: 1`,
   `by_severity: {medium: 1}`.
3. `fetch_results(dest_path=…/tasks/4/imports/nuclei-live.jsonl)` → the raw
   JSONL landed verbatim in the task workspace (OUTPUT_ROOT confinement held;
   escape refused).
4. `POST /api/tasks/4/imports?format=nuclei-jsonl` →
   `assets_written: 1, facts_written: 1, leads_written: 1, evidence_written: 1`.
   - Lead: findings id 13, medium, pending, source `scanner:nuclei`,
     name "ARTEX validation matcher".
   - Evidence: the `-irr` request/response pair streams into the traffic store
     (exchange `1796531167-0001`, `GET http://127.0.0.1:8899/val`, status 200,
     full raw req/resp incl. the `validation-ok` body preserved).
