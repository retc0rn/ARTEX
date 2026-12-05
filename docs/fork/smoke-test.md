# Live smoke-test checklist

One-session walkthrough of everything the fork adds on top of upstream
(WS1–WS6, see `docs/fork/DESIGN.md`). Each step states the expected result and
where to look when it fails. Steps build on each other — run them in order.

Test fixtures for the import steps live in `docs/fork/testdata/`.

**Prerequisites**

- A checkout of this fork at `main`, built and started against a fresh or
  migrated PostgreSQL instance.
- For the SSH-profile steps: one reachable Linux host you can SSH into
  (a Kali VM is ideal; any host with a shell works).
- For the MCP steps: Python 3.11+ with `fastmcp` installed
  (`pip install fastmcp`), and checkouts of `retc0rn/nessus-mcp`,
  `retc0rn/burp-mcp`, `retc0rn/mobsf-mcp`. The scanners themselves are NOT
  needed — the adapters fail connectivity checks gracefully.

---

## 0. Startup & migrations

- [ ] Start the panel with `ARTEX_PG_DSN` pointing at your instance.
- [ ] Server log shows migrations applied through `0037_evidence_coverage`
      (no ERROR lines from the migrator).
- [ ] Log in; the sidebar shows **Projects** and, under System,
      **Execution Profiles**.

*If it fails:* migration errors print the failing file name; check for a
hand-modified `findings` table on an old dev database.

## 1. WS4 — Projects & segregation

- [ ] **Projects → New project**: client `Acme`, name `Acme Q1 external`,
      create. It appears in the list with 0 tasks.
- [ ] Create a task, set **Project (engagement)** to the new project.
      Expected: the task workspace is created under
      `data/projects/acme/acme-q1-external/` (not `data/tasks/<id>`), and the
      overview tab shows "Part of Acme Q1 external; the workspace nests under
      data/projects/…".
- [ ] Sidebar project switcher: select the project; task list filters to it;
      "All projects" restores the full list.
- [ ] Move the task to "No project". Expected: the workspace moves back to
      `data/tasks/<id>` on disk (check the filesystem).
- [ ] Archive the project → it disappears from the switcher default view;
      Reactivate brings it back.
- [ ] Create a second project `OtherCo` and a task in it. Confirm the two
      tasks' workspaces are disjoint directories.

*If it fails:* workspace moves are logged at `[projects]`; a failed move
leaves the task untouched and reports the error in the UI.

## 2. WS3 — SSH execution profiles

Setup: **System → Execution Profiles → Add profile**.

- [ ] Name `kali-external`, host/user of your Linux VM, auth = SSH private key
      (paste a PEM). Save. Expected: "host key pinned on first connect" state
      after the first **Test**; the key fingerprint is shown for verification.
- [ ] **Test** button returns `{name}: connected in {ms} ms` with the remote
      `uname` line.
- [ ] Edit the profile and set **Upstream proxy** to `http://squid:3128`
      (or leave empty for the evidence-coverage test below — decide now).
- [ ] **Command routing rules**: add a rule `hashcat` → this profile.
- [ ] Create a task (no project binding), bind its **Execution profile** to
      `kali-external` in the overview tab. Run the task with a goal that makes
      the worker run shell commands (e.g. "run `whoami` and `uname -a`").
      Expected: commands execute on the VM, and full transcripts (argv,
      timing, stdout/stderr) appear in the task activity log.
- [ ] **route_exec_profile park/approve**: with the task bound to the default
      runner, ask the planner (via task chat) to "route this intent to the
      kali-external profile". Expected: the intent parks, an activity ask
      appears, and the overview tab shows the **Execution profile approvals**
      card with the profile name and reason. Click **Approve** → the intent
      runs on the VM. Repeat and click **Reject** → the intent runs locally.
- [ ] **Evidence coverage (§4.6)**: with the profile's upstream proxy EMPTY,
      run a task on the profile until a finding is recorded. Expected: the
      finding's API row and report show `evidence_coverage: transcript-only`
      and the report renders the transcript-only notice. With the proxy set
      (and the MITM proxy actually seeing traffic), the flag stays `proxied`.

*If it fails:* SSH errors surface in the profile Test result and in the
activity log; transcripts are per-exec activity entries; the approvals card
reads intent payloads (`exec_profile_pending`) from
`GET /api/exploration/intents?task=<id>`.

## 3. WS1 — Scan ingestion

In a task, open the **Imports** tab. For each fixture in
`docs/fork/testdata/` (upload via the UI, format auto/selected):

- [ ] `nmap-sample.xml` → assets: host 10.10.10.10 with ports 445/88/8080.
- [ ] `nessus-sample.nessus` → 1 high lead (EternalBlue, medium+ → lead) +
      1 low fact; host asset.
- [ ] `burp-sample.xml` → 1 high lead (SQL injection) with **request/response
      evidence preserved** in the traffic store (open the lead → evidence).
- [ ] `nuclei-sample.jsonl` → 2 leads (high + medium), info-level line is a
      fact only.
- [ ] `20251205_users.json` (bloodhound-json) → summary facts + bh graph;
      `query_bloodhound` returns the SVC_DEPLOY → GenericAll → ADMINISTRATOR
      edge.
- [ ] `mobsf-sample.json` → app asset `com.example.smokebank`, leads for the
      high findings.
- [ ] Re-upload `nessus-sample.nessus` → the import summary reports
      `leads_existing` / `facts_existing` (dedup, no duplicates).
- [ ] Findings page: leads show **Lead · {scanner}** and the
      "Imported from a scanner export…" tooltip; they are NOT findings until
      reproduced.

*If it fails:* the import summary JSON (`Result` column) names the failing
stage; server log tag is `[imports]`.

## 4. WS2 — Reviewer agent

- [ ] Task overview → **Reviewer agent**: set "On failure". Run a task whose
      worker fails an intent (or stop one mid-run). Expected: a review entry
      in the activity log; if the reviewer calls for redo, the intent is
      re-queued with guidance.
- [ ] Set "Always" on a small task; confirm every terminal run gets a review
      entry (and the extra model call shows in token stats).

## 5. WS5 — Assessment types

- [ ] Create tasks of type `internal`, `external`, and `mobile`.
      Expected: the planner's goal decomposition differs by type (internal
      covers AD/BloodHound angles; mobile covers app analysis).
- [ ] On the `Acme Q1 external` project, bind **Execution profile per
      assessment type**: external → `kali-external`. New external tasks in the
      project inherit the binding automatically.

## 6. WS6 — Scanner MCP adapters

Config (system settings → MCP servers, or config file):

```json
{ "name": "nessus-mcp", "command": "python",
  "args": ["-m", "nessus_mcp"], "cwd": "<checkout>/nessus-mcp",
  "env": {"NESSUS_URL": "https://nessus:8834",
          "NESSUS_ACCESS_KEY": "…", "NESSUS_SECRET_KEY": "…"} }
```

(burp-mcp / mobsf-mcp analogous — see each repo's README.)

- [ ] With no scanner running: the `scanner-bridge` skill loads (skills list),
      adapter calls fail with a clean connectivity error, and the task keeps
      going.
- [ ] With a real Nessus/Burp/MobSF reachable: `adapter_info` returns the
      scanner version; a small `start_scan` → `scan_status` → `fetch_results`
      loop writes a report into the task workspace, which the Imports tab (or
      `ingest_scan_output`) then ingests as in §3.

---

## After the run

File issues on `retc0rn/ARTEX` with the section number, the failing step, the
server log excerpt, and (for pg issues) the migration state:
`SELECT version FROM schema_migrations` (or the panel's startup log).
