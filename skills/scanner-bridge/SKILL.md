---
name: scanner-bridge
description: Invoke this skill to drive deterministic scanners (Nessus, Burp Suite, MobSF, nuclei) through their MCP adapters — launching baseline scans, polling status, pulling raw reports into the task workspace, and ingesting them as unverified leads.
mcps: nessus-mcp, burp-mcp, mobsf-mcp, nuclei-mcp
---

# Scanner bridge playbook

Use when a scan should be launched or its results pulled from a deterministic
scanner instead of burned on agent tokens: Nessus for external/internal VA,
Burp Suite for webapp/api, MobSF for mobile static analysis, nuclei for fast
template-based web coverage (CVEs, exposures, misconfigs, tech detection).
The scanner MCP adapters (nessus-mcp, burp-mcp, mobsf-mcp, nuclei-mcp) unlock
when this skill loads.

---

## Ground rules

- **Scope before launch.** `start_scan` fires real traffic at real targets.
  Before calling it, confirm every target is in the task's authorized scope.
  If a target is not in scope, stop and ask the operator.
- **Raw output is evidence.** Always pull the full raw report into the task
  workspace (`fetch_results` with `dest_path`) before doing anything else.
  Never ask an adapter to summarize; never discard the raw file.
- **Scanner output is not a finding.** After the report lands, ingest it with
  `ingest_scan_output` and the matching type (`nessus-xml`, `burp-xml`,
  `mobsf-json`). Items enter as **unverified leads** — verify before claiming.
- **Adapters are separate hosts, sometimes.** When the adapter does not share
  this workspace's filesystem, `fetch_results` without `dest_path` returns the
  report base64-encoded; write it into the workspace yourself, then ingest.

## The loop

1. `adapter_info` — confirm the adapter is healthy and note the scanner
   edition/version. If it errors, report it; do not retry in a tight loop.
2. Confirm scope (above), then launch:
   - Nessus: `start_scan(targets, name, template)` → poll `scan_status` until
     `completed`. Use `list_templates`/`list_policies` if a specific policy is
     required. Trial/Essential licenses can't export — the adapter
     reconstructs the `.nessus` from read endpoints; the `mode` field says
     which path was used and both ingest identically.
   - Burp: `add_to_scope(url)` → `start_scan(urls)` → poll `scan_status` →
     `fetch_results(dest_path=..., host_filter=[...])` when the engagement is
     host-scoped. The full report is always preserved; the filter only adds a
     derived view.
     When `burp-mcp` is the **native PortSwigger MCP extension** (registered
     as an SSE server against Burp itself, e.g. `http://127.0.0.1:9876/`) the
     tool surface differs: no `start_scan`/`fetch_results`. Use
     `get_proxy_http_history(_regex)`, `get_scanner_issues`,
     `send_http1_request`/`create_repeater_tab_http2` for manual probes, and
     `generate_collaborator_payload` + `get_collaborator_interactions` for
     out-of-band confirmation. Treat scanner issues from it the same way:
     unverified leads until confirmed, and preserve the raw request/response
     into the traffic store when one pans out.
   - MobSF: `start_scan(file_path)` blocks until analysis completes →
     `fetch_results(hash, dest_path=...)` (JSON + PDF).
   - nuclei: `start_scan(targets, severity, tags, templates, include_rr=true)`
     → poll `scan_status` until `completed`. Targets are URLs/hosts; narrow
     with `-s` severity and `-tags`/`-t` template selection instead of running
     the full template set. Keep `include_rr` on when evidence completeness
     matters: every result then carries its raw request/response, which the
     ingest streams into the traffic store. A stopped scan still delivers its
     partial JSONL (`partial: true`) — evidence is never dropped.
3. `fetch_results(..., dest_path="<task workspace>/imports/<scanner>-<name>")`.
4. `ingest_scan_output` with the matching reader type (`nessus-xml`, `burp-xml`,
   `mobsf-json`, `nuclei-jsonl`).
5. Hand off: the planner's lead sweep turns unverified leads into verification
   intents; the reviewer gates promotion to findings.

## When NOT to use this skill

- Ad-hoc single requests (curl/Bash) — no scanner needed.
- A scan report already exists as a file: skip the adapter, ingest directly
  (or ask the operator to use the task's Imports tab).
