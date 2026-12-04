# Scanner control plane — operator guide

WS6 (DESIGN.md §7). Three thin MCP adapter servers let ARTEX agents drive
deterministic scanners. Results land in the task workspace and enter ARTEX through
the WS1 ingestion machinery as **unverified leads** — never as findings.

| adapter | scanner | repo | transport default |
| --- | --- | --- | --- |
| nessus-mcp | Tenable Nessus 10.x REST | github.com/retc0rn/nessus-mcp | stdio; http on :8765 |
| burp-mcp | Burp Suite Pro via burp-rest-api | github.com/retc0rn/burp-mcp | stdio; http on :8766 |
| mobsf-mcp | MobSF REST v1 | github.com/retc0rn/mobsf-mcp | stdio; http on :8767 |

## Deploy

Each adapter is a small Python package (`pip install .`, Python 3.10+, only runtime
dep is `fastmcp`). Scanner credentials are adapter-side env vars — ARTEX never sees
them, and adapters never call back into ARTEX.

Recommended layout: run each adapter **next to its scanner** (e.g. on the Nessus
box, on the Kali VM that runs burp-rest-api) with `*_MCP_TRANSPORT=http`, then
register in ARTEX System → MCP with transport `http` and the adapter URL. For a
single-host setup, register with transport `stdio` and the adapter command instead.

Health: registered servers appear in System → MCP and are health-tracked
(`mcp_servers` last_connect_at/ok/err).

## Register

System → MCP → add server. Examples (HTTP layout):

- name `nessus-mcp`, transport `http`, url `http://<nessus-box>:8765/mcp`
- name `burp-mcp`, transport `http`, url `http://<kali-vm>:8766/mcp`
- name `mobsf-mcp`, transport `http`, url `http://<mobsf-host>:8767/mcp`

The names matter: the built-in `scanner-bridge` skill declares
`mcps: [nessus-mcp, burp-mcp, mobsf-mcp]`, so adapter tools stay **locked** until an
agent loads that skill — they never clutter the global tool block.

## How agents use it

1. The WS5 per-type guidance names the right scanner for the assessment type
   (external/internal → Nessus, webapp/api → Burp, mobile → MobSF).
2. The worker loads `scanner-bridge` → the adapter tools unlock.
3. Loop: `adapter_info` → confirm scope → `start_scan` → poll `scan_status` →
   `fetch_results(dest_path=<task workspace>/imports/…)` → `ingest_scan_output`.
4. Leads stay unverified; the planner sweep spawns verification intents and the
   reviewer gates promotion (WS1/WS2).

## Evidence rules

- Adapters always deliver the scanner's **raw output verbatim** — no filtering,
  no summarizing, no truncation.
- burp-mcp's optional `host_filter` writes an additional derived
  `*.filtered.xml` next to the full report; the full report is always kept.
- nessus-mcp on a trial/Essentials license reconstructs the `.nessus` from read
  endpoints (`mode: reconstructed`) — ingestible either way.

## Notes

- Burp traffic routing (upstream Squid proxy) is configured on Burp itself; the
  adapter only talks to the shim's REST port.
- MobSF `start_scan` blocks until static analysis completes — that is MobSF's
  design, not a hang.
