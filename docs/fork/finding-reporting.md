# Finding reporting quality overhaul

Status: implemented 2026-12-06. Motivation: finding reports were technically
correct but hard for a human operator to follow — the most important facts were
buried, commands were not copy-ready, and PoC artifacts/screenshots were not
linked.

## What changed

### 1. Reporter prompt → BLUF-first structure (`agent/promptcatalog.go`)

`ReporterDefaultPrompt` rewritten. New mandatory structure:

1. `# <Severity>: <class> at <endpoint/asset>` — level-1 title line.
2. `## Summary` — 2–3 sentences, bottom line up front (what / exactly where /
   worst attacker outcome). No background.
3. `## Quick facts` — one-row table: severity+rationale, class, affected asset,
   auth required, proof basis (executed-live / executed-lab / static), status.
4. `## Evidence` — verbatim proof, early: complete request/response in fenced
   ` ```http ` blocks (trim only bulk, and say what was trimmed); commands with
   real output; screenshots embedded as
   `![desc](/api/workspace/download?path=<workspace-relative path>)`; bound
   traffic evidence IDs cited inline.
5. `## Reproduction` — numbered steps; every runnable command is its own fenced
   block with a language tag (` ```bash ` for curl/shell) so it can be copied
   and run as-is. curl commands must be complete one-liners (every header,
   cookie, data flag).
6. `## PoC` — single-request exploits: "the reproduction steps are the PoC".
   File-based exploits (Python/HTML/…): exact saved path in monospace, a
   download link (`/api/workspace/download?path=...`) when workspace-relative,
   and the complete file content inline. Never reconstructed from memory — if
   only the path is known, say so.
7. `## Measured impact` (unchanged bar: number + denominator), `## Affected
   scope`, `## Root cause analysis`, `## Remediation`.
8. `## Verification` — what was re-confirmed, what was tried and did NOT work
   (counterevidence), environmental limits.

New discipline rules: paths/links only from evidence or traces (never invented);
`/api/workspace/download?path=` links only from workspace-relative paths
(`tasks/…`, `projects/…`); a plain monospace path beats a wrong link.

Work steps gained **step 4 (Collect artifacts)**: harvest PoC artifact paths
(scripts, HTML, screenshots) from the node evidence and worker trace for
referencing in the report.

### 2. Worker artifact rule (`agent/worker.go`, section [C])

Both artifact specs (`artifactSpec`, `workerArtifactSpec`) — code-fixed,
non-editable prompt tails, so this applies to every executor without any DB
migration — now require:

> When a proof-of-concept needs a standalone file (exploit script, HTML page,
> payload file) or a screenshot, save it under `poc/` in the work directory and
> record its work-dir-relative path (e.g. `poc/exploit.py`) in the finding's
> evidence (report_finding) so the report writer can reference and link it.

### 3. Prompt migration (`server/orchestration.go`)

`reseedReporterPrompt()` (flag `reporter_prompt_bluf_v1`) appends the new
default as a new prompt version and switches to it on existing DBs at startup —
same pattern as the goals/mainagent/planner/worker reseeds. Fresh DBs seed the
new default directly. Old versions stay in prompt history.

### 4. Web UI: copy-ready code blocks (`web/src/components/markdown.tsx`)

Fenced code blocks now render with a hover copy button (icon-only, top-right)
that copies the block's exact text — used by the findings detail report view,
task report tab, transcripts, and everywhere the shared `Markdown` component
renders. Screenshots embedded via `/api/workspace/download?path=…` already
render inline (the Markdown image gate allows same-origin `/api/` paths).

## Why no reporter-side file tools were added

The reporter agent deliberately has no shell/file tools (orchestration tools
only). Artifact creation stays with the workers (which own the sandboxed work
dir); the reporter references paths and, when the content appears in evidence
or traces, renders it inline. This keeps the trust boundary unchanged.

## Validation

- `go build ./agent/ ./server/` + `TestPromptSeeds*` pass (reporter markers:
  `## Measured impact`, `denominator`, `claim, not a measurement`,
  `No duplicates`, `One finding per report`, `explicit duplicate pass` — all
  retained).
- Live DB: reporter prompt moves to v2 on first start of the new binary
  (verify:
  `select a.key, p.version from agents a join agent_prompts p on p.id=a.current_prompt_id where a.key='reporter';`).
- End-to-end quality of the new structure is validated on the next finding
  registration (reporter triggers on `report_finding`).

## Follow-up (2026-12-07, post task #14)

Task #14 (fresh Juice Shop E2E) produced 7 findings with BLUF reports.
Operator feedback: the detailed report content was right but too long
(10–14k chars each), and the findings **list** was confusing — it dumped the
raw evidence JSON (`{"by": "work#3", "poc": "…"}`) into a `<pre>`.

Fixes shipped in `45ec807b`:

1. **EvidenceView component** (`web/src/components/evidence-view.tsx`):
   evidence that parses as a JSON object is split into a meta-chip row (short
   scalars like `by`/`proof_basis`) and labeled, scrollable code blocks
   (`poc`, long text, nested structures); unparseable evidence keeps the raw
   view. Wired into all three evidence render sites: task findings tab,
   findings list expanded row, finding detail page.
2. **Reporter length discipline** (prompt v3, flag `reporter_prompt_bluf_v2`):
   60–120 line target; "say each thing exactly once" (cross-reference instead
   of re-pasting); evidence limited to the decisive baseline+exploit exchange
   with header/body trims noted; reproduction steps reference Evidence instead
   of repeating responses.

Observed on task #14: PoC download links were used in every report (1–5 per
report) and workers recorded `poc/` artifact paths in evidence, but no
screenshots were embedded — expected for this run's API-level findings; the
screenshot path will be exercised by UI-visible findings (e.g. stored XSS).


## Compact-report refinement (2026-12-07, task #16 audit)

Task #16 showed that the earlier 45–80 line contract still produced repetitive
reports: impact, scope, root cause, and verification repeated the summary and
evidence. Reporter prompt v6 replaces those mandatory sections with five compact
blocks: Summary, Key facts, Evidence, Reproduction, and Root cause and
remediation. Verification notes are optional and limited to material caveats.

The new target is 25–50 lines / 3000 chars. Saving a report over 4000 chars
returns a shortening request while preserving the saved report and all evidence.
Reproduction includes the PoC directly; file-based exploits keep their exact
path, download link, and code (or a decisive excerpt for files over 60 lines).
This removes duplicate PoC, measured-impact, affected-scope, impact, and generic
verification sections without dropping decisive requests, responses, commands,
or artifact links.
