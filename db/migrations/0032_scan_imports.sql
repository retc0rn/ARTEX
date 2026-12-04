-- Import history for POST /api/tasks/{id}/imports (WS1 §2.3): one row per
-- uploaded scanner export with the deterministic parser counters, so the UI can
-- list what was imported and what it yielded. The staged file stays under the
-- task's imports/ directory; this table is the index over it.
CREATE TABLE IF NOT EXISTS scan_imports (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    format      TEXT NOT NULL DEFAULT '',
    file_name   TEXT NOT NULL DEFAULT '',
    file_size   BIGINT NOT NULL DEFAULT 0,
    -- The ingest result map (events / assets / facts / leads / evidence
    -- counters), stored verbatim for the list endpoint.
    counters    JSONB NOT NULL DEFAULT '{}',
    error       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_scan_imports_task ON scan_imports (task_id, id DESC);
