-- Scanner-imported leads: a findings row imported from a scanner export keeps
-- its origin in `source` (scanner:nessus, scanner:burp, ...) and the
-- scanner-native identifiers in `lead_payload` (plugin id, issue type, path,
-- plus a deterministic "dedup" key). Leads stay verification_status='unverified'
-- until an agent reproduces them; the planner lists them for verification
-- intents. Agent-reported findings keep source='agent'.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'agent';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS lead_payload JSONB;

-- The planner's lead sweep and the UI lead filter both read (verification_status, source).
CREATE INDEX IF NOT EXISTS idx_findings_leads ON findings (verification_status, source) WHERE source <> 'agent';

-- Re-importing the same export adds no duplicate lead: the scanner-native dedup
-- key (lead_payload->>'dedup') is unique per task and source.
CREATE UNIQUE INDEX IF NOT EXISTS uq_findings_lead_dedup
    ON findings (task_id, source, (lead_payload->>'dedup'))
    WHERE lead_payload IS NOT NULL;
