-- WS3 §4.6: evidence-coverage honesty flag on findings.
--
-- Findings recorded from an intent whose run executed any command over an SSH
-- exec profile WITHOUT an upstream proxy carry 'transcript-only': the MITM
-- proxy never saw that traffic, so the exec transcript is the audit trail and
-- reports must say so. Everything else stays 'proxied' (the default runner /
-- proxied profiles), matching the pre-WS3 evidence model.
--
-- The CHECK is named so a later migration can ALTER or DROP it by name (repo
-- convention, see 0029_users.sql).

ALTER TABLE findings ADD COLUMN IF NOT EXISTS evidence_coverage TEXT NOT NULL DEFAULT 'proxied';

ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_evidence_coverage_check;
ALTER TABLE findings ADD CONSTRAINT findings_evidence_coverage_check
    CHECK (evidence_coverage IN ('proxied', 'transcript-only'));
