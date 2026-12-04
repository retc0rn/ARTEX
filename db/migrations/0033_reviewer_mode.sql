-- WS2 (reviewer agent): per-task reviewer gate switch.
--
-- reviewer_mode decides when the reviewer agent vets a finished worker intent
-- before it settles (docs/fork/DESIGN.md §3):
--   off        — never review (default; pre-WS2 behavior)
--   on-failure — review runs that settled non-done, wrote nothing, or reported
--                findings (the finding gate)
--   always     — review every pool-worker run
--
-- The CHECK is named so a later migration can ALTER or DROP it by name (repo
-- convention, see 0029_users.sql).

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS reviewer_mode TEXT NOT NULL DEFAULT 'off';

ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_reviewer_mode_check;
ALTER TABLE tasks ADD CONSTRAINT tasks_reviewer_mode_check
    CHECK (reviewer_mode IN ('off', 'on-failure', 'always'));
