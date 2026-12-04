-- WS5 (assessment types): tasks carry an assessment_type that drives goal
-- decomposition guidance, the creation-time reviewer-mode default, the
-- per-type exec-profile binding on the owning project, and the asset
-- vocabulary (docs/fork/DESIGN.md §6).
--
-- tasks.assessment_type: existing rows migrate to 'webapp' — that preserves
-- today's behavior, which is webapp-shaped. Fixed CHECK enum (same pattern as
-- reviewer_mode); adding a type later is a one-line migration.

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS assessment_type TEXT NOT NULL DEFAULT 'webapp';

ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_assessment_type_check;
ALTER TABLE tasks ADD CONSTRAINT tasks_assessment_type_check
    CHECK (assessment_type IN ('webapp','api','external','internal','mobile','wireless','generic'));

-- Asset vocabulary extensions for the new assessment types: mobile_app (a
-- mobile package under test), ssid (a wireless network), ad_object (an Active
-- Directory object — user/group/computer — e.g. imported from BloodHound).
ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_type_check;
ALTER TABLE assets ADD CONSTRAINT assets_type_check
    CHECK (type IN (
        'root_domain','ip','subdomain','app','service','endpoint',
        'mobile_app','ssid','ad_object'
    ));

-- project_type_profiles: "configure the execution profile of each
-- sub-assessment type at project setup" — the per-type binding resolved at
-- task creation (explicit pick → this table → projects.default_exec_profile_id
-- → none). Runtime resolution (WS3: per-intent payload, argv rules) is
-- unaffected; this only fills tasks.exec_profile_id.
CREATE TABLE IF NOT EXISTS project_type_profiles (
    project_id      BIGINT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    assessment_type TEXT   NOT NULL,
    exec_profile_id BIGINT NOT NULL REFERENCES exec_profiles(id) ON DELETE CASCADE,
    PRIMARY KEY (project_id, assessment_type)
);

ALTER TABLE project_type_profiles DROP CONSTRAINT IF EXISTS ptp_type_check;
ALTER TABLE project_type_profiles ADD CONSTRAINT ptp_type_check
    CHECK (assessment_type IN ('webapp','api','external','internal','mobile','wireless','generic'));
