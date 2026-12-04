-- WS4 (project segregation): one engagement = one project. Projects group tasks,
-- own scope defaults (via company_id) and execution-profile defaults, and give the
-- UI a hard context switch so one client's engagement data never surfaces inside
-- another (docs/fork/DESIGN.md §5).
--
-- projects: slug is the filesystem-safe identity used for the artifact root;
-- nkey is the normalized-name uniqueness key (same pattern as companies).
-- artifact_root overrides where project-level outputs (report bundles, exports)
-- go; empty = data/projects/<slug>/. Task workspaces stay at data/tasks/<id>/
-- regardless — projects are a grouping layer, not a disk-layout change.
--
-- tasks.project_id is nullable: existing tasks stay unassigned ("No project" in
-- the UI) and can be moved later. ON DELETE SET NULL keeps a project delete from
-- cascading into tasks.

CREATE TABLE IF NOT EXISTS projects (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT NOT NULL,
    nkey           TEXT NOT NULL UNIQUE,
    slug           TEXT NOT NULL UNIQUE,
    company_id     BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    description    TEXT NOT NULL DEFAULT '',
    default_exec_profile_id BIGINT REFERENCES exec_profiles(id) ON DELETE SET NULL,
    artifact_root  TEXT NOT NULL DEFAULT '',
    workspace_dir  TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT 'active',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE projects DROP CONSTRAINT IF EXISTS projects_status_check;
ALTER TABLE projects ADD CONSTRAINT projects_status_check
    CHECK (status IN ('active', 'archived'));

ALTER TABLE projects DROP CONSTRAINT IF EXISTS projects_slug_check;
ALTER TABLE projects ADD CONSTRAINT projects_slug_check
    CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$');

DROP TRIGGER IF EXISTS trg_projects_upd ON projects;
CREATE TRIGGER trg_projects_upd BEFORE UPDATE ON projects
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS project_id BIGINT;

ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_project_id_fkey;
ALTER TABLE tasks ADD CONSTRAINT tasks_project_id_fkey
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_tasks_project ON tasks(project_id, created_at DESC)
    WHERE deleted_at IS NULL AND project_id IS NOT NULL;
