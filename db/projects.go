package db

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// =====================================================================
// Project entity layer (WS4, docs/fork/DESIGN.md §5)
// =====================================================================

// Project is a row in the projects table: one engagement. Projects group tasks,
// own scope defaults (via CompanyID) and an execution-profile default, and give
// the UI a hard context switch so one client's engagement data never surfaces
// inside another.
type Project struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	NKey        string `json:"nkey"`
	Slug        string `json:"slug"`
	CompanyID   *int64 `json:"company_id,omitempty"`
	CompanyName string `json:"company_name,omitempty"`
	Description string `json:"description,omitempty"`
	// DefaultExecProfileID is inherited by tasks created in the project that do
	// not name an exec profile themselves (WS3 task bindings and per-intent
	// routing still win over it).
	DefaultExecProfileID *int64 `json:"default_exec_profile_id,omitempty"`
	// ArtifactRoot overrides where project-level outputs (report bundles,
	// exports) go; empty = <workspace_dir>/exports/.
	ArtifactRoot string `json:"artifact_root,omitempty"`
	// WorkspaceDir is the task-workspace root relative to the data dir,
	// projects/<client-slug>/<slug>, frozen at creation so a company rename or
	// re-link never moves data underneath a running engagement.
	WorkspaceDir string `json:"workspace_dir"`
	Status       string `json:"status"`
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
}

// ProjectWithStats extends Project with the engagement rollup shown in the UI.
type ProjectWithStats struct {
	Project
	TaskCount          int            `json:"task_count"`
	TasksByStatus      map[string]int `json:"tasks_by_status,omitempty"`
	FindingsBySeverity map[string]int `json:"findings_by_severity,omitempty"`
}

// Project statuses.
const (
	ProjectActive   = "active"
	ProjectArchived = "archived"
)

// noClientSlug is the client path level for projects without a company.
const noClientSlug = "_no-client"

var (
	ErrProjectNameConflict = errors.New("project name already exists")
	ErrProjectNotFound     = errors.New("project not found")
	ErrProjectHasTasks     = errors.New("project still has tasks")
	ErrProjectStatusBad    = errors.New("invalid project status")
	ErrTaskNotFound        = errors.New("task not found")
)

const (
	// MaxProjectNameRunes bounds a project name; it is a UI label, not prose.
	MaxProjectNameRunes = 200
	// MaxProjectDescriptionRunes bounds the operator-facing description.
	MaxProjectDescriptionRunes = 4096
	// maxSlugLen matches the migration 0035 slug CHECK (^[a-z0-9][a-z0-9-]{0,62}$).
	maxSlugLen = 63
)

var slugUnsafe = regexp.MustCompile(`[^a-z0-9]+`)

// slugify lowercases and folds every non [a-z0-9] run into a single dash. The
// result always satisfies the 0035 CHECK or is empty.
func slugify(s string) string {
	s = slugUnsafe.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), "-")
	s = strings.Trim(s, "-")
	if utf8.RuneCountInString(s) > maxSlugLen {
		s = strings.Trim(s[:maxSlugLen], "-")
	}
	return s
}

// projectNKey normalises a project name: lowercase + trim + collapse whitespace
// (same pattern as companyNKey).
func projectNKey(name string) string {
	return strings.Join(strings.Fields(strings.ToLower(name)), " ")
}

// ProjectStore operates on the projects table.
type ProjectStore struct{ db *DB }

// Projects returns the project store.
func (d *DB) Projects() *ProjectStore { return &ProjectStore{db: d} }

const projectCols = `p.id, p.name, p.nkey, p.slug, p.company_id,
COALESCE((SELECT c.name FROM companies c WHERE c.id = p.company_id), ''),
COALESCE(p.description, ''), p.default_exec_profile_id,
COALESCE(p.artifact_root, ''), COALESCE(p.workspace_dir, ''),
p.status, p.created_at::text, p.updated_at::text`

func scanProject(sc interface{ Scan(...any) error }) (*Project, error) {
	var p Project
	if err := sc.Scan(&p.ID, &p.Name, &p.NKey, &p.Slug, &p.CompanyID, &p.CompanyName,
		&p.Description, &p.DefaultExecProfileID, &p.ArtifactRoot, &p.WorkspaceDir,
		&p.Status, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return nil, err
	}
	return &p, nil
}

// uniqueSlugTx finds an unused slug derived from want, appending -2, -3, … on
// conflict. Callers hold no lock; the UNIQUE constraint is the backstop, and a
// lost race surfaces as a constraint error the operator can retry.
func uniqueSlugTx(tx *sql.Tx, want string) (string, error) {
	if want == "" {
		want = "project"
	}
	for i := 0; ; i++ {
		candidate := want
		if i > 0 {
			suffix := fmt.Sprintf("-%d", i+1)
			candidate = strings.Trim(want[:min(len(want), maxSlugLen-len(suffix))], "-") + suffix
		}
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM projects WHERE slug = $1)`, candidate).Scan(&exists); err != nil {
			return "", err
		}
		if !exists {
			return candidate, nil
		}
	}
}

// clientSlugTx derives the client path level from the company name; projects
// without a company nest under _no-client.
func clientSlugTx(tx *sql.Tx, companyID *int64) (string, error) {
	if companyID == nil {
		return noClientSlug, nil
	}
	var name string
	err := tx.QueryRow(`SELECT name FROM companies WHERE id = $1`, *companyID).Scan(&name)
	if err == sql.ErrNoRows {
		return "", ErrCompanyNotFound
	}
	if err != nil {
		return "", err
	}
	if slug := slugify(name); slug != "" {
		return slug, nil
	}
	return noClientSlug, nil
}

// CreateProject creates a project, deriving its slug and workspace_dir
// (projects/<client-slug>/<slug>) in the same transaction.
func (s *ProjectStore) CreateProject(name string, companyID *int64, description, artifactRoot string, defaultExecProfileID *int64) (*Project, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("project name must not be empty")
	}
	if utf8.RuneCountInString(name) > MaxProjectNameRunes {
		return nil, fmt.Errorf("project name is too long: at most %d characters", MaxProjectNameRunes)
	}
	if utf8.RuneCountInString(description) > MaxProjectDescriptionRunes {
		return nil, fmt.Errorf("project description is too long: at most %d characters", MaxProjectDescriptionRunes)
	}
	if defaultExecProfileID != nil {
		if _, err := s.db.ExecProfileUsable(*defaultExecProfileID); err != nil {
			return nil, fmt.Errorf("default exec profile: %w", err)
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	clientSlug, err := clientSlugTx(tx, companyID)
	if err != nil {
		return nil, err
	}
	slug, err := uniqueSlugTx(tx, slugify(name))
	if err != nil {
		return nil, err
	}
	workspaceDir := "projects/" + clientSlug + "/" + slug
	var id int64
	err = tx.QueryRow(`
INSERT INTO projects(name, nkey, slug, company_id, description, default_exec_profile_id, artifact_root, workspace_dir)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (nkey) DO NOTHING
RETURNING id`, name, projectNKey(name), slug, companyID, description, defaultExecProfileID, artifactRoot, workspaceDir).Scan(&id)
	if err == sql.ErrNoRows {
		return nil, ErrProjectNameConflict
	}
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetProject(id)
}

// GetProject returns one project by id (nil if not found).
func (s *ProjectStore) GetProject(id int64) (*Project, error) {
	p, err := scanProject(s.db.QueryRow(`SELECT `+projectCols+` FROM projects p WHERE p.id = $1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return p, err
}

// ListProjects returns all projects, active first, then by name.
func (s *ProjectStore) ListProjects() ([]*ProjectWithStats, error) {
	rows, err := s.db.Query(`SELECT ` + projectCols + ` FROM projects p
ORDER BY (p.status = 'active') DESC, lower(p.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ProjectWithStats
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &ProjectWithStats{Project: *p})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, p := range out {
		if err := s.hydrateStats(p); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// hydrateStats fills task/finding rollups for one project. Findings scope
// through tasks.project_id — the findings table itself stays unchanged (§5.3).
func (s *ProjectStore) hydrateStats(p *ProjectWithStats) error {
	p.TasksByStatus = map[string]int{}
	rows, err := s.db.Query(`
SELECT COALESCE(status, ''), COUNT(*) FROM tasks
WHERE project_id = $1 AND deleted_at IS NULL
GROUP BY status`, p.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			return err
		}
		p.TasksByStatus[status] = n
		p.TaskCount += n
	}
	if err := rows.Err(); err != nil {
		return err
	}
	p.FindingsBySeverity = map[string]int{}
	frows, err := s.db.Query(`
SELECT COALESCE(f.severity, ''), COUNT(*) FROM findings f
JOIN tasks t ON t.id = f.task_id
WHERE t.project_id = $1 AND t.deleted_at IS NULL
GROUP BY f.severity`, p.ID)
	if err != nil {
		return err
	}
	defer frows.Close()
	for frows.Next() {
		var sev string
		var n int
		if err := frows.Scan(&sev, &n); err != nil {
			return err
		}
		p.FindingsBySeverity[sev] = n
	}
	return frows.Err()
}

// ProjectPatch edits mutable project metadata; nil fields are left unchanged.
// Name edits never change slug or workspace_dir — paths are frozen at creation.
type ProjectPatch struct {
	Name                 *string
	Description          *string
	CompanyID            *int64
	ClearCompany         bool
	DefaultExecProfileID *int64
	ClearExecProfile     bool
	ArtifactRoot         *string
	Status               *string
}

// UpdateProject applies a metadata patch (nil if not found).
func (s *ProjectStore) UpdateProject(id int64, patch ProjectPatch) (*Project, error) {
	if patch.Status != nil && *patch.Status != ProjectActive && *patch.Status != ProjectArchived {
		return nil, ErrProjectStatusBad
	}
	if patch.Name != nil {
		*patch.Name = strings.TrimSpace(*patch.Name)
		if *patch.Name == "" {
			return nil, fmt.Errorf("project name must not be empty")
		}
		if utf8.RuneCountInString(*patch.Name) > MaxProjectNameRunes {
			return nil, fmt.Errorf("project name is too long: at most %d characters", MaxProjectNameRunes)
		}
	}
	if patch.DefaultExecProfileID != nil {
		if _, err := s.db.ExecProfileUsable(*patch.DefaultExecProfileID); err != nil {
			return nil, fmt.Errorf("default exec profile: %w", err)
		}
	}
	if patch.CompanyID != nil {
		var exists bool
		if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM companies WHERE id = $1)`, *patch.CompanyID).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			return nil, ErrCompanyNotFound
		}
	}
	var nameArg, nkeyArg any
	if patch.Name != nil {
		nameArg, nkeyArg = *patch.Name, projectNKey(*patch.Name)
	}
	err := s.db.QueryRow(`
UPDATE projects SET
	name = COALESCE($2, name),
	nkey = COALESCE($3, nkey),
	description = COALESCE($4, description),
	company_id = CASE WHEN $5::boolean THEN NULL WHEN $6::bigint IS NOT NULL THEN $6 ELSE company_id END,
	default_exec_profile_id = CASE WHEN $7::boolean THEN NULL WHEN $8::bigint IS NOT NULL THEN $8 ELSE default_exec_profile_id END,
	artifact_root = COALESCE($9, artifact_root),
	status = COALESCE($10, status)
WHERE id = $1
RETURNING id`, id, nameArg, nkeyArg, patch.Description,
		patch.ClearCompany, patch.CompanyID,
		patch.ClearExecProfile, patch.DefaultExecProfileID,
		patch.ArtifactRoot, patch.Status).Scan(new(int64))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		if strings.Contains(err.Error(), "projects_nkey_key") || strings.Contains(err.Error(), "unique") {
			return nil, ErrProjectNameConflict
		}
		return nil, err
	}
	return s.GetProject(id)
}

// DeleteProject removes a project. Tasks still referencing it block the delete
// unless detach is true, which sets their project_id NULL first (the server
// layer moves their workspaces back to the flat layout before calling this).
func (s *ProjectStore) DeleteProject(id int64, detach bool) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if detach {
		if _, err := tx.Exec(`UPDATE tasks SET project_id = NULL WHERE project_id = $1`, id); err != nil {
			return err
		}
	} else {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM tasks WHERE project_id = $1 AND deleted_at IS NULL`, id).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrProjectHasTasks
		}
		// Soft-deleted leftovers must not block the delete either; detach them so
		// a later restore never points at a missing project.
		if _, err := tx.Exec(`UPDATE tasks SET project_id = NULL WHERE project_id = $1`, id); err != nil {
			return err
		}
	}
	res, err := tx.Exec(`DELETE FROM projects WHERE id = $1`, id)
	if err != nil {
		return err
	}
	deleted, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if deleted == 0 {
		return ErrProjectNotFound
	}
	return tx.Commit()
}

// TaskWorkspaceDir returns the project workspace_dir for a task, or "" when
// the task is unassigned (flat data/tasks/<id>/ layout). This is the db half
// of the path resolver; the server prepends the data dir.
func (s *ProjectStore) TaskWorkspaceDir(taskID int64) (string, error) {
	var dir string
	err := s.db.QueryRow(`
SELECT COALESCE(p.workspace_dir, '')
FROM tasks t JOIN projects p ON p.id = t.project_id
WHERE t.id = $1 AND t.deleted_at IS NULL`, taskID).Scan(&dir)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return dir, err
}

// SetTaskProject re-points a task at a project (nil = unassign). The server
// layer moves the workspace directory first; this is the record half of the
// move. Returns the task's previous project id for the activity log.
func (s *ProjectStore) SetTaskProject(taskID int64, projectID *int64) (previous *int64, err error) {
	if projectID != nil {
		var exists bool
		if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM projects WHERE id = $1)`, *projectID).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			return nil, ErrProjectNotFound
		}
	}
	err = s.db.QueryRow(`SELECT project_id FROM tasks WHERE id = $1 AND deleted_at IS NULL`, taskID).Scan(&previous)
	if err == sql.ErrNoRows {
		return nil, ErrTaskNotFound
	}
	if err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(`UPDATE tasks SET project_id = $2 WHERE id = $1`, taskID, projectID); err != nil {
		return nil, err
	}
	return previous, nil
}

// =====================================================================
// Per-type exec-profile bindings (WS5, docs/fork/DESIGN.md §6.2)
// =====================================================================

// ProjectTypeProfile returns the exec profile bound to (project, assessment
// type), or nil when no row exists. Task creation consults it before the
// project's flat default_exec_profile_id.
func (s *ProjectStore) ProjectTypeProfile(projectID int64, assessmentType string) (*int64, error) {
	var id int64
	err := s.db.QueryRow(`SELECT exec_profile_id FROM project_type_profiles
		WHERE project_id=$1 AND assessment_type=$2`, projectID, assessmentType).Scan(&id)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &id, nil
}

// ListProjectTypeProfiles returns the project's whole per-type binding map
// (assessment_type → exec_profile_id).
func (s *ProjectStore) ListProjectTypeProfiles(projectID int64) (map[string]int64, error) {
	rows, err := s.db.Query(`SELECT assessment_type, exec_profile_id FROM project_type_profiles
		WHERE project_id=$1 ORDER BY assessment_type`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var t string
		var id int64
		if err := rows.Scan(&t, &id); err != nil {
			return nil, err
		}
		out[t] = id
	}
	return out, rows.Err()
}

// SetProjectTypeProfile upserts one (project, assessment type) → exec profile
// binding. Both endpoints are validated here so callers need no pre-checks.
func (s *ProjectStore) SetProjectTypeProfile(projectID int64, assessmentType string, execProfileID int64) error {
	if !ValidAssessmentType(assessmentType) {
		return fmt.Errorf("invalid assessment type %q", assessmentType)
	}
	project, err := s.GetProject(projectID)
	if err != nil {
		return err
	}
	if project == nil {
		return ErrProjectNotFound
	}
	if _, err := s.db.ExecProfileUsable(execProfileID); err != nil {
		return fmt.Errorf("exec profile: %w", err)
	}
	_, err = s.db.Exec(`INSERT INTO project_type_profiles(project_id, assessment_type, exec_profile_id)
		VALUES ($1,$2,$3)
		ON CONFLICT (project_id, assessment_type) DO UPDATE SET exec_profile_id=$3`,
		projectID, assessmentType, execProfileID)
	return err
}

// DeleteProjectTypeProfile drops one binding; a missing row is not an error.
func (s *ProjectStore) DeleteProjectTypeProfile(projectID int64, assessmentType string) error {
	if !ValidAssessmentType(assessmentType) {
		return fmt.Errorf("invalid assessment type %q", assessmentType)
	}
	_, err := s.db.Exec(`DELETE FROM project_type_profiles WHERE project_id=$1 AND assessment_type=$2`,
		projectID, assessmentType)
	return err
}
