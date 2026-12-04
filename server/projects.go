package server

import (
	"errors"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// WS4 §5.4: project REST API. Projects group tasks into engagements; the
// project context decides scope defaults (company), the default execution
// profile, and the on-disk workspace nesting (docs/fork/DESIGN.md §5).

// projectReq is the create/update body. Nil-able fields distinguish "leave
// unchanged" from "clear" on PATCH.
type projectReq struct {
	Name                 *string `json:"name"`
	CompanyID            *int64  `json:"company_id"`
	ClearCompany         bool    `json:"clear_company"`
	Description          *string `json:"description"`
	DefaultExecProfileID *int64  `json:"default_exec_profile_id"`
	ClearExecProfile     bool    `json:"clear_exec_profile"`
	ArtifactRoot         *string `json:"artifact_root"`
	Status               *string `json:"status"`
}

func (s *Server) listProjects(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	projects, err := s.m.pg.Projects().ListProjects()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if projects == nil {
		projects = []*db.ProjectWithStats{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": projects})
}

func (s *Server) createProject(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var req projectReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var name, description, artifactRoot string
	if req.Name != nil {
		name = *req.Name
	}
	if req.Description != nil {
		description = *req.Description
	}
	if req.ArtifactRoot != nil {
		artifactRoot = *req.ArtifactRoot
	}
	companyID := req.CompanyID
	if req.ClearCompany {
		companyID = nil
	}
	execProfileID := req.DefaultExecProfileID
	if req.ClearExecProfile {
		execProfileID = nil
	}
	p, err := s.m.pg.Projects().CreateProject(name, companyID, description, artifactRoot, execProfileID)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) getProject(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid project id")
		return
	}
	p, err := s.m.pg.Projects().GetProject(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if p == nil {
		writeErr(w, http.StatusNotFound, "project not found")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) updateProject(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid project id")
		return
	}
	var req projectReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	p, err := s.m.pg.Projects().UpdateProject(id, db.ProjectPatch{
		Name:                 req.Name,
		Description:          req.Description,
		CompanyID:            req.CompanyID,
		ClearCompany:         req.ClearCompany,
		DefaultExecProfileID: req.DefaultExecProfileID,
		ClearExecProfile:     req.ClearExecProfile,
		ArtifactRoot:         req.ArtifactRoot,
		Status:               req.Status,
	})
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	if p == nil {
		writeErr(w, http.StatusNotFound, "project not found")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) deleteProject(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid project id")
		return
	}
	detach := r.URL.Query().Get("detach") == "true"
	if detach {
		// Move every referencing task's workspace back to the flat layout
		// before the record detach (the reverse of moveTaskProject).
		if err := s.detachProjectWorkspaces(id); err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
	}
	if err := s.m.pg.Projects().DeleteProject(id, detach); err != nil {
		writeProjectErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

// detachProjectWorkspaces moves the workspaces of a project's tasks back to
// the flat layout. Any task that cannot move (still running, clashing path)
// refuses the whole delete so a project never disappears out from under live
// data.
func (s *Server) detachProjectWorkspaces(projectID int64) error {
	for _, t := range s.m.List() {
		tid, _ := strconv.ParseInt(t.ID, 10, 64)
		if tid == 0 || t.ProjectID == nil || *t.ProjectID != projectID {
			continue
		}
		if err := s.checkTaskWorkspaceMovable(t); err != nil {
			return err
		}
		flat := filepath.Join(s.m.dir, "tasks", t.ID)
		if _, err := moveTaskWorkspace(taskDataDir(s.m.pg, s.m.dir, tid), flat); err != nil {
			return err
		}
	}
	return nil
}

// moveTaskProject re-binds a task to a project (or unassigns it with a null
// project_id), moving the workspace directory to match. The task must be
// stopped (never started or terminal): a running or paused task keeps its
// sandbox mounted on the workspace, so a move under it would corrupt the
// mount.
func (s *Server) moveTaskProject(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var req struct {
		ProjectID *int64 `json:"project_id"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.checkTaskWorkspaceMovable(t); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	tid, _ := strconv.ParseInt(t.ID, 10, 64)
	oldDir := taskDataDir(s.m.pg, s.m.dir, tid)
	newDir := filepath.Join(s.m.dir, "tasks", t.ID)
	var projectName string
	if req.ProjectID != nil {
		p, err := s.m.pg.Projects().GetProject(*req.ProjectID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if p == nil {
			writeErr(w, http.StatusNotFound, "project not found")
			return
		}
		projectName = p.Name
		newDir = filepath.Join(s.m.dir, filepath.FromSlash(p.WorkspaceDir), "tasks", t.ID)
	}
	if oldDir != newDir {
		if _, err := moveTaskWorkspace(oldDir, newDir); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	previous, err := s.m.pg.Projects().SetTaskProject(tid, req.ProjectID)
	if err != nil {
		if oldDir != newDir {
			// The record half failed; put the files back so path and row agree.
			if _, rbErr := moveTaskWorkspace(newDir, oldDir); rbErr != nil {
				log.Printf("[projects] rollback of workspace move for task %d failed: %v", tid, rbErr)
			}
		}
		writeProjectErr(w, err)
		return
	}
	t.ProjectID = req.ProjectID
	t.ProjectName = projectName
	if (previous == nil) != (req.ProjectID == nil) || (previous != nil && req.ProjectID != nil && *previous != *req.ProjectID) {
		summary := "Task unassigned from project"
		if req.ProjectID != nil {
			summary = "Task assigned to project " + projectName
		}
		if _, err := s.m.pg.Exploration(t.ExpID).AppendActivity(db.Activity{
			Worker: "system", Kind: "project_changed", Summary: summary,
		}); err != nil {
			log.Printf("[projects] record project change for task %d: %v", tid, err)
		}
	}
	writeJSON(w, http.StatusOK, taskDTO(t, s.resolvedTaskStatus(t)))
}

// checkTaskWorkspaceMovable refuses moves for tasks whose sandbox may still
// hold the workspace: running, paused, or queued. Never-started ("created")
// and terminal tasks are safe.
func (s *Server) checkTaskWorkspaceMovable(t *Task) error {
	status := s.resolvedTaskStatus(t)
	switch status {
	case "created", "done", "failed", "timeout":
		return nil
	default:
		return errors.New("stop the task before moving it between projects (running, paused and queued tasks keep their workspace mounted)")
	}
}

func writeProjectErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrProjectNameConflict):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, db.ErrProjectNotFound), errors.Is(err, db.ErrTaskNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, db.ErrProjectHasTasks):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, db.ErrCompanyNotFound), errors.Is(err, db.ErrProjectStatusBad):
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

// =====================================================================
// Per-type exec-profile bindings (WS5 §6.2/§6.4)
// =====================================================================

// projectTypeProfiles serves the project's per-assessment-type exec profile
// bindings as a map (assessment_type → exec_profile_id).
func (s *Server) getProjectTypeProfiles(w http.ResponseWriter, r *http.Request) {
	projectID := int64(atoiDefault(r.PathValue("id"), 0))
	if projectID <= 0 || s.m.pg == nil {
		writeErr(w, http.StatusBadRequest, "bad project id")
		return
	}
	profiles, err := s.m.pg.Projects().ListProjectTypeProfiles(projectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"type_profiles": profiles})
}

// setProjectTypeProfile upserts one (project, assessment type) → exec profile
// binding. exec_profile_id = 0 removes the binding.
func (s *Server) setProjectTypeProfile(w http.ResponseWriter, r *http.Request) {
	projectID := int64(atoiDefault(r.PathValue("id"), 0))
	assessmentType := r.PathValue("type")
	if projectID <= 0 || s.m.pg == nil {
		writeErr(w, http.StatusBadRequest, "bad project id")
		return
	}
	if !db.ValidAssessmentType(assessmentType) {
		writeErr(w, http.StatusBadRequest, "assessment type must be one of: "+strings.Join(db.AssessmentTypes(), ", "))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	var req struct {
		ExecProfileID int64 `json:"exec_profile_id"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	store := s.m.pg.Projects()
	var err error
	if req.ExecProfileID == 0 {
		err = store.DeleteProjectTypeProfile(projectID, assessmentType)
	} else {
		err = store.SetProjectTypeProfile(projectID, assessmentType, req.ExecProfileID)
	}
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	profiles, err := store.ListProjectTypeProfiles(projectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"type_profiles": profiles})
}
