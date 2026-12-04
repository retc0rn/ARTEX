package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const (
	maxTaskNameRunes           = 200
	maxTaskMetadataRequestSize = 16 << 10
)

// updateTaskMetadata changes list-only task metadata. It intentionally does not
// touch lifecycle state, scheduling, or the task's immutable description/goal.
func (s *Server) updateTaskMetadata(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if _, ok := s.m.Task(taskID); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskMetadataRequestSize)
	var request struct {
		Name          *string `json:"name"`
		Pinned        *bool   `json:"pinned"`
		PlanQuietMode *bool   `json:"plan_quiet_mode"`
		TargetGate    *bool   `json:"target_gate"`
		ReviewerMode  *string `json:"reviewer_mode"`
		// ExecProfileID rebinds the task's WS3 execution profile; 0 clears the
		// binding back to the default runner. Omitted = leave unchanged.
		ExecProfileID *int64 `json:"exec_profile_id"`
		// AssessmentType retags the task's WS5 engagement kind. Omitted = leave
		// unchanged.
		AssessmentType *string `json:"assessment_type"`
	}
	if err := decode(w, r, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if request.Name == nil && request.Pinned == nil && request.PlanQuietMode == nil && request.TargetGate == nil && request.ReviewerMode == nil && request.ExecProfileID == nil && request.AssessmentType == nil {
		writeErr(w, http.StatusBadRequest, "at least one of name, pinned, plan_quiet_mode, target_gate, reviewer_mode, exec_profile_id or assessment_type must be provided")
		return
	}
	if request.ReviewerMode != nil && !db.ValidReviewerMode(*request.ReviewerMode) {
		writeErr(w, http.StatusBadRequest, "reviewer_mode must be one of: off, on-failure, always")
		return
	}
	if request.AssessmentType != nil && !db.ValidAssessmentType(*request.AssessmentType) {
		writeErr(w, http.StatusBadRequest, "assessment_type must be one of: "+strings.Join(db.AssessmentTypes(), ", "))
		return
	}
	if request.Name != nil {
		name := strings.TrimSpace(*request.Name)
		if name == "" {
			writeErr(w, http.StatusBadRequest, "task name cannot be empty")
			return
		}
		if utf8.RuneCountInString(name) > maxTaskNameRunes {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("task name must be at most %d characters", maxTaskNameRunes))
			return
		}
		request.Name = &name
	}
	patch := db.TaskPatch{Name: request.Name, Pinned: request.Pinned, PlanQuietMode: request.PlanQuietMode, TargetGate: request.TargetGate, ReviewerMode: request.ReviewerMode, AssessmentType: request.AssessmentType}
	if request.ExecProfileID != nil {
		if *request.ExecProfileID == 0 {
			patch.ClearExecProfile = true
		} else {
			if *request.ExecProfileID < 0 || s.m.pg == nil {
				writeErr(w, http.StatusBadRequest, "exec_profile_id must be a positive profile id, or 0 to clear")
				return
			}
			if _, err := s.m.pg.ExecProfileUsable(*request.ExecProfileID); err != nil {
				writeErr(w, http.StatusBadRequest, "exec_profile_id: "+err.Error())
				return
			}
			patch.ExecProfileID = request.ExecProfileID
		}
	}
	if patch.TargetGate != nil {
		patch.ChangedBy = s.approver(r)
		patch.ClientIP = clientIP(r, s.trustedProxies)
	}
	task, err := s.m.UpdateTaskMetadata(taskID, patch)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if request.AssessmentType != nil {
		s.applyAssessmentType(taskID, task.AssessmentType)
	}
	writeJSON(w, http.StatusOK, taskDTO(task, s.resolvedTaskStatus(task)))
}

// applyAssessmentType pushes a WS5 assessment-type change into the cached
// per-task agent bundle so the next planner/worker/reviewer run renders the new
// type banner. Nil-safe: no bundle cached yet = nothing to update.
func (s *Server) applyAssessmentType(taskID, assessmentType string) {
	s.taskAgentMu.Lock()
	defer s.taskAgentMu.Unlock()
	if b := s.taskAgents[taskID]; b != nil {
		b.wk.SetAssessmentType(assessmentType)
		b.pl.SetAssessmentType(assessmentType)
		b.main.SetAssessmentType(assessmentType)
		b.rv.SetAssessmentType(assessmentType)
	}
}
