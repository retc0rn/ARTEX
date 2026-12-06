package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// WS3 §4.7: execution-profile REST API. Secrets (SSH key/password) are
// write-only over the API: create/update accept them, list/get return only the
// Has* flags. Host keys are visible (they are public keys, pinned via TOFU).

// execProfileReq is the create/update body. Secrets arrive in plaintext over
// the authenticated channel and are sealed before they touch the database.
type execProfileReq struct {
	Name          string `json:"name"`
	Kind          string `json:"kind"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	AuthKind      string `json:"auth_kind"`
	SSHKey        string `json:"ssh_key"`
	SSHPassword   string `json:"ssh_password"`
	HostKey       string `json:"host_key"`
	RemoteRoot    string `json:"remote_root"`
	UpstreamProxy string `json:"upstream_proxy"`
	Concurrency   int    `json:"concurrency"`
	Enabled       *bool  `json:"enabled"`
}

func (s *Server) listExecProfiles(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	profiles, err := s.m.pg.ListExecProfiles()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if profiles == nil {
		profiles = []db.ExecProfile{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": profiles})
}

func (s *Server) createExecProfile(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var req execProfileReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	id, err := s.m.pg.CreateExecProfile(db.ExecProfile{
		Name:          req.Name,
		Kind:          req.Kind,
		Host:          req.Host,
		Port:          req.Port,
		Username:      req.Username,
		AuthKind:      req.AuthKind,
		SSHKey:        req.SSHKey,
		SSHPassword:   req.SSHPassword,
		HostKey:       req.HostKey,
		RemoteRoot:    req.RemoteRoot,
		UpstreamProxy: req.UpstreamProxy,
		Concurrency:   req.Concurrency,
		Enabled:       enabled,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	p, err := s.m.pg.GetExecProfile(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) updateExecProfile(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid profile id")
		return
	}
	// Pointer fields distinguish absent from empty; secrets re-seal only when
	// present in the request.
	var req struct {
		Name          *string `json:"name"`
		Host          *string `json:"host"`
		Port          *int    `json:"port"`
		Username      *string `json:"username"`
		AuthKind      *string `json:"auth_kind"`
		SSHKey        *string `json:"ssh_key"`
		SSHPassword   *string `json:"ssh_password"`
		HostKey       *string `json:"host_key"`
		RemoteRoot    *string `json:"remote_root"`
		UpstreamProxy *string `json:"upstream_proxy"`
		Concurrency   *int    `json:"concurrency"`
		Enabled       *bool   `json:"enabled"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	p, err := s.m.pg.UpdateExecProfile(id, db.ExecProfilePatch{
		Name:          req.Name,
		Host:          req.Host,
		Port:          req.Port,
		Username:      req.Username,
		AuthKind:      req.AuthKind,
		SSHKey:        req.SSHKey,
		SSHPassword:   req.SSHPassword,
		HostKey:       req.HostKey,
		RemoteRoot:    req.RemoteRoot,
		UpstreamProxy: req.UpstreamProxy,
		Concurrency:   req.Concurrency,
		Enabled:       req.Enabled,
	})
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "profile not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.execRouter != nil {
		s.execRouter.DropProfile(id)
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) deleteExecProfile(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid profile id")
		return
	}
	if err := s.m.pg.DeleteExecProfile(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "profile not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.execRouter != nil {
		s.execRouter.DropProfile(id)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

// testExecProfile pings the profile: SSH connect + auth + a trivial remote
// command, reporting latency and the remote uname. The first connect performs
// the TOFU host-key pin (WS3 §4.9).
func (s *Server) testExecProfile(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid profile id")
		return
	}
	if s.execRouter == nil {
		writeErr(w, http.StatusConflict, "sandbox is not in required mode; profiles need the runner stack")
		return
	}
	runner, err := s.execRouter.runnerFor(id)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	// PingInfo proves remote execution, not just connect+auth: the response
	// carries the remote `uname -a` line.
	uname, pingErr := runner.PingInfo(ctx)
	out := map[string]any{
		"ok":         pingErr == nil,
		"latency_ms": time.Since(started).Milliseconds(),
	}
	if uname != "" {
		out["remote"] = uname
	}
	if pingErr != nil {
		out["error"] = pingErr.Error()
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) listExecRouteRules(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	rules, err := s.m.pg.ListExecRouteRules()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rules == nil {
		rules = []db.ExecRouteRule{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) putExecRouteRule(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var req struct {
		ArgvPrefix string `json:"argv_prefix"`
		ProfileID  int64  `json:"profile_id"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.ArgvPrefix) == "" || req.ProfileID <= 0 {
		writeErr(w, http.StatusBadRequest, "argv_prefix and a positive profile_id are required")
		return
	}
	if _, err := s.m.pg.ExecProfileUsable(req.ProfileID); err != nil {
		writeErr(w, http.StatusBadRequest, "profile_id: "+err.Error())
		return
	}
	if err := s.m.pg.SetExecRouteRule(req.ArgvPrefix, req.ProfileID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.listExecRouteRules(w, r)
}

func (s *Server) deleteExecRouteRule(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	prefix := r.PathValue("prefix")
	if strings.TrimSpace(prefix) == "" {
		writeErr(w, http.StatusBadRequest, "prefix is required")
		return
	}
	if err := s.m.pg.DeleteExecRouteRule(prefix); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "rule not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

// recordExecTranscript appends one SSH exec's audit record to the task activity
// log (WS3 §4.6). The MITM proxy never sees SSH-routed traffic, so this
// transcript is the evidence trail; env values and secrets never appear in it.
func (s *Server) recordExecTranscript(tr sandbox.SSHTranscript) {
	if s.m == nil {
		return
	}
	t, ok := s.m.Task(tr.TaskID)
	if !ok {
		return
	}
	metadata, err := json.Marshal(map[string]any{
		"task_id": tr.TaskID, "profile_id": tr.ProfileID, "profile": tr.ProfileName,
		"argv": tr.Argv, "workdir": tr.Workdir, "env_keys": tr.EnvKeys,
		"started_at": tr.StartedAt, "duration_ms": tr.DurationMS,
		"exit_code": tr.ExitCode, "timed_out": tr.TimedOut, "truncated": tr.Truncated,
		"stdout_sha256": tr.StdoutSHA256, "stderr_sha256": tr.StderrSHA256,
		"stdout_tail": tr.StdoutTail, "stderr_tail": tr.StderrTail,
	})
	if err != nil {
		return
	}
	summary := fmt.Sprintf("SSH exec on %s: %s (exit %d, %dms)", tr.ProfileName, strings.Join(tr.Argv, " "), tr.ExitCode, tr.DurationMS)
	if tr.TimedOut {
		summary = fmt.Sprintf("SSH exec on %s: %s (timed out after %dms)", tr.ProfileName, strings.Join(tr.Argv, " "), tr.DurationMS)
	}
	act := db.Activity{
		Worker: "exec:" + tr.ProfileName, Kind: "exec_transcript",
		Summary: summary, Metadata: metadata,
	}
	if tr.IntentID > 0 {
		iid := tr.IntentID
		act.NodeID = &iid // intent linkage: the transcript shows under its work
	}
	s.engine.emitActivity(t, act)
}

// recordExecSyncNote appends a workspace sync milestone to the task activity.
func (s *Server) recordExecSyncNote(taskID, note string) {
	if s.m == nil {
		return
	}
	t, ok := s.m.Task(taskID)
	if !ok {
		return
	}
	s.engine.emitActivity(t, db.Activity{
		Worker: "exec-router", Kind: "exec_sync",
		Summary: "SSH workspace sync: " + note,
	})
}
