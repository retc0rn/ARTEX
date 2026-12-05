package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"path"
	"strconv"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// WS3 (docs/fork/DESIGN.md §4.1/§4.3): ExecRouter is the panel-side
// SandboxClient that routes each exec to the default artex-runner client or to
// an SSH profile runner. Resolution order (first hit wins):
//
//  1. per-intent override (ExecRequest.ExecProfileID; set by the engine from
//     the planner-approved intent payload),
//  2. the task binding (tasks.exec_profile_id),
//  3. global argv-prefix rules (exec_route_rules; longest prefix on argv[0]),
//  4. the default runner (today's behavior).
//
// Resolution failures fail closed: the call errors and ExecInSandbox's
// OnUnavailable pauses the task, same as runner-unavailable.
type ExecRouter struct {
	def SandboxClient
	pg  *db.DB

	mu      sync.Mutex
	runners map[int64]*sandbox.SSHRunner
	// unproxied records (taskID → intentID) for execs routed to an SSH profile
	// without an upstream proxy: the MITM proxy never saw that traffic, so
	// findings from those intents are flagged evidence_coverage='transcript-only'
	// (WS3 §4.6). In-memory is deliberate: the flag describes THIS panel run's
	// tracing; a restart clears it like any other live-run state.
	unproxied map[string]map[int64]bool

	// OnTranscript receives every SSH exec's audit record (WS3 §4.6); the
	// server wires it to the task activity log. OnSyncNote reports sync
	// milestones the same way.
	OnTranscript func(sandbox.SSHTranscript)
	OnSyncNote   func(taskID, note string)
	// OnHostKeyPinned is called after a TOFU host key is persisted, so the UI
	// can show it for verification.
	OnHostKeyPinned func(profileID int64, authorizedKey string)
}

// routeArgv0 picks the program name a route rule should match. Every Bash tool
// call arrives as ["bash","-c", script], so matching argv[0] directly would
// never fire a rule — unwrap the shell wrapper and match the script's leading
// program instead. Scripts that are not one simple literal command (pipes,
// &&, expansions, redirects) deliberately do not route: the whole exec would
// land on the profile, so an ambiguous script stays on the default runner.
func routeArgv0(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	if len(argv) == 3 && argv[1] == "-c" {
		switch path.Base(argv[0]) {
		case "bash", "sh":
			if prefix, err := intercept.ArgvPrefix(argv[2]); err == nil && len(prefix) > 0 {
				return prefix[0]
			}
			return ""
		}
	}
	return argv[0]
}

// execProfileOverride reads the WS3 per-intent routing override from an intent
// payload ("exec_profile": <profile id>); nil when absent or not a positive id.
func execProfileOverride(payload json.RawMessage) *int64 {
	if len(payload) == 0 {
		return nil
	}
	var p struct {
		ExecProfile *int64 `json:"exec_profile"`
	}
	if json.Unmarshal(payload, &p) != nil || p.ExecProfile == nil || *p.ExecProfile <= 0 {
		return nil
	}
	return p.ExecProfile
}

// NewExecRouter wraps the default runner client; pg may be nil (routing then
// always falls to the default).
func NewExecRouter(def SandboxClient, pg *db.DB) *ExecRouter {
	return &ExecRouter{def: def, pg: pg, runners: map[int64]*sandbox.SSHRunner{}, unproxied: map[string]map[int64]bool{}}
}

// Health reports the default runner's health; per-profile health is checked
// explicitly via the profile test endpoint instead.
func (r *ExecRouter) Health(ctx context.Context) (sandbox.HealthResponse, error) {
	return r.def.Health(ctx)
}

// Exec resolves the profile for (task, argv) and dispatches.
func (r *ExecRouter) Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	runner, err := r.resolve(ctx, taskID, req)
	if err != nil {
		return sandbox.ExecResponse{}, err
	}
	if runner == nil {
		return r.def.Exec(ctx, taskID, req)
	}
	// WS3 §4.6: an SSH profile without an upstream proxy means this traffic
	// bypasses the MITM proxy — mark the intent so its findings are flagged
	// transcript-only.
	if runner.Profile().UpstreamProxy == "" && req.IntentID > 0 {
		r.markUnproxied(taskID, req.IntentID)
	}
	return runner.Exec(ctx, taskID, req)
}

// markUnproxied records that an intent ran an exec over an unproxied SSH profile.
func (r *ExecRouter) markUnproxied(taskID string, intentID int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.unproxied[taskID]
	if m == nil {
		m = map[int64]bool{}
		r.unproxied[taskID] = m
	}
	m[intentID] = true
}

// UnproxiedSSH reports whether the intent ran any exec over an unproxied SSH
// profile (WS3 §4.6 evidence-coverage flag).
func (r *ExecRouter) UnproxiedSSH(taskID string, intentID int64) bool {
	if r == nil || intentID <= 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.unproxied[taskID][intentID]
}

// Kill fans out to the default runner and every SSH runner the task touched.
func (r *ExecRouter) Kill(ctx context.Context, taskID string) (sandbox.KillResponse, error) {
	resp, err := r.def.Kill(ctx, taskID)
	for _, sr := range r.runnersFor(taskID) {
		if kerr := sr.Kill(ctx, taskID); kerr != nil {
			log.Printf("[exec-router] ssh kill task %s profile %d: %v", taskID, sr.Profile().ID, kerr)
		}
	}
	return resp, err
}

// Delete fans out like Kill; remote workspaces of profiles the task touched are
// removed too.
func (r *ExecRouter) Delete(ctx context.Context, taskID string) (sandbox.DeleteResponse, error) {
	resp, err := r.def.Delete(ctx, taskID)
	for _, sr := range r.runnersFor(taskID) {
		if derr := sr.Delete(ctx, taskID); derr != nil {
			log.Printf("[exec-router] ssh delete task %s profile %d: %v", taskID, sr.Profile().ID, derr)
		}
	}
	return resp, err
}

func (r *ExecRouter) runnersFor(taskID string) []*sandbox.SSHRunner {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*sandbox.SSHRunner
	for _, sr := range r.runners {
		if sr.HasTask(taskID) {
			out = append(out, sr)
		}
	}
	return out
}

// resolve returns the SSH runner to use, or nil for the default runner.
func (r *ExecRouter) resolve(ctx context.Context, taskID string, req sandbox.ExecRequest) (*sandbox.SSHRunner, error) {
	if r.pg == nil {
		return nil, nil
	}
	var profileID *int64
	if req.ExecProfileID != nil {
		profileID = req.ExecProfileID
	} else if tid, err := strconv.ParseInt(taskID, 10, 64); err == nil && tid > 0 {
		bound, err := r.pg.TaskExecProfile(tid)
		if err != nil {
			return nil, fmt.Errorf("resolve exec profile for task %s: %w", taskID, err)
		}
		if bound != nil {
			profileID = bound
		} else if argv0 := routeArgv0(req.Argv); argv0 != "" {
			routed, ok, err := r.pg.ResolveExecRoute(argv0)
			if err != nil {
				return nil, fmt.Errorf("resolve exec route for %q: %w", argv0, err)
			}
			if ok {
				profileID = &routed
			}
		}
	}
	if profileID == nil {
		return nil, nil
	}
	kind, err := r.pg.ExecProfileUsable(*profileID)
	if err != nil {
		return nil, err
	}
	if kind == db.ExecProfileLocal {
		return nil, nil
	}
	return r.runnerFor(*profileID)
}

// runnerFor returns the cached runner for a profile, building it on first use
// from the stored profile + opened secrets.
func (r *ExecRouter) runnerFor(id int64) (*sandbox.SSHRunner, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if sr, ok := r.runners[id]; ok {
		return sr, nil
	}
	p, err := r.pg.GetExecProfile(id)
	if err != nil {
		return nil, fmt.Errorf("load exec profile %d: %w", id, err)
	}
	key, pass, err := r.pg.ExecProfileSecrets(id)
	if err != nil {
		return nil, fmt.Errorf("open exec profile %d secrets: %w", id, err)
	}
	sr, err := sandbox.NewSSHRunner(sandbox.SSHProfile{
		ID:            p.ID,
		Name:          p.Name,
		Host:          p.Host,
		Port:          p.Port,
		Username:      p.Username,
		AuthKind:      p.AuthKind,
		KeyPEM:        key,
		Password:      pass,
		HostKey:       p.HostKey,
		RemoteRoot:    p.RemoteRoot,
		UpstreamProxy: p.UpstreamProxy,
		Concurrency:   p.Concurrency,
		OnHostKeyTOFU: func(authorizedKey string) (bool, error) {
			// TOFU: persist the first-seen key (only an empty slot accepts it),
			// then accept either way — a concurrent first-connect observed the
			// same host key we did.
			if _, err := r.pg.RecordExecProfileHostKey(id, authorizedKey); err != nil {
				return false, fmt.Errorf("pin host key: %w", err)
			}
			if r.OnHostKeyPinned != nil {
				r.OnHostKeyPinned(id, authorizedKey)
			}
			log.Printf("[exec-router] profile %q: pinned first-seen host key %s", p.Name, authorizedKey)
			return true, nil
		},
		OnTranscript: r.OnTranscript,
		OnSyncNote:   r.OnSyncNote,
	})
	if err != nil {
		return nil, fmt.Errorf("build ssh runner for profile %q: %w", p.Name, err)
	}
	r.runners[id] = sr
	return sr, nil
}

// DropProfile evicts a cached runner after a profile update/delete so the next
// exec rebuilds it from the stored config.
func (r *ExecRouter) DropProfile(id int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.runners, id)
}
