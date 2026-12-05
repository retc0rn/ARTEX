package server

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestExecProfileOverride(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{"text": "crack hashes", "exec_profile": 7})
	if got := execProfileOverride(payload); got == nil || *got != 7 {
		t.Fatalf("override = %v, want 7", got)
	}
	for _, raw := range []string{`{"text":"no override"}`, `{"exec_profile":0}`, `{"exec_profile":-3}`, `not json`, ``} {
		if got := execProfileOverride(json.RawMessage(raw)); got != nil {
			t.Errorf("execProfileOverride(%q) = %v, want nil", raw, got)
		}
	}
}

// execStubClient records calls; every Exec is answered with exit 0.
type execStubClient struct {
	execs []sandbox.ExecRequest
}

func (s *execStubClient) Health(context.Context) (sandbox.HealthResponse, error) {
	return sandbox.HealthResponse{OK: true, Docker: true}, nil
}
func (s *execStubClient) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	s.execs = append(s.execs, req)
	return sandbox.ExecResponse{ExitCode: 0}, nil
}
func (s *execStubClient) Kill(context.Context, string) (sandbox.KillResponse, error) {
	return sandbox.KillResponse{Killed: true}, nil
}
func (s *execStubClient) Delete(context.Context, string) (sandbox.DeleteResponse, error) {
	return sandbox.DeleteResponse{Deleted: true}, nil
}

// With no database the router must pass every call straight to the default runner.
func TestExecRouterDefaultWithoutDB(t *testing.T) {
	stub := &execStubClient{}
	r := NewExecRouter(stub, nil)
	resp, err := r.Exec(context.Background(), "5", sandbox.ExecRequest{Argv: []string{"nmap", "-sV", "10.0.0.1"}})
	if err != nil || resp.ExitCode != 0 {
		t.Fatalf("exec: %+v %v", resp, err)
	}
	if len(stub.execs) != 1 {
		t.Fatalf("default runner saw %d execs, want 1", len(stub.execs))
	}
	if _, err := r.Kill(context.Background(), "5"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Delete(context.Background(), "5"); err != nil {
		t.Fatal(err)
	}
}

// The §4.6 evidence-coverage flag: markUnproxied/UnproxiedSSH track which
// (task, intent) pairs ran exec over an SSH profile without an upstream proxy.
func TestExecRouterUnproxiedTracking(t *testing.T) {
	r := NewExecRouter(&execStubClient{}, nil)
	if r.UnproxiedSSH("7", 42) {
		t.Fatal("fresh router must not report unproxied execs")
	}
	r.markUnproxied("7", 42)
	if !r.UnproxiedSSH("7", 42) {
		t.Fatal("marked (task, intent) not reported")
	}
	for _, tc := range [][2]any{{"7", 43}, {"8", 42}, {"", 42}} {
		if r.UnproxiedSSH(tc[0].(string), int64(tc[1].(int))) {
			t.Errorf("unrelated pair %v reported as unproxied", tc)
		}
	}
	if r.UnproxiedSSH("7", 0) {
		t.Error("intent id 0 must never be reported")
	}
	var nilRouter *ExecRouter
	if nilRouter.UnproxiedSSH("7", 42) {
		t.Error("nil router must be safe and report false")
	}
}
