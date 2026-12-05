package agent

// WS3 §4.3 rule 1: route_exec_profile (planner) — same-as-binding applies
// immediately, differing overrides park the intent and ask the operator,
// "default" clears, unknown/disabled profiles refuse, non-open intents refuse.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestRouteExecProfileSeededForPlanner(t *testing.T) {
	ts := NewToolSet(nil, "")
	if !toolNameSet(ts.PlannerTools())["route_exec_profile"] {
		t.Fatal("PlannerTools missing route_exec_profile")
	}
}

func callRouteExecProfile(t *testing.T, ts *ToolSet, payload any) (string, bool) {
	t.Helper()
	raw, _ := json.Marshal(payload)
	res, err := ts.routeExecProfile().Call(context.Background(), raw, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	text := res.Flatten()
	return text, res.IsError
}

func TestRouteExecProfileFlow(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	profA, err := d.CreateExecProfile(db.ExecProfile{
		Name: "t-route-kali", Host: "192.0.2.10", Username: "kali",
		AuthKind: db.ExecAuthKey, SSHKey: "-----BEGIN TEST KEY-----\nfake\n-----END TEST KEY-----",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteExecProfile(profA) })
	profB, err := d.CreateExecProfile(db.ExecProfile{
		Name: "t-route-gpu", Host: "192.0.2.20", Username: "root",
		AuthKind: db.ExecAuthKey, SSHKey: "-----BEGIN TEST KEY-----\nfake\n-----END TEST KEY-----",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteExecProfile(profB) })

	task, err := d.CreateTaskWithOptions("route_exec", "route.example.com", db.TaskCreateOptions{
		ExecProfileID: &profA,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(store, "planner")
	tsx.SetTaskID(task.ID)

	var asks []string
	tsx.SetExecRouter(&ExecRouteBackend{
		ResolveProfile: func(ref string) (*ExecProfileRef, error) {
			p, err := d.ExecProfileByName(ref)
			if err != nil {
				return nil, nil
			}
			if _, uerr := d.ExecProfileUsable(p.ID); uerr != nil {
				return nil, uerr
			}
			return &ExecProfileRef{ID: p.ID, Name: p.Name}, nil
		},
		TaskBinding: func() *ExecProfileRef {
			return &ExecProfileRef{ID: profA, Name: "t-route-kali"}
		},
		SetRoute: func(intentID int64, active *int64, pending *ExecProfileRef, reason string) error {
			var pm map[string]any
			if pending != nil {
				pm = map[string]any{"id": pending.ID, "name": pending.Name, "reason": reason}
			}
			return store.SetIntentExecRoute(intentID, active, pm, reason)
		},
		EmitAsk: func(text string) { asks = append(asks, text) },
	})

	intentID, err := store.AddIntent(map[string]any{"summary": "crack the dumped hashes"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	// 1. same-as-binding override applies immediately, no ask.
	text, isErr := callRouteExecProfile(t, tsx, map[string]any{
		"intent_id": intentID, "profile": "t-route-kali", "reason": "same as binding"})
	if isErr {
		t.Fatalf("same-binding route failed: %s", text)
	}
	n, _ := store.GetNode(intentID)
	var p struct {
		Active  *int64          `json:"exec_profile"`
		Pending json.RawMessage `json:"exec_profile_pending"`
	}
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.Active == nil || *p.Active != profA {
		t.Fatalf("active override not set: %s", n.Payload)
	}
	if db.IntentExecRouteParked(n.Payload) || len(asks) != 0 {
		t.Fatalf("same-binding route must not park or ask: %s asks=%v", n.Payload, asks)
	}

	// 2. differing override parks the intent and asks the operator.
	text, isErr = callRouteExecProfile(t, tsx, map[string]any{
		"intent_id": intentID, "profile": "t-route-gpu", "reason": "hashcat lives on the gpu box"})
	if isErr {
		t.Fatalf("differing route failed: %s", text)
	}
	if !strings.Contains(text, "pending operator approval") {
		t.Fatalf("expected pending result, got %s", text)
	}
	n, _ = store.GetNode(intentID)
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if !db.IntentExecRouteParked(n.Payload) {
		t.Fatalf("differing override must park the intent: %s", n.Payload)
	}
	if p.Active != nil {
		t.Fatalf("parked intent must not carry an active override: %s", n.Payload)
	}
	if len(asks) != 1 || !strings.Contains(asks[0], "t-route-gpu") || !strings.Contains(asks[0], "hashcat lives on the gpu box") {
		t.Fatalf("operator ask missing proposal+reason: %v", asks)
	}

	// 3. clearing back to default works and unparks.
	text, isErr = callRouteExecProfile(t, tsx, map[string]any{
		"intent_id": intentID, "profile": "default", "reason": "no longer needed"})
	if isErr {
		t.Fatalf("clear failed: %s", text)
	}
	n, _ = store.GetNode(intentID)
	if db.IntentExecRouteParked(n.Payload) {
		t.Fatalf("clear must unpark: %s", n.Payload)
	}
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.Active != nil {
		t.Fatalf("clear must drop the override: %s", n.Payload)
	}

	// 4. unknown profile refuses.
	if text, isErr = callRouteExecProfile(t, tsx, map[string]any{
		"intent_id": intentID, "profile": "no-such-box", "reason": "x"}); !isErr {
		t.Fatalf("unknown profile must fail, got %s", text)
	}

	// 5. a non-open intent refuses rerouting.
	if err := store.SetIntentState(intentID, "running"); err != nil {
		t.Fatal(err)
	}
	if text, isErr = callRouteExecProfile(t, tsx, map[string]any{
		"intent_id": intentID, "profile": "t-route-gpu", "reason": "too late"}); !isErr ||
		!strings.Contains(text, "only open intents") {
		t.Fatalf("running intent must refuse rerouting, got %s (err=%v)", text, isErr)
	}
}
