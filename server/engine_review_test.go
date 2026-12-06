package server

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// stubReviewer returns a scripted verdict (or error) and records the packet.
type stubReviewer struct {
	verdict agent.ReviewVerdict
	err     error
	got     *agent.ReviewPacket
}

func (s *stubReviewer) Review(_ context.Context, packet agent.ReviewPacket, _ agent.ReviewNodeReader, _ agent.ReviewFindingReader, _ func(db.Activity)) (agent.ReviewVerdict, error) {
	s.got = &packet
	return s.verdict, s.err
}

// The trigger policy: mode off never reviews; on-failure reviews non-done,
// zero-write and finding-bearing runs; always reviews every pool run; chat
// continuations are never reviewed.
func TestShouldReviewPolicy(t *testing.T) {
	e := NewEngine(nil)
	clean := agent.WriteCounts{Facts: 1}
	cases := []struct {
		mode, worker, state string
		wrote               agent.WriteCounts
		want                bool
	}{
		{db.ReviewerOff, "work#1", "done", clean, false},
		{db.ReviewerOff, "work#1", "exhausted", agent.WriteCounts{}, false},
		{db.ReviewerOnFailure, "work#1", "done", clean, false},
		{db.ReviewerOnFailure, "work#1", "exhausted", clean, true},
		{db.ReviewerOnFailure, "work#1", "blocked", clean, true},
		{db.ReviewerOnFailure, "work#1", "done", agent.WriteCounts{}, true},            // wrote nothing
		{db.ReviewerOnFailure, "work#1", "done", agent.WriteCounts{Findings: 1}, true}, // finding gate
		{db.ReviewerOnFailure, "work#1", "done", agent.WriteCounts{Facts: 1, Assets: 2}, false},
		{db.ReviewerAlways, "work#1", "done", clean, true},
		{db.ReviewerAlways, "work#1", "done", agent.WriteCounts{}, true},
		{db.ReviewerAlways, "chat", "done", clean, false},
		{db.ReviewerOnFailure, "chat", "blocked", clean, false},
		{"", "work#1", "done", agent.WriteCounts{}, false}, // unset = off
	}
	for _, c := range cases {
		task := &Task{ID: "1", ReviewerMode: c.mode}
		if got := e.shouldReview(task, c.worker, c.state, c.wrote); got != c.want {
			t.Errorf("mode=%q worker=%q state=%q wrote=%v: got %v, want %v", c.mode, c.worker, c.state, c.wrote, got, c.want)
		}
	}
}

// Fail-open: no resolver / resolver returning nil / reviewer error all settle
// the earned state unchanged.
func TestReviewGateFailOpen(t *testing.T) {
	e := NewEngine(nil)
	task := &Task{ID: "1", ReviewerMode: db.ReviewerAlways}
	intent := &db.Node{ID: 5, Kind: db.KindIntent, Payload: []byte(`{"summary":"x"}`)}
	ctx := context.Background()

	// nil Store would panic on a packet query — but with no reviewer resolved we
	// must return before touching it.
	if got := e.reviewBeforeSettle(ctx, task, intent, "done", agent.WriteCounts{Facts: 1}); got != "done" {
		t.Fatalf("no resolver: state = %q", got)
	}
	e.SetReviewerResolver(func(*Task) intentReviewer { return nil })
	if got := e.reviewBeforeSettle(ctx, task, intent, "done", agent.WriteCounts{Facts: 1}); got != "done" {
		t.Fatalf("nil reviewer: state = %q", got)
	}
}

// The full gate against a live store: accept promotes the findings the
// reviewer verified, redo re-queues with guidance (capped), escalate pauses.
func TestReviewGateFlow(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	task, err := m.CreateTaskWithOptions("review gate", "goal", db.TaskCreateOptions{ReviewerMode: db.ReviewerAlways})
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteTask(mustParseTaskID(task.ID))
	e := NewEngine(m)
	ctx := context.Background()

	intentID, err := task.Store.AddIntent(map[string]any{"summary": "probe /api"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := task.Store.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}
	// one finding yielded by this intent
	findNodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "sqli"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(intentID, db.RelYields, findNodeID); err != nil {
		t.Fatal(err)
	}
	fid, err := m.pg.AddFinding(mustParseTaskID(task.ID), findNodeID, "sqli", "SQLi", "high", "sum", "ev", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	// accept + verified finding verdict → state unchanged, finding promoted.
	stub := &stubReviewer{verdict: agent.ReviewVerdict{
		Verdict: agent.ReviewAccept, Reason: "evidence proves the injection",
		Findings: []agent.FindingVerdict{{FindingID: fid, Verdict: agent.ReviewFindingVerified, Note: "syntax error observed"}},
	}}
	e.SetReviewerResolver(func(*Task) intentReviewer { return stub })
	if got := e.reviewBeforeSettle(ctx, task, intent, "done", agent.WriteCounts{Findings: 1}); got != "done" {
		t.Fatalf("accept: state = %q", got)
	}
	f, err := m.pg.GetFinding(fid)
	if err != nil || f.VerificationStatus != db.VerificationVerified {
		t.Fatalf("finding after accept: %+v err=%v", f, err)
	}
	if stub.got == nil || stub.got.IntentID != intentID || len(stub.got.Findings) != 1 {
		t.Fatalf("packet: %+v", stub.got)
	}

	// redo → "open", guidance persisted, redos counted.
	stub.verdict = agent.ReviewVerdict{Verdict: agent.ReviewRedo, Reason: "gave up early", Guidance: "try bypass X"}
	if got := e.reviewBeforeSettle(ctx, task, intent, "exhausted", agent.WriteCounts{Facts: 1}); got != "open" {
		t.Fatalf("redo: state = %q", got)
	}
	redos, err := task.Store.IntentReviewRedos(intentID)
	if err != nil || redos != 1 {
		t.Fatalf("redos = %d err=%v", redos, err)
	}

	// redo at the cap → escalate (paused).
	for i := 0; i < db.MaxReviewRedos; i++ {
		if _, err := task.Store.SetIntentReviewGuidance(intentID, "again"); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.reviewBeforeSettle(ctx, task, intent, "exhausted", agent.WriteCounts{Facts: 1}); got != "paused" {
		t.Fatalf("redo at cap: state = %q", got)
	}

	// escalate → paused.
	stub.verdict = agent.ReviewVerdict{Verdict: agent.ReviewEscalate, Reason: "scope doubt"}
	if got := e.reviewBeforeSettle(ctx, task, intent, "done", agent.WriteCounts{Facts: 1}); got != "paused" {
		t.Fatalf("escalate: state = %q", got)
	}

	// reviewer error → fail open with the earned state.
	stub.verdict = agent.ReviewVerdict{}
	stub.err = errors.New("provider down")
	if got := e.reviewBeforeSettle(ctx, task, intent, "done", agent.WriteCounts{Facts: 1}); got != "done" {
		t.Fatalf("fail-open: state = %q", got)
	}

	// a verdict for a finding this run did not report is ignored.
	stub.err = nil
	stub.verdict = agent.ReviewVerdict{Verdict: agent.ReviewAccept, Reason: "ok",
		Findings: []agent.FindingVerdict{{FindingID: fid + 999, Verdict: agent.ReviewFindingVerified, Note: "not in packet"}}}
	if got := e.reviewBeforeSettle(ctx, task, intent, "done", agent.WriteCounts{Facts: 1}); got != "done" {
		t.Fatalf("foreign finding verdict: state = %q", got)
	}
}
