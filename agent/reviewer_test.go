package agent

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// reviewProbe answers the first call with a scripted submit_review tool_use (or
// plain text when script is empty) and any later call with a text end turn.
type reviewProbe struct {
	mu     sync.Mutex
	script string // submit_review arguments; empty = never submit
	calls  int
}

func (p *reviewProbe) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.calls++
	call := p.calls
	script := p.script
	p.mu.Unlock()
	return func(yield func(llm.StreamEvent, error) bool) {
		if call == 1 && script != "" {
			if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "tu1", ToolName: "submit_review"}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: script}, nil) {
				return
			}
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
			return
		}
		if yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "reviewed"}, nil) {
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		}
	}
}

func (p *reviewProbe) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

type reviewNodeStub struct{ nodes map[int64]*db.Node }

func (s reviewNodeStub) GetNodeContext(_ context.Context, id int64) (*db.Node, error) {
	return s.nodes[id], nil
}

type reviewFindingStub struct{ rows map[int64]*db.DBFinding }

func (s reviewFindingStub) GetFinding(id int64) (*db.DBFinding, error) { return s.rows[id], nil }

func testReviewPacket() ReviewPacket {
	return ReviewPacket{
		TaskID: 1, IntentID: 42, State: "done",
		IntentPayload: `{"summary":"probe /api for sqli"}`,
		Wrote:         WriteCounts{Facts: 1, Findings: 1},
		Facts:         []*db.Node{{ID: 7, Kind: db.KindFact, Payload: json.RawMessage(`{"summary":"login error leaks SQL syntax"}`)}},
		Findings: []db.ReviewFinding{{
			FindingID: 11, NodeID: 8, VulnClass: "sqli", Name: "SQLi in login", Severity: "high",
			Summary: "error-based sqli", Evidence: "payload ' returned syntax error",
			VerificationStatus: "unverified", Source: "agent",
		}},
		AssetIDs: []int64{3, 4},
		Trace:    []string{"curl /api/login", "observed SQL syntax error"},
	}
}

func TestReviewerAcceptWithFindingVerdict(t *testing.T) {
	probe := &reviewProbe{script: `{"verdict":"accept","reason":"evidence shows the injected quote reached the SQL parser","finding_verdicts":[{"finding_id":11,"verdict":"verified","note":"syntax error proves injection path"}]}`}
	r := NewReviewer(probe, "test", 0, 0)
	v, err := r.Review(context.Background(), testReviewPacket(), reviewNodeStub{}, reviewFindingStub{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v.Verdict != ReviewAccept {
		t.Fatalf("verdict = %q, want accept", v.Verdict)
	}
	if len(v.Findings) != 1 || v.Findings[0].FindingID != 11 || v.Findings[0].Verdict != ReviewFindingVerified {
		t.Fatalf("finding verdicts = %+v", v.Findings)
	}
}

func TestReviewerRedoRequiresGuidance(t *testing.T) {
	// First submission has redo without guidance → tool error; the probe's
	// second call is a text turn, so the review ends unsubmitted.
	probe := &reviewProbe{script: `{"verdict":"redo","reason":"no bypass tried"}`}
	r := NewReviewer(probe, "test", 0, 0)
	_, err := r.Review(context.Background(), testReviewPacket(), reviewNodeStub{}, reviewFindingStub{}, nil)
	if !errors.Is(err, errReviewNoVerdict) {
		t.Fatalf("err = %v, want errReviewNoVerdict", err)
	}
}

func TestReviewerRedoWithGuidance(t *testing.T) {
	probe := &reviewProbe{script: `{"verdict":"redo","reason":"stopped at first 403","guidance":"retry with header smuggling bypasses before concluding"}`}
	r := NewReviewer(probe, "test", 0, 0)
	v, err := r.Review(context.Background(), testReviewPacket(), reviewNodeStub{}, reviewFindingStub{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v.Verdict != ReviewRedo || !strings.Contains(v.Guidance, "header smuggling") {
		t.Fatalf("verdict = %+v", v)
	}
}

func TestReviewerNoSubmissionFails(t *testing.T) {
	probe := &reviewProbe{} // never calls submit_review
	r := NewReviewer(probe, "test", 0, 0)
	_, err := r.Review(context.Background(), testReviewPacket(), reviewNodeStub{}, reviewFindingStub{}, nil)
	if !errors.Is(err, errReviewNoVerdict) {
		t.Fatalf("err = %v, want errReviewNoVerdict", err)
	}
}

func TestReviewerNilProvider(t *testing.T) {
	var r *Reviewer
	if _, err := r.Review(context.Background(), testReviewPacket(), reviewNodeStub{}, reviewFindingStub{}, nil); err == nil {
		t.Fatal("nil reviewer must report unavailable")
	}
}

func TestRenderReviewPacketFramesData(t *testing.T) {
	out := renderReviewPacket(testReviewPacket(), newDataEnvelope())
	for _, want := range []string{"intent_id: 42", "terminal_state: done", "probe /api for sqli", "finding_id=11", "review_packet"} {
		if !strings.Contains(out, want) {
			t.Fatalf("packet missing %q:\n%s", want, out)
		}
	}
}

// resultText concatenates a tool result's text blocks.
func resultText(r actool.Result) string {
	var b strings.Builder
	for _, c := range r.Content {
		b.WriteString(c.Text)
	}
	return b.String()
}

func TestSubmitReviewToolValidation(t *testing.T) {
	var v ReviewVerdict
	var submitted bool
	tool := submitReviewTool(&v, &submitted)
	ctx := context.Background()

	// bad verdict rejected
	res, _ := tool.Call(ctx, json.RawMessage(`{"verdict":"maybe","reason":"x"}`), nil)
	if !res.IsError {
		t.Fatal("bad verdict must be a tool error")
	}
	// empty reason rejected
	res, _ = tool.Call(ctx, json.RawMessage(`{"verdict":"accept","reason":" "}`), nil)
	if !res.IsError {
		t.Fatal("empty reason must be a tool error")
	}
	// bad finding verdict rejected
	res, _ = tool.Call(ctx, json.RawMessage(`{"verdict":"accept","reason":"ok","finding_verdicts":[{"finding_id":1,"verdict":"great","note":"x"}]}`), nil)
	if !res.IsError {
		t.Fatal("bad finding verdict must be a tool error")
	}
	// valid escalate
	res, _ = tool.Call(ctx, json.RawMessage(`{"verdict":"escalate","reason":"scope doubt on host"}`), nil)
	if res.IsError || !submitted || v.Verdict != ReviewEscalate {
		t.Fatalf("valid escalate rejected: %+v submitted=%v v=%+v", res, submitted, v)
	}
}

func TestReviewReadOnlyTools(t *testing.T) {
	nodes := reviewNodeStub{nodes: map[int64]*db.Node{5: {ID: 5, Kind: db.KindFact, State: "done", Payload: json.RawMessage(`{"summary":"s"}`)}}}
	findings := reviewFindingStub{rows: map[int64]*db.DBFinding{9: {ID: 9, VulnClass: "xss", Severity: "medium", Evidence: "ev"}}}
	ctx := context.Background()

	res, err := reviewNodeDetail(nodes).Call(ctx, json.RawMessage(`{"node_id":5}`), nil)
	if err != nil || res.IsError || !strings.Contains(resultText(res), `"kind":"fact"`) {
		t.Fatalf("node detail: %v %q", err, resultText(res))
	}
	res, _ = reviewNodeDetail(nodes).Call(ctx, json.RawMessage(`{"node_id":-1}`), nil)
	if !res.IsError {
		t.Fatal("negative node id must be a tool error")
	}
	res, err = reviewFindingDetail(findings).Call(ctx, json.RawMessage(`{"finding_id":9}`), nil)
	if err != nil || res.IsError || !strings.Contains(resultText(res), `"vulnclass":"xss"`) {
		t.Fatalf("finding detail: %v %q", err, resultText(res))
	}
	res, _ = reviewFindingDetail(findings).Call(ctx, json.RawMessage(`{"finding_id":99}`), nil)
	if !res.IsError {
		t.Fatal("unknown finding id must be a tool error")
	}
}
