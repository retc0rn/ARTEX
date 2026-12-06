package db

import (
	"encoding/json"
	"testing"
)

// Reviewer support (WS2 §3): packet queries + the redo guidance counter.
func TestReviewStore(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("review store test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	ts := d.Exploration(tk.ExplorationID)

	// One intent with a yielded fact, a yielded finding (with a findings row),
	// and an anchored asset.
	intentID, err := ts.AddIntent(map[string]any{"summary": "probe /api"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	factID, err := ts.AddNode(KindFact, map[string]any{"summary": "observed"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Link(intentID, RelYields, factID); err != nil {
		t.Fatal(err)
	}
	findNodeID, err := ts.AddNode(KindFinding, map[string]any{"summary": "sqli"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Link(intentID, RelYields, findNodeID); err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(tk.ID, findNodeID, "sqli", "SQLi", "high", "sum", "ev", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := d.Assets().UpsertEndpoint(UpsertEndpointReq{URL: "https://t.example/api", Method: "GET", TaskID: tk.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Anchor(intentID, assetID); err != nil {
		t.Fatal(err)
	}

	facts, err := ts.ReviewFacts(intentID)
	if err != nil || len(facts) != 1 || facts[0].ID != factID {
		t.Fatalf("ReviewFacts: %+v err=%v", facts, err)
	}
	findings, err := ts.ReviewFindings(intentID)
	if err != nil || len(findings) != 1 {
		t.Fatalf("ReviewFindings: %+v err=%v", findings, err)
	}
	rf := findings[0]
	if rf.FindingID != fid || rf.NodeID != findNodeID || rf.VulnClass != "sqli" || rf.VerificationStatus != "unverified" || rf.Source != "agent" {
		t.Fatalf("ReviewFindings row: %+v", rf)
	}
	assets, err := ts.ReviewAnchoredAssets(intentID)
	if err != nil || len(assets) != 1 || assets[0] != assetID {
		t.Fatalf("ReviewAnchoredAssets: %v err=%v", assets, err)
	}

	// Guidance: increments review_redos, stores the guidance text.
	n, err := ts.SetIntentReviewGuidance(intentID, "try bypass X first")
	if err != nil || n != 1 {
		t.Fatalf("SetIntentReviewGuidance: n=%d err=%v", n, err)
	}
	n, err = ts.SetIntentReviewGuidance(intentID, "second pass")
	if err != nil || n != 2 {
		t.Fatalf("second redo: n=%d err=%v", n, err)
	}
	redos, err := ts.IntentReviewRedos(intentID)
	if err != nil || redos != 2 {
		t.Fatalf("IntentReviewRedos: %d err=%v", redos, err)
	}
	node, err := ts.GetNode(intentID)
	if err != nil || node == nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if got := payload["review_guidance"]; got != "second pass" {
		t.Fatalf("guidance = %q", got)
	}
	if _, err := ts.SetIntentReviewGuidance(intentID, ""); err == nil {
		t.Fatal("empty guidance must be refused")
	}

	// Reviewer mode: default off, patchable.
	if tk.ReviewerMode != ReviewerOff {
		t.Fatalf("default reviewer_mode = %q", tk.ReviewerMode)
	}
	mode := ReviewerAlways
	updated, err := d.UpdateTask(tk.ID, TaskPatch{ReviewerMode: &mode})
	if err != nil || updated.ReviewerMode != ReviewerAlways {
		t.Fatalf("UpdateTask reviewer_mode: %+v err=%v", updated, err)
	}
	bad := "loud"
	if _, err := d.UpdateTask(tk.ID, TaskPatch{ReviewerMode: &bad}); err == nil {
		t.Fatal("invalid reviewer_mode must be refused (CHECK backstop)")
	}
	if _, err := d.CreateTaskWithOptions("bad mode", "g", TaskCreateOptions{ReviewerMode: "loud"}); err == nil {
		t.Fatal("CreateTaskWithOptions must validate reviewer_mode")
	}
}
