package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
)

// mustParseTaskID parses a task id that the engine already carries as a string;
// 0 on the (impossible) malformed input — callers only use it for queries that
// then match nothing.
func mustParseTaskID(id string) int64 {
	n, _ := strconv.ParseInt(id, 10, 64)
	return n
}

// ---- Reviewer gate (WS2, docs/fork/DESIGN.md §3) ----
//
// After a worker run earns its terminal state and before the intent settles,
// the reviewer agent vets the run (accept | redo(guidance) | escalate, plus
// per-finding verdicts). The gate is per-task (tasks.reviewer_mode), fails open
// on any reviewer error, and never reviews chat-continuation runs.

// intentReviewer is the review seam the engine gates on; *agent.Reviewer
// satisfies it. An interface so engine tests can stub the reviewer without a
// provider.
type intentReviewer interface {
	Review(ctx context.Context, packet agent.ReviewPacket, nodes agent.ReviewNodeReader, findings agent.ReviewFindingReader, emit func(db.Activity)) (agent.ReviewVerdict, error)
}

// SetReviewerResolver installs the per-task reviewer resolver (wired by the
// server once at startup). nil reviewer for a task = gate silently off.
func (e *Engine) SetReviewerResolver(fn func(t *Task) intentReviewer) {
	e.resolveReviewer = fn
}

// shouldReview reports whether this run goes through the reviewer gate.
// on-failure covers the suspicious cases: non-done settlements, runs that
// wrote nothing, and every run that reported findings (the finding gate).
func (e *Engine) shouldReview(t *Task, workerName, state string, wrote agent.WriteCounts) bool {
	if workerName == "chat" { // chat continuations are already human-supervised
		return false
	}
	mode := t.ReviewerMode
	if mode == "" {
		mode = db.ReviewerOff
	}
	switch mode {
	case db.ReviewerAlways:
		return true
	case db.ReviewerOnFailure:
		return state != "done" || wrote.Total() == 0 || wrote.Findings > 0
	default:
		return false
	}
}

// reviewTraceDigest is the bounded activity digest the review packet carries:
// the run's last activity summaries, oldest first.
func (e *Engine) reviewTraceDigest(t *Task, intentID int64) []string {
	acts, _, err := t.Store.ActivityList(&intentID, 0, 40)
	if err != nil || len(acts) == 0 {
		return nil
	}
	// keep the tail (most recent 20), oldest first
	if len(acts) > 20 {
		acts = acts[len(acts)-20:]
	}
	out := make([]string, 0, len(acts))
	for _, a := range acts {
		line := strings.TrimSpace(a.Summary)
		if line == "" {
			continue
		}
		if a.Kind != "" {
			line = a.Kind + ": " + line
		}
		out = append(out, line)
	}
	return out
}

// applyFindingVerdicts promotes/marks the findings the reviewer judged. Only
// findings this run actually reported (packet set) are touched; anything the
// reviewer did not mention stays unverified.
func (e *Engine) applyFindingVerdicts(t *Task, packetFindings []db.ReviewFinding, verdicts []agent.FindingVerdict) {
	if len(verdicts) == 0 || e.m.pg == nil {
		return
	}
	known := map[int64]bool{}
	for _, f := range packetFindings {
		if f.FindingID > 0 {
			known[f.FindingID] = true
		}
	}
	for _, fv := range verdicts {
		if !known[fv.FindingID] {
			log.Printf("[reviewer] task %s: verdict for finding %d not in this run's packet, ignored", t.ID, fv.FindingID)
			continue
		}
		var status, note string
		switch fv.Verdict {
		case agent.ReviewFindingVerified:
			status, note = db.VerificationVerified, fv.Note
		case agent.ReviewFindingNeedsWork:
			status, note = db.VerificationUnverified, "reviewer: "+fv.Note
		case agent.ReviewFindingFalsePositive:
			status, note = db.VerificationFalsePositive, "reviewer: "+fv.Note
		default:
			continue
		}
		if err := e.m.pg.SetFindingVerification(fv.FindingID, status, 0, note); err != nil {
			log.Printf("[reviewer] task %s: finding %d verdict %s not applied: %v", t.ID, fv.FindingID, status, err)
		}
	}
}

// reviewBeforeSettle runs the reviewer gate for one finished run and returns
// the state the intent should settle into (usually the earned state; "open" on
// redo, "paused" on escalate). It fails open: any reviewer error settles the
// earned state and records the skipped gate.
func (e *Engine) reviewBeforeSettle(ctx context.Context, t *Task, intent *db.Node, state string, wrote agent.WriteCounts) string {
	var rv intentReviewer
	if e.resolveReviewer != nil {
		rv = e.resolveReviewer(t)
	}
	if rv == nil {
		return state
	}
	facts, err := t.Store.ReviewFacts(intent.ID)
	if err != nil {
		log.Printf("[reviewer] task %s intent #%d: packet facts query failed (%v), skipping review", t.ID, intent.ID, err)
		return state
	}
	findings, err := t.Store.ReviewFindings(intent.ID)
	if err != nil {
		log.Printf("[reviewer] task %s intent #%d: packet findings query failed (%v), skipping review", t.ID, intent.ID, err)
		return state
	}
	assets, err := t.Store.ReviewAnchoredAssets(intent.ID)
	if err != nil {
		log.Printf("[reviewer] task %s intent #%d: packet assets query failed (%v), skipping review", t.ID, intent.ID, err)
		return state
	}
	packet := agent.ReviewPacket{
		TaskID: mustParseTaskID(t.ID), IntentID: intent.ID,
		IntentPayload: string(intent.Payload),
		State:         state, Wrote: wrote,
		Facts: facts, Findings: findings, AssetIDs: assets,
		Trace: e.reviewTraceDigest(t, intent.ID),
	}
	// Reviewer tokens count against the task budget like planner/worker calls.
	rctx := ctx
	if l := e.budgetFor(t.ID); l != nil {
		rctx = llmrec.WithUsageSink(rctx, l.Record)
	}
	e.BeginLLMCall(t.ID)
	verdict, err := rv.Review(rctx, packet, t.Store, e.m.pg, func(a db.Activity) { e.emitActivity(t, a) })
	e.EndLLMCall(t.ID)
	if err != nil {
		log.Printf("[reviewer] task %s intent #%d: review failed (%v), accepting by default", t.ID, intent.ID, err)
		e.emitActivity(t, db.Activity{Worker: "reviewer", Kind: "review",
			Summary: fmt.Sprintf("review of intent #%d failed (%v); settled as earned (fail-open)", intent.ID, err)})
		return state
	}
	e.emitActivity(t, db.Activity{Worker: "reviewer", Kind: "review",
		Summary: fmt.Sprintf("intent #%d reviewed: %s — %s", intent.ID, verdict.Verdict, preview(verdict.Reason, 160)),
		Detail:  verdict.Reason})
	switch verdict.Verdict {
	case agent.ReviewRedo:
		redos, gerr := t.Store.SetIntentReviewGuidance(intent.ID, verdict.Guidance)
		if gerr != nil {
			// Never silently accept a redo the worker will never see: park the
			// intent for the operator instead (same surface as escalate).
			log.Printf("[reviewer] task %s intent #%d: redo guidance not persisted (%v), escalating to operator", t.ID, intent.ID, gerr)
			e.emitReviewEscalation(t, intent.ID, fmt.Sprintf("reviewer voted redo but the guidance could not be persisted (%v); the intent is paused rather than silently accepted. Guidance was: %s", gerr, verdict.Guidance))
			return "paused"
		}
		if redos > db.MaxReviewRedos {
			e.emitReviewEscalation(t, intent.ID, fmt.Sprintf("redo cap %d reached; last reviewer guidance: %s", db.MaxReviewRedos, verdict.Guidance))
			return "paused"
		}
		log.Printf("[reviewer] task %s intent #%d: redo %d/%d — %s", t.ID, intent.ID, redos, db.MaxReviewRedos, preview(verdict.Guidance, 120))
		return "open"
	case agent.ReviewEscalate:
		e.emitReviewEscalation(t, intent.ID, verdict.Reason)
		return "paused"
	default: // accept
		e.applyFindingVerdicts(t, findings, verdict.Findings)
		return state
	}
}

// emitReviewEscalation surfaces an escalate verdict to the operator through the
// existing ask-operator activity pattern; the intent settles paused and a human
// reply resumes it.
func (e *Engine) emitReviewEscalation(t *Task, intentID int64, reason string) {
	text := "OPERATOR INPUT REQUESTED: the reviewer escalated intent #" + fmt.Sprint(intentID) +
		": " + reason + " (this intent is pausing; reply here to resume it with your decision)"
	act := askOperatorActivity(text, nil, nil)
	act.NodeID = &intentID
	act.Worker = "reviewer"
	e.emitActivity(t, act)
}
