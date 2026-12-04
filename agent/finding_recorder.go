package agent

import (
	"context"

	"github.com/Autumn-27/artex/db"
)

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

// TrafficCaptureChecker is implemented by a FindingRecorder that owns the live
// traffic capture (the host's evidence store). Plan() hands it to prove_goal so
// a finding's bound traffic_ref must still exist in that capture. Without it,
// finding proofs are refused (#124, P4.3).
type TrafficCaptureChecker interface {
	TrafficExists(ctx context.Context, trafficID string) (bool, error)
}

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }

// SetExternalExchangeRecorder wires the traffic-store recorder the worker
// hands to each run's ToolSet for scanner-export evidence (Burp).
func (w *Worker) SetExternalExchangeRecorder(fn func(e ScanExchange) error) {
	w.externalExchangeRecorder = fn
}

// SetBHStore wires the BloodHound graph store the worker hands to each run's
// ToolSet (ingest_scan_output bloodhound-json, query_bloodhound).
func (w *Worker) SetBHStore(s BHStore) { w.bhStore = s }

// LeadRecorder persists scanner leads (unverified scanner claims) into the
// findings table and records verification verdicts on them. Implemented by the
// host over the findings store; agents never write findings rows directly.
type LeadRecorder interface {
	RecordLead(ctx context.Context, taskID int64, in ScanLead) (id int64, created bool, err error)
	ResolveLead(ctx context.Context, taskID, leadID int64, verdict, note string) error
}

func (t *ToolSet) SetLeadRecorder(r LeadRecorder) { t.leadRecorder = r }
func (w *Worker) SetLeadRecorder(r LeadRecorder)  { w.leadRecorder = r }
