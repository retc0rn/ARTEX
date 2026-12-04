package server

import (
	"context"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// leadStore adapts the findings table to the agent's LeadRecorder: scanner
// leads ingest as unverified findings rows (source scanner:<name>), and
// verification verdicts resolve them. The agent package never sees the DB.
type leadStore struct {
	d *db.DB
}

func (l leadStore) RecordLead(ctx context.Context, taskID int64, in agent.ScanLead) (int64, bool, error) {
	return l.d.AddLead(taskID, db.LeadInput{
		VulnClass: in.VulnClass,
		Name:      in.Name,
		Severity:  in.Severity,
		Summary:   in.Summary,
		Evidence:  in.Detail,
		Worker:    "ingest_scan_output",
		AssetIDs:  in.AssetIDs,
		Source:    "scanner:" + in.Scanner,
		Payload:   in.Payload,
	})
}

func (l leadStore) ResolveLead(ctx context.Context, taskID, leadID int64, verdict, note string) error {
	return l.d.ResolveLead(taskID, leadID, verdict, note)
}
