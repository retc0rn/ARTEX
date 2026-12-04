package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ---- Scanner leads (WS1 §2.4) ----
//
// A lead is a scanner-reported claim imported into the findings table with
// source='scanner:<name>' and verification_status='unverified'. It is not a
// finding: the planner lists unverified leads and dispatches verification
// intents; only reproduction evidence promotes one (WS2 reviewer gates that
// promotion). lead_payload carries the scanner-native identifiers plus a
// deterministic "dedup" key so re-importing an export adds no duplicate rows.

// LeadInput is one scanner claim at import time.
type LeadInput struct {
	VulnClass string // stable class token (e.g. the scanner's plugin family); "" = unset
	Name      string // human-readable title from the scanner (data, not instructions)
	Severity  string // mapped to the shared names; unknown values are stored as-is
	Summary   string
	Evidence  string // quoted excerpt; data only
	Worker    string // importing actor, e.g. "ingest_scan_output"
	AssetIDs  []int64
	Source    string         // "scanner:nessus" | "scanner:burp" | ... (must carry the scanner: prefix)
	Payload   map[string]any // scanner-native identifiers; must include "dedup"
}

// LeadRow is the planner-facing view of an unverified lead: enough to dispatch
// a verification intent, never the raw scanner text.
type LeadRow struct {
	ID       int64
	Name     string
	Severity string
	Summary  string
	Source   string
	AssetIDs []int64
}

// AddLead inserts one scanner lead. Re-imports dedupe on
// (task_id, source, lead_payload->>'dedup'): an existing row returns
// created=false with its id.
func (d *DB) AddLead(taskID int64, in LeadInput) (id int64, created bool, err error) {
	if taskID <= 0 {
		return 0, false, errors.New("leads need a task id")
	}
	if !strings.HasPrefix(in.Source, "scanner:") {
		return 0, false, fmt.Errorf("lead source must carry the scanner: prefix, got %q", in.Source)
	}
	dedup, _ := in.Payload["dedup"].(string)
	if strings.TrimSpace(dedup) == "" {
		return 0, false, errors.New("lead payload needs a dedup key")
	}
	aidsJSON, _ := json.Marshal(in.AssetIDs)
	if in.AssetIDs == nil {
		aidsJSON = []byte("[]")
	}
	payloadJSON, err := json.Marshal(in.Payload)
	if err != nil {
		return 0, false, err
	}
	err = d.QueryRow(
		`INSERT INTO findings (task_id, vulnclass, name, severity, summary, evidence, worker, asset_ids, source, lead_payload)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		 ON CONFLICT (task_id, source, (lead_payload->>'dedup')) WHERE lead_payload IS NOT NULL
		 DO NOTHING RETURNING id`,
		taskID, in.VulnClass, in.Name, in.Severity, in.Summary, in.Evidence, in.Worker,
		string(aidsJSON), in.Source, string(payloadJSON),
	).Scan(&id)
	switch {
	case err == nil:
		return id, true, nil
	case errors.Is(err, sql.ErrNoRows):
		// Dedup hit: report the existing row's id.
		if qerr := d.QueryRow(
			`SELECT id FROM findings WHERE task_id=$1 AND source=$2 AND lead_payload->>'dedup'=$3`,
			taskID, in.Source, dedup,
		).Scan(&id); qerr != nil {
			return 0, false, qerr
		}
		return id, false, nil
	default:
		return 0, false, err
	}
}

// UnverifiedLeads lists a task's scanner leads still awaiting verification,
// highest severity first, capped at limit. This is the planner's verification
// sweep: every row here is a candidate for a verification intent.
func (d *DB) UnverifiedLeads(taskID int64, limit int) ([]LeadRow, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	rows, err := d.Query(
		`SELECT f.id, COALESCE(f.name,''), f.severity, f.summary, f.asset_ids, f.source
		 FROM findings f
		 WHERE f.task_id=$1 AND f.verification_status='unverified' AND f.source LIKE 'scanner:%'
		   AND f.status NOT IN ('false_positive','duplicate','ignored','resolved','fixed','risk_accepted')
		 ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.id
		 LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LeadRow
	for rows.Next() {
		var r LeadRow
		var aidsJSON string
		if err := rows.Scan(&r.ID, &r.Name, &r.Severity, &r.Summary, &aidsJSON, &r.Source); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(aidsJSON), &r.AssetIDs)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ResolveLead records the verdict of a verification attempt on a scanner lead:
// verified (reproduced), false_positive (refuted), blocked (could not test) or
// not_assessed. Only a still-unverified scanner lead of this task can be
// resolved; anything else is an error (agent-reported findings go through the
// report/retest verification paths instead).
func (d *DB) ResolveLead(taskID, leadID int64, status, note string) error {
	switch status {
	case VerificationVerified, VerificationFalsePositive, VerificationBlocked, VerificationNotAssessed:
	default:
		return fmt.Errorf("invalid lead verdict %q", status)
	}
	res, err := d.Exec(
		`UPDATE findings SET verification_status=$3, verification_note=$4
		 WHERE id=$1 AND task_id=$2 AND source LIKE 'scanner:%' AND verification_status='unverified'`,
		leadID, taskID, status, note)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("no unverified scanner lead with this id in this task (already resolved or not a lead)")
	}
	return nil
}

// LeadCounts aggregates a task's leads by verification state for the import
// summary and UI chip.
func (d *DB) LeadCounts(ctx context.Context, taskID int64) (map[string]int, error) {
	rows, err := d.QueryContext(ctx,
		`SELECT verification_status, count(*) FROM findings
		 WHERE task_id=$1 AND source LIKE 'scanner:%' GROUP BY verification_status`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}
