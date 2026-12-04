package db

import (
	"encoding/json"
	"errors"
	"fmt"
)

// ---- Reviewer support (WS2, docs/fork/DESIGN.md §3) ----
//
// The reviewer agent vets a finished worker intent before it settles. These
// queries build its deterministic input (the review packet): what the intent
// was, what the run wrote back, and which findings it reported. The engine —
// never the reviewer — applies the verdict.

// ReviewFinding is one finding reported by the intent under review.
type ReviewFinding struct {
	FindingID          int64 // standalone findings.id (0 when no row exists)
	NodeID             int64 // exploration node id (kind='finding')
	VulnClass          string
	Name               string
	Severity           string
	Summary            string
	Evidence           string
	VerificationStatus string
	Source             string // 'agent' or 'scanner:<name>'
}

// ReviewFacts returns the fact nodes this intent yielded (rel=yields), oldest
// first. Payloads are raw; the caller (review packet renderer) quotes and
// frames them for the model.
func (s *ExplorationStore) ReviewFacts(intentID int64) ([]*Node, error) {
	ids, err := s.FactsYielded(intentID)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, nil
	}
	return s.NodesByIDs(ids)
}

// ReviewFindings returns the finding nodes this intent yielded, joined with
// their standalone findings rows (when present) so the reviewer sees the
// registered severity/evidence and the current verification state.
func (s *ExplorationStore) ReviewFindings(intentID int64) ([]ReviewFinding, error) {
	rows, err := s.db.Query(`
SELECT n.id, f.id, f.vulnclass, COALESCE(f.name,''), f.severity, f.summary, f.evidence,
       COALESCE(f.verification_status,'unverified'), COALESCE(f.source,'agent')
FROM exploration_edges e
JOIN exploration_nodes n ON n.id=e.dst_id AND n.exploration_id=e.exploration_id AND n.kind='finding'
LEFT JOIN findings f ON f.node_id=n.id
WHERE e.exploration_id=$1 AND e.src_id=$2 AND e.rel=$3
ORDER BY n.id`, s.expID, intentID, RelYields)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReviewFinding
	for rows.Next() {
		var rf ReviewFinding
		var fid *int64
		var vc, name, sev, sum, ev, vs, src *string
		if err := rows.Scan(&rf.NodeID, &fid, &vc, &name, &sev, &sum, &ev, &vs, &src); err != nil {
			return nil, err
		}
		if fid != nil {
			rf.FindingID = *fid
		}
		rf.VulnClass, rf.Name, rf.Severity, rf.Summary, rf.Evidence = deref(vc), deref(name), deref(sev), deref(sum), deref(ev)
		rf.VerificationStatus, rf.Source = deref(vs), deref(src)
		out = append(out, rf)
	}
	return out, rows.Err()
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// ReviewAnchoredAssets returns the ids of assets this intent anchored (the
// assets its worker discovered), oldest first.
func (s *ExplorationStore) ReviewAnchoredAssets(intentID int64) ([]int64, error) {
	rows, err := s.db.Query(`SELECT asset_id FROM exploration_anchors WHERE node_id=$1 ORDER BY asset_id`, intentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// MaxReviewRedos caps how often the reviewer can send one intent back for
// another attempt; at the cap a redo verdict becomes an escalation.
const MaxReviewRedos = 2

// SetIntentReviewGuidance records one reviewer redo on the intent: increments
// payload.review_redos and stores the guidance the next run must follow
// (payload.review_guidance). Returns the new redo count. The guidance is
// reviewer-authored text rendered into the intent block verbatim — it is data
// for the worker, never parsed by Go.
func (s *ExplorationStore) SetIntentReviewGuidance(id int64, guidance string) (int, error) {
	if guidance == "" {
		return 0, errors.New("review guidance must not be empty")
	}
	var raw []byte
	err := s.db.QueryRow(`
UPDATE exploration_nodes
SET payload = jsonb_set(
        jsonb_set(payload, '{review_guidance}', to_jsonb($2::text)),
        '{review_redos}', to_jsonb(COALESCE((payload->>'review_redos')::int, 0) + 1))
WHERE id=$1 AND exploration_id=$3 AND kind='intent'
RETURNING payload`, guidance, id, s.expID).Scan(&raw)
	if err != nil {
		return 0, err
	}
	var p struct {
		Redos int `json:"review_redos"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return 0, fmt.Errorf("read back review_redos: %w", err)
	}
	return p.Redos, nil
}

// IntentReviewRedos reads how many reviewer redos the intent already carried.
func (s *ExplorationStore) IntentReviewRedos(id int64) (int, error) {
	var n int
	err := s.db.QueryRow(`
SELECT COALESCE((payload->>'review_redos')::int, 0)
FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent'`, id, s.expID).Scan(&n)
	return n, err
}
