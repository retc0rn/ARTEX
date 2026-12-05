package db

import "testing"

// WS3 §4.6: findings carry evidence_coverage — "proxied" by default,
// "transcript-only" when the intent ran exec over an SSH profile without an
// upstream proxy (only command transcripts exist; the MITM proxy saw nothing).
func TestFindingEvidenceCoverage(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, err := d.CreateTask("evidence coverage flag", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)

	plain, err := es.RecordFinding(t.Context(), RecordFindingInput{TaskID: tk.ID, Summary: "default", Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	sshOnly, err := es.RecordFinding(t.Context(), RecordFindingInput{TaskID: tk.ID, Summary: "ssh", Severity: "high", EvidenceCoverage: "transcript-only"})
	if err != nil {
		t.Fatal(err)
	}
	garbage, err := es.RecordFinding(t.Context(), RecordFindingInput{TaskID: tk.ID, Summary: "junk", Severity: "low", EvidenceCoverage: "bogus"})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		rec  *RecordedFinding
		want string
	}{{plain, "proxied"}, {sshOnly, "transcript-only"}, {garbage, "proxied"}} {
		f, err := d.GetFinding(tc.rec.FindingID)
		if err != nil {
			t.Fatal(err)
		}
		if f.EvidenceCoverage != tc.want {
			t.Errorf("finding %d coverage = %q, want %q", tc.rec.FindingID, f.EvidenceCoverage, tc.want)
		}
	}

	qual, err := d.FindingQualityByNodeID(tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if q := qual[plain.NodeID]; q.EvidenceCoverage != "proxied" {
		t.Errorf("quality default coverage = %q, want proxied", q.EvidenceCoverage)
	}
	if q := qual[sshOnly.NodeID]; q.EvidenceCoverage != "transcript-only" {
		t.Errorf("quality ssh coverage = %q, want transcript-only", q.EvidenceCoverage)
	}
}
