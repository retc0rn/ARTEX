package db

import (
	"context"
	"testing"
)

// Scanner leads (WS1 §2.4): insert, dedup, sweep, resolve.
func TestFindingsLeads(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	tk, err := d.CreateTask("leads test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	in := LeadInput{
		Name:     "SSL certificate", // scanner free text, stored as data
		Severity: "high",
		Summary:  "nessus plugin 12345 (high) on 10.0.0.5 port 443/tcp; unverified scanner result",
		Evidence: `"quoted excerpt"`,
		Source:   "scanner:nessus",
		Payload:  map[string]any{"dedup": "12345|10.0.0.5|443|tcp", "plugin_id": "12345"},
	}

	id1, created, err := d.AddLead(tk.ID, in)
	if err != nil || !created || id1 <= 0 {
		t.Fatalf("AddLead: id=%d created=%v err=%v", id1, created, err)
	}
	// Re-import dedupes on (task, source, dedup key): same id, created=false.
	id2, created, err := d.AddLead(tk.ID, in)
	if err != nil || created || id2 != id1 {
		t.Fatalf("re-import: id=%d (want %d) created=%v err=%v", id2, id1, created, err)
	}
	// A different dedup key is a new lead.
	id3, created, err := d.AddLead(tk.ID, LeadInput{
		Severity: "medium", Source: "scanner:nessus",
		Payload: map[string]any{"dedup": "99999|10.0.0.5|80|tcp"},
	})
	if err != nil || !created || id3 == id1 {
		t.Fatalf("second lead: id=%d created=%v err=%v", id3, created, err)
	}
	// Bad inputs refuse.
	if _, _, err := d.AddLead(tk.ID, LeadInput{Source: "agent", Payload: map[string]any{"dedup": "x"}}); err == nil {
		t.Fatalf("source without scanner: prefix should fail")
	}
	if _, _, err := d.AddLead(tk.ID, LeadInput{Source: "scanner:nessus"}); err == nil {
		t.Fatalf("missing dedup key should fail")
	}

	// The sweep lists unverified leads, high severity first.
	leads, err := d.UnverifiedLeads(tk.ID, 25)
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 2 || leads[0].ID != id1 || leads[1].ID != id3 {
		t.Fatalf("unverified leads %+v", leads)
	}
	if leads[0].Source != "scanner:nessus" {
		t.Fatalf("lead source %q", leads[0].Source)
	}

	// Resolve: verified drops the lead off the sweep; re-resolve is refused.
	if err := d.ResolveLead(tk.ID, id1, "verified", "reproduced with curl"); err != nil {
		t.Fatal(err)
	}
	if err := d.ResolveLead(tk.ID, id1, "verified", "again"); err == nil {
		t.Fatalf("re-resolving a resolved lead should fail")
	}
	leads, err = d.UnverifiedLeads(tk.ID, 25)
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 1 || leads[0].ID != id3 {
		t.Fatalf("after resolve: %+v", leads)
	}
	// Invalid verdicts and agent-sourced rows are refused.
	if err := d.ResolveLead(tk.ID, id3, "pending", "x"); err == nil {
		t.Fatalf("invalid verdict should fail")
	}
	agentFid, err := d.AddFinding(tk.ID, 0, "XSS", "x", "high", "s", "e", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.ResolveLead(tk.ID, agentFid, "verified", "x"); err == nil {
		t.Fatalf("resolving an agent finding as a lead should fail")
	}

	// LeadCounts reflects the states.
	counts, err := d.LeadCounts(context.Background(), tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if counts["verified"] != 1 || counts["unverified"] != 1 {
		t.Fatalf("lead counts %v", counts)
	}

	// The list path carries the source tag.
	page, total, err := d.ListFindingsPage(FindingFilter{Source: "scanner:nessus"}, 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(page) != 2 {
		t.Fatalf("source filter: total=%d page=%d", total, len(page))
	}
	if page[0].Source != "scanner:nessus" {
		t.Fatalf("source not selected: %+v", page[0])
	}
}
