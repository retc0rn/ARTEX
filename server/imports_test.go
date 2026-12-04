package server

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The import API (WS1 §2.3): upload a scanner export for a task, parsed
// server-side; the history endpoint lists it; the lead lands in the findings
// table as an unverified scanner lead.
func TestScanImportAPI(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, td, td, td)
	defer stopTestServer(t, s, cancel)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	// A task to import into.
	b, _ := json.Marshal(map[string]string{"description": "import test", "goal": "probe the lab"})
	r := httptest.NewRequest(http.MethodPost, "/api/tasks", bytes.NewReader(b))
	r.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 201 {
		t.Fatalf("create task: %d %s", rec.Code, rec.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	taskID, _ := created["id"].(string)
	if taskID == "" {
		t.Fatalf("bad task payload: %v", created)
	}
	tid, _ := strconv.ParseInt(taskID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(tid) }()

	const nessus = `<?xml version="1.0"?>
<NessusClientData_v2><Report name="r"><ReportHost name="10.9.9.9">
<HostProperties><tag name="host-ip">10.9.9.9</tag></HostProperties>
<ReportItem port="443" protocol="tcp" svc_name="https" severity="3" pluginID="12345" pluginName="SSL issue"><synopsis>s</synopsis></ReportItem>
</ReportHost></Report></NessusClientData_v2>`

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "scan.nessus")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte(nessus)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest(http.MethodPost, "/api/tasks/"+taskID+"/imports?format=nessus-xml", &body)
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 200 {
		t.Fatalf("import: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["events"].(float64) != 1 || out["leads_written"].(float64) != 1 {
		t.Fatalf("unexpected import counters: %v", out)
	}

	// The lead sits in the findings table, unverified, tagged scanner:nessus.
	leads, err := m.pg.UnverifiedLeads(tid, 25)
	if err != nil {
		t.Fatal(err)
	}
	if len(leads) != 1 || leads[0].Source != "scanner:nessus" {
		t.Fatalf("leads %+v", leads)
	}

	// The history endpoint lists the import with its counters.
	r = httptest.NewRequest(http.MethodGet, "/api/tasks/"+taskID+"/imports", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 200 {
		t.Fatalf("list imports: %d", rec.Code)
	}
	var listed struct {
		Imports []db.ScanImport `json:"imports"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Imports) != 1 || listed.Imports[0].FileName != "scan.nessus" || listed.Imports[0].Error != "" {
		t.Fatalf("imports %+v", listed.Imports)
	}

	// A bad format is refused before staging.
	body.Reset()
	mw = multipart.NewWriter(&body)
	fw, _ = mw.CreateFormFile("file", "x.txt")
	_, _ = fw.Write([]byte("x"))
	_ = mw.Close()
	r = httptest.NewRequest(http.MethodPost, "/api/tasks/"+taskID+"/imports?format=evil", &body)
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 400 {
		t.Fatalf("bad format: want 400, got %d", rec.Code)
	}
}
