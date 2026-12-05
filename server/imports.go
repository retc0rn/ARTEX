package server

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// Scanner-export imports (WS1 §2.3): the operator uploads a Nessus/Burp/MobSF/
// BloodHound/nuclei/httpx/ffuf/nmap export for a task; the file is staged under
// the task run directory's imports/ (same symlink-safe staging as chat
// uploads), parsed server-side by the same deterministic readers the agent
// tool uses, and the import is recorded for the list endpoint.

// scanImportFormats is the accepted format set, mirroring the agent tool.
var scanImportFormats = map[string]bool{
	"nmap-xml": true, "nessus-xml": true, "burp-xml": true, "burp-json": true,
	"bloodhound-json": true, "mobsf-json": true, "nuclei-jsonl": true,
	"httpx-jsonl": true, "ffuf-json": true,
}

// POST /api/tasks/{id}/imports?format=<fmt> — multipart field "file".
func (s *Server) importScanExport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t := s.m.ResolveTask(id)
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(id) {
		writeErr(w, http.StatusConflict, "Task is being deleted; cannot import")
		return
	}
	defer s.engine.decInflight(id)
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	format := r.URL.Query().Get("format")
	if !scanImportFormats[format] {
		writeErr(w, 400, "format must be one of nmap-xml, nessus-xml, burp-xml, burp-json, bloodhound-json, mobsf-json, nuclei-jsonl, httpx-jsonl, ffuf-json")
		return
	}
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	pgTask, err := s.m.pg.GetTask(taskID)
	if err != nil || pgTask == nil {
		writeErr(w, 404, "task not found in the store")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxChatUpload+chatUploadMultipartOverhead)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		var sizeErr *http.MaxBytesError
		if errors.As(err, &sizeErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, chatUploadLimitMessage)
			return
		}
		writeErr(w, 400, "failed to parse the upload: "+err.Error())
		return
	}
	defer r.MultipartForm.RemoveAll()
	files := r.MultipartForm.File["file"]
	if len(files) != 1 {
		writeErr(w, 400, "exactly one upload file (form field file)")
		return
	}
	hdr := files[0]
	name := filepath.Base(hdr.Filename)
	if name == "" || name == "." || name == ".." {
		writeErr(w, 400, "invalid file name")
		return
	}

	// Stage under <workDir>/tasks/<id>/main/imports/ with the chat-upload
	// confinement: every component is verified a real directory, never a
	// symlink; the final name never clobbers an earlier import.
	base := agent.EnsureRunDir(taskWorkBase(s.m.pg, s.m.dir, taskID), taskID, 0)
	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		writeErr(w, 500, "failed to open workspace root: "+err.Error())
		return
	}
	defer root.Close()
	relBase, err := filepath.Rel(s.m.dir, base)
	if err != nil || relBase == "." || relBase == ".." || filepath.IsAbs(relBase) {
		writeErr(w, 500, "invalid import base directory")
		return
	}
	relDir := filepath.Join(relBase, "imports")
	if err := ensureRootRealDir(root, relDir, 0o755); err != nil {
		writeErr(w, 500, "failed to create directory: "+err.Error())
		return
	}
	finalName, err := saveRootChatUpload(root, relDir, name, hdr)
	if err != nil {
		writeErr(w, 500, "save failed: "+err.Error())
		return
	}
	f, err := root.Open(filepath.Join(relDir, finalName))
	if err != nil {
		writeErr(w, 500, "failed to open the staged file: "+err.Error())
		return
	}
	defer f.Close()

	// The import runs the same parsers and stores as the agent tool: assets via
	// the asset store, facts into the exploration graph, leads into the
	// findings table, evidence pairs into the traffic capture.
	ts := agent.NewToolSet(s.m.pg.Exploration(pgTask.ExplorationID), "import")
	ts.SetAssetStore(s.m.pg.Assets(), s.m.pg.Companies())
	ts.SetTaskID(taskID)
	ts.SetLeadRecorder(leadStore{d: s.m.pg})
	ts.SetBHStore(s.m.pg)
	if origin, _ := s.m.pg.Exploration(pgTask.ExplorationID).OriginFactID(); origin > 0 {
		ts.SetOwnerNode(origin)
	}
	if s.m.traffic != nil {
		tr := s.m.traffic
		ts.SetExternalExchangeRecorder(func(e agent.ScanExchange) error {
			return tr.RecordExternal(traffic.ExternalExchange{
				Method:          e.Method,
				URL:             e.URL,
				Status:          e.Status,
				RequestHeaders:  e.RequestHeaders,
				RequestBody:     e.RequestBody,
				ResponseHeaders: e.ResponseHeaders,
				ResponseBody:    e.ResponseBody,
			})
		})
	}
	// Parse with the ORIGINAL upload name, not the staged one: the BloodHound
	// reader derives the object kind from the file name, and staging appends
	// "-N" on re-upload, which would break _users.json-style recognition.
	out, err := ts.ImportScanFile(r.Context(), format, name, f)
	if err != nil {
		_, _ = s.m.pg.InsertScanImport(taskID, format, finalName, hdr.Size, nil, err.Error())
		writeErr(w, 422, "import failed: "+err.Error())
		return
	}
	importID, _ := s.m.pg.InsertScanImport(taskID, format, finalName, hdr.Size, out, "")
	out["import_id"] = importID
	out["file_name"] = finalName
	writeJSON(w, 200, out)
}

// GET /api/tasks/{id}/imports — the task's import history, newest first.
func (s *Server) listScanImports(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t := s.m.ResolveTask(id)
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	if s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	imports, err := s.m.pg.ListScanImports(taskID, 100)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if imports == nil {
		imports = []db.ScanImport{}
	}
	writeJSON(w, 200, map[string]any{"imports": imports})
}
