package server

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// TestValidTaskWorkspaceRel covers the structural workspace-path rule the
// archive journal validators use (flat legacy + WS4 project-nested).
func TestValidTaskWorkspaceRel(t *testing.T) {
	ok := []string{
		filepath.Join("tasks", "42"),
		filepath.Join("projects", "acme", "q4-external", "tasks", "42"),
		filepath.Join("projects", "_no-client", "q4-external", "tasks", "42"),
	}
	for _, rel := range ok {
		if !validTaskWorkspaceRel(rel, "42") {
			t.Errorf("validTaskWorkspaceRel(%q) = false, want true", rel)
		}
	}
	bad := []string{
		"",
		filepath.Join("tasks", "43"), // wrong task id
		filepath.Join("projects", "acme", "tasks", "42"),           // missing project level
		filepath.Join("projects", "acme", "p", "x", "tasks", "42"), // too deep
		filepath.Join("projects", "..", "p", "tasks", "42"),        // traversal
		filepath.Join("projects", "UPPER", "p", "tasks", "42"),     // invalid slug
		filepath.Join("tasks", "42", "nested"),                     // too deep flat
		filepath.Join("spill", "tasks", "42"),                      // spill is not a workspace
		filepath.Join("projects", "acme", "p", "tasks", "42", "x"), // too deep nested
	}
	for _, rel := range bad {
		if validTaskWorkspaceRel(rel, "42") {
			t.Errorf("validTaskWorkspaceRel(%q) = true, want false", rel)
		}
	}
}

// TestMoveTaskWorkspace exercises move/re-move, the missing-source no-op, and
// the destination-exists refusal.
func TestMoveTaskWorkspace(t *testing.T) {
	dataDir := t.TempDir()
	src := filepath.Join(dataDir, "tasks", "7")
	dst := filepath.Join(dataDir, "projects", "acme", "eng-one", "tasks", "7")

	// Missing source is a no-op, not an error.
	moved, err := moveTaskWorkspace(src, dst)
	if err != nil || moved {
		t.Fatalf("missing source: moved=%v err=%v", moved, err)
	}

	if err := os.MkdirAll(filepath.Join(src, "main"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "main", "notes.txt"), []byte("loot"), 0o600); err != nil {
		t.Fatal(err)
	}
	moved, err = moveTaskWorkspace(src, dst)
	if err != nil || !moved {
		t.Fatalf("move: moved=%v err=%v", moved, err)
	}
	if _, err := os.Stat(dst); err != nil {
		t.Fatalf("destination missing after move: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dst, "main", "notes.txt"))
	if err != nil || string(data) != "loot" {
		t.Fatalf("content lost in move: %q err=%v", data, err)
	}
	if _, err := os.Lstat(src); !os.IsNotExist(err) {
		t.Fatalf("source still present after move")
	}

	// Move back (unassign direction).
	moved, err = moveTaskWorkspace(dst, src)
	if err != nil || !moved {
		t.Fatalf("move back: moved=%v err=%v", moved, err)
	}

	// Existing destination is refused, never clobbered.
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := moveTaskWorkspace(src, dst); err == nil {
		t.Fatal("existing destination must refuse the move")
	}

	// Same path is a no-op.
	if moved, err := moveTaskWorkspace(src, src); err != nil || moved {
		t.Fatalf("same path: moved=%v err=%v", moved, err)
	}
}

// TestTaskDataDirFlatFallback covers the resolver's no-database fallback:
// without a project row the layout stays the legacy flat data/tasks/<id>.
func TestTaskDataDirFlatFallback(t *testing.T) {
	dataDir := t.TempDir()
	if got := taskDataDir(nil, dataDir, 7); got != filepath.Join(dataDir, "tasks", "7") {
		t.Fatalf("nil db: got %q", got)
	}
	if got := taskWorkBase(nil, dataDir, 7); got != dataDir {
		t.Fatalf("nil db base: got %q", got)
	}
	if got := taskWorkspaceRel(nil, 7); got != filepath.Join("tasks", "7") {
		t.Fatalf("nil db rel: got %q", got)
	}
	if got := taskDataDir(nil, dataDir, 0); got != filepath.Join(dataDir, "tasks", strconv.Itoa(0)) {
		t.Fatalf("zero id: got %q", got)
	}
}

// TestProjectTaskParents covers the recovery scanner for project-nested
// staging parents.
func TestProjectTaskParents(t *testing.T) {
	dataDir := t.TempDir()
	if got := projectTaskParents(dataDir); len(got) != 0 {
		t.Fatalf("no projects dir: got %v", got)
	}
	mk := func(parts ...string) {
		if err := os.MkdirAll(filepath.Join(append([]string{dataDir}, parts...)...), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mk("projects", "acme", "eng-one", "tasks")
	mk("projects", "_no-client", "side-quest", "tasks")
	mk("projects", "not a slug", "bad", "tasks") // invalid segment: ignored
	want := []string{
		filepath.Join(dataDir, "projects", "acme", "eng-one", "tasks"),
		filepath.Join(dataDir, "projects", "_no-client", "side-quest", "tasks"),
	}
	got := projectTaskParents(dataDir)
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	seen := map[string]bool{}
	for _, p := range got {
		seen[p] = true
	}
	for _, w := range want {
		if !seen[w] {
			t.Errorf("missing parent %q in %v", w, got)
		}
	}
}
