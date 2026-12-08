package server

import (
	"path/filepath"
	"testing"
)

func TestLegacyTaskWorkspaceAlias(t *testing.T) {
	dataDir := filepath.Join("root", "data")
	projectTask := filepath.Join(dataDir, "projects", "acme", "eng-one", "tasks", "16")
	got, ok := legacyTaskWorkspaceAlias(dataDir, projectTask, filepath.Join("tasks", "16", "i576", "poc", "xss.py"))
	want := filepath.Join("projects", "acme", "eng-one", "tasks", "16", "i576", "poc", "xss.py")
	if !ok || got != want {
		t.Fatalf("alias = %q, %v; want %q, true", got, ok, want)
	}
	legacyTask := filepath.Join(dataDir, "tasks", "16")
	if got, ok := legacyTaskWorkspaceAlias(dataDir, legacyTask, "tasks/16/poc/xss.py"); ok || got != "" {
		t.Fatalf("legacy task should not alias: %q, %v", got, ok)
	}
	for _, path := range []string{"tasks/not-a-number/poc/x", "projects/acme/eng-one/tasks/16/poc/x", "tasks/16/../../outside", "../tasks/16/poc/x"} {
		if got, ok := legacyTaskWorkspaceAlias(dataDir, projectTask, path); ok {
			t.Errorf("unexpected alias for %q: %q", path, got)
		}
	}
}
