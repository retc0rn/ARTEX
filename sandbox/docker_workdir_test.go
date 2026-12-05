package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExecWorkdirRel(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"/workspace", "", false},
		{"/workspace/", "", false},
		{"/workspace/i5", "i5", false},
		{"/workspace/main", "main", false},
		{"/workspace/i5/sub", "i5/sub", false},
		{"/etc", "", true},
		{"/", "", true},
		{"/workspace/../etc", "", true},
		{"/workspace/..", "", true},
		{"/workspaceish/i5", "", true},
	}
	for _, c := range cases {
		got, err := execWorkdirRel(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("execWorkdirRel(%q): expected error, got %q", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("execWorkdirRel(%q): unexpected error: %v", c.in, err)
		} else if got != c.want {
			t.Errorf("execWorkdirRel(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestEnsureExecWorkdirCreatesLeaf(t *testing.T) {
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root})

	// The task workspace root exists (ensureTask creates it), the per-intent
	// leaf does not — the split panel/runner case this fix covers.
	if err := os.MkdirAll(filepath.Join(root, "2"), 0o775); err != nil {
		t.Fatal(err)
	}
	if err := b.ensureExecWorkdir("2", "/workspace/i5"); err != nil {
		t.Fatalf("ensureExecWorkdir: %v", err)
	}
	st, err := os.Stat(filepath.Join(root, "2", "i5"))
	if err != nil || !st.IsDir() {
		t.Fatalf("per-intent dir not created: %v", err)
	}

	// Workspace root and repeated calls are no-ops.
	if err := b.ensureExecWorkdir("2", "/workspace"); err != nil {
		t.Fatalf("root workdir: %v", err)
	}
	if err := b.ensureExecWorkdir("2", "/workspace/i5"); err != nil {
		t.Fatalf("repeat call: %v", err)
	}

	// Escapes are rejected and create nothing.
	if err := b.ensureExecWorkdir("2", "/etc"); err == nil {
		t.Fatal("expected escape rejection")
	}
	if err := b.ensureExecWorkdir("2", "/workspace/../i5"); err == nil {
		t.Fatal("expected dotdot rejection")
	}
	if _, err := os.Stat(filepath.Join(root, "i5")); !os.IsNotExist(err) {
		t.Fatal("escape attempt created a directory outside the task workspace")
	}
}
