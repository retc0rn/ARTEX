package db

import (
	"strings"
	"testing"
)

// TestSlugify covers the pure slug derivation (no database).
func TestSlugify(t *testing.T) {
	for in, want := range map[string]string{
		"Acme Corp":        "acme-corp",
		"  Q1 External  ":  "q1-external",
		"weird  —  chars!": "weird-chars",
		"ALREADY-slug-123": "already-slug-123",
		"!!!":              "",
		"":                 "",
	} {
		if got := slugify(in); got != want {
			t.Errorf("slugify(%q) = %q, want %q", in, got, want)
		}
	}
	long := strings.Repeat("a", 100)
	if got := slugify(long); len(got) > maxSlugLen {
		t.Errorf("slug must be capped at %d chars, got %d", maxSlugLen, len(got))
	}
}

// TestProjectsStore exercises CRUD, slug uniqueness, workspace_dir derivation,
// delete-detach semantics and the task-workspace resolver against a live
// Postgres (skips without one).
func TestProjectsStore(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	companyID, err := d.Companies().UpsertByName("WS4 Test Client")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Companies().DeleteCompany(companyID)

	p, err := d.Projects().CreateProject("WS4 Engagement One", &companyID, "q4 external", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Projects().DeleteProject(p.ID, true)
	if p.Slug != "ws4-engagement-one" {
		t.Fatalf("unexpected slug %q", p.Slug)
	}
	if p.WorkspaceDir != "projects/ws4-test-client/ws4-engagement-one" {
		t.Fatalf("unexpected workspace_dir %q", p.WorkspaceDir)
	}
	if p.Status != ProjectActive {
		t.Fatalf("default status = %q", p.Status)
	}

	// Same name conflicts on nkey.
	if _, err := d.Projects().CreateProject("ws4 engagement ONE", nil, "", "", nil); err != ErrProjectNameConflict {
		t.Fatalf("name conflict: got %v", err)
	}
	// Slug dedupe: same slug-derivable name under a different nkey gets -2.
	p2, err := d.Projects().CreateProject("WS4 Engagement One!", nil, "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Projects().DeleteProject(p2.ID, true)
	if p2.Slug != "ws4-engagement-one-2" {
		t.Fatalf("slug dedupe: got %q", p2.Slug)
	}
	if p2.WorkspaceDir != "projects/_no-client/ws4-engagement-one-2" {
		t.Fatalf("no-client workspace_dir: got %q", p2.WorkspaceDir)
	}

	// Patch: rename (paths stay frozen), archive.
	name := "WS4 Engagement One (renamed)"
	status := ProjectArchived
	got, err := d.Projects().UpdateProject(p.ID, ProjectPatch{Name: &name, Status: &status})
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != name || got.Slug != "ws4-engagement-one" || got.WorkspaceDir != p.WorkspaceDir {
		t.Fatalf("rename must not move paths: %+v", got)
	}
	if _, err := d.Projects().UpdateProject(p.ID, ProjectPatch{Status: &[]string{"bogus"}[0]}); err != ErrProjectStatusBad {
		t.Fatalf("bad status: got %v", err)
	}

	// Task in project: resolver returns the project workspace dir.
	task, err := d.CreateTaskWithOptions("ws4 proj task", "goal", TaskCreateOptions{ProjectID: &p.ID})
	if err != nil {
		t.Fatal(err)
	}
	if task.ProjectID == nil || *task.ProjectID != p.ID {
		t.Fatalf("task not bound to project: %+v", task.ProjectID)
	}
	// Company inherited from the project.
	if len(task.CompanyIDs) != 1 || task.CompanyIDs[0] != companyID {
		t.Fatalf("project company not inherited: %v", task.CompanyIDs)
	}
	dir, err := d.Projects().TaskWorkspaceDir(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if dir != p.WorkspaceDir {
		t.Fatalf("TaskWorkspaceDir = %q, want %q", dir, p.WorkspaceDir)
	}

	// Delete blocked while tasks reference the project.
	if err := d.Projects().DeleteProject(p.ID, false); err != ErrProjectHasTasks {
		t.Fatalf("delete with tasks: got %v", err)
	}
	// Detach unassigns, resolver falls back to flat.
	if err := d.Projects().DeleteProject(p.ID, true); err != nil {
		t.Fatal(err)
	}
	dir, err = d.Projects().TaskWorkspaceDir(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if dir != "" {
		t.Fatalf("detached task must resolve flat, got %q", dir)
	}
	if err := d.Projects().DeleteProject(p.ID, false); err != ErrProjectNotFound {
		t.Fatalf("double delete: got %v", err)
	}
}

// TestProjectTaskInheritance verifies project defaults flow into task creation
// (company, default exec profile) and explicit task choices win.
func TestProjectTaskInheritance(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	profID, err := d.CreateExecProfile(ExecProfile{
		Name: "t-ws4-proj-default", Host: "192.0.2.20", Username: "kali",
		AuthKind: ExecAuthKey, SSHKey: "-----BEGIN TEST KEY-----\nfake\n-----END TEST KEY-----",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteExecProfile(profID)

	p, err := d.Projects().CreateProject("WS4 Inherit", nil, "", "", &profID)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Projects().DeleteProject(p.ID, true)

	task, err := d.CreateTaskWithOptions("ws4 inherit", "goal", TaskCreateOptions{ProjectID: &p.ID})
	if err != nil {
		t.Fatal(err)
	}
	if task.ExecProfileID == nil || *task.ExecProfileID != profID {
		t.Fatalf("default exec profile not inherited: %+v", task.ExecProfileID)
	}

	// Missing project is rejected.
	missing := int64(999999999)
	if _, err := d.CreateTaskWithOptions("ws4 bad proj", "goal", TaskCreateOptions{ProjectID: &missing}); err != ErrProjectNotFound {
		t.Fatalf("missing project: got %v", err)
	}

	// SetTaskProject moves the binding and reports the previous value.
	prev, err := d.Projects().SetTaskProject(task.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if prev == nil || *prev != p.ID {
		t.Fatalf("previous project = %v, want %d", prev, p.ID)
	}
	got, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ProjectID != nil || got.ProjectName != "" {
		t.Fatalf("unassign failed: %+v", got.ProjectID)
	}
	if _, err := d.Projects().SetTaskProject(task.ID, &missing); err != ErrProjectNotFound {
		t.Fatalf("missing project on move: got %v", err)
	}
}
