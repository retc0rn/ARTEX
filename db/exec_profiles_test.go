package db

import (
	"strings"
	"testing"
)

// TestValidateExecProfile covers the pure validation path (no database).
func TestValidateExecProfile(t *testing.T) {
	good := ExecProfile{Name: "gpu-hashcat", Host: "10.0.0.5", Username: "crack", AuthKind: ExecAuthKey, SSHKey: "k"}
	if err := ValidateExecProfile(&good, true); err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}
	if good.Port != 22 || good.Concurrency != 4 || good.RemoteRoot != DefaultRemoteRoot {
		t.Fatalf("defaults not applied: %+v", good)
	}

	cases := []struct {
		name    string
		p       ExecProfile
		wantErr string
	}{
		{"bad name", ExecProfile{Name: "GPU Box"}, "profile name"},
		{"missing host", ExecProfile{Name: "x", Username: "u"}, "host is required"},
		{"missing user", ExecProfile{Name: "x", Host: "h"}, "username is required"},
		{"bad port", ExecProfile{Name: "x", Host: "h", Username: "u", Port: 70000, AuthKind: ExecAuthKey, SSHKey: "k"}, "invalid port"},
		{"key auth without key", ExecProfile{Name: "x", Host: "h", Username: "u", AuthKind: ExecAuthKey}, "ssh_key is required"},
		{"password auth without password", ExecProfile{Name: "x", Host: "h", Username: "u", AuthKind: ExecAuthPassword}, "ssh_password is required"},
		{"relative remote root", ExecProfile{Name: "x", Host: "h", Username: "u", AuthKind: ExecAuthKey, SSHKey: "k", RemoteRoot: "rel/dir"}, "remote_root"},
		{"bad proxy", ExecProfile{Name: "x", Host: "h", Username: "u", AuthKind: ExecAuthKey, SSHKey: "k", UpstreamProxy: "ftp://x"}, "upstream_proxy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateExecProfile(&tc.p, true)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}

	// local pseudo-profile: no connection settings needed.
	local := ExecProfile{Name: "default-local", Kind: ExecProfileLocal}
	if err := ValidateExecProfile(&local, true); err != nil {
		t.Fatalf("local profile rejected: %v", err)
	}
}

// TestNormalizeArgvPrefix covers the router's matching key.
func TestNormalizeArgvPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"hashcat":              "hashcat",
		"/usr/bin/hashcat":     "hashcat",
		`C:\tools\hashcat.exe`: "hashcat",
		"HASHCAT6":             "hashcat6",
		"  nmap  ":             "nmap",
		"":                     "",
	} {
		if got := normalizeArgvPrefix(in); got != want {
			t.Errorf("normalizeArgvPrefix(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestExecProfilesStore exercises CRUD, secret redaction, TOFU host-key pinning,
// and argv routing against a live Postgres (skips without one).
func TestExecProfilesStore(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	id, err := d.CreateExecProfile(ExecProfile{
		Name: "t-ws3-kali", Host: "192.0.2.10", Username: "kali",
		AuthKind: ExecAuthKey, SSHKey: "-----BEGIN TEST KEY-----\nfake\n-----END TEST KEY-----",
		UpstreamProxy: "http://squid:3128",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteExecProfile(id)

	got, err := d.GetExecProfile(id)
	if err != nil {
		t.Fatal(err)
	}
	if !got.HasKey || got.HasPassword {
		t.Fatalf("secret presence flags wrong: %+v", got)
	}
	if got.SSHKey != "" || got.SSHPassword != "" {
		t.Fatal("secrets must never be returned by Get")
	}
	key, pass, err := d.ExecProfileSecrets(id)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(key, "TEST KEY") || pass != "" {
		t.Fatalf("secrets did not round-trip: key=%q pass=%q", key, pass)
	}

	// TOFU: first pin succeeds, second is a no-op (never overwrite).
	ok, err := d.RecordExecProfileHostKey(id, "ssh-ed25519 AAAAtest")
	if err != nil || !ok {
		t.Fatalf("first pin: ok=%v err=%v", ok, err)
	}
	ok, err = d.RecordExecProfileHostKey(id, "ssh-ed25519 BBBBother")
	if err != nil || ok {
		t.Fatalf("second pin must not overwrite: ok=%v err=%v", ok, err)
	}

	// Routing: longest prefix wins.
	if err := d.SetExecRouteRule("hashcat", id); err != nil {
		t.Fatal(err)
	}
	if err := d.SetExecRouteRule("/usr/bin/hashcat6", id); err != nil {
		t.Fatal(err)
	}
	for argv0, wantOK := range map[string]bool{"hashcat": true, "hashcat6": true, "nmap": false} {
		pid, ok, err := d.ResolveExecRoute(argv0)
		if err != nil {
			t.Fatal(err)
		}
		if ok != wantOK || (wantOK && pid != id) {
			t.Errorf("ResolveExecRoute(%q) = (%d,%v), want (%d,%v)", argv0, pid, ok, id, wantOK)
		}
	}
	defer d.DeleteExecRouteRule("hashcat")
	defer d.DeleteExecRouteRule("hashcat6")

	// Task binding: NULL by default, set by patch, cleared on profile delete.
	tk, err := d.CreateTask("ws3 profile binding", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	if bound, err := d.TaskExecProfile(tk.ID); err != nil || bound != nil {
		t.Fatalf("default binding: %v %v", bound, err)
	}
	if _, err := d.UpdateTask(tk.ID, TaskPatch{ExecProfileID: &id}); err != nil {
		t.Fatal(err)
	}
	if bound, err := d.TaskExecProfile(tk.ID); err != nil || bound == nil || *bound != id {
		t.Fatalf("bound: %v %v", bound, err)
	}

	// Disable guard.
	disabled := false
	if _, err := d.UpdateExecProfile(id, ExecProfilePatch{Enabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecProfileUsable(id); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("disabled profile must fail the usable guard: %v", err)
	}
}
