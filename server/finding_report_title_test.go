package server

import (
	"strings"
	"testing"
)

func TestFindingReportTitle(t *testing.T) {
	report := "preface\n\n# Critical: SQL injection at POST /rest/user/login\n\n## Summary\n"
	if got := findingReportTitle(report); got != "SQL injection at POST /rest/user/login" {
		t.Fatalf("findingReportTitle = %q", got)
	}
	if got := findingReportTitle("# Custom title without severity\n"); got != "Custom title without severity" {
		t.Fatalf("custom title = %q", got)
	}
	if got := findingReportTitle("## No H1\n"); got != "" {
		t.Fatalf("missing H1 should be empty, got %q", got)
	}
	if got := findingReportTitle("# High: " + strings.Repeat("a", 200)); len([]rune(got)) != 160 || !strings.HasSuffix(got, "...") {
		t.Fatalf("long title was not bounded to 160 runes: %d", len([]rune(got)))
	}
}

func TestFindingTitleNeedsBackfill(t *testing.T) {
	for _, tc := range []struct {
		name, class string
		want        bool
	}{
		{"", "broken_authentication", true},
		{"broken_authentication", "broken_authentication", true},
		{"Broken_Authentication", "broken_authentication", true},
		{"Account takeover through security questions", "broken_authentication", false},
	} {
		if got := findingTitleNeedsBackfill(tc.name, tc.class); got != tc.want {
			t.Errorf("findingTitleNeedsBackfill(%q, %q) = %v, want %v", tc.name, tc.class, got, tc.want)
		}
	}
}
