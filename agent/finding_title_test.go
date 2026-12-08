package agent

import (
	"strings"
	"testing"
)

func TestFindingNameFallback(t *testing.T) {
	if got := findingNameFallback("  SQL injection  ", "sqli", "ignored"); got != "SQL injection" {
		t.Fatalf("explicit name = %q", got)
	}
	if got := findingNameFallback(" ", " sensitive_data_exposure ", "ignored"); got != "sensitive_data_exposure" {
		t.Fatalf("class fallback = %q", got)
	}
	if got := findingNameFallback("", "", "  Plain finding summary  "); got != "Plain finding summary" {
		t.Fatalf("summary fallback = %q", got)
	}
	if got := findingNameFallback("", "", strings.Repeat("界", 200)); len([]rune(got)) != 120 || !strings.HasSuffix(got, "...") {
		t.Fatalf("long fallback was not bounded to 120 runes: %d", len([]rune(got)))
	}
}
