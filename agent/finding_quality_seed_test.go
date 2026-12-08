package agent

import "strings"
import "testing"

// The finding quality gates (attacker-goal proof standard, measured impact,
// proof basis, bounded testing) must stay in the executor agents' default
// seeds. Methodology adapted from VulnHunter (Apache-2.0) and
// bug-bounty-hunting-prompts (MIT).
func TestPromptSeedsCarryFindingQualityGates(t *testing.T) {
	for name, tmpl := range BuiltinPromptSeeds() {
		switch name {
		case "worker", "pentest":
			for _, marker := range []string{
				"attacker's goal achieved end to end",
				"a number with its denominator",
				"State the proof basis",
				"at most three non-owned objects",
			} {
				if !strings.Contains(tmpl, marker) {
					t.Errorf("%s seed missing quality-gate marker %q", name, marker)
				}
			}
		}
	}
	for _, marker := range []string{
		"measured impact",
		"denominator",
		"claim, not a measurement",
	} {
		if !strings.Contains(ReporterDefaultPrompt, marker) {
			t.Errorf("reporter prompt missing measured-impact marker %q", marker)
		}
	}
}

func TestReporterPromptUsesCompactNonRepetitiveStructure(t *testing.T) {
	for _, marker := range []string{
		"Target 25–50 lines and ≤3000 chars",
		"## Key facts",
		"## Root cause and remediation",
		"at most 4 numbered steps",
		"Do not create separate PoC, Measured impact, Affected scope, Impact, or Verification sections",
	} {
		if !strings.Contains(ReporterDefaultPrompt, marker) {
			t.Errorf("reporter prompt missing compact-report marker %q", marker)
		}
	}
	for _, heading := range []string{"`## Quick facts`", "`## PoC`", "`## Measured impact`", "`## Affected scope`", "`## Root cause analysis`", "`## Remediation`", "`## Verification`"} {
		if strings.Contains(ReporterDefaultPrompt, heading) {
			t.Errorf("reporter prompt retains redundant mandatory heading %s", heading)
		}
	}
}
