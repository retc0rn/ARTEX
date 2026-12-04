package db

// Assessment types (tasks.assessment_type, WS5; docs/fork/DESIGN.md §6). The
// enum is a fixed CHECK constraint like reviewer_mode: adding a type is a
// one-line migration here, in migration 0036's successor, and in the prompt
// guidance registry (agent/assess_types.go).
const (
	AssessmentWebapp   = "webapp"
	AssessmentAPI      = "api"
	AssessmentExternal = "external"
	AssessmentInternal = "internal"
	AssessmentMobile   = "mobile"
	AssessmentWireless = "wireless"
	AssessmentGeneric  = "generic"
)

// AssessmentTypes lists the v1 enum in UI display order.
func AssessmentTypes() []string {
	return []string{
		AssessmentWebapp, AssessmentAPI, AssessmentExternal, AssessmentInternal,
		AssessmentMobile, AssessmentWireless, AssessmentGeneric,
	}
}

// ValidAssessmentType reports whether s is a known assessment type.
func ValidAssessmentType(s string) bool {
	switch s {
	case AssessmentWebapp, AssessmentAPI, AssessmentExternal, AssessmentInternal,
		AssessmentMobile, AssessmentWireless, AssessmentGeneric:
		return true
	}
	return false
}

// DefaultReviewerMode maps an assessment type to the reviewer gate applied at
// task creation when the caller left reviewer_mode unset (DESIGN.md §6.6.3):
// internal/external engagements get the on-failure gate (broad scope, cheap
// workers make silent under-delivery costly); everything else stays off.
// Unknown types behave like generic.
func DefaultReviewerMode(assessmentType string) string {
	switch assessmentType {
	case AssessmentInternal, AssessmentExternal:
		return ReviewerOnFailure
	default:
		return ReviewerOff
	}
}
