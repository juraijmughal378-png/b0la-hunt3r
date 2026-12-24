package benchmanifest

import "testing"

// Lane AY (2026-12-24): bench scoring takes verdict
// labels only — a composite label smuggling a
// non-confirming oracle rule beside "confirmed" is
// unrecognised, never scored positive.
func TestNormaliseLabelRejectsCompositeRule(t *testing.T) {
	for _, label := range []string{
		"confirmed:graphql_binding_mismatch",
		"confirmed graphql_binding_mismatch",
		"graphql_binding_mismatch",
		"shared_baseline",
	} {
		if norm, ok := NormaliseLabel(label); ok {
			t.Errorf("label %q normalised to %q", label, norm)
		}
	}
	if norm, ok := NormaliseLabel("CONFIRMED"); !ok || norm != "positive" {
		t.Errorf("CONFIRMED -> %q/%v, want positive/true", norm, ok)
	}
}
