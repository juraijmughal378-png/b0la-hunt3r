package versiondrift

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave K (2026-12-28): asymmetry was identity-blind —
// an admin served on v2 beside a low-privilege user
// refused on v1 read as a version-stripping bypass,
// though that is exactly what a correct uniform
// policy produces. Lane AC fixed the method-mismatch
// form of this; identity is the same class.
func TestReview20261228AsymmetryNeedsSameIdentity(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("admin", "GET", "http://lab/api/v2/users/4", 200),
		ex("low", "GET", "http://lab/api/v1/users/4", 403),
	}))
	if f.Verdict != VerdictUniform {
		t.Fatalf("different identities must not fabricate asymmetry: %+v", f)
	}
	// Positive control: the same identity refused on
	// one variant and served on another still flags.
	f = only(t, Analyze([]models.Exchange{
		ex("low", "GET", "http://lab/api/v2/users/4", 200),
		ex("low", "GET", "http://lab/api/v1/users/4", 403),
	}))
	if f.Verdict != VerdictAsymmetry {
		t.Fatalf("same identity asymmetry must still flag: %+v", f)
	}
}
