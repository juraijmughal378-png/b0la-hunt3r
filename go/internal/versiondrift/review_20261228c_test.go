package versiondrift

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave AQ (2026-12-28): email-shaped identity labels all
// normalised to the constant "{redacted}", so an admin
// served on v2 beside a low-privilege user refused on v1
// pooled into one identity and fabricated asymmetry —
// the identity-blindness fixed earlier today, behind the
// redaction. Sibling packages hash-redact so distinct
// labels stay distinct.
func TestReview20261228RedactedIdentitiesStayDistinct(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("admin@example.test", "GET", "http://lab/api/v2/users/4", 200),
		ex("low@example.test", "GET", "http://lab/api/v1/users/4", 403),
	}))
	if f.Verdict != VerdictUniform {
		t.Fatalf("different email identities must not fabricate asymmetry: %+v", f)
	}
	for _, v := range f.Variants {
		for _, id := range v.Identities {
			if strings.Contains(id, "@") || strings.Contains(id, "example") {
				t.Fatalf("email identity leaked: %+v", f)
			}
		}
	}
	// Positive control: the same email identity refused
	// on one variant and served on another still flags.
	f = only(t, Analyze([]models.Exchange{
		ex("low@example.test", "GET", "http://lab/api/v2/users/4", 200),
		ex("low@example.test", "GET", "http://lab/api/v1/users/4", 403),
	}))
	if f.Verdict != VerdictAsymmetry {
		t.Fatalf("same email identity asymmetry must still flag: %+v", f)
	}
}
