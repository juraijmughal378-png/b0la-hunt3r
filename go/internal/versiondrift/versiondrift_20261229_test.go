package versiondrift

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: the alpha/beta-suffixed version segments real
// APIs ship (Google-style v1beta1, v1alpha1, v2beta1) were not
// version segments at all, so the segment stayed in the
// template, no family formed with the release variant, and a
// served v1beta1 beside a refusing v2 hid the asymmetry. The
// trailing stage digit is required: v2beta stays the pinned
// near-miss route word.
func Test20261229AlphaBetaVersionSegments(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v2/users/4", 403),
		ex("alice", "GET", "http://lab/api/v1beta1/users/4", 200),
	}))
	if f.Verdict != VerdictAsymmetry || f.Template != "/api/users/{id}" {
		t.Fatalf("family = %+v, want asymmetry on /api/users/{id}", f)
	}
	if len(f.Variants) != 2 || f.Variants[0].Name != "v1beta1" ||
		f.Variants[1].Name != "v2" {
		t.Fatalf("variants = %+v, want v1beta1 then v2", f.Variants)
	}
	// Stage order within one major: alpha < beta < release,
	// and canonical spellings (V01BETA01) merge with v1beta1.
	f = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1/users/4", 200),
		ex("alice", "GET", "http://lab/api/v1beta1/users/4", 200),
		ex("alice", "GET", "http://lab/api/V01BETA01/users/4", 200),
		ex("alice", "GET", "http://lab/api/v1alpha1/users/4", 200),
	}))
	names := []string{}
	for _, v := range f.Variants {
		names = append(names, v.Name)
		if v.Name == "v1beta1" && v.Hits != 2 {
			t.Errorf("v1beta1 hits = %d, want 2 merged spellings", v.Hits)
		}
	}
	want := []string{"v1alpha1", "v1beta1", "v1"}
	if len(names) != len(want) {
		t.Fatalf("variants = %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("variants = %v, want %v", names, want)
		}
	}
	// Positive control: a plain v1/v2 family still forms, and
	// the digit-less stage spelling stays a route word.
	f = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1/users/4", 200),
		ex("alice", "GET", "http://lab/api/v2/users/4", 403),
	}))
	if f.Verdict != VerdictAsymmetry {
		t.Fatalf("plain control verdict = %s, want asymmetry", f.Verdict)
	}
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v2beta/users/4", 200),
		ex("alice", "GET", "http://lab/api/users/4", 403),
	}); len(got) != 0 {
		t.Errorf("v2beta treated as version: %+v", got)
	}
}
