package versiondrift

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass (vocabulary): rc/preview stage
// segments (v1rc1, v2preview1) are the same stage spelling
// family as the alpha/beta forms added today — a served
// v1rc1 beside a refusing v2 hid the asymmetry because the
// segment stayed in the template. Stage order within one
// major: alpha < beta < preview < rc < release; the stage
// digit is still required.
func TestVersiondrift20261229bRcPreviewStageSegments(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v2/users/4", 403),
		ex("alice", "GET", "http://lab/api/v1rc1/users/4", 200),
	}))
	if f.Verdict != VerdictAsymmetry || f.Template != "/api/users/{id}" {
		t.Fatalf("family=%+v, want asymmetry on /api/users/{id}", f)
	}
	f = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1/users/4", 200),
		ex("alice", "GET", "http://lab/api/v1rc1/users/4", 200),
		ex("alice", "GET", "http://lab/api/v1preview1/users/4", 200),
		ex("alice", "GET", "http://lab/api/v1beta1/users/4", 200),
	}))
	names := []string{}
	for _, v := range f.Variants {
		names = append(names, v.Name)
	}
	want := []string{"v1beta1", "v1preview1", "v1rc1", "v1"}
	if len(names) != len(want) {
		t.Fatalf("variants=%v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("variants=%v, want %v", names, want)
		}
	}
	// Positive control: a plain v1/v2 family still forms.
	f = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1/users/4", 200),
		ex("alice", "GET", "http://lab/api/v2/users/4", 403),
	}))
	if f.Verdict != VerdictAsymmetry {
		t.Fatalf("plain control verdict=%s, want asymmetry", f.Verdict)
	}
	// Benign control: digit-less stage spellings stay route
	// words.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1rc/users/4", 200),
		ex("alice", "GET", "http://lab/api/users/4", 403),
	}); len(got) != 0 {
		t.Errorf("v1rc treated as version: %+v", got)
	}
}
