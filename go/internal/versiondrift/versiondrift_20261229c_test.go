package versiondrift

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass (vocabulary): hyphenated semver
// prerelease segments (v1-rc1, v1.0.0-rc.1) are the same
// stage spelling as the glued v1rc1 — a served v1-rc1
// beside a refusing v2 hid the asymmetry because the
// segment stayed in the template. The stage digit is
// still required.
func TestVersiondrift20261229cHyphenatedStageSegments(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v2/users/4", 403),
		ex("alice", "GET", "http://lab/api/v1-rc1/users/4", 200),
	}))
	if f.Verdict != VerdictAsymmetry || f.Template != "/api/users/{id}" {
		t.Fatalf("family=%+v, want asymmetry on /api/users/{id}", f)
	}
	f = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1/users/4", 200),
		ex("alice", "GET", "http://lab/api/v1.0.0-rc.1/users/4", 200),
	}))
	names := []string{}
	for _, v := range f.Variants {
		names = append(names, v.Name)
	}
	if len(names) != 2 || names[0] != "v1.0.0rc1" || names[1] != "v1" {
		t.Fatalf("variants=%v, want [v1.0.0rc1 v1] (display spelling, stage first)", names)
	}
	// Positive control: the glued spelling still forms a family.
	f = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v2/users/4", 403),
		ex("alice", "GET", "http://lab/api/v1rc1/users/4", 200),
	}))
	if f.Verdict != VerdictAsymmetry {
		t.Fatalf("glued control verdict=%s, want asymmetry", f.Verdict)
	}
	// Benign controls: digit-less and unknown hyphenated
	// suffixes stay route words.
	for _, seg := range []string{"v1-rc", "v1-foo1"} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/"+seg+"/users/4", 200),
			ex("alice", "GET", "http://lab/api/users/4", 403),
		}); len(got) != 0 {
			t.Errorf("%s treated as version: %+v", seg, got)
		}
	}
}
