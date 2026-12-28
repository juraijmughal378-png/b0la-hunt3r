package webmanifest

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28d: scope_extensions is the manifest
// mechanism that claims another origin's URLs as the
// app's scope, but it was never read — a cross-origin or
// http extension origin recorded nothing. Same-origin
// extensions are the quiet shape; invalid entries record
// nothing.
func TestReview20261228dScopeExtensions(t *testing.T) {
	cross := Analyze([]models.Exchange{manifestJSON(
		"https://app.example.test/m.json",
		`{"start_url":"/","scope_extensions":[{"type":"origin","origin":"https://evil.example.test"}]}`)})
	if e, ok := verdicts(cross)[VerdictCrossOriginScope]; !ok || !e.Loud {
		t.Errorf("cross-origin scope extension: %+v, want loud cross-origin scope", cross)
	}
	wild := Analyze([]models.Exchange{manifestJSON(
		"https://app.example.test/m.json",
		`{"start_url":"/","scope_extensions":[{"type":"origin","origin":"https://*.evil.example.test"}]}`)})
	if e, ok := verdicts(wild)[VerdictCrossOriginScope]; !ok || !e.Loud {
		t.Errorf("wildcard scope extension: %+v, want loud cross-origin scope", wild)
	}
	downgrade := Analyze([]models.Exchange{manifestJSON(
		"https://app.example.test/m.json",
		`{"start_url":"/","scope_extensions":[{"type":"origin","origin":"http://app.example.test"}]}`)})
	if e, ok := verdicts(downgrade)[VerdictHTTPScope]; !ok || !e.Loud {
		t.Errorf("http scope extension: %+v, want loud http scope", downgrade)
	}
	// Positive controls: a same-origin extension is quiet,
	// and the ordinary cross-origin scope still fires.
	same := Analyze([]models.Exchange{manifestJSON(
		"https://app.example.test/m.json",
		`{"start_url":"/","scope_extensions":[{"type":"origin","origin":"https://app.example.test"}]}`)})
	for _, e := range same {
		if e.Loud {
			t.Errorf("same-origin scope extension loud: %+v", same)
		}
	}
	if len(same) == 0 {
		t.Errorf("same-origin scope extension recorded nothing")
	}
	plain := Analyze([]models.Exchange{manifestJSON(
		"https://app.example.test/m.json",
		`{"scope":"https://evil.example.test/","start_url":"/"}`)})
	if e, ok := verdicts(plain)[VerdictCrossOriginScope]; !ok || !e.Loud {
		t.Errorf("plain cross-origin scope control lost: %+v", plain)
	}
	for _, body := range []string{
		`{"scope_extensions":[{"type":"origin","origin":"not a url"}]}`,
		`{"scope_extensions":[{"type":"other","origin":"https://evil.example.test"}]}`,
		`{"scope_extensions":"https://evil.example.test"}`,
	} {
		got := Analyze([]models.Exchange{manifestJSON(
			"https://app.example.test/m.json", body)})
		for _, e := range got {
			if e.Loud {
				t.Errorf("invalid scope extension %s loud: %+v", body, got)
			}
		}
	}
}
