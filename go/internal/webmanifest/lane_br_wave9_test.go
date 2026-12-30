package webmanifest

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane BR wave9: scope_extensions entries were decoded
// into a Go struct, whose JSON key matching folds case.
// Manifest member names are exact: a browser ignores
// "Type"/"Origin" (and a capitalised duplicate beside the
// exact key), so folding them invented a loud cross-origin
// scope claim — or, spelled after a real one, erased it.
func TestLaneBRWave9ScopeExtensionKeyCaseExact(t *testing.T) {
	for _, body := range []string{
		`{"start_url":"/","scope_extensions":[{"Type":"origin","Origin":"https://evil.example.test"}]}`,
		`{"start_url":"/","scope_extensions":[{"type":"origin","origin":"https://app.example.test","Origin":"https://evil.example.test"}]}`,
		`{"start_url":"/","scope_extensions":[{"type":"origin","Origin":"https://evil.example.test","origin":"https://app.example.test"}]}`,
	} {
		got := Analyze([]models.Exchange{manifestJSON(
			"https://app.example.test/m.json", body)})
		for _, e := range got {
			if e.Loud {
				t.Errorf("capitalised scope_extension key loud for %s: %+v", body, got)
			}
		}
	}
	// A capitalised duplicate after a real cross-origin
	// entry must not erase the exact key's claim.
	erased := Analyze([]models.Exchange{manifestJSON(
		"https://app.example.test/m.json",
		`{"start_url":"/","scope_extensions":[{"type":"origin","origin":"https://evil.example.test","Origin":"https://app.example.test"}]}`)})
	if e, ok := verdicts(erased)[VerdictCrossOriginScope]; !ok || !e.Loud {
		t.Errorf("exact cross-origin scope extension erased by capitalised duplicate: %+v", erased)
	}
	// Positive control: exact keys still fire loud.
	plain := Analyze([]models.Exchange{manifestJSON(
		"https://app.example.test/m.json",
		`{"start_url":"/","scope_extensions":[{"type":"origin","origin":"https://evil.example.test"}]}`)})
	if e, ok := verdicts(plain)[VerdictCrossOriginScope]; !ok || !e.Loud {
		t.Errorf("exact cross-origin scope extension control lost: %+v", plain)
	}
}
