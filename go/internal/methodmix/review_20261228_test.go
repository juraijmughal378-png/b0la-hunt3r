package methodmix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a backslash-spelled path
// (/api\docs\9) is the same route browsers and frameworks
// normalise to /api/docs/9, but templated as one segment —
// the refused GET and the open HEAD never met.
func TestReviewBackslashTemplate(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "http://lab/api/docs/9", 403),
		ex("HEAD", `http://lab/api\docs\9`, 200),
	}))
	if e.Verdict != VerdictAsymmetry || e.Template != "/api/docs/{id}" {
		t.Fatalf("entry = %+v, want asymmetry on /api/docs/{id}", e)
	}
	// Positive control: a backslash spelling of a different
	// route fabricates no asymmetry.
	entries := Analyze([]models.Exchange{
		ex("GET", "http://lab/api/docs/9", 403),
		ex("HEAD", `http://lab/api\other\9`, 200),
	})
	for _, en := range entries {
		if en.Verdict == VerdictAsymmetry {
			t.Errorf("different backslash route pooled: %+v", entries)
		}
	}
}
