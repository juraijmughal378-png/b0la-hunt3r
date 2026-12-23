package methodmix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AA adversarial review (2026-12-23).

// A credential spelled as a valid method token must not
// be inventoried or printed as a verb, and must not
// fabricate asymmetry against a refused standard method.
func TestLaneAASecretShapedMethodNotInventoried(t *testing.T) {
	for _, method := range []string{
		"SK-LIVE-FAKESECRETAA123456",
		"ghp_FakeSecretAA1234567890",
		"AKIAFAKESECRETAA1234",
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", "http://lab/api/docs/9", 401),
			ex(method, "http://lab/api/docs/9", 200),
		})
		for _, e := range entries {
			if e.Verdict == VerdictAsymmetry {
				t.Errorf("method %q fabricated asymmetry: %+v", method, e)
			}
			if strings.Contains(e.Detail(), "FAKESECRETAA") ||
				strings.Contains(e.Detail(), "FakeSecretAA") {
				t.Errorf("method %q leaked into detail: %q", method, e.Detail())
			}
			for _, m := range e.Methods {
				if strings.Contains(m.Method, "SECRETAA") {
					t.Errorf("method %q leaked into stats: %+v", method, m)
				}
			}
		}
	}
	// Real custom verbs still count as unusual methods.
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "http://lab/api/docs/9", 403),
		ex("M-SEARCH", "http://lab/api/docs/9", 200),
	}))
	if e.Verdict != VerdictAsymmetry {
		t.Fatalf("M-SEARCH verdict = %s, want asymmetry", e.Verdict)
	}
}

// A hand-built Entry must not leak a secret segment or
// method, or inject report lines, through Detail.
func TestLaneAAHandBuiltDetailScrubbed(t *testing.T) {
	e := Entry{
		Template: "/api/sk-live-FAKESECRETAA\nforged",
		Verdict:  VerdictAsymmetry,
		Methods: []MethodStat{
			{Method: "SK-LIVE-FAKESECRETAA\nforged", Hits: 1, Successes: 1, Unusual: true},
		},
	}
	d := e.Detail()
	if strings.Contains(d, "FAKESECRETAA") || strings.Contains(d, "\n") {
		t.Fatalf("hand-built Detail leaked: %q", d)
	}
}

// Version segments are route structure: v2.0 and v3.0
// are different templates and must not pair into one
// asymmetry, while the same version still pairs.
func TestLaneAAVersionSegmentsNotFolded(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "http://lab/api/v2.0/docs", 401),
		ex("HEAD", "http://lab/api/v3.0/docs", 200),
	})
	for _, e := range entries {
		if e.Verdict == VerdictAsymmetry {
			t.Fatalf("cross-version asymmetry fabricated: %+v", entries)
		}
	}
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "http://lab/api/v2.0/docs", 401),
		ex("HEAD", "http://lab/api/v2.0/docs", 200),
	}))
	if e.Verdict != VerdictAsymmetry || e.Template != "/api/v2.0/docs" {
		t.Fatalf("same-version entry = %+v, want asymmetry on /api/v2.0/docs", e)
	}
	// Short IDs still fold.
	e = only(t, Analyze([]models.Exchange{
		ex("HEAD", "http://lab/api/docs/cust_42", 200),
	}))
	if e.Template != "/api/docs/{id}" {
		t.Fatalf("short ID template = %q, want folded", e.Template)
	}
}
