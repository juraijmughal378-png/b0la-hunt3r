package methodmix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Adversarial review of the Lane AA fixes, 2026-12-23.
// Fake credential assembled at runtime only.

func reviewCanary() string {
	return strings.Join([]string{"REVIEW", "FAKE", "CANARY", "9e27"}, "-")
}

// Encoded, fullwidth and zero-width spellings of a
// secret segment must not print verbatim: the prefix
// check saw none of them before.
func TestReviewEncodedSecretSegmentNotPrinted(t *testing.T) {
	// Letters-only suffix: a digit-bearing segment
	// would fold as a short ID and mask the probe.
	suffix := strings.Join([]string{"FAKE", "CANARY", "XYZ"}, "")
	secret := strings.Join([]string{"sk", "live", suffix}, "-")
	// Double percent-encoded in the recorded URL: one
	// decode happens in url.Parse, the second spelling
	// is what reached the template.
	entries := Analyze([]models.Exchange{
		ex("HEAD", "http://lab/api/%2573k-live-"+suffix, 200),
	})
	for _, e := range entries {
		if strings.Contains(e.Template, suffix) || strings.Contains(e.Detail(), suffix) {
			t.Fatalf("double-encoded secret printed: template=%q detail=%q", e.Template, e.Detail())
		}
	}
	// Fullwidth and zero-width spliced, hand-built.
	for name, template := range map[string]string{
		"fullwidth":  "/api/\uff53\uff4b-live-" + suffix,
		"zero-width": "/api/sk\u200b-live-" + suffix,
	} {
		e := Entry{
			Template: template,
			Verdict:  VerdictOpen,
			Methods:  []MethodStat{{Method: "HEAD", Hits: 1, Successes: 1, Unusual: true}},
		}
		if d := e.Detail(); strings.Contains(d, suffix) || strings.Contains(d, secret) {
			t.Errorf("%s secret printed in detail: %q", name, d)
		}
	}
}

// Credential shapes the prefix list missed, a long
// digit/underscore "verb", and a bare auth word must
// not be inventoried as unusual methods.
func TestReviewSecretVerbShapesNotInventoried(t *testing.T) {
	canary := reviewCanary()
	for _, method := range []string{
		strings.Join([]string{"whsec", canary}, "_"),
		strings.Join([]string{"FAKECANARY", "123456"}, "_"),
		"TOKEN " + canary,
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", "http://lab/api/docs/9", 401),
			ex(method, "http://lab/api/docs/9", 200),
		})
		for _, e := range entries {
			if e.Verdict == VerdictAsymmetry {
				t.Errorf("method %q fabricated asymmetry: %+v", method, e)
			}
			if strings.Contains(e.Detail(), canary) {
				t.Errorf("method %q leaked into detail: %q", method, e.Detail())
			}
		}
	}
}

// A single trailing digit is route structure: oauth2
// and phase1 are different templates, and oauth2 keeps
// its name in the template. Short IDs still fold.
func TestReviewDigitSuffixRoutesNotFolded(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "http://lab/oauth2/authorize", 401),
		ex("HEAD", "http://lab/phase1/authorize", 200),
	})
	for _, e := range entries {
		if e.Verdict == VerdictAsymmetry {
			t.Fatalf("cross-route asymmetry fabricated: %+v", entries)
		}
	}
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "http://lab/api/oauth2/docs", 401),
		ex("HEAD", "http://lab/api/oauth2/docs", 200),
	}))
	if e.Verdict != VerdictAsymmetry || e.Template != "/api/oauth2/docs" {
		t.Fatalf("oauth2 entry = %+v, want asymmetry on /api/oauth2/docs", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("HEAD", "http://lab/api/docs/cust_1", 200),
	}))
	if e.Template != "/api/docs/{id}" {
		t.Fatalf("short ID template = %q, want folded", e.Template)
	}
}

// Version segments pair across case.
func TestReviewVersionCasePairs(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "http://lab/api/V2.0/docs", 401),
		ex("HEAD", "http://lab/api/v2.0/docs", 200),
	}))
	if e.Verdict != VerdictAsymmetry || e.Template != "/api/v2.0/docs" {
		t.Fatalf("version-case entry = %+v, want asymmetry on /api/v2.0/docs", e)
	}
}

// A hand-built asymmetry/open entry with no unusual
// success must not print the served-method sentence,
// and unicode line separators must not forge lines.
func TestReviewDetailHonestyAndLineSeparators(t *testing.T) {
	for _, verdict := range []string{VerdictAsymmetry, VerdictOpen} {
		e := Entry{
			Template: "/api/docs\u2028forged",
			Verdict:  verdict,
			Methods:  []MethodStat{{Method: "GET", Hits: 1, Refusals: 1}},
		}
		d := e.Detail()
		if strings.Contains(d, "served unusual") {
			t.Errorf("verdict %s detail claims a served method: %q", verdict, d)
		}
		if strings.Contains(d, "\u2028") {
			t.Errorf("verdict %s detail carries a line separator: %q", verdict, d)
		}
	}
}
