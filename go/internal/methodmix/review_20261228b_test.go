package methodmix

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 (second pass): loopback spellings of
// one origin split the inventory. The sibling
// methodoverride inventory already pools localhost,
// 127.0.0.1 and inet_aton spellings as one origin; here a
// refused GET on 127.0.0.1 and an open HEAD on localhost
// never met, so the verb asymmetry was invisible.
func TestReviewLoopbackOriginPooling(t *testing.T) {
	for _, pair := range [][2]string{
		{"http://127.0.0.1/api/docs/9", "http://localhost/api/docs/9"},
		{"http://[::1]/api/docs/9", "http://localhost/api/docs/9"},
		{"http://2130706433/api/docs/9", "http://127.0.0.1/api/docs/9"},
		{"http://0177.0.0.1/api/docs/9", "http://localhost./api/docs/9"},
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("GET", pair[0], 403),
			ex("HEAD", pair[1], 200),
		}))
		if e.Verdict != VerdictAsymmetry || e.Template != "/api/docs/{id}" {
			t.Errorf("%s + %s: entry = %+v, want asymmetry on /api/docs/{id}",
				pair[0], pair[1], e)
		}
	}
	// Positive control: same loopback spelling still pools.
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "http://localhost/api/docs/9", 403),
		ex("HEAD", "http://localhost/api/docs/9", 200),
	}))
	if e.Verdict != VerdictAsymmetry {
		t.Errorf("same-host control: %+v, want asymmetry", e)
	}
	// Negative controls: a different host, and loopback on
	// a different port, are different surfaces — no
	// fabricated asymmetry.
	for _, pair := range [][2]string{
		{"http://localhost/api/docs/9", "http://example.test/api/docs/9"},
		{"http://127.0.0.1/api/docs/9", "http://192.168.1.1/api/docs/9"},
		{"http://127.0.0.1:8080/api/docs/9", "http://localhost/api/docs/9"},
	} {
		for _, en := range Analyze([]models.Exchange{
			ex("GET", pair[0], 403),
			ex("HEAD", pair[1], 200),
		}) {
			if en.Verdict == VerdictAsymmetry {
				t.Errorf("%s + %s pooled into asymmetry: %+v",
					pair[0], pair[1], en)
			}
		}
	}
}
