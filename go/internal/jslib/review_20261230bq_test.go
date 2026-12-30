package jslib

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave9 BQ: inert script spellings must not loud-flag,
// and a JWT-shaped identity must never print.
func TestWave9BQInertScriptsAndJWT(t *testing.T) {
	for _, body := range []string{
		`<script:foo src="/jquery-1.0.0.min.js"></script:foo>`,
		`<svg><script src="/jquery-1.0.0.min.js"></script></svg>`,
		`<math><script src="/jquery-1.0.0.min.js"></script></math>`,
		`<svg><![CDATA[<script src="/jquery-1.0.0.min.js"></script>]]></svg>`,
	} {
		if e := Analyze([]models.Exchange{page(body)}); len(e) != 0 {
			t.Fatalf("inert %q => %+v", body, e)
		}
	}
	// Positive controls: plain, integration-point and
	// breakout scripts load; an SVG script loads via href;
	// abrupt/incorrectly-closed comments end.
	for _, body := range []string{
		`<script src="/jquery-1.0.0.min.js"></script>`,
		`<svg><foreignObject><script src="/jquery-1.0.0.min.js"></script></foreignObject></svg>`,
		`<svg><p><script src="/jquery-1.0.0.min.js"></script>`,
		`<svg><script href="/jquery-1.0.0.min.js"></script></svg>`,
		`<!--><script src="/jquery-1.0.0.min.js"></script>`,
		`<!-- x --!><script src="/jquery-1.0.0.min.js"></script>`,
		// Duplicate attributes: first wins.
		`<script src="/jquery-1.0.0.min.js" src="/jquery-3.7.1.min.js"></script>`,
	} {
		e := Analyze([]models.Exchange{page(body)})
		if len(e) != 1 || !e[0].Loud {
			t.Fatalf("live %q => %+v", body, e)
		}
	}
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"
	ex := page(script("/jquery-1.0.0.min.js"))
	ex.IdentityLabel = jwt
	e := Analyze([]models.Exchange{ex})
	if len(e) != 1 || strings.Contains(e[0].Detail(), jwt) ||
		strings.Contains(strings.Join(e[0].Identities, ","), jwt) {
		t.Fatalf("jwt identity leaked: %+v %s", e, e[0].Detail())
	}
	if d := (Entry{Verdict: VerdictOutdatedVulnerable,
		Libraries: []string{jwt}}).Detail(); strings.Contains(d, jwt) {
		t.Fatalf("jwt library leaked: %s", d)
	}
}
