package basetag

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Host folding: one trailing dot is the same host, two
// are a distinct host (relguard/targetblank convention);
// duplicate href: first wins.
func TestWave9BQDoubleDotHost(t *testing.T) {
	e := Analyze([]models.Exchange{page(
		"https://app.example.test/p",
		`<base href="https://app.example.test../">`)})
	if len(e) != 1 || e[0].Verdict != VerdictCrossOriginBase || !e[0].Loud {
		t.Fatalf("double-dot base => %+v", e)
	}
	for _, body := range []string{
		`<base href="https://app.example.test./">`,
		`<base href="/app/" href="https://evil.example.test/">`,
	} {
		e = Analyze([]models.Exchange{
			page("https://app.example.test/p", body)})
		if len(e) != 1 || e[0].Loud {
			t.Fatalf("same-origin %q => %+v", body, e)
		}
	}
}
