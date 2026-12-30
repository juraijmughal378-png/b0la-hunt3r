package jsonpguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Host folding in origin grouping: 127.evil… is not
// loopback and a double trailing dot is a distinct
// host, so neither pools with localhost / the plain host.
func TestWave9BQOriginHostFolding(t *testing.T) {
	mk := func(u string) models.Exchange {
		return exchange(u, "application/javascript", `cb1({})`)
	}
	e := Analyze([]models.Exchange{
		mk("https://localhost/api?callback=cb1"),
		mk("https://127.0.0.1/api?callback=cb1"),
		mk("https://127.evil.example.test/api?callback=cb1"),
		mk("https://app.example.test/api?callback=cb1"),
		mk("https://app.example.test./api?callback=cb1"),
		mk("https://app.example.test../api?callback=cb1"),
	})
	// localhost+127.0.0.1 pool (2), plain+single-dot pool
	// (2), 127.evil and double-dot stand alone (1+1).
	if len(e) != 4 {
		t.Fatalf("entries = %+v, want 4 origin groups", e)
	}
	hits := map[int]int{}
	for _, en := range e {
		hits[en.Hits]++
	}
	if hits[2] != 2 || hits[1] != 2 {
		t.Fatalf("hits distribution = %v (%+v)", hits, e)
	}
}
