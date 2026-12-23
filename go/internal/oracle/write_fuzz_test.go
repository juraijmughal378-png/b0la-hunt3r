package oracle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// CanonicalHash must be deterministic, must never leak a
// raw canary marker into its input domain (hash output
// is hex, checked by construction), and volatile-only
// differences must not change the hash.
func FuzzCanonicalHash(f *testing.F) {
	f.Add(`{"id":"1","body":"hello","updated_at":"2026-12-15"}`)
	f.Add(`{"a":[1,2,{"version":3}],"etag":"x"}`)
	f.Add(`not json at all`)
	f.Add(``)
	// Wave8C: expanding Unicode lowercase (U+023A)
	// before a bogus marker prefix panicked
	// maskCaseVariantMarkers via shifted offsets.
	f.Add("ȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺȺ" +
		"B0LA-CANARY-GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG")
	f.Fuzz(func(t *testing.T, body string) {
		h1 := CanonicalHash(body)
		h2 := CanonicalHash(body)
		if h1 != h2 {
			t.Fatalf("non-deterministic hash for %q", body)
		}
		if len(h1) != 64 {
			t.Fatalf("hash length %d, want 64 hex", len(h1))
		}
	})
}

func TestCanonicalHashVolatileAndMarker(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	a := CanonicalHash(`{"body":"` + marker + `","updated_at":"t1","version":1}`)
	b := CanonicalHash(`{"version":2,"updated_at":"t2","body":"` + marker + `"}`)
	if a != b {
		t.Fatal("volatile/key-order difference changed canonical hash")
	}
	c := CanonicalHash(`{"body":"different","updated_at":"t1"}`)
	if a == c {
		t.Fatal("content difference did not change canonical hash")
	}
	if strings.Contains(a, marker) {
		t.Fatal("raw marker in hash")
	}
}
