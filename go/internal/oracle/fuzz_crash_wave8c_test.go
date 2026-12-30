package oracle

import (
	"strings"
	"testing"
)

// Wave8C fuzz-crash regressions: strings.ToLower does not
// preserve byte length (U+023A "Ⱥ" is 2 bytes, its
// lowercase U+2C65 is 3; U+212A KELVIN SIGN is 3 bytes,
// its lowercase "k" is 1). Any index found in a lowercased
// copy and then applied to the original string is shifted
// by such runes — far enough, it slices out of range and
// panics on attacker-controlled response bodies / tokens.

// CanonicalHash -> maskCaseVariantMarkers indexed the
// original body with offsets from strings.ToLower(body).
func TestCanonicalHashUnicodeCaseFoldNoPanic(t *testing.T) {
	markerUpper := "B0LA-CANARY-" + strings.Repeat("A", 32)
	markerLower := "b0la-canary-" + strings.Repeat("a", 32)
	for _, prefix := range []string{
		strings.Repeat("Ⱥ", 64),        // lowercase expands +1 byte each
		strings.Repeat("K", 64),        // lowercase shrinks -2 bytes each
		strings.Repeat("\xff\xfe", 64), // invalid UTF-8
	} {
		ha := CanonicalHash(prefix + markerUpper)
		hb := CanonicalHash(prefix + markerLower)
		if len(ha) != 64 {
			t.Fatalf("hash length %d, want 64 hex", len(ha))
		}
		// Same marker, different case: same canonical hash.
		if ha != hb {
			t.Fatalf("case-variant marker not masked behind %q prefix", prefix[:3])
		}
		if ha == CanonicalHash(prefix+"no marker here") {
			t.Fatal("masked marker collided with markerless body")
		}
		// A marker-shaped prefix with non-hex entropy
		// survives MaskCanaries and reaches
		// maskCaseVariantMarkers, which sliced the
		// original at lowercased-copy offsets: panic
		// behind an expanding-fold prefix.
		bogus := prefix + "B0LA-CANARY-" + strings.Repeat("G", 32)
		if h1, h2 := CanonicalHash(bogus), CanonicalHash(bogus); h1 != h2 || len(h1) != 64 {
			t.Fatalf("bogus marker hash unstable: %q %q", h1, h2)
		}
	}
}

// strongObjectToken indexed the original token with an
// offset found in strings.ToLower(token).
func TestStrongObjectTokenUnicodeCaseFoldNoPanic(t *testing.T) {
	token := strings.Repeat("Ⱥ", 64) + `{"id":"abcdefgh","BasketId":1}`
	if !strongObjectToken(token) {
		t.Fatal("long string id + numeric BasketId behind expanding-fold prefix refused")
	}
	// Same shape through the public judge: must not panic.
	d := JudgeMarkerlessDelete(MarkerlessDeleteInput{
		OwnerLabel: "alice", AccessedAs: "bob",
		ObjectToken:  token,
		ControlToken: strings.Repeat("Ⱥ", 64) + `{"id":"ijklmnop","BasketId":1}`,
		PreStatus:    200, PreBody: `{"items":[]}`,
		WriteStatus: 200, PostStatus: 200, PostBody: `{"items":[]}`,
	})
	if d.Verdict == Confirmed || d.Reportable {
		t.Fatalf("empty pre-state confirmed: %+v", d)
	}
}
