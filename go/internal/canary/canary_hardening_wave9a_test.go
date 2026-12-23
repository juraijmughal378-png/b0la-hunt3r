package canary

import (
	"strings"
	"testing"
)

// Wave 9A: MaskMarkers is the redaction side and must fail
// closed on every readily normalised spelling of a marker,
// not only case/percent (wave 2B). A marker echoed as a JSON
// unicode escape, an HTML numeric entity, doubly
// percent-encoded, fullwidth, zero-width-split, or with
// underscore/space/no separators is still recoverable raw
// marker material in a trace, recording or evidence pack.
// Every spelling must mask to the same canonical hash form;
// oracle confirmation (FindMarkers) stays strict.
func TestWave9AMaskMarkersEncodedSpellings(t *testing.T) {
	hexBody := "0123456789abcdef" + "0123456789abcdef"
	marker := MarkerPrefix + hexBody
	want := "canary-sha256:" + Hash(marker)
	spellings := []string{
		"b0la%252dcanary%252d" + hexBody,         // double percent
		"b0la%25252dcanary%25252d" + hexBody,     // triple percent
		"b0la&#45;canary&#x2d;" + hexBody,        // HTML entities
		"&#98;&#48;la-canary-" + hexBody,         // entity letters
		"b0la&amp;#45;canary&amp;#45;" + hexBody, // double entity
		`b0la\u002dcanary\u002d` + hexBody,       // JSON unicode escape
		`b0la\u002Dcanary\u002D` + hexBody,       // upper-case escape hex
		`\u00620la-canary-` + hexBody,            // escaped letter
		`b0la\x2dcanary\x2d` + hexBody,           // JS hex escape
		"ｂ０ｌａ－ｃａｎａｒｙ－" + hexBody,                 // fullwidth prefix
		"b0la-\u200bcanary-\u200b" + hexBody,     // zero-width split
		"b0la_canary_" + hexBody,                 // underscore separators
		"b0la canary " + hexBody,                 // space separators
		"b0lacanary" + hexBody,                   // no separators
		"note: b0la&#45;canary&#45;" + hexBody + " end",
	}
	for _, s := range spellings {
		got := MaskMarkers(s)
		if strings.Contains(got, hexBody) {
			t.Errorf("MaskMarkers(%q) = %q, hex body recoverable", s, got)
		}
		if !strings.Contains(got, want) {
			t.Errorf("MaskMarkers(%q) = %q, want hash form %q", s, got, want)
		}
		if found := FindMarkers(s); len(found) != 0 && s != marker {
			t.Errorf("FindMarkers(%q) = %v, confirmation must stay strict", s, found)
		}
	}
	// Benign near-misses stay readable.
	for _, s := range []string{
		"b0la-hunt3r release notes",
		"b0la canary discussion, no marker here",
		"b0la-canary-" + strings.Repeat("a", 31),
		"canary-sha256:" + Hash(marker),
		"100% coverage & counting \\o/",
	} {
		if got := MaskMarkers(s); got != s {
			t.Errorf("MaskMarkers(%q) = %q, benign text mangled", s, got)
		}
	}
}

// Wave 9A: a label/object-id/endpoint carrying the marker in
// an entity or unicode-escape spelling is the raw marker to
// any reader who decodes it; registration must refuse it
// (checkLabel previously only peeled percent-encoding, so
// the separator-stripped scan saw "b0la45canary45…" and
// missed). The error must not echo the hex body.
func TestWave9ALabelEncodedMarkerRejected(t *testing.T) {
	hexBody := "0123456789abcdef" + "0123456789abcdef"
	for _, label := range []string{
		"b0la&#45;canary&#45;" + hexBody,
		`b0la\u002dcanary\u002d` + hexBody,
		"b0la%252dcanary%252d" + hexBody,
	} {
		r := NewRegistry()
		m, err := Mint()
		if err != nil {
			t.Fatal(err)
		}
		err = r.Register(Canary{Marker: m, OwnerLabel: "alice", ObjectID: label})
		if err == nil {
			t.Errorf("Register object id %q accepted, want refusal", label)
		} else if strings.Contains(err.Error(), hexBody) {
			t.Errorf("Register error leaks hex body: %v", err)
		}
	}
}

// Wave 9A: array-style credential parameters (PHP/Rails
// token[]=…, token[0]=…) carry the same secret as token=…;
// the bracket suffix must not slip the endpoint scan.
// Benign array parameters and benign code parameters stay
// registrable.
func TestWave9AEndpointArrayCredentialParamsRejected(t *testing.T) {
	for _, endpoint := range []string{
		"https://lab.example/x?token[]=SECRETVALUE",
		"https://lab.example/x?access_token[0]=SECRETVALUE",
		"https://lab.example/x?token%5b%5d=SECRETVALUE",
		"https://lab.example/x;token[]=SECRETVALUE",
		"https://lab.example/x?refresh_token[primary]=SECRETVALUE",
	} {
		r := NewRegistry()
		m, err := Mint()
		if err != nil {
			t.Fatal(err)
		}
		err = r.Register(Canary{Marker: m, OwnerLabel: "alice", SourceEndpoint: endpoint})
		if err == nil {
			t.Errorf("Register endpoint %q accepted, want refusal", endpoint)
		} else if strings.Contains(err.Error(), "SECRETVALUE") {
			t.Errorf("Register error leaks secret: %v", err)
		}
	}
	for _, endpoint := range []string{
		"https://lab.example/x?tags[]=a&tags[]=b&page=2",
		"https://lab.example/x?status_code=200&token_count=3",
	} {
		r := NewRegistry()
		m, err := Mint()
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Register(Canary{Marker: m, OwnerLabel: "alice", SourceEndpoint: endpoint}); err != nil {
			t.Errorf("Register benign endpoint %q refused: %v", endpoint, err)
		}
	}
}

// Wave 9A: a homoglyph owner label (Cyrillic/Greek lookalike
// or fullwidth) is visually the same owner; reassigning a
// marker to it must be refused like the exact spelling, and
// ForOwner must find the canary under either spelling. A
// marker with two visually identical owners proves nothing.
func TestWave9AHomoglyphOwnerIsSameOwner(t *testing.T) {
	r := NewRegistry()
	c, err := r.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	// Owner labels stay case-sensitive (pinned); only
	// homoglyph/fullwidth twins fold to the same owner.
	for _, twin := range []string{"\u0430lice", "ａｌｉｃｅ"} {
		if err := r.Register(Canary{Marker: c.Marker, OwnerLabel: twin}); err != nil {
			// Re-registering under the same (folded) owner is
			// the mint→plant update and must succeed, keeping
			// one record.
			t.Errorf("re-register under twin %q refused: %v", twin, err)
		}
		if got := r.ForOwner(twin); len(got) != 1 || got[0].Marker != c.Marker {
			t.Errorf("ForOwner(%q) = %v, want the one canary", twin, got)
		}
	}
	if r.Len() != 1 {
		t.Fatalf("registry holds %d canaries, want 1", r.Len())
	}
	// A genuinely different owner still cannot take the marker.
	if err := r.Register(Canary{Marker: c.Marker, OwnerLabel: "bob"}); err == nil {
		t.Error("reassign to bob accepted, want refusal")
	}
	// And a fresh marker minted for the twin spelling is the
	// same owner for lookup purposes.
	c2, err := r.MintFor("\u0430lice")
	if err != nil {
		t.Fatal(err)
	}
	if got := r.ForOwner("alice"); len(got) != 2 {
		t.Errorf("ForOwner(alice) = %d canaries, want 2 (incl. %s)", len(got), Hash(c2.Marker))
	}
}
