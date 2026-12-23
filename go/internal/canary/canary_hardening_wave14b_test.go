package canary

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// Wave 14B (hash-only): MaskMarkers previously recognised
// only [-_ .:/\|] and tab/space as separators, and only a
// single separator between hex digits. A marker wrapped by
// a log line, pasted with a non-breaking/em/ideographic
// space, separated by ordinary punctuation, or with its
// hex body grouped by double spaces/underscores is the
// same recoverable 128-bit marker and must mask to the
// same canonical hash. Oracle confirmation stays strict,
// and benign near-misses stay readable.
func TestWave14BMaskMarkersWhitespaceAndPunctuationSpellings(t *testing.T) {
	hexBody := "0123456789abcdef" + "0123456789abcdef"
	marker := MarkerPrefix + hexBody
	want := "canary-sha256:" + Hash(marker)
	spellings := []string{
		"b0la-\ncanary-\n" + hexBody,                     // log-wrapped
		"b0la\r\ncanary\r\n" + hexBody,                   // CRLF-wrapped
		"b0la\fcanary\f" + hexBody,                       // form feed
		"b0la\vcanary\v" + hexBody,                       // vertical tab
		"b0la\u00a0canary\u00a0" + hexBody,               // NBSP
		"b0la\u2003canary\u2003" + hexBody,               // em space
		"b0la\u3000canary\u3000" + hexBody,               // ideographic space
		"b0la,canary," + hexBody,                         // comma
		"b0la;canary;" + hexBody,                         // semicolon
		"b0la+canary+" + hexBody,                         // plus (query echo)
		"b0la=canary=" + hexBody,                         // equals
		"b0la~canary~" + hexBody,                         // tilde
		"b0la#canary#" + hexBody,                         // fragment
		"b0la@canary@" + hexBody,                         // at sign
		"b0la'canary'" + hexBody,                         // quote
		"b0la(canary)" + hexBody,                         // parentheses
		"b0la-canary-01234567\n89abcdef0123456789abcdef", // wrapped hex body
		"b0la-canary-01234567\u00a089abcdef0123456789abcdef",
		// Hex body grouped with separator runs.
		"b0la-canary-01  23  45  67  89  ab  cd  ef  01  23  45  67  89  ab  cd  ef",
		"b0la-canary-0123__4567__89ab__cdef__0123__4567__89ab__cdef",
		"b0la-canary-0123, 4567, 89ab, cdef, 0123, 4567, 89ab, cdef",
		"note: b0la,\ncanary,\n" + hexBody + " end",
	}
	for _, s := range spellings {
		got := MaskMarkers(s)
		if !strings.Contains(got, want) {
			t.Errorf("MaskMarkers(%q) = %q, want hash form %q", s, got, want)
		}
		if strings.Contains(got, hexBody) {
			t.Errorf("MaskMarkers(%q) = %q, hex body recoverable", s, got)
		}
		if found := FindMarkers(s); len(found) != 0 {
			t.Errorf("FindMarkers(%q) = %v, confirmation must stay strict", s, found)
		}
	}
	for _, s := range []string{
		"b0la, canary discussion, no marker here",
		"b0la canary notes: id " + hexBody, // a word, not a separator, intervenes
		"b0la-canary-" + strings.Repeat("a", 31) + ", then some words",
		"canary-sha256:" + Hash(marker),
	} {
		if got := MaskMarkers(s); got != s {
			t.Errorf("MaskMarkers(%q) = %q, benign text mangled", s, got)
		}
	}
}

// Wave 14B (hash-only): named HTML entities, JS octal and
// \n-style escapes, cross-encoded units (&#37;2d is a
// percent-encoded hyphen to a decoding reader), percent-
// encoded UTF-8 (fullwidth/homoglyph bytes), combining
// marks, and mathematical/circled/small-cap letterforms
// all spell the same marker. Each must mask to the
// canonical hash, and a label/object-id carrying one must
// be refused at registration without echoing the hex body.
func TestWave14BMaskMarkersEncodedAndLetterformSpellings(t *testing.T) {
	hexBody := "0123456789abcdef" + "0123456789abcdef"
	marker := MarkerPrefix + hexBody
	want := "canary-sha256:" + Hash(marker)
	spellings := []string{
		"b0la&hyphen;canary&hyphen;" + hexBody,
		"b0la&sol;canary&sol;" + hexBody,
		"b0la&colon;canary&colon;" + hexBody,
		"b0la&nbsp;canary&nbsp;" + hexBody,
		"b0la&Tab;canary&NewLine;" + hexBody,
		`b0la\055canary\055` + hexBody,       // JS octal escape
		`b0la\ncanary\n` + hexBody,           // literal \n in a log line
		`b0la\tcanary\r` + hexBody,           // literal \t / \r
		"b0la&#37;2dcanary&#37;2d" + hexBody, // entity-encoded '%'
		`b0la&bsol;u002dcanary&bsol;u002d` + hexBody,
		// Percent-encoded UTF-8 fullwidth "ｂ０ｌａ".
		"%ef%bd%82%ef%bc%90%ef%bd%8c%ef%bd%81-canary-" + hexBody,
		// Percent-encoded UTF-8 Cyrillic а in "canary".
		"b0la-c%d0%b0nary-" + hexBody,
		"b\u03010la-canary-" + hexBody, // combining acute on the b
		"𝐛𝟎𝐥𝐚-𝐜𝐚𝐧𝐚𝐫𝐲-" + hexBody,       // mathematical bold
		"ⓑ⓪ⓛⓐ-ⓒⓐⓝⓐⓡⓨ-" + hexBody,       // circled
		"ʙ0ʟᴀ-ᴄᴀɴᴀʀʏ-" + hexBody,       // small caps
	}
	for _, s := range spellings {
		got := MaskMarkers(s)
		if !strings.Contains(got, want) || strings.Contains(got, hexBody) {
			t.Errorf("MaskMarkers(%q) = %q, want hash form %q only", s, got, want)
		}
		if found := FindMarkers(s); len(found) != 0 {
			t.Errorf("FindMarkers(%q) = %v, confirmation must stay strict", s, found)
		}
		// The same spelling smuggled into a binding field is
		// the raw marker to any decoding reader.
		r := NewRegistry()
		m, err := Mint()
		if err != nil {
			t.Fatal(err)
		}
		err = r.Register(Canary{Marker: m, OwnerLabel: "alice", ObjectID: s})
		if err == nil {
			t.Errorf("Register object id %q accepted, want refusal", s)
		} else if strings.Contains(err.Error(), hexBody) {
			t.Errorf("Register error leaks hex body: %v", err)
		}
	}
}

// Wave 14B (hash-only): formatting or serialising a Canary
// or the Registry must never print the raw marker — the
// package contract is that reports/logs/evidence carry
// only the SHA-256 hash. Default struct formatting
// (%v/%+v/%#v), JSON and slog all leaked the marker (and
// the registry map key) before this wave. Storage is
// unchanged: Lookup/OwnedObject still return the raw
// marker to the oracle, which is its one legitimate use.
func TestWave14BFormatAndSerialiseHashOnly(t *testing.T) {
	hexBody := "0123456789abcdef" + "0123456789abcdef"
	marker := MarkerPrefix + hexBody
	hash := Hash(marker)
	// Even a hand-built, unregistered Canary with the marker
	// smuggled into a binding field must not leak it.
	c := Canary{Marker: marker, OwnerLabel: "alice", ObjectID: marker, SourceEndpoint: "/api/notes/" + marker}
	r := NewRegistry()
	if err := r.Register(Canary{Marker: marker, OwnerLabel: "alice", ObjectID: "note-1", SourceEndpoint: "/api/notes/note-1"}); err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&logBuf, nil)).Info("planted", "canary", c, "registry", r)
	jsonCanary, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	jsonNested, err := json.Marshal(map[string][]Canary{"canaries": {c}})
	if err != nil {
		t.Fatal(err)
	}
	jsonRegistry, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	surfaces := map[string]string{
		"canary %v":     fmt.Sprintf("%v", c),
		"canary %+v":    fmt.Sprintf("%+v", c),
		"canary %#v":    fmt.Sprintf("%#v", c),
		"canary %s":     c.String(),
		"canary %q":     fmt.Sprintf("%q", c),
		"canary slice":  fmt.Sprintf("%v", []Canary{c}),
		"registry %v":   fmt.Sprintf("%v", r),
		"registry %+v":  fmt.Sprintf("%+v", r),
		"registry %#v":  fmt.Sprintf("%#v", r),
		"registry %s":   r.String(),
		"canary json":   string(jsonCanary),
		"nested json":   string(jsonNested),
		"registry json": string(jsonRegistry),
		"slog":          logBuf.String(),
	}
	for name, s := range surfaces {
		if strings.Contains(s, marker) || strings.Contains(s, hexBody) {
			t.Errorf("%s leaks raw marker: %s", name, s)
		}
		if !strings.Contains(s, hash) {
			t.Errorf("%s = %s, want marker hash %s", name, s, hash)
		}
	}
	// An empty Canary must not present the hash of "" as if
	// a marker were planted.
	if s := fmt.Sprintf("%v", Canary{}); strings.Contains(s, Hash("")) {
		t.Errorf("empty Canary formatting invents a marker hash: %s", s)
	}
	if b, err := json.Marshal(Canary{}); err != nil || strings.Contains(string(b), Hash("")) {
		t.Errorf("empty Canary JSON = %s, %v; want no marker hash", b, err)
	}
	// Internal storage/oracle access is unchanged.
	if got, ok := r.Lookup(marker); !ok || got.Marker != marker {
		t.Errorf("Lookup = %+v, %v; want the registered canary", got, ok)
	}
	if got := c.OwnedObject(); got.CanaryMarker != marker {
		t.Errorf("OwnedObject marker = %q, want raw marker for the oracle", got.CanaryMarker)
	}
}
