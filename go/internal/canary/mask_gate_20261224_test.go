package canary

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// Lane BF 2026-12-24: MaskMarkers is called unconditionally
// by every scrub surface (evidence md/html/SARIF text,
// replay headers/bodies, recorder headers, bfla redact,
// matrix/action proof masking, canary String/LogValue).
// The AU necessary-condition gate therefore belongs in
// MaskMarkers itself, not copied per caller: a string
// shorter than the shortest marker spelling (42 chars:
// "b0la"+"canary"+32 hex, separators optional; every
// encoded/fullwidth spelling is longer in bytes) cannot
// contain a marker, and a string shorter than 59 chars
// cannot contain a base64 echo of the 44-char marker
// (88 for hex). Ordinary short fields and marker-free
// ASCII prose must mask to themselves with no allocation
// (the encoded-signature scan used to lower-case the
// whole string and every signature on every call).
func TestMaskMarkersGateEquivalence(t *testing.T) {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	b64 := base64.StdEncoding.EncodeToString([]byte(marker))
	b64Offset1 := base64.URLEncoding.EncodeToString([]byte("x" + marker))
	hexEcho := hex.EncodeToString([]byte(marker))
	masked := "canary-sha256:" + Hash(marker)
	cases := []struct{ in, want string }{
		// Short ordinary fields: unchanged.
		{"", ""},
		{"critical", "critical"},
		{"CWE-639", "CWE-639"},
		{"alice", "alice"},
		{strings.Repeat("a", 41), strings.Repeat("a", 41)},
		{strings.Repeat("a", 58), strings.Repeat("a", 58)},
		// Shortest plain spelling (no separators) masks.
		{"b0lacanary0123456789abcdef0123456789abcdef", masked},
		{marker, masked},
		{strings.ToUpper(marker), masked},
		{"b0la%2dcanary%2d0123456789abcdef0123456789abcdef", masked},
		// Non-hex body is not a marker.
		{"b0la-canary-0123456789abcdef0123456789abcdeg",
			"b0la-canary-0123456789abcdef0123456789abcdeg"},
		// Encoded echoes at/above the 59-char floor mask.
		{b64, masked},
		{b64Offset1, masked},
		{hexEcho, masked},
		{"value=" + b64, "value=" + masked},
		// Marker-free long ASCII prose: unchanged.
		{"Scope the lookup by owner in the data layer and return 404 for a non-owned object.",
			"Scope the lookup by owner in the data layer and return 404 for a non-owned object."},
		// Non-ASCII prose: unchanged (fallback path).
		{"café — résumé naïve façade, no marker here at all, just prose.",
			"café — résumé naïve façade, no marker here at all, just prose."},
	}
	for _, c := range cases {
		if got := MaskMarkers(c.in); got != c.want {
			t.Errorf("MaskMarkers(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestMaskMarkersGateNoAlloc(t *testing.T) {
	for _, in := range []string{
		"critical",
		"CWE-639",
		strings.Repeat("a", 58),
		"Scope the lookup by owner in the data layer and return 404 for a non-owned object.",
	} {
		if allocs := testing.AllocsPerRun(50, func() {
			_ = MaskMarkers(in)
		}); allocs != 0 {
			t.Errorf("MaskMarkers(%q) allocs = %v, want 0", in, allocs)
		}
	}
}
