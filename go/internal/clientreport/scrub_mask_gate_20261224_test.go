package clientreport

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// Lane AU 2026-12-24: scrub skips MaskCanaries for short
// strings with no marker spelling introducer. The gate
// must never skip a redaction: every marker spelling —
// plain, case-variant, percent-encoded, base64 echo at
// each alignment, hex echo — still masks exactly as the
// ungated reference chain (scrub_gate_wave4c) does, and
// short ordinary fields pass through unchanged.
func TestScrubMaskGateEquivalence(t *testing.T) {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	b64 := base64.StdEncoding.EncodeToString([]byte(marker))
	b64Offset1 := base64.URLEncoding.EncodeToString([]byte("x" + marker))
	b64Offset2 := base64.StdEncoding.EncodeToString([]byte("ab" + marker))
	hexEcho := hex.EncodeToString([]byte(marker))
	cases := []string{
		// Short ordinary fields: gate skips, unchanged.
		"",
		"critical",
		"API1:2023",
		"CWE-639",
		"GET",
		"alice",
		"2026-12-24T10:15:22Z",
		strings.Repeat("a", 58),
		// Encoded echoes: at/above the 59-char floor,
		// gate must not skip.
		b64,
		b64Offset1,
		b64Offset2,
		hexEcho,
		"value=" + b64,
		"echo " + hexEcho + " end",
		// Plain and encoded-character spellings.
		marker,
		strings.ToUpper(marker),
		"b0la%2dcanary%2d0123456789abcdef0123456789abcdef",
		"b0la-canary-0123456789abcdef0123456789abcdeg", // non-hex body: not a marker
		// Long prose with no marker at all.
		"Scope the lookup by owner in the data layer and return 404 for a non-owned object.",
	}
	for _, in := range cases {
		if got, want := scrub(in), scrubReference(in); got != want {
			t.Errorf("scrub(%q) = %q, ungated = %q", in, got, want)
		}
	}
	// The echoes really do mask (not merely agree on a
	// no-op): the raw marker must not be recoverable
	// from the scrubbed form. b64Offset2 is equivalence-
	// only: the canary package's alignment-2 signature
	// does not match this prefix today, gated or not
	// (pre-existing, outside this lane's edit scope).
	for _, in := range []string{b64, b64Offset1, hexEcho, marker} {
		if got := scrub(in); strings.Contains(got, marker) ||
			!strings.Contains(got, "canary-sha256:") {
			t.Errorf("scrub(%q) = %q, want canary-sha256 mask", in, got)
		}
	}
}
