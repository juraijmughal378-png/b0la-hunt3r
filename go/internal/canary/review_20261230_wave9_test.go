package canary

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf16"
)

// Wave9 2026-12-30 (lane BN second pass): a JSON dump of
// a mathematical-bold marker spells every astral letter
// as a \uXXXX surrogate pair (\ud835\udc1b = 𝐛). The
// literal spelling folds and masks, but the escape
// decoder emitted each surrogate half as a placeholder,
// so the JSON spelling leaked the marker body.
func TestWave9SurrogatePairMarkerSpelling(t *testing.T) {
	body := "0123456789abcdef0123456789abcdef"
	marker := MarkerPrefix + body
	// Fully mathematical-bold, JSON-escaped.
	var esc strings.Builder
	for _, r := range marker {
		switch {
		case 'a' <= r && r <= 'z':
			r = 0x1d41a + (r - 'a')
		case '0' <= r && r <= '9':
			r = 0x1d7ce + (r - '0')
		}
		if r > 0xffff {
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&esc, `\u%04x\u%04x`, hi, lo)
		} else {
			esc.WriteRune(r)
		}
	}
	for _, in := range []string{
		// Mixed: surrogate-pair 𝐛, rest plain.
		`\ud835\udc1b` + marker[1:],
		// Upper-case hex in the escapes.
		`\uD835\uDC1B` + marker[1:],
		esc.String(),
	} {
		out := MaskMarkers("x " + in + " y")
		if strings.Contains(out, body) ||
			!strings.Contains(out, "canary-sha256:"+Hash(marker)) {
			t.Errorf("MaskMarkers(%q) = %q, marker not masked", in, out)
		}
	}
	// Positive controls: benign surrogate pair, a lone
	// surrogate, and ordinary JSON escapes stay readable;
	// the plain marker still masks.
	for _, in := range []string{
		`emoji \ud83d\ude00 ok and some padding text here`,
		`lone \ud835 surrogate and some padding text here`,
		`{"note":"hello \u002d world, no marker here!!"}`,
	} {
		if out := MaskMarkers(in); out != in {
			t.Errorf("MaskMarkers(%q) = %q, want unchanged", in, out)
		}
	}
	if out := MaskMarkers(marker); out != "canary-sha256:"+Hash(marker) {
		t.Errorf("plain marker masked to %q", out)
	}
}
