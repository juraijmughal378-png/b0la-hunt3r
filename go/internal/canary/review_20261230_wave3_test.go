package canary

import (
	"strings"
	"testing"
)

// Wave3 2026-12-30: CSS identifier escapes (\62 = 'b'
// with a whitespace terminator, \30 = '0', six-digit
// \000062) spell the raw marker to any CSS reader;
// MaskMarkers leaked them while masking every other
// encoded spelling. A CSS-escaped hex body in a binding
// field likewise reconstructs the marker.
func TestWave3CSSMarkerSpelling(t *testing.T) {
	body := "0123456789abcdef0123456789abcdef"
	marker := MarkerPrefix + body
	for _, in := range []string{
		`\62 0la-canary-` + body,
		`b\30 la-canary-` + body,
		`\0000620la-canary-` + body,
		`b0la-\63 anary-` + body,
		`b0la-canary-\30 ` + body[1:],
		// Mixed: plain marker and CSS marker in one string.
		marker + ` and \62 0la-canary-` + body,
	} {
		out := MaskMarkers("x " + in + " y")
		if strings.Contains(out, body) ||
			!strings.Contains(out, "canary-sha256:"+Hash(marker)) {
			t.Errorf("MaskMarkers(%q) = %q, marker not masked", in, out)
		}
	}
	// Binding field carrying only the CSS-escaped body.
	c := Canary{Marker: marker, OwnerLabel: "alice",
		ObjectID: `\30 ` + body[1:]}
	if s := c.String(); strings.Contains(s, body[1:]) {
		t.Errorf("Canary.String() leaks CSS-escaped body: %q", s)
	}
	// Positive controls: octal spelling still masks and
	// benign backslash text stays readable.
	if out := MaskMarkers(`b0la\055canary\055` + body); !strings.Contains(out, "canary-sha256:") {
		t.Errorf("octal marker spelling no longer masked: %q", out)
	}
	benign := `path C:\temp\notes and \62 not-a-marker`
	if out := MaskMarkers(benign); out != benign {
		t.Errorf("benign backslash text mangled: %q", out)
	}
}
