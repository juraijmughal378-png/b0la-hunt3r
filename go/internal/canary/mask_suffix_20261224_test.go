package canary

import (
	"strings"
	"testing"
)

// Lane BO 2026-12-24: fuzz seed 662e532f14ac7c39 —
// "%"+marker+"0" leaked raw because the decoded view
// consumes "%b0" as a percent unit. The exact/literal
// pre-passes (lanes BE/BJ) now mask it; pin the whole
// boundary family so neither an introducer glued before
// the marker nor a hex/alnum suffix glued after it can
// hide the raw substring, while canary-like non-markers
// stay readable.
func TestMaskMarkersBoundaryVariants(t *testing.T) {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	upper := strings.ToUpper(marker)
	want := "canary-sha256:" + Hash(marker)
	masked := []struct{ in, want string }{
		// Fuzz seed shape: introducer prefix + hex suffix.
		{"field=%" + marker + "0 end", "field=%" + want + "0 end"},
		// Suffix glued to the 32-hex body.
		{marker + "0", want + "0"},
		{marker + "f", want + "f"},
		{marker + "g", want + "g"},
		{marker + "Z", want + "Z"},
		{upper + "F", want + "F"},
		{"x" + marker + "9y", "x" + want + "9y"},
		// Introducer prefixes that eat marker characters
		// in the decoded view.
		{"%" + marker, "%" + want},
		{"%2" + marker, "%2" + want},
		{"&#" + marker, "&#" + want},
		{`\` + marker, `\` + want},
		{"%" + upper + "0", "%" + want + "0"},
		// Separator spellings behind an introducer.
		{"%b0la_canary_0123456789abcdef0123456789abcdef0",
			"%" + want + "0"},
		{"%b0lacanary0123456789abcdef0123456789abcdef",
			"%" + want},
	}
	for _, c := range masked {
		if got := MaskMarkers(c.in); got != c.want {
			t.Errorf("MaskMarkers(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	unchanged := []string{
		// 31 hex + non-hex: not a marker body.
		"b0la-canary-0123456789abcdef0123456789abcdeg",
		// Marker-shaped prefix, non-hex body.
		"b0la-canary-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
		// Canary prose without the marker shape.
		"the canary in the coal mine is fine, b0la is a word here ok",
	}
	for _, in := range unchanged {
		if got := MaskMarkers(in); got != in {
			t.Errorf("MaskMarkers(%q) = %q, want unchanged", in, got)
		}
	}
}
