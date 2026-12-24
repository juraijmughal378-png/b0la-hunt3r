package canary

import (
	"strings"
	"testing"
)

// Lane CB: a backslash run before a percent-encoded
// marker exhausted chainDecodedUnit's old 4-layer bound
// at exactly five backslashes (recurring every six as
// the main loop re-entered the chain), so the encoded
// marker leaked unmasked. Corpus:
// testdata/fuzz/FuzzMaskMarkersEmbedded/30355b9462aded83.
// The chain now parses body decoders in place with no
// fixed layer bound; each layer consumes original bytes.
func TestMaskMarkersBackslashRunBeforeEncoded(t *testing.T) {
	enc := "%62%30%6C%61%2D%63%61%6E%61%72%79%2D" +
		"%30%31%32%33%34%35%36%37%38%39%61%62%63%64%65%66" +
		"%30%31%32%33%34%35%36%37%38%39%61%62%63%64%65%66"
	for n := 0; n <= 30; n++ {
		in := "field=" + strings.Repeat(`\`, n) + enc + "0 end"
		got := MaskMarkers(in)
		if !strings.Contains(got, "canary-sha256:") {
			t.Errorf("n=%d: MaskMarkers(%q) = %q, hash form missing", n, in, got)
		}
		if strings.Contains(got, "%62") {
			t.Errorf("n=%d: encoded marker survived in %q", n, got)
		}
	}
	// Other introducer runs before the encoded spelling,
	// including cross-encoded layers past the old bound.
	for _, pre := range []string{
		`%25%25%25%25%25`, `&amp;&amp;&amp;&amp;&amp;`,
		`&#37;&#37;&#37;&#37;&#37;`, `\u0025\u0025\u0025\u0025\u0025`,
		`\x25\x25\x25\x25\x25`, `%5c%5c%5c%5c%5c`,
		`&bsol;&bsol;&bsol;&bsol;&bsol;`, `\\\\\%`,
		`\&amp;`, `\&`, `\%`, `\\&`,
	} {
		in := pre + enc
		if got := MaskMarkers(in); !strings.Contains(got, "canary-sha256:") {
			t.Errorf("pre=%q: MaskMarkers(%q) = %q, hash form missing", pre, in, got)
		}
	}
	// Benign backslash text and non-marker encoded text
	// stay readable.
	for _, in := range []string{
		`path=C:\Users\alice\Documents\report.txt`,
		`field=\\\\\\%62%30%6C%61%2Dnot-a-marker end`,
		`regex=\\\\d+\\\\s\\\\w+ and 100\% coverage`,
	} {
		if got := MaskMarkers(in); got != in {
			t.Errorf("MaskMarkers(%q) = %q, want unchanged", in, got)
		}
	}
}
