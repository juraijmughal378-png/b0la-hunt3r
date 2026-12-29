package xxe

import "testing"

// A stylesheet href need not spell scheme:// to name an
// external document: file:/etc/passwd is the same file
// fetch as file:///etc/passwd, and a protocol-relative
// //host/x.xsl inherits the page scheme and fetches a
// sender-chosen host. Both were invisible because the
// PI reader required "://".
func TestStylesheetPIExternalHrefForms20261229(t *testing.T) {
	for _, body := range []string{
		`<?xml-stylesheet href="file:/etc/passwd"?><r/>`,
		`<?xml-stylesheet type="text/xsl" href="//evil.example/x.xsl"?><r/>`,
	} {
		entries := review28Entries(body)
		if len(entries) != 1 || entries[0].Marker != MarkerXMLStylesheetPI ||
			entries[0].Verdict != VerdictExternalEntityServed {
			t.Fatalf("body %q: %+v, want one served stylesheet-PI marker", body, entries)
		}
	}
	// Positive controls: relative and same-origin absolute
	// paths are the ordinary stylesheet shape and stay
	// quiet, as does the ordinary scheme:// form's
	// relative lookalike.
	for _, body := range []string{
		`<?xml-stylesheet type="text/xsl" href="style.xsl"?><r/>`,
		`<?xml-stylesheet type="text/xsl" href="/styles/style.xsl"?><r/>`,
		`<?xml-stylesheet type="text/xsl" href="../style.xsl"?><r/>`,
	} {
		if entries := review28Entries(body); len(entries) != 0 {
			t.Fatalf("body %q invented: %+v", body, entries)
		}
	}
}
