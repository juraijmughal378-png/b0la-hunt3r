package xxe

import (
	"strings"
	"testing"
)

// An xml-stylesheet processing instruction naming an
// absolute external stylesheet makes the processor fetch
// a document the sender chose, like an external DTD.
func TestReview28bStylesheetPI(t *testing.T) {
	for _, body := range []string{
		`<?xml version="1.0"?><?xml-stylesheet type="text/xsl" href="https://evil.example/x.xsl"?><r/>`,
		`<?xml-stylesheet href='file:///etc/passwd'?><r/>`,
	} {
		entries := review28Entries(body)
		if len(entries) != 1 || entries[0].Marker != MarkerXMLStylesheetPI ||
			entries[0].Verdict != VerdictExternalEntityServed {
			t.Fatalf("body %q: %+v", body, entries)
		}
		if strings.Contains(entries[0].Detail(), "passwd") {
			t.Fatalf("detail leaked body: %s", entries[0].Detail())
		}
	}
	// Positive controls: a relative stylesheet is the
	// ordinary shape, and a quoted PI resolves nothing.
	for _, body := range []string{
		`<?xml-stylesheet type="text/xsl" href="style.xsl"?><r/>`,
		`<r><!-- <?xml-stylesheet href="file:///etc/passwd"?> --></r>`,
	} {
		if entries := review28Entries(body); len(entries) != 0 {
			t.Fatalf("body %q invented: %+v", body, entries)
		}
	}
}
