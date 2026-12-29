package upload

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// An XML upload API carries the client-supplied filename as
// element text, the same shape the JSON field extractor
// inventories; it must not slip past for want of a
// filename= marker or a JSON body.
func TestXMLFilenameElement20261229(t *testing.T) {
	cases := []struct {
		name, body, verdict, ext string
	}{
		{"executable element",
			`<upload><filename>shell.php</filename><data>AAAA</data></upload>`,
			VerdictExecutableUploadServed, "php"},
		{"namespaced element with attributes",
			`<ns:upload xmlns:ns="urn:x"><ns:filename encoding="utf-8">portrait.svg</ns:filename></ns:upload>`,
			VerdictSVGUploadServed, "svg"},
		{"cdata traversal",
			`<upload><filename><![CDATA[../../evil.png]]></filename></upload>`,
			VerdictTraversalFilenameServed, "png"},
		{"entity-encoded extension",
			`<upload><file_name>shell&#46;php</file_name></upload>`,
			VerdictExecutableUploadServed, "php"},
		{"nested document element",
			`<request><document>report.pdf</document></request>`,
			VerdictUploadServed, "pdf"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := only(t, Analyze([]models.Exchange{
				ex("alice", "POST", "https://app.example.test/api/items", 201, c.body),
			}))
			if e.Verdict != c.verdict || e.Extension != c.ext {
				t.Fatalf("entry = %+v, want %s .%s", e, c.verdict, c.ext)
			}
		})
	}
}

// Positive controls: a filename element with no extension is
// not an upload, an unrelated element carrying a file name
// is not a filename field, and the multipart known-bad
// shape is still loud.
func TestXMLFilenameControls20261229(t *testing.T) {
	for _, body := range []string{
		`<upload><filename>alice</filename></upload>`,
		`<note><description>shell.php</description></note>`,
		`<note><title>quarterly report</title></note>`,
	} {
		if entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/api/items", 201, body),
		}); len(entries) != 0 {
			t.Errorf("body %q: entries = %+v, want none", body, entries)
		}
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/upload", 201, multipart("shell.php")),
	}))
	if e.Verdict != VerdictExecutableUploadServed {
		t.Errorf("multipart known-bad: entry = %+v", e)
	}
	// Benign XML filename is inventoried quietly, not loud.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/api/items", 201,
			`<upload><filename>photo.png</filename></upload>`),
	}))
	if e.Verdict != VerdictUploadServed || e.Extension != "png" {
		t.Errorf("benign XML filename: entry = %+v", e)
	}
}
