package xxe

import (
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"testing"
)

// Hardening wave 10 (2026-12-16): a marker quoted where no
// parser resolves it — XML comment, CDATA, a comment inside
// the internal subset, after the DOCTYPE with no subset,
// after the root element — is not an XXE surface. Neither is
// a PUBLIC declaration missing its system literal, nor a
// form-feed separator XML does not allow as whitespace.
func TestHardeningQuotedMarkersInert(t *testing.T) {
	bodies := []string{
		`<!-- <!DOCTYPE root [<!ENTITY x SYSTEM "file:///etc/passwd">]> --><root/>`,
		`<root><![CDATA[<!DOCTYPE root [<!ENTITY x SYSTEM "file:///etc/passwd">]>]]></root>`,
		`<!DOCTYPE root [<!-- <!ENTITY x SYSTEM "file:///etc/passwd"> -->]><root/>`,
		`<!DOCTYPE root><!ENTITY x SYSTEM "file:///etc/passwd"><root/>`,
		`<!DOCTYPE root [<!ENTITY greeting "hi">]><root/><!-- <!ENTITY x SYSTEM "file:///etc/passwd"> -->`,
		`<!DOCTYPE root [<!ENTITY x PUBLIC "-//EXAMPLE//EN">]><root/>`,
		"<!DOCTYPE root [<!ENTITY\fx\fSYSTEM\f\"file:///etc/passwd\">]><root/>",
	}
	for _, body := range bodies {
		if entries := Analyze(modelsExchange(body)); len(entries) != 0 {
			t.Fatalf("quoted marker flagged %q: %+v", body, entries)
		}
	}
}

func modelsExchange(body string) []models.Exchange {
	return []models.Exchange{ex("alice", "POST", "https://api.example.test/import", 200, body)}
}

// Encodings a receiving stack may unwrap before the XML
// parser: UTF-16 (BOM and bare), double percent-encoding,
// JSON \u escapes, HTML entities.
func TestHardeningEncodedMarkers(t *testing.T) {
	utf16 := func(s string, be bool) string {
		var b strings.Builder
		if be {
			b.WriteString("\xfe\xff")
		} else {
			b.WriteString("\xff\xfe")
		}
		for _, r := range s {
			if be {
				b.WriteByte(byte(r >> 8))
				b.WriteByte(byte(r))
			} else {
				b.WriteByte(byte(r))
				b.WriteByte(byte(r >> 8))
			}
		}
		return b.String()
	}
	doublePct := strings.NewReplacer("%", "%25", "<", "%253C", ">", "%253E", " ", "%2520", `"`, "%2522").Replace(xmlExternalSystem)
	bodies := map[string]string{
		"utf16le":       utf16(xmlExternalSystem, false),
		"utf16be":       utf16(xmlExternalSystem, true),
		"double pct":    "xml=" + doublePct,
		"json unicode":  `{"xml":"\u003c!DOCTYPE root [\u003c!ENTITY x SYSTEM \u0022file:///etc/passwd\u0022\u003e]\u003e\u003croot/\u003e"}`,
		"html entities": `xml=&lt;!DOCTYPE root [&lt;!ENTITY x SYSTEM &quot;file:///etc/passwd&quot;&gt;]&gt;&lt;root/&gt;`,
	}
	for name, body := range bodies {
		e := only(t, Analyze(modelsExchange(body)))
		if e.Marker != MarkerXMLExternalEntity || e.Verdict != VerdictExternalEntityServed {
			t.Fatalf("%s: %+v", name, e)
		}
	}
}

// A protocol-relative recording templates to //host/path,
// never "://host/path"; a marker at the end of a huge body
// with unicode still counts, value-free.
func TestHardeningEndpointAndHuge(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "//api.example.test/import", 200, xmlExternalSystem),
	}))
	if e.Endpoint != "//api.example.test/import" {
		t.Fatalf("endpoint = %q", e.Endpoint)
	}
	body := strings.Repeat("<note>héllo</note>", 30000) + xmlExternalSystem
	e = only(t, Analyze(modelsExchange(body)))
	if e.Verdict != VerdictExternalEntityServed || strings.Contains(e.Detail(), "passwd") {
		t.Fatalf("huge body: %+v", e)
	}
}
