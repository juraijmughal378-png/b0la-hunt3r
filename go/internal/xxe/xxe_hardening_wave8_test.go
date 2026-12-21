package xxe

import (
	"strings"
	"testing"
)

// Hardening wave 8 (extra): one bad percent escape must
// not blind the decoded pass (deserial fixed this in an
// earlier wave; xxe still failed the whole unescape),
// HTML-entity spellings beyond &lt;, and markers quoted
// where no parser resolves them inside the subset.

// A sibling field with an invalid escape (%zz) does not
// stop a stack decoding the XML field; nor does an
// HTML-encoded quote around the system literal, or the
// uppercase &LT; spelling, hide the declaration.
func TestWave8TolerantPercentAndHTMLEntities(t *testing.T) {
	for name, body := range map[string]string{
		"bad sibling escape": `xml=%3C!DOCTYPE+root+%5B%3C!ENTITY+x+SYSTEM+%22file:///etc/passwd%22%3E%5D%3E&bad=%zz`,
		"html quot only":     `<!DOCTYPE root [<!ENTITY x SYSTEM &quot;file:///etc/passwd&quot;>]><root/>`,
		"html upper LT":      `&LT;!DOCTYPE root [&LT;!ENTITY x SYSTEM &quot;file:///etc/passwd&quot;&GT;]&GT;`,
		"html apos":          `<!DOCTYPE root [<!ENTITY x SYSTEM &apos;file:///etc/passwd&apos;>]><root/>`,
	} {
		entries := Analyze(modelsExchange(body))
		if len(entries) != 1 || entries[0].Marker != MarkerXMLExternalEntity {
			t.Fatalf("%s: want external entity, got %+v", name, entries)
		}
	}
}

// A declaration quoted inside a processing instruction,
// a CDATA section, an internal entity's value or an
// attribute default inside the subset resolves nothing;
// neither does one split by a comment (not a declaration
// a parser reads) or a quoted doctype/entity name. A
// real declaration after such inert text still counts.
func TestWave8QuotedInSubsetInert(t *testing.T) {
	for name, body := range map[string]string{
		"pi quoted":       `<!DOCTYPE root [<?pi <!ENTITY x SYSTEM "file:///etc/passwd"> ?>]><root/>`,
		"cdata quoted":    `<!DOCTYPE root [<![CDATA[<!ENTITY x SYSTEM "file:///etc/passwd">]]>]><root/>`,
		"entity value":    `<!DOCTYPE root [<!ENTITY greeting "<!ENTITY x SYSTEM 'file:///etc/passwd'>">]><root/>`,
		"attlist default": `<!DOCTYPE root [<!ATTLIST root a CDATA "<!ENTITY x SYSTEM 'file:///etc/passwd'>">]><root/>`,
		"comment split":   `<!DOCTYPE root [<!ENTITY x <!--c--> SYSTEM "file:///etc/passwd">]><root/>`,
		"quoted name":     `<!DOCTYPE root [<!ENTITY "x SYSTEM 'file:///etc/passwd'>]><root/>`,
		"quoted dtd name": `<!DOCTYPE "root SYSTEM 'https://example.test/x.dtd'"><root/>`,
	} {
		if entries := Analyze(modelsExchange(body)); len(entries) != 0 {
			t.Fatalf("%s: quoted marker flagged: %+v", name, entries)
		}
	}
	body := `<!DOCTYPE root [<?pi ] ?><!ENTITY greeting "hi"><!ENTITY x SYSTEM "file:///etc/passwd">]><root/>`
	if entries := Analyze(modelsExchange(body)); len(entries) != 1 {
		t.Fatalf("real entity after inert subset text missed: %+v", entries)
	}
}

// Many encoded variants of a huge body must not retain a
// full copy of each variant for the seen-set.
func TestWave8HugeEncodedBodyBounded(t *testing.T) {
	body := strings.Repeat("%41&amp;\\u0041", 30000) + xmlExternalSystem
	entries := Analyze(modelsExchange(body))
	if len(entries) != 1 {
		t.Fatalf("marker after huge encoded body missed: %+v", entries)
	}
}
