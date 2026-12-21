package xxe

import "testing"

// Hardening wave 35 (extra, reviewer second pass): JSON
// simple escapes and HTML whitespace entities a stack
// unwraps before the XML parser, and declarations that
// are not well-formed enough for a parser to read.

// A JSON decoder turns \t and \n into the whitespace of
// the declaration; an HTML layer likewise turns &Tab;
// and &NewLine; into it. Neither spelling hides the
// external entity.
func TestWave35JSONSimpleEscapesAndHTMLWhitespace(t *testing.T) {
	for name, body := range map[string]string{
		"json tab":     "{\"xml\":\"<!DOCTYPE\\troot [<!ENTITY\\tx\\tSYSTEM\\t\\\"file:///etc/passwd\\\">]><root/>\"}",
		"json newline": "{\"xml\":\"<!DOCTYPE\\nroot [<!ENTITY x SYSTEM \\\"file:///etc/passwd\\\">]><root/>\"}",
		"html tab":     `<!DOCTYPE&Tab;root [<!ENTITY&Tab;x&Tab;SYSTEM&Tab;"file:///etc/passwd">]><root/>`,
		"html newline": `<!DOCTYPE&NewLine;root [<!ENTITY x SYSTEM "file:///etc/passwd">]><root/>`,
	} {
		entries := Analyze(modelsExchange(body))
		if len(entries) != 1 || entries[0].Marker != MarkerXMLExternalEntity {
			t.Fatalf("%s: want external entity, got %+v", name, entries)
		}
	}
	if entries := Analyze(modelsExchange(`{"note":"a\tb\nc"}`)); len(entries) != 0 {
		t.Fatalf("benign JSON escapes flagged: %+v", entries)
	}
}

// A declaration no parser reads resolves nothing: a name
// that is not an XML name, a parameter entity with no
// whitespace after %, garbage after the system literal,
// a missing closing '>', or garbage after the external
// DTD identifier. Well-formed tails — an NDATA notation,
// a comment or PI after the external identifier, the
// other quote inside a literal — still count.
func TestWave35MalformedDeclarationsInert(t *testing.T) {
	for name, body := range map[string]string{
		"entity slash name": `<!DOCTYPE root [<!ENTITY x/y SYSTEM "file:///etc/passwd">]><root/>`,
		"entity digit name": `<!DOCTYPE root [<!ENTITY 9x SYSTEM "file:///etc/passwd">]><root/>`,
		"pe no space":       `<!DOCTYPE root [<!ENTITY %pe SYSTEM "https://example.test/x.dtd">]><root/>`,
		"entity garbage":    `<!DOCTYPE root [<!ENTITY x SYSTEM "file:///etc/passwd" garbage]><root/>`,
		"entity unclosed":   `<!DOCTYPE root [<!ENTITY x SYSTEM "file:///etc/passwd"]><root/>`,
		"dtd garbage":       `<!DOCTYPE root SYSTEM "https://example.test/x.dtd" garbage><root/>`,
		"dtd digit name":    `<!DOCTYPE 9root SYSTEM "https://example.test/x.dtd"><root/>`,
		"entity mismatched": `<!DOCTYPE root [<!ENTITY x SYSTEM "file:///etc/passwd'>]><root/>`,
	} {
		if entries := Analyze(modelsExchange(body)); len(entries) != 0 {
			t.Fatalf("%s: malformed declaration flagged: %+v", name, entries)
		}
	}
	for name, body := range map[string]string{
		"ndata":        `<!DOCTYPE root [<!ENTITY x SYSTEM "file:///etc/passwd" NDATA gif>]><root/>`,
		"apos in dq":   `<!DOCTYPE root [<!ENTITY x SYSTEM "file:///etc/pass'wd">]><root/>`,
		"dtd comment":  `<!DOCTYPE root SYSTEM "https://example.test/x.dtd" <!--c-->><root/>`,
		"dtd pi":       `<!DOCTYPE root SYSTEM "https://example.test/x.dtd" <?pi data?>><root/>`,
		"dtd subset":   `<!DOCTYPE root SYSTEM "https://example.test/x.dtd" [<!ENTITY y "hi">]><root/>`,
		"unicode name": `<!DOCTYPE root [<!ENTITY café SYSTEM "file:///etc/passwd">]><root/>`,
	} {
		if entries := Analyze(modelsExchange(body)); len(entries) != 1 {
			t.Fatalf("%s: want 1 entry, got %+v", name, entries)
		}
	}
}
