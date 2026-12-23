package xxe

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 6A (parameter-entity wrapping): the classic blind-XXE
// shape hides the external declaration inside an internal
// parameter entity and expands it with a reference between
// declarations — %a; is markup there, not text, so the
// quoted declaration it carries is one a parser reads. The
// same quoted text with no reference, or in a general
// entity's value, stays inert (wave-8 rule).
func TestWave6AParameterEntityWrappedExternalEntity(t *testing.T) {
	for name, body := range map[string]string{
		"double-quoted": `<!DOCTYPE root [<!ENTITY % a "<!ENTITY x SYSTEM 'file:///etc/passwd'>"> %a;]><root/>`,
		"single-quoted": `<!DOCTYPE root [<!ENTITY % a '<!ENTITY x SYSTEM "file:///etc/passwd">'> %a;]><root/>`,
		"public":        `<!DOCTYPE root [<!ENTITY % a "<!ENTITY x PUBLIC '-//EXAMPLE//EN' 'https://example.test/x.dtd'>"> %a;]><root/>`,
		"spaced ref":    "<!DOCTYPE root [<!ENTITY % a \"<!ENTITY x SYSTEM 'file:///etc/passwd'>\">\n%a;\n]><root/>",
	} {
		e := only(t, Analyze(modelsExchange(body)))
		if e.Marker != MarkerXMLExternalEntity || e.Verdict != VerdictExternalEntityServed {
			t.Errorf("%s: entry = %+v, want served external entity", name, e)
		}
	}
	for name, body := range map[string]string{
		// Declared but never referenced: nothing expands.
		"unreferenced": `<!DOCTYPE root [<!ENTITY % a "<!ENTITY x SYSTEM 'file:///etc/passwd'>">]><root/>`,
		// A different parameter entity is referenced.
		"other ref": `<!DOCTYPE root [<!ENTITY % a "<!ENTITY x SYSTEM 'file:///etc/passwd'>"><!ENTITY % b "hi"> %b;]><root/>`,
		// Referenced before it is declared.
		"ref first": `<!DOCTYPE root [%a;<!ENTITY % a "<!ENTITY x SYSTEM 'file:///etc/passwd'>">]><root/>`,
		// General entity value: text, never markup.
		"general value": `<!DOCTYPE root [<!ENTITY a "<!ENTITY x SYSTEM 'file:///etc/passwd'>">]><root>&a;</root>`,
		// Reference quoted inside a comment expands nothing.
		"comment ref": `<!DOCTYPE root [<!ENTITY % a "<!ENTITY x SYSTEM 'file:///etc/passwd'>"><!-- %a; -->]><root/>`,
	} {
		if entries := Analyze(modelsExchange(body)); len(entries) != 0 {
			t.Errorf("%s: inert wrapped marker flagged: %+v", name, entries)
		}
	}
}

// Wave 6A (value hygiene): identity and method fields are
// names, never credentials — a secret-shaped, email-shaped
// or over-long label/method must not print, a comma must
// not forge a second identity/method, and invisible or
// fullwidth spellings aggregate with the plain form
// (versiondrift/zombieapi precedent).
func TestWave6AIdentityMethodValuesNeverPrinted(t *testing.T) {
	canary := "sk-" + "live-" + "canarycanary123"
	entries := Analyze([]models.Exchange{
		ex(canary, canary, "https://api.example.test/import", 200, xmlExternalSystem),
		ex("alice@example.test", "GET,POST", "https://api.example.test/import", 200, xmlExternalSystem),
		ex(strings.Repeat("a", 100), strings.Repeat("A", 100), "https://api.example.test/import", 200, xmlExternalSystem),
		ex("alice,bob", "ＰＯＳＴ", "https://api.example.test/import", 200, xmlExternalSystem),
		ex("alice\u202e", "PO\u200bST", "https://api.example.test/import", 200, xmlExternalSystem),
	})
	for _, e := range entries {
		joined := e.Method + " " + strings.Join(e.Identities, ",") + " " + e.Detail()
		if strings.Contains(joined, "canary") || strings.Contains(joined, "alice@example.test") ||
			strings.Contains(joined, strings.Repeat("a", 65)) ||
			strings.Contains(joined, "\u202e") || strings.Contains(joined, "\u200b") {
			t.Errorf("entry leaks a value: %+v / %s", e, e.Detail())
		}
	}
	// The comma/fullwidth/invisible spellings are alice/POST
	// and GET, not forged or split entries.
	found := map[string]bool{}
	for _, e := range entries {
		found[e.Method] = true
		for _, id := range e.Identities {
			if id == "alice,bob" || id == "bob" {
				t.Errorf("comma forged an identity: %+v", e)
			}
		}
	}
	if !found["POST"] || !found["GET"] || found["GET,POST"] || found["ＰＯＳＴ"] {
		t.Errorf("methods = %v, want plain POST and GET only (plus redactions)", found)
	}
}

// Wave 6A (endpoint template): ObjectId and negative-ID
// segments are values like numeric/UUID ones (sibling
// rule), dot segments resolve the way servers resolve
// them, and an over-long slug segment is a value, not
// route structure to print verbatim.
func TestWave6AEndpointIDAndDotSegments(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/import/507f1f77bcf86cd799439011", 200, xmlExternalSystem),
		ex("alice", "POST", "https://api.example.test/import/-42", 200, xmlExternalSystem),
		ex("alice", "POST", "https://api.example.test/a/../import/{id}", 200, xmlExternalSystem),
		ex("alice", "POST", "https://api.example.test/import/%2e%2e/import/7", 200, xmlExternalSystem),
	}))
	if e.Endpoint != "https://api.example.test/import/{id}" || e.Hits != 4 {
		t.Fatalf("entry = %+v, want one /import/{id} group of 4", e)
	}
	long := "https://api.example.test/import/" + strings.Repeat("word-", 40) + "end"
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", long, 200, xmlExternalSystem),
	}))
	if strings.Contains(e.Endpoint, "word-word") || !strings.Contains(e.Endpoint, "{redacted}") {
		t.Fatalf("over-long segment printed verbatim: %s", e.Endpoint)
	}
}
