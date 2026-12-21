package actionlevel

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-30 reviewer second pass: template-structure
// injection from decoded segments, origin spellings
// (percent-encoded host, inet_aton loopback, scheme-
// relative), method-override parsing, and rune-safe
// template truncation. Synthetic exchanges only.

// A decoded segment is data, not route structure: %2F must
// not render as a slash merging two families, a literal
// "{id}" segment must not forge the placeholder, and an
// encoded matrix-parameter tail must not print its value.
func TestWave30TemplateStructureInjection(t *testing.T) {
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/x/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/x%2Fdocuments/9", 200),
	})
	if len(families) != 2 {
		t.Fatalf("encoded-slash segment merged families: %+v", families)
	}
	for _, f := range families {
		if f.CrossWrites != 0 {
			t.Errorf("encoded-slash segment fabricated a cross write: %+v", f)
		}
	}
	families = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/42/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/{id}/documents/9", 200),
	})
	if len(families) != 2 {
		t.Fatalf("literal {id} segment merged families: %+v", families)
	}
	f := wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents%3Bjsessionid%3Dabc123/9", 200),
	}))
	if strings.Contains(f.Template, "abc123") || strings.Contains(f.Collection, "abc123") ||
		strings.Contains(f.Detail(), "abc123") {
		t.Errorf("encoded matrix parameter leaked its value: %+v", f)
	}
	if f.Template != "/api/documents;{redacted}/{id}" {
		t.Errorf("template = %q, want /api/documents;{redacted}/{id}", f.Template)
	}
}

// Origin spellings a browser resolves to one origin must
// aggregate; a scheme-relative recording keeps an honest
// "//host" origin distinct from http/https.
func TestWave30OriginSpellings(t *testing.T) {
	for _, pair := range [][2]string{
		{"http://%6cab/api/documents/9", "http://lab/api/documents/9"},
		{"http://127.1/api/documents/9", "http://localhost/api/documents/9"},
		{"http://2130706433/api/documents/9", "http://127.0.0.1/api/documents/9"},
		{"http://0x7f000001/api/documents/9", "http://localhost/api/documents/9"},
		{"http://0177.0.0.1/api/documents/9", "http://localhost/api/documents/9"},
		{"http://10.1/api/documents/9", "http://10.0.0.1/api/documents/9"},
		{"//%6cab/api/documents/9", "//lab/api/documents/9"},
	} {
		f := wave3Only(t, Analyze([]models.Exchange{
			ex("alice", "GET", pair[0], 200),
			ex("bob", "PUT", pair[1], 200),
		}))
		if f.Objects != 1 || f.Verdict != VerdictCrossWriteSucceeded {
			t.Errorf("%s vs %s = %+v, want one object, cross succeeded", pair[0], pair[1], f)
		}
	}
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "//lab/api/documents/9", 200),
		ex("bob", "PUT", "https://lab/api/documents/9", 200),
	})
	if len(families) != 2 {
		t.Fatalf("scheme-relative merged with https: %+v", families)
	}
	for _, f := range families {
		if strings.HasPrefix(f.Origin, "://") {
			t.Errorf("malformed origin %q", f.Origin)
		}
		if f.CrossWrites != 0 {
			t.Errorf("scheme-relative fabricated a cross write: %+v", f)
		}
	}
	// A percent-encoded host carrying a structural character
	// is left alone, not decoded into a different authority.
	if got := normalizeRawURL("http://lab%2Fevil.example/api/documents/9"); strings.Contains(got, "lab/evil") {
		t.Errorf("structural host escape decoded: %q", got)
	}
}

// Method-override tunnelling is parsed, not pattern-matched:
// quoted text inside a note field and a nested data._method
// are data; an encoded form name and a combined header line
// are real tunnelling.
func TestWave30MethodOverrideParsing(t *testing.T) {
	note := ex("bob", "GET", "http://lab/api/documents/9", 200)
	note.RequestBody = `{"note": "\"_method\": \"DELETE\""}`
	f := wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200), note,
	}))
	if f.Writes != 0 || f.Verdict != VerdictUnexercised {
		t.Errorf("quoted _method in a note fabricated a write: %+v", f)
	}
	nested := ex("bob", "GET", "http://lab/api/documents/9", 200)
	nested.RequestBody = `{"data": {"_method": "DELETE"}}`
	f = wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200), nested,
	}))
	if f.Writes != 0 {
		t.Errorf("nested data._method fabricated a write: %+v", f)
	}
	form := ex("bob", "POST", "http://lab/api/documents/9", 200)
	form.RequestBody = "%5Fmethod=DELETE"
	f = wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200), form,
	}))
	if len(f.Verbs) != 1 || f.Verbs[0].Verb != "DELETE" {
		t.Errorf("encoded form name missed: %+v", f)
	}
	header := ex("bob", "GET", "http://lab/api/documents/9", 200)
	header.RequestHeaders = []models.HeaderRecord{
		{Name: "X-HTTP-Method-Override", Present: true, Value: "DELETE, GET"},
	}
	f = wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200), header,
	}))
	if len(f.Verbs) != 1 || f.Verbs[0].Verb != "DELETE" {
		t.Errorf("combined override header missed: %+v", f)
	}
	// Duplicate JSON keys still resolve first-write-wins in
	// document order, either way round.
	for _, body := range []string{
		`{"_method": "GET", "_method": "DELETE"}`,
		`{"_method": "DELETE", "_method": "GET"}`,
	} {
		dup := ex("bob", "POST", "http://lab/api/documents/9", 200)
		dup.RequestBody = body
		f = wave3Only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/documents/9", 200), dup,
		}))
		if len(f.Verbs) != 1 || f.Verbs[0].Verb != "DELETE" {
			t.Errorf("duplicate JSON override %s recorded as %+v", body, f.Verbs)
		}
	}
}

// Template truncation cuts on a rune boundary.
func TestWave30DisplayTemplateRuneSafe(t *testing.T) {
	long := "/" + strings.Repeat("a", 498) + "é" + strings.Repeat("b", 60)
	got := displayTemplate(long)
	if !utf8.ValidString(got) {
		t.Errorf("displayTemplate rendered invalid UTF-8: %q", got)
	}
	if len(got) > 512 {
		t.Errorf("displayTemplate len = %d, want <= 512", len(got))
	}
}
