package trusttypesguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 42 reviewer second pass: a meta CSP in body
// content is ignored by browsers — it must neither flag
// a wildcard nor suppress the absent verdict. Meta in
// the head, before body content, or after </head> but
// before the body still delivers.
func TestWave42MetaOnlyInHead(t *testing.T) {
	meta := `<meta http-equiv="Content-Security-Policy" content="trusted-types *">`
	htmlCT := []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html"}}
	inert := map[string]string{
		"in body":     `<html><head></head><body>` + meta + `x</body></html>`,
		"after div":   `<html><body><div>x</div>` + meta + `</body></html>`,
		"text first":  `hello ` + meta,
		"head text":   `<html><head>hello` + meta + `</head></html>`,
		"after body":  `<html><body>x</body>` + meta + `</html>`,
		"in frameset": `<html><frameset>` + meta + `</frameset></html>`,
	}
	for name, body := range inert {
		e := page("https://app.example.test/x", body)
		e.ResponseHeaders = htmlCT
		got := Analyze([]models.Exchange{e})
		if len(got) != 1 || got[0].Verdict != VerdictAbsentOnHTML {
			t.Errorf("%s: got %+v, want absent only", name, got)
		}
	}
	counts := map[string]string{
		"in head":      `<html><head>` + meta + `</head><body>x</body></html>`,
		"bare":         meta,
		"implicit":     `<html>` + meta + `<body>x</body></html>`,
		"after /head":  `<html><head></head>` + meta + `<body>x</body></html>`,
		"after script": `<html><head><script>1</script>` + meta + `</head></html>`,
		"after title":  `<html><head><title>t</title>` + meta + `</head></html>`,
		"after link":   `<html><head><link rel=stylesheet href=x>` + meta + `</head></html>`,
	}
	for name, body := range counts {
		e := page("https://app.example.test/x", body)
		e.ResponseHeaders = htmlCT
		got := Analyze([]models.Exchange{e})
		if e2, ok := verdicts(got)[VerdictWildcardPolicy]; !ok || !e2.Loud {
			t.Errorf("%s: got %+v, want loud wildcard", name, got)
		}
	}
}

// A comma in a CSP header value separates policies that
// intersect; glued to a token it previously hid the
// wildcard and the enforcement alike.
func TestWave42HeaderCommaPolicies(t *testing.T) {
	mk := func(value string) models.Exchange {
		e := page("https://app.example.test/x", `<html><body>x</body></html>`)
		e.ResponseHeaders = []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/html"},
			{Name: "content-security-policy", Present: true, Value: value},
		}
		return e
	}
	// Wildcard beside a named list in a second policy:
	// neutralised, policy-only, never loud.
	got := Analyze([]models.Exchange{mk("trusted-types *, trusted-types app")})
	for _, e := range got {
		if e.Loud {
			t.Errorf("comma-neutralised wildcard loud: %+v", got)
		}
	}
	if _, ok := verdicts(got)[VerdictPolicyOnly]; !ok {
		t.Errorf("comma policies: %+v, want policy-only", got)
	}
	// Enforcement in the second comma policy stands.
	got = Analyze([]models.Exchange{mk(
		"default-src 'self', require-trusted-types-for 'script'; trusted-types app")})
	if len(got) != 1 || got[0].Verdict != VerdictEnforced {
		t.Errorf("comma enforcement: %+v, want enforced", got)
	}
	// A lone comma policy wildcard is still loud.
	got = Analyze([]models.Exchange{mk(
		"require-trusted-types-for 'script', trusted-types *")})
	by := verdicts(got)
	if e, ok := by[VerdictWildcardPolicy]; !ok || !e.Loud {
		t.Errorf("comma wildcard: %+v, want loud wildcard", got)
	}
	if _, ok := by[VerdictEnforced]; !ok {
		t.Errorf("comma wildcard: %+v, want enforced beside it", got)
	}
	// Meta content commas are tokens, not separators:
	// "*," is not the wildcard.
	got = Analyze([]models.Exchange{metaPage("trusted-types *, trusted-types app")})
	for _, e := range got {
		if e.Loud {
			t.Errorf("meta comma wildcard loud: %+v", got)
		}
	}
}

// Whitespace-only header value falls back to the recorder
// shape; percent-spelled hosts are judged; 204/205 serve
// no document; head/body-only documents sniff as HTML;
// format characters do not split identity or method.
func TestWave42HeaderShapeHostAndSniff(t *testing.T) {
	e := page("https://app.example.test/x", `<html><body>x</body></html>`)
	e.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html"},
		{Name: "content-security-policy", Present: true, Value: " ",
			CSP: &models.CSPShape{TrustedTypes: true}},
	}
	if got := Analyze([]models.Exchange{e}); len(got) != 1 ||
		got[0].Verdict != VerdictEnforced {
		t.Errorf("whitespace value + shape: %+v, want enforced", got)
	}
	meta := `<meta http-equiv="Content-Security-Policy" content="trusted-types *">`
	got := Analyze([]models.Exchange{
		page("https://%65xample.test/x", `<html><head>`+meta+`</head></html>`)})
	if e2, ok := verdicts(got)[VerdictWildcardPolicy]; !ok || !e2.Loud {
		t.Errorf("percent host: %+v, want loud wildcard", got)
	}
	for _, status := range []int{204, 205} {
		e2 := page("https://app.example.test/x", ``)
		e2.Status = status
		e2.ResponseHeaders = []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/html"}}
		if got := Analyze([]models.Exchange{e2}); len(got) != 0 {
			t.Errorf("status %d: %+v, want no entries", status, got)
		}
	}
	for _, body := range []string{
		`<head><title>x</title></head>`, `<body>x</body>`,
		`<!--a--><!--b--><html><body>x</body></html>`,
	} {
		e3 := page("https://app.example.test/x", body)
		e3.ResponseHeaders = []models.HeaderRecord{}
		if got := Analyze([]models.Exchange{e3}); len(got) != 1 ||
			got[0].Verdict != VerdictAbsentOnHTML {
			t.Errorf("sniff %q: %+v, want absent", body, got)
		}
	}
	mk := func(label, method string) models.Exchange {
		e4 := page("https://app.example.test/x", `<html><body>x</body></html>`)
		e4.IdentityLabel, e4.Method = label, method
		e4.ResponseHeaders = []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/html"}}
		return e4
	}
	got = Analyze([]models.Exchange{
		mk("al\u202eice", "G\u200bET"), mk("alice", "GET")})
	if len(got) != 1 || got[0].Hits != 2 || got[0].Method != "GET" ||
		len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" ||
		strings.Contains(got[0].Detail(), "\u202e") {
		t.Errorf("format chars split aggregation: %+v", got)
	}
}
