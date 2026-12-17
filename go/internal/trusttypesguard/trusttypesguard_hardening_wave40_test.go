package trusttypesguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 40: same meta-parsing surface as cspguard,
// plus report-only/intersection semantics and HTML sniffing.

func w40Page(body string) models.Exchange {
	ex := page("https://app.example.test/dashboard", body)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html"}}
	return ex
}

func TestWave40NonExecutableMetaQuiet(t *testing.T) {
	meta := `<meta http-equiv="Content-Security-Policy" content="trusted-types *">`
	for name, body := range map[string]string{
		"comment":     `<html><head><!--` + meta + `--></head></html>`,
		"script":      `<html><head><script>var s="` + meta + `";</script></head></html>`,
		"template":    `<html><head><template>` + meta + `</template></head></html>`,
		"textarea":    `<html><body><textarea>` + meta + `</textarea></body></html>`,
		"quoted attr": `<html><body><div title="` + meta + `">x</div></body></html>`,
		"data attrs":  `<html><head><meta data-http-equiv="Content-Security-Policy" data-content="trusted-types *"></head></html>`,
		"plaintext":   `<html><body><plaintext>` + meta,
	} {
		entries := Analyze([]models.Exchange{w40Page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictAbsentOnHTML || entries[0].Loud {
			t.Fatalf("%s entries = %+v, want absent only", name, entries)
		}
	}
	// Real meta after inert shapes still flags wildcard.
	entries := Analyze([]models.Exchange{w40Page(
		`<html><head><template><p>x</p></template>` + meta + `</head></html>`)})
	if e, ok := verdicts(entries)[VerdictWildcardPolicy]; !ok || !e.Loud {
		t.Fatalf("real meta missed: %+v", entries)
	}
	// Meta markup in a JSON body is data.
	ex := w40Page(`{"page":"<meta http-equiv=\"Content-Security-Policy\" content=\"trusted-types *\">"}`)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "application/json"}}
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("meta in JSON entries = %+v", entries)
	}
}

func TestWave40MetaAttrSpellings(t *testing.T) {
	cases := map[string]string{
		"unquoted":   `<meta http-equiv=content-security-policy content="trusted-types *">`,
		"slash":      `<meta/http-equiv="Content-Security-Policy" content="trusted-types *">`,
		"entity":     `<meta http-equiv="content-security&#45;policy" content="trusted-types *">`,
		"gt in attr": `<meta http-equiv="Content-Security-Policy" content="report-uri /r?a>b; trusted-types *">`,
	}
	for name, meta := range cases {
		entries := Analyze([]models.Exchange{w40Page(`<html><head>` + meta + `</head></html>`)})
		if _, ok := verdicts(entries)[VerdictWildcardPolicy]; !ok {
			t.Fatalf("%s entries = %+v, want wildcard", name, entries)
		}
	}
	// Duplicate content: first wins.
	entries := Analyze([]models.Exchange{w40Page(
		`<html><head><meta http-equiv="Content-Security-Policy" content="trusted-types app" content="trusted-types *"></head></html>`)})
	if _, ok := verdicts(entries)[VerdictWildcardPolicy]; ok {
		t.Fatalf("duplicate content second value judged: %+v", entries)
	}
}

func TestWave40ReportOnlyAndIntersection(t *testing.T) {
	// Report-only wildcard enforces nothing: never loud.
	ex := w40Page(`<html></html>`)
	ex.ResponseHeaders = append(ex.ResponseHeaders, models.HeaderRecord{
		Name: "content-security-policy-report-only", Present: true,
		Value: "require-trusted-types-for 'script'; trusted-types *"})
	entries := Analyze([]models.Exchange{ex})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("report-only wildcard loud: %+v", entries)
		}
	}
	if _, ok := verdicts(entries)[VerdictReportOnly]; !ok {
		t.Fatalf("report-only entries = %+v", entries)
	}
	// Wildcard in one enforcing policy beside a named list
	// in another: the intersection restricts names, so the
	// wildcard is neutralised and must not be loud.
	entries = Analyze([]models.Exchange{w40Page(
		`<html><head>` +
			`<meta http-equiv="Content-Security-Policy" content="trusted-types *">` +
			`<meta http-equiv="Content-Security-Policy" content="require-trusted-types-for 'script'; trusted-types app-policy">` +
			`</head></html>`)})
	if _, ok := verdicts(entries)[VerdictWildcardPolicy]; ok {
		t.Fatalf("neutralised wildcard loud: %+v", entries)
	}
	if _, ok := verdicts(entries)[VerdictEnforced]; !ok {
		t.Fatalf("intersection entries = %+v, want enforced", entries)
	}
	// Wildcard beside a policy with no trusted-types list
	// stays loud: nothing restricts names.
	entries = Analyze([]models.Exchange{w40Page(
		`<html><head>` +
			`<meta http-equiv="Content-Security-Policy" content="trusted-types *">` +
			`<meta http-equiv="Content-Security-Policy" content="require-trusted-types-for 'script'">` +
			`</head></html>`)})
	if e, ok := verdicts(entries)[VerdictWildcardPolicy]; !ok || !e.Loud {
		t.Fatalf("unrestricted wildcard entries = %+v", entries)
	}
}

func TestWave40HTMLSniffingEssence(t *testing.T) {
	mk := func(ct, body string) models.Exchange {
		ex := page("https://app.example.test/dashboard", body)
		if ct != "" {
			ex.ResponseHeaders = []models.HeaderRecord{
				{Name: "content-type", Present: true, Value: ct}}
		}
		return ex
	}
	for name, ex := range map[string]models.Exchange{
		"htmlx":        mk("text/htmlx", `<html></html>`),
		"param html":   mk("application/json; note=text/html", `<html></html>`),
		"json string":  mk("", `{"page":"<html></html>"}`),
		"prose html":   mk("", `docs mention <html> tags`),
		"html in json": mk("application/json", `{"page":"<html></html>"}`),
	} {
		// Headers captured for CT cases; for sniff cases give
		// captured-but-empty headers so absent would fire if
		// the body were read as HTML.
		if ex.ResponseHeaders == nil {
			ex.ResponseHeaders = []models.HeaderRecord{}
		}
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
			t.Fatalf("%s entries = %+v, want none", name, entries)
		}
	}
	// Anchored sniff still recognises a real page.
	ex := mk("", "<!-- nav -->\n<html><body>x</body></html>")
	ex.ResponseHeaders = []models.HeaderRecord{}
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictAbsentOnHTML {
		t.Fatalf("anchored html entries = %+v", entries)
	}
}

func TestWave40IdentityMethodHugeSecret(t *testing.T) {
	mk := func(id, method string) models.Exchange {
		ex := w40Page(`<html><head><meta http-equiv="Content-Security-Policy" content="require-trusted-types-for 'script'; trusted-types SECRET-POLICY-NAME"></head></html>`)
		ex.IdentityLabel, ex.Method = id, method
		ex.URL = "https://app.example.test/dash%0AFAKE"
		return ex
	}
	entries := Analyze([]models.Exchange{
		mk(" alice ", " get "), mk("alice\nFAKE loud", "G\x00ET"), mk("", "GET")})
	if len(entries) != 1 || entries[0].Hits != 3 || entries[0].Method != "GET" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "\n") ||
		strings.Contains(entries[0].Detail(), "SECRET-POLICY-NAME") {
		t.Fatalf("detail leak/injection: %q", entries[0].Detail())
	}
	for _, body := range []string{"", "<meta", "\x00\xff",
		strings.Repeat("<meta ", 50000),
		strings.Repeat("<!--x-->", 20000) + `<html></html>`} {
		_ = Analyze([]models.Exchange{w40Page(body)})
	}
}
