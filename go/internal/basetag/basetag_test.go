package basetag

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func page(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body}
}

func TestCrossOriginBaseLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<html><head><base href="https://evil.example.test/app/?x=secret"></head>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginBase ||
		!entries[0].Loud || entries[0].Shapes[0] != "base:cross-origin" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "evil") ||
		strings.Contains(entries[0].Detail(), "secret") {
		t.Fatalf("detail leaks base: %s", entries[0].Detail())
	}
}

func TestHTTPBaseOnHTTPSLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<base href="http://app.example.test/app/">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPBase ||
		!entries[0].Loud || entries[0].Shapes[0] != "base:http" {
		t.Fatalf("entries = %+v", entries)
	}
	// Cross-origin and http: both loud.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<base href="http://evil.example.test/">`),
	})
	by := verdicts(entries)
	if len(entries) != 2 || !by[VerdictCrossOriginBase].Loud ||
		!by[VerdictHTTPBase].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// http page, http same-host base: quiet.
	entries = Analyze([]models.Exchange{
		page("http://app.example.test/page",
			`<base href="http://app.example.test/app/">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginBase ||
		entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSameOriginAndRelativeQuiet(t *testing.T) {
	cases := []struct{ name, body, shape string }{
		{"absolute same", `<base href="https://app.example.test/app/">`, "base:same-origin"},
		{"root relative", `<base href="/app/">`, "base:relative"},
		{"relative", `<base href="app/">`, "base:relative"},
		{"dot relative", `<base href="../">`, "base:relative"},
		{"single quotes", `<base href='/app/'>`, "base:relative"},
		{"uppercase", `<BASE HREF="/app/">`, "base:relative"},
		{"target too", `<base target="_blank" href="/app/">`, "base:relative"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries := Analyze([]models.Exchange{
				page("https://app.example.test/page", tc.body),
			})
			if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginBase ||
				entries[0].Loud || entries[0].Shapes[0] != tc.shape {
				t.Fatalf("entries = %+v", entries)
			}
		})
	}
}

func TestFirstBaseHrefWins(t *testing.T) {
	// Browsers honour only the first base with href; a later
	// cross-origin base is inert and must not be reported.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<base href="/app/"><base href="https://evil.example.test/">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginBase {
		t.Fatalf("entries = %+v", entries)
	}
	// Target-only base first does not block the href base.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<base target="_blank"><base href="https://evil.example.test/">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginBase {
		t.Fatalf("entries = %+v", entries)
	}
	// First href unusable (non-http scheme): still wins in
	// browsers, so the second base stays inert/unreported.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<base href="javascript:void(0)"><base href="https://evil.example.test/">`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestIgnoredShapes(t *testing.T) {
	cases := map[string]string{
		"target only":     `<base target="_blank">`,
		"empty href":      `<base href="">`,
		"no attrs":        `<base>`,
		"data scheme":     `<base href="data:text/html,hi">`,
		"base in text":    `<p>base href</p>`,
		"protocol cross":  "", // placeholder replaced below
		"subdomain cross": "",
	}
	delete(cases, "protocol cross")
	delete(cases, "subdomain cross")
	for name, body := range cases {
		if entries := Analyze([]models.Exchange{
			page("https://app.example.test/page", body),
		}); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
	for name, body := range map[string]string{
		"protocol relative": `<base href="//evil.example.test/">`,
		"subdomain":         `<base href="https://sub.app.example.test/">`,
		"port differs":      `<base href="https://app.example.test:8443/">`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/page", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginBase {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestAggregation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/users/42/page",
			`<base href="https://evil.example.test/">`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/users/99/page",
			ResponseBody: `<base href="https://evil.example.test/">`},
	})
	e := verdicts(entries)[VerdictCrossOriginBase]
	if e.Hits != 2 || len(e.Identities) != 2 || e.Template != "/users/{id}/page" {
		t.Fatalf("entries = %+v", entries)
	}
	if got := templateOf("https://app.example.test/users/42/page"); got != "/users/{id}/page" {
		t.Fatalf("templateOf = %q", got)
	}
}

func TestIsRelativeRefDirect(t *testing.T) {
	for ref, want := range map[string]bool{
		"/app/": true, "app/": true, "../": true,
		"https://app.example.test/": false,
		"//evil.example.test/":      false,
	} {
		if got := isRelativeRef(ref); got != want {
			t.Fatalf("isRelativeRef(%q) = %v, want %v", ref, got, want)
		}
	}
}

func TestClassifyDirect(t *testing.T) {
	pageURL, _ := url.Parse("https://app.example.test/page")
	cases := []struct {
		ref                  string
		cross, downgrade, ok bool
	}{
		{"/x", false, false, true},
		{"https://evil.example.test/x", true, false, true},
		{"http://app.example.test/x", false, true, true},
		{"javascript:alert(1)", false, false, false},
		{"https:///no-host", false, false, false},
		{"https://exa mple.test/", false, false, false},
	}
	for _, tc := range cases {
		_, cross, downgrade, ok := classify(pageURL, tc.ref)
		if cross != tc.cross || downgrade != tc.downgrade || ok != tc.ok {
			t.Fatalf("classify(%q) = cross %v downgrade %v ok %v",
				tc.ref, cross, downgrade, ok)
		}
	}
}

func TestAttrValueDirect(t *testing.T) {
	if got := attrValue(`<x href="/a">`, "href"); got != "/a" {
		t.Fatalf("attrValue = %q", got)
	}
	if got := attrValue(`<x href='/b'>`, "href"); got != "/b" {
		t.Fatalf("attrValue = %q", got)
	}
	if got := attrValue(`<x href=/c>`, "href"); got != "/c" {
		t.Fatalf("attrValue = %q", got)
	}
	if got := attrValue(`<x>`, "href"); got != "" {
		t.Fatalf("attrValue = %q", got)
	}
	if got := attrValue(`<x href="">`, "href"); got != "" {
		t.Fatalf("attrValue = %q", got)
	}
}
