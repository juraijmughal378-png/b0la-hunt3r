package webmanifest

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

func manifestJSON(url, body string) models.Exchange {
	ex := page(url, body)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true,
			Value: "application/manifest+json"},
	}
	return ex
}

func TestHTTPLinkOnHTTPSLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/page",
			`<link rel="manifest" href="http://app.example.test/manifest.json?x=secret">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPLink ||
		!entries[0].Loud || entries[0].Shapes[0] != "link:http" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "secret") ||
		strings.Contains(entries[0].Detail(), "manifest.json") {
		t.Fatalf("detail leaks link: %s", entries[0].Detail())
	}
	// http page, http link: no downgrade, quiet.
	entries = Analyze([]models.Exchange{
		page("http://app.example.test/page",
			`<link rel="manifest" href="http://app.example.test/manifest.json">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOrigin ||
		entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSameAndCrossOriginLinkQuiet(t *testing.T) {
	cases := []struct{ name, body, shape string }{
		{"relative", `<link rel="manifest" href="/manifest.json">`, "link:same-origin"},
		{"absolute same", `<link rel="manifest" href="https://app.example.test/m.json">`, "link:same-origin"},
		{"cross https", `<link rel="manifest" href="https://cdn.example.test/m.json">`, "link:cross-origin"},
		{"rel token list", `<link rel="alternate manifest" href="/m.json">`, "link:same-origin"},
		{"uppercase", `<LINK REL="MANIFEST" HREF="/m.json">`, "link:same-origin"},
		{"href first", `<link href="/m.json" rel="manifest">`, "link:same-origin"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries := Analyze([]models.Exchange{
				page("https://app.example.test/page", tc.body),
			})
			if len(entries) != 1 || entries[0].Verdict != VerdictSameOrigin ||
				entries[0].Loud || entries[0].Shapes[0] != tc.shape {
				t.Fatalf("entries = %+v", entries)
			}
		})
	}
}

func TestManifestJSONCrossOriginLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			`{"name":"Secret App","start_url":"https://evil.example.test/launch?x=secret","scope":"https://evil.example.test/"}`),
	})
	by := verdicts(entries)
	if len(entries) != 2 || !by[VerdictCrossOriginStartURL].Loud ||
		!by[VerdictCrossOriginScope].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if by[VerdictCrossOriginStartURL].Shapes[0] != "start_url:cross-origin" ||
		by[VerdictCrossOriginScope].Shapes[0] != "scope:cross-origin" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "evil") ||
			strings.Contains(e.Detail(), "Secret") ||
			strings.Contains(e.Detail(), "secret") {
			t.Fatalf("detail leaks manifest: %s", e.Detail())
		}
	}
}

func TestManifestJSONHTTPLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			`{"start_url":"http://app.example.test/","scope":"http://app.example.test/app/"}`),
	})
	by := verdicts(entries)
	if len(entries) != 2 || !by[VerdictHTTPStartURL].Loud ||
		!by[VerdictHTTPScope].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// Cross-origin and http together: both loud per field.
	entries = Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			`{"start_url":"http://evil.example.test/"}`),
	})
	by = verdicts(entries)
	if len(entries) != 2 || !by[VerdictCrossOriginStartURL].Loud ||
		!by[VerdictHTTPStartURL].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// http manifest, http same-host fields: quiet.
	entries = Analyze([]models.Exchange{
		manifestJSON("http://app.example.test/manifest.json",
			`{"start_url":"http://app.example.test/","scope":"/app/"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOrigin ||
		entries[0].Hits != 2 || len(entries[0].Shapes) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestManifestJSONSameOriginQuiet(t *testing.T) {
	ex := manifestJSON("https://app.example.test/app/manifest.json",
		`{"name":"App","start_url":"/app/","scope":"/app/","icons":[{"src":"/i.png"}]}`)
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOrigin ||
		entries[0].Loud || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	// application/json content type also counts.
	ex.ResponseHeaders[0].Value = "application/json; charset=utf-8"
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	// Relative start_url resolves against the manifest URL.
	ex2 := manifestJSON("https://app.example.test/app/manifest.json",
		`{"start_url":"home","scope":"."}`)
	entries = Analyze([]models.Exchange{ex2})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOrigin {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestManifestJSONGating(t *testing.T) {
	body := `{"start_url":"https://evil.example.test/"}`
	// No recorded content type: unjudgeable, never guessed.
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/manifest.json", body),
	}); len(entries) != 0 {
		t.Fatalf("no-CT entries = %+v", entries)
	}
	// HTML content type with JSON-looking body: not a manifest.
	ex := page("https://app.example.test/page", body)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html"},
	}
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("html-CT entries = %+v", entries)
	}
	// Manifest CT but no start_url/scope keys.
	if entries := Analyze([]models.Exchange{
		manifestJSON("https://app.example.test/manifest.json",
			`{"name":"App","display":"standalone"}`),
	}); len(entries) != 0 {
		t.Fatalf("no-fields entries = %+v", entries)
	}
	// Malformed JSON, empty fields, non-string fields.
	for name, b := range map[string]string{
		"malformed":   `{"start_url":`,
		"empty":       `{"start_url":"","scope":"  "}`,
		"non-string":  `{"start_url":42,"scope":true}`,
		"data scheme": `{"start_url":"data:text/html,hi"}`,
	} {
		if entries := Analyze([]models.Exchange{
			manifestJSON("https://app.example.test/manifest.json", b),
		}); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestIgnoredLinkShapes(t *testing.T) {
	for name, body := range map[string]string{
		"stylesheet":   `<link rel="stylesheet" href="http://app.example.test/a.css">`,
		"manifest-ish": `<link rel="manifestx" href="/m.json">`,
		"no href":      `<link rel="manifest">`,
		"empty href":   `<link rel="manifest" href="">`,
		"data href":    `<link rel="manifest" href="data:application/json,{}">`,
	} {
		if entries := Analyze([]models.Exchange{
			page("https://app.example.test/page", body),
		}); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestAggregation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/users/42/page",
			`<link rel="manifest" href="http://app.example.test/m.json">`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/users/99/page",
			ResponseBody: `<link rel="manifest" href="http://app.example.test/m.json">`},
	})
	e := verdicts(entries)[VerdictHTTPLink]
	if e.Hits != 2 || len(e.Identities) != 2 || e.Template != "/users/{id}/page" {
		t.Fatalf("entries = %+v", entries)
	}
	if got := templateOf("https://app.example.test/users/42/page"); got != "/users/{id}/page" {
		t.Fatalf("templateOf = %q", got)
	}
}

func TestRelHasManifestDirect(t *testing.T) {
	for rel, want := range map[string]bool{
		"manifest": true, "alternate manifest": true,
		"MANIFEST": true, "manifestx": false, "": false,
		"stylesheet": false,
	} {
		if got := relHasManifest(rel); got != want {
			t.Fatalf("relHasManifest(%q) = %v, want %v", rel, got, want)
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
		// Wave 61 pin change: browsers ignore the extra
		// slashes and read "no-host" as the authority, so
		// this is a cross-origin https reference, not an
		// unusable one.
		{"https:///no-host", true, false, true},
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
