package relguard

import (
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

func TestModulepreloadHTTPLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<link rel="modulepreload" href="http://cdn.example.test/mod.js">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPCodePreload ||
		!entries[0].Loud || entries[0].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Shapes[0] != "modulepreload:script:http:cross-origin" {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
	for _, leak := range []string{"cdn.example.test", "mod.js", "http://"} {
		if strings.Contains(entries[0].Detail(), leak) {
			t.Fatalf("leak %q in %s", leak, entries[0].Detail())
		}
	}
}

func TestResourceHintsCrossOriginQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<link rel="preconnect" href="https://fonts.example.test" crossorigin>`+
				`<link rel="dns-prefetch" href="//cdn.example.test">`+
				`<link rel="preconnect" href="https://app.example.test">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictResourceHintCrossOrigin ||
		entries[0].Loud || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	want := "dns-prefetch:protocol-relative:cross-origin:no-crossorigin," +
		"preconnect:https:cross-origin:crossorigin"
	if strings.Join(entries[0].Shapes, ",") != want {
		t.Fatalf("shapes = %v, want %s", entries[0].Shapes, want)
	}
}

func TestPreloadCrossOriginCrossoriginShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<link rel="preload" as="script" href="https://cdn.example.test/a.js">`+
				`<link rel="preload" as="font" href="https://cdn.example.test/f.woff2" crossorigin>`+
				`<link rel="preload" as="script" href="/local.js">`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictPreloadNoCrossorigin]; !ok || e.Loud ||
		e.Shapes[0] != "preload:script:https:cross-origin" {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictCrossOriginPreload]; !ok || e.Loud ||
		e.Shapes[0] != "preload:font:https:cross-origin" {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCanonicalAndHreflangQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/products",
			`<link rel="canonical" href="https://shop.example.test/products">`+
				`<link rel="alternate" hreflang="ur" href="http://app.example.test/ur/products">`+
				`<link rel="alternate" hreflang="en" href="https://app.example.test/en/products">`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictCanonicalMismatch]; !ok || e.Loud ||
		e.Shapes[0] != "canonical:https:cross-origin" {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictAlternateHreflangHTTP]; !ok || e.Loud ||
		e.Shapes[0] != "alternate:hreflang:http:cross-origin" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "shop.example.test") ||
			strings.Contains(strings.Join(e.Shapes, " "), ":ur") {
			t.Fatalf("leak in %+v", e)
		}
	}
}

func TestExpectedShapesIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<link rel="canonical" href="https://app.example.test/app">`+
				`<link rel="stylesheet" href="https://cdn.example.test/s.css">`+
				`<link rel="icon" href="/favicon.ico">`+
				`<link rel="preload" as="image" href="/hero.png">`+
				`<link rel="alternate" type="application/rss+xml" href="http://app.example.test/feed">`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	body := `<link rel="modulepreload" href="http://cdn.example.test/mod.js">`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/users/42/app", body),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://app.example.test/users/42/app", ResponseBody: body},
	})
	e := verdicts(entries)[VerdictHTTPCodePreload]
	if e.Hits != 2 || len(e.Identities) != 2 || e.Template != "/users/{id}/app" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictHTTPCodePreload, VerdictResourceHintCrossOrigin,
		VerdictPreloadNoCrossorigin, VerdictCrossOriginPreload,
		VerdictCanonicalMismatch, VerdictAlternateHreflangHTTP,
	} {
		entry := Entry{Template: "/app", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"modulepreload:script:http:cross-origin"}}
		if d := entry.Detail(); !strings.Contains(d, "/app") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
}
