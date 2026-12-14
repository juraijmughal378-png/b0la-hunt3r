package fontguard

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

func TestHTTPFontOnHTTPSLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<style>@font-face{font-family:"Brand Sans";`+
				`src:url("http://cdn.example.test/brand.woff2") format("woff2");`+
				`font-display:swap}</style>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPFont ||
		!entries[0].Loud || entries[0].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Shapes[0] != "src:http:cross-origin:woff2:display-swap" {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
	for _, leak := range []string{"Brand Sans", "cdn.example.test", "brand.woff2"} {
		if strings.Contains(entries[0].Detail(), leak) {
			t.Fatalf("leak %q in %s", leak, entries[0].Detail())
		}
	}
}

func TestCrossOriginNoCORSHintQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<style>@font-face{font-family:X;`+
				`src:url(https://fonts.example.test/x.woff2) format("woff2");`+
				`font-display:swap}</style>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginNoCORSHint ||
		entries[0].Loud ||
		entries[0].Shapes[0] != "src:https:cross-origin:woff2:display-swap" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCrossOriginWithCORSHintQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<link rel="preconnect" href="https://fonts.example.test" crossorigin>`+
				`<style>@font-face{font-family:X;`+
				`src:url(https://fonts.example.test/x.woff2) format("woff2");`+
				`font-display:fallback}</style>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginFont ||
		entries[0].Loud ||
		entries[0].Shapes[0] != "src:https:cross-origin:woff2:display-fallback" {
		t.Fatalf("entries = %+v", entries)
	}
	// A hint to a different origin, or without
	// crossorigin, does not count.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<link rel="preconnect" href="https://other.example.test" crossorigin>`+
				`<link rel="preconnect" href="https://fonts.example.test">`+
				`<style>@font-face{font-family:X;`+
				`src:url(https://fonts.example.test/x.woff2);font-display:swap}</style>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginNoCORSHint {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDataAndSameOriginAndLocalQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<style>`+
				`@font-face{font-family:A;src:url("data:font/woff2;base64,AAAA") format("woff2");font-display:optional}`+
				`@font-face{font-family:B;src:local("Brand Sans"),url(/fonts/b.woff2) format("woff2");font-display:swap}`+
				`</style>`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictDataFont]; !ok || e.Loud ||
		e.Shapes[0] != "src:data:woff2:display-optional" {
		t.Fatalf("entries = %+v", entries)
	}
	e, ok := by[VerdictSameOriginFont]
	if !ok || e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	want := "src:local:display-swap,src:relative:same-origin:woff2:display-swap"
	if strings.Join(e.Shapes, ",") != want {
		t.Fatalf("shapes = %v, want %s", e.Shapes, want)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Detail(), "AAAA") ||
			strings.Contains(entry.Detail(), "Brand Sans") {
			t.Fatalf("leak in %s", entry.Detail())
		}
	}
}

func TestNoFontDisplayQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<style>@font-face{font-family:X;src:url(/fonts/x.woff2) format("woff2")}</style>`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictNoFontDisplay]; !ok || e.Loud ||
		e.Shapes[0] != "font-face:no-display" {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictSameOriginFont]; !ok ||
		e.Shapes[0] != "src:relative:same-origin:woff2:no-display" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestMalformedNoSrc(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<style>@font-face{font-family:X;font-weight:700}</style>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictMalformed ||
		entries[0].Loud || entries[0].Shapes[0] != "font-face:no-src:no-display" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	body := `<style>@font-face{font-family:X;src:url("http://cdn.example.test/x.woff2");font-display:swap}</style>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/users/42/app", body),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://app.example.test/users/42/app", ResponseBody: body},
	})
	e := verdicts(entries)[VerdictHTTPFont]
	if e.Hits != 2 || len(e.Identities) != 2 || e.Template != "/users/{id}/app" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictHTTPFont, VerdictCrossOriginNoCORSHint,
		VerdictCrossOriginFont, VerdictDataFont,
		VerdictSameOriginFont, VerdictNoFontDisplay,
		VerdictMalformed,
	} {
		entry := Entry{Template: "/app", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"src:http:cross-origin:woff2:display-swap"}}
		if d := entry.Detail(); !strings.Contains(d, "/app") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
}
