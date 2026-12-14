package styleguard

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

func TestHTTPImportLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<style>@import url("http://cdn.other.test/theme.css");</style>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPImport ||
		!entries[0].Loud || entries[0].Shapes[0] != "style-block:import:http" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "cdn.other.test") {
		t.Fatalf("detail leaks host: %s", entries[0].Detail())
	}
}

func TestCrossOriginHTTPSImportQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<style>@import "https://fonts.other.test/f.css";</style>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginImport ||
		entries[0].Loud ||
		entries[0].Shapes[0] != "style-block:import:cross-origin" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSameOriginImportQuietServedCSS(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/assets/main.css",
			`@import url(/assets/base.css); body { color: red; }`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginImport ||
		entries[0].Loud ||
		entries[0].Shapes[0] != "served-css:import:same-origin" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDangerousCSSLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<style>.a { width: expression(secretcode); }`+
				`.b { background: url("javascript:secretcode"); }</style>`+
				`<div style="x: expression(secretcode)"></div>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictDangerousCSS ||
		!entries[0].Loud || entries[0].Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	want := "inline-style:expression,style-block:expression," +
		"style-block:javascript-url"
	if strings.Join(entries[0].Shapes, ",") != want {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
	if strings.Contains(entries[0].Detail(), "secretcode") {
		t.Fatalf("detail leaks CSS body: %s", entries[0].Detail())
	}
}

func TestHTTPURLInHTTPSQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<style>.a { background: url(http://img.other.test/a.png); }`+
				`.b { background: url(https://img.other.test/b.png); }</style>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPURLInHTTPS ||
		entries[0].Loud || entries[0].Hits != 1 ||
		entries[0].Shapes[0] != "style-block:url:http-in-https" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCommentedImportIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<style>/* @import "http://cdn.other.test/x.css"; */`+
				`body { color: red; }</style>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<style>@import "/base.css";</style>`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/home",
			ResponseBody: `<style>@import "/base.css";</style>`},
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictHTTPImport, VerdictDangerousCSS,
		VerdictCrossOriginImport, VerdictHTTPURLInHTTPS,
		VerdictSameOriginImport,
	} {
		e := Entry{Template: "/home", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"style-block:import:http"}}
		if d := e.Detail(); !strings.Contains(d, "/home") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/home"); got != "/users/{id}/home" {
		t.Fatalf("templateOf = %q", got)
	}
}
