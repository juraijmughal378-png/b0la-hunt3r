package mixedcontent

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

func TestActiveHTTPLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<script src="http://cdn.example.test/a.js?x=SECRET"></script>`+
				`<iframe src="http://app.example.test/frame"></iframe>`+
				`<link rel="stylesheet" href="http://cdn.example.test/a.css">`+
				`<form action="http://app.example.test/submit"></form>`),
	})
	by := verdicts(entries)
	e, ok := by[VerdictActiveHTTP]
	if !ok || !e.Loud || e.Hits != 4 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, shape := range []string{"script:http:cross-origin",
		"iframe:http:cross-origin", "link:http:cross-origin",
		"form:http:cross-origin"} {
		found := false
		for _, s := range e.Shapes {
			if s == shape {
				found = true
			}
		}
		if !found {
			t.Fatalf("shapes = %v, missing %s", e.Shapes, shape)
		}
	}
	if strings.Contains(e.Detail(), "SECRET") ||
		strings.Contains(e.Detail(), "cdn.example.test") {
		t.Fatalf("detail leaks URL/host: %s", e.Detail())
	}
}

func TestPassiveHTTPQuietAndHTTPSGood(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<img src="http://img.example.test/a.png">`+
				`<video src="http://img.example.test/v.mp4"></video>`+
				`<script src="https://cdn.example.test/a.js"></script>`+
				`<img src="//img.example.test/b.png">`+
				`<img src="/local.png">`),
	})
	by := verdicts(entries)
	if e := by[VerdictPassiveHTTP]; e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictHTTPSSubresource]; e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHTTPPageIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("http://app.example.test/home",
			`<script src="http://cdn.example.test/a.js"></script>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	body := `<script src="http://cdn.example.test/a.js"></script>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/users/42/home", body),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://app.example.test/users/43/home", ResponseBody: body},
	})
	e := verdicts(entries)[VerdictActiveHTTP]
	if e.Hits != 2 || len(e.Identities) != 2 ||
		e.Template != "/users/{id}/home" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{VerdictActiveHTTP,
		VerdictPassiveHTTP, VerdictHTTPSSubresource} {
		en := Entry{Template: "/home", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"script:http:cross-origin"}}
		if d := en.Detail(); !strings.Contains(d, "/home") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
}
