package metarefresh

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

func TestCrossOriginTargetLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="5; url=https://evil.example.test/land?next=secret">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginTarget ||
		!entries[0].Loud || entries[0].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != "delay=5:cross-origin" {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
	if strings.Contains(entries[0].Detail(), "evil") ||
		strings.Contains(entries[0].Detail(), "secret") {
		t.Fatalf("detail leaks target: %s", entries[0].Detail())
	}
}

func TestHTTPTargetFromHTTPSLoud(t *testing.T) {
	// Same host downgrade: http verdict only.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="3;url=http://app.example.test/home">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPTarget ||
		!entries[0].Loud || entries[0].Shapes[0] != "delay=3:http" {
		t.Fatalf("entries = %+v", entries)
	}
	// Cross-origin AND downgrade: both loud verdicts.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="3;url=http://evil.example.test/">`),
	})
	by := verdicts(entries)
	if len(entries) != 2 || !by[VerdictCrossOriginTarget].Loud ||
		!by[VerdictHTTPTarget].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// http page to http same host: no downgrade, quiet.
	entries = Analyze([]models.Exchange{
		page("http://app.example.test/landing",
			`<meta http-equiv="refresh" content="3;url=http://app.example.test/home">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginTarget ||
		entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSameOriginAndZeroDelayQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="5; url=/home">`),
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="0; url=/home">`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictSameOriginTarget]; !ok || e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictZeroDelay]; !ok || e.Loud || e.Hits != 1 ||
		e.Shapes[0] != "delay=0:same-origin" {
		t.Fatalf("entries = %+v", entries)
	}
	// Zero-delay cross-origin: loud + zero-delay inventory.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/landing",
			`<meta http-equiv="refresh" content="0;url=https://evil.example.test/">`),
	})
	by = verdicts(entries)
	if !by[VerdictCrossOriginTarget].Loud || by[VerdictZeroDelay].Loud ||
		len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSelfRefresh(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<meta http-equiv="refresh" content="30">`),
		page("https://app.example.test/dashboard",
			`<meta http-equiv="refresh" content="0">`),
	})
	by := verdicts(entries)
	if e := by[VerdictSelfRefresh]; e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictZeroDelay]; e.Hits != 1 || e.Shapes[0] != "delay=0:self" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestContentVariants(t *testing.T) {
	cases := []struct {
		name, body, wantVerdict, wantShape string
	}{
		{"quoted url", `<meta http-equiv="refresh" content="5; URL='/home'">`,
			VerdictSameOriginTarget, "delay=5:same-origin"},
		{"no url keyword", `<meta http-equiv="refresh" content="5; /home">`,
			VerdictSameOriginTarget, "delay=5:same-origin"},
		{"fractional delay", `<meta http-equiv="refresh" content="2.5; url=/home">`,
			VerdictSameOriginTarget, "delay=2.5:same-origin"},
		{"protocol relative cross", `<meta http-equiv="refresh" content="5;url=//evil.example.test/x">`,
			VerdictCrossOriginTarget, "delay=5:cross-origin"},
		{"relative path", `<meta http-equiv="refresh" content="5;url=next.html">`,
			VerdictSameOriginTarget, "delay=5:same-origin"},
		{"single quotes", `<meta http-equiv='refresh' content='5; url=/home'>`,
			VerdictSameOriginTarget, "delay=5:same-origin"},
		{"unquoted attrs", `<meta http-equiv=refresh content=5>`,
			VerdictSelfRefresh, "delay=5:self"},
		{"uppercase", `<META HTTP-EQUIV="REFRESH" CONTENT="5; URL=/home">`,
			VerdictSameOriginTarget, "delay=5:same-origin"},
		{"spaces", `<meta  http-equiv = "refresh"  content = " 5 ; url = /home " >`,
			VerdictSameOriginTarget, "delay=5:same-origin"},
		{"subdomain is cross", `<meta http-equiv="refresh" content="5;url=https://sub.app.example.test/">`,
			VerdictCrossOriginTarget, "delay=5:cross-origin"},
		{"port differs is cross", `<meta http-equiv="refresh" content="5;url=https://app.example.test:8443/">`,
			VerdictCrossOriginTarget, "delay=5:cross-origin"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries := Analyze([]models.Exchange{
				page("https://app.example.test/landing", tc.body),
			})
			e, ok := verdicts(entries)[tc.wantVerdict]
			if !ok || len(e.Shapes) != 1 || e.Shapes[0] != tc.wantShape {
				t.Fatalf("entries = %+v, want %s %s", entries, tc.wantVerdict, tc.wantShape)
			}
		})
	}
}

func TestIgnoredShapes(t *testing.T) {
	cases := map[string]string{
		"other meta":      `<meta name="viewport" content="width=device-width">`,
		"charset meta":    `<meta charset="utf-8">`,
		"no content":      `<meta http-equiv="refresh">`,
		"no delay":        `<meta http-equiv="refresh" content="url=/home">`,
		"javascript":      `<meta http-equiv="refresh" content="0;url=javascript:alert(1)">`,
		"data scheme":     `<meta http-equiv="refresh" content="0;url=data:text/html,hi">`,
		"refresh in text": `<p>http-equiv refresh</p>`,
	}
	for name, body := range cases {
		if entries := Analyze([]models.Exchange{
			page("https://app.example.test/landing", body),
		}); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestAggregationAndMultipleTags(t *testing.T) {
	body := `<meta http-equiv="refresh" content="5;url=https://evil.example.test/a">` +
		`<meta http-equiv="refresh" content="0;url=https://evil.example.test/b">`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/users/42/landing", body),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/users/99/landing",
			ResponseBody: body},
	})
	by := verdicts(entries)
	e := by[VerdictCrossOriginTarget]
	if e.Hits != 4 || len(e.Identities) != 2 || e.Template != "/users/{id}/landing" {
		t.Fatalf("entries = %+v", entries)
	}
	if len(e.Shapes) != 2 {
		t.Fatalf("shapes = %v", e.Shapes)
	}
	if got := templateOf("https://app.example.test/users/42/landing"); got != "/users/{id}/landing" {
		t.Fatalf("templateOf = %q", got)
	}
}

func TestParseContentDirect(t *testing.T) {
	cases := []struct {
		in, delay, target string
		ok                bool
	}{
		{"5", "5", "", true},
		{"0;url=/x", "0", "/x", true},
		{" 10 ; URL = 'https://e.test/' ", "10", "https://e.test/", true},
		{"2.50;url=/x", "2.5", "/x", true},
		{"", "", "", false},
		{"url=/x", "", "", false},
		{"soon;url=/x", "", "", false},
		{strings.Repeat("9", 400) + ";url=/x", "huge", "/x", true},
	}
	for _, tc := range cases {
		delay, target, ok := parseContent(tc.in)
		if delay != tc.delay || target != tc.target || ok != tc.ok {
			t.Fatalf("parseContent(%q) = %q %q %v", tc.in, delay, target, ok)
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
