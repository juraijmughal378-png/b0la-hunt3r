package speculationguard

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

func TestCrossOriginPrerenderLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<script type="speculationrules">{"prerender":[{"source":"list",`+
				`"urls":["https://partner.example.test/landing"],"eagerness":"eager"}]}</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginPrerender ||
		!entries[0].Loud || entries[0].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Shapes[0] != "prerender:https:cross-origin:eager" {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
	for _, leak := range []string{"partner.example.test", "landing", "https://"} {
		if strings.Contains(entries[0].Detail(), leak) {
			t.Fatalf("leak %q in %s", leak, entries[0].Detail())
		}
	}
}

func TestHTTPTargetLoudBothKinds(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<script type="speculationrules">{`+
				`"prerender":[{"urls":["http://app.example.test/next"]}],`+
				`"prefetch":[{"urls":["http://cdn.example.test/asset"]}]}</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPTarget ||
		!entries[0].Loud || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	want := "prefetch:http:cross-origin,prerender:http:cross-origin"
	if strings.Join(entries[0].Shapes, ",") != want {
		t.Fatalf("shapes = %v, want %s", entries[0].Shapes, want)
	}
}

func TestSameOriginPrefetchAndPrerenderQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<script type="speculationrules">{`+
				`"prefetch":[{"urls":["/next","https://app.example.test/also"],`+
				`"eagerness":"moderate"}],`+
				`"prerender":[{"urls":["/checkout"]}]}</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginTarget ||
		entries[0].Loud || entries[0].Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	want := "prefetch:https:same-origin:moderate," +
		"prefetch:relative:same-origin:moderate," +
		"prerender:relative:same-origin"
	if strings.Join(entries[0].Shapes, ",") != want {
		t.Fatalf("shapes = %v, want %s", entries[0].Shapes, want)
	}
}

func TestCrossOriginPrefetchQuietAndDocumentRules(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<script type="speculationrules">{`+
				`"prefetch":[{"urls":["https://cdn.example.test/page"]}],`+
				`"prerender":[{"source":"document",`+
				`"where":{"href_matches":"/products/*"},`+
				`"eagerness":"conservative"}]}</script>`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictCrossOriginPrefetch]; !ok || e.Loud ||
		e.Shapes[0] != "prefetch:https:cross-origin" {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictDocumentRules]; !ok || e.Loud ||
		e.Shapes[0] != "prerender:document:conservative" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "products") {
			t.Fatalf("detail leaks selector: %s", e.Detail())
		}
	}
}

func TestMalformedAndNonSpeculationIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<script type="speculationrules">{broken</script>`+
				`<script type="application/json">{"prerender":[]}</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictMalformed ||
		entries[0].Loud || entries[0].Shapes[0] != "speculationrules:malformed-json" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	body := `<script type="speculationrules">{"prerender":[{"urls":["https://partner.example.test/x"]}]}</script>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/users/42/home", body),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://app.example.test/users/42/home", ResponseBody: body},
	})
	e := verdicts(entries)[VerdictCrossOriginPrerender]
	if e.Hits != 2 || len(e.Identities) != 2 || e.Template != "/users/{id}/home" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictHTTPTarget, VerdictCrossOriginPrerender,
		VerdictCrossOriginPrefetch, VerdictSameOriginTarget,
		VerdictDocumentRules, VerdictMalformed,
	} {
		entry := Entry{Template: "/home", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"prerender:https:cross-origin"}}
		if d := entry.Detail(); !strings.Contains(d, "/home") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
}
