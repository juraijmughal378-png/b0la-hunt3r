package locationguard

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

func page(rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: rawURL, ResponseBody: body}
}

func TestScriptAndDataSchemeLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/go",
			`<script>location.assign("javascript:alert(document.domain)")</script>`),
		page("https://app.example.test/export",
			`<script>location.href = "data:text/html,<b>x</b>"</script>`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictScriptScheme]; !ok || !e.Loud ||
		len(e.Shapes) != 1 || e.Shapes[0] != "assign:script-scheme" {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictDataScheme]; !ok || !e.Loud ||
		e.Shapes[0] != "href:data-scheme" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "alert") ||
			strings.Contains(e.Detail(), "<b>") {
			t.Fatalf("detail leaks target: %s", e.Detail())
		}
	}
}

func TestDowngradeCrossSameOther(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a",
			`<script>location.replace("http://app.example.test/old")</script>`),
		page("https://app.example.test/b",
			`<script>window.location = "https://partner.example.test/landing?token=secret1"</script>`),
		page("https://app.example.test/c",
			`<script>document.location.href = "/dashboard"</script>`),
		page("https://app.example.test/d",
			`<script>location.assign("mailto:team@example.test")</script>`),
	})
	by := verdicts(entries)
	if e := by[VerdictHTTPDowngrade]; !e.Loud || e.Shapes[0] != "replace:http-downgrade" {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictCrossOrigin]; e.Loud || e.Shapes[0] != "location:cross-origin" {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictSameOrigin]; e.Loud || e.Shapes[0] != "href:same-origin" {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictOtherScheme]; e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "partner.example") ||
			strings.Contains(e.Detail(), "secret1") {
			t.Fatalf("detail leaks target: %s", e.Detail())
		}
	}
	// Loud sorts first.
	if !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestLiteralOnlyAndNonNavigationIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", `<script>
			location.assign(nextUrl);
			location.href = nextUrl;
			location.replace(`+"`https://other.example.test/${id}`"+`);
			if (location.href == "https://other.example.test/") {}
			if (location.href === "/x") {}
			foo.location.href = "https://other.example.test/";
			foo.location.assign("javascript:x");
			location.href += "/more";
			const go = () => location.assign;
		</script>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationAndDetailVariants(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/go",
			`<script>location.assign("/home")</script>`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/go",
			ResponseBody: `<script>location.replace("/home")</script>`},
	})
	e := verdicts(entries)[VerdictSameOrigin]
	if e.Hits != 2 || len(e.Identities) != 2 || len(e.Shapes) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for verdict, sub := range map[string]string{
		VerdictScriptScheme:  "javascript:/vbscript:",
		VerdictDataScheme:    "data: target",
		VerdictHTTPDowngrade: "downgrades to cleartext",
		VerdictCrossOrigin:   "cross-origin target",
		VerdictOtherScheme:   "non-http(s) scheme",
		VerdictSameOrigin:    "same-origin target",
	} {
		en := Entry{Template: "/go", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"assign:same-origin"}}
		if d := en.Detail(); !strings.Contains(d, sub) ||
			!strings.Contains(d, "GET /go") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "0 hit(s)") {
		t.Fatalf("zero detail = %s", d)
	}
}
