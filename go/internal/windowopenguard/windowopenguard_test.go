package windowopenguard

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

func TestCrossOriginNoNoopenerLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>window.open("https://partner.example.net/promo", "_blank");</script>`),
	})
	if len(entries) != 1 ||
		entries[0].Verdict != VerdictCrossOriginNoNoopener ||
		!entries[0].Loud ||
		entries[0].Shapes[0] != "cross-origin:no-noopener" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "partner.example.net") {
		t.Fatalf("detail leaks host: %s", entries[0].Detail())
	}
}

func TestJavaScriptURLLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>window.open('javascript:run()');</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictJavaScriptURL ||
		!entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "run()") {
		t.Fatalf("detail leaks payload: %s", entries[0].Detail())
	}
}

func TestNoopenerQuietProtected(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>window.open("https://partner.example.net/x", "_blank", "noopener,noreferrer");</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictProtected ||
		entries[0].Loud ||
		entries[0].Shapes[0] != "cross-origin:noopener" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSameOriginQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>window.open("/reports/42", "_blank");`+
				`window.open("https://app.example.test/help");</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOrigin ||
		entries[0].Loud || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDynamicAndSameWindowQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			"<script>window.open(nextUrl, '_blank', 'noopener');"+
				"window.open('/logout', '_self');</script>"),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictDynamicURL]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictSameWindow]; !ok || e.Loud ||
		e.Shapes[0] != "target:_self" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	body := `<script>window.open("https://partner.example.net/x");</script>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard", body),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://app.example.test/dashboard", ResponseBody: body},
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictJavaScriptURL, VerdictCrossOriginNoNoopener,
		VerdictProtected, VerdictSameOrigin, VerdictSameWindow,
		VerdictDynamicURL, VerdictOtherScheme,
	} {
		e := Entry{Template: "/dashboard", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"cross-origin:no-noopener"}}
		if d := e.Detail(); !strings.Contains(d, "/dashboard") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/dash"); got != "/users/{id}/dash" {
		t.Fatalf("templateOf = %q", got)
	}
}
