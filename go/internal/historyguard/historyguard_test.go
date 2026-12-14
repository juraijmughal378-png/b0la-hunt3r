package historyguard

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

func TestCrossOriginURLLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>history.pushState({}, "", "https://evil.example.test/login")</script>`),
		page("https://app.example.test/dashboard",
			`<script>window.history.replaceState({}, "", "//evil.example.test/login")</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginURL ||
		!entries[0].Loud || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	// The foreign host is never recorded.
	if strings.Contains(entries[0].Detail(), "evil") {
		t.Fatalf("detail leaks host: %s", entries[0].Detail())
	}
}

func TestJavascriptURLLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>history.pushState({}, "", "javascript:alert(1)")</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictJavascriptURL ||
		!entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "alert") {
		t.Fatalf("detail leaks URL: %s", entries[0].Detail())
	}
}

func TestSameOriginQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>history.pushState({tab: 2}, "", "/dashboard/settings");`+
				`history.replaceState({}, "", "https://app.example.test/dashboard");`+
				`history.pushState({}, "", "?tab=3")</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginURL ||
		entries[0].Loud || entries[0].Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSensitiveStateKeyQuietCategoryOnly(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>history.pushState({access_token: "sample-token-value", tab: 2}, "", "/dashboard")</script>`),
	})
	by := verdicts(entries)
	e, ok := by[VerdictSensitiveStateKey]
	if !ok || e.Loud || len(e.Shapes) != 1 ||
		e.Shapes[0] != "pushState:state-key:token" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Detail(), "sample-token-value") ||
			strings.Contains(entry.Detail(), "access_token") {
			t.Fatalf("detail leaks state: %s", entry.Detail())
		}
	}
}

func TestDynamicAndNoURLQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>history.pushState({}, "", nextUrl);`+
				`history.replaceState({tab: 1}, "");`+
				"history.pushState({}, \"\", `/dashboard/${id}`)</script>"),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictDynamicURL]; !ok || e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictNoURL]; !ok || e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/dashboard",
			`<script>history.pushState({}, "", "https://evil.example.test/")</script>`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/dashboard",
			ResponseBody: `<script>history.pushState({}, "", "https://evil.example.test/")</script>`},
	})
	if e := verdicts(entries)[VerdictCrossOriginURL]; e.Hits != 2 ||
		len(e.Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictCrossOriginURL, VerdictJavascriptURL,
		VerdictForeignSchemeURL, VerdictSameOriginURL,
		VerdictDynamicURL, VerdictNoURL, VerdictSensitiveStateKey,
	} {
		e := Entry{Template: "/dashboard", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"pushState:cross-origin:absolute"}}
		if d := e.Detail(); !strings.Contains(d, "/dashboard") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/dashboard"); got != "/users/{id}/dashboard" {
		t.Fatalf("templateOf = %q", got)
	}
}
