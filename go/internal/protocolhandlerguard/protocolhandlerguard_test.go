package protocolhandlerguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200, URL: url, ResponseBody: body}
}

func TestAnalyzeVerdicts(t *testing.T) {
	cases := []struct {
		name, url, body, verdict string
		loud                     bool
	}{
		{"register", "https://app.example.test/x", `<script>navigator.registerProtocolHandler('web+demo','https://app.example.test/h?u=%s')</script>`, "protocolhandlerguard_register", false},
		{"unregister", "https://app.example.test/x", `<script>navigator.unregisterProtocolHandler('web+demo','https://app.example.test/h?u=%s')</script>`, "protocolhandlerguard_unregister", false},
		{"insecure", "http://app.example.test/x", `<script>navigator.registerProtocolHandler('web+demo','https://app.example.test/h?u=%s')</script>`, "protocolhandlerguard_insecure_context", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Analyze([]models.Exchange{ex(c.url, c.body)})
			found := false
			for _, e := range got {
				if e.Verdict == c.verdict {
					found = true
					if e.Loud != c.loud {
						t.Errorf("loud=%v want %v", e.Loud, c.loud)
					}
					if !strings.Contains(e.Detail(), e.Verdict[:0]+e.Template) {
						t.Errorf("detail missing template: %s", e.Detail())
					}
				}
			}
			if !found {
				t.Errorf("verdict %s not in %+v", c.verdict, got)
			}
		})
	}
}

func TestAnalyzeSkips(t *testing.T) {
	body := `<script>navigator.registerProtocolHandler('web+demo','https://app.example.test/h?u=%s')</script>`
	if got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: 500, URL: "https://app.example.test/x", ResponseBody: body}}); len(got) != 0 {
		t.Errorf("non-2xx scanned: %+v", got)
	}
	if got := Analyze([]models.Exchange{ex("https://app.example.test/x", "<p>hello</p>")}); len(got) != 0 {
		t.Errorf("clean body flagged: %+v", got)
	}
	if got := Analyze([]models.Exchange{ex("://bad", body)}); len(got) != 0 {
		t.Errorf("bad url flagged: %+v", got)
	}
	// Loopback http is a secure context: quiet, not loud.
	got := Analyze([]models.Exchange{ex("http://localhost:3000/x", body)})
	for _, e := range got {
		if e.Loud {
			t.Errorf("loopback marked loud: %+v", e)
		}
	}
}

func TestAggregationAndTemplate(t *testing.T) {
	body := `<script>navigator.registerProtocolHandler('web+demo','https://app.example.test/h?u=%s')</script>`
	got := Analyze([]models.Exchange{
		ex("https://app.example.test/items/12345;jsessionid=abc", body),
		{IdentityLabel: "bob", Method: "post", Status: 201, URL: "https://app.example.test/items/67890", ResponseBody: body},
	})
	if len(got) == 0 {
		t.Fatal("no entries")
	}
	for _, e := range got {
		if e.Template != "/items/{id}" {
			t.Errorf("template=%s", e.Template)
		}
		if len(e.Shapes) == 0 || len(e.Identities) == 0 || len(e.Statuses) == 0 {
			t.Errorf("empty aggregation: %+v", e)
		}
	}
}

func TestDetailInsecureAndQuiet(t *testing.T) {
	loud := Entry{Template: "/x", Method: "GET", Verdict: VerdictInsecureContext, Loud: true, Identities: []string{"alice"}, Hits: 2, Statuses: []int{200}, Shapes: []string{"s"}}
	if !strings.Contains(loud.Detail(), "plain http") {
		t.Errorf("loud detail: %s", loud.Detail())
	}
	quiet := Entry{Template: "/x", Method: "GET", Verdict: "other", Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}, Shapes: []string{"s"}}
	if !strings.Contains(quiet.Detail(), "signal only") {
		t.Errorf("quiet detail: %s", quiet.Detail())
	}
}
