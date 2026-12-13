package postmessageguard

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

func page(body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://app.example.test/dashboard", ResponseBody: body}
}

func TestListenerNoOriginCheckLoud(t *testing.T) {
	for _, body := range []string{
		`<script>window.addEventListener('message', function(e){ el.innerHTML = e.data; });</script>`,
		`<script>window.addEventListener("message", handler);</script>`,
		`<script>window.onmessage = function(e){ act(e.data); };</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictListenerNoOriginCheck || !entries[0].Loud {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
}

func TestListenerWithOriginCheckQuiet(t *testing.T) {
	for _, body := range []string{
		`<script>addEventListener('message', e => { if (e.origin !== 'https://ok.example.test') return; });</script>`,
		`<script>addEventListener('message', e => { if (!allowedOrigins.includes(e.origin)) return; });</script>`,
		`<script>window.onmessage = e => { if (trustedOrigin === e.origin) act(e.data); };</script>`,
		`<script>addEventListener('message', e => { if (e.origin.includes('example.test')) act(); });</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictListenerWithOriginCheck || entries[0].Loud {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
}

func TestWildcardTargetLoud(t *testing.T) {
	for _, body := range []string{
		`<script>parent.postMessage(state, '*');</script>`,
		`<script>win.postMessage(JSON.stringify(state), "*");</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictWildcardTarget || !entries[0].Loud {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
}

func TestExplicitTargetQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<script>parent.postMessage(state, 'https://parent.example.test');</script>`),
		page(`<script>win.postMessage(state, "https://parent.example.test");</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictExplicitTarget ||
		entries[0].Loud || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries[0].Shapes) != 1 ||
		entries[0].Shapes[0] != "explicit-target:parent.example.test" {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
}

func TestAggregationSortAndNon2xx(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<script>addEventListener('message', h); parent.postMessage(s, '*');</script>`),
		{IdentityLabel: "bob", Method: "GET", Status: 500,
			URL:          "https://app.example.test/dashboard",
			ResponseBody: `<script>addEventListener('message', h);</script>`},
		page(`<p>nothing here</p>`),
	})
	if len(entries) != 2 || !entries[0].Loud || !entries[1].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	by := verdicts(entries)
	if by[VerdictListenerNoOriginCheck].Hits != 1 || by[VerdictWildcardTarget].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailAndTemplate(t *testing.T) {
	for _, verdict := range []string{
		VerdictListenerNoOriginCheck, VerdictWildcardTarget,
		VerdictListenerWithOriginCheck, VerdictExplicitTarget,
	} {
		e := Entry{Template: "/dashboard", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"listener"}}
		d := e.Detail()
		if !strings.Contains(d, "/dashboard") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
		loud := verdict == VerdictListenerNoOriginCheck || verdict == VerdictWildcardTarget
		if loud && (!strings.Contains(d, "signal only") || !strings.Contains(d, "fix")) {
			t.Fatalf("%s loud detail lacks signal/fix wording: %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42"); got != "/users/{id}" {
		t.Fatalf("templateOf = %q", got)
	}
	if got := templateOf("://bad"); got != "/" {
		t.Fatalf("templateOf bad = %q", got)
	}
}
