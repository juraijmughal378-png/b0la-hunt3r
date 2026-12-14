package targetblank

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

func TestCrossOriginNoRelLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<a href="https://evil.example.test/x?y=SECRET" target="_blank">x</a>`+
				`<a href="https://other.example.test/" target="_blank" rel="nofollow">y</a>`),
	})
	e := verdicts(entries)[VerdictCrossOriginNoRel]
	if !e.Loud || e.Hits != 2 || len(e.Shapes) != 1 ||
		e.Shapes[0] != "cross-origin:no-rel" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(e.Detail(), "SECRET") ||
		strings.Contains(e.Detail(), "evil.example.test") {
		t.Fatalf("detail leaks href/host: %s", e.Detail())
	}
}

func TestSameOriginNoRelQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<a href="/help" target="_blank">help</a>`+
				`<a href="#top" target="_blank">top</a>`+
				`<a href="https://app.example.test/about" target="_blank">about</a>`),
	})
	e := verdicts(entries)[VerdictSameOriginNoRel]
	if e.Loud || e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestProtectedQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<a href="https://x.example.test/" target="_blank" rel="noopener">a</a>`+
				`<a href="https://x.example.test/" target="_blank" rel="noreferrer">b</a>`+
				`<a href="/local" target="_blank" rel="noopener noreferrer">c</a>`),
	})
	e := verdicts(entries)[VerdictProtected]
	if e.Loud || e.Hits != 3 || len(e.Shapes) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNonBlankIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<a href="https://x.example.test/">plain</a>`+
				`<a href="https://x.example.test/" target="_self">self</a>`+
				`<a href="https://x.example.test/" target="_parent">parent</a>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	body := `<a href="https://x.example.test/" target="_blank">x</a>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/users/42/home", body),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://app.example.test/users/43/home", ResponseBody: body},
	})
	e := verdicts(entries)[VerdictCrossOriginNoRel]
	if e.Hits != 2 || len(e.Identities) != 2 ||
		e.Template != "/users/{id}/home" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{VerdictCrossOriginNoRel,
		VerdictSameOriginNoRel, VerdictProtected} {
		en := Entry{Template: "/home", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"cross-origin:no-rel"}}
		if d := en.Detail(); !strings.Contains(d, "/home") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
}
