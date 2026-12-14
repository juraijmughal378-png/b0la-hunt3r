package pingguard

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

func TestPingVerdicts(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<a href="/x" ping="/track">same</a>`+
				`<a href="/y" ping="https://analytics.example.test/p">cross</a>`+
				`<a href="/z" ping="http://app.example.test/track">downgrade</a>`+
				`<a href="/w" ping="javascript:alert(1)">bad</a>`+
				`<a href="/v">no ping</a>`),
	})
	by := verdicts(entries)
	for verdict, loud := range map[string]bool{
		VerdictSameOriginPing:  false,
		VerdictCrossOriginPing: false,
		VerdictPingDowngrade:   true,
		VerdictPingBadScheme:   true,
	} {
		e, ok := by[verdict]
		if !ok || e.Loud != loud || e.Hits != 1 {
			t.Fatalf("%s: entries = %+v", verdict, entries)
		}
		if strings.Contains(e.Detail(), "analytics.example") ||
			strings.Contains(e.Detail(), "alert") {
			t.Fatalf("detail leaks: %s", e.Detail())
		}
	}
}

func TestMultiTargetPing(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<a href="/x" ping="https://a.example.test/p https://b.example.test/p /local">x</a>`),
	})
	by := verdicts(entries)
	e, ok := by[VerdictMultiTargetPing]
	if !ok || e.Loud || e.Hits != 1 || e.Shapes[0] != "origins=3" {
		t.Fatalf("entries = %+v", entries)
	}
	if by[VerdictCrossOriginPing].Hits != 2 ||
		by[VerdictSameOriginPing].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAreaPingAndProtocolRelative(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<area href="/x" ping="//analytics.example.test/p">`+
				`<a href="/y" ping="//app.example.test/track">same host</a>`),
	})
	by := verdicts(entries)
	if by[VerdictCrossOriginPing].Hits != 1 ||
		by[VerdictSameOriginPing].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home", `<a href="/x" ping="/t">x</a>`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/home",
			ResponseBody: `<a href="/x" ping="/t">x</a>`},
	})
	if e := verdicts(entries)[VerdictSameOriginPing]; e.Hits != 2 ||
		len(e.Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictPingDowngrade, VerdictPingBadScheme,
		VerdictCrossOriginPing, VerdictMultiTargetPing,
		VerdictSameOriginPing,
	} {
		e := Entry{Template: "/home", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"target:same-origin"}}
		if d := e.Detail(); !strings.Contains(d, "/home") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/home"); got != "/users/{id}/home" {
		t.Fatalf("templateOf = %q", got)
	}
}
