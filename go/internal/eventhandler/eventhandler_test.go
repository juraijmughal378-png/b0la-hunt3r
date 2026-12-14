package eventhandler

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

func TestInlineHandlersQuietInventory(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<button onclick="save()">Save</button>`+
				`<input onchange="check()" onfocus="hint()">`+
				`<button onclick="save()">Again</button>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictInlineHandlers ||
		entries[0].Loud || entries[0].Hits != 4 {
		t.Fatalf("entries = %+v", entries)
	}
	want := "onchange:inline,onclick:inline,onfocus:inline"
	if strings.Join(entries[0].Shapes, ",") != want {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
}

func TestDangerousHandlersLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<button onclick="eval(secretcode)">a</button>`+
				`<form onsubmit="document.write(secretcode)">b</form>`+
				`<a href="#" onclick="location.href=secretcode">c</a>`+
				`<button onclick="window.location.assign(secretcode)">d</button>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictDangerousHandler ||
		!entries[0].Loud || entries[0].Hits != 4 {
		t.Fatalf("entries = %+v", entries)
	}
	want := "onclick:dangerous:eval,onclick:dangerous:location," +
		"onsubmit:dangerous:document-write"
	if strings.Join(entries[0].Shapes, ",") != want {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
	if strings.Contains(entries[0].Detail(), "secretcode") {
		t.Fatalf("detail leaks handler body: %s", entries[0].Detail())
	}
}

func TestNoHandlersNoEntry(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<button id="save">Save</button><script>el.onclick = save;</script>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestLookalikesAndSVGHandlersIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<div data-onclick="x()" once="y()" onbanana="z()"></div>`+
				`<svg onload="x()"><circle onclick="y()"/></svg>`+
				`<p>text onclick="notatag()"</p>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestLocationComparisonIsNotAssignment(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<button onclick="if (location.href == home) save()">x</button>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictInlineHandlers {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home", `<button onclick="save()">x</button>`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/home",
			ResponseBody: `<button onclick="save()">x</button>`},
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictDangerousHandler, VerdictInlineHandlers,
	} {
		e := Entry{Template: "/home", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"onclick:inline"}}
		if d := e.Detail(); !strings.Contains(d, "/home") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/home"); got != "/users/{id}/home" {
		t.Fatalf("templateOf = %q", got)
	}
}
