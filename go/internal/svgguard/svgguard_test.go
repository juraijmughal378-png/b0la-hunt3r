package svgguard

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

func TestScriptInInlineSVGLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/avatar",
			`<svg viewBox="0 0 1 1"><script>secretcode()</script><circle r="1"/></svg>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictScriptInSVG ||
		!entries[0].Loud || entries[0].Shapes[0] != "inline:script" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "secretcode") {
		t.Fatalf("detail leaks script body: %s", entries[0].Detail())
	}
}

func TestEventHandlerInServedSVGLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/uploads/pic.svg",
			`<svg xmlns="http://www.w3.org/2000/svg" onload="secretcode()">`+
				`<circle r="1" onclick="x()"/></svg>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictEventHandler ||
		!entries[0].Loud || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	want := "served:event-handler:onclick,served:event-handler:onload"
	if strings.Join(entries[0].Shapes, ",") != want {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
}

func TestJavaScriptHrefLoudIncludingObfuscated(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/icon.svg",
			`<svg><a xlink:href="javascript:secretcode()"><text>x</text></a>`+
				`<a href=" java&#115;cript:secretcode()"><text>y</text></a>`+
				`<a href="https://app.example.test/ok"><text>z</text></a></svg>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictJavaScriptHref ||
		!entries[0].Loud || entries[0].Hits != 2 ||
		entries[0].Shapes[0] != "served:javascript-href" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "secretcode") {
		t.Fatalf("detail leaks href value: %s", entries[0].Detail())
	}
}

func TestForeignObjectQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/diagram",
			`<svg><foreignObject width="100"><div>hi</div></foreignObject></svg>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictForeignObject ||
		entries[0].Loud || entries[0].Shapes[0] != "inline:foreign-object" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCleanSVGQuietAndHTMLScriptIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/logo",
			`<script>pageScript()</script>`+
				`<svg viewBox="0 0 1 1"><rect width="1" height="1"/></svg>`+
				`<p onclick="x()">not svg</p>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCleanSVG ||
		entries[0].Loud || entries[0].Hits != 1 ||
		entries[0].Shapes[0] != "inline:clean" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/icon.svg", `<svg><circle r="1"/></svg>`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/icon.svg",
			ResponseBody: `<svg><circle r="1"/></svg>`},
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictScriptInSVG, VerdictEventHandler,
		VerdictJavaScriptHref, VerdictForeignObject, VerdictCleanSVG,
	} {
		e := Entry{Template: "/icon.svg", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"served:clean"}}
		if d := e.Detail(); !strings.Contains(d, "/icon.svg") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/icon.svg"); got != "/users/{id}/icon.svg" {
		t.Fatalf("templateOf = %q", got)
	}
}
