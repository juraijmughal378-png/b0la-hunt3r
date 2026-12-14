package iframesandbox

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

func TestCrossOriginUnsandboxedLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<iframe src="https://widget.example.test/embed?k=SECRET"></iframe>`),
	})
	e := verdicts(entries)[VerdictCrossOriginUnsandboxed]
	if !e.Loud || e.Hits != 1 || e.Shapes[0] != "cross-origin:no-sandbox" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(e.Detail(), "SECRET") ||
		strings.Contains(e.Detail(), "widget.example.test") {
		t.Fatalf("detail leaks src/host: %s", e.Detail())
	}
}

func TestEscapeComboLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<iframe src="https://widget.example.test/" sandbox="allow-scripts allow-same-origin"></iframe>`+
				`<iframe srcdoc="<p>hi</p>" sandbox="allow-same-origin allow-scripts allow-forms"></iframe>`),
	})
	e := verdicts(entries)[VerdictEscapeCombo]
	if !e.Loud || e.Hits != 2 || len(e.Shapes) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSandboxedAndSrcdocQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<iframe src="https://widget.example.test/" sandbox="allow-scripts"></iframe>`+
				`<iframe src="https://widget.example.test/" sandbox></iframe>`+
				`<iframe srcdoc="<p>SECRET-CONTENT</p>"></iframe>`+
				`<iframe srcdoc="plain" sandbox=""></iframe>`),
	})
	by := verdicts(entries)
	if e := by[VerdictSandboxed]; e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	e := by[VerdictSrcdoc]
	if e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(e.Detail(), "SECRET-CONTENT") {
		t.Fatalf("detail leaks srcdoc: %s", e.Detail())
	}
}

func TestSameOriginAndOpaque(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home",
			`<iframe src="/local-frame"></iframe>`+
				`<iframe src="data:text/html,<p>x</p>"></iframe>`+
				`<iframe src="blob:https://app.example.test/1" sandbox="allow-scripts"></iframe>`),
	})
	by := verdicts(entries)
	if e := by[VerdictSameOriginUnsandboxed]; e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictOpaqueUnsandboxed]; !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictSandboxed]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	body := `<iframe src="https://widget.example.test/"></iframe>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/users/42/home", body),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://app.example.test/users/43/home", ResponseBody: body},
	})
	e := verdicts(entries)[VerdictCrossOriginUnsandboxed]
	if e.Hits != 2 || len(e.Identities) != 2 ||
		e.Template != "/users/{id}/home" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{VerdictCrossOriginUnsandboxed,
		VerdictEscapeCombo, VerdictOpaqueUnsandboxed, VerdictSandboxed,
		VerdictSrcdoc, VerdictSameOriginUnsandboxed} {
		en := Entry{Template: "/home", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"cross-origin:no-sandbox"}}
		if d := en.Detail(); !strings.Contains(d, "/home") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
}
