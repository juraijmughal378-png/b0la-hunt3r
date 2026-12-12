package frameguard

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

func TestCrossOriginUnsandboxedLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<iframe src="https://widget.example.net/embed"></iframe>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginUnsandboxed || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSandboxEscapeComboLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<iframe src="https://widget.example.net/embed" sandbox="allow-scripts allow-same-origin"></iframe>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSandboxEscapeCombo || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSandboxedQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<iframe src="https://widget.example.net/embed" sandbox="allow-scripts"></iframe>`),
		page(`<iframe src="https://widget.example.net/embed" sandbox></iframe>`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictSandboxed]; !ok || e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHTTPFrameAndSameOrigin(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<iframe src="http://widget.example.net/embed" sandbox="allow-scripts"></iframe>` +
			`<iframe src="/internal/panel"></iframe>`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictHTTPFrame]; !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictSameOrigin]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSrcdocAndEmptyIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<iframe srcdoc="<p>hi</p>"></iframe><iframe src=""></iframe>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailAndTemplate(t *testing.T) {
	for _, verdict := range []string{
		VerdictCrossOriginUnsandboxed, VerdictSandboxEscapeCombo,
		VerdictHTTPFrame, VerdictOpaqueSrc, VerdictSandboxed, VerdictSameOrigin,
	} {
		e := Entry{Template: "/dashboard", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Hosts: []string{"widget.example.net"}}
		if d := e.Detail(); !strings.Contains(d, "/dashboard") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42"); got != "/users/{id}" {
		t.Fatalf("templateOf = %q", got)
	}
}

// Panel review 2026-12-12 (Gemini): unsandboxed data:/
// blob: iframes are opaque-origin documents.
func TestOpaqueSrcLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<iframe src="data:text/html,%3Cp%3Ehi%3C/p%3E"></iframe>`),
		page(`<iframe src="blob:https://app.example.test/1234" sandbox="allow-scripts"></iframe>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOpaqueSrc || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}
