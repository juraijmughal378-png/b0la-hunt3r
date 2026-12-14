package clipboardguard

import (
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

func TestWriteCookieSourceLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/share",
			`navigator.clipboard.writeText(document.cookie);`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictWriteSensitiveSource || !e.Loud || e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if len(e.Shapes) != 1 || e.Shapes[0] != "clipboard:writeText:cookie-source" {
		t.Fatalf("shapes = %v", e.Shapes)
	}
}

func TestWriteLocationSourceQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/share",
			`navigator.clipboard.writeText(location.href);`+
				`navigator.clipboard.writeText(window.location);`+
				`navigator.clipboard.writeText(location.toString());`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictWrite || e.Loud || e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	if len(e.Shapes) != 1 || e.Shapes[0] != "clipboard:writeText:location-source" {
		t.Fatalf("shapes = %v", e.Shapes)
	}
}

func TestReadAndPlainWriteQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/paste",
			`navigator.clipboard.readText().then(use);`+
				`navigator.clipboard.read();`+
				`navigator.clipboard.writeText(text);`+
				`navigator.clipboard.write(items);`),
	})
	by := verdicts(entries)
	if e := by[VerdictRead]; e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictWrite]; e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if _, ok := by[VerdictWriteSensitiveSource]; ok {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestExecCommandCopyQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/copy",
			`document.execCommand("copy");`+
				"document.execCommand('copy');"+
				`document.execCommand("paste");`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictExecCommandCopy || e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSensitiveSourceInNextStatementNotBlamed(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/share",
			`navigator.clipboard.writeText(text); const c = document.cookie;`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictWrite ||
		entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if got := templateOf("https://app.example.test/users/42/share"); got != "/users/{id}/share" {
		t.Fatalf("templateOf = %q", got)
	}
}
