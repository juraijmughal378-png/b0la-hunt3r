package sri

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

func TestCrossOriginScriptNoIntegrityLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<html><script src="https://cdn.example.net/lib.js"></script></html>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictScriptNoIntegrity || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries[0].Hosts) != 1 || entries[0].Hosts[0] != "cdn.example.net" {
		t.Fatalf("hosts = %v", entries[0].Hosts)
	}
}

func TestIntegrityObservedQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<script src="https://cdn.example.net/lib.js" integrity="sha384-AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v" crossorigin="anonymous"></script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictIntegrityObserved || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSameOriginScriptIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<script src="/static/app.js"></script><script src="https://app.example.test/x.js"></script>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestMixedContent(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<script src="http://cdn.example.net/lib.js"></script><img src="http://img.example.net/p.png">`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictMixedActive]; !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictMixedPassive]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// The http script is also cross-origin without SRI.
	if _, ok := by[VerdictScriptNoIntegrity]; !ok {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestStylesheetShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<link rel="stylesheet" href="https://cdn.example.net/a.css">` +
			`<link rel="icon" href="https://cdn.example.net/favicon.ico">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictStyleNoIntegrity || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestProtocolRelativeAndDataURI(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<script src="//cdn.example.net/lib.js"></script><img src="data:image/png;base64,AAAA">`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictScriptNoIntegrity {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "base64") {
		t.Fatalf("data URI leaked: %s", entries[0].Detail())
	}
}

func TestNonHTMLAndErrorPagesIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/items", ResponseBody: `{"id":1}`},
		{IdentityLabel: "alice", Method: "GET", Status: 500,
			URL: "https://app.example.test/error", ResponseBody: `<script src="https://cdn.example.net/x.js"></script>`},
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}
