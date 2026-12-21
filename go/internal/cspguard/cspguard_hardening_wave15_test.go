package cspguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave15 hardening: unparseable Content-Type essence,
// glued-ID template leakage, misnested inert contexts
// and foreign script-data.

func TestWave15UnparseableContentTypeEssence(t *testing.T) {
	meta := `<html><head><meta http-equiv="Content-Security-Policy" ` +
		`content="script-src 'unsafe-inline'"></head></html>`
	for _, ct := range []string{
		"; charset=utf-8", " ; ", ";", "\ufefftext/html",
		"text / html", "text/ html", "text/html/extra",
	} {
		ex := htmlPage([]models.HeaderRecord{
			{Name: "content-type", Present: true, Value: ct}}, meta)
		if _, ok := verdicts(Analyze([]models.Exchange{ex}))[VerdictScriptUnsafeInline]; !ok {
			t.Fatalf("ct %q: meta policy suppressed, entries = %+v",
				ct, Analyze([]models.Exchange{ex}))
		}
		ex = htmlPage([]models.HeaderRecord{
			{Name: "content-type", Present: true, Value: ct}},
			`<html></html>`)
		if _, ok := verdicts(Analyze([]models.Exchange{ex}))[VerdictMissingOnHTML]; !ok {
			t.Fatalf("ct %q: missing verdict suppressed, entries = %+v",
				ct, Analyze([]models.Exchange{ex}))
		}
	}
	// A parseable non-HTML essence still decides.
	for _, ct := range []string{"application/json", "text/htmlx",
		"application/json; note=text/html"} {
		ex := htmlPage([]models.HeaderRecord{
			{Name: "content-type", Present: true, Value: ct}}, meta)
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
			t.Fatalf("ct %q: entries = %+v, want none", ct, entries)
		}
	}
}

func TestWave15SniffPrologCommentInterleave(t *testing.T) {
	for _, body := range []string{
		"<?xml version=\"1.0\"?><!--c--><html></html>",
		"<!--a--><?xml version=\"1.0\"?><!--b--><head></head>",
	} {
		entries := Analyze([]models.Exchange{
			htmlPage([]models.HeaderRecord{}, body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML {
			t.Fatalf("body %q entries = %+v, want missing", body, entries)
		}
	}
}

func TestWave15GluedIDTemplateFolding(t *testing.T) {
	uuid := "550e8400-e29b-41d4-a716-446655440000"
	for rawURL, want := range map[string]string{
		"https://app.example.test/x=" + uuid:                    "/x={id}",
		"https://app.example.test/orders/42:" + uuid:            "/orders/{id}:{id}",
		"https://app.example.test/orders/item:" + uuid:          "/orders/item:{id}",
		"https://app.example.test/usr-" + uuid:                  "/usr-{id}",
		"https://app.example.test/doc_" + uuid:                  "/doc_{id}",
		"https://app.example.test/owner=alice@example.test":     "/owner={redacted}",
		"https://app.example.test/orders/42:alice@example.test": "/orders/{id}:{redacted}",
		// Ordinary route shape survives.
		"https://app.example.test/en:us":                       "/en:us",
		"https://app.example.test/orders/42:cancel":            "/orders/{id}:cancel",
		"https://app.example.test/password-reset-confirmation": "/password-reset-confirmation",
	} {
		entries := Analyze([]models.Exchange{
			h19Page("alice", "GET", rawURL)})
		if len(entries) != 1 || entries[0].Template != want {
			t.Fatalf("%s template = %+v, want %s", rawURL, entries, want)
		}
		if strings.Contains(entries[0].Detail(), uuid) ||
			strings.Contains(entries[0].Detail(), "alice@example.test") {
			t.Fatalf("%s detail leaks: %s", rawURL, entries[0].Detail())
		}
	}
}

func TestWave15MisnestedInertContexts(t *testing.T) {
	meta := `<meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'">`
	// Misnested closes pop to their match: the meta
	// after them is real.
	for name, body := range map[string]string{
		"template>svg": `<html><template><svg></template>` + meta + `</html>`,
		"svg>math":     `<html><svg><math></svg>` + meta + `</html>`,
		"math>svg":     `<html><math><svg></math>` + meta + `</html>`,
		"svg script self-closed": `<html><svg><script/></svg>` + meta +
			`</html>`,
	} {
		entries := w40HTML(body)
		if _, ok := verdicts(entries)[VerdictScriptUnsafeInline]; !ok {
			t.Fatalf("%s entries = %+v, want unsafe-inline", name, entries)
		}
	}
	// A "</svg>" spelled inside an SVG script is script
	// text: the meta after it is still inert, so the
	// page is missing a policy, not unsafe-inline.
	body := `<html><svg><script></svg>` + meta + `</script></svg></html>`
	entries := w40HTML(body)
	if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML {
		t.Fatalf("svg script text entries = %+v, want missing only", entries)
	}
}
