package cspguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 40: meta policies a browser would not
// honour (raw-text/template/quoted-attribute/non-HTML
// shapes) must not suppress missing-CSP or invent unsafe
// shapes; identity/method/template padding must not split
// aggregation or inject detail lines.

func w40HTML(body string) []Entry {
	return Analyze([]models.Exchange{htmlPage([]models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html"},
	}, body)})
}

func TestWave40NonExecutableMetaQuiet(t *testing.T) {
	meta := `<meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'">`
	for name, body := range map[string]string{
		"script string": `<html><head><script>var s="` + meta + `";</script></head></html>`,
		"style":         `<html><head><style>/*` + meta + `*/</style></head></html>`,
		"textarea":      `<html><body><textarea>` + meta + `</textarea></body></html>`,
		"title":         `<html><head><title>` + meta + `</title></head></html>`,
		"template":      `<html><head><template>` + meta + `</template></head></html>`,
		"noscript":      `<html><head><noscript>` + meta + `</noscript></head></html>`,
		"quoted attr":   `<html><body><div title="` + meta + `">x</div></body></html>`,
		"plaintext":     `<html><body><plaintext>` + meta,
		"svg":           `<html><body><svg>` + meta + `</svg></body></html>`,
		"xmp":           `<html><body><xmp>` + meta + `</xmp></body></html>`,
	} {
		entries := w40HTML(body)
		if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML {
			t.Fatalf("%s entries = %+v, want missing-on-html only", name, entries)
		}
	}
	// A real meta after inert shapes still counts.
	entries := w40HTML(`<html><head><template><p>x</p></template>` +
		`<script>var s="x";</script>` + meta + `</head></html>`)
	if _, ok := verdicts(entries)[VerdictScriptUnsafeInline]; !ok {
		t.Fatalf("real meta after inert shapes missed: %+v", entries)
	}
	// Meta markup inside a JSON body is data, not a policy.
	entries = Analyze([]models.Exchange{htmlPage([]models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "application/json"},
	}, `{"page":"`+strings.ReplaceAll(meta, `"`, `\"`)+`"}`)})
	if len(entries) != 0 {
		t.Fatalf("meta in JSON entries = %+v, want none", entries)
	}
}

func TestWave40MetaAttrSpellings(t *testing.T) {
	// Slash-separated and unquoted attributes are real HTML.
	entries := w40HTML(`<html><head><meta/http-equiv=content-security-policy content="script-src 'unsafe-eval'"></head></html>`)
	if _, ok := verdicts(entries)[VerdictScriptUnsafeEval]; !ok {
		t.Fatalf("slash attr entries = %+v", entries)
	}
	// Duplicate http-equiv: first wins, so a refresh first
	// means the CSP spelling second is not the pragma.
	entries = w40HTML(`<html><head><meta http-equiv="refresh" http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'"></head></html>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML {
		t.Fatalf("duplicate http-equiv entries = %+v", entries)
	}
	// Comment opener inside a quoted attribute must not
	// swallow the real meta after it.
	entries = w40HTML(`<html><head><div title="<!--"></div>` +
		`<meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'"></head></html>`)
	if _, ok := verdicts(entries)[VerdictScriptUnsafeInline]; !ok {
		t.Fatalf("comment-in-attr entries = %+v", entries)
	}
}

func TestWave40IdentityMethodTemplatePadding(t *testing.T) {
	mk := func(id, method, rawURL string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, Status: 200,
			URL: rawURL, ResponseBody: `<html></html>`,
			ResponseHeaders: []models.HeaderRecord{
				{Name: "content-type", Present: true, Value: "text/html"}}}
	}
	entries := Analyze([]models.Exchange{
		mk(" alice ", " get ", "https://app.example.test/dash%0AFAKE"),
		mk("alice\nFAKE loud line", "G\x00ET", "https://app.example.test/dash%0AFAKE"),
		mk("", "GET", "https://app.example.test/dash%0AFAKE"),
	})
	if len(entries) != 1 || entries[0].Hits != 3 || entries[0].Method != "GET" {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "\n") ||
		strings.Contains(entries[0].Template, "\n") {
		t.Fatalf("detail/template injection: %q %q",
			entries[0].Detail(), entries[0].Template)
	}
	for _, id := range entries[0].Identities {
		if id != strings.TrimSpace(id) || id == "" {
			t.Fatalf("identity not normalised: %q", entries[0].Identities)
		}
	}
}

func TestWave40HugeMalformedDeterminism(t *testing.T) {
	for _, body := range []string{"", "<meta", "\x00\xff<html>",
		strings.Repeat("<meta ", 50000),
		strings.Repeat("<!---->", 30000) + `<html></html>`} {
		_ = w40HTML(body) // must not panic or hang
	}
	// Real meta after many comments still flags; the nonce
	// in its content never reaches Detail.
	body := `<html><head>` + strings.Repeat("<!--x-->", 20000) +
		`<meta http-equiv="Content-Security-Policy" content="script-src 'nonce-SECRETNONCE123' 'unsafe-inline'; object-src 'none'; base-uri 'self'"></head></html>`
	entries := w40HTML(body)
	by := verdicts(entries)
	if _, ok := by[VerdictMetaOnly]; !ok {
		t.Fatalf("meta after comments entries = %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "SECRETNONCE123") {
			t.Fatalf("nonce leaked: %s", e.Detail())
		}
	}
	again := w40HTML(body)
	if len(entries) != len(again) {
		t.Fatalf("non-deterministic: %+v vs %+v", entries, again)
	}
	for i := range entries {
		if entries[i].Detail() != again[i].Detail() {
			t.Fatalf("non-deterministic detail at %d", i)
		}
	}
}

func TestWave40LookalikesQuiet(t *testing.T) {
	for name, body := range map[string]string{
		"metadata tag":  `<html><head><metadata http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'"></metadata></head></html>`,
		"meta-refresh":  `<html><head><meta http-equiv="refresh" content="0;url=/x"></head></html>`,
		"csp-ish equiv": `<html><head><meta http-equiv="content-security-policy-report-only" content="script-src 'unsafe-inline'"></head></html>`,
	} {
		entries := w40HTML(body)
		if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML {
			t.Fatalf("%s entries = %+v, want missing only", name, entries)
		}
	}
}
