package cspguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-19: identity/method/template leakage
// and lookalike splitting (sibling-module sweep), abrupt
// comment closing, shapeless-header + meta, HTML sniffing.

func h19Page(id, method, rawURL string) models.Exchange {
	return models.Exchange{IdentityLabel: id, Method: method, Status: 200,
		URL: rawURL, ResponseBody: `<html></html>`,
		ResponseHeaders: []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/html"}}}
}

func TestH19IdentityLeakageAndSplitting(t *testing.T) {
	entries := Analyze([]models.Exchange{
		h19Page("alice", "GET", "https://app.example.test/dash"),
		h19Page("Alice", "GET", "https://app.example.test/dash"),
		h19Page("ａlice", "GET", "https://app.example.test/dash"),
		h19Page("alice\u200b", "GET", "https://app.example.test/dash"),
		h19Page("alice\u202e", "GET", "https://app.example.test/dash"),
		h19Page("аlice", "GET", "https://app.example.test/dash"), // Cyrillic а
		h19Page("\u200b\u202e", "GET", "https://app.example.test/dash"),
		h19Page("sk-live-FAKEFAKEFAKE1234", "GET", "https://app.example.test/dash"),
		h19Page("ghp_FAKEFAKEFAKEFAKE1234", "GET", "https://app.example.test/dash"),
		h19Page("alice@example.test", "GET", "https://app.example.test/dash"),
		h19Page(strings.Repeat("x", 500), "GET", "https://app.example.test/dash"),
	})
	if len(entries) != 1 || entries[0].Hits != 11 {
		t.Fatalf("entries = %+v", entries)
	}
	ids := entries[0].Identities
	// alice (folded) + 2 distinct secrets + email + long = 5;
	// invisible-only label mints none, distinct secrets
	// must not merge under one placeholder.
	if len(ids) != 5 {
		t.Fatalf("identities = %q, want 5", ids)
	}
	joined := strings.Join(ids, ",") + entries[0].Detail()
	for _, leak := range []string{"sk-live-FAKE", "ghp_FAKE", "alice@example.test",
		"\u200b", "\u202e", strings.Repeat("x", 200)} {
		if strings.Contains(joined, leak) {
			t.Fatalf("leak %q in %q", leak, joined)
		}
	}
}

func TestH19MethodLeakageAndLookalikes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		h19Page("alice", "GET", "https://app.example.test/dash"),
		h19Page("alice", "ＧＥＴ", "https://app.example.test/dash"),
		h19Page("alice", "G\u200bET", "https://app.example.test/dash"),
		h19Page("alice", "Bearer sk-live-FAKEFAKEFAKE1234", "https://app.example.test/dash"),
		h19Page("alice", strings.Repeat("M", 500), "https://app.example.test/dash"),
		h19Page("alice", "PROPFIND", "https://app.example.test/dash"),
	})
	byMethod := map[string]int{}
	for _, e := range entries {
		byMethod[e.Method] += e.Hits
		if strings.Contains(e.Detail(), "sk-live-FAKE") ||
			strings.Contains(e.Method, "FAKE") ||
			len([]rune(e.Method)) > 32 {
			t.Fatalf("method leak: %+v", e)
		}
	}
	if byMethod["GET"] != 3 || byMethod["PROPFIND"] != 1 ||
		byMethod["{redacted}"] != 2 {
		t.Fatalf("methods = %v entries %+v", byMethod, entries)
	}
}

func TestH19TemplateLeakageAndSplitting(t *testing.T) {
	for rawURL, want := range map[string]string{
		"https://app.example.test/{sk-live-FAKEFAKE1234}":      "/{redacted}",
		"https://app.example.test/password=FAKEsecretvalue":    "/password={redacted}",
		"https://app.example.test/user:FAKEsecretvalue":        "/{redacted}",
		"https://app.example.test/" + strings.Repeat("a", 500): "/{redacted}",
		"https://app.example.test/pro\u202ejects":              "/projects",
		"https://app.example.test/usr_41":                      "/usr_{id}",
		"https://app.example.test/doc-9":                       "/doc-{id}",
		"https://app.example.test/-42":                         "/{id}",
		"https://app.example.test/orders/42:cancel":            "/orders/{id}:cancel",
		"https://app.example.test/orders/42.json":              "/orders/{id}.json",
		"https://app.example.test/４２":                          "/{id}",
		`https://app.example.test\admin\users`:                 "/admin/users",
		"https://app.example.test/en:us":                       "/en:us",
		"https://app.example.test/password-reset":              "/password-reset",
		"https://app.example.test/{userId}":                    "/{userId}",
	} {
		entries := Analyze([]models.Exchange{h19Page("alice", "GET", rawURL)})
		if len(entries) != 1 || entries[0].Template != want {
			t.Fatalf("%s template = %+v, want %s", rawURL, entries, want)
		}
		if strings.Contains(entries[0].Detail(), "FAKE") {
			t.Fatalf("%s detail leaks: %s", rawURL, entries[0].Detail())
		}
	}
	// ID spellings of one route aggregate.
	entries := Analyze([]models.Exchange{
		h19Page("alice", "GET", "https://app.example.test/usr_41"),
		h19Page("alice", "GET", "https://app.example.test/usr_42"),
	})
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Fatalf("id aggregation = %+v", entries)
	}
}

func TestH19HandBuiltDetailScrubbed(t *testing.T) {
	e := Entry{Template: "/x/password=FAKEsecretvalue", Method: "Bearer sk-live-FAKEFAKE1234",
		Verdict: VerdictMissingOnHTML, Loud: true, Hits: 1,
		Identities: []string{"ghp_FAKEFAKEFAKE1234", "alice@example.test"},
		Statuses:   []int{200}}
	d := e.Detail()
	for _, leak := range []string{"FAKEsecretvalue", "sk-live-FAKE", "ghp_FAKE",
		"alice@example.test"} {
		if strings.Contains(d, leak) {
			t.Fatalf("hand-built detail leaks %q: %s", leak, d)
		}
	}
	// Ordinary entries render unchanged in shape.
	ok := Entry{Template: "/dash", Method: "GET", Verdict: VerdictMissingOnHTML,
		Hits: 2, Identities: []string{"alice"}, Statuses: []int{200}}
	if !strings.HasPrefix(ok.Detail(), "GET /dash serves HTML") {
		t.Fatalf("ordinary detail changed: %s", ok.Detail())
	}
}

func TestH19AbruptCommentAndSniffing(t *testing.T) {
	meta := `<meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'">`
	for name, body := range map[string]string{
		"abrupt <!-->":  `<html><head><!-->` + meta + `</head></html>`,
		"abrupt <!--->": `<html><head><!--->` + meta + `</head></html>`,
	} {
		entries := w40HTML(body)
		if _, ok := verdicts(entries)[VerdictScriptUnsafeInline]; !ok {
			t.Fatalf("%s entries = %+v, want unsafe-inline", name, entries)
		}
	}
	// HTML fragments browsers sniff as HTML, no content type.
	for _, body := range []string{
		`<head><title>x</title></head><body>hi</body>`,
		`<body>hi</body>`,
		"<?xml version=\"1.0\"?>\n<html><body>hi</body></html>",
	} {
		entries := Analyze([]models.Exchange{
			htmlPage([]models.HeaderRecord{}, body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML {
			t.Fatalf("body %q entries = %+v, want missing", body, entries)
		}
	}
}

func TestH19ShapelessHeaderWithMeta(t *testing.T) {
	// Header policy present, shape not captured, plus a
	// strong meta: the unknown header may set everything,
	// so claiming object/base/frame gaps from the empty
	// seed is a false positive; the meta's own gaps that
	// no header can be assumed to close... frame-ancestors
	// can be set by the header, so nothing is claimable
	// except presence. No verdicts at all is the honest
	// inventory (quality unjudgeable, presence known).
	body := `<html><head><meta http-equiv="Content-Security-Policy" ` +
		`content="script-src 'nonce-abc123' 'strict-dynamic'; object-src 'none'; base-uri 'self'"></head></html>`
	entries := Analyze([]models.Exchange{htmlPage([]models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html"},
		{Name: "content-security-policy", Present: true},
	}, body)})
	if len(entries) != 0 {
		t.Fatalf("shapeless header + strong meta entries = %+v, want none", entries)
	}
	// Shapeless header alone likewise claims no gaps.
	entries = Analyze([]models.Exchange{htmlPage([]models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html"},
		{Name: "content-security-policy", Present: true},
	}, `<html></html>`)})
	if len(entries) != 0 {
		t.Fatalf("shapeless header alone entries = %+v, want none", entries)
	}
}
