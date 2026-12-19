package jsonpguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-19: secret/email identity and method
// leakage, lookalike splitting, template credential pairs,
// sensitive plural routes, duplicate/bracket callback
// carriers, cross-host grouping, hand-built Detail scrub.

func TestH19IdentityLeakageAndSplitting(t *testing.T) {
	mk := func(id string) models.Exchange {
		ex := exchange("https://app.example.test/api/w?callback=cb1",
			"application/javascript", `cb1({})`)
		ex.IdentityLabel = id
		return ex
	}
	entries := Analyze([]models.Exchange{
		mk("alice"), mk("ａｌｉｃｅ"), mk("alice\u202e"), mk("аlice"),
		mk("ghp_0123456789abcdefghij"), mk("alice sk-live-0123456789ab"),
		mk("alice@example.test"), mk(strings.Repeat("x", 500)),
		mk("sk-live-aaaaaaaaaaaaaaaa"), mk("sk-live-bbbbbbbbbbbbbbbb"),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	detail := entries[0].Detail()
	for _, leak := range []string{"ghp_", "sk-live", "example.test",
		strings.Repeat("x", 200), "\u202e"} {
		if strings.Contains(detail, leak) {
			t.Fatalf("identity leak %q in %q", leak, detail)
		}
	}
	// alice spellings aggregate to one; the two distinct
	// secret labels stay distinct under redaction.
	alice := 0
	for _, id := range entries[0].Identities {
		if id == "alice" {
			alice++
		}
	}
	if alice != 1 || len(entries[0].Identities) != 7 {
		t.Fatalf("identities = %v", entries[0].Identities)
	}
}

func TestH19MethodLeakageAndFullwidth(t *testing.T) {
	mk := func(method string) models.Exchange {
		ex := exchange("https://app.example.test/api/w?callback=cb1",
			"application/javascript", `cb1({})`)
		ex.Method = method
		return ex
	}
	entries := Analyze([]models.Exchange{
		mk("GET"), mk("ＧＥＴ"), mk("Bearer sk-live-0123456789ab"),
		mk(strings.Repeat("M", 500)), mk("PROPFIND"),
	})
	byMethod := map[string]Entry{}
	for _, e := range entries {
		byMethod[e.Method] = e
		if strings.Contains(e.Detail(), "SK-LIVE") ||
			strings.Contains(e.Detail(), strings.Repeat("M", 100)) {
			t.Fatalf("method leak: %q", e.Detail())
		}
	}
	if byMethod["GET"].Hits != 2 {
		t.Fatalf("fullwidth GET split: %+v", entries)
	}
	if _, ok := byMethod["{redacted}"]; !ok {
		t.Fatalf("secret/long method not redacted: %+v", entries)
	}
	if _, ok := byMethod["PROPFIND"]; !ok {
		t.Fatalf("PROPFIND lost: %+v", entries)
	}
}

func TestH19TemplateCredentialSegments(t *testing.T) {
	for _, path := range []string{
		"/api/{sk-live-0123456789abcdef}",
		"/api/password=hunter2secretvalue",
		"/api/user:hunter2secretvalue",
		"/api/pro\u202ejects",
		"/api/" + strings.Repeat("y", 500),
	} {
		entries := Analyze([]models.Exchange{exchange(
			"https://app.example.test"+path+"?callback=cb1",
			"application/javascript", `cb1({})`)})
		if len(entries) != 1 {
			t.Fatalf("path %s entries = %+v", path, entries)
		}
		for _, leak := range []string{"sk-live", "hunter2secretvalue",
			"\u202e", strings.Repeat("y", 200)} {
			if strings.Contains(entries[0].Template, leak) ||
				strings.Contains(entries[0].Detail(), leak) {
				t.Fatalf("template leak %q: %q", leak, entries[0].Template)
			}
		}
	}
	for _, path := range []string{"/api/en:us", "/api/password-reset",
		"/api/{userId}"} {
		entries := Analyze([]models.Exchange{exchange(
			"https://app.example.test"+path+"?callback=cb1",
			"application/javascript", `cb1({})`)})
		if len(entries) != 1 || entries[0].Template != path {
			t.Fatalf("benign path %s template = %+v", path, entries)
		}
	}
}

func TestH19SensitivePluralAndLookalikeRoutes(t *testing.T) {
	for path, sensitive := range map[string]bool{
		"/api/orders": true, "/api/users": true,
		"/api/accounts": true, "/api/invoices": true,
		"/api/profiles": true, "/api/wallet": true,
		"/api/billing": true, "/api/ａdmin": true,
		"/api/orderly": false, "/api/accountant": false,
		"/api/widgets": false,
	} {
		entries := Analyze([]models.Exchange{exchange(
			"https://app.example.test"+path+"?callback=cb1",
			"application/json", `{"ok":true}`)})
		_, found := verdicts(entries)[VerdictCallbackSensitive]
		if found != sensitive {
			t.Fatalf("path %s sensitive=%v entries=%+v", path, sensitive, entries)
		}
	}
}

func TestH19DuplicateAndBracketCallbackCarriers(t *testing.T) {
	// Last-wins frameworks reflect the second value.
	entries := Analyze([]models.Exchange{exchange(
		"https://app.example.test/api/w?callback=first&callback=second",
		"text/plain", `second({"ok":true})`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackReflected {
		t.Fatalf("duplicate value entries = %+v", entries)
	}
	for _, rawURL := range []string{
		"https://app.example.test/api/w?callback[]=cb1",
		"https://app.example.test/api/w?data[callback]=cb1",
		"https://app.example.test/api/w?callback[0]=cb1",
	} {
		entries := Analyze([]models.Exchange{exchange(rawURL,
			"application/javascript", `cb1({})`)})
		if len(entries) != 1 ||
			entries[0].Verdict != VerdictCallbackJavaScript {
			t.Fatalf("url %s entries = %+v", rawURL, entries)
		}
	}
	// Lookalike names stay quiet.
	entries = Analyze([]models.Exchange{exchange(
		"https://app.example.test/api/w?callbackx[]=cb1",
		"application/javascript", `cb1({})`)})
	if len(entries) != 0 {
		t.Fatalf("lookalike entries = %+v", entries)
	}
}

func TestH19CrossHostGroupingAndDetailScrub(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("https://a.example.test/api/w?callback=cb1",
			"application/javascript", `cb1({})`),
		exchange("https://b.example.test/api/w?callback=cb1",
			"application/javascript", `cb1({})`),
		exchange("https://a.example.test:443/api/w?callback=cb1",
			"application/javascript", `cb1({})`),
	})
	if len(entries) != 2 {
		t.Fatalf("cross-host merged: %+v", entries)
	}
	hand := Entry{Template: "/api/password=hunter2secretvalue",
		Method:  "Bearer sk-live-0123456789ab",
		Verdict: VerdictCallbackJavaScript, Loud: true,
		Identities: []string{"ghp_0123456789abcdefghij"},
		Hits:       1, Statuses: []int{200},
		Params: []string{"callback"}}
	for _, leak := range []string{"hunter2secretvalue", "sk-live", "ghp_"} {
		if strings.Contains(hand.Detail(), leak) {
			t.Fatalf("hand-built Detail leak %q: %q", leak, hand.Detail())
		}
	}
}
