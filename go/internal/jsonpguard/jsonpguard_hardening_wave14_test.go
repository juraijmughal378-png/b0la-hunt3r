package jsonpguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave14 AK: reflection shapes a JS engine really calls —
// parenthesised, optional-call, window-qualified and
// bracket-member spellings of the callback.
func TestWave14ReflectionCallShapes(t *testing.T) {
	yes := []struct{ url, body string }{
		{"https://app.example.test/api/w?callback=cb1", `(cb1)({"ok":true})`},
		{"https://app.example.test/api/w?callback=cb1", `(( cb1 ))({"ok":true})`},
		{"https://app.example.test/api/w?callback=cb1", `cb1?.({"ok":true})`},
		{"https://app.example.test/api/w?callback=cb1", `(cb1)?.({"ok":true})`},
		{"https://app.example.test/api/w?callback=cb1", `window.cb1({"ok":true})`},
		{"https://app.example.test/api/w?callback=cb1", `globalThis["cb1"]({"ok":true})`},
		{"https://app.example.test/api/w?callback=app.cb1", `window.app.cb1({"ok":true})`},
		{"https://app.example.test/api/w?callback=app.cb1", `app['cb1']({"ok":true})`},
		{"https://app.example.test/api/w?callback=cb1", "// guard\rcb1({\"ok\":true})"},
		{"https://app.example.test/api/w?callback=cb1", "// guard\u2028cb1({\"ok\":true})"},
		{"https://app.example.test/api/w?callback=cb1", "<!-- guard\ncb1({\"ok\":true})"},
		// Decomposed combining mark is a valid JS
		// identifier continuation (cafe + U+0301).
		{"https://app.example.test/api/w?callback=cafe\u0301", "cafe\u0301({\"ok\":true})"},
	}
	for _, tc := range yes {
		entries := Analyze([]models.Exchange{
			exchange(tc.url, "text/plain", tc.body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictCallbackReflected {
			t.Fatalf("body %q entries = %+v, want reflected", tc.body, entries)
		}
	}
	no := []struct{ url, body string }{
		{"https://app.example.test/api/w?callback=cb1", `foo.cb1({"ok":true})`},
		{"https://app.example.test/api/w?callback=cb1", `window.foo.cb1({"ok":true})`},
		{"https://app.example.test/api/w?callback=cb1", `(cb1;({"ok":true})`},
		// A keyword reflected is an operator expression,
		// not a callback call.
		{"https://app.example.test/api/w?callback=typeof", `typeof({"ok":true})`},
		{"https://app.example.test/api/w?callback=void", `void({"ok":true})`},
	}
	for _, tc := range no {
		entries := Analyze([]models.Exchange{
			exchange(tc.url, "text/plain", tc.body)})
		if len(entries) != 0 {
			t.Fatalf("body %q entries = %+v, want none", tc.body, entries)
		}
	}
}

// Wave14 AK: legacy JS / XHTML / x-json content types judge
// by what browsers do with them; sensitive plurals for
// customer/member/session routes co-fire.
func TestWave14ContentTypesAndSensitive(t *testing.T) {
	for ct, verdict := range map[string]string{
		"text/x-ecmascript":        VerdictCallbackJavaScript,
		"application/x-ecmascript": VerdictCallbackJavaScript,
		"text/jscript":             VerdictCallbackJavaScript,
		"application/xhtml+xml":    VerdictCallbackHTML,
		"application/x-json":       VerdictCallbackJSON,
		"text/x-json":              VerdictCallbackJSON,
	} {
		entries := Analyze([]models.Exchange{exchange(
			"https://app.example.test/api/w?callback=cb1", ct, `{"ok":true}`)})
		if len(entries) != 1 || entries[0].Verdict != verdict {
			t.Fatalf("ct %s entries = %+v, want %s", ct, entries, verdict)
		}
	}
	for path, sensitive := range map[string]bool{
		"/api/customers": true, "/api/customer": true,
		"/api/members": true, "/api/sessions": true,
		"/api/wallets": true, "/api/admins": true,
		"/api/customise": false, "/api/membership": false,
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

// Wave14 AK: hand-built Detail dedups identities/params.
func TestWave14DetailDedup(t *testing.T) {
	hand := Entry{Template: "/api/w", Method: "GET",
		Verdict: VerdictCallbackJavaScript, Loud: true,
		Identities: []string{"alice", "alice"},
		Hits:       1, Statuses: []int{200},
		Params: []string{"callback", "CALLBACK"}}
	if d := hand.Detail(); strings.Count(d, "alice") != 1 ||
		strings.Count(d, "(callback)") != 1 {
		t.Fatalf("duplicate detail fields: %q", d)
	}
}
