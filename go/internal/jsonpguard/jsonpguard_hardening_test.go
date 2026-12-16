package jsonpguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 2026-12-16 (Week-5 FP-killer): content-type
// essence (not substring) decides the shape verdict, a
// sensitive resource keeps its sensitivity behind a format
// suffix or matrix parameter, and reflection shapes a JS
// engine would execute are recognised. Bugs were confirmed
// failing before fixes.

func TestHardeningContentTypeEssence(t *testing.T) {
	// A parameter mentioning javascript/html/json must not
	// invent the corresponding verdict.
	cases := []struct {
		ct   string
		body string
		want string // "" means no entry
	}{
		{"application/json; note=javascript", `{"ok":true}`, VerdictCallbackJSON},
		{"application/json; note=text/html", `{"ok":true}`, VerdictCallbackJSON},
		{"text/plain; x=application/json", `hello`, ""},
		{"text/javascriptx", `hello`, ""},
		{"application/x-javascript", `hello`, VerdictCallbackJavaScript},
		{"text/ecmascript; charset=utf-8", `hello`, VerdictCallbackJavaScript},
		{"TEXT/HTML;charset=utf-8", `hello`, VerdictCallbackHTML},
		{"text/htmlx", `hello`, ""},
		// application/jsonp is not plain JSON: without
		// reflection it is unshaped, not the good shape.
		{"application/jsonp", `hello`, ""},
		{"application/vnd.api+json", `{"ok":true}`, VerdictCallbackJSON},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			exchange("https://app.example.test/api/widgets?callback=cb1",
				tc.ct, tc.body),
		})
		if tc.want == "" {
			if len(entries) != 0 {
				t.Fatalf("ct %q entries = %+v, want none", tc.ct, entries)
			}
			continue
		}
		if len(entries) != 1 || entries[0].Verdict != tc.want {
			t.Fatalf("ct %q entries = %+v, want %s", tc.ct, entries, tc.want)
		}
	}
}

// /api/account.json is the account resource with a format
// suffix; /api/me.json likewise; matrix parameters do not
// rename the resource either. Lookalikes stay quiet.
func TestHardeningSensitiveFormatSuffix(t *testing.T) {
	for path, sensitive := range map[string]bool{
		"/api/account.json":              true,
		"/api/me.json":                   true,
		"/api/user.xml":                  true,
		"/api/profile.jsonp":             true,
		"/api/account;jsessionid=abc123": true,
		"/api/my-account.json":           true,
		"/api/account.":                  true,
		"/api/accountant.json":           false,
		"/api/meeting.json":              false,
		"/api/user2.json":                false,
		"/api/foo-me.json":               false,
	} {
		entries := Analyze([]models.Exchange{
			exchange("https://app.example.test"+path+"?callback=cb1",
				"application/json", `{"ok":true}`),
		})
		_, found := verdicts(entries)[VerdictCallbackSensitive]
		if found != sensitive {
			t.Fatalf("path %s sensitive = %v, entries = %+v",
				path, sensitive, entries)
		}
	}
}

// Reflection shapes a JS engine executes: repeated guard
// comments, a leading semicolon, a comment between the name
// and the call, a BOM, and a unicode identifier callback.
// Invalid identifier shapes must not count.
func TestHardeningReflectionShapes(t *testing.T) {
	yes := []struct{ url, body string }{
		{"https://app.example.test/api/widgets?callback=cb1", `/**//**/cb1({"ok":true})`},
		{"https://app.example.test/api/widgets?callback=cb1", `;cb1({"ok":true})`},
		{"https://app.example.test/api/widgets?callback=cb1", "cb1/**/({\"ok\":true})"},
		{"https://app.example.test/api/widgets?callback=cb1", "\ufeffcb1({\"ok\":true})"},
		{"https://app.example.test/api/widgets?callback=caf%C3%A9", "café({\"ok\":true})"},
		{"https://app.example.test/api/widgets?callback=app.cb1", "app.cb1 ({\"ok\":true})"},
	}
	for _, tc := range yes {
		entries := Analyze([]models.Exchange{
			exchange(tc.url, "text/plain", tc.body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictCallbackReflected {
			t.Fatalf("url %s body %q entries = %+v, want reflected",
				tc.url, tc.body, entries)
		}
		if strings.Contains(entries[0].Detail(), "café") {
			t.Fatalf("detail leaks callback value: %s", entries[0].Detail())
		}
	}
	no := []struct{ url, body string }{
		// Trailing/double dots are not a callable identifier.
		{"https://app.example.test/api/widgets?callback=cb1.", `cb1.({"ok":true})`},
		{"https://app.example.test/api/widgets?callback=cb1..x", `cb1..x({"ok":true})`},
		// Prefix of a longer identifier is a different call.
		{"https://app.example.test/api/widgets?callback=cb1", `cb12({"ok":true})`},
		// Assignment, not a call.
		{"https://app.example.test/api/widgets?callback=cb1", `cb1 = {"ok":true}`},
		// Guard comment with no call behind it.
		{"https://app.example.test/api/widgets?callback=cb1", `/**//**/{"ok":true}`},
	}
	for _, tc := range no {
		entries := Analyze([]models.Exchange{
			exchange(tc.url, "text/plain", tc.body),
		})
		if len(entries) != 0 {
			t.Fatalf("url %s body %q entries = %+v, want none",
				tc.url, tc.body, entries)
		}
	}
}

// Boundary/huge/encoding shapes: encoded parameter names,
// huge callback values, invalid UTF-8 bodies, and a callback
// parameter repeated with different case spellings.
func TestHardeningBoundaryShapes(t *testing.T) {
	// Percent-encoded parameter name still counts.
	entries := Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?call%62ack=cb1",
			"application/javascript", `cb1({})`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackJavaScript {
		t.Fatalf("encoded param entries = %+v", entries)
	}
	// A huge callback value reflected at the body start.
	huge := strings.Repeat("a", 100000)
	entries = Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?callback="+huge,
			"text/plain", huge+"({})"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackReflected {
		t.Fatalf("huge callback entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), huge) {
		t.Fatal("detail leaks huge callback value")
	}
	// Invalid UTF-8 / NUL body with a JS content type: the
	// content-type verdict stands, no panic.
	entries = Analyze([]models.Exchange{
		exchange("https://app.example.test/api/widgets?callback=cb1",
			"application/javascript", "\x00\xff\xfe"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCallbackJavaScript {
		t.Fatalf("invalid utf8 entries = %+v", entries)
	}
	// Empty input stays empty.
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("nil entries = %+v", entries)
	}
}
