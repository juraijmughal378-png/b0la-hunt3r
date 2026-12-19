package sessionvalues

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 adversarial hardening: homoglyph field names,
// JSON-scalar bodies falling through to HTML/form handling,
// source-endpoint leakage, placeholder substitution,
// semicolon pair destruction, control-char values, HTML
// value/content attribute confusion, unbounded store growth.

// Lookalike spellings of session field names must match the
// plain spelling (other inventories fold these), while bare
// auth tokens stay identity material.
func TestH19HomoglyphFieldNames(t *testing.T) {
	for _, name := range []string{
		"сsrf_token", // Cyrillic small es
		"nоnce",      // Cyrillic small o
		"χsrf-token", // Greek chi for x
		"nönce",      // accented o
		"csrf_tοken", // Greek omicron
	} {
		if !IsSessionField(name) {
			t.Fatalf("IsSessionField(%q) = false, want true", name)
		}
	}
	// A value learned under a lookalike spelling refreshes
	// the plain spelling and vice versa.
	store := NewSessionValueStore()
	store.Observe(getExchange(`{"сsrf_token":"fresh"}`))
	if got := store.ValueOf("csrf_token"); got != "fresh" {
		t.Fatalf("ValueOf(csrf_token) = %q, want fresh", got)
	}
	for _, name := range []string{"token", "access_token", "author"} {
		if IsSessionField(name) {
			t.Fatalf("IsSessionField(%q) = true, want false", name)
		}
	}
}

// A JSON scalar body is JSON, not HTML or a form: a string
// body containing an <input> tag must not teach a value, and
// a JSON string request body must not be pair-rewritten.
func TestH19JSONScalarBodyNotHTMLOrForm(t *testing.T) {
	body := `"<input name=\"csrf_token\" value=\"planted\">"`
	if got := hard13Observe(body); len(got) != 0 {
		t.Fatalf("JSON string body taught %+v", got)
	}
	store := storeWithCSRF(t, "fresh-token")
	out := store.Substitute(models.Exchange{
		Method: "POST", URL: "https://app.example.test/x",
		RequestBody: `"csrf_token=stale&comment=hi"`,
	})
	if out.RequestBody != `"csrf_token=stale&comment=hi"` {
		t.Fatalf("JSON string body rewritten: %q", out.RequestBody)
	}
}

// The source endpoint is printed in reports: secret-shaped
// methods, token subdomains, matrix params, credential
// segments and bidi/format characters must not ride through.
func TestH19SourceEndpointNoLeakage(t *testing.T) {
	cases := []struct {
		method, url string
		leaks       []string
	}{
		{"sk-live-SECRETVALUE123", "https://app.example.test/form",
			[]string{"SECRETVALUE123", "SK-LIVE"}},
		{"GET", "https://sk-live-SECRETVALUE123.example.test/form",
			[]string{"SECRETVALUE123"}},
		{"GET", "https://app.example.test/form;jsessionid=SECRETVALUE123",
			[]string{"SECRETVALUE123", "jsessionid"}},
		{"GET", "https://app.example.test/user:SECRETVALUE123/form",
			[]string{"SECRETVALUE123"}},
		{"GET", "https://app.example.test/password=SECRETVALUE123/form",
			[]string{"SECRETVALUE123"}},
		{"G\u202eET", "https://app.example.test/fo\u202erm",
			[]string{"\u202e"}},
		{"GET", "https://app.example.test/alice@example.test/form",
			[]string{"alice@example.test"}},
	}
	for _, tc := range cases {
		store := NewSessionValueStore()
		learned := store.Observe(models.Exchange{
			Method: tc.method, Status: 200, URL: tc.url,
			ResponseBody: `{"csrf_token":"abc123"}`,
		})
		if len(learned) != 1 {
			t.Fatalf("%s %s learned %+v", tc.method, tc.url, learned)
		}
		src := learned[0].SourceEndpoint
		for _, leak := range tc.leaks {
			if strings.Contains(src, leak) {
				t.Fatalf("source %q leaks %q (%s %s)",
					src, leak, tc.method, tc.url)
			}
		}
	}
	// Ordinary endpoint stays readable.
	store := NewSessionValueStore()
	learned := store.Observe(models.Exchange{
		Method: "GET", Status: 200,
		URL:          "https://app.example.test/account/settings",
		ResponseBody: `{"csrf_token":"abc123"}`,
	})
	if learned[0].SourceEndpoint !=
		"GET https://app.example.test/account/settings" {
		t.Fatalf("source = %q", learned[0].SourceEndpoint)
	}
}

// A stale placeholder (null / bool / float) in a session
// field is refreshed like a stale string; containers still
// recurse instead of being replaced.
func TestH19SubstitutePlaceholderValues(t *testing.T) {
	store := storeWithCSRF(t, "fresh-token")
	for _, body := range []string{
		`{"csrf_token":null}`,
		`{"csrf_token":false}`,
		`{"csrf_token":1.5}`,
	} {
		out := store.Substitute(models.Exchange{
			Method: "POST", URL: "https://app.example.test/x",
			RequestBody: body,
		})
		if !strings.Contains(out.RequestBody, "fresh-token") {
			t.Fatalf("body %s not refreshed: %s", body, out.RequestBody)
		}
	}
	out := store.Substitute(models.Exchange{
		Method: "POST", URL: "https://app.example.test/x",
		RequestBody: `{"csrf_token":{"csrf_token":"stale"}}`,
	})
	if !strings.Contains(out.RequestBody, "fresh-token") {
		t.Fatalf("nested container not recursed: %s", out.RequestBody)
	}
}

// Semicolon-separated pairs: refreshing one pair must not
// swallow the pairs after a ';'.
func TestH19SubstituteSemicolonPairs(t *testing.T) {
	store := storeWithCSRF(t, "fresh-token")
	out := store.Substitute(models.Exchange{
		Method:      "POST",
		URL:         "https://app.example.test/x?csrf_token=stale;next=/home",
		RequestBody: "csrf_token=stale;comment=hi",
	})
	if !strings.Contains(out.URL, "csrf_token=fresh-token") ||
		!strings.Contains(out.URL, "next=") {
		t.Fatalf("URL pairs destroyed: %q", out.URL)
	}
	if !strings.Contains(out.RequestBody, "csrf_token=fresh-token") ||
		!strings.Contains(out.RequestBody, "comment=hi") {
		t.Fatalf("body pairs destroyed: %q", out.RequestBody)
	}
}

// Values carrying control/format characters are not tokens;
// they must never be learned (log/report injection via
// All()/ValueOf and every substituted request).
func TestH19ControlCharValuesNotLearned(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange(`{"csrf_token":"good-token"}`))
	for _, body := range []string{
		`{"csrf_token":"abc\r\nInjected: header"}`,
		`{"csrf_token":"abc\u202edef"}`,
		`{"csrf_token":"abc\u0000def"}`,
		`<input name="csrf_token" value="abc&#13;&#10;Injected">`,
	} {
		if learned := store.Observe(getExchange(body)); len(learned) != 0 {
			t.Fatalf("body %q learned %+v", body, learned)
		}
	}
	if got := store.ValueOf("csrf_token"); got != "good-token" {
		t.Fatalf("value = %q, want good-token", got)
	}
}

// HTML attribute roles: an <input> teaches from value only,
// a <meta> from content only, and a meta whose name is
// unrelated still teaches via a session property.
func TestH19HTMLAttributeRoles(t *testing.T) {
	if got := hard13Observe(
		`<input name="csrf_token" content="planted">`); len(got) != 0 {
		t.Fatalf("input content attr taught %+v", got)
	}
	if got := hard13Observe(
		`<meta name="csrf-token" value="planted">`); len(got) != 0 {
		t.Fatalf("meta value attr taught %+v", got)
	}
	got := hard13Observe(
		`<meta name="viewport" property="csrf-token" content="meta-tok">`)
	if len(got) != 1 || got[0].Value != "meta-tok" {
		t.Fatalf("meta property beside name = %+v", got)
	}
}

// The store is bounded: a recording minting unbounded
// distinct session-field names (or one giant name) cannot
// grow it without limit; known fields still refresh.
func TestH19StoreBounded(t *testing.T) {
	store := NewSessionValueStore()
	var body strings.Builder
	body.WriteString("{")
	for i := 0; i < 5000; i++ {
		if i > 0 {
			body.WriteString(",")
		}
		fmt.Fprintf(&body, `"csrf_%d":"v%d"`, i, i)
	}
	body.WriteString("}")
	store.Observe(getExchange(body.String()))
	if n := len(store.All()); n > 1024 {
		t.Fatalf("store holds %d distinct fields, want bounded", n)
	}
	// A known field still refreshes after the cap.
	store.Observe(getExchange(`{"csrf_0":"rotated"}`))
	if got := store.ValueOf("csrf_0"); got != "rotated" {
		t.Fatalf("csrf_0 = %q, want rotated", got)
	}
	// Giant field name is not learned/stored verbatim.
	giant := "csrf_" + strings.Repeat("a", 100000)
	if got := hard13Observe(
		`{"` + giant + `":"tok"}`); len(got) != 0 {
		t.Fatalf("giant name learned %d values", len(got))
	}
}
