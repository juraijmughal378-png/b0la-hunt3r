package storageguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 11 (extra): secret/email/oversized identity and
// method leakage, lookalike identity/method/template
// splitting, hand-built Detail leakage, WHATWG URL
// spellings, plural sensitive key names, and
// Storage.prototype / Reflect.set / defineProperty
// writes. Mirrors cookieprefix's 2026-12-19 hardening:
// nothing secret-shaped may ride into an entry through
// any field, and a spelling twin is the same signal.
func TestWave11IdentityMethodLeakageAndSplitting(t *testing.T) {
	mk := func(method, label string) models.Exchange {
		e := page(wave61URL, wave61Call+";")
		e.Method, e.IdentityLabel = method, label
		return e
	}
	entries := Analyze([]models.Exchange{
		mk("POST", "Alice"),
		mk("ＰＯＳＴ", "ａlice"),
		mk("POST\u200b", "аlice"), // Cyrillic а
		mk("POST", "alice\u202e"),
		mk("Bearer sk-live-1234567890abcdef", "gh"+"p_1234567890abcdefghij"),
		mk("POST", "alice@example.test"),
		mk("POST", "sk-live-1234567890abcdef"),
		mk(strings.Repeat("X", 200), "bob"),
		mk("PROPFIND", "carol"),
		mk("POST", strings.Repeat("y", 200)),
	})
	for _, e := range entries {
		blob := e.Method + "|" + e.Template + "|" +
			strings.Join(e.Identities, ",") + "|" + e.Detail()
		for _, secret := range []string{
			"sk-live", "ghp_", "alice@example.test", "\u202e",
			strings.Repeat("X", 200), strings.Repeat("y", 200),
		} {
			if strings.Contains(blob, secret) {
				t.Fatalf("entry leaks %q: %+v detail %s", secret, e, e.Detail())
			}
		}
	}
	byMethod := map[string]Entry{}
	for _, e := range entries {
		byMethod[e.Method] = e
	}
	post, ok := byMethod["POST"]
	if !ok {
		t.Fatalf("no POST entry (fullwidth method split?): %+v", entries)
	}
	// Alice spellings aggregate to one identity; the
	// secret, email and oversized labels stay distinct
	// redacted identities, never merged, never printed.
	if len(post.Identities) != 4 {
		t.Fatalf("POST identities = %v, want alice + 3 redacted", post.Identities)
	}
	redacted := 0
	for _, id := range post.Identities {
		if strings.HasPrefix(id, "{redacted}") {
			redacted++
		}
	}
	if redacted != 3 {
		t.Fatalf("POST identities = %v, want 3 redacted", post.Identities)
	}
	if _, ok := byMethod["{redacted}"]; !ok {
		t.Fatalf("secret/long methods not redacted: %+v", entries)
	}
	if _, ok := byMethod["PROPFIND"]; !ok {
		t.Fatalf("PROPFIND not readable: %+v", entries)
	}
}

func TestWave11TemplateLeakageAndSplitting(t *testing.T) {
	urls := []string{
		"https://app.example.test/app.js",
		"https://app.example.test/ａpp.js",
		"https://app.example.test/api/./app.js",
		"https://app.example.test/api/x/../app.js",
		"https://app.example.test/api/..;/app.js",
		`https://app.example.test\app.js`,
	}
	var exchanges []models.Exchange
	for _, u := range urls {
		exchanges = append(exchanges, page(u, wave61Call+";"))
	}
	// /app.js spellings (plain, fullwidth, backslash,
	// api/..; matrix dot segment) aggregate; the other
	// dot-segment spellings resolve to /api/app.js.
	entries := Analyze(exchanges)
	templates := map[string]int{}
	for _, e := range entries {
		templates[e.Template] += e.Hits
	}
	if templates["/app.js"] != 4 || templates["/api/app.js"] != 2 {
		t.Fatalf("template spellings split: %v (%+v)", templates, entries)
	}
	// Credential-pair and secret-shaped segments redact.
	for _, u := range []string{
		"https://app.example.test/user:hunter2secret/app.js",
		"https://app.example.test/token:shortsecret/app.js",
		"https://app.example.test/ｔｏｋｅｎ=shortsecret/app.js",
		"https://app.example.test/{sk-live-1234567890abcdef}/app.js",
		"https://app.example.test/pro\u202ejects/app.js",
	} {
		entries := hardAnalyze(u, wave61Call+";")
		if len(entries) != 1 {
			t.Fatalf("%s: entries = %+v", u, entries)
		}
		blob := entries[0].Template + "|" + entries[0].Detail()
		for _, secret := range []string{
			"hunter2secret", "shortsecret", "sk-live", "\u202e",
		} {
			if strings.Contains(blob, secret) {
				t.Fatalf("%s leaks %q: %s", u, secret, blob)
			}
		}
	}
	// Benign structure survives.
	entries = hardAnalyze(
		"https://app.example.test/en:us/password-reset/app.js",
		wave61Call+";")
	if len(entries) != 1 ||
		entries[0].Template != "/en:us/password-reset/app.js" {
		t.Fatalf("benign template folded: %+v", entries)
	}
}

func TestWave11URLSpellingsAndLoopback(t *testing.T) {
	// Browser-normalised public spellings still count loud.
	for _, raw := range []string{
		`https:\\app.example.test\app.js`,
		"https:app.example.test/app.js",
		"ht\ttp://app.example.test/app.js",
		" https://app.example.test/app.js ",
		"http://localhost%2eevil.example/app.js",
		"http://%6cocalhost.evil.example/app.js",
		"http://lоcalhost/app.js", // Cyrillic о: external host
	} {
		entries := hardAnalyze(raw, wave61Call+";")
		if len(entries) != 1 || !entries[0].Loud {
			t.Fatalf("url %q entries = %+v, want 1 loud", raw, entries)
		}
	}
	// Fullwidth / unicode-dot loopback spellings are a
	// dev origin: inventoried quietly, never loud.
	for _, raw := range []string{
		"http://ｌocalhost/app.js",
		"http://localhost。/app.js",
		"http://127。0。0。1/app.js",
		"http://dev。localhost/app.js",
	} {
		entries := hardAnalyze(raw, wave61Call+";")
		if len(entries) != 1 || entries[0].Loud ||
			entries[0].Verdict != VerdictLocalSensitiveKey {
			t.Fatalf("url %q entries = %+v, want 1 quiet local", raw, entries)
		}
	}
}

func TestWave11PluralSensitiveKeys(t *testing.T) {
	body := `<script>` +
		`localStorage.setItem("tokens", v);` +
		`localStorage.setItem("refreshTokens", v);` +
		`localStorage.setItem("secrets", v);` +
		`localStorage.setItem("passwords", v);` +
		`localStorage.setItem("apiKeys", v);` +
		`localStorage.setItem("privateKeys", v);` +
		`</script>`
	entries := hardAnalyze(wave61URL, body)
	if len(entries) != 1 || !entries[0].Loud || entries[0].Hits != 6 {
		t.Fatalf("plural keys entries = %+v, want 6 loud hits", entries)
	}
	// Metadata and lookalike plurals stay quiet.
	body = `<script>` +
		`localStorage.setItem("tokens_type", v);` +
		`localStorage.setItem("secretaries", v);` +
		`localStorage.setItem("passwordless_enabled", v);` +
		`</script>`
	for _, e := range hardAnalyze(wave61URL, body) {
		if e.Loud {
			t.Fatalf("lookalike plural loud: %+v", e)
		}
	}
}

func TestWave11PrototypeAndReflectWrites(t *testing.T) {
	body := `<script>` +
		`Storage.prototype.setItem.call(localStorage, "auth_token", v);` +
		`Storage.prototype.setItem.apply(sessionStorage, ["auth_token", v]);` +
		`const s = Storage.prototype.setItem; s.call(localStorage, "refresh_token", v);` +
		`Reflect.set(localStorage, "client_secret", v);` +
		`window.Reflect.set(sessionStorage, "auth_token", v);` +
		`Object.defineProperty(localStorage, "user_password", {value: v});` +
		`Reflect.defineProperty(localStorage, "api_key", {value: v});` +
		`</script>`
	entries := hardAnalyze(wave61URL, body)
	by := verdicts(entries)
	if e := by[VerdictLocalSensitiveKey]; !e.Loud || e.Hits != 5 {
		t.Fatalf("local = %+v, entries = %+v, want 5 loud hits", e, entries)
	}
	if e := by[VerdictSessionSensitiveKey]; e.Loud || e.Hits != 2 {
		t.Fatalf("session = %+v, want 2 quiet hits", e)
	}
	// Inert: wrong this-argument, unbound prototype
	// method, shadowed Reflect/Object/Storage, member
	// lookalikes and a non-storage receiver.
	bodies := []string{
		`<script>Storage.prototype.setItem.call(fake, "auth_token", v);</script>`,
		`<script>Storage.prototype.setItem("auth_token", v);</script>`,
		`<script>const s = Storage.prototype.setItem; s("auth_token", v);</script>`,
		`<script>const Reflect = fake; Reflect.set(localStorage, "auth_token", v);</script>`,
		`<script>const Object = fake; Object.defineProperty(localStorage, "auth_token", {value: v});</script>`,
		`<script>const Storage = fake; Storage.prototype.setItem.call(localStorage, "auth_token", v);</script>`,
		`<script>foo.Reflect.set(localStorage, "auth_token", v);</script>`,
		`<script>Reflect.set(fake, "auth_token", v);</script>`,
		`<script>Object.set(localStorage, "auth_token", v);</script>`,
	}
	for i, b := range bodies {
		if entries := hardAnalyze(wave61URL, b); len(entries) != 0 {
			t.Fatalf("body %d %q: entries = %+v, want none", i, b, entries)
		}
	}
}

func TestWave11HandBuiltDetailScrubbed(t *testing.T) {
	e := Entry{
		Template:   "/{sk-live-1234567890abcdef}/pro\u202ejects",
		Method:     "Bearer sk-live-1234567890abcdef",
		Verdict:    VerdictLocalSensitiveKey,
		Loud:       true,
		Identities: []string{"gh" + "p_1234567890abcdefghij", "alice@example.test", "alice\nFAKE"},
		Hits:       1,
		Statuses:   []int{200},
		Shapes:     []string{"localStorage:token-key", "sk-live-1234567890abcdef"},
	}
	d := e.Detail()
	for _, secret := range []string{
		"sk-live", "ghp_", "alice@example.test", "\u202e", "\n",
	} {
		if strings.Contains(d, secret) {
			t.Fatalf("Detail leaks %q: %s", secret, d)
		}
	}
	if !strings.Contains(d, "localStorage:token-key") {
		t.Fatalf("Detail dropped known shape: %s", d)
	}
	// Ordinary entries render unchanged in substance.
	e = Entry{Template: "/app.js", Method: "GET",
		Verdict: VerdictLocalSensitiveKey, Loud: true,
		Identities: []string{"alice"}, Hits: 2, Statuses: []int{200},
		Shapes: []string{"localStorage:token-key"}}
	if d := e.Detail(); !strings.Contains(d, "GET /app.js") ||
		!strings.Contains(d, "alice") {
		t.Fatalf("ordinary Detail = %s", d)
	}
}
