package cookieprefix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-19: secret/email identity and method
// leakage, lookalike identity/method/template splitting,
// browser loopback spellings, prefix/header recorder
// drift, and hand-built Detail leakage. Cookie names and
// values are never recorded, so nothing secret-shaped may
// ride into an entry through any other field either.

func TestH19IdentityMethodLeakageAndSplitting(t *testing.T) {
	cookie := models.CookieFlags{Prefix: "secure"}
	mk := func(method, label string) models.Exchange {
		e := exchange(method, "https://app.example.test/login", 200, cookie)
		e.IdentityLabel = label
		return e
	}
	entries := Analyze([]models.Exchange{
		mk("POST", "Alice"),
		mk("ＰＯＳＴ", "ａlice"),
		mk("POST\u200b", "аlice"), // Cyrillic а
		mk("POST", "alice\u00ad"),
		mk("POST", "alice\u202e"),
		mk("Bearer sk-live-FAKEFAKEFAKE", "ghp_FAKEFAKEFAKEFAKE"),
		mk("POST", "alice@example.test"),
		mk("POST", "sk-live-OTHEROTHEROTHER"),
		mk(strings.Repeat("X", 200), "bob"),
		mk("PROPFIND", "carol"),
	})
	for _, e := range entries {
		blob := e.Method + "|" + e.Template + "|" +
			strings.Join(e.Identities, ",") + "|" + e.Detail()
		for _, secret := range []string{
			"sk-live", "ghp_", "alice@example.test", "\u202e",
			strings.Repeat("X", 200),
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
	// alice spellings aggregate to one identity; the
	// secret label and the email stay distinct redacted
	// identities, never merged, never printed. (The ghp_
	// label rides the redacted-method entry.)
	if len(post.Identities) != 3 {
		t.Fatalf("POST identities = %v, want alice + 2 redacted", post.Identities)
	}
	redacted := 0
	for _, id := range post.Identities {
		if strings.HasPrefix(id, "{redacted}") {
			redacted++
		}
	}
	if redacted != 2 {
		t.Fatalf("POST identities = %v, want 2 redacted", post.Identities)
	}
	if _, ok := byMethod["{redacted}"]; !ok {
		t.Fatalf("secret/long methods not redacted: %+v", entries)
	}
	if _, ok := byMethod["PROPFIND"]; !ok {
		t.Fatalf("PROPFIND not readable: %+v", entries)
	}
}

func TestH19TemplateLeakageAndSplitting(t *testing.T) {
	cookie := models.CookieFlags{Prefix: "secure"}
	entries := Analyze([]models.Exchange{
		exchange("GET", "https://app.example.test/login", 200, cookie),
		exchange("GET", "https://app.example.test/ｌogin", 200, cookie),
		exchange("GET", "https://app.example.test/api/./login", 200, cookie),
		exchange("GET", "https://app.example.test/api/x/../login", 200, cookie),
		exchange("GET", `https://app.example.test\login`, 200, cookie),
		exchange("GET", "https://app.example.test/{sk-live-FAKEFAKEFAKE}", 200, cookie),
		exchange("GET", "https://app.example.test/password=hunter2secretvalue", 200, cookie),
		exchange("GET", "https://app.example.test/user:hunter2secretvalue", 200, cookie),
		exchange("GET", "https://app.example.test/pro\u202ejects", 200, cookie),
		exchange("GET", "https://app.example.test/"+strings.Repeat("a", 500), 200, cookie),
	})
	templates := map[string]int{}
	for _, e := range entries {
		templates[e.Template] += e.Hits
		blob := e.Template + "|" + e.Detail()
		for _, secret := range []string{
			"sk-live", "hunter2secretvalue", "\u202e",
			strings.Repeat("a", 500),
		} {
			if strings.Contains(blob, secret) {
				t.Fatalf("template leaks %q: %+v", secret, e)
			}
		}
	}
	if templates["/login"] != 3 {
		t.Fatalf("login spellings split: %v", templates)
	}
	if templates["/api/login"] != 2 {
		t.Fatalf("dot-segment spelling not resolved: %v", templates)
	}
	// Benign structure survives.
	entries = Analyze([]models.Exchange{
		exchange("GET", "https://app.example.test/password-reset", 200, cookie),
		exchange("GET", "https://app.example.test/users/{userId}", 200, cookie),
	})
	templates = map[string]int{}
	for _, e := range entries {
		templates[e.Template]++
	}
	if templates["/password-reset"] != 1 || templates["/users/{userId}"] != 1 {
		t.Fatalf("benign templates folded: %v", templates)
	}
}

func TestH19TransportSpellings(t *testing.T) {
	hostOK := models.CookieFlags{Prefix: "host", Secure: true,
		PathPresent: true, PathRoot: true}
	// Browser loopback spellings are potentially
	// trustworthy: no insecure-transport shape.
	for _, raw := range []string{
		"http://%6cocalhost:4000/",
		"http://127%2e0%2e0%2e1:4000/",
		"http://dev。localhost:4000/",
		"http://127。0。0。1:4000/",
		"http://localhost..:4000/",
		"http://ｌocalhost:4000/",
	} {
		entries := Analyze([]models.Exchange{exchange("GET", raw, 200, hostOK)})
		if len(entries) != 1 || entries[0].Verdict != VerdictHostOK {
			t.Fatalf("url %s entries = %+v, want host-ok", raw, entries)
		}
	}
	// Lookalikes and browser-normalised plaintext forms
	// still flag insecure transport.
	// Percent-encoded loopback host still templates.
	entries := Analyze([]models.Exchange{
		exchange("GET", "http://%6cocalhost:4000/login", 200, hostOK)})
	if len(entries) != 1 || entries[0].Template != "/login" {
		t.Fatalf("encoded-host entries = %+v, want /login template", entries)
	}
	for _, raw := range []string{
		"http://localhost%2eevil.example/",
		"http://dev。localhost.evil.example/",
		"http://%6cocalhost.evil.example/",
		"ht\ttp://app.example.test/",
		`http:\\app.example.test\login`,
		"http:app.example.test/login",
		" http://app.example.test/ ",
	} {
		entries := Analyze([]models.Exchange{exchange("GET", raw, 200, hostOK)})
		if len(entries) != 1 || entries[0].Verdict != VerdictHostViolation ||
			!strings.Contains(strings.Join(entries[0].Shapes, ","),
				"insecure-transport") {
			t.Fatalf("url %q entries = %+v, want insecure-transport violation",
				raw, entries)
		}
	}
}

func TestH19PrefixHeaderDriftAndPathFlags(t *testing.T) {
	// Recorder drift in category and header name still
	// judges; unknown categories stay quiet.
	for _, prefix := range []string{"ｈost", "ho\u200bst", "host_case", "SECURE"} {
		entries := Analyze([]models.Exchange{
			exchange("GET", "https://app.example.test/", 200,
				models.CookieFlags{Prefix: prefix}),
		})
		if len(entries) != 1 || !entries[0].Loud {
			t.Fatalf("prefix %q entries = %+v, want loud", prefix, entries)
		}
	}
	for _, name := range []string{"ｓet-cookie", "set\u200b-cookie", "Set-Cookie\u202e"} {
		ex := exchange("GET", "https://app.example.test/", 200,
			models.CookieFlags{Prefix: "secure"})
		ex.ResponseHeaders[0].Name = name
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 1 ||
			entries[0].Verdict != VerdictSecureViolation {
			t.Fatalf("header %q entries = %+v", name, entries)
		}
	}
	// PathRoot implies Path=/ was present; inconsistent
	// flags must not fabricate path-absent.
	entries := Analyze([]models.Exchange{
		exchange("GET", "https://app.example.test/", 200,
			models.CookieFlags{Prefix: "host", Secure: true, PathRoot: true}),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHostOK {
		t.Fatalf("PathRoot-only entries = %+v, want host-ok", entries)
	}
	// Unlabelled exchanges mint no empty identity.
	ex := exchange("GET", "https://app.example.test/", 200,
		models.CookieFlags{Prefix: "secure"})
	ex.IdentityLabel = "\u200b\u202e"
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || len(entries[0].Identities) != 0 {
		t.Fatalf("unlabelled entries = %+v, want no identities", entries)
	}
}

func TestH19HandBuiltDetailScrubbed(t *testing.T) {
	e := Entry{
		Template:   "/{sk-live-FAKEFAKEFAKE}/pro\u202ejects",
		Method:     "Bearer sk-live-FAKEFAKEFAKE",
		Verdict:    VerdictSecureViolation,
		Loud:       true,
		Identities: []string{"ghp_FAKEFAKEFAKEFAKE", "alice@example.test", "alice\nFAKE"},
		Hits:       1,
		Statuses:   []int{200},
		Shapes:     []string{"missing-secure", "sk-live-FAKEFAKEFAKE"},
	}
	d := e.Detail()
	for _, secret := range []string{
		"sk-live", "ghp_", "alice@example.test", "\u202e", "\n",
	} {
		if strings.Contains(d, secret) {
			t.Fatalf("Detail leaks %q: %s", secret, d)
		}
	}
	if !strings.Contains(d, "missing-secure") {
		t.Fatalf("Detail dropped known shape: %s", d)
	}
	// Ordinary entries render unchanged in substance.
	e = Entry{Template: "/login", Method: "POST",
		Verdict: VerdictHostViolation, Loud: true,
		Identities: []string{"alice"}, Hits: 2, Statuses: []int{302},
		Shapes: []string{"missing-secure"}}
	if d := e.Detail(); !strings.Contains(d, "POST /login") ||
		!strings.Contains(d, "alice") {
		t.Fatalf("ordinary Detail = %s", d)
	}
}
