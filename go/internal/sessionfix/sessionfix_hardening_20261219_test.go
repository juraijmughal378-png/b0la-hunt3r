package sessionfix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 adversarial hardening. Fixture values are
// fake; no session value may ever reach an entry.

func h19All(entries []Entry) string {
	var b strings.Builder
	for _, e := range entries {
		b.WriteString(e.Method + " " + e.Template + " " + e.Detail() + "\n")
		b.WriteString(strings.Join(e.Identities, ",") + strings.Join(e.Shapes, ",") + "\n")
	}
	return b.String()
}

// Secret/email identity labels must not print, and
// lookalike spellings of one identity must aggregate.
func TestH19IdentityLeakageAndSplitting(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "Alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/account?sid=fakevalue1", ResponseHeaders: noHeaders()},
		{IdentityLabel: "ａlice", Method: "GET", Status: 200,
			URL: "https://api.example.test/account?sid=fakevalue2", ResponseHeaders: noHeaders()},
		{IdentityLabel: "alice\u202e", Method: "GET", Status: 200,
			URL: "https://api.example.test/account?sid=fakevalue3", ResponseHeaders: noHeaders()},
		{IdentityLabel: "ghp_fakefakefakefakefakefakefake1234", Method: "GET", Status: 200,
			URL: "https://api.example.test/account?sid=fakevalue4", ResponseHeaders: noHeaders()},
		{IdentityLabel: "alice@example.test", Method: "GET", Status: 200,
			URL: "https://api.example.test/account?sid=fakevalue5", ResponseHeaders: noHeaders()},
	})
	e, ok := verdicts(entries)[VerdictIDInURL]
	if !ok || e.Hits != 5 {
		t.Fatalf("entries = %+v", entries)
	}
	// alice (folded) + two distinct redacted labels.
	if len(e.Identities) != 3 {
		t.Fatalf("identities split or merged wrongly: %v", e.Identities)
	}
	all := h19All(entries)
	for _, leak := range []string{"ghp_fake", "alice@example.test", "fakevalue", "\u202e"} {
		if strings.Contains(all, leak) {
			t.Fatalf("leak %q in %q", leak, all)
		}
	}
}

// A credential recorded as the method must not print; a
// fullwidth POST is still a login POST.
func TestH19MethodLeakageAndFullwidth(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "Bearer sk-live-fakefakefake", Status: 200,
			URL: "https://api.example.test/account?sid=fakevalue", ResponseHeaders: noHeaders()},
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL: "https://api.example.test/login", ResponseHeaders: sessionCookie()},
		{IdentityLabel: "alice", Method: "ＰＯＳＴ", Status: 302,
			URL: "https://api.example.test/login", ResponseHeaders: noHeaders()},
	})
	all := h19All(entries)
	if strings.Contains(all, "sk-live") || strings.Contains(all, "BEARER") {
		t.Fatalf("method leaked: %q", all)
	}
	if e, ok := verdicts(entries)[VerdictNoRotation]; !ok || !e.Loud || e.Method != "POST" {
		t.Fatalf("fullwidth POST login missed: %+v", entries)
	}
}

// Lookalike and camelCase login/logout segments are the
// same routes; near misses stay quiet.
func TestH19LoginLogoutSegmentSpellings(t *testing.T) {
	for _, path := range []string{"/userLogin", "/ｌogin", "/lоgin", "/auth/logIn"} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "anonymous", Method: "GET", Status: 200,
				URL: "https://api.example.test/", ResponseHeaders: sessionCookie()},
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL: "https://api.example.test" + path, ResponseHeaders: noHeaders()},
		})
		if _, ok := verdicts(entries)[VerdictNoRotation]; !ok {
			t.Fatalf("login spelling %s missed: %+v", path, entries)
		}
	}
	for _, path := range []string{"/userLogout", "/ｌogout"} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200,
				URL: "https://api.example.test/", ResponseHeaders: sessionCookie()},
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL: "https://api.example.test" + path, ResponseHeaders: noHeaders()},
		})
		if e, ok := verdicts(entries)[VerdictLogoutNoClr]; !ok || !e.Loud {
			t.Fatalf("logout spelling %s missed: %+v", path, entries)
		}
	}
	for _, path := range []string{"/login-history", "/logins", "/catalogin"} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "POST", Status: 200,
				URL: "https://api.example.test" + path, ResponseHeaders: noHeaders()},
		})
		if len(entries) != 0 {
			t.Fatalf("near miss %s judged: %+v", path, entries)
		}
	}
}

// Session-ID parameter spellings: bracket carriers,
// fullwidth names and the Laravel cookie name carried in
// a URL all count; values never print.
func TestH19SessionParamSpellings(t *testing.T) {
	for _, rawURL := range []string{
		"https://api.example.test/a?sid[]=fakevalue",
		"https://api.example.test/a?sid[0]=fakevalue",
		"https://api.example.test/a?ｓid=fakevalue",
		"https://api.example.test/a?laravel_session=fakevalue",
		"https://api.example.test/a;laravel_session=fakevalue",
	} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200, URL: rawURL}})
		if e, ok := verdicts(entries)[VerdictIDInURL]; !ok || !e.Loud {
			t.Fatalf("url %s missed: %+v", rawURL, entries)
		}
		if strings.Contains(h19All(entries), "fakevalue") {
			t.Fatalf("value leaked for %s", rawURL)
		}
	}
	// Lookalikes stay quiet.
	for _, rawURL := range []string{
		"https://api.example.test/a?valid=fakevalue",
		"https://api.example.test/a?session_count=3",
	} {
		if entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200, URL: rawURL}}); len(entries) != 0 {
			t.Fatalf("lookalike %s flagged: %+v", rawURL, entries)
		}
	}
}

// Host pairing: expanded IPv6 and punycode/unicode
// spellings are one authority; port 0 and out-of-range
// ports never pair with the default authority.
func TestH19HostPairingSpellings(t *testing.T) {
	pair := func(pre, login string) bool {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "anonymous", Method: "GET", Status: 200,
				URL: pre, ResponseHeaders: sessionCookie()},
			{IdentityLabel: "alice", Method: "POST", Status: 302,
				URL: login, ResponseHeaders: noHeaders()},
		})
		_, ok := verdicts(entries)[VerdictNoRotation]
		return ok
	}
	if !pair("https://[2001:0db8:0000:0000:0000:0000:0000:0001]/login",
		"https://[2001:db8::1]/login") {
		t.Fatal("expanded IPv6 did not pair")
	}
	if !pair("https://xn--bcher-kva.example.test/login",
		"https://bücher.example.test/login") {
		t.Fatal("punycode/unicode did not pair")
	}
	if pair("https://api.example.test:0/login",
		"https://api.example.test/login") {
		t.Fatal("port 0 paired with default authority")
	}
	if pair("https://api.example.test:99999/login",
		"https://api.example.test/login") {
		t.Fatal("out-of-range port paired with default authority")
	}
}

// Template hygiene: secret-shaped, credential-pair,
// bidi and oversized segments never print verbatim.
func TestH19TemplateHygiene(t *testing.T) {
	long := strings.Repeat("a", 500)
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/{sk-live-fakefakefake}/account?sid=fakevalue"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/password=fakevalue/account?sid=fakevalue"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/pro\u202ejects/account?sid=fakevalue"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/" + long + "/account?sid=fakevalue"},
	})
	all := h19All(entries)
	for _, leak := range []string{"sk-live", "fakevalue", "\u202e", long} {
		if strings.Contains(all, leak) {
			t.Fatalf("template leak %q in %q", leak, all)
		}
	}
}

// A hand-built entry must not leak through Detail().
func TestH19HandBuiltDetailScrubbed(t *testing.T) {
	e := Entry{
		Method: "Bearer sk-live-fakefakefake", Template: "/x/sk-live-fakefakefake\nFAKE",
		Verdict: VerdictIDInURL, Loud: true, Hits: 1,
		Identities: []string{"ghp_fakefakefakefakefakefakefake1234"},
		Statuses:   []int{200}, Shapes: []string{"sid"},
	}
	d := e.Detail()
	for _, leak := range []string{"sk-live", "ghp_fake", "\n"} {
		if strings.Contains(d, leak) {
			t.Fatalf("hand-built detail leaked %q: %q", leak, d)
		}
	}
}
