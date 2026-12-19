package cachepoison

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 2026-12-19: identity/method lookalikes and
// leakage, unkeyed-header vocabulary and underscore
// spellings, Expires evidence and huge delta-seconds,
// escaped/backslash/punycode foreign hosts, camelCase and
// matrix-param private paths, template hygiene, and
// hand-built Detail scrubbing.

func TestH19IdentityMethodLookalikesAndLeakage(t *testing.T) {
	var exchanges []models.Exchange
	for _, identity := range []string{
		"alice", "ａｌｉｃｅ", "аlice", "alice\u2060",
		"alice\u00ad", "alice\u202e", "ALICE",
	} {
		exchanges = append(exchanges, hardeningEx(identity, "GET",
			"https://app.example.test/home", 200, hardeningUnkeyed, hardeningPublic, ""))
	}
	e := only(t, Analyze(exchanges), VerdictUnkeyedCacheable)
	if e.Hits != 7 || len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("lookalike identities split: %+v", e)
	}

	// Fullwidth / zero-width methods are the same verb.
	for _, tc := range []struct{ method, want string }{
		{"ＧＥＴ", "GET"}, {"G\u200bET", "GET"}, {"ＨＥＡＤ", "HEAD"},
	} {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", tc.method, "https://app.example.test/home",
				200, hardeningUnkeyed, hardeningPublic, ""),
		})
		if got := only(t, entries, VerdictUnkeyedCacheable); got.Method != tc.want {
			t.Errorf("method %q recorded as %q, want %q", tc.method, got.Method, tc.want)
		}
	}

	// Secret-shaped, email and oversized labels never print;
	// distinct secret labels stay distinct records.
	secretA := "ghp_" + "canaryvalueaaaaaaaaaaaa"
	secretB := "ghp_" + "canaryvaluebbbbbbbbbbbb"
	entries := Analyze([]models.Exchange{
		hardeningEx(secretA, "GET", "https://app.example.test/home", 200, hardeningUnkeyed, hardeningPublic, ""),
		hardeningEx(secretB, "GET", "https://app.example.test/home", 200, hardeningUnkeyed, hardeningPublic, ""),
		hardeningEx("alice@example.test", "GET", "https://app.example.test/home", 200, hardeningUnkeyed, hardeningPublic, ""),
		hardeningEx(strings.Repeat("a", 500), "GET", "https://app.example.test/home", 200, hardeningUnkeyed, hardeningPublic, ""),
	})
	e = only(t, entries, VerdictUnkeyedCacheable)
	if len(e.Identities) != 4 {
		t.Fatalf("identities = %v, want 4 distinct records", e.Identities)
	}
	for _, id := range e.Identities {
		if len(id) > 140 {
			t.Errorf("identity unbounded: %d chars", len(id))
		}
	}
	detail := e.Detail()
	for _, leak := range []string{secretA, secretB, "alice@example.test", "canaryvalue"} {
		if strings.Contains(detail, leak) {
			t.Errorf("detail leaks %q: %q", leak, detail)
		}
	}
}

func TestH19UnkeyedVocabularyAndUnderscoreSpelling(t *testing.T) {
	for _, name := range []string{
		"x-forwarded-server", "x-http-host-override",
		"x-forwarded-prefix", "x-original-host", "x-forwarded-port",
		"x_forwarded_host", "X_Forwarded_Host",
	} {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://app.example.test/home", 200,
				[]models.HeaderRecord{hdr(name, "")}, hardeningPublic, ""),
		})
		e := only(t, entries, VerdictUnkeyedCacheable)
		if !e.Loud || len(e.Headers) != 1 || strings.Contains(e.Headers[0], "_") {
			t.Errorf("header %q: entry = %+v", name, e)
		}
	}
	// An underscore-spelled Vary covers the underscore-spelled
	// request header (same normalisation both sides).
	entries := Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "https://app.example.test/home", 200,
			[]models.HeaderRecord{hdr("x_forwarded_host", "")},
			[]models.HeaderRecord{hdr("cache-control", "public"), hdr("vary", "X_Forwarded_Host")}, ""),
	})
	only(t, entries, VerdictUnkeyedPresent)
	// Lookalike names are not unkeyed inputs.
	for _, name := range []string{
		"x-forwarded-hostname", "x-hostname", "x-forwarded", "forwarded-for",
	} {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://app.example.test/home", 200,
				[]models.HeaderRecord{hdr(name, "")}, hardeningPublic, ""),
		})
		if len(entries) != 0 {
			t.Errorf("lookalike header %q flagged: %v", name, verdicts(entries))
		}
	}
}

func TestH19ExpiresAndHugeDeltaSeconds(t *testing.T) {
	future := "Tue, 01 Jan 2999 00:00:00 GMT"
	loud := [][]models.HeaderRecord{
		{hdr("expires", future)},
		{hdr("expires", future), hdr("cache-control", "must-revalidate")},
		{hdr("cache-control", "max-age=99999999999999999999")},
		{hdr("cache-control", "s-maxage=99999999999999999999")},
	}
	for i, resp := range loud {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://app.example.test/home", 200, hardeningUnkeyed, resp, ""),
		})
		if e := only(t, entries, VerdictUnkeyedCacheable); !e.Loud {
			t.Errorf("loud case %d not loud: %+v", i, e)
		}
	}
	quiet := [][]models.HeaderRecord{
		{hdr("expires", "Thu, 01 Jan 1970 00:00:00 GMT")},
		{hdr("expires", "0")},
		{hdr("expires", "not-a-date")},
		{hdr("expires", future), hdr("cache-control", "private")},
		{hdr("expires", future), hdr("cache-control", "max-age=0")},
		{hdr("expires", future), hdr("cache-control", "no-store")},
		{hdr("expires", future), hdr("pragma", "no-cache")},
		{hdr("pragma", "no-cache")},
	}
	for i, resp := range quiet {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://app.example.test/home", 200, hardeningUnkeyed, resp, ""),
		})
		only(t, entries, VerdictUnkeyedPresent)
		for _, en := range entries {
			if en.Loud {
				t.Errorf("quiet case %d marked loud: %+v", i, en)
			}
		}
	}
}

func TestH19ForeignHostEscapedBackslashPunycode(t *testing.T) {
	bodies := []string{
		`{"next":"https:\/\/evil.example.test\/x"}`,
		`{"next":"https:\u002f\u002fevil.example.test/x"}`,
		`<a href="https:&#x2f;&#x2f;evil.example.test/x">x</a>`,
		`<a href="https:&#47;&#47;evil.example.test/x">x</a>`,
		`<a href="https:\\evil.example.test\x">x</a>`,
		`<a href="\/\/evil.example.test/x">x</a>`,
		`<a href="https:/\evil.example.test/x">x</a>`,
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://app.example.test/home", 200, nil, hardeningPublic, body),
		})
		e := only(t, entries, VerdictForeignHost)
		if e.ForeignHosts != 1 || strings.Contains(e.Detail(), "evil") {
			t.Errorf("body %q: entry %+v detail %q", body, e, e.Detail())
		}
	}
	// Same-host spellings stay quiet: escaped own host,
	// punycode/unicode equivalence both directions, and a
	// unicode own host in the body.
	quiet := []struct{ rawURL, body string }{
		{"https://app.example.test/home", `{"next":"https:\/\/app.example.test\/x"}`},
		{"https://bücher.example.test/home", `<a href="//xn--bcher-kva.example.test/x">x</a>`},
		{"https://xn--bcher-kva.example.test/home", `<a href="//bücher.example.test/x">x</a>`},
		{"https://bücher.example.test/home", `<a href="//bücher.example.test/x">x</a>`},
	}
	for _, tc := range quiet {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", tc.rawURL, 200, nil, hardeningPublic, tc.body),
		})
		if len(entries) != 0 {
			t.Errorf("same-host %s body %q flagged: %+v", tc.rawURL, tc.body, entries)
		}
	}
	// Distinct unicode foreign hosts count distinctly.
	entries := Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "https://app.example.test/home", 200, nil, hardeningPublic,
			`<a href="//bücher.example.test/x">a</a><a href="//bäcker.example.test/y">b</a>`),
	})
	if e := only(t, entries, VerdictForeignHost); e.ForeignHosts != 2 {
		t.Errorf("unicode foreign hosts = %d, want 2", e.ForeignHosts)
	}
}

func TestH19PrivatePathCamelMatrixLookalikes(t *testing.T) {
	for _, path := range []string{
		"/myAccount", "/userProfile", "/accountSettings", "/settingsPage",
		"/account;jsessionid=abc123", "/account:edit", "/ａccount",
		"/acc\u200bount", "/аccount", "/dashboard-home",
	} {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://a.example.test"+path, 200, nil, hardeningPublic, ""),
		})
		e := only(t, entries, VerdictCacheablePrivate)
		if strings.Contains(e.Template, "abc123") {
			t.Errorf("path %s template leaks matrix value: %q", path, e.Template)
		}
	}
	// Backslash path spelling is the same route to a browser.
	entries := Analyze([]models.Exchange{
		hardeningEx("alice", "GET", `https://a.example.test\account`, 200, nil, hardeningPublic, ""),
	})
	only(t, entries, VerdictCacheablePrivate)
	for _, path := range []string{
		"/accountant", "/myAccountant", "/administrator", "/themes", "/profilex",
	} {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://a.example.test"+path, 200, nil, hardeningPublic, ""),
		})
		if len(entries) != 0 {
			t.Errorf("%s flagged private: %v", path, verdicts(entries))
		}
	}
}

func TestH19TemplateHygieneAndDotSegments(t *testing.T) {
	var exchanges []models.Exchange
	for _, rawURL := range []string{
		"https://app.example.test/home",
		"https://app.example.test/ｈｏｍｅ",
		"https://app.example.test/ho\u200bme",
		"https://app.example.test/ho\u202eme",
		"https://app.example.test/x/../home",
		"https://app.example.test/./home",
		`https://app.example.test\home`,
	} {
		exchanges = append(exchanges, hardeningEx("alice", "GET", rawURL, 200, hardeningUnkeyed, hardeningPublic, ""))
	}
	e := only(t, Analyze(exchanges), VerdictUnkeyedCacheable)
	if e.Template != "/home" || e.Hits != 7 {
		t.Fatalf("template aggregation split: %+v", e)
	}
	if strings.ContainsAny(e.Template, "\u202e\u200b") {
		t.Fatalf("template carries format chars: %q", e.Template)
	}

	canary := "canary" + "secretvalue123"
	for _, rawURL := range []string{
		"https://app.example.test/reset/{sk-live-" + canary + "}",
		"https://app.example.test/x/password=" + canary,
		"https://app.example.test/users/alice@example.test/home",
		"https://app.example.test/a/" + strings.Repeat("z", 500),
	} {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", rawURL, 200, hardeningUnkeyed, hardeningPublic, ""),
		})
		e := only(t, entries, VerdictUnkeyedCacheable)
		if strings.Contains(e.Template, canary) || strings.Contains(e.Template, "alice@example.test") {
			t.Errorf("template leaks from %s: %q", rawURL, e.Template)
		}
		if len(e.Template) > 200 {
			t.Errorf("template unbounded (%d chars): %q", len(e.Template), e.Template)
		}
	}
}

func TestH19DetailHandBuiltScrubbing(t *testing.T) {
	secret := "ghp_" + "canaryvalueaaaaaaaaaaaa"
	e := Entry{
		Template: "/home", Method: "GET", Verdict: VerdictUnkeyedCacheable, Loud: true,
		Headers:    []string{"x-forwarded-host\nFAKE", secret},
		Identities: []string{secret, "alice@example.test", "alice\u202e"},
		Hits:       1, Statuses: []int{200},
	}
	detail := e.Detail()
	for _, leak := range []string{secret, "canaryvalue", "alice@example.test", "FAKE", "\n", "\u202e"} {
		if strings.Contains(detail, leak) {
			t.Errorf("hand-built detail leaks %q: %q", leak, detail)
		}
	}
}
