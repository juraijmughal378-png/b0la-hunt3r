package crawl

// Wave 20 (extra BC) hardening: construction isolation —
// mutating the caller's scope map or transport after
// NewCrawler must not widen/rewire a live crawler; a
// partially constructed Crawler must fail closed instead
// of inheriting the recorder's localhost default; error
// text must not carry encoded spellings of seed secrets
// or Unicode line/format separators from a label.

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

func TestWave20CallerMutationCannotWidenOrRewire(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, nil)
	m := testManager(t, login.URL+"/login")

	// Scope starts empty (refuse all); the caller then
	// adds the app host to its own map. The crawler must
	// keep the allowlist it was constructed with.
	s := scope.NewScope()
	transport := &http.Transport{Proxy: nil, MaxIdleConns: 7}
	c := NewCrawler(&http.Client{Transport: transport}, s, m)
	s.AllowedHosts["127.0.0.1"] = true
	transport.MaxIdleConns = 99

	if _, err := c.Record("alice", []string{app.server.URL + "/api/a"}); err == nil {
		t.Fatal("caller scope mutation widened the crawler: want refusal")
	}
	if got := app.hits.Load(); got != 0 {
		t.Fatalf("widened crawl sent %d requests, want 0", got)
	}
	got, ok := c.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("crawler transport = %T, want *http.Transport", c.client.Transport)
	}
	if got == transport || got.MaxIdleConns != 7 {
		t.Fatalf("crawler shares caller transport (same=%v MaxIdleConns=%d), want an isolated clone",
			got == transport, got.MaxIdleConns)
	}
}

func TestWave20PartialConstructionFailsClosed(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := newCountingServer(t, nil)
	m := testManager(t, login.URL+"/login")
	seed := []string{app.server.URL + "/api/a"}

	// Zero-value / partially built crawlers (manager set,
	// scope and/or client nil) must refuse, never fall
	// through to the recorder's localhost default scope
	// or an unbounded client.
	partials := []*Crawler{
		{manager: m},
		{manager: m, scope: scope.NewScope("127.0.0.1")},
		{manager: m, client: &http.Client{}},
	}
	for i, c := range partials {
		if _, err := c.Record("alice", seed); err == nil {
			t.Fatalf("partial %d Record: want error, got nil", i)
		}
		if _, err := c.RecordParallel("alice", seed, 4); err == nil {
			t.Fatalf("partial %d RecordParallel: want error, got nil", i)
		}
		if _, err := c.RecordAll(seed); err == nil {
			t.Fatalf("partial %d RecordAll: want error, got nil", i)
		}
	}
	if got := app.hits.Load(); got != 0 {
		t.Fatalf("partially constructed crawl sent %d requests, want 0", got)
	}
}

func TestWave20SeedErrorScrubsEncodedSpellings(t *testing.T) {
	// The seed carries a query token whose decoded form
	// differs from both its query-escaped and
	// path-escaped spellings; a transport error embedding
	// any spelling must not leak it. Same for the
	// fragment and the userinfo username.
	seed := "https://user-canary-1234:pw-canary-5678@127.0.0.1/api/x" +
		"?token=abc%2Bdef%2Fghi%20jkl#frag%20canary%2Fvalue"
	leaks := []string{
		"abc+def/ghi jkl",       // decoded value
		"abc%2Bdef%2Fghi+jkl",   // query-escaped
		"abc%2Bdef%2Fghi%20jkl", // raw as-written spelling
		"abc+def%2Fghi%20jkl",   // path-escaped
		"frag canary/value",     // decoded fragment
		"frag%20canary%2Fvalue", // escaped fragment
		"user-canary-1234",      // username alone
		"pw-canary-5678",        // password alone
	}
	for _, leak := range leaks {
		err := seedError("alice", seed, errors.New("dial failed near "+leak+" end"))
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("seedError leaks %q: %q", leak, err.Error())
		}
	}
	// Sanity: the escapes above really are the spellings
	// Go produces for the decoded token.
	if url.QueryEscape("abc+def/ghi jkl") != "abc%2Bdef%2Fghi+jkl" ||
		url.PathEscape("abc+def/ghi jkl") != "abc+def%2Fghi%20jkl" {
		t.Fatal("escape spelling assumption broken")
	}
}

func TestWave20SafeLabelStripsUnicodeSeparators(t *testing.T) {
	// U+2028/U+2029 are line/paragraph separators, U+0085
	// is NEL, U+2060/U+00AD/U+061C are format characters:
	// none may survive into an error/log line.
	label := "al\u2028ice\u2029bob\u0085carol\u2060dave\u00aderin\u061cfrank"
	got := safeLabel(label)
	for _, r := range []rune{'\u2028', '\u2029', '\u0085', '\u2060', '\u00ad', '\u061c'} {
		if strings.ContainsRune(got, r) {
			t.Fatalf("safeLabel kept U+%04X: %q", r, got)
		}
	}
	if got != "alicebobcaroldaveerinfrank" {
		t.Fatalf("safeLabel = %q, want separators stripped, letters kept", got)
	}
}
