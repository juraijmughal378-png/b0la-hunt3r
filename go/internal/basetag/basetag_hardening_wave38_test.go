package basetag

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 38: non-executable markup, loopback/IP
// spellings, scheme spellings browsers accept, userinfo
// lookalikes, and identity/method padding + injection.

// A base tag inside script/template/textarea/title text is
// not a document base; the real one after it still counts.
func TestWave38NonExecutableMarkupQuiet(t *testing.T) {
	body := `<script>var s = '<base href="https://evil.example.test/">';</script>` +
		`<template><base href="https://evil.example.test/"></template>` +
		`<template><template></template><base href="https://evil.example.test/"></template>` +
		`<textarea><base href="https://evil.example.test/"></textarea>` +
		`<base href="/app/">`
	entries := hardAnalyze(body)
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginBase || entries[0].Loud {
		t.Fatalf("entries = %+v, want only the real relative base", entries)
	}
	entries = hardAnalyze(`<plaintext><base href="https://evil.example.test/">`)
	if len(entries) != 0 {
		t.Fatalf("plaintext entries = %+v, want none", entries)
	}
}

// Loopback spellings name the same local machine: a base that
// only respells the page's loopback host (localhost vs
// 127.0.0.1 vs [::1] vs integer form) is not loud, and an
// http loopback base on an https loopback page is not a
// downgrade. A loopback base on a public page stays loud.
func TestWave38LoopbackSpellingsNotLoud(t *testing.T) {
	cases := []struct{ pageURL, body string }{
		{"https://localhost:8443/page", `<base href="https://127.0.0.1:8443/app/">`},
		{"https://127.0.0.1/page", `<base href="http://localhost/app/">`},
		{"http://[::1]/page", `<base href="http://127.0.0.1/app/">`},
		{"http://localhost/page", `<base href="http://2130706433/app/">`},
		{"http://127.0.0.1/page", `<base href="http://0x7f.0.0.1/app/">`},
		{"https://[0:0:0:0:0:0:0:1]/page", `<base href="https://[::1]/app/">`},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{page(tc.pageURL, tc.body)})
		for _, e := range entries {
			if e.Loud {
				t.Fatalf("%s + %s loud: %+v", tc.pageURL, tc.body, entries)
			}
		}
		if len(entries) != 1 {
			t.Fatalf("%s + %s entries = %+v, want 1 quiet", tc.pageURL, tc.body, entries)
		}
	}
	// Public page, loopback base: still cross-origin loud.
	entries := hardAnalyze(`<base href="http://127.0.0.1:8080/app/">`)
	if _, ok := verdicts(entries)[VerdictCrossOriginBase]; !ok {
		t.Fatalf("public->loopback entries = %+v, want cross-origin loud", entries)
	}
	// Different loopback port is still a different origin.
	entries = Analyze([]models.Exchange{page("https://localhost:8443/page",
		`<base href="https://127.0.0.1:9443/app/">`)})
	if _, ok := verdicts(entries)[VerdictCrossOriginBase]; !ok {
		t.Fatalf("loopback port change entries = %+v, want loud", entries)
	}
}

// Scheme spellings browsers normalise (https:host, https:/host)
// count; trailing-dot and percent-encoded spellings of the
// page host are the same host; userinfo never changes the host.
func TestWave38SchemeAndHostSpellings(t *testing.T) {
	for _, body := range []string{
		`<base href="https:evil.example.test/">`,
		`<base href="https:/evil.example.test/">`,
		`<base href="https://app.example.test@evil.example.test/">`,
	} {
		entries := hardAnalyze(body)
		if _, ok := verdicts(entries)[VerdictCrossOriginBase]; !ok {
			t.Fatalf("%s entries = %+v, want cross-origin loud", body, entries)
		}
	}
	for _, body := range []string{
		`<base href="https://app.example.test./app/">`,
		`<base href="https://app%2eexample.test/app/">`,
		`<base href="https://user:secret@app.example.test/app/">`,
		`<base href="https:">`,
	} {
		entries := hardAnalyze(body)
		for _, e := range entries {
			if e.Loud {
				t.Fatalf("%s loud: %+v", body, entries)
			}
			if strings.Contains(e.Detail(), "secret") {
				t.Fatalf("detail leaks userinfo: %s", e.Detail())
			}
		}
	}
}

// Identity/method padding must not split aggregation, and
// control characters must not inject detail lines.
func TestWave38IdentityMethodPaddingAndInjection(t *testing.T) {
	mk := func(identity, method, rawURL string) models.Exchange {
		return models.Exchange{IdentityLabel: identity, Method: method, Status: 200,
			URL: rawURL, ResponseBody: `<base href="https://evil.example.test/">`}
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "GET", "https://app.example.test/page"),
		mk("  alice ", " get", "https://app.example.test/page"),
		mk("bob\r\nFAKE", "GE\nT", "https://app.example.test/pa%0Age"),
		mk("", "GET", "https://app.example.test/page"),
	})
	for _, e := range entries {
		if strings.ContainsAny(e.Detail(), "\n\r") || strings.ContainsAny(e.Template, "\n\r") {
			t.Fatalf("injection: %+v / %q", e, e.Detail())
		}
		for _, id := range e.Identities {
			if strings.TrimSpace(id) != id || id == "" {
				t.Fatalf("identity not normalised: %q", id)
			}
		}
	}
	found := false
	for _, e := range entries {
		if e.Template == "/page" && e.Method == "GET" {
			found = true
			if e.Hits != 3 || len(e.Identities) != 1 || e.Identities[0] != "alice" {
				t.Fatalf("page entry = %+v, want 3 hits [alice]", e)
			}
		}
	}
	if !found {
		t.Fatalf("entries = %+v", entries)
	}
}

// Determinism and huge inputs: repeated analysis is identical
// and a huge inert prefix does not hide or invent a base.
func TestWave38DeterminismAndHuge(t *testing.T) {
	exchanges := []models.Exchange{
		page("https://app.example.test/a", `<base href="https://evil.example.test/">`),
		page("https://app.example.test/b", `<base href="http://app.example.test/">`),
		page("https://app.example.test/c", `<base href="/app/">`),
	}
	first := Analyze(exchanges)
	for i := 0; i < 30; i++ {
		got := Analyze(exchanges)
		if len(got) != len(first) {
			t.Fatal("entry count unstable")
		}
		for j := range got {
			if got[j].Detail() != first[j].Detail() || got[j].Hits != first[j].Hits {
				t.Fatalf("unstable at %d: %+v vs %+v", j, got[j], first[j])
			}
		}
	}
	huge := strings.Repeat("<p>x</p>", 20000) + `<base href="/app/">`
	entries := hardAnalyze(huge)
	if len(entries) != 1 || entries[0].Loud {
		t.Fatalf("huge entries = %+v", entries)
	}
}
