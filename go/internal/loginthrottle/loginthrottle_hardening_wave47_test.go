package loginthrottle

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 47 (2026-12-17): identity padding must
// aggregate and never inject detail lines; unlabelled
// failures still count toward the threshold.
func TestWave47IdentityPaddingAndUnlabelled(t *testing.T) {
	var exchanges []models.Exchange
	for _, label := range []string{"alice\nFAKE", "alice\u200b", "\u00a0alice\u00a0", "alice"} {
		exchanges = append(exchanges,
			ex(label, "POST", "https://api.example.test/login", 401),
			ex(label, "POST", "https://api.example.test/login", 401))
	}
	e := hardeningOnly(t, Analyze(exchanges))
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) ||
		!reflect.DeepEqual(e.Failures, map[string]int{"alice": 8}) ||
		e.Verdict != VerdictNoThrottleObserved ||
		strings.Contains(e.Detail(), "\n") {
		t.Fatalf("identity padding split/injected: %+v detail=%q", e, e.Detail())
	}
	exchanges = nil
	for i := 0; i < 8; i++ {
		exchanges = append(exchanges,
			ex("", "POST", "https://api.example.test/login", 401))
	}
	e = hardeningOnly(t, Analyze(exchanges))
	if e.TotalFailures() != 8 || e.Verdict != VerdictNoThrottleObserved ||
		len(e.Identities) != 0 || strings.Contains(e.Detail(), "\n") {
		t.Fatalf("unlabelled failures lost: %+v detail=%q", e, e.Detail())
	}
}

// Host spellings: percent-encoded hosts parse as browsers
// resolve them; only the scheme's own default port folds.
func TestWave47HostSpellings(t *testing.T) {
	e := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/login", 401),
		ex("alice", "POST", "https://%61pi.example.test/login", 401),
		ex("alice", "POST", "https://api.example.test:443/login", 401),
	}))
	if e.Hits != 3 {
		t.Fatalf("percent/default-port host split: %+v", e)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://api.example.test/login", 401),
		ex("alice", "POST", "http://api.example.test:443/login", 401),
		ex("alice", "POST", "https://api.example.test/login", 401),
		ex("alice", "POST", "https://api.example.test:80/login", 401),
	})
	if len(entries) != 4 {
		t.Fatalf("non-default port folded into default: %+v", entries)
	}
	e = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://[::1]/login", 401),
		ex("alice", "POST", "https://[0:0:0:0:0:0:0:1]:443/login", 401),
	}))
	if e.Hits != 2 {
		t.Fatalf("IPv6 spelling split: %+v", e)
	}
}

// Browser URL spellings of the auth path still route to
// the auth endpoint: backslash separators and stripped
// tab/newline characters.
func TestWave47BrowserURLSpellings(t *testing.T) {
	for _, raw := range []string{
		`https://api.example.test\login`,
		"https://api.example.test/lo\tgin",
		"https://api.example.test/lo\ngin",
		"https://api.example.test/login..php",
		`https://api.example.test/auth\token`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", raw, 401),
		})
		if len(entries) != 1 {
			t.Errorf("url %q: entries=%+v, want 1", raw, entries)
		}
	}
	for _, raw := range []string{
		"https://api.example.test/logins",
		"https://api.example.test/login-history",
		"https://api.example.test/.login",
	} {
		if entries := Analyze([]models.Exchange{
			ex("alice", "POST", raw, 401),
		}); len(entries) != 0 {
			t.Errorf("lookalike %q: entries=%+v, want none", raw, entries)
		}
	}
}

// A Retry-After header on a 2xx is not a throttle (the
// login served); on 429/503 it is. Lockout phrases stay
// inert on 2xx even in a huge body, and the scan is
// bounded so a huge body cannot stall the inventory.
func TestWave47RetryAfterAndHugeBody(t *testing.T) {
	served := ex("alice", "POST", "https://api.example.test/login", 200)
	served.ResponseHeaders = []models.HeaderRecord{
		{Name: "Retry-After", Present: true},
	}
	e := hardeningOnly(t, Analyze([]models.Exchange{served}))
	if e.Throttled != 0 || e.Verdict != VerdictLoginServed {
		t.Fatalf("2xx Retry-After read as throttle: %+v", e)
	}
	unavailable := ex("alice", "POST", "https://api.example.test/login", 503)
	unavailable.ResponseHeaders = []models.HeaderRecord{
		{Name: "retry-after", Present: true},
	}
	e = hardeningOnly(t, Analyze([]models.Exchange{unavailable}))
	if e.Throttled != 1 || e.Verdict != VerdictThrottleObserved {
		t.Fatalf("503 Retry-After missed: %+v", e)
	}
	huge := exBody("alice", "POST", "https://api.example.test/login", 403,
		`{"error":"account locked"}`+strings.Repeat("x", 4<<20))
	e = hardeningOnly(t, Analyze([]models.Exchange{huge}))
	if e.Throttled != 1 {
		t.Fatalf("lockout phrase in huge body missed: %+v", e)
	}
}

// Nonsense statuses and methods never panic or inject;
// determinism holds under reordering.
func TestWave47BoundariesDeterminism(t *testing.T) {
	input := []models.Exchange{
		ex("alice", "POST", "https://api.example.test/login", 999),
		ex("alice", "POST", "https://api.example.test/login", 0),
		ex("alice", "POST", "https://api.example.test/login", -1),
		ex("bob", "P\u00a0OST", "https://api.example.test/login", 401),
		ex("bob", "POST", "https://api.example.test/login", 401),
	}
	first := Analyze(input)
	reversed := make([]models.Exchange, len(input))
	for i, e := range input {
		reversed[len(input)-1-i] = e
	}
	if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
		t.Fatalf("reordering changed result:\n%+v\n%+v", got, first)
	}
	for _, e := range first {
		if strings.Contains(e.Detail(), "\n") ||
			strings.ContainsAny(e.Method, " \u00a0") {
			t.Fatalf("injection survived: %+v", e)
		}
	}
}
