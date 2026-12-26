package apicost

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-8 review (2026-12-26): identity labels were
// recorded verbatim — secret prefixes, credential pairs,
// comma-forged lists and emails must redact.
func TestReviewIdentityLeaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("whsec_0123456789abcdef", "GET", "http://h.test/api/a?limit=5000", 200, "", `[]`),
		ex("alice,bob", "GET", "http://h.test/api/a?limit=5000", 200, "", `[]`),
		ex("password=hunter2secret", "GET", "http://h.test/api/a?limit=5000", 200, "", `[]`),
		ex("alice@example.test", "GET", "http://h.test/api/a?limit=5000", 200, "", `[]`),
		ex("alice@localhost", "GET", "http://h.test/api/a?limit=5000", 200, "", `[]`),
	})
	if len(entries) != 1 {
		t.Fatalf("want one group, got %+v", entries)
	}
	joined := strings.Join(entries[0].Identities, " ") + " " + entries[0].Detail()
	for _, leak := range []string{"whsec_", "hunter2secret", "alice,bob", "alice@example.test", "alice@localhost"} {
		if strings.Contains(joined, leak) {
			t.Fatalf("leak %q in %q", leak, joined)
		}
	}
	if len(entries[0].Identities) != 5 {
		t.Fatalf("distinct redacted identities merged: %+v", entries[0].Identities)
	}
}

// Math-bold method/identity twins aggregate with the
// plain spellings; a secret-shaped method never prints.
func TestReviewMathTwinAndMethod(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/api/a?limit=5000", 200, "", `[]`),
		ex("𝐚lice", "𝐆𝐄𝐓", "http://h.test/api/a?limit=5000", 200, "", `[]`),
		ex("alice", "whsec_0123456789abcdef", "http://h.test/api/b?limit=5000", 200, "", `[]`),
	})
	var get *Entry
	for i := range entries {
		if strings.Contains(entries[i].Method+entries[i].Detail(), "whsec_") {
			t.Fatalf("secret method leaked: %+v", entries[i])
		}
		if entries[i].Method == "GET" {
			get = &entries[i]
		}
	}
	if get == nil || get.Hits != 2 || len(get.Identities) != 1 {
		t.Fatalf("math twin split: %+v", entries)
	}
}

// Punycode/unicode and inet_aton spellings of one origin
// group together; a homograph host must NOT pool with
// the Latin host it imitates.
func TestReviewOriginSpellings(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://xn--mnchen-3ya.example/api/a?limit=5000", 200, "", `[]`),
		ex("alice", "GET", "https://münchen.example/api/a?limit=5000", 200, "", `[]`),
		ex("alice", "GET", "http://127.1/api/b?limit=5000", 200, "", `[]`),
		ex("alice", "GET", "http://localhost/api/b?limit=5000", 200, "", `[]`),
		ex("alice", "GET", "https://example.test/api/c?limit=5000", 200, "", `[]`),
		ex("alice", "GET", "https://еxample.test/api/c?limit=5000", 200, "", `[]`),
	})
	hits := map[string]int{}
	for _, e := range entries {
		hits[e.Endpoint] = e.Hits
	}
	merged, split := 0, 0
	for _, e := range entries {
		if e.Hits == 2 {
			merged++
		}
		if strings.Contains(e.Endpoint, "/api/c") {
			split++
		}
	}
	if merged != 2 || split != 2 {
		t.Fatalf("origin grouping wrong: %+v", entries)
	}
}

// A hand-built entry must not claim a served/refused
// shape its own counts/statuses refute, nor print
// negative/duplicate counts or secret fields.
func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Method: "whsec_0123456789abcdef", Endpoint: "http://h.test/api/usr_41",
		Verdict: VerdictLargePageServed, Kind: KindPaginationLimit, Param: "limit",
		MaxObserved: 5, Hits: -2, Identities: []string{"alice", "alice"},
		Statuses: []int{200, 200}}
	d := e.Detail()
	for _, bad := range []string{"whsec_", "usr_41", "-2", "page of up to 5", "200, 200"} {
		if strings.Contains(d, bad) {
			t.Fatalf("hand-built detail bad %q: %s", bad, d)
		}
	}
	if strings.Count(d, "alice") != 1 {
		t.Fatalf("duplicate identity printed: %s", d)
	}
	e2 := Entry{Method: "GET", Endpoint: "/api/a", Verdict: VerdictRefused,
		Kind: KindPaginationLimit, Param: "limit", MaxObserved: 5000,
		Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}
	if strings.Contains(e2.Detail(), "every recorded attempt was refused") {
		t.Fatalf("refused claim beside 200: %s", e2.Detail())
	}
	// Positive control: genuine served entry still claims.
	e3 := Entry{Method: "GET", Endpoint: "/api/a", Verdict: VerdictLargePageServed,
		Kind: KindPaginationLimit, Param: "limit", MaxObserved: 5000,
		Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}
	if !strings.Contains(e3.Detail(), "page of up to 5000") {
		t.Fatalf("genuine claim lost: %s", e3.Detail())
	}
}
