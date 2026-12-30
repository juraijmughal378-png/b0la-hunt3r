package hostinject

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AE wave4 (2026-12-30): a host-shaped parameter whose
// value merely names the recorded origin itself is not a
// client-supplied foreign host — legitimate clients echo
// their own host/base URL (tenant routing, canonical-link
// builders), and no absolute URL built from it can leave
// the origin. Flagging it host_param_served/refused is a
// false signal, the host-injection analogue of hpp's
// same-value duplicates. The value is compared in memory
// only and never recorded.
func TestLaneAEOwnHostParamNotFlagged20261230(t *testing.T) {
	own := []models.Exchange{
		ex("alice", "POST", "https://app.example.test/reset?host=app.example.test", 200),
		// Case, trailing dot and default-port spellings of
		// the same authority.
		ex("alice", "POST", "https://app.example.test/reset?host=APP.example.test.:443", 200),
		// URL-form base_url naming the same origin.
		ex("alice", "POST", "https://app.example.test/reset?base_url=https://app.example.test/", 200),
		ex("alice", "POST", "https://app.example.test:8443/reset?host=app.example.test:8443", 200),
		// Refused own-host is not host validation evidence.
		ex("alice", "POST", "https://app.example.test/reset?domain=app.example.test", 403),
		// Duplicate copies that both name the own host.
		ex("alice", "POST", "https://app.example.test/reset?host=app.example.test&host=app.example.test", 200),
	}
	own = append(own, exBody("alice", "POST", "https://app.example.test/reset", 200,
		`{"host":"app.example.test"}`))
	if entries := Analyze(own); len(entries) != 0 {
		t.Fatalf("own-host parameters flagged: %+v", entries)
	}

	// Positive controls: a foreign host still flags, alone,
	// beside an own-host duplicate copy, on a non-default
	// port, behind a userinfo trick, and in a JSON body.
	foreign := []models.Exchange{
		ex("alice", "POST", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice", "POST", "https://app.example.test/dup?host=app.example.test&host=evil.example.test", 200),
		ex("alice", "POST", "https://app.example.test/port?host=app.example.test:8443", 200),
		ex("alice", "POST", "https://app.example.test/trick?base_url=https://app.example.test@evil.example.test/", 200),
	}
	foreign = append(foreign, exBody("alice", "POST", "https://app.example.test/body", 200,
		`{"host":"evil.example.test"}`))
	entries := Analyze(foreign)
	if len(entries) != 5 {
		t.Fatalf("foreign-host controls: want 5 entries, got %+v", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictHostParamServed {
			t.Fatalf("foreign-host control verdict: %+v", e)
		}
	}
	// The duplicate own+foreign exchange records only the
	// foreign copy.
	for _, e := range entries {
		if e.Endpoint == "https://app.example.test/dup" && e.Hits != 1 {
			t.Fatalf("duplicate own+foreign hits = %d, want 1: %+v", e.Hits, e)
		}
	}
}
