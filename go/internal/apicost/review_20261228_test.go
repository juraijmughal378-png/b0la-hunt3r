package apicost

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave K (2026-12-28): MaxObserved pooled every status,
// so a refused limit=5000 beside a served limit=1000
// read as "5000 served" — the opposite of the cap the
// recording evidences. The served verdict must carry
// the served maximum.
func TestReview20261228RefusedMaxNotServed(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/api?limit=5000", 400, "", `{}`),
		ex("alice", "GET", "http://h.test/api?limit=1000", 200, "", `[]`),
	})
	e := find(entries, VerdictLargePageServed)
	if e == nil || e.MaxObserved != 1000 {
		t.Fatalf("served max must be 1000, got %+v", entries)
	}
	// Positive control: a served 5000 still reports 5000.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/api?limit=5000", 200, "", `[]`),
	})
	e = find(entries, VerdictLargePageServed)
	if e == nil || e.MaxObserved != 5000 {
		t.Fatalf("served 5000 must report 5000, got %+v", entries)
	}
}

// Wave K (2026-12-28): Stripe/GitHub cursor spellings
// (starting_after, next_cursor) were not recognised as
// pagination, so a cursored list read as unpaginated.
// Pageable already knows both names.
func TestReview20261228CursorSpellingsArePagination(t *testing.T) {
	list := "[" + strings.Repeat("1,", 149) + "1]"
	for _, u := range []string{
		"http://h.test/api?starting_after=abc",
		"http://h.test/api?next_cursor=abc",
		"http://h.test/api?ending_before=abc",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", u, 200, "", list),
		})
		if find(entries, VerdictUnpaginatedListServed) != nil {
			t.Fatalf("cursored list must not read unpaginated: %s -> %+v", u, entries)
		}
	}
	// Positive control: no cursor at all still flags.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/api", 200, "", list),
	})
	if find(entries, VerdictUnpaginatedListServed) == nil {
		t.Fatalf("unpaginated list must still flag: %+v", entries)
	}
}
