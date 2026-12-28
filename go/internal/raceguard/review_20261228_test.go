package raceguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave K (2026-12-28): the duplicate-success key hashed
// only the body, so redeeming two DIFFERENT coupons via
// the query string read as a replay of one operation.
func TestReview20261228QueryDistinguishesDuplicates(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://h.test/api/redeem?coupon=AAA", 200, `{}`),
		ex("alice", "POST", "https://h.test/api/redeem?coupon=BBB", 200, `{}`),
	})
	if verdicts(entries)[VerdictDuplicateSuccess] {
		t.Fatalf("different query targets are not duplicates: %+v", entries)
	}
	// Positive controls: the identical request (same
	// query, any parameter order) still duplicates.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://h.test/api/redeem?coupon=AAA&x=1", 200, `{}`),
		ex("alice", "POST", "https://h.test/api/redeem?x=1&coupon=AAA", 200, `{}`),
	})
	e := find(t, entries, VerdictDuplicateSuccess)
	if e.MaxDuplicates != 2 {
		t.Fatalf("identical query must still duplicate: %+v", entries)
	}
}

// Wave K (2026-12-28): a safe query override (_method=GET)
// blocked a real header override behind it — the exact
// precedence bug workflow already fixed and pinned.
func TestReview20261228SafeQueryOverrideDoesNotBlockHeader(t *testing.T) {
	hdr := []models.HeaderRecord{
		{Name: "X-HTTP-Method-Override", Present: true, Value: "DELETE"},
	}
	entries := Analyze([]models.Exchange{
		exH("alice", "GET", "https://h.test/api/redeem?_method=GET", 200, "", hdr),
	})
	if len(entries) == 0 || entries[0].Method != "DELETE" {
		t.Fatalf("header override must win over safe query override: %+v", entries)
	}
	// Positive control: a mutating query override still
	// applies on its own.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/api/redeem?_method=DELETE", 200, ""),
	})
	if len(entries) == 0 || entries[0].Method != "DELETE" {
		t.Fatalf("mutating query override must still apply: %+v", entries)
	}
}
