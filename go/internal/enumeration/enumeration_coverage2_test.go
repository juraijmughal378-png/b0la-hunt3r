package enumeration

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were familyOf's unparseable URL and
// int64-overflow ID, Detail's spread sentence, and the
// sort's family/identity tiebreaks.
func TestFamilyOfEdges(t *testing.T) {
	if _, _, ok := familyOf("://bad url"); ok {
		t.Fatalf("unparseable URL must not yield a family")
	}
	if _, _, ok := familyOf("https://api.example.test/v1/orders/99999999999999999999"); ok {
		t.Fatalf("int64-overflow ID must not yield a family")
	}
	if _, _, ok := familyOf("https://api.example.test/v1/orders/abc"); ok {
		t.Fatalf("non-numeric path must not yield a family")
	}
	if family, id, ok := familyOf("https://api.example.test/v1/orders/4242"); !ok || family != "/v1/orders/{id}" || id != 4242 {
		t.Fatalf("family = %q, %d, %v", family, id, ok)
	}
}

func TestDetailSpread(t *testing.T) {
	e := Entry{Identity: "alice", Family: "/v1/orders/{id}", DistinctIDs: 6, Successes: 6, Verdict: VerdictSpread}
	if got := e.Detail(); !strings.Contains(got, "without a sequential shape") || !strings.Contains(got, "wide access worth an ownership check") {
		t.Fatalf("spread detail = %q", got)
	}
}

func TestSortFamilyAndIdentityTiebreaks(t *testing.T) {
	spread := func(identity, family string) []models.Exchange {
		out := []models.Exchange{}
		for _, id := range []int{10, 30, 50, 70, 90} {
			out = append(out, ex(identity, "https://api.example.test"+family+"/"+itoa(id), 200))
		}
		return out
	}
	exchanges := []models.Exchange{}
	exchanges = append(exchanges, spread("bob", "/v1/orders")...)
	exchanges = append(exchanges, spread("alice", "/v1/orders")...)
	exchanges = append(exchanges, spread("alice", "/v1/invoices")...)
	entries := Analyze(exchanges)
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3: %+v", len(entries), entries)
	}
	// All spread (same rank): family, then identity.
	if entries[0].Family != "/v1/invoices/{id}" || entries[0].Identity != "alice" {
		t.Fatalf("first = %s %s", entries[0].Family, entries[0].Identity)
	}
	if entries[1].Family != "/v1/orders/{id}" || entries[1].Identity != "alice" {
		t.Fatalf("second = %s %s", entries[1].Family, entries[1].Identity)
	}
	if entries[2].Family != "/v1/orders/{id}" || entries[2].Identity != "bob" {
		t.Fatalf("third = %s %s", entries[2].Family, entries[2].Identity)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := []byte{}
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}
