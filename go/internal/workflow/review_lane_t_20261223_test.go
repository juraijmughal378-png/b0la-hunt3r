package workflow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane T adversarial review, 2026-12-23.

// Leading-zero ports split one host into two object
// spaces and hid the cross.
func TestLaneTPortSpellingGroups(t *testing.T) {
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://lab:0443/orders/1001/cancel", 200),
		ex("bob", "POST", "https://lab/orders/1001/cancel", 200),
	}))
	if entry.Verdict != VerdictCrossServed || entry.Host != "lab" {
		t.Fatalf("leading-zero default port split: %+v", entry)
	}
	entry = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab:08080/orders/1001/cancel", 200),
		ex("bob", "POST", "http://lab:8080/orders/1001/cancel", 200),
	}))
	if entry.Verdict != VerdictCrossServed || entry.Host != "lab:8080" {
		t.Fatalf("leading-zero port split: %+v", entry)
	}
}

// Legacy IPv4 and loopback spellings are one host.
func TestLaneTHostSpellingGroups(t *testing.T) {
	for _, pair := range [][2]string{
		{"http://127.1/orders/1001/cancel", "http://127.0.0.1/orders/1001/cancel"},
		{"http://localhost/orders/1001/cancel", "http://[::1]/orders/1001/cancel"},
		{"http://0x7f000001/orders/1001/cancel", "http://localhost/orders/1001/cancel"},
	} {
		entry := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "POST", pair[0], 200),
			ex("bob", "POST", pair[1], 200),
		}))
		if entry.Verdict != VerdictCrossServed {
			t.Errorf("%s vs %s split: %+v", pair[0], pair[1], entry)
		}
	}
	// A different loopback port is still a different space.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://127.0.0.1:8080/orders/1001/cancel", 200),
		ex("bob", "POST", "http://localhost:9090/orders/1001/cancel", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("loopback ports merged: %+v", entries)
	}
}

// A percent-encoded host made url.Parse reject the whole
// exchange; the transition vanished from the inventory.
func TestLaneTPercentEncodedHost(t *testing.T) {
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://%6cab/orders/1001/cancel", 200),
		ex("bob", "POST", "http://lab/orders/1001/cancel", 200),
	}))
	if entry.Verdict != VerdictCrossServed || entry.Host != "lab" {
		t.Fatalf("percent-encoded host dropped/split: %+v", entry)
	}
	// A decoded structural character stays undecoded junk,
	// never a fabricated host split.
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab%2Fevil.example/orders/1001/cancel", 200),
	}); len(entries) != 0 {
		t.Fatalf("encoded-slash host fabricated entry: %+v", entries)
	}
}

// Duplicate/combined override headers: a first "GET" hid
// the tunnelled verb behind it.
func TestLaneTOverrideHeaderValues(t *testing.T) {
	mk := func(values ...string) models.Exchange {
		e := ex("alice", "GET", "http://lab/orders/1001/cancel", 200)
		for _, v := range values {
			e.RequestHeaders = append(e.RequestHeaders,
				models.HeaderRecord{Name: "X-HTTP-Method-Override", Value: v, Present: true})
		}
		return e
	}
	for _, e := range []models.Exchange{mk("GET", "DELETE"), mk("GET, DELETE")} {
		if entries := Analyze([]models.Exchange{e}); len(entries) != 1 {
			t.Fatalf("override header values %+v hid the verb: %+v", e.RequestHeaders, entries)
		}
	}
	if entries := Analyze([]models.Exchange{mk("GET")}); len(entries) != 0 {
		t.Fatalf("safe override invented a transition: %+v", entries)
	}
}

// share is an ACL state transition; export is a read and
// stays out of the vocabulary.
func TestLaneTShareTransitionExportQuiet(t *testing.T) {
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/documents/1001/share", 200),
		ex("bob", "POST", "http://lab/documents/1001/share", 200),
	}))
	if entry.Verdict != VerdictCrossServed ||
		len(entry.Transitions) != 1 || entry.Transitions[0] != "share" {
		t.Fatalf("share transition missing: %+v", entry)
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/documents/1001/export", 200),
	}); len(entries) != 0 {
		t.Fatalf("export read inventoried as transition: %+v", entries)
	}
}

// Distinct email identities stay distinct in ServedBy
// (redacted with a hash), never collapsing to one name.
func TestLaneTRedactedIdentitiesDistinct(t *testing.T) {
	entry := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice@example.com", "POST", "http://lab/orders/1001/cancel", 200),
		ex("bob@example.com", "POST", "http://lab/orders/1001/cancel", 200),
	}))
	if len(entry.ServedBy) != 2 ||
		strings.Contains(strings.Join(entry.ServedBy, ","), "@") {
		t.Fatalf("servedBy collapsed/leaked: %+v", entry)
	}
}
