package smuggleguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave5A: Detail must stay bounded and deduped even for a
// hand-built entry (sessionfix precedent: 32 each).
func TestWave5ADetailBoundedDeduped(t *testing.T) {
	e := Entry{Template: "/submit", Method: "POST",
		Verdict: VerdictTEObfuscatedName, Loud: true, Hits: -3}
	for i := 0; i < 100; i++ {
		e.Identities = append(e.Identities, "alice", "")
		e.Headers = append(e.Headers, "transfer_encoding")
		e.Statuses = append(e.Statuses, 200)
	}
	d := e.Detail()
	if strings.Count(d, "alice") != 1 || strings.Count(d, "transfer_encoding") != 1 {
		t.Fatalf("detail not deduped: %s", d)
	}
	if len(d) > 1200 || strings.Contains(d, "-3 hit") {
		t.Fatalf("detail unbounded/negative hits (%d chars): %s", len(d), d)
	}
}

// Wave5A: loopback spellings of one authority (127.1,
// 0x7f000001, IPv4-mapped ::ffff:127.0.0.1, localhost) are
// one origin for grouping, not four.
func TestWave5ALoopbackOriginSpellingsAggregate(t *testing.T) {
	var exchanges []models.Exchange
	for _, host := range []string{
		"localhost", "127.1", "0x7f000001", "[::ffff:127.0.0.1]",
	} {
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:             "http://" + host + "/submit",
			RequestHeaders:  hdr("content-length", "transfer-encoding"),
			ResponseHeaders: hdr(),
		})
	}
	entries := Analyze(exchanges)
	if len(entries) != 1 || entries[0].Hits != 4 {
		t.Fatalf("entries = %+v, want one entry with 4 hits", entries)
	}
}

// Wave5A: browser URL spellings (backslashes for a special
// scheme, leading padding) aggregate with the plain spelling.
func TestWave5ABrowserURLSpellingsAggregate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:             "https://app.example.test/submit",
			RequestHeaders:  hdr("content-length", "transfer-encoding"),
			ResponseHeaders: hdr()},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:             `https:\\app.example.test\submit`,
			RequestHeaders:  hdr("content-length", "transfer-encoding"),
			ResponseHeaders: hdr()},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:             "  https://app.example.test/submit",
			RequestHeaders:  hdr("content-length", "transfer-encoding"),
			ResponseHeaders: hdr()},
	})
	if len(entries) != 1 || entries[0].Hits != 3 || entries[0].Template != "/submit" {
		t.Fatalf("entries = %+v, want one /submit entry with 3 hits", entries)
	}
}

// Wave5A: a quiet obfuscated entry carrying only refusal
// statuses must not claim in Detail that it was served.
func TestWave5AQuietRefusedDetailWording(t *testing.T) {
	d := Entry{Template: "/submit", Method: "POST",
		Verdict: VerdictTEObfuscatedName, Loud: false, Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{400},
		Headers: []string{"transfer_encoding"}}.Detail()
	if !strings.Contains(d, "refused") || strings.Contains(d, "was served") {
		t.Fatalf("detail misstates outcome: %s", d)
	}
}
