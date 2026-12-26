package domsink

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(method, url, label string) models.Exchange {
	return models.Exchange{Method: method, URL: url, IdentityLabel: label,
		Status: 200, ResponseBody: "<html><script>el.innerHTML = location.hash</script></html>"}
}

func TestReviewDomsinkIdentityMethodOrigin(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("GET", "https://app.test/page", "whsec_abc123secret"),
		reviewEx("GET", "https://app.test/page", "alice,bob"),
		reviewEx("GET", "https://app.test/page", "alice@localhost"),
		reviewEx("GET", "https://app.test/page", "password=hunter2x"),
		reviewEx("𝐆𝐄𝐓", "https://app.test/page", "𝐚𝐥𝐢𝐜𝐞"),
		reviewEx("GET", "https://app.test/page", "alice"),
		reviewEx("GET", "https://other.test/page", "alice"),
	})
	if len(entries) != 2 {
		t.Fatalf("entries=%d (origin pooling?) %+v", len(entries), entries)
	}
	for _, e := range entries {
		joined := strings.Join(e.Identities, ",") + e.Detail()
		for _, leak := range []string{"whsec_", "alice,bob", "alice@localhost", "hunter2x", "𝐚", "𝐆"} {
			if strings.Contains(joined, leak) {
				t.Errorf("leak/split %q in %q", leak, joined)
			}
		}
	}
}

func TestReviewDomsinkSegmentsAndDetail(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("GET", "https://app.test/usr_41/alice@localhost/whsec_abc123/page", "alice"),
	})
	if len(entries) != 1 {
		t.Fatalf("entries=%d", len(entries))
	}
	for _, leak := range []string{"usr_41", "alice@localhost", "whsec_"} {
		if strings.Contains(entries[0].Template, leak) {
			t.Errorf("segment leak %q in %q", leak, entries[0].Template)
		}
	}
	hand := Entry{Template: "/usr_41", Method: "whsec_abc123", Verdict: "bogus",
		Identities: []string{"alice", "alice"}, Hits: -3,
		Statuses: []int{200, 200, 99999}, Sinks: []string{"innerHTML"}}
	d := hand.Detail()
	for _, leak := range []string{"whsec_", "usr_41", "-3", "99999", "no known source"} {
		if strings.Contains(d, leak) {
			t.Errorf("detail leak/claim %q in %q", leak, d)
		}
	}
	ok := Entry{Template: "/page", Method: "GET", Verdict: VerdictSourceAndSink,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
		Sinks: []string{"innerHTML"}, Sources: []string{"location.hash"}}
	if !strings.Contains(ok.Detail(), "possible DOM XSS") {
		t.Errorf("positive control lost: %q", ok.Detail())
	}
}
