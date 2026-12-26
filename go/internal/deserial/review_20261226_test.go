package deserial

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(method, url, label string, status int) models.Exchange {
	return models.Exchange{Method: method, URL: url, IdentityLabel: label,
		Status: status, RequestBody: "data=rO0ABXNyABFqYXZh"}
}

func TestReviewDeserialIdentityAndMethod(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("POST", "https://app.test/import", "whsec_abc123secret", 200),
		reviewEx("POST", "https://app.test/import", "alice,bob", 200),
		reviewEx("POST", "https://app.test/import", "alice@localhost", 200),
		reviewEx("POST", "https://app.test/import", "password=hunter2x", 200),
		reviewEx("𝐏𝐎𝐒𝐓", "https://app.test/import", "𝐚𝐥𝐢𝐜𝐞", 200),
		reviewEx("POST", "https://app.test/import", "alice", 200),
	})
	if len(entries) != 1 {
		t.Fatalf("entries=%d %+v", len(entries), entries)
	}
	joined := strings.Join(entries[0].Identities, ",") + entries[0].Detail()
	for _, leak := range []string{"whsec_", "alice,bob", "alice@localhost", "hunter2x", "𝐚"} {
		if strings.Contains(joined, leak) {
			t.Errorf("leak/split %q in %q", leak, joined)
		}
	}
	// alice + math twin aggregate to one identity: total
	// distinct = 4 redacted + alice = 5.
	if len(entries[0].Identities) != 5 {
		t.Errorf("identities=%v", entries[0].Identities)
	}
	if entries[0].Method != "POST" {
		t.Errorf("method=%q", entries[0].Method)
	}
}

func TestReviewDeserialEndpointSegmentsAndHost(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("POST", "https://app.test/usr_41/alice@localhost/whsec_abc123/import", "alice", 200),
		reviewEx("POST", "https://xn--mnchen-3ya.test/import", "alice", 200),
		reviewEx("POST", "https://münchen.test/import", "alice", 200),
		reviewEx("POST", "https://аpp.test/import", "alice", 200), // Cyrillic а
		reviewEx("POST", "https://app.test/import", "alice", 200),
	})
	for _, e := range entries {
		for _, leak := range []string{"usr_41", "alice@localhost", "whsec_"} {
			if strings.Contains(e.Endpoint, leak) {
				t.Errorf("segment leak %q in %q", leak, e.Endpoint)
			}
		}
	}
	// punycode/unicode pool; homograph must not pool with
	// app.test; segment entry distinct: 4 total.
	if len(entries) != 4 {
		t.Fatalf("entries=%d %+v", len(entries), entries)
	}
}

func TestReviewDeserialHandBuiltDetail(t *testing.T) {
	served := Entry{Method: "whsec_abc123", Endpoint: "https://app.test/usr_41",
		Verdict: VerdictDeserializationMarkerServed, Marker: "whsec_abc123",
		Identities: []string{"alice", "alice", "password=hunter2x"},
		Hits:       -3, Statuses: []int{403, 403, 99999}}
	d := served.Detail()
	for _, leak := range []string{"whsec_", "usr_41", "hunter2x", "-3", "99999", "served 2xx"} {
		if strings.Contains(d, leak) {
			t.Errorf("detail leak/claim %q in %q", leak, d)
		}
	}
	refused := Entry{Method: "POST", Endpoint: "/import",
		Verdict: VerdictMarkerRefused, Marker: MarkerJavaSerialized,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
	if strings.Contains(refused.Detail(), "every recorded attempt was refused") {
		t.Errorf("refused claim beside 200: %q", refused.Detail())
	}
	// Positive control: consistent entry still asserts.
	ok := Entry{Method: "POST", Endpoint: "/import",
		Verdict: VerdictDeserializationMarkerServed, Marker: MarkerJavaSerialized,
		Identities: []string{"alice"}, Hits: 2, Statuses: []int{200}}
	if !strings.Contains(ok.Detail(), "served 2xx") {
		t.Errorf("positive control lost: %q", ok.Detail())
	}
}
