package signedurl

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(identity, method, rawURL string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: rawURL, Status: 200}
}

func TestReviewDisguisedParamAndMethod(t *testing.T) {
	for _, param := range []string{"𝐬𝐢𝐠", "ⓢⓘⓖ", "ꜱɪɢ"} {
		entries := Analyze([]models.Exchange{reviewEx("alice", "GET",
			"https://cdn.example/f?"+param+"=abc&expires_in=99999999")})
		if len(entries) != 1 || entries[0].Verdict != VerdictLongLived {
			t.Fatalf("param %q: %+v", param, entries)
		}
	}
	entries := Analyze([]models.Exchange{reviewEx("alice", "𝐆𝐄𝐓",
		"https://cdn.example/f?sig=abc&expires_in=99999999")})
	if len(entries) != 1 || entries[0].Method != "GET" {
		t.Fatalf("math method: %+v", entries)
	}
	entries = Analyze([]models.Exchange{reviewEx("alice", "GET",
		"https://cdn.example/f?sig=abc&expires_in=99999999")})
	if len(entries) != 1 || entries[0].Method != "GET" {
		t.Fatalf("control: %+v", entries)
	}
}

func TestReviewIdentityLeaks(t *testing.T) {
	for _, id := range []string{"alice@localhost", "password=hunter2secret",
		"alice:hunter2secret", "whsec_abc123def456", "npm_abc123def456", "alice,bob"} {
		entries := Analyze([]models.Exchange{reviewEx(id, "GET",
			"https://cdn.example/f?sig=abc&expires_in=99999999")})
		joined := strings.Join(entries[0].Identities, ",") + entries[0].Detail()
		for _, leak := range []string{"alice@localhost", "hunter2secret",
			"whsec_abc123def456", "npm_abc123def456", "alice,bob"} {
			if strings.Contains(joined, leak) {
				t.Fatalf("identity %q leaked %q: %s", id, leak, joined)
			}
		}
	}
	entries := Analyze([]models.Exchange{reviewEx("alice", "GET",
		"https://cdn.example/f?sig=abc&expires_in=99999999")})
	if len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("control identity: %+v", entries[0].Identities)
	}
}

// A homograph host is a different origin and must not pool
// with the Latin host; punycode/unicode spellings of one
// host must group.
func TestReviewHostPoolingAndSplitting(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://example.com/f?sig=abc&expires_in=99999999"),
		reviewEx("alice", "GET", "https://еxample.com/f?sig=def&expires_in=99999999"),
		reviewEx("alice", "GET", "https://xn--bcher-kva.example/f?sig=ghi&expires_in=99999999"),
		reviewEx("alice", "GET", "https://bücher.example/f?sig=jkl&expires_in=99999999"),
	})
	if len(entries) != 3 {
		t.Fatalf("got %d entries, want 3 (homograph separate, punycode grouped): %+v",
			len(entries), entries)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	d := Entry{Method: "GET", Endpoint: "https://cdn.example",
		Verdict: VerdictLongLived, Param: "expires_in",
		Identities: []string{"alice", "alice"}, Hits: -2,
		Statuses: []int{200, 200}, MaxLifetimeSeconds: 5}.Detail()
	if strings.Contains(d, "over the 604800-second threshold") ||
		strings.Contains(d, "-2") || strings.Contains(d, "200, 200") {
		t.Fatalf("hand-built detail overclaims: %s", d)
	}
	d = Entry{Method: "GET", Endpoint: "https://cdn.example",
		Verdict: VerdictLongLived, Param: "expires_in", Hits: 1,
		Statuses: []int{200}, MaxLifetimeSeconds: 99999999}.Detail()
	if !strings.Contains(d, "over the 604800-second threshold") {
		t.Fatalf("control detail changed: %s", d)
	}
}
