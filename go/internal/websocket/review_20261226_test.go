package websocket

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: disguised spellings must judge and
// aggregate with the plain form; secret-shaped labels
// never print; homograph hosts never pool; hand-built
// Detail claims only what its own fields support.

func reviewWS(label, method, raw string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, URL: raw, Status: status}
}

func TestReviewMathTwinAndSpellings(t *testing.T) {
	// Math-bold identity twin beside alice must not
	// fabricate a cross-identity serve.
	entries := Analyze([]models.Exchange{
		reviewWS("alice", "GET", "wss://api.example.test/ws", 101),
		reviewWS("𝐚lice", "GET", "wss://api.example.test/ws", 101),
		reviewWS("alicé", "GET", "wss://api.example.test/ws", 101),
	})
	if len(entries) != 1 || entries[0].Verdict == VerdictCrossIdentityServed ||
		len(entries[0].ServedTo) != 1 {
		t.Fatalf("math/combining twin split identity: %+v", entries)
	}
	// Math method, math socket segment and math token
	// parameter name must not evade judgement.
	entries = Analyze([]models.Exchange{
		reviewWS("alice", "𝐆𝐄𝐓", "https://api.example.test/ws", 200),
	})
	if len(entries) != 1 {
		t.Fatalf("math GET evaded socket path: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		reviewWS("alice", "GET", "https://api.example.test/𝐰𝐬", 200),
	})
	if len(entries) != 1 {
		t.Fatalf("math socket segment evaded: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		reviewWS("alice", "GET", "wss://api.example.test/ws?𝐭oken=abc123", 101),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictTokenInURL {
		t.Fatalf("math token param evaded: %+v", entries)
	}
	// Positive control: two real identities still cross.
	entries = Analyze([]models.Exchange{
		reviewWS("alice", "GET", "wss://api.example.test/ws", 101),
		reviewWS("bob", "GET", "wss://api.example.test/ws", 101),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossIdentityServed {
		t.Fatalf("genuine cross-identity lost: %+v", entries)
	}
}

func TestReviewSecretLabelsAndHosts(t *testing.T) {
	for _, label := range []string{
		"whsec_abc123secret", "npm_abc123secret",
		"hf_abc123secret", "password=hunter2secret",
		"alice,bob", "alice@localhost",
	} {
		entries := Analyze([]models.Exchange{
			reviewWS(label, "GET", "wss://api.example.test/ws", 101),
		})
		if len(entries) != 1 {
			t.Fatalf("label %q: %+v", label, entries)
		}
		joined := strings.Join(entries[0].Identities, ",") + entries[0].Detail()
		for _, leak := range []string{"whsec_", "npm_", "hf_abc", "hunter2secret", "alice,bob", "alice@localhost"} {
			if strings.Contains(joined, leak) {
				t.Fatalf("label %q leaked %q: %s", label, leak, joined)
			}
		}
	}
	// Cyrillic homograph host must not pool with the
	// Latin host it imitates.
	entries := Analyze([]models.Exchange{
		reviewWS("alice", "GET", "wss://example.test/ws", 101),
		reviewWS("bob", "GET", "wss://еxample.test/ws", 101),
	})
	if len(entries) != 2 {
		t.Fatalf("homograph host pooled: %+v", entries)
	}
	// Punycode and unicode spellings of one host group.
	entries = Analyze([]models.Exchange{
		reviewWS("alice", "GET", "wss://xn--mnchen-3ya.test/ws", 101),
		reviewWS("bob", "GET", "wss://münchen.test/ws", 101),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossIdentityServed {
		t.Fatalf("punycode/unicode split one origin: %+v", entries)
	}
	// Email-shaped path segment never prints.
	entries = Analyze([]models.Exchange{
		reviewWS("alice", "GET", "wss://api.example.test/ws/alice@localhost", 101),
	})
	if len(entries) != 1 || strings.Contains(entries[0].Endpoint, "alice@localhost") {
		t.Fatalf("email segment printed: %+v", entries)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	d := Entry{Endpoint: "wss://api.example.test/ws", Verdict: VerdictCrossIdentityServed,
		Identities: []string{"alice", "alice"}, ServedTo: []string{"alice", "alice"},
		Hits: -3, Statuses: []int{101, 101}}.Detail()
	if strings.Contains(d, "multiple identities") || strings.Contains(d, "-3") ||
		strings.Contains(d, "alice, alice") {
		t.Fatalf("refuted cross-identity Detail: %s", d)
	}
	d = Entry{Endpoint: "wss://api.example.test/ws", Verdict: VerdictRefused,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}.Detail()
	if strings.Contains(d, "every recorded attempt was refused") {
		t.Fatalf("refuted refused Detail: %s", d)
	}
	d = Entry{Endpoint: "wss://api.example.test/ws", Verdict: VerdictTokenInURL,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{101},
		TokenParams: []string{"whsec_abc123secret"}}.Detail()
	if strings.Contains(d, "whsec_") {
		t.Fatalf("secret token param printed: %s", d)
	}
	// Positive control: consistent Detail unchanged in shape.
	d = Entry{Endpoint: "wss://api.example.test/ws", Verdict: VerdictCrossIdentityServed,
		Identities: []string{"alice", "bob"}, ServedTo: []string{"alice", "bob"},
		Hits: 2, Statuses: []int{101}}.Detail()
	if !strings.Contains(d, "multiple identities (alice, bob)") {
		t.Fatalf("consistent Detail lost: %s", d)
	}
}
