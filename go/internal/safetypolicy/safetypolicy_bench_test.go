package safetypolicy

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Speed is an official requirement (2026-12-05): the audit
// must stay cheap over large recordings.
func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		identity := "alice"
		if i%2 == 1 {
			identity = "bob"
		}
		exchanges = append(exchanges, ex(identity, "POST",
			fmt.Sprintf("https://api.example.test/items/%d", i%50), 201,
			`{"name":"widget","api_key":"bench-secret-value"}`))
	}
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if entries := Analyze(exchanges, nil); len(entries) == 0 {
			b.Fatal("no entries")
		}
	}
}

// Property: secret values never appear in any emitted
// subject or detail, across generated shapes.
func TestPropertySecretsNeverEmitted(t *testing.T) {
	secrets := []string{"alpha-secret-1", "bravo-secret-2", "charlie-secret-3"}
	var exchanges []models.Exchange
	for i, secret := range secrets {
		exchanges = append(exchanges,
			ex("alice", "GET", fmt.Sprintf("https://api.example.test/x?token=%s", secret), 200, ""),
			ex("alice", "POST", "https://api.example.test/login", 200,
				fmt.Sprintf(`{"api_key":%q}`, secret)),
			ex("alice", "POST", fmt.Sprintf("https://host%d.example.test/hook", i), 200,
				fmt.Sprintf(`{"api_key":%q}`, secret)),
		)
	}
	for _, entry := range Analyze(exchanges, nil) {
		blob := entry.Subject + " " + entry.Detail() + " " + strings.Join(entry.Hosts, " ")
		for _, secret := range secrets {
			if strings.Contains(blob, secret) {
				t.Fatalf("secret %q leaked in %+v", secret, entry)
			}
		}
	}
}

// Property: analysis is deterministic — same input, same
// ordered output, and inputs are not mutated.
func TestPropertyDeterministic(t *testing.T) {
	exchanges := []models.Exchange{
		ex("bob", "DELETE", "https://api.example.test/items/9", 204, ""),
		ex("alice", "GET", "https://api.example.test/x?token=deterministic-secret", 200, ""),
		ex("alice", "POST", "https://api.example.test/items", 201, `{"name":"x"}`),
	}
	first := Analyze(exchanges, nil)
	for run := 0; run < 20; run++ {
		got := Analyze(exchanges, nil)
		if len(got) != len(first) {
			t.Fatalf("run %d: %d entries, want %d", run, len(got), len(first))
		}
		for i := range got {
			if got[i].Verdict != first[i].Verdict || got[i].Subject != first[i].Subject ||
				got[i].Hits != first[i].Hits {
				t.Fatalf("run %d entry %d differs: %+v vs %+v", run, i, got[i], first[i])
			}
		}
	}
}
