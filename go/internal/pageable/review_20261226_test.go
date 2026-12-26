package pageable

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-9 review 2026-12-26.
func TestReviewDisguisedParamAndMethod(t *testing.T) {
	for _, url := range []string{
		"https://api.example.test/orders?𝐥imit=5000",
		"https://api.example.test/orders?limit\u200b=5000",
		"https://api.example.test/orders?li\u0301mit=5000",
		"https://api.example.test/orders?limit=𝟓𝟎𝟎𝟎",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", url, 200, `[]`)})
		if !verdicts(entries)[VerdictLargePage] {
			t.Fatalf("url %q entries = %+v, want large page", url, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "𝐆𝐄𝐓", "https://api.example.test/orders?limit=5000", 200, `[]`),
	})
	if !verdicts(entries)[VerdictLargePage] {
		t.Fatalf("math GET entries = %+v", entries)
	}
	// Positive control: small page stays quiet.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/orders?limit=25", 200, `[]`),
	})
	if len(entries) != 0 {
		t.Fatalf("positive control entries = %+v", entries)
	}
}

func TestReviewIdentityLeaksAndTwin(t *testing.T) {
	for _, label := range []string{
		"whsec_4f8c2e91a7b34d05", "alice,bob", "alice@localhost",
		"password=hunter2secret",
	} {
		entries := Analyze([]models.Exchange{
			ex(label, "GET", "https://api.example.test/orders?limit=5000", 200, `[]`),
		})
		if len(entries) != 1 {
			t.Fatalf("label %q entries = %+v", label, entries)
		}
		joined := strings.Join(entries[0].Identities, ",") + entries[0].Detail()
		if strings.Contains(joined, label) || strings.Contains(joined, "hunter2secret") {
			t.Fatalf("label %q leaked: %s", label, joined)
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/orders?limit=5000", 200, `[]`),
		ex("𝐚lice", "GET", "https://api.example.test/orders?limit=5000", 200, `[]`),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 1 {
		t.Fatalf("math twin split: %+v", entries)
	}
}

func TestReviewCrossHostNotPooled(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/orders?limit=5000", 200, `[]`),
		ex("bob", "GET", "https://other.example.test/orders?limit=5000", 200, `[]`),
	})
	if len(entries) != 2 {
		t.Fatalf("cross-host pooled: %+v, want 2", entries)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	d := Entry{
		Template: "/orders", Method: "GET", Verdict: VerdictLargePage,
		Param: "whsec_4f8c2e91a7b34d05", MaxPageSize: 5, Hits: -2,
		Identities: []string{"alice", "alice"}, Statuses: []int{200, 200, 999},
	}.Detail()
	if strings.Contains(d, "whsec_") || strings.Contains(d, "-2") ||
		strings.Contains(d, "999") || strings.Count(d, "alice") != 1 ||
		strings.Contains(d, "largest") {
		t.Fatalf("hand-built Detail dishonest/leaky: %s", d)
	}
}
