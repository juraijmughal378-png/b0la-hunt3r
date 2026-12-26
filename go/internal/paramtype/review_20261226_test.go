package paramtype

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-9 review 2026-12-26.
func TestReviewDisguisedOperatorSubkeys(t *testing.T) {
	for _, url := range []string{
		"https://api.example.test/users?id[$𝐧𝐞]=1",
		"https://api.example.test/users?id[$ne\u200b]=1",
	} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200, URL: url},
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictOperatorObject {
			t.Fatalf("url %q entries = %+v, want operator", url, entries)
		}
	}
	// Positive control: $NE stays a field name (case pin).
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/users?id[$NE]=1"},
	})
	for _, e := range entries {
		if e.Verdict == VerdictOperatorObject {
			t.Fatalf("$NE must stay non-operator: %+v", entries)
		}
	}
}

func TestReviewIdentityLeaksAndTwin(t *testing.T) {
	for _, label := range []string{"whsec_4f8c2e91a7b34d05", "alice,bob", "alice@localhost"} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: label, Method: "GET", Status: 200,
				URL: "https://api.example.test/users?id[$ne]=1"},
		})
		if len(entries) != 1 {
			t.Fatalf("label %q entries = %+v", label, entries)
		}
		joined := strings.Join(entries[0].Identities, ",") + entries[0].Detail()
		if strings.Contains(joined, label) {
			t.Fatalf("label %q leaked: %s", label, joined)
		}
	}
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/users?id[$ne]=1"},
		{IdentityLabel: "𝐚lice", Method: "GET", Status: 200,
			URL: "https://api.example.test/users?id[$ne]=1"},
	})
	if len(entries) != 1 || len(entries[0].Identities) != 1 {
		t.Fatalf("math twin split: %+v", entries)
	}
}

func TestReviewOriginPooling(t *testing.T) {
	mk := func(url string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200, URL: url}
	}
	// Cyrillic homograph host must not pool with the Latin host.
	entries := Analyze([]models.Exchange{
		mk("https://example.test/users?id[$ne]=1"),
		mk("https://еxample.test/users?id[$ne]=1"),
	})
	if len(entries) != 2 {
		t.Fatalf("homograph pooled: %+v, want 2", entries)
	}
	// Punycode and unicode spellings of one host pool.
	entries = Analyze([]models.Exchange{
		mk("https://xn--mnchen-3ya.test/users?id[$ne]=1"),
		mk("https://münchen.test/users?id[$ne]=1"),
	})
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Fatalf("punycode split: %+v, want 1 entry 2 hits", entries)
	}
	// inet_aton loopback pools with localhost.
	entries = Analyze([]models.Exchange{
		mk("http://127.1:3000/users?id[$ne]=1"),
		mk("http://localhost:3000/users?id[$ne]=1"),
	})
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Fatalf("aton split: %+v, want 1 entry 2 hits", entries)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	d := Entry{
		Template: "/users/usr_41", Method: "GET", Param: "id",
		Verdict: "mystery", Hits: -3,
		Identities: []string{"alice", "alice"},
		Statuses:   []int{200, 200, 999},
		Families:   []string{"whsec_4f8c2e91a7b34d05"},
	}.Detail()
	if strings.Contains(d, "whsec_") || strings.Contains(d, "usr_41") ||
		strings.Contains(d, "-3") || strings.Contains(d, "999") ||
		strings.Count(d, "alice") != 1 || strings.Contains(d, "was refused") {
		t.Fatalf("hand-built Detail dishonest/leaky: %s", d)
	}
}
