package autocompleteguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const reviewBody = `<form method="post"><input name="card_number" autocomplete="cc-number"></form>`

func reviewEx(url, label, method string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, Status: 200,
		URL: url, ResponseBody: reviewBody}
}

func TestReviewIdentityMethodOrigin(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("https://app.example.test/pay", "alice", "GET"),
		reviewEx("https://app.example.test/pay", "𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓"),
		reviewEx("https://other.example.test/pay", "bob", "GET"),
	})
	if len(entries) != 2 {
		t.Fatalf("math twin split or origins pooled: %+v", entries)
	}
	for _, e := range entries {
		if len(e.Identities) != 1 {
			t.Fatalf("identities = %v", e.Identities)
		}
	}
}

func TestReviewSecretLabelsAndSegments(t *testing.T) {
	for _, label := range []string{
		"whsec_1234567890abcdef", "alice,bob", "alice@localhost",
		"password=hunter2secret", "npm_1234567890abcdef",
	} {
		entries := Analyze([]models.Exchange{
			reviewEx("https://app.example.test/usr_41/42.json/doc-9/alice@localhost", label, "GET"),
		})
		if len(entries) != 1 {
			t.Fatalf("label %q entries = %+v", label, entries)
		}
		e := entries[0]
		joined := strings.Join(e.Identities, " ") + " " + e.Template + " " + e.Detail()
		for _, leak := range []string{label, "usr_41", "42.json", "doc-9", "alice@localhost"} {
			if strings.Contains(joined, leak) {
				t.Fatalf("label %q leaks %q: %s", label, leak, joined)
			}
		}
	}
}

func TestReviewMathNameHint(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/pay",
			`<form method="get"><input name="𝐜𝐚𝐫𝐝_𝐧𝐮𝐦𝐛𝐞𝐫"></form>`),
	})
	found := false
	for _, e := range entries {
		if e.Verdict == VerdictSensitiveViaGet && e.Loud {
			found = true
		}
	}
	if !found {
		t.Fatalf("math-bold card field invisible: %+v", entries)
	}
}

func TestReviewDetailHandBuilt(t *testing.T) {
	e := Entry{Template: "/usr_41/whsec_1234567890abcdef", Method: "whsec_1234567890abcdef",
		Verdict: "bogus", Hits: -3,
		Identities: []string{"alice", "alice", "alice,bob"},
		Statuses:   []int{200, 200, 99999},
		Shapes:     []string{"payment-card:proper", "payment-card:proper"}}
	d := e.Detail()
	for _, bad := range []string{"whsec_", "usr_41", "-3", "99999",
		"alice, alice", "proper autocomplete;"} {
		if strings.Contains(d, bad) {
			t.Fatalf("detail contains %q: %s", bad, d)
		}
	}
	// Positive control: genuine entry still renders its claim.
	good := Entry{Template: "/pay", Method: "GET", Verdict: VerdictProperAutocomplete,
		Hits: 1, Identities: []string{"alice"}, Statuses: []int{200},
		Shapes: []string{"payment-card:proper"}}
	if !strings.Contains(good.Detail(), "proper autocomplete") {
		t.Fatalf("good detail: %s", good.Detail())
	}
}
