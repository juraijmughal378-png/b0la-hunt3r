package paymentguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestReviewIdentityMethodOriginTemplate(t *testing.T) {
	body := `<script>new PaymentRequest([{supportedMethods: "basic-card"}], ` + detailsArg + `)</script>`
	mk := func(id, method, rawURL string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, Status: 200, URL: rawURL, ResponseBody: body}
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "GET", "https://shop.example.test/usr_41/checkout"),
		mk("𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓", "https://shop.example.test/doc-9/checkout"),
		mk("whsec_"+"x9zz", "GET", "https://other.example.test/usr_41/checkout"),
		mk("alice,bob", "GET", "https://shop.example.test/usr_41/checkout"),
		mk("alice@localhost", "GET", "https://shop.example.test/usr_41/checkout"),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want 2 (one per origin)", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Template, "usr_41") || strings.Contains(e.Template, "doc-9") {
			t.Fatalf("template leaks ID segment: %q", e.Template)
		}
		joined := strings.Join(e.Identities, ",")
		if strings.Contains(joined, "whsec_") || strings.Contains(joined, "alice,bob") ||
			strings.Contains(joined, "alice@localhost") {
			t.Fatalf("identity leak: %v", e.Identities)
		}
		if e.Verdict != VerdictBasicCard {
			t.Fatalf("positive control lost: %+v", e)
		}
	}
}

func TestReviewLoopbackSpellingsNotLoud(t *testing.T) {
	body := `<script>new PaymentRequest([{supportedMethods: "basic-card"}], ` + detailsArg + `)</script>`
	for _, rawURL := range []string{
		"http://127.1:3000/checkout",
		"http://2130706433:3000/checkout",
		"http://0x7f000001:3000/checkout",
		"http://ｌocalhost:3000/checkout",
	} {
		entries := Analyze([]models.Exchange{page(rawURL, body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictBasicCard || entries[0].Loud {
			t.Fatalf("%s: entries = %+v, want quiet basic-card on loopback", rawURL, entries)
		}
	}
	// Positive control: plain http non-loopback stays loud.
	entries := Analyze([]models.Exchange{page("http://shop.example.test/checkout", body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictInsecureContext || !entries[0].Loud {
		t.Fatalf("positive control lost: %+v", entries)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	d := Entry{
		Template: "/usr_41/" + "whsec_" + "x9zz", Method: "whsec_" + "x9zz",
		Verdict: "bogus", Hits: -3,
		Identities: []string{"alice", "alice", "alice,bob"},
		Statuses:   []int{200, 200, 99999},
		Shapes:     []string{"PaymentRequest:basic-card", "whsec_" + "x9zz"},
	}.Detail()
	for _, leak := range []string{"whsec_", "usr_41", "alice,bob", "-3", "99999", "constructs a PaymentRequest"} {
		if strings.Contains(d, leak) {
			t.Fatalf("hand-built Detail leaks/claims %q: %s", leak, d)
		}
	}
	if strings.Count(d, "alice") != 1 || strings.Count(d, "200") != 1 {
		t.Fatalf("hand-built Detail inflates duplicates: %s", d)
	}
}
