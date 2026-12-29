package cachedeception

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane K: private-looking segments beyond the
// original nine (invoices, payments, checkout,
// subscriptions, security, inbox, messages, notifications,
// customers) dressed in a static suffix were invisible,
// and a private body carrying ssn/iban/passport/salary/
// cardNumber field names did not count as private-looking.
func TestLaneKPrivateSegmentsAndFields20261229(t *testing.T) {
	body := `{"email":"alice@example.test","balance":42}`
	for _, seg := range []string{
		"invoice", "invoices", "payment", "payments", "checkout",
		"subscription", "subscriptions", "security", "inbox",
		"message", "messages", "notification", "notifications",
		"customer", "customers",
	} {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL:    "https://app.example.test/" + seg + ".css",
			Status: 200, ResponseBody: body,
		}})
		if len(es) != 1 || es[0].Verdict != VerdictPrivateWithStaticSuffixServed {
			t.Errorf("segment %s: got %v, want one %s entry", seg, es, VerdictPrivateWithStaticSuffixServed)
		}
	}
	for _, field := range []string{
		"ssn", "iban", "passport", "salary", "cardNumber",
		"phoneNumber", "accountNumber", "dateOfBirth",
	} {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL:    "https://app.example.test/account.css",
			Status: 200, ResponseBody: `{"` + field + `":"x"}`,
		}})
		if len(es) != 1 || es[0].Verdict != VerdictPrivateWithStaticSuffixServed {
			t.Errorf("field %s: got %v, want one %s entry", field, es, VerdictPrivateWithStaticSuffixServed)
		}
	}
	// Positive controls: a public segment stays ignored, a
	// refused deception spelling stays refused, and a body
	// with only a name field stays shape-only.
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL:    "https://app.example.test/public.css",
		Status: 200, ResponseBody: body,
	}})
	if len(es) != 0 {
		t.Errorf("public segment: got %v, want none", es)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL:    "https://app.example.test/invoices.css",
		Status: 403, ResponseBody: body,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictStaticSuffixRefused {
		t.Errorf("refused invoices: got %v, want %s", es, VerdictStaticSuffixRefused)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL:    "https://app.example.test/account.css",
		Status: 200, ResponseBody: `{"name":"alice"}`,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictStaticSuffixServed {
		t.Errorf("name-only body: got %v, want %s", es, VerdictStaticSuffixServed)
	}
}
