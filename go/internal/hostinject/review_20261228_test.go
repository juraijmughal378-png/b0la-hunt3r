package hostinject

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: domain_name and its kin are the
// host parameter under a longer name and evaded the
// inventory entirely.
func TestReview20261228DomainNameParams(t *testing.T) {
	for _, name := range []string{
		"domain_name", "custom_domain", "site_domain", "tenant_domain",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/reset?"+name+"=evil.example.test", 200),
		}))
		if e.Verdict != VerdictHostParamServed {
			t.Fatalf("%s: %+v", name, e)
		}
	}
	// Positive control: an identifier-shaped name is not
	// a host value and stays quiet.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?domain_id=42", 200),
	}); len(entries) != 0 {
		t.Fatalf("domain_id inventoried as host param: %+v", entries)
	}
}

// Review 2026-12-28: an XML body host element evaded
// the body scan.
func TestReview20261228XMLBody(t *testing.T) {
	for _, body := range []string{
		`<request><host>evil.example.test</host></request>`,
		`<request><config><domain_name>evil.example.test</domain_name></config></request>`,
	} {
		e := only(t, Analyze([]models.Exchange{
			exBody("alice", "POST", "https://app.example.test/reset", 200, body),
		}))
		if e.Verdict != VerdictHostParamServed {
			t.Fatalf("body %q: %+v", body, e)
		}
	}
	// Positive control: an XML element that is not a host
	// field stays quiet.
	if entries := Analyze([]models.Exchange{
		exBody("alice", "POST", "https://app.example.test/reset", 200,
			`<request><colour>red</colour></request>`),
	}); len(entries) != 0 {
		t.Fatalf("non-host XML field inventoried: %+v", entries)
	}
}

// Review 2026-12-28: a case-twin identity split, a comma
// identity forged a second identity, a math-bold method
// dropped the exchange, and hand-built Detail printed
// duplicate/bogus statuses.
func TestReview20261228IdentityMethodDetail(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("Alice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice", "\U0001d406\U0001d404\U0001d413",
			"https://app.example.test/reset?host=evil.example.test", 200),
		ex("alice,bob", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
	}))
	if e.Method != "GET" || e.Hits != 3 || len(e.Identities) != 2 {
		t.Fatalf("identity/method spellings split or dropped: %+v", e)
	}
	for _, id := range e.Identities {
		if strings.Contains(id, "alice,bob") {
			t.Fatalf("comma identity forged a second identity: %+v", e)
		}
	}
	hand := Entry{Method: "GET", Endpoint: "https://app.example.test/reset",
		Verdict: VerdictHostParamServed, Param: "host",
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200, 200, 99999, -1}}
	d := hand.Detail()
	if strings.Contains(d, "99999") || strings.Contains(d, "-1") ||
		strings.Count(d, "200") != 1 {
		t.Fatalf("hand-built detail statuses inflated: %q", d)
	}
}
