package cachedeception

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: concatenated private field names
// (emailaddress, accesstoken, accountbalance) split into
// no known part and stayed quiet, though they are the
// exact fields the loud verdict exists for.
func TestReview20261228ConcatenatedPrivateFields(t *testing.T) {
	for _, body := range []string{
		`{"emailaddress":"a@example.test"}`,
		`{"useremail":"a@example.test"}`,
		`{"accesstoken":"x"}`,
		`{"accountbalance":42}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/account.css", 200, body),
		}))
		if e.Verdict != VerdictPrivateWithStaticSuffixServed {
			t.Fatalf("body %s stayed quiet: %+v", body, e)
		}
	}
	// Positive controls: lookalike/public fields stay quiet.
	for _, body := range []string{
		`{"tokenized":true}`,
		`{"name":"alice"}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/account.css", 200, body),
		}))
		if e.Verdict != VerdictStaticSuffixServed {
			t.Fatalf("body %s judged private: %+v", body, e)
		}
	}
}

// Review 2026-12-28: a trailing-dot private segment
// (/account./avatar.png, the IIS/Windows dressing) was
// not recognised as private at all, so the shape
// vanished instead of pooling with /account/avatar.png.
func TestReview20261228TrailingDotPrivateSegment(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/account./avatar.png", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/account/avatar.png", 200, privateBody),
	}))
	if e.Verdict != VerdictPrivateWithStaticSuffixServed || e.Hits != 2 ||
		e.Endpoint != "https://app.example.test/account/avatar" {
		t.Fatalf("trailing-dot private segment split/missed: %+v", e)
	}
	// Positive control: a public trailing-dot segment is
	// still ordinary traffic.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/static./app.css", 200, privateBody),
	}); len(got) != 0 {
		t.Fatalf("public asset inventoried: %+v", got)
	}
}

// Review 2026-12-28: a comma in an identity label forged
// a second identity in the joined list, and a hand-built
// Detail with an unknown verdict claimed the refused
// verdict while printing duplicate/bogus statuses.
func TestReview20261228CommaIdentityAndDetail(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice,bob", "GET", "https://app.example.test/account.css", 200, privateBody),
	}))
	if len(e.Identities) != 1 || strings.Contains(e.Identities[0], "alice,bob") ||
		strings.Contains(e.Detail(), "alice,bob") {
		t.Fatalf("comma identity forged a second identity: %+v / %q", e, e.Detail())
	}
	hand := Entry{Method: "GET", Endpoint: "https://app.example.test/account",
		Verdict: "bogus_verdict", Suffix: ".css",
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200, 200, 99999, -1}}
	d := hand.Detail()
	if strings.Contains(d, "99999") || strings.Contains(d, "-1") ||
		strings.Count(d, "200") != 1 || strings.Contains(d, "was not served") {
		t.Fatalf("hand-built detail inflated/misjudged: %q", d)
	}
	// Positive control: the genuine refused verdict still
	// renders its claim.
	refused := hand
	refused.Verdict = VerdictStaticSuffixRefused
	refused.Statuses = []int{403}
	if !strings.Contains(refused.Detail(), "was not served") {
		t.Fatalf("genuine refused detail broken: %q", refused.Detail())
	}
}
