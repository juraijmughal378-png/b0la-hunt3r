package actionlevel

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: math-bold/small-cap/combining
// spellings of the owner must not fabricate a
// cross-identity write, and a math-bold sensitive
// collection is still credential material.
func TestReviewDisguisedIdentityAndCollection(t *testing.T) {
	f := h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/api/docs/9", 200),
		h19Ex("𝐚lice", "PUT", "http://lab/api/docs/9", 200),
		h19Ex("ᴀlice", "PATCH", "http://lab/api/docs/9", 200),
		h19Ex("a\u0301lice", "DELETE", "http://lab/api/docs/9", 200),
	}))
	if f.Verdict != VerdictOwnOnly || len(f.Identities) != 1 {
		t.Errorf("disguised owner fabricated cross write: %+v", f)
	}
	if got := Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/api/𝐬essions/9", 200),
		h19Ex("bob", "PUT", "http://lab/api/𝐬essions/9", 200),
	}); len(got) != 0 {
		t.Errorf("disguised sensitive collection inventoried: %+v", got)
	}
	// Positive control: a real second identity still crosses.
	f = h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/api/docs/9", 200),
		h19Ex("bob", "PUT", "http://lab/api/docs/9", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded {
		t.Errorf("genuine cross write missed: %+v", f)
	}
}

// Review 2026-12-26: a Cyrillic-homograph host is a
// different origin from the Latin host it imitates (no
// pooling), while punycode/unicode spellings of one host
// are one origin (no splitting).
func TestReviewHostHomographAndPunycode(t *testing.T) {
	got := Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab.test/api/docs/9", 200),
		h19Ex("bob", "PUT", "http://lаb.test/api/docs/9", 200), // Cyrillic а
	})
	for _, f := range got {
		if f.Verdict == VerdictCrossWriteSucceeded {
			t.Errorf("homograph host pooled with Latin host: %+v", got)
		}
	}
	f := h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://münchen.lab/api/docs/9", 200),
		h19Ex("bob", "PUT", "http://xn--mnchen-3ya.lab/api/docs/9", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded {
		t.Errorf("punycode/unicode split hid cross write: %+v", f)
	}
}

// Review 2026-12-26: hand-built Detail counts that refute
// the verdict must not print the claim, duplicate verbs
// list once, and whsec_/dotless-email labels never print.
func TestReviewDetailRefutedCountsAndSecretLabels(t *testing.T) {
	f := Family{Template: "/api/docs/{id}", Verdict: VerdictCrossWriteSucceeded,
		CrossWriteSuccesses: 0,
		Verbs:               []VerbStat{{Verb: "PUT"}, {Verb: "put"}}}
	if d := f.Detail(); strings.Contains(d, "returned 2xx") ||
		strings.Count(d, "PUT") != 1 {
		t.Errorf("refuted/duplicate Detail printed: %s", d)
	}
	secret := "whsec_" + strings.Repeat("0", 16)
	fam := h19Only(t, Analyze([]models.Exchange{
		h19Ex(secret, "GET", "http://lab/api/docs/9", 200),
		h19Ex("alice@localhost", "PUT", "http://lab/api/docs/9", 200),
	}))
	joined := strings.Join(fam.Identities, ",")
	if strings.Contains(joined, secret) ||
		strings.Contains(joined, "alice@localhost") {
		t.Errorf("secret/dotless-email label printed: %s", joined)
	}
	// Positive control: consistent Detail still claims.
	f = Family{Template: "/api/docs/{id}", Verdict: VerdictCrossWriteSucceeded,
		CrossWriteSuccesses: 2, Verbs: []VerbStat{{Verb: "PUT"}}}
	if d := f.Detail(); !strings.Contains(d, "2 cross-identity") {
		t.Errorf("consistent claim suppressed: %s", d)
	}
}
