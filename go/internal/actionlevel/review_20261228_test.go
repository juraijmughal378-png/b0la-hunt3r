package actionlevel

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 (wave C): multi-word identity labels
// merging distinct accounts, slug/digit-spelling object
// identity, destructive read-like synonyms and oauth
// credential collections, and hand-built Detail honesty.

func TestReview20261228MultiWordLabelsAreDistinctIdentities(t *testing.T) {
	// "alice smith" and "alice jones" are two accounts;
	// keying on the first field merged them and hid the
	// cross-identity write (enumeration fixed this
	// 2026-12-27; actionlevel still merged).
	f := h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice smith", "GET", "http://lab/api/docs/9", 200),
		h19Ex("alice jones", "PUT", "http://lab/api/docs/9", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded || len(f.Identities) != 2 {
		t.Fatalf("multi-word labels merged: %+v", f)
	}
	// Positive control: the same full label, case-folded,
	// is one identity; a control-character forged tail is
	// injection, not a second account.
	f = h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice smith", "GET", "http://lab/api/docs/9", 200),
		h19Ex("Alice Smith", "PUT", "http://lab/api/docs/9", 200),
		h19Ex("alice\nmallory", "PATCH", "http://lab/api/docs/9", 200),
	}))
	// "alice\nmallory" keys as plain "alice", a third
	// spelling distinct from "alice smith" only if the
	// full label counts; it must not merge with the
	// smith account either way into a fabricated cross
	// write by smith herself.
	for _, id := range f.Identities {
		if strings.Contains(id, "mallory") {
			t.Fatalf("forged label tail printed: %+v", f.Identities)
		}
	}
}

func TestReview20261228SlugAndDigitSpellingsOneObject(t *testing.T) {
	// A slug ID's numeric head is the object: retitling
	// 9-hello to 9-world does not make bob's PUT land on
	// a different object (enumeration slug rule).
	f := h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/api/docs/9-hello", 200),
		h19Ex("bob", "PUT", "http://lab/api/docs/9-world", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded || f.Objects != 1 {
		t.Fatalf("slug retitle split one object: %+v", f)
	}
	// Arabic-Indic and mathematical digits are the digit
	// they render as (enumeration folds Arabic-Indic).
	for _, spelling := range []string{"٩", "۹", "𝟗", "९"} {
		f = h19Only(t, Analyze([]models.Exchange{
			h19Ex("alice", "GET", "http://lab/api/docs/9", 200),
			h19Ex("bob", "PUT", "http://lab/api/docs/"+spelling, 200),
		}))
		if f.Verdict != VerdictCrossWriteSucceeded || f.Objects != 1 {
			t.Fatalf("digit spelling %q split one object: %+v", spelling, f)
		}
	}
	// Positive control: a date segment is not a slug ID,
	// and a different numeric head is a different object.
	f = h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/api/docs/9-hello", 200),
		h19Ex("bob", "PUT", "http://lab/api/docs/10-hello", 200),
	}))
	if f.Verdict == VerdictCrossWriteSucceeded || f.Objects != 2 {
		t.Fatalf("distinct slug objects pooled: %+v", f)
	}
}

func TestReview20261228DestructiveSynonymsAndOAuthCollection(t *testing.T) {
	// POST .../export/purge destroys; the read-like head
	// must not launder a destructive tail into a read.
	for _, tail := range []string{"export/purge", "search/wipe", "validateAndErase"} {
		f := h19Only(t, Analyze([]models.Exchange{
			h19Ex("alice", "GET", "http://lab/api/docs/9", 200),
			h19Ex("bob", "POST", "http://lab/api/docs/9/"+tail, 200),
		}))
		if f.Verdict != VerdictCrossWriteSucceeded {
			t.Fatalf("destructive tail %q read as read: %+v", tail, f)
		}
	}
	// Positive control: a plain export POST stays a read.
	f := h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/api/docs/9", 200),
		h19Ex("bob", "POST", "http://lab/api/docs/9/export", 200),
	}))
	if f.Verdict == VerdictCrossWriteSucceeded || f.Writes != 0 {
		t.Fatalf("plain export fabricated a write: %+v", f)
	}
	// /oauth/<uuid> names credential material like
	// /sessions/<uuid>: not an object family.
	if got := Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/oauth/9f2c1a4b-1111-4222-8333-444455556666", 200),
		h19Ex("bob", "DELETE", "http://lab/oauth/9f2c1a4b-1111-4222-8333-444455556666", 200),
	}); len(got) != 0 {
		t.Fatalf("oauth credential collection inventoried: %+v", got)
	}
}

func TestReview20261228DetailHandBuiltHonesty(t *testing.T) {
	// A hand-built template carrying a raw object ID, and
	// a token-shaped origin label, must not print through
	// Detail (enumeration re-folds its family segments).
	f := Family{
		Template: "/api/users/987654321",
		Origin:   "https://a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6.lab",
		Verdict:  VerdictOwnOnly, Writes: 1,
	}
	d := f.Detail()
	if strings.Contains(d, "987654321") ||
		strings.Contains(d, "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6") {
		t.Fatalf("hand-built Detail leaked raw ID/token host: %s", d)
	}
	// Counts positively refuting the verdict downgrade
	// the claim: refused with a recorded success,
	// own-only with cross writes recorded. (Zero counts
	// are unset in a hand-built struct, not refutation.)
	f = Family{Template: "/api/docs/{id}", Verdict: VerdictCrossWriteRefused,
		CrossWrites: 2, CrossWriteSuccesses: 1}
	if d := f.Detail(); strings.Contains(d, "every one refused") {
		t.Fatalf("refuted refused claim printed: %s", d)
	}
	f = Family{Template: "/api/docs/{id}", Verdict: VerdictOwnOnly,
		Writes: 3, CrossWrites: 1}
	if d := f.Detail(); strings.Contains(d, "never on an object another identity") {
		t.Fatalf("refuted own-only claim printed: %s", d)
	}
	// Positive control: consistent counts still claim, and
	// an ordinary template/origin still prints.
	f = Family{Template: "/api/docs/{id}", Origin: "https://lab.example.test",
		Verdict: VerdictCrossWriteRefused, CrossWrites: 2, CrossWriteRefusals: 2}
	d = f.Detail()
	if !strings.Contains(d, "every one refused") ||
		!strings.Contains(d, "https://lab.example.test/api/docs/{id}") {
		t.Fatalf("consistent Detail suppressed: %s", d)
	}
}
