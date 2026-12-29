package oracle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Review 2026-12-29 (lane A): identity and sharee names
// were compared with plain EqualFold/ToLower, while
// proofcontract.FoldIdentityLabel (the bar a finding must
// later clear) folds zero-width/format characters,
// variation selectors, fullwidth spellings and Cyrillic
// lookalikes. So the oracle could CONFIRM a self-replay
// spelled "alice<ZWSP>" / fullwidth / lookalike, and a
// server-declared share with "bob<ZWSP>" (server-controlled
// spelling) did not downgrade. The owner label spelled
// with a format character was the mirror false refusal:
// the registered marker was skipped entirely.

func resultAs(status int, body, as string) replay.Result {
	return replay.Result{
		OwnerLabel: "alice", AccessedAs: as,
		Exchange: models.Exchange{IdentityLabel: as, Method: "GET",
			URL: "http://127.0.0.1/api/notes/1", Status: status, ResponseBody: body},
	}
}

func TestReview20261229SelfSpellingNeverConfirms(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	body := `{"body":"` + marker + `"}`
	for name, as := range map[string]string{
		"zero-width":   "alice\u200b",
		"variation":    "alice\ufe0f",
		"fullwidth":    "\uff41lice",
		"cyrillic-a":   "\u0430lice",
		"soft-hyphen":  "ali\u00adce",
		"combining":    "alice\u0301",
		"bidi-control": "alice\u202e",
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: as, Registry: reg,
			Replay: resultAs(200, body, as)})
		if d.Verdict == Confirmed {
			t.Errorf("%s: self-replay spelled %q confirmed: %+v", name, as, d)
		}
	}
	// Positive control: a genuinely distinct identity
	// still confirms.
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: resultAs(200, body, "bob")})
	if d.Verdict != Confirmed {
		t.Fatalf("distinct identity must still confirm: %+v", d)
	}
	// Mirror false refusal: owner label carrying a format
	// character is still the registered owner.
	d = Judge(Input{OwnerLabel: "alice\u200b", AccessedAs: "bob", Registry: reg,
		Replay: resultAs(200, body, "bob")})
	if d.Verdict != Confirmed {
		t.Errorf("owner label with zero-width must still bind its marker: %+v", d)
	}
	// Presented-as spelled with a format character is the
	// accessed-as identity, not a binding mismatch.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: resultAs(200, body, "bob\u200b")})
	if d.Verdict != Confirmed {
		t.Errorf("presented-as zero-width spelling must bind: %+v", d)
	}
}

func TestReview20261229ShareeSpellingDowngrades(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	for name, sharee := range map[string]string{
		"zero-width": "bob\u200b",
		"fullwidth":  "\uff42\uff4f\uff42",
		"cyrillic-o": "b\u043eb",
		"variation":  "bob\ufe0f",
	} {
		body := `{"body":"` + marker + `","shared_with":["` + sharee + `"]}`
		if _, shared := SharingGrantsForNeedle(body, marker, "bob"); !shared {
			t.Errorf("%s: SharingGrantsForNeedle missed sharee %q", name, sharee)
		}
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: resultAs(200, body, "bob")})
		if d.Verdict == Confirmed {
			t.Errorf("%s: shared-with %q confirmed as BOLA: %+v", name, sharee, d)
		}
		snap := SnapshotFrom(resultAs(200, body, "alice"), marker)
		if !snap.SharedWith("bob") {
			t.Errorf("%s: snapshot SharedWith(bob) missed sharee %q", name, sharee)
		}
	}
	// Positive control: a share with a third party, however
	// spelled, does not downgrade bob's leak.
	body := `{"body":"` + marker + `","shared_with":["carol\u200b"]}`
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: resultAs(200, body, "bob")})
	if d.Verdict != Confirmed {
		t.Errorf("third-party share must not downgrade: %+v", d)
	}
}

func TestReview20261229WriteSelfSpellingRefused(t *testing.T) {
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "alice\u200b", Method: "DELETE"})
	if d.Verdict == Confirmed || !strings.Contains(d.Reason, "distinct") {
		t.Errorf("write self-spelling not refused as same identity: %+v", d)
	}
}
