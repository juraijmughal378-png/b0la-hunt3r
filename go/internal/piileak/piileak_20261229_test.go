package piileak

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// fakeIBAN20261229 builds a checksum-valid IBAN-shaped
// value at runtime from invented parts; it is not a real
// account identifier.
func fakeIBAN20261229() string {
	bban := "NWBK" + "123456" + "78901234"
	rearranged := bban + "GB00"
	mod := 0
	for _, r := range rearranged {
		if r >= '0' && r <= '9' {
			mod = (mod*10 + int(r-'0')) % 97
		} else {
			n := int(r-'A') + 10
			mod = (mod*10 + n/10) % 97
			mod = (mod*10 + n%10) % 97
		}
	}
	return fmt.Sprintf("GB%02d%s", 98-mod, bban)
}

func group4(s string) string {
	parts := []string{}
	for len(s) > 4 {
		parts = append(parts, s[:4])
		s = s[4:]
	}
	return strings.Join(append(parts, s), " ")
}

// An IBAN embedded in free text under a generic field is
// the same loud data as a whole-value IBAN: the embedded
// scan already covers SSN/card/email, so a sentence must
// not hide the IBAN shape (grouped or compact spelling).
func TestLaneLEmbeddedIBANInFreeText(t *testing.T) {
	iban := fakeIBAN20261229()
	for _, note := range []string{
		"wire to " + group4(iban) + " please",
		"payout ref:" + iban + " confirmed",
	} {
		body := fmt.Sprintf(`{"note":%q}`, note)
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/notes/7", 200, body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictPIIValue ||
			entries[0].Shape != "iban" || !entries[0].Loud {
			t.Errorf("note %q: entries=%+v, want one loud iban value shape", note, entries)
		}
		if len(entries) == 1 && strings.Contains(entries[0].Detail(), iban) {
			t.Errorf("detail leaked the value: %s", entries[0].Detail())
		}
	}
	// Positive control: the whole-value IBAN still flags.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/notes/7", 200,
			fmt.Sprintf(`{"ref":%q}`, iban)),
	})
	if len(entries) != 1 || entries[0].Shape != "iban" || !entries[0].Loud {
		t.Errorf("whole-value control: entries=%+v, want loud iban", entries)
	}
	// Benign controls: a checksum-invalid lookalike in a
	// sentence and an ordinary note stay quiet.
	invalid := iban[:len(iban)-1] + "5" // last digit 4 -> 5 breaks mod-97
	for _, note := range []string{
		"wire to " + group4(invalid) + " please",
		"wire transfer confirmed, thank you",
	} {
		body := fmt.Sprintf(`{"note":%q}`, note)
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/notes/7", 200, body),
		}); len(got) != 0 {
			t.Errorf("control note %q: entries=%+v, want none", note, got)
		}
	}
}
