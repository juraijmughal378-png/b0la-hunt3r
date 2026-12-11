package piileak

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Regression tests from the 2026-12-11 extra-session
// Gemini panel review: masked or redacted values must
// NOT flag. The value shapes are strict on purpose —
// an email must be a full address, a card must pass
// Luhn, a phone must be 10–15 digits — so a masked
// value ("a***@b.com", "•••• 1234", "0300-***-4567")
// matches no shape and produces no signal. Field
// names still flag (a field called "email" is
// inventory whatever its value), so these cases use
// generic field names (a field NAMED "phone" still
// flags as quiet inventory by design — the name, not
// the value, is the signal there).
func TestMaskedValuesDoNotFlag(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{
			IdentityLabel: "alice", Method: "GET",
			URL:          "https://api.example.test/v1/users/42",
			Status:       200,
			ResponseBody: `{"contact": "a***@b.com", "card": "•••• 1234", "number": "0300-***-4567", "ref": "XXXX-XXXX-XXXX-1111"}`,
		},
	})
	if len(entries) != 0 {
		t.Fatalf("masked values must not flag: %+v", entries)
	}
}

func TestSeedDataValuesStillFlagByShape(t *testing.T) {
	// The other side of the same review point: a
	// fully-formed value in a response flags even if
	// it looks like seed data — the module cannot tell
	// test data from real data, and says so in the
	// docs. The operator judges the environment.
	entries := Analyze([]models.Exchange{
		{
			IdentityLabel: "alice", Method: "GET",
			URL:          "https://api.example.test/v1/users/42",
			Status:       200,
			ResponseBody: `{"contact": "test@example.test"}`,
		},
	})
	if len(entries) != 1 || entries[0].Shape != "email" {
		t.Fatalf("entries=%+v", entries)
	}
}
