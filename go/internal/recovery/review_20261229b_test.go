package recovery

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass, duplicate keys: a reset token in
// the shadowed first branch of a duplicated JSON key
// ({"reset_token":"…","reset_token":""}) collapsed away
// last-wins, so a token minted into the response read as
// an ordinary served recovery page.
func TestReview29bDuplicateResponseTokenKey(t *testing.T) {
	value := strings.Join([]string{"fake", "dup", "value", "29"}, "-")
	for _, body := range []string{
		`{"reset_token":"` + value + `","reset_token":""}`,
		`{"data":{"reset_token":"` + value + `"},"data":{}}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/forgot", 200, body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictResetTokenInResponse ||
			len(entries[0].ResponseTokenFields) == 0 {
			t.Errorf("duplicate-shadowed token missed in %s: %+v", body, entries)
		}
		if len(entries) == 1 && strings.Contains(entries[0].Detail(), value) {
			t.Errorf("token value leaked: %+v", entries[0])
		}
	}
	// Positive controls: empty/benign duplicates stay an
	// ordinary served verdict, plain token still flags.
	for _, body := range []string{
		`{"reset_token":"","reset_token":""}`,
		`{"note":"reset_token","note":"x"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/forgot", 200, body),
		})
		if len(entries) != 1 || entries[0].Verdict == VerdictResetTokenInResponse {
			t.Errorf("benign duplicate %s invented: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/forgot", 200,
			`{"reset_token":"`+value+`"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictResetTokenInResponse {
		t.Errorf("plain token control: %+v", entries)
	}
}
