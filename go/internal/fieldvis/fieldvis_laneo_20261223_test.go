package fieldvis

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-23 Lane O adversarial review: field-visibility
// sensitive-name matching and field-path recording.

func laneoAnalyze(body string) []Template {
	return Analyze([]models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:8888/api/users/7", 200, body),
	})
}

// A parent key ending in a literal backslash records as
// "pass\\.word"; judging that whole path used to spell
// "password" across the separator and flag the innocent
// child. A dotted single key "pass.word" is still judged
// whole and flags.
func TestLaneOTrailingBackslashParentNotSensitive(t *testing.T) {
	templates := laneoAnalyze(`{"pass\\":{"word":"x","name":"y"}}`)
	if len(templates) != 1 {
		t.Fatalf("templates = %+v, want one", templates)
	}
	if templates[0].Verdict == VerdictSensitive || len(templates[0].SensitiveFields) != 0 {
		t.Fatalf("trailing-backslash parent flagged sensitive: %+v", templates[0])
	}

	templates = laneoAnalyze(`{"pass.word":"x"}`)
	if len(templates) != 1 || templates[0].Verdict != VerdictSensitive {
		t.Fatalf("dotted single key not flagged: %+v", templates)
	}
}

// Sensitivity is judged on the raw key, not the recorded
// path: a long key whose sensitive suffix falls past the
// display cap used to record truncated and read clean.
func TestLaneOLongKeySensitiveSuffixStillFlagged(t *testing.T) {
	long := strings.Repeat("a", 300) + "_password"
	templates := laneoAnalyze(`{"` + long + `":"x","name":"y"}`)
	if len(templates) != 1 || templates[0].Verdict != VerdictSensitive {
		t.Fatalf("long sensitive key not flagged: %+v", templates)
	}
	if len(templates[0].SensitiveFields) != 1 {
		t.Fatalf("sensitive fields = %v, want the one long key", templates[0].SensitiveFields)
	}
	// The recorded name stays capped.
	if len(templates[0].SensitiveFields[0]) > maxDisplayLen+16 {
		t.Fatalf("recorded field not capped: %d chars", len(templates[0].SensitiveFields[0]))
	}
}

// Leet runs/edges, digit suffixes after leet spellings and
// capital homoglyphs match; whole-token lookalikes
// (author, shipping, …) stay clean.
func TestLaneOSensitiveNameSpellings(t *testing.T) {
	for _, name := range []string{
		"p@ssword", "pa$$word", "$ecret", "@dmin",
		"passw0rd", "passw0rd1", "t0ken2", "r0le",
		"Ѕecret", "Іban", "Јwt", "passwordHash", "api_keys",
		"token@host", "password@123",
	} {
		if !isSensitiveName(name) {
			t.Errorf("isSensitiveName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{
		"author", "authorName", "shipping", "shippingAddress",
		"discardCount", "secretary", "hashtag", "roleplay",
		"tokenized", "enrolledCount", "name", "email",
	} {
		if isSensitiveName(name) {
			t.Errorf("isSensitiveName(%q) = true, want false", name)
		}
	}
}
