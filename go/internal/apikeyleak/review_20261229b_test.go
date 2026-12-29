package apikeyleak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b (lane AA): labelled secrets under
// compound labels with no trigger word (recoveryPhrase,
// masterSeed, hmacKey, deployKey) and a provider key
// JSON-unicode-escaped in the body were missed. Values
// are synthetic runtime shapes only.
func TestReview20261229bLabelledCompoundsAndEscapedKey(t *testing.T) {
	secret := strings.Join([]string{"Zq9W", "8e7R", "6t5Y", "4u3I", "2o1P", "0aSd", "F9gH"}, "")
	for _, label := range []string{
		"recoveryPhrase", "masterSeed", "backupSeed",
		"seedWords", "hmacKey", "aesKey", "pgpKey",
		"deployKey", "preSharedKey", "recovery_phrase",
		"master_seed", "hmac_key",
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://lab.test/api/me", 200, "",
				`{"`+label+`":"`+secret+`"}`),
		})
		if len(got) == 0 {
			t.Errorf("label %q: no entry, want labelled secret", label)
		}
		for _, e := range got {
			if strings.Contains(e.Endpoint+e.Pattern+e.Verdict, secret) {
				t.Errorf("label %q: entry echoes the value: %+v", label, e)
			}
		}
	}
	// JSON-escaped provider key: the parsed value is the
	// key, so the raw spelling must not dodge the scan.
	escaped := `{"value":"ghp` + "\\u005f" + strings.Repeat("Ab1", 12) + `"}`
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab.test/api/me", 200, "", escaped),
	}); len(got) == 0 {
		t.Errorf("JSON-escaped provider key: no entry")
	}
	// Positive controls: metadata labels stay quiet.
	for _, body := range []string{
		`{"recoveryHint":"` + secret + `"}`,
		`{"seedCount":3}`,
		`{"hmacAlgorithm":"sha256"}`,
	} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://lab.test/api/me", 200, "", body),
		}); len(got) != 0 {
			t.Errorf("lookalike %s flagged: %+v", body, got)
		}
	}
}
