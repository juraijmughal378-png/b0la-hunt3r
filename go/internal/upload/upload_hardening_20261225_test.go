package upload

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AG (2026-12-25): disguised filename field names,
// extensions and identity labels.

func TestAG25DisguisedFieldAndExtension(t *testing.T) {
	for name, body := range map[string]string{
		"cyrillic field":  "{\"fil\u0435name\":\"shell.php\"}",
		"fullwidth field": "{\"\uff46\uff49\uff4c\uff45\uff4e\uff41\uff4d\uff45\":\"shell.php\"}",
		"fullwidth ext":   "{\"filename\":\"shell\uff0e\uff50\uff48\uff50\"}",
		"homoglyph ext":   "{\"filename\":\"shell.p\u04bbp\"}",
		"format ext":      "{\"filename\":\"shell.php\u200b\"}",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/upload", 200, body),
		}))
		if e.Verdict != VerdictExecutableUploadServed || e.Extension != "php" {
			t.Fatalf("%s: disguised upload missed: %+v", name, e)
		}
	}
}

func TestAG25HomoglyphIdentityGroups(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("\u0430lice", "POST", "https://app.example.test/upload", 200, `{"filename":"shell.php"}`),
		ex("alice", "POST", "https://app.example.test/upload", 200, `{"filename":"shell.php"}`),
	}))
	if len(e.Identities) != 1 || e.Identities[0] != "alice" ||
		strings.Contains(e.Detail(), "\u0430lice") {
		t.Fatalf("homoglyph identity split: %+v", e)
	}
}
