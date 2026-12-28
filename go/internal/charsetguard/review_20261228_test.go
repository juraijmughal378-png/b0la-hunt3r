package charsetguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: the Encoding Standard maps
// iso-2022-cn / hz-gb-2312 / replacement to the
// replacement encoding — stateful/legacy labels a
// sniffing browser can be tricked with, like UTF-7.
func TestReviewReplacementCharsetLabelsDangerous(t *testing.T) {
	for _, cs := range []string{"iso-2022-cn", "iso-2022-cn-ext", "hz-gb-2312", "replacement"} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", `<html><head><meta charset="`+cs+`"></head></html>`),
		})
		e, ok := verdicts(entries)[VerdictDangerousCharset]
		if !ok || !e.Loud {
			t.Fatalf("charset %s entries = %+v", cs, entries)
		}
	}
	// Positive control: a plain legacy charset stays a
	// quiet non-UTF-8 inventory entry, not dangerous.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", `<html><head><meta charset="iso-8859-1"></head></html>`),
	})
	if _, ok := verdicts(entries)[VerdictDangerousCharset]; ok {
		t.Fatalf("control entries = %+v", entries)
	}
}
