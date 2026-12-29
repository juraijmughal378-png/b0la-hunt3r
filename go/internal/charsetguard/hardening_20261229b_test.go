package charsetguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Second pass 2026-12-29: the HTML parser entity-decodes
// attribute values, so <meta charset="utf&#45;7"> declares
// utf-7. The meta scanner kept the raw spelling and
// bucketed it as a legacy charset instead of dangerous.
func TestHardening20261229bMetaCharsetEntity(t *testing.T) {
	for _, body := range []string{
		`<html><head><meta charset="utf&#45;7"></head></html>`,
		`<html><head><meta charset="&#117;tf-7"></head></html>`,
		`<html><head><meta charset="x-user&#45;defined"></head></html>`,
		`<html><head><meta http-equiv="content-type" content="text/html; charset=utf&#45;7"></head></html>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", body),
		})
		if e, ok := verdicts(entries)[VerdictDangerousCharset]; !ok || !e.Loud {
			t.Errorf("missed entity charset %q: %+v", body, entries)
		}
	}
	// Control: an entity spelling of utf-8 is the good shape.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a",
			`<html><head><meta charset="utf&#45;8"></head></html>`),
	})
	if _, ok := verdicts(entries)[VerdictDangerousCharset]; ok {
		t.Errorf("utf-8 entity flagged dangerous: %+v", entries)
	}
	if _, ok := verdicts(entries)[VerdictUTF8Early]; !ok {
		t.Errorf("utf-8 entity entries = %+v, want utf8-early", entries)
	}
}
