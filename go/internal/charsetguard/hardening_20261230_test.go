package charsetguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 9 (2026-12-30): BOM/zero-width padding around a
// charset parameter name or value is padding, as
// contenttypeguard already treats it — it must not
// hide a dangerous charset behind a missing/other
// verdict.
func TestHardening20261230BOMCharsetParam(t *testing.T) {
	for _, ct := range []string{
		"text/html; \ufeffcharset=utf-7",
		"text/html; charset=\ufeffutf-7",
		"text/html; charset=\u200butf-7",
	} {
		entries := Analyze([]models.Exchange{
			withCT(page("https://app.example.test/a",
				`<html><head></head></html>`), ct),
		})
		if e, ok := verdicts(entries)[VerdictDangerousCharset]; !ok || !e.Loud {
			t.Errorf("ct %q entries = %+v, want loud dangerous", ct, entries)
		}
	}
	// Positive control: BOM-padded utf-8 is the good shape.
	entries := Analyze([]models.Exchange{
		withCT(page("https://app.example.test/a",
			`<html><head></head></html>`), "text/html; \ufeffcharset=\ufeffutf-8"),
	})
	if _, ok := verdicts(entries)[VerdictUTF8Early]; !ok {
		t.Errorf("bom utf-8 entries = %+v, want utf8-early", entries)
	}
}
