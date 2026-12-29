package charsetguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Third pass 2026-12-29 (encoding aliases): csiso2022kr
// is an Encoding Standard label for the replacement
// encoding, the same dangerous class as iso-2022-cn;
// and a duplicate charset parameter in one Content-Type
// is judged like a duplicate Content-Type record —
// which duplicate a stack reads is stack-dependent, so
// a clean first must not hide a dangerous second.
func TestHardening20261229cEncodingAliases(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a",
			`<html><head><meta charset="csiso2022kr"></head></html>`),
	})
	if e, ok := verdicts(entries)[VerdictDangerousCharset]; !ok || !e.Loud {
		t.Errorf("csiso2022kr entries = %+v, want loud dangerous", entries)
	}
	entries = Analyze([]models.Exchange{
		withCT(page("https://app.example.test/a",
			`<html><head></head></html>`),
			"text/html; charset=utf-8; charset=utf-7"),
	})
	if e, ok := verdicts(entries)[VerdictDangerousCharset]; !ok || !e.Loud {
		t.Errorf("duplicate charset entries = %+v, want loud dangerous", entries)
	}
	// Controls: iso-2022-kr itself is a real legacy
	// encoding, and a single utf-8 charset stays good.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/a",
			`<html><head><meta charset="iso-2022-kr"></head></html>`),
	})
	if _, ok := verdicts(entries)[VerdictDangerousCharset]; ok {
		t.Errorf("iso-2022-kr flagged dangerous: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		withCT(page("https://app.example.test/a",
			`<html><head></head></html>`),
			"text/html; charset=utf-8; charset=utf-8"),
	})
	if _, ok := verdicts(entries)[VerdictDangerousCharset]; ok {
		t.Errorf("duplicate utf-8 flagged dangerous: %+v", entries)
	}
	if _, ok := verdicts(entries)[VerdictUTF8Early]; !ok {
		t.Errorf("duplicate utf-8 entries = %+v, want utf8-early", entries)
	}
}
