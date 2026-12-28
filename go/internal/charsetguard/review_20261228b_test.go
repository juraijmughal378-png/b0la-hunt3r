package charsetguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass: a UTF-8 BOM outranks
// both the transport charset and the meta prescan in
// encoding determination, so a dangerous declaration
// behind one never decodes anything, and a BOM alone
// is a UTF-8 declaration, not a missing charset.
func TestReviewUTF8BOMOutranksDeclarations(t *testing.T) {
	for _, ex := range []models.Exchange{
		page("https://app.example.test/a",
			"\ufeff<html><head><meta charset=\"utf-7\"></head></html>"),
		withCT(page("https://app.example.test/a",
			"\ufeff<html><head></head></html>"),
			"text/html; charset=utf-7"),
		page("https://app.example.test/a",
			"\ufeff<html><head></head></html>"),
	} {
		entries := Analyze([]models.Exchange{ex})
		e, ok := verdicts(entries)[VerdictUTF8Early]
		if !ok || e.Loud || len(e.Shapes) != 1 || e.Shapes[0] != "bom:utf-8" {
			t.Fatalf("entries = %+v", entries)
		}
		if _, bad := verdicts(entries)[VerdictDangerousCharset]; bad {
			t.Fatalf("dangerous behind BOM: %+v", entries)
		}
	}
	// Positive controls: without a BOM the dangerous
	// meta is loud, and a U+FEFF that is not at byte
	// zero is not a BOM and saves nothing.
	for _, body := range []string{
		`<html><head><meta charset="utf-7"></head></html>`,
		" \ufeff<html><head><meta charset=\"utf-7\"></head></html>",
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", body),
		})
		e, ok := verdicts(entries)[VerdictDangerousCharset]
		if !ok || !e.Loud {
			t.Fatalf("control body %q entries = %+v", body, entries)
		}
	}
}
