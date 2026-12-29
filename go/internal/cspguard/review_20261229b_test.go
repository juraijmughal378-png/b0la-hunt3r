package cspguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass: "in select" and "in frameset"
// insertion modes ignore a meta token — no element is
// created, so it delivers no policy and must not
// suppress the missing-policy verdict.
func TestReview20261229bMetaInSelectFramesetInert(t *testing.T) {
	meta := `<meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'">`
	ct := []models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/html"}}
	for _, body := range []string{
		`<select>` + meta + `</select>`,
		`<frameset>` + meta + `</frameset>`,
		`<head><select>` + meta + `</select></head>`,
	} {
		entries := Analyze([]models.Exchange{htmlPage(ct, body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML || !entries[0].Loud {
			t.Errorf("inert meta %q: %+v", body, entries)
		}
	}
	// Controls: meta after the select closes and an
	// ordinary meta are still judged.
	for _, body := range []string{
		`<select></select>` + meta,
		`<select><script>1</script></select>` + meta,
		meta,
	} {
		entries := Analyze([]models.Exchange{htmlPage(ct, body)})
		if e, ok := verdicts(entries)[VerdictScriptUnsafeInline]; !ok || !e.Loud {
			t.Errorf("live meta %q: %+v", body, entries)
		}
	}
}
