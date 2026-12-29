package dirlisting

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass (nested wrapper): a themed listing
// can carry its autoindex heading as the table caption
// instead of a heading element — <caption>Index of
// /backups</caption> over the file table is the same
// served listing the h1–h6 spellings already judge.
func TestDirlisting20261229cCaptionHeading(t *testing.T) {
	body := `<html><body><table><caption>Index of /backups</caption>` +
		`<tr><td><a href="dump.sql">dump.sql</a></td></tr></table></body></html>`
	entries := Analyze([]models.Exchange{page(body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed {
		t.Fatalf("caption heading: entries=%+v, want one served listing", entries)
	}
	// Positive control: the h1 spelling still flags.
	if entries := Analyze([]models.Exchange{page(apacheListing)}); len(entries) != 1 ||
		entries[0].Verdict != VerdictServed {
		t.Errorf("control: entries=%+v, want served listing", entries)
	}
	// Benign controls: an ordinary caption, and a listing
	// heading quoted inside a script in a caption, stay quiet.
	for _, body := range []string{
		`<html><body><table><caption>Quarterly downloads</caption></table></body></html>`,
		`<html><body><table><caption><script>Index of /backups</script></caption></table></body></html>`,
	} {
		if got := Analyze([]models.Exchange{page(body)}); len(got) != 0 {
			t.Errorf("control body %q flagged: %+v", body, got)
		}
	}
}
