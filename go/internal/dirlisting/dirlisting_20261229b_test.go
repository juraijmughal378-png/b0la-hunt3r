package dirlisting

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass (nested wrapper): themed listings
// demote the autoindex heading past h4 — an h5/h6 "Index of /"
// heading is the same served listing h2–h4 already judge.
func TestDirlisting20261229bH5H6Heading(t *testing.T) {
	for _, tag := range []string{"h5", "h6"} {
		body := `<html><body><` + tag + `>Index of /backups</` + tag + `>` +
			`<a href="dump.sql">dump.sql</a></body></html>`
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictServed {
			t.Errorf("%s heading: entries=%+v, want one served listing", tag, entries)
		}
	}
	// Positive control: the h1 spelling still flags.
	if entries := Analyze([]models.Exchange{page(apacheListing)}); len(entries) != 1 ||
		entries[0].Verdict != VerdictServed {
		t.Errorf("control: entries=%+v, want served listing", entries)
	}
	// Benign controls: an ordinary h5 heading, and a listing
	// heading quoted inside a script, stay quiet.
	for _, body := range []string{
		`<html><body><h5>Welcome to our downloads</h5></body></html>`,
		`<html><body><h5><script>Index of /backups</script></h5></body></html>`,
	} {
		if got := Analyze([]models.Exchange{page(body)}); len(got) != 0 {
			t.Errorf("control body %q flagged: %+v", body, got)
		}
	}
}
