package pathnorm

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass: IIS %u escapes are
// decoded for slash/backslash/dot/?/#, but %u003b (';')
// was not — so a matrix parameter spelled that way
// canonicalised to a distinct template, carried no
// shape, leaked its value into the template, and
// canonical-refused evidence never promoted it.
func TestReviewUEncodedSemicolonMatrixParam(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/admin", 403),
		ex("alice", "GET",
			"https://h.test/admin%u003bjsessionid=secretvalue", 200),
	})
	e := only(t, entries)
	if e.Verdict != VerdictVariantServedCanonicalRefused || !e.Loud ||
		e.Template != "/admin" || !hasShape(e, ShapeMatrixParam) {
		t.Errorf("%%u003b matrix variant: %+v", e)
	}
	if strings.Contains(e.Template+e.Detail(), "secretvalue") {
		t.Errorf("matrix value leaked: template=%q detail=%q",
			e.Template, e.Detail())
	}
	// Positive control: the plain canonical spelling
	// served emits nothing.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/admin", 200)}); len(got) != 0 {
		t.Errorf("canonical control: %+v", got)
	}
	// Negative control: the literal text u003b without
	// the percent escape is an ordinary segment.
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h.test/admin-u003b", 200)}); len(got) != 0 {
		t.Errorf("literal u003b control: %+v", got)
	}
}
