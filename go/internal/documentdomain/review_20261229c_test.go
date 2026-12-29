package documentdomain

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass: a document.domain assignment
// inside an iframe srcdoc document runs there (unless
// sandboxed without allow-scripts, first duplicate
// sandbox attribute wins); srcdoc on other elements
// and a script after a frameset run nothing.
func TestReview20261229cSrcdocAssignment(t *testing.T) {
	const home = "https://app.example.test/home"
	inner := `<script>document.domain='example.test'</script>`
	for _, body := range []string{
		`<iframe srcdoc="` + inner + `"></iframe>`,
		`<iframe sandbox="allow-scripts" srcdoc="` + inner + `"></iframe>`,
		`<iframe sandbox="allow-scripts" sandbox="" srcdoc="` + inner + `"></iframe>`,
		`<iframe srcdoc="<iframe srcdoc='<script>document.domain=&quot;example.test&quot;</script>'></iframe>"></iframe>`,
		`<frameset>` + inner + `</frameset>`,
		inner,
	} {
		entries := Analyze([]models.Exchange{page(home, body)})
		if e, ok := verdicts(entries)[VerdictAssignment]; !ok || !e.Loud {
			t.Errorf("live assignment %q: %+v", body, entries)
		}
	}
	for _, body := range []string{
		`<iframe sandbox srcdoc="` + inner + `"></iframe>`,
		`<iframe sandbox="" sandbox="allow-scripts" srcdoc="` + inner + `"></iframe>`,
		`<div srcdoc="` + inner + `"></div>`,
		`<frameset></frameset>` + inner,
	} {
		if entries := Analyze([]models.Exchange{page(home, body)}); len(entries) != 0 {
			t.Errorf("inert %q judged: %+v", body, entries)
		}
	}
}
