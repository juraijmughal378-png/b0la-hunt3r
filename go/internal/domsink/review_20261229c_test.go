package domsink

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass: srcdoc is a nested document
// only on an <iframe>, and a sandbox without
// allow-scripts (first duplicate sandbox attribute
// wins) stops its scripts; a script after a frameset
// ("after frameset" mode) is an ignored token too.
func TestReview20261229cSrcdocSandboxAndElement(t *testing.T) {
	inner := `<script>el.innerHTML=location.hash</script>`
	for _, body := range []string{
		`<iframe sandbox srcdoc="` + inner + `"></iframe>`,
		`<iframe sandbox="allow-same-origin" srcdoc="` + inner + `"></iframe>`,
		`<iframe sandbox="" sandbox="allow-scripts" srcdoc="` + inner + `"></iframe>`,
		`<div srcdoc="` + inner + `"></div>`,
		`<frame srcdoc="` + inner + `">`,
		`<frameset></frameset>` + inner,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Errorf("inert %q judged: %+v", body, entries)
		}
	}
	for _, body := range []string{
		`<iframe srcdoc="` + inner + `"></iframe>`,
		`<iframe sandbox="allow-scripts" srcdoc="` + inner + `"></iframe>`,
		`<iframe sandbox="allow-scripts" sandbox="" srcdoc="` + inner + `"></iframe>`,
		`<iframe srcdoc="<iframe srcdoc='` + inner + `'></iframe>"></iframe>`,
		`<frameset>` + inner + `</frameset>`,
		inner,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if e, ok := verdicts(entries)[VerdictSourceAndSink]; !ok || !e.Loud {
			t.Errorf("live sink %q: %+v", body, entries)
		}
	}
}
