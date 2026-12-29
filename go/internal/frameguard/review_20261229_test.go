package frameguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: a srcdoc document inherits the
// page origin, so sandbox="allow-scripts
// allow-same-origin" on a srcdoc iframe is the classic
// self-defeating combo — the framed script can reach
// the parent and remove its own sandbox — but every
// srcdoc frame was skipped before the sandbox was read.
// A plain srcdoc frame and a restrictive sandbox stay
// uninventoried, as before.
func TestReview20261229SrcdocSandboxEscape(t *testing.T) {
	loud := []string{
		`<iframe srcdoc="<p>hi</p>" sandbox="allow-scripts allow-same-origin"></iframe>`,
		`<iframe sandbox="allow-same-origin allow-scripts" srcdoc="x"></iframe>`,
		`<iframe src="https://widget.example.net/x" srcdoc="x" sandbox="allow-scripts allow-same-origin"></iframe>`,
		// Positive control: the cross-origin combo stays loud.
		`<iframe src="https://widget.example.net/x" sandbox="allow-scripts allow-same-origin"></iframe>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictSandboxEscapeCombo || !entries[0].Loud {
			t.Errorf("srcdoc escape combo %q: %+v, want loud escape combo", body, entries)
		}
	}
	quiet := []string{
		`<iframe srcdoc="<p>hi</p>"></iframe>`,
		`<iframe srcdoc="x" sandbox=""></iframe>`,
		`<iframe srcdoc="x" sandbox="allow-scripts"></iframe>`,
		`<iframe srcdoc="x" sandbox="allow-same-origin"></iframe>`,
	}
	for _, body := range quiet {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Errorf("inert srcdoc shape flagged %q: %+v", body, entries)
		}
	}
}
