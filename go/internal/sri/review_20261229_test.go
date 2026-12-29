package sri

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: an http iframe/frame on an https page is
// active (blockable) mixed content, not passive: it
// loads a whole document a network attacker controls.
func TestReview20261229IframeMixedActive(t *testing.T) {
	for _, body := range []string{
		`<iframe src="http://cdn.example.net/x.html"></iframe>`,
		`<frameset><frame src="http://cdn.example.net/x.html"></frameset>`,
		`<link rel="preload" as="document" href="http://cdn.example.net/x.html">`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if e, ok := verdicts(entries)[VerdictMixedActive]; !ok || !e.Loud {
			t.Errorf("http document load %q not mixed-active: %+v", body, entries)
		}
	}
	// Controls: http image stays passive quiet, https
	// iframe and srcdoc-over-http-src stay quiet,
	// ordinary http script still mixed-active.
	entries := Analyze([]models.Exchange{page(`<img src="http://cdn.example.net/x.png">`)})
	if e, ok := verdicts(entries)[VerdictMixedPassive]; !ok || e.Loud {
		t.Errorf("http image control: %+v", entries)
	}
	for _, body := range []string{
		`<iframe src="https://cdn.example.net/x.html"></iframe>`,
		`<iframe srcdoc="<p>hi</p>" src="http://cdn.example.net/x.html"></iframe>`,
	} {
		for _, e := range Analyze([]models.Exchange{page(body)}) {
			if e.Loud {
				t.Errorf("quiet iframe %q loud: %+v", body, e)
			}
		}
	}
	entries = Analyze([]models.Exchange{page(`<script src="http://cdn.example.net/x.js"></script>`)})
	if e, ok := verdicts(entries)[VerdictMixedActive]; !ok || !e.Loud {
		t.Errorf("http script control: %+v", entries)
	}
}
