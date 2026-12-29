package targetblank

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29c: a submitter's formtarget/formaction
// override the form's target/action, so a benign form
// whose submit button opens a cross-origin _blank context
// carries the same opener exposure as a _blank link.
// Inert carriers (type=button, disabled, no form) and a
// _self override stay quiet; the plain form still fires.
func TestReview20261229cSubmitterFormtarget(t *testing.T) {
	loud := []string{
		`<form action="/submit"><button formtarget="_blank" formaction="https://evil.example.test/submit">go</button></form>`,
		`<form action="https://evil.example.test/submit"><input type="submit" formtarget="_blank"></form>`,
		`<form id="f" action="https://evil.example.test/submit"></form><button form="f" formtarget="_blank">go</button>`,
		// Positive control: the form spelling itself.
		`<form action="https://evil.example.test/submit" target="_blank"><input type="submit"></form>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{page("https://app.example.test/home", body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginNoRel || !entries[0].Loud {
			t.Errorf("submitter shape %q: %+v want loud no-rel", body, entries)
		}
	}
	quiet := []string{
		`<form action="https://evil.example.test/submit"><button type="button" formtarget="_blank">go</button></form>`,
		`<form action="https://evil.example.test/submit"><button formtarget="_blank" disabled>go</button></form>`,
		`<button formtarget="_blank" formaction="https://evil.example.test/submit">go</button>`,
		`<form action="https://evil.example.test/submit"><input type="text" formtarget="_blank"></form>`,
	}
	for _, body := range quiet {
		entries := Analyze([]models.Exchange{page("https://app.example.test/home", body)})
		if len(entries) != 0 {
			t.Errorf("inert submitter flagged %q: %+v", body, entries)
		}
	}
}
