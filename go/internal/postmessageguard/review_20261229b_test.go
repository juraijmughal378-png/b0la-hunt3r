package postmessageguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass: a handler token inside
// <select>/<frameset> is ignored by the tree builder;
// a script there and a frameset onmessage still run.
func TestReview20261229bHandlerInSelectFramesetInert(t *testing.T) {
	for _, body := range []string{
		`<select><div onclick="window.addEventListener('message',e=>act(e.data))"></select>`,
		`<frameset><div onclick="window.addEventListener('message',e=>act(e.data))"></frameset>`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Errorf("inert handler %q judged: %+v", body, entries)
		}
	}
	for _, body := range []string{
		`<select><script>window.addEventListener("message",e=>act(e.data))</script></select>`,
		`<frameset onmessage="act(event.data)"></frameset>`,
		`<script>window.addEventListener("message",e=>act(e.data))</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if e, ok := verdicts(entries)[VerdictListenerNoOriginCheck]; !ok || !e.Loud {
			t.Errorf("live listener %q: %+v", body, entries)
		}
	}
}
