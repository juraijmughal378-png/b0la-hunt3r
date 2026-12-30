package postmessageguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AX wave7 (2026-12-30): an origin check in dead code
// never runs, so it must not quiet a listener.
func TestLaneAXDeadCodeOriginCheckDoesNotQuiet(t *testing.T) {
	for _, body := range []string{
		`<script>addEventListener('message', e => { if (false) { if (e.origin !== 'https://ok.example.test') return; } act(e.data); });</script>`,
		`<script>addEventListener('message', e => { if (0) if (e.origin !== 'https://ok.example.test') return; act(e.data); });</script>`,
		`<script>addEventListener('message', e => { while (false) { if (e.origin !== 'https://ok.example.test') return; } act(e.data); });</script>`,
		`<script>addEventListener('message', e => { act(e.data); return; if (e.origin !== 'https://ok.example.test') return; });</script>`,
		`<script>addEventListener('message', e => { if (!true) { if (!allowedOrigins.includes(e.origin)) return; } act(e.data); });</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if _, ok := verdicts(entries)[VerdictListenerNoOriginCheck]; !ok {
			t.Errorf("dead origin check quieted listener %q: %+v", body, entries)
		}
		if _, ok := verdicts(entries)[VerdictListenerWithOriginCheck]; ok {
			t.Errorf("dead origin check earned quiet verdict %q: %+v", body, entries)
		}
	}
	// Positive controls: live checks still quiet, including
	// one after a dead block and inside if (true).
	for _, body := range []string{
		`<script>addEventListener('message', e => { if (e.origin !== 'https://ok.example.test') return; act(e.data); });</script>`,
		`<script>addEventListener('message', e => { if (false) { noop(); } if (e.origin !== 'https://ok.example.test') return; act(e.data); });</script>`,
		`<script>addEventListener('message', e => { if (true) { if (e.origin !== 'https://ok.example.test') return; } act(e.data); });</script>`,
		`<script>addEventListener('message', e => { if (e.origin !== 'https://ok.example.test') return; act(e.data); return; });</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictListenerWithOriginCheck || entries[0].Loud {
			t.Errorf("live origin check lost %q: %+v", body, entries)
		}
	}
}
