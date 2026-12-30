package postmessageguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane BE wave8 (2026-12-30): residuals of wave7 dead code.
// An origin check that can never run must not quiet a
// listener: short-circuited by false &&, in the else of
// if(true), or inside a provably never-called nested
// function. A top-level named function is NOT stripped:
// hasOriginCheck sees one snippet at a time, so another
// script or an inline handler could still call it.
func TestLaneBEDeadOriginCheckResiduals(t *testing.T) {
	for _, body := range []string{
		// false && short-circuits the check away.
		`<script>addEventListener('message', e => { if (false && e.origin !== 'https://ok.example.test') return; act(e.data); });</script>`,
		`<script>addEventListener('message', e => { false && allowedOrigins.includes(e.origin); act(e.data); });</script>`,
		`<script>addEventListener('message', e => { if ((false) && e.origin !== 'https://ok.example.test') return; act(e.data); });</script>`,
		`<script>addEventListener('message', e => { const ok = false && e.origin === 'https://ok.example.test'; act(e.data); });</script>`,
		// else of a constant-true if never runs.
		`<script>addEventListener('message', e => { if (true) { act(e.data); } else { if (e.origin !== 'https://ok.example.test') return; } });</script>`,
		`<script>addEventListener('message', e => { if (1) act(e.data); else if (e.origin !== 'https://ok.example.test') return; });</script>`,
		`<script>addEventListener('message', e => { if (!false) { act(e.data); } else { if (!allowedOrigins.includes(e.origin)) return; } });</script>`,
		// Provably never-called nested functions: the name
		// is never referenced again in the snippet.
		`<script>addEventListener('message', e => { function check(ev) { if (ev.origin !== 'https://ok.example.test') return; } act(e.data); });</script>`,
		`<script>addEventListener('message', e => { const check = ev => { if (ev.origin !== 'https://ok.example.test') return; }; act(e.data); });</script>`,
		`<script>addEventListener('message', e => { const check = function(ev) { if (!allowedOrigins.includes(ev.origin)) return; }; act(e.data); });</script>`,
		`<script>(function(ev) { if (ev.origin !== 'https://ok.example.test') return; }); addEventListener('message', e => act(e.data));</script>`,
		`<script>addEventListener('message', e => { async function check(ev) { if (ev.origin !== 'https://ok.example.test') return; } act(e.data); });</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if _, ok := verdicts(entries)[VerdictListenerNoOriginCheck]; !ok {
			t.Errorf("dead origin check quieted listener %q: %+v", body, entries)
		}
		if _, ok := verdicts(entries)[VerdictListenerWithOriginCheck]; ok {
			t.Errorf("dead origin check earned quiet verdict %q: %+v", body, entries)
		}
	}
	// Positive controls: live checks still quiet.
	for _, body := range []string{
		`<script>addEventListener('message', e => { if (true && e.origin !== 'https://ok.example.test') return; act(e.data); });</script>`,
		`<script>addEventListener('message', e => { if (false || e.origin !== 'https://ok.example.test') return; act(e.data); });</script>`,
		`<script>addEventListener('message', e => { if (flag && e.origin !== 'https://ok.example.test') return; act(e.data); });</script>`,
		`<script>addEventListener('message', e => { if (!false && e.origin !== 'https://ok.example.test') return; act(e.data); });</script>`,
		`<script>addEventListener('message', e => { if (false) { act(e.data); } else { if (e.origin !== 'https://ok.example.test') return; } });</script>`,
		`<script>addEventListener('message', e => { if (flag) { act(e.data); } else { if (e.origin !== 'https://ok.example.test') return; } });</script>`,
		`<script>addEventListener('message', e => { if (true) { if (e.origin !== 'https://ok.example.test') return; act(e.data); } else { noop(); } });</script>`,
		// Called / referenced nested helper still counts.
		`<script>addEventListener('message', e => { function check(ev) { if (ev.origin !== 'https://ok.example.test') return; } check(e); act(e.data); });</script>`,
		`<script>addEventListener('message', e => { const check = ev => { if (ev.origin !== 'https://ok.example.test') return; }; check(e); act(e.data); });</script>`,
		// Judged NOT provably dead: top-level named function
		// (callable from another script / inline handler)
		// and a handler passed by reference.
		`<script>function check(ev) { if (ev.origin !== 'https://ok.example.test') return; } addEventListener('message', e => act(e.data));</script>`,
		`<script>function check(e) { if (e.origin !== 'https://ok.example.test') return; act(e.data); } addEventListener('message', check);</script>`,
		// A named function expression handed to a caller or
		// stored as a method can run even though its own
		// name is never referenced.
		`<script>addEventListener('message', e => { register(function check(ev) { if (ev.origin !== 'https://ok.example.test') return; }); act(e.data); });</script>`,
		`<script>addEventListener('message', e => { const o = { m: function check(ev) { if (ev.origin !== 'https://ok.example.test') return; } }; o.m(e); act(e.data); });</script>`,
		// Immediately invoked function expression runs.
		`<script>addEventListener('message', e => { (function(ev) { if (ev.origin !== 'https://ok.example.test') return; })(e); act(e.data); });</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictListenerWithOriginCheck || entries[0].Loud {
			t.Errorf("live origin check lost %q: %+v", body, entries)
		}
	}
}
