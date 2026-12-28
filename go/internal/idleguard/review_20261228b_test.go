package idleguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 second pass: extracted permission/start
// methods, Reflect.apply/construct, indirect and
// parenthesised calls, javascript: links and iframe
// srcdoc must inventory; method-parameter shadowing and
// invalidated aliases must stay inert.
func review20261228bVerdicts(body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex("https://app.example.test/x", body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestReview20261228bLiveShapes(t *testing.T) {
	for _, body := range []string{
		`<script>IdleDetector.requestPermission()</script>`,
		`<script>const rp = IdleDetector.requestPermission; rp()</script>`,
		`<script>const {requestPermission: rp} = IdleDetector; rp()</script>`,
		`<script>const rp = IdleDetector.requestPermission.bind(IdleDetector); rp()</script>`,
		`<script>Reflect.apply(IdleDetector.requestPermission, IdleDetector, [])</script>`,
		`<script>(0, IdleDetector.requestPermission)()</script>`,
		`<script>(IdleDetector).requestPermission()</script>`,
		`<a href="javascript:IdleDetector.requestPermission()">x</a>`,
		`<iframe srcdoc="<script>IdleDetector.requestPermission()</script>"></iframe>`,
	} {
		if got := review20261228bVerdicts(body); got[VerdictPermission] != 1 {
			t.Errorf("live permission shape %q: %v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const d = new IdleDetector(); d.start()</script>`,
		`<script>const d = new IdleDetector(); const st = d.start; st()</script>`,
		`<script>const d = new IdleDetector(); const st = d.start.bind(d); st()</script>`,
		`<script>const d = new IdleDetector(); Reflect.apply(d.start, d, [])</script>`,
		`<script>const d = Reflect.construct(IdleDetector, []); d.start()</script>`,
		`<script>const D = IdleDetector; const d = Reflect.construct(D, []); d.start()</script>`,
	} {
		if got := review20261228bVerdicts(body); got[VerdictStart] != 1 {
			t.Errorf("live start shape %q: %v", body, got)
		}
	}
}

func TestReview20261228bInertShapes(t *testing.T) {
	for _, body := range []string{
		`<script>const o = {m(IdleDetector) { return new IdleDetector() }}</script>`,
		`<script>let rp = IdleDetector.requestPermission; rp = foo; rp()</script>`,
		`<script>rp(); const rp = IdleDetector.requestPermission</script>`,
		`<script>const rp = IdleDetector.requestPermission.bind(IdleDetector)</script>`,
		`<div href="javascript:IdleDetector.requestPermission()"></div>`,
		`<iframe sandbox srcdoc="<script>IdleDetector.requestPermission()</script>"></iframe>`,
	} {
		if got := review20261228bVerdicts(body); len(got) != 0 {
			t.Errorf("inert shape flagged %q: %v", body, got)
		}
	}
	// Increment invalidates the instance binding (the
	// construction itself still inventories).
	got := review20261228bVerdicts(`<script>let d = new IdleDetector(); d++; d.start()</script>`)
	if got[VerdictDetector] != 1 || got[VerdictStart] != 0 {
		t.Errorf("incremented instance: %v", got)
	}
}
