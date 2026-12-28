package hidguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 second pass: extracted methods (alias,
// destructure, bind-then-call), Reflect.apply, indirect
// and parenthesised calls, javascript: links and iframe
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
		`<script>navigator.hid.requestDevice({})</script>`,
		`<script>const r = navigator.hid.requestDevice; r({})</script>`,
		`<script>const {requestDevice: r} = navigator.hid; r({})</script>`,
		`<script>const r = navigator.hid.requestDevice.bind(navigator.hid); r({})</script>`,
		`<script>Reflect.apply(navigator.hid.requestDevice, navigator.hid, [{}])</script>`,
		`<script>(0, navigator.hid.requestDevice)({})</script>`,
		`<script>(navigator.hid).requestDevice({})</script>`,
		`<script>(navigator).hid.requestDevice({})</script>`,
		`<script>const nav = navigator; nav.hid.requestDevice({})</script>`,
		`<a href="javascript:navigator.hid.requestDevice({})">x</a>`,
		`<iframe srcdoc="<script>navigator.hid.requestDevice({})</script>"></iframe>`,
	} {
		if got := review20261228bVerdicts(body); got[VerdictRequestDevice] != 1 {
			t.Errorf("live shape %q: %v", body, got)
		}
	}
}

func TestReview20261228bInertShapes(t *testing.T) {
	for _, body := range []string{
		`<script>const o = {m(navigator) { navigator.hid.requestDevice({}) }}</script>`,
		`<script>let h = navigator.hid; h++; h.requestDevice({})</script>`,
		`<script>let h = navigator.hid; ({h} = foo); h.requestDevice({})</script>`,
		`<script>let r = navigator.hid.requestDevice; r = foo; r({})</script>`,
		`<script>r({}); const r = navigator.hid.requestDevice</script>`,
		`<script>const r = navigator.hid.requestDevice.bind(navigator.hid)</script>`,
		`<script>const {requestDevice: r} = navigator; r({})</script>`,
		`<div href="javascript:navigator.hid.requestDevice({})"></div>`,
		`<iframe sandbox srcdoc="<script>navigator.hid.requestDevice({})</script>"></iframe>`,
	} {
		if got := review20261228bVerdicts(body); len(got) != 0 {
			t.Errorf("inert shape flagged %q: %v", body, got)
		}
	}
	// Guard shape must not be read as a method parameter.
	if got := review20261228bVerdicts(`<script>if (navigator.hid) { navigator.hid.requestDevice({}) }</script>`); got[VerdictRequestDevice] != 1 {
		t.Errorf("guard shape: %v", got)
	}
}
