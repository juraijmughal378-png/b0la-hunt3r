package deviceguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func review28Hits(body string) (int, []Entry) {
	entries := Analyze([]models.Exchange{page("https://app.example.test/x", body)})
	hits := 0
	for _, e := range entries {
		hits += e.Hits
	}
	return hits, entries
}

// Review 2026-12-28: an extracted powerful-API method
// invoked via .call/.apply with its API object as
// receiver really runs (verified JS semantics: the
// receiver is what WebIDL checks; a bare extracted call
// throws illegal invocation, which is why only the
// indirection counts). Object aliases and Reflect.apply
// on the member were tracked, but the extracted-method
// binding itself was not, so these spellings evaded
// inventory entirely.
func TestReview20261228ExtractedMethodCallApply(t *testing.T) {
	for _, code := range []string{
		"const r = navigator.bluetooth.requestDevice; r.call(navigator.bluetooth, {})",
		"const r = navigator.bluetooth.requestDevice; r.apply(navigator.bluetooth, [{}])",
		"const {requestDevice: r} = navigator.bluetooth; r.call(navigator.bluetooth, {})",
		"const {requestDevice} = navigator.usb; requestDevice.call(navigator.usb, {})",
		"const bt = navigator.bluetooth; const r = bt.requestDevice; r.call(bt, {})",
		"const bt = navigator.bluetooth; const {requestDevice: r} = bt; r.apply(bt, [{}])",
		"const nav = navigator; const r = nav.serial.requestPort; r.call(nav.serial)",
		"const g = navigator.mediaDevices.getUserMedia; g.call(navigator.mediaDevices, {})",
		"const r = navigator.bluetooth.requestDevice; const s = r; s.call(navigator.bluetooth, {})",
		"const r = navigator.bluetooth.requestDevice; Reflect.apply(r, navigator.bluetooth, [{}])",
		"const r = navigator.bluetooth.requestDevice; r.bind(navigator.bluetooth)({})",
		// Already-counted spellings must not double-count:
		// the bind site and the direct .call site.
		"const r = navigator.bluetooth.requestDevice.bind(navigator.bluetooth); r({})",
		"navigator.bluetooth.requestDevice.call(navigator.bluetooth, {})",
	} {
		if hits, entries := review28Hits("<script>" + code + "</script>"); hits != 1 {
			t.Errorf("extracted method %q: hits=%d entries=%+v, want 1", code, hits, entries)
		}
	}
	// On plain http the extracted spelling is still loud.
	entries := Analyze([]models.Exchange{page("http://app.example.test/x",
		"<script>const r = navigator.bluetooth.requestDevice; r.call(navigator.bluetooth, {})</script>")})
	if len(entries) != 1 || !entries[0].Loud || entries[0].Verdict != VerdictInsecureContextAPI {
		t.Errorf("extracted insecure: %+v, want one loud", entries)
	}
	// Positive control: the direct call still inventories,
	// with its category shape.
	if hits, entries := review28Hits("<script>navigator.bluetooth.requestDevice({})</script>"); hits != 1 ||
		len(entries) != 1 || len(entries[0].Shapes) != 1 ||
		entries[0].Shapes[0] != "bluetooth:requestDevice" {
		t.Errorf("positive control direct: hits=%d entries=%+v", hits, entries)
	}
	// Lookalikes stay inert: a bare extracted call (illegal
	// invocation), a reassigned binding, another object's
	// method, and a method/object pairing that is not a
	// listed API.
	for _, code := range []string{
		"const r = navigator.bluetooth.requestDevice; r({})",
		"let r = navigator.bluetooth.requestDevice; r = foo; r.call(navigator.bluetooth, {})",
		"const r = foo.bluetooth.requestDevice; r.call(foo.bluetooth, {})",
		"const r = navigator.bluetooth.requestPort; r.call(navigator.bluetooth)",
		"const r = navigator.bluetooth.requestDevice; r.call2(navigator.bluetooth, {})",
	} {
		if hits, entries := review28Hits("<script>" + code + "</script>"); hits != 0 {
			t.Errorf("lookalike %q: hits=%d entries=%+v, want 0", code, hits, entries)
		}
	}
}
