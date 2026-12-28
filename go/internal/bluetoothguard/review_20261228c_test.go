package bluetoothguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28c: a snippet-local navigator
// (declaration, function parameter or method parameter)
// shadows the platform object, so
// navigator.bluetooth.requestDevice() there is somebody
// else's method. It was counted as the Web Bluetooth
// shape; the window-qualified spelling and a declaration
// bound from the global object are still the platform's
// (batteryguard already handles this shadowing).
func TestReview20261228cShadowedNavigator(t *testing.T) {
	for _, body := range []string{
		`<script>const navigator={bluetooth:{requestDevice(){}}};navigator.bluetooth.requestDevice({})</script>`,
		`<script>function f(navigator){return navigator.bluetooth.requestDevice({})}</script>`,
		`<script>const o={m(navigator){return navigator.bluetooth.requestLEScan({})}}</script>`,
		`<script>const f=(navigator)=>navigator.bluetooth.requestDevice({})</script>`,
		`<script>const navigator={bluetooth:{requestDevice(){}}};Reflect.apply(navigator.bluetooth.requestDevice,navigator.bluetooth,[{}])</script>`,
	} {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 0 {
			t.Errorf("shadowed navigator flagged: %s -> %+v", body, got)
		}
	}
	// Positive controls: plain, window-qualified under a
	// shadow, declared-from-global, and a mere mention in
	// a condition still count.
	for _, body := range []string{
		`<script>navigator.bluetooth.requestDevice({})</script>`,
		`<script>const navigator={};window.navigator.bluetooth.requestDevice({})</script>`,
		`<script>const navigator=window.navigator;navigator.bluetooth.requestDevice({})</script>`,
		`<script>if(navigator){navigator.bluetooth.requestDevice({})}</script>`,
	} {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictRequestDevice || got[0].Hits != 1 {
			t.Errorf("positive control broken: %s -> %+v", body, got)
		}
	}
}
