package bluetoothguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: an indexed window is a child frame
// (window[0] is frames[0] by spec), so
// window[0].navigator.bluetooth.requestDevice() reaches
// the same Web Bluetooth API as the frames[0] spelling
// already counted — but the qualifier only accepted the
// indexed form after the literal word "frames", so the
// window/self/top/parent/opener/globalThis indexed
// spellings (and a nested window[0][1] grandchild) were
// missed entirely.
func TestReview20261228IndexedFrameQualifier(t *testing.T) {
	for _, body := range []string{
		`<script>window[0].navigator.bluetooth.requestDevice({})</script>`,
		`<script>self[0].navigator.bluetooth.requestLEScan({})</script>`,
		`<script>top[0].navigator.bluetooth.requestDevice({})</script>`,
		`<script>parent[1].navigator.bluetooth.requestDevice({})</script>`,
		`<script>opener[0].navigator.bluetooth.requestDevice({})</script>`,
		`<script>globalThis[0].navigator.bluetooth.requestDevice({})</script>`,
		`<script>window[0][1].navigator.bluetooth.requestDevice({})</script>`,
		`<script>window[ 0 ].navigator.bluetooth.requestDevice({})</script>`,
	} {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Hits != 1 {
			t.Errorf("indexed frame spelling missed: %s -> %+v", body, got)
		}
	}
	// Lookalikes stay inert: an arbitrary indexed object
	// or a member-qualified window is not the frame global.
	for _, body := range []string{
		`<script>foo[0].navigator.bluetooth.requestDevice({})</script>`,
		`<script>mywindow[0].navigator.bluetooth.requestDevice({})</script>`,
		`<script>foo.window[0].navigator.bluetooth.requestDevice({})</script>`,
	} {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("lookalike counted: %s -> %+v", body, got)
		}
	}
	// Positive control: the plain spelling still counts once.
	got := Analyze([]models.Exchange{ex("https://app.example.test/x",
		`<script>navigator.bluetooth.requestDevice({})</script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictRequestDevice || got[0].Hits != 1 {
		t.Fatalf("positive control: %+v", got)
	}
}
