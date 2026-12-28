package batteryguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a snippet-local navigator (declaration,
// function parameter or method parameter) shadows the
// platform object, so navigator.getBattery() there is
// somebody else's method. It was counted as the Battery
// Status shape; the window-qualified spelling and a
// declaration bound from the global object are still the
// platform's.
func TestReview20261228ShadowedNavigator(t *testing.T) {
	for _, body := range []string{
		`<script>const navigator={getBattery(){return null}};navigator.getBattery()</script>`,
		`<script>function f(navigator){return navigator.getBattery()}</script>`,
		`<script>const o={m(navigator){return navigator.getBattery()}}</script>`,
		`<script>const f=(navigator)=>navigator.getBattery()</script>`,
		`<script>const navigator={getBattery(){}};const gb=navigator.getBattery;gb()</script>`,
		`<script>const navigator={};'getBattery' in navigator</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("shadowed navigator flagged: %s -> %+v", body, got)
		}
	}
	// Positive controls: plain, window-qualified under a
	// shadow, and declared-from-global still count.
	for _, body := range []string{
		`<script>navigator.getBattery()</script>`,
		`<script>const navigator={};window.navigator.getBattery()</script>`,
		`<script>const navigator=window.navigator;navigator.getBattery()</script>`,
		`<script>if(navigator){navigator.getBattery()}</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictGetBattery {
			t.Errorf("positive control broken: %s -> %+v", body, got)
		}
	}
}
