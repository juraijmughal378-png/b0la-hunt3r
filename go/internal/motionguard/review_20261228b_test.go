package motionguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-Y review (2026-12-28): onbegin/onplay handler
// surfaces, the spread call form, and bracket-concat
// member spelling must reach the same verdict as the
// plain script form; a concat spelling a non-method
// stays inert.
func TestReview20261228bHandlersSpreadBracketConcat(t *testing.T) {
	has := func(body, verdict string) bool {
		for _, e := range Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "GET", Status: 200, URL: "https://app.example.test/x",
			ResponseBody: body}}) {
			if e.Verdict == verdict {
				return true
			}
		}
		return false
	}
	expr := `DeviceMotionEvent.requestPermission()`
	if !has("<script>"+expr+"</script>", VerdictPermission) {
		t.Fatal("positive control lost")
	}
	if !has(`<svg><animate onbegin="`+expr+`"></animate></svg>`, VerdictPermission) {
		t.Error("onbegin handler missed")
	}
	if !has(`<video onplay="`+expr+`"></video>`, VerdictPermission) {
		t.Error("onplay handler missed")
	}
	if !has("<script>DeviceMotionEvent.requestPermission(...[])</script>", VerdictPermission) {
		t.Error("spread call form missed")
	}
	if !has("<script>DeviceMotionEvent['request'+'Permission']()</script>", VerdictPermission) {
		t.Error("bracket-concat form missed")
	}
	if has("<script>DeviceMotionEvent['request'+'Permissionx']()</script>", VerdictPermission) {
		t.Error("bracket-concat non-method flagged")
	}
	if !has("<script>addEventListener(...['devicemotion',f])</script>", VerdictMotionEvent) {
		t.Error("spread addEventListener form missed")
	}
}
