package notificationguard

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
	expr := `Notification.requestPermission()`
	if !has("<script>"+expr+"</script>", VerdictRequestPermission) {
		t.Fatal("positive control lost")
	}
	if !has(`<svg><animate onbegin="`+expr+`"></animate></svg>`, VerdictRequestPermission) {
		t.Error("onbegin handler missed")
	}
	if !has(`<video onplay="`+expr+`"></video>`, VerdictRequestPermission) {
		t.Error("onplay handler missed")
	}
	if !has("<script>Notification.requestPermission(...[])</script>", VerdictRequestPermission) {
		t.Error("spread call form missed")
	}
	if !has("<script>Notification['request'+'Permission']()</script>", VerdictRequestPermission) {
		t.Error("bracket-concat form missed")
	}
	if has("<script>Notification['request'+'Permissionx']()</script>", VerdictRequestPermission) {
		t.Error("bracket-concat non-method flagged")
	}
}
