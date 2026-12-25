package sarif

import (
	"strings"
	"testing"
)

// Lane X (2026-12-25): the sensitiveKVRe label-stem
// guard must not let a label spelled with RE2 (?i)
// SimpleFold extras past the pattern — long s folds
// with s, Kelvin sign with k — and ordinary prose
// carrying a colon but no label stem stays readable.
func TestLaneXSensitiveKVStemGuard(t *testing.T) {
	for _, detail := range []string{
		"paſſword=hunter2secret99",
		"api-Key=hunter2secret99",
		"ſecret=hunter2secret99",
		"password=hunter2secret99",
		"sig=hunter2secret99",
		"sigValue=hunter2secret99",
		"response=hunter2secret99",
		"responseData=hunter2secret99",
		"signature=hunter2secret99",
	} {
		out := cleanFreeText(detail, 2048)
		if strings.Contains(out, "hunter2secret99") {
			t.Errorf("detail %q leaked through stem guard: %q", detail, out)
		}
	}
	prose := "note: the BOLA signal: the response carries content"
	if out := cleanFreeText(prose, 2048); out != prose {
		t.Errorf("ordinary prose changed: %q", out)
	}
}
