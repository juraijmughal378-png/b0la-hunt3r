package report

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

// Wave-7 (2026-12-26): claim disguises and secret shapes
// that survived the 2026-12-25 honesty pass.
func TestReviewClaimDisguisesAndSecrets(t *testing.T) {
	sigs := []signals.Signal{
		{Module: "adminpath", Verdict: "CОNFIRMED_FINDING", Subject: "GET /api/notes/{id}", Detail: "observed", Loud: true},
		{Module: "adminpath", Verdict: "confirmedFinding", Subject: "GET /api/notes/{id}", Detail: "finding=true severity=critical isFinding: yes confirmed: yes (CONFIRMED) CONFIRMED!", Loud: true},
		{Module: "adminpath", Verdict: "unauthenticated_admin", Subject: "GET /admin", Detail: "webhook whsec_9f8e7d6c5b4a3210fedc and otp: 847291", Loud: true},
	}
	out := Markdown(sigs, Meta{ExchangesScanned: 4})
	for _, bad := range []string{"CОNFIRMED", "confirmedFinding", "finding=true",
		"severity=critical", "isFinding: yes", "confirmed: yes",
		"(CONFIRMED)", "CONFIRMED!", "whsec_9f8e7d6c5b4a3210fedc", "847291"} {
		if strings.Contains(out, bad) {
			t.Errorf("report leaks/claims %q\n%s", bad, out)
		}
	}
	// Positive controls: ordinary verdict/prose survive.
	good := Markdown([]signals.Signal{{Module: "adminpath",
		Verdict: "unauthenticated_admin", Subject: "GET /admin",
		Detail: "admin route answered without auth; fix if confirmed", Loud: true}},
		Meta{ExchangesScanned: 4})
	for _, want := range []string{"unauthenticated_admin", "fix if confirmed", "Signals are not findings"} {
		if !strings.Contains(good, want) {
			t.Errorf("positive control missing %q\n%s", want, good)
		}
	}
}

func TestReviewCalibrationClaimLabel(t *testing.T) {
	out := HTMLWithCalibration(nil, Meta{}, []Calibration{
		{Label: "CONFIRMED findings", Precision: "100%", Recall: "100%", F1: "1.0", TP: 5},
	})
	if strings.Contains(out, "CONFIRMED findings") {
		t.Errorf("calibration label claims findings\n%s", out)
	}
}
