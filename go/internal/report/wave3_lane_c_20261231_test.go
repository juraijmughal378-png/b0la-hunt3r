package report

// Wave3 lane C adversarial (2026-12-31): calibration
// metric strings were echoed after scrubbing only, so
// "1.000" beside FP>0, an undefined metric claiming a
// figure, or free claim text printed as a scorecard.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

func TestWave3LaneCCalibrationMetricHonesty(t *testing.T) {
	cal := []Calibration{
		// Genuine figures pass.
		{Label: "genuine", Precision: "0.714", Recall: "1.000", F1: "0.833", TP: 5, FP: 2, FN: 0, TN: 3},
		// Perfect precision claimed beside false positives.
		{Label: "inflated", Precision: "1.000", Recall: "1.000", F1: "1.000", TP: 5, FP: 2, FN: 0, TN: 3},
		// Undefined precision (no positive calls) claiming 1.
		{Label: "undefined", Precision: "1.000", Recall: "0.000", F1: "n/a", TP: 0, FP: 0, FN: 4, TN: 3},
		// Claim text / out-of-range / percent spellings.
		{Label: "text", Precision: "perfect", Recall: "999", F1: "100%", TP: 5, FP: 0, FN: 0, TN: 3},
		// Endpoint guards from the CLI formatter pass.
		{Label: "endpoint-p", Precision: "<1.000", Recall: "1.000", F1: "<1.000", TP: 9999, FP: 1, FN: 0, TN: 0},
		{Label: "endpoint-r", Precision: "1.000", Recall: ">0.000", F1: ">0.000", TP: 1, FP: 0, FN: 9999, TN: 0},
	}
	out := HTMLWithCalibration(nil, Meta{}, cal)
	for _, want := range []string{"0.714", "0.833", "&lt;1.000", "&gt;0.000"} {
		if !strings.Contains(out, want) {
			t.Errorf("genuine metric %q missing:\n%s", want, out)
		}
	}
	// Only the genuine row (precision/recall/F1) and the
	// endpoint row may show 1.000-ish figures: count the
	// exact cell.
	if got := strings.Count(out, "<td>1.000</td>"); got != 4 {
		t.Errorf("1.000 cells = %d, want 4 (genuine/inflated recall + endpoint rows):\n%s", got, out)
	}
	for _, banned := range []string{"perfect", "<td>999</td>", "100%"} {
		if strings.Contains(out, banned) {
			t.Errorf("claim text %q rendered:\n%s", banned, out)
		}
	}
	if !strings.Contains(out, "<td>—</td>") {
		t.Errorf("invalid metrics must render as em dash:\n%s", out)
	}
}

func TestWave3LaneCEmailWithSensitiveWordRedacted(t *testing.T) {
	for _, email := range []string{
		"alice.private@example.test",
		"bob.token@example.test",
		"carol.session@example.test",
		"dave.secret@example.test",
	} {
		found := []signals.Signal{{Module: "m", Verdict: "v",
			Subject: "GET /x", Detail: "owner " + email + " responded",
			Loud: true}}
		for name, out := range map[string]string{
			"md": Markdown(found, Meta{}), "html": HTML(found, Meta{}),
		} {
			if strings.Contains(out, email) ||
				strings.Contains(out, "aliceprivate") ||
				strings.Contains(out, "bobtoken") ||
				!strings.Contains(out, "redacted-email") {
				t.Errorf("%s email %q not cleanly redacted:\n%s", name, email, out)
			}
		}
	}
}
