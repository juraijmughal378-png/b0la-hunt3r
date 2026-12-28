package sensorguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-O review (2026-12-28): the Generic Sensor API also
// exposes LinearAccelerationSensor, GravitySensor,
// AbsoluteOrientationSensor and RelativeOrientationSensor;
// a stray '>' in attribute text must not hang the scanner.
func TestReview20261228MoreSensorCtors(t *testing.T) {
	verdicts := func(body string) map[string]bool {
		out := map[string]bool{}
		for _, e := range Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "GET", Status: 200, URL: "https://app.example.test/x",
			ResponseBody: body}}) {
			out[e.Verdict] = true
		}
		return out
	}
	if !verdicts(`<script>new Accelerometer()</script>`)[VerdictAccelerometer] {
		t.Fatal("positive control lost")
	}
	for name, verdict := range map[string]string{
		"LinearAccelerationSensor":  VerdictLinearAcceleration,
		"GravitySensor":             VerdictGravity,
		"AbsoluteOrientationSensor": VerdictAbsoluteOrientation,
		"RelativeOrientationSensor": VerdictRelativeOrientation,
	} {
		if !verdicts("<script>new " + name + "()</script>")[verdict] {
			t.Errorf("new %s missed", name)
		}
	}
	if len(verdicts(`<script>new LinearAccelerationSensor2()</script>`)) != 0 {
		t.Error("lookalike constructor flagged")
	}
	if !verdicts(`<div a='x'['>']></div><script>new Gyroscope()</script>`)[VerdictGyroscope] {
		t.Error("stray > in attribute text lost the real script")
	}
}
