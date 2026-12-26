package calibrate

import (
	"strings"
	"testing"
)

// Wave-8 review (2026-12-26): lookalike twins must not
// split one module/subject into a false negative plus an
// excluded unlabelled signal, and secret-shaped entry
// text must not reach the report.
func TestReviewLookalikeMatching(t *testing.T) {
	rep, err := Analyze(
		[]Case{{ID: "c1", Module: "corspreflight", Subject: "/api/notes", Expected: ExpectedSignal, ExpectedVerdict: "served"}},
		[]Signal{{Module: "cоrspreflight", Subject: "/api/nоtes", Verdict: "served", Loud: boolPtr(true)}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Overall.TruePositives != 1 || len(rep.Unlabelled) != 0 {
		t.Errorf("lookalike signal split: TP=%d unlabelled=%d, want 1/0",
			rep.Overall.TruePositives, len(rep.Unlabelled))
	}
	// Conflicting truth under a lookalike twin is still a conflict.
	_, err = Analyze([]Case{
		{ID: "c1", Module: "m", Subject: "/api/notes", Expected: ExpectedSignal},
		{ID: "c2", Module: "m", Subject: "/api/nоtes", Expected: ExpectedQuiet},
	}, nil)
	if err == nil {
		t.Error("lookalike conflicting truth accepted")
	}
}

func TestReviewEntrySecretRedaction(t *testing.T) {
	rep, err := Analyze(
		[]Case{{ID: "c1", Module: "m", Subject: "/x?token=whsec_plantedsecretvalue", Expected: ExpectedQuiet, Note: "password=hunter2planted"}},
		[]Signal{{Module: "m", Subject: "/x?token=whsec_plantedsecretvalue", Verdict: "CONFIRMED", Loud: boolPtr(true)}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.FalsePositives) != 1 {
		t.Fatalf("FP entries = %d, want 1", len(rep.FalsePositives))
	}
	e := rep.FalsePositives[0]
	joined := e.Subject + "|" + e.Detail + "|" + e.Verdict
	for _, leak := range []string{"whsec_plantedsecretvalue", "hunter2planted", "CONFIRMED"} {
		if strings.Contains(joined, leak) {
			t.Errorf("report entry leaks %q: %q", leak, joined)
		}
	}
	// Positive control: ordinary entry text survives.
	rep, err = Analyze(
		[]Case{{ID: "c1", Module: "m", Subject: "/notes", Expected: ExpectedQuiet, Note: "seeded quiet"}},
		[]Signal{{Module: "m", Subject: "/notes", Verdict: "served", Loud: boolPtr(true)}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if e := rep.FalsePositives[0]; e.Subject != "/notes" || e.Detail != "seeded quiet" || e.Verdict != "served" {
		t.Errorf("ordinary entry mangled: %+v", e)
	}
}
