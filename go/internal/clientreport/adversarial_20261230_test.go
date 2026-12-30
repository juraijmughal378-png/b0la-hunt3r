package clientreport

import (
	"strings"
	"testing"
)

// Adversarial lane C 2026-12-30: FPTriageSummary
// (fp-triage CLI 204 section). Probes: count arithmetic,
// duplicate-after-scrub lines, secret leakage and HTML
// escaping on a hand-built Report (Build bypassed), gate
// consistency, and unbounded line/reason inputs.
func TestFPTriageAdversarial20261230(t *testing.T) {
	base := func() *FPTriageSummary {
		return &FPTriageSummary{Total: 4, Confirmed: 2, StateChanging: 1,
			Public: 1, Enforced: 1,
			ConfirmedLines: []string{
				"#0 GET /api/notes/1 owner alice attacker bob markers 1/1 state_changing=false",
				"#1 DELETE /api/notes/2 owner alice attacker bob markers 1/1 state_changing=true",
			}}
	}
	// Controls: valid summary renders in both formats;
	// arithmetic/gate-shape/dup-after-scrub violations
	// omit the section instead of rendering a claim.
	if out := Markdown(Report{FPTriage: base()}); !strings.Contains(out, "confirmed leaks: 2") {
		t.Errorf("valid fp triage did not render MD:\n%s", out)
	}
	if out := HTML(Report{FPTriage: base()}); !strings.Contains(out, "confirmed leaks: 2") {
		t.Errorf("valid fp triage did not render HTML:\n%s", out)
	}
	omit := map[string]func(*FPTriageSummary){
		"sum mismatch":        func(c *FPTriageSummary) { c.Public = 2 },
		"state-changing over": func(c *FPTriageSummary) { c.StateChanging = 3 },
		"lines over": func(c *FPTriageSummary) {
			c.ConfirmedLines = append(c.ConfirmedLines, "#2 GET /x owner a attacker b")
		},
		"gate tripped no reasons": func(c *FPTriageSummary) { c.GateTripped = true },
		"gate reasons no trip": func(c *FPTriageSummary) {
			c.GateReasons = []string{"confirmed_leak present"}
		},
		"dup after scrub": func(c *FPTriageSummary) {
			c.ConfirmedLines = []string{"row password=hunter2x9", "row password=correcthorse7"}
		},
		"dup newline fold": func(c *FPTriageSummary) {
			c.ConfirmedLines = []string{"row one", "row\none"}
		},
		"empty line": func(c *FPTriageSummary) { c.ConfirmedLines[1] = "  " },
	}
	for name, mutate := range omit {
		c := base()
		mutate(c)
		if out := Markdown(Report{FPTriage: c}); !strings.Contains(out, "FP triage summary omitted") {
			t.Errorf("%s: rendered MD instead of omitting:\n%s", name, out)
		}
		if out := HTML(Report{FPTriage: c}); !strings.Contains(out, "FP triage summary omitted") {
			t.Errorf("%s: rendered HTML instead of omitting:\n%s", name, out)
		}
	}
	// Controls: hand-built secret/markup lines are
	// scrubbed (MD) and scrubbed+escaped (HTML).
	c := base()
	c.ConfirmedLines = []string{
		"#0 GET /x Authorization: Bearer abcdefgh12345678 <script>alert(1)</script>",
		"#1 GET /y password=hunter2x9",
	}
	for _, out := range []string{Markdown(Report{FPTriage: c}), HTML(Report{FPTriage: c})} {
		for _, leak := range []string{"abcdefgh12345678", "hunter2x9", "<script>alert(1)</script>"} {
			if strings.Contains(out, leak) {
				t.Errorf("hand-built fp triage leaked %q:\n%s", leak, out)
			}
		}
	}

	// Gate reasons the producer emits must agree with
	// the counts beside them: a tripped gate claiming a
	// confirmed leak / inconclusive / excess that the
	// counts deny is a contradictory client claim.
	gateBad := map[string]func(*FPTriageSummary){
		"confirmed present but zero": func(c *FPTriageSummary) {
			*c = FPTriageSummary{Total: 1, Enforced: 1, GateTripped: true,
				GateReasons: []string{"confirmed_leak present"}}
		},
		"inconclusive present but zero": func(c *FPTriageSummary) {
			c.GateTripped = true
			c.GateReasons = []string{"inconclusive present"}
		},
		"exceeds count mismatch": func(c *FPTriageSummary) {
			c.GateTripped = true
			c.GateReasons = []string{"confirmed_leak 99 exceeds max 1"}
		},
		"exceeds but not over max": func(c *FPTriageSummary) {
			c.GateTripped = true
			c.GateReasons = []string{"confirmed_leak 2 exceeds max 5"}
		},
		"disguised confirmed present": func(c *FPTriageSummary) {
			*c = FPTriageSummary{Total: 1, Enforced: 1, GateTripped: true,
				GateReasons: []string{"  Confirmed_Leak\n  present "}}
		},
	}
	for name, mutate := range gateBad {
		c := base()
		mutate(c)
		if out := Markdown(Report{FPTriage: c}); !strings.Contains(out, "FP triage summary omitted") {
			t.Errorf("gate %s: rendered instead of omitting:\n%s", name, out)
		}
		if out := HTML(Report{FPTriage: c}); !strings.Contains(out, "FP triage summary omitted") {
			t.Errorf("gate %s: rendered HTML instead of omitting:\n%s", name, out)
		}
	}
	// Control: consistent gate reasons still render.
	c = base()
	c.GateTripped = true
	c.GateReasons = []string{"confirmed_leak present", "confirmed_leak 2 exceeds max 1"}
	if out := Markdown(Report{FPTriage: c}); !strings.Contains(out, "Gate: **tripped**") {
		t.Errorf("consistent gate did not render:\n%s", out)
	}

	// Whitespace-only difference is the same rendered
	// row listed twice (HTML/MD collapse runs of space).
	c = base()
	c.ConfirmedLines = []string{"row one", "row \t one"}
	if out := Markdown(Report{FPTriage: c}); !strings.Contains(out, "FP triage summary omitted") {
		t.Errorf("whitespace-duplicate lines rendered:\n%s", out)
	}

	// Unbounded inputs: the producer emits at most 3
	// gate reasons and labels of at most 512 bytes; a
	// summary carrying far more, an over-long line, or
	// invalid UTF-8 is not a real fp-triage summary and
	// must not blow up / corrupt the client report.
	c = base()
	c.GateTripped = true
	for i := 0; i < 64; i++ {
		c.GateReasons = append(c.GateReasons, "reason number "+strings.Repeat("x", i+1))
	}
	if out := Markdown(Report{FPTriage: c}); !strings.Contains(out, "FP triage summary omitted") {
		t.Errorf("64 gate reasons rendered:\n%.400s", out)
	}
	c = base()
	c.ConfirmedLines[0] = strings.Repeat("a", 100000)
	if out := Markdown(Report{FPTriage: c}); !strings.Contains(out, "FP triage summary omitted") {
		t.Errorf("100k confirmed line rendered (out %d bytes)", len(out))
	}
	c = base()
	c.ConfirmedLines[0] = "row \xff\xfe invalid"
	if out := Markdown(Report{FPTriage: c}); !strings.Contains(out, "FP triage summary omitted") {
		t.Errorf("invalid UTF-8 line rendered:\n%q", out)
	}

	// Truncation honesty: cmd lists at most 50 confirmed
	// rows; when fewer rows are listed than confirmed,
	// the section must say it is showing a subset.
	c = &FPTriageSummary{Total: 100, Confirmed: 100,
		ConfirmedLines: []string{"#0 GET /x owner a attacker b markers 1/1"}}
	for _, out := range []string{Markdown(Report{FPTriage: c}), HTML(Report{FPTriage: c})} {
		if !strings.Contains(out, "showing 1 of 100") {
			t.Errorf("truncated confirmed rows not disclosed:\n%s", out)
		}
	}
}
