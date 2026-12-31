package clientreport

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
)

// Lane B 2026-12-31: NormAuditSummary (norm-audit
// CLI 205 section) — MD+HTML rendering, summary
// validation contradictions, and gate-reason coherence
// on a hand-built Report (Build bypassed), mirroring
// the fp-triage adversarial lane of 2026-12-30. The
// producer emits exactly four gate-reason forms; a
// summary claiming anything else, or a known form the
// counts deny (however disguised), must not render.

func normAuditBase() *NormAuditSummary {
	return &NormAuditSummary{
		Total: 5, Dangerous: 1, Risky: 1, Safe: 1,
		Unexplained: 1, Inconclusive: 1,
		DangerousLine: []string{
			"#1 GET /orders/102 owner alice attacker bob dangerous paths $.note",
		},
	}
}

func TestNormAuditSummaryRendersMDAndHTML(t *testing.T) {
	c := normAuditBase()
	c.GateTripped = true
	c.GateReasons = []string{
		"dangerous_normalisation 1 exceeds max 0",
		"dangerous_normalisation present",
		"risky_normalisation present",
		"unexplained_difference present",
	}
	md := Markdown(Report{NormAudit: c})
	for _, want := range []string{
		"## Normalisation audit (norm-audit)",
		"- Cases: 5; dangerous: 1; risky: 1; safe: 1; unexplained: 1; inconclusive: 1",
		"- Gate: **tripped** — dangerous_normalisation 1 exceeds max 0",
		"Dangerous rows:",
		"#1 GET /orders/102 owner alice attacker bob dangerous paths $.note",
		"similarity after normalisation never confirms a leak",
		"safe_normalisation describes these records and rules, not proof",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("MD missing %q:\n%s", want, md)
		}
	}
	htmlOut := HTML(Report{NormAudit: c})
	for _, want := range []string{
		`<h2 id="norm-audit-heading">Normalisation audit (norm-audit)</h2>`,
		"<li>Cases: 5; dangerous: 1; risky: 1; safe: 1; unexplained: 1; inconclusive: 1</li>",
		"<li>Gate: <strong>tripped</strong> — dangerous_normalisation 1 exceeds max 0",
		"<p>Dangerous rows:</p>",
		"<li>#1 GET /orders/102 owner alice attacker bob dangerous paths $.note</li>",
		"similarity after normalisation never confirms a leak",
	} {
		if !strings.Contains(htmlOut, want) {
			t.Errorf("HTML missing %q:\n%s", want, htmlOut)
		}
	}
	if strings.Contains(md, "omitted") || strings.Contains(htmlOut, "omitted") {
		t.Errorf("valid summary omitted:\n%s\n%s", md, htmlOut)
	}
}

func TestNormAuditSummaryNoGateAndSubsetLines(t *testing.T) {
	// Dangerous rows with no gate configured: counts and
	// rows render, but no gate claim is invented.
	c := &NormAuditSummary{Total: 60, Dangerous: 60}
	for i := 0; i < 50; i++ {
		c.DangerousLine = append(c.DangerousLine,
			fmt.Sprintf("#%d GET /orders/%d owner alice attacker bob dangerous paths $.note", i, 100+i))
	}
	for _, out := range []string{Markdown(Report{NormAudit: c}), HTML(Report{NormAudit: c})} {
		if !strings.Contains(out, "Dangerous rows (showing 50 of 60)") {
			t.Errorf("subset note missing:\n%s", out)
		}
		if strings.Contains(out, "Gate:") && strings.Contains(out, "tripped") {
			t.Errorf("gate claim invented for untripped summary:\n%s", out)
		}
		if n := strings.Count(out, "dangerous paths $.note"); n != 50 {
			t.Errorf("listed %d dangerous rows, want 50", n)
		}
	}
	// No dangerous rows at all: section still renders the
	// counts and honesty line, with no empty rows block.
	clean := &NormAuditSummary{Total: 3, Safe: 3}
	for _, out := range []string{Markdown(Report{NormAudit: clean}), HTML(Report{NormAudit: clean})} {
		if !strings.Contains(out, "Cases: 3; dangerous: 0; risky: 0; safe: 3") ||
			strings.Contains(out, "Dangerous rows") {
			t.Errorf("clean summary rendered wrong:\n%s", out)
		}
	}
	// Nil summary: no section at all.
	if out := Markdown(Report{}); strings.Contains(out, "Normalisation audit") {
		t.Errorf("nil summary rendered a section:\n%s", out)
	}
	if out := HTML(Report{}); strings.Contains(out, "norm-audit-heading") {
		t.Errorf("nil summary rendered a section:\n%s", out)
	}
}

func TestNormAuditSummaryValidationContradictions(t *testing.T) {
	omit := map[string]func(*NormAuditSummary){
		"total zero":         func(c *NormAuditSummary) { *c = NormAuditSummary{} },
		"total over cap":     func(c *NormAuditSummary) { c.Total, c.Safe = 10001, 10000 },
		"negative dangerous": func(c *NormAuditSummary) { c.Dangerous, c.Safe = -1, 3 },
		"count over cap":     func(c *NormAuditSummary) { c.Risky = 10001 },
		"sum under total":    func(c *NormAuditSummary) { c.Safe = 0 },
		"sum over total":     func(c *NormAuditSummary) { c.Safe = 2 },
		"lines over dangerous": func(c *NormAuditSummary) {
			c.DangerousLine = append(c.DangerousLine, "#9 GET /x owner a attacker b dangerous paths $.note")
		},
		"line with zero dangerous": func(c *NormAuditSummary) {
			c.Dangerous, c.Safe = 0, 2
		},
		"gate tripped no reasons": func(c *NormAuditSummary) { c.GateTripped = true },
		"gate reasons no trip": func(c *NormAuditSummary) {
			c.GateReasons = []string{"dangerous_normalisation present"}
		},
		"too many reasons": func(c *NormAuditSummary) {
			c.GateTripped = true
			for i := 0; i < 9; i++ {
				c.GateReasons = append(c.GateReasons, fmt.Sprintf("reason %d", i))
			}
		},
		"empty line": func(c *NormAuditSummary) { c.DangerousLine[0] = "   " },
		"dup line": func(c *NormAuditSummary) {
			c.Dangerous, c.Total = 2, 6
			c.DangerousLine = append(c.DangerousLine, c.DangerousLine[0])
		},
		"dup line spaces": func(c *NormAuditSummary) {
			c.Dangerous, c.Total = 2, 6
			c.DangerousLine = append(c.DangerousLine, strings.ReplaceAll(c.DangerousLine[0], " ", "  "))
		},
		"dup line newline fold": func(c *NormAuditSummary) {
			c.Dangerous, c.Total = 2, 6
			c.DangerousLine = append(c.DangerousLine,
				strings.Replace(c.DangerousLine[0], " owner ", "\nowner ", 1))
		},
		"line equals gate reason": func(c *NormAuditSummary) {
			c.GateTripped = true
			c.GateReasons = []string{c.DangerousLine[0]}
		},
		"over-long line": func(c *NormAuditSummary) {
			c.DangerousLine[0] = strings.Repeat("x", 4097)
		},
		"invalid utf8 line": func(c *NormAuditSummary) {
			c.DangerousLine[0] = "row \xff\xfe"
		},
		"over-long reason": func(c *NormAuditSummary) {
			c.GateTripped = true
			c.GateReasons = []string{strings.Repeat("y", 4097)}
		},
	}
	for name, mutate := range omit {
		c := normAuditBase()
		mutate(c)
		if err := c.validate(); err == nil {
			t.Errorf("%s: validate accepted", name)
		}
		for _, out := range []string{Markdown(Report{NormAudit: c}), HTML(Report{NormAudit: c})} {
			if !strings.Contains(out, "Norm audit summary omitted") {
				t.Errorf("%s: rendered instead of omitting:\n%s", name, out)
			}
			if strings.Contains(out, "Cases: 5") {
				t.Errorf("%s: counts rendered despite omission:\n%s", name, out)
			}
		}
	}
	// Boundary values that must still validate: total at
	// cap, a 4096-byte line, gate reasons at producer max.
	big := &NormAuditSummary{Total: 10000, Dangerous: 1, Safe: 9999,
		DangerousLine: []string{strings.Repeat("x", 4096)},
		GateTripped:   true,
		GateReasons:   []string{"dangerous_normalisation present"}}
	if err := big.validate(); err != nil {
		t.Errorf("boundary summary refused: %v", err)
	}
}

func TestNormAuditGateReasonCoherence(t *testing.T) {
	// Each known form with counts that deny it, plus
	// disguised spellings of the same claim (fullwidth,
	// NBSP, colon/period separators, zero-width, case and
	// newline folding): a human reads the claim, so the
	// machine check must too.
	bad := map[string]struct {
		mutate func(*NormAuditSummary)
		reason string
	}{
		"dangerous present but zero": {
			func(c *NormAuditSummary) { c.Dangerous, c.Safe, c.DangerousLine = 0, 2, nil },
			"dangerous_normalisation present"},
		"risky present but zero": {
			func(c *NormAuditSummary) { c.Risky, c.Safe = 0, 2 },
			"risky_normalisation present"},
		"unexplained present but zero": {
			func(c *NormAuditSummary) { c.Unexplained, c.Safe = 0, 2 },
			"unexplained_difference present"},
		"exceeds count mismatch":   {nil, "dangerous_normalisation 9 exceeds max 0"},
		"exceeds but not over max": {nil, "dangerous_normalisation 1 exceeds max 1"},
		"exceeds under max":        {nil, "dangerous_normalisation 1 exceeds max 5"},
		"exceeds negative max":     {nil, "dangerous_normalisation 1 exceeds max -1"},
		"exceeds non-canonical n":  {nil, "dangerous_normalisation 01 exceeds max 0"},
		"exceeds non-canonical m":  {nil, "dangerous_normalisation 1 exceeds max 00"},
		"exceeds plus sign":        {nil, "dangerous_normalisation +1 exceeds max 0"},
		"invented reason":          {nil, "confirmed leak present"},
		"invented annotation":      {nil, "dangerous_normalisation present (reviewed)"},
		"empty-ish reason":         {nil, "gate tripped"},
		"fullwidth disguise": {
			func(c *NormAuditSummary) { c.Dangerous, c.Safe, c.DangerousLine = 0, 2, nil },
			"ｄａｎｇｅｒｏｕｓ＿ｎｏｒｍａｌｉｓａｔｉｏｎ ｐｒｅｓｅｎｔ"},
		"nbsp disguise": {
			func(c *NormAuditSummary) { c.Risky, c.Safe = 0, 2 },
			"risky_normalisation\u00a0present"},
		"colon disguise": {
			func(c *NormAuditSummary) { c.Unexplained, c.Safe = 0, 2 },
			"unexplained_difference: present"},
		"trailing period disguise": {
			func(c *NormAuditSummary) { c.Dangerous, c.Safe, c.DangerousLine = 0, 2, nil },
			"dangerous_normalisation present."},
		"zero-width disguise": {
			func(c *NormAuditSummary) { c.Dangerous, c.Safe, c.DangerousLine = 0, 2, nil },
			"dangerous\u200b_normalisation present"},
		"case newline disguise": {
			func(c *NormAuditSummary) { c.Risky, c.Safe = 0, 2 },
			"  Risky_Normalisation\n  present "},
		"slash disguise exceeds": {nil, "dangerous/normalisation/9/exceeds/max/0"},
	}
	for name, tc := range bad {
		c := normAuditBase()
		if tc.mutate != nil {
			tc.mutate(c)
		}
		c.GateTripped = true
		c.GateReasons = []string{tc.reason}
		if err := c.validate(); err == nil {
			t.Errorf("%s: validate accepted reason %q", name, tc.reason)
		}
		for _, out := range []string{Markdown(Report{NormAudit: c}), HTML(Report{NormAudit: c})} {
			if !strings.Contains(out, "Norm audit summary omitted") {
				t.Errorf("%s: rendered instead of omitting:\n%s", name, out)
			}
		}
	}

	// The same gate claimed twice under different
	// spellings is one producer reason listed twice.
	c := normAuditBase()
	c.GateTripped = true
	c.GateReasons = []string{
		"dangerous_normalisation present",
		"Dangerous_Normalisation  present",
	}
	if err := c.validate(); err == nil {
		t.Error("duplicate gate claim under case/spacing disguise accepted")
	}
	// Consistent reasons still render, including the
	// exceeds+present pair one run can legitimately emit.
	c.GateReasons = []string{
		"dangerous_normalisation 1 exceeds max 0",
		"dangerous_normalisation present",
	}
	if err := c.validate(); err != nil {
		t.Errorf("consistent gate pair refused: %v", err)
	}
	if out := Markdown(Report{NormAudit: c}); !strings.Contains(out, "Gate: **tripped**") {
		t.Errorf("consistent gate did not render:\n%s", out)
	}
}

func TestNormAuditSummarySecretAndMarkupLines(t *testing.T) {
	// Hand-built lines carrying secrets/markup/ANSI must
	// be scrubbed (MD) and scrubbed+escaped (HTML); the
	// section itself still renders its counts.
	c := normAuditBase()
	c.Dangerous, c.Total = 2, 6
	c.DangerousLine = []string{
		"#0 GET /x Authorization: Bearer abcdefgh12345678 <script>alert(1)</script>",
		"#1 GET /y password=hunter2x9 \033[31mred\033[0m owner@example.com",
	}
	for _, out := range []string{Markdown(Report{NormAudit: c}), HTML(Report{NormAudit: c})} {
		for _, leak := range []string{
			"abcdefgh12345678", "hunter2x9", "<script>alert(1)</script>",
			"\033[31m", "owner@example.com",
		} {
			if strings.Contains(out, leak) {
				t.Errorf("hand-built norm audit leaked %q:\n%s", leak, out)
			}
		}
		if !strings.Contains(out, "Cases: 6; dangerous: 2") {
			t.Errorf("counts missing beside scrubbed lines:\n%s", out)
		}
	}
}

func TestNormAuditCopyIsolation(t *testing.T) {
	c := normAuditBase()
	c.GateTripped = true
	c.GateReasons = []string{"dangerous_normalisation present"}
	cp := copyNormAudit(c)
	// Mutating the caller's slices must not reach the copy
	// Build stored, and vice versa.
	c.DangerousLine[0] = "mutated"
	c.GateReasons[0] = "mutated"
	if strings.Contains(cp.DangerousLine[0], "mutated") ||
		strings.Contains(cp.GateReasons[0], "mutated") {
		t.Errorf("copy shares slices with input: %+v", cp)
	}
	if copyNormAudit(nil) != nil {
		t.Error("copyNormAudit(nil) not nil")
	}
	var nilSummary *NormAuditSummary
	if err := nilSummary.validate(); err != nil {
		t.Errorf("nil summary validate: %v", err)
	}
}

// Wave 2 (same lane, 2026-12-31): Markdown-structure
// injection through dangerous lines, render determinism
// and non-mutation, Build-path validation, and the
// negative-max gate disguise at a count where folding
// the sign away would otherwise pass.

func TestNormAuditDangerousLineMarkdownStructure(t *testing.T) {
	c := &NormAuditSummary{Total: 5, Dangerous: 5}
	c.DangerousLine = []string{
		"# injected heading",
		"- injected list item",
		"1. injected ordered item",
		"| table | cell |",
		"[click](https://example.invalid) and `code`",
	}
	md := Markdown(Report{NormAudit: c})
	for _, raw := range []string{
		"\n# injected heading", "\n- injected list item\n- ",
		"\n1. injected ordered item", "[click](https://example.invalid)",
	} {
		if strings.Contains(md, raw) {
			t.Errorf("MD structure injection %q rendered raw:\n%s", raw, md)
		}
	}
	htmlOut := HTML(Report{NormAudit: c})
	if strings.Contains(htmlOut, `href="https://example.invalid"`) || strings.Contains(htmlOut, "<h1>injected") {
		t.Errorf("HTML structure injection rendered:\n%s", htmlOut)
	}
	// The rows are still listed (escaped, not dropped).
	if n := strings.Count(md, "injected"); n != 3 {
		t.Errorf("MD lists %d injected rows, want 3 escaped", n)
	}
}

func TestNormAuditRenderDeterministicAndNonMutating(t *testing.T) {
	c := normAuditBase()
	c.GateTripped = true
	c.GateReasons = []string{
		"risky_normalisation present",
		"dangerous_normalisation present",
	}
	before := fmt.Sprintf("%+v", *c)
	md1, md2 := Markdown(Report{NormAudit: c}), Markdown(Report{NormAudit: c})
	html1, html2 := HTML(Report{NormAudit: c}), HTML(Report{NormAudit: c})
	if md1 != md2 || html1 != html2 {
		t.Error("rendering is not deterministic")
	}
	if after := fmt.Sprintf("%+v", *c); after != before {
		t.Errorf("render mutated the summary:\nbefore %s\nafter  %s", before, after)
	}
	// Reasons render in the order supplied (the producer
	// sorts; the summary does not silently reorder).
	if strings.Index(md1, "risky_normalisation present") >
		strings.Index(md1, "dangerous_normalisation present") {
		t.Errorf("gate reasons reordered:\n%s", md1)
	}
}

func TestNormAuditBuildPathValidation(t *testing.T) {
	matrix := []matrixreport.Row{
		{Name: "check", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true},
	}
	// Valid summary through Build renders in both formats.
	rep, err := Build(Input{Matrix: matrix, NormAudit: normAuditBase()})
	if err != nil {
		t.Fatalf("Build with valid norm audit: %v", err)
	}
	if !strings.Contains(Markdown(rep), "Normalisation audit (norm-audit)") ||
		!strings.Contains(HTML(rep), `id="norm-audit-heading"`) {
		t.Error("Build report missing norm audit section")
	}
	// Contradictory summary is a Build error, never a
	// silently dropped or rendered section.
	bad := normAuditBase()
	bad.GateTripped = true
	bad.GateReasons = []string{"confirmed leak present"}
	if _, err := Build(Input{Matrix: matrix, NormAudit: bad}); err == nil {
		t.Error("Build accepted invented gate reason")
	}
	bad2 := normAuditBase()
	bad2.Safe = 9
	if _, err := Build(Input{Matrix: matrix, NormAudit: bad2}); err == nil {
		t.Error("Build accepted sum mismatch")
	}
	// Build stores a scrubbed copy: mutating the input
	// afterwards cannot reach the stored report.
	in := normAuditBase()
	rep, err = Build(Input{Matrix: matrix, NormAudit: in})
	if err != nil {
		t.Fatal(err)
	}
	in.DangerousLine[0] = "mutated after build"
	if strings.Contains(Markdown(rep), "mutated after build") {
		t.Error("Build stored the caller's slice, not a copy")
	}
}

func TestNormAuditGateNegativeMaxAtHigherCount(t *testing.T) {
	// Dangerous=2 with "2 exceeds max -1": folding the
	// sign away would read max=1 and pass, so the sign
	// itself must refuse the reason.
	c := &NormAuditSummary{Total: 2, Dangerous: 2,
		DangerousLine: []string{"row one", "row two"},
		GateTripped:   true,
		GateReasons:   []string{"dangerous_normalisation 2 exceeds max -1"}}
	if err := c.validate(); err == nil {
		t.Error("negative-max gate reason accepted at dangerous=2")
	}
	c.GateReasons = []string{"dangerous_normalisation 2 exceeds max 1"}
	if err := c.validate(); err != nil {
		t.Errorf("honest exceeds reason refused: %v", err)
	}
	// All four producer reasons together, each once.
	c2 := normAuditBase()
	c2.GateTripped = true
	c2.GateReasons = []string{
		"dangerous_normalisation 1 exceeds max 0",
		"dangerous_normalisation present",
		"risky_normalisation present",
		"unexplained_difference present",
	}
	if err := c2.validate(); err != nil {
		t.Errorf("full producer gate set refused: %v", err)
	}
	// A fifth reason can only repeat a kind or invent one.
	c2.GateReasons = append(c2.GateReasons, "risky_normalisation present")
	if err := c2.validate(); err == nil {
		t.Error("fifth (repeated) gate reason accepted")
	}
}

// Wave 3 (same lane, 2026-12-31): bidi/control characters
// in dangerous lines, tab/CR gate-reason folding, and
// rendering at the count cap.

func TestNormAuditLineBidiAndControlScrubbed(t *testing.T) {
	c := &NormAuditSummary{Total: 1, Dangerous: 1,
		DangerousLine: []string{"#0 GET /x \u202eowner\u202c \u200balice\x07bob"}}
	for _, out := range []string{Markdown(Report{NormAudit: c}), HTML(Report{NormAudit: c})} {
		for _, bad := range []string{"\u202e", "\u202c", "\u200b", "\x07"} {
			if strings.Contains(out, bad) {
				t.Errorf("control/bidi %q survived rendering:\n%q", bad, out)
			}
		}
		if !strings.Contains(out, "Cases: 1; dangerous: 1") {
			t.Errorf("counts missing:\n%s", out)
		}
	}
}

func TestNormAuditGateReasonTabCRFolding(t *testing.T) {
	// Tab/CR are whitespace folding, like the newline
	// disguise: consistent claim validates, denied claim
	// refuses.
	c := normAuditBase()
	c.GateTripped = true
	c.GateReasons = []string{"dangerous_normalisation\tpresent"}
	if err := c.validate(); err != nil {
		t.Errorf("tab-folded consistent reason refused: %v", err)
	}
	c.Risky, c.Safe = 0, 2
	c.GateReasons = []string{"risky_normalisation\r\npresent"}
	if err := c.validate(); err == nil {
		t.Error("CR/LF-folded denied reason accepted")
	}
}

func TestNormAuditRenderAtCountCap(t *testing.T) {
	c := &NormAuditSummary{Total: 10000, Dangerous: 5000, Safe: 5000,
		DangerousLine: []string{"#0 GET /x owner alice attacker bob dangerous paths $.note"}}
	for _, out := range []string{Markdown(Report{NormAudit: c}), HTML(Report{NormAudit: c})} {
		if !strings.Contains(out, "Cases: 10000; dangerous: 5000; risky: 0; safe: 5000") ||
			!strings.Contains(out, "Dangerous rows (showing 1 of 5000)") {
			t.Errorf("cap rendering wrong:\n%s", out)
		}
	}
	// Inconclusive-only: honesty line still present, no
	// clean/safe claim invented.
	inc := &NormAuditSummary{Total: 2, Inconclusive: 2}
	md := Markdown(Report{NormAudit: inc})
	if !strings.Contains(md, "inconclusive: 2") ||
		!strings.Contains(md, "never confirms a leak") {
		t.Errorf("inconclusive-only rendering wrong:\n%s", md)
	}
}

// Wave 4 (same lane, 2026-12-31): duplicate-after-scrub
// dangerous lines and HTML quote/ampersand escaping.

func TestNormAuditDupLineAfterScrub(t *testing.T) {
	// Two rows differing only in a credential value print
	// identically after scrubbing: one row listed twice.
	c := &NormAuditSummary{Total: 2, Dangerous: 2,
		DangerousLine: []string{
			"#0 GET /x password=aaa111bbb222",
			"#0 GET /x password=ccc333ddd444",
		}}
	if err := c.validate(); err == nil {
		t.Error("duplicate-after-scrub dangerous lines accepted")
	}
	if out := Markdown(Report{NormAudit: c}); !strings.Contains(out, "omitted") {
		t.Errorf("duplicate-after-scrub rendered:\n%s", out)
	}
}

func TestNormAuditHTMLQuoteAmpEscaping(t *testing.T) {
	c := &NormAuditSummary{Total: 1, Dangerous: 1,
		DangerousLine: []string{`#0 GET /x?a=1&b=2 owner "alice" attacker 'bob' <b>bold</b>`}}
	htmlOut := HTML(Report{NormAudit: c})
	for _, raw := range []string{`<b>bold</b>`, `owner "alice"`} {
		if strings.Contains(htmlOut, raw) {
			t.Errorf("HTML raw %q survived:\n%s", raw, htmlOut)
		}
	}
	if !strings.Contains(htmlOut, "&lt;b&gt;") || !strings.Contains(htmlOut, "&amp;") {
		t.Errorf("HTML escaping missing:\n%s", htmlOut)
	}
}

// Wave 5 (same lane, 2026-12-31): deterministic property
// sweep over summary shapes — validate/render must never
// panic, and a rendered section must agree with the
// counts it prints.

func TestNormAuditSummaryProperty(t *testing.T) {
	seed := uint32(20261231)
	next := func(n int) int {
		seed = seed*1664525 + 1013904223
		return int(seed>>16) % n
	}
	reasons := []string{
		"dangerous_normalisation present",
		"risky_normalisation present",
		"unexplained_difference present",
		"dangerous_normalisation 1 exceeds max 0",
		"confirmed leak present",
		"ｄａｎｇｅｒｏｕｓ＿ｎｏｒｍａｌｉｓａｔｉｏｎ ｐｒｅｓｅｎｔ",
		"",
	}
	for i := 0; i < 500; i++ {
		c := &NormAuditSummary{
			Total: next(12), Dangerous: next(4), Risky: next(4),
			Safe: next(4), Unexplained: next(4), Inconclusive: next(4),
			GateTripped: next(2) == 0,
		}
		for j := 0; j < next(3); j++ {
			c.DangerousLine = append(c.DangerousLine,
				fmt.Sprintf("#%d GET /x/%d owner a attacker b", j, next(100)))
		}
		for j := 0; j < next(3); j++ {
			c.GateReasons = append(c.GateReasons, reasons[next(len(reasons))])
		}
		err := c.validate()
		md := Markdown(Report{NormAudit: c})
		htmlOut := HTML(Report{NormAudit: c})
		if err != nil {
			if !strings.Contains(md, "omitted") || !strings.Contains(htmlOut, "omitted") {
				t.Fatalf("invalid summary rendered: %+v err=%v", c, err)
			}
			continue
		}
		want := fmt.Sprintf("Cases: %d; dangerous: %d; risky: %d; safe: %d; unexplained: %d; inconclusive: %d",
			c.Total, c.Dangerous, c.Risky, c.Safe, c.Unexplained, c.Inconclusive)
		if !strings.Contains(md, want) || !strings.Contains(htmlOut, want) {
			t.Fatalf("valid summary counts not rendered: %+v", c)
		}
		if c.GateTripped && !strings.Contains(md, "Gate: **tripped**") {
			t.Fatalf("tripped gate not rendered: %+v", c)
		}
		if !c.GateTripped && strings.Contains(md, "Gate: **tripped**") {
			t.Fatalf("untripped gate rendered as tripped: %+v", c)
		}
	}
}

// Wave 6 (same lane, 2026-12-31): disguised duplicate
// exceeds reason and a render benchmark.

func TestNormAuditGateExceedsDisguisedDuplicate(t *testing.T) {
	c := normAuditBase()
	c.GateTripped = true
	c.GateReasons = []string{
		"dangerous_normalisation 1 exceeds max 0",
		"Dangerous/Normalisation/1/Exceeds/Max/0",
	}
	if err := c.validate(); err == nil {
		t.Error("disguised duplicate exceeds reason accepted")
	}
}

func BenchmarkNormAuditRender(b *testing.B) {
	c := normAuditBase()
	c.GateTripped = true
	c.GateReasons = []string{"dangerous_normalisation present"}
	rep := Report{NormAudit: c}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Markdown(rep)
		_ = HTML(rep)
	}
}

// Wave 8 (same lane, 2026-12-31): fullwidth-digit and
// combining-mark gate disguises.

func TestNormAuditGateFullwidthDigits(t *testing.T) {
	c := normAuditBase()
	c.GateTripped = true
	// Fullwidth digits fold to the counts they cite:
	// consistent claim validates, inflated claim refuses.
	c.GateReasons = []string{"dangerous_normalisation １ exceeds max ０"}
	if err := c.validate(); err != nil {
		t.Errorf("fullwidth-digit consistent reason refused: %v", err)
	}
	c.GateReasons = []string{"dangerous_normalisation ９ exceeds max ０"}
	if err := c.validate(); err == nil {
		t.Error("fullwidth-digit inflated reason accepted")
	}
	// Combining mark spliced into a letter.
	c.Risky, c.Safe = 0, 2
	c.GateReasons = []string{"risky_normalisatio\u0301n present"}
	if err := c.validate(); err == nil {
		t.Error("combining-mark disguised denied reason accepted")
	}
}

// Wave 9 (same lane, 2026-12-31): validation errors must
// not echo the offending line/reason content.

func TestNormAuditValidateErrorsDoNotEcho(t *testing.T) {
	secret := "lane-b-secret-value-4c2"
	bad := []*NormAuditSummary{
		{Total: 1, Dangerous: 1, DangerousLine: []string{secret, secret}},
		{Total: 1, Safe: 1, GateTripped: true,
			GateReasons: []string{"invented " + secret}},
		{Total: 1, Dangerous: 1,
			DangerousLine: []string{strings.Repeat(secret, 200)}},
	}
	for i, c := range bad {
		err := c.validate()
		if err == nil {
			t.Fatalf("case %d: accepted", i)
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("case %d: error echoes content: %v", i, err)
		}
	}
}

// Wave 11 (same lane, 2026-12-31): the section renders
// exactly once in each format.

func TestNormAuditSectionRenderedOnce(t *testing.T) {
	rep := Report{NormAudit: normAuditBase()}
	if n := strings.Count(Markdown(rep), "## Normalisation audit (norm-audit)"); n != 1 {
		t.Errorf("MD section count %d, want 1", n)
	}
	if n := strings.Count(HTML(rep), `id="norm-audit-heading"`); n != 1 {
		t.Errorf("HTML section count %d, want 1", n)
	}
}
