package clientreport

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
)

// Lane C 2027-01-01: MutationAuditSummary
// (mutation-audit CLI 206 section) — MD+HTML rendering,
// summary validation contradictions, and gate-reason
// coherence on a hand-built Report (Build bypassed),
// mirroring the norm-audit adversarial lane of
// 2026-12-31. The producer emits exactly three
// gate-reason forms; a summary claiming anything else,
// or a known form the counts deny (however disguised),
// must not render. A disguised spelling of a claim the
// counts support reads as that claim to a human, so it
// is held to the counts exactly like the plain spelling
// rather than rejected for its spelling alone.

func mutationAuditBase() *MutationAuditSummary {
	return &MutationAuditSummary{
		Total: 6, Confirmed: 1, Enforced: 1, SpecBehaviour: 1,
		AcceptedNoEffect: 1, AlreadyAccessible: 1, Inconclusive: 1,
		ConfirmedLine: []string{
			"#1 PUT /orders/102 owner alice attacker bob marker received",
		},
	}
}

func TestMutationAuditSummaryRendersMDAndHTML(t *testing.T) {
	c := mutationAuditBase()
	c.GateTripped = true
	c.GateReasons = []string{
		"confirmed 1 exceeds max 0",
		"confirmed present",
		"inconclusive present",
	}
	md := Markdown(Report{MutationAudit: c})
	for _, want := range []string{
		"## Mutation audit (mutation-audit)",
		"- Cases: 6; confirmed: 1; enforced: 1; spec_behaviour: 1; accepted_no_effect: 1; already_accessible: 1; inconclusive: 1",
		"- Gate: **tripped** — confirmed 1 exceeds max 0; confirmed present; inconclusive present",
		"Confirmed rows:",
		"#1 PUT /orders/102 owner alice attacker bob marker received",
		"operator-supplied recorded responses",
		"authenticity is not verified by this report",
		"not proof the endpoint is safe",
		"inconclusive is not a pass",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("MD missing %q:\n%s", want, md)
		}
	}
	htmlOut := HTML(Report{MutationAudit: c})
	for _, want := range []string{
		`<h2 id="mutation-audit-heading">Mutation audit (mutation-audit)</h2>`,
		"<li>Cases: 6; confirmed: 1; enforced: 1; spec_behaviour: 1; accepted_no_effect: 1; already_accessible: 1; inconclusive: 1</li>",
		"<li>Gate: <strong>tripped</strong> — confirmed 1 exceeds max 0; confirmed present; inconclusive present</li>",
		"<p>Confirmed rows:</p>",
		"<li>#1 PUT /orders/102 owner alice attacker bob marker received</li>",
		"operator-supplied recorded responses",
		"inconclusive is not a pass",
	} {
		if !strings.Contains(htmlOut, want) {
			t.Errorf("HTML missing %q:\n%s", want, htmlOut)
		}
	}
	if strings.Contains(md, "omitted") || strings.Contains(htmlOut, "omitted") {
		t.Errorf("valid summary omitted:\n%s\n%s", md, htmlOut)
	}
}

func TestMutationAuditSummaryNoGateAndSubsetLines(t *testing.T) {
	// Confirmed rows with no gate trip recorded: counts
	// and rows render, no gate claim is invented, and
	// the absence of a trip is stated as exactly that —
	// never as a pass.
	c := &MutationAuditSummary{Total: 60, Confirmed: 60}
	for i := 0; i < 50; i++ {
		c.ConfirmedLine = append(c.ConfirmedLine,
			fmt.Sprintf("#%d PUT /orders/%d owner alice attacker bob marker received", i, 100+i))
	}
	for _, out := range []string{Markdown(Report{MutationAudit: c}), HTML(Report{MutationAudit: c})} {
		if !strings.Contains(out, "Confirmed rows (showing 50 of 60)") {
			t.Errorf("subset note missing:\n%s", out)
		}
		if strings.Contains(out, "Gate: **tripped**") || strings.Contains(out, "<strong>tripped</strong>") {
			t.Errorf("gate claim invented for untripped summary:\n%s", out)
		}
		if !strings.Contains(out, "no gate trip is recorded in the supplied summary") ||
			!strings.Contains(out, "not a pass claim") {
			t.Errorf("untripped gate not stated honestly:\n%s", out)
		}
		if n := strings.Count(out, "marker received"); n != 50 {
			t.Errorf("listed %d confirmed rows, want 50", n)
		}
	}
	// No confirmed rows at all: section still renders the
	// counts and honesty line, with no empty rows block
	// and no clean/safe claim invented.
	clean := &MutationAuditSummary{Total: 3, Enforced: 3}
	for _, out := range []string{Markdown(Report{MutationAudit: clean}), HTML(Report{MutationAudit: clean})} {
		if !strings.Contains(out, "Cases: 3; confirmed: 0; enforced: 3") ||
			strings.Contains(out, "Confirmed rows") {
			t.Errorf("clean summary rendered wrong:\n%s", out)
		}
		if !strings.Contains(out, "not proof the endpoint is safe") {
			t.Errorf("honesty line missing beside enforced-only counts:\n%s", out)
		}
	}
	// Inconclusive-only: honesty line present, no pass.
	inc := &MutationAuditSummary{Total: 2, Inconclusive: 2}
	md := Markdown(Report{MutationAudit: inc})
	if !strings.Contains(md, "inconclusive: 2") ||
		!strings.Contains(md, "inconclusive is not a pass") {
		t.Errorf("inconclusive-only rendering wrong:\n%s", md)
	}
	// Nil summary: no section at all.
	if out := Markdown(Report{}); strings.Contains(out, "Mutation audit") {
		t.Errorf("nil summary rendered a section:\n%s", out)
	}
	if out := HTML(Report{}); strings.Contains(out, "mutation-audit-heading") {
		t.Errorf("nil summary rendered a section:\n%s", out)
	}
}

func TestMutationAuditSummaryValidationContradictions(t *testing.T) {
	omit := map[string]func(*MutationAuditSummary){
		"total zero":         func(c *MutationAuditSummary) { *c = MutationAuditSummary{} },
		"total negative":     func(c *MutationAuditSummary) { c.Total = -6 },
		"total over cap":     func(c *MutationAuditSummary) { c.Total, c.Enforced = 10001, 9996 },
		"negative confirmed": func(c *MutationAuditSummary) { c.Confirmed, c.Enforced, c.ConfirmedLine = -1, 3, nil },
		"negative enforced":  func(c *MutationAuditSummary) { c.Enforced, c.SpecBehaviour = -1, 3 },
		"negative spec":      func(c *MutationAuditSummary) { c.SpecBehaviour, c.Enforced = -1, 3 },
		"negative accepted":  func(c *MutationAuditSummary) { c.AcceptedNoEffect, c.Enforced = -1, 3 },
		"negative already":   func(c *MutationAuditSummary) { c.AlreadyAccessible, c.Enforced = -1, 3 },
		"negative inconcl":   func(c *MutationAuditSummary) { c.Inconclusive, c.Enforced = -1, 3 },
		"count over cap":     func(c *MutationAuditSummary) { c.Enforced = 10001 },
		"confirmed over cap": func(c *MutationAuditSummary) { c.Confirmed = 10001 },
		"sum under total":    func(c *MutationAuditSummary) { c.Enforced = 0 },
		"sum over total":     func(c *MutationAuditSummary) { c.Enforced = 2 },
		"sum way over total": func(c *MutationAuditSummary) { c.Confirmed, c.Enforced = 5000, 5000 },
		"lines over confirmed": func(c *MutationAuditSummary) {
			c.ConfirmedLine = append(c.ConfirmedLine, "#9 PUT /x owner a attacker b marker received")
		},
		"line with zero confirmed": func(c *MutationAuditSummary) {
			c.Confirmed, c.Enforced = 0, 2
		},
		"gate tripped no reasons": func(c *MutationAuditSummary) { c.GateTripped = true },
		"gate reasons no trip": func(c *MutationAuditSummary) {
			c.GateReasons = []string{"confirmed present"}
		},
		"too many reasons": func(c *MutationAuditSummary) {
			c.GateTripped = true
			c.GateReasons = []string{
				"confirmed present", "inconclusive present",
				"confirmed 1 exceeds max 0", "confirmed present",
			}
		},
		"empty line":     func(c *MutationAuditSummary) { c.ConfirmedLine[0] = "   " },
		"nbsp-only line": func(c *MutationAuditSummary) { c.ConfirmedLine[0] = "\u00a0\u2003" },
		"zwsp-only line": func(c *MutationAuditSummary) { c.ConfirmedLine[0] = "\u200b\ufeff" },
		"bidi-only line": func(c *MutationAuditSummary) { c.ConfirmedLine[0] = "\u202e\u202c" },
		"dup line": func(c *MutationAuditSummary) {
			c.Confirmed, c.Total = 2, 7
			c.ConfirmedLine = append(c.ConfirmedLine, c.ConfirmedLine[0])
		},
		"dup line spaces": func(c *MutationAuditSummary) {
			c.Confirmed, c.Total = 2, 7
			c.ConfirmedLine = append(c.ConfirmedLine, strings.ReplaceAll(c.ConfirmedLine[0], " ", "  "))
		},
		"dup line newline fold": func(c *MutationAuditSummary) {
			c.Confirmed, c.Total = 2, 7
			c.ConfirmedLine = append(c.ConfirmedLine,
				strings.Replace(c.ConfirmedLine[0], " owner ", "\nowner ", 1))
		},
		"dup line tab fold": func(c *MutationAuditSummary) {
			c.Confirmed, c.Total = 2, 7
			c.ConfirmedLine = append(c.ConfirmedLine,
				strings.Replace(c.ConfirmedLine[0], " owner ", "\towner ", 1))
		},
		"dup line nbsp fold": func(c *MutationAuditSummary) {
			c.Confirmed, c.Total = 2, 7
			c.ConfirmedLine = append(c.ConfirmedLine,
				strings.Replace(c.ConfirmedLine[0], " owner ", "\u00a0owner ", 1))
		},
		"dup line padded": func(c *MutationAuditSummary) {
			c.Confirmed, c.Total = 2, 7
			c.ConfirmedLine = append(c.ConfirmedLine, "  "+c.ConfirmedLine[0]+"  ")
		},
		"line equals gate reason": func(c *MutationAuditSummary) {
			c.GateTripped = true
			c.GateReasons = []string{c.ConfirmedLine[0]}
		},
		"confirmed line is gate claim": func(c *MutationAuditSummary) {
			c.ConfirmedLine[0] = "confirmed present"
			c.GateTripped = true
			c.GateReasons = []string{"confirmed present"}
		},
		"over-long line": func(c *MutationAuditSummary) {
			c.ConfirmedLine[0] = strings.Repeat("x", 4097)
		},
		"invalid utf8 line": func(c *MutationAuditSummary) {
			c.ConfirmedLine[0] = "row \xff\xfe"
		},
		"over-long reason": func(c *MutationAuditSummary) {
			c.GateTripped = true
			c.GateReasons = []string{strings.Repeat("y", 4097)}
		},
		"invalid utf8 reason": func(c *MutationAuditSummary) {
			c.GateTripped = true
			c.GateReasons = []string{"confirmed present \xff"}
		},
		"empty reason": func(c *MutationAuditSummary) {
			c.GateTripped = true
			c.GateReasons = []string{"  "}
		},
	}
	for name, mutate := range omit {
		c := mutationAuditBase()
		mutate(c)
		if err := c.validate(); err == nil {
			t.Errorf("%s: validate accepted", name)
		}
		for _, out := range []string{Markdown(Report{MutationAudit: c}), HTML(Report{MutationAudit: c})} {
			if !strings.Contains(out, "Mutation audit summary omitted") {
				t.Errorf("%s: rendered instead of omitting:\n%s", name, out)
			}
			if strings.Contains(out, "Cases: 6") || strings.Contains(out, "marker received") {
				t.Errorf("%s: counts/rows rendered despite omission:\n%s", name, out)
			}
			if strings.Contains(out, "inconclusive is not a pass") {
				t.Errorf("%s: honesty claim rendered despite omission:\n%s", name, out)
			}
		}
	}
	// Boundary values that must still validate: total at
	// cap, a 4096-byte line, all three producer reasons.
	big := &MutationAuditSummary{Total: 10000, Confirmed: 1, Enforced: 9998, Inconclusive: 1,
		ConfirmedLine: []string{strings.Repeat("x", 4096)},
		GateTripped:   true,
		GateReasons: []string{
			"confirmed 1 exceeds max 0", "confirmed present", "inconclusive present"}}
	if err := big.validate(); err != nil {
		t.Errorf("boundary summary refused: %v", err)
	}
	// Lines exactly at the confirmed count validate, and
	// case-distinct rows are distinct rows (paths are
	// case-sensitive), not duplicates.
	two := &MutationAuditSummary{Total: 2, Confirmed: 2,
		ConfirmedLine: []string{"#0 PUT /Orders/1 marker received", "#1 PUT /orders/1 marker received"}}
	if err := two.validate(); err != nil {
		t.Errorf("case-distinct rows refused: %v", err)
	}
}

func TestMutationAuditGateReasonCoherence(t *testing.T) {
	// Each known form with counts that deny it, plus
	// disguised spellings of the same claim (fullwidth,
	// NBSP, colon/slash separators, trailing period,
	// zero-width, case/newline folding, combining mark,
	// homoglyph): a human reads the claim, so the
	// machine check must too.
	noConfirmed := func(c *MutationAuditSummary) {
		c.Confirmed, c.Enforced, c.ConfirmedLine = 0, 2, nil
	}
	noInconclusive := func(c *MutationAuditSummary) {
		c.Inconclusive, c.Enforced = 0, 2
	}
	bad := map[string]struct {
		mutate func(*MutationAuditSummary)
		reason string
	}{
		"confirmed present but zero":    {noConfirmed, "confirmed present"},
		"inconclusive present but zero": {noInconclusive, "inconclusive present"},
		"exceeds count mismatch":        {nil, "confirmed 9 exceeds max 0"},
		"exceeds count under":           {nil, "confirmed 0 exceeds max 0"},
		"exceeds but not over max":      {nil, "confirmed 1 exceeds max 1"},
		"exceeds under max":             {nil, "confirmed 1 exceeds max 5"},
		"exceeds negative max":          {nil, "confirmed 1 exceeds max -1"},
		"exceeds unicode minus max":     {nil, "confirmed 1 exceeds max \u22121"},
		"exceeds fullwidth minus max":   {nil, "confirmed 1 exceeds max \uff0d1"},
		"exceeds en-dash max":           {nil, "confirmed 1 exceeds max \u20131"},
		"exceeds non-canonical n":       {nil, "confirmed 01 exceeds max 0"},
		"exceeds non-canonical m":       {nil, "confirmed 1 exceeds max 00"},
		"exceeds plus sign n":           {nil, "confirmed +1 exceeds max 0"},
		"exceeds plus sign m":           {nil, "confirmed 1 exceeds max +0"},
		"exceeds huge n":                {nil, "confirmed 99999999999999999999 exceeds max 0"},
		"exceeds grouped n":             {nil, "confirmed 1,000 exceeds max 0"},
		"invented reason":               {nil, "enforced present"},
		"invented annotation":           {nil, "confirmed present (reviewed)"},
		"invented extra word":           {nil, "confirmed mutations present"},
		"empty-ish reason":              {nil, "gate tripped"},
		"fullwidth disguise":            {noConfirmed, "\uff43\uff4f\uff4e\uff46\uff49\uff52\uff4d\uff45\uff44 \uff50\uff52\uff45\uff53\uff45\uff4e\uff54"},
		"nbsp disguise":                 {noInconclusive, "inconclusive\u00a0present"},
		"colon disguise":                {noConfirmed, "confirmed: present"},
		"slash disguise":                {noConfirmed, "confirmed/present"},
		"underscore disguise":           {noConfirmed, "confirmed_present"},
		"hyphen disguise":               {noConfirmed, "confirmed-present"},
		"trailing period disguise":      {noConfirmed, "confirmed present."},
		"zero-width inside word":        {noConfirmed, "confir\u200bmed present"},
		"zero-width as separator":       {noConfirmed, "confirmed\u200bpresent"},
		"case newline disguise":         {noInconclusive, "  Inconclusive\n  present "},
		"tab disguise":                  {noConfirmed, "confirmed\tpresent"},
		"combining mark disguise":       {noConfirmed, "confirme\u0301d present"},
		"homoglyph disguise":            {noConfirmed, "\u0441onfirmed present"},
		"slash disguise exceeds":        {nil, "confirmed/9/exceeds/max/0"},
		"fullwidth digit inflated":      {nil, "confirmed \uff19 exceeds max \uff10"},
		"math bold disguise":            {noConfirmed, "\U0001d402\U0001d428\U0001d427\U0001d41f\U0001d422\U0001d42b\U0001d426\U0001d41e\U0001d41d present"},
	}
	for name, tc := range bad {
		c := mutationAuditBase()
		if tc.mutate != nil {
			tc.mutate(c)
		}
		c.GateTripped = true
		c.GateReasons = []string{tc.reason}
		if err := c.validate(); err == nil {
			t.Errorf("%s: validate accepted reason %q", name, tc.reason)
		}
		for _, out := range []string{Markdown(Report{MutationAudit: c}), HTML(Report{MutationAudit: c})} {
			if !strings.Contains(out, "Mutation audit summary omitted") {
				t.Errorf("%s: rendered instead of omitting:\n%s", name, out)
			}
		}
	}

	// The same gate claimed twice under different
	// spellings is one producer reason listed twice.
	for name, reasons := range map[string][]string{
		"present case dup":    {"confirmed present", "Confirmed  present"},
		"present nbsp dup":    {"confirmed present", "confirmed\u00a0present"},
		"inconclusive dup":    {"inconclusive present", "inconclusive/present"},
		"exceeds slash dup":   {"confirmed 1 exceeds max 0", "Confirmed/1/Exceeds/Max/0"},
		"exceeds spacing dup": {"confirmed 1 exceeds max 0", "confirmed  1   exceeds max 0"},
		"exceeds tab dup":     {"confirmed 1 exceeds max 0", "confirmed\t1 exceeds max 0"},
	} {
		c := mutationAuditBase()
		c.GateTripped = true
		c.GateReasons = reasons
		if err := c.validate(); err == nil {
			t.Errorf("%s: duplicate gate claim accepted: %q", name, reasons)
		}
	}
	// Consistent reasons still render, including the
	// exceeds+present+inconclusive triple one run can
	// legitimately emit, and disguised spellings of a
	// claim the counts support.
	c := mutationAuditBase()
	c.GateTripped = true
	c.GateReasons = []string{
		"confirmed 1 exceeds max 0",
		"confirmed present",
		"inconclusive present",
	}
	if err := c.validate(); err != nil {
		t.Errorf("consistent gate triple refused: %v", err)
	}
	if out := Markdown(Report{MutationAudit: c}); !strings.Contains(out, "Gate: **tripped**") {
		t.Errorf("consistent gate did not render:\n%s", out)
	}
	for name, reason := range map[string]string{
		"fullwidth":       "\uff43\uff4f\uff4e\uff46\uff49\uff52\uff4d\uff45\uff44 \uff50\uff52\uff45\uff53\uff45\uff4e\uff54",
		"nbsp":            "confirmed\u00a0present",
		"colon":           "confirmed: present",
		"trailing period": "confirmed present.",
		"zero-width sep":  "confirmed\u200bpresent",
		"case newline":    "  Confirmed\n  present ",
		"tab":             "confirmed\tpresent",
		"fullwidth digit": "confirmed \uff11 exceeds max \uff10",
		"slash exceeds":   "confirmed/1/exceeds/max/0",
	} {
		c := mutationAuditBase()
		c.GateTripped = true
		c.GateReasons = []string{reason}
		if err := c.validate(); err != nil {
			t.Errorf("consistent %s disguise refused: %v", name, err)
		}
	}
}

func TestMutationAuditGateNegativeMaxAtHigherCount(t *testing.T) {
	// Confirmed=2 with "2 exceeds max -1": folding the
	// sign away would read max=1 and pass, so the sign
	// itself must refuse the reason, in every dash
	// spelling a reader would take as a minus.
	for _, reason := range []string{
		"confirmed 2 exceeds max -1",
		"confirmed 2 exceeds max \u22121",
		"confirmed 2 exceeds max \uff0d1",
		"confirmed 2 exceeds max \u20131",
		"confirmed +2 exceeds max 1",
	} {
		c := &MutationAuditSummary{Total: 2, Confirmed: 2,
			ConfirmedLine: []string{"row one", "row two"},
			GateTripped:   true,
			GateReasons:   []string{reason}}
		if err := c.validate(); err == nil {
			t.Errorf("signed gate reason accepted: %q", reason)
		}
	}
	c := &MutationAuditSummary{Total: 2, Confirmed: 2,
		ConfirmedLine: []string{"row one", "row two"},
		GateTripped:   true,
		GateReasons:   []string{"confirmed 2 exceeds max 1"}}
	if err := c.validate(); err != nil {
		t.Errorf("honest exceeds reason refused: %v", err)
	}
}

func TestMutationAuditSummarySecretAndMarkupLines(t *testing.T) {
	// Hand-built lines carrying secrets/markup/ANSI must
	// be scrubbed (MD) and scrubbed+escaped (HTML); the
	// section itself still renders its counts. Values
	// are assembled at runtime so no credential-shaped
	// string sits in this file.
	bearerVal := "abcd" + strings.Repeat("e", 8) + "12345678"
	passVal := "hunter" + "2x9"
	c := mutationAuditBase()
	c.Confirmed, c.Total = 2, 7
	c.ConfirmedLine = []string{
		"#0 PUT /x Authorization: Bearer " + bearerVal + " <script>alert(1)</script>",
		"#1 PUT /y password=" + passVal + " \033[31mred\033[0m owner@example.com",
	}
	for _, out := range []string{Markdown(Report{MutationAudit: c}), HTML(Report{MutationAudit: c})} {
		for _, leak := range []string{
			bearerVal, passVal, "<script>alert(1)</script>",
			"\033[31m", "owner@example.com",
		} {
			if strings.Contains(out, leak) {
				t.Errorf("hand-built mutation audit leaked %q:\n%s", leak, out)
			}
		}
		if !strings.Contains(out, "Cases: 7; confirmed: 2") {
			t.Errorf("counts missing beside scrubbed lines:\n%s", out)
		}
	}
	// Disguised secret labels in a confirmed line are
	// scrubbed too (fullwidth label, NBSP bearer).
	c2 := mutationAuditBase()
	c2.ConfirmedLine = []string{
		"#0 PUT /x \uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44\uff1a" + passVal,
	}
	for _, out := range []string{Markdown(Report{MutationAudit: c2}), HTML(Report{MutationAudit: c2})} {
		if strings.Contains(out, passVal) {
			t.Errorf("fullwidth-labelled secret leaked:\n%s", out)
		}
	}
}

func TestMutationAuditDupLineAfterScrub(t *testing.T) {
	// Two rows differing only in a credential value print
	// identically after scrubbing: one row listed twice.
	c := &MutationAuditSummary{Total: 2, Confirmed: 2,
		ConfirmedLine: []string{
			"#0 PUT /x password=" + "aaa111" + "bbb222",
			"#0 PUT /x password=" + "ccc333" + "ddd444",
		}}
	if err := c.validate(); err == nil {
		t.Error("duplicate-after-scrub confirmed lines accepted")
	}
	if out := Markdown(Report{MutationAudit: c}); !strings.Contains(out, "omitted") {
		t.Errorf("duplicate-after-scrub rendered:\n%s", out)
	}
}

func TestMutationAuditCopyIsolation(t *testing.T) {
	c := mutationAuditBase()
	c.GateTripped = true
	c.GateReasons = []string{"confirmed present"}
	cp := copyMutationAudit(c)
	c.ConfirmedLine[0] = "mutated"
	c.GateReasons[0] = "mutated"
	if strings.Contains(cp.ConfirmedLine[0], "mutated") ||
		strings.Contains(cp.GateReasons[0], "mutated") {
		t.Errorf("copy shares slices with input: %+v", cp)
	}
	if copyMutationAudit(nil) != nil {
		t.Error("copyMutationAudit(nil) not nil")
	}
	var nilSummary *MutationAuditSummary
	if err := nilSummary.validate(); err != nil {
		t.Errorf("nil summary validate: %v", err)
	}
	// The copy is scrubbed: a secret in the caller's
	// line never reaches the stored summary.
	secret := "lane-c-" + "secret-value"
	in := mutationAuditBase()
	in.ConfirmedLine = []string{"#0 PUT /x password=" + secret}
	if strings.Contains(copyMutationAudit(in).ConfirmedLine[0], secret) {
		t.Error("copy carries raw secret")
	}
}

func TestMutationAuditConfirmedLineMarkdownStructure(t *testing.T) {
	c := &MutationAuditSummary{Total: 5, Confirmed: 5}
	c.ConfirmedLine = []string{
		"# injected heading",
		"- injected list item",
		"1. injected ordered item",
		"| table | cell |",
		"[click](https://example.invalid) and `code`",
	}
	md := Markdown(Report{MutationAudit: c})
	for _, raw := range []string{
		"\n# injected heading", "\n1. injected ordered item",
		"[click](https://example.invalid)",
	} {
		if strings.Contains(md, raw) {
			t.Errorf("MD structure injection %q rendered raw:\n%s", raw, md)
		}
	}
	htmlOut := HTML(Report{MutationAudit: c})
	if strings.Contains(htmlOut, `href="https://example.invalid"`) || strings.Contains(htmlOut, "<h1>injected") {
		t.Errorf("HTML structure injection rendered:\n%s", htmlOut)
	}
	if n := strings.Count(md, "injected"); n != 3 {
		t.Errorf("MD lists %d injected rows, want 3 escaped", n)
	}
}

func TestMutationAuditLineBidiAndControlScrubbed(t *testing.T) {
	c := &MutationAuditSummary{Total: 1, Confirmed: 1,
		ConfirmedLine: []string{"#0 PUT /x \u202eowner\u202c \u200balice\x07bob"}}
	for _, out := range []string{Markdown(Report{MutationAudit: c}), HTML(Report{MutationAudit: c})} {
		for _, bad := range []string{"\u202e", "\u202c", "\u200b", "\x07"} {
			if strings.Contains(out, bad) {
				t.Errorf("control/bidi %q survived rendering:\n%q", bad, out)
			}
		}
		if !strings.Contains(out, "Cases: 1; confirmed: 1") {
			t.Errorf("counts missing:\n%s", out)
		}
	}
}

func TestMutationAuditHTMLQuoteAmpEscaping(t *testing.T) {
	c := &MutationAuditSummary{Total: 1, Confirmed: 1,
		ConfirmedLine: []string{`#0 PUT /x?a=1&b=2 owner "alice" attacker 'bob' <b>bold</b>`}}
	htmlOut := HTML(Report{MutationAudit: c})
	for _, raw := range []string{`<b>bold</b>`, `owner "alice"`} {
		if strings.Contains(htmlOut, raw) {
			t.Errorf("HTML raw %q survived:\n%s", raw, htmlOut)
		}
	}
	if !strings.Contains(htmlOut, "&lt;b&gt;") || !strings.Contains(htmlOut, "&amp;") {
		t.Errorf("HTML escaping missing:\n%s", htmlOut)
	}
}

func TestMutationAuditRenderDeterministicAndNonMutating(t *testing.T) {
	c := mutationAuditBase()
	c.GateTripped = true
	c.GateReasons = []string{"inconclusive present", "confirmed present"}
	before := fmt.Sprintf("%+v", *c)
	md1, md2 := Markdown(Report{MutationAudit: c}), Markdown(Report{MutationAudit: c})
	html1, html2 := HTML(Report{MutationAudit: c}), HTML(Report{MutationAudit: c})
	if md1 != md2 || html1 != html2 {
		t.Error("rendering is not deterministic")
	}
	if after := fmt.Sprintf("%+v", *c); after != before {
		t.Errorf("render mutated the summary:\nbefore %s\nafter  %s", before, after)
	}
	if strings.Index(md1, "inconclusive present") >
		strings.Index(md1, "confirmed present") {
		t.Errorf("gate reasons reordered:\n%s", md1)
	}
	// Section renders exactly once in each format.
	if n := strings.Count(md1, "## Mutation audit (mutation-audit)"); n != 1 {
		t.Errorf("MD section count %d, want 1", n)
	}
	if n := strings.Count(html1, `id="mutation-audit-heading"`); n != 1 {
		t.Errorf("HTML section count %d, want 1", n)
	}
}

func TestMutationAuditBuildPathValidation(t *testing.T) {
	matrix := []matrixreport.Row{
		{Name: "check", Method: "PUT", Verdict: "NOT_CONFIRMED", CleanupVerified: true},
	}
	rep, err := Build(Input{Matrix: matrix, MutationAudit: mutationAuditBase()})
	if err != nil {
		t.Fatalf("Build with valid mutation audit: %v", err)
	}
	if !strings.Contains(Markdown(rep), "Mutation audit (mutation-audit)") ||
		!strings.Contains(HTML(rep), `id="mutation-audit-heading"`) {
		t.Error("Build report missing mutation audit section")
	}
	// Contradictory summaries are Build errors, never
	// silently dropped or rendered sections.
	bad := mutationAuditBase()
	bad.GateTripped = true
	bad.GateReasons = []string{"enforced present"}
	if _, err := Build(Input{Matrix: matrix, MutationAudit: bad}); err == nil {
		t.Error("Build accepted invented gate reason")
	}
	bad2 := mutationAuditBase()
	bad2.Enforced = 9
	if _, err := Build(Input{Matrix: matrix, MutationAudit: bad2}); err == nil {
		t.Error("Build accepted sum mismatch")
	}
	bad3 := mutationAuditBase()
	bad3.ConfirmedLine = append(bad3.ConfirmedLine, "#9 PUT /x marker received")
	if _, err := Build(Input{Matrix: matrix, MutationAudit: bad3}); err == nil {
		t.Error("Build accepted lines over confirmed")
	}
	// Build stores a scrubbed copy: mutating the input
	// afterwards cannot reach the stored report.
	in := mutationAuditBase()
	rep, err = Build(Input{Matrix: matrix, MutationAudit: in})
	if err != nil {
		t.Fatal(err)
	}
	in.ConfirmedLine[0] = "mutated after build"
	if strings.Contains(Markdown(rep), "mutated after build") {
		t.Error("Build stored the caller's slice, not a copy")
	}
}

func TestMutationAuditValidateErrorsDoNotEcho(t *testing.T) {
	secret := "lane-c-" + "secret-value-4c2"
	bad := []*MutationAuditSummary{
		{Total: 1, Confirmed: 1, ConfirmedLine: []string{secret, secret}},
		{Total: 1, Enforced: 1, GateTripped: true,
			GateReasons: []string{"invented " + secret}},
		{Total: 1, Confirmed: 1,
			ConfirmedLine: []string{strings.Repeat(secret, 200)}},
		{Total: 1, Confirmed: 2, ConfirmedLine: []string{secret, secret + "x"}},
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

func TestMutationAuditRenderAtCountCap(t *testing.T) {
	c := &MutationAuditSummary{Total: 10000, Confirmed: 5000, Enforced: 5000,
		ConfirmedLine: []string{"#0 PUT /x owner alice attacker bob marker received"}}
	for _, out := range []string{Markdown(Report{MutationAudit: c}), HTML(Report{MutationAudit: c})} {
		if !strings.Contains(out, "Cases: 10000; confirmed: 5000; enforced: 5000") ||
			!strings.Contains(out, "Confirmed rows (showing 1 of 5000)") {
			t.Errorf("cap rendering wrong:\n%s", out)
		}
	}
}

// Deterministic property sweep over summary shapes —
// validate/render must never panic, an invalid summary
// must omit in both formats, and a rendered section
// must agree with the counts and gate it prints.
func TestMutationAuditSummaryProperty(t *testing.T) {
	seed := uint32(20270101)
	next := func(n int) int {
		seed = seed*1664525 + 1013904223
		return int(seed>>16) % n
	}
	reasons := []string{
		"confirmed present",
		"inconclusive present",
		"confirmed 1 exceeds max 0",
		"confirmed 2 exceeds max 1",
		"enforced present",
		"confirmed\u00a0present",
		"Confirmed/Present",
		"",
	}
	for i := 0; i < 800; i++ {
		c := &MutationAuditSummary{
			Total: next(14), Confirmed: next(4), Enforced: next(4),
			SpecBehaviour: next(4), AcceptedNoEffect: next(4),
			AlreadyAccessible: next(4), Inconclusive: next(4),
			GateTripped: next(2) == 0,
		}
		for j := 0; j < next(3); j++ {
			c.ConfirmedLine = append(c.ConfirmedLine,
				fmt.Sprintf("#%d PUT /x/%d owner a attacker b", j, next(100)))
		}
		for j := 0; j < next(4); j++ {
			c.GateReasons = append(c.GateReasons, reasons[next(len(reasons))])
		}
		err := c.validate()
		md := Markdown(Report{MutationAudit: c})
		htmlOut := HTML(Report{MutationAudit: c})
		if err != nil {
			if !strings.Contains(md, "Mutation audit summary omitted") ||
				!strings.Contains(htmlOut, "Mutation audit summary omitted") {
				t.Fatalf("invalid summary rendered: %+v err=%v", c, err)
			}
			continue
		}
		want := fmt.Sprintf("Cases: %d; confirmed: %d; enforced: %d; spec_behaviour: %d; accepted_no_effect: %d; already_accessible: %d; inconclusive: %d",
			c.Total, c.Confirmed, c.Enforced, c.SpecBehaviour,
			c.AcceptedNoEffect, c.AlreadyAccessible, c.Inconclusive)
		if !strings.Contains(md, want) || !strings.Contains(htmlOut, want) {
			t.Fatalf("valid summary counts not rendered: %+v", c)
		}
		if c.GateTripped && !strings.Contains(md, "Gate: **tripped**") {
			t.Fatalf("tripped gate not rendered: %+v", c)
		}
		if !c.GateTripped && strings.Contains(md, "Gate: **tripped**") {
			t.Fatalf("untripped gate rendered as tripped: %+v", c)
		}
		if !strings.Contains(md, "inconclusive is not a pass") {
			t.Fatalf("honesty line missing: %+v", c)
		}
	}
}

func BenchmarkMutationAuditRender(b *testing.B) {
	c := mutationAuditBase()
	c.GateTripped = true
	c.GateReasons = []string{"confirmed present"}
	rep := Report{MutationAudit: c}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Markdown(rep)
		_ = HTML(rep)
	}
}

// Wave 2 (same lane, 2027-01-01): decimal-point figure
// disguise, confirmed rows absent from the summary,
// Build-path disguised reasons, wider secret shapes in
// confirmed lines, and omission never echoing the
// rejected reason.

func TestMutationAuditGateDecimalDisguise(t *testing.T) {
	// "confirmed .2 exceeds max 1" folds to n=2, m=1 and
	// would pass, but a reader sees a figure below one
	// claimed over the max. A decimal point before a
	// digit is a figure disguise, like a sign.
	for _, reason := range []string{
		"confirmed .2 exceeds max 1",
		"confirmed 2 exceeds max .1",
		"confirmed 2 exceeds max 1.0",
		"confirmed two exceeds max one",
		"confirmed 2 exceeds max 1/2",
	} {
		c := &MutationAuditSummary{Total: 2, Confirmed: 2,
			ConfirmedLine: []string{"row one", "row two"},
			GateTripped:   true,
			GateReasons:   []string{reason}}
		if err := c.validate(); err == nil {
			t.Errorf("figure-disguised gate reason accepted: %q", reason)
		}
	}
	// A trailing full stop after the figures is prose
	// punctuation, not a figure.
	c := &MutationAuditSummary{Total: 2, Confirmed: 2,
		ConfirmedLine: []string{"row one", "row two"},
		GateTripped:   true,
		GateReasons:   []string{"confirmed 2 exceeds max 1."}}
	if err := c.validate(); err != nil {
		t.Errorf("trailing-period exceeds reason refused: %v", err)
	}
}

func TestMutationAuditConfirmedNoLinesListed(t *testing.T) {
	// Confirmed cases exist but the summary lists no
	// rows: say so, instead of a counts line a reader
	// could take as the whole story.
	c := &MutationAuditSummary{Total: 4, Confirmed: 3, Enforced: 1}
	for _, out := range []string{Markdown(Report{MutationAudit: c}), HTML(Report{MutationAudit: c})} {
		if !strings.Contains(out, "Confirmed rows: none listed in the supplied summary (0 of 3)") {
			t.Errorf("missing-rows note absent:\n%s", out)
		}
	}
}

func TestMutationAuditBuildDisguisedGateReasons(t *testing.T) {
	matrix := []matrixreport.Row{
		{Name: "check", Method: "PUT", Verdict: "NOT_CONFIRMED", CleanupVerified: true},
	}
	// Disguised spellings of a supported claim survive
	// the Build path exactly as the hand-built render
	// path accepts them, zero-width separator included:
	// scrubbing the stored copy must not erase the
	// separator before validation reads it.
	for name, reason := range map[string]string{
		"case":           "Confirmed Present",
		"nbsp":           "confirmed\u00a0present",
		"zero-width sep": "confirmed\u200bpresent",
		"padded":         "  confirmed present  ",
	} {
		in := mutationAuditBase()
		in.GateTripped = true
		in.GateReasons = []string{reason}
		rep, err := Build(Input{Matrix: matrix, MutationAudit: in})
		if err != nil {
			t.Errorf("Build %s disguise refused: %v", name, err)
			continue
		}
		if !strings.Contains(Markdown(rep), "Gate: **tripped**") {
			t.Errorf("Build %s disguise did not render gate:\n%s", name, Markdown(rep))
		}
	}
	// A disguised claim the counts deny is a Build
	// error, not a stored section.
	in := mutationAuditBase()
	in.Confirmed, in.Enforced, in.ConfirmedLine = 0, 2, nil
	in.GateTripped = true
	in.GateReasons = []string{"confirmed\u200bpresent"}
	if _, err := Build(Input{Matrix: matrix, MutationAudit: in}); err == nil {
		t.Error("Build accepted zero-width denied gate claim")
	}
}

func TestMutationAuditSecretShapesInLines(t *testing.T) {
	canary := "b0la-" + "canary-" + strings.Repeat("ab", 16)
	jwt := "eyJ" + strings.Repeat("a", 10) + "." + strings.Repeat("b", 10) + "." + strings.Repeat("c", 10)
	apiKey := "sk-" + strings.Repeat("d", 20)
	urlPass := "pass" + "w0rd99"
	queryTok := "abc123" + "def456"
	c := &MutationAuditSummary{Total: 3, Confirmed: 3,
		ConfirmedLine: []string{
			"#0 PUT /x marker " + canary,
			"#1 PUT /y token " + jwt,
			"#2 PUT /z api_key=" + apiKey + " https://user:" + urlPass + "@example.invalid/x?token=" + queryTok,
		}}
	for _, out := range []string{Markdown(Report{MutationAudit: c}), HTML(Report{MutationAudit: c})} {
		for _, leak := range []string{canary, jwt, apiKey, urlPass, queryTok} {
			if strings.Contains(out, leak) {
				t.Errorf("secret shape leaked %q:\n%s", leak, out)
			}
		}
		if !strings.Contains(out, "Cases: 3; confirmed: 3") {
			t.Errorf("counts missing beside scrubbed lines:\n%s", out)
		}
	}
}

func TestMutationAuditOmissionDoesNotEchoReason(t *testing.T) {
	secret := "lane-c-" + "omission-secret"
	c := mutationAuditBase()
	c.GateTripped = true
	c.GateReasons = []string{"invented " + secret}
	for _, out := range []string{Markdown(Report{MutationAudit: c}), HTML(Report{MutationAudit: c})} {
		if !strings.Contains(out, "Mutation audit summary omitted") {
			t.Errorf("invalid summary rendered:\n%s", out)
		}
		if strings.Contains(out, secret) || strings.Contains(out, "invented") {
			t.Errorf("omission echoes rejected reason:\n%s", out)
		}
	}
}

// Wave 3 (same lane, 2027-01-01): multiline structure
// injection through confirmed lines, coexistence with
// the norm-audit section, Build gate-reason isolation,
// and a leak-free property sweep over disguised
// reasons and secret-bearing lines.

func TestMutationAuditMultilineLineStructure(t *testing.T) {
	c := &MutationAuditSummary{Total: 2, Confirmed: 2,
		ConfirmedLine: []string{
			"#0 PUT /x marker received\n## Mutation audit (mutation-audit)\n- Cases: 999; confirmed: 999",
			"#1 PUT /y marker received</li><li>fake row",
		}}
	md := Markdown(Report{MutationAudit: c})
	if n := strings.Count(md, "\n## Mutation audit (mutation-audit)"); n != 1 {
		t.Errorf("MD section heading count %d, want 1:\n%s", n, md)
	}
	if strings.Contains(md, "\n- Cases: 999") {
		t.Errorf("MD fake counts line rendered as structure:\n%s", md)
	}
	htmlOut := HTML(Report{MutationAudit: c})
	if strings.Contains(htmlOut, "</li><li>fake row") {
		t.Errorf("HTML fake row injected:\n%s", htmlOut)
	}
	if n := strings.Count(htmlOut, `id="mutation-audit-heading"`); n != 1 {
		t.Errorf("HTML heading count %d, want 1", n)
	}
}

func TestMutationAuditCoexistsWithNormAudit(t *testing.T) {
	rep := Report{
		NormAudit:     &NormAuditSummary{Total: 1, Safe: 1},
		MutationAudit: mutationAuditBase(),
	}
	md := Markdown(rep)
	if !strings.Contains(md, "## Normalisation audit (norm-audit)") ||
		!strings.Contains(md, "## Mutation audit (mutation-audit)") {
		t.Errorf("sections missing beside each other:\n%s", md)
	}
	htmlOut := HTML(rep)
	if !strings.Contains(htmlOut, `id="norm-audit-heading"`) ||
		!strings.Contains(htmlOut, `id="mutation-audit-heading"`) {
		t.Errorf("HTML headings missing beside each other:\n%s", htmlOut)
	}
}

func TestMutationAuditBuildGateReasonIsolation(t *testing.T) {
	matrix := []matrixreport.Row{
		{Name: "check", Method: "PUT", Verdict: "NOT_CONFIRMED", CleanupVerified: true},
	}
	in := mutationAuditBase()
	in.GateTripped = true
	in.GateReasons = []string{"confirmed present"}
	rep, err := Build(Input{Matrix: matrix, MutationAudit: in})
	if err != nil {
		t.Fatal(err)
	}
	in.GateReasons[0] = "inconclusive present"
	in.GateTripped = false
	md := Markdown(rep)
	if !strings.Contains(md, "Gate: **tripped** — confirmed present") {
		t.Errorf("stored gate changed with caller mutation:\n%s", md)
	}
}

func TestMutationAuditLeakFreeProperty(t *testing.T) {
	seed := uint32(20270102)
	next := func(n int) int {
		seed = seed*1664525 + 1013904223
		return int(seed>>16) % n
	}
	secret := "lane-c-" + "property-secret"
	reasons := []string{
		"confirmed present", "Confirmed\u00a0Present",
		"confirmed\u200bpresent", "inconclusive/present",
		"confirmed 1 exceeds max 0", "confirmed .1 exceeds max 0",
		"confirmed 1 exceeds max -0", "enforced present",
		"invented " + secret, "",
	}
	for i := 0; i < 400; i++ {
		c := &MutationAuditSummary{
			Total: next(10), Confirmed: next(3), Enforced: next(3),
			SpecBehaviour: next(3), AcceptedNoEffect: next(3),
			AlreadyAccessible: next(3), Inconclusive: next(3),
			GateTripped: next(2) == 0,
		}
		for j := 0; j < next(3); j++ {
			c.ConfirmedLine = append(c.ConfirmedLine,
				fmt.Sprintf("#%d PUT /x/%d password=%s-%d", j, next(50), secret, j))
		}
		for j := 0; j < next(4); j++ {
			c.GateReasons = append(c.GateReasons, reasons[next(len(reasons))])
		}
		err := c.validate()
		for _, out := range []string{Markdown(Report{MutationAudit: c}), HTML(Report{MutationAudit: c})} {
			if strings.Contains(out, secret) {
				t.Fatalf("secret leaked: %+v err=%v", c, err)
			}
			if err != nil && !strings.Contains(out, "Mutation audit summary omitted") {
				t.Fatalf("invalid summary rendered: %+v err=%v", c, err)
			}
			if err == nil && strings.Contains(out, "Mutation audit summary omitted") {
				t.Fatalf("valid summary omitted: %+v", c)
			}
		}
	}
}

// Wave 4 (same lane, 2027-01-01): native fuzz target
// over summary shapes. Invariants: no panic, omission
// in both formats exactly when validation fails, and a
// planted secret marker never reaches either render.

func FuzzMutationAuditValidateRender(f *testing.F) {
	f.Add(1, 1, "confirmed present", "#0 PUT /x marker received")
	f.Add(0, 2, "inconclusive\u00a0present", "row")
	f.Add(2, 0, "confirmed .2 exceeds max 1", "row password=x")
	f.Add(3, 1, "confirmed\u200bpresent", "\u202erow")
	f.Add(-1, -1, "", "")
	f.Fuzz(func(t *testing.T, confirmed, inconclusive int, reason, line string) {
		absMod := func(v, n int) int {
			v %= n
			if v < 0 {
				v = -v
			}
			return v
		}
		c := &MutationAuditSummary{
			Confirmed:    absMod(confirmed, 5),
			Inconclusive: absMod(inconclusive, 5),
			Enforced:     1,
		}
		c.Total = c.Confirmed + c.Inconclusive + c.Enforced
		if len(line) <= 4096 {
			c.ConfirmedLine = []string{line}
		}
		if reason != "" {
			c.GateTripped = true
			c.GateReasons = []string{reason}
		}
		err := c.validate()
		md := Markdown(Report{MutationAudit: c})
		htmlOut := HTML(Report{MutationAudit: c})
		if err != nil {
			if !strings.Contains(md, "Mutation audit summary omitted") ||
				!strings.Contains(htmlOut, "Mutation audit summary omitted") {
				t.Fatalf("invalid summary rendered: %+v err=%v", c, err)
			}
			return
		}
		if strings.Contains(md, "Mutation audit summary omitted") ||
			strings.Contains(htmlOut, "Mutation audit summary omitted") {
			t.Fatalf("valid summary omitted: %+v", c)
		}
		want := fmt.Sprintf("Cases: %d; confirmed: %d;", c.Total, c.Confirmed)
		if !strings.Contains(md, want) || !strings.Contains(htmlOut, want) {
			t.Fatalf("counts not rendered: %+v", c)
		}
	})
}

// Wave 5 (same lane, 2027-01-01): circled-letter gate
// disguise, hyphen-separated exceeds staying
// fail-closed (the last hyphen reads as a minus), and
// bidi characters in a gate reason scrubbed on render.

func TestMutationAuditGateCircledAndHyphen(t *testing.T) {
	// Circled small c folds to the claim: denied counts
	// refuse it, supported counts accept it.
	c := mutationAuditBase()
	c.Confirmed, c.Enforced, c.ConfirmedLine = 0, 2, nil
	c.GateTripped = true
	c.GateReasons = []string{"\u24d2onfirmed present"}
	if err := c.validate(); err == nil {
		t.Error("circled-letter denied gate claim accepted")
	}
	c = mutationAuditBase()
	c.GateTripped = true
	c.GateReasons = []string{"\u24d2onfirmed present"}
	if err := c.validate(); err != nil {
		t.Errorf("circled-letter supported gate claim refused: %v", err)
	}
	// Hyphen-separated exceeds: "max-0" is ambiguous
	// with a signed max, so it stays refused even when
	// the figures would otherwise agree.
	c.GateReasons = []string{"confirmed-1-exceeds-max-0"}
	if err := c.validate(); err == nil {
		t.Error("hyphen-separated exceeds accepted")
	}
}

func TestMutationAuditGateReasonBidiScrubbedOnRender(t *testing.T) {
	c := mutationAuditBase()
	c.GateTripped = true
	c.GateReasons = []string{"confir\u202emed present"}
	if err := c.validate(); err != nil {
		t.Fatalf("bidi-disguised supported claim refused: %v", err)
	}
	for _, out := range []string{Markdown(Report{MutationAudit: c}), HTML(Report{MutationAudit: c})} {
		if strings.Contains(out, "\u202e") {
			t.Errorf("bidi character survived gate render:\n%q", out)
		}
		if !strings.Contains(out, "confirmed present") {
			t.Errorf("gate claim missing after scrub:\n%s", out)
		}
	}
}

// Wave 6 (same lane, 2027-01-01): exhaustive sweeps.
// The gate-reason grammar is a closed set, so every
// short token sequence over the producer vocabulary is
// checked against an independently written spec; the
// count rules are checked over every small verdict
// combination. These catch an accidentally widened
// acceptance that example-based tests would miss.

func TestMutationAuditGateGrammarExhaustive(t *testing.T) {
	// Counts: confirmed=2, inconclusive=1, so the only
	// acceptable reasons are the three producer forms
	// with figures that agree.
	base := func() *MutationAuditSummary {
		return &MutationAuditSummary{
			Total: 4, Confirmed: 2, Enforced: 1, Inconclusive: 1,
			ConfirmedLine: []string{"row one", "row two"},
			GateTripped:   true,
		}
	}
	acceptable := map[string]bool{
		"confirmed present":         true,
		"inconclusive present":      true,
		"confirmed 2 exceeds max 0": true,
		"confirmed 2 exceeds max 1": true,
	}
	vocab := []string{
		"confirmed", "inconclusive", "enforced", "present",
		"exceeds", "max", "0", "1", "2",
	}
	checked, accepted := 0, 0
	var walk func(prefix []string, depth int)
	walk = func(prefix []string, depth int) {
		if depth == 0 {
			reason := strings.Join(prefix, " ")
			c := base()
			c.GateReasons = []string{reason}
			err := c.validate()
			checked++
			if acceptable[reason] {
				accepted++
				if err != nil {
					t.Errorf("producer reason %q refused: %v", reason, err)
				}
			} else if err == nil {
				t.Errorf("non-producer reason %q accepted", reason)
			}
			return
		}
		for _, tok := range vocab {
			walk(append(prefix, tok), depth-1)
		}
	}
	walk(nil, 2)
	walk(nil, 5)
	if accepted != len(acceptable) {
		t.Errorf("accepted %d producer reasons, want %d", accepted, len(acceptable))
	}
	t.Logf("gate grammar sweep: %d reasons checked, %d accepted", checked, accepted)
}

func TestMutationAuditCountsExhaustiveSmall(t *testing.T) {
	// Every verdict combination 0..2, total at the sum
	// and one either side, confirmed lines 0..3 unique:
	// validate must accept exactly when the independent
	// spec says so (total in range, sum matches, lines
	// do not exceed confirmed).
	checked := 0
	for confirmed := 0; confirmed <= 2; confirmed++ {
		for enforced := 0; enforced <= 2; enforced++ {
			for spec := 0; spec <= 2; spec++ {
				for accepted := 0; accepted <= 2; accepted++ {
					for already := 0; already <= 2; already++ {
						for inconclusive := 0; inconclusive <= 2; inconclusive++ {
							sum := confirmed + enforced + spec +
								accepted + already + inconclusive
							for _, total := range []int{sum - 1, sum, sum + 1} {
								for lines := 0; lines <= 3; lines++ {
									c := &MutationAuditSummary{
										Total: total, Confirmed: confirmed,
										Enforced: enforced, SpecBehaviour: spec,
										AcceptedNoEffect:  accepted,
										AlreadyAccessible: already,
										Inconclusive:      inconclusive,
									}
									for i := 0; i < lines; i++ {
										c.ConfirmedLine = append(c.ConfirmedLine,
											fmt.Sprintf("row %d", i))
									}
									wantOK := total >= 1 && total == sum &&
										lines <= confirmed
									err := c.validate()
									checked++
									if wantOK && err != nil {
										t.Fatalf("spec-valid summary refused: %+v: %v", c, err)
									}
									if !wantOK && err == nil {
										t.Fatalf("spec-invalid summary accepted: %+v", c)
									}
								}
							}
						}
					}
				}
			}
		}
	}
	t.Logf("counts sweep: %d summaries checked", checked)
}

// Wave 7 (same lane, 2027-01-01): validate-only fuzz
// over arbitrary gate-reason strings. Any reason
// validation accepts must fold to one of the three
// producer forms with counts that support it; the
// plain producer forms with supporting counts must
// always be accepted.

func FuzzMutationAuditGateReason(f *testing.F) {
	f.Add("confirmed present", 1, 0)
	f.Add("confirmed 2 exceeds max 1", 2, 0)
	f.Add("confirmed\u200bpresent", 0, 1)
	f.Add("inconclusive/present", 0, 3)
	f.Add("confirmed .2 exceeds max 1", 2, 0)
	f.Fuzz(func(t *testing.T, reason string, confirmed, inconclusive int) {
		absMod := func(v, n int) int {
			v %= n
			if v < 0 {
				v = -v
			}
			return v
		}
		confirmed = absMod(confirmed, 4)
		inconclusive = absMod(inconclusive, 4)
		c := &MutationAuditSummary{
			Confirmed: confirmed, Inconclusive: inconclusive, Enforced: 1,
			GateTripped: true, GateReasons: []string{reason},
		}
		c.Total = confirmed + inconclusive + 1
		for i := 0; i < confirmed; i++ {
			c.ConfirmedLine = append(c.ConfirmedLine, fmt.Sprintf("row %d", i))
		}
		err := c.validate()
		// Plain producer forms with supporting counts
		// must be accepted.
		plainOK := (reason == "confirmed present" && confirmed > 0) ||
			(reason == "inconclusive present" && inconclusive > 0)
		if plainOK && err != nil {
			t.Fatalf("plain producer reason %q refused at confirmed=%d inconclusive=%d: %v",
				reason, confirmed, inconclusive, err)
		}
		if err != nil {
			return
		}
		// Accepted: the folded reading must be a producer
		// form the counts support.
		folded := foldIdent(reason)
		foldedSep := foldIdentMode(reason, true)
		switch {
		case folded == "confirmed_present" || foldedSep == "confirmed_present":
			if confirmed == 0 {
				t.Fatalf("accepted %q with confirmed=0", reason)
			}
		case folded == "inconclusive_present" || foldedSep == "inconclusive_present":
			if inconclusive == 0 {
				t.Fatalf("accepted %q with inconclusive=0", reason)
			}
		default:
			parts := strings.Split(folded, "_")
			if len(parts) != 5 {
				parts = strings.Split(foldedSep, "_")
			}
			if len(parts) != 5 || parts[0] != "confirmed" ||
				parts[2] != "exceeds" || parts[3] != "max" {
				t.Fatalf("accepted non-producer reason %q (folded %q)", reason, folded)
			}
			if parts[1] != fmt.Sprint(confirmed) {
				t.Fatalf("accepted %q citing confirmed=%s at confirmed=%d",
					reason, parts[1], confirmed)
			}
		}
	})
}

// Wave 8 (same lane, 2027-01-01): every separator
// spelling of each producer form, at counts that
// support it and counts that deny it. A separator a
// reader takes as a word break must not change which
// claim the machine holds the summary to.

func TestMutationAuditGateSeparatorSweep(t *testing.T) {
	separators := []string{
		" ", "  ", "\t", "\n", "\r\n", "\u00a0", "\u2003",
		"/", ":", ";", "_", "-", ".", ",", "|", "\u200b",
		"\u00b7", "\u2014", "(", ")",
	}
	forms := []struct {
		tokens  []string
		support func(*MutationAuditSummary)
		deny    func(*MutationAuditSummary)
	}{
		{[]string{"confirmed", "present"},
			func(c *MutationAuditSummary) {},
			func(c *MutationAuditSummary) {
				c.Confirmed, c.Enforced, c.ConfirmedLine = 0, 2, nil
			}},
		{[]string{"inconclusive", "present"},
			func(c *MutationAuditSummary) {},
			func(c *MutationAuditSummary) { c.Inconclusive, c.Enforced = 0, 2 }},
		{[]string{"confirmed", "1", "exceeds", "max", "0"},
			func(c *MutationAuditSummary) {},
			func(c *MutationAuditSummary) {
				c.Confirmed, c.Enforced, c.ConfirmedLine = 0, 2, nil
			}},
	}
	for _, form := range forms {
		for _, sep := range separators {
			reason := strings.Join(form.tokens, sep)
			// Hyphen/dash separators in the exceeds form
			// are sign-ambiguous and dot separators are
			// decimal-ambiguous ("max.0" reads as a
			// decimal figure); both stay refused even
			// when supported (waves 2 and 5). Every
			// other spelling must track the counts.
			signAmbiguous := len(form.tokens) == 5 &&
				(sep == "-" || sep == "\u2014" || sep == ".")
			c := mutationAuditBase()
			form.support(c)
			c.GateTripped = true
			c.GateReasons = []string{reason}
			if err := c.validate(); signAmbiguous && err == nil {
				t.Errorf("sign-ambiguous reason %q accepted", reason)
			} else if !signAmbiguous && err != nil {
				t.Errorf("supported reason %q refused: %v", reason, err)
			}
			c = mutationAuditBase()
			form.deny(c)
			c.GateTripped = true
			c.GateReasons = []string{reason}
			if err := c.validate(); err == nil {
				t.Errorf("denied reason %q accepted", reason)
			}
		}
	}
}

// Wave 9 (same lane, 2027-01-01): per-position letter
// disguise sweep. Disguising any single letter of a
// producer claim (fullwidth, upper case, combining
// mark, zero-width splice) must not change which claim
// the counts are held to.

func TestMutationAuditGateLetterDisguiseSweep(t *testing.T) {
	claim := "confirmed present"
	disguise := []func(rune) string{
		func(r rune) string { // fullwidth
			if r == ' ' {
				return "\u3000"
			}
			return string(r - 'a' + '\uff41')
		},
		func(r rune) string { // upper case
			if r == ' ' {
				return " "
			}
			return string(r - 'a' + 'A')
		},
		func(r rune) string { return string(r) + "\u0301" }, // combining acute
		func(r rune) string { return "\u200b" + string(r) }, // zero-width splice
	}
	for i, r := range claim {
		for d, fn := range disguise {
			reason := claim[:i] + fn(r) + claim[i+1:]
			c := mutationAuditBase()
			c.GateTripped = true
			c.GateReasons = []string{reason}
			if err := c.validate(); err != nil {
				t.Errorf("supported disguise pos %d kind %d %q refused: %v",
					i, d, reason, err)
			}
			c = mutationAuditBase()
			c.Confirmed, c.Enforced, c.ConfirmedLine = 0, 2, nil
			c.GateTripped = true
			c.GateReasons = []string{reason}
			if err := c.validate(); err == nil {
				t.Errorf("denied disguise pos %d kind %d %q accepted",
					i, d, reason)
			}
		}
	}
}

// Wave 10 (same lane, 2027-01-01): combined disguises.
// Two disguises at once (case with a slash separator,
// fullwidth with NBSP, zero-width with upper case)
// must still read as the one claim they spell.

func TestMutationAuditGateCombinedDisguises(t *testing.T) {
	supported := []string{
		"CONFIRMED/PRESENT",
		"Confirmed\u00a0Present",
		"CONFIRMED\u200bPRESENT",
		"\uff23\uff4f\uff4e\uff46\uff49\uff52\uff4d\uff45\uff44\u00a0\uff50\uff52\uff45\uff53\uff45\uff4e\uff54",
		"Confirmed/1/Exceeds/Max/0",
		"CONFIRMED 1 EXCEEDS MAX 0",
		"confirmed\u20031\u2003exceeds\u2003max\u20030",
	}
	for _, reason := range supported {
		c := mutationAuditBase()
		c.GateTripped = true
		c.GateReasons = []string{reason}
		if err := c.validate(); err != nil {
			t.Errorf("combined supported disguise %q refused: %v", reason, err)
		}
	}
	denied := []string{
		"CONFIRMED/PRESENT",
		"Confirmed\u00a0Present",
		"CONFIRMED\u200bPRESENT",
		"Confirmed/1/Exceeds/Max/0",
	}
	for _, reason := range denied {
		c := mutationAuditBase()
		c.Confirmed, c.Enforced, c.ConfirmedLine = 0, 2, nil
		c.GateTripped = true
		c.GateReasons = []string{reason}
		if err := c.validate(); err == nil {
			t.Errorf("combined denied disguise %q accepted", reason)
		}
	}
	// Combined disguise of the same claim twice is
	// still one producer reason listed twice.
	c := mutationAuditBase()
	c.GateTripped = true
	c.GateReasons = []string{"confirmed present", "CONFIRMED/PRESENT"}
	if err := c.validate(); err == nil {
		t.Error("combined-disguise duplicate gate claim accepted")
	}
}

// Wave 11 (same lane, 2027-01-01): large listed-row
// rendering stays exact — every listed row appears
// once in each format, with the subset note agreeing.

func TestMutationAuditManyRowsRenderExact(t *testing.T) {
	c := &MutationAuditSummary{Total: 2000, Confirmed: 2000}
	for i := 0; i < 1000; i++ {
		c.ConfirmedLine = append(c.ConfirmedLine,
			fmt.Sprintf("#%d PUT /orders/%d owner alice attacker bob marker received", i, i))
	}
	for _, out := range []string{Markdown(Report{MutationAudit: c}), HTML(Report{MutationAudit: c})} {
		if !strings.Contains(out, "Confirmed rows (showing 1000 of 2000)") {
			t.Errorf("subset note wrong at scale")
		}
		if n := strings.Count(out, "marker received"); n != 1000 {
			t.Errorf("rendered %d rows, want 1000", n)
		}
		for _, probe := range []string{"#0 PUT /orders/0 ", "#999 PUT /orders/999 "} {
			if strings.Count(out, probe) != 1 {
				t.Errorf("row %q rendered %d times, want 1", probe, strings.Count(out, probe))
			}
		}
	}
}
