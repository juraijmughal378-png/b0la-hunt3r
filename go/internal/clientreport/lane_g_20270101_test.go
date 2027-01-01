package clientreport

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
)

// Lane G 2027-01-01 (wave 2): residuals from wave 1 plus
// cross-section interactions between the fp-triage,
// norm-audit and mutation-audit sections.
//
// Residual 1 — render size: each summary allowed up to
// 10000 listed lines of 4096 bytes, so one section could
// render ~41MB (three sections ~123MB, more after HTML
// escaping) even though the fp-triage producer lists at
// most 50 rows and the sibling sections mirror that
// shape. Listed lines need an aggregate bound, checked
// before any scrubbing of the lines so validation itself
// stays cheap on a hostile summary.
//
// Residual 2 — Build scrub shortening: Build copied
// (scrubbed) a summary before validating it, so a raw
// line over the 4096-byte cap that scrub shortened
// (zero-width padding stripped, a long credential value
// redacted) was accepted by Build and rendered, while
// the same summary hand-built into a Report was omitted
// as over-long. The mirror image also held: a line at
// the cap that scrub lengthens (short emails becoming
// [redacted-email]) rendered hand-built but was a Build
// error. Build and hand-built rendering must agree:
// the raw line and its scrubbed form both have to fit.

func laneGMatrix() []matrixreport.Row {
	return []matrixreport.Row{
		{Name: "check", Method: "PUT", Verdict: "NOT_CONFIRMED", CleanupVerified: true},
	}
}

func laneGFP() *FPTriageSummary {
	return &FPTriageSummary{Total: 4, Confirmed: 2, StateChanging: 1,
		Public: 1, Enforced: 1,
		ConfirmedLines: []string{
			"#0 GET /api/notes/1 owner alice attacker bob markers 1/1",
			"#1 DELETE /api/notes/2 owner alice attacker bob markers 1/1",
		}}
}

func TestLaneGListedLinesAggregateBound(t *testing.T) {
	// 300 lines at the 4096-byte per-line cap: every line
	// is individually legal and the counts agree, but the
	// aggregate is ~1.2MB of listed rows — far beyond
	// the 50-row producer shape. The section must
	// omit / Build must refuse, not render megabytes.
	pad := func(i int) string {
		head := fmt.Sprintf("#%d PUT /orders/%d ", i, i)
		return head + strings.Repeat("x", 4096-len(head))
	}
	mut := &MutationAuditSummary{Total: 300, Confirmed: 300}
	norm := &NormAuditSummary{Total: 300, Dangerous: 300}
	fp := &FPTriageSummary{Total: 300, Confirmed: 300}
	for i := 0; i < 300; i++ {
		mut.ConfirmedLine = append(mut.ConfirmedLine, pad(i))
		norm.DangerousLine = append(norm.DangerousLine, pad(i))
		fp.ConfirmedLines = append(fp.ConfirmedLines, pad(i))
	}
	if err := mut.validate(); err == nil {
		t.Error("mutation: 300x4096 listed lines accepted")
	}
	if err := norm.validate(); err == nil {
		t.Error("norm: 300x4096 listed lines accepted")
	}
	if err := fp.validate(); err == nil {
		t.Error("fp: 300x4096 listed lines accepted")
	}
	for _, tc := range []struct {
		name string
		rep  Report
		omit string
	}{
		{"mutation", Report{MutationAudit: mut}, "Mutation audit summary omitted"},
		{"norm", Report{NormAudit: norm}, "Norm audit summary omitted"},
		{"fp", Report{FPTriage: fp}, "FP triage summary omitted"},
	} {
		for _, out := range []string{Markdown(tc.rep), HTML(tc.rep)} {
			if !strings.Contains(out, tc.omit) {
				t.Errorf("%s: oversized section rendered instead of omitting", tc.name)
			}
			if len(out) > 64<<10 {
				t.Errorf("%s: render is %d bytes, want bounded", tc.name, len(out))
			}
		}
	}
	if _, err := Build(Input{Matrix: laneGMatrix(), MutationAudit: mut}); err == nil {
		t.Error("Build accepted 300x4096 mutation lines")
	}
	if _, err := Build(Input{Matrix: laneGMatrix(), NormAudit: norm}); err == nil {
		t.Error("Build accepted 300x4096 norm lines")
	}
	if _, err := Build(Input{Matrix: laneGMatrix(), FPTriage: fp}); err == nil {
		t.Error("Build accepted 300x4096 fp lines")
	}

	// The full 10000-line shape, short lines: aggregate
	// still bounds it.
	many := &MutationAuditSummary{Total: 10000, Confirmed: 10000}
	for i := 0; i < 10000; i++ {
		many.ConfirmedLine = append(many.ConfirmedLine,
			fmt.Sprintf("#%d PUT /orders/%d marker received", i, i))
	}
	if err := many.validate(); err == nil {
		t.Error("mutation: 10000 listed lines accepted")
	}
	if out := Markdown(Report{MutationAudit: many}); len(out) > 64<<10 {
		t.Errorf("10000-line render is %d bytes, want bounded", len(out))
	}

	// Positive controls: the producer shape (50 rows)
	// renders even at the per-line cap, and 1000 short
	// rows still render exactly.
	fifty := &MutationAuditSummary{Total: 50, Confirmed: 50}
	for i := 0; i < 50; i++ {
		fifty.ConfirmedLine = append(fifty.ConfirmedLine, pad(i))
	}
	if err := fifty.validate(); err != nil {
		t.Errorf("50x4096 row shape refused: %v", err)
	}
	if out := Markdown(Report{MutationAudit: fifty}); strings.Contains(out, "omitted") {
		t.Error("50x4096 section omitted")
	}
	thousand := &NormAuditSummary{Total: 2000, Dangerous: 2000}
	for i := 0; i < 1000; i++ {
		thousand.DangerousLine = append(thousand.DangerousLine,
			fmt.Sprintf("#%d GET /orders/%d owner alice attacker bob", i, i))
	}
	if err := thousand.validate(); err != nil {
		t.Errorf("1000 short rows refused: %v", err)
	}
	if out := Markdown(Report{NormAudit: thousand}); !strings.Contains(out, "showing 1000 of 2000") {
		t.Error("1000 short rows did not render with subset note")
	}
}

func TestLaneGBuildScrubShorteningConsistency(t *testing.T) {
	// Raw line over the cap, scrubbed form tiny: zero
	// width padding is stripped by scrub.
	zwspLine := "row marker received" + strings.Repeat("\u200b", 2000)
	if len(zwspLine) <= 4096 {
		t.Fatalf("fixture is %d bytes, want over cap", len(zwspLine))
	}
	mut := mutationAuditBase()
	mut.ConfirmedLine = []string{zwspLine}
	norm := normAuditBase()
	norm.DangerousLine = []string{zwspLine}
	fp := laneGFP()
	fp.Confirmed, fp.Total = 1, 3
	fp.ConfirmedLines = []string{zwspLine}
	for _, tc := range []struct {
		name string
		rep  Report
		omit string
		in   Input
	}{
		{"mutation", Report{MutationAudit: mut}, "Mutation audit summary omitted",
			Input{Matrix: laneGMatrix(), MutationAudit: mut}},
		{"norm", Report{NormAudit: norm}, "Norm audit summary omitted",
			Input{Matrix: laneGMatrix(), NormAudit: norm}},
		{"fp", Report{FPTriage: fp}, "FP triage summary omitted",
			Input{Matrix: laneGMatrix(), FPTriage: fp}},
	} {
		if out := Markdown(tc.rep); !strings.Contains(out, tc.omit) {
			t.Errorf("%s: hand-built over-long line rendered", tc.name)
		}
		if _, err := Build(tc.in); err == nil {
			t.Errorf("%s: Build accepted raw over-long line scrub shortened into validity", tc.name)
		}
	}

	// Same shape through a gate reason: norm/fp reasons
	// are scrubbed in the Build copy, so trailing
	// zero-width padding used to shorten a 6KB reason
	// into a valid producer reason.
	normGate := normAuditBase()
	normGate.GateTripped = true
	normGate.GateReasons = []string{"dangerous_normalisation present" + strings.Repeat("\u200b", 2000)}
	if out := Markdown(Report{NormAudit: normGate}); !strings.Contains(out, "Norm audit summary omitted") {
		t.Error("norm: hand-built over-long gate reason rendered")
	}
	if _, err := Build(Input{Matrix: laneGMatrix(), NormAudit: normGate}); err == nil {
		t.Error("Build accepted over-long norm gate reason scrub shortened into validity")
	}
	fpGate := laneGFP()
	fpGate.GateTripped = true
	fpGate.GateReasons = []string{"operator note" + strings.Repeat("\u200b", 2000)}
	if _, err := Build(Input{Matrix: laneGMatrix(), FPTriage: fpGate}); err == nil {
		t.Error("Build accepted over-long fp gate reason scrub shortened into validity")
	}

	// Long credential value redacted short: also over
	// the raw cap, also refused by both paths.
	credLine := "row password=" + strings.Repeat("a1", 3000)
	mutCred := mutationAuditBase()
	mutCred.ConfirmedLine = []string{credLine}
	if _, err := Build(Input{Matrix: laneGMatrix(), MutationAudit: mutCred}); err == nil {
		t.Error("Build accepted over-long credential line redacted into validity")
	}
	if out := Markdown(Report{MutationAudit: mutCred}); !strings.Contains(out, "omitted") ||
		strings.Contains(out, "a1a1a1") {
		t.Error("hand-built over-long credential line rendered or leaked")
	}

	// Invalid UTF-8 that scrub would repair into valid
	// text is likewise refused by both paths.
	badUTF := "row \xff\xfe marker received"
	mutUTF := mutationAuditBase()
	mutUTF.ConfirmedLine = []string{badUTF}
	if _, err := Build(Input{Matrix: laneGMatrix(), MutationAudit: mutUTF}); err == nil {
		t.Error("Build accepted invalid-UTF-8 line scrub repaired into validity")
	}

	// Positive control: a within-cap secret line still
	// builds, stores redacted, and renders.
	ok := mutationAuditBase()
	ok.ConfirmedLine = []string{"#1 PUT /x password=example-value-123 marker received"}
	rep, err := Build(Input{Matrix: laneGMatrix(), MutationAudit: ok})
	if err != nil {
		t.Fatalf("Build refused within-cap secret line: %v", err)
	}
	if out := Markdown(rep); strings.Contains(out, "example-value-123") ||
		!strings.Contains(out, "Mutation audit (mutation-audit)") {
		t.Errorf("within-cap secret line not rendered redacted:\n%s", out)
	}
}

func TestLaneGScrubLengtheningConsistency(t *testing.T) {
	// Short emails scrub to the longer [redacted-email]
	// placeholder: a line inside the raw cap whose
	// scrubbed form is far over it. Hand-built rendering
	// used to accept what Build refused.
	line := strings.TrimSpace(strings.Repeat("a@b.co ", 580))
	if len(line) > 4096 {
		t.Fatalf("fixture is %d bytes, want within cap", len(line))
	}
	if got := len(scrub(line)); got <= 4096 {
		t.Fatalf("scrubbed fixture is %d bytes, want over cap", got)
	}
	mut := mutationAuditBase()
	mut.ConfirmedLine = []string{line}
	if err := mut.validate(); err == nil {
		t.Error("mutation: scrub-lengthened line accepted by validate")
	}
	for _, out := range []string{Markdown(Report{MutationAudit: mut}), HTML(Report{MutationAudit: mut})} {
		if !strings.Contains(out, "Mutation audit summary omitted") {
			t.Error("hand-built scrub-lengthened line rendered")
		}
		if strings.Contains(out, "a@b.co") {
			t.Error("email leaked in render")
		}
	}
	if _, err := Build(Input{Matrix: laneGMatrix(), MutationAudit: mut}); err == nil {
		t.Error("Build accepted scrub-lengthened line")
	}

	// Aggregate form: raw total inside the bound,
	// scrubbed total over it (200 lines of 100 emails).
	agg := &NormAuditSummary{Total: 200, Dangerous: 200}
	for i := 0; i < 200; i++ {
		agg.DangerousLine = append(agg.DangerousLine,
			fmt.Sprintf("#%d ", i)+strings.TrimSpace(strings.Repeat("a@b.co ", 100)))
	}
	if err := agg.validate(); err == nil {
		t.Error("norm: scrubbed aggregate over bound accepted")
	}

	// Positive control: a few emails redact and render.
	few := mutationAuditBase()
	few.ConfirmedLine = []string{"#1 PUT /x owner a@b.co attacker c@d.co marker received"}
	if err := few.validate(); err != nil {
		t.Errorf("few-email line refused: %v", err)
	}
	if out := Markdown(Report{MutationAudit: few}); strings.Contains(out, "a@b.co") ||
		!strings.Contains(out, "redacted-email") {
		t.Errorf("few-email line not rendered redacted:\n%s", out)
	}
}

func TestLaneGCrossSectionTogether(t *testing.T) {
	fp := laneGFP()
	fp.GateTripped = true
	fp.GateReasons = []string{"confirmed_leak present"}
	norm := normAuditBase()
	norm.GateTripped = true
	norm.GateReasons = []string{"dangerous_normalisation present"}
	mut := mutationAuditBase()
	mut.GateTripped = true
	mut.GateReasons = []string{"confirmed present"}
	rep := Report{FPTriage: fp, NormAudit: norm, MutationAudit: mut}

	for _, out := range []string{Markdown(rep), HTML(rep)} {
		// Same section order in both formats: fp, norm,
		// mutation.
		iFP := strings.Index(out, "fp-triage")
		iNorm := strings.Index(out, "norm-audit")
		iMut := strings.Index(out, "mutation-audit")
		if iFP < 0 || iNorm < 0 || iMut < 0 || !(iFP < iNorm && iNorm < iMut) {
			t.Errorf("section order wrong: fp=%d norm=%d mutation=%d", iFP, iNorm, iMut)
		}
		// Each gate claim stays in its own section's
		// vocabulary; counts are not pooled.
		for _, want := range []string{
			"confirmed_leak present", "dangerous_normalisation present",
			"confirmed present", "confirmed leaks: 2",
			"dangerous: 1", "confirmed: 1",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("combined render missing %q", want)
			}
		}
		if strings.Contains(out, "omitted") {
			t.Errorf("valid combined sections omitted:\n%s", out)
		}
		// Each section's honesty line exactly once.
		for _, honesty := range []string{
			"a confirmed_leak label is not an evidence pack",
			"similarity after normalisation never confirms a leak",
			"inconclusive is not a pass",
		} {
			if n := strings.Count(out, honesty); n != 1 {
				t.Errorf("honesty line %q count %d, want 1", honesty, n)
			}
		}
	}
	// Headings exactly once in MD.
	md := Markdown(rep)
	for _, h := range []string{
		"## False-positive triage (fp-triage)",
		"## Normalisation audit (norm-audit)",
		"## Mutation audit (mutation-audit)",
	} {
		if n := strings.Count(md, h); n != 1 {
			t.Errorf("MD heading %q count %d, want 1", h, n)
		}
	}
	// HTML ids unique across the whole document.
	htmlOut := HTML(rep)
	ids := regexp.MustCompile(` id="([^"]+)"`).FindAllStringSubmatch(htmlOut, -1)
	seen := map[string]int{}
	for _, m := range ids {
		seen[m[1]]++
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("HTML id %q appears %d times", id, n)
		}
	}
	for _, id := range []string{"fp-triage-heading", "norm-audit-heading", "mutation-audit-heading"} {
		if seen[id] != 1 {
			t.Errorf("HTML id %q count %d, want 1", id, seen[id])
		}
	}

	// Build path with all three together: accepted,
	// same order, stored copies independent of input.
	built, err := Build(Input{Matrix: laneGMatrix(), FPTriage: fp, NormAudit: norm, MutationAudit: mut})
	if err != nil {
		t.Fatalf("Build with all three sections: %v", err)
	}
	bmd := Markdown(built)
	if !(strings.Index(bmd, "fp-triage") < strings.Index(bmd, "norm-audit") &&
		strings.Index(bmd, "norm-audit") < strings.Index(bmd, "mutation-audit")) {
		t.Error("Build render section order differs from hand-built")
	}
}

func TestLaneGCrossSectionIsolationAndSpoofing(t *testing.T) {
	// One invalid section omits only itself hand-built;
	// the valid neighbours render intact in both formats.
	fp := laneGFP()
	norm := normAuditBase()
	norm.GateTripped = true
	norm.GateReasons = []string{"risky_normalisation present"}
	norm.Risky, norm.Safe = 0, 2 // gate claim the counts deny
	mut := mutationAuditBase()
	rep := Report{FPTriage: fp, NormAudit: norm, MutationAudit: mut}
	for _, out := range []string{Markdown(rep), HTML(rep)} {
		if !strings.Contains(out, "Norm audit summary omitted") {
			t.Error("invalid norm section not omitted")
		}
		if !strings.Contains(out, "confirmed leaks: 2") ||
			!strings.Contains(out, "Cases: 6; confirmed: 1") {
			t.Error("valid neighbour sections damaged by invalid norm section")
		}
		if strings.Contains(out, "dangerous paths") {
			t.Error("omitted norm rows leaked beside valid sections")
		}
	}
	// Build refuses the whole report instead (established
	// Build contract: never silently drop a section).
	if _, err := Build(Input{Matrix: laneGMatrix(), FPTriage: fp, NormAudit: norm, MutationAudit: mut}); err == nil {
		t.Error("Build accepted combined input with invalid norm section")
	}

	// The same row text listed by all three sections is
	// three section-local rows, not a cross-section
	// duplicate: each renders under its own heading.
	shared := "#7 PUT /orders/7 owner alice attacker bob marker received"
	fp2 := laneGFP()
	fp2.Confirmed, fp2.Total, fp2.ConfirmedLines = 1, 3, []string{shared}
	norm2 := normAuditBase()
	norm2.DangerousLine = []string{shared}
	mut2 := mutationAuditBase()
	mut2.ConfirmedLine = []string{shared}
	rep2 := Report{FPTriage: fp2, NormAudit: norm2, MutationAudit: mut2}
	if n := strings.Count(Markdown(rep2), shared); n != 3 {
		t.Errorf("shared row rendered %d times in MD, want 3 (one per section)", n)
	}
	if n := strings.Count(HTML(rep2), shared); n != 3 {
		t.Errorf("shared row rendered %d times in HTML, want 3", n)
	}

	// Heading / id spoofing through listed rows: a row
	// spelling a section heading or an id attribute must
	// not create a second heading or duplicate id.
	mut3 := mutationAuditBase()
	mut3.ConfirmedLine = []string{`## Mutation audit (mutation-audit) <h2 id="mutation-audit-heading">x</h2>`}
	md := Markdown(Report{MutationAudit: mut3})
	if n := strings.Count(md, "\n## Mutation audit (mutation-audit)\n"); n != 1 {
		t.Errorf("MD spoofed heading count %d, want 1:\n%s", n, md)
	}
	htmlOut := HTML(Report{MutationAudit: mut3})
	if n := strings.Count(htmlOut, `id="mutation-audit-heading"`); n != 1 {
		t.Errorf("HTML spoofed id count %d, want 1", n)
	}
	if strings.Contains(htmlOut, "<h2 id=\"mutation-audit-heading\">x</h2>") {
		t.Error("row markup injected into HTML")
	}

	// Report title equal to a section heading: h1 and h2
	// share text but ids stay unique.
	rep4 := Report{Title: "Mutation audit (mutation-audit)", MutationAudit: mutationAuditBase()}
	html4 := HTML(rep4)
	if n := strings.Count(html4, `id="mutation-audit-heading"`); n != 1 {
		t.Errorf("title-spoof HTML id count %d, want 1", n)
	}
	if !strings.Contains(html4, "<h1>Mutation audit (mutation-audit)</h1>") {
		t.Error("title heading missing")
	}
}

func TestLaneGAggregateBoundaryExact(t *testing.T) {
	// Exactly at the aggregate bound validates; one byte
	// over refuses. 64 lines at the 4096 per-line cap is
	// exactly 256KiB.
	pad := func(i int) string {
		head := fmt.Sprintf("#%d PUT /orders/%d ", i, i)
		return head + strings.Repeat("x", 4096-len(head))
	}
	at := &MutationAuditSummary{Total: 64, Confirmed: 64}
	for i := 0; i < 64; i++ {
		at.ConfirmedLine = append(at.ConfirmedLine, pad(i))
	}
	if err := at.validate(); err != nil {
		t.Errorf("aggregate exactly at bound refused: %v", err)
	}
	over := &MutationAuditSummary{Total: 65, Confirmed: 65}
	over.ConfirmedLine = append(append([]string{}, at.ConfirmedLine...), "y")
	if err := over.validate(); err == nil {
		t.Error("aggregate one byte over bound accepted")
	}
	// Gate reasons count toward the same aggregate: at
	// the bound plus a gate reason is over it.
	gated := &MutationAuditSummary{Total: 64, Confirmed: 64,
		ConfirmedLine: at.ConfirmedLine,
		GateTripped:   true, GateReasons: []string{"confirmed present"}}
	if err := gated.validate(); err == nil {
		t.Error("gate reason bytes not counted in aggregate bound")
	}
}

func TestLaneGEscapingExpansionBounded(t *testing.T) {
	// Worst-case escaping: lines of '&' expand 5x in
	// HTML (&amp;), so even at the aggregate bound a
	// section renders at most ~1.3MB of listed rows.
	// 15 lines per section keeps the test fast while
	// exercising the same expansion factor.
	ampLine := func(i int) string {
		head := fmt.Sprintf("#%d ", i)
		return head + strings.Repeat("&", 4096-len(head))
	}
	mut := &MutationAuditSummary{Total: 15, Confirmed: 15}
	norm := &NormAuditSummary{Total: 15, Dangerous: 15}
	fp := &FPTriageSummary{Total: 15, Confirmed: 15}
	for i := 0; i < 15; i++ {
		mut.ConfirmedLine = append(mut.ConfirmedLine, ampLine(i))
		norm.DangerousLine = append(norm.DangerousLine, ampLine(i))
		fp.ConfirmedLines = append(fp.ConfirmedLines, ampLine(i))
	}
	rep := Report{FPTriage: fp, NormAudit: norm, MutationAudit: mut}
	for name, out := range map[string]string{"MD": Markdown(rep), "HTML": HTML(rep)} {
		if strings.Contains(out, "omitted") {
			t.Errorf("%s: ampersand sections omitted", name)
		}
		if len(out) > 2<<20 {
			t.Errorf("%s: three ampersand sections render %d bytes", name, len(out))
		}
		t.Logf("%s three-section ampersand render: %d bytes", name, len(out))
	}
}

// Deterministic property sweep over the three sections
// together: no panic, each section omits exactly when
// its own validation fails (neighbours never mask or
// trigger an omission), and HTML ids stay unique.
func TestLaneGCrossSectionProperty(t *testing.T) {
	seed := uint32(20270101)
	next := func(n int) int {
		seed = seed*1664525 + 1013904223
		return int(seed>>16) % n
	}
	idRe := regexp.MustCompile(` id="([^"]+)"`)
	for i := 0; i < 300; i++ {
		fp := &FPTriageSummary{Confirmed: next(3), Public: next(2), Enforced: next(2),
			Inconclusive: next(2)}
		fp.Total = fp.Confirmed + fp.Public + fp.Enforced + fp.Inconclusive
		if fp.Total == 0 {
			fp.Total, fp.Enforced = 1, 1
		}
		for j := 0; j < fp.Confirmed && j < 2; j++ {
			fp.ConfirmedLines = append(fp.ConfirmedLines,
				fmt.Sprintf("#%d GET /x/%d owner alice attacker bob", j, j))
		}
		if next(2) == 0 {
			fp.GateTripped = true
			fp.GateReasons = []string{"confirmed_leak present"}
		}
		norm := &NormAuditSummary{Dangerous: next(3), Risky: next(2), Safe: next(2),
			Unexplained: next(2), Inconclusive: next(2)}
		norm.Total = norm.Dangerous + norm.Risky + norm.Safe + norm.Unexplained + norm.Inconclusive
		if norm.Total == 0 {
			norm.Total, norm.Safe = 1, 1
		}
		for j := 0; j < norm.Dangerous && j < 2; j++ {
			norm.DangerousLine = append(norm.DangerousLine,
				fmt.Sprintf("#%d GET /y/%d owner alice attacker bob", j, j))
		}
		if next(2) == 0 {
			norm.GateTripped = true
			norm.GateReasons = []string{"dangerous_normalisation present"}
		}
		mut := &MutationAuditSummary{Confirmed: next(3), Enforced: next(2),
			Inconclusive: next(2)}
		mut.Total = mut.Confirmed + mut.Enforced + mut.Inconclusive
		if mut.Total == 0 {
			mut.Total, mut.Enforced = 1, 1
		}
		for j := 0; j < mut.Confirmed && j < 2; j++ {
			mut.ConfirmedLine = append(mut.ConfirmedLine,
				fmt.Sprintf("#%d PUT /z/%d owner alice attacker bob", j, j))
		}
		if next(2) == 0 {
			mut.GateTripped = true
			mut.GateReasons = []string{"confirmed present"}
		}
		rep := Report{FPTriage: fp, NormAudit: norm, MutationAudit: mut}
		for _, out := range []string{Markdown(rep), HTML(rep)} {
			for _, tc := range []struct {
				omit string
				err  error
			}{
				{"FP triage summary omitted", fp.validate()},
				{"Norm audit summary omitted", norm.validate()},
				{"Mutation audit summary omitted", mut.validate()},
			} {
				if (tc.err != nil) != strings.Contains(out, tc.omit) {
					t.Fatalf("iter %d: %q presence disagrees with validate err %v",
						i, tc.omit, tc.err)
				}
			}
		}
		seen := map[string]bool{}
		for _, m := range idRe.FindAllStringSubmatch(HTML(rep), -1) {
			if seen[m[1]] {
				t.Fatalf("iter %d: duplicate HTML id %q", i, m[1])
			}
			seen[m[1]] = true
		}
		// Build agrees with hand-built validity: it
		// accepts exactly when all three validate.
		_, err := Build(Input{Matrix: laneGMatrix(), FPTriage: fp, NormAudit: norm, MutationAudit: mut})
		allValid := fp.validate() == nil && norm.validate() == nil && mut.validate() == nil
		if allValid != (err == nil) {
			t.Fatalf("iter %d: Build err %v, allValid %v", i, err, allValid)
		}
	}
}

// The same Build scrub-shortening shape in the sibling
// summary sections: raw over the cap, scrubbed form
// inside it. Build must refuse what hand-built
// rendering omits, for every summary section, not only
// fp/norm/mutation.
func TestLaneGBuildScrubShorteningSiblingSections(t *testing.T) {
	ml := validMLSummary()
	ml.Notes = "synthetic ranking notes" + strings.Repeat("\u200b", 600)
	if out := Markdown(Report{MLRanking: &ml}); !strings.Contains(out, "ML ranking summary omitted") {
		t.Error("hand-built over-long ML notes rendered")
	}
	if _, err := Build(Input{Matrix: laneGMatrix(), MLRanking: &ml}); err == nil {
		t.Error("Build accepted ML notes scrub shortened into validity")
	}

	tel := &TelemetrySummary{
		Total: 6, Violations: 2, ReadViolations: 1, StateChanging: 1,
		ExpectedOwn: 1, ExpectedShared: 1, Public: 1, Refused: 1,
		DistinctReaders: 1, DistinctOwners: 1,
		ViolationLines: []string{"row violation" + strings.Repeat("\u200b", 2000)},
	}
	if out := Markdown(Report{Telemetry: tel}); !strings.Contains(out, "Telemetry summary omitted") {
		t.Error("hand-built over-long telemetry line rendered")
	}
	if _, err := Build(Input{Matrix: laneGMatrix(), Telemetry: tel}); err == nil {
		t.Error("Build accepted telemetry line scrub shortened into validity")
	}

	cov := coverageFixture()
	cov.UntestedRows = []string{"GET /x owner=alice as=bob" + strings.Repeat("\u200b", 6000)}
	if out := Markdown(Report{Coverage: cov}); !strings.Contains(out, "Coverage summary omitted") {
		t.Error("hand-built over-long coverage row rendered")
	}
	if _, err := Build(Input{Matrix: laneGMatrix(), Coverage: cov}); err == nil {
		t.Error("Build accepted coverage row scrub shortened into validity")
	}

	// Positive controls: the unpadded fixtures build.
	mlOK := validMLSummary()
	if _, err := Build(Input{Matrix: laneGMatrix(), MLRanking: &mlOK,
		Coverage: coverageFixture()}); err != nil {
		t.Errorf("Build refused valid sibling sections: %v", err)
	}
}

// BenchmarkLaneGRenderAtAggregateBound renders one
// section at the aggregate bound (64 lines at the
// per-line cap) in both formats.
func BenchmarkLaneGRenderAtAggregateBound(b *testing.B) {
	mut := &MutationAuditSummary{Total: 64, Confirmed: 64}
	for i := 0; i < 64; i++ {
		head := fmt.Sprintf("#%d PUT /orders/%d owner alice attacker bob ", i, i)
		mut.ConfirmedLine = append(mut.ConfirmedLine,
			head+strings.Repeat("x", 4096-len(head)))
	}
	rep := Report{MutationAudit: mut}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Markdown(rep)
		_ = HTML(rep)
	}
}

// All eight summary sections together keep one order in
// both formats and unique HTML heading ids.
func TestLaneGAllSummarySectionsOrderAndIDs(t *testing.T) {
	ml := validMLSummary()
	rep := Report{
		Coverage:      coverageFixture(),
		CoverageDiff:  coverageDiffFixture(),
		CoverageTrend: trendFixture(),
		Telemetry: &TelemetrySummary{
			Total: 6, Violations: 2, ReadViolations: 1, StateChanging: 1,
			ExpectedOwn: 1, ExpectedShared: 1, Public: 1, Refused: 1,
			DistinctReaders: 1, DistinctOwners: 1,
			ViolationLines: []string{"#1 GET /orders/101 reader bob owner alice"},
		},
		FPTriage:      laneGFP(),
		NormAudit:     normAuditBase(),
		MutationAudit: mutationAuditBase(),
		MLRanking:     &ml,
	}
	order := []string{
		"Permutation coverage", "Coverage change since baseline",
		"Coverage trend across snapshots", "Passive telemetry BOLA join",
		"False-positive triage", "Normalisation audit",
		"Mutation audit", "Candidate ranking",
	}
	for name, out := range map[string]string{"MD": Markdown(rep), "HTML": HTML(rep)} {
		prev := -1
		for _, h := range order {
			i := strings.Index(out, h)
			if i < 0 {
				t.Errorf("%s: section %q missing", name, h)
				continue
			}
			if i <= prev {
				t.Errorf("%s: section %q out of order", name, h)
			}
			prev = i
		}
		if strings.Contains(out, "summary omitted") {
			t.Errorf("%s: a valid section was omitted", name)
		}
	}
	seen := map[string]int{}
	for _, m := range regexp.MustCompile(` id="([^"]+)"`).FindAllStringSubmatch(HTML(rep), -1) {
		seen[m[1]]++
	}
	for _, id := range []string{
		"coverage-heading", "coverage-diff-heading", "coverage-trend-heading",
		"telemetry-heading", "fp-triage-heading", "norm-audit-heading",
		"mutation-audit-heading", "ml-heading",
	} {
		if seen[id] != 1 {
			t.Errorf("HTML id %q count %d, want 1", id, seen[id])
		}
	}
	// Build accepts the same combination.
	if _, err := Build(Input{Matrix: laneGMatrix(),
		Coverage: coverageFixture(), CoverageDiff: coverageDiffFixture(),
		CoverageTrend: trendFixture(), Telemetry: rep.Telemetry,
		FPTriage: laneGFP(), NormAudit: normAuditBase(),
		MutationAudit: mutationAuditBase(), MLRanking: &ml}); err != nil {
		t.Errorf("Build refused all-sections combination: %v", err)
	}
}

func TestLaneGBuildDoesNotMutateInputAndErrorsDoNotEcho(t *testing.T) {
	secret := "example-secret-value-987"
	mut := mutationAuditBase()
	mut.ConfirmedLine = []string{"#1 PUT /x password=" + secret + " marker received"}
	before := mut.ConfirmedLine[0]
	rep, err := Build(Input{Matrix: laneGMatrix(), MutationAudit: mut,
		NormAudit: normAuditBase(), FPTriage: laneGFP()})
	if err != nil {
		t.Fatal(err)
	}
	if mut.ConfirmedLine[0] != before {
		t.Error("Build mutated caller's summary")
	}
	if strings.Contains(rep.MutationAudit.ConfirmedLine[0], secret) {
		t.Error("stored copy carries raw secret")
	}
	// New bound errors must not echo line content.
	big := &MutationAuditSummary{Total: 300, Confirmed: 300}
	for i := 0; i < 300; i++ {
		head := fmt.Sprintf("#%d password=%s ", i, secret)
		big.ConfirmedLine = append(big.ConfirmedLine,
			head+strings.Repeat("x", 4096-len(head)))
	}
	if err := big.validate(); err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("aggregate error echoes content or missing: %v", err)
	}
	long := mutationAuditBase()
	long.ConfirmedLine = []string{strings.TrimSpace(strings.Repeat("a@b.co ", 580)) + " " + secret}
	if err := long.validate(); err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("scrubbed-length error echoes content or missing: %v", err)
	}
}

func TestLaneGTaxonomyWithSummarySectionsIDs(t *testing.T) {
	rep := Report{IncludeTaxonomy: true, FPTriage: laneGFP(),
		NormAudit: normAuditBase(), MutationAudit: mutationAuditBase()}
	seen := map[string]int{}
	for _, m := range regexp.MustCompile(` id="([^"]+)"`).FindAllStringSubmatch(HTML(rep), -1) {
		seen[m[1]]++
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("HTML id %q appears %d times with taxonomy on", id, n)
		}
	}
	if seen["taxonomy-heading"] != 1 {
		t.Errorf("taxonomy heading id count %d, want 1", seen["taxonomy-heading"])
	}
	md := Markdown(rep)
	for _, h := range []string{"## False-positive triage (fp-triage)",
		"## Normalisation audit (norm-audit)", "## Mutation audit (mutation-audit)"} {
		if n := strings.Count(md, h); n != 1 {
			t.Errorf("MD heading %q count %d with taxonomy on, want 1", h, n)
		}
	}
}

func TestLaneGAggregateRawVsScrubbedDirections(t *testing.T) {
	// Raw aggregate over the bound, scrubbed aggregate
	// tiny (long credential values redact short): still
	// refused — the bound is on supplied size too, so
	// Build never scrubs an unbounded summary.
	raw := &MutationAuditSummary{Total: 100, Confirmed: 100}
	for i := 0; i < 100; i++ {
		raw.ConfirmedLine = append(raw.ConfirmedLine,
			fmt.Sprintf("#%d password=%s marker received", i, strings.Repeat("a1", 1500)))
	}
	if err := raw.validate(); err == nil {
		t.Error("raw aggregate over bound accepted because scrubbed form is small")
	}
	if _, err := Build(Input{Matrix: laneGMatrix(), MutationAudit: raw}); err == nil {
		t.Error("Build accepted raw aggregate over bound")
	}

	// The bound counts bytes, not runes: multibyte
	// padding reaches it at the same byte total.
	mb := &NormAuditSummary{Total: 65, Dangerous: 65}
	for i := 0; i < 65; i++ {
		head := fmt.Sprintf("#%d ", i)
		// 'é' is 2 bytes; pad to just under 4096 bytes.
		mb.DangerousLine = append(mb.DangerousLine,
			head+strings.Repeat("é", (4096-len(head))/2))
	}
	if err := mb.validate(); err == nil {
		t.Error("multibyte aggregate over byte bound accepted")
	}
	// Positive control: 50 such rows validate.
	mb50 := &NormAuditSummary{Total: 50, Dangerous: 50,
		DangerousLine: mb.DangerousLine[:50]}
	if err := mb50.validate(); err != nil {
		t.Errorf("50 multibyte rows refused: %v", err)
	}
}

// Property sweep over line shapes near the caps:
// padding that scrub strips (zero width), padding that
// scrub lengthens (short emails), plain padding, and
// credential values. Whatever the shape, Build and
// hand-built rendering must agree on validity, and a
// rendered section must never carry the raw credential
// or email.
func TestLaneGLineShapeAgreementProperty(t *testing.T) {
	seed := uint32(20270101)
	next := func(n int) int {
		seed = seed*1664525 + 1013904223
		return int(seed>>16) % n
	}
	shapes := []func(n int) string{
		func(n int) string { return "#1 PUT /x " + strings.Repeat("x", n) + " marker received" },
		func(n int) string { return "#1 PUT /x marker received" + strings.Repeat("\u200b", n) },
		func(n int) string {
			return "#1 PUT /x " + strings.TrimSpace(strings.Repeat("a@b.co ", n)) + " marker received"
		},
		func(n int) string {
			return "#1 PUT /x password=" + strings.Repeat("a1", n) + " marker received"
		},
	}
	for i := 0; i < 200; i++ {
		line := shapes[next(len(shapes))](next(3000))
		mut := mutationAuditBase()
		mut.ConfirmedLine = []string{line}
		handValid := mut.validate() == nil
		_, err := Build(Input{Matrix: laneGMatrix(), MutationAudit: mut})
		if handValid != (err == nil) {
			t.Fatalf("iter %d line %d bytes: handValid %v, Build err %v",
				i, len(line), handValid, err)
		}
		for _, out := range []string{Markdown(Report{MutationAudit: mut}), HTML(Report{MutationAudit: mut})} {
			if strings.Contains(out, "a@b.co") || strings.Contains(out, "a1a1a1a1") {
				t.Fatalf("iter %d: raw secret/email rendered", i)
			}
			if handValid == strings.Contains(out, "Mutation audit summary omitted") {
				t.Fatalf("iter %d: omission disagrees with validity", i)
			}
		}
	}
}

// Build validates the raw summary, stores a scrubbed
// copy, and re-validates the copy; rendering scrubs
// again. That chain is only consistent if scrub is
// idempotent on summary-line shapes.
func TestLaneGScrubIdempotentOnSummaryLines(t *testing.T) {
	lines := []string{
		"#1 PUT /orders/102 owner alice attacker bob marker received",
		"#1 PUT /x password=example-value-123 marker received",
		"#1 PUT /x owner a@b.co attacker c@d.co marker received",
		"#1 PUT /x Authorization: Bearer exampletoken123 marker received",
		"row marker received" + strings.Repeat("\u200b", 50),
		"## Mutation audit (mutation-audit) <b>x</b> &amp; y",
		"confirmed present",
		"dangerous_normalisation present",
	}
	for _, line := range lines {
		once := scrub(line)
		if twice := scrub(once); twice != once {
			t.Errorf("scrub not idempotent on %q:\n once %q\n twice %q", line, once, twice)
		}
	}
}
