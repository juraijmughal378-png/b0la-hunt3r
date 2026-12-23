package clientreport

// Wave 16B (2026-12-22): executive-summary hardening.
// Each case rendered a blank, spoofed, mis-ordered or
// incomplete decision layer before this wave: unknown
// (hand-built) severities, unsorted findings, operator
// titles that spoof the fix-first list or let whole-line
// scrubbing eat the findings after them, and a
// no-findings next step that dropped open triage.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// execSegment returns the fix-first line region of a
// rendered report (Markdown or HTML).
func execSegment(t *testing.T, out string) string {
	t.Helper()
	i := strings.Index(out, "Fix first")
	if i < 0 {
		t.Fatalf("no fix-first line:\n%s", out)
	}
	rest := out[i:]
	for _, end := range []string{"Still open", "Coverage note", "Recommended decision"} {
		if j := strings.Index(rest, end); j >= 0 {
			rest = rest[:j]
		}
	}
	return rest
}

func TestWave16BUnknownSeverityNeverBlankOrSpoofed(t *testing.T) {
	p := bolaPack()
	p.Finding.Severity = "severe; F99 fake (critical"
	r := Report{Title: "T", Findings: []Finding{{Pack: p, Class: "object_read"}}}
	for name, out := range map[string]string{"markdown": Markdown(r), "html": HTML(r)} {
		if strings.Contains(out, "Highest confirmed severity:  (0 of") {
			t.Errorf("%s blank highest severity:\n%s", name, out)
		}
		if !strings.Contains(out, "Highest confirmed severity: unrecognised") {
			t.Errorf("%s highest severity not flagged unrecognised:\n%s", name, out)
		}
		seg := execSegment(t, out)
		if strings.Contains(seg, "F99") || !strings.Contains(seg, "unrecognised severity") {
			t.Errorf("%s fix-first severity spoofed/unlabelled: %s", name, seg)
		}
	}
}

func TestWave16BMixedKnownAndUnknownSeverity(t *testing.T) {
	unknown := bolaPack()
	unknown.Finding.Severity = "severe"
	unknown.Finding.Title = "BOLA: bob accessed alice's other object"
	r := Report{Title: "T", Findings: []Finding{
		{Pack: unknown, Class: "object_read"},
		{Pack: bolaPack(), Class: "object_read"}, // high
	}}
	out := Markdown(r)
	if !strings.Contains(out, "Highest confirmed severity: high (1 of 2") ||
		!strings.Contains(out, "1 finding(s) with unrecognised severity") ||
		!strings.Contains(out, "unranked") {
		t.Errorf("mixed severity highest line dishonest:\n%s", out)
	}
	// Ranked finding is fixed before the unranked one,
	// keeping its original F label.
	seg := execSegment(t, out)
	if strings.Index(seg, "F2") > strings.Index(seg, "F1") {
		t.Errorf("unranked finding listed before ranked high: %s", seg)
	}
}

func TestWave16BUnsortedFindingsFixFirstIsSeverityOrder(t *testing.T) {
	low := bolaPack()
	low.Finding.Severity = "low"
	r := Report{Title: "T", Findings: []Finding{
		{Pack: low, Class: "object_read"},
		{Pack: bflaPack(), Class: "function_level"}, // critical
	}}
	for name, out := range map[string]string{"markdown": Markdown(r), "html": HTML(r)} {
		seg := execSegment(t, out)
		if !strings.Contains(seg, "F2") || strings.Index(seg, "F2") > strings.Index(seg, "F1") {
			t.Errorf("%s fix-first not severity order: %s", name, seg)
		}
		// Capability list follows the same priority order.
		priv := strings.Index(out, "use a privileged function")
		read := strings.Index(out, "read another identity")
		if priv < 0 || read < 0 || priv > read {
			t.Errorf("%s capability order not priority order", name)
		}
	}
}

func TestWave16BTitleCannotSpoofOrEatFixFirstList(t *testing.T) {
	secret := "supersecret" + "value123"
	p1 := bolaPack()
	p1.Finding.Title = "BOLA: bob accessed alice's object; F99 fake (critical) " +
		"Authorization: Bearer " + secret + " cookie: session=" + secret + " password"
	p2 := bflaPack()
	p2.Finding.Severity = "high"
	r, err := Build(Input{Packs: []proofcontract.Pack{p1, p2}})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"markdown": Markdown(r), "html": HTML(r)} {
		if strings.Contains(out, secret) {
			t.Errorf("%s leaked secret", name)
		}
		seg := execSegment(t, out)
		if strings.Contains(seg, "; F99") {
			t.Errorf("%s title spoofed a fix-first entry: %s", name, seg)
		}
		// The real second finding and its severity survive
		// whole-line scrubbing of the first title.
		if !strings.Contains(seg, "F2") || !strings.Contains(seg, "high") ||
			!strings.Contains(seg, "Function-level") {
			t.Errorf("%s fix-first lost the real F2: %s", name, seg)
		}
	}
}

func TestWave16BExecTitleTruncatedAndUntitledLabelled(t *testing.T) {
	long := bolaPack()
	long.Finding.Title = "BOLA: bob accessed alice's " + strings.Repeat("verylongobjectname ", 40) + "object"
	r, err := Build(Input{Packs: []proofcontract.Pack{long}})
	if err != nil {
		t.Fatal(err)
	}
	seg := execSegment(t, Markdown(r))
	if len(seg) > 400 || !strings.Contains(seg, "…") {
		t.Errorf("exec title not truncated (%d bytes): %s", len(seg), seg)
	}
	if !strings.Contains(Markdown(r), "verylongobjectname verylongobjectname") {
		t.Errorf("full title lost from Findings section")
	}

	empty := bolaPack()
	empty.Finding.Title = "   "
	hand := Report{Title: "T", Findings: []Finding{{Pack: empty, Class: "object_read"}}}
	if seg := execSegment(t, Markdown(hand)); !strings.Contains(seg, "(untitled finding)") {
		t.Errorf("empty title not labelled: %s", seg)
	}
}

func TestWave16BNoFindingsNextStepListsAllOpenTriage(t *testing.T) {
	refused := bolaPack()
	refused.Oracle.Verdict = proofcontract.VerdictRefused
	r, err := Build(Input{
		Packs: []proofcontract.Pack{refused},
		Matrix: []matrixreport.Row{
			{Name: "a", Method: "GET", Verdict: "CONFIRMED", Reportable: true, CleanupVerified: true},
			{Name: "b", Method: "GET", Verdict: "CONFIRMED", Candidate: true, CleanupVerified: true},
			{Name: "c", Method: "GET", Verdict: "INCONCLUSIVE", CleanupVerified: true},
			{Name: "d", Method: "GET", Verdict: "ERROR", CleanupVerified: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"markdown": Markdown(r), "html": HTML(r)} {
		for _, want := range []string{
			"supply evidence packs for the 1 reportable",
			"1 candidate",
			"1 inconclusive",
			"1 other/unclassified",
			"excluded non-confirmed pack",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s no-findings next step missing %q:\n%s", name, want, out)
			}
		}
	}
}

func TestWave16BNoFindingsOtherOnlyIsNotWidenOnly(t *testing.T) {
	r, err := Build(Input{Matrix: []matrixreport.Row{
		{Name: "a", Method: "GET", Verdict: "INDETERMINATE", CleanupVerified: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	out := Markdown(r)
	if !strings.Contains(out, "1 other/unclassified") ||
		strings.Contains(out, "widen coverage (more endpoints") &&
			!strings.Contains(out, "Recommended next step: resolve") {
		t.Errorf("other-only next step ignores unclassified check:\n%s", out)
	}
}

func TestWave16BStillOpenNoneQualifiesRowPackCorrespondence(t *testing.T) {
	r, err := Build(Input{
		Packs: []proofcontract.Pack{bolaPack()},
		Matrix: []matrixreport.Row{
			{Name: "a", Method: "GET", Verdict: "CONFIRMED", Reportable: true, CleanupVerified: true},
			{Name: "b", Method: "GET", Verdict: "NOT_CONFIRMED", CleanupVerified: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := Markdown(r)
	if !strings.Contains(out, "Row-to-pack correspondence is not recorded") {
		t.Errorf("still-open none overclaims row/pack matching:\n%s", out)
	}
}

func TestWave16BFixFirstTruncationCountsPriorityRemainder(t *testing.T) {
	var packs []proofcontract.Pack
	for i := 0; i < 7; i++ {
		p := fixturePack("BOLA: bob accessed alice's private object", "high",
			"API1:2023", "CWE-639", strings.Repeat(string("abcdef1"[i]), 64))
		p.Finding.Title = "BOLA: bob accessed alice's object " + string(rune('a'+i))
		packs = append(packs, p)
	}
	r, err := Build(Input{Packs: packs})
	if err != nil {
		t.Fatal(err)
	}
	seg := execSegment(t, Markdown(r))
	if !strings.Contains(seg, "and 2 more in priority order") ||
		strings.Contains(seg, "F6") || strings.Contains(seg, "F7") {
		t.Errorf("fix-first truncation wrong: %s", seg)
	}
}
