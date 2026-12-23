package verdictbench

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/similarity"
)

func runCorpus(t *testing.T) Report {
	t.Helper()
	report, err := Run(Corpus(), similarity.DefaultConfig(), 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func caseByID(t *testing.T, r Report, id string) CaseResult {
	t.Helper()
	for _, c := range r.Cases {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("case %q missing", id)
	return CaseResult{}
}

// TestCorpusMetrics pins the built-in corpus scorecard.
// These numbers describe this adversarial corpus only —
// they are not live-lab or field performance.
func TestCorpusMetrics(t *testing.T) {
	r := runCorpus(t)
	if r.CorpusSize != 30 || r.VulnerableCount != 10 {
		t.Fatalf("corpus = %d cases / %d vulnerable, want 30/10", r.CorpusSize, r.VulnerableCount)
	}
	sim := r.Similarity
	if sim.TruePositives != 6 || sim.FalsePositives != 11 ||
		sim.FalseNegatives != 4 || sim.TrueNegatives != 9 || sim.Indeterminate != 2 {
		t.Fatalf("similarity metrics = %+v, want TP6 FP11 FN4 TN9 ind2", sim)
	}
	if *sim.Precision != 6.0/17.0 || *sim.Recall != 6.0/10.0 {
		t.Fatalf("similarity P/R = %v/%v", *sim.Precision, *sim.Recall)
	}
	orc := r.Oracle
	if orc.TruePositives != 9 || orc.FalsePositives != 0 ||
		orc.FalseNegatives != 1 || orc.TrueNegatives != 10 || orc.Indeterminate != 10 {
		t.Fatalf("oracle metrics = %+v, want TP9 FP0 FN1 TN10 ind10", orc)
	}
	if *orc.Precision != 1 || *orc.Recall != 9.0/10.0 {
		t.Fatalf("oracle P/R = %v/%v", *orc.Precision, *orc.Recall)
	}
	if len(r.Sensitivity) != 4 {
		t.Fatalf("sensitivity rows = %d, want 4", len(r.Sensitivity))
	}
}

// TestAdversarialShapes pins the per-shape contrast the
// benchmark exists to measure.
func TestAdversarialShapes(t *testing.T) {
	r := runCorpus(t)

	// Identical public bodies MUST false-positive the
	// similarity flagger and MUST NOT confirm the oracle.
	for _, id := range []string{
		"public-identical-post", "public-identical-feedback",
		"public-catalogue-volatile", "public-empty-204",
	} {
		c := caseByID(t, r, id)
		if c.Similarity.Verdict != similarity.Bypassed {
			t.Errorf("%s: similarity = %q, want Bypassed! (expected FP)", id, c.Similarity.Verdict)
		}
		if c.OracleReportable || c.OracleVerdict == oracle.Confirmed {
			t.Errorf("%s: oracle confirmed a public endpoint: %+v", id, c)
		}
	}

	// Reflected / field-stripped / cache / public-access /
	// shared shapes: oracle indeterminate, never a finding.
	for id, rule := range map[string]string{
		"reflected-marker":          oracle.RuleReflectedInput,
		"reflected-private-value":   oracle.RuleReflectedInput,
		"field-stripped":            oracle.RuleObjectNoMarker,
		"cache-leak":                oracle.RuleCacheLeak,
		"public-access-order-shape": oracle.RulePublicAccess,
		"shared-baseline":           oracle.RuleSharedBaseline,
	} {
		c := caseByID(t, r, id)
		if c.OracleVerdict != oracle.Inconclusive || c.OracleRule != rule || c.OracleReportable {
			t.Errorf("%s: oracle = %s/%s reportable=%v, want INCONCLUSIVE/%s",
				id, c.OracleVerdict, c.OracleRule, c.OracleReportable, rule)
		}
	}
	if c := caseByID(t, r, "field-stripped"); c.OracleClass != oracle.ClassFieldStripped {
		t.Errorf("field-stripped class = %q", c.OracleClass)
	}
	if c := caseByID(t, r, "cache-leak"); c.OracleClass != oracle.ClassCacheLeak {
		t.Errorf("cache-leak class = %q", c.OracleClass)
	}

	// Leaks the baseline misses but proof catches.
	for _, id := range []string{"vuln-error-body-leak", "vuln-private-value-small", "vuln-list-leak"} {
		c := caseByID(t, r, id)
		if c.Similarity.Verdict != similarity.NotBypassed {
			t.Errorf("%s: similarity = %q, want Not bypassed (expected FN)", id, c.Similarity.Verdict)
		}
		if !c.OracleReportable {
			t.Errorf("%s: oracle not reportable: %+v", id, c)
		}
	}

	// Vulnerable case the oracle honestly misses: no
	// proof token. The baseline flags it — similarity is
	// the wider net, proof is the narrower verdict. A
	// base64-encoded marker now confirms (wave 14C
	// encoded-spelling parity).
	for _, id := range []string{"vuln-no-proof-token"} {
		c := caseByID(t, r, id)
		if c.OracleReportable || c.OracleVerdict != oracle.NotConfirmed {
			t.Errorf("%s: oracle = %s reportable=%v, want NOT_CONFIRMED (expected FN)",
				id, c.OracleVerdict, c.OracleReportable)
		}
		if !c.Similarity.Flagged() {
			t.Errorf("%s: similarity = %q, want flagged", id, c.Similarity.Verdict)
		}
	}

	if c := caseByID(t, r, "vuln-encoded-marker"); !c.OracleReportable ||
		c.OracleVerdict != oracle.Confirmed {
		t.Errorf("vuln-encoded-marker: oracle = %s reportable=%v, want CONFIRMED reportable (wave 14C)",
			c.OracleVerdict, c.OracleReportable)
	}

	// Defended shapes neither tool flags as a finding.
	for _, id := range []string{
		"defended-403", "defended-404", "defended-400-juice-shape",
		"defended-soft-error", "defended-login-page",
	} {
		c := caseByID(t, r, id)
		if c.Similarity.Verdict != similarity.NotBypassed || c.OracleReportable {
			t.Errorf("%s: similarity %q oracle reportable=%v", id, c.Similarity.Verdict, c.OracleReportable)
		}
	}
}

func TestRunTimingWithFakeClock(t *testing.T) {
	// Clock advances 10ms per call: similarity loop and
	// oracle loop each measure exactly one step.
	calls := 0
	base := time.Unix(0, 0)
	clock := func() time.Time {
		calls++
		return base.Add(time.Duration(calls) * 10 * time.Millisecond)
	}
	r, err := Run(Corpus(), similarity.DefaultConfig(), 5, clock)
	if err != nil {
		t.Fatal(err)
	}
	if r.SimilarityElapsed != 10*time.Millisecond || r.OracleElapsed != 10*time.Millisecond {
		t.Fatalf("elapsed = %v / %v, want 10ms each", r.SimilarityElapsed, r.OracleElapsed)
	}
	if r.Iterations != 5 {
		t.Fatalf("iterations = %d", r.Iterations)
	}
}

func TestRunErrors(t *testing.T) {
	cfg := similarity.DefaultConfig()
	if _, err := Run(nil, cfg, 1, nil); err == nil {
		t.Error("empty corpus accepted")
	}
	if _, err := Run(Corpus(), cfg, 0, nil); err == nil {
		t.Error("zero iterations accepted")
	}
	if _, err := Run(Corpus(), cfg, MaxIterations+1, nil); err == nil {
		t.Error("excess iterations accepted")
	}
	bad := cfg
	bad.BypassThreshold = 2
	if _, err := Run(Corpus(), bad, 1, nil); err == nil {
		t.Error("invalid similarity config accepted")
	}
	dup := Corpus()
	dup[1].ID = dup[0].ID
	if _, err := Run(dup, cfg, 1, nil); err == nil {
		t.Error("duplicate case ID accepted")
	}
	empty := Corpus()
	empty[0].ID = ""
	if _, err := Run(empty, cfg, 1, nil); err == nil {
		t.Error("empty case ID accepted")
	}
}

func TestCorpusIsDeterministicAndFresh(t *testing.T) {
	a, b := Corpus(), Corpus()
	if len(a) != len(b) {
		t.Fatal("corpus size drifted")
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].Owner != b[i].Owner || a[i].Cross != b[i].Cross {
			t.Fatalf("case %d drifted between Corpus() calls", i)
		}
		// Similarity pair and oracle input describe the
		// same cross response.
		if a[i].Oracle.Replay.Exchange.Status != a[i].Cross.Status ||
			a[i].Oracle.Replay.Exchange.ResponseBody != a[i].Cross.Body {
			t.Fatalf("case %q: oracle cross response diverges from similarity pair", a[i].ID)
		}
	}
}

func TestTextLabelsAndNoLeaks(t *testing.T) {
	text := runCorpus(t).Text()
	for _, want := range []string{
		"Autorize-equivalent similarity baseline (reimplementation — not Autorize, not Burp)",
		"live-lab Autorize itself was NOT run (no Burp)",
		"corpus precision is not field precision",
		"similarity baseline: TP 6, FP 11, FN 4, TN 9",
		"deterministic oracle: TP 9, FP 0, FN 1, TN 10",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("report text missing %q", want)
		}
	}
	for _, leak := range []string{"b0la-canary-", "alice.private@example.test", "secret plans"} {
		if strings.Contains(text, leak) {
			t.Errorf("report text leaks %q", leak)
		}
	}
}
