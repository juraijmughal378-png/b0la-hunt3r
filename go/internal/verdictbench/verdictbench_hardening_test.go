package verdictbench

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/similarity"
)

// Hardening wave 17 (2026-12-16).

func hardeningCase(id string, vulnerable bool, owner, cross similarity.Response) Case {
	// Oracle replay mirrors the cross response, as Run
	// now requires (review 2026-12-28).
	return Case{ID: id, Shape: "shape", Vulnerable: vulnerable,
		Owner: owner, Cross: cross,
		Oracle: oracle.Input{
			OwnerLabel: "alice", AccessedAs: "bob",
			OwnerStatus: owner.Status,
			Replay: replay.Result{
				OwnerLabel: "alice", AccessedAs: "bob",
				Exchange: models.Exchange{
					IdentityLabel: "bob", Method: "GET",
					Status: cross.Status, ResponseBody: cross.Body,
				},
			},
		}}
}

func TestHardeningSensitivityRowInvalidForConfigSkipped(t *testing.T) {
	// A valid primary config whose not-bypassed threshold sits
	// above the 0.75 sensitivity bypass threshold must not make
	// the whole run error: that row is simply not scoreable.
	cfg := similarity.Config{BypassThreshold: 0.9, NotBypassedThreshold: 0.8,
		DenyPatterns: []string{"forbidden"}}
	cases := []Case{hardeningCase("c1", true,
		similarity.Response{Status: 200, Body: "alpha bravo charlie"},
		similarity.Response{Status: 200, Body: "alpha bravo charlie"})}
	r, err := Run(cases, cfg, 1, nil)
	if err != nil {
		t.Fatalf("Run errored on valid config: %v", err)
	}
	for _, row := range r.Sensitivity {
		if strings.Contains(row.Label, "0.75") {
			t.Fatalf("unscoreable 0.75 row present: %+v", row)
		}
	}
}

func TestHardeningWhitespaceAndControlCaseIDsRejected(t *testing.T) {
	for _, id := range []string{"  ", " a", "a ", "a\nb", "a\x1b[31m"} {
		cases := []Case{hardeningCase(id, false,
			similarity.Response{Status: 200, Body: "x"},
			similarity.Response{Status: 403, Body: "forbidden"})}
		if _, err := Run(cases, similarity.DefaultConfig(), 1, nil); err == nil {
			t.Errorf("case ID %q accepted, want rejection", id)
		}
	}
}

func TestHardeningTextFoldsControlCharacters(t *testing.T) {
	r := Report{CorpusSize: 1, Iterations: 1, Cases: []CaseResult{
		{ID: "evil\n  fake-case GT yes similarity Bypassed!", Vulnerable: false},
	}}
	text := r.Text()
	if strings.Contains(text, "\n  fake-case") {
		t.Fatalf("case ID forged a report line:\n%s", text)
	}
}

func TestHardeningClockBackwardsClampsElapsed(t *testing.T) {
	times := []time.Time{
		time.Unix(100, 0), time.Unix(90, 0),
		time.Unix(100, 0), time.Unix(80, 0),
	}
	i := 0
	clock := func() time.Time { v := times[i]; i++; return v }
	cases := []Case{hardeningCase("c1", false,
		similarity.Response{Status: 200, Body: "alpha"},
		similarity.Response{Status: 403, Body: "forbidden"})}
	r, err := Run(cases, similarity.DefaultConfig(), 1, clock)
	if err != nil {
		t.Fatal(err)
	}
	if r.SimilarityElapsed < 0 || r.OracleElapsed < 0 {
		t.Fatalf("negative elapsed: %v / %v", r.SimilarityElapsed, r.OracleElapsed)
	}
}

func TestHardeningF1ZeroWhenPrecisionAndRecallZero(t *testing.T) {
	m := score([]outcome{
		{vulnerable: true, class: classNegative},
		{vulnerable: false, class: classPositive},
	}, treatIndeterminateAsFlag)
	if m.Precision == nil || *m.Precision != 0 || m.Recall == nil || *m.Recall != 0 {
		t.Fatalf("precision/recall = %v/%v", m.Precision, m.Recall)
	}
	if m.F1 == nil || *m.F1 != 0 {
		t.Fatalf("F1 = %v, want defined 0", m.F1)
	}
}

func TestHardeningCorpusCallsIndependent(t *testing.T) {
	a := Corpus()
	b := Corpus()
	if len(a) == 0 || len(a) != len(b) {
		t.Fatalf("corpus sizes %d/%d", len(a), len(b))
	}
	a[0].ID = "mutated"
	if b[0].ID == "mutated" {
		t.Fatalf("Corpus calls share case storage")
	}
	ids := map[string]bool{}
	for _, c := range b {
		if ids[c.ID] {
			t.Fatalf("duplicate corpus ID %q", c.ID)
		}
		ids[c.ID] = true
	}
}
