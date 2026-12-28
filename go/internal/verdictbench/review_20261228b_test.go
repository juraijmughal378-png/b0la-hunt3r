package verdictbench

// Adversarial review 2026-12-28 (wave AF, second pass):
// benchmark honesty. The harness claims both judges run
// over identical cases, and the corpus test pins that
// the oracle replay is the same cross response the
// similarity pair carries — but Run never enforced it
// for caller-supplied cases. A case could hand the
// similarity baseline a defended 403 while the oracle
// judged a canary-leaking 200 (or the reverse),
// manufacturing an oracle TP beside a similarity FN
// from two different responses.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/similarity"
)

func TestReview20261228bRunRejectsDivergentCrossResponse(t *testing.T) {
	cfg := similarity.DefaultConfig()

	// Similarity sees a refusal; oracle replay still
	// carries the leaking body from the corpus case.
	divergent := Corpus()[0]
	divergent.Cross = similarity.Response{Status: 403, Body: `{"error":"forbidden"}`}
	if _, err := Run([]Case{divergent}, cfg, 1, nil); err == nil {
		t.Error("Run accepted case where oracle replay diverges from similarity cross response")
	}

	// Same status, different body in the oracle replay.
	bodySwap := Corpus()[0]
	bodySwap.Oracle.Replay.Exchange.ResponseBody = `{"error":"forbidden"}`
	if _, err := Run([]Case{bodySwap}, cfg, 1, nil); err == nil {
		t.Error("Run accepted oracle replay body differing from cross body")
	}

	// Owner baseline the oracle is told about must be
	// the owner response the similarity pair carries:
	// a fabricated owner status can turn a non-standard
	// refusal into a decided defended verdict.
	ownerSwap := Corpus()[0]
	ownerSwap.Oracle.OwnerStatus = 500
	if _, err := Run([]Case{ownerSwap}, cfg, 1, nil); err == nil {
		t.Error("Run accepted oracle OwnerStatus differing from owner response status")
	}

	// Positive controls: the untouched corpus case and
	// the full corpus still run, with pinned metrics.
	r, err := Run([]Case{Corpus()[0]}, cfg, 1, nil)
	if err != nil {
		t.Fatalf("untouched corpus case refused: %v", err)
	}
	if r.Oracle.TruePositives != 1 || r.Similarity.TruePositives != 1 {
		t.Errorf("single-case metrics changed: sim %+v oracle %+v", r.Similarity, r.Oracle)
	}
	full, err := Run(Corpus(), cfg, 1, nil)
	if err != nil {
		t.Fatalf("full corpus refused: %v", err)
	}
	if full.CorpusSize != 30 || full.Oracle.TruePositives != 9 ||
		full.Similarity.TruePositives != 6 {
		t.Errorf("corpus metrics changed: size %d sim %+v oracle %+v",
			full.CorpusSize, full.Similarity, full.Oracle)
	}
}
