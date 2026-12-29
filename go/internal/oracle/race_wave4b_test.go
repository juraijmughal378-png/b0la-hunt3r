package oracle

// Wave 4B (2026-12-22): race-detector coverage. The
// oracle is pure judging over shared package-level
// lookup tables (sensitiveFields, volatileKeys, ...) and
// a shared *canary.Registry; concurrent callers (the
// matrix runner judges replays in parallel) must observe
// identical verdicts with no data race, including while
// fresh canaries are being registered.

import (
	"fmt"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

func TestWave4BOracleConcurrentJudging(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	body := `{"id":"obj-1","email":"alice-private@example.com","body":"` + marker + `"}`
	in := Input{
		OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay:        result(200, body),
		PrivateValues: []PrivateValue{{Field: "email", Value: "alice-private@example.com"}},
	}
	pre := SnapshotFrom(result(200, body), marker)
	post := SnapshotFrom(result(404, `{"error":"not found"}`), marker)
	win := WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE", Pre: pre, Post: post}
	md := MarkerlessDeleteInput{
		OwnerLabel: "alice", AccessedAs: "bob",
		ObjectToken:  `"BasketItem":{"id":12,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":13,"BasketId":14`,
		PreStatus:    200,
		// Array form: duplicate "BasketItem" keys at the
		// top level are parser-ambiguous and no longer
		// judge (lane V second pass, 2026-12-29).
		PreBody:     `{"items":[{"BasketItem":{"id":12,"BasketId":14}},{"BasketItem":{"id":13,"BasketId":14}}]}`,
		WriteStatus: 204,
		PostStatus:  200,
		PostBody:    `{"items":[{"BasketItem":{"id":13,"BasketId":14}}]}`,
	}
	wantJudge := Judge(in)
	wantWrite := JudgeWrite(win)
	wantMarkerless := JudgeMarkerlessDelete(md)
	wantHash := CanonicalHash(body)
	if wantJudge.Verdict != Confirmed || wantWrite.Verdict != Confirmed ||
		wantMarkerless.Verdict != Confirmed {
		t.Fatalf("baseline not confirmed: %+v / %+v / %+v", wantJudge, wantWrite, wantMarkerless)
	}

	const workers, iters = 8, 50
	errs := make(chan error, workers*iters)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if d := Judge(in); d != wantJudge {
					errs <- fmt.Errorf("Judge drift: %+v", d)
				}
				if d := JudgeWrite(win); d != wantWrite {
					errs <- fmt.Errorf("JudgeWrite drift: %+v", d)
				}
				if d := JudgeMarkerlessDelete(md); d != wantMarkerless {
					errs <- fmt.Errorf("JudgeMarkerlessDelete drift: %+v", d)
				}
				if h := CanonicalHash(body); h != wantHash {
					errs <- fmt.Errorf("CanonicalHash drift: %s", h)
				}
				if pvs := ExtractPrivateValues(body); len(pvs) == 0 {
					errs <- fmt.Errorf("ExtractPrivateValues empty")
				}
				// Register fresh canaries for other owners
				// while judging reads the registry.
				if _, err := reg.MintFor(fmt.Sprintf("owner-%d-%d", w, i)); err != nil {
					errs <- err
				}
				_ = canary.Hash(marker)
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
