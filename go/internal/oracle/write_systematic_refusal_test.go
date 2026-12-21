package oracle

// Systematic write-leg refusal (wave24 review): the
// stateverify.Run downgrade (401/408/429/3xx/5xx write +
// unchanged object => INCONCLUSIVE) lived only in the
// orchestration layer, so a direct JudgeWrite caller got
// NOT_CONFIRMED state_unchanged — and ConfirmTwice would
// upgrade two such runs to "confirmed enforced" even
// though the endpoint never judged authorization (expired
// attacker session / throttling / login redirect / 5xx
// repeat identically on the second clean run). JudgeWrite
// now mirrors stateverify itself.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func TestJudgeWriteSystematicWriteRefusalUnchangedInconclusive(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	pre := snap(200, `{"id":"1","body":"`+marker+`"}`, marker)
	for _, status := range []int{
		401, 408, 429, // session expiry / throttling
		301, 302, 303, 307, 308, // login redirect
		500, 502, 503, // server error
		-1, 100, 101, 199, // sub-200: never an accepted write
	} {
		d := JudgeWrite(WriteInput{
			OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
			Pre: pre, Post: pre,
			Write: replay.Result{Exchange: models.Exchange{Status: status}},
		})
		if d.Verdict != Inconclusive || d.Rule != RuleStateAmbiguous ||
			d.Reportable || d.Class != ClassObjectDelete {
			t.Errorf("write %d + unchanged: verdict=%s rule=%s class=%s reportable=%v, want INCONCLUSIVE state_ambiguous object_delete (%s)",
				status, d.Verdict, d.Rule, d.Class, d.Reportable, d.Reason)
		}
	}
	// Every write method, not just DELETE: class follows
	// the method and the verdict is still inconclusive.
	for method, class := range map[string]Class{
		"PUT": ClassObjectWrite, "PATCH": ClassObjectWrite,
		"DELETE": ClassObjectDelete, "POST": ClassStateTransition,
	} {
		for _, status := range []int{401, 429} {
			d := JudgeWrite(WriteInput{
				OwnerLabel: "alice", AccessedAs: "bob", Method: method,
				Pre: pre, Post: pre,
				Write: replay.Result{Exchange: models.Exchange{Status: status}},
			})
			if d.Verdict != Inconclusive || d.Rule != RuleStateAmbiguous || d.Class != class {
				t.Errorf("%s write %d + unchanged: verdict=%s rule=%s class=%s, want INCONCLUSIVE state_ambiguous %s",
					method, status, d.Verdict, d.Rule, d.Class, class)
			}
		}
	}
	// Two identical systematic refusals must not become
	// "confirmed enforced" via ConfirmTwice.
	run := func() Decision {
		return JudgeWrite(WriteInput{
			OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
			Pre: pre, Post: pre,
			Write: replay.Result{Exchange: models.Exchange{Status: 429}},
		})
	}
	if d := ConfirmTwice(run(), run()); d.Verdict != Inconclusive || d.Reportable {
		t.Fatalf("ConfirmTwice(systematic, systematic): verdict=%s reportable=%v, want INCONCLUSIVE (%s)",
			d.Verdict, d.Reportable, d.Reason)
	}
}

func TestJudgeWriteGenuineWriteRefusalUnchangedNotConfirmed(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	pre := snap(200, `{"id":"1","body":"`+marker+`"}`, marker)
	// Authenticated-and-refused (403/404/409/422...) and
	// accepted-but-no-op (2xx) stay NOT_CONFIRMED, as does
	// the legacy omitted-Write status 0.
	for _, status := range []int{0, 200, 204, 400, 402, 403, 404, 405, 409, 422, 451} {
		d := JudgeWrite(WriteInput{
			OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
			Pre: pre, Post: pre,
			Write: replay.Result{Exchange: models.Exchange{Status: status}},
		})
		if d.Verdict != NotConfirmed || d.Rule != RuleStateUnchanged || d.Reportable {
			t.Errorf("write %d + unchanged: verdict=%s rule=%s, want NOT_CONFIRMED state_unchanged (%s)",
				status, d.Verdict, d.Rule, d.Reason)
		}
	}
	// Systematic refusal beside a CHANGED state was
	// already unattributed-inconclusive; pin it here so
	// the unchanged guard cannot be read as the only one.
	gone := snap(404, `{"error":"not found"}`, marker)
	for _, status := range []int{401, 429, 503} {
		d := JudgeWrite(WriteInput{
			OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
			Pre: pre, Post: gone,
			Write: replay.Result{Exchange: models.Exchange{Status: status}},
		})
		if d.Verdict != Inconclusive || d.Reportable {
			t.Errorf("write %d + gone: verdict=%s, want INCONCLUSIVE (%s)",
				status, d.Verdict, d.Reason)
		}
	}
}
