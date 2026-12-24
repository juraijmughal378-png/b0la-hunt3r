package oracle

// Adversarial review (2026-12-23) of lane A's shared.go
// + systematic refusal. Holes reproduced before the fix:
//
//   - False downgrade: a none/revoked/pending/deny share
//     entry, or a denied_users list beside a plain share,
//     downgraded a real leak; a viewer-only share
//     downgraded a viewer DELETE (privilege escalation).
//   - Bypass (false CONFIRMED): GraphQL edges/node
//     collaborators, comma-list shared_with, allowed_users,
//     can_view, public_read visibility and numeric sharee
//     ids were not recognised as sharing at all.
//   - Systematic bypass: {"message":"Please log in"} and
//     kin were no refusal shape (the systematic scan is
//     gated on refusalPhrases, which lacked them) —
//     unchanged judged enforced, changed confirmed; a
//     meta-wrapped session-expired likewise; read-side
//     401 judged refused while the write path already
//     treated it systematic, so an expired B session
//     "confirmed enforcement" twice; unchanged beside
//     413 judged enforced.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func TestReviewSharedNegatedGrantStillLeaks(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	for _, body := range []string{
		`{"body":"` + marker + `","collaborators":[{"username":"bob","role":"none"}]}`,
		`{"body":"` + marker + `","permissions":{"bob":"revoked"}}`,
		`{"body":"` + marker + `","permissions":{"bob":false}}`,
		`{"body":"` + marker + `","acl":[{"principal":"bob","effect":"deny"}]}`,
		`{"body":"` + marker + `","shared_with":[{"username":"bob","status":"pending"}]}`,
		`{"body":"` + marker + `","shared_with":["bob"],"denied_users":["bob"]}`,
		`{"body":"` + marker + `","visibility":"public","blocked_users":["bob"]}`,
		`{"body":"` + marker + `","invitees":["bob"]}`,
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if d.Verdict != Confirmed {
			t.Errorf("negated grant %q: got %s/%s, want CONFIRMED", body, d.Verdict, d.Rule)
		}
	}
	// Deny veto on the write path too.
	gone := laneASnap(404, `{"error":"not found"}`, marker)
	pre := laneASnap(200, `{"id":"1","body":"`+marker+`","shared_with":["bob"],"denied_users":["bob"]}`, marker)
	if d := laneAWrite("DELETE", pre, gone, 204, ""); d.Verdict != Confirmed {
		t.Errorf("denied sharee delete: %+v", d)
	}
}

func TestReviewSharedViewerDeleteStillConfirms(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	gone := laneASnap(404, `{"error":"not found"}`, marker)
	for _, preBody := range []string{
		`{"id":"1","body":"` + marker + `","viewers":["bob"]}`,
		`{"id":"1","body":"` + marker + `","can_view":["bob"]}`,
		`{"id":"1","body":"` + marker + `","collaborators":[{"username":"bob","role":"viewer"}]}`,
		`{"id":"1","body":"` + marker + `","permissions":{"bob":"read"}}`,
	} {
		// Read by the viewer is legitimate...
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, preBody)})
		if d.Verdict != Inconclusive || d.Rule != RuleSharedBaseline {
			t.Errorf("viewer read %q: got %s/%s", preBody, d.Verdict, d.Rule)
		}
		// ...deleting is not.
		pre := laneASnap(200, preBody, marker)
		if !pre.SharedWith("bob") || pre.SharedWriteWith("bob") {
			t.Errorf("viewer snapshot binding %q: %+v", preBody, pre)
		}
		if d := laneAWrite("DELETE", pre, gone, 204, ""); d.Verdict != Confirmed {
			t.Errorf("viewer delete %q: got %s/%s, want CONFIRMED", preBody, d.Verdict, d.Rule)
		}
	}
	// Editor / unstated capability still downgrades a delete.
	for _, preBody := range []string{
		`{"id":"1","body":"` + marker + `","editors":["bob"]}`,
		`{"id":"1","body":"` + marker + `","viewers":["bob"],"editors":["bob"]}`,
		`{"id":"1","body":"` + marker + `","shared_with":["bob"]}`,
	} {
		pre := laneASnap(200, preBody, marker)
		if d := laneAWrite("DELETE", pre, gone, 204, ""); d.Verdict != Inconclusive {
			t.Errorf("editor/unstated delete %q: got %s/%s", preBody, d.Verdict, d.Rule)
		}
	}
	// Markerless: viewer share does not downgrade, editor does.
	obj := `"BasketItem":{"id":12,"BasketId":14}`
	ctl := `"BasketItem":{"id":13,"BasketId":14}`
	base := MarkerlessDeleteInput{
		OwnerLabel: "alice", AccessedAs: "bob",
		ObjectToken: obj, ControlToken: ctl,
		PreStatus: 200, WriteStatus: 200, WriteBody: `{}`,
		PostStatus: 200, PostBody: `{"items":[{` + ctl + `}]}`,
	}
	viewer := base
	viewer.PreBody = `{"items":[{` + obj + `,"viewers":["bob"]},{` + ctl + `}]}`
	if d := JudgeMarkerlessDelete(viewer); d.Verdict != Confirmed {
		t.Errorf("markerless viewer delete: %+v", d)
	}
	editor := base
	editor.PreBody = `{"items":[{` + obj + `,"editors":["bob"]},{` + ctl + `}]}`
	if d := JudgeMarkerlessDelete(editor); d.Verdict != Inconclusive {
		t.Errorf("markerless editor delete: %+v", d)
	}
}

func TestReviewSharedSpellingsDowngrade(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	for _, body := range []string{
		`{"body":"` + marker + `","collaborators":{"edges":[{"node":{"username":"bob","role":"editor"}}]}}`,
		`{"body":"` + marker + `","shared_with":"bob,carol"}`,
		`{"body":"` + marker + `","allowed_users":["bob"]}`,
		`{"body":"` + marker + `","can_view":["bob"]}`,
		`{"body":"` + marker + `","visibility":"public_read"}`,
		`{"body":"` + marker + `","collaborators":[{"user":{"username":"bob"}}]}`,
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if d.Verdict != Inconclusive {
			t.Errorf("shared spelling %q: got %s/%s, want INCONCLUSIVE", body, d.Verdict, d.Rule)
		}
	}
	// Numeric sharee id binds a numeric accessed-as label
	// on the write path.
	gone := laneASnap(404, `{"error":"not found"}`, marker)
	pre := laneASnap(200, `{"id":"1","body":"`+marker+`","shared_with":[123]}`, marker)
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "123", Method: "DELETE",
		Pre: pre, Post: gone, Write: replay.Result{AccessedAs: "123", Exchange: models.Exchange{Status: 204}}})
	if d.Verdict != Inconclusive || d.Rule != RuleSharedBaseline {
		t.Errorf("numeric sharee delete: %+v", d)
	}
}

func TestReviewSystematicSpellings(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	pre := laneASnap(200, `{"id":"1","body":"`+marker+`"}`, marker)
	gone := laneASnap(404, `{"error":"not found"}`, marker)
	for _, body := range []string{
		`{"message":"Please log in"}`,
		`{"message":"auth required"}`,
		`{"message":"Please authenticate"}`,
		`{"message":"not logged in"}`,
		`{"message":"session timeout"}`,
		`{"message":"JWT expired"}`,
		`{"message":"token invalid"}`,
		`{"message":"missing authorization header"}`,
		`{"message":"captcha required"}`,
		`{"message":"try again later"}`,
		`{"message":"quota exceeded"}`,
		`{"message":"account locked"}`,
		`{"message":"CSRF token mismatch"}`,
		`{"message":"credentials expired"}`,
		`{"meta":{"message":"session expired"}}`,
		`{"data":null,"errors":[{"message":"x","extensions":{"code":"AUTHENTICATION_FAILED"}}]}`,
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if d.Verdict != Inconclusive || d.Rule != RuleSystematicRefusal {
			t.Errorf("read systematic %q: got %s/%s", body, d.Verdict, d.Rule)
		}
		if d := laneAWrite("DELETE", pre, pre, 200, body); d.Verdict != Inconclusive {
			t.Errorf("unchanged + systematic %q: got %s/%s", body, d.Verdict, d.Rule)
		}
		if d := laneAWrite("DELETE", pre, gone, 200, body); d.Verdict != Inconclusive {
			t.Errorf("changed + systematic %q: got %s/%s, want unattributed", body, d.Verdict, d.Rule)
		}
	}
	// Read-side 401 is systematic, twice is not enforcement.
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(401, `{"error":"unauthorized"}`)})
	if d.Verdict != Inconclusive || d.Rule != RuleSystematicRefusal {
		t.Errorf("read 401: got %s/%s", d.Verdict, d.Rule)
	}
	if c := ConfirmTwice(d, d); c.Verdict != Inconclusive {
		t.Errorf("read 401 twice: %+v", c)
	}
	// Request-shape statuses unchanged: not enforcement.
	for _, status := range []int{411, 413, 415, 431} {
		if d := laneAWrite("DELETE", pre, pre, status, `{"error":"x"}`); d.Verdict != Inconclusive {
			t.Errorf("unchanged + status %d: got %s/%s", status, d.Verdict, d.Rule)
		}
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(status, `{"error":"x"}`)})
		if d.Verdict != Inconclusive || d.Rule != RuleSystematicRefusal {
			t.Errorf("read status %d: got %s/%s", status, d.Verdict, d.Rule)
		}
	}
	// Genuine refusals still judge enforced.
	for _, body := range []string{`{"message":"Forbidden"}`, `{"message":"Permission denied"}`} {
		if d := laneAWrite("DELETE", pre, pre, 200, body); d.Verdict != NotConfirmed {
			t.Errorf("unchanged + genuine %q: got %s/%s", body, d.Verdict, d.Rule)
		}
	}
}
