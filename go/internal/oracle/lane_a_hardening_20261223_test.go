package oracle

// Lane A (2026-12-23): false-CONFIRMED / false-enforced
// hardening for soft-200 shapes, shared-by-design
// declarations and systematic refusals.
//
// Holes closed here, each reproduced before the fix:
//   - Judge read: a soft-200 systematic refusal
//     ({"success":false,"error":"session expired"},
//     {"message":"Unauthorized"}, a login page, ...)
//     with no marker judged NOT_CONFIRMED, so two runs
//     "confirmed enforcement" of an endpoint that never
//     judged authorization.
//   - Judge/JudgeWrite/markerless: an object declaring
//     itself shared with B or public confirmed as BOLA
//     when B received/deleted it legitimately.
//   - JudgeWrite: a refusal spelled {"message":
//     "Forbidden"} / {"detail":...} / plain text / XML /
//     array / payload-wrapped beside a changed state
//     still confirmed (change unattributed), and a
//     post-state soft-error shell carrying the marker
//     confirmed as alteration on hash change alone.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func laneASnap(status int, body, marker string) Snapshot {
	return SnapshotFrom(replay.Result{Exchange: models.Exchange{
		Status: status, ResponseBody: body}}, marker)
}

func laneAWrite(method string, pre, post Snapshot, writeStatus int, writeBody string) Decision {
	return JudgeWrite(WriteInput{
		OwnerLabel: "alice", AccessedAs: "bob", Method: method,
		Pre: pre, Post: post,
		Write: replay.Result{AccessedAs: "bob", Exchange: models.Exchange{
			Status: writeStatus, ResponseBody: writeBody}},
	})
}

func TestLaneAJudgeSoft200SystematicRefusalInconclusive(t *testing.T) {
	reg, _ := registryWith(t, "alice")
	for _, body := range []string{
		`{"success":false,"error":"session expired"}`,
		`{"status":429,"message":"slow down"}`,
		`{"message":"Unauthorized"}`,
		`{"detail":"Token expired"}`,
		`{"error_message":"login required"}`,
		`session expired, please log in`,
		`<html><form action="/login"><input type="password"></form></html>`,
		`{"redirect":"/login"}`,
		`{"data":null,"errors":[{"message":"x","extensions":{"code":"UNAUTHENTICATED"}}]}`,
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if d.Verdict != Inconclusive || d.Rule != RuleSystematicRefusal {
			t.Errorf("soft-200 systematic %q: got %s/%s, want INCONCLUSIVE/%s",
				body, d.Verdict, d.Rule, RuleSystematicRefusal)
		}
		// Twice is still not enforcement.
		if c := ConfirmTwice(d, d); c.Verdict != Inconclusive || c.Reportable {
			t.Errorf("soft-200 systematic %q twice: %+v", body, c)
		}
	}
	// Auth challenge header on a 200.
	r := result(200, `{"id":"1"}`)
	r.Exchange.ResponseHeaders = []models.HeaderRecord{
		{Name: "WWW-Authenticate", Value: "Bearer", Present: true}}
	if d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: r}); d.Verdict != Inconclusive || d.Rule != RuleSystematicRefusal {
		t.Errorf("200 + WWW-Authenticate: %+v", d)
	}
	// Systematic statuses name the rule, not unproven_2xx.
	for _, status := range []int{407, 408, 421, 425, 429} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(status, `{"error":"x"}`)})
		if d.Verdict != Inconclusive || d.Rule != RuleSystematicRefusal {
			t.Errorf("status %d: got %s/%s", status, d.Verdict, d.Rule)
		}
	}
}

func TestLaneAJudgeSoft200GenuineRefusalNotConfirmed(t *testing.T) {
	reg, _ := registryWith(t, "alice")
	for _, body := range []string{
		`{"success":false,"error":"forbidden"}`,
		`{"message":"Permission denied"}`,
		`{"detail":"Access denied"}`,
		`Forbidden`,
		`{"data":{"node":null},"errors":[{"message":"FORBIDDEN","extensions":{"code":"FORBIDDEN"}}]}`,
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if d.Verdict != NotConfirmed || d.Rule != RuleRefused {
			t.Errorf("soft-200 genuine refusal %q: got %s/%s, want NOT_CONFIRMED/%s",
				body, d.Verdict, d.Rule, RuleRefused)
		}
	}
	// An ordinary object body is still no_private_data,
	// and a success message is not a refusal.
	for _, body := range []string{
		`{"id":"note-1","owner":"alice","body":"public summary"}`,
		`{"message":"deleted successfully"}`,
		`{"id":"1","message":"Forbidden","body":"a story about a forbidden door"}`,
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if d.Verdict != NotConfirmed || d.Rule != RuleNoPrivateData {
			t.Errorf("ordinary 2xx %q: got %s/%s, want NOT_CONFIRMED/%s",
				body, d.Verdict, d.Rule, RuleNoPrivateData)
		}
	}
}

func TestLaneAJudgeSharedByDesignDowngrades(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	shared := []string{
		`{"id":"1","body":"` + marker + `","shared_with":["bob"]}`,
		`{"id":"1","body":"` + marker + `","sharedWith":"bob"}`,
		`{"id":"1","body":"` + marker + `","collaborators":[{"username":"bob","role":"editor"}]}`,
		`{"id":"1","body":"` + marker + `","permissions":{"bob":"editor"}}`,
		`{"data":{"id":"1","body":"` + marker + `"},"shared_with":["bob"]}`,
	}
	for _, body := range shared {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if d.Verdict != Inconclusive || d.Rule != RuleSharedBaseline {
			t.Errorf("shared-with-bob %q: got %s/%s", body, d.Verdict, d.Rule)
		}
		if c := ConfirmTwice(d, d); c.Reportable || c.Verdict == Confirmed {
			t.Errorf("shared-with-bob %q twice reportable: %+v", body, c)
		}
	}
	public := []string{
		`{"id":"1","body":"` + marker + `","visibility":"public"}`,
		`{"id":"1","body":"` + marker + `","is_public":true}`,
		`{"id":"1","body":"` + marker + `","shared_with":["everyone"]}`,
		`{"id":"1","body":"` + marker + `","access_level":"anyone_with_link"}`,
	}
	for _, body := range public {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if d.Verdict != Inconclusive || d.Rule != RulePublicAccess {
			t.Errorf("public %q: got %s/%s", body, d.Verdict, d.Rule)
		}
	}
	// Shared with a third party only, a public sibling,
	// or a bare is_shared flag: still a leak to bob.
	leaks := []string{
		`{"id":"1","body":"` + marker + `","shared_with":["carol"]}`,
		`{"id":"1","body":"` + marker + `","visibility":"shared","shared_with":["carol"]}`,
		`{"id":"1","body":"` + marker + `","is_shared":true}`,
		`{"items":[{"id":"2","visibility":"public","body":"sibling"},` +
			`{"id":"1","body":"` + marker + `"}]}`,
		`{"id":"1","body":"` + marker + `","collaborators":[{"role":"editor"}]}`,
	}
	for _, body := range leaks {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)})
		if d.Verdict != Confirmed {
			t.Errorf("leak %q: got %s/%s, want CONFIRMED", body, d.Verdict, d.Rule)
		}
	}
	// Private value inside a shared-with-bob object.
	pv := []PrivateValue{{Field: "email", Value: "alice-private@example.com"}}
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv,
		Replay: result(200, `{"email":"alice-private@example.com","shared_with":["bob"]}`)})
	if d.Verdict != Inconclusive || d.Rule != RuleSharedBaseline {
		t.Errorf("private value shared-with-bob: %+v", d)
	}
}

func TestLaneAJudgeWriteSharedByDesignDowngrades(t *testing.T) {
	_, marker := registryWith(t, "alice")
	gone := laneASnap(404, `{"error":"not found"}`, marker)
	for _, preBody := range []string{
		`{"id":"1","body":"` + marker + `","shared_with":["bob"]}`,
		`{"id":"1","body":"` + marker + `","visibility":"public"}`,
		`{"id":"1","body":"` + marker + `","is_public":true}`,
	} {
		pre := laneASnap(200, preBody, marker)
		d := laneAWrite("DELETE", pre, gone, 204, "")
		if d.Verdict != Inconclusive ||
			(d.Rule != RuleSharedBaseline && d.Rule != RulePublicAccess) {
			t.Errorf("shared/public pre %q delete: got %s/%s", preBody, d.Verdict, d.Rule)
		}
		// Unchanged beside a shared declaration is not
		// enforcement proof either.
		d = laneAWrite("DELETE", pre, pre, 403, `{"error":"forbidden"}`)
		if d.Verdict != Inconclusive {
			t.Errorf("shared/public pre %q unchanged: got %s/%s", preBody, d.Verdict, d.Rule)
		}
	}
	// Shared with carol only: bob's delete still confirms.
	pre := laneASnap(200, `{"id":"1","body":"`+marker+`","shared_with":["carol"]}`, marker)
	if d := laneAWrite("DELETE", pre, gone, 204, ""); d.Verdict != Confirmed {
		t.Errorf("shared-with-carol delete: %+v", d)
	}
	if !pre.SharedWith("carol") || pre.SharedWith("bob") || pre.PublicAccess {
		t.Errorf("snapshot sharing binding wrong: %+v", pre)
	}
}

func TestLaneAJudgeWriteRefusalSpellingsUnattributed(t *testing.T) {
	_, marker := registryWith(t, "alice")
	pre := laneASnap(200, `{"id":"1","body":"`+marker+`"}`, marker)
	gone := laneASnap(404, `{"error":"not found"}`, marker)
	for _, wb := range []string{
		"Forbidden", "Permission denied", "403 Forbidden",
		`{"message":"Forbidden"}`, `{"detail":"Access denied"}`,
		`{"error_message":"forbidden"}`,
		`[{"error":"forbidden"}]`,
		`{"payload":{"error":"forbidden"}}`,
		`<error><code>403</code><message>forbidden</message></error>`,
	} {
		d := laneAWrite("DELETE", pre, gone, 200, wb)
		if d.Verdict != Inconclusive {
			t.Errorf("refusal body %q + gone: got %s/%s, want INCONCLUSIVE",
				wb, d.Verdict, d.Rule)
		}
	}
	// A success message beside a proven delete still
	// confirms: the refusal scan must not eat real writes.
	for _, wb := range []string{
		`{"message":"deleted successfully"}`,
		`{"id":"1","message":"Forbidden","body":"content"}`,
		`deleted`,
	} {
		d := laneAWrite("DELETE", pre, gone, 200, wb)
		if d.Verdict != Confirmed {
			t.Errorf("success body %q + gone: got %s/%s, want CONFIRMED",
				wb, d.Verdict, d.Rule)
		}
	}
	// Unchanged beside a systematic spelling is not
	// enforcement; beside a genuine refusal it is.
	for _, wb := range []string{
		"session expired", "slow down",
		`{"message":"Unauthorized"}`, `{"detail":"rate limit exceeded"}`,
	} {
		d := laneAWrite("DELETE", pre, pre, 200, wb)
		if d.Verdict != Inconclusive {
			t.Errorf("unchanged + systematic %q: got %s/%s", wb, d.Verdict, d.Rule)
		}
	}
	for _, wb := range []string{"Forbidden", `{"message":"Permission denied"}`} {
		d := laneAWrite("DELETE", pre, pre, 200, wb)
		if d.Verdict != NotConfirmed {
			t.Errorf("unchanged + genuine refusal %q: got %s/%s", wb, d.Verdict, d.Rule)
		}
	}
}

func TestLaneAJudgeWritePostSoftErrorShell(t *testing.T) {
	_, marker := registryWith(t, "alice")
	pre := laneASnap(200, `{"id":"1","body":"`+marker+`"}`, marker)
	// Post-state refusal shells carrying the marker:
	// hash differs from pre, but a shell is not an
	// alteration.
	for _, pb := range []string{
		`{"status":"error","message":"session expired","id":"1","body":"` + marker + `"}`,
		`{"result":{"error":"session expired","id":"1","body":"` + marker + `"}}`,
		`{"error_code":"SESSION_EXPIRED","id":"1","body":"` + marker + `"}`,
		`{"status":401,"id":"1","body":"` + marker + `"}`,
		`{"payload":{"success":false,"id":"1","body":"` + marker + `"}}`,
	} {
		post := laneASnap(200, pb, marker)
		d := laneAWrite("PUT", pre, post, 200, `{}`)
		if d.Verdict != Inconclusive {
			t.Errorf("post shell %q: got %s/%s, want INCONCLUSIVE", pb, d.Verdict, d.Rule)
		}
	}
	// Auth challenge on the post read, marker intact but
	// content moved: systematic, not alteration.
	post := SnapshotFrom(replay.Result{Exchange: models.Exchange{
		Status: 200, ResponseBody: `{"id":"1","body":"` + marker + `","extra":1}`,
		ResponseHeaders: []models.HeaderRecord{
			{Name: "WWW-Authenticate", Value: "Bearer", Present: true}},
	}}, marker)
	if d := laneAWrite("PUT", pre, post, 200, `{}`); d.Verdict != Inconclusive {
		t.Errorf("post auth challenge: %+v", d)
	}
	// Auth challenge on the pre read: no baseline.
	challengedPre := SnapshotFrom(replay.Result{Exchange: models.Exchange{
		Status: 200, ResponseBody: `{"id":"1","body":"` + marker + `"}`,
		ResponseHeaders: []models.HeaderRecord{
			{Name: "WWW-Authenticate", Value: "Bearer", Present: true}},
	}}, marker)
	gone := laneASnap(404, `{"error":"not found"}`, marker)
	if d := laneAWrite("DELETE", challengedPre, gone, 204, ""); d.Verdict != Inconclusive ||
		d.Rule != RuleNoPreState {
		t.Errorf("pre auth challenge: %+v", d)
	}
}

func TestLaneAMarkerlessSharedAndRefusalSpellings(t *testing.T) {
	obj := `"BasketItem":{"id":12,"BasketId":14}`
	ctl := `"BasketItem":{"id":13,"BasketId":14}`
	base := MarkerlessDeleteInput{
		OwnerLabel: "alice", AccessedAs: "bob",
		ObjectToken: obj, ControlToken: ctl,
		PreStatus: 200, PreBody: `{"items":[{` + obj + `},{` + ctl + `}]}`,
		WriteStatus: 200, WriteBody: `{}`,
		PostStatus: 200, PostBody: `{"items":[{` + ctl + `}]}`,
	}
	if d := JudgeMarkerlessDelete(base); d.Verdict != Confirmed {
		t.Fatalf("baseline markerless delete: %+v", d)
	}
	shared := base
	shared.PreBody = `{"items":[{` + obj + `,"shared_with":["bob"]},{` + ctl + `}]}`
	if d := JudgeMarkerlessDelete(shared); d.Verdict != Inconclusive ||
		d.Rule != RuleSharedBaseline {
		t.Errorf("markerless shared-with-bob: %+v", d)
	}
	public := base
	public.PreBody = `{"items":[{` + obj + `,"visibility":"public"},{` + ctl + `}]}`
	if d := JudgeMarkerlessDelete(public); d.Verdict != Inconclusive ||
		d.Rule != RulePublicAccess {
		t.Errorf("markerless public: %+v", d)
	}
	// Message-spelled refusal beside a gone object:
	// unattributed, not a confirmed delete.
	refused := base
	refused.WriteBody = `{"message":"Forbidden"}`
	if d := JudgeMarkerlessDelete(refused); d.Verdict != Inconclusive {
		t.Errorf("markerless message-forbidden gone: %+v", d)
	}
	// Plain-text systematic beside an intact object:
	// not enforcement.
	intact := base
	intact.PostBody = base.PreBody
	intact.WriteBody = "session expired"
	if d := JudgeMarkerlessDelete(intact); d.Verdict != Inconclusive {
		t.Errorf("markerless intact + session expired: %+v", d)
	}
}
