package oracle

// Wave11A systematic-refusal hardening: the status-only
// systematic guard (401/408/429/3xx/5xx/sub-200) missed
// refusals that never judge authorization in other
// spellings, on both outcomes:
//
//   - unchanged + systematic refusal must be
//     INCONCLUSIVE, never NOT_CONFIRMED (two such runs
//     would ConfirmTwice into "confirmed enforced");
//   - changed + refusal-shaped write must be
//     INCONCLUSIVE unattributed, never CONFIRMED.
//
// Gaps pinned here: 206/407/421/425 write statuses,
// soft-200 systematic bodies (session/token expiry,
// throttling, unauthenticated, envelope codes
// 401/429/503...), a 200 login page / login redirect /
// WWW-Authenticate challenge, further refusal-envelope
// spellings, and the same systematic statuses on the
// owner post-state leg (PUT + post 407 confirmed as
// "ownership transfer"). Genuine soft-200 authz refusals
// (forbidden / permission denied / not found) beside an
// unchanged object stay NOT_CONFIRMED, and a normal
// object representation still confirms a real change.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func wave11aJudge(method string, pre, post Snapshot, status int, body string) Decision {
	return JudgeWrite(WriteInput{
		OwnerLabel: "alice", AccessedAs: "bob", Method: method,
		Pre: pre, Post: post,
		Write: replay.Result{Exchange: models.Exchange{Status: status, ResponseBody: body}},
	})
}

func TestWave11aSystematicWriteStatusesUnchanged(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	pre := snap(200, `{"id":"1","body":"`+marker+`"}`, marker)
	// 206 partial (already unattributed when changed),
	// 407 proxy-auth, 421 misdirected, 425 too-early:
	// none of these ever judged B's right to write.
	for _, status := range []int{206, 407, 421, 425} {
		for _, method := range []string{"PUT", "PATCH", "DELETE", "POST"} {
			d := wave11aJudge(method, pre, pre, status, "")
			if d.Verdict != Inconclusive || d.Rule != RuleStateAmbiguous || d.Reportable {
				t.Errorf("%s write %d + unchanged: verdict=%s rule=%s, want INCONCLUSIVE state_ambiguous (%s)",
					method, status, d.Verdict, d.Rule, d.Reason)
			}
		}
	}
	// Two identical 407s must not become enforced.
	run := func() Decision { return wave11aJudge("DELETE", pre, pre, 407, "") }
	if d := ConfirmTwice(run(), run()); d.Verdict != Inconclusive || d.Reportable {
		t.Fatalf("ConfirmTwice(407, 407): verdict=%s reportable=%v, want INCONCLUSIVE", d.Verdict, d.Reportable)
	}
}

func TestWave11aSystematicWriteBodiesUnchanged(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	pre := snap(200, `{"id":"1","body":"`+marker+`"}`, marker)
	// Soft-200 systematic refusals: the endpoint (or a
	// gateway in front of it) never judged authorization,
	// so an unchanged object is not proof of enforcement.
	for _, body := range []string{
		`{"error":"session expired"}`,
		`{"success":false,"message":"Token expired, please log in again"}`,
		`{"error":{"code":"UNAUTHENTICATED","message":"login required"}}`,
		`{"errors":[{"message":"session not found","extensions":{"code":"UNAUTHENTICATED"}}]}`,
		`{"error":"unauthorized"}`,
		`{"success":false,"message":"authentication required"}`,
		`{"error":"invalid token"}`,
		`{"error":"too many requests, slow down"}`,
		`{"success":false,"message":"rate limit exceeded"}`,
		`{"errors":[{"message":"throttled","extensions":{"code":"RATE_LIMITED"}}]}`,
		`{"error":"service temporarily unavailable"}`,
		`{"status":401,"message":"unauthorized"}`,
		`{"code":429,"message":"slow down"}`,
		`{"status":"503","message":"maintenance"}`,
		`{"data":{"error":"session expired"}}`,
		`{"redirect":"/login?next=/objects/1"}`,
		`{"redirect_url":"https://example.test/signin"}`,
		`<html><body><form action="/login" method="post"><input type="password" name="password"></form></body></html>`,
	} {
		d := wave11aJudge("DELETE", pre, pre, 200, body)
		if d.Verdict != Inconclusive || d.Rule != RuleStateAmbiguous || d.Reportable {
			t.Errorf("write 200 %s + unchanged: verdict=%s rule=%s, want INCONCLUSIVE state_ambiguous (%s)",
				body, d.Verdict, d.Rule, d.Reason)
		}
	}
	// A WWW-Authenticate challenge on a 200 is an auth
	// refusal whatever the body says.
	d := JudgeWrite(WriteInput{
		OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
		Pre: pre, Post: pre,
		Write: replay.Result{Exchange: models.Exchange{Status: 200, ResponseBody: `{}`,
			ResponseHeaders: []models.HeaderRecord{{Name: "WWW-Authenticate", Value: `Bearer realm="api"`, Present: true}}}},
	})
	if d.Verdict != Inconclusive || d.Reportable {
		t.Errorf("write 200 + WWW-Authenticate + unchanged: verdict=%s, want INCONCLUSIVE (%s)", d.Verdict, d.Reason)
	}
	// Genuine soft-200 authz refusals stay NOT_CONFIRMED:
	// B was authenticated and refused / the object is
	// hidden from B. These may ConfirmTwice to enforced.
	for _, body := range []string{
		`{"error":"forbidden"}`,
		`{"success":false,"message":"permission denied"}`,
		`{"error":{"code":"FORBIDDEN","message":"not your object"}}`,
		`{"errors":[{"message":"object not found","extensions":{"code":"NOT_FOUND"}}]}`,
		`{"status":403,"message":"forbidden"}`,
		`{"code":404,"message":"not found"}`,
		`{"success":false,"message":"validation failed"}`,
	} {
		d := wave11aJudge("DELETE", pre, pre, 200, body)
		if d.Verdict != NotConfirmed || d.Rule != RuleStateUnchanged || d.Reportable {
			t.Errorf("write 200 %s + unchanged: verdict=%s rule=%s, want NOT_CONFIRMED state_unchanged (%s)",
				body, d.Verdict, d.Rule, d.Reason)
		}
	}
}

func TestWave11aRefusalWriteChangedUnattributed(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	pre := snap(200, `{"id":"1","body":"`+marker+`"}`, marker)
	gone := snap(404, `{"error":"not found"}`, marker)
	// A changed state beside any refusal-shaped write —
	// systematic or genuine, in any spelling — is
	// unattributed, never a confirmed delete/write.
	for _, body := range []string{
		`{"success":0}`,
		`{"ok":0,"message":"forbidden"}`,
		`{"success":"failed"}`,
		`{"error_code":"FORBIDDEN"}`,
		`{"errorCode":403}`,
		`{"code":"PERMISSION_DENIED","message":"no"}`,
		`{"result":"error","message":"forbidden"}`,
		`{"outcome":"denied"}`,
		`{"rejected":true}`,
		`{"allowed":false}`,
		`{"authorized":false}`,
		`{"redirect":"/login"}`,
		`<html><body><form action="/login"><input type="password"></form></body></html>`,
	} {
		for _, method := range []string{"DELETE", "PUT"} {
			d := wave11aJudge(method, pre, gone, 200, body)
			if d.Verdict != Inconclusive || d.Reportable {
				t.Errorf("%s write 200 %s + gone: verdict=%s, want INCONCLUSIVE unattributed (%s)",
					method, body, d.Verdict, d.Reason)
			}
		}
	}
	// Contrast: a normal object representation (success
	// spellings, an object's own state field) beside a
	// gone post-state still confirms.
	for _, body := range []string{
		`{"id":"1","deleted":true,"error":null}`,
		`{"success":true,"data":{"id":"1"}}`,
		`{"code":"OK","status":"deleted"}`,
		`{"id":"1","status":"approved","allowed":true}`,
	} {
		d := wave11aJudge("DELETE", pre, gone, 200, body)
		if d.Verdict != Confirmed || d.Class != ClassObjectDelete {
			t.Errorf("write 200 %s + gone: verdict=%s class=%s, want CONFIRMED object_delete (%s)",
				body, d.Verdict, d.Class, d.Reason)
		}
	}
}

func TestWave11aSystematicPostStatuses(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	pre := snap(200, `{"id":"1","body":"`+marker+`"}`, marker)
	// Owner post-state 407/421/425 is a proxy/routing/
	// timing refusal, not the ownership-transfer shape:
	// no method may confirm on it (PUT previously did).
	for _, status := range []int{407, 421, 425} {
		post := snap(status, `{"error":"proxy authentication required"}`, marker)
		for _, method := range []string{"PUT", "PATCH", "DELETE", "POST"} {
			d := wave11aJudge(method, pre, post, 204, "")
			if d.Verdict != Inconclusive || d.Reportable {
				t.Errorf("%s + post %d: verdict=%s, want INCONCLUSIVE (%s)",
					method, status, d.Verdict, d.Reason)
			}
		}
	}
}

func TestWave11aMarkerlessSystematicRefusal(t *testing.T) {
	in := MarkerlessDeleteInput{
		OwnerLabel: "alice", AccessedAs: "bob",
		ObjectToken:  `"BasketItem":{"id":12,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":13,"BasketId":14`,
		PreStatus:    200, WriteStatus: 200, PostStatus: 200,
		PreBody:  `{"items":[{"BasketItem":{"id":12,"BasketId":14}},{"BasketItem":{"id":13,"BasketId":14}}]}`,
		PostBody: `{"items":[{"BasketItem":{"id":12,"BasketId":14}},{"BasketItem":{"id":13,"BasketId":14}}]}`,
	}
	// Intact object beside a systematic soft-200 refusal
	// or a 407: inconclusive, not "refused or no-op".
	for _, tc := range []struct {
		status int
		body   string
	}{
		{407, ""}, {206, ""}, {425, ""},
		{200, `{"error":"session expired"}`},
		{200, `{"status":429,"message":"slow down"}`},
	} {
		in.WriteStatus, in.WriteBody = tc.status, tc.body
		if d := JudgeMarkerlessDelete(in); d.Verdict != Inconclusive || d.Reportable {
			t.Errorf("markerless intact, write %d %s: verdict=%s, want INCONCLUSIVE (%s)",
				tc.status, tc.body, d.Verdict, d.Reason)
		}
	}
	// Gone object beside a login-redirect write body is
	// unattributed, not a confirmed delete.
	in.PostBody = `{"items":[{"BasketItem":{"id":13,"BasketId":14}}]}`
	in.WriteStatus, in.WriteBody = 200, `{"redirect":"/login"}`
	if d := JudgeMarkerlessDelete(in); d.Verdict != Inconclusive || d.Reportable {
		t.Errorf("markerless gone, login-redirect write: verdict=%s, want INCONCLUSIVE (%s)", d.Verdict, d.Reason)
	}
	// Contrast: genuine refusal, intact object, stays
	// NOT_CONFIRMED.
	in.PostBody = in.PreBody
	in.WriteStatus, in.WriteBody = 403, `{"error":"forbidden"}`
	if d := JudgeMarkerlessDelete(in); d.Verdict != NotConfirmed {
		t.Errorf("markerless intact, genuine 403: verdict=%s, want NOT_CONFIRMED (%s)", d.Verdict, d.Reason)
	}
}
