package oracle

// Adversarial review 2026-12-26 (Week 4 oracle lane):
// false-CONFIRMED / false-enforced shapes. Each group
// below first reproduced a hole, then pinned the fix;
// held-out positive controls prove real proofs and
// genuine refusals still judge as before.

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Systematic refusals in spellings the phrase lists did
// not know: DRF credentials-not-provided, "token has
// expired", session-ended/signed-out, too-many-attempts
// throttling, re-authenticate, AWS/Azure/JWT shapes and
// code-only envelopes. Beside no private data each was
// judged NOT_CONFIRMED (enforcement proven) although
// authorization was never judged, and each repeats
// identically on the second clean run.
var review20261226SystematicBodies = []string{
	`{"detail":"Authentication credentials were not provided."}`,
	`{"message":"Token has expired"}`,
	`{"error":"invalid_grant","error_description":"Token has expired"}`,
	`{"error":"invalid_grant"}`,
	`{"message":"Your session has ended"}`,
	`{"message":"You have been signed out"}`,
	`{"message":"You have been logged out"}`,
	`{"message":"Too many attempts, please wait"}`,
	`{"message":"Please re-authenticate"}`,
	`{"__type":"ExpiredTokenException","message":"The security token included in the request is expired"}`,
	`{"error":{"code":"InvalidAuthenticationToken","message":"The access token is expired."}}`,
	`{"message":"invalid signature"}`,
	`{"message":"jwt malformed"}`,
	`{"code":"TOO_MANY_ATTEMPTS"}`,
	`{"code":"SESSION_ENDED","message":"bye"}`,
	`{"errors":[{"extensions":{"code":"AUTHENTICATION_REQUIRED"}}]}`,
	`Token has expired`,
	`Your session has ended`,
	`Too many attempts`,
}

func TestReview20261226SystematicSpellingsJudge(t *testing.T) {
	for _, body := range review20261226SystematicBodies {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
			Replay: result(200, body)})
		if d.Verdict != Inconclusive || d.Rule != RuleSystematicRefusal {
			t.Errorf("soft-200 %q: got %s/%s, want INCONCLUSIVE/systematic_refusal (%s)",
				body, d.Verdict, d.Rule, d.Reason)
		}
	}
}

func TestReview20261226SystematicSpellingsJudgeWrite(t *testing.T) {
	marker, _ := canary.Mint()
	pre := snap(200, `{"id":"obj-1","body":"`+marker+`"}`, marker)
	for _, body := range review20261226SystematicBodies {
		d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
			Method: "DELETE", Pre: pre, Post: pre,
			Write: replay.Result{Exchange: models.Exchange{Status: 200, ResponseBody: body}}})
		if d.Verdict != Inconclusive {
			t.Errorf("unchanged beside soft-200 %q: got %s/%s, want INCONCLUSIVE (%s)",
				body, d.Verdict, d.Rule, d.Reason)
		}
	}
}

func TestReview20261226SystematicSpellingsMarkerless(t *testing.T) {
	for _, body := range review20261226SystematicBodies {
		in := markerlessInput()
		in.PostBody = in.PreBody
		in.WriteBody = body
		if d := JudgeMarkerlessDelete(in); d.Verdict != Inconclusive {
			t.Errorf("intact beside soft-200 %q: got %s/%s, want INCONCLUSIVE (%s)",
				body, d.Verdict, d.Rule, d.Reason)
		}
	}
}

// A refusal STATUS wearing a systematic body is still
// systematic: 403 "session has ended" is an expired B
// session, not an authorization decision, and repeats
// on the second run.
func TestReview20261226RefusalStatusSystematicBody(t *testing.T) {
	cases := []struct {
		status      int
		body        string
		ownerStatus int
	}{
		{403, `{"error":"Your session has ended"}`, 0},
		{403, `{"error":"session expired"}`, 0},
		{404, `{"error":"Token has expired"}`, 0},
		{400, `{"detail":"Authentication credentials were not provided."}`, 200},
		{403, `<html><form action="/login"><input type="password" name="password"></form></html>`, 0},
		{429, `{"error":"forbidden"}`, 0}, // status alone already systematic; pin
	}
	for _, c := range cases {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
			OwnerStatus: c.ownerStatus, Replay: result(c.status, c.body)})
		if d.Verdict != Inconclusive || d.Rule != RuleSystematicRefusal {
			t.Errorf("status %d body %q: got %s/%s, want INCONCLUSIVE/systematic_refusal (%s)",
				c.status, c.body, d.Verdict, d.Rule, d.Reason)
		}
	}
	// Held-out genuine refusals stay enforced.
	for _, c := range []struct {
		status int
		body   string
	}{
		{403, `{"error":"forbidden"}`},
		{404, `{"error":"not found"}`},
		{200, `{"error":"permission denied"}`},
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
			Replay: result(c.status, c.body)})
		if d.Verdict != NotConfirmed || d.Rule != RuleRefused {
			t.Errorf("genuine refusal %d %q: got %s/%s, want NOT_CONFIRMED/access_refused",
				c.status, c.body, d.Verdict, d.Rule)
		}
	}
}

// Owner post-state systematic shells: a PUT whose owner
// read-back answers 403 "session expired" confirmed an
// ownership-transfer alteration, and a DELETE whose
// read-back answers 404 "token has expired" confirmed a
// delete — the owner's session, not B, explained both.
// The SoftError guard only applied to existing (2xx)
// post-states, so non-2xx systematic shells slipped past.
func TestReview20261226JudgeWritePostSystematic(t *testing.T) {
	marker, _ := canary.Mint()
	pre := snap(200, `{"id":"obj-1","body":"`+marker+`"}`, marker)
	write := replay.Result{Exchange: models.Exchange{Status: 200, ResponseBody: `{"ok":true}`}}
	cases := []struct {
		method string
		status int
		body   string
	}{
		{"PUT", 403, `{"error":"session expired"}`},
		{"PUT", 403, `{"error":"Your session has ended"}`},
		{"DELETE", 404, `{"error":"Token has expired"}`},
		{"DELETE", 410, `{"detail":"Authentication credentials were not provided."}`},
		{"PATCH", 400, `{"message":"Too many attempts"}`},
	}
	for _, c := range cases {
		d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
			Method: c.method, Pre: pre, Write: write,
			Post: snap(c.status, c.body, marker)})
		if d.Verdict != Inconclusive {
			t.Errorf("%s post %d %q: got %s/%s, want INCONCLUSIVE (%s)",
				c.method, c.status, c.body, d.Verdict, d.Rule, d.Reason)
		}
	}
	// Held-out positives: genuine owner read-back refusal
	// after a PUT is the live ownership-transfer shape,
	// and a plain 404 after DELETE is a delete.
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
		Method: "PUT", Pre: pre, Write: write,
		Post: snap(403, `{"error":"forbidden"}`, marker)})
	if d.Verdict != Confirmed || d.Class != ClassObjectWrite {
		t.Errorf("PUT + owner 403 forbidden: got %s/%s/%s, want CONFIRMED object_write", d.Verdict, d.Rule, d.Class)
	}
	d = JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
		Method: "DELETE", Pre: pre, Write: write,
		Post: snap(404, `{"error":"not found"}`, marker)})
	if d.Verdict != Confirmed || d.Class != ClassObjectDelete {
		t.Errorf("DELETE + owner 404: got %s/%s/%s, want CONFIRMED object_delete", d.Verdict, d.Rule, d.Class)
	}
	// Unchanged beside a genuine soft-200 refusal stays
	// enforced; beside a genuine 403 write refusal too.
	for _, w := range []replay.Result{
		{Exchange: models.Exchange{Status: 200, ResponseBody: `{"error":"permission denied"}`}},
		{Exchange: models.Exchange{Status: 403, ResponseBody: `{"error":"forbidden"}`}},
	} {
		d = JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
			Method: "DELETE", Pre: pre, Post: pre, Write: w})
		if d.Verdict != NotConfirmed || d.Rule != RuleStateUnchanged {
			t.Errorf("unchanged genuine refusal %d %q: got %s/%s, want NOT_CONFIRMED/state_unchanged",
				w.Exchange.Status, w.Exchange.ResponseBody, d.Verdict, d.Rule)
		}
	}
}

// Markerless delete: a 206 partial owner view (object
// token outside the returned range, control inside it)
// confirmed a delete; JudgeWrite already rejects 206
// pre/post. A soft-error/systematic envelope around the
// surviving control likewise confirmed, and a duplicated
// object token in the post-state judged enforced.
func TestReview20261226MarkerlessPartialAndShells(t *testing.T) {
	in := markerlessInput()
	in.PostStatus = 206
	if d := JudgeMarkerlessDelete(in); d.Verdict != Inconclusive {
		t.Errorf("206 post: got %s/%s, want INCONCLUSIVE (%s)", d.Verdict, d.Rule, d.Reason)
	}
	in = markerlessInput()
	in.PreStatus = 206
	if d := JudgeMarkerlessDelete(in); d.Verdict != Inconclusive {
		t.Errorf("206 pre: got %s/%s, want INCONCLUSIVE (%s)", d.Verdict, d.Rule, d.Reason)
	}
	in = markerlessInput()
	in.PostBody = `{"error":"session expired","data":{"Products":[{"BasketItem":{"id":13,"BasketId":14}}]}}`
	if d := JudgeMarkerlessDelete(in); d.Verdict != Inconclusive {
		t.Errorf("systematic post shell: got %s/%s, want INCONCLUSIVE (%s)", d.Verdict, d.Rule, d.Reason)
	}
	in = markerlessInput()
	in.PreBody = `{"success":false,"data":{"Products":[{"BasketItem":{"id":12,"BasketId":14}},{"BasketItem":{"id":13,"BasketId":14}}]}}`
	if d := JudgeMarkerlessDelete(in); d.Verdict != Inconclusive {
		t.Errorf("soft-error pre shell: got %s/%s, want INCONCLUSIVE (%s)", d.Verdict, d.Rule, d.Reason)
	}
	in = markerlessInput()
	in.PostBody = `{"data":{"Products":[{"BasketItem":{"id":12,"BasketId":14}},{"BasketItem":{"id":12,"BasketId":14}},{"BasketItem":{"id":13,"BasketId":14}}]}}`
	if d := JudgeMarkerlessDelete(in); d.Verdict != Inconclusive {
		t.Errorf("duplicated object post: got %s/%s, want INCONCLUSIVE (%s)", d.Verdict, d.Rule, d.Reason)
	}
	// Held-out positives.
	if d := JudgeMarkerlessDelete(markerlessInput()); d.Verdict != Confirmed {
		t.Errorf("clean markerless delete: got %s/%s, want CONFIRMED", d.Verdict, d.Rule)
	}
	in = markerlessInput()
	in.PostBody = in.PreBody
	in.WriteStatus = 403
	in.WriteBody = `{"error":"forbidden"}`
	if d := JudgeMarkerlessDelete(in); d.Verdict != NotConfirmed {
		t.Errorf("intact genuine refusal: got %s/%s, want NOT_CONFIRMED", d.Verdict, d.Rule)
	}
}

// Sharing declarations in spellings the parser did not
// know confirmed as BOLA: share_with / visible_to /
// users_with_access keys, principal_id/grantee/member/
// login entry identities, world/global/authenticated/
// link-sharing visibility, meta/privacy-nested
// declarations, sharing as a bare list, and a
// link-sharing boolean.
func TestReview20261226SharingSpellingsJudge(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	decls := []string{
		`"share_with":["bob"]`,
		`"shared_with_user":"bob"`,
		`"collaborator":{"username":"bob"}`,
		`"allowed":["bob"]`,
		`"visible_to":["bob"]`,
		`"accessible_by":["bob"]`,
		`"users_with_access":["bob"]`,
		`"editors_list":["bob"]`,
		`"sharees":["bob"]`,
		`"recipients":["bob"]`,
		`"permitted_users":["bob"]`,
		`"shared_with":[{"principal_id":"bob"}]`,
		`"shared_with":[{"grantee":"bob"}]`,
		`"shared_with":[{"member":"bob"}]`,
		`"shared_with":[{"login":"bob"}]`,
		`"visibility":"world"`,
		`"visibility":"global"`,
		`"visibility":"authenticated"`,
		`"visibility":"link_sharing"`,
		`"meta":{"visibility":"public"}`,
		`"privacy":{"visibility":"public"}`,
		`"sharing":["bob"]`,
		`"link_sharing_enabled":true`,
	}
	for _, decl := range decls {
		body := `{"id":1,"body":"` + marker + `",` + decl + `}`
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
			Registry: reg, Replay: result(200, body)})
		if d.Verdict != Inconclusive ||
			(d.Rule != RulePublicAccess && d.Rule != RuleSharedBaseline) {
			t.Errorf("decl %s: got %s/%s, want INCONCLUSIVE public/shared (%s)",
				decl, d.Verdict, d.Rule, d.Reason)
		}
	}
	// Declaration on an ancestor envelope's meta, beside
	// the object rather than inside it.
	body := `{"data":{"id":1,"body":"` + marker + `"},"meta":{"shared_with":["bob"]}}`
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		Registry: reg, Replay: result(200, body)})
	if d.Verdict != Inconclusive || d.Rule != RuleSharedBaseline {
		t.Errorf("envelope meta decl: got %s/%s, want INCONCLUSIVE/shared_baseline (%s)",
			d.Verdict, d.Rule, d.Reason)
	}
	// Held-out positives: shared with a third party and
	// private visibility still confirm.
	for _, decl := range []string{
		`"shared_with":["carol"]`, `"share_with":["carol"]`,
		`"visibility":"private"`, `"visible_to":["carol"]`,
	} {
		body := `{"id":1,"body":"` + marker + `",` + decl + `}`
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
			Registry: reg, Replay: result(200, body)})
		if d.Verdict != Confirmed || d.Rule != RuleCanaryMarker {
			t.Errorf("decl %s: got %s/%s, want CONFIRMED canary (%s)",
				decl, d.Verdict, d.Rule, d.Reason)
		}
	}
}

func TestReview20261226SharingSpellingsJudgeWrite(t *testing.T) {
	marker, _ := canary.Mint()
	write := replay.Result{Exchange: models.Exchange{Status: 204}}
	gone := snap(404, `{"error":"not found"}`, marker)
	// Unstated-capability share spellings downgrade a delete.
	for _, decl := range []string{
		`"share_with":["bob"]`, `"users_with_access":["bob"]`,
		`"shared_with":[{"principal_id":"bob"}]`,
		`"visibility":"world"`,
	} {
		pre := snap(200, `{"id":"obj-1","body":"`+marker+`",`+decl+`}`, marker)
		d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
			Method: "DELETE", Pre: pre, Write: write, Post: gone})
		if d.Verdict != Inconclusive {
			t.Errorf("delete beside decl %s: got %s/%s, want INCONCLUSIVE (%s)",
				decl, d.Verdict, d.Rule, d.Reason)
		}
	}
	// A read-only visible_to share legitimises a read,
	// not a delete: the delete still confirms.
	pre := snap(200, `{"id":"obj-1","body":"`+marker+`","visible_to":["bob"]}`, marker)
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
		Method: "DELETE", Pre: pre, Write: write, Post: gone})
	if d.Verdict != Confirmed || d.Class != ClassObjectDelete {
		t.Errorf("viewer delete: got %s/%s/%s, want CONFIRMED object_delete", d.Verdict, d.Rule, d.Class)
	}
	// Authenticated-visibility is public-read only: a
	// delete still confirms.
	pre = snap(200, `{"id":"obj-1","body":"`+marker+`","visibility":"authenticated"}`, marker)
	d = JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
		Method: "DELETE", Pre: pre, Write: write, Post: gone})
	if d.Verdict != Confirmed || d.Class != ClassObjectDelete {
		t.Errorf("authenticated-visibility delete: got %s/%s/%s, want CONFIRMED object_delete", d.Verdict, d.Rule, d.Class)
	}
}

// Reflected-input controls must see the spellings a
// reflecting endpoint plausibly echoes: base64 wrapped
// with newlines, colon-separated hex, bidi/format
// characters splitting the marker, a private value with
// collapsed whitespace, and a phone number re-separated.
// Each control echo was missed, so the raw replay match
// confirmed although reflection explained it.
func TestReview20261226ReflectedControlSpellings(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	b64 := base64.StdEncoding.EncodeToString([]byte(marker))
	var wrapped strings.Builder
	for i := 0; i < len(b64); i += 20 {
		end := i + 20
		if end > len(b64) {
			end = len(b64)
		}
		wrapped.WriteString(b64[i:end] + "\n")
	}
	hexed := hex.EncodeToString([]byte(marker))
	var colonHex strings.Builder
	for i := 0; i+2 <= len(hexed); i += 2 {
		if i > 0 {
			colonHex.WriteString(":")
		}
		colonHex.WriteString(hexed[i : i+2])
	}
	bidi := marker[:10] + "\u202e" + marker[10:20] + "\u2066" + marker[20:]
	for name, control := range map[string]string{
		"wrapped base64": wrapped.String(),
		"colon hex":      colonHex.String(),
		"bidi split":     bidi,
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay:              result(200, `{"body":"`+marker+`"}`),
			NegativeControlBody: `{"echo":"` + control + `"}`})
		if d.Verdict != Inconclusive || d.Rule != RuleReflectedInput {
			t.Errorf("%s control: got %s/%s, want INCONCLUSIVE/reflected_input (%s)",
				name, d.Verdict, d.Rule, d.Reason)
		}
	}
	// Private-value reflection spellings.
	pv := []PrivateValue{{Field: "address", Value: "12 Rose Street, Muzaffarabad"}}
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv,
		Replay:              result(200, `{"address":"12 Rose Street, Muzaffarabad"}`),
		NegativeControlBody: "{\"echo\":\"12  Rose\nStreet,   Muzaffarabad\"}"})
	if d.Verdict != Inconclusive || d.Rule != RuleReflectedInput {
		t.Errorf("whitespace-collapsed control: got %s/%s, want INCONCLUSIVE/reflected_input (%s)",
			d.Verdict, d.Rule, d.Reason)
	}
	pv = []PrivateValue{{Field: "phone", Value: "+92-300-1234567"}}
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv,
		Replay:              result(200, `{"phone":"+92-300-1234567"}`),
		NegativeControlBody: `{"echo":"+92 300 123 4567"}`})
	if d.Verdict != Inconclusive || d.Rule != RuleReflectedInput {
		t.Errorf("re-separated phone control: got %s/%s, want INCONCLUSIVE/reflected_input (%s)",
			d.Verdict, d.Rule, d.Reason)
	}
	// Held-out positives: clean controls still confirm.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay:              result(200, `{"body":"`+marker+`"}`),
		NegativeControlBody: `{"echo":"nothing here"}`})
	if d.Verdict != Confirmed || d.Rule != RuleCanaryMarker {
		t.Errorf("clean control: got %s/%s, want CONFIRMED canary", d.Verdict, d.Rule)
	}
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues:       []PrivateValue{{Field: "phone", Value: "+92-300-1234567"}},
		Replay:              result(200, `{"phone":"+92-300-1234567"}`),
		NegativeControlBody: `{"echo":"+92 300 999 8888"}`})
	if d.Verdict != Confirmed || d.Rule != RulePrivateValue {
		t.Errorf("different phone control: got %s/%s, want CONFIRMED private value", d.Verdict, d.Rule)
	}
}

// A body recorded beside a status that carries no body
// (1xx interim, 204/205, 304) is an inconsistent record —
// merged or fabricated evidence — and confirmed on the
// marker inside it.
func TestReview20261226BodylessStatusWithBody(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	for _, status := range []int{101, 102, 204, 205, 304} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(status, `{"body":"`+marker+`"}`)})
		if d.Verdict != Inconclusive {
			t.Errorf("status %d with marker body: got %s/%s, want INCONCLUSIVE (%s)",
				status, d.Verdict, d.Rule, d.Reason)
		}
	}
	// Held-out positives: the same marker at 200, and in
	// a 403 error body, still confirms (a leak is a leak).
	for _, status := range []int{200, 403} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(status, `{"body":"`+marker+`"}`)})
		if d.Verdict != Confirmed || d.Rule != RuleCanaryMarker {
			t.Errorf("status %d marker: got %s/%s, want CONFIRMED canary", status, d.Verdict, d.Rule)
		}
	}
}

// Held-out second-run positives: the same finding twice
// still reproduces and binds.
func TestReview20261226ConfirmTwicePositives(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	judge := func() Decision {
		return Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, `{"body":"`+marker+`"}`)})
	}
	combined := ConfirmTwice(judge(), judge())
	if !combined.Reportable || combined.Verdict != Confirmed {
		t.Fatalf("ConfirmTwice same finding: %+v", combined)
	}
	out := ConfirmTwiceBound(
		BoundRun{Decision: judge(), ObjectURL: "https://lab.local/api/notes/1"},
		BoundRun{Decision: judge(), ObjectURL: "https://lab.local/api/notes/1"})
	if !out.Decision.Reportable {
		t.Fatalf("ConfirmTwiceBound same object: %+v", out.Decision)
	}
	out = ConfirmTwiceBound(
		BoundRun{Decision: judge(), ObjectURL: "https://lab.local/api/notes/1"},
		BoundRun{Decision: judge(), ObjectURL: "https://lab.local/api/notes/2"})
	if out.Decision.Reportable || out.Decision.Verdict != Inconclusive {
		t.Fatalf("ConfirmTwiceBound different object must downgrade: %+v", out.Decision)
	}
}
