package oracle

// Adversarial write/delete review (2026-12-19): shapes
// that must never manufacture a CONFIRMED delete/write —
// GraphQL null/error variants, soft-delete envelopes and
// null spellings, ambiguous post-state shells, write
// attribution, and ConfirmTwice class/marker binding.
// Conservative direction throughout: ambiguous means
// INCONCLUSIVE, never a weaker CONFIRMED.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

const wr19Marker = "b0la-canary-review20261219"

func wr19Snap(status int, body string) Snapshot {
	return SnapshotFrom(replay.Result{Exchange: models.Exchange{
		Status: status, ResponseBody: body,
	}}, wr19Marker)
}

func wr19Judge(method string, pre Snapshot, writeStatus int, writeBody string, post Snapshot) Decision {
	return JudgeWrite(WriteInput{
		OwnerLabel: "alice", AccessedAs: "bob", Method: method,
		Pre: pre, Post: post,
		Write: replay.Result{Exchange: models.Exchange{Status: writeStatus, ResponseBody: writeBody}},
	})
}

func TestWriteReviewGraphQLNullAndErrorShapes(t *testing.T) {
	pre := wr19Snap(200, `{"data":{"node":{"id":"1","body":"`+wr19Marker+`"}}}`)

	// Explicit-gone shapes confirm a delete, including a
	// __typename sibling (metadata, not a live field).
	for _, postBody := range []string{
		`{"data":{"node":null,"__typename":"Query"}}`,
		`{"data":{"node":null},"errors":[{"message":"gone","extensions":{"code":"RESOURCE_NOT_FOUND"}}]}`,
	} {
		d := wr19Judge("POST", pre, 200, `{"data":{"deleteDocument":{"id":"1"}}}`, wr19Snap(200, postBody))
		if d.Verdict != Confirmed || d.Class != ClassObjectDelete || d.Rule != RuleStateDeleted {
			t.Errorf("explicit null %s: verdict=%s class=%s rule=%s, want CONFIRMED object_delete",
				postBody, d.Verdict, d.Class, d.Rule)
		}
	}

	// Null-ish shapes without an explicit not-found proof
	// are ambiguous shells: resolver/auth/validation
	// failures look identical. An explicit non-not-found
	// error code vetoes a "not found" message — the code
	// is the machine-readable truth.
	for _, postBody := range []string{
		`{"data":null}`,
		`{"data":{}}`,
		`{"data":[]}`,
		`{"data":[null]}`,
		`{"data":{"__typename":"Query"}}`,
		`{"data":null,"errors":[{"message":"session not found","extensions":{"code":"UNAUTHENTICATED"}}]}`,
		`{"data":{"node":null},"errors":[{"message":"not found","extensions":{"code":"FORBIDDEN"}}]}`,
		`{"data":null,"errors":[null]}`,
		`{"data":null,"errors":{"message":"not found"}}`,
		`{"data":null,"errors":[{"message":"not found"},{"message":"unauthenticated","extensions":{"code":"UNAUTHENTICATED"}}]}`,
	} {
		d := wr19Judge("POST", pre, 200, `{"data":{"deleteDocument":{"id":"1"}}}`, wr19Snap(200, postBody))
		if d.Verdict != Inconclusive {
			t.Errorf("ambiguous GraphQL post %s: verdict=%s class=%s rule=%s, want INCONCLUSIVE",
				postBody, d.Verdict, d.Class, d.Rule)
		}
	}

	// A pre-state that already nulls the object proves
	// nothing about B, even when the marker is echoed in
	// the not-found error message (searched-title echo).
	// Same for a marker echoed in a soft-error envelope.
	for _, preBody := range []string{
		`{"data":{"node":null},"errors":[{"message":"` + wr19Marker + ` not found","extensions":{"code":"NOT_FOUND"}}]}`,
		`{"data":null,"note":"` + wr19Marker + `"}`,
		`{"error":"note ` + wr19Marker + ` not found"}`,
	} {
		badPre := wr19Snap(200, preBody)
		d := wr19Judge("DELETE", badPre, 204, "", wr19Snap(404, `{"error":"not found"}`))
		if d.Verdict != Inconclusive || d.Rule != RuleNoPreState {
			t.Errorf("gone/echo pre-state %s: verdict=%s rule=%s, want INCONCLUSIVE no_canary_pre_state",
				preBody, d.Verdict, d.Rule)
		}
	}
}

func TestWriteReviewSoftDeleteEnvelopes(t *testing.T) {
	// Null spellings of deleted_at are not a deletion.
	for _, body := range []string{
		`{"id":"1","body":"` + wr19Marker + `","deleted_at":"null"}`,
		`{"id":"1","body":"` + wr19Marker + `","deleted_at":"None"}`,
		`{"id":"1","body":"` + wr19Marker + `","deleted_at":"false"}`,
		`{"id":"1","body":"` + wr19Marker + `","deleted_at":"N/A"}`,
		`{"id":"1","body":"` + wr19Marker + `","deleted_at":"0000-00-00 00:00:00"}`,
		`{"id":"1","body":"` + wr19Marker + `","deleted_at":"0.0"}`,
	} {
		if wr19Snap(200, body).SoftDeleted {
			t.Errorf("null-spelling deleted_at judged soft-deleted: %s", body)
		}
	}
	pre := wr19Snap(200, `{"id":"1","body":"`+wr19Marker+`"}`)
	d := wr19Judge("DELETE", pre, 204, "",
		wr19Snap(200, `{"id":"1","body":"`+wr19Marker+`","deleted_at":"null"}`))
	if d.Verdict != NotConfirmed {
		t.Errorf("deleted_at null post: verdict=%s, want NOT_CONFIRMED (%s)", d.Verdict, d.Reason)
	}

	// Envelope shapes that do carry the canary object:
	// GraphQL field wrapper, list wrapper, connection
	// edges. The soft-delete signal must be on the
	// element that carries the marker.
	for _, body := range []string{
		`{"data":{"node":{"id":"1","body":"` + wr19Marker + `","deleted_at":"2026-12-19T10:00:00Z"}}}`,
		`{"data":{"document":{"id":"1","body":"` + wr19Marker + `","is_deleted":"1"}}}`,
		`{"data":[{"id":"1","body":"` + wr19Marker + `","deleted_at":"2026-12-19T10:00:00Z"}]}`,
		`{"data":{"items":[{"id":"1","body":"` + wr19Marker + `","deleted_at":"2026-12-19T10:00:00Z"}]}}`,
		`{"data":{"edges":[{"node":{"id":"1","body":"` + wr19Marker + `","deleted_at":"2026-12-19T10:00:00Z"}}]}}`,
	} {
		if !wr19Snap(200, body).SoftDeleted {
			t.Errorf("want soft-deleted envelope: %s", body)
		}
	}
	// A deleted sibling element is not the canary object.
	sibling := `{"data":[{"id":"2","body":"other","deleted_at":"2026-12-19T10:00:00Z"},` +
		`{"id":"1","body":"` + wr19Marker + `"}]}`
	if wr19Snap(200, sibling).SoftDeleted {
		t.Errorf("deleted sibling element judged canary soft-deleted: %s", sibling)
	}

	// End to end: list-envelope soft delete confirms.
	listPre := wr19Snap(200, `{"data":[{"id":"1","body":"`+wr19Marker+`"}]}`)
	d = wr19Judge("DELETE", listPre, 204, "",
		wr19Snap(200, `{"data":[{"id":"1","body":"`+wr19Marker+`","deleted_at":"2026-12-19T10:00:00Z"}]}`))
	if d.Verdict != Confirmed || d.Class != ClassObjectDelete || d.Rule != RuleStateDeleted {
		t.Errorf("list-envelope soft delete: verdict=%s class=%s rule=%s, want CONFIRMED object_delete",
			d.Verdict, d.Class, d.Rule)
	}
}

func TestWriteReviewAmbiguousPostStates(t *testing.T) {
	pre := wr19Snap(200, `{"id":"1","body":"`+wr19Marker+`"}`)

	// 2xx shells that are not the object: login page,
	// soft-error envelopes, a different object entirely.
	// Session expiry and wrong-object reads repeat
	// identically on a second run, so ConfirmTwice
	// cannot rescue these.
	for _, postBody := range []string{
		`<html><body><form action="/login">sign in</form></body></html>`,
		`{"error":"session expired"}`,
		`{"success":false,"message":"unauthorized"}`,
		`{"error":{"code":"UNAUTHORIZED","message":"login required"}}`,
		`{"id":"2","body":"someone elses note"}`,
		`{"id":"2","body":"` + wr19Marker + `","extra":"changed"}`,
	} {
		d := wr19Judge("DELETE", pre, 204, "", wr19Snap(200, postBody))
		if d.Verdict != Inconclusive {
			t.Errorf("ambiguous post %s: verdict=%s class=%s rule=%s, want INCONCLUSIVE",
				postBody, d.Verdict, d.Class, d.Rule)
		}
	}

	// Informational / malformed post statuses prove
	// nothing for any method, PUT included.
	for _, status := range []int{-1, 100, 101, 199} {
		d := wr19Judge("PUT", pre, 200, `{"id":"1"}`, wr19Snap(status, `{"error":"x"}`))
		if d.Verdict != Inconclusive {
			t.Errorf("post status %d: verdict=%s, want INCONCLUSIVE", status, d.Verdict)
		}
	}

	// Contrasts that must keep confirming: same object
	// with marker stripped, plain-text 404 delete proof,
	// and a non-JSON object altered in kind.
	d := wr19Judge("PUT", pre, 200, `{"id":"1"}`, wr19Snap(200, `{"id":"1","body":"rewritten"}`))
	if d.Verdict != Confirmed || d.Rule != RuleStateAltered {
		t.Errorf("same-id marker stripped: verdict=%s rule=%s, want CONFIRMED altered", d.Verdict, d.Rule)
	}
	d = wr19Judge("DELETE", pre, 204, "", wr19Snap(404, `not found`))
	if d.Verdict != Confirmed || d.Class != ClassObjectDelete {
		t.Errorf("text 404: verdict=%s class=%s, want CONFIRMED object_delete", d.Verdict, d.Class)
	}
	textPre := wr19Snap(200, `note: `+wr19Marker)
	d = wr19Judge("PUT", textPre, 200, `ok`, wr19Snap(200, `note: rewritten`))
	if d.Verdict != Confirmed || d.Rule != RuleStateAltered {
		t.Errorf("text object altered: verdict=%s rule=%s, want CONFIRMED altered", d.Verdict, d.Rule)
	}
}

func TestWriteReviewAttribution(t *testing.T) {
	pre := wr19Snap(200, `{"id":"1","body":"`+wr19Marker+`"}`)
	gone := wr19Snap(404, `{"error":"not found"}`)

	// A changed state beside a refusal-shaped 200 write
	// response is unattributed, whatever the spelling.
	for _, writeBody := range []string{
		`{"ok":false}`,
		`{"error":"forbidden"}`,
		`{"data":{"success":false}}`,
		`{"status":"error","message":"forbidden"}`,
	} {
		d := wr19Judge("DELETE", pre, 200, writeBody, gone)
		if d.Verdict != Inconclusive {
			t.Errorf("refusal write body %s + gone: verdict=%s, want INCONCLUSIVE", writeBody, d.Verdict)
		}
	}
	// A non-zero write status below 200 is not an
	// accepted write. (Status 0 keeps its legacy meaning
	// of an omitted Write in older callers/tests; that
	// pin is not weakened or strengthened here.)
	for _, status := range []int{-1, 99} {
		d := wr19Judge("DELETE", pre, status, "", gone)
		if d.Verdict != Inconclusive {
			t.Errorf("write status %d + gone: verdict=%s, want INCONCLUSIVE", status, d.Verdict)
		}
	}
	// The refusal detector must not over-fire on a
	// normal object representation.
	softPost := wr19Snap(200, `{"id":"1","body":"`+wr19Marker+`","deleted_at":"2026-12-19T10:00:00Z"}`)
	d := wr19Judge("DELETE", pre, 200, `{"id":"1","deleted":false,"error":null}`, softPost)
	if d.Verdict != Confirmed || d.Class != ClassObjectDelete {
		t.Errorf("object-shaped write response: verdict=%s class=%s, want CONFIRMED object_delete",
			d.Verdict, d.Class)
	}

	// Identity labels differing only by case/whitespace
	// are the same identity for judging purposes: a
	// self-write must never confirm.
	for _, pair := range [][2]string{{"alice", " Alice "}, {"alice", "ALICE"}, {" alice", "alice "}} {
		d := JudgeWrite(WriteInput{
			OwnerLabel: pair[0], AccessedAs: pair[1], Method: "DELETE",
			Pre: pre, Post: gone,
			Write: replay.Result{Exchange: models.Exchange{Status: 204}},
		})
		if d.Verdict != Inconclusive {
			t.Errorf("labels %q/%q: verdict=%s, want INCONCLUSIVE", pair[0], pair[1], d.Verdict)
		}
	}
}

func TestWriteReviewConfirmTwiceBinding(t *testing.T) {
	pre := wr19Snap(200, `{"id":"1","body":"`+wr19Marker+`"}`)
	gone := wr19Snap(404, `{"error":"not found"}`)
	base := wr19Judge("DELETE", pre, 204, "", gone)
	if base.Verdict != Confirmed || base.Class != ClassObjectDelete || base.MarkerHash == "" {
		t.Fatalf("setup: want confirmed delete with marker hash, got %+v", base)
	}
	if d := ConfirmTwice(base, base); !d.Reportable || d.Reproductions != 2 {
		t.Fatalf("identical runs must stay reportable: %+v", d)
	}

	// Two confirmations are one finding only when class,
	// rule and marker all bind. An empty class/marker on
	// either side binds nothing.
	mutations := map[string]func(Decision) Decision{
		"empty class":  func(d Decision) Decision { d.Class = ClassNone; return d },
		"empty marker": func(d Decision) Decision { d.MarkerHash = ""; return d },
		"other class":  func(d Decision) Decision { d.Class = ClassObjectWrite; return d },
		"other rule":   func(d Decision) Decision { d.Rule = RuleStateAltered; return d },
		"other marker": func(d Decision) Decision { d.MarkerHash = "deadbeef"; return d },
		"other owner":  func(d Decision) Decision { d.OwnerLabel = "Alice"; return d },
	}
	for name, mutate := range mutations {
		if d := ConfirmTwice(base, mutate(base)); d.Reportable || d.Verdict != Inconclusive {
			t.Errorf("%s: verdict=%s reportable=%v, want INCONCLUSIVE not reportable",
				name, d.Verdict, d.Reportable)
		}
	}
	noMarker := base
	noMarker.MarkerHash = ""
	if d := ConfirmTwice(noMarker, noMarker); d.Reportable || d.Verdict != Inconclusive {
		t.Errorf("both markerless: verdict=%s reportable=%v, want INCONCLUSIVE not reportable",
			d.Verdict, d.Reportable)
	}

	// Rationale for the one markerless exception: BFLA
	// private-value proofs carry no marker hash, only a
	// bound field; same class/rule/field still binds.
	bfla := Decision{
		Verdict: Confirmed, Class: ClassFunctionLevel, Rule: "function_privileged_proof",
		OwnerLabel: "admin", AccessedAs: "bob", Field: "expected_value",
	}
	if d := ConfirmTwice(bfla, bfla); !d.Reportable {
		t.Errorf("field-bound markerless runs must stay reportable: %+v", d)
	}
	otherField := bfla
	otherField.Field = "other_value"
	if d := ConfirmTwice(bfla, otherField); d.Reportable || d.Verdict != Inconclusive {
		t.Errorf("different bound field: verdict=%s reportable=%v, want INCONCLUSIVE not reportable",
			d.Verdict, d.Reportable)
	}
}
