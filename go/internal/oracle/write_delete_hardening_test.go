package oracle

// Delete-proof hardening (2026-12-18): the live delete
// surface is still defended in both labs, so the judge
// itself is hardened against the false-CONFIRMED shapes
// research flagged — owner session expiry / throttling /
// login redirect post-states, already-deleted baselines,
// GraphQL 200-null bodies, nested soft-delete envelopes,
// and read side-effect counters.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func deleteSnap(t *testing.T, marker string, status int, body string) Snapshot {
	t.Helper()
	return SnapshotFrom(replay.Result{Exchange: models.Exchange{
		Status: status, ResponseBody: body,
	}}, marker)
}

func TestJudgeWriteAmbiguousPostStatusesNeverConfirm(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	pre := deleteSnap(t, marker, 200, `{"id":"1","body":"`+marker+`"}`)
	for _, status := range []int{401, 408, 429, 301, 302, 303, 307, 308} {
		d := JudgeWrite(WriteInput{
			OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
			Pre:   pre,
			Post:  deleteSnap(t, marker, status, `{"error":"gone"}`),
			Write: replay.Result{Exchange: models.Exchange{Status: 204}},
		})
		if d.Verdict != Inconclusive || d.Rule != RuleStateAmbiguous {
			t.Errorf("post status %d: verdict=%s rule=%s, want INCONCLUSIVE state_ambiguous",
				status, d.Verdict, d.Rule)
		}
	}
}

func TestJudgeWritePreAlreadySoftDeleted(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	pre := deleteSnap(t, marker, 200,
		`{"id":"1","body":"`+marker+`","deleted_at":"2026-12-17T10:00:00Z"}`)
	d := JudgeWrite(WriteInput{
		OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
		Pre:   pre,
		Post:  deleteSnap(t, marker, 404, `{"error":"not found"}`),
		Write: replay.Result{Exchange: models.Exchange{Status: 204}},
	})
	if d.Verdict != Inconclusive || d.Rule != RuleNoPreState {
		t.Fatalf("already-deleted baseline: verdict=%s rule=%s, want INCONCLUSIVE no_canary_pre_state",
			d.Verdict, d.Rule)
	}
}

func TestJudgeWriteGraphQLNullObjectIsDelete(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	pre := deleteSnap(t, marker, 200,
		`{"data":{"node":{"id":"1","body":"`+marker+`"}}}`)
	for _, postBody := range []string{
		`{"data":{"node":null}}`,
		`{"data":{"deleteDocument":null,"node":null}}`,
		`{"data":null,"errors":[{"message":"document not found","extensions":{"code":"NOT_FOUND"}}]}`,
	} {
		d := JudgeWrite(WriteInput{
			OwnerLabel: "alice", AccessedAs: "bob", Method: "POST",
			Pre:  pre,
			Post: deleteSnap(t, marker, 200, postBody),
			Write: replay.Result{Exchange: models.Exchange{Status: 200,
				ResponseBody: `{"data":{"deleteDocument":{"id":"1"}}}`}},
		})
		if d.Verdict != Confirmed || d.Class != ClassObjectDelete || d.Rule != RuleStateDeleted {
			t.Errorf("post %s: verdict=%s class=%s rule=%s, want CONFIRMED object_delete",
				postBody, d.Verdict, d.Class, d.Rule)
		}
	}
	// Errors without not-found: resolver crash, not proof.
	d := JudgeWrite(WriteInput{
		OwnerLabel: "alice", AccessedAs: "bob", Method: "POST",
		Pre:   pre,
		Post:  deleteSnap(t, marker, 200, `{"data":null,"errors":[{"message":"internal error"}]}`),
		Write: replay.Result{Exchange: models.Exchange{Status: 200}},
	})
	if d.Verdict == Confirmed && d.Class == ClassObjectDelete {
		t.Fatalf("generic GraphQL error judged as delete: %+v", d)
	}
	// Partial data (one field alive) is not object-null.
	if s := deleteSnap(t, marker, 200, `{"data":{"node":null,"me":{"id":"9"}}}`); s.ObjectNull {
		t.Fatal("partial GraphQL data judged object-null")
	}
}

func TestSoftDeleteEnvelopesAndSpellings(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	yes := []string{
		`{"data":{"id":"1","deleted_at":"2026-12-18T10:00:00Z"}}`,
		`{"result":{"id":"1","is_deleted":"true"}}`,
		`{"data":{"object":{"id":"1","deleted":1}}}`,
		`{"id":"1","status":"soft_deleted"}`,
		`{"id":"1","trashed_at":"2026-12-18T10:00:00Z"}`,
	}
	for _, b := range yes {
		if !deleteSnap(t, marker, 200, b).SoftDeleted {
			t.Errorf("want soft-deleted: %s", b)
		}
	}
	no := []string{
		`{"id":"1","deleted_at":0}`,
		`{"id":"1","deleted_at":"0001-01-01T00:00:00Z"}`,
		`{"id":"1","deleted_at":false}`,
		`{"id":"1","child":{"deleted_at":"2026-12-18T10:00:00Z"}}`,
		`{"id":"1","status":"archived"}`,
	}
	for _, b := range no {
		if deleteSnap(t, marker, 200, b).SoftDeleted {
			t.Errorf("want NOT soft-deleted: %s", b)
		}
	}
}

func TestJudgeWriteViewCounterBumpNeverConfirms(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	pre := deleteSnap(t, marker, 200,
		`{"id":"1","body":"`+marker+`","view_count":3,"last_accessed_at":"2026-12-18T10:00:00Z"}`)
	post := deleteSnap(t, marker, 200,
		`{"id":"1","body":"`+marker+`","view_count":5,"last_accessed_at":"2026-12-18T10:01:00Z"}`)
	d := JudgeWrite(WriteInput{
		OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
		Pre: pre, Post: post,
		Write: replay.Result{Exchange: models.Exchange{Status: 403}},
	})
	if d.Verdict != NotConfirmed {
		t.Fatalf("view-counter bump: verdict=%s (%s), want NOT_CONFIRMED", d.Verdict, d.Reason)
	}
}

func TestJudgeWriteAttributionMatrix(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	pre := deleteSnap(t, marker, 200, `{"id":"1","body":"`+marker+`"}`)
	gone := deleteSnap(t, marker, 404, `{"error":"not found"}`)
	// Write refused but object gone: unattributed.
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
		Pre: pre, Post: gone,
		Write: replay.Result{Exchange: models.Exchange{Status: 403}}})
	if d.Verdict != Inconclusive {
		t.Fatalf("403 write + gone: %+v", d)
	}
	// Write accepted and object gone: confirmed.
	d = JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
		Pre: pre, Post: gone,
		Write: replay.Result{Exchange: models.Exchange{Status: 204}}})
	if d.Verdict != Confirmed || d.Class != ClassObjectDelete {
		t.Fatalf("204 write + gone: %+v", d)
	}
	// Async accepted, unchanged: settle first.
	d = JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
		Pre: pre, Post: pre,
		Write: replay.Result{Exchange: models.Exchange{Status: 202}}})
	if d.Verdict != Inconclusive {
		t.Fatalf("202 + unchanged: %+v", d)
	}
	// Empty 2xx post shell: ambiguous, never delete proof.
	d = JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
		Pre: pre, Post: deleteSnap(t, marker, 200, ``),
		Write: replay.Result{Exchange: models.Exchange{Status: 204}}})
	if d.Verdict != Inconclusive {
		t.Fatalf("empty post: %+v", d)
	}
	// GraphQL partial errors post: ambiguous.
	d = JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "POST",
		Pre: pre,
		Post: deleteSnap(t, marker, 200,
			`{"data":{"node":{"id":"1"}},"errors":[{"message":"field error"}]}`),
		Write: replay.Result{Exchange: models.Exchange{Status: 200}}})
	if d.Verdict != Inconclusive {
		t.Fatalf("graphql errors post: %+v", d)
	}
}

func TestJudgeWriteVersionOnlyBumpInconclusive(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	pre := deleteSnap(t, marker, 200, `{"id":"1","body":"`+marker+`","version":1}`)
	post := deleteSnap(t, marker, 200, `{"id":"1","body":"`+marker+`","version":2}`)
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "PUT",
		Pre: pre, Post: post,
		Write: replay.Result{Exchange: models.Exchange{Status: 200}}})
	if d.Verdict != Inconclusive {
		t.Fatalf("version-only + accepted write: %+v", d)
	}
}

// Property: no ambiguous post status ever confirms,
// whatever the write answered; only 404/410/object-null
// gone shapes confirm a delete.
func TestJudgeWritePostStatusProperty(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	pre := deleteSnap(t, marker, 200, `{"id":"1","body":"`+marker+`"}`)
	for status := 0; status < 600; status++ {
		post := deleteSnap(t, marker, status, `{"error":"x"}`)
		d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
			Method: "DELETE", Pre: pre, Post: post,
			Write: replay.Result{Exchange: models.Exchange{Status: 204}}})
		ambiguous := status == 0 || status == 401 || status == 408 ||
			status == 429 || (status >= 300 && status < 400) || status >= 500
		if ambiguous && d.Verdict == Confirmed {
			t.Fatalf("post status %d confirmed: %+v", status, d)
		}
		if (status == 404 || status == 410) && d.Verdict != Confirmed {
			t.Fatalf("post status %d should confirm delete: %+v", status, d)
		}
	}
}

func TestJudgeWriteDeleteAccessLossNotDelete(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	pre := deleteSnap(t, marker, 200, `{"id":"1","body":"`+marker+`"}`)
	for _, status := range []int{400, 402, 403, 405, 409, 451} {
		d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
			Pre: pre, Post: deleteSnap(t, marker, status, `{"error":"x"}`),
			Write: replay.Result{Exchange: models.Exchange{Status: 204}}})
		if d.Verdict == Confirmed {
			t.Fatalf("DELETE post %d confirmed: %+v", status, d)
		}
	}
	// Write redirect / GraphQL-error body: unattributed.
	gone := deleteSnap(t, marker, 404, `{"error":"not found"}`)
	for _, w := range []models.Exchange{
		{Status: 302},
		{Status: 200, ResponseBody: `{"data":null,"errors":[{"message":"unauthorized"}]}`},
		{Status: 200, ResponseBody: `{"success":false}`},
	} {
		d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
			Pre: pre, Post: gone, Write: replay.Result{Exchange: w}})
		if d.Verdict != Inconclusive {
			t.Fatalf("write %+v + gone: %+v", w, d)
		}
	}
	// ObjectNull beside UNAUTHENTICATED error: not a delete.
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "POST",
		Pre: pre,
		Post: deleteSnap(t, marker, 200,
			`{"data":{"node":null},"errors":[{"message":"unauthenticated","extensions":{"code":"UNAUTHENTICATED"}}]}`),
		Write: replay.Result{Exchange: models.Exchange{Status: 200}}})
	if d.Verdict == Confirmed {
		t.Fatalf("object-null + auth error confirmed: %+v", d)
	}
}

func TestMarkerMovedFieldIsAltered(t *testing.T) {
	marker := "b0la-canary-movedfield"
	pre := snap(200, `{"id":"1","body":"`+marker+`"}`, marker)
	post := snap(200, `{"id":"1","body":"rewritten","audit_note":"`+marker+`"}`, marker)
	if pre.MarkerPath != "body" || post.MarkerPath != "audit_note" {
		t.Fatalf("paths %q -> %q", pre.MarkerPath, post.MarkerPath)
	}
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
		Method: "PUT", Pre: pre, Post: post,
		Write: replay.Result{Exchange: models.Exchange{Status: 200}}})
	if d.Verdict != Confirmed || d.Rule != RuleStateAltered {
		t.Fatalf("moved marker: %+v", d)
	}
}

func TestPartialPreAndPostStatesInconclusive(t *testing.T) {
	marker := "b0la-canary-partial"
	pre := snap(200, `{"id":"1","body":"`+marker+`"}`, marker)
	partialPre := snap(206, `{"id":"1","body":"`+marker+`"}`, marker)
	gone := snap(404, `{"error":"not found"}`, marker)
	partialPost := snap(206, `{"id":"1"}`, marker)
	write := replay.Result{Exchange: models.Exchange{Status: 204}}
	for name, in := range map[string]WriteInput{
		"partial pre":  {OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE", Pre: partialPre, Post: gone, Write: write},
		"partial post": {OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE", Pre: pre, Post: partialPost, Write: write},
	} {
		if d := JudgeWrite(in); d.Verdict != Inconclusive {
			t.Fatalf("%s: %+v", name, d)
		}
	}
}

func TestNestedVolatileStrippedButContentKept(t *testing.T) {
	a := CanonicalHash(`{"id":"1","child":{"updated_at":"t1","views":3,"body":"x"}}`)
	b := CanonicalHash(`{"id":"1","child":{"updated_at":"t2","views":9,"body":"x"}}`)
	if a != b {
		t.Fatal("nested volatile fields changed hash")
	}
	c := CanonicalHash(`{"id":"1","child":{"updated_at":"t1","views":3,"body":"y"}}`)
	if a == c {
		t.Fatal("nested content change did not change hash")
	}
}
