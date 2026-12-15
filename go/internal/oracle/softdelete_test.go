package oracle

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func TestJudgeWriteSoftDelete(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	snap := func(body string) Snapshot {
		return SnapshotFrom(replay.Result{Exchange: models.Exchange{
			Status: 200, ResponseBody: body,
		}}, marker)
	}
	pre := snap(`{"id":"1","body":"` + marker + `"}`)
	for _, postBody := range []string{
		`{"id":"1","body":"` + marker + `","deleted_at":"2026-12-15T10:00:00Z"}`,
		`{"id":"1","body":"` + marker + `","is_deleted":true}`,
		`{"id":"1","body":"` + marker + `","status":"deleted"}`,
	} {
		d := JudgeWrite(WriteInput{
			OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
			Pre: pre, Post: snap(postBody),
			Write: replay.Result{Exchange: models.Exchange{Status: 204}},
		})
		if d.Verdict != Confirmed || d.Class != ClassObjectDelete || d.Rule != RuleStateDeleted {
			t.Errorf("post %s: verdict=%s class=%s rule=%s, want CONFIRMED object_delete",
				postBody, d.Verdict, d.Class, d.Rule)
		}
	}
	// deleted_at null is not a soft delete.
	d := JudgeWrite(WriteInput{
		OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
		Pre: pre, Post: snap(`{"id":"1","body":"` + marker + `","deleted_at":null}`),
		Write: replay.Result{Exchange: models.Exchange{Status: 403}},
	})
	if d.Verdict == Confirmed && d.Class == ClassObjectDelete {
		t.Fatalf("null deleted_at judged as delete: %+v", d)
	}
}
