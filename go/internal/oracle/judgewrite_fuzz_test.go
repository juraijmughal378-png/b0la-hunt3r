package oracle

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Invariant: ambiguous post statuses and refusal-shaped
// writes never confirm, whatever the bodies say.
func FuzzJudgeWriteNeverConfirmsAmbiguous(f *testing.F) {
	f.Add(401, 204, `{"error":"x"}`)
	f.Add(404, 302, `{"error":"not found"}`)
	f.Add(200, 200, `{"data":{"node":null},"errors":[{"message":"unauthenticated"}]}`)
	f.Add(403, 204, `{"error":"forbidden"}`)
	f.Fuzz(func(t *testing.T, postStatus, writeStatus int, postBody string) {
		if postStatus < 0 || postStatus > 599 || writeStatus < 0 || writeStatus > 599 {
			return
		}
		if len(postBody) > 4096 {
			return
		}
		marker, err := canary.Mint()
		if err != nil {
			t.Fatal(err)
		}
		pre := SnapshotFrom(replay.Result{Exchange: models.Exchange{
			Status: 200, ResponseBody: `{"id":"1","body":"` + marker + `"}`}}, marker)
		post := SnapshotFrom(replay.Result{Exchange: models.Exchange{
			Status: postStatus, ResponseBody: postBody}}, marker)
		d := JudgeWrite(WriteInput{
			OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
			Pre: pre, Post: post,
			Write: replay.Result{Exchange: models.Exchange{Status: writeStatus}},
		})
		ambiguousPost := postStatus == 0 || postStatus == 401 ||
			postStatus == 408 || postStatus == 429 ||
			(postStatus >= 300 && postStatus < 400) || postStatus >= 500
		if ambiguousPost && d.Verdict == Confirmed {
			t.Fatalf("ambiguous post %d confirmed: %+v", postStatus, d)
		}
		if writeStatus >= 300 && d.Verdict == Confirmed {
			t.Fatalf("refused write %d confirmed: %+v", writeStatus, d)
		}
		if d.Reportable {
			t.Fatalf("single JudgeWrite must never be reportable: %+v", d)
		}
	})
}
