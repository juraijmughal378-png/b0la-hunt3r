package oracle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func snap(status int, body, marker string) Snapshot {
	return SnapshotFrom(replay.Result{Exchange: models.Exchange{Status: status, ResponseBody: body}}, marker)
}

func TestJudgeWriteDeleteConfirmed(t *testing.T) {
	marker, _ := canary.Mint()
	pre := snap(200, `{"id":"obj-1","body":"`+marker+`"}`, marker)
	post := snap(404, `{"error":"not found"}`, marker)
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE", Pre: pre, Post: post})
	if d.Verdict != Confirmed || d.Class != ClassObjectDelete || d.Rule != RuleStateDeleted {
		t.Fatalf("got %+v", d)
	}
	if strings.Contains(d.Reason, marker) {
		t.Fatal("raw marker leaked into reason")
	}
}

func TestJudgeWriteAlteredAndUnchanged(t *testing.T) {
	marker, _ := canary.Mint()
	pre := snap(200, `{"id":"obj-1","body":"`+marker+`","updated_at":"t1"}`, marker)
	// volatile-only change: not confirmed
	vol := snap(200, `{"id":"obj-1","body":"`+marker+`","updated_at":"t2"}`, marker)
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "PATCH", Pre: pre, Post: vol})
	if d.Verdict != NotConfirmed || d.Rule != RuleStateUnchanged {
		t.Fatalf("volatile: got %+v", d)
	}
	// marker overwritten
	alt := snap(200, `{"id":"obj-1","body":"pwned"}`, marker)
	d = JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "PUT", Pre: pre, Post: alt})
	if d.Verdict != Confirmed || d.Class != ClassObjectWrite {
		t.Fatalf("altered: got %+v", d)
	}
	// state transition POST changing a status field
	pre2 := snap(200, `{"id":"obj-1","body":"`+marker+`","state":"pending"}`, marker)
	post2 := snap(200, `{"id":"obj-1","body":"`+marker+`","state":"approved"}`, marker)
	d = JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "POST", Pre: pre2, Post: post2})
	if d.Verdict != Confirmed || d.Class != ClassStateTransition {
		t.Fatalf("transition: got %+v", d)
	}
}

func TestJudgeWriteAmbiguous(t *testing.T) {
	marker, _ := canary.Mint()
	pre := snap(200, `{"id":"obj-1","body":"`+marker+`"}`, marker)
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE", Pre: pre, Post: snap(503, ``, marker)})
	if d.Verdict != Inconclusive {
		t.Fatalf("5xx post: got %+v", d)
	}
	d = JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE", Pre: snap(404, ``, marker), Post: snap(404, ``, marker)})
	if d.Verdict != Inconclusive || d.Rule != RuleNoPreState {
		t.Fatalf("no pre: got %+v", d)
	}
}

func TestFieldStrippedClassAndCacheClassify(t *testing.T) {
	reg := canary.NewRegistry()
	c, _ := reg.MintFor("alice")
	in := Input{
		OwnerLabel: "alice", AccessedAs: "bob", Registry: reg, ObjectID: "obj-1234",
		Replay: replay.Result{Exchange: models.Exchange{Status: 200, URL: "http://127.0.0.1/notes/obj-1234", ResponseBody: `{"id":"obj-1234","title":"hi"}`}},
	}
	d := Judge(in)
	if d.Class != ClassFieldStripped || d.Verdict != Inconclusive {
		t.Fatalf("field stripped: got %+v", d)
	}
	_ = c
	plain := Decision{Verdict: Confirmed, Class: ClassObjectRead, Rule: RuleCanaryMarker,
		OwnerLabel: "alice", AccessedAs: "bob", MarkerHash: strings.Repeat("a", 64),
		Reportable: true, Reproductions: 2}
	fresh := Decision{Verdict: NotConfirmed}
	out := ClassifyCache(plain, fresh)
	if out.Class != ClassCacheLeak || out.Verdict != Inconclusive || out.Reportable {
		t.Fatalf("cache: got %+v", out)
	}
	if ClassifyCache(plain, plain).Verdict != Confirmed {
		t.Fatal("both confirmed must stay confirmed")
	}
}

// Live Juice Shop 2026-12-16: bob's PUT rewrote alice's
// address and transferred ownership; owner read-back
// refused (400). Class must stay object_write.
func TestJudgeWritePutGoneIsObjectWrite(t *testing.T) {
	in := WriteInput{
		OwnerLabel: "alice", AccessedAs: "bob", Method: "PUT",
		Pre:  Snapshot{Exists: true, MarkerPresent: true, Status: 200, ContentHash: "aaa"},
		Post: Snapshot{Exists: false, MarkerPresent: false, Status: 400},
	}
	d := JudgeWrite(in)
	if d.Verdict != Confirmed || d.Class != ClassObjectWrite {
		t.Fatalf("want CONFIRMED object_write, got %s %s (%s)", d.Verdict, d.Class, d.Reason)
	}
}
