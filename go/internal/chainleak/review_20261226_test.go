package chainleak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-8 review (2026-12-26): a math-bold/small-cap twin
// of the disclosed-to identity is the same identity —
// its own use must not fabricate a chain. Bob is the
// positive control.
func TestReviewMathTwinNotAChain(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex("𝐚lice", "GET", "http://lab/vehicle/"+aliceVehicle+"/location", 200, "", `{}`),
		ex("ᴀlice", "GET", "http://lab/vehicle/"+aliceVehicle+"/location", 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("math twin fabricated chain: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle+"/location", 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed {
		t.Fatalf("positive control chain lost: %+v", entries)
	}
}

// Secret-prefix, credential-pair and comma labels must
// not print in entry identities or Detail.
func TestReviewIdentityLeaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("whsec_0123456789abcdef", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("password=hunter2secret", "GET", "http://lab/orders/123456", 200, "", `{}`),
		ex("alice,bob", "GET", "http://lab/orders/123456", 200, "", `{}`),
	})
	if len(entries) == 0 {
		t.Fatal("want chain entries")
	}
	for _, e := range entries {
		joined := e.SourceIdentity + " " + e.UsingIdentity + " " + e.Detail()
		for _, leak := range []string{"whsec_", "hunter2secret", "alice,bob"} {
			if strings.Contains(joined, leak) {
				t.Fatalf("leak %q in %q", leak, joined)
			}
		}
	}
}

// A math-bold id field name still discloses.
func TestReviewDisguisedIDField(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"𝐮ser_id":123456}]`),
		ex("bob", "GET", "http://lab/users/123456", 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Field != "user_id" {
		t.Fatalf("disguised id field missed: %+v", entries)
	}
}

// A hand-built entry must not print counts its own Uses
// refutes, nor ID-shaped template segments verbatim.
func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{SourceIdentity: "alice", UsingIdentity: "bob",
		Template: "/api/usr_41/orders", Field: "order_id",
		Uses: 1, Served: 5, Refused: 3, Verdict: VerdictServed}
	d := e.Detail()
	for _, bad := range []string{"usr_41", "5 served", "3 refused"} {
		if strings.Contains(d, bad) {
			t.Fatalf("hand-built detail bad %q: %s", bad, d)
		}
	}
	e2 := Entry{SourceIdentity: "alice", UsingIdentity: "bob",
		Template: "/api/orders/{id}", Field: "order_id",
		Uses: -2, Served: -1, Refused: 0, Verdict: VerdictServed}
	if strings.Contains(e2.Detail(), "-") && strings.Contains(e2.Detail(), "-2 use") {
		t.Fatalf("negative counts printed: %s", e2.Detail())
	}
	// Positive control: consistent counts still print.
	e3 := Entry{SourceIdentity: "alice", UsingIdentity: "bob",
		Template: "/api/orders/{id}", Field: "order_id",
		Uses: 3, Served: 2, Refused: 1, Verdict: VerdictServed}
	if !strings.Contains(e3.Detail(), "3 use(s), 2 served, 1 refused") {
		t.Fatalf("genuine counts lost: %s", e3.Detail())
	}
}
