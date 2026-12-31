package telemetrybola

// Wave3 lane C adversarial (2026-12-31): a stranger's
// DELETE/PUT/POST on a public object was labelled
// "public" with the gate passing; invalid UTF-8 labels
// were accepted and mangled by JSON; secret-shaped
// labels evaded the hint list in homoglyph/fullwidth/
// zero-width/percent spellings.

import (
	"encoding/json"
	"strings"
	"testing"
)

func wave3TeleIn(method string, status int, vis string) Input {
	return Input{
		Access: []Access{{Session: "s-bob", ObjectID: "obj1",
			Method: method, Path: "/api/obj1", Status: status}},
		Auth:      []Auth{{Session: "s-bob", Principal: "bob"}},
		Ownership: []Ownership{{ObjectID: "obj1", Owner: "alice", Visibility: vis}},
	}
}

func TestWave3LaneCPublicWriteIsViolation(t *testing.T) {
	opts := Options{FailOnViolation: true, FailOnStateChanging: true}
	for _, m := range []string{"DELETE", "PUT", "PATCH", "POST", "PURGE"} {
		rep, err := Build(wave3TeleIn(m, 200, "public"), opts)
		if err != nil || rep.Rows[0].Verdict != "violation" ||
			rep.StateChanging != 1 || !rep.Gate.Tripped {
			t.Fatalf("%s public: err=%v verdict=%s sc=%d gate=%v",
				m, err, rep.Rows[0].Verdict, rep.StateChanging, rep.Gate)
		}
		raw, _ := json.Marshal(rep)
		if _, err := ParseReport(raw); err != nil {
			t.Fatalf("%s public genuine report refused: %v", m, err)
		}
	}
	// Public read stays public; owner write stays own;
	// admin write stays expected_shared.
	rep, _ := Build(wave3TeleIn("GET", 200, "public"), opts)
	if rep.Rows[0].Verdict != "public" || rep.Gate.Tripped {
		t.Fatalf("public read: %+v gate=%v", rep.Rows[0], rep.Gate)
	}
	in := wave3TeleIn("DELETE", 200, "public")
	in.Auth[0].Principal = "alice"
	rep, _ = Build(in, opts)
	if rep.Rows[0].Verdict != "expected_own" {
		t.Fatalf("owner public write: %s", rep.Rows[0].Verdict)
	}
	in = wave3TeleIn("DELETE", 200, "public")
	in.Auth[0].Role = "admin"
	rep, _ = Build(in, opts)
	if rep.Rows[0].Verdict != "expected_shared" {
		t.Fatalf("admin public write: %s", rep.Rows[0].Verdict)
	}
	// A hand-edited report relabelling the public write
	// back to "public" must refuse.
	rep, _ = Build(wave3TeleIn("DELETE", 200, "public"), Options{})
	rep.Rows[0].Verdict = "public"
	rep.Rows[0].Reason = "object is recorded public"
	rep.Violations, rep.StateChanging, rep.Public = 0, 0, 1
	rep.DistinctReaders, rep.DistinctOwners = 0, 0
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err == nil {
		t.Fatal("ParseReport accepted state-changing public row")
	}
}

func TestWave3LaneCInvalidUTF8AndSecretSpellings(t *testing.T) {
	in := wave3TeleIn("GET", 200, "private")
	in.Auth[0].Principal = "bob\xff\xfe"
	if _, err := Build(in, Options{}); err == nil {
		t.Fatal("invalid UTF-8 principal accepted")
	}
	in = wave3TeleIn("GET", 200, "private")
	in.Access[0].ObjectID = "obj\xff"
	in.Ownership[0].ObjectID = "obj\xff"
	if _, err := Build(in, Options{}); err == nil {
		t.Fatal("invalid UTF-8 object id accepted")
	}
	for _, p := range []string{
		"/x/tоken=abc123456",         // Cyrillic о
		"/x/tok\u200ben=abc123456",   // zero-width split
		"/x/ｔｏｋｅｎ=abc123456",         // fullwidth
		"/x/token%3Dabc123456",       // percent-encoded =
		"/x/sk-1234567890abcdef1234", // provider key shape
		"/x/AIzaSy1234567890abcdef",  // Google key shape
		"/x/Bearer: abc123456",       // bearer with colon
	} {
		in = wave3TeleIn("GET", 200, "private")
		in.Access[0].Path = p
		if _, err := Build(in, Options{}); err == nil {
			t.Errorf("secret-shaped path %q accepted", p)
		}
	}
	// Ordinary paths still pass.
	in = wave3TeleIn("GET", 200, "private")
	in.Access[0].Path = "/api/orders/42/items"
	rep, err := Build(in, Options{})
	if err != nil || !strings.Contains(RenderText(rep), "/api/orders/42/items") {
		t.Fatalf("ordinary path: err=%v", err)
	}
}
