package accessmatrix

// Lane AF (2026-12-25) second pass on verdict content
// proof: human-chosen weak canaries, foreign-key IDs,
// shell bodies and shared families. Weak spellings that
// passed the distinct/periodic/sequential floor (a date,
// password123, a keyboard walk) fabricated violations
// from unrelated bodies; an envelope-only shell slice
// marked a private object shared and downgraded it; and
// an ID only the request body supplied earned an
// as_expected enforcement verdict. Foreign-key and
// nested-owner shapes were already refuted and are pinned.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestLaneAF20261225WeakCanarySpellingsNotProof(t *testing.T) {
	for _, marker := range []string{
		"2026-12-25", "20261225", "12/25/2026",
		"password123", "welcome123", "letmein1234",
		"changeme123", "success123", "admin12345",
		"canary1234", "test123456", "deadbeefcafe",
		"qwerty1234", "asdfgh1234", "abcdefgh1",
		"123456789a", "hello12345", "1122334455",
		"a1b2c3d4e5", "aaaaaaab1c",
	} {
		obj := models.OwnedObject{
			ObjectID: "42", OwnerLabel: "alice",
			SourceEndpoint: "GET " + base + "/api/things/42",
			CanaryMarker:   marker,
		}
		unrelated := exchange("bob", "GET", base+"/api/things/43", 200,
			`{"id":43,"note":"`+marker+`"}`, "")
		if ResponseContainsObject(obj, unrelated) {
			t.Errorf("weak marker %q counted as content proof", marker)
		}
	}
	// Real markers stay usable, including the long
	// zero-padded and sequential-fragment spellings.
	for _, marker := range []string{
		"CANARY-XYZ-99",
		"b0la-canary-0123456789abcdef0123456789abcdef",
		"b0la-canary-0000000000000000000000000000002a",
	} {
		obj := models.OwnedObject{
			ObjectID: "42", OwnerLabel: "alice",
			SourceEndpoint: "GET " + base + "/api/things/42",
			CanaryMarker:   marker,
		}
		leak := exchange("bob", "GET", base+"/api/things/43", 200,
			`{"id":43,"note":"`+marker+`"}`, "")
		if !ResponseContainsObject(obj, leak) {
			t.Errorf("strong marker %q no longer counts as content proof", marker)
		}
	}
}

func TestLaneAF20261225ForeignKeyAndShellBodiesNotProof(t *testing.T) {
	own := privateMap()
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	thing42 := objectOf(own, "42")
	cases := []struct{ name, url, body string }{
		{"thing_id at detail", base + "/api/things/42", `{"thing_id":42,"name":"x"}`},
		{"thingId at detail", base + "/api/things/42", `{"thingId":42}`},
		{"owner_id in list", base + "/api/things", `[{"id":43,"owner_id":42}]`},
		{"parent.id in list", base + "/api/things", `[{"id":43,"parent":{"id":42}}]`},
		{"data.thing_id aggregate", base + "/api/search", `{"data":{"thing_id":42}}`},
		{"things.thing_id aggregate", base + "/api/search", `{"things":[{"thing_id":42}]}`},
		{"error.id shell", base + "/api/things/42", `{"error":{"id":42},"message":"not found"}`},
		{"errors list shell", base + "/api/things/42", `{"errors":[{"id":42,"message":"no"}]}`},
		{"data.id other surface", base + "/api/me", `{"data":{"id":42,"name":"bob"}}`},
		{"items.owner.things", base + "/api/search", `{"items":[{"owner":{"things":[{"id":42}]}}]}`},
	}
	for _, c := range cases {
		ex := exchange("bob", "GET", c.url, 200, c.body, "")
		if ResponseContainsObject(thing42, ex) {
			t.Errorf("%s: body %s counted as alice's thing 42", c.name, c.body)
		}
		for _, verdict := range VerdictsForExchange(matrix, own, ex) {
			if verdict.ObjectID == "42" && verdict.Verdict == "policy_violation" {
				t.Errorf("%s: verdict %+v, want no policy_violation for 42", c.name, verdict)
			}
		}
	}
}

func TestLaneAF20261225RequestBodyOnlyIDNoVerdict(t *testing.T) {
	own := privateMap()
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The ID only the request supplied never tested access:
	// no verdict, and in particular no as_expected.
	for _, ex := range []models.Exchange{
		exchange("bob", "POST", base+"/api/things", 403, `{"error":"no"}`, `{"id":42,"name":"mine"}`),
		exchange("bob", "POST", base+"/api/things", 200, `{"success":true}`, `{"id":42}`),
	} {
		if verdicts := VerdictsForExchange(matrix, own, ex); len(verdicts) != 0 {
			t.Errorf("request-body-only ID verdicts=%+v, want none", verdicts)
		}
	}
	// A path-ID refusal is still enforcement, and response
	// content still earns the violation.
	verdicts := VerdictsForExchange(matrix, own,
		exchange("bob", "GET", base+"/api/things/42", 403, `{"error":"no"}`, ""))
	if len(verdicts) != 1 || verdicts[0].Verdict != "as_expected" {
		t.Fatalf("path refusal verdicts=%+v, want as_expected", verdicts)
	}
	verdicts = VerdictsForExchange(matrix, own,
		exchange("bob", "POST", base+"/api/things", 200,
			`{"id":42,"secret":"a-secret"}`, `{"id":42}`))
	if len(verdicts) != 1 || verdicts[0].Verdict != "policy_violation" {
		t.Fatalf("response content verdicts=%+v, want policy_violation", verdicts)
	}
}

func TestLaneAF20261225SharedShellDoesNotDowngrade(t *testing.T) {
	shells := []struct{ name, url, body string }{
		{"envelope list slice", base + "/api/things", `[{"id":42,"success":true}]`},
		{"message/code list slice", base + "/api/things", `[{"id":42,"message":"ok","code":200}]`},
		{"status list slice", base + "/api/things", `[{"id":42,"status":"ok"}]`},
		{"aggregate shell", base + "/api/search", `{"things":[{"id":42,"success":true}]}`},
		{"foreign-key sighting", base + "/api/things",
			`[{"id":43,"owner_id":42,"name":"bob-thing","kind":"gadget"}]`},
	}
	for _, c := range shells {
		own := privateMap()
		own.Observe(exchange("alice", "GET", c.url, 200, c.body, ""))
		own.Observe(exchange("bob", "GET", c.url, 200, c.body, ""))
		matrix, err := BuildAccessMatrix(own, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := matrix.Expected("bob", "42", "GET "+base+"/api/things/42"); got != Denied {
			t.Errorf("%s: bob/42 expected=%q, want denied (shared families %v)",
				c.name, got, own.SharedFamilies("42"))
		}
	}
	// Genuine shared content still downgrades.
	own := privateMap()
	body := `[{"id":42,"name":"public thing","caption":"for everyone"}]`
	own.Observe(exchange("alice", "GET", base+"/api/things", 200, body, ""))
	own.Observe(exchange("bob", "GET", base+"/api/things", 200, body, ""))
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := matrix.Expected("bob", "42", "GET "+base+"/api/things/42"); got != Allowed {
		t.Errorf("genuine shared bob/42 expected=%q, want allowed", got)
	}
}
