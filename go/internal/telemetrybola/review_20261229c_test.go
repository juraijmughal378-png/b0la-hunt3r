package telemetrybola

import (
	"encoding/json"
	"strings"
	"testing"
)

// Lane AQ third pass (2026-12-29): encoding/json folds
// long-s (ſ->s) and Kelvin (K->k) when matching struct
// fields, but the ambiguous-key scan folded with plain
// ToLower, so "ſtatus" filled Status beside/behind the
// exact key other readers see. Role/visibility were
// lower-cased only, so a fullwidth/ZWSP "admin" reader
// was labelled a violation instead of expected_shared.
func TestReview20261229cLongSKeysAndFoldedRole(t *testing.T) {
	inputs := []string{
		`{"access":[],"auth":[{"ſession":"s-a","principal":"alice"}],"ownership":[]}`,
		`{"access":[{"session":"s-b","object_id":"101","method":"GET","path":"/o","ſtatus":403,"status":200}],"auth":[],"ownership":[]}`,
		`{"acceſs":[],"auth":[],"ownership":[]}`,
	}
	for _, raw := range inputs {
		if _, err := ParseInput([]byte(raw)); err == nil {
			t.Errorf("ParseInput accepted long-s key spelling: %s", raw)
		}
	}
	rep, err := Build(base(), Options{FailOnViolation: true})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("clean gated report refused: %v", err)
	}
	for _, mut := range []string{
		strings.Replace(string(raw), `"violations":2`, `"violationſ":2`, 1),
		strings.Replace(string(raw), `"status":200`, `"ſtatus":403,"status":200`, 1),
	} {
		if mut == string(raw) {
			t.Fatal("mutation did not apply")
		}
		if _, err := ParseReport([]byte(mut)); err == nil {
			t.Errorf("ParseReport accepted long-s key spelling: %.80s", mut)
		}
	}
	// Hand-edited gate: a state-changing reason citing
	// zero state-changing rows beside read violations.
	readOnly := base()
	readOnly.Access = readOnly.Access[:2] // own + one read violation
	rep2, err := Build(readOnly, Options{})
	if err != nil {
		t.Fatal(err)
	}
	rep2.Gate = Gate{Tripped: true, Reasons: []string{"0 state-changing violation row(s) recorded"}}
	raw2, _ := json.Marshal(rep2)
	if _, err := ParseReport(raw2); err == nil {
		t.Error("ParseReport accepted zero state-changing gate reason")
	}

	for _, role := range []string{"ａｄｍｉｎ", "admin\u200b", "ADMIN"} {
		in := base()
		in.Auth[2].Role = role
		rep, err := Build(in, Options{})
		if err != nil {
			t.Fatalf("role %q: %v", role, err)
		}
		if rep.Rows[5].Verdict != "expected_shared" || rep.Violations != 2 {
			t.Fatalf("role %q not recognised as admin: row=%+v violations=%d", role, rep.Rows[5], rep.Violations)
		}
	}
	// Fullwidth visibility is the public declaration a
	// reader sees, not a non-canonical refusal/violation.
	in := base()
	in.Ownership[2].Visibility = "ｐｕｂｌｉｃ"
	rep, err = Build(in, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Rows[4].Verdict != "public" {
		t.Fatalf("fullwidth public not recognised: %+v", rep.Rows[4])
	}
	// Control: a plain user role still violates.
	in = base()
	in.Auth[2].Role = "user"
	rep, err = Build(in, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Rows[5].Verdict != "violation" {
		t.Fatalf("user role folded into admin: %+v", rep.Rows[5])
	}
}
