package graphql

import (
	"strings"
	"testing"
)

// A hand-built Entry must not inject lines or leak a
// secret-shaped label through Detail, and a verdict its
// own counts refute must not be claimed (sibling
// enumeration/actionlevel Detail rule).
func TestReview20261229DetailHandBuiltScrubbedAndHonest(t *testing.T) {
	e := Entry{
		Operation: "query\nFAKE", RootField: "user\r\nFAKE",
		Verdict: VerdictCrossIDServed, CrossIDValues: 0,
		ServedTo: []string{"alice\nFAKE", "sk-live-sekrit42"},
	}
	d := e.Detail()
	if strings.Contains(d, "\n") || strings.Contains(d, "\r") ||
		strings.Contains(d, "sekrit42") {
		t.Fatalf("detail injection/leak: %q", d)
	}
	if strings.Contains(d, "served to multiple identities") {
		t.Fatalf("detail claims cross serve its counts refute: %q", d)
	}
	// Positive control: a supported cross serve still
	// renders exactly its claim.
	ok := Entry{Operation: "query", RootField: "user",
		Verdict: VerdictCrossIDServed, CrossIDValues: 2,
		ServedTo: []string{"alice", "bob"}}
	if d := ok.Detail(); !strings.Contains(d,
		"2 object-ID value(s) served to multiple identities (alice, bob)") {
		t.Fatalf("positive control detail = %q", d)
	}
	// Negative counts clamp instead of printing.
	neg := Entry{Operation: "query", RootField: "user",
		Verdict: VerdictRefusedOnly, Refused: -3}
	if d := neg.Detail(); strings.Contains(d, "-3") ||
		strings.Contains(d, "every recorded attempt was refused") {
		t.Fatalf("negative-count detail = %q", d)
	}
}
