package planlint

import (
	"strings"
	"testing"
)

// Review 2026-12-29 (lane E): mutating read legs linted
// clean (execute/pay/create/verify verbs, http_method /
// action_name carriers, slug-id action zone, admin/v1
// prefixed action-before-id), a POST/QUERY read leg with
// no body linted clean, and Parse echoed numeric secrets
// with no size/UTF-8 bound.
func TestReview20261229MutatingReadLegs(t *testing.T) {
	for _, url := range []string{
		"https://lab.example/notes/1/execute",
		"https://lab.example/notes/1/pay",
		"https://lab.example/notes/1/create",
		"https://lab.example/notes/1/verify",
		"https://lab.example/notes/1?action=execute",
		"https://lab.example/notes/1?http_method=DELETE",
		"https://lab.example/notes/1?action_name=delete",
		"https://lab.example/notes/abc/delete/extra",
		"https://lab.example/notes/delete/abc",
		"https://lab.example/admin/delete/1",
		"https://lab.example/api/v1/delete/1",
	} {
		c := validRead()
		c.ReadURL = url
		if !HasErrors(Lint(Plan{Checks: []Check{c}})) {
			t.Fatalf("mutating read leg %s linted clean", url)
		}
	}
	// Positive controls stay clean.
	for _, url := range []string{
		"https://lab.example/api/notes/1",
		"https://lab.example/api/share/1",
		"https://lab.example/api/deleted-items/1",
	} {
		c := validRead()
		c.ReadURL = url
		if probs := Lint(Plan{Checks: []Check{c}}); len(probs) != 0 {
			t.Fatalf("legitimate read %s flagged: %+v", url, probs)
		}
	}
}

func TestReview20261229PostReadNeedsBody(t *testing.T) {
	for _, method := range []string{"POST", "QUERY"} {
		c := validRead()
		c.ReadMethod = method
		if !HasErrors(Lint(Plan{Checks: []Check{c}})) {
			t.Fatalf("%s read leg without body linted clean", method)
		}
	}
	// Positive control: GraphQL query body stays clean.
	c := validRead()
	c.ReadMethod = "POST"
	c.ReadURL = "https://lab.example/graphql"
	c.ReadBody = `{"query":"query { note(id: 1) { body } }"}`
	if probs := Lint(Plan{Checks: []Check{c}}); len(probs) != 0 {
		t.Fatalf("GraphQL read flagged: %+v", probs)
	}
}

func TestReview20261229ParseHardening(t *testing.T) {
	_, err := Parse([]byte(`{"checks":[{"name":"x","kind":"read","read_url":"https://h/1","post_reads":4111111111111111.5}]}`))
	if err == nil || strings.Contains(err.Error(), "4111111111111111") {
		t.Fatalf("numeric value echoed: %v", err)
	}
	if _, err := Parse([]byte("{\"checks\":[{\"name\":\"bad\xffname\"}]}")); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	big := []byte(`{"checks":[],"pad":"` + strings.Repeat("a", 17<<20) + `"}`)
	if _, err := Parse(big); err == nil {
		t.Fatal("oversized plan accepted")
	}
	// Positive control.
	if _, err := Parse([]byte(`{"checks":[{"name":"x","kind":"read","read_url":"https://h/1"}]}`)); err != nil {
		t.Fatalf("genuine plan refused: %v", err)
	}
}
