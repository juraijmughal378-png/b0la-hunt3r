package planlint

import (
	"strings"
	"testing"
)

// Function-kind checks (2026-12-16): lint mirrors the
// bfla probe's pre-traffic refusals offline.

func validFunction() Check {
	return Check{
		Name:           "admin-users-as-bob",
		Kind:           "function",
		URL:            "https://lab.example/admin/users",
		Method:         "GET",
		ExpectContains: "root-note-value",
	}
}

func lintOne(t *testing.T, check Check) []Problem {
	t.Helper()
	return Lint(Plan{Checks: []Check{check}})
}

func wantProblem(t *testing.T, problems []Problem, severity, substr string) {
	t.Helper()
	for _, p := range problems {
		if p.Severity == severity && strings.Contains(p.Message, substr) {
			return
		}
	}
	t.Fatalf("problems = %+v, want %s containing %q", problems, severity, substr)
}

func TestLintFunctionValidShapes(t *testing.T) {
	templated := validFunction()
	templated.ExpectContains = ""
	templated.Method = "POST"
	templated.URL = "https://lab.example/admin/widgets"
	templated.Body = `{"name":"{{marker}}"}`
	templated.VerifyURL = "https://lab.example/admin/widgets-list"
	templated.RestoreMethod = "DELETE"
	templated.RestoreURL = "https://lab.example/admin/widgets/{{marker}}"

	markerProof := validFunction()
	markerProof.ExpectContains = ""
	markerProof.MarkerFile = "/tmp/admin-canary.txt"

	fixedEffect := validFunction()
	fixedEffect.Method = "POST"
	fixedEffect.VerifyURL = "https://lab.example/admin/state"
	fixedEffect.RestoreURL = "https://lab.example/admin/reset"

	namedIdentities := validFunction()
	namedIdentities.Admin, namedIdentities.As = "root", "bob"

	for name, check := range map[string]Check{
		"expect_contains":    validFunction(),
		"templated state":    templated,
		"marker file proof":  markerProof,
		"fixed effect+reset": fixedEffect,
		"named admin/as":     namedIdentities,
		"method default GET": func() Check { c := validFunction(); c.Method = ""; return c }(),
		"kind case tolerant": func() Check { c := validFunction(); c.Kind = " Function "; return c }(),
		"mixed with read":    validFunction(), // mixed-plan case below
		"expect_absent+reset": func() Check {
			c := fixedEffect
			c.ExpectContains, c.ExpectAbsent = "", "doomed-value-1"
			return c
		}(),
	} {
		if problems := lintOne(t, check); len(problems) != 0 {
			t.Errorf("%s: problems = %+v, want clean", name, problems)
		}
	}
	if problems := Lint(Plan{Checks: []Check{validRead(), validFunction(), validWrite()}}); len(problems) != 0 {
		t.Errorf("mixed read+function+write plan: %+v, want clean", problems)
	}
	// JSON round-trip: function fields are known fields,
	// not rejected as unknown by Parse.
	plan, err := Parse([]byte(`{"checks":[{"name":"f","kind":"function",` +
		`"url":"https://lab.example/admin/users","method":"GET",` +
		`"expect_contains":"root-note-value","admin":"root","as":"bob"}]}`))
	if err != nil {
		t.Fatalf("Parse function plan: %v", err)
	}
	if problems := Lint(plan); len(problems) != 0 {
		t.Fatalf("parsed function plan lint: %+v", problems)
	}
}

func TestLintFunctionErrors(t *testing.T) {
	mut := func(f func(*Check)) Check {
		c := validFunction()
		f(&c)
		return c
	}
	cases := []struct {
		name   string
		check  Check
		substr string
	}{
		{"missing url", mut(func(c *Check) { c.URL = "" }), "missing url"},
		{"relative url", mut(func(c *Check) { c.URL = "/admin/users" }), "not an absolute URL"},
		{"bad method", mut(func(c *Check) { c.Method = "FETCH" }), "is not GET"},
		{"admin equals as", mut(func(c *Check) { c.Admin, c.As = "bob", "bob" }), "distinct"},
		{"both expect", mut(func(c *Check) { c.ExpectAbsent = "doomed-value-1" }), "both set"},
		{"short expect", mut(func(c *Check) { c.ExpectContains = "root" }), "shorter than 8"},
		{"expect_absent no verify", mut(func(c *Check) {
			c.ExpectContains, c.ExpectAbsent = "", "doomed-value-1"
		}), "requires verify_url"},
		{"restore no verify", mut(func(c *Check) {
			c.RestoreURL = "https://lab.example/admin/reset"
		}), "restore_url requires verify_url"},
		{"templated no verify", mut(func(c *Check) {
			c.ExpectContains = ""
			c.Body = `{"name":"{{marker}}"}`
		}), "supply verify_url"},
		{"spaced marker", mut(func(c *Check) {
			c.ExpectContains = ""
			c.Body = `{"name":"{{ marker }}"}`
			c.VerifyURL = "https://lab.example/admin/list"
		}), "spaced {{ marker }}"},
		{"fixed effect no restore", mut(func(c *Check) {
			c.VerifyURL = "https://lab.example/admin/state"
		}), "requires restore_url"},
		{"marker proof state no restore", mut(func(c *Check) {
			c.ExpectContains = ""
			c.VerifyURL = "https://lab.example/admin/state"
		}), "fixed proof value requires restore_url"},
		{"expect in body", mut(func(c *Check) {
			c.Body = `{"note":"root-note-value"}`
		}), "reflection, not proof"},
		{"expect in url", mut(func(c *Check) {
			c.URL = "https://lab.example/admin/root-note-value"
		}), "reflection, not proof"},
	}
	for _, tc := range cases {
		wantProblem(t, lintOne(t, tc.check), SeverityError, tc.substr)
	}
}

func TestLintFunctionWarnings(t *testing.T) {
	// Templated state proof without restore: allowed,
	// but the effect is left in place.
	c := validFunction()
	c.ExpectContains = ""
	c.Method = "POST"
	c.Body = `{"name":"{{marker}}"}`
	c.VerifyURL = "https://lab.example/admin/widgets-list"
	wantProblem(t, lintOne(t, c), SeverityWarning, "cleanup is unverified")

	// Read/write fields on a function check are ignored.
	c = validFunction()
	c.ReadURL = "https://lab.example/notes/1"
	c.WriteMethod = "PUT"
	wantProblem(t, lintOne(t, c), SeverityWarning, "they will be ignored")

	// Function fields on a write check are ignored
	// (usually a misspelled kind).
	w := validWrite()
	w.URL = "https://lab.example/admin/users"
	w.ExpectContains = "root-note-value"
	wantProblem(t, lintOne(t, w), SeverityWarning, "want kind \"function\"")

	// Unknown kind message names all three kinds.
	bad := validFunction()
	bad.Kind = "vertical"
	wantProblem(t, lintOne(t, bad), SeverityError, `"read", "write", "function" or "markerless-delete"`)
}
