package planlint

// shared_with declaration lint (2026-12-24, lane AK).

import (
	"strings"
	"testing"
)

func TestLintSharedWith(t *testing.T) {
	// Valid declaration: warning only, no error.
	c := validRead()
	c.SharedWith = []string{"bob", "carol"}
	problems := Lint(Plan{Checks: []Check{c}})
	if HasErrors(problems) {
		t.Fatalf("valid shared_with must not error: %+v", problems)
	}
	foundWarn := false
	for _, p := range problems {
		if p.Severity == SeverityWarning && strings.Contains(p.Message, "shared_with") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("shared_with warning missing: %+v", problems)
	}

	for name, shared := range map[string][]string{
		"blank":     {" "},
		"padded":    {" bob"},
		"duplicate": {"bob", "Bob"},
		"control":   {"bo\x00b"},
	} {
		t.Run(name, func(t *testing.T) {
			c := validRead()
			c.SharedWith = shared
			if !HasErrors(Lint(Plan{Checks: []Check{c}})) {
				t.Fatalf("shared_with %q must error", shared)
			}
		})
	}

	// Cap.
	c = validRead()
	for i := 0; i < 17; i++ {
		c.SharedWith = append(c.SharedWith, string(rune('a'+i)))
	}
	if !HasErrors(Lint(Plan{Checks: []Check{c}})) {
		t.Fatal("shared_with over cap must error")
	}

	// Parse: field known, misspelling refused.
	plan, err := Parse([]byte(`{"checks":[{"name":"r","kind":"read","read_url":"https://lab.example/notes/1","shared_with":["bob"]}]}`))
	if err != nil || len(plan.Checks) != 1 || len(plan.Checks[0].SharedWith) != 1 {
		t.Fatalf("parse shared_with: %+v err=%v", plan, err)
	}
	if _, err := Parse([]byte(`{"checks":[{"name":"r","kind":"read","read_url":"https://lab.example/notes/1","shared_wtih":["bob"]}]}`)); err == nil {
		t.Fatal("misspelled shared_wtih must be refused as unknown field")
	}
	// Wrong type refused.
	if _, err := Parse([]byte(`{"checks":[{"name":"r","kind":"read","read_url":"https://lab.example/notes/1","shared_with":"bob"}]}`)); err == nil {
		t.Fatal("shared_with as string must be refused")
	}
}
