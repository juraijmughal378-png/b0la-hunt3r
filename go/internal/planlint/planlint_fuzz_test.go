package planlint

import (
	"encoding/json"
	"reflect"
	"testing"
)

// Fuzz wave 2026-12-16: planlint (the authz-matrix plan
// parser) had no fuzz target. Seeds mirror the existing
// fixtures (valid write/read/function checks, marker in
// write body, unknown field, trailing data). Invariants:
// Parse+Lint never panic; Lint is deterministic and every
// problem carries a known severity with HasErrors
// agreeing; an empty plan always errors; a parsed plan
// round-trips through JSON to an identical Lint verdict.
func FuzzParseLintPlan(f *testing.F) {
	f.Add([]byte(`{"checks":[{"name":"put-note","kind":"write","read_url":"https://lab.example/api/notes/1","write_method":"PUT","write_url":"https://lab.example/api/notes/1","write_body":"{\"title\":\"x\"}","restore_method":"PUT","restore_url":"https://lab.example/api/notes/1","restore_body":"{\"title\":\"{{marker}}\"}"}]}`))
	f.Add([]byte(`{"checks":[{"name":"read-note","kind":"read","read_url":"https://lab.example/api/notes/1"}]}`))
	f.Add([]byte(`{"checks":[{"name":"fn","kind":"function","url":"https://lab.example/api/admin","method":"POST","expect_contains":"admin-panel","admin":"alice","as":"bob"}]}`))
	f.Add([]byte(`{"checks":[]}`))
	f.Add([]byte(`{"checks":[{"name":"x","kind":"write","read_url":"https://lab.example/1","write_method":"DELETE","write_url":"https://lab.example/1","write_body":"{{ marker }}"}]}`))
	f.Add([]byte(`{"checks":[{"name":"x","restore_ulr":"https://lab.example/1"}]}`))
	f.Add([]byte(`{"checks":[{"name":"x","kind":"read","read_url":"not a url"}]} {}`))
	f.Add([]byte(``))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"checks":[{"name":"x"},{"name":" x "},{"name":""}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 16384 {
			return
		}
		plan, err := Parse(raw)
		if err != nil {
			return
		}
		problems := Lint(plan)
		if again := Lint(plan); !reflect.DeepEqual(problems, again) {
			t.Fatalf("Lint not deterministic:\n%+v\n%+v", problems, again)
		}
		hasErr := false
		for _, p := range problems {
			switch p.Severity {
			case SeverityError:
				hasErr = true
			case SeverityWarning:
			default:
				t.Fatalf("problem severity %q outside error/warning", p.Severity)
			}
			if p.Message == "" {
				t.Fatalf("problem with empty message: %+v", p)
			}
		}
		if HasErrors(problems) != hasErr {
			t.Fatalf("HasErrors=%v, problems=%+v", HasErrors(problems), problems)
		}
		if len(plan.Checks) == 0 && !hasErr {
			t.Fatal("empty plan linted without an error")
		}
		encoded, err := json.Marshal(plan)
		if err != nil {
			t.Fatalf("marshal parsed plan: %v", err)
		}
		reparsed, err := Parse(encoded)
		if err != nil {
			t.Fatalf("re-parse of marshalled plan failed: %v (%s)", err, encoded)
		}
		if got := Lint(reparsed); !reflect.DeepEqual(problems, got) {
			t.Fatalf("Lint changed across JSON round-trip:\n%+v\n%+v", problems, got)
		}
	})
}
