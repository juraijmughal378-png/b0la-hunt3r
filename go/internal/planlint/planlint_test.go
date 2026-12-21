package planlint

import (
	"strings"
	"testing"
)

func validWrite() Check {
	return Check{
		Name:          "put-note",
		Kind:          "write",
		ReadURL:       "https://lab.example/api/notes/1",
		WriteMethod:   "PUT",
		WriteURL:      "https://lab.example/api/notes/1",
		WriteBody:     `{"title":"pwned"}`,
		RestoreMethod: "PUT",
		RestoreURL:    "https://lab.example/api/notes/1",
		RestoreBody:   `{"title":"{{marker}}"}`,
	}
}

func validRead() Check {
	return Check{
		Name:    "read-note",
		Kind:    "read",
		ReadURL: "https://lab.example/api/notes/1",
	}
}

type want struct {
	severity string
	substr   string
}

func errHas(substr string) want  { return want{SeverityError, substr} }
func warnHas(substr string) want { return want{SeverityWarning, substr} }

func TestLint(t *testing.T) {
	mut := func(base Check, f func(*Check)) Check {
		f(&base)
		return base
	}
	plan := func(checks ...Check) Plan { return Plan{Checks: checks} }

	tests := []struct {
		name string
		plan Plan
		want []want
	}{
		// --- clean plans ---
		{"valid write", plan(validWrite()), nil},
		{"valid read", plan(validRead()), nil},
		{"valid mixed", plan(validRead(), validWrite()), nil},
		{"empty kind defaults to write", plan(mut(validWrite(), func(c *Check) { c.Kind = "" })), nil},
		{"kind and method case/space tolerant", plan(mut(validWrite(), func(c *Check) {
			c.Kind, c.WriteMethod, c.RestoreMethod = " Write ", " put ", "put"
		})), nil},
		{"read kind uppercase", plan(mut(validRead(), func(c *Check) { c.Kind = "READ" })), nil},
		{"http allowed", plan(mut(validRead(), func(c *Check) {
			c.ReadURL = "http://127.0.0.1:8080/api/notes/1"
		})), nil},
		{"marker_file on read is fine", plan(mut(validRead(), func(c *Check) {
			c.MarkerFile = "/tmp/marker.txt"
		})), nil},
		{"POST write with marker restore", plan(mut(validWrite(), func(c *Check) {
			c.WriteMethod = "POST"
		})), nil},
		{"DELETE with POST restore needs no marker warning", plan(mut(validWrite(), func(c *Check) {
			c.WriteMethod, c.RestoreMethod, c.RestoreBody = "DELETE", "POST", `{"title":"note"}`
			c.PostReads = 3
		})), nil},
		{"names differing only by case are not duplicates", plan(
			validRead(), mut(validRead(), func(c *Check) { c.Name = "READ-NOTE" })), nil},

		// --- plan level / names / kind ---
		{"empty plan", Plan{}, []want{errHas("plan has no checks")}},
		{"nil checks", Plan{Checks: nil}, []want{errHas("plan has no checks")}},
		{"empty name", plan(mut(validRead(), func(c *Check) { c.Name = "" })),
			[]want{errHas("check name is empty")}},
		{"whitespace name", plan(mut(validRead(), func(c *Check) { c.Name = "  " })),
			[]want{errHas("check name is empty")}},
		{"duplicate name", plan(validRead(), validRead()),
			[]want{errHas(`duplicate check name "read-note"`)}},
		{"duplicate name after trim", plan(validRead(),
			mut(validRead(), func(c *Check) { c.Name = " read-note " })),
			[]want{errHas("duplicate check name")}},
		{"triple duplicate reports twice", plan(validRead(), validRead(), validRead()),
			[]want{errHas("duplicate"), errHas("duplicate")}},
		{"bogus kind", plan(mut(validRead(), func(c *Check) { c.Kind = "delete" })),
			[]want{errHas(`kind "delete" is not "read", "write", "function" or "markerless-delete"`)}},
		{"bogus kind does not cascade", plan(Check{Name: "x", Kind: "bogus",
			ReadURL: "https://lab.example/a"}),
			[]want{errHas("kind")}},
		{"bogus kind still checks read_url", plan(Check{Name: "x", Kind: "bogus"}),
			[]want{errHas("kind"), errHas("read_url is missing")}},

		// --- read_url / URL shape ---
		{"read missing read_url", plan(mut(validRead(), func(c *Check) { c.ReadURL = "" })),
			[]want{errHas("read_url is missing")}},
		{"write missing read_url", plan(mut(validWrite(), func(c *Check) { c.ReadURL = " " })),
			[]want{errHas("read_url is missing")}},
		{"relative read_url", plan(mut(validRead(), func(c *Check) { c.ReadURL = "/api/notes/1" })),
			[]want{errHas("read_url")}},
		{"scheme-relative read_url", plan(mut(validRead(), func(c *Check) {
			c.ReadURL = "//lab.example/api/notes/1"
		})), []want{errHas("not an absolute URL")}},
		{"ftp read_url", plan(mut(validRead(), func(c *Check) {
			c.ReadURL = "ftp://lab.example/api/notes/1"
		})), []want{errHas(`scheme "ftp"`)}},
		{"hostless https read_url", plan(mut(validRead(), func(c *Check) {
			c.ReadURL = "https:///api/notes/1"
		})), []want{errHas("has no host")}},
		{"unparseable read_url", plan(mut(validRead(), func(c *Check) {
			c.ReadURL = "https://lab example/api"
		})), []want{errHas("not a valid URL")}},
		{"relative write_url", plan(mut(validWrite(), func(c *Check) { c.WriteURL = "/api/notes/1" })),
			[]want{errHas("write_url")}},
		{"ftp restore_url", plan(mut(validWrite(), func(c *Check) {
			c.RestoreURL = "ftp://lab.example/api/notes/1"
		})), []want{errHas("restore_url")}},

		// --- write method / write_url ---
		{"GET write method", plan(mut(validWrite(), func(c *Check) { c.WriteMethod = "GET" })),
			[]want{errHas(`write_method "GET" is not PUT, PATCH, DELETE or POST`)}},
		{"missing write method", plan(mut(validWrite(), func(c *Check) { c.WriteMethod = "" })),
			[]want{errHas("write_method is missing")}},
		{"missing write_url", plan(mut(validWrite(), func(c *Check) { c.WriteURL = "" })),
			[]want{errHas("write check is missing write_url")}},
		{"PATCH accepted", plan(mut(validWrite(), func(c *Check) { c.WriteMethod = "PATCH" })), nil},

		// --- marker in write_body ---
		{"marker in write_body", plan(mut(validWrite(), func(c *Check) {
			c.WriteBody = `{"title":"{{marker}}"}`
		})), []want{errHas("write_body contains {{marker}}")}},
		{"spaced marker in write_body", plan(mut(validWrite(), func(c *Check) {
			c.WriteBody = `{"title":"{{ marker }}"}`
		})), []want{errHas("marker must never be sent as the attacker")}},
		{"marker in restore_body is required, not an error", plan(validWrite()), nil},

		// --- restore / DELETE warnings ---
		{"PUT restore body without marker", plan(mut(validWrite(), func(c *Check) {
			c.RestoreBody = `{"title":"note"}`
		})), []want{warnHas("restore_body does not contain {{marker}}")}},
		{"PATCH write, default restore method, no marker", plan(mut(validWrite(), func(c *Check) {
			c.WriteMethod, c.RestoreMethod, c.RestoreBody = "PATCH", "", `{"title":"note"}`
		})), []want{warnHas("restore_body does not contain")}},
		{"DELETE with PUT restore without marker", plan(mut(validWrite(), func(c *Check) {
			c.WriteMethod, c.RestoreBody = "DELETE", `{"title":"note"}`
			c.PostReads = 3
		})), []want{warnHas("restore_body does not contain")}},
		{"PUT write with POST restore without marker", plan(mut(validWrite(), func(c *Check) {
			c.RestoreMethod, c.RestoreBody = "POST", `{"title":"note"}`
		})), []want{warnHas("restore_body does not contain")}},
		{"spaced marker in restore_body is not substituted", plan(mut(validWrite(), func(c *Check) {
			c.RestoreBody = `{"title":"{{ marker }}"}`
		})), []want{warnHas("restore_body does not contain {{marker}}")}},
		{"empty restore body with restore_url", plan(mut(validWrite(), func(c *Check) {
			c.RestoreBody = ""
		})), []want{warnHas("restore_body does not contain")}},
		{"DELETE without restore is candidate only", plan(mut(validWrite(), func(c *Check) {
			c.WriteMethod, c.RestoreMethod, c.RestoreURL, c.RestoreBody = "DELETE", "", "", ""
			c.PostReads = 3
		})), []want{warnHas("candidate only")}},
		{"DELETE with restore has no candidate warning", plan(mut(validWrite(), func(c *Check) {
			c.WriteMethod = "DELETE"
			c.PostReads = 3
		})), nil},
		{"PUT without restore: no warning per spec", plan(mut(validWrite(), func(c *Check) {
			c.RestoreMethod, c.RestoreURL, c.RestoreBody = "", "", ""
		})), nil},

		// --- read check carrying write fields ---
		{"read with write_method", plan(mut(validRead(), func(c *Check) { c.WriteMethod = "PUT" })),
			[]want{warnHas("write fields set (write_method)")}},
		{"read with write_url", plan(mut(validRead(), func(c *Check) {
			c.WriteURL = "https://lab.example/api/notes/1"
		})), []want{warnHas("write fields set (write_url)")}},
		{"read with restore fields lists them all", plan(mut(validRead(), func(c *Check) {
			c.RestoreMethod, c.RestoreURL, c.RestoreBody = "PUT",
				"https://lab.example/api/notes/1", `{"title":"{{marker}}"}`
		})), []want{warnHas("restore_method, restore_url, restore_body")}},
		{"read with marker write_body: error and warning", plan(mut(validRead(), func(c *Check) {
			c.WriteBody = "{{marker}}"
		})), []want{errHas("write_body contains"), warnHas("write fields set")}},

		// --- accumulation across checks, in plan order ---
		{"problems accumulate in order", plan(
			mut(validRead(), func(c *Check) { c.ReadURL = "" }),
			mut(validWrite(), func(c *Check) {
				c.WriteMethod, c.RestoreMethod, c.RestoreURL, c.RestoreBody = "DELETE", "", "", ""
				c.PostReads = 3
			}),
		), []want{errHas("read_url is missing"), warnHas("candidate only")}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Lint(tc.plan)
			if len(got) != len(tc.want) {
				t.Fatalf("Lint() = %d problems %v, want %d %v",
					len(got), got, len(tc.want), tc.want)
			}
			for i, w := range tc.want {
				if got[i].Severity != w.severity {
					t.Errorf("problem %d severity = %q, want %q (%v)",
						i, got[i].Severity, w.severity, got[i])
				}
				if !strings.Contains(got[i].Message, w.substr) {
					t.Errorf("problem %d message = %q, want substring %q",
						i, got[i].Message, w.substr)
				}
			}
		})
	}
}

func TestLintLabels(t *testing.T) {
	// Plan-level problem carries no check label.
	if got := Lint(Plan{}); len(got) != 1 || got[0].Check != "" {
		t.Errorf("empty plan problems = %v, want one with empty Check", got)
	}
	// A nameless check is labelled by index so the
	// operator can find it.
	got := Lint(Plan{Checks: []Check{validRead(), {Kind: "read",
		ReadURL: "https://lab.example/a"}}})
	if len(got) != 1 || got[0].Check != "checks[1]" {
		t.Errorf("nameless check problems = %v, want one labelled checks[1]", got)
	}
	// A named check is labelled by name.
	got = Lint(Plan{Checks: []Check{{Name: "alpha", Kind: "read"}}})
	if len(got) != 1 || got[0].Check != "alpha" {
		t.Errorf("named check problems = %v, want one labelled alpha", got)
	}
	// Clean plan returns an empty (non-nil) slice so it
	// marshals as [] rather than null.
	if got := Lint(Plan{Checks: []Check{validRead()}}); got == nil || len(got) != 0 {
		t.Errorf("clean Lint() = %v, want empty non-nil slice", got)
	}
}

func TestHasErrors(t *testing.T) {
	if HasErrors(nil) || HasErrors([]Problem{}) {
		t.Error("HasErrors(empty) = true, want false")
	}
	if HasErrors([]Problem{{Severity: SeverityWarning}}) {
		t.Error("HasErrors(warning only) = true, want false")
	}
	if !HasErrors([]Problem{{Severity: SeverityWarning}, {Severity: SeverityError}}) {
		t.Error("HasErrors(with error) = false, want true")
	}
}

func TestParse(t *testing.T) {
	t.Run("full plan round-trips fields", func(t *testing.T) {
		raw := []byte(`{"checks":[{
			"name":"put-note","kind":"write",
			"read_url":"https://lab.example/api/notes/1",
			"write_method":"PUT",
			"write_url":"https://lab.example/api/notes/1",
			"write_body":"{\"title\":\"pwned\"}",
			"restore_method":"PUT",
			"restore_url":"https://lab.example/api/notes/1",
			"restore_body":"{\"title\":\"{{marker}}\"}",
			"marker_file":"/tmp/marker.txt"}]}`)
		plan, err := Parse(raw)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if len(plan.Checks) != 1 {
			t.Fatalf("checks = %d, want 1", len(plan.Checks))
		}
		c := plan.Checks[0]
		if c.Name != "put-note" || c.Kind != "write" ||
			c.ReadURL != "https://lab.example/api/notes/1" ||
			c.WriteMethod != "PUT" || c.WriteURL != c.ReadURL ||
			c.WriteBody != `{"title":"pwned"}` ||
			c.RestoreMethod != "PUT" || c.RestoreURL != c.ReadURL ||
			c.RestoreBody != `{"title":"{{marker}}"}` ||
			c.MarkerFile != "/tmp/marker.txt" {
			t.Errorf("parsed check = %+v", c)
		}
		if problems := Lint(plan); len(problems) != 0 {
			t.Errorf("Lint(parsed) = %v, want clean", problems)
		}
	})

	t.Run("null checks parses, lint flags empty", func(t *testing.T) {
		plan, err := Parse([]byte(`{"checks":null}`))
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if got := Lint(plan); len(got) != 1 || got[0].Severity != SeverityError {
			t.Errorf("Lint = %v, want one empty-plan error", got)
		}
	})

	bad := []struct {
		name string
		raw  string
	}{
		{"empty input", ``},
		{"whitespace only", "  \n"},
		{"not JSON", `plan: [broken`},
		{"top-level array", `[{"name":"x"}]`},
		{"checks wrong type", `{"checks":"put-note"}`},
		{"check field wrong type", `{"checks":[{"name":42}]}`},
		{"unknown top-level field", `{"checks":[],"extra":1}`},
		{"misspelled check field", `{"checks":[{"name":"x","restore_ulr":"https://lab.example/a"}]}`},
		{"trailing object", `{"checks":[]} {"checks":[]}`},
		{"trailing garbage", `{"checks":[]} nope`},
		{"truncated", `{"checks":[{"name":"x"`},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if plan, err := Parse([]byte(tc.raw)); err == nil {
				t.Errorf("Parse(%q) = %+v, nil error; want error", tc.raw, plan)
			}
		})
	}
}

func TestDeleteWithoutSettlePollingWarns(t *testing.T) {
	c := validWrite()
	c.WriteMethod = "DELETE"
	p := Plan{Checks: []Check{c}}
	found := false
	for _, prob := range Lint(p) {
		if prob.Severity == SeverityWarning &&
			len(prob.Message) > 0 &&
			prob.Message[:6] == "DELETE" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no settle warning: %v", Lint(p))
	}
}
