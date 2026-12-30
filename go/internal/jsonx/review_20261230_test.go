package jsonx

import (
	"testing"
	"time"
)

// Review 2026-12-30 wave3: structToObject claimed
// encoding/json tag parity but ignored the ",string"
// option, so a hand-built struct canonicalised to the
// same bytes as the plain-number document ({"n":3})
// instead of the quoted one its tag declares ({"n":"3"})
// — canonicalisation ambiguity between two distinct
// JSON documents. Plain fields are the positive control.
func TestReview20261230StructStringOption(t *testing.T) {
	type quoted struct {
		N int     `json:"n,string"`
		F float64 `json:"f,string"`
		B bool    `json:"b,string"`
		S string  `json:"s,string"`
		P *int    `json:"p,string"`
	}
	three := 3
	v := quoted{N: 3, F: 1.5, B: true, S: "x", P: &three}
	want := `{"b":"true","f":"1.5","n":"3","p":"3","s":"\"x\""}`
	if raw, err := Canonical(v); err != nil || string(raw) != want {
		t.Errorf("Canonical(,string struct) = %s, %v; want %s", raw, err, want)
	}
	if got := Dumps(v); got != `{"n": "3", "f": "1.5", "b": "true", "s": "\"x\"", "p": "3"}` {
		t.Errorf("Dumps(,string struct) = %s", got)
	}
	// Positive control: the same fields without the
	// option keep their plain JSON types.
	type plain struct {
		N int `json:"n"`
	}
	if raw, err := Canonical(plain{3}); err != nil || string(raw) != `{"n":3}` {
		t.Errorf("Canonical(plain struct) = %s, %v", raw, err)
	}
}

// Review 2026-12-30 wave3: omitempty judged emptiness
// with reflect IsZero instead of encoding/json's
// isEmptyValue, so empty-but-non-nil slices/maps were
// kept (marshal omits them) while zero arrays and zero
// structs (time.Time) were dropped (marshal keeps
// them). It also ran before duplicate-key dominance,
// resurrecting the losing field when the dominant
// tagged field was omitted as empty.
func TestReview20261230StructOmitemptySemantics(t *testing.T) {
	type containers struct {
		S []int          `json:"s,omitempty"`
		M map[string]int `json:"m,omitempty"`
		A [2]int         `json:"a,omitempty"`
		T time.Time      `json:"t,omitempty"`
	}
	v := containers{S: []int{}, M: map[string]int{}}
	want := `{"a":[0,0],"t":"0001-01-01T00:00:00Z"}`
	if raw, err := Canonical(v); err != nil || string(raw) != want {
		t.Errorf("Canonical(omitempty containers) = %s, %v; want %s", raw, err, want)
	}
	if got := Dumps(v); got != `{"a": [0, 0], "t": "0001-01-01T00:00:00Z"}` {
		t.Errorf("Dumps(omitempty containers) = %s", got)
	}
	// Duplicate keys: the tagged field wins dominance;
	// omitted as empty, the untagged loser must not
	// reappear (encoding/json renders {}).
	type dup struct {
		A    string `json:"Name,omitempty"`
		Name string
	}
	if raw, err := Canonical(dup{Name: "x"}); err != nil || string(raw) != `{}` {
		t.Errorf("Canonical(dominant omitempty) = %s, %v; want {}", raw, err)
	}
	// Positive controls: a non-empty dominant field and
	// a non-empty slice still render.
	if raw, err := Canonical(dup{A: "y", Name: "x"}); err != nil || string(raw) != `{"Name":"y"}` {
		t.Errorf("Canonical(dominant non-empty) = %s, %v", raw, err)
	}
	type listed struct {
		S []int `json:"s,omitempty"`
	}
	if raw, err := Canonical(listed{[]int{1}}); err != nil || string(raw) != `{"s":[1]}` {
		t.Errorf("Canonical(non-empty slice) = %s, %v", raw, err)
	}
}
