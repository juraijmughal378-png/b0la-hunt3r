package mutationaudit

import (
	"encoding/json"
	"strings"
	"testing"
)

const marker = "CANARY-OWNER-7f3a9c1e"
const planted = "PLANTED-ATTACKER-9b2d"

func base() Case {
	return Case{ID: "c1", Kind: "verb_swap", Path: "/api/orders/42", Owner: "alice", Attacker: "bob",
		BaselineMethod: "GET", MutatedMethod: "PUT", PrivateMarkers: []string{marker},
		Baseline: &Response{Status: 403, Body: `{"error":"forbidden"}`},
		Mutated:  Response{Status: 405, Body: `{"error":"method"}`}}
}

func verdict(t *testing.T, c Case) string {
	t.Helper()
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return rep.Rows[0].Verdict
}

func TestVerdicts(t *testing.T) {
	if v := verdict(t, base()); v != "enforced" {
		t.Fatal(v)
	}
	c := base()
	c.Mutated = Response{Status: 200, Body: `{"note":"` + marker + `"}`}
	if v := verdict(t, c); v != "confirmed" {
		t.Fatal(v)
	}
	c = base() // 2xx no marker
	c.Mutated = Response{Status: 200, Body: `{"ok":true}`}
	if v := verdict(t, c); v != "accepted_no_effect" {
		t.Fatal(v)
	}
	c = base() // HEAD spec
	c.MutatedMethod = "HEAD"
	c.Baseline = &Response{Status: 200, Body: "x"}
	c.Mutated = Response{Status: 200}
	if v := verdict(t, c); v != "spec_behaviour" {
		t.Fatal(v)
	}
	c = base() // HEAD 2xx while GET refused, no marker
	c.MutatedMethod = "HEAD"
	c.Mutated = Response{Status: 200, Headers: map[string]string{"ETag": `"abc"`}}
	if v := verdict(t, c); v != "inconclusive" {
		t.Fatal(v)
	}
	c = base() // OPTIONS Allow recon
	c.MutatedMethod = "OPTIONS"
	c.Mutated = Response{Status: 200, Headers: map[string]string{"Allow": "GET, PUT, DELETE"}}
	if v := verdict(t, c); v != "spec_behaviour" {
		t.Fatal(v)
	}
	c = base() // already accessible
	c.Baseline = &Response{Status: 200, Body: marker}
	c.Mutated = Response{Status: 200, Body: marker}
	if v := verdict(t, c); v != "already_accessible" {
		t.Fatal(v)
	}
	c = base() // no baseline
	c.Baseline = nil
	if v := verdict(t, c); v != "inconclusive" {
		t.Fatal(v)
	}
	c = base() // marker in refusal body = echo, not proof
	c.Mutated = Response{Status: 403, Body: "denied for " + marker}
	if v := verdict(t, c); v != "inconclusive" {
		t.Fatal(v)
	}
}

func TestStateEffect(t *testing.T) {
	c := base()
	c.Kind, c.MutatedMethod, c.Override = "method_override", "POST", "DELETE"
	c.Mutated = Response{Status: 204}
	c.ReadbackBefore = &Response{Status: 200, Body: marker}
	c.ReadbackAfter = &Response{Status: 404, Body: "gone"}
	if v := verdict(t, c); v != "confirmed" {
		t.Fatal(v)
	}
	c = base()
	c.Kind, c.ContentType, c.PlantedValue = "content_type_swap", "text/plain", planted
	c.Mutated = Response{Status: 200, Body: `{"ok":true}`}
	c.ReadbackBefore = &Response{Status: 200, Body: `{"note":"orig"}`}
	c.ReadbackAfter = &Response{Status: 200, Body: `{"note":"` + planted + `"}`}
	if v := verdict(t, c); v != "confirmed" {
		t.Fatal(v)
	}
	// planted already there before: no effect
	c.ReadbackBefore = &Response{Status: 200, Body: planted}
	if v := verdict(t, c); v != "accepted_no_effect" {
		t.Fatal(v)
	}
}

func TestGateAndParseReport(t *testing.T) {
	c := base()
	c.Mutated = Response{Status: 200, Body: marker}
	rep, err := Build(Input{Cases: []Case{c}}, Options{FailOnConfirmed: true})
	if err != nil || !rep.Gate.Tripped {
		t.Fatal(rep, err)
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatal(err)
	}
	forged := strings.Replace(string(raw), `"confirmed":1`, `"confirmed":0`, 1)
	if _, err := ParseReport([]byte(forged)); err == nil {
		t.Fatal("forged recount accepted")
	}
	if _, err := ParseInput([]byte(`{"cases":[],"cases":[]}`)); err == nil {
		t.Fatal("duplicate key accepted")
	}
	if _, err := ParseInput([]byte(`{"cases":[{"id":"x","bogus":1}]}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func FuzzParseInput(f *testing.F) {
	f.Add([]byte(`{"cases":[]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if in, err := ParseInput(raw); err == nil {
			_, _ = Build(in, Options{})
		}
		_, _ = ParseReport(raw)
	})
}

func BenchmarkBuild(b *testing.B) {
	cases := make([]Case, 100)
	for i := range cases {
		cases[i] = base()
		cases[i].ID = "c" + strings.Repeat("x", i%10) + string(rune('a'+i%26)) + string(rune('0'+i/26))
	}
	for i := 0; i < b.N; i++ {
		_, _ = Build(Input{Cases: cases}, Options{})
	}
}
