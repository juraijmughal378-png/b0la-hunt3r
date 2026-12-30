package fptriage

import (
	"encoding/json"
	"strings"
	"testing"
)

func base() Input {
	mk := func(id, method string, atk Response, extra func(*Case)) Case {
		c := Case{ID: id, Method: method, Path: "/orders/101?token=secret", Owner: "alice", Attacker: "bob",
			PrivateMarkers: []string{"alice-private-note-xyz"},
			OwnerResponse:  Response{Status: 200, Body: `{"id":101,"note":"alice-private-note-xyz"}`},
			AttackerResp:   atk}
		if extra != nil {
			extra(&c)
		}
		return c
	}
	return Input{Cases: []Case{
		mk("leak", "GET", Response{Status: 200, Body: `{"id":101,"note":"alice-private-note-xyz"}`}, nil),
		mk("del", "DELETE", Response{Status: 200, Body: `{"deleted":"alice-private-note-xyz"}`}, nil),
		mk("pub", "GET", Response{Status: 200, Body: `{"note":"alice-private-note-xyz"}`}, func(c *Case) {
			c.Unauthenticated = &Response{Status: 200, Body: `{"note":"alice-private-note-xyz"}`}
		}),
		mk("empty", "GET", Response{Status: 200, Body: `{"note":"redacted"}`}, nil),
		mk("alias", "GET", Response{Status: 200, Body: `{"id":202,"note":"bob own"}`}, func(c *Case) {
			c.AttackerOwn = &Response{Status: 200, Body: `{"id":202,"note":"bob own"}`}
		}),
		mk("enf", "GET", Response{Status: 403, Body: `{"error":"forbidden"}`}, nil),
		mk("inc", "GET", Response{Status: 200, Body: `{"id":101,"note":"something else"}`}, nil),
	}}
}
func TestVerdicts(t *testing.T) {
	rep, err := Build(base(), Options{FailOnConfirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Confirmed != 2 || rep.StateChanging != 1 || rep.Public != 1 ||
		rep.EmptyRedacted != 1 || rep.SessionAlias != 1 || rep.Enforced != 1 || rep.Inconclusive != 1 {
		t.Fatalf("counts %+v", rep)
	}
	if !rep.Gate.Tripped || strings.Contains(RenderText(rep), "token=secret") {
		t.Fatal("gate/path scrub")
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatal(err)
	}
}
func TestParseStrict(t *testing.T) {
	good := `{"cases":[{"id":"a","method":"GET","path":"/o/1","owner":"alice","attacker":"bob","private_markers":["m1-private-xyz"],"owner_response":{"status":200,"body":"m1-private-xyz"},"attacker_response":{"status":403,"body":"no"}}]}`
	if _, err := ParseInput([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(good, `"cases"`, `"Cases"`, 1),
		strings.Replace(good, `"id":"a"`, `"id":"a","id":"b"`, 1),
		strings.Replace(good, `"owner":"alice"`, `"owner":"alice","password":"x"`, 1),
		`{"cases":[]}`,
	} {
		if _, err := ParseInput([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
func TestNoBaselineInconclusive(t *testing.T) {
	in := base()
	in.Cases = in.Cases[:1]
	in.Cases[0].OwnerResponse = Response{Status: 200, Body: `{"note":"gone"}`}
	rep, _ := Build(in, Options{})
	if rep.Rows[0].Verdict != "inconclusive" || rep.Confirmed != 0 {
		t.Fatalf("%+v", rep.Rows[0])
	}
}
func FuzzParseInput(f *testing.F) {
	f.Add([]byte(`{"cases":[]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if in, err := ParseInput(raw); err == nil {
			if _, err := Build(in, Options{}); err != nil {
				t.Fatal(err)
			}
		}
	})
}
func BenchmarkBuild(b *testing.B) {
	in := base()
	for i := 0; i < b.N; i++ {
		_, _ = Build(in, Options{})
	}
}
