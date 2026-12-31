package telemetrybola

import (
	"encoding/json"
	"strings"
	"testing"
)

// Lane G 2026-12-31: state-changing was a four-method
// allowlist, so a PURGE/PROPFIND violation counted as a
// read; emitted reader/owner/path fields carried
// secret-shaped material verbatim; and a forged report
// could null its enumeration/gate-reasons members.
func TestLaneG20261231Hardening(t *testing.T) {
	mk := func(method string) Input {
		return Input{
			Access:    []Access{{Session: "s1", ObjectID: "7", Method: method, Path: "/notes/7", Status: 200}},
			Auth:      []Auth{{Session: "s1", Principal: "bob"}},
			Ownership: []Ownership{{ObjectID: "7", Owner: "alice"}},
		}
	}
	// Positive controls: GET is a read, DELETE mutates.
	rep, err := Build(mk("GET"), Options{})
	if err != nil || rep.Violations != 1 || rep.ReadViolations != 1 || rep.StateChanging != 0 {
		t.Fatalf("GET control: %+v err=%v", rep, err)
	}
	rep, err = Build(mk("DELETE"), Options{})
	if err != nil || rep.StateChanging != 1 {
		t.Fatalf("DELETE control: %+v err=%v", rep, err)
	}
	// Non-safe custom methods are state-changing until
	// proven otherwise, never buried as reads.
	for _, m := range []string{"PURGE", "PROPFIND", "MKCOL"} {
		rep, err = Build(mk(m), Options{FailOnStateChanging: true})
		if err != nil {
			t.Fatalf("%s: %v", m, err)
		}
		if rep.StateChanging != 1 || rep.ReadViolations != 0 || !rep.Gate.Tripped {
			t.Errorf("%s violation counted as read: %+v gate=%+v", m, rep, rep.Gate)
		}
		raw, _ := json.Marshal(rep)
		if _, err := ParseReport(raw); err != nil {
			t.Errorf("%s genuine report refused: %v", m, err)
		}
	}
	// Safe methods stay reads.
	for _, m := range []string{"HEAD", "OPTIONS", "TRACE"} {
		rep, err = Build(mk(m), Options{})
		if err != nil || rep.StateChanging != 0 {
			t.Errorf("%s should be a read: %+v err=%v", m, rep, err)
		}
	}

	// Secret-shaped emitted fields are refused, never
	// echoed into the report or render.
	secret := mk("GET")
	secret.Auth[0].Principal = "token=hunter2"
	if _, err := Build(secret, Options{}); err == nil {
		t.Error("Build accepted secret-shaped principal")
	}
	secret = mk("GET")
	secret.Access[0].Path = "/notes/token=hunter2"
	if _, err := Build(secret, Options{}); err == nil {
		t.Error("Build accepted secret-shaped path")
	}
	secret = mk("GET")
	secret.Ownership[0].Owner = "bearer hunter2"
	if _, err := Build(secret, Options{}); err == nil {
		t.Error("Build accepted secret-shaped owner")
	}

	// Null enumeration / gate reasons are not the empty
	// lists Build emits.
	plain := mk("GET")
	plain.Access[0].ObjectID = "note-7"
	plain.Ownership[0].ObjectID = "note-7"
	rep, err = Build(plain, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("positive control refused: %v", err)
	}
	for _, mut := range []string{
		strings.Replace(string(raw), `"enumeration":[]`, `"enumeration":null`, 1),
		strings.Replace(string(raw), `"reasons":[]`, `"reasons":null`, 1),
		strings.Replace(string(raw), `"rows":[`, `"rows":null,"x":[`, 1),
	} {
		if mut == string(raw) {
			t.Fatal("mutation did not apply")
		}
		if _, err := ParseReport([]byte(mut)); err == nil {
			t.Errorf("ParseReport accepted null member: %.80s", mut)
		}
	}
}

// Lane G wave 2: enumeration runs at the int64 ceiling
// and alternate numeric spellings, and a gate max
// reason with an overflowing ceiling.
func TestLaneG20261231EnumerationEdges(t *testing.T) {
	var access []Access
	var own []Ownership
	for _, id := range []string{
		"9223372036854775803", "9223372036854775804",
		"9223372036854775805", "9223372036854775806",
		"9223372036854775807",
	} {
		access = append(access, Access{Session: "s1", ObjectID: id, Method: "GET", Path: "/notes/" + id, Status: 200})
		own = append(own, Ownership{ObjectID: id, Owner: "alice"})
	}
	rep, err := Build(Input{
		Access: access, Ownership: own,
		Auth: []Auth{{Session: "s1", Principal: "bob"}},
	}, Options{FailOnEnumeration: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Enumeration) != 1 || rep.Enumeration[0].LongestRun != 5 ||
		!rep.Enumeration[0].Flagged || !rep.Gate.Tripped {
		t.Fatalf("ceiling run: %+v gate=%+v", rep.Enumeration, rep.Gate)
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("genuine ceiling report refused: %v", err)
	}
	// Alternate spellings of one numeric id are one id.
	rep, err = Build(Input{
		Access: []Access{
			{Session: "s1", ObjectID: "7", Method: "GET", Path: "/notes/7", Status: 200},
			{Session: "s1", ObjectID: "07", Method: "GET", Path: "/notes/07", Status: 200},
			{Session: "s1", ObjectID: "+7", Method: "GET", Path: "/notes/+7", Status: 200},
		},
		Ownership: []Ownership{
			{ObjectID: "7", Owner: "alice"},
			{ObjectID: "07", Owner: "alice"},
			{ObjectID: "+7", Owner: "alice"},
		},
		Auth: []Auth{{Session: "s1", Principal: "bob"}},
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Violations != 3 || len(rep.Enumeration) != 1 ||
		rep.Enumeration[0].DistinctIDs != 1 || rep.Enumeration[0].LongestRun != 1 {
		t.Fatalf("alternate spellings: %+v enum=%+v", rep, rep.Enumeration)
	}
	// Overflowing gate ceiling is not canonical.
	rep.Gate = Gate{Tripped: true, Reasons: []string{
		"violations 3 exceed max 99999999999999999999999",
	}}
	raw, _ = json.Marshal(rep)
	if _, err := ParseReport(raw); err == nil {
		t.Error("ParseReport accepted overflowing gate ceiling")
	}
	// Non-integer status in input JSON refuses.
	if _, err := ParseInput([]byte(
		`{"access":[{"session":"s1","object_id":"7","method":"GET","path":"/n/7","status":200.5}],"auth":[],"ownership":[]}`,
	)); err == nil {
		t.Error("ParseInput accepted fractional status")
	}
}

// Lane G wave 3: a nested row member deleted from the
// JSON must not decode as zero.
func TestLaneG20261231NestedShape(t *testing.T) {
	rep, err := Build(Input{
		Access:    []Access{{Session: "s1", ObjectID: "note-7", Method: "GET", Path: "/notes/note-7", Status: 200}},
		Auth:      []Auth{{Session: "s1", Principal: "bob"}},
		Ownership: []Ownership{{ObjectID: "note-7", Owner: "alice"}},
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	for _, frag := range []string{`"index":0,`, `"status":200,`, `"state_changing":false,`} {
		mut := strings.Replace(string(raw), frag, ``, 1)
		if mut == string(raw) {
			t.Fatalf("mutation %s did not apply", frag)
		}
		if _, err := ParseReport([]byte(mut)); err == nil {
			t.Errorf("ParseReport accepted row with %s deleted", frag)
		}
	}
}

// Lane G wave 4 property: every verdict shape Build
// can emit round-trips through ParseReport with every
// gate evaluated, across statuses and visibilities.
func TestLaneG20261231AllVerdictShapesRoundTrip(t *testing.T) {
	opts := Options{FailOnViolation: true, FailOnStateChanging: true,
		FailOnEnumeration: true, MaxViolations: 0, MaxSet: true}
	for _, status := range []int{100, 199, 200, 204, 299, 300, 301,
		400, 401, 403, 404, 409, 429, 500, 503, 599} {
		for _, vis := range []string{"private", "public", "shared"} {
			for _, reader := range []string{"alice", "bob", "carol"} {
				rep, err := Build(Input{
					Access: []Access{{Session: "s1", ObjectID: "7",
						Method: "DELETE", Path: "/notes/7", Status: status}},
					Auth: []Auth{{Session: "s1", Principal: reader}},
					Ownership: []Ownership{{ObjectID: "7", Owner: "alice",
						Visibility: vis, SharedWith: []string{"bob"}}},
				}, opts)
				if err != nil {
					t.Fatalf("status %d vis %s reader %s: %v", status, vis, reader, err)
				}
				raw, _ := json.Marshal(rep)
				if _, err := ParseReport(raw); err != nil {
					t.Errorf("status %d vis %s reader %s genuine report refused: %v",
						status, vis, reader, err)
				}
			}
		}
	}
	// Unknown session/object shapes.
	for _, in := range []Input{
		{Access: []Access{{Session: "ghost", ObjectID: "7", Method: "GET", Path: "/n/7", Status: 200}},
			Ownership: []Ownership{{ObjectID: "7", Owner: "alice"}}},
		{Access: []Access{{Session: "s1", ObjectID: "ghost", Method: "GET", Path: "/n/7", Status: 200}},
			Auth: []Auth{{Session: "s1", Principal: "bob"}}},
	} {
		rep, err := Build(in, opts)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(rep)
		if _, err := ParseReport(raw); err != nil {
			t.Errorf("unknown-join genuine report refused: %v", err)
		}
	}
}

// Lane G wave 5: RenderText must scrub a hand-built
// report like every other renderer.
func TestLaneG20261231RenderScrubsForgedReport(t *testing.T) {
	rep, err := Build(Input{
		Access:    []Access{{Session: "s1", ObjectID: "7", Method: "GET", Path: "/notes/7", Status: 200}},
		Auth:      []Auth{{Session: "s1", Principal: "bob"}},
		Ownership: []Ownership{{ObjectID: "7", Owner: "alice"}},
	}, Options{FailOnViolation: true})
	if err != nil {
		t.Fatal(err)
	}
	rep.Rows[0].Reader = "token=hunter2"
	rep.Rows[0].Path = "/notes/7?token=hunter2"
	rep.Gate.Reasons = []string{"token=hunter2\x1b[31m"}
	out := RenderText(rep)
	for _, leak := range []string{"hunter2", "\x1b[31m"} {
		if strings.Contains(out, leak) {
			t.Errorf("render leaked %q:\n%s", leak, out)
		}
	}
}

// Lane G wave 7: folded identity spellings join as one
// principal on every surface — fullwidth reader is the
// owner, zero-width sharee is shared, folded admin role
// is admin; none may become a violation.
func TestLaneG20261231FoldedIdentityJoins(t *testing.T) {
	cases := []struct {
		name string
		in   Input
		want string
	}{
		{"fullwidth owner", Input{
			Access:    []Access{{Session: "s1", ObjectID: "7", Method: "GET", Path: "/n/7", Status: 200}},
			Auth:      []Auth{{Session: "s1", Principal: "Ａｌｉｃｅ"}},
			Ownership: []Ownership{{ObjectID: "7", Owner: "alice"}},
		}, "expected_own"},
		{"zero-width sharee", Input{
			Access:    []Access{{Session: "s1", ObjectID: "7", Method: "GET", Path: "/n/7", Status: 200}},
			Auth:      []Auth{{Session: "s1", Principal: "bo\u200bb"}},
			Ownership: []Ownership{{ObjectID: "7", Owner: "alice", Visibility: "shared", SharedWith: []string{"bob"}}},
		}, "expected_shared"},
		{"folded admin role", Input{
			Access:    []Access{{Session: "s1", ObjectID: "7", Method: "GET", Path: "/n/7", Status: 200}},
			Auth:      []Auth{{Session: "s1", Principal: "root", Role: "Ａｄｍｉｎ"}},
			Ownership: []Ownership{{ObjectID: "7", Owner: "alice"}},
		}, "expected_shared"},
		{"folded visibility", Input{
			Access:    []Access{{Session: "s1", ObjectID: "7", Method: "GET", Path: "/n/7", Status: 200}},
			Auth:      []Auth{{Session: "s1", Principal: "bob"}},
			Ownership: []Ownership{{ObjectID: "7", Owner: "alice", Visibility: "Ｐｕｂｌｉｃ"}},
		}, "public"},
	}
	for _, tc := range cases {
		rep, err := Build(tc.in, Options{})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if rep.Rows[0].Verdict != tc.want || rep.Violations != 0 {
			t.Errorf("%s verdict=%s violations=%d, want %s",
				tc.name, rep.Rows[0].Verdict, rep.Violations, tc.want)
		}
		raw, _ := json.Marshal(rep)
		if _, err := ParseReport(raw); err != nil {
			t.Errorf("%s genuine report refused: %v", tc.name, err)
		}
	}
}
