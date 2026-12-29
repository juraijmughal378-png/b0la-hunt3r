package telemetrybola

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func base() Input {
	return Input{
		Auth: []Auth{{Session: "s-a", Principal: "alice"}, {Session: "s-b", Principal: "bob"}, {Session: "s-admin", Principal: "root", Role: "admin"}},
		Ownership: []Ownership{
			{ObjectID: "101", Owner: "alice"},
			{ObjectID: "102", Owner: "alice", Visibility: "shared", SharedWith: []string{"bob"}},
			{ObjectID: "103", Owner: "alice", Visibility: "public"},
		},
		Access: []Access{
			{Session: "s-a", ObjectID: "101", Method: "GET", Path: "/orders/101", Status: 200},
			{Session: "s-b", ObjectID: "101", Method: "GET", Path: "/orders/101?debug=1", Status: 200},
			{Session: "s-b", ObjectID: "101", Method: "DELETE", Path: "/orders/101", Status: 204},
			{Session: "s-b", ObjectID: "102", Method: "GET", Path: "/orders/102", Status: 200},
			{Session: "s-b", ObjectID: "103", Method: "GET", Path: "/orders/103", Status: 200},
			{Session: "s-admin", ObjectID: "101", Method: "GET", Path: "/orders/101", Status: 200},
		},
	}
}

func TestBuildJoinLabels(t *testing.T) {
	rep, err := Build(base(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Total != 6 || rep.Violations != 2 || rep.ReadViolations != 1 || rep.StateChanging != 1 ||
		rep.ExpectedOwn != 1 || rep.ExpectedShared != 2 || rep.Public != 1 || rep.Refused != 0 || rep.Inconclusive != 0 {
		t.Fatalf("counts %+v", rep)
	}
	if rep.Rows[1].Path != "/orders/101" {
		t.Fatalf("query not scrubbed: %q", rep.Rows[1].Path)
	}
	if !strings.Contains(RenderText(rep), "VIOLATION ROWS") || !strings.Contains(RenderText(rep), "gate: PASS") {
		t.Fatal("render missing sections")
	}
}

func TestRefusedAndInconclusiveNeverViolation(t *testing.T) {
	in := base()
	in.Access = []Access{
		{Session: "s-b", ObjectID: "101", Method: "GET", Path: "/o/101", Status: 403},
		{Session: "s-b", ObjectID: "101", Method: "GET", Path: "/o/101", Status: 404},
		{Session: "s-b", ObjectID: "101", Method: "PUT", Path: "/o/101", Status: 500},
		{Session: "s-b", ObjectID: "101", Method: "GET", Path: "/o/101", Status: 302},
		{Session: "ghost", ObjectID: "101", Method: "GET", Path: "/o/101", Status: 200},
		{Session: "s-b", ObjectID: "999", Method: "GET", Path: "/o/999", Status: 200},
	}
	rep, err := Build(in, Options{FailOnViolation: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Violations != 0 || rep.Refused != 2 || rep.Inconclusive != 4 || rep.Gate.Tripped {
		t.Fatalf("%+v gate %+v", rep, rep.Gate)
	}
}

func TestSharedOutsideListIsViolation(t *testing.T) {
	in := base()
	in.Auth = append(in.Auth, Auth{Session: "s-c", Principal: "carol"})
	in.Access = []Access{{Session: "s-c", ObjectID: "102", Method: "PATCH", Path: "/o/102", Status: 200}}
	rep, err := Build(in, Options{FailOnStateChanging: true})
	if err != nil || rep.Violations != 1 || rep.StateChanging != 1 || !rep.Gate.Tripped {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestEnumerationSequentialRun(t *testing.T) {
	in := Input{Auth: []Auth{{Session: "s-b", Principal: "bob"}}}
	for i := 200; i < 207; i++ {
		in.Ownership = append(in.Ownership, Ownership{ObjectID: fmt.Sprint(i), Owner: "alice"})
		in.Access = append(in.Access, Access{Session: "s-b", ObjectID: fmt.Sprint(i), Method: "GET", Path: "/o", Status: 200})
	}
	// duplicate + non-sequential extra must not inflate the run
	in.Access = append(in.Access, in.Access[0])
	rep, err := Build(in, Options{FailOnEnumeration: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Enumeration) != 1 || rep.Enumeration[0].LongestRun != 7 || rep.Enumeration[0].DistinctIDs != 7 ||
		!rep.Enumeration[0].Flagged || !rep.Gate.Tripped {
		t.Fatalf("%+v", rep.Enumeration)
	}
}

func TestEnumerationBelowThresholdNotFlagged(t *testing.T) {
	in := Input{Auth: []Auth{{Session: "s-b", Principal: "bob"}}}
	for _, id := range []string{"10", "12", "14", "16"} {
		in.Ownership = append(in.Ownership, Ownership{ObjectID: id, Owner: "alice"})
		in.Access = append(in.Access, Access{Session: "s-b", ObjectID: id, Method: "GET", Path: "/o", Status: 200})
	}
	rep, err := Build(in, Options{FailOnEnumeration: true})
	if err != nil || rep.Enumeration[0].Flagged || rep.Gate.Tripped {
		t.Fatalf("%+v %v", rep.Enumeration, err)
	}
}

func TestConflictingRecordsRefused(t *testing.T) {
	in := base()
	in.Auth = append(in.Auth, Auth{Session: "s-a", Principal: "mallory"})
	if _, err := Build(in, Options{}); err == nil {
		t.Fatal("conflicting auth accepted")
	}
	in = base()
	in.Ownership = append(in.Ownership, Ownership{ObjectID: "101", Owner: "mallory"})
	if _, err := Build(in, Options{}); err == nil {
		t.Fatal("conflicting ownership accepted")
	}
	in = base()
	in.Ownership[0].Visibility = "friends"
	if _, err := Build(in, Options{}); err == nil {
		t.Fatal("non-canonical visibility accepted")
	}
}

func TestParseInputStrict(t *testing.T) {
	if _, err := ParseInput([]byte(`{"access":[],"auth":[],"ownership":[],"token":"x"}`)); err == nil {
		t.Fatal("credential field accepted")
	}
	if _, err := ParseInput([]byte(`{"access":[]} trailing`)); err == nil {
		t.Fatal("trailing data accepted")
	}
	if _, err := ParseInput([]byte(``)); err == nil {
		t.Fatal("empty accepted")
	}
}

func TestParseReportRecount(t *testing.T) {
	rep, err := Build(base(), Options{FailOnViolation: true})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	got, err := ParseReport(raw)
	if err != nil || got.Violations != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	rep.Violations = 0
	raw, _ = json.Marshal(rep)
	if _, err := ParseReport(raw); err == nil {
		t.Fatal("hand-edited headline accepted")
	}
}

func TestMaxViolationsGate(t *testing.T) {
	rep, err := Build(base(), Options{MaxSet: true, MaxViolations: 1})
	if err != nil || !rep.Gate.Tripped {
		t.Fatalf("%+v %v", rep.Gate, err)
	}
	if _, err := Build(base(), Options{MaxSet: true, MaxViolations: -1}); err == nil {
		t.Fatal("negative max accepted")
	}
}

func TestInvalidAccessRowRefused(t *testing.T) {
	in := base()
	in.Access[0].Status = 99
	if _, err := Build(in, Options{}); err == nil {
		t.Fatal("invalid status accepted")
	}
	in = base()
	in.Access[0].Path = "/o\n101"
	if _, err := Build(in, Options{}); err == nil {
		t.Fatal("control character accepted")
	}
}

func TestIdentitySpellingsFold(t *testing.T) {
	in := base()
	// bob spelled with a zero-width space in shared_with
	// is still bob; alice with ZWSP accessing her own
	// object is still the owner.
	in.Ownership[1].SharedWith = []string{"bob\u200b"}
	in.Auth[0].Principal = "alice\u200b"
	rep, err := Build(in, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Violations != 2 || rep.ExpectedOwn != 1 || rep.ExpectedShared != 2 {
		t.Fatalf("fold counts %+v", rep)
	}
}

func FuzzParseInput(f *testing.F) {
	f.Add([]byte(`{"access":[{"session":"s","object_id":"1","method":"GET","path":"/o/1","status":200}],"auth":[{"session":"s","principal":"a"}],"ownership":[{"object_id":"1","owner":"b"}]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		in, err := ParseInput(raw)
		if err != nil {
			return
		}
		rep, err := Build(in, Options{FailOnViolation: true})
		if err != nil {
			return
		}
		if rep.Violations+rep.ExpectedOwn+rep.ExpectedShared+rep.Public+rep.Refused+rep.Inconclusive != rep.Total {
			t.Fatalf("verdicts do not sum: %+v", rep)
		}
	})
}

func BenchmarkBuild(b *testing.B) {
	in := Input{Auth: []Auth{{Session: "s-b", Principal: "bob"}}}
	for i := 0; i < 1000; i++ {
		id := fmt.Sprint(1000 + i)
		in.Ownership = append(in.Ownership, Ownership{ObjectID: id, Owner: "alice"})
		in.Access = append(in.Access, Access{Session: "s-b", ObjectID: id, Method: "GET", Path: "/o/" + id, Status: 200})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Build(in, Options{}); err != nil {
			b.Fatal(err)
		}
	}
}
