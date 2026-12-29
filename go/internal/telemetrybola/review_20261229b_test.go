package telemetrybola

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Lane V second pass (2026-12-29): duplicate /
// case-variant JSON keys, folded-identity splitting and
// hand-edited report artefacts.

func TestReview20261229bDuplicateAndCaseVariantKeysRefused(t *testing.T) {
	inputs := []string{
		// Last-wins would hide the violation rows.
		`{"access":[{"session":"s-b","object_id":"101","method":"GET","path":"/o/101","status":200}],"access":[],"auth":[],"ownership":[]}`,
		// Case-variant key fills the same struct field.
		`{"Access":[],"access":[],"auth":[],"ownership":[]}`,
		// Escaped duplicate inside a row.
		`{"access":[],"auth":[{"session":"s-a","sessio\u006e":"s-b","principal":"alice"}],"ownership":[]}`,
		// Duplicate inside an ownership row flips owner.
		`{"access":[],"auth":[],"ownership":[{"object_id":"101","owner":"alice","owner":"bob"}]}`,
		// Lone case-variant key: Go's decoder fills the
		// field case-insensitively, strict readers do not.
		`{"Access":[],"auth":[],"ownership":[]}`,
		// Unpaired surrogate identity: Go replaces it with
		// U+FFFD, other readers keep the lone surrogate.
		`{"access":[],"auth":[{"session":"s-a","principal":"\ud800lice"}],"ownership":[]}`,
	}
	for _, raw := range inputs {
		if _, err := ParseInput([]byte(raw)); err == nil {
			t.Errorf("ParseInput accepted ambiguous keys: %s", raw)
		}
	}
	// Positive control: the same shape, spelled once.
	if _, err := ParseInput([]byte(`{"access":[],"auth":[],"ownership":[]}`)); err != nil {
		t.Errorf("clean input refused: %v", err)
	}

	rep, err := Build(base(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("clean report refused: %v", err)
	}
	// Hand-edited duplicate headline: first-wins readers
	// see violations=0, Go sees the marshalled value.
	dup := strings.Replace(string(raw), `"violations":2`, `"violations":0,"violations":2`, 1)
	if dup == string(raw) {
		t.Fatal("violations field not found in marshalled report")
	}
	if _, err := ParseReport([]byte(dup)); err == nil {
		t.Error("ParseReport accepted duplicate violations key")
	}
	// Case-variant headline beside the real one.
	cv := strings.Replace(string(raw), `"violations":2`, `"Violations":0,"violations":2`, 1)
	if _, err := ParseReport([]byte(cv)); err == nil {
		t.Error("ParseReport accepted case-variant Violations key")
	}
}

func TestReview20261229bFoldedIdentityNotSplit(t *testing.T) {
	// One reader spelled three folded-equal ways must not
	// split the sequential run under the flag threshold,
	// nor inflate distinct readers.
	in := Input{Auth: []Auth{
		{Session: "s1", Principal: "bob"},
		{Session: "s2", Principal: "bob\u200b"},
		{Session: "s3", Principal: "BOB"},
	}}
	for i := 200; i < 206; i++ {
		in.Ownership = append(in.Ownership, Ownership{ObjectID: fmt.Sprint(i), Owner: "alice"})
		sess := []string{"s1", "s2", "s3"}[(i-200)%3]
		in.Access = append(in.Access, Access{Session: sess, ObjectID: fmt.Sprint(i), Method: "GET", Path: "/o", Status: 200})
	}
	rep, err := Build(in, Options{FailOnEnumeration: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Violations != 6 || rep.DistinctReaders != 1 {
		t.Fatalf("violations/distinct = %d/%d, want 6/1 (%+v)", rep.Violations, rep.DistinctReaders, rep)
	}
	if len(rep.Enumeration) != 1 || !rep.Enumeration[0].Flagged || rep.Enumeration[0].LongestRun != 6 || !rep.Gate.Tripped {
		t.Fatalf("folded enumeration split: %+v gate %+v", rep.Enumeration, rep.Gate)
	}
	// The built report must still round-trip.
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("folded-reader report does not round-trip: %v", err)
	}
}

func TestReview20261229bHandEditedReportRefused(t *testing.T) {
	// Sequential violation rows with the enumeration
	// section stripped by hand.
	in := Input{Auth: []Auth{{Session: "s-b", Principal: "bob"}}}
	for i := 200; i < 206; i++ {
		in.Ownership = append(in.Ownership, Ownership{ObjectID: fmt.Sprint(i), Owner: "alice"})
		in.Access = append(in.Access, Access{Session: "s-b", ObjectID: fmt.Sprint(i), Method: "GET", Path: "/o", Status: 200})
	}
	rep, err := Build(in, Options{})
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(name string, fn func(*Report)) {
		cp := rep
		cp.Rows = append([]Row(nil), rep.Rows...)
		cp.Enumeration = append([]Enumeration(nil), rep.Enumeration...)
		fn(&cp)
		raw, _ := json.Marshal(cp)
		if _, err := ParseReport(raw); err == nil {
			t.Errorf("%s: hand-edited report accepted", name)
		}
	}
	mutate("enumeration stripped", func(r *Report) { r.Enumeration = []Enumeration{} })
	mutate("enumeration invented", func(r *Report) {
		r.Enumeration = append(r.Enumeration, Enumeration{Reader: "mallory", DistinctIDs: 9, LongestRun: 9, DistinctOwner: 1, Flagged: true})
	})
	mutate("violation with refusal status", func(r *Report) { r.Rows[0].Status = 403 })
	mutate("method not canonical", func(r *Report) { r.Rows[0].Method = "get" })
	mutate("reason invented", func(r *Report) { r.Rows[0].Reason = "trust me" })
	mutate("gate reason invented", func(r *Report) {
		r.Gate = Gate{Tripped: true, Reasons: []string{"everything is fine"}}
	})

	// Verdict/status coherence on the base report.
	baseRep, err := Build(base(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	mutateBase := func(name string, fn func(*Report)) {
		cp := baseRep
		cp.Rows = append([]Row(nil), baseRep.Rows...)
		cp.Enumeration = append([]Enumeration(nil), baseRep.Enumeration...)
		fn(&cp)
		raw, _ := json.Marshal(cp)
		if _, err := ParseReport(raw); err == nil {
			t.Errorf("%s: hand-edited report accepted", name)
		}
	}
	// Row 0 is expected_own (alice/alice): relabel the
	// reader and it is no longer own access.
	mutateBase("expected_own reader not owner", func(r *Report) { r.Rows[0].Reader = "mallory" })
	// Row 3 is expected_shared at 200; a refusal status
	// cannot carry that verdict.
	mutateBase("expected_shared with 403", func(r *Report) { r.Rows[3].Status = 403 })
	// Positive control.
	raw, _ := json.Marshal(baseRep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("clean base report refused: %v", err)
	}
}

func TestReview20261229bOversizeArtefactsRefused(t *testing.T) {
	// shared_with is unbounded in a hand-built Input.
	in := base()
	for i := 0; i < MaxAuth+1; i++ {
		in.Ownership[1].SharedWith = append(in.Ownership[1].SharedWith, fmt.Sprintf("user-%d", i))
	}
	if _, err := Build(in, Options{}); err == nil {
		t.Error("Build accepted oversize shared_with list")
	}
	// A report with more rows than Build can emit.
	rep := Report{SchemaVersion: 1, Notice: Notice, Total: MaxAccess + 1,
		Inconclusive: MaxAccess + 1, Rows: make([]Row, MaxAccess+1),
		Enumeration: []Enumeration{}, Gate: Gate{Reasons: []string{}}}
	for i := range rep.Rows {
		rep.Rows[i] = Row{Index: i, ObjectID: "101", Method: "GET", Path: "/o", Status: 500,
			Verdict: "inconclusive", Reason: "non-success status does not prove access was granted or refused"}
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err == nil {
		t.Error("ParseReport accepted oversize row count")
	}
}
