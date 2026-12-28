package accessmatrix

// Review 2026-12-28 wave AG: EndpointFamily is
// host-blind (path only), and this package pooled by
// family alone — a shared marking earned on another
// origin downgraded a private object here to
// allowed-for-everyone, and a bare ID returned by
// another origin counted as this object's content,
// fabricating a policy_violation. Ownership already
// scopes its map by origin (wave AB); the matrix must
// not re-pool what ownership separated. A canary
// marker is a unique token, not a bare ID, so it
// still counts from any origin.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

func TestReview20261228bCrossOriginSharedNotPooled(t *testing.T) {
	body := `{"id":7,"title":"note","body":"private"}`
	own := ownership.NewOwnershipMap()
	// Alice's private note on a.example.
	own.Observe(exchange("alice", "GET",
		"https://a.example/api/notes/7", 200, body, ""))
	// The same route+ID is public on b.example: both
	// identities fetch identical content there.
	own.Observe(exchange("bob", "GET",
		"https://b.example/api/notes/7", 200, body, ""))
	own.Observe(exchange("alice", "GET",
		"https://b.example/api/notes/7", 200, body, ""))
	if !own.IsShared("7") {
		t.Fatal("setup: b.example object should be marked shared")
	}
	matrix, err := BuildAccessMatrix(own, []string{"alice", "bob"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var aObj, bObj models.OwnedObject
	for _, obj := range own.AllObjects() {
		switch obj.SourceEndpoint {
		case "GET https://a.example/api/notes/7":
			aObj = obj
		case "GET https://b.example/api/notes/7":
			bObj = obj
		}
	}
	// The b.example shared marking must not downgrade
	// alice's private a.example note.
	if got := matrix.ExpectationFor("bob", aObj); got == nil ||
		got.Expected != Denied || got.Basis != "non-owner" {
		t.Errorf("bob vs a.example note = %+v, want denied/non-owner", got)
	}
	// Positive control: the b.example object itself is
	// still shared for the non-owner.
	if got := matrix.ExpectationFor("alice", bObj); got == nil ||
		got.Expected != Allowed || got.Basis != "shared" {
		t.Errorf("alice vs b.example note = %+v, want allowed/shared", got)
	}
}

func TestReview20261228bCrossOriginIDNotContent(t *testing.T) {
	own := ownership.NewOwnershipMap()
	own.Observe(exchange("alice", "GET",
		"https://a.example/api/things/42", 200,
		`{"id":42,"secret":"a-secret"}`, ""))
	own.Observe(exchange("bob", "GET",
		"https://a.example/api/things/43", 200,
		`{"id":43,"secret":"b-secret"}`, ""))
	matrix, err := BuildAccessMatrix(own, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	thing42 := objectOf(own, "42")

	// Another origin (or the same host over the other
	// scheme) returning bare ID 42 is a different
	// object: not content, no fabricated violation —
	// detail shape and collection shape alike.
	for _, url := range []string{
		"https://b.example/api/things/42",
		"http://a.example/api/things/42",
		"https://a.example:8443/api/things/42",
	} {
		ex := exchange("bob", "GET", url, 200,
			`{"id":42,"secret":"someone-elses"}`, "")
		if ResponseContainsObject(thing42, ex) {
			t.Errorf("%s: cross-origin bare ID counted as content", url)
		}
		verdicts := VerdictsForExchange(matrix, own, ex)
		if len(verdicts) != 1 || verdicts[0].Verdict != "inconclusive" {
			t.Errorf("%s verdicts=%+v, want one inconclusive", url, verdicts)
		}
	}
	list := exchange("bob", "GET", "https://b.example/api/things", 200,
		`[{"id":42,"secret":"someone-elses"}]`, "")
	if ResponseContainsObject(thing42, list) {
		t.Error("cross-origin collection ID counted as content")
	}

	// Positive controls: same origin under case,
	// trailing-dot and default-port spellings is still
	// content and still a violation; a relative URL
	// carries no origin evidence and keeps pooling.
	for _, url := range []string{
		"https://a.example/api/things/42",
		"https://A.example.:443/api/things/42",
		"/api/things/42",
	} {
		ex := exchange("bob", "GET", url, 200,
			`{"id":42,"secret":"a-secret"}`, "")
		if !ResponseContainsObject(thing42, ex) {
			t.Errorf("%s: same-origin leak no longer counts as content", url)
		}
		verdicts := VerdictsForExchange(matrix, own, ex)
		if len(verdicts) != 1 || verdicts[0].Verdict != "policy_violation" {
			t.Errorf("%s verdicts=%+v, want policy_violation", url, verdicts)
		}
	}
	sameList := exchange("bob", "GET", "https://a.example/api/things", 200,
		`[{"id":42,"secret":"a-secret"}]`, "")
	if !ResponseContainsObject(thing42, sameList) {
		t.Error("same-origin collection leak no longer counts as content")
	}

	// Positive control: a canary marker is unique
	// content, not a bare ID — it still counts from
	// another origin.
	canary := thing42
	canary.CanaryMarker = "b0la-canary-0123456789abcdef0123456789abcdef"
	ex := exchange("bob", "GET", "https://b.example/anything", 200,
		`{"note":"b0la-canary-0123456789abcdef0123456789abcdef"}`, "")
	if !ResponseContainsObject(canary, ex) {
		t.Error("cross-origin canary leak no longer counts as content")
	}
}

// Review 2026-12-28 (wave AF, second pass): the canary
// content check searched only the response body, so a
// marker disclosed in a response header (Content-Disposition
// filename, ETag, a debug header) counted as no content and
// a non-owner leak read inconclusive — false safe. A unique
// marker anywhere in the response is disclosed content;
// the reflection control already guards the request side.
func TestReview20261228bCanaryInResponseHeaderIsContent(t *testing.T) {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	obj := models.OwnedObject{
		ObjectID: "42", OwnerLabel: "alice",
		SourceEndpoint: "GET http://lab.test/api/things/42",
		CanaryMarker:   marker,
	}
	headerLeak := models.Exchange{
		URL:          "http://lab.test/api/things/42",
		ResponseBody: `{"success":true}`,
		ResponseHeaders: []models.HeaderRecord{
			{Name: "Content-Disposition", Value: `attachment; filename="` + marker + `.txt"`, Present: true},
		},
	}
	if !ResponseContainsObject(obj, headerLeak) {
		t.Error("canary in response header not counted as content")
	}
	// Verdict level, marker-only (no ID ref anywhere): the
	// header leak must still earn a policy_violation.
	own := ownership.NewOwnershipMap()
	own.Register(obj)
	matrix, err := BuildAccessMatrix(own, []string{"alice", "bob"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ex := exchange("bob", "GET", "http://lab.test/api/things", 200, `{"success":true}`, "")
	ex.ResponseHeaders = headerLeak.ResponseHeaders
	verdicts := VerdictsForExchange(matrix, own, ex)
	if len(verdicts) != 1 || verdicts[0].Verdict != "policy_violation" {
		t.Errorf("header-only canary verdicts=%+v, want one policy_violation", verdicts)
	}
	// Negative controls: a header record marked absent and
	// a marker the request itself carried (reflection)
	// are not content.
	absent := headerLeak
	absent.ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Disposition", Value: marker, Present: false},
	}
	if ResponseContainsObject(obj, absent) {
		t.Error("absent header record counted as content")
	}
	reflected := headerLeak
	reflected.RequestHeaders = []models.HeaderRecord{
		{Name: "X-Echo", Value: marker, Present: true},
	}
	if ResponseContainsObject(obj, reflected) {
		t.Error("reflected marker in response header counted as content")
	}
	// Positive control: body leak still counts.
	bodyLeak := models.Exchange{
		URL:          "http://lab.test/api/things/42",
		ResponseBody: `{"note":"` + marker + `"}`,
	}
	if !ResponseContainsObject(obj, bodyLeak) {
		t.Error("genuine body canary leak no longer counts")
	}
}
