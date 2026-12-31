package actionlevel

// Lane M 2026-12-31: soft-delete vocabulary, double-encoded
// disguises, grouped/float snowflake IDs, PURGE, outcome
// gates (303 PRG, 404/410 re-read). Each case failed
// before the fix; positive controls pin the handled shapes.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func laneMCross(t *testing.T, bob models.Exchange) Family {
	t.Helper()
	return only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200), bob,
	}))
}

func TestLaneMGetSubactionSoftDeleteIsWrite(t *testing.T) {
	for _, tail := range []string{"delete", "trash", "share", "undelete", "restore"} {
		f := laneMCross(t, ex("bob", "GET", "http://lab/api/documents/9/"+tail, 200))
		if f.Verdict != VerdictCrossWriteSucceeded || f.Writes != 1 {
			t.Fatalf("GET /9/%s: %+v, want cross write succeeded", tail, f)
		}
	}
	// Control: plain GET stays a read; GET export stays read.
	f := laneMCross(t, ex("bob", "GET", "http://lab/api/documents/9/export", 200))
	if f.Writes != 0 {
		t.Fatalf("GET export counted as write: %+v", f)
	}
}

func TestLaneMReadLikeHeadCannotLaunderSoftDeleteWords(t *testing.T) {
	for _, tail := range []string{
		"export-and-trash", "search/undelete", "validate/softdelete",
		"preview/discard", "export/deletion", "check/recover",
		"view/quarantine", "preview/hide", "check/suppress",
		"view/tombstone", "export/retire", "exportAndTrash",
	} {
		f := laneMCross(t, ex("bob", "POST", "http://lab/api/documents/9/"+tail, 200))
		if f.Verdict != VerdictCrossWriteSucceeded {
			t.Fatalf("POST /9/%s verdict = %s, want succeeded", tail, f.Verdict)
		}
	}
	// Control: export-all stays a read.
	f := laneMCross(t, ex("bob", "POST", "http://lab/api/documents/9/export-all", 200))
	if f.Writes != 0 {
		t.Fatalf("export-all counted as write: %+v", f)
	}
}

func TestLaneMDoubleEncodedOverrideAndID(t *testing.T) {
	for _, u := range []string{
		"http://lab/api/documents/9?_method=DELETE",
		"http://lab/api/documents/9?_method=%2544ELETE",
		"http://lab/api/documents/9?%255Fmethod=DELETE",
	} {
		f := laneMCross(t, ex("bob", "GET", u, 200))
		if f.Verdict != VerdictCrossWriteSucceeded {
			t.Fatalf("%s verdict = %s", u, f.Verdict)
		}
	}
	// Body carriers: verb must be DELETE, not POST.
	for _, body := range []string{
		"_method=%2544ELETE", "%255Fmethod=DELETE",
		`{"_method":"%44ELETE"}`, `{"%5Fmethod":"DELETE"}`,
	} {
		e := ex("bob", "POST", "http://lab/api/documents/9", 200)
		e.RequestBody = body
		f := laneMCross(t, e)
		if f.Verdict != VerdictCrossWriteSucceeded || len(f.Verbs) != 1 || f.Verbs[0].Verb != "DELETE" {
			t.Fatalf("body %s: %+v verbs=%+v", body, f, f.Verbs)
		}
	}
	// Header override double-encoded value.
	e := ex("bob", "GET", "http://lab/api/documents/9", 200)
	e.RequestHeaders = []models.HeaderRecord{{Name: "X-HTTP-Method-Override", Value: "%44ELETE", Present: true}}
	if f := laneMCross(t, e); f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("header override verdict = %s", f.Verdict)
	}
	// Double-encoded object ID / collection aggregate.
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/%2539", 200),
		ex("bob", "PUT", "http://lab/api/documents/%2539", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("double-encoded id family = %+v", f)
	}
	f = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/%2564ocuments/9", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("double-encoded collection family = %+v", f)
	}
}

func TestLaneMGroupedAndFloatSnowflake(t *testing.T) {
	const snow = "1234567890123456789"
	for _, id := range []string{
		"1234_5678_9012_3456_789", "1,234,567,890,123,456,789",
		snow + ".0", snow + ".",
	} {
		f := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/documents/"+snow, 200),
			ex("bob", "PUT", "http://lab/api/documents/"+id, 200),
		}))
		if f.Verdict != VerdictCrossWriteSucceeded || f.Objects != 1 {
			t.Fatalf("id %s family = %+v, want one object cross write", id, f)
		}
	}
	// Neighbour snowflake stays a distinct object.
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/"+snow, 200),
		ex("bob", "PUT", "http://lab/api/documents/1234567890123456790", 200),
	}))
	if f.Verdict == VerdictCrossWriteSucceeded {
		t.Fatalf("neighbour snowflake merged: %+v", f)
	}
}

func TestLaneMPurgeIsWrite(t *testing.T) {
	f := laneMCross(t, ex("bob", "PURGE", "http://lab/api/documents/9", 200))
	if f.Writes != 1 || f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("PURGE family = %+v", f)
	}
}

func TestLaneMOutcomeGates303AndGoneReread(t *testing.T) {
	e := ex("bob", "POST", "http://lab/api/documents/9/share", 303)
	e.ResponseHeaders = []models.HeaderRecord{{Name: "Location", Value: "/api/documents/9", Present: true}}
	if f := laneMCross(t, e); f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("303 PRG verdict = %s, want succeeded", f.Verdict)
	}
	// Login redirect is not a write success.
	e.ResponseHeaders = []models.HeaderRecord{{Name: "Location", Value: "/login?next=/api/documents/9", Present: true}}
	if f := laneMCross(t, e); f.Verdict == VerdictCrossWriteSucceeded {
		t.Fatalf("303 to login counted as success: %+v", f)
	}
	// Owner 404/410 re-read after cross delete verifies.
	for _, status := range []int{404, 410} {
		f := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/documents/9", 200),
			ex("bob", "DELETE", "http://lab/api/documents/9", 200),
			ex("alice", "GET", "http://lab/api/documents/9", status),
		}))
		if !f.RereadAfterCrossWrite {
			t.Fatalf("status %d re-read not counted: %+v", status, f)
		}
	}
}

func TestLaneMDoubleEncodedSeparatorFamily(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/documents%252f9", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("double-encoded separator family = %+v", f)
	}
}

func TestLaneMScientificSnowflakeCanonical(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/1234567890123456789", 200),
		ex("bob", "PUT", "http://lab/api/documents/1.234567890123456789e18", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded || f.Objects != 1 {
		t.Fatalf("scientific snowflake family = %+v", f)
	}
}

func TestLaneMDispatch302LoginSegment304Wave2(t *testing.T) {
	for _, u := range []string{
		"http://lab/api/documents/9?action=delete",
		"http://lab/api/documents/9?op=trash",
		"http://lab/api/documents/9;action=delete",
		"http://lab/api/documents/9?action=%2564elete",
		"http://lab/api/documents/9/unpublish",
		"http://lab/api/documents/9/unarchive",
	} {
		f := laneMCross(t, ex("bob", "GET", u, 200))
		if f.Verdict != VerdictCrossWriteSucceeded || f.Writes != 1 {
			t.Fatalf("GET %s family=%+v", u, f)
		}
	}
	body := ex("bob", "POST", "http://lab/api/documents/9/export", 200)
	body.RequestBody = `{"action":"delete"}`
	if f := laneMCross(t, body); f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("body action family=%+v", f)
	}
	for _, tc := range []struct {
		status int
		loc    string
	}{
		{302, "/api/documents/9"}, {303, "/api/authors/9"}, {303, "/api/documents/9/login-history"},
	} {
		e := ex("bob", "POST", "http://lab/api/documents/9/share", tc.status)
		e.ResponseHeaders = []models.HeaderRecord{{Name: "Location", Value: tc.loc, Present: true}}
		if f := laneMCross(t, e); f.Verdict != VerdictCrossWriteSucceeded {
			t.Fatalf("redirect %d %s family=%+v", tc.status, tc.loc, f)
		}
	}
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 304),
		ex("bob", "PUT", "http://lab/api/documents/9", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("304 ownership family=%+v", f)
	}
}
