package adminpath

// Lane M 2026-12-31: double-encoded disguises and
// write-success-masked-by-refusal. A stack that decodes
// twice routes /%2561dmin/users to the admin handler and
// ?%255fmethod=DELETE to a DELETE; the inventory judged
// only the once-decoded spelling, so both dodged it
// (stateverify/bfla already judge the double-decoded
// spelling of credential/tunnel carriers).

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func laneMEx(identity, method, url string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url, Status: status, ResponseBody: "{}"}
}

func TestLaneMDoubleEncodedAdminSegmentInventoried(t *testing.T) {
	// Positive control: plain spelling.
	r := only(t, Analyze([]models.Exchange{
		laneMEx("alice", "DELETE", "http://lab/api/admin/users/1234567890123456789", 200),
	}))
	if r.Verdict != VerdictOpen || r.WriteSuccesses != 1 {
		t.Fatalf("control route = %+v", r)
	}
	for _, u := range []string{
		"http://lab/api/%2561dmin/users/1234567890123456789",
		"http://lab/api/%252fadmin/users/1234567890123456789",
		"http://lab/api/admin%252fusers/1234567890123456789",
	} {
		routes := Analyze([]models.Exchange{laneMEx("alice", "DELETE", u, 200)})
		if len(routes) != 1 || routes[0].Verdict != VerdictOpen || routes[0].Segment != "admin" {
			t.Fatalf("%s: routes = %+v, want one open admin route", u, routes)
		}
	}
	// Near-miss stays quiet: double-encoded administrator
	// is still not the admin segment.
	if routes := Analyze([]models.Exchange{
		laneMEx("alice", "GET", "http://lab/api/%2561dministrator/users", 200),
	}); len(routes) != 0 {
		t.Fatalf("administrator routes = %+v, want none", routes)
	}
}

func TestLaneMDoubleEncodedMethodOverrideCountsAsWrite(t *testing.T) {
	// Read refused, tunnelled write served: the refusal
	// must not mask the write success (outcome gate).
	for _, u := range []string{
		"http://lab/api/admin/users/9?_method=DELETE",
		"http://lab/api/admin/users/9?%255fmethod=DELETE",
		"http://lab/api/admin/users/9?_method=%2544ELETE",
	} {
		r := only(t, Analyze([]models.Exchange{
			laneMEx("alice", "GET", "http://lab/api/admin/users/9", 403),
			laneMEx("alice", "POST", u, 200),
		}))
		if r.Verdict != VerdictOpen || r.WriteSuccesses != 1 || r.Refusals != 1 {
			t.Fatalf("%s: route = %+v, want open with 1 write success beside 1 refusal", u, r)
		}
	}
	// Form body double-encoded name/value.
	ex := laneMEx("alice", "POST", "http://lab/api/admin/users/9", 200)
	ex.RequestBody = "%255fmethod=%2544ELETE"
	r := only(t, Analyze([]models.Exchange{
		laneMEx("alice", "GET", "http://lab/api/admin/users/9", 403), ex,
	}))
	if r.Verdict != VerdictOpen || r.WriteSuccesses != 1 {
		t.Fatalf("form double-encoded override route = %+v", r)
	}
}

func TestLaneMDetailDoesNotFabricateServedIdentity(t *testing.T) {
	r := only(t, Analyze([]models.Exchange{
		laneMEx("alice", "GET", "http://lab/admin/users", 403),
		laneMEx("", "DELETE", "http://lab/admin/users", 200),
	}))
	if d := r.Detail(); containsLaneM(d, "to alice") {
		t.Fatalf("detail fabricates served identity: %s", d)
	}
	// Positive control: alice actually served.
	r = only(t, Analyze([]models.Exchange{
		laneMEx("alice", "DELETE", "http://lab/admin/users", 200),
	}))
	if d := r.Detail(); !containsLaneM(d, "to alice") {
		t.Fatalf("control detail = %s", d)
	}
}

func containsLaneM(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

func TestLaneMValidationEvidenceNotMaskedByRefusal(t *testing.T) {
	for _, status := range []int{400, 409, 422} {
		r := only(t, Analyze([]models.Exchange{
			laneMEx("alice", "GET", "http://lab/admin/invites", 403),
			laneMEx("bob", "POST", "http://lab/admin/invites", status),
		}))
		if r.Verdict == VerdictRefused {
			t.Fatalf("status %d: validation evidence masked by pooled refusal: %+v", status, r)
		}
	}
	// Control: refusal alone still refused.
	r := only(t, Analyze([]models.Exchange{
		laneMEx("alice", "GET", "http://lab/admin/invites", 403),
	}))
	if r.Verdict != VerdictRefused {
		t.Fatalf("control route = %+v", r)
	}
}

func TestLaneMHeaderOverrideAndPurgeAndGetDelete(t *testing.T) {
	e := laneMEx("bob", "GET", "http://lab/admin/users", 200)
	e.RequestHeaders = []models.HeaderRecord{{Name: "X-HTTP-Method-Override", Value: "DELETE", Present: true}}
	r := only(t, Analyze([]models.Exchange{
		laneMEx("alice", "GET", "http://lab/admin/users", 403), e,
	}))
	if r.Verdict != VerdictOpen || r.WriteSuccesses != 1 {
		t.Fatalf("header override route = %+v", r)
	}
	r = only(t, Analyze([]models.Exchange{
		laneMEx("alice", "GET", "http://lab/admin/users", 403),
		laneMEx("bob", "PURGE", "http://lab/admin/users", 200),
	}))
	if r.Verdict != VerdictOpen || r.WriteSuccesses != 1 {
		t.Fatalf("PURGE route = %+v", r)
	}
	r = only(t, Analyze([]models.Exchange{
		laneMEx("bob", "GET", "http://lab/admin/users/1/delete", 200),
	}))
	if r.WriteSuccesses != 1 {
		t.Fatalf("GET delete subaction route = %+v", r)
	}
}

func TestLaneMGroupedSnowflakeNotPrinted(t *testing.T) {
	for _, id := range []string{"1234_5678_9012_3456_789", "1,234,567,890,123,456,789", "1234567890123456789.0"} {
		r := only(t, Analyze([]models.Exchange{
			laneMEx("alice", "DELETE", "http://lab/admin/users/"+id, 200),
		}))
		if containsLaneM(r.Template, "1234") || containsLaneM(r.Detail(), "1234") {
			t.Fatalf("id %s leaked in template %q detail %q", id, r.Template, r.Detail())
		}
	}
}

func TestLaneMDoubleEncodedSecretSegmentRedacted(t *testing.T) {
	r := only(t, Analyze([]models.Exchange{
		laneMEx("alice", "GET", "http://lab/admin/%2573k-"+"livefixturevalue/users", 200),
	}))
	if containsLaneM(r.Template, "sk-"+"live") || containsLaneM(r.Detail(), "sk-"+"live") {
		t.Fatalf("double-encoded secret leaked: %q / %q", r.Template, r.Detail())
	}
}

func TestLaneMGoneAndRedirectWriteEvidenceNotMasked(t *testing.T) {
	for _, status := range []int{410, 303} {
		r := only(t, Analyze([]models.Exchange{
			laneMEx("alice", "GET", "http://lab/admin/users/1", 403),
			laneMEx("bob", "DELETE", "http://lab/admin/users/1", status),
		}))
		if r.Verdict == VerdictRefused {
			t.Fatalf("status %d write evidence masked by pooled refusal: %+v", status, r)
		}
	}
}

func TestLaneMHandBuiltGroupedSnowflakeDetailRedacted(t *testing.T) {
	r := Route{Template: "/admin/users/1234_5678_9012_3456_789", Segment: "admin",
		Successes: 1, Identities: []string{"alice"}, Verdict: VerdictOpen}
	if containsLaneM(r.Detail(), "1234") {
		t.Fatalf("hand-built grouped snowflake leaked: %s", r.Detail())
	}
}

func TestLaneMWriteVocabDispatch302Wave2(t *testing.T) {
	for _, tail := range []string{"share", "discard", "soft-delete", "hide", "deactivate", "approve", "export-and-trash", "delete/confirm", "unpublish"} {
		r := only(t, Analyze([]models.Exchange{
			laneMEx("alice", "GET", "http://lab/admin/users/1/"+tail, 403),
			laneMEx("bob", "GET", "http://lab/admin/users/1/"+tail, 200),
		}))
		if r.Verdict != VerdictOpen || r.WriteSuccesses != 1 {
			t.Fatalf("GET tail %s route=%+v", tail, r)
		}
	}
	for _, u := range []string{"http://lab/admin/users/1?action=delete", "http://lab/admin/users/1;_method=DELETE"} {
		r := only(t, Analyze([]models.Exchange{
			laneMEx("alice", "GET", "http://lab/admin/users/1", 403),
			laneMEx("bob", "GET", u, 200),
		}))
		if r.WriteSuccesses != 1 {
			t.Fatalf("dispatch %s route=%+v", u, r)
		}
	}
	r := only(t, Analyze([]models.Exchange{
		laneMEx("alice", "GET", "http://lab/admin/users/1/delete", 403),
		laneMEx("bob", "GET", "http://lab/admin/users/1/delete", 410),
	}))
	if r.Verdict == VerdictRefused {
		t.Fatalf("GET-delete 410 masked by refusal: %+v", r)
	}
	redir := laneMEx("bob", "POST", "http://lab/admin/users/1", 302)
	redir.ResponseHeaders = []models.HeaderRecord{{Name: "Location", Value: "/admin/users/1", Present: true}}
	r = only(t, Analyze([]models.Exchange{
		laneMEx("alice", "GET", "http://lab/admin/users/1", 403), redir,
	}))
	if r.Verdict == VerdictRefused {
		t.Fatalf("POST 302 masked by refusal: %+v", r)
	}
}
