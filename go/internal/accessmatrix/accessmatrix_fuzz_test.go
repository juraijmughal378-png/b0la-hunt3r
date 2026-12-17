package accessmatrix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

// FuzzResponseContainsObject pins the content-presence
// invariants under arbitrary bodies/URLs: never panics,
// a canary object is contained iff the marker is in the
// body, and an ID that appears nowhere in the body (and
// is not the canary) is never contained — collection
// bridging must not invent content.
func FuzzResponseContainsObject(f *testing.F) {
	seeds := []struct{ url, body string }{
		{base + "/api/things", `[{"id": 42}]`},
		{base + "/api/things", `{"items": [{"id": 42}]}`},
		{base + "/api/widgets", `[{"id": 42}]`},
		{base + "/api/things/42", `{"id": 42}`},
		{base + "/api/things/42", `{}`},
		{"", ""},
		{"http://127.0.0.1/%zz", `not json`},
		{base + "/api/things", `[{"id": 43, "owner": {"id": 42}}]`},
	}
	for _, s := range seeds {
		f.Add(s.url, s.body)
	}
	f.Fuzz(func(t *testing.T, url, body string) {
		obj := detailObject()
		ex := exchange("bob", "GET", url, 200, body, "")
		got := ResponseContainsObject(obj, ex)
		if got && !strings.Contains(body, obj.ObjectID) {
			t.Fatalf("contained=true but ID %q absent from body %q (url %q)",
				obj.ObjectID, body, url)
		}
		canaryObj := obj
		canaryObj.CanaryMarker = "b0la-canary-0000000000000000000000000000002a"
		want := strings.Contains(body, canaryObj.CanaryMarker)
		if got := ResponseContainsObject(canaryObj, ex); got != want {
			t.Fatalf("canary contained=%v want %v (body %q)", got, want, body)
		}
	})
}

// FuzzVerdictsForExchange: arbitrary recorded exchanges
// against a fixed private map never panic and never
// produce a policy_violation for the object's owner.
func FuzzVerdictsForExchange(f *testing.F) {
	f.Add("bob", base+"/api/things", 200, `[{"id": 42}]`)
	f.Add("alice", base+"/api/things", 200, `[{"id": 42}]`)
	f.Add("bob", base+"/api/things/42", 403, `{"error":"forbidden"}`)
	f.Add("", "", 0, "")
	f.Fuzz(func(t *testing.T, label, url string, status int, body string) {
		own := privateMap()
		matrix, err := BuildAccessMatrix(own, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		ex := models.Exchange{
			IdentityLabel: label, Method: "GET", URL: url,
			Status: status, ResponseBody: body,
		}
		for _, v := range VerdictsForExchange(matrix, own, ex) {
			if v.Verdict == "policy_violation" && v.Expected != Denied {
				t.Fatalf("violation without denied expectation: %+v", v)
			}
			if v.Verdict == "policy_violation" && label == "alice" && v.ObjectID == "42" {
				t.Fatalf("owner flagged for own object: %+v", v)
			}
		}
		_ = ownership.EndpointFamily(url, "42")
	})
}
