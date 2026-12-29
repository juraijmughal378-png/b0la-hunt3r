package accessmatrix

// Lane Q 2026-12-29: canary header-name handling was
// asymmetric — response header VALUES counted as content
// (2026-12-28) but header NAMES were never searched, and
// the reflection control never looked at request header
// names. A marker disclosed as a response header name was
// missed, and a marker the request itself carried as a
// header name and the server echoed counted as leaked
// content (false policy_violation).

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestLaneQ20261229CanaryHeaderNames(t *testing.T) {
	marker := "b0la-canary-9f2c41aa07b34d5e8c1f6a2b3d4e5f60"
	obj := models.OwnedObject{
		ObjectID: "42", OwnerLabel: "alice",
		SourceEndpoint: "GET https://a.example/api/notes/42",
		CanaryMarker:   marker,
	}
	base := models.Exchange{
		IdentityLabel: "bob", Method: "GET",
		URL: "https://a.example/api/notes/42", Status: 200,
		ResponseBody: `{"id":42}`,
	}

	// Disclosure in a present response header name counts.
	leak := base
	leak.ResponseHeaders = []models.HeaderRecord{
		{Name: "X-Note-" + marker, Present: true, Value: "1"},
	}
	if !ResponseContainsObject(obj, leak) {
		t.Error("marker in response header name not counted as content")
	}

	// Reflection: the request carried the marker as a
	// header name; the echo proves nothing.
	echo := leak
	echo.RequestHeaders = []models.HeaderRecord{
		{Name: "X-Note-" + marker, Present: true, Value: "1"},
	}
	if ResponseContainsObject(obj, echo) {
		t.Error("marker echoed from request header name counted as content")
	}

	// Positive controls: body leak still counts, absent
	// (Present=false) response header name does not, and a
	// clean exchange carries no content.
	body := base
	body.ResponseBody = `{"note":"` + marker + `"}`
	if !ResponseContainsObject(obj, body) {
		t.Error("marker in body no longer counted")
	}
	absent := base
	absent.ResponseHeaders = []models.HeaderRecord{
		{Name: "X-Note-" + marker, Present: false},
	}
	if ResponseContainsObject(obj, absent) {
		t.Error("absent response header name counted as content")
	}
	if ResponseContainsObject(obj, base) {
		t.Error("clean exchange counted as content")
	}
}
