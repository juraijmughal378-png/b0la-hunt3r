package accessmatrix

// Review 2026-12-28 (wave D): the canary reflection
// control matched the request exactly, so a marker the
// request carried percent-encoded, JSON-escaped or
// case-folded — and the server echoed decoded/plain —
// counted as leaked content and fabricated a violation.
// The oracle's control matcher already sees those
// spellings; the matrix must not be weaker.

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestReview20261228EncodedReflectionNotContent(t *testing.T) {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	obj := models.OwnedObject{
		ObjectID: "42", OwnerLabel: "alice",
		SourceEndpoint: "GET http://lab.test/api/things/42",
		CanaryMarker:   marker,
	}
	// JSON-escaped spelling of the marker's first letter.
	jsonEscaped := `\u0062` + marker[1:]
	cases := map[string]models.Exchange{
		"percent-encoded in URL": {
			URL:          "http://lab.test/api/things/42?q=" + url.QueryEscape(marker),
			ResponseBody: `{"echo":"` + marker + `"}`,
		},
		"percent-encoded hyphens in body": {
			URL:          "http://lab.test/api/things/42",
			RequestBody:  `{"q":"` + strings.ReplaceAll(marker, "-", "%2D") + `"}`,
			ResponseBody: `{"echo":"` + marker + `"}`,
		},
		"json-escaped in body": {
			URL:          "http://lab.test/api/things/42",
			RequestBody:  `{"q":"` + jsonEscaped + `"}`,
			ResponseBody: `{"echo":"` + marker + `"}`,
		},
		"case-folded in header": {
			URL:            "http://lab.test/api/things/42",
			RequestHeaders: []models.HeaderRecord{{Name: "X-Echo", Value: strings.ToUpper(marker), Present: true}},
			ResponseBody:   `{"echo":"` + marker + `"}`,
		},
		"base64 in body": {
			URL:          "http://lab.test/api/things/42",
			RequestBody:  `{"q":"` + base64.StdEncoding.EncodeToString([]byte(marker)) + `"}`,
			ResponseBody: `{"echo":"` + marker + `"}`,
		},
	}
	for name, ex := range cases {
		if ResponseContainsObject(obj, ex) {
			t.Errorf("%s: reflected marker counted as leaked content", name)
		}
	}
	// Positive control: a marker the request never
	// carried, in any spelling, is still content.
	leak := models.Exchange{
		URL:          "http://lab.test/api/things/42",
		ResponseBody: `{"id":42,"note":"` + marker + `"}`,
	}
	if !ResponseContainsObject(obj, leak) {
		t.Error("genuine canary leak no longer counts as content")
	}
	// Positive control: unrelated encoded request data
	// does not suppress a genuine leak.
	leak.RequestBody = `{"q":"` + url.QueryEscape("hello world") + `"}`
	if !ResponseContainsObject(obj, leak) {
		t.Error("unrelated encoded request data suppressed a genuine leak")
	}
}
