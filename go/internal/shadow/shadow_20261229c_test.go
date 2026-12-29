package shadow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass (nested wrapper): the canonical
// multipart edit form carries a real file part, so the
// whole body routinely exceeds the form-body scan bound —
// the _method part at its head was never read, fabricating
// a shadow route and leaving the declared DELETE a zombie.
func TestShadow20261229cLargeMultipartMethodOverride(t *testing.T) {
	spec := parseSpec(t, `{
	  "openapi": "3.0.0",
	  "paths": {
	    "/api/documents/{id}": {
	      "delete": {"operationId": "deleteDocument", "responses": {"200": {"description": "ok"}}}
	    }
	  }
	}`)
	boundary := "----fakeBoundary" + strings.Repeat("7", 4)
	multipart := func(field, value string) string {
		return "--" + boundary + "\r\n" +
			`Content-Disposition: form-data; name="` + field + `"` + "\r\n\r\n" +
			value + "\r\n--" + boundary + "\r\n" +
			`Content-Disposition: form-data; name="attachment"; filename="fake.bin"` +
			"\r\nContent-Type: application/octet-stream\r\n\r\n" +
			strings.Repeat("x", 100000) + "\r\n--" + boundary + "--\r\n"
	}
	withBody := func(body string) models.Exchange {
		e := ex("alice", "POST", "http://lab/api/documents/9", 200)
		e.RequestBody = body
		return e
	}
	report := Analyze(spec, []models.Exchange{withBody(multipart("_method", "DELETE"))})
	if report.MatchedExchanges != 1 || len(report.Shadow) != 0 ||
		report.ExercisedOps != 1 || len(report.Zombie) != 0 {
		t.Fatalf("large multipart override report=%+v, want matched, no shadow/zombie", report)
	}
	// Positive control: the small multipart override still works.
	small := "--" + boundary + "\r\n" +
		`Content-Disposition: form-data; name="_method"` + "\r\n\r\nDELETE\r\n--" + boundary + "--\r\n"
	report = Analyze(spec, []models.Exchange{withBody(small)})
	if report.MatchedExchanges != 1 || len(report.Shadow) != 0 {
		t.Fatalf("small control report=%+v, want matched", report)
	}
	// Benign controls: a large multipart body with a safe
	// value or an ordinary field leaves the POST alone.
	for _, body := range []string{multipart("_method", "GET"), multipart("title", "DELETE")} {
		report = Analyze(spec, []models.Exchange{withBody(body)})
		if len(report.Shadow) != 1 || report.Shadow[0].Method != "POST" ||
			report.MatchedExchanges != 0 {
			t.Errorf("large control report=%+v, want one POST shadow route", report)
		}
	}
}
