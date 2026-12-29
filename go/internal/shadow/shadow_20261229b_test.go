package shadow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass (nested wrapper): a file-upload form
// carries the _method override as a multipart field, not a
// form-encoded pair — the canonical Laravel/Rails edit form
// with an attachment. A recorded multipart POST therefore
// matched as POST: it fabricated a shadow route and left the
// declared DELETE operation a zombie.
func TestShadow20261229bMultipartMethodOverride(t *testing.T) {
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
			value + "\r\n--" + boundary + "--\r\n"
	}
	withBody := func(body string) models.Exchange {
		e := ex("alice", "POST", "http://lab/api/documents/9", 200)
		e.RequestBody = body
		return e
	}
	report := Analyze(spec, []models.Exchange{withBody(multipart("_method", "DELETE"))})
	if report.MatchedExchanges != 1 || len(report.Shadow) != 0 ||
		report.ExercisedOps != 1 || len(report.Zombie) != 0 {
		t.Fatalf("multipart override report=%+v, want matched, no shadow/zombie", report)
	}
	// Positive control: the form-encoded override still works.
	report = Analyze(spec, []models.Exchange{withBody("_method=DELETE")})
	if report.MatchedExchanges != 1 || len(report.Shadow) != 0 {
		t.Fatalf("form control report=%+v, want matched", report)
	}
	// Benign controls: a multipart field with a safe/junk
	// value, and an ordinary multipart field, leave the
	// recorded POST alone.
	for _, body := range []string{
		multipart("_method", "GET"),
		multipart("_method", "banana"),
		multipart("title", "DELETE"),
	} {
		report = Analyze(spec, []models.Exchange{withBody(body)})
		if len(report.Shadow) != 1 || report.Shadow[0].Method != "POST" ||
			report.MatchedExchanges != 0 {
			t.Errorf("body %q report=%+v, want one POST shadow route", body, report)
		}
	}
}
