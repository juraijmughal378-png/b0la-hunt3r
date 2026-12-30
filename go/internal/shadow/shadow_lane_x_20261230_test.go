package shadow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane X 2026-12-30 wave3: the effective-method cache key
// excluded request bodies over the form-scan bound, but
// multipartOverride scans large bodies unbounded. Two
// large multipart POSTs to the same URL in one Analyze
// call therefore shared a cache entry: whichever came
// first lent its effective method to the other, either
// hiding a real POST shadow route (override first) or
// fabricating one beside a zombie DELETE (plain first).
func TestShadowLaneXLargeMultipartCacheCollision(t *testing.T) {
	spec := parseSpec(t, `{
	  "openapi": "3.0.0",
	  "paths": {
	    "/api/documents/{id}": {
	      "delete": {"operationId": "deleteDocument", "responses": {"200": {"description": "ok"}}}
	    }
	  }
	}`)
	boundary := "----fakeBoundaryLaneX"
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
	override := withBody(multipart("_method", "DELETE"))
	plain := withBody(multipart("title", "DELETE"))

	// Override first: the plain POST must still surface as
	// a shadow route; only the override matches.
	report := Analyze(spec, []models.Exchange{override, plain})
	if report.MatchedExchanges != 1 || len(report.Shadow) != 1 ||
		report.Shadow[0].Method != "POST" || report.ExercisedOps != 1 ||
		len(report.Zombie) != 0 {
		t.Fatalf("override-first report=%+v, want 1 matched, 1 POST shadow, no zombie", report)
	}

	// Plain first: the override must still match the
	// declared DELETE instead of inheriting POST.
	report = Analyze(spec, []models.Exchange{plain, override})
	if report.MatchedExchanges != 1 || len(report.Shadow) != 1 ||
		report.Shadow[0].Method != "POST" || report.ExercisedOps != 1 ||
		len(report.Zombie) != 0 {
		t.Fatalf("plain-first report=%+v, want 1 matched, 1 POST shadow, no zombie", report)
	}

	// Positive control: the same large override body twice
	// matches twice, with no shadow route.
	report = Analyze(spec, []models.Exchange{override, override})
	if report.MatchedExchanges != 2 || len(report.Shadow) != 0 ||
		report.ExercisedOps != 1 || len(report.Zombie) != 0 {
		t.Fatalf("positive control report=%+v, want 2 matched, no shadow/zombie", report)
	}
}
