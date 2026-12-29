package shadow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: method-override tunnelling was resolved from the
// query string and headers only, but the canonical Rails /
// Laravel form carries _method in the POST body
// (_method=delete&...). A recorded form POST therefore matched
// as POST: it fabricated a shadow route and left the declared
// DELETE/PUT operation a zombie. The effective-method cache
// also keyed without the body, so two recordings of one URL
// differing only in the body override must not share a method.
func Test20261229FormBodyMethodOverride(t *testing.T) {
	spec := parseSpec(t, `{
	  "openapi": "3.0.0",
	  "paths": {
	    "/api/documents/{id}": {
	      "delete": {"operationId": "deleteDocument", "responses": {"200": {"description": "ok"}}},
	      "put": {"operationId": "putDocument", "responses": {"200": {"description": "ok"}}}
	    }
	  }
	}`)
	withBody := func(body string) models.Exchange {
		e := ex("alice", "POST", "http://lab/api/documents/9", 200)
		e.RequestBody = body
		return e
	}
	report := Analyze(spec, []models.Exchange{
		withBody("_method=delete"),
		withBody("method_override=PUT&title=hello"),
	})
	if report.MatchedExchanges != 2 || len(report.Shadow) != 0 {
		t.Fatalf("form-body override report = %+v, want both matched", report)
	}
	if report.ExercisedOps != 2 || len(report.Zombie) != 0 {
		t.Fatalf("form-body override report = %+v, want both ops exercised", report)
	}
	// Same URL, one plain POST and one body-tunnelled DELETE,
	// in both orders: the plain POST stays shadow, the
	// tunnelled one matches, whichever is recorded first.
	plain := ex("alice", "POST", "http://lab/api/documents/9", 200)
	for _, pair := range [][2]models.Exchange{
		{plain, withBody("_method=DELETE")},
		{withBody("_method=DELETE"), plain},
	} {
		report = Analyze(spec, []models.Exchange{pair[0], pair[1]})
		if report.MatchedExchanges != 1 || len(report.Shadow) != 1 ||
			report.Shadow[0].Method != "POST" {
			t.Errorf("mixed pair report = %+v, want 1 matched + POST shadow", report)
		}
	}
	// Controls: a safe/junk body override, and a JSON body that
	// merely mentions _method, leave the recorded POST alone.
	for _, body := range []string{
		"_method=GET", "_method=banana", `{"_method":"DELETE"}`,
	} {
		report = Analyze(spec, []models.Exchange{withBody(body)})
		if len(report.Shadow) != 1 || report.Shadow[0].Method != "POST" ||
			report.MatchedExchanges != 0 {
			t.Errorf("body %q report = %+v, want one POST shadow route", body, report)
		}
	}
	// Positive control: the query-string override still works,
	// and a body override on an undeclared route reports the
	// verb it performed.
	report = Analyze(spec, []models.Exchange{
		ex("alice", "POST", "http://lab/api/documents/9?_method=DELETE", 200),
	})
	if report.MatchedExchanges != 1 || len(report.Shadow) != 0 {
		t.Errorf("query override control = %+v, want matched", report)
	}
	undeclared := ex("alice", "POST", "http://lab/api/legacy/9", 200)
	undeclared.RequestBody = "_method=DELETE"
	report = Analyze(spec, []models.Exchange{undeclared})
	if len(report.Shadow) != 1 || report.Shadow[0].Method != "DELETE" {
		t.Errorf("undeclared body override = %+v, want DELETE shadow route", report)
	}
}
