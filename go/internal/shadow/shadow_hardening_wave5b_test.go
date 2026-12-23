package shadow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 5B (method-override review): frameworks tunnel
// PUT/PATCH/DELETE through POST (Rails/Laravel _method and
// method_override parameters, X-HTTP-Method-Override and
// friends). A recorded POST carrying an override performed
// the override verb: matching it as POST fabricates a shadow
// route and leaves the declared operation a zombie. The
// resolution mirrors workflow.effectiveMethod — only a
// state-changing override counts, junk/safe values leave the
// recorded method alone.
func TestWave5BMethodOverrideMatchesDeclaredOperation(t *testing.T) {
	spec := parseSpec(t, `{
	  "openapi": "3.0.0",
	  "paths": {
	    "/api/documents/{id}": {
	      "delete": {"operationId": "deleteDocument", "responses": {"200": {"description": "ok"}}},
	      "put": {"operationId": "putDocument", "responses": {"200": {"description": "ok"}}}
	    }
	  }
	}`)

	header := func(name, value string) []models.HeaderRecord {
		return []models.HeaderRecord{{Name: name, Value: value, Present: true}}
	}
	tunneled := []models.Exchange{
		ex("alice", "POST", "http://lab/api/documents/9?_method=DELETE", 200),
		ex("alice", "POST", "http://lab/api/documents/9?method_override=put", 200),
	}
	withHeader := ex("alice", "POST", "http://lab/api/documents/9", 200)
	withHeader.RequestHeaders = header("X-HTTP-Method-Override", "DELETE")
	tunneled = append(tunneled, withHeader)

	report := Analyze(spec, tunneled)
	if report.MatchedExchanges != len(tunneled) || len(report.Shadow) != 0 {
		t.Fatalf("tunneled report = %+v, want all matched, no shadow", report)
	}
	if report.ExercisedOps != 2 || len(report.Zombie) != 0 {
		t.Fatalf("tunneled report = %+v, want both operations exercised", report)
	}

	// A junk or safe override leaves the recorded POST alone:
	// it matches no declared operation and stays shadow.
	for _, rawURL := range []string{
		"http://lab/api/documents/9?_method=GET",
		"http://lab/api/documents/9?_method=banana",
		"http://lab/api/documents/9",
	} {
		report = Analyze(spec, []models.Exchange{ex("alice", "POST", rawURL, 200)})
		if len(report.Shadow) != 1 || report.Shadow[0].Method != "POST" ||
			report.MatchedExchanges != 0 {
			t.Errorf("%s: report = %+v, want one POST shadow route", rawURL, report)
		}
	}

	// An override on an undeclared route reports the verb it
	// performed, not the carrier POST.
	report = Analyze(spec, []models.Exchange{
		ex("alice", "POST", "http://lab/api/legacy/9?_method=DELETE", 200),
	})
	if len(report.Shadow) != 1 || report.Shadow[0].Method != "DELETE" ||
		report.Shadow[0].Verdict != VerdictShadowOpen {
		t.Fatalf("undeclared tunneled report = %+v, want DELETE shadow route", report)
	}
}
