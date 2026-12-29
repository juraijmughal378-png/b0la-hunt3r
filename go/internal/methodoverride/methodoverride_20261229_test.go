package methodoverride

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane K: the CGI environment spelling of an
// override header (HTTP_X_HTTP_METHOD_OVERRIDE, the form
// recorded traffic carries when a stack exposes headers
// as environment variables) and the bare Http-Method
// header evaded the inventory while the underscore
// spelling was caught.
func TestLaneKCGIOverrideHeaders20261229(t *testing.T) {
	for _, h := range []string{
		"HTTP_X_HTTP_METHOD_OVERRIDE", "HTTP_X_METHOD_OVERRIDE",
		"http-method",
	} {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/items/1", Status: 200,
			RequestHeaders: []models.HeaderRecord{{Name: h, Present: true}},
		}})
		if len(es) != 1 || es[0].Verdict != VerdictHeaderOnSafe || !es[0].Loud {
			t.Errorf("header %s: got %v, want loud %s", h, es, VerdictHeaderOnSafe)
		}
	}
	// Positive controls: the CGI spelling on POST is the
	// quiet tunnelling shape, and an unrelated CGI header
	// is not an override carrier.
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/items/1", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "HTTP_X_HTTP_METHOD_OVERRIDE", Present: true},
		},
	}})
	if len(es) != 1 || es[0].Verdict != VerdictHeaderOnPost || es[0].Loud {
		t.Errorf("cgi header on post: got %v, want quiet %s", es, VerdictHeaderOnPost)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/items/1", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "HTTP_X_CUSTOM_HEADER", Present: true},
		},
	}})
	if len(es) != 0 {
		t.Errorf("unrelated cgi header: got %v, want none", es)
	}
}
