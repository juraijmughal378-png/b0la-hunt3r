package debugpath

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: camelCase compound spellings of debug surfaces
// are already judged (apiDocs, serverStatus fold by separator
// removal; heapDump/phpInfo/openApi lower to the exact kind),
// but swaggerUi/swaggerUI lower to "swaggerui", which matched
// neither the swagger-ui prefix nor the swagger_ui alias, so a
// camelCase Swagger UI mount evaded the inventory.
func Test20261229SwaggerUICamelSpellingDetected(t *testing.T) {
	for _, p := range []string{
		"/swaggerUi/index.html", "/swaggerUI", "/swaggerui.html",
		"/api/swaggerUi.html",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test"+p, 200),
		})
		if len(entries) != 1 || entries[0].Kind != KindSwagger ||
			entries[0].Verdict != VerdictServed {
			t.Errorf("%s: %+v, want one served swagger entry", p, entries)
		}
	}
	// Positive control: the hyphenated spelling still detects.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/swagger-ui/index.html", 200),
	})
	if len(entries) != 1 || entries[0].Kind != KindSwagger {
		t.Errorf("swagger-ui control: %+v, want one swagger entry", entries)
	}
	// Near-misses stay ordinary traffic.
	for _, p := range []string{"/swaggeruix", "/myswaggerui", "/swagger-ui-guide"} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test"+p, 200),
		}); len(got) != 0 {
			t.Errorf("control %s: %+v, want none", p, got)
		}
	}
}
