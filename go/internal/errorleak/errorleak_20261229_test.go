package errorleak

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Internal-host disclosure also arrives in DNS-resolution
// and database-client shapes that carry no connection-
// refused verb and no host:port pair: a Java
// UnknownHostException naming an internal suffix, a Go
// dial lookup failure for an internal name, and a psql
// "connection to server at" line naming a private address.
func TestLaneLInternalHostDNSShape(t *testing.T) {
	for _, body := range []string{
		"java.net.UnknownHostException: db-primary.internal: Name or service not known",
		"dial tcp: lookup cache-01.corp: no such host",
		`psql: error: connection to server at "10.24.0.7", port 5432 failed: FATAL: password authentication failed`,
	} {
		e := only(t, Analyze([]models.Exchange{ex("http://lab/api/report", 500, body)}))
		if e.Verdict != VerdictLeak || e.Categories[CategoryInternalHost] != 1 {
			t.Errorf("body %q: entry=%+v, want internal_host leak", body, e)
		}
	}
	// Positive control: the classic refused shape still flags.
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/api/report", 500, "connect ECONNREFUSED 192.168.4.20:6379"),
	}))
	if e.Categories[CategoryInternalHost] != 1 {
		t.Errorf("control: entry=%+v, want internal_host", e)
	}
	// Benign controls: the same shapes naming public hosts
	// or a documentation-range public address stay generic.
	for _, body := range []string{
		"java.net.UnknownHostException: api.example.com: Name or service not known",
		"dial tcp: lookup api.example.com: no such host",
		`psql: error: connection to server at "203.0.113.10", port 5432 failed`,
	} {
		e := only(t, Analyze([]models.Exchange{ex("http://lab/api/report", 500, body)}))
		if e.Verdict != VerdictGeneric || len(e.Categories) != 0 {
			t.Errorf("control body %q: entry=%+v, want generic", body, e)
		}
	}
}
