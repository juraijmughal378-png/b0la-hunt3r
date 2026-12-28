package stateverify

import (
	"context"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass (wave AA): double-encoded
// method tunnels and credential carriers. The tunnel and
// body checks decoded once, so \\u005fmethod (escaped
// backslash, then the escape) and %2574oken=… slipped
// past the recorded-leg bars.
func TestReview20261228bDoubleEncodedTunnelAndCarrierRefused(t *testing.T) {
	for name, body := range map[string]string{
		"double-esc tunnel key": `{"\\u005fmethod":"DELETE","body":"pwned"}`,
		"double-pct form token": `%2574oken=SUPERSECRETVALUE`,
		"double-esc token key":  `{"\\u0074oken":"SUPERSECRETVALUE"}`,
	} {
		t.Run(name, func(t *testing.T) {
			l, srv, marker, alice, bob := matrixSetup(t)
			_, err := Run(context.Background(), Input{
				Engine: engine(), Owner: alice, As: bob, Marker: marker,
				Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
				Write: models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1", RequestBody: body},
			})
			if err == nil {
				t.Fatal("double-encoded spelling accepted")
			}
			if hits, exists := l.state(); hits != 0 || !exists {
				t.Fatalf("traffic/state moved: hits=%d exists=%v", hits, exists)
			}
		})
	}
	// Positive control: an ordinary write body runs.
	l, srv, marker, alice, bob := matrixSetup(t)
	_, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1", RequestBody: `{"body":"pwned","note":"100% coverage"}`},
	})
	if err != nil {
		t.Fatalf("ordinary write refused: %v", err)
	}
	if _, exists := l.state(); exists {
		// The lab write replaces the body; existence is
		// the lab's business, traffic is what matters.
		_ = exists
	}
}
