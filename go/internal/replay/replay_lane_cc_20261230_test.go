package replay

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-30 lane CC (wave 11, second pass): the bare
// refresh/access pair (the SimpleJWT login response shape
// {"refresh": ..., "access": ...}) was scrubbed from traces
// but named no carrier at the replay gate, so a recorded
// ?refresh=... / {"access": ...} replayed the owner's
// credential as the other identity in every carrier shape.
func TestLaneCC20261230BareRefreshAccessCarriersRefused(t *testing.T) {
	var hits atomic.Int64
	srv := reviewServer(t, &hits)
	e := fastEngine()
	fake := strings.Join([]string{"fake", "value", "cc"}, "-")
	for _, p := range []string{
		"/api/notes/1?refresh=" + fake,
		"/api/notes/1?access=" + fake,
		"/api/notes/1;refresh=" + fake,
		"/api/notes/1;access=" + fake,
	} {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob); err == nil {
			t.Errorf("carrier %s replayed, want refusal", p)
		}
	}
	for _, body := range []string{
		`{"refresh":"` + fake + `"}`,
		`{"access":"` + fake + `"}`,
		"refresh=" + fake,
		"access=" + fake,
		"refresh: " + fake,
		"<request><refresh>" + fake + "</refresh></request>",
		"<request><access>" + fake + "</access></request>",
		"--b\r\nContent-Disposition: form-data; name=\"refresh\"\r\n\r\n" + fake + "\r\n--b--\r\n",
	} {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET",
			URL: srv.URL + "/api/notes/1", RequestBody: body,
		}, bob); err == nil {
			t.Errorf("carrier body %q replayed, want refusal", body)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("carriers sent %d requests, want 0", hits.Load())
	}
	// Positive controls: compound benign names and ordinary
	// reads still replay (the gate names the bare fields
	// exactly, not every access/refresh compound).
	for _, p := range []string{
		"/api/notes/1?access_level=admin",
		"/api/notes/1?refresh_rate=60",
		"/api/notes/1?view=full",
	} {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob); err != nil {
			t.Errorf("benign read %s refused: %v", p, err)
		}
	}
	if _, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET",
		URL: srv.URL + "/api/notes/1", RequestBody: `{"note":"hello"}`,
	}, bob); err != nil {
		t.Errorf("benign body refused: %v", err)
	}
}
