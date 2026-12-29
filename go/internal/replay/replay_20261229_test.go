package replay

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane B: mutation/actionlevel already treat
// method_override, http_method_override and the x-*-method-override
// parameter spellings (and a bare method=<write verb>) as method
// tunnels, but replay gated only _method — a recorded safe GET
// carrying any other spelling replayed as the other identity with
// no write opt-in, i.e. a write dressed as a read. The identity
// header gate likewise missed X-Original-HTTP-Method, which
// mutation lists as an override carrier.
func TestLaneB20261229TunnelCarrierSpellingsRefused(t *testing.T) {
	var hits atomic.Int64
	srv := reviewServer(t, &hits)
	e := fastEngine()
	paths := []string{
		"/api/notes/1?method_override=DELETE",
		"/api/notes/1?http_method_override=PUT",
		"/api/notes/1?x_http_method_override=DELETE",
		"/api/notes/1?x-method-override=PATCH",
		"/api/notes/1?method=DELETE",
		"/api/notes/1;method_override=DELETE",
		"/api/notes/1?method_override[]=DELETE",
	}
	for _, p := range paths {
		_, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob)
		if err == nil {
			t.Errorf("tunnel carrier %s replayed, want refusal", p)
		}
	}
	bodies := []string{
		"method_override=DELETE&id=1",
		`{"method_override":"DELETE","id":1}`,
		`{"http_method_override":"PUT","id":1}`,
		`{"method":"DELETE","id":1}`,
		"--b\r\nContent-Disposition: form-data; name=\"method_override\"\r\n\r\nDELETE\r\n--b--\r\n",
		"<request><method_override>DELETE</method_override></request>",
	}
	for _, body := range bodies {
		_, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET",
			URL: srv.URL + "/api/notes/1", RequestBody: body,
		}, bob)
		if err == nil {
			t.Errorf("tunnel body %q replayed, want refusal", body)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("tunnel carriers sent %d requests, want 0", hits.Load())
	}
	// Positive controls: safe spellings and a bare method naming
	// no HTTP write verb (JSON-RPC style) still replay.
	for _, p := range []string{
		"/api/notes/1?method_override=GET",
		"/api/notes/1?method=listNotes",
		"/api/notes/1?page=2",
	} {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob); err != nil {
			t.Errorf("benign read %s refused: %v", p, err)
		}
	}
	if _, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/api/notes/1",
		RequestBody: `{"method":"listNotes","id":1}`,
	}, bob); err != nil {
		t.Errorf("benign method body refused: %v", err)
	}
}

func TestLaneB20261229IdentityOverrideHeaderSpellingsRefused(t *testing.T) {
	var hits atomic.Int64
	srv := reviewServer(t, &hits)
	e := fastEngine()
	fake := strings.Join([]string{"fake", "value", "29"}, "-")
	for _, name := range []string{
		"X-Original-HTTP-Method", "x_original_http_method",
	} {
		as := models.Identity{Label: "bob", AuthHeaders: map[string]string{
			"Authorization": "Bearer " + fake,
			name:            "DELETE",
		}}
		_, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/api/notes/1",
		}, as)
		if err == nil {
			t.Errorf("identity override header %s replayed, want refusal", name)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("override identity headers sent %d requests, want 0", hits.Load())
	}
}
