package replay

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane W (second pass): the carrier gates decoded
// percent-encoding exactly once, so a double-encoded spelling
// (%255fmethod, _method=%2544ELETE, %2564elete, api%255fkey)
// read as an inert name/value here while a stack that decodes
// twice (proxy + framework, the shape the credential scrubber
// already treats as the same name) honoured it as the tunnel /
// destructive action / credential it spells.
func TestLaneW20261229DoubleEncodedCarriersRefused(t *testing.T) {
	var hits atomic.Int64
	srv := reviewServer(t, &hits)
	e := fastEngine()
	fake := strings.Join([]string{"fake", "value", "29"}, "-")
	paths := []string{
		"/api/notes/1?%255fmethod=DELETE",
		"/api/notes/1?_method=%2544ELETE",
		"/api/notes/1?method%255foverride=DELETE",
		"/api/notes/1/%2564elete",
		"/api/notes/1?action=%2564elete",
		"/api/notes/1?api%255fkey=" + fake,
		"/graphql?%2571uery=mutation%7BdeleteNote%7D",
		"/graphql?query=%256dutation%7BdeleteNote%7D",
	}
	for _, p := range paths {
		_, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob)
		if err == nil {
			t.Errorf("double-encoded carrier %s replayed, want refusal", p)
		}
	}
	if _, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET",
		URL: srv.URL + "/api/notes/1", RequestBody: "%255fmethod=DELETE&id=1",
	}, bob); err == nil {
		t.Error("double-encoded tunnel body replayed, want refusal")
	}
	if hits.Load() != 0 {
		t.Fatalf("double-encoded carriers sent %d requests, want 0", hits.Load())
	}
	// Positive controls: double-encoded spellings of safe
	// things, and a benign parameter carrying an encoded
	// verb as data, still replay.
	for _, p := range []string{
		"/api/notes/1?%255fmethod=GET",
		"/api/notes/1?note=%2544ELETE",
		"/api/notes/1/%2564etails",
		"/graphql?query=%2571uery%257Bme%257D",
	} {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob); err != nil {
			t.Errorf("benign double-encoded read %s refused: %v", p, err)
		}
	}
}
