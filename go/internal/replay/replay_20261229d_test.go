package replay

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane BJ (fourth pass): the carrier gates split
// the path on literal ';'/'?' before decoding, so encoding
// the separator that INTRODUCES the matrix/query pair list
// hid the carrier entirely: /api/notes/1%3B_method=PUT and
// /api/notes/1%3F_method=PUT read as one inert segment
// here, while a decode-then-parse stack (the shape the
// encoded-separator gate already assumes) sees
// /api/notes/1;_method=PUT. Same for the GraphQL and
// credential carriers behind an encoded introducer, and
// for a double-encoded introducer. PUT/setRole keep the
// destructive-action word gate from masking the miss.
func TestLaneBJ20261229dEncodedIntroducerCarriersRefused(t *testing.T) {
	var hits atomic.Int64
	srv := reviewServer(t, &hits)
	e := fastEngine()
	fake := strings.Join([]string{"fake", "value", "29"}, "-")
	paths := []string{
		"/api/notes/1%3B_method=PUT",
		"/api/notes/1%3F_method=PUT",
		"/api/notes/1%26_method=PUT",
		"/api/notes/1%253B_method%253DPUT",
		"/api/notes%2F1%3B_method=PUT",
		"/graphql%3Fquery=mutation%7BsetRole%7D",
		"/graphql%3Bquery=mutation%7BsetRole%7D",
		"/api/notes/1%3Bapi_key=" + fake,
	}
	for _, p := range paths {
		_, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob)
		if err == nil {
			t.Errorf("encoded-introducer carrier %s replayed, want refusal", p)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("encoded-introducer carriers sent %d requests, want 0", hits.Load())
	}
	// Positive controls: an encoded introducer carrying
	// only benign data, a safe-verb tunnel, a benign
	// GraphQL read and a literal fragment spelling (never
	// sent) still replay.
	for _, p := range []string{
		"/api/notes/1%3Bnote=hello",
		"/api/notes/1%3Fnote=hello",
		"/api/notes/1%3B_method=GET",
		"/graphql%3Fquery=query%7Bme%7D",
		"/api/notes/1#;_method=PUT",
	} {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob); err != nil {
			t.Errorf("benign encoded-introducer read %s refused: %v", p, err)
		}
	}
}
