package replay

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AR (third pass): carrier gates split the
// query/form pair list on literal '&'/';'/'=' BEFORE decoding,
// so encoding the separators themselves hid a carrier behind a
// benign pair: ?x=1%26_method%3dDELETE reads as one inert pair
// here, while a stack that percent-decodes the whole query
// before parsing it (the decode-then-parse shape the
// double-encoded-name gate already assumes) sees
// x=1&_method=DELETE. Same for the GraphQL, destructive-action
// and credential carriers, and for a double-encoded separator.
func TestLaneAR20261229cEncodedSeparatorCarriersRefused(t *testing.T) {
	var hits atomic.Int64
	srv := reviewServer(t, &hits)
	e := fastEngine()
	fake := strings.Join([]string{"fake", "value", "29"}, "-")
	paths := []string{
		"/api/notes/1?x=1%26_method%3dDELETE",
		"/api/notes/1?x=1%2526_method%253dDELETE",
		"/api/notes/1?x%3d1%26_method%3dDELETE",
		"/api/notes/1;x=1%26_method%3dDELETE",
		"/api/notes/1?x=1%26action%3ddelete",
		"/api/notes/1?x=1%26api_key%3d" + fake,
		"/graphql?x=1%26query%3dmutation%7BdeleteNote%7D",
	}
	for _, p := range paths {
		_, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob)
		if err == nil {
			t.Errorf("encoded-separator carrier %s replayed, want refusal", p)
		}
	}
	if _, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET",
		URL: srv.URL + "/api/notes/1", RequestBody: "x=1%26_method%3dDELETE",
	}, bob); err == nil {
		t.Error("encoded-separator tunnel body replayed, want refusal")
	}
	if hits.Load() != 0 {
		t.Fatalf("encoded-separator carriers sent %d requests, want 0", hits.Load())
	}
	// Positive controls: an encoded separator carrying only
	// benign data, a tunnel spelling as a plain value, and a
	// fragment spelling (never sent) still replay.
	for _, p := range []string{
		"/api/notes/1?note=a%26b%3dc",
		"/api/notes/1?note=_method%3DDELETE",
		"/api/notes/1?x=1%26_method%3dGET",
		"/api/notes/1#?_method=DELETE",
		"/graphql?query=query%7Bme%7D",
	} {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob); err != nil {
			t.Errorf("benign encoded-separator read %s refused: %v", p, err)
		}
	}
}
