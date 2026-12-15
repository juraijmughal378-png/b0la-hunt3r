// External test package: oracle imports replay, so the
// SnapshotFrom coverage below cannot live in package
// replay itself without an import cycle.
package replay_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

const (
	headerETag         = `"note-1-v3"`
	headerLastModified = "Tue, 15 Dec 2026 10:00:00 GMT"
	headerContentType  = "application/json; charset=utf-8"
	headerCookieSecret = "cookie-secret-fixture-value"
	headerAPIKeySecret = "api-key-secret-fixture-value"
	headerMarker       = "fixture-marker-value"
)

// headerLabServer answers with the allowlisted response
// headers plus auth-shaped ones (Set-Cookie, X-Api-Key)
// whose values must never be captured. /no-etag omits
// the ETag entirely.
func headerLabServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/notes/1", func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("ETag", headerETag)
		h.Set("Last-Modified", headerLastModified)
		h.Set("Content-Type", headerContentType)
		h.Set("Set-Cookie", "session="+headerCookieSecret+"; HttpOnly; Path=/")
		h.Set("X-Api-Key", headerAPIKeySecret)
		fmt.Fprintf(w, `{"id":"note-1","owner":"alice","body":"%s"}`, headerMarker)
	})
	mux.HandleFunc("/no-etag/notes/1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", headerContentType)
		fmt.Fprintf(w, `{"id":"note-1","owner":"alice","body":"%s"}`, headerMarker)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func replayAsBob(t *testing.T, url string) replay.Result {
	t.Helper()
	engine := replay.NewEngine(replay.Options{MinInterval: -1})
	recorded := models.Exchange{IdentityLabel: "alice", Method: "GET", URL: url, Status: 200}
	bob := models.Identity{Label: "bob",
		AuthHeaders: map[string]string{"Authorization": "Bearer bob-token"}}
	res, err := engine.Replay(context.Background(), recorded, bob)
	if err != nil {
		t.Fatal(err)
	}
	if res.TransportErr != "" || res.Exchange.Status != http.StatusOK {
		t.Fatalf("replay failed: status %d transport %q", res.Exchange.Status, res.TransportErr)
	}
	return res
}

// Only the allowlisted response headers (ETag,
// Last-Modified, Content-Type) are captured into the
// exchange, with their values; Set-Cookie and other
// auth-shaped headers never enter it, and the trace
// shows them redacted, never with their values.
func TestReplayCapturesAllowlistedResponseHeaders(t *testing.T) {
	srv := headerLabServer(t)
	res := replayAsBob(t, srv.URL+"/notes/1")

	got := map[string]models.HeaderRecord{}
	for _, h := range res.Exchange.ResponseHeaders {
		if _, dup := got[h.Name]; dup {
			t.Fatalf("duplicate captured header %q in %+v", h.Name, res.Exchange.ResponseHeaders)
		}
		got[h.Name] = h
	}
	want := map[string]string{
		"ETag":          headerETag,
		"Last-Modified": headerLastModified,
		"Content-Type":  headerContentType,
	}
	if len(got) != len(want) {
		t.Fatalf("captured %d response headers, want exactly the %d allowlisted: %+v",
			len(got), len(want), res.Exchange.ResponseHeaders)
	}
	for name, value := range want {
		h, ok := got[name]
		if !ok {
			t.Errorf("allowlisted header %q not captured: %+v", name, res.Exchange.ResponseHeaders)
			continue
		}
		if !h.Present || h.Value != value {
			t.Errorf("header %q = %+v, want present with value %q", name, h, value)
		}
	}
	for _, h := range res.Exchange.ResponseHeaders {
		if strings.EqualFold(h.Name, "Set-Cookie") || strings.EqualFold(h.Name, "X-Api-Key") {
			t.Errorf("non-allowlisted header captured: %+v", h)
		}
		if strings.Contains(h.Value, headerCookieSecret) ||
			strings.Contains(h.Value, headerAPIKeySecret) {
			t.Errorf("auth-shaped header value captured: %+v", h)
		}
	}
	if res.Trace.ResponseHeaders["Set-Cookie"] != "<redacted>" {
		t.Errorf("trace Set-Cookie = %q, want <redacted>", res.Trace.ResponseHeaders["Set-Cookie"])
	}
	for name, value := range res.Trace.ResponseHeaders {
		if strings.Contains(value, headerCookieSecret) ||
			strings.Contains(value, headerAPIKeySecret) {
			t.Errorf("trace header %q leaks its secret value: %q", name, value)
		}
	}
}

// The oracle's state snapshot picks the ETag up from a
// replay result's captured headers, so write/delete
// state verification can compare versions across reads.
func TestSnapshotFromPicksUpETagFromReplayResult(t *testing.T) {
	srv := headerLabServer(t)
	res := replayAsBob(t, srv.URL+"/notes/1")

	snap := oracle.SnapshotFrom(res, headerMarker)
	if snap.ETag != headerETag {
		t.Fatalf("snapshot ETag = %q, want %q (captured headers %+v)",
			snap.ETag, headerETag, res.Exchange.ResponseHeaders)
	}
	if !snap.Exists || snap.Status != http.StatusOK || !snap.MarkerPresent {
		t.Fatalf("snapshot wrong: %+v", snap)
	}
}

// Without an ETag on the wire, nothing is invented: no
// ETag record is captured and the snapshot ETag stays
// empty.
func TestReplayWithoutETagLeavesSnapshotETagEmpty(t *testing.T) {
	srv := headerLabServer(t)
	res := replayAsBob(t, srv.URL+"/no-etag/notes/1")

	for _, h := range res.Exchange.ResponseHeaders {
		if strings.EqualFold(h.Name, "ETag") {
			t.Fatalf("ETag captured where none was sent: %+v", h)
		}
	}
	if snap := oracle.SnapshotFrom(res, headerMarker); snap.ETag != "" {
		t.Fatalf("snapshot ETag = %q, want empty", snap.ETag)
	}
}

// Recorded idempotency/request-id/conditional headers
// must never be replayed verbatim: they would make the
// server treat B's replay as A's duplicate.
func TestReplayStripsIdempotencyHeaders(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()
	engine := replay.NewEngine(replay.Options{MinInterval: -1})
	_, err := engine.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/notes/1",
		RequestHeaders: []models.HeaderRecord{
			{Name: "Idempotency-Key", Present: true, Value: "owner-key-123"},
			{Name: "X-Request-Id", Present: true, Value: "req-123"},
			{Name: "If-None-Match", Present: true, Value: `"v1"`},
			{Name: "Content-Type", Present: true, Value: "application/json"},
		},
	}, models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob-token"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Idempotency-Key", "X-Request-Id", "If-None-Match"} {
		if got.Get(name) != "" {
			t.Errorf("%s replayed verbatim: %q", name, got.Get(name))
		}
	}
	if got.Get("Content-Type") != "application/json" {
		t.Errorf("content-type should carry over, got %q", got.Get("Content-Type"))
	}
}
