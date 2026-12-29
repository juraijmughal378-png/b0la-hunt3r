package crawl

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// 2026-12-29 lane W (second pass): seed gating shares the
// replay carrier predicates, which decoded percent-encoding
// once — a double-encoded tunnel/destructive seed was visited
// as every identity by the plain-GET crawl.
func TestLaneW20261229DoubleEncodedSeedRefused(t *testing.T) {
	var hits atomic.Int64
	c, base := reviewCrawler(t, &hits)
	for _, seed := range []string{
		base + "/api/notes/1?%255fmethod=DELETE",
		base + "/api/notes/1?_method=%2544ELETE",
		base + "/api/notes/1/%2564elete",
	} {
		if _, err := c.Record("alice", []string{seed}); err == nil {
			t.Errorf("double-encoded seed %s crawled, want refusal", seed)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("double-encoded seeds sent %d requests, want 0", hits.Load())
	}
	if _, err := c.Record("alice", []string{base + "/api/notes/1?%255fmethod=GET"}); err != nil {
		t.Errorf("benign double-encoded seed refused: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("benign seed sent %d requests, want 1", hits.Load())
	}
}

// The seed gate judges the seed, not where it bounces: a
// benign seed answering 302 to a destructive-action path
// must be recorded as the 3xx, not followed into the write
// as the crawling identity.
func TestLaneW20261229SeedRedirectToWriteNotFollowed(t *testing.T) {
	var deleteHits atomic.Int64
	login := loginServer(t)
	defer login.Close()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/delete") {
			deleteHits.Add(1)
		}
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/api/notes/1/delete", http.StatusFound)
			return
		}
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	exchanges, err := c.Record("alice", []string{app.URL + "/start"})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if len(exchanges) != 1 || exchanges[0].Status != http.StatusFound {
		t.Fatalf("exchanges = %+v, want one unfollowed 302", exchanges)
	}
	if deleteHits.Load() != 0 {
		t.Fatalf("destructive redirect target received %d requests, want 0", deleteHits.Load())
	}
	// Positive control: an ordinary seed still crawls.
	if _, err := c.Record("alice", []string{app.URL + "/api/notes/1"}); err != nil {
		t.Errorf("benign seed refused: %v", err)
	}
}
