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

// 2026-12-29 lane AR (third pass): the redirect guard judges
// the hop target through the replay carrier gates, which split
// pairs before decoding — a benign seed bouncing to
// /api/notes/1?x=1%26_method%3dDELETE was followed, so the
// plain-GET crawl executed the tunnel a decode-then-parse
// stack reads there. A fragment spelling is never sent and
// must stay followable.
func TestLaneAR20261229cRedirectEncodedSeparatorTunnelNotFollowed(t *testing.T) {
	var noteHits atomic.Int64
	login := loginServer(t)
	defer login.Close()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/api/notes/1?x=1%26_method%3dDELETE", http.StatusFound)
			return
		case "/start-fragment":
			http.Redirect(w, r, "/api/notes/1#?_method=DELETE", http.StatusFound)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/notes/") {
			noteHits.Add(1)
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
	if noteHits.Load() != 0 {
		t.Fatalf("encoded-separator redirect target received %d requests, want 0", noteHits.Load())
	}
	// Positive control: a fragment tunnel spelling is never
	// sent, so that hop still follows to the benign note.
	exchanges, err = c.Record("alice", []string{app.URL + "/start-fragment"})
	if err != nil {
		t.Fatalf("fragment Record: %v", err)
	}
	if len(exchanges) != 1 || exchanges[0].Status != http.StatusOK {
		t.Fatalf("fragment exchanges = %+v, want one followed 200", exchanges)
	}
	if noteHits.Load() != 1 {
		t.Fatalf("benign fragment hop sent %d note requests, want 1", noteHits.Load())
	}
}
