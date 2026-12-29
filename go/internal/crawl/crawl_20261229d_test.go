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

// 2026-12-29 lane BJ (fourth pass): a benign seed bouncing
// to /api/notes/1%3B_method=PUT was followed, so the
// plain-GET crawl executed the tunnel a decode-then-parse
// stack reads behind the encoded matrix introducer. A
// benign encoded introducer must stay followable.
func TestLaneBJ20261229dRedirectEncodedIntroducerTunnelNotFollowed(t *testing.T) {
	var noteHits atomic.Int64
	login := loginServer(t)
	defer login.Close()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/api/notes/1%3B_method=PUT", http.StatusFound)
			return
		case "/start-benign":
			http.Redirect(w, r, "/api/notes/1%3Bnote=hello", http.StatusFound)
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
		t.Fatalf("encoded-introducer redirect target received %d requests, want 0", noteHits.Load())
	}
	// Positive control: a benign encoded introducer still
	// follows to the note.
	exchanges, err = c.Record("alice", []string{app.URL + "/start-benign"})
	if err != nil {
		t.Fatalf("benign Record: %v", err)
	}
	if len(exchanges) != 1 || exchanges[0].Status != http.StatusOK {
		t.Fatalf("benign exchanges = %+v, want one followed 200", exchanges)
	}
	if noteHits.Load() != 1 {
		t.Fatalf("benign encoded-introducer hop sent %d note requests, want 1", noteHits.Load())
	}
}
