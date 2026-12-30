package crawl

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// 2026-12-30 lane CC (wave 11, second pass): a seed carrying
// the bare refresh/access credential pair was visited as the
// crawling identity (the shared replay gate named neither),
// so the seed's credential decided whose data returned.
func TestLaneCC20261230BareRefreshAccessSeedsRefused(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer app.Close()
	m := testManager(t, login.URL+"/login")
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"), m)
	fake := strings.Join([]string{"fake", "value", "cc"}, "-")
	for _, seed := range []string{
		app.URL + "/api/notes/1?refresh=" + fake,
		app.URL + "/api/notes/1?access=" + fake,
	} {
		if _, err := c.Record("alice", []string{seed}); err == nil {
			t.Errorf("carrier seed %s crawled, want refusal", seed)
		}
	}
	// Positive control: an ordinary seed still crawls.
	if _, err := c.Record("alice", []string{app.URL + "/api/notes/1?view=full"}); err != nil {
		t.Errorf("benign seed refused: %v", err)
	}
}
