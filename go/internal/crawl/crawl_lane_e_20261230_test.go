package crawl

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// 2026-12-30 lane E: NewCrawler cloned a supplied
// transport but kept its preset Proxy (replay drops it),
// so authenticated crawl traffic could route through a
// proxy outside the allowlist; and the seed/redirect
// gates inherit the replay carrier fixes — an access_key
// seed and a persistedQuery seed/redirect were visited
// as the crawling identity.
func TestLaneE20261230ProxyAndCarrierSeeds(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	var proxyHits, noteHits atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		fmt.Fprint(w, `{"via":"proxy"}`)
	}))
	defer proxy.Close()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start-note":
			http.Redirect(w, r, "/api/notes/1", http.StatusFound)
			return
		case "/start-persisted":
			http.Redirect(w, r, "/graphql?persistedQuery=fakevalue30", http.StatusFound)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/notes/") {
			noteHits.Add(1)
		}
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer app.Close()
	m := testManager(t, login.URL+"/login")

	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := NewCrawler(&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}},
		scope.NewScope("127.0.0.1"), m)
	if _, err := c.Record("alice", []string{app.URL + "/api/notes/1"}); err != nil {
		t.Fatalf("Record via preset-proxy crawler: %v", err)
	}
	if proxyHits.Load() != 0 {
		t.Errorf("preset proxy received %d crawl requests, want 0 (direct only)", proxyHits.Load())
	}
	if tr, ok := c.client.Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Errorf("crawler transport = %T proxy set=%v, want cloned direct transport",
			c.client.Transport, ok && tr.Proxy != nil)
	}

	c2 := NewCrawler(nil, scope.NewScope("127.0.0.1"), m)
	for _, start := range []string{"/start-persisted"} {
		ex, err := c2.Record("alice", []string{app.URL + start})
		if err != nil {
			t.Fatalf("Record %s: %v", start, err)
		}
		if len(ex) != 1 || ex[0].Status != http.StatusFound {
			t.Errorf("%s exchanges = %+v, want one unfollowed 302", start, ex)
		}
	}
	// Positive control: an ordinary redirect still follows.
	ex, err := c2.Record("alice", []string{app.URL + "/start-note"})
	if err != nil {
		t.Fatalf("Record /start-note: %v", err)
	}
	if len(ex) != 1 || ex[0].Status != http.StatusOK {
		t.Errorf("benign redirect exchanges = %+v, want one followed 200", ex)
	}
	// Seed spellings sharing the replay gates.
	fake := strings.Join([]string{"fake", "value", "30"}, "-")
	for _, seed := range []string{
		app.URL + "/api/notes/1?access_key=" + fake,
		app.URL + "/graphql?persistedQuery=" + fake,
	} {
		if _, err := c2.Record("alice", []string{seed}); err == nil {
			t.Errorf("carrier seed %s crawled, want refusal", seed)
		}
	}
	if _, err := c2.Record("alice", []string{app.URL + "/api/notes/1?monkey=banana"}); err != nil {
		t.Errorf("benign seed refused: %v", err)
	}
}
