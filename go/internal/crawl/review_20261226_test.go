package crawl

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Review 2026-12-26: a crawl seed is a plain GET visit, so a
// seed carrying a method-override tunnel or a GraphQL
// mutation carrier must be refused before traffic — replay
// already gates both shapes, crawl gated neither, so a
// discovered link could turn the "safe" crawl into a write.

func reviewCrawler(t *testing.T, hits *atomic.Int64) (*Crawler, string) {
	t.Helper()
	login := loginServer(t)
	t.Cleanup(login.Close)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"ok":true}`)
	}))
	t.Cleanup(app.Close)
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"),
		testManager(t, login.URL+"/login"))
	return c, app.URL
}

func TestReview20261226SeedMethodTunnelRefused(t *testing.T) {
	var hits atomic.Int64
	c, base := reviewCrawler(t, &hits)
	seeds := []string{
		base + "/api/notes/1?_method=DELETE",
		base + "/api/notes/1?_method=GET&_method=DELETE",
		base + "/api/notes/1;_method=PUT",
		base + "/api/notes/1?%5fmethod=DELETE",
		base + "/api/notes/1?_method[]=PATCH",
		base + "/api/notes/1?_METHOD=delete",
	}
	for _, seed := range seeds {
		if _, err := c.Record("alice", []string{seed}); err == nil {
			t.Fatalf("seed %s crawled, want refusal", seed)
		}
		if _, err := c.RecordParallel("alice", []string{seed, base + "/ok"}, 2); err == nil {
			t.Fatalf("parallel seed %s crawled, want refusal", seed)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("tunnel seeds sent %d requests, want 0", hits.Load())
	}
	// Positive controls: a safe tunnel spelling and a
	// fragment-only carrier (never sent) still crawl.
	for _, seed := range []string{
		base + "/api/notes/1?_method=GET",
		base + "/api/notes/1#?_method=DELETE",
		base + "/api/notes/1?note=_method%3DDELETE",
	} {
		if _, err := c.Record("alice", []string{seed}); err != nil {
			t.Fatalf("benign seed %s refused: %v", seed, err)
		}
	}
	if hits.Load() != 3 {
		t.Fatalf("benign seeds sent %d requests, want 3", hits.Load())
	}
}

func TestReview20261226SeedGraphQLMutationCarrierRefused(t *testing.T) {
	var hits atomic.Int64
	c, base := reviewCrawler(t, &hits)
	q := func(doc string) string {
		return base + "/graphql?query=" + url.QueryEscape(doc)
	}
	seeds := []string{
		q("mutation { deleteNote(id: 1) }"),
		q("query { me }") + "&query=" + url.QueryEscape("mutation { deleteNote(id: 1) }"),
		base + "/graphql?mutation=" + url.QueryEscape("{ deleteNote(id: 1) }"),
		base + "/graphql?documentId=abc123",
		base + "/graphql?extensions=" + url.QueryEscape(`{"persistedQuery":{"version":1}}`),
		base + "/graphql;query=" + url.QueryEscape("mutation { deleteNote(id: 1) }"),
	}
	for _, seed := range seeds {
		if _, err := c.Record("alice", []string{seed}); err == nil {
			t.Fatalf("seed %s crawled, want refusal", seed)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("mutation-carrier seeds sent %d requests, want 0", hits.Load())
	}
	// Positive control: a plain GraphQL query seed crawls.
	if _, err := c.Record("alice", []string{q("{ me { id } }")}); err != nil {
		t.Fatalf("GraphQL query seed refused: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("query seed sent %d requests, want 1", hits.Load())
	}
}

func TestReview20261226WorkersCapped(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	var inFlight, maxInFlight atomic.Int64
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := inFlight.Add(1)
		for {
			m := maxInFlight.Load()
			if n <= m || maxInFlight.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		inFlight.Add(-1)
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer app.Close()
	c := NewCrawler(nil, scope.NewScope("127.0.0.1"),
		testManager(t, login.URL+"/login"))
	urls := make([]string, 200)
	for i := range urls {
		urls[i] = fmt.Sprintf("%s/api/%d", app.URL, i)
	}
	exchanges, err := c.RecordParallel("alice", urls, 500)
	if err != nil {
		t.Fatalf("RecordParallel: %v", err)
	}
	if len(exchanges) != 200 {
		t.Fatalf("exchanges = %d, want 200", len(exchanges))
	}
	if maxInFlight.Load() > 64 {
		t.Fatalf("max concurrent requests = %d, want <= 64", maxInFlight.Load())
	}
}

func TestReview20261226ClientTimeoutCapped(t *testing.T) {
	login := loginServer(t)
	defer login.Close()
	c := NewCrawler(&http.Client{Timeout: 24 * time.Hour},
		scope.NewScope("127.0.0.1"), testManager(t, login.URL+"/login"))
	if c.client.Timeout > 2*time.Minute {
		t.Fatalf("timeout = %v, want capped like the recorder", c.client.Timeout)
	}
}

func TestReview20261226SeedErrorQuotedSecretsRedacted(t *testing.T) {
	seed := "http://127.0.0.1/api/notes/1"
	for _, msg := range []string{
		"dial failed: 'server-token-SECRET-12345'",
		"dial failed: `server-token-SECRET-12345`",
	} {
		err := seedError("alice", seed, errors.New(msg))
		if strings.Contains(err.Error(), "server-token-SECRET-12345") {
			t.Fatalf("seed error leaked quoted secret: %v", err)
		}
	}
}
