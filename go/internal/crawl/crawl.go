// Package crawl is the identity engine, part 3: the per-identity
// crawl driver (Week 2).
//
// The recorder captures one identity's traffic and the session
// manager holds every identity's live session; this package joins
// them. Given a list of seed URLs, it visits each one as each
// identity (a plain GET, no body) and returns the recorded exchanges
// per identity, ready for the ownership map — the "per-identity
// crawl/record" step of the Week 2 plan.
//
// Every request runs through the recorder's scope check, so an
// out-of-scope seed URL is refused before any traffic is sent and
// aborts the crawl for that identity. A non-2xx status is recorded,
// not an error: a 401 from an expired session is data (the session
// manager's EnsureFresh exists for callers that want to retry after
// a refresh), and a 404 seed is the operator's mistake to see, not
// to hide. A transport error aborts the crawl for that identity.
//
// Sessions are never mixed: each identity gets its own Recorder
// bound to its own live Identity, and the returned exchanges carry
// that identity's label.
package crawl

import (
	"fmt"
	"net/http"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/session"
)

// Crawler visits seed URLs as each provisioned identity.
type Crawler struct {
	client  *http.Client
	scope   *scope.Scope
	manager *session.SessionManager
}

// NewCrawler returns a Crawler over the given session manager. A nil
// client gets the default direct (no-proxy) client.
func NewCrawler(client *http.Client, s *scope.Scope, manager *session.SessionManager) *Crawler {
	if client == nil {
		client = &http.Client{Transport: &http.Transport{Proxy: nil}}
	}
	return &Crawler{client: client, scope: s, manager: manager}
}

// Record visits every URL as label's live session and returns the
// recorded exchanges, in visit order. An unknown label or a label
// with no live session is an error, as is any transport or
// scope failure on a seed URL.
func (c *Crawler) Record(label string, urls []string) ([]models.Exchange, error) {
	id, ok := c.manager.Identity(label)
	if !ok {
		return nil, fmt.Errorf("no live session for identity '%s': log in first", label)
	}
	rec := recorder.NewRecorderWithClient(id, c.scope, c.client)
	for _, url := range urls {
		if _, err := rec.Request(http.MethodGet, url, nil, ""); err != nil {
			return nil, fmt.Errorf("identity '%s': %w", label, err)
		}
	}
	return rec.Exchanges(), nil
}

// RecordAll visits every URL as every logged-in identity, in label
// order, and returns the exchanges per label. The first failure
// stops the run and is returned; identities recorded before the
// failure stay in the returned map.
func (c *Crawler) RecordAll(urls []string) (map[string][]models.Exchange, error) {
	recorded := make(map[string][]models.Exchange, len(c.manager.Labels()))
	for _, label := range c.manager.Labels() {
		exchanges, err := c.Record(label, urls)
		if err != nil {
			return recorded, err
		}
		recorded[label] = exchanges
	}
	return recorded, nil
}
