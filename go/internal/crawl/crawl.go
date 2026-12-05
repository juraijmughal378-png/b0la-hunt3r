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
//
// A 401 mid-crawl means the session expired: the session is
// refreshed exactly once for that URL and the URL is retried with
// the fresh session. Both the 401 and the retry stay in the
// recording — the log is faithful about what was actually sent.
// A second 401 (the refresh did not fix it) is recorded as-is and
// the crawl moves on to the next URL; a failed refresh aborts the
// crawl for this identity.
func (c *Crawler) Record(label string, urls []string) ([]models.Exchange, error) {
	id, ok := c.manager.Identity(label)
	if !ok {
		return nil, fmt.Errorf("no live session for identity '%s': log in first", label)
	}
	rec := recorder.NewRecorderWithClient(id, c.scope, c.client)
	recorded := make([]models.Exchange, 0, len(urls))
	for _, url := range urls {
		ex, err := rec.Request(http.MethodGet, url, nil, "")
		if err != nil {
			return nil, fmt.Errorf("identity '%s': %w", label, err)
		}
		recorded = append(recorded, ex)
		if ex.Status != http.StatusUnauthorized {
			continue
		}
		fresh, err := c.manager.Refresh(label)
		if err != nil {
			return nil, fmt.Errorf("identity '%s': refresh failed: %w", label, err)
		}
		rec = recorder.NewRecorderWithClient(fresh, c.scope, c.client)
		retry, err := rec.Request(http.MethodGet, url, nil, "")
		if err != nil {
			return nil, fmt.Errorf("identity '%s': %w", label, err)
		}
		recorded = append(recorded, retry)
	}
	return recorded, nil
}

// RecordAll visits every URL as every logged-in identity and
// returns the exchanges per label. Identities run concurrently —
// one goroutine each, since their sessions and recorders are fully
// separate (speed is an official requirement since the 2026-12-05
// scope expansion); the requests within one identity stay
// sequential, because the recording order matters. The first
// failure in label order is returned; identities recorded before
// the failure stay in the returned map.
func (c *Crawler) RecordAll(urls []string) (map[string][]models.Exchange, error) {
	labels := c.manager.Labels()
	type result struct {
		label     string
		exchanges []models.Exchange
		err       error
	}
	done := make(chan result, len(labels))
	for _, label := range labels {
		go func(label string) {
			exchanges, err := c.Record(label, urls)
			done <- result{label: label, exchanges: exchanges, err: err}
		}(label)
	}
	recorded := make(map[string][]models.Exchange, len(labels))
	errs := make(map[string]error, len(labels))
	for range labels {
		r := <-done
		if r.err != nil {
			errs[r.label] = r.err
			continue
		}
		recorded[r.label] = r.exchanges
	}
	for _, label := range labels {
		if err, ok := errs[label]; ok {
			return recorded, err
		}
	}
	return recorded, nil
}
