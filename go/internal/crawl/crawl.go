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
	"sync"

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
	// refreshMu serialises 401 refreshes inside RecordParallel: two
	// workers expiring at once must not each burn a login, and the
	// retry must use the freshest session, not a stale one.
	refreshMu sync.Mutex
	// captureHeaders opts every recorder this crawler
	// creates into sanitised header capture (recorder
	// headers.go). Default off.
	captureHeaders bool
}

// SetHeaderCapture opts the crawl into header capture for
// every identity/worker recorder. Call before recording.
func (c *Crawler) SetHeaderCapture(on bool) { c.captureHeaders = on }

// newRecorder builds a recorder honouring the crawler's
// header-capture setting.
func (c *Crawler) newRecorder(id models.Identity) *recorder.Recorder {
	rec := recorder.NewRecorderWithClient(id, c.scope, c.client)
	rec.SetHeaderCapture(c.captureHeaders)
	return rec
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
	rec := c.newRecorder(id)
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
		rec = c.newRecorder(fresh)
		retry, err := rec.Request(http.MethodGet, url, nil, "")
		if err != nil {
			return nil, fmt.Errorf("identity '%s': %w", label, err)
		}
		recorded = append(recorded, retry)
	}
	return recorded, nil
}

// RecordParallel visits the seed URLs as label's live session
// with up to workers concurrent requests, and returns the recorded
// exchanges in seed order — the same order Record returns, so the
// ownership map sees identical input either way.
//
// Parallelism is the speed requirement made concrete: a crawl is
// mostly network wait, so N workers finish a seed list roughly N
// times faster until the target (or the loopback lab) saturates.
// workers <= 1 is exactly Record, sequential, so the default path
// is unchanged.
//
// Each worker owns its own Recorder bound to the same live
// identity: the identity's auth material is read-only once loaded,
// the HTTP client is safe for concurrent use, and a Recorder's
// exchange slice is never shared between workers. A 401 is handled
// like Record — refresh once and retry — but the refresh is
// serialised across workers, so two simultaneous expiries cost one
// login, not two, and the retry uses the fresh session. A retry's
// exchange sits directly after its 401 in the returned order, as
// in Record. A transport or scope failure aborts the crawl for
// this identity (nil exchanges, the error), matching Record.
func (c *Crawler) RecordParallel(label string, urls []string, workers int) ([]models.Exchange, error) {
	if workers <= 1 {
		return c.Record(label, urls)
	}
	id, ok := c.manager.Identity(label)
	if !ok {
		return nil, fmt.Errorf("no live session for identity '%s': log in first", label)
	}
	if workers > len(urls) {
		workers = len(urls)
	}
	type job struct{ index int }
	type outcome struct {
		index     int
		exchanges []models.Exchange
		err       error
	}
	jobs := make(chan job)
	results := make(chan outcome, len(urls))
	done := make(chan struct{})
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				case j, ok := <-jobs:
					if !ok {
						return
					}
					exchanges, err := c.recordOne(label, id, urls[j.index])
					select {
					case results <- outcome{index: j.index, exchanges: exchanges, err: err}:
					// Unreachable by design: the results
					// channel is buffered to the full job
					// count, so a send can never block and
					// this case can never fire. Kept as a
					// defensive return, not faked with a
					// test.
					case <-done:
						return
					}
				}
			}
		}()
	}
	go func() {
		for i := range urls {
			select {
			case jobs <- job{index: i}:
			case <-done:
				close(jobs)
				return
			}
		}
		close(jobs)
	}()
	collected := make([][]models.Exchange, len(urls))
	var firstErr error
	received := 0
	for received < len(urls) {
		r := <-results
		received++
		if r.err != nil && firstErr == nil {
			firstErr = r.err
			close(done)
			break
		}
		collected[r.index] = r.exchanges
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	ordered := make([]models.Exchange, 0, len(urls)*2)
	for _, exchanges := range collected {
		ordered = append(ordered, exchanges...)
	}
	return ordered, nil
}

// recordOne visits a single seed URL as identity id and returns the
// recorded exchange(s): one normally, two when a 401 triggers a
// refresh and retry. A transport or scope failure is an error.
func (c *Crawler) recordOne(label string, id models.Identity, url string) ([]models.Exchange, error) {
	rec := c.newRecorder(id)
	ex, err := rec.Request(http.MethodGet, url, nil, "")
	if err != nil {
		return nil, fmt.Errorf("identity '%s': %w", label, err)
	}
	if ex.Status != http.StatusUnauthorized {
		return []models.Exchange{ex}, nil
	}
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	fresh, err := c.manager.Refresh(label)
	if err != nil {
		return nil, fmt.Errorf("identity '%s': refresh failed: %w", label, err)
	}
	rec = c.newRecorder(fresh)
	retry, err := rec.Request(http.MethodGet, url, nil, "")
	if err != nil {
		return nil, fmt.Errorf("identity '%s': %w", label, err)
	}
	return []models.Exchange{ex, retry}, nil
}

// RecordAllParallel is RecordAll with the per-identity crawl
// parallelised: each identity still runs on its own goroutine, and
// within an identity up to workers requests run concurrently (see
// RecordParallel). workers <= 1 is exactly RecordAll.
func (c *Crawler) RecordAllParallel(urls []string, workers int) (map[string][]models.Exchange, error) {
	if workers <= 1 {
		return c.RecordAll(urls)
	}
	labels := c.manager.Labels()
	type result struct {
		label     string
		exchanges []models.Exchange
		err       error
	}
	done := make(chan result, len(labels))
	for _, label := range labels {
		go func(label string) {
			exchanges, err := c.RecordParallel(label, urls, workers)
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
