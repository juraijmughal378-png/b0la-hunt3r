package replay

// Wave 4B (2026-12-22): race-detector coverage. Engine
// claims "safe for concurrent use; rate limiting is
// global": concurrent Replay/ReplayFresh from one
// engine, sharing one recorded exchange and one identity
// (maps included), must not race, must each send exactly
// once, and ReplayFresh cache-busters must stay unique.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave4BEngineConcurrentReplay(t *testing.T) {
	var hits atomic.Int32
	var mu sync.Mutex
	busters := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if b := r.URL.Query().Get("b0la_cache_buster"); b != "" {
			mu.Lock()
			busters[b]++
			mu.Unlock()
		}
		fmt.Fprint(w, `{"id":"note-1"}`)
	}))
	defer srv.Close()

	// A real (timer) throttle at a tiny interval, so the
	// reservation queue is exercised concurrently too.
	e := NewEngine(Options{MinInterval: time.Millisecond})
	recorded := models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/notes/1", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "application/json"},
		},
	}

	const workers, iters = 8, 25
	errs := make(chan error, workers*iters)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				var res Result
				var err error
				if (w+i)%2 == 0 {
					res, err = e.Replay(context.Background(), recorded, bob)
				} else {
					res, err = e.ReplayFresh(context.Background(), recorded, bob)
				}
				if err != nil {
					errs <- err
					continue
				}
				if res.Exchange.Status != 200 || res.AccessedAs != "bob" {
					errs <- fmt.Errorf("bad result: %+v", res.Exchange)
				}
				if err := e.CheckScope(recorded.URL); err != nil {
					errs <- err
				}
				_ = e.AllowsWrites()
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if got, want := hits.Load(), int32(workers*iters); got != want {
		t.Fatalf("hits=%d, want %d (exactly one send per replay)", got, want)
	}
	mu.Lock()
	defer mu.Unlock()
	for b, n := range busters {
		if n != 1 {
			t.Fatalf("cache-buster %q reused %d times", b, n)
		}
	}
	if len(busters) == 0 {
		t.Fatal("no ReplayFresh busters observed")
	}
}
