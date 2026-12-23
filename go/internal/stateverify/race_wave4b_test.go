package stateverify

// Wave 4B (2026-12-22): race-detector coverage.
// DeleteLab claims "safe for concurrent use": concurrent
// plants, owner reads, cross-account deletes (strip mode
// mutates the stored object) and counter polling must
// not race. Concurrent RunDeleteLab harnesses (each with
// its own lab, sharing oracle/replay code) must keep
// their deterministic verdicts.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

func wave4BDo(client *http.Client, method, url, user, body string) (int, error) {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		return 0, err
	}
	if user != "" {
		req.Header.Set("Authorization", "Bearer "+user)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, err
}

func TestWave4BDeleteLabConcurrentUse(t *testing.T) {
	// Strip mode: a cross-account DELETE mutates the
	// stored object's body in place — the sharpest
	// concurrent-mutation shape the lab has.
	lab, err := NewDeleteLab(DeleteLabPartialStrip)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(lab.Handler())
	defer ts.Close()
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}

	const planters, perPlanter = 4, 60
	const total = planters * perPlanter
	errs := make(chan error, total*3)
	var wg sync.WaitGroup

	// Planters: owner creates objects (ids obj-1..obj-N).
	for p := 0; p < planters; p++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perPlanter; i++ {
				code, err := wave4BDo(client, http.MethodPost, ts.URL+"/objects",
					DeleteLabOwnerLabel, `{"body":"wave4b canary body"}`)
				if err != nil || code != http.StatusCreated {
					errs <- fmt.Errorf("plant code=%d err=%v", code, err)
				}
			}
		}()
	}
	// Attackers sweep the predictable id space with
	// cross-account deletes while planting is in flight.
	for a := 0; a < 2; a++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for sweep := 0; sweep < 3; sweep++ {
				for id := 1; id <= total; id++ {
					_, _ = wave4BDo(client, http.MethodDelete,
						fmt.Sprintf("%s/objects/obj-%d", ts.URL, id),
						DeleteLabAttackerLabel, "")
				}
			}
		}()
	}
	// Owner reads + counter polling concurrently.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for id := 1; id <= total; id++ {
			_, _ = wave4BDo(client, http.MethodGet,
				fmt.Sprintf("%s/objects/obj-%d", ts.URL, id),
				DeleteLabOwnerLabel, "")
			_ = lab.Remaining()
			_ = lab.CrossDeleteAttempts()
			_ = lab.Mode()
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	// Strip deletes never remove: every planted object
	// is still held, and cross attempts were counted.
	if got := lab.Remaining(); got != total {
		t.Fatalf("Remaining=%d, want %d", got, total)
	}
	if lab.CrossDeleteAttempts() == 0 {
		t.Fatal("no cross-delete attempts counted")
	}
}

func TestWave4BRunDeleteLabConcurrent(t *testing.T) {
	modes := []struct {
		mode    DeleteLabMode
		verdict oracle.Verdict
	}{
		{DeleteLabVulnerable, oracle.Confirmed},
		{DeleteLabDefended, oracle.NotConfirmed},
		{DeleteLabPartialStrip, oracle.Inconclusive},
		{DeleteLabShared, oracle.Inconclusive},
	}
	errs := make(chan error, len(modes)*2)
	var wg sync.WaitGroup
	for _, tc := range modes {
		for rep := 0; rep < 2; rep++ {
			wg.Add(1)
			go func(mode DeleteLabMode, want oracle.Verdict) {
				defer wg.Done()
				res, err := RunDeleteLab(context.Background(), mode)
				if err != nil {
					errs <- fmt.Errorf("%s: %w", mode, err)
					return
				}
				if res.Decision.Verdict != want {
					errs <- fmt.Errorf("%s verdict=%s, want %s", mode, res.Decision.Verdict, want)
				}
				if res.ObjectsRemaining != 0 {
					errs <- fmt.Errorf("%s left %d objects", mode, res.ObjectsRemaining)
				}
			}(tc.mode, tc.verdict)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
