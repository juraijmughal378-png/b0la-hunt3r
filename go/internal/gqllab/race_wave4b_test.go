package gqllab

// Wave 4B (2026-12-22): race-detector coverage. Server
// claims "safe for concurrent use": concurrent reads,
// search, update/delete mutations, Replant, and request
// -counter polling during traffic must not race, and the
// per-field counter must count every executed field.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func wave4BPost(url, auth, body string) (int, string, error) {
	req, err := http.NewRequest(http.MethodPost, url+"/graphql", strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", auth)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw), err
}

func wave4BEnvelope(query string, vars map[string]any) string {
	raw, _ := json.Marshal(map[string]any{"query": query, "variables": vars})
	return string(raw)
}

func TestWave4BLabConcurrentMixedTraffic(t *testing.T) {
	srv, ts := labServer(t, Vulnerable)
	nodeBody := wave4BEnvelope(qNode, map[string]any{"id": GlobalID("1")})
	updateBody := wave4BEnvelope(mUpdate, map[string]any{
		"input": map[string]any{"id": GlobalID("1"), "body": "wave4b concurrent update"},
	})
	deleteBody := wave4BEnvelope(mDelete, map[string]any{"id": GlobalID("3")})

	const workers, iters = 8, 30
	errs := make(chan error, workers*iters*2)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				code, _, err := wave4BPost(ts.URL, bobAuth, nodeBody)
				if err != nil || code != http.StatusOK {
					errs <- fmt.Errorf("node code=%d err=%v", code, err)
				}
				switch (w + i) % 3 {
				case 0:
					_, _, _ = wave4BPost(ts.URL, bobAuth, searchBody("private"))
				case 1:
					_, _, _ = wave4BPost(ts.URL, bobAuth, updateBody)
				case 2:
					_, _, _ = wave4BPost(ts.URL, bobAuth, deleteBody)
				}
			}
		}(w)
	}
	// Replant + counter polling while traffic is live.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			srv.Replant()
			// Polling the counter during live traffic
			// goes through the locked accessor; reading
			// srv.Requests here raced the handler's
			// increment (wave 4B, pre-fix failure).
			_ = srv.RequestCount("node")
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if got, want := srv.RequestCount("node"), workers*iters; got != want {
		t.Fatalf("node requests=%d, want %d", got, want)
	}
}
