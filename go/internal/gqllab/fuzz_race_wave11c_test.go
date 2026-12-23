package gqllab

// Wave 11C (2026-12-22): short race/fuzz pass over the
// GraphQL lab. Existing targets fuzzed rootFieldOf and
// parseRootFields in isolation; the defended handler as
// a whole — arbitrary query/variables/envelope from a
// non-owner identity — had no fuzz target, and the
// wave-4B race test covered vulnerable-mode traffic
// only. The invariant here is the lab's core promise:
// in Defended mode no request shape from bob (or no
// identity) ever returns alice's canary marker, however
// the document is aliased, batched, fragmented or
// malformed. The marker is minted per run and unknown
// to the fuzzer, so a hit cannot be mere reflection.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func FuzzDefendedHandlerNeverLeaksAlice(f *testing.F) {
	f.Add(qNode, `{"id":"`+GlobalID("1")+`"}`, 0, 0)
	f.Add(`query { searchDocuments(q: "private") { id body } }`, `{}`, 0, 0)
	f.Add(mDelete, `{"id":"`+GlobalID("1")+`"}`, 0, 0)
	f.Add(`query { a: node(id: "`+GlobalID("1")+`") { body } }`, `{}`, 1, 0)
	f.Add(`query { ...F } fragment F on Query { viewer { documents { body } } }`, `{}`, 0, 1)
	f.Add(`[{"query":"`+qNode+`","variables":{"id":"`+GlobalID("1")+`"}}]`, ``, 2, 0)
	f.Add(`query { __schema { types { name fields { name } } } }`, `{}`, 0, 0)
	srv, err := New(Defended)
	if err != nil {
		f.Fatal(err)
	}
	handler := srv.Handler()
	f.Fuzz(func(t *testing.T, query, vars string, shape, auth int) {
		if len(query) > 4096 || len(vars) > 4096 {
			return
		}
		var envelope string
		switch ((shape % 3) + 3) % 3 {
		case 0: // single envelope, fuzzed variables raw
			q, _ := json.Marshal(query)
			v := vars
			if strings.TrimSpace(v) == "" {
				v = "{}"
			}
			envelope = `{"query":` + string(q) + `,"variables":` + v + `}`
		case 1: // batch envelope, same document twice
			q, _ := json.Marshal(query)
			v := vars
			if strings.TrimSpace(v) == "" {
				v = "{}"
			}
			one := `{"query":` + string(q) + `,"variables":` + v + `}`
			envelope = "[" + one + "," + one + "]"
		default: // raw fuzzed body as the whole envelope
			envelope = query
		}
		req := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(envelope))
		if auth%2 == 0 {
			req.Header.Set("Authorization", bobAuth)
		} // else unauthenticated; never alice
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if strings.Contains(rec.Body.String(), srv.AliceMarker) {
			t.Fatalf("defended lab leaked alice marker: shape=%d auth=%d envelope=%q response=%q",
				shape, auth, envelope, rec.Body.String())
		}
	})
}

// TestWave11CMalformedEnvelopeRefusedNotHung pins the
// wave-11C fuzz find: a malformed batch element made
// dupKeysValue return without consuming input, and the
// array loop spun forever under s.mu. Malformed
// envelopes must 400 promptly, and the lab must stay
// responsive afterwards.
func TestWave11CMalformedEnvelopeRefusedNotHung(t *testing.T) {
	srv, err := New(Defended)
	if err != nil {
		t.Fatal(err)
	}
	handler := srv.Handler()
	malformed := []string{
		// Fuzz corpus 9ad6949d1ba698a3 shape.
		`[{"query":"q)Abx,y }}","variables":{},` +
			`{"query":"q)Abx,y }}","variables":{}}]`,
		`[{"query":"x","variables":{},]`,
		`[{"a":}]`,
		`[{"query":"x"},]`,
		`[1,2`,
		`{"query":}`,
		`{"query":"x","variables":{"id":}}`,
	}
	for _, body := range malformed {
		req := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(body))
		req.Header.Set("Authorization", bobAuth)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("malformed %q: status %d, want 400", body, rec.Code)
		}
		if strings.Contains(rec.Body.String(), srv.AliceMarker) {
			t.Errorf("malformed %q leaked marker", body)
		}
	}
	// Lab still responsive after the malformed batch:
	// the hang held s.mu, so this request never ran.
	req := httptest.NewRequest(http.MethodPost, "/graphql",
		strings.NewReader(wave4BEnvelope(qNode, map[string]any{"id": GlobalID("2")})))
	req.Header.Set("Authorization", bobAuth)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), srv.BobMarker) {
		t.Fatalf("lab unresponsive after malformed envelopes: %d %s", rec.Code, rec.Body.String())
	}
}

// TestWave11CDefendedConcurrentNoLeak is the race
// companion: defended-mode mixed traffic (cross-owner
// reads, search, delete/update attempts, introspection)
// plus Replant and counter polling must neither race
// nor leak, and the node counter must count exactly.
func TestWave11CDefendedConcurrentNoLeak(t *testing.T) {
	srv, ts := labServer(t, Defended)
	bodies := []string{
		wave4BEnvelope(qNode, map[string]any{"id": GlobalID("1")}),
		searchBody("private"),
		wave4BEnvelope(mDelete, map[string]any{"id": GlobalID("1")}),
		wave4BEnvelope(mUpdate, map[string]any{
			"input": map[string]any{"id": GlobalID("1"), "body": "wave11c overwrite attempt"},
		}),
		`{"query":"query { __schema { queryType { fields { name } } } }"}`,
	}
	const workers, iters = 8, 30
	errs := make(chan error, workers*iters)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				code, out, err := wave4BPost(ts.URL, bobAuth, bodies[(w+i)%len(bodies)])
				if err != nil || code != http.StatusOK {
					errs <- fmt.Errorf("code=%d err=%v", code, err)
					continue
				}
				if strings.Contains(out, srv.AliceMarker) {
					errs <- fmt.Errorf("defended concurrent leak via body %d", (w+i)%len(bodies))
				}
				// Parser purity under concurrency: shared
				// schema tables are read-only.
				if _, fields, _, _, _, _, err := parseRootFields(qNode, ""); err != nil || len(fields) != 1 {
					errs <- fmt.Errorf("parseRootFields drift: fields=%v err=%v", fields, err)
				}
				if got := rootFieldOf(qNode); got != "node" {
					errs <- fmt.Errorf("rootFieldOf drift: %q", got)
				}
			}
		}(w)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			srv.Replant()
			_ = srv.RequestCount("node")
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	// bodies[0] is the only node-field body; it runs
	// when (w+i)%5==0 across 8 workers x 30 iters.
	want := 0
	for w := 0; w < workers; w++ {
		for i := 0; i < iters; i++ {
			if (w+i)%len(bodies) == 0 {
				want++
			}
		}
	}
	if got := srv.RequestCount("node"); got != want {
		t.Fatalf("node requests=%d, want %d", got, want)
	}
}
