package signals

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Race sweep 2026-12-23: Collect switches to a worker
// pool at >=128 exchanges, so every module then reads
// the same exchanges/spec concurrently. The wave-4H
// concurrent test uses a 6-exchange fixture (sequential
// path) and the stress test is one Collect over a
// homogeneous fixture. This probe crosses both: a rich
// fixture replicated past the parallel threshold, with
// shared header slices and a spec, rolled up by several
// goroutines at once. Any module mutating its input (or
// unsynchronised package state) is race-detector bait;
// results must also stay identical and inputs intact.
func TestRaceSweepCollectParallelPathConcurrent(t *testing.T) {
	base := hardeningFixture()
	for i := range base {
		base[i].RequestHeaders = []models.HeaderRecord{
			{Name: "Accept", Present: true, Value: "application/json"},
			{Name: "X-Trace", Present: true, Value: "t-1"},
		}
		base[i].ResponseHeaders = []models.HeaderRecord{
			{Name: "Content-Type", Present: true, Value: "application/json"},
			{Name: "Set-Cookie", Present: true},
			{Name: "Access-Control-Allow-Origin", Present: true, Value: "*"},
		}
	}
	exchanges := make([]models.Exchange, 0, 300)
	for round := 0; len(exchanges) < 300; round++ {
		for _, e := range base {
			e.URL = fmt.Sprintf("%s?round=%d", e.URL, round)
			exchanges = append(exchanges, e)
		}
	}
	spec := map[string]any{"paths": map[string]any{
		"/api/profile":     map[string]any{"get": map[string]any{"responses": map[string]any{"200": map[string]any{}}}},
		"/api/admin/users": map[string]any{"get": map[string]any{"responses": map[string]any{"200": map[string]any{}}}},
	}}
	beforeEx, err := json.Marshal(exchanges)
	if err != nil {
		t.Fatal(err)
	}
	beforeSpec, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	want := Collect(exchanges, spec)
	if len(want) == 0 {
		t.Fatal("fixture produced no signals; probe would be vacuous")
	}
	var wg sync.WaitGroup
	errs := make(chan string, 4)
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2; i++ {
				if got := Collect(exchanges, spec); !reflect.DeepEqual(got, want) {
					errs <- "concurrent parallel-path Collect differs"
					return
				}
				_ = Summary(want)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
	afterEx, _ := json.Marshal(exchanges)
	afterSpec, _ := json.Marshal(spec)
	if string(beforeEx) != string(afterEx) {
		t.Fatal("Collect mutated the exchanges")
	}
	if string(beforeSpec) != string(afterSpec) {
		t.Fatal("Collect mutated the spec")
	}
}
