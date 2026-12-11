package signals

import (
	"fmt"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// syntheticExchanges builds n deterministic exchanges
// across two identities and a spread of endpoint
// families, with JSON bodies carrying IDs and fields —
// the shape a large recording takes, without any lab
// data. Used by the stress test and the 10k benchmark.
func syntheticExchanges(n int) []models.Exchange {
	exchanges := make([]models.Exchange, 0, n)
	for i := 0; i < n; i++ {
		identity := "alice"
		if i%2 == 1 {
			identity = "bob"
		}
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: identity,
			Method:        "GET",
			URL: fmt.Sprintf("http://127.0.0.1:4000/api/family%d/items/%d",
				i%25, i),
			Status: 200,
			ResponseBody: fmt.Sprintf(
				`{"id":%d,"owner_id":%d,"title":"item %d","items":[{"id":%d},{"id":%d}]}`,
				i, i%2, i, i+1, i+2),
		})
	}
	return exchanges
}

// TestCollectLargeInputStress (wave 7): the roll-up
// over 10,000 synthetic exchanges must complete well
// inside a generous bound. The bound exists to catch
// quadratic blowups (a per-exchange scan over all
// previous exchanges would take minutes at this size),
// not to assert a performance figure — timing is
// machine-local and the observed value is logged, not
// pinned. See docs/benchmarks.md.
func TestCollectLargeInputStress(t *testing.T) {
	exchanges := syntheticExchanges(10000)
	start := time.Now()
	got := Collect(exchanges, nil)
	elapsed := time.Since(start)
	t.Logf("Collect over 10000 exchanges: %v (%.3f ms/exchange), %d signals",
		elapsed, float64(elapsed.Microseconds())/1000.0/10000.0, len(got))
	if elapsed > 30*time.Second {
		t.Fatalf("Collect over 10000 exchanges took %v, over the 30s stress bound (quadratic blowup?)", elapsed)
	}
	// Deterministic at scale: a second run agrees.
	again := Collect(exchanges, nil)
	if len(again) != len(got) {
		t.Fatalf("signal count drifted at scale: %d vs %d", len(got), len(again))
	}
	for i := range got {
		if again[i] != got[i] {
			t.Fatalf("signal %d drifted at scale: %+v vs %+v", i, got[i], again[i])
		}
	}
}

// BenchmarkCollect10k profiles the roll-up at
// large-recording scale (see docs/benchmarks.md):
//
//	go test ./internal/signals/ -bench Collect10k -run '^$'
func BenchmarkCollect10k(b *testing.B) {
	exchanges := syntheticExchanges(10000)
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		_ = Collect(exchanges, nil)
	}
}
