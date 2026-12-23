package signals

import (
	"os"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
)

// BenchmarkCollectCrAPI profiles the unified roll-up over
// the saved crAPI lab recordings (36 exchanges in the
// current saved pair, 18 + 18; count varies by recording). The
// recordings are gitignored and stay local, so the
// benchmark skips on a fresh clone without them. Speed is
// an official requirement (2026-12-05); profile with:
//
//	go test ./internal/signals/ -bench CollectCrAPI \
//	    -cpuprofile cpu.out -run '^$'
//	go tool pprof -top cpu.out
func BenchmarkCollectCrAPI(b *testing.B) {
	paths := []string{
		"../../../labs/recordings/crapi-alice.har.json",
		"../../../labs/recordings/crapi-bob.har.json",
	}
	var exchanges []models.Exchange
	for _, path := range paths {
		if _, err := os.Stat(path); err != nil {
			b.Skipf("lab recording %s not present", path)
		}
		loaded, err := recorder.LoadExchanges(path)
		if err != nil {
			b.Fatal(err)
		}
		exchanges = append(exchanges, loaded...)
	}
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if got := Collect(exchanges, nil); len(got) == 0 {
			b.Fatal("no signals")
		}
	}
}
