package enumeration

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 34 (2026-12-17): ports separate
// origins, two-host output is deterministic, control
// segments and percent-encoded hosts are handled, and
// camelCase / signed query IDs walk.

func wave34Walk(identity, urlFmt string, ids ...int) []models.Exchange {
	out := []models.Exchange{}
	for _, id := range ids {
		out = append(out, ex(identity, fmt.Sprintf(urlFmt, id), 200))
	}
	return out
}

func TestWave34PortSeparation(t *testing.T) {
	exchanges := wave34Walk("alice", "http://a.example.test:8080/api/users/%d", 1, 2, 3)
	exchanges = append(exchanges,
		wave34Walk("alice", "http://a.example.test/api/users/%d", 4, 5, 6)...)
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("cross-port merge fabricated a walk: %+v", entries)
	}
	// The default port spelled out is the same origin.
	exchanges = wave34Walk("alice", "http://a.example.test:80/api/users/%d", 1, 2, 3)
	exchanges = append(exchanges,
		wave34Walk("alice", "http://a.example.test/api/users/%d", 4, 5)...)
	if e := only(t, Analyze(exchanges)); e.Verdict != VerdictWalk || e.DistinctIDs != 5 {
		t.Fatalf("default-port spellings split: %+v", e)
	}
	exchanges = wave34Walk("alice", "https://a.example.test:443/api/users/%d", 1, 2, 3)
	exchanges = append(exchanges,
		wave34Walk("alice", "https://a.example.test/api/users/%d", 4, 5)...)
	if e := only(t, Analyze(exchanges)); e.Verdict != VerdictWalk {
		t.Fatalf("https default-port spellings split: %+v", e)
	}
}

func TestWave34DeterministicTwoHosts(t *testing.T) {
	a := wave34Walk("alice", "http://a.example.test/api/users/%d", 1, 2, 3, 4, 5)
	b := wave34Walk("alice", "http://b.example.test/api/users/%d", 1, 2, 3, 4, 5, 6)
	first := Analyze(append(append([]models.Exchange{}, a...), b...))
	if len(first) != 2 || first[0].Hits != 5 || first[1].Hits != 6 {
		t.Fatalf("two-host order: %+v", first)
	}
	for i := 0; i < 20; i++ {
		got := Analyze(append(append([]models.Exchange{}, b...), a...))
		if !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d reorder changed output:\n%+v\n%+v", i, got, first)
		}
	}
}

func TestWave34FamilyControlAndPercentHost(t *testing.T) {
	e := only(t, Analyze(wave34Walk("alice",
		"http://lab/api/%%0Afake/users/%d", 1, 2, 3, 4, 5)))
	if strings.ContainsAny(e.Family+e.Detail(), "\n\r") {
		t.Fatalf("control reached family/detail: %q", e.Family)
	}
	// Browsers percent-decode the host before resolving.
	e = only(t, Analyze(wave34Walk("alice",
		"http://%%31%%32%%37.0.0.1/api/users/%d", 1, 2, 3, 4, 5)))
	if e.Verdict != VerdictWalk || e.DistinctIDs != 5 {
		t.Fatalf("percent-host walk missed: %+v", e)
	}
	// Zero-width padding must not split one identity.
	exchanges := wave34Walk("alice\u200b", "http://lab/api/users/%d", 1, 2, 3)
	exchanges = append(exchanges,
		wave34Walk("alice", "http://lab/api/users/%d", 4, 5, 6)...)
	if e := only(t, Analyze(exchanges)); e.Identity != "alice" || e.DistinctIDs != 6 {
		t.Fatalf("zero-width split identity: %+v", e)
	}
}

func TestWave34QueryIDSpellings(t *testing.T) {
	for _, format := range []string{
		"http://lab/api/users?userId=%d",
		"http://lab/api/users?objectId=%d",
		"http://lab/api/users?id=%%2B%d",
		"http://lab/api/users/%%2B%d",
	} {
		entries := Analyze(wave34Walk("alice", format, 1, 2, 3, 4, 5))
		if len(entries) != 1 || entries[0].Verdict != VerdictWalk {
			t.Errorf("%s walk missed: %+v", format, entries)
		}
	}
}

func TestWave34BoundariesHuge(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil: %+v", got)
	}
	// IDs past int64 are not judged, and never crash.
	exchanges := []models.Exchange{}
	for i := 0; i < 6; i++ {
		exchanges = append(exchanges, ex("alice",
			fmt.Sprintf("http://lab/api/users/9999999999999999999%d", i), 200))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("overflow IDs judged: %+v", entries)
	}
	// MaxInt64 -> MinInt64 is not a +1 step (no wrap).
	exchanges = []models.Exchange{}
	for _, id := range []string{
		"9223372036854775804", "9223372036854775805",
		"9223372036854775806", "9223372036854775807",
		"-9223372036854775808",
	} {
		exchanges = append(exchanges,
			ex("alice", "http://lab/api/users/"+id, 200))
	}
	e := only(t, Analyze(exchanges))
	if e.MonotonicSteps != 3 || e.LongestRun != 4 {
		t.Fatalf("int64 wrap counted as step: %+v", e)
	}
	// Huge repetition counts exactly.
	exchanges = wave34Walk("alice", "http://lab/api/users/%d", 1, 2, 3, 4, 5)
	big := make([]models.Exchange, 0, 5000)
	for i := 0; i < 1000; i++ {
		big = append(big, exchanges...)
	}
	if e := only(t, Analyze(big)); e.Hits != 5000 || e.DistinctIDs != 5 {
		t.Fatalf("huge repetition: %+v", e)
	}
}
