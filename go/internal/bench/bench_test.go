package bench

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// fixture is a small fixed recording set: an open admin
// route for alice and a quiet document read for bob. The
// roll-up over it is deterministic; tests assert counts
// against a direct Collect-equivalent expectation via Run
// itself only for stability, and exact math via the clock.
func fixture() []models.Exchange {
	return []models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "http://127.0.0.1:3000/api/admin/users", ResponseBody: `[{"id":1}]`},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "http://127.0.0.1:3000/api/documents/9", ResponseBody: `{"id":9}`},
	}
}

func TestParseArgsDefaults(t *testing.T) {
	args, err := ParseArgs([]string{"a.json", "b.json"})
	if err != nil {
		t.Fatal(err)
	}
	if args.Iterations != DefaultIterations || args.SpecPath != "" ||
		len(args.Exports) != 2 || args.Exports[0] != "a.json" {
		t.Fatalf("unexpected args: %+v", args)
	}
}

func TestParseArgsFlagsAnyOrder(t *testing.T) {
	for _, argv := range [][]string{
		{"--iterations", "25", "--spec", "spec.json", "a.json"},
		{"a.json", "--spec", "spec.json", "--iterations=25"},
		{"--iterations=1", "a.json"},
	} {
		args, err := ParseArgs(argv)
		if err != nil {
			t.Fatalf("%v: %v", argv, err)
		}
		if len(args.Exports) != 1 || args.Exports[0] != "a.json" {
			t.Fatalf("%v: exports = %v", argv, args.Exports)
		}
	}
	args, err := ParseArgs([]string{"--iterations", "25", "--spec", "spec.json", "a.json"})
	if err != nil || args.Iterations != 25 || args.SpecPath != "spec.json" {
		t.Fatalf("args = %+v, err = %v", args, err)
	}
}

func TestParseArgsErrors(t *testing.T) {
	for _, argv := range [][]string{
		{},                                  // no exports
		{"--iterations", "5"},               // still no exports
		{"--iterations"},                    // missing value
		{"--spec"},                          // missing value
		{"--iterations", "abc", "a.json"},   // not an integer
		{"--iterations=1.5", "a.json"},      // not an integer
		{"--iterations", "0", "a.json"},     // below range
		{"--iterations", "-3", "a.json"},    // below range
		{"--iterations", "10001", "a.json"}, // above cap
		{"--bogus", "a.json"},               // unknown flag
	} {
		if _, err := ParseArgs(argv); err == nil {
			t.Errorf("ParseArgs(%v) succeeded, want error", argv)
		}
	}
}

// TestRunAggregationMathInjectedClock: a fake clock that
// advances exactly 200 ms between the start and end reads
// makes every derived figure exact: 200 ms total over
// 4 iterations × 2 exchanges = 50 ms/iteration,
// 25 ms/exchange.
func TestRunAggregationMathInjectedClock(t *testing.T) {
	base := time.Unix(1700000000, 0)
	calls := 0
	clock := func() time.Time {
		calls++
		if calls == 1 {
			return base
		}
		return base.Add(200 * time.Millisecond)
	}
	result, err := Run(fixture(), nil, 4, clock)
	if err != nil {
		t.Fatal(err)
	}
	if result.Iterations != 4 || result.Exchanges != 2 {
		t.Fatalf("shape wrong: %+v", result)
	}
	if result.Total != 200*time.Millisecond {
		t.Fatalf("total = %v, want 200ms", result.Total)
	}
	if math.Abs(result.PerIterationMs()-50) > 1e-9 {
		t.Fatalf("per iteration = %v ms, want 50", result.PerIterationMs())
	}
	if math.Abs(result.PerExchangeMs()-25) > 1e-9 {
		t.Fatalf("per exchange = %v ms, want 25", result.PerExchangeMs())
	}
	text := result.Text()
	for _, want := range []string{
		"iterations: 4",
		"exchanges per iteration: 2",
		"total: 200.000 ms",
		"per iteration: 50.000 ms",
		"per exchange: 25.000 ms",
		"Signals are not findings",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text missing %q:\n%s", want, text)
		}
	}
}

// TestRunDeterministicCounts: the deterministic fields do
// not depend on the clock or the iteration count.
func TestRunDeterministicCounts(t *testing.T) {
	one, err := Run(fixture(), nil, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	many, err := Run(fixture(), nil, 7, nil)
	if err != nil {
		t.Fatal(err)
	}
	if one.Signals != many.Signals || one.Loud != many.Loud ||
		one.Exchanges != many.Exchanges {
		t.Fatalf("counts drifted: %+v vs %+v", one, many)
	}
	if one.Signals == 0 {
		t.Fatal("fixture should produce at least the adminpath signal")
	}
	if one.Loud > one.Signals {
		t.Fatalf("loud %d exceeds signals %d", one.Loud, one.Signals)
	}
}

func TestRunErrors(t *testing.T) {
	if _, err := Run(fixture(), nil, 0, nil); err == nil {
		t.Error("iterations=0 must error")
	}
	if _, err := Run(fixture(), nil, MaxIterations+1, nil); err == nil {
		t.Error("iterations above cap must error")
	}
	if _, err := Run(nil, nil, 1, nil); err == nil {
		t.Error("zero exchanges must error")
	}
	if _, err := Run([]models.Exchange{}, nil, 1, nil); err == nil {
		t.Error("empty exchanges must error")
	}
}

// TestResultZeroValueMath: derived figures on a zero Result
// are 0, never NaN/Inf from a division by zero.
func TestResultZeroValueMath(t *testing.T) {
	var r Result
	if r.PerIterationMs() != 0 || r.PerExchangeMs() != 0 {
		t.Fatalf("zero result math = %v/%v, want 0/0",
			r.PerIterationMs(), r.PerExchangeMs())
	}
}
