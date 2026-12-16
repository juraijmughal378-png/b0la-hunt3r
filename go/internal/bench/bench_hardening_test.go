package bench

import (
	"strings"
	"testing"
	"time"
)

// Hardening wave 15 (2026-12-16): adversarial argument and
// clock shapes. An empty --spec value used to be silently
// indistinguishable from "no spec", so the roll-up ran
// without the operator's spec while looking like a spec run.

func TestHardeningParseArgsEmptyAndFlagLikeValues(t *testing.T) {
	for _, argv := range [][]string{
		{"--spec", "", "a.json"},               // empty spec silently ignored
		{"--spec=", "a.json"},                  // ditto, = form
		{"--spec", "--iterations=5", "a.json"}, // flag swallowed as path
		{"--spec", "--iterations", "5", "a.json"},
		{""},           // empty export name
		{"a.json", ""}, // empty export among real ones
		{"--iterations=", "a.json"},
	} {
		if args, err := ParseArgs(argv); err == nil {
			t.Errorf("ParseArgs(%q) = %+v, want error", argv, args)
		}
	}
	// --spec=<path> is the symmetric form of --iterations=N.
	args, err := ParseArgs([]string{"--spec=spéc.json", "--iterations=1", "éxport.json"})
	if err != nil {
		t.Fatalf("ParseArgs --spec= form: %v", err)
	}
	if args.SpecPath != "spéc.json" || args.Iterations != 1 ||
		len(args.Exports) != 1 || args.Exports[0] != "éxport.json" {
		t.Fatalf("args = %+v", args)
	}
	// Boundaries still parse; unicode/huge counts still error.
	if _, err := ParseArgs([]string{"--iterations", "10000", "a.json"}); err != nil {
		t.Errorf("max iterations rejected: %v", err)
	}
	for _, bad := range []string{"١٢", "1e3", " 5", "5 ", strings.Repeat("9", 100)} {
		if _, err := ParseArgs([]string{"--iterations", bad, "a.json"}); err == nil {
			t.Errorf("iterations %q accepted", bad)
		}
	}
}

func TestHardeningRunBackwardsClock(t *testing.T) {
	base := time.Unix(1700000000, 0)
	calls := 0
	clock := func() time.Time {
		calls++
		if calls == 1 {
			return base
		}
		return base.Add(-time.Second) // NTP step / broken fake
	}
	if result, err := Run(fixture(), nil, 2, clock); err == nil {
		t.Fatalf("backwards clock accepted: %+v (negative total reported as timing)", result)
	}
	// A hand-built Result with a negative total must not render
	// negative milliseconds either.
	r := Result{Iterations: 2, Exchanges: 2, Signals: 1, Total: -time.Second}
	if r.PerIterationMs() < 0 || r.PerExchangeMs() < 0 ||
		strings.Contains(r.Text(), "-1") {
		t.Fatalf("negative timing rendered: %v %v\n%s",
			r.PerIterationMs(), r.PerExchangeMs(), r.Text())
	}
}
