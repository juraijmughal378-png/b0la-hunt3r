package bench

import (
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Hardening wave 28 (2026-12-17).

// Whitespace-only names are empty names with padding: a spec
// or export that is all blanks would fail later as a missing
// file while looking like a real argument. Error text must
// never echo operator-supplied flag values (they can carry
// secrets into logs).
func TestWave28ParseArgsBlankNamesAndNoSecretEcho(t *testing.T) {
	for _, argv := range [][]string{
		{"--spec", "   ", "a.json"},
		{"--spec=\t", "a.json"},
		{"   "},
		{"a.json", " \t "},
	} {
		if args, err := ParseArgs(argv); err == nil {
			t.Errorf("ParseArgs(%q) = %+v, want blank-name error", argv, args)
		}
	}
	secret := "FAKESECRETVALUE28"
	for _, argv := range [][]string{
		{"--" + secret, "a.json"},
		{"--iterations", secret, "a.json"},
		{"--iterations=" + secret, "a.json"},
		{"-" + secret, "a.json"},
	} {
		_, err := ParseArgs(argv)
		if err == nil {
			t.Errorf("ParseArgs(%q) accepted", argv)
		} else if strings.Contains(err.Error(), secret) {
			t.Errorf("error echoes operator value: %v", err)
		}
	}
	args, err := ParseArgs([]string{"--spec", " spec.json ", " export.json "})
	if err != nil || args.SpecPath != " spec.json " || len(args.Exports) != 1 {
		t.Fatalf("padded real names rejected: %+v, %v", args, err)
	}
}

// A hand-built Result with impossible counts must not render
// negative counts or more loud signals than signals.
func TestWave28ResultTextClampsImpossibleCounts(t *testing.T) {
	r := Result{Iterations: -3, Exchanges: -1, Signals: -2, Loud: 5, Total: time.Second}
	text := r.Text()
	for _, bad := range []string{"-3", "-1", "-2", "(5 loud)"} {
		if strings.Contains(text, bad) {
			t.Errorf("Text contains %q:\n%s", bad, text)
		}
	}
	r = Result{Iterations: 2, Exchanges: 3, Signals: 4, Loud: 99, Total: time.Second}
	if text = r.Text(); !strings.Contains(text, "signals per iteration: 4 (4 loud)") {
		t.Errorf("loud not capped at signals:\n%s", text)
	}
	r = Result{Iterations: 1, Exchanges: 1, Total: time.Duration(math.MaxInt64)}
	for _, v := range []float64{r.PerIterationMs(), r.PerExchangeMs()} {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			t.Errorf("derived ms not finite: %v", v)
		}
	}
	if strings.Contains(r.Text(), "NaN") || strings.Contains(r.Text(), "Inf") {
		t.Errorf("Text renders non-finite timing:\n%s", r.Text())
	}
}

// Run is deterministic, does not mutate its inputs, and the
// injected-clock math is exact at the iteration boundary.
func TestWave28RunDeterministicAndInputUnmutated(t *testing.T) {
	exchanges := fixture()
	before := fixture()
	base := time.Unix(1700000000, 0)
	calls := 0
	clock := func() time.Time {
		calls++
		if calls%2 == 1 {
			return base
		}
		return base.Add(7 * time.Millisecond)
	}
	first, err := Run(exchanges, nil, 1, clock)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Run(exchanges, nil, 1, clock)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("identical runs differ: %+v vs %+v", first, second)
	}
	if first.Total != 7*time.Millisecond || first.PerIterationMs() != 7 ||
		first.PerExchangeMs() != 3.5 {
		t.Fatalf("clock math wrong: %+v", first)
	}
	if !reflect.DeepEqual(exchanges, before) {
		t.Fatalf("Run mutated exchanges: %+v", exchanges)
	}
	if first.Text() != second.Text() {
		t.Fatal("Text not deterministic for identical results")
	}
}

// Iteration spellings: signed/zero-padded integers parse the
// way strconv does; range and overflow errors stay generic.
func TestWave28IterationSpellingsAndBoundaries(t *testing.T) {
	for text, want := range map[string]int{"1": 1, "+5": 5, "0005": 5, "10000": MaxIterations} {
		args, err := ParseArgs([]string{"--iterations=" + text, "a.json"})
		if err != nil || args.Iterations != want {
			t.Errorf("iterations %q = %+v, %v; want %d", text, args, err, want)
		}
	}
	for _, text := range []string{"0", "-0", "-1", "10001", "1_000", "0x10",
		"99999999999999999999999999", "５", "5\n"} {
		if _, err := ParseArgs([]string{"--iterations=" + text, "a.json"}); err == nil {
			t.Errorf("iterations %q accepted", text)
		}
	}
	// Review 2026-12-27: duplicate flags refuse, never
	// silently last-win.
	if _, err := ParseArgs([]string{"--iterations", "2", "b.json",
		"--iterations", "3", "a.json"}); err == nil {
		t.Fatalf("duplicate --iterations accepted")
	}
	if _, err := ParseArgs([]string{"--spec", "one.json",
		"--spec=two.json", "a.json"}); err == nil {
		t.Fatalf("duplicate --spec accepted")
	}
}

// Run rejects out-of-range work before touching the clock,
// and a nil/empty exchange set is an error, not a zero run.
func TestWave28RunRejectsOutOfRange(t *testing.T) {
	clockCalls := 0
	clock := func() time.Time { clockCalls++; return time.Unix(1, 0) }
	for _, iterations := range []int{0, -1, MaxIterations + 1, math.MinInt} {
		if _, err := Run(fixture(), nil, iterations, clock); err == nil {
			t.Errorf("iterations %d accepted", iterations)
		}
	}
	if _, err := Run(nil, nil, 1, clock); err == nil {
		t.Error("nil exchanges accepted")
	}
	if clockCalls != 0 {
		t.Errorf("clock called %d times for rejected runs", clockCalls)
	}
}
