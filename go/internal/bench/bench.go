// Package bench is the offline benchmark harness for the
// unified signal roll-up: it runs signals.Collect over the
// same recorded exchanges N times and reports the elapsed
// time honestly — total, per iteration and per exchange.
//
// Speed is an official requirement (2026-12-05), but until
// now the roll-up's cost was only visible through Go
// benchmarks inside individual packages. This harness gives
// an operator one command over their own recordings file.
// It makes no speed claim by itself: timing is local to the
// machine and run, and every other reported field
// (iterations, exchanges, signal and loud counts) is
// deterministic for the same inputs. If the signal count
// ever differed between iterations the run is an error, not
// a number — the roll-up is deterministic by design and a
// drift would be a bug worth surfacing, not averaging over.
//
// Guardrails: pure and offline, recorded exchanges (and an
// optional parsed spec, mirroring `signals --spec`) only, no
// network I/O, inputs never mutated, no signal detail text
// is printed (counts only).
package bench

import (
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

// DefaultIterations is the roll-up repetition count when
// --iterations is not given.
const DefaultIterations = 10

// MaxIterations caps --iterations so a typo cannot turn a
// local timing run into an accidental soak test.
const MaxIterations = 10000

// Clock supplies the current time; tests inject a fake so
// the aggregation math is verified exactly. A nil clock in
// Run means time.Now.
type Clock func() time.Time

// Args is the parsed `bench` command line.
type Args struct {
	Iterations int
	SpecPath   string
	Exports    []string
}

// ParseArgs parses bench flags in any order:
//
//	[--iterations N | --iterations=N] [--spec <spec.json> | --spec=<spec.json>] <export.json> [...]
//
// It returns an error for unknown flags, a missing or empty
// flag value, a flag-like --spec value, an empty, duplicate
// or control/format-character-bearing export or spec name, a
// non-integer or out-of-range iteration count, or no export
// files. An empty --spec must not silently mean "no spec",
// and a duplicated export must not silently double the
// recording set. It performs no file I/O.
func ParseArgs(argv []string) (Args, error) {
	args := Args{Iterations: DefaultIterations}
	seenExports := map[string]bool{}
	seenIter, seenSpec := false, false
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		switch {
		case arg == "--iterations":
			if seenIter {
				return Args{}, errors.New("duplicate --iterations flag")
			}
			seenIter = true
			if i+1 >= len(argv) {
				return Args{}, errors.New("--iterations needs a value")
			}
			i++
			n, err := parseIterations(argv[i])
			if err != nil {
				return Args{}, err
			}
			args.Iterations = n
		case strings.HasPrefix(arg, "--iterations="):
			if seenIter {
				return Args{}, errors.New("duplicate --iterations flag")
			}
			seenIter = true
			n, err := parseIterations(strings.TrimPrefix(arg, "--iterations="))
			if err != nil {
				return Args{}, err
			}
			args.Iterations = n
		case arg == "--spec":
			if seenSpec {
				return Args{}, errors.New("duplicate --spec flag")
			}
			seenSpec = true
			if i+1 >= len(argv) {
				return Args{}, errors.New("--spec needs a value")
			}
			i++
			if err := checkSpecPath(argv[i]); err != nil {
				return Args{}, err
			}
			args.SpecPath = argv[i]
		case strings.HasPrefix(arg, "--spec="):
			if seenSpec {
				return Args{}, errors.New("duplicate --spec flag")
			}
			seenSpec = true
			path := strings.TrimPrefix(arg, "--spec=")
			if strings.TrimSpace(path) == "" {
				return Args{}, errors.New("--spec needs a value")
			}
			if hasHostileChars(path) {
				return Args{}, errors.New("--spec value carries control or format characters")
			}
			args.SpecPath = path
		case strings.HasPrefix(arg, "-"):
			// Name no operator text: a mistyped flag can
			// carry a secret value, and errors get logged.
			return Args{}, errors.New("unknown flag (want --iterations or --spec)")
		default:
			if strings.TrimSpace(arg) == "" {
				return Args{}, errors.New("export file name is empty")
			}
			if hasHostileChars(arg) {
				return Args{}, errors.New("export file name carries control or format characters")
			}
			// Compare cleaned paths: "a.json", "./a.json"
			// and "dir/../a.json" are one recording, and
			// loading it twice would double the exchange
			// count and halve the per-exchange figure.
			if seenExports[filepath.Clean(arg)] {
				return Args{}, errors.New("duplicate export file (it would be loaded twice)")
			}
			seenExports[filepath.Clean(arg)] = true
			args.Exports = append(args.Exports, arg)
		}
	}
	if len(args.Exports) == 0 {
		return Args{}, errors.New("no export files given")
	}
	// The same file as both spec and export is a duplicate
	// field: one recording parsed as the spec and counted
	// as an export (2026-12-29b).
	if args.SpecPath != "" && seenExports[filepath.Clean(args.SpecPath)] {
		return Args{}, errors.New("spec file is also an export file (duplicate)")
	}
	return args, nil
}

// checkSpecPath rejects an empty or flag-like --spec value:
// "" would be indistinguishable from no spec at all, and a
// following flag swallowed as a path silently drops that
// flag. A spec file genuinely named like a flag can still
// be given as --spec=<path>.
func checkSpecPath(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("--spec needs a value")
	}
	if strings.HasPrefix(path, "-") {
		return errors.New("--spec value looks like a flag (use --spec=<path> for such a file name)")
	}
	if hasHostileChars(path) {
		return errors.New("--spec value carries control or format characters")
	}
	return nil
}

// hasHostileChars reports control or bidi/zero-width format
// characters, which can forge or reorder lines when the
// caller echoes a path in a read error.
func hasHostileChars(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	return strings.ContainsFunc(s, func(r rune) bool {
		// C1 controls (U+0080-U+009F) too: U+009B is CSI
		// and U+0085 is NEL, so they forge/reorder echoed
		// lines exactly as C0 controls do (2026-12-28
		// review).
		return r < 0x20 || r >= 0x7f && r <= 0x9f ||
			unicode.Is(unicode.Cf, r) ||
			r == '\u2028' || r == '\u2029' ||
			// Zero-width marks outside Cf: variation
			// selectors, the combining grapheme joiner,
			// Mongolian/Khmer inherent marks and the
			// Hangul fillers render as nothing in an
			// echoed path (2026-12-28c review). Visible
			// combining accents stay legal.
			r == '\u034f' ||
			r >= '\u17b4' && r <= '\u17b5' ||
			r >= '\u180b' && r <= '\u180f' ||
			r == '\u115f' || r == '\u1160' ||
			r == '\u3164' || r == '\uffa0' || r == '\u2800' ||
			r >= '\ufff9' && r <= '\ufffc' ||
			r >= '\ufe00' && r <= '\ufe0f' ||
			r >= '\U000e0100' && r <= '\U000e01ef'
	})
}

func parseIterations(text string) (int, error) {
	n, err := strconv.Atoi(text)
	if err != nil {
		return 0, errors.New("--iterations value is not an integer")
	}
	if n < 1 || n > MaxIterations {
		return 0, fmt.Errorf("--iterations must be between 1 and %d, got %d", MaxIterations, n)
	}
	return n, nil
}

// Result is one benchmark run. Iterations, Exchanges,
// Signals and Loud are deterministic for the same inputs;
// Total (and the derived per-iteration / per-exchange
// figures) is the only timing-dependent part.
type Result struct {
	Iterations int
	Exchanges  int
	Signals    int
	Loud       int
	Total      time.Duration
}

// clampedIterations is the iteration count Run could have
// produced: a hand-built Result outside [0, MaxIterations]
// renders and divides by the clamped shape.
func (r Result) clampedIterations() int {
	if r.Iterations < 0 {
		return 0
	}
	if r.Iterations > MaxIterations {
		return MaxIterations
	}
	return r.Iterations
}

// PerIterationMs is the mean roll-up time per iteration, in
// milliseconds.
func (r Result) PerIterationMs() float64 {
	if r.clampedIterations() <= 0 || r.Total < 0 {
		return 0
	}
	return float64(r.Total) / float64(time.Millisecond) / float64(r.clampedIterations())
}

// PerExchangeMs is the mean roll-up time per recorded
// exchange, in milliseconds: total divided by
// iterations × exchanges.
func (r Result) PerExchangeMs() float64 {
	if r.clampedIterations() <= 0 || r.Exchanges <= 0 || r.Total < 0 {
		return 0
	}
	return float64(r.Total) / float64(time.Millisecond) /
		float64(r.clampedIterations()) / float64(r.Exchanges)
}

// formatMs renders a millisecond figure at three decimals
// without manufacturing a zero: a nonzero elapsed that
// rounds to "0.000" prints "<0.001", so a fast run never
// reads as literally instantaneous. An exact zero (a coarse
// or fake clock) still prints "0.000".
func formatMs(v float64) string {
	text := fmt.Sprintf("%.3f", v)
	if v > 0 && text == "0.000" {
		return "<0.001"
	}
	return text
}

// Text renders the result as the CLI prints it. Every line
// except the three timing lines is deterministic.
func (r Result) Text() string {
	// A hand-built Result can carry impossible counts;
	// render the clamped shape Run would have produced.
	clamp := func(n int) int {
		if n < 0 {
			return 0
		}
		return n
	}
	signals, loud := clamp(r.Signals), clamp(r.Loud)
	if r.clampedIterations() == 0 || r.Exchanges <= 0 {
		// Run cannot produce signals without iterations
		// over exchanges; a hand-built shape claiming
		// them renders the impossible part as zero.
		signals, loud = 0, 0
	}
	if loud > signals {
		loud = signals
	}
	var b strings.Builder
	b.WriteString("Signals roll-up benchmark (offline, recorded traffic only)\n")
	fmt.Fprintf(&b, "  iterations: %d\n", r.clampedIterations())
	fmt.Fprintf(&b, "  exchanges per iteration: %d\n", clamp(r.Exchanges))
	fmt.Fprintf(&b, "  signals per iteration: %d (%d loud)\n", signals, loud)
	total := r.Total
	if total < 0 {
		total = 0
	}
	fmt.Fprintf(&b, "  total: %s ms\n", formatMs(float64(total)/float64(time.Millisecond)))
	fmt.Fprintf(&b, "  per iteration: %s ms\n", formatMs(r.PerIterationMs()))
	fmt.Fprintf(&b, "  per exchange: %s ms\n", formatMs(r.PerExchangeMs()))
	b.WriteString("  note: timing is local to this machine and run; counts are deterministic. Signals are not findings.\n")
	return b.String()
}

// Run executes the roll-up iterations times over exchanges
// (spec may be nil, mirroring `signals` without --spec) and
// times the whole loop with now (nil means time.Now). File
// loading is the caller's job and is not timed. It errors
// on an out-of-range iteration count, zero exchanges, or a
// signal count that drifts between iterations.
func Run(exchanges []models.Exchange, spec map[string]any, iterations int, now Clock) (Result, error) {
	if iterations < 1 || iterations > MaxIterations {
		return Result{}, fmt.Errorf("iterations must be between 1 and %d, got %d", MaxIterations, iterations)
	}
	if len(exchanges) == 0 {
		return Result{}, errors.New("no exchanges to benchmark")
	}
	if now == nil {
		now = time.Now
	}
	start := now()
	var signalCount, loudCount int
	for i := 0; i < iterations; i++ {
		found := signals.Collect(exchanges, spec)
		loud := 0
		for _, s := range found {
			if s.Loud {
				loud++
			}
		}
		if i == 0 {
			signalCount, loudCount = len(found), loud
			continue
		}
		if len(found) != signalCount || loud != loudCount {
			return Result{}, fmt.Errorf(
				"signal count drifted between iterations (%d/%d loud, then %d/%d loud); the roll-up must be deterministic",
				signalCount, loudCount, len(found), loud)
		}
	}
	total := now().Sub(start)
	if total < 0 {
		return Result{}, errors.New("clock moved backwards during the run; timing would be meaningless")
	}
	return Result{
		Iterations: iterations,
		Exchanges:  len(exchanges),
		Signals:    signalCount,
		Loud:       loudCount,
		Total:      total,
	}, nil
}
