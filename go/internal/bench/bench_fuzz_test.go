package bench

import (
	"strings"
	"testing"
)

// FuzzParseArgsNeverEchoesValues: arbitrary flag/value text
// must never crash the parser, a successful parse always
// carries an in-range iteration count and at least one
// export, and a planted secret riding in a flag name or an
// --iterations value never appears in an error message
// (errors name the flag, never the operator's text).
func FuzzParseArgsNeverEchoesValues(f *testing.F) {
	f.Add("--iterations", "25")
	f.Add("--bogus", "abc")
	f.Add("", "")
	f.Add("--spec", "spec.json")
	f.Fuzz(func(t *testing.T, flag, value string) {
		const secret = "planted-secret-value"
		if len(flag) > 4096 || len(value) > 4096 {
			t.Skip("oversized input")
		}
		variants := [][]string{
			{flag + secret, "a.json"},
			{"--iterations", value + secret, "a.json"},
			{"--iterations=" + value + secret, "a.json"},
			{"--spec", value, flag, "a.json"},
			strings.Fields(value),
		}
		for _, argv := range variants {
			args, err := ParseArgs(argv)
			if err != nil {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("secret echoed in error for %q: %v", argv, err)
				}
				continue
			}
			if args.Iterations < 1 || args.Iterations > MaxIterations {
				t.Fatalf("iterations %d out of range for %q", args.Iterations, argv)
			}
			if len(args.Exports) == 0 {
				t.Fatalf("successful parse with no exports for %q", argv)
			}
			for _, export := range args.Exports {
				if strings.HasPrefix(export, "-") {
					t.Fatalf("flag-shaped export %q accepted for %q", export, argv)
				}
			}
			again, err := ParseArgs(argv)
			if err != nil || again.Iterations != args.Iterations ||
				again.SpecPath != args.SpecPath ||
				strings.Join(again.Exports, "\x00") != strings.Join(args.Exports, "\x00") {
				t.Fatalf("parse not deterministic for %q: %+v vs %+v (%v)", argv, args, again, err)
			}
		}
	})
}
