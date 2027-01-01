package main

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/similarity"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/verdictbench"
)

// cmdSimilarityBench is the 182nd CLI command: the
// offline verdict benchmark (internal/verdictbench). It
// runs the Autorize-equivalent similarity baseline
// (reimplementation — not Autorize, not Burp) and the
// deterministic oracle over the same built-in synthetic
// + recorded-shape corpus and prints precision/recall/
// FP/FN, sensitivity rows and judging time for each.
// No network, no files, no live-lab claim: live-lab
// Autorize itself has not been run (no Burp).
//
// Exit 0 on success, 2 on usage errors.
func cmdSimilarityBench(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r similarity-bench [--iterations N]"
	iterations := verdictbench.DefaultIterations
	seen := false // wave 12: duplicate --iterations is a usage error
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		var value string
		if seen && (arg == "--iterations" ||
			strings.HasPrefix(arg, "--iterations=")) {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		seen = true
		switch {
		case arg == "--iterations":
			if i+1 >= len(argv) {
				fmt.Fprintln(stderr, "ERROR: --iterations needs a value")
				fmt.Fprintln(stderr, usage)
				return 2
			}
			i++
			value = argv[i]
		case strings.HasPrefix(arg, "--iterations="):
			value = strings.TrimPrefix(arg, "--iterations=")
		default:
			// Name no operator text: a mistyped flag can
			// carry a secret value, and errors get logged.
			fmt.Fprintln(stderr, "ERROR: unknown argument (want --iterations)")
			fmt.Fprintln(stderr, usage)
			return 2
		}
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > verdictbench.MaxIterations {
			fmt.Fprintf(stderr, "ERROR: --iterations must be an integer between 1 and %d\n",
				verdictbench.MaxIterations)
			fmt.Fprintln(stderr, usage)
			return 2
		}
		iterations = n
	}
	report, err := verdictbench.Run(
		verdictbench.Corpus(), similarity.DefaultConfig(), iterations, nil)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	fmt.Fprint(stdout, report.Text())
	return 0
}
