package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/mlrank"
)

// cmdMLRank is the 185th CLI command: rank recorded
// candidates with trained ML weights (internal/mlrank).
// Output is test ORDER only — every candidate is listed,
// none is confirmed or cleared by the model. The
// deterministic oracle still decides every finding.
// Path templates are shapes ({id}), never raw URLs.
//
// Exit 0 on success, 2 on usage errors.
func cmdMLRank(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r ml-rank --weights <weights.json> " +
		"--owner <label> --other <label> <export.json> [...]"
	weightsPath, owner, other := "", "", ""
	var files []string
	seen := map[string]bool{}
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if !strings.HasPrefix(arg, "--") {
			files = append(files, arg)
			continue
		}
		name, value, hasEq := strings.Cut(arg, "=")
		// Wave 12: duplicates, empty values and a spaced
		// flag-like value are usage errors; an unknown
		// flag is refused without consuming the next
		// token (its value is never echoed).
		switch name {
		case "--weights", "--owner", "--other":
		default:
			fmt.Fprintln(stderr, "ERROR: unknown argument")
			fmt.Fprintln(stderr, usage)
			return 2
		}
		if seen[name] {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		seen[name] = true
		if !hasEq {
			if i+1 >= len(argv) || argv[i+1] == "" ||
				strings.HasPrefix(argv[i+1], "--") {
				fmt.Fprintln(stderr, "ERROR: a flag needs a value")
				fmt.Fprintln(stderr, usage)
				return 2
			}
			i++
			value = argv[i]
		}
		if value == "" {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		switch name {
		case "--weights":
			weightsPath = value
		case "--owner":
			owner = value
		case "--other":
			other = value
		default:
			fmt.Fprintln(stderr, "ERROR: unknown argument")
			fmt.Fprintln(stderr, usage)
			return 2
		}
	}
	if weightsPath == "" || owner == "" || other == "" ||
		len(files) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	raw, err := os.ReadFile(weightsPath)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: read weights: %s\n", errNoEcho(err, weightsPath))
		return 2
	}
	model, err := mlrank.LoadModel(raw)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	var exchanges []mlrank.Exchange
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: read export: %s\n", errNoEcho(err, f))
			return 2
		}
		ex, err := mlrank.ParseExport(data)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		exchanges = append(exchanges, ex...)
	}
	cands, err := mlrank.ExtractCandidates(exchanges, owner, other)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	type scored struct {
		c     mlrank.Candidate
		score float64
	}
	out := make([]scored, len(cands))
	for i, c := range cands {
		s, err := model.Score(c.Row.Features)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		out[i] = scored{c, s}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].score > out[j].score
	})
	fmt.Fprintln(stdout,
		"# ML ranking: test order only, oracle confirms")
	for i, s := range out {
		fmt.Fprintf(stdout, "%3d  %.4f  %s %s\n",
			i+1, s.score, s.c.Method, s.c.Template)
	}
	return 0
}
