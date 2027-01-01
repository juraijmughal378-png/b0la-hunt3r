package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/mlrank"
)

// cmdMLExport is the 184th CLI command: export the ML
// ranking dataset (internal/mlrank). Synthetic mode
// (default) generates labelled structural-feature rows
// for Kaggle training; --export mode extracts structural
// features from a recorded export instead. Features are
// structural only — no tokens, values, URLs or emails —
// so the CSV is safe to publish. The model trained on
// this data only ranks candidates; the deterministic
// oracle still confirms every finding.
//
// Exit 0 on success, 2 on usage errors.
func cmdMLExport(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r ml-export [--rows N] [--seed S] " +
		"[--v2] [--out <dataset.csv>] [--export <export.json> --owner <label> --other <label>]"
	rows, seed := 20000, int64(20261217)
	out, exportPath, owner, other := "", "", "", ""
	v2 := false
	seen := map[string]bool{}
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if arg == "--v2" {
			if v2 {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			v2 = true
			continue
		}
		name, value, hasEq := strings.Cut(arg, "=")
		// Wave 12: duplicates, empty values and a spaced
		// flag-like value are usage errors; an unknown
		// argument is refused without consuming the next
		// token (its value is never echoed).
		switch name {
		case "--rows", "--seed", "--out", "--export", "--owner", "--other":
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
		case "--rows":
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 || n > 1000000 {
				fmt.Fprintln(stderr, "ERROR: --rows must be 1..1000000")
				return 2
			}
			rows = n
		case "--seed":
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				fmt.Fprintln(stderr, "ERROR: --seed must be an integer")
				return 2
			}
			seed = n
		case "--out":
			out = value
		case "--export":
			exportPath = value
		case "--owner":
			owner = value
		case "--other":
			other = value
		default:
			// Name no operator text: a mistyped flag can
			// carry a secret value, and errors get logged.
			fmt.Fprintln(stderr, "ERROR: unknown argument")
			fmt.Fprintln(stderr, usage)
			return 2
		}
	}

	var data []mlrank.Row
	if exportPath != "" {
		if owner == "" || other == "" {
			fmt.Fprintln(stderr,
				"ERROR: --export needs --owner and --other")
			fmt.Fprintln(stderr, usage)
			return 2
		}
		raw, err := os.ReadFile(exportPath)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: read export: %s\n", errNoEcho(err, exportPath))
			return 2
		}
		ex, err := mlrank.ParseExport(raw)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		data, err = mlrank.Extract(ex, owner, other)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	} else {
		if v2 {
			data = mlrank.GenerateV2(seed, rows)
		} else {
			data = mlrank.Generate(seed, rows)
		}
	}

	if out != "" {
		// Buffer then atomic-write: os.Create
		// followed a planted symlink at --out and
		// truncated its target.
		var buf bytes.Buffer
		if err := mlrank.WriteCSV(&buf, data); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		if err := writeFileAtomicPerm(out, buf.Bytes(), 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: create out: %s\n", errNoEcho(err, out))
			return 2
		}
		s := mlrank.Summarise(data)
		fmt.Fprintf(stdout, "ml-export: %d rows (%d confirmed) written\n",
			s.Rows, s.Positives)
		return 0
	}
	if err := mlrank.WriteCSV(stdout, data); err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	return 0
}
