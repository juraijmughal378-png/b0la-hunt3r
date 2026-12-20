package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/autorizeimport"
)

// cmdAutorizeImport normalises an Autorize-style verdict
// export (CSV or JSON) into bench-manifest labels
// (CLI 189, 2026-12-19). Indeterminate ("Is enforced??")
// stays indeterminate — never silently scored as a
// bypass or an enforcement. Ambiguous, duplicate or
// credential-carrying exports are refused whole.
// With --truth <ground-truth.json> the imported
// verdicts are also scored against sealed labels
// (autorizeimport.ScoreVerdicts, built 2026-12-19
// evening, CLI-wired 2026-12-20): uncertain stays
// neither correct nor a false positive, missing stays
// never-judged, extra verdicts are excluded and listed.
// Preparation for the Week 6 benchmark only: Autorize
// itself has not been run, and scoring sample labels
// proves nothing about any tool.
func cmdAutorizeImport(argv []string, stdout, stderr io.Writer) int {
	asJSON, asCSV := false, false
	truthPath := ""
	var files []string
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch a {
		case "--json":
			if asJSON {
				fmt.Fprintln(stderr, "ERROR: duplicate --json flag")
				return 2
			}
			asJSON = true
		case "--csv":
			if asCSV {
				fmt.Fprintln(stderr, "ERROR: duplicate --csv flag")
				return 2
			}
			asCSV = true
		case "--truth":
			// A flag-like next argument is a missing
			// value, not a path.
			if i+1 >= len(argv) || truthPath != "" ||
				(len(argv[i+1]) > 2 && argv[i+1][:2] == "--") {
				fmt.Fprintln(stderr, "usage: b0la-hunt3r autorize-import [--json|--csv] [--truth <ground-truth.json>] <verdicts.csv|verdicts.json>")
				return 2
			}
			truthPath = argv[i+1]
			i++
		default:
			if len(a) > 2 && a[:2] == "--" {
				// Never echo the flag: --bogus=value
				// would write the value to stderr/logs
				// (second review, 2026-12-20).
				fmt.Fprintln(stderr, "ERROR: unknown flag (name withheld)")
				return 2
			}
			files = append(files, a)
		}
	}
	if len(files) != 1 || (asJSON && asCSV) || (asCSV && truthPath != "") {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r autorize-import [--json|--csv] [--truth <ground-truth.json>] <verdicts.csv|verdicts.json>")
		return 2
	}
	f, err := os.Open(files[0])
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	defer f.Close()
	res, err := autorizeimport.Parse(f)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	if truthPath != "" {
		tf, err := os.Open(truthPath)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		truth, err := autorizeimport.ParseGroundTruth(tf)
		_ = tf.Close()
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		score, err := autorizeimport.ScoreVerdicts(res, truth)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(score); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return 2
			}
			return 0
		}
		fmt.Fprintln(stdout, "Autorize verdict scoring (labels only — Autorize not run)")
		fmt.Fprint(stdout, score.Markdown())
		return 0
	}
	switch {
	case asJSON:
		// bench-manifest arm format: case_id -> label.
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res.Map()); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	case asCSV:
		out, err := res.CSV()
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		_, _ = stdout.Write(out)
	default:
		fmt.Fprintln(stdout, "Autorize verdict import (normalisation only — Autorize not run)")
		fmt.Fprintf(stdout, "  %s\n", res.Summary())
		for _, v := range res.Verdicts {
			fmt.Fprintf(stdout, "  %-24s %-14s (%s)\n", v.CaseID, v.Label, v.Source)
		}
		fmt.Fprintln(stdout, "  note: indeterminate stays indeterminate; score with bench-manifest")
	}
	return 0
}
