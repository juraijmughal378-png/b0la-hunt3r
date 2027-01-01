package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/autorizeimport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/benchmanifest"
)

const autorizeImportUsage = "usage: b0la-hunt3r autorize-import [--json|--csv] [--truth <ground-truth.json>|--truth-from-manifest <manifest.json>] [--truth-seal <sha256>] [--manifest-seal <sha256>] <verdicts.csv|verdicts.json> | --truth-from-manifest <manifest.json> [--manifest-seal <sha256>] --emit-truth"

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
//
// --truth-from-manifest <manifest.json> (2026-12-20)
// derives the labels from the sealed bench-manifest
// itself (autorizeimport.GroundTruthFromManifest)
// instead of a hand-authored truth file, so the two
// label sets cannot drift; the derived set's seal
// (SealGroundTruth) prints with the score. With
// --emit-truth and no verdicts file it instead writes
// the canonical MarshalGroundTruth bytes to stdout —
// redirect them to the ground-truth file — and the
// seal to stderr, so stdout stays parseable JSON.
// The two truth sources are mutually exclusive: which
// labels a score was judged against must never be
// ambiguous.
//
// --truth-seal <sha256> / --manifest-seal <sha256>
// (2026-12-23) wire the library seal checks into the
// CLI: the recorded pre-run seal is verified BEFORE
// any score is printed, and a mismatch (or malformed
// seal) refuses with exit 2 and no score output —
// scoring against labels edited after sealing must
// be impossible by accident, not just detectable by
// eyeballing the printed digest. --truth-seal checks
// the label set (either truth source);
// --manifest-seal checks the manifest itself and so
// requires --truth-from-manifest. The supplied seal
// value is never echoed.
func cmdAutorizeImport(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	asJSON, asCSV, emitTruth := false, false, false
	truthPath, manifestPath := "", ""
	truthSeal, manifestSeal := "", ""
	truthSealGiven, manifestSealGiven := false, false
	var files []string
	// valueFlag consumes the next argument as a flag
	// value; a flag-like next argument is a missing
	// value, not a path.
	valueFlag := func(i int, dst *string) bool {
		if i+1 >= len(argv) || *dst != "" || argv[i+1] == "" ||
			strings.HasPrefix(argv[i+1], "--") {
			return false
		}
		*dst = argv[i+1]
		return true
	}
	// Value flags also accept --name=value (house
	// rule, wave 12; glued form lane I 2026-12-31);
	// an empty glued value is a missing value and a
	// glued bool value is an unknown flag.
	gluedFlag := func(value string, dst *string) bool {
		if *dst != "" || value == "" {
			return false
		}
		*dst = value
		return true
	}
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		name, gluedValue, glued := strings.Cut(a, "=")
		switch name {
		case "--json":
			if glued {
				fmt.Fprintln(stderr, "ERROR: unknown flag (name withheld)")
				return 2
			}
			if asJSON {
				fmt.Fprintln(stderr, "ERROR: duplicate --json flag")
				return 2
			}
			asJSON = true
		case "--csv":
			if glued {
				fmt.Fprintln(stderr, "ERROR: unknown flag (name withheld)")
				return 2
			}
			if asCSV {
				fmt.Fprintln(stderr, "ERROR: duplicate --csv flag")
				return 2
			}
			asCSV = true
		case "--emit-truth":
			if glued {
				fmt.Fprintln(stderr, "ERROR: unknown flag (name withheld)")
				return 2
			}
			if emitTruth {
				fmt.Fprintln(stderr, "ERROR: duplicate --emit-truth flag")
				return 2
			}
			emitTruth = true
		case "--truth":
			if glued {
				if !gluedFlag(gluedValue, &truthPath) {
					fmt.Fprintln(stderr, autorizeImportUsage)
					return 2
				}
				continue
			}
			if !valueFlag(i, &truthPath) {
				fmt.Fprintln(stderr, autorizeImportUsage)
				return 2
			}
			i++
		case "--truth-from-manifest":
			if glued {
				if !gluedFlag(gluedValue, &manifestPath) {
					fmt.Fprintln(stderr, autorizeImportUsage)
					return 2
				}
				continue
			}
			if !valueFlag(i, &manifestPath) {
				fmt.Fprintln(stderr, autorizeImportUsage)
				return 2
			}
			i++
		case "--truth-seal":
			if glued {
				if truthSealGiven ||
					!gluedFlag(gluedValue, &truthSeal) {
					fmt.Fprintln(stderr, autorizeImportUsage)
					return 2
				}
				truthSealGiven = true
				continue
			}
			if truthSealGiven || !valueFlag(i, &truthSeal) {
				fmt.Fprintln(stderr, autorizeImportUsage)
				return 2
			}
			truthSealGiven = true
			i++
		case "--manifest-seal":
			if glued {
				if manifestSealGiven ||
					!gluedFlag(gluedValue, &manifestSeal) {
					fmt.Fprintln(stderr, autorizeImportUsage)
					return 2
				}
				manifestSealGiven = true
				continue
			}
			if manifestSealGiven || !valueFlag(i, &manifestSeal) {
				fmt.Fprintln(stderr, autorizeImportUsage)
				return 2
			}
			manifestSealGiven = true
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
	if truthPath != "" && manifestPath != "" {
		fmt.Fprintln(stderr, autorizeImportUsage)
		return 2
	}
	// A seal with nothing to verify against is an
	// operator error, never silently ignored.
	if (truthSealGiven && truthPath == "" && manifestPath == "") ||
		(manifestSealGiven && manifestPath == "") {
		fmt.Fprintln(stderr, autorizeImportUsage)
		return 2
	}
	if emitTruth {
		if manifestPath == "" || len(files) != 0 || asJSON || asCSV ||
			truthSealGiven {
			fmt.Fprintln(stderr, autorizeImportUsage)
			return 2
		}
		truth, seal, err := loadManifestTruth(manifestPath, manifestSeal)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %s\n", errNoEcho(err, manifestPath))
			return 2
		}
		raw, err := autorizeimport.MarshalGroundTruth(truth)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		if _, err := stdout.Write(raw); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		fmt.Fprintf(stderr, "ground-truth seal (sha256): %s (record before running either tool)\n", seal)
		fmt.Fprintln(stderr, "ground truth provenance: labels derived from the operator-authored bench-manifest; the seal is a sha256 hash of the label set — not a signature, not authenticity")
		return 0
	}
	if len(files) != 1 || (asJSON && asCSV) ||
		(asCSV && (truthPath != "" || manifestPath != "")) {
		fmt.Fprintln(stderr, autorizeImportUsage)
		return 2
	}
	f, err := os.Open(files[0])
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot read verdicts: %s\n", errNoEcho(err, files[0]))
		return 2
	}
	defer f.Close()
	res, err := autorizeimport.Parse(f)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	if truthPath != "" || manifestPath != "" {
		var truth []autorizeimport.GroundTruth
		seal := ""
		var err error
		if manifestPath != "" {
			truth, seal, err = loadManifestTruth(manifestPath, manifestSeal)
		} else {
			var tf *os.File
			tf, err = os.Open(truthPath)
			if err == nil {
				if truthSealGiven {
					// Parse + verify in one step: unverified
					// truth never reaches the scorer.
					truth, err = autorizeimport.ParseAndVerifyGroundTruth(tf, truthSeal)
				} else {
					truth, err = autorizeimport.ParseGroundTruth(tf)
				}
				_ = tf.Close()
			}
		}
		if err == nil && manifestPath != "" && truthSealGiven {
			err = autorizeimport.VerifyGroundTruthSeal(truth, truthSeal)
		}
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %s\n", errNoEcho(err, truthPath, manifestPath))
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
			// Manifest-derived scoring wraps the
			// score with its ground-truth seal (new
			// surface); --truth JSON stays the bare
			// score existing consumers parse.
			var payload any = score
			if seal != "" {
				payload = struct {
					GroundTruthSeal string                        `json:"ground_truth_seal"`
					Score           autorizeimport.BenchmarkScore `json:"score"`
				}{seal, score}
			}
			if seal != "" {
				fmt.Fprintln(stderr, "ground truth provenance: derived from operator-authored bench-manifest; seal is a sha256 hash, not a signature/authenticity; labels only — Autorize not run")
			} else {
				fmt.Fprintln(stderr, "ground truth provenance: operator-authored truth file supplied by the operator; labels only — Autorize not run")
			}
			if err := enc.Encode(payload); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return 2
			}
			return 0
		}
		fmt.Fprintln(stdout, "Autorize verdict scoring (labels only — Autorize not run)")
		if seal != "" {
			fmt.Fprintln(stdout, "  ground truth provenance: derived from operator-authored bench-manifest")
		} else {
			fmt.Fprintln(stdout, "  ground truth provenance: operator-authored truth file supplied by the operator")
		}
		if seal != "" {
			fmt.Fprintf(stdout, "  ground-truth seal (sha256): %s (derived from manifest)\n", seal)
		}
		if truthSealGiven || manifestSealGiven {
			fmt.Fprintln(stdout, "  recorded seal(s) verified before scoring")
		}
		fmt.Fprint(stdout, score.Markdown())
		return 0
	}
	if asJSON || asCSV {
		fmt.Fprintln(stderr, "note: normalised operator-supplied verdict labels only — Autorize not run; labels prove nothing about any tool")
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

// loadManifestTruth derives sealed labels from a
// bench-manifest file and returns them with their
// seal. The read is capped like bench-manifest's, and
// an invalid/unsealed manifest is refused whole by
// GroundTruthFromManifest — labels are never derived
// from a manifest that could not be sealed. A
// non-empty manifestSeal is verified against the
// manifest itself (benchmanifest VerifySeal, which
// validates first) before any label is derived.
func loadManifestTruth(path, manifestSeal string) ([]autorizeimport.GroundTruth, string, error) {
	raw, err := readFileCapped(path, 8<<20)
	if err != nil {
		return nil, "", err
	}
	m, err := benchmanifest.Parse(raw)
	if err != nil {
		return nil, "", err
	}
	if manifestSeal != "" {
		if err := m.VerifySeal(manifestSeal); err != nil {
			return nil, "", err
		}
	}
	truth, err := autorizeimport.GroundTruthFromManifest(m)
	if err != nil {
		return nil, "", err
	}
	seal, err := autorizeimport.SealGroundTruth(truth)
	if err != nil {
		return nil, "", err
	}
	return truth, seal, nil
}
