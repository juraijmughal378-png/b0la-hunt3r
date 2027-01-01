package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/benchmanifest"
)

// cmdBenchManifest validates/seals a Week 6 benchmark
// case manifest (CLI 187, 2026-12-18) and optionally
// scores external verdict labels (Autorize Bypassed! /
// Is enforced! / Is enforced??, or CONFIRMED /
// NOT_CONFIRMED / INCONCLUSIVE) against the sealed
// ground truth. Preparation only: no tool is run and
// no result is claimed here.
func cmdBenchManifest(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	if len(argv) < 1 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r bench-manifest <manifest.json> [arm=verdicts.json ...]")
		return 2
	}
	raw, err := readFileCapped(argv[0], 8<<20)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot read manifest: %s\n", errNoEcho(err, argv[0]))
		return 2
	}
	m, err := benchmanifest.Parse(raw)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	fmt.Fprintln(stdout, "Benchmark manifest (preparation only — no tool run, no result claimed)")
	fmt.Fprintf(stdout, "  %s\n", m.Coverage())
	fmt.Fprintf(stdout, "  seal hash: %s\n", m.SealHash())
	fmt.Fprintln(stdout, "  seal meaning: sha256 hash of the manifest content — not a signature, not authenticity; anyone can recompute it. It only proves the manifest is unchanged versus a seal recorded out-of-band before either tool runs")
	sealedAtClaim := "absent/unparseable"
	if t, err := time.Parse(time.RFC3339, m.SealedAt); err == nil {
		sealedAtClaim = t.UTC().Format(time.RFC3339)
	}
	fmt.Fprintf(stdout, "  ground truth: operator-authored labels in this manifest (sealed_at claimed in manifest: %s; not independently verified here)\n", sealedAtClaim)
	problems := m.Validate()
	if len(problems) > 0 {
		fmt.Fprintln(stdout, "  NOT READY to seal:")
		for _, p := range problems {
			fmt.Fprintf(stdout, "    - %s\n", p)
		}
		return 3
	}
	fmt.Fprintln(stdout, "  manifest valid: record the seal hash before running either tool")
	if len(argv) > 1 {
		arms := map[string]map[string]string{}
		for _, arg := range argv[1:] {
			name, path, found := strings.Cut(arg, "=")
			if !found || name == "" {
				name, path = "verdicts", arg
			}
			vraw, err := readFileCapped(path, 8<<20)
			if err != nil {
				fmt.Fprintf(stderr, "ERROR: cannot read verdicts: %s\n", errNoEcho(err, path, name))
				return 2
			}
			verdicts, err := benchmanifest.ParseVerdicts(vraw)
			if err != nil {
				fmt.Fprintf(stderr, "ERROR: verdicts: %s\n", errNoEcho(err, path, name))
				return 2
			}
			if _, dup := arms[name]; dup {
				fmt.Fprintln(stderr, "ERROR: duplicate arm name")
				return 2
			}
			arms[name] = verdicts
		}
		scores, order, err := m.ScoreAll(arms)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		fmt.Fprintln(stdout, "  arm scores below compare operator-supplied verdict labels with the manifest ground truth; arm names are operator-chosen and scoring labels does not prove the named tool ran — sample/hand labels prove nothing about any tool")
		for _, name := range order {
			sc := scores[name]
			fmt.Fprintf(stdout, "  [%s] TP=%d FP=%d FN=%d TN=%d indeterminate=%d missing=%d precision=%s recall=%s f1=%s flags=%d flags/tp=%s\n",
				name, sc.TP, sc.FP, sc.FN, sc.TN, sc.Indeterminate, sc.Missing,
				fmtRatio(sc.Precision), fmtRatio(sc.Recall), fmtRatio(sc.F1), sc.Flags, fmtRatio(sc.FlagsPerTP))
		}
	}
	return 0
}

func fmtRatio(r *float64) string {
	if r == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.3f", *r)
}

// readFileCapped reads at most limit bytes: a manifest
// or verdict file is small; an unbounded read of an
// operator-supplied path is a memory foot-gun.
func readFileCapped(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("input exceeds %d byte cap", limit)
	}
	return raw, nil
}
