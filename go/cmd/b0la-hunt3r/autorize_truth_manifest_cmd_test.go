package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/autorizeimport"
)

const (
	sampleManifest = "../../../examples/bench-manifest-sample.json"
	sampleVerdicts = "../../../examples/autorize-verdicts-sample.csv"
)

func TestAutorizeImportTruthFromManifestScoring(t *testing.T) {
	// Sample manifest labels: read/function/write
	// vulnerable, delete/shared/defended safe. Sample
	// verdicts: read + function bypassed (TP x2),
	// delete uncertain on a safe case, rest missing.
	code, out, _ := runCLI("autorize-import",
		"--truth-from-manifest", sampleManifest, sampleVerdicts)
	if code != 0 || !strings.Contains(out, "Autorize not run") ||
		!strings.Contains(out, "ground-truth seal (sha256):") ||
		!strings.Contains(out, "| TP | 2 |") ||
		!strings.Contains(out, "| FP | 0 |") ||
		!strings.Contains(out, "| Uncertain | 1 |") ||
		!strings.Contains(out, "| Missing | 8 |") {
		t.Fatalf("manifest scoring exit=%d out=%s", code, out)
	}
	code, out, _ = runCLI("autorize-import", "--json",
		"--truth-from-manifest", sampleManifest, sampleVerdicts)
	var wrapped struct {
		GroundTruthSeal string `json:"ground_truth_seal"`
		Score           struct {
			TP        int `json:"tp"`
			Uncertain int `json:"uncertain"`
			Missing   int `json:"missing"`
		} `json:"score"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &wrapped) != nil ||
		len(wrapped.GroundTruthSeal) != 64 ||
		wrapped.Score.TP != 2 || wrapped.Score.Uncertain != 1 ||
		wrapped.Score.Missing != 8 {
		t.Fatalf("manifest json exit=%d out=%s", code, out)
	}
	// The seal is the SealGroundTruth of the derived
	// labels, identical across runs.
	_, out2, _ := runCLI("autorize-import", "--json",
		"--truth-from-manifest", sampleManifest, sampleVerdicts)
	if out != out2 {
		t.Fatalf("manifest scoring not deterministic:\n%s\nvs\n%s", out, out2)
	}
}

func TestAutorizeImportEmitTruth(t *testing.T) {
	code, out, errOut := runCLI("autorize-import",
		"--truth-from-manifest", sampleManifest, "--emit-truth")
	if code != 0 {
		t.Fatalf("emit-truth exit=%d out=%s err=%s", code, out, errOut)
	}
	// Stdout is exactly the canonical truth JSON:
	// it round-trips through ParseGroundTruth and
	// re-marshals to itself.
	truth, err := autorizeimport.ParseGroundTruth(strings.NewReader(out))
	if err != nil {
		t.Fatalf("emitted truth does not parse: %v\n%s", err, out)
	}
	if len(truth) != 11 || truth[0].CaseID != "sample-defended-1" {
		t.Fatalf("emitted truth=%+v, want 11 sorted labels", truth)
	}
	raw, err := autorizeimport.MarshalGroundTruth(truth)
	if err != nil || string(raw) != out {
		t.Fatalf("emitted truth not canonical: err=%v\n%s\nvs\n%s", err, out, raw)
	}
	// Seal rides stderr so stdout stays parseable,
	// and matches SealGroundTruth of the labels.
	seal, err := autorizeimport.SealGroundTruth(truth)
	if err != nil || !strings.Contains(errOut, seal) {
		t.Fatalf("emit-truth seal err=%v stderr=%s, want seal %s", err, errOut, seal)
	}
	// Emitted truth scores identically to the
	// manifest it was derived from.
	dir := t.TempDir()
	p := filepath.Join(dir, "truth.json")
	if err := os.WriteFile(p, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	code, scored, _ := runCLI("autorize-import", "--truth", p, sampleVerdicts)
	if code != 0 || !strings.Contains(scored, "| TP | 2 |") ||
		!strings.Contains(scored, "| Missing | 8 |") {
		t.Fatalf("emitted-truth scoring exit=%d out=%s", code, scored)
	}
}

func TestAutorizeImportManifestTruthRefusals(t *testing.T) {
	// Invalid/unsealed manifest refused whole.
	dir := t.TempDir()
	p := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(p, []byte(`{"cases":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, argv := range [][]string{
		{"autorize-import", "--truth-from-manifest", p, sampleVerdicts},
		{"autorize-import", "--truth-from-manifest", p, "--emit-truth"},
		{"autorize-import", "--truth-from-manifest", "../../../examples/nope.json", sampleVerdicts},
	} {
		if code, _, _ := runCLI(argv...); code != 2 {
			t.Fatalf("runCLI(%v) exit=%d, want 2", argv, code)
		}
	}
	// Flag conflicts and missing values are usage
	// errors; unknown values never echo.
	for _, argv := range [][]string{
		{"autorize-import", "--truth", "t.json",
			"--truth-from-manifest", sampleManifest, sampleVerdicts},
		{"autorize-import", "--truth-from-manifest", sampleManifest,
			"--truth-from-manifest", sampleManifest, sampleVerdicts},
		{"autorize-import", "--truth-from-manifest"},
		{"autorize-import", "--truth-from-manifest", "--json", sampleVerdicts},
		{"autorize-import", "--csv",
			"--truth-from-manifest", sampleManifest, sampleVerdicts},
		{"autorize-import", "--emit-truth", sampleVerdicts},
		{"autorize-import", "--truth-from-manifest", sampleManifest,
			"--emit-truth", sampleVerdicts},
		{"autorize-import", "--truth-from-manifest", sampleManifest,
			"--emit-truth", "--json"},
		{"autorize-import", "--truth-from-manifest", sampleManifest,
			"--emit-truth", "--emit-truth"},
	} {
		code, _, errOut := runCLI(argv...)
		if code != 2 {
			t.Fatalf("runCLI(%v) exit=%d err=%s, want 2", argv, code, errOut)
		}
	}
}
