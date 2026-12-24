package main

// Sealed-truth CLI verification (2026-12-23):
// --truth-seal / --manifest-seal check the recorded
// pre-run seal before any score prints. Preparation
// only — real Autorize has not been run (no Burp).

import (
	"os"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/autorizeimport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/benchmanifest"
)

const sampleTruth = "../../../examples/autorize-ground-truth-sample.json"

func sampleSeals(t *testing.T) (truthSeal, manifestSeal, derivedSeal string) {
	t.Helper()
	f, err := os.Open(sampleTruth)
	if err != nil {
		t.Fatal(err)
	}
	truth, err := autorizeimport.ParseGroundTruth(f)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	truthSeal, err = autorizeimport.SealGroundTruth(truth)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(sampleManifest)
	if err != nil {
		t.Fatal(err)
	}
	m, err := benchmanifest.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	manifestSeal = m.SealHash()
	derived, err := autorizeimport.GroundTruthFromManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	derivedSeal, err = autorizeimport.SealGroundTruth(derived)
	if err != nil {
		t.Fatal(err)
	}
	return truthSeal, manifestSeal, derivedSeal
}

func TestAutorizeImportSealVerification(t *testing.T) {
	truthSeal, manifestSeal, derivedSeal := sampleSeals(t)
	wrong := strings.Repeat("0", 64)
	if wrong == truthSeal || wrong == manifestSeal || wrong == derivedSeal {
		t.Fatal("zero seal collides with a sample seal")
	}

	// Correct seals score (case-insensitive hex is
	// transcription noise) and say so.
	for _, argv := range [][]string{
		{"autorize-import", "--truth", sampleTruth,
			"--truth-seal", strings.ToUpper(truthSeal), sampleVerdicts},
		{"autorize-import", "--truth-from-manifest", sampleManifest,
			"--manifest-seal", manifestSeal, sampleVerdicts},
		{"autorize-import", "--truth-from-manifest", sampleManifest,
			"--truth-seal", derivedSeal, sampleVerdicts},
		{"autorize-import", "--truth-from-manifest", sampleManifest,
			"--manifest-seal", manifestSeal,
			"--truth-seal", derivedSeal, sampleVerdicts},
	} {
		code, out, errOut := runCLI(argv...)
		if code != 0 || !strings.Contains(out, "recorded seal(s) verified") ||
			!strings.Contains(out, "Uncertain sensitivity (protocol §4)") {
			t.Errorf("runCLI(%v) exit=%d out=%s err=%s", argv, code, out, errOut)
		}
	}

	// Wrong or malformed seals refuse BEFORE scoring:
	// exit 2, no score on stdout, supplied value never
	// echoed.
	for _, argv := range [][]string{
		{"autorize-import", "--truth", sampleTruth,
			"--truth-seal", wrong, sampleVerdicts},
		{"autorize-import", "--truth", sampleTruth,
			"--truth-seal", "not-a-seal", sampleVerdicts},
		{"autorize-import", "--truth-from-manifest", sampleManifest,
			"--manifest-seal", wrong, sampleVerdicts},
		{"autorize-import", "--truth-from-manifest", sampleManifest,
			"--truth-seal", wrong, sampleVerdicts},
		{"autorize-import", "--json", "--truth", sampleTruth,
			"--truth-seal", wrong, sampleVerdicts},
	} {
		code, out, errOut := runCLI(argv...)
		if code != 2 || strings.Contains(out, "| TP |") ||
			strings.Contains(out, `"tp"`) {
			t.Errorf("runCLI(%v) exit=%d out=%s, want refusal with no score",
				argv, code, out)
		}
		if strings.Contains(errOut, wrong) ||
			strings.Contains(errOut, "not-a-seal") {
			t.Errorf("runCLI(%v) echoed supplied seal: %s", argv, errOut)
		}
	}

	// --emit-truth verifies the manifest seal too and
	// emits nothing on mismatch.
	code, out, _ := runCLI("autorize-import",
		"--truth-from-manifest", sampleManifest,
		"--manifest-seal", manifestSeal, "--emit-truth")
	if code != 0 || !strings.Contains(out, "sample-read-1") {
		t.Errorf("emit-truth with seal exit=%d out=%s", code, out)
	}
	code, out, _ = runCLI("autorize-import",
		"--truth-from-manifest", sampleManifest,
		"--manifest-seal", wrong, "--emit-truth")
	if code != 2 || out != "" {
		t.Errorf("emit-truth wrong seal exit=%d out=%q, want 2 and empty",
			code, out)
	}

	// JSON scoring carries the sensitivity rows.
	code, out, _ = runCLI("autorize-import", "--json",
		"--truth", sampleTruth, "--truth-seal", truthSeal, sampleVerdicts)
	if code != 0 || !strings.Contains(out, `"uncertain_sensitivity"`) ||
		!strings.Contains(out, `"triage_flag"`) {
		t.Errorf("json scoring exit=%d out=%s", code, out)
	}
}

func TestAutorizeImportSealFlagRefusals(t *testing.T) {
	truthSeal, _, _ := sampleSeals(t)
	for _, argv := range [][]string{
		// Seal with nothing to verify against.
		{"autorize-import", "--truth-seal", truthSeal, sampleVerdicts},
		{"autorize-import", "--manifest-seal", truthSeal, sampleVerdicts},
		// Manifest seal needs a manifest, not a truth file.
		{"autorize-import", "--truth", sampleTruth,
			"--manifest-seal", truthSeal, sampleVerdicts},
		// Duplicates, missing and empty values.
		{"autorize-import", "--truth", sampleTruth,
			"--truth-seal", truthSeal, "--truth-seal", truthSeal,
			sampleVerdicts},
		{"autorize-import", "--truth", sampleTruth, "--truth-seal"},
		{"autorize-import", "--truth", sampleTruth,
			"--truth-seal", "", sampleVerdicts},
		{"autorize-import", "--truth-from-manifest", sampleManifest,
			"--manifest-seal", "--json", sampleVerdicts},
		// Truth seal makes no sense while emitting truth.
		{"autorize-import", "--truth-from-manifest", sampleManifest,
			"--truth-seal", truthSeal, "--emit-truth"},
		// Seal flags do not combine with --csv output.
		{"autorize-import", "--csv", "--truth", sampleTruth,
			"--truth-seal", truthSeal, sampleVerdicts},
	} {
		if code, _, errOut := runCLI(argv...); code != 2 {
			t.Errorf("runCLI(%v) exit=%d err=%s, want 2", argv, code, errOut)
		}
	}
}
