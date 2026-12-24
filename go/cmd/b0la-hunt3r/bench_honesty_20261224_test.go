package main

import (
	"strings"
	"testing"
)

// Lane AP (2026-12-24): bench-manifest / autorize-import
// outputs label seal meaning, ground-truth provenance
// and labels-only scoring on the face of the output.
func TestBenchHonestyLabels20261224(t *testing.T) {
	code, out, _ := runCLI("bench-manifest", sampleManifest)
	if code != 0 {
		t.Fatalf("bench-manifest exit=%d out=%s", code, out)
	}
	for _, want := range []string{
		"seal meaning: sha256 hash",
		"not a signature, not authenticity",
		"ground truth: operator-authored labels",
		"not independently verified here",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("bench-manifest missing %q:\n%s", want, out)
		}
	}

	// Arm scoring: operator-chosen arm name must not
	// read as proof the named tool ran.
	code, out, _ = runCLI("bench-manifest", sampleManifest,
		"autorize="+sampleVerdictsJSON(t))
	if code != 0 || !strings.Contains(out,
		"does not prove the named tool ran") {
		t.Errorf("arm scoring missing labels-only note:\n%s", out)
	}

	code, out, errOut := runCLI("autorize-import",
		"--truth-from-manifest", sampleManifest, sampleVerdicts)
	if code != 0 || !strings.Contains(out,
		"ground truth provenance: derived from operator-authored bench-manifest") ||
		!strings.Contains(out, "not a signature") {
		t.Errorf("scoring provenance exit=%d out=%s err=%s", code, out, errOut)
	}

	code, out, errOut = runCLI("autorize-import", "--json", sampleVerdicts)
	if code != 0 || !strings.Contains(errOut, "Autorize not run") {
		t.Errorf("json normalisation note exit=%d out=%s err=%s", code, out, errOut)
	}

	code, _, errOut = runCLI("autorize-import",
		"--truth-from-manifest", sampleManifest, "--emit-truth")
	if code != 0 || !strings.Contains(errOut,
		"not a signature, not authenticity") {
		t.Errorf("emit-truth seal meaning exit=%d err=%s", code, errOut)
	}
}

func sampleVerdictsJSON(t *testing.T) string {
	t.Helper()
	// bench-manifest arms take case_id->label JSON;
	// derive one via autorize-import --json into a
	// temp file through the CLI itself.
	code, out, errOut := runCLI("autorize-import", "--json", sampleVerdicts)
	if code != 0 {
		t.Fatalf("derive verdicts json exit=%d err=%s", code, errOut)
	}
	return writeTemp(t, out)
}
