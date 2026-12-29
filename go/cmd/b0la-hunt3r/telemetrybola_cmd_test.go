package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// CLI 203 (2026-12-29): telemetry-bola over bundled example.
func TestTelemetryBolaCmd(t *testing.T) {
	f := "../../../examples/telemetry-bola.json"
	code, out, errOut := runCLI("telemetry-bola", f)
	if code != 0 || !strings.Contains(out, "passive telemetry BOLA join") || !strings.Contains(out, "violations: 2") {
		t.Fatalf("code=%d out=%s err=%s", code, out, errOut)
	}
	if code, _, _ := runCLI("telemetry-bola", "--fail-on-violation", f); code != 1 {
		t.Fatalf("fail-on-violation code=%d", code)
	}
	if code, _, _ := runCLI("telemetry-bola", "--fail-on-state-changing", f); code != 1 {
		t.Fatalf("fail-on-state-changing code=%d", code)
	}
	code, out, _ = runCLI("telemetry-bola", "--json", f)
	if code != 0 || !strings.Contains(out, `"violations": 2`) {
		t.Fatalf("json code=%d out=%s", code, out)
	}
	dir := t.TempDir()
	for _, args := range [][]string{
		{"telemetry-bola"}, {"telemetry-bola", f, f}, {"telemetry-bola", "--bogus", f},
		{"telemetry-bola", "--max-violations", "-1", f},
		{"telemetry-bola", "--max-violations", "1", "--max-violations=2", f},
		{"telemetry-bola", filepath.Join(dir, "missing.json")},
	} {
		if code, _, _ := runCLI(args...); code != 2 {
			t.Fatalf("%v code=%d want 2", args, code)
		}
	}
	if code, _, _ := runCLI("telemetry-bola", "--max-violations", "2", f); code != 0 {
		t.Fatalf("max=2 code=%d", code)
	}
}
