package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCmdFPTriageExample(t *testing.T) {
	var out, errb bytes.Buffer
	code := cmdFPTriage([]string{"../../../examples/fp-triage.json"}, &out, &errb)
	if code != 0 || !strings.Contains(out.String(), "confirmed_leak=1") {
		t.Fatalf("code=%d out=%s err=%s", code, out.String(), errb.String())
	}
	out.Reset()
	code = cmdFPTriage([]string{"--fail-on-confirmed", "../../../examples/fp-triage.json"}, &out, &errb)
	if code != 1 {
		t.Fatalf("gate code=%d", code)
	}
}
func TestCmdFPTriageBadInput(t *testing.T) {
	f := filepath.Join(t.TempDir(), "x.json")
	os.WriteFile(f, []byte(`{"cases":[]}`), 0o600)
	var out, errb bytes.Buffer
	if cmdFPTriage([]string{f}, &out, &errb) != 2 {
		t.Fatal("want 2")
	}
	if cmdFPTriage([]string{"--nope"}, &out, &errb) != 2 {
		t.Fatal("want usage 2")
	}
}

func TestClientReportFPTriage(t *testing.T) {
	dir := t.TempDir()
	fpPath := filepath.Join(dir, "fp.json")
	code, out, errOut := runCLI("fp-triage", "--json", "../../../examples/fp-triage.json")
	if code != 0 {
		t.Fatalf("fp-triage exit=%d stderr=%s", code, errOut)
	}
	if err := os.WriteFile(fpPath, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"md", "html"} {
		code, out, errOut = runCLI("client-report", "--format", format, "--fp-triage", fpPath,
			"../../../examples/client-report-sample-pack.json")
		if code != 0 {
			t.Fatalf("client-report %s exit=%d stderr=%s", format, code, errOut)
		}
		if !strings.Contains(out, "False-positive triage (fp-triage)") && !strings.Contains(out, "fp-triage-heading") {
			t.Fatalf("report %s missing fp section", format)
		}
	}
	raw, _ := os.ReadFile(fpPath)
	edited := filepath.Join(dir, "edited.json")
	os.WriteFile(edited, []byte(strings.Replace(string(raw), `"confirmed_leak": 1`, `"confirmed_leak": 0`, 1)), 0o600)
	if code, _, _ := runCLI("client-report", "--fp-triage", edited, "../../../examples/client-report-sample-pack.json"); code == 0 {
		t.Error("hand-edited fp report accepted")
	}
}
