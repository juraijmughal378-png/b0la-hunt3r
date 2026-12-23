package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeRound2Export(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "export.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

const round2Export = `[{"identity_label":"alice","method":"PUT","url":"http://127.0.0.1:3000/api/notes/42","status":200,"request_body":"{\"note_id\": 42, \"title\": \"canary-title-xyz\"}","response_body":"{}","request_headers":[{"name":"Content-Type","present":true,"value":"application/json"}],"response_headers":[]}]`

func TestRound2PlanTextRedacted(t *testing.T) {
	code, out, errOut := runCLI("round2-plan", writeRound2Export(t, round2Export))
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"planning only", "verb_swap", "content_type_swap", "destructive", "requires_allow_writes=true", "note_id"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	for _, leak := range []string{"127.0.0.1", "/api/notes", "canary-title-xyz", "42"} {
		if strings.Contains(out, leak) {
			t.Errorf("output leaks %q:\n%s", leak, out)
		}
	}
}

func TestRound2PlanJSON(t *testing.T) {
	code, out, errOut := runCLI("round2-plan", "--json", writeRound2Export(t, round2Export))
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errOut)
	}
	var report mutationPlanReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if !report.PlanningOnly || report.Exchanges != 1 || report.TotalEntries == 0 {
		t.Fatalf("bad report: %+v", report)
	}
	if report.SafeEntries+report.DestructiveEntries != report.TotalEntries {
		t.Fatalf("safe+destructive != total: %+v", report)
	}
	if report.ByKind["verb_swap"] == 0 || report.ByKind["content_type_swap"] == 0 {
		t.Fatalf("missing kinds: %+v", report.ByKind)
	}
	for _, px := range report.Plans {
		for _, e := range px.Entries {
			if e.SafetyClass == "destructive" && !e.RequiresAllowWrites {
				t.Errorf("destructive entry without write gate: %+v", e)
			}
			if e.OracleJudge != "read" && e.OracleJudge != "write" {
				t.Errorf("entry without oracle judge: %+v", e)
			}
		}
	}
	if strings.Contains(out, "canary-title-xyz") || strings.Contains(out, "/api/notes") {
		t.Fatalf("JSON leaks body/URL:\n%s", out)
	}
}

func TestRound2PlanUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"round2-plan"},
		{"round2-plan", "--bogus=secretvalue", "x.json"},
		{"round2-plan", "--json", "--json", "x.json"},
		{"round2-plan", filepath.Join(t.TempDir(), "missing.json")},
	} {
		code, _, errOut := runCLI(args...)
		if code != 2 {
			t.Errorf("%v exit=%d want 2", args, code)
		}
		if strings.Contains(errOut, "secretvalue") {
			t.Errorf("%v echoes flag value: %s", args, errOut)
		}
	}
}

func TestRound2PlanSampleExample(t *testing.T) {
	code, out, errOut := runCLI("round2-plan", "../../../examples/round2-plan-sample-export.json")
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "exchanges=2") {
		t.Fatalf("sample output unexpected:\n%s", out)
	}
}

func TestRound2PlanSecretShapedContentTypeNotEchoed(t *testing.T) {
	export := `[{"identity_label":"alice","method":"PUT","url":"http://127.0.0.1:3000/api/notes/42","status":200,"request_body":"{\"note_id\": 42}","response_body":"{}","request_headers":[{"name":"Content-Type","present":true,"value":"SECRETVALUE123456789/x; token=SECRETVALUE123456789"}],"response_headers":[]}]`
	for _, args := range [][]string{
		{"round2-plan", writeRound2Export(t, export)},
		{"round2-plan", "--json", writeRound2Export(t, export)},
	} {
		code, out, errOut := runCLI(args...)
		if code != 0 {
			t.Fatalf("%v exit=%d stderr=%s", args, code, errOut)
		}
		if strings.Contains(out, "SECRETVALUE") {
			t.Fatalf("%v echoes recorded content-type:\n%s", args, out)
		}
		if !strings.Contains(out, "other") {
			t.Fatalf("%v want media folded to other:\n%s", args, out)
		}
	}
}

func TestRound2ShapePlan(t *testing.T) {
	code, out, errOut := runCLI("round2-plan", "--shape", "--method", "PUT",
		"--path", "/api/notes/42", "--content-type", "application/json",
		"--body-kind", "json", "--allowlisted")
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"planning only", "QUERY", "destructive", "requires_cleanup=true", "state_absence"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "/api/notes") || strings.Contains(out, "42") {
		t.Errorf("shape output echoes path/ID:\n%s", out)
	}
	// Without --allowlisted the planner refuses, exit 0
	// with the refusal named (planning boundary as data).
	code, out, _ = runCLI("round2-plan", "--shape", "--method", "PUT", "--path", "/api/notes/42")
	if code != 0 || !strings.Contains(out, "not_allowlisted") {
		t.Fatalf("unallowlisted: exit=%d out=%s", code, out)
	}
	// Usage errors.
	for _, args := range [][]string{
		{"round2-plan", "--shape", "--method", "PUT"},
		{"round2-plan", "--shape", "--path", "/x", "--bogus=secretvalue"},
	} {
		code, _, errOut := runCLI(args...)
		if code != 2 || strings.Contains(errOut, "secretvalue") {
			t.Errorf("%v exit=%d stderr=%s", args, code, errOut)
		}
	}
}
