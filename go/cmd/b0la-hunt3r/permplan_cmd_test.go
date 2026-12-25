package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CLI 199 (2026-12-25): permplan request-file and spec modes,
// planning-only honesty, credential refusal.
func TestPermplanSampleRequest(t *testing.T) {
	code, out, _ := runCLI("permplan", "../../../examples/permplan-sample-request.json")
	if code != 0 {
		t.Fatalf("exit = %d, want 0\n%s", code, out)
	}
	for _, want := range []string{
		"permutation plan",
		"planning only: no traffic sent; a plan row is not a finding",
		"rows: 36",
		"ROWS (36) — planned attempts, not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

func TestPermplanJSONAndSpecMode(t *testing.T) {
	code, out, _ := runCLI("permplan", "--json", "../../../examples/permplan-sample-request.json")
	if code != 0 {
		t.Fatalf("json exit = %d", code)
	}
	var plan struct {
		Notice string `json:"notice"`
		Rows   []any  `json:"rows"`
	}
	if err := json.Unmarshal([]byte(out), &plan); err != nil {
		t.Fatalf("json decode: %v", err)
	}
	if !strings.Contains(plan.Notice, "not a finding") || len(plan.Rows) != 36 {
		t.Fatalf("plan notice/rows wrong: %q %d", plan.Notice, len(plan.Rows))
	}

	dir := t.TempDir()
	spec := filepath.Join(dir, "spec.json")
	if err := os.WriteFile(spec, []byte(`{"openapi":"3.0.0","paths":{"/api/notes/{id}":{"get":{"operationId":"getNote"}},"/api/health":{"get":{"operationId":"health"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runCLI("permplan", "--spec", spec,
		"--identity", "alice=user", "--identity", "bob=user", "--identity", "anon=anonymous")
	if code != 0 {
		t.Fatalf("spec exit = %d\n%s", code, out)
	}
	if !strings.Contains(out, "UNTESTABLE BY SWAP (1)") {
		t.Fatalf("spec mode must account untestable op:\n%s", out)
	}
}

func TestPermplanRefusesCredentialsAndBadUsage(t *testing.T) {
	dir := t.TempDir()
	req := filepath.Join(dir, "req.json")
	if err := os.WriteFile(req, []byte(`{"operations":[{"method":"GET","path":"/api/notes/{id}"}],"identities":[{"label":"alice","role":"user","token":"should-not-be-here"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("permplan", req)
	if code != 2 {
		t.Fatalf("credential request exit = %d, want 2", code)
	}
	if strings.Contains(out+errOut, "should-not-be-here") {
		t.Fatalf("credential value echoed: %s %s", out, errOut)
	}
	for _, args := range [][]string{
		{"permplan"},
		{"permplan", "--spec", "x.json"},
		{"permplan", "--bogus"},
		{"permplan", "a.json", "b.json"},
	} {
		if code, _, _ := runCLI(args...); code != 2 {
			t.Fatalf("%v exit = %d, want 2", args, code)
		}
	}
}
