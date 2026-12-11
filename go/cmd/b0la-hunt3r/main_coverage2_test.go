package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Coverage hardening, 2026-12-11 extra session, round 2.
// The main package's remaining reachable gaps were the
// record/login/bench/exposure/import-har error paths:
// flag-parser edges, missing files, empty exports and
// the --headers spelling. main() itself stays
// uncovered by design — the test harness calls run()
// directly.
func TestParseRecordFlagsEdges(t *testing.T) {
	var errBuf bytes.Buffer
	const usage = "usage: test record"
	// --headers is accepted and returned.
	_, _, _, _, urls, workers, headers, ok := parseRecordFlags([]string{
		"--headers", "--flows", "f.yaml", "--creds", "c.yaml", "--out-dir", "o", "https://x.test/a",
	}, usage, &errBuf)
	if !ok || !headers || workers != 1 || len(urls) != 1 {
		t.Fatalf("headers parse = (%v, %v, %d, %v)", ok, headers, workers, urls)
	}
	// An unknown flag is rejected.
	if _, _, _, _, _, _, _, ok := parseRecordFlags([]string{"--bogus"}, usage, &errBuf); ok {
		t.Fatalf("unknown flag accepted")
	}
	// A flag with no value is rejected.
	if _, _, _, _, _, _, _, ok := parseRecordFlags([]string{"--flows"}, usage, &errBuf); ok {
		t.Fatalf("valueless flag accepted")
	}
	// A bad --workers value is rejected.
	if _, _, _, _, _, _, _, ok := parseRecordFlags([]string{"--workers", "0", "--flows", "f", "--creds", "c", "--out-dir", "o"}, usage, &errBuf); ok {
		t.Fatalf("workers 0 accepted")
	}
	// Missing a required flag is rejected.
	if _, _, _, _, _, _, _, ok := parseRecordFlags([]string{"--flows", "f", "--creds", "c"}, usage, &errBuf); ok {
		t.Fatalf("missing --out-dir accepted")
	}
}

func TestRecordFlagErrors(t *testing.T) {
	dir := t.TempDir()
	// No seed URLs at all.
	if code, _, _ := runCLI("record", "--flows", "f.yaml", "--creds", "c.yaml", "--out-dir", dir); code != 2 {
		t.Fatalf("no URLs: exit = %d, want 2", code)
	}
	// A missing seeds file aborts before login.
	if code, _, errOut := runCLI("record", "--flows", "f.yaml", "--creds", "c.yaml", "--out-dir", dir, "--seeds-file", filepath.Join(dir, "nope.txt"), "https://x.test/a"); code != 2 || !strings.Contains(errOut, "cannot read seeds file") {
		t.Fatalf("seeds: exit = %d, stderr = %q", code, errOut)
	}
	// A missing flows file aborts in loadManager.
	if code, _, errOut := runCLI("record", "--flows", filepath.Join(dir, "nope.yaml"), "--creds", "c.yaml", "--out-dir", dir, "https://x.test/a"); code != 2 || !strings.Contains(errOut, "cannot load login flows") {
		t.Fatalf("flows: exit = %d, stderr = %q", code, errOut)
	}
}

func TestBenchExportErrors(t *testing.T) {
	if code, _, errOut := runCLI("bench", filepath.Join(t.TempDir(), "nope.json")); code != 2 || !strings.Contains(errOut, "cannot read export") {
		t.Fatalf("missing export: exit = %d, stderr = %q", code, errOut)
	}
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, []byte(`[]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI("bench", empty); code != 2 || !strings.Contains(errOut, "no exchanges") {
		t.Fatalf("empty export: exit = %d, stderr = %q", code, errOut)
	}
}

func TestExposureExportErrors(t *testing.T) {
	dir := t.TempDir()
	specPath := filepath.Join(dir, "spec.json")
	if err := os.WriteFile(specPath, []byte(`{"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// No export at all: usage.
	if code, _, _ := runCLI("exposure", "--spec", specPath); code != 2 {
		t.Fatalf("no export: exit = %d, want 2", code)
	}
	// An unreadable export: load error.
	if code, _, errOut := runCLI("exposure", "--spec", specPath, filepath.Join(dir, "nope.json")); code != 2 || !strings.Contains(errOut, "cannot read export") {
		t.Fatalf("missing export: exit = %d, stderr = %q", code, errOut)
	}
}

func TestImportHarHeaders(t *testing.T) {
	dir := t.TempDir()
	harPath := filepath.Join(dir, "capture.har")
	if err := os.WriteFile(harPath, []byte(`{"log": {"entries": []}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "out.json")
	code, out, errOut := runCLI("import-har", harPath, "--as", "alice", "--out", outPath, "--headers")
	if code != 0 {
		t.Fatalf("headers: exit = %d, stderr = %q", code, errOut)
	}
	if !strings.Contains(out, "header names/presence") {
		t.Fatalf("headers stdout = %q", out)
	}
	outPath2 := filepath.Join(dir, "out2.json")
	code, out, errOut = runCLI("import-har", harPath, "--as", "alice", "--out", outPath2)
	if code != 0 {
		t.Fatalf("no headers: exit = %d, stderr = %q", code, errOut)
	}
	if !strings.Contains(out, "were dropped") {
		t.Fatalf("no-headers stdout = %q", out)
	}
	// Missing flags: usage.
	if code, _, _ := runCLI("import-har", harPath); code != 2 {
		t.Fatalf("missing flags: exit = %d, want 2", code)
	}
}

func TestLoginMissingFlows(t *testing.T) {
	dir := t.TempDir()
	code, _, errOut := runCLI("login", "--flows", filepath.Join(dir, "nope.yaml"), "--creds", "c.yaml", "--out", filepath.Join(dir, "ids.yaml"))
	if code != 2 || !strings.Contains(errOut, "cannot load login flows") {
		t.Fatalf("login: exit = %d, stderr = %q", code, errOut)
	}
}
