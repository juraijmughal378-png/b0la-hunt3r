package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// runVerifyPack calls cmdVerifyPack directly: dispatch
// wiring (CLI 195) is the parent's step, so these tests
// must not depend on run() knowing verify-pack yet.
func runVerifyPack(args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := cmdVerifyPack(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

const verifyPackTestHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func verifyPackFixtureJSON(t *testing.T) []byte {
	t.Helper()
	ex := func(role, identity string) proofcontract.Exchange {
		return proofcontract.Exchange{
			Role: role, Identity: identity, Method: "GET",
			URL: "http://127.0.0.1:8888/notes/42", Status: 200,
			RequestSHA256: verifyPackTestHash, ResponseSHA256: verifyPackTestHash,
			Redacted: true,
		}
	}
	pack := proofcontract.Pack{
		SchemaVersion: proofcontract.SchemaVersion,
		Tool:          proofcontract.Tool{Name: "b0la-hunt3r", Version: "0.1.0"},
		Finding: proofcontract.Finding{
			Title:    "BOLA: bob accessed alice's private object",
			Severity: "high", OWASP: "API1:2023", CWE: "CWE-639",
		},
		Identities: proofcontract.Identities{Owner: "alice", AccessedAs: "bob"},
		Canary:     proofcontract.Canary{MarkerSHA256: verifyPackTestHash},
		Exchanges: []proofcontract.Exchange{
			ex(proofcontract.RoleOwnerBaseline, "alice"),
			ex(proofcontract.RoleAccessed, "bob"),
			ex(proofcontract.RoleReproduction, "bob"),
		},
		Oracle:       proofcontract.Oracle{Verdict: proofcontract.VerdictConfirmed, Rule: "canary_marker_match"},
		Reproduction: proofcontract.Reproduction{Runs: 2, SecondRunConfirmed: true},
		Safety: proofcontract.Safety{
			ScopeHosts: []string{"127.0.0.1:8888"}, Methods: []string{"GET"},
			WritesExcluded: true,
		},
		Redaction:   proofcontract.Redaction{Attested: true, Fields: []string{"authorization", "cookie", "canary_marker"}},
		Remediation: "Scope the object lookup by owner.",
	}
	if res := proofcontract.Validate(pack); !res.Valid {
		t.Fatalf("fixture pack must be valid: %v", res.Problems)
	}
	raw, err := json.MarshalIndent(pack, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

// verifyPackTempDir writes a complete, contract-valid
// pack (no manifest) into a temp dir.
func verifyPackTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string][]byte{
		packverify.PackFile:   verifyPackFixtureJSON(t),
		packverify.ReportFile: []byte("# BOLA finding\n"),
		packverify.ReplayFile: []byte("#!/bin/sh\ncurl -sS http://127.0.0.1:8888/notes/42\n"),
		"report.html":         []byte("<html></html>\n"),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestVerifyPackWriteManifestThenVerifyPasses(t *testing.T) {
	dir := verifyPackTempDir(t)

	// Before sealing, verification fails plainly (exit 1,
	// not a usage error): the pack has no manifest.
	code, out, _ := runVerifyPack(dir)
	if code != 1 || !strings.Contains(out, "FAILED") ||
		!strings.Contains(out, "no integrity manifest") {
		t.Fatalf("unsealed verify exit=%d out=%s, want 1 naming the missing manifest", code, out)
	}

	code, out, errOut := runVerifyPack("--write-manifest", dir)
	if code != 0 || !strings.Contains(out, "wrote manifest.json covering 4 file(s)") ||
		!strings.Contains(out, "mode 0600") {
		t.Fatalf("write-manifest exit=%d out=%s err=%s", code, out, errOut)
	}
	info, err := os.Stat(filepath.Join(dir, packverify.ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("manifest mode=%v, want 0600", info.Mode().Perm())
	}

	code, out, _ = runVerifyPack(dir)
	if code != 0 || !strings.Contains(out, "verified: 4 file(s) match manifest.json") ||
		!strings.Contains(out, "unsigned") {
		t.Fatalf("verify exit=%d out=%s, want 0 verified with the unsigned note", code, out)
	}

	// --json verify shape: valid, coverage, chain, and an
	// empty (non-null) problems list.
	code, out, _ = runVerifyPack("--json", dir)
	var view verifyPackView
	if code != 0 || json.Unmarshal([]byte(out), &view) != nil {
		t.Fatalf("verify json exit=%d out=%s", code, out)
	}
	if !view.Valid || view.Files != 4 || len(view.ChainSHA256) != 64 ||
		view.Problems == nil || len(view.Problems) != 0 {
		t.Fatalf("verify json view=%+v", view)
	}
}

func TestVerifyPackWriteManifestRefusesOverwriteWithoutForce(t *testing.T) {
	dir := verifyPackTempDir(t)
	if code, _, errOut := runVerifyPack("--write-manifest", dir); code != 0 {
		t.Fatalf("first write exit=%d err=%s", code, errOut)
	}
	before, err := os.ReadFile(filepath.Join(dir, packverify.ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	// Second write without --force: exit 2, manifest
	// byte-identical afterwards.
	code, _, errOut := runVerifyPack("--write-manifest", dir)
	if code != 2 || !strings.Contains(errOut, "already exists") ||
		!strings.Contains(errOut, "--force") {
		t.Fatalf("overwrite exit=%d err=%s, want 2 refusing", code, errOut)
	}
	after, err := os.ReadFile(filepath.Join(dir, packverify.ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("refused overwrite must not change the manifest")
	}
	// --force re-seals (here over identical bytes) and
	// reports via the write JSON shape, which carries no
	// "valid" claim.
	code, out, errOut := runVerifyPack("--write-manifest", "--force", "--json", dir)
	var wview verifyPackWriteView
	if code != 0 || json.Unmarshal([]byte(out), &wview) != nil {
		t.Fatalf("force write exit=%d out=%s err=%s", code, out, errOut)
	}
	if !wview.Written || wview.Manifest != packverify.ManifestFile ||
		wview.Files != 4 || len(wview.ChainSHA256) != 64 {
		t.Fatalf("force write view=%+v", wview)
	}
	if strings.Contains(out, `"valid"`) {
		t.Fatalf("write json must not claim validity: %s", out)
	}
	if code, out, _ := runVerifyPack(dir); code != 0 {
		t.Fatalf("verify after force exit=%d out=%s", code, out)
	}
}

func TestVerifyPackTamperedFileFailsWithExit1(t *testing.T) {
	dir := verifyPackTempDir(t)
	if code, _, errOut := runVerifyPack("--write-manifest", dir); code != 0 {
		t.Fatalf("write exit=%d err=%s", code, errOut)
	}
	// Tamper after sealing: replay.sh pointed elsewhere.
	if err := os.WriteFile(filepath.Join(dir, packverify.ReplayFile),
		[]byte("#!/bin/sh\ncurl http://evil.example/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runVerifyPack(dir)
	if code != 1 || !strings.Contains(out, "FAILED") ||
		!strings.Contains(out, packverify.ReplayFile) {
		t.Fatalf("tampered verify exit=%d out=%s, want 1 naming replay.sh", code, out)
	}
	// The tampered contents are never echoed.
	if strings.Contains(out, "evil.example") {
		t.Fatalf("verify output echoes file contents: %s", out)
	}
	code, out, _ = runVerifyPack("--json", dir)
	var view verifyPackView
	if code != 1 || json.Unmarshal([]byte(out), &view) != nil ||
		view.Valid || len(view.Problems) == 0 {
		t.Fatalf("tampered json exit=%d out=%s, want 1 invalid with problems", code, out)
	}
}

func TestVerifyPackMissingDirAndUsageErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-pack")
	for _, argv := range [][]string{
		{missing},
		{"--write-manifest", missing},
		{"--json", missing},
	} {
		code, _, errOut := runVerifyPack(argv...)
		if code != 2 || !strings.Contains(errOut, "does not exist") {
			t.Fatalf("runVerifyPack(%v) exit=%d err=%s, want 2 missing dir", argv, code, errOut)
		}
		if strings.Contains(errOut, missing) {
			t.Fatalf("runVerifyPack(%v) echoes the supplied path: %s", argv, errOut)
		}
	}
	// A regular file is not a pack directory.
	file := filepath.Join(t.TempDir(), "pack.json")
	if err := os.WriteFile(file, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runVerifyPack(file); code != 2 {
		t.Fatalf("file-as-dir exit=%d, want 2", code)
	}

	dir := verifyPackTempDir(t)
	for _, argv := range [][]string{
		{},
		{dir, dir},
		{"--json", "--json", dir},
		{"--write-manifest", "--write-manifest", dir},
		{"--force", dir}, // --force without --write-manifest
		{"--bogus=should-not-echo", dir},
		{"--bogus", dir},
		{dir, "--bogus=should-not-echo"},
	} {
		code, _, errOut := runVerifyPack(argv...)
		if code != 2 || strings.Contains(errOut, "should-not-echo") ||
			!strings.Contains(errOut, "usage:") {
			t.Fatalf("runVerifyPack(%v) exit=%d err=%s, want 2 usage without echo", argv, code, errOut)
		}
	}
	// No usage error above may have sealed the pack.
	if _, err := os.Lstat(filepath.Join(dir, packverify.ManifestFile)); !os.IsNotExist(err) {
		t.Fatalf("usage errors must not write a manifest (stat err=%v)", err)
	}
}

func TestVerifyPackWriteManifestRefusesIncompletePack(t *testing.T) {
	dir := verifyPackTempDir(t)
	if err := os.Remove(filepath.Join(dir, packverify.ReplayFile)); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runVerifyPack("--write-manifest", dir)
	if code != 2 || !strings.Contains(errOut, packverify.ReplayFile) {
		t.Fatalf("incomplete write exit=%d err=%s, want 2 naming replay.sh", code, errOut)
	}
	if _, err := os.Lstat(filepath.Join(dir, packverify.ManifestFile)); !os.IsNotExist(err) {
		t.Fatalf("incomplete pack must not be sealed (stat err=%v)", err)
	}
}
