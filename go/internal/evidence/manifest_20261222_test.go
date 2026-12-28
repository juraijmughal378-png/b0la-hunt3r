package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// manifestTestPackDir writes a minimal valid pack
// directory shaped like writeEvidencePack's output,
// including the optional HTML/SARIF extras.
func manifestTestPackDir(t *testing.T) string {
	t.Helper()
	const hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	ex := func(role, identity string) proofcontract.Exchange {
		return proofcontract.Exchange{
			Role: role, Identity: identity, Method: "GET",
			URL: "http://127.0.0.1:8888/notes/42", Status: 200,
			RequestSHA256: hash, ResponseSHA256: hash,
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
		Canary:     proofcontract.Canary{MarkerSHA256: hash},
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
	raw, err := json.MarshalIndent(pack, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	files := map[string][]byte{
		"evidence-pack.json": append(raw, '\n'),
		"report.md":          []byte("# report\n"),
		"report.html":        []byte("<html></html>\n"),
		// Minimal SARIF shape: "{}" stopped being a
		// sealable artefact in the 2026-12-28 second
		// pass garbage bar (no version, not a log).
		"report.sarif": []byte("{\"version\":\"2.1.0\"}\n"),
		"replay.sh":    []byte("#!/bin/sh\n"),
	}
	for name, data := range files {
		mode := os.FileMode(0o644)
		if name == "replay.sh" {
			mode = 0o755
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, mode); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestWriteManifestCoversPackAndVerifies(t *testing.T) {
	dir := manifestTestPackDir(t)
	manifest, err := WriteManifest(dir)
	if err != nil {
		t.Fatalf("WriteManifest: %v", err)
	}
	if len(manifest.Files) != 5 {
		t.Fatalf("manifest covers %d files, want 5 (incl. html/sarif): %+v", len(manifest.Files), manifest.Files)
	}
	for _, e := range manifest.Files {
		if e.Name == packverify.ManifestFile {
			t.Fatal("manifest must not list itself")
		}
	}
	if res := packverify.VerifyDir(dir); !res.Valid {
		t.Fatalf("pack with emitted manifest must verify: %v", res.Problems)
	}

	// Idempotent: a second call on the unchanged pack
	// rewrites byte-identical manifest.json.
	first, err := os.ReadFile(filepath.Join(dir, packverify.ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := WriteManifest(dir); err != nil {
		t.Fatalf("second WriteManifest: %v", err)
	}
	second, err := os.ReadFile(filepath.Join(dir, packverify.ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatalf("manifest not idempotent:\n%s\n---\n%s", first, second)
	}
}

func TestWriteManifestDetectsLaterTamper(t *testing.T) {
	dir := manifestTestPackDir(t)
	if _, err := WriteManifest(dir); err != nil {
		t.Fatal(err)
	}
	// Editing an artefact after emission (the replay.sh
	// swap the manifest exists to catch) breaks VerifyDir.
	if err := os.WriteFile(filepath.Join(dir, "replay.sh"), []byte("#!/bin/sh\ncurl evil.example\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	res := packverify.VerifyDir(dir)
	if res.Valid {
		t.Fatal("tampered pack must not verify")
	}
	joined := strings.Join(res.Problems, "\n")
	if !strings.Contains(joined, "replay.sh") {
		t.Fatalf("problems must name the tampered file: %v", res.Problems)
	}
}

func TestWriteManifestRefusesBadDirs(t *testing.T) {
	if _, err := WriteManifest(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing dir must error")
	}
	if _, err := WriteManifest(t.TempDir()); err == nil {
		t.Fatal("empty dir must error (nothing to cover)")
	}

	// A planted manifest.json symlink must not be
	// followed out of the pack.
	dir := manifestTestPackDir(t)
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.Symlink(outside, filepath.Join(dir, packverify.ManifestFile)); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := WriteManifest(dir); err == nil {
		t.Fatal("symlinked manifest.json must be refused")
	}
	if _, err := os.Lstat(outside); !os.IsNotExist(err) {
		t.Fatalf("write escaped the pack through the symlink (lstat err=%v)", err)
	}
}
