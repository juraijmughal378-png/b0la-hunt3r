package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Wave 20C (2026-12-22): evidence-pack symlink write
// escape. writeEvidencePack checked the pack directory
// by path (Lstat refuse-symlink/refuse-non-empty), then
// MkdirAll + per-artefact path writes + a path-based
// manifest seal — every step re-resolved and followed
// the directory component, so a link planted at (or
// swapped onto) the pack path redirected the whole
// pack outside the operator's chosen tree. WritePack
// anchors the directory by descriptor instead.

func wave20cPack(t *testing.T) Pack {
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
	contract := proofcontract.Pack{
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
		Redaction: proofcontract.Redaction{
			Attested: true, Fields: []string{"authorization", "cookie", "canary_marker"},
		},
		Remediation: "Scope the object lookup by owner.",
	}
	raw, err := json.MarshalIndent(contract, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return Pack{
		Contract:     contract,
		ContractJSON: append(raw, '\n'),
		Markdown:     "# report\n",
		HTML:         "<html></html>\n",
		ReplayScript: "#!/bin/sh\n",
	}
}

func TestWave20CWritePackWritesSealedPack(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "finding-1-get-notes")
	if err := WritePack(dir, wave20cPack(t)); err != nil {
		t.Fatalf("WritePack: %v", err)
	}
	for _, name := range []string{
		packverify.PackFile, packverify.ReportFile, packverify.ReplayFile,
		"report.html", "report.sarif", packverify.ManifestFile,
	} {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() {
			t.Fatalf("%s missing or not regular: %v, %v", name, info, err)
		}
	}
	info, err := os.Stat(filepath.Join(dir, packverify.ReplayFile))
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("replay.sh mode = %v, %v; want 0755", info.Mode(), err)
	}
	if res := packverify.VerifyDir(dir); !res.Valid {
		t.Fatalf("written pack must verify: %v", res.Problems)
	}
}

func TestWave20CWritePackRefusesPlantedPackDirSymlink(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "finding-1-get-notes")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := WritePack(link, wave20cPack(t)); err == nil {
		t.Fatal("WritePack wrote through a planted pack-dir symlink")
	}
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("pack artefacts escaped into the link target: %v", entries)
	}
	// The link itself is left as planted, not replaced.
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("planted link was disturbed: %v, %v", info, err)
	}
}

func TestWave20CWritePackRefusesNonEmptyAndFilePaths(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "pack")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// A pre-planted artefact symlink makes the dir
	// non-empty, so the pack is refused before any
	// write can reach its target.
	outside := filepath.Join(base, "outside.txt")
	if err := os.Symlink(outside, filepath.Join(dir, packverify.ReportFile)); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := WritePack(dir, wave20cPack(t)); err == nil {
		t.Fatal("WritePack overwrote a non-empty pack dir")
	}
	if _, err := os.Lstat(outside); !os.IsNotExist(err) {
		t.Fatalf("write escaped through planted artefact symlink (err=%v)", err)
	}

	filePath := filepath.Join(base, "pack-file")
	if err := os.WriteFile(filePath, []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WritePack(filePath, wave20cPack(t)); err == nil {
		t.Fatal("WritePack accepted a regular file as the pack dir")
	}
	raw, err := os.ReadFile(filePath)
	if err != nil || string(raw) != "keep\n" {
		t.Fatalf("file at pack path was modified: %q, %v", raw, err)
	}
}

// Ancestors above the pack directory are the operator's
// chosen location: a symlinked --out-dir still receives
// the pack (anchoring starts at the pack directory
// itself, the component a planted link can occupy).
func TestWave20CWritePackAllowsSymlinkedOutDir(t *testing.T) {
	base := t.TempDir()
	realOut := filepath.Join(base, "real-out")
	if err := os.Mkdir(realOut, 0o755); err != nil {
		t.Fatal(err)
	}
	linkOut := filepath.Join(base, "out")
	if err := os.Symlink(realOut, linkOut); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	dir := filepath.Join(linkOut, "finding-1-get-notes")
	if err := WritePack(dir, wave20cPack(t)); err != nil {
		t.Fatalf("WritePack under symlinked out-dir: %v", err)
	}
	if res := packverify.VerifyDir(filepath.Join(realOut, "finding-1-get-notes")); !res.Valid {
		t.Fatalf("pack under symlinked out-dir must verify: %v", res.Problems)
	}
}

// WriteManifest on a symlinked pack directory refuses
// instead of sealing the link target (the
// verify-pack --write-manifest path).
func TestWave20CWriteManifestRefusesSymlinkedDir(t *testing.T) {
	real := manifestTestPackDir(t)
	link := filepath.Join(t.TempDir(), "pack-link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := WriteManifest(link); err == nil {
		t.Fatal("WriteManifest sealed through a pack-dir symlink")
	}
	if _, err := os.Lstat(filepath.Join(real, packverify.ManifestFile)); !os.IsNotExist(err) {
		t.Fatalf("manifest escaped into the link target (err=%v)", err)
	}
}
