package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
)

// Lane D (2026-12-23): verify-pack --write-manifest used
// to hash whatever was in the directory and write the
// manifest by path, bypassing the evidence artefact
// allowlist and anchored sealing — stray files were
// sealed into the pack and then verified, and a
// symlinked pack directory was sealed through into its
// target. A planted non-hash chain_sha256 also echoed
// verbatim into --json output.

func TestLaneDVerifyPackWriteManifestRefusesStray(t *testing.T) {
	dir := verifyPackTempDir(t)
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"),
		[]byte("stray\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runVerifyPack("--write-manifest", dir)
	if code != 2 || !strings.Contains(errOut, "stray") {
		t.Fatalf("stray seal exit=%d err=%s, want 2 refusing stray", code, errOut)
	}
	if _, err := os.Lstat(filepath.Join(dir, packverify.ManifestFile)); !os.IsNotExist(err) {
		t.Fatalf("stray seal left a manifest (err=%v)", err)
	}
	// Removing the stray lets the same pack seal and
	// verify cleanly.
	if err := os.Remove(filepath.Join(dir, "notes.txt")); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runVerifyPack("--write-manifest", dir); code != 0 {
		t.Fatalf("clean seal exit=%d err=%s", code, errOut)
	}
	if code, out, _ := runVerifyPack(dir); code != 0 {
		t.Fatalf("verify after clean seal exit=%d out=%s", code, out)
	}
}

func TestLaneDVerifyPackWriteManifestRefusesSymlinkedDir(t *testing.T) {
	dir := verifyPackTempDir(t)
	link := filepath.Join(t.TempDir(), "pack-link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	code, _, errOut := runVerifyPack("--write-manifest", link)
	if code != 2 || !strings.Contains(errOut, "symlink") {
		t.Fatalf("symlinked-dir seal exit=%d err=%s, want 2 refusing", code, errOut)
	}
	if _, err := os.Lstat(filepath.Join(dir, packverify.ManifestFile)); !os.IsNotExist(err) {
		t.Fatalf("manifest escaped into link target (err=%v)", err)
	}
	// Read-only verification through the operator's link
	// still works once the real directory is sealed.
	if code, _, errOut := runVerifyPack("--write-manifest", dir); code != 0 {
		t.Fatalf("seal real dir exit=%d err=%s", code, errOut)
	}
	if code, out, _ := runVerifyPack(link); code != 0 {
		t.Fatalf("verify via link exit=%d out=%s", code, out)
	}
}

func TestLaneDVerifyPackJSONDoesNotEchoPlantedChain(t *testing.T) {
	secret := "laned-fake-value-99"
	dir := verifyPackTempDir(t)
	if code, _, errOut := runVerifyPack("--write-manifest", dir); code != 0 {
		t.Fatalf("seal exit=%d err=%s", code, errOut)
	}
	raw, err := os.ReadFile(filepath.Join(dir, packverify.ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := packverify.ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	manifest.ChainSHA256 = "password=" + secret
	tampered, err := manifest.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, packverify.ManifestFile),
		tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runVerifyPack("--json", dir)
	if code != 1 || strings.Contains(out+errOut, secret) {
		t.Fatalf("tampered-chain json exit=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, `"valid": false`) {
		t.Fatalf("tampered-chain json out=%s, want valid false", out)
	}
}
