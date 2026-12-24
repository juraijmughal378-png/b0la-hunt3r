package evidence

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
)

// Lane D (2026-12-23) adversarial review. Bugs found:
// verify-pack --write-manifest bypassed this package's
// artefact allowlist and anchored sealing (stray files
// sealed and then verified, symlinked pack dirs sealed
// through, directory re-resolved between hashing and
// writing); WriteManifest truncated a hardlinked
// manifest.json in place, destroying the outside file
// sharing its inode; stray/entry names and the supplied
// pack path echoed raw into sealing errors.

func TestLaneDSealManifestStrayAndSecretNames(t *testing.T) {
	secret := "laned-fake-value-99"
	dir := manifestTestPackDir(t)
	stray := "password=" + secret + ".txt"
	if err := os.WriteFile(filepath.Join(dir, stray), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := SealManifest(dir, false)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("SealManifest stray = %v, want refusal without name echo", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, packverify.ManifestFile)); !os.IsNotExist(err) {
		t.Fatalf("refused seal left a manifest (err=%v)", err)
	}
	// WriteManifest's stray error must not echo either.
	if _, err := WriteManifest(dir); err == nil ||
		strings.Contains(err.Error(), secret) {
		t.Fatalf("WriteManifest stray = %v", err)
	}
	// A symlinked entry with a credential-shaped name:
	// refused without echoing the name.
	dir2 := manifestTestPackDir(t)
	if err := os.Symlink(filepath.Join(dir2, "report.md"),
		filepath.Join(dir2, stray)); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := SealManifest(dir2, false); err == nil ||
		strings.Contains(err.Error(), secret) {
		t.Fatalf("SealManifest symlinked entry = %v", err)
	}
}

func TestLaneDSealManifestExclusiveForceAndMode(t *testing.T) {
	dir := manifestTestPackDir(t)
	manifest, err := SealManifest(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Files) != 5 {
		t.Fatalf("sealed %d files, want 5 artefacts", len(manifest.Files))
	}
	info, err := os.Stat(filepath.Join(dir, packverify.ManifestFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("sealed manifest mode = %v, %v; want 0600", info, err)
	}
	if res := packverify.VerifyDir(dir); !res.Valid {
		t.Fatalf("sealed pack does not verify: %v", res.Problems)
	}
	before, _ := os.ReadFile(filepath.Join(dir, packverify.ManifestFile))
	if _, err := SealManifest(dir, false); !errors.Is(err, ErrManifestExists) {
		t.Fatalf("re-seal without force = %v, want ErrManifestExists", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, packverify.ManifestFile))
	if string(before) != string(after) {
		t.Fatal("refused re-seal changed the manifest")
	}
	if _, err := SealManifest(dir, true); err != nil {
		t.Fatalf("force re-seal: %v", err)
	}
	info, _ = os.Stat(filepath.Join(dir, packverify.ManifestFile))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("force-sealed manifest mode = %v, want 0600", info.Mode())
	}
}

func TestLaneDSealManifestSymlinkedDirRefused(t *testing.T) {
	dir := manifestTestPackDir(t)
	link := filepath.Join(t.TempDir(), "pack-link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := SealManifest(link, false); err == nil {
		t.Fatal("SealManifest sealed through a pack-dir symlink")
	}
	if _, err := os.Lstat(filepath.Join(dir, packverify.ManifestFile)); !os.IsNotExist(err) {
		t.Fatalf("manifest escaped into link target (err=%v)", err)
	}
	// A symlinked manifest entry is refused even with
	// force, and its target is untouched.
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, packverify.ManifestFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := SealManifest(dir, true); err == nil {
		t.Fatal("force seal replaced a symlinked manifest")
	}
	raw, _ := os.ReadFile(outside)
	if string(raw) != "keep\n" {
		t.Fatalf("symlink target modified: %q", raw)
	}
}

func TestLaneDWriteManifestHardlinkedManifest(t *testing.T) {
	dir := manifestTestPackDir(t)
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("keep-me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, filepath.Join(dir, packverify.ManifestFile)); err != nil {
		t.Skipf("hardlink unavailable: %v", err)
	}
	if _, err := WriteManifest(dir); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(outside)
	if string(raw) != "keep-me\n" {
		t.Fatalf("hardlinked outside file destroyed by seal: %q", raw)
	}
	if res := packverify.VerifyDir(dir); !res.Valid {
		t.Fatalf("pack sealed over hardlinked manifest does not verify: %v", res.Problems)
	}
	// Force seal over a hardlink likewise replaces the
	// entry, never the shared inode.
	if err := os.Remove(filepath.Join(dir, packverify.ManifestFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, filepath.Join(dir, packverify.ManifestFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := SealManifest(dir, true); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(outside)
	if string(raw) != "keep-me\n" {
		t.Fatalf("force seal destroyed hardlinked outside file: %q", raw)
	}
}
