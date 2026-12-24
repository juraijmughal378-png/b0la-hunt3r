package evidence

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
)

// Adversarial review (2026-12-23, hardlink/symlink):
// SealManifest sealed a hardlinked artefact — hashing
// an outside inode into the manifest and blessing it at
// verify time — and a pack path of the form "link/.."
// was lexically Cleaned to "." so the seal landed in
// the working directory instead of the named tree.

func TestReviewSealManifestRefusesHardlinkedArtefact(t *testing.T) {
	dir := manifestTestPackDir(t)
	outside := filepath.Join(t.TempDir(), "outside.md")
	if err := os.WriteFile(outside, []byte("# outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, packverify.ReportFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, filepath.Join(dir, packverify.ReportFile)); err != nil {
		t.Skipf("hardlink unavailable: %v", err)
	}
	if _, err := SealManifest(dir, false); err == nil ||
		!strings.Contains(err.Error(), "hardlink") {
		t.Fatalf("SealManifest(hardlinked report.md) = %v; want hardlink refusal", err)
	}
	if _, err := WriteManifest(dir); err == nil {
		t.Fatal("WriteManifest sealed a hardlinked artefact")
	}
	if _, err := os.Lstat(filepath.Join(dir, packverify.ManifestFile)); !os.IsNotExist(err) {
		t.Fatalf("refused seal left a manifest (err=%v)", err)
	}
	raw, _ := os.ReadFile(outside)
	if string(raw) != "# outside\n" {
		t.Fatalf("outside file modified: %q", raw)
	}
	// Replacing the alias with a real copy seals cleanly.
	if err := os.Remove(filepath.Join(dir, packverify.ReportFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, packverify.ReportFile),
		[]byte("# outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SealManifest(dir, false); err != nil {
		t.Fatalf("SealManifest after de-aliasing: %v", err)
	}
	if res := packverify.VerifyDir(dir); !res.Valid {
		t.Fatalf("sealed pack does not verify: %v", res.Problems)
	}
}

func TestReviewSealManifestDotDotDoesNotSealLexicalPack(t *testing.T) {
	// From base/b/work, "../link/../../pack" names
	// base/else/pack by kernel resolution (link ->
	// base/else/deep/sub), but lexical Clean collapses
	// it to base/pack — a sealable pack that must not
	// be sealed instead of the named tree.
	fixture := manifestTestPackDir(t)
	base := t.TempDir()
	pack := filepath.Join(base, "pack")
	work := filepath.Join(base, "b", "work")
	if err := os.MkdirAll(pack, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(base, "else", "deep", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		packverify.PackFile, packverify.ReportFile, packverify.ReplayFile,
		"report.html", "report.sarif",
	} {
		raw, err := os.ReadFile(filepath.Join(fixture, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pack, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(base, "b", "link")
	if err := os.Symlink(filepath.Join(base, "else", "deep", "sub"), link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	prev, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(work); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(prev) })

	if _, err := SealManifest("../link/../../pack", false); err == nil {
		t.Fatal("SealManifest(../link/../../pack) sealed the lexical pack")
	}
	if _, err := os.Lstat(filepath.Join(pack, packverify.ManifestFile)); !os.IsNotExist(err) {
		t.Fatalf("manifest escaped into the lexical pack (err=%v)", err)
	}
}
