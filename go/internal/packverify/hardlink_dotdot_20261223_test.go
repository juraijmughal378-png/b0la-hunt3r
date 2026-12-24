package packverify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Adversarial review (2026-12-23, hardlink/symlink):
// VerifyDir/BuildFromDir accepted hardlinked artefacts
// and a hardlinked manifest whose bytes matched — an
// alias to an inode outside the pack verified as if it
// were the sealed file — while VerifyDir("link/.")
// refused the operator's explicit pack-dir link that
// VerifyDir("link") resolves once and accepts.

func TestReviewVerifyRefusesHardlinkedArtefactAndManifest(t *testing.T) {
	dir := writePackDir(t, packFiles(t), true)
	if res := VerifyDir(dir); !res.Valid {
		t.Fatalf("fixture pack must verify: %v", res.Problems)
	}
	// Same bytes, now via a hardlink to an outside inode.
	outside := filepath.Join(t.TempDir(), "outside.md")
	raw, err := os.ReadFile(filepath.Join(dir, ReportFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, ReportFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, filepath.Join(dir, ReportFile)); err != nil {
		t.Skipf("hardlink unavailable: %v", err)
	}
	res := VerifyDir(dir)
	if res.Valid || !strings.Contains(strings.Join(res.Problems, "\n"), "hardlink") {
		t.Fatalf("VerifyDir(hardlinked artefact) = %+v; want hardlink problem", res)
	}
	if _, err := BuildFromDir(dir); err == nil ||
		!strings.Contains(err.Error(), "hardlink") {
		t.Fatalf("BuildFromDir(hardlinked artefact) = %v; want hardlink refusal", err)
	}

	// Hardlinked manifest with byte-identical content.
	dir2 := writePackDir(t, packFiles(t), true)
	outsideManifest := filepath.Join(t.TempDir(), "manifest-copy.json")
	raw, err = os.ReadFile(filepath.Join(dir2, ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideManifest, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir2, ManifestFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outsideManifest, filepath.Join(dir2, ManifestFile)); err != nil {
		t.Fatal(err)
	}
	res = VerifyDir(dir2)
	if res.Valid || !strings.Contains(strings.Join(res.Problems, "\n"), "hardlink") {
		t.Fatalf("VerifyDir(hardlinked manifest) = %+v; want hardlink problem", res)
	}
}

func TestReviewVerifySymlinkedPackDirDotSuffix(t *testing.T) {
	dir := writePackDir(t, packFiles(t), true)
	link := filepath.Join(t.TempDir(), "pack-link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	for _, path := range []string{link, link + "/", link + "/.", link + "/./"} {
		if res := VerifyDir(path); !res.Valid {
			t.Errorf("VerifyDir(%q) = %+v; want valid", path, res)
		}
		if _, err := BuildFromDir(path); err != nil {
			t.Errorf("BuildFromDir(%q): %v", path, err)
		}
	}
}
