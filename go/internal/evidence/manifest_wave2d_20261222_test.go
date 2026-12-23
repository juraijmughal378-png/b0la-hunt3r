package evidence

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
)

// Wave 2D (2026-12-22) sealing edges: WriteManifest
// sealed whatever happened to be in the directory — an
// incomplete pack (no replay.sh) sealed happily and only
// failed later at verify time, and a stray file in a
// reused output directory (notes, a stale artefact from
// a previous pack) was silently bound into the pack and
// would travel with it. Sealing must refuse both, and
// must not leave a manifest behind when it refuses.
func TestWave2DWriteManifestRefusesIncompletePack(t *testing.T) {
	for _, drop := range []string{"evidence-pack.json", "replay.sh", "report.md"} {
		dir := manifestTestPackDir(t)
		if err := os.Remove(filepath.Join(dir, drop)); err != nil {
			t.Fatal(err)
		}
		if _, err := WriteManifest(dir); err == nil {
			t.Errorf("WriteManifest sealed a pack missing %s", drop)
		}
		if _, err := os.Lstat(filepath.Join(dir, packverify.ManifestFile)); !os.IsNotExist(err) {
			t.Errorf("refused sealing (missing %s) left a manifest behind", drop)
		}
	}
}

func TestWave2DWriteManifestRefusesStrayFiles(t *testing.T) {
	for _, stray := range []string{"notes.txt", "old-report.html", ".env"} {
		dir := manifestTestPackDir(t)
		if err := os.WriteFile(filepath.Join(dir, stray), []byte("stray\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := WriteManifest(dir); err == nil {
			t.Errorf("WriteManifest sealed stray file %s into the pack", stray)
		}
		if _, err := os.Lstat(filepath.Join(dir, packverify.ManifestFile)); !os.IsNotExist(err) {
			t.Errorf("refused sealing (stray %s) left a manifest behind", stray)
		}
	}
}
