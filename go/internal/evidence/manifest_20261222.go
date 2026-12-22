package evidence

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
)

// WriteManifest builds the packverify hash-chain
// manifest over every file already in dir and writes it
// to dir/manifest.json (2026-12-22). It must be called
// LAST, after all pack artefacts are on disk: any file
// written or edited afterwards is not covered and makes
// packverify.VerifyDir fail, by design.
//
// Wiring (parent decides; deliberately NOT wired here):
// evidence packs have a single writer choke point,
// writeEvidencePack in cmd/b0la-hunt3r/replay_cmd.go
// (callers: replay_cmd.go, write_cmd.go, action_cmd.go).
// The exact call site is the end of that function,
// replacing its final "return nil" after the artefact
// write loop:
//
//	for name, data := range files {
//		... os.WriteFile(filepath.Join(dir, name), data, mode) ...
//	}
//	if _, err := evidence.WriteManifest(dir); err != nil {
//		return err
//	}
//	return nil
//
// That one insertion covers all three commands; no
// other writer emits a pack directory. (report_cmd.go
// and main.go write standalone report files, not packs,
// so they get no manifest.)
//
// Safety: a symlinked or non-regular pre-existing
// manifest.json is refused rather than followed —
// packverify.BuildFromDir excludes the manifest by name,
// so without this check WriteFile would happily write
// through a planted link to outside the pack. A regular
// existing manifest is overwritten, so re-running on an
// unchanged pack is idempotent (identical bytes).
func WriteManifest(dir string) (packverify.Manifest, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return packverify.Manifest{}, fmt.Errorf("evidence: manifest: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return packverify.Manifest{}, fmt.Errorf("evidence: manifest: %s is not a real directory; refusing", dir)
	}
	manifestPath := filepath.Join(dir, packverify.ManifestFile)
	if existing, err := os.Lstat(manifestPath); err == nil {
		if !existing.Mode().IsRegular() {
			return packverify.Manifest{}, fmt.Errorf("evidence: manifest: %s exists and is not a regular file; refusing to follow it", manifestPath)
		}
	} else if !os.IsNotExist(err) {
		return packverify.Manifest{}, fmt.Errorf("evidence: manifest: %w", err)
	}

	manifest, err := packverify.BuildFromDir(dir)
	if err != nil {
		return packverify.Manifest{}, err
	}
	raw, err := manifest.Marshal()
	if err != nil {
		return packverify.Manifest{}, err
	}
	if err := os.WriteFile(manifestPath, raw, 0o644); err != nil {
		return packverify.Manifest{}, fmt.Errorf("evidence: write manifest: %w", err)
	}
	return manifest, nil
}
