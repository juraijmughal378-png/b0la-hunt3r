package evidence

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/safefile"
)

// packArtefacts is the complete set of files an evidence
// pack may contain (WritePack's output shape).
// WriteManifest refuses to seal anything else (wave 2D
// 2026-12-22): sealing whatever happened to be in a
// reused output directory silently bound stray files —
// notes, a stale artefact from a previous pack — into
// the pack to travel with it, and sealing an incomplete
// pack produced a manifest that only failed later at
// verify time instead of at the write that caused it.
var packArtefacts = map[string]bool{
	packverify.PackFile:   true,
	packverify.ReplayFile: true,
	packverify.ReportFile: true,
	"report.html":         true,
	"report.sarif":        true,
}

// WriteManifest builds the packverify hash-chain
// manifest over every artefact already in dir and
// writes it to dir/manifest.json (2026-12-22). It must
// be called LAST, after all pack artefacts are on disk:
// any file written or edited afterwards is not covered
// and makes packverify.VerifyDir fail, by design.
// WritePack is the normal caller and seals through the
// same anchored descriptor it wrote the artefacts
// into; this entry point (verify-pack
// --write-manifest) anchors dir itself.
//
// Safety (wave 20C, 2026-12-22): dir is opened once,
// final component O_NOFOLLOW, and the artefact reads
// and the manifest write all happen relative to that
// descriptor. The previous shape — Lstat dir, read
// artefacts by path, O_NOFOLLOW only the manifest's
// final component — still followed the directory
// component on every operation, so a pack directory
// swapped for a symlink after the Lstat sealed (and
// wrote manifest.json into) the link's target. A
// symlinked or non-regular pre-existing manifest.json
// is likewise refused rather than followed. A regular
// existing manifest is overwritten, so re-running on
// an unchanged pack is idempotent (identical bytes).
func WriteManifest(dir string) (packverify.Manifest, error) {
	d, err := safefile.OpenDir(dir)
	if err != nil {
		return packverify.Manifest{}, fmt.Errorf("evidence: manifest: %w", err)
	}
	defer d.Close()
	return writeManifestIn(d)
}

// writeManifestIn seals the anchored pack directory d.
func writeManifestIn(d *safefile.Dir) (packverify.Manifest, error) {
	if existing, err := d.StatEntry(packverify.ManifestFile); err == nil {
		if !existing.Mode().IsRegular() {
			return packverify.Manifest{}, fmt.Errorf("evidence: manifest: %s exists and is not a regular file; refusing to follow it", packverify.ManifestFile)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		// A symlink entry fails the anchored open
		// (ELOOP) rather than reporting its target:
		// that is a refusal, not a missing manifest.
		return packverify.Manifest{}, fmt.Errorf("evidence: manifest: %s exists and is not a regular file; refusing to follow it", packverify.ManifestFile)
	}

	files, err := readPackArtefacts(d)
	if err != nil {
		return packverify.Manifest{}, err
	}
	manifest, err := packverify.BuildManifest(files)
	if err != nil {
		return packverify.Manifest{}, err
	}
	covered := map[string]bool{}
	var stray []string
	for _, e := range manifest.Files {
		covered[e.Name] = true
		if !packArtefacts[e.Name] {
			stray = append(stray, e.Name)
		}
	}
	if len(stray) > 0 {
		sort.Strings(stray)
		return packverify.Manifest{}, fmt.Errorf(
			"evidence: manifest: refusing to seal stray file(s) %s into the pack; remove them or use a clean output directory",
			strings.Join(stray, ", "))
	}
	for _, req := range []string{packverify.PackFile, packverify.ReplayFile, packverify.ReportFile} {
		if !covered[req] {
			return packverify.Manifest{}, fmt.Errorf(
				"evidence: manifest: refusing to seal incomplete pack: %s is missing", req)
		}
	}
	raw, err := manifest.Marshal()
	if err != nil {
		return packverify.Manifest{}, err
	}
	// Anchored open, not a path write: the manifest
	// lands in the directory whose artefacts were just
	// hashed, even if the path now names something
	// else. Sync before close so a crash cannot leave
	// a torn manifest beside intact artefacts (which
	// would fail verification closed, but lose a good
	// pack).
	f, err := d.OpenWrite(packverify.ManifestFile, 0o644)
	if err != nil {
		return packverify.Manifest{}, fmt.Errorf("evidence: write manifest: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return packverify.Manifest{}, fmt.Errorf("evidence: write manifest: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return packverify.Manifest{}, fmt.Errorf("evidence: write manifest: %w", err)
	}
	if err := f.Close(); err != nil {
		return packverify.Manifest{}, fmt.Errorf("evidence: write manifest: %w", err)
	}
	return manifest, nil
}

// readPackArtefacts reads the flat regular files of the
// anchored pack directory, excluding the manifest
// itself, under the same caps packverify.BuildFromDir
// applies. Symlinks, subdirectories and special files
// are errors, not silently skipped: the manifest must
// hash exactly the bytes in this directory, never
// bytes reached through a link.
func readPackArtefacts(d *safefile.Dir) (map[string][]byte, error) {
	names, err := d.Names()
	if err != nil {
		return nil, fmt.Errorf("evidence: manifest: reading pack directory failed")
	}
	files := map[string][]byte{}
	var total int64
	for _, name := range names {
		if name == packverify.ManifestFile {
			continue
		}
		if len(files) >= packverify.MaxPackFiles {
			return nil, fmt.Errorf("evidence: manifest: pack directory holds more than %d files", packverify.MaxPackFiles)
		}
		data, err := d.ReadRegular(name, packverify.MaxFileBytes)
		if err != nil {
			return nil, fmt.Errorf("evidence: manifest: %q: cannot read pack file as a regular file", name)
		}
		total += int64(len(data))
		if total > packverify.MaxPackBytes {
			return nil, fmt.Errorf("evidence: manifest: pack exceeds the %d-byte total cap", packverify.MaxPackBytes)
		}
		files[name] = data
	}
	return files, nil
}
