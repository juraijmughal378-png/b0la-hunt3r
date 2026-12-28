package evidence

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"sort"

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
	d, err := openPackDirForSeal(dir)
	if err != nil {
		return packverify.Manifest{}, err
	}
	defer d.Close()
	return writeManifestIn(d, 0o644, false)
}

// ErrManifestExists reports a seal refused because a
// manifest already stands in the pack directory.
var ErrManifestExists = errors.New("evidence: manifest: manifest.json already exists")

// SealManifest is WriteManifest with verify-pack
// --write-manifest discipline (lane D 2026-12-23): the
// manifest is written at 0600, and without force an
// existing manifest is never overwritten — the refusal
// is an exclusive create in the anchored directory, not
// a path existence check a swap can race. The CLI used
// to seal through packverify.BuildFromDir plus path
// writes instead, which bypassed this package's
// artefact allowlist (stray files were sealed into the
// pack and then verified), followed a symlinked pack
// directory into its target, and re-resolved the
// directory between hashing and writing. Sealing now
// goes through the same anchored, allowlisted path as
// WritePack; a symlinked pack directory is refused for
// writing even though read-only verification resolves
// the operator's link once.
func SealManifest(dir string, force bool) (packverify.Manifest, error) {
	d, err := openPackDirForSeal(dir)
	if err != nil {
		return packverify.Manifest{}, err
	}
	defer d.Close()
	return writeManifestIn(d, 0o600, !force)
}

// openPackDirForSeal anchors dir for sealing, mapping
// refusals to messages that never echo the supplied
// path (the raw OS error carries it verbatim).
func openPackDirForSeal(dir string) (*safefile.Dir, error) {
	d, err := safefile.OpenDir(dir)
	if err != nil {
		switch {
		case errors.Is(err, safefile.ErrSymlinkDir):
			return nil, fmt.Errorf("evidence: manifest: pack directory is a symlink; refusing to seal through it")
		case errors.Is(err, safefile.ErrNotDirectory):
			return nil, fmt.Errorf("evidence: manifest: pack path is not a directory; refusing")
		default:
			return nil, fmt.Errorf("evidence: manifest: cannot open pack directory")
		}
	}
	return d, nil
}

// writeManifestIn seals the anchored pack directory d
// at perm; exclusive refuses to overwrite any existing
// manifest.
func writeManifestIn(d *safefile.Dir, perm os.FileMode, exclusive bool) (packverify.Manifest, error) {
	if existing, err := d.StatEntry(packverify.ManifestFile); err == nil {
		if !existing.Mode().IsRegular() {
			return packverify.Manifest{}, fmt.Errorf("evidence: manifest: %s exists and is not a regular file; refusing to follow it", packverify.ManifestFile)
		}
		if exclusive {
			return packverify.Manifest{}, ErrManifestExists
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
	stray := 0
	for _, e := range manifest.Files {
		covered[e.Name] = true
		if !packArtefacts[e.Name] {
			stray++
		}
	}
	if stray > 0 {
		// Count only, never the names (lane D
		// 2026-12-23): stray names are attacker-chosen
		// and a credential-shaped one echoed verbatim
		// into the sealing error.
		return packverify.Manifest{}, fmt.Errorf(
			"evidence: manifest: refusing to seal %d stray file(s) into the pack; remove them or use a clean output directory",
			stray)
	}
	for _, req := range []string{packverify.PackFile, packverify.ReplayFile, packverify.ReportFile} {
		if !covered[req] {
			return packverify.Manifest{}, fmt.Errorf(
				"evidence: manifest: refusing to seal incomplete pack: %s is missing", req)
		}
	}
	// An artefact present but empty/whitespace is a
	// placeholder, not evidence (review 2026-12-28):
	// WritePack refused an empty report/replay and
	// VerifyDir rejects one, yet sealing bound empty
	// artefacts — optional HTML/SARIF included — into a
	// manifest for a pack its own verifier then fails.
	// Names here are allowlisted above, safe to name;
	// sorted so the refusal is deterministic.
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if len(bytes.TrimSpace(files[name])) == 0 {
			return packverify.Manifest{}, fmt.Errorf(
				"evidence: manifest: refusing to seal pack with empty %s", name)
		}
		// Non-empty garbage is the same placeholder
		// one step up (review 2026-12-28 second pass):
		// "hello" as report.html or "{}" as
		// report.sarif sealed into a pack presenting
		// them as real reports. Same bar the verifier
		// applies, so sealing never produces a pack
		// verification rejects.
		if problem := packverify.ArtefactContentProblem(name, files[name]); problem != "" {
			return packverify.Manifest{}, fmt.Errorf(
				"evidence: manifest: refusing to seal pack: %s", problem)
		}
	}
	raw, err := manifest.Marshal()
	if err != nil {
		return packverify.Manifest{}, err
	}
	// Anchored atomic/exclusive write, not a path write
	// and not an in-place truncate (lane D 2026-12-23):
	// the manifest lands in the directory whose
	// artefacts were just hashed even if the path now
	// names something else; rename replaces a hardlinked
	// manifest entry itself instead of truncating the
	// outside file sharing its inode; and a crash cannot
	// leave a torn manifest beside intact artefacts.
	var werr error
	if exclusive {
		werr = d.WriteFileExclusive(packverify.ManifestFile, raw, perm)
		if errors.Is(werr, os.ErrExist) {
			return packverify.Manifest{}, ErrManifestExists
		}
	} else {
		werr = d.WriteFileAtomic(packverify.ManifestFile, raw, perm)
	}
	if werr != nil {
		return packverify.Manifest{}, fmt.Errorf("evidence: write manifest failed")
	}
	return manifest, nil
}

// readPackArtefacts reads the flat regular files of the
// anchored pack directory, excluding the manifest
// itself, under the same caps packverify.BuildFromDir
// applies. Symlinks, hardlinks, subdirectories and
// special files are errors, not silently skipped: the
// manifest must hash exactly the bytes in this
// directory, never bytes reached through a link or
// shared with an inode outside it.
func readPackArtefacts(d *safefile.Dir) (map[string][]byte, error) {
	// Bounded listing (lane D): the pack file cap must
	// bound the listing, not just the reads after it.
	names, err := d.NamesLimit(packverify.MaxPackFiles + 1)
	if errors.Is(err, safefile.ErrTooManyEntries) {
		return nil, fmt.Errorf("evidence: manifest: pack directory holds more than %d files", packverify.MaxPackFiles)
	}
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
			// No name echo (lane D): entry names are
			// attacker-chosen and may be
			// credential-shaped. A hardlinked artefact
			// is named as such (2026-12-23): sealing it
			// would hash an inode outside the pack into
			// the manifest.
			if errors.Is(err, safefile.ErrHardlinked) {
				return nil, fmt.Errorf("evidence: manifest: a pack file is hardlinked; refusing to seal a shared inode into the pack")
			}
			return nil, fmt.Errorf("evidence: manifest: cannot read a pack file as a regular file; refusing to seal")
		}
		total += int64(len(data))
		if total > packverify.MaxPackBytes {
			return nil, fmt.Errorf("evidence: manifest: pack exceeds the %d-byte total cap", packverify.MaxPackBytes)
		}
		files[name] = data
	}
	return files, nil
}
