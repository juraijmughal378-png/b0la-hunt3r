package evidence

import (
	"fmt"
	"os"
	"sort"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/safefile"
)

// WritePack writes a pack directory: the contract JSON,
// Markdown and HTML reports, the replay script, the
// SARIF rendering when the pack supports one, and the
// integrity manifest last (wave 20C, 2026-12-22).
//
// This is the single writer choke point for evidence
// packs (replay, write and action commands all land
// here); it used to live in cmd as writeEvidencePack,
// checking the directory by path (Lstat: refuse a
// symlink, refuse non-empty), MkdirAll-ing it, then
// writing each artefact by path. That check bound
// nothing: swapping the pack directory for a symlink
// after the Lstat — or planting the link in a
// reused/shared --out-dir before the run — redirected
// every artefact and the manifest seal into the link's
// target, outside the tree the operator chose. The
// per-file temp+rename only protected each final
// component; the directory component was re-resolved
// (and followed) on every write.
//
// The directory is now anchored by descriptor
// (safefile.CreateDir: final component created with
// mkdirat and opened O_NOFOLLOW relative to its
// parent) and every artefact, the emptiness check and
// the manifest read/write happen relative to that
// descriptor. Replacing the path afterwards cannot
// redirect a write, a planted link at the pack path is
// refused outright, and a planted link at an artefact
// name is replaced by renameat rather than followed.
// Ancestors above the pack directory remain the
// operator's chosen location and are resolved by path
// (a symlinked --out-dir is theirs to point at).
//
// An existing non-empty directory is refused: the
// finding counter resets per run, so reusing a pack
// directory would silently overwrite an earlier run's
// pack.
func WritePack(dir string, pack Pack) error {
	d, err := safefile.CreateDir(dir, 0o755)
	if err != nil {
		return err
	}
	defer d.Close()
	names, err := d.Names()
	if err != nil {
		return err
	}
	if len(names) > 0 {
		return fmt.Errorf("evidence pack dir already exists and is not empty; refusing to overwrite")
	}
	files := map[string][]byte{
		packverify.PackFile:   pack.ContractJSON,
		packverify.ReportFile: []byte(pack.Markdown),
		packverify.ReplayFile: []byte(pack.ReplayScript),
	}
	if pack.HTML != "" {
		files["report.html"] = []byte(pack.HTML)
	}
	if sarifRaw, err := pack.SARIF(); err == nil {
		files["report.sarif"] = sarifRaw
	}
	ordered := make([]string, 0, len(files))
	for name := range files {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	for _, name := range ordered {
		mode := os.FileMode(0o644)
		if name == packverify.ReplayFile {
			mode = 0o755
		}
		if err := d.WriteFileAtomic(name, files[name], mode); err != nil {
			return err
		}
	}
	// Integrity manifest last, sealed over the same
	// anchored directory the artefacts were written
	// into — never re-resolved by path, so a directory
	// swapped in after the artefact writes cannot get
	// itself sealed or receive the manifest.
	if _, err := writeManifestIn(d); err != nil {
		return err
	}
	return nil
}
