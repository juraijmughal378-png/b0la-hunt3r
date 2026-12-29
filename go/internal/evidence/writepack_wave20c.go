package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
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
// pack. The emptiness check alone cannot promise that
// under concurrency (race sweep 2026-12-23: six writers
// on one fresh directory, four reported success and
// their artefacts interleaved), so the first artefact
// is created exclusively — the O_EXCL create is the
// atomic claim on the directory, in-process and across
// processes alike, and every loser is refused with the
// same non-empty error instead of overwriting.
func WritePack(dir string, pack Pack) error {
	// Review 2026-12-26: WritePack sealed whatever it
	// was handed, so a hand-assembled pack whose
	// contract is refused/invalid — or whose contract
	// JSON forks from the contract struct (runs: 99 in
	// the file, 2 in memory) — was written and
	// manifest-sealed as evidence. The sealed pack must
	// be one pack: a contract that clears the proof
	// contract, and JSON that parses back to exactly
	// that contract. Problems/values are withheld from
	// the error.
	if res := proofcontract.Validate(pack.Contract); !res.Valid {
		return fmt.Errorf("evidence: refusing to write a pack that fails the proof contract (problems withheld)")
	}
	if len(bytes.TrimSpace([]byte(pack.Markdown))) == 0 ||
		len(bytes.TrimSpace([]byte(pack.ReplayScript))) == 0 ||
		(pack.HTML != "" && len(bytes.TrimSpace([]byte(pack.HTML))) == 0) {
		// Review 2026-12-27: an empty report/replay was
		// sealed successfully into a pack its own
		// verifier then rejects. Review 2026-12-28: a
		// whitespace-only HTML report is the same
		// placeholder (absent HTML stays optional).
		return fmt.Errorf("evidence: refusing to write a pack with an empty report or replay script")
	}
	if pack.HTML != "" &&
		packverify.ArtefactContentProblem("report.html", []byte(pack.HTML)) != "" {
		// Review 2026-12-28 second pass: garbage HTML
		// is not a report either (same bar as sealing
		// and verification).
		return fmt.Errorf("evidence: refusing to write a pack whose HTML is not an HTML document")
	}
	for _, artefact := range []struct {
		name string
		data []byte
	}{
		{packverify.PackFile, pack.ContractJSON},
		{packverify.ReportFile, []byte(pack.Markdown)},
		{packverify.ReplayFile, []byte(pack.ReplayScript)},
	} {
		if problem := packverify.ArtefactContentProblem(
			artefact.name, artefact.data); problem != "" {
			// Review 2026-12-29: a hand-assembled pack
			// whose report or replay carried the raw
			// canary marker was sealed as evidence.
			// Same content bar as sealing/verification;
			// the problem names the artefact only.
			return fmt.Errorf(
				"evidence: refusing to write a pack: %s", problem)
		}
	}
	parsed, err := proofcontract.Parse(pack.ContractJSON)
	canonical, marshalErr := json.Marshal(pack.Contract)
	roundTrip, roundTripErr := json.Marshal(parsed)
	if err != nil || marshalErr != nil || roundTripErr != nil ||
		string(canonical) != string(roundTrip) {
		return fmt.Errorf("evidence: refusing to write a pack whose contract JSON does not match its contract")
	}
	d, err := safefile.CreateDir(dir, 0o755)
	if err != nil {
		// No raw OS error (lane D): it carries the
		// supplied pack path verbatim into CLI output.
		switch {
		case errors.Is(err, safefile.ErrSymlinkDir):
			return fmt.Errorf("evidence: pack directory is a symlink; refusing to write through it")
		case errors.Is(err, safefile.ErrNotDirectory):
			return fmt.Errorf("evidence: pack path exists and is not a directory; refusing")
		default:
			return fmt.Errorf("evidence: cannot create pack directory")
		}
	}
	defer d.Close()
	// Bounded listing (lane D): emptiness needs one
	// name, not a hostile directory's whole listing.
	names, err := d.NamesLimit(1)
	if err != nil && !errors.Is(err, safefile.ErrTooManyEntries) {
		return fmt.Errorf("evidence: reading pack directory failed")
	}
	if len(names) > 0 || errors.Is(err, safefile.ErrTooManyEntries) {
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
	// Claim the directory with the contract artefact:
	// exclusive creation decides the single writer when
	// several race on one fresh directory (see above).
	if err := d.WriteFileExclusive(packverify.PackFile, files[packverify.PackFile], 0o644); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("evidence pack dir already exists and is not empty; refusing to overwrite")
		}
		return fmt.Errorf("evidence: writing pack artefact %s failed", packverify.PackFile)
	}
	delete(files, packverify.PackFile)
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
			return fmt.Errorf("evidence: writing pack artefact %s failed", name)
		}
	}
	// Integrity manifest last, sealed over the same
	// anchored directory the artefacts were written
	// into — never re-resolved by path, so a directory
	// swapped in after the artefact writes cannot get
	// itself sealed or receive the manifest.
	if _, err := writeManifestIn(d, 0o644, false); err != nil {
		return err
	}
	return nil
}
