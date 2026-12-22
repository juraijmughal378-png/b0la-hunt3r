package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
)

// cmdVerifyPack wires internal/packverify into the CLI
// (CLI 195, 2026-12-22): verify an evidence-pack
// directory against its hash-chain manifest, or seal a
// freshly built pack by writing that manifest.
//
// Exit codes follow proof-contract's shape: 0 verified
// (or manifest written), 1 verification failed (the pack
// is readable but does not pass — tampered, incomplete,
// or contract-invalid), 2 usage/input (bad flags,
// missing directory, manifest already present, write
// failure). A missing directory is input, not a failed
// verification, so it is checked before VerifyDir runs.
//
// Honest limit, stated in the output too: the manifest
// is unsigned. Verification proves the pack is
// byte-identical to what was sealed and internally
// consistent; it does not prove authenticity against
// someone who can rewrite the whole directory and
// re-seal it with --write-manifest --force.
//
// Input discipline matches delete-live/negtest: unknown
// flags and supplied values are never echoed to
// stderr/logs; problems come from packverify, which
// never includes file contents.
const verifyPackUsage = "usage: b0la-hunt3r verify-pack [--json] <pack-dir> | --write-manifest [--force] [--json] <pack-dir>"

// verifyPackView is the verify-mode --json shape:
// snake_case, counts and hashes only, problems always a
// list (never null) so consumers need no nil check.
type verifyPackView struct {
	Valid       bool     `json:"valid"`
	Files       int      `json:"files"`
	ChainSHA256 string   `json:"chain_sha256,omitempty"`
	Problems    []string `json:"problems"`
}

// verifyPackWriteView is the --write-manifest --json
// shape. It deliberately has no "valid" field: writing
// a manifest seals the bytes, it does not verify the
// pack, and the JSON must not claim otherwise.
type verifyPackWriteView struct {
	Written     bool   `json:"written"`
	Manifest    string `json:"manifest"`
	Files       int    `json:"files"`
	ChainSHA256 string `json:"chain_sha256"`
}

func cmdVerifyPack(argv []string, stdout, stderr io.Writer) int {
	writeManifest, force, asJSON := false, false, false
	seenFlag := map[string]bool{}
	dir := ""
	for _, arg := range argv {
		switch arg {
		case "--write-manifest", "--force", "--json":
			if seenFlag[arg] {
				fmt.Fprintln(stderr, verifyPackUsage)
				return 2
			}
			seenFlag[arg] = true
			switch arg {
			case "--write-manifest":
				writeManifest = true
			case "--force":
				force = true
			case "--json":
				asJSON = true
			}
		default:
			// Anything else starting with "-" is an
			// unknown flag; never echo it (an unknown
			// --flag=value would write the value to
			// stderr/logs). A second positional is
			// likewise a usage error.
			if strings.HasPrefix(arg, "-") || dir != "" {
				fmt.Fprintln(stderr, verifyPackUsage)
				return 2
			}
			dir = arg
		}
	}
	// --force only means something when writing; in
	// verify mode it is a usage error, not a no-op, so a
	// mistyped command cannot look like it re-sealed.
	if dir == "" || (force && !writeManifest) {
		fmt.Fprintln(stderr, verifyPackUsage)
		return 2
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		fmt.Fprintln(stderr, "ERROR: pack directory does not exist or is not a directory")
		return 2
	}
	if writeManifest {
		return verifyPackWriteManifest(dir, force, asJSON, stdout, stderr)
	}
	return verifyPackVerify(dir, asJSON, stdout, stderr)
}

func verifyPackVerify(dir string, asJSON bool, stdout, stderr io.Writer) int {
	res := packverify.VerifyDir(dir)
	if asJSON {
		problems := res.Problems
		if problems == nil {
			problems = []string{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(verifyPackView{
			Valid:       res.Valid,
			Files:       res.Files,
			ChainSHA256: res.ChainSHA256,
			Problems:    problems,
		}); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	} else if res.Valid {
		fmt.Fprintln(stdout, "Evidence pack verification (offline, hash-chain manifest)")
		fmt.Fprintf(stdout, "  verified: %d file(s) match %s (chain sha256 %s)\n",
			res.Files, packverify.ManifestFile, res.ChainSHA256)
		fmt.Fprintln(stdout, "  note: the manifest is unsigned; this proves integrity against the sealed bytes, not authenticity against a full directory rewrite")
	} else {
		fmt.Fprintln(stdout, "Evidence pack verification (offline, hash-chain manifest)")
		fmt.Fprintf(stdout, "  FAILED: %d problem(s)\n", len(res.Problems))
		for _, problem := range res.Problems {
			fmt.Fprintf(stdout, "    - %s\n", problem)
		}
	}
	if res.Valid {
		return 0
	}
	return 1
}

func verifyPackWriteManifest(dir string, force, asJSON bool, stdout, stderr io.Writer) int {
	manifest, err := packverify.BuildFromDir(dir)
	if err != nil {
		// packverify errors name pack files, never
		// contents or the supplied directory path.
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	// Refuse to seal an incomplete pack: a manifest over
	// a directory missing a required artefact would
	// only ever fail verification, and sealing it first
	// would hide that until handoff.
	covered := make(map[string]bool, len(manifest.Files))
	for _, e := range manifest.Files {
		covered[e.Name] = true
	}
	for _, req := range []string{packverify.PackFile, packverify.ReplayFile, packverify.ReportFile} {
		if !covered[req] {
			fmt.Fprintf(stderr, "ERROR: pack is missing required file %s; refusing to write %s\n",
				req, packverify.ManifestFile)
			return 2
		}
	}
	raw, err := manifest.Marshal()
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	target := filepath.Join(dir, packverify.ManifestFile)
	if _, err := os.Lstat(target); err == nil && !force {
		fmt.Fprintf(stderr, "ERROR: %s already exists (use --force to overwrite)\n",
			packverify.ManifestFile)
		return 2
	}
	if err := writeManifest0600(dir, target, raw, force); err != nil {
		if os.IsExist(err) {
			fmt.Fprintf(stderr, "ERROR: %s already exists (use --force to overwrite)\n",
				packverify.ManifestFile)
			return 2
		}
		fmt.Fprintf(stderr, "ERROR: writing %s: %v\n", packverify.ManifestFile, err)
		return 2
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(verifyPackWriteView{
			Written:     true,
			Manifest:    packverify.ManifestFile,
			Files:       len(manifest.Files),
			ChainSHA256: manifest.ChainSHA256,
		}); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		return 0
	}
	fmt.Fprintf(stdout, "wrote %s covering %d file(s) (mode 0600, chain sha256 %s)\n",
		packverify.ManifestFile, len(manifest.Files), manifest.ChainSHA256)
	fmt.Fprintln(stdout, "  note: the manifest is unsigned; run verify-pack on the pack before handoff")
	return 0
}

// writeManifest0600 writes the manifest at 0600,
// mirroring negtest's artefact discipline: without force
// it creates the file exclusively, so a manifest
// appearing after the existence check is still never
// clobbered; with force it writes a 0600 temp file in
// the same directory and renames it over the target, so
// the target is never a truncated half-write, never
// keeps wider pre-existing permissions, and a symlinked
// manifest is replaced itself rather than followed.
func writeManifest0600(dir, target string, raw []byte, force bool) error {
	if !force {
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.Write(raw); err != nil {
			_ = f.Close()
			_ = os.Remove(target)
			return err
		}
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			_ = os.Remove(target)
			return err
		}
		return f.Close()
	}
	tmp, err := os.CreateTemp(dir, ".manifest-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, target)
}
