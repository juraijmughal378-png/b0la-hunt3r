package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/evidence"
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
const verifyPackUsage = "usage: b0la-hunt3r verify-pack [--json] [--signature <file> --pubkey <hex>] <pack-dir> | --write-manifest [--force] [--json] <pack-dir> | --sign --signature-out <file> [--force] [--json] <pack-dir> | --keygen --key-out <file> [--force] [--json]"

// verifyPackView is the verify-mode --json shape:
// snake_case, counts and hashes only, problems always a
// list (never null) so consumers need no nil check.
type verifyPackView struct {
	Valid       bool     `json:"valid"`
	Files       int      `json:"files"`
	ChainSHA256 string   `json:"chain_sha256,omitempty"`
	Problems    []string `json:"problems"`
	// Signed is present only when --signature/--pubkey
	// were supplied: true means the detached Ed25519
	// signature verified against the recomputed chain
	// and the operator-supplied key.
	Signed      *bool  `json:"signed,omitempty"`
	Fingerprint string `json:"public_key_fingerprint,omitempty"`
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

func cmdVerifyPack(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	writeManifest, force, asJSON, sign, keygen := false, false, false, false, false
	signaturePath, signatureOut, pubkeyHex, keyOut := "", "", "", ""
	seenFlag := map[string]bool{}
	dir := ""
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		// Value flags accept --name=value (house rule,
		// wave 12; glued form added lane I 2026-12-31).
		// A glued value on a bool flag stays a usage
		// error via the default branch.
		name, gluedValue, glued := strings.Cut(arg, "=")
		switch name {
		case "--write-manifest", "--force", "--json", "--sign", "--keygen",
			"--signature", "--signature-out", "--pubkey", "--key-out":
			if seenFlag[name] {
				fmt.Fprintln(stderr, verifyPackUsage)
				return 2
			}
			seenFlag[name] = true
			if glued {
				switch name {
				case "--write-manifest", "--force", "--json",
					"--sign", "--keygen":
					fmt.Fprintln(stderr, verifyPackUsage)
					return 2
				}
			}
			switch name {
			case "--write-manifest":
				writeManifest = true
			case "--force":
				force = true
			case "--json":
				asJSON = true
			case "--sign":
				sign = true
			case "--keygen":
				keygen = true
			case "--signature", "--signature-out", "--pubkey", "--key-out":
				// Value flags: the value is never echoed,
				// including on a usage error. An empty
				// glued or spaced value is a missing
				// value.
				value := gluedValue
				if !glued {
					if i+1 >= len(argv) ||
						strings.HasPrefix(argv[i+1], "--") {
						fmt.Fprintln(stderr, verifyPackUsage)
						return 2
					}
					i++
					value = argv[i]
				}
				if value == "" {
					fmt.Fprintln(stderr, verifyPackUsage)
					return 2
				}
				switch name {
				case "--signature":
					signaturePath = value
				case "--signature-out":
					signatureOut = value
				case "--pubkey":
					pubkeyHex = value
				case "--key-out":
					keyOut = value
				}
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
	// Signing and sealing are separate steps (seal,
	// verify, then sign the verified chain), and a
	// signature check needs both the detached file and
	// the out-of-band public key.
	if keygen {
		// Key generation needs no pack directory; any
		// other mode flag beside it is a usage error.
		if dir != "" || writeManifest || sign || signaturePath != "" ||
			signatureOut != "" || pubkeyHex != "" || keyOut == "" {
			fmt.Fprintln(stderr, verifyPackUsage)
			return 2
		}
		return verifyPackKeygen(keyOut, force, asJSON, stdout, stderr)
	}
	if dir == "" || keyOut != "" || (force && !writeManifest && !sign) ||
		(sign && writeManifest) ||
		(sign && signatureOut == "") ||
		(!sign && signatureOut != "") ||
		((signaturePath == "") != (pubkeyHex == "")) ||
		(sign && signaturePath != "") ||
		(writeManifest && signaturePath != "") {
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
	if sign {
		return verifyPackSign(dir, signatureOut, force, asJSON, stdout, stderr)
	}
	return verifyPackVerify(dir, asJSON, signaturePath, pubkeyHex, stdout, stderr)
}

func verifyPackVerify(dir string, asJSON bool, signaturePath, pubkeyHex string, stdout, stderr io.Writer) int {
	res := packverify.VerifyDir(dir)
	var signed *bool
	fingerprint, signedAt := "", ""
	if signaturePath != "" {
		ok := false
		signed = &ok
		if res.Valid {
			fp, at, err := checkPackSignature(signaturePath, pubkeyHex, res.ChainSHA256)
			if err != nil {
				res.Valid = false
				res.Problems = append(res.Problems,
					"detached signature does not verify: "+err.Error())
			} else {
				ok = true
				fingerprint, signedAt = fp, at
			}
		} else {
			res.Problems = append(res.Problems,
				"detached signature not checked: pack itself does not verify")
		}
	}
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
			Signed:      signed,
			Fingerprint: fingerprint,
		}); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	} else if res.Valid {
		fmt.Fprintln(stdout, "Evidence pack verification (offline, hash-chain manifest)")
		fmt.Fprintf(stdout, "  verified: %d file(s) match %s (chain sha256 %s)\n",
			res.Files, packverify.ManifestFile, res.ChainSHA256)
		if signed != nil && *signed {
			fmt.Fprintf(stdout, "  signed: detached Ed25519 signature verified (signer fingerprint %s, signed_at %s)\n", fingerprint, signedAt)
			fmt.Fprintln(stdout, "  note: authenticity holds only if that key reached you out of band; signed_at is the signer's clock claim, not a timestamp authority")
			if at, err := time.Parse(time.RFC3339, signedAt); err == nil &&
				at.After(time.Now().Add(5*time.Minute)) {
				fmt.Fprintln(stdout, "  WARNING: signed_at is in the future; the signer's clock or the signature date cannot be trusted as-is")
			}
		} else {
			fmt.Fprintln(stdout, "  note: the manifest is unsigned; this proves integrity against the sealed bytes, not authenticity against a full directory rewrite")
		}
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
	// Seal through evidence.SealManifest (lane D
	// 2026-12-23): anchored descriptor, artefact
	// allowlist, 0600, exclusive create without --force.
	// The previous shape hashed via BuildFromDir and
	// then wrote by path, so stray files were sealed
	// into the pack (and verified afterwards), a
	// symlinked pack directory was sealed through into
	// its target, and swapping the directory between
	// hashing and writing landed the manifest in a
	// directory whose bytes were never hashed.
	manifest, err := evidence.SealManifest(dir, force)
	if err != nil {
		if errors.Is(err, evidence.ErrManifestExists) {
			fmt.Fprintf(stderr, "ERROR: %s already exists (use --force to overwrite)\n",
				packverify.ManifestFile)
			return 2
		}
		// SealManifest errors name only fixed pack
		// artefacts, never contents, stray names or the
		// supplied directory path.
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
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
	fmt.Fprintln(stdout, "  note: the manifest is unsigned; run verify-pack on the pack before handoff, or sign it with verify-pack --sign")
	return 0
}
