package main

// Evidence-pack signing in verify-pack (2026-12-24,
// Week 4 audit gap 5: integrity is not authenticity).
//
//   verify-pack --sign --signature-out <file> [--force] <pack-dir>
//     Verifies the pack first (a signature over an
//     invalid pack would launder it), then signs the
//     manifest chain hash with the Ed25519 private key
//     in B0LA_PACK_SIGNING_KEY (base64, 64-byte private
//     key or 32-byte seed) and writes the detached
//     signature JSON to --signature-out (0600, exclusive
//     unless --force). The key never travels in argv
//     (visible in process lists) and is never echoed.
//   verify-pack --signature <file> --pubkey <hex> <pack-dir>
//     Verifies the pack, then the detached signature
//     against the chain hash recomputed from the pack
//     and the operator-supplied public key. The key must
//     come from out of band: a key or signature found
//     inside the pack proves nothing, so the signature
//     file lives outside the pack directory (it also
//     cannot be manifest-covered — it signs the chain).
//
// Unsigned verification output keeps saying so plainly.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packsign"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/safefile"
)

const packSigningKeyEnv = "B0LA_PACK_SIGNING_KEY"

// signResult is the --sign --json shape.
type signResult struct {
	Signed      bool   `json:"signed"`
	ChainSHA256 string `json:"chain_sha256"`
	Fingerprint string `json:"public_key_fingerprint"`
	SignedAt    string `json:"signed_at"`
}

// loadSigningKey reads the private key from the
// environment only. Errors name the variable, never
// its value.
func loadSigningKey() (ed25519.PrivateKey, error) {
	raw := strings.TrimSpace(os.Getenv(packSigningKeyEnv))
	if raw == "" {
		return nil, fmt.Errorf("set %s to the base64 Ed25519 private key (or seed) to sign", packSigningKeyEnv)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%s is not valid base64", packSigningKeyEnv)
	}
	switch len(decoded) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(decoded), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(decoded), nil
	default:
		return nil, fmt.Errorf("%s must decode to a %d-byte private key or %d-byte seed",
			packSigningKeyEnv, ed25519.PrivateKeySize, ed25519.SeedSize)
	}
}

// signatureOutInsidePack reports whether outPath would
// land inside the pack directory, resolving symlinks on
// both sides (adversarial review 2026-12-24). The
// previous lexical filepath.Abs prefix check was
// bypassed two ways, both reproduced: --signature-out
// through a symlinked parent directory pointing into
// the pack, and a symlinked pack-dir argument with
// --signature-out via the real path. The final
// component is not resolved here: a symlink there is
// refused at open time (O_EXCL without --force,
// safefile O_NOFOLLOW with it), never followed.
func signatureOutInsidePack(dir, outPath string) bool {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return true
	}
	if resolved, err := filepath.EvalSymlinks(absDir); err == nil {
		absDir = resolved
	}
	absOut, err := filepath.Abs(outPath)
	if err != nil {
		return true
	}
	parent, base := filepath.Split(absOut)
	if resolved, err := filepath.EvalSymlinks(parent); err == nil {
		absOut = filepath.Join(resolved, base)
	}
	// If the parent does not resolve (it does not
	// exist), the lexical path decides: a nonexistent
	// parent inside the pack is still refused here,
	// and one outside fails at open, writing nothing.
	return absOut == absDir ||
		strings.HasPrefix(absOut, absDir+string(filepath.Separator))
}

// openSigningOutFile creates/truncates an output file
// (signature or private key) at mode 0600 without ever
// following a final-component symlink (review
// 2026-12-24: --force previously used O_TRUNC, so a
// planted symlink redirected the write — truncating
// the target, and for --key-out writing the private
// seed into it; a hardlinked target shared the seed
// with every other name for the inode). Without
// --force, O_EXCL refuses any existing entry including
// a dangling symlink. With --force, safefile.OpenWrite
// opens O_NOFOLLOW and refuses symlink/hardlink/
// non-regular entries before truncating. Mode is
// forced to 0600 after open: --force on an existing
// 0644 file previously kept 0644 while the output
// claimed 0600, leaving a generated private key
// world-readable.
func openSigningOutFile(path string, force bool) (*os.File, error) {
	var f *os.File
	var err error
	if force {
		f, err = safefile.OpenWrite(path, 0o600)
	} else {
		f, err = os.OpenFile(path,
			os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	}
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func verifyPackSign(dir, outPath string, force, asJSON bool, stdout, stderr io.Writer) int {
	// Signature must live outside the pack: inside, it
	// would be an uncovered extra file (verification
	// fails) and self-referential besides.
	if signatureOutInsidePack(dir, outPath) {
		fmt.Fprintln(stderr, "ERROR: --signature-out must be a file outside the pack directory")
		return 2
	}
	res := packverify.VerifyDir(dir)
	if !res.Valid {
		fmt.Fprintln(stderr, "ERROR: pack does not verify; refusing to sign an invalid pack")
		for _, problem := range res.Problems {
			fmt.Fprintf(stderr, "    - %s\n", problem)
		}
		return 1
	}
	key, err := loadSigningKey()
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	sig, err := packsign.SignChainHash(key, res.ChainSHA256, time.Now())
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	raw, err := sig.Marshal()
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	f, err := openSigningOutFile(outPath, force)
	if err != nil {
		if os.IsExist(err) {
			fmt.Fprintln(stderr, "ERROR: signature file already exists (use --force to overwrite)")
		} else {
			fmt.Fprintln(stderr, "ERROR: cannot write signature file")
		}
		return 2
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		fmt.Fprintln(stderr, "ERROR: cannot write signature file")
		return 2
	}
	if err := f.Close(); err != nil {
		fmt.Fprintln(stderr, "ERROR: cannot write signature file")
		return 2
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(signResult{
			Signed: true, ChainSHA256: sig.ChainSHA256,
			Fingerprint: sig.PublicKeyFingerprint, SignedAt: sig.SignedAt,
		}); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		return 0
	}
	fmt.Fprintf(stdout, "signed chain sha256 %s\n", sig.ChainSHA256)
	fmt.Fprintf(stdout, "  signer public-key fingerprint: %s\n", sig.PublicKeyFingerprint)
	fmt.Fprintln(stdout, "  note: give the reviewer the public key/fingerprint out of band; a key inside the pack proves nothing")
	return 0
}

// checkPackSignature verifies a detached signature file
// against the pack's recomputed chain hash and the
// operator-supplied public key (hex). It returns the
// signer fingerprint on success. Errors never echo file
// contents or key material.
func checkPackSignature(sigPath, pubHex, chain string) (string, string, error) {
	pub, err := packsign.ParsePublicKeyHex(strings.TrimSpace(pubHex))
	if err != nil {
		return "", "", fmt.Errorf("--pubkey must be the signer's Ed25519 public key in hex")
	}
	// Open without following a final-component symlink
	// and without blocking on a FIFO, then read bounded
	// (review 2026-12-24): the previous Lstat-then-
	// ReadFile shape let a swapped-in symlink/FIFO/huge
	// file bypass the regular-file and size checks,
	// because ReadFile re-opened by path unbounded.
	f, err := safefile.OpenRead(sigPath)
	if err != nil {
		return "", "", fmt.Errorf("signature file does not exist or is not a regular file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("signature file does not exist or is not a regular file")
	}
	if info.Size() > packsign.MaxSignatureBytes {
		return "", "", fmt.Errorf("signature file is implausibly large")
	}
	raw, err := io.ReadAll(io.LimitReader(f, packsign.MaxSignatureBytes+1))
	if err != nil || len(raw) > packsign.MaxSignatureBytes {
		return "", "", fmt.Errorf("cannot read signature file")
	}
	sig, err := packsign.ParseSignature(raw)
	if err != nil {
		return "", "", fmt.Errorf("signature file is malformed")
	}
	if err := packsign.VerifyChainHashForChain(pub, sig, chain); err != nil {
		return "", "", err
	}
	return sig.PublicKeyFingerprint, sig.SignedAt, nil
}

// verifyPackKeygen generates a fresh signing key pair:
// private key (base64 seed, the B0LA_PACK_SIGNING_KEY
// form) to --key-out at 0600 exclusive unless --force,
// public key + fingerprint to stdout for out-of-band
// publication. The private key is never printed.
func verifyPackKeygen(keyOut string, force, asJSON bool, stdout, stderr io.Writer) int {
	// Refuse to drop a private key into an evidence
	// pack directory (review 2026-12-24, reproduced:
	// --key-out <pack>/key.txt succeeded, so the seed
	// would travel with the pack to the reviewer).
	// Keygen has no pack argument, so the guard is the
	// pack shape: a parent directory holding both the
	// manifest and the pack file. It is a heuristic
	// against the obvious accident, not a proof the
	// chosen directory is safe.
	if abs, err := filepath.Abs(keyOut); err == nil {
		parent := filepath.Dir(abs)
		if resolved, err := filepath.EvalSymlinks(parent); err == nil {
			parent = resolved
		}
		_, manifestErr := os.Lstat(filepath.Join(parent, packverify.ManifestFile))
		_, packErr := os.Lstat(filepath.Join(parent, packverify.PackFile))
		if manifestErr == nil && packErr == nil {
			fmt.Fprintln(stderr, "ERROR: --key-out must not be inside an evidence pack directory; the private key must never travel with the pack")
			return 2
		}
	}
	pub, priv, err := packsign.GenerateKeyPair()
	if err != nil {
		fmt.Fprintln(stderr, "ERROR: key generation failed")
		return 2
	}
	f, err := openSigningOutFile(keyOut, force)
	if err != nil {
		if os.IsExist(err) {
			fmt.Fprintln(stderr, "ERROR: key file already exists (use --force to overwrite)")
		} else {
			fmt.Fprintln(stderr, "ERROR: cannot write key file")
		}
		return 2
	}
	seed := base64.StdEncoding.EncodeToString(priv.Seed())
	if _, err := f.WriteString(seed + "\n"); err != nil {
		f.Close()
		fmt.Fprintln(stderr, "ERROR: cannot write key file")
		return 2
	}
	if err := f.Close(); err != nil {
		fmt.Fprintln(stderr, "ERROR: cannot write key file")
		return 2
	}
	pubHex, _ := packsign.PublicKeyHex(pub)
	fingerprint, _ := packsign.Fingerprint(pub)
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{
			"public_key":             pubHex,
			"public_key_fingerprint": fingerprint,
		}); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		return 0
	}
	fmt.Fprintf(stdout, "public key (hex): %s\n", pubHex)
	fmt.Fprintf(stdout, "public-key fingerprint: %s\n", fingerprint)
	fmt.Fprintln(stdout, "private key written to the --key-out file (mode 0600); publish the public key/fingerprint out of band, keep the private key secret")
	fmt.Fprintf(stdout, "sign with: %s=$(cat <key-file>) b0la-hunt3r verify-pack --sign --signature-out <sig-file> <pack-dir>\n", packSigningKeyEnv)
	return 0
}
