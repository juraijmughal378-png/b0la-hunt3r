package packsign_test

// Lane U, 2026-12-24: signed-pack worked example at the
// package level. The existing packsign tests sign synthetic
// chain hashes and the cmd tests drive the verify-pack CLI;
// what was missing is the chain binding proven against a
// real sealed pack directory: packverify.BuildFromDir ->
// manifest chain -> SignChainHash -> detached signature
// file beside the pack -> VerifyChainHashForChain over the
// chain packverify recomputes from disk. Tampering a pack
// file must break both layers (VerifyDir invalid, and the
// signature no longer covers the recomputed chain).

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packsign"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
)

// workedExamplePackJSON is a contract-valid confirmed pack
// (legacy schema, hash-only, no raw marker or credential),
// so packverify.VerifyDir accepts the sealed directory.
const workedExamplePackJSON = `{
  "schema_version": 1,
  "tool": {"name": "b0la-hunt3r", "version": "0.1.0"},
  "finding": {"title": "BOLA: bob accessed alice's private object",
    "severity": "high", "owasp": "API1:2023", "cwe": "CWE-639"},
  "identities": {"owner": "alice", "accessed_as": "bob"},
  "canary": {"marker_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
  "exchanges": [
    {"role": "owner_baseline", "identity": "alice", "method": "GET",
     "url": "http://127.0.0.1:8888/api/vehicle/123", "status": 200,
     "request_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "response_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "redacted": true},
    {"role": "accessed", "identity": "bob", "method": "GET",
     "url": "http://127.0.0.1:8888/api/vehicle/123", "status": 200,
     "request_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "response_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "redacted": true},
    {"role": "reproduction", "identity": "bob", "method": "GET",
     "url": "http://127.0.0.1:8888/api/vehicle/123", "status": 200,
     "request_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "response_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "redacted": true}
  ],
  "oracle": {"verdict": "confirmed", "rule": "canary_marker",
    "detail": "marker hash present in accessed response"},
  "reproduction": {"runs": 2, "second_run_confirmed": true},
  "safety": {"scope_hosts": ["127.0.0.1:8888"], "methods": ["GET"],
    "writes_excluded": true},
  "redaction": {"attested": true, "fields": ["authorization"]},
  "remediation": "Scope the lookup by owner; return 404; add a two-user test."
}`

func TestSignedPackWorkedExample(t *testing.T) {
	root := t.TempDir()
	packDir := filepath.Join(root, "pack")
	if err := os.MkdirAll(packDir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		packverify.PackFile:   workedExamplePackJSON,
		packverify.ReplayFile: "#!/bin/sh\n# replay\n",
		packverify.ReportFile: "# finding\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(packDir, name),
			[]byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Seal: manifest over the artefacts, written into the
	// pack directory; packverify then verifies from disk
	// and reports the chain hash the signature must cover.
	manifest, err := packverify.BuildFromDir(packDir)
	if err != nil {
		t.Fatalf("BuildFromDir: %v", err)
	}
	rawManifest, err := manifest.Marshal()
	if err != nil {
		t.Fatalf("manifest Marshal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(packDir, packverify.ManifestFile),
		rawManifest, 0o644); err != nil {
		t.Fatal(err)
	}
	res := packverify.VerifyDir(packDir)
	if !res.Valid {
		t.Fatalf("sealed pack does not verify: %v", res.Problems)
	}
	if res.ChainSHA256 != manifest.ChainSHA256 {
		t.Fatalf("VerifyDir chain %q != manifest chain %q",
			res.ChainSHA256, manifest.ChainSHA256)
	}
	chain := res.ChainSHA256

	// Unsigned state is plainly observable: no signature
	// file beside the pack or inside it.
	sigPath := filepath.Join(root, packsign.SignatureFile)
	for _, p := range []string{sigPath,
		filepath.Join(packDir, packsign.SignatureFile)} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unsigned pack: Stat(%q) err = %v, want not-exist", p, err)
		}
	}

	// Sign the chain hash; the detached signature lives
	// beside the pack directory, never inside it (inside
	// would be an uncovered file and break VerifyDir).
	pub, priv, err := packsign.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	sig, err := packsign.SignChainHash(priv, chain,
		time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("SignChainHash: %v", err)
	}
	rawSig, err := sig.Marshal()
	if err != nil {
		t.Fatalf("signature Marshal: %v", err)
	}
	if err := os.WriteFile(sigPath, rawSig, 0o644); err != nil {
		t.Fatal(err)
	}
	if res := packverify.VerifyDir(packDir); !res.Valid {
		t.Fatalf("pack no longer verifies with signature beside it: %v",
			res.Problems)
	}

	// Verify as a recipient would: read the detached file,
	// parse strictly, check it against the chain recomputed
	// from the pack on disk and the out-of-band public key.
	readBack, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := packsign.ParseSignature(readBack)
	if err != nil {
		t.Fatalf("ParseSignature: %v", err)
	}
	fresh := packverify.VerifyDir(packDir)
	if !fresh.Valid {
		t.Fatalf("pack does not verify at signature check: %v", fresh.Problems)
	}
	if err := packsign.VerifyChainHashForChain(pub, parsed,
		fresh.ChainSHA256); err != nil {
		t.Fatalf("VerifyChainHashForChain(signed pack): %v", err)
	}

	// Wrong key: a different signer's public key must not
	// verify this signature.
	otherPub, _, err := packsign.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(other): %v", err)
	}
	if err := packsign.VerifyChainHashForChain(otherPub, parsed,
		chain); !errors.Is(err, packsign.ErrFingerprintMismatch) {
		t.Fatalf("VerifyChainHashForChain(wrong key) = %v, want ErrFingerprintMismatch", err)
	}

	// Tamper one pack file after signing. Both layers must
	// break: packverify refuses the directory, and the
	// chain recomputed over the tampered artefacts is no
	// longer the chain the signature covers.
	tampered := "# finding\ntampered after signing\n"
	if err := os.WriteFile(filepath.Join(packDir, packverify.ReportFile),
		[]byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := packverify.VerifyDir(packDir); res.Valid {
		t.Fatal("tampered pack still verifies under packverify")
	}
	tamperedFiles := map[string][]byte{}
	for name, body := range files {
		tamperedFiles[name] = []byte(body)
	}
	tamperedFiles[packverify.ReportFile] = []byte(tampered)
	rebuilt, err := packverify.BuildManifest(tamperedFiles)
	if err != nil {
		t.Fatalf("BuildManifest(tampered): %v", err)
	}
	if rebuilt.ChainSHA256 == chain {
		t.Fatal("tampering did not change the chain hash")
	}
	if err := packsign.VerifyChainHashForChain(pub, parsed,
		rebuilt.ChainSHA256); !errors.Is(err, packsign.ErrChainMismatch) {
		t.Fatalf("VerifyChainHashForChain(tampered chain) = %v, want ErrChainMismatch", err)
	}
}
