package packverify

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Lane D (2026-12-23) adversarial review. Bugs found:
// a non-hash chain_sha256 planted in a tampered manifest
// was echoed verbatim into Result (and verify-pack
// --json); a hostile pack directory's entry listing was
// read in full before the pack file cap ran.

func TestLaneDNonHashChainNeverEchoed(t *testing.T) {
	secret := "laned-fake-value-99"
	m, err := BuildManifest(packFiles(t))
	if err != nil {
		t.Fatal(err)
	}
	m.ChainSHA256 = "password=" + secret
	res := VerifyFiles(m, packFiles(t))
	if res.Valid {
		t.Fatal("tampered chain verified")
	}
	if res.ChainSHA256 != "" || strings.Contains(strings.Join(res.Problems, "\n"), secret) {
		t.Fatalf("planted chain echoed: %+v", res)
	}

	// Same through a pack directory whose manifest.json
	// carries the planted chain.
	dir := writePackDir(t, packFiles(t), true)
	raw, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	parsed.ChainSHA256 = "password=" + secret
	tampered, err := parsed.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ManifestFile), tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	res = VerifyDir(dir)
	if res.Valid || res.ChainSHA256 != "" ||
		strings.Contains(strings.Join(res.Problems, "\n"), secret) {
		t.Fatalf("VerifyDir echoed planted chain: %+v", res)
	}
}

func TestLaneDOverCapDirectoryRefused(t *testing.T) {
	dir := writePackDir(t, packFiles(t), true)
	for i := 0; i < MaxPackFiles; i++ {
		name := filepath.Join(dir, fmt.Sprintf("extra%04d.txt", i))
		if err := os.WriteFile(name, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if res := VerifyDir(dir); res.Valid ||
		!strings.Contains(strings.Join(res.Problems, "\n"), "more than") {
		t.Fatalf("over-cap pack dir verified: %+v", res)
	}
	if _, err := BuildFromDir(dir); err == nil ||
		!strings.Contains(err.Error(), "more than") {
		t.Fatalf("BuildFromDir over-cap = %v", err)
	}
}
