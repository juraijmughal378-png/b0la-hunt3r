package main

// verify-pack signing (2026-12-24, Week 4 gap 5).

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packsign"
)

func sealedPackDir(t *testing.T) string {
	t.Helper()
	dir := verifyPackTempDir(t)
	if code, _, errOut := runVerifyPack("--write-manifest", dir); code != 0 {
		t.Fatalf("seal failed: %d %s", code, errOut)
	}
	return dir
}

func TestVerifyPackSignAndVerify(t *testing.T) {
	dir := sealedPackDir(t)
	pub, priv, err := packsign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(packSigningKeyEnv,
		base64.StdEncoding.EncodeToString(priv.Seed()))
	sigPath := filepath.Join(t.TempDir(), packsign.SignatureFile)
	code, out, errOut := runVerifyPack("--sign", "--signature-out", sigPath, dir)
	if code != 0 {
		t.Fatalf("sign exit=%d out=%s err=%s", code, out, errOut)
	}
	if strings.Contains(out+errOut, base64.StdEncoding.EncodeToString(priv.Seed())) {
		t.Fatal("private key echoed")
	}
	info, err := os.Stat(sigPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("signature file mode: %v %v", info, err)
	}
	pubHex := hex.EncodeToString(pub)
	code, out, errOut = runVerifyPack("--signature", sigPath, "--pubkey", pubHex, dir)
	if code != 0 || !strings.Contains(out, "signed: detached Ed25519 signature verified") {
		t.Fatalf("signed verify exit=%d out=%s err=%s", code, out, errOut)
	}
	// JSON shape carries signed + fingerprint.
	code, out, _ = runVerifyPack("--json", "--signature", sigPath, "--pubkey", pubHex, dir)
	if code != 0 || !strings.Contains(out, `"signed": true`) ||
		!strings.Contains(out, `"public_key_fingerprint"`) {
		t.Fatalf("signed json exit=%d out=%s", code, out)
	}
	// Unsigned verify still says unsigned, plainly.
	code, out, _ = runVerifyPack(dir)
	if code != 0 || !strings.Contains(out, "manifest is unsigned") {
		t.Fatalf("unsigned verify exit=%d out=%s", code, out)
	}
}

func TestVerifyPackSignatureRefusals(t *testing.T) {
	dir := sealedPackDir(t)
	pub, priv, _ := packsign.GenerateKeyPair()
	t.Setenv(packSigningKeyEnv,
		base64.StdEncoding.EncodeToString(priv))
	sigPath := filepath.Join(t.TempDir(), "sig.json")
	if code, _, e := runVerifyPack("--sign", "--signature-out", sigPath, dir); code != 0 {
		t.Fatalf("sign: %d %s", code, e)
	}
	// Wrong key: attacker key must not verify.
	attackerPub, _, _ := packsign.GenerateKeyPair()
	if code, out, _ := runVerifyPack("--signature", sigPath,
		"--pubkey", hex.EncodeToString(attackerPub), dir); code != 1 ||
		!strings.Contains(out, "FAILED") {
		t.Fatalf("wrong key exit=%d out=%s", code, out)
	}
	// Tampered pack after signing: integrity fails first.
	report := filepath.Join(dir, "report.md")
	raw, _ := os.ReadFile(report)
	if err := os.WriteFile(report, append(raw, 'x'), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runVerifyPack("--signature", sigPath,
		"--pubkey", hex.EncodeToString(pub), dir); code != 1 ||
		!strings.Contains(out, "not checked") {
		t.Fatalf("tampered pack exit=%d out=%s", code, out)
	}
	// Signing an invalid pack is refused.
	if code, _, _ := runVerifyPack("--sign", "--force",
		"--signature-out", sigPath, dir); code != 1 {
		t.Fatalf("sign invalid pack exit=%d, want 1", code)
	}
}

func TestVerifyPackSignUsageAndKeyDiscipline(t *testing.T) {
	dir := sealedPackDir(t)
	// Signature inside the pack dir is refused.
	inside := filepath.Join(dir, packsign.SignatureFile)
	t.Setenv(packSigningKeyEnv, "")
	if code, _, _ := runVerifyPack("--sign", "--signature-out", inside, dir); code != 2 {
		t.Fatalf("inside-pack signature exit=%d, want 2", code)
	}
	// No key in env: usage/input error naming the var only.
	outside := filepath.Join(t.TempDir(), "sig.json")
	if code, _, errOut := runVerifyPack("--sign", "--signature-out", outside, dir); code != 2 ||
		!strings.Contains(errOut, packSigningKeyEnv) {
		t.Fatalf("missing key exit=%d err=%s", code, errOut)
	}
	// Garbage key never echoed.
	t.Setenv(packSigningKeyEnv, "not-base64-secret-value!!")
	if code, _, errOut := runVerifyPack("--sign", "--signature-out", outside, dir); code != 2 ||
		strings.Contains(errOut, "not-base64-secret-value") {
		t.Fatalf("garbage key exit=%d err=%s", code, errOut)
	}
	// Flag discipline: signature without pubkey, sign+seal.
	for _, args := range [][]string{
		{"--signature", outside, dir},
		{"--pubkey", strings.Repeat("ab", 32), dir},
		{"--sign", "--write-manifest", "--signature-out", outside, dir},
		{"--sign", dir},
		{"--signature-out", outside, dir},
	} {
		if code, _, _ := runVerifyPack(args...); code != 2 {
			t.Errorf("args %v exit=%d, want 2", args, code)
		}
	}
	_ = ed25519.PublicKeySize
}

func TestVerifyPackKeygen(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "pack-signing.key")
	code, out, errOut := runVerifyPack("--keygen", "--key-out", keyPath)
	if code != 0 {
		t.Fatalf("keygen exit=%d out=%s err=%s", code, out, errOut)
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	seed := strings.TrimSpace(string(raw))
	if seed == "" || strings.Contains(out+errOut, seed) {
		t.Fatal("private key printed or empty")
	}
	info, _ := os.Stat(keyPath)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v, want 0600", info.Mode().Perm())
	}
	if !strings.Contains(out, "public key (hex):") ||
		!strings.Contains(out, "fingerprint:") {
		t.Fatalf("keygen output missing public material:\n%s", out)
	}
	// Refuses overwrite without --force; generated key signs.
	if code, _, _ := runVerifyPack("--keygen", "--key-out", keyPath); code != 2 {
		t.Fatalf("keygen overwrite exit=%d, want 2", code)
	}
	dir := sealedPackDir(t)
	t.Setenv(packSigningKeyEnv, seed)
	sigPath := filepath.Join(t.TempDir(), "sig.json")
	if code, _, e := runVerifyPack("--sign", "--signature-out", sigPath, dir); code != 0 {
		t.Fatalf("sign with generated key: %d %s", code, e)
	}
}
