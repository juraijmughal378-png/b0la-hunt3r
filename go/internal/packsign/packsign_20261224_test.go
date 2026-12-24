package packsign

// Lane C, 2026-12-24 (Week 4 oracle, audit gap 5):
// Ed25519 authenticity for evidence-pack chain hashes.
// All keys/times/hashes are fixed fixtures so every result
// is deterministic; the only randomness exercised is
// GenerateKeyPair, asserted by shape and round-trip only.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// fixedKey derives a deterministic key pair from a fixed
// seed (bytes 0..31). Test fixture only — never a real key.
func fixedKey() (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

func otherKey() (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(0xa0 + i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

var (
	testChain  = strings.Repeat("ab", 32) // 64 lowercase hex
	testChain2 = strings.Repeat("cd", 32)
	testTime   = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
)

func mustSign(t *testing.T) (ed25519.PublicKey, Signature) {
	t.Helper()
	pub, priv := fixedKey()
	sig, err := SignChainHash(priv, testChain, testTime)
	if err != nil {
		t.Fatalf("SignChainHash: %v", err)
	}
	return pub, sig
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, sig := mustSign(t)
	if sig.SchemaVersion != 1 || sig.Algorithm != "ed25519" {
		t.Fatalf("stamp = %d/%q, want 1/ed25519", sig.SchemaVersion, sig.Algorithm)
	}
	if sig.ChainSHA256 != testChain || sig.SignedAt != "2026-12-24T10:00:00Z" {
		t.Fatalf("chain/signed_at = %q/%q", sig.ChainSHA256, sig.SignedAt)
	}
	fp, err := Fingerprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	if sig.PublicKeyFingerprint != fp {
		t.Fatalf("fingerprint = %q, want %q", sig.PublicKeyFingerprint, fp)
	}
	// Fingerprint is SHA-256 of the raw public key, hex.
	sum := sha256.Sum256(pub)
	if fp != hex.EncodeToString(sum[:]) {
		t.Fatalf("fingerprint is not sha256(pub) hex")
	}
	if err := VerifyChainHash(pub, sig); err != nil {
		t.Fatalf("VerifyChainHash: %v", err)
	}
	if err := VerifyChainHashForChain(pub, sig, testChain); err != nil {
		t.Fatalf("VerifyChainHashForChain: %v", err)
	}
	// Marshal -> ParseSignature -> verify, byte-stable.
	data, err := sig.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSignature(data)
	if err != nil {
		t.Fatalf("ParseSignature(Marshal): %v", err)
	}
	if parsed != sig {
		t.Fatalf("parsed %+v != signed %+v", parsed, sig)
	}
	if err := VerifyChainHashForChain(pub, parsed, testChain); err != nil {
		t.Fatalf("verify parsed: %v", err)
	}
	again, err := parsed.Marshal()
	if err != nil || string(again) != string(data) {
		t.Fatalf("marshal not byte-stable: %v", err)
	}
	// Signing is deterministic (Ed25519): same inputs, same
	// document.
	_, sig2 := mustSign(t)
	if sig2 != sig {
		t.Fatal("same key/chain/time produced a different signature")
	}
}

func TestSignNormalisesTimeToUTCSeconds(t *testing.T) {
	_, priv := fixedKey()
	pkt := time.FixedZone("PKT", 5*60*60)
	sig, err := SignChainHash(priv, testChain,
		time.Date(2026, 12, 24, 15, 0, 0, 987654321, pkt))
	if err != nil {
		t.Fatal(err)
	}
	if sig.SignedAt != "2026-12-24T10:00:00Z" {
		t.Fatalf("signed_at = %q, want UTC whole seconds", sig.SignedAt)
	}
	pub, _ := fixedKey()
	if err := VerifyChainHash(pub, sig); err != nil {
		t.Fatalf("verify: %v", err)
	}
	stamp, err := sig.SignedAtTime()
	if err != nil || !stamp.Equal(testTime) {
		t.Fatalf("SignedAtTime = %v, %v", stamp, err)
	}
}

func TestTamperingFails(t *testing.T) {
	pub, sig := mustSign(t)

	tamperedChain := sig
	tamperedChain.ChainSHA256 = testChain2
	if err := VerifyChainHash(pub, tamperedChain); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("tampered chain: err = %v, want ErrSignatureInvalid", err)
	}

	tamperedTime := sig
	tamperedTime.SignedAt = "2026-12-24T10:00:01Z"
	if err := VerifyChainHash(pub, tamperedTime); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("tampered signed_at: err = %v, want ErrSignatureInvalid", err)
	}

	// Flip one signature byte, re-encode canonically so only
	// the cryptography can catch it.
	raw, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 0xff
	tamperedSig := sig
	tamperedSig.Signature = base64.StdEncoding.EncodeToString(raw)
	if err := VerifyChainHash(pub, tamperedSig); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("tampered signature bytes: err = %v, want ErrSignatureInvalid", err)
	}

	// A genuine signature over a DIFFERENT pack must not
	// verify for this pack, with the distinct chain error.
	if err := VerifyChainHashForChain(pub, sig, testChain2); !errors.Is(err, ErrChainMismatch) {
		t.Fatalf("wrong expected chain: err = %v, want ErrChainMismatch", err)
	}
	if err := VerifyChainHashForChain(pub, sig, "not-a-hash"); !errors.Is(err, ErrInvalidChainHash) {
		t.Fatalf("bad expected chain: err = %v, want ErrInvalidChainHash", err)
	}
}

func TestWrongKeyAndFingerprintMismatch(t *testing.T) {
	_, sig := mustSign(t)
	otherPub, otherPriv := otherKey()

	// Wrong key: distinct fingerprint failure, not a generic
	// bad signature — a reviewer pinning a fingerprint can
	// tell "not the key I pinned" from "tampered pack".
	err := VerifyChainHash(otherPub, sig)
	if !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("wrong key: err = %v, want ErrFingerprintMismatch", err)
	}
	if errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("wrong key must not also report ErrSignatureInvalid: %v", err)
	}

	// Attacker re-signs the same chain with their own key and
	// swaps in their fingerprint: valid under THEIR key, but
	// the pinned key refuses it. This is why the public key
	// must come from out of band, not from inside the pack.
	forged, err := SignChainHash(otherPriv, testChain, testTime)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChainHash(otherPub, forged); err != nil {
		t.Fatalf("forged sig should verify under attacker key: %v", err)
	}
	pub, _ := fixedKey()
	if err := VerifyChainHashForChain(pub, forged, testChain); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("forged sig under pinned key: err = %v, want ErrFingerprintMismatch", err)
	}

	// Editing only the fingerprint field of a genuine
	// signature is caught the same way.
	edited := sig
	otherFP, _ := Fingerprint(otherPub)
	edited.PublicKeyFingerprint = otherFP
	if err := VerifyChainHash(pub, edited); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("edited fingerprint: err = %v, want ErrFingerprintMismatch", err)
	}
}

func TestDomainSeparation(t *testing.T) {
	pub, priv := fixedKey()
	_, sig := mustSign(t)

	// A signature over the bare chain-hash bytes (as another
	// protocol might produce) must not verify as a pack
	// signature, even with every field copied across.
	chainBytes, _ := hex.DecodeString(testChain)
	for name, msg := range map[string][]byte{
		"raw chain bytes":  chainBytes,
		"chain hex string": []byte(testChain),
		"chain and time":   []byte(testChain + "\n" + sig.SignedAt),
		"domain only":      []byte(domain),
	} {
		candidate := sig
		candidate.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
		if err := VerifyChainHash(pub, candidate); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("%s: err = %v, want ErrSignatureInvalid", name, err)
		}
	}
	// And the genuine preimage is exactly the documented one.
	want := "b0la-hunt3r/packsign/v1\n" + testChain + "\n2026-12-24T10:00:00Z"
	if string(preimage(testChain, sig.SignedAt)) != want {
		t.Fatalf("preimage = %q, want %q", preimage(testChain, sig.SignedAt), want)
	}
	raw, _ := base64.StdEncoding.DecodeString(sig.Signature)
	if !ed25519.Verify(pub, []byte(want), raw) {
		t.Fatal("genuine signature does not verify over documented preimage")
	}
}

func TestSignedAtIsSignerClaimNotFreshnessProof(t *testing.T) {
	// No timestamp authority: the key holder can backdate,
	// and the backdated signature verifies. This test pins
	// that honest limit so nobody later claims signed_at
	// proves when a pack existed.
	pub, priv := fixedKey()
	backdated, err := SignChainHash(priv, testChain,
		time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChainHash(pub, backdated); err != nil {
		t.Fatalf("backdated signature should verify (signer claim only): %v", err)
	}
}

func TestKeyHelpers(t *testing.T) {
	pub, _ := fixedKey()

	hexKey, err := PublicKeyHex(pub)
	if err != nil || len(hexKey) != 64 {
		t.Fatalf("PublicKeyHex = %q, %v", hexKey, err)
	}
	parsed, err := ParsePublicKeyHex(hexKey)
	if err != nil || !parsed.Equal(pub) {
		t.Fatalf("ParsePublicKeyHex round-trip: %v", err)
	}
	b64Key := base64.StdEncoding.EncodeToString(pub)
	parsed, err = ParsePublicKeyBase64(b64Key)
	if err != nil || !parsed.Equal(pub) {
		t.Fatalf("ParsePublicKeyBase64 round-trip: %v", err)
	}

	for name, bad := range map[string]string{
		"empty":        "",
		"short hex":    hexKey[:62],
		"long hex":     hexKey + "ab",
		"uppercase":    strings.ToUpper(hexKey),
		"non-hex":      strings.Repeat("zz", 32),
		"space padded": " " + hexKey,
	} {
		if _, err := ParsePublicKeyHex(bad); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("ParsePublicKeyHex %s: err = %v, want ErrInvalidKey", name, err)
		}
	}
	for name, bad := range map[string]string{
		"empty":          "",
		"not base64":     "!!!",
		"missing pad":    strings.TrimRight(b64Key, "="),
		"wrong length":   base64.StdEncoding.EncodeToString(pub[:16]),
		"url-safe chars": strings.Repeat("-", 43) + "=",
	} {
		if _, err := ParsePublicKeyBase64(bad); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("ParsePublicKeyBase64 %s: err = %v, want ErrInvalidKey", name, err)
		}
	}
	if _, err := Fingerprint(nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Fingerprint(nil): %v", err)
	}
	if _, err := Fingerprint(pub[:31]); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Fingerprint(short): %v", err)
	}
	if _, err := PublicKeyHex(nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("PublicKeyHex(nil): %v", err)
	}

	genPub, genPriv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if len(genPub) != ed25519.PublicKeySize || len(genPriv) != ed25519.PrivateKeySize {
		t.Fatalf("generated sizes %d/%d", len(genPub), len(genPriv))
	}
	genSig, err := SignChainHash(genPriv, testChain, testTime)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChainHashForChain(genPub, genSig, testChain); err != nil {
		t.Fatalf("generated pair round-trip: %v", err)
	}
}

func TestSignRejectsBadInputs(t *testing.T) {
	_, priv := fixedKey()
	for name, chain := range map[string]string{
		"empty":     "",
		"short":     testChain[:62],
		"long":      testChain + "ab",
		"uppercase": strings.ToUpper(testChain),
		"non-hex":   strings.Repeat("gh", 32),
		"prefixed":  "sha256:" + testChain,
	} {
		if _, err := SignChainHash(priv, chain, testTime); !errors.Is(err, ErrInvalidChainHash) {
			t.Fatalf("chain %s: err = %v, want ErrInvalidChainHash", name, err)
		}
	}
	for name, key := range map[string]ed25519.PrivateKey{
		"nil":   nil,
		"empty": {},
		"seed only (32)": func() ed25519.PrivateKey {
			return ed25519.PrivateKey(priv.Seed())
		}(),
		"short": priv[:63],
		"long":  append(append(ed25519.PrivateKey{}, priv...), 0),
		"public half swapped": func() ed25519.PrivateKey {
			otherPub, _ := otherKey()
			k := append(ed25519.PrivateKey{}, priv...)
			copy(k[32:], otherPub)
			return k
		}(),
	} {
		_, err := SignChainHash(key, testChain, testTime)
		if !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("key %s: err = %v, want ErrInvalidKey", name, err)
		}
		// Errors must never echo key material.
		if len(key) > 0 && strings.Contains(err.Error(), hex.EncodeToString(key[:8])) {
			t.Fatalf("key %s: error echoes key material: %v", name, err)
		}
	}
	if _, err := SignChainHash(priv, testChain, time.Time{}); err == nil {
		t.Fatal("zero signed_at accepted")
	}
	// Verify side: empty/short public keys fail cleanly
	// (ed25519.Verify would panic on a wrong-length key).
	_, sig := mustSign(t)
	for name, key := range map[string]ed25519.PublicKey{
		"nil": nil, "empty": {}, "short": sigKey(t)[:31], "long": append(sigKey(t), 0),
	} {
		if err := VerifyChainHash(key, sig); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("verify key %s: err = %v, want ErrInvalidKey", name, err)
		}
	}
}

func sigKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _ := fixedKey()
	return pub
}

func validJSON(t *testing.T) string {
	t.Helper()
	_, sig := mustSign(t)
	data, err := sig.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestParseSignatureStrict(t *testing.T) {
	good := validJSON(t)
	_, sig := mustSign(t)

	mutate := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("fixture missing %q", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	cases := map[string]string{
		"empty":            "",
		"whitespace":       "  \n",
		"not json":         "hello",
		"array":            "[]",
		"string":           `"ed25519"`,
		"null document":    "null",
		"trailing data":    good + "{}",
		"trailing garbage": good + "x",
		"unknown key":      mutate(`"algorithm"`, `"comment": "x", "algorithm"`),
		"duplicate key":    mutate(`"algorithm"`, `"algorithm": "ed25519", "algorithm"`),
		"case-variant key": mutate(`"algorithm"`, `"Algorithm"`),
		"case-variant chain": mutate(
			`"chain_sha256"`, `"Chain_SHA256"`),
		"missing key": mutate(`  "algorithm": "ed25519",`+"\n", ""),
		"null value":  mutate(`"ed25519"`, `null`),
		"schema 0":    mutate(`"schema_version": 1`, `"schema_version": 0`),
		"schema 2":    mutate(`"schema_version": 1`, `"schema_version": 2`),
		"schema string": mutate(
			`"schema_version": 1`, `"schema_version": "1"`),
		"schema float": mutate(
			`"schema_version": 1`, `"schema_version": 1.5`),
		"algorithm mismatch": mutate(`"ed25519"`, `"rsa"`),
		"algorithm case":     mutate(`"ed25519"`, `"Ed25519"`),
		"chain short":        mutate(testChain, testChain[:62]),
		"chain uppercase":    mutate(testChain, strings.ToUpper(testChain)),
		"chain non-hex":      mutate(testChain, strings.Repeat("zz", 32)),
		"fingerprint short": mutate(
			sig.PublicKeyFingerprint, sig.PublicKeyFingerprint[:40]),
		"fingerprint uppercase": mutate(
			sig.PublicKeyFingerprint, strings.ToUpper(sig.PublicKeyFingerprint)),
		"signed_at offset": mutate(
			`"2026-12-24T10:00:00Z"`, `"2026-12-24T15:00:00+05:00"`),
		"signed_at no zone": mutate(
			`"2026-12-24T10:00:00Z"`, `"2026-12-24T10:00:00"`),
		"signed_at fractional": mutate(
			`"2026-12-24T10:00:00Z"`, `"2026-12-24T10:00:00.5Z"`),
		"signed_at lowercase z": mutate(
			`"2026-12-24T10:00:00Z"`, `"2026-12-24T10:00:00z"`),
		"signed_at impossible": mutate(
			`"2026-12-24T10:00:00Z"`, `"2026-02-30T10:00:00Z"`),
		"signed_at garbage": mutate(
			`"2026-12-24T10:00:00Z"`, `"yesterday"`),
		"signature bad base64": mutate(sig.Signature, "!!!not-base64!!!"),
		"signature missing pad": mutate(
			sig.Signature, strings.TrimRight(sig.Signature, "=")),
		"signature wrong length": mutate(sig.Signature,
			base64.StdEncoding.EncodeToString(make([]byte, 32))),
		"signature empty": mutate(sig.Signature, ""),
		"signature number": mutate(
			`"`+sig.Signature+`"`, `12345`),
		"oversized": good + strings.Repeat(" ", MaxSignatureBytes),
		// A secret-shaped unknown key must be refused without
		// the parser echoing it into the error.
		"secret-shaped key": mutate(`"algorithm"`,
			`"sk-live-SECRETVALUE": "x", "algorithm"`),
	}
	for name, doc := range cases {
		_, err := ParseSignature([]byte(doc))
		if err == nil {
			t.Fatalf("%s: ParseSignature accepted %q", name, doc)
		}
		if strings.Contains(err.Error(), "SECRETVALUE") ||
			strings.Contains(err.Error(), sig.Signature) {
			t.Fatalf("%s: error echoes input: %v", name, err)
		}
	}
	// The untouched document still parses, with or without
	// surrounding whitespace, and keys in another order.
	if _, err := ParseSignature([]byte(" \n" + good + "\n")); err != nil {
		t.Fatalf("whitespace-wrapped good document: %v", err)
	}
	var asMap map[string]json.RawMessage
	if err := json.Unmarshal([]byte(good), &asMap); err != nil {
		t.Fatal(err)
	}
	reordered, _ := json.Marshal(asMap) // map order differs; same key set
	if _, err := ParseSignature(reordered); err != nil {
		t.Fatalf("reordered keys: %v", err)
	}
}

func TestVerifyRejectsMalformedStruct(t *testing.T) {
	pub, sig := mustSign(t)
	// Hand-built structs bypass ParseSignature, so verify
	// must validate fields itself.
	for name, bad := range map[string]Signature{
		"zero value":      {},
		"schema 2":        {SchemaVersion: 2, Algorithm: Algorithm, ChainSHA256: sig.ChainSHA256, PublicKeyFingerprint: sig.PublicKeyFingerprint, SignedAt: sig.SignedAt, Signature: sig.Signature},
		"algorithm rsa":   {SchemaVersion: 1, Algorithm: "rsa", ChainSHA256: sig.ChainSHA256, PublicKeyFingerprint: sig.PublicKeyFingerprint, SignedAt: sig.SignedAt, Signature: sig.Signature},
		"bad chain":       {SchemaVersion: 1, Algorithm: Algorithm, ChainSHA256: "xyz", PublicKeyFingerprint: sig.PublicKeyFingerprint, SignedAt: sig.SignedAt, Signature: sig.Signature},
		"bad signed_at":   {SchemaVersion: 1, Algorithm: Algorithm, ChainSHA256: sig.ChainSHA256, PublicKeyFingerprint: sig.PublicKeyFingerprint, SignedAt: "2026-12-24", Signature: sig.Signature},
		"bad signature":   {SchemaVersion: 1, Algorithm: Algorithm, ChainSHA256: sig.ChainSHA256, PublicKeyFingerprint: sig.PublicKeyFingerprint, SignedAt: sig.SignedAt, Signature: "%%%"},
		"short sig b64":   {SchemaVersion: 1, Algorithm: Algorithm, ChainSHA256: sig.ChainSHA256, PublicKeyFingerprint: sig.PublicKeyFingerprint, SignedAt: sig.SignedAt, Signature: base64.StdEncoding.EncodeToString(make([]byte, 10))},
		"bad fingerprint": {SchemaVersion: 1, Algorithm: Algorithm, ChainSHA256: sig.ChainSHA256, PublicKeyFingerprint: "nope", SignedAt: sig.SignedAt, Signature: sig.Signature},
	} {
		if err := VerifyChainHash(pub, bad); err == nil {
			t.Fatalf("%s: VerifyChainHash accepted malformed struct", name)
		}
		if _, err := bad.Marshal(); err == nil {
			t.Fatalf("%s: Marshal accepted malformed struct", name)
		}
	}
}

func FuzzParseSignature(f *testing.F) {
	pub, priv := fixedKey()
	sig, err := SignChainHash(priv, testChain, testTime)
	if err != nil {
		f.Fatal(err)
	}
	data, err := sig.Marshal()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"schema_version":1}`))
	f.Fuzz(func(t *testing.T, input []byte) {
		parsed, err := ParseSignature(input)
		if err != nil {
			return
		}
		// Anything that parses must re-marshal and re-parse
		// to itself, and verification must never panic.
		out, err := parsed.Marshal()
		if err != nil {
			t.Fatalf("parsed signature does not marshal: %v", err)
		}
		again, err := ParseSignature(out)
		if err != nil || again != parsed {
			t.Fatalf("re-parse mismatch: %v", err)
		}
		_ = VerifyChainHash(pub, parsed)
	})
}
