package packsign

// Adversarial review lane D, 2026-12-24: degenerate
// (small-order) public keys and out-of-range signed_at.
//
// Go's ed25519.Verify is cofactored: it checks
// [8][S]B = [8]R + [8][k]A, so for any public key A of
// small order ([8]A = identity) the key term vanishes
// and R = base point, S = 1 verifies for EVERY message.
// Reproduced end-to-end through the CLI before this fix:
// verify-pack --pubkey 0100...00 (identity point) with
// that forged signature printed "signed: detached
// Ed25519 signature verified" and exited 0. A reviewer
// pinning such a key (or accepting it from the pack and
// comparing only a fingerprint the attacker also chose)
// gets false authenticity. Degenerate keys must be
// refused at parse/fingerprint/verify time, including
// non-canonical encodings (y >= p) that Go's verifier
// also accepted in the probe (edff..7f, eeff..7f).

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

// forgedForSmallOrder is R = base point, S = 1: it
// verifies under any small-order public key with Go's
// cofactored verification, for any message.
func forgedForSmallOrder(t *testing.T) string {
	t.Helper()
	r, err := hex.DecodeString(
		"5866666666666666666666666666666666666666666666666666666666666666")
	if err != nil {
		t.Fatal(err)
	}
	raw := append(append([]byte{}, r...), make([]byte, 32)...)
	raw[32] = 1
	return base64.StdEncoding.EncodeToString(raw)
}

func TestReviewSmallOrderPublicKeysRefused(t *testing.T) {
	chain := "611d0ac0370f1cb94c11d00c96a0253be37902c7db230423c815c7d49d9feb72"
	smallOrder := map[string]string{
		"identity y=1":          "0100000000000000000000000000000000000000000000000000000000000000",
		"identity negative x0":  "0100000000000000000000000000000000000000000000000000000000000080",
		"order-4 y=0":           "0000000000000000000000000000000000000000000000000000000000000000",
		"order-4 y=0 sign bit":  "0000000000000000000000000000000000000000000000000000000000000080",
		"order-2 y=-1":          "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"non-canonical y=p":     "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"non-canonical y=p+1":   "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"non-canonical y=p-1+1": "efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	}
	for name, pubHex := range smallOrder {
		pub, err := hex.DecodeString(pubHex)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParsePublicKeyHex(pubHex); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s: ParsePublicKeyHex err = %v, want ErrInvalidKey", name, err)
		}
		if _, err := ParsePublicKeyBase64(
			base64.StdEncoding.EncodeToString(pub)); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s: ParsePublicKeyBase64 err = %v, want ErrInvalidKey", name, err)
		}
		if _, err := Fingerprint(ed25519.PublicKey(pub)); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s: Fingerprint err = %v, want ErrInvalidKey", name, err)
		}
		if _, err := PublicKeyHex(ed25519.PublicKey(pub)); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s: PublicKeyHex err = %v, want ErrInvalidKey", name, err)
		}
		// The full forgery: signature document naming this
		// key's fingerprint, R = base point, S = 1.
		fp := sha256.Sum256(pub)
		sig := Signature{
			SchemaVersion:        SchemaVersion,
			Algorithm:            Algorithm,
			ChainSHA256:          chain,
			PublicKeyFingerprint: hex.EncodeToString(fp[:]),
			SignedAt:             "2026-12-24T10:00:00Z",
			Signature:            forgedForSmallOrder(t),
		}
		if err := VerifyChainHashForChain(
			ed25519.PublicKey(pub), sig, chain); err == nil {
			t.Errorf("%s: forged signature verified under degenerate key", name)
		}
	}
}

// A point that is not on the curve at all must also be
// refused as a public key, not merely fail verification
// later (fingerprint pinning would otherwise bless it).
func TestReviewOffCurvePublicKeyRefused(t *testing.T) {
	// y = 2: x^2 = (y^2-1)/(d*y^2+1) has no solution
	// for some small y; scan a few and require every
	// accepted key to at least round-trip sign/verify
	// is impossible here, so assert refusal for the
	// known non-residue encodings found by the scan in
	// review (y=2..9 checked against the curve equation
	// offline; only assert the ones that are off-curve).
	for _, y := range []byte{2, 3, 4, 5, 6, 7, 8, 9} {
		pub := make([]byte, ed25519.PublicKeySize)
		pub[0] = y
		// Whether on-curve or not, a bare small-y point
		// is never in the prime-order subgroup generated
		// by the base point with a clamped scalar, except
		// by negligible chance; the subgroup check must
		// refuse it either way.
		if _, err := Fingerprint(ed25519.PublicKey(pub)); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("y=%d: Fingerprint err = %v, want ErrInvalidKey", y, err)
		}
	}
}

// Real keys must keep working: many fresh key pairs
// parse, fingerprint, sign and verify.
func TestReviewRealKeysStillAccepted(t *testing.T) {
	chain := "611d0ac0370f1cb94c11d00c96a0253be37902c7db230423c815c7d49d9feb72"
	for i := 0; i < 25; i++ {
		pub, priv, err := GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		pubHex, err := PublicKeyHex(pub)
		if err != nil {
			t.Fatalf("PublicKeyHex(real key): %v", err)
		}
		parsed, err := ParsePublicKeyHex(pubHex)
		if err != nil {
			t.Fatalf("ParsePublicKeyHex(real key): %v", err)
		}
		sig, err := SignChainHash(priv, chain, time.Now())
		if err != nil {
			t.Fatalf("SignChainHash: %v", err)
		}
		if err := VerifyChainHashForChain(parsed, sig, chain); err != nil {
			t.Fatalf("VerifyChainHashForChain(real key): %v", err)
		}
	}
}

// SignChainHash must not return a Signature its own
// Marshal/ParseSignature would refuse: a year outside
// 0000-9999 formatted to a stamp parseStamp rejects,
// so the caller got an unserialisable "signed" result.
func TestReviewSignRejectsOutOfRangeYear(t *testing.T) {
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	chain := "611d0ac0370f1cb94c11d00c96a0253be37902c7db230423c815c7d49d9feb72"
	for _, when := range []time.Time{
		time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC),
	} {
		if sig, err := SignChainHash(priv, chain, when); err == nil {
			if _, merr := sig.Marshal(); merr != nil {
				t.Errorf("year %d: signed but Marshal refuses: %v",
					when.Year(), merr)
			} else {
				t.Errorf("year %d: SignChainHash accepted out-of-range year",
					when.Year())
			}
		}
	}
}
