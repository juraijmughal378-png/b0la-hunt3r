package packsign

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
)

// Review 2026-12-28 (wave AF, second pass). Hole found:
// the small-scalar refusal stopped at a = 1024, but
// A = [a]B for a = 2048 or a = 1000000 is just as
// forgeable by anyone who tries small scalars offline
// (a million trials is nothing), and forged signatures
// under those keys verified through
// VerifyChainHashForChain. The bound is now checked by
// baby-step giant-step up to maxSmallScalar, so the
// wider bound does not cost a wider walk.

func TestReview20261228bSmallScalarBeyond1024Refused(t *testing.T) {
	orderTail, _ := new(big.Int).SetString(
		"27742317777372353535851937790883648493", 10)
	L := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 252), orderTail)
	stamp := "2026-12-28T10:00:00Z"
	cases := []struct {
		name string
		pub  string
		a    *big.Int
	}{
		{"2048B",
			"4e361107a2152051c42ac3628b5e7fa60ff945856c1186b77ee5d7f9c3911c85",
			big.NewInt(2048)},
		{"1000000B",
			"05c0bded24276005cd6a94524f09250427adda0691427bfbbb35f9fe3e79bc90",
			big.NewInt(1000000)},
		{"-1000000B",
			"05c0bded24276005cd6a94524f09250427adda0691427bfbbb35f9fe3e79bc10",
			new(big.Int).Sub(L, big.NewInt(1000000))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pub, err := hex.DecodeString(tc.pub)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParsePublicKeyHex(tc.pub); !errors.Is(err, ErrInvalidKey) {
				t.Errorf("ParsePublicKeyHex err = %v, want ErrInvalidKey", err)
			}
			sig := forgeSmallScalar(tc.pub, tc.a, laneBChain, stamp)
			sum := sha256.Sum256(pub)
			sig.PublicKeyFingerprint = hex.EncodeToString(sum[:])
			if err := VerifyChainHashForChain(
				ed25519.PublicKey(pub), sig, laneBChain); err == nil {
				t.Errorf("forged signature verified under small-scalar key")
			}
		})
	}
	// Boundary keys at the new bound are refused too.
	for _, pubHex := range []string{
		"64346a57c758e0a9cd3ae7810a4f3c24a538d95a686b5af48e51e974b0a3a4ac", // 2047B
		"a81ba7b2c9a28ac5d89830917f4235bc95cc0bd821e5642ce9f4c0e99389ae56", // 2049B
		"8e778dfacf07d1260fbc81b315444b798e944f996eacceb530136ecc930b364c", // maxSmallScalar B
		"8e778dfacf07d1260fbc81b315444b798e944f996eacceb530136ecc930b36cc", // -maxSmallScalar B
	} {
		if _, err := ParsePublicKeyHex(pubHex); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("ParsePublicKeyHex(%s) err = %v, want ErrInvalidKey", pubHex, err)
		}
	}
	// Positive controls: just past the bound is accepted
	// (the bound is a dictionary bound, not a proof a
	// larger known scalar is honest), and an honest key
	// still signs and verifies.
	if _, err := ParsePublicKeyHex(
		"ded1132b3c2edd9e40765ba13b8274e7c1c52809c30a96c9615e6b7276de07ae"); err != nil {
		t.Errorf("key just past bound refused: %v", err)
	}
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignChainHash(priv, laneBChain, testTime)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChainHashForChain(pub, sig, laneBChain); err != nil {
		t.Fatalf("honest key refused: %v", err)
	}
}
