package packsign

import (
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
)

// Review 2026-12-26 probes: signature malleability. Go's
// ed25519.Verify is cofactored, so R shifted by a torsion
// point may verify as a second, distinct signature over
// the same message/key.

func TestReview20261226SignatureMalleabilityRefused(t *testing.T) {
	pub, sig := mustSign(t)
	raw, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil {
		t.Fatal(err)
	}
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

	// R' = R + (0,-1) = (-x_R, -y_R): y' = p - y_R, x sign flips.
	rBytes := make([]byte, 32)
	copy(rBytes, raw[:32])
	sign := rBytes[31] >> 7
	rBytes[31] &^= 0x80
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		rBytes[i], rBytes[j] = rBytes[j], rBytes[i]
	}
	y := new(big.Int).SetBytes(rBytes)
	yNeg := new(big.Int).Sub(p, y)
	enc := yNeg.Bytes()
	r2 := make([]byte, 32)
	for i := 0; i < len(enc); i++ {
		r2[i] = enc[len(enc)-1-i]
	}
	if sign^1 == 1 {
		r2[31] |= 0x80
	}
	malleated := append(append([]byte{}, r2...), raw[32:]...)
	sig2 := sig
	sig2.Signature = base64.StdEncoding.EncodeToString(malleated)
	if err := VerifyChainHash(pub, sig2); err == nil {
		t.Errorf("torsion-shifted R signature verified (malleable)")
	}

	// S' = S + L (non-canonical scalar).
	orderTail, _ := new(big.Int).SetString(
		"27742317777372353535851937790883648493", 10)
	l := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 252), orderTail)
	sBytes := make([]byte, 32)
	copy(sBytes, raw[32:])
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		sBytes[i], sBytes[j] = sBytes[j], sBytes[i]
	}
	s := new(big.Int).SetBytes(sBytes)
	s2 := new(big.Int).Add(s, l)
	encS := s2.Bytes()
	if len(encS) <= 32 {
		out := append([]byte{}, raw[:32]...)
		sb := make([]byte, 32)
		for i := 0; i < len(encS); i++ {
			sb[i] = encS[len(encS)-1-i]
		}
		out = append(out, sb...)
		sig3 := sig
		sig3.Signature = base64.StdEncoding.EncodeToString(out)
		if err := VerifyChainHash(pub, sig3); err == nil {
			t.Errorf("S+L signature verified (non-canonical scalar)")
		}
	}

	// Positive control.
	if err := VerifyChainHash(pub, sig); err != nil {
		t.Fatalf("honest signature refused: %v", err)
	}
}

// Held probes (review 2026-12-26): shapes checked and
// already refused, pinned so they stay refused.
func TestReview20261226HeldProbes(t *testing.T) {
	pub, sig := mustSign(t)
	raw, err := sig.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// Duplicate key spelled with a unicode escape is
	// still a duplicate.
	dup := strings.Replace(string(raw), `"algorithm"`,
		`"algorithm": "ed25519", "algorith\u006d"`, 1)
	if _, err := ParseSignature([]byte(dup)); err == nil {
		t.Errorf("escaped duplicate key accepted")
	}
	// Trailing data, nulls and float schema_version.
	for _, doc := range []string{
		string(raw) + "{}",
		strings.Replace(string(raw), `"ed25519"`, `null`, 1),
		strings.Replace(string(raw), `"schema_version": 1`,
			`"schema_version": 1.0`, 1),
	} {
		if _, err := ParseSignature([]byte(doc)); err == nil {
			t.Errorf("malformed document accepted: %s", doc)
		}
	}
	// Identity R with S=1 is not a forgery under an
	// honest key.
	forged := sig
	identityR := make([]byte, 64)
	identityR[0] = 1 // y=1, x=0
	identityR[32] = 1
	forged.Signature = base64.StdEncoding.EncodeToString(identityR)
	if err := VerifyChainHash(pub, forged); err == nil {
		t.Errorf("identity-R forgery verified")
	}
	// Degenerate keys refused through both parsers:
	// identity point encoding is 01 followed by zeros.
	identity := make([]byte, 32)
	identity[0] = 1
	if _, err := ParsePublicKeyBase64(
		base64.StdEncoding.EncodeToString(identity)); err == nil {
		t.Errorf("identity public key accepted via base64")
	}
	// Positive control still verifies.
	if err := VerifyChainHash(pub, sig); err != nil {
		t.Fatalf("honest signature refused: %v", err)
	}
}
