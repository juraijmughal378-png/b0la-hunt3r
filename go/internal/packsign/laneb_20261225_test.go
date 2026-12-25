package packsign

// Lane B (2026-12-25) adversarial review. Hole found:
// subgroup membership alone does not make a public key
// safe to pin. A = [a]B for a small known a (B itself,
// -B, 2B, ...) is a prime-order point anyone can forge
// under: pick r, R = [r]B, S = r + k*a mod L. The
// forgery below verified through VerifyChainHashForChain
// before the fix. Held probes (pinned at the bottom):
// S+L malleability, wrong key, swapped chain, and the
// strict document parser (BOM, duplicate keys, float
// schema_version, leap second, offset stamp, trailing
// data, algorithm case).

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"
)

const laneBChain = "611d0ac0370f1cb94c11d00c96a0253be37902c7db230423c815c7d49d9feb72"

// forgeSmallScalar builds a signature under A = [a]B
// knowing only the small a (r = 1, R = B).
func forgeSmallScalar(pubHex string, a *big.Int, chain, stamp string) Signature {
	pub, _ := hex.DecodeString(pubHex)
	r, _ := hex.DecodeString(
		"5866666666666666666666666666666666666666666666666666666666666666")
	h := sha512.New()
	h.Write(r)
	h.Write(pub)
	h.Write(preimage(chain, stamp))
	sum := h.Sum(nil)
	rev := make([]byte, len(sum))
	for i, b := range sum {
		rev[len(sum)-1-i] = b
	}
	orderTail, _ := new(big.Int).SetString(
		"27742317777372353535851937790883648493", 10)
	L := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 252), orderTail)
	k := new(big.Int).Mod(new(big.Int).SetBytes(rev), L)
	s := new(big.Int).Mod(
		new(big.Int).Add(big.NewInt(1), new(big.Int).Mul(k, a)), L)
	sigRaw := append(append([]byte{}, r...), make([]byte, 32)...)
	sb := s.Bytes()
	for i := 0; i < len(sb); i++ {
		sigRaw[32+i] = sb[len(sb)-1-i]
	}
	return Signature{
		SchemaVersion: SchemaVersion,
		Algorithm:     Algorithm,
		ChainSHA256:   chain,
		// Fingerprint is filled by the caller from the
		// raw key hash: Fingerprint() itself must refuse
		// these keys, so it cannot be used here.
		SignedAt:  stamp,
		Signature: base64.StdEncoding.EncodeToString(sigRaw),
	}
}

func TestLaneBSmallScalarPublicKeysRefused(t *testing.T) {
	orderTail, _ := new(big.Int).SetString(
		"27742317777372353535851937790883648493", 10)
	L := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 252), orderTail)
	cases := []struct {
		name string
		pub  string
		a    *big.Int
	}{
		{"base point a=1",
			"5866666666666666666666666666666666666666666666666666666666666666",
			big.NewInt(1)},
		{"negated base point a=L-1",
			"58666666666666666666666666666666666666666666666666666666666666e6",
			new(big.Int).Sub(L, big.NewInt(1))},
		{"2B a=2",
			"c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022",
			big.NewInt(2)},
		{"1024B at the bound",
			"3dc127f359439590c59679f5f4956529069c510518dab82e797e69597101eb1a",
			big.NewInt(1024)},
	}
	stamp := "2026-12-25T10:00:00Z"
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pub, err := hex.DecodeString(tc.pub)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParsePublicKeyHex(tc.pub); !errors.Is(err, ErrInvalidKey) {
				t.Errorf("ParsePublicKeyHex err = %v, want ErrInvalidKey", err)
			}
			if _, err := Fingerprint(ed25519.PublicKey(pub)); !errors.Is(err, ErrInvalidKey) {
				t.Errorf("Fingerprint err = %v, want ErrInvalidKey", err)
			}
			sig := forgeSmallScalar(tc.pub, tc.a, laneBChain, stamp)
			// Name the key by its raw fingerprint, as an
			// attacker presenting the forgery would.
			sum := sha256.Sum256(pub)
			sig.PublicKeyFingerprint = hex.EncodeToString(sum[:])
			if err := VerifyChainHashForChain(
				ed25519.PublicKey(pub), sig, laneBChain); err == nil {
				t.Errorf("forged signature verified under small-scalar key")
			}
		})
	}
}

// Honest keys still pass the strengthened check.
func TestLaneBHonestKeysStillVerify(t *testing.T) {
	for i := 0; i < 20; i++ {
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
}

// Held probes: these already failed closed before lane B.
func TestLaneBHeldProbes(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignChainHash(priv, laneBChain, testTime)
	if err != nil {
		t.Fatal(err)
	}
	// S+L malleability.
	raw, _ := base64.StdEncoding.DecodeString(sig.Signature)
	orderTail, _ := new(big.Int).SetString(
		"27742317777372353535851937790883648493", 10)
	L := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 252), orderTail)
	sb := make([]byte, 32)
	copy(sb, raw[32:])
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		sb[i], sb[j] = sb[j], sb[i]
	}
	sPlus := new(big.Int).Add(new(big.Int).SetBytes(sb), L)
	mal := append(append([]byte{}, raw[:32]...), make([]byte, 32)...)
	b := sPlus.Bytes()
	for i := 0; i < len(b) && i < 32; i++ {
		mal[32+i] = b[len(b)-1-i]
	}
	malleated := sig
	malleated.Signature = base64.StdEncoding.EncodeToString(mal)
	if err := VerifyChainHash(pub, malleated); err == nil {
		t.Error("S+L malleated signature verified")
	}
	// Wrong key and swapped chain.
	pub2, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChainHash(pub2, sig); !errors.Is(err, ErrFingerprintMismatch) {
		t.Errorf("wrong key err = %v, want ErrFingerprintMismatch", err)
	}
	other := strings.Repeat("a", 64)
	if err := VerifyChainHashForChain(pub, sig, other); !errors.Is(err, ErrChainMismatch) {
		t.Errorf("swapped chain err = %v, want ErrChainMismatch", err)
	}
	// Strict document parser.
	good, err := sig.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	doc := func(stamp, algo string) []byte {
		return []byte(`{"schema_version":1,"algorithm":"` + algo +
			`","chain_sha256":"` + laneBChain +
			`","public_key_fingerprint":"` + sig.PublicKeyFingerprint +
			`","signed_at":"` + stamp +
			`","signature":"` + sig.Signature + `"}`)
	}
	for name, data := range map[string][]byte{
		"BOM":             append([]byte{0xef, 0xbb, 0xbf}, good...),
		"duplicate key":   []byte(`{"schema_version":1,"schema_version":1}`),
		"float schema":    []byte(`{"schema_version":1.0}`),
		"leap second":     doc("2026-12-31T23:59:60Z", Algorithm),
		"offset stamp":    doc("2026-12-25T10:00:00+00:00", Algorithm),
		"algorithm case":  doc(sig.SignedAt, "Ed25519"),
		"trailing junk":   append(append([]byte{}, good...), []byte("{}")...),
		"truncated":       good[:len(good)-10],
		"extended padded": append(append([]byte{}, good...), []byte(strings.Repeat(" ", MaxSignatureBytes))...),
	} {
		if _, err := ParseSignature(data); err == nil {
			t.Errorf("ParseSignature accepted %s", name)
		}
	}
}
