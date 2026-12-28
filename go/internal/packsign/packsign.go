// Package packsign adds optional Ed25519 authenticity to
// evidence packs (Week 4 oracle audit gap 5, 2026-12-24).
//
// internal/packverify gives a pack integrity: its manifest
// chain hash (Manifest.ChainSHA256, lowercase SHA-256 hex)
// breaks if any covered file is edited without rebuilding
// the manifest. Integrity is not authenticity: whoever can
// rewrite the whole pack directory can rebuild every file
// hash, the manifest and the chain hash, and packverify
// will still pass. This package lets the pack producer sign
// that chain hash with an Ed25519 private key, producing a
// small detached signature document a reviewer can check
// against a public key they obtained OUT OF BAND (pinned in
// a report, a client email, a trusted repository, ...).
//
// Trust rules a caller must keep:
//
//   - A public key carried inside the pack proves nothing:
//     an attacker who rewrites the pack can generate their
//     own key pair and re-sign. Verification is only as
//     strong as the out-of-band channel the reviewer got
//     the public key (or its fingerprint) through.
//   - The private key is the caller's responsibility. This
//     package never writes key material to disk, never logs
//     it and never echoes it in errors. GenerateKeyPair
//     returns it in memory only; storing it (0600 file,
//     secret manager, hardware token) and keeping it out of
//     the pack directory is up to the caller. Anyone holding
//     the private key can sign any chain hash.
//   - signed_at is a claim by the signer, taken from the
//     signer's clock. It is bound into the signature (it
//     cannot be edited afterwards), but there is no
//     timestamp authority here: a signature backdated by
//     the key holder verifies exactly like an honest one.
//     Treat signed_at as bookkeeping, not as proof of when
//     the pack existed.
//   - An unsigned pack remains integrity-only. Absence of a
//     signature must be reported as "unsigned", never
//     silently upgraded to "authentic".
//
// Detached signature format (schema version 1), one JSON
// object, exactly these keys:
//
//	{
//	  "schema_version": 1,
//	  "algorithm": "ed25519",
//	  "chain_sha256": "<64 lowercase hex: packverify chain>",
//	  "public_key_fingerprint": "<64 lowercase hex>",
//	  "signed_at": "2026-12-24T10:00:00Z",
//	  "signature": "<base64, 64 raw bytes>"
//	}
//
// public_key_fingerprint is SHA-256 of the raw 32-byte
// public key, lowercase hex. It identifies which key the
// signer claims to have used; VerifyChainHash refuses a
// key whose fingerprint differs, so a reviewer pinning a
// fingerprint gets a distinct failure instead of a generic
// bad-signature result.
//
// The signed preimage is domain-separated so a pack
// signature can never be replayed as a signature over the
// bare chain hash (or in any other protocol that signs
// hashes or timestamps):
//
//	"b0la-hunt3r/packsign/v1\n" + chain_sha256 + "\n" + signed_at
//
// with chain_sha256 and signed_at exactly as they appear in
// the JSON document. The signature file itself cannot be
// covered by the manifest it signs (that would be
// circular): a caller storing it beside the pack must keep
// it outside the manifest's covered set and say so.
package packsign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"
	"time"
)

// SchemaVersion and Algorithm stamp generated signatures.
const (
	SchemaVersion = 1
	Algorithm     = "ed25519"
)

// SignatureFile is the suggested name for the detached
// signature document stored beside a pack. It must not be
// listed in the manifest whose chain it signs.
const SignatureFile = "manifest.sig.json"

// MaxSignatureBytes caps a signature document. A real one
// is a few hundred bytes; the cap refuses a padded or
// hostile document before it is decoded.
const MaxSignatureBytes = 8192

// domain is the domain-separation prefix of the signed
// preimage. Changing it (or the preimage shape) requires a
// new schema version.
const domain = "b0la-hunt3r/packsign/v1\n"

// Sentinel errors. Callers can distinguish the failure
// classes with errors.Is; messages never contain key
// material, signature bytes or other input values.
var (
	// ErrInvalidChainHash: chain hash is not 64 lowercase
	// hex characters (the packverify chain format).
	ErrInvalidChainHash = errors.New("packsign: chain_sha256 must be a lowercase SHA-256 hex hash")
	// ErrInvalidKey: key has the wrong length, a private
	// key whose public half does not match its seed, or a
	// degenerate (small-order / off-subgroup /
	// small-scalar) public key anyone could forge
	// signatures under.
	ErrInvalidKey = errors.New("packsign: invalid Ed25519 key")
	// ErrFingerprintMismatch: the supplied public key is not
	// the key the signature names.
	ErrFingerprintMismatch = errors.New("packsign: public key fingerprint does not match the signature")
	// ErrChainMismatch: the signature is valid for a
	// different chain hash than the pack under review.
	ErrChainMismatch = errors.New("packsign: signature covers a different chain_sha256")
	// ErrSignatureInvalid: fields are well-formed and the
	// key matches, but the Ed25519 signature does not verify
	// (tampered chain hash, signed_at or signature bytes).
	ErrSignatureInvalid = errors.New("packsign: signature does not verify")
	// ErrMalformed: the signature document or struct fields
	// do not conform to schema version 1.
	ErrMalformed = errors.New("packsign: malformed signature")
)

// Signature is the detached signature document. SignedAt is
// kept as the exact RFC 3339 UTC string that was signed;
// use SignedAtTime to parse it.
type Signature struct {
	SchemaVersion        int    `json:"schema_version"`
	Algorithm            string `json:"algorithm"`
	ChainSHA256          string `json:"chain_sha256"`
	PublicKeyFingerprint string `json:"public_key_fingerprint"`
	SignedAt             string `json:"signed_at"`
	Signature            string `json:"signature"` // base64, 64 raw bytes
}

// GenerateKeyPair returns a fresh Ed25519 key pair from the
// system CSPRNG. The private key exists only in the
// returned slice: this package never persists it. Storing
// it safely, and publishing the public key (or fingerprint)
// through a channel a reviewer trusts, is the caller's job.
func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("packsign: generate key pair: %w", err)
	}
	return pub, priv, nil
}

// Fingerprint returns SHA-256 of the raw public key,
// lowercase hex — the value pinned in a Signature and the
// value a reviewer can pin out of band. Degenerate keys
// (see checkPublicKey) are refused: fingerprinting one
// would bless a key anyone can forge signatures under.
func Fingerprint(publicKey ed25519.PublicKey) (string, error) {
	if err := checkPublicKey(publicKey); err != nil {
		return "", err
	}
	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:]), nil
}

// ParsePublicKeyHex decodes a public key given as 64
// lowercase hex characters (the raw 32-byte key).
func ParsePublicKeyHex(s string) (ed25519.PublicKey, error) {
	if !isLowerHex(s, ed25519.PublicKeySize*2) {
		return nil, fmt.Errorf("%w: public key hex must be %d lowercase hex characters", ErrInvalidKey, ed25519.PublicKeySize*2)
	}
	raw, err := hex.DecodeString(s)
	if err != nil { // unreachable after isLowerHex; keep the guard
		return nil, fmt.Errorf("%w: public key hex does not decode", ErrInvalidKey)
	}
	if err := checkPublicKey(ed25519.PublicKey(raw)); err != nil {
		return nil, err
	}
	return ed25519.PublicKey(raw), nil
}

// ParsePublicKeyBase64 decodes a public key given as
// canonical standard base64 of the raw 32-byte key.
func ParsePublicKeyBase64(s string) (ed25519.PublicKey, error) {
	raw, err := decodeCanonicalBase64(s, ed25519.PublicKeySize)
	if err != nil {
		return nil, fmt.Errorf("%w: public key must be canonical base64 of %d bytes", ErrInvalidKey, ed25519.PublicKeySize)
	}
	if err := checkPublicKey(ed25519.PublicKey(raw)); err != nil {
		return nil, err
	}
	return ed25519.PublicKey(raw), nil
}

// PublicKeyHex renders a public key as lowercase hex, for
// out-of-band publication. It errors on a wrong-length key
// rather than rendering a truncated one.
func PublicKeyHex(publicKey ed25519.PublicKey) (string, error) {
	if err := checkPublicKey(publicKey); err != nil {
		return "", err
	}
	return hex.EncodeToString(publicKey), nil
}

// SignChainHash signs a packverify chain hash with the
// private key. signedAt is converted to UTC and truncated
// to whole seconds so the stored string is exactly what
// was signed; a zero time is refused. The result is a
// detached Signature ready for Marshal. Nothing is written
// to disk and the private key is not retained.
func SignChainHash(privateKey ed25519.PrivateKey, chainHashHex string, signedAt time.Time) (Signature, error) {
	if err := checkPrivateKey(privateKey); err != nil {
		return Signature{}, err
	}
	if !isLowerHex(chainHashHex, sha256.Size*2) {
		return Signature{}, ErrInvalidChainHash
	}
	if signedAt.IsZero() {
		return Signature{}, fmt.Errorf("%w: signed_at must not be the zero time", ErrMalformed)
	}
	stamp := signedAt.UTC().Truncate(time.Second).Format(time.RFC3339)
	if _, ok := parseStamp(stamp); !ok {
		// Year outside 0000-9999: the formatted stamp is
		// one Marshal/ParseSignature would refuse, so
		// signing would hand back an unserialisable
		// Signature that looks like success.
		return Signature{}, fmt.Errorf("%w: signed_at year out of range", ErrMalformed)
	}
	pub := privateKey.Public().(ed25519.PublicKey)
	// Producer success must be verifiable (2026-12-27).
	if err := checkPublicKey(pub); err != nil {
		return Signature{}, err
	}
	fp, err := Fingerprint(pub)
	if err != nil {
		return Signature{}, err
	}
	raw := ed25519.Sign(privateKey, preimage(chainHashHex, stamp))
	return Signature{
		SchemaVersion:        SchemaVersion,
		Algorithm:            Algorithm,
		ChainSHA256:          chainHashHex,
		PublicKeyFingerprint: fp,
		SignedAt:             stamp,
		Signature:            base64.StdEncoding.EncodeToString(raw),
	}, nil
}

// VerifyChainHash checks sig against publicKey: the
// document must be well-formed, the key must be the one the
// signature names (ErrFingerprintMismatch otherwise), and
// the Ed25519 signature must verify over the
// domain-separated preimage (ErrSignatureInvalid otherwise).
//
// It deliberately does NOT check that sig covers the pack
// under review — a valid signature over some other pack's
// chain passes here. Callers verifying a specific pack
// must use VerifyChainHashForChain (or compare
// sig.ChainSHA256 with the manifest chain themselves).
// publicKey must come from out of band; see the package
// comment.
func VerifyChainHash(publicKey ed25519.PublicKey, sig Signature) error {
	if err := sig.validate(); err != nil {
		return err
	}
	fp, err := Fingerprint(publicKey)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(fp), []byte(sig.PublicKeyFingerprint)) != 1 {
		return ErrFingerprintMismatch
	}
	raw, err := decodeCanonicalBase64(sig.Signature, ed25519.SignatureSize)
	if err != nil { // validate() already checked; keep the guard
		return fmt.Errorf("%w: signature field is not canonical base64 of %d bytes", ErrMalformed, ed25519.SignatureSize)
	}
	if !ed25519.Verify(publicKey, preimage(sig.ChainSHA256, sig.SignedAt), raw) {
		return ErrSignatureInvalid
	}
	return nil
}

// VerifyChainHashForChain is VerifyChainHash plus the check
// that matters for a specific pack: the signature must
// cover expectedChainHashHex (the chain hash recomputed
// from the pack's manifest by packverify), failing with
// ErrChainMismatch when it covers a different pack.
func VerifyChainHashForChain(publicKey ed25519.PublicKey, sig Signature, expectedChainHashHex string) error {
	if !isLowerHex(expectedChainHashHex, sha256.Size*2) {
		return ErrInvalidChainHash
	}
	if err := VerifyChainHash(publicKey, sig); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(sig.ChainSHA256), []byte(expectedChainHashHex)) != 1 {
		return ErrChainMismatch
	}
	return nil
}

// Marshal renders the signature as indented JSON with a
// trailing newline, after validating every field so a
// hand-built invalid Signature is never serialised as if
// it were a real one.
func (s Signature) Marshal() ([]byte, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("packsign: marshal signature: %w", err)
	}
	return append(out, '\n'), nil
}

// SignedAtTime parses the stored signed_at. The value is
// the signer's clock claim, not a trusted timestamp.
func (s Signature) SignedAtTime() (time.Time, error) {
	t, ok := parseStamp(s.SignedAt)
	if !ok {
		return time.Time{}, fmt.Errorf("%w: signed_at must be UTC RFC 3339 seconds", ErrMalformed)
	}
	return t, nil
}

// signatureKeys is the exact key set of schema version 1.
// Anything else — unknown, duplicate, or case-variant keys
// (which encoding/json would otherwise match
// case-insensitively) — is a parse error.
var signatureKeys = map[string]bool{
	"schema_version":         true,
	"algorithm":              true,
	"chain_sha256":           true,
	"public_key_fingerprint": true,
	"signed_at":              true,
	"signature":              true,
}

// ParseSignature strictly decodes a detached signature
// document: size-capped, exactly the schema-v1 keys with
// exact spelling, no duplicates, no nulls, no trailing
// data, and every field validated (algorithm, lowercase
// hex hashes, UTC RFC 3339 signed_at, canonical base64 of
// 64 bytes). Input values are never echoed in errors, so a
// hostile document cannot smuggle text into logs through
// this parser. Parsing proves shape only; authenticity
// still requires VerifyChainHashForChain with an
// out-of-band public key.
func ParseSignature(data []byte) (Signature, error) {
	if len(data) == 0 {
		return Signature{}, fmt.Errorf("%w: empty document", ErrMalformed)
	}
	if len(data) > MaxSignatureBytes {
		return Signature{}, fmt.Errorf("%w: document is %d bytes, over the %d-byte cap", ErrMalformed, len(data), MaxSignatureBytes)
	}
	if err := scanKeys(data); err != nil {
		return Signature{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var sig Signature
	if err := dec.Decode(&sig); err != nil {
		return Signature{}, fmt.Errorf("%w: document does not match schema version %d", ErrMalformed, SchemaVersion)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Signature{}, fmt.Errorf("%w: trailing data after signature", ErrMalformed)
	}
	if err := sig.validate(); err != nil {
		return Signature{}, err
	}
	return sig, nil
}

// scanKeys walks the top-level object token by token so
// duplicate and case-variant keys are caught before the
// struct decode (which would silently take the last
// duplicate and match keys case-insensitively). Key names
// and values are never echoed in errors.
func scanKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: not a JSON object", ErrMalformed)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("%w: signature must be a JSON object", ErrMalformed)
	}
	seen := make(map[string]bool, len(signatureKeys))
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: unreadable key", ErrMalformed)
		}
		key, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("%w: key is not a string", ErrMalformed)
		}
		if !signatureKeys[key] {
			return fmt.Errorf("%w: unknown or misspelled key", ErrMalformed)
		}
		if seen[key] {
			return fmt.Errorf("%w: duplicate key", ErrMalformed)
		}
		seen[key] = true
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return fmt.Errorf("%w: unreadable value", ErrMalformed)
		}
		if string(raw) == "null" {
			return fmt.Errorf("%w: null value", ErrMalformed)
		}
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return fmt.Errorf("%w: unterminated object", ErrMalformed)
	}
	if len(seen) != len(signatureKeys) {
		return fmt.Errorf("%w: missing key", ErrMalformed)
	}
	return nil
}

// validate checks every field of a Signature value, whether
// it arrived via ParseSignature or was built by hand.
func (s Signature) validate() error {
	if s.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: schema_version must be %d", ErrMalformed, SchemaVersion)
	}
	if s.Algorithm != Algorithm {
		return fmt.Errorf("%w: algorithm must be %q", ErrMalformed, Algorithm)
	}
	if !isLowerHex(s.ChainSHA256, sha256.Size*2) {
		return ErrInvalidChainHash
	}
	if !isLowerHex(s.PublicKeyFingerprint, sha256.Size*2) {
		return fmt.Errorf("%w: public_key_fingerprint must be a lowercase SHA-256 hex hash", ErrMalformed)
	}
	if _, ok := parseStamp(s.SignedAt); !ok {
		return fmt.Errorf("%w: signed_at must be UTC RFC 3339 seconds", ErrMalformed)
	}
	if _, err := decodeCanonicalBase64(s.Signature, ed25519.SignatureSize); err != nil {
		return fmt.Errorf("%w: signature must be canonical base64 of %d bytes", ErrMalformed, ed25519.SignatureSize)
	}
	return nil
}

// checkPrivateKey refuses wrong-length keys and keys whose
// public half does not match the seed half (ed25519.Sign
// would otherwise produce a signature that does not verify
// under the embedded public key). Key bytes are never
// echoed.
func checkPrivateKey(privateKey ed25519.PrivateKey) error {
	if len(privateKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: private key must be %d bytes", ErrInvalidKey, ed25519.PrivateKeySize)
	}
	derived := ed25519.NewKeyFromSeed(privateKey.Seed())
	if subtle.ConstantTimeCompare(derived, privateKey) != 1 {
		return fmt.Errorf("%w: private key public half does not match its seed", ErrInvalidKey)
	}
	return nil
}

// checkPublicKey refuses degenerate public keys
// (adversarial review 2026-12-24). Go's ed25519.Verify
// is cofactored — it checks [8][S]B = [8]R + [8][k]A —
// so under any small-order public key A ([8]A is the
// identity: the identity point, the order-2/4/8 points,
// and their non-canonical y >= p encodings, all of
// which Verify accepts) the key term vanishes and
// R = base point, S = 1 is a valid signature over every
// message. Reproduced through the CLI: an identity
// --pubkey with that forgery printed "signed". Length
// checks alone therefore do not make a key safe to pin.
//
// The check requires the canonical encoding (y < p, no
// negative zero) of a non-identity point in the
// prime-order subgroup ([L]A = identity, L the subgroup
// order). That also refuses mixed keys A' + T with a
// torsion component T, whose signatures are malleable
// under cofactored verification. Every honestly
// generated key passes: it is [a]B for a clamped a, so
// it lies in the subgroup and is never the identity.
// The arithmetic is on public values only; math/big
// timing here leaks nothing secret.
//
// Subgroup membership alone is not enough (lane B
// 2026-12-25): A = [a]B for a small known a (the base
// point itself, a = 1; -B, a = L-1; 2B, ...) is a
// prime-order point anyone can forge under — pick r,
// set R = [r]B and S = r + k*a mod L, and verification
// holds for every message, no private key involved.
// Reproduced: a forged signature under A = B verified
// through VerifyChainHashForChain. Keys with
// |a| <= maxSmallScalar are therefore refused too. The
// bound was 1024 until review 2026-12-28 reproduced
// forgeries under a = 2048 and a = 1000000 — a million
// offline trials is nothing to anyone holding the
// public key — so the check is now baby-step
// giant-step up to maxSmallScalar (~2^20), which costs
// about as much as the old walk plus the old affine
// subgroup check it replaces. An honest clamped scalar
// is ~2^254, never small; a key built from a larger
// but still guessable scalar is the creator's known
// private key by construction and cannot be told apart
// here.
func checkPublicKey(publicKey ed25519.PublicKey) error {
	if len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: public key must be %d bytes", ErrInvalidKey, ed25519.PublicKeySize)
	}
	invalid := fmt.Errorf("%w: public key is not a prime-order Ed25519 point", ErrInvalidKey)
	// Curve25519 field prime and twisted-Edwards d.
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	d, _ := new(big.Int).SetString(
		"37095705934669439343138083508754565189542113879843219016388785533085940283555", 10)
	// Decode y (little-endian, top bit is the x sign).
	raw := make([]byte, ed25519.PublicKeySize)
	copy(raw, publicKey)
	sign := raw[31] >> 7
	raw[31] &^= 0x80
	for i, j := 0, len(raw)-1; i < j; i, j = i+1, j-1 {
		raw[i], raw[j] = raw[j], raw[i]
	}
	y := new(big.Int).SetBytes(raw)
	if y.Cmp(p) >= 0 {
		return invalid // non-canonical encoding
	}
	mod := func(v *big.Int) *big.Int { return new(big.Int).Mod(v, p) }
	// x^2 = (y^2 - 1) / (d*y^2 + 1) on -x^2 + y^2 =
	// 1 + d*x^2*y^2. p = 5 (mod 8), so a square root of
	// x2 is x2^((p+3)/8), possibly times sqrt(-1).
	y2 := mod(new(big.Int).Mul(y, y))
	num := mod(new(big.Int).Sub(y2, big.NewInt(1)))
	den := mod(new(big.Int).Add(mod(new(big.Int).Mul(d, y2)), big.NewInt(1)))
	denInv := new(big.Int).ModInverse(den, p)
	if denInv == nil {
		return invalid
	}
	x2 := mod(new(big.Int).Mul(num, denInv))
	exp := new(big.Int).Div(new(big.Int).Add(p, big.NewInt(3)), big.NewInt(8))
	x := new(big.Int).Exp(x2, exp, p)
	if mod(new(big.Int).Mul(x, x)).Cmp(x2) != 0 {
		// Multiply by sqrt(-1) = 2^((p-1)/4).
		iExp := new(big.Int).Div(new(big.Int).Sub(p, big.NewInt(1)), big.NewInt(4))
		sqrtMinus1 := new(big.Int).Exp(big.NewInt(2), iExp, p)
		x = mod(new(big.Int).Mul(x, sqrtMinus1))
		if mod(new(big.Int).Mul(x, x)).Cmp(x2) != 0 {
			return invalid // no point with this y
		}
	}
	if x.Sign() == 0 && sign == 1 {
		return invalid // negative zero is not canonical
	}
	if (x.Bit(0) == 1) != (sign == 1) {
		x = mod(new(big.Int).Neg(x))
	}
	if x.Sign() == 0 && y.Cmp(big.NewInt(1)) == 0 {
		return invalid // identity point
	}
	// [L]A must be the identity: A in the prime-order
	// subgroup. Extended coordinates (addExt) need no
	// modular inverse per addition; the affine form
	// paid two ModInverse calls per add and made every
	// key check ~29ms (review 2026-12-28).
	orderTail, _ := new(big.Int).SetString(
		"27742317777372353535851937790883648493", 10)
	subgroupOrder := new(big.Int).Add(
		new(big.Int).Lsh(big.NewInt(1), 252), orderTail)
	result := extIdentity()
	addend := extFromAffine(x, y, p)
	for i := 0; i < subgroupOrder.BitLen(); i++ {
		if subgroupOrder.Bit(i) == 1 {
			result = addExt(result, addend, p, d)
		}
		addend = addExt(addend, addend, p, d)
	}
	// Identity in extended form: X = 0 and Y = Z.
	if result.X.Sign() != 0 || result.Y.Cmp(result.Z) != 0 {
		return invalid
	}
	if hasSmallDiscreteLog(x, y, p, d) {
		return fmt.Errorf("%w: public key is a small multiple of the base point; anyone can forge signatures under it", ErrInvalidKey)
	}
	return nil
}

// maxSmallScalar bounds the small-discrete-log refusal
// in checkPublicKey: A = [a]B or [-a]B for a up to this
// bound is forgeable by anyone who tries small scalars.
// With babyStep = m, baby-step giant-step covers
// a = i*m + j for i in [0, m] and j in [0, m), i.e. up
// to m*(m+1)-1.
const babyStep = 1024
const maxSmallScalar = babyStep*(babyStep+1) - 1

// extPoint is a curve point in extended coordinates
// (X, Y, Z, T) with x = X/Z, y = Y/Z, T = XY/Z. All
// coordinates are kept reduced mod p.
type extPoint struct{ X, Y, Z, T *big.Int }

func extIdentity() extPoint {
	return extPoint{big.NewInt(0), big.NewInt(1), big.NewInt(1), big.NewInt(0)}
}

// fieldMask is 2^255-1 and fieldTwoD is 2*d, for
// mulField and addExt.
var (
	fieldMask = new(big.Int).Sub(
		new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(1))
	fieldTwoD = func() *big.Int {
		d, _ := new(big.Int).SetString(
			"37095705934669439343138083508754565189542113879843219016388785533085940283555", 10)
		return new(big.Int).Lsh(d, 1)
	}()
)

// mulField returns a*b mod p for p = 2^255-19 and
// |a|, |b| < 2^256 (every caller: reduced coordinates
// or sums/differences of two of them), by folding the
// high half back times 19 instead of a general
// division. It is the hot operation of checkPublicKey;
// big.Int Mod here made each key check ~66ms.
func mulField(a, b, p *big.Int) *big.Int {
	n := new(big.Int).Mul(a, b)
	neg := n.Sign() < 0
	if neg {
		n.Neg(n)
	}
	hi := new(big.Int).Rsh(n, 255)
	lo := new(big.Int).And(n, fieldMask)
	r := lo.Add(lo, hi.Mul(hi, big.NewInt(19)))
	hi.Rsh(r, 255)
	lo.And(r, fieldMask)
	r = lo.Add(lo, hi.Mul(hi, big.NewInt(19)))
	if r.Cmp(p) >= 0 {
		r.Sub(r, p)
	}
	if neg && r.Sign() != 0 {
		r.Sub(p, r)
	}
	return r
}

func extFromAffine(x, y, p *big.Int) extPoint {
	t := mulField(x, y, p)
	return extPoint{new(big.Int).Set(x), new(big.Int).Set(y), big.NewInt(1), t}
}

// addExt adds two extended points (Hisil et al.
// addition for a = -1 twisted Edwards; complete here
// because -1 is a square and d is not, so it also
// handles doubling and P + (-P) = identity).
// Intermediate sums/differences stay unreduced; mul
// reduces each product, so values stay bounded. Inputs
// are never mutated.
func addExt(p1, p2 extPoint, p, d *big.Int) extPoint {
	mul := func(a, b *big.Int) *big.Int { return mulField(a, b, p) }
	A := mul(new(big.Int).Sub(p1.Y, p1.X), new(big.Int).Sub(p2.Y, p2.X))
	B := mul(new(big.Int).Add(p1.Y, p1.X), new(big.Int).Add(p2.Y, p2.X))
	C := mul(fieldTwoD, mul(p1.T, p2.T))
	D := mul(big.NewInt(2), mul(p1.Z, p2.Z))
	E := new(big.Int).Sub(B, A)
	F := new(big.Int).Sub(D, C)
	G := new(big.Int).Add(D, C)
	H := new(big.Int).Add(B, A)
	return extPoint{mul(E, F), mul(G, H), mul(F, G), mul(E, H)}
}

func negExt(pt extPoint, p *big.Int) extPoint {
	return extPoint{
		new(big.Int).Mod(new(big.Int).Neg(pt.X), p),
		new(big.Int).Set(pt.Y),
		new(big.Int).Set(pt.Z),
		new(big.Int).Mod(new(big.Int).Neg(pt.T), p),
	}
}

// affineKeys batch-normalises extended points to affine
// (x, y) map keys with one modular inverse for the
// whole batch (Montgomery's trick). ok is false if any
// Z is 0 mod p, which no on-curve point produced by
// addExt can have; callers fail closed.
func affineKeys(points []extPoint, p *big.Int) ([]string, bool) {
	mul := func(a, b *big.Int) *big.Int { return mulField(a, b, p) }
	prefix := make([]*big.Int, len(points))
	acc := big.NewInt(1)
	for i, pt := range points {
		if pt.Z.Sign() == 0 {
			return nil, false
		}
		acc = mul(acc, pt.Z)
		prefix[i] = acc
	}
	inv := new(big.Int).ModInverse(acc, p)
	if inv == nil {
		return nil, false
	}
	keys := make([]string, len(points))
	for i := len(points) - 1; i >= 0; i-- {
		var before *big.Int
		if i == 0 {
			before = big.NewInt(1)
		} else {
			before = prefix[i-1]
		}
		zInv := mul(inv, before)
		inv = mul(inv, points[i].Z)
		x := mul(points[i].X, zInv)
		y := mul(points[i].Y, zInv)
		var buf [64]byte
		x.FillBytes(buf[:32])
		y.FillBytes(buf[32:])
		keys[i] = string(buf[:])
	}
	return keys, true
}

// hasSmallDiscreteLog reports whether (x, y) is [a]B or
// [-a]B for 1 <= a <= maxSmallScalar, B the Ed25519
// base point, by baby-step giant-step: baby points
// [j]B for j in [0, babyStep), then giant steps
// A - [i*babyStep]B (and the negated-target walk
// A + [i*babyStep]B, looked up negated) for i in
// [0, babyStep]. A match at (i, j) means a = i*babyStep
// + j. All points are batch-normalised with one
// inverse, so covering ~2^20 scalars costs ~2*babyStep
// extended additions per check (the baby table is a
// process-wide constant, built once), not
// maxSmallScalar of them.
// The baby table ([j]B affine keys) and giant-step
// factors are constants of the curve, built once per
// process. Cached points are never mutated: addExt and
// affineKeys only read their inputs.
var (
	babyTableOnce  sync.Once
	babyIndexCache map[string]int
	babyFactor     extPoint
	babyNegFactor  extPoint
	babyTableOK    bool
)

func buildBabyTable(p, d *big.Int) {
	// Base point coordinates (RFC 8032): By = 4/5, Bx the
	// even root. Its encoding is 586666...6666.
	bx, _ := new(big.Int).SetString(
		"15112221349535400772501151409588531511454012693041857206046113283949847762202", 10)
	by, _ := new(big.Int).SetString(
		"46316835694926478169428394003475163141307993866256225615783033603165251855960", 10)
	base := extFromAffine(bx, by, p)
	baby := make([]extPoint, 0, babyStep)
	cur := extIdentity()
	for j := 0; j < babyStep; j++ {
		baby = append(baby, cur)
		cur = addExt(cur, base, p, d)
	}
	babyFactor = cur // [babyStep]B
	babyNegFactor = negExt(cur, p)
	keys, ok := affineKeys(baby, p)
	if !ok {
		return
	}
	babyIndexCache = make(map[string]int, babyStep)
	for j := 0; j < babyStep; j++ {
		if _, seen := babyIndexCache[keys[j]]; !seen {
			babyIndexCache[keys[j]] = j
		}
	}
	babyTableOK = true
}

func hasSmallDiscreteLog(x, y, p, d *big.Int) bool {
	babyTableOnce.Do(func() { buildBabyTable(p, d) })
	if !babyTableOK {
		return true // fail closed: refuse the key
	}
	target := extFromAffine(x, y, p)
	giant := make([]extPoint, 0, 2*(babyStep+1))
	cur := target
	for i := 0; i <= babyStep; i++ {
		giant = append(giant, cur) // A - [i*babyStep]B
		cur = addExt(cur, babyNegFactor, p, d)
	}
	cur = target
	for i := 0; i <= babyStep; i++ {
		giant = append(giant, cur) // A + [i*babyStep]B
		cur = addExt(cur, babyFactor, p, d)
	}
	keys, ok := affineKeys(giant, p)
	if !ok {
		return true // fail closed: refuse the key
	}
	for i := 0; i <= babyStep; i++ {
		// A = [i*babyStep + j]B.
		if j, hit := babyIndexCache[keys[i]]; hit && i*babyStep+j > 0 {
			return true
		}
		// -(A + [i*babyStep]B) = [j]B, i.e.
		// A = [-(i*babyStep + j)]B. Negating an affine
		// point negates x only.
		key := []byte(keys[babyStep+1+i])
		negX := new(big.Int).SetBytes(key[:32])
		negX.Mod(new(big.Int).Neg(negX), p)
		negX.FillBytes(key[:32])
		if j, hit := babyIndexCache[string(key)]; hit && i*babyStep+j > 0 {
			return true
		}
	}
	return false
}

// preimage is the exact byte string that is signed.
func preimage(chainHashHex, signedAt string) []byte {
	return []byte(domain + chainHashHex + "\n" + signedAt)
}

// parseStamp accepts only the exact stored form:
// YYYY-MM-DDTHH:MM:SSZ (UTC, whole seconds, no offset, no
// fractional part). Re-formatting must reproduce the input,
// which also rejects impossible dates the parser would
// normalise and leap-second spellings.
func parseStamp(s string) (time.Time, bool) {
	if len(s) != len("2006-01-02T15:04:05Z") {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, false
	}
	if t.UTC().Format(time.RFC3339) != s {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// isLowerHex reports whether s is exactly n lowercase hex
// characters.
func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// decodeCanonicalBase64 decodes standard base64 that must
// re-encode to itself (rejecting missing padding,
// whitespace, URL-safe alphabets and non-zero trailing
// bits) and must yield exactly want bytes.
func decodeCanonicalBase64(s string, want int) ([]byte, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(raw) != want {
		return nil, fmt.Errorf("decoded length %d, want %d", len(raw), want)
	}
	if base64.StdEncoding.EncodeToString(raw) != s {
		return nil, errors.New("non-canonical base64")
	}
	return raw, nil
}
