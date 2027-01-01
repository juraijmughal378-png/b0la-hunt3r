// Package proofcontract is the offline evidence-pack
// contract: what an evidence pack must contain before
// anything may be called a finding.
//
// The replay engine (Week 3) and the deterministic oracle
// (Week 4) are built and live-proven — confirmed read,
// write, delete and function-level (BFLA) findings on lab
// targets — and internal/evidence builds packs under this
// contract, validating before anything is shipped. This
// package is the bar those packs must clear, checked
// offline without trusting the tool or re-hitting the
// target, so the proof standard cannot quietly lower
// itself:
//
//   - identity binding: an owner identity and a distinct
//     accessed-as identity, named in the pack;
//   - proof binding: the proof value (canary marker,
//     owner private value, or state-change value) present
//     only as a SHA-256 hash, never raw. Schema v2 names
//     the proof kind (and, for a private value, the field
//     it came from) so a private-value hash is never
//     mislabelled as a canary marker; the hash also stays
//     in the legacy canary.marker_sha256 slot so v1
//     consumers (index, dedupe, SARIF) keep working, and
//     validation requires the two to agree;
//   - exchange evidence: owner-baseline, accessed and
//     reproduction exchanges, each with method, URL,
//     status and SHA-256 hashes of the redacted request
//     and response;
//   - oracle verdict: confirmed / refused / inconclusive
//     with the deterministic rule that decided it; a
//     known rule must sit on its own side of the verdict
//     (no confirmed over access_refused, no refused over
//     canary_marker_match), and a v2 private-value rule
//     must carry its proof section, never a bare hash in
//     the legacy canary slot;
//   - reproduction: a confirmed verdict requires at
//     least two runs with the second run independently
//     confirming; v2 packs record the actual run count
//     and a generated-at timestamp (UTC, RFC 3339);
//   - write evidence (v2, write/delete findings): the
//     write method, owner pre/post state hashes and
//     statuses, and whether cleanup was verified — in
//     the machine-readable pack, not only in prose;
//   - safety attestation: scope hosts, allowed methods,
//     redirects not followed out of scope, writes
//     excluded where claimed — and every exchange URL's
//     host must actually be inside the declared scope;
//   - redaction attestation: every exchange marked
//     redacted, with the redacted field list named;
//   - remediation: a fix recommendation, always.
//
// Schema versions: v1 is the original contract; v2 adds
// the optional generated_at, proof and write sections.
// A v1 pack (no v2 fields) still parses and validates
// exactly as before. A pack carrying v2 fields must
// declare schema_version 2, so an old reader fails
// closed on fields it does not understand instead of
// silently ignoring the proof/write record.
//
// This is contract and validation only. Nothing here
// replays a request, runs an oracle, or confirms a
// finding; it rejects packs that do not meet the bar.
//
// Guardrails: pure and offline, strict JSON (unknown
// fields are errors), deterministic sorted problems, no
// network I/O, inputs never mutated.
package proofcontract

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// SchemaVersion is the current pack schema, emitted by
// internal/evidence. LegacySchemaVersion packs (no
// generated_at/proof/write sections) remain valid.
const (
	SchemaVersion       = 2
	LegacySchemaVersion = 1
)

// Proof kinds: what the bound SHA-256 hash is a hash of.
const (
	ProofKindCanaryMarker = "canary_marker"
	ProofKindPrivateValue = "private_value"
	ProofKindStateChange  = "state_change"
)

const (
	VerdictConfirmed    = "confirmed"
	VerdictRefused      = "refused"
	VerdictInconclusive = "inconclusive"
)

const (
	RoleOwnerBaseline = "owner_baseline"
	RoleAccessed      = "accessed"
	RoleReproduction  = "reproduction"
)

// Pack is one evidence pack under the contract.
type Pack struct {
	SchemaVersion int `json:"schema_version"`
	// GeneratedAt is when the pack was generated (UTC,
	// RFC 3339). Schema v2; empty in legacy v1 packs.
	GeneratedAt  string       `json:"generated_at,omitempty"`
	Tool         Tool         `json:"tool"`
	Finding      Finding      `json:"finding"`
	Identities   Identities   `json:"identities"`
	Canary       Canary       `json:"canary"`
	Proof        *Proof       `json:"proof,omitempty"`
	Exchanges    []Exchange   `json:"exchanges"`
	Oracle       Oracle       `json:"oracle"`
	Reproduction Reproduction `json:"reproduction"`
	Write        *Write       `json:"write,omitempty"`
	Safety       Safety       `json:"safety"`
	Redaction    Redaction    `json:"redaction"`
	Remediation  string       `json:"remediation"`
}

// Proof binds the finding to its proof value by hash
// only (schema v2). Kind says what ValueSHA256 is a hash
// of; Field names the owner field a private value came
// from (recorded for private_value when known — the
// object-level builder requires it; a function-level
// proof may have no field name — empty otherwise).
// The raw proof value never appears in a pack.
// ValueSHA256 must equal Canary.MarkerSHA256: that slot
// is the legacy binding every v1 consumer reads, and
// Proof exists to label it honestly, not to fork it.
type Proof struct {
	Kind        string `json:"kind"`
	Field       string `json:"field,omitempty"`
	ValueSHA256 string `json:"value_sha256"`
}

// Write is the machine-readable state-verification
// record of a write/delete finding (schema v2): owner
// pre/post canonical state hashes and statuses, and
// whether cleanup (restore/re-plant) was verified.
// CleanupVerified serialises even when false, so
// "recorded, not verified" is distinguishable from
// "not recorded" (no write section at all).
type Write struct {
	Method          string `json:"method"`
	PreStateSHA256  string `json:"pre_state_sha256"`
	PostStateSHA256 string `json:"post_state_sha256"`
	PreStatus       int    `json:"pre_status"`
	PostStatus      int    `json:"post_status"`
	CleanupVerified bool   `json:"cleanup_verified"`
	CleanupDetail   string `json:"cleanup_detail,omitempty"`
}

// ProofValueSHA256 returns the hash binding this pack's
// proof value: the v2 proof section when present, else
// the legacy canary slot (the same value in any valid
// pack that carries both).
func (p Pack) ProofValueSHA256() string {
	if p.Proof != nil && p.Proof.ValueSHA256 != "" {
		return p.Proof.ValueSHA256
	}
	return p.Canary.MarkerSHA256
}

type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Finding struct {
	Title    string `json:"title"`
	Severity string `json:"severity"`
	OWASP    string `json:"owasp"`
	CWE      string `json:"cwe"`
}

type Identities struct {
	Owner      string `json:"owner"`
	AccessedAs string `json:"accessed_as"`
}

type Canary struct {
	MarkerSHA256 string `json:"marker_sha256"`
}

type Exchange struct {
	Role           string `json:"role"`
	Identity       string `json:"identity"`
	Method         string `json:"method"`
	URL            string `json:"url"`
	Status         int    `json:"status"`
	RequestSHA256  string `json:"request_sha256"`
	ResponseSHA256 string `json:"response_sha256"`
	Redacted       bool   `json:"redacted"`
}

type Oracle struct {
	Verdict string `json:"verdict"`
	Rule    string `json:"rule"`
	Detail  string `json:"detail"`
}

type Reproduction struct {
	Runs               int  `json:"runs"`
	SecondRunConfirmed bool `json:"second_run_confirmed"`
	// RunTimestamps is one UTC RFC 3339 timestamp per
	// confirmed run, in run order (schema v2, optional,
	// 2026-12-24). When present its length must equal
	// Runs exactly; see run_timestamps_20261224.go.
	RunTimestamps []string `json:"run_timestamps,omitempty"`
}

type Safety struct {
	ScopeHosts        []string `json:"scope_hosts"`
	Methods           []string `json:"methods"`
	RedirectsFollowed bool     `json:"redirects_followed"`
	WritesExcluded    bool     `json:"writes_excluded"`
}

type Redaction struct {
	Attested bool     `json:"attested"`
	Fields   []string `json:"fields"`
}

// Result is the validation outcome: valid only with zero
// problems. Problems are sorted and human-readable.
type Result struct {
	Valid    bool
	Problems []string
}

// maxReproductionRuns bounds the recorded run count to
// something a real session could have produced; a pack
// claiming more is corrupt or fabricated, not stronger.
const maxReproductionRuns = 100000

var (
	hashRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	owaspRe    = regexp.MustCompile(`^(API([1-9]|10):(2019|2023)|A(0[1-9]|10):(2017|2021))(\s.*)?$`)
	cweRe      = regexp.MustCompile(`^CWE-[1-9][0-9]{0,4}(\s.*)?$`)
	markerRe   = regexp.MustCompile(`(?i)b0la-canary-[0-9a-f]{32}`)
	quotedRe   = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	severities = map[string]bool{
		"critical": true, "high": true, "medium": true,
		"low": true, "info": true,
	}
	writeMethods = map[string]bool{
		"POST": true, "PUT": true, "PATCH": true, "DELETE": true,
	}
	// confirmingRules / nonConfirmingRules: see rules.go
	// (the single shared copy of both sets).
)

// normalizeRule canonicalises an oracle rule name for
// known-rule binding: case or padding must not let a
// known rule slip past the checks its exact spelling
// would trigger ("Owner_Private_Value_Match" claims the
// same proof to a human reader).
func normalizeRule(rule string) string {
	return NormalizeRuleName(rule)
}

// Parse strictly decodes a pack: unknown fields, trailing
// data, duplicate object keys and case-variant keys are
// errors, never silently ignored. Duplicate/case-variant
// keys would let the same bytes mean different packs to
// different JSON readers (Go's decoder takes the last
// duplicate and matches keys case-insensitively), which is
// exactly how a refused verdict becomes confirmed in one
// reader and stays refused in another.
// maxPackBytes caps one pack document, matching the
// pack-file cap directory verification already applies
// (packverify.MaxFileBytes): a direct Parse caller must
// not be handed an unbounded artefact to decode, scan
// and re-marshal (lane V second pass, 2026-12-29).
const maxPackBytes = 64 << 20

func Parse(data []byte) (Pack, error) {
	if len(data) > maxPackBytes {
		return Pack{}, fmt.Errorf("proof contract: pack exceeds the %d-byte cap", maxPackBytes)
	}
	if trimmed := bytes.TrimSpace(data); len(trimmed) == 0 || trimmed[0] != '{' {
		return Pack{}, fmt.Errorf("proof contract: pack must be a JSON object")
	}
	if !utf8.Valid(data) {
		// Go's decoder silently replaces invalid UTF-8
		// with U+FFFD while strict readers reject the
		// bytes: the same pack would mean different
		// text (or nothing) to different readers.
		return Pack{}, fmt.Errorf("proof contract: pack is not valid UTF-8")
	}
	if err := rejectUnpairedSurrogates(data); err != nil {
		return Pack{}, parseError(err)
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return Pack{}, parseError(err)
	}
	var pack Pack
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pack); err != nil {
		return Pack{}, parseError(err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Pack{}, fmt.Errorf("proof contract: trailing data after pack")
	}
	canonical, err := json.Marshal(pack)
	if err != nil {
		return Pack{}, parseError(err)
	}
	if err := rejectNonCanonicalKeys(data, canonical); err != nil {
		return Pack{}, parseError(err)
	}
	return pack, nil
}

// parseError wraps a decode failure for Parse. The
// underlying errors quote the offending object key
// (duplicate/unknown/non-canonical), and a key can
// itself be credential-shaped or a raw marker: the
// message is scrubbed exactly like a validation
// problem before it can reach a log (lane I
// 2026-12-30). An ordinary message keeps its wrapped
// error unchanged.
func parseError(err error) error {
	msg := err.Error()
	if scrubbed := scrubCredentialEcho(redactMarkers(msg)); scrubbed != msg {
		return errors.New("proof contract: " + scrubbed)
	}
	return fmt.Errorf("proof contract: %w", err)
}

// rejectUnpairedSurrogates fails if any JSON string
// carries a \u escape for a lone surrogate: Go replaces
// it with U+FFFD while JS/Python keep the lone
// surrogate, so the same bytes name different text to
// different readers (review 2026-12-26). A properly
// paired escape is one rune everywhere and stays valid.
func rejectUnpairedSurrogates(data []byte) error {
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			if i+1 < len(data) && data[i+1] == 'u' && i+5 < len(data) {
				if v, err := strconv.ParseUint(
					string(data[i+2:i+6]), 16, 32); err == nil {
					switch {
					case v >= 0xd800 && v <= 0xdbff:
						// High surrogate: only valid
						// immediately paired.
						if i+11 >= len(data) ||
							data[i+6] != '\\' || data[i+7] != 'u' {
							return fmt.Errorf("unpaired surrogate escape in pack JSON")
						}
						lo, err := strconv.ParseUint(
							string(data[i+8:i+12]), 16, 32)
						if err != nil || lo < 0xdc00 || lo > 0xdfff {
							return fmt.Errorf("unpaired surrogate escape in pack JSON")
						}
						i += 11
						continue
					case v >= 0xdc00 && v <= 0xdfff:
						return fmt.Errorf("unpaired surrogate escape in pack JSON")
					}
				}
			}
			i++ // skip the escaped byte
		}
	}
	return nil
}

// rejectDuplicateKeys token-scans one JSON document and
// fails if any object repeats a key.
func rejectDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := scanValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing data after pack")
	}
	return nil
}

func scanValue(dec *json.Decoder, depth int) error {
	// A real pack nests a handful of levels; past the
	// cap the recursive scan (and the key check after
	// it) would grow with attacker-chosen nesting.
	if depth > 128 {
		return fmt.Errorf("pack JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil // scalar
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := keyTok.(string)
			if seen[key] {
				return fmt.Errorf("duplicate object key %q", key)
			}
			seen[key] = true
			if err := scanValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token() // consume '}'
		return err
	case '[':
		for dec.More() {
			if err := scanValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token() // consume ']'
		return err
	}
	return fmt.Errorf("unexpected delimiter %q", delim)
}

// rejectNonCanonicalKeys fails if the input document uses
// any object key that is not spelled exactly as in the
// canonical re-marshal of the decoded pack (Go's decoder
// would otherwise accept case variants like
// "SCHEMA_VERSION").
func rejectNonCanonicalKeys(data, canonical []byte) error {
	var in, canon any
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	if err := json.Unmarshal(canonical, &canon); err != nil {
		return err
	}
	return checkKeys(in, canon)
}

func checkKeys(in, canon any) error {
	switch inVal := in.(type) {
	case map[string]any:
		canonMap, ok := canon.(map[string]any)
		if !ok {
			return fmt.Errorf("object where the contract has no object")
		}
		for key, val := range inVal {
			canonVal, ok := canonMap[key]
			if !ok {
				return fmt.Errorf("non-canonical object key %q", key)
			}
			if err := checkKeys(val, canonVal); err != nil {
				return err
			}
		}
	case []any:
		canonArr, ok := canon.([]any)
		if !ok || len(canonArr) == 0 {
			if len(inVal) == 0 {
				return nil
			}
			return fmt.Errorf("array where the contract has no array")
		}
		for i, val := range inVal {
			template := canonArr[0]
			if i < len(canonArr) {
				template = canonArr[i]
			}
			if err := checkKeys(val, template); err != nil {
				return err
			}
		}
	}
	return nil
}

// redactMarkers replaces any raw canary marker in s with
// its hash form, so validation problems never echo the
// secret they are complaining about. It uses the same
// masking as the redaction side (canary.MaskMarkers),
// so every spelling that side masks — case,
// percent/HTML-entity/\u escapes, fullwidth,
// zero-width/variation-selector splits, base64/hex
// echoes — is scrubbed here too.
func redactMarkers(s string) string {
	s = canary.MaskMarkers(s)
	s = markerRe.ReplaceAllStringFunc(s, func(m string) string {
		return "canary-sha256:" + canary.Hash(strings.ToLower(m))
	})
	if containsRawMarker(s) {
		// A spelling the masker recognises but could
		// not rewrite in place: scrub the quoted
		// segments rather than echo a decodable secret.
		s = quotedRe.ReplaceAllString(s, `"[redacted]"`)
	}
	return s
}

// scrubCredentialEcho removes credential values from a
// validation problem before it is reported: the shapes
// containsCredentialShape flags are rewritten in place
// where they can be, and a spelling that only a
// decoding (or %q-unescaping) reader reveals scrubs
// the quoted segments instead, mirroring redactMarkers.
// Ordinary quoted values ("bogus") stay quoted.
func scrubCredentialEcho(s string) string {
	for _, re := range []*regexp.Regexp{
		bearerShapeRe, credHeaderShapeRe,
		credAssignShapeRe, credXMLShapeRe,
		credAuthSchemeRe, credDigestRe,
	} {
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			idx := re.FindStringSubmatchIndex(m)
			if idx == nil || !credentialShapeValue(m[idx[2]:idx[3]]) {
				return m
			}
			return m[:idx[2]] + "<redacted>" + m[idx[3]:]
		})
	}
	unescaped := strings.ReplaceAll(s, `\"`, `"`)
	if containsCredentialShape(s) || containsCredentialShape(unescaped) {
		s = quotedRe.ReplaceAllString(s, `"[redacted]"`)
		unescaped = strings.ReplaceAll(s, `\"`, `"`)
		if containsCredentialShape(s) || containsCredentialShape(unescaped) {
			// A credential shape outside any quoted
			// segment: safety over diagnostics.
			return "[redacted problem]"
		}
	}
	return s
}

// containsRawMarker reports whether s carries a raw
// canary marker in any spelling the redaction side
// masks. Review 2026-12-26: this scan knew only case
// changes and percent-encoding, so a marker split by a
// zero-width space, spelled fullwidth, or echoed as
// base64/hex/an HTML entity validated inside a pack
// field while every rendered artefact masked it — the
// pack JSON itself was the leak. The marker is the
// secret however it is spelled, so detection is exactly
// "the masker would change this string" (plus the
// percent-decoding walk, kept for spellings nested
// deeper than the masker's own decoding).
func containsRawMarker(s string) bool {
	if canary.MaskMarkers(s) != s {
		return true
	}
	cur := s
	for i := 0; i < 4; i++ {
		if len(canary.FindMarkers(strings.ToLower(cur))) > 0 {
			return true
		}
		decoded := pctDecode(cur)
		if decoded == cur {
			return false
		}
		cur = decoded
		if canary.MaskMarkers(cur) != cur {
			return true
		}
	}
	return len(canary.FindMarkers(strings.ToLower(cur))) > 0
}

// pctDecode decodes valid %XX escapes, leaving invalid
// ones untouched so one stray % cannot hide an encoded
// marker elsewhere in the string.
func pctDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := fromHex(s[i+1]); ok1 {
				if lo, ok2 := fromHex(s[i+2]); ok2 {
					b.WriteByte(hi<<4 | lo)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// pctDecodeRepeated decodes percent-escapes until the
// spelling stabilises, bounded: a double/triple-encoded
// name (%2574oken) folds to the name a decoding reader
// sees (review 2026-12-28 second pass).
func pctDecodeRepeated(s string) string {
	for round := 0; round < 4; round++ {
		decoded := pctDecode(s)
		if decoded == s {
			return s
		}
		s = decoded
	}
	return s
}

// decodeLiteralEscapes resolves \\, \uXXXX and \xXX
// escapes one layer at a time: \\u003d first becomes
// \u003d, so a repeated application reaches '=' — the
// double-escaped spelling a second decoding reveals.
func decodeLiteralEscapes(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '\\':
				b.WriteByte('\\')
				i += 2
				continue
			case 'u':
				if i+6 <= len(s) {
					if n, err := strconv.ParseInt(s[i+2:i+6], 16, 32); err == nil {
						b.WriteRune(rune(n))
						i += 6
						continue
					}
				}
			case 'x':
				if i+4 <= len(s) {
					if n, err := strconv.ParseInt(s[i+2:i+4], 16, 32); err == nil {
						b.WriteRune(rune(n))
						i += 4
						continue
					}
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func fromHex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// credentialParam returns the normalised name of the first
// credential-bearing query/fragment/matrix parameter in
// raw (a raw query, fragment or matrix-parameter string),
// or "". A redacted placeholder value is not a leak.
// Review 2026-12-26: bare key/jwt/sig/pass/pin/authcode
// names, bracketed/nested names (token[],
// user[password]) and names disguised with format
// characters or fullwidth letters all carried live
// secrets past this check, so the name is folded to
// what a reader sees and judged word by word.
func credentialParam(raw string) string {
	for _, pair := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, _ := strings.Cut(pair, "=")
		// Review 2026-12-28 second pass: one decoding
		// left %2574oken spelled %74oken, and an
		// assignment carried in the name itself
		// (password%253D<value>, no raw '=') had an
		// empty value and was waved through as a
		// placeholder. Decode repeatedly (bounded)
		// and split a name-carried assignment.
		name = pctDecodeRepeated(strings.ReplaceAll(name, "+", " "))
		if carried, carriedValue, ok := strings.Cut(name, "="); ok && value == "" {
			name, value = carried, carriedValue
		}
		if !isCredentialName(name) {
			continue
		}
		value = strings.ToLower(strings.TrimSpace(pctDecodeRepeated(value)))
		switch value {
		case "", "redacted", "<redacted>", "[redacted]", "***":
			continue
		}
		return foldLabelText(name)
	}
	return ""
}

// isCredentialName judges a parameter name after folding
// it to what a reader sees (fullwidth/lookalike/invisible
// spellings included) and splitting it into words on
// separators, brackets and camelCase humps, so
// accessToken, token[], user[password] and tok\u200ben
// all name the credential they carry, while "monkey"
// and "author" stay ordinary parameters.
func isCredentialName(name string) bool {
	folded := foldLabelText(name)
	normalised := strings.NewReplacer(
		"-", "_", ".", "_", " ", "_").Replace(folded)
	switch normalised {
	case "token", "password", "passwd", "pwd", "pass",
		// Review 2026-12-29: passphrase is a password
		// synonym and totp a one-time-code carrier;
		// neither bound while otp_code did.
		"passphrase", "totp",
		"secret", "session", "session_id", "sessionid", "sid",
		"phpsessid", "jsessionid", "auth", "authorization",
		"cookie", "credential", "credentials", "signature",
		"apikey", "x_amz_signature", "x_amz_credential",
		"key", "jwt", "sig", "bearer", "otp", "pin",
		"csrf", "xsrf", "authcode", "passcode",
		"accesskey", "secretkey", "privatekey", "sessionkey",
		"clientsecret", "refreshtoken", "accesstoken",
		"idtoken", "authtoken", "bearertoken",
		// Lane F 2026-12-31 exact-name parity with
		// findingstore/evidence/packverify.
		"cvv", "cvc", "assertion", "client_assertion",
		"saml_response", "refresh", "code", "database_url",
		"connection_string", "dsn", "hmac":
		return true
	}
	if strings.HasSuffix(normalised, "_token") ||
		strings.HasSuffix(normalised, "_key") ||
		strings.HasSuffix(normalised, "_secret") ||
		strings.HasSuffix(normalised, "_password") ||
		// Review 2026-12-28: the hash/code/value
		// spellings of a credential carried live
		// secrets past the name check (password_hash,
		// otp_code, cookie_value); metadata compounds
		// (token_type, password_hint) stay ordinary.
		strings.HasSuffix(normalised, "_hash") &&
			(strings.Contains(normalised, "token") ||
				strings.Contains(normalised, "password") ||
				strings.Contains(normalised, "passphrase") ||
				strings.Contains(normalised, "secret") ||
				strings.Contains(normalised, "credential") ||
				strings.Contains(normalised, "session") ||
				strings.Contains(normalised, "auth")) ||
		strings.HasSuffix(normalised, "_code") &&
			(strings.Contains(normalised, "auth") ||
				strings.Contains(normalised, "otp") ||
				strings.Contains(normalised, "totp") ||
				strings.Contains(normalised, "mfa") ||
				strings.Contains(normalised, "verification") ||
				strings.Contains(normalised, "reset") ||
				strings.Contains(normalised, "magic") ||
				strings.Contains(normalised, "recovery") ||
				strings.Contains(normalised, "backup") ||
				strings.Contains(normalised, "invite")) ||
		strings.HasSuffix(normalised, "_value") &&
			(strings.Contains(normalised, "token") ||
				strings.Contains(normalised, "password") ||
				strings.Contains(normalised, "secret") ||
				strings.Contains(normalised, "cookie") ||
				strings.Contains(normalised, "session") ||
				strings.Contains(normalised, "auth") ||
				strings.Contains(normalised, "credential")) {
		return true
	}
	// Bracketed/nested segments name the field itself
	// (token[], user[password]); a camelCase compound
	// names it in its last word (accessToken,
	// userPassword). Metadata compounds whose last word
	// is not the credential (token_type, tokenType,
	// password_hint) stay ordinary parameters.
	for _, segment := range strings.FieldsFunc(name, func(r rune) bool {
		return r == '[' || r == ']'
	}) {
		if segment != name && isCredentialName(segment) {
			return true
		}
		words := paramNameWords(segment)
		if len(words) > 1 {
			switch words[len(words)-1] {
			case "token", "password", "passwd", "pwd", "pass",
				"passphrase", "totp",
				"secret", "session", "auth", "authorization",
				"cookie", "credential", "credentials",
				"signature", "key", "jwt", "sig", "bearer",
				"otp", "pin", "csrf", "xsrf",
				"cvv", "cvc", "assertion", "refresh", "hmac", "dsn":
				return true
			case "hash", "code", "value":
				// passwordHash / otpCode / cookieValue:
				// the credential word rides in front.
				for _, word := range words[:len(words)-1] {
					switch word {
					case "token", "password", "passwd", "passphrase",
						"secret", "session", "auth", "cookie",
						"credential", "credentials", "otp", "totp",
						"mfa", "verification", "reset", "magic",
						"recovery", "backup", "invite":
						return true
					}
				}
			}
		}
	}
	return false
}

// paramNameWords splits a parameter name into lowercase
// words on non-alphanumeric separators and camelCase
// humps, folding each word to what a reader sees.
func paramNameWords(name string) []string {
	runes := []rune(name)
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, foldLabelText(string(cur)))
			cur = nil
		}
	}
	for i, r := range runes {
		if isIgnorableRune(r) || isCombiningMark(r) {
			continue
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if len(cur) > 0 && unicode.IsUpper(r) {
			prev := cur[len(cur)-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) ||
				(unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return words
}

// scopeContains reports whether the exchange URL's host is
// inside the declared scope, honouring a scope entry that
// names the scheme's default port for an implicit-port URL
// (host:443 covers https://host, never http://host).
func scopeContains(scopeHosts map[string]bool, u *url.URL) bool {
	host := canonicalURLHost(u)
	if scopeHosts[host] {
		return true
	}
	port := normalisePort(u.Port())
	switch strings.ToLower(u.Scheme) {
	case "https":
		return (port == "" || port == "443") && scopeHosts[host+":443"]
	case "http":
		return (port == "" || port == "80") && scopeHosts[host+":80"]
	}
	return false
}

// Validate checks a parsed pack against every contract
// rule and returns all problems, sorted.
func Validate(pack Pack) Result {
	problems := []string{}
	add := func(format string, args ...any) {
		// Problems quote pack values (identities, hosts);
		// a value that is itself a raw marker or a
		// credential must never be echoed back into a
		// report (review 2026-12-29: only markers were
		// scrubbed, so a credential-shaped severity or
		// identity was repeated in the problem flagging
		// it).
		problems = append(problems,
			scrubCredentialEcho(redactMarkers(fmt.Sprintf(format, args...))))
	}

	if pack.SchemaVersion != LegacySchemaVersion && pack.SchemaVersion != SchemaVersion {
		add("schema_version must be %d or %d, got %d",
			LegacySchemaVersion, SchemaVersion, pack.SchemaVersion)
	}
	if pack.SchemaVersion == LegacySchemaVersion &&
		(pack.GeneratedAt != "" || pack.Proof != nil || pack.Write != nil ||
			len(pack.Reproduction.RunTimestamps) > 0) {
		// A v1 label on v2 fields would let an old reader
		// validate a pack while ignoring its proof/write
		// record. Downgrading the label is tampering.
		add("schema_version %d packs must not carry v2 fields (generated_at/proof/write/run_timestamps); declare schema_version %d",
			LegacySchemaVersion, SchemaVersion)
	}
	if pack.GeneratedAt != "" && !validGeneratedAt(pack.GeneratedAt) {
		add("generated_at must be a UTC RFC 3339 timestamp (e.g. 2026-12-23T10:00:00Z), got %q", pack.GeneratedAt)
	}
	if !hasVisibleText(pack.Tool.Name) {
		add("tool.name is required")
	}
	if !hasVisibleText(pack.Tool.Version) {
		add("tool.version is required")
	}
	if !hasVisibleText(pack.Finding.Title) {
		add("finding.title is required")
	}
	if !severities[strings.ToLower(strings.TrimSpace(pack.Finding.Severity))] {
		add("finding.severity must be critical|high|medium|low|info, got %q", pack.Finding.Severity)
	}
	owasp := strings.ToUpper(strings.TrimSpace(pack.Finding.OWASP))
	if !owaspRe.MatchString(owasp) {
		add("finding.owasp must be an OWASP category (e.g. API1:2023), got %q", pack.Finding.OWASP)
	}
	if !cweRe.MatchString(strings.ToUpper(strings.TrimSpace(pack.Finding.CWE))) {
		add("finding.cwe must be a CWE id (e.g. CWE-639), got %q", pack.Finding.CWE)
	}
	// The title's class prefix and the OWASP mapping must
	// name the same class: a BFLA title mapped to API1 (or
	// vice versa) mislabels the proven finding. The class
	// word binds however it is punctuated or padded with
	// invisible format characters ("BFLA - ...",
	// "BFLA\u200b: ..." — lane M 2026-12-25: only the
	// exact "bfla:" spelling was checked, so a dash or a
	// zero-width space disguised the class claim), and a
	// free-text OWASP suffix naming the other class
	// ("API1:2023 Broken Function Level Authorization")
	// contradicts its own code.
	// Folded to what a reader sees (review 2026-12-26):
	// a fullwidth/Cyrillic "BFLA" title and a
	// zero-width-split "function" in the OWASP suffix
	// claim the class exactly as the plain spellings do.
	title := foldLabelText(pack.Finding.Title)
	titleClass := ""
	for _, class := range []string{"bfla", "bola"} {
		if strings.HasPrefix(title, class) &&
			(len(title) == len(class) || title[len(class)] < 'a' || title[len(class)] > 'z') {
			titleClass = class
		}
	}
	// The spelled-out class phrases bind the same way
	// (review 2026-12-28: only the BFLA/BOLA prefix was
	// checked, so a "Broken Function Level
	// Authorization" title over an API1 mapping
	// mislabelled the proven class in plain words).
	if titleClass == "" {
		switch {
		case strings.Contains(title, "function level authorization"),
			strings.Contains(title, "function-level authorization"),
			strings.Contains(title, "broken function level"):
			titleClass = "bfla"
		case strings.Contains(title, "object level authorization"),
			strings.Contains(title, "object-level authorization"),
			strings.Contains(title, "broken object level"):
			titleClass = "bola"
		}
	}
	owaspLower := foldLabelText(pack.Finding.OWASP)
	switch {
	case (titleClass == "bfla" || strings.Contains(owaspLower, "function")) &&
		!strings.HasPrefix(owasp, "API5:2023"):
		add("finding claims BFLA/function-level but finding.owasp is %q, want API5:2023", pack.Finding.OWASP)
	case (titleClass == "bola" || strings.Contains(owaspLower, "object")) &&
		!strings.HasPrefix(owasp, "API1:2023"):
		add("finding claims BOLA/object-level but finding.owasp is %q, want API1:2023", pack.Finding.OWASP)
	}
	owner := strings.TrimSpace(pack.Identities.Owner)
	accessed := strings.TrimSpace(pack.Identities.AccessedAs)
	if !hasVisibleText(owner) {
		add("identities.owner is required")
	}
	if !hasVisibleText(accessed) {
		add("identities.accessed_as is required")
	}
	// Labels that read as one identity are one identity:
	// differing only by invisible characters (lane M),
	// or spelled with a Cyrillic/fullwidth/mathematical
	// lookalike of the owner's label (review
	// 2026-12-26), a self-replay must not confirm.
	if owner != "" &&
		FoldIdentityLabel(owner) == FoldIdentityLabel(accessed) {
		add("identities.owner and identities.accessed_as must differ")
	}
	if !hashRe.MatchString(pack.Canary.MarkerSHA256) {
		add("canary.marker_sha256 must be a lowercase SHA-256 hex hash (never the raw marker)")
	}
	if pack.Proof != nil {
		validateProof(pack, add)
	}

	scopeHosts := map[string]bool{}
	for _, h := range pack.Safety.ScopeHosts {
		if strings.TrimSpace(h) != "" && !validScopeHost(h) {
			// A host carrying invisible format
			// characters, whitespace or a bogus port
			// is not the host it reads as (review
			// 2026-12-26); scope must name a real host.
			add("safety.scope_hosts entries must be plain hosts (no invisible characters, whitespace or invalid ports)")
			continue
		}
		h = canonicalScopeHost(h)
		if h == "" {
			add("safety.scope_hosts must not contain blank entries")
			continue
		}
		scopeHosts[h] = true
	}
	if len(scopeHosts) == 0 {
		add("safety.scope_hosts must name at least one in-scope host")
	}
	allowedMethods := map[string]bool{}
	for _, m := range pack.Safety.Methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m == "" {
			add("safety.methods must not contain blank entries")
			continue
		}
		if !validMethodToken(m) {
			// A method spelled with invisible or
			// fullwidth characters reads as the plain
			// method but matches no write-method set:
			// "DE\u200bLETE" in both lists carried a
			// delete under writes_excluded (review
			// 2026-12-26). Methods are ASCII tokens.
			add("safety.methods entries must be plain ASCII method tokens")
			continue
		}
		allowedMethods[m] = true
	}
	if len(allowedMethods) == 0 {
		add("safety.methods must name at least one allowed method")
	}
	if pack.Safety.RedirectsFollowed {
		add("safety.redirects_followed must be false: proof traffic must not follow redirects out of scope")
	}
	if pack.Write != nil {
		validateWrite(pack, allowedMethods, add)
	}

	roles := map[string]int{}
	for i, ex := range pack.Exchanges {
		where := fmt.Sprintf("exchanges[%d]", i)
		switch ex.Role {
		case RoleOwnerBaseline, RoleAccessed, RoleReproduction:
			roles[ex.Role]++
		default:
			add("%s.role must be owner_baseline|accessed|reproduction, got %q", where, ex.Role)
		}
		wantIdentity := accessed
		if ex.Role == RoleOwnerBaseline {
			wantIdentity = owner
		}
		if wantIdentity != "" && ex.Identity != wantIdentity {
			// Role is quoted: a hostile role spelling
			// must not echo raw controls into Problems.
			add("%s.identity must be %q for role %q, got %q", where, wantIdentity, ex.Role, ex.Identity)
		}
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		if !validMethodToken(method) {
			add("%s.method must be a plain ASCII method token", where)
		}
		if len(allowedMethods) > 0 && !allowedMethods[method] {
			add("%s.method %q is not in safety.methods", where, ex.Method)
		}
		if pack.Safety.WritesExcluded && stateChangingMethod(method) {
			// Not just POST/PUT/PATCH/DELETE (lane H
			// 2027-01-01): PURGE/LINK/UNLINK/MOVE and
			// every other non-safe verb change state,
			// exactly as the evidence builder judges
			// recorded legs. A writes_excluded pack
			// carrying one attests the opposite of
			// what it seals.
			add("%s.method %q is a write but safety.writes_excluded is true", where, ex.Method)
		}
		if pack.Safety.WritesExcluded {
			if verb, ok := tunnelWriteVerb(ex.URL); ok {
				add("%s.url carries a method tunnel to %s but safety.writes_excluded is true", where, verb)
			}
		}
		if u, err := url.Parse(ex.URL); err != nil || u.Host == "" {
			add("%s.url must be an absolute URL with a host", where)
		} else {
			scheme := strings.ToLower(u.Scheme)
			if scheme != "http" && scheme != "https" {
				add("%s.url scheme %q must be http or https", where, u.Scheme)
			}
			if u.User != nil {
				// Credentials embedded in an evidence URL
				// are a secret leak the redaction
				// attestation does not cover.
				add("%s.url must not contain userinfo/credentials", where)
			}
			if name := credentialParam(u.RawQuery); name != "" {
				add("%s.url must not contain credential parameter %q (redact it)", where, name)
			}
			if name := credentialParam(u.EscapedFragment()); name != "" {
				add("%s.url fragment must not contain credential parameter %q (redact it)", where, name)
			}
			// Matrix parameters ride in the path
			// ("/notes/1;token=..."): same credential,
			// same leak (review 2026-12-26).
			for _, seg := range strings.Split(u.EscapedPath(), "/") {
				if i := strings.IndexByte(seg, ';'); i >= 0 {
					if name := credentialParam(seg[i+1:]); name != "" {
						add("%s.url must not contain credential parameter %q (redact it)", where, name)
					}
				}
			}
			if containsIgnorable(u.Host) {
				add("%s.url host must not contain invisible characters", where)
			}
			if port := u.Port(); port != "" {
				if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
					add("%s.url port %q is not a valid TCP port", where, port)
				}
			}
			if len(scopeHosts) > 0 && !scopeContains(scopeHosts, u) {
				add("%s.url host %q is outside safety.scope_hosts", where, u.Host)
			}
		}
		if ex.Status < 100 || ex.Status > 599 {
			add("%s.status must be an HTTP status, got %d", where, ex.Status)
		}
		if !hashRe.MatchString(ex.RequestSHA256) {
			add("%s.request_sha256 must be a lowercase SHA-256 hex hash", where)
		}
		if !hashRe.MatchString(ex.ResponseSHA256) {
			add("%s.response_sha256 must be a lowercase SHA-256 hex hash", where)
		}
		if !ex.Redacted {
			add("%s.redacted must be true: evidence packs carry redacted exchanges only", where)
		}
	}
	for _, role := range []string{RoleOwnerBaseline, RoleAccessed, RoleReproduction} {
		if roles[role] == 0 {
			add("exchanges must include at least one %s exchange", role)
		}
	}

	switch pack.Oracle.Verdict {
	case VerdictConfirmed, VerdictRefused, VerdictInconclusive:
	default:
		add("oracle.verdict must be confirmed|refused|inconclusive, got %q", pack.Oracle.Verdict)
	}
	if !hasVisibleText(pack.Oracle.Rule) {
		add("oracle.rule is required (the deterministic rule that decided the verdict)")
	}
	// Verdict/rule binding for known rules (see the rule
	// sets above). Only the normalised known name is
	// quoted: an unknown rule is free text and may carry
	// anything, so it is never echoed.
	rule := normalizeRule(pack.Oracle.Rule)
	switch {
	case confirmingRules[rule] && pack.Oracle.Verdict != VerdictConfirmed:
		add("oracle.rule %s confirms a finding but oracle.verdict is %q", rule, pack.Oracle.Verdict)
	case nonConfirmingRules[rule] && pack.Oracle.Verdict == VerdictConfirmed:
		add("oracle.rule %s does not confirm a finding but oracle.verdict is confirmed", rule)
	}
	if pack.SchemaVersion == SchemaVersion && pack.Proof == nil &&
		rule == "function_state_effect_verified" {
		// The same mislabel one class over (review
		// 2026-12-28): a state-effect hash stripped of
		// its proof section sits in the legacy canary
		// slot, where every v1 consumer reads it as a
		// canary marker.
		add("oracle.rule is function_state_effect_verified but the pack carries no proof section labelling the binding state_change")
	}
	if pack.SchemaVersion == SchemaVersion && pack.Proof == nil &&
		rule == "owner_private_value_match" {
		// Stripping the proof section from a v2
		// private-value pack leaves its hash in the
		// legacy canary slot, where every v1 consumer
		// reads it as a canary marker — the exact
		// mislabel schema v2 exists to prevent. (A v1
		// pack predates the label and validates as
		// before; a canary rule needs no section
		// because the legacy slot already means
		// canary marker.)
		add("oracle.rule is owner_private_value_match but the pack carries no proof section labelling the binding private_value")
	}
	if pack.Reproduction.Runs < 0 {
		add("reproduction.runs must not be negative, got %d", pack.Reproduction.Runs)
	}
	if pack.Reproduction.Runs > maxReproductionRuns {
		add("reproduction.runs %d is implausible (max %d); record the actual run count",
			pack.Reproduction.Runs, maxReproductionRuns)
	}
	validateRunTimestamps(pack, add)
	if pack.Oracle.Verdict == VerdictConfirmed {
		if pack.Reproduction.Runs < 2 {
			add("a confirmed verdict requires reproduction.runs >= 2, got %d", pack.Reproduction.Runs)
		}
		if !pack.Reproduction.SecondRunConfirmed {
			add("a confirmed verdict requires reproduction.second_run_confirmed to be true")
		}
	}
	if !pack.Redaction.Attested {
		add("redaction.attested must be true")
	}
	namedFields := 0
	for _, f := range pack.Redaction.Fields {
		if !hasVisibleText(f) {
			add("redaction.fields must not contain blank entries")
		} else {
			namedFields++
		}
	}
	if namedFields == 0 {
		add("redaction.fields must name the redacted fields (e.g. authorization, cookie)")
	}
	if !hasVisibleText(pack.Remediation) {
		add("remediation is required: findings carry fix recommendations")
	}

	// The marker may appear only as its SHA-256 hash. A raw
	// marker in any free-text field turns the evidence pack
	// itself into the leak, however valid the rest is.
	for field, value := range packTextFields(pack) {
		if !utf8.ValidString(value) {
			// Parse refuses invalid UTF-8 bytes; a
			// hand-built pack must not Validate with
			// them either — json.Marshal rewrites them
			// to U+FFFD, so the pack on disk would not
			// be the pack that was validated (lane AP
			// 2026-12-29).
			add("%s must be valid UTF-8 text", field)
		}
		if textFieldHasControls(field, value) {
			// proof.field already refused controls for
			// riding into downstream reports; every
			// other text field carried them just as
			// far — an ANSI/newline title or tool
			// version validated and would forge report
			// lines wherever the pack is rendered
			// (wave3 lane A).
			add("%s must not contain control or invisible tag characters", field)
		}
		if containsRawMarker(value) {
			add("%s must not contain a raw canary marker (hash only)", field)
		}
		// Review 2026-12-27: free text was scanned for
		// markers only, so "Authorization: Bearer <live
		// token>" in oracle.detail validated and shipped.
		if containsCredentialShape(value) {
			add("%s must not contain credential material (redact before sealing)", field)
		}
	}

	sort.Strings(problems)
	// Identical problems (e.g. two blank entries) collapse
	// to one line; the pack is no more invalid twice.
	problems = dedupeSorted(problems)
	return Result{Valid: len(problems) == 0, Problems: problems}
}

// validGeneratedAt reports whether s is a canonical UTC
// RFC 3339 timestamp naming a real generation time.
// Validation never compares against the wall clock (an
// offline check must not change its answer tomorrow), so
// a future timestamp is the producer's claim to defend,
// but the zero time and non-UTC offsets are malformed.
func validGeneratedAt(s string) bool {
	if !strings.HasSuffix(s, "Z") {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.IsZero() {
		return false
	}
	// Canonical spelling only: no leap-second or
	// trimmed-zero variants a second reader might
	// interpret differently.
	return t.Format(time.RFC3339Nano) == s ||
		t.Format(time.RFC3339) == s
}

// validateProof checks the v2 proof binding: known kind,
// hash-only value, field discipline, agreement with the
// legacy canary slot, and agreement with the oracle rule
// when the rule is one of the known deterministic names.
func validateProof(pack Pack, add func(string, ...any)) {
	proof := pack.Proof
	switch proof.Kind {
	case ProofKindCanaryMarker, ProofKindPrivateValue, ProofKindStateChange:
	default:
		add("proof.kind must be canary_marker|private_value|state_change, got %q", proof.Kind)
	}
	if !hashRe.MatchString(proof.ValueSHA256) {
		add("proof.value_sha256 must be a lowercase SHA-256 hex hash (never the raw proof value)")
	} else if hashRe.MatchString(pack.Canary.MarkerSHA256) &&
		proof.ValueSHA256 != pack.Canary.MarkerSHA256 {
		add("proof.value_sha256 must equal canary.marker_sha256 (one proof binding, labelled by proof.kind)")
	}
	field := strings.TrimSpace(proof.Field)
	if proof.Field != "" && !hasVisibleText(proof.Field) {
		add("proof.field must not be blank")
	}
	if proof.Field != field {
		// Padded spellings (" email ") are a second,
		// non-canonical name for the same field;
		// consumers comparing or displaying the raw
		// value would treat them as different fields.
		// The builder trims, so padding is hand-edited.
		add("proof.field must not carry leading/trailing whitespace")
	}
	if strings.ContainsFunc(proof.Field, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		add("proof.field must not contain control characters")
	}
	if proof.Kind != ProofKindPrivateValue && field != "" {
		add("proof.field must be empty unless proof.kind is private_value, got %q", proof.Field)
	}
	if len(proof.Field) > 256 {
		add("proof.field is implausibly long (%d chars)", len(proof.Field))
	}
	// A known oracle rule names its proof kind; a pack
	// whose proof section disagrees is mislabelled.
	// The function-level rules bind the same way
	// (review 2026-12-28: only the object-level pair
	// was bound, so a state-effect rule could carry a
	// canary/private proof and a privileged-proof rule
	// a state_change proof, each mislabelling what the
	// bound hash is a hash of).
	switch normalizeRule(pack.Oracle.Rule) {
	case "owner_private_value_match":
		if proof.Kind != ProofKindPrivateValue {
			add("oracle.rule is owner_private_value_match but proof.kind is %q, want private_value", proof.Kind)
		}
	case "canary_marker_match":
		if proof.Kind != ProofKindCanaryMarker {
			add("oracle.rule is canary_marker_match but proof.kind is %q, want canary_marker", proof.Kind)
		}
	case "function_state_effect_verified":
		if proof.Kind != ProofKindStateChange {
			add("oracle.rule is function_state_effect_verified but proof.kind is %q, want state_change", proof.Kind)
		}
	case "function_privileged_proof":
		if proof.Kind == ProofKindStateChange {
			add("oracle.rule is function_privileged_proof but proof.kind is %q, want canary_marker or private_value", proof.Kind)
		}
	}
}

// validateWrite checks the v2 write/cleanup record:
// a real write method the safety section admits to,
// hash-only pre/post state, real statuses. Cleanup may
// honestly be unverified — that is recorded, not
// rejected — but it may not contradict writes_excluded.
func validateWrite(pack Pack, allowedMethods map[string]bool, add func(string, ...any)) {
	w := pack.Write
	if !writeMethods[w.Method] {
		add("write.method must be an uppercase write method (POST|PUT|PATCH|DELETE), got %q", w.Method)
	} else if len(allowedMethods) > 0 && !allowedMethods[w.Method] {
		add("write.method %q is not in safety.methods", w.Method)
	}
	if pack.Safety.WritesExcluded {
		add("write section present but safety.writes_excluded is true")
	}
	if !hashRe.MatchString(w.PreStateSHA256) {
		add("write.pre_state_sha256 must be a lowercase SHA-256 hex hash")
	}
	if !hashRe.MatchString(w.PostStateSHA256) {
		add("write.post_state_sha256 must be a lowercase SHA-256 hex hash")
	}
	if w.PreStatus < 100 || w.PreStatus > 599 {
		add("write.pre_status must be an HTTP status, got %d", w.PreStatus)
	}
	if w.PostStatus < 100 || w.PostStatus > 599 {
		add("write.post_status must be an HTTP status, got %d", w.PostStatus)
	}
	if w.CleanupVerified && strings.TrimSpace(w.CleanupDetail) == "" {
		// A bare verified=true is an attestation with
		// no account of what was checked; the producer
		// always records the detail beside the claim.
		add("write.cleanup_detail is required when write.cleanup_verified is true")
	}
	if pack.Oracle.Verdict == VerdictConfirmed &&
		hashRe.MatchString(w.PreStateSHA256) &&
		w.PreStateSHA256 == w.PostStateSHA256 &&
		w.PreStatus == w.PostStatus {
		switch normalizeRule(pack.Oracle.Rule) {
		case "state_deleted_by_other", "state_altered_by_other":
			// The rule claims the owner state was
			// deleted/altered, but the write record
			// shows byte-identical owner state before
			// and after: the record refutes the
			// finding it is shipped as proving.
			add("write pre/post state are identical but oracle.rule claims the state was deleted/altered")
		}
	}
}

// textFieldHasControls reports whether a pack text
// field carries characters that must never ride into a
// rendered report: C0/C1/DEL controls (ESC above all)
// and invisible tag characters. Tab/newline/CR and
// bidi format characters stay valid: a hostile
// recorded method or label is data the evidence
// builder seals and the renderers quote, escape and
// strip (validMethodToken, evidence hardening), and
// JSON encodes them safely. Long prose fields
// (oracle.detail, remediation, write.cleanup_detail)
// may keep variation selectors; single-line fields may
// not — an identity spelled "alice<VS16>" renders as
// alice but compares unequal to it everywhere
// downstream.
func textFieldHasControls(field, value string) bool {
	long := field == "oracle.detail" || field == "remediation" ||
		field == "write.cleanup_detail"
	for _, r := range value {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			// Recorded-data whitespace; renderers escape.
		case r < 0x20 || (r >= 0x7f && r <= 0x9f):
			return true
		case r >= 0xe0000 && r <= 0xe007f:
			return true
		case !long && ((r >= 0xfe00 && r <= 0xfe0f) ||
			(r >= 0xe0100 && r <= 0xe01ef)):
			return true
		}
	}
	return false
}

// packTextFields names every free-text string in the pack
// for the raw-marker scan.
func packTextFields(pack Pack) map[string]string {
	fields := map[string]string{
		"tool.name":              pack.Tool.Name,
		"tool.version":           pack.Tool.Version,
		"finding.title":          pack.Finding.Title,
		"finding.severity":       pack.Finding.Severity,
		"finding.owasp":          pack.Finding.OWASP,
		"finding.cwe":            pack.Finding.CWE,
		"identities.owner":       pack.Identities.Owner,
		"identities.accessed_as": pack.Identities.AccessedAs,
		"oracle.verdict":         pack.Oracle.Verdict,
		"oracle.rule":            pack.Oracle.Rule,
		"oracle.detail":          pack.Oracle.Detail,
		"remediation":            pack.Remediation,
		"generated_at":           pack.GeneratedAt,
	}
	if pack.Proof != nil {
		fields["proof.kind"] = pack.Proof.Kind
		fields["proof.field"] = pack.Proof.Field
	}
	if pack.Write != nil {
		fields["write.method"] = pack.Write.Method
		fields["write.cleanup_detail"] = pack.Write.CleanupDetail
	}
	for i, h := range pack.Safety.ScopeHosts {
		fields[fmt.Sprintf("safety.scope_hosts[%d]", i)] = h
	}
	for i, m := range pack.Safety.Methods {
		fields[fmt.Sprintf("safety.methods[%d]", i)] = m
	}
	for i, f := range pack.Redaction.Fields {
		fields[fmt.Sprintf("redaction.fields[%d]", i)] = f
	}
	for i, ex := range pack.Exchanges {
		where := fmt.Sprintf("exchanges[%d]", i)
		fields[where+".role"] = ex.Role
		fields[where+".identity"] = ex.Identity
		fields[where+".method"] = ex.Method
		fields[where+".url"] = ex.URL
	}
	return fields
}

// validMethodToken reports whether m is spelled in
// plain visible ASCII. A hostile recorded method is
// data (renderers quote/escape it), so visible
// punctuation and spacing stay valid; what must not
// validate is a disguise — invisible or non-ASCII
// characters that read as the plain method to a
// reviewer but match no safety/write set
// ("DE\u200bLETE", fullwidth "ＧＥＴ").
func validMethodToken(m string) bool {
	if m == "" {
		return false
	}
	for _, r := range m {
		if r > 0x7e && r != 0x7f {
			return false
		}
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') ||
			r == 0x7f {
			return false
		}
	}
	return true
}

// containsIgnorable reports whether s carries an
// invisible/default-ignorable rune.
func containsIgnorable(s string) bool {
	for _, r := range s {
		if isIgnorableRune(r) {
			return true
		}
	}
	return false
}

// validScopeHost reports whether a declared scope entry
// names a plain host: no invisible characters, no
// whitespace or URL punctuation, and a real TCP port
// when one is declared. (Canonicalisation for matching
// stays in canonicalScopeHost.)
func validScopeHost(h string) bool {
	h = strings.TrimSpace(h)
	if h == "" || containsIgnorable(h) {
		return false
	}
	if strings.ContainsAny(h, " \t\r\n/?#@\\") {
		return false
	}
	if host, port, err := net.SplitHostPort(h); err == nil {
		if host == "" {
			return false
		}
		n, err := strconv.Atoi(port)
		return err == nil && n >= 1 && n <= 65535
	}
	// A colon that is not a bracketed IPv6 literal is a
	// malformed host:port spelling.
	if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
		return false
	}
	return true
}

// canonicalScopeHost normalises a declared scope host:
// case-folded, trimmed, trailing dot dropped, IP
// spellings canonicalised (see canonicalIPHost). A
// port, if declared, is kept (and normalised) — scope
// for one port is not scope for every service on the
// host.
func canonicalScopeHost(h string) string {
	h = strings.TrimRight(strings.ToLower(strings.TrimSpace(h)), ".")
	if host, port, err := net.SplitHostPort(h); err == nil {
		host = strings.TrimRight(host, ".")
		if bare, _, ok := canonicalIPHost(host); ok {
			host = bare
		}
		return net.JoinHostPort(host, normalisePort(port))
	}
	if _, rendered, ok := canonicalIPHost(h); ok {
		return rendered
	}
	return h
}

// canonicalURLHost normalises an exchange URL's host the
// same way, dropping an explicit default port so
// https://host:443 matches a bare "host" scope entry,
// while a non-default port must be declared in scope.
func canonicalURLHost(u *url.URL) string {
	host := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
	bare, rendered := host, host
	if b, r, ok := canonicalIPHost(host); ok {
		bare, rendered = b, r
	} else if strings.Contains(host, ":") {
		rendered = "[" + host + "]"
	}
	port := normalisePort(u.Port())
	scheme := strings.ToLower(u.Scheme)
	if port == "" || (scheme == "https" && port == "443") ||
		(scheme == "http" && port == "80") {
		return rendered
	}
	return net.JoinHostPort(bare, port)
}

// canonicalIPHost canonicalises an IP host spelling:
// IPv6 drift ([0:0::1] vs [::1], v4-mapped forms) and
// the WHATWG IPv4 spellings browsers resolve to the
// same address (2130706433, 0x7f000001, 0177.0.0.1,
// 127.1) are one host, on either side of the scope
// check (lane BY wave10 2026-12-30; findingstore
// already folded the IPv6 half). It returns the bare
// form (for JoinHostPort) and the rendered form
// (bracketed IPv6). A hostname or an invalid IP
// spelling reports false and keeps its verbatim form.
func canonicalIPHost(host string) (bare, rendered string, ok bool) {
	h := strings.TrimRight(host, ".")
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	if ip := net.ParseIP(h); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), v4.String(), true
		}
		return ip.String(), "[" + ip.String() + "]", true
	}
	if v4, ok := canonicalIPv4Host(h); ok {
		return v4, v4, true
	}
	return "", "", false
}

// canonicalIPv4Host renders a WHATWG IPv4 host
// spelling — 1-4 dot-separated parts, each decimal,
// 0x-hex or leading-0 octal, the last part spanning
// the remaining bytes — as dotted decimal. Anything
// that is not a valid spelling of that form reports
// false. (Mirror of findingstore's helper.)
func canonicalIPv4Host(host string) (string, bool) {
	parts := strings.Split(strings.TrimRight(host, "."), ".")
	if len(parts) > 4 {
		return "", false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		n, ok := parseIPv4Part(part)
		if !ok {
			return "", false
		}
		nums[i] = n
	}
	for _, n := range nums[:len(nums)-1] {
		if n > 255 {
			return "", false
		}
	}
	if nums[len(nums)-1] >= uint64(1)<<(8*(5-len(nums))) {
		return "", false
	}
	addr := nums[len(nums)-1]
	for i, n := range nums[:len(nums)-1] {
		addr += n << (8 * (3 - i))
	}
	return fmt.Sprintf("%d.%d.%d.%d",
		addr>>24&0xff, addr>>16&0xff, addr>>8&0xff, addr&0xff), true
}

func parseIPv4Part(part string) (uint64, bool) {
	if part == "" {
		return 0, false
	}
	base, digits := 10, part
	switch {
	case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
		base, digits = 16, part[2:]
	case len(part) > 1 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	for i := 0; i < len(digits); i++ {
		c := digits[i]
		valid := (c >= '0' && c <= '9' && int(c-'0') < base) ||
			(base == 16 && ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
		if !valid {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(digits, base, 64)
	return n, err == nil
}

func normalisePort(port string) string {
	if port == "" {
		return ""
	}
	if trimmed := strings.TrimLeft(port, "0"); trimmed != "" {
		return trimmed
	}
	return "0"
}

func dedupeSorted(sorted []string) []string {
	out := sorted[:0]
	for i, s := range sorted {
		if i == 0 || s != sorted[i-1] {
			out = append(out, s)
		}
	}
	return out
}

var (
	// A credential header named with its value, however
	// the value is spelled ("Authorization: <token>",
	// "Cookie: session=<value>"): the bearer/basic
	// scheme word is not the only carrier (review
	// 2026-12-28).
	credHeaderShapeRe = regexp.MustCompile(
		`(?i)\b(?:authorization|cookie|x-api-key|api-key|apikey|x-auth|auth)\s*:\s*(\S+)`)
	// Review 2026-12-29: the name may be quoted, as in a
	// JSON snippet pasted into free text
	// ({"token": "..."}); the quote between name and
	// colon used to break the match. Metadata compounds
	// (token_type, password_hint) still do not match:
	// the name must end at the quote/colon.
	// Lane I 2026-12-30: the name list is the exact
	// credential names isCredentialName already binds
	// in URLs (cookie, credential, private_key, auth,
	// jwt, otp, csrf, sid, access_key, mfa_code, ...);
	// only token/password/secret/session spellings were
	// here, so the rest validated in free text. A
	// quoted value is captured whole, spaces included:
	// password="correct horse ..." used to capture only
	// the short first word and pass as prose.
	credAssignShapeRe = regexp.MustCompile(
		`(?i)\b(?:access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|api[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key|token|password|passphrase|passwd|pwd|passcode|pass|secret|totp|otp|pin|jwt|sig|csrf|xsrf|authcode|mfa[_-]?code|verification[_-]?code|session(?:[_-]?id)?|phpsessid|jsessionid|sid|cookie|credentials?|authorization|auth|bearer|signature|key|hmac|cvv|cvc|recovery[_-]?code|backup[_-]?code|assertion|client[_-]?assertion|saml[_-]?response|refresh|database[_-]?url|connection[_-]?string|dsn)["']?\s*[:=]\s*((?:"[^"]*")|(?:'[^']*')|[^\s",;}\]]+)`)
	// An XML element carrying the value as its text
	// (<password>...</password>) is the same carrier in
	// another spelling (review 2026-12-29); the value
	// may contain spaces (lane I 2026-12-30).
	credXMLShapeRe = regexp.MustCompile(
		`(?i)<(?:access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|api[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key|token|password|passphrase|passwd|pwd|passcode|pass|secret|totp|otp|pin|jwt|sig|csrf|xsrf|authcode|mfa[_-]?code|verification[_-]?code|session(?:[_-]?id)?|phpsessid|jsessionid|sid|cookie|credentials?|authorization|auth|bearer|signature|key|hmac|cvv|cvc|recovery[_-]?code|backup[_-]?code|assertion|client[_-]?assertion|saml[_-]?response|refresh|database[_-]?url|connection[_-]?string|dsn)>\s*([^<]+?)\s*</[a-z][a-z0-9_-]*>`)
	bearerShapeRe = regexp.MustCompile(
		`(?i)\b(?:bearer|basic)[ \t]+([A-Za-z0-9._~+/=-]{8,})`)
	// Authorization schemes other than bearer/basic
	// carry the value after the scheme word, where the
	// header capture above sees only the scheme itself
	// ("Authorization: Token <value>", a Digest
	// response hash) — lane I 2026-12-30.
	credAuthSchemeRe = regexp.MustCompile(
		`(?i)\bauthorization\s*:\s*(?:token|api[_-]?key)\s+(\S+)`)
	credDigestRe = regexp.MustCompile(
		`(?i)\bauthorization\s*:\s*digest\b[^\r\n]*?\bresponse\s*=\s*"?([^\s",;]+)`)
)

// credentialShapeValue reports whether a captured value
// is an actual credential rather than a redacted
// placeholder or remediation prose ("password: required").
func credentialShapeValue(v string) bool {
	v = strings.TrimSpace(strings.Trim(strings.TrimSpace(v), "\"'.,;()[]{}<>"))
	if len(v) < 8 {
		return false
	}
	lower := strings.ToLower(v)
	if strings.Contains(lower, "redacted") ||
		strings.Contains(v, "***") || strings.HasPrefix(v, "{{") {
		return false
	}
	switch lower {
	case "required", "minimum", "enabled", "disabled",
		"placeholder", "example":
		return false
	}
	return true
}

// containsCredentialShape spots credential values by
// shape: bearer/basic auth values, credential headers
// and assignments carrying a value, PEM private keys,
// JWTs, and common provider token prefixes. Mentioning
// a header name in remediation text is fine; carrying
// its value is not.
//
// Review 2026-12-28 second pass: the scan never
// decoded, so password%253D…, password&#61;… and
// password\u003d… in free text validated while a
// decoding reader sees the plain assignment. The plain
// scan therefore also runs over bounded decoded
// variants (percent, HTML entity and literal escapes,
// composed), never over the original alone.
func containsCredentialShape(s string) bool {
	if containsCredentialShapePlain(s) {
		return true
	}
	if !strings.ContainsAny(s, "%&\\") {
		return false
	}
	seen := map[string]bool{s: true}
	frontier := []string{s}
	for round := 0; round < 4 && len(seen) < 16; round++ {
		var next []string
		for _, v := range frontier {
			for _, dec := range []string{
				pctDecode(v), html.UnescapeString(v),
				decodeLiteralEscapes(v),
			} {
				if dec != v && !seen[dec] && len(seen) < 16 {
					seen[dec] = true
					if containsCredentialShapePlain(dec) {
						return true
					}
					next = append(next, dec)
				}
			}
		}
		frontier = next
	}
	return false
}

func containsCredentialShapePlain(s string) bool {
	// The bearer/basic value goes through the same
	// placeholder check as assignments: "Bearer
	// REDACTED" is the scrubber's output, not a
	// credential (the decoded-variant scan above
	// would otherwise flag every redacted bearer).
	for _, m := range bearerShapeRe.FindAllStringSubmatch(s, -1) {
		if credentialShapeValue(m[1]) {
			return true
		}
	}
	for _, re := range []*regexp.Regexp{credHeaderShapeRe, credAssignShapeRe, credXMLShapeRe, credAuthSchemeRe, credDigestRe} {
		for _, m := range re.FindAllStringSubmatch(s, -1) {
			if credentialShapeValue(m[1]) {
				return true
			}
		}
	}
	if upper := strings.ToUpper(s); strings.Contains(upper, "BEGIN") &&
		strings.Contains(upper, "PRIVATE KEY") {
		return true
	}
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"ghp_", "github_pat_", "gho_",
		"sk-", "sk_live_", "sk_test_", "rk_live_",
		"xoxb-", "xoxp-", "xoxa-", "xoxs-", "xoxr-",
		"glpat-", "akia",
	} {
		idx := strings.Index(lower, prefix)
		if idx < 0 {
			continue
		}
		rest := strings.TrimSpace(s[idx+len(prefix):])
		// A value must follow: at least 8 token chars.
		n := 0
		for n < len(rest) {
			c := rest[n]
			if c == '-' || c == '_' || c == '.' || c == '+' || c == '/' || c == '=' ||
				(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
				(c >= 'A' && c <= 'Z') {
				n++
				continue
			}
			break
		}
		if n >= 8 {
			return true
		}
	}
	// JWT: eyJ... . ... . ...
	for from := 0; ; {
		idx := strings.Index(s[from:], "eyJ")
		if idx < 0 {
			return false
		}
		rest := s[from+idx:]
		if strings.Count(rest, ".") >= 2 && len(rest) >= 24 {
			return true
		}
		from += idx + 3
	}
}

// safeMethods are the verbs that never change state;
// everything else is a write for writes_excluded
// purposes, mirroring the evidence builder's leg judge
// (lane H). QUERY is the safe-with-body verb.
var safeMethods = map[string]bool{
	"GET": true, "HEAD": true, "OPTIONS": true, "QUERY": true,
}

func stateChangingMethod(method string) bool {
	return method != "" && !safeMethods[method]
}

// tunnelWriteVerb returns the state-changing verb a
// _method-style query carrier in rawURL tunnels to, if
// any. Carrier names fold case and -_. separators;
// the value must name a non-safe verb exactly (a
// comma-folded repetition counts, a mixed list binds
// nothing). Pack exchanges carry no body or headers,
// so the query is the only tunnel surface a pack can
// record.
func tunnelWriteVerb(rawURL string) (string, bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", false
	}
	// Matrix parameters ride in the path
	// ("/items/42;_method=DELETE"): frameworks that
	// honour them tunnel exactly like the query form.
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			if verb, ok := carrierVerb(seg[i+1:]); ok {
				return verb, true
			}
		}
	}
	for key, values := range u.Query() {
		switch foldCarrierKey(key) {
		case "method", "httpmethod", "xhttpmethod",
			"xhttpmethodoverride", "methodoverride",
			"xmethodoverride", "forwardedmethod",
			"xforwardedmethod":
		default:
			continue
		}
		for _, v := range values {
			verb := ""
			for _, part := range strings.Split(v, ",") {
				part = strings.ToUpper(strings.Trim(strings.TrimSpace(part), `"'`))
				if verb == "" {
					verb = part
				} else if part != verb {
					verb = ""
					break
				}
			}
			if stateChangingMethod(verb) && validMethodToken(verb) {
				return verb, true
			}
		}
	}
	return "", false
}

func foldCarrierKey(key string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			return r
		}
		return -1
	}, strings.TrimSpace(key))
}

// carrierVerb scans a ;/&-separated parameter string
// for a method carrier naming a state-changing verb.
func carrierVerb(params string) (string, bool) {
	for _, pair := range strings.FieldsFunc(params, func(r rune) bool {
		return r == ';' || r == '&'
	}) {
		key, value, found := strings.Cut(pair, "=")
		if !found {
			continue
		}
		switch foldCarrierKey(key) {
		case "method", "httpmethod", "xhttpmethod",
			"xhttpmethodoverride", "methodoverride",
			"xmethodoverride", "forwardedmethod",
			"xforwardedmethod":
		default:
			continue
		}
		verb := strings.ToUpper(strings.Trim(strings.TrimSpace(value), `"'`))
		if stateChangingMethod(verb) && validMethodToken(verb) {
			return verb, true
		}
	}
	return "", false
}
