// Package benchmanifest is the Week 6 Autorize
// benchmark preparation layer (2026-12-18): a sealed
// case manifest both tools run against, validation
// that refuses the shapes that quietly ruin benchmarks
// (unlabelled cases, duplicate case keys, ground truth
// edited after the seal, missing strata), and scoring
// of external verdict labels (Autorize's Bypassed! /
// Is enforced! / Is enforced??) against that ground
// truth.
//
// Preparation only: this package runs no tool, sends
// no traffic, and claims no result. The protocol is
// docs/autorize-benchmark-protocol.md; the offline
// similarity-baseline corpus is internal/verdictbench
// and is NOT Autorize.
package benchmanifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Input caps (2026-12-19 hardening). A benchmark arm
// is hundreds of cases, not millions; caps keep a
// wrong file (a HAR dump, a response body) from being
// parsed as a manifest, matching the CLI's 8 MiB file
// cap and autorizeimport's verdict caps.
const (
	maxInputBytes = 8 << 20
	maxCases      = 10000
	maxVerdicts   = 10000
	maxArms       = 128
	maxCaseIDLen  = 128
	maxLabelLen   = 64
	maxFieldLen   = 8192
	maxJSONDepth  = 64
)

// Access types (protocol §1).
var AccessTypes = map[string]bool{
	"read": true, "write": true, "delete": true,
	"list-leak": true, "function-level": true,
}

// Case is one benchmark unit: (lab, method, endpoint
// template, object, owner, attacker, access type).
// Vulnerable is sealed ground truth: reportable
// exploitable-private BOLA/BFLA, authored before
// either tool runs.
type Case struct {
	ID               string `json:"id"`
	Lab              string `json:"lab"`
	Method           string `json:"method"`
	EndpointTemplate string `json:"endpoint_template"`
	ObjectRef        string `json:"object_ref"` // canary/object label, never a secret
	Owner            string `json:"owner"`
	Attacker         string `json:"attacker"` // identity label or "unauthenticated"
	AccessType       string `json:"access_type"`
	Vulnerable       *bool  `json:"vulnerable"` // nil = unlabelled, refused
	Note             string `json:"note,omitempty"`
}

// key identifies the unit of analysis. Lab, identity
// labels and access type are labels, so they fold
// case/whitespace ("Alice" vs "alice" is the same
// owner, not a second unit); endpoint template and
// object ref stay case-sensitive, as URL paths and
// object IDs are.
// confusableFold maps Cyrillic/Greek look-alike
// letters onto the Latin letter they impersonate
// ("аlice" with a Cyrillic а is alice to every
// reader, not a second identity). Comparison only:
// displayed values are never rewritten, and verdict
// labels are never folded this way (a disguised
// label refuses instead of upgrading).
var confusableFold = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c',
	'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's',
	'һ': 'h', 'к': 'k', 'м': 'm', 'н': 'h', 'т': 't',
	'в': 'b', 'α': 'a', 'ε': 'e', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'υ': 'u', 'χ': 'x', 'ι': 'i', 'κ': 'k',
	'ν': 'v', 'ω': 'w', 'А': 'a', 'В': 'b', 'Е': 'e',
	'К': 'k', 'М': 'm', 'Н': 'h', 'О': 'o', 'Р': 'p',
	'С': 'c', 'Т': 't', 'Х': 'x', 'І': 'i', 'Ј': 'j',
	'Ѕ': 's', 'Α': 'a', 'Β': 'b', 'Ε': 'e', 'Η': 'h',
	'Ι': 'i', 'Κ': 'k', 'Μ': 'm', 'Ν': 'n', 'Ο': 'o',
	'Ρ': 'p', 'Τ': 't', 'Χ': 'x', 'Ζ': 'z',
}

// foldLabel is the comparison fold for label fields
// (lab, owner, attacker, access type, arm names):
// case, whitespace runs, full-width ASCII forms
// ("ａｌｉｃｅ" is alice, not a second identity),
// long s, combining marks ("alice\u0301" is not a
// distinct attacker from alice), and Cyrillic/Greek
// homoglyphs all fold together, so a disguised
// spelling cannot dodge duplicate-unit,
// owner/attacker, or duplicate-arm checks. Displayed
// values are never rewritten; only comparisons fold.
func foldLabel(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '\uff01' && r <= '\uff5e' {
			r -= 0xfee0 // full-width ASCII -> ASCII
		}
		switch {
		case unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r):
			// combining mark: dropped
		case r == 'ſ':
			b.WriteByte('s')
		case confusableFold[r] != 0:
			b.WriteRune(confusableFold[r])
		default:
			b.WriteRune(r)
		}
	}
	return strings.ToLower(strings.Join(strings.Fields(b.String()), " "))
}

// normaliseEndpoint folds endpoint spellings that
// name one unit (lane N2 2026-12-31): trailing and
// doubled slashes. Case stays significant, as URL
// paths are.
func normaliseEndpoint(s string) string {
	s = strings.TrimSpace(s)
	// Lane N2 wave2: percent-encoded spellings name
	// the same unit as the plain endpoint.
	for i := 0; i < 3; i++ {
		decoded, err := url.PathUnescape(s)
		if err != nil || decoded == s {
			break
		}
		s = decoded
	}
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == '/' })
	joined := strings.Join(parts, "/")
	if strings.HasPrefix(s, "/") {
		return "/" + joined
	}
	return joined
}

func (c Case) key() string {
	return strings.Join([]string{foldID(c.Lab),
		strings.ToUpper(strings.TrimSpace(c.Method)),
		normaliseEndpoint(c.EndpointTemplate),
		strings.TrimSpace(c.ObjectRef),
		foldID(c.Owner), foldID(c.Attacker), foldLabel(c.AccessType)}, "\x00")
}

// foldID is the ambiguity fold for case IDs and
// identity/arm labels: exports and spreadsheets fold
// case and surrounding space, and the verdict
// JSON-map importer folds separators too, so IDs
// differing only by case, space or separator
// ("case-1" / "case_1" / "case1") are one ID —
// sealing both would leave the set ambiguous in
// one shape and unscorable in another. The space
// foldLabel collapses internal whitespace to is a
// separator too: "alice smith" and "alice-smith"
// are one identity label, not two.
func foldID(id string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r == '.' || r == ' ' {
			return -1
		}
		return r
	}, foldLabel(id))
}

// validCaseID is the case-ID charset shared with
// autorizeimport's verdict/ground-truth import:
// 1-128 chars of [A-Za-z0-9._-], starting with a
// letter or digit. It also makes an ID safe to quote
// in errors and CSV cells.
func validCaseID(id string) bool {
	if id == "" || len(id) > maxCaseIDLen ||
		strongSecretLabel(id) {
		// Secret-shaped IDs never seal (lane N
		// 2026-12-31 wave3); secretShapedLabel is
		// defined below with Coverage.
		return false
	}
	for i, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case i > 0 && (r == '.' || r == '_' || r == '-'):
		default:
			return false
		}
	}
	return true
}

// hasBadChars reports text that must not appear in a
// sealed manifest: control characters (line forging),
// format characters (zero-width/bidi lookalike
// identities that dodge duplicate and owner/attacker
// checks), invalid UTF-8, and U+FFFD — the character
// a lone-surrogate JSON escape collapses to, which
// would silently merge distinct labels.
func hasBadChars(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return true
		}
	}
	return false
}

// Manifest is the sealed benchmark case set.
type Manifest struct {
	Version      string `json:"version"`
	Protocol     string `json:"protocol"`      // path/identifier of frozen protocol
	ProtocolHash string `json:"protocol_hash"` // sha256 of the protocol file
	LabVersions  string `json:"lab_versions"`  // frozen lab images/versions
	ToolVersions string `json:"tool_versions"` // frozen tool versions/commits
	SealedAt     string `json:"sealed_at"`     // RFC3339, before any run
	Cases        []Case `json:"cases"`
}

// SealHash is the deterministic hash of the manifest's
// ground-truth-bearing content. Any post-seal edit to
// a case or label changes it, which is the point:
// record it before running either tool and compare
// after.
func (m Manifest) SealHash() string {
	// Precompute sort keys once: the comparator form
	// re-marshalled both cases on every comparison,
	// so an unvalidated oversized manifest (the CLI
	// prints the seal before validating) cost
	// O(n log n) marshals.
	type decorated struct {
		c   Case
		key string
		raw []byte
	}
	dec := make([]decorated, len(m.Cases))
	for i, c := range m.Cases {
		raw, _ := json.Marshal(c)
		dec[i] = decorated{c, c.key(), raw}
	}
	sort.Slice(dec, func(i, j int) bool {
		if dec[i].c.ID != dec[j].c.ID {
			return dec[i].c.ID < dec[j].c.ID
		}
		if dec[i].key != dec[j].key {
			return dec[i].key < dec[j].key
		}
		// Full-content tie-break: even duplicate-ID
		// cases canonicalise, so the seal is a function
		// of the case multiset, never of input order.
		return bytes.Compare(dec[i].raw, dec[j].raw) < 0
	})
	var cases []Case // nil and empty seal identically
	for _, d := range dec {
		cases = append(cases, d.c)
	}
	sealed := m
	sealed.Cases = cases
	raw, _ := json.Marshal(sealed)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Validate refuses manifests that would produce a
// dishonest benchmark. It returns every problem, not
// just the first, so sealing is one fix pass.
// Problems name cases by index and never echo field
// values: a token pasted into the wrong field must
// not come back out in a log.
func (m Manifest) Validate() []string {
	var problems []string
	if strings.TrimSpace(m.Version) == "" {
		problems = append(problems, "version is empty")
	}
	if m.ProtocolHash == "" {
		problems = append(problems, "protocol_hash is empty: freeze the protocol and record its sha256 before sealing")
	} else if !isHex64(m.ProtocolHash) {
		// No trimming: a padded hash is not the digest
		// that was recorded, and sealing it as-is would
		// bake the padding into the seal.
		problems = append(problems, "protocol_hash is not a sha256 hex digest (64 hex chars)")
	}
	// Strata/placeholder exemption only for the exact
	// offline skeleton shape (review 2026-12-27, wave D
	// 2026-12-28): a live manifest renaming itself
	// corpus-skeleton-* must not opt out of either —
	// the placeholder gate was still prefix-based, so a
	// renamed manifest validated and scored with the
	// all-zero hash and 1970 placeholder seal.
	isSkeleton := m.Version == "corpus-skeleton-1" &&
		m.ProtocolHash == strings.Repeat("0", 64) &&
		m.SealedAt == "1970-01-01T00:00:00Z" &&
		len(m.Cases) <= maxCases
	if isSkeleton {
		for _, c := range m.Cases {
			if c.Lab != "offline-corpus" {
				isSkeleton = false
				break
			}
		}
	}
	if !isSkeleton {
		if m.ProtocolHash == strings.Repeat("0", 64) {
			problems = append(problems, "protocol_hash is the all-zero placeholder")
		}
		if sealed, err := time.Parse(time.RFC3339, m.SealedAt); err == nil &&
			(sealed.Year() < 2020 || sealed.After(time.Now().Add(24*time.Hour))) {
			problems = append(problems, "sealed_at is a placeholder or future timestamp")
		}
	}
	if strings.TrimSpace(m.SealedAt) == "" {
		problems = append(problems, "sealed_at is empty: ground truth must be sealed before either tool runs")
	} else if _, err := time.Parse(time.RFC3339, m.SealedAt); err != nil {
		problems = append(problems, "sealed_at is not RFC3339")
	}
	for _, f := range []string{m.Version, m.Protocol,
		m.LabVersions, m.ToolVersions} {
		if strongSecretLabel(f) {
			// Lane N2 2026-12-31: a token in a
			// manifest-level label sealed clean.
			problems = append(problems,
				"manifest field is secret-shaped; labels are never secrets")
			break
		}
	}
	for _, f := range []string{m.Version, m.Protocol, m.ProtocolHash,
		m.LabVersions, m.ToolVersions, m.SealedAt} {
		if len(f) > maxFieldLen {
			problems = append(problems, "manifest field exceeds length cap")
			break
		}
		if hasBadChars(f) {
			problems = append(problems, "manifest field contains control/format characters")
			break
		}
	}
	if len(m.Cases) == 0 {
		problems = append(problems, "no cases")
	}
	if len(m.Cases) > maxCases {
		// Refuse without walking every case: building
		// per-case problems/maps for an unbounded slice
		// is the DoS the cap exists to prevent.
		problems = append(problems, fmt.Sprintf(
			"too many cases (%d > %d cap)", len(m.Cases), maxCases))
		sort.Strings(problems)
		return problems
	}
	ids := map[string]bool{}
	seenKeys := map[string]int{}
	strata := map[string]int{}
	vuln, safe := 0, 0
	for i, c := range m.Cases {
		at := fmt.Sprintf("case #%d", i)
		if strings.TrimSpace(c.ID) == "" {
			problems = append(problems, at+" has empty id")
		} else {
			// The ID charset is the one verdict imports
			// and ground-truth derivation accept
			// ([A-Za-z0-9._-], starting alphanumeric).
			// A broader ID ("crAPI/read-1", "-leading")
			// used to validate and seal cleanly, then
			// fail derivation/import after sealing —
			// a sealed manifest nobody could score.
			// Refuse it here, at seal time.
			if !validCaseID(c.ID) {
				problems = append(problems, at+
					" id is not 1-128 chars of [A-Za-z0-9._-] starting with a letter or digit, or is secret-shaped")
			}
			if ids[foldID(c.ID)] {
				problems = append(problems, at+
					" duplicate case id (exact or differing only by case/whitespace/separator)")
			}
			ids[foldID(c.ID)] = true
		}
		if _, dup := seenKeys[c.key()]; dup {
			problems = append(problems, at+
				" is the same unit of analysis as an earlier case (lab/method/endpoint/object/owner/attacker/access)")
		}
		seenKeys[c.key()] = i
		if c.Vulnerable == nil {
			problems = append(problems, at+" is unlabelled (vulnerable missing)")
		} else if *c.Vulnerable {
			vuln++
		} else {
			safe++
		}
		if !AccessTypes[c.AccessType] {
			problems = append(problems, at+
				" access_type not in read/write/delete/list-leak/function-level")
		}
		if strings.TrimSpace(c.Owner) == "" ||
			strings.TrimSpace(c.Attacker) == "" ||
			foldID(c.Owner) == foldID(c.Attacker) {
			problems = append(problems, at+
				" owner/attacker must be distinct named identities (or unauthenticated)")
		}
		for _, f := range []string{c.Lab, c.Owner, c.Attacker, c.ObjectRef} {
			if secretShapedLabel(f) {
				problems = append(problems, at+
					" lab/owner/attacker/object_ref is secret-shaped; labels are never secrets")
				break
			}
		}
		// Lane N2 2026-12-31: note/endpoint/method
		// sealed a pasted token clean. Strong shapes
		// only, so a note mentioning token-replay
		// stays legal prose.
		for _, f := range []string{c.Method, c.EndpointTemplate, c.Note} {
			if strongSecretLabel(f) {
				problems = append(problems, at+
					" method/endpoint_template/note is secret-shaped; labels are never secrets")
				break
			}
		}
		if strings.TrimSpace(c.Lab) == "" ||
			strings.TrimSpace(c.Method) == "" ||
			strings.TrimSpace(c.EndpointTemplate) == "" ||
			strings.TrimSpace(c.ObjectRef) == "" {
			problems = append(problems, at+
				" missing lab/method/endpoint_template/object_ref")
		}
		if strings.TrimSpace(c.Method) != "" &&
			!isMethodToken(strings.TrimSpace(c.Method)) {
			problems = append(problems, at+
				" method is not a single HTTP method token")
		}
		for _, f := range []string{c.Lab, c.Method, c.EndpointTemplate,
			c.ObjectRef, c.Owner, c.Attacker, c.AccessType, c.Note} {
			if len(f) > maxFieldLen {
				problems = append(problems, at+" field exceeds length cap")
				break
			}
			if hasBadChars(f) {
				problems = append(problems, at+
					" field contains control/format characters")
				break
			}
		}
		strata[c.AccessType]++
	}
	if len(m.Cases) >= 10 && !isSkeleton {
		for _, access := range []string{"read", "write", "delete", "list-leak", "function-level"} {
			if strata[access] == 0 {
				problems = append(problems, fmt.Sprintf(
					"stratum %q has no cases: a benchmark without it cannot claim that surface", access))
			}
		}
	}
	if len(m.Cases) > 0 && (vuln == 0 || safe == 0) {
		problems = append(problems, fmt.Sprintf(
			"ground truth is one-sided (%d vulnerable, %d not): precision/recall would be meaningless", vuln, safe))
	}
	sort.Strings(problems)
	return problems
}

// secretShapedLabel reports a token-shaped label
// (lane N 2026-12-31): a pasted credential where a
// lab/identity/object label belongs.
func secretShapedLabel(s string) bool {
	lower := strings.ToLower(s)
	if strings.Contains(s, "@") {
		return true
	}
	for _, prefix := range []string{
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_",
		"github_pat_", "sk-", "sk_live_", "rk_live_",
		"whsec_", "xoxb-", "xoxp-", "xoxa-", "xapp-",
		"glpat-", "xoxs-", "xoxe-", "npm_", "hf_", "ya29.",
		"token-", "token_", "secret-",
		"secret_", "password-", "password_",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	if strings.HasPrefix(s, "eyJ") && strings.Contains(s, ".") {
		return true // JWT (lane N2 wave2)
	}
	return len(s) >= 20 && (strings.HasPrefix(s, "AKIA") ||
		strings.HasPrefix(s, "ASIA") ||
		strings.HasPrefix(s, "AIza"))
}

// strongSecretLabel is secretShapedLabel without the
// generic token-/secret-/password- prefixes: case IDs
// and arm names like "token-replay-1" are legitimate
// benchmark labels (autorizeimport imports them), so
// only unmistakable token shapes refuse there. Lab/
// owner/object labels keep the stricter check.
func strongSecretLabel(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_",
		"github_pat_", "sk-", "sk_live_", "rk_live_",
		"whsec_", "xoxb-", "xoxp-", "xoxa-", "xapp-",
		"glpat-", "xoxs-", "xoxe-", "npm_", "hf_", "ya29.",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	if strings.HasPrefix(s, "eyJ") && strings.Contains(s, ".") {
		return true // JWT (lane N2 wave2)
	}
	return len(s) >= 20 && (strings.HasPrefix(s, "AKIA") ||
		strings.HasPrefix(s, "ASIA") ||
		strings.HasPrefix(s, "AIza"))
}

// Coverage summarises strata for the readiness report.
func (m Manifest) Coverage() string {
	byAccess := map[string]int{}
	byLab := map[string]int{}
	vuln, safe, unlabelled := 0, 0, 0
	// Duplicate case lines count once (lane N
	// 2026-12-31): Coverage runs on unvalidated
	// manifests, and a repeated case inflated the
	// corpus and its strata. Cases with no ID yet
	// (unsealed draft) are not merged together.
	seenID := map[string]bool{}
	cases := make([]Case, 0, len(m.Cases))
	for _, c := range m.Cases {
		if strings.TrimSpace(c.ID) != "" {
			if seenID[foldID(c.ID)] {
				continue
			}
			seenID[foldID(c.ID)] = true
		}
		cases = append(cases, c)
	}
	if len(cases) > maxCases {
		// Lane N2: Coverage runs unvalidated, but
		// no sealed manifest holds more than the
		// cap Validate enforces.
		cases = cases[:maxCases]
	}
	for _, c := range cases {
		byAccess[c.AccessType]++
		byLab[c.Lab]++
		switch {
		case c.Vulnerable == nil:
			// Never counted as "not vulnerable": an
			// unsealed manifest's safe stratum must
			// not inflate with unlabelled cases.
			unlabelled++
		case *c.Vulnerable:
			vuln++
		default:
			safe++
		}
	}
	// Coverage is a one-line report: neutralise control
	// and format characters (line/bidi injection) and
	// the structural characters of the format itself
	// (space, =, brackets, semicolon), so a lab named
	// "x=999] access [read" cannot forge extra strata,
	// and cap key length and the number of keys shown,
	// since it can be called on an unvalidated manifest.
	sanitise := func(s string) string {
		// Secret-shaped labels never print (lane N
		// 2026-12-31): a token pasted as a lab or
		// access type rode into the coverage line
		// verbatim. Distinct secrets merge under one
		// redacted stratum, like other sanitised keys.
		lower := strings.ToLower(s)
		secret := strings.Contains(s, "@")
		for _, prefix := range []string{
			"ghp_", "gho_", "ghu_", "ghs_", "ghr_",
			"github_pat_", "sk-", "sk_live_", "rk_live_",
			"whsec_", "xoxb-", "xoxp-", "xoxa-", "xapp-",
			"glpat-", "xoxs-", "xoxe-", "npm_", "hf_", "ya29.",
			"token-", "token_", "secret-",
			"secret_", "password-", "password_",
		} {
			if strings.Contains(lower, prefix) {
				secret = true
				break
			}
		}
		if secret || strings.HasPrefix(s, "eyJ") && strings.Contains(s, ".") || len(s) >= 20 &&
			(strings.HasPrefix(s, "AKIA") ||
				strings.HasPrefix(s, "ASIA") ||
				strings.HasPrefix(s, "AIza")) {
			return "{redacted}"
		}
		r := []rune(strings.Map(func(r rune) rune {
			if r == utf8.RuneError || unicode.IsControl(r) ||
				unicode.Is(unicode.Cf, r) ||
				unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) ||
				strings.ContainsRune(" =[];", r) {
				return '_'
			}
			return r
		}, s))
		if len(r) > 64 {
			r = r[:64]
		}
		return string(r)
	}
	render := func(counts map[string]int) []string {
		// Merge by displayed key: labs "a b" and "a=b"
		// both render a_b, and two a_b=1 strata would
		// understate the displayed lab's coverage.
		merged := map[string]int{}
		for k, n := range counts {
			merged[sanitise(k)] += n
		}
		keys := sortedKeys(merged)
		parts := []string{}
		for _, k := range keys {
			if len(parts) == 32 {
				parts = append(parts, fmt.Sprintf("+%d_more", len(keys)-32))
				break
			}
			parts = append(parts, fmt.Sprintf("%s=%d", k, merged[k]))
		}
		return parts
	}
	parts := render(byLab)
	access := render(byAccess)
	unlabelledNote := ""
	if unlabelled > 0 {
		unlabelledNote = fmt.Sprintf(", %d unlabelled", unlabelled)
	}
	return fmt.Sprintf("%d case(s), %d vulnerable / %d not%s; labs [%s]; access [%s]",
		len(cases), vuln, safe, unlabelledNote,
		strings.Join(parts, " "), strings.Join(access, " "))
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// External verdict labels, normalised. Autorize prints
// "Bypassed!", "Is enforced!" and "Is enforced??";
// B0LA-HUNT3R prints CONFIRMED / NOT_CONFIRMED /
// INCONCLUSIVE. Both map onto positive / negative /
// indeterminate, with indeterminate never silently
// counted as either.
func NormaliseLabel(label string) (string, bool) {
	if len(label) > maxLabelLen {
		return "", false
	}
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "bypassed!", "bypassed", "confirmed", "positive", "flagged":
		return "positive", true
	case "is enforced!", "enforced", "not_confirmed", "not confirmed", "negative", "clean":
		return "negative", true
	case "is enforced??", "enforced??", "inconclusive", "indeterminate", "uncertain":
		return "indeterminate", true
	}
	return "", false
}

// Interval is a Wilson score confidence interval
// for a proportion, in [0,1]. Protocol §8 requires
// Wilson 95% CIs for precision/recall at benchmark
// sample sizes: a bare 1.000 on three cases must not
// read as certainty.
type Interval struct {
	Low  float64 `json:"low"`
	High float64 `json:"high"`
}

// wilson95 is the Wilson score interval for x
// successes in n trials at z=1.959964 (95%). Nil
// when n is 0: the proportion itself is undefined
// there, so its interval is too — never [0,1]
// dressed as a measurement, and never [0,0].
func wilson95(x, n int) *Interval {
	if n <= 0 || x < 0 || x > n {
		return nil
	}
	const z = 1.959963984540054
	nf := float64(n)
	p := float64(x) / nf
	den := 1 + z*z/nf
	centre := (p + z*z/(2*nf)) / den
	half := z * math.Sqrt(p*(1-p)/nf+z*z/(4*nf*nf)) / den
	return &Interval{
		Low:  math.Max(0, centre-half),
		High: math.Min(1, centre+half),
	}
}

// Score is one tool's confusion matrix against sealed
// ground truth. Indeterminate is its own bucket;
// Flags counts positives + indeterminates (triage
// cost), matching the protocol's primary analysis.
// A nil ratio means its denominator was zero: the
// metric is undefined, serialised as JSON null with
// the key present (snake_case, matching
// autorizeimport's metrics) — never omitted and never
// 0, so absent cannot read as a real value downstream.
type Score struct {
	TP            int      `json:"tp"`
	FP            int      `json:"fp"`
	FN            int      `json:"fn"`
	TN            int      `json:"tn"`
	Indeterminate int      `json:"indeterminate"`
	Missing       int      `json:"missing"`
	Precision     *float64 `json:"precision"`
	Recall        *float64 `json:"recall"`
	F1            *float64 `json:"f1"`
	// Wilson 95% CIs for precision (TP/(TP+FP)) and
	// recall (TP/all vulnerable), protocol §8. Nil
	// exactly when the matching ratio is undefined.
	PrecisionWilson95 *Interval `json:"precision_wilson_95"`
	RecallWilson95    *Interval `json:"recall_wilson_95"`
	// Flags = positives + indeterminates (triage cost);
	// FlagsPerTP is flags per true positive, the
	// protocol's operator-cost metric. Nil when TP is
	// 0, whether flags were spent (undefined, not an
	// infinity JSON cannot carry) or none were (0/0).
	Flags      int      `json:"flags"`
	FlagsPerTP *float64 `json:"flags_per_tp"`
}

// MarshalJSON forces the honesty labels on every
// serialised score, hand-built ones included, as
// autorizeimport.BenchmarkScore does: this package
// scores operator-supplied verdict labels against
// operator-authored ground truth and never runs
// Autorize (or any tool), so no JSON consumer can
// read a score as a real Autorize result or as
// authenticated. A seal is a sha256 hash, not a
// signature.
func (s Score) MarshalJSON() ([]byte, error) {
	// Lane Y 2026-12-29b: impossible hand-built figures
	// (negative/over-cap counts, ratios outside [0,1],
	// inverted Wilson intervals) are refused, not
	// serialised beside the labels. Partial scores stay
	// serialisable.
	badRatio := func(v *float64) bool {
		return v != nil && (math.IsNaN(*v) || math.IsInf(*v, 0) || *v < 0 || *v > 1)
	}
	badInterval := func(iv *Interval) bool {
		return iv != nil && (badRatio(&iv.Low) || badRatio(&iv.High) || iv.Low > iv.High)
	}
	for _, n := range []int{s.TP, s.FP, s.FN, s.TN, s.Indeterminate, s.Missing, s.Flags} {
		if n < 0 || n > maxCases {
			return nil, fmt.Errorf("benchmanifest: score carries impossible counts; refusing to serialise")
		}
	}
	// Lane N2 wave3: counts capped alone let
	// TP=6000+FP=6000 serialise a score over more
	// cases than a manifest can hold.
	if s.TP+s.FP+s.TN+s.FN > maxCases {
		return nil, fmt.Errorf("benchmanifest: score carries impossible counts; refusing to serialise")
	}
	if badRatio(s.Precision) || badRatio(s.Recall) || badRatio(s.F1) ||
		badInterval(s.PrecisionWilson95) || badInterval(s.RecallWilson95) ||
		s.FlagsPerTP != nil && (math.IsNaN(*s.FlagsPerTP) ||
			math.IsInf(*s.FlagsPerTP, 0) || *s.FlagsPerTP < 0) {
		return nil, fmt.Errorf("benchmanifest: score carries impossible ratios; refusing to serialise")
	}
	// 2026-12-29c: a stated ratio must agree with the
	// counts beside it (partial scores with no ratio, or
	// no denominator, stay serialisable).
	// 2026-12-30 wave2: a stated ratio with a zero
	// denominator is undefined dressed as a value
	// (ScoreExternal leaves it nil there); refuse it
	// rather than skipping the check.
	close := func(v *float64, num, den int) bool {
		return v == nil || den > 0 &&
			math.Abs(*v-float64(num)/float64(den)) <= 1e-9
	}
	if !close(s.Precision, s.TP, s.TP+s.FP) ||
		!close(s.Recall, s.TP, s.TP+s.FN) {
		return nil, fmt.Errorf("benchmanifest: score ratios contradict its counts; refusing to serialise")
	}
	if s.F1 != nil && s.Precision != nil && s.Recall != nil {
		want := 0.0
		if *s.Precision+*s.Recall > 0 {
			want = 2 * *s.Precision * *s.Recall / (*s.Precision + *s.Recall)
		}
		if math.Abs(*s.F1-want) > 1e-9 {
			return nil, fmt.Errorf("benchmanifest: score F1 contradicts precision/recall; refusing to serialise")
		}
	}
	// 2026-12-29d: F1 against the counts alone, Wilson
	// intervals exact for their denominator, and
	// flags-per-TP against flags/TP beside it.
	if s.F1 != nil && s.TP+s.FP == 0 {
		return nil, fmt.Errorf("benchmanifest: score F1 is undefined with no positive claims; refusing to serialise")
	}
	if s.F1 != nil && s.TP+s.FP > 0 {
		p := float64(s.TP) / float64(s.TP+s.FP)
		want := 0.0
		if p > 0 && s.TP+s.FN > 0 {
			r := float64(s.TP) / float64(s.TP+s.FN)
			want = 2 * p * r / (p + r)
		}
		if math.Abs(*s.F1-want) > 1e-9 {
			return nil, fmt.Errorf("benchmanifest: score F1 contradicts its counts; refusing to serialise")
		}
	}
	for _, iv := range []struct {
		got *Interval
		den int
	}{{s.PrecisionWilson95, s.TP + s.FP}, {s.RecallWilson95, s.TP + s.FN}} {
		if iv.got == nil {
			continue
		}
		if iv.den == 0 {
			return nil, fmt.Errorf("benchmanifest: score Wilson interval is undefined for its counts; refusing to serialise")
		}
		want := wilson95(s.TP, iv.den)
		if want == nil || math.Abs(iv.got.Low-want.Low) > 1e-9 ||
			math.Abs(iv.got.High-want.High) > 1e-9 {
			return nil, fmt.Errorf("benchmanifest: score Wilson interval contradicts its counts; refusing to serialise")
		}
	}
	if s.Flags > s.TP+s.FP+s.Indeterminate {
		return nil, fmt.Errorf("benchmanifest: score flags exceed its counts; refusing to serialise")
	}
	if s.FlagsPerTP != nil && (s.TP == 0 ||
		math.Abs(*s.FlagsPerTP-float64(s.Flags)/float64(s.TP)) > 1e-9) {
		return nil, fmt.Errorf("benchmanifest: score flags-per-TP contradicts its counts; refusing to serialise")
	}
	type Alias Score
	return json.Marshal(struct {
		Alias
		LabelsOnly            bool   `json:"labels_only"`
		AutorizeRunByThisTool bool   `json:"autorize_run_by_this_tool"`
		GroundTruthProvenance string `json:"ground_truth_provenance"`
	}{
		Alias:                 Alias(s),
		LabelsOnly:            true,
		AutorizeRunByThisTool: false,
		GroundTruthProvenance: "operator-authored labels supplied to the scorer; " +
			"a seal is a sha256 hash of the label set, not a signature or authenticity",
	})
}

// ScoreExternal scores verdicts (case ID -> label)
// against the manifest. Unknown case IDs and
// unrecognised labels are errors, not silent drops;
// cases with no verdict count as Missing and, when
// vulnerable, as FN (a tool that never judged the
// case did not find it).
func (m Manifest) ScoreExternal(verdicts map[string]string) (Score, error) {
	if len(verdicts) > maxVerdicts {
		return Score{}, fmt.Errorf(
			"benchmanifest: too many verdicts (%d > %d cap)", len(verdicts), maxVerdicts)
	}
	if probs := m.Validate(); len(probs) > 0 {
		return Score{}, fmt.Errorf("benchmanifest: manifest not valid/sealed: %s", strings.Join(probs, "; "))
	}
	var sc Score
	known := map[string]Case{}
	for _, c := range m.Cases {
		known[c.ID] = c
	}
	// Errors never echo the verdict key or label: either
	// could be a token pasted into the wrong column.
	for id, label := range verdicts {
		c, ok := known[id]
		if !ok {
			return Score{}, fmt.Errorf("benchmanifest: verdict for unknown case id")
		}
		if c.Vulnerable == nil {
			return Score{}, fmt.Errorf("benchmanifest: a case is unlabelled; validate/seal first")
		}
		norm, ok := NormaliseLabel(label)
		if !ok {
			return Score{}, fmt.Errorf("benchmanifest: unrecognised verdict label")
		}
		switch {
		case norm == "indeterminate":
			sc.Indeterminate++
			if *c.Vulnerable {
				sc.FN++
			}
		case norm == "positive" && *c.Vulnerable:
			sc.TP++
		case norm == "positive":
			sc.FP++
		case *c.Vulnerable:
			sc.FN++
		default:
			sc.TN++
		}
	}
	for _, c := range m.Cases {
		if _, ok := verdicts[c.ID]; !ok {
			sc.Missing++
			if c.Vulnerable != nil && *c.Vulnerable {
				sc.FN++
			}
		}
	}
	sc.Flags = sc.TP + sc.FP + sc.Indeterminate
	sc.FlagsPerTP = ratio(sc.Flags, sc.TP)
	sc.Precision = ratio(sc.TP, sc.TP+sc.FP)
	vuln := 0
	for _, c := range m.Cases {
		if c.Vulnerable != nil && *c.Vulnerable {
			vuln++
		}
	}
	sc.Recall = ratio(sc.TP, vuln)
	sc.PrecisionWilson95 = wilson95(sc.TP, sc.TP+sc.FP)
	sc.RecallWilson95 = wilson95(sc.TP, vuln)
	if sc.Precision != nil && sc.Recall != nil {
		// Precision=recall=0 (positive claims, all
		// wrong) is F1=0, not n/a: the worst score must
		// not hide behind an undefined ratio. F1 stays
		// nil only when precision itself is undefined
		// (no positive claims at all).
		f1 := 0.0
		if *sc.Precision+*sc.Recall > 0 {
			f1 = 2 * *sc.Precision * *sc.Recall / (*sc.Precision + *sc.Recall)
		}
		sc.F1 = &f1
	}
	return sc, nil
}

func ratio(num, den int) *float64 {
	if den == 0 {
		return nil
	}
	r := float64(num) / float64(den)
	return &r
}

// Parse decodes a manifest file's JSON, rejecting
// unknown fields so a typo'd label key cannot silently
// unlabel a case, and duplicate keys (exact or
// case-folded) so a repeated "vulnerable" key cannot
// silently flip sealed ground truth — Go's decoder is
// last-wins and matches field names case-insensitively.
func Parse(raw []byte) (Manifest, error) {
	if len(raw) > maxInputBytes {
		return Manifest{}, fmt.Errorf(
			"benchmanifest: input exceeds %d byte cap", maxInputBytes)
	}
	// A UTF-8 BOM (Windows editors) is not content,
	// matching autorizeimport's import path; a second
	// BOM still refuses below.
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	// Invalid UTF-8 would be rewritten to U+FFFD by
	// the decoder, collapsing distinct IDs/labels.
	if !utf8.Valid(raw) {
		return Manifest{}, fmt.Errorf("benchmanifest: invalid UTF-8")
	}
	if trimmed := bytes.TrimSpace(raw); len(trimmed) == 0 ||
		trimmed[0] != '{' {
		return Manifest{}, fmt.Errorf(
			"benchmanifest: want a JSON object manifest")
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return Manifest{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			// The decoder echoes the field name; a token
			// pasted as a key must not come back out.
			return Manifest{}, fmt.Errorf("benchmanifest: unknown field in manifest JSON")
		}
		return Manifest{}, jsonErr("benchmanifest", err)
	}
	if err := requireEOF(dec); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// jsonErr sanitises encoding/json errors: syntax
// errors echo the offending character and type errors
// echo field names, and a token pasted into the wrong
// place must not come back out in a log. Only the
// byte offset survives, matching autorizeimport.
func jsonErr(prefix string, err error) error {
	var serr *json.SyntaxError
	if errors.As(err, &serr) {
		return fmt.Errorf("%s: JSON syntax error at byte offset %d", prefix, serr.Offset)
	}
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return fmt.Errorf("%s: truncated JSON", prefix)
	}
	var terr *json.UnmarshalTypeError
	if errors.As(err, &terr) {
		return fmt.Errorf("%s: JSON type mismatch", prefix)
	}
	return fmt.Errorf("%s: JSON parse error", prefix)
}

// requireEOF refuses anything after the first JSON
// value. dec.More() is not enough: it reports false
// before a stray '}' or ']', so "{} }" used to parse
// as a clean manifest.
func requireEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("benchmanifest: trailing data after manifest JSON")
	}
	return nil
}

// rejectDuplicateKeys scans the JSON token stream and
// refuses any object with a repeated key, folding key
// case (the struct decoder would map "Vulnerable" and
// "vulnerable" onto the same field). Depth is capped
// so hostile nesting cannot exhaust the stack. Keys
// are never echoed in errors.
func rejectDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := scanValue(dec, 0); err != nil {
		return err
	}
	return requireEOF(dec)
}

func scanValue(dec *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("benchmanifest: JSON nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return jsonErr("benchmanifest", err)
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return nil // scalar
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return jsonErr("benchmanifest", err)
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("benchmanifest: malformed JSON object")
			}
			// The struct decoder also folds long s (ſ)
			// onto s ("ſealed_at" binds SealedAt), so
			// fold it here or it last-wins silently.
			folded := strings.ReplaceAll(strings.ToLower(key), "ſ", "s")
			if seen[folded] {
				return fmt.Errorf("benchmanifest: duplicate key in manifest JSON")
			}
			seen[folded] = true
			if err := scanValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token() // closing }
		if err != nil {
			return jsonErr("benchmanifest", err)
		}
		return nil
	case '[':
		for dec.More() {
			if err := scanValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token() // closing ]
		if err != nil {
			return jsonErr("benchmanifest", err)
		}
		return nil
	default:
		return fmt.Errorf("benchmanifest: malformed JSON")
	}
}

// ScoreAll scores several tools/arms against the same
// sealed manifest (e.g. Autorize default detector,
// Autorize tuned detector, B0LA-HUNT3R oracle) so the
// fairness arms in the protocol are one call, with
// identical ground truth and identical missing-case
// handling for every arm. Tool names are sorted in
// the returned order list for deterministic reports.
func (m Manifest) ScoreAll(arms map[string]map[string]string) (map[string]Score, []string, error) {
	if len(arms) > maxArms {
		return nil, nil, fmt.Errorf(
			"benchmanifest: too many arms (%d > %d cap)", len(arms), maxArms)
	}
	names := make([]string, 0, len(arms))
	seenArms := map[string]bool{}
	for name := range arms {
		if strings.TrimSpace(name) == "" || len(name) > maxCaseIDLen ||
			hasBadChars(name) || strongSecretLabel(name) {
			return nil, nil, fmt.Errorf("benchmanifest: arm name is empty or invalid")
		}
		// "Autorize" and "autorize " are one arm in any
		// report a human reads; scoring both forges a
		// second fairness arm.
		if seenArms[foldID(name)] {
			return nil, nil, fmt.Errorf(
				"benchmanifest: duplicate arm name (differing only by case/whitespace/separator)")
		}
		seenArms[foldID(name)] = true
		names = append(names, name)
	}
	sort.Strings(names)
	out := make(map[string]Score, len(arms))
	for _, name := range names {
		sc, err := m.ScoreExternal(arms[name])
		if err != nil {
			// Arm name not echoed: it is operator input
			// and could carry a pasted token.
			return nil, nil, fmt.Errorf("benchmanifest: an arm failed scoring: %w", err)
		}
		out[name] = sc
	}
	return out, names, nil
}

// isMethodToken accepts one RFC 9110 token (GET,
// DELETE, a custom verb) but not "GET /admin" or
// other multi-word text smuggled into the method.
func isMethodToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", r):
		default:
			return false
		}
	}
	return true
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}

// ParseVerdicts parses an arm verdict file
// (case ID -> label) strictly: duplicate case IDs
// (exact, or differing only by case/whitespace/separator) are
// refused instead of silently last-wins, trailing data
// is refused, and non-string labels fail. Errors never
// echo case IDs or labels.
func ParseVerdicts(raw []byte) (map[string]string, error) {
	if len(raw) > maxInputBytes {
		return nil, fmt.Errorf(
			"benchmanifest verdicts: input exceeds %d byte cap", maxInputBytes)
	}
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}) // UTF-8 BOM, as in Parse
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("benchmanifest verdicts: invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, jsonErr("benchmanifest verdicts", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, fmt.Errorf("benchmanifest verdicts: want a JSON object of case ID to label")
	}
	out := map[string]string{}
	seen := map[string]bool{}
	for dec.More() {
		if len(out) >= maxVerdicts {
			return nil, fmt.Errorf(
				"benchmanifest verdicts: too many verdicts (%d cap)", maxVerdicts)
		}
		keyTok, err := dec.Token()
		if err != nil {
			return nil, jsonErr("benchmanifest verdicts", err)
		}
		key, ok := keyTok.(string)
		// Same ID charset as the manifest and the
		// verdict importer: a broader key could never
		// match a sealed case and would only fail
		// later as an unknown ID.
		if !ok || !validCaseID(key) {
			return nil, fmt.Errorf("benchmanifest verdicts: invalid case ID")
		}
		if seen[foldID(key)] {
			return nil, fmt.Errorf("benchmanifest verdicts: duplicate case ID")
		}
		seen[foldID(key)] = true
		var label string
		if err := dec.Decode(&label); err != nil {
			return nil, jsonErr("benchmanifest verdicts", err)
		}
		if len(label) > maxLabelLen {
			return nil, fmt.Errorf("benchmanifest verdicts: label exceeds length cap")
		}
		out[key] = label
	}
	if _, err := dec.Token(); err != nil {
		return nil, jsonErr("benchmanifest verdicts", err)
	}
	// Not dec.More(): it is false before a stray
	// '}' or ']', which used to be silently accepted.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("benchmanifest verdicts: trailing data")
	}
	return out, nil
}
