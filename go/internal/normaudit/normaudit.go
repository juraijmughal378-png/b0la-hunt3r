// Package normaudit is the Week 5 day 2 false-positive
// killer: it audits the normalisation itself.
//
// Research 2026-12-31: normalising before diffing
// (CSRF tokens, timestamps, request IDs, nonces, ETags,
// identity echo) kills Autorize-style false positives,
// but over-aggressive normalisation erases the leaked
// field and creates false negatives; a noisy field can
// also hide a leak, and manual ignore-field rules are
// where that happens. This package learns volatile
// paths from owner repeats, classifies every
// owner-vs-attacker differing JSON path, and flags
// DANGEROUS normalisation when a declared private path
// (or a path carrying a private marker) would be
// stripped by learned variance, a volatile field name,
// an identity-echo rule, or an operator ignore rule.
// Provisional (single-repeat) variance, learned
// variance on private-sounding fields, and unusable
// repeat/own/unauthenticated records are risky, never
// silently explained. Input and report parsing is
// strict: nulls (except optional response fields),
// lone surrogates, duplicate/case-variant keys and
// forged counts, gates or reasons are refused.
//
// Similarity before/after normalisation is reported for
// triage only and never confirms a leak: marker proof
// stays with fp-triage and the deterministic oracle.
// Offline: no traffic is sent, records are
// operator-supplied, authenticity is not verified, and
// a safe_normalisation verdict describes these records
// and rules, not the endpoint.
package normaudit

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const Notice = "Offline normalisation audit only: no traffic was sent. " +
	"Recorded responses and ignore rules are operator-supplied and their authenticity is not verified; " +
	"similarity after normalisation never confirms a leak (marker proof stays with fp-triage and the oracle), " +
	"and safe_normalisation describes these records and rules, not proof the endpoint enforces authorisation."

const (
	MaxCases   = 10000
	maxBytes   = 32 << 20
	maxBody    = 1 << 20
	maxPaths   = 256
	maxRepeats = 16
	maxLeaves  = 200000
)

type Response struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

type Case struct {
	ID              string     `json:"id"`
	Method          string     `json:"method"`
	Path            string     `json:"path"`
	Owner           string     `json:"owner"`
	Attacker        string     `json:"attacker"`
	PrivatePaths    []string   `json:"private_paths,omitempty"`
	PrivateMarkers  []string   `json:"private_markers,omitempty"`
	IgnorePaths     []string   `json:"ignore_paths,omitempty"`
	OwnerResponse   Response   `json:"owner_response"`
	OwnerRepeat     *Response  `json:"owner_repeat,omitempty"`
	OwnerRepeats    []Response `json:"owner_repeats,omitempty"`
	AttackerResp    Response   `json:"attacker_response"`
	AttackerOwn     *Response  `json:"attacker_own_response,omitempty"`
	Unauthenticated *Response  `json:"unauthenticated_response,omitempty"`
}

type Input struct {
	Cases []Case `json:"cases"`
}

type Options struct {
	FailOnDangerous   bool
	FailOnRisky       bool
	FailOnUnexplained bool
	MaxDangerous      int
	MaxSet            bool
}

type Row struct {
	Index              int      `json:"index"`
	ID                 string   `json:"id"`
	Method             string   `json:"method"`
	Path               string   `json:"path"`
	Owner              string   `json:"owner"`
	Attacker           string   `json:"attacker"`
	Verdict            string   `json:"verdict"`
	Repeats            int      `json:"owner_repeats"`
	LeafPaths          int      `json:"leaf_paths"`
	DifferingPaths     int      `json:"differing_paths"`
	ExplainedSafe      int      `json:"explained_safe"`
	Unexplained        int      `json:"unexplained"`
	LearnedVolatile    int      `json:"learned_volatile"`
	KnownVolatile      int      `json:"known_volatile"`
	IdentityEcho       int      `json:"identity_echo"`
	Ignored            int      `json:"ignored_paths"`
	SimilarityBefore   float64  `json:"similarity_before_percent"`
	SimilarityAfter    float64  `json:"similarity_after_percent"`
	DangerousPaths     []string `json:"dangerous_paths"`
	RiskyPaths         []string `json:"risky_paths"`
	StaleIgnoreRules   []string `json:"stale_ignore_rules"`
	PrivatePathsCheckd int      `json:"private_paths_checked"`
	Reason             string   `json:"reason"`
}

type Gate struct {
	Tripped bool     `json:"tripped"`
	Reasons []string `json:"reasons"`
}

type Report struct {
	SchemaVersion int    `json:"schema_version"`
	Notice        string `json:"notice"`
	Total         int    `json:"total_cases"`
	Dangerous     int    `json:"dangerous_normalisation"`
	Risky         int    `json:"risky_normalisation"`
	Safe          int    `json:"safe_normalisation"`
	Unexplained   int    `json:"unexplained_difference"`
	Inconclusive  int    `json:"inconclusive"`
	Rows          []Row  `json:"rows"`
	Gate          Gate   `json:"gate"`
}

var verdicts = map[string]bool{
	"dangerous_normalisation": true, "risky_normalisation": true,
	"safe_normalisation": true, "unexplained_difference": true,
	"inconclusive": true,
}

// invisibleRune reports controls and format characters
// that can spoof a rendered label or split a marker
// occurrence invisibly (bidi controls/isolates,
// zero-width, soft hyphen, fillers).
func invisibleRune(r rune) bool {
	return r < 0x20 || (r >= 0x7f && r <= 0x9f) ||
		r == 0x00ad || r == 0x034f || r == 0x061c || r == 0x115f ||
		r == 0x1160 || r == 0x17b4 || r == 0x17b5 ||
		(r >= 0x180b && r <= 0x180f) ||
		(r >= 0x200b && r <= 0x200f) ||
		(r >= 0x202a && r <= 0x202e) ||
		(r >= 0x2060 && r <= 0x206f) ||
		r == 0x2800 || r == 0x3164 || r == 0xfeff || r == 0xffa0 ||
		// Variation selectors and tag characters render
		// as nothing beside a label or inside a marker
		// spelling, yet split exact matching (wave3
		// lane A: a marker split by U+FE0F or a tag
		// character downgraded dangerous to risky, and
		// "alice<tag>" read as a second identity).
		(r >= 0xfe00 && r <= 0xfe0f) ||
		(r >= 0xfff9 && r <= 0xfffb) ||
		r == 0xfffe || r == 0xffff ||
		(r >= 0xe0000 && r <= 0xe007f) ||
		(r >= 0xe0100 && r <= 0xe01ef)
}

func cleanLabel(s string) bool {
	if s == "" || len(s) > 512 || !utf8.ValidString(s) ||
		s != strings.TrimSpace(s) || fold(s) == "" {
		return false
	}
	for _, r := range s {
		if invisibleRune(r) {
			return false
		}
	}
	return true
}

// foldIsIdentity reports whether fold(s) == s: ASCII
// only, no uppercase, no controls, spaces only single
// and internal, no trailing dot.
func foldIsIdentity(s string) bool {
	if s == "" {
		return true
	}
	if s[0] == ' ' || s[len(s)-1] == ' ' || s[len(s)-1] == '.' {
		return false
	}
	prevSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 || c < 0x20 || c == 0x7f ||
			(c >= 'A' && c <= 'Z') {
			return false
		}
		if c == ' ' {
			if prevSpace {
				return false
			}
			prevSpace = true
		} else {
			prevSpace = false
		}
	}
	return true
}

func fold(s string) string {
	// Fast path: plain lowercase ASCII with no
	// leading/trailing/double space and no trailing
	// dot folds to itself. This is the hot shape —
	// every leaf path and most leaf values in a large
	// body — and skipping the builder keeps Build
	// linear without per-leaf allocation.
	if foldIsIdentity(s) {
		return s
	}
	var b strings.Builder
	space := false
	for _, r := range s {
		if invisibleRune(r) && !unicode.IsSpace(r) {
			continue
		}
		if unicode.IsSpace(r) {
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		if r >= 0xff01 && r <= 0xff5e {
			r = r - 0xff01 + 0x21
		}
		// Expand common ligatures so a marker or key
		// spelled with one still folds to the plain form.
		switch r {
		case 0xfb00:
			b.WriteString("ff")
			continue
		case 0xfb01:
			b.WriteString("fi")
			continue
		case 0xfb02:
			b.WriteString("fl")
			continue
		case 0xfb03:
			b.WriteString("ffi")
			continue
		case 0xfb04:
			b.WriteString("ffl")
			continue
		case 0xfb05, 0xfb06:
			b.WriteString("st")
			continue
		}
		if plain, ok := confusableRune(r); ok {
			r = plain
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return strings.TrimRight(b.String(), ".")
}

// confusableRune maps common Cyrillic/Greek lookalikes
// to the Latin letter they render as, so a private key
// or identity spelled "n<Cyrillic o>te" / "<Cyrillic
// a>lice" folds to the plain form every other surface
// (oracle/proofcontract identity fold) already uses.
// Without it a homoglyph private path evaded the
// declared-path check and an ignore rule stripping it
// rated merely risky (wave3 lane A).
func confusableRune(r rune) (rune, bool) {
	switch r {
	case 0x0430, 0x03b1: // а α
		return 'a', true
	case 0x0435, 0x03b5: // е ε
		return 'e', true
	case 0x043e, 0x03bf: // о ο
		return 'o', true
	case 0x0440, 0x03c1: // р ρ
		return 'p', true
	case 0x0441: // с
		return 'c', true
	case 0x0445, 0x03c7: // х χ
		return 'x', true
	case 0x0443: // у
		return 'y', true
	case 0x0456, 0x0454, 0x03b9: // і є ι
		return 'i', true
	case 0x0458: // ј
		return 'j', true
	case 0x0455: // ѕ
		return 's', true
	case 0x04bb: // һ
		return 'h', true
	case 0x0501: // ԁ
		return 'd', true
	case 0x03ba: // κ
		return 'k', true
	case 0x03bd: // ν
		return 'v', true
	case 0x03c4: // τ
		return 't', true
	case 0x03c5: // υ
		return 'u', true
	case 0x0410, 0x0391:
		return 'A', true
	case 0x0412, 0x0392:
		return 'B', true
	case 0x0415, 0x0395:
		return 'E', true
	case 0x0417, 0x0396:
		return 'Z', true
	case 0x041d, 0x0397:
		return 'H', true
	case 0x0406, 0x0399:
		return 'I', true
	case 0x041a, 0x039a:
		return 'K', true
	case 0x041c, 0x039c:
		return 'M', true
	case 0x041e, 0x039f:
		return 'O', true
	case 0x0420, 0x03a1:
		return 'P', true
	case 0x0421:
		return 'C', true
	case 0x0422, 0x03a4:
		return 'T', true
	case 0x0425, 0x03a7:
		return 'X', true
	}
	return r, false
}

// foldMarkerText folds s for marker containment and
// additionally drops -, _, . and whitespace separators
// entirely (the oracle's separator-stripped matching):
// a marker respelled "alice_private_note_xyz", with
// spaces/dots, or concatenated is the same private
// value, and stripping it must rate dangerous, not
// merely risky. Kept separate from fold so
// identity/ID distinctness is unchanged.
func foldMarkerText(s string) string {
	folded := fold(s)
	if !strings.ContainsAny(folded, "-_ .") {
		return folded
	}
	var b strings.Builder
	b.Grow(len(folded))
	for _, r := range folded {
		if r == '-' || r == '_' || r == ' ' || r == '.' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func validReqPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") ||
		strings.Contains(p, "\\") {
		return false
	}
	for _, r := range p {
		if unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// scrubPath strips query/fragment so a recorded path can
// never carry a token into the report.
func scrubPath(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if p == "" {
		return "/"
	}
	return p
}

func validMarker(m string) bool {
	if len(m) < 4 || len(m) > 512 || !utf8.ValidString(m) ||
		strings.TrimSpace(m) == "" {
		return false
	}
	distinct := map[rune]bool{}
	for _, r := range m {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return false
		}
		distinct[r] = true
	}
	// Entropy is judged on the folded form: trailing
	// dots, zero-width splits and fullwidth spellings do
	// not add strength.
	folded := fold(m)
	return len(distinct) >= 3 && len([]rune(folded)) >= 4
}

// encodedMarkerForms are the base64/hex/base32
// renderings of a marker: a path carrying one carries
// the private value exactly as the plain spelling does
// (lane D 2027-01-01; fp-triage already searches these
// forms for marker proof).
func encodedMarkerForms(m string) []string {
	raw := []byte(m)
	b32 := base32.StdEncoding.EncodeToString(raw)
	b32Hex := base32.HexEncoding.EncodeToString(raw)
	hexForm := hex.EncodeToString(raw)
	return []string{
		base64.StdEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		hexForm, strings.ToUpper(hexForm),
		b32,
		base32.StdEncoding.WithPadding(base32.NoPadding).
			EncodeToString(raw),
		strings.ToLower(b32),
		b32Hex,
		base32.HexEncoding.WithPadding(base32.NoPadding).
			EncodeToString(raw),
		strings.ToLower(b32Hex),
	}
}

// containsMarker matches on the folded form so case,
// fullwidth, ligature, whitespace and zero-width
// spellings of a marker are still recognised, and on
// the encoded renderings above.
func containsMarker(s string, markers []string) bool {
	folded := foldMarkerText(s)
	for _, m := range markers {
		fm := foldMarkerText(m)
		if fm != "" && strings.Contains(folded, fm) {
			return true
		}
		for _, form := range encodedMarkerForms(m) {
			if strings.Contains(s, form) {
				return true
			}
		}
	}
	return false
}

// validJSONPath accepts a strict segment grammar:
// $ then (.key | [index] | [*])* segments, plus a
// trailing .* segment on ignore rules. Anything else
// ($.a.*.b, $.a*, $.a[0]b, $.a[01]) is refused rather
// than silently never matching. Keys containing '.',
// '[', ']', '*' or quotes cannot be declared; marker
// checks still cover such leaves.
func validJSONPath(p string, allowWildcard bool) bool {
	if len(p) == 0 || len(p) > 512 || !utf8.ValidString(p) || p[0] != '$' {
		return false
	}
	rest := p[1:]
	for len(rest) > 0 {
		switch rest[0] {
		case '.':
			rest = rest[1:]
			end := strings.IndexAny(rest, ".[")
			seg := rest
			if end >= 0 {
				seg = rest[:end]
			}
			if seg == "" {
				return false
			}
			if seg == "*" {
				// Only as the final segment of a rule.
				return allowWildcard && end < 0
			}
			for _, r := range seg {
				if invisibleRune(r) || r == ']' || r == '*' ||
					r == '"' || r == '\\' || r == '\'' {
					return false
				}
			}
			if end < 0 {
				return true
			}
			rest = rest[end:]
		case '[':
			end := strings.IndexByte(rest, ']')
			if end < 0 {
				return false
			}
			inner := rest[1:end]
			if inner == "*" {
				if !allowWildcard {
					return false
				}
			} else {
				if inner == "" || len(inner) > 10 ||
					(len(inner) > 1 && inner[0] == '0') {
					return false
				}
				for _, c := range inner {
					if c < '0' || c > '9' {
						return false
					}
				}
			}
			rest = rest[end+1:]
		default:
			return false
		}
	}
	return true
}

// hasPathPrefix reports whether path equals base or is
// a descendant of it ($.a covers $.a, $.a.b, $.a[0] but
// not $.ab). No string concatenation: this is the hot
// loop when many rules meet many leaves.
func hasPathPrefix(path, base string) bool {
	if path == base {
		return true
	}
	return len(path) > len(base) && strings.HasPrefix(path, base) &&
		(path[len(base)] == '.' || path[len(base)] == '[')
}

// ruleMatches reports whether an ignore rule covers a
// concrete leaf path: exact, trailing .* (subtree),
// [*] array wildcard, or a parent path (subtree).
func ruleMatches(rule, path string) bool {
	if rule == "$" || rule == "$.*" || rule == "$[*]" {
		return true
	}
	if strings.HasSuffix(rule, ".*") {
		base := strings.TrimSuffix(rule, ".*")
		if strings.Contains(base, "[*]") {
			// e.g. $.items[*].* or $.items[*].b.*:
			// the wildcard matcher already allows
			// descendants of the base.
			return wildcardRuleMatches(base, path)
		}
		return hasPathPrefix(path, base)
	}
	if strings.Contains(rule, "[*]") {
		return wildcardRuleMatches(rule, path)
	}
	return hasPathPrefix(path, rule)
}

// compileRule returns a matcher for one rule with any
// [*] split done once, for rules x leaves loops.
func compileRule(rule string) func(string) bool {
	if rule == "$" || rule == "$.*" || rule == "$[*]" {
		return func(string) bool { return true }
	}
	base := rule
	if strings.HasSuffix(rule, ".*") {
		base = strings.TrimSuffix(rule, ".*")
	}
	if strings.Contains(base, "[*]") {
		parts := strings.Split(base, "[*]")
		return func(path string) bool {
			return wildcardPartsMatch(parts, path)
		}
	}
	return func(path string) bool { return hasPathPrefix(path, base) }
}

func wildcardRuleMatches(rule, path string) bool {
	return wildcardPartsMatch(strings.Split(rule, "[*]"), path)
}

// wildcardPartsMatch matches pre-split [*] rule parts
// against a concrete path, allowing the rule to name
// an ancestor of the leaf (subtree).
func wildcardPartsMatch(parts []string, path string) bool {
	rest := path
	for i, part := range parts {
		if i == 0 {
			if len(rest) <= len(part) ||
				!strings.HasPrefix(rest, part) ||
				rest[len(part)] != '[' {
				return false
			}
			rest = rest[len(part):]
			continue
		}
		// rest starts with [digits] then part.
		if !strings.HasPrefix(rest, "[") {
			return false
		}
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return false
		}
		rest = rest[end+1:]
		if part == "" {
			continue
		}
		if hasPathPrefix(rest, part) {
			rest = rest[len(part):]
			continue
		}
		return false
	}
	return true
}

func isBroadRule(rule string) bool {
	return rule == "$" || rule == "$.*" || rule == "$[*]"
}

// pathRelated: a equals b, or one is an ancestor of the
// other (stripping a parent strips the private child,
// and declaring a parent private protects its leaves).
func pathRelated(a, b string) bool {
	return hasPathPrefix(a, b) || hasPathPrefix(b, a)
}

// ancestorPrefixes returns the proper ancestor paths of
// p ($.a[0].b -> $, $.a, $.a[0]).
func ancestorPrefixes(p string) []string {
	var out []string
	for i := 1; i < len(p); i++ {
		if p[i] == '.' || p[i] == '[' {
			out = append(out, p[:i])
		}
	}
	return out
}

var volatileTokens = map[string]bool{
	"csrf": true, "xsrf": true, "nonce": true, "timestamp": true,
	"requestid": true, "traceid": true, "spanid": true,
	"correlationid": true, "etag": true, "generatedat": true,
	"servertime": true, "requesttime": true, "elapsed": true,
	"durationms": true, "cachebuster": true, "antiforgery": true,
	"verificationtoken": true, "formtoken": true, "sessionid": false,
	"csrftoken": true, "xsrftoken": true, "antiforgerytoken": true,
	"expiresat": true, "issuedat": true,
}

// segmentTokens tokenises the last path segment on
// camelCase / snake_case / kebab boundaries, lowercased.
func segmentTokens(path string) []string {
	seg := lastSegment(path)
	if seg == "" || seg == "$" {
		return nil
	}
	var tokens []string
	var cur strings.Builder
	prevLower := false
	for _, r := range seg {
		if r == '_' || r == '-' {
			if cur.Len() > 0 {
				tokens = append(tokens, strings.ToLower(cur.String()))
				cur.Reset()
			}
			prevLower = false
			continue
		}
		if unicode.IsUpper(r) && prevLower && cur.Len() > 0 {
			tokens = append(tokens, strings.ToLower(cur.String()))
			cur.Reset()
		}
		cur.WriteRune(r)
		prevLower = unicode.IsLower(r) || unicode.IsDigit(r)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, strings.ToLower(cur.String()))
	}
	return tokens
}

// knownVolatileName tokenises the last path segment
// (camelCase / snake_case / kebab) and checks the joined
// and per-token forms against the volatile set. Whole
// tokens only: "author" and "shipping" stay clean, and
// a private-sounding segment is never volatile by name.
func knownVolatileName(path string) bool {
	tokens := segmentTokens(path)
	if len(tokens) == 0 {
		return false
	}
	joined := strings.Join(tokens, "")
	if v, ok := volatileTokens[joined]; ok && v {
		return true
	}
	for _, t := range tokens {
		if v, ok := volatileTokens[t]; ok && v {
			return true
		}
	}
	// Adjacent pairs: x-request-id, x-correlation-id.
	for i := 0; i+1 < len(tokens); i++ {
		if v, ok := volatileTokens[tokens[i]+tokens[i+1]]; ok && v {
			return true
		}
	}
	// created_at/updated_at style: a time-ish suffix on a
	// non-private stem is volatile by convention.
	if len(tokens) >= 2 && tokens[len(tokens)-1] == "at" {
		switch tokens[len(tokens)-2] {
		case "created", "updated", "generated", "fetched", "served", "rendered", "expires", "issued":
			return true
		}
	}
	return false
}

// lastSegment returns the final key segment of a leaf
// path (array indices stripped).
func lastSegment(path string) string {
	seg := path
	if i := strings.LastIndex(seg, "."); i >= 0 {
		seg = seg[i+1:]
	}
	if i := strings.Index(seg, "["); i >= 0 {
		seg = seg[:i]
	}
	return seg
}

// privateSounding judges only the last segment: an
// ancestor named $.order or $.account does not make
// $.order.requestId private, and the generic word
// "token" does not block classic volatile names
// (csrfToken, formToken, verificationToken) — while
// accessToken/sessionId/secretNonce stay private.
func privateSounding(path string) bool {
	low := strings.ToLower(lastSegment(path))
	for _, w := range []string{"password", "secret", "email",
		"phone", "address", "note", "balance", "salary", "ssn",
		"private", "owner", "account", "invoice", "order",
		"session", "cookie", "credential", "apikey", "passport",
		"iban", "cvv"} {
		if strings.Contains(low, w) {
			return true
		}
	}
	// Short credential stems are whole tokens only, so
	// "shipping" (pin) and "author" (auth) stay clean
	// while otpTimestamp / pinExpiresAt / authTimestamp /
	// bearerExpiresAt are not volatile-by-name: a
	// credential's expiry differing across identities
	// was explained safe (wave3 lane A). Substring
	// pre-check keeps tokenisation off the hot path
	// for ordinary field names.
	stemPresent := false
	for _, stem := range []string{"otp", "pin", "auth",
		"bearer", "mfa", "pwd"} {
		if strings.Contains(low, stem) {
			stemPresent = true
			break
		}
	}
	if stemPresent {
		for _, t := range segmentTokens(path) {
			switch t {
			case "otp", "totp", "pin", "pincode", "auth", "oauth",
				"bearer", "mfa", "pwd", "passwd":
				return true
			}
		}
	}
	if strings.Contains(low, "token") {
		for _, ok := range []string{"csrf", "xsrf", "antiforgery",
			"verification", "form"} {
			if strings.Contains(low, ok) {
				return false
			}
		}
		return true
	}
	return false
}

// commonIdentityWord reports whether a label is generic
// role/level/state vocabulary rather than a distinctive
// identity name, so a value equal to it is not identity
// echo evidence.
func commonIdentityWord(label string) bool {
	switch fold(label) {
	case "admin", "administrator", "user", "owner", "viewer",
		"editor", "member", "guest", "public", "private",
		"moderator", "superadmin", "root", "system", "anonymous",
		"readonly", "read", "write", "full", "basic", "standard",
		"premium", "free", "pro", "active", "inactive", "enabled",
		"disabled", "true", "false", "yes", "no", "none", "null",
		"customer", "client", "staff", "support", "manager",
		"operator", "auditor", "analyst", "developer", "tester":
		return true
	}
	return false
}

// identitySoundingPath reports whether the last segment
// names an identity field, where a numeric label echo
// is meaningful.
func identitySoundingPath(path string) bool {
	for _, t := range segmentTokens(path) {
		switch t {
		case "id", "owner", "user", "account", "identity",
			"viewer", "member", "customer", "author",
			"assignee", "creator", "holder", "name",
			"email", "profile", "actor", "principal",
			"subject", "tenant", "org", "organization":
			return true
		}
	}
	// Joined spellings only: a bare "id" suffix would
	// also claim $.valid / $.grid / $.paid.
	low := strings.ToLower(lastSegment(path))
	switch low {
	case "userid", "accountid", "ownerid", "memberid",
		"customerid", "tenantid", "identityid":
		return true
	}
	return false
}

// flatten walks decoded JSON into leaf path -> canonical
// value. Containers with no leaves ({} / []) are leaves
// themselves so presence changes are visible. A leaf
// path collision refuses the body: a dotted key
// {"a.b":"redacted"} and a nested {"a":{"b":marker}}
// flatten to the same $.a.b, and silently overwriting
// one with the other erased the private leaf and
// rated the case safe (wave3 lane A). Ambiguous
// bodies are inconclusive, never clean.
func flatten(v any, path string, out map[string]string, depth int) bool {
	if depth > 64 || len(out) > maxLeaves {
		return false
	}
	setLeaf := func(value string) bool {
		if _, exists := out[path]; exists {
			return false
		}
		out[path] = value
		return true
	}
	switch t := v.(type) {
	case map[string]any:
		if len(t) == 0 {
			return setLeaf("{}")
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !flatten(t[k], path+"."+k, out, depth+1) {
				return false
			}
		}
		return true
	case []any:
		if len(t) == 0 {
			return setLeaf("[]")
		}
		for i, e := range t {
			if !flatten(e, path+"["+strconv.Itoa(i)+"]", out, depth+1) {
				return false
			}
		}
		return true
	case string:
		return setLeaf("s:" + t)
	case json.Number:
		return setLeaf("n:" + t.String())
	case bool:
		if t {
			return setLeaf("b:true")
		}
		return setLeaf("b:false")
	case nil:
		return setLeaf("null")
	default:
		return false
	}
}

// rejectLoneSurrogates scans raw JSON text for \u
// escapes that are unpaired surrogates. Go's decoder
// silently replaces them with U+FFFD, which would
// merge distinct keys/values; refuse instead. Valid
// surrogate pairs and literal U+FFFD pass.
func rejectLoneSurrogates(raw []byte) error {
	hexVal := func(b []byte) (int, bool) {
		if len(b) != 4 {
			return 0, false
		}
		v := 0
		for _, c := range b {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v += int(c - '0')
			case c >= 'a' && c <= 'f':
				v += int(c-'a') + 10
			case c >= 'A' && c <= 'F':
				v += int(c-'A') + 10
			default:
				return 0, false
			}
		}
		return v, true
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '"' {
			continue
		}
		// Inside a JSON string.
		i++
		for i < len(raw) && raw[i] != '"' {
			if raw[i] != '\\' {
				i++
				continue
			}
			if i+1 >= len(raw) {
				return fmt.Errorf("normaudit: truncated escape")
			}
			if raw[i+1] != 'u' {
				i += 2
				continue
			}
			if i+6 > len(raw) {
				return fmt.Errorf("normaudit: truncated unicode escape")
			}
			v, ok := hexVal(raw[i+2 : i+6])
			if !ok {
				return fmt.Errorf("normaudit: invalid unicode escape")
			}
			switch {
			case v >= 0xd800 && v <= 0xdbff:
				// High surrogate: needs \uDC00-\uDFFF next.
				if i+12 > len(raw) || raw[i+6] != '\\' || raw[i+7] != 'u' {
					return fmt.Errorf("normaudit: lone surrogate refused")
				}
				lo, ok := hexVal(raw[i+8 : i+12])
				if !ok || lo < 0xdc00 || lo > 0xdfff {
					return fmt.Errorf("normaudit: lone surrogate refused")
				}
				i += 12
			case v >= 0xdc00 && v <= 0xdfff:
				return fmt.Errorf("normaudit: lone surrogate refused")
			default:
				i += 6
			}
		}
	}
	return nil
}

// parseBody strictly decodes one JSON body: duplicate
// keys at any level refuse (parser-ambiguous), numbers
// keep their literal form.
func parseBody(body string) (map[string]string, bool) {
	if rejectLoneSurrogates([]byte(body)) != nil {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	v, ok := decodeValue(dec, 0)
	if !ok {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	out := map[string]string{}
	if !flatten(v, "$", out, 0) {
		return nil, false
	}
	return out, true
}

func decodeValue(dec *json.Decoder, depth int) (any, bool) {
	if depth > 64 {
		return nil, false
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			m := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, false
				}
				k, ok := kt.(string)
				if !ok {
					return nil, false
				}
				if _, dup := m[k]; dup {
					return nil, false
				}
				val, ok := decodeValue(dec, depth+1)
				if !ok {
					return nil, false
				}
				m[k] = val
			}
			if _, err := dec.Token(); err != nil {
				return nil, false
			}
			return m, true
		case '[':
			var arr []any
			for dec.More() {
				val, ok := decodeValue(dec, depth+1)
				if !ok {
					return nil, false
				}
				arr = append(arr, val)
			}
			if _, err := dec.Token(); err != nil {
				return nil, false
			}
			if arr == nil {
				arr = []any{}
			}
			return arr, true
		}
		return nil, false
	default:
		return tok, true
	}
}

func validateResponse(name string, r Response) error {
	if r.Status < 100 || r.Status > 599 {
		return fmt.Errorf("normaudit: %s status out of range", name)
	}
	if len(r.Body) > maxBody || !utf8.ValidString(r.Body) {
		return fmt.Errorf("normaudit: %s body too large or not UTF-8", name)
	}
	return nil
}

func pct(num, den int) float64 {
	if den == 0 {
		return 100
	}
	v := math.Round(float64(num)*10000/float64(den)) / 100
	if num < den && v >= 100 {
		// One differing leaf in >20000 rounds to
		// 100.00, which both misleads triage and made
		// ParseReport refuse Build's own report
		// (unexplained > 0 beside similarity 100).
		// Anything short of identical caps at 99.99.
		return 99.99
	}
	return v
}

// reportPath makes a leaf path safe to publish: a path
// carrying a private marker (e.g. the marker used as a
// JSON key), control/bidi characters, an over-long key,
// or a shape outside the declared-path grammar is
// replaced by a deterministic hash form. Ordinary paths
// pass through verbatim.
func reportPath(p string, markers []string) string {
	if len(p) <= 512 && validJSONPath(p, true) &&
		!containsMarker(p, markers) {
		return p
	}
	sum := sha256.Sum256([]byte(p))
	return fmt.Sprintf("$.redacted-%x", sum[:4])
}

func Build(in Input, opts Options) (Report, error) {
	if len(in.Cases) == 0 || len(in.Cases) > MaxCases {
		return Report{}, fmt.Errorf("normaudit: cases must be 1..%d", MaxCases)
	}
	if opts.MaxSet && opts.MaxDangerous < 0 {
		return Report{}, fmt.Errorf("normaudit: max dangerous negative")
	}
	rep := Report{SchemaVersion: 1, Notice: Notice, Total: len(in.Cases),
		Rows: []Row{}, Gate: Gate{Reasons: []string{}}}
	seenID := map[string]bool{}
	for i, c := range in.Cases {
		method := strings.ToUpper(strings.TrimSpace(c.Method))
		if !cleanLabel(c.ID) || !cleanLabel(c.Owner) || !cleanLabel(c.Attacker) ||
			!cleanLabel(c.Path) || !validReqPath(c.Path) || seenID[fold(c.ID)] {
			return Report{}, fmt.Errorf("normaudit: case %d has invalid or duplicate id/labels", i)
		}
		seenID[fold(c.ID)] = true
		if fold(c.Owner) == fold(c.Attacker) {
			return Report{}, fmt.Errorf("normaudit: case %d owner and attacker are the same identity", i)
		}
		switch method {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
			"LINK", "UNLINK", "PURGE", "QUERY":
		default:
			return Report{}, fmt.Errorf("normaudit: case %d method not allowed", i)
		}
		if len(c.PrivatePaths) > maxPaths || len(c.IgnorePaths) > maxPaths ||
			len(c.PrivateMarkers) > 64 {
			return Report{}, fmt.Errorf("normaudit: case %d too many paths/markers", i)
		}
		if len(c.PrivatePaths) == 0 && len(c.PrivateMarkers) == 0 {
			return Report{}, fmt.Errorf("normaudit: case %d needs private_paths or private_markers to audit against", i)
		}
		for _, m := range c.PrivateMarkers {
			if !validMarker(m) {
				return Report{}, fmt.Errorf("normaudit: case %d marker invalid", i)
			}
		}
		for _, p := range c.PrivatePaths {
			if !validJSONPath(p, false) {
				return Report{}, fmt.Errorf("normaudit: case %d private path invalid", i)
			}
		}
		for _, p := range c.IgnorePaths {
			if !validJSONPath(p, true) {
				return Report{}, fmt.Errorf("normaudit: case %d ignore path invalid", i)
			}
		}
		for _, label := range append([]string{c.ID, c.Path, c.Owner, c.Attacker},
			append(append([]string{}, c.PrivatePaths...), c.IgnorePaths...)...) {
			if containsMarker(label, c.PrivateMarkers) {
				return Report{}, fmt.Errorf("normaudit: case %d private marker appears in id/path/labels", i)
			}
		}
		repeats := append([]Response{}, c.OwnerRepeats...)
		if c.OwnerRepeat != nil {
			repeats = append([]Response{*c.OwnerRepeat}, repeats...)
		}
		if len(repeats) > maxRepeats {
			return Report{}, fmt.Errorf("normaudit: case %d too many owner repeats", i)
		}
		if err := validateResponse("owner", c.OwnerResponse); err != nil {
			return Report{}, err
		}
		if err := validateResponse("attacker", c.AttackerResp); err != nil {
			return Report{}, err
		}
		for _, r := range repeats {
			if err := validateResponse("owner_repeat", r); err != nil {
				return Report{}, err
			}
		}
		for name, r := range map[string]*Response{
			"attacker_own": c.AttackerOwn, "unauthenticated": c.Unauthenticated} {
			if r != nil {
				if err := validateResponse(name, *r); err != nil {
					return Report{}, err
				}
			}
		}

		row := Row{Index: i, ID: c.ID, Method: method, Path: scrubPath(c.Path),
			Owner: c.Owner, Attacker: c.Attacker, Repeats: len(repeats),
			DangerousPaths: []string{}, RiskyPaths: []string{},
			StaleIgnoreRules: []string{}, PrivatePathsCheckd: len(c.PrivatePaths)}

		ownerLeaves, okOwner := parseBody(c.OwnerResponse.Body)
		atkLeaves, okAtk := parseBody(c.AttackerResp.Body)
		if !okOwner || !okAtk {
			// A rule that strips a declared private
			// path (or everything) is dangerous on
			// its face, parseable bodies or not.
			dangerous := map[string]bool{}
			for _, rule := range c.IgnorePaths {
				if isBroadRule(rule) {
					dangerous[rule] = true
					continue
				}
				for _, pp := range c.PrivatePaths {
					if ruleMatches(rule, pp) || pathRelated(rule, pp) ||
						ruleMatches(fold(rule), fold(pp)) ||
						pathRelated(fold(rule), fold(pp)) {
						dangerous[pp] = true
					}
				}
			}
			if len(dangerous) > 0 {
				seen := map[string]bool{}
				for p := range dangerous {
					rp := reportPath(p, c.PrivateMarkers)
					if !seen[rp] {
						seen[rp] = true
						row.DangerousPaths = append(row.DangerousPaths, rp)
					}
				}
				sort.Strings(row.DangerousPaths)
				row.Verdict = "dangerous_normalisation"
				row.Reason = verdictReason[row.Verdict]
				rep.Dangerous++
			} else {
				row.Verdict = "inconclusive"
				row.Reason = verdictReason[row.Verdict]
				rep.Inconclusive++
			}
			rep.Rows = append(rep.Rows, row)
			continue
		}
		// A repeat is comparable evidence only when it
		// is strict JSON with the owner's status: a 500
		// error page differing from a 200 proves nothing
		// about volatility. Unusable repeats are risky,
		// never silently counted or dropped.
		var repeatLeaves []map[string]string
		repeatBad := false
		for _, r := range repeats {
			lv, ok := parseBody(r.Body)
			if !ok || r.Status != c.OwnerResponse.Status {
				repeatBad = true
				continue
			}
			repeatLeaves = append(repeatLeaves, lv)
		}
		var ownLeaves map[string]string
		ownBad := false
		if c.AttackerOwn != nil {
			if lv, ok := parseBody(c.AttackerOwn.Body); ok {
				ownLeaves = lv
			} else {
				ownBad = true
			}
			// An own-object record at a different status
			// than the attacker response is not comparable
			// evidence: a 403/500 error body whose
			// "redacted" leaf matched the attacker leaf
			// explained the difference as identity echo
			// (wave3 lane A). Unusable, hence risky,
			// like a status-mismatched owner repeat.
			if c.AttackerOwn.Status != c.AttackerResp.Status {
				ownBad = true
			}
		}
		var unauthLeaves map[string]string
		unauthBad := false
		if c.Unauthenticated != nil {
			if lv, ok := parseBody(c.Unauthenticated.Body); ok {
				unauthLeaves = lv
			} else {
				unauthBad = true
			}
		}

		// Union of leaf paths (owner + attacker).
		union := map[string]bool{}
		for p := range ownerLeaves {
			union[p] = true
		}
		for p := range atkLeaves {
			union[p] = true
		}
		paths := make([]string, 0, len(union))
		for p := range union {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		row.LeafPaths = len(paths)

		// Learned volatile: differs across owner repeats.
		learned := map[string]bool{}
		for _, p := range paths {
			base, hasBase := ownerLeaves[p]
			for _, rl := range repeatLeaves {
				v, has := rl[p]
				if has != hasBase || v != base {
					learned[p] = true
					break
				}
			}
		}
		// Also learn paths only present in repeats.
		for _, rl := range repeatLeaves {
			for p := range rl {
				if _, inOwner := ownerLeaves[p]; !inOwner {
					if _, inAtk := atkLeaves[p]; !inAtk {
						continue
					}
					learned[p] = true
				}
			}
		}

		// Marker-bearing in ANY record counts: a marker
		// copied to an attacker-only field, or present
		// only in a repeat/own/unauthenticated record,
		// is still private data normalisation must not
		// strip. Precomputed once with folded markers.
		foldedMarkers := make([]string, 0, len(c.PrivateMarkers))
		var encodedMarkers []string
		for _, m := range c.PrivateMarkers {
			if fm := foldMarkerText(m); fm != "" {
				foldedMarkers = append(foldedMarkers, fm)
			}
			encodedMarkers = append(encodedMarkers,
				encodedMarkerForms(m)...)
		}
		markerPaths := map[string]bool{}
		if len(foldedMarkers) > 0 {
			for _, leaves := range append(
				[]map[string]string{ownerLeaves, atkLeaves,
					ownLeaves, unauthLeaves}, repeatLeaves...) {
				for p, v := range leaves {
					if markerPaths[p] {
						continue
					}
					fv := foldMarkerText(v)
					for _, fm := range foldedMarkers {
						if strings.Contains(fv, fm) {
							markerPaths[p] = true
							break
						}
					}
					if !markerPaths[p] {
						for _, form := range encodedMarkers {
							if strings.Contains(v, form) {
								markerPaths[p] = true
								break
							}
						}
					}
				}
			}
		}
		privateSet := map[string]bool{}
		privateAncestors := map[string]bool{}
		// Folded spellings of the declared paths: a leaf
		// keyed "NOTE", fullwidth or with a homoglyph is
		// the declared private field respelled, and a
		// rule stripping it is dangerous, not merely
		// risky (wave3 lane A). Exact matching above
		// stays primary; folding only widens the
		// dangerous direction.
		foldedPrivateSet := map[string]bool{}
		foldedPrivateAncestors := map[string]bool{}
		for _, pp := range c.PrivatePaths {
			privateSet[pp] = true
			for _, anc := range ancestorPrefixes(pp) {
				privateAncestors[anc] = true
			}
			fp := fold(pp)
			foldedPrivateSet[fp] = true
			for _, anc := range ancestorPrefixes(fp) {
				foldedPrivateAncestors[anc] = true
			}
		}
		isPrivate := func(p string) bool {
			if markerPaths[p] || privateSet[p] || privateAncestors[p] {
				return true
			}
			for _, anc := range ancestorPrefixes(p) {
				if privateSet[anc] {
					return true
				}
			}
			if len(foldedPrivateSet) == 0 {
				return false
			}
			fp := fold(p)
			if foldedPrivateSet[fp] || foldedPrivateAncestors[fp] {
				return true
			}
			for _, anc := range ancestorPrefixes(fp) {
				if foldedPrivateSet[anc] {
					return true
				}
			}
			return false
		}
		ignoredBy := func(p string) (string, bool) {
			for _, rule := range c.IgnorePaths {
				if ruleMatches(rule, p) {
					return rule, true
				}
			}
			return "", false
		}
		identityEcho := func(p string) bool {
			ov, hasO := ownerLeaves[p]
			av, hasA := atkLeaves[p]
			if !hasO || !hasA || ov == av {
				return false
			}
			// Value literally echoes each identity label.
			// Common role/level words are not distinctive
			// identity evidence: owner "admin" vs attacker
			// "user" on $.role (or "owner"/"viewer" on
			// $.accessLevel) is a privilege difference
			// wearing identity labels, and explaining it
			// as echo hides exactly that diff (wave3
			// lane A).
			if ov == "s:"+c.Owner && av == "s:"+c.Attacker &&
				!commonIdentityWord(c.Owner) &&
				!commonIdentityWord(c.Attacker) {
				return true
			}
			// Numeric identity labels echo as numbers
			// (ownerId 101 vs 202) — on an identity-
			// sounding path only. The same numbers on
			// $.quantity/$.count/$.version are ordinary
			// data that happens to equal the labels.
			if ov == "n:"+c.Owner && av == "n:"+c.Attacker &&
				identitySoundingPath(p) {
				return true
			}
			// Attacker value equals attacker's own-object
			// value at the same path while owner's differs:
			// per-identity scoping echo, not owner data.
			if ownLeaves != nil && !ownBad {
				if ownV, ok := ownLeaves[p]; ok && ownV == av && ownV != ov {
					return true
				}
			}
			return false
		}

		// Ignored leaves and stale rules in one pass.
		ignoredLeaf := map[string]bool{}
		seenRule := map[string]bool{}
		for _, rule := range c.IgnorePaths {
			if seenRule[rule] {
				continue
			}
			seenRule[rule] = true
			matched := false
			match := compileRule(rule)
			for _, p := range paths {
				if match(p) {
					matched = true
					ignoredLeaf[p] = true
				}
			}
			if !matched {
				row.StaleIgnoreRules = append(row.StaleIgnoreRules, rule)
			}
		}
		sort.Strings(row.StaleIgnoreRules)

		equalBefore, equalAfter, afterDen := 0, 0, 0
		dangerous := map[string]bool{}
		risky := map[string]bool{}
		// Broad ignore rules are dangerous on their face
		// when any private path/marker exists to erase.
		for _, rule := range c.IgnorePaths {
			if isBroadRule(rule) {
				dangerous[rule] = true
			}
		}
		for _, p := range paths {
			ov, hasO := ownerLeaves[p]
			av, hasA := atkLeaves[p]
			same := hasO && hasA && ov == av
			if same {
				equalBefore++
			}
			priv := isPrivate(p)
			ignored := ignoredLeaf[p]
			learn := learned[p]
			known := knownVolatileName(p) && !privateSounding(p)
			echo := identityEcho(p)
			stripped := ignored || learn || known || echo
			if priv && stripped {
				// Normalisation would erase private data:
				// the exact false-negative this audit exists
				// to catch, whether or not this attacker
				// record happened to carry it.
				dangerous[p] = true
			}
			if same {
				// Stripping a same-valued private-
				// sounding field (ignored/learned
				// balance, sessionId) is risky even
				// though these records agree: the rule
				// would hide a future leak there.
				// A learned-volatile field carrying the
				// identical distinctive value for both
				// identities is also risky: owner repeats
				// prove it rotates (csrfToken), yet the
				// attacker record holds the owner's exact
				// value — shared/leaked token shape that
				// normalisation would strip unseen.
				riskySame := !priv && ((ignored || learn) &&
					privateSounding(p) ||
					(learn && len(ov) >= 10))
				if riskySame {
					risky[p] = true
				}
				// Safely stripped paths leave the
				// similarity denominator; dangerously
				// or riskily stripped paths stay in
				// it, so similarity-after can never
				// read 100% by erasing the field.
				if !stripped || priv || riskySame {
					equalAfter++
					afterDen++
				}
				continue
			}
			row.DifferingPaths++
			if learn {
				row.LearnedVolatile++
			}
			if known {
				row.KnownVolatile++
			}
			if echo {
				row.IdentityEcho++
			}
			if ignored {
				row.Ignored++
			}
			switch {
			case priv && stripped:
				// Counted dangerous above; not explained.
				row.Unexplained++
			case ignored && !learn && !known && !echo:
				// Operator rule alone strips a differing,
				// non-private path with no variance/name/
				// echo evidence: it could hide a real diff.
				risky[p] = true
				row.Unexplained++
			case learn && len(repeatLeaves) < 2 && !known && !echo:
				// One repeat is provisional variance: a
				// private value that changed once (rotated
				// note, new balance) looks volatile. An
				// operator ignore rule adds no evidence.
				risky[p] = true
				row.Unexplained++
			case learn && privateSounding(p) && !echo:
				// Learned variance on a private-sounding
				// field (balance, sessionId, salary) that
				// was not declared: stripping it could
				// hide exactly the leak class audited.
				risky[p] = true
				row.Unexplained++
			case stripped:
				row.ExplainedSafe++
			default:
				row.Unexplained++
			}
			unsafeStrip := (priv && stripped) ||
				(ignored && !learn && !known && !echo) ||
				(learn && len(repeatLeaves) < 2 && !known && !echo) ||
				(learn && privateSounding(p) && !echo)
			if !stripped || unsafeStrip {
				afterDen++
				// Differing and kept (or unsafely
				// stripped): not equal after.
			}
		}
		// Private paths absent from both bodies cannot be
		// checked; say so via risky if a rule covers them.
		leafSet := map[string]bool{}
		leafAncestors := map[string]bool{}
		for _, p := range paths {
			leafSet[p] = true
			for _, anc := range ancestorPrefixes(p) {
				leafAncestors[anc] = true
			}
		}
		for _, pp := range c.PrivatePaths {
			present := leafSet[pp] || leafAncestors[pp]
			if !present {
				for _, anc := range ancestorPrefixes(pp) {
					if leafSet[anc] {
						present = true
						break
					}
				}
			}
			if !present {
				if _, ignored := ignoredBy(pp); ignored {
					dangerous[pp] = true
				} else {
					risky[pp] = true
				}
			}
		}
		if c.OwnerResponse.Status < 200 || c.OwnerResponse.Status >= 300 {
			// The owner baseline itself did not succeed:
			// its body is an error/redirect envelope, not
			// the private object, so a diff explained
			// against it proves nothing about the real
			// object (fp-triage treats a non-success
			// owner record the same way). Risky, never
			// safe; dangerous rules still outrank.
			risky["$.owner_response"] = true
		}
		if repeatBad {
			risky["$.owner_repeat"] = true
		}
		if ownBad {
			risky["$.attacker_own_response"] = true
		}
		if unauthBad {
			risky["$.unauthenticated_response"] = true
		}
		seenPath := map[string]bool{}
		for p := range dangerous {
			rp := reportPath(p, c.PrivateMarkers)
			if !seenPath[rp] {
				seenPath[rp] = true
				row.DangerousPaths = append(row.DangerousPaths, rp)
			}
		}
		seenPath = map[string]bool{}
		for p := range risky {
			if !dangerous[p] {
				rp := reportPath(p, c.PrivateMarkers)
				if !seenPath[rp] {
					seenPath[rp] = true
					row.RiskyPaths = append(row.RiskyPaths, rp)
				}
			}
		}
		sort.Strings(row.DangerousPaths)
		sort.Strings(row.RiskyPaths)
		row.SimilarityBefore = pct(equalBefore, len(paths))
		row.SimilarityAfter = pct(equalAfter, afterDen)

		switch {
		case len(row.DangerousPaths) > 0:
			row.Verdict = "dangerous_normalisation"
			row.Reason = verdictReason[row.Verdict]
			rep.Dangerous++
		case len(row.RiskyPaths) > 0:
			row.Verdict = "risky_normalisation"
			row.Reason = verdictReason[row.Verdict]
			rep.Risky++
		case row.Unexplained > 0:
			row.Verdict = "unexplained_difference"
			row.Reason = verdictReason[row.Verdict]
			rep.Unexplained++
		default:
			row.Verdict = "safe_normalisation"
			row.Reason = verdictReason[row.Verdict]
			rep.Safe++
		}
		rep.Rows = append(rep.Rows, row)
	}
	if opts.FailOnDangerous && rep.Dangerous > 0 {
		rep.Gate.Reasons = append(rep.Gate.Reasons, "dangerous_normalisation present")
	}
	if opts.FailOnRisky && rep.Risky > 0 {
		rep.Gate.Reasons = append(rep.Gate.Reasons, "risky_normalisation present")
	}
	if opts.FailOnUnexplained && rep.Unexplained > 0 {
		rep.Gate.Reasons = append(rep.Gate.Reasons, "unexplained_difference present")
	}
	if opts.MaxSet && rep.Dangerous > opts.MaxDangerous {
		rep.Gate.Reasons = append(rep.Gate.Reasons,
			fmt.Sprintf("dangerous_normalisation %d exceeds max %d", rep.Dangerous, opts.MaxDangerous))
	}
	sort.Strings(rep.Gate.Reasons)
	rep.Gate.Tripped = len(rep.Gate.Reasons) > 0
	return rep, nil
}

// --- strict parsing ---

var exactKeys = map[string]bool{
	"cases": true, "id": true, "method": true, "path": true,
	"owner": true, "attacker": true, "private_paths": true,
	"private_markers": true, "ignore_paths": true,
	"owner_response": true, "owner_repeat": true,
	"owner_repeats": true, "attacker_response": true,
	"attacker_own_response": true, "unauthenticated_response": true,
	"status": true, "body": true,
	"schema_version": true, "notice": true, "total_cases": true,
	"dangerous_normalisation": true, "risky_normalisation": true,
	"safe_normalisation": true, "unexplained_difference": true,
	"inconclusive": true, "rows": true, "gate": true,
	"tripped": true, "reasons": true, "index": true,
	"verdict": true, "leaf_paths": true, "differing_paths": true,
	"explained_safe": true, "unexplained": true,
	"learned_volatile": true, "known_volatile": true,
	"identity_echo": true, "ignored_paths": true,
	"similarity_before_percent": true,
	"similarity_after_percent":  true, "dangerous_paths": true,
	"risky_paths": true, "stale_ignore_rules": true,
	"private_paths_checked": true, "reason": true,
}

// rejectAmbiguous refuses duplicate/case-variant keys
// and JSON nulls, except null for the optional pointer
// response fields named in allowNullKeys. A null id,
// cases list or body would otherwise decode silently
// to a zero value.
func rejectAmbiguous(raw []byte, allowNullKeys map[string]bool) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return scanValue(dec, 0, allowNullKeys, false)
}

func scanValue(dec *json.Decoder, depth int,
	allowNullKeys map[string]bool, allowNull bool) error {
	if depth > 64 {
		return fmt.Errorf("normaudit: JSON too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil && !allowNull {
		return fmt.Errorf("normaudit: JSON null refused here")
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			k, _ := kt.(string)
			folded := fold(k)
			if seen[folded] {
				return fmt.Errorf("normaudit: duplicate or case-variant key refused")
			}
			seen[folded] = true
			if !exactKeys[k] && exactKeys[folded] {
				return fmt.Errorf("normaudit: JSON key not spelled exactly")
			}
			if err := scanValue(dec, depth+1, allowNullKeys,
				allowNullKeys[k]); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			if err := scanValue(dec, depth+1, allowNullKeys, false); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return fmt.Errorf("normaudit: unexpected delimiter")
}

func strictDecode(raw []byte, dst any,
	allowNullKeys map[string]bool) error {
	if len(raw) == 0 || len(raw) > maxBytes {
		return fmt.Errorf("normaudit: input empty or too large")
	}
	if !utf8.Valid(raw) {
		return fmt.Errorf("normaudit: input not UTF-8")
	}
	if err := rejectLoneSurrogates(raw); err != nil {
		return err
	}
	if err := rejectAmbiguous(raw, allowNullKeys); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("normaudit: invalid JSON shape")
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("normaudit: trailing data refused")
	}
	return nil
}

func ParseInput(raw []byte) (Input, error) {
	var in Input
	allowNull := map[string]bool{
		"owner_repeat": true, "attacker_own_response": true,
		"unauthenticated_response": true,
	}
	if err := strictDecode(raw, &in, allowNull); err != nil {
		return Input{}, err
	}
	return in, nil
}

// verdictReason is the one canonical reason Build
// emits per verdict; a report row pairing a verdict
// with another verdict's reason is forged.
var verdictReason = map[string]string{
	"dangerous_normalisation": "normalisation would strip declared private path(s) or marker-bearing path(s); a leak there would be normalised away (false negative)",
	"risky_normalisation":     "an ignore rule, provisional variance, private-sounding learned path, or unusable repeat/own/unauthenticated record strips or clouds differing path(s) with no corroborating evidence, or a private path was absent and unchecked; review before trusting the diff",
	"unexplained_difference":  "owner/attacker differences remain after safe normalisation; triage with fp-triage marker proof, similarity alone confirms nothing",
	"safe_normalisation":      "every differing path is explained by learned/known volatile or identity echo, and no private path is stripped in these records",
	"inconclusive":            "owner or attacker body is not strict JSON (or has duplicate keys); normalisation cannot be audited path-by-path, never clean",
}

// sortedUniquePaths checks a report path list is in
// Build's canonical form: non-nil, sorted, unique,
// each a valid declared-path shape.
func sortedUniquePaths(list []string, max int) bool {
	if list == nil || len(list) > max {
		return false
	}
	for i, p := range list {
		if !validJSONPath(p, true) {
			return false
		}
		if i > 0 && list[i-1] >= p {
			return false
		}
	}
	return true
}

func validGateReason(reason string, rep Report) bool {
	switch reason {
	case "dangerous_normalisation present":
		return rep.Dangerous > 0
	case "risky_normalisation present":
		return rep.Risky > 0
	case "unexplained_difference present":
		return rep.Unexplained > 0
	}
	var n, max int
	if _, err := fmt.Sscanf(reason, "dangerous_normalisation %d exceeds max %d", &n, &max); err != nil {
		return false
	}
	return reason == fmt.Sprintf("dangerous_normalisation %d exceeds max %d", n, max) &&
		n == rep.Dangerous && max >= 0 && n > max
}

func ParseReport(raw []byte) (Report, error) {
	var rep Report
	if err := strictDecode(raw, &rep, nil); err != nil {
		return Report{}, err
	}
	if rep.SchemaVersion != 1 || rep.Notice != Notice {
		return Report{}, fmt.Errorf("normaudit: report schema/notice mismatch")
	}
	if rep.Rows == nil || rep.Total != len(rep.Rows) ||
		rep.Total < 1 || rep.Total > MaxCases {
		return Report{}, fmt.Errorf("normaudit: report total mismatch")
	}
	counts := map[string]int{}
	seenID := map[string]bool{}
	for i, r := range rep.Rows {
		if r.Index != i || !verdicts[r.Verdict] || !cleanLabel(r.ID) ||
			!cleanLabel(r.Owner) || !cleanLabel(r.Attacker) ||
			!cleanLabel(r.Path) || !validReqPath(r.Path) ||
			strings.ContainsAny(r.Path, "?#") ||
			verdictReason[r.Verdict] != r.Reason ||
			fold(r.Owner) == fold(r.Attacker) || seenID[fold(r.ID)] {
			return Report{}, fmt.Errorf("normaudit: report row %d invalid", i)
		}
		seenID[fold(r.ID)] = true
		switch r.Method {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
			"LINK", "UNLINK", "PURGE", "QUERY":
		default:
			return Report{}, fmt.Errorf("normaudit: report row %d invalid", i)
		}
		if r.Repeats < 0 || r.Repeats > maxRepeats ||
			r.PrivatePathsCheckd < 0 || r.PrivatePathsCheckd > maxPaths ||
			!sortedUniquePaths(r.DangerousPaths, r.LeafPaths+2*maxPaths) ||
			!sortedUniquePaths(r.RiskyPaths, r.LeafPaths+maxPaths+2) ||
			!sortedUniquePaths(r.StaleIgnoreRules, maxPaths) {
			return Report{}, fmt.Errorf("normaudit: report row %d bounds mismatch", i)
		}
		// Arithmetic Build guarantees: differing splits
		// into explained+unexplained, mechanism counts
		// are per differing path, similarity-before is
		// determined by leaf/differing, and similarity-
		// after is 100 exactly when nothing is
		// unexplained (unsafe strips stay in its
		// denominator as not-equal).
		if r.DifferingPaths != r.ExplainedSafe+r.Unexplained ||
			r.DifferingPaths < 0 || r.ExplainedSafe < 0 ||
			r.Unexplained < 0 || r.LeafPaths < 0 ||
			r.DifferingPaths > r.LeafPaths ||
			r.LearnedVolatile < 0 || r.LearnedVolatile > r.DifferingPaths ||
			r.KnownVolatile < 0 || r.KnownVolatile > r.DifferingPaths ||
			r.IdentityEcho < 0 || r.IdentityEcho > r.DifferingPaths ||
			r.Ignored < 0 || r.Ignored > r.DifferingPaths ||
			r.LeafPaths > 2*(maxLeaves+1) ||
			r.ExplainedSafe > r.LearnedVolatile+r.KnownVolatile+
				r.IdentityEcho+r.Ignored ||
			r.SimilarityBefore < 0 || r.SimilarityBefore > 100 ||
			r.SimilarityAfter < 0 || r.SimilarityAfter > 100 ||
			math.Abs(math.Round(r.SimilarityAfter*100)-
				r.SimilarityAfter*100) > 1e-6 {
			return Report{}, fmt.Errorf("normaudit: report row %d arithmetic mismatch", i)
		}
		if r.LeafPaths == 0 {
			// Only inconclusive, or dangerous-on-its-face
			// (rule strips a private path, body not
			// JSON), with zero counts and similarities.
			if (r.Verdict != "inconclusive" &&
				r.Verdict != "dangerous_normalisation") ||
				r.DifferingPaths != 0 ||
				r.SimilarityBefore != 0 || r.SimilarityAfter != 0 ||
				len(r.RiskyPaths) > 0 || len(r.StaleIgnoreRules) > 0 ||
				(r.Verdict == "inconclusive" && len(r.DangerousPaths) > 0) ||
				(r.Verdict == "dangerous_normalisation" && len(r.DangerousPaths) == 0) {
				return Report{}, fmt.Errorf("normaudit: report row %d zero-leaf shape mismatch", i)
			}
		} else if r.SimilarityBefore != pct(r.LeafPaths-r.DifferingPaths, r.LeafPaths) ||
			(r.Unexplained == 0 && r.SimilarityAfter != 100) ||
			(r.Unexplained > 0 && r.SimilarityAfter >= 100) {
			return Report{}, fmt.Errorf("normaudit: report row %d similarity mismatch", i)
		}
		// Shapes Build cannot produce (wave3 lane A):
		// inconclusive is only the unparseable-body
		// verdict, which carries zero leaves; learned
		// volatility requires at least one owner
		// repeat; dangerous and risky lists are
		// disjoint; a broad ignore rule matches every
		// leaf, so it is never stale beside leaves.
		if r.Verdict == "inconclusive" && r.LeafPaths > 0 {
			return Report{}, fmt.Errorf("normaudit: report row %d inconclusive with leaves", i)
		}
		if r.LearnedVolatile > 0 && r.Repeats == 0 {
			return Report{}, fmt.Errorf("normaudit: report row %d learned volatile without repeats", i)
		}
		// Set lookup, not a nested loop: both lists can
		// carry ~leaf-count entries in a forged report,
		// and a quadratic overlap check is a parser DoS.
		if len(r.RiskyPaths) > 0 && len(r.DangerousPaths) > 0 {
			dangerousSet := make(map[string]bool, len(r.DangerousPaths))
			for _, q := range r.DangerousPaths {
				dangerousSet[q] = true
			}
			for _, p := range r.RiskyPaths {
				if dangerousSet[p] {
					return Report{}, fmt.Errorf("normaudit: report row %d path both dangerous and risky", i)
				}
			}
		}
		if r.LeafPaths > 0 {
			for _, rule := range r.StaleIgnoreRules {
				if isBroadRule(rule) {
					return Report{}, fmt.Errorf("normaudit: report row %d broad rule cannot be stale", i)
				}
			}
		}
		// Verdict/list consistency in both directions.
		switch r.Verdict {
		case "dangerous_normalisation":
			if len(r.DangerousPaths) == 0 {
				return Report{}, fmt.Errorf("normaudit: report row %d dangerous without paths", i)
			}
		case "risky_normalisation":
			if len(r.DangerousPaths) > 0 || len(r.RiskyPaths) == 0 {
				return Report{}, fmt.Errorf("normaudit: report row %d risky shape mismatch", i)
			}
		case "safe_normalisation":
			if len(r.DangerousPaths) > 0 || len(r.RiskyPaths) > 0 ||
				r.Unexplained != 0 {
				return Report{}, fmt.Errorf("normaudit: report row %d safe shape mismatch", i)
			}
		case "unexplained_difference":
			if len(r.DangerousPaths) > 0 || len(r.RiskyPaths) > 0 ||
				r.Unexplained == 0 {
				return Report{}, fmt.Errorf("normaudit: report row %d unexplained shape mismatch", i)
			}
		}
		counts[r.Verdict]++
	}
	if counts["dangerous_normalisation"] != rep.Dangerous ||
		counts["risky_normalisation"] != rep.Risky ||
		counts["safe_normalisation"] != rep.Safe ||
		counts["unexplained_difference"] != rep.Unexplained ||
		counts["inconclusive"] != rep.Inconclusive {
		return Report{}, fmt.Errorf("normaudit: report counts mismatch")
	}
	if rep.Gate.Reasons == nil ||
		rep.Gate.Tripped != (len(rep.Gate.Reasons) > 0) {
		return Report{}, fmt.Errorf("normaudit: report gate inconsistent")
	}
	maxReasons := 0
	for i, reason := range rep.Gate.Reasons {
		if strings.Contains(reason, " exceeds max ") {
			maxReasons++
		}
		if !validGateReason(reason, rep) || maxReasons > 1 ||
			(i > 0 && rep.Gate.Reasons[i-1] >= reason) {
			return Report{}, fmt.Errorf("normaudit: report gate reason invalid, duplicated, unsorted, or contradicts counts")
		}
	}
	return rep, nil
}

// renderSafe neutralises terminal controls and bidi/
// zero-width format characters in any rendered field,
// including fields of a forged Report that never went
// through Build.
func renderSafe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if invisibleRune(r) {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func RenderText(rep Report) string {
	var b strings.Builder
	b.WriteString("B0LA-HUNT3R normalisation audit (norm-audit)\n")
	fmt.Fprintf(&b, "cases %d  dangerous %d  risky %d  safe %d  unexplained %d  inconclusive %d\n",
		rep.Total, rep.Dangerous, rep.Risky, rep.Safe, rep.Unexplained, rep.Inconclusive)
	for _, r := range rep.Rows {
		fmt.Fprintf(&b, "%s %s %s %s owner=%s attacker=%s diff=%d explained=%d unexplained=%d similarity %.2f%%->%.2f%%\n",
			renderSafe(r.Verdict), renderSafe(r.ID),
			renderSafe(r.Method), renderSafe(r.Path),
			renderSafe(r.Owner), renderSafe(r.Attacker),
			r.DifferingPaths, r.ExplainedSafe, r.Unexplained,
			r.SimilarityBefore, r.SimilarityAfter)
		if len(r.DangerousPaths) > 0 {
			fmt.Fprintf(&b, "  dangerous paths: %s\n", renderSafe(strings.Join(r.DangerousPaths, ", ")))
		}
		if len(r.RiskyPaths) > 0 {
			fmt.Fprintf(&b, "  risky paths: %s\n", renderSafe(strings.Join(r.RiskyPaths, ", ")))
		}
		if len(r.StaleIgnoreRules) > 0 {
			fmt.Fprintf(&b, "  stale ignore rules: %s\n", renderSafe(strings.Join(r.StaleIgnoreRules, ", ")))
		}
		fmt.Fprintf(&b, "  %s\n", renderSafe(r.Reason))
	}
	if rep.Gate.Tripped {
		fmt.Fprintf(&b, "gate: TRIPPED — %s\n",
			renderSafe(strings.Join(rep.Gate.Reasons, "; ")))
	} else {
		b.WriteString("gate: PASS\n")
	}
	b.WriteString(Notice + "\n")
	return b.String()
}
