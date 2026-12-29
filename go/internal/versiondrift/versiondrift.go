// Package versiondrift is the API-version drift inventory
// over recorded traffic: the extra-session build of
// 2026-12-08, from that afternoon's research note
// (hidden_files/research/bola-extra-research-20261208.md §1).
//
// Version drift is a classic authorisation bypass: a
// low-privileged user is refused on /api/v2/images but served
// on the unversioned /api/images, because the check was
// applied only on routes matching the version segment and
// the legacy fallback never got it. Old versions deprecated
// but still deployed are the recurring shape — OWASP API9
// improper inventory management. The shadow module already
// inventories routes the spec does not declare; this module
// inventories the version axis of the routes recordings
// actually show.
//
// For each version-stripped family (the path template with
// ID-shaped segments collapsed and the version segment
// removed), the module records the variants observed —
// v1, v2, v2.7, beta, legacy, or unversioned — with each
// variant's identities, successes and refusals. The signal
// is asymmetry: one variant refuses (401/403/404) while
// another serves successes and never refuses. That is the
// version-stripping shape, measurable offline: the check
// exists somewhere in the family, and one variant shows no
// evidence of it.
//
// A version segment is v<digits> with optional .<digits>
// suffixes (v2, v2.7, v1.2.3), a glued spelling of one
// (api-v1, apiv1, version1, ver-1; wave 6A), or the
// named legacy/beta. Only
// the first version segment in a path is treated as the
// variant marker. Families observed under a single variant
// are not reported — one version is not drift — but the CLI
// counts them.
//
// Verdicts per multi-variant family:
//   - version_asymmetry: for one and the same method,
//     at least one variant refused and at least one other
//     variant served successes with no refusal of that
//     method ever — the bypass shape. A GET success beside
//     a DELETE refusal is two operations, not drift: the
//     refusal of the more privileged method is expected
//     under identical policy (Lane AC, 2026-12-23).
//   - version_uniform: multiple variants, no such asymmetry
//     (every variant refused at least once, or none did).
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk/
// actionlevel/shadow rule. Variants may serve different
// data, the refusing variant may refuse for unrelated
// reasons, and the open variant may check ownership
// perfectly. Confirmation needs cross-identity probes
// against each variant (Week 3 traffic, stopped by the
// user) and the Week 4 oracle.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated. Values are never
// recorded — only templates, variants, identities and
// counts.
package versiondrift

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
	versionRe  = regexp.MustCompile(`^(?:api[-_]?v|version[-_]?|ver[-_]?|v)(\d{1,6})(?:\.(\d{1,6})(?:\.(\d{1,6}))?)?(?:[-_.]?(alpha|beta|preview|rc)[-_.]?(\d{1,6}))?$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictAsymmetry = "version_asymmetry"
	VerdictUniform   = "version_uniform"
)

// VariantUnversioned names the variant with no version
// segment in its path.
const VariantUnversioned = "unversioned"

// maxPathSegments bounds a route template: real API
// paths are far shorter, and an unbounded segment count
// would print a multi-kilobyte template verbatim.
const maxPathSegments = 64

// isIDShaped reports whether a path segment is an
// identifier value rather than route structure, in the
// spellings recorded IDs arrive in (the shadow module's
// rule, Lane AC 2026-12-23): numeric/UUID/ObjectId and
// the shared opaque rule, plus digit groups (SSN, card,
// date, phone, IPv4, time), colon groups (MAC), 0x-hex,
// bracket-wrapped, filename-suffixed (123456.json),
// ~user, short separator IDs (usr_123) and name=value
// carrying an ID or identity value (id=123,
// user=alice). This package previously folded only the
// first group, so its templates printed card numbers,
// SSNs, MACs and account values verbatim while shadow
// folded the same segments. Lookalikes stay structure:
// v2, oauth2, sha256, utf-8, step-1, report.json,
// 1.2.3, en:us, admin:panel, page=2, sort=asc.
// Sensitive name=value (token=...) is not claimed here:
// the sensitive-segment rule renders it name={redacted}.
func isIDShaped(segment string) bool {
	return isIDShapedDepth(segment, 0)
}

func isIDShapedDepth(segment string, depth int) bool {
	if segment == "" || depth > 3 || isDottedVersion(segment) {
		return false
	}
	if numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment) ||
		models.IsOpaqueIDSegment(segment) {
		return true
	}
	// Negative numeric IDs (-101) are ID values too,
	// however short; printing one would leak it.
	if len(segment) > 1 && segment[0] == '-' &&
		numericRe.MatchString(segment[1:]) {
		return true
	}
	// Bracket-wrapped spellings: {uuid}, [123456].
	if len(segment) >= 3 {
		pairs := map[byte]byte{'{': '}', '[': ']', '(': ')', '<': '>'}
		if close, ok := pairs[segment[0]]; ok &&
			segment[len(segment)-1] == close &&
			isIDShapedDepth(segment[1:len(segment)-1], depth+1) {
			return true
		}
	}
	// 0x-hex.
	if len(segment) >= 6 && segment[0] == '0' &&
		(segment[1] == 'x' || segment[1] == 'X') && isHexString(segment[2:]) {
		return true
	}
	// ~user account segments.
	if len(segment) >= 3 && segment[0] == '~' &&
		strings.IndexFunc(segment[1:], func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_')
		}) < 0 {
		return true
	}
	// name=value: an ID/token value, or an identity
	// name (user=alice, email=alice), makes the whole
	// segment a value. Ordinary pairs (page=2,
	// sort=asc) stay route structure.
	if name, value, ok := strings.Cut(segment, "="); ok &&
		name != "" && value != "" {
		normalised := perfReplacer1.
			Replace(strings.ToLower(name))
		if !isSensitiveSegmentName(normalised) &&
			(isIdentitySegmentName(normalised) ||
				(isIDShapedDepth(value, depth+1) ||
					models.IsTokenPathSegment(value)) &&
					(isIDSegmentName(name) || len(value) >= 4)) {
			return true
		}
	}
	// Filename-suffixed ID: 123456.json, <uuid>.json.
	if dot := strings.LastIndex(segment, "."); dot > 0 {
		ext := segment[dot+1:]
		if len(ext) >= 1 && len(ext) <= 5 && isAlnumString(ext) &&
			isIDShapedDepth(segment[:dot], depth+1) {
			return true
		}
	}
	if isDigitGroupID(segment) || isColonGroupID(segment) {
		return true
	}
	// Short separator ID below the opaque length floor:
	// usr_123, id-1234. A digit run of 3+ is required,
	// so utf-8 and step-1 stay route words.
	if len(segment) >= 6 {
		hasLetter, hasSep := false, false
		run, maxRun := 0, 0
		for i := 0; i < len(segment); i++ {
			switch c := segment[i]; {
			case c >= '0' && c <= '9':
				run++
				if run > maxRun {
					maxRun = run
				}
			case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
				hasLetter, run = true, 0
			case c == '-' || c == '_':
				hasSep, run = true, 0
			default:
				return false
			}
		}
		if hasLetter && hasSep && maxRun >= 3 {
			return true
		}
	}
	return false
}

func isAlnumString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9') {
			return false
		}
	}
	return s != ""
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
			c >= 'A' && c <= 'F') {
			return false
		}
	}
	return s != ""
}

// isIDSegmentName reports whether a name=value name
// names an ID: id, *_id, *-id, camelCase *Id/*ID.
func isIDSegmentName(name string) bool {
	lowered := strings.ToLower(name)
	return lowered == "id" || strings.HasSuffix(lowered, "_id") ||
		strings.HasSuffix(lowered, "-id") ||
		strings.HasSuffix(name, "Id") && len(name) > 2 ||
		strings.HasSuffix(name, "ID") && len(name) > 2
}

// isIdentitySegmentName reports whether a normalised
// name=value name names a person/account, so its value
// is an identifier however it is spelled.
func isIdentitySegmentName(normalised string) bool {
	switch normalised {
	case "user", "username", "userid", "email", "phone",
		"customer", "account", "owner", "name":
		return true
	}
	return false
}

// isDigitGroupID: digit groups joined by separators —
// 123-45-6789, 4111-1111-1111-1111, 2026-12-17,
// +1-555-123-4567, 12:30:45, 192.168.1.1. A purely
// dotted short form is a version (1.2.3), not a value:
// dotted folds only as an IPv4 shape (4 groups) or
// with a 4+-digit group.
func isDigitGroupID(segment string) bool {
	s := strings.TrimPrefix(segment, "+")
	digits, seps := 0, 0
	dottedOnly := true
	groups := []int{}
	group := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			digits++
			group++
		case c == '-' || c == '_' || c == ',' || c == ':' || c == '.':
			if group == 0 {
				return false
			}
			groups = append(groups, group)
			group = 0
			seps++
			if c != '.' {
				dottedOnly = false
			}
		default:
			return false
		}
	}
	if group == 0 || seps == 0 || digits < 4 {
		return false
	}
	groups = append(groups, group)
	if dottedOnly {
		if len(groups) >= 4 {
			return true
		}
		for _, g := range groups {
			if g >= 4 {
				return true
			}
		}
		return false
	}
	return true
}

// isColonGroupID: colon-joined identifier groups — a
// MAC (aa:bb:cc:dd:ee:ff). Plain word pairs (en:us,
// admin:panel) stay structure.
func isColonGroupID(segment string) bool {
	if !strings.Contains(segment, ":") {
		return false
	}
	parts := strings.Split(segment, ":")
	digits := 0
	allHexPairs := len(parts) >= 3
	for _, part := range parts {
		if part == "" {
			return false
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if c >= '0' && c <= '9' {
				digits++
			} else if !(c >= 'a' && c <= 'z' ||
				c >= 'A' && c <= 'Z' || c == '-') {
				return false
			}
		}
		if len(part) > 4 || !isHexString(part) {
			allHexPairs = false
		}
	}
	return digits >= 4 || allHexPairs
}

// isDottedVersion reports whether a segment is a
// version spelling (1.2.3, v1.2) rather than a value.
func isDottedVersion(segment string) bool {
	s := strings.TrimPrefix(strings.TrimPrefix(segment, "v"), "V")
	groups := strings.Split(s, ".")
	if len(groups) < 2 || len(groups) > 3 {
		return false
	}
	for _, group := range groups {
		if len(group) == 0 || len(group) > 3 {
			return false
		}
		for i := 0; i < len(group); i++ {
			if group[i] < '0' || group[i] > '9' {
				return false
			}
		}
	}
	return true
}

func isVersionSegment(segment string) bool {
	_, _, ok := parseVersionSegment(segment)
	return ok
}

// parseVersionSegment reads a version segment in every
// spelling real APIs ship (wave 6A, zombieapi rule):
// bare v2 / v2.7 / v1.2.3, the stage-suffixed v1beta1 /
// v1alpha1 forms (2026-12-29; the stage digit is required,
// so v2beta stays a route word), and the glued api-v1,
// apiv1, version1, ver-1 forms. It returns the canonical
// variant (leading zeros and trailing .0 components are
// spelling) and the display spelling (a plain v-spelling
// keeps its dotted form, v4.0; a glued spelling displays
// as the version it carries). Only the api/version/ver
// prefixes glue: orders-v1 keeps its resource name.
func parseVersionSegment(segment string) (canonical, display string, ok bool) {
	// A real version marker is short; a segment with
	// thousands of digits is a value, not a variant, and
	// must not bloat the report as a variant name.
	if len(segment) > 32 {
		return "", "", false
	}
	lowered := strings.ToLower(foldExtraLetters(segment))
	if lowered == "beta" || lowered == "legacy" {
		return lowered, lowered, true
	}
	m := versionRe.FindStringSubmatch(lowered)
	if m == nil {
		return "", "", false
	}
	if m[4] != "" {
		// Stage-suffixed form: v1beta1, V01BETA01 -> v1beta1,
		// and the hyphenated semver spellings v1-rc1 /
		// v1.0.0-rc.1 (2026-12-29 third pass). Trailing
		// zero components are spelling: v1.0.0-rc.1 and
		// v1rc1 are one variant.
		trim := func(s string) string {
			if trimmed := strings.TrimLeft(s, "0"); trimmed != "" {
				return trimmed
			}
			return "0"
		}
		raw := []string{m[1]}
		canon := []string{trim(m[1])}
		for _, part := range m[2:4] {
			if part == "" {
				continue
			}
			raw = append(raw, part)
			canon = append(canon, trim(part))
		}
		for len(canon) > 1 && canon[len(canon)-1] == "0" {
			canon = canon[:len(canon)-1]
		}
		return "v" + strings.Join(canon, ".") + m[4] + trim(m[5]),
			"v" + strings.Join(raw, ".") + m[4] + m[5], true
	}
	parts := []string{m[1]}
	if m[2] != "" {
		parts = append(parts, m[2])
	}
	if m[3] != "" {
		parts = append(parts, m[3])
	}
	display = "v" + strings.Join(parts, ".")
	canon := make([]string, len(parts))
	for i, part := range parts {
		trimmed := strings.TrimLeft(part, "0")
		if trimmed == "" {
			trimmed = "0"
		}
		canon[i] = trimmed
	}
	for len(canon) > 1 && canon[len(canon)-1] == "0" {
		canon = canon[:len(canon)-1]
	}
	return "v" + strings.Join(canon, "."), display, true
}

// isFormatRune reports invisible format characters
// (zero-width, bidi controls/isolates, soft hyphen,
// variation selectors, tag characters) that split
// aggregation or spoof rendered reports when they ride
// inside a route word, label or method.
func isFormatRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) ||
		r >= 0xfe00 && r <= 0xfe0f ||
		r >= 0xe0100 && r <= 0xe01ef
}

// foldLookalike folds fullwidth ASCII and Cyrillic/Greek
// letters that render as Latin ones to the Latin letter
// they imitate (shadow precedent), so a confusable
// spelling of a route word, version segment, label or
// method cannot split aggregation. Only letters that
// imitate ASCII fold.
func foldLookalike(r rune) rune {
	if folded := foldExtraLetter(r); folded != r {
		return folded
	}
	if r >= '！' && r <= '～' {
		return r - 0xFEE0
	}
	if folded, ok := lookalikes[r]; ok {
		return folded
	}
	return r
}

var lookalikes = map[rune]rune{
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
	'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p',
	'с': 'c', 'х': 'x', 'у': 'y', 'к': 'k', 'і': 'i',
	'ѕ': 's', 'ј': 'j', 'һ': 'h',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I',
	'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P',
	'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z', 'α': 'a', 'ε': 'e',
	'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'χ': 'x', 'ω': 'w',
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled (shadow precedent).
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin",
}

// containsSecretShape reports whether a label or method
// carries a credential shape, bare or glued to other
// text ("alice:sk-live-…").
func containsSecretShape(s string) bool {
	if reviewSecretShaped(s) || reviewCredentialPair(s) {
		return true
	}
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	if len(s) >= 16 {
		for _, prefix := range []string{"akia", "asia", "aiza"} {
			if strings.HasPrefix(lowered, prefix) {
				return true
			}
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == '/' || r == ':' || r == '\\' || r == '|' ||
			r == ',' || r == ';'
	}) {
		if !strings.Contains(field, "@") &&
			models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func isRefusal(status int) bool {
	return status == 401 || status == 403 || status == 404
}

func isSuccess(status int) bool {
	return status >= 200 && status < 300
}

// sensitiveSegmentNames are name=value path segment
// names whose value is a credential by construction,
// however short (wave 6A, zombieapi rule): the value
// never reaches a template.
var sensitiveSegmentNames = map[string]bool{
	"token": true, "accesstoken": true, "refreshtoken": true,
	"idtoken": true, "session": true, "sessionid": true,
	"jsessionid": true, "phpsessid": true, "auth": true,
	"authorization": true, "password": true, "passwd": true,
	"pwd": true, "secret": true, "apikey": true,
	"privatekey": true, "credential": true, "credentials": true,
	"otp": true, "authcode": true, "verificationcode": true,
	"jwt": true, "bearer": true, "signature": true,
	"sig": true, "key": true,
}

// isSensitiveSegmentName reports whether a normalised
// name=value name is credential-bearing: an exact known
// name, or any compound ending in token/secret/password/
// credential/key.
func isSensitiveSegmentName(normalised string) bool {
	if sensitiveSegmentNames[normalised] {
		return true
	}
	for _, suffix := range []string{
		"token", "secret", "password", "passwd", "credential", "key",
	} {
		if strings.HasSuffix(normalised, suffix) {
			return true
		}
	}
	return false
}

// foldSensitiveSegment renders a sensitive name=value
// segment as name={redacted}; ok is false for ordinary
// segments. Compound names ending in token/secret/
// password/credential/key count too.
func foldSensitiveSegment(seg string) (string, bool) {
	i := strings.Index(seg, "=")
	if i <= 0 {
		return "", false
	}
	name := seg[:i]
	normalised := perfReplacer1.
		Replace(strings.ToLower(name))
	if !isSensitiveSegmentName(normalised) {
		return "", false
	}
	if models.FoldPathSegment(name) != name {
		return "{redacted}", true
	}
	return name + "={redacted}", true
}

// familyOf derives the version-stripped family template and
// the variant from a URL path: ID-shaped segments collapse
// to {id}, and the first version segment is removed and
// named as the variant (unversioned when there is none).
// Segment spellings canonicalise the way servers resolve
// them: percent-decoding, backslash separators, matrix
// parameters and dot segments name the same route, and
// v02 / V2 / v2.0 are one variant, not three.
func familyOf(rawURL string) (template, variant string) {
	parsed, err := parseBrowserURL(rawURL)
	if err != nil {
		return "/", VariantUnversioned
	}
	segments := []string{}
	variant = VariantUnversioned
	for _, seg := range canonicalSegments(parsed) {
		if variant == VariantUnversioned && isVersionSegment(seg) {
			variant = canonicalVariant(seg)
			continue
		}
		if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else if folded, ok := foldSensitiveSegment(seg); ok {
			segments = append(segments, folded)
		} else if utf8.RuneCountInString(seg) > 128 {
			// A multi-kilobyte segment is a value, not
			// route structure; never print it verbatim.
			segments = append(segments, "{redacted}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/"), variant
}

// canonicalVariant folds version spellings to one name:
// case, leading zeros, a trailing .0 component and the
// glued prefixes are spelling, not a different deployed
// version (wave 6A).
func canonicalVariant(segment string) string {
	canonical, _, _ := parseVersionSegment(segment)
	return canonical
}

// displayVariant is the reporting spelling of a version
// segment: v4.0 stays v4.0, api-v2 reports as v2.
func displayVariant(segment string) string {
	_, display, _ := parseVersionSegment(segment)
	return display
}

// canonicalSegments splits a URL path the way servers
// resolve it: percent-decoded, backslash as separator,
// matrix parameters dropped, dot segments resolved.
func canonicalSegments(parsed *url.URL) []string {
	out := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		seg = strings.ReplaceAll(seg, "\\", "/")
		for _, part := range strings.Split(seg, "/") {
			// Drop control/format characters and fold
			// lookalikes before any shape check, so an
			// invisible or confusable spelling names
			// the same route and cannot spoof the
			// rendered template (encoded newline/NUL
			// included).
			part = strings.Map(func(r rune) rune {
				if r < 0x20 || r >= 0x7f && r <= 0x9f ||
					isFormatRune(r) {
					return -1
				}
				return foldLookalike(r)
			}, part)
			if i := strings.Index(part, ";"); i >= 0 {
				part = part[:i]
			}
			part = strings.TrimSpace(part)
			if part == "" || part == "." {
				continue
			}
			if part == ".." {
				if len(out) > 0 {
					out = out[:len(out)-1]
				}
				continue
			}
			out = append(out, part)
		}
	}
	return out
}

// exchangeFamily returns the grouping key, template and
// variant for one recording. Families are per origin: a
// refusal on one service and a serve on another is not
// version drift. Empty or unparseable URLs are not
// recordings of a route and are skipped, so malformed
// rows cannot fabricate a family. Relative recordings
// group under the empty origin.
func exchangeFamily(rawURL string) (origin, template, variant, display string, ok bool) {
	if strings.TrimSpace(rawURL) == "" {
		return "", "", "", "", false
	}
	parsed, err := parseBrowserURL(rawURL)
	if err != nil {
		return "", "", "", "", false
	}
	if parsed.Host != "" {
		scheme := strings.ToLower(parsed.Scheme)
		if scheme != "http" && scheme != "https" && scheme != "" {
			return "", "", "", "", false
		}
		// scheme == "" is a protocol-relative recording
		// (//host/...): it groups by host under its own
		// origin and never merges with the http/https
		// origin of the same host, whose scheme the
		// recording does not name.
		if port := parsed.Port(); port != "" {
			// An out-of-range port is not a recording
			// of a real service and must not fabricate
			// a family.
			n, err := strconv.ParseUint(port, 10, 32)
			if err != nil || n > 65535 {
				return "", "", "", "", false
			}
		}
		canonical := canonicalHostPort(scheme, parsed.Host)
		if canonical == "" || strings.HasPrefix(canonical, ":") {
			return "", "", "", "", false
		}
		if scheme == "" {
			origin = "//" + canonical
		} else {
			origin = scheme + "://" + canonical
		}
	} else if parsed.Scheme != "" {
		return "", "", "", "", false
	}
	segments := canonicalSegments(parsed)
	if len(segments) > maxPathSegments {
		// Thousands of segments are a value, not route
		// structure: skipping the row cannot fabricate
		// a family the way truncating the template
		// (merging distinct routes) could.
		return "", "", "", "", false
	}
	template, variant = familyOf(rawURL)
	display = variant
	for _, seg := range segments {
		if isVersionSegment(seg) {
			display = displayVariant(seg)
			break
		}
	}
	return origin, template, variant, display, true
}

// betterDisplay picks the reporting spelling for a variant
// group deterministically: the most specific spelling seen
// (v4.0 over v4, v2 over v02), so grouping canonicalises
// without renaming a lone dotted version.
func betterDisplay(current, candidate string) string {
	if current == "" {
		return candidate
	}
	score := func(name string) int {
		n := len(name)
		if strings.Contains(name, ".") {
			n += 100
		}
		for _, part := range strings.Split(
			strings.TrimPrefix(name, "v"), ".") {
			if len(part) > 1 && part[0] == '0' {
				n -= 50 // leading-zero spelling v02 / v2.07
			}
		}
		if strings.Contains(name, "alpha0") ||
			strings.Contains(name, "beta0") {
			n -= 50 // leading-zero stage spelling v1beta01
		}
		return n
	}
	if score(candidate) > score(current) ||
		score(candidate) == score(current) && candidate < current {
		return candidate
	}
	return current
}

// Variant is one version variant's record within a family.
type Variant struct {
	Name       string
	Hits       int
	Identities []string
	Successes  int
	Refusals   int
	Methods    []string
}

// Family is one version-stripped family's drift record:
// its variants and the verdict. Only multi-variant families
// are reported.
type Family struct {
	Template string
	Variants []Variant
	Verdict  string
}

// Detail explains the family in one sentence.
func (f Family) Detail() string {
	f.Template = cleanTemplateReview(f.Template)
	names := []string{}
	seenName := map[string]bool{}
	variants := []Variant{}
	for _, v := range f.Variants {
		v.Name = cleanTemplateReview(v.Name)
		if seenName[v.Name] {
			continue
		}
		seenName[v.Name] = true
		variants = append(variants, v)
		names = append(names, v.Name)
	}
	f.Variants = variants
	if f.Verdict == VerdictAsymmetry {
		open, refusing := []string{}, []string{}
		for _, v := range f.Variants {
			if v.Successes > 0 && v.Refusals == 0 {
				open = append(open, v.Name)
			}
			if v.Refusals > 0 {
				refusing = append(refusing, v.Name)
			}
		}
		if len(refusing) == 0 {
			// No variant refused: the asymmetry claim
			// has no evidence in this entry (review
			// 2026-12-26 hand-built guard).
			return fmt.Sprintf("%s is served under %s with no refusal asymmetry between variants", f.Template, strings.Join(names, ", "))
		}
		if len(open) == 0 {
			// Asymmetry held for one method while the
			// serving variant refused a different one:
			// name no variant as refusal-free overall.
			return fmt.Sprintf("%s is served under %s; one variant refuses a method another variant serves with no refusal of that method ever observed — the version-stripping bypass shape: the check exists somewhere in the family and one variant shows no evidence of it for that method", f.Template, strings.Join(names, ", "))
		}
		return fmt.Sprintf("%s is served under %s; variant(s) %s refuse while %s serve with no refusal ever observed — the version-stripping bypass shape: the check exists somewhere in the family and one variant shows no evidence of it", f.Template, strings.Join(names, ", "), strings.Join(refusing, ", "), strings.Join(open, ", "))
	}
	return fmt.Sprintf("%s is served under %s with no refusal asymmetry between variants", f.Template, strings.Join(names, ", "))
}

// Analyze inventories version drift in the recordings:
// multi-variant families in verdict-severity order, then
// template order. Single-variant families are omitted.
func Analyze(exchanges []models.Exchange) []Family {
	type methodCounts struct{ successes, refusals int }
	type variantAgg struct {
		variant    Variant
		display    string
		identities map[string]bool
		methods    map[string]bool
		byMethod   map[string]*methodCounts
	}
	families := map[string]map[string]*variantAgg{}
	// Relative recordings carry no origin; when the whole
	// recording set names exactly one absolute origin they
	// belong to it (mixed relative/absolute captures of one
	// target), otherwise they group under the empty origin.
	type row struct {
		ex                                 models.Exchange
		origin, template, variant, display string
	}
	rows := []row{}
	origins := map[string]bool{}
	for _, ex := range exchanges {
		origin, template, variant, display, ok := exchangeFamily(ex.URL)
		if !ok {
			continue
		}
		rows = append(rows, row{ex, origin, template, variant, display})
		if origin != "" {
			origins[origin] = true
		}
	}
	soleOrigin := ""
	if len(origins) == 1 {
		for origin := range origins {
			soleOrigin = origin
		}
	}
	templates := map[string]string{}
	for _, r := range rows {
		ex := r.ex
		origin := r.origin
		if origin == "" {
			origin = soleOrigin
		}
		key := origin + "\x00" + r.template
		template, variant := r.template, r.variant
		templates[key] = template
		byVariant, ok := families[key]
		if !ok {
			byVariant = map[string]*variantAgg{}
			families[key] = byVariant
		}
		agg, ok := byVariant[variant]
		if !ok {
			agg = &variantAgg{
				variant:    Variant{Name: variant},
				identities: map[string]bool{},
				methods:    map[string]bool{},
				byMethod:   map[string]*methodCounts{},
			}
			byVariant[variant] = agg
		}
		agg.display = betterDisplay(agg.display, r.display)
		agg.variant.Hits++
		// An empty label is kept as its own identity
		// (pinned); padded spellings normalise.
		label := normalizeLabel(ex.IdentityLabel)
		if label != "" || ex.IdentityLabel == "" {
			agg.identities[label] = true
		}
		method := normalizeMethod(ex.Method)
		if method != "" {
			agg.methods[method] = true
		}
		// Asymmetry is judged per (method, identity):
		// an admin served beside a low-privilege user
		// refused is a uniform policy, not drift
		// (2026-12-28). An empty label proves nothing
		// and never enters the asymmetry counts.
		countsKey := method + "\x00" + label
		if label == "" {
			// Variant-scoped, so an unnamed refusal on
			// one variant can never pair with an
			// unnamed success on another.
			countsKey = method + "\x00\x00" + variant
		}
		counts, ok := agg.byMethod[countsKey]
		if !ok {
			counts = &methodCounts{}
			agg.byMethod[countsKey] = counts
		}
		if isSuccess(ex.Status) {
			agg.variant.Successes++
			counts.successes++
		}
		if isRefusal(ex.Status) {
			agg.variant.Refusals++
			counts.refusals++
		}
	}
	type familyRow struct {
		family Family
		origin string
	}
	rowsOut := []familyRow{}
	for key, byVariant := range families {
		if len(byVariant) < 2 {
			continue
		}
		family := Family{Template: templates[key]}
		// Asymmetry is per method (Lane AC): a method
		// refused on one variant and served, never
		// refused, on another. The two sides cannot be
		// the same variant: open requires zero refusals
		// of that method there.
		refusedMethods := map[string]bool{}
		openMethods := map[string]bool{}
		for _, agg := range byVariant {
			agg.variant.Name = agg.display
			agg.variant.Identities = sortedKeys(agg.identities)
			agg.variant.Methods = sortedKeys(agg.methods)
			family.Variants = append(family.Variants, agg.variant)
			for method, counts := range agg.byMethod {
				if counts.refusals > 0 {
					refusedMethods[method] = true
				}
				if counts.successes > 0 && counts.refusals == 0 {
					openMethods[method] = true
				}
			}
		}
		anyRefusal, anyOpen := false, false
		for method := range refusedMethods {
			if openMethods[method] {
				anyRefusal, anyOpen = true, true
			}
		}
		sort.Slice(family.Variants, func(i, j int) bool {
			ri, rj := variantRank(family.Variants[i].Name), variantRank(family.Variants[j].Name)
			if ri != rj {
				return ri < rj
			}
			return family.Variants[i].Name < family.Variants[j].Name
		})
		if anyRefusal && anyOpen {
			family.Verdict = VerdictAsymmetry
		} else {
			family.Verdict = VerdictUniform
		}
		origin, _, _ := strings.Cut(key, "\x00")
		rowsOut = append(rowsOut, familyRow{family, origin})
	}
	severity := map[string]int{VerdictAsymmetry: 0, VerdictUniform: 1}
	sort.Slice(rowsOut, func(i, j int) bool {
		a, b := rowsOut[i].family, rowsOut[j].family
		if severity[a.Verdict] != severity[b.Verdict] {
			return severity[a.Verdict] < severity[b.Verdict]
		}
		if a.Template != b.Template {
			return a.Template < b.Template
		}
		if len(a.Variants) != len(b.Variants) {
			return len(a.Variants) < len(b.Variants)
		}
		// Same template on two origins must order
		// deterministically, not by map iteration.
		return rowsOut[i].origin < rowsOut[j].origin
	})
	out := []Family{}
	for _, row := range rowsOut {
		out = append(out, row.family)
	}
	return out
}

// variantRank orders variants oldest-first for reporting:
// legacy, beta, unversioned, then numeric versions by
// their version string.
func variantRank(name string) string {
	switch name {
	case "legacy":
		return "0-legacy"
	case "beta":
		return "1-beta"
	case VariantUnversioned:
		return "2-unversioned"
	default:
		// Numeric versions oldest-first: v2 < v2.9 <
		// v2.10 < v10 (zero-padded components), with a
		// stage suffix before its release: v1alpha1 <
		// v1beta1 < v1preview1 < v1rc1 < v1 (2026-12-29,
		// rc/preview added second pass).
		rest := strings.TrimPrefix(name, "v")
		// Every numeric component is zero-padded and
		// dot-joined before the stage rank, so a dotted
		// stage form orders against its release too:
		// v1.2beta1 < v1.2 and v1 < v1.1 (2026-12-29
		// third pass).
		padParts := func(s string) string {
			parts := strings.Split(s, ".")
			// A display spelling keeps trailing zeros
			// (v1.0.0rc1); they are not a newer version.
			for len(parts) > 1 && strings.TrimLeft(parts[len(parts)-1], "0") == "" {
				parts = parts[:len(parts)-1]
			}
			for i, part := range parts {
				parts[i] = fmt.Sprintf("%08s", part)
			}
			return strings.Join(parts, ".")
		}
		for _, stage := range []struct {
			word string
			rank string
		}{{"alpha", "00"}, {"beta", "10"}, {"preview", "15"}, {"rc", "20"}} {
			if i := strings.Index(rest, stage.word); i > 0 {
				return fmt.Sprintf("3-%s-%s-%08s",
					padParts(rest[:i]), stage.rank, rest[i+len(stage.word):])
			}
		}
		return fmt.Sprintf("3-%s-30-%08s", padParts(rest), "0")
	}
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// normalizeLabel folds an identity label to its first
// field, dropping format characters, folding lookalikes
// and case, and turning controls into field breaks, so
// padded/confusable spellings of one identity aggregate
// and a label cannot inject lines into a rendered detail
// (wave-34 sibling pattern). A secret-shaped label is
// redacted whole: identities are names, never credentials.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r <= 0x9f ||
			r == ',' || r == ';' || r == '|' {
			return ' '
		}
		if isFormatRune(r) {
			return -1
		}
		return foldLookalike(r)
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	// An email-shaped label is an identifier, not a
	// name (wave 6A, zombieapi rule). Redaction keeps
	// a short hash suffix (sibling rule): a constant
	// "{redacted}" pooled every email/secret/over-long
	// label into one identity, so an admin served on
	// one variant beside a low-privilege user refused
	// on another fabricated asymmetry (2026-12-28).
	if strings.Contains(fields[0], "@") ||
		len(fields[0]) > 64 || containsSecretShape(fields[0]) {
		// Over-long labels redact like over-long
		// methods: identities are names, not payloads.
		sum := sha256.Sum256([]byte(strings.ToLower(fields[0])))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return strings.ToLower(fields[0])
}

// normalizeMethod takes the first field of a method,
// upper-cases it and keeps token characters only. Digits
// stay: GET2 is a different method from GET, not a padded
// spelling of it. Format/control characters drop and
// lookalikes fold, so a fullwidth or split spelling
// aggregates with the plain form; a secret-shaped or
// over-long method is redacted, never printed.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r == ',' || r == ';' || r == '|' {
			return ' '
		}
		if r < 0x20 || r >= 0x7f && r <= 0x9f || isFormatRune(r) {
			return -1
		}
		return foldLookalike(r)
	}, method)
	fields := strings.Fields(method)
	if len(fields) == 0 {
		return ""
	}
	if len(fields[0]) > 32 || containsSecretShape(fields[0]) {
		return "{redacted}"
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r - ('a' - 'A')
		case r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-':
			return r
		}
		return -1
	}, fields[0])
}

// parseBrowserURL parses a recorded URL the way a browser
// resolves it for the host: tab/newline bytes are stripped,
// backslashes are slashes for http(s), and percent-encoded
// host characters decode before resolution (Go's parser
// rejects escapes in the host). The decoded host must be
// plain host characters.
func parseBrowserURL(raw string) (*url.URL, error) {
	clean := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	if strings.HasPrefix(clean, `\\`) {
		// A browser resolves \\host as //host.
		clean = strings.ReplaceAll(clean, "\\", "/")
	}
	if i := strings.Index(clean, ":"); i > 0 {
		scheme := strings.ToLower(clean[:i])
		if scheme == "http" || scheme == "https" {
			clean = scheme + strings.ReplaceAll(clean[i:], "\\", "/")
		}
	}
	parsed, err := url.Parse(clean)
	if err == nil {
		return parsed, nil
	}
	i := strings.Index(clean, "://")
	if i < 0 {
		return nil, err
	}
	rest := clean[i+3:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, derr := url.PathUnescape(hostport)
	if derr != nil || decoded == hostport {
		return nil, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return nil, err
		}
	}
	return url.Parse(clean[:i+3] + userinfo + decoded + suffix)
}

// canonicalHostPort renders a host[:port] authority in
// canonical form: lower case, trailing dot dropped, IP
// spellings folded (WHATWG IPv4 forms and IPv6), and the
// port dropped only when it is the scheme's default —
// http://host:443 is a different service from
// http://host, and must not merge with it.
func canonicalHostPort(scheme, hostport string) string {
	host, port := hostport, ""
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host, port = h, p
	} else {
		host = strings.Trim(hostport, "[]")
	}
	host = strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r <= 0x9f || isFormatRune(r) {
			return -1
		}
		return foldLookalike(r)
	}, host)
	host = strings.ToLower(strings.TrimRight(host, "."))
	if strings.Contains(host, "xn--") {
		// A punycode label is the unicode label it
		// encodes (redirect/cachepoison precedent).
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeLabel(label[4:]); ok &&
					decoded != "" &&
					!strings.ContainsAny(decoded, "./:\\") {
					labels[i] = decoded
				}
			}
		}
		host = strings.Join(labels, ".")
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else if v4, ok := parseWHATWGIPv4(host); ok {
		host = v4
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	// Leading-zero spellings name the same port
	// (:0443 is the https default, :08443 is :8443).
	if port != "" {
		if trimmed := strings.TrimLeft(port, "0"); trimmed != "" {
			port = trimmed
		} else {
			port = "0"
		}
	}
	defaultPort := map[string]string{"http": "80", "https": "443"}[strings.ToLower(scheme)]
	if port == "" || port == defaultPort {
		return host
	}
	return host + ":" + port
}

// parseWHATWGIPv4 folds WHATWG IPv4 spellings (127.1,
// 0x7f000001, 0177.0.0.1, 2130706433) to dotted decimal.
func parseWHATWGIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 || len(parts) > 4 {
		return "", false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		n, ok := parseIPv4Part(part)
		if !ok {
			return "", false
		}
		nums[i] = n
	}
	for i := 0; i < len(nums)-1; i++ {
		if nums[i] > 255 {
			return "", false
		}
	}
	last := nums[len(nums)-1]
	if last >= uint64(1)<<(8*(5-len(nums))) {
		return "", false
	}
	var addr uint32
	for i := 0; i < len(nums)-1; i++ {
		addr |= uint32(nums[i]) << (8 * (3 - i))
	}
	addr |= uint32(last)
	return strconv.Itoa(int(addr>>24)) + "." +
		strconv.Itoa(int(addr>>16&0xff)) + "." +
		strconv.Itoa(int(addr>>8&0xff)) + "." +
		strconv.Itoa(int(addr&0xff)), true
}

func parseIPv4Part(part string) (uint64, bool) {
	base := 10
	digits := part
	switch {
	case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
		base, digits = 16, part[2:]
	case len(part) > 1 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	if digits == "" {
		return 0, true
	}
	n, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492). Bounded and total: malformed input
// reports false and the label compares as spelled.
func decodePunycodeLabel(input string) (string, bool) {
	if input == "" || len(input) > 59 {
		return "", false
	}
	var output []rune
	idx := 0
	if delim := strings.LastIndex(input, "-"); delim >= 0 {
		for _, r := range input[:delim] {
			if r > 0x7f {
				return "", false
			}
			output = append(output, r)
		}
		idx = delim + 1
	}
	const base, tmin, tmax = 36, 1, 26
	n, i, bias := 128, 0, 72
	for idx < len(input) {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(input) {
				return "", false
			}
			c := input[idx]
			idx++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int(c - 'A')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", false
			}
			i += digit * w
			if i > 1<<20 {
				return "", false
			}
			t := tmin
			if k > bias {
				t = k - bias
				if t > tmax {
					t = tmax
				}
			}
			if digit < t {
				break
			}
			w *= base - t
			if w > 1<<20 {
				return "", false
			}
		}
		outLen := len(output) + 1
		delta := i - oldi
		if oldi == 0 {
			delta /= 700
		} else {
			delta /= 2
		}
		delta += delta / outLen
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*delta/(delta+38)
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff || len(output) >= 64 {
			return "", false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return strings.ToLower(string(output)), true
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("-", "", "_", "")
