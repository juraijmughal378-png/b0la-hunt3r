// Package zombieapi is the deprecated / zombie-API
// inventory over recorded traffic: OWASP API9:2023
// (Improper Inventory Management) as seen from traffic
// alone, no spec required.
//
// The world keeps shipping the same failure: an old
// version stays live after its replacement ships,
// unpatched and with weaker authentication, or a staging
// host keeps serving production-shaped data. OWASP's
// API9 entry, Prisma Cloud and Orca all name the same
// shapes — deprecated versions, zombie APIs, shadow and
// staging hosts — and the fix is always an inventory
// first: you cannot protect endpoints you have not
// recorded. This module builds that inventory from the
// recordings the operator already has.
//
// It is deliberately distinct from the two neighbours
// that touch versions:
//   - versiondrift compares authorisation asymmetry
//     across variants of one family (one variant refuses,
//     another serves). zombieapi does not look at
//     refusals at all: a still-served old version is
//     inventory even when every variant refuses alike.
//   - shadow compares traffic against a declared spec
//     (undeclared routes, declared-but-unexercised
//     operations). zombieapi needs no spec: deprecation
//     evidence and version/host sprawl are visible in
//     the traffic itself.
//
// Three evidence axes, per version-stripped family
// (ID-shaped segments collapsed, first version segment
// removed — the same family rule as versiondrift):
//   - deprecation evidence: a Deprecation or Sunset
//     response header on the exchange, or a JSON body
//     carrying "deprecated": true. Presence only —
//     header values are never recorded, and an explicit
//     Deprecation: false is not evidence.
//   - old version still served: the family is served
//     under two or more versioned variants and an
//     older-than-newest variant still serves successes
//     (2xx) — not only the oldest (wave 6A).
//     Unversioned is not a version and is excluded
//     from the old/new comparison.
//   - non-production host: the same family is served
//     from a host whose subdomain labels carry a
//     non-production marker (staging, dev, beta, qa,
//     test, sandbox, uat, demo, partner, preview, or a
//     hyphen-affixed form such as staging-eu) while
//     also served from a host without one.
//
// A verdict is a signal, never a finding: a deprecated
// endpoint may be intentionally kept for one legacy
// client, an old version may enforce the same policy,
// and a staging host may serve only synthetic data.
// Confirmation needs the operator to check the family
// against the live inventory and the Week 4 oracle.
//
// Guardrails: pure and offline, recorded exchanges
// only, no network I/O, inputs never mutated. Values
// are never recorded — only templates, version names,
// host names, identities and counts. Response bodies
// are parsed only to find the "deprecated" key; no body
// text is kept. Families group within one registrable
// domain (or one IP / hostless recording): a verdict is
// never assembled across unrelated hosts. Path spelling
// is normalised before grouping — dot segments,
// backslash separators and matrix parameters are not new
// families, and version spellings canonicalise (v02,
// V2 and v2.0 are all v2), so spelling alone fabricates
// no old/new pair.
package zombieapi

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
	versionRe  = regexp.MustCompile(`^(?:api[-_]?v|version[-_]?|ver[-_]?|v)(\d{1,6})(?:\.(\d{1,6})(?:\.(\d{1,6}))?)?(?:[-_.]?(alpha|beta|preview|rc)[-_.]?(\d{1,6}))?$`)
	// canonicalVersionRe matches only the canonical
	// spelling canonicalVariant emits (vN[.minor[.patch]]
	// or a stage form vNbetaM), for ranking; the loose
	// spellings above never reach it.
	canonicalVersionRe = regexp.MustCompile(`^v(\d{1,6})(?:\.(\d{1,6})(?:\.(\d{1,6}))?)?(?:(alpha|beta|preview|rc)(\d{1,6}))?$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictDeprecatedServed = "zombie_deprecated_served"
	VerdictOldVersionServed = "zombie_old_version_served"
	VerdictNonProdHost      = "zombie_nonprod_host_served"
)

// VariantUnversioned names the variant with no version
// segment in its path.
const VariantUnversioned = "unversioned"

// nonProdMarkers are subdomain labels that mark a host
// as non-production. Hyphen-affixed forms (staging-eu,
// api-staging) count as well.
var nonProdMarkers = map[string]bool{
	"staging": true, "stage": true, "dev": true,
	"development": true, "beta": true, "qa": true,
	"test": true, "sandbox": true, "uat": true,
	"demo": true, "partner": true, "preview": true,
	// Wave 6A: the abbreviated and explicit forms real
	// estates use beside staging/dev.
	"stg": true, "preprod": true, "nonprod": true,
}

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

func isSuccess(status int) bool {
	return status >= 200 && status < 300
}

// versionRank orders version variants oldest first:
// legacy/beta sort below v1; vN sorts numerically, with
// a minor component breaking ties. Unversioned ranks -1
// and is excluded from old/new comparisons.
func versionRank(variant string) int {
	switch variant {
	case "legacy":
		return 0
	case "beta":
		return 1
	case VariantUnversioned:
		return -1
	}
	m := canonicalVersionRe.FindStringSubmatch(variant)
	if m == nil {
		return -1
	}
	major, minor, patch := atoi(m[1]), 0, 0
	if m[2] != "" {
		minor = atoi(m[2])
	}
	if m[3] != "" {
		patch = atoi(m[3])
	}
	// Each component is at most 999999, so the weights
	// keep major > minor > patch without overflowing a
	// 64-bit int (999999 * 10^12 < 2^63).
	rank := 1000 + major*1000000000000 + minor*1000000 + patch
	if m[4] != "" {
		// A stage variant ranks below its release
		// (alpha < beta < preview < rc < release),
		// inside the minor weight so v1rc1 < v1 <
		// v1.1; the stage number is capped for rank
		// purposes only.
		stageRank := map[string]int{
			"alpha": 0, "beta": 1, "preview": 2, "rc": 3,
		}[m[4]]
		stageNum := atoi(m[5])
		if stageNum > 9999 {
			stageNum = 9999
		}
		rank += (stageRank-4)*100000 + stageNum
	}
	return rank
}

func atoi(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

// stripControls replaces control characters (and the
// Unicode line/paragraph separators) with spaces, so a
// smuggled newline in a label, method or path segment
// cannot inject a line into Detail output.
func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r <= 0x9f ||
			r == '\u2028' || r == '\u2029' {
			return ' '
		}
		if isFormatRune(r) {
			return -1
		}
		if r >= 0x0300 && r <= 0x036f {
			// Combining marks are identity spelling
			// (decomposeLatin groups composed and
			// decomposed forms); never drop them here.
			return r
		}
		return foldFullwidth(foldExtraLetter(r))
	}, s)
}

// isFormatRune reports invisible format characters
// (zero-width, bidi controls/isolates, variation
// selectors, tag characters, Hangul fillers) that split
// aggregation or spoof reports (wave 6A).
func isFormatRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) ||
		r >= 0xfe00 && r <= 0xfe0f ||
		r >= 0xe0100 && r <= 0xe01ef ||
		r == 0x115f || r == 0x1160 || r == 0x3164 ||
		r == 0xffa0 || r == 0xfffc || r == 0x2065
}

// foldFullwidth folds fullwidth ASCII to the ASCII it
// renders as (wave 6A).
func foldFullwidth(r rune) rune {
	if r >= '！' && r <= '～' {
		return r - 0xFEE0
	}
	if r == '　' {
		return ' '
	}
	return r
}

// cleanIdentity normalises an identity label for
// grouping and display: padding and control characters
// do not make a new identity, commas cannot forge extra
// names in Detail's comma-joined list, and an empty
// label is no identity at all.
func cleanIdentity(label string) string {
	label = strings.ReplaceAll(stripControls(label), ",", " ")
	return decomposeLatin(strings.Join(strings.Fields(label), " "))
}

// decomposeLatin renders precomposed Latin letters as
// base+combining-mark, so the composed and decomposed
// spellings of one identity label ("caf\u00e9" vs
// "cafe\u0301") group as the one identity they render
// as; counting them as two fabricates a second identity.
// Latin-1 and the common Latin Extended-A letters only:
// other scripts keep their recorded spelling.
func decomposeLatin(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if base, mark, ok := latinDecomp(r); ok {
			b.WriteRune(base)
			b.WriteRune(mark)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func latinDecomp(r rune) (base, mark rune, ok bool) {
	// Latin-1 vowel rows: grave, acute, circumflex,
	// tilde, diaeresis, ring in code-point order, with
	// the rows that skip a mark handled by their lists.
	rows := []struct {
		start rune
		base  rune
		marks []rune
	}{
		{0xc0, 'A', []rune{0x300, 0x301, 0x302, 0x303, 0x308, 0x30a}},
		{0xc8, 'E', []rune{0x300, 0x301, 0x302, 0x308}},
		{0xcc, 'I', []rune{0x300, 0x301, 0x302, 0x308}},
		{0xd2, 'O', []rune{0x300, 0x301, 0x302, 0x303, 0x308}},
		{0xd9, 'U', []rune{0x300, 0x301, 0x302, 0x308}},
	}
	for _, row := range rows {
		for _, start := range []rune{row.start, row.start + 0x20} {
			if r >= start && r < start+rune(len(row.marks)) {
				base = row.base
				if start != row.start {
					base += 'a' - 'A'
				}
				return base, row.marks[r-start], true
			}
		}
	}
	switch r {
	case 0xc7:
		return 'C', 0x327, true
	case 0xe7:
		return 'c', 0x327, true
	case 0xd1:
		return 'N', 0x303, true
	case 0xf1:
		return 'n', 0x303, true
	case 0xdd:
		return 'Y', 0x301, true
	case 0xfd:
		return 'y', 0x301, true
	case 0xff, 0x178:
		if r == 0xff {
			return 'y', 0x308, true
		}
		return 'Y', 0x308, true
	case 0xd8:
		return 'O', 0x338, true
	case 0xf8:
		return 'o', 0x338, true
	}
	// Latin Extended-A pairs (upper, lower) in order.
	pairs := []struct {
		start rune
		base  rune
		mark  rune
	}{
		{0x100, 'A', 0x304}, {0x102, 'A', 0x306}, {0x104, 'A', 0x328},
		{0x106, 'C', 0x301}, {0x108, 'C', 0x302}, {0x10a, 'C', 0x307},
		{0x10c, 'C', 0x30c}, {0x10e, 'D', 0x30c}, {0x112, 'E', 0x304},
		{0x114, 'E', 0x306}, {0x116, 'E', 0x307}, {0x118, 'E', 0x328},
		{0x11a, 'E', 0x30c}, {0x11c, 'G', 0x302}, {0x11e, 'G', 0x306},
		{0x120, 'G', 0x307}, {0x122, 'G', 0x327}, {0x124, 'H', 0x302},
		{0x128, 'I', 0x303}, {0x12a, 'I', 0x304}, {0x12c, 'I', 0x306},
		{0x12e, 'I', 0x328}, {0x134, 'J', 0x302}, {0x136, 'K', 0x327},
		{0x139, 'L', 0x301}, {0x13b, 'L', 0x327}, {0x13d, 'L', 0x30c},
		{0x143, 'N', 0x301}, {0x145, 'N', 0x327}, {0x147, 'N', 0x30c},
		{0x14c, 'O', 0x304}, {0x14e, 'O', 0x306}, {0x150, 'O', 0x30b},
		{0x154, 'R', 0x301}, {0x156, 'R', 0x327}, {0x158, 'R', 0x30c},
		{0x15a, 'S', 0x301}, {0x15c, 'S', 0x302}, {0x15e, 'S', 0x327},
		{0x160, 'S', 0x30c}, {0x162, 'T', 0x327}, {0x164, 'T', 0x30c},
		{0x168, 'U', 0x303}, {0x16a, 'U', 0x304}, {0x16c, 'U', 0x306},
		{0x16e, 'U', 0x30a}, {0x170, 'U', 0x30b}, {0x172, 'U', 0x328},
		{0x174, 'W', 0x302}, {0x176, 'Y', 0x302}, {0x179, 'Z', 0x301},
		{0x17b, 'Z', 0x307}, {0x17d, 'Z', 0x30c},
	}
	for _, p := range pairs {
		if r == p.start {
			return p.base, p.mark, true
		}
		if r == p.start+1 {
			return p.base + 'a' - 'A', p.mark, true
		}
	}
	if r == 0x130 { // dotted capital I has no lower pair here
		return 'I', 0x307, true
	}
	return 0, 0, false
}

// displayIdentity renders an identity for reports:
// email-shaped and token-shaped labels are identifiers,
// not names, and fold to {redacted} (the workflow
// module's rule). Grouping keeps the real label, so two
// redacted identities stay two identities internally.
func displayIdentity(identity string) string {
	if strings.Contains(identity, "@") || reviewSecretShaped(identity) ||
		reviewCredentialPair(identity) {
		return "{redacted}"
	}
	if models.IsTokenPathSegment(identity) ||
		(len(identity) >= 16 && models.FoldPathSegment(identity) != identity) {
		return "{redacted}"
	}
	return identity
}

// cleanMethod normalises a method for grouping and
// display: the first token, upper-cased; padding, a
// comma or a smuggled second line does not make a new
// method, and a token-shaped "method" is a value riding
// in the method field, never printed verbatim.
func cleanMethod(method string) string {
	method = strings.ReplaceAll(stripControls(method), ",", " ")
	fields := strings.Fields(method)
	if len(fields) == 0 {
		return ""
	}
	upper := strings.ToUpper(fields[0])
	if reviewSecretShaped(upper) || reviewCredentialPair(upper) ||
		models.IsTokenPathSegment(upper) ||
		(len(upper) >= 16 && models.FoldPathSegment(upper) != upper) {
		return "{redacted}"
	}
	return upper
}

// canonicalVariant names a version segment canonically:
// v02, V2 and v2.0 are all v2, v2.01 is v2.1, and the
// glued spellings real APIs ship (api-v1, apiv1,
// version1, ver-1, v1.2.3) are the same variant as v1 /
// v1.2.3. Spelling alone must not fabricate an old/new
// pair, and a glued spelling must not hide one either.
// Only the api/version/ver prefixes glue: orders-v1 keeps
// its resource name, so /orders-v1/list and /users-v2/list
// never merge into one family.
func canonicalVariant(segment string) (string, bool) {
	lowered := strings.ToLower(foldExtraLetters(segment))
	if lowered == "beta" || lowered == "legacy" {
		return lowered, true
	}
	m := versionRe.FindStringSubmatch(lowered)
	if m == nil {
		return "", false
	}
	major := strings.TrimLeft(m[1], "0")
	if major == "" {
		major = "0"
	}
	if m[4] != "" {
		// Stage-suffixed form (v1beta1, v1rc1, and the
		// hyphenated semver spellings v1-rc1 /
		// v1.0.0-rc.1 — 2026-12-29 third pass): the
		// stage digit is required by the pattern, so
		// v2beta stays a route word. Trailing zero
		// components are spelling: v1.0.0-rc.1 and
		// v1rc1 are one variant.
		stage := strings.TrimLeft(m[5], "0")
		if stage == "" {
			stage = "0"
		}
		parts := []string{major}
		for _, part := range m[2:4] {
			if part == "" {
				continue
			}
			trimmed := strings.TrimLeft(part, "0")
			if trimmed == "" {
				trimmed = "0"
			}
			parts = append(parts, trimmed)
		}
		for len(parts) > 1 && parts[len(parts)-1] == "0" {
			parts = parts[:len(parts)-1]
		}
		return "v" + strings.Join(parts, ".") + m[4] + stage, true
	}
	minor := strings.TrimLeft(m[2], "0")
	patch := strings.TrimLeft(m[3], "0")
	if patch != "" {
		if minor == "" {
			minor = "0"
		}
		return "v" + major + "." + minor + "." + patch, true
	}
	if minor == "" {
		return "v" + major, true
	}
	return "v" + major + "." + minor, true
}

// sensitiveSegmentNames are name=value path segment
// names whose value is a credential by construction,
// however short: the value never reaches a template.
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
// credential (client_secret, auth_token, signing_key —
// the suffix rule keeps the next compound covered too).
// Redacting a harmless value (sort_key=...) costs only
// the value half, which is never route structure.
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

// foldSegment renders one surviving path segment for a
// template: ID-shaped collapses to {id}, a sensitive
// name=value keeps only its name, and the shared token
// rule folds the rest.
func foldSegment(seg string) string {
	if isIDShaped(seg) {
		return "{id}"
	}
	if i := strings.Index(seg, "="); i > 0 {
		name := seg[:i]
		normalised := perfReplacer1.Replace(strings.ToLower(name))
		if isSensitiveSegmentName(normalised) {
			if models.FoldPathSegment(name) != name {
				return "{redacted}"
			}
			return name + "={redacted}"
		}
	}
	return models.FoldPathSegment(seg)
}

// normalisedSegments splits a decoded URL path into
// route segments with spelling normalised: backslash
// is a separator, matrix parameters (;jsessionid=...)
// are dropped with their values, dot segments resolve,
// and padding/control characters are stripped. A
// double-encoded segment stays a route word: one
// decoding pass (url.Parse) is the recorded path.
func normalisedSegments(path string) []string {
	segments := []string{}
	for _, raw := range strings.Split(path, "/") {
		for _, seg := range strings.Split(raw, "\\") {
			if i := strings.Index(seg, ";"); i >= 0 {
				seg = seg[:i]
			}
			seg = strings.TrimSpace(stripControls(seg))
			switch seg {
			case "":
				continue
			case ".":
				continue
			case "..":
				if len(segments) > 0 {
					segments = segments[:len(segments)-1]
				}
				continue
			}
			segments = append(segments, seg)
		}
	}
	return segments
}

// parseExchangeURL derives the version-stripped family
// template, the variant and the raw host from one parse
// of the recorded URL: ID-shaped segments collapse to
// {id}, and the first version segment is removed and
// named (canonically) as the variant (unversioned when
// there is none). ok is false for a
// malformed URL, or one with neither host nor path:
// such an exchange names no family, and deprecation
// evidence on it must not verdict a template "/".
func parseExchangeURL(rawURL string) (template, variant, host string, ok bool) {
	parsed, err := url.Parse(browserURLSpelling(rawURL))
	if err != nil {
		parsed, err = parsePercentHostURL(browserURLSpelling(rawURL))
	}
	if err != nil || (parsed.Host == "" && parsed.Path == "") {
		return "/", VariantUnversioned, "", false
	}
	segments := []string{}
	variant = VariantUnversioned
	for _, seg := range normalisedSegments(parsed.Path) {
		if variant == VariantUnversioned {
			if canonical, ok := canonicalVariant(seg); ok {
				variant = canonical
				continue
			}
		}
		segments = append(segments, foldSegment(seg))
	}
	if variant == VariantUnversioned {
		// Version-in-host spelling (v1.example.test vs
		// v2.example.test) is the same sprawl with the
		// version in a subdomain label instead of the
		// path; a path version, when present, wins.
		if hv, ok := hostVariant(parsed.Host); ok {
			variant = hv
		}
	}
	return "/" + strings.Join(segments, "/"), variant, parsed.Host, true
}

// browserURLSpelling rewrites a recorded URL the way a
// browser resolves it (wave 6A, sibling rule): tab and
// newline bytes strip, backslashes are separators for
// http(s) and for a leading \\host authority.
func browserURLSpelling(raw string) string {
	raw = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:") ||
		strings.HasPrefix(raw, `\\`) {
		raw = strings.ReplaceAll(raw, "\\", "/")
	}
	return raw
}

// parsePercentHostURL retries a URL Go rejected for a
// percent-encoded host by decoding plain host characters
// in the authority (wave 6A); anything else stays an
// error, so a malformed recording fabricates no family.
func parsePercentHostURL(raw string) (*url.URL, error) {
	i := strings.Index(raw, "://")
	if i < 0 {
		return nil, &url.Error{Op: "parse", URL: raw, Err: errInvalidHost}
	}
	rest := raw[i+3:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, err := url.PathUnescape(hostport)
	if err != nil || decoded == hostport {
		return nil, &url.Error{Op: "parse", URL: raw, Err: errInvalidHost}
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == '_' || r == ':' || r == '[' || r == ']') {
			return nil, &url.Error{Op: "parse", URL: raw, Err: errInvalidHost}
		}
	}
	return url.Parse(raw[:i+3] + userinfo + decoded + suffix)
}

var errInvalidHost = errorString("invalid host")

type errorString string

func (e errorString) Error() string { return string(e) }

// hostVariant names the version carried by a subdomain
// label above the registrable domain (v1, legacy, beta),
// canonically. The registrable domain's own labels are
// never a version: v1.co.uk is a domain, not a variant.
func hostVariant(host string) (string, bool) {
	hostname, _ := splitHost(host)
	hostname = cleanHostname(hostname)
	if hostname == "" || net.ParseIP(hostname) != nil {
		return "", false
	}
	parts := strings.Split(hostname, ".")
	domainLabels := strings.Count(registrableDomain(host), ".") + 1
	if len(parts) <= domainLabels {
		return "", false
	}
	for _, label := range parts[:len(parts)-domainLabels] {
		if canonical, ok := canonicalVariant(label); ok {
			return canonical, true
		}
	}
	return "", false
}

// splitHost separates a recorded host into hostname
// and port (either may be empty).
func splitHost(host string) (hostname, port string) {
	if h, p, err := net.SplitHostPort(host); err == nil {
		return h, p
	}
	return strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"), ""
}

// cleanHostname lowercases a hostname and drops empty
// labels (trailing dots, doubled dots): spelling does
// not make a new host in the inventory.
func cleanHostname(hostname string) string {
	hostname = strings.ToLower(strings.TrimSpace(stripControls(hostname)))
	if strings.Contains(hostname, ":") {
		return hostname // IP literal: dots are structure
	}
	labels := []string{}
	for _, label := range strings.Split(hostname, ".") {
		if label != "" {
			labels = append(labels, label)
		}
	}
	return strings.Join(labels, ".")
}

// normaliseHost lowercases a host and drops trailing
// dots, keeping any port: spelling does not make a new
// host in the inventory. A token-shaped label is
// redacted: it is a value, not host structure.
func normaliseHost(host string) string {
	hostname, port := splitHost(host)
	hostname = cleanHostname(hostname)
	if net.ParseIP(hostname) == nil {
		labels := strings.Split(hostname, ".")
		for i, label := range labels {
			if reviewSecretShaped(label) || models.IsTokenPathSegment(label) ||
				(len(label) >= 16 && models.FoldPathSegment(label) != label) {
				labels[i] = "{redacted}"
			}
		}
		hostname = strings.Join(labels, ".")
	}
	if strings.Contains(hostname, ":") {
		hostname = "[" + hostname + "]"
	}
	if port != "" {
		return hostname + ":" + port
	}
	return hostname
}

// sharedSuffixes are public-suffix-like endings under
// which each subdomain is a different tenant: the
// registrable domain sits one label above them.
var sharedSuffixes = []string{
	"github.io", "gitlab.io", "herokuapp.com",
	"netlify.app", "vercel.app", "appspot.com",
	"azurewebsites.net", "cloudfront.net",
	"s3.amazonaws.com",
	// Tenant-per-subdomain platforms: alice.blogspot.com
	// and bob.blogspot.com are unrelated services, and
	// grouping them under blogspot.com fabricates an
	// old/new pair across tenants.
	"blogspot.com", "wordpress.com", "firebaseapp.com",
	"web.app", "pages.dev", "workers.dev", "fly.dev",
	"onrender.com", "railway.app", "streamlit.app",
	"hf.space", "gitbook.io", "readthedocs.io",
	"surge.sh", "glitch.me", "replit.dev", "repl.co",
	"deno.dev", "supabase.co", "ngrok.io", "ngrok.app",
	"trycloudflare.com", "githubusercontent.com",
	// One shop per subdomain (<shop>.myshopify.com):
	// pooling shops fabricated an old/new pair across
	// unrelated stores (2026-12-29).
	"myshopify.com",
}

// registrableDomain approximates the registrable domain
// of a host: the last two labels, three under a
// second-level public suffix (example.co.uk), one above
// a shared-hosting suffix (alice.github.io). IP hosts
// and single labels are their own domain; a hostless
// recording groups under "". Families group within one
// registrable domain, so no verdict is assembled across
// unrelated services.
func registrableDomain(host string) string {
	hostname, _ := splitHost(host)
	hostname = cleanHostname(hostname)
	if hostname == "" || net.ParseIP(hostname) != nil {
		return hostname
	}
	parts := strings.Split(hostname, ".")
	if len(parts) <= 2 {
		return hostname
	}
	// API Gateway hosts are tenant-per-subdomain with a
	// region label inside the suffix
	// (<api-id>.execute-api.<region>.amazonaws.com), so
	// no fixed sharedSuffixes entry can name them: the
	// whole host is the registrable domain, and v1 on
	// one customer's API never pools with v2 on
	// another's (2026-12-28).
	for i, label := range parts {
		if label == "execute-api" && i >= 1 &&
			(strings.HasSuffix(hostname, ".amazonaws.com") ||
				strings.HasSuffix(hostname, ".amazonaws.com.cn")) {
			return hostname
		}
		// Lambda function URLs are likewise tenant-per-host
		// with a region label inside the suffix
		// (<id>.lambda-url.<region>.on.aws): pooling them
		// under on.aws fabricated an old/new pair across
		// unrelated functions (2026-12-29).
		if label == "lambda-url" && i >= 1 &&
			strings.HasSuffix(hostname, ".on.aws") {
			return hostname
		}
	}
	for _, suffix := range sharedSuffixes {
		if strings.HasSuffix(hostname, "."+suffix) {
			n := strings.Count(suffix, ".") + 2
			if len(parts) > n {
				return strings.Join(parts[len(parts)-n:], ".")
			}
			return hostname
		}
	}
	// example.co.uk / example.com.au: a two-letter TLD
	// under a generic second level keeps three labels.
	switch parts[len(parts)-2] {
	case "co", "com", "org", "net", "ac", "gov", "edu",
		// example.ne.jp / .or.jp / .ad.jp / .ed.jp /
		// .gr.jp / .go.jp / .lg.jp, example.sch.uk,
		// example.mil.uk, example.nhs.uk: the second
		// level is registry structure, not a tenant, so
		// the registrable domain is three labels.
		"ne", "or", "ad", "ed", "gr", "go", "lg",
		"sch", "mil", "nhs":
		if len(parts[len(parts)-1]) == 2 {
			return strings.Join(parts[len(parts)-3:], ".")
		}
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

// isNonProdHost reports whether the host's subdomain
// labels (the labels above its registrable domain)
// carry a non-production marker. IP hosts and bare or
// registrable domains are never non-production by this
// rule: staging.co.uk is a domain, not a staging
// subdomain.
func isNonProdHost(host string) bool {
	hostname, _ := splitHost(host)
	hostname = cleanHostname(hostname)
	if hostname == "" || net.ParseIP(hostname) != nil {
		return false
	}
	parts := strings.Split(hostname, ".")
	domainLabels := strings.Count(registrableDomain(host), ".") + 1
	if len(parts) <= domainLabels {
		return false
	}
	for _, label := range parts[:len(parts)-domainLabels] {
		// Underscore-affixed labels (staging_eu,
		// api_staging) carry the marker as one part,
		// as do hyphen components in any position
		// (api-staging-eu, 2026-12-28). Whole
		// components only: contest is not test.
		parts := strings.FieldsFunc(label,
			func(r rune) bool { return r == '_' || r == '-' })
		for i, part := range parts {
			if nonProdMarkers[part] {
				return true
			}
			// Hyphenated/underscored spellings of a
			// glued marker (pre-prod, non_prod,
			// api-pre-prod-eu) split into pieces
			// that are not markers alone; the
			// adjacent pair rejoined is
			// (2026-12-28).
			if i+1 < len(parts) &&
				(part == "pre" || part == "non") && parts[i+1] == "prod" {
				return true
			}
			for marker := range nonProdMarkers {
				if rest, ok := strings.CutPrefix(part, marker); ok &&
					rest != "" && numericRe.MatchString(rest) {
					return true
				}
			}
		}
		if nonProdMarkers[label] {
			return true
		}
		for marker := range nonProdMarkers {
			if strings.HasPrefix(label, marker+"-") || strings.HasSuffix(label, "-"+marker) {
				return true
			}
			// Numbered instances (staging2, dev2, qa1)
			// are the same marker with a digit suffix;
			// a letter suffix is a different word
			// (devops is not dev).
			if rest, ok := strings.CutPrefix(label, marker); ok &&
				rest != "" && numericRe.MatchString(rest) {
				return true
			}
		}
	}
	return false
}

// deprecatedResponse reports whether the exchange
// carries deprecation evidence: a Deprecation or Sunset
// response header present, or a JSON response body with
// a "deprecated": true key. Header values are never
// recorded; presence is the evidence, except an
// explicit Deprecation false, which is evidence of the
// opposite.
func deprecatedResponse(ex models.Exchange) bool {
	// A Deprecation header carrying an explicit false
	// (RFC 9745 structured-field boolean: "false" or
	// "?0") states the resource is NOT deprecated;
	// presence alone fabricated the verdict (Lane AC,
	// 2026-12-23). Only that exact value is read, and
	// never recorded; a redacted/empty value still
	// counts as presence, as before.
	for _, h := range ex.ResponseHeaders {
		if !h.Present ||
			!strings.EqualFold(strings.TrimSpace(foldExtraLetters(h.Name)), "deprecation") {
			continue
		}
		if v := strings.ToLower(strings.TrimSpace(h.Value)); v != "false" && v != "?0" {
			return true
		}
	}
	for _, h := range ex.ResponseHeaders {
		if h.Present &&
			strings.EqualFold(strings.TrimSpace(foldExtraLetters(h.Name)), "sunset") {
			return true
		}
	}
	if ex.ResponseBody == "" {
		return false
	}
	// A huge body with no marker spelling is not parsed
	// at all. An escaped key ("depre\u0063ated") carries
	// a \u escape, so that spelling still parses.
	if !containsFoldASCII(ex.ResponseBody, "deprecated") &&
		!containsFoldExtra(ex.ResponseBody, "deprecated") &&
		!strings.Contains(ex.ResponseBody, `\u`) {
		return false
	}
	// A UTF-8 BOM is transport spelling a JSON stack
	// skips, not a different body (wave 6A).
	body := strings.TrimPrefix(ex.ResponseBody, "\ufeff")
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		return false
	}
	return hasDeprecatedTrue(parsed, 0)
}

// containsFoldASCII reports whether s contains the
// lowercase ASCII needle, case-insensitively, without
// allocating a lowered copy of a possibly huge body.
func containsFoldASCII(s, needle string) bool {
	for i := 0; i+len(needle) <= len(s); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			c := s[i+j]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func hasDeprecatedTrue(value any, depth int) bool {
	if depth > 4 {
		return false
	}
	switch v := value.(type) {
	case *jsonx.Object:
		for key, child := range v.Values {
			if strings.EqualFold(foldExtraLetters(key), "deprecated") {
				// APIs in the wild emit the marker as a
				// string or a number as often as a bool.
				switch v := child.(type) {
				case bool:
					if v {
						return true
					}
				case string:
					if strings.EqualFold(strings.TrimSpace(v), "true") {
						return true
					}
				case json.Number:
					// 1, 1.0 and 1e0 are one value.
					if f, err := v.Float64(); err == nil && f == 1 {
						return true
					}
				}
			}
			if hasDeprecatedTrue(child, depth+1) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if hasDeprecatedTrue(child, depth+1) {
				return true
			}
		}
	}
	return false
}

// Entry is one family's zombie-API inventory row.
type Entry struct {
	Template    string // version-stripped, ID-collapsed path template
	Methods     []string
	Verdict     string
	Oldest      string // oldest versioned variant (the served older one on the old-version verdict), "" when none
	Newest      string // newest versioned variant, "" when none
	NonProdHost string // non-production host, "" when none
	ProdHost    string // production-looking host, "" when none
	Deprecated  bool
	Identities  []string
	Hits        int
	Statuses    []int
	// LowTraffic marks a family seen exactly once in a
	// recording large enough to judge rarity (see
	// lowTrafficMinExchanges): a single hit there could
	// be a canary route or a rarely-used endpoint rather
	// than a forgotten one, so the Detail says so.
	LowTraffic bool
}

// lowTrafficMinExchanges is the recording size above
// which a single-hit family counts as low-traffic. In a
// smaller recording every family is rare by construction,
// so no judgement is made there.
const lowTrafficMinExchanges = 50

// displayField renders one interpolated Detail field on
// a single line, however the entry was constructed.
func displayField(s string) string {
	s = strings.Join(strings.Fields(stripControls(s)), " ")
	if strings.Contains(s, "/") {
		parts := strings.Split(s, "/")
		for i, seg := range parts {
			if strings.Contains(seg, "@") || reviewSecretShaped(seg) ||
				reviewCredentialPair(seg) {
				parts[i] = "{redacted}"
			}
		}
		return strings.Join(parts, "/")
	}
	if strings.Contains(s, "@") || reviewSecretShaped(s) ||
		reviewCredentialPair(s) {
		return "{redacted}"
	}
	return s
}

// displayList renders a Detail list, "none" when empty
// rather than a blank.
func displayList(list []string) string {
	cleaned := dedupeReview(list)
	if len(cleaned) == 0 {
		return "none"
	}
	return strings.Join(cleaned, ", ")
}

// Detail explains the entry in one sentence, value-free.
func (e Entry) Detail() string {
	if e.Hits < 0 {
		e.Hits = 0
	}
	// A hand-built verdict without its evidence fields
	// claims nothing (review 2026-12-26).
	switch e.Verdict {
	case VerdictDeprecatedServed:
		if !e.Deprecated {
			e.Verdict = ""
		}
	case VerdictOldVersionServed:
		if e.Oldest == "" || e.Newest == "" ||
			versionRank(e.Oldest) < 0 ||
			versionRank(e.Oldest) >= versionRank(e.Newest) {
			e.Verdict = ""
		}
	case VerdictNonProdHost:
		if e.NonProdHost == "" || e.ProdHost == "" ||
			e.NonProdHost == e.ProdHost {
			e.Verdict = ""
		}
	}
	seen := fmt.Sprintf("%d hit(s), methods %s, identities %s, statuses %s",
		e.Hits, displayList(e.Methods), displayList(e.Identities), joinStatuses(e.Statuses))
	fix := "fix if confirmed: retire the old version deliberately with a sunset date, route all traffic through the gateway inventory, and require a spec entry for every route in CI"
	note := ""
	if e.LowTraffic {
		note = " — seen once in a large recording: could be a canary or a rarely-hit route, confirm it is not intentional before retiring"
	}
	switch e.Verdict {
	case VerdictDeprecatedServed:
		return fmt.Sprintf("%s is served with deprecation evidence (Deprecation/Sunset header or deprecated marker in the response) (%s) — signal only: the endpoint is marked end-of-life yet still answers; %s%s",
			displayField(e.Template), seen, fix, note)
	case VerdictOldVersionServed:
		return fmt.Sprintf("%s is served under versions %s to %s and the oldest version %s still serves successes (%s) — signal only: an old version stays live after its replacement shipped; %s%s",
			displayField(e.Template), displayField(e.Oldest), displayField(e.Newest), displayField(e.Oldest), seen, fix, note)
	case VerdictNonProdHost:
		return fmt.Sprintf("%s is served from non-production host %s as well as %s (%s) — signal only: a staging/dev host answers the same family; check it carries no production data and the same controls; %s%s",
			displayField(e.Template), displayField(e.NonProdHost), displayField(e.ProdHost), seen, fix, note)
	default:
		// A hand-built entry with no (or an unknown)
		// verdict must not be dressed up as a non-prod
		// finding it never made.
		return fmt.Sprintf("%s has no zombie verdict (%s) — signal only: no deprecation, old-version or non-production-host evidence recorded; %s%s",
			displayField(e.Template), seen, fix, note)
	}
}

func joinStatuses(statuses []int) string {
	seen := map[int]bool{}
	parts := []string{}
	for _, s := range statuses {
		if s >= 100 && s <= 599 && !seen[s] {
			seen[s] = true
			parts = append(parts, fmt.Sprintf("%d", s))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories zombie APIs in the recordings:
// one entry per family with deprecation evidence, a
// still-served old version, or non-production-host
// sprawl, loudest verdict first, then template order.
func Analyze(exchanges []models.Exchange) []Entry {
	type versionAgg struct {
		successes  int
		hits       int
		deprecated bool
	}
	type agg struct {
		template   string
		methods    map[string]bool
		identities map[string]bool
		statuses   map[int]bool
		versions   map[string]*versionAgg
		deprecated bool
		nonProd    map[string]bool
		prod       map[string]bool
		hits       int
	}
	// Families group within one registrable domain:
	// the same template on unrelated hosts is different
	// services, and no verdict is assembled across them.
	type familyKey struct {
		domain   string
		template string
	}
	families := map[familyKey]*agg{}
	for _, ex := range exchanges {
		template, variant, host, ok := parseExchangeURL(ex.URL)
		if !ok {
			continue
		}
		key := familyKey{domain: registrableDomain(host), template: template}
		a, ok := families[key]
		if !ok {
			a = &agg{
				template:   template,
				methods:    map[string]bool{},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				versions:   map[string]*versionAgg{},
				nonProd:    map[string]bool{},
				prod:       map[string]bool{},
			}
			families[key] = a
		}
		a.hits++
		if method := cleanMethod(ex.Method); method != "" {
			a.methods[method] = true
		}
		if identity := cleanIdentity(ex.IdentityLabel); identity != "" {
			a.identities[identity] = true
		}
		a.statuses[ex.Status] = true
		va, ok := a.versions[variant]
		if !ok {
			va = &versionAgg{}
			a.versions[variant] = va
		}
		va.hits++
		if isSuccess(ex.Status) {
			va.successes++
		}
		if deprecatedResponse(ex) {
			a.deprecated = true
			va.deprecated = true
		}
		if host != "" && isSuccess(ex.Status) {
			if isNonProdHost(host) {
				a.nonProd[normaliseHost(host)] = true
			} else {
				a.prod[normaliseHost(host)] = true
			}
		}
	}
	out := []Entry{}
	for _, a := range families {
		// Oldest/newest versioned variants, by rank.
		// Ranks are computed once, not per comparison:
		// a recording with thousands of distinct version
		// spellings must not re-run the regex in the sort.
		versioned := []string{}
		ranks := map[string]int{}
		for variant := range a.versions {
			if r := versionRank(variant); r >= 0 {
				versioned = append(versioned, variant)
				ranks[variant] = r
			}
		}
		sort.Slice(versioned, func(i, j int) bool {
			if ranks[versioned[i]] != ranks[versioned[j]] {
				return ranks[versioned[i]] < ranks[versioned[j]]
			}
			return versioned[i] < versioned[j]
		})
		var oldest, newest string
		oldServed := false
		servedOlder := ""
		if len(versioned) >= 2 {
			oldest, newest = versioned[0], versioned[len(versioned)-1]
			// Wave 6A: any older-than-newest variant
			// still serving is the zombie shape, not
			// only the oldest — a retired v1 must not
			// hide a served v2 beside v3. Lane AC: the
			// newest variant must itself serve: a v2
			// seen only refusing (404/403) is a probe or
			// an undeployed replacement, and "old version
			// stays live after its replacement shipped"
			// was fabricated from it.
			for _, variant := range versioned[:len(versioned)-1] {
				if a.versions[newest].successes == 0 {
					break
				}
				if a.versions[variant].successes > 0 {
					oldServed = true
					servedOlder = variant
					break
				}
			}
		}
		// Wave 6A: deprecation evidence and the success
		// must belong to the same variant. Evidence on a
		// refused v1 plus a served v2 is a healthy
		// migration, not a deprecated endpoint serving.
		deprecatedServed := false
		for _, va := range a.versions {
			if va.deprecated && va.successes > 0 {
				deprecatedServed = true
				break
			}
		}
		nonProdHost, prodHost := "", ""
		if len(a.nonProd) > 0 && len(a.prod) > 0 {
			nonProdHost = sortedKeys(a.nonProd)[0]
			prodHost = sortedKeys(a.prod)[0]
		}
		e := Entry{
			Template:    a.template,
			Methods:     sortedKeys(a.methods),
			Identities:  displayIdentities(a.identities),
			Statuses:    sortedStatuses(a.statuses),
			Hits:        a.hits,
			Oldest:      oldest,
			Newest:      newest,
			NonProdHost: nonProdHost,
			ProdHost:    prodHost,
			Deprecated:  a.deprecated,
			LowTraffic:  len(exchanges) >= lowTrafficMinExchanges && a.hits == 1,
		}
		switch {
		case deprecatedServed:
			e.Verdict = VerdictDeprecatedServed
		case oldServed:
			e.Verdict = VerdictOldVersionServed
			// Oldest names the served older variant
			// so the Detail's claim stays true when
			// the true oldest is already retired.
			e.Oldest = servedOlder
		case nonProdHost != "":
			e.Verdict = VerdictNonProdHost
		default:
			continue
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].Verdict) != rank(out[j].Verdict) {
			return rank(out[i].Verdict) < rank(out[j].Verdict)
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		// Same template on several domains: order by the
		// remaining observable fields so reversed input
		// and map order cannot change the output. Entries
		// equal on all of these are interchangeable.
		a, b := out[i], out[j]
		if a.Oldest != b.Oldest {
			return a.Oldest < b.Oldest
		}
		if a.Newest != b.Newest {
			return a.Newest < b.Newest
		}
		if a.NonProdHost != b.NonProdHost {
			return a.NonProdHost < b.NonProdHost
		}
		if a.ProdHost != b.ProdHost {
			return a.ProdHost < b.ProdHost
		}
		if a.Hits != b.Hits {
			return a.Hits < b.Hits
		}
		if aj, bj := strings.Join(a.Identities, ","), strings.Join(b.Identities, ","); aj != bj {
			return aj < bj
		}
		if aj, bj := strings.Join(a.Methods, ","), strings.Join(b.Methods, ","); aj != bj {
			return aj < bj
		}
		return joinStatuses(a.Statuses) < joinStatuses(b.Statuses)
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictDeprecatedServed:
		return 0
	case VerdictOldVersionServed:
		return 1
	default:
		return 2
	}
}

// displayIdentities renders the identity set for a
// report, redacting identifier-shaped labels and
// de-duplicating the redactions.
func displayIdentities(set map[string]bool) []string {
	seen := map[string]bool{}
	for identity := range set {
		seen[displayIdentity(identity)] = true
	}
	return sortedKeys(seen)
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Ints(out)
	return out
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("-", "", "_", "")
