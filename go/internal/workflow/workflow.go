// Package workflow is the workflow-context (state-transition)
// inventory over recorded traffic: Week 2 day 1 (2026-12-09),
// from that day's research note
// (hidden_files/research/research-2026-12-09.md).
//
// The BOLA taxonomy built from 84 confirmed bug-bounty reports
// (APIsec Research Labs, 2026) names Workflow-Context as one of
// the smaller families, and state-changing operations overall
// are 46.4% of confirmed cases. The verb-based actionlevel
// inventory catches PUT/PATCH/DELETE on an object, but the
// commonest state-changing shape in real APIs is an action
// route — POST /orders/{id}/cancel, POST /invoices/{id}/refund
// — which looks like a harmless POST create to a verb scan.
//
// This module inventories those routes: a state-changing
// method (POST/PUT/PATCH/DELETE) whose path carries a known
// transition word as a segment (or hyphen/underscore part of
// one). Per template it records the transitions seen, the
// identities served and refused, the distinct object IDs, and
// whether the same object was transitioned by more than one
// identity.
//
// Verdicts per template:
//   - transition_cross_identity_served: the same object ID was
//     served a transition to at least two identities — the
//     workflow-context shape worth a Week 3 probe first.
//   - transition_served: transitions served, but no object
//     crossed identities in the recordings.
//   - transition_refused_only: every recorded transition was
//     refused (401/403/404).
//
// Grouping is by (host, template): the same path on two
// hosts is two object spaces, and ancestor ID segments
// scope the object key, so neither a cross-host nor a
// cross-tenant ID collision can fabricate a cross verdict.
// Identity labels are whitespace-normalised and an unnamed
// recording cannot prove a cross; matrix-parameter and
// name=value values never reach a template, and control
// characters render as %XX escapes, never raw lines.
//
// A flag is a signal, not a finding — the standing rule of
// every inventory module. A shared workspace legitimately lets
// two members cancel the same order; recordings cannot tell a
// grant from a missing check. Ownership and the Week 4 oracle
// decide. Object ID values are counted, never listed.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package workflow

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

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictCrossServed = "transition_cross_identity_served"
	VerdictServed      = "transition_served"
	VerdictRefusedOnly = "transition_refused_only"
	// VerdictInconclusive: nothing served and not every
	// transition refused (e.g. 500s) — never label an
	// erroring endpoint as safely refusing.
	VerdictInconclusive = "transition_inconclusive"
)

// Transitions is the known state-transition vocabulary matched
// against path segments.
var Transitions = map[string]bool{
	"accept": true, "activate": true, "approve": true,
	"archive": true, "assign": true, "ban": true,
	"cancel": true, "checkout": true, "close": true,
	"complete": true, "confirm": true, "deactivate": true,
	"decline": true, "deliver": true, "demote": true,
	"disable": true, "enable": true, "expire": true,
	"lock": true, "pay": true, "promote": true,
	"publish": true, "refund": true, "reject": true,
	"release": true, "renew": true, "reopen": true,
	"restore": true, "revoke": true, "share": true, "ship": true,
	"submit": true, "suspend": true, "transfer": true,
	"unarchive": true, "unassign": true, "unban": true,
	"unlock": true, "unpublish": true, "unsuspend": true,
	"verify": true, "withdraw": true,
}

var stateChanging = map[string]bool{
	"POST": true, "PUT": true, "PATCH": true, "DELETE": true,
}

func isIDSegment(seg string) bool {
	if uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg) || opaqueIDSegment(seg) {
		return true
	}
	// Signed numeric IDs (-1001, +1001) are ID values too;
	// printing one verbatim would leak it (wave 5B: the
	// plus spelling also split the route from 1001).
	return len(seg) > 1 && (seg[0] == '-' || seg[0] == '+') &&
		numericRe.MatchString(seg[1:])
}

// canonicalObjectKey lower-cases the hex identifier shapes
// that are case-insensitive by definition (UUID, 24-hex
// ObjectId, 32+ hex digests/tokens), so the upper- and
// lower-case spellings of one object merge. Shorter or
// non-hex opaque IDs stay case-sensitive: a base62 ID that
// happens to use only hex characters must not merge with a
// differently-cased distinct ID.
// isIDName reports whether a name=value name declares
// an object identifier: id, uuid, guid, or a compound
// ending in _id / -id / Id (order_id, userId). A plain
// word merely ending in the letters "id" (valid) is not.
func isIDName(name string) bool {
	switch strings.ToLower(name) {
	case "id", "uuid", "guid":
		return true
	}
	return strings.HasSuffix(name, "_id") ||
		strings.HasSuffix(name, "-id") ||
		strings.HasSuffix(name, "Id") ||
		strings.HasSuffix(name, "_uuid") ||
		strings.HasSuffix(name, "-uuid")
}

func canonicalObjectKey(seg string) string {
	// A leading '+' on a short numeric ID is spelling, not
	// identity: +1001 is object 1001. An E.164-length
	// +14155552671 keeps its '+' (the plus is part of the
	// phone identity, pinned 2026-12-19), and a leading
	// '-' stays: -1001 is a different object (wave 5B).
	if len(seg) > 1 && len(seg) <= 11 && seg[0] == '+' &&
		numericRe.MatchString(seg[1:]) {
		seg = seg[1:]
	}
	if uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) {
		return strings.ToLower(seg)
	}
	if len(seg) >= 32 {
		hex := true
		for i := 0; i < len(seg); i++ {
			if !isHexByte(seg[i]) {
				hex = false
				break
			}
		}
		if hex {
			return strings.ToLower(seg)
		}
	}
	return seg
}

func isHexByte(b byte) bool {
	return ('0' <= b && b <= '9') || ('a' <= b && b <= 'f') || ('A' <= b && b <= 'F')
}

// escapeControls renders control characters (and the
// Unicode line/paragraph separators) as visible escapes, so
// a decoded %0a/%1b segment or a hostile label cannot
// inject extra report lines or terminal escapes.
func escapeControls(s string) string {
	if !strings.ContainsFunc(s, isControlRune) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "%%%02x", r)
		case isControlRune(r):
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isControlRune(r rune) bool {
	return r < 0x20 || r == 0x7f || isFormatRune(r)
}

// isFormatRune covers invisible format/bidi characters:
// zero-width, bidi controls, soft hyphen, variation
// selectors. ASCII controls are not format chars; they
// keep their %XX escaping and whitespace collapsing.
func isFormatRune(r rune) bool {
	return r == '\u00ad' || r == '\u061c' || r == '\u180e' ||
		(r >= '\u200b' && r <= '\u200f') ||
		(r >= '\u2028' && r <= '\u202e') ||
		(r >= '\u2060' && r <= '\u2064') ||
		(r >= '\u2066' && r <= '\u2069') || r == '\ufeff' ||
		(r >= '\ufe00' && r <= '\ufe0f')
}

// homoglyphs folds letters that imitate ASCII (Cyrillic and
// Greek lookalikes) to the letter they render as, so a
// transition word or identity cannot hide behind a swapped
// code point.
var homoglyphs = map[rune]rune{
	'\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
	'\u0441': 'c', '\u0445': 'x', '\u0443': 'y', '\u043a': 'k',
	'\u0456': 'i', '\u0455': 's', '\u0458': 'j',
	'\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K',
	'\u041c': 'M', '\u041d': 'H', '\u041e': 'O', '\u0420': 'P',
	'\u0421': 'C', '\u0422': 'T', '\u0425': 'X',
	'\u03bf': 'o', '\u03b1': 'a', '\u03b5': 'e', '\u03b9': 'i',
	'\u03ba': 'k', '\u03bd': 'v', '\u03c1': 'p', '\u03c4': 't',
	'\u03c7': 'x', '\u03c9': 'w',
}

// foldLookalikes maps fullwidth and homoglyph spellings to
// the plain ASCII they render as and drops format/bidi
// characters, so "can\u200bcel", the fullwidth spelling and
// the Cyrillic-\u0430 spelling are the one route "cancel".
func foldLookalikes(s string) string {
	changed := false
	for _, r := range s {
		if r >= 0xff01 && r <= 0xff5e || homoglyphs[r] != 0 || isFormatRune(r) {
			changed = true
			break
		}
	}
	if !changed {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			b.WriteRune(r - 0xfee0)
		case homoglyphs[r] != 0:
			b.WriteRune(homoglyphs[r])
		case isFormatRune(r):
			// dropped: invisible bytes are not route structure
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// normalizeIdentity collapses padding and internal
// whitespace runs (line breaks included) and neutralises
// commas, which would forge extra names in Detail's
// comma-joined list. " alice " is alice; an all-whitespace
// label normalises to "" (unknown). Case still
// distinguishes identities.
func normalizeIdentity(label string) string {
	label = foldLookalikes(label)
	label = strings.Map(func(r rune) rune {
		if isControlRune(r) || r == ',' {
			return ' '
		}
		return r
	}, label)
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

// normalizeMethod trims recording padding around a method
// and folds lookalike spellings (fullwidth ＰＯＳＴ, a
// Cyrillic letter) to the ASCII verb they render as;
// internal junk ("PO ST", "POST\nFAKE") still fails the
// state-changing lookup.
func normalizeMethod(method string) string {
	return strings.ToUpper(strings.TrimSpace(foldLookalikes(method)))
}

// canonicalHost renders the grouping host: lower-cased,
// trailing dot dropped, the scheme's default port dropped,
// userinfo never included. "" for a relative URL (unknown
// host groups separately rather than merging with a known
// one and fabricating a cross).
func canonicalHost(parsed *url.URL) (display, key string) {
	hostname := strings.ToLower(parsed.Hostname())
	// Legacy IPv4 spellings (127.1, 0x7f000001) and
	// loopback spellings (localhost, 127.0.0.1, ::1) name
	// one host/object space; splitting them missed the
	// cross (sibling actionlevel rule, 2026-12-23 review).
	if ip := parseInetAton(hostname); ip != nil {
		hostname = ip.String()
	}
	if ip := net.ParseIP(hostname); ip != nil {
		if ip.IsLoopback() {
			hostname = "localhost"
		} else if v4 := ip.To4(); v4 != nil {
			hostname = v4.String()
		} else {
			hostname = ip.String()
		}
	}
	if !strings.Contains(hostname, ":") {
		// Empty labels (trailing dots, doubled dots) are
		// spelling, not a second host/object space.
		labels := []string{}
		for _, label := range strings.Split(hostname, ".") {
			if label != "" {
				labels = append(labels, label)
			}
		}
		hostname = strings.Join(labels, ".")
	}
	if hostname == "" {
		return "", ""
	}
	// A token-shaped label (a secret riding in a subdomain)
	// never reaches a report; the grouping key keeps the
	// real host so two token subdomains stay two object
	// spaces and cannot fabricate a cross verdict.
	displayHost := hostname
	if !strings.Contains(hostname, ":") {
		labels := strings.Split(hostname, ".")
		for i, label := range labels {
			if secretPrefixValue(label) || models.IsTokenPathSegment(label) ||
				(len(label) >= 16 && models.FoldPathSegment(label) != label) {
				labels[i] = "{redacted}"
			}
		}
		displayHost = strings.Join(labels, ".")
	}
	if strings.Contains(hostname, ":") {
		hostname = "[" + hostname + "]"
		displayHost = hostname
	}
	port := parsed.Port()
	if port != "" {
		// Leading-zero ports are spelling: :0443 is the
		// https default, :08080 is :8080.
		if n, err := strconv.Atoi(port); err == nil {
			port = strconv.Itoa(n)
			if (strings.EqualFold(parsed.Scheme, "http") && n == 80) ||
				(strings.EqualFold(parsed.Scheme, "https") && n == 443) {
				port = ""
			}
		}
	}
	if port == "" {
		return displayHost, hostname
	}
	return displayHost + ":" + port, hostname + ":" + port
}

// parseInetAton parses the legacy IPv4 spellings browsers
// still resolve (127.1, 2130706433, 0x7f000001,
// 0177.0.0.1) to the dotted quad they name. nil for
// anything that is not exactly such a spelling.
func parseInetAton(host string) net.IP {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil
		}
		base := 10
		digits := part
		switch {
		case strings.HasPrefix(part, "0x"):
			base, digits = 16, part[2:]
		case len(part) > 1 && part[0] == '0':
			base = 8
		}
		if digits == "" {
			return nil
		}
		n, err := strconv.ParseUint(digits, base, 64)
		if err != nil {
			return nil
		}
		values[i] = n
	}
	if len(parts) == 4 && values[0] <= 255 && values[1] <= 255 && values[2] <= 255 && values[3] <= 255 {
		plain := true
		for _, part := range parts {
			if strings.HasPrefix(part, "0x") || len(part) > 1 && part[0] == '0' {
				plain = false
			}
		}
		if plain {
			return nil
		}
	}
	for _, n := range values[:len(values)-1] {
		if n > 255 {
			return nil
		}
	}
	last := values[len(values)-1]
	remaining := 4 - (len(values) - 1)
	if last >= uint64(1)<<(8*remaining) {
		return nil
	}
	ip := make(net.IP, 4)
	for i, n := range values[:len(values)-1] {
		ip[i] = byte(n)
	}
	for i := 0; i < remaining; i++ {
		ip[3-i] = byte(last >> (8 * i))
	}
	return ip
}

// decodePercentHost decodes a percent-encoded host
// (%6cab is lab to a browser; Go's parser rejects the
// escape outright, which dropped the whole exchange).
// Only the host, and only when the result is plain host
// characters.
func decodePercentHost(rawURL string) string {
	prefix := 0
	if i := strings.Index(rawURL, "://"); i > 0 && !strings.ContainsAny(rawURL[:i], "/?#") {
		prefix = i + 3
	} else if strings.HasPrefix(rawURL, "//") {
		prefix = 2
	} else {
		return rawURL
	}
	rest := rawURL[prefix:]
	end := len(rest)
	for i, r := range rest {
		if r == '/' || r == '?' || r == '#' {
			end = i
			break
		}
	}
	hostport := rest[:end]
	at := strings.LastIndex(hostport, "@")
	host := hostport[at+1:]
	if strings.HasPrefix(host, "[") || !strings.Contains(host, "%") {
		return rawURL
	}
	name, port, hasPort := strings.Cut(host, ":")
	decoded, err := url.PathUnescape(name)
	if err != nil || decoded == name {
		return rawURL
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '-' || r == '.' || r == '_' || r > 127) {
			return rawURL
		}
	}
	rebuilt := decoded
	if hasPort {
		rebuilt += ":" + port
	}
	return rawURL[:prefix] + hostport[:at+1] + rebuilt + rest[end:]
}

// secretPrefixValue reports a short provider key by its
// known prefix (wave5 2026-12-30): the length/token rules
// let gsk_…/SG.…/hvs.… print verbatim as identity, host
// label and template segment.
func secretPrefixValue(s string) bool {
	lower := strings.ToLower(strings.TrimLeft(s, "([{<\"'"))
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "whsec_", "npm_", "hf_",
		"pypi-", "xoxe-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
		"github_pat_", "glpat-", "glrt-", "xoxb-", "xoxp-", "xoxa-",
		"xoxr-", "xoxs-", "xapp-", "gsk_", "xai-", "sg.", "shpat_",
		"shpca_", "shppa_", "shpss_", "ya29.", "dop_v1_", "doo_v1_",
		"dor_v1_", "r8_", "pplx-", "sq0atp-", "sq0csp-", "hvs.",
		"hvb.", "gocspx-", "akia", "asia", "aiza",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
		for _, sep := range []string{"-", "_", ".", "=", ":", "|", ","} {
			if strings.Contains(lower, sep+prefix) {
				return true
			}
		}
	}
	return false
}

// displayIdentity renders an identity label for reports:
// email-shaped and token-shaped labels are identifiers,
// not names, and fold to {redacted}. The internal identity
// stays distinct, so cross counting is unaffected.
func displayIdentity(identity string) string {
	redact := false
	if i := strings.Index(identity, "@"); i > 0 &&
		strings.Contains(identity[i:], ".") {
		redact = true
	}
	if secretPrefixValue(identity) || models.IsTokenPathSegment(identity) ||
		(len(identity) >= 16 && models.FoldPathSegment(identity) != identity) {
		redact = true
	}
	if !redact {
		return identity
	}
	// A short hash keeps distinct redacted identities
	// distinct in ServedBy instead of collapsing to one.
	sum := sha256.Sum256([]byte(identity))
	return "{redacted}~" + hex.EncodeToString(sum[:4])
}

// effectiveMethod resolves method-override tunnelling: a
// recorded GET/POST carrying _method / method_override
// (query) or an override header naming a state-changing
// verb performed that verb, whatever the recorded method
// says. Overrides only ever upgrade to state-changing; a
// safe or junk override leaves the recorded method alone.
func effectiveMethod(ex models.Exchange) string {
	method := normalizeMethod(ex.Method)
	if stateChanging[method] {
		return method
	}
	// Candidates are tried in a fixed priority order —
	// _method, then method_override, then the override
	// headers — and the first state-changing one wins.
	// Iterating the query map made competing spellings
	// (_method=DELETE&_METHOD=GET) nondeterministic, and
	// a junk query value must not block a real header
	// override behind it.
	raw := decodePercentHost(wsStripReplacer.Replace(strings.TrimSpace(ex.URL)))
	if parsed, err := url.Parse(raw); err == nil {
		query := parsed.Query()
		keys := make([]string, 0, len(query))
		for key := range query {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, want := range []string{"_method", "method_override"} {
			for _, key := range keys {
				if strings.ToLower(key) != want {
					continue
				}
				for _, value := range query[key] {
					if candidate := normalizeMethod(value); stateChanging[candidate] {
						return candidate
					}
				}
			}
		}
	}
	for _, name := range []string{
		"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method",
	} {
		// Every recorded value, comma-split: a first
		// "GET" (or a combined "GET, DELETE" line) must
		// not hide the tunnelled verb behind it.
		for _, value := range models.HeaderValues(ex.RequestHeaders, name) {
			for _, part := range strings.Split(value, ",") {
				if candidate := normalizeMethod(part); stateChanging[candidate] {
					return candidate
				}
			}
		}
	}
	return method
}

// deepPercentNesting reports whether a segment is still
// percent-decodable after four decoding passes. The shared
// token rule recurses once per layer, so a crafted
// "%25" + "25"*n segment made it quadratic; such a segment
// is obfuscated junk and folds to {redacted} instead.
func deepPercentNesting(seg string) bool {
	if !strings.Contains(seg, "%") {
		return false
	}
	cur := seg
	for i := 0; i < 4; i++ {
		decoded, err := url.PathUnescape(cur)
		if err != nil || decoded == cur {
			return false
		}
		cur = decoded
	}
	decoded, err := url.PathUnescape(cur)
	return err == nil && decoded != cur
}

// opaqueIDSegment reports whether a segment looks like an
// opaque identifier (at least 8 chars, letters and digits
// mixed, no separators) rather than a route word — crAPI
// community post IDs have this shape, and printing one would
// leak the very value these inventories never list.
func opaqueIDSegment(seg string) bool {
	if len(seg) < 8 {
		return false
	}
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		default:
			return false
		}
	}
	return hasLetter && hasDigit
}

// parsePath returns the template, the transition word (""
// when none) and the object key ("" when none). The object
// key joins every ID segment/part in path order, so
// ancestor IDs (tenant, owner) scope the object: the same
// trailing ID under two tenants is two objects. The key is
// internal only and never printed.
func parsePath(rawURL string) (template, transition, objectID string) {
	template, transition, objectID, _, _ = parseRoute(rawURL)
	return template, transition, objectID
}

// segmentParts splits a segment on hyphen, underscore and
// colon (the Google custom-method separator, so
// "1001:cancel" and "urn:user:1001" expose their parts).
// With camel set, camelCase humps split too
// ("cancelOrder" -> cancel, Order) and render with a
// hyphen separator.
func segmentParts(seg string, camel bool) (parts []string, seps []byte) {
	start := 0
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if c == '-' || c == '_' || c == ':' {
			parts = append(parts, seg[start:i])
			seps = append(seps, c)
			start = i + 1
			continue
		}
		if camel && i > start && c >= 'A' && c <= 'Z' {
			prev := seg[i-1]
			nextLower := i+1 < len(seg) && seg[i+1] >= 'a' && seg[i+1] <= 'z'
			if (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') ||
				(prev >= 'A' && prev <= 'Z' && nextLower) {
				parts = append(parts, seg[start:i])
				seps = append(seps, '-')
				start = i
			}
		}
	}
	parts = append(parts, seg[start:])
	return parts, seps
}

func hasTransitionPart(seg string) bool {
	parts, _ := segmentParts(seg, true)
	for _, part := range parts {
		if Transitions[strings.ToLower(part)] {
			return true
		}
	}
	return false
}

// parseRoute is parsePath plus the display host and the
// internal grouping host key.
func parseRoute(rawURL string) (template, transition, objectID, host, hostKey string) {
	// Browsers strip tab/CR/LF anywhere in a URL and
	// recordings carry padding; neither may hide a route
	// ("can\tcel") or split one.
	rawURL = decodePercentHost(wsStripReplacer.Replace(strings.TrimSpace(rawURL)))
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/", "", "", "", ""
	}
	host, hostKey = canonicalHost(parsed)
	var objectKeys []string
	// scopeKeys carry ancestor scope named by slug
	// (tenant=acme, ;org=globex): redacted from the
	// template like any value, but hashed into the
	// object key, or two tenants' same-numbered
	// objects merge into a fabricated cross
	// (2026-12-28). Session-shaped names never scope:
	// they differ per identity by design.
	var scopeKeys []string
	addScope := func(name, value string) {
		base, ok := scopeBaseName(name)
		if value == "" || !ok {
			return
		}
		sum := sha256.Sum256([]byte(value))
		scopeKeys = append(scopeKeys,
			base+"="+hex.EncodeToString(sum[:8]))
	}
	parts := []string{}
	// Backslash is a separator spelling ("%5c" included,
	// already decoded into Path by url.Parse).
	for _, seg := range strings.Split(strings.ReplaceAll(foldLookalikes(parsed.Path), "\\", "/"), "/") {
		// Matrix parameters (;jsessionid=...) carry session
		// values: strip them before any classification so
		// the value never reaches the template and cannot
		// hide the ID or transition word in front of it.
		if i := strings.Index(seg, ";"); i >= 0 {
			for _, param := range strings.Split(seg[i+1:], ";") {
				if name, value, ok := strings.Cut(param, "="); ok {
					addScope(name, value)
				}
			}
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		if deepPercentNesting(seg) {
			parts = append(parts, "{redacted}")
			continue
		}
		// name=value segments carry a value half that is
		// never route structure: keep a plain name, redact
		// the value, and never scan it for a transition
		// ("action=cancel" stays quiet) or an object.
		if i := strings.Index(seg, "="); i >= 0 {
			name := seg[:i]
			switch {
			case name == "" || models.IsTokenPathSegment(name):
				parts = append(parts, "{redacted}")
			case isIDSegment(name):
				parts = append(parts, "{id}={redacted}")
				objectKeys = append(objectKeys, canonicalObjectKey(name))
			default:
				parts = append(parts, escapeControls(name)+"={redacted}")
				// id=1001 / order_id=1001 / userId=1001
				// names its object in the value half:
				// count it (never print it), or a cross
				// on that spelling is invisible. A
				// non-ID name (session=...) proves no
				// object, however ID-shaped its value.
				if value := seg[i+1:]; isIDName(name) && isIDSegment(value) {
					objectKeys = append(objectKeys, canonicalObjectKey(value))
				} else {
					addScope(name, seg[i+1:])
				}
			}
			continue
		}
		if models.IsTokenPathSegment(seg) {
			parts = append(parts, "{redacted}")
			if isIDSegment(seg) {
				objectKeys = append(objectKeys, canonicalObjectKey(seg))
			}
			continue
		}
		if isIDSegment(seg) {
			parts = append(parts, "{id}")
			objectKeys = append(objectKeys, canonicalObjectKey(seg))
			continue
		}
		// An ID glued to a file extension (1001.json) folds
		// the ID and keeps the extension as route shape.
		// The extension itself is never a transition word
		// ("1001.cancel" and "cancel.json" stay quiet).
		if dot := strings.Index(seg, "."); dot > 0 && isIDSegment(seg[:dot]) &&
			isAlphaSuffix(seg[dot+1:]) {
			parts = append(parts, "{id}."+escapeControls(seg[dot+1:]))
			objectKeys = append(objectKeys, canonicalObjectKey(seg[:dot]))
			continue
		}
		// Punctuation-glued object IDs: wrapped ((1001),
		// [1001], {1001}), dotted/comma ID lists
		// (1001.2002, 1001,2002) and separator-bearing
		// opaque IDs / phone numbers whose parts would
		// otherwise leak around the folded numeric part.
		if len(seg) >= 3 {
			pairs := map[byte]byte{'(': ')', '[': ']', '{': '}'}
			if close, ok := pairs[seg[0]]; ok && seg[len(seg)-1] == close &&
				(isIDSegment(seg[1:len(seg)-1]) || models.IsOpaqueIDSegment(seg[1:len(seg)-1])) {
				inner := seg[1 : len(seg)-1]
				if seg[0] == '{' {
					parts = append(parts, "{id}")
				} else {
					parts = append(parts, string(seg[0])+"{id}"+string(close))
				}
				objectKeys = append(objectKeys, canonicalObjectKey(inner))
				continue
			}
		}
		if strings.ContainsAny(seg, ".,") {
			fields := strings.FieldsFunc(seg, func(r rune) bool {
				return r == '.' || r == ','
			})
			allID := len(fields) >= 2
			for _, field := range fields {
				if !isIDSegment(field) {
					allID = false
				}
			}
			if allID {
				var rendered strings.Builder
				field := 0
				for i := 0; i < len(seg); i++ {
					if seg[i] == '.' || seg[i] == ',' {
						rendered.WriteString("{id}")
						rendered.WriteByte(seg[i])
						objectKeys = append(objectKeys, canonicalObjectKey(fields[field]))
						field++
					}
				}
				rendered.WriteString("{id}")
				objectKeys = append(objectKeys, canonicalObjectKey(fields[field]))
				parts = append(parts, rendered.String())
				continue
			}
		}
		if models.IsOpaqueIDSegment(seg) && !hasTransitionPart(seg) {
			// Fold whole only when part rendering would
			// leak a value-bearing part (mixed-case or
			// digit-bearing, not itself an ID); a plain
			// route word plus ID (order-1001) keeps its
			// shape below.
			leaky := false
			plainParts, _ := segmentParts(seg, false)
			for _, part := range plainParts {
				if part == "" || isIDSegment(part) {
					continue
				}
				hasDigit, hasUpper, hasLower := false, false, false
				for i := 0; i < len(part); i++ {
					switch {
					case part[i] >= '0' && part[i] <= '9':
						hasDigit = true
					case part[i] >= 'A' && part[i] <= 'Z':
						hasUpper = true
					case part[i] >= 'a' && part[i] <= 'z':
						hasLower = true
					}
				}
				if hasDigit || (hasUpper && hasLower) || strings.HasPrefix(seg, "+") {
					leaky = true
				}
			}
			if leaky {
				parts = append(parts, "{id}")
				objectKeys = append(objectKeys, canonicalObjectKey(seg))
				continue
			}
		}
		// Hyphen/underscore/colon parts: an ID part folds
		// ("order-1001", "1001-cancel", "1001:cancel"), a
		// transition part canonicalises to lower case in
		// the template so CANCEL and cancel are one route,
		// and the rest is route structure with controls
		// escaped. CamelCase humps split only when a hump
		// is a transition word (cancelOrder), rendering
		// hyphen-joined lower case so camel and hyphen
		// spellings are one route; other camel segments
		// keep their recorded spelling.
		// Separator padding is spelling, not structure:
		// --cancel-- and _cancel_ are the cancel route,
		// and must group (and cross) with it. Only a
		// segment carrying a transition part is trimmed,
		// so a leading-underscore resource name stays.
		if hasTransitionPart(seg) {
			seg = strings.Trim(seg, "-_:")
		}
		segParts, segSeps := segmentParts(seg, false)
		lowerAll := false
		if camelParts, camelSeps := segmentParts(seg, true); len(camelParts) > len(segParts) {
			for _, part := range camelParts {
				if Transitions[strings.ToLower(part)] {
					segParts, segSeps, lowerAll = camelParts, camelSeps, true
					break
				}
			}
		}
		var rendered strings.Builder
		for i, part := range segParts {
			if i > 0 {
				rendered.WriteByte(segSeps[i-1])
			}
			switch {
			case part == "":
			case isIDSegment(part) || models.IsOpaqueIDSegment(part):
				rendered.WriteString("{id}")
				objectKeys = append(objectKeys, canonicalObjectKey(part))
			case Transitions[strings.ToLower(part)]:
				lower := strings.ToLower(part)
				rendered.WriteString(lower)
				if transition == "" {
					transition = lower
				}
			case secretPrefixValue(part) || models.IsTokenPathSegment(part):
				rendered.WriteString("{redacted}")
			default:
				if lowerAll {
					part = strings.ToLower(part)
				}
				rendered.WriteString(escapeControls(part))
			}
		}
		parts = append(parts, rendered.String())
	}
	// Ancestor scope in the query (?tenant=acme) is the
	// same object-space scope as the path spellings:
	// ignoring it merged two tenants' same-numbered
	// objects into a fabricated cross (2026-12-29). The
	// query still names neither the object nor the
	// transition, and session-shaped names never scope
	// (addScope/scopeBaseName judge that). A semicolon
	// separator must not discard the pair.
	if parsed.RawQuery != "" {
		values, _ := url.ParseQuery(
			strings.ReplaceAll(parsed.RawQuery, ";", "&"))
		names := make([]string, 0, len(values))
		for name := range values {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			for _, value := range values[name] {
				addScope(name, value)
			}
		}
	}
	// Scope prefixes the object key only when an
	// object exists: scope alone is not an object two
	// identities can cross on. The same scope spelled
	// twice (path and query) is one scope, so duplicates
	// fold before joining — but only within one scope
	// name, keeping encounter order: a duplicated name
	// (?tenant=acme&tenant=globex) resolves by order at
	// every parser (first- or last-wins), so the opposite
	// order names the opposite tenant under either rule
	// and sorting the values into a set merged the two
	// into a fabricated cross (2026-12-29c). Distinct
	// scope names still order canonically, so their
	// query order is not semantic.
	if len(objectKeys) > 0 && len(scopeKeys) > 0 {
		byBase := map[string][]string{}
		bases := []string{}
		for _, scope := range scopeKeys {
			base, _, _ := strings.Cut(scope, "=")
			if _, ok := byBase[base]; !ok {
				bases = append(bases, base)
			}
			duplicate := false
			for _, seen := range byBase[base] {
				if seen == scope {
					duplicate = true
				}
			}
			if !duplicate {
				byBase[base] = append(byBase[base], scope)
			}
		}
		sort.Strings(bases)
		ordered := []string{}
		for _, base := range bases {
			ordered = append(ordered, byBase[base]...)
		}
		objectKeys = append(ordered, objectKeys...)
	}
	return "/" + strings.Join(parts, "/"), transition, strings.Join(objectKeys, "/"), host, hostKey
}

// scopeBaseName reports whether a name=value name
// declares ancestor scope (the tenant/org/workspace an
// object lives under) rather than a per-identity value
// such as a session, which must never scope the object
// key, and returns the canonical scope name. The
// conventional ID-suffixed spellings (tenant_id,
// workspaceId, org-id) name the same scope as the bare
// name (2026-12-28): a slug value under tenant_id= is
// ancestor scope exactly like tenant=, and the two
// spellings of one tenant are one scope. A nested-wrapper
// spelling (data[tenant], filter[tenant_id], data.tenant
// — the nested params hash framework parsers build) names
// the same scope by its innermost field, so the wrapper
// segments unwrap before judging (2026-12-29b); a trailing
// bare id segment (tenant[id]) is the scope's own id.
func scopeBaseName(name string) (string, bool) {
	if i := strings.Index(name, "["); i >= 0 {
		parts := []string{name[:i]}
		for rest := name[i:]; strings.HasPrefix(rest, "["); {
			close := strings.Index(rest, "]")
			if close < 0 {
				break
			}
			parts = append(parts, rest[1:close])
			rest = rest[close+1:]
		}
		for len(parts) > 1 && parts[len(parts)-1] == "" {
			parts = parts[:len(parts)-1]
		}
		if len(parts) > 1 &&
			(parts[len(parts)-1] == "id" || parts[len(parts)-1] == "uuid") {
			parts = parts[:len(parts)-1]
		}
		name = parts[len(parts)-1]
	} else if strings.Contains(name, ".") {
		parts := strings.Split(name, ".")
		for len(parts) > 1 && parts[len(parts)-1] == "" {
			parts = parts[:len(parts)-1]
		}
		if len(parts) > 1 &&
			(parts[len(parts)-1] == "id" || parts[len(parts)-1] == "uuid") {
			parts = parts[:len(parts)-1]
		}
		name = parts[len(parts)-1]
	}
	normalised := strings.ToLower(
		strings.NewReplacer("-", "", "_", "").Replace(name))
	normalised = strings.TrimSuffix(normalised, "id")
	switch normalised {
	case "tenant", "org", "organisation", "organization",
		"workspace", "account", "company", "team", "shop",
		"store", "merchant", "customer", "client", "realm",
		"namespace", "project", "site":
		return normalised, true
	}
	return "", false
}

// isAlphaSuffix reports whether an extension suffix is a
// short plain-alpha file extension (json, html).
func isAlphaSuffix(s string) bool {
	if len(s) == 0 || len(s) > 10 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !(('a' <= s[i] && s[i] <= 'z') || ('A' <= s[i] && s[i] <= 'Z')) {
			return false
		}
	}
	return true
}

// Entry is one transition-template record.
type Entry struct {
	// Host is the canonical grouping host ("" when the
	// recordings carried no host). Template stays path-only;
	// entries are grouped and ordered by (host, template)
	// so two hosts never share an entry.
	Host            string
	Template        string
	Transitions     []string
	Hits            int
	Served          int
	Refused         int
	ServedBy        []string // identities served at least once
	DistinctObjects int
	CrossObjects    int // objects served to >= 2 identities
	Verdict         string
}

// Detail explains the entry in one sentence. Host,
// template, transitions and identity labels are
// control-escaped, so the result is always one line.
func (e Entry) Detail() string {
	// Commas are neutralised too: a hand-built entry's
	// "cancel,refund" or "alice,bob" must not forge extra
	// entries in Detail's comma-joined lists.
	// Empty lists render "none", never a blank that
	// reads as a missing name, and duplicates in a
	// hand-built entry do not forge a second transition
	// or identity.
	cleanList := func(list []string) string {
		seen := map[string]bool{}
		out := []string{}
		for _, item := range list {
			item = strings.TrimSpace(strings.ReplaceAll(escapeControls(item), ",", " "))
			if item == "" || seen[item] {
				continue
			}
			seen[item] = true
			out = append(out, item)
		}
		if len(out) == 0 {
			return "none"
		}
		return strings.Join(out, ",")
	}
	// Hand-built fields scrub like recorded ones (wave5):
	// a secret-shaped transition, identity, host label or
	// template segment must not print through Detail.
	transitionsIn := make([]string, 0, len(e.Transitions))
	for _, tr := range e.Transitions {
		if secretPrefixValue(tr) {
			tr = "{redacted}"
		}
		transitionsIn = append(transitionsIn, tr)
	}
	servedIn := make([]string, 0, len(e.ServedBy))
	for _, id := range e.ServedBy {
		servedIn = append(servedIn, displayIdentity(id))
	}
	transitions := cleanList(transitionsIn)
	servedBy := cleanList(servedIn)
	template := e.Template
	if i := strings.IndexAny(template, "?#"); i >= 0 {
		template = template[:i]
	}
	segments := strings.Split(template, "/")
	for i, seg := range segments {
		if secretPrefixValue(seg) {
			segments[i] = "{redacted}"
		}
	}
	where := escapeControls(strings.Join(segments, "/"))
	if e.Host != "" {
		host := e.Host
		if at := strings.LastIndex(host, "@"); at >= 0 {
			host = host[at+1:]
		}
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if secretPrefixValue(label) {
				labels[i] = "{redacted}"
			}
		}
		where = escapeControls(strings.Join(labels, ".")) + where
	}
	return fmt.Sprintf("%s (%s): %d hit(s), %d served to %s, %d refused, %d distinct object(s), %d crossed identities — a shared workspace looks identical, so ownership decides",
		where, transitions, e.Hits, e.Served,
		servedBy, e.Refused, e.DistinctObjects, e.CrossObjects)
}

// Analyze inventories state-transition routes in the recordings.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		hostKey     string
		entry       Entry
		transitions map[string]bool
		servedBy    map[string]bool
		objects     map[string]map[string]bool // object -> identities served
	}
	type routeKey struct{ host, template string }
	byRoute := map[routeKey]*agg{}
	for _, ex := range exchanges {
		if !stateChanging[effectiveMethod(ex)] {
			continue
		}
		template, transition, objectID, host, hostKey := parseRoute(ex.URL)
		if transition == "" {
			continue
		}
		key := routeKey{hostKey, template}
		a, ok := byRoute[key]
		if !ok {
			a = &agg{
				hostKey:     hostKey,
				entry:       Entry{Host: host, Template: template},
				transitions: map[string]bool{},
				servedBy:    map[string]bool{},
				objects:     map[string]map[string]bool{},
			}
			byRoute[key] = a
		}
		a.entry.Hits++
		a.transitions[transition] = true
		// An unnamed recording is an unknown identity: it
		// counts as served, but it is not listed and cannot
		// prove a cross-identity verdict.
		identity := normalizeIdentity(ex.IdentityLabel)
		served := ex.Status >= 200 && ex.Status < 300
		if served {
			a.entry.Served++
			if identity != "" {
				a.servedBy[identity] = true
			}
		}
		if ex.Status == 401 || ex.Status == 403 || ex.Status == 404 {
			a.entry.Refused++
		}
		if objectID != "" {
			if a.objects[objectID] == nil {
				a.objects[objectID] = map[string]bool{}
			}
			if served && identity != "" {
				a.objects[objectID][identity] = true
			}
		}
	}

	type ranked struct {
		entry   Entry
		hostKey string
	}
	rankedOut := []ranked{}
	for _, a := range byRoute {
		entry := a.entry
		for t := range a.transitions {
			entry.Transitions = append(entry.Transitions, t)
		}
		sort.Strings(entry.Transitions)
		seenDisplay := map[string]bool{}
		for id := range a.servedBy {
			display := displayIdentity(id)
			if !seenDisplay[display] {
				seenDisplay[display] = true
				entry.ServedBy = append(entry.ServedBy, display)
			}
		}
		sort.Strings(entry.ServedBy)
		entry.DistinctObjects = len(a.objects)
		for _, identities := range a.objects {
			if len(identities) >= 2 {
				entry.CrossObjects++
			}
		}
		switch {
		case entry.CrossObjects > 0:
			entry.Verdict = VerdictCrossServed
		case entry.Served > 0:
			entry.Verdict = VerdictServed
		case entry.Refused > 0 && entry.Refused == entry.Hits:
			entry.Verdict = VerdictRefusedOnly
		default:
			entry.Verdict = VerdictInconclusive
		}
		rankedOut = append(rankedOut, ranked{entry, a.hostKey})
	}
	severity := map[string]int{VerdictCrossServed: 0, VerdictServed: 1, VerdictInconclusive: 2, VerdictRefusedOnly: 3}
	sort.Slice(rankedOut, func(i, j int) bool {
		if severity[rankedOut[i].entry.Verdict] != severity[rankedOut[j].entry.Verdict] {
			return severity[rankedOut[i].entry.Verdict] < severity[rankedOut[j].entry.Verdict]
		}
		if rankedOut[i].entry.Template != rankedOut[j].entry.Template {
			return rankedOut[i].entry.Template < rankedOut[j].entry.Template
		}
		if rankedOut[i].entry.Host != rankedOut[j].entry.Host {
			return rankedOut[i].entry.Host < rankedOut[j].entry.Host
		}
		return rankedOut[i].hostKey < rankedOut[j].hostKey
	})
	out := []Entry{}
	for _, r := range rankedOut {
		out = append(out, r.entry)
	}
	return out
}
