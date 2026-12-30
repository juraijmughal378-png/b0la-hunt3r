// Package shadow is the spec↔runtime drift inventory over a
// spec and recorded traffic: the extra build of 2026-12-08,
// from that day's research note
// (hidden_files/research/research-2026-12-08.md §3, steering
// item 4).
//
// AccuKnox's 2026 API-security survey names the inventory
// problem plainly: shadow, zombie and orphan endpoints linger
// after deprecation, and inventories built from specs alone
// are incomplete. The coverage module already answers one
// direction — which declared operations the recordings never
// exercised. This module answers both directions as one
// drift report:
//
//   - shadow routes: recorded (method, template) pairs that
//     match no operation the spec declares — traffic the
//     documented inventory does not know exists. An
//     undocumented route that serves 2xx and never refuses is
//     the signal: whatever review the declared operations
//     went through, this route was not in it.
//   - zombie operations: declared operations no recording
//     ever exercised — documented surface that may be dead,
//     deprecated-but-live, or simply untested; the recordings
//     cannot tell which, and the module does not pretend to.
//
// Matching reuses coverage.OperationForURL, so a recorded
// exchange belongs to a declared operation exactly when the
// coverage module says it does — the two inventories can
// never disagree about what matched. Shadow templates
// collapse ID-shaped path segments to {id}, so fifty calls
// to /api/admin/users/1..50 are one shadow route, not fifty.
//
// Verdicts per shadow route:
//   - shadow_route_open: successes observed, no refusal
//     (401/403/404) ever — undocumented and serving.
//   - shadow_route_refused: at least one refusal observed —
//     some check exists, or the route is dead; either way it
//     pushed back at least once.
//   - shadow_route_inconclusive: neither success nor refusal
//     observed (only other 4xx/5xx/3xx outcomes).
//
// Zombie operations carry the single verdict
// zombie_operation; their count against the exercised count
// is the drift summary.
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk/
// actionlevel rule. A shadow route may be a health check, a
// deliberately undocumented internal route, or spec lag; a
// zombie operation may be perfectly alive and merely
// unrecorded. The module proves drift between the declared
// inventory and the observed one. Whether a shadow route
// enforces ownership needs cross-identity probes (Week 3
// traffic, stopped by the user) and the Week 4 oracle.
//
// Guardrails: pure and offline, spec + recorded exchanges
// only, no network I/O, inputs never mutated. Values are
// never recorded — only templates, methods, identities and
// counts.
package shadow

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/coverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^[+-]?\d+$`)
)

// Shadow-route verdicts, in reporting (severity) order.
const (
	VerdictShadowOpen         = "shadow_route_open"
	VerdictShadowInconclusive = "shadow_route_inconclusive"
	VerdictShadowRefused      = "shadow_route_refused"
)

// VerdictZombie is the single zombie-operation verdict.
const VerdictZombie = "zombie_operation"

// isIDShaped reports whether a path segment is an
// identifier value rather than route structure. The
// opaque rule is models.IsOpaqueIDSegment, shared with
// the other inventories: a route word carrying a single
// digit (version2, html5video) is structure, while
// separator/digit-weight shapes (wallet-abcdef-123,
// a1b2c3d4e5) are values. Around that core sit the other
// spellings a recorded ID arrives in: digit groups
// (SSN/card/date/phone/IP/time), colon groups (MAC,
// urn:uuid:…), bracket-wrapped, 0x-hex, filename-suffixed
// (123456.json), name=value, ~user and short separator
// IDs (usr_123). Lookalikes stay structure: v2, oauth2,
// sha256, utf-8, step-1, report.json, 1.2.3.
func isIDShaped(segment string) bool {
	return isIDShapedDepth(segment, 0)
}

func isIDShapedDepth(segment string, depth int) bool {
	if segment == "" || depth > 3 || isDottedVersion(segment) {
		return false
	}
	// A fullwidth/confusable spelling of an ID shape
	// (１２３-４５-６７８９, ｓｋ-…) is judged as the
	// ASCII shape it imitates; the display keeps the
	// original only when the folded form is a route word.
	if folded := foldString(segment); folded != segment &&
		isIDShapedDepth(folded, depth+1) {
		return true
	}
	if numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment) ||
		models.IsOpaqueIDSegment(segment) {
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
			return !isAlnumByte(byte(r)) && r != '.' && r != '-' && r != '_'
		}) < 0 {
		return true
	}
	// name=value: the value half is the identifier.
	if name, value, ok := strings.Cut(segment, "="); ok &&
		name != "" && value != "" &&
		(isIDShapedDepth(value, depth+1) ||
			models.IsTokenPathSegment(value)) &&
		(isIDName(name) || len(value) >= 4) {
		return true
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
	// usr_123, id-1234. A digit run of 3+ is required, so
	// utf-8 and step-1 stay route words. (sha-256 folds;
	// shape alone cannot tell it from usr-123, and the
	// inventory errs toward not printing a value.)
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
			case isAlphaByte(c):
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

func isAlphaByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isAlnumByte(c byte) bool {
	return isAlphaByte(c) || c >= '0' && c <= '9'
}

func isAlnumString(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isAlnumByte(s[i]) {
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

// isIDName reports whether a name=value name names an ID:
// id, *_id, *-id, camelCase *Id/*ID. "valid" is not one.
func isIDName(name string) bool {
	lowered := strings.ToLower(name)
	return lowered == "id" || strings.HasSuffix(lowered, "_id") ||
		strings.HasSuffix(lowered, "-id") ||
		strings.HasSuffix(name, "Id") && len(name) > 2 ||
		strings.HasSuffix(name, "ID") && len(name) > 2
}

// isDigitGroupID: digit groups joined by separators —
// 123-45-6789, 4111-1111-1111-1111, 2026-12-17,
// +1-555-123-4567, 1,234,567, 12:30:45, 192.168.1.1.
// A purely dotted short form is a version (1.2.3,
// 10.20), not a value: dotted folds only as an IPv4
// shape (4 groups) or with a 4+-digit group (a date).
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
				return false // leading or doubled separator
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

// isColonGroupID: colon-joined identifier groups — a MAC
// (aa:bb:cc:dd:ee:ff), urn:uuid:<uuid>, isbn:978….
// Plain word pairs (en:us) stay structure.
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
			} else if !isAlphaByte(c) && c != '-' {
				return false
			}
		}
		if len(part) > 4 || !isHexString(part) {
			allHexPairs = false
		}
	}
	return digits >= 4 || allHexPairs
}

// isDottedVersion reports whether a segment is a version
// spelling (1.2.3, v1.2) rather than a value. The shared
// opaque rule folds dotted digit weight, so the version
// shape is carved out before it — and before
// models.FoldPathSegment, which applies the same rule.
// Four groups stay an IPv4-shaped value, and a 4+-digit
// group stays a date-shaped one.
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

func isRefusal(status int) bool {
	return status == 401 || status == 403 || status == 404
}

func isSuccess(status int) bool {
	return status >= 200 && status < 300
}

// foldLookalike folds fullwidth ASCII and Cyrillic/Greek
// letters that render as Latin ones to the Latin letter
// they imitate, so a fullwidth or confusable spelling of
// a method or identity cannot split aggregation or
// fabricate drift. Only letters that imitate ASCII fold.
func foldLookalike(r rune) rune {
	if r >= '！' && r <= '～' {
		return r - 0xFEE0
	}
	// Mathematical alphanumeric and circled/parenthesised
	// disguises (review 2026-12-28): a method or identity
	// spelled 𝐆𝐄𝐓 / ⒼⒺⓉ / 𝐚𝐥𝐢𝐜𝐞 is the plain
	// spelling, exactly as the fullwidth form already was.
	switch {
	case r >= 0x1d400 && r < 0x1d6a4: // math A-Z/a-z blocks of 52
		if off := (r - 0x1d400) % 52; off < 26 {
			return 'A' + off
		} else {
			return 'a' + off - 26
		}
	case r >= 0x1d7ce && r < 0x1d800: // math digit blocks of 10
		return '0' + (r-0x1d7ce)%10
	case r >= 0x24b6 && r <= 0x24cf: // circled capitals
		return 'A' + r - 0x24b6
	case r >= 0x24d0 && r <= 0x24e9: // circled smalls
		return 'a' + r - 0x24d0
	case r >= 0x249c && r <= 0x24b5: // parenthesised smalls
		return 'a' + r - 0x249c
	case r >= 0x2460 && r <= 0x2468: // circled digits 1-9
		return '1' + r - 0x2460
	case r >= 0x2474 && r <= 0x247c: // parenthesised digits 1-9
		return '1' + r - 0x2474
	case r == 0x24ea: // circled zero
		return '0'
	// Squared / negative-circled / negative-squared /
	// regional-indicator capitals and dingbat digits
	// (review 2026-12-28c): the emoji-style disguises
	// of the same letters, folded like the circled
	// forms above.
	case r >= 0x1f130 && r <= 0x1f149: // squared capitals
		return 'A' + r - 0x1f130
	case r >= 0x1f150 && r <= 0x1f169: // negative circled capitals
		return 'A' + r - 0x1f150
	case r >= 0x1f170 && r <= 0x1f189: // negative squared capitals
		return 'A' + r - 0x1f170
	case r >= 0x1f1e6 && r <= 0x1f1ff: // regional indicators
		return 'A' + r - 0x1f1e6
	case r >= 0x2780 && r <= 0x2788: // dingbat circled digits 1-9
		return '1' + r - 0x2780
	case r >= 0x278a && r <= 0x2792: // dingbat negative circled 1-9
		return '1' + r - 0x278a
	case r == 0x24ff: // negative circled zero
		return '0'
	}
	if folded, ok := lookalikes[r]; ok {
		return folded
	}
	return r
}

// foldString folds every lookalike/fullwidth rune in s
// to the ASCII it imitates, for shape judgement only.
func foldString(s string) string {
	return strings.Map(foldLookalike, s)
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

// normalizeMethod canonicalises a recorded method so
// padded or control/format-split spellings (" get ",
// "GE\nT", "G\u200bET") aggregate with — and match the
// spec as — the plain form. Lookalikes stay distinct:
// GET2 and GETS are not GET.
func normalizeMethod(method string) string {
	var b strings.Builder
	for len(method) > 0 {
		r, size := utf8.DecodeRuneInString(method)
		method = method[size:]
		if r == utf8.RuneError && size == 1 {
			continue
		}
		if unicode.IsSpace(r) || unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(foldLookalike(r))
	}
	return strings.ToUpper(b.String())
}

// maxOverrideBodyBytes bounds the form body scanned for a
// _method override; a larger body is not parsed for one.
const maxOverrideBodyBytes = 65536

// effectiveMethod resolves method-override tunnelling
// (wave 5B): frameworks tunnel PUT/PATCH/DELETE through a
// POST (or, in workflow's precedent, GET) carrier via
// _method / method_override parameters (query or form
// body) or override headers.
// The recorded carrier verb alone fabricated a shadow route
// and left the declared operation a zombie. Only a
// state-changing override counts; a safe or junk value
// leaves the recorded method alone, and a recorded
// PUT/PATCH/DELETE is never re-tunnelled.
func effectiveMethod(ex models.Exchange) string {
	method := normalizeMethod(ex.Method)
	if method != "GET" && method != "POST" {
		return method
	}
	stateChanging := map[string]bool{
		"POST": true, "PUT": true, "PATCH": true, "DELETE": true,
	}
	overrideFrom := func(values url.Values) (string, bool) {
		keys := make([]string, 0, len(values))
		for key := range values {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, want := range []string{"_method", "method_override"} {
			for _, key := range keys {
				if strings.ToLower(key) != want {
					continue
				}
				for _, value := range values[key] {
					if candidate := normalizeMethod(value); stateChanging[candidate] {
						return candidate, true
					}
				}
			}
		}
		return "", false
	}
	clean := perfReplacer1.
		Replace(strings.TrimSpace(ex.URL))
	if parsed, err := url.Parse(clean); err == nil {
		if candidate, ok := overrideFrom(parsed.Query()); ok {
			return candidate
		}
	}
	// The canonical Rails/Laravel form carries _method in
	// the POST body, not the query (2026-12-29). Only a
	// form-encoded body counts: ParseQuery on a JSON body
	// yields no _method key, and the size bound keeps a
	// hostile body from being parsed whole.
	if len(ex.RequestBody) <= maxOverrideBodyBytes &&
		strings.Contains(ex.RequestBody, "=") {
		if values, err := url.ParseQuery(ex.RequestBody); err == nil {
			if candidate, ok := overrideFrom(values); ok {
				return candidate
			}
		}
	}
	// A file-upload form carries the same hidden field
	// as a multipart part, not a form pair (2026-12-29
	// second pass). The real file part routinely pushes
	// the body past the form bound, so the multipart
	// marker search — a linear scan reading only the
	// field's first value line — is not size-bound
	// (2026-12-29 third pass).
	if candidate, ok := multipartOverride(ex.RequestBody); ok &&
		stateChanging[candidate] {
		return candidate
	}
	for _, name := range []string{
		"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method",
	} {
		if value, ok := models.HeaderValue(ex.RequestHeaders, name); ok {
			if candidate := normalizeMethod(value); stateChanging[candidate] {
				return candidate
			}
		}
	}
	return method
}

// multipartOverride reads a _method / method_override
// field from a multipart form body: a Content-Disposition
// part naming the field, a blank line, then the value on
// its own line. Only the field name and the first value
// line are read; file parts are never inspected.
func multipartOverride(body string) (string, bool) {
	if !strings.Contains(body, "Content-Disposition:") {
		return "", false
	}
	for _, field := range []string{"_method", "method_override"} {
		for _, marker := range []string{
			`name="` + field + `"`, "name='" + field + "'",
			"name=" + field + ";", "name=" + field + "\r",
			"name=" + field + "\n",
		} {
			i := strings.Index(body, marker)
			if i < 0 {
				continue
			}
			rest := body[i+len(marker):]
			blank := strings.Index(rest, "\r\n\r\n")
			skip := 4
			if j := strings.Index(rest, "\n\n"); j >= 0 && (blank < 0 || j < blank) {
				blank, skip = j, 2
			}
			if blank < 0 {
				continue
			}
			value := rest[blank+skip:]
			if j := strings.IndexAny(value, "\r\n"); j >= 0 {
				value = value[:j]
			}
			if candidate := normalizeMethod(value); candidate != "" {
				return candidate, true
			}
		}
	}
	return "", false
}

// normalizeLabel canonicalises an identity label the
// same way: padding and internal whitespace runs
// (including line breaks, which would otherwise inject
// report lines) collapse and format characters drop, so
// " alice ", "al\u200bice" and "alice" are one identity.
func normalizeLabel(label string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return -1
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) ||
			r == ',' || r == '|' {
			// Separators fold too: one label must not
			// render as two identities in a joined list.
			return ' '
		}
		return foldLookalike(r)
	}, label)
	return strings.Join(strings.Fields(cleaned), " ")
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled. The bare-letter
// prefixes (AKIA/ASIA/AIza key IDs) only count at key
// length, so asia-pacific stays a route word.
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin",
}

func hasSecretPrefix(s string) bool {
	s = foldString(s)
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.HasPrefix(lowered, prefix) {
			return true
		}
	}
	if len(s) >= 16 {
		for _, prefix := range []string{"akia", "asia", "aiza"} {
			if strings.HasPrefix(lowered, prefix) &&
				isAlnumString(strings.Map(func(r rune) rune {
					if r == '-' || r == '_' {
						return 'a'
					}
					return r
				}, s)) {
				return true
			}
		}
	}
	return false
}

func capRunes(s string, cap int) string {
	if utf8.RuneCountInString(s) <= cap {
		return s
	}
	return string([]rune(s)[:cap]) + "…"
}

// containsSecretShape reports whether a credential shape
// appears anywhere in s, not only as the whole string: a
// secret glued to a label, method or parameter name
// ("alice sk-live-…", "alice-sk-live-…") is still the
// secret. Fields are judged token-shaped individually,
// and the known credential prefixes count as substrings.
func containsSecretShape(s string) bool {
	s = foldString(s)
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	// AKIA/ASIA/AIza key IDs glued after other text: the
	// prefix plus a key-length alphanumeric run.
	for _, prefix := range []string{"akia", "asia", "aiza"} {
		for i := strings.Index(lowered, prefix); i >= 0; {
			rest := s[i+len(prefix):]
			run := 0
			for run < len(rest) && isAlnumByte(rest[run]) {
				run++
			}
			if len(prefix)+run >= 16 {
				return true
			}
			next := strings.Index(lowered[i+1:], prefix)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`/:\|,;`, r)
	}) {
		if hasSecretPrefix(field) || models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

// displayMethod renders a normalised method for output:
// a secret-shaped or over-long method is bounded, never
// echoed whole. Aggregation uses the full form. A
// recorded "method" carrying a credential ("Bearer …",
// "Basic …", an email) is not a method: real methods are
// short letter/hyphen tokens (VERSION-CONTROL is the
// long end), so anything else redacts.
func displayMethod(method string) string {
	if containsSecretShape(method) ||
		models.IsTokenPathSegment(method) ||
		utf8.RuneCountInString(method) > 16 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return capRunes(method, 32)
}

// displayLabel renders an identity key for output: a
// token/email/secret-shaped label is redacted and the
// length is bounded. Aggregation uses the full key.
func displayLabel(key string) string {
	if strings.ContainsAny(key, "@<>\"'`") ||
		containsSecretShape(key) ||
		models.IsTokenPathSegment(key) {
		return "{redacted}"
	}
	return capRunes(key, 128)
}

// canonicalSegments returns the path segments of a
// recorded URL the way a handler sees them: surrounding
// padding and embedded tab/CR/LF (which browsers strip)
// go, backslashes are separators, matrix parameters
// (;jsessionid=…) are stripped before unescaping so an
// encoded %3B does not become a separator, exactly one
// percent-decoding pass applies per segment, and dot
// segments resolve. ok is false for an unparseable URL,
// whose value is never carried anywhere.
func canonicalSegments(rawURL string) (segments []string, ok bool) {
	clean := perfReplacer1.
		Replace(rawURL)
	clean = strings.ReplaceAll(strings.TrimSpace(clean), `\`, "/")
	parsed, err := url.Parse(clean)
	if err != nil {
		return nil, false
	}
	if parsed.Opaque != "" {
		// An opaque URL (mailto:, data:, urn:, javascript:)
		// is not an HTTP route: it must match no declared
		// operation, not collapse to "/" and exercise a
		// declared root. A special scheme spelled without
		// slashes (https:host/path) is the authority form
		// a browser reads, so re-parse it as one.
		switch strings.ToLower(parsed.Scheme) {
		case "http", "https", "ws", "wss":
			reparsed, err := url.Parse(
				strings.ToLower(parsed.Scheme) + "://" + parsed.Opaque)
			if err != nil {
				return nil, false
			}
			parsed = reparsed
		default:
			return nil, false
		}
	}
	out := []string{}
	for _, raw := range strings.Split(parsed.EscapedPath(), "/") {
		if i := strings.Index(raw, ";"); i >= 0 {
			raw = raw[:i]
		}
		if raw == "" {
			continue
		}
		seg, err := url.PathUnescape(raw)
		if err != nil {
			seg = raw
		}
		// A decoded separator (%2F, %5C) is a separator:
		// coverage matching splits it too, and the two
		// inventories must agree on what matched.
		for _, part := range strings.FieldsFunc(seg, func(r rune) bool {
			return r == '/' || r == '\\'
		}) {
			switch part {
			case ".":
			case "..":
				if len(out) > 0 {
					out = out[:len(out)-1]
				}
			default:
				out = append(out, part)
			}
		}
	}
	return out, true
}

// canonicalPath renders canonical segments as the path
// handed to coverage matching, re-escaped so a decoded
// ';', '?' or '#' inside a segment stays inside it.
func canonicalPath(segments []string) string {
	escaped := make([]string, len(segments))
	for i, seg := range segments {
		escaped[i] = url.PathEscape(seg)
	}
	return "/" + strings.Join(escaped, "/")
}

// credentialNames are colon-pair names whose value half
// is a credential, not route structure.
var credentialNames = map[string]bool{
	"user": true, "username": true, "root": true,
	"login": true, "password": true, "passwd": true,
	"pwd": true, "pass": true, "secret": true,
	"token": true, "auth": true, "apikey": true,
	"api-key": true, "credential": true,
	"credentials": true, "session": true, "sid": true,
	"bearer": true, "basic": true, "authorization": true,
}

// displaySegment renders one segment for a template:
// ID-shaped folds to {id}; token/secret-shaped,
// parameter-bearing, whitespace/control/format-bearing,
// invalid-UTF-8 or over-long segments fold to
// {redacted} rather than echoing a value; ordinary
// route words render unchanged. exact reports that the
// rendering lost distinction only through the length
// bound, so the aggregation key must keep the raw
// segment and distinct long routes stay distinct.
func displaySegment(seg string) (display string, hasID, exact bool) {
	if strings.ContainsAny(seg, `/\`) {
		parts := strings.FieldsFunc(seg, func(r rune) bool {
			return r == '/' || r == '\\'
		})
		displays := make([]string, len(parts))
		for i, part := range parts {
			d, id, ex := displaySegment(part)
			displays[i] = d
			hasID = hasID || id
			exact = exact || ex
		}
		return strings.Join(displays, "/"), hasID, exact
	}
	if isDottedVersion(seg) {
		return seg, false, false
	}
	if hasSecretPrefix(seg) || !utf8.ValidString(seg) {
		return "{redacted}", false, false
	}
	for _, r := range seg {
		if unicode.IsSpace(r) || unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) {
			return "{redacted}", false, false
		}
	}
	// user:password spellings: the value half is a
	// credential however short. Plain word pairs
	// (en:us, admin:panel) stay route structure — the
	// shared token folder now folds colon pairs
	// wholesale (2026-12-25), so judge the pair here
	// first: a credential name or secret-shaped value
	// folds, a plain pair renders as itself.
	if name, value, ok := strings.Cut(seg, ":"); ok && value != "" &&
		!strings.Contains(value, ":") {
		if credentialNames[strings.ToLower(foldString(name))] ||
			hasSecretPrefix(value) {
			return "{redacted}", false, false
		}
		plain := true
		for _, part := range []string{name, value} {
			for i := 0; i < len(part); i++ {
				c := part[i]
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
					c >= '0' && c <= '9' || c == '-' || c == '_') {
					plain = false
				}
			}
		}
		if plain && !isIDShaped(seg) {
			return seg, false, false
		}
	}
	if models.IsTokenPathSegment(seg) {
		return "{redacted}", false, false
	}
	if isIDShaped(seg) {
		return "{id}", true, false
	}
	if folded := models.FoldPathSegment(seg); folded != seg {
		return folded, folded == "{id}", false
	}
	if len(seg) > 64 {
		return "{redacted}", false, true
	}
	if strings.ContainsAny(seg, "=;@<>\"'`?#%") {
		// Markup/quote/query/fragment/escape punctuation
		// is not route structure a report can print
		// safely; exact keeps distinct such routes from
		// merging under the one display form.
		return "{redacted}", false, true
	}
	return seg, false, false
}

// renderSegments renders segments as an aggregation key
// (exact, never printed) and a bounded display template
// (segment count and length capped), plus whether any
// segment was an ID. With preserveParams, a declared
// {param} segment renders as itself (spec paths).
func renderSegments(segments []string, preserveParams bool) (key, display string, hasID bool) {
	keyParts := make([]string, len(segments))
	shown := segments
	if len(shown) > 32 {
		shown = shown[:32]
	}
	displayParts := make([]string, len(shown))
	for i, seg := range segments {
		var disp string
		var id, exact bool
		if preserveParams && isParamSegment(seg) {
			disp = seg
		} else {
			disp, id, exact = displaySegment(seg)
		}
		hasID = hasID || id
		keyParts[i] = disp
		if exact {
			keyParts[i] = disp + "\x00" + seg
		}
		if i < len(displayParts) {
			displayParts[i] = disp
		}
	}
	key = "/" + strings.Join(keyParts, "/")
	display = "/" + strings.Join(displayParts, "/")
	if len(segments) > 32 {
		display += "/…"
	}
	return key, capRunes(display, 512), hasID
}

// isParamSegment reports whether a spec path segment is
// a declared {param} placeholder safe to print as-is.
func isParamSegment(seg string) bool {
	if len(seg) < 3 || len(seg) > 66 ||
		seg[0] != '{' || seg[len(seg)-1] != '}' {
		return false
	}
	inner := seg[1 : len(seg)-1]
	return !strings.ContainsAny(inner, " \t\r\n@=;{}") &&
		utf8.ValidString(inner) &&
		!containsSecretShape(inner) &&
		!models.IsTokenPathSegment(inner)
}

// pathTemplate renders a URL path with ID-shaped segments
// collapsed, and reports whether any segment was an ID.
func pathTemplate(rawURL string) (string, bool) {
	segments, ok := canonicalSegments(rawURL)
	if !ok {
		return "/", false
	}
	_, display, hasID := renderSegments(segments, false)
	return display, hasID
}

// sanitizeOperation renders a declared operation safe to
// print: token/secret/control/over-long path segments
// fold away (declared {param} placeholders survive) and
// a hostile operationId cannot inject report lines or
// echo a credential. Normal operations render unchanged.
func sanitizeOperation(op models.Operation) models.Operation {
	segments := []string{}
	for _, seg := range strings.Split(op.Path, "/") {
		if seg != "" {
			segments = append(segments, seg)
		}
	}
	_, display, _ := renderSegments(segments, true)
	op.Path = display
	op.OperationID = displayLabel(normalizeLabel(op.OperationID))
	return op
}

// cleanDetailField renders a method/template safe for a
// one-line Detail sentence even when the route was
// hand-built with hostile values: controls and format
// characters escape visibly, length is bounded.
func cleanDetailField(s string, cap int) string {
	var b strings.Builder
	runes := 0
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		runes++
		if runes > cap {
			b.WriteString("…")
			break
		}
		switch {
		case r == utf8.RuneError && size == 1:
			b.WriteString("�")
		case r == '\\':
			b.WriteString(`\\`)
		case r == '<' || r == '>' || r == '&':
			fmt.Fprintf(&b, `\u%04x`, r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ShadowRoute is one recorded route the spec does not
// declare, with its traffic record and verdict.
type ShadowRoute struct {
	Method      string
	Template    string
	Hits        int
	Identities  []string
	Successes   int
	Refusals    int
	HasObjectID bool
	Verdict     string
}

// Detail explains the shadow route in one sentence.
func (s ShadowRoute) Detail() string {
	method := cleanDetailField(s.Method, 64)
	template := cleanDetailField(s.Template, 512)
	switch s.Verdict {
	case VerdictShadowOpen:
		return fmt.Sprintf("%s %s is not declared in the spec and served %d success(es) with no refusal ever observed — undocumented and serving; whatever review the declared operations went through, this route was not in it", method, template, s.Successes)
	case VerdictShadowRefused:
		return fmt.Sprintf("%s %s is not declared in the spec and refused %d time(s) — some check exists, or the route is dead; either way it pushed back", method, template, s.Refusals)
	default:
		return fmt.Sprintf("%s %s is not declared in the spec and showed neither success nor refusal — the recordings say nothing about its checks", method, template)
	}
}

// ZombieOp is one declared operation no recording exercised.
type ZombieOp struct {
	Operation models.Operation
	Verdict   string
}

// Report is the whole drift inventory: shadow routes, zombie
// operations, and the counts they came from.
type Report struct {
	SpecOperations   int
	ExercisedOps     int
	Exchanges        int
	MatchedExchanges int
	Shadow           []ShadowRoute
	Zombie           []ZombieOp
}

// Analyze inventories spec↔runtime drift: recorded routes
// matching no declared operation (shadow), and declared
// operations no recording exercised (zombie).
//
// Recordings are normalised before matching — method,
// identity and URL spellings a handler would treat as
// the plain form (padding, control/format splits,
// backslashes, dot segments, matrix parameters) match
// and aggregate as that form — and matching itself is
// still coverage's, over the normalised exchanges, so
// the two inventories cannot disagree. Matching runs
// once per distinct (method, path), not once per
// recording, and only against operations of that method.
func Analyze(spec map[string]any, exchanges []models.Exchange) Report {
	operations := coverage.SpecOperations(spec)
	report := Report{
		SpecOperations: len(operations),
		Exchanges:      len(exchanges),
		Shadow:         []ShadowRoute{},
		Zombie:         []ZombieOp{},
	}

	type normalized struct {
		method, identity, path string
		templateKey, template  string
		hasID, matched         bool
		status                 int
	}
	// Caches keyed by the raw recorded strings: a hostile
	// recording repeated 20k times is normalised once.
	methodCache := map[string]string{}
	identityCache := map[string]string{}
	type urlInfo struct {
		path, key, display string
		hasID              bool
	}
	urlCache := map[string]urlInfo{}
	opsByMethod := map[string][]models.Operation{}
	for _, op := range operations {
		opsByMethod[op.Method] = append(opsByMethod[op.Method], op)
	}
	norm := make([]normalized, len(exchanges))
	distinct := map[string]*normalized{}
	distinctList := []*normalized{}
	for i, ex := range exchanges {
		// The effective method can depend on the URL query
		// and override headers, so the cache key carries
		// them (wave 5B); a plain recording still caches
		// on its method alone.
		// Length-prefixed parts: a crafted method or URL
		// carrying the separator bytes cannot collide
		// with a different recording's key. Any query
		// string joins the key, not only one spelling
		// "method" plainly: a percent-encoded override
		// key (?_%6dethod=DELETE) is decoded by
		// effectiveMethod's query parse, so gating on
		// the plain spelling let the first recording's
		// effective method leak onto later ones (and
		// vice versa), order-dependently.
		methodKey := fmt.Sprintf("%d:%s", len(ex.Method), ex.Method)
		if strings.Contains(ex.URL, "?") {
			methodKey += fmt.Sprintf("\x00%d:%s", len(ex.URL), ex.URL)
		}
		// A form-body override (2026-12-29) likewise joins
		// the key, bounded to the bodies effectiveMethod
		// actually scans, so recordings differing only in
		// the body cannot share an effective method.
		if ex.RequestBody != "" &&
			len(ex.RequestBody) <= maxOverrideBodyBytes {
			methodKey += fmt.Sprintf("\x00%d:%s",
				len(ex.RequestBody), ex.RequestBody)
		} else if ex.RequestBody != "" {
			// A body over the form bound can still carry
			// a multipart override (scanned unbounded),
			// so it must still distinguish the cache
			// entry — by hash, so the key stays small
			// (lane X 2026-12-30: two large multipart
			// POSTs shared an entry and the first lent
			// its effective method to the second).
			sum := sha256.Sum256([]byte(ex.RequestBody))
			methodKey += fmt.Sprintf("\x00%d:%s",
				len(ex.RequestBody), hex.EncodeToString(sum[:]))
		}
		for _, h := range ex.RequestHeaders {
			if h.Present && strings.Contains(strings.ToLower(h.Name), "method") {
				methodKey += fmt.Sprintf("\x00%d:%s\x01%d:%s",
					len(h.Name), h.Name, len(h.Value), h.Value)
			}
		}
		method, ok := methodCache[methodKey]
		if !ok {
			method = effectiveMethod(ex)
			methodCache[methodKey] = method
		}
		identity, ok := identityCache[ex.IdentityLabel]
		if !ok {
			identity = normalizeLabel(ex.IdentityLabel)
			identityCache[ex.IdentityLabel] = identity
		}
		info, ok := urlCache[ex.URL]
		if !ok {
			segments, parsed := canonicalSegments(ex.URL)
			if parsed {
				key, display, hasID := renderSegments(segments, false)
				info = urlInfo{path: canonicalPath(segments),
					key: key, display: display, hasID: hasID}
			} else {
				// Unparseable: templates to "/" and matches
				// nothing — a malformed recording exercises
				// no declared operation.
				info = urlInfo{path: "/\x00unparseable",
					key: "/", display: "/"}
			}
			urlCache[ex.URL] = info
		}
		if method == "HEAD" &&
			coverage.OperationForURL(opsByMethod["HEAD"], "HEAD", info.path) == nil &&
			coverage.OperationForURL(opsByMethod["GET"], "GET", info.path) != nil {
			// HEAD is GET without a body and frameworks
			// serve it from the GET handler; specs
			// rarely declare it (2026-12-25). A HEAD
			// recording on a declared GET route is
			// that operation exercised, not a shadow
			// route beside a zombie GET. A declared
			// HEAD operation still wins its own
			// recordings, and a HEAD on no declared
			// route stays shadow.
			method = "GET"
		}
		norm[i] = normalized{
			method: method, identity: identity, path: info.path,
			templateKey: info.key, template: info.display,
			hasID: info.hasID, status: ex.Status,
		}
		distinctKey := method + "\x00" + info.path
		if _, seen := distinct[distinctKey]; !seen {
			distinct[distinctKey] = &norm[i]
			distinctList = append(distinctList, &norm[i])
		}
	}

	// Exercised operations, via coverage over the
	// distinct normalised exchanges and only the
	// operations whose method was recorded at all.
	exercised := make([]bool, len(operations))
	if len(distinctList) > 0 && len(operations) > 0 {
		methodsPresent := map[string]bool{}
		distinctExchanges := make([]models.Exchange, len(distinctList))
		for i, d := range distinctList {
			methodsPresent[d.method] = true
			distinctExchanges[i] = models.Exchange{
				Method: d.method, URL: d.path,
			}
		}
		subset := []models.Operation{}
		subsetIndex := []int{}
		for i, op := range operations {
			if methodsPresent[op.Method] {
				subset = append(subset, op)
				subsetIndex = append(subsetIndex, i)
			}
		}
		for j, entry := range coverage.CoverageReport(subset, distinctExchanges) {
			if entry.Hits > 0 {
				exercised[subsetIndex[j]] = true
			}
		}
		// Matched-ness per distinct (method, path), also
		// coverage's call, against that method's operations.
		for _, d := range distinctList {
			d.matched = coverage.OperationForURL(
				opsByMethod[d.method], d.method, d.path) != nil
		}
	}
	for i, op := range operations {
		if exercised[i] {
			report.ExercisedOps++
		} else {
			report.Zombie = append(report.Zombie, ZombieOp{
				Operation: sanitizeOperation(op),
				Verdict:   VerdictZombie,
			})
		}
	}

	type routeAgg struct {
		key        string
		route      ShadowRoute
		identities map[string]bool
	}
	routes := map[string]*routeAgg{}
	for i := range norm {
		ex := &norm[i]
		if distinct[ex.method+"\x00"+ex.path].matched {
			report.MatchedExchanges++
			continue
		}
		key := ex.method + "\x00" + ex.templateKey
		agg, ok := routes[key]
		if !ok {
			agg = &routeAgg{
				key: key,
				route: ShadowRoute{
					Method:   displayMethod(ex.method),
					Template: ex.template,
				},
				identities: map[string]bool{},
			}
			routes[key] = agg
		}
		if ex.hasID {
			agg.route.HasObjectID = true
		}
		agg.route.Hits++
		if ex.identity != "" {
			agg.identities[ex.identity] = true
		}
		if isSuccess(ex.status) {
			agg.route.Successes++
		}
		if isRefusal(ex.status) {
			agg.route.Refusals++
		}
	}
	aggs := make([]*routeAgg, 0, len(routes))
	for _, agg := range routes {
		route := &agg.route
		shown := map[string]bool{}
		for identity := range agg.identities {
			shown[displayLabel(identity)] = true
		}
		route.Identities = sortedKeys(shown)
		switch {
		case route.Successes > 0 && route.Refusals == 0:
			route.Verdict = VerdictShadowOpen
		case route.Refusals > 0:
			route.Verdict = VerdictShadowRefused
		default:
			route.Verdict = VerdictShadowInconclusive
		}
		aggs = append(aggs, agg)
	}
	severity := map[string]int{
		VerdictShadowOpen:         0,
		VerdictShadowInconclusive: 1,
		VerdictShadowRefused:      2,
	}
	// The exact aggregation key is the final tiebreak, so
	// routes whose bounded display collides (distinct
	// over-long segments) still order deterministically
	// regardless of input order.
	sort.Slice(aggs, func(i, j int) bool {
		a, b := aggs[i].route, aggs[j].route
		if severity[a.Verdict] != severity[b.Verdict] {
			return severity[a.Verdict] < severity[b.Verdict]
		}
		if a.Template != b.Template {
			return a.Template < b.Template
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		return aggs[i].key < aggs[j].key
	})
	for _, agg := range aggs {
		report.Shadow = append(report.Shadow, agg.route)
	}
	return report
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("\t", "", "\r", "", "\n", "")
