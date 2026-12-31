// Package adminpath is the privileged-route (BFLA) inventory
// over recorded traffic: the second extra-session build of
// 2026-12-08, from that afternoon's research note
// (hidden_files/research/bola-extra-research-20261208-b.md
// §1).
//
// Broken Function Level Authorization (OWASP API5:2023) is
// the vertical sibling of BOLA: BOLA is about which object
// you can touch, BFLA about which function you can invoke.
// The admin button is hidden from regular users, but the
// endpoint behind it answers anyone with a valid session
// when the server never checks the role. Kaur (2026) found
// 11.9% of confirmed BOLA cases were vertical privilege
// failures. Privileged functions hide behind admin path
// prefixes (/admin/, /internal/, /manage/, /support/,
// /ops/) and behind method changes on shared paths.
//
// This module inventories every recorded route carrying a
// privileged segment — admin, internal, manage, management,
// support, ops, console, backoffice, superuser, root — with
// per-identity, per-method outcomes. The signal is a
// privileged route that serves successes and never refuses
// (401/403/404): whatever role check should guard it, the
// recordings show no evidence of one. A 400-class outcome
// is recorded separately as suspicious in the BFLA testing
// literature — the request passed authorisation and failed
// later — so validation failures are counted apart from
// refusals, never merged into them.
//
// Verdicts per privileged route:
//   - privileged_route_open: successes observed, no refusal
//     ever — undocumented role evidence: none.
//   - privileged_route_refused: at least one refusal
//     observed — some check exists on the route.
//   - privileged_route_inconclusive: neither success nor
//     refusal (only validation/other outcomes).
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk/
// actionlevel/shadow/versiondrift rule. Recordings do not
// carry the caller's role: the identities that succeeded
// may all be administrators, and a route named "admin" may
// serve harmless data. Confirmation needs a low-privilege
// identity probing the route (Week 3 traffic, stopped by
// the user) and the Week 4 oracle verifying the effect.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated. Values are never
// recorded — only templates, segments, identities, methods
// and counts.
package adminpath

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictOpen         = "privileged_route_open"
	VerdictInconclusive = "privileged_route_inconclusive"
	VerdictRefused      = "privileged_route_refused"
)

// privilegedSegments are the path segments that mark a
// route as privileged-function territory.
var privilegedSegments = map[string]bool{
	"admin":      true,
	"internal":   true,
	"manage":     true,
	"management": true,
	"support":    true,
	"ops":        true,
	"console":    true,
	"backoffice": true,
	"superuser":  true,
	"root":       true,
	// Privileged-function vocabulary beyond the
	// original list (2026-12-29); near-miss spellings
	// (administrator, admin-panel) stay quiet, pinned.
	"sysadmin":   true,
	"superadmin": true,
	"staff":      true,
	"moderator":  true,
	"privileged": true,
	// Credential-store and impersonation routes
	// (2026-12-29b); near-miss spellings stay quiet.
	"vault":       true,
	"credentials": true,
	"secrets":     true,
	"impersonate": true,
	"sudo":        true,
}

func isIDShaped(segment string) bool {
	if numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment) {
		return true
	}
	// Grouped snowflake spellings (1234_5678_…, comma
	// groups) and float spellings (…789.0) name the same
	// object; printing them verbatim leaked the ID into
	// the template and split aggregation (lane M).
	trimmed := strings.TrimSuffix(segment, ".0")
	if trimmed != segment && numericRe.MatchString(trimmed) {
		return true
	}
	digits := strings.NewReplacer("_", "", ",", "").Replace(segment)
	return len(digits) >= 7 && digits != segment && numericRe.MatchString(digits)
}

// unescapeRepeated decodes percent-escapes until stable
// (bounded): a double-encoded spelling (%2561dmin,
// %255fmethod, %2544ELETE) is what a twice-decoding
// stack routes on, so the inventory judges that
// spelling too (lane M, mirroring stateverify/bfla).
func unescapeRepeated(s string) string {
	for i := 0; i < 3 && strings.Contains(s, "%"); i++ {
		decoded, err := url.PathUnescape(s)
		if err != nil || decoded == s {
			break
		}
		s = decoded
	}
	return s
}

func isRefusal(status int) bool {
	return status == 401 || status == 403 || status == 404
}

func isSuccess(status int) bool {
	return status >= 200 && status < 300
}

// isValidationFailure counts the outcomes the BFLA testing
// literature calls suspicious: the request passed
// authorisation and failed later (400/409/422).
func isValidationFailure(status int) bool {
	return status == 400 || status == 409 || status == 422
}

// routeOf derives the template (ID-shaped segments
// collapsed) and the privileged segment it carries, if any.
// Spellings that reach the same handler aggregate together:
// backslash separators, dot segments and ;matrix parameters
// (whose values are session-id shaped and never recorded)
// are normalised away before judging, and a segment carrying
// control characters folds to {redacted} so it cannot forge
// report lines.
// cleanURL strips the bytes browsers strip before URL
// resolution: tab/CR/LF anywhere (ad\tmin is the admin
// route to a browser, wave 37, mirroring debugpath) and
// leading C0 controls/spaces.
func cleanURL(rawURL string) string {
	rawURL = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, rawURL)
	return strings.TrimLeft(rawURL, " \x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f")
}

func routeOf(rawURL string) (template, segment string) {
	rawURL = cleanURL(rawURL)
	parsed, err := url.Parse(rawURL)
	if err != nil {
		// A backslash authority (http://lab\admin\users)
		// is rejected by net/url but resolved by browsers;
		// retry with slash separators.
		parsed, err = url.Parse(strings.ReplaceAll(rawURL, `\`, "/"))
	}
	path := ""
	if err == nil {
		path = parsed.Path
	} else {
		// A colon custom-method first segment
		// (http://lab/admin:reset) is rejected by net/url
		// as an invalid port, but browsers/servers route
		// it as a path; salvage the path after the
		// authority so the privileged segment cannot
		// dodge the inventory (lane AC 2026-12-25).
		rest := rawURL
		if i := strings.Index(rest, "://"); i >= 0 {
			rest = rest[i+3:]
			if j := strings.IndexAny(rest, "/\\"); j >= 0 {
				rest = rest[j:]
			} else {
				rest = ""
			}
		}
		if i := strings.IndexAny(rest, "?#"); i >= 0 {
			rest = rest[:i]
		}
		if decoded, derr := url.PathUnescape(rest); derr == nil {
			rest = decoded
		}
		path = rest
	}
	path = unescapeRepeated(path)
	segments := []string{}
	for _, seg := range strings.FieldsFunc(foldLookalikes(path), func(r rune) bool {
		return r == '/' || r == '\\'
	}) {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		// NTFS ADS and NUL-truncation spellings reach the
		// same handler (admin::$DATA, admin%00.png), and
		// Windows/IIS strips trailing dots/spaces
		// (admin., admin%20): fold all to the plain
		// segment so they aggregate with it (wave 9).
		// Pure dot segments keep their meaning.
		if i := strings.Index(seg, "::$"); i >= 0 {
			seg = seg[:i]
		}
		// Control/invalid bytes truncate the segment
		// (admin%01evil, admin%ff), mirroring debugpath:
		// the plain prefix is what reaches the handler,
		// and the tail must neither dodge the inventory
		// nor ride into the template (lane AE).
		if i := strings.IndexFunc(seg, func(r rune) bool {
			return r < 0x20 || r == 0x7f || r == '�'
		}); i >= 0 {
			seg = seg[:i]
		}
		if trimmed := strings.TrimRight(strings.TrimSpace(seg), " ."); trimmed != "" {
			seg = trimmed
		}
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		switch {
		case hasControlOrInvalid(seg):
			segments = append(segments, "{redacted}")
		case isIDShaped(seg):
			segments = append(segments, "{id}")
		default:
			segments = append(segments, foldSegment(seg))
		}
	}
	// A privileged segment popped by a later ".." never
	// reached the handler; only surviving segments count,
	// and the first surviving one is recorded.
	for _, seg := range segments {
		candidate := strings.ToLower(seg)
		if i := strings.Index(candidate, ":"); i > 0 {
			// Colon custom-method shape (admin:reset)
			// still invokes the privileged function.
			candidate = candidate[:i]
		}
		if privilegedSegments[candidate] {
			segment = candidate
			break
		}
	}
	return "/" + strings.Join(segments, "/"), segment
}

func hasControlOrInvalid(seg string) bool {
	for _, r := range seg {
		if r < 0x20 || r == 0x7f || r == '�' {
			return true
		}
	}
	return false
}

// foldLookalikes folds fullwidth and Cyrillic/Greek
// lookalike letters to the Latin letter they imitate and
// drops format/bidi characters, so a privileged segment,
// identity or method cannot dodge aggregation or spoof a
// report behind a swapped code point (2026-12-19).
func foldLookalikes(s string) string {
	s = foldExtraLetters(s)
	return strings.Map(func(r rune) rune {
		switch {
		case r == 0x2044 || r == 0x2215 || r == 0x29f8:
			// Unicode slash spellings (fraction/division/
			// big solidus) are separators to folding
			// frameworks, like the fullwidth slash (wave 37).
			return '/'
		case r == 0x29f5:
			return '\\'
		case r == 0x3002 || r == 0xff61:
			// Ideographic full stop is a dot to IDNA host
			// resolution and dotted-suffix matching.
			return '.'
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x00ad || r == 0x061c || r == 0x180e ||
			r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e ||
			r >= 0x2060 && r <= 0x2064 || r >= 0x2066 && r <= 0x206f ||
			r == 0xfeff || r >= 0xfe00 && r <= 0xfe0f:
			return -1
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		return r
	}, s)
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ѕ': 'S', 'Ј': 'J',
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'υ': 'u', 'χ': 'x', 'ω': 'w',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M',
	'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
}

// credentialNames are assignment names whose value is a
// credential whatever its shape (password=…, token:…).
var credentialNames = []string{
	"password", "passwd", "pwd", "token", "access_token",
	"refresh_token", "secret", "api_key", "apikey",
	"api-key", "auth", "authorization", "session",
	"session_id", "cookie", "private_key",
}

// secretSegment reports credential material riding in one
// path segment: a provider-prefixed key however short
// (sk-liveSHORT, ghp_SHORT — FoldPathSegment's length/
// entropy rule lets both print), a credential assignment
// (password=hunter2, token:short), or a full-length
// AKIA/ASIA/AIza key id (a renderer may already have
// lowercased it, so the check is case-folded but
// length- and boundary-bound: asia-pacific-region and
// risk-management/task-force, whose "sk-" is mid-word,
// stay route structure) (lane AE).
func secretSegment(seg string) bool {
	lower := strings.ToLower(strings.TrimLeft(seg, "([{<\"'"))
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "whsec_", "npm_", "hf_", "pypi-", "xoxe-",
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
		"glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
		"gsk_", "xai-", "sg.", "shpat_", "shpca_", "shppa_", "shpss_",
		"ya29.", "dop_v1_", "doo_v1_", "dor_v1_", "r8_", "pplx-",
		"sq0atp-", "sq0csp-", "hvs.", "hvb.", "gocspx-", "glrt-", "xapp-",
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
	for _, name := range credentialNames {
		for _, sep := range []string{"=", ":"} {
			if rest, ok := strings.CutPrefix(lower, name+sep); ok && rest != "" {
				return true
			}
		}
	}
	for _, prefix := range []string{"akia", "asia"} {
		if strings.HasPrefix(lower, prefix) && len(lower) >= 20 &&
			isAlnumRun(lower[:20]) &&
			(len(lower) == 20 || !isAlnumByte(lower[20])) {
			return true
		}
	}
	if strings.HasPrefix(lower, "aiza") && len(lower) >= 12 &&
		isAlnumRun(strings.ReplaceAll(strings.ReplaceAll(lower[:12], "-", ""), "_", "")) {
		return true
	}
	// A provider key as an assignment/custom-method value
	// (foo=AKIA…, user:sk-…) is still the credential.
	// Bounded: a hostile "a=a=a=…" segment must not
	// recurse per separator; longer segments are folded
	// by the token/length rules anyway.
	if i := strings.IndexAny(lower, "=:"); i > 0 && i < len(lower)-1 && len(lower) <= 512 {
		return secretSegment(lower[i+1:])
	}
	return false
}

func isAlnumByte(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func isAlnumRun(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isAlnumByte(s[i]) {
			return false
		}
	}
	return s != ""
}

// foldSegment is the template rendering of one surviving
// segment: secret-shaped segments redact, the rest go
// through the shared token/ID folding.
func foldSegment(seg string) string {
	if isIDShaped(seg) {
		return "{id}"
	}
	if strings.Contains(seg, "@") {
		return "{redacted}"
	}
	if idLikeSegment(seg) {
		return "{id}"
	}
	if secretSegment(seg) {
		return "{redacted}"
	}
	// Colon custom-method on a privileged segment
	// (admin:reset) is route structure, not a credential
	// assignment; the central fold now redacts colon
	// segments, which would also split it from the plain
	// spelling's aggregation (lane AC 2026-12-25).
	if i := strings.Index(seg, ":"); i > 0 &&
		privilegedSegments[strings.ToLower(seg[:i])] &&
		isAlnumRun(seg[i+1:]) {
		return seg
	}
	return models.FoldPathSegment(seg)
}

// containsSecretShape reports credential material glued
// anywhere in a label/method: known provider prefixes as
// substrings, or a token/email-shaped field.
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	// A colon credential assignment (password:hunter2)
	// is secret-shaped like the "=" form; the field split
	// below would cut it in half and judge neither half
	// (lane AE).
	for _, name := range credentialNames {
		if i := strings.Index(lower, name+":"); i >= 0 &&
			i+len(name)+1 < len(lower) &&
			(i == 0 || !isAlnumByte(lower[i-1])) {
			return true
		}
	}
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "whsec_", "npm_", "hf_", "pypi-", "xoxe-",
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
		"glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
		"gsk_", "xai-", "sg.", "shpat_", "shpca_", "shppa_", "shpss_",
		"ya29.", "dop_v1_", "doo_v1_", "dor_v1_", "r8_", "pplx-",
		"sq0atp-", "sq0csp-", "hvs.", "hvb.", "gocspx-", "glrt-", "xapp-",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '/' || r == ':' || r == '\\' || r == '|' || r == ',' || r == ';'
	}) {
		// A credential assignment is secret-shaped whatever
		// the value: password=hunter2 must not print just
		// because the value carries no provider prefix
		// (wave 37).
		if eq := strings.Index(field, "="); eq > 0 && eq < len(field)-1 {
			switch strings.ToLower(strings.Trim(field[:eq], "([{<\"'")) {
			case "password", "passwd", "pwd", "token", "access_token",
				"refresh_token", "secret", "api_key", "apikey",
				"api-key", "auth", "authorization", "session",
				"session_id", "cookie", "private_key":
				return true
			}
		}
		// Provider prefixes glued behind punctuation or an
		// assignment name ((AKIA…, user=AKIA…) are still
		// the credential (wave 37).
		candidates := []string{field, strings.TrimLeft(field, "([{<\"'")}
		if eq := strings.Index(field, "="); eq >= 0 {
			candidates = append(candidates, field[eq+1:])
		}
		for _, candidate := range candidates {
			if strings.HasPrefix(candidate, "AKIA") || strings.HasPrefix(candidate, "ASIA") ||
				strings.HasPrefix(candidate, "AIza") || models.IsTokenPathSegment(candidate) {
				return true
			}
		}
		if at := strings.Index(field, "@"); at > 0 && at < len(field)-1 {
			return true
		}
	}
	return false
}

// normalizeLabel folds padded/control/lookalike spellings
// of one identity together (first field wins, case folded),
// so aggregation cannot be split by padding and a label
// cannot inject Detail lines. Secret/email-shaped labels
// render {redacted}~hash so distinct labels stay distinct
// records without printing the value.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, foldLookalikes(label))
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	// Judge before case folding: AKIA/ASIA/AIza prefixes
	// are case-shaped and a lowercased label would dodge
	// them and print the key (wave 37).
	secret := containsSecretShape(fields[0]) || strings.ContainsAny(fields[0], ",;")
	label = strings.ToLower(fields[0])
	if secret {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	if runes := []rune(label); len(runes) > 128 {
		label = string(runes[:128])
	}
	return label
}

// normalizeMethod upper-cases a method and drops all
// whitespace/control characters inside it, so " post "
// and "P OST" are the write method they spell. Fullwidth
// spellings fold; secret-shaped, oversized or
// non-method-shaped values redact instead of printing.
func normalizeMethod(method string) string {
	// Fold and glue first, judge second: a fullwidth or
	// spaced secret prefix (ｓｋ-…, "s k-…") must not
	// dodge the secret check and then print folded
	// (wave 9).
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, foldLookalikes(method))
	method = strings.ToUpper(method)
	if method == "" {
		return ""
	}
	if containsSecretShape(method) {
		return "{redacted}"
	}
	if len(method) > 16 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

// pickOverride returns the _method value if present, else
// method_override, scanning keys in sorted order with
// lookalike/case folding. Map iteration must never decide
// which verb a tunnelled write used (wave 9).
func pickOverride(values url.Values) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, want := range []string{"_method", "method_override"} {
		for _, key := range keys {
			if strings.ToLower(foldLookalikes(unescapeRepeated(key))) != want {
				continue
			}
			for _, value := range values[key] {
				value = unescapeRepeated(value)
				// An empty _method carries no verb; it must
				// not block a real method_override (or a
				// later duplicate) behind it (wave 37).
				if strings.TrimSpace(foldLookalikes(value)) != "" {
					return value
				}
			}
		}
	}
	return ""
}

// effectiveMethod upgrades a safe recorded verb that
// tunnels a write through _method/method_override (query
// or body carriers; header values are not recorded).
func effectiveMethod(ex models.Exchange, method string) string {
	override := ""
	if parsed, err := url.Parse(cleanURL(ex.URL)); err == nil {
		override = pickOverride(parsed.Query())
	}
	if override == "" && len(ex.RequestBody) <= 1<<20 {
		body := strings.TrimPrefix(ex.RequestBody, "\ufeff")
		var obj map[string]json.RawMessage
		if json.Unmarshal([]byte(body), &obj) == nil {
			keys := make([]string, 0, len(obj))
			for key := range obj {
				keys = append(keys, key)
			}
			sort.Strings(keys)
		jsonKeys:
			for _, want := range []string{"_method", "method_override"} {
				for _, key := range keys {
					var value string
					if strings.ToLower(foldLookalikes(unescapeRepeated(key))) == want &&
						json.Unmarshal(obj[key], &value) == nil &&
						strings.TrimSpace(foldLookalikes(unescapeRepeated(value))) != "" {
						override = unescapeRepeated(value)
						break jsonKeys
					}
				}
			}
		} else if form, err := url.ParseQuery(body); err == nil {
			override = pickOverride(form)
		}
	}
	if override == "" {
		// Header-carried override (lane M): recordings do
		// carry header values, and actionlevel already
		// reads them; ignoring the header here let a
		// tunnelled DELETE pool into a refused GET route.
		for _, name := range []string{
			"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method",
		} {
			for _, value := range models.HeaderValues(ex.RequestHeaders, name) {
				if v := strings.TrimSpace(unescapeRepeated(value)); v != "" {
					override = v
					break
				}
			}
			if override != "" {
				break
			}
		}
	}
	if override == "" {
		// Dispatch / matrix carriers (lane M wave2):
		// ?action=delete and ;_method=DELETE exercised
		// the write on a safe verb.
		if parsed, err := url.Parse(cleanURL(ex.URL)); err == nil {
			judge := func(name, value string) string {
				name = strings.ToLower(unescapeRepeated(name))
				value = unescapeRepeated(value)
				if name == "_method" || name == "method_override" {
					return value
				}
				switch name {
				case "action", "op", "operation", "do", "cmd", "command":
					for _, tok := range strings.FieldsFunc(strings.ToLower(value),
						func(r rune) bool {
							return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
						}) {
						if adminWriteWords[tok] {
							if tok == "delete" || tok == "trash" || tok == "destroy" ||
								tok == "remove" || tok == "purge" {
								return "DELETE"
							}
							return "POST"
						}
					}
				}
				return ""
			}
			for name, values := range parsed.Query() {
				for _, v := range values {
					if override = judge(name, v); override != "" {
						break
					}
				}
				if override != "" {
					break
				}
			}
			if override == "" {
				for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
					for _, part := range strings.Split(seg, ";")[1:] {
						if name, value, ok := strings.Cut(part, "="); ok {
							if override = judge(name, value); override != "" {
								break
							}
						}
					}
					if override != "" {
						break
					}
				}
			}
		}
	}
	// A fullwidth/spaced override value spells the same
	// write verb.
	verb := strings.ToUpper(strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, foldLookalikes(override)))
	switch verb {
	case "POST", "PUT", "PATCH", "DELETE":
		return verb
	}
	return method
}

// originOf canonicalises the grouping origin (never
// rendered): scheme + host + effective port, trailing dot
// and default port folded, loopback spellings unified.
// Same template on two origins is two surfaces — a refusal
// on one must not mask an open route on the other, and
// successes must not merge across applications (lane AC
// 2026-12-25, sibling tenantid/methodmix/enumeration rule).
func originOf(rawURL string) string {
	rawURL = cleanURL(rawURL)
	parsed, err := url.Parse(rawURL)
	if err != nil {
		parsed, err = url.Parse(strings.ReplaceAll(rawURL, `\`, "/"))
	}
	if err != nil {
		// A percent-encoded host (https://%61pp.test) is
		// rejected by net/url but resolved by browsers to
		// the decoded host; decode the host once and retry
		// so it groups with its plain spelling instead of
		// splitting the route (review 2026-12-28c).
		if decoded, ok := decodePercentHost(rawURL); ok {
			parsed, err = url.Parse(decoded)
		}
		if err != nil {
			// An invalid port (https://a.lab:bad/…) is
			// rejected by net/url, but the authority still
			// names a host: salvage it, or every such host
			// shares the unknown origin "" and the same
			// route on two hosts collapses into one record
			// (lane BK wave9).
			if scheme, host, port, ok := salvageAuthority(rawURL); ok {
				return canonicalOrigin(scheme, host, port)
			}
			return ""
		}
	}
	return canonicalOrigin(parsed.Scheme, parsed.Hostname(), parsed.Port())
}

// salvageAuthority extracts scheme/host/port from an
// absolute or scheme-relative URL net/url rejected,
// without trusting the port to be numeric. Userinfo is
// dropped, never retained.
func salvageAuthority(rawURL string) (scheme, host, port string, ok bool) {
	rest := rawURL
	if i := strings.Index(rest, "://"); i > 0 {
		scheme, rest = rest[:i], rest[i+3:]
		for j, r := range scheme {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				j > 0 && (r >= '0' && r <= '9' || r == '+' || r == '-' || r == '.')) {
				return "", "", "", false
			}
		}
	} else if strings.HasPrefix(rest, "//") {
		rest = rest[2:]
	} else {
		return "", "", "", false
	}
	authority := rest
	if j := strings.IndexAny(authority, `/\?#`); j >= 0 {
		authority = authority[:j]
	}
	if j := strings.LastIndex(authority, "@"); j >= 0 {
		authority = authority[j+1:]
	}
	switch {
	case strings.HasPrefix(authority, "["):
		if j := strings.Index(authority, "]"); j >= 0 {
			host, port = authority[1:j], strings.TrimPrefix(authority[j+1:], ":")
		} else {
			host = authority[1:]
		}
	default:
		if j := strings.LastIndex(authority, ":"); j >= 0 {
			host, port = authority[:j], authority[j+1:]
		} else {
			host = authority
		}
	}
	if strings.Contains(host, "%") {
		if decoded, err := url.PathUnescape(host); err == nil &&
			!strings.ContainsAny(decoded, "%/?#@\\[]") {
			host = decoded
		}
	}
	if host == "" {
		return "", "", "", false
	}
	return scheme, host, port, true
}

// canonicalOrigin renders the grouping origin from its
// parts: case, trailing dot and default port folded,
// loopback spellings unified.
func canonicalOrigin(scheme, host, port string) string {
	scheme = strings.ToLower(scheme)
	host = strings.TrimRight(strings.ToLower(foldHostName(host)), ".")
	if host == "" {
		return ""
	}
	if atonLoopback(host) {
		host = "localhost"
	} else if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		host = "localhost"
	} else if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	}
	port = strings.ToLower(port)
	if n, err := strconv.Atoi(port); port != "" && err == nil {
		if scheme == "https" && n == 443 || scheme == "http" && n == 80 {
			port = ""
		} else {
			port = strconv.Itoa(n)
		}
	}
	if port == "" {
		return scheme + "://" + host
	}
	return scheme + "://" + host + ":" + port
}

// decodePercentHost percent-decodes the host of an
// absolute URL once, returning the rewritten URL. A
// decoded host carrying URL structure (/, @, :, controls)
// or a further escape is not a host a browser would
// resolve, so it reports false and the caller keeps the
// unknown origin.
func decodePercentHost(rawURL string) (string, bool) {
	i := strings.Index(rawURL, "://")
	if i < 0 {
		return "", false
	}
	rest := rawURL[i+3:]
	authority, tail := rest, ""
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		authority, tail = rest[:j], rest[j:]
	}
	userinfo := ""
	if j := strings.LastIndex(authority, "@"); j >= 0 {
		userinfo, authority = authority[:j+1], authority[j+1:]
	}
	host, port := authority, ""
	if j := strings.LastIndex(authority, ":"); j >= 0 &&
		!strings.Contains(authority, "[") {
		host, port = authority[:j], authority[j:]
	}
	if !strings.Contains(host, "%") {
		return "", false
	}
	decoded, err := url.PathUnescape(host)
	if err != nil || decoded == "" ||
		strings.ContainsAny(decoded, "%/?#@:\\[]") {
		return "", false
	}
	for _, r := range decoded {
		if r <= 0x20 || r == 0x7f {
			return "", false
		}
	}
	return rawURL[:i+3] + userinfo + decoded + port + tail, true
}

// Route is one privileged route's record in the recordings.
type Route struct {
	Template           string
	Segment            string
	Hits               int
	Identities         []string
	Methods            []string
	Successes          int
	Refusals           int
	ValidationFailures int
	WriteSuccesses     int
	Verdict            string
	// origin is the grouping origin, unexported so output
	// never prints it; it separates same-template routes
	// on different surfaces and orders them deterministically.
	origin string
	// served lists identities actually served a success
	// (lane M): Detail must not pool every route identity
	// into the served set — the refused identity was
	// named as served. servedKnown distinguishes Analyze
	// output (possibly empty: unlabelled success) from a
	// hand-built Route.
	served      []string
	servedKnown bool
}

// Detail explains the route in one sentence.
func (r Route) Detail() string {
	// Scrub hand-built values too: Analyze output is
	// already clean, but Detail must never print a
	// secret-shaped template segment or identity.
	segments := strings.Split(foldLookalikes(r.Template), "/")
	for i, seg := range segments {
		if hasControlOrInvalid(seg) {
			segments[i] = "{redacted}"
			continue
		}
		segments[i] = foldSegment(seg)
	}
	template := strings.Join(segments, "/")
	// Segment is only ever a known privileged name in
	// Analyze output; anything else hand-built (secret,
	// newline injection) redacts instead of printing.
	segment := strings.ToLower(foldLookalikes(r.Segment))
	if i := strings.Index(segment, ":"); i > 0 {
		segment = segment[:i]
	}
	if !privilegedSegments[segment] {
		segment = "{redacted}"
	}
	servedSource := r.Identities
	if r.servedKnown {
		servedSource = r.served
	}
	identities := make([]string, 0, len(servedSource))
	seenID := map[string]bool{}
	for _, id := range servedSource {
		if label := normalizeLabel(id); label != "" && !seenID[label] {
			seenID[label] = true
			identities = append(identities, label)
		}
	}
	servedTo := strings.Join(identities, ", ")
	if servedTo == "" {
		servedTo = "an unlabelled identity"
	}
	// Evidence guards (lane AC): a hand-built verdict whose
	// own counts do not support it must not assert the signal.
	switch {
	case r.Verdict == VerdictOpen && r.Successes > 0 && r.Refusals == 0 && (len(identities) > 0 || r.servedKnown):
		return fmt.Sprintf("%s carries a privileged segment (%s) and served %d success(es) to %s with no refusal ever observed — no evidence of a role check; recordings do not carry caller roles, so a low-privilege probe must confirm", template, segment, r.Successes, servedTo)
	case r.Verdict == VerdictOpen && r.Successes > 0 && (len(identities) > 0 || r.servedKnown):
		// Analyze's write-open shape: a refusal on one
		// method/identity beside a served success. The
		// refusal must be reported, not erased into
		// "neither success nor refusal" (review 2026-12-28).
		return fmt.Sprintf("%s carries a privileged segment (%s) and served %d success(es) to %s despite %d refusal(s) — the served path shows no evidence of the role check the refused path has; recordings do not carry caller roles, so a low-privilege probe must confirm", template, segment, r.Successes, servedTo, r.Refusals)
	case r.Verdict == VerdictRefused && r.Refusals > 0:
		return fmt.Sprintf("%s carries a privileged segment (%s) and refused %d time(s) — some check exists on the route", template, segment, r.Refusals)
	case r.Successes > 0 || r.Refusals > 0:
		return fmt.Sprintf("%s carries a privileged segment (%s) and showed %d success(es) and %d refusal(s), but the recorded evidence does not settle its role check", template, segment, max(r.Successes, 0), max(r.Refusals, 0))
	default:
		return fmt.Sprintf("%s carries a privileged segment (%s) and showed neither success nor refusal — the recordings say nothing about its role check", template, segment)
	}
}

// adminWriteWords mirrors actionlevel's write
// vocabulary (lane M wave2): adminpath counted only 8
// exact last segments, so GET …/share, …/export-and-trash
// and …/delete/confirm successes pooled into refused.
var adminWriteWords = map[string]bool{
	"delete": true, "remove": true, "destroy": true, "update": true,
	"edit": true, "modify": true, "save": true, "create": true,
	"add": true, "approve": true, "reject": true, "cancel": true,
	"share": true, "revoke": true, "publish": true, "unpublish": true,
	"submit": true, "send": true, "pay": true, "transfer": true,
	"archive": true, "unarchive": true, "restore": true,
	"activate": true, "deactivate": true, "suspend": true,
	"assign": true, "invite": true, "accept": true, "decline": true,
	"confirm": true, "reset": true, "purge": true, "wipe": true,
	"erase": true, "drop": true, "terminate": true, "disable": true,
	"enable": true, "lock": true, "unlock": true, "unshare": true,
	"trash": true, "undelete": true, "softdelete": true,
	"discard": true, "deletion": true, "recover": true,
	"quarantine": true, "hide": true, "suppress": true,
	"tombstone": true, "retire": true, "bin": true,
}

func templateHasWriteWord(template string) bool {
	for _, tok := range strings.FieldsFunc(strings.ToLower(template),
		func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
		}) {
		if adminWriteWords[tok] {
			return true
		}
	}
	return false
}

func isLoginBounceAdmin(ex models.Exchange) bool {
	loc, _ := models.HeaderValue(ex.ResponseHeaders, "Location")
	for _, seg := range strings.FieldsFunc(strings.ToLower(loc), func(r rune) bool {
		return r == '/' || r == '?' || r == '#' || r == '&' || r == '='
	}) {
		switch seg {
		case "login", "signin", "sign-in", "auth", "oauth", "sso":
			return true
		}
	}
	return false
}

// Analyze inventories privileged routes in the recordings,
// in verdict-severity order, then template order.
func Analyze(exchanges []models.Exchange) []Route {
	type routeAgg struct {
		route      Route
		identities map[string]bool
		served     map[string]bool
		methods    map[string]bool
		valKeys    map[string]bool
		refKeys    map[string]bool
	}
	routes := map[string]*routeAgg{}
	for _, ex := range exchanges {
		template, segment := routeOf(ex.URL)
		if segment == "" {
			continue
		}
		origin := originOf(ex.URL)
		key := origin + "\x00" + template
		agg, ok := routes[key]
		if !ok {
			agg = &routeAgg{
				route:      Route{Template: template, Segment: segment, origin: origin, servedKnown: true},
				identities: map[string]bool{},
				served:     map[string]bool{},
				methods:    map[string]bool{},
				valKeys:    map[string]bool{},
				refKeys:    map[string]bool{},
			}
			routes[key] = agg
		}
		method := effectiveMethod(ex, normalizeMethod(ex.Method))
		agg.route.Hits++
		if label := normalizeLabel(ex.IdentityLabel); label != "" {
			agg.identities[label] = true
		}
		if method != "" {
			agg.methods[method] = true
		}
		if isSuccess(ex.Status) {
			agg.route.Successes++
			if label := normalizeLabel(ex.IdentityLabel); label != "" {
				agg.served[label] = true
			}
			// PURGE and a state-changing subaction riding
			// a safe verb (GET …/delete, the soft-delete
			// shape) are write successes too (lane M): a
			// refusal elsewhere must not mask them.
			switch method {
			case "PUT", "PATCH", "DELETE", "POST", "PURGE":
				agg.route.WriteSuccesses++
			default:
				if templateHasWriteWord(template) {
					agg.route.WriteSuccesses++
				}
			}
		}
		if isRefusal(ex.Status) {
			agg.route.Refusals++
			agg.refKeys[normalizeLabel(ex.IdentityLabel)+"\x00"+method] = true
		}
		if isValidationFailure(ex.Status) {
			agg.route.ValidationFailures++
			agg.valKeys[normalizeLabel(ex.IdentityLabel)+"\x00"+method] = true
		}
		if (ex.Status == 410 || ex.Status == 302 || ex.Status == 303) &&
			(method == "PUT" || method == "PATCH" || method == "DELETE" ||
				method == "POST" || method == "PURGE" ||
				templateHasWriteWord(template)) &&
			!isLoginBounceAdmin(ex) {
			// Gone / PRG-redirect write evidence from an
			// identity/method no refusal judged (lane M).
			agg.valKeys[normalizeLabel(ex.IdentityLabel)+"\x00"+method] = true
		}
	}
	out := []Route{}
	for _, agg := range routes {
		route := agg.route
		route.Identities = sortedKeys(agg.identities)
		route.served = sortedKeys(agg.served)
		route.Methods = sortedKeys(agg.methods)
		switch {
		case route.WriteSuccesses > 0 || (route.Successes > 0 && route.Refusals == 0):
			// Served wins (review 2026-12-27): a
			// refusal on another method/identity must
			// not mask a write success — read guarded,
			// write open is the BFLA shape.
			route.Verdict = VerdictOpen
		case func() bool {
			for k := range agg.valKeys {
				if !agg.refKeys[k] {
					return true
				}
			}
			return false
		}():
			// Validation evidence (400/409/422: passed
			// authorisation, failed later) from an
			// identity/method the refusal never judged
			// must not pool into "some check exists"
			// (lane M). Same identity+method validation
			// beside its refusal stays refused (pinned).
			route.Verdict = VerdictInconclusive
		case route.Refusals > 0:
			route.Verdict = VerdictRefused
		default:
			route.Verdict = VerdictInconclusive
		}
		out = append(out, route)
	}
	severity := map[string]int{VerdictOpen: 0, VerdictInconclusive: 1, VerdictRefused: 2}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return out[i].origin < out[j].origin
	})
	return out
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
