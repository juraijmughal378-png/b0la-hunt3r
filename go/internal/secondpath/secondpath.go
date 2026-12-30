// Package secondpath is the second-path inventory over recorded
// traffic: the third extra-session build of 2026-12-07, from the
// round-4 research note
// (hidden_files/research/bola-extra-research-20261207.md §1).
//
// SoundsCode's "Where it hides": the reviewed GET /resource/:id
// route is usually fine; the bugs live on the second path to the
// same data — nested routes, bulk endpoints that accept arrays
// of IDs, exports, search indexes, webhook payloads, admin
// panels that bypass the service layer. "Every ticket that adds
// a new way to read existing data needs its own ownership
// check." The coverage module inventories declared operations,
// but a second-path inventory — the same object family reachable
// through more than one operation — is a different axis, and it
// is offline-measurable from recordings.
//
// For each object ID observed in the recordings, the module
// groups the endpoint templates (METHOD + path with ID-shaped
// segments collapsed) that touched it. A family is one object
// on one collection prefix; the shortest GET detail template is
// the primary path and every other template is a second path,
// classified as nested, bulk, export, search, webhook, admin,
// or other. For each second path the module records whether any
// exchange on it ever returned 401/403/404 — evidence that
// some authorisation check exists on that path at all. A second
// path with no refusal evidence is the signal: the ownership
// check on the primary route may not be replicated there.
//
// Object IDs are extracted from path segments, query-string
// id/*_id values, and JSON request/response bodies under
// id/*_id keys (the ownership extraction rule). Unlike grants,
// the response body IS consulted here: the question is "was
// this object served here", not "what did the caller ask
// for" — a list response serving fifty objects is fifty
// second-path touches, and the response names the objects
// themselves, not a subscription record. Values are never
// recorded, only IDs and template shapes.
//
// Verdicts per family: second_path_checked (every second path
// showed a refusal at least once) / second_path_unchecked (at
// least one second path never showed one). Families seen on a
// single template are counted in the summary only, not
// reported — one path is not a second path.
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants rule. The module proves an
// object is reachable through more than one route and whether
// the recordings show any check on the alternate route. It
// cannot prove the alternate route enforces the same ownership
// rule as the primary one: that needs cross-identity probes
// (Week 3 traffic, stopped by the user) and the Week 4 oracle.
// The spec-side half — whether the alternate operation even
// declares the same auth as the primary — is Phase 2 intake,
// not built here.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package secondpath

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	hex32Re    = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts.
const (
	VerdictChecked   = "second_path_checked"
	VerdictUnchecked = "second_path_unchecked"
)

// Second-path kinds.
const (
	KindPrimary = "primary"
	KindNested  = "nested"
	KindBulk    = "bulk"
	KindExport  = "export"
	KindSearch  = "search"
	KindWebhook = "webhook"
	KindAdmin   = "admin"
	KindPublic  = "public"
	KindOther   = "other"
)

func isIDShaped(segment string) bool {
	id := normID(segment)
	return numericRe.MatchString(id) ||
		uuidRe.MatchString(id) ||
		objectIDRe.MatchString(id) ||
		hex32Re.MatchString(id) ||
		models.IsOpaqueIDSegment(segment)
}

// stripFormat drops format characters (all of Unicode
// Cf, variation selectors, combining grapheme joiner),
// the invisible spellings that split one name or ID in
// two. The enumerated subset missed tag characters and
// friends (2026-12-23 review, tenantid wave31 precedent).
func isFormatRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) ||
		r == 0x034f || r == 0x17b4 || r == 0x17b5 ||
		r >= 0xfe00 && r <= 0xfe0f ||
		r >= 0xe0100 && r <= 0xe01ef
}

func stripFormat(s string) string {
	return strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		return r
	}, s)
}

// normID folds ID spellings of one object together:
// UUID and ObjectId case, numeric leading zeros, and
// surrounding padding on string-carried IDs.
func normID(id string) string {
	id = stripFormat(strings.TrimSpace(id))
	// Braced and URN UUID spellings name the same object
	// as the bare UUID in the detail route.
	if strings.HasPrefix(id, "{") && strings.HasSuffix(id, "}") {
		id = strings.TrimSpace(id[1 : len(id)-1])
	}
	if lower := strings.ToLower(id); strings.HasPrefix(lower, "urn:uuid:") {
		id = id[len("urn:uuid:"):]
	} else if strings.HasPrefix(lower, "uuid:") {
		id = id[len("uuid:"):]
	}
	if uuidRe.MatchString(id) || objectIDRe.MatchString(id) ||
		hex32Re.MatchString(id) {
		return strings.ToLower(id)
	}
	// "+42" and "42.0" are spellings of object 42.
	id = strings.TrimPrefix(id, "+")
	if i := strings.Index(id, "."); i > 0 && numericRe.MatchString(id[:i]) &&
		strings.Trim(id[i+1:], "0") == "" && len(id[i+1:]) > 0 {
		id = id[:i]
	}
	if numericRe.MatchString(id) {
		if trimmed := strings.TrimLeft(id, "0"); trimmed != "" {
			return trimmed
		}
		return "0"
	}
	return id
}

// normalizeLabel folds padded/control spellings of one
// identity together (first field wins). A secret-,
// email- or token-shaped or oversized label never
// prints: it redacts with a hash suffix so distinct
// labels stay distinct (2026-12-23 review; Identities
// printed the raw label, tenantid wave5A precedent).
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if isFormatRune(r) {
			return -1
		}
		return r
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	label = reviewFoldString(fields[0])
	lower := strings.ToLower(label)
	secret := strings.Contains(label, "@") ||
		models.IsTokenPathSegment(label) || reviewContainsSecret(label) ||
		len([]rune(label)) > 64
	if !secret {
		for _, prefix := range []string{
			"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
			"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-",
			"xoxp-", "xoxa-", "xoxr-", "xoxs-", "xoxe-", "npm_", "pypi-", "whsec_", "hf_",
			"gsk_", "xai-", "sg.", "shpat_", "shpca_", "shppa_", "shpss_",
			"ya29.", "dop_v1_", "doo_v1_", "dor_v1_", "r8_", "pplx-",
			"sq0atp-", "sq0csp-", "hvs.", "hvb.", "gocspx-", "glrt-", "xapp-",
			"-----begin",
		} {
			if strings.Contains(lower, prefix) {
				secret = true
				break
			}
		}
	}
	if secret {
		sum := sha256.Sum256([]byte(lower))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return label
}

// isSecretShapedValue reports whether an ID candidate
// is really credential material wearing an ID name:
// document_id=<provider key> grouped and printed the
// key as Family.ObjectID (2026-12-25 lane AI). UUID,
// ObjectId, 32-hex and numeric IDs are object IDs by
// design here and stay printable; a token-shaped opaque
// value is not.
func isSecretShapedValue(v string) bool {
	if v == "" || numericRe.MatchString(v) ||
		uuidRe.MatchString(v) || objectIDRe.MatchString(v) ||
		hex32Re.MatchString(v) {
		return false
	}
	lower := strings.ToLower(v)
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
		"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-",
		"xoxp-", "xoxa-", "xoxr-", "xoxs-", "xoxe-", "npm_", "pypi-", "whsec_", "hf_",
		"dop_v1_", "hf_", "-----begin", "akia", "asia", "aiza",
		"gsk_", "xai-", "sg.", "shpat_", "shpca_", "shppa_", "shpss_",
		"ya29.", "dop_v1_", "doo_v1_", "dor_v1_", "r8_", "pplx-",
		"sq0atp-", "sq0csp-", "hvs.", "hvb.", "gocspx-", "glrt-", "xapp-",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	return models.IsTokenPathSegment(v)
}

// foldRouteWord folds collection spellings of one route
// word together: case, fullwidth and common homoglyphs.
// /Documents/42 and /documents/42/export were two
// single-template families, so the second path was
// missed entirely (2026-12-25 lane AI).
func foldRouteWord(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 0xff01 && r <= 0xff5e {
			r -= 0xfee0
		}
		switch r {
		case 'а', 'А', 'α':
			return 'a'
		case 'е', 'Е':
			return 'e'
		case 'о', 'О', 'ο':
			return 'o'
		case 'р', 'Р':
			return 'p'
		case 'с', 'С':
			return 'c'
		case 'х', 'Х':
			return 'x'
		case 'і', 'І':
			return 'i'
		case 'ѕ', 'Ѕ':
			return 's'
		case 'һ', 'Һ':
			return 'h'
		case 'ј', 'Ј':
			return 'j'
		}
		return r
	}, strings.ToLower(stripFormat(reviewFoldString(s))))
}

// normalizeMethod upper-cases a method and drops all
// whitespace/control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f ||
			isFormatRune(r) {
			return -1
		}
		if r >= 0xff01 && r <= 0xff5e {
			r -= 0xfee0
		}
		return r
	}, method)
	return strings.ToUpper(foldRouteWord(method))
}

// effectiveMethod folds spellings of one operation
// together for template grouping: HEAD is the GET route
// without a body, and a POST tunnelling DELETE via
// _method / method_override (query, form/JSON body or
// override header) is the DELETE route — counting either
// as a second template fabricated a second path to the
// same operation (2026-12-25 lane AI).
func effectiveMethod(ex models.Exchange) string {
	method := normalizeMethod(ex.Method)
	if method == "HEAD" {
		return "GET"
	}
	if method != "GET" && method != "POST" {
		return method
	}
	candidates := []string{}
	if parsed, err := parseURLLoose(ex.URL); err == nil {
		for _, pair := range parsePairs(parsed.RawQuery) {
			if strings.EqualFold(pair[0], "_method") ||
				strings.EqualFold(pair[0], "method_override") {
				candidates = append(candidates, pair[1])
			}
		}
	}
	if ex.RequestBody != "" {
		if parsed, err := jsonx.Parse([]byte(ex.RequestBody)); err == nil {
			if obj, ok := parsed.(*jsonx.Object); ok {
				for _, key := range obj.Keys {
					if strings.EqualFold(key, "_method") ||
						strings.EqualFold(key, "method_override") {
						if v, ok := obj.Values[key].(string); ok {
							candidates = append(candidates, v)
						}
					}
				}
			}
		} else {
			for _, pair := range parsePairs(ex.RequestBody) {
				if strings.EqualFold(pair[0], "_method") ||
					strings.EqualFold(pair[0], "method_override") {
					candidates = append(candidates, pair[1])
				}
			}
		}
	}
	for _, name := range []string{
		"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method",
	} {
		for _, value := range models.HeaderValues(ex.RequestHeaders, name) {
			candidates = append(candidates, strings.Split(value, ",")...)
		}
	}
	for _, candidate := range candidates {
		switch verb := normalizeMethod(candidate); verb {
		case "PUT", "PATCH", "DELETE", "POST":
			return verb
		}
	}
	return method
}

// parsePairs splits a query string on both '&' and ';'
// separators and percent-decodes names and values; a pair
// that does not decode is dropped.
func parsePairs(raw string) [][2]string {
	var out [][2]string
	for _, pair := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, _ := strings.Cut(pair, "=")
		name, err1 := url.QueryUnescape(name)
		value, err2 := url.QueryUnescape(value)
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, [2]string{name, value})
	}
	return out
}

func hasControlOrInvalid(seg string) bool {
	for _, r := range seg {
		if r < 0x20 || r == 0x7f || r == '�' {
			return true
		}
	}
	return false
}

// isIDKey / isIDsKey accept snake_case and camelCase
// boundaries: id, document_id, documentId, documentID
// (the Go-style initialism), ids, document_ids,
// documentIds, documentIDs. "valid" is not an ID key,
// and an all-caps word merely ending in ID ("VOID")
// is not either: the initialism needs a lowercase or
// digit stem before it.
// keyBase is a query/form key before any bracket
// suffix: ids[], document_id[0] judge by their base.
func keyBase(key string) string {
	key = stripFormat(strings.TrimSpace(key))
	if i := strings.Index(key, "["); i >= 0 {
		return key[:i]
	}
	return key
}

func isIDKey(key string) bool {
	key = keyBase(key)
	lowered := strings.ToLower(key)
	return lowered == "id" || strings.HasSuffix(lowered, "_id") ||
		strings.HasSuffix(key, "Id") && len(key) > 2 ||
		hasInitialismSuffix(key, "ID")
}

func isIDsKey(key string) bool {
	key = keyBase(key)
	lowered := strings.ToLower(key)
	return lowered == "ids" || strings.HasSuffix(lowered, "_ids") ||
		strings.HasSuffix(key, "Ids") && len(key) > 3 ||
		hasInitialismSuffix(key, "IDs")
}

func hasInitialismSuffix(key, suffix string) bool {
	if len(key) <= len(suffix) || !strings.HasSuffix(key, suffix) {
		return false
	}
	stem := key[len(key)-len(suffix)-1]
	return stem >= 'a' && stem <= 'z' || stem >= '0' && stem <= '9'
}

// isSensitiveName reports whether a field, query key or
// collection segment names session/auth material. A
// UUID under session_token, a session_id query value or
// a /sessions/<uuid> path is a credential, not an
// object reachable by a second path: collecting it
// fabricated families and printed the credential as
// Family.ObjectID (2026-12-23 review, xloc rule).
// Matching is by name part or glued suffix, so author,
// tokenizer and secretary stay collectable.
// sensitiveNameCache memoises the pure isSensitiveName
// (field/query names repeat across exchanges; the map
// literal alone allocated 67MB per 10k Collect in the
// 2026-12-23 stress profile). Bounded like models'
// foldCache. Only safe keys are stored verbatim
// (2026-12-23 adversarial review): a collection segment
// or query key can itself be a token/email/ID value, and
// retaining it verbatim as a process-lifetime map key
// would keep the credential this check exists to exclude,
// while distinct values filled the cap ahead of
// repeatable name vocabulary. Unsafe keys memoise under
// a hash key instead (models.MemoHashStore).
var sensitiveNameCache sync.Map // string -> bool
var sensitiveNameCacheSize atomic.Int64
var sensitiveNameHashCache sync.Map // [16]byte -> bool
var sensitiveNameHashCacheSize atomic.Int64

const sensitiveNameCacheCap = 50000

func isSensitiveName(name string) bool {
	if v, ok := sensitiveNameCache.Load(name); ok {
		return v.(bool)
	}
	if v, ok := models.MemoHashLoad(&sensitiveNameHashCache, name); ok {
		return v.(bool)
	}
	out := isSensitiveNameUncached(name)
	if models.MemoKeySafe(name) {
		models.MemoStore(&sensitiveNameCache, &sensitiveNameCacheSize,
			sensitiveNameCacheCap, name, out)
	} else {
		models.MemoHashStore(&sensitiveNameHashCache, &sensitiveNameHashCacheSize,
			sensitiveNameCacheCap, name, out)
	}
	return out
}

var sensitiveNameParts = map[string]bool{
	"token": true, "session": true, "csrf": true,
	"auth": true, "password": true, "passwd": true,
	"pwd": true, "secret": true, "credential": true,
	"credentials": true, "otp": true, "totp": true,
	"passcode": true, "cookie": true, "nonce": true,
	"bearer": true, "jwt": true, "sid": true,
	"apikey": true,
}

func isSensitiveNameUncached(name string) bool {
	name = stripFormat(strings.TrimSpace(name))
	// Bracket/dotted carriers judge by their parts.
	parts := segmentTokens(name)
	for i, part := range parts {
		if sensitiveNameParts[part] || sensitiveNameParts[singularise(part)] {
			return true
		}
		if part == "key" && i > 0 {
			switch parts[i-1] {
			case "api", "access", "private", "secret",
				"hmac", "aes", "pgp", "deploy", "shared":
				return true
			}
		}
	}
	glued := strings.Join(parts, "")
	switch glued {
	case "phpsessid", "sessid", "connectsid", "jsessionid",
		"sessionid", "authtoken", "csrftoken", "accesstoken",
		"refreshtoken", "apikey", "accesskey", "privatekey",
		"secretkey",
		// Secret compounds with no trigger word
		// (2026-12-29b): a master-seed / recovery-phrase
		// collection names credential material.
		"masterseed", "backupseed", "recoveryphrase",
		"backupphrase", "seedwords", "hmackey", "aeskey",
		"pgpkey", "deploykey", "presharedkey", "sharedkey":
		return true
	}
	stem := glued
	for _, suffix := range []string{"uuid", "ids", "id"} {
		if strings.HasSuffix(stem, suffix) && len(stem) > len(suffix) {
			stem = stem[:len(stem)-len(suffix)]
			break
		}
	}
	for _, word := range []string{
		"token", "session", "csrf", "password", "passwd",
		"pwd", "secret", "credential", "credentials",
		"apikey", "accesskey", "privatekey", "secretkey",
		"auth", "otp", "totp", "passcode", "cookie",
		"nonce", "bearer", "jwt",
	} {
		if stem == word || strings.HasSuffix(stem, word) {
			return true
		}
	}
	return false
}

// isBareIDKey reports the bare id/ids key spellings.
func isBareIDKey(key string) bool {
	lowered := strings.ToLower(keyBase(key))
	return lowered == "id" || lowered == "ids"
}

// parseURLLoose parses a URL the way a browser resolves
// it first: padding trimmed, tab/newline stripped,
// backslashes are separators in the head of a
// special-scheme or protocol-relative URL (tenantid
// wave5A precedent).
func parseURLLoose(rawURL string) (*url.URL, error) {
	rawURL = strings.Trim(rawURL, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	rawURL = perfReplacer1.Replace(rawURL)
	if i := strings.Index(rawURL, ":"); i > 0 && isSchemeSpelling(rawURL[:i]) ||
		strings.HasPrefix(rawURL, "//") || strings.HasPrefix(rawURL, "\\\\") {
		head, tail := rawURL, ""
		if j := strings.IndexAny(rawURL, "?#"); j >= 0 {
			head, tail = rawURL[:j], rawURL[j:]
		}
		rawURL = strings.ReplaceAll(head, "\\", "/") + tail
	}
	return url.Parse(rawURL)
}

func isSchemeSpelling(s string) bool {
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
		case i > 0 && (r >= '0' && r <= '9' || r == '+' || r == '-' || r == '.'):
		default:
			return false
		}
	}
	return s != ""
}

// originOf canonicalises the grouping origin (never
// rendered): lower-cased host, trailing dot dropped,
// default port folded, loopback spellings unified.
// Families are scoped by origin: documents/42 on two
// applications is two objects, and merging them
// fabricated a second path (2026-12-23 review;
// tenantid fixed the same merge in wave5A). An unknown
// or relative host is "".
func originOf(rawURL string) string {
	parsed, err := parseURLLoose(rawURL)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	// IDNA spellings of one host (punycode vs Unicode,
	// fullwidth, ideographic dots) are one origin
	// (review 2026-12-28 third pass); homoglyph hosts
	// stay distinct, per reviewHost.
	host := reviewHost(strings.TrimRight(
		strings.ToLower(stripFormat(parsed.Hostname())), "."))
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	} else if host == "localhost" || isLoopbackAton(host) {
		host = "localhost"
	}
	rawPort := parsed.Port()
	if rawPort == "" {
		return host
	}
	portNum, err := strconv.Atoi(rawPort)
	if err != nil || portNum > 65535 {
		return ""
	}
	if strings.EqualFold(parsed.Scheme, "https") && portNum == 443 ||
		strings.EqualFold(parsed.Scheme, "http") && portNum == 80 {
		return host
	}
	return host + ":" + strconv.Itoa(portNum)
}

func isLoopbackAton(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return false
	}
	values := make([]uint64, 0, len(parts))
	for _, part := range parts {
		v, ok := parseAtonPart(part)
		if !ok {
			return false
		}
		values = append(values, v)
	}
	if len(values) == 1 {
		return values[0]>>24 == 127 && values[0] <= 0xffffffff
	}
	return values[0] == 127
}

func parseAtonPart(part string) (uint64, bool) {
	if part == "" {
		return 0, false
	}
	base := 10
	digits := part
	switch {
	case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
		base, digits = 16, part[2:]
	case len(part) > 1 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	v, err := strconv.ParseUint(digits, base, 64)
	return v, err == nil
}

// pathSegments returns the URL path segments of an
// exchange, normalised the way a handler sees them:
// the escaped path is split first and each segment
// decoded on its own (an encoded %2F stays data inside
// one segment instead of forging a nested route,
// 2026-12-23 review), ;matrix parameters (whose values
// are session-id shaped) stripped, dot segments
// resolved.
func pathSegments(rawURL string) []string {
	parsed, err := parseURLLoose(rawURL)
	if err != nil {
		return nil
	}
	out := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		seg = stripFormat(seg)
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			continue
		}
		out = append(out, seg)
	}
	return out
}

// pathTemplate renders a URL path with ID-shaped segments
// collapsed, so /documents/123/export and /documents/456/export
// share one template.
func pathTemplate(rawURL string) string {
	segments := pathSegments(rawURL)
	for i, seg := range segments {
		switch {
		case hasControlOrInvalid(seg) || strings.ContainsAny(seg, `/\`) ||
			isSecretShapedValue(seg):
			segments[i] = "{redacted}"
		case isIDShaped(seg):
			segments[i] = "{id}"
		default:
			segments[i] = models.FoldPathSegment(seg)
		}
	}
	return "/" + strings.Join(segments, "/")
}

// idCount counts the collapsed ID segments in a template.
func idCount(template string) int {
	return strings.Count(template, "{id}")
}

// objectRef is one (object ID, collection) pair from an exchange.
// The collection is the segment immediately before the ID in
// the path, or the last segment of the path template for a body
// or query ID — a list response and its detail route then share
// one family, which is the point: the list is a second path to
// the same objects.
//
// A body/query ID is attributed to the single path-anchored
// family for that ID only with positive evidence: the ID is
// long (UUID / 24-hex, where collision is negligible), the
// field name hints at the family's collection
// (`document_id` → documents), the route's own collection
// segment matches it (a list response), or the route names the
// collection anywhere in its path (`/api/documents/annotate`
// acts on documents). A short numeric ID with none of those
// stays in its own template family: in the crAPI recordings
// the dashboard, the vehicles list and the contact-mechanic
// reply all carry a bare `"id": 6` that is NOT order 6, and
// attributing them would invent a second path. When the ID is
// anchored in two or more collections, or in none, the hit
// stays in its own template family instead of guessing.
type objectRef struct {
	id         string
	collection string
	hint       string // singularised field-name hint, "" for bare id/ids
}

// singularise lowercases a word and strips trailing s's, so
// "documents", "document" and the Juice Shop typo "Addresss"
// all compare equal to their singular. Crude, but both sides
// get the same treatment, so equality is what matters.
func singularise(s string) string {
	return strings.TrimRight(strings.ToLower(s), "s")
}

// isLongID reports whether an ID is long enough that a
// collision across collections is negligible: a UUID or a
// 24-hex ObjectId.
func isLongID(id string) bool {
	id = normID(id)
	return uuidRe.MatchString(id) || objectIDRe.MatchString(id) ||
		hex32Re.MatchString(id)
}

// hintOf derives the collection hint from a JSON/query key:
// "document_id" → "document", "order_ids" → "order", bare
// "id" / "ids" → "" (no hint).
func hintOf(key string) string {
	key = keyBase(key)
	lowered := strings.ToLower(key)
	if lowered == "id" || lowered == "ids" {
		return ""
	}
	// The stem folds like a route collection (fullwidth,
	// homoglyph, format characters): "ｄocument_id" and
	// "ｕser_id" name their collections exactly as
	// "document_id"/"user_id" do, for attribution and
	// for the veto alike (review 2026-12-28 second
	// pass). Only the stem folds — folding the whole key
	// would lower-case away the camelCase boundary.
	stem := func(v string) string {
		return singularise(foldRouteWord(v))
	}
	if strings.HasSuffix(lowered, "_id") {
		return stem(key[:len(key)-len("_id")])
	}
	if strings.HasSuffix(lowered, "_ids") {
		return stem(key[:len(key)-len("_ids")])
	}
	if strings.HasSuffix(key, "Ids") && len(key) > 3 {
		return stem(key[:len(key)-3])
	}
	if strings.HasSuffix(key, "Id") && len(key) > 2 {
		return stem(key[:len(key)-2])
	}
	if hasInitialismSuffix(key, "IDs") {
		return stem(key[:len(key)-3])
	}
	if hasInitialismSuffix(key, "ID") {
		return stem(key[:len(key)-2])
	}
	return ""
}

// anchoredRefs extracts the object IDs named in the URL path,
// with the collection of each: the single segment immediately
// before the ID. /api/documents/123, /api/admin/documents/123
// and /api/documents/123/comments all name the documents
// family — the admin panel and the sub-resource route are
// second paths to the same objects, which is the point. A
// numeric 7 as a product and as an order stays distinct
// ("products" vs "orders"). These are the firm attributions:
// the path says which collection the object belongs to.
func anchoredRefs(ex models.Exchange) []objectRef {
	seen := map[string]bool{}
	out := []objectRef{}
	segments := pathSegments(ex.URL)
	for i, seg := range segments {
		if !isIDShaped(seg) {
			continue
		}
		collection := "/"
		if i > 0 {
			// An ID under a session/token collection is
			// credential material, never an object.
			if isSensitiveName(segments[i-1]) {
				continue
			}
			// A token/control-shaped collection segment
			// is a value, not route structure: fold it
			// so it cannot ride into Family.Collection.
			collection = segments[i-1]
			if hasControlOrInvalid(collection) ||
				strings.ContainsAny(collection, `/\`) ||
				isSecretShapedValue(collection) {
				collection = "{redacted}"
			} else {
				collection = foldRouteWord(models.FoldPathSegment(collection))
			}
		}
		id := normID(seg)
		key := id + "\x00" + collection
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, objectRef{id: id, collection: collection})
	}
	return out
}

// templateCollection names the collection a route acts on: the
// last non-ID path segment, skipping trailing verb/list words
// (batch, bulk, all, list, recent, search, export, download,
// import) — /api/documents/batch acts on documents, and
// /workshop/api/shop/orders/all lists orders.
func templateCollection(template string) string {
	skip := map[string]bool{
		"all": true, "list": true, "recent": true, "search": true,
		"export": true, "download": true, "import": true,
		"batch": true, "bulk": true,
	}
	segments := strings.Split(strings.Trim(template, "/"), "/")
	for i := len(segments) - 1; i >= 0; i-- {
		seg := segments[i]
		lowered := strings.ToLower(seg)
		if seg == "" || seg == "{id}" || skip[lowered] {
			continue
		}
		// Compound verb segments (export-all,
		// batchDelete) are verbs, not collections.
		if toks := segmentTokens(seg); len(toks) > 1 && skip[toks[0]] {
			continue
		}
		if strings.Contains(lowered, "bulk") || strings.Contains(lowered, "batch") {
			continue
		}
		return foldRouteWord(seg)
	}
	return "/"
}

// addFloatingRef appends one floating ref, deduping on
// (id, collection, hint) with bare/hinted merging
// (review 2026-12-28): a bare "id" and a hinted
// "document_id" for the same object are one ref carrying
// the hint, whichever came first — the hint is both the
// positive evidence Analyze attributes by and, for a
// user_id naming another resource, the veto a bare
// long-ID ref must not bypass. Distinct hints for one
// object stay distinct refs.
func addFloatingRef(out *[]objectRef, seen map[string]bool, id, collection, hint string) {
	key := id + "\x00" + collection + "\x00" + hint
	if seen[key] {
		return
	}
	bareKey := id + "\x00" + collection + "\x00"
	hintedKey := bareKey + "\x00hinted"
	if hint == "" && seen[hintedKey] {
		return
	}
	seen[key] = true
	if hint != "" {
		seen[hintedKey] = true
		if seen[bareKey] {
			for i := range *out {
				if (*out)[i].id == id &&
					(*out)[i].collection == collection &&
					(*out)[i].hint == "" {
					(*out)[i].hint = hint
					return
				}
			}
		}
	}
	*out = append(*out, objectRef{id: id, collection: collection, hint: hint})
}

// floatingRefs extracts the object IDs named anywhere else in
// the exchange — query-string id/*_id values, JSON request-body
// IDs, JSON response-body IDs — with the route's collection as
// their provisional collection. Analyze re-attributes them to
// a path-anchored family only with positive evidence (see the
// objectRef comment).
func floatingRefs(ex models.Exchange) []objectRef {
	seen := map[string]bool{}
	out := []objectRef{}
	collection := templateCollection(pathTemplate(ex.URL))
	add := func(id, hint string) {
		if id == "" {
			return
		}
		// A bare ID served by a session/token route is
		// the credential itself, not an object; a named
		// hint (user_id in a session payload) still
		// names its object.
		if hint == "" && isSensitiveName(collection) {
			return
		}
		addFloatingRef(&out, seen, normID(id), collection, hint)
	}
	if parsed, err := parseURLLoose(ex.URL); err == nil {
		// Manual pair parsing: a semicolon separator must
		// not drop the ID pair beside it (url.Values does),
		// and ids/*_ids query keys name objects exactly
		// like their body counterparts, comma lists too.
		for _, pair := range parsePairs(parsed.RawQuery) {
			key, value := pair[0], pair[1]
			if isSensitiveName(key) {
				continue
			}
			switch {
			case isIDKey(key):
				// document_id=42,43 is a bulk list in
				// one parameter, not one opaque ID.
				for _, v := range strings.Split(value, ",") {
					add(v, hintOf(key))
				}
			case isIDsKey(key):
				for _, v := range strings.Split(value, ",") {
					add(v, hintOf(key))
				}
			}
		}
	}
	for _, body := range []string{ex.RequestBody, ex.ResponseBody} {
		if body == "" {
			continue
		}
		if parsed, err := jsonx.Parse([]byte(body)); err == nil {
			collectBodyIDs(parsed, collection, &out, seen)
			continue
		}
		// A form-encoded body names objects exactly like
		// the query string: document_id=42, ids[]=42.
		// Only id-shaped keys count, so prose with an
		// "=" in it names nothing.
		for _, pair := range parsePairs(body) {
			if isSensitiveName(pair[0]) {
				continue
			}
			if isIDKey(pair[0]) || isIDsKey(pair[0]) {
				for _, v := range strings.Split(pair[1], ",") {
					add(v, hintOf(pair[0]))
				}
			}
		}
	}
	return out
}

// parentObjectHint derives a collection hint from the key
// naming the object a bare id sits in — {"user":{"id":42}},
// {"users":[{"id":42}]}, the GraphQL/envelope shape
// (2026-12-29). Wrapper keys (data, items, …), metadata
// keys and sensitive keys name no collection.
func parentObjectHint(parentKey string) string {
	if parentKey == "" || isSensitiveName(parentKey) {
		return ""
	}
	hint := singularise(foldRouteWord(parentKey))
	switch hint {
	case "data", "result", "item", "record", "response",
		"payload", "object", "entity", "node", "edge",
		"page", "meta", "error", "detail", "value",
		"content", "body", "info", "attribute":
		return ""
	}
	if metadataHints[hint] {
		return ""
	}
	for _, r := range hint {
		if !(r >= 'a' && r <= 'z') {
			return ""
		}
	}
	return hint
}

// collectBodyIDs walks a parsed JSON value in document order and
// appends ID-shaped values found under id/*_id keys, mirroring
// ownership's idsFromJSON rule (string or integer values). Bare
// UUID strings anywhere in the document are also collected:
// a UUID is an ID by shape alone, whatever key carries it.
// Each ref carries the field-name hint of the key that named
// it ("" for a bare "id"), so Analyze can tell a document_id
// from a user_id.
func collectBodyIDs(value any, collection string, out *[]objectRef, seen map[string]bool) {
	collectBodyIDsDepth(value, collection, out, seen, 64, true, false, "")
}

// top marks the document root: a bare top-level array is
// an ID list, but scalars in a nested array under an
// unknown key ({"tags":["red"]}, coordinates, scores)
// are data, not object references — only a bare long ID
// (UUID/ObjectId) names an object by shape alone there.
// sensitiveCtx marks a value sitting under a sensitive
// key or object: a bare long ID there is credential
// material, and a bare id under a sensitive parent is
// the credential's own id. A named hint below it
// ({"auth":{"user_id":42}}) still names its object.
func collectBodyIDsDepth(value any, collection string, out *[]objectRef, seen map[string]bool, depth int, top bool, sensitiveCtx bool, parentKey string) {
	if depth <= 0 {
		return
	}
	add := func(id, hint string) {
		if id == "" {
			return
		}
		// A bare ID served by a session/token route is
		// the credential itself, not an object; a named
		// hint (user_id in a session payload) still
		// names its object.
		if hint == "" && isSensitiveName(collection) {
			return
		}
		addFloatingRef(out, seen, normID(id), collection, hint)
	}
	switch v := value.(type) {
	case *jsonx.Object:
		for _, key := range v.Keys {
			item := v.Values[key]
			keySensitive := isSensitiveName(key)
			if (isIDKey(key) || isIDsKey(key)) && !keySensitive &&
				!(sensitiveCtx && isBareIDKey(key)) {
				// Scalar, comma list, and array spellings
				// all name objects: {"document_id":42},
				// {"ids":"42,43"}, {"document_id":[42,43]}.
				hint := hintOf(key)
				if hint == "" && isBareIDKey(key) {
					hint = parentObjectHint(parentKey)
				}
				switch item := item.(type) {
				case []any:
					for _, elem := range item {
						if s, ok := idString(elem); ok {
							add(s, hint)
						}
					}
				default:
					if s, ok := idString(item); ok {
						for _, part := range strings.Split(s, ",") {
							add(strings.TrimSpace(part), hint)
						}
					}
				}
			}
			collectBodyIDsDepth(item, collection, out, seen, depth-1, false,
				sensitiveCtx || keySensitive, key)
		}
	case []any:
		for _, item := range v {
			if top {
				if s, ok := idString(item); ok {
					add(s, "")
				}
			}
			collectBodyIDsDepth(item, collection, out, seen, depth-1, false, sensitiveCtx, parentKey)
		}
	case string:
		// A bare long ID under a metadata key (etag,
		// requestId) is that metadata value, not an
		// object the route served.
		if !sensitiveCtx && !metadataHints[singularise(hintOf(parentKey))] &&
			!metadataHints[singularise(parentKey)] &&
			isLongID(strings.TrimSpace(v)) {
			add(v, "")
		}
	}
}

// idString renders a JSON value as an ID candidate when it is a
// string or an integer.
func idString(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case json.Number:
		// Any integer spelling, however large: a
		// 19-digit ID in a body is the same object as
		// the 19-digit ID in the detail route, and
		// int64 range must not split the family.
		if numericRe.MatchString(strings.TrimPrefix(v.String(), "-")) {
			return v.String(), true
		}
		// 42.0 is the same object as 42.
		if f, err := strconv.ParseFloat(v.String(), 64); err == nil &&
			f == float64(int64(f)) && f < 1e15 && f > -1e15 {
			return strconv.FormatInt(int64(f), 10), true
		}
		return "", false
	default:
		return "", false
	}
}

// batchSize returns the largest array of IDs in a request body:
// an array under an `ids` / `*_ids` key, or an array of objects
// each carrying an `id` field. Zero when the body carries no
// ID array — the exchange is not a bulk call.
func batchSize(body string) int {
	if body == "" {
		return 0
	}
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		// Form-encoded bulk: ids[]=42&ids[]=43.
		return pairBatchSize(parsePairs(body))
	}
	best := 0
	if arr, ok := parsed.([]any); ok {
		if n := idArrayLen(arr, "ids"); n > best {
			best = n
		}
		if n := idArrayLen(arr, ""); n > best {
			best = n
		}
	}
	var walk func(value any, depth int)
	walk = func(value any, depth int) {
		if depth <= 0 {
			return
		}
		switch v := value.(type) {
		case *jsonx.Object:
			for _, key := range v.Keys {
				item := v.Values[key]
				if arr, ok := item.([]any); ok {
					if n := idArrayLen(arr, key); n > best {
						best = n
					}
				}
				// {"ids":"42,43"} is a bulk list in one
				// string, counted like its array spelling.
				if isIDKey(key) || isIDsKey(key) {
					if s, ok := item.(string); ok && strings.Contains(s, ",") {
						n := 0
						for _, part := range strings.Split(s, ",") {
							if strings.TrimSpace(part) != "" {
								n++
							}
						}
						if n > best {
							best = n
						}
					}
				}
				walk(item, depth-1)
			}
		case []any:
			for _, item := range v {
				walk(item, depth-1)
			}
		}
	}
	walk(parsed, 64)
	return best
}

// pairBatchSize counts a bulk ID list carried in
// query/form pairs: a comma list under an id key, or
// bracket/repeated ids keys. A lone document_id=42 is
// one object, not a batch.
func pairBatchSize(pairs [][2]string) int {
	total, bulk := 0, false
	seenKeys := map[string]int{}
	for _, pair := range pairs {
		if !isIDKey(pair[0]) && !isIDsKey(pair[0]) {
			continue
		}
		seenKeys[keyBase(pair[0])]++
		n := 0
		for _, v := range strings.Split(pair[1], ",") {
			if strings.TrimSpace(v) != "" {
				n++
			}
		}
		if n > 1 || strings.Contains(pair[0], "[") {
			bulk = true
		}
		total += n
	}
	for _, count := range seenKeys {
		if count > 1 {
			bulk = true
		}
	}
	if !bulk {
		return 0
	}
	return total
}

// idArrayLen counts the IDs in one JSON array: every element an
// ID-shaped scalar under an ids/*_ids key, or every element an
// object with an `id` field. A mixed array (some elements with
// IDs, some without) is not a bulk array — it is a data payload
// that happens to contain an ID.
func idArrayLen(arr []any, key string) int {
	if len(arr) == 0 {
		return 0
	}
	if isIDsKey(key) || isIDKey(key) {
		// {"document_id":[42,43]} is a bulk list too.
		for _, item := range arr {
			if _, ok := idString(item); !ok {
				return 0
			}
		}
		return len(arr)
	}
	count := 0
	for _, item := range arr {
		obj, ok := item.(*jsonx.Object)
		if !ok {
			return 0
		}
		// {"document_id":42} and {"_id":42} name their
		// object exactly like {"id":42}.
		hasID := false
		for _, key := range obj.Keys {
			if isIDKey(key) || isIDsKey(key) {
				if _, ok := idString(obj.Values[key]); ok {
					hasID = true
				}
			}
		}
		if !hasID {
			return 0
		}
		count++
	}
	return count
}

// classifyKind names the shape of a second path from its
// template, method, and whether any exchange on it carried an
// ID array. Bulk wins: a batch call is a second path whatever
// its route looks like. Export, search, and webhook are path
// words; nested is two or more ID segments, or a sub-resource
// segment after the object ID.
func classifyKind(template, method string, bulk bool, searchQuery bool) string {
	if bulk {
		return KindBulk
	}
	segments := strings.Split(strings.TrimPrefix(template, "/"), "/")
	for _, seg := range segments {
		// Token match, never substring: export-pdf,
		// adminPanel and exports classify, while
		// research and exporter do not.
		for _, tok := range segmentTokens(seg) {
			switch tok {
			case "export", "exports", "download", "downloads", "report", "reports", "pdf", "csv":
				return KindExport
			case "search", "query":
				return KindSearch
			case "webhook", "webhooks", "hook", "hooks", "callback", "callbacks":
				return KindWebhook
			case "admin", "administrator", "internal", "manage", "management":
				return KindAdmin
			case "public", "shared", "share", "sharing", "embed", "embedded":
				// An explicitly public/shared route is
				// expected to serve without the primary
				// route's ownership check; labelling it
				// keeps the unchecked verdict from
				// reading as a hidden second path
				// (2026-12-23 review).
				return KindPublic
			}
		}
	}
	if searchQuery {
		return KindSearch
	}
	if idCount(template) >= 2 {
		return KindNested
	}
	for i, seg := range segments {
		if seg == "{id}" && i+1 < len(segments) {
			return KindNested
		}
	}
	return KindOther
}

// segmentTokens splits a path segment on
// non-alphanumerics and camelCase boundaries, lowercased.
func segmentTokens(segment string) []string {
	var out []string
	start := -1
	flush := func(end int) {
		if start >= 0 {
			out = append(out, strings.ToLower(segment[start:end]))
			start = -1
		}
	}
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			flush(i)
			continue
		}
		if start < 0 {
			start = i
			continue
		}
		prev := segment[i-1]
		if c >= 'A' && c <= 'Z' &&
			(prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' ||
				prev >= 'A' && prev <= 'Z' && i+1 < len(segment) &&
					segment[i+1] >= 'a' && segment[i+1] <= 'z') {
			flush(i)
			start = i
		}
	}
	flush(len(segment))
	return out
}

// SecondPath is one alternate route to an object family.
type SecondPath struct {
	Template       string
	Kind           string
	Exchanges      int
	Identities     []string
	MaxBatch       int  // bulk only: largest ID array in one request
	PartialSuccess bool // bulk only: a 207 multi-status was observed
	CheckEvidence  bool // a 401/403/404 was observed on this template
	// SuccessEvidence: a 2xx was observed on this
	// template. Without it the recordings name the
	// object on this path but do not prove the path
	// ever served it (2026-12-25 lane AI).
	SuccessEvidence bool
}

// Detail explains the second path in one sentence.
func (p SecondPath) Detail(objectID string) string {
	objectID = displayObjectID(objectID)
	p.Template = scrubMethodTemplate(p.Template)
	switch p.Kind {
	case KindBulk:
		detail := fmt.Sprintf("bulk %s %s object %s with up to %d IDs in one request", p.Template, p.reachVerb(), objectID, p.MaxBatch)
		if p.PartialSuccess {
			detail += "; a 207 multi-status was observed, so per-item outcomes are visible"
		} else {
			detail += "; no 207 multi-status was observed, so per-item authorisation outcomes are not visible in the recordings"
		}
		return detail + p.proofSuffix()
	case KindNested:
		return fmt.Sprintf("nested %s %s object %s through a sub-resource route%s", p.Template, p.reachVerb(), objectID, p.proofSuffix())
	case KindExport:
		return fmt.Sprintf("export %s %s object %s through a download/report route%s", p.Template, p.reachVerb(), objectID, p.proofSuffix())
	case KindSearch:
		return fmt.Sprintf("search %s %s object %s through a search route%s", p.Template, p.reachVerb(), objectID, p.proofSuffix())
	case KindWebhook:
		return fmt.Sprintf("webhook %s %s object %s through a callback route%s", p.Template, p.reachVerb(), objectID, p.proofSuffix())
	case KindPublic:
		return fmt.Sprintf("public/shared %s %s object %s through an explicitly public or shared route — confirm the sharing is intended and scoped to this object%s", p.Template, p.reachVerb(), objectID, p.proofSuffix())
	case KindAdmin:
		return fmt.Sprintf("admin %s %s object %s through an admin/internal route — the panel shape that bypasses the service layer%s", p.Template, p.reachVerb(), objectID, p.proofSuffix())
	default:
		return fmt.Sprintf("second path %s %s object %s through a different route%s", p.Template, p.reachVerb(), objectID, p.proofSuffix())
	}
}

func checkSuffix(evidence bool) string {
	if evidence {
		return "; a 401/403/404 was observed on this path, so some check exists there"
	}
	return "; no 401/403/404 was ever observed on this path in the recordings — no evidence the primary route's ownership check is replicated here"
}

// reachVerb keeps Detail honest about proof: a path
// that only ever refused (or errored) named the object
// but is not proven to have served it, and a refusal
// beside a 2xx does not prove every caller was checked.
func (p SecondPath) reachVerb() string {
	if p.SuccessEvidence {
		return "reaches"
	}
	return "names"
}

func (p SecondPath) proofSuffix() string {
	suffix := ""
	if !p.SuccessEvidence {
		suffix += "; no 2xx was observed on this path, so the recordings do not prove it ever served the object"
	} else if p.CheckEvidence {
		suffix += "; a 2xx was also observed, so the refusal does not prove every caller was checked"
	}
	return suffix + checkSuffix(p.CheckEvidence)
}

// Family is one object reachable through more than one
// endpoint template.
type Family struct {
	ObjectID   string
	Collection string
	Primary    string // "METHOD /path/{id}" of the primary route
	Paths      []SecondPath
	Verdict    string
}

// Detail summarises the family in one sentence.
func (f Family) Detail() string {
	f.ObjectID = displayObjectID(f.ObjectID)
	f.Primary = scrubMethodTemplate(f.Primary)
	// Duplicate paths are one route (wave5): counting a
	// repeated template twice inflated the route count,
	// and a checked/unchecked claim needs paths whose
	// CheckEvidence actually supports it.
	seenPath := map[string]bool{}
	paths := []SecondPath{}
	for _, p := range f.Paths {
		key := scrubMethodTemplate(p.Template) + "\x00" + p.Kind
		if seenPath[key] {
			continue
		}
		seenPath[key] = true
		paths = append(paths, p)
	}
	routes := len(paths) + 1
	switch f.Verdict {
	case VerdictChecked:
		if len(paths) == 0 {
			return fmt.Sprintf("object %s is named on %d routes (primary %s); no second path recorded, so no checked claim", f.ObjectID, routes, f.Primary)
		}
		for _, p := range paths {
			if !p.CheckEvidence {
				return fmt.Sprintf("object %s is named on %d routes (primary %s); the recorded paths do not all show a 401/403/404, so no checked claim", f.ObjectID, routes, f.Primary)
			}
		}
		return fmt.Sprintf("object %s is named on %d routes (primary %s); every second path showed a 401/403/404 at least once, so some check exists on each", f.ObjectID, routes, f.Primary)
	case VerdictUnchecked:
		unchecked := false
		for _, p := range paths {
			if !p.CheckEvidence {
				unchecked = true
			}
		}
		if !unchecked {
			return fmt.Sprintf("object %s is named on %d routes (primary %s); no unchecked second path is recorded, so no unchecked claim", f.ObjectID, routes, f.Primary)
		}
		return fmt.Sprintf("object %s is named on %d routes (primary %s); at least one second path never showed a 401/403/404 in the recordings — no evidence its ownership check matches the primary route", f.ObjectID, routes, f.Primary)
	default:
		return fmt.Sprintf("object %s is named on %d routes (primary %s); unjudged second-path signal, no verdict claim", f.ObjectID, routes, f.Primary)
	}
}

// templateStats accumulates the observations for one template
// within one family.
type templateStats struct {
	method         string
	template       string
	firstSeen      int
	idSegments     int
	exchanges      int
	identities     map[string]bool
	identityOrder  []string
	maxBatch       int
	partialSuccess bool
	checkEvidence  bool
	success        bool
	searchQuery    bool
}

// metadataHints name request-scoped values, never the
// object a route acted on: a UUID under request_id or
// etag that happens to equal a document UUID is not a
// second path to the document (2026-12-25 lane AI).
var metadataHints = map[string]bool{
	"request": true, "trace": true, "correlation": true,
	"event": true, "version": true, "revision": true,
	"etag": true, "checksum": true, "idempotency": true,
	"transaction": true, "operation": true, "span": true,
	"message": true, "delivery": true, "attempt": true,
}

// knownResourceHints are collection nouns: when one
// names a different collection than the anchored family,
// the field positively names another resource
// (user_id=<document UUID> on an impersonate route),
// and the long-ID rule must not override that. Role
// hints (owner, author, parent) are deliberately absent:
// they can name the anchored collection's objects.
var knownResourceHints = map[string]bool{
	"user": true, "account": true, "document": true,
	"file": true, "order": true, "product": true,
	"invoice": true, "ticket": true, "comment": true,
	"post": true, "image": true, "team": true,
	"organization": true, "organisation": true,
	"project": true, "customer": true, "patient": true,
	"record": true, "item": true, "folder": true,
	"workspace": true, "tenant": true, "group": true,
	"channel": true, "conversation": true, "payment": true,
	"subscription": true, "device": true, "vehicle": true,
}

func hintVetoesAttribution(hint, anchoredCollection string) bool {
	if hint == "" || singularise(hint) == singularise(anchoredCollection) {
		return false
	}
	return metadataHints[singularise(hint)] ||
		knownResourceHints[singularise(hint)]
}

// Analyze inventories the object families reachable through
// more than one endpoint template, in first-seen (chronological)
// order. Families seen on a single template are counted by the
// caller from the summary, not returned.
//
// Attribution runs in two passes. The first pass collects the
// path-anchored families for every object ID. The second pass
// attributes each body/query ID to the single anchored family
// for that ID only with positive evidence — a long ID, a
// field-name hint naming the collection, or a route whose own
// collection matches it (see the objectRef comment). An
// exchange that touches one family through several refs (path
// ID and response ID together) is counted once per family.
func Analyze(exchanges []models.Exchange) []Family {
	// Pass 1: anchored collections per (origin, object
	// ID) — the same ID on two applications is two
	// objects and must not merge into one family.
	anchored := map[string]map[string]bool{}
	origins := make([]string, len(exchanges))
	// anchoredRefs parses the URL and body; cache per
	// exchange so pass 2 does not redo it (2026-12-21
	// speed; output identical, refs are pure).
	anchoredByExchange := make([][]objectRef, len(exchanges))
	for i, ex := range exchanges {
		origins[i] = originOf(ex.URL)
		anchoredByExchange[i] = anchoredRefs(ex)
		for _, ref := range anchoredByExchange[i] {
			key := origins[i] + "\x00" + ref.id
			if anchored[key] == nil {
				anchored[key] = map[string]bool{}
			}
			anchored[key][ref.collection] = true
		}
	}

	// familyKey -> template -> stats, plus first-seen order.
	type familyBuild struct {
		objectID   string
		collection string
		firstSeen  int
		templates  map[string]*templateStats
		order      []string
	}
	families := map[string]*familyBuild{}
	familyOrder := []string{}

	for i, ex := range exchanges {
		origin := origins[i]
		method := effectiveMethod(ex)
		template := method + " " + pathTemplate(ex.URL)
		batch := batchSize(ex.RequestBody)
		searchQuery := false
		if parsed, err := parseURLLoose(ex.URL); err == nil {
			pairs := parsePairs(parsed.RawQuery)
			// ?ids=42,43 is a bulk call in the query.
			if n := pairBatchSize(pairs); n > batch {
				batch = n
			}
			for _, pair := range pairs {
				lowered := strings.ToLower(stripFormat(pair[0]))
				if i := strings.IndexAny(lowered, "[."); i >= 0 {
					lowered = lowered[:i]
				}
				switch lowered {
				case "q", "query", "search", "search_term", "searchterm", "search_query", "search_text", "searchtext", "keyword", "keywords", "term":
					searchQuery = true
				}
			}
		}
		// Distinct family keys this exchange touches.
		keys := []string{}
		seenKey := map[string]bool{}
		addKey := func(id, collection string) {
			key := origin + "\x00" + id + "\x00" + collection
			if seenKey[key] {
				return
			}
			seenKey[key] = true
			keys = append(keys, key)
		}
		for _, ref := range anchoredByExchange[i] {
			addKey(ref.id, ref.collection)
		}
		// Does the route itself name the anchored collection?
		// /api/documents/annotate acts on documents even
		// though its last segment is a verb.
		routeSegments := pathSegments(ex.URL)
		for _, ref := range floatingRefs(ex) {
			collection := ref.collection
			if cols := anchored[origin+"\x00"+ref.id]; len(cols) == 1 {
				var anchoredCollection string
				for c := range cols {
					anchoredCollection = c
				}
				// Positive evidence only (see the objectRef
				// comment): a long ID, a field-name hint that
				// names the anchored collection, a route whose
				// own collection matches it, or a route that
				// names the collection anywhere in its path.
				// A short numeric ID with none of those stays
				// in its own template family.
				routeNamesCollection := false
				for _, seg := range routeSegments {
					if singularise(models.FoldPathSegment(seg)) == singularise(anchoredCollection) {
						routeNamesCollection = true
						break
					}
				}
				if !hintVetoesAttribution(ref.hint, anchoredCollection) &&
					(isLongID(ref.id) ||
						(ref.hint != "" && singularise(ref.hint) == singularise(anchoredCollection)) ||
						singularise(ref.collection) == singularise(anchoredCollection) ||
						routeNamesCollection) {
					collection = anchoredCollection
				}
			}
			addKey(ref.id, collection)
		}
		for _, key := range keys {
			parts := strings.SplitN(key, "\x00", 3)
			objectID, collection := parts[1], parts[2]
			fb, ok := families[key]
			if !ok {
				fb = &familyBuild{
					objectID:   objectID,
					collection: collection,
					firstSeen:  i,
					templates:  map[string]*templateStats{},
				}
				families[key] = fb
				familyOrder = append(familyOrder, key)
			}
			st, ok := fb.templates[template]
			if !ok {
				st = &templateStats{
					method:     method,
					template:   template,
					firstSeen:  i,
					idSegments: idCount(pathTemplate(ex.URL)),
					identities: map[string]bool{},
				}
				fb.templates[template] = st
				fb.order = append(fb.order, template)
			}
			st.exchanges++
			if label := normalizeLabel(ex.IdentityLabel); label != "" && !st.identities[label] {
				st.identities[label] = true
				st.identityOrder = append(st.identityOrder, label)
			}
			if batch > st.maxBatch {
				st.maxBatch = batch
			}
			if ex.Status == 207 {
				st.partialSuccess = true
			}
			if ex.Status == 401 || ex.Status == 403 || ex.Status == 404 {
				st.checkEvidence = true
			}
			if ex.Status >= 200 && ex.Status < 300 {
				st.success = true
			}
			if searchQuery {
				st.searchQuery = true
			}
		}
	}

	out := []Family{}
	for _, key := range familyOrder {
		fb := families[key]
		if len(fb.templates) < 2 {
			continue
		}
		// Primary: prefer GET, then fewest ID segments, then
		// shortest path, then first seen. The detail route is
		// the route the review already covers.
		primary := ""
		for _, tmpl := range fb.order {
			st := fb.templates[tmpl]
			if primary == "" {
				primary = tmpl
				continue
			}
			cur := fb.templates[primary]
			if betterPrimary(st, cur) {
				primary = tmpl
			}
		}
		collection := fb.collection
		if isSecretShapedValue(collection) {
			collection = "{redacted}"
		}
		family := Family{
			ObjectID:   outputObjectID(fb.objectID),
			Collection: collection,
			Primary:    primary,
			Verdict:    VerdictChecked,
		}
		for _, tmpl := range fb.order {
			if tmpl == primary {
				continue
			}
			st := fb.templates[tmpl]
			kind := classifyKind(pathTemplateFromMethodTemplate(tmpl), st.method, st.maxBatch > 0, st.searchQuery)
			p := SecondPath{
				Template:        tmpl,
				Kind:            kind,
				Exchanges:       st.exchanges,
				Identities:      st.identityOrder,
				MaxBatch:        st.maxBatch,
				PartialSuccess:  st.partialSuccess,
				CheckEvidence:   st.checkEvidence,
				SuccessEvidence: st.success,
			}
			if !st.checkEvidence {
				family.Verdict = VerdictUnchecked
			}
			family.Paths = append(family.Paths, p)
		}
		out = append(out, family)
	}
	return out
}

// betterPrimary reports whether candidate should replace current
// as the primary route. The detail shape wins first — a GET with
// exactly one ID segment — then any GET, then fewer ID segments,
// then shorter path, then earlier first-seen. Without the detail
// shape first, a list route (zero ID segments) would beat the
// detail route it lists.
func betterPrimary(candidate, current *templateStats) bool {
	rank := func(st *templateStats) int {
		// An admin/public/export/search/webhook detail
		// route is a second path by shape, however short
		// its template: /admin/documents/{id} beat
		// /api/v1/documents/{id} on length and inverted
		// primary and second path (2026-12-25 lane AI).
		secondShape := false
		for _, seg := range strings.Split(pathTemplateFromMethodTemplate(st.template), "/") {
			for _, tok := range segmentTokens(seg) {
				switch tok {
				case "admin", "administrator", "internal",
					"public", "shared", "share", "embed",
					"export", "exports", "download", "search",
					"webhook", "webhooks", "callback":
					secondShape = true
				}
			}
		}
		if st.method == "GET" && st.idSegments == 1 && !secondShape {
			return 0
		}
		if st.method == "GET" && !secondShape {
			return 1
		}
		if st.method == "GET" {
			return 2
		}
		return 3
	}
	if rank(candidate) != rank(current) {
		return rank(candidate) < rank(current)
	}
	if candidate.idSegments != current.idSegments {
		return candidate.idSegments < current.idSegments
	}
	if len(candidate.template) != len(current.template) {
		return len(candidate.template) < len(current.template)
	}
	return candidate.firstSeen < current.firstSeen
}

// pathTemplateFromMethodTemplate strips the "METHOD " prefix from
// a stored template key.
func pathTemplateFromMethodTemplate(tmpl string) string {
	if idx := strings.Index(tmpl, " "); idx >= 0 {
		return tmpl[idx+1:]
	}
	return tmpl
}

// scrubMethodTemplate applies template hygiene to a
// hand-built "METHOD /path" template before Detail
// prints it: query/fragment cut, control/format and
// separator-bearing segments redacted, ID/token shapes
// folded, method and length bounded (2026-12-23
// review; tenantid Detail precedent).
func scrubMethodTemplate(template string) string {
	method, path := "", template
	if i := strings.Index(template, " "); i >= 0 {
		method, path = template[:i], template[i+1:]
	}
	method = normalizeMethod(method)
	if len(method) > 32 {
		method = method[:32]
	}
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	segments := []string{}
	for _, seg := range strings.Split(path, "/") {
		if seg == "" {
			continue
		}
		seg = stripFormat(seg)
		switch {
		case seg == "" || hasControlOrInvalid(seg) ||
			strings.ContainsAny(seg, `\`) ||
			isSecretShapedValue(seg) ||
			len([]rune(seg)) > 128:
			segments = append(segments, "{redacted}")
		case isIDShaped(seg):
			segments = append(segments, "{id}")
		default:
			segments = append(segments, models.FoldPathSegment(seg))
		}
		if len(segments) >= 32 {
			break
		}
	}
	out := "/" + strings.Join(segments, "/")
	if method != "" {
		return method + " " + out
	}
	return out
}

// outputObjectID is the Family.ObjectID rendering: a
// secret-shaped value redacts with a hash suffix so
// distinct values stay distinct families, while the
// UUID/ObjectId/numeric IDs this module exists to
// inventory stay readable.
func outputObjectID(id string) string {
	if isSecretShapedValue(id) {
		sum := sha256.Sum256([]byte(id))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return id
}

// displayObjectID never prints a token-shaped or long
// opaque identifier value.
func displayObjectID(id string) string {
	if models.IsTokenPathSegment(id) || len(id) > 24 {
		sum := sha256.Sum256([]byte(id))
		return "{redacted:" + hex.EncodeToString(sum[:4]) + "}"
	}
	return id
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("\t", "", "\r", "", "\n", "")
