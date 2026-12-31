// Package tenantid is the client-supplied tenant-identifier
// inventory over recorded traffic: the second extra-session
// build of 2026-12-08, from that afternoon's research note
// (hidden_files/research/bola-extra-research-20261208-b.md
// §2 and the tenant-isolation sources in
// bola-extra-research-20261208.md §2).
//
// Tenant isolation is a separate control from
// authentication: an authenticated, authorised user of
// tenant A must still never reach tenant B's data. One of
// the recurring breaks is deriving the tenant from the
// client — a tenant_id, org_id or account_id in the query
// string or request body that the server trusts instead of
// deriving tenant context from the authenticated session.
// If the browser sends it, an attacker can change it.
//
// This module inventories every recorded request that
// carries a tenant-shaped identifier from the client:
// query parameters and JSON or form body fields named tenant_id,
// org_id, organisation_id, organization_id, account_id,
// workspace_id, company_id or customer_id (and their
// camelCase forms). Per (template, field, location) it
// records which identities sent it, how many distinct
// values each identity sent, and the outcomes. The signal
// is one identity sending more than one distinct tenant
// value — either the account legitimately spans tenants,
// or the client is choosing its tenant and the server is
// letting it. Values themselves are never recorded, only
// distinct-value counts, so the inventory cannot leak
// tenant identifiers.
//
// Verdicts per (host, template, field, location) — the
// host scopes grouping (never rendered) so the same path
// on two applications cannot fabricate a varies verdict
// (wave5A):
//   - tenant_id_varies_per_identity: at least one identity
//     sent two or more distinct values — client-chosen
//     tenant context, or a genuinely multi-tenant account.
//   - tenant_id_client_supplied: client-supplied but each
//     identity sent a single value — still worth removing
//     from the request, lower signal.
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk/
// actionlevel/shadow/versiondrift/adminpath/fieldvis rule.
// The server may ignore the field entirely and derive the
// tenant from the session, which is the correct design;
// recordings cannot tell. Confirmation needs a probe that
// changes only the tenant value and watches the response
// (Week 3 traffic, stopped by the user) plus the Week 4
// oracle. Header-carried tenant IDs (X-Tenant-Id and
// friends) are inventoried by presence only: header
// capture records that the header was sent but never its
// value, so a header entry carries no distinct-value
// count and can never reach the varies verdict
// (2026-12-23 review; the earlier export had no headers
// at all).
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package tenantid

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictVaries         = "tenant_id_varies_per_identity"
	VerdictClientSupplied = "tenant_id_client_supplied"
)

// Locations a client-supplied tenant identifier was found.
const (
	LocationQuery  = "query"
	LocationBody   = "body"
	LocationHeader = "header"
)

// tenantFields are the normalised field names that mark a
// client-supplied tenant identifier.
var tenantFields = map[string]bool{
	"tenantid":       true,
	"orgid":          true,
	"organisationid": true,
	"organizationid": true,
	"accountid":      true,
	"workspaceid":    true,
	"companyid":      true,
	"customerid":     true,
	// tenant_uuid and friends name the same selector
	// with a UUID value (2026-12-23 review).
	"tenantuuid":       true,
	"orguuid":          true,
	"organisationuuid": true,
	"organizationuuid": true,
	"accountuuid":      true,
	"workspaceuuid":    true,
	"companyuuid":      true,
	"customeruuid":     true,
}

// isFormatRune reports Unicode format/bidi/variation
// characters that render invisibly or reorder text. They
// are stripped before any comparison or recording so they
// cannot split an identity, field or route in two, nor
// leak into a report (2026-12-19 hardening).
func isFormatRune(r rune) bool {
	switch {
	case unicode.Is(unicode.Cf, r):
		// All format characters, not only the enumerated
		// bidi/zero-width subset: tag characters, U+0600,
		// U+070F etc. split a field/identity the same way
		// (wave31, mirroring scope.hasUnsafeRune).
		return true
	case r == 0x034f || r == 0x17b4 || r == 0x17b5:
		return true
	case r >= 0xfe00 && r <= 0xfe0f:
		return true
	case r >= 0xe0100 && r <= 0xe01ef:
		return true
	}
	return false
}

func foldRune(r rune) rune {
	if folded := foldDisguisedRune(r); folded != r {
		return folded
	}
	if r >= 0xff01 && r <= 0xff5e {
		return r - 0xfee0
	}
	// Uppercase homoglyphs fold too (wave5A): callers
	// lower-case after folding, so a capital Cyrillic
	// spelling would otherwise lower to a still-foreign
	// letter and dodge the comparison.
	switch r {
	case 'а', 'α', 'А', 'Α':
		return 'a'
	case 'е', 'ε', 'Е', 'Ε':
		return 'e'
	case 'о', 'ο', 'О', 'Ο':
		return 'o'
	case 'р', 'ρ', 'Р', 'Ρ':
		return 'p'
	case 'с', 'С':
		return 'c'
	case 'х', 'χ', 'Х', 'Χ':
		return 'x'
	case 'у', 'У':
		return 'y'
	case 'к', 'κ', 'К', 'Κ':
		return 'k'
	case 'і', 'ι', 'І', 'Ι':
		return 'i'
	case 'ѕ', 'Ѕ':
		return 's'
	case 'ν', 'Ν':
		return 'v'
	case 'ω', 'Ω':
		return 'w'
	case 'τ', 'Τ':
		return 't'
	case 'η', 'н', 'Η', 'Н':
		return 'n'
	case 'м', 'М':
		return 'm'
	case 'г', 'Г':
		return 'r'
	case 'ԁ':
		return 'd'
	case 'ɡ':
		return 'g'
	case 'ʑ':
		return 'z'
	case 'В', 'Β':
		return 'b'
	case 'Т':
		return 't'
	case 'ј', 'Ј':
		return 'j'
	case 'һ', 'Һ':
		return 'h'
	}
	return r
}

func stripFormat(s string) string {
	return strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		return r
	}, s)
}

// normaliseField lowercases a field name and strips
// separators (underscore, hyphen, dot, space), format
// characters and fullwidth/homoglyph spellings, so
// tenant_id, tenantId, Tenant-ID and obfuscated spellings
// a lenient binder would accept compare equal.
func normaliseField(name string) string {
	var b strings.Builder
	for _, r := range name {
		if isFormatRune(r) || unicode.Is(unicode.Mn, r) {
			continue
		}
		r = foldRune(r)
		switch r {
		case '_', '-', '.', ' ', '\t':
			continue
		}
		b.WriteRune(r)
	}
	return strings.ToLower(b.String())
}

func isTenantField(name string) bool {
	return tenantFields[normaliseField(name)]
}

// tenantFieldName resolves a sent parameter name to the
// tenant field it carries, including bracket forms
// (tenant_id[], tenant_id[0], tenant[tenant_id]). The
// returned spelling is the field as sent minus format
// characters and padding, safe to record.
func tenantFieldName(name string) (string, bool) {
	clean := func(s string) string {
		return strings.TrimSpace(stripFormat(s))
	}
	if isTenantField(name) {
		return clean(name), true
	}
	// Dotted binding paths carry the field in any segment:
	// filter.tenant_id and tenant_id.value deliver it the
	// same way a bare tenant_id does (wave31). Whole-name
	// spellings above (tenant.id) keep their recorded form.
	dotted := func(candidate string) (string, bool) {
		for _, seg := range strings.Split(candidate, ".") {
			if isTenantField(seg) {
				return clean(seg), true
			}
		}
		return "", false
	}
	if i := strings.Index(name, "["); i >= 0 {
		// Every bracket level is a carrier a binder may
		// unwrap: x[tenant_id][], a[b][tenant_id] and
		// tenant_id[0] all deliver the field (wave4), as
		// does a dotted suffix after the brackets
		// (tenant_id[0].x, wave31). Junk glued after the
		// closing bracket is not a binding path.
		if field, ok := dotted(name[:i]); ok {
			// Still require well-formed brackets below.
			if _, wellFormed := bracketGroups(name[i:]); wellFormed {
				return field, true
			}
			return "", false
		}
		groups, wellFormed := bracketGroups(name[i:])
		if !wellFormed {
			return "", false
		}
		for _, inner := range groups {
			if field, ok := dotted(inner); ok {
				return field, true
			}
		}
		return "", false
	}
	return dotted(name)
}

// bracketGroups parses a run of "[...]" groups optionally
// followed by a dotted suffix (".x.y"); ok is false for an
// unclosed group or junk after the last group.
func bracketGroups(rest string) ([]string, bool) {
	var groups []string
	for strings.HasPrefix(rest, "[") {
		j := strings.Index(rest, "]")
		if j < 0 {
			return nil, false
		}
		groups = append(groups, rest[1:j])
		rest = rest[j+1:]
	}
	if rest != "" && !strings.HasPrefix(rest, ".") {
		return nil, false
	}
	return groups, len(groups) > 0
}

func isIDShaped(segment string) bool {
	if numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment) {
		return true
	}
	// Grouped/float snowflake spellings (lane M wave2)
	// leaked verbatim and split the template.
	digits := 0
	for _, r := range segment {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r == '_' || r == ',' || r == '.':
		default:
			return false
		}
	}
	return digits >= 7 && strings.ContainsAny(segment, "_,.")
}

// isLoginBounce judges redirect Locations by path
// segment (lane M wave2): /api/authors and
// /login-history are resources, not login bounces.
func isLoginBounce(loc string) bool {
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

func templateOf(rawURL string) string {
	parsed, err := parseURLLoose(rawURL)
	if err != nil {
		return "/"
	}
	return templateOfParsed(parsed)
}

func templateOfParsed(parsed *url.URL) string {
	segments := []string{}
	// Split the escaped path and decode each segment on
	// its own: parsed.Path is already decoded, so an
	// encoded %2F inside one segment forged a nested
	// route (/documents/42%2Fexport templated as
	// /documents/{id}/export) and merged with the real
	// export route (2026-12-23 review, xloc precedent).
	for _, rawSeg := range strings.Split(parsed.EscapedPath(), "/") {
		seg := rawSeg
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		for i := 0; i < 3; i++ {
			decoded, err := url.PathUnescape(seg)
			if err != nil || decoded == seg {
				break
			}
			seg = decoded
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
		seg = strings.Map(func(r rune) rune {
			if isFormatRune(r) {
				return -1
			}
			return foldRune(r)
		}, seg)
		if seg == "" {
			continue
		}
		switch {
		case hasControlOrInvalid(seg) || strings.ContainsAny(seg, `/\`):
			segments = append(segments, "{redacted}")
		case isIDShaped(seg):
			segments = append(segments, "{id}")
		default:
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

func hasControlOrInvalid(seg string) bool {
	for _, r := range seg {
		if r < 0x20 || r == 0x7f || r == '�' {
			return true
		}
	}
	return false
}

// normalizeLabel folds padded/control spellings of one
// identity together (first field wins), so the
// per-identity distinct count cannot be dodged by
// padding and a label cannot inject Detail lines.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if isFormatRune(r) || unicode.Is(unicode.Mn, r) {
			return -1
		}
		return foldRune(r)
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	// identities folds label case; a case spelling must
	// not split one identity in two here either.
	label = strings.ToLower(fields[0])
	// A secret/email/token-shaped or oversized label
	// never prints (wave5A, sibling precedent): it
	// redacts with a hash suffix so distinct labels
	// stay distinct in Identities/DistinctByID.
	if strings.ContainsAny(label, "@,=") || containsSecretShape(label) ||
		models.IsTokenPathSegment(label) ||
		len([]rune(label)) > 64 {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return label
}

func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
		"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-",
		"xoxp-", "xoxa-", "xoxr-", "xoxs-", "xoxe-",
		"whsec_", "npm_", "pypi-",
		"-----begin",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	return false
}

// parsePairs splits a query string or form body on both
// '&' and ';' separators (url.Values drops a pair beside
// a semicolon) and percent-decodes names and values.
// A pair that does not decode is dropped, never recorded
// under a mangled value. plusAsSpace is true only where
// the encoding defines '+' as space (query and form
// bodies); in a path matrix parameter '+' is a literal
// plus, and decoding it to space merged a+b with a%20b
// into one tenant (wave31).
func parsePairs(raw string, plusAsSpace bool) [][2]string {
	unescape := url.PathUnescape
	if plusAsSpace {
		unescape = url.QueryUnescape
	}
	var out [][2]string
	for _, pair := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, _ := strings.Cut(pair, "=")
		name, err1 := unescape(name)
		value, err2 := unescape(value)
		if err1 != nil || err2 != nil {
			continue
		}
		// Double-encoded carriers (lane M): a
		// twice-decoding stack reads %2574enant_id as
		// tenant_id and %2531 as tenant 1. Later passes
		// use PathUnescape so a decoded '+' stays a
		// literal plus, not a space.
		for i := 0; i < 2; i++ {
			if decoded, err := url.PathUnescape(name); err == nil {
				name = decoded
			}
			if decoded, err := url.PathUnescape(value); err == nil {
				value = decoded
			}
		}
		out = append(out, [2]string{name, value})
	}
	// Encoded separators (lane M): ?tenant_id%3D2 and
	// ?x=1%26tenant_id%3D2 smuggle a pair past the raw
	// split; a twice-decoding stack reads the tenant.
	expanded := make([][2]string, 0, len(out))
	for _, pair := range out {
		name, value := pair[0], pair[1]
		if value == "" {
			if n, v, ok := strings.Cut(name, "="); ok {
				name, value = n, v
			}
		}
		expanded = append(expanded, [2]string{name, value})
		if strings.Contains(value, "&") {
			for _, sub := range strings.Split(value, "&") {
				if n, v, ok := strings.Cut(sub, "="); ok && n != "" {
					expanded = append(expanded, [2]string{n, v})
				}
			}
		}
	}
	return expanded
}

// formTenantFields returns tenant-shaped fields in a
// form-encoded request body. The whole body must be
// form-shaped (name=value pairs); prose or markup that
// merely mentions a field is not form data.
func formTenantFields(body string) map[string][]string {
	out := map[string][]string{}
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if trimmed == "" || len(trimmed) > 1<<20 {
		return out
	}
	// An apostrophe is a legal form value character
	// (name=O'Brien); banning it dropped the whole body
	// (wave31). Space/markup still mark prose, not form data.
	if strings.ContainsAny(trimmed, " \t\r\n<>\"") {
		return out
	}
	for _, pair := range parsePairs(trimmed, true) {
		if field, ok := tenantFieldName(pair[0]); ok {
			out[field] = append(out[field], pair[1])
		}
	}
	return out
}

// canonicalNumber renders a JSON number literal in one
// exact canonical form (sign, significant digits with no
// leading/trailing zeros, decimal exponent) so decimal
// spellings of one number (1.50, 1.5, 15e-1, 1.0, 1e2,
// 1e100000, 10e99999) are one numeric tenant, while
// distinct values stay distinct (1 vs 1.0000000000000001,
// 0 vs 1e-999) with no float rounding. It is pure string
// work, linear in the literal: the previous big.Rat
// canonicalisation cost ~2ms per 1e-1000 in denominator
// factoring, so a 1MiB body holding ~130k such literals
// inside the wave4 per-number bound still drove minutes
// of CPU (wave31). An exponent too large for int keeps
// the raw literal, so distinct spellings stay distinct.
func canonicalNumber(s string) string {
	raw := s
	sign := ""
	if strings.HasPrefix(s, "-") {
		sign, s = "-", s[1:]
	} else {
		s = strings.TrimPrefix(s, "+")
	}
	mantissa := s
	exp := new(big.Int)
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		// The exponent is a big integer (wave5A): an
		// int64-edge exponent (1e9223372036854775807)
		// overflowed the plain-decimal length check
		// and panicked in strings.Repeat. An exponent
		// with more digits than the body cap allows
		// sensibly keeps the raw literal.
		if len(strings.TrimLeft(strings.TrimLeft(s[i+1:], "+-"), "0")) > 19 {
			return raw
		}
		n, ok := new(big.Int).SetString(s[i+1:], 10)
		if !ok {
			return raw
		}
		mantissa, exp = s[:i], n
	}
	intPart, fracPart, _ := strings.Cut(mantissa, ".")
	digits := intPart + fracPart
	for _, r := range digits {
		if r < '0' || r > '9' {
			return raw
		}
	}
	if digits == "" {
		return raw
	}
	// value = digits * 10^k
	k := new(big.Int).Sub(exp, big.NewInt(int64(len(fracPart))))
	digits = strings.TrimLeft(digits, "0")
	if digits == "" {
		return "0" // every spelling of zero, -0 included
	}
	trimmed := strings.TrimRight(digits, "0")
	k.Add(k, big.NewInt(int64(len(digits)-len(trimmed))))
	// Plain decimal at ordinary magnitudes, so a JSON
	// number still merges with its string spelling
	// (42 == "42", as under big.Rat); scientific form
	// only past 128 chars, where expanding would mint
	// the giant keys wave4 guarded against. The choice
	// is a function of (digits, k) alone and the forms
	// cannot collide ('e' appears only in scientific).
	if k.IsInt64() {
		ki := k.Int64()
		switch {
		case ki >= 0 && ki <= 128 && int64(len(trimmed))+ki <= 128:
			return sign + trimmed + strings.Repeat("0", int(ki))
		case ki < 0 && ki >= -128:
			point := int64(len(trimmed)) + ki
			if point > 0 {
				return sign + trimmed[:point] + "." + trimmed[point:]
			}
			return sign + "0." + strings.Repeat("0", int(-point)) + trimmed
		}
	}
	return sign + trimmed + "e" + k.String()
}

// valueString renders a JSON scalar as a comparable string;
// ok is false for non-scalars.
func valueString(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case json.Number:
		return canonicalNumber(v.String()), true
	case bool:
		return strconv.FormatBool(v), true
	default:
		return "", false
	}
}

// dupObject is a JSON object preserving duplicate keys:
// {"tenant_id":1,"tenant_id":2} is the JSON form of
// parameter pollution — first-wins and last-wins parsers
// disagree about the tenant — and the map-based jsonx
// parse silently kept only the last value, so one
// request carrying two tenants inventoried as one
// (2026-12-23 review, xloc precedent).
type dupObject struct {
	keys   []string
	values []any
}

// parseDupJSON decodes an already jsonx-validated body
// preserving duplicate object keys and number literals.
func parseDupJSON(body string) (any, error) {
	dec := json.NewDecoder(bytes.NewReader([]byte(body)))
	dec.UseNumber()
	var parse func(depth int) (any, error)
	parse = func(depth int) (any, error) {
		if depth > jsonx.MaxDepth {
			return nil, fmt.Errorf("JSON nesting deeper than %d", jsonx.MaxDepth)
		}
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return tok, nil
		}
		switch delim {
		case '{':
			obj := &dupObject{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, _ := keyTok.(string)
				value, err := parse(depth + 1)
				if err != nil {
					return nil, err
				}
				obj.keys = append(obj.keys, key)
				obj.values = append(obj.values, value)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return obj, nil
		case '[':
			arr := []any{}
			for dec.More() {
				value, err := parse(depth + 1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, value)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("unexpected delimiter %v", delim)
		}
	}
	v, err := parse(0)
	if err != nil {
		return nil, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("extra data after JSON value: %v", tok)
		}
		return nil, err
	}
	return v, nil
}

// bodyTenantFields returns tenant-shaped fields in a JSON
// request body with their scalar values, by field name as
// sent. Nested objects are walked; arrays too. Duplicate
// object keys each contribute their value.
func bodyTenantFields(body string) map[string][]string {
	out := map[string][]string{}
	// Same 1MiB cap as form bodies: an unbounded recorded
	// JSON body must not drive unbounded parse CPU (wave4).
	if body == "" || len(body) > 1<<20 {
		return out
	}
	trimmed := strings.TrimPrefix(body, "\ufeff")
	if _, err := jsonx.Parse([]byte(trimmed)); err != nil {
		// Not JSON: a form-encoded body carries the
		// tenant from the client exactly the same way.
		return formTenantFields(body)
	}
	parsed, err := parseDupJSON(trimmed)
	if err != nil {
		return formTenantFields(body)
	}
	var walk func(value any, depth int)
	walk = func(value any, depth int) {
		if depth <= 0 {
			return
		}
		switch v := value.(type) {
		case *dupObject:
			for i, key := range v.keys {
				decodedKey := key
				for round := 0; round < 2 && strings.Contains(decodedKey, "%"); round++ {
					decoded, err := url.PathUnescape(decodedKey)
					if err != nil || decoded == decodedKey {
						break
					}
					decodedKey = decoded
				}
				if field, ok := tenantFieldName(decodedKey); ok {
					// Scalar or array-of-scalars value:
					// each element is a client-supplied
					// tenant value.
					var collect func(value any, depth int)
					collect = func(value any, depth int) {
						if depth <= 0 {
							return
						}
						if arr, isArr := value.([]any); isArr {
							for _, item := range arr {
								collect(item, depth-1)
							}
							return
						}
						if s, ok := valueString(value); ok {
							out[field] = append(out[field], s)
						}
					}
					collect(v.values[i], depth)
				}
				walk(v.values[i], depth-1)
			}
		case []any:
			for _, item := range v {
				walk(item, depth-1)
			}
		}
	}
	walk(parsed, 6)
	return out
}

// Entry is one (template, field, location) record: which
// identities sent the tenant identifier, how many distinct
// values each sent, and the verdict. Values are never
// recorded.
type Entry struct {
	Template     string
	Field        string
	Location     string
	Hits         int
	Identities   []string
	DistinctByID map[string]int
	MaxDistinct  int
	Successes    int
	Refusals     int
	Verdict      string
}

// Detail explains the entry in one sentence. Hand-built
// fields are scrubbed first (wave5A): a template query,
// a field carrying a value, or a forged location line
// never prints.
func (e Entry) Detail() string {
	template := scrubTemplate(e.Template)
	// Only the canonical field name prints (lane AC
	// 2026-12-25): the raw hand-built field may carry a
	// secret glued beside a qualifying tenant segment
	// ("<secret>[tenant_id]", "tenant_id.<secret>"), and
	// printing it verbatim leaked that secret.
	field := "{redacted}"
	if canonical, isField := tenantFieldName(e.Field); isField {
		field = canonical
	} else if canonical, isHeader := tenantHeaderField(e.Field); isHeader {
		field = canonical
	}
	if strings.ContainsAny(field, "=\r\n") || containsSecretShape(field) ||
		len([]rune(field)) > 64 {
		field = "{redacted}"
	} else {
		field = stripFormat(field)
	}
	location := e.Location
	if location != LocationQuery && location != LocationBody && location != LocationHeader {
		location = "{redacted}"
	}
	if e.MaxDistinct < 0 {
		e.MaxDistinct = 0
	}
	// A hand-built MaxDistinct its own DistinctByID refutes
	// asserts nothing (2026-12-26 review).
	if len(e.DistinctByID) > 0 {
		effective := 0
		for _, n := range e.DistinctByID {
			if n > effective {
				effective = n
			}
		}
		e.MaxDistinct = effective
	}
	// Evidence guards (lane AC): a verdict whose own counts
	// do not support it, or an unknown verdict, asserts nothing.
	switch {
	case location == LocationHeader && e.MaxDistinct == 0 && e.Verdict == VerdictClientSupplied:
		return fmt.Sprintf("%s takes %s from the client (%s); the header was present but its value is not recorded, so distinct values cannot be counted — tenant context should be derived from the session, not the request", template, field, location)
	case e.Verdict == VerdictVaries && e.MaxDistinct >= 2:
		return fmt.Sprintf("%s takes %s from the client (%s) and one identity sent %d distinct values — either a genuinely multi-tenant account or client-chosen tenant context the server accepts; a probe changing only that value must confirm", template, field, location, e.MaxDistinct)
	case e.Verdict == VerdictClientSupplied && e.MaxDistinct <= 1:
		return fmt.Sprintf("%s takes %s from the client (%s); each identity sent a single value — tenant context should be derived from the session, not the request", template, field, location)
	default:
		return fmt.Sprintf("%s tenant-identifier use could not be judged from the recording", template)
	}
}

// scrubTemplate applies template hygiene to a hand-built
// template: query/fragment cut, format/control segments
// redacted, ID/secret shapes folded, length bounded.
func scrubTemplate(template string) string {
	if i := strings.IndexAny(template, "?#"); i >= 0 {
		template = template[:i]
	}
	segments := []string{}
	for _, seg := range strings.Split(template, "/") {
		if seg == "" {
			continue
		}
		seg = strings.Map(func(r rune) rune {
			if isFormatRune(r) {
				return -1
			}
			return foldRune(r)
		}, seg)
		switch {
		case seg == "" || hasControlOrInvalid(seg) ||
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
	return "/" + strings.Join(segments, "/")
}

// tenantHeaderField resolves a request-header name to
// the tenant selector it carries: X-Tenant-Id,
// Tenant-Id, X-Org-Id, X-Tenant and friends. The
// returned spelling is canonical (lowercase, x- prefix
// dropped) so spellings aggregate into one entry.
func tenantHeaderField(name string) (string, bool) {
	for i := 0; i < 2 && strings.Contains(name, "%"); i++ {
		decoded, err := url.PathUnescape(name)
		if err != nil || decoded == name {
			break
		}
		name = decoded
	}
	norm := normaliseField(name)
	norm = strings.TrimPrefix(norm, "x")
	switch norm {
	case "tenant", "org", "organisation", "organization",
		"account", "workspace", "company", "customer":
		return norm + "-id", true
	}
	if tenantFields[norm] {
		// tenantid -> tenant-id, tenantuuid -> tenant-uuid
		for _, suffix := range []string{"uuid", "id"} {
			if strings.HasSuffix(norm, suffix) {
				return norm[:len(norm)-len(suffix)] + "-" + suffix, true
			}
		}
		return norm, true
	}
	return "", false
}

var (
	hex32Re   = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
	decimalRe = regexp.MustCompile(`^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$`)
)

// canonicalTenantValue folds spellings of one tenant
// value together: numeric spellings (042, +42, 42.0,
// 4.2e1, fullwidth digits), braced/URN UUIDs and hex
// case. Without it one identity sending the same tenant
// in two spellings fabricated the varies verdict
// (2026-12-23 review; JSON numbers already canonicalised
// this way, string/query/form values did not). Generic
// slug values stay byte- and case-sensitive.
func canonicalTenantValue(value string) string {
	if strings.Contains(value, "%") {
		decoded := value
		for i := 0; i < 2; i++ {
			un, err := url.PathUnescape(decoded)
			if err != nil || un == decoded {
				break
			}
			decoded = un
		}
		// Only ID-shaped decodings fold (lane M): a
		// literal %-slug stays a distinct tenant.
		foldedDecoded := strings.Map(foldRune, decoded)
		if decimalRe.MatchString(foldedDecoded) || uuidRe.MatchString(foldedDecoded) {
			value = decoded
		}
	}
	folded := strings.Map(foldRune, value)
	v := folded
	if strings.HasPrefix(v, "{") && strings.HasSuffix(v, "}") &&
		uuidRe.MatchString(v[1:len(v)-1]) {
		v = v[1 : len(v)-1]
	}
	if lower := strings.ToLower(v); strings.HasPrefix(lower, "urn:uuid:") {
		v = v[len("urn:uuid:"):]
	} else if strings.HasPrefix(lower, "uuid:") {
		v = v[len("uuid:"):]
	}
	// Grouped / hex snowflake spellings (lane M wave2)
	// fabricated a second tenant.
	if strings.HasPrefix(strings.ToLower(v), "0x") {
		if n, ok := new(big.Int).SetString(v[2:], 16); ok {
			return n.String()
		}
	}
	if grouped := strings.NewReplacer("_", "", ",", "").Replace(v); grouped != v &&
		decimalRe.MatchString(grouped) {
		return canonicalNumber(grouped)
	}
	switch {
	case uuidRe.MatchString(v) || objectIDRe.MatchString(v) ||
		hex32Re.MatchString(v):
		return strings.ToLower(v)
	case decimalRe.MatchString(v):
		return canonicalNumber(v)
	}
	return value
}

func redirectLoc(ex models.Exchange) string {
	loc, _ := models.HeaderValue(ex.ResponseHeaders, "Location")
	return loc
}

// Analyze inventories client-supplied tenant identifiers in
// the recordings, in verdict-severity order, then template
// order.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry    Entry
		origin   string
		values   map[string]map[string]bool
		accepted map[string]map[string]bool
		identity map[string]bool
	}
	entries := map[string]*entryAgg{}
	record := func(origin, template, field, location, identity, value string, status int, valueKnown bool, redirectLocation string) {
		// An empty or whitespace-only value is no tenant
		// at all, and padding around a value does not
		// mint a second tenant.
		value = strings.TrimSpace(stripFormat(value))
		if valueKnown && value == "" {
			return
		}
		value = canonicalTenantValue(value)
		identity = normalizeLabel(identity)
		// Aggregate by normalised field: alternating
		// tenant_id/tenantId spellings is one field and
		// must not dodge the varies verdict. The recorded
		// spelling is the lexicographically smallest seen,
		// so input order cannot change the entry.
		key := origin + "\x00" + template + "\x00" + normaliseField(field) + "\x00" + location
		agg, ok := entries[key]
		if !ok {
			agg = &entryAgg{
				entry:    Entry{Template: template, Field: field, Location: location, DistinctByID: map[string]int{}},
				origin:   origin,
				values:   map[string]map[string]bool{},
				accepted: map[string]map[string]bool{},
				identity: map[string]bool{},
			}
			entries[key] = agg
		}
		agg.entry.Hits++
		if field < agg.entry.Field {
			agg.entry.Field = field
		}
		if identity != "" {
			agg.identity[identity] = true
			// Header presence only (valueKnown false):
			// the value was never recorded, so no
			// distinct count is claimed. Unknown
			// identities never aggregate either: two
			// unlabelled exchanges are not one identity
			// sending two distinct values.
			if valueKnown {
				if agg.values[identity] == nil {
					agg.values[identity] = map[string]bool{}
				}
				agg.values[identity][value] = true
				// Acceptance is per (identity, value)
				// (review 2026-12-28): a refused second
				// tenant is the check working, and
				// another identity's success must not
				// pool into this identity's verdict.
				acceptedStatus := status >= 200 && status < 300
				if status == 301 || status == 302 || status == 303 ||
					status == 307 || status == 308 {
					// PRG redirect to the resource is
					// acceptance; a login bounce is not
					// (lane M outcome gate).
					acceptedStatus = !isLoginBounce(redirectLocation)
				}
				if acceptedStatus {
					if agg.accepted[identity] == nil {
						agg.accepted[identity] = map[string]bool{}
					}
					agg.accepted[identity][value] = true
				}
			}
		}
		if status >= 200 && status < 300 {
			agg.entry.Successes++
		}
		if status == 401 || status == 403 || status == 404 {
			agg.entry.Refusals++
		}
	}
	for _, ex := range exchanges {
		// One loose parse per exchange feeds template,
		// grouping host and query/matrix extraction.
		parsed, parseErr := parseURLLoose(ex.URL)
		template := "/"
		origin := ""
		if parseErr == nil {
			template = templateOfParsed(parsed)
			origin = hostOfParsed(parsed)
		}
		if parseErr == nil {
			for _, pair := range parsePairs(parsed.RawQuery, true) {
				if field, ok := tenantFieldName(pair[0]); ok {
					record(origin, template, field, LocationQuery, ex.IdentityLabel, pair[1], ex.Status, true, redirectLoc(ex))
				}
			}
			// Matrix parameters (;tenant_id=2 on a path
			// segment) carry the tenant from the client
			// exactly like query parameters.
			for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
				if i := strings.Index(seg, ";"); i >= 0 {
					for _, pair := range parsePairs(seg[i+1:], false) {
						if field, ok := tenantFieldName(pair[0]); ok {
							record(origin, template, field, LocationQuery, ex.IdentityLabel, pair[1], ex.Status, true, redirectLoc(ex))
						}
					}
				}
			}
		}
		for field, values := range bodyTenantFields(ex.RequestBody) {
			for _, value := range values {
				record(origin, template, field, LocationBody, ex.IdentityLabel, value, ex.Status, true, redirectLoc(ex))
			}
		}
		// Header-carried tenant selectors, presence
		// only: header capture never records the value
		// (allowlist contract), and a foreign recording
		// that smuggles one in must not mint a distinct
		// count either. One hit per field per exchange,
		// however many duplicate records name it.
		seenHeader := map[string]bool{}
		for _, h := range ex.RequestHeaders {
			if !h.Present {
				continue
			}
			field, ok := tenantHeaderField(h.Name)
			if !ok || seenHeader[field] {
				continue
			}
			seenHeader[field] = true
			record(origin, template, field, LocationHeader, ex.IdentityLabel, "", ex.Status, false, redirectLoc(ex))
		}
	}
	type row struct {
		entry  Entry
		origin string
	}
	rows := []row{}
	for _, agg := range entries {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identity)
		for identity, values := range agg.values {
			entry.DistinctByID[identity] = len(values)
			if len(values) > entry.MaxDistinct {
				entry.MaxDistinct = len(values)
			}
		}
		// Outcome gate (review 2026-12-27, per-value
		// 2026-12-28): variation counts only when one
		// identity had two distinct values accepted.
		acceptedVaries := false
		for _, vals := range agg.accepted {
			if len(vals) >= 2 {
				acceptedVaries = true
			}
		}
		if acceptedVaries {
			entry.Verdict = VerdictVaries
		} else {
			entry.Verdict = VerdictClientSupplied
		}
		rows = append(rows, row{entry, agg.origin})
	}
	severity := map[string]int{VerdictVaries: 0, VerdictClientSupplied: 1}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i].entry, rows[j].entry
		if severity[a.Verdict] != severity[b.Verdict] {
			return severity[a.Verdict] < severity[b.Verdict]
		}
		if a.Template != b.Template {
			return a.Template < b.Template
		}
		if a.Field != b.Field {
			return a.Field < b.Field
		}
		if a.Location != b.Location {
			return a.Location < b.Location
		}
		return rows[i].origin < rows[j].origin
	})
	out := make([]Entry, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.entry)
	}
	return out
}

// wsStripReplacer strips tab/newline; hoisted so the
// replacer trie is built once, not per URL.
var wsStripReplacer = strings.NewReplacer("\t", "", "\r", "", "\n", "")

// parseURLLoose parses a URL the way a browser resolves
// it first (wave5A, sibling precedent): padding trimmed,
// tab/newline stripped, backslashes are separators in
// the head of a special-scheme or protocol-relative URL.
func parseURLLoose(rawURL string) (*url.URL, error) {
	rawURL = strings.Trim(rawURL, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	rawURL = wsStripReplacer.Replace(rawURL)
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

// hostOf canonicalises the grouping host (never
// rendered): lower-cased, trailing dot dropped, default
// port folded, loopback spellings unified. An unknown
// or relative host is "".
func hostOfParsed(parsed *url.URL) string {
	if parsed == nil || parsed.Hostname() == "" {
		return ""
	}
	// Fullwidth/format spellings of one host pool; homoglyph
	// letters do NOT fold here — a Cyrillic-lookalike host is
	// a different origin, and pooling it fabricated a
	// cross-origin varies verdict (2026-12-26 review).
	host := strings.TrimRight(strings.ToLower(strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		return r
	}, parsed.Hostname())), ".")
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	} else if host == "localhost" || isLoopbackAton(host) {
		host = "localhost"
	}
	// Scheme scopes the grouping too (review
	// 2026-12-28 wave AB): http://lab and https://lab
	// are two origins and pooled into a fabricated
	// varies verdict. An unusable port keeps its own
	// spelling instead of pooling with no-host rows.
	origin := strings.ToLower(parsed.Scheme) + "://" + host
	rawPort := parsed.Port()
	if rawPort == "" {
		return origin
	}
	portNum, err := strconv.Atoi(rawPort)
	if err != nil || portNum > 65535 {
		return origin + ":" + strings.TrimLeft(rawPort, "0")
	}
	if strings.EqualFold(parsed.Scheme, "https") && portNum == 443 ||
		strings.EqualFold(parsed.Scheme, "http") && portNum == 80 {
		return origin
	}
	return origin + ":" + strconv.Itoa(portNum)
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

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// foldDisguisedRune folds math-alphanumeric, circled,
// parenthesised and small-cap letters to the Latin letter
// they imitate (2026-12-26 review; sibling precedent).
func foldDisguisedRune(r rune) rune {
	for _, start := range []rune{
		0x1d400, 0x1d434, 0x1d468, 0x1d49c, 0x1d4d0,
		0x1d504, 0x1d538, 0x1d56c, 0x1d5a0, 0x1d5d4,
		0x1d608, 0x1d63c, 0x1d670,
	} {
		if r >= start && r < start+52 {
			if off := r - start; off < 26 {
				return 'A' + off
			} else {
				return 'a' + off - 26
			}
		}
	}
	switch {
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0
	case r >= 0x249c && r <= 0x24b5:
		return 'a' + r - 0x249c
	}
	if folded, ok := smallCapLatin[r]; ok {
		return folded
	}
	return r
}

var smallCapLatin = map[rune]rune{
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e',
	'ꜰ': 'f', 'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j',
	'ᴋ': 'k', 'ʟ': 'l', 'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o',
	'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r', 'ꜱ': 's', 'ᴛ': 't',
	'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y', 'ᴢ': 'z',
}
