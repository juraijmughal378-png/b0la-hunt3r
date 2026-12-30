// Package jwtalg is the passive JWT header inventory over
// recorded traffic: which signing algorithms and kid shapes
// are visible, and whether the exchanges carrying them were
// served.
//
// The classic JWT verification failures are header-shaped:
// alg=none (an unsigned token the verifier must never
// accept) and a kid header abused as a path or a query
// fragment (../../etc/passwd, ' UNION SELECT …) by a
// verifier that uses kid to look a key up instead of
// treating it as an opaque identifier. Both shapes are
// visible in the header alone, so this package inventories
// JWTs found in recorded URLs and request/response bodies
// — three base64url segments whose first segment decodes
// to a JSON header carrying an alg — and decodes the
// header only. The payload is never decoded and the
// signature segment is never stored; the token, its
// signature and the kid value never appear on an entry or
// in Detail. Only alg, typ, kid presence and whether the
// kid is injection-shaped (path traversal in raw, encoded,
// double-encoded or overlong spelling, an absolute, home-
// relative or scheme/URL kid, a single quote, a UNION
// SELECT / boolean / stacked-query fragment, or a nested
// NoSQL-operator kid) are recorded. Credential- or email-
// shaped labels, methods, alg/typ values and host labels
// record as {redacted}/"other", never verbatim. Duplicate alg/kid keys are judged
// worst-first: verifiers disagree on first-vs-last.
//
// Entries are grouped by method, endpoint template
// (scheme://host/path, numeric and UUID segments folded to
// {id}, a segment carrying a JWT folded to {jwt}, query
// string and userinfo stripped so a token in the URL
// cannot land in the entry), algorithm, typ and kid shape,
// and judged, loudest first:
//
//   - alg_none_served: alg=none (any case) on an exchange
//     answered 2xx.
//   - kid_injection_shaped_served: an injection-shaped
//     kid on an exchange answered 2xx.
//   - jwt_served: any other JWT on an exchange answered
//     2xx.
//   - jwt_refused: no 2xx serve recorded for the group
//     (401/403 refusals, but also redirects, 404s and 5xx
//     land here — Detail names the actual statuses).
//
// Limit, stated plainly: models.Exchange records NO
// headers, so a token carried only in an Authorization
// header is invisible here, and a 2xx beside a visible
// token does not prove the server accepted that token as
// authentication — it may have issued it (a login
// response), ignored it, or served a public resource.
// Every verdict is a signal for a live check, never a
// finding; the oracle decides. No token is forged,
// verified, cracked or replayed here.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, token/signature/
// kid values never recorded.
package jwtalg

import (
	"encoding/base64"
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

// Verdicts, in reporting (severity) order.
const (
	VerdictAlgNoneServed            = "alg_none_served"
	VerdictKidInjectionShapedServed = "kid_injection_shaped_served"
	// VerdictKeyURLServed: jku/x5u header present —
	// the token names where a verifier should fetch
	// its signing key (2026-12-28). Presence only;
	// the URL value is never recorded.
	VerdictKeyURLServed = "jwt_key_url_served"
	VerdictJWTServed    = "jwt_served"
	VerdictJWTRefused   = "jwt_refused"
)

var (
	// candidateRe matches three base64url segments; the
	// signature segment may be empty (the alg=none shape
	// header.payload.). A candidate only counts when its
	// header segment decodes to a JSON object with a
	// string alg, which is what keeps version strings,
	// hostnames and other dotted text out.
	candidateRe = regexp.MustCompile(`[A-Za-z0-9_-]{8,}={0,2}\.[A-Za-z0-9_+\-/]*={0,2}\.[A-Za-z0-9_+\-/]*={0,2}`)
	// stdCandidateRe additionally admits the standard
	// base64 alphabet (+/) in the header segment, but
	// only behind a delimiter: a bare / in a header
	// segment is indistinguishable from a path slash,
	// and letting the header run across slashes would
	// swallow the preceding path segment and hide the
	// real token (2026-12-26).
	stdCandidateRe = regexp.MustCompile("(?:^|[\"'`=:(\t ])([A-Za-z0-9+/]{8,}={0,2}\\.[A-Za-z0-9_+\\-/]*={0,2}\\.[A-Za-z0-9_+\\-/]*={0,2})")
	uuidRe         = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe      = regexp.MustCompile(`^\d+$`)
	// headerValueRe bounds what alg/typ spellings may be
	// recorded verbatim; anything longer or stranger is
	// recorded as "other" so an attacker-chosen header
	// string cannot ride into a report.
	headerValueRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,31}$`)
	unionRe       = regexp.MustCompile(`(?i)(?:\bunion(?:[ \t\r\n(]|%20|%09|%0a|%0b|%0c|%0d|\+)+(?:all(?:[ \t\r\n(]|%20|%09|%0a|%0b|%0c|%0d|\+)+)?select\b|\bunion/\*|^[ \t]*union[ \t]*$)`)
	// Boolean/stacked-query kid shapes that need no quote
	// (2026-12-19): "1 OR 1=1", "x; DROP TABLE keys".
	orTautologyRe = regexp.MustCompile(`(?i)\bor\s+\d+\s*=\s*\d+`)
	stackedRe     = regexp.MustCompile(`(?i);\s*(?:drop|delete|insert|update|alter|truncate|select)\b`)
	schemeKidRe   = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://`)
)

// maxHeaderSegment caps the header segment we will decode;
// a real JOSE header is a few hundred bytes.
const maxHeaderSegment = 8192

// Entry is one inventory row: JWTs of one header shape on
// one method+endpoint, who carried them, the statuses
// seen, and the loudest verdict. Algorithm is the header
// alg (none-variants normalised to "none"); Type is the
// header typ, "" when absent. HasKid records kid header
// presence and KidInjectionShaped whether that kid was
// traversal/SQLi-shaped — the kid value itself is never
// recorded.
type Entry struct {
	Method             string
	Endpoint           string // template; no query, no userinfo, no token
	Verdict            string // one of the Verdict* constants
	Algorithm          string
	Type               string
	HasKid             bool
	KidInjectionShaped bool
	HasKeyURL          bool
	Identities         []string // every identity that carried one, sorted
	Hits               int      // recorded exchanges in the group
	Statuses           []int    // distinct statuses seen, sorted
}

// Detail explains the entry in one sentence. It is
// value-free: algorithm, typ, kid presence/shape, identity
// labels and statuses only — never a token, signature or
// kid value.
func (e Entry) Detail() string {
	// A hand-built entry gets the same scrubbing Analyze
	// gives a recorded one: no control characters, query
	// string or secret-shaped value reaches the sentence
	// through method, endpoint, alg/typ or identities
	// (2026-12-25, sibling websocket/upload rule).
	method := e.Method
	if fields := strings.Fields(method); len(fields) > 0 {
		method = fields[0]
	} else {
		method = ""
	}
	e.Method = normalizeMethod(method)
	e.Endpoint = scrubEndpoint(e.Endpoint)
	e.Algorithm = normaliseAlg(e.Algorithm)
	if e.Type != "" {
		e.Type = sanitiseHeaderValue(e.Type)
	}
	identities := make([]string, 0, len(e.Identities))
	for _, identity := range e.Identities {
		if label := normalizeLabel(identity); label != "" {
			identities = append(identities, label)
		}
	}
	e.Identities = identities
	subject := e.Endpoint
	if e.Method != "" {
		subject = e.Method + " " + e.Endpoint
	}
	shape := "alg=" + e.Algorithm
	if e.Type != "" {
		shape += ", typ=" + e.Type
	}
	switch {
	case e.KidInjectionShaped:
		shape += ", injection-shaped kid header (value not recorded)"
	case e.HasKid:
		shape += ", kid header present (value not recorded)"
	default:
		shape += ", no kid header"
	}
	if e.HasKeyURL {
		shape += ", jku/x5u/jwk/x5c key header present (value not recorded)"
	}
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictAlgNoneServed:
		return fmt.Sprintf("%s: JWT with %s visible in recorded traffic answered 2xx (%s) — signal only: headers are not judged by this module and the token may have been issued rather than accepted, so verify live whether unsigned tokens are accepted; fix if confirmed: reject alg=none and pin the expected algorithm",
			subject, shape, seen)
	case VerdictKidInjectionShapedServed:
		return fmt.Sprintf("%s: JWT with %s visible in recorded traffic answered 2xx (%s) — signal only: a 2xx does not prove the kid reached a path or query, so verify live; fix if confirmed: treat kid as an opaque key identifier from an allowlist, never as a filesystem path or SQL fragment",
			subject, shape, seen)
	case VerdictKeyURLServed:
		return fmt.Sprintf("%s: JWT with %s visible in recorded traffic answered 2xx (%s) — signal only: the jku/x5u/jwk/x5c header names or embeds key material a verifier must never trust from the token itself, so verify live whether key sources are pinned to an allowlist; fix if confirmed: ignore jku/x5u/jwk/x5c or pin them to first-party hosts",
			subject, shape, seen)
	case VerdictJWTServed:
		return fmt.Sprintf("%s: JWT with %s visible in recorded traffic answered 2xx (%s) — inventoried for coverage; a 2xx alone does not prove the token was accepted as authentication",
			subject, shape, seen)
	default: // VerdictJWTRefused
		detail := fmt.Sprintf("%s: JWT with %s visible in recorded traffic with no 2xx serve recorded (%s)",
			subject, shape, seen)
		if onlyRefused(e.Statuses) {
			detail += " — consistent with the token being refused"
		}
		if e.Algorithm == "none" || e.KidInjectionShaped {
			detail += "; the dangerous header shape is still inventoried despite no serve"
		}
		return detail
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, status := range statuses {
		parts = append(parts, strconv.Itoa(status))
	}
	return strings.Join(parts, ", ")
}

func onlyRefused(statuses []int) bool {
	if len(statuses) == 0 {
		return false
	}
	for _, status := range statuses {
		if status != 401 && status != 403 {
			return false
		}
	}
	return true
}

// headerShape is everything recorded about one token's
// header. The kid value is reduced to presence/shape at
// decode time and never carried further.
type headerShape struct {
	algorithm          string
	typ                string
	hasKid             bool
	kidInjectionShaped bool
	hasKeyURL          bool
}

// Analyze inventories JWTs visible in the recordings'
// URLs and bodies, loudest verdict first, then method,
// endpoint and header shape. Hits counts exchanges: the
// same group seen several times in one exchange (token in
// URL and body alike) is one hit.
func Analyze(exchanges []models.Exchange) []Entry {
	type groupKey struct {
		method, endpoint, algorithm, typ string
		hasKid, kidInjectionShaped       bool
		hasKeyURL                        bool
	}
	type entryAgg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		served     bool
	}
	groups := map[groupKey]*entryAgg{}
	for _, ex := range exchanges {
		shapes := shapesInExchange(ex)
		if len(shapes) == 0 {
			continue
		}
		method := normalizeMethod(ex.Method)
		endpoint := endpointTemplate(ex.URL)
		seen := map[groupKey]bool{}
		for _, shape := range shapes {
			key := groupKey{method, endpoint, shape.algorithm, shape.typ, shape.hasKid, shape.kidInjectionShaped, shape.hasKeyURL}
			agg, ok := groups[key]
			if !ok {
				agg = &entryAgg{
					entry: Entry{
						Method:             method,
						Endpoint:           endpoint,
						Algorithm:          shape.algorithm,
						Type:               shape.typ,
						HasKid:             shape.hasKid,
						KidInjectionShaped: shape.kidInjectionShaped,
						HasKeyURL:          shape.hasKeyURL,
					},
					identities: map[string]bool{},
					statuses:   map[int]bool{},
				}
				groups[key] = agg
			}
			if !seen[key] {
				seen[key] = true
				agg.entry.Hits++
			}
			if label := normalizeLabel(ex.IdentityLabel); label != "" {
				agg.identities[label] = true
			}
			agg.statuses[ex.Status] = true
			if ex.Status >= 200 && ex.Status < 300 {
				agg.served = true
			}
		}
	}
	out := []Entry{}
	for _, agg := range groups {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identities)
		entry.Statuses = sortedStatuses(agg.statuses)
		switch {
		case agg.served && entry.Algorithm == "none":
			entry.Verdict = VerdictAlgNoneServed
		case agg.served && entry.KidInjectionShaped:
			entry.Verdict = VerdictKidInjectionShapedServed
		case agg.served && entry.HasKeyURL:
			entry.Verdict = VerdictKeyURLServed
		case agg.served:
			entry.Verdict = VerdictJWTServed
		default:
			entry.Verdict = VerdictJWTRefused
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].Verdict) != rank(out[j].Verdict) {
			return rank(out[i].Verdict) < rank(out[j].Verdict)
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Endpoint != out[j].Endpoint {
			return out[i].Endpoint < out[j].Endpoint
		}
		if out[i].Algorithm != out[j].Algorithm {
			return out[i].Algorithm < out[j].Algorithm
		}
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		if out[i].HasKid != out[j].HasKid {
			return !out[i].HasKid && out[j].HasKid
		}
		return !out[i].KidInjectionShaped && out[j].KidInjectionShaped
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictAlgNoneServed:
		return 0
	case VerdictKidInjectionShapedServed:
		return 1
	case VerdictKeyURLServed:
		return 2
	case VerdictJWTServed:
		return 3
	default: // VerdictJWTRefused
		return 4
	}
}

// shapesInExchange returns the header shape of every
// distinct JWT visible in the exchange's URL (raw and
// percent-decoded, so an encoded-dot token still counts)
// and bodies. Token strings live only for the duration of
// this call, as dedupe keys.
func shapesInExchange(ex models.Exchange) []headerShape {
	// A fragment is never sent to the server, so a token
	// carried only there was not presented (wave 43).
	urlSource := ex.URL
	if i := strings.Index(urlSource, "#"); i >= 0 {
		urlSource = urlSource[:i]
	}
	sources := []string{urlSource, ex.RequestBody, ex.ResponseBody}
	// Percent-decoded spellings, two passes: dots encoded
	// (%2e) or double-encoded (%252e) in the URL query or
	// a form-encoded body reach stacks that decode once
	// or twice (2026-12-19: bodies were not decoded).
	for _, source := range []string{urlSource, ex.RequestBody, ex.ResponseBody} {
		current := source
		for pass := 0; pass < 2; pass++ {
			decoded, err := url.QueryUnescape(current)
			if err != nil || decoded == current {
				break
			}
			sources = append(sources, decoded)
			current = decoded
		}
	}
	// A JSON body may spell token characters as unicode
	// escapes (\u002e for the segment dot); a JSON
	// parser decodes them to the same token, so scan
	// that spelling too (2026-12-26).
	for _, source := range append([]string{}, sources...) {
		if decoded := decodeJSONEscapes(source); decoded != source {
			sources = append(sources, decoded)
		}
	}
	seenTokens := map[string]bool{}
	shapes := []headerShape{}
	for _, source := range sources {
		// Exact prefilter: a candidate needs two dots and
		// at least 8+1+1 bytes, so shorter or dot-poor
		// sources cannot match candidateRe. This skips the
		// regex scan (the roll-up's top hotspot on the
		// crAPI recordings) for most URLs and small bodies
		// without changing which tokens are found.
		if len(source) < 10 || strings.Count(source, ".") < 2 {
			continue
		}
		var locs [][2]int
		for _, loc := range candidateRe.FindAllStringIndex(source, -1) {
			locs = append(locs, [2]int{loc[0], loc[1]})
		}
		for _, m := range stdCandidateRe.FindAllStringSubmatchIndex(source, -1) {
			locs = append(locs, [2]int{m[2], m[3]})
		}
		for _, loc := range locs {
			if !standalone(source, loc[0], loc[1]) {
				continue
			}
			token := source[loc[0]:loc[1]]
			if seenTokens[token] {
				continue
			}
			seenTokens[token] = true
			if shape, ok := decodeHeader(token); ok {
				shapes = append(shapes, shape)
			}
		}
	}
	return shapes
}

// standalone reports whether a candidate is a whole token
// rather than three segments of a longer dotted string
// (a five-segment JWE must not be inventoried as a JWT).
// A trailing sentence period is fine; a dot followed by
// another segment is not.
func standalone(source string, start, end int) bool {
	if start >= 2 && source[start-1] == '.' && isSegmentByte(source[start-2]) {
		return false
	}
	if end+1 < len(source) && source[end] == '.' && isSegmentByte(source[end+1]) {
		return false
	}
	// Glued to padding junk ("token=extra", "token===")
	// the candidate is a truncated read of a longer
	// string, not a whole token. A preceding '=' is an
	// ordinary assignment (?token=...) and stays fine.
	if end < len(source) && (source[end] == '=' || isSegmentByte(source[end])) {
		return false
	}
	return true
}

func isSegmentByte(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' ||
		b >= '0' && b <= '9' || b == '-' || b == '_' ||
		b == '+' || b == '/'
}

var jsonEscapeRe = regexp.MustCompile(`\\u00([0-9a-fA-F]{2})`)

// decodeJSONEscapes decodes \u00XX escapes naming an
// ASCII character, the spelling a JSON parser resolves
// before a token is used. Scan-time only.
func decodeJSONEscapes(s string) string {
	if !strings.Contains(s, `\u`) {
		return s
	}
	return jsonEscapeRe.ReplaceAllStringFunc(s, func(m string) string {
		n, err := strconv.ParseUint(m[4:], 16, 8)
		if err != nil || n < 0x20 || n > 0x7e {
			return m
		}
		return string(rune(n))
	})
}

// decodeHeader decodes a candidate's header segment only
// and reduces it to a headerShape. It reports false when
// the header is not a JSON object carrying a string alg —
// the gate that separates JWTs from dotted non-JWTs. The
// payload and signature segments are never decoded.
//
// Duplicate keys are judged worst-first: verifiers disagree
// on first-vs-last for a repeated alg/kid, so a dangerous
// spelling in either position inventories as dangerous.
func decodeHeader(token string) (headerShape, bool) {
	segment, _, _ := strings.Cut(token, ".")
	if len(segment) > maxHeaderSegment {
		return headerShape{}, false
	}
	trimmed := strings.TrimRight(segment, "=")
	// Standard-alphabet segments (+/) are accepted by
	// some issuers/verifiers; translate as jwtclaims
	// does so the header is not invisible (2026-12-26).
	trimmed = strings.NewReplacer("+", "-", "/", "_").Replace(trimmed)
	raw, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		return headerShape{}, false
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	open, err := dec.Token()
	if err != nil || open != json.Delim('{') {
		return headerShape{}, false
	}
	var algs []string
	var shape headerShape
	typSeen := false
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return headerShape{}, false
		}
		key, _ := keyToken.(string)
		// Case-variant spellings ({"Alg":"none"},
		// {"Kid":"../../x"}) bind in case-insensitive
		// JSON deserialisers some verifiers use, so
		// they are judged like the plain spelling
		// instead of making the token invisible
		// (2026-12-23). Disguised keys (fullwidth or
		// homoglyph "ａlg"/"ｊku") fold the same way
		// disguised values already do, so a duplicate
		// alg=none cannot hide behind a plain HS256
		// (2026-12-30).
		foldedKey := strings.ToLower(foldDisguised(key))
		switch foldedKey {
		case "alg", "typ", "kid", "jku", "x5u", "jwk", "x5c":
			var value any
			if err := dec.Decode(&value); err != nil {
				return headerShape{}, false
			}
			text, isString := value.(string)
			switch foldedKey {
			case "alg":
				// A non-string duplicate must not hide a
				// string alg beside it (worst-first, wave
				// 43); a lone non-string alg still fails
				// the len(algs) gate below. An array alg
				// (["HS256","none"]) contributes its
				// string elements the same way
				// (2026-12-29c).
				if isString {
					algs = append(algs, text)
				} else {
					algs = append(algs, algStrings(value)...)
				}
			case "typ":
				if isString && !typSeen &&
					strings.TrimSpace(text) != "" {
					typSeen = true
					shape.typ = sanitiseHeaderValue(text)
				}
			case "jku", "x5u", "jwk", "x5c":
				// Embedded key/cert (jwk/x5c) is the
				// same key-substitution shape (2026-12-28b).
				// A null/empty/false value names no key
				// source and claims nothing (2026-12-30b).
				if keyHeaderCarries(foldedKey, value) {
					shape.hasKeyURL = true
				}
			case "kid":
				if kidCarries(value) {
					shape.hasKid = true
				}
				// An array kid (["x UNION SELECT"]) is
				// the same shape to a lookup that
				// coerces or takes an element
				// (2026-12-29b).
				if kidValueInjectionShaped(value) {
					shape.kidInjectionShaped = true
				}
				// A NoSQL-operator kid ({"$gt":""}, nested
				// {"a":{"$gt":""}} or [{"$gt":""}]) is
				// injection-shaped for a lookup that
				// passes kid into a query (wave 43;
				// nesting/array 2026-12-19).
				if kidOperatorShaped(value) {
					shape.kidInjectionShaped = true
				}
			}
		default:
			var discard any
			if err := dec.Decode(&discard); err != nil {
				return headerShape{}, false
			}
		}
	}
	if _, err := dec.Token(); err != nil { // closing brace
		return headerShape{}, false
	}
	// Exactly one JSON object: trailing closers or a
	// second object are not a JOSE header (wave 43).
	if strings.TrimSpace(string(raw[dec.InputOffset():])) != "" ||
		len(algs) == 0 {
		return headerShape{}, false
	}
	shape.algorithm = normaliseAlg(algs[0])
	for _, alg := range algs[1:] {
		if normaliseAlg(alg) == "none" {
			shape.algorithm = "none"
		}
	}
	return shape, true
}

// keyHeaderCarries reports whether a jku/x5u/jwk/x5c
// value actually names or embeds key material: a non-empty
// URL string, a non-empty JWK object, or a cert chain with
// a non-empty entry (2026-12-30b).
func keyHeaderCarries(key string, value any) bool {
	switch key {
	case "jku", "x5u":
		text, ok := value.(string)
		return ok && strings.TrimSpace(text) != ""
	case "jwk":
		object, ok := value.(map[string]any)
		return ok && len(object) > 0
	default: // x5c
		if text, ok := value.(string); ok {
			return strings.TrimSpace(text) != ""
		}
		items, ok := value.([]any)
		if !ok {
			return false
		}
		for _, item := range items {
			if text, ok := item.(string); ok &&
				strings.TrimSpace(text) != "" {
				return true
			}
		}
		return false
	}
}

// kidCarries reports whether a kid value names a key at
// all: null/false/empty-string/empty-container kids carry
// no identifier (2026-12-30b).
func kidCarries(value any) bool {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v) != ""
	case []any:
		for _, nested := range v {
			if kidCarries(nested) {
				return true
			}
		}
		return false
	case map[string]any:
		return len(v) > 0
	case float64:
		return true
	}
	return false
}

// algStrings collects the string elements of an array
// alg value at any nesting depth (2026-12-29c).
func algStrings(value any) []string {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range items {
		if text, ok := item.(string); ok {
			out = append(out, text)
		} else {
			out = append(out, algStrings(item)...)
		}
	}
	return out
}

// kidValueInjectionShaped reports whether a kid value
// of any JSON shape carries an injection-shaped string
// at any depth (2026-12-29b).
func kidValueInjectionShaped(value any) bool {
	switch v := value.(type) {
	case string:
		return kidInjectionShaped(v)
	case []any:
		for _, nested := range v {
			if kidValueInjectionShaped(nested) {
				return true
			}
		}
	case map[string]any:
		for _, nested := range v {
			if kidValueInjectionShaped(nested) {
				return true
			}
		}
	}
	return false
}

// kidOperatorShaped reports whether a non-string kid
// value carries a $-prefixed operator key at any depth.
func kidOperatorShaped(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		for name, nested := range v {
			if strings.HasPrefix(name, "$") || kidOperatorShaped(nested) {
				return true
			}
		}
	case []any:
		for _, nested := range v {
			if kidOperatorShaped(nested) {
				return true
			}
		}
	}
	return false
}

// foldDisguised folds fullwidth and homoglyph letters
// to ASCII and drops format/bidi characters, so a
// disguised header value judges like the plain spelling.
func foldDisguised(s string) string {
	return strings.Map(func(r rune) rune {
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		return foldLookalikeRune(r)
	}, s)
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'һ': 'h',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w', 'ο': 'o', 'ρ': 'p',
}

// scrubEndpoint renders an endpoint for Detail: query,
// fragment and userinfo stripped, controls/format
// characters dropped, secret-shaped remainder redacted.
func scrubEndpoint(endpoint string) string {
	endpoint = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return foldLookalikeRune(r)
	}, endpoint))
	if i := strings.IndexAny(endpoint, "?#"); i >= 0 {
		endpoint = endpoint[:i]
	}
	if i := strings.Index(endpoint, "://"); i >= 0 {
		rest := endpoint[i+3:]
		authority, tail := rest, ""
		if j := strings.Index(rest, "/"); j >= 0 {
			authority, tail = rest[:j], rest[j:]
		}
		if at := strings.LastIndex(authority, "@"); at >= 0 {
			authority = authority[at+1:]
		}
		endpoint = endpoint[:i+3] + authority + tail
	}
	if containsSecretShape(endpoint) || len([]rune(endpoint)) > 512 {
		return "{redacted}"
	}
	return endpoint
}

// normaliseAlg records an alg verbatim when it is a
// plausible JOSE identifier, folds every case/space
// variant of "none" to "none" (the bypass spellings group
// with the plain one), and records anything else as
// "other".
func normaliseAlg(alg string) string {
	// A disguised spelling (fullwidth, homoglyph or
	// zero-width-padded "none") is the same alg to a
	// lenient verifier and must not inventory as a
	// harmless "other" (2026-12-25).
	trimmed := strings.Trim(foldDisguised(alg), " \t\r\n\v\f")
	// A NUL suffix truncates the alg in C-backed
	// verifiers ("none\x00" reads as "none").
	if i := strings.IndexByte(trimmed, 0); i >= 0 {
		trimmed = strings.Trim(trimmed[:i], " \t\r\n\v\f")
	}
	if strings.EqualFold(trimmed, "none") {
		return "none"
	}
	return sanitiseHeaderValue(trimmed)
}

func sanitiseHeaderValue(value string) string {
	trimmed := strings.Trim(foldDisguised(value), " \t\r\n\v\f")
	// A credential-shaped alg/typ fits the 32-char bound
	// and must still never print (2026-12-19).
	if headerValueRe.MatchString(trimmed) && !containsSecretShape(trimmed) {
		return trimmed
	}
	return "other"
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled (sibling pattern).
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin",
}

func hasSecretPrefix(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.HasPrefix(lowered, prefix) {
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
	return false
}

// containsSecretShape reports whether a credential shape
// appears anywhere in s, not only as the whole string:
// known prefixes count as substrings, and each
// separator-delimited field is judged token-shaped.
func containsSecretShape(s string) bool {
	if models.IsTokenPathSegment(s) {
		return true
	}
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r <= 0x20 || strings.ContainsRune(`/:\\|,;@`, r)
	}) {
		if hasSecretPrefix(field) || models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

// kidInjectionShaped reports whether a kid value is
// path-traversal or SQLi shaped: ../ or ..\\ (including
// percent-encoded, double-encoded and overlong spellings),
// an absolute path or file/URL kid a lookup would resolve
// outside an allowlist, a single quote, or a UNION SELECT
// fragment. The value is inspected here and nowhere else;
// it is never stored or printed.
func kidInjectionShaped(kid string) bool {
	// Unicode separator/dot spellings (..\u2215..\u2215etc)
	// and homoglyph/fullwidth letters fold to the ASCII
	// shape a normalising lookup would resolve
	// (2026-12-25). The value is judged here only.
	kid = strings.NewReplacer(
		"\u2215", "/", "\uff0f", "/", "\uff3c", `\`,
		"\u29f5", `\`, "\uff0e", ".", "\u2024", ".",
	).Replace(foldDisguised(kid))
	lowered := strings.ToLower(kid)
	trimmed := strings.Trim(lowered, " \t\r\n\v\f")
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, `\`) ||
		strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) ||
		// Home-relative ~user/… and a $-operator string
		// kid ("$gt") are lookup-injection shapes too
		// (2026-12-23).
		(len(trimmed) > 2 && trimmed[0] == '~' &&
			strings.ContainsAny(trimmed[1:], `/\`)) ||
		strings.HasPrefix(trimmed, "$") ||
		trimmed == ".." || strings.HasSuffix(trimmed, "/..") ||
		strings.HasSuffix(trimmed, `\..`) ||
		strings.HasSuffix(trimmed, "/..;") ||
		schemeKidRe.MatchString(trimmed) ||
		strings.HasPrefix(trimmed, "file:") ||
		strings.HasPrefix(trimmed, "data:") ||
		strings.HasPrefix(trimmed, "php:") ||
		strings.HasPrefix(trimmed, "jar:") ||
		strings.HasPrefix(trimmed, "phar:") ||
		strings.HasPrefix(trimmed, "expect:") ||
		(len(trimmed) >= 3 && trimmed[1] == ':' &&
			(trimmed[2] == '/' || trimmed[2] == '\\') &&
			trimmed[0] >= 'a' && trimmed[0] <= 'z') {
		return true
	}
	for _, marker := range []string{
		"../", `..\`, "..;/", `..;\`,
		"..%2f", "..%5c", "%2e%2e",
		"..%252f", "..%255c", "%252e%252e",
		"%c0%af", "%c0%9c",
		// Filter-bypass spellings (wave 43): the doubled
		// form a naive "../" stripper collapses back to
		// "../", mixed encoded dots, and a NUL before
		// the separator.
		"....//", `....\\`, ".%2e/", `.%2e\`,
		"%2e./", `%2e.\`, "..%00/", `..%00\`,
		// Overlong-encoded dots (2026-12-19).
		"%c0%ae%c0%ae",
		// IIS %u spellings and three-byte overlong
		// separators (2026-12-26).
		"..%u2215", "..%u005c", "..%u002f",
		"%e0%80%af", "%e0%80%9c",
	} {
		if strings.Contains(lowered, marker) {
			return true
		}
	}
	// A NUL byte truncates the kid in C-backed lookups
	// ("..\x00/secret" reads as ".."), a double quote
	// is the same SQLi shape as a single quote, and
	// percent-encoded quotes reach stacks that decode
	// the kid before querying (2026-12-23).
	if strings.Contains(kid, "\x00") ||
		strings.ContainsAny(kid, `'"`) ||
		strings.Contains(lowered, "%27") ||
		strings.Contains(lowered, "%22") {
		return true
	}
	return unionRe.MatchString(kid) ||
		orTautologyRe.MatchString(kid) ||
		stackedRe.MatchString(kid)
}

// endpointTemplate renders scheme://host/path with numeric
// and UUID segments folded to {id} and any segment
// carrying a JWT folded to {jwt}. The query string,
// fragment and any userinfo are stripped, so no token
// value can land in an entry; scheme and host are
// lowercased and a trailing slash is dropped so spellings
// of one endpoint group together. An unparseable URL
// yields "/" rather than anything derived from the raw
// string, which could carry the token itself.
func endpointTemplate(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		// A percent-encoded host is rejected by url.Parse
		// but resolved by browsers; decode the authority
		// and retry before giving up (wave 43).
		if repaired, ok := decodeAuthority(rawURL); ok {
			parsed, err = url.Parse(repaired)
		}
		if err != nil {
			return "/"
		}
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		switch {
		case segmentCarriesJWT(seg):
			segments = append(segments, "{jwt}")
		case numericRe.MatchString(seg) || uuidRe.MatchString(seg):
			segments = append(segments, "{id}")
		default:
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	path := "/" + strings.Join(segments, "/")
	scheme := strings.ToLower(parsed.Scheme)
	switch {
	case parsed.Host != "" && parsed.Scheme != "":
		return scheme + "://" + foldAuthority(scheme, parsed) + path
	case parsed.Host != "":
		return "//" + foldAuthority(scheme, parsed) + path
	default:
		return path
	}
}

func segmentCarriesJWT(segment string) bool {
	if candidateRe.MatchString(segment) {
		return true
	}
	if decoded, err := url.PathUnescape(segment); err == nil && decoded != segment {
		return candidateRe.MatchString(decoded)
	}
	return false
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
	for status := range set {
		out = append(out, status)
	}
	sort.Ints(out)
	return out
}

// foldLookalikeRune folds fullwidth ASCII to ASCII and
// drops bidi/format characters, so lookalike spellings
// aggregate with the plain one and cannot spoof a report
// line (2026-12-19, sibling pattern).
func foldLookalikeRune(r rune) rune {
	switch {
	case r >= 0xff01 && r <= 0xff5e:
		return r - 0xfee0
	case r == 0x3000:
		return ' '
	case r == 0x00ad || r == 0x061c || r == 0x180e ||
		r >= 0x200b && r <= 0x200f ||
		r >= 0x202a && r <= 0x202e ||
		r >= 0x2060 && r <= 0x2064 ||
		r >= 0x2066 && r <= 0x2069 || r == 0xfeff:
		return -1
	}
	return r
}

// normalizeLabel folds an identity label to its first
// field with controls blanked and format characters
// dropped, so padding spellings aggregate and a label
// cannot inject Detail lines (wave 43, sibling pattern).
// A credential- or email-shaped label is not a label and
// records as {redacted} (2026-12-19).
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return foldLookalikeRune(r)
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	if containsSecretShape(fields[0]) {
		return "{redacted}"
	}
	return fields[0]
}

// normalizeMethod upper-cases a method and drops
// whitespace, control and format characters inside it.
// A secret-shaped, over-long or non-method-shaped value
// records as {redacted}: real methods are short
// letter/hyphen tokens (2026-12-19, sibling pattern).
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return foldLookalikeRune(r)
	}, method)
	method = strings.ToUpper(method)
	if method == "" {
		return ""
	}
	if len(method) > 16 || containsSecretShape(method) {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

// isLoopbackHost reports whether a hostname (no port, no
// brackets) names this machine in any spelling a browser
// resolves to loopback: localhost and *.localhost, the
// 127/8 range in dotted, inet_aton (127.1, 2130706433,
// 0x7f000001, 0177.0.0.1) forms, ::1 and the
// IPv4-mapped form. Percent-encoded spellings decode
// first. Wave 43, sibling-guard pattern.
func isLoopbackHost(host string) bool {
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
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
	// inet_aton: the first part is the high byte in every
	// form except the single-number form, where it is the
	// whole 32-bit address.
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

// canonicalHostname folds host spellings of one authority:
// percent-decoded, lower-cased, trailing root dot dropped,
// loopback spellings folded to "localhost".
func canonicalHostname(host string) string {
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if isLoopbackHost(host) {
		return "localhost"
	}
	// A credential/token-shaped host label must not print
	// (2026-12-19); ordinary labels stay structure.
	labels := strings.Split(host, ".")
	for i, label := range labels {
		// A long digit-bearing label folds as a token
		// segment in a path; as a subdomain it is the
		// same recorded secret (2026-12-25, upload rule).
		if containsSecretShape(label) ||
			(len(label) >= 16 && models.FoldPathSegment(label) != label) {
			labels[i] = "{redacted}"
		}
	}
	return strings.Join(labels, ".")
}

// foldAuthority renders a URL authority canonically:
// hostname folded (percent-decoded, lower-cased, root
// dot dropped, loopback spellings to localhost) and the
// scheme's default port dropped, so spellings of one
// endpoint group together (wave 43).
func foldAuthority(scheme string, parsed *url.URL) string {
	host := canonicalHostname(parsed.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := strings.TrimLeft(parsed.Port(), "0")
	if port == "" ||
		scheme == "https" && port == "443" ||
		scheme == "http" && port == "80" {
		return host
	}
	return host + ":" + port
}

// decodeAuthority percent-decodes the authority part of
// a URL (between "://" and the next /, ? or #) so a
// browser-resolved percent-encoded host parses.
func decodeAuthority(rawURL string) (string, bool) {
	i := strings.Index(rawURL, "://")
	if i < 0 {
		return "", false
	}
	rest := rawURL[i+3:]
	end := strings.IndexAny(rest, "/?#")
	authority, tail := rest, ""
	if end >= 0 {
		authority, tail = rest[:end], rest[end:]
	}
	decoded, err := url.PathUnescape(authority)
	if err != nil || decoded == authority {
		return "", false
	}
	return rawURL[:i+3] + decoded + tail, true
}
