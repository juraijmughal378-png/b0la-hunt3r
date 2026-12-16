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
// double-encoded or overlong spelling, an absolute path or
// file/URL kid, a single quote, or a UNION SELECT fragment)
// are recorded. Duplicate alg/kid keys are judged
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
	VerdictJWTServed                = "jwt_served"
	VerdictJWTRefused               = "jwt_refused"
)

var (
	// candidateRe matches three base64url segments; the
	// signature segment may be empty (the alg=none shape
	// header.payload.). A candidate only counts when its
	// header segment decodes to a JSON object with a
	// string alg, which is what keeps version strings,
	// hostnames and other dotted text out.
	candidateRe = regexp.MustCompile(`[A-Za-z0-9_-]{8,}={0,2}\.[A-Za-z0-9_-]*={0,2}\.[A-Za-z0-9_-]*={0,2}`)
	uuidRe      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe   = regexp.MustCompile(`^\d+$`)
	// headerValueRe bounds what alg/typ spellings may be
	// recorded verbatim; anything longer or stranger is
	// recorded as "other" so an attacker-chosen header
	// string cannot ride into a report.
	headerValueRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,31}$`)
	unionRe       = regexp.MustCompile(`(?i)(?:\bunion[ \t\r\n]+(?:all[ \t\r\n]+)?select\b|\bunion/\*|^[ \t]*union[ \t]*$)`)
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
	Identities         []string // every identity that carried one, sorted
	Hits               int      // recorded exchanges in the group
	Statuses           []int    // distinct statuses seen, sorted
}

// Detail explains the entry in one sentence. It is
// value-free: algorithm, typ, kid presence/shape, identity
// labels and statuses only — never a token, signature or
// kid value.
func (e Entry) Detail() string {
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
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictAlgNoneServed:
		return fmt.Sprintf("%s: JWT with %s visible in recorded traffic answered 2xx (%s) — signal only: headers are not judged by this module and the token may have been issued rather than accepted, so verify live whether unsigned tokens are accepted; fix if confirmed: reject alg=none and pin the expected algorithm",
			subject, shape, seen)
	case VerdictKidInjectionShapedServed:
		return fmt.Sprintf("%s: JWT with %s visible in recorded traffic answered 2xx (%s) — signal only: a 2xx does not prove the kid reached a path or query, so verify live; fix if confirmed: treat kid as an opaque key identifier from an allowlist, never as a filesystem path or SQL fragment",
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
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		endpoint := endpointTemplate(ex.URL)
		seen := map[groupKey]bool{}
		for _, shape := range shapes {
			key := groupKey{method, endpoint, shape.algorithm, shape.typ, shape.hasKid, shape.kidInjectionShaped}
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
			agg.identities[ex.IdentityLabel] = true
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
	case VerdictJWTServed:
		return 2
	default: // VerdictJWTRefused
		return 3
	}
}

// shapesInExchange returns the header shape of every
// distinct JWT visible in the exchange's URL (raw and
// percent-decoded, so an encoded-dot token still counts)
// and bodies. Token strings live only for the duration of
// this call, as dedupe keys.
func shapesInExchange(ex models.Exchange) []headerShape {
	sources := []string{ex.URL, ex.RequestBody, ex.ResponseBody}
	if decoded, err := url.QueryUnescape(ex.URL); err == nil && decoded != ex.URL {
		sources = append(sources, decoded)
		// A second pass: dots double-encoded (%252e) reach
		// stacks that decode the query twice.
		if twice, err := url.QueryUnescape(decoded); err == nil && twice != decoded {
			sources = append(sources, twice)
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
		for _, loc := range candidateRe.FindAllStringIndex(source, -1) {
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
		b >= '0' && b <= '9' || b == '-' || b == '_'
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
		switch key {
		case "alg", "typ", "kid":
			var value any
			if err := dec.Decode(&value); err != nil {
				return headerShape{}, false
			}
			text, isString := value.(string)
			switch key {
			case "alg":
				if !isString {
					return headerShape{}, false
				}
				algs = append(algs, text)
			case "typ":
				if isString && !typSeen {
					typSeen = true
					shape.typ = sanitiseHeaderValue(text)
				}
			case "kid":
				shape.hasKid = true
				if isString && kidInjectionShaped(text) {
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
	if dec.More() || len(algs) == 0 {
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

// normaliseAlg records an alg verbatim when it is a
// plausible JOSE identifier, folds every case/space
// variant of "none" to "none" (the bypass spellings group
// with the plain one), and records anything else as
// "other".
func normaliseAlg(alg string) string {
	trimmed := strings.Trim(alg, " \t")
	if strings.EqualFold(trimmed, "none") {
		return "none"
	}
	return sanitiseHeaderValue(trimmed)
}

func sanitiseHeaderValue(value string) string {
	trimmed := strings.Trim(value, " \t")
	if headerValueRe.MatchString(trimmed) {
		return trimmed
	}
	return "other"
}

// kidInjectionShaped reports whether a kid value is
// path-traversal or SQLi shaped: ../ or ..\\ (including
// percent-encoded, double-encoded and overlong spellings),
// an absolute path or file/URL kid a lookup would resolve
// outside an allowlist, a single quote, or a UNION SELECT
// fragment. The value is inspected here and nowhere else;
// it is never stored or printed.
func kidInjectionShaped(kid string) bool {
	lowered := strings.ToLower(kid)
	trimmed := strings.Trim(lowered, " \t")
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, `\`) ||
		strings.HasPrefix(trimmed, "file:") ||
		strings.HasPrefix(trimmed, "http://") ||
		strings.HasPrefix(trimmed, "https://") ||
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
	} {
		if strings.Contains(lowered, marker) {
			return true
		}
	}
	if strings.Contains(kid, "'") {
		return true
	}
	return unionRe.MatchString(kid)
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
		return "/"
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
	switch {
	case parsed.Host != "" && parsed.Scheme != "":
		return strings.ToLower(parsed.Scheme) + "://" +
			strings.ToLower(parsed.Host) + path
	case parsed.Host != "":
		return "//" + strings.ToLower(parsed.Host) + path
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
