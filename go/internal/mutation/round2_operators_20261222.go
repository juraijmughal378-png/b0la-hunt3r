package mutation

// Mutation round 2 operators (2026-12-22 extra session,
// wave 1C): the access-control operators round 1's
// single-location ID swap and round 2's verb/content-type
// plans (round2_20261222.go) do not cover.
//
//   - ID-swap variants (IDSwapVariantPlan): swap every
//     location at once, duplicate an ID parameter with the
//     other identity's value appended (first-vs-last
//     parameter binding), flip the JSON type of the ID
//     field (number <-> string), percent-encode the
//     replacement once or twice (decode-then-authorise vs
//     authorise-then-decode), and case-flip the replacement
//     spelling (case-insensitive lookup vs case-sensitive
//     authorisation).
//   - Method override (MethodOverridePlan): tunnel
//     PUT/PATCH/DELETE through a recorded GET/HEAD/OPTIONS/
//     POST via the override headers and _method /
//     method_override parameters frameworks honour after
//     verb-keyed controls have run. The entry's safety
//     class follows the TARGET verb, never the carrier:
//     a GET tunnelling DELETE is destructive, gated on
//     allow-writes and write-judged.
//   - Header probes (HeaderProbePlan): inject identity
//     headers the recording does not carry (X-User-Id and
//     friends — trusted only when a proxy is assumed to
//     strip them) and URL-rewrite headers naming the other
//     identity's object (front end authorises the recorded
//     path, back end routes the header).
//
// Header-injection guards: every operator emits through a
// collector that runs ValidatePlanEntry and drops anything
// it rejects, so a hostile recorded request or ID value
// (CRLF, framing headers, oversized values, a safety class
// that understates the effective verb) can never turn a
// plan entry into request smuggling or an ungated write.
// GuardPlan applies the same filter to any plan, including
// hand-built ones. Planning only, like the rest of the
// package: nothing here sends traffic.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/readbody"
)

// Round 2 operator kinds.
const (
	KindIDSwapAll       = "id_swap_all_locations"
	KindIDSwapDuplicate = "id_swap_duplicate_param"
	KindIDSwapTypeFlip  = "id_swap_type_flip"
	KindIDSwapEncoded   = "id_swap_encoded"
	KindIDSwapCase      = "id_swap_case"
	KindMethodOverride  = "method_override"
	KindHeaderIdentity  = "header_identity_probe"
	KindHeaderRewrite   = "header_rewrite_probe"
)

// Bounds on a single plan entry's headers, so a plan can
// never fan out into a header flood or a giant value the
// replay engine would have to frame.
const (
	MaxPlanHeaders          = 32
	MaxPlanHeaderValueBytes = 8192
	// MaxRound2OperatorPlan caps Round2OperatorPlan.
	MaxRound2OperatorPlan = 64
)

// forbiddenPlanHeaders are header names a mutation plan
// must never set: framing/routing headers (Host,
// Content-Length, Transfer-Encoding, Connection and kin —
// setting them is request smuggling or host confusion, not
// an access-control probe) and credential headers
// (Authorization, Cookie — injecting them guesses at a
// session instead of testing object ownership).
var forbiddenPlanHeaders = map[string]bool{
	"host": true, "content-length": true,
	"transfer-encoding": true, "connection": true,
	"te": true, "trailer": true, "upgrade": true,
	"expect": true, "authorization": true,
	"proxy-authorization": true, "cookie": true,
	"proxy-connection": true, "keep-alive": true,
	"set-cookie": true, "cookie2": true,
}

// normalizeHeaderName folds a header name for comparison:
// lower-case, with underscores folded to hyphens. Some
// stacks (PHP/CGI-style) normalise X_Custom_Header to
// X-Custom-Header, so forbidden names, duplicates and
// recorded carriers are all judged under this spelling,
// never the raw one (wave 9C).
func normalizeHeaderName(name string) string {
	// Dot spellings fold too (2026-12-29, replay/recorder
	// precedent): CGI-style environments turn
	// X.Http.Method.Override into the same variable as
	// the hyphenated name.
	return strings.NewReplacer("_", "-", ".", "-").
		Replace(strings.ToLower(strings.TrimSpace(name)))
}

// metadataSafe reports whether a plan metadata string
// (kind, carrier, field name, description, content type)
// is free of bytes that could forge log lines or flip
// rendered text downstream: no controls (tab included),
// no DEL/C1, no bidi/format characters, no line/paragraph
// separators, valid UTF-8 (wave 9C).
func metadataSafe(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) ||
			r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// planURLSafe reports whether raw is a replayable object
// URL: absolute http/https with a concrete host, no
// embedded credentials (userinfo makes a URL read as the
// opposite of where it connects and leaks into logs), no
// backslash (authority confusion), no space/control
// bytes, and a valid port when one is present. A
// file/javascript/protocol-relative URL handed to a
// replay engine is a scope escape, not a probe (wave 9C,
// mirroring internal/scope).
func planURLSafe(raw string) bool {
	if raw == "" || strings.Contains(raw, `\`) {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] == 0x7f {
			return false
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Opaque != "" || parsed.User != nil {
		return false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
	default:
		return false
	}
	host := parsed.Hostname()
	if host == "" || strings.ContainsAny(host, "*%") {
		return false
	}
	if port := parsed.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

// plannableVerb reports whether method is a canonical
// plan verb: an upper-case token, never TRACE/CONNECT.
// A lower-case "delete" is refused rather than trusted:
// method names are case-sensitive on the wire, so the
// verb judged would not be the verb sent (wave 9C).
func plannableVerb(method string) bool {
	return validMethodToken(method) &&
		method == strings.ToUpper(method) &&
		method != "TRACE" && method != "CONNECT"
}

// overrideCarrierNames are the normalised header names
// frameworks read a tunnelled verb from (see
// overrideHeaderCarriers).
var overrideCarrierNames = map[string]bool{
	"x-http-method-override": true,
	"x-method-override":      true,
	"x-http-method":          true,
	"x-original-http-method": true,
	// Every spelling replay refuses as a tunnel
	// (2026-12-29): an entry carrying one must not be
	// classed by its outer verb alone.
	"x-original-method":    true,
	"x-method":             true,
	"method-override":      true,
	"http-method-override": true,
	"x-override-method":    true,
	"override-method":      true,
	"-method":              true,
	// Bare/legacy spellings the methodoverride
	// inventory already judges (lane D 2027-01-01).
	"http-method":        true,
	"x-forwarded-method": true,
}

// unknownOverrideVerb marks an override carrier whose
// value cannot be read as a verb (a non-string JSON
// member, an XML/multipart _method shape): it classifies
// destructive and disagrees with any named target, so
// the entry is gated or refused, never trusted (wave 9C).
const unknownOverrideVerb = "\x00unknown"

// embeddedOverrideVerbs returns the distinct verbs named
// by method-override payloads embedded in the entry
// itself: override headers, _method/method_override
// query parameters, and _method/method_override body
// fields, judged by the body's shape rather than its
// declared content type (lane H 2026-12-30; XML and
// multipart _method shapes are reported as unknown).
// Values are upper-cased; empty values name no verb.
// These payloads ride along on replay whether or not
// the entry labels them, so the safety class must cover
// them (wave 9C).
func embeddedOverrideVerbs(e PlanEntry) []string {
	var verbs []string
	add := func(v string) {
		v = strings.ToUpper(strings.Trim(v, " \t"))
		if v == "" {
			return
		}
		for _, seen := range verbs {
			if seen == v {
				return
			}
		}
		verbs = append(verbs, v)
	}
	names := make([]string, 0, len(e.Headers))
	for name := range e.Headers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if overrideCarrierNames[normalizeHeaderName(name)] {
			add(e.Headers[name])
		}
	}
	parts := splitURL(e.URL)
	for _, v := range pairOverrideValues(parts.query) {
		add(v)
	}
	for _, v := range matrixOverrideValues(parts.path) {
		add(v)
	}
	for _, v := range bodyOverrideValues(e.Body) {
		add(v)
	}
	return verbs
}

// pairOverrideValues returns the values of
// _method/method_override pairs in a query/form string.
// Keys are percent-decoded and case-folded, and ';' is a
// separator alongside '&': stacks that split on either
// must not hide a tunnel from the guard.
// containsFoldASCII reports whether s contains needle
// under ASCII case folding. needle must be lower-case.
// Candidate starts are found with IndexAny on the first
// letter, so scanning a large body is a bytealg search,
// not a per-byte compare loop.
func containsFoldASCII(s, needle string) bool {
	if needle == "" {
		return true
	}
	if len(needle) > len(s) {
		return false
	}
	first := needle[0]
	candidates := string([]byte{first})
	if 'a' <= first && first <= 'z' {
		candidates += string([]byte{first - 'a' + 'A'})
	}
	for from := 0; from+len(needle) <= len(s); {
		i := strings.IndexAny(s[from:], candidates)
		if i < 0 {
			return false
		}
		start := from + i
		if start+len(needle) > len(s) {
			return false
		}
		j := 1
		for j < len(needle) {
			c := s[start+j]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				break
			}
			j++
		}
		if j == len(needle) {
			return true
		}
		from = start + 1
	}
	return false
}

// mayContainOverrideCarrier is a necessary-condition gate
// for the override scans (Lane F perf): every carrier
// spelling — _method / method_override as a query/form
// key (percent-encoded letters included), a JSON member
// (\u-escaped letters included), an XML element or a
// multipart part name — contains "_method" or
// "method_override" under ASCII folding, a '%' or a
// \u escape. Without one of those there is no carrier
// to find, so a large body is not JSON-decoded once per
// plan entry merely to confirm that. The gate can only
// skip scans that would have found nothing; it never
// skips a real carrier.
//
// The method_override arm searches "_override" instead
// (perf sweep 2026-12-23): every "method_override"
// contains it, so the gate stays necessary-condition,
// and containsFoldASCII anchors on the needle's first
// byte — '_' is rare in a JSON body, so the scan is one
// bytealg pass, where anchoring on 'm' restarted the
// search at every "items"/"number" in the body and was
// the top CPU cost on the large-body operator bench.
// A body with "_override" but no carrier merely pays
// the scan the gate exists to skip; results are the
// same either way.
func mayContainOverrideCarrier(s string) bool {
	// "method" alone (lane N): ?method=DELETE and a JSON
	// "method" member are override carriers some stacks
	// honour (planlint already treats method= as a
	// tunnel), and neither contains "_method".
	return containsFoldASCII(s, "method") ||
		strings.Contains(s, "%") ||
		strings.Contains(s, `\u`)
}

// matrixOverrideValues returns the override verbs named
// by matrix parameters on path segments
// (/notes/42;_method=DELETE): stacks that bind matrix
// parameters — the same stacks the matrix action=
// check in urlDestructiveAction exists for — execute
// the tunnel, so it must classify like the query form
// (lane BM 2026-12-30; previously invisible, leaving
// safe/read and AutoSafe labels on a DELETE tunnel).
func matrixOverrideValues(path string) []string {
	if !strings.Contains(path, ";") {
		return nil
	}
	var values []string
	for _, seg := range strings.Split(path, "/") {
		if _, matrix, ok := strings.Cut(seg, ";"); ok {
			values = append(values, pairOverrideValues(matrix)...)
		}
	}
	return values
}

// decodePairLayers folds up to three percent-encoding
// layers off a pair name/value for judging only (lane D
// 2026-12-31, mirroring replay): a double-decoding stack
// reads %255fmethod as _method, so a single decode let
// the double-encoded carrier ride safe.
func decodePairLayers(s string) string {
	for i := 0; i < 3; i++ {
		decoded, err := url.QueryUnescape(s)
		if err != nil || decoded == s {
			break
		}
		s = decoded
	}
	return s
}

func pairOverrideValues(pairs string) []string {
	if !mayContainOverrideCarrier(pairs) {
		return nil
	}
	var values []string
	for _, pair := range strings.FieldsFunc(pairs, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		key, raw, found := strings.Cut(pair, "=")
		if !found {
			continue
		}
		key = decodePairLayers(key)
		if !isOverrideKey(key) {
			continue
		}
		raw = decodePairLayers(raw)
		values = append(values, raw)
	}
	return values
}

// overrideCarrierAlt is every override carrier spelling
// isOverrideKey judges, as a regex alternation for the
// XML/YAML/multipart body scans (lane D 2026-12-31).
const overrideCarrierAlt = `(?:_method|method[-_]override|http[-_]method[-_]override|x[-_]http[-_]method[-_]override|x[-_]method[-_]override|x[-_]original[-_]http[-_]method|x[-_]original[-_]method|x[-_]forwarded[-_]method|x[-_]http[-_]method|x[-_]method|x[-_]override[-_]method|override[-_]method|http[-_]method)`

var (
	// An override attribute on any element
	// (<request _method="DELETE"/>).
	xmlOverrideAttrRe = regexp.MustCompile(
		`(?is)\b` + overrideCarrierAlt +
			`\s*=\s*["']\s*([A-Za-z][A-Za-z-]*)\s*["']`)
	// An override element open tag: the shape alone is
	// unknown, never safe (the pinned XML/multipart
	// discipline — the verb is not read out of these
	// shapes, so even <_method>GET</_method> gates).
	xmlOverrideOpenRe = regexp.MustCompile(
		`(?is)<(?:[A-Za-z0-9_-]+:)?` + overrideCarrierAlt + `[\s/>]`)
	// A YAML mapping entry, block or flow spelling
	// (_method: DELETE, {_method: DELETE, ...}).
	yamlOverrideRe = regexp.MustCompile(
		`(?im)(?:^|[{,][ \t]*)["']?(` + overrideCarrierAlt +
			`|method)["']?[ \t]*:[ \t]*["']?([A-Za-z][A-Za-z-]*)`)
)

// bodyHasOverrideShape reports whether a non-JSON,
// non-form body carries an XML/multipart _method shape
// a parser would bind: an override element or attribute
// under any spelling isOverrideKey judges (lane D
// 2026-12-31: only the exact lower-case <_method> was
// recognised, so <x:_method>, <_METHOD>, <_method >,
// <request _method="DELETE"/> and <x-method> all rode
// safe), or a Content-Disposition part named for an
// override carrier. The multipart check is anchored to
// disposition lines (wave 15B): a part *value* merely
// containing the text name="_method" is data, not a
// tunnel, and previously over-classed a generated
// content-type-swap multipart entry destructive while
// its form/XML siblings stayed safe.
func bodyHasOverrideShape(body string) bool {
	if strings.Contains(body, "<") &&
		(xmlOverrideOpenRe.MatchString(body) ||
			xmlOverrideAttrRe.MatchString(body)) {
		return true
	}
	for _, line := range strings.Split(body, "\n") {
		lower := strings.ToLower(strings.TrimRight(line, "\r"))
		if !strings.Contains(lower, "content-disposition") {
			continue
		}
		// Any override token on a disposition line, under
		// any quoting/spacing, is treated as the shape:
		// over-classing a filename is fail-closed.
		for _, token := range []string{
			"_method", "method_override", "method-override",
			"x-method", "override-method",
			// PHP dot spellings of the same carriers
			// (lane D 2027-01-01): method.override and
			// .method arrive as method_override and
			// _method after PHP's name conversion.
			"method.override", ".method",
		} {
			if strings.Contains(lower, token) {
				return true
			}
		}
	}
	return false
}

// yamlOverrideValues extracts the verbs a YAML body
// tunnels (block or flow mapping). A bare method entry
// counts only naming a write verb, mirroring replay:
// method: listNotes is an RPC name, not a tunnel.
func yamlOverrideValues(body string) []string {
	var values []string
	for _, m := range yamlOverrideRe.FindAllStringSubmatch(body, -1) {
		if strings.EqualFold(m[1], "method") {
			switch strings.ToUpper(m[2]) {
			case "POST", "PUT", "PATCH", "DELETE":
			default:
				continue
			}
		}
		values = append(values, m[2])
	}
	return values
}

// bodyOverrideValues returns the override verbs a body
// carries (see embeddedOverrideVerbs). Dispatch is on
// the body's shape, never its declared content type
// (lane H 2026-12-30): a JSON {"_method":"DELETE"}
// labelled text/plain, form or text/json, and a form
// _method=DELETE labelled JSON, previously scanned
// under the label's grammar, found no carrier, and
// rode into the safe QUERY verb-swap entry — yet a
// stack that sniffs or re-parses the body, the parser
// disagreement round 2 exists to probe, would act on
// the tunnel ungated. XML and multipart shapes report
// only their _method shapes, as unknown; a form scan
// there would false-positive on escaped values.
func bodyOverrideValues(body string) []string {
	if !mayContainOverrideCarrier(body) {
		return nil
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	switch {
	case strings.HasPrefix(trimmed, "{") ||
		strings.HasPrefix(trimmed, "["):
		values := jsonOverrideValues(trimmed)
		if !json.Valid([]byte(trimmed)) {
			// A YAML flow mapping wears JSON's braces:
			// {_method: DELETE} is not JSON, and the JSON
			// scan reads no unquoted key (lane D).
			values = append(values, yamlOverrideValues(trimmed)...)
		}
		return values
	case strings.HasPrefix(trimmed, "<") ||
		(strings.HasPrefix(trimmed, "--") &&
			containsFoldASCII(body, "content-disposition")):
		if bodyHasOverrideShape(body) {
			return []string{unknownOverrideVerb}
		}
		return nil
	default:
		if bodyHasOverrideShape(body) {
			return []string{unknownOverrideVerb}
		}
		// A YAML mapping body (_method: DELETE) carries
		// no '=' for the pair scan to read (lane D).
		return append(pairOverrideValues(body),
			yamlOverrideValues(body)...)
	}
}

// scanJSONMembersRecursive visits JSON object members
// at any nesting depth (capped), not only the top level
// (lane D 2026-12-31: {"data":{"action":"delete"}} was
// invisible to the top-level action scan while replay's
// whole-body scan read it, so a safe entry could carry
// the dispatch one level down; a nested _method stays
// data by the pinned top-level-only override rule).
// Container values are re-scanned only when they mention
// a carrier-ish word or an escape, so a large ordinary
// body pays no deep walk.
func scanJSONMembersRecursive(body string, depth int,
	visit func(key, rawValue string) bool) {
	if depth > 8 {
		return
	}
	scanTopLevelJSONMembers(body, func(key, rawValue string) bool {
		if !visit(key, rawValue) {
			return false
		}
		trimmed := strings.TrimSpace(rawValue)
		if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') &&
			(containsFoldASCII(trimmed, "method") ||
				containsFoldASCII(trimmed, "action") ||
				strings.Contains(trimmed, `\u`)) {
			scanJSONMembersRecursive(trimmed, depth+1, visit)
		}
		return true
	})
}

// jsonOverrideValues returns the top-level
// _method/method_override member values of a JSON object
// body, duplicate keys included (a map decode would keep
// only the last and hide a disagreeing carrier). A
// non-string member is unknown, never ignored.
func jsonOverrideValues(body string) []string {
	// Textual top-level scan (Lane F perf): only top-level
	// member names matter, so nested values are skipped by
	// balanced scanning instead of token-decoding every
	// scalar in a large body on every plan entry that
	// re-checks it. On a malformed body this may report a
	// carrier a strict decoder would have stopped before
	// reaching — over-classing destructive / refusing on
	// disagreement, the fail-closed direction.
	var values []string
	scanTopLevelJSONMembers(body, func(key, rawValue string) bool {
		if !isOverrideKey(key) {
			return true
		}
		switch {
		case rawValue == "null":
			values = append(values, "") // JSON null names no verb
		case len(rawValue) > 0 && rawValue[0] == '"':
			var value string
			if err := json.Unmarshal([]byte(rawValue), &value); err == nil {
				values = append(values, value)
			} else {
				values = append(values, unknownOverrideVerb)
			}
		default:
			values = append(values, unknownOverrideVerb)
		}
		return true
	})
	return values
}

// scanTopLevelJSONMembers visits each top-level member of
// a JSON object body with its decoded key and raw value
// text, in document order (duplicates included), until
// visit returns false. It is a scanner, not a validator:
// callers that need validity check json.Valid first
// (addBodyOverride does), and the safety caller treats
// any carrier it finds as real (see jsonOverrideValues).
func scanTopLevelJSONMembers(body string, visit func(key, rawValue string) bool) {
	i := strings.IndexByte(body, '{')
	if i < 0 {
		return
	}
	i++
	for i < len(body) {
		switch body[i] {
		case ' ', '\t', '\n', '\r', ',':
			i++
		case '}':
			return
		case '"':
			end := scanJSONString(body, i)
			if end < 0 {
				return
			}
			if !isJSONKey(body, end) {
				i = end
				continue
			}
			var key string
			if err := json.Unmarshal([]byte(body[i:end]), &key); err != nil {
				return
			}
			colon := strings.IndexByte(body[end:], ':')
			if colon < 0 {
				return
			}
			valueStart := end + colon + 1
			for valueStart < len(body) &&
				(body[valueStart] == ' ' || body[valueStart] == '\t' ||
					body[valueStart] == '\n' || body[valueStart] == '\r') {
				valueStart++
			}
			valueEnd := scanJSONValueEnd(body, valueStart)
			if valueEnd < 0 {
				return
			}
			if !visit(key, body[valueStart:valueEnd]) {
				return
			}
			i = valueEnd
		default:
			i++
		}
	}
}

// scanJSONValueEnd returns the index just past the JSON
// value starting at start, or -1 if it is unterminated.
// Containers are skipped balanced and string-aware.
func scanJSONValueEnd(body string, start int) int {
	if start >= len(body) {
		return -1
	}
	switch body[start] {
	case '"':
		return scanJSONString(body, start)
	case '{', '[':
		depth := 0
		for i := start; i < len(body); i++ {
			switch body[i] {
			case '"':
				end := scanJSONString(body, i)
				if end < 0 {
					return -1
				}
				i = end - 1
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return i + 1
				}
			}
		}
		return -1
	default:
		i := start
		for i < len(body) {
			switch body[i] {
			case ',', '}', ']', ' ', '\t', '\n', '\r':
				return i
			}
			i++
		}
		return i
	}
}

// isOverrideKey reports whether a JSON member or
// query/form pair name is a method-override carrier
// spelling. Lane N adds the spellings planlint already
// treats as tunnels — a bare "method", bracketed
// "_method[]" (PHP/Rails array params) and the override
// header names riding as parameters — each of which
// previously classified a GET tunnelling DELETE as safe.
func isOverrideKey(key string) bool {
	key = strings.TrimSpace(key)
	// Bracketed spellings (_method[], _method[verb])
	// name the same carrier (lane D).
	if i := strings.IndexByte(key, '['); i >= 0 {
		key = key[:i]
	}
	// Review 2026-12-26: http_method_override and the
	// underscore spellings of the header carriers
	// (x_http_method_override) tunnel the same verb;
	// fold separators before judging. Lane H
	// 2026-12-30: dot spellings fold too, and every
	// carrier name recognised as a header
	// (overrideCarrierNames) counts as a parameter
	// key as well — x-method=DELETE slipped while
	// the X-Method header was caught.
	key = strings.NewReplacer("_", "-", ".", "-").
		Replace(strings.ToLower(key))
	switch key {
	case "-method", "method-override", "method",
		"http-method-override",
		"x-http-method-override", "x-method-override",
		"x-http-method", "x-original-http-method",
		"x-original-method", "x-method",
		"x-override-method", "override-method",
		"http-method", "x-forwarded-method":
		return true
	}
	return false
}

// skipJSONRest consumes the remainder of a JSON container
// whose opening delimiter was just read from dec,
// validating as it goes without materialising the value.
func skipJSONRest(dec *json.Decoder, opening json.Delim) error {
	if opening != '{' && opening != '[' {
		return nil // a closing delimiter: nothing to skip
	}
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}
	return nil
}

// destructiveActionWords name state-changing custom
// actions as a whole word in a path segment or an
// action-carrier value (mirrors planlint, lane N adds
// erase/deactivate/disable/cancel/refund/void/suspend).
// Whole-word only: "deleted-items" stays clean.
var destructiveActionWords = map[string]bool{
	"delete": true, "remove": true, "destroy": true,
	"wipe": true, "purge": true, "transfer": true,
	"grant": true, "revoke": true, "reset": true,
	"share": true, "archive": true, "publish": true,
	"duplicate": true, "clone": true, "star": true,
	"pin": true, "approve": true, "reject": true,
	"restore": true, "undelete": true, "erase": true,
	"deactivate": true, "disable": true, "cancel": true,
	"refund": true, "void": true, "suspend": true,
	// Review 2026-12-26 (mirrors planlint).
	"promote": true, "demote": true, "impersonate": true,
	"elevate": true, "ban": true, "block": true,
	"lock": true, "unlock": true, "kill": true,
	"terminate": true, "truncate": true,
	"unpublish": true, "deprovision": true, "expire": true,
}

func hasDestructiveWord(s string) bool {
	for _, w := range fieldWords(s) {
		if destructiveActionWords[w] {
			return true
		}
	}
	return false
}

// actionCarrierName reports whether a parameter/member
// name carries a custom action (action=delete and kin,
// bracketed or underscore-prefixed spellings included).
func actionCarrierName(name string) bool {
	name = strings.TrimSpace(name)
	if i := strings.IndexByte(name, '['); i >= 0 {
		name = name[:i]
	}
	name = strings.TrimLeft(strings.ToLower(name), "_-")
	switch name {
	case "action", "operation", "op", "cmd", "command",
		"verb", "intent", "do", "task":
		return true
	}
	return false
}

func pairActionDestructive(pairs string) bool {
	for _, pair := range strings.FieldsFunc(pairs,
		func(r rune) bool { return r == '&' || r == ';' }) {
		name, value, _ := strings.Cut(pair, "=")
		name = decodePairLayers(name)
		value = decodePairLayers(value)
		if actionCarrierName(name) && hasDestructiveWord(value) {
			return true
		}
	}
	return false
}

func idLikeSeg(seg string) bool {
	if seg == "" {
		return false
	}
	digits := true
	for _, r := range seg {
		if r < '0' || r > '9' {
			digits = false
			break
		}
	}
	if digits {
		return true
	}
	if len(seg) < 16 {
		return false
	}
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			hasLetter = true
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return hasLetter && hasDigit
}

// urlDestructiveAction reports whether a URL (or a
// shape path) names a destructive custom action: an
// action carrier in the query, a matrix carrier, or a
// destructive segment in the action zone after the
// first object id (or the last segment when there is
// no id). A GET to /notes/42/delete deletes on plenty
// of stacks; labelling it safe/read was the lane N hole.
func urlDestructiveAction(raw string) bool {
	parts := splitURL(raw)
	if pairActionDestructive(parts.query) {
		return true
	}
	var segs []string
	for _, seg := range strings.Split(parts.path, "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		segs = append(segs, seg)
	}
	if len(segs) == 0 {
		return false
	}
	for _, seg := range segs {
		if _, matrix, hasMatrix := strings.Cut(seg, ";"); hasMatrix &&
			pairActionDestructive(matrix) {
			return true
		}
	}
	candidates := segs[len(segs)-1:]
	for i, seg := range segs {
		name, _, _ := strings.Cut(seg, ";")
		if decoded, err := url.PathUnescape(name); err == nil {
			name = decoded
		}
		if idLikeSeg(name) {
			if i+1 < len(segs) {
				candidates = segs[i+1:]
			} else {
				candidates = nil
			}
			break
		}
	}
	if len(segs) >= 2 {
		if words := fieldWords(segs[len(segs)-1]); len(words) == 1 {
			switch words[0] {
			case "confirm", "confirmation", "execute",
				"perform", "proceed", "apply":
				candidates = append([]string{segs[len(segs)-2]}, candidates...)
			}
		}
	}
	for _, seg := range candidates {
		name, _, _ := strings.Cut(seg, ";")
		for i := 0; i < 3; i++ {
			decoded, err := url.PathUnescape(name)
			if err != nil || decoded == name {
				break
			}
			name = decoded
		}
		for _, ext := range []string{".json", ".xml", ".html"} {
			if strings.HasSuffix(strings.ToLower(name), ext) {
				name = name[:len(name)-len(ext)]
				break
			}
		}
		if hasDestructiveWord(name) {
			return true
		}
	}
	return false
}

const actionCarrierAlt = `(?:_?action|op|operation|cmd|do|verb|task|event|command|intent)`

var (
	xmlActionElementRe = regexp.MustCompile(
		`(?is)<(?:[A-Za-z0-9_-]+:)?` + actionCarrierAlt +
			`(?:\s[^>]*)?>\s*([A-Za-z][A-Za-z0-9_-]*)\s*</(?:[A-Za-z0-9_-]+:)?` +
			actionCarrierAlt + `\s*>`)
	xmlActionAttrRe = regexp.MustCompile(
		`(?is)\b` + actionCarrierAlt +
			`\s*=\s*["']\s*([A-Za-z][A-Za-z0-9_-]*)\s*["']`)
	yamlActionRe = regexp.MustCompile(
		`(?im)(?:^|[{,][ \t]*)["']?` + actionCarrierAlt +
			`["']?[ \t]*:[ \t]*["']?([A-Za-z][A-Za-z0-9_-]*)`)
	multipartActionRe = regexp.MustCompile(
		`(?is)content-disposition:[^\r\n]*\bname\s*=\s*["']?` +
			actionCarrierAlt +
			`["']?[^\r\n]*(?:\r?\n[^\r\n]*)*?\r?\n\r?\n\s*([A-Za-z][A-Za-z0-9_-]*)`)
)

// bodyActionDestructive reports whether a body carries
// an action carrier naming a destructive action
// (form action=delete, JSON {"action":"delete"}). Lane D
// 2026-12-31: the XML element/attribute, YAML mapping
// (block and flow) and multipart part spellings of the
// same dispatch rode safe, though replay already judged
// them; dispatch is on the body's shape so the same
// words inside a JSON string or an XML note stay data.
func bodyActionDestructive(e PlanEntry) bool {
	body := strings.TrimSpace(strings.TrimPrefix(e.Body, "\ufeff"))
	if body == "" {
		return false
	}
	switch {
	case strings.HasPrefix(body, "{"):
		found := false
		scanJSONMembersRecursive(body, 0, func(key, rawValue string) bool {
			if actionCarrierName(key) && hasDestructiveWord(rawValue) {
				found = true
				return false
			}
			return true
		})
		if found || json.Valid([]byte(body)) {
			return found
		}
		// YAML flow mapping in JSON's braces.
		for _, m := range yamlActionRe.FindAllStringSubmatch(body, -1) {
			if hasDestructiveWord(m[1]) {
				return true
			}
		}
		return false
	case strings.HasPrefix(body, "<"):
		for _, re := range []*regexp.Regexp{
			xmlActionElementRe, xmlActionAttrRe,
		} {
			for _, m := range re.FindAllStringSubmatch(body, -1) {
				if hasDestructiveWord(m[1]) {
					return true
				}
			}
		}
		return false
	case strings.HasPrefix(body, "--") &&
		containsFoldASCII(body, "content-disposition"):
		for _, m := range multipartActionRe.FindAllStringSubmatch(body, -1) {
			if hasDestructiveWord(m[1]) {
				return true
			}
		}
		return false
	default:
		if pairActionDestructive(body) {
			return true
		}
		for _, m := range yamlActionRe.FindAllStringSubmatch(body, -1) {
			if hasDestructiveWord(m[1]) {
				return true
			}
		}
		return false
	}
}

// graphQLMutationCarrier reports whether the entry
// carries a GraphQL mutation operation in its body or
// URL query, whatever the carrier verb (review
// 2026-12-28): a QUERY/GET tunnelling
// mutation { deleteUser } was labelled safe/read.
// A GraphQL-shaped body that is not a strict query
// envelope, or a query= parameter whose document is
// not a plain query, fails closed as destructive.
func graphQLMutationCarrier(e PlanEntry) bool {
	body := strings.TrimSpace(strings.TrimPrefix(e.Body, "\ufeff"))
	if body != "" && readbody.IsGraphQLShaped(body) &&
		!readbody.IsGraphQLQueryBody(body) {
		return true
	}
	if i := strings.IndexByte(e.URL, '?'); i >= 0 {
		for _, pair := range strings.FieldsFunc(e.URL[i+1:], func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			name, value, ok := strings.Cut(pair, "=")
			if !ok {
				continue
			}
			if decoded, err := url.QueryUnescape(name); err == nil {
				name = decoded
			}
			if decoded, err := url.QueryUnescape(value); err == nil {
				value = decoded
			}
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "mutation":
				return true
			case "query":
				doc := strings.TrimSpace(value)
				// Strip leading comments/strings crudely:
				// an operation keyword mutation anywhere
				// as a word in the document head counts.
				head := doc
				if len(head) > 512 {
					head = head[:512]
				}
				for _, w := range fieldWords(head) {
					if w == "mutation" || w == "subscription" {
						return true
					}
				}
			}
		}
	}
	return false
}

// safetyForEntry classifies an entry by every verb that
// could act on replay: the carrier Method, the
// TargetMethod, and any embedded override payload. The
// entry is safe/read only when all of them are safe
// verbs; a write carrier tunnelling a safe target, or a
// safe carrier carrying _method=DELETE, is destructive,
// gated and write-judged (wave 9C). A destructive
// custom-action URL or action carrier is destructive
// too, whatever the verb (lane N).
func safetyForEntry(e PlanEntry) (class string, requiresAllowWrites bool, judge string) {
	return safetyForEmbedded(e, embeddedOverrideVerbs(e))
}

// safetyForEmbedded is safetyForEntry with the embedded
// verbs already computed, so ValidatePlanEntry does not
// scan the body twice (Lane F perf).
func safetyForEmbedded(e PlanEntry, embedded []string) (class string, requiresAllowWrites bool, judge string) {
	if !isSafeVerb(e.Method) ||
		(e.TargetMethod != "" && !isSafeVerb(e.TargetMethod)) {
		return SafetyDestructive, true, JudgeWrite
	}
	for _, verb := range embedded {
		if !isSafeVerb(verb) {
			return SafetyDestructive, true, JudgeWrite
		}
	}
	if urlDestructiveAction(e.URL) || bodyActionDestructive(e) ||
		graphQLMutationCarrier(e) {
		return SafetyDestructive, true, JudgeWrite
	}
	return SafetySafe, false, JudgeRead
}

// validHeaderValue reports whether v can ride in a header
// value without breaking framing or being silently
// rewritten in transit: non-empty, within the size bound,
// no leading/trailing whitespace (servers trim it, so the
// value judged would not be the value sent), and no
// control bytes other than horizontal tab. Bytes >= 0x80
// (obs-text / UTF-8) are allowed.
func validHeaderValue(v string) bool {
	if v == "" || len(v) > MaxPlanHeaderValueBytes {
		return false
	}
	if v[0] == ' ' || v[0] == '\t' ||
		v[len(v)-1] == ' ' || v[len(v)-1] == '\t' {
		return false
	}
	for i := 0; i < len(v); i++ {
		if (v[i] < 0x20 && v[i] != '\t') || v[i] == 0x7f {
			return false
		}
	}
	return true
}

// ValidatePlanEntry checks one plan entry against the
// header-injection and gating contract. It returns nil
// only when the entry is safe to hand to a replay engine:
//
//   - a token kind, canonical non-TRACE/CONNECT carrier
//     and target verbs, and an absolute http/https URL
//     with a concrete host, no embedded credentials and
//     no backslash/space/control bytes (planURLSafe);
//   - the safety class, allow-writes gate and oracle
//     judge exactly match every verb that could act —
//     carrier, target and any embedded method-override
//     payload (safetyForEntry) — so no entry can
//     understate a write as safe or route it to the read
//     oracle; override carriers that disagree with each
//     other or with TargetMethod, and TRACE/CONNECT
//     tunnels, are refused outright;
//   - headers within bounds, token names, no forbidden
//     framing/credential names under any case/underscore
//     spelling, no normalised duplicates (which servers
//     merge unpredictably), values passing
//     validHeaderValue, a Content-Type header agreeing
//     with the ContentType field, and rewrite headers
//     naming a path, never an absolute URL;
//   - metadata (carrier, fields, original method,
//     content type, description) free of control/bidi
//     bytes, so it cannot forge log lines downstream.
func ValidatePlanEntry(e PlanEntry) error {
	if !validMethodToken(e.Kind) {
		return fmt.Errorf("plan entry kind %q is not a token", e.Kind)
	}
	if !plannableVerb(e.Method) {
		return fmt.Errorf("plan entry method %q is not a plannable verb", e.Method)
	}
	if e.TargetMethod != "" && !plannableVerb(e.TargetMethod) {
		return fmt.Errorf("plan entry target method %q is not a plannable verb", e.TargetMethod)
	}
	if e.OriginalMethod != "" && !plannableVerb(e.OriginalMethod) {
		return fmt.Errorf("plan entry original method %q is not a plannable verb", e.OriginalMethod)
	}
	if !planURLSafe(e.URL) {
		return fmt.Errorf("plan entry URL is not a replayable http/https object URL")
	}
	if !metadataSafe(e.Carrier) || !metadataSafe(e.Description) {
		return fmt.Errorf("plan entry carrier or description contains a control or bidi byte")
	}
	if len(e.Fields) > MaxRound2IDFields {
		return fmt.Errorf("plan entry names %d fields, over the %d bound",
			len(e.Fields), MaxRound2IDFields)
	}
	for _, field := range e.Fields {
		if field == "" || !metadataSafe(field) {
			return fmt.Errorf("plan entry field name contains a control or bidi byte")
		}
	}
	if e.ContentType != "" &&
		(!validHeaderValue(e.ContentType) || !metadataSafe(e.ContentType)) {
		return fmt.Errorf("plan entry ContentType fails the injection guard")
	}
	embedded := embeddedOverrideVerbs(e)
	for _, verb := range embedded {
		if verb == "TRACE" || verb == "CONNECT" {
			return fmt.Errorf("plan entry tunnels %s, which is never plannable", verb)
		}
	}
	if len(embedded) > 1 {
		return fmt.Errorf("plan entry override carriers disagree on the tunnelled verb")
	}
	if e.TargetMethod != "" && len(embedded) == 1 &&
		embedded[0] != e.TargetMethod {
		return fmt.Errorf(
			"plan entry override carrier tunnels a verb other than its target %s",
			e.TargetMethod)
	}
	class, requires, judge := safetyForEmbedded(e, embedded)
	if e.SafetyClass != class || e.RequiresAllowWrites != requires ||
		e.OracleJudge != judge {
		// %q on the caller-supplied class/judge (Lane F):
		// unquoted, a newline in either would forge log
		// lines through this error, the exact hole
		// metadataSafe closes for the other fields.
		return fmt.Errorf(
			"plan entry safety %q/%t/%q understates or misjudges an effective verb of %s (want %s/%t/%s)",
			e.SafetyClass, e.RequiresAllowWrites, e.OracleJudge,
			e.Method, class, requires, judge)
	}
	if len(e.Headers) > MaxPlanHeaders {
		return fmt.Errorf("plan entry sets %d headers, over the %d bound",
			len(e.Headers), MaxPlanHeaders)
	}
	seen := map[string]bool{}
	for name, value := range e.Headers {
		if !validMethodToken(name) {
			return fmt.Errorf("plan entry header name %q is not a token", name)
		}
		normalised := normalizeHeaderName(name)
		if forbiddenPlanHeaders[normalised] {
			return fmt.Errorf("plan entry must never set %s", name)
		}
		if seen[normalised] {
			return fmt.Errorf("plan entry sets %s twice under different spellings", name)
		}
		seen[normalised] = true
		if !validHeaderValue(value) {
			return fmt.Errorf("plan entry header %s value fails the injection guard", name)
		}
		if normalised == "content-type" && value != e.ContentType {
			return fmt.Errorf("plan entry Content-Type header disagrees with its ContentType field")
		}
		if normalised == "x-original-url" || normalised == "x-rewrite-url" {
			if !strings.HasPrefix(value, "/") ||
				strings.HasPrefix(value, "//") ||
				strings.ContainsAny(value, " \\") {
				return fmt.Errorf("plan entry rewrite header %s must name a path, not a URL", name)
			}
		}
	}
	return nil
}

// GuardPlan filters a plan to the entries that pass
// ValidatePlanEntry, deduplicated by planKey, order
// preserved. Operators in this file already emit through
// it; it exists so a replay engine can re-check any plan
// (including a hand-built or deserialised one) before
// gating execution on it.
func GuardPlan(entries []PlanEntry) []PlanEntry {
	var out []PlanEntry
	seen := map[string]bool{}
	for _, e := range entries {
		if ValidatePlanEntry(e) != nil {
			continue
		}
		key := planKey(e)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	return out
}

// planCollector accumulates operator entries under a cap,
// dropping duplicates and anything ValidatePlanEntry
// rejects (fail closed: a dropped entry is never sent).
type planCollector struct {
	out  []PlanEntry
	seen map[string]bool
	cap  int
}

func newPlanCollector(cap int) *planCollector {
	return &planCollector{seen: map[string]bool{}, cap: cap}
}

// full reports whether the collector is at its cap, so
// operator loops can stop building (and validating)
// entries that add would only drop (Lane F perf: a body
// with thousands of ID occurrences otherwise built a
// full entry — body copy, safety scan, validation —
// per occurrence past the cap).
func (c *planCollector) full() bool { return len(c.out) >= c.cap }

func (c *planCollector) add(e PlanEntry) {
	if len(c.out) >= c.cap || ValidatePlanEntry(e) != nil {
		return
	}
	key := planKey(e)
	if c.seen[key] {
		return
	}
	c.seen[key] = true
	c.out = append(c.out, e)
}

// cleanNames folds control/bidi characters in every name,
// for descriptions (see cleanName).
func cleanNames(names []string) []string {
	out := make([]string, len(names))
	for i, name := range names {
		out[i] = cleanName(name)
	}
	return out
}

// operatorBase normalises the recorded method and checks
// the exchange is plannable at all: a canonical
// non-TRACE/CONNECT verb and a replayable http/https
// object URL (planURLSafe). Anything else fails closed
// with no plan, for every operator (wave 9C).
func operatorBase(ex models.Exchange) (original string, ok bool) {
	original = strings.ToUpper(strings.TrimSpace(ex.Method))
	if !plannableVerb(original) || !planURLSafe(ex.URL) {
		return "", false
	}
	return original, true
}

// recordedHeaderPresent reports whether the recording
// already carries header under any case/underscore
// spelling (normalizeHeaderName), so an operator never
// layers its own spelling over a recorded carrier some
// stack would merge with it (wave 9C).
func recordedHeaderPresent(ex models.Exchange, header string) bool {
	want := normalizeHeaderName(header)
	for _, h := range ex.RequestHeaders {
		if h.Present &&
			normalizeHeaderName(strings.TrimSpace(h.Name)) == want {
			return true
		}
	}
	return false
}

// operatorEntry builds an entry carrying the recorded
// body and content type, whose safety class, gate and
// judge follow every verb that could act: the recorded
// carrier, effective (the tunnel target, or the carrier
// itself), and any method-override payload embedded in
// the recorded URL or body (safetyForEntry, wave 9C).
// operatorBaselineOK reports whether the recorded
// Content-Type baseline is readable enough for an
// operator plan that carries (and interprets) the
// recorded body (Lane F): a present-but-duplicated,
// empty or unreadable type — under any spelling
// recordedContentType recognises — fails closed, as it
// already did for verb/content-type swaps (wave 15B),
// instead of the operators silently planning over the
// first spelling HeaderValue happened to return. With
// no recorded body the type is irrelevant and the plan
// proceeds, mirroring VerbSwapPlan.
func operatorBaselineOK(ex models.Exchange) bool {
	if ex.RequestBody == "" {
		return true
	}
	_, present, ok := recordedContentType(ex)
	return !present || ok
}

func operatorEntry(ex models.Exchange, original, kind, effective string) PlanEntry {
	// recordedContentType, not HeaderValue (Lane F): an
	// underscore-spelled Content_Type is the recorded
	// type and must be carried, not dropped to "".
	ct, present, ok := recordedContentType(ex)
	if !present || !ok {
		ct = ""
	}
	e := PlanEntry{
		Kind:           kind,
		OriginalMethod: original,
		Method:         original,
		URL:            ex.URL,
		Body:           ex.RequestBody,
		ContentType:    ct,
	}
	if effective != original {
		e.TargetMethod = effective
	}
	e.SafetyClass, e.RequiresAllowWrites, e.OracleJudge = safetyForEntry(e)
	return e
}

func copyHeaders(headers map[string]string) map[string]string {
	if headers == nil {
		return nil
	}
	out := make(map[string]string, len(headers))
	for name, value := range headers {
		out[name] = value
	}
	return out
}

// replaceHits applies each hit's own replacement; hits
// must be in document order and non-overlapping.
func replaceHits(s string, hits []hit) string {
	var b strings.Builder
	last := 0
	for _, h := range hits {
		b.WriteString(s[last:h.start])
		b.WriteString(h.replacement)
		last = h.end
	}
	b.WriteString(s[last:])
	return b.String()
}

// --- ID-swap variants ----------------------------------------------

// IDSwapVariantPlan returns the ID-swap variants of ex
// beyond round 1's one-location-at-a-time Mutate, in
// order: all-locations swap, duplicate-parameter appends
// (query, then form), JSON type flips, percent-encoded
// path replacements (single, then double encoding), and
// case-flipped replacements. Every entry's safety class
// follows the recorded method and any override payload
// embedded in the recorded URL/body (wave 9C). Capped
// at MaxMutations,
// deduplicated, and guarded (see ValidatePlanEntry). It
// returns nil when either ID is empty, the IDs are equal,
// or the exchange is not plannable.
func IDSwapVariantPlan(ex models.Exchange, ownerID, otherID string) []PlanEntry {
	original, ok := operatorBase(ex)
	if !ok || ownerID == "" || otherID == "" || ownerID == otherID ||
		!operatorBaselineOK(ex) {
		return nil
	}
	c := newPlanCollector(MaxMutations)
	c.addAllLocations(ex, original, ownerID, otherID)
	c.addDuplicates(ex, original, ownerID, otherID)
	c.addTypeFlips(ex, original, ownerID, otherID)
	c.addEncoded(ex, original, ownerID, otherID)
	c.addCaseFlipped(ex, original, ownerID, otherID)
	return c.out
}

// changedHits counts hits whose replacement differs
// byte-wise from the matched spelling. A hit is not
// automatically a change: an encoded spelling of the
// owner ID can already equal the escaped spelling of
// the other ID (the SwapIDs changed-flag case), and
// counting it would emit a variant identical to the
// recorded request, or claim locations it never moved.
func changedHits(s string, hits []hit) int {
	n := 0
	for _, h := range hits {
		if h.replacement != s[h.start:h.end] {
			n++
		}
	}
	return n
}

// addAllLocations swaps the owner ID at every location at
// once (path, query, JSON/form body, common ID headers).
// Emitted only when at least two locations actually
// change: with one, it would duplicate Mutate, and with
// none it would replay the recorded request unchanged.
// It catches stacks that authorise one reference and
// bind another, where every single-location swap is
// rejected for the reference left behind.
func (c *planCollector) addAllLocations(ex models.Exchange, original, ownerID, otherID string) {
	parts := splitURL(ex.URL)
	locations := 0

	path := parts.path
	if hits := pathHits(path, ownerID); len(hits) > 0 {
		for i := range hits {
			hits[i].replacement = url.PathEscape(otherID)
		}
		locations += changedHits(path, hits)
		path = replaceHits(path, hits)
	}
	query := parts.query
	if hits := pairHits(query, ownerID, false); len(hits) > 0 {
		for i := range hits {
			hits[i].replacement = url.QueryEscape(otherID)
		}
		locations += changedHits(query, hits)
		query = replaceHits(query, hits)
	}
	body := ex.RequestBody
	if hits := bodySwapHits(ex, ownerID, otherID); len(hits) > 0 {
		locations += changedHits(body, hits)
		body = replaceHits(body, hits)
	}
	var headers map[string]string
	if validHeaderValue(otherID) {
		seenHeader := map[string]bool{}
		for _, h := range ex.RequestHeaders {
			name := strings.TrimSpace(h.Name)
			lower := normalizeHeaderName(name)
			if !h.Present || h.Value == "" ||
				!commonIDHeaders[lower] || seenHeader[lower] {
				// A second recording of the same header
				// under another case is skipped, not merged:
				// servers resolve case-duplicates
				// unpredictably, and the guard would drop
				// the whole entry.
				continue
			}
			hits := findOccurrences(h.Value, []string{ownerID})
			if len(hits) == 0 {
				continue
			}
			seenHeader[lower] = true
			for i := range hits {
				hits[i].replacement = otherID
			}
			if changed := changedHits(h.Value, hits); changed > 0 {
				if headers == nil {
					headers = map[string]string{}
				}
				headers[name] = replaceHits(h.Value, hits)
				locations += changed
			}
		}
	}
	if locations < 2 {
		return
	}
	e := operatorEntry(ex, original, KindIDSwapAll, original)
	parts.path, parts.query = path, query
	e.URL = parts.String()
	e.Body = body
	e.Headers = headers
	e.Carrier = "all"
	e.Description = fmt.Sprintf(
		"swap owner ID at all %d locations simultaneously (%s, %s oracle)",
		locations, e.SafetyClass, e.OracleJudge)
	c.add(e)
}

// bodySwapHits returns the body hits Mutate would swap
// (JSON string/number and same-type global IDs, or form
// values), replacements filled in, in document order.
// Type-confusion global IDs are never included.
func bodySwapHits(ex models.Exchange, ownerID, otherID string) []hit {
	// Linear merge + sort.Slice (Lane F): the old
	// overlapsAny-per-hit scan and insertion sort were
	// both quadratic in hit count.
	globalHits, claimed := globalIDHits(ex.RequestBody, ownerID, otherID, false)
	hits := appendNonOverlapping(globalHits,
		dropOverlapping(jsonHits(ex.RequestBody, ownerID, otherID), claimed))
	if len(hits) > 0 {
		sort.Slice(hits, func(i, j int) bool {
			return hits[i].start < hits[j].start
		})
		return hits
	}
	if formAllowed(ex) {
		hits = pairHits(ex.RequestBody, ownerID, true)
		for i := range hits {
			hits[i].replacement = url.QueryEscape(otherID)
		}
	}
	return hits
}

// addDuplicates appends name=otherID after the recorded
// parameters for each query/form parameter carrying the
// owner ID, leaving the owner value in place. Stacks
// disagree on first-vs-last binding, and a control that
// authorises the first value while the handler binds the
// last is a classic BOLA shape. A parameter already
// carrying otherID is skipped: appending it again would
// test nothing new.
func (c *planCollector) addDuplicates(ex models.Exchange, original, ownerID, otherID string) {
	parts := splitURL(ex.URL)
	for _, name := range distinctHitNames(pairHits(parts.query, ownerID, false)) {
		if c.full() {
			return
		}
		if paramCarriesValue(parts.query, name, otherID) {
			continue
		}
		e := operatorEntry(ex, original, KindIDSwapDuplicate, original)
		e.URL = parts.withQuery(parts.query + "&" +
			url.QueryEscape(name) + "=" + url.QueryEscape(otherID))
		e.Carrier = "query"
		e.Fields = []string{cleanName(name)}
		e.Description = fmt.Sprintf(
			"append duplicate query parameter %q carrying the other ID (%s, %s oracle)",
			cleanName(name), e.SafetyClass, e.OracleJudge)
		c.add(e)
	}
	if !formAllowed(ex) {
		return
	}
	for _, name := range distinctHitNames(pairHits(ex.RequestBody, ownerID, true)) {
		if c.full() {
			return
		}
		if paramCarriesValue(ex.RequestBody, name, otherID) {
			continue
		}
		e := operatorEntry(ex, original, KindIDSwapDuplicate, original)
		e.Body = ex.RequestBody + "&" +
			url.QueryEscape(name) + "=" + url.QueryEscape(otherID)
		e.Carrier = "form"
		e.Fields = []string{cleanName(name)}
		e.Description = fmt.Sprintf(
			"append duplicate form field %q carrying the other ID (%s, %s oracle)",
			cleanName(name), e.SafetyClass, e.OracleJudge)
		c.add(e)
	}
}

// distinctHitNames returns hit parameter names in first
// appearance order.
func distinctHitNames(hits []hit) []string {
	var names []string
	seen := map[string]bool{}
	for _, h := range hits {
		if !seen[h.name] {
			seen[h.name] = true
			names = append(names, h.name)
		}
	}
	return names
}

// paramCarriesValue reports whether any key=value pair in
// pairs has the given (decoded) name and a value that
// decodes to value.
func paramCarriesValue(pairs, name, value string) bool {
	for _, pair := range strings.Split(pairs, "&") {
		key, raw, found := strings.Cut(pair, "=")
		if !found {
			continue
		}
		if decoded, err := url.QueryUnescape(key); err == nil {
			key = decoded
		}
		if key != name {
			continue
		}
		if decoded, err := url.QueryUnescape(raw); err == nil {
			raw = decoded
		}
		if raw == value {
			return true
		}
	}
	return false
}

// addTypeFlips swaps a whole-value JSON ID field across
// types: a numeric field becomes the other ID as a string
// (the only variant when otherID is not numeric, where
// Mutate must skip the field), and a string field holding
// exactly the owner ID becomes the other ID as a number
// when otherID is numeric. Binders that coerce one type
// and authorise the other are the target shape. Embedded
// occurrences ("user-42") are not whole values and are
// left to Mutate.
func (c *planCollector) addTypeFlips(ex models.Exchange, original, ownerID, otherID string) {
	body := ex.RequestBody
	credSpans := credentialJSONSpans(body)
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') ||
		!json.Valid([]byte(trimmed)) {
		return
	}
	for i := 0; i < len(body); {
		if c.full() {
			return
		}
		switch ch := body[i]; {
		case ch == '"':
			end := scanJSONString(body, i)
			if end < 0 {
				return
			}
			if !isJSONKey(body, end) && validJSONNumber(otherID) &&
				!inSpans(i+1, end-1, credSpans) {
				var value string
				if err := json.Unmarshal([]byte(body[i:end]), &value); err == nil &&
					value == ownerID {
					e := operatorEntry(ex, original, KindIDSwapTypeFlip, original)
					e.Body = replaceAt(body, i, end, otherID)
					e.Carrier = "json"
					e.Description = fmt.Sprintf(
						"swap owner ID in JSON string field as a number (type flip, %s, %s oracle)",
						e.SafetyClass, e.OracleJudge)
					c.add(e)
				}
			}
			i = end
		case ch == '-' || ('0' <= ch && ch <= '9'):
			end := scanJSONNumber(body, i)
			if end > i && numericEqual(body[i:end], ownerID) &&
				!inSpans(i, end, credSpans) {
				e := operatorEntry(ex, original, KindIDSwapTypeFlip, original)
				e.Body = replaceAt(body, i, end,
					`"`+jsonStringInner(otherID, false)+`"`)
				e.Carrier = "json"
				e.Description = fmt.Sprintf(
					"swap owner ID in JSON number field as a string (type flip, %s, %s oracle)",
					e.SafetyClass, e.OracleJudge)
				c.add(e)
			}
			if end > i {
				i = end
			} else {
				i++
			}
		default:
			i++
		}
	}
}

// fullPercentEncode percent-encodes every byte of s.
func fullPercentEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%%%02X", s[i])
	}
	return b.String()
}

// addEncoded replaces each path occurrence of the owner ID
// with the other ID fully percent-encoded, then again
// double-encoded. A layer that authorises the raw segment
// while the handler decodes (once, or twice) sees a
// different object than the one that was checked.
func (c *planCollector) addEncoded(ex models.Exchange, original, ownerID, otherID string) {
	parts := splitURL(ex.URL)
	hits := pathHits(parts.path, ownerID)
	if len(hits) == 0 {
		return
	}
	single := fullPercentEncode(otherID)
	variants := []struct{ name, replacement string }{
		{"percent-encoded", single},
		{"double percent-encoded", strings.ReplaceAll(single, "%", "%25")},
	}
	if single == url.PathEscape(otherID) {
		// Single encoding would not change the request
		// (every byte of otherID is one PathEscape
		// escapes, e.g. otherID "/"), but the double
		// encoding still would — Lane F: the old early
		// return dropped both variants.
		variants = variants[1:]
	}
	for _, variant := range variants {
		for _, h := range hits {
			if c.full() {
				return
			}
			e := operatorEntry(ex, original, KindIDSwapEncoded, original)
			e.URL = parts.withPath(replaceAt(parts.path, h.start, h.end, variant.replacement))
			e.Carrier = "path"
			e.Description = fmt.Sprintf(
				"swap owner ID in path segment %d with %s other ID (%s, %s oracle)",
				h.segment, variant.name, e.SafetyClass, e.OracleJudge)
			c.add(e)
		}
	}
}

// caseFlippedID swaps the case of every letter in id,
// reporting false when id has no letter to flip or carries
// characters outside the ID-shaped set [A-Za-z0-9._-]
// (UUIDs, hex and slug IDs flip; free-form values do not).
func caseFlippedID(id string) (string, bool) {
	flipped := []byte(id)
	hasLetter := false
	for i := 0; i < len(id); i++ {
		switch ch := id[i]; {
		case 'a' <= ch && ch <= 'z':
			flipped[i] = ch - 'a' + 'A'
			hasLetter = true
		case 'A' <= ch && ch <= 'Z':
			flipped[i] = ch - 'A' + 'a'
			hasLetter = true
		case '0' <= ch && ch <= '9' || ch == '.' || ch == '_' || ch == '-':
		default:
			return "", false
		}
	}
	if !hasLetter {
		return "", false
	}
	return string(flipped), true
}

// addCaseFlipped re-runs Mutate with the case-flipped
// spelling of otherID and rewraps each variant. It is
// skipped when the flipped spelling is the owner ID
// itself (the two IDs differing only by case), which
// would replay the owner's own object.
func (c *planCollector) addCaseFlipped(ex models.Exchange, original, ownerID, otherID string) {
	flipped, ok := caseFlippedID(otherID)
	if !ok || flipped == ownerID {
		return
	}
	for _, m := range Mutate(ex, ownerID, flipped) {
		e := operatorEntry(ex, original, KindIDSwapCase, original)
		e.URL = m.URL
		e.Body = m.Body
		e.Headers = copyHeaders(m.Headers)
		e.Carrier = m.Kind
		e.Description = fmt.Sprintf(
			"swap owner ID with case-flipped other ID in %s (%s, %s oracle)",
			m.Kind, e.SafetyClass, e.OracleJudge)
		c.add(e)
	}
}

// --- method override -----------------------------------------------

// overrideHeaderCarriers are the headers frameworks read
// a tunnelled verb from, most common first.
var overrideHeaderCarriers = []string{
	"X-HTTP-Method-Override", "X-Method-Override",
	"X-HTTP-Method", "X-Original-HTTP-Method",
}

// overrideParamCarriers are the parameter spellings
// frameworks read a tunnelled verb from.
var overrideParamCarriers = []string{"_method", "method_override"}

// overrideTargets are the mutating verbs worth tunnelling.
// TRACE/CONNECT are never proposed, and POST is the
// carrier frameworks already accept, not a tunnel target.
var overrideTargets = []string{"PUT", "PATCH", "DELETE"}

// MethodOverridePlan returns PUT/PATCH/DELETE tunnelled
// through the recorded carrier verb, carrier-major in
// order: override headers, query parameters, then (POST
// only) a body field — JSON object member or form field,
// matching the recorded body shape. Only GET, HEAD,
// OPTIONS and POST recordings are carriers; a recorded
// write verb already acts, and unknown verbs fail closed
// with nil. A carrier the recording already carries (the
// header present, the parameter in the query, the field
// in the body) is skipped rather than clobbered or
// duplicated into ambiguity. Every entry is destructive,
// RequiresAllowWrites and write-judged, whatever the
// carrier verb looks like.
func MethodOverridePlan(ex models.Exchange) []PlanEntry {
	original, ok := operatorBase(ex)
	if !ok || !operatorBaselineOK(ex) {
		return nil
	}
	switch original {
	case "GET", "HEAD", "OPTIONS", "POST":
	default:
		return nil
	}
	c := newPlanCollector(MaxRound2OperatorPlan)
	parts := splitURL(ex.URL)

	for _, carrier := range overrideHeaderCarriers {
		if recordedHeaderPresent(ex, carrier) {
			continue
		}
		for _, target := range overrideTargets {
			e := overrideEntry(ex, original, target, "header:"+carrier)
			e.Headers = map[string]string{carrier: target}
			c.add(e)
		}
	}
	for _, param := range overrideParamCarriers {
		if queryHasKey(parts.query, param) {
			continue
		}
		for _, target := range overrideTargets {
			e := overrideEntry(ex, original, target, "query:"+param)
			query := param + "=" + target
			if parts.query != "" {
				query = parts.query + "&" + query
			}
			e.URL = parts.withQuery(query)
			c.add(e)
		}
	}
	if original == "POST" {
		c.addBodyOverride(ex, original)
	}
	return c.out
}

// overrideEntry builds one tunnel entry: carrier verb in
// Method, tunnelled verb in TargetMethod, safety judged
// on the target.
func overrideEntry(ex models.Exchange, original, target, carrier string) PlanEntry {
	e := operatorEntry(ex, original, KindMethodOverride, target)
	e.TargetMethod = target
	e.Carrier = carrier
	e.Description = fmt.Sprintf(
		"method override tunnel %s -> %s via %s (%s, %s oracle)",
		original, target, carrier, e.SafetyClass, e.OracleJudge)
	return e
}

// queryHasKey reports whether the query already carries
// key (decoded, case-insensitive: a differently-cased
// spelling is still ambiguity a framework may resolve
// either way).
func queryHasKey(query, key string) bool {
	for _, pair := range strings.Split(query, "&") {
		name, _, _ := strings.Cut(pair, "=")
		// Every encoding layer a stack may fold (lane D
		// 2026-12-31): %255fmethod already carries the
		// carrier, so planning a second plain _method
		// beside it duplicates the ambiguity.
		name = decodePairLayers(name)
		if strings.EqualFold(name, key) {
			return true
		}
	}
	return false
}

// addBodyOverride adds the _method body-field carrier for
// a POST: a JSON object member when the body is a JSON
// object under a JSON (or missing) content type, else a
// form field when the body is form-shaped. Skipped when
// the body already carries an override field.
func (c *planCollector) addBodyOverride(ex models.Exchange, original string) {
	body := ex.RequestBody
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if strings.HasPrefix(trimmed, "{") && json.Valid([]byte(trimmed)) {
		if ct, present, ctOK := recordedContentType(ex); present &&
			(!ctOK || !isJSONMediaType(ct)) {
			return // recorded as non-JSON (or unreadable): do not invent the baseline
		}
		if jsonObjectHasKey(trimmed, overrideParamCarriers...) {
			return
		}
		brace := strings.IndexByte(body, '{')
		rest := body[brace+1:]
		comma := ","
		if strings.TrimSpace(rest) == "}" {
			comma = ""
		}
		for _, target := range overrideTargets {
			e := overrideEntry(ex, original, target, "json:_method")
			e.Body = body[:brace+1] + `"_method":"` + target + `"` + comma + rest
			if e.ContentType == "" {
				e.ContentType = "application/json"
			}
			e.Headers = map[string]string{"Content-Type": e.ContentType}
			c.add(e)
		}
		return
	}
	if !formAllowed(ex) {
		return
	}
	for _, param := range overrideParamCarriers {
		if queryHasKey(body, param) {
			return
		}
	}
	for _, target := range overrideTargets {
		e := overrideEntry(ex, original, target, "form:_method")
		e.Body = body + "&_method=" + target
		if e.ContentType == "" {
			e.ContentType = "application/x-www-form-urlencoded"
		}
		e.Headers = map[string]string{"Content-Type": e.ContentType}
		c.add(e)
	}
}

// jsonObjectHasKey reports whether the JSON object body
// has any of keys as a top-level member (case-insensitive).
func jsonObjectHasKey(body string, keys ...string) bool {
	found := false
	scanTopLevelJSONMembers(body, func(name, _ string) bool {
		for _, key := range keys {
			if strings.EqualFold(name, key) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// --- header probes -------------------------------------------------

// identityProbeHeaders are the client-supplied identity
// headers some stacks trust behind a proxy that is
// assumed to strip them. Injecting the other identity's
// ID tests whether that assumption holds.
var identityProbeHeaders = []string{
	"X-User-Id", "X-Account-Id", "X-Tenant-Id", "X-Org-Id",
}

// rewriteProbeHeaders are the headers some front ends
// route on while authorising the recorded path.
var rewriteProbeHeaders = []string{"X-Original-URL", "X-Rewrite-URL"}

// HeaderProbePlan returns identity-header injections
// carrying otherID and URL-rewrite headers naming the
// other identity's object, for headers the recording does
// not already carry (a recorded header is the baseline
// Mutate swaps; clobbering it would test a different
// thing). Safety follows the recorded method and any
// embedded override payload (wave 9C). It returns
// nil when otherID cannot ride in a header value under
// the injection guard (CRLF/control bytes, edge
// whitespace, oversized), the IDs are empty or equal, or
// the exchange is not plannable.
func HeaderProbePlan(ex models.Exchange, ownerID, otherID string) []PlanEntry {
	original, ok := operatorBase(ex)
	if !ok || ownerID == "" || otherID == "" || ownerID == otherID ||
		!validHeaderValue(otherID) || !operatorBaselineOK(ex) {
		return nil
	}
	c := newPlanCollector(MaxMutations)
	for _, header := range identityProbeHeaders {
		if recordedHeaderPresent(ex, header) {
			continue
		}
		e := operatorEntry(ex, original, KindHeaderIdentity, original)
		e.Headers = map[string]string{header: otherID}
		e.Carrier = "header:" + header
		e.Description = fmt.Sprintf(
			"inject %s header carrying the other ID (%s, %s oracle)",
			header, e.SafetyClass, e.OracleJudge)
		c.add(e)
	}
	if swapped, changed := SwapIDs(ex.URL, ownerID, otherID); changed {
		parts := splitURL(swapped)
		value := parts.path
		if value == "" {
			value = "/"
		}
		if parts.hasQuery {
			value += "?" + parts.query
		}
		for _, header := range rewriteProbeHeaders {
			if recordedHeaderPresent(ex, header) {
				continue
			}
			e := operatorEntry(ex, original, KindHeaderRewrite, original)
			e.Headers = map[string]string{header: value}
			e.Carrier = "header:" + header
			e.Description = fmt.Sprintf(
				"inject %s header naming the other object (%s, %s oracle)",
				header, e.SafetyClass, e.OracleJudge)
			c.add(e)
		}
	}
	return c.out
}

// Round2OperatorPlan is the full operator plan for ex:
// ID-swap variants, method-override tunnels and header
// probes, stable-partitioned safe entries first (the
// verb-swap plan's ordering discipline) and capped at
// MaxRound2OperatorPlan. The gating fields on each entry
// remain authoritative; order is a replay convenience,
// never a safety signal.
func Round2OperatorPlan(ex models.Exchange, ownerID, otherID string) []PlanEntry {
	var all []PlanEntry
	all = append(all, IDSwapVariantPlan(ex, ownerID, otherID)...)
	all = append(all, MethodOverridePlan(ex)...)
	all = append(all, HeaderProbePlan(ex, ownerID, otherID)...)
	all = GuardPlan(all)
	out := make([]PlanEntry, 0, len(all))
	for _, e := range all {
		if e.SafetyClass == SafetySafe {
			out = append(out, e)
		}
	}
	for _, e := range all {
		if e.SafetyClass != SafetySafe {
			out = append(out, e)
		}
	}
	if len(out) > MaxRound2OperatorPlan {
		out = out[:MaxRound2OperatorPlan]
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
