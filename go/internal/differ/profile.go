package differ

// Content-type normalisation profiles (Week 5 preparation,
// 2026-12-22; audit in docs/week5-fp-audit.md).
//
// NormalizeBody/Diff guess JSON-or-text and deliberately keep
// per-request IDs (request_id is ID-shaped), ad slots,
// tracking parameters, relative times and HTML/XML/form
// structure as differences. That is the safe default for a
// diff that may be weighed as evidence, and it is unchanged.
//
// The profiles here are the opt-in false-positive-killer
// layer PLAN Week 5 asks for ("dynamic content normalisation
// (timestamps, CSRF tokens, ads) before diffing"): a caller
// that knows the response Content-Type can additionally mask
// the classes that legitimately rotate between two fetches of
// the same object in that format —
//
//   - JSON: request/trace/correlation IDs, server timing
//     fields (server_time, duration_ms, …), ad-slot containers
//     (ad, advertisement, sponsored_content, …), tracking
//     parameters (utm_*, gclid, fbclid, …), A/B-test variant /
//     feature-flag bucket assignments and server/pod hostname
//     fields, on top of every mask NormalizeBody already
//     applies;
//   - HTML: ad-slot elements and ad-network URLs, data-ad-*
//     attributes, request-ID assignments, asset cache-busters,
//     relative times ("2 minutes ago") and keyword-bound
//     durations ("generated in 0.123 seconds"), plus tag/attr
//     name case, attribute order, entity-spelling variants and
//     text-node whitespace (never inside pre/textarea/script);
//   - XML: leaf elements and attributes named for request IDs,
//     CSRF/nonce, timestamps, timings and ad slots, the XML
//     declaration, and inter-tag whitespace (UUID/hex object
//     IDs in element text are NOT shape-masked here);
//   - form (application/x-www-form-urlencoded): pair order,
//     CSRF/session/secret, request-ID, tracking, ad and timing
//     fields, and the legacy ';' separator before a key=value
//     field, with every other value preserved exactly;
//   - text: NormalizeBody's text masks plus relative times,
//     keyword-bound durations, request-ID assignments and
//     cache-buster parameters.
//
// Discipline, same as the rest of this package: masking erases
// a rotating value, never a state — an absent ad/request-id
// field never equals a present one, and null/bool/empty values
// are preserved. A canary marker is never masked away, even
// inside an ad container. Object identifiers, private fields
// and recommendation/personalisation content are never masked
// by a profile: recommendations can themselves be the private
// data, so their rotation stays a reported difference.
//
// A profile equality is triage evidence only. It is NOT
// identical-private-body proof and must not be fed to a proof
// path as one: soft200's narrower volatile list (which refuses
// to mask created_at, view_count and access/session tokens)
// remains the proof-grade normaliser, unchanged by this file.

import (
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sessionvalues"
)

// Profile selects a content-type normalisation profile.
// ProfileAuto is exactly the legacy NormalizeBody/Diff
// behaviour (JSON guessed from the body, text otherwise).
type Profile string

const (
	ProfileAuto Profile = "auto"
	ProfileJSON Profile = "json"
	ProfileHTML Profile = "html"
	ProfileXML  Profile = "xml"
	ProfileForm Profile = "form"
	ProfileText Profile = "text"
)

// Additional placeholders substituted by the profiles. The
// class is kept in the placeholder, as with the base masks.
const (
	MaskRequestID = "<request-id>"
	MaskAd        = "<ad>"
	MaskTracking  = "<tracking>"
	MaskElapsed   = "<elapsed>"
)

// ProfileForContentType maps a Content-Type header value to a
// profile. Parameters (charset, boundary, …) are ignored and
// structured-syntax suffixes are honoured (application/vnd.x+json
// is JSON, application/atom+xml is XML). An empty or unrecognised
// type is ProfileAuto, never a guess at a stricter profile.
func ProfileForContentType(contentType string) Profile {
	essence := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(essence, ';'); i >= 0 {
		essence = strings.TrimSpace(essence[:i])
	}
	switch {
	case essence == "":
		return ProfileAuto
	case essence == "application/json" || strings.HasSuffix(essence, "+json"):
		return ProfileJSON
	case essence == "text/html" || essence == "application/xhtml+xml":
		return ProfileHTML
	case essence == "application/xml" || essence == "text/xml" ||
		strings.HasSuffix(essence, "+xml"):
		return ProfileXML
	case essence == "application/x-www-form-urlencoded":
		return ProfileForm
	case strings.HasPrefix(essence, "text/"):
		return ProfileText
	default:
		return ProfileAuto
	}
}

// NormalizeBodyAs normalises one body under a profile and
// renders it deterministically, like NormalizeBody. Two bodies
// that differ only in profile-masked content render identically.
func NormalizeBodyAs(profile Profile, body string) string {
	body = strings.TrimPrefix(body, "\ufeff")
	switch profile {
	case ProfileJSON:
		if _, rendered, ok := normalizeJSONProfile(body); ok {
			return rendered
		}
		return normalizeTextProfile(body)
	case ProfileHTML:
		return normalizeHTMLProfile(body)
	case ProfileXML:
		return normalizeXMLProfile(body)
	case ProfileForm:
		return normalizeFormProfile(body)
	case ProfileText:
		return normalizeTextProfile(body)
	default: // ProfileAuto and anything unrecognised
		return NormalizeBody(body)
	}
}

// NormalizeBodyForContentType is NormalizeBodyAs with the
// profile taken from a Content-Type header value.
func NormalizeBodyForContentType(contentType, body string) string {
	return NormalizeBodyAs(ProfileForContentType(contentType), body)
}

// DiffAs compares two bodies under a profile. The JSON profile
// reports structural differences with paths, like Diff; other
// profiles report one root difference when the normalised
// renderings differ. ProfileAuto — and any unrecognised
// profile, which falls back to it — is exactly Diff,
// structural paths included (fuzz wave 2, 2026-12-22: the
// root-difference fallthrough below silently dropped Diff's
// paths for auto/unknown, contradicting this contract).
func DiffAs(profile Profile, a, b string) Result {
	switch profile {
	case ProfileJSON, ProfileHTML, ProfileXML, ProfileForm, ProfileText:
		// recognised profile: normalise below
	default: // ProfileAuto and anything unrecognised
		return Diff(a, b)
	}
	if profile == ProfileJSON {
		treeA, renderedA, okA := normalizeJSONProfile(strings.TrimPrefix(a, "\ufeff"))
		treeB, renderedB, okB := normalizeJSONProfile(strings.TrimPrefix(b, "\ufeff"))
		if okA && okB {
			if renderedA == renderedB {
				return Result{Equal: true}
			}
			var diffs []Difference
			diffValue("$", treeA, treeB, &diffs)
			if len(diffs) == 0 {
				diffs = append(diffs, Difference{
					Path: "$", Kind: "changed",
					A: truncate(renderedA), B: truncate(renderedB),
				})
			}
			return Result{Differences: diffs}
		}
	}
	na := NormalizeBodyAs(profile, a)
	nb := NormalizeBodyAs(profile, b)
	if na == nb {
		return Result{Equal: true}
	}
	return Result{Differences: []Difference{{
		Path: "$", Kind: "changed",
		A: truncate(na), B: truncate(nb),
	}}}
}

// DiffForContentType is DiffAs with the profile taken from a
// Content-Type header value (one type for both bodies: a
// content-type change between fetches is itself a difference
// the caller should surface, not normalise away).
func DiffForContentType(contentType, a, b string) Result {
	return DiffAs(ProfileForContentType(contentType), a, b)
}

// --- shared field classification ---------------------------------

// profileMaskForKey returns the placeholder for a field name
// the profiles mask beyond the base normaliser, or "" when the
// field is content. Classification reuses snakeKey, so spelling
// variants (requestId, request-id, REQUEST_ID) classify alike.
// Session/secret/volatile names are left to the base masks and
// return "" here, except in the form profile, which has no base
// pass and checks those itself.
func profileMaskForKey(key string) string {
	snake := snakeKey(key)
	compact := compactKey(snake)
	switch {
	case isRequestIDKey(snake, compact):
		return MaskRequestID
	case isAdKey(compact):
		return MaskAd
	case isTrackingKey(snake, compact):
		return MaskTracking
	case isTimingKey(snake, compact):
		return MaskElapsed
	}
	return ""
}

// isRequestIDKey: per-request tracing identifiers only. A bare
// *_id stays an object identifier (signal); session_id is a
// credential the base normaliser already masks as a secret.
func isRequestIDKey(snake, compact string) bool {
	switch compact {
	case "requestid", "xrequestid", "traceid", "spanid",
		"correlationid", "requestguid", "traceparent",
		"tracestate", "b3", "xb3traceid", "xb3spanid":
		return true
	}
	for _, suffix := range []string{
		"_request_id", "_trace_id", "_span_id", "_correlation_id",
	} {
		if strings.HasSuffix(snake, suffix) {
			return true
		}
	}
	return false
}

// isAdKey: ad-slot containers/fields. "sponsored" or "promoted"
// alone are not masked (they are usually boolean flags — state,
// not a rotating creative); the *_content forms carry the slot.
func isAdKey(compact string) bool {
	switch compact {
	case "ad", "ads", "advert", "adverts", "advertisement",
		"advertisements", "adslot", "adunit", "adcreative",
		"sponsoredcontent", "promotedcontent", "adcontent":
		return true
	}
	return false
}

// isTrackingKey: campaign/click identifiers that rotate per
// visit and say nothing about the object.
func isTrackingKey(snake, compact string) bool {
	if strings.HasPrefix(snake, "utm_") {
		return true
	}
	switch compact {
	case "gclid", "dclid", "fbclid", "msclkid", "ttclid",
		"twclid", "igshid", "gad", "gadsource", "mccid",
		"mceid", "lifatid", "yclid":
		return true
	}
	return false
}

// isTimingKey: server timing measurements. Names that merely
// contain "time" (timeout, timezone, lifetime) are content.
func isTimingKey(snake, compact string) bool {
	switch compact {
	case "servertime", "responsetime", "requesttime",
		"processingtime", "elapsed", "elapsedms", "durationms",
		"latencyms", "tookms", "timetaken", "servedatms":
		return true
	}
	for _, suffix := range []string{
		"_duration_ms", "_elapsed_ms", "_latency_ms", "_took_ms",
	} {
		if strings.HasSuffix(snake, suffix) {
			return true
		}
	}
	return false
}

// containsCanaryValue reports whether any string in a parsed
// subtree carries a canary marker. An ad/tracking container
// carrying one is proof material and is recursed into, never
// replaced wholesale.
func containsCanaryValue(value any, depth int) bool {
	if depth > maxNormalizeDepth {
		return false
	}
	switch v := value.(type) {
	case string:
		return canaryRe.MatchString(v)
	case *jsonx.Object:
		if v == nil {
			return false
		}
		for _, key := range v.Keys {
			if canaryRe.MatchString(key) ||
				containsCanaryValue(v.Values[key], depth+1) {
				return true
			}
		}
	case map[string]any:
		for key, child := range v {
			if canaryRe.MatchString(key) ||
				containsCanaryValue(child, depth+1) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if containsCanaryValue(item, depth+1) {
				return true
			}
		}
	}
	return false
}

// --- JSON profile -------------------------------------------------

// normalizeJSONProfile parses, profile-masks, then runs the
// base normaliser. ok=false when the body is not JSON.
func normalizeJSONProfile(body string) (any, string, bool) {
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		return nil, "", false
	}
	tree := NormalizeValue(profileMaskValue(parsed, 0, ""))
	canonical, err := jsonx.Canonical(tree)
	if err != nil {
		return nil, "", false
	}
	return tree, string(canonical), true
}

// profileMaskValue returns a copy of a parsed tree with
// profile-masked fields replaced by their placeholder. States
// (null, bool, empty/blank string) and canary-carrying values
// are preserved; the input tree is never mutated. parentKey
// is the enclosing field name, used only by the JSON residual
// classes (an assignment child of an experiment object, a
// name child of a pod object); array items inherit it.
func profileMaskValue(value any, depth int, parentKey string) any {
	if depth > maxNormalizeDepth {
		return value
	}
	switch v := value.(type) {
	case *jsonx.Object:
		if v == nil {
			return value
		}
		out := &jsonx.Object{Values: make(map[string]any, len(v.Keys))}
		for _, key := range v.Keys {
			out.Keys = append(out.Keys, key)
			out.Values[key] = profileMaskField(key, v.Values[key], depth, parentKey)
		}
		return out
	case map[string]any:
		if v == nil {
			return value
		}
		out := make(map[string]any, len(v))
		for key, child := range v {
			out[key] = profileMaskField(key, child, depth, parentKey)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = profileMaskValue(item, depth+1, parentKey)
		}
		return out
	default:
		return value
	}
}

func profileMaskField(key string, child any, depth int, parentKey string) any {
	placeholder := jsonProfileMaskForKey(key, parentKey)
	if placeholder == "" {
		return profileMaskValue(child, depth+1, key)
	}
	switch c := child.(type) {
	case nil, bool:
		return child // state, not a rotating value
	case string:
		if strings.TrimSpace(c) == "" {
			return child
		}
		return maskedScalar(c, placeholder)
	default:
		if containsCanaryValue(child, depth+1) {
			return profileMaskValue(child, depth+1, key)
		}
		if placeholder == MaskExperiment || placeholder == MaskHost {
			switch child.(type) {
			case *jsonx.Object, map[string]any, []any:
				// Residual classes mask scalar assignment/
				// hostname values only. A container under
				// such a key can carry private nested data,
				// so it is recursed into, never collapsed
				// wholesale like an ad slot.
				return profileMaskValue(child, depth+1, key)
			}
		}
		// Numbers and containers (an ad slot is usually an
		// object/array) collapse to the placeholder; presence
		// is kept, so absent vs present still differs.
		return placeholder
	}
}

// --- text-shaped profiles (text / HTML / XML) ---------------------

var (
	// "2 minutes ago", "just now" — both render as MaskElapsed,
	// so a fetch straddling the boundary still compares equal.
	relativeTimeRe = regexp.MustCompile(
		`(?i)\b(?:\d+\s*(?:seconds?|minutes?|hours?|days?|weeks?|months?|years?)\s+ago|just\s+now)\b`)
	// Keyword-bound durations only: a bare "500ms" can be a
	// timeout configuration, which is content.
	durationRe = regexp.MustCompile(
		`(?i)\b(generated|rendered|completed|processed|took|elapsed|duration|response\s+time|server\s+time)(\s*(?:in|of|:|=)?\s*)\d+(?:\.\d+)?\s*(?:ms|milliseconds?|s|secs?|seconds?)\b`)
	// request_id=…, "trace-id": "…", x-request-id: … in prose,
	// headers-as-text and data attributes.
	requestIDAssignRe = regexp.MustCompile(
		`(?i)(["']?(?:x-)?(?:request|trace|span|correlation)[_-]?id["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&}\]<"']+)`)
	traceparentRe = regexp.MustCompile(
		`(?i)(["']?traceparent["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&}\]<"']+)`)
	// Cache-buster query parameters anywhere in a URL-ish run.
	cacheBustRe = regexp.MustCompile(
		`(?i)([?&](?:cb|cachebuster|cache_buster|cache-buster|rnd|random|timestamp|ts|_)=)[^&\s"'<>#]*`)
)

// maskDynamicText applies the profile text masks shared by the
// text and HTML profiles. Canary markers are preserved.
func maskDynamicText(s string) string {
	return mapCanarySegments(s, func(segment string) string {
		out := requestIDAssignRe.ReplaceAllString(segment, "${1}"+MaskRequestID)
		out = traceparentRe.ReplaceAllString(out, "${1}"+MaskRequestID)
		out = relativeTimeRe.ReplaceAllString(out, MaskElapsed)
		out = durationRe.ReplaceAllString(out, "${1}${2}"+MaskElapsed)
		out = cacheBustRe.ReplaceAllString(out, "${1}"+MaskVolatile)
		return out
	})
}

func normalizeTextProfile(body string) string {
	return maskDynamicText(normalizeText(body))
}

// --- HTML profile -------------------------------------------------

var (
	// Ad-slot elements identified by class/id markers. The
	// non-greedy body match cannot span nested elements of the
	// same tag; a residual tail then stays a reported
	// difference (the safe direction), never a false equality.
	// RE2 has no backreferences: the closing tag is captured
	// and checked against the opening tag in replaceAdElements.
	adElementRe = regexp.MustCompile(
		`(?is)<(div|aside|section|ins|span|li)([^>]*\b(?:class|id)\s*=\s*["'][^"']*(?:ad-slot|adslot|ad_slot|advert|adsbygoogle|sponsored-content|promoted-content)[^"']*["'][^>]*)>.*?</\s*(div|aside|section|ins|span|li)\s*>`)
	// URLs to known ad/analytics networks in src/href/action.
	adURLRe = regexp.MustCompile(
		`(?i)(\b(?:src|href|action)\s*=\s*["'])[^"']*(?:doubleclick\.net|googlesyndication\.com|googleadservices\.com|amazon-adsystem\.com|criteo\.|taboola\.com|outbrain\.com|adnxs\.com|adsrvr\.org|scorecardresearch\.com|googletagmanager\.com|google-analytics\.com)[^"']*(["'])`)
	// data-ad-* attribute values (client/slot/format ids).
	dataAdAttrRe = regexp.MustCompile(
		`(?i)(\bdata-ad-[a-z0-9-]+\s*=\s*["'])[^"']*(["'])`)
	// Asset URL with a version query: /app.js?v=123. The version
	// parameter is masked only on asset paths; ?v= on a page or
	// API URL can name content and stays.
	assetVersionRe = regexp.MustCompile(
		`(?i)(\b(?:src|href)\s*=\s*["'][^"']*\.(?:js|css|png|jpe?g|gif|svg|webp|ico|woff2?)(?:\?[^"']*?)?[?&](?:v|ver|version)=)[^&"']*`)
	interTagSpaceRe = regexp.MustCompile(`>\s+<`)
)

// replaceAdElements masks the content of ad-slot elements,
// keeping the opening tag (with its class/id) and presence.
func replaceAdElements(s string) string {
	return adElementRe.ReplaceAllStringFunc(s, func(match string) string {
		groups := adElementRe.FindStringSubmatch(match)
		if groups == nil || !strings.EqualFold(groups[1], groups[3]) {
			return match
		}
		return "<" + groups[1] + groups[2] + ">" + MaskAd +
			"</" + groups[1] + ">"
	})
}

func normalizeHTMLProfile(body string) string {
	out := mapCanarySegments(body, func(segment string) string {
		s := replaceAdElements(segment)
		s = adURLRe.ReplaceAllString(s, "${1}"+MaskAd+"${2}")
		s = dataAdAttrRe.ReplaceAllString(s, "${1}"+MaskAd+"${2}")
		s = assetVersionRe.ReplaceAllString(s, "${1}"+MaskVolatile)
		return s
	})
	out = maskDynamicText(normalizeText(out))
	out = sortHTMLAttrs(out)
	// Entity spellings and text-node whitespace (residual
	// 2026-12-23); this also drops whitespace-only nodes
	// between tags, the old inter-tag rule, while keeping
	// <pre>/<textarea>/<script> content uncollapsed.
	out = canonicalizeHTMLResidual(out)
	return strings.TrimSpace(out)
}

// sortHTMLAttrs lowercases tag/attribute names and sorts each
// tag's attributes by name (stable for duplicates), so attribute
// order and name case do not manufacture a difference. Attribute
// values and text content are untouched. A tag that does not
// parse cleanly (unclosed quote, stray '<') is left verbatim.
// Comments are passed through verbatim and scanning resumes
// after them: a masked placeholder inside a comment
// (<!-- request_id=<request-id> -->) contains a '<' that must
// not abort normalisation of the rest of the document.
func sortHTMLAttrs(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != '<' {
			out.WriteByte(s[i])
			i++
			continue
		}
		if strings.HasPrefix(s[i:], "<!--") {
			end := scanCommentEnd(s, i)
			if end < 0 {
				// Unterminated comment consumes the rest.
				out.WriteString(s[i:])
				break
			}
			out.WriteString(s[i:end])
			i = end
			continue
		}
		end := scanTagEnd(s, i)
		if end < 0 {
			out.WriteString(s[i:])
			break
		}
		out.WriteString(renderSortedTag(s[i : end+1]))
		i = end + 1
	}
	return out.String()
}

// scanCommentEnd returns the index just past the comment at
// s[start] ("<!--"), including the abrupt closings "<!-->" and
// "<!--->", or -1 when the comment is unterminated.
func scanCommentEnd(s string, start int) int {
	rest := s[start+4:]
	if strings.HasPrefix(rest, ">") {
		return start + 5
	}
	if strings.HasPrefix(rest, "->") {
		return start + 6
	}
	if closeAt := strings.Index(rest, "-->"); closeAt >= 0 {
		return start + 4 + closeAt + 3
	}
	return -1
}

// scanTagEnd returns the index of the '>' closing the tag at
// s[start] ('<'), honouring quoted attribute values, or -1.
func scanTagEnd(s string, start int) int {
	var quote byte
	for i := start + 1; i < len(s); i++ {
		switch {
		case quote != 0:
			if s[i] == quote {
				quote = 0
			}
		case s[i] == '"' || s[i] == '\'':
			quote = s[i]
		case s[i] == '>':
			return i
		case s[i] == '<':
			return -1 // not a tag after all
		}
	}
	return -1
}

type htmlAttr struct {
	name  string
	value string
	hasEq bool
}

// renderSortedTag re-renders one tag with sorted attributes, or
// returns it verbatim when it is not a plain start/end tag
// (comments, doctype, processing instructions, malformed).
func renderSortedTag(tag string) string {
	inner := tag[1 : len(tag)-1]
	if inner == "" || inner[0] == '!' || inner[0] == '?' {
		return tag
	}
	closing := false
	if inner[0] == '/' {
		closing = true
		inner = inner[1:]
	}
	selfClosing := false
	if trimmed := strings.TrimRight(inner, " \t\r\n"); strings.HasSuffix(trimmed, "/") {
		selfClosing = true
		inner = strings.TrimRight(trimmed[:len(trimmed)-1], " \t\r\n")
	}
	// Tag name.
	j := 0
	for j < len(inner) && !isHTMLSpace(inner[j]) && inner[j] != '/' {
		j++
	}
	name := strings.ToLower(inner[:j])
	if name == "" {
		return tag
	}
	rest := inner[j:]
	var attrs []htmlAttr
	for {
		rest = strings.TrimLeft(rest, " \t\r\n\f")
		if rest == "" {
			break
		}
		k := 0
		for k < len(rest) && !isHTMLSpace(rest[k]) && rest[k] != '=' && rest[k] != '/' {
			k++
		}
		if k == 0 {
			return tag // malformed attribute: leave verbatim
		}
		attr := htmlAttr{name: strings.ToLower(rest[:k])}
		rest = strings.TrimLeft(rest[k:], " \t\r\n\f")
		if strings.HasPrefix(rest, "=") {
			attr.hasEq = true
			rest = strings.TrimLeft(rest[1:], " \t\r\n\f")
			if rest == "" {
				return tag
			}
			if rest[0] == '"' || rest[0] == '\'' {
				quote := rest[0]
				closeAt := strings.IndexByte(rest[1:], quote)
				if closeAt < 0 {
					return tag
				}
				attr.value = rest[1 : 1+closeAt]
				rest = rest[1+closeAt+1:]
			} else {
				m := 0
				for m < len(rest) && !isHTMLSpace(rest[m]) {
					m++
				}
				attr.value = rest[:m]
				rest = rest[m:]
			}
		}
		attrs = append(attrs, attr)
	}
	sort.SliceStable(attrs, func(a, b int) bool {
		return attrs[a].name < attrs[b].name
	})
	var out strings.Builder
	out.WriteByte('<')
	if closing {
		out.WriteByte('/')
	}
	out.WriteString(name)
	for _, attr := range attrs {
		out.WriteByte(' ')
		out.WriteString(attr.name)
		if attr.hasEq {
			out.WriteString(`="`)
			out.WriteString(strings.ReplaceAll(attr.value, `"`, "&quot;"))
			out.WriteByte('"')
		}
	}
	if selfClosing {
		out.WriteByte('/')
	}
	out.WriteByte('>')
	return out.String()
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f'
}

// --- XML profile --------------------------------------------------

var (
	xmlDeclRe = regexp.MustCompile(`(?is)^\s*<\?xml[^>]*\?>`)
	// Leaf elements (no nested markup) named for a rotating
	// class, with an optional namespace prefix. The closing tag
	// must repeat the opening name (backreference).
	// Closing name captured and checked in code (no RE2
	// backreferences), as with adElementRe.
	xmlLeafRe = regexp.MustCompile(
		`(?is)<((?:[a-z0-9_.-]+:)?(?:request[_-]?id|trace[_-]?id|span[_-]?id|correlation[_-]?id|csrf[_-]?token|xsrf[_-]?token|nonce|timestamp|server[_-]?time|response[_-]?time|duration[_-]?ms|elapsed[_-]?ms|ad|advertisement|sponsored[_-]?content|utm_[a-z]+|gclid|fbclid))(\s[^>]*)?>[^<]*</\s*([a-z0-9_.-]+(?::[a-z0-9_.-]+)?)\s*>`)
	// Attributes named for a rotating class.
	xmlAttrRe = regexp.MustCompile(
		`(?i)(\b(?:request[_-]?id|trace[_-]?id|span[_-]?id|correlation[_-]?id|csrf[_-]?token|xsrf[_-]?token|nonce|timestamp|server[_-]?time|data-ad-[a-z0-9-]+)\s*=\s*["'])[^"']*(["'])`)
)

func normalizeXMLProfile(body string) string {
	out := xmlDeclRe.ReplaceAllString(body, "<?xml?>")
	out = mapCanarySegments(out, func(segment string) string {
		s := xmlLeafRe.ReplaceAllStringFunc(segment, func(match string) string {
			groups := xmlLeafRe.FindStringSubmatch(match)
			if groups == nil || !strings.EqualFold(groups[1], groups[3]) {
				return match
			}
			placeholder := xmlLeafPlaceholder(groups[1])
			return "<" + groups[1] + groups[2] + ">" + placeholder +
				"</" + groups[1] + ">"
		})
		s = xmlAttrRe.ReplaceAllString(s, "${1}"+MaskVolatile+"${2}")
		// Embedded secrets and ISO timestamps in element text;
		// UUID/hex shapes are object-ID signal in XML and stay.
		s = maskEmbeddedSegment(s)
		s = textISOTimeRe.ReplaceAllStringFunc(s, func(match string) string {
			if validISOTime(match) {
				return MaskTime
			}
			return match
		})
		return s
	})
	out = interTagSpaceRe.ReplaceAllString(out, "><")
	return strings.TrimSpace(out)
}

// xmlLeafPlaceholder picks the placeholder class for a leaf
// element name (namespace prefix stripped).
func xmlLeafPlaceholder(name string) string {
	local := name
	if i := strings.LastIndexByte(local, ':'); i >= 0 {
		local = local[i+1:]
	}
	if placeholder := profileMaskForKey(local); placeholder != "" {
		return placeholder
	}
	// csrf/nonce/timestamp names the base classes cover in JSON.
	if sessionvalues.IsSessionField(local) || isSecretSnake(snakeKey(local)) {
		return MaskSecret
	}
	return MaskVolatile
}

// --- form profile -------------------------------------------------

// normalizeFormProfile canonicalises an
// application/x-www-form-urlencoded body: pairs are decoded,
// rotating fields masked, and pairs sorted by (key, value) so
// field order does not manufacture a difference. Every other
// value is preserved exactly (decoded, then re-escaped
// canonically, so "+" and "%20" spellings compare equal). A
// bare key (no '=') stays distinct from key= (empty value).
// Duplicate keys keep their multiplicity; their relative order
// is not treated as semantic. The legacy ';' separator splits
// only before a plain key=value field (splitFormChunks), so a
// semicolon inside a value stays value content.
func normalizeFormProfile(body string) string {
	body = strings.TrimSpace(body)
	if body == "" {
		return ""
	}
	type pair struct {
		key, value string
		hasEq      bool
	}
	var pairs []pair
	for _, chunk := range splitFormChunks(body) {
		if chunk == "" {
			continue
		}
		rawKey, rawValue, hasEq := strings.Cut(chunk, "=")
		key := formUnescape(rawKey)
		value := formUnescape(rawValue)
		if hasEq && strings.TrimSpace(value) != "" {
			if placeholder := formMaskForKey(key, value); placeholder != "" {
				value = maskedScalar(value, placeholder)
			} else if isIDSnake(snakeKey(key)) {
				// Wave 13A: embedded credentials mask
				// as in a JSON string leaf; a bare JWT
				// under an ID-shaped field is identifier
				// signal and stays, also as in JSON.
				value = maskEmbeddedSecretsKeepJWT(value)
			} else {
				value = maskEmbeddedSecrets(value)
			}
		}
		// Wave 13A: a secret-shaped key (provider token,
		// secret assignment, JWT, …) is hashed, as in
		// JSON — the key material never echoes, and
		// distinct keys stay distinct. Classification
		// above used the original key.
		if secretShapedKey(key) {
			key = hashKeyName(key)
		}
		pairs = append(pairs, pair{key, value, hasEq})
	}
	sort.SliceStable(pairs, func(a, b int) bool {
		if pairs[a].key != pairs[b].key {
			return pairs[a].key < pairs[b].key
		}
		if pairs[a].hasEq != pairs[b].hasEq {
			return !pairs[a].hasEq // bare key first
		}
		return pairs[a].value < pairs[b].value
	})
	var out strings.Builder
	for i, p := range pairs {
		if i > 0 {
			out.WriteByte('&')
		}
		out.WriteString(url.QueryEscape(p.key))
		if p.hasEq {
			out.WriteByte('=')
			out.WriteString(url.QueryEscape(p.value))
		}
	}
	return out.String()
}

func formUnescape(s string) string {
	if decoded, err := url.QueryUnescape(s); err == nil {
		return decoded
	}
	return s // malformed escape: keep the raw spelling
}

// formMaskForKey is profileMaskForKey plus the base classes
// (session/secret/volatile), which the form profile must apply
// itself because there is no base JSON/text pass.
func formMaskForKey(key, value string) string {
	if placeholder := profileMaskForKey(key); placeholder != "" {
		return placeholder
	}
	snake := snakeKey(key)
	switch {
	case isSessionCredentialSnake(snake), isSecretSnake(snake),
		isLongCodeValue(snake, value):
		return MaskSecret
	case sessionvalues.IsSessionField(key) && !isMetadataSnake(snake):
		return MaskSession
	case isVolatileSnake(snake):
		return MaskVolatile
	}
	return ""
}
