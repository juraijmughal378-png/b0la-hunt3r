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
//   - JSON: request/trace/correlation IDs, ETag validators
//     (exact etag/*_etag name, validator-shaped value, weak
//     vs strong preserved — ProfileAuto/base Diff keep the
//     ETag as integrity signal), server timing
//     fields (server_time, duration_ms, …), ad-slot containers
//     (ad, advertisement, sponsored_content, banner_ad, and a
//     sponsored object container — never a sponsored bool or
//     string, which are state/identity), tracking
//     parameters (utm_*, gclid, fbclid, …), A/B-test variant /
//     feature-flag bucket assignments and server/pod hostname
//     fields, on top of every mask NormalizeBody already
//     applies; a string value that is demonstrably HTML
//     (body_html) additionally gets the HTML markup masks,
//     without UUID/ISO/long-hex shape masking
//     (profile_htmljson_20261224.go);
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
//     keyword-bound durations, keyword-bound display
//     timestamps (generated/rendered/server time/current
//     time only — an unkeyed "24 Dec 2026, 10:15 PKT" or
//     "10:15:22" is appointment/schedule content and stays),
//     request-ID assignments and cache-buster parameters.
//     Feature-flag bools likewise stay in every profile: a
//     flag true for one identity and false for another is
//     entitlement/BFLA-shaped signal, not rotation.
//
// Discipline, same as the rest of this package: masking erases
// a rotating value, never a state — an absent ad/request-id
// field never equals a present one, and null/bool/empty values
// are preserved. A canary marker is never masked away, even
// inside an ad container. Since 2026-12-24 an ad label alone
// no longer collapses a container: only ad-shaped fields and
// creative copy without private-shaped content (canary, email,
// private/account vocabulary, a bare non-ad number) mask, so
// private data mislabelled as sponsored content stays a
// difference; pagination cursors mask only under a
// cursor-named key with a cursor-shaped value. See
// profile_ad_cursor_20261224.go for the rules and trade-offs.
// The same guard covers request-ID/tracking/timing
// containers (profile_containers_20261224.go): only known
// rotation fields collapse, unrecognised fields inside such
// a container stay visible. Object identifiers, private fields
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
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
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
	MaskETag      = "<etag>"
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
	// The essence must be a token/token media type before
	// any suffix rule applies (Lane F): "application/+json",
	// "/+json", "+json" and "text/" previously selected a
	// masking profile on the suffix/prefix alone. A bogus
	// Content-Type must fall back to ProfileAuto — the
	// stricter, less-masking profile — never guess its way
	// into masking request IDs and ad slots away. (The
	// mutation package's isJSONMediaType fixed the same
	// hole in wave 15B.)
	typ, subtype, found := strings.Cut(essence, "/")
	if !found || !validMediaToken(typ) || !validMediaToken(subtype) {
		return ProfileAuto
	}
	switch {
	case essence == "application/json" ||
		strings.HasSuffix(subtype, "+json") && len(subtype) > len("+json"):
		return ProfileJSON
	case essence == "text/html" || essence == "application/xhtml+xml":
		return ProfileHTML
	case essence == "application/xml" || essence == "text/xml" ||
		strings.HasSuffix(subtype, "+xml") && len(subtype) > len("+xml"):
		return ProfileXML
	case essence == "application/x-www-form-urlencoded":
		return ProfileForm
	case typ == "text":
		return ProfileText
	default:
		return ProfileAuto
	}
}

// validMediaToken reports whether s is a restricted name
// (RFC 6838): the shape both halves of a media type
// essence must have. The first character must be
// alphanumeric, so "+json" is not a subtype and "text/*"
// is not a Content-Type — both fall back to auto rather
// than selecting a masking profile (Lane F).
func validMediaToken(s string) bool {
	if s == "" || len(s) > 127 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' ||
			'0' <= c && c <= '9'
		if i == 0 {
			if !alnum {
				return false
			}
			continue
		}
		if !alnum && strings.IndexByte("!#$&^_.+-", c) < 0 {
			return false
		}
	}
	return true
}

// NormalizeBodyAs normalises one body under a profile and
// renders it deterministically, like NormalizeBody. Two bodies
// that differ only in profile-masked content render identically.
func NormalizeBodyAs(profile Profile, body string) string {
	body = decodeUTF16View(strings.TrimPrefix(body, "\ufeff"))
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
	// The JSON sides are normalised once and their
	// renderings reused in the fallthrough (Lane F perf):
	// when exactly one side parsed, the old code
	// re-parsed and re-normalised that side through
	// NormalizeBodyAs, which renders exactly renderedA /
	// renderedB for a parsed side.
	var renderedA, renderedB string
	var okA, okB bool
	if profile == ProfileJSON {
		var treeA, treeB any
		treeA, renderedA, okA = normalizeJSONProfile(decodeUTF16View(strings.TrimPrefix(a, "\ufeff")))
		treeB, renderedB, okB = normalizeJSONProfile(decodeUTF16View(strings.TrimPrefix(b, "\ufeff")))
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
	na, nb := renderedA, renderedB
	if !okA {
		na = NormalizeBodyAs(profile, a)
	}
	if !okB {
		nb = NormalizeBodyAs(profile, b)
	}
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
	case captchaResponseSnake(snake):
		return MaskSecret
	case isRequestIDKey(snake, compact):
		return MaskRequestID
	case isAdKey(compact):
		return MaskAd
	case isCursorKey(snake):
		return MaskCursor
	case isTrackingKey(snake, compact):
		return MaskTracking
	case isRateLimitKey(snake, compact):
		return MaskRateLimit
	case isTimingKey(snake, compact):
		return MaskElapsed
	case isETagKey(snake, compact):
		return MaskETag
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
		"tracestate", "b3", "xb3traceid", "xb3spanid",
		// Cloud/CDN per-request IDs echoed in JSON bodies
		// (held-out probing 2026-12-24): AWS x-amzn-requestid
		// and Cloudflare cf-ray. Exact names only — a bare
		// *_id (visitor_id) stays object-identifier signal,
		// and a cf-ray-shaped value under any other key
		// (owner) is content: classification is by field
		// name, never by value shape.
		"xamznrequestid", "cfray",
		// Vendor per-request IDs (held-out probing
		// 2026-12-25), exact names on the same terms:
		// S3/CloudFront x-amz-id-2 and x-amz-cf-id, Azure
		// x-azure-ref, Sentry sentry-trace, GCP
		// x-cloud-trace-context, API Gateway
		// apigw-requestid, Vercel x-vercel-id. A -notes
		// compound matches none of these and stays content.
		"xamzid2", "xamzcfid", "xazureref", "sentrytrace",
		"xcloudtracecontext", "apigwrequestid", "xvercelid",
		// Trace/span vendor headers (lane BB 2026-12-30),
		// exact names on the same terms: Datadog parent,
		// B3 parent span, OpenTracing tracer IDs, Instana
		// trace/span, Elastic APM traceparent. A -notes
		// compound matches none and stays content.
		"xdatadogparentid", "xb3parentspanid",
		"ottracertraceid", "ottracerspanid",
		"xinstanat", "xinstanas", "elasticapmtraceparent",
		// Fastly x-timer is a per-request timing header
		// whose S…,VS…,VE… value is not a plain number, so
		// it masks here rather than under the numeric-only
		// timing guard.
		"xtimer",
		// Deployment identifiers (2026-12-26) name the
		// serving build, not the object; exact names
		// only, so deploy_notes / release_title stay.
		"deployid", "deploymentid", "releaseid":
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
// banner_ad/banner_ads are exact compound ad labels (held-out
// probing 2026-12-24) and join on the same terms: the value
// still goes through maskAdValue, so private-shaped copy,
// unrecognised fields and bool/null/empty/number states stay
// visible. Bare "banner" (a profile/announcement banner) and
// prefixed/suffixed forms (my_banner_ad, banner_ad_owner,
// banner_ad_notes) are content — exact names only.
func isAdKey(compact string) bool {
	switch compact {
	case "ad", "ads", "advert", "adverts", "advertisement",
		"advertisements", "adslot", "adunit", "adcreative",
		"sponsoredcontent", "promotedcontent", "adcontent",
		"bannerad", "bannerads":
		return true
	}
	return false
}

// isTrackingKey: campaign/click identifiers that rotate per
// visit and say nothing about the object.
func isTrackingKey(snake, compact string) bool {
	// utm_source_notes is prose about a campaign, not the
	// rotating parameter (2026-12-25).
	if hasAnyToken(keyTokens(snake),
		"note", "notes", "description", "comment", "comments") {
		return false
	}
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
	tokens := keyTokens(snake)
	// Schedule and media durations are content, not server
	// timing (2026-12-25): start_time_ms, appointment
	// duration and video_duration_seconds stay. The value
	// must also be numeric (timingValueMasks) — prose under
	// a timing label is content.
	if hasAnyToken(tokens,
		"start", "starts", "end", "ends", "scheduled",
		"appointment", "meeting", "deadline", "due",
		"video", "audio", "call", "media", "movie", "song") {
		return false
	}
	switch compact {
	case "servertime", "responsetime", "requesttime",
		"processingtime", "elapsed", "elapsedms", "durationms",
		"latencyms", "tookms", "timetaken", "servedatms",
		// Seconds spellings and Fastly's x-timer
		// (2026-12-25), on the same numeric-only terms.
		"durationseconds", "elapsedseconds", "latencyseconds",
		// Bare millis/micros/nanos spellings (lane BB
		// 2026-12-30); prefixed forms take the suffix
		// list below.
		"elapsedmillis", "durationmillis", "latencymillis",
		"tookmillis", "elapsedmilliseconds",
		"durationmilliseconds", "latencymilliseconds",
		"tookmilliseconds", "elapsedmicros",
		"durationmicros", "latencymicros", "tookmicros",
		"elapsedmicroseconds", "durationmicroseconds",
		"latencymicroseconds", "tookmicroseconds",
		"elapsednanos", "durationnanos", "latencynanos",
		"tooknanos", "elapsednanoseconds",
		"durationnanoseconds", "latencynanoseconds",
		"tooknanoseconds":
		return true
	}
	for _, suffix := range []string{
		"_duration_ms", "_elapsed_ms", "_latency_ms", "_took_ms",
		"_duration_seconds", "_elapsed_seconds",
		"_latency_seconds", "_time_ms",
		// Millis/micros/nanos spellings (lane BB
		// 2026-12-30): elapsedMillis and friends. Stem
		// required, so timeout_millis (configuration)
		// stays; media/schedule token guard above
		// still refuses video_elapsed_millis.
		"_elapsed_millis", "_duration_millis",
		"_latency_millis", "_took_millis",
		"_elapsed_milliseconds", "_duration_milliseconds",
		"_latency_milliseconds", "_took_milliseconds",
		"_elapsed_micros", "_duration_micros",
		"_latency_micros", "_took_micros",
		"_elapsed_microseconds", "_duration_microseconds",
		"_latency_microseconds", "_took_microseconds",
		"_elapsed_nanos", "_duration_nanos",
		"_latency_nanos", "_took_nanos",
		"_elapsed_nanoseconds", "_duration_nanoseconds",
		"_latency_nanoseconds", "_took_nanoseconds",
		"_time_millis", "_time_milliseconds",
		"_time_micros", "_time_microseconds",
		"_time_nanos", "_time_nanoseconds",
		// generated_in_ms / rendered_in_seconds
		// (2026-12-26); the media/schedule token guard
		// above still refuses video_in_ms and friends.
		"_in_ms", "_in_seconds",
	} {
		if strings.HasSuffix(snake, suffix) {
			return true
		}
	}
	// Context-bound bare duration: query_duration and
	// request_duration measure the fetch; a bare duration
	// (a video, a call, a session) is content.
	if hasToken(tokens, "duration") && hasAnyToken(tokens,
		"request", "query", "processing", "render",
		"server", "response", "db", "database") {
		return true
	}
	return false
}

// isETagKey: exact validator names only — etag (any spelling:
// ETag, e_tag, e-tag) or a *_etag suffix (resource_etag).
// Look-alikes (myetag, etag_value) are content, and checksum/
// hash/digest neighbours do not join: only the field that
// names itself a representation validator masks, and only in
// the profiles. ProfileAuto/base Diff keep etag as
// identifier/integrity signal (isContentShapeSnake).
func isETagKey(snake, compact string) bool {
	return compact == "etag" || strings.HasSuffix(snake, "_etag")
}

// etagMaskFor returns the placeholder for a validator-shaped
// ETag value, preserving weakness (W/<etag> vs <etag>: a
// validator-type change is state, not rotation), or ok=false
// when the value is not validator-shaped and stays content.
//
// An ETag is a content validator, not a per-request ID: a
// differing ETag can be the only signal a representation
// changed. The profile mask is justified because soft200's
// proof-grade identicalPrivateBody already masks etag — an
// identical private body with a rotating ETag is the same
// body — and beside an identical body ETag rotation is
// routine noise (weak mtime/size validators, random
// validators, CDN tags). The shape guard keeps the dangerous
// values visible: plain words ("alice", even quoted), emails,
// canaries, pure numbers (a numeric ETag is a version
// counter) and short versions ("v3") never mask. Residual
// false-equal: a summary item whose only change is its ETag
// version compares equal under a profile; ProfileAuto keeps
// that signal. Profile equality is triage only, never proof.
func etagMaskFor(value string) (string, bool) {
	s := strings.TrimSpace(value)
	if s == "" || strings.Contains(s, "b0la-canary-") {
		return "", false
	}
	weak := false
	if strings.HasPrefix(s, "W/") || strings.HasPrefix(s, "w/") {
		weak = true
		s = s[2:]
	}
	quoted := len(s) >= 2 &&
		(s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0]
	inner := s
	if quoted {
		inner = s[1 : len(s)-1]
	} else if len(s) < 8 {
		// An unquoted short token is a version or a word,
		// not an opaque validator.
		return "", false
	}
	if inner == "" {
		return "", false
	}
	digits, letters, hexLetters := 0, 0, 0
	plusSlashEq, symbol := false, false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F':
			letters++
			hexLetters++
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			letters++
		case c == '+' || c == '/' || c == '=':
			plusSlashEq = true
			symbol = true
		case strings.IndexByte("-_.:~", c) >= 0:
			symbol = true
		default:
			return "", false // '@', space, quotes, markup, …
		}
	}
	opaque := digits > 0 && (letters > 0 || symbol) ||
		plusSlashEq ||
		hexLetters == len(inner) && len(inner) >= 16
	if !opaque {
		return "", false
	}
	if weak {
		return "W/" + MaskETag, true
	}
	return MaskETag, true
}

// etagShaped reports whether a value is validator-shaped
// (see etagMaskFor), for guards that only need the verdict.
func etagShaped(value string) bool {
	_, ok := etagMaskFor(value)
	return ok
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
		return strings.Contains(v, "b0la-canary-") &&
			canaryRe.MatchString(v)
	case *jsonx.Object:
		if v == nil {
			return false
		}
		for _, key := range v.Keys {
			if strings.Contains(key, "b0la-canary-") &&
				canaryRe.MatchString(key) ||
				containsCanaryValue(v.Values[key], depth+1) {
				return true
			}
		}
	case map[string]any:
		for key, child := range v {
			if strings.Contains(key, "b0la-canary-") &&
				canaryRe.MatchString(key) ||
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
		// Set-like string arrays (permissions, tags, …)
		// sort: order there is serialisation noise
		// (2026-12-26). Ranked lists keep their order.
		return sortSetLikeArray(parentKey, out)
	case string:
		// HTML embedded in a JSON string (body_html)
		// masks its markup rotation under the narrow
		// gate in profile_htmljson_20261224.go; every
		// other string is content, unchanged.
		return maskJSONStringURLParams(
			maskHTMLInJSONString(parentKey, v))
	default:
		return value
	}
}

func profileMaskField(key string, child any, depth int, parentKey string) any {
	placeholder := jsonProfileMaskForKey(key, parentKey)
	if placeholder == "" {
		// Bare sponsored as a JSON object container
		// ({"sponsored":{"headline":…}}, held-out probing
		// 2026-12-24): the object shape resolves the
		// ambiguity that keeps sponsored out of isAdKey —
		// a bool is a flag (state) and a string is a
		// sponsor identity, both signal, while an object
		// carrying headline/creative fields is the same
		// slot sponsored_content already names. It goes
		// through maskAdValue unchanged, so only ad-shaped
		// fields collapse and private-shaped copy or
		// unrecognised fields stay visible. Object only:
		// a sponsored array, and promoted objects, are not
		// generalised from this shape.
		if compactKey(snakeKey(key)) == "sponsored" {
			switch child.(type) {
			case *jsonx.Object, map[string]any:
				masked, _ := maskAdValue(child, depth+1)
				return masked
			}
		}
		return profileMaskValue(child, depth+1, key)
	}
	if placeholder == MaskAd {
		// Ad containers collapse only where ad-shaped
		// (2026-12-24 false-equal fix): private-shaped
		// copy and unrecognised fields stay visible.
		masked, _ := maskAdValue(child, depth+1)
		return masked
	}
	if placeholder == MaskCursor {
		// A cursor masks only with a cursor-shaped value;
		// an email, canary, plain word or private container
		// under a cursor name stays signal.
		switch c := child.(type) {
		case string:
			if isCursorShapedValue(c) {
				return MaskCursor
			}
			return child
		case nil, bool:
			return child
		case *jsonx.Object, map[string]any, []any:
			return profileMaskValue(child, depth+1, key)
		default: // numeric offset cursor
			return MaskCursor
		}
	}
	if placeholder == MaskETag {
		// An ETag masks only with a validator-shaped
		// string value (etagMaskFor); null/bool state, a
		// numeric version counter and containers are
		// kept/recursed, never collapsed.
		if c, ok := child.(string); ok {
			if mask, shaped := etagMaskFor(c); shaped {
				return mask
			}
			return child
		}
		return profileMaskValue(child, depth+1, key)
	}
	if placeholder == MaskElapsed || placeholder == MaskRateLimit {
		// A timing/rate-limit label masks only a numeric
		// measurement; prose under duration_ms stays
		// content (2026-12-25). Containers take the
		// rotation guard below.
		switch child.(type) {
		case *jsonx.Object, map[string]any, []any:
		default:
			if timingValueMasks(child) {
				return placeholder
			}
			return profileMaskValue(child, depth+1, key)
		}
	}
	if placeholder == MaskRequestID || placeholder == MaskTracking ||
		placeholder == MaskElapsed || placeholder == MaskRateLimit {
		switch child.(type) {
		case *jsonx.Object, map[string]any, []any:
			// Rotation containers collapse only where
			// rotation-shaped (2026-12-24 false-equal fix,
			// Lane Q): private-shaped values and
			// unrecognised fields stay visible, mirroring
			// the ad guard. Scalars under these labels
			// keep the label-trust masking below.
			masked, _ := maskRotationValue(placeholder, child, depth+1)
			return masked
		}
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
		if placeholder == MaskExperiment || placeholder == MaskHost ||
			placeholder == MaskSecret {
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
	// Seconds/minutes/hours only, magnitude-capped in
	// maskDynamicText (2026-12-25): "diagnosed 5 days ago"
	// vs "500 days ago" is record recency, not fetch noise,
	// and two fetches of one object do not straddle a day
	// boundary the way they straddle a minute one.
	relativeTimeRe = regexp.MustCompile(
		`(?i)\b(?:(\d+)\s*(seconds?|minutes?|hours?)\s+ago|just\s+now)\b`)
	// Keyword-bound durations only: a bare "500ms" can be a
	// timeout configuration, which is content.
	durationRe = regexp.MustCompile(
		`(?i)\b(generated|rendered|completed|processed|took|elapsed|duration|response\s+time|server\s+time)(\s*(?:in|of|:|=)?\s*)\d+(?:\.\d+)?\s*(?:ms|milliseconds?|s|secs?|seconds?)\b`)
	// request_id=…, "trace-id": "…", x-request-id: … in prose,
	// headers-as-text and data attributes.
	// elapsedMs=12 / duration_millis: 87 in prose: the
	// unit-suffixed (or bare elapsed) label plus a plain
	// number is the safety property; a bare duration=
	// assignment can be media/config and stays.
	timingAssignRe = regexp.MustCompile(
		`(?i)\b((?:elapsed(?:[_-]?(?:ms|millis|milliseconds|micros|microseconds|nanos|nanoseconds|seconds?))?|(?:duration|latency|took)[_-]?(?:ms|millis|milliseconds|micros|microseconds|nanos|nanoseconds|seconds?))\s*[:=]\s*)\d+(?:\.\d+)?(?:\s*(?:ms|millis|milliseconds|s|secs?|seconds?))?\b`)
	requestIDAssignRe = regexp.MustCompile(
		`(?i)(["']?(?:x-)?(?:request|trace|span|correlation)[_-]?id["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&}\]<"']+)`)
	traceparentRe = regexp.MustCompile(
		`(?i)(["']?traceparent["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&}\]<"']+)`)
	// etag: W/"…", "etag"="…", resource_etag: … in prose and
	// headers-as-text. The value is shape-checked in
	// maskDynamicText (etagMaskFor), so a plain word, email
	// or canary after an etag label stays content.
	etagAssignRe = regexp.MustCompile(
		`(?i)(\b["']?(?:[a-z]+[_-])?e[_-]?tag["']?\s*[:=]\s*)((?:W/)?(?:"[^"]*"|'[^']*'|[^\s,;&}\]<"']+))`)
	// Cache-buster query parameters anywhere in a URL-ish run.
	cacheBustRe = regexp.MustCompile(
		`(?i)([?&](?:cb|cachebuster|cache_buster|cache-buster|cachebust|cache_bust|cache-bust|_cb|rnd|random|timestamp|ts|_)=)[^&\s"'<>#]*`)
	// utm_* tracking parameters in a URL query (HTML hrefs
	// and text URLs; held-out probing 2026-12-24). The
	// query-position anchor (? or &, including the &amp; /
	// &#38; spellings HTML hrefs use) is the safety
	// property: a utm_* assignment in prose, or a value that
	// merely contains "utm_source=", is content. The value
	// must be non-empty, so utm_source= stays distinct from
	// a present value, as with the JSON profile.
	utmParamRe = regexp.MustCompile(
		`(?i)((?:[?&]|&amp;|&#0*38;|&#[xX]0*26;)utm_[a-z0-9_]+=)[^&\s"'<>#]+`)
	// Keyword-bound display timestamps (held-out probing
	// 2026-12-24): "Generated at 24 Dec 2026, 10:15 PKT",
	// "Server time: 10:15:22", "Current time: 12/24/2026
	// 10:15 AM". The keyword is the safety property, as
	// with durationRe: generated/rendered/server time/
	// current time name the rendering clock, while the
	// same spellings unkeyed — or under appointment,
	// meeting, expires, updated or posted labels — are
	// schedule/record content and stay. Three value shapes
	// only (day month-name year, slash date, bare clock),
	// each with a clock time; a date alone does not mask.
	// The timezone is a fixed uppercase abbreviation list,
	// never any following word, so a name after the clock
	// ("…10:15:22 PKT Alice") is not swallowed. The final
	// group is the boundary character (re-emitted): a
	// value glued to a letter, digit or further colon
	// segment ("10:15:22:33") is a look-alike and stays.
	// Calendar/clock ranges are validated in
	// validDisplayTime, so "32 Dec" and "25:15" stay.
	displayTimeRe = regexp.MustCompile(
		`(?i)\b(generated|rendered|server[ _]time|current[ _]time)` +
			`(\s+(?:at|on|is)\s+|\s*[:=]\s*|\s+)` +
			`(\d{1,2}\s+(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+\d{4},?\s+\d{1,2}:\d{2}(?::\d{2})?(?:\s*(?:am|pm))?(?:\s+(?-i:PKT|UTC|GMT|EST|EDT|CST|CDT|MST|MDT|PST|PDT|AKST|AKDT|HST|AST|ADT|BST|IST|CET|CEST|EET|EEST|MSK|JST|KST|AEST|AEDT|ACST|AWST|NZST|NZDT))?` +
			`|\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}(?::\d{2})?(?:\s*(?:am|pm))?(?:\s+(?-i:PKT|UTC|GMT|EST|EDT|CST|CDT|MST|MDT|PST|PDT|AKST|AKDT|HST|AST|ADT|BST|IST|CET|CEST|EET|EEST|MSK|JST|KST|AEST|AEDT|ACST|AWST|NZST|NZDT))?` +
			`|\d{1,2}:\d{2}(?::\d{2})?(?:\s*(?:am|pm))?(?:\s+(?-i:PKT|UTC|GMT|EST|EDT|CST|CDT|MST|MDT|PST|PDT|AKST|AKDT|HST|AST|ADT|BST|IST|CET|CEST|EET|EEST|MSK|JST|KST|AEST|AEDT|ACST|AWST|NZST|NZDT))?)` +
			`([^0-9A-Za-z:]|$)`)
)

// maskDisplayTimes masks keyword-bound display timestamps
// in one canary-free segment. The keyword and separator
// spelling are kept; only the value becomes MaskTime.
func maskDisplayTimes(s string) string {
	if !containsFold(s, "generated", true) &&
		!containsFold(s, "rendered", true) &&
		!containsFold(s, "server", true) &&
		!containsFold(s, "current", true) {
		return s
	}
	return displayTimeRe.ReplaceAllStringFunc(s, func(match string) string {
		groups := displayTimeRe.FindStringSubmatch(match)
		if groups == nil || !validDisplayTime(groups[3]) {
			return match
		}
		return groups[1] + groups[2] + MaskTime + groups[4]
	})
}

// validDisplayTime range-checks one displayTimeRe value so
// a look-alike ("32 Dec 2026, 10:15", "30 Feb …", "25:15",
// "13/40/2026 …") stays content, mirroring validISOTime.
// A slash date is accepted under either field order
// (12/24 and 24/12 are both real display spellings); the
// mask does not need to know which. With am/pm the hour
// must be 1–12, without it 0–23.
func validDisplayTime(value string) bool {
	var nums []int
	for i := 0; i < len(value); {
		if value[i] < '0' || value[i] > '9' {
			i++
			continue
		}
		j := i
		for j < len(value) && value[j] >= '0' && value[j] <= '9' {
			j++
		}
		n, err := strconv.Atoi(value[i:j])
		if err != nil {
			return false
		}
		nums = append(nums, n)
		i = j
	}
	lower := strings.ToLower(value)
	ampm := strings.Contains(lower, "am") || strings.Contains(lower, "pm")
	validClock := func(hour, minute int, rest []int) bool {
		if ampm {
			if hour < 1 || hour > 12 {
				return false
			}
		} else if hour > 23 {
			return false
		}
		if minute > 59 {
			return false
		}
		return len(rest) == 0 || len(rest) == 1 && rest[0] <= 59
	}
	validDate := func(year, month, day int) bool {
		if month < 1 || month > 12 || day < 1 {
			return false
		}
		daysInMonth := [...]int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
		maxDay := daysInMonth[month-1]
		if month == 2 && year%4 == 0 && (year%100 != 0 || year%400 == 0) {
			maxDay = 29
		}
		return day <= maxDay
	}
	if month := displayMonth(lower); month > 0 {
		// day, year, hour, minute[, second]
		return len(nums) >= 4 && validDate(nums[1], month, nums[0]) &&
			validClock(nums[2], nums[3], nums[4:])
	}
	if strings.Contains(value, "/") {
		// a/b/year, hour, minute[, second]
		return len(nums) >= 5 &&
			(validDate(nums[2], nums[0], nums[1]) ||
				validDate(nums[2], nums[1], nums[0])) &&
			validClock(nums[3], nums[4], nums[5:])
	}
	// hour, minute[, second]
	return len(nums) >= 2 && validClock(nums[0], nums[1], nums[2:])
}

// displayMonth returns the month number named in a display
// date value, or 0 when it names none.
func displayMonth(lower string) int {
	for i, name := range []string{
		"jan", "feb", "mar", "apr", "may", "jun",
		"jul", "aug", "sep", "oct", "nov", "dec",
	} {
		if strings.Contains(lower, name) {
			return i + 1
		}
	}
	return 0
}

// maskDynamicText applies the profile text masks shared by the
// text and HTML profiles. Canary markers are preserved.
func maskDynamicText(s string) string {
	return mapCanarySegments(s, func(segment string) string {
		out := maskDisplayTimes(segment)
		out = maskCursorAssignments(out)
		out = requestIDAssignRe.ReplaceAllString(out, "${1}"+MaskRequestID)
		out = traceparentRe.ReplaceAllString(out, "${1}"+MaskRequestID)
		out = etagAssignRe.ReplaceAllStringFunc(out, func(match string) string {
			groups := etagAssignRe.FindStringSubmatch(match)
			if groups == nil {
				return match
			}
			mask, ok := etagMaskFor(groups[2])
			if !ok {
				return match
			}
			return groups[1] + mask
		})
		out = relativeTimeRe.ReplaceAllStringFunc(out, func(match string) string {
			groups := relativeTimeRe.FindStringSubmatch(match)
			if groups == nil || groups[1] == "" {
				return MaskElapsed // just now
			}
			n, err := strconv.Atoi(groups[1])
			if err != nil {
				return match
			}
			limit := 48 // hours
			switch strings.ToLower(groups[2]) {
			case "second", "seconds":
				limit = 7200
			case "minute", "minutes":
				limit = 120
			}
			if n > limit {
				return match
			}
			return MaskElapsed
		})
		out = durationRe.ReplaceAllString(out, "${1}${2}"+MaskElapsed)
		out = timingAssignRe.ReplaceAllString(out, "${1}"+MaskElapsed)
		out = replaceCacheBusters(out)
		out = maskHeldoutText(out)
		out = utmParamRe.ReplaceAllStringFunc(out, func(match string) string {
			// Keep the separator spelling, lowercase the
			// parameter name (UTM_SOURCE vs utm_source is
			// the same rotating parameter), mask the value.
			eq := strings.IndexByte(match, '=')
			return strings.ToLower(match[:eq+1]) + MaskTracking
		})
		return out
	})
}

func normalizeTextProfile(body string) string {
	// Encoding/serialisation variants (2026-12-26): a
	// BOM, CRLF line endings and trailing blank lines are
	// not content differences.
	body = strings.TrimPrefix(body, "\ufeff")
	body = strings.ReplaceAll(body, "\r\n", "\n")
	body = strings.ReplaceAll(body, "\r", "\n")
	return strings.TrimSpace(maskDynamicText(normalizeText(body)))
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
	// A/B-test / feature-flag assignment attributes
	// (held-out probing 2026-12-24). Exact names only:
	// data-ab-test-owner, data-feature-flag-owner and any
	// other data-* attribute are content. The value must
	// be non-empty, so an empty assignment stays distinct
	// from a present one.
	abAttrRe = regexp.MustCompile(
		`(?i)(\bdata-(?:ab-test-variant|feature-flag-bucket)\s*=\s*)(?:"[^"]+"|'[^']+'|[^\s>"']+)`)
	// <meta name="etag" content="W/&quot;…&quot;">, either
	// attribute order. The content value is entity-unescaped
	// and shape-checked (etagMaskFor) before masking; a meta
	// description or any other name is content.
	metaETagNameFirstRe = regexp.MustCompile(
		`(?i)(<meta\b[^>]*?\bname\s*=\s*["']etag["'][^>]*?\bcontent\s*=\s*["'])([^"']*)(["'])`)
	metaETagContentFirstRe = regexp.MustCompile(
		`(?i)(<meta\b[^>]*?\bcontent\s*=\s*["'])([^"']*)(["'][^>]*?\bname\s*=\s*["']etag["'])`)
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
		// An ad-slot label does not collapse private-shaped
		// content (2026-12-24 false-equal fix): a balance,
		// email or canary inside the slot stays visible.
		openEnd := strings.Index(match, ">") + 1
		closeStart := strings.LastIndex(match, "</")
		if openEnd <= 0 || closeStart < openEnd ||
			adElementPrivate(match[openEnd:closeStart]) {
			return match
		}
		return "<" + groups[1] + groups[2] + ">" + MaskAd +
			"</" + groups[1] + ">"
	})
}

func normalizeHTMLProfile(body string) string {
	return normalizeHTMLProfileMode(body, true)
}

// normalizeHTMLFragmentProfile is the HTML profile for a
// fragment embedded in a JSON string (Lane T): the same
// markup masks, but without normalizeText's UUID/ISO/
// long-hex shape masking — an object ID or timestamp inside
// body_html is signal in a JSON body, as in the XML profile.
// Embedded secrets still mask, here and again in the base
// JSON pass that follows.
func normalizeHTMLFragmentProfile(body string) string {
	return normalizeHTMLProfileMode(body, false)
}

func normalizeHTMLProfileMode(body string, shapeMasks bool) string {
	out := mapCanarySegments(body, func(segment string) string {
		s := replaceAdElements(segment)
		s = adURLRe.ReplaceAllStringFunc(s, func(match string) string {
			if adMetaPrivate(match) {
				return match
			}
			return adURLRe.ReplaceAllString(match, "${1}"+MaskAd+"${2}")
		})
		s = dataAdAttrRe.ReplaceAllStringFunc(s, func(match string) string {
			groups := dataAdAttrRe.FindStringSubmatch(match)
			if groups == nil || adMetaPrivate(match) {
				return match
			}
			return groups[1] + MaskAd + groups[2]
		})
		s = abAttrRe.ReplaceAllString(s, "${1}\""+MaskExperiment+"\"")
		s = metaETagNameFirstRe.ReplaceAllStringFunc(s, func(match string) string {
			groups := metaETagNameFirstRe.FindStringSubmatch(match)
			if groups == nil {
				return match
			}
			mask, ok := etagMaskFor(htmlUnescape(groups[2]))
			if !ok {
				return match
			}
			return groups[1] + mask + groups[3]
		})
		s = metaETagContentFirstRe.ReplaceAllStringFunc(s, func(match string) string {
			groups := metaETagContentFirstRe.FindStringSubmatch(match)
			if groups == nil {
				return match
			}
			mask, ok := etagMaskFor(htmlUnescape(groups[2]))
			if !ok {
				return match
			}
			return groups[1] + mask + groups[3]
		})
		s = assetVersionRe.ReplaceAllString(s, "${1}"+MaskVolatile)
		s = dataClockAttrRe.ReplaceAllString(s, "${1}"+MaskTime+"${2}")
		return s
	})
	if shapeMasks {
		out = maskDynamicText(normalizeText(out))
	} else {
		out = maskDynamicText(maskEmbeddedSecrets(out))
	}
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
		`(?is)<((?:[a-z0-9_.-]+:)?(?:request[_-]?id|trace[_-]?id|parent[_-]?span[_-]?id|span[_-]?id|correlation[_-]?id|csrf[_-]?token|xsrf[_-]?token|nonce|timestamp|server[_-]?time|response[_-]?time|duration[_-]?ms|elapsed[_-]?ms|(?:elapsed|duration|latency|took)[_-]?(?:millis|milliseconds|micros|microseconds|nanos|nanoseconds)|ad|advertisement|sponsored[_-]?content|utm_[a-z]+|gclid|fbclid|sentry[_-]?trace|x[_-]?azure[_-]?ref|apigw[_-]?requestid|x[_-]?vercel[_-]?id|g[_-]?recaptcha[_-]?response|h[_-]?captcha[_-]?response|cf[_-]?turnstile[_-]?response|duration[_-]?seconds|elapsed[_-]?seconds|latency[_-]?seconds|(?:[a-z]+[_-])?e[_-]?tag|(?:[a-z]+[_-])?cursor(?:[_-][a-z]+)?))(\s[^>]*)?>([^<]*)</\s*([a-z0-9_.-]+(?::[a-z0-9_.-]+)?)\s*>`)
	// Attributes named for a rotating class.
	xmlAttrRe = regexp.MustCompile(
		`(?i)(\b(request[_-]?id|trace[_-]?id|parent[_-]?span[_-]?id|span[_-]?id|correlation[_-]?id|csrf[_-]?token|xsrf[_-]?token|nonce|timestamp|server[_-]?time|sentry[_-]?trace|x[_-]?azure[_-]?ref|data-ad-[a-z0-9-]+|(?:[a-z]+[_-])?e[_-]?tag|(?:[a-z]+[_-])?cursor(?:[_-][a-z]+)?)\s*=\s*["'])([^"']*)(["'])`)
)

func normalizeXMLProfile(body string) string {
	// CDATA vs escaped text and attribute order are
	// serialisation variants (2026-12-26).
	body = canonicalizeXMLResidual(
		strings.TrimPrefix(body, "\ufeff"))
	out := xmlDeclRe.ReplaceAllString(body, "<?xml?>")
	out = mapCanarySegments(out, func(segment string) string {
		s := xmlLeafRe.ReplaceAllStringFunc(segment, func(match string) string {
			groups := xmlLeafRe.FindStringSubmatch(match)
			if groups == nil || !strings.EqualFold(groups[1], groups[4]) {
				return match
			}
			placeholder := xmlLeafPlaceholder(groups[1])
			if containsFold(groups[1], "cursor", true) &&
				placeholder != MaskCursor {
				// Cursor-ish name the classifier refused
				// (cursor_notes, private_cursor): content,
				// never volatile-masked by fallthrough.
				return match
			}
			// Ad leaves and cursor leaves carry the same
			// content guards as every other format: private
			// text in an <ad> leaf and a non-cursor value in
			// a <next_cursor> leaf stay visible.
			if placeholder == MaskAd && adTextPrivate(htmlUnescape(groups[3])) {
				return match
			}
			if placeholder == MaskCursor &&
				!isCursorShapedValue(htmlUnescape(groups[3])) {
				return match
			}
			if placeholder == MaskElapsed &&
				!timingValueMasks(htmlUnescape(groups[3])) {
				return match
			}
			if placeholder == MaskVolatile &&
				!volatileValueMasks(htmlUnescape(groups[3])) {
				return match
			}
			if placeholder == MaskETag {
				mask, ok := etagMaskFor(htmlUnescape(groups[3]))
				if !ok {
					return match
				}
				placeholder = mask
			}
			return "<" + groups[1] + groups[2] + ">" + placeholder +
				"</" + groups[1] + ">"
		})
		s = xmlAttrRe.ReplaceAllStringFunc(s, func(match string) string {
			groups := xmlAttrRe.FindStringSubmatch(match)
			if groups == nil {
				return match
			}
			if containsFold(groups[2], "cursor", true) &&
				!isCursorKey(snakeKey(groups[2])) {
				return match
			}
			if isCursorKey(snakeKey(groups[2])) {
				if !isCursorShapedValue(groups[3]) {
					return match
				}
				return groups[1] + MaskCursor + groups[4]
			}
			if snake := snakeKey(groups[2]); isETagKey(snake, compactKey(snake)) {
				mask, ok := etagMaskFor(htmlUnescape(groups[3]))
				if !ok {
					return match
				}
				return groups[1] + mask + groups[4]
			}
			if strings.HasPrefix(strings.ToLower(groups[2]), "data-ad-") &&
				adMetaPrivate(groups[3]) {
				return match
			}
			return groups[1] + MaskVolatile + groups[4]
		})
		// Embedded secrets and ISO timestamps in element text;
		// UUID/hex shapes are object-ID signal in XML and stay.
		s = maskEmbeddedSegment(s)
		s = maskXMLISOTimes(s)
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
	snake := snakeKey(local)
	if isSessionFieldGated(local, snake) || isSecretSnake(snake) {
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
			if placeholder := formMaskForKey(key, value); placeholder != "" &&
				!(placeholder == MaskAd && adTextPrivate(value)) &&
				!(placeholder == MaskCursor && !isCursorShapedValue(value)) &&
				!(placeholder == MaskETag && !etagShaped(value)) &&
				!(placeholder == MaskElapsed && !timingValueMasks(value)) &&
				!(placeholder == MaskVolatile && !volatileValueMasks(value)) {
				// Ad, cursor and etag fields carry their
				// content guards here too: private text
				// under an ad field, an email under a
				// cursor field and a non-validator value
				// under an etag field stay visible
				// (embedded-secret masking below still
				// applies to them).
				if placeholder == MaskETag {
					value, _ = etagMaskFor(value)
				} else {
					value = maskedScalar(value, placeholder)
				}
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
	case isSessionFieldGated(key, snake) && !isMetadataSnake(snake):
		return MaskSession
	case isVolatileSnake(snake):
		return MaskVolatile
	}
	return ""
}
