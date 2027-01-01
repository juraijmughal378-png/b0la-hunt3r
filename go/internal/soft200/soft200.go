// Package soft200 is the deterministic judge for two
// access-control response shapes that status/length
// comparison (the Autorize model) gets wrong, from the
// 2026-12-22 research note:
//
//   - Soft-200 errors: many APIs answer a cross-identity
//     request with HTTP 200 and a JSON error body
//     ({"error":"forbidden"}, {"success":false,...}, a
//     GraphQL {"data":null,"errors":[...]} envelope, an
//     empty object/array after server-side filtering).
//     Status matches the owner's 200 and length can be
//     close, so a status/length comparator reports
//     "Bypassed!" for a request that was in fact refused.
//     JudgeEnforcement reads the body shape instead and
//     never calls an error-shaped body a bypass.
//   - First-element batch checks: a batch endpoint that
//     authorises only the first ID in the array and then
//     returns the rest unchecked (see batch.go).
//
// The discipline is the project's usual one. A bypass is
// declared only on deterministic proof: the owner's canary
// marker in the cross-identity body (whatever the status,
// unless the served object itself declares itself
// public/shared, when legitimate access cannot be
// excluded; the marker must be at least MinCanaryLength characters
// and not low-entropy — a shorter marker, a plain word, an
// all-digit or near-repeated marker matches generic bodies
// and is reported inconclusive, never as proof), or a
// cross-identity body identical to the owner's after
// masking only per-request values that legitimately rotate
// between fetches (request/trace IDs, response timestamps,
// nonces, CSRF tokens — never access/session tokens or
// object attributes such as created_at or view_count), and
// only when the body is distinctive enough that another
// identity would not legitimately receive it identical (a
// private-looking field, or several substantive fields; a
// lone {"role":"user"} proves nothing). A refusal —
// 401/403/404, a soft-200 error body, an empty/filtered
// result — is enforced, unless the refusal body itself
// carries data-shaped content or a substantive owner string
// value, which is inconclusive: a partial leak under a
// refusal shape must not be reported as enforced.
// Everything else (5xx, redirects, a different-but-unproven
// 2xx body, an invalid owner baseline, a body too large to
// parse) is inconclusive: the observation cannot decide,
// and this package says so rather than guessing.
//
// Read replays only: neither judge takes a method or
// action, so both judge recorded READ responses (a GET or
// read-only query replayed cross-identity; batch element
// outcomes from read probes). A cross-identity write or
// delete returning 204 or {"success":true} reads here as
// enforced-empty, which proves nothing about write
// authorisation — the write may well have landed. Callers
// must verify write/delete authorisation by observed state
// change, never by feeding the write response to this
// package.
//
// Pure and offline: inputs are status/body pairs, outputs
// are values; no network I/O, inputs never mutated. This
// package is a judge over recorded responses, not a probe:
// it sends nothing.
package soft200

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Verdict is the enforcement classification of one
// cross-identity response against the owner's baseline.
type Verdict string

const (
	// Enforced: the cross-identity request was refused or
	// returned no owner data (hard refusal status, soft-200
	// error body, or empty/filtered result).
	Enforced Verdict = "enforced"
	// Bypassed: deterministic proof the cross identity
	// received the owner's private data (canary marker, or
	// a body identical to the owner's after normalisation).
	Bypassed Verdict = "bypassed"
	// Inconclusive: the observation cannot decide.
	Inconclusive Verdict = "inconclusive"
)

// Rule names the deterministic rule that decided.
const (
	RuleCanaryMarker    = "canary_marker_match"
	RuleIdenticalBody   = "identical_private_body"
	RuleRefusedStatus   = "refused_status"
	RuleSoft200Error    = "soft200_error_body"
	RuleEmptyResult     = "empty_result"
	RuleNoDataEnvelope  = "no_data_envelope"
	RuleInvalidBaseline = "invalid_owner_baseline"
	RuleServerError     = "server_error"
	RuleRedirect        = "redirect"
	RuleTransportError  = "transport_error"
	RuleUnproven2xx     = "unproven_2xx"
	RulePartialData     = "partial_data_with_errors"
	RuleBodyTooLarge    = "body_too_large"
	RuleAmbiguous4xx    = "ambiguous_4xx"
	// RuleWeakCanary: the supplied canary matched but is
	// shorter than MinCanaryLength, low-entropy, or only
	// glued inside a longer token, so the match is not
	// proof (review 2026-12-22 R1; adversarial review
	// 2026-12-23).
	RuleWeakCanary = "weak_canary_marker"
	// RuleRefusalWithData: a 401/403/404 whose body carries
	// data-shaped content; a partial leak under a refusal
	// status cannot be ruled out (review 2026-12-22 R2).
	RuleRefusalWithData = "refusal_status_with_data_body"
	// RuleOwnerDataInRefusal: a refusal-shaped body that
	// nevertheless contains a substantive owner string
	// value (review 2026-12-22 R2/R3).
	RuleOwnerDataInRefusal = "owner_data_in_refusal_body"
	// RuleCanaryDeclaredPublic: a strong canary match in
	// an object that declares itself public/shared, so
	// legitimate access cannot be excluded (review
	// 2026-12-28b).
	RuleCanaryDeclaredPublic = "canary_in_declared_public_object"
)

// MinCanaryLength is the minimum canary length, in
// characters after trimming surrounding space, for a canary
// match to count as proof. A shorter marker ("a", " true "
// trimmed to "true") substring-matches generic bodies, so a
// match is reported inconclusive with RuleWeakCanary
// instead of bypassed. Plant a unique, high-entropy marker
// well above this floor; the floor only rejects markers
// that cannot possibly be distinctive.
const MinCanaryLength = 8

// MaxParseBytes caps JSON parsing/normalisation. The canary
// scan and raw-equality check always cover the full body
// (both are linear scans), but a body past this cap is not
// parsed: if nothing else decides, the verdict is
// inconclusive rather than a guess from a truncated parse.
const MaxParseBytes = 1 << 20 // 1 MiB

// maxDepth bounds recursive walks over parsed JSON so a
// deeply nested adversarial body cannot exhaust the stack.
const maxDepth = 200

// Response is one recorded response: status and body.
type Response struct {
	Status int
	Body   string
}

// Input is everything JudgeEnforcement may look at. Owner
// is the known-good baseline (the owner fetching its own
// object); Cross is the same READ request replayed as
// another identity — read replays only, never a write or
// delete response (see the package doc). Canary is the
// owner's registered marker planted in the object, or ""
// when none was planted; it must be a unique marker of at
// least MinCanaryLength characters to count as proof.
type Input struct {
	Owner  Response
	Cross  Response
	Canary string
}

// Result is the verdict plus the rule and a human reason.
// Soft200 is true when the cross response carried a 2xx
// status with an error/empty body — the exact shape a
// status/length comparator would misread as a bypass.
type Result struct {
	Verdict Verdict
	Rule    string
	Reason  string
	Soft200 bool
}

// JudgeEnforcement classifies the cross-identity response.
//
// Order is proof-strength first: canary, then baseline
// validity, then refusal status, then body shape, then
// identical-body proof. An error-shaped body is never a
// bypass — but a canary inside an error-shaped body still
// is, because the marker itself is the leaked private data
// (e.g. echoed into an error message), and legit data that
// merely carries an "error" field alongside real fields is
// not error-shaped at all.
func JudgeEnforcement(in Input) Result {
	// 1. Canary: proof regardless of status or body shape,
	// but only if the marker is long enough to be
	// distinctive (review 2026-12-22 R1: canary "a" or
	// " true " substring-matches almost any body). A weak
	// canary that matches is remembered and reported
	// inconclusive below, after identical-body proof has
	// had its chance to decide independently; it is never
	// silently ignored into an enforced verdict, because
	// the body may in fact carry the planted marker.
	weakCanaryReason := ""
	if canary := strings.TrimSpace(in.Canary); canary != "" {
		proofMatch := containsCanary(in.Cross.Body, canary)
		anyMatch := proofMatch || containsCanarySubstring(in.Cross.Body, canary)
		switch {
		case proofMatch &&
			utf8.RuneCountInString(canary) >= MinCanaryLength &&
			!weakCanaryEntropy(canary):
			// Review 2026-12-28b: the canary proves the
			// cross identity RECEIVED the marker, not
			// that receipt was unauthorised. When the
			// served object itself declares itself
			// public/shared (either body), legitimate
			// access cannot be excluded — the same
			// downgrade identical-body proof already
			// honours — so the verdict is inconclusive,
			// never a manufactured bypass. The check is
			// scoped to the served object: a public
			// sub-object beside a private canary, or a
			// public flag in an error envelope echoing
			// the canary, does not downgrade.
			if declaredPublicServedObject(in.Owner.Body) ||
				declaredPublicServedObject(in.Cross.Body) {
				return Result{Inconclusive, RuleCanaryDeclaredPublic,
					"cross-identity body contains the owner's canary marker, but the served object declares itself public, shared or org-visible; legitimate access cannot be excluded", false}
			}
			return Result{Bypassed, RuleCanaryMarker,
				"cross-identity body contains the owner's canary marker", false}
		case anyMatch &&
			utf8.RuneCountInString(canary) < MinCanaryLength:
			weakCanaryReason = "cross-identity body contains the supplied canary, but the canary is shorter than " +
				strconv.Itoa(MinCanaryLength) + " characters and a marker that short matches generic bodies, so the match is not proof; plant a unique marker of at least " +
				strconv.Itoa(MinCanaryLength) + " characters (longer and high-entropy preferred) and re-probe"
		case anyMatch && weakCanaryEntropy(canary):
			// Adversarial review 2026-12-23: length alone
			// is not entropy. "password", "username",
			// "aaaaaaaa" and "12345678" are all at least
			// MinCanaryLength long and all match generic
			// bodies (a field name in an error, an ID, a
			// repeated-character placeholder), so a match
			// manufactured a bypass from boilerplate.
			weakCanaryReason = "cross-identity body contains the supplied canary, but the canary is low-entropy (a plain word, all digits, or near-repeated characters) and matches generic bodies, so the match is not proof; plant a unique high-entropy marker mixing letters, digits and separators and re-probe"
		case anyMatch:
			// Wave 3B: a pure-alphanumeric marker found only
			// glued inside a longer token (a hash/ID that
			// happens to contain it) is not proof either.
			weakCanaryReason = "cross-identity body contains the supplied canary only as a substring of a longer token, which a hash or ID can contain by coincidence, so the match is not proof; plant a marker with separators or higher entropy and re-probe"
		}
	}

	// 2. Baseline: without a known-good owner response
	// (2xx, non-empty, not error-shaped) nothing else can
	// be interpreted — a 403 against a broken baseline
	// proves nothing about enforcement.
	if ok, why := validBaseline(in.Owner); !ok {
		return Result{Inconclusive, RuleInvalidBaseline,
			"owner baseline is not a known-good response: " + why, false}
	}

	// Identical-body proof also wins over status: a 403/500
	// page that nevertheless carries the owner's exact
	// private body has leaked it. (Generic bodies prove
	// nothing; see distinctiveBody.)
	if identicalPrivateBody(in.Owner.Body, in.Cross.Body) {
		// Review 2026-12-27: a public/shared/org-visible
		// object is identical by design, and a body
		// beside 204/304/3xx/5xx is not a served object.
		if declaredSharedOrPublic(in.Cross.Body) ||
			declaredSharedOrPublic(in.Owner.Body) {
			return Result{Inconclusive, RuleUnproven2xx,
				"identical body declares itself public, shared or org-visible; legitimate access cannot be excluded", false}
		}
		if in.Cross.Status == 204 || in.Cross.Status == 205 ||
			in.Cross.Status == 304 ||
			(in.Cross.Status >= 300 && in.Cross.Status < 400) ||
			in.Cross.Status >= 500 || in.Cross.Status < 200 {
			return Result{Inconclusive, RuleUnproven2xx,
				"identical body beside a status that does not serve an object; inconsistent evidence record", false}
		}
		return Result{Bypassed, RuleIdenticalBody,
			"cross-identity body is identical to the owner's after masking rotating fields", false}
	}

	if weakCanaryReason != "" {
		return Result{Inconclusive, RuleWeakCanary, weakCanaryReason, false}
	}

	status := in.Cross.Status
	switch {
	case status <= 0 || status > 599:
		return Result{Inconclusive, RuleTransportError,
			"cross-identity request produced no usable HTTP status", false}
	case status < 200:
		// 1xx is an interim response, not a final one; it
		// must not fall through to the 2xx body-shape switch.
		return Result{Inconclusive, RuleTransportError,
			"cross-identity request returned interim status " + strconv.Itoa(status) + "; final response not observed", false}
	case status == 401 || status == 403 || status == 404:
		// A refusal status does not win over a data-carrying
		// body (review 2026-12-22 R2): canary and
		// identical-body proof already had their chance
		// above, so what remains is a possible partial leak
		// — inconclusive, never enforced. Short plain-text
		// and HTML refusal pages (WAF shape) stay enforced.
		if ownerDataInBody(in.Owner.Body, in.Cross.Body) {
			return Result{Inconclusive, RuleOwnerDataInRefusal,
				"cross-identity request refused with status " + strconv.Itoa(status) +
					" but the body contains a substantive owner string value; a partial leak under a refusal status cannot be ruled out", false}
		}
		if refusalBodyCarriesData(in.Cross.Body) {
			return Result{Inconclusive, RuleRefusalWithData,
				"cross-identity request refused with status " + strconv.Itoa(status) +
					" but the body carries data-shaped content that is not proven to be the owner's; a partial leak under a refusal status cannot be ruled out", false}
		}
		return Result{Enforced, RuleRefusedStatus,
			"cross-identity request refused with status " + strconv.Itoa(status), false}
	case status >= 300 && status < 400:
		return Result{Inconclusive, RuleRedirect,
			"cross-identity request redirected (status " + strconv.Itoa(status) + "); target not observed", false}
	case status >= 500:
		return Result{Inconclusive, RuleServerError,
			"cross-identity request failed with server status " + strconv.Itoa(status), false}
	case status >= 400:
		// Other 4xx (400/409/422...) may be validation of a
		// malformed replay rather than an ownership check.
		// Only an authorisation-shaped error body decides.
		if shapeOf(in.Cross.Body) == shapeError && authzShaped(in.Cross.Body) {
			if ownerDataInBody(in.Owner.Body, in.Cross.Body) {
				return Result{Inconclusive, RuleOwnerDataInRefusal,
					"cross-identity request refused with status " + strconv.Itoa(status) +
						" and an authorisation error body, but the body contains a substantive owner string value; a partial leak cannot be ruled out", false}
			}
			return Result{Enforced, RuleRefusedStatus,
				"cross-identity request refused with status " + strconv.Itoa(status) + " and an authorisation error body", false}
		}
		return Result{Inconclusive, RuleAmbiguous4xx,
			"cross-identity request returned status " + strconv.Itoa(status) + ", which may be validation rather than an ownership refusal", false}
	}

	// 3. 2xx: the body shape decides. An error/empty/no-data
	// shape that nevertheless contains a substantive owner
	// string value (e.g. "Access denied to <owner's private
	// title>") is inconclusive, not enforced (R2/R3).
	shape := shapeOf(in.Cross.Body)
	if shape == shapeError || shape == shapeEmpty || shape == shapeNoData ||
		shape == shapePartial {
		if ownerDataInBody(in.Owner.Body, in.Cross.Body) {
			return Result{Inconclusive, RuleOwnerDataInRefusal,
				"cross-identity request returned 2xx with a refusal-shaped body that contains a substantive owner string value; a partial leak cannot be ruled out", true}
		}
	}
	switch shape {
	case shapeError:
		return Result{Enforced, RuleSoft200Error,
			"cross-identity request returned 2xx with an error body (soft-200 refusal)", true}
	case shapeEmpty:
		return Result{Enforced, RuleEmptyResult,
			"cross-identity request returned an empty result while the owner received data; this judges the read response only and does not prove write/delete authorisation", true}
	case shapeNoData:
		return Result{Enforced, RuleNoDataEnvelope,
			"cross-identity request returned a success envelope carrying no data; this judges the read response only and does not prove write/delete authorisation", true}
	case shapePartial:
		return Result{Inconclusive, RulePartialData,
			"cross-identity body carries both errors and data (e.g. partial GraphQL response); data is not proven to be the owner's", true}
	case shapeTooLarge:
		return Result{Inconclusive, RuleBodyTooLarge,
			"cross-identity body exceeds the parse cap and no canary or identical-body proof was found in it", false}
	default:
		return Result{Inconclusive, RuleUnproven2xx,
			"cross-identity request returned a 2xx data body that is neither the owner's nor an error; ownership of the returned data is unproven", false}
	}
}

// IsSoft200Error reports whether a response is the soft-200
// shape: a 2xx status carrying an error body. Exported for
// callers triaging recorded traffic without a baseline.
func IsSoft200Error(r Response) bool {
	return is2xx(r.Status) && shapeOf(r.Body) == shapeError
}

func is2xx(status int) bool { return status >= 200 && status < 300 }

// validBaseline reports whether the owner response can
// serve as the known-good reference, and why not if not.
func validBaseline(owner Response) (bool, string) {
	if !is2xx(owner.Status) {
		return false, "owner status " + strconv.Itoa(owner.Status) + " is not 2xx"
	}
	switch shapeOf(owner.Body) {
	case shapeError:
		return false, "owner body is error-shaped"
	case shapeEmpty, shapeNoData:
		return false, "owner body carries no data"
	case shapeTooLarge:
		// A huge owner body can still anchor canary and
		// raw-equality proof, both handled before shape
		// checks on the cross body. It is a usable baseline.
		return true, ""
	default:
		return true, ""
	}
}

// --- body shape -------------------------------------------------

type bodyShape int

const (
	shapeData     bodyShape = iota // carries (putative) object data
	shapeError                     // error envelope, no data
	shapeEmpty                     // {}, [], null, empty wrapper, blank
	shapeNoData                    // success envelope with no data payload
	shapePartial                   // errors AND data (partial GraphQL)
	shapeTooLarge                  // past MaxParseBytes, unparsed
)

// shapeOf classifies a response body. Non-JSON text is data
// unless it is a short plain-text refusal ("Forbidden",
// "Access denied", ...), which some APIs serve with a 200.
func shapeOf(body string) bodyShape {
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if trimmed == "" {
		return shapeEmpty
	}
	if len(body) > MaxParseBytes {
		// Sniff only a bounded prefix for an unmistakable
		// error envelope start; anything else stays
		// undecided. The prefix is never trusted as proof
		// of data, and a data payload inside it defeats the
		// error sniff (see looksLikeErrorHead).
		head := trimmed
		if len(head) > 65536 {
			head = head[:65536]
		}
		if looksLikeErrorHead(head) {
			return shapeError
		}
		return shapeTooLarge
	}
	v, ok := parseJSON(trimmed)
	if !ok {
		if plainTextRefusal(trimmed) {
			return shapeError
		}
		// HTML refusal pages served with a 200 (login
		// wall, WAF/captcha block, maintenance, meta
		// refresh to login) and empty SPA shells
		// (2026-12-26), each guarded by low
		// non-boilerplate visible content so a data
		// page with a header login form stays data.
		if shape, isRefusal := htmlRefusalShape(trimmed); isRefusal {
			return shape
		}
		return shapeData
	}
	// Duplicate object keys make the body ambiguous across
	// readers (wave 12C): last-wins parsing reads
	// {"error":"forbidden","data":{...private...},"data":null}
	// as a clean refusal while a first-wins reader sees the
	// private payload. An ambiguous body is never a clean
	// error/empty/no-data shape; it is data-shaped, so the
	// verdict fails safe to inconclusive. (Identical-body
	// proof already rejected duplicate keys in wave 3B.)
	if (trimmed[0] == '{' || trimmed[0] == '[') &&
		hasDuplicateJSONKeys(trimmed) {
		return shapeData
	}
	return shapeOfValue(v, 0)
}

func shapeOfValue(v any, depth int) bodyShape {
	if depth > maxDepth {
		return shapeData // undecidable; never error/empty
	}
	switch t := v.(type) {
	case nil:
		return shapeEmpty
	case map[string]any:
		return shapeOfObject(t, depth)
	case []any:
		if len(t) == 0 {
			return shapeEmpty
		}
		// An array is an error/empty result only if every
		// element is; one data element makes it data.
		allError, allEmpty := true, true
		for _, el := range t {
			switch shapeOfValue(el, depth+1) {
			case shapeError:
				allEmpty = false
			case shapeEmpty, shapeNoData:
				allError = false
			default:
				return shapeData
			}
		}
		if allError {
			return shapeError
		}
		if allEmpty {
			return shapeEmpty
		}
		return shapeError // mix of errors and empties, no data
	case string:
		if strings.TrimSpace(t) == "" {
			return shapeEmpty
		}
		if plainTextRefusal(strings.TrimSpace(t)) {
			return shapeError
		}
		return shapeData
	default: // bool, number
		return shapeData
	}
}

// metaKeys are envelope/bookkeeping keys. An object whose
// keys are all meta keys carries no object data; any other
// key means real fields are present and the object is data,
// however error-flavoured one field looks. Keys are compared
// folded (see foldKey), so separators/case do not matter.
var metaKeys = map[string]bool{
	"error": true, "errors": true, "err": true, "fault": true,
	"message": true, "msg": true, "detail": true, "details": true,
	"title": true, "type": true, "typename": true, "code": true,
	"status": true, "statuscode": true, "success": true, "ok": true,
	"data": true, "result": true, "results": true, "items": true,
	"records": true, "payload": true, "content": true, "value": true,
	"entries": true, "rows": true, "list": true, "response": true,
	"embedded": true,
	"total":    true, "count": true,
	"timestamp": true, "path": true, "traceid": true,
	"requestid": true, "correlationid": true, "instance": true,
	"errorscode": true, "errorcode": true, "errordescription": true,
	// Pagination / structured bookkeeping (wave 12C): Spring
	// Page, OData and JSON:API/HAL-style envelopes. The
	// structured values are content-checked in
	// metaContentPresent, so private content cannot hide
	// under meta/pagination/pageable/sort/links/extensions.
	"page": true, "perpage": true, "pagesize": true,
	"totalpages": true, "totalelements": true,
	"numberofelements": true, "number": true, "size": true,
	"offset": true, "limit": true, "hasnext": true,
	"hasprevious": true, "first": true, "last": true,
	"empty": true, "meta": true, "pagination": true,
	"pageable": true, "sort": true, "links": true,
	"extensions": true, "@odatacontext": true,
	// Real error-envelope bookkeeping (lane D 2026-12-31):
	// GitHub documentation_url, Twilio more_info, and the
	// reason/cause/hint spellings read as data before, so
	// a clean refusal judged inconclusive. Their values
	// are content-checked in metaContentPresent, so
	// private prose cannot hide under them.
	"documentationurl": true, "moreinfo": true,
	"reason": true, "cause": true, "hint": true,
}

// wrapperKeys hold the payload in envelope-style APIs:
// data/result/payload (generic), items/results/records/
// entries/rows/list (collections), content (Spring Page),
// value (OData), response (wrapped RPC-style replies),
// embedded (HAL _embedded).
var wrapperKeys = []string{
	"data", "result", "payload", "items", "results", "records",
	"content", "value", "entries", "rows", "list", "response",
	"embedded",
}

func shapeOfObject(obj map[string]any, depth int) bodyShape {
	if len(obj) == 0 {
		return shapeEmpty
	}
	// Keys are visited in sorted order and each nested
	// object's shape is computed exactly once and cached by
	// folded key. Two review findings (2026-12-22) force
	// this: building folded by map iteration made the
	// verdict nondeterministic when keys fold together
	// ({"data":{...},"Data":null} flipped enforced /
	// inconclusive run to run), and re-walking the payload
	// subtree at every wrapper level made the walk
	// exponential in nesting depth (a 217-byte body nested
	// 20 deep took ~1.9s; depth 28 would take minutes).
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	folded := make(map[string]any, len(obj))
	childShape := make(map[string]bodyShape, len(obj))
	// Folded-key collisions (wave 12C): {"data":null,
	// "DATA":{...private...}} sorts DATA first, so the null
	// wins the folded map and the private payload vanishes
	// from every later check — a clean no-data verdict over
	// a body carrying data. Whether a colliding value
	// carries data is decided during this single walk,
	// reusing the cached child shape for object values:
	// re-walking colliding subtrees after the loop is
	// exponential when every nesting level collides (the
	// same blow-up the childShape cache exists to prevent;
	// found by fuzzing this wave). The sorted winner still
	// decides when no colliding value carries data, so the
	// verdict stays deterministic.
	foldCount := make(map[string]int, len(obj))
	collisionData := false
	// All-nullish object ({"user":null,"posts":[]}, the
	// GraphQL data payload of a refused field) is empty
	// whatever its keys. false/0 are values, not nullish.
	// A lone __typename beside nullish fields is GraphQL
	// bookkeeping, not data (wave 12C).
	allNullish := true
	for _, k := range keys {
		v := obj[k]
		fk := foldKey(k)
		collides := foldCount[fk] > 0
		if collides && !collisionData {
			// The value about to be overwritten: judge it
			// from the cached child shape (objects), a
			// cheap string check, or one array walk —
			// array subtrees are not walked elsewhere in
			// this loop, so the walk stays linear.
			if s, ok := childShape[fk]; ok {
				collisionData = s == shapeData || s == shapePartial
			} else {
				collisionData = collisionCarriesData(folded[fk], depth)
			}
		}
		foldCount[fk]++
		folded[fk] = v
		// A later key folding to the same name replaces the
		// value, so any cached shape for the earlier value
		// must not survive it.
		delete(childShape, fk)
		switch t := v.(type) {
		case nil:
		case string:
			if fk != "typename" && strings.TrimSpace(t) != "" {
				allNullish = false
			}
		case []any:
			if len(t) != 0 {
				allNullish = false
			}
		case map[string]any:
			s := shapeOfValue(t, depth+1)
			childShape[fk] = s
			if s != shapeEmpty {
				allNullish = false
			}
			if collides && (s == shapeData || s == shapePartial) {
				collisionData = true
			}
		default:
			allNullish = false
		}
		if collides && !collisionData {
			if _, isMap := v.(map[string]any); !isMap {
				collisionData = collisionCarriesData(v, depth)
			}
		}
	}
	if allNullish {
		return shapeEmpty
	}
	// A colliding folded key whose losing value carries
	// data (wave 12C) defeats any clean refusal/empty
	// reading of the winner: partial beside an error
	// indicator, data otherwise — never enforced.
	if collisionData {
		if hasErrorIndicator(folded) {
			return shapePartial
		}
		return shapeData
	}
	// shapeOfFolded returns the shape of a folded key's
	// value, reusing the cached walk for nested objects.
	shapeOfFolded := func(fk string, v any) bodyShape {
		if s, ok := childShape[fk]; ok {
			return s
		}
		return shapeOfValue(v, depth+1)
	}

	// GraphQL: errors array decides by what data holds.
	if errs, present := folded["errors"]; present && nonEmptyValue(errs) {
		data, hasData := folded["data"]
		dataShape := shapeEmpty
		if hasData {
			dataShape = shapeOfFolded("data", data)
		}
		if !hasData || dataShape == shapeEmpty || dataShape == shapeNoData {
			// Still error-shaped only if no other data
			// fields ride along — including private
			// content hiding in meta fields (R3).
			if onlyMetaKeys(folded) && !metaContentPresent(folded) {
				return shapeError
			}
			return shapePartial
		}
		return shapePartial
	}

	if !onlyMetaKeys(folded) {
		return shapeData
	}

	// All-meta object: look at the payload wrapper, if any.
	for _, wk := range wrapperKeys {
		payload, present := folded[wk]
		if !present {
			continue
		}
		// A bool or boilerplate-string payload
		// ({"success":true,"data":true}, {"result":"ok"})
		// is an outcome spelling, not object data (wave
		// 12C); a substantive string or a number payload
		// stays data.
		if _, isBool := payload.(bool); isBool {
			continue
		}
		if s, isStr := payload.(string); isStr &&
			genericEnvelopeText(strings.TrimSpace(s)) {
			continue
		}
		switch shapeOfFolded(wk, payload) {
		case shapeData, shapePartial:
			// Payload carries data. An error indicator
			// alongside real payload data is partial,
			// not a clean refusal.
			if hasErrorIndicator(folded) {
				return shapePartial
			}
			return shapeData
		case shapeError:
			return shapeError
		}
		// Empty payload: fall through to indicator checks.
	}

	// Apigee-style fault envelope (wave 12C):
	// {"fault":{"faultstring":"Access denied","detail":{...}}}
	// is an error envelope, unless the faultstring carries
	// substantive extra content beyond the refusal.
	if fault, present := folded["fault"]; present {
		if fo, isObj := fault.(map[string]any); isObj {
			for k, v := range fo {
				if foldKey(k) != "faultstring" {
					continue
				}
				if s, isStr := v.(string); isStr &&
					strings.TrimSpace(s) != "" {
					if utf8.RuneCountInString(strings.TrimSpace(s)) >= 32 &&
						nonGenericWordCount(s) >= 3 {
						return shapePartial
					}
					if metaContentPresent(folded) {
						return shapePartial
					}
					return shapeError
				}
			}
		}
	}

	// All-meta keys do not guarantee no content (review
	// 2026-12-22 R3): {"message":"<private>","code":200},
	// {"title":"<private>","type":"..."} and
	// {"status":"active","count":5} carry private content
	// in meta fields. Substantive meta content is data;
	// alongside an error indicator it is partial, never a
	// clean refusal.
	if metaContentPresent(folded) {
		if hasErrorIndicator(folded) {
			return shapePartial
		}
		return shapeData
	}
	if hasErrorIndicator(folded) {
		// A refusal phrase inside a longer message with
		// substantive extra content ("Access denied to
		// <private title>") is partial, not a clean
		// refusal (R3).
		if errorMessageExtraContent(folded) {
			return shapePartial
		}
		return shapeError
	}
	// No error indicator and no payload: a bare success
	// envelope ({"success":true}, {"status":"ok"},
	// {"data":null}) or a lone message. A lone non-error
	// message may itself be private content, so it is data;
	// anything else carries nothing.
	if msg, present := folded["message"]; present && len(folded) == 1 {
		if s, isStr := msg.(string); isStr && strings.TrimSpace(s) != "" {
			return shapeData
		}
	}
	if msg, present := folded["msg"]; present && len(folded) == 1 {
		if s, isStr := msg.(string); isStr && strings.TrimSpace(s) != "" {
			return shapeData
		}
	}
	return shapeNoData
}

// collisionCarriesData reports whether one value of a
// folded-key collision carries data the folded winner may
// hide (wave 12C): a substantive non-boilerplate string, or
// a data/partial-shaped structure. Bool/number/null/empty
// spellings ({"success":false,"Success":true}) carry
// nothing and keep the deterministic winner.
func collisionCarriesData(v any, depth int) bool {
	switch t := v.(type) {
	case string:
		trimmed := strings.TrimSpace(t)
		return utf8.RuneCountInString(trimmed) >= 4 &&
			!genericEnvelopeText(trimmed) &&
			!plainTextRefusal(trimmed)
	case map[string]any, []any:
		s := shapeOfValue(v, depth+1)
		return s == shapeData || s == shapePartial
	default:
		return false
	}
}

func onlyMetaKeys(folded map[string]any) bool {
	for k := range folded {
		if !metaKeys[k] {
			return false
		}
	}
	return true
}

// hasErrorIndicator reports a strong error signal in an
// all-meta object: a non-empty error/errors value,
// success/ok explicitly false, an error status/code, or an
// authorisation/not-found message. A bare "error" word in a
// message is deliberately not enough on its own.
func hasErrorIndicator(folded map[string]any) bool {
	if strongErrorIndicator(folded) {
		return true
	}
	for _, k := range []string{"message", "msg", "detail", "details", "title", "errordescription"} {
		if s, isStr := folded[k].(string); isStr && authzOrErrorPhrase(s) {
			return true
		}
	}
	return false
}

// strongErrorIndicator is hasErrorIndicator without the
// message-phrase signal: an explicit error value,
// success/ok false, or an error status/code.
func strongErrorIndicator(folded map[string]any) bool {
	for _, k := range []string{"error", "errors", "err"} {
		if v, present := folded[k]; present && nonEmptyValue(v) {
			// {"error": false} / {"error": 0} are success
			// spellings in some APIs, not errors; so are
			// the string spellings "false"/"0"/"none"
			// (wave 12C).
			if b, isBool := v.(bool); isBool && !b {
				continue
			}
			if n, isNum := v.(json.Number); isNum && (n.String() == "0" || n.String() == "0.0") {
				continue
			}
			if s, isStr := v.(string); isStr {
				switch foldKey(s) {
				case "false", "0", "none", "null":
					continue
				}
			}
			return true
		}
	}
	for _, k := range []string{"success", "ok"} {
		// false, 0 and "false"/"0" are all failure
		// spellings (wave 12C: {"success":"false",...}
		// and {"ok":0,...} beside a data payload are
		// partial, not clean data).
		switch v := folded[k].(type) {
		case bool:
			if !v {
				return true
			}
		case json.Number:
			if f, err := v.Float64(); err == nil && f == 0 {
				return true
			}
		case string:
			// Adversarial review 2026-12-23: "failed"/
			// "error" spellings beside a data payload
			// read as clean data instead of partial.
			switch foldKey(v) {
			case "false", "0", "no", "failed", "failure",
				"error", "denied", "forbidden",
				"unauthorized", "unauthorised", "notfound":
				return true
			}
		}
	}
	for _, k := range []string{"code", "statuscode", "errorcode", "errorscode"} {
		if v, present := folded[k]; present && errorCodeValue(v) {
			return true
		}
	}
	if s, isStr := folded["status"].(string); isStr && errorWord(s) {
		return true
	}
	if n, isNum := folded["status"].(json.Number); isNum && errorCodeValue(n) {
		return true
	}
	return false
}

// genericEnvelopeWords are words that appear in envelope /
// refusal boilerplate. A meta text value made only of these
// words ("created successfully", "document not found",
// "you do not have permission") is boilerplate; any other
// word makes it potential private content (R3).
var genericEnvelopeWords = map[string]bool{
	"a": true, "an": true, "the": true, "to": true, "of": true, "as": true,
	"for": true, "you": true, "your": true, "do": true,
	"does": true, "not": true, "no": true, "have": true,
	"has": true, "is": true, "are": true, "was": true,
	"permission": true, "permissions": true, "access": true,
	"denied": true, "forbidden": true, "unauthorized": true,
	"unauthorised": true, "authorized": true, "authorised": true,
	"allowed": true, "authentication": true, "login": true,
	"required": true, "invalid": true, "token": true,
	"session": true, "expired": true, "error": true,
	"errors": true, "failed": true, "failure": true,
	"internal": true, "server": true, "something": true,
	"went": true, "wrong": true, "request": true,
	"operation": true, "resource": true, "object": true,
	"record": true, "data": true, "found": true, "exists": true,
	"exist": true, "success": true, "successful": true,
	"successfully": true, "ok": true, "okay": true,
	"created": true, "updated": true, "deleted": true,
	"completed": true, "complete": true, "done": true,
	"document": true, "documents": true, "item": true,
	"items": true, "result": true, "results": true,
	"status": true, "code": true, "message": true,
	"please": true, "try": true, "again": true, "later": true,
	"unavailable": true, "service": true, "account": true,
	"user": true, "users": true, "owner": true, "welcome": true,
	"back": true, "thank": true, "thanks": true, "hello": true,
	"this": true, "that": true, "with": true, "from": true,
	"belong": true, "belongs": true, "another": true,
	"insufficient": true, "permitted": true, "only": true,
	// Error-envelope boilerplate (adversarial review
	// 2026-12-23): words from clean refusal/validation
	// messages ("the requested document could not be
	// found", "cannot query field", "enter a valid ...")
	// so error-field prose checks below do not turn clean
	// refusals into partial data.
	"be": true, "cannot": true, "could": true,
	// Framework refusal boilerplate (2026-12-26):
	// Laravel "Unauthenticated.", Rails "You need to
	// sign in or sign up before continuing."
	"unauthenticated": true, "need": true, "sign": true,
	"in": true, "or": true, "up": true, "before": true,
	"continuing": true, "continue": true,
	"requested": true, "query": true, "field": true,
	"fields": true, "validation": true, "submitted": true,
	"credentials": true, "provided": true,
	"privileges": true, "enter": true, "valid": true,
	"action": true, "were": true,
}

// envelopeWords tokenises s into lower-case alphanumeric
// words.
func envelopeWords(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
}

// genericEnvelopeText reports whether every word in s is
// envelope boilerplate. Text with no words (punctuation,
// non-Latin script) is not boilerplate by this test alone;
// callers combine it with a length threshold.
func genericEnvelopeText(s string) bool {
	words := envelopeWords(s)
	if len(words) == 0 {
		return false
	}
	for _, w := range words {
		if !genericEnvelopeWords[w] {
			return false
		}
	}
	return true
}

// nonGenericWordCount counts words outside the boilerplate
// set.
func nonGenericWordCount(s string) int {
	n := 0
	for _, w := range envelopeWords(s) {
		if !genericEnvelopeWords[w] {
			n++
		}
	}
	return n
}

// metaContentPresent reports private-looking content hiding
// in meta fields of an all-meta object (R3): a substantive
// non-boilerplate message/title/detail string, a structured
// detail/message value, a resource-state status/code
// ("active", "PENDING") rather than an envelope outcome, or
// a positive count/total with no payload. Envelope values
// ({"success":true}, {"status":"ok"}, {"code":200},
// {"items":[],"total":0}) are not content.
func metaContentPresent(folded map[string]any) bool {
	for _, k := range []string{"message", "msg", "detail", "details", "title", "errordescription", "reason", "cause", "hint"} {
		v, present := folded[k]
		if !present {
			continue
		}
		switch t := v.(type) {
		case string:
			if utf8.RuneCountInString(strings.TrimSpace(t)) >= 8 &&
				!genericEnvelopeText(t) {
				return true
			}
		case map[string]any:
			if len(t) > 0 {
				return true
			}
		case []any:
			if len(t) > 0 {
				return true
			}
		case json.Number:
			// A numeric message/detail/title is not
			// envelope boilerplate (adversarial review
			// 2026-12-23: {"message":12345678} read as a
			// no-data envelope); it may be a leaked
			// numeric value. Zero is an outcome spelling.
			if f, err := t.Float64(); err == nil && f != 0 {
				return true
			}
		}
	}
	// Private prose hiding in the error value itself
	// (adversarial review 2026-12-23): message/detail/title
	// were content-checked but error/errors/err were not, so
	// {"error":"alice secret diary reminder for friday"},
	// the same under errors:[...] / errors:{...}, and a
	// nested {"error":{"message":"<private>"}} all read as
	// clean enforced refusals unless the text happened to
	// match an owner string exactly.
	if errorFieldContent(folded) {
		return true
	}
	// Prose in bookkeeping fields that never legitimately
	// carry prose (same review): a type/typename/timestamp/
	// trace-or-request-id/path/instance value with spaces
	// and substantive words is content, not bookkeeping.
	// URIs, ISO timestamps and UUIDs have no such prose and
	// stay clean; a slug path without spaces is an echo of
	// the requested resource and also stays clean.
	for _, k := range []string{
		"type", "typename", "timestamp", "traceid",
		"requestid", "correlationid", "path", "instance",
		"documentationurl", "moreinfo",
	} {
		if s, isStr := folded[k].(string); isStr &&
			strings.Contains(strings.TrimSpace(s), " ") &&
			utf8.RuneCountInString(strings.TrimSpace(s)) >= 16 &&
			alphaNonGenericWordCount(s) >= 3 {
			return true
		}
	}
	if s, isStr := folded["status"].(string); isStr {
		// String-typed numeric status (wave 12C):
		// "200" is a success envelope, "403" an error
		// code — neither is resource-state content.
		if f, ok := numericString(s); ok {
			if f != 0 && (f < 200 || f >= 300) && f < 400 {
				return true
			}
		} else {
			switch foldKey(s) {
			case "", "ok", "success", "successful", "true", "false",
				"error", "failed", "failure", "denied", "forbidden",
				"unauthorized", "unauthorised", "notfound":
			default:
				if !errorWord(s) {
					return true // resource state, e.g. "active"
				}
			}
		}
	}
	for _, k := range []string{"code", "statuscode"} {
		if s, isStr := folded[k].(string); isStr {
			if f, ok := numericString(s); ok {
				if f != 0 && (f < 200 || f >= 300) && f < 400 {
					return true
				}
				continue
			}
			switch foldKey(s) {
			case "", "ok", "success", "successful":
			default:
				if !errorWord(s) {
					return true // e.g. "PENDING"
				}
			}
		}
	}
	// A positive count/total beside an empty payload
	// asserts records exist; string-typed counts count
	// too (wave 12C: {"items":[],"total":"5"}).
	for _, k := range []string{
		"count", "total", "totalelements", "totalpages",
		"numberofelements",
	} {
		switch v := folded[k].(type) {
		case json.Number:
			if f, err := v.Float64(); err == nil && f > 0 {
				return true
			}
		case string:
			if f, ok := numericString(v); ok && f > 0 {
				return true
			}
		}
	}
	// Pagination scalars are bookkeeping only as
	// numbers/bools/numeric strings (wave 12C): a
	// substantive string under first/last/page/size is a
	// resource field ({"first":"Alice","last":"Smith"}
	// is a person, not a page envelope).
	for _, k := range []string{
		"page", "perpage", "pagesize", "number", "size",
		"offset", "limit", "hasnext", "hasprevious",
		"first", "last", "empty",
	} {
		switch v := folded[k].(type) {
		case string:
			trimmed := strings.TrimSpace(v)
			if _, ok := numericString(trimmed); ok {
				continue
			}
			switch foldKey(trimmed) {
			case "", "true", "false", "yes", "no":
				continue
			}
			if utf8.RuneCountInString(trimmed) >= 4 &&
				!genericEnvelopeText(trimmed) {
				return true
			}
		case map[string]any:
			if len(v) > 0 {
				return true
			}
		case []any:
			if len(v) > 0 {
				return true
			}
		}
	}
	// Structured bookkeeping (meta/pagination/pageable/
	// sort/links/extensions) must not hide private
	// content (wave 12C): a substantive prose string or a
	// positive nested total inside it is content. IDs,
	// URLs and code words are not.
	for _, k := range []string{
		"meta", "pagination", "pageable", "sort", "links",
		"extensions",
	} {
		if v, present := folded[k]; present &&
			structuredMetaContent(v, 0) {
			return true
		}
	}
	return false
}

// errorFieldContent reports substantive private-looking
// prose inside an error/errors/err/fault value, at any
// nesting (adversarial review 2026-12-23). Two shapes: a
// refusal phrase carrying substantive extra content
// ("Access denied to the secret diary of alice", the same
// thresholds as errorMessageExtraContent), or prose with
// no refusal phrase at all and at least four non-boilerplate
// words ("alice secret diary reminder for friday"). Clean
// refusal/validation messages stay clean: their words are
// boilerplate ("you do not have permission to access this
// resource", "the requested document could not be found",
// "cannot query field", "validation failed for the
// submitted request" all fall below the thresholds).
// Collection is bounded in strings visited and depth.
func errorFieldContent(folded map[string]any) bool {
	var strs []string
	var collect func(v any, depth int)
	collect = func(v any, depth int) {
		if depth > maxDepth || len(strs) >= 32 {
			return
		}
		switch t := v.(type) {
		case string:
			strs = append(strs, t)
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				collect(t[k], depth+1)
			}
		case []any:
			for _, el := range t {
				collect(el, depth+1)
			}
		}
	}
	for _, k := range []string{"error", "errors", "err", "fault"} {
		if v, present := folded[k]; present {
			collect(v, 0)
		}
	}
	for _, s := range strs {
		trimmed := strings.TrimSpace(s)
		if !strings.Contains(trimmed, " ") {
			continue // code word / single token, not prose
		}
		if authzOrErrorPhrase(trimmed) {
			if utf8.RuneCountInString(trimmed) >= 32 &&
				nonGenericWordCount(trimmed) >= 3 {
				return true
			}
			continue
		}
		if utf8.RuneCountInString(trimmed) >= 18 &&
			nonGenericWordCount(trimmed) >= 4 {
			return true
		}
	}
	return false
}

// alphaNonGenericWordCount counts all-letter words of at
// least three letters outside the boilerplate set, so
// numeric/date/UUID fragments do not count as prose.
func alphaNonGenericWordCount(s string) int {
	n := 0
	for _, w := range envelopeWords(s) {
		if len(w) < 3 || genericEnvelopeWords[w] {
			continue
		}
		alpha := true
		for i := 0; i < len(w); i++ {
			if w[i] < 'a' || w[i] > 'z' {
				alpha = false
				break
			}
		}
		if alpha {
			n++
		}
	}
	return n
}

// structuredMetaContent walks a structured bookkeeping
// value (wave 12C) for private-looking content: a prose
// string of at least 16 characters with spaces that is not
// envelope boilerplate, or a positive count/total. Token-
// and URL-shaped strings (request IDs, hrefs, cursors) have
// no spaces and do not count.
func structuredMetaContent(v any, depth int) bool {
	if depth > maxDepth {
		return true // undecidable is not clean bookkeeping
	}
	switch t := v.(type) {
	case string:
		trimmed := strings.TrimSpace(t)
		return utf8.RuneCountInString(trimmed) >= 16 &&
			strings.Contains(trimmed, " ") &&
			!genericEnvelopeText(trimmed)
	case map[string]any:
		for k, val := range t {
			switch foldKey(k) {
			case "count", "total", "totalelements",
				"totalpages", "numberofelements":
				switch n := val.(type) {
				case json.Number:
					if f, err := n.Float64(); err == nil && f > 0 {
						return true
					}
				case string:
					if f, ok := numericString(n); ok && f > 0 {
						return true
					}
				}
			}
			if structuredMetaContent(val, depth+1) {
				return true
			}
		}
	case []any:
		for _, el := range t {
			if structuredMetaContent(el, depth+1) {
				return true
			}
		}
	}
	return false
}

// errorMessageExtraContent reports a message-phrase-only
// error indicator whose message carries substantive content
// beyond the refusal phrase: "Access denied to <private
// title>" (R3). A strong indicator (explicit error value,
// success:false, error code) is a clean refusal signal and
// is not second-guessed here; substantive meta text
// alongside one is already partial via metaContentPresent.
func errorMessageExtraContent(folded map[string]any) bool {
	if strongErrorIndicator(folded) {
		return false
	}
	for _, k := range []string{"message", "msg", "detail", "details", "title", "errordescription"} {
		s, isStr := folded[k].(string)
		if isStr && authzOrErrorPhrase(s) &&
			utf8.RuneCountInString(strings.TrimSpace(s)) >= 32 &&
			nonGenericWordCount(s) >= 3 {
			return true
		}
	}
	return false
}

// nonEmptyValue: null, "", [], {} and false are empty.
func nonEmptyValue(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(t) != ""
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	case bool:
		return t
	default:
		return true
	}
}

// errorCodeValue: numeric >= 400, or a string code naming
// a refusal/failure. Success spellings (0, 200, "OK",
// "SUCCESS") are not errors.
func errorCodeValue(v any) bool {
	switch t := v.(type) {
	case json.Number:
		if f, err := t.Float64(); err == nil {
			return f >= 400
		}
	case string:
		// String-typed codes are common (wave 12C):
		// {"code":"403"} is an error code, not content.
		if f, ok := numericString(t); ok {
			return f >= 400
		}
		return errorWord(t)
	}
	return false
}

// numericString parses a string that is exactly a number
// ("403", " 200 ", "5.0"), for string-typed envelope
// code/count fields (wave 12C).
func numericString(s string) (float64, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(trimmed, 64)
	return f, err == nil
}

var errorWords = []string{
	"forbidden", "unauthorized", "unauthorised", "notfound",
	"not_found", "accessdenied", "access_denied", "denied",
	"permission", "error", "failed", "failure", "invalid",
	"exception", "refused", "rejected",
}

func errorWord(s string) bool {
	f := foldKey(s)
	for _, w := range errorWords {
		if strings.Contains(f, foldKey(w)) {
			return true
		}
	}
	return false
}

// authzOrErrorPhrase matches refusal phrasing in a message
// field. Phrases, not single generic words: "error" alone
// (e.g. a private note about an error report) must not turn
// content into a refusal.
var refusalPhrases = []string{
	"access denied", "permission denied", "not authorized",
	"not authorised", "unauthorized", "unauthorised",
	"forbidden", "not found", "does not exist", "doesn't exist",
	"no such", "authentication required", "login required",
	"invalid token", "token expired", "session expired",
	"insufficient permission", "do not have permission",
	"no permission", "not permitted", "permission required",
	"not allowed", "not the owner",
	"does not belong to you", "belongs to another",
	"something went wrong", "internal error", "server error",
	"request failed", "operation failed",
	// Framework spellings (2026-12-26).
	"unauthenticated", "credentials were not provided",
	"need to sign in", "sign in or sign up",
	"please sign in", "please log in", "sign in to continue",
	"log in to continue", "token has expired",
	"access token expired", "invalid token",
}

func authzOrErrorPhrase(s string) bool {
	// "invalid_token" is the OAuth spelling of the
	// "invalid token" phrase (2026-12-26).
	lower := strings.ReplaceAll(strings.ToLower(s), "_", " ")
	for _, p := range refusalPhrases {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

// authzShaped reports whether an error body specifically
// names an authorisation/not-found refusal (vs validation).
// Only error/message/code field values are examined, never
// the whole body (review 2026-12-22 R3: an ambiguous 4xx
// whose validation message mentioned a "permission" field
// — "permission field is required" — was read as an
// authorisation refusal). Strong phrases only: a bare
// "permission" is not enough.
func authzShaped(body string) bool {
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	v, ok := parseJSON(trimmed)
	if !ok {
		return plainTextRefusal(trimmed)
	}
	var vals []string
	collectAuthzStrings(v, 0, &vals)
	for _, s := range vals {
		if strongAuthzPhrase(s) {
			return true
		}
	}
	return false
}

// collectAuthzStrings gathers string values of
// error/message/code fields, recursing into nested
// objects/arrays to find them. Bounded in count and depth.
func collectAuthzStrings(v any, depth int, out *[]string) {
	if depth > maxDepth || len(*out) >= 64 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			val := t[k]
			switch foldKey(k) {
			case "error", "errors", "err", "message", "msg",
				"detail", "details", "title", "code", "status",
				"reason", "cause", "hint",
				"errorcode", "statuscode", "errorscode",
				"errordescription":
				collectStringValues(val, depth+1, out)
			default:
				collectAuthzStrings(val, depth+1, out)
			}
		}
	case []any:
		for _, el := range t {
			collectAuthzStrings(el, depth+1, out)
		}
	}
}

func collectStringValues(v any, depth int, out *[]string) {
	if depth > maxDepth || len(*out) >= 64 {
		return
	}
	switch t := v.(type) {
	case string:
		*out = append(*out, t)
	case map[string]any:
		// e.g. {"error":{"code":"FORBIDDEN","message":"..."}}
		collectAuthzStrings(t, depth+1, out)
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if s, isStr := t[k].(string); isStr && len(*out) < 64 {
				*out = append(*out, s)
			}
		}
	case []any:
		for _, el := range t {
			collectStringValues(el, depth+1, out)
		}
	}
}

// strongAuthzPhrase matches an explicit authorisation /
// authentication / not-found refusal phrase, or an exact
// refusal code word ("FORBIDDEN", "NOT_FOUND").
func strongAuthzPhrase(s string) bool {
	switch foldKey(s) {
	case "forbidden", "unauthorized", "unauthorised", "notfound",
		"accessdenied", "permissiondenied", "notauthorized",
		"notauthorised", "notallowed":
		return true
	}
	lower := strings.ToLower(s)
	for _, p := range []string{
		"access denied", "permission denied", "not authorized",
		"not authorised", "unauthorized", "unauthorised",
		"forbidden", "not found", "does not exist",
		"authentication required", "login required",
		"insufficient permission", "do not have permission",
		"no permission", "not permitted", "permission required",
		"not allowed", "not the owner", "does not belong to you",
		"belongs to another",
	} {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

// plainTextRefusal: a short non-JSON body that is nothing
// but a refusal phrase. Length-capped so a long private
// document merely containing the word "forbidden" is data.
func plainTextRefusal(s string) bool {
	if len(s) > 200 {
		return false
	}
	// Structured-looking text is never a plain refusal
	// (lane D 2026-12-31): a malformed JSON error
	// envelope ({"error":"forbidden"}]) contains a refusal
	// phrase but is undecidable evidence, not a refusal.
	if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
		return false
	}
	lower := strings.ToLower(strings.Trim(s, " \t\r\n.\"'"))
	switch lower {
	case "forbidden", "unauthorized", "unauthorised", "access denied",
		"permission denied", "not found", "404 not found",
		"403 forbidden", "401 unauthorized", "error", "denied":
		return true
	}
	return authzOrErrorPhrase(lower) && len(s) <= 80
}

// looksLikeErrorHead sniffs a bounded prefix of an
// oversized body for an error-envelope opening. Only used
// to avoid calling a giant error dump undecidable; never
// proof of data.
//
// The signal must be the FIRST key with a truthy error
// value (review 2026-12-22): a substring search over the
// head called {"error":null,"data":{...2 MiB of private
// data...}} an enforced soft-200 refusal, because the
// word "error" appeared in the first 4 KiB. A data payload
// anywhere in the sniffed prefix also defeats the sniff
// (R3): {"error":"forbidden","data":{...private...}} is
// undecidable (shapeTooLarge), not enforced. Anchoring
// still cannot see a payload beyond the prefix, so this
// remains a heuristic for giant error dumps, not proof —
// but a null/false/empty error value, a data-first
// envelope, or an error-plus-data envelope no longer trips
// it. A `"data":` spelling inside a giant error message
// string also defeats it, which fails safe to inconclusive.
// Wave 12C: the first key may also be success/ok false, an
// error status/code, a refusal message, or a fault
// envelope (any spacing), and any non-meta key carrying a
// truthy value in the prefix defeats the sniff, not just
// wrapper payloads.
func looksLikeErrorHead(head string) bool {
	s := strings.TrimSpace(strings.ToLower(head))
	if !strings.HasPrefix(s, "{") {
		return false
	}
	if headHasDataPayload(s) || headHasNonMetaKey(s) {
		return false
	}
	// First key decides (wave 12C: spacing/casing variants
	// of success/ok, and status/code/message-first error
	// envelopes, sniff the same as error-first).
	key, value, ok := headFirstKeyValue(s)
	if !ok {
		return false
	}
	switch foldKey(key) {
	case "error", "errors", "err":
		// Truthy error value only: a non-empty string,
		// true, an object, or a non-empty array. Success
		// spellings ("false", "0") are not errors.
		if strings.HasPrefix(value, `"false"`) ||
			strings.HasPrefix(value, `"0"`) ||
			strings.HasPrefix(value, `"none"`) {
			return false
		}
		return headValueTruthy(value)
	case "success", "ok":
		return strings.HasPrefix(value, "false") ||
			strings.HasPrefix(value, `"false"`) ||
			strings.HasPrefix(value, `"0"`) ||
			value == "0" || strings.HasPrefix(value, "0,") ||
			strings.HasPrefix(value, "0}")
	case "status", "code", "statuscode", "errorcode":
		// Numeric (or numeric-string) error code, or an
		// error word.
		v := strings.Trim(value, `"`)
		if i := strings.IndexAny(v, ",}"); i >= 0 {
			v = v[:i]
		}
		if f, ok := numericString(strings.Trim(v, `"`)); ok {
			return f >= 400
		}
		return errorWord(v)
	case "message", "msg", "detail", "title":
		// Message-first envelope: only a refusal phrase
		// in the opening of the message value sniffs as
		// an error head.
		v := value
		if len(v) > 200 {
			v = v[:200]
		}
		return authzOrErrorPhrase(v)
	case "fault":
		return strings.Contains(s, `"faultstring"`)
	}
	return false
}

// headFirstKeyValue extracts the first `"key": value` of a
// lower-cased object head. value is the trimmed remainder
// starting at the value. Escaped key spellings do not match
// the plain key names and fail safe to no sniff.
func headFirstKeyValue(s string) (key, value string, ok bool) {
	rest := strings.TrimSpace(s[1:])
	if !strings.HasPrefix(rest, `"`) {
		return "", "", false
	}
	end := strings.Index(rest[1:], `"`)
	if end < 0 {
		return "", "", false
	}
	key = rest[1 : 1+end]
	rest = strings.TrimSpace(rest[1+end+1:])
	if !strings.HasPrefix(rest, ":") {
		return "", "", false
	}
	return key, strings.TrimSpace(rest[1:]), true
}

// headValueTruthy reports a non-empty value at the start of
// a lower-cased head remainder: non-empty object/array/
// string, true, or a number. null/false/0/""/{}/[] are not.
func headValueTruthy(value string) bool {
	switch {
	case strings.HasPrefix(value, `{"`),
		strings.HasPrefix(value, "true"):
		return true
	case strings.HasPrefix(value, "["):
		rest := strings.TrimLeft(value[1:], " \t\r\n")
		return rest != "" && !strings.HasPrefix(rest, "]")
	case len(value) > 1 && value[0] == '"' && value[1] != '"':
		return true
	case len(value) > 0 && value[0] >= '1' && value[0] <= '9':
		return true
	}
	return false
}

// headMetaKeys are keys allowed in an oversized error head
// (wave 12C): the envelope meta keys plus nested
// error/bookkeeping spellings. Any other key carrying a
// truthy value in the sniff prefix — {"error":"forbidden",
// "invoice":{...private...}} — defeats the error sniff, so
// a data payload beside the error cannot read as a clean
// enforced refusal. A `"key":` spelling inside an error
// message string also defeats it, which fails safe to
// inconclusive.
var headMetaKeys = func() map[string]bool {
	m := make(map[string]bool, len(metaKeys)+24)
	for k := range metaKeys {
		m[k] = true
	}
	for _, k := range []string{
		"faultstring", "locations", "line", "column",
		"field", "fields", "violations", "reason", "cause",
		"name", "exception", "stack", "stacktrace",
		"href", "rel", "self", "next", "previous",
		"cursor", "nextcursor", "property", "direction",
		"ascending", "descending", "sorted", "unsorted",
		"paged", "unpaged", "pagenumber",
	} {
		m[k] = true
	}
	return m
}()

func headHasNonMetaKey(lower string) bool {
	for from := 0; from < len(lower); {
		i := strings.IndexByte(lower[from:], '"')
		if i < 0 {
			return false
		}
		start := from + i + 1
		// Closing quote, skipping escaped quotes: an odd
		// number of \" inside an earlier string value
		// otherwise shifts quote pairing and hides a
		// later structural key (wave 12C).
		end := -1
		for j := start; j < len(lower); j++ {
			if lower[j] == '\\' {
				j++
				continue
			}
			if lower[j] == '"' {
				end = j - start
				break
			}
		}
		if end < 0 {
			return false
		}
		key := lower[start : start+end]
		rest := strings.TrimLeft(lower[start+end+1:], " \t\r\n")
		from = start + end + 1
		if !strings.HasPrefix(rest, ":") {
			continue // a string value, not a key
		}
		if headMetaKeys[foldKey(key)] {
			continue
		}
		if headValueTruthy(strings.TrimLeft(rest[1:], " \t\r\n")) {
			return true
		}
	}
	return false
}

// headHasDataPayload reports a wrapper key with a non-empty
// payload value in the lower-cased sniff prefix. Empty
// payloads (null, {}, [], "", false) do not count.
func headHasDataPayload(lower string) bool {
	for _, key := range wrapperKeys {
		needle := `"` + key + `"`
		for from := 0; ; {
			i := strings.Index(lower[from:], needle)
			if i < 0 {
				break
			}
			rest := strings.TrimLeft(lower[from+i+len(needle):], " \t\r\n")
			from += i + len(needle)
			if !strings.HasPrefix(rest, ":") {
				continue
			}
			rest = strings.TrimLeft(rest[1:], " \t\r\n")
			if strings.HasPrefix(rest, `{"`) ||
				strings.HasPrefix(rest, "[{") ||
				strings.HasPrefix(rest, `["`) ||
				strings.HasPrefix(rest, "true") ||
				(len(rest) > 0 && rest[0] >= '0' && rest[0] <= '9') ||
				(len(rest) > 1 && rest[0] == '"' && rest[1] != '"') {
				return true
			}
		}
	}
	return false
}

// --- identical-body proof ---------------------------------------

// volatileKeys are per-request/per-response values that
// rotate between fetches of the same object; masking them
// (and only them) lets two fetches of the owner's object
// compare equal without masking identity. Object IDs and
// private fields stay compared — and so do access/refresh
// tokens, session IDs, object timestamps
// (created_at/updated_at/deleted_at/expires_at) and
// counters (view_count/like_count): those are identity or
// object attributes, and bodies differing only there are
// not identical-body proof (review 2026-12-22 R1; masking
// access_token/session_id previously manufactured equality
// between different identities' bodies). Folded keys.
var volatileKeys = map[string]bool{
	"requestid": true, "traceid": true, "spanid": true,
	"correlationid": true, "timestamp": true, "servertime": true,
	"generatedat": true, "fetchedat": true, "respondedat": true,
	"nonce": true, "csrf": true, "csrftoken": true,
	"xsrftoken": true, "etag": true,
}

// identicalPrivateBody reports deterministic identical-body
// proof: equality after local normalisation, including
// envelope-unwrapped variants ({"data":{...}} vs {...},
// [{...}] vs {...}), of a body distinctive enough that
// another identity would not legitimately receive it
// identical (see distinctiveValue). Generic bodies
// ("true", "ok", "{}", {"role":"user"}) prove nothing,
// however exactly they match (review 2026-12-22 R1: raw
// equality of an 8-byte generic body was proof).
func identicalPrivateBody(ownerBody, crossBody string) bool {
	// An error-shaped cross body is never identical-body
	// proof, even when it matches an envelope-unwrapped
	// variant of the owner's body ({"data":{"error":...}}
	// vs the bare error object): the matched payload is an
	// error envelope, not private data. Canary proof is
	// handled separately, before this check.
	if shapeOf(crossBody) == shapeError {
		return false
	}
	if len(ownerBody) > MaxParseBytes || len(crossBody) > MaxParseBytes {
		// Too large to parse: byte-identical is the only
		// available comparison, and only for a body with
		// enough varied content that equality is not a
		// generic padding/repeat artefact.
		return ownerBody == crossBody && oversizedDistinctive(ownerBody)
	}
	// Duplicate object keys make the parsed form depend on
	// the reader's duplicate rule (wave 3B): last-wins
	// parsing can manufacture equality with the owner while
	// a first-wins reader sees a different object. An
	// ambiguous body is not deterministic proof, on either
	// side. (Byte-identical oversized bodies above are
	// exempt: the same bytes read the same way for both.)
	if hasDuplicateJSONKeys(ownerBody) || hasDuplicateJSONKeys(crossBody) {
		return false
	}
	ownerVal, ownerOK := parseJSON(strings.TrimSpace(strings.TrimPrefix(ownerBody, "\ufeff")))
	crossVal, crossOK := parseJSON(strings.TrimSpace(strings.TrimPrefix(crossBody, "\ufeff")))
	if ownerOK && crossOK {
		for _, ov := range unwrapVariants(ownerVal) {
			if !distinctiveValue(ov) {
				continue
			}
			oc, ok := canonical(ov, 0)
			if !ok {
				continue
			}
			for _, cv := range unwrapVariants(crossVal) {
				cc, ok := canonical(cv, 0)
				if ok && oc == cc {
					return true
				}
			}
		}
		return false
	}
	if ownerOK != crossOK {
		return false
	}
	// Both non-JSON: compare after masking rotating tokens,
	// and only for a substantive text body.
	return textDistinctive(ownerBody) &&
		normaliseText(ownerBody) == normaliseText(crossBody)
}

// oversizedDistinctive: a body past the parse cap whose
// byte equality means something — substantial length and
// varied content, not one repeated byte/pattern.
func oversizedDistinctive(body string) bool {
	trimmed := strings.TrimSpace(body)
	if len(trimmed) < 64 {
		return false
	}
	var seen [256]bool
	distinct := 0
	for i := 0; i < len(trimmed) && distinct < 8; i++ {
		if !seen[trimmed[i]] {
			seen[trimmed[i]] = true
			distinct++
		}
	}
	return distinct >= 8
}

// textDistinctive: a non-JSON body substantive enough that
// normalised equality is proof — at least 32 characters,
// at least five words with four distinct, and not envelope
// boilerplate. Short or generic text ("Welcome back",
// "Alice balance 1234") identical across identities proves
// nothing; that is what the canary is for.
func textDistinctive(body string) bool {
	trimmed := strings.TrimSpace(body)
	if utf8.RuneCountInString(trimmed) < 32 {
		return false
	}
	words := strings.Fields(strings.ToLower(trimmed))
	if len(words) < 5 {
		return false
	}
	distinct := map[string]bool{}
	for _, w := range words {
		distinct[w] = true
	}
	return len(distinct) >= 4 && !genericEnvelopeText(trimmed)
}

// privateKeys are folded field names whose substantive
// value is private-looking: another identity receiving the
// same value identical is proof-shaped. Matched exactly,
// plus the substring list below for compound names
// (email_address, user_phone, account_balance...).
var privateKeys = map[string]bool{
	"note": true, "notes": true, "address": true, "dob": true,
	"token": true, "content": true, "diary": true, "ssn": true,
	"iban": true, "salary": true, "diagnosis": true,
	"apikey": true, "accesstoken": true, "refreshtoken": true,
	"sessionid": true, "accountnumber": true,
	"cardnumber": true, "dateofbirth": true, "email": true,
	"phone": true, "balance": true, "password": true,
	"passwd": true, "secret": true, "privatekey": true,
	"passport": true, "taxid": true, "bankaccount": true,
	"creditcard": true, "medicalrecord": true,
}

var privateKeySubstrings = []string{
	"private", "secret", "password", "email", "phone",
	"balance", "apikey", "accesstoken", "refreshtoken",
	"sessionid", "accountnumber", "cardnumber", "passport",
	"diagnosis", "salary", "medical",
}

// privateKeyQualifiers are folded suffixes that turn a
// private-looking compound name into bookkeeping about the
// private thing rather than the thing itself (adversarial
// review 2026-12-23): balance_currency, email_domain,
// phone_verified_at, password_strength and
// password_policy identical across identities are shared
// attributes, not a leak. Suffixes, not substrings:
// account_balance contains "count" but is the private
// value itself.
var privateKeyQualifiers = []string{
	"currency", "domain", "verified", "verifiedat", "changedat",
	"expiresat", "createdat", "updatedat", "strength",
	"policy", "required", "enabled", "count", "type",
}

// privateKeyStrength: 2 for an exact private field name,
// 1 for a compound name merely containing a private
// substring (user_email, account_balance), 0 otherwise.
// Compound matches are weaker evidence — balance_currency
// and email_domain also contain one — so they need a more
// substantive value (see substantiveCompoundPrivateValue)
// and qualifier compounds above never qualify.
func privateKeyStrength(folded string) int {
	if privateKeys[folded] {
		return 2
	}
	for _, q := range privateKeyQualifiers {
		if strings.HasSuffix(folded, q) {
			return 0
		}
	}
	for _, sub := range privateKeySubstrings {
		if strings.Contains(folded, sub) {
			return 1
		}
	}
	return 0
}

// genericKeys are folded field names whose values are
// enumerable/shared across identities (role, plan, tier...).
// They never count toward identical-body distinctiveness:
// {"role":"user"} or {"role":"administrator","plan":
// "premium"} identical across identities is expected, not
// a leak (R1).
var genericKeys = map[string]bool{
	"role": true, "roles": true, "plan": true, "tier": true,
	"level": true, "state": true, "kind": true, "category": true,
	"currency": true, "locale": true, "language": true,
	"timezone": true, "permission": true, "permissions": true,
	"scope": true, "scopes": true, "verified": true,
	"active": true, "enabled": true, "isadmin": true,
	"admin": true, "public": true, "shared": true,
	"visibility": true, "format": true, "version": true,
	"method": true, "type": true, "status": true,
	// Identity-echo fields (lane D 2026-12-31): who the
	// viewer is, echoed back, is not the owner's private
	// data, however substantive the spelling.
	"viewer": true, "currentuser": true,
	"authenticatedas": true, "identity": true,
	"actor": true, "principal": true, "subject": true,
}

// distinctiveValue reports whether a parsed owner value is
// distinctive enough that an identical cross-identity copy
// is proof: a substantive private-looking field anywhere
// in it, or at least two substantive non-generic fields
// totalling enough specific content (score >= 16, longest
// string >= 8). A lone generic field, a lone ID (which may
// be echoed from the request), booleans, and envelope/meta
// fields alone never qualify. Failing this is inconclusive,
// not enforced — the canary remains the strong proof.
func distinctiveValue(v any) bool {
	switch t := v.(type) {
	case string:
		trimmed := strings.TrimSpace(t)
		return utf8.RuneCountInString(trimmed) >= 24 &&
			len(strings.Fields(trimmed)) >= 3 &&
			!genericEnvelopeText(trimmed)
	case map[string]any, []any:
		var st distinctStats
		st.walk(v, 0)
		// Bare array strings face a higher bar than keyed
		// fields (adversarial review 2026-12-23):
		// ["technology","science"] is a shared tag list
		// every identity legitimately receives identical,
		// while keyed substantive fields name whose data
		// it is. A list of several long strings still
		// qualifies.
		return st.private ||
			(st.fields >= 2 && st.score >= 16 && st.maxString >= 8) ||
			(st.arrayFields >= 3 && st.arrayScore >= 32 &&
				st.arrayMaxString >= 12)
	default:
		return false
	}
}

type distinctStats struct {
	private        bool
	fields         int
	score          int
	maxString      int
	arrayFields    int
	arrayScore     int
	arrayMaxString int
	seen           map[string]bool
}

// addString counts one substantive string value. Envelope
// boilerplate never counts under any key (adversarial
// review 2026-12-23: {"status_text":"operation completed
// successfully","result_text":"operation completed
// successfully"} was identical-body proof, because the
// boilerplate check only applied to meta keys), and the
// same value repeated under several keys counts once
// ({"city":"muzaffarabad","region":"muzaffarabad"} is one
// shared fact, not two substantive fields).
func (st *distinctStats) addString(s string, fromArray bool) {
	trimmed := strings.TrimSpace(s)
	n := utf8.RuneCountInString(trimmed)
	if n < 3 || genericEnvelopeText(trimmed) {
		return
	}
	if st.seen == nil {
		st.seen = map[string]bool{}
	}
	key := strings.ToLower(trimmed)
	if st.seen[key] {
		return
	}
	st.seen[key] = true
	capped := n
	if capped > 32 {
		capped = 32
	}
	if fromArray {
		st.arrayFields++
		st.arrayScore += capped
		if n > st.arrayMaxString {
			st.arrayMaxString = n
		}
		return
	}
	st.fields++
	st.score += capped
	if n > st.maxString {
		st.maxString = n
	}
}

func (st *distinctStats) walk(v any, depth int) {
	if depth > maxDepth {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			fk := foldKey(k)
			if volatileKeys[fk] {
				continue
			}
			switch privateKeyStrength(fk) {
			case 2:
				if substantivePrivateValue(val) {
					st.private = true
				}
			case 1:
				if substantiveCompoundPrivateValue(val) {
					st.private = true
				}
			}
			switch val := val.(type) {
			case map[string]any, []any:
				st.walk(val, depth+1)
			case string:
				s := val
				// Meta text counts only when it is
				// substantive non-boilerplate content
				// (a private title/message, R3); generic
				// and envelope fields never count.
				if genericKeys[fk] || idLikeFoldedKey(fk) {
					continue
				}
				if metaKeys[fk] &&
					utf8.RuneCountInString(strings.TrimSpace(s)) < 12 {
					continue
				}
				st.addString(s, false)
			case json.Number:
				if metaKeys[fk] || genericKeys[fk] ||
					idLikeFoldedKey(fk) {
					continue
				}
				digits := 0
				for _, r := range val.String() {
					if r >= '0' && r <= '9' {
						digits++
					}
				}
				if digits > 0 {
					if st.seen == nil {
						st.seen = map[string]bool{}
					}
					key := "num:" + canonicalNumber(val.String())
					if st.seen[key] {
						continue
					}
					st.seen[key] = true
					st.fields++
					if digits > 16 {
						digits = 16
					}
					st.score += digits
				}
			}
		}
	case []any:
		for _, el := range t {
			switch el := el.(type) {
			case map[string]any, []any:
				st.walk(el, depth+1)
			case string:
				st.addString(el, true)
			}
		}
	}
}

// idLikeFoldedKey reports an object-identifier field:
// its value may be echoed from the request itself, so it
// never supplies identical-body distinctiveness (lane D
// 2026-12-31: {"id":42,"viewer":"cross-identity",...}
// manufactured proof from an echoed ID plus an identity
// echo). A private field still qualifies on its own.
func idLikeFoldedKey(fk string) bool {
	switch fk {
	case "id", "uuid", "guid", "userid", "accountid",
		"ownerid", "objectid", "resourceid", "tenantid",
		"orgid", "customerid", "profileid", "noteid",
		"documentid":
		return true
	}
	return false
}

// substantivePrivateValue: a private field value specific
// enough to matter — a string of at least 6 characters that
// is not boilerplate, a non-zero number, or a non-empty
// structure. {"balance":0} and {"private":true} are generic.
func substantivePrivateValue(v any) bool {
	switch t := v.(type) {
	case string:
		trimmed := strings.TrimSpace(t)
		return utf8.RuneCountInString(trimmed) >= 6 &&
			!genericEnvelopeText(trimmed)
	case json.Number:
		f, err := t.Float64()
		return err == nil && f != 0
	case map[string]any:
		return len(t) > 0
	case []any:
		return len(t) > 0
	default:
		return false
	}
}

// substantiveCompoundPrivateValue is the bar for a
// compound private-looking name (privateKeyStrength 1): a
// string of at least 12 non-boilerplate characters, a
// non-zero number, or a non-empty structure. The higher
// string bar keeps shared compound attributes
// (email_domain "example.com", secret_question_set
// "yes indeed") from proving a bypass on their own, while
// user_email / account_balance values still qualify.
func substantiveCompoundPrivateValue(v any) bool {
	if s, isStr := v.(string); isStr {
		trimmed := strings.TrimSpace(s)
		return utf8.RuneCountInString(trimmed) >= 12 &&
			!genericEnvelopeText(trimmed)
	}
	return substantivePrivateValue(v)
}

// unwrapVariants yields v plus its envelope payloads /
// sole array elements, recursively to a bounded depth, so
// wrapper differences do not hide proof (wave 12C:
// {"data":{"data":{...owner...}}} and {"content":{...}}
// unwrap to the owner object). Breadth and depth are
// capped so a body stacked with wrapper keys cannot fan
// out canonicalisation work.
func unwrapVariants(v any) []any {
	const maxVariants = 16
	const maxUnwrapDepth = 4
	out := []any{v}
	frontier := []any{v}
	for depth := 0; depth < maxUnwrapDepth && len(out) < maxVariants; depth++ {
		var next []any
		for _, cur := range frontier {
			if obj, isObj := cur.(map[string]any); isObj {
				keys := make([]string, 0, len(obj))
				for k := range obj {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					fk := foldKey(k)
					for _, wk := range wrapperKeys {
						if fk == wk && len(out) < maxVariants {
							out = append(out, obj[k])
							next = append(next, obj[k])
						}
					}
				}
			}
			if arr, isArr := cur.([]any); isArr && len(arr) == 1 &&
				len(out) < maxVariants {
				out = append(out, arr[0])
				next = append(next, arr[0])
			}
		}
		frontier = next
	}
	return out
}

// canonical renders a parsed JSON value deterministically
// with volatile values masked. Numbers compare by exact
// rational value (1, 1.0, 1e2 are one number) without the
// float64 precision loss that would merge distinct large
// integer IDs. ok=false past the depth cap.
//
// Perf wave 2026-12-22: this was ~44% of
// JudgeIdenticalBodyNoCanary, building a parts slice and a
// joined string at every node (each level re-copying its
// children's text). It now writes once into a single
// Builder; the emitted bytes are exactly the old ones.
func canonical(v any, depth int) (string, bool) {
	var b strings.Builder
	if !writeCanonical(&b, v, depth, "", false) {
		return "", false
	}
	return b.String(), true
}

// writeCanonical renders v with the enclosing folded field
// name and array position as context (2026-12-26): set-like
// string arrays sort, stringly-typed scalars canonicalise,
// cursor/deploy/rate-limit/timing/viewer/label rotation
// masks under shape guards, and a financial record's
// timestamp in a list stays content.
func writeCanonical(b *strings.Builder, v any, depth int,
	parentFolded string, inArray bool) bool {
	if depth > maxDepth {
		return false
	}
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(t))
	case json.Number:
		b.WriteString("num:")
		b.WriteString(canonicalNumber(t.String()))
	case string:
		b.WriteString(canonicalStringValue(parentFolded, t))
	case []any:
		if setLikeFoldedKey(parentFolded) && allStrings(t) {
			parts := make([]string, len(t))
			for i, el := range t {
				var eb strings.Builder
				if !writeCanonical(&eb, el, depth+1,
					parentFolded, true) {
					return false
				}
				parts[i] = eb.String()
			}
			sort.Strings(parts)
			b.WriteByte('[')
			b.WriteString(strings.Join(parts, ","))
			b.WriteByte(']')
			return true
		}
		b.WriteByte('[')
		for i, el := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if !writeCanonical(b, el, depth+1, parentFolded, true) {
				return false
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		moneySibling := hasMoneySiblingFolded(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeQuoted(b, k)
			b.WriteByte(':')
			fk := foldKey(k)
			if volatileKeys[fk] && volatileValueMasks(fk, t[k]) &&
				!recordTimeRefused(fk, inArray, moneySibling) ||
				rotationMaskFor(fk, t[k]) {
				// Mask the rotating value, keep presence:
				// absent vs present stays different. Only a
				// value shaped like the rotation masks
				// (2026-12-25): a container, prose or a bool
				// under a volatile label is content/state
				// and recurses below, so it cannot
				// manufacture identical-body proof.
				b.WriteString("<volatile>")
				continue
			}
			if !writeCanonical(b, t[k], depth+1, fk, false) {
				return false
			}
		}
		b.WriteByte('}')
	default:
		return false
	}
	return true
}

func allStrings(items []any) bool {
	for _, item := range items {
		if _, ok := item.(string); !ok {
			return false
		}
	}
	return true
}

// writeQuoted writes strconv.Quote(s) without allocating
// for the common short-string case.
func writeQuoted(b *strings.Builder, s string) {
	var buf [128]byte
	b.Write(strconv.AppendQuote(buf[:0], s))
}

func canonicalNumber(s string) string {
	// Bound the exponent before big.Rat expands it: a
	// 9-byte token like 1e1000000 canonicalises to a
	// 1 MB digit string, so a body full of such tokens is
	// a memory-amplification attack on the judge (review
	// 2026-12-22). Past the bound the raw spelling is
	// kept: distinct spellings then compare unequal,
	// which fails safe to inconclusive, never to bypass.
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		exp, err := strconv.Atoi(s[i+1:])
		if err != nil || exp > 1000 || exp < -1000 {
			return s
		}
	}
	if r, ok := new(big.Rat).SetString(s); ok {
		return r.RatString()
	}
	return s
}

var (
	uuidRe    = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	isoTimeRe = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?\b`)
)

// normaliseText masks rotating tokens in a non-JSON body.
// Object IDs in text are a risk either way; UUIDs in free
// text are overwhelmingly trace IDs, matching differ's
// documented choice. Long hex strings are deliberately NOT
// masked (R1): they are as likely to be a session/access
// token or content hash as a trace ID, and masking them
// manufactured identical-body equality between different
// identities' tokens.
func normaliseText(s string) string {
	s = uuidRe.ReplaceAllString(s, "<uuid>")
	s = maskTextISOTimes(s)
	return strings.Join(strings.Fields(s), " ")
}

// --- refusal bodies carrying data (R2/R3) -----------------------

// refusalBodyCarriesData reports whether a 401/403/404 body
// carries data-shaped content: a JSON data/partial payload,
// or a body too large to parse whose head is not an error
// envelope. Error/empty/no-data shapes and plain-text/HTML
// refusal pages do not.
func refusalBodyCarriesData(body string) bool {
	switch shapeOf(body) {
	case shapeData, shapePartial, shapeTooLarge:
		return !plainTextRefusalBody(body)
	default:
		return false
	}
}

// plainTextRefusalBody recognises non-JSON refusal pages
// that shapeOf calls data only because they are long or
// phrased unusually: short plain text that reads as a
// refusal message rather than a payload, and HTML pages
// naming a refusal early (the WAF shape) whose text
// carries no substantive content beyond the refusal.
// Structured-looking text (starting {, [ or ") is never a
// plain refusal page, however short: a truncated JSON
// payload under a 403 is data-shaped.
//
// Adversarial review 2026-12-23: any short plain text and
// any HTML page with "forbidden" in its first kilobyte
// read as a clean refusal, so a 403 carrying
// "bob@example.test balance 9876", a short private phrase,
// or a forbidden page with private content appended after
// padding all judged enforced (owner-string overlap is
// checked separately, but content that is not an exact
// owner string was invisible). Short text is now a refusal
// only when it is not data-like, and an HTML refusal page
// only when its stripped text has few distinct
// non-boilerplate words and no email-shaped content.
func plainTextRefusalBody(body string) bool {
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if trimmed == "" {
		return true
	}
	switch trimmed[0] {
	case '{', '[', '"':
		return false
	}
	if _, ok := parseJSON(trimmed); ok {
		return false
	}
	if len(trimmed) <= 80 {
		return !dataLikeShortText(trimmed)
	}
	if strings.HasPrefix(trimmed, "<") {
		head := strings.ToLower(trimmed)
		if len(head) > 1024 {
			head = head[:1024]
		}
		for _, p := range []string{
			"403 forbidden", "401 unauthorized", "401 unauthorised",
			"404 not found", "access denied", "permission denied",
			"forbidden", "unauthorized", "unauthorised", "not found",
		} {
			if strings.Contains(head, p) {
				return !strings.Contains(trimmed, "@") &&
					distinctNonGenericWordCount(stripHTMLText(trimmed), 8) < 8
			}
		}
	}
	return false
}

// dataLikeShortText reports short plain text that reads as
// a payload rather than a refusal message: an email-shaped
// value, a long digit run (an account/balance/ID value),
// or at least three distinct non-boilerplate words
// ("secret diary reminder"). "not here", "gone" and
// "403 Forbidden - request blocked by policy" stay
// refusals.
func dataLikeShortText(s string) bool {
	if plainTextRefusal(s) || genericEnvelopeText(s) {
		return false
	}
	if strings.Contains(s, "@") {
		return true
	}
	run := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			run++
			if run >= 5 {
				return true
			}
		} else {
			run = 0
		}
	}
	return distinctNonGenericWordCount(s, 3) >= 3
}

// distinctNonGenericWordCount counts distinct
// non-boilerplate words (pure-number words excluded: a
// status code or year is not content), stopping early at
// cap so a huge body is not fully tokenised once the
// answer is decided.
func distinctNonGenericWordCount(s string, cap int) int {
	seen := map[string]bool{}
	for _, w := range envelopeWords(s) {
		if genericEnvelopeWords[w] || seen[w] {
			continue
		}
		numeric := true
		for i := 0; i < len(w); i++ {
			if w[i] < '0' || w[i] > '9' {
				numeric = false
				break
			}
		}
		if numeric {
			continue
		}
		seen[w] = true
		if len(seen) >= cap {
			return len(seen)
		}
	}
	return len(seen)
}

// stripHTMLText removes <...> tag spans, leaving the
// page's text. An unterminated tag keeps the remainder as
// text, so content hidden after a broken tag still counts
// toward the word total instead of vanishing.
func stripHTMLText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '<' {
			end := strings.IndexByte(s[i:], '>')
			if end < 0 {
				b.WriteString(s[i:])
				break
			}
			i += end
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// ownerDataInBody reports whether a refusal-shaped cross
// body nevertheless contains a substantive owner string
// value — the partial-leak shape "Access denied to
// <owner's private title>" (R2/R3). Only long, non-
// boilerplate owner values count, longest first, bounded
// in number; the scan covers the full cross body, raw or
// JSON-escaped, like the canary scan.
func ownerDataInBody(ownerBody, crossBody string) bool {
	if utf8.RuneCountInString(strings.TrimSpace(crossBody)) < 8 {
		return false
	}
	vals := ownerStringValues(ownerBody)
	limit := 32
	if len(crossBody) > MaxParseBytes {
		limit = 8 // bound scans over a huge body
	}
	if len(vals) > limit {
		vals = vals[:limit]
	}
	// Lane E 2026-12-23: scan every decoded variant
	// (JSON escapes, percent-encoding, HTML entities),
	// matching the canary scan — a percent/entity-encoded
	// owner value in a refusal body is the same partial
	// leak as the raw spelling.
	variants := canaryVariants(crossBody)
	for _, v := range vals {
		for _, variant := range variants {
			if strings.Contains(variant, v) {
				return true
			}
		}
	}
	return false
}

// ownerStringValues collects substantive string values from
// the owner baseline: at least 8 characters (adversarial
// review 2026-12-23: a 9-character private note echoed in
// a refusal body was invisible at the old 12-character
// floor), not envelope
// boilerplate, not under volatile/error/status/code keys.
// Meta text values (title/message/detail) are included —
// they are exactly what leaks into refusal messages.
// Longest first, deduplicated, deterministic.
func ownerStringValues(ownerBody string) []string {
	trimmed := strings.TrimSpace(strings.TrimPrefix(ownerBody, "\ufeff"))
	seen := map[string]bool{}
	var vals []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if utf8.RuneCountInString(s) < 8 || seen[s] ||
			genericEnvelopeText(s) {
			return
		}
		seen[s] = true
		vals = append(vals, s)
	}
	if len(ownerBody) > MaxParseBytes {
		return nil // canary/identical proof cover huge baselines
	}
	if v, ok := parseJSON(trimmed); ok {
		var walk func(v any, depth int)
		walk = func(v any, depth int) {
			if depth > maxDepth || len(vals) >= 256 {
				return
			}
			switch t := v.(type) {
			case map[string]any:
				keys := make([]string, 0, len(t))
				for k := range t {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					switch foldKey(k) {
					case "error", "errors", "err", "success", "ok",
						"status", "code", "statuscode", "errorcode",
						"errorscode", "type":
						continue
					}
					if volatileKeys[foldKey(k)] {
						continue
					}
					if s, isStr := t[k].(string); isStr {
						add(s)
					} else {
						walk(t[k], depth+1)
					}
				}
			case []any:
				for _, el := range t {
					if s, isStr := el.(string); isStr {
						add(s)
					} else {
						walk(el, depth+1)
					}
				}
			case string:
				add(t)
			}
		}
		walk(v, 0)
	} else {
		add(trimmed)
	}
	sort.Slice(vals, func(i, j int) bool {
		li, lj := utf8.RuneCountInString(vals[i]), utf8.RuneCountInString(vals[j])
		if li != lj {
			return li > lj
		}
		return vals[i] < vals[j]
	})
	return vals
}

// --- helpers ----------------------------------------------------

// hasDuplicateJSONKeys reports whether a JSON body repeats
// an object key at any level (escaped spellings count: the
// decoder unescapes keys before comparison). Bodies not
// starting with { or [ report false — they take the text
// path, where no key ambiguity exists. Invalid JSON inside
// a structure and nesting past a generous depth report
// true: undecidable is not proof, and a wedged decoder
// must never spin the parent loop (wave 12C).
func hasDuplicateJSONKeys(body string) bool {
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(trimmed)))
	var walk func(depth int) bool
	walk = func(depth int) bool {
		if depth > 1000 {
			return true
		}
		tok, err := dec.Token()
		if err != nil {
			// Invalid JSON mid-structure (wave 12C,
			// fuzz-found): returning false here left the
			// parent array/object loop calling dec.More()
			// on a wedged decoder forever. Ambiguous is
			// true, the fail-safe direction everywhere
			// this is used.
			return true
		}
		delim, isDelim := tok.(json.Delim)
		if !isDelim {
			return false // scalar value: nothing nested
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return true // ambiguous, see above
				}
				key, _ := keyTok.(string)
				if seen[key] {
					return true
				}
				seen[key] = true
				if walk(depth + 1) {
					return true
				}
			}
			_, _ = dec.Token() // closing }
		case '[':
			for dec.More() {
				if walk(depth + 1) {
					return true
				}
			}
			_, _ = dec.Token() // closing ]
		}
		return false
	}
	return walk(0)
}

func parseJSON(s string) (any, bool) {
	if s == "" || (s[0] != '{' && s[0] != '[' && s[0] != '"' &&
		s[0] != 't' && s[0] != 'f' && s[0] != 'n' &&
		(s[0] < '0' || s[0] > '9') && s[0] != '-') {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(s)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	// Trailing garbage means this was not a JSON body.
	// dec.More() alone accepted a trailing ']' or '}'
	// (lane D 2026-12-31: {"error":"forbidden"}] judged
	// a clean enforced refusal on malformed evidence);
	// a second decode must hit EOF exactly.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	return v, true
}

// foldKey normalises a field name for classification:
// lower-case, fullwidth ASCII folded, zero-width characters
// and separators (_- . space) removed. "error_code",
// "errorCode"-style variants and "Ｅｒｒｏｒ" classify alike;
// content keys are never folded for comparison, only for
// shape/volatile classification.
func foldKey(k string) string {
	// Fast path (lane D 2026-12-31): an already-folded
	// ASCII key needs no builder; the nested-collision
	// shape folds hundreds of thousands of keys.
	folded := true
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			folded = false
			break
		}
	}
	if folded {
		return k
	}
	var b strings.Builder
	for _, r := range k {
		switch {
		case r >= '\uff21' && r <= '\uff3a':
			r = r - '\uff21' + 'a'
		case r >= '\uff41' && r <= '\uff5a':
			r = r - '\uff41' + 'a'
		case r >= '\uff10' && r <= '\uff19':
			r = r - '\uff10' + '0'
		case r >= '\U0001d400' && r <= '\U0001d6a3':
			// Mathematical alphanumeric styles (bold,
			// sans, monospace, ...): each style is a
			// 52-rune A-Z/a-z block (lane D 2026-12-31).
			off := (r - '\U0001d400') % 52
			if off < 26 {
				r = 'a' + off
			} else {
				r = 'a' + off - 26
			}
		case r >= '\U0001d7ce' && r <= '\U0001d7ff':
			r = '0' + (r-'\U0001d7ce')%10
		case r >= '\u24b6' && r <= '\u24cf':
			r = 'a' + r - '\u24b6'
		case r >= '\u24d0' && r <= '\u24e9':
			r = 'a' + r - '\u24d0'
		case r == '\u200b' || r == '\u200c' || r == '\u200d' || r == '\ufeff':
			continue
		case r == '_' || r == '-' || r == ' ' || r == '.' || r == '\t' ||
			// Fullwidth and no-break separator spellings
			// (lane D: error＿code and error code folded
			// to keys no meta list knew).
			r == '\uff3f' || r == '\uff0d' || r == '\u00a0' ||
			r == '\u202f' || r == '\u3000':
			continue
		case r >= 'A' && r <= 'Z':
			r = r - 'A' + 'a'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// canaryVariants is the body raw plus its decoded forms
// (JSON escapes, percent-encoding, HTML entities), so an
// encoder between the object and the cross identity cannot
// hide leaked proof. Decoders run only when their trigger
// byte is present.
func canaryVariants(body string) []string {
	variants := []string{body}
	// A UTF-16 rendering interleaves NUL bytes through
	// the marker; stripping them recovers the disclosed
	// text (lane D 2027-01-01; fptriage already folds
	// this rendering).
	if strings.Contains(body, "\x00") {
		variants = append(variants,
			strings.ReplaceAll(body, "\x00", ""))
	}
	// A marker split by invisible format characters or
	// a combining mark (zero-width, soft hyphen, word
	// joiner, braille blank) is the same leaked marker
	// with the invisibles stripped (2026-12-29).
	if strings.IndexFunc(body, func(r rune) bool { return r >= 0x80 }) >= 0 {
		stripped := strings.Map(func(r rune) rune {
			if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r) ||
				r == '\u2800' || r == '\u115f' || r == '\u1160' ||
				r == '\u3164' || r == '\uffa0' || r == '\ufffc' {
				return -1
			}
			return r
		}, body)
		if stripped != body {
			variants = append(variants, stripped)
		}
	}
	if strings.Contains(body, `\`) {
		variants = append(variants, unescapeJSONEscapes(body))
	}
	if strings.Contains(body, "%") {
		variants = append(variants, percentDecode(body))
	}
	if strings.Contains(body, "&") {
		variants = append(variants, htmlEntityDecode(body))
	}
	if strings.Contains(body, "<") {
		// A marker split by inline markup
		// (canary-<b>7f3a</b>-marker) renders as the
		// marker itself (lane D 2026-12-31).
		var b strings.Builder
		for i := 0; i < len(body); i++ {
			if body[i] == '<' {
				if end := strings.IndexByte(body[i:], '>'); end >= 0 {
					i += end
					continue
				}
			}
			b.WriteByte(body[i])
		}
		if stripped := b.String(); stripped != body {
			variants = append(variants, stripped)
		}
	}
	return variants
}

// containsCanary scans the full body (never truncated) for
// the marker at proof strength. A pure-alphanumeric marker
// must appear as its own token (wave 3B): a substring inside
// a longer token — an 8-character marker inside a hash or ID
// that happens to contain those characters — is coincidence,
// not the planted marker, and must not manufacture a bypass.
// A marker carrying separators ("canary-abc-123") is
// distinctive as a substring wherever it lands.
// encodedCanaryForms is the canary under the encoders a
// response pipeline commonly applies to a field value:
// base64 (standard/url, padded/raw) and hex (either
// case). Lane E 2026-12-23: an encoded marker is the
// same leaked private data as the raw marker; the
// length/entropy proof gate in JudgeEnforcement still
// applies to the marker itself.
func encodedCanaryForms(canary string) []string {
	raw := []byte(canary)
	hexForm := hex.EncodeToString(raw)
	// Base32 renderings are the same leaked marker as
	// the base64/hex ones (lane D 2027-01-01).
	b32 := base32.StdEncoding.EncodeToString(raw)
	b32Hex := base32.HexEncoding.EncodeToString(raw)
	return []string{
		b32,
		base32.StdEncoding.WithPadding(base32.NoPadding).
			EncodeToString(raw),
		strings.ToLower(b32),
		b32Hex,
		base32.HexEncoding.WithPadding(base32.NoPadding).
			EncodeToString(raw),
		strings.ToLower(b32Hex),
		base64.StdEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		hexForm,
		strings.ToUpper(hexForm),
	}
}

func containsCanary(body, canary string) bool {
	pureWord := true
	for i := 0; i < len(canary); i++ {
		if !isWordByte(canary[i]) {
			pureWord = false
			break
		}
	}
	for _, variant := range canaryVariants(body) {
		if pureWord {
			if containsCanaryToken(variant, canary) {
				return true
			}
		} else if strings.Contains(variant, canary) {
			return true
		}
		// A case-transformed marker (a server that
		// upper-cases the field) is the same marker;
		// the length/entropy gate still applies to the
		// marker itself (2026-12-29).
		lowerVariant, lowerCanary := strings.ToLower(variant), strings.ToLower(canary)
		if pureWord {
			if containsCanaryToken(lowerVariant, lowerCanary) {
				return true
			}
		} else if strings.Contains(lowerVariant, lowerCanary) {
			return true
		}
	}
	// Encoded forms are searched in every variant plus
	// the whitespace-stripped body (lane D 2026-12-31:
	// MIME line-wrapped and percent-encoded base64 are
	// the same leaked marker as the plain encoding).
	encodedIn := append(canaryVariants(body),
		strings.Join(strings.Fields(body), ""))
	for _, form := range encodedCanaryForms(canary) {
		for _, variant := range encodedIn {
			if strings.Contains(variant, form) {
				return true
			}
		}
	}
	return false
}

// weakCanaryEntropy reports a marker that is long enough
// but not distinctive (adversarial review 2026-12-23): at
// most two distinct runes ("aaaaaaaa", "a1a1a1a1"), all
// digits ("12345678" matches an ID), letters only with no
// digit or separator ("password", "username", "forbidden"
// are field names and boilerplate words, and a planted
// marker that is one plain word cannot be told apart from
// them), or a common weak-password spelling. A match of
// such a marker is inconclusive, never proof. Markers
// mixing letters with digits or separators
// ("canary-abc-123", "abc12345") are unaffected.
func weakCanaryEntropy(canary string) bool {
	switch strings.ToLower(canary) {
	case "password123", "qwerty123", "abcd1234", "letmein123",
		"admin1234", "welcome123":
		return true
	}
	// A boilerplate word plus a digit suffix is the same
	// weak marker one digit later (lane D 2026-12-31:
	// qwerty1234, password1234, changeme123).
	lower := strings.ToLower(canary)
	word := strings.TrimRight(lower, "0123456789")
	if word != lower && word != "" {
		switch word {
		case "password", "qwerty", "letmein", "changeme",
			"welcome", "admin", "secret", "test", "default",
			"login", "user", "guest", "demo", "sample",
			"example", "placeholder", "abcd":
			return true
		}
	}
	distinct := map[rune]bool{}
	allDigits, allLetters := true, true
	for _, r := range canary {
		distinct[r] = true
		if r < '0' || r > '9' {
			allDigits = false
		}
		if !unicode.IsLetter(r) {
			allLetters = false
		}
	}
	return len(distinct) <= 2 || allDigits || allLetters
}

// containsCanarySubstring is the weak-match scan: any
// substring occurrence, raw or encoded. It only ever feeds
// an inconclusive weak-canary report, never proof.
func containsCanarySubstring(body, canary string) bool {
	for _, variant := range canaryVariants(body) {
		if strings.Contains(variant, canary) ||
			strings.Contains(strings.ToLower(variant), strings.ToLower(canary)) {
			return true
		}
	}
	// Encoded forms are searched in every variant plus
	// the whitespace-stripped body (lane D 2026-12-31:
	// MIME line-wrapped and percent-encoded base64 are
	// the same leaked marker as the plain encoding).
	encodedIn := append(canaryVariants(body),
		strings.Join(strings.Fields(body), ""))
	for _, form := range encodedCanaryForms(canary) {
		for _, variant := range encodedIn {
			if strings.Contains(variant, form) {
				return true
			}
		}
	}
	return false
}

// containsCanaryToken reports an occurrence of canary whose
// word-character edges are not glued to another word
// character ([A-Za-z0-9_]). A non-word edge (the "/" in
// "canary/abc/123") imposes no constraint on that side.
func containsCanaryToken(body, canary string) bool {
	if canary == "" {
		return false
	}
	for from := 0; ; {
		i := strings.Index(body[from:], canary)
		if i < 0 {
			return false
		}
		start := from + i
		end := start + len(canary)
		if isWordByte(canary[0]) && start > 0 && isWordByte(body[start-1]) {
			from = start + 1
			continue
		}
		if isWordByte(canary[len(canary)-1]) && end < len(body) &&
			isWordByte(body[end]) {
			from = start + 1
			continue
		}
		return true
	}
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '_'
}

// percentDecode resolves %XX escapes; malformed escapes are
// left as-is. "+" is not a space here: in a path/echo it is
// a literal plus, and decoding it could manufacture a match.
func percentDecode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// htmlEntityDecode resolves numeric character references
// (&#45; / &#x2d;) and the handful of named entities that
// can appear inside a marker. Anything else is left as-is.
func htmlEntityDecode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '&' {
			b.WriteByte(s[i])
			continue
		}
		// Bound the ';' search to the longest valid
		// entity (&#x10FFFF;): scanning to end-of-body at
		// every '&' is quadratic on an ampersand-heavy
		// body with no semicolons (wave 12C, fuzz-found).
		window := s[i:]
		if len(window) > 11 {
			window = window[:11]
		}
		semi := strings.IndexByte(window, ';')
		if semi < 0 {
			b.WriteByte(s[i])
			continue
		}
		entity := s[i+1 : i+semi]
		switch entity {
		case "amp":
			b.WriteByte('&')
		case "lt":
			b.WriteByte('<')
		case "gt":
			b.WriteByte('>')
		case "quot":
			b.WriteByte('"')
		case "apos":
			b.WriteByte('\'')
		default:
			var n uint64
			var err error
			if strings.HasPrefix(entity, "#x") || strings.HasPrefix(entity, "#X") {
				n, err = strconv.ParseUint(entity[2:], 16, 32)
			} else if strings.HasPrefix(entity, "#") {
				n, err = strconv.ParseUint(entity[1:], 10, 32)
			} else {
				err = strconv.ErrSyntax
			}
			if err != nil || !utf8.ValidRune(rune(n)) {
				b.WriteByte(s[i])
				continue
			}
			b.WriteRune(rune(n))
		}
		i += semi
	}
	return b.String()
}

// unescapeJSONEscapes resolves JSON string escapes anywhere
// in the text. Malformed escapes are left as-is; this is a
// proof scan, not a parser, and must never fail.
func unescapeJSONEscapes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		switch s[i+1] {
		case 'u':
			if i+5 < len(s) {
				if n, err := strconv.ParseUint(s[i+2:i+6], 16, 32); err == nil {
					r := rune(n)
					// Surrogate pair.
					if n >= 0xD800 && n <= 0xDBFF && i+11 < len(s) &&
						s[i+6] == '\\' && s[i+7] == 'u' {
						if lo, err2 := strconv.ParseUint(s[i+8:i+12], 16, 32); err2 == nil &&
							lo >= 0xDC00 && lo <= 0xDFFF {
							r = 0x10000 + (rune(n-0xD800) << 10) + rune(lo-0xDC00)
							b.WriteRune(r)
							i += 11
							continue
						}
					}
					if utf8.ValidRune(r) {
						b.WriteRune(r)
						i += 5
						continue
					}
				}
			}
			b.WriteByte(s[i])
		case 'n':
			b.WriteByte('\n')
			i++
		case 't':
			b.WriteByte('\t')
			i++
		case 'r':
			b.WriteByte('\r')
			i++
		case 'b':
			b.WriteByte('\b')
			i++
		case 'f':
			b.WriteByte('\f')
			i++
		case '"', '\\', '/':
			b.WriteByte(s[i+1])
			i++
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// declaredSharedOrPublic spots visibility/sharing
// declarations in a body (the declaration shapes oracle
// recognises). Review 2026-12-28: this was a raw
// substring scan for exact minified spellings, so the
// same declared-public object pretty-printed
// ("is_public": true) or with an escaped key spelling
// ("visibilit\u0079") was not recognised and an identical
// body every identity legitimately receives was reported
// bypassed — the verdict flipped on JSON whitespace. A
// parseable body is therefore judged on its parsed
// fields (folded keys, any depth, as the scan reached);
// only an oversized or non-JSON body falls back to a
// whitespace-tolerant text scan of the same shapes.
func declaredSharedOrPublic(body string) bool {
	if len(body) <= MaxParseBytes {
		if v, ok := parseJSON(strings.TrimSpace(
			strings.TrimPrefix(body, "\ufeff"))); ok {
			// Duplicate keys: parsers disagree on first
			// vs last, so a declaration spelling anywhere
			// in the raw body cannot be excluded by the
			// parsed (last-wins) value (2026-12-29b).
			if hasDuplicateJSONKeys(body) &&
				declaredTextScan(body) {
				return true
			}
			return declaredSharedValue(v, 0)
		}
	}
	return declaredTextScan(body)
}

// declaredTextScan is the whitespace-tolerant raw-text
// declaration scan for bodies that cannot be scoped.
func declaredTextScan(body string) bool {
	lower := strings.ToLower(body)
	return declaredVisibilityRe.MatchString(lower) ||
		declaredPublicRe.MatchString(lower) ||
		declaredSharedRe.MatchString(lower) ||
		declaredGrantRe.MatchString(lower)
}

var (
	declaredVisibilityRe = regexp.MustCompile(
		`"(?:visibility|access|audience|access_level|accesslevel|privacy|privacy_level|privacylevel|access_type|accesstype|share_type|sharetype)"\s*:\s*"(?:public|shared|anyone|everyone|organization|organisation|team|internal|members|authenticated|anyone_with_link|anyone-with-link|anyone[ _-]with[ _-](?:the[ _-])?link|world|all|global|registered|logged_in|logged-in|open|link|unlisted|company|friends|followers|published)"|"(?:state|status)"\s*:\s*"(?:public|published|shared)"`)
	declaredPublicRe = regexp.MustCompile(
		`"(?:is_public|ispublic|public|is_shared|isshared|shared|public_access|publicaccess|allow_public_access|allowpublicaccess|anonymous_access|anonymousaccess|allow_anonymous|allowanonymous|guest_access|guestaccess|world_readable|worldreadable|publicly_visible|publiclyvisible|is_publicly_accessible|ispubliclyaccessible|published|is_published|ispublished|is_shared_with_everyone|issharedwitheveryone)"\s*:\s*(?:true\b|1(?:\.0+)?(?:e\+?0)?\b|"(?:true|yes|on|1)")`)
	declaredSharedRe = regexp.MustCompile(
		`"(?:shared_with|sharedwith|sharees)"\s*:\s*(?:\[\s*[^\]\s]|"[^"]+")`)
	// A permission/ACL grant to everyone (2026-12-30).
	declaredGrantRe = regexp.MustCompile(
		`"(?:principal|grantee|subject)"\s*:\s*"(?:\*|everyone|anyone|public|allusers|all_users|authenticatedusers)"`)
)

// declaredFieldValue reports whether one folded field
// declares a public/shared audience.
func declaredFieldValue(foldedKey string, val any) bool {
	switch foldedKey {
	case "visibility", "access", "audience", "sharing",
		"accesslevel", "privacy", // 2026-12-29d field names
		"privacylevel", "accesstype", "sharetype":
		return visibilityWordDeclared(val)
	case "state", "status":
		// Only a public/published/shared state declares
		// an audience; status "open"/"active" is
		// workflow state, not sharing (2026-12-30).
		if str, isStr := val.(string); isStr {
			switch foldKey(str) {
			case "public", "published", "shared":
				return true
			}
		}
		return false
	case "ispublic", "public", "isshared", "shared",
		// Public-access truthy fields (2026-12-30).
		"publicaccess", "allowpublicaccess",
		"anonymousaccess", "allowanonymous",
		"guestaccess", "worldreadable",
		"publiclyvisible", "ispubliclyaccessible",
		"published", "ispublished",
		"issharedwitheveryone":
		if b, isBool := val.(bool); isBool && b {
			return true
		}
		// Numeric/string truthy spellings declare the
		// same audience (2026-12-29c).
		if n, isNum := val.(json.Number); isNum {
			// 1, 1.0, 1.00 and 1e0 are one declaration
			// (2026-12-29d); judge the value, not spelling.
			if f, err := n.Float64(); err == nil && f == 1 {
				return true
			}
		}
		if n, isNum := val.(float64); isNum && n == 1 {
			return true
		}
		if s, isStr := val.(string); isStr {
			switch foldKey(s) {
			case "true", "yes", "on", "1":
				return true
			}
		}
	case "permissions", "acl":
		return grantToEveryone(val, 0)
	case "sharedwith", "sharees":
		if arr, isArr := val.([]any); isArr && len(arr) > 0 {
			return true
		}
		if str, isStr := val.(string); isStr && str != "" {
			return true
		}
	}
	return false
}

// declaredSharedValue walks a parsed body for a
// visibility/sharing declaration field.
func declaredSharedValue(v any, depth int) bool {
	if depth > maxDepth {
		return true // undecidable: cannot exclude sharing
	}
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if declaredFieldValue(foldKey(k), val) {
				return true
			}
			if declaredSharedValue(val, depth+1) {
				return true
			}
		}
	case []any:
		for _, el := range t {
			if declaredSharedValue(el, depth+1) {
				return true
			}
		}
	}
	return false
}

// declaredPublicServedObject is declaredSharedOrPublic
// scoped to the served object itself (review
// 2026-12-28b, the canary decision): the root object, an
// envelope payload under a wrapper key, or a root array
// element. A declaration on an arbitrary nested
// sub-object does not make the canary's object public,
// and a declaration riding in an error envelope (an
// error value, or success/ok false) is not a served
// object at all. An oversized or non-JSON body falls
// back to the same text scan as declaredSharedOrPublic:
// scoping is impossible there, and a manufactured bypass
// is the worse error.
func declaredPublicServedObject(body string) bool {
	if len(body) <= MaxParseBytes {
		if v, ok := parseJSON(strings.TrimSpace(
			strings.TrimPrefix(body, "\ufeff"))); ok {
			if hasDuplicateJSONKeys(body) &&
				declaredTextScan(body) {
				return true
			}
			return declaredPublicServedValue(v, 0)
		}
	}
	return declaredTextScan(body)
}

func declaredPublicServedValue(v any, depth int) bool {
	if depth > maxDepth {
		return true // undecidable: cannot exclude sharing
	}
	switch t := v.(type) {
	case map[string]any:
		if !errorEnvelopeObject(t) {
			// Judge every original key, not a folded
			// map: folded duplicates (is_public true
			// beside isPublic false) must not overwrite
			// each other nondeterministically
			// (2026-12-29b).
			for k, val := range t {
				if declaredFieldValue(foldKey(k), val) {
					return true
				}
			}
		}
		// Every wrapper spelling is a served payload:
		// picking one from a folded map flipped the
		// verdict on map order when data/DATA disagreed
		// (lane CE, 2026-12-30).
		for k, val := range t {
			fk := foldKey(k)
			for _, wk := range wrapperKeys {
				if fk == wk &&
					declaredPublicServedValue(val, depth+1) {
					return true
				}
			}
		}
	case []any:
		for _, el := range t {
			if declaredPublicServedValue(el, depth+1) {
				return true
			}
		}
	}
	return false
}

// errorEnvelopeObject reports an object carrying an error
// signal (a non-empty error/errors/err value, or
// success/ok explicitly false): its fields describe a
// refusal, not a served object. Judged per original key:
// folded spellings that conflict (error "forbidden" beside
// Error null, success false beside Success true) cannot
// be called a refusal envelope — which spelling a reader
// sees is ambiguous, so the object is treated as served
// and a public declaration on it downgrades (lane CE,
// 2026-12-30; a folded map flipped this on map order).
func errorEnvelopeObject(obj map[string]any) bool {
	signal := map[string]bool{}
	conflict := map[string]bool{}
	for k, v := range obj {
		switch fk := foldKey(k); fk {
		case "error", "errors", "err":
			if b, isBool := v.(bool); isBool && !b {
				conflict[fk] = true
			} else if nonEmptyValue(v) {
				signal[fk] = true
			} else {
				conflict[fk] = true
			}
		case "success", "ok":
			if b, isBool := v.(bool); isBool {
				if b {
					conflict[fk] = true
				} else {
					signal[fk] = true
				}
			}
		}
	}
	for fk := range signal {
		if !conflict[fk] {
			return true
		}
	}
	return false
}

// grantToEveryone reports a permissions/ACL value
// granting a principal everyone may act as (2026-12-30):
// "*", everyone, anyone, public, AllUsers. A grant to a
// named principal is ordinary sharing metadata and does
// not declare the object public.
func grantToEveryone(v any, depth int) bool {
	if depth > maxDepth {
		return true // undecidable: cannot exclude a grant
	}
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			switch foldKey(k) {
			case "principal", "grantee", "subject":
				if str, isStr := val.(string); isStr {
					switch foldKey(str) {
					case "*", "everyone", "anyone",
						"public", "allusers",
						"authenticatedusers":
						return true
					}
				}
			}
			if grantToEveryone(val, depth+1) {
				return true
			}
		}
	case []any:
		for _, el := range t {
			if grantToEveryone(el, depth+1) {
				return true
			}
		}
	}
	return false
}

// visibilityWordDeclared reports a visibility value (a
// word, or a list of words) naming a public/shared
// audience.
func visibilityWordDeclared(v any) bool {
	switch t := v.(type) {
	case string:
		switch foldKey(t) {
		case "public", "shared", "anyone", "everyone",
			"organization", "organisation",
			"team", "internal", "members", "authenticated",
			// 2026-12-29d audience spellings.
			"anyonewithlink", "world", "all", "global",
			"registered", "loggedin",
			// Audience spellings (2026-12-30):
			// open/link/unlisted sharing, and
			// company/friends/followers audiences
			// a cross identity may legitimately
			// belong to.
			"open", "link", "unlisted", "company",
			"friends", "followers", "published",
			"anyonewiththelink":
			return true
		}
	case []any:
		for _, el := range t {
			if visibilityWordDeclared(el) {
				return true
			}
		}
	}
	return false
}
