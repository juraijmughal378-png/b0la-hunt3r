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
// marker in the cross-identity body (whatever the status;
// the marker must be at least MinCanaryLength characters —
// a shorter marker substring-matches generic bodies and is
// reported inconclusive, never as proof), or a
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
	"encoding/json"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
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
	// shorter than MinCanaryLength, so the match is not
	// proof (review 2026-12-22 R1).
	RuleWeakCanary = "weak_canary_marker"
	// RuleRefusalWithData: a 401/403/404 whose body carries
	// data-shaped content; a partial leak under a refusal
	// status cannot be ruled out (review 2026-12-22 R2).
	RuleRefusalWithData = "refusal_status_with_data_body"
	// RuleOwnerDataInRefusal: a refusal-shaped body that
	// nevertheless contains a substantive owner string
	// value (review 2026-12-22 R2/R3).
	RuleOwnerDataInRefusal = "owner_data_in_refusal_body"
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
	weakCanaryMatched := false
	if canary := strings.TrimSpace(in.Canary); canary != "" && containsCanary(in.Cross.Body, canary) {
		if utf8.RuneCountInString(canary) >= MinCanaryLength {
			return Result{Bypassed, RuleCanaryMarker,
				"cross-identity body contains the owner's canary marker", false}
		}
		weakCanaryMatched = true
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
		return Result{Bypassed, RuleIdenticalBody,
			"cross-identity body is identical to the owner's after masking rotating fields", false}
	}

	if weakCanaryMatched {
		return Result{Inconclusive, RuleWeakCanary,
			"cross-identity body contains the supplied canary, but the canary is shorter than " +
				strconv.Itoa(MinCanaryLength) + " characters and a marker that short matches generic bodies, so the match is not proof; plant a unique marker of at least " +
				strconv.Itoa(MinCanaryLength) + " characters (longer and high-entropy preferred) and re-probe", false}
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
	"error": true, "errors": true, "err": true,
	"message": true, "msg": true, "detail": true, "details": true,
	"title": true, "type": true, "code": true, "status": true,
	"statuscode": true, "success": true, "ok": true,
	"data": true, "result": true, "results": true, "items": true,
	"records": true, "payload": true, "total": true, "count": true,
	"timestamp": true, "path": true, "traceid": true,
	"requestid": true, "correlationid": true, "instance": true,
	"errorscode": true, "errorcode": true,
}

// wrapperKeys hold the payload in envelope-style APIs.
var wrapperKeys = []string{"data", "result", "payload", "items", "results", "records"}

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
	// All-nullish object ({"user":null,"posts":[]}, the
	// GraphQL data payload of a refused field) is empty
	// whatever its keys. false/0 are values, not nullish.
	allNullish := true
	for _, k := range keys {
		v := obj[k]
		fk := foldKey(k)
		folded[fk] = v
		// A later key folding to the same name replaces the
		// value, so any cached shape for the earlier value
		// must not survive it.
		delete(childShape, fk)
		switch t := v.(type) {
		case nil:
		case string:
			if strings.TrimSpace(t) != "" {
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
		default:
			allNullish = false
		}
	}
	if allNullish {
		return shapeEmpty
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
	for _, k := range []string{"message", "msg", "detail", "details", "title"} {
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
			// spellings in some APIs, not errors.
			if b, isBool := v.(bool); isBool && !b {
				continue
			}
			if n, isNum := v.(json.Number); isNum && (n.String() == "0" || n.String() == "0.0") {
				continue
			}
			return true
		}
	}
	for _, k := range []string{"success", "ok"} {
		if b, isBool := folded[k].(bool); isBool && !b {
			return true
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
	"a": true, "an": true, "the": true, "to": true, "of": true,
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
	for _, k := range []string{"message", "msg", "detail", "details", "title"} {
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
		}
	}
	if s, isStr := folded["status"].(string); isStr {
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
	for _, k := range []string{"code", "statuscode"} {
		if s, isStr := folded[k].(string); isStr {
			switch foldKey(s) {
			case "", "ok", "success", "successful", "0", "200",
				"201", "202", "204":
			default:
				if !errorWord(s) {
					return true // e.g. "PENDING"
				}
			}
		}
	}
	for _, k := range []string{"count", "total"} {
		if n, isNum := folded[k].(json.Number); isNum {
			if f, err := n.Float64(); err == nil && f > 0 {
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
	for _, k := range []string{"message", "msg", "detail", "details", "title"} {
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
		return errorWord(t)
	}
	return false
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
}

func authzOrErrorPhrase(s string) bool {
	lower := strings.ToLower(s)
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
				"errorcode", "statuscode", "errorscode":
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
func looksLikeErrorHead(head string) bool {
	s := strings.TrimSpace(strings.ToLower(head))
	if !strings.HasPrefix(s, "{") {
		return false
	}
	if headHasDataPayload(s) {
		return false
	}
	s = strings.TrimSpace(s[1:])
	for _, key := range []string{`"error"`, `"errors"`} {
		if strings.HasPrefix(s, key) {
			rest := strings.TrimSpace(s[len(key):])
			if !strings.HasPrefix(rest, ":") {
				return false
			}
			rest = strings.TrimSpace(rest[1:])
			// Truthy error value only: a non-empty string,
			// true, an object, or a non-empty array.
			return strings.HasPrefix(rest, `{"`) ||
				strings.HasPrefix(rest, "[{") ||
				strings.HasPrefix(rest, `["`) ||
				strings.HasPrefix(rest, "true") ||
				(len(rest) > 1 && rest[0] == '"' && rest[1] != '"')
		}
	}
	for _, frag := range []string{`"success":false`, `"success": false`, `"ok":false`, `"ok": false`} {
		if strings.HasPrefix(s, frag) {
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
			rest := strings.TrimSpace(lower[from+i+len(needle):])
			from += i + len(needle)
			if !strings.HasPrefix(rest, ":") {
				continue
			}
			rest = strings.TrimSpace(rest[1:])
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

func privateKey(folded string) bool {
	if privateKeys[folded] {
		return true
	}
	for _, sub := range privateKeySubstrings {
		if strings.Contains(folded, sub) {
			return true
		}
	}
	return false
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
		return st.private ||
			(st.fields >= 2 && st.score >= 16 && st.maxString >= 8)
	default:
		return false
	}
}

type distinctStats struct {
	private   bool
	fields    int
	score     int
	maxString int
}

func (st *distinctStats) addString(s string) {
	n := utf8.RuneCountInString(strings.TrimSpace(s))
	if n < 3 {
		return
	}
	st.fields++
	if n > 32 {
		st.score += 32
	} else {
		st.score += n
	}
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
			if privateKey(fk) && substantivePrivateValue(val) {
				st.private = true
			}
			switch val.(type) {
			case map[string]any, []any:
				st.walk(val, depth+1)
			case string:
				s := val.(string)
				// Meta text counts only when it is
				// substantive non-boilerplate content
				// (a private title/message, R3); generic
				// and envelope fields never count.
				if genericKeys[fk] {
					continue
				}
				if metaKeys[fk] &&
					(utf8.RuneCountInString(strings.TrimSpace(s)) < 12 ||
						genericEnvelopeText(s)) {
					continue
				}
				st.addString(s)
			case json.Number:
				if metaKeys[fk] || genericKeys[fk] {
					continue
				}
				digits := 0
				for _, r := range val.(json.Number).String() {
					if r >= '0' && r <= '9' {
						digits++
					}
				}
				if digits > 0 {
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
			switch el.(type) {
			case map[string]any, []any:
				st.walk(el, depth+1)
			case string:
				st.addString(el.(string))
			}
		}
	}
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

// unwrapVariants yields v plus its envelope payload / sole
// array element, so wrapper differences do not hide proof.
func unwrapVariants(v any) []any {
	out := []any{v}
	if obj, isObj := v.(map[string]any); isObj {
		for k, val := range obj {
			fk := foldKey(k)
			for _, wk := range wrapperKeys {
				if fk == wk {
					out = append(out, val)
				}
			}
		}
	}
	if arr, isArr := v.([]any); isArr && len(arr) == 1 {
		out = append(out, arr[0])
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
	if !writeCanonical(&b, v, depth) {
		return "", false
	}
	return b.String(), true
}

func writeCanonical(b *strings.Builder, v any, depth int) bool {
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
		writeQuoted(b, t)
	case []any:
		b.WriteByte('[')
		for i, el := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if !writeCanonical(b, el, depth+1) {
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
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeQuoted(b, k)
			b.WriteByte(':')
			if volatileKeys[foldKey(k)] {
				// Mask the rotating value, keep presence:
				// absent vs present stays different.
				b.WriteString("<volatile>")
				continue
			}
			if !writeCanonical(b, t[k], depth+1) {
				return false
			}
		}
		b.WriteByte('}')
	default:
		return false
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
	s = isoTimeRe.ReplaceAllString(s, "<time>")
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
// phrased unusually: short plain text (a refusal message,
// not a payload — owner-string overlap is checked
// separately), and HTML pages naming a refusal early (the
// WAF shape). Structured-looking text (starting {, [ or ")
// is never a plain refusal page, however short: a truncated
// JSON payload under a 403 is data-shaped.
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
		return true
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
				return true
			}
		}
	}
	return false
}

// ownerDataInBody reports whether a refusal-shaped cross
// body nevertheless contains a substantive owner string
// value — the partial-leak shape "Access denied to
// <owner's private title>" (R2/R3). Only long, non-
// boilerplate owner values count, longest first, bounded
// in number; the scan covers the full cross body, raw or
// JSON-escaped, like the canary scan.
func ownerDataInBody(ownerBody, crossBody string) bool {
	if utf8.RuneCountInString(strings.TrimSpace(crossBody)) < 12 {
		return false
	}
	vals := ownerStringValues(ownerBody)
	limit := 16
	if len(crossBody) > MaxParseBytes {
		limit = 4 // bound scans over a huge body
	}
	if len(vals) > limit {
		vals = vals[:limit]
	}
	unescaped := ""
	for _, v := range vals {
		if strings.Contains(crossBody, v) {
			return true
		}
		if strings.Contains(crossBody, `\`) {
			if unescaped == "" {
				unescaped = unescapeJSONEscapes(crossBody)
			}
			if strings.Contains(unescaped, v) {
				return true
			}
		}
	}
	return false
}

// ownerStringValues collects substantive string values from
// the owner baseline: at least 12 characters, not envelope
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
		if utf8.RuneCountInString(s) < 12 || seen[s] ||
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
	if dec.More() {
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
	var b strings.Builder
	for _, r := range k {
		switch {
		case r >= '\uff21' && r <= '\uff3a':
			r = r - '\uff21' + 'a'
		case r >= '\uff41' && r <= '\uff5a':
			r = r - '\uff41' + 'a'
		case r >= '\uff10' && r <= '\uff19':
			r = r - '\uff10' + '0'
		case r == '\u200b' || r == '\u200c' || r == '\u200d' || r == '\ufeff':
			continue
		case r == '_' || r == '-' || r == ' ' || r == '.' || r == '\t':
			continue
		case r >= 'A' && r <= 'Z':
			r = r - 'A' + 'a'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// containsCanary scans the full body (never truncated) for
// the marker, raw or JSON-escaped (\uXXXX, \/, \", \\), so
// an encoder's escaping cannot hide leaked proof.
func containsCanary(body, canary string) bool {
	if strings.Contains(body, canary) {
		return true
	}
	if !strings.Contains(body, `\`) {
		return false
	}
	return strings.Contains(unescapeJSONEscapes(body), canary)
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
