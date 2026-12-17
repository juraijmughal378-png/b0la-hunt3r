// Package soapguard is the SOAP/XML web-service surface
// inventory over recorded traffic: the legacy service
// shape that bypasses REST middleware.
//
// A SOAP endpoint often sits beside the REST API sharing
// the same data but not the same controls: the WAF rules,
// auth middleware and rate limits written for JSON routes
// never see it. The shapes that matter from traffic alone:
//
//   - soap_wsdl_served (loud): a 2xx response whose body
//     is WSDL-shaped (a definitions element plus WSDL
//     vocabulary). A ?wsdl request alone is not flagged —
//     only a served WSDL document is, because that hands
//     an attacker the full operation and type catalogue.
//   - soap_no_wssecurity (loud): a sensitive operation
//     (admin/delete/export/transfer/payment/user in the
//     operation name) served 2xx with no WS-Security
//     Security element in the envelope header. Non-
//     sensitive operations without WS-Security are quiet
//     inventory only (soap_operation_served).
//   - soap_action_mismatch (loud): the recorded SOAPAction
//     (or the SOAP 1.2 action= content-type parameter)
//     names a different operation than the body's first
//     element — action spoofing shape: a filter authorising
//     on the header while the dispatcher executes the body.
//   - soap_fault_detail (quiet): a SOAP Fault whose
//     faultstring carries exception/stack/SQL/path shapes.
//     Categories only, never the text.
//   - soap_operation_served (quiet): operation inventory
//     for every served 2xx SOAP exchange.
//
// Detection: a SOAP Envelope element in the request or
// response body (prefixed *:Envelope, or unprefixed
// Envelope carrying a SOAP namespace), or an
// application/soap+xml / text/xml request content-type
// with a SOAPAction header present, or a wsdl query key.
// WSDL-shaped and Fault-shaped response bodies are also
// judged on their own shape, envelope or not.
//
// SOAPAction value availability, stated plainly: the
// recorder's header-value allowlist does not include
// soapaction, so in a normal recording the header's
// presence is known but its value is redacted and the
// mismatch check is unjudgeable — it is skipped, never
// guessed. The check fires only when a value was actually
// recorded (a future allowlist change, a hand-built
// recording), or via the SOAP 1.2 action= parameter of
// the allowlisted content-type. Content-Type itself is
// allowlisted, so the content-type detection gate works
// on real recordings.
//
// A verdict is a signal, never a finding. Limits: WS-
// Security may be replaced by transport-level mTLS or
// HTTP auth, both invisible in the envelope (and HTTP
// auth values are never recorded); a Security element's
// presence says nothing about whether its signature or
// encryption is valid or even checked; some stacks use a
// service-level SOAPAction that legitimately differs from
// the operation name; a served WSDL may be a deliberate
// public contract; a sensitive-looking operation name may
// be read-only. Confirmation needs the operator and the
// Week 4 oracle — never this inventory.
//
// XML handling: a careful string scanner, never a parser
// that resolves anything. No external entity expansion
// ever, no DTD processing, comments/CDATA/processing
// instructions are skipped so markup quoted inside them
// does not count, and each body scan is capped at 1 MiB.
// Only element local names (the operation), fault-detail
// categories and shape booleans are retained — never XML
// text, attribute values or element content.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated.
package soapguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts emitted by Analyze.
const (
	VerdictWSDLServed      = "soap_wsdl_served"
	VerdictNoWSSecurity    = "soap_no_wssecurity"
	VerdictActionMismatch  = "soap_action_mismatch"
	VerdictFaultDetail     = "soap_fault_detail"
	VerdictOperationServed = "soap_operation_served"
)

// maxScanBytes caps each body scan at 1 MiB. A SOAP
// envelope, WSDL head or fault string beyond that is not
// judged; the cap keeps a hostile or bloated recording
// from making the inventory quadratic.
const maxScanBytes = 1 << 20

// maxOperationBytes caps a recorded operation name. A
// longer element name is not a plausible operation and is
// dropped to "" rather than retained.
const maxOperationBytes = 128

// sensitiveMarkers are the operation-name substrings
// (lowercased) that make a WS-Security absence loud.
var sensitiveMarkers = []string{
	"admin", "delete", "export", "transfer", "payment", "user",
}

// Entry is one SOAP signal for one (template, method,
// verdict, operation) group. Operation is an element
// local name only; FaultCategories holds shape categories
// only. No XML text or value is ever recorded.
type Entry struct {
	Template        string
	Method          string
	Verdict         string
	Loud            bool
	Operation       string // element local name, "" when unknown/not applicable
	FaultCategories []string
	Identities      []string
	Hits            int
	Statuses        []int
}

// Detail explains the entry in one sentence, value-free:
// operation local name and fault categories only, never
// XML text or values.
func (e Entry) Detail() string {
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	op := e.Operation
	if op == "" {
		op = "(unknown operation)"
	}
	switch e.Verdict {
	case VerdictWSDLServed:
		return fmt.Sprintf("WSDL document served 2xx, handing out the full operation catalogue; %s — signal only: it may be a deliberate public contract; fix if not: disable WSDL publication in production", seen)
	case VerdictNoWSSecurity:
		return fmt.Sprintf("sensitive SOAP operation %s served 2xx with no WS-Security Security element in the envelope header; %s — signal only: transport mTLS or HTTP auth is invisible in the recording; fix if confirmed: require WS-Security (or equivalent) on sensitive operations", op, seen)
	case VerdictActionMismatch:
		return fmt.Sprintf("recorded SOAP action names a different operation than the body element %s; %s — signal only: some stacks use a service-level action; fix if confirmed: authorise on the dispatched body operation, not the header", op, seen)
	case VerdictFaultDetail:
		return fmt.Sprintf("SOAP fault for %s carries %s detail in its faultstring; %s — categories only, text not recorded; fix: return generic faults and log detail server-side", op, strings.Join(e.FaultCategories, "/"), seen)
	case VerdictOperationServed:
		return fmt.Sprintf("SOAP operation %s served 2xx; %s", op, seen)
	}
	return seen
}

func joinStatuses(statuses []int) string {
	parts := make([]string, len(statuses))
	for i, s := range statuses {
		parts[i] = strconv.Itoa(s)
	}
	return strings.Join(parts, ",")
}

func loudVerdict(verdict string) bool {
	switch verdict {
	case VerdictWSDLServed, VerdictNoWSSecurity, VerdictActionMismatch:
		return true
	}
	return false
}

// Analyze inventories the SOAP surface in exchanges,
// loud entries first, then template, method, verdict and
// operation.
func Analyze(exchanges []models.Exchange) []Entry {
	type key struct {
		template, method, verdict, operation string
	}
	byKey := map[key]*Entry{}
	add := func(template, method, verdict, operation string, categories []string, e models.Exchange) {
		k := key{template, method, verdict, operation}
		en, ok := byKey[k]
		if !ok {
			en = &Entry{Template: template, Method: method, Verdict: verdict,
				Loud: loudVerdict(verdict), Operation: operation}
			byKey[k] = en
		}
		en.Hits++
		for _, c := range categories {
			if !contains(en.FaultCategories, c) {
				en.FaultCategories = append(en.FaultCategories, c)
			}
		}
		if label := normalizeLabel(e.IdentityLabel); !contains(en.Identities, label) {
			en.Identities = append(en.Identities, label)
		}
		if !containsInt(en.Statuses, e.Status) {
			en.Statuses = append(en.Statuses, e.Status)
		}
	}

	for _, e := range exchanges {
		method := normalizeMethod(e.Method)
		template := templateOf(e.URL)
		served := e.Status >= 200 && e.Status <= 299

		req := scanEnvelope(e.RequestBody)
		resp := scanEnvelope(e.ResponseBody)
		_, hasAction := recordedAction(e.RequestHeaders)
		ctSOAP := soapContentType(e.RequestHeaders) &&
			(models.HasHeader(e.RequestHeaders, "soapaction") || hasAction)
		wsdlQuery := hasWSDLQuery(e.URL)
		detected := req.envelope || resp.envelope || ctSOAP || wsdlQuery

		// WSDL: loud only with a WSDL-shaped body served
		// 2xx. A ?wsdl request answered without one is not
		// flagged, and a WSDL body counts even without the
		// query key (e.g. a .wsdl path).
		if served && !jsonContentType(e.ResponseHeaders) && wsdlShaped(e.ResponseBody) {
			add(template, method, VerdictWSDLServed, "", nil, e)
		}

		// Fault detail: judged on the fault shape itself,
		// any status (SOAP faults commonly ride a 500).
		if cats := faultCategories(e.ResponseBody); len(cats) > 0 && !jsonContentType(e.ResponseHeaders) {
			add(template, method, VerdictFaultDetail, req.operation, cats, e)
		}

		if !detected {
			continue
		}

		operation := req.operation
		if operation == "" {
			operation = responseOperation(resp.operation)
		}

		if served {
			// A wsdl query alone is not an operation
			// served: only an envelope or the SOAP
			// content-type gate inventories an operation.
			if req.envelope || resp.envelope || ctSOAP {
				add(template, method, VerdictOperationServed, operation, nil, e)
			}
			if req.envelope && !req.hasSecurity && sensitiveOperation(req.operation) {
				add(template, method, VerdictNoWSSecurity, req.operation, nil, e)
			}
		}

		// Action mismatch: only when an action value was
		// actually recorded. A redacted/absent value is
		// unjudgeable and skipped, never guessed.
		if req.operation != "" {
			if action, ok := recordedAction(e.RequestHeaders); ok &&
				actionNamesOtherOperation(action, req.operation) {
				add(template, method, VerdictActionMismatch, req.operation, nil, e)
			}
		}
	}

	out := make([]Entry, 0, len(byKey))
	for _, en := range byKey {
		sort.Strings(en.Identities)
		sort.Ints(en.Statuses)
		sort.Strings(en.FaultCategories)
		out = append(out, *en)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Verdict != out[j].Verdict {
			return out[i].Verdict < out[j].Verdict
		}
		return out[i].Operation < out[j].Operation
	})
	return out
}

// sensitiveOperation reports whether an operation name
// carries a sensitive marker as a whole name segment
// (camelCase / snake_case split, plural tolerated), so
// GetAdministeredDoses is not "admin" while GetUsers is
// still user-shaped. A name with no segment boundaries at
// all falls back to substring matching.
func sensitiveOperation(operation string) bool {
	segments := nameSegments(operation)
	if len(segments) <= 1 {
		lower := strings.ToLower(operation)
		for _, marker := range sensitiveMarkers {
			if strings.Contains(lower, marker) {
				return true
			}
		}
		return false
	}
	for _, segment := range segments {
		for _, marker := range sensitiveMarkers {
			if segment == marker || segment == marker+"s" {
				return true
			}
		}
	}
	return false
}

// nameSegments splits an operation name on camelCase
// humps, underscores, hyphens and digits, lower-cased.
func nameSegments(operation string) []string {
	var segments []string
	var current []rune
	flush := func() {
		if len(current) > 0 {
			segments = append(segments, strings.ToLower(string(current)))
			current = nil
		}
	}
	runes := []rune(operation)
	for i, r := range runes {
		switch {
		case r == '_' || r == '-' || r == '.' || (r >= '0' && r <= '9'):
			flush()
		case r >= 'A' && r <= 'Z' && len(current) > 0 &&
			!(runes[i-1] >= 'A' && runes[i-1] <= 'Z' &&
				i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z'):
			flush()
			current = append(current, r)
		default:
			current = append(current, r)
		}
	}
	flush()
	return segments
}

// responseOperation normalises a response body element
// name for inventory when no request operation is known:
// a trailing "Response" is stripped so GetUserResponse
// inventories as GetUser. A bare "Response" or a Fault
// is not an operation.
func responseOperation(operation string) string {
	if operation == "Fault" {
		return ""
	}
	if strings.HasSuffix(operation, "Response") && len(operation) > len("Response") {
		return operation[:len(operation)-len("Response")]
	}
	return operation
}

// soapContentType reports whether the recorded request
// content-type is a SOAP media type. Content-Type is on
// the recorder value allowlist, so this is judgeable on
// real recordings; an absent/redacted value is false.
func soapContentType(headers []models.HeaderRecord) bool {
	for _, media := range contentTypeEssences(headers) {
		if media == "application/soap+xml" || media == "text/xml" {
			return true
		}
	}
	return false
}

// jsonContentType reports whether any recorded content-type
// is a JSON media type: WSDL/Fault markup quoted inside a
// JSON body is data, not a served SOAP document.
func jsonContentType(headers []models.HeaderRecord) bool {
	for _, media := range contentTypeEssences(headers) {
		if media == "application/json" || strings.HasSuffix(media, "+json") {
			return true
		}
	}
	return false
}

// contentTypeEssences returns the lower-cased media essence
// of every recorded content-type header (duplicates judged,
// not just the first).
func contentTypeEssences(headers []models.HeaderRecord) []string {
	var out []string
	for _, h := range headers {
		if h.Present && strings.EqualFold(strings.TrimSpace(h.Name), "content-type") && h.Value != "" {
			out = append(out, strings.ToLower(strings.TrimSpace(strings.SplitN(h.Value, ";", 2)[0])))
		}
	}
	return out
}

// recordedAction returns the recorded SOAP action value:
// the SOAPAction header value when one was recorded
// (normally redacted — see the package comment), else
// the SOAP 1.2 action= parameter of the allowlisted
// content-type. ("", false) when neither is available.
func recordedAction(headers []models.HeaderRecord) (string, bool) {
	if value, ok := models.HeaderValue(headers, "soapaction"); ok {
		return value, true
	}
	ct, ok := models.HeaderValue(headers, "content-type")
	if !ok {
		return "", false
	}
	for _, param := range strings.Split(ct, ";")[1:] {
		name, value, found := strings.Cut(param, "=")
		if found && strings.EqualFold(strings.TrimSpace(name), "action") {
			return strings.TrimSpace(value), true
		}
	}
	return "", false
}

// actionNamesOtherOperation reports whether a recorded
// action value names an operation other than the body
// operation. The action's last path/URN segment is
// compared case-insensitively after stripping any query,
// fragment, trailing slash and percent-encoding; an empty
// or "*" action names nothing and is not a mismatch.
func actionNamesOtherOperation(action, operation string) bool {
	name := strings.Trim(strings.TrimSpace(action), `"'`)
	if i := strings.IndexByte(name, '?'); i >= 0 {
		name = name[:i]
	}
	// A trailing slash after the operation is spelling; a
	// bare authority (http://host/) names no operation.
	if trimmed := strings.TrimSuffix(name, "/"); trimmed != name {
		if i := strings.Index(trimmed, "://"); i >= 0 &&
			!strings.Contains(trimmed[i+3:], "/") {
			return false
		}
		name = trimmed
	}
	if i := strings.LastIndexAny(name, "/#:"); i >= 0 {
		name = name[i+1:]
	}
	name = strings.Trim(strings.TrimSpace(name), `"'`)
	if i := strings.Index(name, ";"); i >= 0 {
		name = name[:i]
	}
	if unescaped, err := url.PathUnescape(name); err == nil {
		name = unescaped
	}
	if name == "" || name == "*" {
		return false
	}
	return !strings.EqualFold(name, operation)
}

// hasWSDLQuery reports whether the URL query carries a
// wsdl key (any value, including the bare ?wsdl form).
func hasWSDLQuery(rawURL string) bool {
	parsed, err := url.Parse(browserURLSpelling(rawURL))
	if err != nil {
		return false
	}
	// url.Values drops semicolon-separated pairs; stacks
	// that split on ';' still see the wsdl key.
	for _, pair := range strings.FieldsFunc(parsed.RawQuery, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, _, _ := strings.Cut(pair, "=")
		if unescaped, err := url.QueryUnescape(name); err == nil {
			name = unescaped
		}
		if strings.EqualFold(strings.TrimSpace(name), "wsdl") {
			return true
		}
	}
	return false
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, so one entry
// covers every object of a service endpoint. Scheme,
// host, query and userinfo are dropped.
func templateOf(rawURL string) string {
	parsed, err := url.Parse(browserURLSpelling(rawURL))
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		seg = cleanSegment(seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg)
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func containsInt(list []int, want int) bool {
	for _, n := range list {
		if n == want {
			return true
		}
	}
	return false
}
