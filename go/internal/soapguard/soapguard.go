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
// application/soap+xml / text/xml / application/xml
// (or other +xml) request content-type with a SOAPAction
// header present, or a wsdl query key.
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
	// Hand-built entries: scrub, dedupe, clamp, claim
	// only what the fields support (2026-12-26).
	labels := make([]string, len(e.Identities))
	for i, id := range e.Identities {
		labels[i] = normalizeLabel(id)
	}
	e.Identities = reviewDedupeStrings(labels)
	e.Statuses = reviewDedupeInts(e.Statuses)
	e.Hits = reviewClampHits(e.Hits)
	e.Operation = foldExtraLetters(e.Operation)
	if reviewSecretShaped(e.Operation) || reviewCredentialPair(e.Operation) ||
		strings.Contains(e.Operation, "@") || len([]rune(e.Operation)) > 128 {
		e.Operation = "{redacted}"
	}
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	served := false
	for _, status := range e.Statuses {
		if status >= 200 && status <= 299 {
			served = true
		}
	}
	if !served && e.Verdict != VerdictFaultDetail && e.Verdict != VerdictActionMismatch {
		return fmt.Sprintf("SOAP operation %s recorded without a 2xx serve in its own statuses; %s",
			e.Operation, seen)
	}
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
		hasAction := len(recordedActions(e.RequestHeaders)) > 0
		ctSOAP := soapContentType(e.RequestHeaders) &&
			(hasHeaderFolded(e.RequestHeaders, "soapaction") || hasAction)
		wsdlQuery := hasWSDLQuery(e.URL)
		detected := req.envelope || resp.envelope || ctSOAP || wsdlQuery

		// WSDL: loud only with a WSDL-shaped body served
		// 2xx. A ?wsdl request answered without one is not
		// flagged, and a WSDL body counts even without the
		// query key (e.g. a .wsdl path). A JSON content-type
		// suppresses shape judgement only when no SOAP/XML
		// content-type is also recorded: contradictory
		// duplicate headers must not hide a served document.
		jsonOnly := jsonContentType(e.ResponseHeaders) &&
			!soapContentType(e.ResponseHeaders)
		if served && !jsonOnly && wsdlShaped(e.ResponseBody) {
			add(template, method, VerdictWSDLServed, "", nil, e)
		}

		// Fault detail: judged on the fault shape itself,
		// any status (SOAP faults commonly ride a 500).
		if cats := faultCategories(e.ResponseBody); len(cats) > 0 && !jsonOnly {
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
			// The derived operation (response fallback
			// included): a request envelope whose body
			// operation was not recorded still shows a
			// sensitive operation served, via its
			// DeleteUserResponse, with no WS-Security in
			// the request header.
			if req.envelope && !req.hasSecurity && sensitiveOperation(operation) {
				add(template, method, VerdictNoWSSecurity, operation, nil, e)
			}
		}

		// Action mismatch: only when an action value was
		// actually recorded. A redacted/absent value is
		// unjudgeable and skipped, never guessed. Every
		// recorded duplicate is judged: a second SOAPAction
		// or content-type action naming another operation
		// is exactly the filter/dispatcher split, whichever
		// header a given stack happens to read.
		if req.operation != "" {
			for _, action := range recordedActions(e.RequestHeaders) {
				if actionNamesOtherOperation(action, req.operation) {
					add(template, method, VerdictActionMismatch, req.operation, nil, e)
					break
				}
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
	operation = foldExtraLetters(operation)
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
			if sensitiveSegment(segment, marker) {
				return true
			}
		}
	}
	return false
}

// sensitiveSegment reports whether a name segment is a
// sensitive marker or one of its ordinary inflections:
// plural (users, payments), -ing/-ed verb forms
// (exporting, exported, deleting, deleted, transferring,
// transferred). A marker buried in a longer word
// (administered, username) still does not match.
func sensitiveSegment(segment, marker string) bool {
	if segment == marker {
		return true
	}
	for _, suffix := range []string{"s", "es", "ing", "ed"} {
		if segment == marker+suffix {
			return true
		}
	}
	if strings.HasSuffix(marker, "e") {
		// delete -> deleting / deleted.
		if segment == marker[:len(marker)-1]+"ing" ||
			segment == marker+"d" {
			return true
		}
	}
	// transfer -> transferring / transferred (doubled
	// final consonant).
	if n := len(marker); n > 0 {
		doubled := marker + marker[n-1:]
		if segment == doubled+"ing" || segment == doubled+"ed" {
			return true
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
			// Boundary before an uppercase that follows a
			// lowercase (Get|User) or that starts a word
			// after an acronym (URL|Delete, DELETE|User).
			// Inside an acronym there is no boundary, so
			// the acronym stays one segment.
			((runes[i-1] >= 'a' && runes[i-1] <= 'z') ||
				(runes[i-1] >= 'A' && runes[i-1] <= 'Z' &&
					i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z')):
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

// soapContentType reports whether a recorded content-type
// is an XML media type a SOAP exchange rides: the SOAP
// 1.2 type, the classic text/xml, application/xml (the
// other classic SOAP/WSDL spelling — requiring a
// SOAPAction alongside it at the detection gate keeps
// generic XML from counting as SOAP on its own), and any
// +xml structured-syntax suffix. Content-Type is on the
// recorder value allowlist, so this is judgeable on real
// recordings; an absent/redacted value is false. It also
// gates WSDL/fault shape judgement against a contradictory
// JSON header: a document served as application/xml is
// XML however a duplicate header labels it.
func soapContentType(headers []models.HeaderRecord) bool {
	for _, media := range contentTypeEssences(headers) {
		if media == "application/soap+xml" || media == "text/xml" ||
			media == "application/xml" || strings.HasSuffix(media, "+xml") {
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
		if h.Present && strings.EqualFold(foldExtraLetters(strings.TrimSpace(h.Name)), "content-type") && h.Value != "" {
			out = append(out, strings.ToLower(foldExtraLetters(strings.TrimSpace(strings.SplitN(h.Value, ";", 2)[0]))))
		}
	}
	return out
}

// recordedAction returns the first recorded SOAP action
// value, or ("", false) when none was recorded.
func recordedAction(headers []models.HeaderRecord) (string, bool) {
	if actions := recordedActions(headers); len(actions) > 0 {
		return actions[0], true
	}
	return "", false
}

// recordedActions returns every recorded SOAP action
// value: each SOAPAction header value that was recorded
// (normally redacted — see the package comment) and the
// SOAP 1.2 action= parameter of every recorded
// content-type. Duplicates are all returned, never just
// the first: which duplicate a filter or dispatcher reads
// is stack-dependent, so each is judged.
func recordedActions(headers []models.HeaderRecord) []string {
	actions := headerValuesFolded(headers, "soapaction")
	for _, ct := range headerValuesFolded(headers, "content-type") {
		for _, param := range splitContentTypeParams(ct)[1:] {
			name, value, found := strings.Cut(param, "=")
			if found && strings.EqualFold(foldExtraLetters(strings.TrimSpace(name)), "action") {
				actions = append(actions, strings.TrimSpace(value))
			}
		}
	}
	return actions
}

// splitContentTypeParams splits a content-type value on
// ';' outside quoted strings: a quoted action value may
// itself carry ';' (a matrix parameter inside the action
// URI), and splitting inside the quotes would truncate
// the recorded action and invent a mismatch. Backslash
// escapes inside quotes are honoured for splitting and
// left in place for the caller.
func splitContentTypeParams(ct string) []string {
	var parts []string
	start := 0
	inQuotes := false
	for i := 0; i < len(ct); i++ {
		switch {
		case inQuotes && ct[i] == '\\':
			i++
		case ct[i] == '"':
			inQuotes = !inQuotes
		case ct[i] == ';' && !inQuotes:
			parts = append(parts, ct[start:i])
			start = i + 1
		}
	}
	return append(parts, ct[start:])
}

// actionNamesOtherOperation reports whether a recorded
// action value names an operation other than the body
// operation. The action's last path/URN segment is
// compared case-insensitively after stripping any query,
// trailing slash and percent-encoding; an empty or "*"
// action names nothing and is not a mismatch. A fragment
// is ambiguous — svc#DeleteUser names the operation in
// the fragment, DeleteUser#section names it before the
// fragment — so either side naming the operation is a
// match, and only an action where neither side does is a
// mismatch. An encoded slash (%2F) likewise separates
// segments once decoded.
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
	candidates := []string{name}
	if i := strings.IndexByte(name, '#'); i >= 0 {
		candidates = []string{name[:i], name[i+1:]}
	}
	named := false
	for _, candidate := range candidates {
		if i := strings.LastIndexAny(candidate, "/:"); i >= 0 {
			candidate = candidate[i+1:]
		}
		candidate = strings.Trim(strings.TrimSpace(candidate), `"'`)
		if i := strings.Index(candidate, ";"); i >= 0 {
			candidate = candidate[:i]
		}
		if unescaped, err := url.PathUnescape(candidate); err == nil {
			candidate = unescaped
			// Decoded separators split again: the last
			// decoded segment is the named operation.
			if i := strings.LastIndexAny(candidate, "/:"); i >= 0 {
				candidate = candidate[i+1:]
			}
		}
		if candidate == "" || candidate == "*" {
			continue
		}
		named = true
		if strings.EqualFold(foldExtraLetters(candidate), foldExtraLetters(operation)) {
			return false
		}
	}
	return named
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
		if strings.EqualFold(foldExtraLetters(strings.TrimSpace(name)), "wsdl") {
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
		if isIDShaped(seg) || reviewIDSegment(seg) || reviewSecretShaped(seg) {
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
