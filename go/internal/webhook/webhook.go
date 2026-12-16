// Package webhook is the webhook-trust surface inventory
// over recorded traffic: the endpoints that register a
// callback the server will later call, and the receiver
// endpoints that accept event payloads.
//
// Honesty first: signature header values are never
// recorded (not on the capture allowlist), so
// a signature header (X-Hub-Signature, Stripe-Signature,
// …) is unobservable in a recording. This package never
// claims a webhook was unsigned. What it can judge from
// observable data only:
//
//   - callback destination category: a webhook/callback-
//     shaped field (callback_url, webhook_url, notify_url,
//     hook_url and kin, in query, JSON body at any depth,
//     or form body) whose value names a cloud metadata
//     endpoint or an internal host — the SSRF-via-webhook
//     shape — versus an external host, the feature shape.
//     Only the category is kept, never the value or host.
//   - unsigned-looking acceptance: a write to a webhook/
//     callback/hook receiver path served 2xx whose body
//     and query carry no signature-shaped field name
//     (signature, sign, hmac, secret, token). The verdict
//     is named "unsigned-looking" precisely because a
//     signature header may have been present and valid;
//     the recording cannot show it either way.
//   - signature field present: the same receiver write
//     carrying a signature-shaped field — inventoried
//     quiet, since a field name proves nothing about
//     verification either.
//   - cross-identity registration: a write to a webhook
//     path served 2xx to two or more recorded identities.
//     Privilege is not recorded, so this never claims a
//     low-privilege identity registered anything; it
//     marks the surface where registration authorisation
//     is worth a live check.
//   - plain endpoint surface: a webhook-shaped path
//     served/refused with none of the above, inventoried
//     so the surface is known.
//
// Entries group by (method, endpoint template, kind,
// parameter) and are judged by status and destination
// category, loudest first. A verdict is a signal, never
// a finding: the recording cannot prove the server ever
// calls the callback, verifies (or skips) a signature,
// or authorises registration. Confirmation needs a live
// probe; the oracle — never this inventory — decides.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, and values never
// recorded — an entry keeps field names and the host
// category only.
package webhook

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Kinds of webhook shape.
const (
	KindCallbackField   = "callback_field"
	KindReceiverPayload = "receiver_payload"
	KindRegistration    = "registration"
	KindEndpoint        = "endpoint"
)

// Verdicts, in reporting (severity) order.
const (
	VerdictMetadataCallback     = "webhook_metadata_callback_referenced"
	VerdictInternalCallback     = "webhook_internal_callback_referenced"
	VerdictCrossIdentityServed  = "webhook_cross_identity_served"
	VerdictUnsignedLookingServe = "webhook_unsigned_looking_served"
	VerdictCallbackServed       = "webhook_callback_served"
	VerdictEndpointServed       = "webhook_endpoint_served"
	VerdictSignatureFieldServed = "webhook_signature_field_served"
	VerdictInconclusive         = "webhook_inconclusive"
	VerdictRefused              = "webhook_refused"
)

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe = regexp.MustCompile(`^\d+$`)
)

// callbackParams are normalised field names that register
// a destination the server calls back. Normalisation
// lowercases and drops "_", "-" and ".".
var callbackParams = map[string]bool{
	"callback": true, "callbackurl": true, "webhook": true,
	"webhookurl": true, "notifyurl": true, "notificationurl": true,
	"hookurl": true, "targeturl": true, "endpointurl": true,
	"callbackuri": true, "webhookuri": true, "webhookendpoint": true,
	"callbackendpoint": true, "notifyuri": true, "hookuri": true,
	"deliveryurl": true, "postbackurl": true, "pingurl": true,
	"eventurl": true, "subscriberurl": true,
}

// signatureParams are normalised field names that look
// like payload authentication carried in the body/query
// (headers remain unobservable either way).
var signatureParams = map[string]bool{
	"signature": true, "sign": true, "hmac": true,
	"secret": true, "webhooksecret": true, "signingsecret": true,
	"token": true, "webhooktoken": true, "verificationtoken": true,
	"xhubsignature": true, "xsignature": true,
}

// pathWords mark a webhook-shaped path segment.
var pathWords = []string{"webhook", "webhooks", "callback", "callbacks", "hook", "hooks"}

type hostCategory int

const (
	categoryNone hostCategory = iota
	categoryExternal
	categoryInternal
	categoryMetadata
)

// Entry is one (method, endpoint template, kind,
// parameter) inventory row. No field value, host or URL
// is ever recorded.
type Entry struct {
	Method     string
	Endpoint   string
	Verdict    string
	Kind       string
	Param      string // field name only; "" when none applies
	Identities []string
	Hits       int
	Statuses   []int
}

// Detail explains the entry in one sentence. It is
// value-free and states the header blind spot wherever
// it matters.
func foldControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func (e Entry) Detail() string {
	e.Endpoint = foldControls(e.Endpoint)
	for i := range e.Identities {
		e.Identities[i] = foldControls(e.Identities[i])
	}
	where := fmt.Sprintf("%s %s", e.Method, e.Endpoint)
	if e.Param != "" {
		where += fmt.Sprintf(" field %q", e.Param)
	}
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s; values not recorded",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictMetadataCallback:
		return fmt.Sprintf("%s referenced a cloud metadata endpoint category callback destination (%s) — signal only: confirm live whether the server calls it; fix if confirmed: allowlist callback destinations and block metadata/link-local egress", where, seen)
	case VerdictInternalCallback:
		return fmt.Sprintf("%s referenced an internal host category callback destination (%s) — signal only: confirm live whether the server calls it; fix if confirmed: reject loopback/private/link-local callback destinations after DNS resolution", where, seen)
	case VerdictCrossIdentityServed:
		return fmt.Sprintf("%s is a webhook write served 2xx to multiple identities (%s) — signal only: privilege is not recorded, so check live who may register or modify webhooks; fix if confirmed: authorise registration per owner/role", where, seen)
	case VerdictUnsignedLookingServe:
		return fmt.Sprintf("%s accepted a receiver payload 2xx with no signature-shaped field in body/query (%s) — signal only: signature headers are not recorded and may have been present and valid; confirm live with an unsigned payload; fix if confirmed: verify an HMAC signature over the raw body with a per-endpoint secret", where, seen)
	case VerdictCallbackServed:
		return fmt.Sprintf("%s registered an external host category callback and was served 2xx (%s) — the feature-shaped surface, inventoried for coverage; check destination allowlisting live", where, seen)
	case VerdictSignatureFieldServed:
		return fmt.Sprintf("%s accepted a receiver payload 2xx carrying a signature-shaped field (%s) — inventoried quiet: a field name does not prove verification happens", where, seen)
	case VerdictEndpointServed:
		return fmt.Sprintf("%s is a webhook-shaped endpoint served 2xx (%s) — surface inventoried; signature headers are not recorded", where, seen)
	case VerdictRefused:
		return fmt.Sprintf("%s is webhook-shaped and every recorded attempt was refused 4xx (%s) — consistent with validation or authorisation being present", where, seen)
	default:
		return fmt.Sprintf("%s is webhook-shaped with no 2xx serve and not only 4xx refusals (%s) — cannot be judged from the recording alone", where, seen)
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, s := range statuses {
		parts = append(parts, strconv.Itoa(s))
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories webhook shapes in the recordings,
// loudest verdict first, then method, endpoint, kind and
// parameter.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		metadata   bool
		internal   bool
		served     bool
	}
	groups := map[string]*agg{}
	record := func(method, endpoint, kind, param, identity string, status int, category hostCategory) {
		key := method + "\x00" + endpoint + "\x00" + kind + "\x00" + param
		a, ok := groups[key]
		if !ok {
			a = &agg{entry: Entry{Method: method, Endpoint: endpoint, Kind: kind, Param: param},
				identities: map[string]bool{}, statuses: map[int]bool{}}
			groups[key] = a
		}
		a.entry.Hits++
		if id := strings.TrimSpace(identity); id != "" {
			// One identity, however spelled/padded.
			if _, seen := a.identities[strings.ToLower(id)]; !seen {
				a.identities[strings.ToLower(id)] = true
				a.entry.Identities = append(a.entry.Identities, id)
			}
		}
		a.statuses[status] = true
		switch category {
		case categoryMetadata:
			a.metadata = true
		case categoryInternal:
			a.internal = true
		}
		if status >= 200 && status < 300 {
			a.served = true
		}
	}

	// Cross-identity registration pass state, keyed by
	// method+endpoint: identities served 2xx on a write
	// to a webhook-shaped path.
	type registration struct {
		method, endpoint string
		identities       map[string]bool
		statuses         map[int]bool
		hits             int
	}
	registrations := map[string]*registration{}

	for _, ex := range exchanges {
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		endpoint := endpointTemplate(ex.URL)
		webhookPath := isWebhookPath(ex.URL)
		params := requestParams(ex)
		signatureField := ""
		callbackSeen := false
		for _, p := range params {
			norm := normalise(p.name)
			// Smallest name wins: params arrive in map
			// order, so first-seen would be nondeterministic
			// when several signature fields are present.
			if isSignatureName(norm) && (p.present || strings.TrimSpace(p.value) != "") &&
				(signatureField == "" || p.name < signatureField) {
				signatureField = p.name
			}
			if callbackParams[norm] {
				// A callback field is a registration attempt
				// even when its value names no classifiable
				// host: never dress it as a receiver payload.
				callbackSeen = true
				if category, ok := classifyDestination(p.value); ok {
					record(method, endpoint, KindCallbackField, p.name, ex.IdentityLabel, ex.Status, category)
				}
			}
		}
		if !webhookPath {
			continue
		}
		isWrite := method == "POST" || method == "PUT" || method == "PATCH" || method == "DELETE"
		if isWrite {
			// A receiver payload is a write with no callback
			// registration field: the server is being told
			// an event happened, not where to call.
			if !callbackSeen {
				kind := KindReceiverPayload
				param := signatureField
				record(method, endpoint, kind, param, ex.IdentityLabel, ex.Status, categoryNone)
				// Mark signature presence on the group via a
				// distinct param, judged below.
			}
			if ex.Status >= 200 && ex.Status < 300 {
				key := method + "\x00" + endpoint
				r, ok := registrations[key]
				if !ok {
					r = &registration{method: method, endpoint: endpoint,
						identities: map[string]bool{}, statuses: map[int]bool{}}
					registrations[key] = r
				}
				if id := strings.TrimSpace(ex.IdentityLabel); id != "" {
					r.identities[strings.ToLower(id)] = true
				}
				r.statuses[ex.Status] = true
				r.hits++
			}
		} else if !callbackSeen {
			record(method, endpoint, KindEndpoint, "", ex.IdentityLabel, ex.Status, categoryNone)
		}
	}
	for _, r := range registrations {
		if len(r.identities) < 2 {
			continue
		}
		for identity := range r.identities {
			for status := range r.statuses {
				record(r.method, r.endpoint, KindRegistration, "", identity, status, categoryNone)
				break
			}
		}
		key := r.method + "\x00" + r.endpoint + "\x00" + KindRegistration + "\x00"
		if a := groups[key]; a != nil {
			for status := range r.statuses {
				a.statuses[status] = true
			}
			a.entry.Hits = r.hits
		}
	}

	out := []Entry{}
	for _, a := range groups {
		e := a.entry
		sort.Strings(e.Identities)
		e.Statuses = sortedStatuses(a.statuses)
		switch {
		case a.metadata:
			e.Verdict = VerdictMetadataCallback
		case a.internal:
			e.Verdict = VerdictInternalCallback
		case e.Kind == KindRegistration && a.served:
			e.Verdict = VerdictCrossIdentityServed
		case a.served && e.Kind == KindReceiverPayload && e.Param != "":
			e.Verdict = VerdictSignatureFieldServed
		case a.served && e.Kind == KindReceiverPayload:
			e.Verdict = VerdictUnsignedLookingServe
		case a.served && e.Kind == KindCallbackField:
			e.Verdict = VerdictCallbackServed
		case a.served:
			e.Verdict = VerdictEndpointServed
		case onlyRefused(e.Statuses):
			e.Verdict = VerdictRefused
		default:
			e.Verdict = VerdictInconclusive
		}
		out = append(out, e)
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
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Param < out[j].Param
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictMetadataCallback:
		return 0
	case VerdictInternalCallback:
		return 1
	case VerdictCrossIdentityServed:
		return 2
	case VerdictUnsignedLookingServe:
		return 3
	case VerdictCallbackServed:
		return 4
	case VerdictEndpointServed:
		return 5
	case VerdictSignatureFieldServed:
		return 6
	case VerdictInconclusive:
		return 7
	default:
		return 8
	}
}

func onlyRefused(statuses []int) bool {
	if len(statuses) == 0 {
		return false
	}
	for _, s := range statuses {
		if s < 400 || s >= 500 {
			return false
		}
	}
	return true
}

// isWebhookPath reports whether any path segment is
// webhook-shaped (webhook, callbacks, hooks, or a
// segment containing webhook/callback as a word part).
func isWebhookPath(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	for _, seg := range strings.Split(strings.ToLower(parsed.Path), "/") {
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		// hook-receiver, my-hooks, hooks.json are webhook
		// shaped; hookworm/shook (hook inside a word) are not.
		for _, tok := range strings.FieldsFunc(seg, func(r rune) bool {
			return r == '-' || r == '_' || r == '.'
		}) {
			for _, word := range pathWords {
				if tok == word {
					return true
				}
			}
			if strings.Contains(tok, "webhook") || strings.Contains(tok, "callback") {
				return true
			}
		}
	}
	return false
}

type param struct {
	name, value string
	present     bool // non-string, non-null JSON value
}

// requestParams reads query parameters plus body fields
// (JSON string fields at any depth, form fields). Names
// are kept; values are read only to classify a callback
// destination and never recorded.
func requestParams(ex models.Exchange) []param {
	var out []param
	if parsed, err := url.Parse(ex.URL); err == nil {
		for name, values := range parsed.Query() {
			for _, v := range values {
				out = append(out, param{name: name, value: v})
			}
		}
	}
	body := strings.TrimSpace(strings.TrimPrefix(ex.RequestBody, "\ufeff"))
	if body == "" {
		return out
	}
	if body[0] == '{' || body[0] == '[' {
		if parsed, err := jsonx.Parse([]byte(body)); err == nil {
			collectJSONParams(parsed, 0, &out)
		}
		return out
	}
	if values, err := url.ParseQuery(body); err == nil {
		for name, vs := range values {
			for _, v := range vs {
				out = append(out, param{name: name, value: v})
			}
		}
	}
	return out
}

func collectJSONParams(value any, depth int, out *[]param) {
	if depth > 64 {
		return
	}
	switch v := value.(type) {
	case *jsonx.Object:
		for _, key := range v.Keys {
			child := v.Values[key]
			switch c := child.(type) {
			case string:
				*out = append(*out, param{name: key, value: c})
			case nil:
				// A null signature field is no signature.
				*out = append(*out, param{name: key})
			default:
				// A non-string signature field still counts
				// as present (present flag, empty value).
				*out = append(*out, param{name: key, present: true})
			}
			collectJSONParams(child, depth+1, out)
		}
	case []any:
		for _, item := range v {
			collectJSONParams(item, depth+1, out)
		}
	}
}

// classifyDestination categorises a callback value's host
// without keeping it. ok is false when the value is not
// a URL/host at all.
func classifyDestination(value string) (hostCategory, bool) {
	// Browser URL cleanup: tab/LF/CR vanish, backslashes are
	// slashes in special-scheme URLs.
	trimmed := strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(strings.TrimSpace(value))
	if trimmed == "" || strings.Contains(trimmed, " ") {
		return categoryNone, false
	}
	trimmed = strings.ReplaceAll(trimmed, "\\", "/")
	host := ""
	if parsed, err := url.Parse(trimmed); err == nil && parsed.Host != "" {
		host = parsed.Hostname()
	} else if !strings.Contains(trimmed, "://") {
		// Bare host form: 169.254.169.254/latest, localhost:8080/hook.
		// Require a dot, port, bracket or localhost so a bare
		// word stays unclassifiable.
		first := strings.SplitN(strings.TrimPrefix(trimmed, "//"), "/", 2)[0]
		if strings.ContainsAny(first, ".:[") || strings.EqualFold(first, "localhost") {
			if parsed, err := url.Parse("//" + strings.TrimPrefix(trimmed, "//")); err == nil {
				host = parsed.Hostname()
			}
		}
	}
	if host == "" {
		return categoryNone, false
	}
	host = strings.TrimRight(strings.ToLower(host), ".")
	if i := strings.Index(host, "%"); i >= 0 {
		host = host[:i] // IPv6 zone
	}
	switch host {
	case "169.254.169.254", "169.254.170.2", "metadata.google.internal",
		"100.100.100.200", "fd00:ec2::254":
		return categoryMetadata, true
	case "localhost":
		return categoryInternal, true
	}
	if strings.HasSuffix(host, ".localhost") {
		return categoryInternal, true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		ip = parseAltIPv4(host)
	}
	if ip != nil {
		if v4 := ip.To4(); v4 != nil {
			switch v4.String() {
			case "169.254.169.254", "169.254.170.2", "100.100.100.200":
				return categoryMetadata, true
			}
		}
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return categoryInternal, true
		}
		return categoryExternal, true
	}
	if strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") ||
		!strings.Contains(host, ".") {
		return categoryInternal, true
	}
	return categoryExternal, true
}

// parseAltIPv4 reads inet_aton spellings a browser/server
// resolver accepts: 127.1, 2130706433, 0x7f000001,
// 0177.0.0.1. Returns nil for anything else.
func parseAltIPv4(host string) net.IP {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil
		}
		base := 10
		digits := part
		switch {
		case strings.HasPrefix(strings.ToLower(part), "0x"):
			base, digits = 16, part[2:]
		case len(part) > 1 && part[0] == '0':
			base, digits = 8, part[1:]
		}
		n, err := strconv.ParseUint(digits, base, 64)
		if err != nil {
			return nil
		}
		nums[i] = n
	}
	for i := 0; i < len(nums)-1; i++ {
		if nums[i] > 255 {
			return nil
		}
	}
	last := nums[len(nums)-1]
	remaining := 4 - (len(nums) - 1)
	if last >= uint64(1)<<(8*remaining) {
		return nil
	}
	ip := make(net.IP, 4)
	for i := 0; i < len(nums)-1; i++ {
		ip[i] = byte(nums[i])
	}
	for i := 0; i < remaining; i++ {
		ip[3-i] = byte(last >> (8 * i))
	}
	return ip
}

func isSignatureName(norm string) bool {
	return signatureParams[norm] || strings.Contains(norm, "signature") ||
		strings.Contains(norm, "hmac")
}

func normalise(name string) string {
	// data[callback_url] / callback_url[] name callback_url.
	if i := strings.Index(name, "["); i >= 0 {
		inner := strings.TrimSuffix(name[i+1:], "]")
		if inner != "" {
			name = inner
		} else {
			name = name[:i]
		}
	}
	lowered := strings.ToLower(name)
	lowered = strings.ReplaceAll(lowered, "_", "")
	lowered = strings.ReplaceAll(lowered, "-", "")
	lowered = strings.ReplaceAll(lowered, ".", "")
	return lowered
}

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
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i] // matrix params (session ids) never recorded
		}
		if seg == "" {
			continue
		}
		decoded := seg
		if d, err := url.PathUnescape(seg); err == nil {
			decoded = d
		}
		if numericRe.MatchString(decoded) || uuidRe.MatchString(decoded) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	endpoint := "/" + strings.Join(segments, "/")
	if parsed.Host != "" {
		scheme := strings.ToLower(parsed.Scheme)
		host := strings.TrimRight(strings.ToLower(parsed.Hostname()), ".")
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if port := parsed.Port(); port != "" &&
			!(scheme == "https" && port == "443") &&
			!(scheme == "http" && port == "80") {
			host += ":" + port
		}
		endpoint = scheme + "://" + host + endpoint
	}
	return endpoint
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
	for s := range set {
		out = append(out, s)
	}
	sort.Ints(out)
	return out
}
