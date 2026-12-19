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
	"crypto/sha256"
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
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe  = regexp.MustCompile(`^-?\d+$`)
	xmlFieldRe = regexp.MustCompile(`<([A-Za-z][A-Za-z0-9_.\-]*)(?:\s[^>]*)?>([^<]*)</[A-Za-z][^>]*>`)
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
	"webhookendpointurl": true, "destinationurl": true,
	"receiverurl": true, "eventcallbackurl": true,
	"notifyendpoint": true, "hookendpoint": true,
}

// signatureParams are normalised field names that look
// like payload authentication carried in the body/query
// (headers remain unobservable either way).
var signatureParams = map[string]bool{
	"signature": true, "sign": true, "hmac": true,
	"secret": true, "webhooksecret": true, "signingsecret": true,
	"token": true, "webhooktoken": true, "verificationtoken": true,
	"xhubsignature": true, "xsignature": true,
	"sharedsecret": true, "secretkey": true,
	"signingkey": true, "clientsecret": true,
	"apisecret": true, "accesstoken": true,
	"authtoken": true,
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
		if isFormatRune(r) {
			return -1
		}
		if r < 0x20 || r == 0x7f || r == '\u0085' || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
}

// isFormatRune reports invisible format/bidi characters
// that split spellings and spoof rendered reports.
func isFormatRune(r rune) bool {
	switch {
	case r == '\u00ad' || r == '\u061c' || r == '\u180e' || r == '\ufeff':
		return true
	case r >= '\u200b' && r <= '\u200f':
		return true
	case r >= '\u202a' && r <= '\u202e':
		return true
	case r >= '\u2060' && r <= '\u2064':
		return true
	case r >= '\u2066' && r <= '\u206f':
		return true
	case r >= '\ufe00' && r <= '\ufe0f':
		return true
	}
	return false
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'χ': 'x',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w',
}

// foldLookalikes folds fullwidth and homoglyph spellings
// to the plain form and drops format/bidi characters, so
// an obfuscated spelling judges and groups like its
// plain form (2026-12-19).
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		if r >= '\uff01' && r <= '\uff5e' {
			return r - 0xfee0
		}
		if r == '\u3000' {
			return ' '
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		return r
	}, s)
}

var secretPrefixes = []string{
	"sk-live-", "sk_live_", "sk-", "ghp_", "gho_", "github_pat_",
	"akia", "asia", "aiza", "xoxb-", "xoxp-", "glpat-",
}

// containsSecretShape reports credential-shaped material
// anywhere in s: a known provider prefix glued to other
// text, or a token/email-shaped field.
func containsSecretShape(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-' || r == '_' || r == '@' || r == '.')
	}) {
		if strings.Contains(field, "@") || models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

// canonicalIdentity is the one spelling an identity is
// grouped and shown under: trimmed, lowercased and free
// of zero-width padding, so "Alice", " alice " and a
// zero-width-padded spelling are one identity in any
// input order (wave 48).
func canonicalIdentity(identity string) string {
	id := strings.ToLower(strings.TrimSpace(foldLookalikes(identity)))
	if id == "" {
		return ""
	}
	// A secret/email-shaped or unbounded label is never
	// printed; the hash suffix keeps distinct labels
	// distinct records instead of merging them.
	if containsSecretShape(id) || len([]rune(id)) > 64 {
		sum := sha256.Sum256([]byte(id))
		return fmt.Sprintf("{redacted}~%x", sum[:4])
	}
	return id
}

// canonicalMethod strips whitespace/control padding from
// inside a method token: a recorded method is one token,
// and a forged line inside it must never reach Detail.
func canonicalMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || r == '\u0085' || r == '\u2028' || r == '\u2029' {
			return -1
		}
		return r
	}, foldLookalikes(method))
	method = strings.ToUpper(method)
	if method == "" {
		return ""
	}
	// A credential recorded as the method, or an
	// unbounded/non-token method, is never printed.
	if containsSecretShape(method) || len(method) > 16 ||
		strings.IndexFunc(method, func(r rune) bool {
			return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
		}) >= 0 {
		return "{redacted}"
	}
	return method
}

func (e Entry) Detail() string {
	e.Method = foldControls(e.Method)
	e.Endpoint = foldControls(e.Endpoint)
	for i := range e.Identities {
		e.Identities[i] = foldControls(e.Identities[i])
	}
	where := fmt.Sprintf("%s %s", e.Method, e.Endpoint)
	if e.Param != "" {
		param := foldControls(e.Param)
		if containsSecretShape(param) {
			param = "{redacted}"
		}
		where += fmt.Sprintf(" field %q", param)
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
		if id := canonicalIdentity(identity); id != "" {
			// One identity, however spelled/padded, shown
			// under its canonical spelling either way round.
			if _, seen := a.identities[id]; !seen {
				a.identities[id] = true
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
		method := canonicalMethod(ex.Method)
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
			if (isSignatureName(norm) ||
				(metaSignatureName(norm) && len(strings.TrimSpace(p.value)) >= 16)) &&
				(p.present || strings.TrimSpace(p.value) != "") {
				// Only a canonical field name is recorded:
				// a bracket prefix or a canary glued onto a
				// signature-shaped name is attacker-chosen
				// text, not a field name worth keeping.
				if name := canonicalSignatureName(p.name); signatureField == "" || name < signatureField {
					signatureField = name
				}
			}
			if callbackParams[norm] {
				// A callback field is a registration attempt
				// even when its value names no classifiable
				// host: never dress it as a receiver payload.
				callbackSeen = true
				if category, ok := classifyDestination(p.value); ok {
					record(method, endpoint, KindCallbackField, canonicalParamName(p.name), ex.IdentityLabel, ex.Status, category)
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
				if id := canonicalIdentity(ex.IdentityLabel); id != "" {
					r.identities[id] = true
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
	parsed, err := url.Parse(strings.ReplaceAll(rawURL, "\\", "/"))
	if err != nil {
		return false
	}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		// hookReceiver / hooksReceiver split on the camel
		// hump; lookalike spellings fold to the plain word.
		seg = foldLookalikes(seg)
		var camel strings.Builder
		prevLower := false
		for _, r := range seg {
			if prevLower && r >= 'A' && r <= 'Z' {
				camel.WriteByte('-')
			}
			camel.WriteRune(r)
			prevLower = r >= 'a' && r <= 'z' || r >= '0' && r <= '9'
		}
		seg = strings.ToLower(camel.String())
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
	if body[0] == '<' {
		// XML webhook shape: <callback_url>…</callback_url>,
		// <signature>…</signature>. Tag text only.
		for _, m := range xmlFieldRe.FindAllStringSubmatch(body, -1) {
			out = append(out, param{name: m[1], value: strings.TrimSpace(m[2])})
		}
		return out
	}
	// A malformed pair or a semicolon separator must not
	// discard the whole form body: ParseQuery returns the
	// pairs it could read alongside its error.
	values, _ := url.ParseQuery(strings.ReplaceAll(body, ";", "&"))
	for name, vs := range values {
		for _, v := range vs {
			out = append(out, param{name: name, value: v})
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
			case bool:
				// "signature": false carries no signature.
				*out = append(*out, param{name: key, present: c})
			case []any:
				// An array field's string elements are its
				// values (a list of callback destinations,
				// a list of signatures); an empty or
				// all-empty array carries nothing.
				present := false
				for _, item := range c {
					if str, ok := item.(string); ok && strings.TrimSpace(str) != "" {
						present = true
					} else if item != nil {
						if b, ok := item.(bool); !ok || b {
							present = true
						}
					}
				}
				*out = append(*out, param{name: key, present: present})
				collectArrayValues(key, c, depth+1, out)
			case *jsonx.Object:
				*out = append(*out, param{name: key, present: len(c.Keys) > 0})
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

// collectArrayValues emits a field's string array
// elements as values of that field, recursing into
// nested arrays. Objects inside the array are collected
// by collectJSONParams under their own keys.
func collectArrayValues(key string, arr []any, depth int, out *[]param) {
	if depth > 64 {
		return
	}
	for _, item := range arr {
		switch c := item.(type) {
		case string:
			*out = append(*out, param{name: key, value: c})
		case []any:
			collectArrayValues(key, c, depth+1, out)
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
	// Browsers strip leading C0 controls before parsing.
	trimmed = strings.TrimLeftFunc(trimmed, func(r rune) bool { return r <= 0x20 })
	if trimmed == "" || strings.Contains(trimmed, " ") {
		return categoryNone, false
	}
	trimmed = strings.ReplaceAll(trimmed, "\\", "/")
	// http:host/path, https:/host and https:///host name
	// the same destination as http://host/path to the
	// fetchers that accept them; judge that host, never
	// the scheme word as a single-label internal host.
	for _, scheme := range []string{"https", "http", "wss", "ws", "ftp"} {
		rest, ok := strings.CutPrefix(strings.ToLower(trimmed), scheme+":")
		if !ok {
			continue
		}
		authority := strings.TrimLeft(rest, "/")
		if i := strings.IndexAny(authority, "/?#"); i >= 0 {
			authority = authority[:i]
		}
		if strings.ContainsAny(authority, ".:[") ||
			strings.EqualFold(authority, "localhost") {
			trimmed = scheme + "://" + strings.TrimLeft(rest, "/")
		}
		break
	}
	host := ""
	if parsed, err := url.Parse(trimmed); err == nil && parsed.Host != "" {
		host = parsed.Hostname()
	}
	if host == "" {
		// url.Parse rejects a percent-encoded host outright;
		// a browser percent-decodes it and resolves the
		// result, so extract the authority by hand and let
		// canonicalHost decode it. The bare-host form
		// (169.254.169.254/latest, localhost:8080/hook)
		// lands here too; require a dot, port, bracket or
		// localhost there so a bare word stays
		// unclassifiable.
		rest := trimmed
		bare := true
		if i := strings.Index(rest, "://"); i >= 0 {
			rest, bare = rest[i+3:], false
		} else if strings.HasPrefix(rest, "//") {
			rest, bare = rest[2:], false
		}
		authority := rest
		if i := strings.IndexAny(authority, "/?#"); i >= 0 {
			authority = authority[:i]
		}
		if bare && !strings.ContainsAny(authority, ".:[") &&
			!strings.EqualFold(authority, "localhost") {
			return categoryNone, false
		}
		if i := strings.LastIndex(authority, "@"); i >= 0 {
			authority = authority[i+1:]
		}
		host = authority
		if strings.HasPrefix(host, "[") {
			if i := strings.Index(host, "]"); i >= 0 {
				host = host[1:i]
			}
		} else if i := strings.LastIndex(host, ":"); i >= 0 {
			host = host[:i] // port
		}
	}
	host = canonicalHost(host)
	if host == "" || strings.ContainsAny(host, "/@") {
		return categoryNone, false
	}
	switch host {
	case "metadata.google.internal":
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
		return classifyIP(ip), true
	}
	if ipShaped(host) {
		// Numeric/hex labels that parse as no address
		// (256.256.256.256, 4294967296) name no
		// destination: never dress them external or
		// internal-by-single-label.
		return categoryNone, false
	}
	// Wildcard-DNS names embedding the target address
	// (127.0.0.1.nip.io, 10-0-0-9.sslip.io) resolve to
	// the embedded address, so judge that address.
	if host == "localtest.me" || strings.HasSuffix(host, ".localtest.me") ||
		host == "lvh.me" || strings.HasSuffix(host, ".lvh.me") {
		// Public names that resolve to loopback.
		return categoryInternal, true
	}
	for _, suffix := range []string{".nip.io", ".sslip.io", ".xip.io"} {
		if strings.HasSuffix(host, suffix) {
			if embedded := embeddedIPv4(strings.TrimSuffix(host, suffix)); embedded != nil {
				return classifyIP(embedded), true
			}
			return categoryExternal, true
		}
	}
	if strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") ||
		!strings.Contains(host, ".") {
		return categoryInternal, true
	}
	return categoryExternal, true
}

// canonicalHost folds the spellings a resolver folds:
// percent-encoding, fullwidth characters and the IDNA
// dot variants, then lowercases and drops trailing dots.
// An IPv6 zone is dropped before decoding so its "%25"
// is never mistaken for an encoded character.
func canonicalHost(host string) string {
	if strings.Contains(host, ":") {
		if i := strings.Index(host, "%"); i >= 0 {
			host = host[:i]
		}
	} else {
		for i := 0; i < 3; i++ {
			decoded, err := url.PathUnescape(host)
			if err != nil || decoded == host {
				break
			}
			host = decoded
		}
	}
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= '\uff01' && r <= '\uff5e':
			return r - 0xfee0
		case r == '\u3002' || r == '\uff61':
			return '.'
		}
		return r
	}, host)
	return strings.TrimRight(strings.ToLower(host), ".")
}

// classifyIP judges one parsed address; metadata
// addresses match by value, so expanded and v4-mapped
// spellings ([fd00:0ec2:...:254], [::ffff:a9fe:a9fe])
// are metadata, not merely private.
func classifyIP(ip net.IP) hostCategory {
	for _, metadata := range []string{
		"169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254",
	} {
		if ip.Equal(net.ParseIP(metadata)) {
			return categoryMetadata
		}
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return categoryInternal
	}
	if v4 := ip.To4(); v4 != nil {
		// Benchmarking 198.18/15, reserved 240/4 and the
		// IETF special-purpose 192.0.0/24 are not public
		// destinations a callback should reach.
		if v4[0] == 198 && v4[1]&0xfe == 18 || v4[0] >= 240 ||
			v4[0] == 192 && v4[1] == 0 && v4[2] == 0 {
			return categoryInternal
		}
	}
	return categoryExternal
}

// ipShaped reports whether every label is decimal or
// 0x-hex: an address spelling, valid or not, rather
// than a DNS name.
func ipShaped(host string) bool {
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return false
		}
		digits, hex := label, false
		if strings.HasPrefix(label, "0x") {
			digits, hex = label[2:], true
		}
		if digits == "" {
			return false
		}
		for _, r := range digits {
			if !(r >= '0' && r <= '9' || hex && r >= 'a' && r <= 'f') {
				return false
			}
		}
	}
	return true
}

// embeddedIPv4 finds a dotted quad (127.0.0.1) or dashed
// quad (127-0-0-1) among a wildcard-DNS name's labels.
func embeddedIPv4(name string) net.IP {
	labels := strings.Split(name, ".")
	for i, label := range labels {
		if parts := strings.Split(label, "-"); len(parts) == 4 {
			if ip := quadIP(parts); ip != nil {
				return ip
			}
		}
		if i+4 <= len(labels) {
			if ip := quadIP(labels[i : i+4]); ip != nil {
				return ip
			}
		}
	}
	return nil
}

func quadIP(parts []string) net.IP {
	ip := make(net.IP, 4)
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 8)
		if err != nil || part == "" || (len(part) > 1 && part[0] == '0') {
			return nil
		}
		ip[i] = byte(n)
	}
	return ip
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

// metaSignatureName reports a field about a signature
// (signature_verified, signature_status, hmac_algorithm,
// secret_question): it carries no signature itself and
// must not quiet the verdict — unless its value is long
// enough to be the signature (valid_signature: "sha256=…").
func metaSignatureName(norm string) bool {
	for _, meta := range []string{
		"verified", "isvalid", "signaturevalid", "validsignature",
		"present", "status", "algorithm", "checked", "result",
		"question", "hint", "policy",
	} {
		if strings.Contains(norm, meta) {
			return true
		}
	}
	return false
}

func isSignatureName(norm string) bool {
	if signatureParams[norm] {
		return true
	}
	if metaSignatureName(norm) {
		return false
	}
	if strings.Contains(norm, "signature") || strings.Contains(norm, "hmac") {
		return true
	}
	// client_secret / shared-secret kin carry auth
	// material; secretary is a word, not a secret.
	return strings.Contains(norm, "secret") &&
		!strings.HasPrefix(norm, "secretary")
}

// canonicalParamName unwraps bracket nesting:
// data[callback_url] and callback_url[] both record as
// callback_url. The bracket prefix is attacker-chosen
// text and is never recorded (wave 48).
func canonicalParamName(name string) string {
	for i := 0; i < 8; i++ {
		open := strings.Index(name, "[")
		if open < 0 {
			break
		}
		inner := strings.TrimSuffix(name[open+1:], "]")
		if inner == "" {
			name = name[:open]
			break
		}
		name = inner
	}
	return strings.TrimSpace(foldLookalikes(name))
}

// knownSignatureNames are signature field names recorded
// verbatim; any other signature-shaped name records as
// the generic word, so text glued onto such a name
// (signature-<canary>) never reaches an entry.
var knownSignatureNames = map[string]bool{
	"stripe-signature": true, "x-hub-signature": true,
	"x-hub-signature-256": true, "webhook-signature": true,
	"x-webhook-signature": true, "x-slack-signature": true,
	"slack-signature": true, "x-shopify-hmac-sha256": true,
}

func canonicalSignatureName(name string) string {
	name = canonicalParamName(name)
	if signatureParams[normalise(name)] || knownSignatureNames[strings.ToLower(name)] {
		return name
	}
	switch norm := normalise(name); {
	case strings.Contains(norm, "hmac"):
		return "hmac"
	case strings.Contains(norm, "secret"):
		return "secret"
	case strings.Contains(norm, "token"):
		return "token"
	}
	return "signature"
}

func normalise(name string) string {
	// data[config[callback_url]] / callback_url[] name
	// callback_url; lookalike spellings name it too.
	lowered := strings.ToLower(canonicalParamName(name))
	for _, sep := range []string{"_", "-", ".", " "} {
		lowered = strings.ReplaceAll(lowered, sep, "")
	}
	return lowered
}

func endpointTemplate(rawURL string) string {
	parsed, err := url.Parse(strings.ReplaceAll(rawURL, "\\", "/"))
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
		decoded = foldLookalikes(decoded)
		switch {
		case len([]rune(decoded)) > 128:
			segments = append(segments, "{redacted}")
		case numericRe.MatchString(decoded) || uuidRe.MatchString(decoded):
			segments = append(segments, "{id}")
		case colonIDSegment(decoded) != "":
			segments = append(segments, colonIDSegment(decoded))
		default:
			segments = append(segments, models.FoldPathSegment(decoded))
		}
	}
	endpoint := "/" + strings.Join(segments, "/")
	if parsed.Host != "" {
		scheme := strings.ToLower(parsed.Scheme)
		host := strings.TrimRight(foldLookalikes(strings.ToLower(parsed.Hostname())), ".")
		if !strings.Contains(host, ":") {
			labels := strings.Split(host, ".")
			for i, label := range labels {
				if containsSecretShape(label) {
					labels[i] = "{redacted}"
				}
			}
			host = strings.Join(labels, ".")
		} else {
			host = "[" + host + "]"
		}
		if port := parsed.Port(); port != "" {
			if n, err := strconv.Atoi(port); err == nil && n <= 65535 &&
				!(scheme == "https" && n == 443) &&
				!(scheme == "http" && n == 80) {
				host += ":" + strconv.Itoa(n)
			}
		}
		endpoint = scheme + "://" + host + endpoint
	}
	return endpoint
}

// colonIDSegment folds an ID glued to a custom method
// or extension (42:cancel, 42.json) to {id}:cancel /
// {id}.json; "" when the segment is not that shape.
func colonIDSegment(seg string) string {
	for _, sep := range []string{":", "."} {
		head, tail, ok := strings.Cut(seg, sep)
		if ok && tail != "" &&
			(numericRe.MatchString(head) || uuidRe.MatchString(head)) {
			return "{id}" + sep + models.FoldPathSegment(tail)
		}
	}
	return ""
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
