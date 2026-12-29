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
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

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
	xmlFieldRe = regexp.MustCompile(`<(?:[A-Za-z][A-Za-z0-9_.\-]*:)?([A-Za-z][A-Za-z0-9_.\-]*)(?:\s[^>]*)?>(?:<!\[CDATA\[)?([^<]*?)(?:\]\]>)?</(?:[A-Za-z][A-Za-z0-9_.\-]*:)?[A-Za-z][^>]*>`)
	xmlAttrRe  = regexp.MustCompile(`([A-Za-z][A-Za-z0-9_.\-]*(?::[A-Za-z][A-Za-z0-9_.\-]*)?)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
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
	"listenerurl": true, "subscriptionurl": true,
	"webhookaddress": true, "callbackaddress": true,
	"deliveryendpoint": true, "eventendpoint": true,
	"hookaddress": true, "postback": true,
	"responseurl": true, "replyurl": true, "inboundurl": true,
	"statuscallback": true, "progresscallback": true,
	"fallbackurl": true, "ipnurl": true,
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
	"sig":       true, "digest": true, "mac": true,
	"authorization": true, "auth": true, "apikey": true,
	"xapikey": true, "bearer": true,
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
	id := strings.ToLower(strings.Join(strings.Fields(foldControls(foldLookalikes(identity))), " "))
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
	// A hand-built entry gets the same treatment Analyze
	// gives a recorded one: controls folded and any
	// secret-shaped token redacted, wherever it sits.
	e.Method = scrubDetailText(e.Method)
	e.Endpoint = scrubDetailText(e.Endpoint)
	identities := make([]string, len(e.Identities))
	for i := range e.Identities {
		identities[i] = scrubDetailText(e.Identities[i])
	}
	e.Identities = identities
	where := fmt.Sprintf("%s %s", e.Method, e.Endpoint)
	if e.Param != "" {
		param := foldControls(e.Param)
		if containsSecretShape(param) || len([]rune(param)) > 64 {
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
			if !hardMetaSignatureName(norm) && (isSignatureName(norm) ||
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
		} else if !callbackSeen && !isAssetPath(ex.URL) {
			// A static asset under a hook mount (app.js)
			// is not webhook surface on a read.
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
// cleanRawURL applies browser URL cleanup: tab/LF/CR
// vanish anywhere, leading C0/space is stripped,
// backslashes are slashes, and a percent-encoded plain
// host character decodes (Go's url.Parse rejects such
// hosts outright, which would drop the exchange).
func cleanRawURL(raw string) string {
	raw = wsStripReplacer.Replace(raw)
	raw = strings.TrimLeftFunc(raw, func(r rune) bool { return r <= 0x20 })
	raw = foldLookalikes(raw)
	raw = strings.ReplaceAll(raw, "\\", "/")
	i := strings.Index(raw, "://")
	if i < 0 {
		return raw
	}
	rest := raw[i+3:]
	end := len(rest)
	for j := 0; j < len(rest); j++ {
		if rest[j] == '/' || rest[j] == '?' || rest[j] == '#' {
			end = j
			break
		}
	}
	authority := rest[:end]
	at := strings.LastIndex(authority, "@")
	hostport := authority[at+1:]
	var decoded strings.Builder
	for j := 0; j < len(hostport); j++ {
		if hostport[j] == '%' && j+2 < len(hostport) {
			if n, err := strconv.ParseUint(hostport[j+1:j+3], 16, 8); err == nil &&
				(n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z' ||
					n >= '0' && n <= '9' || n == '-' || n == '.') {
				decoded.WriteByte(byte(n))
				j += 2
				continue
			}
		}
		decoded.WriteByte(hostport[j]) // bytes, not runes: UTF-8 hosts survive
	}
	if decoded.String() == hostport {
		return raw
	}
	return raw[:i+3] + authority[:at+1] + decoded.String() + rest[end:]
}

// scrubDetailText folds controls/format characters and
// redacts secret-shaped whitespace-delimited tokens.
func scrubDetailText(s string) string {
	fields := strings.Fields(foldControls(s))
	for i, field := range fields {
		if containsSecretShape(field) {
			fields[i] = "{redacted}"
		}
	}
	return strings.Join(fields, " ")
}

func isWebhookPath(rawURL string) bool {
	parsed, err := url.Parse(cleanRawURL(rawURL))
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

var assetExtensions = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".map": true,
	".html": true, ".htm": true, ".json": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".svg": true, ".ico": true, ".woff": true, ".woff2": true,
	".ttf": true, ".txt": true,
}

func isAssetPath(rawURL string) bool {
	parsed, err := url.Parse(cleanRawURL(rawURL))
	if err != nil {
		return false
	}
	last := ""
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg != "" {
			last = strings.ToLower(seg)
		}
	}
	if i := strings.Index(last, ";"); i >= 0 {
		last = last[:i]
	}
	last = strings.TrimSuffix(last, ".")
	dot := strings.LastIndex(last, ".")
	return dot >= 0 && assetExtensions[last[dot:]]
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
	if parsed, err := url.Parse(cleanRawURL(ex.URL)); err == nil {
		// A semicolon separator must not discard the pair
		// (ParseQuery drops semicolon pairs wholesale).
		if values, _ := url.ParseQuery(strings.ReplaceAll(parsed.RawQuery, ";", "&")); values != nil {
			for name, vs := range values {
				for _, v := range vs {
					out = append(out, param{name: name, value: v})
				}
			}
		}
		// Matrix parameters (;callback_url=…) ride in the
		// path and are read by some frameworks like query
		// parameters; the value runs to the next matrix
		// separator (its own slashes included).
		for _, m := range matrixParamRe.FindAllStringSubmatch(parsed.EscapedPath(), -1) {
			name, _ := url.QueryUnescape(m[1])
			value, _ := url.QueryUnescape(m[2])
			out = append(out, param{name: name, value: value})
		}
	}
	// A stringified JSON wrapper rides in the query too
	// (?payload=<json>); unwrap the query/matrix fields
	// collected so far (2026-12-29c).
	for _, p := range append([]param(nil), out...) {
		unwrapStringifiedJSON(p.name, p.value, 0, &out)
	}
	body := strings.TrimSpace(strings.TrimPrefix(ex.RequestBody, "\ufeff"))
	if body == "" {
		return out
	}
	if body[0] == '{' || body[0] == '[' {
		if parsed, err := parseJSONBody(body); err == nil {
			collectJSONParams(parsed, 0, &out)
		} else {
			// NDJSON / concatenated objects: judge each
			// line that parses instead of dropping all.
			for _, line := range strings.Split(body, "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				if parsed, err := parseJSONBody(line); err == nil {
					collectJSONParams(parsed, 0, &out)
				}
			}
		}
		return out
	}
	if body[0] == '<' {
		// XML webhook shapes: <callback_url>…</callback_url>
		// (namespaced and CDATA spellings included) and
		// attribute carriers <webhook callback_url="…"/>.
		for _, m := range xmlFieldRe.FindAllStringSubmatch(body, -1) {
			value := html.UnescapeString(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(m[2]), "]]>")))
			out = append(out, param{name: m[1], value: value})
		}
		for _, m := range xmlAttrRe.FindAllStringSubmatch(body, -1) {
			name := m[1]
			if i := strings.LastIndex(name, ":"); i >= 0 {
				name = name[i+1:]
			}
			value := m[2]
			if value == "" {
				value = m[3]
			}
			out = append(out, param{name: name, value: html.UnescapeString(strings.TrimSpace(value))})
		}
		return out
	}
	if strings.Contains(strings.ToLower(body), "content-disposition:") {
		// multipart/form-data: each part's field name and
		// text value. File parts are skipped — an upload's
		// content is not a field value.
		parts := multipartParams(body)
		out = append(out, parts...)
		for _, p := range parts {
			unwrapStringifiedJSON(p.name, p.value, 0, &out)
		}
		return out
	}
	// A malformed pair or a semicolon separator must not
	// discard the whole form body: ParseQuery returns the
	// pairs it could read alongside its error.
	values, _ := url.ParseQuery(strings.ReplaceAll(body, ";", "&"))
	var form []param
	for name, vs := range values {
		for _, v := range vs {
			form = append(form, param{name: name, value: v})
		}
	}
	out = append(out, form...)
	// payload=<json> is the classic form-encoded
	// stringified wrapper (2026-12-29c).
	for _, p := range form {
		unwrapStringifiedJSON(p.name, p.value, 0, &out)
	}
	return out
}

var matrixParamRe = regexp.MustCompile(`;([A-Za-z0-9_\-\.\[\]%]+)=([^;]*)`)

var multipartNameRe = regexp.MustCompile(`(?i)content-disposition:[^\r\n]*?\bname=(?:"([^"]*)"|'([^']*)'|([^;\r\n]+))`)

func multipartParams(body string) []param {
	var out []param
	for _, loc := range multipartNameRe.FindAllStringSubmatchIndex(body, -1) {
		lineEnd := strings.IndexAny(body[loc[0]:], "\r\n")
		if lineEnd < 0 {
			continue
		}
		if strings.Contains(strings.ToLower(body[loc[0]:loc[0]+lineEnd]), "filename=") {
			continue
		}
		rest := body[loc[1]:]
		blank := strings.Index(rest, "\r\n\r\n")
		skip := 4
		if blank < 0 {
			blank, skip = strings.Index(rest, "\n\n"), 2
		}
		if blank < 0 {
			continue
		}
		value := rest[blank+skip:]
		if i := strings.Index(value, "\r\n--"); i >= 0 {
			value = value[:i]
		} else if i := strings.Index(value, "\n--"); i >= 0 {
			value = value[:i]
		}
		name := ""
		for g := 1; g <= 3; g++ {
			if loc[2*g] >= 0 {
				name = strings.TrimSpace(body[loc[2*g]:loc[2*g+1]])
			}
		}
		out = append(out, param{name: name, value: strings.TrimSpace(value)})
	}
	return out
}

// jsonObject is a parsed JSON object keeping every key
// occurrence in order: a duplicate key is parameter
// pollution (first-wins and last-wins parsers disagree
// about which callback registers), and a map-based parse
// silently keeps only the last value, so a metadata
// callback shadowed by a later external duplicate was
// invisible (2026-12-29b).
type jsonObject struct {
	keys   []string
	values []any
}

// parseJSONBody decodes one JSON document into
// jsonObject/[]any/scalar values, preserving duplicate
// object keys. Trailing data after the first value is an
// error, and nesting is capped so a hostile body cannot
// drive unbounded recursion.
func parseJSONBody(body string) (any, error) {
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	v, err := parseJSONValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("extra data after JSON value")
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("extra data after JSON value: %v", tok)
		}
		return nil, err
	}
	return v, nil
}

func parseJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 1000 {
		return nil, fmt.Errorf("JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := &jsonObject{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, fmt.Errorf("JSON object key is not a string")
			}
			child, err := parseJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj.keys = append(obj.keys, key)
			obj.values = append(obj.values, child)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return obj, nil
	case '[':
		arr := []any{}
		for dec.More() {
			child, err := parseJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, child)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return arr, nil
	}
	return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
}

// objectFields calls fn for every key occurrence of a
// parsed object, duplicate keys included, in order.
func objectFields(value any, fn func(key string, child any)) bool {
	switch v := value.(type) {
	case *jsonObject:
		for i, key := range v.keys {
			fn(key, v.values[i])
		}
		return true
	case *jsonx.Object:
		for _, key := range v.Keys {
			fn(key, v.Values[key])
		}
		return true
	}
	return false
}

func collectJSONParams(value any, depth int, out *[]param) {
	if depth > 64 {
		return
	}
	if objectFields(value, func(key string, child any) {
		collectJSONField(key, child, depth, out)
		collectJSONParams(child, depth+1, out)
	}) {
		return
	}
	if arr, ok := value.([]any); ok {
		for _, item := range arr {
			collectJSONParams(item, depth+1, out)
		}
	}
}

// jsonWrapperNames are field names whose string value is
// a stringified JSON document in real APIs — the
// double-encoded {"payload":"{\"callback_url\":…}"}
// shape, payload=<json> form bodies included. A JSON
// document merely quoted under any other field (message,
// note) is text a server stores, not a wrapper it
// parses, and is never unwrapped (2026-12-29c).
var jsonWrapperNames = map[string]bool{
	"data": true, "payload": true, "variables": true,
	"body": true, "params": true, "parameters": true,
	"input": true, "request": true, "content": true,
	"detail": true, "details": true, "record": true,
	"attributes": true, "properties": true,
}

// unwrapStringifiedJSON collects the fields of a
// stringified JSON wrapper value as parameters of their
// own, so a callback or signature registered inside the
// wrapper judges like a top-level field. A value that
// does not parse as one JSON document carries nothing.
func unwrapStringifiedJSON(name, value string, depth int, out *[]param) {
	if depth > 64 || !jsonWrapperNames[normalise(name)] {
		return
	}
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || trimmed[0] != '{' && trimmed[0] != '[' {
		return
	}
	if parsed, err := parseJSONBody(trimmed); err == nil {
		collectJSONParams(parsed, depth+1, out)
	}
}

func collectJSONField(key string, child any, depth int, out *[]param) {
	switch c := child.(type) {
	case string:
		*out = append(*out, param{name: key, value: c})
		unwrapStringifiedJSON(key, c, depth, out)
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
	default:
		if fields := 0; objectFields(child, func(string, any) { fields++ }) {
			*out = append(*out, param{name: key, present: fields > 0})
			// {"callback": {"url": "…"}} registers the
			// same destination as callback_url.
			if callbackParams[normalise(key)] {
				objectFields(child, func(k string, v any) {
					for _, inner := range []string{"url", "uri", "endpoint", "address", "href"} {
						if strings.EqualFold(k, inner) {
							if str, ok := v.(string); ok {
								*out = append(*out, param{name: key, value: str})
							}
						}
					}
				})
			}
			return
		}
		// A non-string signature field still counts
		// as present (present flag, empty value).
		*out = append(*out, param{name: key, present: true})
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
	trimmed := wsStripReplacer.Replace(strings.TrimSpace(value))
	// Browsers strip leading C0 controls before parsing.
	trimmed = strings.TrimLeftFunc(trimmed, func(r rune) bool { return r <= 0x20 })
	trimmed = foldLookalikes(trimmed)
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
		case isFormatRune(r) || r <= 0x20 || r == 0x7f:
			return -1 // %09/%00 glued to a host names that host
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
		"168.63.129.16", // Azure host agent / wire server
	} {
		if ip.Equal(net.ParseIP(metadata)) {
			return categoryMetadata
		}
	}
	// Transition/translation spellings embed the real
	// IPv4 destination: judge the embedded address, so
	// NAT64/6to4/Teredo/compatible forms of a metadata
	// address are metadata, not external.
	if embedded := embeddedTransitionIPv4(ip); embedded != nil {
		return classifyIP(embedded)
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return categoryInternal
	}
	if v4 := ip.To4(); v4 != nil {
		// CGNAT shared space 100.64/10, benchmarking
		// 198.18/15, reserved 240/4 and the IETF
		// special-purpose 192.0.0/24 are not public
		// destinations a callback should reach.
		if v4[0] == 100 && v4[1]&0xc0 == 0x40 ||
			v4[0] == 198 && v4[1]&0xfe == 18 || v4[0] >= 240 ||
			v4[0] == 192 && v4[1] == 0 && v4[2] == 0 ||
			v4[0] == 192 && v4[1] == 0 && v4[2] == 2 || // TEST-NET-1
			v4[0] == 198 && v4[1] == 51 && v4[2] == 100 || // TEST-NET-2
			v4[0] == 203 && v4[1] == 0 && v4[2] == 113 || // TEST-NET-3
			v4[0] == 192 && v4[1] == 88 && v4[2] == 99 { // 6to4 relay, deprecated
			return categoryInternal
		}
	}
	if ip16 := ip.To16(); ip16 != nil && ip.To4() == nil {
		// Documentation 2001:db8::/32, benchmarking
		// 2001:2::/48 and discard 100::/64 are not public
		// destinations.
		if ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x0d && ip16[3] == 0xb8 ||
			ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x00 && ip16[3] == 0x02 ||
			ip16[0] == 0x01 && ip16[1] == 0 && ip16[2] == 0 && ip16[3] == 0 &&
				ip16[4] == 0 && ip16[5] == 0 && ip16[6] == 0 && ip16[7] == 0 {
			return categoryInternal
		}
	}
	return categoryExternal
}

// embeddedTransitionIPv4 extracts the IPv4 destination
// embedded in NAT64 (64:ff9b::/96 and local-use
// 64:ff9b:1::/48), 6to4 (2002::/16), Teredo
// (2001:0000::/32, client address XORed), SIIT
// (::ffff:0:0/96) and IPv4-compatible (::a.b.c.d)
// spellings; nil for anything else.
func embeddedTransitionIPv4(ip net.IP) net.IP {
	if ip.To4() != nil {
		return nil
	}
	b := ip.To16()
	if b == nil {
		return nil
	}
	quad := func(a, c, d, e byte) net.IP { return net.IPv4(a, c, d, e) }
	switch {
	case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b &&
		b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
		b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0:
		return quad(b[12], b[13], b[14], b[15]) // NAT64 well-known /96
	case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b &&
		b[4] == 0 && b[5] == 0x01:
		return quad(b[6], b[7], b[9], b[10]) // NAT64 local-use /48 (RFC 6052)
	case b[0] == 0x20 && b[1] == 0x02:
		return quad(b[2], b[3], b[4], b[5]) // 6to4
	case b[0] == 0x20 && b[1] == 0x01 && b[2] == 0 && b[3] == 0:
		return quad(b[12]^0xff, b[13]^0xff, b[14]^0xff, b[15]^0xff) // Teredo
	case b[8] == 0xff && b[9] == 0xff && b[10] == 0 && b[11] == 0 &&
		b[0]|b[1]|b[2]|b[3]|b[4]|b[5]|b[6]|b[7] == 0:
		return quad(b[12], b[13], b[14], b[15]) // SIIT
	case b[0]|b[1]|b[2]|b[3]|b[4]|b[5]|b[6]|b[7]|b[8]|b[9]|b[10]|b[11] == 0 &&
		!(b[12]|b[13]|b[14] == 0 && b[15] <= 1):
		return quad(b[12], b[13], b[14], b[15]) // IPv4-compatible
	}
	return nil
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

// hardMetaSignatureName reports a field that is about a
// signature/token and can never itself be one, however
// long its value: signature_type, token_id,
// hmac_algorithm, signature_status, secret_question…
func hardMetaSignatureName(norm string) bool {
	if strings.Contains(norm, "algorithm") || strings.Contains(norm, "status") {
		return true
	}
	for _, suffix := range []string{
		"type", "version", "encoding", "format", "verified",
		"isvalid", "signaturevalid", "present", "checked",
		"result", "question", "hint", "policy", "id",
	} {
		if strings.HasSuffix(norm, suffix) && len(norm) > len(suffix) {
			return true
		}
	}
	return false
}

func isSignatureName(norm string) bool {
	if hardMetaSignatureName(norm) || metaSignatureName(norm) {
		return false
	}
	if signatureParams[norm] {
		return true
	}
	if strings.Contains(norm, "signature") || strings.Contains(norm, "hmac") ||
		strings.Contains(norm, "token") {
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
// text and is never recorded (wave 48). An empty or
// numeric bracket is an index into the field, not the
// field name: callback_url[0] is callback_url, not "0"
// (2026-12-29).
func canonicalParamName(name string) string {
	for i := 0; i < 32; i++ {
		open := strings.Index(name, "[")
		if open < 0 {
			break
		}
		outer, rest := name[:open], name[open+1:]
		inner, after := rest, ""
		if close := strings.Index(rest, "]"); close >= 0 {
			inner, after = rest[:close], rest[close+1:]
		}
		if inner == "" || numericRe.MatchString(inner) {
			name = outer + after
		} else {
			name = inner + after
		}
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
	parsed, err := url.Parse(cleanRawURL(rawURL))
	if err != nil {
		return "/"
	}
	segments := []string{}
	flatPath := perfReplacer1.Replace(parsed.EscapedPath())
	for _, seg := range strings.Split(flatPath, "/") {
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
		if decoded == "." {
			continue
		}
		if decoded == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		switch {
		case len([]rune(decoded)) > 128:
			segments = append(segments, "{redacted}")
		case numericRe.MatchString(decoded) || uuidRe.MatchString(decoded) ||
			dottedNumericSegment(decoded):
			segments = append(segments, "{id}")
		case colonIDSegment(decoded) != "":
			segments = append(segments, strings.ToLower(colonIDSegment(decoded)))
		default:
			// Case spellings of one route group together;
			// fold first so token detection keeps its case
			// signal, then lower the surviving route text.
			segments = append(segments, strings.ToLower(models.FoldPathSegment(decoded)))
		}
	}
	endpoint := "/" + strings.Join(segments, "/")
	if parsed.Host != "" {
		scheme := strings.ToLower(parsed.Scheme)
		if len(scheme) > 32 || containsSecretShape(scheme) {
			scheme = "{scheme}"
		}
		host := strings.TrimRight(foldLookalikes(strings.ToLower(parsed.Hostname())), ".")
		host = perfReplacer2.Replace(host)
		host = strings.TrimRight(host, ".")
		if strings.Contains(host, ":") {
			// Canonical compressed IPv6, zone dropped:
			// expanded/compressed spellings group and a
			// credential-shaped zone is never printed.
			inside := host
			if i := strings.Index(inside, "%"); i >= 0 {
				inside = inside[:i]
			}
			if ip := net.ParseIP(inside); ip != nil {
				host = "[" + ip.String() + "]"
			} else {
				host = "[{redacted}]"
			}
		} else {
			labels := strings.Split(host, ".")
			for i, label := range labels {
				if len(label) > 63 || containsSecretShape(label) {
					labels[i] = "{redacted}"
				}
			}
			host = strings.Join(labels, ".")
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

// dottedNumericSegment reports a partial/whole dotted
// quad segment (254.169.254, 169.254.169.254): address
// text, never route structure worth printing.
func dottedNumericSegment(seg string) bool {
	parts := strings.Split(seg, ".")
	if len(parts) < 3 || len(parts) > 4 {
		return false
	}
	for _, part := range parts {
		if !numericRe.MatchString(part) {
			return false
		}
	}
	return true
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

func sortedStatuses(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Ints(out)
	return out
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("\uFF0F", "/", "\\", "/")
var perfReplacer2 = strings.NewReplacer("\u3002", ".", "\uFF61", ".")
