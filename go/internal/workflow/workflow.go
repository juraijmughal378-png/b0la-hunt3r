// Package workflow is the workflow-context (state-transition)
// inventory over recorded traffic: Week 2 day 1 (2026-12-09),
// from that day's research note
// (hidden_files/research/research-2026-12-09.md).
//
// The BOLA taxonomy built from 84 confirmed bug-bounty reports
// (APIsec Research Labs, 2026) names Workflow-Context as one of
// the smaller families, and state-changing operations overall
// are 46.4% of confirmed cases. The verb-based actionlevel
// inventory catches PUT/PATCH/DELETE on an object, but the
// commonest state-changing shape in real APIs is an action
// route — POST /orders/{id}/cancel, POST /invoices/{id}/refund
// — which looks like a harmless POST create to a verb scan.
//
// This module inventories those routes: a state-changing
// method (POST/PUT/PATCH/DELETE) whose path carries a known
// transition word as a segment (or hyphen/underscore part of
// one). Per template it records the transitions seen, the
// identities served and refused, the distinct object IDs, and
// whether the same object was transitioned by more than one
// identity.
//
// Verdicts per template:
//   - transition_cross_identity_served: the same object ID was
//     served a transition to at least two identities — the
//     workflow-context shape worth a Week 3 probe first.
//   - transition_served: transitions served, but no object
//     crossed identities in the recordings.
//   - transition_refused_only: every recorded transition was
//     refused (401/403/404).
//
// Grouping is by (host, template): the same path on two
// hosts is two object spaces, and ancestor ID segments
// scope the object key, so neither a cross-host nor a
// cross-tenant ID collision can fabricate a cross verdict.
// Identity labels are whitespace-normalised and an unnamed
// recording cannot prove a cross; matrix-parameter and
// name=value values never reach a template, and control
// characters render as %XX escapes, never raw lines.
//
// A flag is a signal, not a finding — the standing rule of
// every inventory module. A shared workspace legitimately lets
// two members cancel the same order; recordings cannot tell a
// grant from a missing check. Ownership and the Week 4 oracle
// decide. Object ID values are counted, never listed.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package workflow

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictCrossServed = "transition_cross_identity_served"
	VerdictServed      = "transition_served"
	VerdictRefusedOnly = "transition_refused_only"
	// VerdictInconclusive: nothing served and not every
	// transition refused (e.g. 500s) — never label an
	// erroring endpoint as safely refusing.
	VerdictInconclusive = "transition_inconclusive"
)

// Transitions is the known state-transition vocabulary matched
// against path segments.
var Transitions = map[string]bool{
	"accept": true, "activate": true, "approve": true,
	"archive": true, "assign": true, "ban": true,
	"cancel": true, "checkout": true, "close": true,
	"complete": true, "confirm": true, "deactivate": true,
	"decline": true, "deliver": true, "demote": true,
	"disable": true, "enable": true, "expire": true,
	"lock": true, "pay": true, "promote": true,
	"publish": true, "refund": true, "reject": true,
	"release": true, "renew": true, "reopen": true,
	"restore": true, "revoke": true, "ship": true,
	"submit": true, "suspend": true, "transfer": true,
	"unarchive": true, "unassign": true, "unban": true,
	"unlock": true, "unpublish": true, "unsuspend": true,
	"verify": true, "withdraw": true,
}

var stateChanging = map[string]bool{
	"POST": true, "PUT": true, "PATCH": true, "DELETE": true,
}

func isIDSegment(seg string) bool {
	if uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg) || opaqueIDSegment(seg) {
		return true
	}
	// Negative numeric IDs (-1001) are ID values too;
	// printing one verbatim would leak it.
	return len(seg) > 1 && seg[0] == '-' && numericRe.MatchString(seg[1:])
}

// canonicalObjectKey lower-cases the hex identifier shapes
// that are case-insensitive by definition (UUID, 24-hex
// ObjectId, 32+ hex digests/tokens), so the upper- and
// lower-case spellings of one object merge. Shorter or
// non-hex opaque IDs stay case-sensitive: a base62 ID that
// happens to use only hex characters must not merge with a
// differently-cased distinct ID.
func canonicalObjectKey(seg string) string {
	if uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) {
		return strings.ToLower(seg)
	}
	if len(seg) >= 32 {
		hex := true
		for i := 0; i < len(seg); i++ {
			if !isHexByte(seg[i]) {
				hex = false
				break
			}
		}
		if hex {
			return strings.ToLower(seg)
		}
	}
	return seg
}

func isHexByte(b byte) bool {
	return ('0' <= b && b <= '9') || ('a' <= b && b <= 'f') || ('A' <= b && b <= 'F')
}

// escapeControls renders control characters (and the
// Unicode line/paragraph separators) as visible escapes, so
// a decoded %0a/%1b segment or a hostile label cannot
// inject extra report lines or terminal escapes.
func escapeControls(s string) string {
	if !strings.ContainsFunc(s, isControlRune) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "%%%02x", r)
		case isControlRune(r):
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isControlRune(r rune) bool {
	return r < 0x20 || r == 0x7f || isFormatRune(r)
}

// isFormatRune covers invisible format/bidi characters:
// zero-width, bidi controls, soft hyphen, variation
// selectors. ASCII controls are not format chars; they
// keep their %XX escaping and whitespace collapsing.
func isFormatRune(r rune) bool {
	return r == '\u00ad' || r == '\u061c' || r == '\u180e' ||
		(r >= '\u200b' && r <= '\u200f') ||
		(r >= '\u2028' && r <= '\u202e') ||
		(r >= '\u2060' && r <= '\u2064') ||
		(r >= '\u2066' && r <= '\u2069') || r == '\ufeff' ||
		(r >= '\ufe00' && r <= '\ufe0f')
}

// homoglyphs folds letters that imitate ASCII (Cyrillic and
// Greek lookalikes) to the letter they render as, so a
// transition word or identity cannot hide behind a swapped
// code point.
var homoglyphs = map[rune]rune{
	'\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
	'\u0441': 'c', '\u0445': 'x', '\u0443': 'y', '\u043a': 'k',
	'\u0456': 'i', '\u0455': 's', '\u0458': 'j',
	'\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K',
	'\u041c': 'M', '\u041d': 'H', '\u041e': 'O', '\u0420': 'P',
	'\u0421': 'C', '\u0422': 'T', '\u0425': 'X',
	'\u03bf': 'o', '\u03b1': 'a', '\u03b5': 'e', '\u03b9': 'i',
	'\u03ba': 'k', '\u03bd': 'v', '\u03c1': 'p', '\u03c4': 't',
	'\u03c7': 'x', '\u03c9': 'w',
}

// foldLookalikes maps fullwidth and homoglyph spellings to
// the plain ASCII they render as and drops format/bidi
// characters, so "can\u200bcel", the fullwidth spelling and
// the Cyrillic-\u0430 spelling are the one route "cancel".
func foldLookalikes(s string) string {
	changed := false
	for _, r := range s {
		if r >= 0xff01 && r <= 0xff5e || homoglyphs[r] != 0 || isFormatRune(r) {
			changed = true
			break
		}
	}
	if !changed {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			b.WriteRune(r - 0xfee0)
		case homoglyphs[r] != 0:
			b.WriteRune(homoglyphs[r])
		case isFormatRune(r):
			// dropped: invisible bytes are not route structure
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// normalizeIdentity collapses padding and internal
// whitespace runs (line breaks included) and neutralises
// commas, which would forge extra names in Detail's
// comma-joined list. " alice " is alice; an all-whitespace
// label normalises to "" (unknown). Case still
// distinguishes identities.
func normalizeIdentity(label string) string {
	label = foldLookalikes(label)
	label = strings.Map(func(r rune) rune {
		if isControlRune(r) || r == ',' {
			return ' '
		}
		return r
	}, label)
	return strings.Join(strings.Fields(label), " ")
}

// normalizeMethod trims recording padding around a method;
// internal junk ("PO ST", "POST\nFAKE") still fails the
// state-changing lookup.
func normalizeMethod(method string) string {
	return strings.ToUpper(strings.TrimSpace(method))
}

// canonicalHost renders the grouping host: lower-cased,
// trailing dot dropped, the scheme's default port dropped,
// userinfo never included. "" for a relative URL (unknown
// host groups separately rather than merging with a known
// one and fabricating a cross).
func canonicalHost(parsed *url.URL) (display, key string) {
	hostname := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if hostname == "" {
		return "", ""
	}
	// A token-shaped label (a secret riding in a subdomain)
	// never reaches a report; the grouping key keeps the
	// real host so two token subdomains stay two object
	// spaces and cannot fabricate a cross verdict.
	displayHost := hostname
	if !strings.Contains(hostname, ":") {
		labels := strings.Split(hostname, ".")
		for i, label := range labels {
			if models.IsTokenPathSegment(label) ||
				(len(label) >= 16 && models.FoldPathSegment(label) != label) {
				labels[i] = "{redacted}"
			}
		}
		displayHost = strings.Join(labels, ".")
	}
	if strings.Contains(hostname, ":") {
		hostname = "[" + hostname + "]"
		displayHost = hostname
	}
	port := parsed.Port()
	if port == "" || (strings.EqualFold(parsed.Scheme, "http") && port == "80") ||
		(strings.EqualFold(parsed.Scheme, "https") && port == "443") {
		return displayHost, hostname
	}
	return displayHost + ":" + port, hostname + ":" + port
}

// displayIdentity renders an identity label for reports:
// email-shaped and token-shaped labels are identifiers,
// not names, and fold to {redacted}. The internal identity
// stays distinct, so cross counting is unaffected.
func displayIdentity(identity string) string {
	if i := strings.Index(identity, "@"); i > 0 &&
		strings.Contains(identity[i:], ".") {
		return "{redacted}"
	}
	if models.IsTokenPathSegment(identity) ||
		(len(identity) >= 16 && models.FoldPathSegment(identity) != identity) {
		return "{redacted}"
	}
	return identity
}

// effectiveMethod resolves method-override tunnelling: a
// recorded GET/POST carrying _method / method_override
// (query) or an override header naming a state-changing
// verb performed that verb, whatever the recorded method
// says. Overrides only ever upgrade to state-changing; a
// safe or junk override leaves the recorded method alone.
func effectiveMethod(ex models.Exchange) string {
	method := normalizeMethod(ex.Method)
	if stateChanging[method] {
		return method
	}
	override := ""
	raw := strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(strings.TrimSpace(ex.URL))
	if parsed, err := url.Parse(raw); err == nil {
		for key, values := range parsed.Query() {
			lower := strings.ToLower(key)
			if (lower == "_method" || lower == "method_override") && len(values) > 0 {
				override = values[0]
			}
		}
	}
	if override == "" {
		for _, name := range []string{
			"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method",
		} {
			if value, ok := models.HeaderValue(ex.RequestHeaders, name); ok {
				override = value
				break
			}
		}
	}
	if candidate := normalizeMethod(override); stateChanging[candidate] {
		return candidate
	}
	return method
}

// deepPercentNesting reports whether a segment is still
// percent-decodable after four decoding passes. The shared
// token rule recurses once per layer, so a crafted
// "%25" + "25"*n segment made it quadratic; such a segment
// is obfuscated junk and folds to {redacted} instead.
func deepPercentNesting(seg string) bool {
	if !strings.Contains(seg, "%") {
		return false
	}
	cur := seg
	for i := 0; i < 4; i++ {
		decoded, err := url.PathUnescape(cur)
		if err != nil || decoded == cur {
			return false
		}
		cur = decoded
	}
	decoded, err := url.PathUnescape(cur)
	return err == nil && decoded != cur
}

// opaqueIDSegment reports whether a segment looks like an
// opaque identifier (at least 8 chars, letters and digits
// mixed, no separators) rather than a route word — crAPI
// community post IDs have this shape, and printing one would
// leak the very value these inventories never list.
func opaqueIDSegment(seg string) bool {
	if len(seg) < 8 {
		return false
	}
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		default:
			return false
		}
	}
	return hasLetter && hasDigit
}

// parsePath returns the template, the transition word (""
// when none) and the object key ("" when none). The object
// key joins every ID segment/part in path order, so
// ancestor IDs (tenant, owner) scope the object: the same
// trailing ID under two tenants is two objects. The key is
// internal only and never printed.
func parsePath(rawURL string) (template, transition, objectID string) {
	template, transition, objectID, _, _ = parseRoute(rawURL)
	return template, transition, objectID
}

// segmentParts splits a segment on hyphen, underscore and
// colon (the Google custom-method separator, so
// "1001:cancel" and "urn:user:1001" expose their parts).
// With camel set, camelCase humps split too
// ("cancelOrder" -> cancel, Order) and render with a
// hyphen separator.
func segmentParts(seg string, camel bool) (parts []string, seps []byte) {
	start := 0
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if c == '-' || c == '_' || c == ':' {
			parts = append(parts, seg[start:i])
			seps = append(seps, c)
			start = i + 1
			continue
		}
		if camel && i > start && c >= 'A' && c <= 'Z' {
			prev := seg[i-1]
			nextLower := i+1 < len(seg) && seg[i+1] >= 'a' && seg[i+1] <= 'z'
			if (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') ||
				(prev >= 'A' && prev <= 'Z' && nextLower) {
				parts = append(parts, seg[start:i])
				seps = append(seps, '-')
				start = i
			}
		}
	}
	parts = append(parts, seg[start:])
	return parts, seps
}

func hasTransitionPart(seg string) bool {
	parts, _ := segmentParts(seg, true)
	for _, part := range parts {
		if Transitions[strings.ToLower(part)] {
			return true
		}
	}
	return false
}

// parseRoute is parsePath plus the display host and the
// internal grouping host key.
func parseRoute(rawURL string) (template, transition, objectID, host, hostKey string) {
	// Browsers strip tab/CR/LF anywhere in a URL and
	// recordings carry padding; neither may hide a route
	// ("can\tcel") or split one.
	rawURL = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(strings.TrimSpace(rawURL))
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/", "", "", "", ""
	}
	host, hostKey = canonicalHost(parsed)
	var objectKeys []string
	parts := []string{}
	// Backslash is a separator spelling ("%5c" included,
	// already decoded into Path by url.Parse).
	for _, seg := range strings.Split(strings.ReplaceAll(foldLookalikes(parsed.Path), "\\", "/"), "/") {
		// Matrix parameters (;jsessionid=...) carry session
		// values: strip them before any classification so
		// the value never reaches the template and cannot
		// hide the ID or transition word in front of it.
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		if deepPercentNesting(seg) {
			parts = append(parts, "{redacted}")
			continue
		}
		// name=value segments carry a value half that is
		// never route structure: keep a plain name, redact
		// the value, and never scan it for a transition
		// ("action=cancel" stays quiet) or an object.
		if i := strings.Index(seg, "="); i >= 0 {
			name := seg[:i]
			switch {
			case name == "" || models.IsTokenPathSegment(name):
				parts = append(parts, "{redacted}")
			case isIDSegment(name):
				parts = append(parts, "{id}={redacted}")
				objectKeys = append(objectKeys, canonicalObjectKey(name))
			default:
				parts = append(parts, escapeControls(name)+"={redacted}")
			}
			continue
		}
		if models.IsTokenPathSegment(seg) {
			parts = append(parts, "{redacted}")
			if isIDSegment(seg) {
				objectKeys = append(objectKeys, canonicalObjectKey(seg))
			}
			continue
		}
		if isIDSegment(seg) {
			parts = append(parts, "{id}")
			objectKeys = append(objectKeys, canonicalObjectKey(seg))
			continue
		}
		// An ID glued to a file extension (1001.json) folds
		// the ID and keeps the extension as route shape.
		// The extension itself is never a transition word
		// ("1001.cancel" and "cancel.json" stay quiet).
		if dot := strings.Index(seg, "."); dot > 0 && isIDSegment(seg[:dot]) &&
			isAlphaSuffix(seg[dot+1:]) {
			parts = append(parts, "{id}."+escapeControls(seg[dot+1:]))
			objectKeys = append(objectKeys, canonicalObjectKey(seg[:dot]))
			continue
		}
		// Punctuation-glued object IDs: wrapped ((1001),
		// [1001], {1001}), dotted/comma ID lists
		// (1001.2002, 1001,2002) and separator-bearing
		// opaque IDs / phone numbers whose parts would
		// otherwise leak around the folded numeric part.
		if len(seg) >= 3 {
			pairs := map[byte]byte{'(': ')', '[': ']', '{': '}'}
			if close, ok := pairs[seg[0]]; ok && seg[len(seg)-1] == close &&
				(isIDSegment(seg[1:len(seg)-1]) || models.IsOpaqueIDSegment(seg[1:len(seg)-1])) {
				inner := seg[1 : len(seg)-1]
				if seg[0] == '{' {
					parts = append(parts, "{id}")
				} else {
					parts = append(parts, string(seg[0])+"{id}"+string(close))
				}
				objectKeys = append(objectKeys, canonicalObjectKey(inner))
				continue
			}
		}
		if strings.ContainsAny(seg, ".,") {
			fields := strings.FieldsFunc(seg, func(r rune) bool {
				return r == '.' || r == ','
			})
			allID := len(fields) >= 2
			for _, field := range fields {
				if !isIDSegment(field) {
					allID = false
				}
			}
			if allID {
				var rendered strings.Builder
				field := 0
				for i := 0; i < len(seg); i++ {
					if seg[i] == '.' || seg[i] == ',' {
						rendered.WriteString("{id}")
						rendered.WriteByte(seg[i])
						objectKeys = append(objectKeys, canonicalObjectKey(fields[field]))
						field++
					}
				}
				rendered.WriteString("{id}")
				objectKeys = append(objectKeys, canonicalObjectKey(fields[field]))
				parts = append(parts, rendered.String())
				continue
			}
		}
		if models.IsOpaqueIDSegment(seg) && !hasTransitionPart(seg) {
			// Fold whole only when part rendering would
			// leak a value-bearing part (mixed-case or
			// digit-bearing, not itself an ID); a plain
			// route word plus ID (order-1001) keeps its
			// shape below.
			leaky := false
			plainParts, _ := segmentParts(seg, false)
			for _, part := range plainParts {
				if part == "" || isIDSegment(part) {
					continue
				}
				hasDigit, hasUpper, hasLower := false, false, false
				for i := 0; i < len(part); i++ {
					switch {
					case part[i] >= '0' && part[i] <= '9':
						hasDigit = true
					case part[i] >= 'A' && part[i] <= 'Z':
						hasUpper = true
					case part[i] >= 'a' && part[i] <= 'z':
						hasLower = true
					}
				}
				if hasDigit || (hasUpper && hasLower) || strings.HasPrefix(seg, "+") {
					leaky = true
				}
			}
			if leaky {
				parts = append(parts, "{id}")
				objectKeys = append(objectKeys, canonicalObjectKey(seg))
				continue
			}
		}
		// Hyphen/underscore/colon parts: an ID part folds
		// ("order-1001", "1001-cancel", "1001:cancel"), a
		// transition part canonicalises to lower case in
		// the template so CANCEL and cancel are one route,
		// and the rest is route structure with controls
		// escaped. CamelCase humps split only when a hump
		// is a transition word (cancelOrder), rendering
		// hyphen-joined lower case so camel and hyphen
		// spellings are one route; other camel segments
		// keep their recorded spelling.
		segParts, segSeps := segmentParts(seg, false)
		lowerAll := false
		if camelParts, camelSeps := segmentParts(seg, true); len(camelParts) > len(segParts) {
			for _, part := range camelParts {
				if Transitions[strings.ToLower(part)] {
					segParts, segSeps, lowerAll = camelParts, camelSeps, true
					break
				}
			}
		}
		var rendered strings.Builder
		for i, part := range segParts {
			if i > 0 {
				rendered.WriteByte(segSeps[i-1])
			}
			switch {
			case part == "":
			case isIDSegment(part) || models.IsOpaqueIDSegment(part):
				rendered.WriteString("{id}")
				objectKeys = append(objectKeys, canonicalObjectKey(part))
			case Transitions[strings.ToLower(part)]:
				lower := strings.ToLower(part)
				rendered.WriteString(lower)
				if transition == "" {
					transition = lower
				}
			case models.IsTokenPathSegment(part):
				rendered.WriteString("{redacted}")
			default:
				if lowerAll {
					part = strings.ToLower(part)
				}
				rendered.WriteString(escapeControls(part))
			}
		}
		parts = append(parts, rendered.String())
	}
	return "/" + strings.Join(parts, "/"), transition, strings.Join(objectKeys, "/"), host, hostKey
}

// isAlphaSuffix reports whether an extension suffix is a
// short plain-alpha file extension (json, html).
func isAlphaSuffix(s string) bool {
	if len(s) == 0 || len(s) > 10 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !(('a' <= s[i] && s[i] <= 'z') || ('A' <= s[i] && s[i] <= 'Z')) {
			return false
		}
	}
	return true
}

// Entry is one transition-template record.
type Entry struct {
	// Host is the canonical grouping host ("" when the
	// recordings carried no host). Template stays path-only;
	// entries are grouped and ordered by (host, template)
	// so two hosts never share an entry.
	Host            string
	Template        string
	Transitions     []string
	Hits            int
	Served          int
	Refused         int
	ServedBy        []string // identities served at least once
	DistinctObjects int
	CrossObjects    int // objects served to >= 2 identities
	Verdict         string
}

// Detail explains the entry in one sentence. Host,
// template, transitions and identity labels are
// control-escaped, so the result is always one line.
func (e Entry) Detail() string {
	transitions := make([]string, len(e.Transitions))
	for i, t := range e.Transitions {
		transitions[i] = escapeControls(t)
	}
	servedBy := make([]string, len(e.ServedBy))
	for i, id := range e.ServedBy {
		servedBy[i] = escapeControls(id)
	}
	where := escapeControls(e.Template)
	if e.Host != "" {
		where = escapeControls(e.Host) + where
	}
	return fmt.Sprintf("%s (%s): %d hit(s), %d served to %s, %d refused, %d distinct object(s), %d crossed identities — a shared workspace looks identical, so ownership decides",
		where, strings.Join(transitions, ","), e.Hits, e.Served,
		strings.Join(servedBy, ","), e.Refused, e.DistinctObjects, e.CrossObjects)
}

// Analyze inventories state-transition routes in the recordings.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		hostKey     string
		entry       Entry
		transitions map[string]bool
		servedBy    map[string]bool
		objects     map[string]map[string]bool // object -> identities served
	}
	type routeKey struct{ host, template string }
	byRoute := map[routeKey]*agg{}
	for _, ex := range exchanges {
		if !stateChanging[effectiveMethod(ex)] {
			continue
		}
		template, transition, objectID, host, hostKey := parseRoute(ex.URL)
		if transition == "" {
			continue
		}
		key := routeKey{hostKey, template}
		a, ok := byRoute[key]
		if !ok {
			a = &agg{
				hostKey:     hostKey,
				entry:       Entry{Host: host, Template: template},
				transitions: map[string]bool{},
				servedBy:    map[string]bool{},
				objects:     map[string]map[string]bool{},
			}
			byRoute[key] = a
		}
		a.entry.Hits++
		a.transitions[transition] = true
		// An unnamed recording is an unknown identity: it
		// counts as served, but it is not listed and cannot
		// prove a cross-identity verdict.
		identity := normalizeIdentity(ex.IdentityLabel)
		served := ex.Status >= 200 && ex.Status < 300
		if served {
			a.entry.Served++
			if identity != "" {
				a.servedBy[identity] = true
			}
		}
		if ex.Status == 401 || ex.Status == 403 || ex.Status == 404 {
			a.entry.Refused++
		}
		if objectID != "" {
			if a.objects[objectID] == nil {
				a.objects[objectID] = map[string]bool{}
			}
			if served && identity != "" {
				a.objects[objectID][identity] = true
			}
		}
	}

	type ranked struct {
		entry   Entry
		hostKey string
	}
	rankedOut := []ranked{}
	for _, a := range byRoute {
		entry := a.entry
		for t := range a.transitions {
			entry.Transitions = append(entry.Transitions, t)
		}
		sort.Strings(entry.Transitions)
		seenDisplay := map[string]bool{}
		for id := range a.servedBy {
			display := displayIdentity(id)
			if !seenDisplay[display] {
				seenDisplay[display] = true
				entry.ServedBy = append(entry.ServedBy, display)
			}
		}
		sort.Strings(entry.ServedBy)
		entry.DistinctObjects = len(a.objects)
		for _, identities := range a.objects {
			if len(identities) >= 2 {
				entry.CrossObjects++
			}
		}
		switch {
		case entry.CrossObjects > 0:
			entry.Verdict = VerdictCrossServed
		case entry.Served > 0:
			entry.Verdict = VerdictServed
		case entry.Refused > 0 && entry.Refused == entry.Hits:
			entry.Verdict = VerdictRefusedOnly
		default:
			entry.Verdict = VerdictInconclusive
		}
		rankedOut = append(rankedOut, ranked{entry, a.hostKey})
	}
	severity := map[string]int{VerdictCrossServed: 0, VerdictServed: 1, VerdictInconclusive: 2, VerdictRefusedOnly: 3}
	sort.Slice(rankedOut, func(i, j int) bool {
		if severity[rankedOut[i].entry.Verdict] != severity[rankedOut[j].entry.Verdict] {
			return severity[rankedOut[i].entry.Verdict] < severity[rankedOut[j].entry.Verdict]
		}
		if rankedOut[i].entry.Template != rankedOut[j].entry.Template {
			return rankedOut[i].entry.Template < rankedOut[j].entry.Template
		}
		if rankedOut[i].entry.Host != rankedOut[j].entry.Host {
			return rankedOut[i].entry.Host < rankedOut[j].entry.Host
		}
		return rankedOut[i].hostKey < rankedOut[j].hostKey
	})
	out := []Entry{}
	for _, r := range rankedOut {
		out = append(out, r.entry)
	}
	return out
}
