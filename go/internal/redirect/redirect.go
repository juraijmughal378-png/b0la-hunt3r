// Package redirect is the open-redirect parameter inventory
// over recorded traffic: the third extra-session build of
// 2026-12-08, from that afternoon's research note
// (hidden_files/research/bola-extra-research-20261208-c.md
// §1).
//
// Open redirect (CWE-601, Broken Access Control in the OWASP
// Top 10) is a trust-laundering primitive: the link starts
// on the legitimate domain, the victim logs in, and the app
// bounces them to an attacker page — or chains into OAuth
// redirect_uri validation and SSRF protections that trust
// the first hop. It hides in login flows (?next=),
// post-action redirects (?return_to=) and leftover generic
// endpoints (/go?url=). Naive validators that only check
// startsWith("/") fall to protocol-relative //evil.com and
// backslash /\evil.com values.
//
// This module inventories every recorded request carrying a
// redirect-shaped parameter — next, return_to, returnUrl,
// redirect, redirect_uri, url, goto, continue, destination,
// back, target, callback — in the query string or JSON
// body, classifies each value's shape, and records whether
// a 3xx response followed. Value shapes:
//
//   - relative: a local path (/dashboard) — the safe shape.
//   - absolute_external: scheme://host with a host other
//     than the request's own host.
//   - protocol_relative: //host — the classic validator
//     bypass.
//   - backslash: /\host or \/host tricks.
//   - absolute_same_host: scheme://own-host — usually
//     benign, still inventoried.
//   - other: anything else (bare words, fragments).
//
// Verdicts per (template, parameter, location):
//   - redirect_external_observed: an external-shaped value
//     (absolute_external, protocol_relative or backslash)
//     was sent and a 3xx followed at least once — the
//     server redirected on client-supplied external input.
//   - redirect_external_sent: external-shaped values were
//     sent but no 3xx followed in the recordings.
//   - redirect_relative_only: only relative/same-host
//     values observed — the safe shape, inventoried.
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk/
// actionlevel/shadow/versiondrift/adminpath/fieldvis/
// tenantid rule. The Recorder export carries no Location
// header, so the module cannot prove the 3xx went to the
// supplied value; an allowlist may have rewritten it.
// Confirmation needs a live probe watching the Location
// header (Week 3 traffic, stopped by the user). Values are
// classified, never recorded verbatim; external hosts are
// named because they are the evidence.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package redirect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictExternalObserved = "redirect_external_observed"
	VerdictExternalSent     = "redirect_external_sent"
	VerdictRelativeOnly     = "redirect_relative_only"
)

// Value shapes.
const (
	ShapeRelative         = "relative"
	ShapeAbsoluteExternal = "absolute_external"
	ShapeProtocolRelative = "protocol_relative"
	ShapeBackslash        = "backslash"
	ShapeAbsoluteSameHost = "absolute_same_host"
	ShapeOther            = "other"
	ShapeScriptScheme     = "script_scheme"
	// ShapeAbsoluteUnknownOrigin is an absolute
	// scheme:// value on a recording whose own origin
	// is unknown (relative recorded URL): it may be
	// same-host, so it is never counted external
	// (2026-12-25).
	ShapeAbsoluteUnknownOrigin = "absolute_unknown_origin"
)

// Locations a redirect parameter was found.
const (
	LocationQuery = "query"
	LocationBody  = "body"
)

// redirectParams are the normalised parameter names that
// mark a redirect target.
var redirectParams = map[string]bool{
	"next": true, "returnto": true, "returnurl": true,
	"redirect": true, "redirecturi": true, "redirecturl": true,
	"url": true, "goto": true, "continue": true,
	"destination": true, "back": true, "target": true,
	"callback": true, "forward": true, "redir": true,
	"nexturl": true, "redirectto": true, "callbackurl": true,
	"returnpath": true, "return": true, "successurl": true,
	"destinationurl": true, "targeturl": true,
	"continueurl": true, "backurl": true,
	"forwardurl": true, "gotourl": true,
	// Federated post-auth destinations (review
	// 2026-12-28b): OIDC post-logout, SAML RelayState,
	// WS-Fed wreply.
	"postlogoutredirecturi": true, "relaystate": true,
	"wreply": true,
	// Compound post-action destinations (2026-12-29
	// lane K): the success/error/logout redirect and
	// continue/back/forward-to spellings login flows use.
	"successredirect": true, "errorredirect": true,
	"logoutredirect": true, "postloginredirect": true,
	"continueto": true, "redirectpath": true,
	"backto": true, "forwardto": true,
	"targetpath": true, "destinationpath": true,
	"redirecttourl": true, "afterlogin": true,
}

func normaliseParam(name string) string {
	lowered := strings.ToLower(paramBase(name))
	lowered = strings.ReplaceAll(lowered, "_", "")
	lowered = strings.ReplaceAll(lowered, "-", "")
	return lowered
}

// cleanParam strips padding/control/zero-width
// characters from a parameter name as sent, preserving
// case and separators (" return_to " -> "return_to").
// homoglyphs fold lookalike letters to the Latin
// letter they imitate, so a disguised parameter name
// (n\u0435xt with a Cyrillic e) inventories like the
// plain spelling instead of vanishing (2026-12-25,
// oauth/websocket sibling pattern).
var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'һ': 'h',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w', 'ο': 'o', 'ρ': 'p',
}

func cleanParam(name string) string {
	name = strings.Map(func(r rune) rune {
		if isFormatRune(r) || r < 0x20 || r == 0x7f {
			return -1
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		return foldDisguisedRune(foldFullwidth(r))
	}, name)
	return strings.TrimSpace(name)
}

// isFormatRune reports Unicode format/bidi characters
// that must never split aggregation or ride into a
// report (zero-width, bidi controls, soft hyphen,
// variation selectors, tag characters).
func isFormatRune(r rune) bool {
	return r == 0xad || r == 0x61c || r == 0x180e ||
		r >= 0x200b && r <= 0x200f ||
		r >= 0x202a && r <= 0x202e ||
		r >= 0x2060 && r <= 0x2064 ||
		r >= 0xfe00 && r <= 0xfe0f || r == 0xfeff ||
		r >= 0xe0000 && r <= 0xe007f
}

func foldFullwidth(r rune) rune {
	switch {
	case r >= '！' && r <= '～':
		return r - '！' + '!'
	case r == '　':
		return ' '
	}
	return r
}

// paramBase strips PHP/Rails array brackets from a
// parameter name: "next[]"/"next[0]" carry the same
// redirect target as "next".
func paramBase(name string) string {
	name = cleanParam(name)
	for strings.HasSuffix(name, "]") {
		i := strings.LastIndex(name, "[")
		if i <= 0 {
			break
		}
		name = name[:i]
	}
	return name
}

func isRedirectParam(name string) bool {
	return redirectParams[normaliseParam(name)]
}

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

func templateOf(rawURL string) string {
	parsed, err := parseRecordedURL(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		seg = stripControls(seg)
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		if strings.Contains(seg, "@") {
			// An email-shaped segment is PII, not a
			// route name (review 2026-12-26).
			segments = append(segments, "{redacted}")
		} else if isIDShaped(seg) || shortIDSegment(seg) {
			segments = append(segments, "{id}")
		} else if len([]rune(seg)) > 128 {
			segments = append(segments, "{redacted}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

// templateWithOrigin qualifies the path template with
// the recorded origin (scheme://host[:port]) when the
// recording carries one. A path-only template merged
// every origin serving /login into one entry, so one
// app's external redirect and another app's identities
// and relative values aggregated into a single verdict
// attributed to neither (2026-12-25). Host spellings
// canonicalise as sameHost does, secret-shaped labels
// redact, and the scheme's default port drops; a
// relative recorded URL keeps the bare path template.
func templateWithOrigin(rawURL string) string {
	path := templateOf(rawURL)
	parsed, err := parseRecordedURL(rawURL)
	if err != nil || parsed.Host == "" {
		return path
	}
	host := canonicalHostname(parsed.Hostname())
	if host == "localhost" {
		// Loopback spellings are one machine but
		// distinct origins (127.0.0.1 is not the
		// localhost origin for cookies/host routing):
		// keep the recorded loopback form, canonicalised
		// as an address, instead of merging them.
		orig := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
		if orig != "localhost" && !strings.HasSuffix(orig, ".localhost") {
			if ip := net.ParseIP(orig); ip != nil {
				host = ip.String()
			} else if ip, ok := parseAton(orig); ok {
				host = ip.String()
			}
		}
	}
	host = foldHostLabels(host)
	if host == "" {
		return path
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	scheme := strings.ToLower(parsed.Scheme)
	if port := strings.TrimLeft(parsed.Port(), "0"); port != "" &&
		!(scheme == "https" && port == "443") &&
		!(scheme == "http" && port == "80") {
		host += ":" + port
	}
	if scheme == "" {
		return "//" + host + path
	}
	return scheme + "://" + host + path
}

// classifyValue names a redirect value's shape against the
// request's own host and scheme, returning the external
// host when one is present.
func classifyValue(value, ownHost, ownScheme string) (shape, host string) {
	// WHATWG URL parsing strips tab/newline anywhere and
	// leading C0 controls/space: classify what a browser
	// would navigate to, not the raw spelling.
	trimmed := wsStripReplacer.Replace(value)
	trimmed = strings.TrimLeftFunc(trimmed, func(r rune) bool { return r <= 0x20 })
	trimmed = strings.TrimSpace(trimmed)
	// A fullwidth colon is folded to the scheme
	// separator by NFKC-normalising stacks
	// (2026-12-29 lane AX third pass).
	trimmed = strings.ReplaceAll(trimmed, "\uff1a", ":")
	if trimmed == "" {
		return ShapeOther, ""
	}
	lower := strings.ToLower(trimmed)
	for _, scheme := range []string{"javascript:", "data:", "vbscript:"} {
		if strings.HasPrefix(lower, scheme) {
			return ShapeScriptScheme, ""
		}
	}
	authority := func(rest, externalShape string) (string, string) {
		host = hostCandidate(rest)
		if host != "" && sameHost(host, ownHost) {
			return ShapeAbsoluteSameHost, host
		}
		return externalShape, host
	}
	if strings.HasPrefix(trimmed, "//") {
		return authority(strings.TrimLeft(trimmed, "/\\"), ShapeProtocolRelative)
	}
	if strings.HasPrefix(trimmed, "/\\") || strings.HasPrefix(trimmed, "\\/") ||
		strings.HasPrefix(trimmed, "\\\\") {
		return authority(strings.TrimLeft(trimmed, "/\\"), ShapeBackslash)
	}
	// Special-scheme spellings browsers resolve to an
	// authority: https:///host, https:\\host,
	// https:/\host, and a different special scheme with
	// no slashes (http:host from an https page). The
	// same scheme with no slashes (https:host from an
	// https page) is a relative path. A single slash
	// before a dotted host-like segment (https:/host/x)
	// is inventoried as authority-shaped: validators
	// that rewrite it are exactly the bypass class.
	if i := strings.Index(trimmed, ":"); i > 0 {
		scheme := lower[:i]
		if scheme == "http" || scheme == "https" {
			rest := trimmed[i+1:]
			slashes := 0
			for slashes < len(rest) &&
				(rest[slashes] == '/' || rest[slashes] == '\\') {
				slashes++
			}
			switch {
			case slashes >= 2:
				return authority(rest[slashes:], ShapeAbsoluteExternal)
			case slashes == 1:
				seg := rest[1:]
				// The dotted first segment is the
				// authority whether a path follows
				// it or it stands alone at the end
				// ("https:/evil.example", wave 14A).
				first := seg
				if j := strings.IndexAny(seg, "/\\?#"); j >= 0 {
					first = seg[:j]
				}
				if strings.Contains(first, ".") {
					return authority(seg, ShapeAbsoluteExternal)
				}
				return ShapeRelative, ""
			case scheme != strings.ToLower(ownScheme):
				if host = hostCandidate(rest); host != "" {
					if sameHost(host, ownHost) {
						return ShapeAbsoluteSameHost, host
					}
					return ShapeAbsoluteExternal, host
				}
				return ShapeOther, ""
			default:
				return ShapeRelative, ""
			}
		}
	}
	if parsed, err := url.Parse(trimmed); err == nil && parsed.Scheme != "" && parsed.Host != "" {
		host = canonicalHostname(parsed.Hostname())
		if sameHost(host, ownHost) {
			return ShapeAbsoluteSameHost, host
		}
		return ShapeAbsoluteExternal, host
	}
	// Percent-encoded hosts make url.Parse fail; the
	// authority is still readable by hand.
	if i := strings.Index(trimmed, "://"); i > 0 {
		return authority(trimmed[i+3:], ShapeAbsoluteExternal)
	}
	if strings.HasPrefix(trimmed, "/") {
		return ShapeRelative, ""
	}
	return ShapeOther, ""
}

// sameHost compares host spellings canonically: case,
// trailing dot, percent-encoding, inet_aton and IPv6
// forms, and loopback spellings (127.0.0.1 = localhost
// = [::1]) are one host. Ports do not change the host.
func sameHost(a, b string) bool {
	ca, cb := canonicalHostname(a), canonicalHostname(b)
	return ca != "" && ca == cb
}

// hostCandidate extracts a hostname from the start of a
// protocol-relative/backslash value. The candidate is cut
// at the first path/query/fragment delimiter and must be
// hostname-shaped; anything else yields "" so query text
// can never be recorded as a "host" (fuzz finding
// 2026-12-13: "//?m=..." leaked the query into Detail).
func hostCandidate(rest string) string {
	candidate := rest
	if i := strings.IndexAny(candidate, "/?#\\"); i >= 0 {
		candidate = candidate[:i]
	}
	if candidate == "" {
		return ""
	}
	if i := strings.LastIndex(candidate, "@"); i >= 0 {
		candidate = candidate[i+1:]
	}
	if strings.HasPrefix(candidate, "[") {
		if i := strings.Index(candidate, "]"); i >= 0 {
			return canonicalHostname(candidate[1:i])
		}
		return ""
	}
	host := candidate
	if i := strings.LastIndex(candidate, ":"); i >= 0 {
		host = candidate[:i]
		for _, r := range candidate[i+1:] {
			if r < '0' || r > '9' {
				return ""
			}
		}
	}
	for _, r := range host {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-' || r == '.' ||
			r == '_' || r == '%' || r > 127) {
			return ""
		}
	}
	// A percent-encoded delimiter (%2f, %40, %3a, %5c,
	// %20, controls) decodes to a forbidden host code
	// point: the authority is not a host, and recording
	// it verbatim would smuggle path/secret text into
	// the host field (lane AF). Shape stays external;
	// the host is unnamed.
	if decoded, err := url.PathUnescape(host); err == nil && decoded != host {
		for _, r := range decoded {
			if r <= 0x20 || r == 0x7f || strings.ContainsRune("/@:?#[]\\", r) ||
				isFormatRune(r) {
				return ""
			}
		}
	}
	return canonicalHostname(host)
}

func isExternalShape(shape string) bool {
	return shape == ShapeAbsoluteExternal || shape == ShapeProtocolRelative ||
		shape == ShapeBackslash || shape == ShapeScriptScheme
}

// parsePairs splits a query/form string on & and ;
// (both are pair separators in the wild; url.ParseQuery
// silently drops every pair containing a semicolon, so
// "?next=https://evil/;x=1" inventoried nothing). A
// malformed pair is skipped, never the whole string.
func parsePairs(raw string) map[string][]string {
	out := map[string][]string{}
	for _, pair := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, _ := strings.Cut(pair, "=")
		name, err1 := url.QueryUnescape(name)
		value, err2 := url.QueryUnescape(value)
		if err1 != nil || err2 != nil || name == "" {
			continue
		}
		out[name] = append(out[name], value)
	}
	return out
}

// duplicateJSONObject is a JSON object preserving every
// key copy in document order: stacks disagree on
// first-vs-last duplicate keys, so a last-wins parse
// hides the copy a first-wins stack reads
// (2026-12-29 lane AF second pass).
type duplicateJSONObject struct {
	keys   []string
	values []any
}

func parseDuplicateJSON(body string) (any, bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	v, ok := parseDuplicateJSONValue(dec, 0)
	if !ok {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return v, true
}

func parseDuplicateJSONValue(dec *json.Decoder, depth int) (any, bool) {
	if depth > 1000 {
		return nil, false
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, true
	}
	switch delim {
	case '{':
		obj := &duplicateJSONObject{}
		for dec.More() {
			kt, err := dec.Token()
			key, isKey := kt.(string)
			if err != nil || !isKey {
				return nil, false
			}
			val, ok := parseDuplicateJSONValue(dec, depth+1)
			if !ok {
				return nil, false
			}
			obj.keys = append(obj.keys, key)
			obj.values = append(obj.values, val)
		}
		if _, err := dec.Token(); err != nil {
			return nil, false
		}
		return obj, true
	case '[':
		arr := []any{}
		for dec.More() {
			val, ok := parseDuplicateJSONValue(dec, depth+1)
			if !ok {
				return nil, false
			}
			arr = append(arr, val)
		}
		if _, err := dec.Token(); err != nil {
			return nil, false
		}
		return arr, true
	}
	return nil, false
}

// bodyRedirectParams returns redirect-shaped string fields
// in a JSON request body, by field name as sent.
func bodyRedirectParams(body string) map[string][]string {
	out := map[string][]string{}
	if strings.Contains(strings.ToLower(body), "content-disposition") {
		// A multipart form field is the same redirect
		// parameter as a JSON/form field
		// (review 2026-12-28).
		return multipartRedirectParams(body)
	}
	body = strings.TrimPrefix(body, "\ufeff")
	if body == "" {
		return out
	}
	parsed, ok := parseDuplicateJSON(body)
	if !ok {
		for name, vals := range parsePairs(body) {
			if isRedirectParam(name) {
				out[name] = append(out[name], vals...)
			}
		}
		return out
	}
	var walk func(value any, depth int)
	walk = func(value any, depth int) {
		if depth <= 0 {
			return
		}
		switch v := value.(type) {
		case *duplicateJSONObject:
			for i, key := range v.keys {
				if isRedirectParam(key) {
					switch val := v.values[i].(type) {
					case string:
						out[key] = append(out[key], val)
					case []any:
						for _, item := range val {
							if s, ok := item.(string); ok {
								out[key] = append(out[key], s)
							}
						}
					}
				}
				walk(v.values[i], depth-1)
			}
		case []any:
			for _, item := range v {
				walk(item, depth-1)
			}
		}
	}
	walk(parsed, 64)
	return out
}

// Entry is one (template, parameter, location) record:
// value shapes observed, external hosts named, whether a
// 3xx followed, and the verdict.
type Entry struct {
	Template       string
	Param          string
	Location       string
	Hits           int
	Identities     []string
	Shapes         map[string]int
	ExternalHosts  []string
	Redirects      int
	ExternalRedirs int
	Verdict        string
}

// scrubDetail neutralises control/format characters and
// bounds length, so even a hand-built Entry cannot
// inject lines through Detail.
func scrubDetail(s string, maxRunes int) string {
	s = strings.Map(func(r rune) rune {
		if isFormatRune(r) || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if runes := []rune(s); len(runes) > maxRunes {
		s = string(runes[:maxRunes])
	}
	return s
}

// Detail explains the entry in one sentence.
func (e Entry) Detail() string {
	hosts := make([]string, 0, len(e.ExternalHosts))
	seenHost := map[string]bool{}
	for _, host := range e.ExternalHosts {
		// Hand-built hosts scrub like recorded ones:
		// secret labels redact, duplicates and
		// comma-forged lists never print (review
		// 2026-12-26).
		host = foldHostLabels(canonicalHostname(
			strings.TrimSpace(scrubDetail(host, 128))))
		if host == "" || seenHost[host] {
			continue
		}
		seenHost[host] = true
		hosts = append(hosts, host)
	}
	joined := strings.Join(hosts, ", ")
	if joined == "" {
		joined = "an unnamed external host"
	}
	template := scrubDetail(e.Template, 256)
	if strings.Contains(template, "://") {
		// Re-template a hand-built origin so secret
		// labels/segments scrub as Analyze scrubs them.
		template = templateWithOrigin(template)
	}
	param := scrubDetail(e.Param, 64)
	if secretShapedLabel(param) {
		param = "{redacted}"
	}
	location := scrubDetail(e.Location, 16)
	// A verdict the counts contradict is not repeated
	// as fact (review 2026-12-26).
	verdict := e.Verdict
	if verdict == VerdictExternalObserved && e.ExternalRedirs <= 0 {
		verdict = VerdictExternalSent
	}
	if verdict == VerdictRelativeOnly &&
		e.Shapes[ShapeAbsoluteExternal]+e.Shapes[ShapeProtocolRelative]+
			e.Shapes[ShapeBackslash]+e.Shapes[ShapeScriptScheme] > 0 {
		verdict = VerdictExternalSent
	}
	switch verdict {
	case VerdictExternalObserved:
		return fmt.Sprintf("%s takes %s from the client (%s); external-shaped value(s) to %s were sent and a 3xx followed — the Recorder export has no Location header, so a live probe must confirm the redirect target", template, param, location, joined)
	case VerdictExternalSent:
		return fmt.Sprintf("%s takes %s from the client (%s); external-shaped value(s) to %s were sent but no 3xx followed in the recordings", template, param, location, joined)
	default:
		if e.Shapes[ShapeAbsoluteUnknownOrigin] > 0 {
			return fmt.Sprintf("%s takes %s from the client (%s); absolute value(s) observed but the recorded origin is unknown, so same-host cannot be told from external — not counted as an external redirect", template, param, location)
		}
		return fmt.Sprintf("%s takes %s from the client (%s); only relative or same-host values observed — the safe shape", template, param, location)
	}
}

// Analyze inventories redirect parameters in the
// recordings, in verdict-severity order, then template
// order.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry      Entry
		identities map[string]bool
		hosts      map[string]bool
	}
	entries := map[string]*entryAgg{}
	record := func(template, param, location, identity, value, ownHost, ownScheme string, status int) {
		// Case/separator/bracket spellings of one
		// parameter aggregate; the displayed spelling
		// is the deterministic smallest seen, so a
		// single spelling renders exactly as sent.
		display := paramBase(param)
		key := template + "\x00" + normaliseParam(param) + "\x00" + location
		agg, ok := entries[key]
		if !ok {
			agg = &entryAgg{
				entry:      Entry{Template: template, Param: display, Location: location, Shapes: map[string]int{}},
				identities: map[string]bool{},
				hosts:      map[string]bool{},
			}
			entries[key] = agg
		} else if display < agg.entry.Param {
			agg.entry.Param = display
		}
		shape, host := classifyValue(value, ownHost, ownScheme)
		if ownHost == "" && (shape == ShapeAbsoluteExternal ||
			shape == ShapeProtocolRelative || shape == ShapeBackslash) {
			// The recording carries no origin to judge
			// against: any authority-shaped value may
			// name the app's own host, so none of them
			// proves an external target (2026-12-25,
			// extended to protocol-relative/backslash
			// shapes 2026-12-28).
			shape, host = ShapeAbsoluteUnknownOrigin, ""
		}
		agg.entry.Hits++
		agg.entry.Shapes[shape]++
		if label := normalizeLabel(identity); label != "" {
			agg.identities[label] = true
		}
		if host != "" && isExternalShape(shape) {
			agg.hosts[foldHostLabels(host)] = true
		}
		if status == 301 || status == 302 || status == 303 || status == 307 || status == 308 {
			agg.entry.Redirects++
			if isExternalShape(shape) {
				agg.entry.ExternalRedirs++
			}
		}
	}
	for _, ex := range exchanges {
		template := templateWithOrigin(ex.URL)
		ownHost, ownScheme := "", ""
		if parsed, err := parseRecordedURL(ex.URL); err == nil {
			ownHost = parsed.Host
			ownScheme = parsed.Scheme
			for name, values := range parsePairs(parsed.RawQuery) {
				if !isRedirectParam(name) {
					continue
				}
				for _, value := range values {
					record(template, name, LocationQuery, ex.IdentityLabel, value, ownHost, ownScheme, ex.Status)
				}
			}
		}
		for field, values := range bodyRedirectParams(ex.RequestBody) {
			for _, value := range values {
				record(template, field, LocationBody, ex.IdentityLabel, value, ownHost, ownScheme, ex.Status)
			}
		}
	}
	out := []Entry{}
	for _, agg := range entries {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identities)
		entry.ExternalHosts = sortedKeys(agg.hosts)
		external := entry.Shapes[ShapeAbsoluteExternal] + entry.Shapes[ShapeProtocolRelative] + entry.Shapes[ShapeBackslash] + entry.Shapes[ShapeScriptScheme]
		switch {
		case external > 0 && entry.ExternalRedirs > 0:
			entry.Verdict = VerdictExternalObserved
		case external > 0:
			entry.Verdict = VerdictExternalSent
		default:
			entry.Verdict = VerdictRelativeOnly
		}
		out = append(out, entry)
	}
	severity := map[string]int{VerdictExternalObserved: 0, VerdictExternalSent: 1, VerdictRelativeOnly: 2}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Param != out[j].Param {
			return out[i].Param < out[j].Param
		}
		return out[i].Location < out[j].Location
	})
	return out
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// normalizeLabel folds identity padding: control and
// zero-width characters cannot split aggregation or
// inject detail lines; only the first field is kept.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 ||
			r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if isFormatRune(r) {
			return -1
		}
		return foldFullwidth(r)
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	label = fields[0]
	// A secret- or email-shaped label is not an identity
	// worth printing; the hash suffix keeps distinct
	// labels distinct records without leaking the value.
	if secretShapedLabel(label) {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	if runes := []rune(label); len(runes) > 128 {
		sum := sha256.Sum256([]byte(label))
		return string(runes[:128]) + "~" + hex.EncodeToString(sum[:4])
	}
	return label
}

func secretShapedLabel(label string) bool {
	if net.ParseIP(label) != nil {
		// An IPv6 host's colons are address syntax,
		// not a credential pair (review 2026-12-26).
		return false
	}
	lower := strings.ToLower(label)
	for _, prefix := range []string{
		"sk-", "sk_live", "ghp_", "gho_", "github_pat_",
		"glpat-", "akia", "asia", "aiza", "xoxb-", "xoxp-",
		"bearer", "basic",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	if identityLeakShaped(label) {
		return true
	}
	return models.IsTokenPathSegment(label)
}

func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || isFormatRune(r) {
			return -1
		}
		return r
	}, s)
}

// canonicalHostname folds host spellings a browser treats
// as one host: case, trailing dot, percent-encoding,
// fullwidth/ideographic-dot forms, inet_aton IPv4 forms
// (127.1, 2130706433, 0x7f000001, 0177.0.0.1) and IPv6
// spellings. Loopback spellings fold to "localhost" so
// 127.0.0.1, [::1] and localhost compare equal.
func canonicalHostname(host string) string {
	host = strings.TrimSpace(host)
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= '０' && r <= '９':
			return '0' + (r - '０')
		case r >= 'ａ' && r <= 'ｚ':
			return 'a' + (r - 'ａ')
		case r >= 'Ａ' && r <= 'Ｚ':
			return 'A' + (r - 'Ａ')
		case r == '。' || r == '．':
			return '.'
		}
		return r
	}, host)
	if decoded, err := url.PathUnescape(host); err == nil &&
		!strings.ContainsAny(decoded, "/@:?#[]") {
		host = decoded
	}
	// Percent-encoded controls/format characters must not
	// ride into a recorded host ("evil%0aFAKE.example"
	// injected a line into Detail).
	host = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || r == '\\' || isFormatRune(r) {
			return -1
		}
		return r
	}, host)
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if strings.HasPrefix(host, "[") {
		if i := strings.Index(host, "]"); i >= 0 {
			host = host[1:i]
		}
	} else if strings.Count(host, ":") == 1 {
		if name, port, ok := strings.Cut(host, ":"); ok {
			if _, err := strconv.Atoi(port); err == nil {
				host = name
			}
		}
	}
	if host == "localhost" {
		return host
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			return "localhost"
		}
		return ip.String()
	}
	if ip, ok := parseAton(host); ok {
		if ip.IsLoopback() {
			return "localhost"
		}
		return ip.String()
	}
	// A punycode label compares as the unicode label it
	// encodes, so xn--bcher-kva.example and
	// bücher.example are one host.
	if strings.Contains(host, "xn--") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeLabel(label[4:]); ok {
					labels[i] = decoded
				}
			}
		}
		host = strings.Join(labels, ".")
	}
	return host
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492). Bounded and total: malformed input
// reports false and the label compares as spelled.
func decodePunycodeLabel(input string) (string, bool) {
	if input == "" || len(input) > 59 {
		return "", false
	}
	var output []rune
	idx := 0
	if delim := strings.LastIndex(input, "-"); delim >= 0 {
		for _, r := range input[:delim] {
			if r > 0x7f {
				return "", false
			}
			output = append(output, r)
		}
		idx = delim + 1
	}
	const base, tmin, tmax = 36, 1, 26
	n, i, bias := 128, 0, 72
	for idx < len(input) {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(input) {
				return "", false
			}
			c := input[idx]
			idx++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int(c - 'A')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", false
			}
			i += digit * w
			if i > 1<<20 {
				return "", false
			}
			t := tmin
			if k > bias {
				t = k - bias
				if t > tmax {
					t = tmax
				}
			}
			if digit < t {
				break
			}
			w *= base - t
			if w > 1<<20 {
				return "", false
			}
		}
		outLen := len(output) + 1
		delta := i - oldi
		if oldi == 0 {
			delta /= 700
		} else {
			delta /= 2
		}
		delta += delta / outLen
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*delta/(delta+38)
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff || len(output) >= 64 {
			return "", false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return strings.ToLower(string(output)), true
}

// parseAton parses inet_aton IPv4 spellings: 1-4 parts,
// each decimal, octal (leading 0) or hex (0x).
func parseAton(host string) (net.IP, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil, false
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil, false
		}
		v, err := strconv.ParseUint(part, 0, 64)
		if err != nil {
			return nil, false
		}
		vals[i] = v
	}
	// A bare number with no dot is only an address when
	// it is not a plain small integer label... browsers
	// do treat 2130706433 as 127.0.0.1, and a single
	// numeric label is never a DNS name in practice.
	last := vals[len(vals)-1]
	limit := uint64(1) << (8 * (4 - len(vals) + 1))
	if last >= limit {
		return nil, false
	}
	for _, v := range vals[:len(vals)-1] {
		if v > 255 {
			return nil, false
		}
	}
	addr := last
	for i, v := range vals[:len(vals)-1] {
		addr += v << (8 * (3 - i))
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16),
		byte(addr>>8), byte(addr)), true
}

// foldHostLabels redacts token-shaped host labels: a
// secret riding as a subdomain is not evidence worth
// printing, the registrable host shape is.
func foldHostLabels(host string) string {
	labels := strings.Split(host, ".")
	for i, label := range labels {
		// A long digit-bearing label folds as a token
		// segment in a path; riding as a subdomain it
		// is the same recorded secret and must not
		// print either (2026-12-25, upload/oauth rule).
		if models.IsTokenPathSegment(label) || secretShapedLabel(label) ||
			(len(label) >= 16 && models.FoldPathSegment(label) != label) {
			labels[i] = "{redacted}"
		}
	}
	return strings.Join(labels, ".")
}

// parseRecordedURL parses a recorded request URL the way
// a browser resolves it: tab/newline bytes stripped,
// backslashes are slashes before the query for http(s)
// (a backslash inside the query value is data and stays),
// and a percent-encoded host decodes before resolution
// (Go's parser rejects escapes in the host). Without
// this, "https://app%2eexample/login?next=//evil" was
// dropped whole and a backslash-spelled own host made
// same-host values classify external (lane AF).
func parseRecordedURL(raw string) (*url.URL, error) {
	clean := wsStripReplacer.Replace(strings.TrimSpace(raw))
	if i := strings.Index(clean, ":"); i > 0 {
		scheme := strings.ToLower(clean[:i])
		if scheme == "http" || scheme == "https" {
			head, tail := clean, ""
			if j := strings.IndexAny(clean, "?#"); j >= 0 {
				head, tail = clean[:j], clean[j:]
			}
			clean = scheme + strings.ReplaceAll(head[i:], "\\", "/") + tail
		}
	}
	parsed, err := url.Parse(clean)
	if err == nil {
		return parsed, nil
	}
	start := -1
	if strings.HasPrefix(clean, "//") {
		start = 2
	} else if i := strings.Index(clean, "://"); i > 0 {
		start = i + 3
	}
	if start < 0 {
		return nil, err
	}
	rest := clean[start:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, derr := url.PathUnescape(hostport)
	if derr != nil || decoded == hostport {
		return nil, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == '_' || r == ':' || r == '[' || r == ']' || r > 127) {
			return nil, err
		}
	}
	return url.Parse(clean[:start] + userinfo + decoded + suffix)
}
