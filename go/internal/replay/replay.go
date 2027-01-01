// Package replay is the Week 3 cross-identity replay
// engine: it takes a request recorded as identity A and
// replays it as identity B, so the oracle can judge
// whether B received A's private data.
//
// Safety defaults (non-negotiable, see DESIGN.md):
//   - scope allowlist checked before any traffic
//     (default: localhost labs only);
//   - non-destructive methods only (GET/HEAD/OPTIONS)
//     unless the operator explicitly opts into
//     state-changing replay;
//   - redirects are captured, never followed — a redirect
//     out of scope can never be chased;
//   - rate limiting between replays;
//   - auth swap is total: recorded exchanges carry no
//     usable auth (the recorder never exports it), and
//     replay applies the replaying identity's headers and
//     cookies fresh, stripping any auth-shaped header a
//     recording might somehow carry;
//   - capture is redacted: the returned Exchange stores
//     no auth values, and the Trace masks auth material
//     and canary markers (hash only).
package replay

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/readbody"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// DefaultMinInterval is the default minimum spacing
// between replays from one engine.
const DefaultMinInterval = 250 * time.Millisecond

// MaxResponseBytes caps a captured response body so a
// hostile or broken lab endpoint cannot exhaust memory.
const MaxResponseBytes = 4 << 20

// ErrMethodNotAllowed is returned when a replay's method
// is state-changing and the engine was not opted in.
var ErrMethodNotAllowed = errors.New("method not allowed for replay")

// ErrSameIdentity is returned when owner and replaying
// identity are the same: that proves nothing.
var ErrSameIdentity = errors.New("replaying identity must differ from the recorded identity")

// Options configures an Engine. The zero value is the
// safe default: localhost scope, non-destructive methods
// only, rate-limited, redirects not followed.
type Options struct {
	Scope *scope.Scope
	// AllowStateChanging opts into POST/PUT/PATCH/DELETE
	// replays. Off by default; enabling it is an explicit
	// operator decision (DESIGN.md verb-first note).
	AllowStateChanging bool
	// MinInterval is the minimum spacing between replays.
	// Zero means DefaultMinInterval; negative disables.
	MinInterval time.Duration
	// Client overrides the HTTP client (tests). Redirect
	// policy is always overridden to not-follow, the jar
	// is dropped, and traffic always goes direct: a
	// supplied *http.Transport is cloned with its Proxy
	// cleared and a nil Transport becomes a direct one,
	// never the environment-proxy default (wave 14A).
	Client *http.Client
	// Now/Sleep are injectable for deterministic tests.
	// The engine is safe for concurrent use, so injected
	// Now/Sleep must be too (they are called from every
	// replay goroutine, outside the throttle lock). The
	// Scope allowlist is snapshotted at construction, so
	// later mutation of the caller's map can neither
	// widen the engine nor race its checks (wave 14A).
	Now   func() time.Time
	Sleep func(time.Duration)
}

// Engine replays recorded requests across identities.
// Safe for concurrent use; rate limiting is global to
// the engine.
type Engine struct {
	scope       *scope.Scope
	allowWrites bool
	minInterval time.Duration
	client      *http.Client
	now         func() time.Time
	sleep       func(time.Duration)
	customSleep bool

	mu       sync.Mutex
	lastSent time.Time
	hasSent  bool
	reserved bool
	freshSeq atomic.Uint64
}

// NewEngine builds an Engine from opts.
func NewEngine(opts Options) *Engine {
	e := &Engine{
		// Snapshot the allowlist: the engine owns its
		// copy, so widening the caller's Scope after
		// construction cannot widen a live engine
		// (wave 14A).
		scope:       opts.Scope.Clone(),
		allowWrites: opts.AllowStateChanging,
		minInterval: opts.MinInterval,
		now:         opts.Now,
		sleep:       opts.Sleep,
		customSleep: opts.Sleep != nil,
	}
	if e.scope == nil {
		e.scope = scope.DefaultScope()
	}
	if e.minInterval == 0 {
		e.minInterval = DefaultMinInterval
	}
	if e.now == nil {
		e.now = time.Now
	}
	if e.sleep == nil {
		e.sleep = time.Sleep
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Transport: &http.Transport{Proxy: nil}}
	}
	clone := *client
	// A caller jar could carry the owner's cookies into
	// B's replay (and store B's response cookies); the
	// auth swap must be total, so the engine never jars.
	clone.Jar = nil
	if clone.Timeout <= 0 || clone.Timeout > 2*time.Minute {
		// A hung lab target must not hang the audit:
		// transport failure is an honest inconclusive,
		// an infinite wait is not. Cap like the
		// recorder (review 2026-12-26): a day-long
		// caller timeout was kept verbatim.
		clone.Timeout = 30 * time.Second
	}
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	// Direct traffic only (wave 14A): a nil Transport
	// would fall back to http.DefaultTransport and its
	// environment proxy, routing B's auth through a
	// proxy outside the allowlist; a supplied
	// *http.Transport is cloned so a preset Proxy is
	// dropped and later caller mutation (proxy, TLS,
	// dialer) cannot rewire a live engine. The crawl
	// package already owns its transport this way.
	switch transport := clone.Transport.(type) {
	case nil:
		clone.Transport = &http.Transport{Proxy: nil}
	case *http.Transport:
		direct := transport.Clone()
		direct.Proxy = nil
		clone.Transport = direct
	}
	// Send-time allowlist guard: whatever path a
	// request takes to the wire, its URL is re-checked
	// against the snapshot scope at the transport seam.
	clone.Transport = &scopeGuardTransport{scope: e.scope, next: clone.Transport}
	e.client = &clone
	return e
}

// scopeGuardTransport re-checks every request URL
// against the engine's allowlist snapshot immediately
// before it goes on the wire (wave 14A). The replay
// path already checks before building the request and
// redirects are never followed; this is the last word
// if a request URL is ever rewritten or a redirect
// hop ever reaches the transport. Errors name no URL,
// so a credential query cannot leak through them.
type scopeGuardTransport struct {
	scope *scope.Scope
	next  http.RoundTripper
}

func (g *scopeGuardTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("replay: request has no URL")
	}
	// Only an absolute http/https URL may go on the
	// wire: the scope guard's bare-host form is an
	// operator-typing convenience, not a sendable
	// target, and other schemes are never testable.
	switch strings.ToLower(req.URL.Scheme) {
	case "http", "https":
	default:
		return nil, &scope.OutOfScopeError{Host: strings.ToLower(req.URL.Hostname())}
	}
	if req.URL.User != nil {
		// Embedded credentials must never go on the
		// wire, whatever path built the request (a
		// redirect hop carrying userinfo included).
		return nil, &scope.OutOfScopeError{Host: strings.ToLower(req.URL.Hostname())}
	}
	if _, err := g.scope.Check(req.URL.String()); err != nil {
		return nil, err
	}
	// A Host override would route the in-scope
	// connection to a different vhost than the one
	// allowlist-checked; replay never sets one.
	if req.Host != "" && !strings.EqualFold(req.Host, req.URL.Host) {
		return nil, &scope.OutOfScopeError{Host: strings.ToLower(req.Host)}
	}
	return g.next.RoundTrip(req)
}

// CloseIdleConnections forwards to the wrapped
// transport so http.Client.CloseIdleConnections keeps
// working through the guard.
func (g *scopeGuardTransport) CloseIdleConnections() {
	if closer, ok := g.next.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// NonDestructive reports whether method is safe to replay
// by default.
func NonDestructive(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions, "QUERY":
		// QUERY (WSTG APIT-02) is safe/idempotent by
		// specification and carries its object request
		// in the body; _method tunnels and override
		// headers are still gated below.
		return true
	}
	return false
}

// stateChangingVerb reports whether method is one of
// the four known write verbs the AllowStateChanging
// opt-in covers.
func stateChangingVerb(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// decodePercentLayers folds up to three percent-encoding
// layers off a carrier name/value for judging only (the
// bytes sent are never rewritten): a stack that decodes
// twice — proxy plus framework — reads %255fmethod as
// _method and %2564elete as delete, so a single decode let
// the double-encoded spelling past every carrier gate
// (lane W 2026-12-29, the same layering the credential
// scrubber already treats as one name). A malformed layer
// stops the fold and keeps the last good spelling.
func decodePercentLayers(s string, query bool) string {
	for i := 0; i < 3; i++ {
		var un string
		var err error
		if query {
			un, err = url.QueryUnescape(s)
		} else {
			un, err = url.PathUnescape(s)
		}
		if err != nil || un == s {
			break
		}
		s = un
	}
	return s
}

// expandedPairLists returns a pair list plus the spelling a
// decode-then-parse stack sees: percent-decoding the whole
// list before splitting turns an encoded separator
// (?x=1%26_method%3dDELETE) into the pair it hides, so every
// carrier gate judges that expansion beside the literal
// pairs (lane AR 2026-12-29). Judging only; bytes sent are
// never rewritten.
func expandedPairLists(list string) []string {
	decoded := decodePercentLayers(list, true)
	if decoded == list {
		return []string{list}
	}
	return []string{list, decoded}
}

// decodedPathPairLists returns the pair lists a
// decode-then-parse stack sees when the separator that
// introduces them is itself percent-encoded in the path:
// /notes/1%3B_method=PUT and /notes/1%3F_method=PUT carry
// no literal ';'/'?' to split on, yet decode to the matrix
// and query spellings every carrier gate judges (lane BJ
// 2026-12-29). Each tail after a decoded ';', '?' or '&'
// is one list, so an encoded '&' joining a pair in the
// path is judged too. Judging only; the literal fragment
// is not part of the path and stays unjudged.
func decodedPathPairLists(rawURL string) []string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	escaped := u.EscapedPath()
	decoded := decodePercentLayers(escaped, false)
	if decoded == escaped {
		return nil
	}
	var lists []string
	for i := 0; i < len(decoded); i++ {
		switch decoded[i] {
		case ';', '?', '&':
			lists = append(lists, decoded[i+1:])
		}
	}
	return lists
}

// MethodTunnelVerb is the exported form for crawl seed and
// massassign probe gating, so every lane judges the same
// tunnel spellings.
func MethodTunnelVerb(rawURL, body string) string {
	return methodTunnelVerb(rawURL, body)
}

// GraphQLCarrierUnsafe is the exported form of
// graphQLCarrierUnsafe for the same callers.
func GraphQLCarrierUnsafe(rawURL, body string) bool {
	return graphQLCarrierUnsafe(rawURL, body)
}

// methodTunnelVerb returns a state-changing verb named by
// any _method override parameter in the recorded URL query
// or form body, or the first safe verb, or "" when there is
// none. Every occurrence is judged: frameworks disagree on
// first-vs-last duplicate wins and on query-vs-body
// precedence, so a safe first spelling must not hide a
// later write. ';' separates pairs on some servers, and
// the parameter name is case-insensitive.
func methodTunnelVerb(rawURL, body string) string {
	// The fragment is never sent: a tunnel spelling inside
	// it (#?_method=DELETE) is not a carrier (2026-12-29;
	// crawl's benign-fragment seed exposed this).
	if i := strings.IndexByte(rawURL, '#'); i >= 0 {
		rawURL = rawURL[:i]
	}
	var verbs []string
	// Matrix parameters in the path (/x;_method=DELETE)
	// are the same tunnel as the query spelling on
	// frameworks that parse them (wave 9A).
	path := rawURL
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	for _, seg := range strings.Split(path, "/") {
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			verbs = append(verbs, tunnelVerbsIn(seg[i+1:])...)
		}
	}
	if i := strings.IndexByte(rawURL, '?'); i >= 0 {
		q := rawURL[i+1:]
		if j := strings.IndexByte(q, '#'); j >= 0 {
			q = q[:j]
		}
		verbs = append(verbs, tunnelVerbsIn(q)...)
	}
	for _, list := range decodedPathPairLists(rawURL) {
		verbs = append(verbs, tunnelVerbsIn(list)...)
	}
	verbs = append(verbs, tunnelVerbsIn(body)...)
	// JSON bodies carry the override as a field on
	// frameworks that read it from parsed input. Judge
	// the \uXXXX-decoded spelling too: a JSON parser
	// reads "\u005fmethod" as "_method" and
	// "DEL\u0045TE" as DELETE, so the raw-text pattern
	// alone let the tunnel through (lane J 2026-12-25).
	for _, m := range jsonMethodOverrideRe.FindAllStringSubmatch(
		decodeJSONUnicodeEscapes(body), -1) {
		v := strings.ToUpper(strings.TrimSpace(m[2]))
		// A bare "method" member is a tunnel only when it
		// names a known write verb: JSON-RPC style
		// method names are not HTTP verbs (2026-12-29).
		if strings.EqualFold(m[1], "method") && !stateChangingVerb(v) {
			continue
		}
		if v != "" {
			verbs = append(verbs, v)
		}
	}
	// Multipart form fields and XML elements are the
	// same override parameter to frameworks that parse
	// params from those bodies (review 2026-12-26):
	// name="_method" with the verb as the field value,
	// or <_method>DELETE</_method>, rode a safe outer
	// verb past the form/JSON gates.
	// XML parsers resolve CDATA sections and numeric
	// character references before the application reads
	// the value, so <_method><![CDATA[DELETE]]></_method>
	// and DEL&#69;TE are the same tunnel as the plain
	// spelling (lane E 2026-12-30); judge the decoded
	// spelling beside the raw one.
	for _, scanned := range []string{body, decodeXMLText(body)} {
		for _, re := range []*regexp.Regexp{
			multipartMethodOverrideRe, xmlMethodOverrideRe,
			xmlMethodOverrideAttrRe,
		} {
			for _, m := range re.FindAllStringSubmatch(scanned, -1) {
				if v := strings.ToUpper(strings.TrimSpace(m[1])); v != "" {
					verbs = append(verbs, v)
				}
			}
		}
	}
	// An attribute spelling on any element
	// (<request _method="DELETE"/>) is the same override
	// to XML param parsers (lane E 2026-12-30).
	for _, m := range attrMethodOverrideRe.FindAllStringSubmatch(decodeXMLText(body), -1) {
		if v := strings.ToUpper(strings.TrimSpace(m[1])); v != "" {
			verbs = append(verbs, v)
		}
	}
	// A YAML body carries the override as a bare mapping
	// entry (_method: DELETE) to frameworks that parse
	// params from YAML (lane E 2026-12-30).
	for _, m := range yamlMethodOverrideRe.FindAllStringSubmatch(yamlFlowLines(body), -1) {
		v := strings.ToUpper(strings.TrimSpace(m[2]))
		if strings.EqualFold(m[1], "method") && !stateChangingVerb(v) {
			continue
		}
		if v != "" {
			verbs = append(verbs, v)
		}
	}
	for _, v := range verbs {
		if !NonDestructive(v) {
			return v
		}
	}
	if len(verbs) > 0 {
		return verbs[0]
	}
	return ""
}

// Override parameter spellings beyond _method
// (2026-12-29): mutation/actionlevel already judge
// method_override, http_method_override and the
// x-*-method-override forms as tunnels, so replay must
// gate the same names in every carrier shape.
// Lane D 2026-12-31: the alternation also names the
// x-original-method / x-method / override-method /
// x-override-method spellings the pair form already
// judged, so the JSON/XML/YAML/multipart shapes judge
// the same names as the query form.
const tunnelParamAlt = `(?:_method|method[-_]override|http[-_]method[-_]override|x[-_]http[-_]method[-_]override|x[-_]method[-_]override|x[-_]original[-_]http[-_]method|x[-_]original[-_]method|x[-_]forwarded[-_]method|x[-_]http[-_]method|x[-_]override[-_]method|override[-_]method|x[-_]method|http[-_]method)`

var jsonMethodOverrideRe = regexp.MustCompile(
	`(?i)["'](` + tunnelParamAlt + `|method)["']\s*:\s*(?:\[\s*)?["']([^"']+)["']`)

var (
	// PHP converts dots in multipart field names to
	// underscores, so method.override and .method are
	// the same carriers in this shape (lane D
	// 2027-01-01); the pair form already folded dots.
	multipartMethodOverrideRe = regexp.MustCompile(
		`(?is)name\s*=\s*["']?(?:` + tunnelParamAlt + `|method\.override|\.method)["']?[^\r\n]*(?:\r?\n[^\r\n]*)*?\r?\n\r?\n\s*([A-Za-z][A-Za-z-]*)`)
	xmlMethodOverrideRe = regexp.MustCompile(
		`(?is)<(?:[A-Za-z0-9_-]+:)?` + tunnelParamAlt + `(?:\s[^>]*)?>\s*([A-Za-z][A-Za-z-]*)\s*</(?:[A-Za-z0-9_-]+:)?` + tunnelParamAlt + `\s*>`)
	xmlMethodOverrideAttrRe = regexp.MustCompile(
		`(?is)<(?:[A-Za-z0-9_-]+:)?` + tunnelParamAlt + `\b[^>]*\bvalue\s*=\s*["']\s*([A-Za-z][A-Za-z-]*)\s*["']`)
)

var attrMethodOverrideRe = regexp.MustCompile(
	`(?is)\b` + tunnelParamAlt + `\s*=\s*["']\s*([A-Za-z][A-Za-z-]*)\s*["']`)

var yamlMethodOverrideRe = regexp.MustCompile(
	`(?im)^[ \t]*["']?(` + tunnelParamAlt + `|method)["']?[ \t]*:[ \t]*["']?([A-Za-z][A-Za-z-]*)`)

// yamlFlowLines rewrites a YAML flow mapping
// ({_method: DELETE, id: 42}) into block lines so the
// line-anchored YAML carrier scans judge it (lane D
// 2026-12-31: the flow spelling slipped the tunnel,
// dispatch and credential scans alike). Only a body that
// opens with '{' and is not valid JSON is rewritten, so
// a JSON string merely mentioning a carrier stays data.
// Judging only; the bytes sent are never rewritten.
func yamlFlowLines(body string) string {
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") || json.Valid([]byte(trimmed)) {
		return body
	}
	return strings.NewReplacer("{", "\n", ",", "\n", "}", "\n").
		Replace(body)
}

var (
	xmlCDATARe   = regexp.MustCompile(`(?s)<!\[CDATA\[(.*?)\]\]>`)
	xmlCharRefRe = regexp.MustCompile(`&#(x[0-9a-fA-F]+|\d+);`)
	xmlEntityRe  = regexp.MustCompile(`&(lt|gt|amp|quot|apos);`)
)

// decodeXMLText folds the spellings an XML parser
// resolves before the application reads a value — CDATA
// sections, numeric character references and the five
// predefined entities — for carrier scanning only; the
// body sent is never rewritten (lane E 2026-12-30).
func decodeXMLText(s string) string {
	if !strings.Contains(s, "<![CDATA[") && !strings.Contains(s, "&#") &&
		!strings.Contains(s, "&lt;") && !strings.Contains(s, "&gt;") &&
		!strings.Contains(s, "&amp;") && !strings.Contains(s, "&quot;") &&
		!strings.Contains(s, "&apos;") {
		return s
	}
	s = xmlCDATARe.ReplaceAllString(s, "$1")
	s = xmlCharRefRe.ReplaceAllStringFunc(s, func(m string) string {
		inner := m[2 : len(m)-1]
		n, base := 0, 10
		if strings.HasPrefix(inner, "x") {
			inner, base = inner[1:], 16
		}
		for _, c := range inner {
			n *= base
			switch {
			case c >= '0' && c <= '9':
				n += int(c - '0')
			case c >= 'a' && c <= 'f':
				n += int(c-'a') + 10
			default:
				n += int(c-'A') + 10
			}
			if n > 0x10FFFF {
				return m
			}
		}
		if n == 0 {
			return m
		}
		return string(rune(n))
	})
	return xmlEntityRe.ReplaceAllStringFunc(s, func(m string) string {
		switch m {
		case "&lt;":
			return "<"
		case "&gt;":
			return ">"
		case "&amp;":
			return "&"
		case "&quot;":
			return `"`
		default:
			return "'"
		}
	})
}

var jsonUnicodeEscapeRe = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)

// decodeJSONUnicodeEscapes folds \uXXXX escapes to the
// runes a JSON parser would produce, for tunnel scanning
// only; the body sent is never rewritten.
func decodeJSONUnicodeEscapes(s string) string {
	if !strings.Contains(s, `\u`) {
		return s
	}
	return jsonUnicodeEscapeRe.ReplaceAllStringFunc(s, func(m string) string {
		var n int
		for _, c := range m[2:] {
			n *= 16
			switch {
			case c >= '0' && c <= '9':
				n += int(c - '0')
			case c >= 'a' && c <= 'f':
				n += int(c-'a') + 10
			default:
				n += int(c-'A') + 10
			}
		}
		if n == 0 {
			return "\x00"
		}
		return string(rune(n))
	})
}

// graphQLCarrierUnsafe reports whether a GraphQL
// operation carrier outside the JSON body — URL query,
// path matrix parameters, or a form-encoded body, the
// GraphQL-over-HTTP GET shape — could make a safe verb
// execute a mutation or an unknown persisted operation
// (lane J 2026-12-25: the body gate alone sent
// GET /graphql?query=mutation{...} with no write
// opt-in). Every occurrence is judged; duplicate
// carriers refuse, as servers disagree on first-vs-last
// wins. A single query document is judged by the same
// strict envelope gate as a POST snapshot body,
// variables included.
func graphQLCarrierUnsafe(rawURL, body string) bool {
	if i := strings.IndexByte(rawURL, '#'); i >= 0 {
		rawURL = rawURL[:i]
	}
	var pairs []string
	path := rawURL
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	for _, seg := range strings.Split(path, "/") {
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			pairs = append(pairs, seg[i+1:])
		}
	}
	if i := strings.IndexByte(rawURL, '?'); i >= 0 {
		q := rawURL[i+1:]
		if j := strings.IndexByte(q, '#'); j >= 0 {
			q = q[:j]
		}
		pairs = append(pairs, q)
	}
	pairs = append(pairs, decodedPathPairLists(rawURL)...)
	if trimmed := strings.TrimSpace(body); trimmed != "" &&
		trimmed[0] != '{' && trimmed[0] != '[' {
		pairs = append(pairs, body)
	}
	var docs, opNames, variables []string
	addUnique := func(dst []string, v string) []string {
		for _, have := range dst {
			if have == v {
				return dst
			}
		}
		return append(dst, v)
	}
	for _, list := range pairs {
		for _, expanded := range expandedPairLists(list) {
			for _, pair := range strings.FieldsFunc(expanded, func(r rune) bool {
				return r == '&' || r == ';'
			}) {
				name, value, hasValue := strings.Cut(pair, "=")
				if !hasValue {
					continue
				}
				name = decodePercentLayers(name, true)
				value = decodePercentLayers(value, true)
				// Bracketed spellings (query[]=…) name the
				// same carrier (crawl's seed gate judged
				// them; the shared gate must not judge less).
				// Nested spelling data[query]=mutation{…}
				// names the same carrier (wave3 lane B):
				// judge every segment, not only the base.
				for _, segName := range paramSegments(strings.TrimSpace(name)) {
					switch strings.ToLower(strings.TrimSpace(segName)) {
					case "query":
						docs = addUnique(docs, value)
					case "mutation":
						return true
					case "operationname":
						opNames = addUnique(opNames, value)
					case "variables":
						variables = addUnique(variables, value)
					case "documentid", "document_id", "docid", "doc_id",
						// The same persisted-operation reference
						// carried as its own parameter instead of
						// inside extensions (lane E 2026-12-30):
						// persistedQuery / persisted_query /
						// sha256Hash name an operation whose
						// document never appears here.
						"persistedquery", "persisted_query",
						"persistedqueryhash", "persisted_query_hash",
						"sha256hash", "sha256_hash":
						return true
					case "extensions":
						flat := strings.NewReplacer("_", "", "-", "").
							Replace(strings.ToLower(value))
						if strings.Contains(flat, "persistedquery") ||
							strings.Contains(flat, "sha256hash") {
							return true
						}
					}
				}
			}
		}
	}
	if len(docs) == 0 {
		return false
	}
	if len(docs) > 1 || len(opNames) > 1 || len(variables) > 1 {
		return true
	}
	envelope := map[string]json.RawMessage{}
	doc, err := json.Marshal(docs[0])
	if err != nil {
		return true
	}
	envelope["query"] = doc
	if len(opNames) == 1 {
		name, err := json.Marshal(opNames[0])
		if err != nil {
			return true
		}
		envelope["operationName"] = name
	}
	if len(variables) == 1 {
		if !json.Valid([]byte(variables[0])) {
			return true
		}
		envelope["variables"] = json.RawMessage(variables[0])
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		return true
	}
	return !readbody.IsGraphQLQueryBody(string(raw))
}

func tunnelVerbsIn(pairs string) []string {
	var out []string
	for _, expanded := range expandedPairLists(pairs) {
		for _, pair := range strings.FieldsFunc(expanded, func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			name, value, _ := strings.Cut(pair, "=")
			name = strings.TrimSpace(decodePercentLayers(name, true))
			// Bracketed spellings (_method[], _method[verb],
			// user[_method]) name the same override parameter
			// (wave 9A; nested segment wave3 lane B): judge
			// every segment the name carries.
			bare := false
			isTunnel := false
			for _, seg := range paramSegments(name) {
				// Every override spelling mutation judges as a
				// tunnel (2026-12-29), separators folded; a bare
				// method= counts only naming a known write verb,
				// so ?method=listNotes stays an ordinary read.
				folded := strings.NewReplacer("_", "-", ".", "-").
					Replace(strings.ToLower(strings.TrimSpace(seg)))
				switch folded {
				case "-method", "method-override", "http-method-override",
					"x-http-method-override", "x-method-override",
					"x-http-method", "x-original-http-method",
					"x-original-method", "x-method",
					"x-override-method", "override-method",
					"http-method", "x-forwarded-method":
					isTunnel, bare = true, false
				case "method":
					if !isTunnel {
						isTunnel, bare = true, true
					}
				}
			}
			if !isTunnel {
				continue
			}
			value = decodePercentLayers(value, true)
			if v := strings.ToUpper(strings.TrimSpace(value)); v != "" &&
				(!bare || stateChangingVerb(v)) {
				out = append(out, v)
			}
		}
	}
	return out
}

// Result is one replay: the captured exchange (labelled
// with the replaying identity), who owned the original
// request, and a redacted trace safe for logs/evidence.
type Result struct {
	OwnerLabel    string
	AccessedAs    string
	Exchange      models.Exchange
	Trace         Trace
	TransportErr  string // non-empty when no response was received
	DurationNanos int64
}

// Trace is the redacted, log-safe record of a replay:
// auth values are masked, canary markers appear only as
// hashes.
type Trace struct {
	Method          string
	URL             string
	Status          int
	RequestHeaders  map[string]string // values masked for auth-shaped names
	ResponseHeaders map[string]string
	RequestBody     string // canary markers masked to hashes
	ResponseBody    string
}

// Replay replays recorded (identity A's request) as
// identity B and captures the outcome. It refuses —
// before any traffic — when B is A, the URL is out of
// scope, or the method is state-changing without opt-in.
// AllowsWrites reports whether the engine was opted
// into state-changing replay. Orchestration layers must
// check this before planning any write test.
func (e *Engine) AllowsWrites() bool { return e != nil && e.allowWrites }

// guard fails closed on a nil or zero-value Engine
// (review 2026-12-26): construction bypassing NewEngine
// must be an error at the entry point, never a panic
// mid-replay — and never an unbounded client or missing
// scope quietly substituted.
func (e *Engine) guard() error {
	if e == nil || e.client == nil || e.scope == nil ||
		e.now == nil || e.sleep == nil {
		return errors.New("replay engine is not constructed: use NewEngine")
	}
	return nil
}

// CheckScope reports whether url is inside the engine's
// scope allowlist, without sending any traffic.
// Orchestration layers that plan several legs (action,
// verify read-back, restore) must pre-check every leg
// URL so an out-of-scope later leg is refused before
// the first leg's traffic, not discovered after it.
func (e *Engine) CheckScope(url string) error {
	if err := e.guard(); err != nil {
		return err
	}
	_, err := e.scope.Check(url)
	return err
}

// ReplayFresh replays with cache-defeating conditions: a
// unique cache-buster query parameter and no-cache
// headers, so a shared cache cannot serve identity A's
// representation to identity B. Comparing Replay vs
// ReplayFresh separates cache leaks from missing
// ownership checks (oracle.ClassifyCache).
func (e *Engine) ReplayFresh(ctx context.Context, recorded models.Exchange, as models.Identity) (Result, error) {
	if err := e.guard(); err != nil {
		return Result{}, err
	}
	fresh := recorded
	// The buster belongs in the query the server sees:
	// insert it before any fragment (appended after '#'
	// it would never be sent).
	base, fragment := fresh.URL, ""
	if i := strings.IndexByte(base, '#'); i >= 0 {
		base, fragment = base[:i], base[i:]
	}
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
		if strings.HasSuffix(base, "?") || strings.HasSuffix(base, "&") {
			sep = ""
		}
	}
	buster := fmt.Sprintf("%d-%d", e.now().UnixNano(), e.freshSeq.Add(1))
	if replaced, ok := replaceCacheBuster(base, buster); ok {
		// A stale buster already present would win on
		// first-value servers; replace it in place.
		fresh.URL = replaced + fragment
	} else {
		fresh.URL = base + sep + "b0la_cache_buster=" + buster + fragment
	}
	return e.replay(ctx, fresh, as, map[string]string{
		"Cache-Control": "no-cache, no-store",
		"Pragma":        "no-cache",
	})
}

// replaceCacheBuster rewrites every existing
// b0la_cache_buster parameter in base to the fresh
// buster, in every spelling a server might read first:
// any case, percent-encoded underscores, array form
// (b0la_cache_buster[]=stale) and the bare flag form
// with no value (lane V). A ';'-separated (matrix/query)
// stale buster is replaced like the '&' spelling
// (wave 9A).
func replaceCacheBuster(base, buster string) (string, bool) {
	names := []string{
		"b0la_cache_buster", "b0la%5fcache_buster",
		"b0la_cache%5fbuster", "b0la%5fcache%5fbuster",
	}
	found := false
	for search := 0; search < len(base); {
		lower := strings.ToLower(base[search:])
		i, nameLen := -1, 0
		for _, name := range names {
			if j := strings.Index(lower, name); j >= 0 && (i < 0 || j < i) {
				i, nameLen = j, len(name)
			}
		}
		if i < 0 {
			break
		}
		i += search
		if i == 0 || (base[i-1] != '?' && base[i-1] != '&' && base[i-1] != ';') {
			search = i + nameLen
			continue
		}
		end := i + nameLen
		// Array spelling: b0la_cache_buster[...]...
		if end < len(base) && base[end] == '[' {
			if close := strings.IndexByte(base[end:], ']'); close >= 0 {
				end += close + 1
			}
		}
		if end < len(base) && base[end] == '=' {
			end++
			for end < len(base) && base[end] != '&' && base[end] != ';' {
				end++
			}
		} else if end < len(base) && base[end] != '&' && base[end] != ';' {
			// A longer parameter name that merely starts
			// with the buster name is not a buster.
			search = i + nameLen
			continue
		}
		replacement := "b0la_cache_buster=" + buster
		base = base[:i] + replacement + base[end:]
		found = true
		search = i + len(replacement)
	}
	return base, found
}

// stripFragment drops the URL fragment for the captured
// exchange (review 2026-12-26): the fragment is never
// sent to the server and can carry tokens (OAuth
// implicit flow), and the recorder already drops it from
// every exchange it records — replay kept it verbatim.
func stripFragment(raw string) string {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		return raw[:i]
	}
	return raw
}

func (e *Engine) Replay(ctx context.Context, recorded models.Exchange, as models.Identity) (Result, error) {
	return e.replay(ctx, recorded, as, nil)
}

func (e *Engine) replay(ctx context.Context, recorded models.Exchange, as models.Identity, extraHeaders map[string]string) (Result, error) {
	if err := e.guard(); err != nil {
		return Result{}, err
	}
	if ctx == nil {
		return Result{}, errors.New("replay context is required")
	}
	// Bounded inputs (review 2026-12-26): a foreign
	// recording or identity file must not make the
	// engine scan, scrub and send unbounded material
	// before any guardrail runs. The body bound matches
	// the 8 MiB input caps elsewhere in the tool; the
	// response side is already capped at capture.
	if len(recorded.RequestBody) > 8<<20 {
		return Result{}, errors.New("recorded request body exceeds the replay size cap")
	}
	if len(recorded.RequestHeaders) > 1024 {
		return Result{}, errors.New("recorded request header list exceeds the replay cap")
	}
	if len(recorded.URL) > 16384 {
		return Result{}, errors.New("recorded URL exceeds the replay length cap")
	}
	// Padding must not split one identity into two: a
	// replay as " alice " of alice's own recording
	// proves nothing and is refused like the exact
	// spelling.
	as.Label = normalizeLabel(as.Label)
	recorded.IdentityLabel = normalizeLabel(recorded.IdentityLabel)
	if as.Label == "" {
		return Result{}, errors.New("replaying identity label is required")
	}
	if recorded.IdentityLabel != "" && strings.EqualFold(recorded.IdentityLabel, as.Label) {
		return Result{}, fmt.Errorf("%w: %q", ErrSameIdentity, as.Label)
	}
	if err := validateIdentityMaterial(as); err != nil {
		return Result{}, err
	}
	method := strings.ToUpper(strings.TrimSpace(recorded.Method))
	if method == "" {
		method = http.MethodGet
	}
	if !NonDestructive(method) && (!stateChangingVerb(method) || !e.allowWrites) {
		// Unknown verbs (TRACE, CONNECT, PURGE, custom)
		// stay refused even under the write opt-in: the
		// opt-in covers the four known write verbs only.
		return Result{}, fmt.Errorf("%w: %s (opt in with AllowStateChanging)", ErrMethodNotAllowed, safeVerbEcho(method))
	}
	// A safe outer verb carrying _method=<write>
	// (query or form body) is a write on servers
	// honouring method override; gate it like one.
	// Unknown tunnelled verbs stay refused even under
	// the write opt-in, like unknown outer verbs.
	if v := methodTunnelVerb(recorded.URL, recorded.RequestBody); v != "" && !NonDestructive(v) &&
		(!stateChangingVerb(v) || !e.allowWrites) {
		return Result{}, fmt.Errorf("%w: %s tunnelled via _method (opt in with AllowStateChanging)", ErrMethodNotAllowed, safeVerbEcho(v))
	}
	// Read-body gate at the engine (2026-12-21 reviewer):
	// QUERY/GET/HEAD are non-destructive verbs, but their
	// BODY can carry a GraphQL mutation or a tunnelled
	// write. Without the write opt-in, a read leg may
	// carry only a safe read body (empty, single GraphQL
	// query, or QUERY mutation-free JSON filter) — for
	// every caller, not just matrix/stateverify.
	if !e.allowWrites && NonDestructive(method) &&
		strings.TrimSpace(recorded.RequestBody) != "" &&
		(method == "QUERY" || readbody.IsGraphQLShaped(recorded.RequestBody)) &&
		!readbody.IsSafeReadBody(method, recorded.RequestBody) {
		return Result{}, fmt.Errorf("%w: %s read leg carries a mutation-shaped body (opt in with AllowStateChanging)", ErrMethodNotAllowed, safeVerbEcho(method))
	}
	// The same mutation can ride outside the body:
	// GraphQL-over-HTTP GET puts the document in the
	// URL query (or matrix/form carriers), where the
	// body gate never saw it (lane J 2026-12-25).
	if !e.allowWrites && NonDestructive(method) &&
		graphQLCarrierUnsafe(recorded.URL, recorded.RequestBody) {
		return Result{}, fmt.Errorf("%w: %s read leg carries a mutation-shaped GraphQL carrier (opt in with AllowStateChanging)", ErrMethodNotAllowed, safeVerbEcho(method))
	}
	// A method-override header smuggled in the identity
	// material would turn a safe replay into a write
	// without the opt-in; and even under the opt-in, an
	// override naming an unknown verb (TRACE, PURGE, ...)
	// stays refused, exactly like an unknown outer or
	// tunnelled verb — the opt-in covers the four known
	// write verbs only (wave 2B).
	for name, value := range as.AuthHeaders {
		if !methodOverrideHeader(name) {
			continue
		}
		if !e.allowWrites {
			return Result{}, fmt.Errorf("%w: %s header in identity material (opt in with AllowStateChanging)", ErrMethodNotAllowed, safeMaterialName(name))
		}
		if v := strings.ToUpper(strings.TrimSpace(value)); v != "" &&
			!NonDestructive(v) && !stateChangingVerb(v) {
			return Result{}, fmt.Errorf("%w: %s tunnelled via %s header", ErrMethodNotAllowed, safeVerbEcho(v), safeMaterialName(name))
		}
	}
	// Review 2026-12-27: destructive-action GETs and
	// recorded credential carriers at the engine choke
	// point. A safe verb naming delete/approve/toggle in
	// path or query is a write without the opt-in, and a
	// recorded api_key/token in URL or body replays the
	// owner's credential as the other identity.
	if !e.allowWrites && NonDestructive(method) &&
		destructiveActionShape(recorded.URL) {
		return Result{}, fmt.Errorf("%w: %s read leg names a destructive action (opt in with AllowStateChanging)", ErrMethodNotAllowed, safeVerbEcho(method))
	}
	// The same dispatch parameter in the BODY (lane E
	// 2026-12-30): frameworks that merge body params into
	// the request dispatch action=delete / {"action":
	// "delete"} exactly as the query spelling, so a safe
	// verb carrying it is the same write.
	if !e.allowWrites && NonDestructive(method) &&
		destructiveBodyShape(recorded.RequestBody) {
		return Result{}, fmt.Errorf("%w: %s read leg body names a destructive action (opt in with AllowStateChanging)", ErrMethodNotAllowed, safeVerbEcho(method))
	}
	if recordedCredentialCarrier(recorded.URL, recorded.RequestBody) {
		return Result{}, fmt.Errorf("%w: recorded request carries credential material in URL or body; identities supply auth", ErrMethodNotAllowed)
	}
	if _, err := e.scope.Check(recorded.URL); err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	var body io.Reader
	if recorded.RequestBody != "" {
		body = strings.NewReader(recorded.RequestBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, recorded.URL, body)
	if err != nil {
		return Result{}, err
	}
	// Auth swap: only B's material goes on the wire.
	// Recorded header values are carried only for an
	// allowlist of negotiation/policy names (lane B):
	// the recorder never exports other values, so a
	// hand-built or foreign recording carrying e.g.
	// X-Note: <A's credential> must not ride into B's
	// replay under a name no denylist thought of. The
	// name allowlist alone is not enough (echo review
	// 2026-12-23): Accept: <A's bare credential> is an
	// allowlisted name carrying an opaque value, so the
	// value must also fit that header's own grammar
	// (CarryableHeaderValue). The auth/unsafe denylists
	// still apply on top, a value carrying a canary
	// marker or credential-shaped text is dropped
	// (echoing it back would fake a proof), and a name
	// recorded twice with values is ambiguous, so both
	// spellings are dropped.
	carry := map[string]string{}
	duplicated := map[string]bool{}
	for _, h := range recorded.RequestHeaders {
		name := normalizedHeaderName(strings.TrimSpace(h.Name))
		value := strings.TrimSpace(h.Value)
		if !h.Present || value == "" || !CarryableHeaderValue(h.Name, value) ||
			!boundaryInBody(name, value, recorded.RequestBody) ||
			authShaped(h.Name) || replayUnsafeHeader(h.Name) ||
			!validHeaderName(h.Name) || !validHeaderValue(value) ||
			len(value) > 1024 || MaskCanaries(value) != value ||
			scrubHeaderValueSecrets(value) != value {
			continue
		}
		if _, seen := carry[name]; seen {
			duplicated[name] = true
		}
		carry[name] = value
	}
	for _, name := range sortedKeys(carry) {
		if !duplicated[name] {
			req.Header.Set(name, carry[name])
		}
	}
	for name, value := range as.AuthHeaders {
		req.Header.Set(name, value)
	}
	for _, name := range sortedKeys(extraHeaders) {
		req.Header.Set(name, extraHeaders[name])
	}
	for _, name := range sortedKeys(as.Cookies) {
		req.AddCookie(&http.Cookie{Name: name, Value: as.Cookies[name]})
	}

	scrubber := identityScrubber(as)
	if err := e.throttle(ctx); err != nil {
		return Result{}, err
	}
	start := e.now()
	resp, err := e.client.Do(req)
	dur := e.now().Sub(start).Nanoseconds()
	if dur < 0 {
		dur = 0 // clock stepped backwards mid-replay
	}
	res := Result{
		OwnerLabel:    MaskCanaries(recorded.IdentityLabel),
		AccessedAs:    MaskCanaries(as.Label),
		DurationNanos: dur,
	}
	if err != nil {
		res.TransportErr = scrubErrAs(err, recorded.URL, scrubber)
		res.Exchange = models.Exchange{
			IdentityLabel: as.Label, Method: method, URL: stripFragment(recorded.URL),
			RequestBody: recorded.RequestBody,
		}
		res.Trace = traceOf(req, 0, nil, recorded.RequestBody, "", as, scrubber)
		return res, nil
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		res.TransportErr = scrubErrAs(err, recorded.URL, scrubber)
	} else if len(respBody) > MaxResponseBytes {
		// A silently truncated body could be judged as
		// a complete representation. Report it as a
		// transport error (oracle: inconclusive) and
		// keep only the capped prefix for context.
		respBody = respBody[:MaxResponseBytes]
		res.TransportErr = fmt.Sprintf("response body exceeds %d bytes; refusing to judge a truncated capture", MaxResponseBytes)
	}
	res.Exchange = models.Exchange{
		IdentityLabel:   as.Label,
		Method:          method,
		URL:             stripFragment(recorded.URL),
		Status:          resp.StatusCode,
		RequestBody:     recorded.RequestBody,
		ResponseBody:    string(respBody),
		ResponseHeaders: allowlistedResponseHeaders(resp.Header, scrubber),
	}
	res.Trace = traceOf(req, resp.StatusCode, resp.Header, recorded.RequestBody, string(respBody), as, scrubber)
	return res, nil
}

// throttle enforces the minimum interval between sends.
// Concurrent callers each reserve their own slot, so a
// queue of replays spaces out instead of collapsing
// onto one slot; cancelling ctx abandons the wait
// (an injected Sleep cannot be interrupted, so with one
// the cancellation is honoured when it returns).
func (e *Engine) throttle(ctx context.Context) error {
	if e.minInterval < 0 {
		return ctx.Err()
	}
	e.mu.Lock()
	now := e.now()
	if !e.hasSent {
		e.hasSent = true
		e.lastSent = now
		e.mu.Unlock()
		return ctx.Err()
	}
	wait := e.minInterval - now.Sub(e.lastSent)
	if wait <= 0 {
		e.lastSent = now
		e.reserved = false
		e.mu.Unlock()
		return ctx.Err()
	}
	var slot time.Time
	if e.reserved {
		// Queue behind the previously reserved slot.
		slot = e.lastSent.Add(e.minInterval)
		wait = slot.Sub(now)
	} else {
		if wait > e.minInterval {
			// The clock stepped backwards past lastSent;
			// a full interval is the most spacing owed.
			wait = e.minInterval
		}
		slot = now.Add(wait)
	}
	e.lastSent = slot
	e.reserved = true
	e.mu.Unlock()
	if e.customSleep {
		e.sleep(wait)
		return ctx.Err()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// authShaped reports whether a header name carries auth
// material and must never be carried over from a
// recording or shown unmasked in a trace. Matching is
// by whole name segment (split on '-'/'_') so
// X-Credential, X-Signature and X-Api_Key count while
// ordinary names stay carryable.
// nameWords splits a header/parameter name into words on
// separators, digit runs and camelCase transitions,
// lower-cased, so AuthToken, sessionId, Session2Id and
// cookie2 judge like auth-token / session-id / cookie.
// Cyrillic/Greek lookalikes fold to their Latin twins so
// a homoglyph spelling cannot slip past the word lists.
func nameWords(name string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, string(cur))
			cur = nil
		}
	}
	prevLower := false
	for _, r := range name {
		if folded, ok := confusableFold[r]; ok {
			r = folded
		}
		switch {
		case r >= 'A' && r <= 'Z':
			if prevLower {
				flush()
			}
			cur = append(cur, r-'A'+'a')
			prevLower = false
		case r >= 'a' && r <= 'z':
			cur = append(cur, r)
			prevLower = true
		default:
			flush()
			prevLower = false
		}
	}
	flush()
	return words
}

var confusableFold = map[rune]rune{
	'а': 'a', 'А': 'A', 'е': 'e', 'Е': 'E', 'о': 'o', 'О': 'O',
	'р': 'p', 'Р': 'P', 'с': 'c', 'С': 'C', 'у': 'y', 'х': 'x',
	'Х': 'X', 'і': 'i', 'І': 'I', 'ј': 'j', 'ѕ': 's', 'һ': 'h',
	// Cyrillic/Greek uppercase lookalikes the first map
	// missed (lane E 2026-12-30): Вob read as a different
	// identity from Bob.
	'В': 'B', 'Н': 'H', 'К': 'K', 'М': 'M', 'Т': 'T',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I',
	'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P',
	'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
	'α': 'a', 'ο': 'o', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v',
	'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
}

// accentFold maps precomposed accented Latin letters to
// their base letter, so a label in NFC (alicé) and the
// same label in NFD (alice + combining acute, whose
// mark normalizeLabel drops) fold to one identity
// (lane E 2026-12-30).
var accentFold = func() map[rune]rune {
	m := map[rune]rune{}
	for _, group := range []string{
		"àáâãäåāăąǎȁȃạảấầẩẫậắằẳẵặa",
		"ÀÁÂÃÄÅĀĂĄǍȀȂẠẢẤẦẨẪẬẮẰẲẴẶA",
		"çćĉċčc", "ÇĆĈĊČC",
		"ďđd", "ĎĐD",
		"èéêëēĕėęěȅȇẹẻẽếềểễệe",
		"ÈÉÊËĒĔĖĘĚȄȆẸẺẼẾỀỂỄỆE",
		"ĝğġģg", "ĜĞĠĢG",
		"ĥħh", "ĤĦH",
		"ìíîïĩīĭįıǐȉȋịỉi",
		"ÌÍÎÏĨĪĬĮİǏȈȊỊỈI",
		"ĵj", "ĴJ",
		"ķk", "ĶK",
		"ĺļľŀłl", "ĹĻĽĿŁL",
		"ñńņňn", "ÑŃŅŇN",
		"òóôõöøōŏőǒȍȏọỏốồổỗộớờởỡợo",
		"ÒÓÔÕÖØŌŎŐǑȌȎỌỎỐỒỔỖỘỚỜỞỠỢO",
		"ŕŗřr", "ŔŖŘR",
		"śŝşšșs", "ŚŜŞŠȘS",
		"ţťŧțt", "ŢŤŦȚT",
		"ùúûüũūŭůűųǔȕȗụủứừửữựu",
		"ÙÚÛÜŨŪŬŮŰŲǓȔȖỤỦỨỪỬỮỰU",
		"ýÿŷy", "ÝŶŸY",
		"źżžz", "ŹŻŽZ",
	} {
		runes := []rune(group)
		base := runes[len(runes)-1]
		for _, r := range runes[:len(runes)-1] {
			m[r] = base
		}
	}
	return m
}()

func authShaped(name string) bool {
	if normalizedHeaderName(name) == "x-access" {
		// A custom access credential under a bare name
		// (lane V); "access" alone is not a word above
		// so Access-Control-* headers stay carryable.
		return true
	}
	words := nameWords(name)
	for _, w := range words {
		switch w {
		case "authorization", "cookie", "token", "secret",
			"session", "auth", "credential", "credentials",
			"signature", "password", "passwd", "bearer",
			"jwt", "otp", "apikey", "private", "key",
			"csrf", "xsrf", "pwd", "passphrase", "authenticate",
			"authentication", "authorisation", "oauth", "oidc",
			"openid", "saml", "assertion", "hmac", "sid", "sig",
			"sess", "sessid", "pass", "pin", "digest", "totp", "mfa",
			"code", "passcode", "authcode",
			// Proxy-asserted identity spellings (GCP IAP /
			// Cloudflare Access authenticated-user, Azure
			// EasyAuth client-principal) and DPoP proofs
			// (lane V).
			"authenticated", "principal", "dpop", "identity":
			return true
		}
	}
	return fusedAuthName(strings.Join(words, ""))
}

// fusedAuthName catches fused spellings (CSRFToken,
// APIToken, Secretkey) that word-splitting cannot
// separate; over-stripping a "Tokenize" header is the
// safe direction.
func fusedAuthName(joined string) bool {
	for _, frag := range []string{"apikey", "token", "sessionid",
		"authkey", "secretkey", "privatekey", "sessionkey",
		"accesskey", "authentication", "authorisation",
		"sessid", "oauth", "saml", "authcode", "hmac",
		"passcode", "verificationcode", "resetcode", "magiclink"} {
		if strings.Contains(joined, frag) {
			return true
		}
	}
	return false
}

// sensitiveParam reports whether a query/matrix
// parameter name names credential material.
func sensitiveParam(name string) bool {
	for _, w := range nameWords(name) {
		switch w {
		case "token", "auth", "password", "passwd", "secret",
			"session", "cookie", "credential", "credentials",
			"signature", "sig", "jwt", "bearer", "otp",
			"apikey", "key", "private", "sid", "pwd",
			"csrf", "xsrf", "code", "passphrase", "pin", "authentication",
			"authorisation", "oauth", "oidc", "openid", "saml",
			"assertion", "hmac", "pass", "digest", "totp", "mfa",
			"passcode", "authcode", "refresh", "access",
			"authenticated", "principal", "dpop":
			return true
		}
	}
	joined := strings.Join(nameWords(name), "")
	return fusedAuthName(joined) ||
		strings.Contains(joined, "sessid") ||
		strings.Contains(joined, "clientsecret")
}

// scrubTraceURL makes a recorded URL safe for the trace:
// canary markers hashed, userinfo and the fragment
// dropped, credential-shaped query/matrix values
// redacted. The object reference stays readable.
func scrubTraceURL(raw string) string {
	raw = MaskCanaries(raw)
	u, err := url.Parse(raw)
	if err != nil {
		// An unparseable URL still must not keep its
		// userinfo or credential query (wave 2B).
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			raw = raw[:i]
		}
		raw = scrubURLPathPairs(raw)
		return headerUserinfoRe.ReplaceAllString(raw, "${1}REDACTED@")
	}
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	// Query pairs are scrubbed in their raw spelling
	// (wave 9A): url.Parse puts an encoded-separator pair
	// (token%3dSECRET) wholly in the query key, where
	// redacting the value would leave the secret in the
	// name, and a double-encoded name (tok%2565n=…) is
	// not recognised after one decode. Benign pairs stay
	// verbatim.
	u.RawQuery = scrubURLPairs(u.RawQuery)
	// Path segments carry the same pairs as matrix
	// parameters (;token=…), ampersand parameters
	// stranded in the path (x&token=…) and bare credential
	// segments (token=…/x); all are scrubbed, not only
	// the matrix spelling.
	u.Path = scrubURLPathPairs(u.Path)
	u.RawPath = ""
	if u.Opaque != "" {
		u.Opaque = scrubURLPathPairs(u.Opaque)
	}
	// URL parsing decodes percent-encoded spellings
	// (%2d -> '-'), which can reconstitute a marker the
	// first mask could not see in encoded form; mask the
	// rebuilt string again (wave 2B).
	return MaskCanaries(u.String())
}

// splitURLPair splits a name=value pair at its first
// separator, which may itself be percent-encoded once or
// twice (token%3d…, token%253d…) or a colon
// (token:…). It returns the name, the separator spelling
// and the value.
func splitURLPair(pair string) (name, sep, value string, ok bool) {
	lower := strings.ToLower(pair)
	best, bestSep := -1, ""
	for _, cand := range []string{"=", "%3d", "%253d", ":"} {
		if i := strings.Index(lower, cand); i >= 0 &&
			(best < 0 || i < best || (i == best && len(cand) > len(bestSep))) {
			best, bestSep = i, cand
		}
	}
	if best < 0 {
		return pair, "", "", false
	}
	return pair[:best], pair[best : best+len(bestSep)], pair[best+len(bestSep):], true
}

// sensitiveURLName reports whether a pair name names
// credential material after peeling bounded percent-
// encoding layers off it (tok%2565n is "token" to a
// double-decoding reader).
func sensitiveURLName(name string) bool {
	for i := 0; i < 3; i++ {
		if sensitiveParam(name) {
			return true
		}
		un, err := url.QueryUnescape(name)
		if err != nil || un == name {
			return false
		}
		name = un
	}
	return sensitiveParam(name)
}

// scrubURLPair redacts one pair's value when its name is
// credential-shaped; a benign pair keeps its spelling,
// with any credential pair nested in its value
// (next=/y?token=…, next=%2Fy%3Ftoken%3D…) redacted.
func scrubURLPair(pair string) string {
	name, sep, value, ok := splitURLPair(pair)
	if !ok {
		return pair
	}
	if sensitiveURLName(name) {
		return name + sep + "REDACTED"
	}
	// Mask per pair value (review 2026-12-26): a
	// percent-encoded marker as a query value
	// (next=b0la%2dcanary%2d…) survived the whole-URL
	// mask, which only caught the path occurrence
	// after URL parsing decoded it.
	return MaskCanaries(name) + sep + MaskCanaries(scrubNestedURLValue(value))
}

// scrubNestedURLValue redacts credential pairs nested
// inside a benign pair's value, peeling bounded percent-
// encoding layers to see them. A value with no nested
// credential pair is returned verbatim.
func scrubNestedURLValue(value string) string {
	layer := value
	for i := 0; i < 3; i++ {
		if scrubbed, changed := scrubNestedLayer(layer); changed {
			return scrubbed
		}
		un, err := url.QueryUnescape(layer)
		if err != nil || un == layer {
			return value
		}
		layer = un
	}
	return value
}

func scrubNestedLayer(layer string) (string, bool) {
	parts := splitKeeping(layer, "&;?#")
	changed := false
	for i, part := range parts {
		if i%2 == 1 {
			continue // separator
		}
		if scrubbed := scrubURLPairShallow(part); scrubbed != part {
			parts[i] = scrubbed
			changed = true
		}
	}
	return strings.Join(parts, ""), changed
}

// scrubURLPairShallow is scrubURLPair without the nested
// recursion, for one layer of a nested value.
func scrubURLPairShallow(pair string) string {
	name, sep, _, ok := splitURLPair(pair)
	if !ok || !sensitiveURLName(name) {
		return pair
	}
	return name + sep + "REDACTED"
}

// splitKeeping splits s on any byte in seps, keeping the
// separators as their own elements (odd indices).
func splitKeeping(s, seps string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(seps, s[i]) >= 0 {
			parts = append(parts, s[start:i], s[i:i+1])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// scrubURLPairs scrubs every &- or ;-separated pair in a
// raw query string, preserving separators and benign
// pair spellings.
func scrubURLPairs(rawQuery string) string {
	parts := splitKeeping(rawQuery, "&;")
	for i, part := range parts {
		if i%2 == 0 {
			parts[i] = scrubURLPair(part)
		}
	}
	return strings.Join(parts, "")
}

// scrubURLPathPairs scrubs credential pairs carried in
// path segments: matrix (;token=…), ampersand
// (x&token=…) and bare (token=…/x) spellings.
func scrubURLPathPairs(path string) string {
	segs := strings.Split(path, "/")
	for i, seg := range segs {
		parts := splitKeeping(seg, ";&")
		for j, part := range parts {
			if j%2 == 0 {
				parts[j] = scrubURLPair(part)
			}
		}
		segs[i] = strings.Join(parts, "")
	}
	return strings.Join(segs, "/")
}

var errURLRe = regexp.MustCompile(`(?i)https?://[^\s"']+`)

// identitySecrets collects the literal credential
// values B sent, so an echo of one — bare, under a
// benign name, in a redirect target, an ETag or a body
// field — can be scrubbed from the trace by value, not
// only by name/shape (lane B). Derived forms count: the
// token after a scheme word, each cookie-pair value in
// a Cookie header, and the password half of a Basic
// credential. Echo review 2026-12-23 widened the
// derivation to the parts an app actually echoes bare:
// a short (4-5 char) Bearer token the old field minimum
// skipped, a Basic password under any scheme spelling
// (lowercase, tab-separated, or the bare blob), a quoted
// cookie value, a JWT segment, a Digest response/nonce
// parameter, and the secret half of a colon- or
// equals-joined API key. Short values are skipped:
// redacting a 3-letter word everywhere would mangle the
// trace for no secrecy gain, and bare scheme words
// (Bearer, Basic, ...) are never secrets on their own.
func identitySecrets(as models.Identity) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string, min int) {
		if len(v) < min || seen[v] {
			return
		}
		switch strings.ToLower(v) {
		case "bearer", "basic", "digest", "negotiate", "ntlm":
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	// addDerived extracts the echoable parts of one
	// credential value: scheme-stripped fields, joined
	// halves, dotted (JWT) segments, name=value
	// parameter values, and a base64 blob's plaintext.
	addDerived := func(value string) {
		for _, field := range strings.Fields(value) {
			field = strings.Trim(field, `",;`)
			// A joined field (id:secret, name=value,
			// a dotted JWT) is covered by its parts
			// below: an echo of the whole contains
			// the part, so only the part is kept.
			joined := strings.ContainsAny(field, "=:") &&
				!strings.Contains(field, "://")
			if !joined {
				for _, seg := range strings.Split(field, ".") {
					if len(strings.Trim(seg, `"' ,;`)) >= 8 &&
						strings.Contains(field, ".") {
						joined = true
					}
				}
			}
			if !joined {
				add(field, 4)
			}
			if !strings.Contains(field, "://") {
				if _, half, ok := strings.Cut(field, ":"); ok {
					add(strings.Trim(half, `",;`), 4)
				}
			}
			// Dotted segments of one field (a JWT's
			// header/payload/signature), never of a
			// whole multi-field value.
			for _, seg := range strings.Split(field, ".") {
				add(strings.Trim(seg, `"' ,;`), 8)
			}
			if decoded, ok := decodeBase64Blob(field); ok {
				if _, pass, ok := strings.Cut(decoded, ":"); ok {
					add(pass, 4)
				} else {
					add(decoded, 8)
				}
			}
		}
		for _, pair := range strings.FieldsFunc(value, func(r rune) bool {
			return r == ',' || r == ';'
		}) {
			if _, v, ok := strings.Cut(strings.TrimSpace(pair), "="); ok {
				add(strings.Trim(strings.TrimSpace(v), `"'`), 4)
			}
		}
	}
	for name, value := range as.AuthHeaders {
		if len(strings.Fields(value)) == 1 {
			add(value, 4)
		}
		addDerived(value)
		if n := normalizedHeaderName(name); n == "cookie" || n == "cookie2" {
			for _, pair := range strings.Split(value, ";") {
				if _, v, ok := strings.Cut(strings.TrimSpace(pair), "="); ok {
					add(strings.Trim(strings.TrimSpace(v), `"'`), 4)
				}
			}
		}
	}
	for _, value := range as.Cookies {
		add(value, 4)
		add(strings.Trim(value, `"'`), 4)
		addDerived(value)
	}
	// Longest first, so a full "Bearer …" value is
	// replaced before its token part.
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	// Bounded derivation (wave3 lane B): field-splitting
	// 128 maximal header values derived thousands of
	// secrets, and the scrubber scans the whole trace
	// body once per secret — a crafted identity file
	// turned one replay's trace into minutes of CPU.
	// The longest 512 (whole values and token parts
	// first) keep every realistic credential covered.
	if len(out) > 512 {
		out = out[:512]
	}
	return out
}

// decodeBase64Blob decodes a field that is a base64 or
// base64url blob (padded or not) to printable text, so
// the plaintext half of a Basic credential — or any
// encoded credential an app decodes and echoes — is a
// known secret. Non-printable decodings are rejected:
// a random identifier that happens to decode is not a
// credential spelling.
func decodeBase64Blob(field string) (string, bool) {
	if len(field) < 8 {
		return "", false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.URLEncoding,
		base64.RawStdEncoding, base64.RawURLEncoding,
	} {
		raw, err := enc.DecodeString(field)
		if err != nil || !utf8.Valid(raw) {
			continue
		}
		printable := true
		for _, r := range string(raw) {
			if r < 0x20 || r == 0x7f {
				printable = false
				break
			}
		}
		if printable {
			return string(raw), true
		}
	}
	return "", false
}

// secretScrubber is the compiled form of one identity's
// secrets: patterns are built once per replay, not once
// per header/body scrubbed.
type secretScrubber struct {
	entries []secretEntry
}

type secretEntry struct {
	secret   string
	lower    string
	hexLower string
	hexUpper string
	b64      []string
}

func newSecretScrubber(secrets []string) *secretScrubber {
	sc := &secretScrubber{}
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		entry := secretEntry{secret: secret, lower: strings.ToLower(secret)}
		if len(secret) >= 8 {
			entry.hexLower = hex.EncodeToString([]byte(secret))
			entry.hexUpper = strings.ToUpper(entry.hexLower)
			seen := map[string]bool{}
			for _, enc := range []*base64.Encoding{
				base64.StdEncoding, base64.URLEncoding,
				base64.RawStdEncoding, base64.RawURLEncoding,
			} {
				spelling := enc.EncodeToString([]byte(secret))
				if seen[spelling] {
					continue
				}
				seen[spelling] = true
				entry.b64 = append(entry.b64, spelling)
			}
		}
		// Echo/whitespace-tolerant patterns compile
		// lazily in scrub, only when a cheap precheck
		// says the spelling can be present: compiling
		// hundreds of them per replay was itself the
		// bottleneck (wave3 lane B).
		sc.entries = append(sc.entries, entry)
	}
	return sc
}

func identityScrubber(as models.Identity) *secretScrubber {
	return newSecretScrubber(identitySecrets(as))
}

// scrubHints are per-string prechecks computed once
// per scrub call, so each secret's expensive patterns
// run only when a spelling can actually be present
// (wave3 lane B: 512 derived secrets over a 1 MiB body
// took over a minute of regex scans for secrets that
// were never there). Replacements only remove text, so
// a spelling absent from the original cannot appear
// later except joined across a redaction boundary.
type scrubHints struct {
	lower   string // case-folded original
	compact string // whitespace-stripped original
	ascii   bool
}

func (sc *secretScrubber) scrub(s string) string {
	hints := scrubHints{
		lower: strings.ToLower(s),
		ascii: isASCII(s),
	}
	if strings.ContainsAny(s, " \t\r\n") {
		hints.compact = strings.Map(func(r rune) rune {
			if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
				return -1
			}
			return r
		}, s)
	}
	s = sc.scrubEncodedContainersOnce(s)
	for _, entry := range sc.entries {
		s = entry.scrub(s, hints)
	}
	return s
}

// scrubEncodedContainersOnce redacts base64/hex blobs
// whose decoding carries any of the scrubber's secrets,
// computing candidate tokens and their decodings once
// per scrub call. Per-secret container scans over a
// megabyte body were the scrubber's whole cost at
// hundreds of derived secrets (wave3 lane B).
func (sc *secretScrubber) scrubEncodedContainersOnce(s string) string {
	if len(sc.entries) == 0 || len(s) < 16 {
		return s
	}
	secrets := make([]string, 0, len(sc.entries))
	for _, e := range sc.entries {
		if len(e.secret) >= 8 {
			secrets = append(secrets, e.secret)
		}
	}
	if len(secrets) == 0 {
		return s
	}
	carries := func(raw []byte) bool {
		text := string(raw)
		for _, secret := range secrets {
			if strings.Contains(text, secret) {
				return true
			}
		}
		return false
	}
	seen := map[string]bool{}
	for _, tok := range base64CandidateRe.FindAllString(s, -1) {
		if seen[tok] {
			continue
		}
		seen[tok] = true
		trimmed := strings.TrimRight(tok, "=")
		normalised := strings.NewReplacer("-", "+", "_", "/").Replace(trimmed)
		if pad := len(normalised) % 4; pad != 0 {
			normalised += strings.Repeat("=", 4-pad)
		}
		if raw, err := base64.StdEncoding.DecodeString(normalised); err == nil && carries(raw) {
			s = strings.ReplaceAll(s, tok, "REDACTED")
		}
	}
	for _, tok := range hexCandidateRe.FindAllString(s, -1) {
		if seen[tok] {
			continue
		}
		seen[tok] = true
		for _, cand := range []string{tok, tok[:len(tok)-1]} {
			if len(cand)%2 != 0 {
				continue
			}
			if raw, err := hex.DecodeString(cand); err == nil && carries(raw) {
				s = strings.ReplaceAll(s, tok, "REDACTED")
				break
			}
		}
	}
	return s
}

func (entry secretEntry) scrub(s string, hints scrubHints) string {
	if len(entry.secret) >= 8 {
		// An encoded spelling is never shorter than
		// the secret, so a shorter string (a header
		// name, a short value) cannot carry one.
		if len(s) >= len(entry.hexLower) {
			s = strings.ReplaceAll(s, entry.hexLower, "REDACTED")
			s = strings.ReplaceAll(s, entry.hexUpper, "REDACTED")
		}
		for _, spelling := range entry.b64 {
			if len(s) >= len(spelling) {
				s = strings.ReplaceAll(s, spelling, "REDACTED")
			}
			// MIME/PEM wrapping (and spaced copies)
			// break the spelling with whitespace a
			// plain replace cannot see; the compact
			// precheck keeps the tolerant pattern off
			// bodies that cannot carry it.
			if hints.compact != "" && strings.Contains(hints.compact, spelling) {
				if re, err := regexp.Compile(
					whitespaceTolerantPattern(spelling)); err == nil {
					s = re.ReplaceAllString(s, "REDACTED")
				}
			}
		}
	}
	if len(entry.secret) > 512 || !utf8.ValidString(entry.secret) {
		return strings.ReplaceAll(s, entry.secret, "REDACTED")
	}
	// Echo precheck: a literal/case-folded echo needs
	// the secret's opening run in the folded body; an
	// encoded echo needs an encoding marker for its
	// first byte/rune. Neither present, no echo.
	prefix := entry.lower
	if len(prefix) > 8 {
		prefix = prefix[:8]
	}
	if !strings.Contains(hints.lower, prefix) && !echoMarkerPresent(hints, entry.secret) {
		return strings.ReplaceAll(s, entry.secret, "REDACTED")
	}
	echo, err := secretEchoPattern(entry.secret)
	if err != nil {
		return strings.ReplaceAll(s, entry.secret, "REDACTED")
	}
	return echo.ReplaceAllString(s, "REDACTED")
}

// echoMarkerPresent reports whether the body carries
// any encoded spelling marker for the secret's first
// rune: percent, quoted-printable, hex/unicode escape,
// HTML entity, fullwidth or homoglyph form.
func echoMarkerPresent(hints scrubHints, secret string) bool {
	r, _ := utf8.DecodeRuneInString(secret)
	if r == utf8.RuneError {
		return true
	}
	markers := []string{
		fmt.Sprintf("%%%02x", byte(r)),
		fmt.Sprintf("=%02x", byte(r)),
		fmt.Sprintf("\\x%02x", byte(r)),
		fmt.Sprintf("&#%d;", r),
		fmt.Sprintf("&#x%x;", r),
	}
	if r <= 0xffff {
		markers = append(markers, fmt.Sprintf("\\u%04x", r))
	}
	for _, m := range markers {
		if strings.Contains(hints.lower, m) {
			return true
		}
	}
	if !hints.ascii {
		// Fullwidth/homoglyph/zero-width spellings need
		// non-ASCII bytes; their presence keeps the
		// echo pattern in play.
		return true
	}
	return false
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// whitespaceTolerantPattern matches spelling with
// optional whitespace between every character.
func whitespaceTolerantPattern(spelling string) string {
	parts := make([]string, 0, len(spelling))
	for i := 0; i < len(spelling); i++ {
		parts = append(parts, regexp.QuoteMeta(spelling[i:i+1]))
	}
	return strings.Join(parts, `\s*`)
}

var (
	base64CandidateRe = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)
	hexCandidateRe    = regexp.MustCompile(`[0-9a-fA-F]{16,}`)
)

// secretEchoPattern builds a pattern matching the secret
// with each rune spelled literally (any case, fullwidth
// or homoglyph twin, optional zero-width joiners between
// runes) or encoded: percent (single or double),
// quoted-printable, \x or \u escape, JSON simple escape,
// or HTML named/numeric entity. Encoded alternatives
// come first so "&amp;" is consumed whole rather than
// as a literal '&' plus prose.
func secretEchoPattern(secret string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("(?i)")
	first := true
	for _, r := range secret {
		if !first {
			b.WriteString(`(?:\x{200b}|\x{200c}|\x{200d}|\x{feff})?`)
		}
		first = false
		var alts []string
		switch r {
		case '&':
			alts = append(alts, `&amp;`)
		case '<':
			alts = append(alts, `&lt;`)
		case '>':
			alts = append(alts, `&gt;`)
		case '"':
			alts = append(alts, `&quot;`, `\"`)
		case '\'':
			alts = append(alts, `&apos;`)
		case '\\':
			alts = append(alts, `\\`)
		case '/':
			alts = append(alts, `\/`)
		case '\b':
			alts = append(alts, `\b`)
		case '\f':
			alts = append(alts, `\f`)
		case '\n':
			alts = append(alts, `\n`)
		case '\r':
			alts = append(alts, `\r`)
		case '\t':
			alts = append(alts, `\t`)
		case ' ':
			alts = append(alts, `\+`)
		}
		alts = append(alts,
			fmt.Sprintf(`&#0*%d;`, r),
			fmt.Sprintf(`&#x0*%x;`, r))
		if r <= 0xffff {
			alts = append(alts, fmt.Sprintf(`\\u%04x`, r))
		} else {
			hi, lo := 0xd800+(r-0x10000)>>10, 0xdc00+(r-0x10000)&0x3ff
			alts = append(alts,
				fmt.Sprintf(`\\u%04x\\u%04x`, hi, lo),
				fmt.Sprintf(`\\U%08x`, r))
		}
		var pct, dbl, qp, hexEsc strings.Builder
		for _, by := range []byte(string(r)) {
			fmt.Fprintf(&pct, "%%%02x", by)
			fmt.Fprintf(&dbl, "%%25%02x", by)
			fmt.Fprintf(&qp, "=%02x", by)
			fmt.Fprintf(&hexEsc, `\\x%02x`, by)
		}
		alts = append(alts, pct.String(), dbl.String(),
			qp.String(), hexEsc.String())
		if r >= 0x21 && r <= 0x7e {
			alts = append(alts, regexp.QuoteMeta(string(r+0xfee0)))
		}
		for glyph, folded := range confusableFold {
			if folded == r || (r >= 'a' && r <= 'z' && folded == r-'a'+'A') ||
				(r >= 'A' && r <= 'Z' && folded == r-'A'+'a') {
				alts = append(alts, regexp.QuoteMeta(string(glyph)))
			}
		}
		alts = append(alts, regexp.QuoteMeta(string(r)))
		b.WriteString("(?:")
		b.WriteString(strings.Join(alts, "|"))
		b.WriteString(")")
	}
	return regexp.Compile(b.String())
}

// sanitizeTraceHeaderText makes a header name/value
// safe to print in a log line: control bytes (CRLF
// above all, from a hostile or custom transport) and
// invalid UTF-8 cannot inject fake log/header lines.
func sanitizeTraceHeaderText(s string) string {
	s = strings.ToValidUTF8(s, "�")
	return strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\t') || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// scrubErr renders a transport error without the raw
// recorded URL (which may carry credential query values).
func scrubErr(err error, recordedURL string) string {
	return scrubErrAs(err, recordedURL, &secretScrubber{})
}

func scrubErrAs(err error, recordedURL string, scrubber *secretScrubber) string {
	msg := strings.ReplaceAll(err.Error(), recordedURL, scrubTraceURL(recordedURL))
	if i := strings.IndexByte(recordedURL, '#'); i >= 0 {
		// The transport error carries the URL without
		// its fragment, so the exact-match replace
		// above can miss.
		msg = strings.ReplaceAll(msg, recordedURL[:i], scrubTraceURL(recordedURL))
	}
	// The transport also normalises the URL it echoes
	// (scheme/host case, percent-encoding), so scrub every
	// URL-shaped substring on its own terms, then any
	// credential pair left standing (wave 2B).
	msg = errURLRe.ReplaceAllStringFunc(msg, scrubTraceURL)
	return scrubber.scrub(
		maskBodySecrets(scrubHeaderValueSecrets(MaskCanaries(msg))))
}

// allowlistedResponseHeaders captures only the response
// headers the oracle needs (ETag for state snapshots,
// content type / last-modified for context). Everything
// else — above all Set-Cookie — stays presence-only in
// the trace and never enters the exchange.
func allowlistedResponseHeaders(h http.Header, scrubber *secretScrubber) []models.HeaderRecord {
	var out []models.HeaderRecord
	for _, name := range []string{"ETag", "Last-Modified", "Content-Type"} {
		v := h.Get(name)
		if v == "" || len(v) > 1024 || !validHeaderValue(v) {
			// An over-long or control-carrying value is
			// not a policy/version string; presence in
			// the trace is enough (lane B).
			continue
		}
		// An allowlisted name does not make its value
		// safe: an ETag/Content-Type echoing B's
		// credential or the canary marker is scrubbed
		// before it enters the exchange. Equality
		// comparisons (ETag snapshots) still hold,
		// as the same echo scrubs identically.
		v = scrubber.scrub(scrubHeaderValueSecrets(MaskCanaries(v)))
		out = append(out, models.HeaderRecord{Name: name, Present: true, Value: v})
	}
	return out
}

// replayUnsafeHeader names recorded headers that must
// never be replayed verbatim: an idempotency key or
// request ID from the owner's recording would make the
// server treat B's replay as a duplicate of A's
// request (cached response, no state change) and hide
// a real write BOLA.
// identityAssertionHeader names headers a trusting
// proxy uses to assert who the caller is. The owner's
// recorded values must never ride into B's replay (the
// server would attribute it to A), and the values must
// not show in a trace.
// normalizedHeaderName folds the separator spellings
// servers treat as one header: CGI-style environments
// turn X.Forwarded.User and X_Forwarded_User into the
// same HTTP_X_FORWARDED_USER as X-Forwarded-User, so
// every name judgement below sees the hyphen form
// (wave 14A).
func normalizedHeaderName(name string) string {
	return strings.NewReplacer("_", "-", ".", "-").
		Replace(strings.ToLower(name))
}

func identityAssertionHeader(name string) bool {
	switch normalizedHeaderName(name) {
	case "x-forwarded-user", "x-remote-user", "remote-user",
		"x-user", "x-user-id", "x-user-email",
		"x-authenticated-user", "x-original-user",
		"x-forwarded-email", "x-forwarded-preferred-username",
		"x-forwarded-groups", "x-forwarded-roles",
		"x-remote-groups", "x-remote-email", "remote-groups",
		"remote-email", "x-groups", "x-roles",
		"x-tenant-id", "x-account-id", "x-org-id",
		"x-organization-id", "x-auth-request-user",
		"x-auth-request-email", "x-auth-request-groups",
		// Singular/bare tenancy and actor spellings
		// scope the server to A's tenant/role exactly
		// as the X-…-Id forms do (wave 14A).
		"x-role", "role", "x-group", "group",
		"tenant-id", "x-tenant", "tenant",
		"customer-id", "x-customer-id", "account-id",
		"org-id", "organization-id",
		"workspace-id", "x-workspace-id",
		"company-id", "x-company-id",
		"project-id", "x-project-id",
		"user-id", "actor-id", "x-actor-id", "x-actor",
		"principal-id", "x-principal", "principal",
		"username", "x-username", "x-login", "x-email",
		"x-admin", "is-admin", "x-is-admin",
		"permissions", "x-permissions", "x-scope", "x-scopes",
		// Real auth-proxy spellings (lane V): Authelia
		// Remote-Name, oauth2-proxy preferred-username,
		// authenticated-user id/email variants.
		"remote-name", "x-remote-name",
		"x-auth-request-preferred-username",
		"x-authenticated-user-id", "x-authenticated-user-email",
		"x-goog-authenticated-user-email",
		"x-goog-authenticated-user-id",
		"cf-access-authenticated-user-email",
		"x-ms-client-principal", "x-ms-client-principal-id",
		"x-ms-client-principal-name":
		return true
	}
	return false
}

// methodOverrideHeader names headers that turn a safe
// outer verb into a write on servers honouring them.
func methodOverrideHeader(name string) bool {
	switch normalizedHeaderName(name) {
	case "x-http-method-override", "x-method-override",
		"x-original-method", "x-http-method", "x-method",
		// Bare spellings are the same tunnel on
		// frameworks/proxies that read them (review
		// 2026-12-26).
		"method-override", "http-method-override",
		"x-override-method", "override-method",
		// mutation's carrier list (2026-12-29).
		"x-original-http-method",
		"-method",
		// Bare/legacy spellings the methodoverride
		// inventory already judges (lane D 2027-01-01).
		"http-method", "x-forwarded-method":
		return true
	}
	return false
}

// carryableHeader is the allowlist of recorded request
// headers whose values may ride into another identity's
// replay: content negotiation, content description and
// API-version selection. Everything else recorded —
// custom headers included — stays behind, because a
// value under an unclassified name may be the owner's
// credential (lane B). Origin/Referer are deliberately
// absent: they attribute the replay to A's browsing
// context. Operator headers that must be sent belong in
// the replaying identity's material, where they are
// validated as such.
func carryableHeader(normalizedName string) bool {
	switch normalizedName {
	case "accept", "accept-language", "accept-charset",
		"content-type", "content-language",
		"access-control-request-headers",
		"access-control-request-method",
		"api-version", "accept-version",
		"x-api-version", "x-version", "x-client-version":
		return true
	}
	return false
}

// CarryableHeader reports whether a recorded/operator
// request header value will be carried into a replay,
// so callers offering a --header flag can refuse a name
// loudly instead of silently dropping it.
func CarryableHeader(name string) bool {
	return carryableHeader(normalizedHeaderName(strings.TrimSpace(name))) &&
		!authShaped(name) && !replayUnsafeHeader(name)
}

// CarryableHeaderValue reports whether a recorded or
// operator-supplied value may ride into a replay under
// name: the name must be on the carry allowlist and the
// value must fit that header's own grammar (echo review
// 2026-12-23). The name allowlist alone let a bare
// credential ride as e.g. Accept: <A's token> or
// X-Api-Version: <A's token>, and a parameter
// (Content-Type: application/json; profile="<token>")
// smuggled one under a well-formed media type; an echo
// of either would fake a proof. A value outside the
// grammar is dropped (recorded) or refused loudly
// (operator --header), never carried. Residual: a
// credential disguised as a grammatically valid vendor
// media subtype or language tag is indistinguishable
// from the real thing and still carries — the canary
// and credential-shape checks still apply on top.
func CarryableHeaderValue(name, value string) bool {
	if !CarryableHeader(name) {
		return false
	}
	v := strings.TrimSpace(value)
	if v == "" || len(v) > 1024 || !validHeaderValue(v) {
		return false
	}
	switch normalizedHeaderName(strings.TrimSpace(name)) {
	case "accept":
		return validMediaList(v, true)
	case "content-type":
		return validMediaList(v, false)
	case "accept-language":
		return validLanguageList(v, true)
	case "content-language":
		return validLanguageList(v, false)
	case "accept-charset":
		return validCharsetList(v)
	case "access-control-request-method":
		return validMethodToken(v)
	case "access-control-request-headers":
		return validHeaderNameList(v)
	default: // api-version / accept-version / x-*-version
		return validVersionValue(v)
	}
}

// validMediaList validates an Accept (comma list, q
// weights allowed) or Content-Type (single media type)
// value: type/subtype plus allowlisted parameters only.
func validMediaList(v string, list bool) bool {
	items := strings.Split(v, ",")
	if !list && len(items) != 1 {
		return false
	}
	if len(items) > 32 {
		return false
	}
	for _, item := range items {
		if !validMediaType(strings.TrimSpace(item), list) {
			return false
		}
	}
	return true
}

func validMediaType(item string, accept bool) bool {
	parts := strings.Split(item, ";")
	media := strings.TrimSpace(parts[0])
	typ, subtype, ok := strings.Cut(media, "/")
	if !ok || strings.Contains(subtype, "/") ||
		!validMediaToken(subtype, 64) ||
		(typ == "*" && subtype != "*") {
		return false
	}
	// Registered top-level types only: a credential
	// spelled as the type (alice-credential/json) is
	// not a media type.
	switch strings.ToLower(typ) {
	case "*", "application", "audio", "example", "font",
		"image", "message", "model", "multipart", "text",
		"video":
	default:
		return false
	}
	seen := map[string]bool{}
	for _, param := range parts[1:] {
		name, value, ok := strings.Cut(strings.TrimSpace(param), "=")
		name = strings.ToLower(strings.TrimSpace(name))
		value = strings.TrimSpace(value)
		if !ok || seen[name] {
			return false
		}
		seen[name] = true
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
		}
		switch name {
		case "q":
			if !accept || !validQValue(value) {
				return false
			}
		case "charset":
			if !validCharsetName(value) {
				return false
			}
		case "boundary":
			// The boundary is part of the recorded
			// body being replayed anyway; it must
			// still be a boundary, not prose.
			if accept || !validBoundary(value) {
				return false
			}
		case "level", "format":
			if !validMediaToken(value, 16) {
				return false
			}
		case "version":
			if !validVersionValue(value) && !validMediaToken(value, 16) {
				return false
			}
		case "type":
			if accept || !validMediaType(value, false) ||
				strings.Contains(value, ";") {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// validMediaToken reports whether s is an RFC 9110 token
// (or the "*" wildcard) within the length cap.
func validMediaToken(s string, max int) bool {
	return s != "" && len(s) <= max && validHeaderName(s)
}

// boundaryInBody reports whether a Content-Type
// boundary parameter actually delimits the recorded
// body. A boundary that appears nowhere in the body is
// an arbitrary string riding an allowlisted name — the
// smuggle channel the value grammar cannot close on
// shape alone (echo review 2026-12-23).
func boundaryInBody(normalizedName, value, body string) bool {
	if normalizedName != "content-type" {
		return true
	}
	for _, param := range strings.Split(value, ";")[1:] {
		name, v, ok := strings.Cut(strings.TrimSpace(param), "=")
		if ok && strings.EqualFold(strings.TrimSpace(name), "boundary") {
			v = strings.Trim(strings.TrimSpace(v), `"`)
			return v != "" && strings.Contains(body, v)
		}
	}
	return true
}

func validBoundary(v string) bool {
	if v == "" || len(v) > 70 || strings.HasSuffix(v, " ") {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		ok := ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
			('0' <= c && c <= '9') ||
			strings.IndexByte("'()+_,-./:=? ", c) >= 0
		if !ok {
			return false
		}
	}
	return true
}

// validQValue reports whether v is an RFC 9110 qvalue.
func validQValue(v string) bool {
	if v == "0" || v == "1" {
		return true
	}
	if len(v) < 3 || len(v) > 5 || v[1] != '.' ||
		(v[0] != '0' && v[0] != '1') {
		return false
	}
	for i := 2; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' || (v[0] == '1' && v[i] != '0') {
			return false
		}
	}
	return true
}

// validLanguageList validates language ranges
// (en, en-US, zh-Hant-TW, *) with optional q weights.
// A bare credential's subtags are too long or too many
// to pass as a tag.
func validLanguageList(v string, weights bool) bool {
	items := strings.Split(v, ",")
	if len(items) > 32 {
		return false
	}
	for _, item := range items {
		parts := strings.Split(strings.TrimSpace(item), ";")
		if len(parts) > 2 || !validLanguageTag(strings.TrimSpace(parts[0])) {
			return false
		}
		if len(parts) == 2 {
			name, value, ok := strings.Cut(strings.TrimSpace(parts[1]), "=")
			if !weights || !ok ||
				!strings.EqualFold(strings.TrimSpace(name), "q") ||
				!validQValue(strings.TrimSpace(value)) {
				return false
			}
		}
	}
	return true
}

func validLanguageTag(tag string) bool {
	if tag == "*" {
		return true
	}
	if tag == "" || len(tag) > 35 {
		return false
	}
	subtags := strings.Split(tag, "-")
	if len(subtags) > 8 {
		return false
	}
	// A primary language subtag is 2-3 letters (i/x
	// for grandfathered/private use); a longer first
	// segment is a word, not a language.
	if first := subtags[0]; len(first) > 3 ||
		(len(first) == 1 && !strings.EqualFold(first, "i") &&
			!strings.EqualFold(first, "x")) {
		return false
	}
	for i, sub := range subtags {
		if sub == "" || len(sub) > 8 {
			return false
		}
		for j := 0; j < len(sub); j++ {
			c := sub[j]
			alpha := ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
			digit := '0' <= c && c <= '9'
			if !alpha && (i == 0 || !digit) {
				return false
			}
		}
	}
	return true
}

func validCharsetList(v string) bool {
	items := strings.Split(v, ",")
	if len(items) > 32 {
		return false
	}
	for _, item := range items {
		parts := strings.Split(strings.TrimSpace(item), ";")
		if len(parts) > 2 || !validCharsetName(strings.TrimSpace(parts[0])) {
			return false
		}
		if len(parts) == 2 {
			name, value, ok := strings.Cut(strings.TrimSpace(parts[1]), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(name), "q") ||
				!validQValue(strings.TrimSpace(value)) {
				return false
			}
		}
	}
	return true
}

// validCharsetName accepts registered charset names
// only: a bare credential is a valid token, so token
// shape alone cannot keep it out of Accept-Charset.
func validCharsetName(v string) bool {
	if v == "*" {
		return true
	}
	lower := strings.ToLower(v)
	switch lower {
	case "utf-8", "utf8", "us-ascii", "ascii", "shift_jis",
		"shift-jis", "sjis", "euc-jp", "euc-kr", "gb2312",
		"gbk", "gb18030", "big5", "big5-hkscs", "koi8-r",
		"koi8-u", "macintosh", "ibm866", "tis-620",
		"iso-2022-jp", "iso-2022-kr", "hz-gb-2312":
		return true
	}
	for _, prefix := range []string{"iso-8859-", "windows-", "utf-"} {
		if rest, ok := strings.CutPrefix(lower, prefix); ok {
			rest = strings.TrimSuffix(strings.TrimSuffix(rest, "le"), "be")
			if rest == "" || len(rest) > 4 {
				return false
			}
			for i := 0; i < len(rest); i++ {
				if rest[i] < '0' || rest[i] > '9' {
					return false
				}
			}
			return true
		}
	}
	return false
}

// validMethodToken accepts known HTTP methods only: a
// hyphenated credential is a valid token, so token
// shape alone cannot keep it out of
// Access-Control-Request-Method.
func validMethodToken(v string) bool {
	switch strings.ToUpper(v) {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE",
		"OPTIONS", "TRACE", "CONNECT", "QUERY",
		"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE",
		"LOCK", "UNLOCK", "PURGE", "LINK", "UNLINK":
		return true
	}
	return false
}

func validHeaderNameList(v string) bool {
	items := strings.Split(v, ",")
	if len(items) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, item := range items {
		name := strings.TrimSpace(item)
		if !validMediaToken(name, 64) || seen[strings.ToLower(name)] {
			return false
		}
		seen[strings.ToLower(name)] = true
	}
	return true
}

var versionValueRe = regexp.MustCompile(
	`(?i)^v?\d{1,4}([._-]\d{1,4}){0,3}([._-]?(alpha|beta|rc|preview|stable|dev|snapshot)([._-]?\d{1,3})?)?$`)

// validVersionValue accepts version spellings only:
// 2, v2, 1.2.3, 1.2.3-beta.1, 2024-06-01, latest. An
// opaque credential is none of those.
func validVersionValue(v string) bool {
	switch strings.ToLower(v) {
	case "latest", "stable", "current":
		return true
	}
	return versionValueRe.MatchString(v)
}

func replayUnsafeHeader(name string) bool {
	if identityAssertionHeader(name) {
		return true
	}
	// Underscore/dot spellings (X_HTTP_METHOD_OVERRIDE,
	// X.Http.Method.Override) are normalised to hyphens
	// by some servers/proxies, so judge them as the
	// hyphenated name (wave 14A).
	switch normalizedHeaderName(name) {
	case "idempotency-key", "x-idempotency-key", "x-request-id",
		"x-correlation-id", "if-match", "if-none-match",
		"if-modified-since", "if-unmodified-since",
		// A method-override header would turn a
		// non-destructive replay into a write on servers
		// honouring it; Range/If-Range would fetch a
		// partial representation the oracle misreads.
		"x-http-method-override", "x-method-override",
		"x-original-method", "x-http-method", "x-method",
		"method-override", "http-method-override",
		"x-override-method", "override-method",
		"x-original-http-method",
		"range", "if-range",
		// Routing/identity spoofing headers from the
		// owner's recording must not steer B's replay
		// or attribute it to A.
		"x-original-url", "x-rewrite-url", "x-forwarded-for",
		"x-forwarded-host", "x-forwarded-proto", "forwarded",
		"origin", "referer", "-method",
		// A recorded Accept-Encoding (e.g. br) disables
		// the transport's own gzip negotiation and
		// decompression, so the oracle would judge a
		// compressed body as the representation.
		"accept-encoding",
		// Hop-by-hop headers describe A's connection,
		// not the resource.
		"connection", "keep-alive", "te", "trailer",
		"upgrade", "proxy-connection", "expect",
		"host", "content-length", "transfer-encoding",
		// Client-IP / proxy routing assertions from the
		// owner's recording must not attribute B's replay
		// to A's address or steer it to A's vhost.
		"cf-connecting-ip", "x-real-ip", "x-client-ip",
		"true-client-ip", "x-forwarded-port",
		"x-forwarded-path", "x-forwarded-prefix",
		"x-forwarded-server", "x-original-host", "via",
		// A recorded Content-Encoding/Digest describes
		// A's wire bytes, not the plain recorded body;
		// carrying it corrupts or misjudges the replay.
		"content-encoding", "content-md5",
		"content-digest", "repr-digest",
		// WebDAV conditionals/destinations from A's
		// recording must not gate or redirect B's replay.
		"if", "destination", "overwrite", "depth":
		return true
	}
	return false
}

func traceOf(req *http.Request, status int, respHeader http.Header, reqBody, respBody string, as models.Identity, scrubber *secretScrubber) Trace {
	// B's auth headers are redacted by name as supplied,
	// whatever shape the name has: a custom X-Access
	// credential is still a credential in a log.
	authNames := make(map[string]bool, len(as.AuthHeaders))
	for name := range as.AuthHeaders {
		authNames[strings.ToLower(name)] = true
	}
	scrub := scrubber.scrub
	return Trace{
		Method:          req.Method,
		URL:             scrub(scrubTraceURL(req.URL.String())),
		Status:          status,
		RequestHeaders:  maskedHeaders(req.Header, authNames, scrubber),
		ResponseHeaders: maskedHeaders(respHeader, nil, scrubber),
		RequestBody:     scrub(maskBodySecrets(MaskCanaries(reqBody))),
		ResponseBody:    scrub(maskBodySecrets(MaskCanaries(respBody))),
	}
}

func maskedHeaders(h http.Header, authNames map[string]bool, scrubber *secretScrubber) map[string]string {
	if len(h) == 0 {
		return nil
	}
	// Bounded trace capture (review 2026-12-26):
	// response headers are server-controlled, so the
	// trace keeps at most 128 names (sorted, so which
	// survive is deterministic) and an oversized value
	// becomes a presence placeholder instead of being
	// joined, scrubbed and logged whole.
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > 128 {
		names = names[:128]
	}
	out := make(map[string]string, len(names))
	for _, name := range names {
		values := h[name]
		// The name itself can carry the marker or an
		// echoed credential (both are valid header
		// tokens), and control bytes in either half
		// would inject log lines (lane B).
		safeName := sanitizeTraceHeaderText(
			scrubber.scrub(MaskCanaries(name)))
		var value string
		rawLen := 0
		for _, v := range values {
			rawLen += len(v)
		}
		switch {
		case authNames[strings.ToLower(name)] || authShaped(name) ||
			identityAssertionHeader(name) || replayUnsafeHeader(name):
			value = "<redacted>"
		case rawLen > 8192:
			value = "<oversized>"
		case urlBearingHeader(name):
			// Location/Refresh values are URLs and can
			// carry userinfo or credential query values;
			// scrub each like the trace URL.
			scrubbed := make([]string, len(values))
			for i, v := range values {
				scrubbed[i] = scrubHeaderURL(v)
			}
			value = strings.Join(scrubbed, ", ")
		default:
			value = scrubHeaderValueSecrets(MaskCanaries(strings.Join(values, ", ")))
		}
		out[safeName] = sanitizeTraceHeaderText(
			scrubber.scrub(value))
	}
	return out
}

// Credential-shaped fragments inside an otherwise
// ordinary header value (Link targets, CSP report-uri,
// custom redirect headers): URL userinfo and
// name=value credential pairs.
var (
	headerUserinfoRe = regexp.MustCompile(`(://)[^/@\s"'<>]+@`)
	// Compound names count: refresh_token/csrf_token carry
	// the credential word after a separator, where a \b
	// anchor missed it (wave 2B). Dotted names
	// (session.id, token.value), spaces around '=' and
	// comma/semicolon inside the value are the same pair
	// in another spelling (echo review 2026-12-23): a
	// value class stopping at ',' or ';' left the tail
	// of a secret containing one standing in the trace.
	headerCredPairRe = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:token|secret|password|passwd|passphrase|passcode|authcode|auth|oauth|session|cookie|signature|hmac|api[_-]?key|sid|jwt|otp|code|credential|private[_-]?key|access[_-]?key|pwd|sid|csrf|xsrf|bearer|refresh|access|pass|pin)[a-z0-9_.-]*)\s*=\s*(?:"[^"]*"|'[^']*'|[^&\s>"']+)`)
	// Colon-shaped credential text ("password: …",
	// "token: …") in an ordinary header value or body,
	// with no '=' pair to key on (wave 9A). The
	// credential word must be a whole name segment, so
	// prose like "author: …" or "tokenize: …" stays
	// readable.
	credColonRe = regexp.MustCompile(`(?i)\b((?:[a-z0-9]+[-_])*(?:password|passwd|passphrase|passcode|authcode|token|secret|api[ _-]?key|authorization|authentication|auth|oauth|session|cookie|signature|hmac|saml|jwt|otp|credential|private[_-]?key|access[_-]?key|pwd|sid|csrf|xsrf|bearer|refresh|access|pass|pin)(?:[-_][a-z0-9]+)*)\s*:\s*(?:"[^"]*"|'[^']*'|[^\s>"']+)`)
	// Bearer/Basic material standing in an ordinary header
	// value or body, with no credential name to key on.
	// The token charset is not alphanumerics only: a
	// token containing '!' or ':' was left standing (or
	// truncated) by the old class (echo review).
	bearerMaterialRe = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[^\s"',;<>]{8,}`)
	// Candidate name=value pairs for scrubCredPairs,
	// including percent-encoded names and separators
	// (tok%65n=…, token%3D…, token%3a…) no name pattern
	// can judge without decoding (echo review).
	credPairCandidateRe = regexp.MustCompile(`(?i)\b([a-z0-9_%.-]{1,128})(\s*(?:=|%3d|%253d|%3a)\s*)("[^"]*"|'[^']*'|[^\s&<>"']+)`)
)

// scrubCredPairs redacts candidate pairs whose name,
// after peeling bounded percent-encoding, names
// credential material. Benign pairs keep their spelling.
func scrubCredPairs(s string) string {
	return credPairCandidateRe.ReplaceAllStringFunc(s, func(match string) string {
		parts := credPairCandidateRe.FindStringSubmatch(match)
		name := parts[1]
		for i := 0; i < 3; i++ {
			if sensitiveParam(name) || authShaped(name) {
				return parts[1] + parts[2] + "REDACTED"
			}
			un, err := url.QueryUnescape(name)
			if err != nil || un == name {
				break
			}
			name = un
		}
		if sensitiveParam(name) || authShaped(name) {
			return parts[1] + parts[2] + "REDACTED"
		}
		return match
	})
}

// Lane X (2026-12-25, test speed): every guard below is
// a necessary character for its pattern, so skipping a
// pattern whose guard fails cannot change the result —
// it only avoids running a large case-insensitive NFA
// over a multi-megabyte body that cannot match (a 4 MiB
// run of one letter took ~12s in maskBodySecrets alone).
func scrubHeaderValueSecrets(v string) string {
	if strings.Contains(v, "://") {
		v = headerUserinfoRe.ReplaceAllString(v, "${1}REDACTED@")
	}
	if strings.ContainsAny(v, " \t\n\f\r") {
		v = bearerMaterialRe.ReplaceAllString(v, "$1 REDACTED")
	}
	if strings.ContainsAny(v, "=%") {
		v = scrubCredPairs(v)
	}
	if strings.Contains(v, "=") {
		v = headerCredPairRe.ReplaceAllString(v, "$1=REDACTED")
	}
	if strings.Contains(v, ":") {
		v = credColonRe.ReplaceAllString(v, "$1: REDACTED")
	}
	if strings.Contains(v, ":") && strings.ContainsAny(v, "\"'") {
		v = credBareKeyRe.ReplaceAllString(v, "${1}${2}${3}${4}REDACTED${5}")
	}
	return v
}

// Credential fields inside trace bodies (JSON, XML or
// form): the exchange body stays raw for the oracle, the
// trace copy must not carry passwords or tokens into logs.
// Dotted keys, numeric/array/object values and XML
// elements are the same field in another shape (wave 2B).
// A key with a space ("api key") is the same field again
// (echo review 2026-12-23).
var (
	bodyJSONSecretRe    = regexp.MustCompile(`(?i)(["'](?:[a-z0-9_. -]*(?:password|passwd|passphrase|passcode|pass|pin|token|secret|api[ _-]?key|authorization|auth|session|cookie|signature|hmac|oauth|saml|jwt|otp|credential|auth[_-]?code|verification[_-]?code|reset[_-]?code|magic[_-]?link|private[_-]?key|access[_-]?key|pwd|sid|csrf|xsrf|bearer|refresh|access)[a-z0-9_. -]*)["']\s*:\s*")(?:\\.|[^"\\])*(")`)
	bodyJSONNonStringRe = regexp.MustCompile(`(?i)(["'](?:[a-z0-9_. -]*(?:password|passwd|passphrase|passcode|pass|pin|token|secret|api[ _-]?key|authorization|auth|session|cookie|signature|hmac|oauth|saml|jwt|otp|credential|auth[_-]?code|verification[_-]?code|reset[_-]?code|magic[_-]?link|private[_-]?key|access[_-]?key|pwd|sid|csrf|xsrf|bearer|refresh|access)[a-z0-9_. -]*)["']\s*:\s*)(?:-?\d[\d.eE+-]*|true|false|\[[^\]]*\]|\{[^}]*\})`)
	bodyXMLSecretRe     = regexp.MustCompile(`(?i)<((?:[a-z0-9_-]+:)?(?:password|passwd|passphrase|passcode|pass|pin|token|secret|api[_-]?key|authorization|auth|session|cookie|signature|credential|private[_-]?key|access[_-]?key|pwd|sid|csrf|xsrf|bearer|refresh|access)[a-z0-9_-]*)(\s[^>]*)?>[^<]*</[a-z0-9_:-]+>`)
	// <token value="…"/> carries the credential in an
	// attribute under a benign name (echo review).
	bodyXMLValueAttrRe = regexp.MustCompile(`(?i)<((?:[a-z0-9_-]+:)?(?:password|passwd|passphrase|passcode|pass|pin|token|secret|api[_-]?key|authorization|auth|session|cookie|signature|credential|private[_-]?key|access[_-]?key|pwd|sid|csrf|xsrf|bearer|refresh|access)[a-z0-9_-]*)\b[^>]*?\bvalue\s*=\s*(?:"[^"]*"|'[^']*')`)
	bodyFormSecretRe   = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:password|passwd|passphrase|passcode|pass|pin|token|secret|api[_-]?key|authorization|auth|session|cookie|signature|hmac|oauth|saml|jwt|otp|credential|private[_-]?key|access[_-]?key|pwd|sid|csrf|xsrf|bearer|refresh|access|pass|pin)[a-z0-9_.-]*)\s*=\s*(?:"[^"]*"|'[^']*'|[^&\s>"']+)`)
	// A credential key whose value is a container
	// ({"token": {"nested": "…"}}) needs bracket
	// matching, not a [^}]* pattern that stops at the
	// first inner close and leaves the secret standing
	// (echo review).
	bodyJSONContainerKeyRe = regexp.MustCompile(`(?i)((?:["'](?:[a-z0-9_. -]*(?:password|passwd|passphrase|passcode|pass|pin|token|secret|api[ _-]?key|authorization|auth|session|cookie|signature|hmac|oauth|saml|jwt|otp|credential|private[_-]?key|access[_-]?key|pwd|sid|csrf|xsrf|bearer|refresh|access)[a-z0-9_. -]*)["']|[a-z0-9_.-]*(?:password|passwd|passphrase|passcode|pass|pin|token|secret|api[_-]?key|authorization|auth|session|cookie|signature|hmac|oauth|saml|jwt|otp|credential|private[_-]?key|access[_-]?key|pwd|sid|csrf|xsrf|bearer|refresh|access)[a-z0-9_.-]*)\s*:\s*)([\[{])`)
)

// maskJSONCredentialContainers replaces the whole
// object/array value of a credential key with
// "REDACTED", matching brackets outside strings. A
// truncated container is redacted to the end of the
// body: the trace must not keep its tail.
func maskJSONCredentialContainers(s string) string {
	var out strings.Builder
	for {
		loc := bodyJSONContainerKeyRe.FindStringSubmatchIndex(s)
		if loc == nil {
			out.WriteString(s)
			return out.String()
		}
		open := loc[4] // start of the opening bracket group
		end := matchingBracket(s, open)
		out.WriteString(s[:loc[2]])
		out.WriteString(s[loc[2]:loc[3]])
		out.WriteString(`"REDACTED"`)
		if end < 0 {
			return out.String()
		}
		s = s[end:]
	}
}

// matchingBracket returns the index just past the
// bracket matching s[open], or -1 if there is none.
func matchingBracket(s string, open int) int {
	depth := 0
	var quote byte
	for i := open; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// A JSON key spelled with a unicode escape
// ("pass\u0077ord") decodes to a credential field no
// name pattern can see; any escaped key's value is
// redacted in the trace (over-redaction is trace-only,
// the exchange body stays raw for the oracle) (lane V).
var bodyJSONEscapedKeyRe = regexp.MustCompile(`(?i)(["'][^"']*\\u[0-9a-f]{4}[^"']*["']\s*:\s*")(?:\\.|[^"\\])*(")`)

// A credential key whose opening quote is missing —
// password":"…" — is the same field again (fuzz wave
// 2026-12-23): an earlier truncated value
// (0"pAssword":"…) made the JSON pass consume the real
// key's opening quote as its closing quote, leaving a
// bare key no quoted-key or colon pattern could see, and
// the secret stood in the trace. The value may also be
// truncated at end of body with no closing quote. This
// catch-all runs last in both scrubbers; over-redaction
// is trace-only.
var credBareKeyRe = regexp.MustCompile(`(?i)\b([a-z0-9_. -]*(?:password|passwd|passphrase|passcode|pass|pin|token|secret|api[ _-]?key|authorization|auth|session|cookie|signature|hmac|oauth|saml|jwt|otp|credential|auth[_-]?code|verification[_-]?code|reset[_-]?code|magic[_-]?link|private[_-]?key|access[_-]?key|pwd|sid|csrf|xsrf|bearer|refresh|access)[a-z0-9_. -]*)(["'])(\s*:\s*)(["'])(?:\\.|[^"\\])*(["']|$)`)

func maskBodySecrets(s string) string {
	// Necessary-character guards (see
	// scrubHeaderValueSecrets): each pattern needs the
	// punctuation tested for, so a body without it —
	// the oversize-response shape — skips the scan
	// with an identical result.
	if strings.ContainsAny(s, " \t\n\f\r") {
		s = bearerMaterialRe.ReplaceAllString(s, "$1 REDACTED")
	}
	if strings.Contains(s, ":") && strings.ContainsAny(s, "[{") {
		s = maskJSONCredentialContainers(s)
	}
	if strings.Contains(s, "\\") {
		s = bodyJSONEscapedKeyRe.ReplaceAllString(s, "${1}REDACTED${2}")
	}
	if strings.Contains(s, ":") && strings.ContainsAny(s, "\"'") {
		s = bodyJSONSecretRe.ReplaceAllString(s, "${1}REDACTED${2}")
		s = bodyJSONNonStringRe.ReplaceAllString(s, `${1}"REDACTED"`)
	}
	if strings.Contains(s, "<") {
		s = bodyXMLValueAttrRe.ReplaceAllString(s, `<$1 value="REDACTED"`)
		s = bodyXMLSecretRe.ReplaceAllString(s, "<$1$2>REDACTED</$1>")
	}
	if strings.Contains(s, ":") {
		s = credColonRe.ReplaceAllString(s, "$1: REDACTED")
	}
	if strings.ContainsAny(s, "=%") {
		s = scrubCredPairs(s)
	}
	if strings.Contains(s, "=") {
		s = bodyFormSecretRe.ReplaceAllString(s, "$1=REDACTED")
	}
	if strings.Contains(s, ":") && strings.ContainsAny(s, "\"'") {
		s = credBareKeyRe.ReplaceAllString(s, "${1}${2}${3}${4}REDACTED${5}")
	}
	return s
}

func urlBearingHeader(name string) bool {
	switch strings.ToLower(name) {
	case "location", "content-location", "refresh",
		"x-redirect", "x-redirect-to", "redirect":
		return true
	}
	return false
}

// scrubHeaderURL scrubs a URL-bearing header value. Only a
// Refresh delay prefix ("0; url=...") is preserved; a
// Location that merely contains "url=" in its query is
// scrubbed whole, prefix included.
func scrubHeaderURL(value string) string {
	trimmed := strings.TrimSpace(value)
	if semi := strings.IndexByte(trimmed, ';'); semi >= 0 {
		delay := strings.TrimSpace(trimmed[:semi])
		rest := strings.TrimSpace(trimmed[semi+1:])
		digits := delay != ""
		for i := 0; i < len(delay); i++ {
			if delay[i] < '0' || delay[i] > '9' {
				digits = false
			}
		}
		if digits && len(rest) > 4 && strings.EqualFold(rest[:4], "url=") {
			return trimmed[:semi+1] + " url=" + scrubTraceURL(strings.TrimSpace(rest[4:]))
		}
	}
	return scrubTraceURL(value)
}

// MaskCanaries replaces every canary marker in s with
// its hash form, so traces and evidence never carry a
// raw marker. Any case or percent-encoded spelling masks
// to the same hash (canary.MaskMarkers, wave 2B).
func MaskCanaries(s string) string {
	return canary.MaskMarkers(s)
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// normalizeLabel folds an identity label to its first
// field, dropping format characters (sibling pattern).
func normalizeLabel(label string) string {
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			// Every format character (word joiner, soft
			// hyphen, isolates included), not a short
			// list (review 2026-12-28).
			return -1
		}
		if r >= 0xff01 && r <= 0xff5e {
			// Fullwidth ASCII ("ａlice") is the same
			// label in another spelling.
			return r - 0xfee0
		}
		if unicode.Is(unicode.Mn, r) {
			// A combining mark (NFD spelling) is the
			// same label as its precomposed form.
			return -1
		}
		if folded, ok := confusableFold[r]; ok {
			// A homoglyph spelling ("аlice" with a
			// Cyrillic а) is visually the same identity;
			// replaying as it proves nothing (wave 9A).
			return folded
		}
		if folded, ok := accentFold[r]; ok {
			return folded
		}
		return r
	}, fields[0])
}

// validHeaderName reports whether name is an RFC 9110
// token.
func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
			('0' <= c && c <= '9') ||
			strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !ok {
			return false
		}
	}
	return true
}

// validateIdentityMaterial refuses auth headers/cookies
// that cannot go on the wire safely (CRLF injection, a
// cookie value that would smuggle a second cookie),
// before any traffic. Errors name the field only, never
// the value.
// validHeaderValue reports whether value can go on the
// wire: no control bytes except tab (the transport rejects
// the whole request over one, so a poisoned recorded value
// is dropped instead of killing the replay).
func validHeaderValue(value string) bool {
	for i := 0; i < len(value); i++ {
		if (value[i] < 0x20 && value[i] != '\t') || value[i] == 0x7f {
			return false
		}
	}
	return true
}

// safeMaterialName renders a supplied header/cookie
// name for an error only when it is a short valid token
// (review 2026-12-26): the supplied string is untrusted
// and could be a pasted secret, the same reason crawl
// never echoes an unknown identity label.
// safeVerbEcho bounds a recorded/tunnelled verb echoed
// in a refusal: a verb is a short token, anything longer
// is untrusted text that must not reach a log whole.
func safeVerbEcho(verb string) string {
	// A recorded verb is untrusted text headed for an
	// error/log line: control and format characters
	// (an embedded newline forging a second log line)
	// flatten to spaces before the length bound
	// (wave3 lane B).
	verb = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, verb)
	if runes := []rune(verb); len(runes) > 16 {
		return string(runes[:16]) + "…"
	}
	return verb
}

func safeMaterialName(name string) string {
	if len(name) > 64 || !validHeaderName(name) {
		return "<invalid>"
	}
	return name
}

func validateIdentityMaterial(as models.Identity) error {
	// Bounded material (review 2026-12-26): counts and
	// value lengths are capped before the scrubber
	// derives a pattern per secret and scans bodies
	// with each.
	if len(as.AuthHeaders) > 128 || len(as.Cookies) > 128 {
		return errors.New("identity material exceeds the replay cap")
	}
	for _, value := range as.AuthHeaders {
		if len(value) > 16384 {
			return errors.New("identity auth header value exceeds the replay cap")
		}
	}
	for _, value := range as.Cookies {
		if len(value) > 8192 {
			return errors.New("identity cookie value exceeds the replay cap")
		}
	}
	seen := map[string]bool{}
	for name, value := range as.AuthHeaders {
		if !validHeaderName(name) || !validHeaderValue(value) ||
			value != strings.TrimSpace(value) {
			// Edge padding is trimmed by the transport,
			// so the credential sent would differ from
			// the one configured (wave 9A).
			return fmt.Errorf("identity auth header %q is not safe to send", safeMaterialName(name))
		}
		// Case-, underscore- or dot-duplicate names
		// would race (map iteration, or a server
		// normalising '_' and '.' to '-') for which
		// value it honours (wave 14A).
		key := normalizedHeaderName(name)
		if seen[key] {
			return fmt.Errorf("identity auth header %q is duplicated in another spelling", safeMaterialName(name))
		}
		seen[key] = true
		// Framing/hop-by-hop names cannot go on the wire
		// as configured: Go silently drops a Header-map
		// Host/Content-Length/Transfer-Encoding and
		// rewrites Connection, so material under those
		// names would send a different request than the
		// operator configured (lane V).
		switch key {
		case "host", "content-length", "transfer-encoding",
			"connection", "keep-alive", "te", "trailer",
			"upgrade", "proxy-connection", "expect":
			return fmt.Errorf("identity auth header %q cannot be sent as configured", safeMaterialName(name))
		}
		// Routing/conditional headers are not auth
		// material (lane B): X-Original-URL/X-Rewrite-URL
		// and forwarded-host assertions steer the replay
		// to a different resource than the allowlist
		// checked, Range/conditionals fetch a partial or
		// cached representation the oracle misreads, and
		// an idempotency key makes the server treat the
		// replay as a duplicate. Refuse loudly rather
		// than send a different request than planned.
		// (Method-override headers are gated separately
		// against the write opt-in.)
		switch key {
		case "x-original-url", "x-rewrite-url",
			"x-forwarded-host", "x-forwarded-proto",
			"x-forwarded-for", "forwarded", "destination",
			"range", "if-range", "if", "if-match",
			"if-none-match", "if-modified-since",
			"if-unmodified-since", "idempotency-key",
			"x-idempotency-key", "location", "set-cookie",
			"www-authenticate", "refresh",
			// Client-IP / vhost assertions and wire-format
			// headers are the same steering/misjudging
			// material replayUnsafeHeader already refuses
			// from a recording (wave3 lane B): identity
			// material must not smuggle them back in.
			// Accept-Encoding: br disables the transport's
			// gzip decompression and the oracle would judge
			// compressed bytes as the representation.
			"x-real-ip", "x-client-ip", "true-client-ip",
			"cf-connecting-ip", "x-forwarded-port",
			"x-forwarded-path", "x-forwarded-prefix",
			"x-forwarded-server", "x-forwarded-ssl",
			"x-original-host", "x-host",
			"x-http-host-override", "via",
			"accept-encoding", "content-encoding":
			return fmt.Errorf("identity auth header %q is not auth material and cannot be sent", safeMaterialName(name))
		}
		if value == "" {
			// An empty credential sends "Authorization:"
			// and rides as anonymous under B's label; the
			// anonymous leg is spelled with no material
			// at all, never an empty value (wave3 lane B).
			return fmt.Errorf("identity auth header %q has an empty value", safeMaterialName(name))
		}
		if MaskCanaries(value) != value {
			// B's credential carrying the canary marker
			// would plant the proof in every request;
			// an echo of it proves nothing.
			return fmt.Errorf("identity auth header %q must not contain a canary marker", safeMaterialName(name))
		}
	}
	seenCookies := map[string]bool{}
	for name, value := range as.Cookies {
		if value == "" {
			return fmt.Errorf("identity cookie %q has an empty value", safeMaterialName(name))
		}
		if !validHeaderName(name) || !validCookieValue(value) {
			return fmt.Errorf("identity cookie %q is not safe to send", safeMaterialName(name))
		}
		if MaskCanaries(value) != value {
			return fmt.Errorf("identity cookie %q must not contain a canary marker", safeMaterialName(name))
		}
		cookieKey := strings.TrimPrefix(strings.ToLower(name), "$")
		if seenCookies[cookieKey] {
			return fmt.Errorf("identity cookie %q is duplicated in another case", safeMaterialName(name))
		}
		seenCookies[cookieKey] = true
	}
	// A Cookie auth header plus a Cookies map naming the
	// same cookie sends both values; servers disagree on
	// first-vs-last wins, so which credential was tested
	// would be ambiguous (lane V). The same applies to a
	// name repeated inside the Cookie header itself.
	for name, value := range as.AuthHeaders {
		if normalized := normalizedHeaderName(name); normalized != "cookie" && normalized != "cookie2" {
			continue
		}
		inHeader := map[string]bool{}
		for _, pair := range strings.Split(value, ";") {
			cookieName, _, _ := strings.Cut(strings.TrimSpace(pair), "=")
			cookieName = strings.TrimPrefix(
				strings.ToLower(strings.TrimSpace(cookieName)), "$")
			if cookieName == "" {
				continue
			}
			if inHeader[cookieName] || seenCookies[cookieName] {
				return fmt.Errorf("identity cookie %q is duplicated between the Cookie header and the cookie map", safeMaterialName(cookieName))
			}
			inHeader[cookieName] = true
		}
	}
	return nil
}

// validCookieValue reports whether value survives
// http.Cookie encoding byte-for-byte: the transport
// silently drops '"', '\\', ';', control and non-ASCII
// bytes and re-quotes values containing space or comma,
// which would send a different credential than the
// operator configured (wave 9A).
func validCookieValue(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c <= 0x20 || c >= 0x7f || c == '"' || c == '\\' ||
			c == ';' || c == ',' {
			return false
		}
	}
	return true
}

var destructiveActionWords = map[string]bool{
	"delete": true, "remove": true, "destroy": true,
	"approve": true, "reject": true, "toggle": true,
	"archive": true, "publish": true, "unpublish": true,
	"transfer": true, "grant": true, "revoke": true,
	"reset": true, "share": true, "restore": true,
	"update": true, "edit": true, "mark": true,
	"activate": true, "deactivate": true, "disable": true,
	"enable": true, "cancel": true, "void": true,
	"promote": true, "demote": true, "ban": true,
	"suspend": true, "lock": true, "unlock": true,
	// Canonical state-changing GET vocabulary (review
	// 2026-12-28): confirm/unsubscribe email links,
	// refund/purge/terminate custom actions.
	"confirm": true, "unsubscribe": true, "refund": true,
	"purge": true, "terminate": true, "wipe": true,
	"erase": true, "impersonate": true, "verify": true,
	"accept": true, "withdraw": true, "charge": true,
	"execute": true, "trigger": true, "complete": true,
	"close": true, "submit": true, "send": true,
	"follow": true, "unfollow": true, "vote": true,
	"pay": true,
}

// destructiveActionShape reports whether a URL path
// segment or action query value names a destructive
// action as a whole word.
// DestructiveActionShape is the exported form for crawl
// seed gating.
func DestructiveActionShape(rawURL string) bool {
	return destructiveActionShape(rawURL)
}

// actionWords splits s into lowercase words on
// non-alphanumerics and camelCase boundaries
// (review 2026-12-28): deleteUser and DELETEAccount name
// the same action as delete-user, while deleted and
// editorial stay whole unrelated words.
func actionWords(s string) []string {
	var words []string
	var cur []rune
	runes := []rune(s)
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	for i, r := range runes {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9') {
			flush()
			continue
		}
		if len(cur) > 0 && r >= 'A' && r <= 'Z' {
			prev := cur[len(cur)-1]
			// lower/digit -> Upper, or acronym end
			// (DELETEAccount: split before the A).
			if prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' ||
				prev >= 'A' && prev <= 'Z' && i+1 < len(runes) &&
					runes[i+1] >= 'a' && runes[i+1] <= 'z' {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return words
}

func destructiveActionShape(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	for _, seg := range strings.Split(u.Path, "/") {
		// u.Path is decoded once; fold further layers so
		// %2564elete judges as the delete it spells to a
		// double-decoding stack (lane W 2026-12-29).
		words := actionWords(decodePercentLayers(seg, false))
		for _, w := range words {
			if destructiveActionWords[w] {
				return true
			}
		}
		if destructiveWordPair(words) {
			return true
		}
	}
	// Judge the raw pairs, not u.Query() (review
	// 2026-12-28): Query drops ';'-separated pairs and
	// keeps the array spelling action[] as a distinct
	// name, and cmd/do/_action name the same dispatch
	// parameter as action/op/operation on common
	// frameworks.
	for _, expanded := range expandedPairLists(u.RawQuery) {
		for _, pair := range strings.FieldsFunc(expanded, func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			name, value, _ := strings.Cut(pair, "=")
			name = decodePercentLayers(name, true)
			value = decodePercentLayers(value, true)
			// Nested spelling user[action]=delete names
			// the same dispatch (wave3 lane B).
			lnames := []string{}
			for _, seg := range paramSegments(name) {
				lnames = append(lnames,
					strings.TrimLeft(strings.ToLower(strings.TrimSpace(seg)), "_"))
			}
			// A destructive word as the parameter name
			// with an explicitly off value (?delete=false,
			// ?edit=0) is a mode flag, not a dispatch
			// (lane D 2026-12-31); a truthy or object
			// value still gates.
			off := false
			switch strings.ToLower(strings.TrimSpace(value)) {
			case "false", "0", "no", "off":
				off = true
			}
			for _, ln := range lnames {
				if !off && destructiveActionWords[ln] {
					return true
				}
			}
			if !off {
				for _, w := range actionWords(name) {
					if destructiveActionWords[w] {
						return true
					}
				}
			}
			for _, ln := range lnames {
				switch ln {
				case "action", "op", "operation", "cmd", "do", "verb",
					"task", "event", "command", "intent":
					if destructiveValue(value) {
						return true
					}
				}
			}
		}
	}
	return false
}

// destructiveWordPair reports whether adjacent words
// name a state-changing action neither word names alone
// (lane E 2026-12-30): login-as impersonates, make-admin
// and set-role escalate privilege, while the bare login
// page and admin listing stay ordinary reads.
func destructiveWordPair(words []string) bool {
	for i := 0; i+1 < len(words); i++ {
		switch words[i] + " " + words[i+1] {
		case "login as", "make admin", "set role",
			"change password", "change role":
			return true
		}
	}
	return false
}

func destructiveValue(value string) bool {
	words := actionWords(value)
	for _, w := range words {
		if destructiveActionWords[w] {
			return true
		}
	}
	return destructiveWordPair(words)
}

const dispatchParamAlt = `(?:_?action|op|operation|cmd|do|verb|task|event|command|intent)`

var (
	jsonDispatchRe = regexp.MustCompile(
		`(?i)["']` + dispatchParamAlt + `["']\s*:\s*(?:\[\s*)?["']([^"']+)["']`)
	multipartDispatchRe = regexp.MustCompile(
		`(?is)name\s*=\s*["']?` + dispatchParamAlt + `["']?[^\r\n]*(?:\r?\n[^\r\n]*)*?\r?\n\r?\n\s*([A-Za-z][A-Za-z0-9_-]*)`)
	yamlDispatchRe = regexp.MustCompile(
		`(?im)^[ \t]*["']?` + dispatchParamAlt + `["']?[ \t]*:[ \t]*\[?[ \t]*["']?([A-Za-z][A-Za-z0-9_-]*)`)
	attrDispatchRe = regexp.MustCompile(
		`(?is)\b` + dispatchParamAlt + `\s*=\s*["']\s*([A-Za-z][A-Za-z0-9_-]*)\s*["']`)
	xmlDispatchRe = regexp.MustCompile(
		`(?is)<(?:[A-Za-z0-9_-]+:)?` + dispatchParamAlt + `(?:\s[^>]*)?>\s*([A-Za-z][A-Za-z0-9_-]*)\s*</(?:[A-Za-z0-9_-]+:)?` + dispatchParamAlt + `\s*>`)
)

// destructiveBodyShape reports whether a request body
// carries the destructive-action dispatch the URL gate
// judges (lane E 2026-12-30): form pairs, a JSON member,
// a multipart field or an XML element naming
// action/op/cmd/... = delete (or a sibling write word).
// Frameworks merging body params dispatch it exactly as
// the query spelling, so a safe outer verb carrying it
// is a write without the opt-in.
func destructiveBodyShape(body string) bool {
	if strings.TrimSpace(body) == "" {
		return false
	}
	for _, expanded := range expandedPairLists(body) {
		for _, pair := range strings.FieldsFunc(expanded, func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			name, value, ok := strings.Cut(pair, "=")
			if !ok {
				continue
			}
			name = decodePercentLayers(name, true)
			value = decodePercentLayers(value, true)
			for _, seg := range paramSegments(name) {
				lname := strings.TrimLeft(
					strings.ToLower(strings.TrimSpace(seg)), "_")
				switch lname {
				case "action", "op", "operation", "cmd", "do",
					"verb", "task", "event", "command", "intent":
					if destructiveValue(value) {
						return true
					}
				}
			}
		}
	}
	for _, m := range jsonDispatchRe.FindAllStringSubmatch(
		decodeJSONUnicodeEscapes(body), -1) {
		if destructiveValue(m[1]) {
			return true
		}
	}
	for _, m := range yamlDispatchRe.FindAllStringSubmatch(yamlFlowLines(body), -1) {
		if destructiveValue(m[1]) {
			return true
		}
	}
	for _, scanned := range []string{body, decodeXMLText(body)} {
		for _, re := range []*regexp.Regexp{
			multipartDispatchRe, xmlDispatchRe, attrDispatchRe,
		} {
			for _, m := range re.FindAllStringSubmatch(scanned, -1) {
				if destructiveValue(m[1]) {
					return true
				}
			}
		}
	}
	return false
}

// paramSegments returns every name a bracket-nested
// parameter spelling carries: user[api_key],
// a[0][password] and data[query] name the inner carrier
// to Rails/PHP-style parsers exactly as the bare spelling
// does, so every carrier gate judges each segment, not
// only the base before the first '[' (wave3 lane B).
// Dotted spellings (user.api_key) split the same way.
func paramSegments(name string) []string {
	name = strings.TrimSpace(name)
	segs := []string{name}
	base := name
	if i := strings.IndexByte(base, '['); i >= 0 {
		base = base[:i]
	}
	if base != name {
		segs = append(segs, base)
	}
	for rest := name; ; {
		open := strings.IndexByte(rest, '[')
		if open < 0 {
			break
		}
		close := strings.IndexByte(rest[open:], ']')
		if close < 0 {
			break
		}
		inner := strings.TrimSpace(rest[open+1 : open+close])
		if inner != "" {
			segs = append(segs, inner)
		}
		rest = rest[open+close+1:]
	}
	for _, part := range strings.Split(base, ".") {
		if part != "" && part != base {
			segs = append(segs, part)
		}
	}
	// Every bracket-boundary part too: in
	// user[profile[api_key]] the first ']' closes the
	// inner bracket, so the pair scan above reads
	// "profile[api_key" whole and never sees api_key.
	for _, part := range strings.FieldsFunc(name, func(r rune) bool {
		return r == '[' || r == ']' || r == '.'
	}) {
		if part != "" {
			segs = append(segs, part)
		}
	}
	return segs
}

// purposeCredentialParam reports whether a parameter
// names a one-time purpose credential whose value
// authenticates or consumes as its owner (wave3 lane B):
// crawl's seed gate already refused reset/magic/invite/
// share spellings while replay sent them, and the OAuth
// code / CAS ticket / SAML assertion / PIN spellings are
// the same carrier. Ambiguous names (code, share) gate
// only on a token-length value, so ?code=US and
// ?share=no stay ordinary reads; pin gates on any value.
func purposeCredentialParam(name, value string) bool {
	value = strings.TrimSpace(decodePercentLayers(value, true))
	for _, seg := range paramSegments(name) {
		flat := strings.NewReplacer("_", "", "-", "", ".", "", " ", "").
			Replace(strings.ToLower(strings.TrimSpace(seg)))
		if flat == "pin" {
			return value != ""
		}
		switch flat {
		case "magic", "invite", "share", "reset", "claim",
			"redeem", "activate", "verification", "ticket",
			"assertion", "code", "join", "samlart", "cred",
			"sso", "magiclink", "resetcode":
			return len(value) >= 8
		}
	}
	return false
}

// nameValueCarrier reports the name/value split carrier
// in one pair list (wave3 lane B): name=api_key&value=…
// (also key=/field= with data=/content=) parks the
// credential under a benign pair name, the shape crawl's
// seed gate already judged while replay sent it.
func nameValueCarrier(pairs string) bool {
	carrierName, hasValue := false, false
	for _, expanded := range expandedPairLists(pairs) {
		for _, pair := range strings.FieldsFunc(expanded, func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			name, value, ok := strings.Cut(pair, "=")
			if !ok || value == "" {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(decodePercentLayers(name, true))) {
			case "name", "key", "field":
				v := decodePercentLayers(value, true)
				if credentialParamName(v) || purposeCredentialParam(v, "12345678") {
					carrierName = true
				}
			case "value", "data", "content":
				hasValue = true
			}
		}
	}
	return carrierName && hasValue
}

// credentialParamName reports whether a parameter name
// names credential material in any common spelling
// (review 2026-12-28): separators and case are folded
// (api_key, api-key, apiKey, x-api-key) and the array
// spelling (api_key[]) names the same parameter.
func credentialParamName(name string) bool {
	for _, seg := range paramSegments(name) {
		if credentialParamSegment(seg) {
			return true
		}
	}
	return false
}

func credentialParamSegment(name string) bool {
	flat := strings.NewReplacer("_", "", "-", "", ".", "", " ", "",
		"\x00", "", "\t", "", "\r", "", "\n", "").
		Replace(strings.ToLower(strings.TrimSpace(name)))
	switch flat {
	case "apikey", "xapikey", "accesstoken", "authtoken",
		"refreshtoken", "idtoken", "token", "password",
		"passwd", "secret", "clientsecret", "sessionid",
		"jsessionid", "session", "auth", "authorization",
		"cookie", "privatekey", "credential", "credentials",
		"bearer", "jwt",
		// Presigned-URL and session carriers (review
		// 2026-12-28): a signature decides access just
		// like a token does.
		"signature", "sig", "xamzsignature", "xamzcredential",
		"xamzsecuritytoken", "awsaccesskeyid", "otp", "sid",
		"phpsessid", "csrftoken", "xsrftoken", "authkey",
		"sessionkey", "passphrase", "pwd", "samlresponse",
		"hmac", "authcode", "passcode", "verificationcode",
		"magiclink", "resetcode",
		// Compound key/token/secret spellings and the
		// bare key/pass parameters (lane E 2026-12-30):
		// access_key, secret_key, session_token,
		// api_secret and bearer_token decide access
		// exactly as api_key does, and key=/pass= are
		// the classic API-key / password parameters.
		"accesskey", "secretkey", "sessiontoken",
		"apisecret", "bearertoken", "key", "pass",
		// The bare refresh/access pair (lane CC
		// 2026-12-30): the SimpleJWT login shape names
		// its two tokens exactly this, and trace
		// scrubbing already treated both as secrets
		// while the carrier gate named neither.
		"refresh", "access":
		return true
	}
	return false
}

// RecordedCredentialCarrier is the exported form for
// crawl seed gating.
func RecordedCredentialCarrier(rawURL, body string) bool {
	return recordedCredentialCarrier(rawURL, body)
}

// recordedCredentialCarrier spots credential-shaped
// query/matrix parameters and body fields with values.
func recordedCredentialCarrier(rawURL, body string) bool {
	if u, err := url.Parse(rawURL); err == nil {
		if u.User != nil {
			return true
		}
		if nameValueCarrier(u.RawQuery) {
			return true
		}
		// Raw pairs, not u.Query(): Query drops
		// ';'-separated pairs some servers parse, so
		// ?x=1;api_key=... rode through (2026-12-28).
		for _, expanded := range expandedPairLists(u.RawQuery) {
			for _, pair := range strings.FieldsFunc(expanded, func(r rune) bool {
				return r == '&' || r == ';'
			}) {
				name, value, ok := strings.Cut(pair, "=")
				if !ok || value == "" {
					continue
				}
				if credentialParamName(decodePercentLayers(name, true)) ||
					purposeCredentialParam(decodePercentLayers(name, true), value) {
					return true
				}
			}
		}
		for _, seg := range strings.Split(u.EscapedPath(), "/") {
			for _, param := range strings.Split(seg, ";")[1:] {
				for _, expanded := range expandedPairLists(param) {
					for _, sub := range strings.FieldsFunc(expanded, func(r rune) bool {
						return r == '&' || r == ';'
					}) {
						name, value, ok := strings.Cut(sub, "=")
						if !ok || value == "" {
							continue
						}
						if credentialParamName(decodePercentLayers(name, false)) ||
							purposeCredentialParam(decodePercentLayers(name, false), value) {
							return true
						}
					}
				}
			}
		}
		// An encoded introducer (%3Bapi_key=…) hides the
		// same matrix carrier from the literal split
		// above (lane BJ 2026-12-29).
		for _, list := range decodedPathPairLists(rawURL) {
			for _, pair := range strings.FieldsFunc(list, func(r rune) bool {
				return r == '&' || r == ';' || r == '?'
			}) {
				name, value, ok := strings.Cut(pair, "=")
				if !ok || value == "" {
					continue
				}
				if credentialParamName(decodePercentLayers(name, false)) ||
					purposeCredentialParam(decodePercentLayers(name, false), value) {
					return true
				}
			}
		}
	}
	// Path-segment credential carriers (review
	// 2026-12-28): /magic/<secret>, /invite/<secret>,
	// /token/<secret> authenticate/consume as their
	// owner under whichever identity replays/crawls
	// them. A short or well-known next segment
	// (/auth/login) is a page, not a credential.
	if u, err := url.Parse(rawURL); err == nil {
		segs := strings.Split(u.EscapedPath(), "/")
		for i, seg := range segs {
			decoded := decodePercentLayers(seg, false)
			words := actionWords(decoded)
			purpose := false
			for _, w := range words {
				switch w {
				case "magic", "invite", "token", "auth",
					"verify", "session", "reset", "apikey",
					// Purpose routes crawl's query gate
					// already names (wave3 lane B):
					// /share/<t>, /claim/<t>,
					// /email-verification/<t> consume
					// as their owner exactly like
					// /magic/<t> does.
					"share", "claim", "redeem", "activate",
					"verification", "join", "confirm":
					purpose = true
				}
			}
			if !purpose || i+1 >= len(segs) {
				continue
			}
			next := decodePercentLayers(segs[i+1], false)
			if j := strings.IndexByte(next, ';'); j >= 0 {
				next = next[:j]
			}
			switch strings.ToLower(next) {
			case "", "login", "logout", "refresh", "callback",
				"authorize", "token", "revoke", "userinfo",
				"accept", "embed", "status", "success",
				"complete", "pending", "expired", "signup",
				"signin", "register", "forgot", "recover",
				"settings", "profile", "security":
				continue
			}
			if len(next) >= 6 {
				return true
			}
		}
	}
	// YAML mapping lines and single-quoted (JS-object)
	// keys carry the same fields (lane E 2026-12-30):
	// api_key: <value> and {'api_key':'<value>'} slipped
	// every scan below.
	for _, m := range yamlCredentialRe.FindAllStringSubmatch(yamlFlowLines(body), -1) {
		if credentialParamName(m[1]) {
			return true
		}
	}
	for _, m := range quotedCredentialKeyRe.FindAllStringSubmatch(
		decodeJSONUnicodeEscapes(body), -1) {
		if credentialParamName(m[1]) {
			return true
		}
	}
	// Form pairs in the body are judged by parameter
	// name, like the query (lane E 2026-12-30): the
	// substring scan below knew api_key= but not
	// api-key=, jsessionid= or access_key=, so those
	// spellings replayed the owner's credential.
	if nameValueCarrier(body) {
		return true
	}
	for _, expanded := range expandedPairLists(body) {
		for _, pair := range strings.FieldsFunc(expanded, func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			name, value, ok := strings.Cut(pair, "=")
			if !ok || value == "" {
				continue
			}
			if credentialParamName(decodePercentLayers(name, true)) ||
				purposeCredentialParam(decodePercentLayers(name, true), value) {
				return true
			}
		}
	}
	// Scan the \uXXXX-decoded spelling too: a JSON parser
	// reads "tok\u0065n" as "token" (2026-12-28). Every
	// occurrence is judged: an empty first field must not
	// hide a valued second one.
	decoded := decodeJSONUnicodeEscapes(body)
	lower := strings.ToLower(decoded)
	for _, key := range []string{
		`"apikey"`, `"api_key"`, `"api-key"`, `"x-api-key"`,
		`"accesstoken"`, `"access_token"`, `"auth_token"`,
		`"refresh_token"`, `"id_token"`, `"token"`,
		`"password"`, `"passwd"`, `"secret"`,
		`"client_secret"`, `"authorization"`, `"cookie"`,
		`"sessionid"`, `"session_id"`, `"jsessionid"`,
		`"private_key"`, `"credential"`, `"credentials"`,
		`"signature"`, `"csrf_token"`, `"session"`, `"auth"`,
		`"jwt"`, `"otp"`, `"sid"`, `"passphrase"`,
		// Fused camelCase spellings, lower-cased by the
		// scan (lane E 2026-12-30): authToken,
		// refreshToken, clientSecret and privateKey
		// slipped because only the snake_case forms
		// were listed.
		`"authtoken"`, `"refreshtoken"`, `"clientsecret"`,
		`"privatekey"`, `"accesskey"`, `"secretkey"`,
		`"sessiontoken"`, `"apisecret"`, `"bearertoken"`,
		`"access_key"`, `"secret_key"`, `"session_token"`,
		`"api_secret"`, `"bearer_token"`,
		// Bare refresh/access (lane CC 2026-12-30): also
		// catches the multipart name="refresh" field and
		// a numeric JSON value the quoted-key scan misses.
		`"refresh"`, `"access"`,
		"api_key=", "apikey=", "x-api-key=", "access_token=",
		"auth_token=", "refresh_token=", "token=", "password=",
		"client_secret=", "session_id=", "signature=",
		"secret=", "session=", "auth=", "jwt=", "otp=",
	} {
		for search := 0; search < len(lower); {
			idx := strings.Index(lower[search:], key)
			if idx < 0 {
				break
			}
			idx += search
			rest := strings.TrimLeft(decoded[idx+len(key):], " \t\r\n:\"'")
			search = idx + len(key)
			if rest == "" || strings.HasPrefix(rest, "}") ||
				strings.HasPrefix(rest, "&") || strings.HasPrefix(rest, ",") ||
				strings.HasPrefix(rest, ";") || strings.HasPrefix(rest, "]") {
				continue
			}
			if strings.HasPrefix(strings.ToLower(rest), "null") &&
				(len(rest) == 4 || !isASCIIAlnum(rest[4])) {
				continue
			}
			return true
		}
	}
	// XML elements carry the same fields to frameworks
	// that parse params from XML bodies. Judge the
	// CDATA/character-reference decoded spelling too
	// (lane E 2026-12-30).
	for _, scanned := range []string{decoded, decodeXMLText(decoded)} {
		if m := xmlCredentialRe.FindStringSubmatch(scanned); m != nil &&
			strings.TrimSpace(m[1]) != "" {
			return true
		}
		// A credential element carrying its value in an
		// attribute (<token value="..."/>) is the same
		// carrier (lane D 2026-12-31).
		if m := xmlCredentialAttrRe.FindStringSubmatch(scanned); m != nil &&
			strings.TrimSpace(m[1]) != "" {
			return true
		}
	}
	return false
}

func isASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9'
}

var (
	yamlCredentialRe = regexp.MustCompile(
		`(?im)^[ \t]*["']?([A-Za-z][A-Za-z0-9_-]*)["']?[ \t]*:[ \t]*\S`)
	quotedCredentialKeyRe = regexp.MustCompile(
		`(?i)['"]([A-Za-z][A-Za-z0-9_-]*)['"]\s*:\s*['"][^'"]+['"]`)
)

var xmlCredentialRe = regexp.MustCompile(
	`(?is)<(?:[A-Za-z0-9_-]+:)?(?:password|passwd|token|api[-_]?key|secret|client[-_]?secret|auth[-_]?token|access[-_]?token|refresh[-_]?token|sessionid|session[-_]?id|authorization|credential|private[-_]?key|session[-_]?token|secret[-_]?key|access[-_]?key|api[-_]?secret|bearer[-_]?token|refresh|access)(?:\s[^>]*)?>\s*([^<]+?)\s*</(?:[A-Za-z0-9_-]+:)?(?:password|passwd|token|api[-_]?key|secret|client[-_]?secret|auth[-_]?token|access[-_]?token|refresh[-_]?token|sessionid|session[-_]?id|authorization|credential|private[-_]?key|session[-_]?token|secret[-_]?key|access[-_]?key|api[-_]?secret|bearer[-_]?token|refresh|access)\s*>`)

var xmlCredentialAttrRe = regexp.MustCompile(
	`(?is)<(?:[A-Za-z0-9_-]+:)?(?:password|passwd|token|api[-_]?key|secret|client[-_]?secret|auth[-_]?token|access[-_]?token|refresh[-_]?token|sessionid|session[-_]?id|authorization|credential|private[-_]?key|session[-_]?token|secret[-_]?key|access[-_]?key|api[-_]?secret|bearer[-_]?token|refresh|access)\b[^>]*\bvalue\s*=\s*["']([^"']+)["']`)
