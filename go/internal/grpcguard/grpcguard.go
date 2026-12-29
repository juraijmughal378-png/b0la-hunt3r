// Package grpcguard is the gRPC surface inventory over
// recorded traffic.
//
// gRPC services are a classic blind spot in access-control
// testing: they often sit behind a different listener or
// framework than the REST API, so the auth middleware the
// REST routes rely on never runs for them, and per-method
// authorisation is left to each handler — where it is
// forgotten. Two exposures compound that. Server
// reflection (grpc.reflection.v1.ServerReflection, and
// the older v1alpha) hands any caller the full schema —
// every service, method and message type — turning blind
// probing into a menu. And plaintext h2c (gRPC over
// http://) puts credentials and payloads on the wire
// unencrypted. Sensitive methods (admin, delete, export,
// impersonate, …) reachable by ordinary identities are
// the access-control question itself: if two different
// provisioned identities are both served the same
// sensitive method, per-method authorisation is either
// absent or broader than the method name suggests.
// Finally, grpc-message error text routinely carries
// internal detail (SQL fragments, stack hints, backend
// addresses) to the caller.
//
// What a recording can actually show, stated plainly:
//   - Content-Type is on the recorder's value allowlist,
//     so application/grpc (+proto, +json, and the
//     grpc-web variants) is visible when header capture
//     was on. Without header capture the content type is
//     unjudgeable — never read as absent — and detection
//     falls back to the canonical path shape alone.
//   - grpc-status and grpc-message are NOT allowlisted:
//     only their presence is recorded, never their
//     values. This module therefore never reads, stores
//     or echoes an error message; presence is the signal.
//   - HTTP trailers are not recorded at all. grpc-status
//     and grpc-message normally ride in trailers, so
//     they are visible here only when a server sends a
//     trailers-only response (status/message as headers).
//     Absence in a recording proves nothing about errors.
//   - gRPC errors ride HTTP 200 with a non-zero
//     grpc-status, whose value is never recorded. A 200
//     is therefore treated as "served" and a refused RPC
//     can look served: every verdict below is a signal
//     for the operator/oracle to confirm, never a
//     finding. A non-2xx HTTP status, by contrast, means
//     the RPC was not served at the HTTP layer at all.
//
// Detection: an exchange is gRPC when a request or
// response Content-Type value contains application/grpc
// (with a proper boundary, so application/grpcfoo does
// not count), OR when the path is exactly the canonical
// /<dotted.service>/<Method> shape — two segments, the
// service segment containing a dot with identifier-shaped
// parts, the method segment CamelCase — sent with POST.
// The path-only rule is deliberately strict so ordinary
// REST routes with dotted segments (POST /api/v1.2/thing,
// POST /files/report.pdf/Download) are not flagged; its
// cost is that a prefixed gRPC path (/api/pkg.Svc/Method)
// without captured headers is missed, while the
// content-type rule accepts prefixes and keeps them in
// the template. The health service
// (grpc.health.v1.Health/Check) is ordinary inventory:
// expected on most deployments, listed, not loud.
//
// Verdicts, per (method, template), served 2xx unless
// noted:
//   - grpc_reflection_served (loud): the reflection
//     method was served — the full schema is exposed to
//     whoever can reach it.
//   - grpc_sensitive_method_served (loud): a method whose
//     name carries admin/delete/remove/export/dump/
//     backup/impersonate/grant/revoke/reset at a
//     camel/underscore segment start (case-insensitive;
//     MigrantList is not a grant) was served; the detail notes
//     when more than one identity was served it.
//   - grpc_plaintext (loud): gRPC served over http:// —
//     unencrypted transport.
//   - grpc_method_served (quiet): inventory of every
//     served service/method pair.
//   - grpc_error_detail (quiet): a grpc-message header
//     was present on the response. Unlike the others
//     this also fires on non-2xx responses, because an
//     error response is exactly where leaked detail
//     lives; the message value is never recorded.
//
// Service and method names are identifiers and are kept;
// token-shaped segments are folded via
// models.FoldPathSegment in the template and in the
// Service/RPCMethod fields alike, so a secret riding in
// a path segment cannot survive into a report.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated.
package grpcguard

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts emitted by Analyze.
const (
	VerdictReflection = "grpc_reflection_served"
	VerdictSensitive  = "grpc_sensitive_method_served"
	VerdictPlaintext  = "grpc_plaintext"
	VerdictMethod     = "grpc_method_served"
	VerdictError      = "grpc_error_detail"
)

// reflectionServices are the fully-qualified server
// reflection services (current and the older alpha).
var reflectionServices = map[string]bool{
	"grpc.reflection.v1.ServerReflection":      true,
	"grpc.reflection.v1alpha.ServerReflection": true,
}

const reflectionMethod = "ServerReflectionInfo"

// sensitiveKeywords mark method names whose serving
// deserves a loud signal. Matched case-insensitively as
// substrings, in this order, so the reported keyword is
// deterministic when several match.
var sensitiveKeywords = []string{
	"admin", "delete", "remove", "export", "dump",
	"backup", "impersonate", "grant", "revoke", "reset",
	// 2026-12-28: destructive / account-control verbs.
	"purge", "destroy", "terminate", "deactivate",
	"disable", "wipe",
	// 2026-12-28b: suspension / approval / refund.
	"suspend", "approve", "refund",
	// 2026-12-29 second pass: money movement.
	"transfer", "withdraw", "payout",
	// 2026-12-29 third pass: privilege elevation.
	"elevate", "promote", "demote",
}

// Entry is one gRPC signal for one (method, template)
// pair. Service and RPCMethod are the folded final two
// path segments ("" when the path has fewer than two);
// Keyword is the sensitive keyword that matched, "" for
// other verdicts.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Service    string
	RPCMethod  string
	Keyword    string
	Identities []string
	Hits       int
	Statuses   []int
}

// Detail explains the entry in one sentence, value-free:
// identifiers, counts and the matched keyword only —
// never a header value or error message.
func (e Entry) Detail() string {
	// Hand-built entries: scrub, dedupe, clamp, and
	// claim only what the fields support (2026-12-26).
	e.Identities = reviewDedupeStrings(mapLabels(e.Identities))
	e.Statuses = reviewDedupeInts(e.Statuses)
	e.Hits = reviewClampHits(e.Hits)
	e.Service = scrubName(e.Service)
	e.RPCMethod = scrubName(e.RPCMethod)
	e.Keyword = scrubName(e.Keyword)
	served := false
	for _, s := range e.Statuses {
		if s >= 200 && s <= 299 {
			served = true
		}
	}
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	if !served && e.Verdict != VerdictError {
		return fmt.Sprintf("gRPC %s/%s recorded without a 2xx serve in its own statuses; %s",
			e.Service, e.RPCMethod, seen)
	}
	switch e.Verdict {
	case VerdictReflection:
		return fmt.Sprintf("server reflection %s/%s served 2xx — full schema exposed to callers; %s",
			e.Service, e.RPCMethod, seen)
	case VerdictSensitive:
		detail := fmt.Sprintf("sensitive method %s/%s (matched %q) served 2xx",
			e.Service, e.RPCMethod, e.Keyword)
		if len(e.Identities) > 1 {
			detail += ", served to multiple identities — check per-method authorisation"
		}
		return detail + "; " + seen
	case VerdictPlaintext:
		return fmt.Sprintf("gRPC %s/%s served over plaintext http://; %s",
			e.Service, e.RPCMethod, seen)
	case VerdictError:
		return fmt.Sprintf("grpc-message header present on %s/%s response (value never recorded; may leak internals); %s",
			e.Service, e.RPCMethod, seen)
	case VerdictMethod:
		return fmt.Sprintf("gRPC method %s/%s served 2xx; %s",
			e.Service, e.RPCMethod, seen)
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

// Analyze inventories the gRPC surface in exchanges.
func Analyze(exchanges []models.Exchange) []Entry {
	type key struct {
		method, template, verdict string
	}
	byKey := map[key]*Entry{}
	add := func(e models.Exchange, template, service, rpcMethod, verdict, keyword string, loud bool) {
		method := normalizeMethod(e.Method)
		k := key{method, template, verdict}
		en, ok := byKey[k]
		if !ok {
			en = &Entry{
				Template: template, Method: method, Verdict: verdict,
				Loud: loud, Service: service, RPCMethod: rpcMethod,
				Keyword: keyword,
			}
			byKey[k] = en
		}
		en.Hits++
		if label := normalizeLabel(e.IdentityLabel); !contains(en.Identities, label) {
			en.Identities = append(en.Identities, label)
		}
		if !containsInt(en.Statuses, e.Status) {
			en.Statuses = append(en.Statuses, e.Status)
		}
	}

	for _, e := range exchanges {
		parsed, err := url.Parse(browserURLSpelling(e.URL))
		if err != nil {
			continue
		}
		segments := pathSegments(parsed)
		if !isGRPC(e, segments) {
			continue
		}
		template := templateOf(segments)
		rawService, rawMethod := serviceMethod(segments)
		service := foldSegment(rawService)
		rpcMethod := foldSegment(rawMethod)

		// Error detail is judged on any status: an error
		// response is where leaked detail lives.
		if hasHeaderFolded(e.ResponseHeaders, "grpc-message") {
			add(e, template, service, rpcMethod, VerdictError, "", false)
		}
		if e.Status < 200 || e.Status > 299 {
			continue
		}
		add(e, template, service, rpcMethod, VerdictMethod, "", false)
		if reflectionServices[rawService] && rawMethod == reflectionMethod {
			add(e, template, service, rpcMethod, VerdictReflection, "", true)
		}
		if keyword := sensitiveKeyword(rawMethod); keyword != "" {
			add(e, template, service, rpcMethod, VerdictSensitive, keyword, true)
		}
		if strings.EqualFold(parsed.Scheme, "http") && !isLoopbackHost(parsed.Hostname()) {
			add(e, template, service, rpcMethod, VerdictPlaintext, "", true)
		}
	}

	out := make([]Entry, 0, len(byKey))
	for _, en := range byKey {
		sort.Strings(en.Identities)
		sort.Ints(en.Statuses)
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
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

// isGRPC applies the two detection rules documented on
// the package: a gRPC Content-Type on either side, or
// the strict canonical path shape sent with POST.
func isGRPC(e models.Exchange, segments []string) bool {
	if hasGRPCContentType(e.RequestHeaders) || hasGRPCContentType(e.ResponseHeaders) {
		return true
	}
	if normalizeMethod(e.Method) != "POST" || len(segments) != 2 {
		return false
	}
	return isDottedService(segments[0]) && isCamelCaseMethod(segments[1])
}

// hasGRPCContentType reports whether any recorded
// content-type value is a gRPC media type. The essence
// (before any ";" parameters) must be exactly
// application/grpc, application/grpc-web or
// application/grpc-web-text, optionally with a "+token"
// suffix (+proto, +json): invented suffixes
// (application/grpc-foo), a bare "+" and junk after a
// space are not gRPC. Nil headers (not captured) yield
// false — unjudgeable, not absent; the path rule is the
// fallback.
func hasGRPCContentType(headers []models.HeaderRecord) bool {
	for _, h := range headers {
		if !h.Present || !strings.EqualFold(foldExtraLetters(strings.TrimSpace(h.Name)), "content-type") || h.Value == "" {
			continue
		}
		essence, _, _ := strings.Cut(foldExtraLetters(h.Value), ";")
		essence = strings.ToLower(strings.Trim(essence, " \t"))
		subtype, ok := strings.CutPrefix(essence, "application/")
		if !ok {
			continue
		}
		base, suffix, hasSuffix := strings.Cut(subtype, "+")
		switch base {
		case "grpc", "grpc-web", "grpc-web-text":
		default:
			continue
		}
		if hasSuffix && !isMediaToken(suffix) {
			continue
		}
		return true
	}
	return false
}

// isMediaToken reports whether s is a non-empty media-type
// suffix token (proto, json, …).
func isMediaToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') ||
			strings.ContainsRune("!#$&^_.+-", rune(c)) {
			continue
		}
		return false
	}
	return true
}

// isDottedService reports whether a segment is a
// fully-qualified service name: two or more
// identifier-shaped parts joined by dots
// (package.Service, grpc.health.v1.Health).
func isDottedService(segment string) bool {
	parts := strings.Split(segment, ".")
	if len(parts) < 2 {
		return false
	}
	for _, part := range parts {
		if !isIdentifier(part) {
			return false
		}
	}
	return true
}

// isIdentifier reports whether s is shaped like a
// protobuf identifier: a letter or underscore followed
// by letters, digits and underscores.
func isIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		letter := ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || c == '_'
		if letter || (i > 0 && '0' <= c && c <= '9') {
			continue
		}
		return false
	}
	return true
}

// isCamelCaseMethod reports whether a segment is shaped
// like a gRPC method name by convention: at least two
// alphanumeric characters, starting uppercase, with at
// least one lowercase letter (GetUser, List, Check).
// All-caps or lowercase segments read as REST routes.
func isCamelCaseMethod(segment string) bool {
	if len(segment) < 2 || segment[0] < 'A' || segment[0] > 'Z' {
		return false
	}
	hasLower := false
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		switch {
		case 'a' <= c && c <= 'z':
			hasLower = true
		case ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9'):
		default:
			return false
		}
	}
	return hasLower
}

// sensitiveKeyword returns the first sensitive keyword a
// method name carries at a camel/underscore segment start,
// case-insensitively, or "" when none matches. A keyword
// buried inside an unrelated word (MigrantList,
// Readministration) is not a sensitive method; segment
// spellings (DeleteUser, UserDelete, deleteuser,
// EXPORTDATA) are.
func sensitiveKeyword(rpcMethod string) string {
	segments := methodSegments(rpcMethod)
	for _, keyword := range sensitiveKeywords {
		for _, segment := range segments {
			if strings.HasPrefix(segment, keyword) {
				return keyword
			}
		}
	}
	return ""
}

// methodSegments splits a method name into lower-cased
// camel/underscore/digit-boundary segments.
func methodSegments(name string) []string {
	runes := []rune(name)
	segments := []string{}
	start := -1
	flush := func(end int) {
		if start >= 0 && end > start {
			segments = append(segments,
				strings.ToLower(string(runes[start:end])))
		}
		start = -1
	}
	for i, r := range runes {
		if r == '_' || r == '-' || r == '.' {
			flush(i)
			continue
		}
		if start < 0 {
			start = i
			continue
		}
		prev := runes[i-1]
		boundary := (isLowerOrDigit(prev) && isUpper(r)) ||
			(isUpper(prev) && isUpper(r) && i+1 < len(runes) &&
				isLower(runes[i+1])) ||
			(isLetter(prev) && isDigit(r)) ||
			(isDigit(prev) && isLetter(r))
		if boundary {
			flush(i)
			start = i
		}
	}
	flush(len(runes))
	return segments
}

func isUpper(r rune) bool        { return unicode.IsUpper(r) }
func isLower(r rune) bool        { return unicode.IsLower(r) }
func isDigit(r rune) bool        { return r >= '0' && r <= '9' }
func isLetter(r rune) bool       { return unicode.IsLetter(r) }
func isLowerOrDigit(r rune) bool { return isLower(r) || isDigit(r) }

// pathSegments splits a URL path into its non-empty
// segments. Segments are split on the escaped path and
// unescaped one by one, so exactly one decoding pass
// applies: %44eleteUser is DeleteUser, but an encoded
// slash (%2F) stays inside its segment and cannot
// fabricate a service/method pair (review 2026-12-29).
func pathSegments(parsed *url.URL) []string {
	segments := []string{}
	for _, raw := range strings.Split(parsed.EscapedPath(), "/") {
		// Matrix parameters are stripped before
		// unescaping, so an encoded %3B does not
		// become a parameter separator.
		if i := strings.Index(raw, ";"); i >= 0 {
			raw = raw[:i]
		}
		seg, err := url.PathUnescape(raw)
		if err != nil {
			seg = raw
		}
		// Decoded controls never reach the template
		// or the method name.
		if seg = cleanSegment(seg); seg != "" {
			segments = append(segments, seg)
		}
	}
	return segments
}

// foldSegment folds one segment for display. A segment
// carrying a decoded separator (%2F/%5C) is judged
// joined as well as whole: a token split into short
// chunks by encoded slashes is still one token and
// must not print chunk by chunk.
func foldSegment(seg string) string {
	if strings.ContainsAny(seg, `/\`) {
		joined := strings.NewReplacer("/", "", `\`, "").Replace(seg)
		if models.IsTokenPathSegment(joined) ||
			reviewSecretShaped(joined) ||
			reviewCredentialPair(joined) {
			return "{id}"
		}
	}
	return models.FoldPathSegment(seg)
}

// serviceMethod returns the final two segments as the
// (service, method) pair; either is "" when the path is
// too short to carry it (a content-type-confirmed gRPC
// call on a bare path is still inventoried).
func serviceMethod(segments []string) (string, string) {
	switch {
	case len(segments) >= 2:
		return segments[len(segments)-2], segments[len(segments)-1]
	case len(segments) == 1:
		return "", segments[0]
	default:
		return "", ""
	}
}

// templateOf renders the path template: every segment
// kept (a proxy prefix stays visible), token-shaped
// segments folded. Service/method names are identifiers
// and pass through unchanged.
func templateOf(segments []string) string {
	folded := make([]string, len(segments))
	for i, seg := range segments {
		if reviewIDSegment(seg) || reviewSecretShaped(seg) {
			folded[i] = "{id}"
		} else {
			folded[i] = foldSegment(seg)
		}
	}
	return "/" + strings.Join(folded, "/")
}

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
