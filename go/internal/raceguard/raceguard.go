// Package raceguard is the race-condition /
// limit-overrun surface inventory over recorded
// traffic: the check-then-act class (OWASP API6:2023
// sensitive business flows, and the API4 limit shapes
// where the limit is a balance, a quota or a stock
// count) as seen from traffic alone.
//
// A race needs two requests in flight at once, and a
// recording carries no timestamps, so no offline module
// can observe a race. What traffic alone does show is
// the surface a race would need, and two telltales
// that the guard a race would defeat may not exist:
//
//   - raceguard_duplicate_success: the same identity
//     sent the same method to the same endpoint
//     template with a byte-identical request body and
//     was served 2xx at least twice. Loud: for a
//     one-time operation (redeem, claim, withdraw) the
//     second success is the recorded shape of a guard
//     that did not hold even sequentially. Bodies are
//     compared by hash only; body text is never
//     recorded.
//   - raceguard_no_idempotency_guard: a race-prone
//     mutating endpoint was served 2xx, request
//     headers were captured, and no served hit carried
//     an Idempotency-Key, X-Idempotency-Key, If-Match
//     or If-Unmodified-Since header. Loud: nothing in
//     the request lets the server recognise a replay
//     or a stale read, so a parallel duplicate looks
//     like a second real operation. When headers were
//     not captured (RequestHeaders nil) the guard is
//     unjudgeable and this verdict is never emitted —
//     "not captured" is not "absent".
//   - raceguard_unguarded_surface: a race-prone
//     mutating endpoint was served 2xx and neither
//     loud verdict applies. Quiet inventory, so the
//     operator sees the whole race-prone surface, not
//     only the flagged part of it.
//   - raceguard_refused_only: a race-prone mutating
//     endpoint was seen only refused (every hit 4xx,
//     including the 409/429 shapes a working guard
//     produces) and never served. Quiet: evidence a
//     guard may exist.
//
// An endpoint is race-prone when a path segment, or a
// hyphen/underscore token inside a segment, names a
// one-time, balance, quota or scarcity operation
// (redeem, claim, coupon, transfer, withdraw, refund,
// balance, quota, reserve, stock, vote, checkout,
// wallet, limit, and kin — see raceTokens). Matching
// is exact-token, case-insensitive, never substring,
// so "likely" does not match anything and "like"
// itself is deliberately excluded as too noisy. Only
// mutating methods (POST, PUT, PATCH, DELETE) count:
// a GET on /balance moves nothing.
//
// Counts on an entry describe the whole (method,
// template) group the verdict came from: Hits is every
// recorded race-prone mutating exchange for it,
// Successes the 2xx subset, MaxDuplicates the largest
// number of 2xx responses one identity received for
// one identical request body, HeadersCaptured whether
// any hit in the group carried captured request
// headers.
//
// A verdict is a signal, never a finding: sequential
// duplicates may be legitimate retries, a missing
// idempotency header may be compensated by a
// server-side lock or a unique constraint the traffic
// cannot show, and a refused endpoint may be refusing
// for unrelated reasons. Confirmation needs a parallel
// live probe against owned test accounts plus the
// oracle — exactly what this offline inventory exists
// to aim.
//
// Guardrails: pure and offline, recorded exchanges
// only, no network I/O, inputs never mutated, request
// bodies hashed and never recorded or echoed, header
// presence judged only when headers were captured.
package raceguard

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts emitted by Analyze.
const (
	VerdictDuplicateSuccess   = "raceguard_duplicate_success"
	VerdictNoIdempotencyGuard = "raceguard_no_idempotency_guard"
	VerdictUnguardedSurface   = "raceguard_unguarded_surface"
	VerdictRefusedOnly        = "raceguard_refused_only"
)

// raceTokens name path segments (or hyphen/underscore
// tokens inside a segment) whose operation is one-time,
// balance-moving, quota-bound or scarcity-bound — the
// shapes a check-then-act race or a limit overrun
// abuses. Exact token match, never substring. "like"
// is deliberately absent: too noisy to inventory.
// Compound spellings are covered by the joined-token
// check in isRaceProne: gift-card and gift_card join
// to giftcard, top-up and top_up join to topup, and
// camelCase giftCard/topUp lower-case to the same.
var raceTokens = map[string]bool{
	"redeem": true, "claim": true, "coupon": true,
	"voucher": true, "reward": true, "bonus": true,
	"transfer": true, "withdraw": true,
	"withdrawal": true, "refund": true, "payout": true,
	"balance": true, "quota": true, "credit": true,
	"debit": true, "giftcard": true, "cashback": true,
	"reserve": true, "inventory": true, "stock": true,
	"invite": true, "referral": true, "vote": true,
	"checkout": true, "payment": true, "purchase": true,
	"topup": true, "spend": true, "earn": true,
	"points": true, "wallet": true, "limit": true,
}

// guardHeaders are the request headers that let a
// server recognise a replay (idempotency keys) or a
// stale read (conditional-request preconditions).
// Presence only is judged; values are never read.
var guardHeaders = []string{
	"idempotency-key",
	"x-idempotency-key",
	"if-match",
	"if-unmodified-since",
}

// mutatingMethods are the methods that can move a
// balance, spend a quota or consume a one-time
// operation. Read-only methods are never inventoried.
var mutatingMethods = map[string]bool{
	"POST": true, "PUT": true, "PATCH": true,
	"DELETE": true,
}

// Entry is one race-surface signal for one (method,
// template) pair. Counts describe the whole group;
// see the package comment.
type Entry struct {
	// Host is the canonical authority (scheme://host,
	// default port dropped) the group was recorded on;
	// empty for relative recordings. Groups never merge
	// across hosts: one success per host is not a
	// duplicate success.
	Host            string
	Template        string
	Method          string
	Verdict         string
	Loud            bool
	Identities      []string
	Hits            int
	Successes       int
	MaxDuplicates   int
	Statuses        []int
	HeadersCaptured bool
}

// Detail explains the entry in one sentence, value-free:
// counts, identity labels and statuses only — never a
// request body, a header value or a URL value.
func (e Entry) Detail() string {
	seen := fmt.Sprintf("%d hit(s), %d success(es), identities %s, statuses %s",
		e.Hits, e.Successes, strings.Join(e.Identities, ", "),
		joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictDuplicateSuccess:
		return fmt.Sprintf("one identity was served 2xx up to %d times for a byte-identical request body on a race-prone endpoint; %s; signal only, sequential duplicates may be legitimate retries and only a parallel probe confirms a race",
			e.MaxDuplicates, seen)
	case VerdictNoIdempotencyGuard:
		return fmt.Sprintf("race-prone mutating endpoint served 2xx with captured request headers and no idempotency-key or conditional-request guard header on any served hit; %s; signal only, a server-side lock or unique constraint may still guard it",
			seen)
	case VerdictUnguardedSurface:
		return fmt.Sprintf("race-prone mutating endpoint served 2xx with no loud race signal in the recording (no duplicate success, no captured unguarded request); %s; inventory only, headers captured: %t",
			seen, e.HeadersCaptured)
	case VerdictRefusedOnly:
		return fmt.Sprintf("race-prone mutating endpoint seen only refused (4xx) and never served 2xx; %s; a guard may exist",
			seen)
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

// group accumulates one (method, template) pair.
type group struct {
	host     string
	template string
	method   string

	hits      int
	successes int
	// allRefused stays true while every hit is 4xx; a
	// 2xx, 3xx or 5xx hit clears it, because none of
	// those is evidence a guard refused the operation.
	allRefused bool

	identities map[string]bool
	statuses   map[int]bool

	// headersCaptured: any hit carried captured request
	// headers. servedCaptured / servedGuard judge only
	// served (2xx) hits, because the guard verdict is
	// about requests the server actually honoured.
	headersCaptured bool
	servedCaptured  bool
	servedGuard     bool

	// dupCounts counts 2xx responses per (identity,
	// request-body hash). Hashes only — the body text
	// is never kept.
	dupCounts     map[dupKey]int
	maxDuplicates int
}

type dupKey struct {
	identity string
	hash     [sha256.Size]byte
}

// Analyze inventories the race-prone surface in
// exchanges. Output is deterministic: loud verdicts
// first, then template, method and verdict. At most
// one entry per (method, template, verdict); a group
// with a loud verdict never also gets the quiet
// surface entry.
func Analyze(exchanges []models.Exchange) []Entry {
	type key struct{ host, method, template string }
	groups := map[key]*group{}

	for _, e := range exchanges {
		method := normalizeMethod(e.Method)
		if !mutatingMethods[method] {
			continue
		}
		parsed, err := url.Parse(cleanURL(e.URL))
		if err != nil || !isRaceProne(parsed.Path) {
			continue
		}
		template := templateOf(parsed.Path)
		host := canonicalAuthority(parsed)
		k := key{host, method, template}
		g, ok := groups[k]
		if !ok {
			g = &group{
				host: host, template: template, method: method,
				allRefused: true,
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				dupCounts:  map[dupKey]int{},
			}
			groups[k] = g
		}
		label := normalizeLabel(e.IdentityLabel)
		g.hits++
		g.identities[label] = true
		g.statuses[e.Status] = true
		if e.RequestHeaders != nil {
			g.headersCaptured = true
		}
		if e.Status < 400 || e.Status > 499 {
			g.allRefused = false
		}
		if e.Status < 200 || e.Status > 299 {
			continue
		}
		g.successes++
		if e.RequestHeaders != nil {
			g.servedCaptured = true
			if hasGuardHeader(e.RequestHeaders) {
				g.servedGuard = true
			}
		}
		dk := dupKey{label, sha256.Sum256([]byte(e.RequestBody))}
		g.dupCounts[dk]++
		if g.dupCounts[dk] > g.maxDuplicates {
			g.maxDuplicates = g.dupCounts[dk]
		}
	}

	out := []Entry{}
	for _, g := range groups {
		base := Entry{
			Host:            g.host,
			Template:        g.template,
			Method:          g.method,
			Identities:      sortedKeys(g.identities),
			Hits:            g.hits,
			Successes:       g.successes,
			MaxDuplicates:   g.maxDuplicates,
			Statuses:        sortedInts(g.statuses),
			HeadersCaptured: g.headersCaptured,
		}
		if g.successes == 0 {
			// Never served: only an all-4xx group is
			// refused-only evidence. A group of 3xx/5xx
			// hits says nothing about a guard.
			if g.allRefused {
				en := cloneEntry(base)
				en.Verdict = VerdictRefusedOnly
				out = append(out, en)
			}
			continue
		}
		loud := false
		if g.maxDuplicates >= 2 {
			en := cloneEntry(base)
			en.Verdict = VerdictDuplicateSuccess
			en.Loud = true
			out = append(out, en)
			loud = true
		}
		// Headers not captured on any served hit means
		// the guard is unjudgeable, never absent.
		if g.servedCaptured && !g.servedGuard {
			en := cloneEntry(base)
			en.Verdict = VerdictNoIdempotencyGuard
			en.Loud = true
			out = append(out, en)
			loud = true
		}
		if !loud {
			en := cloneEntry(base)
			en.Verdict = VerdictUnguardedSurface
			out = append(out, en)
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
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

// normalizeLabel folds identity-label padding: format
// characters (zero-width, bidi) drop, controls and
// whitespace break fields, first field wins. Case is
// preserved (Alice and alice stay distinct) and the
// empty label stays its own identity.
func normalizeLabel(label string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, label)
	if fields := strings.Fields(cleaned); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// normalizeMethod upper-cases and drops whitespace and
// controls, keeping token characters: " post " and
// "P OST" are POST, "POST2" stays POST2.
func normalizeMethod(method string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(method) {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// cleanURL applies browser URL spelling rules that
// affect path identity: tabs/newlines strip, and
// backslashes are path separators for special schemes.
func cleanURL(raw string) string {
	raw = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(raw)
	if i := strings.Index(raw, "://"); i >= 0 {
		raw = raw[:i+3] + strings.ReplaceAll(raw[i+3:], `\`, "/")
	}
	return raw
}

// canonicalAuthority renders scheme://host with the
// host lower-cased, percent-decoded, trailing dot
// dropped, loopback spellings folded and only the
// scheme's default port dropped. Relative recordings
// yield "".
func canonicalAuthority(u *url.URL) string {
	if u.Host == "" {
		return ""
	}
	host := u.Hostname()
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if isLoopbackHost(host) {
		host = "localhost"
	}
	authority := host
	if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	if port := u.Port(); port != "" && !isDefaultPort(u.Scheme, port) {
		authority += ":" + port
	}
	if u.Scheme == "" {
		return "//" + authority
	}
	return strings.ToLower(u.Scheme) + "://" + authority
}

func isDefaultPort(scheme, port string) bool {
	switch strings.ToLower(scheme) {
	case "http", "ws":
		return port == "80"
	case "https", "wss":
		return port == "443"
	}
	return false
}

func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	// inet_aton spellings of 127.0.0.1.
	switch host {
	case "127.1", "2130706433", "0x7f000001", "0177.0.0.1", "127.0.1":
		return true
	}
	return false
}

// cleanSegments splits a path into judged segments:
// matrix parameters (";jsessionid=...") strip, dot
// segments resolve, empty segments drop.
func cleanSegments(path string) []string {
	var out []string
	for _, seg := range strings.Split(path, "/") {
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			seg = seg[:i]
		}
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			continue
		}
		out = append(out, seg)
	}
	return out
}

// hasGuardHeader reports whether captured request
// headers carry any replay/stale-read guard header.
//
// The name must match exactly (ASCII case aside): a
// whitespace-padded name (" Idempotency-Key",
// "Idempotency-Key ") is NOT a guard. Padding is not
// valid in an HTTP field name (RFC 9110 field-line
// grammar has no whitespace before the colon, and a
// leading space is the obsolete line-folding shape), so
// whether the server honoured such a header is exactly
// what cannot be assumed — a strict server ignores or
// rejects it, a lenient one trims it. This verdict is a
// signal, so the uncertain shape stays loud
// (no-idempotency-guard) rather than silently
// suppressing it, the same stance smuggleguard takes
// for padded framing names. That is deliberately
// stricter than models.HasHeader, whose trimming suits
// presence/value lookup in inventory modules; here the
// padding itself is the evidence being judged.
func hasGuardHeader(headers []models.HeaderRecord) bool {
	for _, h := range headers {
		if !h.Present {
			continue
		}
		for _, name := range guardHeaders {
			if asciiEqualFold(h.Name, name) {
				return true
			}
		}
	}
	return false
}

// asciiEqualFold is exact-length ASCII case folding:
// unicode fold lookalikes (e.g. the Kelvin sign for k)
// are not the canonical header name.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// isRaceProne reports whether any path segment names a
// race-prone operation: the segment itself, a
// hyphen/underscore token inside it, or the segment's
// tokens joined (gift-card -> giftcard, top-up ->
// topup), all case-insensitive exact matches.
func isRaceProne(path string) bool {
	for _, seg := range cleanSegments(path) {
		if seg == "" {
			continue
		}
		toks := tokens(seg)
		for _, tok := range toks {
			if raceTokens[tok] {
				return true
			}
		}
		if len(toks) > 1 && raceTokens[strings.Join(toks, "")] {
			return true
		}
	}
	return false
}

// tokens splits a path segment into matchable tokens
// on "-" and "_", lowercased.
func tokens(segment string) []string {
	return strings.FieldsFunc(strings.ToLower(segment), func(r rune) bool {
		return r == '-' || r == '_'
	})
}

// templateOf collapses ID-shaped segments of a URL
// path to {id} and folds token-shaped segments, so
// one entry covers every object of a race-prone
// endpoint.
func templateOf(path string) string {
	segments := []string{}
	for _, seg := range cleanSegments(path) {
		if models.IsTokenPathSegment(seg) {
			segments = append(segments, "{redacted}")
		} else if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

// isIDShaped reports whether a segment looks like an
// object identifier: a UUID, a 24-hex ObjectId, or a
// plain number. Token-shaped segments are not IDs.
func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg) || models.IsOpaqueIDSegment(seg)
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedInts(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

func cloneEntry(e Entry) Entry {
	e.Identities = append([]string{}, e.Identities...)
	e.Statuses = append([]int{}, e.Statuses...)
	return e
}
