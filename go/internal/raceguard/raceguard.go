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

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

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
	// Cashout is withdraw/payout vocabulary (2026-12-29b).
	"cashout": true,
	// Plural/booking spellings (2026-12-29c).
	"coupons": true, "vouchers": true, "rewards": true,
	"refunds": true, "withdrawals": true, "payouts": true,
	"transfers": true, "reservations": true, "reservation": true,
	"bookings": true, "booking": true, "giftcards": true,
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
	e.Hits = reviewClampNonNeg(e.Hits)
	e.Successes = reviewClampNonNeg(e.Successes)
	if e.Successes > e.Hits {
		e.Successes = e.Hits
	}
	e.MaxDuplicates = reviewClampNonNeg(e.MaxDuplicates)
	e.Statuses = reviewCleanStatuses(e.Statuses)
	ids := reviewDedupeLabels(e.Identities)
	seen := fmt.Sprintf("%d hit(s), %d success(es), identities %s, statuses %s",
		e.Hits, e.Successes, strings.Join(ids, ", "),
		joinStatuses(e.Statuses))
	switch {
	case e.Verdict == VerdictDuplicateSuccess && e.MaxDuplicates >= 2 && e.Successes >= 2:
		return fmt.Sprintf("one identity was served 2xx up to %d times for a byte-identical request body on a race-prone endpoint; %s; signal only, sequential duplicates may be legitimate retries and only a parallel probe confirms a race",
			e.MaxDuplicates, seen)
	case e.Verdict == VerdictNoIdempotencyGuard && e.Successes > 0 && e.HeadersCaptured:
		return fmt.Sprintf("race-prone mutating endpoint served 2xx with captured request headers and no idempotency-key or conditional-request guard header on any served hit; %s; signal only, a server-side lock or unique constraint may still guard it",
			seen)
	case e.Verdict == VerdictUnguardedSurface && e.Successes > 0:
		return fmt.Sprintf("race-prone mutating endpoint served 2xx with no loud race signal in the recording (no duplicate success, no captured unguarded request); %s; inventory only, headers captured: %t",
			seen, e.HeadersCaptured)
	case e.Verdict == VerdictRefusedOnly && e.Successes == 0 && len(e.Statuses) > 0 && allRefusedStatuses(e.Statuses):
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
		parsed, err := url.Parse(cleanURL(e.URL))
		if err != nil || !isRaceProne(parsed.Path) {
			continue
		}
		method := effectiveMethod(e, parsed)
		if !mutatingMethods[method] {
			continue
		}
		template := templateOf(parsed.Path)
		host, ok := canonicalAuthority(parsed)
		if !ok {
			continue
		}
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
		// The query string is part of the operation's
		// identity: redeem?coupon=AAA and ?coupon=BBB
		// are two operations, not a replay, however
		// identical their bodies (2026-12-28). Only
		// the hash is kept; values never print.
		dk := dupKey{label, sha256.Sum256([]byte(
			canonicalQuery(parsed.RawQuery) + "\x00" + e.RequestBody))}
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
// characters (zero-width, bidi, variation selectors)
// drop, fullwidth/homoglyph lookalikes fold to the
// Latin letter they imitate, controls and whitespace
// break fields, first field wins. Case is preserved
// (Alice and alice stay distinct) and the empty label
// stays its own identity. Secret- or email-shaped
// labels, and labels over 128 runes, render as
// {redacted}~hash so distinct labels stay distinct
// records without printing the value.
func normalizeLabel(label string) string {
	cleaned := strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ' '
		}
		return foldLookalikeRune(r)
	}, label)
	if fields := strings.Fields(cleaned); len(fields) > 0 {
		return displayLabel(fields[0])
	}
	return ""
}

// displayLabel redacts a label that is secret- or
// email-shaped or overlong; ordinary labels pass
// through with format/control characters stripped.
func displayLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if isFormatRune(r) || unicode.IsControl(r) {
			return -1
		}
		return foldLookalikeRune(r)
	}, label)
	if containsSecretShape(label) || isEmailShaped(label) ||
		strings.ContainsAny(label, ",;") ||
		len([]rune(label)) > 128 {
		sum := sha256.Sum256([]byte(label))
		return fmt.Sprintf("{redacted}~%x", sum[:4])
	}
	return label
}

// normalizeMethod upper-cases and drops whitespace and
// controls, keeping token characters: " post " and
// "P OST" are POST, "POST2" stays POST2. Fullwidth and
// homoglyph spellings fold first.
func normalizeMethod(method string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(method) {
		r = foldLookalikeRune(r)
		if unicode.IsSpace(r) || unicode.IsControl(r) || isFormatRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// canonicalQuery renders a raw query order-insensitively
// for duplicate hashing: pairs percent-decoded and
// sorted, method-tunnelling parameters dropped (the
// effective method already carries them). The result is
// only ever hashed, never recorded.
func canonicalQuery(raw string) string {
	var pairs []string
	for _, pair := range strings.FieldsFunc(raw,
		func(r rune) bool { return r == '&' || r == ';' }) {
		k, v, _ := strings.Cut(pair, "=")
		if key, err := url.QueryUnescape(k); err == nil {
			if strings.EqualFold(key, "_method") ||
				strings.EqualFold(key, "method_override") {
				continue
			}
			k = key
		}
		if val, err := url.QueryUnescape(v); err == nil {
			v = val
		}
		pairs = append(pairs, k+"\x00"+v)
	}
	sort.Strings(pairs)
	return strings.Join(pairs, "\x01")
}

// effectiveMethod applies method tunnelling: a safe
// recorded verb carrying _method/method_override (or
// the override headers) naming a mutating verb is
// that verb, and POST tunnelling PUT/PATCH/DELETE
// groups under the tunnelled verb. Safe or junk
// overrides change nothing.
func effectiveMethod(e models.Exchange, parsed *url.URL) string {
	method := normalizeMethod(e.Method)
	override := ""
	for _, pair := range strings.FieldsFunc(parsed.RawQuery,
		func(r rune) bool { return r == '&' || r == ';' }) {
		k, v, found := strings.Cut(pair, "=")
		if !found {
			continue
		}
		key, err := url.QueryUnescape(k)
		if err != nil {
			continue
		}
		if strings.EqualFold(key, "_method") ||
			strings.EqualFold(key, "method_override") {
			if val, err := url.QueryUnescape(v); err == nil {
				// First mutating candidate wins; a
				// safe/junk spelling never blocks a
				// real override behind it (2026-12-28,
				// mirroring workflow's pinned rule).
				if candidate := normalizeMethod(val); mutatingMethods[candidate] &&
					!mutatingMethods[override] {
					override = candidate
				}
			}
		}
	}
	if !mutatingMethods[override] {
		for _, h := range e.RequestHeaders {
			if h.Present && (asciiEqualFold(h.Name, "x-http-method-override") ||
				asciiEqualFold(h.Name, "x-method-override") ||
				asciiEqualFold(h.Name, "x-http-method")) {
				// Every comma-separated part, as
				// workflow judges it (2026-12-28): a
				// combined "GET, DELETE" line must not
				// hide the tunnelled verb behind its
				// safe first part.
				for _, part := range strings.Split(h.Value, ",") {
					if candidate := normalizeMethod(part); mutatingMethods[candidate] {
						override = candidate
						break
					}
				}
				if mutatingMethods[override] {
					break
				}
			}
		}
	}
	if !mutatingMethods[override] {
		return method
	}
	if method == "GET" || method == "HEAD" || method == "POST" {
		return override
	}
	return method
}

// isFormatRune reports format/bidi/variation
// characters that never carry route or identity
// meaning and only split aggregation or spoof reports.
func isFormatRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) ||
		(r >= 0xfe00 && r <= 0xfe0f) || r == 0x034f
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'χ': 'x',
}

// foldLookalikeRune folds fullwidth ASCII and
// Cyrillic/Greek lookalikes to the Latin letter they
// imitate (the shadow/exposure anti-spoof direction).
func foldLookalikeRune(r rune) rune {
	if r >= 0xff01 && r <= 0xff5e {
		return r - 0xfee0
	}
	if r == 0x3000 {
		return ' '
	}
	if folded, ok := homoglyphs[r]; ok {
		return folded
	}
	return reviewFoldRune(r)
}

func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		return foldLookalikeRune(r)
	}, s)
}

var secretPrefixes = []string{
	"sk-live-", "sk-proj-", "sk-", "sk_live", "rk_live",
	"whsec_", "npm_", "hf_", "pypi-", "xoxe-",
	"ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-",
	"xoxp-", "xoxa-", "xoxs-", "AIza", "AKIA", "ASIA",
	"password=", "passwd=", "token=", "secret=",
}

// containsSecretShape reports whether s carries a
// credential prefix anywhere, or a token-shaped field
// (split on whitespace and /:\|,;).
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lower, strings.ToLower(prefix)) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`/\:|,;`, r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func isEmailShaped(s string) bool {
	at := strings.Index(s, "@")
	return at > 0 && at < len(s)-1
}

// cleanURL applies browser URL spelling rules that
// affect path identity: tabs/newlines strip, and
// backslashes are path separators for special schemes.
func cleanURL(raw string) string {
	raw = wsStripReplacer.Replace(raw)
	if i := strings.Index(raw, "://"); i >= 0 {
		raw = raw[:i+3] + strings.ReplaceAll(raw[i+3:], `\`, "/")
	}
	return raw
}

// canonicalAuthority renders scheme://host with the
// host lower-cased, percent-decoded, lookalikes
// folded, trailing dots dropped, loopback spellings
// folded, token-shaped host labels redacted and only
// the scheme's default port dropped (ports compare
// numerically, so :0443 is :443). Relative recordings
// yield "". An out-of-range port is a malformed
// recording: ok is false and the exchange is skipped.
func canonicalAuthority(u *url.URL) (string, bool) {
	if u.Host == "" {
		return "", true
	}
	host := u.Hostname()
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = foldLookalikes(strings.TrimRight(strings.ToLower(host), "."))
	host = decodePunycodeHost(host)
	if isLoopbackHost(host) {
		host = "localhost"
	} else if !strings.Contains(host, ":") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if containsSecretShape(label) {
				labels[i] = "{redacted}"
			}
		}
		host = strings.Join(labels, ".")
	}
	authority := host
	if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n > 65535 {
			return "", false
		}
		if !isDefaultPort(u.Scheme, strconv.Itoa(n)) {
			authority += ":" + strconv.Itoa(n)
		}
	}
	if u.Scheme == "" {
		return "//" + authority, true
	}
	return strings.ToLower(u.Scheme) + "://" + authority, true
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
// on "-", "_" and ":" (the Google colon custom-method
// shape /coupons/42:redeem), lookalikes folded,
// lowercased. Slash/backslash separators split too:
// folding turns the fullwidth spellings (api／redeem)
// into ASCII separators, and the unicode division
// slash some stacks normalise (searchfilter's set)
// must not glue the token either (2026-12-28).
func tokens(segment string) []string {
	return strings.FieldsFunc(
		strings.ToLower(foldLookalikes(segment)), func(r rune) bool {
			return r == '-' || r == '_' || r == ':' ||
				r == '/' || r == '\\' || r == '∕' || r == '⧵'
		})
}

// templateOf collapses ID-shaped segments of a URL
// path to {id} and folds token-shaped segments, so
// one entry covers every object of a race-prone
// endpoint. Control/format characters strip first
// (percent-encoded newline or bidi in a segment is
// report injection, not route structure), credential
// colon/name=value pairs fold, and segments over 128
// runes fold whole.
func templateOf(path string) string {
	segments := []string{}
	for _, seg := range cleanSegments(path) {
		seg = strings.Map(func(r rune) rune {
			if isFormatRune(r) || unicode.IsControl(r) {
				return -1
			}
			return r
		}, seg)
		switch {
		case len([]rune(seg)) > 128:
			segments = append(segments, "{redacted}")
		case credentialPairSegment(seg):
			segments = append(segments, "{redacted}")
		case models.IsTokenPathSegment(seg):
			segments = append(segments, "{redacted}")
		case isIDShaped(seg):
			segments = append(segments, "{id}")
		default:
			segments = append(segments, reviewSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

var credentialNames = map[string]bool{
	"user": true, "username": true, "password": true,
	"passwd": true, "root": true, "token": true,
	"secret": true, "auth": true, "session": true,
	"apikey": true, "api_key": true, "access_token": true,
}

// credentialPairSegment reports a "name:value" or
// "name=value" segment whose name is credential-
// bearing or whose value is secret-shaped. Plain word
// pairs (en:us, admin:panel) stay structure.
func credentialPairSegment(seg string) bool {
	for _, sep := range []byte{':', '='} {
		if i := strings.IndexByte(seg, sep); i > 0 {
			name := strings.ToLower(seg[:i])
			value := seg[i+1:]
			if credentialNames[name] || containsSecretShape(value) {
				return true
			}
		}
	}
	return false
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

func allRefusedStatuses(statuses []int) bool {
	for _, s := range statuses {
		if s < 400 || s > 499 {
			return false
		}
	}
	return true
}
