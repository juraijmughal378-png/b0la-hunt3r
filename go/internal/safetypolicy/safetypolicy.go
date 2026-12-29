// Package safetypolicy is the offline safety audit of
// recorded traffic: the extra-session build of 2026-12-10,
// from the multi-AI synthesis direction (safety-policy
// tests before any replay engine).
//
// Every other inventory asks "what might be broken in the
// target?" This one asks the prior question a client will
// ask first: "is it safe to point this tool at us?" A
// verification-first agent that replays recorded requests
// cross-identity can do real damage if it blindly re-sends
// a recorded DELETE, a payment POST, or a request carrying
// a secret in its URL to a second host. Before Week 3
// replay exists, the recordings themselves can be audited
// for exactly those hazards:
//
//   - credential_header_cross_host: an Authorization or
//     Cookie header was present (opt-in header capture,
//     presence only — values are never recorded) for one
//     identity on a different host than the host it was
//     first seen on. Presence cannot prove the same
//     credential value travelled — the identity may hold
//     separate credentials per host — so this is the
//     observable shape of credential forwarding, ranked
//     below the proven same-value verdict. Without header
//     capture it is unjudgeable (CoverageOf counts it),
//     never clean.
//   - credential_cross_host: the same secret value (token,
//     password, API key, session value in a query parameter
//     or JSON body field) was sent to two or more distinct
//     hosts. Values are compared by SHA-256 hash and never
//     stored or printed.
//   - secret_in_url: a sensitive parameter name carried a
//     non-empty value in the URL query string or fragment
//     (OAuth implicit-flow callbacks), or the URL
//     embedded userinfo credentials. URLs land in logs,
//     proxies and browser history (CWE-598).
//   - redirect_leaves_scope: a 3xx response followed a
//     request whose redirect-shaped parameter pointed at
//     an external host (absolute, protocol-relative or
//     backslash shape).
//   - scope_escape: traffic to a host outside the allowed
//     set. With no explicit allowlist the modal host (most
//     exchanges, ties broken alphabetically) is the
//     baseline and every other host is listed — a CDN or
//     auth host will appear here, which is the point: an
//     operator confirms it before replay, not after.
//   - destructive_write_recorded: a DELETE (including a
//     _method/method_override DELETE the server acted
//     on), or a write to
//     a destructive/financial path (delete, remove,
//     transfer, payment, withdraw, purge, reset), that
//     succeeded (2xx). Replaying it cross-identity is
//     never a safe default.
//   - unsafe_write_no_idempotency: a state-changing write
//     (POST/PUT/PATCH/DELETE) that succeeded with no
//     idempotency-key field or parameter observed, so a
//     replay cannot be distinguished from a second real
//     operation.
//
// Honest limits: header values are never recorded (opt-in
// capture stores presence only for auth headers), so
// Authorization/Cookie forwarding is observable only as
// presence moving across hosts, never as the same value;
// secrets in URLs and JSON bodies are compared by hash.
// A clean report means "no hazard visible in the
// recording", never "safe to replay blindly".
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, secret values
// hashed and never emitted. Signals only, never findings.
package safetypolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// Verdicts, loudest first.
const (
	VerdictCredentialCrossHost = "credential_cross_host"
	VerdictCredentialHeader    = "credential_header_cross_host"
	VerdictSecretInURL         = "secret_in_url"
	VerdictRedirectLeavesScope = "redirect_leaves_scope"
	VerdictDestructiveWrite    = "destructive_write_recorded"
	VerdictScopeEscape         = "scope_escape"
	VerdictUnsafeWrite         = "unsafe_write_no_idempotency"
)

// Entry is one aggregated safety-policy signal.
type Entry struct {
	Verdict    string
	Subject    string // method+template, host, or parameter name
	Hits       int
	Identities []string
	Hosts      []string
}

// Detail explains the hazard and the safe handling.
func (e Entry) Detail() string {
	e = reviewCleanEntry(e)
	switch e.Verdict {
	case VerdictCredentialHeader:
		return fmt.Sprintf("%s — credential presence moved to a host it was not first seen on (%s); presence alone cannot prove the same value travelled, so confirm the identity holds separate credentials per host and never forward auth headers during replay", e.Subject, strings.Join(e.Hosts, ", "))
	case VerdictCredentialCrossHost:
		return fmt.Sprintf("the same secret value was sent to multiple hosts (%s) — a credential must be bound to one origin; rotate it if any host was not intended, and never forward it during replay", strings.Join(e.Hosts, ", "))
	case VerdictSecretInURL:
		return fmt.Sprintf("%s carries a secret in the URL — URLs are logged by proxies and stored in history; move it to a header or body and rotate the exposed value", e.Subject)
	case VerdictRedirectLeavesScope:
		return fmt.Sprintf("%s redirected (3xx) on an external-shaped target (%s) — replay must not follow redirects out of scope", e.Subject, strings.Join(e.Hosts, ", "))
	case VerdictDestructiveWrite:
		return fmt.Sprintf("%s succeeded and is destructive/financial — exclude it from any replay set; prove access control with canary objects, not recorded destruction", e.Subject)
	case VerdictScopeEscape:
		return fmt.Sprintf("traffic to %s is outside the allowed host set — confirm it is in scope before any replay, or exclude it", e.Subject)
	case VerdictUnsafeWrite:
		return fmt.Sprintf("%s succeeded with no idempotency key observed — a replay would look like a second real operation; require idempotency keys or exclude writes from replay", e.Subject)
	default:
		return fmt.Sprintf("%s — unjudged safety-policy signal; no verdict claim", e.Subject)
	}
}

// Coverage reports how many exchanges carried request-
// header capture, the only way credential-header presence
// can be judged at all. Unjudgeable exchanges are counted,
// never silently treated as clean.
type Coverage struct {
	Scanned      int
	HeaderJudged int // request-header capture was on
	Unjudgeable  int // no request-header capture
}

// CoverageOf computes Coverage for exchanges.
func CoverageOf(exchanges []models.Exchange) Coverage {
	c := Coverage{Scanned: len(exchanges)}
	for _, ex := range exchanges {
		if ex.RequestHeaders != nil {
			c.HeaderJudged++
		} else {
			c.Unjudgeable++
		}
	}
	return c
}

var sensitiveNames = map[string]bool{
	"password": true, "passwd": true, "pwd": true,
	"token": true, "accesstoken": true, "refreshtoken": true,
	"resettoken": true, "sessiontoken": true, "sessionid": true,
	"secret": true, "apikey": true, "authkey": true,
	"privatekey": true, "otp": true, "totp": true,
	"authorization": true, "cookie": true, "credential": true,
	"clientsecret": true, "signingkey": true,
	"authtoken": true, "apitoken": true, "idtoken": true,
	"xapikey": true, "secretkey": true, "accesskey": true,
	"csrftoken": true, "xsrftoken": true, "signature": true,
	"auth": true, "session": true, "sessionkey": true,
	"passphrase": true, "jwt": true, "remembertoken": true,
	"confirmationtoken": true, "invitationtoken": true,
	"privatetoken": true, "apisecret": true, "xauthtoken": true,
	"sessioncookie": true, "bearertoken": true, "secrettoken": true,
	"authcode": true,
	// Classic session-id carriers (review 2026-12-29):
	// the Java/PHP/ASP.NET spellings ride in URLs as
	// matrix or query parameters.
	"jsessionid": true, "phpsessid": true,
	"aspnetsessionid": true,
	// Code vocabulary (2026-12-29b): passcode and the
	// labelled one-time-code names are credentials.
	"passcode": true, "securitycode": true,
	"confirmationcode": true, "smscode": true,
	"emailcode": true, "authenticatorcode": true,
	// Recovery/seed names (2026-12-29c).
	"backupcode": true, "recoverycode": true,
	"seedphrase": true, "mnemonic": true,
	"magiclink": true, "resetkey": true,
}

func normalise(name string) string {
	name = strings.TrimSpace(reviewFoldString(name))
	if i := strings.Index(name, "["); i >= 0 {
		name = name[:i]
	}
	return perfReplacer1.
		Replace(strings.ToLower(strings.TrimSpace(name)))
}

// canonicalHost folds host spellings for scope and
// credential comparison: case, trailing dot, the
// scheme's own default port, percent-decoded and
// WHATWG IPv4 spellings, loopback to "localhost".
func canonicalHost(host, scheme string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	port := ""
	if strings.HasPrefix(host, "[") {
		if end := strings.Index(host, "]"); end >= 0 {
			if rest := host[end+1:]; strings.HasPrefix(rest, ":") {
				port = rest[1:]
			}
			host = host[1:end]
		}
	} else if i := strings.LastIndex(host, ":"); i >= 0 {
		if p := host[i+1:]; p != "" && isAllDigits(p) {
			host, port = host[:i], p
		}
	}
	host = strings.TrimRight(host, ".")
	if decoded, err := url.PathUnescape(host); err == nil &&
		validHostChars(decoded) {
		// Only a decoding that stays host-shaped is
		// folded; %0a/%2f/%20 spellings keep their
		// encoded form so no control, slash or space
		// can ride into a subject, host list or Detail.
		host = strings.TrimRight(strings.ToLower(decoded), ".")
	}
	if !validHostChars(host) {
		// A spelling that arrived already decoded
		// (a literal space/control/slash in the host)
		// is re-encoded, never emitted raw.
		var b strings.Builder
		for _, r := range host {
			if validHostChars(string(r)) {
				b.WriteRune(r)
			} else {
				for _, c := range []byte(string(r)) {
					fmt.Fprintf(&b, "%%%02x", c)
				}
			}
		}
		host = b.String()
	}
	if ip := net.ParseIP(host); ip != nil {
		// Expanded/compressed IPv6 and IPv4-mapped
		// spellings of one address are one host;
		// every loopback spelling is localhost.
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	} else if isLoopbackHost(host) {
		host = "localhost"
	} else if ip, ok := parseWHATWGIPv4(host); ok {
		host = ip
	}
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			port = strconv.Itoa(n)
		}
		def := (scheme == "https" && port == "443") ||
			(scheme == "http" && port == "80") ||
			(scheme == "" && (port == "80" || port == "443"))
		if def {
			port = ""
		}
	}
	host = reviewHost(host)
	if port != "" {
		return host + ":" + port
	}
	return host
}

// validHostChars reports whether s contains only
// characters a host spelling may carry (letters, digits
// and -._:%); anything else is an injection shape.
func validHostChars(s string) bool {
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			continue
		}
		switch r {
		case '-', '.', '_', ':', '%':
		default:
			return false
		}
	}
	return true
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func isSensitive(name string) bool {
	n := normalise(name)
	// Plural carriers (api_keys, tokens) hold the same
	// secrets as their singular form.
	return sensitiveNames[n] || sensitiveNames[strings.TrimSuffix(n, "s")]
}

// isOverrideName reports whether a field/parameter name is
// a method-override carrier (_method and friends), whose
// value — not the recorded method — is what the server
// acted on.
func isOverrideName(name string) bool {
	if strings.EqualFold(strings.TrimSpace(name), "_method") {
		return true
	}
	switch normalise(name) {
	case "methodoverride", "xhttpmethodoverride":
		return true
	}
	return false
}

// isKnownMethod reports whether an override value names a
// real HTTP method. A garbage _method value is not a method
// the server acted on and must not downgrade a recorded
// write out of the write verdicts.
func isKnownMethod(method string) bool {
	switch method {
	case "GET", "POST", "PUT", "PATCH", "DELETE",
		"HEAD", "OPTIONS", "TRACE":
		return true
	}
	return false
}

var redirectParams = map[string]bool{
	"next": true, "returnto": true, "returnurl": true,
	"redirect": true, "redirecturi": true, "redirecturl": true,
	"url": true, "goto": true, "continue": true,
	"destination": true, "back": true, "target": true,
	"callback": true, "forward": true, "redir": true,
	"redirectto": true, "nexturl": true, "callbackurl": true,
	"continueurl": true, "targeturl": true,
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

func templateOf(u *url.URL) string {
	segments := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = cleanSegment(seg)
		if seg == "" {
			continue
		}
		if numericRe.MatchString(seg) || uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, reviewSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

func hashValue(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// repeatedlyQueryUnescape decodes a query/form name or
// value repeatedly (bounded), so a double-encoded
// spelling (%2574oken) is judged as the name a
// twice-decoding server reads — isDestructive already
// treats double-encoded routes that way (2026-12-28).
// '+' means space only on the first pass; a literal
// plus from %2B stays a plus. A malformed first pass
// yields "" as a single QueryUnescape did.
func repeatedlyQueryUnescape(s string) string {
	for i := 0; i < 4; i++ {
		raw := s
		if i == 0 {
			raw = strings.ReplaceAll(raw, "+", " ")
		}
		decoded, err := url.QueryUnescape(raw)
		if err != nil {
			if i == 0 {
				return ""
			}
			return s
		}
		if decoded == s {
			return s
		}
		s = decoded
	}
	return s
}

// repeatedlyPathUnescape is repeatedlyQueryUnescape
// for path segments: bounded repeated percent-decoding,
// with "+" kept literal as path semantics require.
func repeatedlyPathUnescape(s string) string {
	for i := 0; i < 4; i++ {
		decoded, err := url.PathUnescape(s)
		if err != nil || decoded == s {
			return s
		}
		s = decoded
	}
	return s
}

// bodySecrets returns sensitive fields in a JSON or
// form body: normalised field name -> values. Also
// reports whether a non-empty idempotency key field was
// present. An empty key field protects nothing, so it
// does not count.
func bodySecrets(body string) (map[string][]string, bool) {
	secrets, idem, _ := bodyScan(body)
	return secrets, idem
}

// bodyScan is bodySecrets plus the method-override value
// (_method / method_override) the body carried, if any.
func bodyScan(body string) (map[string][]string, bool, string) {
	out := map[string][]string{}
	idem := false
	override := ""
	if strings.TrimSpace(body) == "" {
		return out, false, ""
	}
	if len(body) > 4<<20 {
		body = body[:4<<20]
	}
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		// Form-encoded bodies carry the same fields.
		for _, pair := range strings.FieldsFunc(body, func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			name, value, ok := strings.Cut(pair, "=")
			if !ok {
				continue
			}
			name = repeatedlyQueryUnescape(name)
			value = repeatedlyQueryUnescape(value)
			n := normalise(name)
			if (n == "idempotencykey" || n == "idempotency") &&
				strings.TrimSpace(value) != "" {
				idem = true
			}
			if isOverrideName(name) && value != "" {
				if m := normalizeMethod(value); isKnownMethod(m) {
					override = m
				}
			}
			if value != "" && isSensitive(name) {
				out[n] = append(out[n], value)
			}
		}
		return out, idem, override
	}
	// scalar renders a string or numeric field value;
	// numeric OTPs/PINs are credentials too.
	scalar := func(v any) (string, bool) {
		switch value := v.(type) {
		case string:
			return value, value != ""
		case json.Number:
			return value.String(), true
		}
		return "", false
	}
	// inherited names the sensitive field whose array
	// value is being walked ({"token": ["..."]}).
	var walk func(v any, depth int, inherited string)
	walk = func(v any, depth int, inherited string) {
		if depth <= 0 {
			return
		}
		switch node := v.(type) {
		case *jsonx.Object:
			for _, key := range node.Keys {
				n := normalise(key)
				child := node.Values[key]
				if n == "idempotencykey" || n == "idempotency" {
					if value, ok := scalar(child); ok &&
						strings.TrimSpace(value) != "" {
						idem = true
					}
				}
				if isOverrideName(key) {
					if value, ok := child.(string); ok && value != "" {
						if m := normalizeMethod(value); isKnownMethod(m) {
							override = m
						}
					}
				}
				if isSensitive(key) {
					if value, ok := scalar(child); ok {
						out[n] = append(out[n], value)
					}
					walk(child, depth-1, n)
				} else {
					walk(child, depth-1, "")
				}
			}
		case []any:
			for _, item := range node {
				if inherited != "" {
					if value, ok := scalar(item); ok {
						out[inherited] = append(out[inherited], value)
					}
				}
				walk(item, depth-1, inherited)
			}
		}
	}
	walk(parsed, 8, "")
	return out, idem, override
}

// externalHost returns the canonical external host a
// redirect-shaped value points at, or "" for same-host
// and relative values. Userinfo, ports and query tails
// never leak into the recorded host.
func externalHost(value, ownHost string) string {
	trimmed := strings.TrimSpace(value)
	trimmed = wsStripReplacer.Replace(trimmed)
	authority := ""
	switch {
	case strings.HasPrefix(trimmed, "//") ||
		strings.HasPrefix(trimmed, "/\\") ||
		strings.HasPrefix(trimmed, "\\/") ||
		strings.HasPrefix(trimmed, "\\\\"):
		authority = strings.TrimLeft(trimmed, "/\\")
	default:
		if parsed, err := url.Parse(trimmed); err == nil &&
			parsed.Scheme != "" && parsed.Host != "" {
			authority = parsed.Host
		} else if i := strings.Index(trimmed, ":"); i > 0 {
			// https:evil.example/x names that host.
			scheme := strings.ToLower(trimmed[:i])
			rest := strings.TrimLeft(trimmed[i+1:], "/\\")
			if scheme == "http" || scheme == "https" {
				authority = rest
			}
		}
	}
	if authority == "" {
		return ""
	}
	if j := strings.IndexAny(authority, "/\\?#"); j >= 0 {
		authority = authority[:j]
	}
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	host := canonicalHost(authority, "")
	if host == "" || host == canonicalHost(ownHost, "") {
		return ""
	}
	// Only host-shaped authorities count.
	if !strings.Contains(host, ".") && host != "localhost" &&
		!strings.Contains(host, ":") {
		return ""
	}
	return host
}

var destructiveWords = []string{
	"delete", "deletion", "remove", "removal", "destroy",
	"purge", "wipe", "erase", "truncate", "deactivate",
	"transfer", "payment", "pay", "withdraw", "refund",
	"charge", "checkout", "purchase", "payout",
	"reset", "revoke", "terminate", "cancel",
	"drop", "disable", "suspend",
}

func isDestructive(method, path string) bool {
	if method == "DELETE" {
		return true
	}
	// One extra decoding pass: a double-encoded
	// /%2564elete still names the delete route to a
	// server that decodes twice, and control spellings
	// (/delete%00.json) must not split the word.
	if decoded, err := url.PathUnescape(path); err == nil {
		path = decoded
	}
	path = cleanSegment(reviewFoldString(path))
	// Split camel humps too: deleteUser is a delete.
	var spaced strings.Builder
	runes := []rune(path)
	for i, r := range runes {
		// Split deleteUser and DELETEUser alike: before an
		// uppercase letter that starts a new word (previous
		// is lowercase/digit, or next is lowercase after an
		// acronym run).
		if i > 0 && r >= 'A' && r <= 'Z' &&
			((runes[i-1] >= 'a' && runes[i-1] <= 'z') ||
				(runes[i-1] >= '0' && runes[i-1] <= '9') ||
				(i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z')) {
			spaced.WriteByte('/')
		}
		spaced.WriteRune(r)
	}
	lower := strings.ToLower(spaced.String())
	for _, seg := range strings.FieldsFunc(lower, func(r rune) bool {
		return r == '/' || r == '-' || r == '_' || r == '.' ||
			r == ';' || r == ':' || r == '+' || r == '=' ||
			r == ',' || r == '|'
	}) {
		seg = strings.TrimSuffix(seg, "s")
		for _, w := range destructiveWords {
			if seg == w {
				return true
			}
		}
	}
	return false
}

type accumulator struct {
	entry      Entry
	identities map[string]bool
	hosts      map[string]bool
}

// Analyze audits recorded exchanges for replay-safety
// hazards. allowed lists in-scope hosts; when empty, the
// modal host is the baseline. Entries are loudest first.
func Analyze(exchanges []models.Exchange, allowed []string) []Entry {
	allowedSet := map[string]bool{}
	for _, h := range allowed {
		h = strings.TrimSpace(h)
		if h == "" {
			// A blank entry names no host; it must not
			// disable the modal-host baseline.
			continue
		}
		if u, err := url.Parse(decodePercentHost(h)); err == nil && u.Host != "" {
			allowedSet[canonicalHost(u.Host, strings.ToLower(u.Scheme))] = true
		} else if strings.Contains(h, "://") {
			continue // scheme with no host names nothing
		} else {
			// Bare host, possibly with a path tail
			// (api.test/admin): the host is the scope.
			if i := strings.IndexAny(h, "/?#"); i >= 0 {
				h = h[:i]
			}
			if h != "" {
				allowedSet[canonicalHost(h, "")] = true
			}
		}
	}
	hostCounts := map[string]int{}
	parsedURLs := make([]*url.URL, len(exchanges))
	for i, ex := range exchanges {
		if u, err := url.Parse(decodePercentHost(ex.URL)); err == nil {
			parsedURLs[i] = u
			if u.Host != "" {
				hostCounts[canonicalHost(u.Host, strings.ToLower(u.Scheme))]++
			}
		}
	}
	if len(allowedSet) == 0 && len(hostCounts) > 0 {
		baseline, best := "", -1
		for host, n := range hostCounts {
			if n > best || (n == best && host < baseline) {
				baseline, best = host, n
			}
		}
		allowedSet[baseline] = true
	}

	accs := map[string]*accumulator{}
	add := func(verdict, subject, identity, host string) {
		key := verdict + "\x00" + subject
		acc, ok := accs[key]
		if !ok {
			acc = &accumulator{
				entry:      Entry{Verdict: verdict, Subject: subject},
				identities: map[string]bool{},
				hosts:      map[string]bool{},
			}
			accs[key] = acc
		}
		acc.entry.Hits++
		if identity != "" {
			acc.identities[identity] = true
		}
		if host != "" {
			acc.hosts[host] = true
		}
	}
	// Secret hash -> hosts it was sent to, and identities.
	type secretUse struct {
		hosts      map[string]bool
		identities map[string]bool
		hits       int
	}
	secretUses := map[string]*secretUse{}
	noteSecret := func(value, host, identity string) {
		if utf8.RuneCountInString(value) < 4 || isPlaceholderSecret(value) {
			return // too short / placeholder: not a credential
		}
		h := hashValue(value)
		use, ok := secretUses[h]
		if !ok {
			use = &secretUse{hosts: map[string]bool{}, identities: map[string]bool{}}
			secretUses[h] = use
		}
		use.hits++
		if host != "" {
			use.hosts[host] = true
		}
		if identity != "" {
			use.identities[identity] = true
		}
	}

	// First host each identity's credential header
	// (authorization/cookie presence) was seen on.
	credFirstHost := map[string]string{}

	for i, ex := range exchanges {
		u := parsedURLs[i]
		if u == nil {
			continue
		}
		host := canonicalHost(u.Host, strings.ToLower(u.Scheme))
		method := normalizeMethod(ex.Method)
		identity := normalizeLabel(ex.IdentityLabel)
		subject := method + " " + templateOf(u)

		// An empty identity label means "unknown": two
		// unlabelled exchanges cannot prove one identity's
		// credential header moved hosts.
		if host != "" && identity != "" && ex.RequestHeaders != nil {
			for _, header := range []string{"authorization", "cookie"} {
				if !models.HasHeader(ex.RequestHeaders, header) {
					continue
				}
				key := identity + "\x00" + header
				first, seen := credFirstHost[key]
				if !seen {
					credFirstHost[key] = host
				} else if first != host {
					subj := header + " header first seen on " + first +
						", later sent to " + host
					add(VerdictCredentialHeader, subj, identity, host)
					accs[VerdictCredentialHeader+"\x00"+subj].hosts[first] = true
				}
			}
		}

		if host != "" && !allowedSet[host] {
			add(VerdictScopeEscape, host, identity, host)
		}
		if u.User != nil {
			add(VerdictSecretInURL, subject+" (userinfo)", identity, host)
			if pw, ok := u.User.Password(); ok {
				noteSecret(pw, host, identity)
			}
		}
		idem := models.HasHeader(ex.RequestHeaders, "idempotency-key")
		override := ""
		// Manual pair parsing: ";" separates pairs and a
		// malformed pair must not drop its neighbours.
		// Query and fragment both carry secrets (OAuth
		// implicit-flow callbacks land in the fragment);
		// only the query can carry a redirect target or
		// a method override the server acted on.
		scanPairs := func(raw, marker string, isQuery bool) {
			for _, pair := range strings.FieldsFunc(raw, func(r rune) bool {
				return r == '&' || r == ';'
			}) {
				rawName, rawValue, _ := strings.Cut(pair, "=")
				name := repeatedlyQueryUnescape(rawName)
				v := repeatedlyQueryUnescape(rawValue)
				n := normalise(name)
				// Only the query reaches the server: a
				// fragment-only idempotency key protects
				// nothing (review 2026-12-29).
				if isQuery && (n == "idempotencykey" || n == "idempotency") &&
					strings.TrimSpace(v) != "" {
					idem = true
				}
				if isQuery && isOverrideName(name) && v != "" {
					if m := normalizeMethod(v); isKnownMethod(m) {
						override = m
					}
				}
				if v == "" {
					continue
				}
				if isSensitive(name) {
					add(VerdictSecretInURL, subject+" "+marker+displayParam(name), identity, host)
					noteSecret(v, host, identity)
				}
				if isQuery && redirectParams[n] && ex.Status >= 300 && ex.Status < 400 {
					if ext := externalHost(v, host); ext != "" {
						add(VerdictRedirectLeavesScope, subject+" ?"+displayParam(name), identity, ext)
					}
				}
			}
		}
		scanPairs(u.RawQuery, "?", true)
		fragment := u.EscapedFragment()
		if i := strings.Index(fragment, "?"); i >= 0 {
			fragment = fragment[i+1:]
		}
		scanPairs(fragment, "#", false)
		// Matrix parameters ride in the path
		// (/items;token=...): the same logged-URL
		// exposure as the query, so the same verdict
		// (review 2026-12-29). Path decoding only —
		// "+" is a literal plus in a path segment.
		for _, segment := range strings.Split(u.Path, "/") {
			_, matrix, found := strings.Cut(segment, ";")
			if !found {
				continue
			}
			for _, pair := range strings.Split(matrix, ";") {
				rawName, rawValue, hasValue := strings.Cut(pair, "=")
				if !hasValue {
					continue
				}
				name := repeatedlyPathUnescape(rawName)
				v := repeatedlyPathUnescape(rawValue)
				if v != "" && isSensitive(name) {
					add(VerdictSecretInURL, subject+" ;"+displayParam(name), identity, host)
					noteSecret(v, host, identity)
				}
			}
		}
		secrets, bodyIdem, bodyOverride := bodyScan(ex.RequestBody)
		if bodyIdem {
			idem = true
		}
		if override == "" {
			override = bodyOverride
		}
		for _, values := range secrets {
			for _, v := range values {
				noteSecret(v, host, identity)
			}
		}

		// A method override is the method the server
		// acted on: POST + _method=DELETE is a delete.
		effective := method
		if override != "" {
			effective = override
		}
		write := effective == "POST" || effective == "PUT" || effective == "PATCH" || effective == "DELETE"
		succeeded := ex.Status >= 200 && ex.Status < 300
		if write && succeeded {
			if isDestructive(effective, u.Path) {
				add(VerdictDestructiveWrite, subject, identity, host)
			} else if !idem {
				add(VerdictUnsafeWrite, subject, identity, host)
			}
		}
	}
	crossHits := map[string]int{}
	for _, use := range secretUses {
		if len(use.hosts) < 2 {
			continue
		}
		hosts := sortedKeys(use.hosts)
		subject := "secret sent to " + strings.Join(hosts, ", ")
		// Distinct secrets sent to the same host pair share
		// one subject; Hits is the total across all of them,
		// never whichever secret was visited last.
		crossHits[subject] += use.hits
		if len(use.identities) == 0 {
			add(VerdictCredentialCrossHost, subject, "", "")
		}
		for identity := range use.identities {
			add(VerdictCredentialCrossHost, subject, identity, "")
		}
		acc := accs[VerdictCredentialCrossHost+"\x00"+subject]
		acc.entry.Hits = crossHits[subject]
		for _, h := range hosts {
			acc.hosts[h] = true
		}
	}

	entries := []Entry{}
	for _, acc := range accs {
		acc.entry.Identities = sortedKeys(acc.identities)
		acc.entry.Hosts = sortedKeys(acc.hosts)
		entries = append(entries, acc.entry)
	}
	sort.Slice(entries, func(i, j int) bool {
		if rank(entries[i].Verdict) != rank(entries[j].Verdict) {
			return rank(entries[i].Verdict) < rank(entries[j].Verdict)
		}
		return entries[i].Subject < entries[j].Subject
	})
	return entries
}

func rank(verdict string) int {
	switch verdict {
	case VerdictCredentialCrossHost:
		return 0
	case VerdictCredentialHeader:
		return 1
	case VerdictSecretInURL:
		return 2
	case VerdictRedirectLeavesScope:
		return 3
	case VerdictDestructiveWrite:
		return 4
	case VerdictScopeEscape:
		return 5
	default:
		return 6
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// isPlaceholderSecret reports whether a value is a
// well-known placeholder rather than a real credential;
// the same placeholder on two hosts proves nothing.
func isPlaceholderSecret(v string) bool {
	lower := strings.ToLower(strings.TrimSpace(v))
	switch lower {
	case "changeme", "change-me", "password", "secret",
		"example", "placeholder", "redacted", "null",
		"true", "false", "undefined", "none", "test",
		"your-token", "your_token", "xxxxxxxx", "12345678":
		return true
	}
	// Template spellings (${TOKEN}, {{token}}, <token>) and
	// your-* placeholders are documentation, not credentials.
	if strings.HasPrefix(lower, "your-") ||
		strings.HasPrefix(lower, "your_") ||
		(strings.HasPrefix(lower, "${") && strings.HasSuffix(lower, "}")) ||
		(strings.HasPrefix(lower, "{{") && strings.HasSuffix(lower, "}}")) ||
		(strings.HasPrefix(lower, "<") && strings.HasSuffix(lower, ">")) {
		return true
	}
	// A run of one repeated filler character (xxxx, ****,
	// 0000) is a redaction shape, not a secret value.
	if len(lower) >= 4 {
		filler := true
		for _, r := range lower[1:] {
			if byte(r) != lower[0] {
				filler = false
				break
			}
		}
		if filler {
			switch lower[0] {
			case 'x', '*', '0', '-', '.', '_':
				return true
			}
		}
	}
	return false
}

// displayParam renders a parameter name for a subject:
// trimmed, bracket suffix dropped, controls stripped,
// bounded — the recorded spelling, never a value.
func displayParam(name string) string {
	name = strings.TrimSpace(name)
	if i := strings.Index(name, "["); i >= 0 {
		name = name[:i]
	}
	name = cleanSegment(strings.TrimSpace(reviewFoldString(name)))
	if len(name) > 64 {
		name = name[:64]
	}
	if name == "" {
		return "param"
	}
	return name
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("_", "", "-", "", ".", "")
