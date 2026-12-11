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
//     non-empty value in the URL query string, or the URL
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
//   - destructive_write_recorded: a DELETE, or a write to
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
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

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
	default:
		return fmt.Sprintf("%s succeeded with no idempotency key observed — a replay would look like a second real operation; require idempotency keys or exclude writes from replay", e.Subject)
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
}

func normalise(name string) string {
	return strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(name))
}

func isSensitive(name string) bool { return sensitiveNames[normalise(name)] }

var redirectParams = map[string]bool{
	"next": true, "returnto": true, "returnurl": true,
	"redirect": true, "redirecturi": true, "redirecturl": true,
	"url": true, "goto": true, "continue": true,
	"destination": true, "back": true, "target": true,
	"callback": true, "forward": true, "redir": true,
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

func templateOf(u *url.URL) string {
	segments := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" {
			continue
		}
		if numericRe.MatchString(seg) || uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

func hashValue(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// bodySecrets returns sensitive string fields in a JSON
// body: normalised field name -> values. Also reports
// whether an idempotency key field was present.
func bodySecrets(body string) (map[string][]string, bool) {
	out := map[string][]string{}
	idem := false
	if strings.TrimSpace(body) == "" {
		return out, false
	}
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		return out, false
	}
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth <= 0 {
			return
		}
		switch node := v.(type) {
		case *jsonx.Object:
			for _, key := range node.Keys {
				n := normalise(key)
				if n == "idempotencykey" || n == "idempotency" {
					idem = true
				}
				if s, ok := node.Values[key].(string); ok && s != "" && isSensitive(key) {
					out[n] = append(out[n], s)
				}
				walk(node.Values[key], depth-1)
			}
		case []any:
			for _, item := range node {
				walk(item, depth-1)
			}
		}
	}
	walk(parsed, 8)
	return out, idem
}

func externalHost(value, ownHost string) string {
	trimmed := strings.TrimSpace(value)
	if strings.HasPrefix(trimmed, "//") {
		return strings.SplitN(strings.TrimPrefix(trimmed, "//"), "/", 2)[0]
	}
	if strings.HasPrefix(trimmed, "/\\") || strings.HasPrefix(trimmed, "\\/") || strings.HasPrefix(trimmed, "\\\\") {
		return strings.SplitN(strings.TrimLeft(trimmed, "/\\"), "/", 2)[0]
	}
	if parsed, err := url.Parse(trimmed); err == nil && parsed.Scheme != "" && parsed.Host != "" &&
		!strings.EqualFold(parsed.Host, ownHost) {
		return parsed.Host
	}
	return ""
}

var destructiveWords = []string{
	"delete", "remove", "destroy", "purge", "wipe",
	"transfer", "payment", "pay", "withdraw", "refund",
	"reset", "revoke", "terminate", "cancel",
}

func isDestructive(method, path string) bool {
	if method == "DELETE" {
		return true
	}
	lower := strings.ToLower(path)
	for _, seg := range strings.FieldsFunc(lower, func(r rune) bool {
		return r == '/' || r == '-' || r == '_' || r == '.'
	}) {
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
		allowedSet[strings.ToLower(strings.TrimSpace(h))] = true
	}
	hostCounts := map[string]int{}
	parsedURLs := make([]*url.URL, len(exchanges))
	for i, ex := range exchanges {
		if u, err := url.Parse(ex.URL); err == nil {
			parsedURLs[i] = u
			if u.Host != "" {
				hostCounts[strings.ToLower(u.Host)]++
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
		if len(value) < 4 {
			return // too short to call a credential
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
		host := strings.ToLower(u.Host)
		method := strings.ToUpper(ex.Method)
		subject := method + " " + templateOf(u)

		if host != "" && ex.RequestHeaders != nil {
			for _, header := range []string{"authorization", "cookie"} {
				if !models.HasHeader(ex.RequestHeaders, header) {
					continue
				}
				key := ex.IdentityLabel + "\x00" + header
				first, seen := credFirstHost[key]
				if !seen {
					credFirstHost[key] = host
				} else if first != host {
					subj := header + " header first seen on " + first +
						", later sent to " + host
					add(VerdictCredentialHeader, subj, ex.IdentityLabel, host)
					accs[VerdictCredentialHeader+"\x00"+subj].hosts[first] = true
				}
			}
		}

		if host != "" && !allowedSet[host] {
			add(VerdictScopeEscape, host, ex.IdentityLabel, host)
		}
		if u.User != nil {
			add(VerdictSecretInURL, subject+" (userinfo)", ex.IdentityLabel, host)
			if pw, ok := u.User.Password(); ok {
				noteSecret(pw, host, ex.IdentityLabel)
			}
		}
		idem := false
		for name, values := range u.Query() {
			n := normalise(name)
			if n == "idempotencykey" || n == "idempotency" {
				idem = true
			}
			for _, v := range values {
				if v == "" {
					continue
				}
				if isSensitive(name) {
					add(VerdictSecretInURL, subject+" ?"+name, ex.IdentityLabel, host)
					noteSecret(v, host, ex.IdentityLabel)
				}
				if redirectParams[n] && ex.Status >= 300 && ex.Status < 400 {
					if ext := externalHost(v, host); ext != "" {
						add(VerdictRedirectLeavesScope, subject+" ?"+name, ex.IdentityLabel, strings.ToLower(ext))
					}
				}
			}
		}
		secrets, bodyIdem := bodySecrets(ex.RequestBody)
		if bodyIdem {
			idem = true
		}
		for _, values := range secrets {
			for _, v := range values {
				noteSecret(v, host, ex.IdentityLabel)
			}
		}

		write := method == "POST" || method == "PUT" || method == "PATCH" || method == "DELETE"
		succeeded := ex.Status >= 200 && ex.Status < 300
		if write && succeeded {
			if isDestructive(method, u.Path) {
				add(VerdictDestructiveWrite, subject, ex.IdentityLabel, host)
			} else if !idem {
				add(VerdictUnsafeWrite, subject, ex.IdentityLabel, host)
			}
		}
	}
	for _, use := range secretUses {
		if len(use.hosts) < 2 {
			continue
		}
		hosts := sortedKeys(use.hosts)
		subject := "secret sent to " + strings.Join(hosts, ", ")
		for identity := range use.identities {
			add(VerdictCredentialCrossHost, subject, identity, "")
		}
		acc := accs[VerdictCredentialCrossHost+"\x00"+subject]
		acc.entry.Hits = use.hits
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
