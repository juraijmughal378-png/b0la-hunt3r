// Package existoracle is the existence-oracle analysis over recorded
// traffic: the offline half of the check from the 2026-12-06 extra
// research (round 3, §1), refined in the 2026-12-07 round-4 note.
//
// Before an attacker reads a single foreign object, they map which
// object IDs exist. The map comes free whenever an endpoint's error
// behaviour distinguishes "exists but not yours" from "does not
// exist": 403 for a foreign object + 404 for a missing one is the
// canonical leak (CWE-566). The fix guidance is uniform — collapse
// existence and ownership into one guard with one exit
// (`if (!obj || obj.owner !== caller) return 404`), so the two cases
// are indistinguishable by construction, and RFC 9110 §15.5.4
// sanctions the swap (GitHub's private repositories are the famous
// production precedent). The status is only the coarsest channel:
// different error bodies, or different body lengths, for the same
// status still split the two cases — and detecting the body channel
// requires comparing error responses after dynamic content is
// normalised away, which is a differ job, not a status-code job.
//
// This package measures what recordings already hold. For each
// endpoint template (method + path with ID-shaped segments
// collapsed), it groups the 403/404 responses and asks:
//
//   - status split: does the same template return BOTH 403 and
//     404? If yes, the status alone maps the ID space.
//   - body split: within one status class, do the normalised error
//     bodies differ (differ normalisation strips timestamps, tokens
//     and nonces first)? If yes, the body channel leaks which error
//     variant fired.
//   - cross-class split: is every normalised 403 body different
//     from every normalised 404 body? If yes, the classes stay
//     distinguishable even if the statuses were ever collapsed to
//     one code — the remediation must fix the bodies too, not just
//     the status.
//
// A template with only 404s and one normalised body is reported
// "no_split_observed" — evidence the channel is collapsed for the
// observed class, not proof for the unobserved one. Fewer than two
// error exchanges is "inconclusive": no comparison is possible.
//
// A flag is a signal, not a finding — exactly the xloc/authasym
// rule. It proves a template distinguishes error cases, never that
// a foreign object is enumerable: the full check needs three
// request classes per family (own object, foreign object,
// nonexistent object), and recordings hold the first plus
// incidental errors. The other two are cross-identity probes —
// Week 3 traffic, stopped by the user — so the live half of the
// check stays a Week 4 neighbour, documented here, not built.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated. Only 403 and 404 are oracle
// classes: 401 is an authentication failure, not an existence
// signal, and other 4xx codes are application errors outside the
// channel. Evidence bodies are normalised AND truncated, so no
// raw response content (and no secret that survived normalisation)
// lands in a report.
package existoracle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^-?\d+$`)
	hexIDRe    = regexp.MustCompile(`^0[xX][0-9a-fA-F]+$`)
	dottedIDRe = regexp.MustCompile(`^-?\d+\.([A-Za-z][A-Za-z0-9]{0,9})$`)
	// Prefixed integers (usr_101, ord-2026-001) are IDs too
	// (2026-12-28 wave AN); a bare version (v2) is not.
	prefixedIDRe = regexp.MustCompile(`^[A-Za-z]{2,}[-_]\d+(?:[-_]\d+)*$`)
)

// Verdicts.
const (
	VerdictStatusSplit  = "status_split"
	VerdictBodySplit    = "body_split"
	VerdictNoSplit      = "no_split_observed"
	VerdictInconclusive = "inconclusive"
)

// maxBodyEvidence is the longest normalised body kept as evidence.
// Error bodies are small; truncation is a belt-and-braces guard so
// a verbose error page can never bloat a report.
const maxBodyEvidence = 200

// maxTemplateLen bounds a rendered endpoint template.
const maxTemplateLen = 512

// maxEvidenceBodies caps distinct evidence rows kept per
// status class; verdicts still judge every distinct body.
const maxEvidenceBodies = 20

// isIDShaped reports whether a path segment is an object identifier
// by shape — the same rule ownership uses (numeric, UUID, 24-hex).
func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		prefixedIDRe.MatchString(segment) ||
		hexIDRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

// EndpointTemplate renders an exchange's endpoint as
// "METHOD /path/{id}/..." with ID-shaped path segments collapsed
// and the query dropped, so /orders/1043 and /orders/1044 are one
// template. Token-shaped segments fold to "{redacted}"
// (models.FoldPathSegment, wave 9). An unparseable URL
// templates to "METHOD /" — never carried verbatim, so a
// credential in a malformed URL cannot land in a report.
func EndpointTemplate(method, rawURL string) string {
	method = normalizeMethod(method)
	parsed, err := parseBrowserURL(rawURL)
	if err != nil {
		return method + " /"
	}
	segments := foldTemplateSegments(canonicalSegments(parsed))
	template := method + " /" + strings.Join(segments, "/")
	// A hostile or pathological path must not bloat a
	// report verbatim; Analyze keeps truncated templates
	// from grouping distinct paths via a hash suffix.
	if len(template) > maxTemplateLen {
		cut := template[:maxTemplateLen]
		if i := strings.LastIndex(cut, "/"); i > 0 {
			cut = cut[:i]
		}
		template = cut + "/…"
	}
	return template
}

// foldTemplateSegments collapses ID-shaped segments and
// folds token-shaped ones, exactly as EndpointTemplate
// renders them.
func foldTemplateSegments(segments []string) []string {
	out := make([]string, len(segments))
	for i, seg := range segments {
		switch {
		case hasControlOrInvalid(seg):
			out[i] = "{redacted}"
		case isIDShaped(seg):
			out[i] = "{id}"
		case strings.Contains(seg, ":"):
			out[i] = foldColonSegment(seg)
		default:
			if m := dottedIDRe.FindStringSubmatch(seg); m != nil {
				out[i] = "{id}." + m[1]
			} else {
				out[i] = models.FoldPathSegment(seg)
			}
		}
	}
	return out
}

// canonicalSegments splits a URL path the way servers
// resolve it: percent-decoded, backslash as separator,
// matrix parameters dropped (a jsessionid value must
// never reach a template), dot segments resolved.
func canonicalSegments(parsed *url.URL) []string {
	out := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		seg = strings.ReplaceAll(seg, "\\", "/")
		for _, part := range strings.Split(seg, "/") {
			if i := strings.Index(part, ";"); i >= 0 {
				part = part[:i]
			}
			part = foldLookalikes(strings.TrimSpace(part))
			if part == "" || part == "." {
				continue
			}
			if part == ".." {
				if len(out) > 0 {
					out = out[:len(out)-1]
				}
				continue
			}
			out = append(out, part)
		}
	}
	return out
}

// TemplateAnalysis is the existence-oracle result for one endpoint
// template. Bodies403/Bodies404 hold the DISTINCT normalised error
// bodies seen per class (truncated), in first-seen order — the
// evidence for the body-channel verdicts.
type TemplateAnalysis struct {
	Method string
	// Host is the canonical authority scope (scheme://host,
	// default port dropped, loopback spellings folded);
	// "" for relative recordings. A 403 on one host and a
	// 404 on another is not an oracle on either.
	Host            string
	Template        string
	Statuses        map[int]int // error exchanges per status code
	ErrorCount      int
	Identities      []string // first-seen order
	StatusSplit     bool
	BodySplit       bool
	CrossClassSplit bool
	Verdict         string
	Bodies403       []string
	Bodies404       []string
}

// Detail explains the analysis in one sentence. The
// template is re-scrubbed through EndpointTemplate so even
// a hand-built analysis cannot leak a secret-shaped segment,
// and a split verdict with fewer than two error exchanges
// is reported as inconclusive, matching Analyze's own rule
// (review 2026-12-26).
func (a TemplateAnalysis) Detail() string {
	template := a.Template
	if i := strings.Index(template, " "); i > 0 {
		template = EndpointTemplate(template[:i], template[i+1:])
	} else {
		template = strings.TrimPrefix(EndpointTemplate("GET", template), "GET ")
	}
	a.Template = template
	if a.ErrorCount < 2 && a.Verdict != VerdictInconclusive {
		a.Verdict = VerdictInconclusive
	}
	// Evidence guards (wave5): a split verdict its own
	// statuses/flags refute must not assert the channel.
	switch a.Verdict {
	case VerdictStatusSplit:
		if a.Statuses[403] == 0 || a.Statuses[404] == 0 {
			a.Verdict = VerdictInconclusive
		}
	case VerdictBodySplit:
		if !a.BodySplit {
			a.Verdict = VerdictInconclusive
		}
	case VerdictNoSplit:
		if a.StatusSplit || a.BodySplit {
			a.Verdict = VerdictInconclusive
		}
	}
	switch a.Verdict {
	case VerdictStatusSplit:
		detail := fmt.Sprintf("template %q returns both 403 and 404 — the status alone maps which IDs exist (CWE-566)", a.Template)
		if a.CrossClassSplit {
			detail += "; the normalised bodies differ across the two classes too, so collapsing the statuses alone would not close the channel"
		} else {
			detail += "; the normalised bodies are identical across the two classes, so collapsing the statuses to one code would close it"
		}
		return detail
	case VerdictBodySplit:
		return fmt.Sprintf("template %q returns distinguishable error bodies within one status class — the body channel leaks which error variant fired", a.Template)
	case VerdictNoSplit:
		return fmt.Sprintf("template %q shows one normalised error body for the observed class — no split in the recorded errors (the unobserved class is not proven safe)", a.Template)
	default: // VerdictInconclusive
		return fmt.Sprintf("template %q has %d recorded error exchange(s) — too few to compare; foreign-object and nonexistent-object probes (Week 3 traffic) would be needed", a.Template, a.ErrorCount)
	}
}

// StatusCounts returns the per-status counts sorted by status code,
// for deterministic output.
func (a TemplateAnalysis) StatusCounts() [][2]int {
	out := make([][2]int, 0, len(a.Statuses))
	for status, count := range a.Statuses {
		out = append(out, [2]int{status, count})
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

func truncate(s string) string {
	if len(s) > maxBodyEvidence {
		cut := s[:maxBodyEvidence]
		for len(cut) > 0 && !utf8.ValidString(cut) {
			cut = cut[:len(cut)-1]
		}
		return cut + "…"
	}
	return s
}

var (
	longStringValueRe = regexp.MustCompile(`:\s*"[^"]{8,}"`)
	quotedLongRe      = regexp.MustCompile(`"[^"]{12,}"|'[^']{12,}'`)
	canaryRe          = regexp.MustCompile(`(?i)b0la[-_]canary(?:[-_][0-9a-z]+)?`)
	secretAssignRe    = regexp.MustCompile(`(?i)(access[-_]?token|refresh[-_]?token|id[-_]?token|api[-_]?token|api[-_]?key|private[-_]?key|access[-_]?key|secret[-_]?key|token|secret|password|passwd|passphrase|passcode|pwd|pass|session|auth|authorization|cookie|credential|csrf|xsrf|otp|signature)(\s*[:=]\s*)[^\s"',;}&]{4,}`)
	bearerRe          = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{4,}`)
	ipv6CandidateRe   = regexp.MustCompile(`[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}`)
	opaqueTokenRe     = regexp.MustCompile(`[A-Za-z0-9_\-]{8,}`)
	emailRe           = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	ipv4Re            = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	jwtRe             = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+`)
	allCapsSnakeRe    = regexp.MustCompile(`^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$`)
	// Per-request correlation values (2026-12-29):
	// request_id/trace/correlation numbers and short
	// strings differ on every response by design; left
	// unfolded they fabricate a body split between two
	// copies of the same error variant.
	dynamicJSONRe = regexp.MustCompile(`(?i)("(?:request[-_]?id|trace[-_]?id|correlation[-_]?id|span[-_]?id|transaction[-_]?id|session[-_]?id|object[-_]?id|resource[-_]?id|trace|span|retry[-_]?after|attempts?|expires[-_]?in|ttl|elapsed(?:[-_]?ms)?|duration(?:[-_]?ms)?)"\s*:\s*)("[^"]*"|-?\d+(?:\.\d+)?)`)
	dynamicBareRe = regexp.MustCompile(`(?i)\b(request[-_]?id|trace[-_]?id|correlation[-_]?id|span[-_]?id|transaction[-_]?id|session[-_]?id|object[-_]?id|resource[-_]?id|trace|span|retry[-_]?after|attempts?|expires[-_]?in|ttl|elapsed(?:[-_]?ms)?|duration(?:[-_]?ms)?)(\s*[:=]\s*)("[^"]*"|'[^']*'|[A-Za-z0-9._-]+)`)
)

// maskEvidence hides secret-shaped values in error body
// evidence: long quoted strings in any position, canary
// markers, secret-named assignments and standalone opaque
// tokens. A secret riding in an error body must not land
// in a report; distinctness is judged on the full
// normalised body before masking, so aggressive masking
// costs readability, never verdicts.
func maskEvidence(s string) string {
	s = longStringValueRe.ReplaceAllString(s, `:"{masked}"`)
	s = quotedLongRe.ReplaceAllString(s, `"{masked}"`)
	return maskDynamic(s)
}

// maxBodyScan bounds the body normalised per exchange;
// error bodies are small and an unbounded verbose page
// must not make analysis quadratic in recording size.
const maxBodyScan = 256 * 1024

// distinctBodies returns the distinct evidence bodies
// (masked, truncated, first-seen order) and the set of
// distinctness keys they came from. Verdicts compare
// keys in full: two bodies differing only past the
// evidence truncation are still different bodies, but
// two differing only in a dynamic secret/token value
// are one error variant, not a split. Quoted variant
// words still count — only canary markers, secret-named
// assignments and opaque tokens are folded in the key.
func distinctBodies(bodies []string) []string {
	out, _ := distinctBodiesFull(bodies)
	return out
}

func distinctBodiesFull(bodies []string) ([]string, map[string]bool) {
	seen := map[string]bool{}
	evidenceSeen := map[string]bool{}
	out := []string{}
	for _, b := range bodies {
		if len(b) > maxBodyScan {
			b = b[:maxBodyScan]
		}
		full := differ.NormalizeBody(b)
		key := maskDynamic(full)
		if !seen[key] {
			seen[key] = true
			evidence := truncate(maskEvidence(full))
			if len(out) < maxEvidenceBodies && !evidenceSeen[evidence] {
				evidenceSeen[evidence] = true
				out = append(out, evidence)
			}
		}
	}
	return out, seen
}

// maskDynamic folds only dynamic secret-shaped values
// for distinctness judging; see distinctBodies.
func maskDynamic(s string) string {
	s = canaryRe.ReplaceAllString(s, "{masked}")
	s = jwtRe.ReplaceAllString(s, "{masked}")
	s = emailRe.ReplaceAllString(s, "{masked}")
	s = ipv4Re.ReplaceAllString(s, "{masked}")
	// IPv6 literals are dynamic caller addresses like IPv4:
	// mask validated ones (a clock time 12:34:56 is not an
	// address and stays), so evidence never prints them and
	// bodies differing only by caller address do not split.
	s = ipv6CandidateRe.ReplaceAllStringFunc(s, func(tok string) string {
		if ip := net.ParseIP(tok); ip != nil && strings.Contains(tok, ":") {
			return "{masked}"
		}
		return tok
	})
	s = dynamicJSONRe.ReplaceAllString(s, `$1"{masked}"`)
	s = dynamicBareRe.ReplaceAllString(s, "$1$2{masked}")
	s = bearerRe.ReplaceAllString(s, "$1 {masked}")
	s = secretAssignRe.ReplaceAllString(s, "$1$2{masked}")
	return opaqueTokenRe.ReplaceAllStringFunc(s, func(tok string) string {
		// ALL_CAPS_SNAKE is the error-code convention
		// (ERR_403_OWNER_ONLY): a variant word, not an
		// opaque token, so it still splits bodies.
		if allCapsSnakeRe.MatchString(tok) {
			return tok
		}
		hasUpper, hasLower, hasDigit := false, false, false
		digitBeforeLetter := false
		seenDigit := false
		for _, r := range tok {
			switch {
			case r >= '0' && r <= '9':
				hasDigit, seenDigit = true, true
			case r >= 'a' && r <= 'z':
				hasLower = true
				if seenDigit {
					digitBeforeLetter = true
				}
			case r >= 'A' && r <= 'Z':
				hasUpper = true
				if seenDigit {
					digitBeforeLetter = true
				}
			}
		}
		hasLetter := hasUpper || hasLower
		if len(tok) >= 16 && hasLetter && hasDigit {
			return "{masked}"
		}
		// Short random-looking codes (Xk9mQ2wZ) are dynamic
		// values; a trailing-digit word (Forbidden403) is
		// not folded.
		if hasUpper && hasLower && hasDigit && digitBeforeLetter {
			return "{masked}"
		}
		return tok
	})
}

func hasControlOrInvalid(seg string) bool {
	for _, r := range seg {
		if r < 0x20 || r == 0x7f || r == '�' {
			return true
		}
	}
	return false
}

// canonicalAuthority reduces a recorded URL to its
// authority scope: scheme://host with the default port
// dropped, trailing dot trimmed and loopback spellings
// folded to localhost. Relative recordings scope to "".
func canonicalAuthority(rawURL string) string {
	parsed, err := parseBrowserURL(rawURL)
	if err != nil || parsed.Host == "" {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Hostname())
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = strings.TrimRight(foldLookalikes(host), ".")
	port := parsed.Port()
	if trimmed := strings.TrimLeft(port, "0"); trimmed != "" {
		port = trimmed
	} else if port != "" {
		port = "0"
	}
	if scheme == "http" && port == "80" || scheme == "https" && port == "443" {
		port = ""
	}
	if isLoopbackHost(host) {
		host = "localhost"
	} else if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			// IPv4-mapped spellings (::ffff:7f00:1) included.
			host = "localhost"
		} else {
			// Expanded/compressed IPv6 spellings unify.
			host = ip.String()
		}
	} else if addr, ok := parseAtonHost(host); ok {
		// inet_aton spellings (134744072, 0x8.8.8.8) resolve
		// to the dotted quad a browser reaches.
		host = fmt.Sprintf("%d.%d.%d.%d", addr>>24,
			addr>>16&0xff, addr>>8&0xff, addr&0xff)
	}
	if host != "localhost" && net.ParseIP(host) == nil {
		// A token-shaped subdomain label is a credential
		// carrier, never report structure. Analyze keeps
		// distinct token hosts from grouping via a hash.
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if secretShaped(label) {
				labels[i] = "{redacted}"
			}
		}
		host = strings.Join(labels, ".")
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	if scheme == "" {
		return host
	}
	return scheme + "://" + host
}

func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "::1" || host == "0:0:0:0:0:0:0:1" {
		return true
	}
	inner := strings.TrimPrefix(host, "::ffff:")
	addr, ok := parseAtonHost(inner)
	return ok && addr>>24 == 127
}

// parseAtonHost resolves an inet_aton host spelling
// (1-4 decimal/octal/hex parts) to its IPv4 address.
func parseAtonHost(host string) (uint32, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return 0, false
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return 0, false
		}
		var v uint64
		var err error
		if v, err = parseAtonPart(part); err != nil {
			return 0, false
		}
		vals[i] = v
	}
	remaining := 4 - (len(vals) - 1)
	if vals[len(vals)-1] >= 1<<(8*remaining) {
		return 0, false
	}
	var addr uint32
	for i := 0; i < len(vals)-1; i++ {
		if vals[i] > 255 {
			return 0, false
		}
		addr |= uint32(vals[i]) << (24 - 8*i)
	}
	addr |= uint32(vals[len(vals)-1])
	return addr, true
}

func parseAtonPart(part string) (uint64, error) {
	// Decimal, octal (leading 0) and hex (0x) spellings.
	base := 10
	digits := part
	switch {
	case strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X"):
		base, digits = 16, part[2:]
	case len(part) > 1 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	if digits == "" {
		return 0, nil
	}
	var v uint64
	for _, r := range digits {
		var d uint64
		switch {
		case r >= '0' && r <= '9':
			d = uint64(r - '0')
		case r >= 'a' && r <= 'f':
			d = uint64(r-'a') + 10
		case r >= 'A' && r <= 'F':
			d = uint64(r-'A') + 10
		default:
			return 0, fmt.Errorf("not a number")
		}
		if d >= uint64(base) {
			return 0, fmt.Errorf("digit out of base")
		}
		v = v*uint64(base) + d
		if v > 0xffffffff {
			return 0, fmt.Errorf("overflow")
		}
	}
	return v, nil
}

// maskEchoedIDs folds occurrences of the requested
// object id itself in an error body ("order 111 not
// found" for /orders/111): the echo of the caller's
// own input differs per request by construction and
// is not an error-variant signal (2026-12-29). Only
// ID-shaped path/query values fold, only as whole
// tokens, so variant words and error codes that merely
// contain the digits stay distinguishable.
func maskEchoedIDs(body, rawURL string) string {
	parsed, err := parseBrowserURL(rawURL)
	if err != nil {
		return body
	}
	var echoes []string
	for _, seg := range canonicalSegments(parsed) {
		if isIDShaped(seg) {
			echoes = append(echoes, seg)
		} else if m := dottedIDRe.FindStringSubmatch(seg); m != nil {
			echoes = append(echoes, seg[:len(seg)-len(m[1])-1])
		}
	}
	for _, values := range parsed.Query() {
		for _, v := range values {
			if isIDShaped(v) {
				echoes = append(echoes, v)
			}
		}
	}
	for _, echo := range echoes {
		if echo == "" {
			continue
		}
		body = maskEchoToken(body, echo)
	}
	return body
}

// maskEchoToken replaces whole-token occurrences of
// echo with {id}. A neighbouring dot-digit (an IP
// octet, a version) or word character means the digits
// are part of a larger token, not the echoed id.
func maskEchoToken(body, echo string) string {
	var b strings.Builder
	for {
		i := strings.Index(body, echo)
		if i < 0 {
			b.WriteString(body)
			return b.String()
		}
		end := i + len(echo)
		prevOK := i == 0 || !isEchoWordByte(body[i-1]) && body[i-1] != '.'
		nextOK := end == len(body) || !isEchoWordByte(body[end]) &&
			!(body[end] == '.' && end+1 < len(body) &&
				body[end+1] >= '0' && body[end+1] <= '9')
		if prevOK && nextOK {
			b.WriteString(body[:i])
			b.WriteString("{id}")
		} else {
			b.WriteString(body[:end])
		}
		body = body[end:]
	}
}

func isEchoWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '_' || c == '-'
}

// Analyze groups the 403/404 exchanges by endpoint template and
// reports the existence-oracle state of each, sorted by template.
// Non-403/404 exchanges are ignored: 401 is authentication, not
// an existence signal, and other statuses are outside the channel.
func Analyze(exchanges []models.Exchange) []TemplateAnalysis {
	grouped := map[string]*TemplateAnalysis{}
	order := []string{}
	for _, ex := range exchanges {
		if ex.Status != 403 && ex.Status != 404 {
			continue
		}
		template := EndpointTemplate(ex.Method, ex.URL)
		host := canonicalAuthority(ex.URL)
		key := host + "\x00" + template + groupingDiscriminator(ex, template, host)
		analysis, ok := grouped[key]
		if !ok {
			analysis = &TemplateAnalysis{
				Method:   normalizeMethod(ex.Method),
				Host:     host,
				Template: template,
				Statuses: map[int]int{},
			}
			grouped[key] = analysis
			order = append(order, key)
		}
		analysis.Statuses[ex.Status]++
		analysis.ErrorCount++
		if label := normalizeLabel(ex.IdentityLabel); label != "" {
			seen := false
			for _, existing := range analysis.Identities {
				if existing == label {
					seen = true
					break
				}
			}
			if !seen {
				analysis.Identities = append(analysis.Identities, label)
			}
		}
		body := maskEchoedIDs(ex.ResponseBody, ex.URL)
		if ex.Status == 403 {
			analysis.Bodies403 = append(analysis.Bodies403, body)
		} else {
			analysis.Bodies404 = append(analysis.Bodies404, body)
		}
	}

	sort.Slice(order, func(i, j int) bool {
		a, b := grouped[order[i]], grouped[order[j]]
		if a.Template != b.Template {
			return a.Template < b.Template
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return order[i] < order[j]
	})
	out := make([]TemplateAnalysis, 0, len(order))
	for _, key := range order {
		a := grouped[key]
		var full403, full404 map[string]bool
		a.Bodies403, full403 = distinctBodiesFull(a.Bodies403)
		a.Bodies404, full404 = distinctBodiesFull(a.Bodies404)
		_, has403 := a.Statuses[403]
		_, has404 := a.Statuses[404]
		a.StatusSplit = has403 && has404
		a.BodySplit = len(full403) > 1 || len(full404) > 1
		if has403 && has404 {
			shared := false
			for full := range full403 {
				if full404[full] {
					shared = true
				}
			}
			a.CrossClassSplit = !shared
		}
		switch {
		case a.ErrorCount < 2:
			a.Verdict = VerdictInconclusive
		case a.StatusSplit:
			a.Verdict = VerdictStatusSplit
		case a.BodySplit:
			a.Verdict = VerdictBodySplit
		default:
			a.Verdict = VerdictNoSplit
		}
		out = append(out, *a)
	}
	return out
}

// normalizeLabel folds an identity label to its first
// field, dropping zero-width/format characters and turning
// controls into field breaks, so padded spellings of one
// identity aggregate and a label cannot inject lines into
// a rendered detail (wave-34 sibling pattern).
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, foldLookalikes(label))
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	// A secret- or email-shaped label is a credential/PII
	// carrier, never an identity name worth printing. Any
	// @-bearing label counts (alice@localhost has no dot),
	// as does a credential pair (password=…, alice:…)
	// the shared segment rule would fold.
	if len(fields[0]) > 64 || secretShaped(fields[0]) ||
		strings.Contains(fields[0], "@") ||
		strings.ContainsAny(fields[0], "=:") &&
			models.FoldPathSegment(fields[0]) != fields[0] {
		return "{redacted}"
	}
	return fields[0]
}

// normalizeMethod takes the first field of a method,
// upper-cases it and keeps token characters only. Digits
// stay: GET2 is a different method from GET, not a padded
// spelling of it.
func normalizeMethod(method string) string {
	fields := strings.Fields(foldLookalikes(method))
	if len(fields) == 0 {
		return ""
	}
	if secretPrefix(fields[0]) {
		return "{redacted}"
	}
	normalized := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r - ('a' - 'A')
		case r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-':
			return r
		}
		return -1
	}, fields[0])
	// Real methods top out at VERSION-CONTROL (15); a
	// longer token-shaped method is a credential carrier.
	if len(normalized) > 16 {
		return "{redacted}"
	}
	return normalized
}

// foldLookalikes folds fullwidth ASCII and Cyrillic/Greek
// lookalike letters to the Latin letter they imitate and
// drops format/bidi characters, so padded or spoofed
// spellings of one route/identity/host aggregate instead
// of splitting (sibling shadow/tenantid direction; a
// legitimately non-Latin name partially folds — deliberate
// anti-spoof tradeoff).
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3000:
			return ' '
		case r == 0x00ad || r == 0x061c || r == 0x180e ||
			r >= 0x200b && r <= 0x200f ||
			r >= 0x202a && r <= 0x202e ||
			r >= 0x2060 && r <= 0x2064 ||
			r >= 0x2066 && r <= 0x2069 ||
			r == 0xfeff || r >= 0xfe00 && r <= 0xfe0f:
			return -1
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		if folded, ok := foldExtraLetter(r); ok {
			return folded
		}
		return r
	}, s)
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x',
	'у': 'y', 'к': 'k', 'ѕ': 's', 'і': 'i', 'ј': 'j', 'һ': 'h',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H',
	'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'Ѕ': 'S',
	'І': 'I', 'Ј': 'J',
	'ο': 'o', 'ρ': 'p', 'τ': 't', 'κ': 'k', 'ι': 'i', 'ν': 'v',
	'ω': 'w', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Κ': 'K', 'Ι': 'I',
	'Ν': 'N', 'Ω': 'W',
}

var secretPrefixes = []string{
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
	"sk-", "sk_live", "sk_test", "rk_live", "pk_live",
	"akia", "asia", "aiza", "xoxb-", "xoxp-", "xoxa-",
	"xoxr-", "xoxs-", "xoxe-", "glpat-", "bearer ", "basic ",
	"whsec_", "hf_", "dop_v1_", "npm_", "pypi-", "shpat_",
	"sk-proj-", "-----begin", "gsk_", "xai-", "sg.", "shpca_",
	"shppa_", "shpss_", "ya29.", "doo_v1_", "dor_v1_", "r8_",
	"pplx-", "sq0atp-", "sq0csp-", "hvs.", "hvb.", "gocspx-",
	"glrt-", "xapp-",
	"b0la-canary", "b0la_canary",
}

func secretPrefix(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// secretShaped reports whether a label/host segment looks
// like a credential or email rather than a name: a known
// credential prefix, an email shape, or a long opaque
// token (letters+digits, token characters only).
func secretShaped(s string) bool {
	if secretPrefix(s) {
		return true
	}
	if at := strings.Index(s, "@"); at > 0 && strings.Contains(s[at:], ".") {
		return true
	}
	if len(s) < 16 {
		return false
	}
	hasLetter, hasDigit := false, false
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			hasLetter = true
		case r >= '0' && r <= '9':
			hasDigit = true
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return hasLetter && hasDigit
}

var credentialColonNames = map[string]bool{
	"user": true, "username": true, "password": true,
	"passwd": true, "pwd": true, "root": true, "token": true,
	"secret": true, "auth": true, "credential": true,
	"api-key": true, "apikey": true, "session": true,
}

// foldColonSegment handles colon-bearing segments: the
// Google custom-method shape ({id}:cancel) keeps its verb,
// a credential pair (user:<secret>) folds whole, and plain
// word pairs (en:us) stay structure.
func foldColonSegment(seg string) string {
	parts := strings.Split(seg, ":")
	if credentialColonNames[strings.ToLower(parts[0])] {
		return "{redacted}"
	}
	changed := false
	for i, part := range parts {
		switch {
		case isIDShaped(part):
			parts[i], changed = "{id}", true
		case secretShaped(part):
			parts[i], changed = "{redacted}", true
		}
	}
	if !changed {
		return models.FoldPathSegment(seg)
	}
	return strings.Join(parts, ":")
}

// groupingDiscriminator keeps display-redacted or truncated
// grouping values from merging distinct endpoints: the
// display stays clean, the key carries a short hash of the
// raw value. Two different unparseable URLs, token methods
// or token hosts never fabricate one template; the same
// raw value repeated still groups with itself.
func groupingDiscriminator(ex models.Exchange, template, host string) string {
	extra := ""
	if verb := tunnelVerb(ex); verb != "" && verb != normalizeMethod(ex.Method) {
		// Effective verb (lane H 2027-01-01): a plain
		// GET and a GET tunnelling DELETE are two
		// operations; grouping them manufactures a
		// status_split from the verb difference, not
		// from existence. Same tunnel still groups.
		extra += "\x00tunnel:" + verb
	}
	if _, err := parseBrowserURL(ex.URL); err != nil {
		extra += "\x00url:" + shortHash(ex.URL)
	}
	if normalizeMethod(ex.Method) == "{redacted}" {
		extra += "\x00method:" + shortHash(ex.Method)
	}
	if strings.Contains(host, "{redacted}") {
		if parsed, err := parseBrowserURL(ex.URL); err == nil {
			extra += "\x00host:" + shortHash(strings.ToLower(parsed.Hostname()))
		}
	}
	if strings.HasSuffix(template, "/…") {
		// Hash the full folded template: raw-URL hashing
		// split one endpoint by query noise and by the ID
		// value itself, hiding a real split past the
		// truncation point (review 2026-12-26).
		full := template
		if parsed, err := parseBrowserURL(ex.URL); err == nil {
			full = normalizeMethod(ex.Method) + " /" + strings.Join(
				foldTemplateSegments(canonicalSegments(parsed)), "/")
		}
		extra += "\x00path:" + shortHash(full)
	}
	return extra
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// parseBrowserURL parses a recorded URL the way a browser
// resolves it for the host: tab/newline bytes are stripped,
// backslashes are slashes for http(s), and percent-encoded
// host characters decode before resolution (Go's parser
// rejects escapes in the host). The decoded host must be
// plain host characters.
func parseBrowserURL(raw string) (*url.URL, error) {
	clean := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	if i := strings.Index(clean, ":"); i > 0 {
		scheme := strings.ToLower(clean[:i])
		if scheme == "http" || scheme == "https" {
			clean = scheme + strings.ReplaceAll(clean[i:], "\\", "/")
		}
	}
	parsed, err := url.Parse(clean)
	if err == nil {
		return parsed, nil
	}
	i := strings.Index(clean, "://")
	if i < 0 {
		return nil, err
	}
	rest := clean[i+3:]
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
			r == ':' || r == '[' || r == ']') {
			return nil, err
		}
	}
	return url.Parse(clean[:i+3] + userinfo + decoded + suffix)
}

// tunnelVerb returns the verb a method tunnel in the
// recorded request names (override header, _method
// query/form/JSON carrier), upper-cased, or "" when no
// carrier names one. Carrier names fold case and -_.
// separators; a comma-folded repetition counts, a
// mixed list is ambiguous and names nothing.
func tunnelVerb(ex models.Exchange) string {
	carrier := func(name string) bool {
		switch foldCarrierKey(name) {
		case "method", "httpmethod", "xhttpmethod",
			"xhttpmethodoverride", "methodoverride",
			"xmethodoverride", "forwardedmethod",
			"xforwardedmethod":
			return true
		}
		return false
	}
	verbOf := func(value string) string {
		verb := ""
		for _, part := range strings.Split(value, ",") {
			part = normalizeMethod(strings.Trim(strings.TrimSpace(part), `"'`))
			if part == "" || part == "{redacted}" {
				return ""
			}
			if verb == "" {
				verb = part
			} else if part != verb {
				return ""
			}
		}
		return verb
	}
	for _, h := range ex.RequestHeaders {
		if h.Present && carrier(h.Name) {
			if v := verbOf(h.Value); v != "" {
				return v
			}
		}
	}
	if parsed, err := parseBrowserURL(ex.URL); err == nil {
		for key, values := range parsed.Query() {
			if !carrier(key) {
				continue
			}
			for _, v := range values {
				if verb := verbOf(v); verb != "" {
					return verb
				}
			}
		}
	}
	if form, err := url.ParseQuery(ex.RequestBody); err == nil {
		for key, values := range form {
			if !carrier(key) {
				continue
			}
			for _, v := range values {
				if verb := verbOf(v); verb != "" {
					return verb
				}
			}
		}
	}
	var obj map[string]any
	if json.Unmarshal([]byte(ex.RequestBody), &obj) == nil {
		for key, v := range obj {
			if str, ok := v.(string); ok && carrier(key) {
				if verb := verbOf(str); verb != "" {
					return verb
				}
			}
		}
	}
	return ""
}

func foldCarrierKey(key string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			return r
		}
		return -1
	}, strings.TrimSpace(key))
}
