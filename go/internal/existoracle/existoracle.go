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
	"fmt"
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
	numericRe  = regexp.MustCompile(`^\d+$`)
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

// isIDShaped reports whether a path segment is an object identifier
// by shape — the same rule ownership uses (numeric, UUID, 24-hex).
func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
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
	segments := canonicalSegments(parsed)
	for i, seg := range segments {
		switch {
		case hasControlOrInvalid(seg):
			segments[i] = "{redacted}"
		case isIDShaped(seg):
			segments[i] = "{id}"
		default:
			segments[i] = models.FoldPathSegment(seg)
		}
	}
	return method + " /" + strings.Join(segments, "/")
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
			part = strings.TrimSpace(part)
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

// Detail explains the analysis in one sentence.
func (a TemplateAnalysis) Detail() string {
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
	canaryRe          = regexp.MustCompile(`b0la-canary-[0-9a-fA-F]{32}`)
	secretAssignRe    = regexp.MustCompile(`(?i)(token|secret|password|passwd|session|auth|api[-_]?key)(\s*[:=]\s*)[^\s"',;}&]{4,}`)
	opaqueTokenRe     = regexp.MustCompile(`[A-Za-z0-9_\-]{16,}`)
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
			if !evidenceSeen[evidence] {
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
	s = secretAssignRe.ReplaceAllString(s, "$1$2{masked}")
	return opaqueTokenRe.ReplaceAllStringFunc(s, func(tok string) string {
		hasLetter, hasDigit := false, false
		for _, r := range tok {
			switch {
			case r >= '0' && r <= '9':
				hasDigit = true
			case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
				hasLetter = true
			}
		}
		if hasLetter && hasDigit {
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
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	port := parsed.Port()
	if scheme == "http" && port == "80" || scheme == "https" && port == "443" {
		port = ""
	}
	if isLoopbackHost(host) {
		host = "localhost"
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
	parts := strings.Split(inner, ".")
	if len(parts) > 4 {
		return false
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return false
		}
		var v uint64
		var err error
		if v, err = parseAtonPart(part); err != nil {
			return false
		}
		vals[i] = v
	}
	remaining := 4 - (len(vals) - 1)
	if vals[len(vals)-1] >= 1<<(8*remaining) {
		return false
	}
	var addr uint32
	for i := 0; i < len(vals)-1; i++ {
		if vals[i] > 255 {
			return false
		}
		addr |= uint32(vals[i]) << (24 - 8*i)
	}
	addr |= uint32(vals[len(vals)-1])
	return addr>>24 == 127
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
		key := host + "\x00" + template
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
		if ex.Status == 403 {
			analysis.Bodies403 = append(analysis.Bodies403, ex.ResponseBody)
		} else {
			analysis.Bodies404 = append(analysis.Bodies404, ex.ResponseBody)
		}
	}

	sort.Slice(order, func(i, j int) bool {
		a, b := grouped[order[i]], grouped[order[j]]
		if a.Template != b.Template {
			return a.Template < b.Template
		}
		return a.Host < b.Host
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
		if r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e ||
			r == 0xfeff {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// normalizeMethod takes the first field of a method,
// upper-cases it and keeps token characters only. Digits
// stay: GET2 is a different method from GET, not a padded
// spelling of it.
func normalizeMethod(method string) string {
	fields := strings.Fields(method)
	if len(fields) == 0 {
		return ""
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r - ('a' - 'A')
		case r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-':
			return r
		}
		return -1
	}, fields[0])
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
