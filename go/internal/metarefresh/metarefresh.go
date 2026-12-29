// Package metarefresh inventories <meta http-equiv="refresh">
// shapes in recorded HTML: where the page sends the browser
// next, and after what delay, without any user action.
//
// Why it matters: a meta refresh is a redirect the user
// never clicked. Pointed cross-origin it is an open-redirect
// / phishing hop wearing the trusted page's origin; pointed
// at plain http from an https page it downgrades the session
// to a network-readable, network-writable channel. A
// zero-delay refresh is effectively an instant redirect and
// is inventoried even when same-origin, because chained
// zero-delay hops hide the real destination from review.
//
// Verdicts:
//   - metarefresh_cross_origin_target (loud): refresh target
//     resolves to a different host than the page.
//   - metarefresh_http_target (loud): https page refreshing
//     to an http target (downgrade).
//   - metarefresh_same_origin_target (quiet): delayed
//     same-host target — the ordinary shape.
//   - metarefresh_zero_delay (quiet): delay 0 refresh,
//     inventoried whatever the target (also emitted beside
//     a loud verdict for the same tag).
//   - metarefresh_self_refresh (quiet): no target URL —
//     the page reloads itself after the delay.
//
// Only real meta elements are inventoried: shapes inside
// comments, raw-text/RCDATA elements, template content or
// quoted attribute values are inert, and a <base href>
// before the meta retargets relative targets as a browser
// resolves them (wave 39).
//
// Delay and target category shapes are recorded; target
// URLs, hosts and query values never are. Signals, not
// findings: a cross-origin refresh may be a deliberate
// migration or SSO hop the recording cannot judge.
package metarefresh

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictCrossOriginTarget = "metarefresh_cross_origin_target"
	VerdictHTTPTarget        = "metarefresh_http_target"
	VerdictSameOriginTarget  = "metarefresh_same_origin_target"
	VerdictZeroDelay         = "metarefresh_zero_delay"
	VerdictSelfRefresh       = "metarefresh_self_refresh"
	// VerdictCredentialTarget: target URL carries
	// userinfo credentials (2026-12-28b).
	VerdictCredentialTarget = "metarefresh_credential_target"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

// Refresh grammar: integer or fractional delay, then a
// ';' or ',' separator before the optional target.
// The ';'/',' separator is optional in the HTML
// refresh grammar: "0 url=https://…" and "0url=…"
// navigate too (2026-12-28).
var contentRe = regexp.MustCompile(`(?is)^\s*([0-9]+(?:\.[0-9]*)?|\.[0-9]+)\s*(?:[;,]?\s*(?:url\s*=\s*)?(.*?)\s*)?$`)

// Entry is one aggregated metarefresh signal. Shapes carries
// "delay=N:cross-origin" style shapes only — never target
// URLs or hosts.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Shapes     []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	e = reviewCleanEntry(e)
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictCrossOriginTarget:
		return fmt.Sprintf("%s %s carries a meta refresh (%s) to a cross-origin target — an unclicked redirect off the trusted origin; %d hit(s), identities %s, statuses %v — signal only: it may be a deliberate migration/SSO hop; fix if not: refresh same-origin or use a server redirect with an allowlisted target",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictHTTPTarget:
		return fmt.Sprintf("%s %s is https but meta-refreshes (%s) to an http target — session downgraded to a network-readable channel; %d hit(s), identities %s, statuses %v — signal only: confirm the target is intended; fix if confirmed: refresh to the https URL",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCredentialTarget:
		return fmt.Sprintf("%s %s meta-refreshes (%s) to a target URL carrying userinfo credentials — a password in the URL, exposed to logs and history; %d hit(s), identities %s, statuses %v — signal only: confirm the target is intended; fix if confirmed: drop credentials from the URL",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictZeroDelay:
		return fmt.Sprintf("%s %s carries a zero-delay meta refresh (%s) — an instant unclicked redirect; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSelfRefresh:
		return fmt.Sprintf("%s %s meta-refreshes itself (%s) with no target URL; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameOriginTarget:
		return fmt.Sprintf("%s %s carries a same-origin meta refresh (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s meta refresh could not be judged from the recording; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories meta-refresh shapes in served HTML
// responses, loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shape string) {
		method := reviewMethod(ex.Method)
		key := strings.Join([]string{reviewOriginKey(ex.URL), method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				shapes:     map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if label := reviewLabel(ex.IdentityLabel); label != "" {
			g.identities[label] = true
		}
		g.statuses[ex.Status] = true
		if shape != "" {
			g.shapes[shape] = true
		}
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !strings.Contains(asciiLower(body), "<meta") {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		// Only real meta elements judge: scanTags keeps
		// comments, raw-text/RCDATA, template and quoted
		// attribute shapes inert (wave 39). A <base href>
		// seen before the meta retargets relative targets,
		// as in a browser.
		baseHref := ""
		baseSeen := false
		scanTags(body, func(tag htmlTag) {
			if tag.closing {
				return
			}
			switch tag.name {
			case "base":
				if !baseSeen {
					if href, ok := tag.attrs["href"]; ok {
						baseHref, baseSeen = href, true
					}
				}
			case "meta":
				attrs := tag.attrs
				// Enumerated attribute: exact keyword,
				// case-insensitive, never trimmed — a
				// padded spelling is inert in a browser
				// (2026-12-29 second pass).
				if !strings.EqualFold(attrs["http-equiv"], "refresh") {
					return
				}
				delay, target, ok := parseContent(attrs["content"])
				if !ok {
					return
				}
				if target == "" {
					shape := fmt.Sprintf("delay=%s:self", delay)
					add(ex, template, VerdictSelfRefresh, false, shape)
					if delay == "0" {
						add(ex, template, VerdictZeroDelay, false, shape)
					}
					return
				}
				resolved, cross, downgrade, ok := classifyAgainst(page, baseHref, target)
				if !ok {
					return // non-http(s) scheme: not inventoried
				}
				kind := "same-origin"
				if cross {
					kind = "cross-origin"
				}
				if downgrade {
					kind = "http"
				}
				shape := fmt.Sprintf("delay=%s:%s", delay, kind)
				loud := false
				if cross {
					add(ex, template, VerdictCrossOriginTarget, true, shape)
					loud = true
				}
				if downgrade {
					add(ex, template, VerdictHTTPTarget, true, shape)
					loud = true
				}
				if resolved.User != nil {
					add(ex, template, VerdictCredentialTarget, true, shape)
					loud = true
				}
				if !loud {
					add(ex, template, VerdictSameOriginTarget, false, shape)
				}
				if delay == "0" {
					add(ex, template, VerdictZeroDelay, false, shape)
				}
			}
		})
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		out = append(out, g.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Verdict != out[j].Verdict {
			return out[i].Verdict < out[j].Verdict
		}
		return fmt.Sprintf("%v/%d/%v", out[i].Identities, out[i].Hits, out[i].Shapes) <
			fmt.Sprintf("%v/%d/%v", out[j].Identities, out[j].Hits, out[j].Shapes)
	})
	return out
}

// parseContent splits a refresh content value into a
// normalised delay ("0", "5", "2.5") and the raw target
// ("" for a self-refresh). ok is false when the value does
// not start with a delay number.
func parseContent(content string) (delay, target string, ok bool) {
	// ASCII whitespace only before the delay: a leading
	// non-breaking/ideographic space makes the value
	// inert in a browser, so Unicode trimming here would
	// invent a navigation (2026-12-29 third pass).
	m := contentRe.FindStringSubmatch(
		strings.Trim(content, " \t\n\f\r"))
	if m == nil {
		return "", "", false
	}
	f, err := strconv.ParseFloat(m[1], 64)
	if err != nil || f >= 1e15 {
		// Absurd delay (overflow included): the target is
		// still inventoried, the shape stays bounded.
		delay = "huge"
	} else {
		delay = strconv.FormatFloat(f, 'f', -1, 64)
	}
	target = strings.Trim(strings.TrimSpace(m[2]), `"'`)
	return delay, target, true
}

// classify resolves ref against page and reports whether it
// leaves the page's host or downgrades https to http. Only
// http(s) targets are inventoried.
func classify(page *url.URL, ref string) (resolved *url.URL, cross, downgrade, ok bool) {
	return classifyAgainst(page, "", ref)
}

// classifyAgainst resolves ref against the document base
// (first <base href> before the meta, when present) while
// judging cross-origin against the page itself.
func classifyAgainst(page *url.URL, baseHref, ref string) (resolved *url.URL, cross, downgrade, ok bool) {
	base := page
	if baseHref != "" {
		if b, err := url.Parse(normalizeRef(baseHref)); err == nil {
			if cand := page.ResolveReference(b); cand.Host != "" &&
				(cand.Scheme == "http" || cand.Scheme == "https") {
				base = cand
			}
		}
	}
	u, err := url.Parse(normalizeRef(ref))
	if err != nil {
		return nil, false, false, false
	}
	u = specialSchemeRef(page, u)
	if u == nil {
		return nil, false, false, false
	}
	resolved = base.ResolveReference(u)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return nil, false, false, false
	}
	if resolved.Host == "" {
		return nil, false, false, false
	}
	cross = !sameHostPort(page, resolved)
	downgrade = strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http")
	return resolved, cross, downgrade, true
}

// specialSchemeRef applies WHATWG handling of opaque
// special-scheme references: https:host/path from an http
// page names an authority, while https:path from an https
// page is a relative path. Returns nil when unparseable.
func specialSchemeRef(page, u *url.URL) *url.URL {
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host != "" {
		return u
	}
	rest := u.Opaque
	if rest == "" {
		rest = u.Path
		if rest == "" || strings.HasPrefix(rest, "//") {
			return u
		}
		if strings.EqualFold(scheme, page.Scheme) {
			return u // absolute path on the base host
		}
		rest = strings.TrimPrefix(rest, "/")
	} else if strings.EqualFold(scheme, page.Scheme) {
		return &url.URL{Path: rest, RawQuery: u.RawQuery, Fragment: u.Fragment}
	}
	authority := scheme + "://" + rest
	if u.RawQuery != "" {
		authority += "?" + u.RawQuery
	}
	if u.Fragment != "" {
		authority += "#" + u.Fragment
	}
	parsed, err := url.Parse(authority)
	if err != nil {
		return nil
	}
	return parsed
}

func attrValue(tag, name string) string {
	return parseAttrs(tag)[name]
}

// sameHostPort reports whether two URLs share a host once
// default ports (https :443, http :80, leading zeros
// included) are folded away.
func sameHostPort(a, b *url.URL) bool {
	// Canonical hostnames fold trailing dots and WHATWG
	// IPv4 spellings (127.1, 0x7f000001) to the same host.
	return canonicalHostname(reviewHost(a.Hostname())) == canonicalHostname(reviewHost(b.Hostname())) &&
		normalizedPort(a) == normalizedPort(b)
}

func normalizedPort(u *url.URL) string {
	port := strings.TrimLeft(u.Port(), "0")
	if u.Port() != "" && port == "" {
		port = "0"
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if port == "" || port == "443" {
			return ""
		}
	case "http":
		if port == "" || port == "80" {
			return ""
		}
	}
	return port
}

// attrRe matches one attribute: exact name (data-href and
// friends never pose as href), then a double-quoted,
// single-quoted or unquoted value, or no value at all.
// Anchoring to start/whitespace/solidus and consuming
// quoted values whole keeps attribute lookalikes inside a
// quoted title inert (hardening 2026-12-16).
var attrRe = regexp.MustCompile(`(?is)(?:^|[\s/])([a-zA-Z][a-zA-Z0-9:_-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?`)

// parseAttrs returns a tag's attributes, first occurrence
// winning as in HTML parsing, values entity-decoded as
// browsers decode them before use.
func parseAttrs(tag string) map[string]string {
	attrs := map[string]string{}
	for _, m := range attrRe.FindAllStringSubmatch(tag, -1) {
		name := strings.ToLower(m[1])
		if _, dup := attrs[name]; dup {
			continue
		}
		value := m[2]
		if value == "" {
			value = m[3]
		}
		if value == "" {
			value = m[4]
		}
		attrs[name] = html.UnescapeString(value)
	}
	return attrs
}

// normalizeRef applies the URL cleanups browsers perform
// before parsing: tab/LF/CR removed everywhere, leading
// and trailing C0 controls/space trimmed, and backslashes
// read as slashes in special-scheme and protocol-relative
// references (https:\\host, \\host).
func normalizeRef(ref string) string {
	ref = wsStripReplacer.Replace(ref)
	ref = strings.Trim(ref, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	lower := strings.ToLower(ref)
	special := strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:")
	if len(ref) >= 2 && (ref[0] == '/' || ref[0] == '\\') && (ref[1] == '/' || ref[1] == '\\') {
		special = true
		ref = "//" + ref[2:]
	}
	if special {
		head, tail := ref, ""
		if i := strings.IndexAny(ref, "?#"); i >= 0 {
			head, tail = ref[:i], ref[i:]
		}
		ref = strings.ReplaceAll(head, "\\", "/") + tail
	}
	return decodePercentHost(ref)
}

// decodePercentHost percent-decodes the host part of an
// absolute or protocol-relative reference the way a
// browser does before host parsing (2026-12-29):
// https://%65vil.example is evil.example, and Go's
// parser rejects the escape outright, which dropped
// the refresh entirely. Only escapes decoding to a
// hostname character (letter, digit, '-', '.') fold,
// so an encoded separator or '@' cannot manufacture
// structure; userinfo and port pass through untouched.
func decodePercentHost(ref string) string {
	start := 0
	switch {
	case strings.HasPrefix(ref, "//"):
		start = 2
	default:
		i := strings.Index(ref, "://")
		if i < 0 {
			return ref
		}
		start = i + 3
	}
	rest := ref[start:]
	end := len(rest)
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		end = i
	}
	authority := rest[:end]
	hostport := authority
	userinfo := ""
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	if strings.HasPrefix(hostport, "[") {
		return ref // IPv6 literal: zone escapes stay
	}
	host, port := hostport, ""
	if i := strings.Index(hostport, ":"); i >= 0 {
		host, port = hostport[:i], hostport[i:]
	}
	var b strings.Builder
	changed := false
	for i := 0; i < len(host); i++ {
		if host[i] == '%' && i+2 < len(host) {
			if n, err := strconv.ParseUint(host[i+1:i+3], 16, 8); err == nil &&
				(n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z' ||
					n >= '0' && n <= '9' || n == '-' || n == '.') {
				b.WriteByte(byte(n))
				i += 2
				changed = true
				continue
			}
		}
		b.WriteByte(host[i])
	}
	if !changed {
		return ref
	}
	return ref[:start] + userinfo + b.String() + port + rest[end:]
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" {
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		parts = append(parts, reviewSegment(seg))
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func isIDShaped(seg string) bool {
	if isAllDigits(seg) {
		return true
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' &&
		seg[18] == '-' && seg[23] == '-' {
		return true
	}
	if len(seg) == 24 {
		for _, r := range seg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

// normalizeLabel strips control characters (detail-line
// injection) and surrounding padding from an identity
// label so padding variants aggregate together.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, label)
	return strings.TrimSpace(label)
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it, so padded
// spellings aggregate and cannot inject detail lines.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}
