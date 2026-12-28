// Package cspguard inventories Content-Security-Policy
// quality in recorded traffic: not whether a policy
// exists, but whether it would actually stop injected
// script.
//
// Why it matters: CSP is the browser-side backstop when
// output encoding fails, but the common deployments
// defeat themselves — script-src 'unsafe-inline' permits
// exactly the injected inline script CSP exists to block,
// 'unsafe-eval' reopens string-to-code execution, a
// wildcard or data:/blob: script source lets an attacker
// supply the script from anywhere, and a report-only
// policy enforces nothing at all. The 2026 baseline is a
// nonce/hash-based script-src with 'strict-dynamic',
// object-src 'none', base-uri and frame-ancestors set.
//
// The policy value is never recorded (it carries script
// nonces): the recorder stores a directive-category
// shape computed at capture (models.CSPShape, 2026-12-13).
// Meta-delivered policies in recorded HTML are parsed
// from the body the same way. A nonce/hash source makes
// browsers ignore 'unsafe-inline' for that directive, so
// unsafe-inline beside a nonce is NOT judged loud — that
// is the documented strict-policy fallback shape.
//
// Verdicts:
//   - cspguard_missing_on_html (loud): HTML response,
//     headers captured, no CSP header and no meta policy.
//   - cspguard_report_only_only (loud): only a
//     Content-Security-Policy-Report-Only header —
//     violations are reported, nothing is blocked.
//   - cspguard_script_unsafe_inline (loud): effective
//     script policy allows 'unsafe-inline' with no
//     nonce/hash to supersede it.
//   - cspguard_script_unsafe_eval (loud): 'unsafe-eval'
//     in the effective script policy.
//   - cspguard_script_wildcard (loud): * in the
//     effective script policy.
//   - cspguard_script_data_blob (loud): data: or blob:
//     script sources.
//   - cspguard_object_src_unset (quiet): object-src not
//     'none' (plugin/object injection surface).
//   - cspguard_base_uri_unset (quiet): no base-uri
//     (base-tag hijack surface).
//   - cspguard_frame_ancestors_unset (quiet): no
//     frame-ancestors (headerpolicy judges framing
//     headers; this sizes the CSP-side gap).
//   - cspguard_meta_only (quiet): policy delivered by
//     meta tag only — frame-ancestors/reporting cannot
//     be expressed there.
//   - cspguard_strong_shape (quiet): nonce/hash or
//     strict-dynamic script policy, no unsafe shapes,
//     object-src 'none', base-uri and frame-ancestors
//     set — the good shape.
//   - cspguard_unjudgeable (quiet): headers not captured
//     and no meta policy — the blind spot, sized.
//
// Signals, not findings: a missing CSP on a JSON API or
// a deliberate unsafe-inline for a legacy widget may be
// an accepted trade-off; the oracle confirms impact.
package cspguard

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictMissingOnHTML       = "cspguard_missing_on_html"
	VerdictReportOnlyOnly      = "cspguard_report_only_only"
	VerdictScriptUnsafeInline  = "cspguard_script_unsafe_inline"
	VerdictScriptUnsafeEval    = "cspguard_script_unsafe_eval"
	VerdictScriptWildcard      = "cspguard_script_wildcard"
	VerdictScriptDataBlob      = "cspguard_script_data_blob"
	VerdictObjectSrcUnset      = "cspguard_object_src_unset"
	VerdictBaseURIUnset        = "cspguard_base_uri_unset"
	VerdictFrameAncestorsUnset = "cspguard_frame_ancestors_unset"
	VerdictMetaOnly            = "cspguard_meta_only"
	VerdictStrongShape         = "cspguard_strong_shape"
	VerdictUnjudgeable         = "cspguard_unjudgeable"
)

const maxBodyScan = 256 * 1024

// Comments and an XML prolog may interleave before the
// root element in either order (wave15).
var htmlSniffRe = regexp.MustCompile(`(?is)^\x{feff}?(?:\s*(?:<!--.*?-->|<\?xml[^>]*\?>))*\s*(?:<!doctype\s+html(?:\s|>)|<(?:html|head|body)(?:\s|>|/|$))`)

// Entry is one aggregated cspguard signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	seen := map[string]bool{}
	cleanIDs := []string{}
	for _, id := range e.Identities {
		if cleaned := cleanIdentity(id); cleaned != "" && !seen[cleaned] {
			seen[cleaned] = true
			cleanIDs = append(cleanIDs, cleaned)
			if len(cleanIDs) == 64 {
				break
			}
		}
	}
	// Cap and clamp, so a hand-built entry cannot mint an
	// unbounded or negative Detail line (2026-12-25).
	if len(e.Statuses) > 64 {
		e.Statuses = e.Statuses[:64]
	}
	if e.Hits < 0 {
		e.Hits = 0
	}
	ids := strings.Join(cleanIDs, ", ")
	method := cleanMethod(e.Method)
	if method == "" {
		method = "{redacted}"
	}
	template := displayTemplate(e.Template)
	// The switch below formats method/template, not the
	// raw fields, so a hand-built entry cannot leak a
	// credential recorded as either.
	e.Method, e.Template = method, template
	switch e.Verdict {
	case VerdictMissingOnHTML:
		return fmt.Sprintf("%s %s serves HTML with no Content-Security-Policy (header or meta) — injected script has no browser-side backstop; %d hit(s), identities %s, statuses %v — signal only: confirm the page renders user content; fix if it does: nonce-based script-src with 'strict-dynamic', object-src 'none', base-uri 'self'",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictReportOnlyOnly:
		return fmt.Sprintf("%s %s sends CSP report-only with no enforcing policy — violations are reported, nothing is blocked; %d hit(s), identities %s, statuses %v — signal only: confirm the report-only trial has an enforcement date; fix if stale: promote to Content-Security-Policy",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictScriptUnsafeInline:
		return fmt.Sprintf("%s %s CSP allows 'unsafe-inline' scripts with no nonce/hash to supersede it — injected inline script executes; %d hit(s), identities %s, statuses %v — signal only: confirm no legacy widget forces it; fix if not: per-response nonce + 'strict-dynamic'",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictScriptUnsafeEval:
		return fmt.Sprintf("%s %s CSP allows 'unsafe-eval' — string-to-code execution (eval/Function) stays open to injected content; %d hit(s), identities %s, statuses %v — signal only: identify the dependency needing eval; fix: remove 'unsafe-eval' or replace that dependency",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictScriptWildcard:
		return fmt.Sprintf("%s %s CSP script policy contains a wildcard source — script may load from any origin; %d hit(s), identities %s, statuses %v — signal only: confirm the wildcard is not a staging leftover; fix if not: enumerate script origins or use nonces",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictScriptDataBlob:
		return fmt.Sprintf("%s %s CSP allows data:/blob: script sources — attacker-supplied script URLs execute in page origin; %d hit(s), identities %s, statuses %v — signal only: confirm a first-party feature needs it; fix if not: drop data:/blob: from script-src",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictObjectSrcUnset:
		return fmt.Sprintf("%s %s CSP does not set object-src 'none'; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictBaseURIUnset:
		return fmt.Sprintf("%s %s CSP sets no base-uri — an injected base tag can re-root relative URLs; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictFrameAncestorsUnset:
		return fmt.Sprintf("%s %s CSP sets no frame-ancestors; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictMetaOnly:
		return fmt.Sprintf("%s %s delivers CSP by meta tag only — frame-ancestors and reporting cannot be expressed there; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictStrongShape:
		return fmt.Sprintf("%s %s serves a strong CSP shape (nonce/hash or strict-dynamic scripts, object-src 'none', base-uri and frame-ancestors set); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s CSP unjudgeable — headers were not captured and no meta policy is present; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories CSP quality in served responses,
// loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
		identities map[string]bool
		statuses   map[int]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool) {
		method := cleanMethod(ex.Method)
		origin := originKey(ex.URL)
		key := strings.Join([]string{method, template, verdict, origin}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				origin:     origin,
				identities: map[string]bool{},
				statuses:   map[int]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if id := cleanIdentity(ex.IdentityLabel); id != "" {
			g.identities[id] = true
		}
		g.statuses[ex.Status] = true
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		template := templateOf(ex.URL)
		html := isHTML(ex, body)

		var headerShape *models.CSPShape
		sawShapedCSP := false
		shapeSeeded := false
		reportOnly := false
		for _, h := range ex.ResponseHeaders {
			if !h.Present {
				continue
			}
			switch normalizeHeaderName(h.Name) {
			case "content-security-policy":
				if h.CSP != nil {
					sawShapedCSP = true
					if headerShape == nil || shapeSeeded {
						shapeSeeded = false
						shape := *h.CSP
						headerShape = &shape
					} else {
						merged := models.MergeCSPShapes(*headerShape, *h.CSP)
						headerShape = &merged
					}
				} else if headerShape == nil && !sawShapedCSP {
					// Policy present, shape not captured
					// (pre-2026-12-13 recording): presence
					// is known, quality is not. A later
					// shaped header replaces this seed;
					// a shape-less header after a shaped
					// one changes nothing (order must not
					// decide the verdict — coverage
					// review 2026-12-13).
					headerShape = &models.CSPShape{}
					shapeSeeded = true
				}
			case "content-security-policy-report-only":
				reportOnly = true
			}
		}

		// Meta markup in a body served as a non-HTML type
		// is data, not a delivered policy (wave 40).
		var metaShape models.CSPShape
		hasMeta := false
		if !explicitNonHTML(ex) {
			metaShape, hasMeta = metaPolicy(body)
		}

		switch {
		case headerShape != nil && !sawShapedCSP:
			// Enforcing policy present, shape not
			// captured (pre-2026-12-13 recording):
			// presence is known, quality is not, and
			// a meta beside it intersects with an
			// unknown policy — no gap is claimable
			// (hardening 2026-12-19).
		case headerShape != nil:
			shape := *headerShape
			if hasMeta {
				// Browsers enforce header and meta
				// policies together (intersection);
				// judging the header alone flagged a
				// weak header a strong meta already
				// neutralised (hardening 2026-12-16).
				shape = models.MergeCSPShapes(shape, metaShape)
			}
			judgeShape(ex, template, shape, add)
		case hasMeta:
			add(ex, template, VerdictMetaOnly, false)
			judgeShape(ex, template, metaShape, add)
		case reportOnly:
			add(ex, template, VerdictReportOnlyOnly, true)
		case ex.ResponseHeaders == nil:
			if html {
				add(ex, template, VerdictUnjudgeable, false)
			}
		default:
			if html {
				add(ex, template, VerdictMissingOnHTML, true)
			}
		}
	}

	type ranked struct {
		entry  Entry
		origin string
	}
	rankedOut := make([]ranked, 0, len(groups))
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		rankedOut = append(rankedOut, ranked{g.entry, g.origin})
	}
	sort.Slice(rankedOut, func(i, j int) bool {
		a, b := rankedOut[i], rankedOut[j]
		if a.entry.Loud != b.entry.Loud {
			return a.entry.Loud
		}
		if a.entry.Method != b.entry.Method {
			return a.entry.Method < b.entry.Method
		}
		if a.entry.Template != b.entry.Template {
			return a.entry.Template < b.entry.Template
		}
		if a.entry.Verdict != b.entry.Verdict {
			return a.entry.Verdict < b.entry.Verdict
		}
		return a.origin < b.origin
	})
	out := make([]Entry, 0, len(rankedOut))
	for _, r := range rankedOut {
		out = append(out, r.entry)
	}
	return out
}

// originKey scopes aggregation to one origin
// (2026-12-25): the template is path-only, so without it
// the same path on different hosts/schemes merged into
// one entry, pooling identities and hits across origins
// (csrfguard host-key parity). The key is never printed.
// Host identity is IDNA-only: a homograph/math-letter
// host is a different origin, while punycode/unicode,
// inet_aton, percent-encoded and IP-literal spellings
// of one host group together (2026-12-26).
func originKey(raw string) string {
	cleaned := cleanRawURL(raw)
	u, err := url.Parse(cleaned)
	if err != nil || u.Host == "" {
		if authority := rawAuthority(cleaned); authority != "" {
			return "raw|" + authority
		}
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(foldHostIDNA(u.Hostname()))
	// One trailing root dot folds; a double dot is an
	// invalid host, not the valid host, and must not
	// pool with it (2026-12-28 second pass).
	if !strings.HasSuffix(host, "..") {
		host = canonicalOriginHost(strings.TrimSuffix(host, "."))
		if ip := net.ParseIP(host); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				host = ip4.String()
			} else {
				host = ip.String()
			}
		} else if canonical, ok := parseWHATWGIPv4(host); ok {
			host = canonical
		}
	}
	port := strings.TrimLeft(u.Port(), "0")
	if u.Port() != "" && port == "" {
		port = "0"
	}
	if scheme == "https" && port == "443" || scheme == "http" && port == "80" ||
		scheme == "wss" && port == "443" || scheme == "ws" && port == "80" {
		port = ""
	}
	if port != "" {
		host += "|" + port
	}
	return scheme + "|" + host
}

// rawAuthority extracts the lower-cased authority of a
// URL Go could not parse, userinfo stripped, so
// distinct unparseable origins do not pool into the
// hostless bucket (2026-12-26). Never printed.
func rawAuthority(raw string) string {
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	} else if strings.HasPrefix(rest, "//") {
		rest = rest[2:]
	} else {
		return ""
	}
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	if j := strings.LastIndex(rest, "@"); j >= 0 {
		rest = rest[j+1:]
	}
	return strings.TrimSuffix(strings.ToLower(rest), ".")
}

// cleanRawURL applies the browser/recorder cleanups a
// recorded URL needs before parsing: backslashes are
// path separators, leading/trailing C0/BOM trim, and a
// percent-encoded host decodes (Go rejects it outright,
// which pooled every percent-host origin into "/").
func cleanRawURL(raw string) string {
	raw = perfReplacer1.Replace(strings.ReplaceAll(raw, "\\", "/"))
	raw = strings.Trim(raw,
		"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f"+
			"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b"+
			"\x1c\x1d\x1e\x1f \ufeff\u200b\u2060\u00ad")
	if i := strings.Index(raw, "://"); i > 0 {
		raw = raw[:i+3] + decodeHostAuthority(raw[i+3:])
	} else if strings.HasPrefix(raw, "//") {
		raw = "//" + decodeHostAuthority(raw[2:])
	}
	return raw
}

// decodeHostAuthority percent-decodes the host part of
// an authority when the result stays host-shaped
// (cookieprefix parity).
func decodeHostAuthority(authorityAndTail string) string {
	authority, tail := authorityAndTail, ""
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		authority, tail = authority[:i], authority[i:]
	}
	userinfo, hostport := "", authority
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		userinfo, hostport = authority[:i+1], authority[i+1:]
	}
	if strings.HasPrefix(hostport, "[") {
		return authorityAndTail
	}
	host, port := hostport, ""
	if i := strings.LastIndex(hostport, ":"); i >= 0 {
		host, port = hostport[:i], hostport[i:]
	}
	decoded, err := url.PathUnescape(host)
	if err != nil || decoded == host {
		return authorityAndTail
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-' || r == '.' ||
			r == '_' || r > 127) {
			return authorityAndTail
		}
	}
	return userinfo + decoded + port + tail
}

// foldHostIDNA folds a host the way a browser URL
// parser does: fullwidth, unicode full stops and
// format characters. Homoglyph/math-letter hosts are
// different origins (2026-12-26).
func foldHostIDNA(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3002 || r == 0xff0e || r == 0xff61:
			return '.'
		case isFormatRune(r):
			return -1
		}
		return r
	}, s)
}

// parseWHATWGIPv4 folds inet_aton IPv4 spellings
// (127.1, 0x7f000001, 0177.0.0.1) to dotted decimal,
// cookieprefix parity.
func parseWHATWGIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 || len(parts) > 4 {
		return "", false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		n, ok := parseIPv4Part(part)
		if !ok {
			return "", false
		}
		nums[i] = n
	}
	for i := 0; i < len(nums)-1; i++ {
		if nums[i] > 255 {
			return "", false
		}
	}
	last := nums[len(nums)-1]
	if last >= uint64(1)<<(8*(5-len(nums))) {
		return "", false
	}
	var addr uint32
	for i := 0; i < len(nums)-1; i++ {
		addr |= uint32(nums[i]) << (8 * (3 - i))
	}
	addr |= uint32(last)
	return strconv.Itoa(int(addr>>24)) + "." +
		strconv.Itoa(int(addr>>16&0xff)) + "." +
		strconv.Itoa(int(addr>>8&0xff)) + "." +
		strconv.Itoa(int(addr&0xff)), true
}

func parseIPv4Part(part string) (uint64, bool) {
	base := 10
	digits := part
	switch {
	case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
		base, digits = 16, part[2:]
	case len(part) > 1 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	if digits == "" {
		return 0, true
	}
	n, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// normalizeHeaderName folds recorder drift in a header
// name: lookalike/small-cap letters, unicode hyphens,
// stray internal whitespace and a trailing colon name
// the same header (cookieprefix wave-41 parity).
// Underscore stays a different header (2026-12-26).
func normalizeHeaderName(name string) string {
	name = strings.Map(func(r rune) rune {
		switch {
		case r >= 0x2010 && r <= 0x2015 || r == 0x2212:
			return '-'
		case r == ' ' || r == '\t' || r == '\n' || r == '\r' ||
			r == 0x00a0 || r >= 0x2000 && r <= 0x200a ||
			r == 0x202f || r == 0x205f || r == 0x3000:
			return '-'
		}
		return r
	}, foldLookalikes(name))
	name = strings.TrimRight(strings.ToLower(name), ":")
	for strings.Contains(name, "--") {
		name = strings.ReplaceAll(name, "--", "-")
	}
	return strings.Trim(name, "-")
}

// contentTypeValue reads the recorded Content-Type
// with the same header-name drift folding, instead of
// the exact-name models lookup (2026-12-26).
func contentTypeValue(ex models.Exchange) (string, bool) {
	// Duplicate Content-Type headers combine into one
	// comma-joined value in a browser; the combination
	// is unparseable as a media type, so sniffing
	// decides instead of whichever header came first
	// (2026-12-28 second pass).
	var values []string
	for _, h := range ex.ResponseHeaders {
		if h.Present && h.Value != "" &&
			normalizeHeaderName(h.Name) == "content-type" {
			values = append(values, h.Value)
		}
	}
	if len(values) == 0 {
		return "", false
	}
	return strings.Join(values, ", "), true
}

func judgeShape(ex models.Exchange, template string, shape models.CSPShape,
	add func(models.Exchange, string, string, bool)) {
	unsafeInline := shape.ScriptUnsafeInline && !shape.ScriptNonceOrHash
	if unsafeInline {
		add(ex, template, VerdictScriptUnsafeInline, true)
	}
	if shape.ScriptUnsafeEval {
		add(ex, template, VerdictScriptUnsafeEval, true)
	}
	if shape.ScriptWildcard {
		add(ex, template, VerdictScriptWildcard, true)
	}
	if shape.ScriptDataBlob {
		add(ex, template, VerdictScriptDataBlob, true)
	}
	if !shape.ObjectSrcNone {
		add(ex, template, VerdictObjectSrcUnset, false)
	}
	if !shape.BaseURISet {
		add(ex, template, VerdictBaseURIUnset, false)
	}
	if !shape.FrameAncestorsSet {
		add(ex, template, VerdictFrameAncestorsUnset, false)
	}
	strong := (shape.ScriptNonceOrHash || shape.ScriptStrictDynamic) &&
		!unsafeInline && !shape.ScriptUnsafeEval &&
		!shape.ScriptWildcard && !shape.ScriptDataBlob &&
		shape.ObjectSrcNone && shape.BaseURISet && shape.FrameAncestorsSet
	if strong {
		add(ex, template, VerdictStrongShape, false)
	}
}

// metaPolicy extracts every meta-delivered CSP from
// recorded HTML and returns their merged shape. Browsers
// enforce all delivered policies together, so multiple
// meta policies intersect exactly like duplicate headers;
// an empty or malformed meta must not hide a later real
// one. Only real meta elements count: commented-out,
// raw-text (script/style/textarea/title/noscript),
// template, foreign-content and quoted-attribute
// spellings enforce nothing (hardening 2026-12-16,
// wave 40).
func metaPolicy(body string) (models.CSPShape, bool) {
	if !strings.Contains(asciiLower(body), "<meta") {
		return models.CSPShape{}, false
	}
	var merged models.CSPShape
	found := false
	scanTags(body, func(tag htmlTag) {
		if tag.name != "meta" {
			return
		}
		if !strings.EqualFold(strings.TrimSpace(tag.attrs["http-equiv"]),
			"content-security-policy") {
			return
		}
		content := tag.attrs["content"]
		if strings.TrimSpace(content) == "" {
			return
		}
		shape := models.ParseCSPShape(content)
		// frame-ancestors cannot be expressed in a meta
		// policy; browsers ignore it there, so it must
		// not earn the strong shape or close the gap.
		shape.FrameAncestorsSet = false
		if !found {
			merged = shape
			found = true
		} else {
			merged = models.MergeCSPShapes(merged, shape)
		}
	})
	return merged, found
}

// mediaEssence returns the lower-cased media-type
// essence of a Content-Type value, or "" when the value
// carries no parseable essence ("; charset=utf-8",
// "text / html", a BOM glued to the type). An
// unparseable essence is not an explicit non-HTML type:
// browsers fall back to sniffing, so neither may this
// module suppress a meta policy or a missing-policy
// verdict on it (wave15).
func mediaEssence(ct string) string {
	ct = strings.Map(func(r rune) rune {
		if r == 0x2215 || r == 0x2044 || r == 0x29f5 {
			return '/'
		}
		return r
	}, foldLookalikes(ct))
	essence, _, _ := strings.Cut(ct, ";")
	essence = strings.TrimSpace(essence)
	typ, sub, ok := strings.Cut(essence, "/")
	if !ok || !isMediaToken(typ) || !isMediaToken(sub) {
		return ""
	}
	return strings.ToLower(essence)
}

func isMediaToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			continue
		}
		return false
	}
	return true
}

// explicitNonHTML reports whether a captured content type
// says this body is not an HTML document.
func explicitNonHTML(ex models.Exchange) bool {
	ct, ok := contentTypeValue(ex)
	if !ok {
		return false
	}
	essence := mediaEssence(ct)
	return essence != "" && essence != "text/html"
}

func isHTML(ex models.Exchange, body string) bool {
	if ct, ok := contentTypeValue(ex); ok {
		// The media-type essence decides: a parameter
		// mentioning text/html, or text/htmlx, is not an
		// HTML page (hardening 2026-12-16). An
		// unparseable essence decides nothing (wave15).
		if essence := mediaEssence(ct); essence != "" {
			return essence == "text/html"
		}
	}
	return htmlSniffRe.MatchString(body)
}

func templateOf(raw string) string {
	// Browsers treat backslash as a path separator in
	// special-scheme URLs; the recorded spelling must
	// template as the route it served.
	u, err := url.Parse(cleanRawURL(raw))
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
		parts = append(parts, displaySegment(seg))
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

// displayTemplate scrubs a stored template segment by
// segment for Detail, so hand-built entries get the same
// treatment as Analyze output.
func displayTemplate(template string) string {
	if template == "" {
		return "/"
	}
	parts := []string{}
	total := 0
	for _, seg := range strings.Split(template, "/") {
		if seg == "" {
			continue
		}
		shown := displaySegment(seg)
		total += len(shown) + 1
		if total > 512 {
			// Bound the rendered template so a long
			// recorded route (or hand-built entry)
			// cannot mint an unbounded Detail line;
			// aggregation keeps the full template.
			parts = append(parts, "{redacted}")
			break
		}
		parts = append(parts, shown)
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

var credentialSegmentNames = map[string]bool{
	"password": true, "passwd": true, "pwd": true,
	"secret": true, "token": true, "apikey": true,
	"api-key": true, "auth": true, "session": true,
	"sid": true, "csrf": true, "otp": true,
	"credential": true, "authorization": true,
	"user": true, "username": true, "root": true,
}

// displaySegment renders one path segment for a template:
// lookalikes fold, secret/credential-bearing and over-long
// segments redact, identifier spellings (bare, prefixed,
// signed, colon sub-action, extension) fold to {id} forms,
// and ordinary route structure survives.
func displaySegment(seg string) string {
	seg = foldLookalikes(seg)
	if utf8.RuneCountInString(seg) > 128 {
		return "{redacted}"
	}
	if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") &&
		len(seg) > 2 {
		inner := seg[1 : len(seg)-1]
		if containsSecretShape(inner) ||
			models.IsTokenPathSegment(inner) {
			return "{redacted}"
		}
		if isIDShaped(inner) {
			return "{id}"
		}
		return seg
	}
	if name, _, ok := strings.Cut(seg, "="); ok &&
		credentialSegmentNames[strings.ToLower(name)] {
		return strings.ToLower(name) + "={redacted}"
	}
	if name, _, ok := strings.Cut(seg, ":"); ok &&
		credentialSegmentNames[strings.ToLower(name)] {
		return "{redacted}"
	}
	if isUserPasswordSegment(seg) {
		return "{redacted}"
	}
	// A glued identifier value must not ride through on
	// the route shape around it: x=<uuid>, 42:<uuid>,
	// usr-<uuid> and name=<email> fold the value half
	// (wave15; the bare/prefixed rules below kept most
	// of a UUID verbatim).
	if name, value, ok := strings.Cut(seg, "="); ok && value != "" {
		switch {
		case isIDShaped(value):
			return name + "={id}"
		case isEmailShaped(value) || containsSecretShape(value) ||
			models.IsTokenPathSegment(value):
			return name + "={redacted}"
		}
	}
	if left, right, ok := strings.Cut(seg, ":"); ok && right != "" {
		switch {
		case isIDShaped(right):
			if isIDShaped(left) {
				left = "{id}"
			}
			return left + ":{id}"
		case isEmailShaped(right) || containsSecretShape(right) ||
			models.IsTokenPathSegment(right):
			if isIDShaped(left) {
				left = "{id}"
			}
			return left + ":{redacted}"
		}
	}
	if containsSecretShape(seg) || isEmailShaped(seg) ||
		credentialPrefixedValue(seg) || credentialNameValue(seg) {
		return "{redacted}"
	}
	if folded, ok := foldGluedUUID(seg); ok {
		return cleanSegment(folded)
	}
	if folded, ok := foldIDSegment(seg); ok {
		return folded
	}
	return cleanSegment(models.FoldPathSegment(seg))
}

// foldGluedUUID replaces a UUID embedded in a segment
// (usr-<uuid>, doc_<uuid>) with {id}, keeping the route
// shape around it.
func foldGluedUUID(seg string) (string, bool) {
	for i := 0; i+36 <= len(seg); i++ {
		cand := seg[i : i+36]
		if cand[8] != '-' || cand[13] != '-' ||
			cand[18] != '-' || cand[23] != '-' {
			continue
		}
		hex := true
		for j := 0; j < len(cand); j++ {
			c := cand[j]
			if c == '-' {
				continue
			}
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
				c >= 'A' && c <= 'F') {
				hex = false
				break
			}
		}
		if hex {
			return seg[:i] + "{id}" + seg[i+36:], true
		}
	}
	return "", false
}

// foldIDSegment folds identifier spellings the bare
// numeric/UUID/ObjectId rule misses: signed numbers,
// prefixed sequential IDs (usr_41, doc-9), and an ID with
// a colon sub-action or file extension (42:cancel,
// 42.json), keeping the route shape around the value.
func foldIDSegment(seg string) (string, bool) {
	if isIDShaped(seg) {
		return "{id}", true
	}
	if len(seg) > 1 && (seg[0] == '-' || seg[0] == '+') &&
		isAllDigits(seg[1:]) {
		return "{id}", true
	}
	if left, right, ok := strings.Cut(seg, ":"); ok &&
		right != "" && isIDShaped(left) {
		return "{id}:" + right, true
	}
	if i := strings.LastIndex(seg, "."); i > 0 &&
		isAllDigits(seg[:i]) && isAllLetters(seg[i+1:]) {
		return "{id}." + seg[i+1:], true
	}
	if i := strings.LastIndexAny(seg, "-_"); i > 0 &&
		isAllDigits(seg[i+1:]) && hasLetter(seg[:i]) {
		return seg[:i+1] + "{id}", true
	}
	return "", false
}

func isAllLetters(s string) bool {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return s != ""
}

func hasLetter(s string) bool {
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return true
		}
	}
	return false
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

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("\t", "", "\r", "", "\n", "")
