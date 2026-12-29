// Package cookieprefix inventories RFC 6265bis cookie
// name-prefix rule violations in recorded Set-Cookie
// attribute flags.
//
// The prefixes are a browser-enforced contract:
//   - __Host- cookies must be Secure, must carry Path=/,
//     and must not carry a Domain attribute. That pins the
//     cookie to one host and stops a sibling subdomain
//     from tossing a same-named cookie into the jar.
//   - __Secure- cookies must be Secure.
//
// A server that emits a prefix-named cookie violating its
// own contract either has the cookie rejected by the
// browser (sessions that mysteriously do not stick) or,
// on a client that does not enforce prefixes, keeps a
// name that promises a guarantee the attributes do not
// keep. headerpolicy judges Secure/HttpOnly/SameSite on
// session-like cookies and csrfguard judges CSRF defence;
// neither reads the prefix contract, because until
// 2026-12-12 the recorder discarded the cookie name
// without recording which prefix category it carried.
// The recorder now stores the category only ("host" /
// "secure" / ""), plus Domain presence and Path=/ — the
// name and value are still discarded at capture.
//
// Verdicts:
//   - cookieprefix_host_violation (loud): a __Host-
//     cookie missing Secure, carrying Domain, or without
//     Path=/ (shapes name each broken rule).
//   - cookieprefix_secure_violation (loud): a __Secure-
//     cookie missing Secure.
//   - cookieprefix_case_mismatch (loud): the name carries
//     the prefix letters in the wrong case (__HOST-,
//     __SECURE-); browsers match prefixes
//     case-sensitively, so the cookie earns none of the
//     protection its name advertises (panel review
//     2026-12-12). A prefix cookie emitted over plaintext
//     http (non-localhost) likewise breaks the contract:
//     shape insecure-transport on the violation verdicts.
//   - cookieprefix_host_ok (quiet): __Host- contract kept.
//   - cookieprefix_secure_ok (quiet): __Secure- contract
//     kept.
//   - cookieprefix_unjudgeable (quiet): a Set-Cookie
//     header was captured without cookie attribute flags
//     (an older recording), so no prefix judgement is
//     possible. Counted, never silently treated as fine.
//
// Signals, not findings: the recording shows the emitted
// shape; whether the deployment's clients enforce
// prefixes, and whether the cookie is security-bearing,
// is confirmation work. No cookie name or value is ever
// recorded or printed — prefix category and attribute
// shapes only.
package cookieprefix

import (
	"crypto/sha256"
	"html"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

const (
	VerdictHostViolation   = "cookieprefix_host_violation"
	VerdictSecureViolation = "cookieprefix_secure_violation"
	VerdictCaseMismatch    = "cookieprefix_case_mismatch"
	VerdictHostOK          = "cookieprefix_host_ok"
	VerdictSecureOK        = "cookieprefix_secure_ok"
	VerdictUnjudgeable     = "cookieprefix_unjudgeable"
)

// knownShapes is every shape judge can emit; Detail
// prints no other shape string.
var knownShapes = map[string]bool{
	"missing-secure": true, "domain-present": true,
	"path-absent": true, "path-not-root": true,
	"insecure-transport":       true,
	"host-contract-kept":       true,
	"secure-contract-kept":     true,
	"host-prefix-wrong-case":   true,
	"secure-prefix-wrong-case": true,
	"no-cookie-flags":          true,
}

// Entry is one aggregated cookieprefix signal. Shapes
// names the broken rules (missing-secure, domain-present,
// path-not-root) or the kept contract; never a cookie
// name or value.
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
	// Hand-built entries get the same scrubbing Analyze
	// applies, so a secret-shaped method, template,
	// identity or shape never prints (2026-12-19).
	method := normalizeMethod(e.Method)
	template := scrubTemplate(e.Template)
	var idList []string
	for _, id := range e.Identities {
		if id = normalizeLabel(id); id != "" {
			idList = append(idList, id)
		}
	}
	ids := strings.Join(capDedup(idList), ", ")
	var shapeList []string
	for _, s := range e.Shapes {
		if knownShapes[s] {
			shapeList = append(shapeList, s)
		}
	}
	shapes := strings.Join(capDedup(shapeList), ", ")
	statuses := e.Statuses
	if len(statuses) > 64 {
		statuses = statuses[:64]
	}
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	if shapes == "" && len(e.Shapes) > 0 {
		shapes = "unrecognised shapes"
	}
	switch e.Verdict {
	case VerdictHostViolation:
		return fmt.Sprintf("%s %s sets a __Host- cookie breaking its prefix contract (%s) — signal only: browsers reject such cookies or the name promises host-pinning the attributes do not keep (cookie tossing); %d hit(s), identities %s, statuses %v — fix if confirmed: set Secure, Path=/ and no Domain on __Host- cookies, or drop the prefix",
			method, template, shapes, hits, ids, statuses)
	case VerdictCaseMismatch:
		return fmt.Sprintf("%s %s sets a cookie whose name carries a prefix in the wrong case (%s) — signal only: browsers match __Host-/__Secure- case-sensitively, so this cookie earns no prefix protection; %d hit(s), identities %s, statuses %v — fix if confirmed: rename with the exact-case prefix and keep its contract, or drop the prefix letters",
			method, template, shapes, hits, ids, statuses)
	case VerdictSecureViolation:
		return fmt.Sprintf("%s %s sets a __Secure- cookie without the Secure attribute (%s) — signal only: the prefix contract is broken and the cookie can travel over plaintext http; %d hit(s), identities %s, statuses %v — fix if confirmed: add Secure or drop the prefix",
			method, template, shapes, hits, ids, statuses)
	case VerdictHostOK:
		return fmt.Sprintf("%s %s sets a __Host- cookie keeping its prefix contract (%s); %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	case VerdictSecureOK:
		return fmt.Sprintf("%s %s sets a __Secure- cookie keeping its prefix contract (%s); %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	default:
		return fmt.Sprintf("%s %s sets a cookie whose attribute flags were not captured, so prefix rules cannot be judged (%s); %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	}
}

// capDedup de-duplicates a Detail list and caps it, so a
// hand-built entry with a huge or repeated identity/shape
// list cannot mint an unbounded Detail line (wave 41,
// mirroring basetag wave 38).
func capDedup(list []string) []string {
	seen := map[string]bool{}
	out := list[:0]
	for _, v := range list {
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
		if len(out) == 64 {
			break
		}
	}
	return out
}

// Analyze inventories cookie prefix shapes in recorded
// responses, loud first, then method, template and
// verdict. Every status is judged: browsers apply the
// prefix contract to Set-Cookie on redirects and error
// responses too.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shapes []string) {
		method := normalizeMethod(ex.Method)
		origin := originKey(ex.URL)
		key := strings.Join([]string{method, template, verdict, origin}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				origin:     origin,
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				shapes:     map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if id := normalizeLabel(ex.IdentityLabel); id != "" {
			g.identities[id] = true
		}
		g.statuses[ex.Status] = true
		for _, s := range shapes {
			g.shapes[s] = true
		}
	}

	for _, ex := range exchanges {
		template := templateOf(ex.URL)
		for _, h := range ex.ResponseHeaders {
			if !h.Present || normalizeHeaderName(h.Name) != "set-cookie" {
				continue
			}
			if len(h.Cookies) == 0 {
				add(ex, template, VerdictUnjudgeable, false, []string{"no-cookie-flags"})
				continue
			}
			for _, c := range h.Cookies {
				verdict, loud, shapes := judge(c, insecureTransport(ex.URL))
				if verdict == "" {
					continue
				}
				add(ex, template, verdict, loud, shapes)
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
		g.entry.Shapes = sortedKeys(g.shapes)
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
// one entry, pooling identities, hits and broken-rule
// shapes across origins (csrfguard host-key parity).
// The key is never printed. Host identity is IDNA-only:
// a homograph/math-letter host is a different origin and
// must not pool with the Latin host it imitates, while
// punycode/unicode, inet_aton and IP-literal spellings
// of one host group together (2026-12-26).
func originKey(raw string) string {
	normalized := normalizeRawURL(raw)
	u, err := url.Parse(normalized)
	if err != nil || u.Host == "" {
		// An unparseable authority still names one
		// origin: key on the raw authority (userinfo
		// stripped, never printed) so distinct
		// authorities do not pool into the hostless
		// bucket. A genuinely hostless URL has no
		// authority and keeps the empty key.
		if authority := rawAuthority(normalized); authority != "" {
			return "raw|" + authority
		}
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.TrimRight(strings.ToLower(
		perfReplacer1.Replace(foldFullwidthFormat(u.Hostname()))), ".")
	host = canonicalOriginHost(host)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			host = ip4.String()
		} else {
			host = ip.String()
		}
	} else if canonical, ok := parseWHATWGIPv4(host); ok {
		host = canonical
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
// URL Go could not parse, userinfo stripped.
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
	return strings.TrimRight(strings.ToLower(rest), ".")
}

// judge applies the prefix contract to one cookie's
// attribute flags. A cookie with no prefix category is
// not this module's business and yields no verdict.
// judge applies the prefix contract to one cookie's
// attribute flags. A cookie with no prefix category is
// not this module's business and yields no verdict.
// insecureTransport reports the cookie was emitted over
// plaintext http on a non-localhost origin, where the
// prefix contract cannot hold whatever the attributes say.
func judge(c models.CookieFlags, insecure bool) (string, bool, []string) {
	prefix := normalizePrefixCategory(c.Prefix)
	switch prefix {
	case "host-case", "secure-case":
		// Wrong case earns no prefix protection; a
		// missing Secure attribute is named too, not
		// silently dropped (2026-12-29). Transport
		// stays unshaped here (wave39 pin).
		shapes := []string{strings.TrimSuffix(prefix, "-case") + "-prefix-wrong-case"}
		if !c.Secure {
			shapes = append(shapes, "missing-secure")
		}
		return VerdictCaseMismatch, true, shapes
	case "host":
		var broken []string
		if insecure {
			broken = append(broken, "insecure-transport")
		}
		if !c.Secure {
			broken = append(broken, "missing-secure")
		}
		if c.DomainPresent {
			broken = append(broken, "domain-present")
		}
		if !c.PathPresent && !c.PathRoot {
			broken = append(broken, "path-absent")
		} else if !c.PathRoot {
			broken = append(broken, "path-not-root")
		}
		if len(broken) > 0 {
			return VerdictHostViolation, true, broken
		}
		return VerdictHostOK, false, []string{"host-contract-kept"}
	case "secure":
		var broken []string
		if insecure {
			broken = append(broken, "insecure-transport")
		}
		if !c.Secure {
			broken = append(broken, "missing-secure")
		}
		if len(broken) > 0 {
			return VerdictSecureViolation, true, broken
		}
		return VerdictSecureOK, false, []string{"secure-contract-kept"}
	default:
		return "", false, nil
	}
}

// normalizePrefixCategory folds recorder drift in the
// prefix category: case, lookalikes, unicode spaces,
// hyphens and dots as separators all name the same
// category (wave 41). Unknown categories — including
// the literal __Host- name, which is not a category —
// still judge nothing.
func normalizePrefixCategory(prefix string) string {
	// Percent- or entity-encoded spellings (%68ost,
	// &#104;ost) name the same category; one decode
	// only, so a double-encoded spelling stays
	// unknown (2026-12-29b).
	prefix = html.UnescapeString(strings.TrimSpace(prefix))
	if decoded, err := url.PathUnescape(prefix); err == nil {
		prefix = decoded
	}
	prefix = strings.ToLower(strings.TrimSpace(foldLookalikes(prefix)))
	// Combining marks ride on a base letter without
	// changing the word, and a long s folds to s
	// (2026-12-29c).
	prefix = strings.Map(func(r rune) rune {
		switch {
		case r >= 0x0300 && r <= 0x036f ||
			r >= 0x1ab0 && r <= 0x1aff ||
			r >= 0x1dc0 && r <= 0x1dff ||
			r >= 0x20d0 && r <= 0x20ff ||
			r >= 0xfe20 && r <= 0xfe2f:
			return -1
		case r == 'ſ':
			return 's'
		}
		return r
	}, prefix)
	prefix = strings.Map(func(r rune) rune {
		switch {
		case r == '_' || r == '.' || r == ' ' || r == '\t' ||
			r == '/' || r == ':' || r == '+' || r == '|' ||
			r == '\n' || r == '\r' || r == 0x00a0 ||
			r >= 0x2000 && r <= 0x200a || r == 0x202f ||
			r == 0x205f || r == 0x3000 ||
			r >= 0x2010 && r <= 0x2015 || r == 0x2212:
			return '-'
		}
		return r
	}, prefix)
	for strings.Contains(prefix, "--") {
		prefix = strings.ReplaceAll(prefix, "--", "-")
	}
	// A trailing separator ("host-", "secure-") stays
	// unknown: pinned by the hardening tests, it is
	// not a category the recorder emits.
	// Reversed and glued case spellings are the same
	// recorder category (2026-12-26).
	switch prefix {
	case "case-host", "hostcase":
		return "host-case"
	case "case-secure", "securecase":
		return "secure-case"
	}
	return prefix
}

// insecureTransport reports whether the exchange URL is
// plaintext http/ws on a non-localhost host. Localhost and
// loopback are potentially trustworthy origins where
// browsers accept Secure cookies over http, so lab
// recordings there are not flagged for transport alone.
// The whole 127/8 range is loopback, and the trailing-dot
// FQDN spellings (localhost., dev.localhost.) name the
// same hosts (hardening 2026-12-16); lookalike hosts
// (localhost.evil.example, unicode homographs) are not
// exempt. WHATWG IPv4 spellings (127.1, 0x7f000001,
// 2130706433, 0177.0.0.1) and IPv4-mapped IPv6 fold to
// dotted decimal before the check (wave 39). A hostless
// or unparseable URL invents no transport shape.
func insecureTransport(raw string) bool {
	normalized := normalizeRawURL(raw)
	u, err := url.Parse(normalized)
	if err != nil {
		// A plaintext http URL Go cannot parse (e.g. an
		// encoded tab/space/slash glued into the host,
		// localhost%09.evil.example) is not thereby a
		// trustworthy origin: flag it unless the authority
		// is plainly loopback. A hostless URL still
		// invents no shape (wave 11).
		return unparseableHTTPInsecure(normalized)
	}
	// ws:// is plaintext HTTP upgrade transport: a
	// Set-Cookie on the handshake travels unencrypted
	// exactly as over http:// (wave 23).
	if !strings.EqualFold(u.Scheme, "http") &&
		!strings.EqualFold(u.Scheme, "ws") {
		return false
	}
	host := u.Hostname()
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	// Fullwidth and unicode-dot spellings name the same
	// host in a browser; homoglyphs deliberately do not
	// fold here — a Cyrillic lookalike of localhost is an
	// external host, not loopback (2026-12-19).
	host = foldFullwidthFormat(host)
	host = perfReplacer1.Replace(host)
	host = strings.TrimRight(strings.ToLower(host), ".")
	if host == "" {
		return false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return false
	}
	if canonical, ok := parseWHATWGIPv4(host); ok {
		return !strings.HasPrefix(canonical, "127.")
	}
	return true
}

// unparseableHTTPInsecure judges an http URL url.Parse
// rejected: insecure unless its authority host, after
// percent-decoding and fullwidth/unicode-dot folding, is
// plainly localhost/loopback or absent.
func unparseableHTTPInsecure(raw string) bool {
	i := strings.Index(raw, ":")
	if i <= 0 || (!strings.EqualFold(raw[:i], "http") &&
		!strings.EqualFold(raw[:i], "ws")) {
		return false
	}
	rest := strings.TrimPrefix(raw[i+1:], "//")
	authority := rest
	if j := strings.IndexAny(authority, "/?#"); j >= 0 {
		authority = authority[:j]
	}
	if j := strings.LastIndex(authority, "@"); j >= 0 {
		authority = authority[j+1:]
	}
	host := authority
	if strings.HasPrefix(host, "[") {
		if j := strings.Index(host, "]"); j >= 0 {
			host = host[1:j]
		}
	} else if j := strings.LastIndex(host, ":"); j >= 0 {
		host = host[:j]
	}
	if decoded, err := url.PathUnescape(host); err == nil {
		host = decoded
	}
	host = foldFullwidthFormat(host)
	host = perfReplacer1.Replace(host)
	host = strings.TrimRight(strings.ToLower(host), ".")
	if host == "" || host == "localhost" ||
		strings.HasSuffix(host, ".localhost") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return false
	}
	if canonical, ok := parseWHATWGIPv4(host); ok &&
		strings.HasPrefix(canonical, "127.") {
		return false
	}
	return true
}

// parseWHATWGIPv4 folds WHATWG IPv4 spellings (127.1,
// 0x7f000001, 0177.0.0.1, 2130706433) to dotted decimal,
// as in the shared htmlscan surface.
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

// templateOf collapses ID-like path segments so the same
// endpoint groups together; matrix parameters are dropped,
// dot segments resolve as a browser resolves them, and
// secret-shaped segments never print (2026-12-19).
func templateOf(raw string) string {
	u, err := url.Parse(normalizeRawURL(raw))
	if err != nil || u.Path == "" {
		return "/"
	}
	escaped := u.EscapedPath()
	if escaped == "" {
		escaped = u.Path
	}
	path := strings.ReplaceAll(foldLookalikes(escaped), "\\", "/")
	parts := []string{}
	for _, seg := range strings.Split(path, "/") {
		// Matrix parameters strip first, so "..;jsessionid=x"
		// resolves as the dot segment a browser resolves.
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		decoded, err := url.PathUnescape(seg)
		if err != nil {
			decoded = seg
		}
		// Percent-encoded lookalike/format bytes fold
		// like their literal spellings (wave 23).
		decoded = foldLookalikes(decoded)
		if decoded == "" || decoded == "." {
			continue
		}
		if decoded == ".." {
			if len(parts) > 0 {
				parts = parts[:len(parts)-1]
			}
			continue
		}
		// An encoded slash/backslash is one segment, not
		// a separator: it neither resolves dot segments
		// nor groups with the split spelling, and a
		// credential-shaped part redacts the whole
		// segment (wave 23).
		if strings.ContainsAny(decoded, "/\\") {
			redact := false
			for _, part := range strings.FieldsFunc(decoded,
				func(r rune) bool { return r == '/' || r == '\\' }) {
				lower := strings.ToLower(foldLookalikes(part))
				if isCredentialName(part) ||
					containsSecretShape(part) ||
					strings.Contains(lower, "token") ||
					strings.Contains(lower, "secret") ||
					strings.Contains(lower, "password") {
					redact = true
				}
			}
			if redact {
				parts = append(parts, "{redacted}")
			} else {
				seg = perfReplacer2.Replace(seg)
				parts = append(parts, scrubSegment(seg))
			}
			continue
		}
		if isIDShaped(decoded) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, scrubSegment(decoded))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

// normalizeRawURL applies the WHATWG cleanups a browser
// applies before navigating: leading/trailing C0-or-space
// trimmed, tab/CR/LF removed anywhere, and for the
// special http/https schemes backslashes are slashes and
// a missing "//" still names a host.
func normalizeRawURL(raw string) string {
	// A BOM / format-character prefix is recorder drift,
	// not part of the scheme: strip it with the C0 trim
	// so the URL still templates and its transport still
	// judges (wave 41).
	raw = strings.TrimFunc(raw, func(r rune) bool {
		return r <= 0x20 || r == 0xfeff || r == 0x200b ||
			r == 0x2060 || r == 0x00ad
	})
	raw = wsStripReplacer.Replace(raw)
	if i := strings.Index(raw, ":"); i > 0 {
		scheme := strings.ToLower(raw[:i])
		if scheme == "http" || scheme == "https" ||
			scheme == "ws" || scheme == "wss" {
			rest := strings.ReplaceAll(raw[i+1:], "\\", "/")
			if !strings.HasPrefix(rest, "//") {
				rest = "//" + strings.TrimLeft(rest, "/")
			}
			raw = scheme + ":" + decodeHostAuthority(rest)
		}
	}
	return raw
}

// decodeHostAuthority percent-decodes the host part of a
// "//authority/path" rest, which Go's url.Parse rejects
// outright while a browser resolves it (http://%6cocalhost
// is loopback, http://localhost%2eevil.example is not).
// Decoding happens only when the result stays host-shaped,
// so an encoded slash or colon cannot truncate the host.
func decodeHostAuthority(rest string) string {
	if !strings.HasPrefix(rest, "//") {
		return rest
	}
	authority, tail := rest[2:], ""
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		authority, tail = authority[:i], authority[i:]
	}
	userinfo, hostport := "", authority
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		userinfo, hostport = authority[:i+1], authority[i+1:]
	}
	if strings.HasPrefix(hostport, "[") {
		return rest
	}
	host, port := hostport, ""
	if i := strings.LastIndex(hostport, ":"); i >= 0 {
		host, port = hostport[:i], hostport[i:]
	}
	decoded, err := url.PathUnescape(host)
	if err != nil || decoded == host {
		return rest
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-' || r == '.' ||
			r == '_' || r > 127) {
			return rest
		}
	}
	return "//" + userinfo + decoded + port + tail
}

// scrubSegment folds one template segment for display:
// oversized, secret-shaped and credential-pair segments
// never print verbatim.
func scrubSegment(seg string) string {
	if utf8.RuneCountInString(seg) > 128 {
		return "{redacted}"
	}
	if at := strings.LastIndex(seg, "@"); at > 0 && at < len(seg)-1 {
		// An email-shaped segment (alice@intranet)
		// is an identity, not route structure.
		return "{redacted}"
	}
	if containsSecretShape(strings.Trim(seg, "{}")) ||
		credentialPrefixedValue(seg) {
		return "{redacted}"
	}
	if name, _, ok := strings.Cut(seg, "="); ok && isCredentialName(name) {
		return strings.ToLower(foldLookalikes(name)) + "={redacted}"
	}
	if name, _, ok := strings.Cut(seg, ":"); ok &&
		(isCredentialName(name) || isColonCredentialName(name)) {
		return "{redacted}"
	}
	if isUserPasswordSegment(seg) {
		return "{redacted}"
	}
	if folded, ok := foldIDSegment(seg); ok {
		return folded
	}
	return models.FoldPathSegment(seg)
}

// isUserPasswordSegment reports whether a segment is a
// user:password- or user=password-shaped pair whose
// password half must not print merely because the user
// half is not a known credential name
// (alice:huntersecret, alice=hunter-secret). Short
// route pairs (en:us, monkey=banana) and digit-led
// pairs (42:cancel, 12:30) stay route structure
// (2026-12-28; equals spelling and hyphen/underscore
// passwords 2026-12-28b).
func isUserPasswordSegment(seg string) bool {
	i := strings.IndexAny(seg, ":=")
	if i <= 0 {
		return false
	}
	left, right := seg[:i], seg[i+1:]
	if right == "" || isAllDigits(left) {
		return false
	}
	for _, r := range left {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	alnum, digit := 0, false
	for _, r := range right {
		switch {
		case r >= '0' && r <= '9':
			alnum, digit = alnum+1, true
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			alnum++
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return alnum >= 8 || alnum >= 6 && digit
}

// foldIDSegment folds identifier spellings the bare
// numeric/UUID/ObjectId rule misses: signed numbers,
// prefixed sequential IDs (usr_41, doc-9) and an ID
// with a file extension (42.json), cspguard parity
// (2026-12-26: these printed the ID verbatim).
func foldIDSegment(seg string) (string, bool) {
	if isIDShaped(seg) {
		return "{id}", true
	}
	if len(seg) > 1 && (seg[0] == '-' || seg[0] == '+') &&
		isAllDigits(seg[1:]) {
		return "{id}", true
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

// scrubTemplate applies segment hygiene to a whole
// template (hand-built entries included).
func scrubTemplate(template string) string {
	// Backslashes are path separators to a browser, so
	// a hand-built \login\alice:huntersecret template
	// scrubs segment by segment like the recorded
	// spelling (2026-12-28b).
	parts := strings.Split(strings.ReplaceAll(
		foldLookalikes(template), "\\", "/"), "/")
	for i, part := range parts {
		if part == "" || part == "{id}" || part == "{redacted}" {
			continue
		}
		parts[i] = scrubSegment(part)
	}
	return strings.Join(parts, "/")
}

func isCredentialName(name string) bool {
	norm := perfReplacer3.
		Replace(strings.ToLower(foldLookalikes(name)))
	switch norm {
	case "password", "passwd", "pwd", "token", "secret",
		"apikey", "auth", "session", "sessionid", "sid",
		"jsessionid", "phpsessid", "credential", "credentials",
		"authorization", "privatekey", "bearer":
		return true
	}
	// Compound names (client_secret, refresh_token,
	// accessToken, user_password, session_key) carry the
	// same credential value after = or : as the bare
	// names; the exact list alone printed it (wave 41).
	segments := strings.FieldsFunc(strings.ToLower(foldLookalikes(name)),
		func(r rune) bool { return r == '_' || r == '-' || r == '.' })
	for i, seg := range segments {
		switch seg {
		case "token", "secret", "password", "passwd", "pwd",
			"credential", "credentials", "apikey", "auth",
			"session", "sid", "jsessionid", "phpsessid":
			return true
		}
		if (seg == "api" || seg == "private" || seg == "encryption" ||
			seg == "signing" || seg == "master" || seg == "session" ||
			seg == "auth" || seg == "access") &&
			i+1 < len(segments) && segments[i+1] == "key" {
			return true
		}
	}
	for _, kw := range []string{"token", "secret", "password",
		"passwd", "credential", "apikey", "privatekey",
		"sessionid", "jsessionid"} {
		if strings.HasSuffix(norm, kw) && len(norm) > len(kw) {
			return true
		}
		if strings.HasPrefix(norm, kw) {
			switch norm[len(kw):] {
			case "value", "key", "hash", "code", "data":
				return true
			}
		}
	}
	// CamelCase *key compounds (sessionKey=…,
	// encryptionKey=…) printed verbatim before: no
	// separator split them into segments and the
	// suffix list had no bare "key" (2026-12-23
	// review).
	if strings.HasSuffix(norm, "key") && len(norm) > 3 {
		switch norm {
		case "monkey", "turkey", "hockey", "donkey", "whiskey":
			return false
		}
		return true
	}
	return false
}

// isColonCredentialName names the userinfo-shaped colon
// pairs (user:secret) that must never print; plain word
// pairs such as en:us stay route structure.
func isColonCredentialName(name string) bool {
	switch strings.ToLower(foldLookalikes(name)) {
	case "user", "username", "root", "admin":
		return true
	}
	return false
}

func normalizeHeaderName(name string) string {
	// Unicode hyphens and stray internal whitespace or a
	// trailing colon are recorder drift for the same
	// header (wave 41); set_cookie stays a different
	// header and never judges.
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

// normalizeLabel folds an identity label: lookalikes and
// format characters fold so spelling twins aggregate,
// case folds, and a secret/email-shaped or oversized
// label renders {redacted}~hash so distinct labels stay
// distinct without printing (2026-12-19).
func normalizeLabel(label string) string {
	label = foldLookalikes(label)
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, label)
	// Commas/semicolons cannot forge a list in Detail
	// (2026-12-26); the first word still judges, as
	// pinned by wave39 ("alice\nFAKE" is alice).
	label = strings.NewReplacer(",", " ", ";", " ").Replace(label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	label = strings.ToLower(fields[0])
	if containsSecretShape(label) || strings.Contains(label, "@") ||
		credentialPrefixedValue(label) ||
		isCredentialPairLabel(label) || isUserPasswordSegment(label) ||
		utf8.RuneCountInString(label) > 64 {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return label
}

// isCredentialPairLabel reports whether a label is a
// credential name=value or name:value pair
// (token=..., access_token:...), whose value must not
// print as an identity (wave 41).
func isCredentialPairLabel(label string) bool {
	for _, sep := range []string{"=", ":"} {
		if name, _, ok := strings.Cut(label, sep); ok &&
			(isCredentialName(name) || isColonCredentialName(name)) {
			return true
		}
	}
	return false
}

// normalizeMethod folds a method: fullwidth/format
// spellings aggregate with the plain verb, and a
// secret-shaped, oversized or non-method-shaped method
// renders {redacted} instead of printing (2026-12-19).
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, foldLookalikes(method))
	method = strings.ToUpper(method)
	if method == "" {
		return ""
	}
	if containsSecretShape(method) || utf8.RuneCountInString(method) > 16 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

// foldLookalikes folds fullwidth ASCII and Cyrillic/Greek
// homoglyph letters to the Latin letter they imitate and
// drops format/bidi/variation characters, so spelling
// twins aggregate and spoofing bytes never print.
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		if folded, ok := foldMathCircled(r); ok {
			return folded
		}
		return foldFullwidthFormatRune(r)
	}, s)
}

// foldMathCircled folds mathematical alphanumeric and
// circled/parenthesised letters to the ASCII letter they
// imitate (𝐭𝐨𝐤𝐞𝐧, ⓣⓞⓚⓔⓝ), so lookalike spellings
// aggregate and classify like the plain spelling
// (wave 41). Hostnames deliberately do not use this:
// a mathematical localhost is not loopback.
func foldMathCircled(r rune) (rune, bool) {
	if folded, ok := foldExtraDisguise(r); ok {
		return folded, true
	}
	for _, base := range []rune{
		0x1d400, 0x1d434, 0x1d468, 0x1d49c, 0x1d4d0,
		0x1d504, 0x1d538, 0x1d56c, 0x1d5a0, 0x1d5d4,
		0x1d608, 0x1d63c, 0x1d670,
	} {
		if r >= base && r < base+26 {
			return 'A' + r - base, true
		}
		if r >= base+26 && r < base+52 {
			return 'a' + r - base - 26, true
		}
	}
	switch {
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6, true
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0, true
	case r >= 0x249c && r <= 0x24b5:
		return 'a' + r - 0x249c, true
	}
	return r, false
}

// foldFullwidthFormat is foldLookalikes without the
// homoglyph fold, for hostnames.
func foldFullwidthFormat(s string) string {
	return strings.Map(foldFullwidthFormatRune, s)
}

func foldFullwidthFormatRune(r rune) rune {
	switch {
	case r >= 0xff01 && r <= 0xff5e:
		return r - 0xfee0
	case r == 0x3000:
		return ' '
	case r == 0x00ad || r == 0x061c || r == 0x180e ||
		r >= 0x200b && r <= 0x200f ||
		r >= 0x202a && r <= 0x202e ||
		r >= 0x2060 && r <= 0x2064 ||
		r >= 0x2066 && r <= 0x206f ||
		r == 0xfeff || r >= 0xfe00 && r <= 0xfe0f:
		return -1
	}
	return r
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'ν': 'v', 'κ': 'k',
	'ι': 'i', 'ω': 'w', 'χ': 'x',
}

// containsSecretShape reports whether a string carries a
// credential shape anywhere: a known provider prefix
// glued into it, or a token-shaped field.
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-live-", "sk_live_", "ghp_", "gho_", "github_pat_",
		"glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxs-",
		"akia", "asia", "aiza", "-----begin",
		"sk-", "whsec_", "rk_live_", "npm_", "hf_",
		"pypi-", "xoxe-", "xoxr-", "ghp-", "gho-",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '/' || r == ':' || r == '|' ||
			r == ',' || r == ';' || r == '{' || r == '}'
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("。", ".", "．", ".", "｡", ".")
var perfReplacer2 = strings.NewReplacer("%2f", "%2F", "%5c", "%5C")
var perfReplacer3 = strings.NewReplacer("_", "", "-", "", ".", "")
