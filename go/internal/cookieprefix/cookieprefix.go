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
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictHostViolation   = "cookieprefix_host_violation"
	VerdictSecureViolation = "cookieprefix_secure_violation"
	VerdictCaseMismatch    = "cookieprefix_case_mismatch"
	VerdictHostOK          = "cookieprefix_host_ok"
	VerdictSecureOK        = "cookieprefix_secure_ok"
	VerdictUnjudgeable     = "cookieprefix_unjudgeable"
)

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
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictHostViolation:
		return fmt.Sprintf("%s %s sets a __Host- cookie breaking its prefix contract (%s) — signal only: browsers reject such cookies or the name promises host-pinning the attributes do not keep (cookie tossing); %d hit(s), identities %s, statuses %v — fix if confirmed: set Secure, Path=/ and no Domain on __Host- cookies, or drop the prefix",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCaseMismatch:
		return fmt.Sprintf("%s %s sets a cookie whose name carries a prefix in the wrong case (%s) — signal only: browsers match __Host-/__Secure- case-sensitively, so this cookie earns no prefix protection; %d hit(s), identities %s, statuses %v — fix if confirmed: rename with the exact-case prefix and keep its contract, or drop the prefix letters",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSecureViolation:
		return fmt.Sprintf("%s %s sets a __Secure- cookie without the Secure attribute (%s) — signal only: the prefix contract is broken and the cookie can travel over plaintext http; %d hit(s), identities %s, statuses %v — fix if confirmed: add Secure or drop the prefix",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictHostOK:
		return fmt.Sprintf("%s %s sets a __Host- cookie keeping its prefix contract (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSecureOK:
		return fmt.Sprintf("%s %s sets a __Secure- cookie keeping its prefix contract (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s sets a cookie whose attribute flags were not captured, so prefix rules cannot be judged (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories cookie prefix shapes in recorded
// responses, loud first, then method, template and
// verdict. Every status is judged: browsers apply the
// prefix contract to Set-Cookie on redirects and error
// responses too.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shapes []string) {
		method := normalizeMethod(ex.Method)
		key := strings.Join([]string{method, template, verdict}, "\x00")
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
		g.identities[normalizeLabel(ex.IdentityLabel)] = true
		g.statuses[ex.Status] = true
		for _, s := range shapes {
			g.shapes[s] = true
		}
	}

	for _, ex := range exchanges {
		template := templateOf(ex.URL)
		for _, h := range ex.ResponseHeaders {
			if !h.Present || !strings.EqualFold(strings.TrimSpace(h.Name), "set-cookie") {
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
		return out[i].Verdict < out[j].Verdict
	})
	return out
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
	switch strings.ToLower(strings.TrimSpace(c.Prefix)) {
	case "host-case":
		return VerdictCaseMismatch, true, []string{"host-prefix-wrong-case"}
	case "secure-case":
		return VerdictCaseMismatch, true, []string{"secure-prefix-wrong-case"}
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
		if !c.PathPresent {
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

// insecureTransport reports whether the exchange URL is
// plaintext http on a non-localhost host. Localhost and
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
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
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
// endpoint groups together; matrix parameters are dropped.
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
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, models.FoldPathSegment(seg))
		}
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
