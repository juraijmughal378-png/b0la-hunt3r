// Package hostinject is the host-injection surface
// inventory over recorded traffic: the requests where the
// client, not the server, supplied the host the application
// may build absolute URLs from.
//
// Host header injection poisons password-reset links,
// canonical/redirect URLs and shared caches when an
// application trusts a client-supplied host to construct
// absolute URLs. The same trust arrives without a header
// whenever a host-shaped value rides as a parameter —
// host, hostname, x-forwarded-host, x-host, forwarded,
// base_url, site_url or domain in the query string or the
// request body — and whenever the recorded absolute-form
// URL itself carries userinfo (user:pass@host), the shape
// that makes one parser read the userinfo as the host and
// another read the real host after the @.
//
// Limit, stated plainly: the Host header itself is every
// request, not a signal, and recorded header values for
// host-shaped names are redacted by design, so this
// module judges the presence of X-Forwarded-Host and its
// kin, their parameter mirrors, and userinfo-bearing
// URLs — never whether the supplied value was trusted. A
// clean result here says nothing about header trust; that
// needs a live probe.
//
// Entries are grouped by (method, endpoint template,
// parameter) — the endpoint is scheme://host/path with
// numeric and UUID path segments folded to {id} and the
// query string, fragment and userinfo stripped; userinfo
// entries carry the parameter name "userinfo" — and
// judged, loudest first:
//
//   - host_param_served: a host-shaped parameter with a
//     non-empty value naming a foreign host was served
//     2xx at least once. A value that merely names the
//     recorded origin itself (host=app.example.test on
//     app.example.test, base_url=https://app.example.test/)
//     is a legitimate echo no absolute URL can leave the
//     origin through, and is not flagged — the analogue
//     of hpp's same-value duplicates (Lane AE,
//     2026-12-30). Header presence is unaffected: its
//     value is redacted, so it cannot be compared.
//   - userinfo_url_served: an absolute-form URL carrying
//     userinfo was served 2xx at least once.
//   - host_param_refused: a host-shaped parameter was sent
//     and every recorded attempt was refused with a 4xx —
//     consistent with host validation being present.
//
// There is no inconclusive verdict: a group with no 2xx
// serve and not only 4xx refusals (3xx, 5xx, no status,
// …) cannot be judged from the recording and is omitted,
// as is a userinfo URL that was never served. A verdict
// is a signal, never a finding: the parameter may be
// ignored, allowlisted, or legitimate multi-tenant domain
// routing, and a 2xx serve does not prove the supplied
// host was reflected into a link or a cache entry.
// Confirmation needs a live probe watching generated
// absolute URLs; the oracle — never this inventory —
// decides.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, and values never
// recorded — an entry keeps the parameter name only, never
// the supplied host value, the userinfo username or its
// password.
package hostinject

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts, in reporting (severity) order.
const (
	VerdictHostParamServed   = "host_param_served"
	VerdictUserinfoURLServed = "userinfo_url_served"
	VerdictHostParamRefused  = "host_param_refused"
)

// ParamUserinfo is the parameter name recorded for a
// userinfo-bearing URL: the shape is named, the username
// and password never are.
const ParamUserinfo = "userinfo"

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
)

// hostParams are the normalised parameter names that hand
// the server a host to trust. Normalisation lowercases and
// drops "_", "-" and ".", so base_url, baseUrl and
// Base-URL all land on "baseurl", and x-forwarded-host and
// XForwardedHost both land on "xforwardedhost".
var hostParams = map[string]bool{
	"host": true, "hostname": true,
	"xforwardedhost": true, "xhost": true, "forwarded": true,
	"baseurl": true, "siteurl": true, "domain": true,
	"xoriginalhost": true, "forwardedhost": true, "originalhost": true,
	"httphost": true, "servername": true,
	"xforwardedserver": true, "xhttphostoverride": true,
	// 2026-12-26 review: CGI-env spellings and
	// host-steering names that evaded the inventory.
	"httpxforwardedhost": true, "httpxhost": true,
	"redirecthost": true, "returnhost": true,
	"callbackhost": true, "hosturl": true, "vhost": true,
	"virtualhost": true, "sitehost": true, "serverhost": true,
	// domain_name and kin (2026-12-28 review).
	"domainname": true, "sitedomain": true,
	"customdomain": true, "tenantdomain": true,
	"appdomain": true, "basedomain": true,
	"primarydomain": true, "serverdomain": true,
	// Base-URL kin of base_url/site_url (2026-12-28
	// second pass).
	"appurl": true, "canonicalurl": true,
}

// hostHeaderNames maps a normalised recorded header name
// to the canonical parameter name it is inventoried
// under. Presence is the signal: recorded values for
// these names are redacted by design and never read.
var hostHeaderNames = map[string]string{
	"xforwardedhost": "x-forwarded-host", "xhost": "x-host",
	"forwarded": "forwarded", "xoriginalhost": "x-original-host",
	"xforwardedserver":  "x-forwarded-server",
	"xhttphostoverride": "x-http-host-override",
	// Host-steering spellings of the same trust
	// (2026-12-29 lane K).
	"xhostoverride":     "x-host-override",
	"xrealhost":         "x-real-host",
	"xoriginalhostname": "x-original-hostname",
	"xforwardeddomain":  "x-forwarded-domain",
	"xvirtualhost":      "x-virtual-host",
}

// foldFullwidth maps fullwidth ASCII and ideographic /
// fullwidth dots to their ASCII forms, the UTS46 mapping
// a browser applies to host spellings. Homoglyph/math
// parameter spellings deliberately stay quiet (the
// server does not see "host"); identity labels fold
// them separately in normalizeLabel.
func foldFullwidth(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '０' && r <= '９':
			return '0' + (r - '０')
		case r >= 'ａ' && r <= 'ｚ':
			return 'a' + (r - 'ａ')
		case r >= 'Ａ' && r <= 'Ｚ':
			return 'A' + (r - 'Ａ')
		case r == '。' || r == '．':
			return '.'
		case r == '－':
			return '-'
		case r == '＿':
			return '_'
		}
		return r
	}, s)
}

// foldLabelLookalikes folds homoglyph/accented/math
// letters in an identity label (an analyst spelling,
// not a wire name) so twins pool and a disguised
// credential label still redacts.
func foldLabelLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		if folded, ok := foldMathCircled(r); ok {
			return folded
		}
		return r
	}, s)
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ѕ': 'S', 'Ј': 'J',
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'υ': 'u', 'χ': 'x', 'ω': 'w',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M',
	'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
	'à': 'a', 'á': 'a', 'â': 'a', 'ä': 'a', 'è': 'e', 'é': 'e',
	'ê': 'e', 'ë': 'e', 'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i',
	'ò': 'o', 'ó': 'o', 'ô': 'o', 'ö': 'o', 'ù': 'u', 'ú': 'u',
	'û': 'u', 'ü': 'u', 'ý': 'y', 'ÿ': 'y', 'ñ': 'n', 'ç': 'c',
}

func foldMathCircled(r rune) (rune, bool) {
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

// normalizeLabel folds padded/control spellings of one
// identity to its first field, so an identity can neither
// split into several nor inject a line into Detail. The
// label is length-capped so a hostile recording cannot
// bloat the report.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if r >= 0x200b && r <= 0x200f || r == 0xfeff ||
			r >= 0x202a && r <= 0x202e {
			return -1
		}
		return r
	}, foldLabelLookalikes(foldFullwidth(label)))
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	// Case twins are one identity.
	out := strings.ToLower(fields[0])
	// A secret- or email-shaped label is not an identity
	// worth printing (redirect lane pattern); the hash
	// suffix keeps distinct labels distinct.
	if secretShapedLabel(out) {
		sum := sha256.Sum256([]byte(out))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	if runes := []rune(out); len(runes) > 64 {
		sum := sha256.Sum256([]byte(out))
		out = string(runes[:64]) + "~" + hex.EncodeToString(sum[:4])
	}
	return out
}

func secretShapedLabel(label string) bool {
	lower := strings.ToLower(label)
	for _, prefix := range []string{
		"sk-", "sk_live", "ghp_", "gho_", "github_pat_",
		"glpat-", "akia", "asia", "aiza", "xoxb-", "xoxp-",
		"bearer", "basic",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	if strings.ContainsAny(label, ",;") {
		return true
	}
	if strings.Contains(label, "@") {
		return true
	}
	return models.IsTokenPathSegment(label)
}

// normalizeMethod takes the first field of a method,
// upper-cases it and keeps token characters only. Digits
// stay: GET2 is a different method from GET, not a padded
// spelling of it.
func normalizeMethod(method string) string {
	fields := strings.Fields(foldLabelLookalikes(foldFullwidth(method)))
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

func normaliseParam(name string) string {
	name = strings.TrimSpace(foldFullwidth(name))
	if i := strings.IndexAny(name, " \t\r\n#"); i >= 0 {
		name = name[:i]
	}
	lowered := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToLower(strings.TrimSpace(name)))
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, lowered)
}

func isHostParam(name string) bool {
	if hostParams[normaliseParam(name)] {
		return true
	}
	// Nested spellings carry the host in a part:
	// config[host] and config.host are the host
	// parameter to frameworks that expand them
	// (2026-12-26 review).
	for _, part := range strings.FieldsFunc(foldFullwidth(name),
		func(r rune) bool {
			return r == '[' || r == ']' || r == '.' || r == '/'
		}) {
		if hostParams[normaliseParam(part)] {
			return true
		}
	}
	// Boundary-suffixed kin: tenant_host, custom-host,
	// tenantHost, shop_domain, storeDomain are the host
	// parameter under a longer name (2026-12-28 second
	// pass). No-boundary lookalikes (myhost, ghost,
	// localhost) stay quiet.
	words := paramWords(name)
	if len(words) > 1 {
		last := words[len(words)-1]
		if last == "host" || last == "domain" {
			return true
		}
	}
	return false
}

// paramWords splits a parameter name on "_"/"-"/"." and
// camelCase transitions, lowercased.
func paramWords(name string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	prevLower := false
	for _, r := range foldFullwidth(name) {
		switch {
		case r == '_' || r == '-' || r == '.':
			flush()
			prevLower = false
		case r >= 'A' && r <= 'Z' && prevLower:
			flush()
			cur = append(cur, r)
			prevLower = false
		default:
			cur = append(cur, r)
			prevLower = r >= 'a' && r <= 'z'
		}
	}
	flush()
	return words
}

// hostParamPart returns the nested part of name that is
// a host parameter, for canonical grouping.
func hostParamPart(name string) (string, bool) {
	for _, part := range strings.FieldsFunc(foldFullwidth(name),
		func(r rune) bool {
			return r == '[' || r == ']' || r == '.' || r == '/'
		}) {
		if hostParams[normaliseParam(part)] {
			return part, true
		}
	}
	return "", false
}

// Entry is one (method, endpoint template, parameter)
// inventory row: who sent it, the statuses seen, the hit
// count and the loudest verdict. The parameter value —
// the supplied host, or the userinfo username/password —
// is never recorded.
type Entry struct {
	Method     string   // uppercased recorded method
	Endpoint   string   // scheme://host/path template; no query, no userinfo
	Verdict    string   // one of the Verdict* constants
	Param      string   // parameter name as sent ("userinfo" for userinfo URLs); never its value
	Identities []string // every identity that sent it, sorted
	Hits       int      // recorded parameter occurrences in the group
	Statuses   []int    // distinct statuses seen, sorted
}

// Detail explains the entry in one sentence. It is
// value-free: the parameter name only, never the supplied
// host value, the userinfo username or its password.
func (e Entry) Detail() string {
	// Scrub even hand-built entries (2026-12-26 review:
	// Detail printed every field verbatim, so a secret
	// in method/endpoint/param/identity leaked).
	method := normalizeMethod(e.Method)
	if len(method) > 16 || secretShapedLabel(method) {
		method = "{redacted}"
	}
	param := e.Param
	if param != ParamUserinfo {
		if isHostParam(param) {
			param = canonicalParam(param)
		} else {
			param = "{redacted}"
		}
	}
	endpoint := scrubEndpoint(e.Endpoint)
	identities := make([]string, 0, len(e.Identities))
	for _, id := range e.Identities {
		if label := normalizeLabel(id); label != "" &&
			!containsString(identities, label) {
			identities = append(identities, label)
			if len(identities) == 64 {
				break
			}
		}
	}
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	statuses := cleanStatuses(e.Statuses)
	where := fmt.Sprintf("%s %s parameter %q", method, endpoint, param)
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		hits, strings.Join(identities, ", "), joinStatuses(statuses))
	switch e.Verdict {
	case VerdictHostParamServed:
		return fmt.Sprintf("%s carried a client-supplied host value and was served 2xx (%s; value not recorded) — signal only: the host may be ignored or allowlisted, and headers are not judged by this module, so check live whether generated absolute URLs (password-reset, canonical, redirect) or cache keys trust it; fix if confirmed: derive absolute URLs from a configured canonical origin and allowlist any client-supplied host", where, seen)
	case VerdictUserinfoURLServed:
		return fmt.Sprintf("%s %s carried userinfo in the URL authority and was served 2xx (%s; username and password not recorded) — signal only: parsers disagree on userinfo@host, so check live which host the application and any downstream fetcher or link generator read; fix if confirmed: reject or strip userinfo in request URLs and build absolute URLs from a configured canonical origin", method, endpoint, seen)
	case VerdictHostParamRefused:
		return fmt.Sprintf("%s carried a client-supplied host value and every recorded attempt was refused 4xx (%s; value not recorded) — consistent with host validation being present", where, seen)
	default:
		return fmt.Sprintf("%s carried a host-shaped value that could not be judged from the recording (%s; value not recorded)", where, seen)
	}
}

// cleanStatuses dedupes and drops impossible statuses
// so a hand-built Detail cannot inflate its line.
func cleanStatuses(statuses []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, s := range statuses {
		if s < 100 || s > 599 || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) == 64 {
			break
		}
	}
	return out
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, status := range statuses {
		parts = append(parts, strconv.Itoa(status))
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories host-shaped parameters and
// userinfo-bearing URLs in the recordings, loudest
// verdict first, then method, endpoint and parameter
// order. Groups that were neither served 2xx nor only
// refused 4xx are omitted: they cannot be judged from
// the recording alone.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		userinfo   bool
		served     bool
	}
	groups := map[string]*entryAgg{}
	record := func(method, endpoint, param, identity string, status int, userinfo bool) {
		kind := "param"
		if userinfo {
			kind = "userinfo"
		}
		if !userinfo {
			param = canonicalParam(param)
		}
		key := kind + "\x00" + method + "\x00" + endpoint + "\x00" + normaliseParam(param)
		agg, ok := groups[key]
		if !ok {
			agg = &entryAgg{
				entry:      Entry{Method: method, Endpoint: endpoint, Param: param},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				userinfo:   userinfo,
			}
			groups[key] = agg
		}
		agg.entry.Hits++
		if label := normalizeLabel(identity); label != "" {
			agg.identities[label] = true
		}
		agg.statuses[status] = true
		if status >= 200 && status < 300 {
			agg.served = true
		}
	}
	for _, ex := range exchanges {
		parsed, err := parseRecordedURL(ex.URL)
		if err != nil {
			continue
		}
		method := normalizeMethod(ex.Method)
		if method == "" {
			continue
		}
		endpoint := endpointTemplate(parsed)
		// Empty userinfo ("https://@host/") is stripped
		// by browsers and carries no parser confusion;
		// a username or a password is the shape.
		if parsed.User != nil && parsed.Host != "" &&
			(parsed.User.Username() != "" || func() bool {
				_, hasPassword := parsed.User.Password()
				return hasPassword
			}()) {
			record(method, endpoint, ParamUserinfo, ex.IdentityLabel, ex.Status, true)
		}
		for _, param := range queryParams(parsed) {
			if isHostParam(param.name) && strings.TrimSpace(param.value) != "" &&
				!suppliedOwnHost(parsed, param.value) {
				record(method, endpoint, param.name, ex.IdentityLabel, ex.Status, false)
			}
		}
		seenHeaders := map[string]bool{}
		for _, header := range ex.RequestHeaders {
			if !header.Present {
				continue
			}
			canonical, ok := hostHeaderNames[normaliseHeaderName(header.Name)]
			if ok && !seenHeaders[canonical] {
				seenHeaders[canonical] = true
				record(method, endpoint, canonical, ex.IdentityLabel, ex.Status, false)
			}
		}
		for _, param := range bodyParams(ex.RequestBody) {
			if isHostParam(param.name) && strings.TrimSpace(param.value) != "" &&
				!suppliedOwnHost(parsed, param.value) {
				record(method, endpoint, param.name, ex.IdentityLabel, ex.Status, false)
			}
		}
	}
	out := []Entry{}
	for _, agg := range groups {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identities)
		entry.Statuses = sortedStatuses(agg.statuses)
		switch {
		case agg.served && agg.userinfo:
			entry.Verdict = VerdictUserinfoURLServed
		case agg.served:
			entry.Verdict = VerdictHostParamServed
		case !agg.userinfo && onlyRefused(entry.Statuses):
			entry.Verdict = VerdictHostParamRefused
		default:
			// Never served and not only refused (or a
			// userinfo URL never served): no verdict
			// covers it, so it is not inventoried.
			continue
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].Verdict) != rank(out[j].Verdict) {
			return rank(out[i].Verdict) < rank(out[j].Verdict)
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Endpoint != out[j].Endpoint {
			return out[i].Endpoint < out[j].Endpoint
		}
		return out[i].Param < out[j].Param
	})
	return out
}

// suppliedOwnHost reports whether a host-shaped
// parameter value merely names the recorded URL's own
// authority: a bare host[:port], or a URL (or
// protocol-relative //host) on the same scheme and
// authority with no userinfo, query, fragment or
// non-root path. Case, trailing dots, fullwidth
// spellings and default ports fold through
// normaliseHost, so APP.example.test.:443 on an https
// recording is the own host, while app.example.test:8443
// and app.example.test@evil.example.test are foreign.
// The value is compared in memory only, never recorded.
// A redacted (token-shaped) label never proves sameness:
// two distinct secret labels both render {redacted}, so
// only an exact spelling match suppresses there.
func suppliedOwnHost(parsed *url.URL, value string) bool {
	if parsed.Host == "" {
		return false
	}
	scheme := strings.ToLower(parsed.Scheme)
	own := normaliseHost(scheme, parsed.Host)
	sameAuthority := func(authority string) bool {
		if authority == "" || strings.ContainsAny(authority, " \t\r\n\\@") {
			return false
		}
		supplied := normaliseHost(scheme, authority)
		if strings.Contains(supplied, "{redacted}") ||
			strings.Contains(own, "{redacted}") {
			return strings.EqualFold(
				strings.TrimRight(authority, "."), parsed.Host)
		}
		return supplied == own
	}
	v := strings.TrimSpace(foldFullwidth(value))
	if strings.Contains(v, "://") || strings.HasPrefix(v, "//") {
		supplied, err := parseRecordedURL(v)
		if err != nil || supplied.User != nil ||
			supplied.RawQuery != "" || supplied.Fragment != "" ||
			(supplied.Path != "" && supplied.Path != "/") {
			return false
		}
		if supplied.Scheme != "" &&
			!strings.EqualFold(supplied.Scheme, scheme) {
			return false
		}
		return sameAuthority(supplied.Host)
	}
	// Bare authority, optionally followed by a root path.
	authority := v
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		if authority[i:] != "/" {
			return false
		}
		authority = authority[:i]
	}
	return sameAuthority(authority)
}

func rank(verdict string) int {
	switch verdict {
	case VerdictHostParamServed:
		return 0
	case VerdictUserinfoURLServed:
		return 1
	default: // VerdictHostParamRefused
		return 2
	}
}

func onlyRefused(statuses []int) bool {
	if len(statuses) == 0 {
		return false
	}
	for _, status := range statuses {
		if status < 400 || status >= 500 {
			return false
		}
	}
	return true
}

type paramValue struct {
	name  string
	value string
}

// endpointTemplate renders scheme://host/path with numeric
// and UUID segments folded to {id}. The query string,
// fragment and any userinfo are stripped, so no supplied
// host or password value can land in an entry; scheme and
// host are lowercased and a trailing slash is dropped so
// spellings of one endpoint group together. A recording
// without a host templates to its path alone.
func endpointTemplate(parsed *url.URL) string {
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		seg = strings.ToLower(seg)
		if numericRe.MatchString(seg) || uuidRe.MatchString(seg) ||
			objectIDRe.MatchString(seg) || shortIDSegment(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	// Bound the template: a hostile recording must not
	// mint an unbounded endpoint (or Detail) from a huge
	// path. Ordinary routes are far below either cap.
	for i, seg := range segments {
		if len([]rune(seg)) > 128 {
			// Fold, never truncate-print: the first 128
			// runes of a long segment are still its
			// content (2026-12-26 review).
			segments[i] = "{redacted}"
		}
	}
	if len(segments) > 32 {
		segments = append(segments[:32], "…")
	}
	endpoint := "/" + strings.Join(segments, "/")
	if parsed.Host != "" {
		scheme := strings.ToLower(parsed.Scheme)
		prefix := scheme + "://"
		if scheme == "" {
			prefix = "//"
		}
		endpoint = prefix + normaliseHost(scheme, parsed.Host) + endpoint
	}
	return endpoint
}

// parseRecordedURL parses a recorded URL the way a
// browser resolves it: tab/newline bytes are stripped
// anywhere, backslashes are slashes before the query, a
// special scheme's authority needs no slashes, a stray
// percent is literal, and a percent-encoded host decodes
// before resolution (Go's parser rejects escapes in the
// host). Without this, one obfuscated spelling silently
// drops the whole exchange from the inventory.
func parseRecordedURL(raw string) (*url.URL, error) {
	clean := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	if i := strings.Index(clean, "://"); i > 0 {
		clean = foldFullwidth(clean[:i]) + clean[i:]
	}
	if i := strings.IndexAny(clean, "?#"); i >= 0 {
		clean = strings.ReplaceAll(clean[:i], "\\", "/") + clean[i:]
	} else {
		clean = strings.ReplaceAll(clean, "\\", "/")
	}
	lowered := strings.ToLower(clean)
	for _, scheme := range []string{"https", "http", "wss", "ws", "ftp"} {
		if !strings.HasPrefix(lowered, scheme+":") {
			continue
		}
		rest := clean[len(scheme)+1:]
		switch {
		case strings.HasPrefix(rest, "//"), rest == "",
			strings.HasPrefix(rest, "?"), strings.HasPrefix(rest, "#"):
			clean = scheme + ":" + rest
		case strings.HasPrefix(rest, "/"):
			clean = scheme + "://" + rest[1:]
		default:
			clean = scheme + "://" + rest
		}
		break
	}
	clean = neutraliseStrayPercents(clean)
	parsed, err := url.Parse(clean)
	if err == nil {
		return parsed, nil
	}
	// Percent-encoded host fallback: decode the hostport
	// (after any userinfo) and retry, provided the decoded
	// form is plain host characters.
	start := -1
	if strings.HasPrefix(clean, "//") {
		start = 2
	} else if i := strings.Index(clean, "://"); i >= 0 {
		start = i + 3
	}
	if start < 0 {
		return nil, err
	}
	rest := clean[start:]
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
			r == '_' || r == ':' || r == '[' || r == ']' || r > 127) {
			return nil, err
		}
	}
	return url.Parse(clean[:start] + userinfo + decoded + suffix)
}

// neutraliseStrayPercents escapes a percent that is not
// a valid escape, so one malformed byte cannot make the
// whole URL unparseable.
func neutraliseStrayPercents(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	isHex := func(c byte) bool {
		return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
			c >= 'A' && c <= 'F'
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && (i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2])) {
			b.WriteString("%25")
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// normaliseHeaderName folds a recorded header name to
// lowercase alphanumerics only, so underscore, colon and
// spacing spellings of one header aggregate.
func normaliseHeaderName(name string) string {
	// A percent-encoded dash (x%2dforwarded%2dhost) is
	// read as the plain header by a layer that
	// percent-decodes header names (2026-12-29 lane AX
	// third pass).
	if decoded, err := url.PathUnescape(name); err == nil {
		name = decoded
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r - ('A' - 'a')
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			return r
		}
		return -1
	}, foldFullwidth(name))
}

// normaliseHost renders a host[:port] authority in
// canonical form so spellings of one service group
// together: case and fullwidth folding, trailing dots
// dropped, IP spellings folded (inet_aton IPv4 forms and
// IPv6), token-shaped labels redacted, and the port
// dropped only when it is the scheme's default —
// https://host:80 is a different service from
// https://host and must not merge with it.
func normaliseHost(scheme, hostport string) string {
	hostport = strings.ToLower(foldLabelLookalikes(foldFullwidth(strings.TrimSpace(hostport))))
	host, port := hostport, ""
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host, port = h, p
	} else {
		host = strings.TrimSuffix(host, ":")
		host = strings.TrimPrefix(host, "[")
		host = strings.TrimSuffix(host, "]")
	}
	zone := ""
	if i := strings.Index(host, "%"); i >= 0 {
		host, zone = host[:i], host[i:]
	}
	host = strings.TrimRight(host, ".")
	isIP := false
	if ip := net.ParseIP(host); ip != nil {
		host, isIP = ip.String(), true
	} else if v4, ok := parseAtonIPv4(host); ok {
		host, isIP = v4, true
	}
	if !isIP {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeLabel(label[4:]); ok {
					label = foldLabelLookalikes(decoded)
					labels[i] = label
				}
			}
			if models.IsTokenPathSegment(label) || secretShapedLabel(label) {
				labels[i] = "{redacted}"
			}
		}
		host = strings.Join(labels, ".")
	}
	host += zone
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if trimmed := strings.TrimLeft(port, "0"); trimmed != "" || port == "" {
		port = trimmed
	} else {
		port = "0"
	}
	defaultPort := map[string]string{
		"http": "80", "https": "443", "ws": "80",
		"wss": "443", "ftp": "21",
	}[scheme]
	if port == "" || port == defaultPort {
		return host
	}
	return host + ":" + port
}

// parseAtonIPv4 folds inet_aton IPv4 spellings (127.1,
// 2130706433, 0x7f000001, 0177.0.0.1) to dotted decimal.
func parseAtonIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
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
	base, digits := 10, part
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

func shortIDSegment(seg string) bool {
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		}
	}
	if !hasDigit {
		return false
	}
	if strings.HasPrefix(seg, "-") || strings.ContainsAny(seg, "_.") && hasLetter {
		return true
	}
	return hasLetter && len(seg) >= 5
}

func canonicalParam(name string) string {
	if !hostParams[normaliseParam(name)] {
		if part, ok := hostParamPart(name); ok {
			name = part
		}
	}
	switch normaliseParam(name) {
	case "httpxforwardedhost":
		return "x-forwarded-host"
	case "httpxhost":
		return "x-host"
	case "baseurl":
		return "base_url"
	case "siteurl":
		return "site_url"
	case "xforwardedhost":
		return "x-forwarded-host"
	case "xoriginalhost":
		return "x-original-host"
	case "xhost":
		return "x-host"
	case "forwardedhost":
		return "forwarded-host"
	case "originalhost":
		return "original-host"
	case "httphost":
		return "http-host"
	case "servername":
		return "server-name"
	case "xforwardedserver":
		return "x-forwarded-server"
	case "xhttphostoverride":
		return "x-http-host-override"
	}
	return normaliseParam(name)
}

// queryParams returns the query parameters in name order.
// Values are checked for presence by the caller and never
// recorded.
func queryParams(parsed *url.URL) []paramValue {
	// Keep the pairs that did parse: one malformed pair
	// must not discard a host parameter beside it.
	query, _ := url.ParseQuery(strings.ReplaceAll(parsed.RawQuery, ";", "&"))
	if query == nil {
		query = url.Values{}
	}
	names := make([]string, 0, len(query))
	for name := range query {
		names = append(names, name)
	}
	sort.Strings(names)
	params := []paramValue{}
	for _, name := range names {
		for _, value := range query[name] {
			params = append(params, paramValue{name, value})
		}
	}
	return params
}

// duplicateJSONObject is a JSON object preserving every
// key copy in document order: stacks disagree on
// first-vs-last duplicate keys, so a last-wins parse
// hides the copy a first-wins stack reads
// (2026-12-29 lane AF second pass).
type duplicateJSONObject struct {
	keys   []string
	values []any
}

func parseDuplicateJSON(body string) (any, bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	v, ok := parseDuplicateJSONValue(dec, 0)
	if !ok {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return v, true
}

func parseDuplicateJSONValue(dec *json.Decoder, depth int) (any, bool) {
	if depth > 1000 {
		return nil, false
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, true
	}
	switch delim {
	case '{':
		obj := &duplicateJSONObject{}
		for dec.More() {
			kt, err := dec.Token()
			key, isKey := kt.(string)
			if err != nil || !isKey {
				return nil, false
			}
			val, ok := parseDuplicateJSONValue(dec, depth+1)
			if !ok {
				return nil, false
			}
			obj.keys = append(obj.keys, key)
			obj.values = append(obj.values, val)
		}
		if _, err := dec.Token(); err != nil {
			return nil, false
		}
		return obj, true
	case '[':
		arr := []any{}
		for dec.More() {
			val, ok := parseDuplicateJSONValue(dec, depth+1)
			if !ok {
				return nil, false
			}
			arr = append(arr, val)
		}
		if _, err := dec.Token(); err != nil {
			return nil, false
		}
		return arr, true
	}
	return nil, false
}

// bodyParams returns the string fields of a request body:
// JSON object fields at any nesting depth (array elements
// keep their field's name), or form-encoded fields when
// the body is not JSON. Field names are as sent; values
// are checked for presence by the caller and never
// recorded.
func bodyParams(body string) []paramValue {
	trimmed := strings.TrimSpace(strings.TrimPrefix(
		strings.TrimSpace(body), "\ufeff"))
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		parsed, ok := parseDuplicateJSON(trimmed)
		if !ok {
			return nil
		}
		out := []paramValue{}
		var walk func(value any, name string, depth int)
		walk = func(value any, name string, depth int) {
			if depth <= 0 {
				return
			}
			switch v := value.(type) {
			case *duplicateJSONObject:
				for i, key := range v.keys {
					walk(v.values[i], key, depth-1)
				}
			case []any:
				for _, item := range v {
					walk(item, name, depth-1)
				}
			case string:
				if name != "" {
					out = append(out, paramValue{name, v})
				}
			}
		}
		walk(parsed, "", 6)
		return out
	}
	if strings.HasPrefix(trimmed, "<") {
		return xmlParams(trimmed)
	}
	if strings.Contains(strings.ToLower(trimmed), "content-disposition:") {
		return multipartParams(trimmed)
	}
	if !strings.Contains(trimmed, "=") {
		return nil
	}
	form, _ := url.ParseQuery(strings.ReplaceAll(trimmed, ";", "&"))
	names := make([]string, 0, len(form))
	for name := range form {
		names = append(names, name)
	}
	sort.Strings(names)
	out := []paramValue{}
	for _, name := range names {
		for _, value := range form[name] {
			out = append(out, paramValue{name, value})
		}
	}
	return out
}

var xmlElementRe = regexp.MustCompile(
	`<([A-Za-z_][A-Za-z0-9_.:-]*)(?:\s[^>]*)?>([^<]+)</[A-Za-z_][A-Za-z0-9_.:-]*\s*>`)

var xmlCDATARe = regexp.MustCompile(
	`<([A-Za-z_][A-Za-z0-9_.:-]*)(?:\s[^>]*)?><!\[CDATA\[([^\]]*)\]\]>`)

var xmlAttrRe = regexp.MustCompile(
	`<[A-Za-z_][A-Za-z0-9_.:-]*(?:\s[^<>]*?)?\s([A-Za-z_][A-Za-z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')`)

// xmlParams returns XML element text fields: a host
// element in an XML/SOAP body is the same client-supplied
// host shape as a form field (2026-12-28 review). The
// attribute and CDATA spellings carry the same value to
// the server (2026-12-28 second pass); attribute-shaped
// element text is not an attribute and stays unmatched
// because the attribute pattern cannot cross a ">".
// Values are checked for presence by the caller, never
// recorded.
func xmlParams(body string) []paramValue {
	var out []paramValue
	for _, m := range xmlElementRe.FindAllStringSubmatch(body, -1) {
		out = append(out, paramValue{m[1], strings.TrimSpace(m[2])})
	}
	for _, m := range xmlCDATARe.FindAllStringSubmatch(body, -1) {
		out = append(out, paramValue{m[1], strings.TrimSpace(m[2])})
	}
	for _, m := range xmlAttrRe.FindAllStringSubmatch(body, -1) {
		value := m[2]
		if value == "" {
			value = m[3]
		}
		out = append(out, paramValue{m[1], strings.TrimSpace(value)})
	}
	return out
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for status := range set {
		out = append(out, status)
	}
	sort.Ints(out)
	return out
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// scrubEndpoint makes a (possibly hand-built) endpoint
// safe for Detail: controls/format drop, query/fragment
// and userinfo strip, and credential-shaped host labels
// or path segments render {redacted}.
func scrubEndpoint(endpoint string) string {
	endpoint = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, endpoint)
	if i := strings.IndexAny(endpoint, "?#"); i >= 0 {
		endpoint = endpoint[:i]
	}
	head, tail := "", endpoint
	if i := strings.Index(endpoint, "://"); i >= 0 {
		rest := endpoint[i+3:]
		authority, path := rest, ""
		if j := strings.Index(rest, "/"); j >= 0 {
			authority, path = rest[:j], rest[j:]
		}
		if j := strings.LastIndex(authority, "@"); j >= 0 {
			authority = authority[j+1:]
		}
		labels := strings.Split(authority, ".")
		for k, label := range labels {
			// A port rides on the last label; judge the
			// label itself.
			name := label
			if c := strings.Index(name, ":"); c >= 0 {
				name = name[:c]
			}
			if secretShapedLabel(name) || models.IsTokenPathSegment(name) {
				labels[k] = "{redacted}"
			}
		}
		head, tail = endpoint[:i+3]+strings.Join(labels, "."), path
	}
	parts := strings.Split(tail, "/")
	for i, part := range parts {
		if part == "" || part == "{id}" || part == "{redacted}" {
			continue
		}
		if len([]rune(part)) > 128 || secretShapedLabel(part) ||
			models.FoldPathSegment(part) != part {
			parts[i] = "{redacted}"
		}
	}
	return strings.ReplaceAll(head+strings.Join(parts, "/"), " ", "%20")
}

var multipartFieldRe = regexp.MustCompile(
	"(?is)content-disposition:\\s*form-data;([^\\r\\n]*)\\bname\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s;]+))([^\\r\\n]*)(?:\\r\\n|\\n)(?:[A-Za-z-]+:[^\\r\\n]*(?:\\r\\n|\\n))*(?:\\r\\n|\\n)(.*?)(?:\\r?\\n--|\\z)")

var filenameParamRe = regexp.MustCompile(`(?i)\bfilename\s*=`)

// multipartParams returns multipart form fields (file
// parts skipped): a host field in a multipart body is
// the same client-supplied host shape as a form field
// (2026-12-26 review).
func multipartParams(body string) []paramValue {
	var out []paramValue
	for _, m := range multipartFieldRe.FindAllStringSubmatch(body, -1) {
		if filenameParamRe.MatchString(m[1]) || filenameParamRe.MatchString(m[5]) {
			continue
		}
		name := m[2]
		if name == "" {
			name = m[3]
		}
		if name == "" {
			name = m[4]
		}
		value := strings.TrimSuffix(strings.TrimSuffix(m[6], "\r\n"), "\n")
		out = append(out, paramValue{name, value})
	}
	return out
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492) so punycode and unicode spellings of one
// host group together; malformed input reports false.
func decodePunycodeLabel(input string) (string, bool) {
	if input == "" || len(input) > 59 {
		return "", false
	}
	var output []rune
	idx := 0
	if delim := strings.LastIndex(input, "-"); delim >= 0 {
		for _, r := range input[:delim] {
			if r > 0x7f {
				return "", false
			}
			output = append(output, r)
		}
		idx = delim + 1
	}
	const base, tmin, tmax = 36, 1, 26
	n, i, bias := 128, 0, 72
	for idx < len(input) {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(input) {
				return "", false
			}
			c := input[idx]
			idx++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int(c - 'A')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", false
			}
			i += digit * w
			if i > 1<<20 {
				return "", false
			}
			tt := tmin
			if k > bias {
				tt = k - bias
				if tt > tmax {
					tt = tmax
				}
			}
			if digit < tt {
				break
			}
			w *= base - tt
			if w > 1<<20 {
				return "", false
			}
		}
		outLen := len(output) + 1
		delta := i - oldi
		if oldi == 0 {
			delta /= 700
		} else {
			delta /= 2
		}
		delta += delta / outLen
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*delta/(delta+38)
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff || len(output) >= 64 {
			return "", false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return strings.ToLower(string(output)), true
}
