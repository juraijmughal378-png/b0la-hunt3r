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
// Limit, stated plainly: models.Exchange records NO
// headers. The Host header is unobservable in the
// recording, and so are X-Forwarded-Host, X-Host and
// Forwarded as headers, so this module cannot see the
// classic header-injection attempt at all. It inventories
// only the parameter mirrors of those headers and
// userinfo-bearing URLs. A clean result here says nothing
// about header trust; that needs a live probe.
//
// Entries are grouped by (method, endpoint template,
// parameter) — the endpoint is scheme://host/path with
// numeric and UUID path segments folded to {id} and the
// query string, fragment and userinfo stripped; userinfo
// entries carry the parameter name "userinfo" — and
// judged, loudest first:
//
//   - host_param_served: a host-shaped parameter with a
//     non-empty value was served 2xx at least once.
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
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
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
}

func normaliseParam(name string) string {
	name = strings.TrimSpace(name)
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
	return hostParams[normaliseParam(name)]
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
	where := fmt.Sprintf("%s %s parameter %q", e.Method, e.Endpoint, e.Param)
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictHostParamServed:
		return fmt.Sprintf("%s carried a client-supplied host value and was served 2xx (%s; value not recorded) — signal only: the host may be ignored or allowlisted, and headers are not judged by this module, so check live whether generated absolute URLs (password-reset, canonical, redirect) or cache keys trust it; fix if confirmed: derive absolute URLs from a configured canonical origin and allowlist any client-supplied host", where, seen)
	case VerdictUserinfoURLServed:
		return fmt.Sprintf("%s %s carried userinfo in the URL authority and was served 2xx (%s; username and password not recorded) — signal only: parsers disagree on userinfo@host, so check live which host the application and any downstream fetcher or link generator read; fix if confirmed: reject or strip userinfo in request URLs and build absolute URLs from a configured canonical origin", e.Method, e.Endpoint, seen)
	case VerdictHostParamRefused:
		return fmt.Sprintf("%s carried a client-supplied host value and every recorded attempt was refused 4xx (%s; value not recorded) — consistent with host validation being present", where, seen)
	default:
		return fmt.Sprintf("%s carried a host-shaped value that could not be judged from the recording (%s; value not recorded)", where, seen)
	}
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
		key := kind + "\x00" + method + "\x00" + endpoint + "\x00" + normaliseParam(param)
		if !userinfo {
			param = canonicalParam(param)
		}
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
		if label := strings.TrimSpace(identity); label != "" {
			agg.identities[label] = true
		}
		agg.statuses[status] = true
		if status >= 200 && status < 300 {
			agg.served = true
		}
	}
	for _, ex := range exchanges {
		rawURL := strings.ReplaceAll(ex.URL, "\\", "/")
		parsed, err := url.Parse(rawURL)
		if err != nil {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		method = strings.Map(func(r rune) rune {
			if (r >= 'A' && r <= 'Z') || r == '-' {
				return r
			}
			return -1
		}, method)
		if method == "" {
			continue
		}
		endpoint := endpointTemplate(parsed)
		if parsed.User != nil && parsed.Host != "" {
			record(method, endpoint, ParamUserinfo, ex.IdentityLabel, ex.Status, true)
		}
		for _, param := range queryParams(parsed) {
			if isHostParam(param.name) && strings.TrimSpace(param.value) != "" {
				record(method, endpoint, param.name, ex.IdentityLabel, ex.Status, false)
			}
		}
		for _, header := range []string{"x-forwarded-host", "x-host", "forwarded", "x-original-host"} {
			if models.HasHeader(ex.RequestHeaders, header) {
				record(method, endpoint, header, ex.IdentityLabel, ex.Status, false)
			}
		}
		for _, param := range bodyParams(ex.RequestBody) {
			if isHostParam(param.name) && strings.TrimSpace(param.value) != "" {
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
	endpoint := "/" + strings.Join(segments, "/")
	if parsed.Host != "" {
		endpoint = strings.ToLower(parsed.Scheme) + "://" +
			normaliseHost(parsed.Host) + endpoint
	}
	return endpoint
}

func normaliseHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if i := strings.LastIndex(host, ":"); i >= 0 && !strings.HasSuffix(host, "]") {
		if port := host[i+1:]; port == "80" || port == "443" {
			host = host[:i]
		}
	}
	return strings.TrimSuffix(host, ".")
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
	switch normaliseParam(name) {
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
	}
	return normaliseParam(name)
}

// queryParams returns the query parameters in name order.
// Values are checked for presence by the caller and never
// recorded.
func queryParams(parsed *url.URL) []paramValue {
	query := url.Values{}
	if values, err := url.ParseQuery(strings.ReplaceAll(parsed.RawQuery, ";", "&")); err == nil {
		query = values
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

// bodyParams returns the string fields of a request body:
// JSON object fields at any nesting depth (array elements
// keep their field's name), or form-encoded fields when
// the body is not JSON. Field names are as sent; values
// are checked for presence by the caller and never
// recorded.
func bodyParams(body string) []paramValue {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		parsed, err := jsonx.Parse([]byte(trimmed))
		if err != nil {
			return nil
		}
		out := []paramValue{}
		var walk func(value any, name string, depth int)
		walk = func(value any, name string, depth int) {
			if depth <= 0 {
				return
			}
			switch v := value.(type) {
			case *jsonx.Object:
				for _, key := range v.Keys {
					walk(v.Values[key], key, depth-1)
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
