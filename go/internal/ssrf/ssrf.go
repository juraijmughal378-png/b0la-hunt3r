// Package ssrf is the SSRF-surface inventory over recorded
// traffic: the parameters that hand the server a destination
// to fetch.
//
// Server-side request forgery starts with a parameter the
// server dereferences — an image importer fetching
// image_url, a webhook registration storing callback, a
// feed reader polling feed, an avatar service proxying
// avatar_url. Pointed at a public host that is the feature;
// pointed at loopback, a private address or a cloud
// metadata endpoint it is the vulnerability. The recording
// already shows which parameters carry destinations and
// what category of host was named, so this package
// inventories that surface offline.
//
// A parameter is inventoried when its value is a URL or
// host: either the parameter name is destination-shaped
// (url, uri, callback, webhook, fetch, proxy, image_url,
// avatar_url, feed, import, host, target, destination,
// redirect_uri and kin, including any name ending in url,
// uri, host, endpoint, callback or webhook) and the value
// parses as an absolute URL, a protocol-relative URL or a
// bare host, or any parameter at all whose value parses as
// an absolute URL with a host. Query parameters and body
// parameters (JSON fields at any nesting depth, XML
// element/attribute fields, and form-encoded fields) are
// both read. Relative values
// (/dashboard), bare words (feed=news) and other non-URL
// parameters are ignored.
//
// Entries are grouped by (method, endpoint template,
// parameter name) — the endpoint is scheme://host/path with
// numeric and UUID path segments folded to {id} and the
// query string and userinfo stripped — and judged, loudest
// first:
//
//   - metadata_endpoint_referenced: a value named a cloud
//     metadata endpoint (169.254.169.254,
//     metadata.google.internal or 100.100.100.200, including
//     nonstandard IP encodings of the two addresses).
//   - internal_host_referenced: a value named loopback, a
//     private or link-local IP, localhost, a .local,
//     .internal, .lan, .corp, .intranet or .consul host,
//     or a single-label intranet hostname.
//   - url_param_served: only external hosts were named and
//     at least one attempt was served 2xx — the quiet,
//     feature-shaped case, inventoried so the surface is
//     known.
//   - url_param_inconclusive: only external hosts were
//     named, with no 2xx serve and not only 4xx refusals
//     (3xx, 5xx, …) — cannot be judged from the recording.
//   - url_param_refused: only external hosts were named
//     and every recorded attempt was refused with a 4xx —
//     consistent with destination validation being present.
//
// A verdict is a signal, never a finding. The recording
// cannot prove the server fetched the value (it may store,
// validate, allowlist or ignore it), headers are not
// judged here, and offline analysis cannot see DNS
// resolution, so a public hostname resolving to an internal
// address, or a redirect chain landing on one, is invisible
// here. Confirmation needs a live probe; the oracle — never
// this inventory — decides.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated, and parameter values
// never recorded — an entry keeps the parameter name and
// the host category (metadata, internal or external) only,
// never the value, its host or its full URL.
package ssrf

import (
	"encoding/json"
	"encoding/xml"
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
	VerdictMetadataEndpointReferenced = "metadata_endpoint_referenced"
	VerdictInternalHostReferenced     = "internal_host_referenced"
	VerdictURLParamServed             = "url_param_served"
	VerdictURLParamInconclusive       = "url_param_inconclusive"
	VerdictURLParamRefused            = "url_param_refused"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// destinationParams are normalised parameter names that mark
// a client-supplied destination. Normalisation lowercases
// and drops "_", "-" and ".", so image_url, imageUrl and
// Image-URL all land on "imageurl".
var lenientFieldRe = regexp.MustCompile(`"([A-Za-z0-9_\- ]+)"\s*:\s*"([^"]*)"`)

var destinationParams = map[string]bool{
	"url": true, "uri": true, "callback": true,
	"webhook": true, "fetch": true, "proxy": true,
	"imageurl": true, "avatarurl": true, "feed": true,
	"import": true, "host": true, "target": true,
	"destination": true, "redirecturi": true,
	"redirect": true, "redirecturl": true,
	"endpoint": true, "server": true, "domain": true,
	"source": true, "remote": true, "link": true,
	"file": true, "download": true, "resource": true,
	"location": true, "site": true, "page": true,
	"next": true, "returnto": true, "returnurl": true,
	"continue": true, "goto": true, "forward": true,
	"href": true, "picture": true, "photo": true,
	"icon": true, "logo": true, "thumbnail": true,
	"media": true, "document": true, "address": true,
	"hostname": true, "avatar": true, "image": true,
	// Compound destination names whose tail is not a
	// destination suffix (wave 36).
	"urlvalue": true, "callbackaddress": true,
	"destinationaddress": true, "targetaddress": true,
	"hostaddress": true, "serveraddress": true,
	"endpointaddress": true,
}

// destinationSuffixes catch the long tail of destination
// names (profile_image_url, webhook_endpoint,
// callback_host, …) without enumerating every compound.
var destinationSuffixes = []string{
	"url", "uri", "host", "endpoint", "callback", "webhook",
}

// strongHostParams name a host so directly that a bare
// single-label value (host=redis) is a host, where the same
// value under a weaker name (feed=news) is just a word.
var strongHostParams = map[string]bool{
	"host": true, "hostname": true, "server": true,
	"domain": true, "endpoint": true,
}

func normaliseParam(name string) string {
	lowered := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0xfeff ||
			r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e {
			return -1
		}
		return r
	}, strings.ToLower(foldDisguisedLetters(strings.TrimSpace(name))))
	// Bracket spellings (url[], config[callback]) name
	// the same destination field (wave 8).
	for _, sep := range []string{"_", "-", ".", "[", "]", " "} {
		lowered = strings.ReplaceAll(lowered, sep, "")
	}
	return lowered
}

func isDestinationParam(name string) bool {
	normalised := normaliseParam(name)
	// Plural spellings (urls, webhooks, endpoints) name
	// the same destination surface (wave 8).
	for _, candidate := range []string{normalised, strings.TrimSuffix(normalised, "s")} {
		if destinationParams[candidate] {
			return true
		}
		for _, suffix := range destinationSuffixes {
			if strings.HasSuffix(candidate, suffix) {
				return true
			}
		}
	}
	return false
}

func isStrongHostParam(name string) bool {
	normalised := normaliseParam(name)
	return strongHostParams[normalised] ||
		strongHostParams[strings.TrimSuffix(normalised, "s")]
}

// hostCategory is all that is ever kept about a parameter
// value's destination: which class of host it named.
type hostCategory int

const (
	categoryNone hostCategory = iota
	categoryExternal
	categoryInternal
	categoryMetadata
)

// Entry is one (method, endpoint template, parameter)
// inventory row: who sent it, the statuses seen, the hit
// count and the loudest verdict. The parameter value, its
// host and its full URL are never recorded.
type Entry struct {
	Method     string   // uppercased recorded method
	Endpoint   string   // scheme://host/path template; no query, no userinfo
	Verdict    string   // one of the Verdict* constants
	Param      string   // parameter name as sent; never its value
	Identities []string // every identity that sent it, sorted
	Hits       int      // recorded parameter occurrences in the group
	Statuses   []int    // distinct statuses seen, sorted
}

// Detail explains the entry in one sentence. It is
// value-free: the parameter name and the host category
// only, never the parameter value, its host or its URL.
func (e Entry) Detail() string {
	// Hand-built entries are scrubbed the same way
	// Analyze scrubs recorded ones (2026-12-23): a
	// secret-shaped method, endpoint segment/host,
	// parameter or identity never prints verbatim.
	endpoint, _ := endpointAndQuery(e.Endpoint)
	if endpoint == "" {
		endpoint = "{redacted}"
	}
	where := fmt.Sprintf("%s %s parameter %q",
		displayMethod(e.Method), endpoint, canonicalParam(e.Param))
	statuses := dedupeStatuses(e.Statuses)
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		clampHits(e.Hits), strings.Join(displayIdentities(e.Identities), ", "), joinStatuses(statuses))
	// A hand-built verdict the statuses contradict is
	// not repeated as fact (review 2026-12-26).
	verdict := e.Verdict
	if verdict == VerdictURLParamRefused && !onlyRefused(statuses) {
		verdict = VerdictURLParamInconclusive
	}
	if verdict == VerdictURLParamServed && len(statuses) > 0 {
		served := false
		for _, status := range statuses {
			if status >= 200 && status < 300 {
				served = true
			}
		}
		if !served {
			verdict = VerdictURLParamInconclusive
		}
	}
	switch verdict {
	case VerdictMetadataEndpointReferenced:
		return fmt.Sprintf("%s referenced a cloud metadata endpoint category destination (%s; value not recorded) — signal only: confirm live whether the server fetches it; fix if confirmed: block metadata and link-local egress and allowlist fetch destinations", where, seen)
	case VerdictInternalHostReferenced:
		return fmt.Sprintf("%s referenced an internal host category destination (%s; value not recorded) — signal only: confirm live whether the server fetches it; fix if confirmed: reject loopback/private/link-local destinations after DNS resolution and allowlist fetch destinations", where, seen)
	case VerdictURLParamServed:
		return fmt.Sprintf("%s carried an external host category URL and was served 2xx (%s; value not recorded) — the feature-shaped SSRF surface, inventoried for coverage; check destination allowlisting and egress controls live", where, seen)
	case VerdictURLParamRefused:
		return fmt.Sprintf("%s carried an external host category URL and every recorded attempt was refused 4xx (%s; value not recorded) — consistent with destination validation being present", where, seen)
	case VerdictURLParamInconclusive:
		return fmt.Sprintf("%s carried an external host category URL with no 2xx serve and not only 4xx refusals (%s; value not recorded) — cannot be judged from the recording alone", where, seen)
	default:
		return fmt.Sprintf("%s carried a URL-shaped value that could not be judged from the recording (%s; value not recorded)", where, seen)
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, status := range statuses {
		parts = append(parts, strconv.Itoa(status))
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories URL/host parameters in the
// recordings, loudest verdict first, then method, endpoint
// and parameter order.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry          Entry
		identities     map[string]bool
		statuses       map[int]bool
		metadata       bool
		internal       bool
		externalServed bool
	}
	groups := map[string]*entryAgg{}
	record := func(method, endpoint, param, identity string, status int, category hostCategory) {
		param = canonicalParam(param)
		key := method + "\x00" + endpoint + "\x00" + param
		agg, ok := groups[key]
		if !ok {
			agg = &entryAgg{
				entry:      Entry{Method: method, Endpoint: endpoint, Param: param},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
			}
			groups[key] = agg
		}
		agg.entry.Hits++
		if label := cleanIdentity(identity); label != "" {
			agg.identities[label] = true
		}
		agg.statuses[status] = true
		switch category {
		case categoryMetadata:
			agg.metadata = true
		case categoryInternal:
			agg.internal = true
		case categoryExternal:
			if status >= 200 && status < 300 {
				agg.externalServed = true
			}
		}
	}
	for _, ex := range exchanges {
		// Stored method judges like the displayed one:
		// a secret-shaped verb (fullwidth spelling
		// included, wave 8) never lands in Entry.Method.
		method := displayMethod(ex.Method)
		if method == "" {
			continue
		}
		endpoint, query := endpointAndQuery(ex.URL)
		if endpoint == "" {
			continue
		}
		for _, param := range query {
			if category, ok := classifyParam(param.name, param.value); ok {
				record(method, endpoint, param.name, ex.IdentityLabel, ex.Status, category)
			}
		}
		for _, param := range bodyParams(ex.RequestBody) {
			if category, ok := classifyParam(param.name, param.value); ok {
				record(method, endpoint, param.name, ex.IdentityLabel, ex.Status, category)
			}
		}
	}
	out := []Entry{}
	for _, agg := range groups {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identities)
		entry.Statuses = sortedStatuses(agg.statuses)
		switch {
		case agg.metadata:
			entry.Verdict = VerdictMetadataEndpointReferenced
		case agg.internal:
			entry.Verdict = VerdictInternalHostReferenced
		case agg.externalServed:
			entry.Verdict = VerdictURLParamServed
		case onlyRefused(entry.Statuses):
			entry.Verdict = VerdictURLParamRefused
		default:
			entry.Verdict = VerdictURLParamInconclusive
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
	case VerdictMetadataEndpointReferenced:
		return 0
	case VerdictInternalHostReferenced:
		return 1
	case VerdictURLParamServed:
		return 2
	case VerdictURLParamInconclusive:
		return 3
	default: // VerdictURLParamRefused
		return 4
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

// endpointAndQuery renders the endpoint template
// (scheme://host/path, numeric and UUID segments folded to
// {id}, query string, fragment and userinfo stripped,
// scheme and host lowercased) and returns the query
// parameters in name order. A recording without a host
// templates to its path alone.
func endpointAndQuery(rawURL string) (string, []paramValue) {
	parsed, err := parseRecordedURL(rawURL)
	if err != nil {
		return "", nil
	}
	segments := []string{}
	// Backslash is a path separator to browsers on
	// special schemes: /files\42 groups with /files/42,
	// not as one short-ID segment (wave 36).
	for _, seg := range strings.Split(strings.ReplaceAll(parsed.Path, "\\", "/"), "/") {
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
		seg = stripControl(seg)
		if seg == "" {
			continue
		}
		seg = strings.ToLower(seg)
		if containsSecretPrefix(seg) {
			segments = append(segments, "{redacted}")
		} else if numericRe.MatchString(seg) || uuidRe.MatchString(seg) ||
			objectIDRe.MatchString(seg) || shortIDSegment(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	endpoint := "/" + strings.Join(segments, "/")
	switch {
	case parsed.Host != "" && parsed.Scheme != "":
		endpoint = strings.ToLower(parsed.Scheme) + "://" +
			normaliseHost(parsed.Scheme, parsed.Host) + endpoint
	case parsed.Host != "":
		// Scheme-less recorded URL: //host/path, never
		// the malformed "://host/path" (wave 41).
		endpoint = "//" + normaliseHost(parsed.Scheme, parsed.Host) + endpoint
	}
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
	return endpoint, params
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
// keep their field's name), XML element/attribute fields,
// or form-encoded fields when the body is neither. A
// nameless string (top-level JSON array/string, plain URL
// body) is recorded under "{body}". Field names are as
// sent; values are classified by the caller and never
// recorded.
func bodyParams(body string) []paramValue {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), "\ufeff"))
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "<") {
		// XML/SOAP importers name destinations in element
		// text and attributes (wave 36).
		return xmlParams(trimmed)
	}
	if strings.HasPrefix(trimmed, "\"") {
		var value string
		if err := json.Unmarshal([]byte(trimmed), &value); err == nil && value != "" {
			return []paramValue{{"{body}", value}}
		}
		return nil
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		parsed, ok := parseDuplicateJSON(trimmed)
		if !ok {
			// Lenient fallback: raw control characters or
			// invalid escapes make strict JSON parsers
			// reject a body some fetchers still read.
			out := []paramValue{}
			for _, m := range lenientFieldRe.FindAllStringSubmatch(trimmed, -1) {
				out = append(out, paramValue{m[1], m[2]})
			}
			return out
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
				if name == "" {
					name = "{body}"
				}
				out = append(out, paramValue{name, v})
			case json.Number:
				// {"host":2130706433} names loopback in
				// integer form; a bare number under a weak
				// name is just a number (wave 41).
				if isStrongHostParam(name) {
					out = append(out, paramValue{name, v.String()})
				}
			}
		}
		walk(parsed, "", 64)
		return out
	}
	if !strings.Contains(trimmed, "=") {
		// A plain URL body is itself the destination
		// (wave 36); other prose stays ignored.
		if strings.Contains(trimmed, "://") || strings.HasPrefix(trimmed, "//") {
			return []paramValue{{"{body}", trimmed}}
		}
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

// classifyParam reports whether a parameter value is a URL
// or host worth inventorying, and the category of host it
// names. Any parameter qualifies on an absolute URL value;
// a destination-shaped name also qualifies on a
// protocol-relative URL or a bare host.
func classifyParam(name, value string) (hostCategory, bool) {
	// A file: URL names the server's own filesystem,
	// the local-file arm of SSRF; it carries no host
	// for extractHost to judge (2026-12-23).
	if hasFileScheme(value) {
		return categoryInternal, true
	}
	destination := isDestinationParam(name)
	host, ok := extractHost(value, destination, isStrongHostParam(name))
	if !ok {
		return categoryNone, false
	}
	return classifyHost(host), true
}

// extractHost pulls the hostname out of a parameter value:
// an absolute URL (any name), or — for destination-shaped
// names only — a protocol-relative URL or bare host with
// optional port and path. One round of percent-decoding is
// tried when the raw value does not parse, since fetchers
// commonly decode before dereferencing.
func extractHost(value string, destination, strongHost bool) (string, bool) {
	trimmed := perfReplacer1.Replace(value)
	// Fullwidth spellings (１６９.254…) are mapped to
	// ASCII by IDNA/UTS46 processing in fetchers
	// (2026-12-23).
	trimmed = foldFullwidth(trimmed)
	trimmed = strings.TrimLeftFunc(trimmed, func(r rune) bool { return r <= 0x20 })
	trimmed = strings.TrimSpace(strings.Trim(strings.TrimPrefix(trimmed, "\ufeff"), `"'`))
	if trimmed == "" {
		return "", false
	}
	if space := strings.Index(trimmed, " "); space >= 0 {
		// A space in the path/query does not change the
		// host a fetcher dereferences; prose mentioning a
		// URL (space before the authority ends) is not a
		// destination (wave 8).
		authority := trimmed
		if i := strings.Index(authority, "://"); i >= 0 {
			authority = authority[i+3:]
		} else {
			authority = strings.TrimPrefix(authority, "//")
		}
		cut := strings.IndexAny(authority, "/?#")
		if cut < 0 || space <= len(trimmed)-len(authority)+cut {
			return "", false
		}
		trimmed = trimmed[:space]
	}
	if host, ok := extractHostOnce(trimmed, destination, strongHost); ok {
		return host, true
	}
	// Up to three decoding rounds: a fetcher that decodes
	// twice dereferences a double-encoded destination
	// (wave 41).
	for i := 0; i < 3 && strings.Contains(trimmed, "%"); i++ {
		decoded, err := url.QueryUnescape(trimmed)
		if err != nil || decoded == trimmed {
			break
		}
		// A percent-encoded tab/newline in the host
		// (169.254.169.254%09) is stripped by URL
		// parsers once decoded, like a literal one.
		trimmed = strings.TrimSpace(perfReplacer2.Replace(foldFullwidth(decoded)))
		if host, ok := extractHostOnce(trimmed, destination, strongHost); ok {
			return host, true
		}
	}
	return "", false
}

// fixZoneID rewrites a bare-% IPv6 zone identifier
// ([::1%lo], the form one round of query decoding leaves
// from [::1%25lo]) to the %25 spelling url.Parse accepts,
// so the address behind the zone is judged instead of
// the value being dropped (2026-12-29 lane K).
func fixZoneID(value string) string {
	open := strings.Index(value, "[")
	if open < 0 {
		return value
	}
	rest := value[open:]
	close := strings.Index(rest, "]")
	if close < 0 {
		return value
	}
	inside := rest[1:close]
	i := strings.Index(inside, "%")
	if i < 0 || strings.HasPrefix(inside[i:], "%25") {
		return value
	}
	return value[:open+1+i] + "%25" + value[open+1+i+1:]
}

func extractHostOnce(value string, destination, strongHost bool) (string, bool) {
	// Backslash spellings (http:\\host, /\host, \\host) are
	// normalised by many fetchers; treat them as slashes.
	normalised := fixZoneID(strings.ReplaceAll(value, "\\", "/"))
	// https:host and ////host spellings navigate to host.
	lower := strings.ToLower(normalised)
	for _, scheme := range []string{"https:", "http:"} {
		if strings.HasPrefix(lower, scheme) {
			normalised = scheme + "//" + strings.TrimLeft(normalised[len(scheme):], "/")
			break
		}
	}
	if strings.HasPrefix(normalised, "//") {
		normalised = "//" + strings.TrimLeft(normalised, "/")
	}
	if parsed, err := url.Parse(normalised); err == nil &&
		parsed.Scheme != "" && parsed.Host != "" {
		if host := parsed.Hostname(); validHost(host, true) {
			return host, true
		}
		return "", false
	}
	if strings.HasPrefix(normalised, "//") {
		if parsed, err := url.Parse(normalised); err == nil {
			if host := parsed.Hostname(); validHost(host, true) {
				return host, true
			}
		}
		return "", false
	}
	if !destination {
		return "", false
	}
	// Bare host: authority up to the first path/query/fragment
	// delimiter, userinfo dropped.
	authority := normalised
	if cut := strings.IndexAny(authority, "/?#"); cut >= 0 {
		authority = authority[:cut]
	}
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	if authority == "" {
		return "", false
	}
	if ip := net.ParseIP(authority); ip != nil {
		return authority, true
	}
	parsed, err := url.Parse("//" + authority)
	if err != nil || parsed.Host == "" {
		return "", false
	}
	host := parsed.Hostname()
	hasPort := parsed.Port() != ""
	if !validHost(host, hasPort || strongHost) {
		return "", false
	}
	return host, true
}

// validHost reports whether a hostname is well-formed
// enough to inventory. allowSingleLabel permits a dotless
// name (an absolute URL's host, a host:port value, or a
// strong host parameter); without it a bare word is not a
// host. All-numeric names must decode as an IP: a standard
// dotted quad always counts, while nonstandard encodings
// (integer, hex, octal, shortened forms) count only when
// they decode to a metadata or internal address, so a
// version string like feed=1.2 stays ignored.
func validHost(host string, allowSingleLabel bool) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if i := strings.Index(host, "%"); i >= 0 {
		host = host[:i]
	}
	if host == "" {
		return false
	}
	if host == "0" {
		return true // shorthand for the unspecified address
	}
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	if ip, ok := parseLooseIP(host); ok {
		// Absolute-URL hosts (allowSingleLabel) always
		// count; bare values only when internal/metadata
		// so feed=1.2 stays ignored.
		return allowSingleLabel || classifyIP(ip) != categoryExternal
	}
	if isAllNumericLabels(host) {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) == 1 && !allowSingleLabel {
		return false
	}
	for _, label := range labels {
		// Unicode (IDNA) labels and underscore-led
		// intranet labels resolve in fetchers; an
		// ASCII-only rule dropped them entirely
		// (wave 36). Hyphens stay interior-only.
		runes := []rune(label)
		if len(runes) == 0 {
			return false
		}
		for i, r := range runes {
			switch {
			case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_':
			case r == '-' && i > 0 && i < len(runes)-1:
			default:
				return false
			}
		}
	}
	return true
}

func isAllNumericLabels(host string) bool {
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return false
		}
		for _, r := range label {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

// classifyHost names the category of a hostname: a cloud
// metadata endpoint, an internal host (loopback, private
// or link-local IP, localhost, .local/.internal, or a
// single-label intranet name), or an external host. A
// public name that merely resolves internally is external
// here — offline, the name is all the recording proves.
func classifyHost(host string) hostCategory {
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if i := strings.Index(host, "%"); i >= 0 {
		host = host[:i]
	}
	if host == "metadata.google.internal" || host == "metadata.google" {
		// metadata.google is the GCP metadata alias
		// (review 2026-12-28b).
		return categoryMetadata
	}
	if ip := net.ParseIP(host); ip != nil {
		return classifyIP(ip)
	}
	if ip, ok := parseLooseIP(host); ok {
		return classifyIP(ip)
	}
	if ip, ok := embeddedWildcardIP(host); ok {
		// Wildcard-DNS names (127.0.0.1.nip.io,
		// 169-254-169-254.sslip.io) encode the address
		// they resolve to (review 2026-12-28).
		return classifyIP(ip)
	}
	if host == "localhost" || host == "home.arpa" ||
		host == "lvh.me" || strings.HasSuffix(host, ".lvh.me") ||
		host == "localtest.me" || strings.HasSuffix(host, ".localtest.me") {
		// lvh.me/localtest.me resolve to loopback by
		// design (review 2026-12-28b).
		return categoryInternal
	}
	// Suffixes that are not public DNS: mDNS/home and
	// the common intranet/service-discovery endings
	// (wave 36). Exact-suffix only, so printer.lan
	// .example stays external.
	for _, suffix := range []string{
		".localhost", ".local", ".internal",
		".localdomain", ".home.arpa", ".lan", ".corp",
		".intranet", ".consul",
	} {
		if strings.HasSuffix(host, suffix) {
			return categoryInternal
		}
	}
	if !strings.Contains(host, ".") {
		return categoryInternal
	}
	return categoryExternal
}

func classifyIP(ip net.IP) hostCategory {
	if ip.Equal(net.ParseIP("169.254.169.254")) ||
		ip.Equal(net.ParseIP("100.100.100.200")) ||
		ip.Equal(net.ParseIP("fd00:ec2::254")) {
		return categoryMetadata
	}
	if ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return categoryInternal
	}
	if ip4 := ip.To4(); ip4 != nil {
		switch {
		case ip4[0] == 0:
			// 0.0.0.0/8, "this host on this network".
			return categoryInternal
		case ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127:
			// 100.64.0.0/10 CGNAT shared address space
			// (the metadata address inside it is judged
			// above).
			return categoryInternal
		case ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 0:
			// 192.0.0.0/24 IETF special registry.
			return categoryInternal
		case ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19):
			// 198.18.0.0/15 benchmarking.
			return categoryInternal
		case (ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 2) ||
			(ip4[0] == 198 && ip4[1] == 51 && ip4[2] == 100) ||
			(ip4[0] == 203 && ip4[1] == 0 && ip4[2] == 113):
			// TEST-NET-1/2/3 documentation ranges are
			// non-routable, never an external destination
			// (review 2026-12-28).
			return categoryInternal
		case ip4[0] >= 240:
			// 240.0.0.0/4 reserved (broadcast above).
			return categoryInternal
		}
		return categoryExternal
	}
	// IPv6 forms embedding an IPv4 address (wave 41):
	// compatible ::a.b.c.d, NAT64 64:ff9b::/96 and
	// 64:ff9b:1::/48, and 6to4 2002::/16 are judged by the
	// embedded address.
	if ip16 := ip.To16(); ip16 != nil {
		if embedded, ok := embeddedIPv4(ip16); ok {
			return classifyIP(embedded)
		}
		if ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x0d && ip16[3] == 0xb8 {
			// 2001:db8::/32 documentation range.
			return categoryInternal
		}
	}
	return categoryExternal
}

// embeddedIPv4 extracts the IPv4 address embedded in an
// IPv4-compatible, NAT64 or 6to4 IPv6 address.
func embeddedIPv4(ip16 net.IP) (net.IP, bool) {
	switch {
	case ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0 && ip16[3] == 0:
		// Teredo 2001:0000::/32: the last 32 bits are
		// the client IPv4 XORed with 0xffffffff
		// (review 2026-12-28).
		return net.IPv4(ip16[12]^0xff, ip16[13]^0xff, ip16[14]^0xff, ip16[15]^0xff), true
	case ip16[8] == 0 && ip16[9] == 0 && ip16[10] == 0x5e && ip16[11] == 0xfe:
		// ISATAP interface identifier ::5efe:a.b.c.d.
		return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15]), true
	case ip16[0] == 0 && ip16[1] == 0 && ip16[2] == 0 && ip16[3] == 0 &&
		ip16[4] == 0 && ip16[5] == 0 && ip16[6] == 0 && ip16[7] == 0 &&
		ip16[8] == 0xff && ip16[9] == 0xff && ip16[10] == 0 && ip16[11] == 0:
		// IPv4-translated (SIIT) ::ffff:0:a.b.c.d.
		return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15]), true
	case ip16[0] == 0x20 && ip16[1] == 0x02:
		// 6to4: 2002:<ipv4>::/48.
		return net.IPv4(ip16[2], ip16[3], ip16[4], ip16[5]), true
	case ip16[0] == 0x00 && ip16[1] == 0x64 && ip16[2] == 0xff && ip16[3] == 0x9b:
		// NAT64 well-known / local-use prefixes.
		return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15]), true
	}
	for i := 0; i < 12; i++ {
		if ip16[i] != 0 {
			return nil, false
		}
	}
	// :: and ::1 are unspecified/loopback, judged by the
	// caller before this point; anything else here is an
	// IPv4-compatible spelling.
	return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15]), true
}

// parseLooseIP decodes inet_aton-style IPv4 spellings the
// standard parser rejects: 1–4 dot-separated parts in
// decimal, octal (leading 0) or hex (0x), the last part
// filling the remaining bytes — 2130706433, 0x7f000001,
// 0177.0.0.1 and 127.1 all name loopback. A single small
// integer is not an address spelling and is rejected.
func parseLooseIP(host string) (net.IP, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil, false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		value, ok := parseIPPart(part)
		if !ok {
			return nil, false
		}
		values[i] = value
	}
	if len(parts) == 1 && values[0] < 1<<24 {
		return nil, false
	}
	for _, value := range values[:len(values)-1] {
		if value > 255 {
			return nil, false
		}
	}
	last := values[len(values)-1]
	remaining := 4 - (len(values) - 1)
	if last >= uint64(1)<<(8*remaining) {
		return nil, false
	}
	bytes := []byte{}
	for _, value := range values[:len(values)-1] {
		bytes = append(bytes, byte(value))
	}
	for shift := remaining - 1; shift >= 0; shift-- {
		bytes = append(bytes, byte(last>>(8*shift)))
	}
	return net.IPv4(bytes[0], bytes[1], bytes[2], bytes[3]), true
}

func parseIPPart(part string) (uint64, bool) {
	if part == "" {
		return 0, false
	}
	base := 10
	digits := part
	switch {
	case strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X"):
		base, digits = 16, part[2:]
	case len(part) > 1 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	if digits == "" {
		return 0, false
	}
	value, err := strconv.ParseUint(digits, base, 32)
	if err != nil {
		return 0, false
	}
	return value, true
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

// normaliseHost lowercases the host, drops a trailing dot
// and drops the port only when it is the scheme's default
// (wave 41).
func normaliseHost(scheme, host string) string {
	// Ideographic/fullwidth/halfwidth dots are label
	// separators under UTS46 (2026-12-29 lane AX third
	// pass): perfReplacer1 folds them (and strips the
	// tab/newline a browser strips) before grouping.
	host = perfReplacer1.Replace(host)
	host = strings.ToLower(strings.TrimSpace(host))
	// Split a numeric port (leading zeros normalised,
	// scheme-default dropped) so :080 and no port are
	// one origin (review 2026-12-26).
	port := ""
	if strings.HasPrefix(host, "[") {
		if i := strings.Index(host, "]"); i >= 0 {
			if rest := host[i+1:]; strings.HasPrefix(rest, ":") {
				port = rest[1:]
			}
			host = host[1:i]
		}
	} else if i := strings.LastIndex(host, ":"); i >= 0 {
		if candidate := host[i+1:]; candidate != "" &&
			strings.IndexFunc(candidate, func(r rune) bool {
				return r < '0' || r > '9'
			}) < 0 {
			host, port = host[:i], candidate
		}
	}
	if port != "" {
		port = strings.TrimLeft(port, "0")
		if (strings.EqualFold(scheme, "http") && port == "80") ||
			(strings.EqualFold(scheme, "https") && port == "443") {
			port = ""
		}
	}
	host = strings.TrimRight(host, ".")
	// inet_aton and IPv6 spellings canonicalise, and
	// punycode labels decode, so one origin spelled
	// several ways groups as one entry (review
	// 2026-12-26).
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
	} else if ip, ok := parseLooseIP(host); ok {
		host = ip.String()
	} else {
		host = decodePunycodeHosts(host)
		// A credential-prefixed label riding in a
		// subdomain never prints verbatim (2026-12-23).
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if containsSecretPrefix(label) {
				labels[i] = "{redacted}"
			}
		}
		host = strings.Join(labels, ".")
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

// normalisedSecretPrefix judges a parameter name after
// normalisation dropped its separators: whsec_… arrives
// as whsec… and must still redact (review 2026-12-26).
func normalisedSecretPrefix(normalised string) bool {
	for _, prefix := range []string{
		"whsec", "npm", "glpat", "pypi", "dopv1", "shpat",
		"githubpat", "sklive", "rklive",
	} {
		if strings.HasPrefix(normalised, prefix) &&
			len(normalised) > len(prefix)+4 {
			return true
		}
	}
	return false
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled (upload sibling rule).
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin",
	"whsec_", "npm_", "hf_", "glpat-", "pypi-",
	"dop_v1_", "shpat_", "xoxe-",
}

func containsSecretPrefix(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	return false
}

// hasFileScheme reports a file: URL spelling, allowing
// the tab/newline stripping and one decoding round a
// fetcher applies before dereferencing.
func hasFileScheme(value string) bool {
	v := strings.TrimSpace(perfReplacer2.Replace(value))
	v = strings.Trim(v, `"'`)
	for i := 0; i < 2; i++ {
		if len(v) >= 5 && strings.EqualFold(v[:5], "file:") {
			return true
		}
		decoded, err := url.QueryUnescape(v)
		if err != nil || decoded == v {
			return false
		}
		v = strings.TrimSpace(decoded)
	}
	return false
}

func foldFullwidth(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '\uff01' && r <= '\uff5e' {
			return r - 0xfee0
		}
		if r == '\u3000' {
			return ' '
		}
		return r
	}, s)
}

func displayMethod(method string) string {
	if method == "{redacted}" {
		return method
	}
	method = normaliseMethod(method)
	if len(method) > 16 || containsSecretPrefix(method) {
		return "{redacted}"
	}
	return method
}

func displayIdentities(identities []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, identity := range identities {
		cleaned := cleanIdentity(identity)
		if cleaned == "" || seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		out = append(out, cleaned)
	}
	return out
}

func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// cleanIdentity normalises an identity label for grouping
// and display (wave 41).
func cleanIdentity(label string) string {
	// First field only, zero-width/format characters
	// dropped and controls turned into field breaks, so
	// a label cannot forge extra identities or lines in
	// a rendered detail (wave 8, dirlisting sibling).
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
		name := strings.Trim(fields[0], ",;")
		// An email address or credential-shaped label
		// is a value, not a name (2026-12-23). The
		// percent-decoded spelling judges the same:
		// %73k-… is a secret with one escape, not a
		// name (wave 6, 2026-12-30). So does the
		// fullwidth spelling: ｓｋ－… folds to the
		// secret it renders as (wave 7, 2026-12-30);
		// a benign fullwidth name still prints as
		// spelled.
		folded := foldDisguisedLetters(name)
		if containsSecretPrefix(folded) || len(name) > 64 ||
			identityLeakShaped(folded) ||
			percentEncodedLeakShaped(name) {
			return "{redacted}"
		}
		return name
	}
	return ""
}

// percentEncodedLeakShaped reports whether percent-
// decoding a label (up to four passes, tolerant of a
// stray invalid escape) reveals a secret, email,
// credential pair or field/list separator the raw
// spelling hid. A harmless escape (alice%2Dbob) decodes
// to an ordinary name and stays.
func percentEncodedLeakShaped(name string) bool {
	decoded := name
	for pass := 0; pass < 4 && strings.Contains(decoded, "%"); pass++ {
		next := tolerantPercentDecode(decoded)
		if next == decoded {
			break
		}
		decoded = next
		folded := foldDisguisedLetters(decoded)
		if containsSecretPrefix(folded) ||
			identityLeakShaped(folded) ||
			strings.ContainsAny(decoded, " \t\r\n;|") {
			return true
		}
	}
	return false
}

// tolerantPercentDecode decodes valid %XX escapes and
// leaves invalid ones as spelled, so one bad escape
// does not blind the check.
func tolerantPercentDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := hexDigit(s[i+1]); ok1 {
				if lo, ok2 := hexDigit(s[i+2]); ok2 {
					b.WriteByte(hi<<4 | lo)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func hexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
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
	// A secret/ID-shaped parameter name must not ride into
	// a report verbatim (wave 41); ordinary names, however
	// long and compound, are recorded normalised.
	normalised := normaliseParam(name)
	if len(normalised) > 48 || containsSecretPrefix(name) ||
		identityLeakShaped(name) || normalisedSecretPrefix(normalised) ||
		models.IsTokenPathSegment(strings.TrimSpace(name)) ||
		models.IsTokenPathSegment(normalised) {
		return "{redacted}"
	}
	switch normalised {
	case "avatarurl":
		return "avatar_url"
	case "imageurl":
		return "image_url"
	case "redirecturi":
		return "redirect_uri"
	case "redirecturl":
		return "redirect_url"
	case "returnto":
		return "return_to"
	case "returnurl":
		return "return_url"
	case "callbackurl":
		return "callback_url"
	}
	return normaliseParam(name)
}

// normaliseMethod takes the leading token run of the
// first field, upper-cased. Joining fields instead would
// forge a method the recording never sent ("GET POST"
// becoming GETPOST, "G ET" becoming GET) (wave 36).
func normaliseMethod(method string) string {
	fields := strings.Fields(foldDisguisedLetters(method))
	if len(fields) == 0 {
		return ""
	}
	var b strings.Builder
	for _, r := range fields[0] {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r - ('a' - 'A'))
		case r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-':
			b.WriteRune(r)
		default:
			return b.String()
		}
	}
	return b.String()
}

// parseRecordedURL parses a recorded endpoint the way a
// browser resolves it: tab/newline bytes stripped, and a
// percent-encoded host decoded before resolution (Go's
// parser rejects escapes in the host, which used to drop
// the whole exchange, body included) (wave 36). The
// decoded host must be plain host characters.
func parseRecordedURL(raw string) (*url.URL, error) {
	clean := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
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

// xmlParams returns XML element-text and attribute fields
// (local names, namespaces dropped). Malformed XML yields
// whatever fields were read before the error; token and
// depth caps bound a hostile body (wave 36).
func xmlParams(body string) []paramValue {
	decoder := xml.NewDecoder(strings.NewReader(body))
	decoder.Strict = false
	out := []paramValue{}
	type frame struct {
		name string
		text strings.Builder
	}
	stack := []frame{}
	for tokens := 0; tokens < 20000; tokens++ {
		token, err := decoder.Token()
		if err != nil {
			break
		}
		switch tok := token.(type) {
		case xml.StartElement:
			for _, attr := range tok.Attr {
				// Namespace declarations name a vocabulary,
				// not a fetch destination (wave 36).
				if attr.Name.Space == "xmlns" || attr.Name.Local == "xmlns" {
					continue
				}
				if attr.Value != "" {
					out = append(out, paramValue{attr.Name.Local, attr.Value})
				}
			}
			if len(stack) >= 64 {
				return out
			}
			stack = append(stack, frame{name: tok.Name.Local})
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].text.Write(tok)
			}
		case xml.EndElement:
			if len(stack) == 0 {
				continue
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if value := strings.TrimSpace(top.text.String()); value != "" {
				out = append(out, paramValue{top.name, value})
			}
		}
	}
	return out
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("\t", "", "\n", "", "\r", "",
	"\u3002", ".", "\uff0e", ".", "\uff61", ".")
var perfReplacer2 = strings.NewReplacer("\t", "", "\n", "", "\r", "")
