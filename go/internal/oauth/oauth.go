// Package oauth is the OAuth 2.0 / OpenID Connect flow
// inventory over recorded traffic: the authorisation
// surface the REST-shaped inventories cannot see.
//
// The recorded authorize/token exchanges show which flows
// a server actually serves, and three served shapes are
// worth a second look. The implicit flow
// (response_type=token or id_token) puts access/ID tokens
// in the browser-visible URL fragment, where logs, history
// and Referer headers collect them; OAuth 2.1 drops it.
// An authorisation-code flow served without a PKCE
// code_challenge leaves an intercepted code redeemable by
// whoever holds it. And an authorize request carrying a
// redirect_uri on an external (public) host that is
// answered 2xx/3xx is the shape of an open redirect_uri
// allowlist: codes and tokens delivered wherever the
// caller asks. Legitimate clients on public hosts produce
// exactly that last shape, and a 2xx on an authorize URL
// may be only the login/consent page — so every verdict
// here is a signal to confirm live, never a finding. The
// oracle, not this inventory, decides.
//
// This package inventories recorded exchanges whose path
// carries an oauth, authorize, token or openid segment
// (oauth2 and openid-configuration spellings included;
// substrings such as "authorizer" or "tokenize" do not
// count, and static assets under an oauth mount are
// skipped). Entries are grouped by method and endpoint
// template (scheme://host/path, numeric and UUID segments
// folded to {id}, query, fragment and userinfo stripped;
// relative recorded URLs group by path template alone)
// and judged, loudest first:
//
//   - implicit_flow_served: a 2xx exchange whose
//     response_type contained token or id_token.
//   - pkce_missing_served: a 2xx exchange with
//     response_type exactly "code" and no code_challenge.
//   - external_redirect_uri_served: a 2xx/3xx exchange
//     whose redirect_uri host categorised external.
//   - oauth_served: some 2xx/3xx serve, no louder signal.
//   - oauth_refused: no 2xx/3xx in the recordings
//     (401/403 refusals, errors, …) — quiet, still
//     inventoried.
//
// Parameters are read from the URL query and from the
// request and response bodies, form-encoded or JSON:
// response_type, grant_type, scope names, code_challenge
// presence, and redirect_uri reduced to a host category
// (loopback, private or external) — never the value. A
// redirect_uri with no host (relative path, opaque
// custom-scheme URI) records presence only, no category.
// response_type and grant_type are recorded only when
// they are recognised OAuth values, and scope only as
// name-shaped tokens, so a secret pasted into one of
// those fields cannot ride into a report. Code, token,
// client_secret and every other parameter value are never
// read into an entry at all.
//
// Limit, stated plainly: models.Exchange records NO
// headers. There is no Location, Authorization, Cookie or
// DPoP proof in the recording, so this module cannot
// prove where a 3xx actually sent the browser, whether a
// token was issued or merely a login page served, or
// whether client authentication was checked at the token
// endpoint. Confirmation needs a live probe.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, credential and
// redirect values never recorded.
package oauth

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts, in reporting (severity) order.
const (
	VerdictImplicitFlowServed        = "implicit_flow_served"
	VerdictPKCEMissingServed         = "pkce_missing_served"
	VerdictExternalRedirectURIServed = "external_redirect_uri_served"
	VerdictOAuthServed               = "oauth_served"
	VerdictOAuthRefused              = "oauth_refused"
)

// RedirectCategories: the only thing ever recorded about
// a redirect_uri host.
const (
	RedirectLoopback = "loopback"
	RedirectPrivate  = "private"
	RedirectExternal = "external"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	// scopeRe is a scope-name shape: a word, or a URI-ish
	// name (https://…/auth/…), never free text.
	scopeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_:\-./~]{0,127}$`)
	// urnGrantRe is an extension grant type in URN form
	// (urn:ietf:params:oauth:grant-type:…).
	urnGrantRe = regexp.MustCompile(`^urn:[a-z0-9][a-z0-9:._\-]{0,120}$`)
)

// oauthSegments are the path segments that mark an
// OAuth/OIDC endpoint. A segment is split on "-" and "_"
// before matching, so oauth2, openid-configuration,
// oauth_token and access-token all land here, while
// authorizer and tokenize do not.
var oauthSegments = map[string]bool{
	"oauth": true, "oauth2": true,
	"authorize": true, "token": true, "openid": true,
}

// assetExtensions mark static files served from under an
// oauth mount (a logo on the consent page): not flow
// traffic.
var assetExtensions = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".map": true,
	".html": true, ".htm": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".svg": true, ".ico": true, ".woff": true, ".woff2": true,
	".ttf": true, ".txt": true,
}

// responseTypes are the recognised response_type values.
// Anything else in that field is dropped, never recorded.
var responseTypes = map[string]bool{
	"code": true, "token": true, "id_token": true, "none": true,
}

// grantTypes are the recognised grant_type values
// (URN-form extension grants are accepted by shape).
var grantTypes = map[string]bool{
	"authorization_code": true, "client_credentials": true,
	"password": true, "refresh_token": true, "implicit": true,
	"device_code": true,
}

// Entry is one method+endpoint-template inventory row:
// who hit it, the statuses seen, the flow parameters
// observed (names and recognised values only), and the
// loudest verdict.
type Entry struct {
	Method        string   // uppercased as recorded
	Endpoint      string   // scheme://host/path template; no query, no userinfo
	Verdict       string   // one of the Verdict* constants
	Identities    []string // every identity that hit it, sorted
	Hits          int      // recorded exchanges in the group
	Statuses      []int    // distinct statuses seen, sorted
	ResponseTypes []string // recognised response_type values, sorted
	GrantTypes    []string // recognised grant_type values, sorted
	Scopes        []string // scope names, sorted
	// RedirectCategories are the redirect_uri host
	// categories observed (loopback/private/external),
	// sorted. The value itself is never recorded.
	RedirectCategories []string
	// RedirectURIPresent reports whether any exchange in
	// the group carried a redirect_uri at all, including
	// hostless (relative/custom-scheme) values that get
	// no category.
	RedirectURIPresent bool
	// CodeChallengePresent reports whether any exchange
	// in the group carried a non-empty code_challenge.
	// A pkce_missing_served verdict can still fire when
	// this is true: another exchange in the group had
	// none.
	CodeChallengePresent bool
}

// Detail explains the entry in one sentence. It is
// value-free: no redirect_uri value, no code or token
// value — parameter names, recognised flow values, scope
// names, host categories and identity labels only.
func (e Entry) Detail() string {
	subject := strings.TrimSpace(e.Method + " " + e.Endpoint)
	var detail string
	switch e.Verdict {
	case VerdictImplicitFlowServed:
		detail = fmt.Sprintf("%s: implicit/hybrid response_type served (2xx) — signal only, a login page looks identical and headers are not judged by this module; confirm live whether tokens are issued into the URL fragment, and if so migrate clients to authorisation code with PKCE",
			subject)
	case VerdictPKCEMissingServed:
		detail = fmt.Sprintf("%s: authorisation-code flow served (2xx) with no code_challenge on at least one exchange — signal only; confirm live whether PKCE is enforced at redemption, and require code_challenge (S256) for public clients if not",
			subject)
	case VerdictExternalRedirectURIServed:
		detail = fmt.Sprintf("%s: redirect_uri on an external host answered 2xx/3xx (host category only, value not recorded) — signal only, legitimate public clients look identical and no Location header is recorded; confirm live that the redirect_uri allowlist rejects unregistered hosts",
			subject)
	case VerdictOAuthServed:
		detail = fmt.Sprintf("%s: OAuth/OIDC endpoint served (2xx/3xx) to identities %s — inventoried for coverage; no implicit, PKCE-missing or external-redirect signal observed",
			subject, strings.Join(e.Identities, ", "))
	default:
		detail = fmt.Sprintf("%s: no 2xx/3xx serve in the recordings (statuses %s) — consistent with the flow being refused or erroring; inventoried for coverage",
			subject, joinStatuses(e.Statuses))
	}
	if summary := e.flowSummary(); summary != "" {
		detail += "; " + summary
	}
	return detail
}

// flowSummary renders the observed flow parameters,
// value-free, for Detail.
func (e Entry) flowSummary() string {
	parts := []string{}
	if len(e.ResponseTypes) > 0 {
		parts = append(parts, "response_type="+strings.Join(e.ResponseTypes, " "))
	}
	if len(e.GrantTypes) > 0 {
		parts = append(parts, "grant_type="+strings.Join(e.GrantTypes, ","))
	}
	if len(e.Scopes) > 0 {
		parts = append(parts, "scopes="+strings.Join(e.Scopes, " "))
	}
	if len(e.RedirectCategories) > 0 {
		parts = append(parts, "redirect_uri host category="+strings.Join(e.RedirectCategories, ","))
	} else if e.RedirectURIPresent {
		parts = append(parts, "redirect_uri present (no host category)")
	}
	if e.CodeChallengePresent {
		parts = append(parts, "code_challenge present")
	}
	return strings.Join(parts, "; ")
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, status := range statuses {
		parts = append(parts, strconv.Itoa(status))
	}
	return strings.Join(parts, ", ")
}

// flowParams is what one exchange's query and bodies
// prove about its flow. Values that could be secrets
// never enter it.
type flowParams struct {
	responseTypes      map[string]bool
	grantTypes         map[string]bool
	scopes             map[string]bool
	redirectCategories map[string]bool
	redirectPresent    bool
	codeChallenge      bool
}

func newFlowParams() *flowParams {
	return &flowParams{
		responseTypes:      map[string]bool{},
		grantTypes:         map[string]bool{},
		scopes:             map[string]bool{},
		redirectCategories: map[string]bool{},
	}
}

// add records one parameter by normalised name. Only the
// inventoried names are read; code, token, state, nonce,
// client_secret and everything else are ignored here, so
// their values cannot leak downstream.
func (p *flowParams) add(name, value string) {
	switch normaliseParam(name) {
	case "responsetype":
		for _, token := range splitValues(value) {
			if token = strings.ToLower(token); responseTypes[token] {
				p.responseTypes[token] = true
			}
		}
	case "granttype":
		value = strings.ToLower(strings.TrimSpace(value))
		if grantTypes[value] || urnGrantRe.MatchString(value) {
			p.grantTypes[value] = true
		}
	case "scope":
		for _, token := range splitValues(value) {
			if scopeRe.MatchString(token) {
				p.scopes[token] = true
			}
		}
	case "redirecturi", "postlogoutredirecturi", "redirecturl":
		if strings.TrimSpace(value) == "" {
			return
		}
		p.redirectPresent = true
		if category := redirectCategory(value); category != "" {
			p.redirectCategories[category] = true
		}
	case "codechallenge":
		if strings.TrimSpace(value) != "" {
			p.codeChallenge = true
		}
	}
}

func normaliseParam(name string) string {
	lowered := strings.ToLower(name)
	lowered = strings.ReplaceAll(lowered, "_", "")
	lowered = strings.ReplaceAll(lowered, "-", "")
	lowered = strings.ReplaceAll(lowered, ".", "")
	return lowered
}

// splitValues splits a space/comma/plus separated
// parameter value (response_type and scope are
// space-delimited lists; "+" is the form spelling).
func splitValues(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ',' || r == '+'
	})
}

// paramsOf extracts the flow parameters of one exchange
// from its query string and its request/response bodies.
func paramsOf(parsed *url.URL, ex models.Exchange) *flowParams {
	params := newFlowParams()
	query := strings.ReplaceAll(parsed.RawQuery, ";", "&")
	if values, err := url.ParseQuery(query); err == nil {
		for name, list := range values {
			for _, value := range list {
				params.add(name, value)
			}
		}
	}
	addBodyParams(params, ex.RequestBody)
	// A code_challenge echoed in a response proves
	// nothing about the request; judge PKCE on the
	// request side only.
	challenge := params.codeChallenge
	addBodyParams(params, ex.ResponseBody)
	params.codeChallenge = challenge
	return params
}

// addBodyParams reads flow parameters from one body,
// form-encoded or JSON. A JSON body is walked (bounded
// depth) so nested flow objects count; string and
// string-array values are read, and a non-empty
// code_challenge of any shape marks presence.
func addBodyParams(params *flowParams, body string) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var decoded any
		if err := json.Unmarshal([]byte(trimmed), &decoded); err != nil {
			return
		}
		var walk func(value any, depth int)
		walk = func(value any, depth int) {
			if depth <= 0 {
				return
			}
			switch v := value.(type) {
			case map[string]any:
				for key, item := range v {
					switch normaliseParam(key) {
					case "responsetype", "granttype", "scope", "redirecturi", "postlogoutredirecturi", "redirecturl", "codechallenge":
						addJSONValue(params, key, item)
					}
					walk(item, depth-1)
				}
			case []any:
				for _, item := range v {
					walk(item, depth-1)
				}
			}
		}
		walk(decoded, 6)
		return
	}
	if values, err := url.ParseQuery(strings.ReplaceAll(trimmed, ";", "&")); err == nil {
		for name, list := range values {
			for _, value := range list {
				params.add(name, value)
			}
		}
	}
}

func addJSONValue(params *flowParams, name string, value any) {
	switch v := value.(type) {
	case string:
		params.add(name, v)
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				params.add(name, s)
			}
		}
	default:
		// 0 / {} / false are not a challenge.
	}
}

// Analyze inventories OAuth/OIDC-shaped traffic in the
// recordings, loudest verdict first, then endpoint and
// method order.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry       Entry
		identities  map[string]bool
		statuses    map[int]bool
		params      *flowParams
		implicit    bool
		pkceMissing bool
		external    bool
		served      bool
	}
	groups := map[string]*entryAgg{}
	for _, ex := range exchanges {
		parsed, ok := parseOAuthExchange(ex)
		if !ok || strings.TrimSpace(ex.Method) == "" {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		method = strings.Map(func(r rune) rune {
			if (r >= 'A' && r <= 'Z') || r == '-' {
				return r
			}
			return -1
		}, method)
		endpoint := endpointTemplate(parsed)
		key := method + "\x00" + endpoint
		agg, ok := groups[key]
		if !ok {
			agg = &entryAgg{
				entry:      Entry{Method: method, Endpoint: endpoint},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				params:     newFlowParams(),
			}
			groups[key] = agg
		}
		agg.entry.Hits++
		if label := strings.TrimSpace(ex.IdentityLabel); label != "" {
			agg.identities[label] = true
		}
		agg.statuses[ex.Status] = true

		params := paramsOf(parsed, ex)
		for token := range params.responseTypes {
			agg.params.responseTypes[token] = true
		}
		for token := range params.grantTypes {
			agg.params.grantTypes[token] = true
		}
		for token := range params.scopes {
			agg.params.scopes[token] = true
		}
		for category := range params.redirectCategories {
			agg.params.redirectCategories[category] = true
		}
		agg.params.redirectPresent = agg.params.redirectPresent || params.redirectPresent
		agg.params.codeChallenge = agg.params.codeChallenge || params.codeChallenge

		served2xx := ex.Status >= 200 && ex.Status < 300
		served3xx := ex.Status == 301 || ex.Status == 302 || ex.Status == 303 || ex.Status == 307 || ex.Status == 308
		if served2xx && (params.responseTypes["token"] || params.responseTypes["id_token"]) {
			agg.implicit = true
		}
		if served2xx && len(params.responseTypes) == 1 && params.responseTypes["code"] && !params.codeChallenge {
			agg.pkceMissing = true
		}
		if (served2xx || served3xx) && params.redirectCategories[RedirectExternal] {
			agg.external = true
		}
		if served2xx || (ex.Status >= 300 && ex.Status < 400 && ex.Status != 304) {
			agg.served = true
		}
	}
	out := []Entry{}
	for _, agg := range groups {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identities)
		entry.Statuses = sortedStatuses(agg.statuses)
		entry.ResponseTypes = sortedKeys(agg.params.responseTypes)
		entry.GrantTypes = sortedKeys(agg.params.grantTypes)
		entry.Scopes = sortedKeys(agg.params.scopes)
		entry.RedirectCategories = sortedKeys(agg.params.redirectCategories)
		entry.RedirectURIPresent = agg.params.redirectPresent
		entry.CodeChallengePresent = agg.params.codeChallenge
		switch {
		case agg.implicit:
			entry.Verdict = VerdictImplicitFlowServed
		case agg.pkceMissing:
			entry.Verdict = VerdictPKCEMissingServed
		case agg.external:
			entry.Verdict = VerdictExternalRedirectURIServed
		case agg.served:
			entry.Verdict = VerdictOAuthServed
		default:
			entry.Verdict = VerdictOAuthRefused
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].Verdict) != rank(out[j].Verdict) {
			return rank(out[i].Verdict) < rank(out[j].Verdict)
		}
		if out[i].Endpoint != out[j].Endpoint {
			return out[i].Endpoint < out[j].Endpoint
		}
		return out[i].Method < out[j].Method
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictImplicitFlowServed:
		return 0
	case VerdictPKCEMissingServed:
		return 1
	case VerdictExternalRedirectURIServed:
		return 2
	case VerdictOAuthServed:
		return 3
	default: // VerdictOAuthRefused
		return 4
	}
}

// parseOAuthExchange reports whether a recorded exchange
// is OAuth/OIDC-shaped, returning its parsed URL. http(s)
// and relative URLs count when a path segment marks an
// oauth/authorize/token/openid endpoint; other schemes,
// malformed URLs, ordinary REST traffic and static assets
// under an oauth mount are ignored.
func parseOAuthExchange(ex models.Exchange) (*url.URL, bool) {
	parsed, err := url.Parse(ex.URL)
	if err != nil {
		return nil, false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "", "http", "https":
	default:
		return nil, false
	}
	if !pathSuggestsOAuth(parsed.Path) {
		return nil, false
	}
	return parsed, true
}

// pathSuggestsOAuth reports whether any path segment is
// an OAuth/OIDC endpoint marker. A trailing static-asset
// segment (the consent-page logo) does not count.
func pathSuggestsOAuth(path string) bool {
	segments := strings.Split(path, "/")
	last := ""
	for _, seg := range segments {
		if seg != "" {
			last = strings.ToLower(seg)
		}
	}
	if dot := strings.LastIndex(last, "."); dot >= 0 && assetExtensions[last[dot:]] {
		return false
	}
	for _, seg := range segments {
		seg = strings.ToLower(seg)
		if dot := strings.LastIndex(seg, "."); dot > 0 {
			seg = seg[:dot] // token.json, authorize.php, …
		}
		for _, part := range strings.FieldsFunc(seg, func(r rune) bool {
			return r == '-' || r == '_'
		}) {
			if oauthSegments[part] {
				return true
			}
		}
	}
	return false
}

// endpointTemplate renders scheme://host/path with
// numeric and UUID segments folded to {id}. The query
// string, fragment and any userinfo are stripped, so no
// parameter value can land in an entry; scheme and host
// are lowercased and a trailing slash is dropped so
// spellings of one endpoint group together. A relative
// recorded URL renders as its path template alone.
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
	path := "/" + strings.Join(segments, "/")
	switch {
	case parsed.Host != "" && parsed.Scheme != "":
		return strings.ToLower(parsed.Scheme) + "://" +
			normaliseHost(parsed.Host) + path
	case parsed.Host != "":
		return "//" + normaliseHost(parsed.Host) + path
	default:
		return path
	}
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

// redirectCategory reduces a redirect_uri value to its
// host category — loopback, private or external — or ""
// when the value carries no host (relative path, opaque
// custom-scheme URI, malformed). The value itself is
// never returned or recorded. Protocol-relative and
// backslash spellings (//host, /\host, \\host) are read
// for their host, as a browser would.
func redirectCategory(value string) string {
	trimmed := strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(value)
	trimmed = strings.TrimLeftFunc(trimmed, func(r rune) bool { return r <= 0x20 })
	trimmed = strings.TrimSpace(trimmed)
	// Browser spellings: https:host, https:/\host,
	// https:\\host, ////host all navigate to host.
	lower := strings.ToLower(trimmed)
	for _, scheme := range []string{"https:", "http:"} {
		if strings.HasPrefix(lower, scheme) {
			rest := strings.TrimLeft(trimmed[len(scheme):], "/\\")
			return hostCategory(hostOfAuthority(rest))
		}
	}
	host := ""
	switch {
	case strings.HasPrefix(trimmed, "//"), strings.HasPrefix(trimmed, "/\\"),
		strings.HasPrefix(trimmed, "\\/"), strings.HasPrefix(trimmed, "\\\\"):
		host = hostOfAuthority(strings.TrimLeft(trimmed, "/\\"))
	default:
		parsed, err := url.Parse(trimmed)
		if err != nil || parsed.Host == "" {
			return ""
		}
		host = parsed.Hostname()
	}
	return hostCategory(host)
}

// hostOfAuthority extracts the hostname from an authority
// spelled without a scheme (host[:port][/path], possibly
// with userinfo).
func hostOfAuthority(authority string) string {
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		// Only userinfo before the first path separator.
		if slash := strings.IndexAny(authority, "/\\?#"); slash < 0 || at < slash {
			authority = authority[at+1:]
		}
	}
	if parsed, err := url.Parse("//" + authority); err == nil {
		return parsed.Hostname()
	}
	return ""
}

// hostCategory categorises one hostname: loopback
// (localhost, *.localhost, loopback IP), private
// (private/link-local IP, *.local/*.internal-style name,
// single-label intranet name) or external (everything
// else with a host). Offline, the name is all the
// recording proves: a public name resolving to a private
// address still categorises external.
func hostCategory(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return ""
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return RedirectLoopback
	}
	if isAtonLoopback(host) {
		return RedirectLoopback
	}
	if ip := net.ParseIP(host); ip != nil {
		switch {
		case ip.IsLoopback():
			return RedirectLoopback
		case ip.IsPrivate(), ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast(),
			ip.IsUnspecified():
			return RedirectPrivate
		default:
			return RedirectExternal
		}
	}
	for _, suffix := range []string{".local", ".internal", ".lan", ".home", ".corp", ".intranet"} {
		if strings.HasSuffix(host, suffix) {
			return RedirectPrivate
		}
	}
	if !strings.Contains(host, ".") {
		return RedirectPrivate
	}
	return RedirectExternal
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

// isAtonLoopback recognises inet_aton loopback spellings:
// 127.1, 0177.0.0.1, 2130706433, 0x7f000001.
func isAtonLoopback(host string) bool {
	parsePart := func(s string) (uint64, bool) {
		base := 10
		if strings.HasPrefix(s, "0x") {
			base, s = 16, s[2:]
		} else if len(s) > 1 && s[0] == '0' {
			base = 8
		}
		if s == "" {
			return 0, false
		}
		n, err := strconv.ParseUint(s, base, 64)
		return n, err == nil
	}
	parts := strings.Split(host, ".")
	if len(parts) == 1 {
		n, ok := parsePart(parts[0])
		return ok && n>>24 == 127
	}
	if len(parts) > 4 {
		return false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		n, ok := parsePart(part)
		if !ok {
			return false
		}
		nums[i] = n
	}
	return nums[0] == 127
}
