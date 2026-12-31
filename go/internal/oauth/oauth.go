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

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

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
	// urnGrantRe is an extension grant type in URN form.
	// Only the IETF grant-type namespace is recorded: an
	// arbitrary urn:… value could carry a secret into a
	// report (wave 41).
	urnGrantRe = regexp.MustCompile(`^urn:ietf:params:oauth:grant-type:[a-z0-9][a-z0-9_\-]{0,63}$`)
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
	// CodeChallengeMethod is the weakest recognised
	// code_challenge_method observed on the request
	// side: "plain" when any exchange used it (the
	// challenge is then no secret at all), else "s256"
	// when only S256 was seen, else "".
	CodeChallengeMethod string
}

// Detail explains the entry in one sentence. It is
// value-free: no redirect_uri value, no code or token
// value — parameter names, recognised flow values, scope
// names, host categories and identity labels only.
func (e Entry) Detail() string {
	// A hand-built entry gets the same scrubbing Analyze
	// gives a recorded one: no control characters, query
	// string, userinfo or secret-shaped value reaches the
	// sentence through any field (2026-12-25, sibling
	// websocket/upload rule).
	e.Method = cleanMethod(firstField(e.Method))
	e.Endpoint = scrubEndpoint(e.Endpoint)
	e.Identities = scrubIdentities(e.Identities)
	e.ResponseTypes = scrubNames(e.ResponseTypes)
	e.GrantTypes = scrubNames(e.GrantTypes)
	e.Scopes = scrubNames(e.Scopes)
	e.RedirectCategories = scrubNames(e.RedirectCategories)
	subject := strings.TrimSpace(e.Method + " " + e.Endpoint)
	var detail string
	switch e.Verdict {
	case VerdictImplicitFlowServed:
		detail = fmt.Sprintf("%s: implicit/hybrid response_type served (2xx/3xx) — signal only, a login page looks identical and headers are not judged by this module; confirm live whether tokens are issued into the URL fragment, and if so migrate clients to authorisation code with PKCE",
			subject)
	case VerdictPKCEMissingServed:
		detail = fmt.Sprintf("%s: authorisation-code flow served (2xx/3xx) with no code_challenge on at least one exchange — signal only; confirm live whether PKCE is enforced at redemption, and require code_challenge (S256) for public clients if not",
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

// scopeSecretSegment reports whether a scope token
// carries a long digit-bearing segment — a credential
// pasted into a URI/colon scope
// (https://app.example/auth/<secret>, read:<secret>)
// whose whole-token shape is scope-like enough to pass
// the name checks (2026-12-25). Ordinary scope segments
// are short words; a 20+ character letter+digit segment
// is a value, not a name.
func scopeSecretSegment(token string) bool {
	for _, field := range strings.FieldsFunc(token, func(r rune) bool {
		return strings.ContainsRune(`/:._-~`, r)
	}) {
		if len(field) < 20 {
			continue
		}
		hasLetter, hasDigit := false, false
		for _, r := range field {
			switch {
			case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
				hasLetter = true
			case r >= '0' && r <= '9':
				hasDigit = true
			}
		}
		if hasLetter && hasDigit {
			return true
		}
	}
	return false
}

// scrubEndpoint renders an endpoint for Detail: query,
// fragment and userinfo stripped, controls dropped, and
// a secret-shaped remainder redacted whole.
func scrubEndpoint(endpoint string) string {
	endpoint = strings.TrimSpace(stripControl(foldLookalikes(endpoint)))
	if i := strings.IndexAny(endpoint, "?#"); i >= 0 {
		endpoint = endpoint[:i]
	}
	if i := strings.Index(endpoint, "://"); i >= 0 {
		rest := endpoint[i+3:]
		authority, tail := rest, ""
		if j := strings.Index(rest, "/"); j >= 0 {
			authority, tail = rest[:j], rest[j:]
		}
		if at := strings.LastIndex(authority, "@"); at >= 0 {
			authority = authority[at+1:]
		}
		endpoint = endpoint[:i+3] + authority + tail
	}
	if containsSecretShape(endpoint) || len([]rune(endpoint)) > 512 {
		return "{redacted}"
	}
	return endpoint
}

func copyBoolMap(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// firstField keeps only the first whitespace-delimited
// field, so a control/space cannot glue a forged second
// word onto a rendered name.
func firstField(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if fields := strings.Fields(s); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

func scrubIdentities(identities []string) []string {
	out := make([]string, 0, len(identities))
	seen := map[string]bool{}
	for _, identity := range identities {
		if cleaned := cleanIdentity(identity); cleaned != "" && !seen[cleaned] {
			seen[cleaned] = true
			out = append(out, cleaned)
			if len(out) == 64 {
				break
			}
		}
	}
	return out
}

func scrubNames(names []string) []string {
	out := make([]string, 0, len(names))
	seen := map[string]bool{}
	for _, name := range names {
		name = firstField(foldLookalikes(name))
		if name == "" {
			continue
		}
		if containsSecretShape(name) || scopeSecretSegment(name) ||
			len([]rune(name)) > 128 {
			name = "{redacted}"
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
			if len(out) == 64 {
				break
			}
		}
	}
	return out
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
	switch e.CodeChallengeMethod {
	case "plain":
		parts = append(parts, "code_challenge_method=plain (weak: the verifier is exposed, require S256)")
	case "s256":
		parts = append(parts, "code_challenge_method=S256")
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
	challengeMethod    string // weakest recognised: "plain" beats "s256"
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
	// Double-encoded carriers (lane M): judge the
	// spelling a twice-decoding server routes on
	// (%2574oken, %2563ode_challenge). PathUnescape
	// keeps a decoded '+' literal.
	for i := 0; i < 2; i++ {
		if decoded, err := url.PathUnescape(name); err == nil {
			name = decoded
		}
		if decoded, err := url.PathUnescape(value); err == nil {
			value = decoded
		}
	}
	switch normaliseParam(name) {
	case "responsetype":
		for _, token := range splitValues(value) {
			if token = strings.ToLower(foldLookalikes(token)); responseTypes[token] {
				p.responseTypes[token] = true
			}
		}
	case "granttype":
		value = strings.ToLower(strings.TrimSpace(foldLookalikes(value)))
		if grantTypes[value] || (urnGrantRe.MatchString(value) && !containsSecretShape(value)) {
			p.grantTypes[value] = true
		}
	case "scope":
		for _, token := range splitValues(value) {
			// A token-shaped "scope" is a secret pasted
			// into the field, not a scope name (wave 41).
			if scopeRe.MatchString(token) && !models.IsTokenPathSegment(token) &&
				!containsSecretShape(token) && !scopeSecretSegment(token) {
				p.scopes[token] = true
			}
		}
	case "redirecturi", "postlogoutredirecturi", "redirecturl":
		if strings.TrimSpace(value) == "" {
			return
		}
		p.redirectPresent = true
		for _, category := range redirectCategoriesAll(value) {
			p.redirectCategories[category] = true
		}
	case "codechallenge":
		if strings.TrimSpace(value) != "" {
			p.codeChallenge = true
		}
	case "codechallengemethod":
		switch strings.ToLower(strings.TrimSpace(foldLookalikes(value))) {
		case "plain":
			p.challengeMethod = "plain"
		case "s256":
			if p.challengeMethod == "" {
				p.challengeMethod = "s256"
			}
		}
	}
}

func normaliseParam(name string) string {
	lowered := strings.ToLower(foldLookalikes(name))
	lowered = strings.ReplaceAll(lowered, "_", "")
	lowered = strings.ReplaceAll(lowered, "-", "")
	lowered = strings.ReplaceAll(lowered, ".", "")
	return lowered
}

// splitValues splits a whitespace/comma/plus separated
// parameter value (response_type and scope are
// space-delimited lists; "+" is the form spelling, and
// a newline/tab spelling reaches stacks that split on
// any whitespace, 2026-12-23).
func splitValues(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' ||
			r == '\v' || r == '\f' || r == ',' || r == '+'
	})
}

// paramsOf extracts the flow parameters of one exchange
// from its query string and its request/response bodies.
func paramsOf(parsed *url.URL, ex models.Exchange) *flowParams {
	params := newFlowParams()
	// Matrix carriers (lane M wave2):
	// /authorize;response_type=token routes on stacks
	// that read matrix parameters (tenantid precedent).
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		parts := strings.Split(seg, ";")
		for _, part := range parts[1:] {
			if name, value, ok := strings.Cut(part, "="); ok {
				params.add(name, value)
			}
		}
	}
	query := strings.ReplaceAll(parsed.RawQuery, ";", "&")
	// ParseQuery returns the well-formed pairs even when
	// one pair is malformed; discarding them all would
	// let a junk neighbour hide the flow (2026-12-19).
	if values, _ := url.ParseQuery(query); values != nil {
		for name, list := range values {
			for _, value := range list {
				params.add(name, value)
			}
		}
	}
	addBodyParams(params, ex.RequestBody)
	// Verdict-bearing fields echoed in a response prove
	// nothing about the request: a response body naming
	// response_type=token or an external redirect_uri
	// (documentation, an error echo, a discovery example)
	// must not manufacture an implicit-flow or
	// external-redirect verdict for a request that asked
	// for neither, and a code_challenge echoed in a
	// response proves nothing about PKCE. Judge those on
	// the request side only; scope/grant_type inventory
	// still reads the response, where a token response
	// legitimately carries them (2026-12-25).
	challenge := params.codeChallenge
	method := params.challengeMethod
	responseTypes := copyBoolMap(params.responseTypes)
	redirectCategories := copyBoolMap(params.redirectCategories)
	redirectPresent := params.redirectPresent
	addBodyParams(params, ex.ResponseBody)
	params.codeChallenge = challenge
	params.challengeMethod = method
	params.responseTypes = responseTypes
	params.redirectCategories = redirectCategories
	params.redirectPresent = redirectPresent
	return params
}

// addBodyParams reads flow parameters from one body,
// form-encoded or JSON. A JSON body is walked (bounded
// depth) so nested flow objects count; string and
// string-array values are read, and a non-empty
// code_challenge of any shape marks presence.
// maxBodyBytes caps flow-parameter parsing of one
// recorded body (codebase scan convention); a larger
// body is not parsed at all rather than unmarshalled
// whole per exchange.
const maxBodyBytes = 1 << 20

func addBodyParams(params *flowParams, body string) {
	if len(body) > maxBodyBytes {
		return
	}
	trimmed := strings.TrimPrefix(strings.TrimSpace(body), "\ufeff")
	if trimmed == "" {
		return
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		// Duplicate keys are a parser differential:
		// first-wins and last-wins stacks disagree on
		// response_type/redirect_uri, so every duplicate
		// value is fed to add, exactly as duplicate
		// query/form parameters already are. A plain
		// Unmarshal into a map silently kept only the
		// last spelling and could hide an implicit or
		// external-redirect duplicate (2026-12-23).
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		root, ok := parseJSONNode(dec)
		if !ok {
			return
		}
		if _, err := dec.Token(); err != io.EOF {
			return // trailing garbage: not one JSON body
		}
		var walk func(node jsonNode, depth int)
		walk = func(node jsonNode, depth int) {
			if depth <= 0 {
				return
			}
			switch node.kind {
			case '{':
				for _, pair := range node.pairs {
					switch normaliseParam(decodeSegmentRepeated(pair.key)) {
					case "responsetype", "granttype", "scope", "redirecturi", "postlogoutredirecturi", "redirecturl", "codechallenge", "codechallengemethod":
						addJSONNodeValue(params, pair.key, pair.value)
					}
					walk(pair.value, depth-1)
				}
			case '[':
				for _, item := range node.elems {
					walk(item, depth-1)
				}
			}
		}
		walk(root, 6)
		return
	}
	if values, _ := url.ParseQuery(strings.ReplaceAll(trimmed, ";", "&")); values != nil {
		for name, list := range values {
			for _, value := range list {
				params.add(name, value)
			}
		}
	}
}

// jsonNode is one JSON value with object pairs kept in
// order, duplicates included (2026-12-23). Only string
// scalars carry flow parameters; other scalars reduce
// to their kind.
type jsonNode struct {
	kind  byte // '{', '[', 's' string, 'x' other scalar
	str   string
	pairs []jsonPair
	elems []jsonNode
}

type jsonPair struct {
	key   string
	value jsonNode
}

// parseJSONNode reads one JSON value from the token
// stream. The decoder itself bounds nesting; a
// malformed value reports false.
func parseJSONNode(dec *json.Decoder) (jsonNode, bool) {
	tok, err := dec.Token()
	if err != nil {
		return jsonNode{}, false
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			node := jsonNode{kind: '{'}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return jsonNode{}, false
				}
				key, ok := keyTok.(string)
				if !ok {
					return jsonNode{}, false
				}
				value, ok := parseJSONNode(dec)
				if !ok {
					return jsonNode{}, false
				}
				node.pairs = append(node.pairs, jsonPair{key, value})
			}
			if _, err := dec.Token(); err != nil {
				return jsonNode{}, false
			}
			return node, true
		case '[':
			node := jsonNode{kind: '['}
			for dec.More() {
				value, ok := parseJSONNode(dec)
				if !ok {
					return jsonNode{}, false
				}
				node.elems = append(node.elems, value)
			}
			if _, err := dec.Token(); err != nil {
				return jsonNode{}, false
			}
			return node, true
		}
		return jsonNode{}, false
	case string:
		return jsonNode{kind: 's', str: v}, true
	default:
		return jsonNode{kind: 'x'}, true
	}
}

func addJSONNodeValue(params *flowParams, name string, node jsonNode) {
	switch node.kind {
	case 's':
		addJSONValue(params, name, node.str)
	case '[':
		items := make([]any, 0, len(node.elems))
		for _, item := range node.elems {
			if item.kind == 's' {
				items = append(items, item.str)
			} else {
				items = append(items, nil)
			}
		}
		addJSONValue(params, name, items)
	default:
		addJSONValue(params, name, nil)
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
		// 0 / {} / false are not a challenge, and neither
		// is a numeric value: a PKCE challenge is a string.
		// (Pinned by TestAddJSONValueNonStringCodeChallenge.)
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
		method := cleanMethod(ex.Method)
		if method == "" {
			// A method that sanitises to nothing ("123",
			// "!!!") must not mint a blank-method entry
			// (wave 41).
			continue
		}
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
		if label := cleanIdentity(ex.IdentityLabel); label != "" {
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
		if params.challengeMethod == "plain" ||
			(params.challengeMethod == "s256" && agg.params.challengeMethod == "") {
			agg.params.challengeMethod = params.challengeMethod
		}

		served2xx := ex.Status >= 200 && ex.Status < 300
		served3xx := ex.Status == 301 || ex.Status == 302 || ex.Status == 303 || ex.Status == 307 || ex.Status == 308
		// 302 is issuance (review 2026-12-27).
		if (served2xx || served3xx) && (params.responseTypes["token"] || params.responseTypes["id_token"]) {
			agg.implicit = true
		}
		if (served2xx || served3xx) && params.responseTypes["code"] &&
			!params.responseTypes["token"] && !params.responseTypes["id_token"] &&
			!params.codeChallenge {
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
		entry.CodeChallengeMethod = agg.params.challengeMethod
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
	// A browser treats backslash as a path separator in
	// an http(s) URL, authority included; url.Parse
	// rejects or misreads that spelling, so normalise
	// the head (before any query/fragment, where a
	// backslash is data) first (2026-12-19).
	raw := ex.URL
	head, tail := raw, ""
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		head, tail = raw[:i], raw[i:]
	}
	raw = strings.ReplaceAll(head, "\\", "/") + tail
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "", "http", "https":
	default:
		return nil, false
	}
	if !pathSuggestsOAuth(parsed.Path) {
		// An asset-shaped tail (authorize.html,
		// token.html) carrying flow parameters is a
		// flow endpoint wearing a page extension, not
		// a consent-page logo: the parameters, not the
		// extension, decide (2026-12-23). A bare asset
		// with no flow parameters still does not count.
		if !oauthSegmentPresent(parsed.Path) ||
			!hasFlowParams(paramsOf(parsed, ex)) {
			return nil, false
		}
	}
	return parsed, true
}

// hasFlowParams reports whether an exchange carries any
// inventoried flow parameter.
func hasFlowParams(params *flowParams) bool {
	return len(params.responseTypes) > 0 || len(params.grantTypes) > 0 ||
		len(params.scopes) > 0 || len(params.redirectCategories) > 0 ||
		params.redirectPresent || params.codeChallenge ||
		params.challengeMethod != ""
}

// oauthSegmentPresent reports whether any path segment
// is an OAuth/OIDC marker, ignoring the asset-tail rule.
// decodeSegmentRepeated judges the spelling a
// twice-decoding stack routes on (%2561uthorize,
// %252foidc) for endpoint recognition (lane M).
func decodeSegmentRepeated(seg string) string {
	for i := 0; i < 2 && strings.Contains(seg, "%"); i++ {
		decoded, err := url.PathUnescape(seg)
		if err != nil || decoded == seg {
			break
		}
		seg = decoded
	}
	return seg
}

func oauthSegmentPresent(path string) bool {
	for _, seg := range strings.FieldsFunc(path, func(r rune) bool {
		return r == '/' || r == '\\'
	}) {
		seg = strings.ToLower(decodeSegmentRepeated(seg))
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if dot := strings.LastIndex(seg, "."); dot > 0 {
			seg = seg[:dot]
		}
		for _, part := range strings.FieldsFunc(seg, func(r rune) bool {
			return r == '-' || r == '_' || r == '/' || r == '\\'
		}) {
			if oauthSegments[part] {
				return true
			}
		}
	}
	return false
}

// pathSuggestsOAuth reports whether any path segment is
// an OAuth/OIDC endpoint marker. A trailing static-asset
// segment (the consent-page logo) does not count.
func pathSuggestsOAuth(path string) bool {
	segments := strings.FieldsFunc(path, func(r rune) bool {
		return r == '/' || r == '\\'
	})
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
		seg = strings.ToLower(decodeSegmentRepeated(seg))
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i] // matrix parameter: oauth;jsessionid=…
		}
		if dot := strings.LastIndex(seg, "."); dot > 0 {
			seg = seg[:dot] // token.json, authorize.php, …
		}
		for _, part := range strings.FieldsFunc(seg, func(r rune) bool {
			return r == '-' || r == '_' || r == '/' || r == '\\'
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
	for _, seg := range strings.FieldsFunc(parsed.Path, func(r rune) bool {
		return r == '/' || r == '\\'
	}) {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		seg = decodeSegmentRepeated(seg)
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = stripControl(seg)
		if seg == "" {
			continue
		}
		seg = strings.ToLower(seg)
		if numericRe.MatchString(seg) || uuidRe.MatchString(seg) ||
			objectIDRe.MatchString(seg) || shortIDSegment(seg) ||
			groupedNumericSegment(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	path := "/" + strings.Join(segments, "/")
	switch {
	case parsed.Host != "" && parsed.Scheme != "":
		return strings.ToLower(parsed.Scheme) + "://" +
			normaliseHost(parsed.Scheme, parsed.Host) + path
	case parsed.Host != "":
		return "//" + normaliseHost(parsed.Scheme, parsed.Host) + path
	default:
		return path
	}
}

// normaliseHost lowercases the host, folds unicode-dot
// and fullwidth spellings, redacts token-shaped labels
// (a secret riding in a subdomain must not print,
// 2026-12-19), drops a trailing dot and canonicalises
// the port numerically, dropping it only when it is the
// scheme's default (wave 41; leading-zero spellings
// group with the plain port).
func normaliseHost(scheme, host string) string {
	host = foldUnicodeDots(strings.TrimSpace(host))
	port := ""
	if strings.HasPrefix(host, "[") {
		if end := strings.Index(host, "]"); end >= 0 && end+1 < len(host) && host[end+1] == ':' {
			port, host = host[end+2:], host[:end+1]
		}
	} else if i := strings.LastIndex(host, ":"); i >= 0 {
		port, host = host[i+1:], host[:i]
	}
	host = strings.TrimSuffix(foldHost(host), ".")
	// IP literals canonicalise and every loopback
	// spelling (127.1, 2130706433, [::1]) is localhost,
	// so one endpoint does not split by spelling
	// (2026-12-26).
	{
		name := strings.Trim(host, "[]")
		ip := net.ParseIP(name)
		if ip == nil {
			if aton, ok := parseAtonIP(name); ok {
				ip = aton
			}
		}
		if ip != nil {
			if ip.IsLoopback() {
				host = "localhost"
			} else if ip.To4() == nil {
				host = "[" + ip.String() + "]"
			} else {
				host = ip.String()
			}
		}
	}
	if !strings.HasPrefix(host, "[") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if models.IsTokenPathSegment(label) ||
				(len(label) >= 16 && models.FoldPathSegment(label) != label) {
				labels[i] = "{redacted}"
			} else {
				labels[i] = strings.ToLower(label)
			}
		}
		host = strings.Join(labels, ".")
	} else {
		host = strings.ToLower(host)
	}
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			if (strings.EqualFold(scheme, "http") && n == 80) ||
				(strings.EqualFold(scheme, "https") && n == 443) {
				return host
			}
			port = strconv.Itoa(n)
		}
		return host + ":" + port
	}
	return host
}

// foldUnicodeDots maps the ideographic and fullwidth
// full stops a browser treats as host label separators
// to the ASCII dot.
func foldUnicodeDots(s string) string {
	return perfReplacer1.Replace(s)
}

func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || isFormatRune(r) {
			return -1
		}
		return r
	}, s)
}

// isFormatRune reports Unicode format/bidi characters
// that render invisibly and only serve spoofing or
// label-splitting in a report.
func isFormatRune(r rune) bool {
	switch {
	case r == 0x00ad, r == 0x061c, r == 0x180e, r == 0xfeff:
		return true
	case r >= 0x200b && r <= 0x200f:
		return true
	case r >= 0x202a && r <= 0x202e:
		return true
	case r >= 0x2060 && r <= 0x2064:
		return true
	case r >= 0x2066 && r <= 0x206f:
		return true
	}
	return false
}

// foldLookalikes folds fullwidth ASCII and Cyrillic/
// Greek homoglyph letters to the Latin letter they
// imitate and drops format characters, so one identity,
// method or parameter name cannot split into twins by
// spelling (2026-12-19, shadow/exposure precedent).
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case isFormatRune(r):
			return -1
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3000:
			return ' '
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		if folded, ok := smallCapLatin[r]; ok {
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
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w', 'ο': 'o', 'ρ': 'p',
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled (shadow precedent).
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "whsec_", "npm_", "hf_",
	"glpat-", "dop_v1_", "pypi-", "shpat_",
	"ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin",
}

// containsSecretShape reports whether a credential shape
// appears anywhere in s: known prefixes count glued
// after other text, AKIA/ASIA/AIza key IDs count at key
// length, and each separator-delimited field is judged
// token-shaped on its own.
func containsSecretShape(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, prefix := range []string{"akia", "asia", "aiza"} {
		for i := strings.Index(lowered, prefix); i >= 0; {
			rest := s[i+len(prefix):]
			run := 0
			for run < len(rest) && isAlnumByte(rest[run]) {
				run++
			}
			if len(prefix)+run >= 16 {
				return true
			}
			next := strings.Index(lowered[i+1:], prefix)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || strings.ContainsRune(`/:\\|,;`, r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func isAlnumByte(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') ||
		('0' <= b && b <= '9')
}

// redactedLabel renders a secret-shaped or oversized
// label as {redacted} plus a short hash, so distinct
// labels stay distinct records without printing.
func redactedLabel(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "{redacted}~" + hex.EncodeToString(sum[:4])
}

// cleanMethod normalises a recorded method for grouping
// and display: fullwidth folds, a secret-shaped or
// oversized method redacts whole (sanitising alone left
// most of a glued credential readable), digits stay so
// GET2 is not GET, and a method with no letter at all
// ("123", "!!!") mints no entry.
func cleanMethod(raw string) string {
	folded := strings.TrimSpace(foldLookalikes(raw))
	if containsSecretShape(folded) {
		return "{redacted}"
	}
	method := strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return -1
	}, strings.ToUpper(folded))
	if !strings.ContainsAny(method, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		return ""
	}
	if len(method) > 32 {
		return "{redacted}"
	}
	return method
}

// cleanIdentity normalises an identity label for
// grouping and display (wave 41): lookalike spellings
// fold to one identity, and a secret-shaped or oversized
// label redacts to a hashed placeholder instead of
// printing (2026-12-19).
func cleanIdentity(label string) string {
	// Commas/semicolons would let one label forge a
	// multi-identity list in Detail (2026-12-26).
	label = strings.NewReplacer(",", " ", ";", " ").Replace(label)
	cleaned := strings.Join(strings.Fields(stripControl(foldLookalikes(label))), " ")
	if cleaned == "" {
		return ""
	}
	if containsSecretShape(cleaned) || len([]rune(cleaned)) > 128 {
		return redactedLabel(cleaned)
	}
	return cleaned
}

// groupedNumericSegment spots grouped/float snowflake
// spellings (1234_5678_…, 1,234,…, …789.0) that printed
// verbatim in the endpoint (lane M wave2).
func groupedNumericSegment(seg string) bool {
	digits := 0
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r == '_' || r == ',' || r == '.':
		default:
			return false
		}
	}
	return digits >= 7 && strings.ContainsAny(seg, "_,.")
}

func shortIDSegment(seg string) bool {
	// Canonical mount points are not IDs (review
	// 2026-12-28): oauth2/auth0 folded to {id} pooled
	// unrelated flows into one endpoint verdict.
	switch seg {
	case "oauth2", "auth0", "oauth", "openid", "oidc", "saml2", "oauth2-0":
		return false
	}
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
// redirectCategoriesAll unions the host category over
// every decode layer (lane M): a decoy-loopback spelling
// (evil.example%2f@127.0.0.1) reads loopback on the first
// pass and external after one more decode; stopping at
// the first non-empty category hid the external host.
func redirectCategoriesAll(value string) []string {
	seen := map[string]bool{}
	var out []string
	current := value
	for i := 0; i < 4; i++ {
		if category := redirectCategoryOnce(current); category != "" && !seen[category] {
			seen[category] = true
			out = append(out, category)
		}
		if !strings.Contains(current, "%") {
			break
		}
		decoded, err := url.PathUnescape(current)
		if err != nil || decoded == current {
			break
		}
		current = decoded
	}
	return out
}

func redirectCategory(value string) string {
	category := redirectCategoryOnce(value)
	// Percent-encoded host spellings (http://%31%32%37…)
	// and double-encoded authorities (%252f%252f127…)
	// yield no host on the first pass; a server decoding
	// again lands on the decoded host (wave 41). Only an
	// empty first verdict is retried, so a value that
	// already named a host keeps its meaning.
	for i := 0; i < 3 && category == "" && strings.Contains(value, "%"); i++ {
		decoded, err := url.PathUnescape(value)
		if err != nil || decoded == value {
			break
		}
		value = decoded
		category = redirectCategoryOnce(value)
	}
	return category
}

func redirectCategoryOnce(value string) string {
	trimmed := wsStripReplacer.Replace(value)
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
		// A custom-scheme app redirect
		// (com.example.app://oauth/cb) records presence
		// only: its authority is an app route, not a web
		// host (wave 41).
		if scheme := strings.ToLower(parsed.Scheme); scheme != "" &&
			scheme != "http" && scheme != "https" {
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
	// The authority ends at the first path separator,
	// backslash included: in https://evil.example\@127.0.0.1
	// a browser navigates to evil.example and the @-tail
	// is path, not userinfo (2026-12-19).
	if cut := strings.IndexAny(authority, "/\\?#"); cut >= 0 {
		authority = authority[:cut]
	}
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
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
	host = foldUnicodeDots(foldLookalikes(host))
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return ""
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return RedirectLoopback
	}
	ip := net.ParseIP(host)
	if ip == nil {
		// inet_aton spellings (0300.0250.0.1, 192.168.1,
		// 0xC0.0xA8.0.1, integer forms) name the same
		// address as the dotted quad (wave 41).
		if aton, ok := parseAtonIP(host); ok {
			ip = aton
		}
	}
	if ip != nil {
		switch {
		case ip.IsLoopback():
			return RedirectLoopback
		case ip.IsPrivate(), ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast(),
			ip.IsUnspecified(), ip.IsMulticast():
			return RedirectPrivate
		default:
			if ip4 := ip.To4(); ip4 != nil &&
				(ip4[0] == 0 || (ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127) ||
					// Benchmarking, IETF special-purpose,
					// reserved and broadcast ranges are not
					// a public host a code could be
					// delivered to (2026-12-23).
					(ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19)) ||
					(ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 0) ||
					ip4[0] >= 240) {
				return RedirectPrivate
			}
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

// parseAtonIP decodes inet_aton-style IPv4 spellings the
// standard parser rejects: 1-4 dot-separated parts in
// decimal, octal (leading 0) or hex (0x), the last part
// filling the remaining bytes — 2130706433, 0x7f000001,
// 0177.0.0.1, 0300.0250.0.1 and 192.168.1 all name an
// address (wave 41). A single small integer is not an
// address spelling and is rejected.
func parseAtonIP(host string) (net.IP, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil, false
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		value, ok := parseAtonPart(part)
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

func parseAtonPart(part string) (uint64, bool) {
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

// smallCapLatin folds small-cap and modifier capital
// letters to the Latin letter they imitate (2026-12-26):
// a small-cap method/header/identity rendered as the
// plain spelling but evaded judgement or split twins.
var smallCapLatin = map[rune]rune{
	'\u1d00': 'a', '\u0299': 'b', '\u1d04': 'c', '\u1d05': 'd',
	'\u1d07': 'e', '\ua730': 'f', '\u0262': 'g', '\u029c': 'h',
	'\u026a': 'i', '\u1d0a': 'j', '\u1d0b': 'k', '\u029f': 'l',
	'\u1d0d': 'm', '\u0274': 'n', '\u1d0f': 'o', '\u1d18': 'p',
	'\u0280': 'r', '\ua731': 's', '\u1d1b': 't', '\u1d1c': 'u',
	'\u1d20': 'v', '\u1d21': 'w', '\u028f': 'y', '\u1d22': 'z',
	'\u1d2c': 'A', '\u1d2e': 'B', '\u1d30': 'D', '\u1d31': 'E',
	'\u1d33': 'G', '\u1d34': 'H', '\u1d35': 'I', '\u1d36': 'J',
	'\u1d37': 'K', '\u1d38': 'L', '\u1d39': 'M', '\u1d3a': 'N',
	'\u1d3c': 'O', '\u1d3e': 'P', '\u1d3f': 'R', '\u1d40': 'T',
	'\u1d41': 'U', '\u2c7d': 'V', '\u1d42': 'W',
}

// foldMathCircled folds mathematical alphanumeric and
// circled/parenthesised letters to the ASCII letter they
// imitate (2026-12-25, cookieprefix wave-41 parity): a
// math-bold identity twin fabricated a multi-identity
// verdict, a math-bold credential label printed readable,
// and a math-bold method/header evaded judgement.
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

// foldHost folds only the host spellings a browser's
// IDNA mapping folds (fullwidth ASCII, unicode dots,
// format bytes). A Cyrillic/Greek homograph host is a
// DIFFERENT origin and must never pool with the Latin
// host it imitates (2026-12-26). Punycode labels decode
// so xn-- and unicode spellings of one host group.
func foldHost(host string) string {
	host = strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3002 || r == 0xff61 || r == 0xff0e:
			return '.'
		case r == 0x200b || r == 0x200c || r == 0x200d ||
			r == 0x200e || r == 0x200f || r == 0x2060 ||
			r == 0xfeff || r == 0x00ad:
			return -1
		}
		return r
	}, host)
	if strings.Contains(host, "xn--") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(strings.ToLower(label), "xn--") {
				if decoded, ok := decodePunycodeLabel(strings.ToLower(label[4:])); ok {
					labels[i] = decoded
				}
			}
		}
		host = strings.Join(labels, ".")
	}
	return host
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492). Bounded and total: malformed input
// reports false and the label compares as spelled.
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
			t := tmin
			if k > bias {
				t = k - bias
				if t > tmax {
					t = tmax
				}
			}
			if digit < t {
				break
			}
			w *= base - t
			if w > 1<<20 {
				return "", false
			}
		}
		outLen := len(output) + 1
		d := i - oldi
		if oldi == 0 {
			d /= 700
		} else {
			d /= 2
		}
		d += d / outLen
		k := 0
		for d > (base-tmin)*tmax/2 {
			d /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*d/(d+38)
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

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("。", ".", "．", ".", "｡", ".")
