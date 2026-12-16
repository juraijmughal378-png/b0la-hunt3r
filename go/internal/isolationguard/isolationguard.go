// Package isolationguard inventories cross-origin
// isolation policy shapes in recorded response headers:
// COOP (Cross-Origin-Opener-Policy), COEP
// (Cross-Origin-Embedder-Policy), CORP
// (Cross-Origin-Resource-Policy) and Permissions-Policy.
//
// Why it matters: without COOP, a page that opens or is
// opened by a cross-origin window keeps a window.opener
// handle an attacker page can navigate (tabnabbing) or
// probe. COEP without COOP never reaches cross-origin
// isolation, so the embedder restrictions buy nothing.
// CORP: cross-origin on an authenticated response lets
// any site embed the resource. A Permissions-Policy
// granting camera/microphone/geolocation/payment/usb/
// serial/bluetooth to * hands powerful device APIs to
// every embedded origin. The legacy Feature-Policy
// header is ignored by modern browsers, so a policy
// expressed only there protects nothing today.
//
// Only 2xx responses with captured response headers are
// judged; nil capture is unjudgeable and produces
// nothing. Values are judged only when a value was
// recorded (allowlisted capture or HAR import): a
// present header with no recorded value counts as
// present, never as a guessed value.
//
// Verdicts:
//   - isolationguard_coop_unsafe_none (loud): COOP is
//     explicitly unsafe-none.
//   - isolationguard_coop_missing (loud): https HTML
//     response with no COOP at all.
//   - isolationguard_coep_without_coop (loud): an
//     embedding-restricting COEP (require-corp or
//     credentialless; unsafe-none is no policy) while
//     COOP is absent or unsafe-none — isolation never
//     achieved.
//   - isolationguard_corp_cross_origin_authenticated
//     (loud): CORP cross-origin on a response to a
//     request carrying Authorization or Cookie.
//   - isolationguard_permissions_wildcard (loud):
//     Permissions-Policy grants a sensitive feature to
//   - (every origin).
//   - isolationguard_feature_policy_legacy (quiet):
//     Feature-Policy present, Permissions-Policy absent
//     — policy expressed only in the ignored header.
//   - isolationguard_isolated (quiet): COOP same-origin
//     or same-origin-allow-popups — the good shape.
//
// Verdicts can co-fire on one response (unsafe-none
// COOP plus COEP is two true statements). Signals, not
// findings: opener isolation breaks some OAuth popup
// flows deliberately, and public resources are meant to
// be embeddable.
package isolationguard

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictCOOPUnsafeNone      = "isolationguard_coop_unsafe_none"
	VerdictCOOPMissing         = "isolationguard_coop_missing"
	VerdictCOEPWithoutCOOP     = "isolationguard_coep_without_coop"
	VerdictCORPCrossOriginAuth = "isolationguard_corp_cross_origin_authenticated"
	VerdictPermissionsWildcard = "isolationguard_permissions_wildcard"
	VerdictFeaturePolicyLegacy = "isolationguard_feature_policy_legacy"
	VerdictIsolated            = "isolationguard_isolated"
)

// maxBodyScan bounds the HTML sniffed per response.
const maxBodyScan = 256 * 1024

// sensitiveFeatures are the Permissions-Policy features
// whose wildcard grant is loud.
var sensitiveFeatures = map[string]bool{
	"camera": true, "microphone": true, "geolocation": true,
	"payment": true, "usb": true, "serial": true,
	"bluetooth": true,
}

// Entry is one aggregated isolationguard signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	// Features holds wildcard-granted sensitive feature
	// names (names only, never origins or values).
	Features []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	switch e.Verdict {
	case VerdictCOOPUnsafeNone:
		return fmt.Sprintf("%s %s sends Cross-Origin-Opener-Policy: unsafe-none — cross-origin openers keep a window handle on this page (tabnabbing/probing shape); %d hit(s), identities %s, statuses %v — signal only: some popup flows need it; fix if not: COOP same-origin (or same-origin-allow-popups)",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictCOOPMissing:
		return fmt.Sprintf("%s %s is an https HTML page with no Cross-Origin-Opener-Policy — opener isolation left to browser defaults; %d hit(s), identities %s, statuses %v — signal only: confirm popup/OAuth flows tolerate it; fix: add COOP same-origin or same-origin-allow-popups",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictCOEPWithoutCOOP:
		return fmt.Sprintf("%s %s sends Cross-Origin-Embedder-Policy without an isolating COOP — cross-origin isolation is never achieved, so the embedder restrictions buy nothing; %d hit(s), identities %s, statuses %v — signal only: confirm isolation was the intent; fix: pair COEP with COOP same-origin",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictCORPCrossOriginAuth:
		return fmt.Sprintf("%s %s sends Cross-Origin-Resource-Policy: cross-origin on an authenticated response — any site may embed this resource; %d hit(s), identities %s, statuses %v — signal only: confirm the resource is public despite the credentials; fix if not: CORP same-origin or same-site",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictPermissionsWildcard:
		return fmt.Sprintf("%s %s grants sensitive Permissions-Policy features to every origin (%s: *) — embedded cross-origin content inherits device/payment access; %d hit(s), identities %s, statuses %v — signal only: confirm a widget truly needs the grant; fix if not: scope the allowlist to self or named origins",
			e.Method, e.Template, strings.Join(e.Features, ", "), e.Hits, ids, e.Statuses)
	case VerdictFeaturePolicyLegacy:
		return fmt.Sprintf("%s %s expresses its feature policy only in the legacy Feature-Policy header, which modern browsers ignore; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s sends an isolating Cross-Origin-Opener-Policy — the good shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories isolation policy shapes in served
// (2xx) responses with captured headers, loud first,
// then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		features   map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, feature string) {
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				features:   map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[ex.IdentityLabel] = true
		g.statuses[ex.Status] = true
		if feature != "" {
			g.features[feature] = true
		}
	}

	for _, ex := range exchanges {
		if ex.ResponseHeaders == nil || ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		template := templateOf(ex.URL)
		resp := ex.ResponseHeaders

		coopPresent := models.HasHeader(resp, "cross-origin-opener-policy")
		coopValue, coopKnown := firstToken(resp, "cross-origin-opener-policy")
		coopUnsafe := coopKnown && coopValue == "unsafe-none"
		coopIsolating := coopKnown &&
			(coopValue == "same-origin" || coopValue == "same-origin-allow-popups")

		switch {
		case coopUnsafe:
			add(ex, template, VerdictCOOPUnsafeNone, true, "")
		case coopIsolating:
			add(ex, template, VerdictIsolated, false, "")
		case !coopPresent && isHTTPSHTML(ex):
			add(ex, template, VerdictCOOPMissing, true, "")
		}

		if coepIsEmbedderPolicy(resp) && (!coopPresent || coopUnsafe) {
			add(ex, template, VerdictCOEPWithoutCOOP, true, "")
		}

		if corp, ok := firstToken(resp, "cross-origin-resource-policy"); ok &&
			corp == "cross-origin" && ex.RequestHeaders != nil &&
			(models.HasHeader(ex.RequestHeaders, "authorization") ||
				models.HasHeader(ex.RequestHeaders, "cookie")) {
			add(ex, template, VerdictCORPCrossOriginAuth, true, "")
		}

		for _, pp := range models.HeaderValues(resp, "permissions-policy") {
			for _, feature := range wildcardFeatures(pp) {
				add(ex, template, VerdictPermissionsWildcard, true, feature)
			}
		}

		if models.HasHeader(resp, "feature-policy") &&
			!models.HasHeader(resp, "permissions-policy") {
			add(ex, template, VerdictFeaturePolicyLegacy, false, "")
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Features = sortedKeys(g.features)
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

// firstToken returns the lower-cased first token of a
// recorded header value (up to ';' or ','), and whether
// a value was recorded at all.
func firstToken(headers []models.HeaderRecord, name string) (string, bool) {
	v, ok := models.HeaderValue(headers, name)
	if !ok {
		return "", false
	}
	if i := strings.IndexAny(v, ";,"); i >= 0 {
		v = v[:i]
	}
	return strings.ToLower(strings.Trim(v, " \t")), true
}

// coepIsEmbedderPolicy reports whether a COEP header
// actually restricts embedding: require-corp or
// credentialless. unsafe-none is the explicit no-policy
// value and an unrecognised value is ignored by browsers,
// so neither is a failed isolation attempt. A present
// header with no recorded value is judged on presence —
// never guessed, never dropped.
func coepIsEmbedderPolicy(headers []models.HeaderRecord) bool {
	if !models.HasHeader(headers, "cross-origin-embedder-policy") {
		return false
	}
	value, known := firstToken(headers, "cross-origin-embedder-policy")
	if !known {
		return true
	}
	return value == "require-corp" || value == "credentialless"
}

// isHTTPSHTML reports whether the exchange is an https
// HTML document: the content-type essence is text/html
// (or application/xhtml+xml) when a value was recorded —
// a parameter merely mentioning text/html, or text/htmlx,
// is not a page — else an anchored <html> document start
// in the bounded body scan.
func isHTTPSHTML(ex models.Exchange) bool {
	u, err := url.Parse(ex.URL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	if ct, ok := models.HeaderValue(ex.ResponseHeaders, "content-type"); ok {
		essence, _, _ := strings.Cut(ct, ";")
		essence = strings.ToLower(strings.Trim(essence, " \t"))
		return essence == "text/html" || essence == "application/xhtml+xml"
	}
	body := ex.ResponseBody
	if len(body) > maxBodyScan {
		body = body[:maxBodyScan]
	}
	return sniffsHTMLDocument(body)
}

// sniffsHTMLDocument reports whether body opens as an HTML
// document: optional BOM, ASCII whitespace, comments,
// doctype and processing instructions, then an <html> tag
// with a real tag boundary. "<html" buried in a JSON
// string or an <htmlx> element is not a document.
func sniffsHTMLDocument(body string) bool {
	s := strings.TrimPrefix(body, "\ufeff")
	for {
		s = strings.TrimLeft(s, " \t\n\f\r")
		lower := strings.ToLower(s)
		switch {
		case strings.HasPrefix(lower, "<!--"):
			end := strings.Index(s[4:], "-->")
			if end < 0 {
				return false
			}
			s = s[4+end+3:]
		case strings.HasPrefix(lower, "<!doctype"), strings.HasPrefix(lower, "<?"):
			end := strings.IndexByte(s, '>')
			if end < 0 {
				return false
			}
			s = s[end+1:]
		default:
			if !strings.HasPrefix(lower, "<html") || len(s) == 5 {
				return false
			}
			switch s[5] {
			case ' ', '\t', '\n', '\f', '\r', '>', '/':
				return true
			}
			return false
		}
	}
}

// wildcardFeatures returns the sensitive features a
// Permissions-Policy value grants to * (bare *, (*), or
// a parenthesised list containing *).
func wildcardFeatures(value string) []string {
	found := map[string]bool{}
	for _, directive := range splitDirectives(value) {
		name, allow, ok := strings.Cut(directive, "=")
		if !ok {
			continue
		}
		name = strings.ToLower(strings.Trim(name, " \t"))
		if !sensitiveFeatures[name] {
			continue
		}
		allow = strings.Trim(allow, " \t")
		if len(allow) >= 2 && allow[0] == '(' && allow[len(allow)-1] == ')' {
			allow = allow[1 : len(allow)-1]
		}
		// Structured-field whitespace is space/tab only:
		// an NBSP-joined token is one invalid token, not
		// a wildcard grant.
		for _, tok := range strings.FieldsFunc(allow, func(r rune) bool {
			return r == ' ' || r == '\t'
		}) {
			if tok == "*" {
				found[name] = true
			}
		}
	}
	return sortedKeys(found)
}

// splitDirectives splits on commas outside parentheses
// and quoted strings, since allowlists may contain
// parenthesised origin lists (and quoted origins may
// themselves contain commas and parentheses) but
// directives are comma-separated.
func splitDirectives(value string) []string {
	parts := []string{}
	depth := 0
	start := 0
	inQuote := false
	for i := 0; i < len(value); i++ {
		c := value[i]
		if inQuote {
			switch c {
			case '\\':
				i++
			case '"':
				inQuote = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, value[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, value[start:])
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
