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
//   - isolationguard_isolated (quiet): COOP same-origin,
//     same-origin-allow-popups or noopener-allow-popups
//     — the opener is severed, the good shape.
//
// Verdicts can co-fire on one response (unsafe-none
// COOP plus COEP is two true statements). Signals, not
// findings: opener isolation breaks some OAuth popup
// flows deliberately, and public resources are meant to
// be embeddable.
package isolationguard

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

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
// whose wildcard grant is loud: device capture/access,
// credential and payment surfaces. Cosmetic features
// (fullscreen, autoplay) stay quiet.
var sensitiveFeatures = map[string]bool{
	"camera": true, "microphone": true, "geolocation": true,
	"payment": true, "usb": true, "serial": true,
	"bluetooth": true, "display-capture": true,
	"clipboard-read": true, "hid": true, "midi": true,
	"screen-wake-lock":          true,
	"publickey-credentials-get": true,
	"otp-credentials":           true,
	"xr-spatial-tracking":       true, "local-fonts": true,
	"window-management": true, "idle-detection": true,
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
// Hand-built entries get the same scrubbing Analyze
// applies, so a secret-shaped method, template segment,
// identity or feature name never prints verbatim.
func (e Entry) Detail() string {
	e.Method = normalizeMethod(e.Method)
	e.Template = scrubTemplate(e.Template)
	seen := map[string]bool{}
	ids := []string{}
	for _, id := range e.Identities {
		if label := normalizeLabel(id); label != "" && !seen[label] {
			seen[label] = true
			ids = append(ids, label)
		}
	}
	features := []string{}
	for _, f := range e.Features {
		if sensitiveFeatures[f] {
			features = append(features, f)
		}
	}
	e.Features = features
	idsJoined := strings.Join(ids, ", ")
	switch e.Verdict {
	case VerdictCOOPUnsafeNone:
		return fmt.Sprintf("%s %s sends Cross-Origin-Opener-Policy: unsafe-none — cross-origin openers keep a window handle on this page (tabnabbing/probing shape); %d hit(s), identities %s, statuses %v — signal only: some popup flows need it; fix if not: COOP same-origin (or same-origin-allow-popups)",
			e.Method, e.Template, e.Hits, idsJoined, e.Statuses)
	case VerdictCOOPMissing:
		return fmt.Sprintf("%s %s is an https HTML page with no Cross-Origin-Opener-Policy — opener isolation left to browser defaults; %d hit(s), identities %s, statuses %v — signal only: confirm popup/OAuth flows tolerate it; fix: add COOP same-origin or same-origin-allow-popups",
			e.Method, e.Template, e.Hits, idsJoined, e.Statuses)
	case VerdictCOEPWithoutCOOP:
		return fmt.Sprintf("%s %s sends Cross-Origin-Embedder-Policy without an isolating COOP — cross-origin isolation is never achieved, so the embedder restrictions buy nothing; %d hit(s), identities %s, statuses %v — signal only: confirm isolation was the intent; fix: pair COEP with COOP same-origin",
			e.Method, e.Template, e.Hits, idsJoined, e.Statuses)
	case VerdictCORPCrossOriginAuth:
		return fmt.Sprintf("%s %s sends Cross-Origin-Resource-Policy: cross-origin on an authenticated response — any site may embed this resource; %d hit(s), identities %s, statuses %v — signal only: confirm the resource is public despite the credentials; fix if not: CORP same-origin or same-site",
			e.Method, e.Template, e.Hits, idsJoined, e.Statuses)
	case VerdictPermissionsWildcard:
		return fmt.Sprintf("%s %s grants sensitive Permissions-Policy features to every origin (%s: *) — embedded cross-origin content inherits device/payment access; %d hit(s), identities %s, statuses %v — signal only: confirm a widget truly needs the grant; fix if not: scope the allowlist to self or named origins",
			e.Method, e.Template, strings.Join(e.Features, ", "), e.Hits, idsJoined, e.Statuses)
	case VerdictFeaturePolicyLegacy:
		return fmt.Sprintf("%s %s expresses its feature policy only in the legacy Feature-Policy header, which modern browsers ignore; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, idsJoined, e.Statuses)
	default:
		return fmt.Sprintf("%s %s sends an isolating Cross-Origin-Opener-Policy — the good shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, idsJoined, e.Statuses)
	}
}

// Analyze inventories isolation policy shapes in served
// (2xx) responses with captured headers, loud first,
// then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
		identities map[string]bool
		statuses   map[int]bool
		features   map[string]bool
	}
	groups := map[string]*agg{}
	// Grouping is origin-scoped: the same path on two
	// hosts is different evidence and must not merge.
	// The displayed template stays path-only; origin is
	// a grouping/sort key only.
	add := func(ex models.Exchange, origin, template, verdict string, loud bool, feature string) {
		method := normalizeMethod(ex.Method)
		key := strings.Join([]string{origin, method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				origin:     origin,
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				features:   map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if label := normalizeLabel(ex.IdentityLabel); label != "" {
			g.identities[label] = true
		}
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
		origin, originOK := canonicalOrigin(ex.URL)
		if !originOK {
			// Malformed authority (e.g. out-of-range
			// port): its own bucket, never merged with
			// the well-formed origin or other garbage.
			sum := sha256.Sum256([]byte(ex.URL))
			origin = "\x00malformed~" + hex.EncodeToString(sum[:4])
		}
		resp := ex.ResponseHeaders

		coopPresent := models.HasHeader(resp, "cross-origin-opener-policy")
		coopValue, coopKnown := firstToken(resp, "cross-origin-opener-policy")
		coopUnsafe := coopKnown && coopValue == "unsafe-none"
		coopIsolating := coopKnown &&
			(coopValue == "same-origin" || coopValue == "same-origin-allow-popups" ||
				coopValue == "noopener-allow-popups")

		switch {
		case coopUnsafe:
			add(ex, origin, template, VerdictCOOPUnsafeNone, true, "")
		case coopIsolating:
			add(ex, origin, template, VerdictIsolated, false, "")
		case !coopPresent && isHTTPSHTML(ex):
			add(ex, origin, template, VerdictCOOPMissing, true, "")
		}

		if coepIsEmbedderPolicy(resp) && (!coopPresent || coopUnsafe) {
			add(ex, origin, template, VerdictCOEPWithoutCOOP, true, "")
		}

		if corp, ok := firstToken(resp, "cross-origin-resource-policy"); ok &&
			corp == "cross-origin" && ex.RequestHeaders != nil &&
			(models.HasHeader(ex.RequestHeaders, "authorization") ||
				models.HasHeader(ex.RequestHeaders, "cookie")) {
			add(ex, origin, template, VerdictCORPCrossOriginAuth, true, "")
		}

		for _, pp := range models.HeaderValues(resp, "permissions-policy") {
			for _, feature := range wildcardFeatures(pp) {
				add(ex, origin, template, VerdictPermissionsWildcard, true, feature)
			}
		}

		if models.HasHeader(resp, "feature-policy") &&
			!models.HasHeader(resp, "permissions-policy") {
			add(ex, origin, template, VerdictFeaturePolicyLegacy, false, "")
		}
	}

	aggs := make([]*agg, 0, len(groups))
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Features = sortedKeys(g.features)
		aggs = append(aggs, g)
	}
	sort.Slice(aggs, func(i, j int) bool {
		a, b := aggs[i].entry, aggs[j].entry
		if a.Loud != b.Loud {
			return a.Loud
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.Template != b.Template {
			return a.Template < b.Template
		}
		if a.Verdict != b.Verdict {
			return a.Verdict < b.Verdict
		}
		return aggs[i].origin < aggs[j].origin
	})
	out := make([]Entry, 0, len(aggs))
	for _, g := range aggs {
		out = append(out, g.entry)
	}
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
	u, err := url.Parse(normaliseURL(ex.URL))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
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
			// <html> may be omitted in HTML5; a document
			// opening at <head> or <body> is still a page.
			for _, tag := range []string{"<html", "<head", "<body"} {
				if strings.HasPrefix(lower, tag) && len(s) > len(tag) {
					switch s[len(tag)] {
					case ' ', '\t', '\n', '\f', '\r', '>', '/':
						return true
					}
				}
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
		allow = strings.Trim(stripDirectiveParams(allow), " \t")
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
// page groups together; matrix parameters are dropped,
// lookalike spellings fold to the plain route, secret-
// shaped or oversized segments redact, and the rendered
// template is bounded.
func templateOf(raw string) string {
	u, err := url.Parse(normaliseURL(raw))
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
	template := "/" + strings.Join(parts, "/")
	if runes := []rune(template); len(runes) > 512 {
		sum := sha256.Sum256([]byte(template))
		template = string(runes[:512]) + "~" + hex.EncodeToString(sum[:4])
	}
	return template
}

// displaySegment renders one template segment: lookalikes
// fold, controls strip, credential pairs and secret
// shapes redact, IDs fold to {id} keeping a structural
// suffix, oversized segments fold.
func displaySegment(segment string) string {
	seg := stripControls(foldLookalikes(segment))
	if containsSecretShape(seg) || credentialPairSegment(seg) {
		return "{redacted}"
	}
	if _, suffix, ok := canonicalObjectID(seg); ok {
		return "{id}" + suffix
	}
	if len([]rune(seg)) > 128 {
		return "{redacted}"
	}
	return models.FoldPathSegment(seg)
}

// scrubTemplate applies displaySegment to a hand-built
// template so Detail() cannot leak through it.
func scrubTemplate(template string) string {
	parts := []string{}
	for _, seg := range strings.Split(template, "/") {
		if seg == "" {
			continue
		}
		parts = append(parts, displaySegment(seg))
	}
	if len(parts) == 0 {
		return template
	}
	return "/" + strings.Join(parts, "/")
}

// credentialPairSegment reports a "name:value" segment
// whose name is a credential word (user:<value> and kin);
// plain word pairs (en:us) stay structure.
func credentialPairSegment(seg string) bool {
	name, _, ok := strings.Cut(seg, ":")
	if !ok {
		return false
	}
	switch strings.ToLower(name) {
	case "user", "username", "password", "passwd", "root",
		"token", "secret", "auth", "session", "api-key", "apikey":
		return true
	}
	return false
}

var (
	prefixedIDRe = regexp.MustCompile(`^[A-Za-z]{2,}(?:[-_]\d+)+$`)
	hexIDRe      = regexp.MustCompile(`^0[xX][0-9a-fA-F]+$`)
	signedIDRe   = regexp.MustCompile(`^[+-]\d+$`)
)

// canonicalObjectID recognises one path segment as an
// object ID and returns any structural suffix (":cancel"
// custom method, ".json" extension). Prefixed sequential
// IDs (usr_41, doc-9, inv-2026-001), signed, hex and
// braced/URN UUID spellings name objects too; pagination
// prefixes do not.
func canonicalObjectID(segment string) (id, suffix string, ok bool) {
	seg := segment
	for len(seg) >= 2 {
		if (seg[0] == '(' && seg[len(seg)-1] == ')') ||
			(seg[0] == '[' && seg[len(seg)-1] == ']') {
			seg = seg[1 : len(seg)-1]
			continue
		}
		break
	}
	if strings.HasPrefix(strings.ToLower(seg), "urn:uuid:") {
		seg = seg[len("urn:uuid:"):]
	}
	if len(seg) >= 2 && seg[0] == '{' && seg[len(seg)-1] == '}' &&
		isIDShaped(seg[1:len(seg)-1]) {
		seg = seg[1 : len(seg)-1]
	}
	for _, sep := range []string{":", "."} {
		if i := strings.LastIndex(seg, sep); i > 0 {
			head, tail := seg[:i], seg[i+1:]
			if tail != "" && strings.IndexFunc(tail, func(r rune) bool {
				return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
			}) < 0 {
				if id, _, headOK := canonicalObjectID(head); headOK {
					return id, sep + tail, true
				}
			}
		}
	}
	switch {
	case isIDShaped(seg), signedIDRe.MatchString(seg),
		hexIDRe.MatchString(seg):
		return seg, "", true
	case prefixedIDRe.MatchString(seg):
		prefix := seg[:strings.IndexFunc(seg, func(r rune) bool {
			return r == '-' || r == '_'
		})]
		if strings.EqualFold(prefix, "page") ||
			strings.EqualFold(prefix, "pagination") {
			return "", "", false
		}
		return seg, "", true
	}
	return "", "", false
}

// normaliseURL applies the browser URL cleanups a
// recording may need: tab/CR/LF removal and backslash
// as slash for http/https.
func normaliseURL(raw string) string {
	raw = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(raw)
	if lower := strings.ToLower(raw); strings.HasPrefix(lower, "http:") ||
		strings.HasPrefix(lower, "https:") {
		raw = strings.ReplaceAll(raw, "\\", "/")
	}
	return raw
}

// canonicalOrigin folds origin spellings a browser treats
// as one host: case, trailing dots, fullwidth forms,
// loopback/IP spellings and numeric/default ports. An
// out-of-range port is a malformed recording (ok=false);
// a hostless URL has the empty origin.
func canonicalOrigin(rawURL string) (string, bool) {
	parsed, err := url.Parse(normaliseURL(rawURL))
	if err != nil {
		return "", false
	}
	host := foldLookalikes(parsed.Hostname())
	if host == "" {
		return "", true
	}
	host = strings.TrimRight(strings.ToLower(host), ".")
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else if v4 := ip.To4(); v4 != nil {
			host = v4.String()
		} else {
			host = ip.String()
		}
	}
	scheme := strings.ToLower(foldLookalikes(parsed.Scheme))
	origin := scheme + "://" + host
	if port := parsed.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n > 65535 {
			return "", false
		}
		if !(scheme == "http" && n == 80 || scheme == "https" && n == 443) {
			origin += ":" + strconv.Itoa(n)
		}
	}
	return origin, true
}

// stripDirectiveParams drops structured-field dictionary
// parameters (";report-to=...") from an allowlist: a ';'
// at paren depth zero outside quotes starts parameters,
// while one inside a quoted origin is data.
func stripDirectiveParams(allow string) string {
	depth := 0
	inQuote := false
	for i := 0; i < len(allow); i++ {
		c := allow[i]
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
		case ';':
			if depth == 0 {
				return allow[:i]
			}
		}
	}
	return allow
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
}

// foldLookalikes folds fullwidth ASCII and homoglyph
// letters to plain ASCII and drops format/bidi
// characters, so lookalike spellings aggregate with the
// plain spelling and never ride into output.
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '！' && r <= '～':
			return r - '！' + '!'
		case r == '　':
			return ' '
		case unicode.Is(unicode.Cf, r):
			return -1
		case r >= 0xfe00 && r <= 0xfe0f:
			return -1
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		return r
	}, s)
}

// containsSecretShape reports whether a label/segment
// carries credential material: a known provider prefix
// anywhere, an AWS/Google key-ID shape, a token-shaped
// field, or a credential name=value/name: pair. Such
// values are never recorded verbatim.
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-live-", "sk-proj-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
		"github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-",
		"xoxs-", "dop_v1_", "npm_", "pypi-", "shpat_", "shpss_",
		"gocspx-", "-----begin",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == '/' || r == ':' || r == '\\' || r == '|' || r == ',' ||
			r == ';' || r == '{' || r == '}' || r == '=' || unicode.IsSpace(r)
	}) {
		if (strings.HasPrefix(field, "AKIA") || strings.HasPrefix(field, "ASIA") ||
			strings.HasPrefix(field, "AIza")) && len(field) >= 16 {
			return true
		}
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	for _, name := range []string{
		"password", "passwd", "secret", "token", "api-key", "apikey",
		"session", "auth",
	} {
		if strings.Contains(lower, name+"=") || strings.Contains(lower, name+":") {
			return true
		}
	}
	return false
}

// normalizeLabel folds an identity label to its display
// form: lookalikes fold, case folds, only the first field
// is kept, and secret-shaped, email-shaped or oversized
// labels render as {redacted}~hash (distinct labels stay
// distinct records, values never print). An empty or
// invisible-only label normalises to "" and mints no
// identity.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 ||
			r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, foldLookalikes(label))
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	label = strings.ToLower(fields[0])
	if containsSecretShape(label) || strings.Contains(label, "@") {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	if runes := []rune(label); len(runes) > 128 {
		sum := sha256.Sum256([]byte(label))
		return string(runes[:128]) + "~" + hex.EncodeToString(sum[:4])
	}
	return label
}

// normalizeMethod renders a recorded method: lookalikes
// fold and case upper-cases, but a secret-shaped,
// oversized, internally-whitespace-forged or
// non-method-shaped value renders {redacted} — a
// credential recorded as the method never prints.
func normalizeMethod(method string) string {
	method = foldLookalikes(strings.TrimSpace(method))
	if method == "" {
		return ""
	}
	if containsSecretShape(method) || len([]rune(method)) > 16 ||
		strings.IndexFunc(method, func(r rune) bool {
			return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' ||
				r >= '0' && r <= '9' || r == '-')
		}) >= 0 {
		return "{redacted}"
	}
	return strings.ToUpper(method)
}

func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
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
