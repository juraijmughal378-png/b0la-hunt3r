// Package captchaguard inventories anti-automation
// (captcha) markers on sensitive flows in recorded
// traffic: login, signup, recovery, checkout, payment
// and verification surfaces, and whether a captcha
// challenge stands in front of them.
//
// Why it matters: a credential-stuffing or card-testing
// run needs thousands of cheap attempts. A sensitive
// form served with no captcha marker (reCAPTCHA,
// hCaptcha, Turnstile) and no other visible friction is
// the shape those runs look for. A captcha token
// accepted more than once is worse: tokens are meant to
// be single-use, so the same token value submitted in
// two recorded requests means replay is not being
// checked server-side — one solved challenge can be
// recycled for the whole run.
//
// Sensitive means: a URL path segment (or form action
// path segment) matching login/signin/signup/register/
// recovery/reset-password/forgot/checkout/payment/otp/
// verify (extension, matrix-parameter, camelCase and
// sign-in spellings included), or an HTML form carrying
// a password field. A captcha marker is a real widget
// shape — widget class, provider script/iframe, render
// call or token field — never the word in prose, a
// comment or an unrelated attribute.
// Page verdicts come from served (2xx) responses; the
// replay verdict comes from request bodies. Token
// values are compared internally only and are NEVER
// printed — field names and counts only.
//
// Verdicts:
//   - captchaguard_sensitive_no_captcha (loud):
//     sensitive page/form served with no captcha marker
//     in the response or request body.
//   - captchaguard_sensitive_with_captcha (quiet):
//     sensitive page/form with a captcha marker — the
//     expected shape.
//   - captchaguard_captcha_token_replayed_shape (loud):
//     the same captcha token field value submitted in
//     2+ recorded requests.
//
// Signals, not findings: rate limiting, MFA, device
// fingerprinting or a WAF may be the real control and
// leave no marker in the recording; absence of a
// captcha is a question, not a verdict on the defence.
package captchaguard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

const (
	VerdictSensitiveNoCaptcha   = "captchaguard_sensitive_no_captcha"
	VerdictSensitiveWithCaptcha = "captchaguard_sensitive_with_captcha"
	VerdictTokenReplayedShape   = "captchaguard_captcha_token_replayed_shape"
)

// maxBodyScan bounds the bodies scanned per exchange.
const maxBodyScan = 256 * 1024

// minTokenLen ignores placeholder-shaped token values
// when judging replay; real captcha tokens are long.
const minTokenLen = 8

// widgetClasses are class/id tokens that mount a captcha
// widget.
var widgetClasses = map[string]bool{
	"g-recaptcha": true, "h-captcha": true,
	"cf-turnstile": true,
}

// tokenFields are the form fields carrying captcha
// tokens, checked for replay across requests.
var tokenFields = []string{
	"g-recaptcha-response", "h-captcha-response",
	"cf-turnstile-response",
}

var (
	renderCallRe = regexp.MustCompile(`\b(?:grecaptcha|hcaptcha|turnstile)\s*(?:(?:(?:\?\s*)?\.\s*enterprise|(?:\?\s*)?\[\s*'enterprise'\s*\])\s*)?(?:(?:\?\s*)?\.\s*(?:render|execute)|(?:\?\s*)?\[\s*'(?:render|execute)'\s*\])\s*\(`)
	jsonPairRe   = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"\s*:\s*"((?:[^"\\]|\\.)*)"`)
	jsonKeyRe    = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"\s*:`)
	multipartRe  = regexp.MustCompile(`(?i)name\s*=\s*["'](g-recaptcha-response|h-captcha-response|cf-turnstile-response)["'][^\r\n]*(?:\r\n|\n)(?:[^\r\n]+(?:\r\n|\n))*?(?:\r\n|\n)([^\r\n]*)`)
)

// Entry is one aggregated captchaguard signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	// Fields holds captcha token field names seen in a
	// replay shape (names only, never token values).
	Fields []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	// Scrub through the same display helpers Analyze
	// uses, so a hand-built entry cannot leak a secret
	// label, credential method or credential-pair
	// template segment (2026-12-19).
	ids := make([]string, 0, len(e.Identities))
	for _, id := range e.Identities {
		if label := normalizeLabel(id); label != "" {
			ids = append(ids, label)
		}
	}
	ids = dedupeReview(ids)
	method := normalizeMethod(e.Method)
	template := displayTemplate(e.Template)
	hits, statuses := clampHitsReview(e.Hits), cleanStatusesReview(e.Statuses)
	fields := make([]string, 0, len(e.Fields))
	for _, field := range e.Fields {
		if canonical := canonicalTokenField(field); canonical != "" {
			fields = append(fields, canonical)
		} else {
			fields = append(fields, "{redacted}")
		}
	}
	fields = dedupeReview(fields)
	switch e.Verdict {
	case VerdictSensitiveNoCaptcha:
		return fmt.Sprintf("%s %s is a sensitive flow served with no captcha marker — credential-stuffing / card-testing runs look for exactly this frictionless shape; %d hit(s), identities %s, statuses %v — signal only: rate limiting, MFA or a WAF may be the real control and leave no marker; fix if nothing else throttles it: add a captcha challenge (or equivalent friction) and server-side attempt limits",
			method, template, hits, strings.Join(ids, ", "), statuses)
	case VerdictTokenReplayedShape:
		return fmt.Sprintf("%s %s submitted the same captcha token value (%s) in %d recorded request(s) — tokens are single-use, so reuse means replay is not checked server-side and one solved challenge can be recycled; identities %s, statuses %v — signal only: confirm the provider verify call enforces single-use/expiry; fix: verify every token server-side and reject reuse (token value never recorded here)",
			method, template, strings.Join(fields, ", "), hits, strings.Join(ids, ", "), statuses)
	case VerdictSensitiveWithCaptcha:
		return fmt.Sprintf("%s %s is a sensitive flow with a captcha marker present — the expected shape; %d hit(s), identities %s, statuses %v",
			method, template, hits, strings.Join(ids, ", "), statuses)
	default:
		return fmt.Sprintf("%s %s carries an unjudged captcha signal; %d hit(s), identities %s, statuses %v",
			method, template, hits, strings.Join(ids, ", "), statuses)
	}
}

// Analyze inventories captcha markers on sensitive
// flows, loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
		identities map[string]bool
		statuses   map[int]bool
		fields     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, fields []string) {
		method := normalizeMethod(ex.Method)
		// Origin scopes grouping (never rendered): the
		// same sensitive path on two hosts is different
		// evidence and must not merge hits/identities
		// (wave15, smuggleguard precedent).
		origin := canonicalOrigin(ex.URL)
		key := strings.Join([]string{origin, method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				origin:     origin,
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				fields:     map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if label := normalizeLabel(ex.IdentityLabel); label != "" {
			g.identities[label] = true
		}
		g.statuses[ex.Status] = true
		for _, field := range fields {
			g.fields[field] = true
		}
	}

	// Replay pass: token value -> exchanges carrying it.
	// Values live only in this map, never in an Entry.
	// The same value under two fields in one request is
	// one submission, so uses dedupe per exchange.
	type tokenUse struct {
		ex     models.Exchange
		fields map[string]bool
	}
	byToken := map[string]map[int]*tokenUse{}
	for i, ex := range exchanges {
		fields := tokenFieldValues(ex.RequestBody, ex.URL)
		if len(fields) == 0 {
			continue
		}
		// Replay is judged within one origin: a token is
		// bound to the sitekey/hostname it was issued for,
		// so one submission on each of two origins is not
		// evidence either fails single-use (2026-12-30).
		origin := canonicalOrigin(ex.URL)
		for field, values := range fields {
			for _, value := range values {
				if utf8.RuneCountInString(value) < minTokenLen {
					continue
				}
				// Key by hash: the token value itself is
				// never retained beyond this comparison.
				sum := sha256.Sum256([]byte(value))
				value = origin + "\x00" + hex.EncodeToString(sum[:])
				uses := byToken[value]
				if uses == nil {
					uses = map[int]*tokenUse{}
					byToken[value] = uses
				}
				use := uses[i]
				if use == nil {
					use = &tokenUse{ex: ex, fields: map[string]bool{}}
					uses[i] = use
				}
				use.fields[field] = true
			}
		}
	}
	// One add per replaying request: Hits counts
	// recorded requests (as Detail renders it), even
	// when a request carries two replayed tokens.
	replayed := map[int]*tokenUse{}
	for _, uses := range byToken {
		if len(uses) < 2 {
			continue
		}
		for i, use := range uses {
			merged := replayed[i]
			if merged == nil {
				merged = &tokenUse{ex: use.ex, fields: map[string]bool{}}
				replayed[i] = merged
			}
			for field := range use.fields {
				merged.fields[field] = true
			}
		}
	}
	for _, use := range replayed {
		add(use.ex, templateOf(use.ex.URL),
			VerdictTokenReplayedShape, true, sortedKeys(use.fields))
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		respBody := bounded(ex.ResponseBody)
		if !isSensitive(ex.URL, respBody) {
			continue
		}
		template := templateOf(ex.URL)
		if hasResponseCaptchaMarker(respBody) || hasRequestCaptchaMarker(bounded(ex.RequestBody), ex.URL) {
			add(ex, template, VerdictSensitiveWithCaptcha, false, nil)
		} else {
			add(ex, template, VerdictSensitiveNoCaptcha, true, nil)
		}
	}

	type row struct {
		entry  Entry
		origin string
	}
	rows := []row{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Fields = sortedKeys(g.fields)
		rows = append(rows, row{g.entry, g.origin})
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i].entry, rows[j].entry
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
		return rows[i].origin < rows[j].origin
	})
	out := make([]Entry, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.entry)
	}
	return out
}

func bounded(body string) string {
	if len(body) > maxBodyScan {
		return body[:maxBodyScan]
	}
	return body
}

// htmlTag is one parsed start tag: lower-cased name and
// entity-decoded attributes (first duplicate wins, as in
// HTML parsing).
type htmlTag struct {
	name  string
	attrs map[string]string
}

// rawTextElements have inert content: markup quoted
// inside them is not served markup.
var rawTextElements = map[string]bool{
	"style": true, "textarea": true, "title": true,
	"xmp": true, "iframe": true, "noembed": true,
	"noframes": true, "noscript": true,
}

// asciiLower lower-cases ASCII only, preserving byte
// offsets: strings.ToLower rewrites some non-ASCII
// runes to a different byte length (Kelvin sign) and
// invalid UTF-8 to U+FFFD, shifting every index taken
// from the original body.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// scanTags parses start tags, skipping comments,
// template content and raw-text content (a tag quoted in
// a script string, template or noscript is not markup).
// Executable script contents are returned for render-call
// detection: a src script's inline body never runs, and
// a non-JS script type is data, not code.
func scanTags(body string) ([]htmlTag, []string) {
	var tags []htmlTag
	var scripts []string
	lower := asciiLower(body)
	templateDepth := 0
	formOpen := false
	for i := 0; i < len(body); {
		lt := strings.IndexByte(body[i:], '<')
		if lt < 0 {
			break
		}
		i += lt
		if strings.HasPrefix(body[i:], "<!--") {
			rest := body[i+4:]
			switch {
			case strings.HasPrefix(rest, ">"):
				i += 5 // abrupt closing <!-->
			case strings.HasPrefix(rest, "->"):
				i += 6 // abrupt closing <!--->
			default:
				end := strings.Index(rest, "-->")
				if bang := strings.Index(rest, "--!>"); bang >= 0 &&
					(end < 0 || bang < end) {
					i += 4 + bang + 4
					continue
				}
				if end < 0 {
					return tags, scripts
				}
				i += 4 + end + 3
			}
			continue
		}
		j := i + 1
		closing := false
		if j < len(body) && body[j] == '/' {
			closing = true
			j++
		}
		if j >= len(body) || !(body[j] >= 'a' && body[j] <= 'z' ||
			body[j] >= 'A' && body[j] <= 'Z') {
			i++
			continue
		}
		start := j
		for j < len(body) && isTagNameByte(body[j]) {
			j++
		}
		// The tag name runs to whitespace, "/" or ">":
		// <form:foo> is an unknown element, not a form
		// (review 2026-12-29c).
		for j < len(body) && !isHTMLSpace(body[j]) &&
			body[j] != '/' && body[j] != '>' && body[j] != 0 {
			j++
		}
		name := lower[start:j]
		attrs := map[string]string{}
		for j < len(body) {
			for j < len(body) && (isHTMLSpace(body[j]) || body[j] == '/') {
				j++
			}
			if j >= len(body) || body[j] == '>' {
				break
			}
			attrStart := j
			for j < len(body) && !isHTMLSpace(body[j]) && body[j] != '=' &&
				body[j] != '>' && body[j] != '/' {
				j++
			}
			attrName := lower[attrStart:j]
			for j < len(body) && isHTMLSpace(body[j]) {
				j++
			}
			value := ""
			if j < len(body) && body[j] == '=' {
				j++
				for j < len(body) && isHTMLSpace(body[j]) {
					j++
				}
				if j < len(body) && (body[j] == '"' || body[j] == '\'') {
					quote := body[j]
					j++
					valueStart := j
					for j < len(body) && body[j] != quote {
						j++
					}
					value = body[valueStart:j]
					if j < len(body) {
						j++
					}
				} else {
					valueStart := j
					for j < len(body) && !isHTMLSpace(body[j]) && body[j] != '>' {
						j++
					}
					value = body[valueStart:j]
				}
			}
			if attrName != "" {
				if _, seen := attrs[attrName]; !seen {
					attrs[attrName] = html.UnescapeString(value)
				}
			}
			if j == attrStart {
				j++
			}
		}
		if j < len(body) && body[j] == '>' {
			j++
		}
		i = j
		if closing {
			if name == "template" && templateDepth > 0 {
				templateDepth--
			}
			if name == "form" && templateDepth == 0 {
				formOpen = false
			}
			continue
		}
		if name == "plaintext" {
			break
		}
		if name == "template" {
			templateDepth++
			continue
		}
		if templateDepth > 0 {
			continue
		}
		if name == "form" {
			// A nested <form> start tag is ignored while
			// a form is already open (review 2026-12-29b).
			if formOpen {
				continue
			}
			formOpen = true
		}
		tags = append(tags, htmlTag{name, attrs})
		if name == "script" || rawTextElements[name] {
			close := rawTextClose(lower, name, i)
			content := body[i:]
			if close >= 0 {
				content = body[i:close]
				gt := strings.IndexByte(body[close:], '>')
				if gt < 0 {
					i = len(body)
				} else {
					i = close + gt + 1
				}
			} else {
				i = len(body)
			}
			if name == "script" {
				if _, hasSrc := attrs["src"]; !hasSrc &&
					executableScriptType(attrs["type"]) &&
					!nomoduleBlocked(attrs) {
					scripts = append(scripts, content)
				}
			}
		}
	}
	return tags, scripts
}

// rawTextClose finds a real </name close tag (name
// followed by whitespace, / or >) at or after from.
func rawTextClose(lower, name string, from int) int {
	needle := "</" + name
	for {
		i := strings.Index(lower[from:], needle)
		if i < 0 {
			return -1
		}
		i += from
		after := i + len(needle)
		if after >= len(lower) ||
			strings.ContainsRune(" \t\n\f\r/>", rune(lower[after])) {
			return i
		}
		from = after
	}
}

// nomoduleBlocked reports a classic script a
// module-supporting browser skips outright: nomodule
// present and type not module (review 2026-12-28
// second pass). Nomodule has no effect on a module
// script, which still executes.
func nomoduleBlocked(attrs map[string]string) bool {
	if _, ok := attrs["nomodule"]; !ok {
		return false
	}
	return !strings.EqualFold(strings.TrimSpace(attrs["type"]), "module")
}

func executableScriptType(typ string) bool {
	typ = strings.ToLower(strings.TrimSpace(typ))
	if i := strings.Index(typ, ";"); i >= 0 {
		typ = strings.TrimSpace(typ[:i])
	}
	switch typ {
	case "", "module", "text/javascript", "application/javascript",
		"text/ecmascript", "application/ecmascript", "text/jscript":
		return true
	}
	return false
}

// blankJS blanks comments and string/template literal
// text so a render call quoted in them is inert, while
// template interpolations (real code) stay. A literal
// whose value is render/execute is kept verbatim so the
// bracket spelling grecaptcha['render'] still matches.
func blankJS(src string) string {
	var out strings.Builder
	blankJSInto(src, &out)
	return out.String()
}

func blankJSInto(src string, out *strings.Builder) {
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				i = len(src)
			} else {
				i += 2 + end + 2
			}
			out.WriteByte(' ')
		case c == '\'' || c == '"':
			value, next := scanJSLiteral(src, i)
			if value == "render" || value == "execute" || value == "enterprise" {
				out.WriteString("'" + value + "'")
			} else {
				out.WriteString("''")
			}
			i = next
		case c == '`':
			i++
			for i < len(src) && src[i] != '`' {
				if src[i] == '\\' && i+1 < len(src) {
					i += 2
					continue
				}
				if src[i] == '$' && i+1 < len(src) && src[i+1] == '{' {
					end := matchingBrace(src, i+1)
					out.WriteByte(' ')
					blankJSInto(src[i+2:end], out)
					out.WriteByte(' ')
					i = end + 1
					continue
				}
				i++
			}
			if i < len(src) {
				i++
			}
			out.WriteString("''")
		default:
			out.WriteByte(c)
			i++
		}
	}
}

// scanJSLiteral decodes a quoted literal, returning its
// value and the index just past it.
func scanJSLiteral(src string, i int) (string, int) {
	quote := src[i]
	var value strings.Builder
	j := i + 1
	for j < len(src) {
		c := src[j]
		if c == quote {
			return value.String(), j + 1
		}
		if c == '\n' {
			return value.String() + "\x00", j
		}
		if c == '\\' && j+1 < len(src) {
			value.WriteByte(src[j+1])
			j += 2
			continue
		}
		value.WriteByte(c)
		j++
	}
	return value.String() + "\x00", j
}

// matchingBrace returns the index of the } matching the {
// at src[open], honouring nested braces and literals.
func matchingBrace(src string, open int) int {
	depth := 0
	for i := open; i < len(src); i++ {
		switch src[i] {
		case '\'', '"':
			_, next := scanJSLiteral(src, i)
			i = next - 1
		case '`':
			var discard strings.Builder
			i = scanTemplateEnd(src, i, &discard) - 1
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(src)
}

func scanTemplateEnd(src string, i int, out *strings.Builder) int {
	j := i + 1
	for j < len(src) {
		if src[j] == '\\' && j+1 < len(src) {
			j += 2
			continue
		}
		if src[j] == '`' {
			return j + 1
		}
		if src[j] == '$' && j+1 < len(src) && src[j+1] == '{' {
			j = matchingBrace(src, j+1) + 1
			continue
		}
		j++
	}
	return j
}

func isTagNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '-'
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

// isSensitive reports whether the URL path, a form
// action path, or a password field marks the exchange
// as a sensitive flow.
func isSensitive(rawURL, respBody string) bool {
	if pathSensitive(rawURL) {
		return true
	}
	tags, _ := scanTags(respBody)
	for _, tag := range tags {
		if tag.name == "input" &&
			strings.EqualFold(tag.attrs["type"], "password") {
			return true
		}
		if tag.name == "form" && pathSensitive(tag.attrs["action"]) {
			return true
		}
		if submitterFormactionSensitive(tag) {
			return true
		}
	}
	return false
}

// sensitiveWords is the normalised sensitive set: whole
// segments, hyphen/underscore/dot sub-segments and
// camelCase humps are compared against it, as is their
// concatenation (sign-in, resetPassword). Substrings do
// not match: /logins-history is not sensitive.
var sensitiveWords = map[string]bool{
	"login": true, "signin": true, "signup": true,
	"register": true, "recovery": true,
	"resetpassword": true, "passwordreset": true,
	"forgot": true, "forgotpassword": true,
	"checkout": true, "payment": true, "otp": true,
	"verify": true, "mfa": true, "2fa": true,
	"totp": true,
}

var pageExtensions = map[string]bool{
	"html": true, "htm": true, "php": true, "aspx": true,
	"asp": true, "jsp": true, "json": true, "xml": true,
}

func pathSensitive(raw string) bool {
	u, err := url.Parse(browserURLSpelling(raw))
	if err != nil {
		return false
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i] // matrix parameters
		}
		if i := strings.LastIndex(seg, "."); i > 0 &&
			pageExtensions[strings.ToLower(seg[i+1:])] {
			seg = seg[:i]
		}
		parts := segmentParts(seg)
		joined := ""
		for _, part := range parts {
			if sensitiveWords[part] {
				return true
			}
			joined += part
		}
		if sensitiveWords[joined] {
			return true
		}
	}
	return false
}

// segmentParts splits a path segment on -/_/. and
// camelCase humps, lower-cased.
func segmentParts(seg string) []string {
	seg = foldLookalikes(seg)
	var parts []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			parts = append(parts, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	runes := []rune(seg)
	for i, r := range runes {
		if r == '-' || r == '_' || r == '.' {
			flush()
			continue
		}
		if unicode.IsUpper(r) && len(cur) > 0 &&
			(unicode.IsLower(runes[i-1]) ||
				(i+1 < len(runes) && unicode.IsLower(runes[i+1]))) {
			flush()
		}
		cur = append(cur, r)
	}
	flush()
	return parts
}

// hasResponseCaptchaMarker reports a real widget shape in
// a served page: widget class/id token, token field,
// provider script/iframe, or a render/execute call.
func hasResponseCaptchaMarker(body string) bool {
	tags, scripts := scanTags(body)
	for _, tag := range tags {
		// Review 2026-12-28: data-sitekey together with
		// data-callback is the invisible reCAPTCHA /
		// hCaptcha widget shape (the provider class is
		// added by script). A bare data-sitekey alone
		// stays uncounted (pinned hardening shape).
		if _, ok := tag.attrs["data-sitekey"]; ok {
			if _, ok := tag.attrs["data-callback"]; ok {
				return true
			}
		}
		for _, attr := range []string{"class", "id"} {
			for _, token := range strings.FieldsFunc(tag.attrs[attr],
				func(r rune) bool {
					return r == ' ' || r == '\t' || r == '\n' ||
						r == '\f' || r == '\r'
				}) {
				if widgetClasses[strings.ToLower(token)] {
					return true
				}
			}
		}
		if tag.name == "input" || tag.name == "textarea" {
			name := strings.ToLower(tag.attrs["name"])
			for _, field := range tokenFields {
				if name == field {
					return true
				}
			}
		}
		// A data-block script's src never loads, and a
		// sandboxed iframe without allow-scripts cannot
		// run a challenge: neither is a marker (wave15).
		if tag.name == "script" &&
			executableScriptType(tag.attrs["type"]) &&
			!nomoduleBlocked(tag.attrs) &&
			providerSrc(tag.attrs["src"]) {
			return true
		}
		if tag.name == "iframe" && iframeCanScript(tag.attrs) &&
			providerSrc(tag.attrs["src"]) {
			return true
		}
	}
	for _, script := range scripts {
		if renderCallRe.MatchString(blankJS(script)) {
			return true
		}
	}
	return false
}

// hasRequestCaptchaMarker reports a submitted captcha
// token field (any value, even empty) in a form, JSON or
// multipart request body. The word in a value is not a
// marker.
func hasRequestCaptchaMarker(body, rawURL string) bool {
	return len(tokenFieldValues(body, rawURL)) > 0
}

// providerSrc reports whether a script/iframe src
// carries a captcha provider marker in its host/path.
// The marker word in any host's path counts (existing
// pin: proxied provider scripts are common, so the host
// is not bound), but a word only in the query/fragment,
// or a non-loading scheme (data:, javascript:, about:),
// loads no provider code and is not a marker (wave15).
func providerSrc(src string) bool {
	src = perfReplacer1.
		Replace(strings.TrimSpace(src))
	if i := strings.Index(src, ":"); i > 0 &&
		!strings.ContainsAny(src[:i], "/?#") {
		scheme := strings.ToLower(src[:i])
		if scheme != "http" && scheme != "https" {
			return false
		}
	}
	if i := strings.IndexAny(src, "?#"); i >= 0 {
		src = src[:i]
	}
	src = strings.ToLower(src)
	for _, word := range []string{
		"recaptcha", "hcaptcha", "h-captcha", "turnstile",
	} {
		if strings.Contains(src, word) {
			return true
		}
	}
	return false
}

// iframeCanScript reports whether an iframe may run
// script: no sandbox attribute, or allow-scripts in it.
func iframeCanScript(attrs map[string]string) bool {
	sandbox, ok := attrs["sandbox"]
	if !ok {
		return true
	}
	for _, token := range strings.Fields(sandbox) {
		if strings.EqualFold(token, "allow-scripts") {
			return true
		}
	}
	return false
}

// tokenFieldValues extracts captcha token field values
// from a form-encoded, JSON or multipart request body,
// keyed by field. JSON bodies are parsed properly (a
// pair quoted inside a string value was never submitted
// as a field; last duplicate key wins, as a JSON parser
// would see it); the regex fallback serves malformed
// JSON-shaped bodies only.
func tokenFieldValues(body, rawURL string) map[string][]string {
	body = bounded(body)
	out := map[string][]string{}
	// Form-encoded pairs (& and ; separators).
	for _, pair := range strings.FieldsFunc(body, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		key, value, _ := strings.Cut(pair, "=")
		key, err := url.QueryUnescape(key)
		if err != nil {
			continue
		}
		key = canonicalTokenField(key)
		if key == "" {
			continue
		}
		if decoded, err := url.QueryUnescape(value); err == nil {
			value = decoded
		}
		out[key] = append(out[key], strings.TrimSpace(value))
	}
	// Query-string pairs: a GET form submits the token
	// in the URL, not a body (2026-12-19).
	if u, err := url.Parse(browserURLSpelling(rawURL)); err == nil {
		for key, values := range u.Query() {
			if canonical := canonicalTokenField(key); canonical != "" {
				for _, value := range values {
					out[canonical] = append(out[canonical],
						strings.TrimSpace(value))
				}
			}
		}
	}
	// Multipart parts.
	for _, m := range multipartRe.FindAllStringSubmatch(body, -1) {
		field := canonicalTokenField(m[1])
		out[field] = append(out[field],
			strings.TrimSpace(strings.TrimRight(m[2], "\r")))
	}
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return out
	}
	var decoded any
	if json.Unmarshal([]byte(trimmed), &decoded) == nil {
		var walk func(v any)
		walk = func(v any) {
			switch node := v.(type) {
			case map[string]any:
				keys := make([]string, 0, len(node))
				for key := range node {
					keys = append(keys, key)
				}
				sort.Strings(keys)
				for _, rawKey := range keys {
					key, member := canonicalTokenField(rawKey), node[rawKey]
					if key != "" {
						if value, ok := member.(string); ok {
							// Append, never overwrite: a
							// second spelling elsewhere in
							// the body was also submitted
							// (wave15).
							out[key] = append(out[key],
								strings.TrimSpace(value))
						} else if _, seen := out[key]; !seen {
							// Non-string value: still a
							// submitted field for marker
							// purposes.
							out[key] = []string{""}
						}
						continue
					}
					walk(member)
				}
			case []any:
				for _, item := range node {
					walk(item)
				}
			}
		}
		walk(decoded)
		return out
	}
	// Malformed JSON-shaped body: regex fallback.
	for _, m := range jsonPairRe.FindAllStringSubmatch(body, -1) {
		var key, value string
		if json.Unmarshal([]byte(`"`+m[1]+`"`), &key) != nil ||
			json.Unmarshal([]byte(`"`+m[2]+`"`), &value) != nil {
			continue
		}
		if canonical := canonicalTokenField(key); canonical != "" {
			out[canonical] = append(out[canonical],
				strings.TrimSpace(value))
		}
	}
	for _, m := range jsonKeyRe.FindAllStringSubmatch(body, -1) {
		var key string
		if json.Unmarshal([]byte(`"`+m[1]+`"`), &key) != nil {
			continue
		}
		if canonical := canonicalTokenField(key); canonical != "" {
			if _, seen := out[canonical]; !seen {
				out[canonical] = []string{""}
			}
		}
	}
	return out
}

// normalizeLabel folds identity padding and lookalike
// spellings (fullwidth, homoglyphs, format/bidi chars,
// case) so one identity aggregates; a secret-shaped,
// email-shaped or over-long label renders
// {redacted}~hash so distinct labels stay distinct
// without printing (2026-12-19, sibling pattern).
func normalizeLabel(label string) string {
	label = foldLookalikes(label)
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	label = strings.ToLower(fields[0])
	if containsSecretShape(label) || strings.Contains(label, "@") ||
		utf8.RuneCountInString(label) > 64 {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return label
}

// normalizeMethod folds lookalike spellings and drops
// whitespace/control characters; a credential recorded
// as the method, an over-long method or a non-method
// shape renders {redacted} instead of printing
// (2026-12-19).
func normalizeMethod(method string) string {
	method = foldLookalikes(method)
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return -1
		}
		return r
	}, method)
	method = strings.ToUpper(method)
	if method == "" {
		return ""
	}
	if containsSecretShape(method) ||
		utf8.RuneCountInString(method) > 16 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

// browserURLSpelling rewrites a recorded URL the way a
// browser resolves it before Go parses it: tab/newline
// characters are stripped, backslashes are path
// separators for http(s), and a percent-encoded host is
// decoded (Go's parser rejects escapes there outright).
func browserURLSpelling(raw string) string {
	raw = wsStripReplacer.Replace(raw)
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		raw = strings.ReplaceAll(raw, `\`, "/")
	}
	return decodePercentHost(raw)
}

func decodePercentHost(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return raw
	}
	rest := raw[i+3:]
	end := len(rest)
	for j := 0; j < len(rest); j++ {
		if rest[j] == '/' || rest[j] == '?' || rest[j] == '#' {
			end = j
			break
		}
	}
	authority := rest[:end]
	at := strings.LastIndex(authority, "@")
	hostport := authority[at+1:]
	decoded := ""
	for j := 0; j < len(hostport); j++ {
		if hostport[j] == '%' && j+2 < len(hostport) {
			if n, err := strconv.ParseUint(hostport[j+1:j+3], 16, 8); err == nil &&
				(n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z' ||
					n >= '0' && n <= '9' || n == '-' || n == '.') {
				decoded += string(rune(n))
				j += 2
				continue
			}
		}
		decoded += string(hostport[j])
	}
	if decoded == hostport {
		return raw
	}
	return raw[:i+3] + authority[:at+1] + decoded + rest[end:]
}

// canonicalOrigin is the grouping origin of a recorded
// URL: scheme and host folded, trailing dots trimmed,
// ports compared numerically with defaults dropped, and
// loopback spellings unified. Grouping key only, never
// rendered (wave15, smuggleguard precedent).
func canonicalOrigin(rawURL string) string {
	raw := browserURLSpelling(strings.TrimSpace(rawURL))
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		if i := strings.Index(raw, "://"); i >= 0 {
			rest := raw[i+3:]
			if j := strings.IndexAny(rest, "/?#"); j >= 0 {
				rest = rest[:j]
			}
			sum := sha256.Sum256([]byte(strings.ToLower(rest)))
			return "raw~" + hex.EncodeToString(sum[:4])
		}
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	rawHost := parsed.Hostname()
	if decoded, err := url.PathUnescape(rawHost); err == nil {
		rawHost = decoded
	}
	// Go's parser surfaces a unicode host as its UTF-8
	// bytes read as latin-1 runes; reinterpret when the
	// byte form is valid UTF-8.
	if raw := []byte(rawHost); utf8.Valid(raw) {
		latin := true
		for _, r := range rawHost {
			if r > 0xff {
				latin = false
			}
		}
		if latin {
			buf := make([]byte, 0, len(rawHost))
			for _, r := range rawHost {
				buf = append(buf, byte(r))
			}
			if utf8.Valid(buf) {
				rawHost = string(buf)
			}
		}
	}
	host := strings.TrimRight(strings.ToLower(strings.Map(func(r rune) rune {
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if r == 0x3002 || r == 0xff0e || r == 0xff61 {
			return '.'
		}
		return r
	}, rawHost)), ".")
	if labels := strings.Split(host, "."); len(labels) > 1 {
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeReview(label[4:]); ok {
					labels[i] = decoded
				}
			}
		}
		host = strings.Join(labels, ".")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	}
	port := parsed.Port()
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			port = strconv.Itoa(n)
			if scheme == "https" && n == 443 ||
				scheme == "http" && n == 80 {
				port = ""
			}
		}
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(browserURLSpelling(raw))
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
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, displaySegment(seg))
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

// canonicalTokenField returns the canonical token field
// name for a case-variant spelling (framework model
// binding is commonly case-insensitive), or "".
func canonicalTokenField(name string) string {
	name = strings.ToLower(foldLookalikes(strings.TrimSpace(name)))
	for _, field := range tokenFields {
		if name == field {
			return field
		}
	}
	return ""
}

// displaySegment renders one template segment safely:
// lookalikes fold, credential name=value pairs keep only
// the name, over-long segments fold whole.
func displaySegment(seg string) string {
	seg = foldLookalikes(seg)
	if utf8.RuneCountInString(seg) > 128 {
		return "{redacted}"
	}
	if name, _, ok := strings.Cut(seg, "="); ok {
		lower := strings.ToLower(name)
		for _, word := range []string{
			"password", "passwd", "secret", "token",
			"credential", "api-key", "apikey", "auth",
			"session",
		} {
			if strings.Contains(lower, word) {
				return name + "={redacted}"
			}
		}
	}
	return foldSegmentReview(seg)
}

// displayTemplate scrubs a (possibly hand-built) template
// segment by segment.
func displayTemplate(template string) string {
	parts := strings.Split(template, "/")
	for i, part := range parts {
		if part != "" {
			parts[i] = displaySegment(part)
		}
	}
	return strings.Join(parts, "/")
}

// foldLookalikes folds fullwidth ASCII and Cyrillic/Greek
// homoglyphs to the Latin letter they imitate and drops
// format/bidi/variation characters (sibling pattern).
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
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
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		return foldExtraRune(r)
	}, s)
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w',
	'χ': 'x',
}

// containsSecretShape reports credential prefixes glued
// anywhere or a token-shaped field (shadow precedent).
func containsSecretShape(s string) bool {
	lower := strings.ToLower(foldExtraString(s))
	if strings.ContainsAny(lower, ",;") {
		return true
	}
	for _, prefix := range []string{
		"whsec_", "npm_", "hf_", "pypi-", "xoxe-", "rk_live",
		"password=", "passwd=", "token=", "secret=", "api_key=",
		"sk-live-", "sk_live_", "ghp_", "gho_", "github_pat_",
		"glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxs-",
		"akia", "asia", "aiza", "-----begin",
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
