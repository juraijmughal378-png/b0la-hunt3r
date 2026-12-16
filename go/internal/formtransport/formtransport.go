// Package formtransport inventories form transport
// shapes in recorded HTML: every form's method, action
// origin/scheme, and whether it carries sensitive
// fields. It complements loginform (password forms)
// by covering payment/OTP/secret fields and plain
// forms too, with method:scheme:origin:field-class
// shapes. Enabled submit controls with formaction/
// formmethod overrides are judged as their own
// submissions beside the form's.
//
// Why it matters: a sensitive form posting to http
// sends secrets in cleartext; a GET form puts them in
// the URL, where they land in logs, history and Referer
// headers; a cross-origin action hands the submission
// to another origin entirely.
//
// Verdicts:
//   - formtransport_sensitive_over_http (loud):
//     sensitive form whose effective action is http.
//   - formtransport_sensitive_via_get (loud): sensitive
//     form with GET (or missing/invalid method — GET is
//     the HTML default).
//   - formtransport_cross_origin_sensitive (loud):
//     sensitive form posting cross-origin.
//   - formtransport_cross_origin (quiet): plain form
//     posting cross-origin — inventory.
//   - formtransport_http_form (quiet): plain form over
//     http — inventory.
//   - formtransport_https_post (quiet): same-origin
//     https POST — the good shape.
//
// Shapes carry field classes only; field names, values,
// action URLs and query strings are never recorded.
// Signals, not findings: a payment form may
// legitimately post to a processor cross-origin.
package formtransport

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictSensitiveOverHTTP    = "formtransport_sensitive_over_http"
	VerdictSensitiveViaGET      = "formtransport_sensitive_via_get"
	VerdictCrossOriginSensitive = "formtransport_cross_origin_sensitive"
	VerdictCrossOrigin          = "formtransport_cross_origin"
	VerdictHTTPForm             = "formtransport_http_form"
	VerdictHTTPSPost            = "formtransport_https_post"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var (
	formOpenRe  = regexp.MustCompile(`(?is)<form\b((?:[^>"']|"[^"]*"|'[^']*')*)>`)
	formCloseRe = regexp.MustCompile(`(?is)</form\s*>`)
	inputRe     = regexp.MustCompile(`(?is)<(?:input|textarea|select)\b(?:[^>\"']|\"[^\"]*\"|'[^']*')*>`)
	controlRe   = regexp.MustCompile(`(?is)<(input|button)\b(?:[^>"']|"[^"]*"|'[^']*')*>`)
)

// Entry is one aggregated formtransport signal. Shapes
// carries "method:scheme:origin:field-class" only.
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
	case VerdictSensitiveOverHTTP:
		return fmt.Sprintf("%s %s carries a sensitive form posting over http (%s) — secrets in cleartext; %d hit(s), identities %s, statuses %v — signal only: confirm the action is really http in production; fix if confirmed: post to https only",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSensitiveViaGET:
		return fmt.Sprintf("%s %s carries a sensitive form using GET (%s) — secrets land in the URL, logs and Referer headers; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: use POST over https",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginSensitive:
		return fmt.Sprintf("%s %s carries a sensitive form posting cross-origin (%s) — submission handed to another origin; %d hit(s), identities %s, statuses %v — signal only: a payment processor may be deliberate; fix if not: post same-origin",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOrigin:
		return fmt.Sprintf("%s %s carries a plain form posting cross-origin (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictHTTPForm:
		return fmt.Sprintf("%s %s carries a plain form over http (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries a same-origin https POST form (%s) — the good shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories form transport shapes in served
// HTML, loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {

	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shape string) {
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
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
		g.identities[ex.IdentityLabel] = true
		g.statuses[ex.Status] = true
		if shape != "" {
			g.shapes[shape] = true
		}
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !strings.Contains(strings.ToLower(body), "<form") {
			continue
		}
		template := templateOf(ex.URL)
		body = stripHTMLComments(body)
		for _, form := range scanForms(body) {
			attrs := parseAttrs(form.attrs)
			method := formMethod(attrs["method"])
			if method == "dialog" {
				continue // dialog forms do not submit
			}
			class := fieldClass(form.inner)
			// The form's own submission, plus one per enabled
			// submit control carrying formaction/formmethod
			// overrides (hardening 2026-12-16): a safe form
			// with a formaction to http is not a safe form.
			type submission struct{ method, action string }
			subs := []submission{{method, attrs["action"]}}
			for _, m := range controlRe.FindAllStringSubmatch(form.inner, -1) {
				cattrs := parseAttrs(m[0])
				if _, disabled := cattrs["disabled"]; disabled {
					continue
				}
				typ := strings.ToLower(trimASCII(cattrs["type"]))
				isSubmit := false
				if strings.EqualFold(m[1], "button") {
					isSubmit = typ == "" || typ == "submit"
				} else {
					isSubmit = typ == "submit" || typ == "image"
				}
				if !isSubmit {
					continue
				}
				action, hasAction := cattrs["formaction"]
				fmethod, hasMethod := cattrs["formmethod"]
				if !hasAction && !hasMethod {
					continue
				}
				sub := submission{method, attrs["action"]}
				if hasAction {
					sub.action = action
				}
				if hasMethod {
					sub.method = formMethod(fmethod)
				}
				if sub.method == "dialog" {
					continue
				}
				subs = append(subs, sub)
			}
			for _, sub := range subs {
				judgeSubmission(ex, template, page, sub.method, sub.action, class, add)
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

// formMethod normalises an enumerated method value:
// ASCII-whitespace-trimmed, case-insensitive; missing or
// invalid (NBSP padding included) defaults to GET.
func formMethod(v string) string {
	switch strings.ToLower(trimASCII(v)) {
	case "post":
		return "post"
	case "dialog":
		return "dialog"
	default:
		return "get"
	}
}

type addFunc func(ex models.Exchange, template, verdict string, loud bool, shape string)

func judgeSubmission(ex models.Exchange, template string, page *url.URL,
	method, action, class string, add addFunc) {
	ref, err := url.Parse(normalizeRef(action))
	if err != nil {
		return
	}
	scheme := strings.ToLower(ref.Scheme)
	if scheme != "" && scheme != "http" && scheme != "https" {
		return // mailto:/javascript: actions
	}
	if scheme == "" {
		scheme = strings.ToLower(page.Scheme)
	}
	// Relation must reflect the effective scheme
	// (protocol-relative and cross-scheme actions).
	effective := *ref
	effective.Scheme = scheme
	relation := originRelation(page, &effective)
	sensitive := class != "plain"
	shape := method + ":" + scheme + ":" + relation + ":" + class
	judged := false
	if sensitive && scheme == "http" {
		add(ex, template, VerdictSensitiveOverHTTP, true, shape)
		judged = true
	}
	if sensitive && method == "get" {
		add(ex, template, VerdictSensitiveViaGET, true, shape)
		judged = true
	}
	if relation == "cross-origin" {
		if sensitive {
			add(ex, template, VerdictCrossOriginSensitive, true, shape)
		} else {
			add(ex, template, VerdictCrossOrigin, false, shape)
		}
		judged = true
	}
	if judged {
		return
	}
	switch {
	case scheme == "http":
		add(ex, template, VerdictHTTPForm, false, shape)
	case method == "post" && scheme == "https":
		add(ex, template, VerdictHTTPSPost, false, shape)
	}
	// Plain same-origin https GET (search forms) is not
	// inventoried.
}

// fieldClass classifies the most sensitive field in a
// form: password, payment, otp, secret, or plain. Field
// names are inspected but never recorded.
func fieldClass(inner string) string {
	best := "plain"
	rank := map[string]int{"plain": 0, "secret": 1, "otp": 2,
		"payment": 3, "password": 4}
	for _, input := range inputRe.FindAllString(inner, -1) {
		attrs := parseAttrs(input)
		if _, disabled := attrs["disabled"]; disabled {
			continue // not submitted
		}
		class := "plain"
		typ := strings.ToLower(trimASCII(attrs["type"]))
		token := autocompleteToken(attrs["autocomplete"])
		segments := hintSegments(attrs["name"] + " " + attrs["id"])
		joined := map[string]bool{}
		for i := range segments {
			acc := ""
			for j := i; j < len(segments) && j < i+3; j++ {
				acc += segments[j]
				joined[acc] = true
			}
		}
		has := func(markers ...string) bool {
			for _, m := range markers {
				if joined[m] {
					return true
				}
			}
			return false
		}
		switch {
		case typ == "password":
			class = "password"
		case strings.HasPrefix(token, "cc-"):
			class = "payment"
		case token == "one-time-code":
			class = "otp"
		case has("card", "cardnumber", "creditcard", "debitcard",
			"cvv", "cvc", "iban", "ssn", "passport", "passportnumber"):
			class = "payment"
		case has("otp", "otpcode", "totp", "totpcode", "2fa", "mfa",
			"onetimecode", "verificationcode"):
			class = "otp"
		case has("secret", "token", "apikey", "privatekey",
			"password", "passwd"):
			class = "secret"
		}
		if rank[class] > rank[best] {
			best = class
		}
	}
	return best
}

// autocompleteToken returns the field token of an
// autocomplete value: section-*/shipping/billing/contact
// prefixes precede it, so the last non-prefix token wins.
// ASCII whitespace only separates tokens.
func autocompleteToken(ac string) string {
	fields := asciiFields(strings.ToLower(ac))
	for i := len(fields) - 1; i >= 0; i-- {
		t := fields[i]
		if strings.HasPrefix(t, "section-") {
			continue
		}
		switch t {
		case "shipping", "billing", "home", "work", "mobile", "fax", "pager":
			continue
		}
		return t
	}
	return ""
}

// hintSegments splits a name/id into lower-case
// alphanumeric segments, breaking camelCase transitions
// too, so markers match whole segments ("card"+"number")
// and never letters glued inside a word ("cardinal",
// "hotpot", "tokenizer" stay plain).
func hintSegments(s string) []string {
	var out []string
	var cur []rune
	prevLower := false
	flush := func() {
		if len(cur) > 0 {
			out = append(out, string(cur))
			cur = nil
		}
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			cur = append(cur, r)
			prevLower = r >= 'a' && r <= 'z'
		case r >= 'A' && r <= 'Z':
			if prevLower {
				flush()
			}
			cur = append(cur, r-'A'+'a')
			prevLower = false
		default:
			flush()
			prevLower = false
		}
	}
	flush()
	return out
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

// attrValue returns a quoted or unquoted attribute value.
// Parsing is exact-name, first-duplicate-wins,
// entity-decoded (see parseAttrs), so data-src never
// matches src and title lookalikes are inert.
func attrValue(tag, name string) (string, bool) {
	v, ok := parseAttrs(tag)[name]
	return v, ok
}

// attrRe matches one attribute: exact name, then a
// double-quoted, single-quoted or unquoted value, or no
// value at all. Anchoring to start/whitespace/solidus and
// consuming quoted values whole keeps attribute lookalikes
// inside a quoted title inert (hardening 2026-12-16).
var attrRe = regexp.MustCompile(`(?is)(?:^|[\s/])([a-zA-Z][a-zA-Z0-9:_-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?`)

// parseAttrs returns a tag's attributes, first occurrence
// winning as in HTML parsing, values entity-decoded as
// browsers decode them before use. Presence of a bare
// attribute is recorded with an empty value.
func parseAttrs(tag string) map[string]string {
	attrs := map[string]string{}
	for _, m := range attrRe.FindAllStringSubmatch(tag, -1) {
		name := strings.ToLower(m[1])
		if _, dup := attrs[name]; dup {
			continue
		}
		value := m[2]
		if value == "" {
			value = m[3]
		}
		if value == "" {
			value = m[4]
		}
		attrs[name] = html.UnescapeString(value)
	}
	return attrs
}

// stripHTMLComments removes <!-- ... --> spans (an
// unterminated comment swallows the rest, as in a browser)
// so commented-out markup is not inventoried as served.
func stripHTMLComments(body string) string {
	for {
		start := strings.Index(body, "<!--")
		if start < 0 {
			return body
		}
		end := strings.Index(body[start+4:], "-->")
		if end < 0 {
			return body[:start]
		}
		body = body[:start] + body[start+4+end+3:]
	}
}

// asciiFields splits on HTML ASCII whitespace only; NBSP
// and other unicode spaces do not separate tokens.
func asciiFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\f' || r == '\r'
	})
}

func trimASCII(s string) string {
	return strings.Trim(s, " \t\n\f\r")
}

// normalizeRef applies the URL cleanups browsers perform
// before parsing: tab/LF/CR removed everywhere, leading
// and trailing C0 controls/space trimmed, and backslashes
// read as slashes in special-scheme and protocol-relative
// references (https:\\host, \\host).
func normalizeRef(ref string) string {
	ref = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(ref)
	ref = strings.Trim(ref, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	lower := strings.ToLower(ref)
	special := strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:")
	if len(ref) >= 2 && (ref[0] == '/' || ref[0] == '\\') && (ref[1] == '/' || ref[1] == '\\') {
		special = true
		ref = "//" + ref[2:]
	}
	if special {
		head, tail := ref, ""
		if i := strings.IndexAny(ref, "?#"); i >= 0 {
			head, tail = ref[:i], ref[i:]
		}
		ref = strings.ReplaceAll(head, "\\", "/") + tail
	}
	return ref
}

type formSpan struct {
	start, end   int
	attrs, inner string
}

// scanForms returns form elements with browser ownership:
// a nested <form> start tag is ignored while a form is
// open, the first </form> closes it, and an unclosed form
// extends to the end of the body.
func scanForms(body string) []formSpan {
	var out []formSpan
	pos := 0
	for pos < len(body) {
		loc := formOpenRe.FindStringSubmatchIndex(body[pos:])
		if loc == nil {
			break
		}
		start := pos + loc[0]
		openEnd := pos + loc[1]
		attrs := body[pos+loc[2] : pos+loc[3]]
		end, innerEnd := len(body), len(body)
		if closeLoc := formCloseRe.FindStringIndex(body[openEnd:]); closeLoc != nil {
			innerEnd = openEnd + closeLoc[0]
			end = openEnd + closeLoc[1]
		}
		out = append(out, formSpan{start, end, attrs, body[openEnd:innerEnd]})
		pos = end
	}
	return out
}

// originRelation classifies ref against page: same-origin,
// cross-origin, or "" when unparseable/opaque.
func originRelation(page, ref *url.URL) string {
	if ref.Host == "" {
		return "same-origin"
	}
	if strings.EqualFold(page.Scheme, ref.Scheme) &&
		strings.EqualFold(page.Host, ref.Host) {
		return "same-origin"
	}
	// Default-port equivalence: https://h == https://h:443.
	if strings.EqualFold(page.Scheme, ref.Scheme) &&
		strings.EqualFold(page.Hostname(), ref.Hostname()) &&
		effectivePort(page) == effectivePort(ref) {
		return "same-origin"
	}
	return "cross-origin"
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		// Leading zeros fold: :0443 is port 443.
		if trimmed := strings.TrimLeft(p, "0"); trimmed != "" {
			return trimmed
		}
		return "0"
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}
