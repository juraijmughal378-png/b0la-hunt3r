// Package autocompleteguard inventories autocomplete
// shapes on sensitive non-password inputs in recorded
// HTML: payment-card, national-id, bank and one-time-code
// fields. Password inputs are left to loginform and
// passwordpolicy.
//
// Why it matters: a sensitive field inside a GET form
// puts the card number, national id or code into the URL
// — browser history, server and proxy logs, and any
// Referer the next page sends. A sensitive field with
// autocomplete="on", a generic token (name, email, tel)
// or no token at all invites the browser to autofill it
// from the wrong profile bucket and gives password /
// card managers nothing safe to key on; the proper
// token (cc-number, cc-csc, one-time-code, …) or an
// explicit "off" for fields with no standard token
// (national id, bank) is the good shape. A one-time-code
// token on a card/id field, or "off" on a code field,
// defeats SMS-code autofill and misfiles the value.
//
// Verdicts:
//   - autocompleteguard_sensitive_via_get (loud):
//     sensitive field in a GET form (a missing method is
//     GET by HTML default).
//   - autocompleteguard_sensitive_generic_autocomplete
//     (quiet): autocomplete on / missing / generic or
//     other non-proper token on a sensitive field.
//   - autocompleteguard_one_time_code_misuse (quiet):
//     one-time-code token on a non-code field, or a code
//     field with autocomplete off / current-password.
//   - autocompleteguard_sensitive_proper_autocomplete
//     (quiet): proper token, or explicit off where no
//     standard token exists — the good shape. Suppressed
//     when the same field is already loud via GET: one
//     field, one judgement for the good shape.
//
// Only field categories and token classes are recorded —
// never field names, ids, values or raw autocomplete
// text. Signals, not findings: script may rewrite the
// form before submission, which a recording cannot show.
package autocompleteguard

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
)

const (
	VerdictSensitiveViaGet     = "autocompleteguard_sensitive_via_get"
	VerdictGenericAutocomplete = "autocompleteguard_sensitive_generic_autocomplete"
	VerdictOneTimeCodeMisuse   = "autocompleteguard_one_time_code_misuse"
	VerdictProperAutocomplete  = "autocompleteguard_sensitive_proper_autocomplete"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

// Tag names end at whitespace, "/" or ">": <input:foo>
// is an unknown element, not a field (review 2026-12-29c).
var (
	formOpenRe  = regexp.MustCompile(`(?is)<form((?:[\t\n\f\r /](?:[^>"']|"[^"]*"|'[^']*')*)?)>`)
	formCloseRe = regexp.MustCompile(`(?is)</form\s*>`)
	inputRe     = regexp.MustCompile(`(?is)<input(?:[\t\n\f\r /](?:[^>"']|"[^"]*"|'[^']*')*)?>`)
)

// Entry is one aggregated autocompleteguard signal.
// Shapes carries "category:token-class" only — never
// field names or values.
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
	ids := make([]string, 0, len(e.Identities))
	for _, id := range e.Identities {
		ids = append(ids, scrubLabelReview(cleanLabel(id)))
	}
	ids = dedupeReview(ids)
	shapes := make([]string, 0, len(e.Shapes))
	for _, shape := range e.Shapes {
		shapes = append(shapes, scrubShapeReview(shape))
	}
	shapes = dedupeReview(shapes)
	method, template := normalizeMethodReview(e.Method), scrubTemplateReview(e.Template)
	hits, statuses := clampHitsReview(e.Hits), cleanStatusesReview(e.Statuses)
	idsJoined, shapesJoined := strings.Join(ids, ", "), strings.Join(shapes, ", ")
	switch e.Verdict {
	case VerdictSensitiveViaGet:
		return fmt.Sprintf("%s %s carries a sensitive field (%s) in a GET form — its value lands in the URL, history and logs; %d hit(s), identities %s, statuses %v — signal only: script may intercept submission; fix if confirmed: submit sensitive fields by POST only",
			method, template, shapesJoined, hits, idsJoined, statuses)
	case VerdictGenericAutocomplete:
		return fmt.Sprintf("%s %s carries a sensitive field (%s) with generic/missing autocomplete — browsers and managers have no safe bucket for it; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: use the proper token (cc-number, cc-csc, one-time-code) or autocomplete=\"off\" where no token exists",
			method, template, shapesJoined, hits, idsJoined, statuses)
	case VerdictOneTimeCodeMisuse:
		return fmt.Sprintf("%s %s misuses one-time-code autocomplete (%s) — code autofill is defeated or a non-code value is misfiled as a code; %d hit(s), identities %s, statuses %v",
			method, template, shapesJoined, hits, idsJoined, statuses)
	case VerdictProperAutocomplete:
		return fmt.Sprintf("%s %s carries a sensitive field (%s) with proper autocomplete; %d hit(s), identities %s, statuses %v",
			method, template, shapesJoined, hits, idsJoined, statuses)
	default:
		return fmt.Sprintf("%s %s carries an unjudged autocomplete signal (%s); %d hit(s), identities %s, statuses %v",
			method, template, shapesJoined, hits, idsJoined, statuses)
	}
}

// Analyze inventories sensitive-field autocomplete shapes
// in served HTML responses, loud first, then method,
// template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shape string) {
		method := normalizeMethodReview(ex.Method)
		origin := originKeyReview(ex.URL)
		key := strings.Join([]string{origin, method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				origin:     origin,
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				shapes:     map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if label := scrubLabelReview(cleanLabel(ex.IdentityLabel)); label != "" {
			g.identities[label] = true
		}
		g.statuses[ex.Status] = true
		if shape != "" {
			g.shapes[shape] = true
		}
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		body = blankForeignFields(stripNonExecutable(stripHTMLComments(body)))
		if !strings.Contains(strings.ToLower(body), "<input") {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		// Inputs inside a form inherit its method and,
		// absent their own, its autocomplete. Inputs
		// outside any form are judged on autocomplete
		// alone (no submission shape is recorded).
		type span struct {
			start, end           int
			id                   string
			method, autocomplete string
			getOverride          bool
		}
		var spans []span
		for _, f := range scanForms(body) {
			attrs := parseAttrs(f.attrs)
			// A form's autocomplete is on/off only; a
			// field token parked on the form is invalid
			// and inherits nothing (wave 21).
			formAC := strings.ToLower(trimASCII(attrs["autocomplete"]))
			if formAC != "on" && formAC != "off" {
				formAC = ""
			}
			spans = append(spans, span{start: f.start, end: f.end,
				id: attrs["id"], autocomplete: formAC,
				method: strings.ToLower(trimASCII(attrs["method"]))})
		}
		disabledSpans := disabledFieldsetSpans(body)
		// Review 2026-12-28: mark forms an enabled
		// submitter would send by GET (formmethod).
		for _, sub := range getSubmitters(body, disabledSpans) {
			for i := range spans {
				if sub.named {
					if sub.formID != "" && spans[i].id == sub.formID {
						spans[i].getOverride = true
					}
				} else if sub.start >= spans[i].start &&
					sub.start < spans[i].end {
					spans[i].getOverride = true
					break
				}
			}
		}
		for _, loc := range inputRe.FindAllStringIndex(body, -1) {
			if inDisabledFieldset(disabledSpans, loc[0]) {
				continue // not submitted, not autofilled
			}
			input := body[loc[0]:loc[1]]
			formMethod, formAC, inForm := "", "", false
			// The form attribute names the owner wherever
			// the input sits; pointing nowhere means no
			// owner, overriding any ancestor form.
			if formID, named := parseAttrs(input)["form"]; named {
				for _, s := range spans {
					if formID != "" && s.id == formID {
						formMethod, formAC, inForm = s.method, s.autocomplete, true
						if s.getOverride {
							formMethod = "get"
						}
						break
					}
				}
			} else {
				for _, s := range spans {
					if loc[0] >= s.start && loc[1] <= s.end {
						formMethod, formAC, inForm = s.method, s.autocomplete, true
						if s.getOverride {
							formMethod = "get"
						}
						break
					}
				}
			}
			if inForm && formMethod == "dialog" {
				continue // dialog forms are not submitted
			}
			judge(ex, template, input, formMethod, formAC, inForm, add)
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
		g.entry.Shapes = sortedKeys(g.shapes)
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

type addFunc func(ex models.Exchange, template, verdict string, loud bool, shape string)

func judge(ex models.Exchange, template, input, formMethod, formAC string,
	inForm bool, add addFunc) {
	attrs := parseAttrs(input)
	if _, disabled := attrs["disabled"]; disabled {
		return // not submitted, not autofilled
	}
	acRaw, hasAC := attrs["autocomplete"]
	if !hasAC && formAC != "" {
		acRaw, hasAC = formAC, true
	}
	token := fieldToken(acRaw)
	inputType := strings.ToLower(trimASCII(attrs["type"]))
	switch inputType {
	case "button", "checkbox", "file", "hidden", "image", "radio", "reset", "submit":
		return // these types take no autocomplete
	}

	category := categoryOf(input, token)
	if category == "" {
		return
	}
	// Password inputs belong to loginform/passwordpolicy,
	// except a one-time-code token parked on one.
	if inputType == "password" && token != "one-time-code" {
		return
	}

	// Missing or invalid method is GET by HTML default.
	viaGET := inForm && formMethod != "post"
	tokenClass := tokenClassOf(category, token, hasAC)
	shape := category + ":" + tokenClass
	if viaGET {
		shape += ":get-form"
	} else if !inForm {
		shape += ":no-form"
	}

	if viaGET {
		add(ex, template, VerdictSensitiveViaGet, true, shape)
	}
	switch {
	case inputType == "password" && token == "one-time-code":
		add(ex, template, VerdictOneTimeCodeMisuse, false, shape)
	case token == "one-time-code" && category != "one-time-code":
		add(ex, template, VerdictOneTimeCodeMisuse, false, shape)
	case category == "one-time-code" &&
		(token == "off" || token == "current-password" || token == "new-password"):
		add(ex, template, VerdictOneTimeCodeMisuse, false, shape)
	case tokenClass == "proper" || tokenClass == "off":
		if !viaGET {
			add(ex, template, VerdictProperAutocomplete, false, shape)
		}
	default:
		add(ex, template, VerdictGenericAutocomplete, false, shape)
	}
}

// fieldToken returns the field-name token of an
// autocomplete value, following the autofill grammar:
// optional section-*, shipping/billing and contact-type
// prefixes, then exactly one field token. Trailing or
// extra tokens ("cc-number shipping", "shipping off")
// are invalid grammar and return a sentinel that classes
// as "other", never as the proper/off shape. Token
// splitting is ASCII whitespace only (NBSP does not
// separate). "" when absent or only prefixes.
func fieldToken(ac string) string {
	fields := asciiFields(strings.ToLower(ac))
	if len(fields) == 0 {
		return ""
	}
	if fields[0] == "on" || fields[0] == "off" {
		if len(fields) == 1 {
			return fields[0]
		}
		return "invalid"
	}
	i := 0
	if i < len(fields) && strings.HasPrefix(fields[i], "section-") &&
		len(fields[i]) > len("section-") {
		i++
	}
	if i < len(fields) && (fields[i] == "shipping" || fields[i] == "billing") {
		i++
	}
	if i < len(fields) {
		switch fields[i] {
		case "home", "work", "mobile", "fax", "pager":
			i++
		}
	}
	rest := fields[i:]
	if len(rest) == 1 && (rest[0] == "on" || rest[0] == "off") && i > 0 {
		return "invalid" // on/off must stand alone
	}
	switch len(rest) {
	case 0:
		return ""
	case 1:
		return rest[0]
	default:
		return "invalid"
	}
}

var properTokens = map[string]map[string]bool{
	"payment-card": {"cc-number": true, "cc-csc": true, "cc-exp": true,
		"cc-exp-month": true, "cc-exp-year": true, "cc-type": true},
	"one-time-code": {"one-time-code": true},
	// national-id and bank have no standard token; an
	// explicit "off" is their proper shape.
	"national-id": {},
	"bank":        {},
}

var genericTokens = map[string]bool{
	"name": true, "given-name": true, "family-name": true,
	"email": true, "username": true, "tel": true, "tel-national": true,
	"street-address": true, "address-line1": true, "postal-code": true,
	"country": true, "bday": true, "sex": true, "organization": true,
	"current-password": true, "new-password": true, "cc-name": true,
	"transaction-amount": true, "transaction-currency": true,
}

func tokenClassOf(category, token string, hasAC bool) string {
	switch {
	case !hasAC || token == "":
		return "missing"
	case token == "on":
		return "on"
	case token == "off":
		return "off"
	case properTokens[category][token]:
		return "proper"
	case genericTokens[token]:
		return "generic"
	default:
		// A known sensitive token for a different
		// category, or an unrecognised token: either way
		// not the proper bucket. The raw text is never
		// recorded.
		return "other"
	}
}

// categoryOf classifies an input as payment-card,
// national-id, bank or one-time-code from its
// autocomplete token first, then name/id hints, or ""
// when it is not a sensitive field this module owns.
func categoryOf(input, token string) string {
	switch token {
	case "cc-number", "cc-csc", "cc-exp", "cc-exp-month", "cc-exp-year", "cc-type":
		return "payment-card"
	case "one-time-code":
		// The token declares a code field unless the
		// name/id says it is really something else —
		// that mismatch is the misuse shape.
		if hinted := nameHintCategory(input); hinted != "" &&
			hinted != "one-time-code" {
			return hinted
		}
		return "one-time-code"
	}
	return nameHintCategory(input)
}

func nameHintCategory(input string) string {
	attrs := parseAttrs(input)
	segments := hintSegments(attrs["name"] + " " + attrs["id"])
	// Trailing digits are spelling variants of the same
	// field (cvv2, ssn4, otp1), not different fields.
	for i, segment := range segments {
		trimmed := strings.TrimRight(segment, "0123456789")
		if len(trimmed) >= 2 {
			segments[i] = trimmed
		}
	}
	// A marker must be whole segments joined ("card"+"number",
	// "verification"+"code", "otp"), never letters glued inside
	// a longer word ("hotpot" is not an OTP field).
	joined := map[string]bool{}
	for i := range segments {
		acc := ""
		for j := i; j < len(segments) && j < i+3; j++ {
			acc += segments[j]
			joined[acc] = true
		}
	}
	for _, probe := range []struct {
		category string
		markers  []string
	}{
		{"national-id", []string{"ssn", "socialsecurity", "nationalid",
			"taxid", "passportnumber", "passportno", "cnic", "aadhaar"}},
		{"payment-card", []string{"cardnumber", "ccnumber", "creditcard",
			"debitcard", "cardno", "cvv", "cvc", "cardcsc", "securitycode",
			"cardexpiry", "ccexpiry", "cardexp", "ccexp"}},
		{"bank", []string{"iban", "bankaccount", "accountnumber",
			"routingnumber", "sortcode"}},
		{"one-time-code", []string{"otp", "onetimecode", "verificationcode",
			"authcode", "smscode", "totp", "mfacode"}},
	} {
		for _, marker := range probe.markers {
			if joined[marker] {
				return probe.category
			}
		}
	}
	return ""
}

// hintSegments splits a name/id into lower-case alphanumeric
// segments, breaking camelCase transitions too.
func hintSegments(s string) []string {
	s = foldExtraString(s)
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

// attrValue extracts an attribute value from a tag's
// attribute text (or a whole tag). Kept for direct
// callers; parsing is exact-name, first-duplicate-wins,
// entity-decoded (see parseAttrs), so data-autocomplete
// never matches autocomplete and lookalikes inside a
// quoted title are inert.
func attrValue(tag, name string) (string, bool) {
	v, ok := parseAttrs(tag)[name]
	return v, ok
}

// parseAttrs returns a tag's attributes, first occurrence
// winning as in HTML parsing, values entity-decoded as
// browsers decode them before use. Presence of a bare
// attribute is recorded with an empty value. Quoted
// values are consumed whole, so attribute lookalikes
// inside a quoted title stay inert (hardening
// 2026-12-16), and an attribute glued to the previous
// quoted value with no separating space is recovered
// the way browsers recover it (review 2026-12-29b).
func parseAttrs(tag string) map[string]string {
	attrs := map[string]string{}
	i := 0
	if i < len(tag) && tag[i] == '<' {
		// Skip "<name" (or "</name").
		i++
		if i < len(tag) && tag[i] == '/' {
			i++
		}
		for i < len(tag) && !isAttrSpace(tag[i]) && tag[i] != '/' && tag[i] != '>' {
			i++
		}
	}
	for i < len(tag) {
		for i < len(tag) && (isAttrSpace(tag[i]) || tag[i] == '/') {
			i++
		}
		if i >= len(tag) || tag[i] == '>' {
			break
		}
		if !(tag[i] >= 'a' && tag[i] <= 'z' || tag[i] >= 'A' && tag[i] <= 'Z') {
			i++ // stray byte: always progress
			continue
		}
		start := i
		for i < len(tag) && (tag[i] >= 'a' && tag[i] <= 'z' ||
			tag[i] >= 'A' && tag[i] <= 'Z' ||
			tag[i] >= '0' && tag[i] <= '9' ||
			tag[i] == ':' || tag[i] == '_' || tag[i] == '-') {
			i++
		}
		name := strings.ToLower(tag[start:i])
		for i < len(tag) && isAttrSpace(tag[i]) {
			i++
		}
		value := ""
		if i < len(tag) && tag[i] == '=' {
			i++
			for i < len(tag) && isAttrSpace(tag[i]) {
				i++
			}
			if i < len(tag) && (tag[i] == '"' || tag[i] == '\'') {
				quote := tag[i]
				i++
				vstart := i
				for i < len(tag) && tag[i] != quote {
					i++
				}
				value = tag[vstart:i]
				if i < len(tag) {
					i++
				}
			} else {
				vstart := i
				for i < len(tag) && !isAttrSpace(tag[i]) && tag[i] != '>' {
					i++
				}
				value = tag[vstart:i]
			}
		}
		if _, dup := attrs[name]; !dup {
			attrs[name] = html.UnescapeString(value)
		}
	}
	return attrs
}

func isAttrSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}

// noscript is raw text when scripting is enabled
// (review 2026-12-29), as in the sibling guards.
var nonExecutableOpenRe = regexp.MustCompile(`(?is)<(script|style|textarea|title|xmp|iframe|noembed|noframes|noscript|template|plaintext)(?:[\t\n\f\r /](?:[^>"']|"[^"]*"|'[^']*')*)?>`)

// stripNonExecutable removes element content a browser does
// not parse as document markup: script/style/textarea/title
// text, template contents (nested templates included), and
// everything after <plaintext>. An unclosed element swallows
// the rest, as in a browser (wave 38).
func stripNonExecutable(body string) string {
	var out strings.Builder
	pos := 0
	for pos < len(body) {
		loc := nonExecutableOpenRe.FindStringSubmatchIndex(body[pos:])
		if loc == nil {
			out.WriteString(body[pos:])
			break
		}
		start, openEnd := pos+loc[0], pos+loc[1]
		name := strings.ToLower(body[pos+loc[2] : pos+loc[3]])
		out.WriteString(body[pos:start])
		if name == "plaintext" {
			return out.String()
		}
		closeRe := regexcache.MustCompile(`(?is)</` + name + `\s*>`)
		end := -1
		if name == "template" {
			depth := 1
			scan := openEnd
			for scan < len(body) {
				openLoc := nonExecutableOpenRe.FindStringSubmatchIndex(body[scan:])
				closeLoc := closeRe.FindStringIndex(body[scan:])
				if closeLoc == nil {
					break
				}
				if openLoc != nil && openLoc[0] < closeLoc[0] &&
					strings.EqualFold(body[scan+openLoc[2]:scan+openLoc[3]], "template") {
					depth++
					scan += openLoc[1]
					continue
				}
				depth--
				scan += closeLoc[1]
				if depth == 0 {
					end = scan
					break
				}
			}
		} else if closeLoc := closeRe.FindStringIndex(body[openEnd:]); closeLoc != nil {
			end = openEnd + closeLoc[1]
		}
		if end < 0 {
			return out.String()
		}
		pos = end
	}
	return out.String()
}

// cleanLabel collapses whitespace/control runs so a label
// cannot split aggregation by padding or inject lines.
func cleanLabel(s string) string {
	return strings.Join(strings.FieldsFunc(foldExtraString(s), func(r rune) bool {
		return r <= ' ' || r == 0x7f || unicode.IsSpace(r) ||
			unicode.Is(unicode.Cf, r)
	}), " ")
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

// disabledFieldset is one disabled <fieldset> span with
// its first-legend span (-1 when none): controls inside
// are disabled except inside that legend (wave 21).
type disabledFieldset struct {
	start, end             int
	legendStart, legendEnd int
}

var fieldsetLegendRe = regexp.MustCompile(`(?is)<(/?)(fieldset|legend)((?:[\t\n\f\r /](?:[^>"']|"[^"]*"|'[^']*')*)?)>`)

// disabledFieldsetSpans scans fieldset/legend nesting.
// A legend counts as the exempt first legend when it
// opens directly inside the fieldset frame; unclosed
// elements extend to the end of the body.
func disabledFieldsetSpans(body string) []disabledFieldset {
	type frame struct {
		name       string
		start      int
		disabled   bool
		legendSeen bool
		legend     [2]int
		parent     *frame
	}
	var stack []*frame
	var out []disabledFieldset
	closeFrame := func(fr *frame, end int) {
		if fr.name == "legend" && fr.parent != nil {
			fr.parent.legend[1] = end
		}
		if fr.name == "fieldset" && fr.disabled {
			out = append(out, disabledFieldset{fr.start, end, fr.legend[0], fr.legend[1]})
		}
	}
	for _, m := range fieldsetLegendRe.FindAllStringSubmatchIndex(body, -1) {
		closing := m[3] > m[2]
		name := strings.ToLower(body[m[4]:m[5]])
		if !closing {
			fr := &frame{name: name, start: m[0], legend: [2]int{-1, -1}}
			if name == "fieldset" {
				_, fr.disabled = parseAttrs(body[m[6]:m[7]])["disabled"]
			} else if len(stack) > 0 {
				if top := stack[len(stack)-1]; top.name == "fieldset" && !top.legendSeen {
					top.legendSeen = true
					top.legend[0] = m[0]
					fr.parent = top
				}
			}
			stack = append(stack, fr)
			continue
		}
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i].name == name {
				for _, fr := range stack[i:] {
					closeFrame(fr, m[1])
				}
				stack = stack[:i]
				break
			}
		}
	}
	for _, fr := range stack {
		closeFrame(fr, len(body))
	}
	return out
}

func inDisabledFieldset(spans []disabledFieldset, pos int) bool {
	for _, s := range spans {
		if pos >= s.start && pos < s.end &&
			!(s.legendStart >= 0 && pos >= s.legendStart && pos < s.legendEnd) {
			return true
		}
	}
	return false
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
		seg = cleanLabel(seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, foldSegmentReview(seg))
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
