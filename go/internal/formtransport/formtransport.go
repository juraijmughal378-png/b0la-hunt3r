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
// Only real form elements judge: raw-text, template and
// quoted-attribute shapes are inert, form ownership and
// <base href> resolution follow the browser (wave 39).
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

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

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

// inputRe extracts field tags from inner HTML for the
// direct fieldClass helper; Analyze scans real elements
// with scanTags instead.
var inputRe = regexp.MustCompile(`(?is)<(?:input|textarea|select)\b(?:[^>\"']|\"[^\"]*\"|'[^']*')*>`)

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
	// Scrub every rendered field (2026-12-25 guard
	// sample 4): a hand-built entry must not leak a
	// secret-shaped method, template, identity or shape,
	// nor mint an unbounded/negative Detail line.
	e.Method = normalizeMethod(e.Method)
	e.Template = scrubTemplateDetail(e.Template)
	if e.Hits < 0 {
		e.Hits = 0
	}
	seenStatus := map[int]bool{}
	cleanStatuses := []int{}
	for _, s := range e.Statuses {
		if s >= 100 && s <= 599 && !seenStatus[s] {
			seenStatus[s] = true
			cleanStatuses = append(cleanStatuses, s)
			if len(cleanStatuses) == 64 {
				break
			}
		}
	}
	e.Statuses = cleanStatuses
	seen := map[string]bool{}
	cleanIDs := []string{}
	for _, id := range e.Identities {
		if cleaned := normalizeLabel(id); cleaned != "" && !seen[cleaned] {
			seen[cleaned] = true
			cleanIDs = append(cleanIDs, cleaned)
			if len(cleanIDs) == 64 {
				break
			}
		}
	}
	cleanShapes := []string{}
	for _, shape := range e.Shapes {
		cleanShapes = append(cleanShapes, scrubShape(shape))
		if len(cleanShapes) == 64 {
			break
		}
	}
	ids := strings.Join(cleanIDs, ", ")
	shapes := strings.Join(cleanShapes, ", ")
	switch e.Verdict {
	case VerdictSensitiveOverHTTP:
		return signalOnlyDetail(fmt.Sprintf("%s %s carries a sensitive form posting over http (%s) — secrets in cleartext; %d hit(s), identities %s, statuses %v — signal only: confirm the action is really http in production; fix if confirmed: post to https only",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	case VerdictSensitiveViaGET:
		return signalOnlyDetail(fmt.Sprintf("%s %s carries a sensitive form using GET (%s) — secrets land in the URL, logs and Referer headers; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: use POST over https",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	case VerdictCrossOriginSensitive:
		return signalOnlyDetail(fmt.Sprintf("%s %s carries a sensitive form posting cross-origin (%s) — submission handed to another origin; %d hit(s), identities %s, statuses %v — signal only: a payment processor may be deliberate; fix if not: post same-origin",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	case VerdictCrossOrigin:
		return signalOnlyDetail(fmt.Sprintf("%s %s carries a plain form posting cross-origin (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	case VerdictHTTPForm:
		return signalOnlyDetail(fmt.Sprintf("%s %s carries a plain form over http (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	case VerdictHTTPSPost:
		return signalOnlyDetail(fmt.Sprintf("%s %s carries a same-origin https POST form (%s) — the good shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	default:
		return signalOnlyDetail(fmt.Sprintf("%s %s carries an unjudged formtransport verdict (%s) — no form shape is claimed for it; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses))
	}
}

// Analyze inventories form transport shapes in served
// HTML, loud first, then method, template and verdict.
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
		method := normalizeMethod(ex.Method)
		// Origin scopes grouping (2026-12-25 guard sample
		// 4): the template is path-only, so the same path
		// on different origins must not pool hits or
		// identities. The key is never rendered.
		origin := originKey(ex.URL)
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
		if label := normalizeLabel(ex.IdentityLabel); label != "" {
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
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		lowerBody := asciiLower(body)
		if !strings.Contains(lowerBody, "<form") &&
			!strings.Contains(lowerBody, "srcdoc") {
			continue
		}
		template := templateOf(ex.URL)
		forms, baseHref := collectForms(body)
		for _, form := range forms {
			method := formMethod(form.attrs["method"])
			class := fieldClassOf(form.fields)
			// The form's own submission, plus one per enabled
			// submit control carrying formaction/formmethod
			// overrides (hardening 2026-12-16): a safe form
			// with a formaction to http is not a safe form.
			// A dialog form does not submit itself, but a
			// submit control whose formmethod replaces
			// dialog submits for real, so only the form's
			// own submission is dropped (hardening
			// 2026-12-29).
			type submission struct{ method, action string }
			subs := []submission{}
			if method != "dialog" {
				subs = append(subs, submission{method, form.attrs["action"]})
			}
			for _, cattrs := range form.overrides {
				sub := submission{method, form.attrs["action"]}
				if action, ok := cattrs["formaction"]; ok {
					sub.action = action
				}
				if fmethod, ok := cattrs["formmethod"]; ok {
					sub.method = formMethod(fmethod)
				}
				if sub.method == "dialog" {
					continue
				}
				subs = append(subs, sub)
			}
			formBase := baseHref
			if form.base != "" {
				formBase = form.base
			}
			for _, sub := range subs {
				judgeSubmission(ex, template, page, formBase,
					sub.method, sub.action, class, add)
			}
		}
	}

	type ranked struct {
		entry  Entry
		origin string
	}
	rankedOut := make([]ranked, 0, len(groups))
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		rankedOut = append(rankedOut, ranked{g.entry, g.origin})
	}
	sort.Slice(rankedOut, func(i, j int) bool {
		a, b := rankedOut[i], rankedOut[j]
		if a.entry.Loud != b.entry.Loud {
			return a.entry.Loud
		}
		if a.entry.Method != b.entry.Method {
			return a.entry.Method < b.entry.Method
		}
		if a.entry.Template != b.entry.Template {
			return a.entry.Template < b.entry.Template
		}
		if a.entry.Verdict != b.entry.Verdict {
			return a.entry.Verdict < b.entry.Verdict
		}
		return a.origin < b.origin
	})
	out := make([]Entry, 0, len(rankedOut))
	for _, r := range rankedOut {
		out = append(out, r.entry)
	}
	return out
}

// formInfo is one real form element with its owned fields
// and submit-override controls.
type formInfo struct {
	attrs     map[string]string
	fields    []map[string]string
	overrides []map[string]string
	// base is the <base href> of the srcdoc document
	// this form lives in (2026-12-29c), "" for a
	// top-level form or a srcdoc form with no own base.
	base string
}

// collectForms scans real elements only (comments, raw
// text, template content and quoted attribute shapes are
// inert, wave 39) and resolves form ownership the way a
// browser does: a nested <form> start is ignored, a
// control's form= attribute reassigns it to the first form
// with that id (or to no form), controls inside a disabled
// fieldset are not submitted (first-legend content
// excepted), and the first <base href> is returned for
// action resolution.
func collectForms(body string) ([]*formInfo, string) {
	return collectFormsDepth(body, 0)
}

// collectFormsDepth also collects forms from iframe
// srcdoc documents (2026-12-29b): a srcdoc frame is a
// real document whose forms submit, entity-decoded by
// the attribute parser. Nesting is depth-capped.
func collectFormsDepth(body string, depth int) ([]*formInfo, string) {
	var forms []*formInfo
	var open *formInfo
	baseHref := ""
	baseSeen := false
	type control struct {
		tag              string
		attrs            map[string]string
		ancestor         *formInfo
		fieldsetDisabled bool
	}
	var controls []control
	type fieldsetFrame struct {
		disabled, legendSeen, inLegend bool
	}
	var fieldsets []fieldsetFrame
	fieldsetDisabled := func() bool {
		for _, f := range fieldsets {
			if f.disabled && !f.inLegend {
				return true
			}
		}
		return false
	}
	scanTags(body, func(tag htmlTag) {
		if tag.closing {
			switch tag.name {
			case "form":
				open = nil
			case "fieldset":
				if len(fieldsets) > 0 {
					fieldsets = fieldsets[:len(fieldsets)-1]
				}
			case "legend":
				if len(fieldsets) > 0 {
					fieldsets[len(fieldsets)-1].inLegend = false
				}
			}
			return
		}
		switch tag.name {
		case "iframe":
			if srcdoc, ok := tag.attrs["srcdoc"]; ok && depth < 3 {
				subForms, subBase := collectFormsDepth(srcdoc, depth+1)
				for _, f := range subForms {
					if f.base == "" {
						f.base = subBase
					}
				}
				forms = append(forms, subForms...)
			}
		case "base":
			if !baseSeen {
				if href, ok := tag.attrs["href"]; ok {
					baseHref, baseSeen = href, true
				}
			}
		case "form":
			if open == nil {
				open = &formInfo{attrs: tag.attrs}
				forms = append(forms, open)
			}
		case "fieldset":
			_, disabled := tag.attrs["disabled"]
			fieldsets = append(fieldsets, fieldsetFrame{disabled: disabled})
		case "legend":
			if len(fieldsets) > 0 {
				top := &fieldsets[len(fieldsets)-1]
				if !top.legendSeen {
					top.legendSeen, top.inLegend = true, true
				}
			}
		case "input", "textarea", "select", "button":
			controls = append(controls, control{
				tag: tag.name, attrs: tag.attrs, ancestor: open,
				fieldsetDisabled: fieldsetDisabled(),
			})
		}
	})
	byID := map[string]*formInfo{}
	for _, form := range forms {
		if id := form.attrs["id"]; id != "" {
			if _, dup := byID[id]; !dup {
				byID[id] = form
			}
		}
	}
	for _, c := range controls {
		owner := c.ancestor
		if formAttr, ok := c.attrs["form"]; ok {
			owner = byID[formAttr] // nil when unmatched
		}
		if owner == nil || c.fieldsetDisabled {
			continue
		}
		if _, disabled := c.attrs["disabled"]; disabled {
			continue
		}
		if c.tag != "button" {
			owner.fields = append(owner.fields, c.attrs)
		}
		if isSubmitControl(c.tag, c.attrs) {
			if _, ok := c.attrs["formaction"]; ok {
				owner.overrides = append(owner.overrides, c.attrs)
			} else if _, ok := c.attrs["formmethod"]; ok {
				owner.overrides = append(owner.overrides, c.attrs)
			}
		}
	}
	return forms, baseHref
}

// isSubmitControl judges submit-ness with enumerated type
// values untrimmed: a <button> with a missing or invalid
// type submits; an <input> only as submit/image.
func isSubmitControl(tag string, attrs map[string]string) bool {
	typ := strings.ToLower(attrs["type"])
	if tag == "button" {
		return typ != "button" && typ != "reset" && typ != "menu"
	}
	return typ == "submit" || typ == "image"
}

// formMethod normalises an enumerated method value:
// case-insensitive but NOT trimmed (" post " is invalid
// and submits as GET, wave 39); missing or invalid
// defaults to GET.
func formMethod(v string) string {
	switch strings.ToLower(v) {
	case "post":
		return "post"
	case "dialog":
		return "dialog"
	default:
		return "get"
	}
}

// specialSchemeRef applies WHATWG handling of opaque
// special-scheme references: https:host/path from an http
// page names an authority, while https:path from an https
// page is a relative path. Returns nil when unparseable.
func specialSchemeRef(page, u *url.URL) *url.URL {
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host != "" {
		return u
	}
	rest := u.Opaque
	if rest == "" {
		rest = u.Path
		if rest == "" || strings.HasPrefix(rest, "//") {
			return u
		}
		if strings.EqualFold(scheme, page.Scheme) {
			return u
		}
		rest = strings.TrimPrefix(rest, "/")
	} else if strings.EqualFold(scheme, page.Scheme) {
		return &url.URL{Path: rest, RawQuery: u.RawQuery, Fragment: u.Fragment}
	}
	authority := scheme + "://" + rest
	if u.RawQuery != "" {
		authority += "?" + u.RawQuery
	}
	if u.Fragment != "" {
		authority += "#" + u.Fragment
	}
	parsed, err := url.Parse(authority)
	if err != nil {
		return nil
	}
	return parsed
}

type addFunc func(ex models.Exchange, template, verdict string, loud bool, shape string)

func judgeSubmission(ex models.Exchange, template string, page *url.URL,
	baseHref, method, action, class string, add addFunc) {
	ref, err := url.Parse(normalizeRef(action))
	if err != nil {
		return
	}
	ref = specialSchemeRef(page, ref)
	if ref == nil {
		return
	}
	// A relative action resolves against the document base;
	// an empty action posts to the page itself.
	if ref.Scheme == "" && ref.Host == "" && baseHref != "" &&
		normalizeRef(action) != "" {
		if b, err := url.Parse(normalizeRef(baseHref)); err == nil {
			if base := page.ResolveReference(b); base.Host != "" &&
				(base.Scheme == "http" || base.Scheme == "https") {
				resolved := base.ResolveReference(ref)
				ref = resolved
			}
		}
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
// form's inner HTML (kept for direct callers/tests).
func fieldClass(inner string) string {
	var fields []map[string]string
	for _, input := range inputRe.FindAllString(inner, -1) {
		fields = append(fields, parseAttrs(input))
	}
	return fieldClassOf(fields)
}

// fieldClassOf classifies the most sensitive owned field:
// password, payment, otp, secret, or plain. Field names
// are inspected but never recorded. Enumerated type values
// are not trimmed (" password " is a text field, wave 39);
// a CSRF-token field is not a secret.
func fieldClassOf(fields []map[string]string) string {
	best := "plain"
	rank := map[string]int{"plain": 0, "secret": 1, "otp": 2,
		"payment": 3, "password": 4}
	for _, attrs := range fields {
		if _, disabled := attrs["disabled"]; disabled {
			continue // not submitted
		}
		class := "plain"
		typ := strings.ToLower(attrs["type"])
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
		csrf := false
		for _, seg := range segments {
			if strings.HasPrefix(seg, "csrf") || seg == "authenticity" {
				csrf = true
			}
		}
		switch {
		case typ == "password" || token == "current-password" ||
			token == "new-password":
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
		case !csrf && has("secret", "token", "apikey", "privatekey",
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
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return foldLabelRune(r)
		}, seg)
		if seg == "" {
			continue
		}
		if containsSecretShape(seg) {
			parts = append(parts, "{redacted}")
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else if folded, ok := reviewIDSegment(seg); ok {
			parts = append(parts, folded)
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

// asciiFields splits on HTML ASCII whitespace only; NBSP
// and other unicode spaces do not separate tokens.
func asciiFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\f' || r == '\r'
	})
}

// normalizeRef applies the URL cleanups browsers perform
// before parsing: tab/LF/CR removed everywhere, leading
// and trailing C0 controls/space trimmed, and backslashes
// read as slashes in special-scheme and protocol-relative
// references (https:\\host, \\host).
func normalizeRef(ref string) string {
	ref = wsStripReplacer.Replace(ref)
	ref = strings.Trim(ref, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	lower := strings.ToLower(ref)
	special := strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:")
	if special {
		// Review 2026-12-28: extra slashes after a
		// special scheme still name the authority
		// (https:////evil.example.test/x posts there).
		if i := strings.Index(ref, "://"); i >= 0 {
			rest := strings.TrimLeft(ref[i+3:], "/\\")
			ref = ref[:i+3] + rest
		}
	}
	if len(ref) >= 2 && (ref[0] == '/' || ref[0] == '\\') && (ref[1] == '/' || ref[1] == '\\') {
		special = true
		// Review 2026-12-28b: any run of extra slashes
		// or backslashes still names the authority
		// (///evil.example.test/x, like ////…).
		rest := strings.TrimLeft(ref[2:], "/\\")
		ref = "//" + rest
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

// originRelation classifies ref against page: same-origin,
// cross-origin, or "" when unparseable/opaque.
func originRelation(page, ref *url.URL) string {
	if ref.Host == "" {
		return "same-origin"
	}
	// Canonical hostnames fold trailing dots and WHATWG
	// IPv4/IPv6 spellings; effective ports fold defaults.
	if strings.EqualFold(page.Scheme, ref.Scheme) &&
		canonicalHostname(page.Hostname()) ==
			canonicalHostname(ref.Hostname()) &&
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

// normalizeLabel folds an identity label for aggregation
// (2026-12-25 guard sample 4): disguised spellings
// (math/circled/homoglyph/fullwidth) and case fold to one
// identity, control/format characters drop so a label
// cannot inject detail lines, and a secret/email-shaped
// or over-long label redacts with a hash suffix so
// distinct labels stay distinct records.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || isFormatRune(r) {
			return -1
		}
		return foldLabelRune(r)
	}, label)
	label = strings.ToLower(strings.Join(strings.Fields(label), " "))
	if label == "" {
		return ""
	}
	if containsSecretShape(label) || len([]rune(label)) > 64 {
		return redactedHash(label)
	}
	return label
}

func isFormatRune(r rune) bool {
	return r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e ||
		r >= 0x2060 && r <= 0x2064 || r >= 0x2066 && r <= 0x2069 ||
		r >= 0xfe00 && r <= 0xfe0f || r == 0xfeff || r == 0x00ad
}

// normalizeMethod folds a method for aggregation
// (2026-12-25 guard sample 4): disguised spellings fold,
// whitespace/control/format characters drop, and a
// secret-shaped, over-long or non-method-shaped value
// redacts whole.
func normalizeMethod(method string) string {
	if containsSecretShape(method) {
		return "{redacted}"
	}
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || isFormatRune(r) {
			return -1
		}
		return foldLabelRune(r)
	}, method)
	method = strings.ToUpper(method)
	if len(method) > 32 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}
