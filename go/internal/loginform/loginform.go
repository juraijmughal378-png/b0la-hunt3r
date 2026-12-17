// Package loginform inventories credential-form shapes
// in recorded HTML responses: password fields and the
// forms that carry them.
//
// Why it matters: the login form is where credentials
// are most exposed. A form posting to http sends the
// password in cleartext; a GET form puts it in the URL,
// where it lands in logs, history and Referer headers;
// an https page whose form action downgrades to http
// breaks the transport promise the padlock made.
// Autocomplete left enabled on password fields is a
// smaller, older concern, inventoried quiet.
//
// Verdicts:
//   - loginform_password_over_http (loud): password form
//     whose effective action is http (page or action).
//   - loginform_password_via_get (loud): password form
//     with method GET (or no method — GET is the HTML
//     default).
//   - loginform_action_downgrade (loud): https page,
//     form action explicitly http (also counted in
//     password_over_http when a password field is
//     present; this verdict covers any form).
//   - loginform_cross_origin_action (loud): password
//     form posting to a different host than the page —
//     credential-harvesting / misconfigured-SSO shape
//     (panel review 2026-12-12).
//   - loginform_script_action (loud): password form whose
//     action is a javascript:/data:/vbscript: URI.
//   - loginform_autocomplete_on (quiet): password input
//     without autocomplete="off"/"new-password"/
//     "current-password".
//   - loginform_password_form (quiet): password forms
//     observed with none of the above — inventory so
//     coverage is visible.
//
// Form action hosts are recorded; field values never
// exist in HTML and none are read. Signals, not
// findings: a lab page on loopback http is deliberate.
package loginform

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictPasswordOverHTTP  = "loginform_password_over_http"
	VerdictPasswordViaGET    = "loginform_password_via_get"
	VerdictActionDowngrade   = "loginform_action_downgrade"
	VerdictCrossOriginAction = "loginform_cross_origin_action"
	VerdictScriptAction      = "loginform_script_action"
	VerdictAutocompleteOn    = "loginform_autocomplete_on"
	VerdictPasswordForm      = "loginform_password_form"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated loginform signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Hosts      []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	hosts := strings.Join(e.Hosts, ", ")
	switch e.Verdict {
	case VerdictPasswordOverHTTP:
		return fmt.Sprintf("%s %s carries a password form whose action resolves to http (%s) — credentials in cleartext; %d hit(s), identities %s, statuses %v — signal only: loopback labs are deliberate; fix if confirmed: serve and post the form over https only",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictPasswordViaGET:
		return fmt.Sprintf("%s %s carries a password form submitted via GET — credentials land in URLs, logs and history; %d hit(s), identities %s, statuses %v — signal only: confirm the field is really a credential; fix if confirmed: POST over https",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictActionDowngrade:
		return fmt.Sprintf("%s %s is https but a form action downgrades to http (%s); %d hit(s), identities %s, statuses %v — signal only: confirm production scheme; fix if confirmed: https form actions and upgrade-insecure-requests",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginAction:
		return fmt.Sprintf("%s %s carries a password form posting cross-origin (%s) — credential-harvesting or misconfigured-SSO shape; %d hit(s), identities %s, statuses %v — signal only: federated login may be deliberate; fix if not: post credentials only to the page origin",
			e.Method, e.Template, hosts, e.Hits, ids, e.Statuses)
	case VerdictScriptAction:
		return fmt.Sprintf("%s %s carries a password form whose action is a script/data URI — submission executes attacker-chosen script in page origin instead of posting to a server; %d hit(s), identities %s, statuses %v — signal only: confirm the handler is first-party; fix if confirmed: post to an https endpoint and bind handlers in script",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictAutocompleteOn:
		return fmt.Sprintf("%s %s has a password field without autocomplete restrictions; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries a password form with no downgrade shapes observed; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories credential-form shapes in served
// HTML responses, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		hosts      map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, host string) {
		method := normalizeMethod(ex.Method)
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				hosts:      map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[normalizeLabel(ex.IdentityLabel)] = true
		g.statuses[ex.Status] = true
		if host != "" {
			g.hosts[host] = true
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
		page, err := parsePageURL(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		httpsPage := strings.EqualFold(page.Scheme, "https")
		for _, form := range collectForms(body) {
			// Effective submissions: the form default plus
			// each enabled submitter override.
			type submission struct{ method, action string }
			subs := []submission{{form.attrs["method"], form.attrs["action"]}}
			for _, sub := range form.submitters {
				_, hasAction := sub.attrs["formaction"]
				_, hasMethod := sub.attrs["formmethod"]
				if !hasAction && !hasMethod {
					continue
				}
				m, a := form.attrs["method"], form.attrs["action"]
				if hasMethod {
					m = sub.attrs["formmethod"]
				}
				if hasAction {
					a = sub.attrs["formaction"]
				}
				subs = append(subs, submission{m, a})
			}
			hasPassword := false
			autocompleteOn := false
			for _, input := range form.inputs {
				if _, disabled := input.attrs["disabled"]; disabled {
					continue
				}
				if !strings.EqualFold(input.attrs["type"], "password") {
					continue
				}
				hasPassword = true
				if !autocompleteRestricted(form.attrs, input.attrs) {
					autocompleteOn = true
				}
			}
			verdicts := map[string]string{} // verdict -> host
			anySubmission := false
			for _, sub := range subs {
				method := formMethod(sub.method)
				if method == "DIALOG" {
					continue // closes a dialog, submits nothing
				}
				anySubmission = true
				action := resolveAction(page, form.base, sub.action)
				if action == nil {
					continue
				}
				actionHost := canonicalHostname(action.Hostname())
				scheme := strings.ToLower(action.Scheme)
				// Loopback http is a secure context and never
				// leaves the machine: not cleartext/downgrade
				// loud (cross-origin below still applies).
				loopbackHTTP := scheme == "http" && isLoopbackHostname(actionHost)
				if httpsPage && scheme == "http" && !loopbackHTTP {
					verdicts[VerdictActionDowngrade] = actionHost
				}
				if !hasPassword {
					continue
				}
				switch {
				case scheme == "javascript" || scheme == "data" || scheme == "vbscript":
					verdicts[VerdictScriptAction] = ""
				case scheme == "http" && !loopbackHTTP:
					verdicts[VerdictPasswordOverHTTP] = actionHost
				}
				if method == "GET" {
					if _, ok := verdicts[VerdictPasswordViaGET]; !ok {
						verdicts[VerdictPasswordViaGET] = actionHost
					}
				}
				if action.Host != "" && !sameHostPort(page, action) {
					verdicts[VerdictCrossOriginAction] = actionHost
				}
			}
			if !anySubmission {
				continue
			}
			if !hasPassword {
				if host, ok := verdicts[VerdictActionDowngrade]; ok {
					add(ex, template, VerdictActionDowngrade, true, host)
				}
				continue
			}
			flagged := false
			for _, verdict := range []string{
				VerdictPasswordOverHTTP, VerdictPasswordViaGET,
				VerdictActionDowngrade, VerdictCrossOriginAction,
				VerdictScriptAction,
			} {
				if host, ok := verdicts[verdict]; ok {
					add(ex, template, verdict, true, host)
					flagged = true
				}
			}
			if autocompleteOn {
				add(ex, template, VerdictAutocompleteOn, false, "")
			}
			if !flagged {
				host := canonicalHostname(page.Hostname())
				if action := resolveAction(page, form.base, form.attrs["action"]); action != nil {
					host = canonicalHostname(action.Hostname())
				}
				add(ex, template, VerdictPasswordForm, false, host)
			}
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Hosts = sortedKeys(g.hosts)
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

// resolve parses a form action against the page URL; an
// empty action posts back to the page itself. Browser URL
// cleanup applies (tab/newline removal, backslash
// authorities for special schemes, leading C0 controls).
func resolve(page *url.URL, action string) *url.URL {
	action = cleanURLRef(action)
	if action == "" {
		return page
	}
	ref, err := parsePageURL(action)
	if err != nil {
		return nil
	}
	return page.ResolveReference(ref)
}

// resolveAction resolves an action against the document
// base (first <base href>) when present; an empty action
// still posts to the document URL itself.
func resolveAction(page *url.URL, base, action string) *url.URL {
	if cleanURLRef(action) == "" {
		return page
	}
	if base != "" {
		if baseURL := resolve(page, base); baseURL != nil {
			return resolve(baseURL, action)
		}
	}
	return resolve(page, action)
}

// formMethod normalises the enumerated method attribute:
// post/dialog keep their meaning, get and every invalid
// value submit as GET (the HTML invalid-value default).
func formMethod(raw string) string {
	// Enumerated attributes are not trimmed: " post " is an
	// invalid value and submits as GET.
	switch strings.ToLower(raw) {
	case "post":
		return "POST"
	case "dialog":
		return "DIALOG"
	default:
		return "GET"
	}
}

// sameHostPort compares canonical hostnames and effective
// ports, so an explicit default port or trailing dot is
// the same origin host.
func sameHostPort(page, action *url.URL) bool {
	if canonicalHostname(page.Hostname()) != canonicalHostname(action.Hostname()) {
		return false
	}
	return effectivePort(page) == effectivePort(action)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		// Strip leading zeros: :0443 is port 443.
		return strings.TrimLeft(p, "0")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// autocompleteRestricted reports whether the password
// field carries an autocomplete restriction, as a token
// list ("section-blue current-password") or inherited
// form-level autocomplete="off".
func autocompleteRestricted(formAttrs, inputAttrs map[string]string) bool {
	raw, ok := inputAttrs["autocomplete"]
	if !ok {
		return strings.EqualFold(strings.TrimSpace(formAttrs["autocomplete"]), "off")
	}
	for _, tok := range strings.Fields(strings.ToLower(raw)) {
		switch tok {
		case "off", "new-password", "current-password":
			return true
		}
	}
	return false
}

// collectedForm is one real form element with its
// associated inputs and submitters.
type collectedForm struct {
	attrs      map[string]string
	base       string
	inputs     []htmlTag
	submitters []htmlTag
}

// collectForms scans real elements as a browser builds
// them: a nested <form> start is ignored while a form is
// open, an unclosed form runs to EOF, and form="id"
// associates a control with its named form wherever it
// sits. Comments, templates and raw-text content are
// inert (see htmlscan.go).
func collectForms(body string) []*collectedForm {
	var forms []*collectedForm
	byID := map[string]*collectedForm{}
	var open *collectedForm
	base := ""
	baseSet := false
	// Fieldset/legend stack: a control inside a disabled
	// fieldset is disabled, except inside its first legend
	// child (the HTML legend exception).
	type fieldsetState struct {
		disabled   bool
		legendSeen bool
	}
	type frame struct {
		name      string
		fieldset  *fieldsetState
		exemptFor *fieldsetState
	}
	var stack []*frame
	voidElements := map[string]bool{
		"input": true, "base": true, "br": true, "hr": true,
		"img": true, "meta": true, "link": true, "area": true,
		"col": true, "embed": true, "source": true,
		"track": true, "wbr": true,
	}
	disabledNow := func() bool {
		for _, fr := range stack {
			if fr.fieldset == nil || !fr.fieldset.disabled {
				continue
			}
			exempt := false
			for _, inner := range stack {
				if inner.exemptFor == fr.fieldset {
					exempt = true
				}
			}
			if !exempt {
				return true
			}
		}
		return false
	}
	type orphan struct {
		tag     htmlTag
		submit  bool
		formRef string
	}
	var orphans []orphan
	attach := func(tag htmlTag, submit bool) {
		if ref, ok := tag.attrs["form"]; ok {
			orphans = append(orphans, orphan{tag, submit, ref})
			return
		}
		if open == nil {
			return
		}
		if submit {
			open.submitters = append(open.submitters, tag)
		} else {
			open.inputs = append(open.inputs, tag)
		}
	}
	scanTags(body, func(tag htmlTag) {
		if tag.closing {
			for i := len(stack) - 1; i >= 0; i-- {
				if stack[i].name == tag.name {
					stack = stack[:i]
					break
				}
			}
		} else if !voidElements[tag.name] {
			fr := &frame{name: tag.name}
			if tag.name == "fieldset" {
				_, disabled := tag.attrs["disabled"]
				fr.fieldset = &fieldsetState{disabled: disabled}
			}
			if tag.name == "legend" && len(stack) > 0 {
				if parent := stack[len(stack)-1]; parent.fieldset != nil &&
					!parent.fieldset.legendSeen {
					parent.fieldset.legendSeen = true
					fr.exemptFor = parent.fieldset
				}
			}
			stack = append(stack, fr)
		}
		if !tag.closing && disabledNow() {
			// Ancestor fieldset disables this control; the
			// legend frame itself is exempt via disabledNow.
			if tag.name == "input" || tag.name == "button" {
				tag.attrs["disabled"] = ""
			}
		}
		switch {
		case tag.closing:
			if tag.name == "form" {
				open = nil
			}
		case tag.name == "base":
			if !baseSet {
				if href, ok := tag.attrs["href"]; ok {
					base, baseSet = href, true
				}
			}
		case tag.name == "form":
			if open != nil {
				return // nested form start is ignored
			}
			open = &collectedForm{attrs: tag.attrs}
			forms = append(forms, open)
			if id := tag.attrs["id"]; id != "" {
				if _, dup := byID[id]; !dup {
					byID[id] = open
				}
			}
		case tag.name == "input":
			attach(tag, false)
			switch strings.ToLower(tag.attrs["type"]) {
			case "submit", "image":
				if _, disabled := tag.attrs["disabled"]; !disabled {
					attach(tag, true)
				}
			}
		case tag.name == "button":
			// A button's missing/invalid type is submit.
			switch strings.ToLower(tag.attrs["type"]) {
			case "button", "reset", "menu":
			default:
				if _, disabled := tag.attrs["disabled"]; !disabled {
					attach(tag, true)
				}
			}
		}
	})
	for _, o := range orphans {
		form := byID[o.formRef]
		if form == nil {
			continue
		}
		if o.submit {
			form.submitters = append(form.submitters, o.tag)
		} else {
			form.inputs = append(form.inputs, o.tag)
		}
	}
	for _, form := range forms {
		form.base = base
	}
	return forms
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := parsePageURL(raw)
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

// normalizeLabel trims an identity label and drops control
// characters, so padded spellings aggregate together and a
// label cannot inject lines into a rendered detail.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, label)
	return strings.TrimSpace(label)
}

// normalizeMethod upper-cases a method and drops whitespace
// and control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

// isLoopbackHostname reports whether a canonical hostname is
// loopback: localhost/*.localhost, ::1, IPv4-mapped loopback,
// or any 127/8 address (aton spellings already canonicalised
// to dotted decimal by canonicalHostname).
func isLoopbackHostname(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if strings.HasPrefix(host, "::ffff:") {
		host = strings.TrimPrefix(host, "::ffff:")
	}
	if host == "::1" {
		return true
	}
	return strings.HasPrefix(host, "127.")
}

// parsePageURL parses a URL as a browser does for the host:
// percent-encoded host characters decode before resolution
// (Go's parser rejects escapes in the host). The decoded
// host must be plain host characters.
func parsePageURL(raw string) (*url.URL, error) {
	page, err := url.Parse(raw)
	if err == nil {
		return page, nil
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		return page, err
	}
	rest := raw[i+3:]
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
		return page, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return page, err
		}
	}
	return url.Parse(raw[:i+3] + userinfo + decoded + suffix)
}
