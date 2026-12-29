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
//     form posting to a different host than the page (or
//     a different port on the same scheme) —
//     credential-harvesting / misconfigured-SSO shape
//     (panel review 2026-12-12). A scheme change to the
//     same host (http page, https action, or the reverse
//     downgrade) is not cross-origin.
//   - loginform_script_action (loud): password form whose
//     action is a non-http(s) URI (javascript:/data:/
//     vbscript:, mailto:, ftp:, file:, blob:, …) —
//     credentials leave the page origin for a handler or
//     another protocol.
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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictPasswordOverHTTP  = "loginform_password_over_http"
	VerdictPasswordViaGET    = "loginform_password_via_get"
	VerdictActionDowngrade   = "loginform_action_downgrade"
	VerdictCrossOriginAction = "loginform_cross_origin_action"
	VerdictScriptAction      = "loginform_script_action"
	// VerdictActionCredentials: password form whose
	// action URL carries userinfo credentials
	// (2026-12-28); the value is never recorded.
	VerdictActionCredentials = "loginform_action_credentials"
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
	// Scrub every rendered field through the same display
	// rules Analyze applies, so a hand-built entry cannot
	// leak a secret-shaped method, identity, host or
	// template segment either.
	method := displayMethod(normalizeMethod(e.Method))
	template := scrubTemplate(e.Template)
	ids := make([]string, 0, len(e.Identities))
	seenID := map[string]bool{}
	for _, id := range e.Identities {
		if d := displayLabel(id); d != "" && !seenID[d] {
			seenID[d] = true
			ids = append(ids, d)
		}
	}
	hosts := make([]string, 0, len(e.Hosts))
	seenHost := map[string]bool{}
	for _, h := range e.Hosts {
		if d := displayHost(cleanHostField(h)); d != "" && !seenHost[d] {
			seenHost[d] = true
			hosts = append(hosts, d)
		}
	}
	if e.Hits < 0 {
		e.Hits = 0
	}
	e.Statuses = cleanStatuses(e.Statuses)
	idsJoined := strings.Join(ids, ", ")
	hostsJoined := strings.Join(hosts, ", ")
	switch e.Verdict {
	case VerdictPasswordOverHTTP:
		return fmt.Sprintf("%s %s carries a password form whose action resolves to http (%s) — credentials in cleartext; %d hit(s), identities %s, statuses %v — signal only: loopback labs are deliberate; fix if confirmed: serve and post the form over https only",
			method, template, hostsJoined, e.Hits, idsJoined, e.Statuses)
	case VerdictPasswordViaGET:
		return fmt.Sprintf("%s %s carries a password form submitted via GET — credentials land in URLs, logs and history; %d hit(s), identities %s, statuses %v — signal only: confirm the field is really a credential; fix if confirmed: POST over https",
			method, template, e.Hits, idsJoined, e.Statuses)
	case VerdictActionDowngrade:
		return fmt.Sprintf("%s %s is https but a form action downgrades to http (%s); %d hit(s), identities %s, statuses %v — signal only: confirm production scheme; fix if confirmed: https form actions and upgrade-insecure-requests",
			method, template, hostsJoined, e.Hits, idsJoined, e.Statuses)
	case VerdictCrossOriginAction:
		return fmt.Sprintf("%s %s carries a password form posting cross-origin (%s) — credential-harvesting or misconfigured-SSO shape; %d hit(s), identities %s, statuses %v — signal only: federated login may be deliberate; fix if not: post credentials only to the page origin",
			method, template, hostsJoined, e.Hits, idsJoined, e.Statuses)
	case VerdictScriptAction:
		return fmt.Sprintf("%s %s carries a password form whose action is a non-http(s) URI — submission hands credentials to a handler or another protocol instead of posting to the page origin; %d hit(s), identities %s, statuses %v — signal only: confirm the handler is first-party; fix if confirmed: post to an https endpoint and bind handlers in script",
			method, template, e.Hits, idsJoined, e.Statuses)
	case VerdictActionCredentials:
		return fmt.Sprintf("%s %s carries a password form whose action URL embeds userinfo credentials (%s) — passwords in URLs land in logs and history; %d hit(s), identities %s, statuses %v — signal only: fix if confirmed: remove credentials from the action URL", method, template, hostsJoined, e.Hits, idsJoined, e.Statuses)
	case VerdictAutocompleteOn:
		return fmt.Sprintf("%s %s has a password field without autocomplete restrictions; %d hit(s), identities %s, statuses %v",
			method, template, e.Hits, idsJoined, e.Statuses)
	case VerdictPasswordForm:
		return fmt.Sprintf("%s %s carries a password form with no downgrade shapes observed; %d hit(s), identities %s, statuses %v",
			method, template, e.Hits, idsJoined, e.Statuses)
	default:
		return fmt.Sprintf("%s %s credential-form inventory entry; %d hit(s), identities %s, statuses %v — signal only, verdict unrecognised, no claim made",
			method, template, e.Hits, idsJoined, e.Statuses)
	}
}

// cleanStatuses dedupes and drops out-of-range statuses.
func cleanStatuses(statuses []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, st := range statuses {
		if st >= 100 && st <= 599 && !seen[st] {
			seen[st] = true
			out = append(out, st)
		}
	}
	return out
}

// Analyze inventories credential-form shapes in served
// HTML responses, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		origin     string
		identities map[string]bool
		statuses   map[int]bool
		hosts      map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, hosts ...string) {
		method := displayMethod(normalizeMethod(ex.Method))
		// Origin scopes grouping: same path on two hosts
		// is different evidence and must not pool.
		origin := ""
		if page, err := parsePageURL(ex.URL); err == nil {
			origin = strings.ToLower(page.Scheme) + "|" +
				canonicalHostname(page.Hostname()) + "|" + effectivePort(page)
		}
		key := strings.Join([]string{origin, method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				origin:     origin,
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				hosts:      map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if id := displayLabel(ex.IdentityLabel); id != "" {
			g.identities[id] = true
		}
		g.statuses[ex.Status] = true
		for _, host := range hosts {
			if host != "" {
				g.hosts[host] = true
			}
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
		if err != nil || page.Host == "" || !validPort(page) {
			continue
		}
		if scheme := strings.ToLower(page.Scheme); scheme != "http" &&
			scheme != "https" {
			continue // recorded traffic is http(s); other
			// schemes are not a judged page
		}
		if !judgeableContentType(ex) {
			continue // a form shape in JSON/plain text is
			// data, not a page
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
				if !strings.EqualFold(input.attrs["type"], "password") &&
					!textCredentialField(input.attrs) {
					continue
				}
				hasPassword = true
				if !autocompleteRestricted(form.attrs, input.attrs) {
					autocompleteOn = true
				}
			}
			verdicts := map[string]map[string]bool{} // verdict -> hosts
			mark := func(verdict, host string) {
				if verdicts[verdict] == nil {
					verdicts[verdict] = map[string]bool{}
				}
				if host != "" {
					verdicts[verdict][host] = true
				}
			}
			anySubmission := false
			for _, sub := range subs {
				method := formMethod(sub.method)
				if method == "DIALOG" {
					continue // closes a dialog, submits nothing
				}
				anySubmission = true
				action := resolveAction(page, form.base, sub.action)
				if action == nil || !validPort(action) {
					// A browser cannot parse the action
					// (e.g. port out of range) and falls
					// back to the document URL.
					action = page
				}
				actionHost := displayHost(canonicalHostname(action.Hostname()))
				scheme := strings.ToLower(action.Scheme)
				// Loopback http is a secure context and never
				// leaves the machine: not cleartext/downgrade
				// loud (cross-origin below still applies).
				loopbackHTTP := scheme == "http" &&
					isLoopbackHostname(canonicalHostname(action.Hostname()))
				if httpsPage && scheme == "http" && !loopbackHTTP {
					mark(VerdictActionDowngrade, actionHost)
				}
				if !hasPassword {
					continue
				}
				switch {
				case scheme != "http" && scheme != "https":
					mark(VerdictScriptAction, actionHost)
				case scheme == "http" && !loopbackHTTP:
					mark(VerdictPasswordOverHTTP, actionHost)
				}
				if method == "GET" {
					mark(VerdictPasswordViaGET, actionHost)
				}
				// Only an explicitly written action:
				// a missing action resolves to the page
				// URL, whose userinfo is the recording's
				// shape, not the form's.
				if action.User != nil &&
					strings.TrimSpace(sub.action) != "" {
					mark(VerdictActionCredentials, actionHost)
				}
				if (scheme == "http" || scheme == "https") &&
					action.Host != "" && crossOrigin(page, action) {
					mark(VerdictCrossOriginAction, actionHost)
				}
			}
			if !anySubmission {
				continue
			}
			if !hasPassword {
				if hosts, ok := verdicts[VerdictActionDowngrade]; ok {
					add(ex, template, VerdictActionDowngrade, true,
						sortedKeys(hosts)...)
				}
				continue
			}
			flagged := false
			for _, verdict := range []string{
				VerdictPasswordOverHTTP, VerdictPasswordViaGET,
				VerdictActionDowngrade, VerdictCrossOriginAction,
				VerdictScriptAction, VerdictActionCredentials,
			} {
				if hosts, ok := verdicts[verdict]; ok {
					add(ex, template, verdict, true, sortedKeys(hosts)...)
					flagged = true
				}
			}
			if autocompleteOn {
				add(ex, template, VerdictAutocompleteOn, false)
			}
			if !flagged {
				host := displayHost(canonicalHostname(page.Hostname()))
				if action := resolveAction(page, form.base, form.attrs["action"]); action != nil && validPort(action) {
					host = displayHost(canonicalHostname(action.Hostname()))
				}
				add(ex, template, VerdictPasswordForm, false, host)
			}
		}
	}

	type ranked struct {
		entry  Entry
		origin string
	}
	rankedOut := []ranked{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Hosts = sortedKeys(g.hosts)
		rankedOut = append(rankedOut, ranked{g.entry, g.origin})
	}
	sort.Slice(rankedOut, func(i, j int) bool {
		a, b := rankedOut[i].entry, rankedOut[j].entry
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
		return rankedOut[i].origin < rankedOut[j].origin
	})
	out := make([]Entry, 0, len(rankedOut))
	for _, r := range rankedOut {
		out = append(out, r.entry)
	}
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
	action = browserAuthoritySpelling(page, action)
	ref, err := parsePageURL(action)
	if err != nil {
		return nil
	}
	return page.ResolveReference(ref)
}

// browserAuthoritySpelling rewrites the WHATWG authority
// spellings Go's parser reads as a same-host path, so a
// password form cannot hide its real destination behind
// extra slashes or a bare scheme colon (2026-12-25):
//
//   - "///evil.example/x" and "////evil.example/x" (and
//     the backslash spellings cleanURLRef already folded
//     to slashes): a browser's special-authority state
//     skips every slash and takes evil.example as host.
//   - "https:////evil.example/x": same, after the scheme.
//   - "https:evil.example/x" / "https:/evil.example/x"
//     on an http page (scheme differs from the base): a
//     browser takes evil.example as the authority. On an
//     https page the same spelling is a same-host path
//     and is left alone, as is "https:/x" there.
func browserAuthoritySpelling(page *url.URL, action string) string {
	if strings.HasPrefix(action, "///") {
		return "//" + strings.TrimLeft(action, "/")
	}
	scheme := urlSchemeOf(action)
	if scheme != "http" && scheme != "https" {
		return action
	}
	rest := action[len(scheme)+1:]
	if strings.HasPrefix(rest, "///") {
		return scheme + "://" + strings.TrimLeft(rest, "/")
	}
	if !strings.EqualFold(page.Scheme, scheme) &&
		!strings.HasPrefix(rest, "//") && rest != "" &&
		!strings.HasPrefix(rest, "?") && !strings.HasPrefix(rest, "#") {
		return scheme + "://" + strings.TrimLeft(rest, "/")
	}
	return action
}

// resolveAction resolves an action against the document
// base (first <base href>) when present; an empty action
// still posts to the document URL itself.
func resolveAction(page *url.URL, base, action string) *url.URL {
	if cleanURLRef(action) == "" {
		return page
	}
	if base != "" {
		if baseURL := resolve(page, base); baseURL != nil && validPort(baseURL) {
			// A script/data base cannot retarget relative
			// actions in a browser; only http(s) bases do.
			if s := strings.ToLower(baseURL.Scheme); s == "http" || s == "https" {
				return resolve(baseURL, action)
			}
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

// crossOrigin reports whether the action posts to a
// different host than the page, or to a different port on
// the same scheme. A scheme change to the same host
// (upgrade or downgrade) is judged by the scheme
// verdicts, not as credential harvesting. Canonical
// hostnames compare, so an explicit default port,
// trailing dot or punycode spelling is the same host.
func crossOrigin(page, action *url.URL) bool {
	if canonicalHostname(page.Hostname()) != canonicalHostname(action.Hostname()) {
		return true
	}
	if !strings.EqualFold(page.Scheme, action.Scheme) {
		return false
	}
	return effectivePort(page) != effectivePort(action)
}

// validPort reports whether a URL's port is in range; a
// browser URL parser rejects ports above 65535 outright.
func validPort(u *url.URL) bool {
	p := u.Port()
	if p == "" {
		return true
	}
	n, err := strconv.Atoi(p)
	return err == nil && n <= 65535
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		// Strip leading zeros: :0443 is port 443, and :0
		// is port 0, not the scheme default.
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

// textCredentialField reports a credential field
// rendered as plain text (type missing/text) but marked
// autocomplete=current/new-password: it still submits
// the password (2026-12-28b).
func textCredentialField(attrs map[string]string) bool {
	switch strings.ToLower(attrs["type"]) {
	case "", "text":
	default:
		return false
	}
	for _, tok := range strings.Fields(
		strings.ToLower(attrs["autocomplete"])) {
		if tok == "current-password" || tok == "new-password" ||
			tok == "one-time-code" {
			// A one-time code is a credential too
			// (2026-12-29 third pass).
			return true
		}
	}
	// A text field named for the password carries the
	// credential too, autocomplete marker or not
	// (2026-12-29 second pass). Exact normalised names
	// only: password_hint is not a credential field.
	for _, attr := range []string{"name", "id"} {
		name := strings.NewReplacer("-", "", "_", "", ".", "").
			Replace(strings.ToLower(attrs[attr]))
		switch name {
		case "password", "passwd", "pwd", "passphrase",
			"passcode", "pincode",
			"currentpassword", "newpassword",
			"userpassword", "confirmpassword":
			return true
		}
	}
	return false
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
	idSeen := map[string]bool{}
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
		// The first element in tree order with an id is
		// the form= owner candidate; a non-form element
		// shadowing the id leaves controls ownerless.
		firstWithID := false
		if !tag.closing {
			if id := tag.attrs["id"]; id != "" && !idSeen[id] {
				idSeen[id] = true
				firstWithID = true
			}
		}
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
			if id := tag.attrs["id"]; id != "" && firstWithID {
				byID[id] = open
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
		seg = foldLookalikes(strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, seg))
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, scrubSegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func isIDShaped(seg string) bool {
	if isAllDigits(seg) || prefixedIDSegment(seg) {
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

// normalizeLabel folds an identity label for aggregation:
// lookalike/fullwidth spellings and case fold to one
// identity, format characters drop, controls drop.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, foldLookalikes(label))
	return strings.ToLower(strings.TrimSpace(label))
}

// displayLabel renders an identity label for output: a
// secret-shaped, email-shaped or over-long label renders
// as {redacted}~hash so distinct labels stay distinct
// records without printing the value. An empty or
// invisible-only label renders empty (no identity minted).
func displayLabel(label string) string {
	normalised := normalizeLabel(label)
	if normalised == "" || strings.HasPrefix(normalised, "{redacted}") {
		return normalised
	}
	if containsSecretShape(normalised) ||
		strings.ContainsAny(normalised, "@,;") ||
		models.IsTokenPathSegment(normalised) ||
		len([]rune(normalised)) > 128 {
		return "{redacted}~" + shortHash(normalised)
	}
	return normalised
}

// normalizeMethod folds a method for aggregation:
// lookalikes fold, whitespace and controls drop, upper case.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, foldLookalikes(method))
	return strings.ToUpper(method)
}

// displayMethod renders a normalised method for output: a
// secret-shaped, over-long or non-method-shaped recorded
// "method" (a credential, an email) redacts with a hash
// suffix; real methods are short letter/digit/hyphen
// tokens (VERSION-CONTROL is the long end).
func displayMethod(method string) string {
	if method == "" || strings.HasPrefix(method, "{redacted}") {
		return method
	}
	if containsSecretShape(method) || len(method) > 32 ||
		strings.IndexFunc(method, func(r rune) bool {
			return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
		}) >= 0 {
		return "{redacted}~" + shortHash(method)
	}
	return method
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled. The bare-letter
// prefixes (AKIA/ASIA/AIza key IDs) only count at key
// length, so asia-pacific stays a route word.
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin", "whsec_",
	"hf_", "npm_", "pypi-", "xoxe-", "glpat-",
}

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
		return unicode.IsSpace(r) || strings.ContainsRune(`/:\|,;`, r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func isAlnumByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9'
}

// homoglyphs folds lookalike letters (Cyrillic/Greek
// letters that render as Latin ones, common accented
// Latin) to the letter they imitate, so alternate
// spellings of one identity, method or path segment
// aggregate instead of fabricating a split. Same table
// as the exposure module. Hostnames deliberately do not
// use it: a Cyrillic host label is a different domain.
var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'χ': 'x',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M',
	'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
	'à': 'a', 'á': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a', 'å': 'a',
	'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e',
	'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i',
	'ò': 'o', 'ó': 'o', 'ô': 'o', 'õ': 'o', 'ö': 'o', 'ø': 'o',
	'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u',
	'ý': 'y', 'ÿ': 'y', 'ñ': 'n', 'ç': 'c',
	'À': 'A', 'Á': 'A', 'Â': 'A', 'Ã': 'A', 'Ä': 'A', 'Å': 'A',
	'È': 'E', 'É': 'E', 'Ê': 'E', 'Ë': 'E',
	'Ì': 'I', 'Í': 'I', 'Î': 'I', 'Ï': 'I',
	'Ò': 'O', 'Ó': 'O', 'Ô': 'O', 'Õ': 'O', 'Ö': 'O', 'Ø': 'O',
	'Ù': 'U', 'Ú': 'U', 'Û': 'U', 'Ü': 'U',
	'Ý': 'Y', 'Ñ': 'N', 'Ç': 'C',
}

func isFormatRune(r rune) bool {
	return r >= '\u200b' && r <= '\u200f' ||
		r >= '\u202a' && r <= '\u202e' ||
		r >= '\u2060' && r <= '\u2064' ||
		r >= '\u2066' && r <= '\u2069' ||
		r == '\ufeff' || r == '\u00ad' || r == '\u180e' ||
		r == '\u061c'
}

// foldLookalikes folds fullwidth ASCII and homoglyph
// letters to the ASCII they imitate and drops format
// characters.
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case isFormatRune(r):
			return -1
		case r >= '！' && r <= '～':
			return r - '！' + '!'
		case r == '　':
			return ' '
		default:
			if folded, ok := homoglyphs[r]; ok {
				return folded
			}
			return foldExtraRune(r)
		}
	}, s)
}

// scrubSegment renders one template segment for output:
// credential name=value/name:value pairs keep only the
// name, secret-shaped and over-long segments redact, and
// the shared token folding applies to the rest. Ordinary
// route words (password-reset, login) stay readable.
func scrubSegment(seg string) string {
	if seg == "{id}" || seg == "{redacted}" {
		return seg
	}
	if len([]rune(seg)) > 128 || containsSecretShape(seg) {
		return "{redacted}"
	}
	for _, sep := range []string{"=", ":"} {
		if i := strings.Index(seg, sep); i > 0 && i+1 < len(seg) {
			name := strings.ToLower(seg[:i])
			if isCredentialName(name) {
				return seg[:i] + sep + "{redacted}"
			}
		}
	}
	return models.FoldPathSegment(seg)
}

func isCredentialName(name string) bool {
	name = perfReplacer1.Replace(name)
	switch name {
	case "password", "passwd", "pwd", "passphrase", "passcode",
		"token", "accesstoken", "refreshtoken", "idtoken",
		"secret", "clientsecret", "apikey", "apisecret",
		"session", "sessionid", "auth", "authorization",
		"credential", "credentials", "privatekey", "otp",
		"totp", "pin", "pincode", "user", "username", "root":
		return true
	}
	return false
}

// scrubTemplate scrubs every segment of a rendered
// template (Detail's hand-built-entry path).
func scrubTemplate(template string) string {
	parts := strings.Split(template, "/")
	for i, part := range parts {
		if part == "" {
			continue
		}
		parts[i] = scrubSegment(foldLookalikes(part))
	}
	return strings.Join(parts, "/")
}

// cleanHostField strips userinfo, path, query and port
// from a hand-built host field before display.
func cleanHostField(host string) string {
	host = strings.TrimSpace(host)
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if at := strings.LastIndex(host, "@"); at >= 0 {
		host = host[at+1:]
	}
	if strings.HasPrefix(host, "[") {
		if end := strings.Index(host, "]"); end >= 0 {
			return host[1:end]
		}
		return host
	}
	if i := strings.LastIndex(host, ":"); i >= 0 {
		if _, err := strconv.Atoi(host[i+1:]); err == nil {
			host = host[:i]
		}
	}
	return canonicalHostname(host)
}

// displayHost renders a canonical hostname for output:
// secret- or token-shaped labels redact, ordinary labels
// (asia-pacific, bucket) stay readable. Comparison uses
// the canonical form, never this display form.
func displayHost(host string) string {
	if host == "" || strings.Contains(host, ":") {
		return host // empty or an IP literal
	}
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if label == "{redacted}" {
			continue
		}
		if containsSecretShape(label) ||
			models.IsTokenPathSegment(label) ||
			len([]rune(label)) > 63 {
			labels[i] = "{redacted}"
		}
	}
	return strings.Join(labels, ".")
}

// judgeableContentType reports whether the recorded
// content type (when captured) is a document type. An
// uncaptured or empty content type is unjudgeable and
// the body is scanned as before.
func judgeableContentType(ex models.Exchange) bool {
	for _, h := range ex.ResponseHeaders {
		if strings.EqualFold(h.Name, "content-type") && h.Present {
			// Only the media-type essence decides: a
			// parameter mentioning html/xml, or a
			// text/htmlx lookalike, is not a document
			// (2026-12-29).
			ct := strings.TrimSpace(h.Value)
			if ct == "" {
				return true
			}
			essence, _, _ := strings.Cut(ct, ";")
			essence = strings.ToLower(strings.TrimSpace(essence))
			return essence == "text/html" ||
				essence == "application/xhtml+xml" ||
				essence == "text/xml" ||
				essence == "application/xml" ||
				strings.HasSuffix(essence, "+xml")
		}
	}
	return true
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

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("-", "", "_", "")

// prefixedIDSegment recognises usr_41 / doc-9 / 42.json /
// -42 object-ID segments so they fold to {id} instead of
// printing (wave-10 review).
func prefixedIDSegment(seg string) bool {
	if strings.HasPrefix(seg, "-") && isAllDigits(seg[1:]) {
		return true
	}
	if i := strings.LastIndex(seg, "."); i > 0 && isAllDigits(seg[:i]) {
		return true
	}
	for _, sep := range []string{"_", "-"} {
		i := strings.LastIndex(seg, sep)
		if i <= 0 || !isAllDigits(seg[i+1:]) {
			continue
		}
		head := seg[:i]
		if !(head[0] >= 'a' && head[0] <= 'z' ||
			head[0] >= 'A' && head[0] <= 'Z') {
			continue
		}
		if strings.EqualFold(head, "page") ||
			strings.EqualFold(head, "pagination") {
			continue
		}
		if strings.IndexFunc(head, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				r >= '0' && r <= '9' || r == '-' || r == '_')
		}) < 0 {
			return true
		}
	}
	return false
}
