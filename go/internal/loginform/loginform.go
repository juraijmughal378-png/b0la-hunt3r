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
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictPasswordOverHTTP  = "loginform_password_over_http"
	VerdictPasswordViaGET    = "loginform_password_via_get"
	VerdictActionDowngrade   = "loginform_action_downgrade"
	VerdictCrossOriginAction = "loginform_cross_origin_action"
	VerdictAutocompleteOn    = "loginform_autocomplete_on"
	VerdictPasswordForm      = "loginform_password_form"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var (
	formRe     = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form\s*>`)
	attrRe     = regexp.MustCompile(`(?is)\b(action|method|autocomplete)\s*=\s*["']([^"']*)["']`)
	inputRe    = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	typeRe     = regexp.MustCompile(`(?is)\btype\s*=\s*["']([^"']*)["']`)
	autocompRe = regexp.MustCompile(`(?is)\bautocomplete\s*=\s*["']([^"']*)["']`)
)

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
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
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
		g.identities[ex.IdentityLabel] = true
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
		if !strings.Contains(strings.ToLower(body), "<form") {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		httpsPage := strings.EqualFold(page.Scheme, "https")

		for _, form := range formRe.FindAllStringSubmatch(body, -1) {
			attrs := map[string]string{}
			for _, a := range attrRe.FindAllStringSubmatch(form[1], -1) {
				attrs[strings.ToLower(a[1])] = a[2]
			}
			method := strings.ToUpper(strings.TrimSpace(attrs["method"]))
			if method == "" {
				method = "GET" // HTML default
			}
			action := resolve(page, strings.TrimSpace(attrs["action"]))
			actionHost := ""
			actionHTTP := false
			if action != nil {
				actionHost = strings.ToLower(action.Hostname())
				actionHTTP = strings.EqualFold(action.Scheme, "http")
			}
			if httpsPage && actionHTTP {
				add(ex, template, VerdictActionDowngrade, true, actionHost)
			}
			hasPassword := false
			autocompleteOn := false
			for _, input := range inputRe.FindAllString(form[2], -1) {
				t := typeRe.FindStringSubmatch(input)
				if t == nil || !strings.EqualFold(t[1], "password") {
					continue
				}
				hasPassword = true
				ac := autocompRe.FindStringSubmatch(input)
				if ac == nil {
					autocompleteOn = true
				} else {
					switch strings.ToLower(strings.TrimSpace(ac[1])) {
					case "off", "new-password", "current-password":
					default:
						autocompleteOn = true
					}
				}
			}
			if !hasPassword {
				continue
			}
			flagged := false
			if actionHTTP {
				add(ex, template, VerdictPasswordOverHTTP, true, actionHost)
				flagged = true
			}
			if method == "GET" {
				add(ex, template, VerdictPasswordViaGET, true, actionHost)
				flagged = true
			}
			if action != nil && action.Host != "" &&
				!strings.EqualFold(action.Host, page.Host) {
				add(ex, template, VerdictCrossOriginAction, true, actionHost)
				flagged = true
			}
			if autocompleteOn {
				add(ex, template, VerdictAutocompleteOn, false, "")
			}
			if !flagged {
				add(ex, template, VerdictPasswordForm, false, actionHost)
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
// empty action posts back to the page itself.
func resolve(page *url.URL, action string) *url.URL {
	if action == "" {
		return page
	}
	ref, err := url.Parse(action)
	if err != nil {
		return nil
	}
	return page.ResolveReference(ref)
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
