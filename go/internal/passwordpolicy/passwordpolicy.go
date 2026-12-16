// Package passwordpolicy inventories new-password form
// shapes in recorded HTML: signup, register,
// create-account, change-password, reset and
// set-password forms, and the policy their password
// inputs advertise. Plain login forms are left to the
// loginform module.
//
// Why it matters: the password a user is allowed to set
// is the account's first line of defence. A new-password
// form with no minlength and no pattern invites 1-char
// passwords; a minlength under 8 is below every modern
// baseline; and without autocomplete="new-password",
// password managers cannot offer to generate and save a
// strong one, so users reuse a weak memorable password
// instead.
//
// Verdicts:
//   - passwordpolicy_no_minlength (loud): new-password
//     form whose password input has neither minlength nor
//     pattern.
//   - passwordpolicy_weak_minlength (loud): minlength
//     present but under 8.
//   - passwordpolicy_no_new_password_autocomplete
//     (quiet): autocomplete missing or not
//     "new-password" — password managers cannot help.
//   - passwordpolicy_strong_shape (quiet): minlength of
//     12+ or a pattern, plus new-password autocomplete —
//     the good shape.
//
// Form kind and minlength shapes are recorded; pattern
// values and field values never are. Signals, not
// findings: policy may be enforced server-side or by
// script the recording does not show.
package passwordpolicy

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictNoMinlength               = "passwordpolicy_no_minlength"
	VerdictWeakMinlength             = "passwordpolicy_weak_minlength"
	VerdictNoNewPasswordAutocomplete = "passwordpolicy_no_new_password_autocomplete"
	VerdictStrongShape               = "passwordpolicy_strong_shape"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var tagRe = regexp.MustCompile(`(?is)<[^>]*>`)

// Entry is one aggregated passwordpolicy signal. Shapes
// carries "kind:minlength=N"/"kind:pattern" style shapes
// only — never pattern or field values.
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
func foldControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func (e Entry) Detail() string {
	e.Template = foldControls(e.Template)
	e.Method = foldControls(e.Method)
	for i := range e.Identities {
		e.Identities[i] = foldControls(e.Identities[i])
	}
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictNoMinlength:
		return fmt.Sprintf("%s %s carries a new-password form (%s) whose password input has no minlength and no pattern — 1-character passwords invited; %d hit(s), identities %s, statuses %v — signal only: policy may be enforced server-side; fix if confirmed: minlength of 12+ (8 absolute minimum) enforced on client and server",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictWeakMinlength:
		return fmt.Sprintf("%s %s carries a new-password form (%s) with a minlength under 8 — below modern baselines; %d hit(s), identities %s, statuses %v — signal only: policy may be enforced server-side; fix if confirmed: raise minlength to 12+ (8 absolute minimum)",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictNoNewPasswordAutocomplete:
		return fmt.Sprintf("%s %s carries a new-password form (%s) without autocomplete=\"new-password\" — password managers cannot generate/save for the user; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries a new-password form (%s) with a strong advertised shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories new-password form shapes in served
// HTML responses, loud first, then method, template and
// verdict.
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

		// Real elements only: comments, template content and
		// script/style raw text are inert (htmlscan.go);
		// attribute names match exactly (data-type is not
		// type), quoted or unquoted, first duplicate wins.
		type formState struct {
			action string
			text   strings.Builder
			inputs []map[string]string
		}
		var open *formState
		process := func(f *formState) {
			kind := formKind(page.Path, f.action, f.text.String())
			for _, attrs := range f.inputs {
				if !strings.EqualFold(strings.TrimSpace(attrs["type"]), "password") {
					continue
				}
				// autocomplete is a token list:
				// "section-blue new-password" declares it.
				tokens := strings.Fields(strings.ToLower(attrs["autocomplete"]))
				hasToken := func(want string) bool {
					for _, tok := range tokens {
						if tok == want {
							return true
						}
					}
					return false
				}
				if hasToken("current-password") {
					continue
				}
				formKindForInput := kind
				if formKindForInput == "" && hasToken("new-password") {
					formKindForInput = "new-password"
				}
				if formKindForInput == "" {
					continue // plain login: loginform owns it
				}
				minlength, hasMinlength := parseMinlength(attrs["minlength"])
				_, hasPatternAttr := attrs["pattern"]
				hasPattern := hasPatternAttr &&
					strings.TrimSpace(attrs["pattern"]) != ""
				shape := shapeOf(formKindForInput, minlength, hasMinlength, hasPattern)
				switch {
				case !hasMinlength && !hasPattern:
					add(ex, template, VerdictNoMinlength, true, shape)
				case hasMinlength && minlength < 8:
					add(ex, template, VerdictWeakMinlength, true, shape)
				}
				if !hasToken("new-password") {
					add(ex, template, VerdictNoNewPasswordAutocomplete, false, shape)
				} else if (hasMinlength && minlength >= 12) ||
					(hasPattern && !(hasMinlength && minlength < 8)) {
					add(ex, template, VerdictStrongShape, false, shape)
				}
			}
		}
		scanTags(body, func(tag htmlTag) {
			switch {
			case tag.text != "":
				if open != nil {
					open.text.WriteString(tag.text)
					open.text.WriteByte(' ')
				}
			case tag.name == "form" && !tag.closing:
				if open == nil { // nested form start is ignored, as in HTML
					open = &formState{action: tag.attrs["action"]}
				}
			case tag.name == "form" && tag.closing:
				if open != nil {
					process(open)
					open = nil
				}
			case tag.name == "input" && !tag.closing && open != nil:
				open.inputs = append(open.inputs, tag.attrs)
			}
		})
		if open != nil {
			process(open) // unclosed form still renders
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

// parseMinlength reads a strict non-negative integer
// minlength; "12abc" is invalid HTML (no minlength), and a
// huge value is capped, not discarded as absent.
func parseMinlength(v string) (int, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	if len(v) > 6 {
		return 1000000, true
	}
	n, err := strconv.Atoi(v)
	return n, err == nil
}

func shapeOf(kind string, minlength int, hasMinlength, hasPattern bool) string {
	switch {
	case hasMinlength && hasPattern:
		return fmt.Sprintf("%s:minlength=%d+pattern", kind, minlength)
	case hasMinlength:
		return fmt.Sprintf("%s:minlength=%d", kind, minlength)
	case hasPattern:
		return kind + ":pattern"
	default:
		return kind + ":no-minlength"
	}
}

// formKind classifies a form as a new-password form from
// the page path, form action and nearby (in-form) text,
// or "" for anything else (including plain login).
func formKind(pagePath, action, innerHTML string) string {
	actionPath := action
	if u, err := url.Parse(action); err == nil && u.Path != "" {
		actionPath = u.Path
	}
	text := tagRe.ReplaceAllString(innerHTML, " ")
	text = strings.ReplaceAll(html.UnescapeString(text), "\u00a0", " ")
	haystack := strings.ToLower(pagePath + " " + actionPath + " " + text)
	normalized := strings.NewReplacer("-", " ", "_", " ", "/", " ").Replace(haystack)
	// Bare "reset" counts only in the path/action — a
	// "Reset" link inside a login form must not turn it
	// into a reset form.
	pathOnly := strings.NewReplacer("-", " ", "_", " ", "/", " ").
		Replace(strings.ToLower(pagePath + " " + actionPath))
	if strings.Contains(" "+pathOnly+" ", " reset ") {
		return "reset-password"
	}
	for _, probe := range []struct {
		kind    string
		phrases []string
	}{
		{"change-password", []string{"change password", "update password"}},
		{"reset-password", []string{"reset password", "password reset"}},
		{"set-password", []string{"set password", "new password", "choose password", "create password"}},
		{"signup", []string{"signup", "sign up", "register", "create account", "registration", "join now"}},
	} {
		for _, phrase := range probe.phrases {
			// Word boundaries: "registered" is not "register",
			// but "registering"/"signups" still count.
			re := regexp.MustCompile(`\b` + regexp.QuoteMeta(phrase) + `(?:s|ing)?\b`)
			if re.MatchString(normalized) {
				return probe.kind
			}
		}
	}
	return ""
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
