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
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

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
	// Scrubbed at render too (2026-12-26): a hand-built
	// entry cannot print a credential or inflate counts.
	e.Template = scrubTemplate(foldControls(e.Template))
	e.Method = displayMethod(e.Method)
	e.Hits = clampCount(e.Hits)
	e.Statuses = cleanStatuses(e.Statuses)
	ids := strings.Join(displayLabels(e.Identities), ", ")
	shapes := strings.Join(cleanShapes(e.Shapes), ", ")
	switch e.Verdict {
	case VerdictNoMinlength:
		return fmt.Sprintf("%s %s carries a new-password form (%s) whose password input has no minlength and no pattern — 1-character passwords invited; %d hit(s), identities %s, statuses %v — signal only: policy may be enforced server-side; fix if confirmed: minlength of 12+ (8 absolute minimum) enforced on client and server",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictWeakMinlength:
		return fmt.Sprintf("%s %s carries a new-password form (%s) with a minlength under 8 (or a pattern/maxlength allowing under 8) — below modern baselines; %d hit(s), identities %s, statuses %v — signal only: policy may be enforced server-side; fix if confirmed: raise minlength to 12+ (8 absolute minimum)",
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
		host       string
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	// Origin is part of the group (2026-12-26): the same
	// path on two hosts must not pool hits.
	add := func(ex models.Exchange, host, template, verdict string, loud bool, shape string, countHit bool) {
		method := normalizeMethod(ex.Method)
		key := strings.Join([]string{host, method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				host:       host,
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				shapes:     map[string]bool{},
			}
			groups[key] = g
		}
		if countHit {
			g.entry.Hits++
		}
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
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !strings.Contains(strings.ToLower(body), "<form") {
			continue
		}
		page, err := url.Parse(browserURLSpelling(ex.URL))
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		host := canonicalHost(page.Scheme, page.Host)
		// One hit per form+verdict+shape: a password and
		// its confirm field in one form are one occurrence,
		// distinct forms still count separately (pinned).
		counted := map[string]bool{}
		formIndex := -1
		addCounted := func(verdict string, loud bool, shape string) {
			key := verdict + "\x00" + shape + "\x00" + strconv.Itoa(formIndex)
			add(ex, host, template, verdict, loud, shape, !counted[key])
			counted[key] = true
		}

		// Real elements only: comments, template content and
		// script/style raw text are inert (htmlscan.go);
		// attribute names match exactly (data-type is not
		// type), quoted or unquoted, first duplicate wins.
		type formState struct {
			id         string
			action     string
			novalidate bool
			text       strings.Builder
		}
		type inputState struct {
			attrs    map[string]string
			owner    *formState // containing form, if any
			disabled bool
		}
		var forms []*formState
		var inputs []inputState
		var open *formState
		// Disabled fieldsets disable their descendants,
		// except those in the first legend child.
		type fieldsetState struct {
			disabled      bool
			legendSeen    bool
			inFirstLegend bool
		}
		var fieldsets []*fieldsetState
		scanTags(body, func(tag htmlTag) {
			switch {
			case tag.text != "":
				if open != nil {
					open.text.WriteString(tag.text)
					open.text.WriteByte(' ')
				}
			case tag.name == "fieldset" && !tag.closing:
				_, disabled := tag.attrs["disabled"]
				fieldsets = append(fieldsets, &fieldsetState{disabled: disabled})
			case tag.name == "fieldset" && tag.closing:
				if len(fieldsets) > 0 {
					fieldsets = fieldsets[:len(fieldsets)-1]
				}
			case tag.name == "legend" && !tag.closing:
				if n := len(fieldsets); n > 0 && !fieldsets[n-1].legendSeen {
					fieldsets[n-1].legendSeen = true
					fieldsets[n-1].inFirstLegend = true
				}
			case tag.name == "legend" && tag.closing:
				if n := len(fieldsets); n > 0 {
					fieldsets[n-1].inFirstLegend = false
				}
			case tag.name == "form" && !tag.closing:
				if open == nil { // nested form start is ignored, as in HTML
					_, novalidate := tag.attrs["novalidate"]
					open = &formState{id: tag.attrs["id"], action: tag.attrs["action"], novalidate: novalidate}
					forms = append(forms, open)
				}
			case tag.name == "form" && tag.closing:
				open = nil
			case tag.name == "input" && !tag.closing:
				_, disabled := tag.attrs["disabled"]
				for _, fs := range fieldsets {
					if fs.disabled && !fs.inFirstLegend {
						disabled = true
					}
				}
				inputs = append(inputs, inputState{
					attrs: tag.attrs, owner: open, disabled: disabled,
				})
			}
		})
		// Form ownership: an input belongs to its containing
		// form, unless a form= attribute reassigns it to the
		// form with that id (or to no form, if none matches).
		for fi, f := range forms {
			formIndex = fi
			kind := formKind(page.Path, f.action, f.text.String())
			for _, in := range inputs {
				attrs := in.attrs
				if formAttr, reassigned := attrs["form"]; reassigned {
					if f.id == "" || formAttr != f.id {
						continue
					}
				} else if in.owner != f {
					continue
				}
				if in.disabled {
					continue
				}
				// A readonly password input cannot be set
				// by the user (2026-12-28).
				if _, readonly := attrs["readonly"]; readonly {
					continue
				}
				// Enumerated values are not trimmed:
				// type="password " is a text input.
				if !strings.EqualFold(attrs["type"], "password") {
					continue
				}
				// autocomplete is a token list:
				// "section-blue new-password" declares it.
				tokens := strings.Fields(strings.ToLower(foldLookalikes(attrs["autocomplete"])))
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
					// A new-password cue in the field's own
					// placeholder/aria-label names the flow.
					formKindForInput = formKind("", "",
						attrs["placeholder"]+" "+attrs["aria-label"])
				}
				if formKindForInput == "" {
					continue // plain login: loginform owns it
				}
				minlength, hasMinlength := parseMinlength(attrs["minlength"])
				maxlength, hasMaxlength := parseMinlength(attrs["maxlength"])
				hasPattern := validPattern(attrs["pattern"])
				if f.novalidate {
					// novalidate disables native
					// constraint validation, so the
					// declared minlength/pattern/
					// maxlength constrain nothing in
					// the browser (2026-12-29c).
					hasMinlength, hasMaxlength, hasPattern = false, false, false
				}
				// A pattern still allowing a sub-8 password,
				// or a maxlength under 8, is weak however
				// strong the rest looks (2026-12-28).
				patternWeak := hasPattern &&
					patternAllowsShort(attrs["pattern"])
				weak := (hasMinlength && minlength < 8) ||
					(patternWeak &&
						!(hasMinlength && minlength >= 8)) ||
					(hasMaxlength && maxlength < 8)
				shape := shapeOf(formKindForInput, minlength, hasMinlength, hasPattern)
				if hasMaxlength {
					shape += fmt.Sprintf("+maxlength=%d", maxlength)
				}
				switch {
				case weak:
					addCounted(VerdictWeakMinlength, true, shape)
				case !hasMinlength && !hasPattern:
					addCounted(VerdictNoMinlength, true, shape)
				}
				if !hasToken("new-password") {
					addCounted(VerdictNoNewPasswordAutocomplete, false, shape)
				} else if !weak && ((hasMinlength && minlength >= 12) ||
					(hasPattern && !patternWeak)) {
					addCounted(VerdictStrongShape, false, shape)
				}
			}
		}
	}

	type row struct {
		entry Entry
		host  string
	}
	rows := []row{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		rows = append(rows, row{g.entry, g.host})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].entry.Loud != rows[j].entry.Loud {
			return rows[i].entry.Loud
		}
		if rows[i].entry.Method != rows[j].entry.Method {
			return rows[i].entry.Method < rows[j].entry.Method
		}
		if rows[i].entry.Template != rows[j].entry.Template {
			return rows[i].entry.Template < rows[j].entry.Template
		}
		if rows[i].entry.Verdict != rows[j].entry.Verdict {
			return rows[i].entry.Verdict < rows[j].entry.Verdict
		}
		return rows[i].host < rows[j].host
	})
	out := []Entry{}
	for _, r := range rows {
		out = append(out, r.entry)
	}
	return out
}

// parseMinlength reads a strict non-negative integer
// minlength; "12abc" is invalid HTML (no minlength), and a
// huge value is capped, not discarded as absent.
func parseMinlength(v string) (int, bool) {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "+") // valid HTML integer spelling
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
	haystack := strings.ToLower(foldLookalikes(pagePath + " " + actionPath + " " + text))
	normalized := perfReplacer1.Replace(haystack)
	// Bare "reset" counts only in the path/action — a
	// "Reset" link inside a login form must not turn it
	// into a reset form.
	pathOnly := perfReplacer1.
		Replace(strings.ToLower(foldLookalikes(pagePath + " " + actionPath)))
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
			re := regexcache.MustCompile(`\b` + regexp.QuoteMeta(phrase) + `(?:s|ing)?\b`)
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
		seg = foldLookalikes(seg)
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

// validPattern reports whether a pattern attribute is a
// real constraint: empty is none, and a pattern that does
// not compile is ignored by browsers. JS-only constructs
// RE2 rejects (lookahead, backreferences) still count.
func validPattern(pattern string) bool {
	if strings.TrimSpace(pattern) == "" {
		return false
	}
	// JS unicode-escape spellings compile in the
	// browser; judge the RE2 translation (2026-12-29b).
	pattern = jsPatternForRE2(pattern)
	if _, err := regexcache.Compile(pattern); err == nil {
		// A pattern matching empty and every single
		// character (.*, [\s\S]*, .{0,}) constrains
		// nothing (2026-12-26): it must not suppress
		// the no-minlength signal or pose as strong.
		if anchored, err := regexcache.Compile(`^(?:` + pattern + `)$`); err == nil {
			trivial := true
			for _, probe := range []string{"", "a", "Z", "0", "!", " "} {
				if !anchored.MatchString(probe) {
					trivial = false
					break
				}
			}
			if trivial {
				return false
			}
		}
		return true
	}
	for _, jsOnly := range []string{"(?=", "(?!", "(?<", `\1`, `\2`, `\k<`} {
		if strings.Contains(pattern, jsOnly) {
			return true
		}
	}
	return false
}

// normalizeLabel renders an identity label safe to print
// and aggregate (2026-12-26: secret-shaped labels redact).
func normalizeLabel(label string) string {
	return displayLabel(label)
}

// normalizeMethod folds a method to its verb; secret-shaped
// values render {redacted} (2026-12-26).
func normalizeMethod(method string) string {
	return displayMethod(method)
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
var perfReplacer1 = strings.NewReplacer("-", " ", "_", " ", "/", " ")
