// Package methodoverride is the HTTP method-override
// tunnelling inventory over recorded traffic: a GET or
// POST carrying an override that asks the framework to
// treat it as PUT, PATCH or DELETE.
//
// Method override exists for clients that cannot send
// mutating verbs, but it breaks every control that
// authorises by verb: middleware that allows "safe" GETs
// through, WAF rules keyed on DELETE, CSRF exemptions for
// read-only routes. If the framework honours the override
// after those controls ran, the mutating operation rides
// a verb nobody checked.
//
// Carriers judged here:
//
//   - _method parameter (query string, form field, or
//     JSON field): the target verb is recorded in the
//     URL/body, so it is judged directly. A mutating
//     target (PUT/PATCH/DELETE, or POST through a safe
//     verb) tunnelled through GET or POST and served 2xx
//     is the loud shape; a safe
//     target is inventoried quiet.
//   - override headers (X-HTTP-Method-Override,
//     X-Method-Override, X-HTTP-Method): header values
//     are presence-only in recordings, so the target verb
//     is unreadable and the verdict is structural. An
//     override header on a served GET/HEAD is loud — a
//     safe verb carrying any override is the bypass
//     shape whatever the target was. On POST it is the
//     common REST-tunnelling shape, inventoried quiet.
//
// Verdicts, per (method, template, verdict):
//   - methodoverride_mutating_tunnel (loud): _method
//     naming a mutating verb on a GET/POST, served 2xx.
//   - methodoverride_header_on_safe (loud): override
//     header on a served GET/HEAD.
//   - methodoverride_header_on_post (quiet): override
//     header on a served POST.
//   - methodoverride_safe_tunnel (quiet): _method naming
//     a safe verb, served.
//   - methodoverride_refused (quiet): an override shape
//     refused 4xx — the edge or framework rejecting the
//     tunnel, inventoried quiet.
//
// Limits, stated plainly: without header capture the
// header shape is invisible (no unjudgeable verdict is
// emitted — every headerless GET would flood triage);
// a served tunnel does not prove the framework honoured
// the override rather than ignoring it, which is exactly
// why this is a signal, not a finding. Confirmation is a
// live, authorised probe and the Week 4 oracle.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated. Carrier and
// target-verb names only are recorded.
package methodoverride

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictMutatingTunnel = "methodoverride_mutating_tunnel"
	VerdictHeaderOnSafe   = "methodoverride_header_on_safe"
	VerdictHeaderOnPost   = "methodoverride_header_on_post"
	VerdictSafeTunnel     = "methodoverride_safe_tunnel"
	VerdictRefused        = "methodoverride_refused"
)

var overrideHeaders = []string{
	"x-http-method-override",
	"x-method-override",
	"x-http-method",
	// Legacy middleware spellings (panel review
	// 2026-12-12): some stacks switch verbs on these.
	"x-original-http-method",
	"x-forwarded-method",
}

var mutatingVerbs = map[string]bool{
	"PUT": true, "PATCH": true, "DELETE": true,
}

var safeVerbs = map[string]bool{
	"GET": true, "HEAD": true, "OPTIONS": true,
}

// Entry is one (method, template, verdict) inventory row.
// Carriers names where the override rode; Targets names
// the override verbs read from _method values.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Carriers   []string
	Targets    []string
}

// Detail explains the entry in one sentence.
func (e Entry) Detail() string {
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictMutatingTunnel:
		return fmt.Sprintf("%s %s tunnelled a mutating verb (%s) through _method and was served (%s) — signal only: verb-keyed authorisation, WAF and CSRF controls may have judged the outer verb, not the tunnelled one; fix if confirmed: disable method override, or authorise on the effective verb after override resolution",
			e.Method, e.Template, strings.Join(e.Targets, ", "), seen)
	case VerdictHeaderOnSafe:
		return fmt.Sprintf("%s %s carried a method-override header (%s) on a safe verb and was served (%s) — signal only: the target verb is not recorded, but any override on GET/HEAD is the bypass shape; fix if confirmed: ignore override headers on safe verbs and authorise on the effective verb",
			e.Method, e.Template, strings.Join(e.Carriers, ", "), seen)
	case VerdictHeaderOnPost:
		return fmt.Sprintf("%s %s carried a method-override header (%s) on POST and was served (%s) — common REST tunnelling, inventoried quiet; confirm authorisation judges the effective verb",
			e.Method, e.Template, strings.Join(e.Carriers, ", "), seen)
	case VerdictSafeTunnel:
		return fmt.Sprintf("%s %s tunnelled a safe verb (%s) through _method and was served (%s) — inventoried quiet",
			e.Method, e.Template, strings.Join(e.Targets, ", "), seen)
	default:
		return fmt.Sprintf("%s %s refused a method-override shape (%s) — tunnel rejected, inventoried quiet",
			e.Method, e.Template, seen)
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, s := range statuses {
		parts = append(parts, fmt.Sprintf("%d", s))
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories method-override tunnelling in
// recorded traffic, loud verdicts first, then method,
// template and verdict for a stable order.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		carriers   map[string]bool
		targets    map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, verdict string, loud bool, carriers, targets []string) {
		method := normalizeMethod(ex.Method)
		template := templateOf(ex.URL)
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				carriers:   map[string]bool{},
				targets:    map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[normalizeLabel(ex.IdentityLabel)] = true
		g.statuses[ex.Status] = true
		for _, c := range carriers {
			g.carriers[c] = true
		}
		for _, t := range targets {
			g.targets[t] = true
		}
	}

	for _, ex := range exchanges {
		method := normalizeMethod(ex.Method)
		served := ex.Status >= 200 && ex.Status < 300
		refused := ex.Status >= 400 && ex.Status < 500
		targets := methodParamTargets(ex)
		headers := overrideHeaderNames(ex)

		mutating := []string{}
		safe := []string{}
		for _, t := range targets {
			switch {
			case mutatingVerbs[t]:
				mutating = append(mutating, t)
			case t == "POST" && (method == "GET" || method == "HEAD" || method == "OPTIONS"):
				// POST is not a safe verb: tunnelling it
				// through GET/HEAD rides past the same
				// safe-verb controls DELETE does.
				mutating = append(mutating, t)
			case safeVerbs[t]:
				safe = append(safe, t)
			}
		}

		switch {
		case served && len(mutating) > 0 && (method == "GET" || method == "POST" || method == "HEAD" || method == "OPTIONS"):
			add(ex, VerdictMutatingTunnel, true, []string{"_method"}, mutating)
		case served && len(headers) > 0 && (method == "GET" || method == "HEAD"):
			add(ex, VerdictHeaderOnSafe, true, headers, targets)
		case served && len(headers) > 0 && method == "POST":
			add(ex, VerdictHeaderOnPost, false, headers, targets)
		case served && len(safe) > 0:
			add(ex, VerdictSafeTunnel, false, []string{"_method"}, safe)
		case refused && (len(targets) > 0 || len(headers) > 0):
			add(ex, VerdictRefused, false, carriersOf(headers, targets), targets)
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Carriers = sortedKeys(g.carriers)
		g.entry.Targets = sortedKeys(g.targets)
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

// normalizeLabel trims an identity label and drops
// control characters, so a label cannot inject lines
// into a rendered Detail (wave 29; pushguard already
// normalised, this package did not).
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, label)
	return strings.TrimSpace(label)
}

// normalizeMethod upper-cases a method and drops
// whitespace and control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

func carriersOf(headers, targets []string) []string {
	out := append([]string{}, headers...)
	if len(targets) > 0 {
		out = append(out, "_method")
	}
	return out
}

// overrideHeaderNames names the override headers present
// in the captured request headers.
func overrideHeaderNames(ex models.Exchange) []string {
	found := map[string]bool{}
	for _, name := range overrideHeaders {
		if models.HasHeader(ex.RequestHeaders, name) {
			found[name] = true
		}
	}
	return sortedKeys(found)
}

var (
	multipartMethodRe = regexp.MustCompile(`(?is)content-disposition:\s*form-data;[^\r\n]*\bname="_method"[^\r\n]*\r\n\r\n([^\r\n]+)`)
	xmlMethodRe       = regexp.MustCompile(`(?is)<_method>\s*([A-Za-z]+)\s*</_method>`)
)

// methodParamTargets reads _method target verbs from the
// query string and request body, upper-cased. Only a real
// field counts: a query/form pair (percent-decoded name and
// value, & or ; separated), a top-level JSON field
// (duplicate keys all read — stacks disagree on
// first-vs-last), a multipart form field, or an XML
// element. _method text inside prose, a nested JSON object,
// a JSON string or a form value is not a field, and a value
// with trailing junk (DELETEfoo, DELETE%00) is not a verb.
func methodParamTargets(ex models.Exchange) []string {
	found := map[string]bool{}
	add := func(v string) {
		// ASCII whitespace only: a NBSP-padded verb
		// ("\u00a0DELETE") is not a verb any framework
		// honours, and TrimSpace would invent one
		// (wave 29).
		if verb := strings.ToUpper(strings.Trim(v, " \t\r\n\f\v")); isVerb(verb) {
			found[verb] = true
		}
	}
	if parsed, err := url.Parse(ex.URL); err == nil {
		// Manual pair split: url.ParseQuery drops pairs
		// after a semicolon some stacks honour.
		for _, pair := range strings.FieldsFunc(parsed.RawQuery, func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			name, value, _ := strings.Cut(pair, "=")
			if decoded, err := url.QueryUnescape(name); err == nil &&
				strings.EqualFold(decoded, "_method") {
				if v, err := url.QueryUnescape(value); err == nil {
					add(v)
				}
			}
		}
	}
	body := ex.RequestBody
	// A UTF-8 BOM before a JSON body is accepted by
	// several stacks; without stripping it the body
	// fell through to form parsing and the _method
	// field was missed (wave 29).
	trimmed := strings.TrimSpace(strings.TrimPrefix(
		strings.TrimSpace(body), "\ufeff"))
	switch {
	case strings.HasPrefix(trimmed, "{"):
		for _, v := range jsonMethodTargets(trimmed) {
			add(v)
		}
	case strings.Contains(strings.ToLower(body), "content-disposition:"):
		for _, m := range multipartMethodRe.FindAllStringSubmatch(body, -1) {
			add(m[1])
		}
	case strings.HasPrefix(trimmed, "<"):
		for _, m := range xmlMethodRe.FindAllStringSubmatch(body, -1) {
			add(m[1])
		}
	default:
		for _, pair := range strings.FieldsFunc(body, func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			name, value, ok := strings.Cut(pair, "=")
			if !ok {
				continue
			}
			decodedName, err := url.QueryUnescape(strings.TrimSpace(name))
			if err != nil || !strings.EqualFold(decodedName, "_method") {
				continue
			}
			if v, err := url.QueryUnescape(value); err == nil {
				add(v)
			}
		}
	}
	return sortedKeys(found)
}

// jsonMethodTargets returns every top-level "_method"
// string value in a JSON object body, duplicates included.
func jsonMethodTargets(body string) []string {
	dec := json.NewDecoder(strings.NewReader(body))
	open, err := dec.Token()
	if err != nil || open != json.Delim('{') {
		return nil
	}
	var out []string
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return out
		}
		key, _ := keyToken.(string)
		var value any
		if err := dec.Decode(&value); err != nil {
			return out
		}
		if strings.EqualFold(key, "_method") {
			if text, ok := value.(string); ok {
				out = append(out, text)
			}
		}
	}
	return out
}

func isVerb(v string) bool {
	return mutatingVerbs[v] || safeVerbs[v] || v == "POST"
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments.
func templateOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg)
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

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
	for s := range m {
		out = append(out, s)
	}
	sort.Ints(out)
	return out
}
