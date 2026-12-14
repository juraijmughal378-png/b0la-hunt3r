// Package formtransport inventories form transport
// shapes in recorded HTML: every form's method, action
// origin/scheme, and whether it carries sensitive
// fields. It complements loginform (password forms)
// by covering payment/OTP/secret fields and plain
// forms too, with method:scheme:origin:field-class
// shapes.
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
	formRe  = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form\s*>`)
	inputRe = regexp.MustCompile(`(?is)<(?:input|textarea|select)\b(?:[^>\"']|\"[^\"]*\"|'[^']*')*>`)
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
		for _, form := range formRe.FindAllStringSubmatch(body, -1) {
			attrs, inner := form[1], form[2]
			method := "get"
			if v, ok := attrValue(attrs, "method"); ok {
				switch strings.ToLower(strings.TrimSpace(v)) {
				case "post":
					method = "post"
				case "dialog":
					continue // dialog forms do not submit
				}
			}
			action, _ := attrValue(attrs, "action")
			action = strings.TrimSpace(action)
			ref, err := url.Parse(action)
			if err != nil {
				continue
			}
			scheme := strings.ToLower(ref.Scheme)
			if scheme != "" && scheme != "http" && scheme != "https" {
				continue // mailto:/javascript: actions
			}
			if scheme == "" {
				scheme = strings.ToLower(page.Scheme)
			}
			relation := originRelation(page, ref)
			// Protocol-relative / cross-scheme: relation
			// must reflect the effective scheme.
			effective := *ref
			effective.Scheme = scheme
			if effective.Host != "" {
				relation = originRelation(page, &effective)
			}
			class := fieldClass(inner)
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
				continue
			}
			switch {
			case scheme == "http":
				add(ex, template, VerdictHTTPForm, false, shape)
			case method == "post" && scheme == "https":
				add(ex, template, VerdictHTTPSPost, false, shape)
			}
			// Plain same-origin https GET (search forms)
			// is not inventoried.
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

// fieldClass classifies the most sensitive field in a
// form: password, payment, otp, secret, or plain. Field
// names are inspected but never recorded.
func fieldClass(inner string) string {
	best := "plain"
	rank := map[string]int{"plain": 0, "secret": 1, "otp": 2,
		"payment": 3, "password": 4}
	for _, input := range inputRe.FindAllString(inner, -1) {
		class := "plain"
		typ, _ := attrValue(input, "type")
		autocomplete, _ := attrValue(input, "autocomplete")
		autocomplete = strings.ToLower(strings.TrimSpace(autocomplete))
		name, _ := attrValue(input, "name")
		id, _ := attrValue(input, "id")
		hay := strings.ToLower(name + " " + id)
		switch {
		case strings.EqualFold(strings.TrimSpace(typ), "password"):
			class = "password"
		case strings.HasPrefix(autocomplete, "cc-"):
			class = "payment"
		case autocomplete == "one-time-code":
			class = "otp"
		case containsAny(hay, "card", "cvv", "cvc", "iban",
			"ssn", "passport"):
			class = "payment"
		case containsAny(hay, "otp", "totp", "2fa", "mfa"):
			class = "otp"
		case containsAny(hay, "secret", "token", "api_key",
			"apikey", "private_key", "password", "passwd"):
			class = "secret"
		}
		if rank[class] > rank[best] {
			best = class
		}
	}
	return best
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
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
func attrValue(tag, name string) (string, bool) {
	re := regexp.MustCompile(`(?is)(?:^|\s)` + name + `\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
	m := re.FindStringSubmatch(tag)
	if m == nil {
		return "", false
	}
	for _, g := range m[1:] {
		if g != "" {
			return g, true
		}
	}
	return "", true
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
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}
