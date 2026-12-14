// Package xhrguard inventories XMLHttpRequest open()
// shapes in recorded HTML/JS bodies whose method and URL
// arguments are string literals, together with
// withCredentials assignments on the same receiver name.
//
// Why it matters: XHR is the older credentialed-call
// surface. withCredentials=true on a cross-origin open()
// sends cookies to another host; an https page opening
// an http URL leaks the exchange to the network. Both
// shapes are declared in the recorded body, beside the
// ordinary same-origin calls.
//
// Verdicts:
//   - xhrguard_credentialed_cross_origin (loud):
//     withCredentials=true on the receiver and a literal
//     target on another host.
//   - xhrguard_http_downgrade (loud): https page, literal
//     http target.
//   - xhrguard_cross_origin (quiet): literal target on
//     another host, no credentialed shape.
//   - xhrguard_same_origin (quiet): literal same-origin
//     target — the ordinary shape.
//
// Literal method/URL arguments only. withCredentials is
// matched by receiver name anywhere in the same body, so
// a reused variable name can attribute the flag to more
// than one open() — one reason these are signals, not
// findings. A bare new XMLHttpRequest() with no literal
// open() is not inventoried. Target categories and the
// method are recorded; target URLs and hosts never are.
package xhrguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictCredentialedCrossOrigin = "xhrguard_credentialed_cross_origin"
	VerdictHTTPDowngrade           = "xhrguard_http_downgrade"
	VerdictCrossOrigin             = "xhrguard_cross_origin"
	VerdictSameOrigin              = "xhrguard_same_origin"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated xhrguard signal. Shapes carries
// category shapes only — never target URLs, hosts or
// argument values.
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
	case VerdictCredentialedCrossOrigin:
		return fmt.Sprintf("%s %s opens an XMLHttpRequest to a literal cross-origin target with withCredentials=true (%s) — the request fires with the user's cookies to another host; signal only: a first-party API subdomain looks like this; fix if confirmed: scope credentials to origins that need them and require CSRF tokens on state-changing calls; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictHTTPDowngrade:
		return fmt.Sprintf("%s %s is an https page opening an XMLHttpRequest to a literal http target (%s) — the exchange downgrades to cleartext; fix if confirmed: open the https target; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOrigin:
		return fmt.Sprintf("%s %s opens an XMLHttpRequest to a literal cross-origin target (%s) — inventoried beside the same-origin shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s opens an XMLHttpRequest to a literal same-origin target (%s) — the ordinary shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories XMLHttpRequest open() in served HTML/JS
// responses, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		lower := strings.ToLower(body)
		if !(strings.Contains(lower, ".open")) {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		add := func(verdict string, loud bool, shape string) {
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
		scan(body, page, add)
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

var (
	xhrOpenRe         = regexp.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*open\s*\(`)
	withCredentialsRe = regexp.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*withCredentials\s*=\s*true\b`)
)

// httpMethods bounds open() to HTTP method literals, so
// db.open("name", "1") and friends are not XHR shapes.
var httpMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true,
	"DELETE": true, "HEAD": true, "OPTIONS": true,
}

// scan inventories one body. add records one hit.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	credentialed := map[string]bool{}
	for _, m := range withCredentialsRe.FindAllStringSubmatch(body, -1) {
		credentialed[m[1]] = true
	}
	for _, m := range xhrOpenRe.FindAllStringSubmatchIndex(body, -1) {
		receiver := body[m[2]:m[3]]
		if receiver == "window" || receiver == "document" ||
			receiver == "self" || receiver == "globalThis" {
			continue // window.open is a popup, not XHR
		}
		method, end, ok := parseLiteral(body, m[1])
		if !ok || !httpMethods[strings.ToUpper(method)] {
			continue
		}
		rest := body[end:]
		comma := strings.Index(rest, ",")
		if comma < 0 || strings.TrimSpace(rest[:comma]) != "" {
			continue
		}
		literal, _, ok := parseLiteral(body, end+comma+1)
		if !ok {
			continue
		}
		target := targetKind(page, literal)
		if target == "script-scheme" || target == "data-scheme" ||
			target == "other-scheme" || target == "unparseable" {
			continue
		}
		shape := "open:" + strings.ToUpper(method) + ":" + target
		if credentialed[receiver] {
			shape += ":withCredentials"
		}
		loud := false
		if target == "http-downgrade" {
			add(VerdictHTTPDowngrade, true, shape)
			loud = true
		}
		if credentialed[receiver] &&
			(target == "cross-origin" || target == "http-downgrade") {
			add(VerdictCredentialedCrossOrigin, true, shape)
			loud = true
		}
		if loud {
			continue
		}
		if target == "cross-origin" {
			add(VerdictCrossOrigin, false, shape)
		} else {
			add(VerdictSameOrigin, false, shape)
		}
	}
}

// targetKind classifies a literal target against the
// page origin. Categories only — the target itself is
// never recorded. "cross-origin" means a different host
// (a scheme-only difference is the downgrade shape);
// default ports are normalised away.
func targetKind(page *url.URL, literal string) string {
	cleaned := strings.NewReplacer("\t", "", "\r", "", "\n", "").
		Replace(strings.TrimSpace(literal))
	lower := strings.ToLower(cleaned)
	for _, scheme := range []string{"javascript:", "vbscript:"} {
		if strings.HasPrefix(lower, scheme) {
			return "script-scheme"
		}
	}
	if strings.HasPrefix(lower, "data:") {
		return "data-scheme"
	}
	ref, err := url.Parse(cleaned)
	if err != nil {
		return "unparseable"
	}
	if ref.Scheme != "" && !strings.EqualFold(ref.Scheme, "http") &&
		!strings.EqualFold(ref.Scheme, "https") {
		return "other-scheme"
	}
	resolved := page.ResolveReference(ref)
	if strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http") {
		return "http-downgrade"
	}
	if !strings.EqualFold(originHost(page), originHost(resolved)) {
		return "cross-origin"
	}
	if !strings.EqualFold(page.Scheme, resolved.Scheme) {
		return "cross-origin"
	}
	return "same-origin"
}

// originHost is the lower-cased host with a default port
// stripped, so app.test and app.test:443 compare equal.
func originHost(u *url.URL) string {
	host := strings.ToLower(u.Host)
	if (strings.EqualFold(u.Scheme, "https") && strings.HasSuffix(host, ":443")) ||
		(strings.EqualFold(u.Scheme, "http") && strings.HasSuffix(host, ":80")) {
		host = host[:strings.LastIndex(host, ":")]
	}
	return host
}

// parseLiteral reads a JS string literal at or after i
// (skipping spaces). Only plain literals count: a
// template literal containing ${ is dynamic and rejected,
// as is any non-literal expression. Returns the value and
// the index just past the closing quote.
func parseLiteral(s string, i int) (string, int, bool) {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	if i >= len(s) || (s[i] != '\'' && s[i] != '"' && s[i] != '`') {
		return "", i, false
	}
	quote := s[i]
	i++
	var b strings.Builder
	for i < len(s) {
		c := s[i]
		if c == quote {
			return b.String(), i + 1, true
		}
		if quote == '`' && c == '$' && i+1 < len(s) && s[i+1] == '{' {
			return "", i, false
		}
		if c == '\\' && i+1 < len(s) {
			n := s[i+1]
			switch n {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			default:
				b.WriteByte(n)
			}
			i += 2
			continue
		}
		if quote != '`' && c == '\n' {
			return "", i, false
		}
		b.WriteByte(c)
		i++
	}
	return "", i, false
}

// maxCallScan bounds one call's argument window.
const maxCallScan = 2000

// callWindow returns the text inside the parentheses that
// open at openIdx, respecting string literals and nesting,
// capped at maxCallScan bytes.
func callWindow(s string, openIdx int) string {
	depth := 0
	i := openIdx
	for i < len(s) && i-openIdx <= maxCallScan {
		c := s[i]
		switch c {
		case '\'', '"', '`':
			_, end, ok := parseLiteral(s, i)
			if !ok {
				// Dynamic template or broken string:
				// step over the quote and keep scanning.
				i++
				continue
			}
			i = end
			continue
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[openIdx+1 : i]
			}
		}
		i++
	}
	end := openIdx + 1 + maxCallScan
	if end > len(s) {
		end = len(s)
	}
	if openIdx+1 > end {
		return ""
	}
	return s[openIdx+1 : end]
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
