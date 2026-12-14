// Package credentialguard inventories Credential
// Management API shapes in recorded HTML/JS bodies:
// navigator.credentials.get and .store calls, and
// PasswordCredential / FederatedCredential constructions.
//
// Why it matters: this API is the browser's credential
// vault. A page that stores a password credential or
// asks the vault for one is handling the user's actual
// password, so the shape belongs on a reviewer's list
// beside the login form itself. A federated credential
// names an identity provider the browser will vouch
// through, so a cross-origin provider is a trust
// decision to approve consciously — an unexpected
// provider is an account-takeover foothold. Browsers
// gate the API behind secure contexts, so the same code
// served over plain http is the loud shape: the page
// can be rewritten in transit, and any deployment that
// makes it work there inherits that risk.
//
// Verdicts:
//   - credentialguard_insecure_context (loud): a listed
//     shape on a page served over http:// (loopback
//     hosts excluded — browsers treat them as secure
//     contexts). The category shape is preserved.
//   - credentialguard_password_credential (quiet): a
//     PasswordCredential stored via credentials.store
//     or constructed — the page handles a raw password.
//   - credentialguard_federated_cross_origin (quiet):
//     a federated credential/provider whose origin
//     differs from the page origin.
//   - credentialguard_federated_credential (quiet): a
//     federated credential with a same-origin or
//     unclassifiable provider.
//   - credentialguard_get (quiet): a credentials.get
//     request (password / public-key / federated /
//     generic shape).
//   - credentialguard_store (quiet): a credentials.store
//     call whose credential type this scan cannot
//     classify (dynamic value).
//
// Category shapes are recorded; credential values, ids,
// provider hosts/URLs and every other credential detail
// never are. Signals, not findings: storing after a
// successful login is the API working as designed — a
// human confirms the flow.
package credentialguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictInsecureContext      = "credentialguard_insecure_context"
	VerdictPasswordCredential   = "credentialguard_password_credential"
	VerdictFederatedCrossOrigin = "credentialguard_federated_cross_origin"
	VerdictFederatedCredential  = "credentialguard_federated_credential"
	VerdictGet                  = "credentialguard_get"
	VerdictStore                = "credentialguard_store"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated credentialguard signal.
// Shapes carries category shapes only — never credential
// values, ids or hosts.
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
	case VerdictInsecureContext:
		return fmt.Sprintf("%s %s uses the Credential Management API (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets credential handling run there inherits that risk; signal only: browsers normally block this API outside secure contexts; fix if confirmed: serve the page over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictPasswordCredential:
		return fmt.Sprintf("%s %s handles a password credential (%s) — the page touches the user's raw password for the browser vault; signal only: storing after a successful login is the API working as designed; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictFederatedCrossOrigin:
		return fmt.Sprintf("%s %s names a cross-origin federated identity provider (%s) — a third party the browser vouches through for sign-in; signal only: this is usually the legitimate identity provider; fix if confirmed: remove any provider that is not the expected one; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictFederatedCredential:
		return fmt.Sprintf("%s %s handles a federated credential (%s) with a same-origin or unclassifiable provider — inventoried beside the cross-origin shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictGet:
		return fmt.Sprintf("%s %s asks the browser credential vault for a credential (%s) — inventoried beside the store shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s stores a credential (%s) whose type this offline scan cannot classify — a reviewer traces what is being put in the vault; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories Credential Management API shapes
// in served HTML/JS responses, loud first, then method,
// template and verdict.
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
		if !(strings.Contains(lower, "credentials") ||
			strings.Contains(lower, "passwordcredential") ||
			strings.Contains(lower, "federatedcredential")) {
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
	credentialsCallRe = regexp.MustCompile(`\bnavigator\s*\.\s*credentials\s*\.\s*(get|store)\s*\(`)
	constructRe       = regexp.MustCompile(`\bnew\s+(PasswordCredential|FederatedCredential)\s*\(`)
	literalRe         = regexp.MustCompile(`["']([^"']*)["']|` + "`([^`]*)`")
	publicKeyRe       = regexp.MustCompile(`\bpublicKey\b`)
	passwordKeyRe     = regexp.MustCompile(`\bpassword\b`)
	federatedKeyRe    = regexp.MustCompile(`\bfederated\b`)
)

// scan inventories one body. add records one hit. On an
// insecure page every shape is loud instead of quiet —
// one judgement per category, shape preserved. A
// credential constructed inside a get/store call is
// classified by that call, not counted twice.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	insecure := strings.EqualFold(page.Scheme, "http") &&
		!isLoopbackHost(page.Hostname())
	emit := func(verdict, shape string) {
		if insecure {
			add(VerdictInsecureContext, true, shape)
		} else {
			add(verdict, false, shape)
		}
	}
	type span struct{ start, end int }
	var callSpans []span
	for _, m := range credentialsCallRe.FindAllStringSubmatchIndex(body, -1) {
		args, end := callArgs(body, m[1])
		callSpans = append(callSpans, span{m[0], end})
		if body[m[2]:m[3]] == "get" {
			scanGet(args, page, emit)
		} else {
			scanStore(args, page, emit)
		}
	}
	for _, m := range constructRe.FindAllStringSubmatchIndex(body, -1) {
		inside := false
		for _, s := range callSpans {
			if m[0] >= s.start && m[0] < s.end {
				inside = true
				break
			}
		}
		if inside {
			continue
		}
		args, _ := callArgs(body, m[1])
		if body[m[2]:m[3]] == "PasswordCredential" {
			emit(VerdictPasswordCredential, "construct:password-credential")
		} else if hasCrossOriginURL(args, page) {
			emit(VerdictFederatedCrossOrigin, "construct:federated-cross-origin")
		} else {
			emit(VerdictFederatedCredential, "construct:federated-credential")
		}
	}
}

// scanGet classifies one credentials.get argument list.
// Each requested credential kind is its own hit.
func scanGet(args string, page *url.URL, emit func(verdict, shape string)) {
	hits := 0
	if federatedKeyRe.MatchString(args) {
		hits++
		if hasCrossOriginURL(args, page) {
			emit(VerdictFederatedCrossOrigin, "credentials.get:federated-cross-origin")
		} else {
			emit(VerdictGet, "credentials.get:federated")
		}
	}
	if publicKeyRe.MatchString(args) {
		hits++
		emit(VerdictGet, "credentials.get:public-key")
	}
	if passwordKeyRe.MatchString(args) {
		hits++
		emit(VerdictGet, "credentials.get:password")
	}
	if hits == 0 {
		emit(VerdictGet, "credentials.get:generic")
	}
}

// scanStore classifies one credentials.store argument.
func scanStore(args string, page *url.URL, emit func(verdict, shape string)) {
	switch {
	case strings.Contains(args, "PasswordCredential"):
		emit(VerdictPasswordCredential, "credentials.store:password-credential")
	case strings.Contains(args, "FederatedCredential"):
		if hasCrossOriginURL(args, page) {
			emit(VerdictFederatedCrossOrigin, "credentials.store:federated-cross-origin")
		} else {
			emit(VerdictFederatedCredential, "credentials.store:federated-credential")
		}
	default:
		emit(VerdictStore, "credentials.store:generic")
	}
}

// hasCrossOriginURL reports whether any string literal
// in the fragment is an absolute http(s) URL on another
// origin. The URL itself is never recorded.
func hasCrossOriginURL(fragment string, page *url.URL) bool {
	for _, lit := range quotedLiterals(fragment) {
		u, err := url.Parse(strings.TrimSpace(lit))
		if err != nil || u.Host == "" ||
			!(strings.EqualFold(u.Scheme, "http") ||
				strings.EqualFold(u.Scheme, "https")) {
			continue
		}
		if !sameOrigin(u, page) {
			return true
		}
	}
	return false
}

// sameOrigin compares scheme, host and effective port.
func sameOrigin(u, page *url.URL) bool {
	return strings.EqualFold(u.Scheme, page.Scheme) &&
		strings.EqualFold(u.Hostname(), page.Hostname()) &&
		effectivePort(u) == effectivePort(page)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// isLoopbackHost reports whether the host is one
// browsers treat as a secure context even over http.
func isLoopbackHost(host string) bool {
	host = strings.ToLower(host)
	return host == "localhost" || host == "127.0.0.1" ||
		host == "::1" || strings.HasSuffix(host, ".localhost")
}

// quotedLiterals returns the string literals in a code
// fragment; template interpolations are skipped.
func quotedLiterals(fragment string) []string {
	out := []string{}
	for _, m := range literalRe.FindAllStringSubmatch(fragment, -1) {
		lit := m[1]
		if lit == "" {
			lit = m[2]
		}
		if strings.Contains(lit, "${") {
			continue
		}
		out = append(out, lit)
	}
	return out
}

// callArgs returns the argument text of a call whose
// opening parenthesis ends at start, plus the index
// just past the closing parenthesis, honouring quotes
// and nesting; unterminated calls run to the body end.
func callArgs(body string, start int) (string, int) {
	depth := 1
	var quote byte
	for i := start; i < len(body); i++ {
		c := body[i]
		if quote != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return body[start:i], i + 1
			}
		}
	}
	return body[start:], len(body)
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
