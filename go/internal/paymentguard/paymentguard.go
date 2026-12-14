// Package paymentguard inventories Payment Request API
// shapes in recorded HTML/JS bodies: new PaymentRequest
// constructions and the payment methods they advertise,
// plus the canMakePayment / hasEnrolledInstrument
// capability checks.
//
// Why it matters: PaymentRequest is where card data
// changes hands. A payment handler is a third party the
// browser hands the transaction to, so a cross-origin
// handler in the method list is a trust decision a
// reviewer should consciously approve — an unexpected
// handler is how a compromised page skims checkout. The
// legacy "basic-card" method makes the browser collect
// raw card numbers for the page itself, widening PCI
// scope compared with a tokenising handler. Browsers
// gate the API behind secure contexts, so the same code
// served over plain http is the loud shape: the page
// can be rewritten in transit, and any deployment that
// makes it work there inherits that risk.
//
// Verdicts:
//   - paymentguard_insecure_context (loud): a listed
//     shape on a page served over http:// (loopback
//     hosts excluded — browsers treat them as secure
//     contexts). The method category shape is preserved.
//   - paymentguard_cross_origin_handler (quiet): a
//     supportedMethods URL whose origin differs from
//     the page origin — a third-party payment handler.
//   - paymentguard_same_origin_handler (quiet): a
//     supportedMethods URL on the page origin.
//   - paymentguard_basic_card (quiet): the legacy
//     "basic-card" method — the page receives raw card
//     data from the browser sheet.
//   - paymentguard_construct (quiet): a PaymentRequest
//     whose method data this scan cannot classify
//     (dynamic or unrecognised literals).
//   - paymentguard_capability_check (quiet):
//     canMakePayment / hasEnrolledInstrument calls.
//
// Method category shapes are recorded; amounts,
// currencies, labels, handler hosts/URLs and every
// other payment detail never are — only the first
// (method-data) argument is inspected, and only for
// method literals. Signals, not findings: a
// cross-origin handler is usually the legitimate
// processor — a human confirms it is the expected one.
package paymentguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictInsecureContext    = "paymentguard_insecure_context"
	VerdictCrossOriginHandler = "paymentguard_cross_origin_handler"
	VerdictSameOriginHandler  = "paymentguard_same_origin_handler"
	VerdictBasicCard          = "paymentguard_basic_card"
	VerdictConstruct          = "paymentguard_construct"
	VerdictCapabilityCheck    = "paymentguard_capability_check"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated paymentguard signal. Shapes
// carries category shapes only — never amounts, hosts
// or other payment details.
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
		return fmt.Sprintf("%s %s uses the Payment Request API (%s) on a page served over plain http — the page can be rewritten in transit, so any context that lets checkout run there inherits that risk; signal only: browsers normally block PaymentRequest outside secure contexts; fix if confirmed: serve checkout over https; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginHandler:
		return fmt.Sprintf("%s %s hands checkout to a cross-origin payment handler (%s) — a third party the browser gives the transaction to; signal only: this is usually the legitimate processor; fix if confirmed: remove any handler that is not the expected processor; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSameOriginHandler:
		return fmt.Sprintf("%s %s advertises a same-origin payment handler (%s) — inventoried beside the cross-origin shape; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictBasicCard:
		return fmt.Sprintf("%s %s advertises the legacy basic-card payment method (%s) — the browser collects raw card numbers for the page itself, widening PCI scope; signal only: it may be a fallback beside a tokenising handler; fix if confirmed: prefer a tokenising payment handler; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCapabilityCheck:
		return fmt.Sprintf("%s %s probes payment capability (%s) — inventoried beside the construction shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s constructs a PaymentRequest (%s) whose method data this offline scan cannot classify — a reviewer traces which handlers it can hand checkout to; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories Payment Request API shapes in
// served HTML/JS responses, loud first, then method,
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
		if !(strings.Contains(lower, "paymentrequest") ||
			strings.Contains(lower, "canmakepayment") ||
			strings.Contains(lower, "hasenrolledinstrument")) {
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
	constructRe  = regexp.MustCompile(`\bnew\s+(?:window\s*\.\s*)?PaymentRequest\s*\(`)
	capabilityRe = regexp.MustCompile(`\.\s*(canMakePayment|hasEnrolledInstrument)\s*\(`)
	literalRe    = regexp.MustCompile(`["']([^"']*)["']|` + "`([^`]*)`")
)

// scan inventories one body. add records one hit. On an
// insecure page every shape is loud instead of quiet —
// one judgement per category, shape preserved.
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
	for _, m := range constructRe.FindAllStringIndex(body, -1) {
		args := splitTopLevel(callArgs(body, m[1]))
		methodData := ""
		if len(args) > 0 {
			// Only the method-data argument is ever
			// inspected; the details argument (amounts,
			// labels) is never read.
			methodData = args[0]
		}
		seen := map[string]bool{}
		for _, lit := range quotedLiterals(methodData) {
			verdict, shape, ok := classifyMethod(lit, page)
			if !ok || seen[shape] {
				continue
			}
			seen[shape] = true
			emit(verdict, shape)
		}
		if len(seen) == 0 {
			emit(VerdictConstruct, "PaymentRequest:construct")
		}
	}
	for _, m := range capabilityRe.FindAllStringSubmatch(body, -1) {
		emit(VerdictCapabilityCheck, "PaymentRequest:"+m[1])
	}
}

// classifyMethod judges one string literal from the
// method-data argument. Only "basic-card" and absolute
// handler URLs are payment methods; every other literal
// (network names, data fields) is ignored.
func classifyMethod(literal string, page *url.URL) (string, string, bool) {
	trimmed := strings.TrimSpace(literal)
	if trimmed == "basic-card" {
		return VerdictBasicCard, "PaymentRequest:basic-card", true
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" ||
		!(strings.EqualFold(u.Scheme, "http") ||
			strings.EqualFold(u.Scheme, "https")) {
		return "", "", false
	}
	if sameOrigin(u, page) {
		return VerdictSameOriginHandler,
			"PaymentRequest:same-origin-handler", true
	}
	return VerdictCrossOriginHandler,
		"PaymentRequest:cross-origin-handler", true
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
	// Escape-aware scan (hardening review 2026-12-14):
	// a regex pairing quotes swallows the method literal
	// when an earlier literal contains an escaped quote.
	out := []string{}
	for i := 0; i < len(fragment); i++ {
		c := fragment[i]
		if c != '"' && c != '\'' && c != '`' {
			continue
		}
		var lit strings.Builder
		closed := false
		for j := i + 1; j < len(fragment); j++ {
			if fragment[j] == '\\' && j+1 < len(fragment) {
				lit.WriteByte(fragment[j+1])
				j++
				continue
			}
			if fragment[j] == c {
				closed = true
				i = j
				break
			}
			lit.WriteByte(fragment[j])
		}
		if !closed {
			break
		}
		if strings.Contains(lit.String(), "${") {
			continue
		}
		out = append(out, lit.String())
	}
	return out
}

// callArgs returns the argument text of a call whose
// opening parenthesis ends at start, honouring quotes
// and nesting; unterminated calls run to the body end.
func callArgs(body string, start int) string {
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
				return body[start:i]
			}
		}
	}
	return body[start:]
}

// splitTopLevel splits an argument list on commas that
// are not nested or quoted.
func splitTopLevel(args string) []string {
	if strings.TrimSpace(args) == "" {
		return nil
	}
	parts := []string{}
	depth := 0
	var quote byte
	start := 0
	for i := 0; i < len(args); i++ {
		c := args[i]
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
		case ',':
			if depth == 0 {
				parts = append(parts, args[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, args[start:])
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
