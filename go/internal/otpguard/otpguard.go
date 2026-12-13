// Package otpguard inventories one-time-code shapes in
// recorded traffic: OTP/2FA endpoints and the code
// parameters submitted to them.
//
// Why it matters: a one-time code is only as strong as
// its length, its transport and its attempt limit. A code
// in a URL query lands in server logs, browser history
// and Referer headers; a 4-digit code accepted by the
// server has only 10,000 possibilities; ten or more
// submissions with no 429 anywhere is the shape of an
// unthrottled verification endpoint an attacker can
// brute-force online.
//
// Verdicts:
//   - otpguard_code_in_url (loud): code parameter carried
//     in the URL query (on an OTP endpoint, or a
//     specifically-named otp/totp/verification_code
//     parameter anywhere).
//   - otpguard_short_code_accepted (loud): submitted code
//     of at most 4 digits accepted with a 2xx.
//   - otpguard_attempt_volume (loud): 10+ OTP submissions
//     to the same template in the recordings with no 429
//     among them.
//   - otpguard_code_accepted (quiet): 6+ digit code
//     accepted with a 2xx — inventoried coverage.
//   - otpguard_throttled (quiet): 429 seen on an OTP
//     template — throttling exists.
//
// Code values are never stored or printed: only parameter
// names, code lengths and counts are recorded. Signals,
// not findings: a short code may be one factor of several,
// and attempt volume in recordings may be a legitimate
// user retrying.
package otpguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictCodeInURL         = "otpguard_code_in_url"
	VerdictShortCodeAccepted = "otpguard_short_code_accepted"
	VerdictAttemptVolume     = "otpguard_attempt_volume"
	VerdictCodeAccepted      = "otpguard_code_accepted"
	VerdictThrottled         = "otpguard_throttled"
)

// maxBodyScan bounds request bodies scanned per exchange.
const maxBodyScan = 256 * 1024

// attemptVolumeThreshold is the submission count at which
// an unthrottled OTP template is flagged loud.
const attemptVolumeThreshold = 10

var jsonCodeRe = regexp.MustCompile(
	`(?is)"(otp|code|totp|verification[_-]?code|pin)"\s*:\s*"?([0-9A-Za-z-]{1,64})"?`)

// Entry is one aggregated otpguard signal. Params carries
// "name:lenN" shapes only — never code values.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Params     []string
}

// Detail renders the human sentence for the entry. It
// never contains a code value, only names and lengths.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	params := strings.Join(e.Params, ", ")
	switch e.Verdict {
	case VerdictCodeInURL:
		return fmt.Sprintf("%s %s carries a one-time code in the URL query (%s) — codes land in logs, history and Referer headers; %d hit(s), identities %s, statuses %v — signal only: confirm the parameter is really a code; fix if confirmed: submit codes in a POST body over https only",
			e.Method, e.Template, params, e.Hits, ids, e.Statuses)
	case VerdictShortCodeAccepted:
		return fmt.Sprintf("%s %s accepted a short one-time code (%s) with a 2xx — at most 10,000 possibilities to brute-force; %d hit(s), identities %s, statuses %v — signal only: it may be one factor of several; fix if confirmed: 6+ digit codes with attempt limits and expiry",
			e.Method, e.Template, params, e.Hits, ids, e.Statuses)
	case VerdictAttemptVolume:
		return fmt.Sprintf("%s %s saw %d one-time-code submissions with no 429 among them (%s) — unthrottled verification shape; identities %s, statuses %v — signal only: recordings may be a legitimate user retrying; fix if confirmed: per-account and per-IP attempt limits with 429/lockout",
			e.Method, e.Template, e.Hits, params, ids, e.Statuses)
	case VerdictThrottled:
		return fmt.Sprintf("%s %s returned 429 on a one-time-code template — throttling observed; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s accepted a 6+ digit one-time code (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, params, e.Hits, ids, e.Statuses)
	}
}

// submission tracks OTP submissions per method+template
// for the attempt-volume verdict.
type submission struct {
	template   string
	method     string
	count      int
	throttled  bool
	identities map[string]bool
	statuses   map[int]bool
	params     map[string]bool
}

// Analyze inventories one-time-code shapes in recorded
// exchanges, loud first, then method, template and
// verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		params     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, param string) {
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				params:     map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[ex.IdentityLabel] = true
		g.statuses[ex.Status] = true
		if param != "" {
			g.params[param] = true
		}
	}
	submissions := map[string]*submission{}

	for _, ex := range exchanges {
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		endpoint := isOTPEndpoint(page.Path)
		queryCodes := codeParams(page.Query())
		bodyCodes := bodyCodeParams(ex.RequestBody)

		for _, c := range queryCodes {
			if endpoint || isSpecificCodeParam(c.name) {
				add(ex, template, VerdictCodeInURL, true, c.shape())
			}
		}
		submitted := append(append([]codeParam{}, queryCodes...), bodyCodes...)
		if endpoint && ex.Status == 429 {
			add(ex, template, VerdictThrottled, false, "")
		}
		if !endpoint && len(bodyCodes) == 0 && len(queryCodes) == 0 {
			continue
		}
		if len(submitted) > 0 && (endpoint || anySpecific(submitted)) {
			method := strings.ToUpper(strings.TrimSpace(ex.Method))
			key := method + "\x00" + template
			s, ok := submissions[key]
			if !ok {
				s = &submission{template: template, method: method,
					identities: map[string]bool{}, statuses: map[int]bool{},
					params: map[string]bool{}}
				submissions[key] = s
			}
			s.count++
			if ex.Status == 429 {
				s.throttled = true
			}
			s.identities[ex.IdentityLabel] = true
			s.statuses[ex.Status] = true
			for _, c := range submitted {
				s.params[c.shape()] = true
			}
		}
		if ex.Status >= 200 && ex.Status < 300 {
			for _, c := range submitted {
				if !endpoint && !isSpecificCodeParam(c.name) {
					continue
				}
				switch {
				case c.digits && c.length <= 4:
					add(ex, template, VerdictShortCodeAccepted, true, c.shape())
				case c.digits && c.length >= 6:
					add(ex, template, VerdictCodeAccepted, false, c.shape())
				}
			}
		}
	}

	for _, s := range submissions {
		if s.count < attemptVolumeThreshold || s.throttled {
			continue
		}
		key := strings.Join([]string{s.method, s.template, VerdictAttemptVolume}, "\x00")
		groups[key] = &agg{
			entry: Entry{Template: s.template, Method: s.method,
				Verdict: VerdictAttemptVolume, Loud: true, Hits: s.count},
			identities: s.identities, statuses: s.statuses, params: s.params,
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Params = sortedKeys(g.params)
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

// codeParam is a submitted code's shape: name, length and
// whether it is all digits. The value is discarded.
type codeParam struct {
	name   string
	length int
	digits bool
}

func (c codeParam) shape() string {
	return fmt.Sprintf("%s:len%d", c.name, c.length)
}

func isSpecificCodeParam(name string) bool {
	switch name {
	case "otp", "totp", "verification_code":
		return true
	}
	return false
}

func anySpecific(codes []codeParam) bool {
	for _, c := range codes {
		if isSpecificCodeParam(c.name) {
			return true
		}
	}
	return false
}

func normalizeCodeName(name string) (string, bool) {
	n := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "-", "_")
	switch n {
	case "otp", "code", "totp", "verification_code", "pin":
		return n, true
	}
	return "", false
}

func shapeOf(name, value string) codeParam {
	v := strings.TrimSpace(value)
	return codeParam{name: name, length: len(v), digits: isAllDigits(v)}
}

func codeParams(values url.Values) []codeParam {
	out := []codeParam{}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		normalized, ok := normalizeCodeName(name)
		if !ok {
			continue
		}
		for _, v := range values[name] {
			if strings.TrimSpace(v) != "" {
				out = append(out, shapeOf(normalized, v))
			}
		}
	}
	return out
}

// bodyCodeParams reads code parameters from a form-encoded
// or JSON request body, keeping only shapes.
func bodyCodeParams(requestBody string) []codeParam {
	body := requestBody
	if len(body) > maxBodyScan {
		body = body[:maxBodyScan]
	}
	if strings.TrimSpace(body) == "" {
		return nil
	}
	if values, _ := url.ParseQuery(body); values != nil {
		if codes := codeParams(values); len(codes) > 0 {
			return codes
		}
	}
	out := []codeParam{}
	for _, m := range jsonCodeRe.FindAllStringSubmatch(body, -1) {
		if normalized, ok := normalizeCodeName(m[1]); ok {
			out = append(out, shapeOf(normalized, m[2]))
		}
	}
	return out
}

// isOTPEndpoint reports whether a path segment names a
// one-time-code endpoint (otp/2fa/mfa/totp/verify-code/
// one-time, as a segment or a -/_ separated token).
func isOTPEndpoint(path string) bool {
	for _, seg := range strings.Split(strings.ToLower(path), "/") {
		for _, tok := range strings.FieldsFunc(seg, func(r rune) bool {
			return r == '-' || r == '_'
		}) {
			switch tok {
			case "otp", "2fa", "mfa", "totp":
				return true
			}
		}
		switch seg {
		case "verify-code", "one-time", "verify_code", "one_time":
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
