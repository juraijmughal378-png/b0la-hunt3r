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
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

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

// jsonCodeRe is the fallback for malformed JSON-shaped
// bodies; well-formed JSON is parsed properly (escapes,
// nesting, integer-only numbers) in bodyCodeParams. The
// capture must end at a value boundary, so a float like
// 1234.5 is not a 4-digit code.
var jsonCodeRe = regexp.MustCompile(
	`(?is)"(otp|code|totp|verification[_-]?code|pin|passcode|mfa[_-]?code|security[_-]?code|auth[_-]?code|two[_-]?factor[_-]?code|2fa[_-]?code)"\s*:\s*"?([0-9A-Za-z-]{1,})"?(?:[^0-9A-Za-z.-]|$)`)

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
	// Scrubbed at render too (2026-12-26): a hand-built
	// entry cannot print a credential or inflate counts.
	e.Method = displayMethod(e.Method)
	e.Template = scrubTemplate(e.Template)
	e.Hits = clampCount(e.Hits)
	e.Statuses = cleanStatuses(e.Statuses)
	ids := strings.Join(displayLabels(e.Identities), ", ")
	params := strings.Join(cleanParams(e.Params), ", ")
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
	host       string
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
		host       string
		identities map[string]bool
		statuses   map[int]bool
		params     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, host, template, verdict string, loud bool, param string, countHit bool) {
		method := normalizeMethod(ex.Method)
		key := strings.Join([]string{host, method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				host:       host,
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				params:     map[string]bool{},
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
		if param != "" {
			g.params[param] = true
		}
	}
	submissions := map[string]*submission{}
	throttledTemplates := map[string]bool{}

	for _, ex := range exchanges {
		page, err := url.Parse(browserURLSpelling(ex.URL))
		if err != nil || page.Host == "" {
			continue
		}
		host := canonicalHost(page.Scheme, page.Host)
		template := templateOf(ex.URL)
		endpoint := isOTPEndpoint(page.Path)
		queryCodes := parseFormCodes(page.RawQuery)
		bodyCodes := bodyCodeParams(ex.RequestBody)
		if pc, ok := pathCode(page.Path); ok {
			queryCodes = append(queryCodes, pc)
		}
		// Matrix parameters carry codes in the URL too
		// (/auth/otp;otp=123456, 2026-12-26).
		for _, seg := range strings.Split(page.Path, "/") {
			if i := strings.Index(seg, ";"); i >= 0 {
				queryCodes = append(queryCodes, parseFormCodes(seg[i+1:])...)
			}
		}

		countedURL := false
		for _, c := range queryCodes {
			if endpoint || isSpecificCodeParam(c.name) {
				add(ex, host, template, VerdictCodeInURL, true, c.shape(), !countedURL)
				countedURL = true
			}
		}
		submitted := append(append([]codeParam{}, queryCodes...), bodyCodes...)
		if endpoint && ex.Status == 429 {
			add(ex, host, template, VerdictThrottled, false, "", true)
			// Throttling evidence counts even when the
			// throttled request carries no recorded code.
			method := normalizeMethod(ex.Method)
			throttledTemplates[host+"\x00"+method+"\x00"+template] = true
		}
		if !endpoint && len(bodyCodes) == 0 && len(queryCodes) == 0 {
			continue
		}
		if len(submitted) > 0 && (endpoint || anySpecific(submitted)) {
			method := normalizeMethod(ex.Method)
			key := host + "\x00" + method + "\x00" + template
			s, ok := submissions[key]
			if !ok {
				s = &submission{template: template, method: method, host: host,
					identities: map[string]bool{}, statuses: map[int]bool{},
					params: map[string]bool{}}
				submissions[key] = s
			}
			s.count++
			if ex.Status == 429 {
				s.throttled = true
			}
			if label := normalizeLabel(ex.IdentityLabel); label != "" {
				s.identities[label] = true
			}
			s.statuses[ex.Status] = true
			for _, c := range submitted {
				s.params[c.shape()] = true
			}
		}
		if ex.Status >= 200 && ex.Status < 300 {
			counted := map[string]bool{}
			for _, c := range submitted {
				if !endpoint && !isSpecificCodeParam(c.name) {
					continue
				}
				verdict := ""
				switch {
				case c.digits && c.length <= 4:
					verdict = VerdictShortCodeAccepted
				case c.digits && c.length >= 6:
					verdict = VerdictCodeAccepted
				}
				if verdict == "" {
					continue
				}
				add(ex, host, template, verdict,
					verdict == VerdictShortCodeAccepted, c.shape(), !counted[verdict])
				counted[verdict] = true
			}
		}
	}

	for key, s := range submissions {
		if s.count < attemptVolumeThreshold || s.throttled ||
			throttledTemplates[key] {
			continue
		}
		key := strings.Join([]string{s.host, s.method, s.template, VerdictAttemptVolume}, "\x00")
		groups[key] = &agg{
			entry: Entry{Template: s.template, Method: s.method,
				Verdict: VerdictAttemptVolume, Loud: true, Hits: s.count},
			host:       s.host,
			identities: s.identities, statuses: s.statuses, params: s.params,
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
		g.entry.Params = sortedKeys(g.params)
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
	case "otp", "totp", "verification_code", "one_time_code",
		"otp_code", "totp_code", "passcode", "mfa_code",
		"security_code", "auth_code", "two_factor_code",
		"2fa_code":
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

// normalizeCodeName folds the spellings APIs use
// (verificationCode, verification-code, one_time_code,
// otp_code) to one canonical parameter name.
func normalizeCodeName(name string) (string, bool) {
	if i := strings.Index(name, "["); i >= 0 {
		name = name[:i] // otp[] / otp[code] bracket spellings
	}
	compact := perfReplacer1.
		Replace(strings.ToLower(strings.TrimSpace(foldLookalikes(name))))
	switch compact {
	case "otp", "code", "totp", "pin", "passcode":
		return compact, true
	case "mfacode":
		return "mfa_code", true
	case "securitycode":
		return "security_code", true
	case "authcode":
		return "auth_code", true
	case "twofactorcode":
		return "two_factor_code", true
	case "2facode":
		return "2fa_code", true
	case "verificationcode":
		return "verification_code", true
	case "onetimecode":
		return "one_time_code", true
	case "otpcode":
		return "otp_code", true
	case "totpcode":
		return "totp_code", true
	}
	return "", false
}

// shapeOf records a code's shape: character length (not
// bytes) and whether every character is a decimal digit
// (non-ASCII decimal digits count as digits).
func shapeOf(name, value string) codeParam {
	v := strings.TrimSpace(value)
	// Space-grouped digits as users type them
	// ("123 456") are one code of the digit count.
	// Hyphenated values keep full length and are not
	// digits (existing pin: backup-code shape).
	if groupedDigits(v) {
		n := 0
		for _, r := range v {
			if unicode.IsDigit(r) {
				n++
			}
		}
		return codeParam{name: name, length: n, digits: true}
	}
	digits := v != ""
	for _, r := range v {
		if !unicode.IsDigit(r) {
			digits = false
			break
		}
	}
	return codeParam{name: name, length: utf8.RuneCountInString(v),
		digits: digits}
}

// parseFormCodes reads code parameters from a form-encoded
// string (query or body). Pairs split on & and ;; a
// malformed pair is skipped, never fatal to its siblings.
func parseFormCodes(raw string) []codeParam {
	out := []codeParam{}
	for _, pair := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		name, err1 := url.QueryUnescape(name)
		value, err2 := url.QueryUnescape(value)
		if err1 != nil || err2 != nil {
			continue
		}
		normalized, ok := normalizeCodeName(name)
		if !ok || strings.TrimSpace(value) == "" {
			continue
		}
		out = append(out, shapeOf(normalized, value))
	}
	return out
}

// bodyCodeParams reads code parameters from a JSON or
// form-encoded request body, keeping only shapes.
// Well-formed JSON is parsed properly: unicode escapes in
// keys and values decode, nested objects count, string
// and integer values count, floats do not.
func bodyCodeParams(requestBody string) []codeParam {
	body := requestBody
	if len(body) > maxBodyScan {
		body = body[:maxBodyScan]
	}
	if strings.TrimSpace(body) == "" {
		return nil
	}
	if trimmed := strings.TrimSpace(body); strings.HasPrefix(trimmed, "{") ||
		strings.HasPrefix(trimmed, "[") {
		if codes, ok := jsonCodeParams(trimmed); ok {
			return codes
		}
	}
	if codes := structuredCodeParams(body); len(codes) > 0 {
		return codes
	}
	if codes := parseFormCodes(body); len(codes) > 0 {
		return codes
	}
	out := []codeParam{}
	for _, m := range jsonCodeRe.FindAllStringSubmatch(body, -1) {
		if normalized, ok := normalizeCodeName(m[1]); ok {
			out = append(out, shapeOf(normalized, m[2]))
		}
	}
	return out
}

// jsonCodeParams walks a decoded JSON value collecting
// code-shaped members. ok is false when the body is not
// well-formed JSON. Duplicate keys are walked member by
// member (2026-12-26): {"otp":"1234","otp":"123456"} must
// not hide the short first code behind a map's last-wins.
func jsonCodeParams(body string) ([]codeParam, bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return nil, false
	}
	out := []codeParam{}
	walkJSONValue(raw, &out)
	return out, true
}

func walkJSONValue(raw json.RawMessage, out *[]codeParam) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return
	}
	switch trimmed[0] {
	case '{':
		dec := json.NewDecoder(strings.NewReader(trimmed))
		if _, err := dec.Token(); err != nil {
			return
		}
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return
			}
			key, _ := keyToken.(string)
			var member json.RawMessage
			if err := dec.Decode(&member); err != nil {
				return
			}
			if normalized, ok := normalizeCodeName(key); ok {
				// An array value ({"otp":["1234"]},
				// nested arrays included) is the same
				// submission in list spelling
				// (2026-12-29, nesting 2026-12-29c).
				if collectCodeValue(normalized, member, out, 0) {
					continue
				}
			}
			walkJSONValue(member, out)
		}
	case '[':
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			return
		}
		for _, item := range items {
			walkJSONValue(item, out)
		}
	}
}

// collectCodeValue collects a code value spelled as a
// string, a bare number, or an array of either at any
// nesting depth (2026-12-29c). It reports whether the
// value was one of those shapes at all.
func collectCodeValue(normalized string, raw json.RawMessage,
	out *[]codeParam, depth int) bool {
	if depth > 8 {
		return false
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err == nil {
		for _, item := range items {
			collectCodeValue(normalized, item, out, depth+1)
		}
		return true
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		if strings.TrimSpace(text) != "" {
			*out = append(*out, shapeOf(normalized, text))
		}
		return true
	}
	if isAllDigits(strings.TrimSpace(string(raw))) {
		*out = append(*out,
			shapeOf(normalized, strings.TrimSpace(string(raw))))
		return true
	}
	return false
}

// isOTPEndpoint reports whether a path segment names a
// one-time-code endpoint: otp/2fa/mfa/totp as a segment
// token (extension, matrix parameter, hyphen/underscore
// and camelCase spellings included), or the compound
// verify-code / one-time / verification-code shapes.
func isOTPEndpoint(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		if otpSegment(seg) {
			return true
		}
	}
	return false
}

func otpSegment(seg string) bool {
	seg = foldLookalikes(seg)
	if i := strings.Index(seg, ";"); i >= 0 {
		seg = seg[:i]
	}
	for {
		i := strings.LastIndex(seg, ".")
		if i <= 0 {
			break
		}
		switch strings.ToLower(seg[i+1:]) {
		case "php", "json", "html", "htm", "aspx", "asp",
			"jsp", "do", "action", "cfm", "py", "rb", "":
			seg = seg[:i]
		default:
			goto extensionsDone
		}
	}
extensionsDone:
	tokens := segmentTokens(seg)
	joined := strings.Join(tokens, "")
	switch joined {
	case "verifycode", "onetime", "onetimecode",
		"verificationcode", "verifyotp",
		// 2026-12-29: one-time-password, two-factor
		// and confirm-code endpoints name the same
		// verification step.
		"onetimepassword", "twofactor", "twofactorauth",
		"twofactorauthentication", "confirmcode":
		return true
	}
	for _, tok := range tokens {
		switch tok {
		case "otp", "2fa", "mfa", "totp":
			return true
		}
	}
	return false
}

// segmentTokens splits a path segment on -/_ and
// camelCase humps, lower-cased.
func segmentTokens(seg string) []string {
	var tokens []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	runes := []rune(seg)
	for i, r := range runes {
		if r == '-' || r == '_' {
			flush()
			continue
		}
		if unicode.IsUpper(r) && len(cur) > 0 &&
			(unicode.IsLower(runes[i-1]) || unicode.IsDigit(runes[i-1]) ||
				(i+1 < len(runes) && unicode.IsLower(runes[i+1]))) {
			flush()
		}
		cur = append(cur, r)
	}
	flush()
	return tokens
}

// pathCode returns a code carried as the path segment
// immediately after an OTP segment (/auth/otp/1234):
// the same exposure as a query code. A numeric segment
// elsewhere (a user id before /otp) is not a code.
func pathCode(path string) (codeParam, bool) {
	segments := strings.Split(path, "/")
	for i, seg := range segments {
		if !otpSegment(seg) || i+1 >= len(segments) {
			continue
		}
		next := segments[i+1]
		if j := strings.Index(next, ";"); j >= 0 {
			next = next[:j]
		}
		if isAllDigits(next) {
			return shapeOf("path", next), true
		}
	}
	return codeParam{}, false
}

// groupedDigits reports whether v is digit groups joined
// by single spaces.
func groupedDigits(v string) bool {
	if !strings.Contains(v, " ") {
		return false
	}
	prevDigit := false
	for _, r := range v {
		switch {
		case unicode.IsDigit(r):
			prevDigit = true
		case r == ' ' && prevDigit:
			prevDigit = false
		default:
			return false
		}
	}
	return prevDigit
}

// canonicalHost folds host spellings of one endpoint:
// case, trailing dot, the scheme's own default port and
// IPv6 literal spellings.
func canonicalHost(scheme, host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	name, port := host, ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		name, port = h, p
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		name = host[1 : len(host)-1]
	}
	name = strings.TrimSuffix(name, ".")
	name = atonHost(name)
	if ip := net.ParseIP(name); ip != nil {
		name = ip.String()
	}
	if strings.Contains(name, ":") {
		name = "[" + name + "]"
	}
	defaultPort := map[string]string{"http": "80", "https": "443"}[strings.ToLower(scheme)]
	if port == "" || port == defaultPort {
		return name
	}
	return name + ":" + port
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
var perfReplacer1 = strings.NewReplacer("-", "", "_", "", " ", "", ".", "")
