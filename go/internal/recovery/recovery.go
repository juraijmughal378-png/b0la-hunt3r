// Package recovery is the account-recovery inventory over
// recorded traffic.
//
// Header policy (Cache-Control, CORS) is judged by
// internal/headerpolicy from opt-in header records; this
// package does not judge headers:
// it inventories what the recording does carry about the
// account-recovery surface (forgot/reset/recover/unlock
// flows), which is where account takeover usually starts.
// A reset token in a URL lands in server logs, browser
// history and Referer headers; a reset token echoed in a
// response body hands the secret to whoever can read that
// response; a recovery endpoint that answers 2xx for one
// identity and 404 for another is an account-existence
// oracle shape.
//
// Detection is by exact path segment, case-insensitive:
// forgot, reset, recover, recovery, password-reset,
// reset-password, account-recovery, unlock. Exchanges are
// grouped by endpoint template — method + host + path with
// numeric/UUID segments folded to {id} and long-token (or
// token-shaped, after a recovery segment) segments folded
// to {token} — so per-account and per-token URLs collapse
// into one inventory row. Scheme is not part of the
// template.
//
// Verdicts, loudest first; one per template, so a louder
// verdict masks quieter shapes on the same template (the
// underlying identities/statuses/parameter names stay on
// the Entry for the operator to read):
//
//   - reset_token_in_response: a 2xx response JSON body
//     carried a reset_token/token field with a scalar
//     value. Field name only is recorded.
//   - reset_token_in_url: the query string carried a
//     token/reset_token/code parameter, or the path carried
//     a token segment. Parameter name only is recorded;
//     an unnamed path token is reported as "path_token".
//   - recovery_enumeration_split: some identities were
//     served 2xx while others got only 404 on the same
//     template+method — the existence-oracle shape.
//   - recovery_served_cross_identity: 2xx served to two or
//     more identities. Normal for a public forgot-password
//     form; listed so token-binding can be checked.
//   - recovery_served: 2xx served to a single identity.
//   - recovery_refused: no 2xx served (the quiet shape;
//     in the recordings this is usually only 4xx).
//
// A flag is a signal, not a finding — exactly the
// redirect/graphql rule. The recording cannot show token
// expiry, single-use, email delivery, rate limiting or
// whether a served page was bound to the right account;
// confirmation needs a live probe (Week 3 traffic, stopped
// by the user). Value-free throughout: token/secret values
// are never recorded or printed, only parameter and field
// names, and token-shaped path segments are templated away
// before an endpoint string is built.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package recovery

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts, in reporting (severity) order.
const (
	VerdictResetTokenInResponse = "reset_token_in_response"
	VerdictResetTokenInURL      = "reset_token_in_url"
	VerdictEnumerationSplit     = "recovery_enumeration_split"
	VerdictServedCrossIdentity  = "recovery_served_cross_identity"
	VerdictServed               = "recovery_served"
	VerdictRefused              = "recovery_refused"
)

// recoverySegments are the exact path segments (lowercase)
// that mark an account-recovery endpoint.
var recoverySegments = map[string]bool{
	"forgot": true, "reset": true, "recover": true,
	"recovery": true, "password-reset": true,
	"reset-password": true, "account-recovery": true,
	"unlock": true, "forgot-password": true,
	"forgot_password": true, "password_recovery": true,
	"recover-password": true, "reset_password": true,
	"forgotpassword": true, "resetpassword": true,
	"passwordreset": true, "accountrecovery": true,
	// Lost/forgotten spellings (2026-12-29c).
	"lostpassword": true, "forgottenpassword": true,
}

// safeSegments are ordinary flow-step words that may follow
// a recovery segment without being mistaken for a token
// value.
var safeSegments = map[string]bool{
	"confirm": true, "verify": true, "request": true,
	"complete": true, "submit": true, "email": true,
	"sms": true, "otp": true, "mfa": true,
	"callback": true, "success": true, "done": true,
	"form": true, "page": true, "check": true,
	"validate": true, "send": true, "resend": true,
	"change": true, "update": true, "new": true,
	"set": true, "enter": true,
}

// tokenParamNames maps a normalised parameter/field name
// (lowercase, "_" and "-" removed) to the canonical name
// recorded for it. Query/path parameters accept all three;
// response fields accept token/reset_token only.
var tokenParamNames = map[string]string{
	"token": "token", "resettoken": "reset_token",
	"code": "code", "otp": "otp", "resetcode": "reset_code",
	"verificationcode": "verification_code",
	"authtoken":        "auth_token", "confirmationtoken": "confirmation_token",
	"passwordresettoken": "password_reset_token",
	"verificationtoken":  "verification_token",
	// Code/key/magic-link names (2026-12-29c).
	"recoverycode": "recovery_code", "resetkey": "reset_key",
	"magiclink": "magic_link", "backupcode": "backup_code",
}

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe = regexp.MustCompile(`^\d+$`)
	hexRe     = regexp.MustCompile(`^[0-9a-fA-F]+$`)
)

func normaliseName(name string) string {
	lowered := strings.ToLower(strings.TrimSpace(reviewFoldString(name)))
	lowered = strings.ReplaceAll(lowered, "_", "")
	lowered = strings.ReplaceAll(lowered, "-", "")
	return lowered
}

// isLongToken reports whether a path segment is shaped like
// a long opaque token: at least 20 token characters with a
// digit or mixed case, or at least 16 hex characters mixing
// digits and letters. Plain long words (account-recovery,
// password-reset-confirmation) do not qualify.
func isLongToken(segment string) bool {
	if len(segment) >= 16 && hexRe.MatchString(segment) {
		hasDigit, hasLetter := false, false
		for _, r := range segment {
			switch {
			case r >= '0' && r <= '9':
				hasDigit = true
			default:
				hasLetter = true
			}
		}
		if hasDigit && hasLetter {
			return true
		}
	}
	if len(segment) < 20 {
		return false
	}
	hasDigit, hasUpper, hasLower := false, false, false
	for _, r := range segment {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r == '-' || r == '_' || r == '.' || r == '~':
		default:
			return false
		}
	}
	return hasDigit || (hasUpper && hasLower)
}

// isTokenShaped is the looser test applied to segments
// after a recovery segment, where a shorter value is
// likely a code or token rather than a flow step: at
// least 6 token characters containing a digit, at least
// 12 mixed-case token characters, or an email-shaped
// segment (an account identifier, templated away
// value-free). Plain lowercase words of any length are
// flow steps, not tokens.
func isTokenShaped(segment string) bool {
	if strings.Contains(segment, "@") {
		return true
	}
	if len(segment) < 5 {
		return false
	}
	hasDigit, hasUpper, hasLower := false, false, false
	for _, r := range segment {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r == '-' || r == '_' || r == '.' || r == '~':
		default:
			return false
		}
	}
	return hasDigit || (len(segment) >= 12 && hasUpper && hasLower)
}

// templateOf folds a parsed URL into its endpoint template
// and reports whether it is a recovery endpoint and which
// token parameters its path carries (names only). A literal
// token/reset_token/code segment followed by a value
// segment names that parameter; any other token or
// id-shaped segment after a recovery segment is reported
// as "path_token".
func templateOf(parsed *url.URL) (endpoint string, isRecovery bool, pathParams []string) {
	raw := []string{}
	// A token carried as a matrix parameter
	// (/reset;token=…) is a token in the URL exactly like
	// a query parameter (2026-12-29); its name is kept,
	// its value never is. Other matrix parameters
	// (jsessionid) stay stripped and unrecorded.
	params := map[string]bool{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(raw) > 0 {
				raw = raw[:len(raw)-1]
			}
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			for _, pair := range strings.Split(seg[i+1:], ";") {
				name, value, found := strings.Cut(pair, "=")
				if !found {
					continue
				}
				if decoded, err := url.QueryUnescape(name); err == nil {
					name = decoded
				}
				if decoded, err := url.QueryUnescape(value); err == nil {
					value = decoded
				}
				if canonical := tokenParamNames[normaliseName(name)]; canonical != "" &&
					strings.TrimSpace(value) != "" {
					params[canonical] = true
				}
			}
			seg = seg[:i]
		}
		if seg != "" {
			raw = append(raw, seg)
		}
	}
	segments := make([]string, 0, len(raw))
	seenRecovery := false
	for i, seg := range raw {
		lowered := strings.ToLower(reviewFoldString(seg))
		switch {
		case recoverySegments[normaliseName(seg)]:
			isRecovery = true
			seenRecovery = true
			segments = append(segments, lowered)
		case tokenParamNames[normaliseName(seg)] != "" && i+1 < len(raw):
			// A named token parameter in the path; the
			// next segment is its value and is folded
			// below. The canonical name itself is kept.
			params[tokenParamNames[normaliseName(seg)]] = true
			segments = append(segments, tokenParamNames[normaliseName(seg)])
		case i > 0 && tokenParamNames[normaliseName(raw[i-1])] != "":
			// Value of a named path parameter.
			segments = append(segments, "{token}")
		case numericRe.MatchString(seg) || uuidRe.MatchString(seg):
			if seenRecovery {
				params["path_token"] = true
			}
			segments = append(segments, "{id}")
		case isLongToken(seg):
			params["path_token"] = true
			segments = append(segments, "{token}")
		case seenRecovery && !safeSegments[lowered] && isTokenShaped(seg):
			params["path_token"] = true
			segments = append(segments, "{token}")
		case models.IsTokenPathSegment(seg):
			// Wave 9 shared rule: a token-shaped segment
			// outside a recovery flow still never renders
			// verbatim; recovery keeps its "{token}"
			// placeholder rather than "{redacted}".
			params["path_token"] = true
			segments = append(segments, "{token}")
		case seenRecovery && strings.Contains(seg, "."):
			segments = append(segments, "{token}")
			params["path_token"] = true
		case shortIDSegment(seg):
			segments = append(segments, "{id}")
		default:
			segments = append(segments, models.FoldPathSegment(cleanSegment(lowered)))
		}
	}
	endpoint = "/" + strings.Join(segments, "/")
	if parsed.Host != "" {
		endpoint = normaliseHostScheme(parsed.Host, strings.ToLower(parsed.Scheme)) + endpoint
	}
	return endpoint, isRecovery, sortedKeys(params)
}

// queryTokenParams returns the canonical token parameter
// names present in the query string. Values are never read.
func queryTokenParams(parsed *url.URL) []string {
	params := map[string]bool{}
	raw := parsed.RawQuery
	if parsed.Fragment != "" {
		raw += "&" + parsed.Fragment
	}
	// Manual pair parsing: a malformed pair beside the
	// token must not drop it, ";" separates pairs, and
	// bracket spellings (token[]=) name the same token.
	for _, pair := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, _ := strings.Cut(pair, "=")
		name, _ = url.QueryUnescape(strings.ReplaceAll(name, "+", " "))
		value, _ = url.QueryUnescape(strings.ReplaceAll(value, "+", " "))
		if strings.TrimSpace(value) == "" {
			continue
		}
		// Bracket spellings name the same token whether
		// it leads (token[]=) or nests under another
		// parameter (user[reset_token]=, 2026-12-29):
		// judge the leading name and every bracketed
		// step, recording the canonical name only.
		candidates := []string{name}
		if i := strings.Index(name, "["); i >= 0 {
			candidates[0] = name[:i]
			for rest := name[i:]; strings.HasPrefix(rest, "["); {
				close := strings.Index(rest, "]")
				if close < 0 {
					break
				}
				candidates = append(candidates, rest[1:close])
				rest = rest[close+1:]
			}
		}
		for _, candidate := range candidates {
			if canonical := tokenParamNames[normaliseName(candidate)]; canonical != "" {
				params[canonical] = true
			}
		}
	}
	return sortedKeys(params)
}

// responseTokenFields returns the canonical reset-token
// field names carrying a scalar value in a JSON response
// body, at any nesting depth up to a bound. Field names
// only; values are never recorded.
func responseTokenFields(body string) []string {
	fields := map[string]bool{}
	if body == "" {
		return nil
	}
	if len(body) > 4<<20 {
		body = body[:4<<20]
	}
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		if values, ferr := url.ParseQuery(strings.ReplaceAll(body, ";", "&")); ferr == nil {
			for name, list := range values {
				if canonical := tokenParamNames[normaliseName(name)]; canonical != "" {
					for _, value := range list {
						if strings.TrimSpace(value) != "" {
							fields[canonical] = true
						}
					}
				}
			}
		}
		return sortedKeys(fields)
	}
	var walk func(value any, depth int)
	walk = func(value any, depth int) {
		if depth <= 0 {
			return
		}
		switch v := value.(type) {
		case *jsonx.Object:
			for _, key := range v.Keys {
				if canonical := tokenParamNames[normaliseName(key)]; canonical != "" {
					switch field := v.Values[key].(type) {
					case string:
						if strings.TrimSpace(field) != "" {
							fields[canonical] = true
						}
					case json.Number:
						fields[canonical] = true
					case []any:
						for _, item := range field {
							switch item := item.(type) {
							case string:
								if strings.TrimSpace(item) != "" {
									fields[canonical] = true
								}
							case json.Number:
								fields[canonical] = true
							}
						}
					}
				}
				walk(v.Values[key], depth-1)
			}
		case []any:
			for _, item := range v {
				walk(item, depth-1)
			}
		}
	}
	walk(parsed, 10)
	// Duplicate keys (2026-12-29b): shadowed first
	// branches the last-wins parsed walk cannot see.
	scanResponseTokenDuplicates(body, fields)
	return sortedKeys(fields)
}

// Entry is one recovery endpoint template's inventory row:
// who hit it, who it was served to, the statuses seen, and
// the token parameter/field names observed — never values.
type Entry struct {
	Method   string
	Endpoint string // host + templated path; path only when the recording has no host
	Verdict  string
	// Identities lists every identity that hit the
	// template, sorted.
	Identities []string
	Hits       int
	// Statuses lists the distinct response statuses
	// seen, sorted.
	Statuses []int
	// ServedTo lists the identities served a 2xx, sorted.
	ServedTo []string
	// TokenParams lists token parameter names seen in
	// the URL (query or path), sorted; an unnamed path
	// token appears as "path_token".
	TokenParams []string
	// ResponseTokenFields lists reset-token field names
	// seen in 2xx JSON response bodies, sorted.
	ResponseTokenFields []string
}

func (e Entry) subject() string {
	if e.Method == "" {
		return e.Endpoint
	}
	return e.Method + " " + e.Endpoint
}

func statusList(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, status := range statuses {
		parts = append(parts, strconv.Itoa(status))
	}
	return strings.Join(parts, ", ")
}

// Detail explains the entry in one sentence, value-free:
// parameter and field names only, never token values.
func (e Entry) Detail() string {
	e.Method = reviewMethod(e.Method)
	e.Endpoint = reviewScrubEndpoint(e.Endpoint)
	e.ServedTo = reviewDedupeLabels(e.ServedTo)
	e.Statuses = reviewCleanStatuses(e.Statuses)
	e.TokenParams = reviewCleanNames(e.TokenParams)
	e.ResponseTokenFields = reviewCleanNames(e.ResponseTokenFields)
	switch {
	case e.Verdict == VerdictResetTokenInResponse && len(e.ResponseTokenFields) > 0:
		return fmt.Sprintf("%s returned reset-token field(s) %s in a 2xx response body (served to %s) — the token should travel out-of-band to the account owner, not in an API response; field names only are recorded here", e.subject(), strings.Join(e.ResponseTokenFields, ", "), strings.Join(e.ServedTo, ", "))
	case e.Verdict == VerdictResetTokenInURL && len(e.TokenParams) > 0:
		return fmt.Sprintf("%s carries token parameter(s) %s in the URL — URLs land in logs, browser history and Referer headers (Referrer-Policy is not judged by this module); prefer a POST body and short-lived single-use tokens", e.subject(), strings.Join(e.TokenParams, ", "))
	case e.Verdict == VerdictEnumerationSplit && len(e.ServedTo) > 0 && hasStatus(e.Statuses, 404):
		return fmt.Sprintf("%s was served 2xx to %s but answered 404 to other identities (statuses %s) — an account-existence oracle shape; recovery responses should be uniform whether or not the account exists", e.subject(), strings.Join(e.ServedTo, ", "), statusList(e.Statuses))
	case e.Verdict == VerdictServedCrossIdentity && len(e.ServedTo) >= 2:
		return fmt.Sprintf("%s was served 2xx to %d identities (%s) — normal for a public recovery form; listed so token-to-account binding can be checked live", e.subject(), len(e.ServedTo), strings.Join(e.ServedTo, ", "))
	case e.Verdict == VerdictServed && len(e.ServedTo) == 1:
		return fmt.Sprintf("%s was served 2xx to %s, single identity — the quiet shape", e.subject(), strings.Join(e.ServedTo, ", "))
	case e.Verdict == VerdictRefused && len(e.ServedTo) == 0:
		only4xx := len(e.Statuses) > 0
		for _, status := range e.Statuses {
			if status < 400 || status >= 500 {
				only4xx = false
			}
		}
		if only4xx {
			return fmt.Sprintf("%s was never served 2xx; only 4xx seen (statuses %s) — the quiet shape", e.subject(), statusList(e.Statuses))
		}
		return fmt.Sprintf("%s was never served 2xx in the recordings (statuses %s)", e.subject(), statusList(e.Statuses))
	default:
		return fmt.Sprintf("%s recovery shape (statuses %s) could not be judged from the recording", e.subject(), statusList(e.Statuses))
	}
}

// Analyze inventories account-recovery endpoints in the
// recordings, in verdict-severity order, then method and
// endpoint order. Non-recovery exchanges are ignored.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry        Entry
		identities   map[string]bool
		servedTo     map[string]bool
		notFoundOnly map[string]bool
		statuses     map[int]bool
		tokenParams  map[string]bool
		respFields   map[string]bool
	}
	entries := map[string]*entryAgg{}
	for _, ex := range exchanges {
		parsed, err := url.Parse(decodePercentHost(ex.URL))
		if err != nil {
			continue
		}
		endpoint, isRecovery, pathParams := templateOf(parsed)
		if !isRecovery {
			continue
		}
		method := normalizeMethod(ex.Method)
		if method == "" {
			continue
		}
		key := method + "\x00" + endpoint
		agg, ok := entries[key]
		if !ok {
			agg = &entryAgg{
				entry:        Entry{Method: method, Endpoint: endpoint},
				identities:   map[string]bool{},
				servedTo:     map[string]bool{},
				notFoundOnly: map[string]bool{},
				statuses:     map[int]bool{},
				tokenParams:  map[string]bool{},
				respFields:   map[string]bool{},
			}
			entries[key] = agg
		}
		agg.entry.Hits++
		label := normalizeLabel(ex.IdentityLabel)
		if label != "" {
			agg.identities[label] = true
		}
		agg.statuses[ex.Status] = true
		if ex.Status >= 200 && ex.Status < 300 {
			if label != "" {
				agg.servedTo[label] = true
			}
			for _, field := range responseTokenFields(ex.ResponseBody) {
				agg.respFields[field] = true
			}
		}
		if ex.Status == 404 {
			if label != "" {
				agg.notFoundOnly[label] = true
			}
		}
		for _, param := range pathParams {
			agg.tokenParams[param] = true
		}
		for _, param := range queryTokenParams(parsed) {
			agg.tokenParams[param] = true
		}
	}
	out := []Entry{}
	for _, agg := range entries {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identities)
		entry.ServedTo = sortedKeys(agg.servedTo)
		entry.TokenParams = sortedKeys(agg.tokenParams)
		entry.ResponseTokenFields = sortedKeys(agg.respFields)
		for status := range agg.statuses {
			entry.Statuses = append(entry.Statuses, status)
		}
		sort.Ints(entry.Statuses)
		// An identity served 2xx at least once is not a
		// 404-only identity, even if another attempt 404'd.
		enumerationSplit := false
		for identity := range agg.notFoundOnly {
			if !agg.servedTo[identity] && len(agg.servedTo) > 0 {
				enumerationSplit = true
			}
		}
		switch {
		case len(entry.ResponseTokenFields) > 0:
			entry.Verdict = VerdictResetTokenInResponse
		case len(entry.TokenParams) > 0:
			entry.Verdict = VerdictResetTokenInURL
		case enumerationSplit:
			entry.Verdict = VerdictEnumerationSplit
		case len(entry.ServedTo) >= 2:
			entry.Verdict = VerdictServedCrossIdentity
		case len(entry.ServedTo) == 1:
			entry.Verdict = VerdictServed
		default:
			entry.Verdict = VerdictRefused
		}
		out = append(out, entry)
	}
	severity := map[string]int{
		VerdictResetTokenInResponse: 0,
		VerdictResetTokenInURL:      1,
		VerdictEnumerationSplit:     2,
		VerdictServedCrossIdentity:  3,
		VerdictServed:               4,
		VerdictRefused:              5,
	}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		return out[i].Endpoint < out[j].Endpoint
	})
	return out
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func normaliseHostScheme(host, scheme string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	port := ""
	if strings.HasPrefix(host, "[") {
		if end := strings.Index(host, "]"); end >= 0 {
			if rest := host[end+1:]; strings.HasPrefix(rest, ":") {
				port = rest[1:]
			}
			host = host[1:end]
		}
	} else if i := strings.LastIndex(host, ":"); i >= 0 {
		if p := host[i+1:]; p != "" && isAllDigits(p) {
			host, port = host[:i], p
		}
	}
	host = strings.TrimSuffix(host, ".")
	if !strings.Contains(host, ":") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if reviewContainsSecret(label) {
				labels[i] = "{redacted}"
			}
		}
		host = strings.Join(labels, ".")
	}
	if isLoopbackHost(host) {
		host = "localhost"
	} else if ip, ok := parseWHATWGIPv4(host); ok {
		host = ip
	}
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			port = strconv.Itoa(n)
		}
		def := (scheme == "https" && port == "443") ||
			(scheme == "http" && port == "80") ||
			(scheme == "" && (port == "80" || port == "443"))
		if def {
			port = ""
		}
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func shortIDSegment(seg string) bool {
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		}
	}
	if !hasDigit {
		return false
	}
	if strings.HasPrefix(seg, "-") || strings.ContainsAny(seg, "_.") && hasLetter {
		return true
	}
	return hasLetter && len(seg) >= 5
}

func hasStatus(statuses []int, want int) bool {
	for _, s := range statuses {
		if s == want {
			return true
		}
	}
	return false
}

// reviewCleanNames keeps only canonical token names.
func reviewCleanNames(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, name := range in {
		canonical := tokenParamNames[normaliseName(name)]
		if name == "path_token" {
			canonical = "path_token"
		}
		if canonical == "" || seen[canonical] {
			continue
		}
		seen[canonical] = true
		out = append(out, canonical)
	}
	return out
}

// reviewScrubEndpoint scrubs host labels and path
// segments of a possibly hand-built endpoint.
func reviewScrubEndpoint(endpoint string) string {
	host, path := endpoint, ""
	if i := strings.Index(endpoint, "/"); i >= 0 {
		host, path = endpoint[:i], endpoint[i:]
	} else {
		path = ""
	}
	if host != "" && !strings.Contains(host, ":") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if reviewContainsSecret(label) {
				labels[i] = "{redacted}"
			}
		}
		host = strings.Join(labels, ".")
	}
	if path == "" {
		return host
	}
	return host + reviewScrubTemplate(path)
}
